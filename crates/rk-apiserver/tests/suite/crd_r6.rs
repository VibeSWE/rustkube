//! Regression tests for the `rk-crd` R5 review findings that reach the
//! OpenAPI documents (the `/status` / `/scale` retries and the CRD watch
//! recovery need crate internals and live in `src/crd/tests.rs`).

use rk_apiserver::ApiPipeline;
use rk_apiserver::openapi::bundle::OpenApiBundle;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::crd::{CRDS, crd, get_json};
use crate::crd_r4::{openapi, path, send};
use crate::crd_r5::{LEASES, V3, WIDGETS_NS, captured, dangling, esc, path_key, resolve};

const JSON: &str = "application/json";

/// Installs the captured `v2` / `v3` as the bundle, then sets the Widget
/// CRD's `subresources` (its paths are regenerated from the live CRD).
fn install_with(api: &ApiPipeline<MvccCacher>, v2: Value, v3: Value, subresources: &Value) {
    let bundle = json!({
        "openapi_v2": v2,
        "openapi_v3": { "apis/coordination.k8s.io/v1": v3 }
    });
    api.catalog().set_openapi_bundle(Some(
        OpenApiBundle::from_json(&serde_json::to_vec(&bundle).unwrap()).unwrap(),
    ));
    let url = format!("{CRDS}/widgets.coordination.k8s.io");
    let (_, mut cur) = get_json(api, &url, JSON);
    cur["spec"]["versions"][0]["subresources"] = subresources.clone();
    let (code, b) = send(api, Method::Put, &url, &cur);
    assert_eq!(code, 200, "{b}");
}

/// `/status` + `/scale`, as the CRD of [`crd`] declares them.
fn status_and_scale() -> Value {
    crd()["spec"]["versions"][0]["subresources"].clone()
}

/// The bundled `v2` / `v3` documents with the Lease list operation's `429`
/// response set to a `$ref` to `target` (an operation response pointer of
/// the Widget path `widget_path`), after `edit` ran on the Widget item.
fn lease_429_into(
    doc: &mut Value,
    widget_path: &str,
    target: &str,
    edit: impl Fn(&mut Value),
) -> String {
    let (wk, lk) = (path_key(doc, widget_path), path_key(doc, LEASES));
    edit(&mut doc["paths"][&wk]);
    let r = format!("#/paths/{}{target}", esc(&wk));
    doc["paths"][&lk]["get"]["responses"]["429"] = json!({ "$ref": r });
    r
}

/// Follows `$ref`s from `v` to the final value, counting the hops.
fn follow<'d>(doc: &'d Value, mut v: &'d Value) -> (&'d Value, usize) {
    let mut hops = 0;
    while let Some(r) = v.get("$ref").and_then(Value::as_str) {
        v = resolve(doc, r).unwrap_or_else(|| panic!("dangling {r}"));
        hops += 1;
        assert!(hops < 1000, "a $ref cycle");
    }
    (v, hops)
}

// ---------------------------------------------------------------------------
// P1-4: `$ref` targets in a pruned (no longer served) `/status` path are
// preserved from the original document
// ---------------------------------------------------------------------------

#[test]
fn refs_into_a_removed_status_path_are_preserved_before_pruning() {
    let (api, mut v2, mut v3) = captured();
    let status = format!("{WIDGETS_NS}/{{name}}/status");
    for (doc, want) in [
        (&mut v2, "status throttled (v2)"),
        (&mut v3, "status throttled (v3)"),
    ] {
        lease_429_into(doc, &status, "/get/responses/429", |item| {
            item["get"]["responses"]["429"] = json!({ "description": want });
        });
    }
    // `/status` goes (`/scale` comes): the bundled `/status` path is no
    // longer served at all.
    let scale_only = json!({"scale": status_and_scale()["scale"].clone()});
    install_with(&api, v2, v3, &scale_only);

    for (doc, want) in [
        (openapi(&api, "/openapi/v2"), "status throttled (v2)"),
        (openapi(&api, V3), "status throttled (v3)"),
    ] {
        assert_eq!(dangling(&doc), Vec::<String>::new(), "dangling $refs");
        assert!(path(&doc, &status).is_none(), "/status is not served");
        assert!(path(&doc, &format!("{WIDGETS_NS}/{{name}}/scale")).is_some());
        let lk = path_key(&doc, LEASES);
        let r = &doc["paths"][&lk]["get"]["responses"]["429"];
        assert!(!r["$ref"].as_str().unwrap().starts_with("#/paths/"), "{r}");
        assert_eq!(follow(&doc, r).0["description"], want, "{r}");
    }
}

// ---------------------------------------------------------------------------
// P1-5: arbitrarily deep `$ref` chains inside one removed path resolve
// ---------------------------------------------------------------------------

#[test]
fn deep_ref_chains_inside_one_removed_path_resolve_completely() {
    // 15 chained responses (210 -> ... -> 224), and a 64-link chain that no
    // iteration cap derived from the number of removed paths covers.
    for (first, len) in [(210_u32, 15_u32), (300, 64)] {
        let (api, mut v2, mut v3) = captured();
        for doc in [&mut v2, &mut v3] {
            let wk = path_key(doc, WIDGETS_NS);
            let resp = format!("#/paths/{}/get/responses/", esc(&wk));
            lease_429_into(
                doc,
                WIDGETS_NS,
                &format!("/get/responses/{first}"),
                |item| {
                    let rs = &mut item["get"]["responses"];
                    for code in first..first + len - 1 {
                        rs[code.to_string()] = json!({ "$ref": format!("{resp}{}", code + 1) });
                    }
                    rs[(first + len - 1).to_string()] = json!({"description": "end of the chain"});
                },
            );
        }
        install_with(&api, v2, v3, &status_and_scale());

        for doc in [openapi(&api, "/openapi/v2"), openapi(&api, V3)] {
            assert_eq!(
                dangling(&doc),
                Vec::<String>::new(),
                "dangling $refs ({len})"
            );
            let lk = path_key(&doc, LEASES);
            let (end, hops) = follow(&doc, &doc["paths"][&lk]["get"]["responses"]["429"]);
            assert_eq!(end["description"], "end of the chain");
            assert_eq!(hops, len as usize, "every link re-homed once");
            assert!(path(&doc, &format!("{WIDGETS_NS}/{{name}}/scale")).is_some());
        }
    }
}

// ---------------------------------------------------------------------------
// P1-6: `namespaces/{name}/<plural>` of a live namespaced CRD is replaced,
// core `Namespace` subresources stay
// ---------------------------------------------------------------------------

#[test]
fn a_bundled_crd_collection_under_namespaces_name_is_replaced() {
    let (api, mut v2, mut v3) = captured();
    let by_name = WIDGETS_NS.replace("{namespace}", "{name}");
    for doc in [&mut v2, &mut v3] {
        let wk = path_key(doc, WIDGETS_NS);
        let item = doc["paths"][&wk].clone();
        let key = wk.replace("{namespace}", "{name}");
        doc["paths"][&key] = item;
    }
    let ns_status = "/api/v1/namespaces/{name}/status";
    let ns_finalize = "/api/v1/namespaces/{name}/finalize";
    assert!(
        path(&v2, ns_status).is_some(),
        "the capture has core Namespace /status"
    );
    let finalize = path(&v2, ns_finalize).is_some();
    install_with(&api, v2, v3, &status_and_scale());

    for doc in [openapi(&api, "/openapi/v2"), openapi(&api, V3)] {
        let keys: Vec<&String> = doc["paths"]
            .as_object()
            .unwrap()
            .keys()
            .filter(|k| k.ends_with("/widgets"))
            .filter(|k| k.contains("/namespaces/") && !k.contains("/watch/"))
            .collect();
        assert!(
            path(&doc, &by_name).is_none(),
            "{{name}} template survived: {keys:?}"
        );
        assert_eq!(keys.len(), 1, "{keys:?}");
        assert!(path(&doc, WIDGETS_NS).is_some(), "{keys:?}");
        assert!(path(&doc, &format!("{WIDGETS_NS}/{{name}}/scale")).is_some());
        assert_eq!(dangling(&doc), Vec::<String>::new(), "dangling $refs");
    }
    let v2 = openapi(&api, "/openapi/v2");
    assert!(
        path(&v2, ns_status).is_some(),
        "core Namespace /status is kept"
    );
    assert_eq!(path(&v2, ns_finalize).is_some(), finalize, "{ns_finalize}");
}

// ---------------------------------------------------------------------------
// P1-7: a literal `"$ref"` member of a schema `default` is data
// ---------------------------------------------------------------------------

#[test]
fn literal_ref_members_of_schema_defaults_are_never_rewritten() {
    let (api, mut v2, mut v3) = captured();
    let mut literals = Vec::new();
    for (doc, v2_style) in [(&mut v2, true), (&mut v3, false)] {
        let real = lease_429_into(doc, WIDGETS_NS, "/get/responses/429", |item| {
            item["get"]["responses"]["429"] = json!({"description": "too many widgets"});
        });
        // The same pointer as literal data of a retained response schema.
        let schema = json!({"type": "object", "default": {"$ref": real, "note": "data"}});
        let resp = if v2_style {
            json!({"description": "literal", "schema": schema})
        } else {
            json!({"description": "literal",
                   "content": {"application/json": {"schema": schema}}})
        };
        let lk = path_key(doc, LEASES);
        doc["paths"][&lk]["get"]["responses"]["299"] = resp.clone();
        literals.push(resp);
    }
    install_with(&api, v2, v3, &status_and_scale());

    for (doc, want) in [openapi(&api, "/openapi/v2"), openapi(&api, V3)]
        .into_iter()
        .zip(literals)
    {
        let lk = path_key(&doc, LEASES);
        let got = &doc["paths"][&lk]["get"]["responses"]["299"];
        assert_eq!(
            serde_json::to_vec(got).unwrap(),
            serde_json::to_vec(&want).unwrap(),
            "the literal default is byte-for-byte unchanged"
        );
        let r = &doc["paths"][&lk]["get"]["responses"]["429"];
        assert!(!r["$ref"].as_str().unwrap().starts_with("#/paths/"), "{r}");
        assert_eq!(follow(&doc, r).0["description"], "too many widgets");
    }
}

// ---------------------------------------------------------------------------
// R6 review P1-2 / P1-3 / P1-4: a real `$ref` through a literal value is
// re-homed by its type, hoisted values get their PATCH refs redirected, and
// only wrappers this pass generated are walked
// ---------------------------------------------------------------------------

/// `/scale` only: the bundled `/status` path is no longer served.
fn scale_only() -> Value {
    json!({"scale": status_and_scale()["scale"].clone()})
}

/// A retained response whose `content` lists `examples` (keeps them).
fn examples_response(examples: Value) -> Value {
    json!({"description": "examples", "content": {JSON: {"examples": examples}}})
}

#[test]
fn a_response_ref_through_a_literal_example_value_is_rehomed_by_its_type() {
    let (api, v2, mut v3) = captured();
    let status = format!("{WIDGETS_NS}/{{name}}/status");
    let (sk, lk) = (path_key(&v3, &status), path_key(&v3, LEASES));
    v3["paths"][&sk]["get"]["responses"]["429"] = json!({"description": "status throttled"});
    let inner = format!("#/paths/{}/get/responses/429", esc(&sk));
    let literal = json!({ "$ref": inner });
    v3["components"]["examples"]["Indirect"] = json!({"summary": "data", "value": literal});
    // A real Response `$ref` to the example's (literal) value ...
    v3["paths"][&lk]["get"]["responses"]["429"] =
        json!({"$ref": "#/components/examples/Indirect/value"});
    // ... while the example itself stays served.
    v3["paths"][&lk]["get"]["responses"]["298"] =
        examples_response(json!({"indirect": {"$ref": "#/components/examples/Indirect"}}));
    install_with(&api, v2, v3, &scale_only());

    let doc = openapi(&api, V3);
    assert!(path(&doc, &status).is_none(), "/status is not served");
    assert_eq!(
        serde_json::to_vec(&doc["components"]["examples"]["Indirect"]["value"]).unwrap(),
        serde_json::to_vec(&literal).unwrap(),
        "the literal example value is byte-for-byte unchanged"
    );
    assert_eq!(
        dangling(&doc),
        vec![inner],
        "only the literal example data still names /status"
    );
    let lk = path_key(&doc, LEASES);
    let r = &doc["paths"][&lk]["get"]["responses"]["429"];
    assert!(
        r["$ref"]
            .as_str()
            .unwrap()
            .starts_with("#/components/responses/"),
        "{r}"
    );
    assert_eq!(follow(&doc, r).0["description"], "status throttled", "{r}");
}

#[test]
fn a_hoisted_status_response_keeps_its_ref_into_a_pruned_patch_media_type() {
    let (api, v2, mut v3) = captured();
    let status = format!("{WIDGETS_NS}/{{name}}/status");
    let (sk, lk) = (path_key(&v3, &status), path_key(&v3, LEASES));
    let one = path_key(&v3, &format!("{LEASES}/{{name}}"));
    let cbor = "application/apply-patch+cbor";
    let rb = &mut v3["paths"][&one]["patch"]["requestBody"];
    assert!(rb["content"].is_object(), "{rb}");
    rb["content"][cbor] = json!({"schema": {"type": "object", "description": "cbor apply"}});
    let schema = format!(
        "#/paths/{}/patch/requestBody/content/{}/schema",
        esc(&one),
        esc(cbor)
    );
    v3["paths"][&sk]["get"]["responses"]["429"] = json!({
        "description": "status throttled",
        "content": {JSON: {"schema": {"$ref": schema}}}
    });
    v3["paths"][&lk]["get"]["responses"]["429"] =
        json!({"$ref": format!("#/paths/{}/get/responses/429", esc(&sk))});
    install_with(&api, v2, v3, &scale_only());

    let doc = openapi(&api, V3);
    assert!(path(&doc, &status).is_none(), "/status is not served");
    let content = &doc["paths"][&one]["patch"]["requestBody"]["content"];
    assert!(content.get(cbor).is_none(), "never advertised: {content}");
    let lk = path_key(&doc, LEASES);
    assert_eq!(dangling(&doc), Vec::<String>::new(), "dangling $refs");
    let (resp, _) = follow(&doc, &doc["paths"][&lk]["get"]["responses"]["429"]);
    assert_eq!(resp["description"], "status throttled", "{resp}");
    let (schema, _) = follow(&doc, &resp["content"][JSON]["schema"]);
    assert_eq!(schema["description"], "cbor apply", "{schema}");
}

#[test]
fn a_user_example_named_like_a_generated_wrapper_is_literal_data() {
    let (api, v2, mut v3) = captured();
    let status = format!("{WIDGETS_NS}/{{name}}/status");
    let (sk, lk) = (path_key(&v3, &status), path_key(&v3, LEASES));
    let removed = format!("#/paths/{}", esc(&sk));
    let literal = json!({ "$ref": removed });
    v3["components"]["examples"]["crd_preserved_pathItemUser"] = json!({ "value": literal });
    v3["paths"][&lk]["get"]["responses"]["298"] = examples_response(
        json!({"user": {"$ref": "#/components/examples/crd_preserved_pathItemUser"}}),
    );
    install_with(&api, v2, v3, &scale_only());

    let doc = openapi(&api, V3);
    assert!(path(&doc, &status).is_none(), "/status is not served");
    assert_eq!(
        serde_json::to_vec(&doc["components"]["examples"]["crd_preserved_pathItemUser"]["value"])
            .unwrap(),
        serde_json::to_vec(&literal).unwrap(),
        "a user example is never walked as a generated wrapper"
    );
    assert_eq!(
        dangling(&doc),
        vec![removed],
        "only the literal names /status"
    );
}

// ---------------------------------------------------------------------------
// R7 review P1-2 / P1-3: a real `$ref` to a literal position (an `example`
// inside a removed path, a served `examples/X/value`) gets a typed copy
// ---------------------------------------------------------------------------

#[test]
fn a_response_ref_to_a_literal_example_inside_a_removed_path_is_a_typed_copy() {
    let (api, v2, mut v3) = captured();
    let status = format!("{WIDGETS_NS}/{{name}}/status");
    let (sk, lk) = (path_key(&v3, &status), path_key(&v3, LEASES));
    let rs = &mut v3["paths"][&sk]["get"]["responses"];
    rs["201"] = json!({"description": "status created"});
    // The literal `example` of response 200 holds a second hop (201).
    let second = format!("#/paths/{}/get/responses/201", esc(&sk));
    rs["200"] = json!({"description": "holder", "content": {JSON: {"example": {"$ref": second}}}});
    let first = format!(
        "#/paths/{}/get/responses/200/content/{}/example",
        esc(&sk),
        esc(JSON)
    );
    v3["paths"][&lk]["get"]["responses"]["429"] = json!({ "$ref": first });
    install_with(&api, v2, v3, &scale_only());

    let doc = openapi(&api, V3);
    assert!(path(&doc, &status).is_none(), "/status is not served");
    assert_eq!(dangling(&doc), Vec::<String>::new(), "dangling $refs");
    let lk = path_key(&doc, LEASES);
    let r = &doc["paths"][&lk]["get"]["responses"]["429"];
    assert!(
        r["$ref"]
            .as_str()
            .unwrap()
            .starts_with("#/components/responses/"),
        "{r}"
    );
    assert_eq!(follow(&doc, r).0["description"], "status created", "{r}");
}

#[test]
fn a_schema_ref_to_a_literal_example_value_is_redirected_through_a_typed_copy() {
    let (api, v2, mut v3) = captured();
    let status = format!("{WIDGETS_NS}/{{name}}/status");
    let (sk, lk) = (path_key(&v3, &status), path_key(&v3, LEASES));
    let one = path_key(&v3, &format!("{LEASES}/{{name}}"));
    let cbor = "application/apply-patch+cbor";
    let rb = &mut v3["paths"][&one]["patch"]["requestBody"];
    assert!(rb["content"].is_object(), "{rb}");
    rb["content"][cbor] = json!({"schema": {"type": "object", "description": "cbor apply"}});
    let pruned = format!(
        "#/paths/{}/patch/requestBody/content/{}/schema",
        esc(&one),
        esc(cbor)
    );
    let literal = json!({ "$ref": pruned });
    v3["components"]["examples"]["User"] = json!({"summary": "user data", "value": literal});
    // A hoisted `/status` response uses the example's (literal) value as a
    // Schema ...
    v3["paths"][&sk]["get"]["responses"]["429"] = json!({
        "description": "status throttled",
        "content": {JSON: {"schema": {"$ref": "#/components/examples/User/value"}}}
    });
    v3["paths"][&lk]["get"]["responses"]["429"] =
        json!({"$ref": format!("#/paths/{}/get/responses/429", esc(&sk))});
    // ... while the example itself stays served.
    v3["paths"][&lk]["get"]["responses"]["298"] =
        examples_response(json!({"user": {"$ref": "#/components/examples/User"}}));
    install_with(&api, v2, v3, &scale_only());

    let doc = openapi(&api, V3);
    let content = &doc["paths"][&one]["patch"]["requestBody"]["content"];
    assert!(content.get(cbor).is_none(), "never advertised: {content}");
    assert_eq!(
        serde_json::to_vec(&doc["components"]["examples"]["User"]["value"]).unwrap(),
        serde_json::to_vec(&literal).unwrap(),
        "the literal example value is byte-for-byte unchanged"
    );
    assert_eq!(
        dangling(&doc),
        vec![pruned],
        "only the literal example data still names the pruned media type"
    );
    let lk = path_key(&doc, LEASES);
    let (resp, _) = follow(&doc, &doc["paths"][&lk]["get"]["responses"]["429"]);
    assert_eq!(resp["description"], "status throttled", "{resp}");
    let (schema, _) = follow(&doc, &resp["content"][JSON]["schema"]);
    assert_eq!(schema["description"], "cbor apply", "{schema}");
}

// ---------------------------------------------------------------------------
// R8 review P1-2 / P1-3: a real `$ref` whose target the walk visits as a
// DIFFERENT grammar type (a removed media type's `examples` map used as a
// Schema) or that sits anywhere in the document (a retained GET response's
// inline `example`) gets a typed copy walked as the site's type
// ---------------------------------------------------------------------------

#[test]
fn a_schema_ref_to_a_removed_examples_map_is_a_typed_copy_walked_as_a_schema() {
    let (api, v2, mut v3) = captured();
    let status = format!("{WIDGETS_NS}/{{name}}/status");
    let (sk, lk) = (path_key(&v3, &status), path_key(&v3, LEASES));
    let rs = &mut v3["paths"][&sk]["get"]["responses"];
    rs["201"] = json!({"description": "status created", "content": {JSON: {
        "schema": {"type": "object", "description": "status schema"}
    }}});
    let inner = format!(
        "#/paths/{}/get/responses/201/content/{}/schema",
        esc(&sk),
        esc(JSON)
    );
    // An `examples` map (an Example named `properties` whose literal
    // `value` holds a `$ref`) that, read as a Schema, declares a property
    // `value` referencing a Schema of the removed path.
    rs["200"] = json!({"description": "holder", "content": {JSON: {
        "examples": {"properties": {"value": {"$ref": inner}}}
    }}});
    let map = format!(
        "#/paths/{}/get/responses/200/content/{}/examples",
        esc(&sk),
        esc(JSON)
    );
    v3["paths"][&lk]["get"]["responses"]["299"] = json!({
        "description": "retained", "content": {JSON: {"schema": {"$ref": map}}}
    });
    install_with(&api, v2, v3, &scale_only());

    let doc = openapi(&api, V3);
    assert!(path(&doc, &status).is_none(), "/status is not served");
    assert_eq!(dangling(&doc), Vec::<String>::new(), "dangling $refs");
    let lk = path_key(&doc, LEASES);
    let site = &doc["paths"][&lk]["get"]["responses"]["299"]["content"][JSON]["schema"];
    assert!(
        site["$ref"]
            .as_str()
            .unwrap()
            .starts_with("#/components/schemas/"),
        "a typed Schema copy: {site}"
    );
    let (copy, _) = follow(&doc, site);
    let (schema, hops) = follow(&doc, &copy["properties"]["value"]);
    assert!(hops > 0, "{copy}");
    assert_eq!(schema["description"], "status schema", "{copy}");
}

#[test]
fn a_schema_ref_to_a_retained_get_example_reaching_a_pruned_patch_media_type_is_a_typed_copy() {
    let (api, v2, mut v3) = captured();
    let lk = path_key(&v3, LEASES);
    let one = path_key(&v3, &format!("{LEASES}/{{name}}"));
    let cbor = "application/apply-patch+cbor";
    let rb = &mut v3["paths"][&one]["patch"]["requestBody"];
    assert!(rb["content"].is_object(), "{rb}");
    rb["content"][cbor] = json!({"schema": {"type": "object", "description": "cbor apply"}});
    let pruned = format!(
        "#/paths/{}/patch/requestBody/content/{}/schema",
        esc(&one),
        esc(cbor)
    );
    // A retained GET response's inline (literal) `example` ...
    let literal = json!({ "$ref": pruned });
    v3["paths"][&lk]["get"]["responses"]["298"] =
        json!({"description": "holder", "content": {JSON: {"example": literal}}});
    // ... used as a Schema.
    let example = format!(
        "#/paths/{}/get/responses/298/content/{}/example",
        esc(&lk),
        esc(JSON)
    );
    v3["paths"][&lk]["get"]["responses"]["299"] = json!({
        "description": "retained", "content": {JSON: {"schema": {"$ref": example}}}
    });
    install_with(&api, v2, v3, &status_and_scale());

    let doc = openapi(&api, V3);
    let content = &doc["paths"][&one]["patch"]["requestBody"]["content"];
    assert!(content.get(cbor).is_none(), "never advertised: {content}");
    let lk = path_key(&doc, LEASES);
    let held = &doc["paths"][&lk]["get"]["responses"]["298"]["content"][JSON]["example"];
    assert_eq!(
        serde_json::to_vec(held).unwrap(),
        serde_json::to_vec(&literal).unwrap(),
        "the GET example is byte-for-byte unchanged"
    );
    assert_eq!(
        dangling(&doc),
        vec![pruned],
        "only the literal example data still names the pruned media type"
    );
    let site = &doc["paths"][&lk]["get"]["responses"]["299"]["content"][JSON]["schema"];
    assert!(
        site["$ref"]
            .as_str()
            .unwrap()
            .starts_with("#/components/schemas/"),
        "a typed Schema copy: {site}"
    );
    let (schema, _) = follow(&doc, site);
    assert_eq!(schema["description"], "cbor apply", "{site}");
}

// ---------------------------------------------------------------------------
// R9 review P1-1 / P1-2: PATCH pruning reachability follows native component
// bridges (preventing dangling pruned Bridge schemas) and stages typed copies
// when a component target's native grammar type differs from the caller site
// (preventing in-place rewrite of a shared GET response's `examples` map)
// ---------------------------------------------------------------------------

#[test]
fn a_retained_get_example_reaching_pruned_patch_via_native_bridge_component_keeps_bridge_and_example()
 {
    let (api, v2, mut v3) = captured();
    let lk = path_key(&v3, LEASES);
    let one = path_key(&v3, &format!("{LEASES}/{{name}}"));
    let cbor = "application/apply-patch+cbor";
    let rb = &mut v3["paths"][&one]["patch"]["requestBody"];
    assert!(rb["content"].is_object(), "{rb}");
    rb["content"][cbor] = json!({"schema": {"type": "object", "description": "cbor via bridge"}});
    let pruned = format!(
        "#/paths/{}/patch/requestBody/content/{}/schema",
        esc(&one),
        esc(cbor)
    );
    // `Bridge` is ONLY referenced by the inline GET example (not directly by any path).
    v3["components"]["schemas"]["Bridge"] = json!({ "$ref": pruned });
    let literal = json!({ "$ref": "#/components/schemas/Bridge" });
    v3["paths"][&lk]["get"]["responses"]["298"] =
        json!({"description": "holder", "content": {JSON: {"example": literal}}});
    let example = format!(
        "#/paths/{}/get/responses/298/content/{}/example",
        esc(&lk),
        esc(JSON)
    );
    v3["paths"][&lk]["get"]["responses"]["299"] = json!({
        "description": "retained", "content": {JSON: {"schema": {"$ref": example}}}
    });
    install_with(&api, v2, v3, &status_and_scale());

    let doc = openapi(&api, V3);
    let content = &doc["paths"][&one]["patch"]["requestBody"]["content"];
    assert!(content.get(cbor).is_none(), "never advertised: {content}");
    let lk = path_key(&doc, LEASES);
    let held = &doc["paths"][&lk]["get"]["responses"]["298"]["content"][JSON]["example"];
    assert_eq!(
        serde_json::to_vec(held).unwrap(),
        serde_json::to_vec(&literal).unwrap(),
        "the inline GET example stays byte-for-byte unchanged"
    );
    assert_eq!(dangling(&doc), Vec::<String>::new(), "zero dangling $refs");
    let site = &doc["paths"][&lk]["get"]["responses"]["299"]["content"][JSON]["schema"];
    assert!(
        site["$ref"]
            .as_str()
            .unwrap()
            .starts_with("#/components/schemas/"),
        "a typed Schema copy: {site}"
    );
    let (schema, hops) = follow(&doc, site);
    assert!(hops >= 2, "follows copy -> Bridge -> preserved: {site}");
    assert_eq!(schema["description"], "cbor via bridge", "{schema}");
}

#[test]
fn a_schema_ref_to_a_reusable_get_response_examples_map_stages_a_typed_copy_without_mutating_example()
 {
    let (api, v2, mut v3) = captured();
    let lk = path_key(&v3, LEASES);
    let one = path_key(&v3, &format!("{LEASES}/{{name}}"));
    let cbor = "application/apply-patch+cbor";
    let rb = &mut v3["paths"][&one]["patch"]["requestBody"];
    assert!(rb["content"].is_object(), "{rb}");
    rb["content"][cbor] = json!({"schema": {"type": "object", "description": "cbor shared"}});
    let pruned = format!(
        "#/paths/{}/patch/requestBody/content/{}/schema",
        esc(&one),
        esc(cbor)
    );
    let examples_val = json!({"properties": {"value": {"$ref": pruned}}});
    v3["components"]["responses"]["SharedGet"] = json!({
        "description": "shared get",
        "content": {JSON: {"examples": examples_val}}
    });
    // Consumed natively as a Response by a retained GET ...
    v3["paths"][&lk]["get"]["responses"]["298"] =
        json!({"$ref": "#/components/responses/SharedGet"});
    // ... while another retained GET schema references its `examples` map as a Schema.
    let map_ref = format!(
        "#/components/responses/SharedGet/content/{}/examples",
        esc(JSON)
    );
    v3["paths"][&lk]["get"]["responses"]["299"] = json!({
        "description": "retained", "content": {JSON: {"schema": {"$ref": map_ref}}}
    });
    install_with(&api, v2, v3, &status_and_scale());

    let doc = openapi(&api, V3);
    let content = &doc["paths"][&one]["patch"]["requestBody"]["content"];
    assert!(content.get(cbor).is_none(), "never advertised: {content}");
    let kept = &doc["components"]["responses"]["SharedGet"]["content"][JSON]["examples"];
    assert_eq!(
        serde_json::to_vec(kept).unwrap(),
        serde_json::to_vec(&examples_val).unwrap(),
        "the shared GET response's examples map is byte-for-byte unchanged"
    );
    assert_eq!(
        dangling(&doc),
        vec![pruned],
        "only the untouched literal example value still names the pruned media type"
    );
    let lk = path_key(&doc, LEASES);
    let site = &doc["paths"][&lk]["get"]["responses"]["299"]["content"][JSON]["schema"];
    assert!(
        site["$ref"]
            .as_str()
            .unwrap()
            .starts_with("#/components/schemas/"),
        "a typed Schema copy: {site}"
    );
    let (copy, _) = follow(&doc, site);
    let (schema, hops) = follow(&doc, &copy["properties"]["value"]);
    assert!(hops > 0, "{copy}");
    assert_eq!(schema["description"], "cbor shared", "{schema}");
}

// ---------------------------------------------------------------------------
// R10 review P1: PATCH reachability resolves against the immutable
// pre-rewrite snapshot so processing a shared `Tail` component before
// `Holder` cannot hide `Holder -> inline GET example -> Bridge -> Tail ->
// pruned PATCH schema` and cause component pruning to drop `Bridge`
// ---------------------------------------------------------------------------

#[test]
fn patch_reachability_is_independent_of_component_processing_order() {
    let (api, v2, mut v3) = captured();
    let lk = path_key(&v3, LEASES);
    let one = path_key(&v3, &format!("{LEASES}/{{name}}"));
    let cbor = "application/apply-patch+cbor";
    let rb = &mut v3["paths"][&one]["patch"]["requestBody"];
    assert!(rb["content"].is_object(), "{rb}");
    rb["content"][cbor] = json!({"schema": {"type": "object", "description": "cbor via tail"}});
    let pruned = format!(
        "#/paths/{}/patch/requestBody/content/{}/schema",
        esc(&one),
        esc(cbor)
    );
    // `Tail` references the pruned PATCH media type directly.
    v3["components"]["schemas"]["Tail"] = json!({ "$ref": pruned });
    // `Bridge` is ONLY referenced by the inline GET example.
    v3["components"]["schemas"]["Bridge"] = json!({ "$ref": "#/components/schemas/Tail" });
    let literal = json!({ "$ref": "#/components/schemas/Bridge" });
    v3["paths"][&lk]["get"]["responses"]["297"] =
        json!({"description": "holder", "content": {JSON: {"example": literal}}});
    let example = format!(
        "#/paths/{}/get/responses/297/content/{}/example",
        esc(&lk),
        esc(JSON)
    );
    // `Holder` references the inline GET example; response `298` references
    // `Holder` and response `299` references `Tail` directly (LIFO queue pops
    // `Tail` BEFORE `Holder`, rewriting `Tail` in place first).
    v3["components"]["schemas"]["Holder"] = json!({ "$ref": example });
    v3["paths"][&lk]["get"]["responses"]["298"] = json!({
        "description": "via holder", "content": {JSON: {"schema": {"$ref": "#/components/schemas/Holder"}}}
    });
    v3["paths"][&lk]["get"]["responses"]["299"] = json!({
        "description": "direct tail", "content": {JSON: {"schema": {"$ref": "#/components/schemas/Tail"}}}
    });
    install_with(&api, v2, v3, &status_and_scale());

    let doc = openapi(&api, V3);
    let content = &doc["paths"][&one]["patch"]["requestBody"]["content"];
    assert!(content.get(cbor).is_none(), "never advertised: {content}");
    let lk = path_key(&doc, LEASES);
    let held = &doc["paths"][&lk]["get"]["responses"]["297"]["content"][JSON]["example"];
    assert_eq!(
        serde_json::to_vec(held).unwrap(),
        serde_json::to_vec(&literal).unwrap(),
        "the inline GET example stays byte-for-byte unchanged"
    );
    assert!(
        doc["components"]["schemas"].get("Bridge").is_some(),
        "Bridge must survive component pruning"
    );
    assert_eq!(dangling(&doc), Vec::<String>::new(), "zero dangling $refs");
    let holder_site = &doc["paths"][&lk]["get"]["responses"]["298"]["content"][JSON]["schema"];
    let (schema, hops) = follow(&doc, holder_site);
    assert!(
        hops >= 3,
        "follows Holder -> copy -> Bridge -> Tail -> preserved: {holder_site}"
    );
    assert_eq!(schema["description"], "cbor via tail", "{schema}");
    let tail_site = &doc["paths"][&lk]["get"]["responses"]["299"]["content"][JSON]["schema"];
    let (tail_schema, _) = follow(&doc, tail_site);
    assert_eq!(tail_schema["description"], "cbor via tail", "{tail_schema}");
}
