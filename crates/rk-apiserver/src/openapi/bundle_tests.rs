use crate::catalog::ApiCatalog;
use rk_apiserver_openapi::bundle::*;
use serde_json::json;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

fn gz(data: &[u8]) -> Vec<u8> {
    crate::httpcache::gzip(data)
}

fn sample_v2() -> Value {
    json!({
        "swagger": "2.0",
        "info": { "title": "Kubernetes", "version": "v1.37.4" },
        "paths": {
            "/api/v1/namespaces/{namespace}/pods": { "get": { "responses": { "200": { "description": "OK", "schema": { "$ref": "#/definitions/io.k8s.api.core.v1.PodList" } } }, "parameters": [{ "$ref": "#/parameters/limit-1NfNmdNH" }] } },
            "/api/v1/namespaces/{namespace}/pods/{name}/log": { "get": { "responses": {} } },
            "/api/v1/componentstatuses": { "get": { "responses": {} } },
            "/apis/storagemigration.k8s.io/v1beta1/storageversionmigrations": { "get": { "responses": { "200": { "description": "OK", "schema": { "$ref": "#/definitions/io.k8s.api.storagemigration.v1beta1.StorageVersionMigrationList" } } } } },
            "/apis/apps/v1/namespaces/{namespace}/deployments/{name}/scale": { "get": { "responses": {} } },
            "/logs/": { "get": { "responses": {} } }
        },
        "parameters": {
            "limit-1NfNmdNH": { "in": "query", "name": "limit", "type": "integer", "uniqueItems": true },
            "unused-x": { "in": "query", "name": "x", "type": "string" }
        },
        "definitions": {
            "io.k8s.api.core.v1.PodList": { "type": "object", "properties": { "items": { "type": "array", "items": { "$ref": "#/definitions/io.k8s.api.core.v1.Pod" } } } },
            "io.k8s.api.core.v1.Pod": { "type": "object", "x-kubernetes-group-version-kind": [{ "group": "", "kind": "Pod", "version": "v1" }] },
            "io.k8s.api.storagemigration.v1beta1.StorageVersionMigrationList": { "type": "object" },
            "io.k8s.api.storagemigration.v1beta1.StorageVersionMigration": { "type": "object", "x-kubernetes-group-version-kind": [{ "group": "storagemigration.k8s.io", "kind": "StorageVersionMigration", "version": "v1beta1" }] },
            "io.k8s.apimachinery.pkg.apis.meta.v1.DeleteOptions": { "type": "object", "x-kubernetes-group-version-kind": [
                { "group": "", "kind": "DeleteOptions", "version": "v1" },
                { "group": "storagemigration.k8s.io", "kind": "DeleteOptions", "version": "v1beta1" }
            ] }
        }
    })
}

#[test]
fn load_and_validate() {
    let doc = sample_v2();
    let b = OpenApiBundle::from_gzip(&gz(&serde_json::to_vec(&doc).unwrap())).unwrap();
    assert_eq!(b.v2(), Some(doc));
    let wrapped = json!({
        "openapi_v3": { "apis/apps/v1": { "openapi": "3.0.0", "info": {}, "paths": {}, "components": { "schemas": {} } } }
    });
    let b = OpenApiBundle::from_json(&serde_json::to_vec(&wrapped).unwrap()).unwrap();
    assert!(b.v2().is_none() && b.v3("apis/apps/v1").is_some());
    for bad_doc in [
        json!([]),
        json!({ "swagger": "3.0", "info": {}, "paths": {}, "definitions": {} }),
        json!({ "swagger": "2.0", "info": {}, "paths": [], "definitions": {} }),
        json!({ "openapi_v3": { "/abs": { "openapi": "3.0.0", "info": {}, "paths": {} } } }),
        json!({ "openapi_v3": { "api/v1": { "openapi": "2.0", "info": {}, "paths": {} } } }),
        // OpenAPI 3.1 (type arrays) is not the gnostic 3.0 wire schema.
        json!({ "openapi_v3": { "api/v1": { "openapi": "3.1.0", "info": {}, "paths": {} } } }),
        json!({ "openapi_v3": { "api/v1": { "openapi": "3.10", "info": {}, "paths": {} } } }),
        json!({ "nothing": true }),
    ] {
        assert!(OpenApiBundle::from_json(&serde_json::to_vec(&bad_doc).unwrap()).is_err());
    }
}

#[test]
fn bounded_and_fail_closed() {
    // A gzip bomb: 8 MiB of zeros compresses to a few KiB.
    let bomb = gz(&vec![b' '; 8 * 1024 * 1024]);
    assert!(bomb.len() < 64 * 1024);
    let e = OpenApiBundle::from_gzip_with_limit(&bomb, 1024 * 1024).unwrap_err();
    assert!(e.message().contains("exceeds"), "{e}");
    // Corrupt: flip a byte in the deflate stream / CRC trailer.
    let mut good = gz(&serde_json::to_vec(&sample_v2()).unwrap());
    let n = good.len();
    good[n - 6] ^= 0xff;
    assert!(OpenApiBundle::from_gzip(&good).is_err());
    assert!(OpenApiBundle::from_gzip(b"{\"swagger\":\"2.0\"}").is_err());
    let truncated = gz(&serde_json::to_vec(&sample_v2()).unwrap());
    assert!(OpenApiBundle::from_gzip(&truncated[..truncated.len() / 2]).is_err());
}

#[test]
fn prune_to_served() {
    let snap = ApiCatalog::builtin().snapshot();
    let p = prune_v2(&snap, &sample_v2());
    let paths = p["paths"].as_object().unwrap();
    assert!(paths.contains_key("/api/v1/namespaces/{namespace}/pods"));
    assert!(paths.contains_key("/apis/apps/v1/namespaces/{namespace}/deployments/{name}/scale"));
    for gone in [
        "/api/v1/namespaces/{namespace}/pods/{name}/log",
        "/api/v1/componentstatuses",
        "/apis/storagemigration.k8s.io/v1beta1/storageversionmigrations",
        "/logs/",
    ] {
        assert!(!paths.contains_key(gone), "{gone}");
    }
    let defs = p["definitions"].as_object().unwrap();
    assert!(defs.contains_key("io.k8s.api.core.v1.Pod"));
    assert!(defs.contains_key("io.k8s.api.core.v1.PodList"));
    assert!(!defs.contains_key("io.k8s.api.storagemigration.v1beta1.StorageVersionMigration"));
    assert!(!defs.contains_key("io.k8s.api.storagemigration.v1beta1.StorageVersionMigrationList"));
    assert_eq!(
        defs["io.k8s.apimachinery.pkg.apis.meta.v1.DeleteOptions"][GVK_EXT],
        json!([{ "group": "", "kind": "DeleteOptions", "version": "v1" }])
    );
    let params = p["parameters"].as_object().unwrap();
    assert!(params.contains_key("limit-1NfNmdNH") && !params.contains_key("unused-x"));
}

#[test]
fn pruning_follows_refs_across_every_component_section() {
    let snap = ApiCatalog::builtin().snapshot();
    let v3 = json!({
        "openapi": "3.0.0", "info": {},
        "paths": { "/api/v1/namespaces/{namespace}/pods": { "get": {
            "parameters": [{ "$ref": "#/components/parameters/limit" }],
            "requestBody": { "$ref": "#/components/requestBodies/Body" },
            "responses": { "200": { "$ref": "#/components/responses/PodOK" } }
        } } },
        "components": {
            "responses": {
                "PodOK": {
                    "description": "OK",
                    "headers": { "X": { "$ref": "#/components/headers/H" } },
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/io.k8s.api.core.v1.PodList" } } }
                },
                "Unused": { "description": "x", "content": { "a/b": { "schema": { "$ref": "#/components/schemas/Orphan" } } } }
            },
            "parameters": { "limit": { "name": "limit", "in": "query", "schema": { "$ref": "#/components/schemas/Limit" } } },
            "requestBodies": { "Body": { "content": { "a/b": { "schema": { "$ref": "#/components/schemas/Body~1Type" } } } } },
            "headers": { "H": { "schema": { "$ref": "#/components/schemas/HType" } } },
            "schemas": {
                "io.k8s.api.core.v1.PodList": { "type": "object" },
                "Limit": { "type": "integer" },
                "Body/Type": { "type": "object" },
                "HType": { "type": "string" },
                "Orphan": { "type": "string" }
            },
            "securitySchemes": { "BearerToken": { "type": "apiKey", "name": "authorization", "in": "header" } }
        }
    });
    let p = prune_v3(&snap, &v3);
    let c = &p["components"];
    assert!(c["responses"].get("PodOK").is_some());
    assert!(c["responses"].get("Unused").is_none());
    assert!(c["parameters"].get("limit").is_some());
    assert!(c["requestBodies"].get("Body").is_some());
    assert!(c["headers"].get("H").is_some());
    for kept in ["io.k8s.api.core.v1.PodList", "Limit", "Body/Type", "HType"] {
        assert!(c["schemas"].get(kept).is_some(), "{kept}");
    }
    assert!(c["schemas"].get("Orphan").is_none());
    assert!(c["securitySchemes"].get("BearerToken").is_some());

    let mut v2 = sample_v2();
    v2["paths"]["/api/v1/namespaces/{namespace}/pods"]["get"]["responses"]["404"] =
        json!({ "$ref": "#/responses/NotFound" });
    v2["responses"] = json!({
        "NotFound": { "description": "nf", "schema": { "$ref": "#/definitions/NotFoundStatus" } },
        "Unused": { "description": "u" }
    });
    v2["definitions"]["NotFoundStatus"] = json!({ "type": "object" });
    let p = prune_v2(&snap, &v2);
    assert!(p["responses"].get("NotFound").is_some());
    assert!(p["responses"].get("Unused").is_none());
    assert!(p["definitions"].get("NotFoundStatus").is_some());
}

#[test]
fn path_classification() {
    let snap = ApiCatalog::builtin().snapshot();
    for (p, want) in [
        ("/api/", true),
        ("/api/v1/", true),
        ("/api/v1/namespaces", true),
        ("/api/v1/namespaces/{name}", true),
        ("/api/v1/namespaces/{name}/finalize", true),
        ("/api/v1/namespaces/{name}/status", true),
        ("/api/v1/nodes/{name}/proxy", false),
        ("/api/v1/watch/namespaces/{namespace}/pods/{name}", true),
        ("/api/v1/pods", true),
        ("/api/v1/namespaces/{namespace}/pods/{name}/binding", true),
        ("/api/v1/namespaces/{namespace}/pods/{name}/exec", false),
        ("/apis/apps/", true),
        // A served group, its unserved beta version, an unserved group.
        ("/apis/storagemigration.k8s.io/", true),
        ("/apis/storagemigration.k8s.io/v1beta1/", false),
        ("/apis/internal.apiserver.k8s.io/", false),
        ("/apis/apps/v1beta1/", false),
        ("/version/", true),
        ("/.well-known/openid-configuration/", false),
        ("/openid/v1/jwks/", false),
    ] {
        assert_eq!(path_served(&snap, p), want, "{p}");
    }
    // With OIDC issuer discovery installed, both endpoints are kept in OpenAPI
    // (upstream `swagger.json:26215`, `:110353`).
    let c_oidc = ApiCatalog::builtin();
    c_oidc.set_oidc_discovery(true);
    let snap_oidc = c_oidc.snapshot();
    for p in ["/.well-known/openid-configuration/", "/openid/v1/jwks/"] {
        assert!(path_served(&snap_oidc, p), "{p}");
    }
    // With the node proxy, the connect subresources (and their
    // `/proxy/{path}` forms) are served.
    let c = ApiCatalog::builtin();
    c.set_connect_subresources(true);
    let snap = c.snapshot();
    for (p, want) in [
        ("/api/v1/nodes/{name}/proxy", true),
        ("/api/v1/nodes/{name}/proxy/{path}", true),
        ("/api/v1/nodes/{name}/status/{path}", false),
        ("/api/v1/namespaces/{namespace}/pods/{name}/exec", true),
        ("/api/v1/namespaces/{namespace}/pods/{name}/log", true),
        (
            "/api/v1/namespaces/{namespace}/pods/{name}/proxy/{path}",
            true,
        ),
        (
            "/api/v1/namespaces/{namespace}/services/{name}/proxy/{path}",
            true,
        ),
        (
            "/api/v1/namespaces/{namespace}/pods/{name}/exec/{path}",
            false,
        ),
    ] {
        assert_eq!(path_served(&snap, p), want, "{p}");
    }
}

/// Bundled PATCH operations advertise exactly the handler's PATCH media
/// types (no server-side apply until it is served).
#[test]
fn bundled_patch_media_types_match_handler() {
    let snap = ApiCatalog::builtin().snapshot();
    let all = json!([
        "application/json-patch+json",
        "application/merge-patch+json",
        "application/strategic-merge-patch+json",
        "application/apply-patch+yaml",
        "application/apply-patch+cbor"
    ]);
    let mut v2 = sample_v2();
    v2["paths"]["/api/v1/namespaces/{name}"] = json!({
        "patch": { "consumes": all, "responses": {} },
        "get": { "consumes": ["*/*"], "responses": {} }
    });
    let p = prune_v2(&snap, &v2);
    let op = &p["paths"]["/api/v1/namespaces/{name}"];
    assert_eq!(
        op["patch"]["consumes"],
        json!(crate::rest::PATCH_MEDIA_TYPES)
    );
    assert_eq!(op["get"]["consumes"], json!(["*/*"]));
    let body = json!({ "schema": { "type": "object" } });
    let content: Map<String, Value> = all
        .as_array()
        .unwrap()
        .iter()
        .map(|t| (t.as_str().unwrap().to_owned(), body.clone()))
        .collect();
    let v3 = json!({
        "openapi": "3.0.0", "info": {},
        "paths": { "/api/v1/namespaces/{name}": { "patch": {
            "requestBody": { "content": content, "required": true },
            "responses": {}
        } } }
    });
    let p = prune_v3(&snap, &v3);
    let got: Vec<&String> =
        p["paths"]["/api/v1/namespaces/{name}"]["patch"]["requestBody"]["content"]
            .as_object()
            .unwrap()
            .keys()
            .collect();
    let mut want = crate::rest::PATCH_MEDIA_TYPES.to_vec();
    want.sort_unstable();
    assert_eq!(got, want);
    super::gnostic_v3::encode_document(&p).unwrap();
}

/// A regenerated definition is the only one claiming its GVK; the
/// stale bundled one is evicted and `$ref`s follow the successor.
#[test]
fn merged_definitions_evict_stale_gvk_claims() {
    let gvk = |k: &str| json!([{ "group": "example.com", "kind": k, "version": "v1" }]);
    let mut doc = json!({
        "swagger": "2.0", "info": {},
        "paths": { "/x": { "get": { "responses": { "200": {
            "description": "OK", "schema": { "$ref": "#/definitions/z.Widget" }
        } } } } },
        "definitions": {
            "z.Widget": { "type": "object", GVK_EXT: gvk("Widget") },
            "z.WidgetList": { "type": "object", "properties": {
                "items": { "type": "array", "items": { "$ref": "#/definitions/z.Widget" } }
            }, GVK_EXT: gvk("WidgetList") },
            "z.Shared": { "type": "object", GVK_EXT: [
                { "group": "example.com", "kind": "Widget", "version": "v1" },
                { "group": "other.io", "kind": "Gadget", "version": "v1" }
            ] },
            "z.Unrelated": { "type": "object", GVK_EXT: gvk("Gizmo") }
        }
    });
    let extra = json!({
        "paths": {},
        "definitions": {
            "com.example.v1.Widget": { "type": "object", GVK_EXT: gvk("Widget") },
            "com.example.v1.WidgetList": { "type": "object", "properties": {
                "items": { "type": "array", "items": { "$ref": "#/definitions/com.example.v1.Widget" } }
            }, GVK_EXT: gvk("WidgetList") }
        }
    });
    merge_v2(&mut doc, &extra, &["com.example.v1.".to_owned()]);
    let defs = doc["definitions"].as_object().unwrap();
    let claimants: Vec<&String> = defs
        .iter()
        .filter(|(_, d)| {
            d[GVK_EXT].as_array().is_some_and(|l| {
                l.iter()
                    .any(|e| gvk_of(e) == ("example.com".into(), "v1".into(), "Widget".into()))
            })
        })
        .map(|(n, _)| n)
        .collect();
    assert_eq!(claimants, ["com.example.v1.Widget"]);
    assert!(!defs.contains_key("z.Widget") && !defs.contains_key("z.WidgetList"));
    // A definition still claiming other GVKs stays (trimmed).
    assert_eq!(
        defs["z.Shared"][GVK_EXT],
        json!([{ "group": "other.io", "kind": "Gadget", "version": "v1" }])
    );
    assert!(defs.contains_key("z.Unrelated"));
    assert_eq!(
        doc["paths"]["/x"]["get"]["responses"]["200"]["schema"]["$ref"],
        "#/definitions/com.example.v1.Widget"
    );
    let mut refs = Vec::new();
    collect_refs(&doc, SchemaLoc::V2, RefNode::Doc, &mut refs);
    for r in refs {
        let (_, name) = resolve_ref(&V2_SECTIONS, r).unwrap();
        assert!(defs.contains_key(&name), "dangling {r}");
    }
}

/// Percent-encoded (and `~`-escaped) local `$ref`s keep their target.
#[test]
fn percent_encoded_refs_keep_their_component() {
    assert_eq!(
        resolve_ref(&V3_SECTIONS, "#/components/schemas/%57idget"),
        Some((0, "Widget".to_owned()))
    );
    assert_eq!(
        resolve_ref(&V3_SECTIONS, "#/components/%73chemas/a~1b~0c"),
        Some((0, "a/b~c".to_owned()))
    );
    assert_eq!(
        resolve_ref(&V2_SECTIONS, "#/definitions/a%7E1b"),
        Some((0, "a/b".to_owned()))
    );
    assert_eq!(resolve_ref(&V3_SECTIONS, "#/components/schemas/%zz"), None);
    assert_eq!(
        resolve_ref(&V3_SECTIONS, "other.json#/components/schemas/W"),
        None
    );
    let snap = ApiCatalog::builtin().snapshot();
    let v3 = json!({
        "openapi": "3.0.0", "info": {},
        "paths": { "/api/v1/namespaces/{namespace}/pods": { "get": { "responses": { "200": {
            "description": "OK",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/%57idget" } } }
        } } } } },
        "components": { "schemas": {
            "Widget": { "type": "object", "properties": { "p": { "$ref": "#/components/schemas/P%2Fart" } } },
            "P/art": { "type": "string" },
            "Orphan": { "type": "string" }
        } }
    });
    let p = prune_v3(&snap, &v3);
    let schemas = p["components"]["schemas"].as_object().unwrap();
    assert!(schemas.contains_key("Widget"));
    assert!(!schemas.contains_key("Orphan"));
    // `%2F` decodes to a pointer separator: `P/art` is not addressed.
    assert!(!schemas.contains_key("P/art"));
    let mut v2 = sample_v2();
    v2["paths"]["/api/v1/namespaces/{namespace}/pods"]["get"]["responses"]["200"]["schema"] =
        json!({ "$ref": "#/definitions/io.k8s.api.core.v1.Pod%4Cist" });
    let p = prune_v2(&snap, &v2);
    assert!(p["definitions"].get("io.k8s.api.core.v1.PodList").is_some());
}

fn all_patch_types() -> Value {
    json!([
        "application/json-patch+json",
        "application/merge-patch+json",
        "application/strategic-merge-patch+json",
        "application/apply-patch+yaml",
        "application/apply-patch+cbor"
    ])
}

/// R3 P2-1: a v2 PATCH without its own `consumes` gets the root
/// `consumes` restricted to the handler's PATCH types; the root (and
/// every other operation) keeps it.
#[test]
fn v2_patch_materializes_filtered_root_consumes() {
    let snap = ApiCatalog::builtin().snapshot();
    let mut v2 = sample_v2();
    let mut root = all_patch_types();
    root.as_array_mut()
        .unwrap()
        .insert(0, json!("application/json"));
    v2["consumes"] = root.clone();
    v2["paths"]["/api/v1/namespaces/{name}"] = json!({
        "patch": { "responses": {} },
        "put": { "responses": {} }
    });
    v2["paths"]["/api/v1/namespaces"] = json!({
        "patch": { "consumes": ["application/apply-patch+cbor", "application/json-patch+json"], "responses": {} }
    });
    let p = prune_v2(&snap, &v2);
    assert_eq!(p["consumes"], root);
    let op = &p["paths"]["/api/v1/namespaces/{name}"];
    assert_eq!(
        op["patch"]["consumes"],
        json!(crate::rest::PATCH_MEDIA_TYPES)
    );
    assert!(op["put"].get("consumes").is_none());
    // An operation's own `consumes` overrides the root (filtered alone).
    assert_eq!(
        p["paths"]["/api/v1/namespaces"]["patch"]["consumes"],
        json!(["application/json-patch+json"])
    );
    super::gnostic::encode_document(&p).unwrap();
}

/// R3 P2-2: a v3 PATCH `requestBody.$ref` is inlined (filtered); a POST
/// sharing the component keeps every media type, and a component only
/// the PATCH referenced is pruned.
#[test]
fn v3_patch_request_body_ref_is_inlined_and_filtered() {
    let snap = ApiCatalog::builtin().snapshot();
    let content: Map<String, Value> = all_patch_types()
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            let schema = json!({ "schema": { "$ref": "#/components/schemas/Body" } });
            (t.as_str().unwrap().to_owned(), schema)
        })
        .collect();
    let body = json!({ "content": content, "required": true });
    let v3 = json!({
        "openapi": "3.0.0", "info": {},
        "paths": {
            "/api/v1/namespaces/{name}": { "patch": {
                "requestBody": { "$ref": "#/components/requestBodies/Shared" }, "responses": {}
            } },
            "/api/v1/namespaces": { "post": {
                "requestBody": { "$ref": "#/components/requestBodies/Shared" }, "responses": {}
            } },
            "/api/v1/namespaces/{name}/status": { "patch": {
                "requestBody": { "$ref": "#/components/requestBodies/a~1b%20c" }, "responses": {}
            } }
        },
        "components": {
            "schemas": { "Body": { "type": "object" } },
            "requestBodies": { "Shared": body, "a/b c": { "$ref": "#/components/requestBodies/Shared" } }
        }
    });
    let p = prune_v3(&snap, &v3);
    let mut want = crate::rest::PATCH_MEDIA_TYPES.to_vec();
    want.sort_unstable();
    for path in [
        "/api/v1/namespaces/{name}",
        "/api/v1/namespaces/{name}/status",
    ] {
        let rb = &p["paths"][path]["patch"]["requestBody"];
        assert!(rb.get("$ref").is_none(), "{path}");
        assert_eq!(rb["required"], true, "{path}");
        let got: Vec<&String> = rb["content"].as_object().unwrap().keys().collect();
        assert_eq!(got, want, "{path}");
    }
    assert_eq!(
        p["paths"]["/api/v1/namespaces"]["post"]["requestBody"],
        json!({ "$ref": "#/components/requestBodies/Shared" })
    );
    let bodies = p["components"]["requestBodies"].as_object().unwrap();
    assert_eq!(bodies["Shared"], body);
    assert!(!bodies.contains_key("a/b c"));
    assert!(p["components"]["schemas"].get("Body").is_some());
    super::gnostic_v3::encode_document(&p).unwrap();
}

/// R3 P2-3: a `$ref` into a replaced definition keeps its pointer
/// suffix (v2 and v3).
#[test]
fn rewritten_refs_keep_pointer_suffix() {
    let gvk = json!([{ "group": "example.com", "kind": "Widget", "version": "v1" }]);
    let spec_ref = |prefix: &str| json!({ "$ref": format!("{prefix}z.Widget/properties/spec") });
    let mut v2 = json!({
        "swagger": "2.0", "info": {},
        "paths": { "/x": { "get": { "responses": { "200": {
            "description": "OK", "schema": spec_ref("#/definitions/")
        } } } } },
        "definitions": {
            "z.Widget": { "type": "object", GVK_EXT: gvk },
            "z.Holder": { "properties": {
                "a": spec_ref("#/definitions/"),
                "b": { "$ref": "#/definitions/z.Widget/properties/a~1b%25" }
            } }
        }
    });
    let new_def = json!({
        "type": "object",
        GVK_EXT: gvk,
        "properties": {
            "spec": { "type": "object" },
            "a/b%": { "type": "string" }
        }
    });
    let extra = json!({ "paths": {}, "definitions": { "com.example.v1.Widget": new_def } });
    merge_v2(&mut v2, &extra, &["com.example.v1.".to_owned()]);
    let want = "#/definitions/com.example.v1.Widget/properties/spec";
    assert_eq!(
        v2["paths"]["/x"]["get"]["responses"]["200"]["schema"]["$ref"],
        want
    );
    assert_eq!(
        v2["definitions"]["z.Holder"]["properties"]["a"]["$ref"],
        want
    );
    assert_eq!(
        v2["definitions"]["z.Holder"]["properties"]["b"]["$ref"],
        "#/definitions/com.example.v1.Widget/properties/a~1b%25"
    );
    assert!(v2["definitions"].get("z.Widget").is_none());
    let mut v3 = json!({
        "openapi": "3.0.0", "info": {},
        "paths": { "/x": { "get": { "responses": { "200": {
            "description": "OK",
            "content": { "application/json": { "schema": spec_ref("#/components/schemas/") } }
        } } } } },
        "components": { "schemas": { "z.Widget": { "type": "object", GVK_EXT: gvk } } }
    });
    let extra =
        json!({ "paths": {}, "components": { "schemas": { "com.example.v1.Widget": new_def } } });
    merge_v3(&mut v3, &extra, &[]);
    assert_eq!(
        v3["paths"]["/x"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/com.example.v1.Widget/properties/spec"
    );
    assert_eq!(
        resolve_pointer(&V2_SECTIONS, "#/definitions/a~1b/properties/x"),
        Some((0, "a/b".to_owned(), "/properties/x".to_owned()))
    );
}

/// R3 P2-4: a bundled schema whose GVK claims move to **different**
/// successors is kept (without the stale claims) for its `$ref`s; one
/// whose claims all move to one successor is still replaced.
#[test]
fn multi_successor_schema_is_kept() {
    let gvk = |v: &str| json!({ "group": "example.com", "kind": "Widget", "version": v });
    let mut doc = json!({
        "swagger": "2.0", "info": {},
        "paths": { "/x": { "get": { "responses": { "200": {
            "description": "OK", "schema": { "$ref": "#/definitions/z.Shared" }
        } } } } },
        "definitions": {
            "z.Shared": { "type": "object", GVK_EXT: [gvk("v1"), gvk("v2")] },
            "z.Holder": { "properties": {
                "s": { "$ref": "#/definitions/z.Shared" },
                "o": { "$ref": "#/definitions/z.OnlyV1" }
            } },
            "z.OnlyV1": { "type": "object", GVK_EXT: [gvk("v1")] }
        }
    });
    let extra = json!({ "paths": {}, "definitions": {
        "com.example.v1.Widget": { "type": "object", GVK_EXT: [gvk("v1")] },
        "com.example.v2.Widget": { "type": "object", GVK_EXT: [gvk("v2")] }
    } });
    merge_v2(&mut doc, &extra, &["com.example.".to_owned()]);
    let defs = doc["definitions"].as_object().unwrap();
    assert_eq!(defs["z.Shared"], json!({ "type": "object" }));
    assert_eq!(
        doc["paths"]["/x"]["get"]["responses"]["200"]["schema"]["$ref"],
        "#/definitions/z.Shared"
    );
    assert_eq!(
        defs["z.Holder"]["properties"]["s"]["$ref"],
        "#/definitions/z.Shared"
    );
    assert!(!defs.contains_key("z.OnlyV1"));
    assert_eq!(
        defs["z.Holder"]["properties"]["o"]["$ref"],
        "#/definitions/com.example.v1.Widget"
    );
    let mut refs = Vec::new();
    collect_refs(&doc, SchemaLoc::V2, RefNode::Doc, &mut refs);
    for r in refs {
        let (_, name) = resolve_ref(&V2_SECTIONS, r).unwrap();
        assert!(defs.contains_key(&name), "dangling {r}");
    }
}

/// R4 P2-1: an 8-hop (and longer) PATCH `requestBody.$ref` chain is
/// still resolved, inlined and filtered; a cyclic chain terminates
/// cleanly without leaking unsupported PATCH media types.
#[test]
fn v3_patch_request_body_long_chain_and_cycle() {
    let snap = ApiCatalog::builtin().snapshot();
    let content: Map<String, Value> = all_patch_types()
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t.as_str().unwrap().to_owned(),
                json!({ "schema": { "$ref": "#/components/schemas/Body" } }),
            )
        })
        .collect();
    let mut request_bodies = Map::new();
    // 8-hop chain: PATCH -> B1 -> B2 -> ... -> B8 (with unsupported SSA).
    for i in 1..8 {
        request_bodies.insert(
            format!("B{i}"),
            json!({ "$ref": format!("#/components/requestBodies/B{}", i + 1) }),
        );
    }
    request_bodies.insert(
        "B8".to_owned(),
        json!({ "content": content, "required": true }),
    );
    // Cycle: C1 -> C2 -> C1, plus self-cycle SelfLoop -> SelfLoop.
    request_bodies.insert(
        "C1".to_owned(),
        json!({ "$ref": "#/components/requestBodies/C2" }),
    );
    request_bodies.insert(
        "C2".to_owned(),
        json!({ "$ref": "#/components/requestBodies/C1" }),
    );
    request_bodies.insert(
        "SelfLoop".to_owned(),
        json!({ "$ref": "#/components/requestBodies/SelfLoop" }),
    );
    let v3 = json!({
        "openapi": "3.0.0", "info": {},
        "paths": {
            "/api/v1/namespaces/{name}": { "patch": {
                "requestBody": { "$ref": "#/components/requestBodies/B1" },
                "responses": {}
            } },
            "/api/v1/namespaces/{name}/status": { "patch": {
                "requestBody": { "$ref": "#/components/requestBodies/C1" },
                "responses": {}
            } },
            "/api/v1/namespaces/{namespace}/pods/{name}": { "patch": {
                "requestBody": { "$ref": "#/components/requestBodies/SelfLoop" },
                "responses": {}
            } }
        },
        "components": {
            "schemas": { "Body": { "type": "object" } },
            "requestBodies": Value::Object(request_bodies)
        }
    });
    let p = prune_v3(&snap, &v3);
    let rb = &p["paths"]["/api/v1/namespaces/{name}"]["patch"]["requestBody"];
    assert!(rb.get("$ref").is_none(), "8-hop chain must be inlined");
    assert_eq!(rb["required"], true);
    let got: Vec<&String> = rb["content"].as_object().unwrap().keys().collect();
    let mut want = crate::rest::PATCH_MEDIA_TYPES.to_vec();
    want.sort_unstable();
    assert_eq!(got, want);
    // Once inlined, B1..B8 are unreferenced and pruned.
    let bodies = p["components"]["requestBodies"].as_object().unwrap();
    for i in 1..=8 {
        assert!(!bodies.contains_key(&format!("B{i}")), "B{i} not pruned");
    }
    // Cycles terminate cleanly without advertising unsupported media types.
    assert_eq!(
        p["paths"]["/api/v1/namespaces/{name}/status"]["patch"]["requestBody"]["$ref"],
        "#/components/requestBodies/C1"
    );
    assert_eq!(
        p["paths"]["/api/v1/namespaces/{namespace}/pods/{name}"]["patch"]["requestBody"]["$ref"],
        "#/components/requestBodies/SelfLoop"
    );
    assert!(p["components"]["schemas"].get("Body").is_some());
    super::gnostic_v3::encode_document(&p).unwrap();
}

/// R4 P2-2 (v2): when a retained `$ref` points into a JSON Pointer suffix
/// of an old bundled schema that does not exist in its successor, preserve
/// the old schema (stripping its stale GVK claim) and leave `$ref`s to it
/// intact instead of rewriting them to a dangling pointer.
#[test]
fn schema_replacement_preserves_old_when_pointer_suffix_missing_v2() {
    let gvk = |k: &str| json!([{ "group": "example.com", "kind": k, "version": "v1" }]);
    let mut v2 = json!({
        "swagger": "2.0", "info": {},
        "paths": {
            "/x": { "get": { "responses": { "200": {
                "description": "OK",
                "schema": { "$ref": "#/definitions/z.Widget/properties/legacy" }
            } } } },
            "/y": { "get": { "responses": { "200": {
                "description": "OK",
                "schema": { "$ref": "#/definitions/z.Good/allOf/0" }
            } } } }
        },
        "definitions": {
            "z.Widget": {
                "type": "object",
                GVK_EXT: gvk("Widget"),
                "properties": {
                    "legacy": { "$ref": "#/definitions/z.Inner/properties/old~1field~01" }
                }
            },
            "z.Inner": {
                "type": "object",
                GVK_EXT: gvk("Inner"),
                "properties": { "old/field~1": { "type": "string" } }
            },
            "z.Good": {
                "type": "object",
                GVK_EXT: gvk("Good"),
                "allOf": [{ "type": "object" }]
            }
        }
    });
    let extra_v2 = json!({
        "paths": {},
        "definitions": {
            "com.example.v1.Widget": {
                "type": "object",
                GVK_EXT: gvk("Widget"),
                "properties": { "spec": { "type": "object" } }
            },
            "com.example.v1.Inner": {
                "type": "object",
                GVK_EXT: gvk("Inner"),
                "properties": { "current": { "type": "string" } }
            },
            "com.example.v1.Good": {
                "type": "object",
                GVK_EXT: gvk("Good"),
                "allOf": [{ "type": "object" }]
            }
        }
    });
    merge_v2(&mut v2, &extra_v2, &["com.example.v1.".to_owned()]);
    let defs = v2["definitions"].as_object().unwrap();
    // z.Widget preserved without stale GVK claim; ref stays intact.
    assert!(defs.contains_key("z.Widget"));
    assert!(defs["z.Widget"].get(GVK_EXT).is_none());
    assert_eq!(
        v2["paths"]["/x"]["get"]["responses"]["200"]["schema"]["$ref"],
        "#/definitions/z.Widget/properties/legacy"
    );
    // z.Inner transitively pinned by preserved z.Widget's suffix ref.
    assert!(defs.contains_key("z.Inner"));
    assert!(defs["z.Inner"].get(GVK_EXT).is_none());
    // z.Good's suffix `/allOf/0` exists in successor -> replaced cleanly.
    assert!(!defs.contains_key("z.Good"));
    assert_eq!(
        v2["paths"]["/y"]["get"]["responses"]["200"]["schema"]["$ref"],
        "#/definitions/com.example.v1.Good/allOf/0"
    );
    // Every GVK has exactly one claimant: the regenerated schema.
    for (kind, want) in [
        ("Widget", "com.example.v1.Widget"),
        ("Inner", "com.example.v1.Inner"),
        ("Good", "com.example.v1.Good"),
    ] {
        let claimants: Vec<&String> = defs
            .iter()
            .filter(|(_, d)| {
                d[GVK_EXT].as_array().is_some_and(|l| {
                    l.iter()
                        .any(|e| gvk_of(e) == ("example.com".into(), "v1".into(), kind.into()))
                })
            })
            .map(|(n, _)| n)
            .collect();
        assert_eq!(claimants, [want], "{kind}");
    }
    // Every `$ref` resolves including its JSON Pointer suffix!
    assert_all_refs_resolve(&v2, SchemaLoc::V2);
}

/// R4 P2-2 (v3): same preservation guarantee for OpenAPI 3.0
/// `components.schemas` plus RFC 6901 array index validation.
#[test]
fn schema_replacement_preserves_old_when_pointer_suffix_missing_v3() {
    let gvk = json!([{ "group": "example.com", "kind": "Widget", "version": "v1" }]);
    let mut v3 = json!({
        "openapi": "3.0.0", "info": {},
        "paths": {
            "/x": { "get": { "responses": { "200": {
                "description": "OK",
                "content": { "application/json": {
                    "schema": { "$ref": "#/components/schemas/z.Widget/properties/legacy" }
                } }
            } } } }
        },
        "components": {
            "schemas": {
                "z.Widget": {
                    "type": "object",
                    GVK_EXT: gvk,
                    "properties": { "legacy": { "type": "string" } }
                }
            }
        }
    });
    let extra_v3 = json!({
        "paths": {},
        "components": {
            "schemas": {
                "com.example.v1.Widget": {
                    "type": "object",
                    GVK_EXT: gvk,
                    "properties": { "spec": { "type": "object" } }
                }
            }
        }
    });
    merge_v3(&mut v3, &extra_v3, &[]);
    let schemas = v3["components"]["schemas"].as_object().unwrap();
    assert!(schemas.contains_key("z.Widget"));
    assert!(schemas["z.Widget"].get(GVK_EXT).is_none());
    assert_eq!(schemas["com.example.v1.Widget"][GVK_EXT], gvk);
    assert_eq!(
        v3["paths"]["/x"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/z.Widget/properties/legacy"
    );
    // RFC 6901 array index grammar: leading zeros are invalid indices.
    assert!(resolve_json_pointer(&json!([10, 20]), "/0").is_some());
    assert!(resolve_json_pointer(&json!([10, 20]), "/01").is_none());
    assert!(resolve_json_pointer(&json!([10, 20]), "/2").is_none());
}

fn assert_all_refs_resolve(doc: &Value, loc: SchemaLoc) {
    let mut refs = Vec::new();
    collect_refs(doc, loc, RefNode::Doc, &mut refs);
    let sections = loc.sections();
    let container = match loc {
        SchemaLoc::V2 => doc.as_object().unwrap(),
        SchemaLoc::V3 => doc["components"].as_object().unwrap(),
    };
    for (sec_idx, name, suffix, node) in collect_non_native_targets(doc, loc, None) {
        if let Some(comp) = lookup_component(container, loc, sec_idx, &name) {
            if let Some(sub) = resolve_json_pointer(comp, &suffix) {
                collect_refs(sub, loc, node, &mut refs);
            }
        }
    }
    assert!(!refs.is_empty());
    for r in refs {
        let (idx, name, suffix) =
            resolve_pointer(sections, r).unwrap_or_else(|| panic!("unrecognized ref {r}"));
        let section_key = sections[idx].1;
        let target = container
            .get(section_key)
            .and_then(Value::as_object)
            .and_then(|m| m.get(&name))
            .unwrap_or_else(|| panic!("dangling {r}"));
        assert!(
            resolve_json_pointer(target, &suffix).is_some(),
            "dangling suffix {r}"
        );
    }
}

fn gvk_claimants<'a>(
    defs: &'a Map<String, Value>,
    group: &str,
    version: &str,
    kind: &str,
) -> Vec<&'a String> {
    let want = (group.to_owned(), version.to_owned(), kind.to_owned());
    defs.iter()
        .filter(|(_, d)| {
            d[GVK_EXT]
                .as_array()
                .is_some_and(|l| l.iter().any(|e| gvk_of(e) == want))
        })
        .map(|(n, _)| n)
        .collect()
}

/// R5 P2-2 (v2): regenerating a schema under the **same name** (owned
/// prefix overwrite) must not break retained nested `$ref` pointer
/// suffixes; the displaced schema is preserved under a fallback key
/// without `x-kubernetes-group-version-kind`, transitive broken refs
/// inside it are also preserved, and non-broken `$ref`s keep pointing at
/// the regenerated schema.
#[test]
fn same_name_schema_regeneration_preserves_broken_suffix_v2() {
    let gvk = |k: &str| json!([{ "group": "example.com", "kind": k, "version": "v1" }]);
    let mut v2 = json!({
        "swagger": "2.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/apis/other.io/v1/legacy": { "get": { "responses": { "200": {
                "description": "OK",
                "schema": { "$ref": "#/definitions/com.example.v1.Widget/properties/legacy" }
            } } } },
            "/apis/other.io/v1/valid-suffix": { "get": { "responses": { "200": {
                "description": "OK",
                "schema": { "$ref": "#/definitions/com.example.v1.Widget/properties/spec" }
            } } } },
            "/apis/other.io/v1/bare": { "get": { "responses": { "200": {
                "description": "OK",
                "schema": { "$ref": "#/definitions/com.example.v1.Widget" }
            } } } }
        },
        "definitions": {
            "com.example.v1.Widget": {
                "type": "object", GVK_EXT: gvk("Widget"),
                "properties": {
                    "spec": { "type": "object" },
                    "legacy": { "$ref": "#/definitions/com.example.v1.Inner/properties/old~1field~01" }
                }
            },
            "com.example.v1.Inner": {
                "type": "object", GVK_EXT: gvk("Inner"),
                "properties": { "old/field~1": { "$ref": "#/definitions/z.Dep/properties/deprecated" } }
            },
            "z.Dep": {
                "type": "object", GVK_EXT: gvk("Dep"),
                "properties": { "deprecated": { "type": "string" } }
            },
            "other.Holder": {
                "type": "object",
                "properties": {
                    "$ref": { "$ref": "#/definitions/com.example.v1.Widget/properties/legacy" },
                    "old": { "$ref": "#/definitions/com.example.v1.Widget/properties/legacy" },
                    "cur": { "$ref": "#/definitions/com.example.v1.Widget/properties/spec" }
                }
            }
        }
    });
    let extra = json!({
        "paths": {},
        "definitions": {
            "com.example.v1.Widget": {
                "type": "object", GVK_EXT: gvk("Widget"),
                "properties": { "spec": { "type": "object", "description": "regenerated" } }
            },
            "com.example.v1.Inner": {
                "type": "object", GVK_EXT: gvk("Inner"),
                "properties": { "current": { "type": "string" } }
            },
            "com.example.v1.Dep": {
                "type": "object", GVK_EXT: gvk("Dep"),
                "properties": { "modern": { "type": "string" } }
            }
        }
    });
    merge_v2(&mut v2, &extra, &["com.example.v1.".to_owned()]);
    let defs = v2["definitions"].as_object().unwrap();

    // (a) Regenerated Widget has the new GVK and new schema without `legacy`.
    assert_eq!(defs["com.example.v1.Widget"][GVK_EXT], gvk("Widget"));
    assert_eq!(
        defs["com.example.v1.Widget"]["properties"]["spec"]["description"],
        "regenerated"
    );
    assert!(
        defs["com.example.v1.Widget"]["properties"]
            .get("legacy")
            .is_none()
    );

    // (b) Retained broken-suffix refs repoint to fallback and resolve cleanly;
    //     non-broken refs (valid suffix + bare) still point to regenerated Widget.
    assert_eq!(
        v2["paths"]["/apis/other.io/v1/legacy"]["get"]["responses"]["200"]["schema"]["$ref"],
        "#/definitions/com.example.v1.Widget__legacy/properties/legacy"
    );
    assert_eq!(
        v2["definitions"]["other.Holder"]["properties"]["$ref"]["$ref"],
        "#/definitions/com.example.v1.Widget__legacy/properties/legacy"
    );
    assert_eq!(
        defs["other.Holder"]["properties"]["old"]["$ref"],
        "#/definitions/com.example.v1.Widget__legacy/properties/legacy"
    );
    assert_eq!(
        v2["paths"]["/apis/other.io/v1/valid-suffix"]["get"]["responses"]["200"]["schema"]["$ref"],
        "#/definitions/com.example.v1.Widget/properties/spec"
    );
    assert_eq!(
        defs["other.Holder"]["properties"]["cur"]["$ref"],
        "#/definitions/com.example.v1.Widget/properties/spec"
    );
    assert_eq!(
        v2["paths"]["/apis/other.io/v1/bare"]["get"]["responses"]["200"]["schema"]["$ref"],
        "#/definitions/com.example.v1.Widget"
    );

    // (c) Preserved fallback schemas (and pinned z.Dep) carry NO GVK claims.
    for preserved in [
        "com.example.v1.Widget__legacy",
        "com.example.v1.Inner__legacy",
        "z.Dep",
    ] {
        assert!(defs.contains_key(preserved), "missing {preserved}");
        assert!(
            defs[preserved].get(GVK_EXT).is_none(),
            "{preserved} must not claim GVK"
        );
    }
    for (kind, want) in [
        ("Widget", "com.example.v1.Widget"),
        ("Inner", "com.example.v1.Inner"),
        ("Dep", "com.example.v1.Dep"),
    ] {
        assert_eq!(
            gvk_claimants(defs, "example.com", "v1", kind),
            [want],
            "{kind}"
        );
    }
    assert_all_refs_resolve(&v2, SchemaLoc::V2);
    super::gnostic::encode_document(&v2).unwrap();
}

/// R5 P2-2 (v3): same-name `components.schemas` regeneration preserves
/// broken retained `$ref` pointer suffixes (including collision-free
/// fallback naming when `<K>__legacy` already exists).
#[test]
fn same_name_schema_regeneration_preserves_broken_suffix_v3() {
    let gvk = json!([{ "group": "example.com", "kind": "Widget", "version": "v1" }]);
    let mut v3 = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/apis/other.io/v1/legacy": { "get": { "responses": { "200": {
                "description": "OK",
                "content": { "application/json": {
                    "schema": { "$ref": "#/components/schemas/com.example.v1.Widget/properties/legacy" }
                } }
            } } } },
            "/apis/other.io/v1/spec": { "get": { "responses": { "200": {
                "description": "OK",
                "content": { "application/json": {
                    "schema": { "$ref": "#/components/schemas/com.example.v1.Widget/properties/spec" }
                } }
            } } } },
            "/apis/other.io/v1/bare": { "get": { "responses": { "200": {
                "description": "OK",
                "content": { "application/json": {
                    "schema": { "$ref": "#/components/schemas/com.example.v1.Widget" }
                } }
            } } } }
        },
        "components": {
            "requestBodies": {
                "LegacyBody": {
                    "content": { "application/json": {
                        "schema": { "$ref": "#/components/schemas/com.example.v1.Widget/properties/legacy" }
                    } }
                }
            },
            "schemas": {
                "com.example.v1.Widget": {
                    "type": "object", GVK_EXT: gvk,
                    "properties": {
                        "spec": { "type": "object" },
                        "legacy": { "type": "string", "description": "kept-legacy" }
                    }
                },
                // Pre-existing colliding key forces deterministic `__legacy_2`.
                "com.example.v1.Widget__legacy": { "type": "string" },
                "other.Holder": {
                    "type": "object",
                    "properties": {
                        "$ref": { "$ref": "#/components/schemas/com.example.v1.Widget/properties/legacy" }
                    }
                }
            }
        }
    });
    let extra = json!({
        "paths": {},
        "components": {
            "schemas": {
                "com.example.v1.Widget": {
                    "type": "object", GVK_EXT: gvk,
                    "properties": { "spec": { "type": "object", "description": "regenerated-v3" } }
                }
            }
        }
    });
    merge_v3(&mut v3, &extra, &["com.example.v1.".to_owned()]);
    let schemas = v3["components"]["schemas"].as_object().unwrap();

    // (a) Regenerated schema has the new GVK and omits `legacy`.
    assert_eq!(schemas["com.example.v1.Widget"][GVK_EXT], gvk);
    assert_eq!(
        schemas["com.example.v1.Widget"]["properties"]["spec"]["description"],
        "regenerated-v3"
    );
    assert!(
        schemas["com.example.v1.Widget"]["properties"]
            .get("legacy")
            .is_none()
    );
    assert_eq!(
        schemas["com.example.v1.Widget__legacy"],
        json!({ "type": "string" })
    );

    // (b) Retained broken-suffix refs resolve cleanly via `__legacy_2`;
    //     valid suffix and bare refs stay on regenerated `com.example.v1.Widget`.
    let want_fallback = "#/components/schemas/com.example.v1.Widget__legacy_2/properties/legacy";
    assert_eq!(
        v3["paths"]["/apis/other.io/v1/legacy"]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["$ref"],
        want_fallback
    );
    assert_eq!(
        v3["components"]["requestBodies"]["LegacyBody"]["content"]["application/json"]["schema"]["$ref"],
        want_fallback
    );
    assert_eq!(
        v3["components"]["schemas"]["other.Holder"]["properties"]["$ref"]["$ref"],
        want_fallback
    );
    assert_eq!(
        v3["paths"]["/apis/other.io/v1/spec"]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["$ref"],
        "#/components/schemas/com.example.v1.Widget/properties/spec"
    );
    assert_eq!(
        v3["paths"]["/apis/other.io/v1/bare"]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["$ref"],
        "#/components/schemas/com.example.v1.Widget"
    );

    // (c) Preserved fallback has NO GVK claim and contains the `legacy` subschema.
    let fb = &schemas["com.example.v1.Widget__legacy_2"];
    assert!(fb.get(GVK_EXT).is_none());
    assert_eq!(
        resolve_json_pointer(fb, "/properties/legacy").unwrap()["description"],
        "kept-legacy"
    );
    assert_eq!(
        gvk_claimants(schemas, "example.com", "v1", "Widget"),
        ["com.example.v1.Widget"]
    );
    assert_all_refs_resolve(&v3, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&v3).unwrap();
}

/// R6 P2-1: a schema property literally named `"$ref"` (and any non-string
/// `"$ref"` value) MUST be recursed into by collector, rewriter, pruner,
/// and `assert_all_refs_resolve` — even when it is the **only** reference
/// keeping a displaced schema or pruned definition alive.
#[test]
fn dollar_ref_property_name_is_collected_rewritten_and_kept() {
    let gvk = json!([{ "group": "example.com", "kind": "Widget", "version": "v1" }]);
    // (1) v2: `other.Holder.properties["$ref"]` is the ONLY reference to
    //     `com.example.v1.Widget/properties/legacy` — proves the collector
    //     itself recurses into `properties["$ref"]` to trigger fallback
    //     preservation, and the rewriter repoints it.
    let mut v2 = json!({
        "swagger": "2.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{namespace}/pods": { "get": { "responses": { "200": {
                "description": "OK",
                "schema": { "$ref": "#/definitions/other.Holder" }
            } } } }
        },
        "definitions": {
            "com.example.v1.Widget": {
                "type": "object", GVK_EXT: gvk,
                "properties": {
                    "spec": { "type": "object" },
                    "legacy": { "type": "string" }
                }
            },
            "other.Holder": {
                "type": "object",
                "properties": {
                    "$ref": { "$ref": "#/definitions/com.example.v1.Widget/properties/legacy" }
                }
            }
        }
    });
    let extra_v2 = json!({
        "paths": {},
        "definitions": {
            "com.example.v1.Widget": {
                "type": "object", GVK_EXT: gvk,
                "properties": { "spec": { "type": "object" } }
            }
        }
    });
    merge_v2(&mut v2, &extra_v2, &["com.example.v1.".to_owned()]);
    assert_eq!(
        v2["definitions"]["other.Holder"]["properties"]["$ref"]["$ref"],
        "#/definitions/com.example.v1.Widget__legacy/properties/legacy"
    );
    assert!(
        v2["definitions"]
            .get("com.example.v1.Widget__legacy")
            .is_some()
    );
    assert_all_refs_resolve(&v2, SchemaLoc::V2);
    // Pruning must also follow `properties["$ref"]` and retain the fallback.
    let snap = ApiCatalog::builtin().snapshot();
    let pruned_v2 = prune_v2(&snap, &v2);
    assert!(
        pruned_v2["definitions"]
            .get("com.example.v1.Widget__legacy")
            .is_some()
    );
    assert_all_refs_resolve(&pruned_v2, SchemaLoc::V2);
    super::gnostic::encode_document(&pruned_v2).unwrap();

    // (2) Non-string `$ref` directly on a Schema object is also recursed
    //     into rather than skipped.
    let mut non_string_ref = json!({
        "swagger": "2.0", "info": {},
        "paths": {},
        "definitions": {
            "Weird": {
                "$ref": { "$ref": "#/definitions/z.Widget" }
            }
        }
    });
    let mut refs = Vec::new();
    collect_refs(&non_string_ref, SchemaLoc::V2, RefNode::Doc, &mut refs);
    assert_eq!(refs, ["#/definitions/z.Widget"]);
    let renamed = BTreeMap::from([("z.Widget".to_owned(), "com.example.v1.Widget".to_owned())]);
    rewrite_refs(&mut non_string_ref, SchemaLoc::V2, &renamed);
    assert_eq!(
        non_string_ref["definitions"]["Weird"]["$ref"]["$ref"],
        "#/definitions/com.example.v1.Widget"
    );
}

/// R6 P2-2 (v2): literal payload subtrees (`Response.examples`, Schema
/// `example`/`default`/`enum`/`const`) are NEVER collected or rewritten,
/// while adjacent real `$ref`s (including `responses["default"]` and
/// `properties["example" | "default" | "$ref"]`) ARE rewritten cleanly.
#[test]
fn literal_payloads_never_mutated_v2() {
    let gvk = |k: &str| json!([{ "group": "example.com", "kind": k, "version": "v1" }]);
    let literal_legacy = "#/definitions/com.example.v1.Widget/properties/legacy";
    let literal_unused = "#/definitions/com.example.v1.Unused/properties/gone";
    let mut v2 = json!({
        "swagger": "2.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/apis/other.io/v1/widgets": { "get": { "responses": {
                "200": {
                    "description": "OK",
                    "examples": {
                        "application/json": { "$ref": literal_legacy }
                    },
                    "schema": { "$ref": literal_legacy }
                },
                // `default` inside `responses` is a Response Object, NOT a literal default!
                "default": {
                    "description": "err",
                    "examples": {
                        "application/json": { "$ref": literal_unused }
                    },
                    "schema": { "$ref": literal_legacy }
                }
            } } }
        },
        "definitions": {
            "com.example.v1.Widget": {
                "type": "object", GVK_EXT: gvk("Widget"),
                "properties": {
                    "spec": { "type": "object" },
                    "legacy": { "type": "string" }
                }
            },
            // Only mentioned inside literal `examples` -> must NOT get a fallback!
            "com.example.v1.Unused": {
                "type": "object", GVK_EXT: gvk("Unused"),
                "properties": {
                    "spec": { "type": "object" },
                    "gone": { "type": "string" }
                }
            },
            "other.WithLiterals": {
                "type": "object",
                "example": { "$ref": literal_legacy },
                "default": { "$ref": literal_legacy },
                "enum": [{ "$ref": literal_legacy }],
                "const": { "$ref": literal_legacy },
                "properties": {
                    "example": { "$ref": literal_legacy },
                    "default": { "$ref": literal_legacy },
                    "$ref": { "$ref": literal_legacy }
                }
            }
        }
    });
    let extra = json!({
        "paths": {},
        "definitions": {
            "com.example.v1.Widget": {
                "type": "object", GVK_EXT: gvk("Widget"),
                "properties": { "spec": { "type": "object", "description": "regenerated" } }
            },
            "com.example.v1.Unused": {
                "type": "object", GVK_EXT: gvk("Unused"),
                "properties": { "spec": { "type": "object" } }
            }
        }
    });
    merge_v2(&mut v2, &extra, &["com.example.v1.".to_owned()]);
    let want_fallback = "#/definitions/com.example.v1.Widget__legacy/properties/legacy";

    // Response `examples` stay byte-for-byte identical; adjacent `schema.$ref` rewrites.
    let r200 = &v2["paths"]["/apis/other.io/v1/widgets"]["get"]["responses"]["200"];
    assert_eq!(
        r200["examples"],
        json!({ "application/json": { "$ref": literal_legacy } })
    );
    assert_eq!(r200["schema"]["$ref"], want_fallback);

    // `responses["default"]` IS a Response Object: its `schema.$ref` rewrites,
    // while its `examples` stays untouched and does NOT preserve `Unused__legacy`.
    let rdef = &v2["paths"]["/apis/other.io/v1/widgets"]["get"]["responses"]["default"];
    assert_eq!(
        rdef["examples"],
        json!({ "application/json": { "$ref": literal_unused } })
    );
    assert_eq!(rdef["schema"]["$ref"], want_fallback);
    assert!(
        v2["definitions"]
            .get("com.example.v1.Unused__legacy")
            .is_none()
    );

    // Schema literal fields stay byte-for-byte identical; user properties named
    // `example` / `default` / `$ref` under `properties` DO rewrite!
    let holder = &v2["definitions"]["other.WithLiterals"];
    assert_eq!(holder["example"], json!({ "$ref": literal_legacy }));
    assert_eq!(holder["default"], json!({ "$ref": literal_legacy }));
    assert_eq!(holder["enum"], json!([{ "$ref": literal_legacy }]));
    assert_eq!(holder["const"], json!({ "$ref": literal_legacy }));
    assert_eq!(holder["properties"]["example"]["$ref"], want_fallback);
    assert_eq!(holder["properties"]["default"]["$ref"], want_fallback);
    assert_eq!(holder["properties"]["$ref"]["$ref"], want_fallback);

    assert_all_refs_resolve(&v2, SchemaLoc::V2);
    super::gnostic::encode_document(&v2).unwrap();
}

/// R6 P2-2 (v3): MediaType `example`, Example `value`, and Schema literal
/// fields (`example`/`default`/`enum`/`const`) stay byte-for-byte
/// identical while adjacent `schema.$ref`, Example Object `$ref`,
/// `responses["default"]`, and `properties["example" | "default" | "$ref"]`
/// are collected and rewritten cleanly.
#[test]
fn literal_payloads_never_mutated_v3() {
    let gvk = json!([{ "group": "example.com", "kind": "Widget", "version": "v1" }]);
    let literal_legacy = "#/components/schemas/com.example.v1.Widget/properties/legacy";
    let mut v3 = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{namespace}/pods": { "get": { "responses": {
                "200": {
                    "description": "OK",
                    "content": { "application/json": {
                        "example": { "$ref": literal_legacy },
                        "examples": {
                            "sample": {
                                "summary": "literal payload",
                                "value": { "$ref": literal_legacy }
                            },
                            "shared": { "$ref": "#/components/examples/SharedExample" }
                        },
                        "schema": { "$ref": literal_legacy }
                    } }
                },
                "default": {
                    "description": "err",
                    "content": { "application/json": {
                        "schema": { "$ref": literal_legacy }
                    } }
                }
            } } }
        },
        "components": {
            "examples": {
                "SharedExample": {
                    "summary": "shared",
                    "value": { "$ref": literal_legacy }
                }
            },
            "schemas": {
                "com.example.v1.Widget": {
                    "type": "object", GVK_EXT: gvk,
                    "properties": {
                        "spec": { "type": "object" },
                        "legacy": { "type": "string" }
                    }
                },
                "other.Holder": {
                    "type": "object",
                    "example": { "$ref": literal_legacy },
                    "default": { "$ref": literal_legacy },
                    "enum": [{ "$ref": literal_legacy }],
                    "const": { "$ref": literal_legacy },
                    "properties": {
                        "example": { "$ref": literal_legacy },
                        "default": { "$ref": literal_legacy },
                        "value": { "$ref": literal_legacy },
                        "$ref": { "$ref": literal_legacy }
                    }
                }
            }
        }
    });
    let extra = json!({
        "paths": {},
        "components": {
            "schemas": {
                "com.example.v1.Widget": {
                    "type": "object", GVK_EXT: gvk,
                    "properties": { "spec": { "type": "object", "description": "regenerated" } }
                }
            }
        }
    });
    merge_v3(&mut v3, &extra, &["com.example.v1.".to_owned()]);
    let want_fallback = "#/components/schemas/com.example.v1.Widget__legacy/properties/legacy";

    let mt = &v3["paths"]["/api/v1/namespaces/{namespace}/pods"]["get"]["responses"]["200"]["content"]
        ["application/json"];
    assert_eq!(mt["example"], json!({ "$ref": literal_legacy }));
    assert_eq!(
        mt["examples"]["sample"]["value"],
        json!({ "$ref": literal_legacy })
    );
    assert_eq!(
        mt["examples"]["shared"]["$ref"],
        "#/components/examples/SharedExample"
    );
    assert_eq!(mt["schema"]["$ref"], want_fallback);
    assert_eq!(
        v3["components"]["examples"]["SharedExample"]["value"],
        json!({ "$ref": literal_legacy })
    );
    assert_eq!(
        v3["paths"]["/api/v1/namespaces/{namespace}/pods"]["get"]["responses"]["default"]["content"]
            ["application/json"]["schema"]["$ref"],
        want_fallback
    );

    let holder = &v3["components"]["schemas"]["other.Holder"];
    assert_eq!(holder["example"], json!({ "$ref": literal_legacy }));
    assert_eq!(holder["default"], json!({ "$ref": literal_legacy }));
    assert_eq!(holder["enum"], json!([{ "$ref": literal_legacy }]));
    assert_eq!(holder["const"], json!({ "$ref": literal_legacy }));
    assert_eq!(holder["properties"]["example"]["$ref"], want_fallback);
    assert_eq!(holder["properties"]["default"]["$ref"], want_fallback);
    assert_eq!(holder["properties"]["value"]["$ref"], want_fallback);
    assert_eq!(holder["properties"]["$ref"]["$ref"], want_fallback);

    assert_all_refs_resolve(&v3, SchemaLoc::V3);
    // Pruning keeps `#/components/examples/SharedExample` via Example Object `$ref`
    // while keeping its literal `value` untouched.
    let snap = ApiCatalog::builtin().snapshot();
    let pruned = prune_v3(&snap, &v3);
    assert!(
        pruned["components"]["examples"]
            .get("SharedExample")
            .is_some()
    );
    assert_eq!(
        pruned["components"]["examples"]["SharedExample"]["value"],
        json!({ "$ref": literal_legacy })
    );
    assert_all_refs_resolve(&pruned, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&pruned).unwrap();
}

/// R7 P2-1 (pruning): pruning must walk pointer-suffix `$ref` targets
/// under the referencing site's `RefNode` kind (e.g. a Schema `$ref`
/// pointing at `#/components/examples/Stored/value`), keeping transitive
/// schema targets while leaving adjacent literal `Example.value` payloads
/// untouched and terminating cleanly on pointer-suffix cycles.
#[test]
fn pointer_suffix_ref_prunes_target_under_caller_node_kind() {
    let snap = ApiCatalog::builtin().snapshot();
    let literal_bogus = "#/components/schemas/Bogus";

    let v3_prune = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{namespace}/pods": { "get": { "responses": {
                "200": {
                    "description": "OK",
                    "content": { "application/json": {
                        "schema": { "$ref": "#/components/examples/Stored/value" },
                        "examples": {
                            "plain": { "$ref": "#/components/examples/NormalEx" }
                        }
                    } }
                },
                "202": {
                    "description": "Cycle check",
                    "content": { "application/json": {
                        "schema": { "$ref": "#/components/examples/CycleA/value" }
                    } }
                }
            } } }
        },
        "components": {
            "examples": {
                "Stored": {
                    "value": {
                        "type": "array",
                        "items": { "$ref": "#/components/schemas/Leaf" }
                    }
                },
                // Referenced as a normal Example -> literal `value` must NOT pull in `Bogus`.
                "NormalEx": {
                    "summary": "literal example",
                    "value": { "$ref": literal_bogus }
                },
                // Completely unreferenced Example -> dropped along with `Bogus`.
                "UnusedEx": {
                    "value": { "$ref": literal_bogus }
                },
                // Mutual cycle through `/value` pointer suffixes must terminate.
                "CycleA": {
                    "value": { "$ref": "#/components/examples/CycleB/value" }
                },
                "CycleB": {
                    "value": { "$ref": "#/components/examples/CycleA/value" }
                }
            },
            "schemas": {
                "Leaf": { "type": "string" },
                "Bogus": { "type": "string" }
            }
        }
    });
    let pruned = prune_v3(&snap, &v3_prune);
    let examples = pruned["components"]["examples"].as_object().unwrap();
    let schemas = pruned["components"]["schemas"].as_object().unwrap();
    assert!(examples.contains_key("Stored"), "Stored must be kept");
    assert!(schemas.contains_key("Leaf"), "Leaf must be kept");
    assert!(examples.contains_key("NormalEx"));
    assert_eq!(
        examples["NormalEx"]["value"],
        json!({ "$ref": literal_bogus })
    );
    assert!(!examples.contains_key("UnusedEx"));
    assert!(
        !schemas.contains_key("Bogus"),
        "literal Example.value must not pull in Bogus"
    );
    assert!(examples.contains_key("CycleA") && examples.contains_key("CycleB"));
    assert_all_refs_resolve(&pruned, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&pruned).unwrap();
}

/// R7 P2-1 (merge): cross-section pointer-suffix `$ref`s into
/// `Example.value` trigger fallback preservation and stale-GVK rewrites
/// for the actively referenced target while leaving unreferenced literal
/// `Example.value` payloads byte-for-byte untouched.
#[test]
fn pointer_suffix_ref_rewrites_target_on_merge_without_mutating_literals() {
    let gvk = |k: &str| json!([{ "group": "example.com", "kind": k, "version": "v1" }]);
    let literal_legacy = "#/components/schemas/acme.Widget/properties/legacy";
    let mut v3_merge = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{namespace}/pods": { "get": { "responses": {
                "200": {
                    "description": "OK",
                    "content": { "application/json": {
                        "schema": { "$ref": "#/components/examples/Stored/value" }
                    } }
                }
            } } }
        },
        "components": {
            "examples": {
                "Stored": {
                    "value": {
                        "type": "object",
                        "properties": {
                            "legacy": { "$ref": literal_legacy },
                            "renamed": { "$ref": "#/components/schemas/z.Gadget" }
                        }
                    }
                },
                "LiteralEx": {
                    "value": {
                        "legacy": { "$ref": literal_legacy },
                        "renamed": { "$ref": "#/components/schemas/z.Gadget" }
                    }
                }
            },
            "schemas": {
                "acme.Widget": {
                    "type": "object", GVK_EXT: gvk("Widget"),
                    "properties": {
                        "spec": { "type": "object" },
                        "legacy": { "type": "string" }
                    }
                },
                "z.Gadget": {
                    "type": "object", GVK_EXT: gvk("Gadget")
                }
            }
        }
    });
    let extra = json!({
        "paths": {},
        "components": {
            "schemas": {
                "acme.Widget": {
                    "type": "object", GVK_EXT: gvk("Widget"),
                    "properties": { "spec": { "type": "object", "description": "new" } }
                },
                "com.example.v1.Gadget": {
                    "type": "object", GVK_EXT: gvk("Gadget")
                }
            }
        }
    });
    merge_v3(&mut v3_merge, &extra, &["acme.".to_owned()]);
    assert_eq!(
        v3_merge["components"]["examples"]["Stored"]["value"]["properties"]["legacy"]["$ref"],
        "#/components/schemas/acme.Widget__legacy/properties/legacy"
    );
    assert_eq!(
        v3_merge["components"]["examples"]["Stored"]["value"]["properties"]["renamed"]["$ref"],
        "#/components/schemas/com.example.v1.Gadget"
    );
    // Unreferenced literal Example.value MUST remain byte-for-byte untouched.
    assert_eq!(
        v3_merge["components"]["examples"]["LiteralEx"]["value"],
        json!({
            "legacy": { "$ref": literal_legacy },
            "renamed": { "$ref": "#/components/schemas/z.Gadget" }
        })
    );
    assert!(
        v3_merge["components"]["schemas"]
            .get("acme.Widget__legacy")
            .is_some()
    );
    assert!(v3_merge["components"]["schemas"].get("z.Gadget").is_none());
    assert_all_refs_resolve(&v3_merge, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&v3_merge).unwrap();
}

/// R7 P2-2: OpenAPI 3.0 `components.securitySchemes` Reference Objects
/// (`{ "$ref": "..." }`) are traversed by fallback preservation, `$ref`
/// rewriting, and pruning, while non-reference security schemes stay
/// untouched.
#[test]
fn security_schemes_ref_preserves_displaced_fallback_and_prunes_cleanly() {
    let gvk = json!([{ "group": "acme.io", "kind": "Config", "version": "v1" }]);
    let mut v3 = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{namespace}/pods": { "get": { "responses": {
                "200": { "description": "OK" }
            } } }
        },
        "components": {
            "securitySchemes": {
                // Sole reference to `acme.Config/x-auth`!
                "Auth": { "$ref": "#/components/schemas/acme.Config/x-auth" },
                "BearerToken": { "type": "http", "scheme": "bearer" }
            },
            "schemas": {
                "acme.Config": {
                    "type": "object",
                    GVK_EXT: gvk,
                    "properties": { "name": { "type": "string" } },
                    "x-auth": { "type": "http", "scheme": "bearer" }
                }
            }
        }
    });
    let extra = json!({
        "paths": {},
        "components": {
            "schemas": {
                "acme.Config": {
                    "type": "object",
                    GVK_EXT: gvk,
                    "properties": { "name": { "type": "string", "description": "replaced" } }
                }
            }
        }
    });
    merge_v3(&mut v3, &extra, &["acme.".to_owned()]);
    let schemas = v3["components"]["schemas"].as_object().unwrap();
    assert!(
        schemas.contains_key("acme.Config__legacy"),
        "displaced fallback must be preserved for securitySchemes.Auth"
    );
    assert!(schemas["acme.Config__legacy"].get(GVK_EXT).is_none());
    assert_eq!(
        v3["components"]["securitySchemes"]["Auth"]["$ref"],
        "#/components/schemas/acme.Config__legacy/x-auth"
    );
    assert_eq!(
        v3["components"]["securitySchemes"]["BearerToken"],
        json!({ "type": "http", "scheme": "bearer" })
    );
    assert_eq!(
        gvk_claimants(schemas, "acme.io", "v1", "Config"),
        ["acme.Config"]
    );
    assert_all_refs_resolve(&v3, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&v3).unwrap();

    // Pruning must keep `securitySchemes.Auth`, `BearerToken`, and the
    // fallback schema referenced solely by `securitySchemes.Auth`.
    let snap = ApiCatalog::builtin().snapshot();
    let pruned = prune_v3(&snap, &v3);
    assert_eq!(
        pruned["components"]["securitySchemes"]["Auth"]["$ref"],
        "#/components/schemas/acme.Config__legacy/x-auth"
    );
    assert!(
        pruned["components"]["securitySchemes"]
            .get("BearerToken")
            .is_some()
    );
    assert!(
        pruned["components"]["schemas"]
            .get("acme.Config__legacy")
            .is_some()
    );
    assert_all_refs_resolve(&pruned, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&pruned).unwrap();
}

/// R8 P2-1: when `OldA` transitions from eviction candidate to retained
/// mid-worklist, previously seen `(suffix, caller_node)` refs against
/// `OldA` (such as an extension `OldA/x-shared` that points to
/// `OldB/properties/legacy`) MUST be revisited against the retained `OldA`
/// regardless of worklist order, preserving both `OldA` and `OldB`.
#[test]
fn evict_stale_claims_revisits_candidate_refs_on_retention_in_both_orders() {
    let gvk = |k: &str| json!([{ "group": "example.com", "kind": k, "version": "v1" }]);
    let snap = ApiCatalog::builtin().snapshot();

    for (first, second) in [("x-only", "x-shared"), ("x-shared", "x-only")] {
        let first_ref = format!("#/components/schemas/z.OldA/{first}");
        let second_ref = format!("#/components/schemas/z.OldA/{second}");
        let mut v3 = json!({
            "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
            "paths": {
                "/api/v1/namespaces/{namespace}/pods": { "get": { "responses": {
                    "200": {
                        "description": "OK",
                        "content": { "application/json": {
                            "schema": {
                                "allOf": [
                                    { "$ref": first_ref },
                                    { "$ref": second_ref }
                                ]
                            }
                        } }
                    }
                } } }
            },
            "components": {
                "schemas": {
                    "z.OldA": {
                        "type": "object",
                        GVK_EXT: gvk("KindA"),
                        "x-only": { "type": "string" },
                        "x-shared": { "$ref": "#/components/schemas/z.OldB/properties/legacy" }
                    },
                    "z.OldB": {
                        "type": "object",
                        GVK_EXT: gvk("KindB"),
                        "properties": { "legacy": { "type": "string" } }
                    }
                }
            }
        });
        let extra = json!({
            "paths": {},
            "components": {
                "schemas": {
                    "com.example.v1.NewA": {
                        "type": "object",
                        GVK_EXT: gvk("KindA"),
                        "x-shared": { "type": "string" }
                    },
                    "com.example.v1.NewB": {
                        "type": "object",
                        GVK_EXT: gvk("KindB"),
                        "properties": { "modern": { "type": "string" } }
                    }
                }
            }
        });
        merge_v3(&mut v3, &extra, &["com.example.v1.".to_owned()]);
        let schemas = v3["components"]["schemas"].as_object().unwrap();
        assert!(
            schemas.contains_key("z.OldA"),
            "order [{first}, {second}]: z.OldA must be preserved"
        );
        assert!(
            schemas.contains_key("z.OldB"),
            "order [{first}, {second}]: z.OldB must be preserved"
        );
        assert!(schemas["z.OldA"].get(GVK_EXT).is_none());
        assert!(schemas["z.OldB"].get(GVK_EXT).is_none());
        assert_eq!(
            gvk_claimants(schemas, "example.com", "v1", "KindA"),
            ["com.example.v1.NewA"]
        );
        assert_eq!(
            gvk_claimants(schemas, "example.com", "v1", "KindB"),
            ["com.example.v1.NewB"]
        );
        let all_of = &v3["paths"]["/api/v1/namespaces/{namespace}/pods"]["get"]["responses"]["200"]
            ["content"]["application/json"]["schema"]["allOf"];
        assert_eq!(all_of[0]["$ref"], first_ref);
        assert_eq!(all_of[1]["$ref"], second_ref);
        assert_eq!(
            schemas["z.OldA"]["x-shared"]["$ref"],
            "#/components/schemas/z.OldB/properties/legacy"
        );
        assert_all_refs_resolve(&v3, SchemaLoc::V3);
        super::gnostic_v3::encode_document(&v3).unwrap();

        let pruned = prune_v3(&snap, &v3);
        let p_schemas = pruned["components"]["schemas"].as_object().unwrap();
        assert!(p_schemas.contains_key("z.OldA"));
        assert!(p_schemas.contains_key("z.OldB"));
        assert_all_refs_resolve(&pruned, SchemaLoc::V3);
    }
}

/// R8 P2-2: a retained `$ref` pointing into a pointer suffix of a newly
/// `written` schema (e.g. `#/components/schemas/acme.A/example`) MUST be
/// walked under the referencing site's `RefNode` kind and have nested
/// broken-suffix `$ref`s preserved and rewritten, while unreferenced
/// literal `example` payloads on other schemas stay byte-for-byte
/// untouched.
#[test]
fn pointer_suffix_into_written_schema_preserves_nested_displaced_fallback() {
    let gvk = |k: &str| json!([{ "group": "acme.io", "kind": k, "version": "v1" }]);
    let legacy_ref = "#/components/schemas/acme.B/properties/legacy";
    let mut v3 = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{namespace}/pods": { "get": { "responses": {
                "200": {
                    "description": "OK",
                    "content": { "application/json": {
                        "schema": { "$ref": "#/components/schemas/acme.A/example" }
                    } }
                }
            } } }
        },
        "components": {
            "schemas": {
                "acme.A": {
                    "type": "object",
                    GVK_EXT: gvk("KindA"),
                    "properties": { "v": { "type": "integer" } },
                    "example": { "$ref": legacy_ref }
                },
                "acme.B": {
                    "type": "object",
                    GVK_EXT: gvk("KindB"),
                    "properties": {
                        "legacy": { "type": "string" },
                        "modern": { "type": "string" }
                    }
                },
                "Other": {
                    "type": "object",
                    "example": { "$ref": legacy_ref }
                }
            }
        }
    });
    let extra = json!({
        "paths": {},
        "components": {
            "schemas": {
                "acme.A": {
                    "type": "object",
                    GVK_EXT: gvk("KindA"),
                    "properties": { "v": { "type": "integer", "description": "updated" } },
                    "example": { "$ref": legacy_ref }
                },
                "acme.B": {
                    "type": "object",
                    GVK_EXT: gvk("KindB"),
                    "properties": { "modern": { "type": "string", "description": "updated" } }
                }
            }
        }
    });
    merge_v3(&mut v3, &extra, &["acme.".to_owned()]);
    let schemas = v3["components"]["schemas"].as_object().unwrap();

    assert!(
        schemas.contains_key("acme.B__legacy"),
        "acme.B__legacy must be preserved for acme.A/example"
    );
    assert!(schemas["acme.B__legacy"].get(GVK_EXT).is_none());
    assert!(
        !schemas.contains_key("acme.A__legacy"),
        "acme.A/example still resolves in newly written acme.A"
    );
    assert_eq!(
        v3["paths"]["/api/v1/namespaces/{namespace}/pods"]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["$ref"],
        "#/components/schemas/acme.A/example"
    );
    assert_eq!(
        schemas["acme.A"]["example"]["$ref"],
        "#/components/schemas/acme.B__legacy/properties/legacy"
    );
    // Unreferenced literal `Other.example` stays byte-for-byte untouched.
    assert_eq!(schemas["Other"]["example"], json!({ "$ref": legacy_ref }));
    assert_eq!(gvk_claimants(schemas, "acme.io", "v1", "KindA"), ["acme.A"]);
    assert_eq!(gvk_claimants(schemas, "acme.io", "v1", "KindB"), ["acme.B"]);
    assert_all_refs_resolve(&v3, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&v3).unwrap();

    let snap = ApiCatalog::builtin().snapshot();
    let pruned = prune_v3(&snap, &v3);
    let p_schemas = pruned["components"]["schemas"].as_object().unwrap();
    assert!(p_schemas.contains_key("acme.A"));
    assert!(p_schemas.contains_key("acme.B__legacy"));
    assert_all_refs_resolve(&pruned, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&pruned).unwrap();
}

/// R9 P2-1: simultaneous monotone fixed-point rounds make stale-claim
/// eviction strictly order-independent across a 3-schema mutual chain
/// (`OldA`/`OldB`/`OldC` + `NewA`/`NewB`/`NewC`), regardless of `allOf`
/// ordering.
#[test]
fn evict_stale_claims_is_order_independent_for_three_schema_mutual_chain() {
    let gvk = |k: &str| json!([{ "group": "example.com", "kind": k, "version": "v1" }]);
    let snap = ApiCatalog::builtin().snapshot();
    let extra = json!({
        "paths": {},
        "components": {
            "schemas": {
                "com.example.v1.NewA": {
                    "type": "object", GVK_EXT: gvk("KindA"),
                    "x-shared": { "$ref": "#/components/schemas/z.OldB/properties/legacy" }
                },
                "com.example.v1.NewB": {
                    "type": "object", GVK_EXT: gvk("KindB"),
                    "properties": { "modern": { "type": "string" } }
                },
                "com.example.v1.NewC": {
                    "type": "object", GVK_EXT: gvk("KindC"),
                    "x-trigger": { "$ref": "#/components/schemas/z.OldA/x-only" }
                }
            }
        }
    });
    let run = |first: &str, second: &str| {
        let mut v3 = json!({
            "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
            "paths": {
                "/api/v1/namespaces/{namespace}/pods": { "get": { "responses": {
                    "200": { "description": "OK", "content": { "application/json": {
                        "schema": { "allOf": [{ "$ref": first }, { "$ref": second }] }
                    } } },
                    "201": { "description": "Created", "content": { "application/json": {
                        "schema": { "$ref": "#/components/schemas/z.OldB" }
                    } } }
                } } }
            },
            "components": {
                "schemas": {
                    "z.OldA": {
                        "type": "object", GVK_EXT: gvk("KindA"),
                        "x-only": { "type": "string" },
                        "x-shared": { "type": "string" }
                    },
                    "z.OldB": {
                        "type": "object", GVK_EXT: gvk("KindB"),
                        "properties": { "legacy": { "type": "string" } }
                    },
                    "z.OldC": {
                        "type": "object", GVK_EXT: gvk("KindC"),
                        "x-trigger": { "type": "string" }
                    }
                }
            }
        });
        merge_v3(&mut v3, &extra, &["com.example.v1.".to_owned()]);
        v3
    };

    let ref_a = "#/components/schemas/z.OldA/x-shared";
    let ref_c = "#/components/schemas/z.OldC/x-trigger";
    let doc_ac = run(ref_a, ref_c);
    let doc_ca = run(ref_c, ref_a);

    // Resulting schemas map and bare `$ref` to `z.OldB` MUST be identical in both orders.
    assert_eq!(
        doc_ac["components"]["schemas"], doc_ca["components"]["schemas"],
        "retained/evicted schemas must not depend on allOf order"
    );
    let res_ac = &doc_ac["paths"]["/api/v1/namespaces/{namespace}/pods"]["get"]["responses"];
    let res_ca = &doc_ca["paths"]["/api/v1/namespaces/{namespace}/pods"]["get"]["responses"];
    let bare_ac = &res_ac["201"]["content"]["application/json"]["schema"]["$ref"];
    let bare_ca = &res_ca["201"]["content"]["application/json"]["schema"]["$ref"];
    assert_eq!(bare_ac, bare_ca);
    assert_eq!(bare_ac, "#/components/schemas/z.OldB");

    for (label, doc) in [("A-then-C", &doc_ac), ("C-then-A", &doc_ca)] {
        let schemas = doc["components"]["schemas"].as_object().unwrap();
        assert!(schemas.contains_key("z.OldA"), "{label}: z.OldA retained");
        assert!(schemas.contains_key("z.OldB"), "{label}: z.OldB retained");
        assert!(!schemas.contains_key("z.OldC"), "{label}: z.OldC evicted");
        assert!(schemas["z.OldA"].get(GVK_EXT).is_none());
        assert!(schemas["z.OldB"].get(GVK_EXT).is_none());
        for (kind, want) in [
            ("KindA", "com.example.v1.NewA"),
            ("KindB", "com.example.v1.NewB"),
            ("KindC", "com.example.v1.NewC"),
        ] {
            assert_eq!(
                gvk_claimants(schemas, "example.com", "v1", kind),
                [want],
                "{label}: {kind}"
            );
        }
        assert_all_refs_resolve(doc, SchemaLoc::V3);
        super::gnostic_v3::encode_document(doc).unwrap();
        let pruned = prune_v3(&snap, doc);
        assert_all_refs_resolve(&pruned, SchemaLoc::V3);
        super::gnostic_v3::encode_document(&pruned).unwrap();
    }
    let all_of_ac = &res_ac["200"]["content"]["application/json"]["schema"]["allOf"];
    let all_of_ca = &res_ca["200"]["content"]["application/json"]["schema"]["allOf"];
    assert_eq!(all_of_ac[0]["$ref"], "#/components/schemas/z.OldA/x-shared");
    assert_eq!(
        all_of_ac[1]["$ref"],
        "#/components/schemas/com.example.v1.NewC/x-trigger"
    );
    assert_eq!(
        all_of_ca[0]["$ref"],
        "#/components/schemas/com.example.v1.NewC/x-trigger"
    );
    assert_eq!(all_of_ca[1]["$ref"], "#/components/schemas/z.OldA/x-shared");
}

/// R9 P2-2: when stale-claim eviction redirects a retained pointer-suffix
/// `$ref` (`z.OldA/example` -> `com.example.v1.NewA/example`) and the
/// newly activated target references a broken suffix in a same-name
/// displaced schema (`acme.B/properties/legacy`), the unified fixed point
/// keeps `displaced` alive, preserves `acme.B__legacy`, and rewrites
/// `NewA/example.$ref` cleanly without touching unreferenced literals.
#[test]
fn eviction_redirect_activates_displaced_fallback_in_unified_fixed_point() {
    let gvk = |k: &str| json!([{ "group": "acme.io", "kind": k, "version": "v1" }]);
    let legacy_ref = "#/components/schemas/acme.B/properties/legacy";
    let mut v3 = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{namespace}/pods": { "get": { "responses": {
                "200": {
                    "description": "OK",
                    "content": { "application/json": {
                        "schema": { "$ref": "#/components/schemas/z.OldA/example" }
                    } }
                }
            } } }
        },
        "components": {
            "schemas": {
                "z.OldA": {
                    "type": "object",
                    GVK_EXT: gvk("KindA"),
                    "example": { "type": "string" }
                },
                "acme.B": {
                    "type": "object",
                    GVK_EXT: gvk("KindB"),
                    "properties": {
                        "legacy": { "type": "string" },
                        "modern": { "type": "string" }
                    }
                },
                "Other": {
                    "type": "object",
                    "example": { "$ref": legacy_ref }
                }
            }
        }
    });
    let extra = json!({
        "paths": {},
        "components": {
            "schemas": {
                "com.example.v1.NewA": {
                    "type": "object",
                    GVK_EXT: gvk("KindA"),
                    "example": { "$ref": legacy_ref }
                },
                "acme.B": {
                    "type": "object",
                    GVK_EXT: gvk("KindB"),
                    "properties": { "modern": { "type": "string", "description": "updated" } }
                }
            }
        }
    });
    merge_v3(
        &mut v3,
        &extra,
        &["acme.".to_owned(), "com.example.v1.".to_owned()],
    );
    let schemas = v3["components"]["schemas"].as_object().unwrap();

    assert!(!schemas.contains_key("z.OldA"), "z.OldA must be evicted");
    assert!(
        schemas.contains_key("acme.B__legacy"),
        "acme.B__legacy must be preserved for redirected NewA/example"
    );
    assert!(schemas["acme.B__legacy"].get(GVK_EXT).is_none());
    assert_eq!(
        v3["paths"]["/api/v1/namespaces/{namespace}/pods"]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["$ref"],
        "#/components/schemas/com.example.v1.NewA/example"
    );
    assert_eq!(
        schemas["com.example.v1.NewA"]["example"]["$ref"],
        "#/components/schemas/acme.B__legacy/properties/legacy"
    );
    // Unreferenced literal `Other.example` stays byte-for-byte untouched.
    assert_eq!(schemas["Other"]["example"], json!({ "$ref": legacy_ref }));
    assert_eq!(
        gvk_claimants(schemas, "acme.io", "v1", "KindA"),
        ["com.example.v1.NewA"]
    );
    assert_eq!(gvk_claimants(schemas, "acme.io", "v1", "KindB"), ["acme.B"]);
    assert_all_refs_resolve(&v3, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&v3).unwrap();

    let snap = ApiCatalog::builtin().snapshot();
    let pruned = prune_v3(&snap, &v3);
    let p_schemas = pruned["components"]["schemas"].as_object().unwrap();
    assert!(p_schemas.contains_key("com.example.v1.NewA"));
    assert!(p_schemas.contains_key("acme.B__legacy"));
    assert_all_refs_resolve(&pruned, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&pruned).unwrap();
}

/// R9 P2-2 (transitive): when an eviction redirect (`z.OldA/example` ->
/// `NewA/example`) activates a displaced fallback (`acme.B/properties/legacy`
/// -> `acme.B__legacy`) whose body transitively references a missing suffix
/// on another eviction candidate (`z.OldD/properties/gone`), the unified
/// fixed point preserves BOTH `acme.B__legacy` and `z.OldD` with zero
/// dangling references.
#[test]
fn eviction_redirect_to_displaced_fallback_transitively_retains_eviction_candidate() {
    let gvk = |k: &str| json!([{ "group": "acme.io", "kind": k, "version": "v1" }]);
    let mut v3 = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{namespace}/pods": { "get": { "responses": {
                "200": {
                    "description": "OK",
                    "content": { "application/json": {
                        "schema": { "$ref": "#/components/schemas/z.OldA/example" }
                    } }
                }
            } } }
        },
        "components": {
            "schemas": {
                "z.OldA": {
                    "type": "object",
                    GVK_EXT: gvk("KindA"),
                    "example": { "type": "string" }
                },
                "acme.B": {
                    "type": "object",
                    GVK_EXT: gvk("KindB"),
                    "properties": {
                        "legacy": { "$ref": "#/components/schemas/z.OldD/properties/gone" },
                        "modern": { "type": "string" }
                    }
                },
                "z.OldD": {
                    "type": "object",
                    GVK_EXT: gvk("KindD"),
                    "properties": { "gone": { "type": "string" } }
                }
            }
        }
    });
    let extra = json!({
        "paths": {},
        "components": {
            "schemas": {
                "com.example.v1.NewA": {
                    "type": "object",
                    GVK_EXT: gvk("KindA"),
                    "example": { "$ref": "#/components/schemas/acme.B/properties/legacy" }
                },
                "acme.B": {
                    "type": "object",
                    GVK_EXT: gvk("KindB"),
                    "properties": { "modern": { "type": "string" } }
                },
                "com.example.v1.NewD": {
                    "type": "object",
                    GVK_EXT: gvk("KindD"),
                    "properties": { "present": { "type": "string" } }
                }
            }
        }
    });
    merge_v3(
        &mut v3,
        &extra,
        &["acme.".to_owned(), "com.example.v1.".to_owned()],
    );
    let schemas = v3["components"]["schemas"].as_object().unwrap();

    assert!(!schemas.contains_key("z.OldA"), "z.OldA must be evicted");
    assert!(
        schemas.contains_key("acme.B__legacy"),
        "acme.B__legacy must be preserved"
    );
    assert!(
        schemas.contains_key("z.OldD"),
        "z.OldD must be transitively retained for acme.B__legacy"
    );
    assert!(schemas["acme.B__legacy"].get(GVK_EXT).is_none());
    assert!(schemas["z.OldD"].get(GVK_EXT).is_none());
    assert_eq!(
        v3["paths"]["/api/v1/namespaces/{namespace}/pods"]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["$ref"],
        "#/components/schemas/com.example.v1.NewA/example"
    );
    assert_eq!(
        schemas["com.example.v1.NewA"]["example"]["$ref"],
        "#/components/schemas/acme.B__legacy/properties/legacy"
    );
    assert_eq!(
        schemas["acme.B__legacy"]["properties"]["legacy"]["$ref"],
        "#/components/schemas/z.OldD/properties/gone"
    );
    for (kind, want) in [
        ("KindA", "com.example.v1.NewA"),
        ("KindB", "acme.B"),
        ("KindD", "com.example.v1.NewD"),
    ] {
        assert_eq!(
            gvk_claimants(schemas, "acme.io", "v1", kind),
            [want],
            "{kind}"
        );
    }
    assert_all_refs_resolve(&v3, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&v3).unwrap();

    let snap = ApiCatalog::builtin().snapshot();
    let pruned = prune_v3(&snap, &v3);
    let p_schemas = pruned["components"]["schemas"].as_object().unwrap();
    assert!(p_schemas.contains_key("com.example.v1.NewA"));
    assert!(p_schemas.contains_key("acme.B__legacy"));
    assert!(p_schemas.contains_key("z.OldD"));
    assert_all_refs_resolve(&pruned, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&pruned).unwrap();
}

/// R10 P2: a retained response referencing an eviction candidate by bare
/// `$ref` (`OldA` -> `NewA`) whose successor points into a retained
/// bundled component's non-native target (`Shared/example`) must keep
/// `allow_displaced = true` (both when walking `NewA` from the retained
/// bare redirect and whenever entering any non-`written` component),
/// preserving `acme.B__legacy`, rewriting `Shared.example.$ref`, leaving
/// unreferenced literal `example` payloads untouched, and pruning cleanly.
#[test]
fn bare_eviction_redirect_into_retained_non_native_target_preserves_displaced_fallback() {
    let gvk = |k: &str| json!([{ "group": "acme.io", "kind": k, "version": "v1" }]);
    let legacy_ref = "#/components/schemas/acme.B/properties/legacy";
    let shared_example_ref = "#/components/schemas/Shared/example";
    let mut v3 = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{namespace}/pods": { "get": { "responses": {
                "200": {
                    "description": "OK",
                    "content": { "application/json": {
                        "schema": { "$ref": "#/components/schemas/OldA" }
                    } }
                }
            } } }
        },
        "components": {
            "schemas": {
                "OldA": {
                    "type": "object",
                    GVK_EXT: gvk("KindA"),
                    "properties": {
                        "p": { "$ref": shared_example_ref }
                    }
                },
                "Shared": {
                    "type": "object",
                    "example": { "$ref": legacy_ref }
                },
                "acme.B": {
                    "type": "object",
                    GVK_EXT: gvk("KindB"),
                    "properties": {
                        "legacy": { "type": "string" },
                        "modern": { "type": "string" }
                    }
                },
                "Other": {
                    "type": "object",
                    "example": { "$ref": legacy_ref }
                }
            }
        }
    });
    let extra = json!({
        "paths": {},
        "components": {
            "schemas": {
                "NewA": {
                    "type": "object",
                    GVK_EXT: gvk("KindA"),
                    "properties": {
                        "p": { "$ref": shared_example_ref }
                    }
                },
                "acme.B": {
                    "type": "object",
                    GVK_EXT: gvk("KindB"),
                    "properties": { "modern": { "type": "string" } }
                },
                "Shared": {
                    "type": "object",
                    "example": { "type": "string" }
                }
            }
        }
    });
    merge_v3(&mut v3, &extra, &["acme.".to_owned()]);
    let schemas = v3["components"]["schemas"].as_object().unwrap();

    assert!(!schemas.contains_key("OldA"), "OldA must be evicted");
    assert!(
        schemas.contains_key("acme.B__legacy"),
        "acme.B__legacy must be preserved for Shared/example"
    );
    assert!(schemas["acme.B__legacy"].get(GVK_EXT).is_none());
    assert_eq!(
        v3["paths"]["/api/v1/namespaces/{namespace}/pods"]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["$ref"],
        "#/components/schemas/NewA"
    );
    assert_eq!(
        schemas["Shared"]["example"]["$ref"],
        "#/components/schemas/acme.B__legacy/properties/legacy"
    );
    // Unreferenced literal `Other.example` stays byte-for-byte untouched.
    assert_eq!(schemas["Other"]["example"], json!({ "$ref": legacy_ref }));
    assert_eq!(gvk_claimants(schemas, "acme.io", "v1", "KindA"), ["NewA"]);
    assert_eq!(gvk_claimants(schemas, "acme.io", "v1", "KindB"), ["acme.B"]);
    assert_all_refs_resolve(&v3, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&v3).unwrap();

    let snap = ApiCatalog::builtin().snapshot();
    let pruned = prune_v3(&snap, &v3);
    let p_schemas = pruned["components"]["schemas"].as_object().unwrap();
    assert!(p_schemas.contains_key("NewA"));
    assert!(p_schemas.contains_key("Shared"));
    assert!(p_schemas.contains_key("acme.B__legacy"));
    assert_all_refs_resolve(&pruned, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&pruned).unwrap();
}

/// R10 P2 (successor non-native target): a bare eviction redirect from a
/// retained root (`OldA` -> `NewA`) must walk `NewA` with
/// `allow_displaced = true` so a referenced non-native target inside `NewA`
/// itself (`NewA/example`) also preserves `acme.B__legacy` and rewrites
/// cleanly while leaving unreferenced literal `example` payloads untouched.
#[test]
fn bare_eviction_redirect_into_successor_non_native_target_preserves_displaced_fallback() {
    let gvk = |k: &str| json!([{ "group": "acme.io", "kind": k, "version": "v1" }]);
    let legacy_ref = "#/components/schemas/acme.B/properties/legacy";
    let mut v3_self = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{namespace}/pods": { "get": { "responses": {
                "200": {
                    "description": "OK",
                    "content": { "application/json": {
                        "schema": { "$ref": "#/components/schemas/OldA" }
                    } }
                }
            } } }
        },
        "components": {
            "schemas": {
                "OldA": { "type": "object", GVK_EXT: gvk("KindA") },
                "acme.B": {
                    "type": "object",
                    GVK_EXT: gvk("KindB"),
                    "properties": {
                        "legacy": { "type": "string" },
                        "modern": { "type": "string" }
                    }
                },
                "Other": { "type": "object", "example": { "$ref": legacy_ref } }
            }
        }
    });
    let extra_self = json!({
        "paths": {},
        "components": {
            "schemas": {
                "NewA": {
                    "type": "object",
                    GVK_EXT: gvk("KindA"),
                    "properties": { "p": { "$ref": "#/components/schemas/NewA/example" } },
                    "example": { "$ref": legacy_ref }
                },
                "acme.B": {
                    "type": "object",
                    GVK_EXT: gvk("KindB"),
                    "properties": { "modern": { "type": "string" } }
                }
            }
        }
    });
    merge_v3(&mut v3_self, &extra_self, &["acme.".to_owned()]);
    let self_schemas = v3_self["components"]["schemas"].as_object().unwrap();
    assert!(!self_schemas.contains_key("OldA"));
    assert!(self_schemas.contains_key("acme.B__legacy"));
    assert_eq!(
        self_schemas["NewA"]["example"]["$ref"],
        "#/components/schemas/acme.B__legacy/properties/legacy"
    );
    assert_eq!(
        self_schemas["Other"]["example"],
        json!({ "$ref": legacy_ref })
    );
    assert_all_refs_resolve(&v3_self, SchemaLoc::V3);
    let snap = ApiCatalog::builtin().snapshot();
    let pruned_self = prune_v3(&snap, &v3_self);
    let p_self_schemas = pruned_self["components"]["schemas"].as_object().unwrap();
    assert!(p_self_schemas.contains_key("NewA"));
    assert!(p_self_schemas.contains_key("acme.B__legacy"));
    assert_all_refs_resolve(&pruned_self, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&pruned_self).unwrap();
}

/// R11 P2 (transitive written helper hop): a bare eviction redirect
/// (`OldA` -> `NewA`) followed by a bare schema `$ref` into a newly
/// written `Helper` (`NewA.properties.p` -> `Helper`) must propagate
/// `allow_displaced = true` through `Helper` so
/// `Helper.properties.q -> OldA/example -> NewA/example -> acme.B/properties/legacy`
/// still preserves `acme.B__legacy` and rewrites `NewA.example.$ref` while
/// leaving unreferenced literal `Other.example` untouched.
#[test]
fn bare_eviction_redirect_via_written_helper_preserves_displaced_fallback() {
    let gvk = |k: &str| json!([{ "group": "acme.io", "kind": k, "version": "v1" }]);
    let legacy_ref = "#/components/schemas/acme.B/properties/legacy";
    let mut v3 = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{namespace}/pods": { "get": { "responses": {
                "200": {
                    "description": "OK",
                    "content": { "application/json": {
                        "schema": { "$ref": "#/components/schemas/OldA" }
                    } }
                }
            } } }
        },
        "components": {
            "schemas": {
                "OldA": {
                    "type": "object",
                    GVK_EXT: gvk("KindA"),
                    "example": { "type": "string" }
                },
                "acme.B": {
                    "type": "object",
                    GVK_EXT: gvk("KindB"),
                    "properties": {
                        "legacy": { "type": "string" },
                        "modern": { "type": "string" }
                    }
                },
                "Other": { "type": "object", "example": { "$ref": legacy_ref } }
            }
        }
    });
    let extra = json!({
        "paths": {},
        "components": {
            "schemas": {
                "OldA": {
                    "type": "object",
                    GVK_EXT: gvk("KindA"),
                    "example": { "type": "string" }
                },
                "NewA": {
                    "type": "object",
                    GVK_EXT: gvk("KindA"),
                    "properties": { "p": { "$ref": "#/components/schemas/Helper" } },
                    "example": { "$ref": legacy_ref }
                },
                "Helper": {
                    "type": "object",
                    "properties": { "q": { "$ref": "#/components/schemas/OldA/example" } }
                },
                "acme.B": {
                    "type": "object",
                    GVK_EXT: gvk("KindB"),
                    "properties": { "modern": { "type": "string" } }
                }
            }
        }
    });
    merge_v3(&mut v3, &extra, &["acme.".to_owned()]);
    let schemas = v3["components"]["schemas"].as_object().unwrap();

    assert!(!schemas.contains_key("OldA"), "OldA must be evicted");
    assert_eq!(
        v3["paths"]["/api/v1/namespaces/{namespace}/pods"]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["$ref"],
        "#/components/schemas/NewA"
    );
    assert_eq!(
        schemas["Helper"]["properties"]["q"]["$ref"],
        "#/components/schemas/NewA/example"
    );
    assert!(
        schemas.contains_key("acme.B__legacy"),
        "acme.B__legacy must be preserved for NewA/example reached via Helper"
    );
    assert!(schemas["acme.B__legacy"].get(GVK_EXT).is_none());
    assert_eq!(
        schemas["NewA"]["example"]["$ref"],
        "#/components/schemas/acme.B__legacy/properties/legacy"
    );
    assert_eq!(schemas["Other"]["example"], json!({ "$ref": legacy_ref }));
    assert_eq!(gvk_claimants(schemas, "acme.io", "v1", "KindA"), ["NewA"]);
    assert_eq!(gvk_claimants(schemas, "acme.io", "v1", "KindB"), ["acme.B"]);
    assert_all_refs_resolve(&v3, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&v3).unwrap();

    let snap = ApiCatalog::builtin().snapshot();
    let pruned = prune_v3(&snap, &v3);
    let p_schemas = pruned["components"]["schemas"].as_object().unwrap();
    assert!(p_schemas.contains_key("NewA"));
    assert!(p_schemas.contains_key("Helper"));
    assert!(p_schemas.contains_key("acme.B__legacy"));
    assert_all_refs_resolve(&pruned, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&pruned).unwrap();
}

/// R12 P2: a retained PATCH operation whose `requestBody.$ref` targets a
/// non-`requestBodies` component with an RFC 6901 pointer suffix (such as
/// `#/components/examples/PatchBody/value`) must still resolve, inline,
/// and strip unsupported PATCH media types (including when every media
/// type is unsupported), while leaving shared components intact for
/// non-PATCH operations.
#[test]
fn v3_patch_request_body_suffixed_component_ref_is_inlined_and_filtered() {
    let snap = ApiCatalog::builtin().snapshot();
    let shared_body = json!({
        "required": true,
        "content": {
            "application/apply-patch+cbor": { "schema": { "$ref": "#/components/schemas/SharedApply" } },
            "application/merge-patch+json": { "schema": { "$ref": "#/components/schemas/MergeBody" } }
        }
    });
    let v3 = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{name}": { "patch": {
                "requestBody": { "$ref": "#/components/examples/PatchBody/value" },
                "responses": {}
            } },
            "/api/v1/namespaces/{name}/status": { "patch": {
                "requestBody": { "$ref": "#/components/examples/OnlyUnsupported/value" },
                "responses": {}
            } },
            "/api/v1/namespaces/{namespace}/pods/{name}": { "patch": {
                "requestBody": { "$ref": "#/components/examples/SharedBody/value" },
                "responses": {}
            } },
            "/api/v1/namespaces": { "post": {
                "requestBody": { "$ref": "#/components/examples/SharedBody/value" },
                "responses": {}
            } }
        },
        "components": {
            "examples": {
                "PatchBody": {
                    "value": {
                        "required": true,
                        "content": {
                            "application/apply-patch+cbor": { "schema": { "$ref": "#/components/schemas/ApplyOnly" } },
                            "application/xml": { "schema": { "$ref": "#/components/schemas/XmlOnly" } },
                            "application/merge-patch+json": { "schema": { "$ref": "#/components/schemas/MergeBody" } }
                        }
                    }
                },
                "OnlyUnsupported": {
                    "value": {
                        "required": true,
                        "content": {
                            "application/apply-patch+cbor": { "schema": { "$ref": "#/components/schemas/ApplyOnly" } },
                            "application/xml": { "schema": { "$ref": "#/components/schemas/XmlOnly" } }
                        }
                    }
                },
                "SharedBody": { "value": shared_body }
            },
            "schemas": {
                "ApplyOnly": { "type": "object" },
                "XmlOnly": { "type": "object" },
                "SharedApply": { "type": "object" },
                "MergeBody": { "type": "object" }
            }
        }
    });
    let pruned = prune_v3(&snap, &v3);

    // Suffixed example target: unsupported types stripped, supported kept.
    let ns_rb = &pruned["paths"]["/api/v1/namespaces/{name}"]["patch"]["requestBody"];
    assert!(ns_rb.get("$ref").is_none());
    assert_eq!(ns_rb["required"], true);
    let ns_keys: Vec<&String> = ns_rb["content"].as_object().unwrap().keys().collect();
    assert_eq!(ns_keys, ["application/merge-patch+json"]);

    // All-unsupported suffixed target: inlined with empty `content` map.
    let status_rb = &pruned["paths"]["/api/v1/namespaces/{name}/status"]["patch"]["requestBody"];
    assert!(status_rb.get("$ref").is_none());
    assert!(status_rb["content"].as_object().unwrap().is_empty());

    // Shared suffixed target: PATCH gets filtered inline copy; POST keeps `$ref` and component.
    let pod_rb =
        &pruned["paths"]["/api/v1/namespaces/{namespace}/pods/{name}"]["patch"]["requestBody"];
    assert!(pod_rb.get("$ref").is_none());
    let pod_keys: Vec<&String> = pod_rb["content"].as_object().unwrap().keys().collect();
    assert_eq!(pod_keys, ["application/merge-patch+json"]);
    assert_eq!(
        pruned["paths"]["/api/v1/namespaces"]["post"]["requestBody"],
        json!({ "$ref": "#/components/examples/SharedBody/value" })
    );

    let examples = pruned["components"]["examples"].as_object().unwrap();
    assert!(!examples.contains_key("PatchBody"));
    assert!(!examples.contains_key("OnlyUnsupported"));
    assert_eq!(examples["SharedBody"]["value"], shared_body);

    let schemas = pruned["components"]["schemas"].as_object().unwrap();
    assert!(schemas.contains_key("MergeBody"));
    assert!(schemas.contains_key("SharedApply"));
    assert!(!schemas.contains_key("ApplyOnly"));
    assert!(!schemas.contains_key("XmlOnly"));

    assert_all_refs_resolve(&pruned, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&pruned).unwrap();
}

/// R12 P2 (chained, cyclic, and non-object local `$ref`s): chained local
/// `$ref`s crossing component sections and pointer suffixes
/// (`requestBodies/Alias -> examples/PatchBody/value`) resolve and filter
/// PATCH media types, while cross-section percent-encoded cycles and
/// non-object targets terminate cleanly without breaking protobuf encoding.
#[test]
fn v3_patch_request_body_chained_cross_section_and_cyclic_refs() {
    let snap = ApiCatalog::builtin().snapshot();
    let v3 = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{name}": { "patch": {
                "requestBody": { "$ref": "#/components/requestBodies/Alias" },
                "responses": {}
            } },
            "/api/v1/namespaces/{name}/status": { "patch": {
                "requestBody": { "$ref": "#/components/requestBodies/CycleA" },
                "responses": {}
            } },
            "/api/v1/namespaces/{namespace}/pods/{name}": { "patch": {
                "requestBody": { "$ref": "#/components/examples/NotObj/value" },
                "responses": {}
            } },
            "/api/v1/namespaces/{namespace}/pods/{name}/status": { "patch": {
                "requestBody": { "$ref": "#/components/examples/BadContent/value" },
                "responses": {}
            } }
        },
        "components": {
            "requestBodies": {
                "Alias": { "$ref": "#/components/examples/PatchBody/value" },
                "CycleA": { "$ref": "#/components/examples/CycleB/value" }
            },
            "examples": {
                "PatchBody": {
                    "value": {
                        "required": true,
                        "content": {
                            "application/apply-patch+cbor": { "schema": { "$ref": "#/components/schemas/ApplyOnly" } },
                            "application/json-patch+json": { "schema": { "$ref": "#/components/schemas/PatchSchema" } }
                        }
                    }
                },
                "CycleB": {
                    "value": { "$ref": "#/components/requestBodies/%43ycleA" }
                },
                "NotObj": { "value": "not-a-request-body" },
                "BadContent": { "value": { "content": 42 } }
            },
            "schemas": {
                "ApplyOnly": { "type": "object" },
                "PatchSchema": { "type": "object" }
            }
        }
    });
    let pruned = prune_v3(&snap, &v3);

    let chained_rb = &pruned["paths"]["/api/v1/namespaces/{name}"]["patch"]["requestBody"];
    assert!(chained_rb.get("$ref").is_none());
    assert_eq!(chained_rb["required"], true);
    let chained_keys: Vec<&String> = chained_rb["content"].as_object().unwrap().keys().collect();
    assert_eq!(chained_keys, ["application/json-patch+json"]);

    let bodies = pruned["components"]["requestBodies"].as_object().unwrap();
    assert!(!bodies.contains_key("Alias"));
    assert!(bodies.contains_key("CycleA"));
    let examples = pruned["components"]["examples"].as_object().unwrap();
    assert!(!examples.contains_key("PatchBody"));
    assert!(examples.contains_key("CycleB"));
    assert!(examples.contains_key("NotObj"));
    assert!(examples.contains_key("BadContent"));
    let schemas = pruned["components"]["schemas"].as_object().unwrap();
    assert!(schemas.contains_key("PatchSchema"));
    assert!(!schemas.contains_key("ApplyOnly"));

    // Cyclic and non-object / malformed-content targets stay untouched and encodable.
    assert_eq!(
        pruned["paths"]["/api/v1/namespaces/{name}/status"]["patch"]["requestBody"]["$ref"],
        "#/components/requestBodies/CycleA"
    );
    assert_eq!(
        pruned["paths"]["/api/v1/namespaces/{namespace}/pods/{name}"]["patch"]["requestBody"]["$ref"],
        "#/components/examples/NotObj/value"
    );
    assert_eq!(
        pruned["paths"]["/api/v1/namespaces/{namespace}/pods/{name}/status"]["patch"]["requestBody"]
            ["$ref"],
        "#/components/examples/BadContent/value"
    );

    assert_all_refs_resolve(&pruned, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&pruned).unwrap();
}

/// R12 P2 (sibling `PathItem.$ref` audit): a retained path whose Path Item
/// uses a local `$ref` (including a suffixed component pointer) to an
/// object defining `patch` is materialized and filtered in both v3 and v2,
/// while a `PathItem.$ref` without `patch` keeps its `$ref`.
#[test]
fn patch_path_item_ref_is_materialized_and_filtered() {
    let snap = ApiCatalog::builtin().snapshot();
    let v3 = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{name}": {
                "$ref": "#/components/examples/PatchPath/value"
            },
            "/api/v1/namespaces": {
                "$ref": "#/components/examples/GetOnlyPath/value"
            }
        },
        "components": {
            "examples": {
                "PatchPath": {
                    "value": {
                        "get": { "responses": { "200": { "description": "OK" } } },
                        "patch": {
                            "requestBody": { "$ref": "#/components/examples/PatchBody/value" },
                            "responses": {}
                        }
                    }
                },
                "GetOnlyPath": {
                    "value": {
                        "get": { "responses": { "200": { "description": "OK" } } }
                    }
                },
                "PatchBody": {
                    "value": {
                        "content": {
                            "application/apply-patch+cbor": { "schema": { "$ref": "#/components/schemas/ApplyOnly" } },
                            "application/merge-patch+json": { "schema": { "$ref": "#/components/schemas/MergeBody" } }
                        }
                    }
                }
            },
            "schemas": {
                "ApplyOnly": { "type": "object" },
                "MergeBody": { "type": "object" }
            }
        }
    });
    let p3 = prune_v3(&snap, &v3);
    let ns_item = &p3["paths"]["/api/v1/namespaces/{name}"];
    assert!(ns_item.get("$ref").is_none());
    assert!(ns_item.get("get").is_some());
    let keys: Vec<&String> = ns_item["patch"]["requestBody"]["content"]
        .as_object()
        .unwrap()
        .keys()
        .collect();
    assert_eq!(keys, ["application/merge-patch+json"]);
    assert_eq!(
        p3["paths"]["/api/v1/namespaces"]["$ref"],
        "#/components/examples/GetOnlyPath/value"
    );
    let examples = p3["components"]["examples"].as_object().unwrap();
    assert!(!examples.contains_key("PatchPath"));
    assert!(!examples.contains_key("PatchBody"));
    assert!(examples.contains_key("GetOnlyPath"));
    assert!(p3["components"]["schemas"].get("MergeBody").is_some());
    assert!(p3["components"]["schemas"].get("ApplyOnly").is_none());
    assert_all_refs_resolve(&p3, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&p3).unwrap();

    let v2 = json!({
        "swagger": "2.0", "info": { "title": "Kubernetes", "version": "v1" },
        "consumes": ["application/apply-patch+cbor", "application/merge-patch+json"],
        "paths": {
            "/api/v1/namespaces/{name}": {
                "$ref": "#/definitions/PatchPath/example"
            }
        },
        "definitions": {
            "PatchPath": {
                "type": "object",
                "example": {
                    "patch": { "responses": {} }
                }
            }
        }
    });
    let p2 = prune_v2(&snap, &v2);
    let item2 = &p2["paths"]["/api/v1/namespaces/{name}"];
    assert!(item2.get("$ref").is_none());
    assert_eq!(
        item2["patch"]["consumes"],
        json!(["application/merge-patch+json"])
    );
    super::gnostic::encode_document(&p2).unwrap();
}

/// R14 P2-1 (v3, `$ref` PATCH body): filtering PATCH must not narrow a
/// retained POST (or component alias) referencing
/// `#/paths/<escaped>/patch/requestBody` when PATCH's `requestBody` is a
/// `$ref` to a shared component/example, while keeping literal `Example`
/// payloads untouched.
#[test]
fn v3_patch_pruning_does_not_narrow_retained_post_via_ref_patch_body() {
    let snap = ApiCatalog::builtin().snapshot();
    let ns_patch_ref = "#/paths/~1api~1v1~1namespaces~1{name}/patch/requestBody";
    let v3 = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{name}": {
                "patch": {
                    "requestBody": { "$ref": "#/components/examples/PatchBody/value" },
                    "responses": {}
                },
                "post": {
                    "requestBody": { "$ref": ns_patch_ref },
                    "responses": {}
                }
            },
            "/api/v1/namespaces": {
                "post": {
                    "requestBody": { "$ref": "#/components/requestBodies/PostViaAlias" },
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "examples": {
                                        "doc": { "$ref": "#/components/examples/LiteralDoc" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
        "components": {
            "requestBodies": {
                "PostViaAlias": { "$ref": ns_patch_ref }
            },
            "examples": {
                "PatchBody": {
                    "value": {
                        "required": true,
                        "content": {
                            "application/json": { "schema": { "$ref": "#/components/schemas/RefJson" } },
                            "application/apply-patch+cbor": { "schema": { "$ref": "#/components/schemas/RefApply" } },
                            "application/merge-patch+json": { "schema": { "$ref": "#/components/schemas/RefMerge" } }
                        }
                    }
                },
                "LiteralDoc": { "value": { "$ref": ns_patch_ref } }
            },
            "schemas": {
                "RefJson": { "type": "object" },
                "RefApply": { "type": "object" },
                "RefMerge": { "type": "object" }
            }
        }
    });

    let pruned = prune_v3(&snap, &v3);
    let ns_patch_keys: Vec<&String> =
        pruned["paths"]["/api/v1/namespaces/{name}"]["patch"]["requestBody"]["content"]
            .as_object()
            .unwrap()
            .keys()
            .collect();
    assert_eq!(ns_patch_keys, ["application/merge-patch+json"]);

    let ns_post_rb_ref = &pruned["paths"]["/api/v1/namespaces/{name}"]["post"]["requestBody"];
    assert_eq!(
        ns_post_rb_ref["$ref"],
        "#/components/examples/PatchBody/value"
    );
    let ns_post_resolved = resolve_request_body(ns_post_rb_ref, Some(&pruned)).unwrap();
    let ns_post_keys: BTreeSet<&str> = ns_post_resolved["content"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        ns_post_keys,
        BTreeSet::from([
            "application/apply-patch+cbor",
            "application/json",
            "application/merge-patch+json",
        ])
    );
    assert_eq!(
        pruned["components"]["requestBodies"]["PostViaAlias"]["$ref"],
        "#/components/examples/PatchBody/value"
    );
    assert_eq!(
        pruned["components"]["examples"]["LiteralDoc"]["value"],
        json!({ "$ref": ns_patch_ref })
    );
    let schemas = pruned["components"]["schemas"].as_object().unwrap();
    for kept in ["RefJson", "RefApply", "RefMerge"] {
        assert!(schemas.contains_key(kept), "missing {kept}");
    }
    assert_all_refs_resolve(&pruned, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&pruned).unwrap();
}

/// R14 P2-1 (v3, inline PATCH body): filtering an inline PATCH
/// `requestBody` must preserve the unfiltered original in
/// `components.requestBodies` and redirect retained POST `$ref`s
/// (including percent-encoded paths and sub-pointer suffixes) so POST
/// keeps all original media types and referenced schemas.
#[test]
fn v3_patch_pruning_does_not_narrow_retained_post_via_inline_patch_body() {
    let snap = ApiCatalog::builtin().snapshot();
    let pod_patch_ref_pct =
        "#/paths/~1api~1v1~1namespaces~1%7Bnamespace%7D~1pods~1%7Bname%7D/patch/requestBody";
    let pod_patch_schema_ref = "#/paths/~1api~1v1~1namespaces~1{namespace}~1pods~1{name}/patch/requestBody/content/application~1json/schema";
    let v3 = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{namespace}/pods/{name}": {
                "patch": {
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": { "schema": { "$ref": "#/components/schemas/InlineJson" } },
                            "application/apply-patch+cbor": { "schema": { "$ref": "#/components/schemas/InlineApply" } },
                            "application/merge-patch+json": { "schema": { "$ref": "#/components/schemas/InlineMerge" } }
                        }
                    },
                    "responses": {}
                }
            },
            "/api/v1/namespaces/{namespace}/pods": {
                "post": {
                    "requestBody": { "$ref": pod_patch_ref_pct },
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": pod_patch_schema_ref }
                                }
                            }
                        }
                    }
                }
            }
        },
        "components": {
            "schemas": {
                "InlineJson": { "type": "object" },
                "InlineApply": { "type": "object" },
                "InlineMerge": { "type": "object" }
            }
        }
    });

    let pruned = prune_v3(&snap, &v3);
    let pod_patch_keys: Vec<&String> = pruned["paths"]
        ["/api/v1/namespaces/{namespace}/pods/{name}"]["patch"]["requestBody"]["content"]
        .as_object()
        .unwrap()
        .keys()
        .collect();
    assert_eq!(pod_patch_keys, ["application/merge-patch+json"]);

    let pod_post_rb =
        &pruned["paths"]["/api/v1/namespaces/{namespace}/pods"]["post"]["requestBody"];
    let pod_post_resolved = resolve_request_body(pod_post_rb, Some(&pruned)).unwrap();
    let pod_post_keys: BTreeSet<&str> = pod_post_resolved["content"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        pod_post_keys,
        BTreeSet::from([
            "application/apply-patch+cbor",
            "application/json",
            "application/merge-patch+json",
        ])
    );
    let resp_schema_ref = &pruned["paths"]["/api/v1/namespaces/{namespace}/pods"]["post"]["responses"]
        ["200"]["content"]["application/json"]["schema"];
    assert_eq!(
        resolve_local_ref(resp_schema_ref, Some(&pruned)),
        Some(&json!({ "type": "object" }))
    );
    let schemas = pruned["components"]["schemas"].as_object().unwrap();
    for kept in ["InlineJson", "InlineApply", "InlineMerge"] {
        assert!(schemas.contains_key(kept), "missing {kept}");
    }
    assert_all_refs_resolve(&pruned, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&pruned).unwrap();
}

/// R14 P2-1 (v2): filtering PATCH `consumes` or materializing a v2
/// `PathItem.$ref` must not narrow inbound `$ref`s targeting
/// `#/paths/<escaped>/patch/consumes` or `#/paths/<escaped>`.
#[test]
fn v2_patch_pruning_does_not_narrow_inbound_refs_to_mutated_patch() {
    let snap = ApiCatalog::builtin().snapshot();
    let v2 = json!({
        "swagger": "2.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{name}": {
                "patch": {
                    "consumes": [
                        "application/json",
                        "application/apply-patch+cbor",
                        "application/merge-patch+json"
                    ],
                    "responses": {}
                }
            },
            "/api/v1/namespaces/{namespace}/pods/{name}": {
                "$ref": "#/definitions/SharedPatchPath/example"
            },
            "/api/v1/namespaces": {
                "post": {
                    "responses": {
                        "200": {
                            "description": "OK",
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "origConsumes": { "$ref": "#/paths/~1api~1v1~1namespaces~1%7Bname%7D/patch/consumes" },
                                    "origPath": { "$ref": "#/paths/~1api~1v1~1namespaces~1{namespace}~1pods~1{name}" }
                                }
                            }
                        }
                    }
                }
            }
        },
        "definitions": {
            "SharedPatchPath": {
                "type": "object",
                "example": {
                    "patch": {
                        "consumes": ["application/json", "application/merge-patch+json"],
                        "responses": {}
                    }
                }
            }
        }
    });

    let pruned = prune_v2(&snap, &v2);
    assert_eq!(
        pruned["paths"]["/api/v1/namespaces/{name}"]["patch"]["consumes"],
        json!(["application/merge-patch+json"])
    );
    assert_eq!(
        pruned["paths"]["/api/v1/namespaces/{namespace}/pods/{name}"]["patch"]["consumes"],
        json!(["application/merge-patch+json"])
    );

    let props =
        &pruned["paths"]["/api/v1/namespaces"]["post"]["responses"]["200"]["schema"]["properties"];
    assert_eq!(
        resolve_local_ref(&props["origConsumes"], Some(&pruned)),
        Some(&json!([
            "application/json",
            "application/apply-patch+cbor",
            "application/merge-patch+json"
        ]))
    );
    assert_eq!(
        props["origPath"]["$ref"],
        "#/definitions/SharedPatchPath/example"
    );
    assert_eq!(
        resolve_local_ref(&props["origPath"], Some(&pruned)).unwrap()["patch"]["consumes"],
        json!(["application/json", "application/merge-patch+json"])
    );

    assert_all_refs_resolve(&pruned, SchemaLoc::V2);
    super::gnostic::encode_document(&pruned).unwrap();
}

/// R14 P2-2: inlined filtered `requestBody` and materialized `PathItem`
/// candidates are validated with the actual `gnostic_v3` / `gnostic`
/// encoder before installing; malformed example payloads (non-object media
/// type, malformed nested schema/encoding, or invalid path item) retain
/// their original `$ref` so protobuf encoding never fails.
#[test]
fn patch_pruning_validates_inlined_request_body_and_path_item_with_gnostic() {
    let snap = ApiCatalog::builtin().snapshot();
    let v3 = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{name}": { "patch": {
                "requestBody": { "$ref": "#/components/examples/BadMediaType/value" },
                "responses": {}
            } },
            "/api/v1/namespaces/{name}/status": { "patch": {
                "requestBody": { "$ref": "#/components/examples/BadNestedSchema/value" },
                "responses": {}
            } },
            "/api/v1/namespaces/{namespace}/pods/{name}": { "patch": {
                "requestBody": { "$ref": "#/components/examples/BadNestedEncoding/value" },
                "responses": {}
            } },
            "/api/v1/namespaces/{namespace}/pods/{name}/status": {
                "$ref": "#/components/examples/BadPathItem/value"
            },
            "/api/v1/namespaces/{namespace}/configmaps/{name}": { "patch": {
                "requestBody": { "$ref": "#/components/examples/BadUnsupportedOnly/value" },
                "responses": {}
            } }
        },
        "components": {
            "examples": {
                "BadMediaType": {
                    "value": { "content": { "application/merge-patch+json": 42 } }
                },
                "BadNestedSchema": {
                    "value": {
                        "content": {
                            "application/merge-patch+json": { "schema": 42 }
                        }
                    }
                },
                "BadNestedEncoding": {
                    "value": {
                        "content": {
                            "application/merge-patch+json": {
                                "encoding": { "field": 42 }
                            }
                        }
                    }
                },
                "BadPathItem": {
                    "value": {
                        "get": { "parameters": "not-an-array" },
                        "patch": {
                            "requestBody": {
                                "content": {
                                    "application/merge-patch+json": {
                                        "schema": { "type": "object" }
                                    }
                                }
                            },
                            "responses": {}
                        }
                    }
                },
                "BadUnsupportedOnly": {
                    "value": {
                        "content": {
                            "application/apply-patch+cbor": 42,
                            "application/merge-patch+json": {
                                "schema": { "type": "object" }
                            }
                        }
                    }
                }
            }
        }
    });

    // Original doc encodes cleanly because malformed values live inside `Example.value`.
    super::gnostic_v3::encode_document(&v3).unwrap();

    let pruned = prune_v3(&snap, &v3);
    assert_eq!(
        pruned["paths"]["/api/v1/namespaces/{name}"]["patch"]["requestBody"]["$ref"],
        "#/components/examples/BadMediaType/value"
    );
    assert_eq!(
        pruned["paths"]["/api/v1/namespaces/{name}/status"]["patch"]["requestBody"]["$ref"],
        "#/components/examples/BadNestedSchema/value"
    );
    assert_eq!(
        pruned["paths"]["/api/v1/namespaces/{namespace}/pods/{name}"]["patch"]["requestBody"]["$ref"],
        "#/components/examples/BadNestedEncoding/value"
    );
    assert_eq!(
        pruned["paths"]["/api/v1/namespaces/{namespace}/pods/{name}/status"]["$ref"],
        "#/components/examples/BadPathItem/value"
    );
    // Filtering out the bad unsupported media type leaves a valid RequestBody, so it inlines.
    let cm_rb = &pruned["paths"]["/api/v1/namespaces/{namespace}/configmaps/{name}"]["patch"]["requestBody"];
    assert!(cm_rb.get("$ref").is_none());
    let cm_keys: Vec<&String> = cm_rb["content"].as_object().unwrap().keys().collect();
    assert_eq!(cm_keys, ["application/merge-patch+json"]);

    assert_all_refs_resolve(&pruned, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&pruned).unwrap();
}

/// R14 P2-2 (v2): a v2 `PathItem.$ref` whose target fails
/// `gnostic::validate_path_item` retains its `$ref` cleanly.
#[test]
fn v2_patch_path_item_validates_with_gnostic_before_materializing() {
    let snap = ApiCatalog::builtin().snapshot();
    let v2 = json!({
        "swagger": "2.0", "info": { "title": "Kubernetes", "version": "v1" },
        "consumes": ["application/apply-patch+cbor", "application/merge-patch+json"],
        "paths": {
            "/api/v1/namespaces/{name}": {
                "$ref": "#/definitions/BadV2Path/example"
            }
        },
        "definitions": {
            "BadV2Path": {
                "type": "object",
                "example": {
                    "patch": {
                        "parameters": [{ "in": "bogus", "name": "x" }],
                        "responses": {}
                    }
                }
            }
        }
    });
    super::gnostic::encode_document(&v2).unwrap();
    let pruned_v2 = prune_v2(&snap, &v2);
    assert_eq!(
        pruned_v2["paths"]["/api/v1/namespaces/{name}"]["$ref"],
        "#/definitions/BadV2Path/example"
    );
    super::gnostic::encode_document(&pruned_v2).unwrap();
}

/// R14 Minor-1: strict RFC 6901 escape validation rejects any `~` not
/// followed by `0` or `1` (including `~2`, `~~0`, and trailing `~`), even
/// when a literal key with that name exists in the document.
#[test]
fn strict_rfc6901_pointer_unescaping_rejects_malformed_tilde_escapes() {
    assert_eq!(unescape_pointer("plain"), Some("plain".to_owned()));
    assert_eq!(unescape_pointer("a~1b~0c"), Some("a/b~c".to_owned()));
    assert_eq!(unescape_pointer("a~01b"), Some("a~1b".to_owned()));
    assert_eq!(unescape_pointer("a~2b"), None);
    assert_eq!(unescape_pointer("a~"), None);
    assert_eq!(unescape_pointer("a~~0"), None);

    let doc = json!({
        "components": {
            "examples": {
                "a~2b": { "value": { "content": {} } },
                "a~": { "value": { "content": {} } }
            }
        }
    });
    assert_eq!(
        decode_local_pointer("#/components/examples/a~2b/value"),
        None
    );
    assert_eq!(
        decode_local_pointer("#/components/examples/a%7E2b/value"),
        None
    );
    assert_eq!(decode_local_pointer("#/components/examples/a~/value"), None);
    assert_eq!(
        resolve_pointer(&V3_SECTIONS, "#/components/examples/a~2b/value"),
        None
    );
    assert_eq!(
        resolve_json_pointer(&doc, "/components/examples/a~2b/value"),
        None
    );
    assert_eq!(
        resolve_local_ref(
            &json!({ "$ref": "#/components/examples/a~2b/value" }),
            Some(&doc),
        ),
        None
    );
    // Properly RFC 6901-escaped (`~02`) resolves the literal `"a~2b"` key.
    assert_eq!(
        resolve_local_ref(
            &json!({ "$ref": "#/components/examples/a~02b/value" }),
            Some(&doc),
        ),
        Some(&json!({ "content": {} }))
    );
}

/// R14 Minor-2: multi-hop `PathItem.$ref` chain
/// (`Path -> Ref1 (sibling get) -> Ref2 (get + patch)`) preserves outer
/// sibling precedence over inner referenced keys while filtering `patch`
/// cleanly and pruning overridden/unsupported schemas.
#[test]
fn v3_multi_hop_path_item_ref_outer_siblings_take_precedence() {
    let snap = ApiCatalog::builtin().snapshot();
    let v3 = json!({
        "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1" },
        "paths": {
            "/api/v1/namespaces/{name}": {
                "summary": "fromPath",
                "$ref": "#/components/examples/Ref1/value"
            }
        },
        "components": {
            "examples": {
                "Ref1": {
                    "value": {
                        "summary": "fromRef1",
                        "get": {
                            "operationId": "getFromRef1",
                            "responses": {
                                "200": {
                                    "description": "OK",
                                    "content": {
                                        "application/json": {
                                            "schema": { "$ref": "#/components/schemas/Ref1GetSchema" }
                                        }
                                    }
                                }
                            }
                        },
                        "$ref": "#/components/examples/Ref2/value"
                    }
                },
                "Ref2": {
                    "value": {
                        "summary": "fromRef2",
                        "description": "fromRef2",
                        "get": {
                            "operationId": "getFromRef2",
                            "responses": {
                                "200": {
                                    "description": "OK",
                                    "content": {
                                        "application/json": {
                                            "schema": { "$ref": "#/components/schemas/Ref2GetSchema" }
                                        }
                                    }
                                }
                            }
                        },
                        "patch": {
                            "requestBody": {
                                "content": {
                                    "application/apply-patch+cbor": {
                                        "schema": { "$ref": "#/components/schemas/ApplyOnly" }
                                    },
                                    "application/merge-patch+json": {
                                        "schema": { "$ref": "#/components/schemas/MergeBody" }
                                    }
                                }
                            },
                            "responses": {}
                        }
                    }
                }
            },
            "schemas": {
                "Ref1GetSchema": { "type": "object" },
                "Ref2GetSchema": { "type": "object" },
                "ApplyOnly": { "type": "object" },
                "MergeBody": { "type": "object" }
            }
        }
    });

    let pruned = prune_v3(&snap, &v3);
    let item = &pruned["paths"]["/api/v1/namespaces/{name}"];
    assert!(item.get("$ref").is_none());
    assert_eq!(item["summary"], "fromPath");
    assert_eq!(item["description"], "fromRef2");
    assert_eq!(item["get"]["operationId"], "getFromRef1");
    let patch_keys: Vec<&String> = item["patch"]["requestBody"]["content"]
        .as_object()
        .unwrap()
        .keys()
        .collect();
    assert_eq!(patch_keys, ["application/merge-patch+json"]);

    let examples = pruned["components"]["examples"].as_object().unwrap();
    assert!(examples.is_empty());
    let schemas = pruned["components"]["schemas"].as_object().unwrap();
    assert!(schemas.contains_key("Ref1GetSchema"));
    assert!(schemas.contains_key("MergeBody"));
    assert!(!schemas.contains_key("Ref2GetSchema"));
    assert!(!schemas.contains_key("ApplyOnly"));

    assert_all_refs_resolve(&pruned, SchemaLoc::V3);
    super::gnostic_v3::encode_document(&pruned).unwrap();
}
