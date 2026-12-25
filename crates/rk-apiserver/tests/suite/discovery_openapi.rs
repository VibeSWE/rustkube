//! Discovery (legacy + KEP-3352 aggregated v2) and OpenAPI v2 / v3 serving:
//! negotiation, ETag / `304`, gzip, gnostic protobuf, `?hash=` caching,
//! external `openapi.gz` bundles, live catalog invalidation and
//! non-resource RBAC enforcement — at the REST layer and over HTTP.

use std::io::Read as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rk_apiserver::aggregated::{AGGREGATED_JSON, AGGREGATED_PROTOBUF};
use rk_apiserver::catalog::{group_priority, storage_version_hash};
use rk_apiserver::openapi::bundle::{BundleError, OpenApiBundle};
use rk_apiserver::rest::{RestReply, RestRequest, RestResponse};
use rk_apiserver::{
    ApiPipeline, ApiServer, Authorizer, AuthzAttributes, Decision, ResourceInfo, SubresourceInfo,
    VersionInfo,
};
use rk_client_api::Identity;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::KvStore;
use rk_wire::Method;
use rk_wire::protobuf::{WireVal, next_field};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::time::timeout;

fn api() -> ApiPipeline<MvccCacher> {
    ApiPipeline::new(MvccCacher::new())
}

fn admin() -> Identity {
    Identity::new("system:admin").with_group("system:masters")
}

struct Get<'a> {
    target: &'a str,
    accept: &'a str,
    inm: &'a str,
    ae: &'a str,
}

fn get_as<S: KvStore>(api: &ApiPipeline<S>, id: &Identity, g: &Get<'_>) -> RestResponse
where
    S::Watch: 'static,
{
    let req = RestRequest {
        method: Method::Get,
        target: g.target,
        accept: g.accept,
        content_type: "",
        body: &[],
        identity: id,
        user_agent: "",
        raw_items: false,
        if_none_match: g.inm,
        accept_encoding: g.ae,
    };
    match block_on(api.handle(&req)) {
        RestReply::Response(r) => r,
        _ => panic!("unexpected stream reply"),
    }
}

fn get<S: KvStore>(api: &ApiPipeline<S>, target: &str, accept: &str, inm: &str) -> RestResponse
where
    S::Watch: 'static,
{
    get_as(
        api,
        &admin(),
        &Get {
            target,
            accept,
            inm,
            ae: "",
        },
    )
}

fn header<'a>(r: &'a RestResponse, name: &str) -> Option<&'a str> {
    r.headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn body_json(r: &RestResponse) -> Value {
    serde_json::from_slice(&r.body).unwrap()
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

#[test]
fn aggregated_discovery_negotiation_etag_and_304() {
    let api = api();
    for root in ["/api", "/apis"] {
        let r = get(&api, root, AGGREGATED_JSON, "");
        assert_eq!(r.code, 200, "{root}");
        assert_eq!(r.content_type, AGGREGATED_JSON);
        assert_eq!(header(&r, "Vary"), Some("Accept, Accept-Encoding"));
        assert_eq!(header(&r, "Cache-Control"), Some("public"));
        let etag = header(&r, "ETag").unwrap().to_owned();
        assert!(etag.starts_with('"') && etag.ends_with('"') && etag.len() == 130);
        let v = body_json(&r);
        assert_eq!(v["apiVersion"], "apidiscovery.k8s.io/v2");
        assert_eq!(v["kind"], "APIGroupDiscoveryList");
        for it in v["items"].as_array().unwrap() {
            for ver in it["versions"].as_array().unwrap() {
                assert_eq!(ver["freshness"], "Current");
            }
        }
        // If-None-Match: exact, weak, list, wildcard → 304; stale → 200.
        for inm in [
            etag.clone(),
            format!("W/{etag}"),
            format!("\"stale\", {etag}"),
            "*".to_owned(),
        ] {
            let r = get(&api, root, AGGREGATED_JSON, &inm);
            assert_eq!(r.code, 304, "{root} {inm}");
            assert!(r.body.is_empty());
            assert_eq!(header(&r, "ETag"), Some(etag.as_str()));
        }
        assert_eq!(get(&api, root, AGGREGATED_JSON, "\"stale\"").code, 200);
        // A quoted "*" is an opaque tag, not the wildcard.
        assert_eq!(get(&api, root, AGGREGATED_JSON, "\"*\"").code, 200);
        // Protobuf: its own strong ETag (RFC 9110 §8.8.3), k8s\0 envelope.
        let p = get(&api, root, AGGREGATED_PROTOBUF, "");
        assert_eq!(p.code, 200);
        assert_eq!(p.content_type, AGGREGATED_PROTOBUF);
        assert_eq!(header(&p, "Vary"), Some("Accept, Accept-Encoding"));
        let pe = header(&p, "ETag").unwrap().to_owned();
        assert_ne!(pe, etag);
        let u = rk_wire::parse_unknown(&p.body).unwrap();
        assert_eq!(u.kind, "APIGroupDiscoveryList");
        // The JSON validator never revalidates the protobuf representation.
        assert_eq!(get(&api, root, AGGREGATED_PROTOBUF, &etag).code, 200);
        assert_eq!(get(&api, root, AGGREGATED_PROTOBUF, &pe).code, 304);
        assert_eq!(get(&api, root, AGGREGATED_JSON, &pe).code, 200);
    }
    // /api aggregated: one core group with empty metadata.
    let v = body_json(&get(&api, "/api", AGGREGATED_JSON, ""));
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    assert_eq!(v["items"][0]["metadata"], json!({}));
    let pods = v["items"][0]["versions"][0]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["resource"] == "pods")
        .unwrap()
        .clone();
    assert_eq!(
        pods["responseKind"],
        json!({"group": "", "version": "", "kind": "Pod"})
    );
    assert_eq!(pods["singularResource"], "pod");
    assert_eq!(pods["shortNames"], json!(["po"]));
    assert_eq!(pods["categories"], json!(["all"]));
    let subs: Vec<&str> = pods["subresources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["subresource"].as_str().unwrap())
        .collect();
    assert_eq!(
        subs,
        [
            "binding",
            "ephemeralcontainers",
            "eviction",
            "resize",
            "status"
        ]
    );
    assert_eq!(
        pods["subresources"][1]["verbs"],
        json!(["get", "patch", "update"])
    );
    assert_eq!(
        pods["subresources"][3]["verbs"],
        json!(["get", "patch", "update"])
    );
    assert_eq!(
        pods["subresources"][2]["responseKind"],
        json!({"group": "policy", "version": "v1", "kind": "Eviction"})
    );
}

#[test]
fn discovery_quality_weights_fallback_and_406() {
    let api = api();
    // Aggregated preferred by q.
    let r = get(
        &api,
        "/apis",
        &format!("application/json;q=0.5, {AGGREGATED_JSON};q=0.9"),
        "",
    );
    assert_eq!(r.content_type, AGGREGATED_JSON);
    // Legacy preferred by q.
    let r = get(
        &api,
        "/apis",
        &format!("{AGGREGATED_JSON};q=0.4, application/json;q=0.8"),
        "",
    );
    assert_eq!(r.content_type, "application/json");
    assert_eq!(header(&r, "Vary"), Some("Accept"));
    assert_eq!(body_json(&r)["kind"], "APIGroupList");
    // kubectl's header: v2 first, v2beta1 never served, legacy fallback.
    let kubectl = format!(
        "{AGGREGATED_PROTOBUF},{AGGREGATED_JSON},application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList,application/json"
    );
    assert_eq!(
        get(&api, "/apis", &kubectl, "").content_type,
        AGGREGATED_PROTOBUF
    );
    let beta = "application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList";
    assert_eq!(get(&api, "/apis", beta, "").code, 406);
    assert_eq!(
        get(&api, "/apis", &format!("{beta},application/json"), "").content_type,
        "application/json"
    );
    assert_eq!(get(&api, "/apis", "text/html", "").code, 406);
    // Every clause is weighed: an unusable legacy clause never hides a valid
    // aggregated fallback.
    for root in ["/api", "/apis"] {
        let r = get(
            &api,
            root,
            &format!("application/json;stream=invalid, {AGGREGATED_JSON};q=0.8"),
            "",
        );
        assert_eq!(r.code, 200, "{root}");
        assert_eq!(r.content_type, AGGREGATED_JSON, "{root}");
        assert_eq!(body_json(&r)["kind"], "APIGroupDiscoveryList");
    }
    // Aggregated discovery is served only at the roots.
    assert_eq!(get(&api, "/apis/apps/v1", AGGREGATED_JSON, "").code, 406);
    // No Accept → legacy JSON.
    let r = get(&api, "/api", "", "");
    assert_eq!(body_json(&r)["kind"], "APIVersions");
    assert_eq!(body_json(&r)["versions"], json!(["v1"]));
}

/// Every legacy discovery document serializes its OpenAPI array fields as
/// JSON arrays, never `null`: the generated Python (Pydantic) and Java
/// (`client-java`) models reject `"serverAddressByClientCIDRs": null` on
/// `/api` with a validation error before any request is made.
#[test]
fn legacy_discovery_array_fields_are_never_null() {
    fn assert_no_null(v: &Value, path: &str) {
        match v {
            Value::Null => panic!("{path} is null"),
            Value::Array(xs) => {
                for (i, x) in xs.iter().enumerate() {
                    assert_no_null(x, &format!("{path}[{i}]"));
                }
            }
            Value::Object(m) => {
                for (k, x) in m {
                    assert_no_null(x, &format!("{path}.{k}"));
                }
            }
            _ => {}
        }
    }
    let api = api();
    let root = body_json(&get(&api, "/api", "application/json", ""));
    assert_eq!(root["kind"], "APIVersions");
    assert!(
        root["serverAddressByClientCIDRs"].is_array(),
        "/api serverAddressByClientCIDRs must be an array: {root}"
    );
    assert!(root["versions"].is_array(), "{root}");
    assert_no_null(&root, "/api");

    let groups = body_json(&get(&api, "/apis", "application/json", ""));
    assert_no_null(&groups, "/apis");
    let mut docs = vec!["/api/v1".to_owned()];
    for g in groups["groups"].as_array().unwrap() {
        assert!(g["versions"].is_array(), "{g}");
        // `omitempty` on APIGroup: absent or an array, never null.
        let cidrs = g.get("serverAddressByClientCIDRs");
        assert!(cidrs.is_none_or(Value::is_array), "{g}");
        let name = g["name"].as_str().unwrap();
        docs.push(format!("/apis/{name}"));
        for v in g["versions"].as_array().unwrap() {
            docs.push(format!("/apis/{}", v["groupVersion"].as_str().unwrap()));
        }
    }
    for target in &docs {
        let r = get(&api, target, "application/json", "");
        assert_eq!(r.code, 200, "{target}");
        let doc = body_json(&r);
        assert_no_null(&doc, target);
        if doc["kind"] == "APIGroup" {
            assert!(doc["versions"].is_array(), "{target}");
            let cidrs = doc.get("serverAddressByClientCIDRs");
            assert!(cidrs.is_none_or(Value::is_array), "{target}");
        } else {
            assert_eq!(doc["kind"], "APIResourceList", "{target}");
            for res in doc["resources"].as_array().unwrap() {
                assert!(res["verbs"].is_array(), "{target}: {res}");
                for k in ["shortNames", "categories"] {
                    assert!(res.get(k).is_none_or(Value::is_array), "{target}: {res}");
                }
            }
        }
    }
}

#[test]
fn legacy_discovery_documents_match_upstream() {
    let api = api();
    let v = body_json(&get(&api, "/apis", "application/json", ""));
    let groups: Vec<&str> = v["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["name"].as_str().unwrap())
        .collect();
    // kube-aggregator priority order.
    assert_eq!(
        groups,
        [
            "apps",
            "events.k8s.io",
            "autoscaling",
            "batch",
            "certificates.k8s.io",
            "networking.k8s.io",
            "policy",
            "rbac.authorization.k8s.io",
            "storage.k8s.io",
            "admissionregistration.k8s.io",
            "scheduling.k8s.io",
            "coordination.k8s.io",
            "node.k8s.io",
            "discovery.k8s.io",
            "flowcontrol.apiserver.k8s.io",
            "storagemigration.k8s.io",
        ]
    );
    let core = body_json(&get(&api, "/api/v1", "application/json", ""));
    let rs = core["resources"].as_array().unwrap();
    let names: Vec<&str> = rs.iter().map(|r| r["name"].as_str().unwrap()).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted, "installer order");
    let find = |n: &str| rs.iter().find(|r| r["name"] == n).unwrap().clone();
    let pods = find("pods");
    assert_eq!(pods["storageVersionHash"], "xPOwRZ+Yhw8=");
    assert_eq!(
        pods["verbs"],
        json!([
            "create",
            "delete",
            "deletecollection",
            "get",
            "list",
            "patch",
            "update",
            "watch"
        ])
    );
    let status = find("pods/status");
    assert_eq!(status["singularName"], "");
    assert!(status.get("storageVersionHash").is_none());
    assert_eq!(status["verbs"], json!(["get", "patch", "update"]));
    let ns = find("namespaces");
    assert!(
        !ns["verbs"]
            .as_array()
            .unwrap()
            .contains(&json!("deletecollection"))
    );
    assert_eq!(find("namespaces/finalize")["verbs"], json!(["update"]));
    let apps = body_json(&get(&api, "/apis/apps/v1", "application/json", ""));
    let scale = apps["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "deployments/scale")
        .unwrap()
        .clone();
    assert_eq!(
        (
            scale["group"].as_str(),
            scale["version"].as_str(),
            scale["kind"].as_str()
        ),
        (Some("autoscaling"), Some("v1"), Some("Scale"))
    );
    let ev = body_json(&get(&api, "/apis/events.k8s.io/v1", "application/json", ""));
    // Cohabiting events.k8s.io/v1 events are stored as core/v1.
    assert_eq!(ev["resources"][0]["storageVersionHash"], "r2yiGXH7wu8=");
    let g = body_json(&get(&api, "/apis/apps", "application/json", ""));
    assert_eq!(g["kind"], "APIGroup");
    assert_eq!(g["preferredVersion"]["groupVersion"], "apps/v1");
    assert_eq!(
        get(
            &api,
            "/apis/internal.apiserver.k8s.io",
            "application/json",
            ""
        )
        .code,
        404
    );
    // `storagemigration.k8s.io` serves `v1` only (`v1beta1` is off upstream).
    assert_eq!(
        get(
            &api,
            "/apis/storagemigration.k8s.io/v1beta1",
            "application/json",
            ""
        )
        .code,
        404
    );
    assert_eq!(get(&api, "/apis/apps/v2", "application/json", "").code, 404);
    // Protobuf legacy discovery.
    let p = get(&api, "/api/v1", "application/vnd.kubernetes.protobuf", "");
    assert_eq!(p.content_type, "application/vnd.kubernetes.protobuf");
    assert_eq!(
        rk_wire::parse_unknown(&p.body).unwrap().kind,
        "APIResourceList"
    );
}

#[test]
fn storage_version_hash_golden_vectors() {
    // Values served by upstream kube-apiserver for these GVKs.
    for (g, v, k, want) in [
        ("", "v1", "Pod", "xPOwRZ+Yhw8="),
        ("apps", "v1", "Deployment", "8aSe+NMegvE="),
        ("", "v1", "Namespace", "Q3oi5N2YM8M="),
        ("", "v1", "Event", "r2yiGXH7wu8="),
    ] {
        assert_eq!(storage_version_hash(g, v, k), want, "{g}/{v}/{k}");
    }
}

// ---------------------------------------------------------------------------
// OpenAPI v2
// ---------------------------------------------------------------------------

/// Minimal protobuf reader over `next_field`.
fn fields(b: &[u8]) -> Vec<(u32, WireVal<'_>)> {
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        out.push(next_field(b, &mut i).unwrap());
    }
    out
}

fn bytes_of(b: &[u8], tag: u32) -> Vec<&[u8]> {
    fields(b)
        .into_iter()
        .filter_map(|(t, v)| match (t == tag, v) {
            (true, WireVal::Bytes(x)) => Some(x),
            _ => None,
        })
        .collect()
}

fn str_of(b: &[u8], tag: u32) -> &str {
    bytes_of(b, tag)
        .first()
        .map_or("", |x| core::str::from_utf8(x).unwrap())
}

/// `repeated Named* { name = 1; value = 2 }` lookup.
fn named<'a>(b: &'a [u8], tag: u32, name: &str) -> Option<&'a [u8]> {
    bytes_of(b, tag)
        .into_iter()
        .find(|e| str_of(e, 1) == name)
        .and_then(|e| bytes_of(e, 2).first().copied())
}

/// The `Any.yaml` of vendor extension `name` (tag `tag`) parsed as JSON.
fn vendor_ext(b: &[u8], tag: u32, name: &str) -> Value {
    let any = named(b, tag, name).unwrap();
    serde_json::from_str(str_of(any, 2).trim_end()).unwrap()
}

#[test]
fn openapi_v2_json_protobuf_gzip_and_304() {
    let api = api();
    let j = get(&api, "/openapi/v2", "application/json", "");
    assert_eq!(j.code, 200);
    assert_eq!(j.content_type, "application/json");
    assert_eq!(header(&j, "Vary"), Some("Accept, Accept-Encoding"));
    let etag = header(&j, "ETag").unwrap().to_owned();
    let doc = body_json(&j);
    assert_eq!(doc["swagger"], "2.0");
    assert_eq!(doc["info"]["version"], "v1.38.0");
    let pod = &doc["definitions"]["io.k8s.api.core.v1.Pod"];
    assert_eq!(
        pod["x-kubernetes-group-version-kind"],
        json!([{"group": "", "kind": "Pod", "version": "v1"}])
    );
    let containers = &doc["definitions"]["io.k8s.api.core.v1.PodSpec"]["properties"]["containers"];
    assert_eq!(containers["x-kubernetes-patch-strategy"], "merge");
    assert_eq!(containers["x-kubernetes-patch-merge-key"], "name");
    assert_eq!(
        doc["definitions"]["io.k8s.api.storagemigration.v1.StorageVersionMigration"]["x-kubernetes-group-version-kind"],
        json!([{"group": "storagemigration.k8s.io", "kind": "StorageVersionMigration", "version": "v1"}])
    );
    assert!(
        doc["definitions"]
            .get("io.k8s.api.storagemigration.v1beta1.StorageVersionMigration")
            .is_none()
    );
    // Alias media type and 304 variants.
    let alias = get(
        &api,
        "/openapi/v2",
        "application/com.github.proto-openapi.spec.v2@v1.0+json",
        "",
    );
    assert_eq!(alias.body, j.body);
    assert_eq!(
        get(&api, "/openapi/v2", "application/json", &etag).code,
        304
    );
    assert_eq!(
        get(
            &api,
            "/openapi/v2",
            "application/json",
            &format!("W/\"x\", W/{etag}")
        )
        .code,
        304
    );

    // Protobuf (kubectl's Accept) — decode `openapi.v2.Document`.
    let p = get(
        &api,
        "/openapi/v2",
        "application/com.github.proto-openapi.spec.v2@v1.0+protobuf",
        "",
    );
    assert_eq!(p.code, 200);
    assert_eq!(
        p.content_type,
        "application/com.github.proto-openapi.spec.v2.v1.0+protobuf"
    );
    let pe = header(&p, "ETag").unwrap().to_owned();
    assert_ne!(pe, etag, "per-representation validators");
    let d = &p.body[..];
    assert_eq!(str_of(d, 1), "2.0");
    let info = bytes_of(d, 2)[0];
    assert_eq!(
        (str_of(info, 1), str_of(info, 2)),
        ("Kubernetes", "v1.38.0")
    );
    let paths = bytes_of(d, 8)[0];
    let pods_path = named(paths, 2, "/api/v1/namespaces/{namespace}/pods").unwrap();
    let list_op = bytes_of(pods_path, 2)[0];
    assert_eq!(str_of(list_op, 5), "listCoreV1NamespacedPod");
    assert_eq!(
        vendor_ext(list_op, 13, "x-kubernetes-action"),
        json!("list")
    );
    let defs = bytes_of(d, 9)[0];
    let pod = named(defs, 1, "io.k8s.api.core.v1.Pod").unwrap();
    assert_eq!(
        vendor_ext(pod, 31, "x-kubernetes-group-version-kind"),
        json!([{"group": "", "kind": "Pod", "version": "v1"}])
    );
    let spec = named(defs, 1, "io.k8s.api.core.v1.PodSpec").unwrap();
    let props = bytes_of(spec, 25)[0];
    let c = named(props, 1, "containers").unwrap();
    assert_eq!(
        vendor_ext(c, 31, "x-kubernetes-patch-strategy"),
        json!("merge")
    );
    assert_eq!(
        vendor_ext(c, 31, "x-kubernetes-patch-merge-key"),
        json!("name")
    );
    // Every definition of the JSON document is present in the protobuf.
    assert_eq!(
        bytes_of(defs, 1).len(),
        doc["definitions"].as_object().unwrap().len()
    );
    assert_eq!(
        get(
            &api,
            "/openapi/v2",
            "application/com.github.proto-openapi.spec.v2@v1.0+protobuf",
            &pe
        )
        .code,
        304
    );

    // gzip content-coding: its own ETag, decompresses to the identity body.
    let gz_get = |inm: &str| {
        get_as(
            &api,
            &admin(),
            &Get {
                target: "/openapi/v2",
                accept: "application/json",
                inm,
                ae: "gzip, deflate",
            },
        )
    };
    let gz = gz_get("");
    assert_eq!(header(&gz, "Content-Encoding"), Some("gzip"));
    let gze = header(&gz, "ETag").unwrap().to_owned();
    assert_eq!(gze, format!("{}-gzip\"", etag.trim_end_matches('"')));
    // Identity and gzip validators never cross-match.
    assert_eq!(gz_get(&etag).code, 200);
    assert_eq!(gz_get(&gze).code, 304);
    assert_eq!(get(&api, "/openapi/v2", "application/json", &gze).code, 200);
    let mut plain = Vec::new();
    flate2::read::GzDecoder::new(&gz.body[..])
        .read_to_end(&mut plain)
        .unwrap();
    assert_eq!(plain, j.body);
    assert!(gz.body.len() < j.body.len() / 4);
    // Not acceptable.
    assert_eq!(get(&api, "/openapi/v2", "text/plain", "").code, 406);
    assert_eq!(
        get(&api, "/openapi/v2", "application/json;q=0", "").code,
        406
    );
    // RFC 9110 §12.5.1: the explicit JSON exclusion beats `*/*`.
    let r = get(&api, "/openapi/v2", "application/json;q=0, */*;q=1", "");
    assert_eq!(r.code, 200);
    assert_eq!(
        r.content_type,
        "application/com.github.proto-openapi.spec.v2.v1.0+protobuf"
    );
    assert_eq!(
        get(&api, "/openapi/v2", "*/*;q=0.5, application/json", "").content_type,
        "application/json"
    );
}

// ---------------------------------------------------------------------------
// OpenAPI v3
// ---------------------------------------------------------------------------

#[test]
fn openapi_v3_index_hash_immutable_and_404() {
    let api = api();
    let idx = get(&api, "/openapi/v3", "application/json", "");
    assert_eq!(idx.code, 200);
    let v = body_json(&idx);
    let paths = v["paths"].as_object().unwrap();
    for k in [
        "api",
        "api/v1",
        "apis",
        "apis/apps",
        "apis/apps/v1",
        "apis/policy/v1",
    ] {
        assert!(paths.contains_key(k), "{k}");
    }
    assert!(paths.contains_key("apis/storagemigration.k8s.io/v1"));
    assert!(!paths.contains_key("apis/storagemigration.k8s.io/v1beta1"));
    let url = paths["apis/apps/v1"]["serverRelativeURL"]
        .as_str()
        .unwrap()
        .to_owned();
    let hash = url.split_once("?hash=").unwrap().1.to_owned();
    assert_eq!(hash.len(), 128);

    // Hash-pinned: immutable caching.
    let r = get(&api, &url, "application/json", "");
    assert_eq!(r.code, 200);
    assert_eq!(header(&r, "Cache-Control"), Some("public, immutable"));
    assert!(header(&r, "Expires").unwrap().ends_with(" GMT"));
    assert_eq!(header(&r, "ETag").unwrap(), format!("\"{hash}\""));
    let doc = body_json(&r);
    assert_eq!(doc["openapi"], "3.0.0");
    let schemas = doc["components"]["schemas"].as_object().unwrap();
    assert_eq!(
        schemas["io.k8s.api.apps.v1.Deployment"]["x-kubernetes-group-version-kind"],
        json!([{"group": "apps", "kind": "Deployment", "version": "v1"}])
    );
    assert!(!schemas.contains_key("io.k8s.api.core.v1.Pod"));
    // Without ?hash: no immutable caching, still ETag / 304.
    let plain = get(&api, "/openapi/v3/apis/apps/v1", "application/json", "");
    assert_eq!(header(&plain, "Cache-Control"), None);
    assert_eq!(plain.body, r.body);
    assert_eq!(
        get(&api, "/openapi/v3/apis/apps/v1", "", &format!("\"{hash}\"")).code,
        304
    );
    // Stale hash → 301 to the current one.
    let stale = get(
        &api,
        "/openapi/v3/apis/apps/v1?hash=DEADBEEF",
        "application/json",
        "",
    );
    assert_eq!(stale.code, 301);
    assert_eq!(header(&stale, "Location"), Some(url.as_str()));
    // Unknown group-version → 404; neither JSON nor protobuf → 406.
    assert_eq!(
        get(
            &api,
            "/openapi/v3/apis/storagemigration.k8s.io/v1beta1",
            "application/json",
            ""
        )
        .code,
        404
    );
    assert_eq!(
        get(&api, "/openapi/v3/apis/apps/v1", "text/html", "").code,
        406
    );
    // Core v3 document carries the pod paths and v3 bodies.
    let core = body_json(&get(&api, "/openapi/v3/api/v1", "application/json", ""));
    let post = &core["paths"]["/api/v1/namespaces/{namespace}/pods"]["post"];
    assert_eq!(
        post["requestBody"]["content"]["*/*"]["schema"]["$ref"],
        "#/components/schemas/io.k8s.api.core.v1.Pod"
    );
    assert_eq!(
        post["responses"]["201"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/io.k8s.api.core.v1.Pod"
    );
}

// ---------------------------------------------------------------------------
// External openapi.gz bundles
// ---------------------------------------------------------------------------

fn gz(data: &[u8]) -> Vec<u8> {
    rk_apiserver::httpcache::gzip(data)
}

/// A bundle shaped like a full upstream dump: the built-in v2 document plus
/// unserved `storagemigration.k8s.io/v1beta1` paths / definitions and an upstream-only description.
fn upstream_like_bundle() -> Vec<u8> {
    let api = api();
    let mut v2 = body_json(&get(&api, "/openapi/v2", "application/json", ""));
    v2["paths"]["/apis/storagemigration.k8s.io/v1beta1/storageversionmigrations"] = json!({
        "get": { "operationId": "listStoragemigrationV1beta1StorageVersionMigration", "responses": { "200": { "description": "OK", "schema": { "$ref": "#/definitions/io.k8s.api.storagemigration.v1beta1.StorageVersionMigrationList" } } } }
    });
    v2["definitions"]["io.k8s.api.storagemigration.v1beta1.StorageVersionMigrationList"] = json!({
        "type": "object",
        "properties": { "items": { "type": "array", "items": { "$ref": "#/definitions/io.k8s.api.storagemigration.v1beta1.StorageVersionMigration" } } },
        "x-kubernetes-group-version-kind": [{ "group": "storagemigration.k8s.io", "kind": "StorageVersionMigrationList", "version": "v1beta1" }]
    });
    v2["definitions"]["io.k8s.api.storagemigration.v1beta1.StorageVersionMigration"] = json!({
        "type": "object",
        "x-kubernetes-group-version-kind": [{ "group": "storagemigration.k8s.io", "kind": "StorageVersionMigration", "version": "v1beta1" }]
    });
    v2["definitions"]["io.k8s.api.core.v1.Pod"]["description"] =
        json!("Pod is a collection of containers that can run on a host.");
    let apps_v3 = body_json(&get(
        &api,
        "/openapi/v3/apis/apps/v1",
        "application/json",
        "",
    ));
    let bundle = json!({
        "openapi_v2": v2,
        "openapi_v3": {
            "apis/apps/v1": apps_v3,
            "apis/storagemigration.k8s.io/v1beta1": { "openapi": "3.0.0", "info": { "title": "Kubernetes", "version": "v1.38.0" }, "paths": {} }
        }
    });
    gz(&serde_json::to_vec(&bundle).unwrap())
}

#[test]
fn external_openapi_bundle_is_pruned_and_served() {
    let bundle = OpenApiBundle::from_gzip(&upstream_like_bundle()).unwrap();
    let api = api().with_openapi_bundle(bundle);
    let doc = body_json(&get(&api, "/openapi/v2", "application/json", ""));
    // Upstream text kept, unserved storagemigration.k8s.io/v1beta1 pruned.
    assert_eq!(
        doc["definitions"]["io.k8s.api.core.v1.Pod"]["description"],
        "Pod is a collection of containers that can run on a host."
    );
    assert!(
        doc["paths"]
            .get("/apis/storagemigration.k8s.io/v1beta1/storageversionmigrations")
            .is_none()
    );
    assert!(
        doc["definitions"]
            .get("io.k8s.api.storagemigration.v1beta1.StorageVersionMigration")
            .is_none()
    );
    assert!(
        doc["definitions"]
            .get("io.k8s.api.storagemigration.v1beta1.StorageVersionMigrationList")
            .is_none()
    );
    assert!(
        doc["paths"]
            .get("/api/v1/namespaces/{namespace}/pods")
            .is_some()
    );
    // Protobuf of the bundle.
    let p = get(
        &api,
        "/openapi/v2",
        "application/com.github.proto-openapi.spec.v2@v1.0+protobuf",
        "",
    );
    let defs = bytes_of(&p.body, 9)[0];
    let pod = named(defs, 1, "io.k8s.api.core.v1.Pod").unwrap();
    assert_eq!(
        str_of(pod, 4),
        "Pod is a collection of containers that can run on a host."
    );
    // v3: bundled apps/v1 served, unserved storagemigration.k8s.io/v1beta1 not indexed, core
    // generated (not in the bundle).
    let idx = body_json(&get(&api, "/openapi/v3", "application/json", ""));
    assert!(
        idx["paths"]
            .get("apis/storagemigration.k8s.io/v1beta1")
            .is_none()
    );
    assert!(idx["paths"].get("api/v1").is_some());
    assert_eq!(
        get(
            &api,
            "/openapi/v3/apis/storagemigration.k8s.io/v1beta1",
            "",
            ""
        )
        .code,
        404
    );
}

#[test]
fn bundle_decompression_cap_and_corrupt_archives_fail_closed() {
    let good = upstream_like_bundle();
    // Bounded decompression (gzip bomb guard).
    let e: BundleError = OpenApiBundle::from_gzip_with_limit(&good, 4096).unwrap_err();
    assert!(e.message().contains("exceeds"), "{e}");
    let bomb = gz(&vec![b' '; 16 * 1024 * 1024]);
    assert!(OpenApiBundle::from_gzip_with_limit(&bomb, 1024 * 1024).is_err());
    // Corrupt trailer / truncated stream / bad magic / not JSON.
    let mut bad_crc = good.clone();
    let n = bad_crc.len();
    bad_crc[n - 5] ^= 0x5a;
    assert!(OpenApiBundle::from_gzip(&bad_crc).is_err());
    assert!(OpenApiBundle::from_gzip(&good[..good.len() / 3]).is_err());
    assert!(OpenApiBundle::from_gzip(&good[2..]).is_err());
    assert!(OpenApiBundle::from_gzip(&gz(b"not json")).is_err());
    // From a file.
    let dir = std::env::temp_dir().join(format!("rk-openapi-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("openapi.gz");
    std::fs::write(&path, &good).unwrap();
    assert!(OpenApiBundle::from_path(&path).is_ok());
    std::fs::write(&path, &bad_crc).unwrap();
    assert!(OpenApiBundle::from_path(&path).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(OpenApiBundle::from_path(&dir.join("missing.gz")).is_err());
}

// ---------------------------------------------------------------------------
// Live catalog invalidation (CRD-ready)
// ---------------------------------------------------------------------------

fn crontabs() -> VersionInfo {
    VersionInfo {
        version: "v1".to_owned(),
        resources: vec![ResourceInfo {
            resource: "crontabs".to_owned(),
            singular: "crontab".to_owned(),
            kind: "CronTab".to_owned(),
            list_kind: "CronTabList".to_owned(),
            namespaced: true,
            verbs: [
                "create",
                "delete",
                "deletecollection",
                "get",
                "list",
                "patch",
                "update",
                "watch",
            ]
            .map(str::to_owned)
            .to_vec(),
            short_names: vec!["ct".to_owned()],
            categories: vec!["all".to_owned()],
            storage_version_hash: storage_version_hash("stable.example.com", "v1", "CronTab"),
            subresources: vec![SubresourceInfo {
                name: "status".to_owned(),
                group: String::new(),
                version: String::new(),
                kind: "CronTab".to_owned(),
                verbs: ["get", "patch", "update"].map(str::to_owned).to_vec(),
            }],
            delete_returns_object: true,
            json_only: false,
            schema: Some(ResourceInfo::encode_schema(&json!({
                "type": "object",
                "properties": { "spec": { "type": "object", "properties": { "cronSpec": { "type": "string" } } } }
            }))),
        }],
    }
}

#[test]
fn catalog_changes_rotate_etags_and_documents() {
    let api = api();
    let agg0 = get(&api, "/apis", AGGREGATED_JSON, "");
    let e0 = header(&agg0, "ETag").unwrap().to_owned();
    let v2_0 = get(&api, "/openapi/v2", "application/json", "");
    let v2e0 = header(&v2_0, "ETag").unwrap().to_owned();
    let gen0 = api.catalog().generation();

    api.catalog().install(
        "stable.example.com",
        group_priority("stable.example.com"),
        &crontabs(),
    );
    assert_eq!(api.catalog().generation(), gen0 + 1);
    // The client's cached ETag no longer matches.
    let agg1 = get(&api, "/apis", AGGREGATED_JSON, &e0);
    assert_eq!(agg1.code, 200);
    assert_ne!(header(&agg1, "ETag").unwrap(), e0);
    let v = body_json(&agg1);
    let last = v["items"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["metadata"]["name"], "stable.example.com");
    assert_eq!(
        last["versions"][0]["resources"][0]["shortNames"],
        json!(["ct"])
    );
    let rl = body_json(&get(
        &api,
        "/apis/stable.example.com/v1",
        "application/json",
        "",
    ));
    assert_eq!(rl["resources"][1]["name"], "crontabs/status");
    let groups = body_json(&get(&api, "/apis", "application/json", ""));
    assert_eq!(
        groups["groups"].as_array().unwrap().last().unwrap()["name"],
        "stable.example.com"
    );
    let v2 = get(&api, "/openapi/v2", "application/json", &v2e0);
    assert_eq!(v2.code, 200);
    let doc = body_json(&v2);
    let ct = &doc["definitions"]["com.example.stable.v1.CronTab"];
    assert_eq!(
        ct["properties"]["spec"]["properties"]["cronSpec"]["type"],
        "string"
    );
    assert_eq!(
        ct["properties"]["metadata"]["$ref"],
        "#/definitions/io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta"
    );
    assert_eq!(
        doc["paths"]["/apis/stable.example.com/v1/namespaces/{namespace}/crontabs"]["get"]["operationId"],
        "listStableExampleComV1NamespacedCronTab"
    );
    let patch = &doc["paths"]["/apis/stable.example.com/v1/namespaces/{namespace}/crontabs/{name}"]
        ["patch"];
    assert!(
        !patch["consumes"]
            .as_array()
            .unwrap()
            .contains(&json!("application/strategic-merge-patch+json"))
    );
    let idx = body_json(&get(&api, "/openapi/v3", "application/json", ""));
    assert!(idx["paths"].get("apis/stable.example.com/v1").is_some());
    let v3 = body_json(&get(&api, "/openapi/v3/apis/stable.example.com/v1", "", ""));
    assert!(
        v3["components"]["schemas"]
            .get("com.example.stable.v1.CronTabList")
            .is_some()
    );

    assert!(api.catalog().uninstall("stable.example.com", "v1"));
    assert_eq!(
        get(&api, "/apis/stable.example.com/v1", "application/json", "").code,
        404
    );
    assert_eq!(
        get(&api, "/apis/stable.example.com", "application/json", "").code,
        404
    );
    assert_eq!(
        get(&api, "/openapi/v3/apis/stable.example.com/v1", "", "").code,
        404
    );
    // Back to the original content → the original ETags.
    assert_eq!(get(&api, "/apis", AGGREGATED_JSON, &e0).code, 304);
    assert_eq!(
        get(&api, "/openapi/v2", "application/json", &v2e0).code,
        304
    );
}

// ---------------------------------------------------------------------------
// Non-resource RBAC (bootstrap policy)
// ---------------------------------------------------------------------------

/// The upstream bootstrap RBAC policy as the server authorizer.
struct BootstrapRbac(rk_authz::RbacSnapshot);

impl BootstrapRbac {
    fn new() -> Self {
        use rk_authz::bootstrap;
        Self(rk_authz::compile_snapshot(
            &bootstrap::cluster_roles(),
            &bootstrap::cluster_role_bindings(),
            &bootstrap::roles(),
            &bootstrap::role_bindings(),
        ))
    }
}

impl Authorizer for BootstrapRbac {
    fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
        let user = rk_authz::user_info(a.identity);
        let target = if a.resource_request {
            rk_authz::Target::Resource(rk_authz::ResourceAttrs {
                group: a.api_group,
                resource: a.resource,
                subresource: a.subresource,
                name: a.name,
            })
        } else {
            rk_authz::Target::NonResource { path: a.path }
        };
        let req = rk_authz::AuthzRequest {
            user,
            verb: a.verb,
            namespace: a.namespace,
            target,
        };
        if self.0.authorize(&req) == rk_authz::Decision::Allow {
            Decision::Allow
        } else {
            Decision::Deny(String::new())
        }
    }
}

#[test]
fn non_resource_rbac_guards_discovery_and_openapi() {
    let api = api().with_authorizer(BootstrapRbac::new());
    let authed = Identity::new("alice").with_group("system:authenticated");
    let anon = Identity::new("system:anonymous").with_group("system:unauthenticated");
    let targets = [
        ("/api", AGGREGATED_JSON),
        ("/apis", AGGREGATED_JSON),
        ("/apis/apps/v1", "application/json"),
        ("/openapi/v2", "application/json"),
        ("/openapi/v3", "application/json"),
        ("/openapi/v3/apis/apps/v1", "application/json"),
    ];
    for (target, accept) in targets {
        let g = Get {
            target,
            accept,
            inm: "",
            ae: "",
        };
        // system:discovery (bound to system:authenticated) allows them.
        assert_eq!(get_as(&api, &authed, &g).code, 200, "{target}");
        // system:public-info-viewer does not.
        let r = get_as(&api, &anon, &g);
        assert_eq!(r.code, 403, "{target}");
        let s = body_json(&r);
        assert_eq!(s["reason"], "Forbidden");
        assert!(
            s["message"].as_str().unwrap().contains(target),
            "{}",
            s["message"]
        );
    }
    // /version stays public.
    let g = Get {
        target: "/version",
        accept: "application/json",
        inm: "",
        ae: "",
    };
    assert_eq!(get_as(&api, &anon, &g).code, 200);
}

/// Audit round 2 DO1: `/.well-known/openid-configuration` and
/// `/openid/v1/jwks` are served from the pipeline's ServiceAccount issuer
/// (upstream `pkg/routes/openidmetadata.go`): bootstrap RBAC lets every
/// ServiceAccount `get` them, the documents carry upstream's media types and
/// `Cache-Control`, and the key set verifies a token the issuer minted.
#[test]
fn do1_service_account_issuer_discovery_served() {
    use rk_authn::{
        AllowAllBoundObjects, IssueTokenParams, JwksDocument, ServiceAccountTokenAuthenticator,
        SigningKey, SigningKeyRing, SystemClock,
    };
    let key = SigningKey::generate().unwrap();
    let kid = key.kid().to_owned();
    let issuer = Arc::new(
        ServiceAccountTokenAuthenticator::new(
            "https://kubernetes.default.svc",
            Arc::new(SigningKeyRing::new(key)),
        )
        .unwrap(),
    );
    let sa = Identity::new("system:serviceaccount:ns:lowpriv")
        .with_group("system:serviceaccounts")
        .with_group("system:serviceaccounts:ns")
        .with_group("system:authenticated");
    let anon = Identity::new("system:anonymous").with_group("system:unauthenticated");
    let g = |target| Get {
        target,
        accept: "*/*",
        inm: "",
        ae: "",
    };

    // No issuer: the routes are not installed.
    let bare = api().with_authorizer(BootstrapRbac::new());
    assert_eq!(get_as(&bare, &sa, &g("/openid/v1/jwks")).code, 404);
    // An issuer without an external address / JWKS URI cannot render the
    // document: upstream skips installing the endpoints.
    let api = api()
        .with_authorizer(BootstrapRbac::new())
        .with_token_issuer(Arc::clone(&issuer));
    assert_eq!(
        get_as(&api, &sa, &g("/.well-known/openid-configuration")).code,
        404
    );
    issuer.set_external_address("10.1.2.3:6443").unwrap();

    for p in [
        "/.well-known/openid-configuration",
        "/.well-known/openid-configuration/",
    ] {
        let r = get_as(&api, &sa, &g(p));
        assert_eq!(r.code, 200, "{p}");
        assert_eq!(r.content_type, "application/json");
        assert_eq!(header(&r, "Cache-Control"), Some("public, max-age=3600"));
        assert_eq!(
            body_json(&r),
            json!({
                "issuer": "https://kubernetes.default.svc",
                "jwks_uri": "https://10.1.2.3:6443/openid/v1/jwks",
                "response_types_supported": ["id_token"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["ES256"],
            })
        );
        // Bootstrap RBAC binds the role to system:serviceaccounts only.
        assert_eq!(get_as(&api, &anon, &g(p)).code, 403, "{p}");
    }
    let r = get_as(&api, &sa, &g("/openid/v1/jwks/"));
    assert_eq!(r.code, 200);
    assert_eq!(r.content_type, "application/jwk-set+json");
    assert_eq!(header(&r, "Cache-Control"), Some("public, max-age=3600"));
    let jwks = JwksDocument::from_json(core::str::from_utf8(&r.body).unwrap()).unwrap();
    assert_eq!(jwks.keys.len(), 1);
    assert_eq!(jwks.keys[0].kid, kid);
    let verifier = ServiceAccountTokenAuthenticator::new(
        "https://kubernetes.default.svc",
        Arc::new(SigningKeyRing::new(SigningKey::generate().unwrap())),
    )
    .unwrap();
    for k in jwks.to_verification_keys().unwrap() {
        verifier.key_ring().add_verification_key(k).unwrap();
    }
    let tok = issuer
        .issue_token(&IssueTokenParams::new("ns", "lowpriv", "uid"), &SystemClock)
        .unwrap();
    verifier
        .verify_token(&tok.token, &[], &AllowAllBoundObjects, &SystemClock)
        .unwrap();
    assert_eq!(get_as(&api, &anon, &g("/openid/v1/jwks")).code, 403);
    // Authorization precedes routing: a sub-path is outside the role (403),
    // and unrouted for an admin (404), like upstream.
    let admin = Identity::new("system:admin").with_group("system:masters");
    assert_eq!(get_as(&api, &sa, &g("/openid/v1/jwks/extra")).code, 403);
    assert_eq!(get_as(&api, &admin, &g("/openid/v1/jwks/extra")).code, 404);

    // go-restful route semantics: GET only, exact `Accept` matching; errors
    // are the apiserver's generic `Status` objects.
    let mut req = RestRequest {
        method: Method::Post,
        target: "/openid/v1/jwks",
        accept: "*/*",
        content_type: "",
        body: &[],
        identity: &admin,
        user_agent: "",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    };
    let RestReply::Response(r) = block_on(api.handle(&req)) else {
        panic!("stream")
    };
    assert_eq!(r.code, 405);
    assert_eq!(
        body_json(&r),
        json!({
            "kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
            "message": "the server does not allow this method on the requested resource",
            "reason": "MethodNotAllowed", "details": {}, "code": 405,
        })
    );
    // The ServiceAccount may only `get`: a POST is forbidden first.
    req.identity = &sa;
    let RestReply::Response(r) = block_on(api.handle(&req)) else {
        panic!("stream")
    };
    assert_eq!(r.code, 403);
    let wrong = Get {
        target: "/openid/v1/jwks",
        accept: "application/json",
        inm: "",
        ae: "",
    };
    let r = get_as(&api, &sa, &wrong);
    assert_eq!(r.code, 406);
    let st = body_json(&r);
    assert_eq!(
        (&st["reason"], &st["code"]),
        (&json!("NotAcceptable"), &json!(406))
    );
    assert_eq!(
        st["message"],
        "406: Not Acceptable\n\nAvailable representations: application/jwk-set+json"
    );

    // P1-5: OpenAPI v2 and v3 advertise both OIDC endpoints when installed.
    let v2 = body_json(&get_as(&api, &admin, &g("/openapi/v2")));
    assert_eq!(
        v2["paths"]["/.well-known/openid-configuration/"],
        json!({
            "get": {
                "description": "get service account issuer OpenID configuration, also known as the 'OIDC discovery doc'",
                "operationId": "getServiceAccountIssuerOpenIDConfiguration",
                "produces": ["application/json"],
                "responses": {
                    "200": { "description": "OK", "schema": { "type": "string" } },
                    "401": { "description": "Unauthorized" }
                },
                "schemes": ["https"],
                "tags": ["WellKnown"]
            }
        })
    );
    assert_eq!(
        v2["paths"]["/openid/v1/jwks/"],
        json!({
            "get": {
                "description": "get service account issuer OpenID JSON Web Key Set (contains public token verification keys)",
                "operationId": "getServiceAccountIssuerOpenIDKeyset",
                "produces": ["application/jwk-set+json"],
                "responses": {
                    "200": { "description": "OK", "schema": { "type": "string" } },
                    "401": { "description": "Unauthorized" }
                },
                "schemes": ["https"],
                "tags": ["openid"]
            }
        })
    );
    assert_eq!(
        get_as(
            &api,
            &admin,
            &Get {
                target: "/openapi/v2",
                accept: MIME_V2_PB,
                inm: "",
                ae: "",
            }
        )
        .code,
        200
    );

    let v3_idx = body_json(&get_as(&api, &admin, &g("/openapi/v3")));
    let wk_url = v3_idx["paths"][".well-known/openid-configuration"]["serverRelativeURL"]
        .as_str()
        .expect(".well-known/openid-configuration in /openapi/v3");
    assert!(
        wk_url.starts_with("/openapi/v3/.well-known/openid-configuration?hash="),
        "{wk_url}"
    );
    let jwks_url = v3_idx["paths"]["openid/v1/jwks"]["serverRelativeURL"]
        .as_str()
        .expect("openid/v1/jwks in /openapi/v3");
    assert!(
        jwks_url.starts_with("/openapi/v3/openid/v1/jwks?hash="),
        "{jwks_url}"
    );

    let wk_doc = body_json(&get_as(&api, &admin, &g(wk_url)));
    assert_eq!(wk_doc["openapi"], "3.0.0");
    assert!(wk_doc["components"].get("schemas").is_none());
    assert_eq!(
        wk_doc["paths"]["/.well-known/openid-configuration/"],
        json!({
            "get": {
                "description": "get service account issuer OpenID configuration, also known as the 'OIDC discovery doc'",
                "operationId": "getServiceAccountIssuerOpenIDConfiguration",
                "responses": {
                    "200": {
                        "content": { "application/json": { "schema": { "type": "string" } } },
                        "description": "OK"
                    },
                    "401": { "description": "Unauthorized" }
                },
                "tags": ["WellKnown"]
            }
        })
    );
    let jwks_doc = body_json(&get_as(&api, &admin, &g(jwks_url)));
    assert_eq!(jwks_doc["openapi"], "3.0.0");
    assert!(jwks_doc["components"].get("schemas").is_none());
    assert_eq!(
        jwks_doc["paths"]["/openid/v1/jwks/"],
        json!({
            "get": {
                "description": "get service account issuer OpenID JSON Web Key Set (contains public token verification keys)",
                "operationId": "getServiceAccountIssuerOpenIDKeyset",
                "responses": {
                    "200": {
                        "content": { "application/jwk-set+json": { "schema": { "type": "string" } } },
                        "description": "OK"
                    },
                    "401": { "description": "Unauthorized" }
                },
                "tags": ["openid"]
            }
        })
    );
    // Both v3 OIDC group documents encode cleanly as gnostic v3 protobuf too.
    for v3_path in [
        "/openapi/v3/.well-known/openid-configuration",
        "/openapi/v3/openid/v1/jwks",
    ] {
        let pb = get_as(
            &api,
            &admin,
            &Get {
                target: v3_path,
                accept: V3_PB,
                inm: "",
                ae: "",
            },
        );
        assert_eq!(pb.code, 200, "v3 protobuf {v3_path}");
    }

    // Without OIDC discovery installed (bare pipeline or non-URL issuer),
    // OpenAPI v2 and v3 omit both OIDC operations.
    let bare_v2 = body_json(&get_as(&bare, &admin, &g("/openapi/v2")));
    assert!(
        bare_v2["paths"]
            .get("/.well-known/openid-configuration/")
            .is_none()
    );
    assert!(bare_v2["paths"].get("/openid/v1/jwks/").is_none());
    let bare_v3 = body_json(&get_as(&bare, &admin, &g("/openapi/v3")));
    assert!(
        bare_v3["paths"]
            .get(".well-known/openid-configuration")
            .is_none()
    );
    assert!(bare_v3["paths"].get("openid/v1/jwks").is_none());
    assert_eq!(
        get_as(&bare, &admin, &g("/openapi/v3/openid/v1/jwks")).code,
        404
    );
}

// ---------------------------------------------------------------------------
// HTTP end-to-end (headers survive hyper)
// ---------------------------------------------------------------------------

/// One raw response: status, headers, body bytes.
type Raw = (u16, http::HeaderMap, Bytes);

/// Sends one request over a fresh HTTP/1.1 or (prior-knowledge h2c) HTTP/2
/// connection; `headers` may repeat a name (separate field lines).
async fn send_raw(
    addr: SocketAddr,
    h2: bool,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Raw {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut b = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"));
    if !h2 {
        b = b.header("host", addr.to_string());
    }
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let req = b.body(Full::new(Bytes::new())).unwrap();
    let resp = if h2 {
        let (mut s, c) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            TokioIo::new(tcp),
        )
        .await
        .unwrap();
        tokio::spawn(c);
        timeout(Duration::from_secs(10), s.send_request(req))
            .await
            .unwrap()
            .unwrap()
    } else {
        let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        tokio::spawn(c);
        timeout(Duration::from_secs(10), s.send_request(req))
            .await
            .unwrap()
            .unwrap()
    };
    let status = resp.status().as_u16();
    let h = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, h, body)
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn http_conditional_gzip_and_vary_headers() {
    rt().block_on(async {
        let srv = ApiServer::new(Arc::new(api()))
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = srv.local_addr();
        let get = |path: &'static str, headers: Vec<(&'static str, String)>| async move {
            let h: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            send_raw(addr, false, "GET", path, &h).await
        };
        let (c, h, b) = get(
            "/openapi/v2",
            vec![
                ("accept", "application/json".to_owned()),
                ("accept-encoding", "gzip".to_owned()),
            ],
        )
        .await;
        assert_eq!(c, 200);
        assert_eq!(h["content-encoding"], "gzip");
        assert_eq!(h["vary"], "Accept, Accept-Encoding");
        assert_eq!(h["content-type"], "application/json");
        let etag = h["etag"].to_str().unwrap().to_owned();
        assert!(etag.ends_with("-gzip\""), "{etag}");
        let mut plain = Vec::new();
        flate2::read::GzDecoder::new(&b[..])
            .read_to_end(&mut plain)
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&plain).unwrap()["swagger"],
            "2.0"
        );
        let (c, h, b) = get(
            "/openapi/v2",
            vec![
                ("accept", "application/json".to_owned()),
                ("accept-encoding", "gzip".to_owned()),
                ("if-none-match", etag.clone()),
            ],
        )
        .await;
        assert_eq!(c, 304);
        assert!(b.is_empty());
        assert_eq!(h["etag"], etag.as_str());
        assert!(h.get("content-type").is_none());
        // The gzip validator does not revalidate the identity representation.
        let (c, _, _) = get(
            "/openapi/v2",
            vec![
                ("accept", "application/json".to_owned()),
                ("if-none-match", etag.clone()),
            ],
        )
        .await;
        assert_eq!(c, 200);
        let (c, h, _) = get("/apis", vec![("accept", AGGREGATED_JSON.to_owned())]).await;
        assert_eq!(c, 200);
        assert_eq!(h["content-type"], AGGREGATED_JSON);
        assert_eq!(h["vary"], "Accept, Accept-Encoding");
        let (c, h, _) = get(
            "/openapi/v3/apis/apps/v1?hash=0",
            vec![("accept", "application/json".to_owned())],
        )
        .await;
        assert_eq!(c, 301);
        assert!(
            h["location"]
                .to_str()
                .unwrap()
                .starts_with("/openapi/v3/apis/apps/v1?hash=")
        );
        srv.shutdown().await;
    });
}

/// `HEAD` keeps the `GET` `Content-Length` but sends no body bytes, and
/// `304` never carries a synthesized `Content-Length: 0` — over HTTP/1.1
/// and HTTP/2 alike.
#[test]
fn http_head_and_304_framing_over_h1_and_h2() {
    rt().block_on(async {
        let srv = ApiServer::new(Arc::new(api()))
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = srv.local_addr();
        for h2 in [false, true] {
            for (path, accept) in [
                ("/apis", AGGREGATED_JSON),
                ("/api/v1", "application/json"),
                ("/openapi/v2", "application/json"),
                ("/openapi/v3/apis/apps/v1", "application/json"),
            ] {
                let (c, gh, gb) = send_raw(addr, h2, "GET", path, &[("accept", accept)]).await;
                assert_eq!(c, 200, "{path} h2={h2}");
                let (c, hh, hb) = send_raw(addr, h2, "HEAD", path, &[("accept", accept)]).await;
                assert_eq!(c, 200, "{path} h2={h2}");
                assert!(
                    hb.is_empty(),
                    "{path} h2={h2}: HEAD streamed {} bytes",
                    hb.len()
                );
                assert_eq!(
                    hh["content-length"].to_str().unwrap(),
                    gb.len().to_string(),
                    "{path} h2={h2}"
                );
                assert_eq!(hh.get("etag"), gh.get("etag"), "{path} h2={h2}");
                let Some(etag) = gh.get("etag").map(|e| e.to_str().unwrap().to_owned()) else {
                    continue;
                };
                let (c, nh, nb) = send_raw(
                    addr,
                    h2,
                    "GET",
                    path,
                    &[("accept", accept), ("if-none-match", &etag)],
                )
                .await;
                assert_eq!(c, 304, "{path} h2={h2}");
                assert!(nb.is_empty());
                assert!(
                    nh.get("content-length").is_none(),
                    "{path} h2={h2}: 304 has Content-Length {:?}",
                    nh.get("content-length")
                );
                assert_eq!(nh["etag"], etag.as_str());
            }
        }
        srv.shutdown().await;
    });
}

/// RFC 9110 §5.3: list-valued headers sent as several field lines combine.
#[test]
fn http_repeated_list_header_lines_combine() {
    rt().block_on(async {
        let srv = ApiServer::new(Arc::new(api()))
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = srv.local_addr();
        let (_, h, _) = send_raw(addr, false, "GET", "/apis", &[("accept", AGGREGATED_JSON)]).await;
        let etag = h["etag"].to_str().unwrap().to_owned();
        for h2 in [false, true] {
            // The second If-None-Match line matches.
            let (c, _, _) = send_raw(
                addr,
                h2,
                "GET",
                "/apis",
                &[
                    ("accept", AGGREGATED_JSON),
                    ("if-none-match", "\"stale\""),
                    ("if-none-match", &etag),
                ],
            )
            .await;
            assert_eq!(c, 304, "h2={h2}");
            // The second Accept line is the only usable one.
            let (c, h, _) = send_raw(
                addr,
                h2,
                "GET",
                "/openapi/v3",
                &[("accept", "text/html"), ("accept", "application/json")],
            )
            .await;
            assert_eq!(c, 200, "h2={h2}");
            assert_eq!(h["content-type"], "application/json");
            // The second Accept-Encoding line enables gzip.
            let (c, h, _) = send_raw(
                addr,
                h2,
                "GET",
                "/openapi/v2",
                &[
                    ("accept", "application/json"),
                    ("accept-encoding", "identity"),
                    ("accept-encoding", "gzip"),
                ],
            )
            .await;
            assert_eq!(c, 200, "h2={h2}");
            assert_eq!(h["content-encoding"], "gzip");
        }
        srv.shutdown().await;
    });
}

// ---------------------------------------------------------------------------
// Astra 6.2 R1 regressions
// ---------------------------------------------------------------------------

fn call<S: KvStore>(
    api: &ApiPipeline<S>,
    id: &Identity,
    method: Method,
    target: &str,
    accept: &str,
) -> RestResponse
where
    S::Watch: 'static,
{
    let req = RestRequest {
        method,
        target,
        accept,
        content_type: "application/json",
        body: b"{}",
        identity: id,
        user_agent: "",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    };
    match block_on(api.handle(&req)) {
        RestReply::Response(r) => r,
        _ => panic!("unexpected stream reply"),
    }
}

const V3_PB: &str = "application/com.github.proto-openapi.spec.v3@v1.0+protobuf";

/// `repeated string` field `tag` of `b`.
fn strs_of(b: &[u8], tag: u32) -> Vec<&str> {
    bytes_of(b, tag)
        .into_iter()
        .map(|x| core::str::from_utf8(x).unwrap())
        .collect()
}

/// `SchemaOrReference.schema` of `components.schemas[name]`.
fn v3_schema<'a>(doc: &'a [u8], name: &str) -> &'a [u8] {
    let schemas = bytes_of(bytes_of(doc, 5)[0], 1)[0];
    bytes_of(named(schemas, 1, name).unwrap(), 1)[0]
}

/// P1-1: per-group-version documents negotiate JSON and the gnostic
/// `openapi.v3.Document` protobuf; the index stays JSON-only.
#[test]
fn openapi_v3_group_versions_serve_gnostic_protobuf() {
    let api = api();
    let idx = body_json(&get(&api, "/openapi/v3", "application/json", ""));
    let url = idx["paths"]["apis/apps/v1"]["serverRelativeURL"]
        .as_str()
        .unwrap()
        .to_owned();
    let hash = url.split_once("?hash=").unwrap().1.to_owned();
    let json_doc = get(&api, "/openapi/v3/apis/apps/v1", "application/json", "");
    let jv = body_json(&json_doc);
    for accept in [
        V3_PB,
        "application/com.github.proto-openapi.spec.v3.v1.0+protobuf",
        "application/com.github.proto-openapi.spec.v3.v3_0.Document",
        &format!("{V3_PB}, application/json"),
        "application/json;q=0, */*",
    ] {
        let p = get(&api, "/openapi/v3/apis/apps/v1", accept, "");
        assert_eq!(p.code, 200, "{accept}");
        assert_eq!(
            p.content_type, "application/com.github.proto-openapi.spec.v3.v1.0+protobuf",
            "{accept}"
        );
        assert_eq!(header(&p, "Vary"), Some("Accept, Accept-Encoding"));
        let pe = header(&p, "ETag").unwrap().to_owned();
        assert_ne!(pe, header(&json_doc, "ETag").unwrap(), "{accept}");
        let d = &p.body[..];
        assert_eq!(str_of(d, 1), "3.0.0");
        let info = bytes_of(d, 2)[0];
        assert_eq!(
            (str_of(info, 1), str_of(info, 6)),
            ("Kubernetes", "v1.38.0")
        );
        let paths = bytes_of(d, 4)[0];
        assert_eq!(
            bytes_of(paths, 1).len(),
            jv["paths"].as_object().unwrap().len()
        );
        let item = named(paths, 1, "/apis/apps/v1/namespaces/{namespace}/deployments").unwrap();
        let post = bytes_of(item, 6)[0];
        assert_eq!(str_of(post, 5), "createAppsV1NamespacedDeployment");
        let rb = bytes_of(bytes_of(post, 7)[0], 1)[0];
        let mt = named(bytes_of(rb, 2)[0], 1, "*/*").unwrap();
        let reference = bytes_of(bytes_of(mt, 1)[0], 2)[0];
        assert_eq!(
            str_of(reference, 1),
            "#/components/schemas/io.k8s.api.apps.v1.Deployment"
        );
        let schemas = bytes_of(bytes_of(d, 5)[0], 1)[0];
        assert_eq!(
            bytes_of(schemas, 1).len(),
            jv["components"]["schemas"].as_object().unwrap().len()
        );
        let spec = v3_schema(d, "io.k8s.api.apps.v1.DeploymentSpec");
        assert_eq!(strs_of(spec, 23), ["selector", "template"]);
        assert_eq!(str_of(spec, 25), "object");
        let dep = v3_schema(d, "io.k8s.api.apps.v1.Deployment");
        assert_eq!(
            vendor_ext(dep, 36, "x-kubernetes-group-version-kind"),
            json!([{"group": "apps", "kind": "Deployment", "version": "v1"}])
        );
        // Conditional GET of the protobuf representation.
        assert_eq!(get(&api, "/openapi/v3/apis/apps/v1", accept, &pe).code, 304);
        assert_eq!(
            get(
                &api,
                "/openapi/v3/apis/apps/v1",
                accept,
                header(&json_doc, "ETag").unwrap()
            )
            .code,
            200
        );
    }
    // `?hash=` is the JSON content hash for every representation.
    let p = get(&api, &url, V3_PB, "");
    assert_eq!(p.code, 200);
    assert_eq!(header(&p, "Cache-Control"), Some("public, immutable"));
    assert_eq!(header(&json_doc, "ETag").unwrap(), format!("\"{hash}\""));
    // Core: field defaults are gnostic DefaultType.
    let core = get(&api, "/openapi/v3/api/v1", V3_PB, "");
    let cp = v3_schema(&core.body, "io.k8s.api.core.v1.ContainerPort");
    let proto_prop = bytes_of(named(bytes_of(cp, 31)[0], 1, "protocol").unwrap(), 1)[0];
    assert_eq!(str_of(bytes_of(proto_prop, 33)[0], 3), "TCP");
    assert!(str_of(proto_prop, 34).contains("TCP"));
    // The index is JSON only.
    for accept in [V3_PB, "application/json;q=0, */*;q=1", "text/html"] {
        assert_eq!(get(&api, "/openapi/v3", accept, "").code, 406, "{accept}");
    }
    assert_eq!(get(&api, "/openapi/v3", "*/*", "").code, 200);
}

/// P1-2 / P2-17: built-in schemas carry upstream's explicit `required`
/// lists, descriptions and defaults in both documents.
#[test]
fn builtin_schemas_carry_upstream_required_descriptions_defaults() {
    let api = api();
    let v2 = body_json(&get(&api, "/openapi/v2", "application/json", ""));
    let apps = body_json(&get(
        &api,
        "/openapi/v3/apis/apps/v1",
        "application/json",
        "",
    ));
    let core = body_json(&get(&api, "/openapi/v3/api/v1", "application/json", ""));
    for (name, want) in [
        ("io.k8s.api.apps.v1.Deployment", json!(["spec"])),
        (
            "io.k8s.api.apps.v1.DeploymentSpec",
            json!(["selector", "template"]),
        ),
        ("io.k8s.api.core.v1.PodSpec", json!(["containers"])),
        ("io.k8s.api.core.v1.Container", json!(["name"])),
        ("io.k8s.api.core.v1.ServicePort", json!(["port"])),
        ("io.k8s.api.core.v1.Volume", json!(["name"])),
        (
            "io.k8s.apimachinery.pkg.apis.meta.v1.OwnerReference",
            json!(["apiVersion", "kind", "name", "uid"]),
        ),
    ] {
        assert_eq!(v2["definitions"][name]["required"], want, "v2 {name}");
        let v3 = if name.starts_with("io.k8s.api.apps") {
            &apps
        } else {
            &core
        };
        assert_eq!(
            v3["components"]["schemas"][name]["required"], want,
            "v3 {name}"
        );
    }
    for (doc, what) in [
        (&v2["definitions"], "v2"),
        (&core["components"]["schemas"], "v3"),
    ] {
        let p = &doc["io.k8s.api.core.v1.ContainerPort"]["properties"]["protocol"];
        assert_eq!(p["default"], "TCP", "{what}");
        // A live 1.38 server (OpenAPIEnums on) appends the `+enum` values.
        assert_eq!(
            p["description"],
            "protocol is the protocol for port. Must be UDP, TCP, or SCTP. Defaults to \"TCP\".\n\n\
             Possible enum values:\n \
             - `\"SCTP\"` is the SCTP protocol.\n \
             - `\"TCP\"` is the TCP protocol.\n \
             - `\"UDP\"` is the UDP protocol.",
            "{what}"
        );
        assert_eq!(p["enum"], json!(["SCTP", "TCP", "UDP"]), "{what}");
        assert!(
            doc["io.k8s.api.core.v1.Pod"]["description"]
                .as_str()
                .unwrap()
                .starts_with("Pod is a collection of containers"),
            "{what}"
        );
    }
    let spec =
        &apps["components"]["schemas"]["io.k8s.api.apps.v1.Deployment"]["properties"]["spec"];
    assert_eq!(
        spec["description"],
        "spec defines the desired behavior of the Deployment."
    );
    assert_eq!(spec["default"], json!({}));
}

fn example_resource(plural: &str, kind: &str) -> ResourceInfo {
    ResourceInfo {
        resource: plural.to_owned(),
        singular: kind.to_lowercase(),
        kind: kind.to_owned(),
        list_kind: format!("{kind}List"),
        namespaced: true,
        verbs: [
            "create", "delete", "get", "list", "patch", "update", "watch",
        ]
        .map(str::to_owned)
        .to_vec(),
        short_names: Vec::new(),
        categories: Vec::new(),
        storage_version_hash: storage_version_hash("example.com", "v1", kind),
        subresources: Vec::new(),
        delete_returns_object: true,
        json_only: false,
        schema: Some(ResourceInfo::encode_schema(&json!({
            "type": "object",
            "properties": { "spec": { "type": "object", "properties": { "size": { "type": "integer" } } } }
        }))),
    }
}

/// P1-3: a group-version installed / replaced after the bundle was loaded
/// is regenerated over the bundle (v2 + v3), and the stale v3 hash
/// redirects; resources a bundle lacks are merged in.
#[test]
fn installs_after_bundle_load_refresh_openapi() {
    let api = api();
    let widget = example_resource("widgets", "Widget");
    let gadget = example_resource("gadgets", "Gadget");
    let prio = group_priority("example.com");
    api.catalog().install(
        "example.com",
        prio,
        &VersionInfo {
            version: "v1".to_owned(),
            resources: vec![widget.clone()],
        },
    );
    // A bundle describing example.com/v1 = {Widget}, with bundle-only text.
    let mut v2 = body_json(&get(&api, "/openapi/v2", "application/json", ""));
    v2["definitions"]["io.k8s.api.core.v1.Pod"]["description"] = json!("BUNDLED");
    // ... lacking every Deployment path (a resource the bundle misses).
    v2["paths"]
        .as_object_mut()
        .unwrap()
        .retain(|p, _| !p.contains("/deployments"));
    let ex_v3 = body_json(&get(
        &api,
        "/openapi/v3/apis/example.com/v1",
        "application/json",
        "",
    ));
    let bundle = json!({ "openapi_v2": v2, "openapi_v3": { "apis/example.com/v1": ex_v3 } });
    api.catalog().set_openapi_bundle(Some(
        OpenApiBundle::from_json(&serde_json::to_vec(&bundle).unwrap()).unwrap(),
    ));
    let doc = body_json(&get(&api, "/openapi/v2", "application/json", ""));
    assert_eq!(
        doc["definitions"]["io.k8s.api.core.v1.Pod"]["description"],
        "BUNDLED"
    );
    assert!(
        doc["paths"]
            .get("/apis/apps/v1/namespaces/{namespace}/deployments")
            .is_some(),
        "missing bundle resources are generated"
    );
    let old_url = body_json(&get(&api, "/openapi/v3", "application/json", ""))["paths"]
        ["apis/example.com/v1"]["serverRelativeURL"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(get(&api, &old_url, "application/json", "").code, 200);

    // Replace example.com/v1 with {Widget, Gadget}.
    api.catalog().install(
        "example.com",
        prio,
        &VersionInfo {
            version: "v1".to_owned(),
            resources: vec![widget, gadget],
        },
    );
    let agg = body_json(&get(&api, "/apis", AGGREGATED_JSON, ""));
    assert!(agg.to_string().contains("\"gadgets\""));
    let doc = body_json(&get(&api, "/openapi/v2", "application/json", ""));
    assert!(
        doc["paths"]
            .get("/apis/example.com/v1/namespaces/{namespace}/gadgets")
            .is_some()
    );
    assert!(
        doc["paths"]
            .get("/apis/example.com/v1/namespaces/{namespace}/widgets")
            .is_some()
    );
    assert_eq!(
        doc["definitions"]["com.example.v1.Gadget"]["x-kubernetes-group-version-kind"],
        json!([{"group": "example.com", "kind": "Gadget", "version": "v1"}])
    );
    // The rest of the bundle is still served.
    assert_eq!(
        doc["definitions"]["io.k8s.api.core.v1.Pod"]["description"],
        "BUNDLED"
    );
    let pb = get(&api, "/openapi/v2", MIME_V2_PB, "");
    assert!(named(bytes_of(&pb.body, 9)[0], 1, "com.example.v1.Gadget").is_some());
    // v3: regenerated, new hash; the old hash redirects to it.
    let new_url = body_json(&get(&api, "/openapi/v3", "application/json", ""))["paths"]
        ["apis/example.com/v1"]["serverRelativeURL"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(new_url, old_url);
    let r = get(&api, &old_url, "application/json", "");
    assert_eq!(r.code, 301);
    assert_eq!(header(&r, "Location"), Some(new_url.as_str()));
    let v3 = body_json(&get(&api, &new_url, "application/json", ""));
    assert!(
        v3["paths"]
            .get("/apis/example.com/v1/namespaces/{namespace}/gadgets")
            .is_some()
    );
    assert!(
        v3["components"]["schemas"]
            .get("com.example.v1.Gadget")
            .is_some()
    );
    assert!(
        v3["components"]["schemas"]
            .get("com.example.v1.WidgetList")
            .is_some()
    );
}

const MIME_V2_PB: &str = "application/com.github.proto-openapi.spec.v2@v1.0+protobuf";

/// P2-4: authorized non-GET/HEAD calls on discovery and OpenAPI documents
/// are `405` with `Allow: GET, HEAD`; unauthorized ones stay `403`.
#[test]
fn discovery_and_openapi_reject_writes_after_authorization() {
    let api = api().with_authorizer(BootstrapRbac::new());
    let anon = Identity::new("system:anonymous").with_group("system:unauthenticated");
    for target in [
        "/api",
        "/api/v1",
        "/apis",
        "/apis/apps",
        "/apis/apps/v1",
        "/openapi/v2",
        "/openapi/v3",
        "/openapi/v3/apis/apps/v1",
    ] {
        for method in [Method::Post, Method::Put, Method::Delete, Method::Patch] {
            let r = call(&api, &anon, method, target, "application/json");
            assert_eq!(r.code, 403, "{method:?} {target}");
            let r = call(&api, &admin(), method, target, "application/json");
            assert_eq!(r.code, 405, "{method:?} {target}");
            assert_eq!(
                header(&r, "Allow"),
                Some("GET, HEAD"),
                "{method:?} {target}"
            );
            assert_eq!(body_json(&r)["reason"], "MethodNotAllowed");
        }
        assert_eq!(
            call(&api, &admin(), Method::Head, target, "").code,
            200,
            "HEAD {target}"
        );
    }
}

/// P2-15: CRD structural schemas are converted for Swagger 2.0 like
/// upstream `ToStructuralOpenAPIV2`; v3 keeps them verbatim.
#[test]
fn crd_structural_schemas_convert_to_swagger_v2() {
    let api = api();
    let mut things = example_resource("things", "Thing");
    things.schema = Some(ResourceInfo::encode_schema(&json!({
        "type": "object",
        "properties": { "spec": {
            "type": "object",
            "required": ["a", "n"],
            "properties": {
                "a": { "type": "string" },
                "n": { "type": "string", "nullable": true },
                "u": { "x-kubernetes-int-or-string": true, "anyOf": [{ "type": "integer" }, { "type": "string" }] },
                "o": { "type": "string", "oneOf": [{ "pattern": "^a" }], "not": { "pattern": "^b" }, "allOf": [{ "minLength": 1 }] },
                "free": { "type": "object", "x-kubernetes-preserve-unknown-fields": true, "properties": { "k": { "type": "string" } } },
                "arr": { "type": "array", "x-kubernetes-preserve-unknown-fields": true, "items": { "type": "string" } },
                "m": { "type": "object", "required": ["z"], "additionalProperties": { "type": "string", "nullable": true } }
            }
        } }
    })));
    let mut open = example_resource("opens", "Open");
    open.schema = Some(ResourceInfo::encode_schema(&json!({
        "type": "object",
        "x-kubernetes-preserve-unknown-fields": true,
        "properties": { "spec": { "type": "object" } }
    })));
    api.catalog().install(
        "example.com",
        group_priority("example.com"),
        &VersionInfo {
            version: "v1".to_owned(),
            resources: vec![things, open],
        },
    );
    let v2 = body_json(&get(&api, "/openapi/v2", "application/json", ""));
    let spec = &v2["definitions"]["com.example.v1.Thing"]["properties"]["spec"];
    assert_eq!(spec["required"], json!(["a"]));
    let p = &spec["properties"];
    assert_eq!(p["n"], json!({}));
    assert_eq!(p["u"], json!({ "x-kubernetes-int-or-string": true }));
    assert_eq!(p["o"], json!({ "type": "string" }));
    assert_eq!(
        p["free"],
        json!({ "x-kubernetes-preserve-unknown-fields": true })
    );
    assert_eq!(
        p["arr"],
        json!({ "x-kubernetes-preserve-unknown-fields": true })
    );
    assert!(p["m"].get("required").is_none());
    assert_eq!(p["m"]["additionalProperties"], json!({}));
    // A root that preserves unknown fields is a bare object in v2.
    assert_eq!(
        v2["definitions"]["com.example.v1.Open"],
        json!({
            "type": "object",
            "x-kubernetes-group-version-kind": [{ "group": "example.com", "kind": "Open", "version": "v1" }]
        })
    );
    // The protobuf document still encodes.
    assert_eq!(get(&api, "/openapi/v2", MIME_V2_PB, "").code, 200);
    // v3 is untouched.
    let v3 = body_json(&get(
        &api,
        "/openapi/v3/apis/example.com/v1",
        "application/json",
        "",
    ));
    let s3 = &v3["components"]["schemas"];
    let spec3 = &s3["com.example.v1.Thing"]["properties"]["spec"];
    assert_eq!(spec3["required"], json!(["a", "n"]));
    assert_eq!(spec3["properties"]["n"]["nullable"], true);
    assert!(spec3["properties"]["u"]["anyOf"].is_array());
    assert!(s3["com.example.v1.Open"]["properties"]["apiVersion"].is_object());
}

/// P2-16: the OpenAPI PATCH contract is exactly what the REST handler
/// accepts (no server-side apply until it is served).
#[test]
fn patch_contract_matches_rest_handler() {
    let api = api();
    api.catalog().install(
        "stable.example.com",
        group_priority("stable.example.com"),
        &crontabs(),
    );
    let v2 = body_json(&get(&api, "/openapi/v2", "application/json", ""));
    assert_eq!(
        v2["paths"]["/apis/apps/v1/namespaces/{namespace}/deployments/{name}"]["patch"]["consumes"],
        json!(rk_apiserver::rest::PATCH_MEDIA_TYPES)
    );
    assert_eq!(
        v2["paths"]["/apis/stable.example.com/v1/namespaces/{namespace}/crontabs/{name}"]["patch"]
            ["consumes"],
        json!([
            "application/json-patch+json",
            "application/merge-patch+json",
            "application/apply-patch+yaml"
        ])
    );
    for target in [
        "/openapi/v2",
        "/openapi/v3/api/v1",
        "/openapi/v3/apis/apps/v1",
        "/openapi/v3/apis/stable.example.com/v1",
    ] {
        let text = String::from_utf8(get(&api, target, "application/json", "").body).unwrap();
        assert!(text.contains("apply-patch+yaml"), "{target}");
        assert!(!text.contains("apply-patch+cbor"), "{target}");
    }
    // The handler agrees: CBOR apply is 415.
    let req = RestRequest {
        method: Method::Patch,
        target: "/api/v1/namespaces/default",
        accept: "application/json",
        content_type: "application/apply-patch+cbor",
        body: b"{}",
        identity: &admin(),
        user_agent: "",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    };
    let RestReply::Response(r) = block_on(api.handle(&req)) else {
        panic!("unexpected reply");
    };
    assert_eq!(r.code, 415);
}

/// P2-14 / P2-12: multi-member gzip bundles load; trailing garbage and
/// truncated members fail closed; pruning never leaves dangling refs.
#[test]
fn bundle_multi_member_gzip_and_transitive_pruning() {
    let raw = upstream_like_bundle();
    let mut plain = Vec::new();
    flate2::read::GzDecoder::new(&raw[..])
        .read_to_end(&mut plain)
        .unwrap();
    let (a, b) = plain.split_at(plain.len() / 2);
    let multi = [gz(a), gz(b)].concat();
    let one = OpenApiBundle::from_gzip(&raw).unwrap();
    assert_eq!(OpenApiBundle::from_gzip(&multi).unwrap(), one);
    let mut garbage = raw.clone();
    garbage.extend_from_slice(b"garbage");
    assert!(OpenApiBundle::from_gzip(&garbage).is_err());
    let mut zeros = raw.clone();
    zeros.extend_from_slice(&[0, 0, 0, 0]);
    assert!(OpenApiBundle::from_gzip(&zeros).is_err());
    let second = gz(b);
    let truncated = [gz(a), second[..second.len() / 2].to_vec()].concat();
    assert!(OpenApiBundle::from_gzip(&truncated).is_err());
    // The aggregate cap spans every member.
    let e = OpenApiBundle::from_gzip_with_limit(&multi, plain.len() - 1).unwrap_err();
    assert!(e.message().contains("exceeds"), "{e}");

    // Served documents of a pruned bundle never dangle.
    let api = api().with_openapi_bundle(one);
    for target in ["/openapi/v2", "/openapi/v3/apis/apps/v1"] {
        let doc = body_json(&get(&api, target, "application/json", ""));
        assert_no_dangling_refs(&doc, target);
    }
}

/// Every local `$ref` of `doc` resolves.
fn assert_no_dangling_refs(doc: &Value, what: &str) {
    fn walk<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    if k == "$ref" {
                        out.push(x.as_str().unwrap());
                    } else {
                        walk(x, out);
                    }
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let mut refs = Vec::new();
    walk(doc, &mut refs);
    assert!(!refs.is_empty());
    for r in refs {
        let ptr = r.strip_prefix('#').unwrap();
        assert!(doc.pointer(ptr).is_some(), "{what}: dangling {r}");
    }
}

// ---------------------------------------------------------------------------
// Astra R2 findings
// ---------------------------------------------------------------------------

/// R2 P2-3 / P2-4: `/api` and `/apis` honour an explicit `q=0` exclusion
/// across every representation, and an aggregated clause with an unusable
/// `stream` falls back to the next clause.
#[test]
fn root_discovery_honours_exclusions_and_skips_unusable_clauses() {
    let api = api();
    for (target, kind) in [("/api", "APIVersions"), ("/apis", "APIGroupList")] {
        let r = get(&api, target, "application/json;q=0, */*", "");
        assert_eq!(r.code, 200, "{target}");
        assert_eq!(
            r.content_type, "application/vnd.kubernetes.protobuf",
            "{target}"
        );
        assert!(r.body.starts_with(b"k8s\0"), "{target}");
        let r = get(
            &api,
            target,
            "application/vnd.kubernetes.protobuf;q=0, application/*",
            "",
        );
        assert_eq!(r.content_type, "application/json", "{target}");
        assert_eq!(body_json(&r)["kind"], kind, "{target}");
        let r = get(&api, target, "application/*;q=0, */*", "");
        assert_eq!(r.code, 406, "{target}");
        let r = get(
            &api,
            target,
            &format!("{AGGREGATED_JSON};stream=invalid, application/json;q=0.8"),
            "",
        );
        assert_eq!(r.code, 200, "{target}");
        assert_eq!(r.content_type, "application/json", "{target}");
        assert_eq!(body_json(&r)["kind"], kind, "{target}");
        let r = get(
            &api,
            target,
            &format!("{AGGREGATED_PROTOBUF};stream=invalid, {AGGREGATED_JSON};q=0.5"),
            "",
        );
        assert_eq!(r.content_type, AGGREGATED_JSON, "{target}");
    }
}

/// R2 P2-5: an empty `Accept` list member is not `*/*`.
#[test]
fn empty_accept_members_are_ignored() {
    let api = api();
    for target in ["/openapi/v3", "/openapi/v2", "/openapi/v3/apis/apps/v1"] {
        assert_eq!(get(&api, target, "text/html,", "").code, 406, "{target}");
        assert_eq!(
            get(&api, target, ", text/html ,,", "").code,
            406,
            "{target}"
        );
        assert_eq!(get(&api, target, "", "").code, 200, "{target}");
        assert_eq!(get(&api, target, ",", "").code, 200, "{target}");
        assert_eq!(
            get(&api, target, "text/html, application/json", "").code,
            200,
            "{target}"
        );
    }
    assert_eq!(get(&api, "/apis", "text/html,", "").code, 406);
}

/// Rejects every caller with `401 Unauthorized`.
struct RejectAll;

impl rk_apiserver::Authenticator for RejectAll {
    fn authenticate<'a>(
        &'a self,
        _creds: &'a rk_apiserver::Credentials<'a>,
    ) -> rk_apiserver::auth::AuthFuture<'a> {
        Box::pin(async { Err(rk_apiserver::ApiError::unauthorized("Unauthorized")) })
    }
}

/// R2 P2-6: early `401` / `400` responses to `HEAD` carry no body, over
/// HTTP/1.1 and HTTP/2 alike (no DATA frame).
#[test]
fn http_head_early_errors_have_no_body() {
    rt().block_on(async {
        let srv = ApiServer::new(Arc::new(api()))
            .with_authenticator(RejectAll)
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = srv.local_addr();
        for h2 in [true, false] {
            for path in ["/openapi/v3", "/openapi/v2", "/apis", "/version"] {
                let accept = [("accept", "application/json")];
                let (c, _, gb) = send_raw(addr, h2, "GET", path, &accept).await;
                assert_eq!(c, 401, "{path} h2={h2}");
                assert!(!gb.is_empty(), "{path} h2={h2}");
                let (c, hh, hb) = send_raw(addr, h2, "HEAD", path, &accept).await;
                assert_eq!(c, 401, "{path} h2={h2}");
                assert!(
                    hb.is_empty(),
                    "{path} h2={h2}: HEAD 401 streamed {} bytes",
                    hb.len()
                );
                assert_eq!(
                    hh["content-length"].to_str().unwrap(),
                    gb.len().to_string(),
                    "{path} h2={h2}"
                );
            }
        }
        srv.shutdown().await;
    });
    // A malformed impersonation header (400 before authentication).
    rt().block_on(async {
        let srv = ApiServer::new(Arc::new(api()))
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = srv.local_addr();
        for h2 in [true, false] {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut b = Request::builder()
                .method("HEAD")
                .uri(format!("http://{addr}/openapi/v3"));
            if !h2 {
                b = b.header("host", addr.to_string());
            }
            let req = b
                .header(
                    "impersonate-user",
                    http::HeaderValue::from_bytes(b"\xff\xfe").unwrap(),
                )
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = if h2 {
                let (mut s, c) = hyper::client::conn::http2::handshake(
                    hyper_util::rt::TokioExecutor::new(),
                    TokioIo::new(tcp),
                )
                .await
                .unwrap();
                tokio::spawn(c);
                s.send_request(req).await.unwrap()
            } else {
                let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                    .await
                    .unwrap();
                tokio::spawn(c);
                s.send_request(req).await.unwrap()
            };
            assert_eq!(resp.status().as_u16(), 400, "h2={h2}");
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert!(body.is_empty(), "h2={h2}: {} bytes", body.len());
        }
        srv.shutdown().await;
    });
}

/// R2 P2-7: `/version` is `GET` / `HEAD` only, decided after
/// authorization.
#[test]
fn version_rejects_writes_after_authorization() {
    let api = api().with_authorizer(BootstrapRbac::new());
    let anon = Identity::new("system:anonymous").with_group("system:unauthenticated");
    for method in [Method::Post, Method::Put, Method::Delete, Method::Patch] {
        assert_eq!(
            call(&api, &anon, method, "/version", "application/json").code,
            403,
            "{method:?}"
        );
        let r = call(&api, &admin(), method, "/version", "application/json");
        assert_eq!(r.code, 405, "{method:?}");
        assert_eq!(header(&r, "Allow"), Some("GET, HEAD"));
        assert_eq!(body_json(&r)["reason"], "MethodNotAllowed");
    }
    // Reads stay public (`system:public-info-viewer` grants `get`).
    assert_eq!(call(&api, &anon, Method::Get, "/version", "").code, 200);
    assert_eq!(call(&api, &admin(), Method::Get, "/version", "").code, 200);
    assert_eq!(call(&api, &admin(), Method::Head, "/version", "").code, 200);
}

const TYPE_META_API_VERSION_DOC: &str = "APIVersion defines the versioned schema of this representation of an object. Servers should convert recognized schemas to the latest internal value, and may reject unrecognized values. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#resources";
const TYPE_META_KIND_DOC: &str = "Kind is a string value representing the REST resource this object represents. Servers may infer this from the endpoint the client submits requests to. Cannot be updated. In CamelCase. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#types-kinds";
const OBJECT_META_DOC: &str = "Standard object's metadata. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#metadata";
const LIST_META_DOC: &str = "Standard list metadata. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#types-kinds";
const EMBEDDED_API_VERSION_DOC: &str = "apiVersion defines the versioned schema of this representation of an object. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#resources";
const EMBEDDED_KIND_DOC: &str = "kind is a string value representing the type of this object. In CamelCase. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#types-kinds";

/// Conformance (`kubectl explain` of a published CRD): upstream
/// `builder.buildKubeNative` always sets the root `apiVersion` / `kind` to
/// the `TypeMeta` definitions (with their descriptions) and `metadata` to
/// the described `ObjectMeta` reference -- overwriting whatever the CRD's
/// `openAPIV3Schema` declared for those three -- while every other field
/// keeps its own description; `buildListSchema` describes the list kind.
/// Both OpenAPI v2 and v3, so `kubectl explain <cr>` never prints
/// `<no description>` for `apiVersion` / `kind`.
#[test]
fn crd_root_type_meta_and_object_meta_are_described_like_upstream() {
    let api = api();
    let mut things = example_resource("things", "Thing");
    things.schema = Some(ResourceInfo::encode_schema(&json!({
        "type": "object",
        "description": "Thing is a test custom resource.",
        "properties": {
            "apiVersion": { "type": "string", "description": "user apiVersion doc" },
            "kind": { "type": "string" },
            "metadata": { "type": "object" },
            "spec": {
                "type": "object",
                "description": "Specification of the Thing.",
                "properties": { "size": { "type": "integer", "description": "How big." } }
            }
        }
    })));
    let mut bare = example_resource("bares", "Bare");
    bare.schema = Some(ResourceInfo::encode_schema(&json!({ "type": "object" })));
    api.catalog().install(
        "example.com",
        group_priority("example.com"),
        &VersionInfo {
            version: "v1".to_owned(),
            resources: vec![things, bare],
        },
    );
    let v2 = body_json(&get(&api, "/openapi/v2", "application/json", ""));
    let v3 = body_json(&get(
        &api,
        "/openapi/v3/apis/example.com/v1",
        "application/json",
        "",
    ));
    let om = "io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta";
    let lm = "io.k8s.apimachinery.pkg.apis.meta.v1.ListMeta";
    for (defs, v3_flavor) in [
        (&v2["definitions"], false),
        (&v3["components"]["schemas"], true),
    ] {
        let prefix = if v3_flavor {
            "#/components/schemas/"
        } else {
            "#/definitions/"
        };
        let described_ref = |name: &str, doc: &str| {
            if v3_flavor {
                json!({ "allOf": [{ "$ref": format!("{prefix}{name}") }], "description": doc })
            } else {
                json!({ "$ref": format!("{prefix}{name}"), "description": doc })
            }
        };
        for kind in ["com.example.v1.Thing", "com.example.v1.Bare"] {
            let props = &defs[kind]["properties"];
            assert_eq!(
                props["apiVersion"],
                json!({ "type": "string", "description": TYPE_META_API_VERSION_DOC }),
                "{kind} v3={v3_flavor}"
            );
            assert_eq!(
                props["kind"],
                json!({ "type": "string", "description": TYPE_META_KIND_DOC }),
                "{kind} v3={v3_flavor}"
            );
            assert_eq!(
                props["metadata"],
                described_ref(om, OBJECT_META_DOC),
                "{kind}"
            );
        }
        // Everything else keeps the CRD's own descriptions.
        let thing = &defs["com.example.v1.Thing"];
        assert_eq!(thing["description"], "Thing is a test custom resource.");
        let spec = &thing["properties"]["spec"];
        assert_eq!(spec["description"], "Specification of the Thing.");
        assert_eq!(spec["properties"]["size"]["description"], "How big.");
        // `buildListSchema`.
        let list = &defs["com.example.v1.ThingList"];
        assert_eq!(list["description"], "ThingList is a list of Thing");
        assert_eq!(
            list["properties"]["apiVersion"]["description"],
            TYPE_META_API_VERSION_DOC
        );
        assert_eq!(
            list["properties"]["kind"]["description"],
            TYPE_META_KIND_DOC
        );
        assert_eq!(
            list["properties"]["metadata"],
            described_ref(lm, LIST_META_DOC)
        );
        assert_eq!(
            list["properties"]["items"],
            json!({
                "description": "List of things. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md",
                "items": { "$ref": format!("{prefix}com.example.v1.Thing") },
                "type": "array"
            })
        );
        assert_eq!(list["required"], json!(["items"]));
    }
    // The described documents still encode as protobuf.
    assert_eq!(get(&api, "/openapi/v2", MIME_V2_PB, "").code, 200);
}

/// R2 P2-8: nested `x-kubernetes-embedded-resource` objects get
/// `apiVersion` / `kind` / `metadata` (v2 and v3), like upstream
/// `addEmbeddedProperties`.
#[test]
fn embedded_resources_get_type_and_object_meta() {
    let api = api();
    let mut things = example_resource("things", "Thing");
    things.schema = Some(ResourceInfo::encode_schema(&json!({
        "type": "object",
        "properties": { "spec": {
            "type": "object",
            "properties": {
                "template": {
                    "type": "object",
                    "x-kubernetes-embedded-resource": true,
                    "required": ["spec"],
                    "properties": { "spec": { "type": "object" } }
                },
                "bare": { "type": "object", "x-kubernetes-embedded-resource": true },
                "list": { "type": "array", "items": {
                    "type": "object", "x-kubernetes-embedded-resource": true,
                    "properties": { "data": { "type": "string" } }
                } },
                "open": {
                    "type": "object",
                    "x-kubernetes-embedded-resource": true,
                    "x-kubernetes-preserve-unknown-fields": true
                }
            }
        } }
    })));
    api.catalog().install(
        "example.com",
        group_priority("example.com"),
        &VersionInfo {
            version: "v1".to_owned(),
            resources: vec![things],
        },
    );
    let v2 = body_json(&get(&api, "/openapi/v2", "application/json", ""));
    let v3 = body_json(&get(
        &api,
        "/openapi/v3/apis/example.com/v1",
        "application/json",
        "",
    ));
    let om2 = &v2["definitions"]["com.example.v1.Thing"]["properties"]["metadata"];
    assert!(
        om2["$ref"].as_str().unwrap().ends_with(".ObjectMeta"),
        "{om2}"
    );
    let d2 = &v2["definitions"]["com.example.v1.Thing"]["properties"]["spec"]["properties"];
    let d3 =
        &v3["components"]["schemas"]["com.example.v1.Thing"]["properties"]["spec"]["properties"];
    let root_meta3 = &v3["components"]["schemas"]["com.example.v1.Thing"]["properties"]["metadata"];
    for (d, meta) in [(d2, om2), (d3, root_meta3)] {
        for node in [&d["template"], &d["bare"], &d["list"]["items"]] {
            // Upstream `addEmbeddedProperties` (lower-case) descriptions.
            assert_eq!(
                node["properties"]["apiVersion"],
                json!({ "type": "string", "description": EMBEDDED_API_VERSION_DOC })
            );
            assert_eq!(
                node["properties"]["kind"],
                json!({ "type": "string", "description": EMBEDDED_KIND_DOC })
            );
            assert_eq!(&node["properties"]["metadata"], meta);
            let req = node["required"].as_array().unwrap();
            assert!(req.contains(&json!("apiVersion")) && req.contains(&json!("kind")));
        }
        assert_eq!(
            d["template"]["required"],
            json!(["spec", "kind", "apiVersion"])
        );
        assert!(d["template"]["properties"]["spec"].is_object());
        assert!(d["list"]["items"]["properties"]["data"].is_object());
    }
    // v2 never fixes the properties of a node preserving unknown fields.
    assert!(d2["open"].get("properties").is_none());
    assert!(d2["open"].get("required").is_none());
    assert!(d3["open"]["properties"]["kind"].is_object());
    assert_eq!(get(&api, "/openapi/v2", MIME_V2_PB, "").code, 200);
}

/// R3 P2-5: commas inside a quoted `Accept` parameter value separate
/// nothing — `text/html;note="a, application/json, b"` is only `text/html`.
#[test]
fn quoted_accept_parameters_split_nothing() {
    let api = api();
    let quoted = r#"text/html;note="a, application/json, b""#;
    for target in [
        "/openapi/v3",
        "/openapi/v2",
        "/openapi/v3/apis/apps/v1",
        "/apis",
        "/api/v1",
    ] {
        assert_eq!(get(&api, target, quoted, "").code, 406, "{target}");
        assert_eq!(
            get(&api, target, &format!("{quoted}, application/json"), "").code,
            200,
            "{target}"
        );
    }
}

/// R4 P2-3: a matching legacy discovery clause containing quoted semicolons
/// (such as `note="a;q=0;b"`) returns `200` legacy JSON on `/apis`, `/api`
/// and `/api/v1` rather than being split on `;` into a spurious `q=0` 406.
#[test]
fn legacy_discovery_preserves_quoted_semicolons() {
    let api = api();
    for (target, kind) in [
        ("/apis", "APIGroupList"),
        ("/api", "APIVersions"),
        ("/api/v1", "APIResourceList"),
    ] {
        for accept in [
            r#"application/json;note="a;q=0;b""#,
            r#"application/json;note="x\";q=0;y";pretty=1"#,
        ] {
            let r = get(&api, target, accept, "");
            assert_eq!(r.code, 200, "{target} {accept}");
            assert_eq!(r.content_type, "application/json", "{target} {accept}");
            assert_eq!(body_json(&r)["kind"], kind, "{target} {accept}");
        }
    }
}

/// R4 P2-4: RFC 9110 quoted-pairs (`\X` -> `X`) in `Accept` parameters
/// decode before matching aggregated discovery v2 (`v="v\2"` == `v2`).
#[test]
fn aggregated_discovery_decodes_rfc9110_quoted_pairs() {
    let api = api();
    let accept = r#"application/json;g=apidiscovery.k8s.io;v="v\2";as=APIGroupDiscoveryList"#;
    for target in ["/apis", "/api"] {
        let r = get(&api, target, accept, "");
        assert_eq!(r.code, 200, "{target}");
        assert_eq!(r.content_type, AGGREGATED_JSON, "{target}");
        let v = body_json(&r);
        assert_eq!(v["apiVersion"], "apidiscovery.k8s.io/v2", "{target}");
        assert_eq!(v["kind"], "APIGroupDiscoveryList", "{target}");
    }
}

/// R4 P2-5: non-root legacy discovery (`/api/v1`, `/apis/<group>`,
/// `/apis/<group>/<version>`) rejects any non-empty `sv` clause (406 alone)
/// while still falling back to subsequent usable clauses in `Accept`.
#[test]
fn non_root_legacy_discovery_rejects_non_empty_sv_with_fallback() {
    let api = api();
    for (target, kind) in [
        ("/api/v1", "APIResourceList"),
        ("/apis/apps", "APIGroup"),
        ("/apis/apps/v1", "APIResourceList"),
    ] {
        // Non-empty `sv` alone -> 406.
        assert_eq!(
            get(&api, target, "application/json;sv=v9", "").code,
            406,
            "{target}"
        );
        assert_eq!(
            get(&api, target, r#"application/json;sv="v\9""#, "").code,
            406,
            "{target}"
        );
        // Fallback to a usable JSON clause -> 200.
        let r = get(&api, target, "application/json;sv=v9, application/json", "");
        assert_eq!(r.code, 200, "{target}");
        assert_eq!(r.content_type, "application/json", "{target}");
        assert_eq!(body_json(&r)["kind"], kind, "{target}");
        // Fallback to a usable protobuf clause -> 200 protobuf.
        let p = get(
            &api,
            target,
            "application/json;sv=v9, application/vnd.kubernetes.protobuf;q=0.5",
            "",
        );
        assert_eq!(p.code, 200, "{target}");
        assert_eq!(
            p.content_type, "application/vnd.kubernetes.protobuf",
            "{target}"
        );
        assert_eq!(
            rk_wire::parse_unknown(&p.body).unwrap().kind,
            kind,
            "{target}"
        );
        // Empty `sv` is allowed.
        let ok = get(&api, target, "application/json;sv=", "");
        assert_eq!(ok.code, 200, "{target}");
        assert_eq!(body_json(&ok)["kind"], kind, "{target}");
    }
}

/// R5 P2-5: non-root discovery (`/api/v1`, `/apis/<group>`,
/// `/apis/<group>/<version>`) inspects `sv` (and other media params) on
/// BOTH sides of `q` per RFC 9110 §12.5.1, matching root discovery.
#[test]
fn non_root_discovery_inspects_sv_after_q_with_fallback() {
    let api = api();
    for (target, kind) in [
        ("/api/v1", "APIResourceList"),
        ("/apis/apps", "APIGroup"),
        ("/apis/apps/v1", "APIResourceList"),
    ] {
        // `sv=v9` after `q=1` alone -> 406.
        assert_eq!(
            get(&api, target, "application/json;q=1;sv=v9", "").code,
            406,
            "{target}"
        );
        // `sv=v9` after `q=1` falls back to subsequent protobuf clause -> 200 protobuf.
        let p = get(
            &api,
            target,
            "application/json;q=1;sv=v9, application/vnd.kubernetes.protobuf;q=0.5",
            "",
        );
        assert_eq!(p.code, 200, "{target}");
        assert_eq!(
            p.content_type, "application/vnd.kubernetes.protobuf",
            "{target}"
        );
        assert_eq!(
            rk_wire::parse_unknown(&p.body).unwrap().kind,
            kind,
            "{target}"
        );
        // `sv=v9` after `q=1` falls back to subsequent JSON clause -> 200 JSON.
        let j = get(
            &api,
            target,
            "application/json;q=1;sv=v9, application/json;q=0.5",
            "",
        );
        assert_eq!(j.code, 200, "{target}");
        assert_eq!(j.content_type, "application/json", "{target}");
        assert_eq!(body_json(&j)["kind"], kind, "{target}");
    }
}

/// R3 P2-7: `HEAD` on a watch is headers-only — never a DATA frame (HTTP/2)
/// or a streamed body (HTTP/1.1) — while `GET` still streams events.
#[test]
fn http_head_watch_streams_nothing() {
    let api = api();
    let body = serde_json::to_vec(&json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": { "name": "a" }, "data": { "k": "v" }
    }))
    .unwrap();
    let req = RestRequest {
        method: Method::Post,
        target: "/api/v1/namespaces/ns/configmaps",
        accept: "application/json",
        content_type: "application/json",
        body: &body,
        identity: &admin(),
        user_agent: "",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    };
    match block_on(api.handle(&req)) {
        RestReply::Response(r) => assert_eq!(r.code, 201),
        _ => panic!("unexpected stream reply"),
    }
    rt().block_on(async {
        let srv = ApiServer::new(Arc::new(api))
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = srv.local_addr();
        let accept = [("accept", "application/json")];
        // Control: `GET` streams the initial ADDED event until the timeout.
        let (c, _, b) = timeout(
            Duration::from_secs(10),
            send_raw(
                addr,
                true,
                "GET",
                "/api/v1/configmaps?watch=true&timeoutSeconds=1",
                &accept,
            ),
        )
        .await
        .unwrap();
        assert_eq!(c, 200);
        assert!(!b.is_empty());
        for h2 in [true, false] {
            for path in [
                "/api/v1/watch/pods",
                "/api/v1/pods?watch=true",
                "/api/v1/watch/configmaps",
                "/api/v1/configmaps?watch=true",
                "/api/v1/namespaces/ns/configmaps?watch=1",
            ] {
                let (c, h, b) = timeout(
                    Duration::from_secs(5),
                    send_raw(addr, h2, "HEAD", path, &accept),
                )
                .await
                .unwrap_or_else(|_| panic!("{path} h2={h2}: HEAD watch kept streaming"));
                assert_eq!(c, 200, "{path} h2={h2}");
                assert!(b.is_empty(), "{path} h2={h2}: {} bytes", b.len());
                assert_eq!(h["content-type"], "application/json", "{path} h2={h2}");
            }
        }
        srv.shutdown().await;
    });
}

/// Legacy core discovery (`/api` and `/api/v1`) omits `apiVersion` in JSON
/// like upstream `kube-apiserver` / K3s, while named groups (`/apis`,
/// `/apis/{g}`, `/apis/{g}/{v}`) include `"apiVersion": "v1"`.
#[test]
fn legacy_core_discovery_omits_api_version_like_upstream() {
    let api = api();
    let root = body_json(&get(&api, "/api", "application/json", ""));
    assert_eq!(root["kind"], "APIVersions");
    assert!(root.get("apiVersion").is_none(), "/api: {root}");
    assert_eq!(root["versions"], json!(["v1"]));

    let core_v1 = body_json(&get(&api, "/api/v1", "application/json", ""));
    assert_eq!(core_v1["kind"], "APIResourceList");
    assert_eq!(core_v1["groupVersion"], "v1");
    assert!(core_v1.get("apiVersion").is_none(), "/api/v1: {core_v1}");

    for target in ["/apis", "/apis/apps", "/apis/apps/v1"] {
        let doc = body_json(&get(&api, target, "application/json", ""));
        assert_eq!(doc["apiVersion"], "v1", "{target}: {doc}");
    }

    // Protobuf legacy discovery for `/api` and `/api/v1` still carries its
    // `runtime.Unknown` kind cleanly.
    for (target, want_kind) in [("/api", "APIVersions"), ("/api/v1", "APIResourceList")] {
        let p = get(&api, target, "application/vnd.kubernetes.protobuf", "");
        assert_eq!(p.code, 200, "{target}");
        assert_eq!(rk_wire::parse_unknown(&p.body).unwrap().kind, want_kind);
    }
}

/// `ApiServer::with_request_observer` records wire request headers and
/// response status codes including ETag `304 Not Modified` revalidation.
#[test]
fn http_request_observer_records_etag_and_304() {
    rt().block_on(async {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let srv = ApiServer::new(Arc::new(api()))
            .with_request_observer(move |r| {
                sink.lock().unwrap().push(r.clone());
            })
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = srv.local_addr();
        let (c1, h1, _) =
            send_raw(addr, true, "GET", "/apis", &[("accept", AGGREGATED_JSON)]).await;
        assert_eq!(c1, 200);
        let etag = h1["etag"].to_str().unwrap().to_owned();
        let (c2, _, b2) = send_raw(
            addr,
            true,
            "GET",
            "/apis",
            &[("accept", AGGREGATED_JSON), ("if-none-match", &etag)],
        )
        .await;
        assert_eq!(c2, 304);
        assert!(b2.is_empty());
        srv.shutdown().await;

        let recs = seen.lock().unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].method, "GET");
        assert_eq!(recs[0].target, "/apis");
        assert_eq!(recs[0].status, 200);
        assert_eq!(recs[0].etag, etag);
        assert!(recs[0].if_none_match.is_empty());
        assert_eq!(recs[1].status, 304);
        assert_eq!(recs[1].if_none_match, etag);
        assert_eq!(recs[1].etag, etag);
        assert!(recs[0].request_content_type.is_empty());
    });
}

/// `ApiServer::with_request_observer` records the incoming request
/// `Content-Type` header on PATCH requests so harnesses can verify exact patch
/// media types (`json-patch+json`, `merge-patch+json`, `strategic-merge-patch+json`).
#[test]
fn http_request_observer_records_request_content_type() {
    rt().block_on(async {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let pipe = Arc::new(api());
        let admin = rk_client_api::Identity::new("admin").with_group("system:masters");
        let opts = rk_apiserver::WriteOpts::new(&admin, false);
        pipe.create::<rk_api_core::Namespace>(
            "",
            rk_api_core::Namespace {
                metadata: rk_api_meta::ObjectMeta {
                    name: "default".to_owned(),
                    ..Default::default()
                },
                ..Default::default()
            },
            &opts,
        )
        .await
        .unwrap();
        pipe.create::<rk_api_core::ConfigMap>(
            "default",
            rk_api_core::ConfigMap {
                metadata: rk_api_meta::ObjectMeta {
                    name: "obs-cm".to_owned(),
                    namespace: "default".to_owned(),
                    ..Default::default()
                },
                data: Some([("a".to_owned(), "1".to_owned())].into_iter().collect()),
                ..Default::default()
            },
            &opts,
        )
        .await
        .unwrap();

        let srv = ApiServer::new(pipe)
            .with_request_observer(move |r| {
                sink.lock().unwrap().push(r.clone());
            })
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = srv.local_addr();
        let path = "/api/v1/namespaces/default/configmaps/obs-cm";
        for (ct, body) in [
            ("application/merge-patch+json", r#"{"data":{"b":"2"}}"#),
            (
                "application/json-patch+json",
                r#"[{"op":"replace","path":"/data/a","value":"9"}]"#,
            ),
            (
                "application/strategic-merge-patch+json",
                r#"{"data":{"c":"3"}}"#,
            ),
        ] {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let req = Request::builder()
                .method("PATCH")
                .uri(format!("http://{addr}{path}"))
                .header("content-type", ct)
                .header("accept", "application/json")
                .body(Full::new(Bytes::from_static(body.as_bytes())))
                .unwrap();
            let (mut s, c) = hyper::client::conn::http2::handshake(
                hyper_util::rt::TokioExecutor::new(),
                TokioIo::new(tcp),
            )
            .await
            .unwrap();
            tokio::spawn(async move {
                drop(c.await);
            });
            let resp = s.send_request(req).await.unwrap();
            assert_eq!(resp.status().as_u16(), 200, "PATCH {ct} failed");
        }
        srv.shutdown().await;

        let recs = seen.lock().unwrap();
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[0].method, "PATCH");
        assert_eq!(recs[0].request_content_type, "application/merge-patch+json");
        assert_eq!(recs[1].request_content_type, "application/json-patch+json");
        assert_eq!(
            recs[2].request_content_type,
            "application/strategic-merge-patch+json"
        );
        for r in recs.iter() {
            assert_eq!(r.status, 200);
            assert_eq!(r.content_type, "application/json");
            assert!(!r.dry_run);
        }
    });
}

/// `ApiServer::with_request_observer` records `dry_run` from both query
/// `?dryRun=All` and JSON `DeleteOptions.dryRun: ["All"]` bodies, while
/// returning `false` when a JSON `DeleteOptions` body omits `dryRun`.
#[test]
fn http_request_observer_records_dry_run() {
    rt().block_on(async {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let pipe = Arc::new(api());
        let admin = rk_client_api::Identity::new("admin").with_group("system:masters");
        let opts = rk_apiserver::WriteOpts::new(&admin, false);
        pipe.create::<rk_api_core::Namespace>(
            "",
            rk_api_core::Namespace {
                metadata: rk_api_meta::ObjectMeta {
                    name: "default".to_owned(),
                    ..Default::default()
                },
                ..Default::default()
            },
            &opts,
        )
        .await
        .unwrap();
        pipe.create::<rk_api_core::ConfigMap>(
            "default",
            rk_api_core::ConfigMap {
                metadata: rk_api_meta::ObjectMeta {
                    name: "dry-cm".to_owned(),
                    namespace: "default".to_owned(),
                    ..Default::default()
                },
                data: Some([("a".to_owned(), "1".to_owned())].into_iter().collect()),
                ..Default::default()
            },
            &opts,
        )
        .await
        .unwrap();

        let srv = ApiServer::new(Arc::clone(&pipe))
            .with_request_observer(move |r| {
                sink.lock().unwrap().push(r.clone());
            })
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = srv.local_addr();
        let path = "/api/v1/namespaces/default/configmaps/dry-cm";

        let cases: &[(&str, &str, &str, &str, bool)] = &[
            // 1. PATCH with ?dryRun=All
            (
                "PATCH",
                "/api/v1/namespaces/default/configmaps/dry-cm?dryRun=All",
                "application/strategic-merge-patch+json",
                r#"{"data":{"a":"2"}}"#,
                true,
            ),
            // 2. DELETE with ?dryRun=All and empty body
            (
                "DELETE",
                "/api/v1/namespaces/default/configmaps/dry-cm?dryRun=All",
                "",
                "",
                true,
            ),
            // 3. DELETE with DeleteOptions.dryRun=["All"] JSON body (no query param)
            (
                "DELETE",
                path,
                "application/json",
                r#"{"kind":"DeleteOptions","apiVersion":"v1","dryRun":["All"]}"#,
                true,
            ),
            // 4. DELETE with JSON DeleteOptions omitting dryRun (actually deletes object)
            (
                "DELETE",
                path,
                "application/json",
                r#"{"kind":"DeleteOptions","apiVersion":"v1","propagationPolicy":"Background"}"#,
                false,
            ),
        ];

        for &(method, uri_path, ct, body, _expected_dry) in cases {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut builder = Request::builder()
                .method(method)
                .uri(format!("http://{addr}{uri_path}"))
                .header("accept", "application/json");
            if !ct.is_empty() {
                builder = builder.header("content-type", ct);
            }
            let req = builder
                .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
                .unwrap();
            let (mut s, c) = hyper::client::conn::http2::handshake(
                hyper_util::rt::TokioExecutor::new(),
                TokioIo::new(tcp),
            )
            .await
            .unwrap();
            tokio::spawn(async move {
                drop(c.await);
            });
            let resp = s.send_request(req).await.unwrap();
            assert_eq!(resp.status().as_u16(), 200, "{method} {uri_path} failed");
        }
        srv.shutdown().await;

        let recs = seen.lock().unwrap();
        assert_eq!(recs.len(), cases.len());
        for (i, &(method, _, _, _, expected_dry)) in cases.iter().enumerate() {
            assert_eq!(recs[i].method, method, "case {i} method");
            assert_eq!(recs[i].dry_run, expected_dry, "case {i} dry_run");
        }
    });
}
