//! Regression tests for the round-2 audit P2 HTTP / error-envelope findings
//! (EK8, EK10, EK12 / PA-6 / DL15, EK13, EK14, EK15, and the R2 residuals):
//! every expectation is the body upstream `kube-apiserver` v1.37.3 answers
//! for the same request.

use rk_apiserver::rest::{PreBodyDecision, RestReply, RestRequest, RestResponse};
use rk_apiserver::{ApiPipeline, Authorizer, AuthzAttributes, Decision};
use rk_client_api::Identity;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, json_of};

const CMS: &str = "/api/v1/namespaces/ns/configmaps";

fn api() -> ApiPipeline<MvccCacher> {
    let a = ApiPipeline::new(MvccCacher::new());
    let (c, o) = json_of(call(
        &a,
        Method::Post,
        CMS,
        &json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c"}}),
    ));
    assert_eq!(c, 201, "{o}");
    a
}

struct Req<'a> {
    method: Method,
    target: &'a str,
    body: &'a [u8],
    content_type: &'a str,
    user_agent: &'a str,
    accept: &'a str,
}

impl<'a> Req<'a> {
    fn new(method: Method, target: &'a str) -> Self {
        Self {
            method,
            target,
            body: b"",
            content_type: "application/json",
            user_agent: "",
            accept: "application/json",
        }
    }
}

fn send(api: &ApiPipeline<MvccCacher>, r: &Req<'_>) -> RestResponse {
    match send_reply(api, r) {
        RestReply::Response(resp) => resp,
        _ => panic!("unexpected stream reply for {}", r.target),
    }
}

fn send_reply(api: &ApiPipeline<MvccCacher>, r: &Req<'_>) -> RestReply {
    let id = Identity::new("system:admin").with_group("system:masters");
    block_on(api.handle(&RestRequest {
        method: r.method,
        target: r.target,
        accept: r.accept,
        content_type: r.content_type,
        body: r.body,
        identity: &id,
        user_agent: r.user_agent,
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    }))
}

fn status_of(resp: &RestResponse) -> Value {
    serde_json::from_slice(&resp.body).unwrap()
}

fn header<'r>(resp: &'r RestResponse, name: &str) -> Option<&'r str> {
    resp.headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

const NOT_ALLOWED: &str = "the server does not allow this method on the requested resource";

/// EK8: `HEAD` on resource paths and on the GET-only go-restful discovery /
/// `/version` routes is `405` (authorized as `get` first); the
/// non-go-restful `/apis`, `/apis/<g>` and OpenAPI documents keep serving it.
#[test]
fn ek8_head_is_not_routed_on_resources() {
    let a = api();
    for target in [
        "/api/v1/namespaces/ns/configmaps/c",
        "/api/v1/namespaces/ns/configmaps",
        "/api/v1/configmaps?watch=true",
        "/api/v1/namespaces/ns/pods/p/status",
        "/apis/apps/v1/deployments",
        "/api",
        "/api/v1",
        "/apis/apps/v1",
        "/version",
    ] {
        let r = send(&a, &Req::new(Method::Head, target));
        assert_eq!(r.code, 405, "HEAD {target}");
        let s = status_of(&r);
        assert_eq!(s["reason"], "MethodNotAllowed", "{target}");
        assert_eq!(s["message"], NOT_ALLOWED, "{target}");
        assert_eq!(s["details"], json!({}), "{target}");
    }
    for target in ["/apis", "/apis/apps", "/openapi/v2", "/healthz"] {
        assert_eq!(
            send(&a, &Req::new(Method::Head, target)).code,
            200,
            "HEAD {target}"
        );
    }
    assert_eq!(
        send(
            &a,
            &Req::new(Method::Get, "/api/v1/namespaces/ns/configmaps/c")
        )
        .code,
        200
    );
}

/// EK10: the discovery / `/version` `405` is go-restful's generic route
/// status: no verb-based message, `details: {}`, no `Allow` header.
#[test]
fn ek10_discovery_method_not_allowed_shape() {
    let a = api();
    for (method, target) in [
        (Method::Post, "/api/v1"),
        (Method::Put, "/api"),
        (Method::Delete, "/version"),
        (Method::Options, "/apis/apps/v1"),
    ] {
        let r = send(&a, &Req::new(method, target));
        assert_eq!(r.code, 405, "{method:?} {target}");
        assert_eq!(header(&r, "Allow"), None, "{method:?} {target}");
        let s = status_of(&r);
        assert_eq!(s["message"], NOT_ALLOWED, "{method:?} {target}");
        assert_eq!(s["details"], json!({}), "{method:?} {target}");
    }
}

/// EK12 / PA-6 / DL15: unsupported option values (query **and**
/// `DeleteOptions` body) use the `<Kind>Options.meta.k8s.io "" is invalid`
/// envelope with `details.causes`.
#[test]
fn ek12_invalid_options_envelope() {
    let a = api();
    let body = br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"}}"#;
    let target = format!("{CMS}?fieldValidation=Bogus");
    let r = send(
        &a,
        &Req {
            body,
            ..Req::new(Method::Post, &target)
        },
    );
    assert_eq!(r.code, 422);
    assert_eq!(
        status_of(&r),
        json!({
            "kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
            "message": "CreateOptions.meta.k8s.io \"\" is invalid: fieldValidation: Unsupported value: \"Bogus\": supported values: \"\", \"Ignore\", \"Strict\", \"Warn\"",
            "reason": "Invalid",
            "details": {"group": "meta.k8s.io", "kind": "CreateOptions", "causes": [{
                "reason": "FieldValueNotSupported",
                "message": "Unsupported value: \"Bogus\": supported values: \"\", \"Ignore\", \"Strict\", \"Warn\"",
                "field": "fieldValidation"}]},
            "code": 422
        })
    );
    let target = format!("{CMS}?dryRun=Bogus");
    let s = status_of(&send(
        &a,
        &Req {
            body,
            ..Req::new(Method::Post, &target)
        },
    ));
    assert_eq!(
        s["message"],
        "CreateOptions.meta.k8s.io \"\" is invalid: dryRun: Unsupported value: [\"Bogus\"]: supported values: \"All\""
    );
    let target = format!("{CMS}/c?propagationPolicy=Bogus");
    let s = status_of(&send(&a, &Req::new(Method::Delete, &target)));
    assert_eq!(s["details"]["kind"], "DeleteOptions");
    assert_eq!(
        s["message"],
        "DeleteOptions.meta.k8s.io \"\" is invalid: propagationPolicy: Unsupported value: \"Bogus\": supported values: \"Foreground\", \"Background\", \"Orphan\", \"nil\""
    );
    let target = format!("{CMS}?resourceVersion=1&resourceVersionMatch=Bogus");
    let s = status_of(&send(&a, &Req::new(Method::Get, &target)));
    assert_eq!(s["details"]["kind"], "ListOptions");
    assert_eq!(
        s["message"],
        "ListOptions.meta.k8s.io \"\" is invalid: resourceVersionMatch: Unsupported value: \"Bogus\": supported values: \"Exact\", \"NotOlderThan\", \"\""
    );
    // DL15: a body `DeleteOptions.dryRun` is one `NotSupported` on the list.
    let target = format!("{CMS}/c");
    let r = send(
        &a,
        &Req {
            body: br#"{"dryRun":["All","Bogus"]}"#,
            ..Req::new(Method::Delete, &target)
        },
    );
    assert_eq!(r.code, 422);
    assert_eq!(
        status_of(&r)["message"],
        "DeleteOptions.meta.k8s.io \"\" is invalid: dryRun: Unsupported value: [\"All\",\"Bogus\"]: supported values: \"All\""
    );
}

/// EK13: create / update decode failures carry upstream's
/// `transformDecodeError` framing.
#[test]
fn ek13_decode_errors_are_framed_like_upstream() {
    let a = api();
    let cases: [(&str, &[u8], &str); 8] = [
        (
            CMS,
            br#"{"apiVersion":"v1","#,
            "the object provided is unrecognized (must be of type ConfigMap): couldn't get version/kind; json parse error: ",
        ),
        (
            CMS,
            b"",
            "the object provided is unrecognized (must be of type ConfigMap): couldn't get version/kind; json parse error: unexpected end of JSON input (<empty>)",
        ),
        (
            CMS,
            br#"{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s"}}"#,
            "Secret in version \"v1\" cannot be handled as a ConfigMap: converting (v1.Secret) to (core.ConfigMap): unknown conversion",
        ),
        (
            CMS,
            br#"{"apiVersion":"apps/v1","kind":"ConfigMap","metadata":{"name":"s"}}"#,
            "ConfigMap in version \"v1\" cannot be handled as a ConfigMap: no kind \"ConfigMap\" is registered for version \"apps/v1\" in scheme \"pkg/api/legacyscheme/scheme.go:30\"",
        ),
        (
            CMS,
            br#"{"apiVersion":"v9","kind":"ConfigMap","metadata":{"name":"s"}}"#,
            "ConfigMap in version \"v9\" cannot be handled as a ConfigMap: no kind \"ConfigMap\" is registered for version \"v9\" in scheme \"pkg/api/legacyscheme/scheme.go:30\"",
        ),
        (
            "/api/v1/namespaces/ns/pods",
            br#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"}}"#,
            "Deployment in version \"v1\" cannot be handled as a Pod: converting (v1.Deployment) to (core.Pod): unknown conversion",
        ),
        (
            "/api/v1/namespaces/ns/configmaps?fieldValidation=Strict",
            br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"u"},"bogus":1}"#,
            "ConfigMap in version \"v1\" cannot be handled as a ConfigMap: strict decoding error: unknown field \"bogus\"",
        ),
        (
            "/api/v1/namespaces/ns/configmaps/c",
            br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"},"data":7}"#,
            "ConfigMap in version \"v1\" cannot be handled as a ConfigMap: ",
        ),
    ];
    for (target, body, want) in cases {
        let method = if target.ends_with("/c") {
            Method::Put
        } else {
            Method::Post
        };
        let r = send(
            &a,
            &Req {
                body,
                ..Req::new(method, target)
            },
        );
        assert_eq!(r.code, 400, "{target} {}", String::from_utf8_lossy(body));
        let s = status_of(&r);
        let msg = s["message"].as_str().unwrap();
        assert!(msg.starts_with(want), "{msg:?} !~ {want:?}");
        assert_eq!(s["reason"], "BadRequest");
    }
    // The unreadable-body summary is the first 30 bytes plus ` ...`.
    let body = br#"{"apiVersion":"v1",/*c*/"kind":"ConfigMap"}"#;
    let s = status_of(&send(
        &a,
        &Req {
            body,
            ..Req::new(Method::Post, CMS)
        },
    ));
    assert!(
        s["message"]
            .as_str()
            .unwrap()
            .ends_with(r#" ({"apiVersion":"v1",/*c*/"kind" ...)"#),
        "{s}"
    );
}

/// EK14: `isPrettyPrint` — errors are pretty too, `curl` / `Wget` /
/// `Mozilla/5.0` default to pretty, and an unparsable `pretty` is `false`.
#[test]
fn ek14_pretty_print_negotiation() {
    let a = api();
    let pretty = |r: &RestResponse| r.body.starts_with(b"{\n  \"kind\"");
    let r = send(
        &a,
        &Req::new(Method::Get, &format!("{CMS}/nope?pretty=true")),
    );
    assert_eq!(r.code, 404);
    assert!(pretty(&r), "{}", String::from_utf8_lossy(&r.body));
    for ua in ["curl/8.0", "Wget/1.21", "Mozilla/5.0 (X11; Linux x86_64)"] {
        let target = format!("{CMS}/c");
        let r = send(
            &a,
            &Req {
                user_agent: ua,
                ..Req::new(Method::Get, &target)
            },
        );
        assert_eq!(r.code, 200);
        assert!(pretty(&r), "{ua}");
    }
    let target = format!("{CMS}/c?pretty=bogus");
    let r = send(&a, &Req::new(Method::Get, &target));
    assert!(!pretty(&r), "{}", String::from_utf8_lossy(&r.body));
    let target = format!("{CMS}/c?pretty=0");
    let r = send(
        &a,
        &Req {
            user_agent: "curl/8.0",
            ..Req::new(Method::Get, &target)
        },
    );
    assert!(!pretty(&r));
    // A query that fails to parse is still answered pretty for curl.
    let target = format!("{CMS}?limit=x");
    let r = send(
        &a,
        &Req {
            user_agent: "curl/8.0",
            ..Req::new(Method::Get, &target)
        },
    );
    assert_eq!(r.code, 400);
    assert!(pretty(&r), "{}", String::from_utf8_lossy(&r.body));
}

/// EK15: unroutable path shapes are `404` (never routed): a JSON Status
/// with `details: {}` under an API root, Go's plain-text `404 page not
/// found` when the first segment itself is empty / `.` / `..`.
#[test]
fn ek15_unroutable_paths_are_not_found() {
    let a = api();
    for target in [
        "/api/v1//namespaces/ns/configmaps/c",
        "/api/v1/namespaces/ns/configmaps/./c",
        "/api/v1/namespaces/ns/pods/../configmaps/c",
        "/api/v1/namespaces/ns/configmaps/a%2Fb",
    ] {
        let r = send(&a, &Req::new(Method::Get, target));
        assert_eq!(r.code, 404, "{target}");
        assert_eq!(
            status_of(&r),
            json!({"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
                   "message": "the server could not find the requested resource",
                   "reason": "NotFound", "details": {}, "code": 404}),
            "{target}"
        );
    }
    for target in ["//api/v1/namespaces/ns/configmaps/c", "/../api/v1"] {
        let r = send(&a, &Req::new(Method::Get, target));
        assert_eq!(r.code, 404, "{target}");
        assert_eq!(r.content_type, "text/plain; charset=utf-8", "{target}");
        assert_eq!(r.body, b"404 page not found\n", "{target}");
    }
    // The object itself is untouched and still served by its real path.
    assert_eq!(
        send(&a, &Req::new(Method::Get, &format!("{CMS}/c"))).code,
        200
    );
}

fn name_invalid(name: &str, why: &str) -> Value {
    json!({"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
           "message": format!("Name parameter invalid: {name:?}: {why}"),
           "reason": "BadRequest", "code": 400})
}

const ROUTE_NOT_FOUND: &str = "the server could not find the requested resource";

/// R2 (a): a `.` / `..` object name (also percent-encoded) and a name
/// holding `%` are routed and authorized like any name, then rejected by
/// the storage `KeyFunc` check (`store.go:281-306`,
/// `validate/content/path.go:37-62`) before any storage access.
#[test]
fn r2_dot_and_percent_names_are_name_parameter_invalid() {
    let a = api();
    let dotdot = "may not be '..'";
    for (target, name, why) in [
        (format!("{CMS}/%2e%2e"), "..", dotdot),
        (format!("{CMS}/%2E%2e"), "..", dotdot),
        (format!("{CMS}/.."), "..", dotdot),
        (format!("{CMS}/.%2e/"), "..", dotdot),
        (format!("{CMS}/%2e"), ".", "may not be '.'"),
        (format!("{CMS}/a%25b"), "a%b", "may not contain '%'"),
        ("/api/v1/nodes/%2e%2e".to_owned(), "..", dotdot),
        ("/api/v1/namespaces/%2e%2e".to_owned(), "..", dotdot),
        (
            "/apis/apps/v1/namespaces/ns/deployments/%2e%2e".to_owned(),
            "..",
            dotdot,
        ),
    ] {
        for method in [Method::Get, Method::Delete] {
            let r = send(&a, &Req::new(method, &target));
            assert_eq!(
                status_of(&r),
                name_invalid(name, why),
                "{method:?} {target}"
            );
        }
    }
    // `pods/status` registers no DELETE: that stays its `405`.
    let status = "/api/v1/namespaces/ns/pods/%2e%2e/status";
    let r = send(&a, &Req::new(Method::Get, status));
    assert_eq!(status_of(&r), name_invalid("..", dotdot));
    assert_eq!(send(&a, &Req::new(Method::Delete, status)).code, 405);
    let target = format!("{CMS}/%2e%2e");
    let patch = Req {
        body: b"{}",
        content_type: "application/merge-patch+json",
        ..Req::new(Method::Patch, &target)
    };
    assert_eq!(status_of(&send(&a, &patch)), name_invalid("..", dotdot));
    let put = |body: &'static [u8]| {
        status_of(&send(
            &a,
            &Req {
                body,
                ..Req::new(Method::Put, &target)
            },
        ))
    };
    assert_eq!(
        put(br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":".."}}"#),
        name_invalid("..", dotdot)
    );
    // `checkName` (`handlers/update.go`) precedes the storage key.
    assert_eq!(
        put(br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"}}"#)["message"],
        "the name of the object (c) does not match the name on the URL (..)"
    );
    // POST / HEAD are not routed on the item path (`405`); an unknown
    // subresource or resource is an unmatched route (`404`).
    for method in [Method::Post, Method::Head] {
        assert_eq!(send(&a, &Req::new(method, &target)).code, 405, "{method:?}");
    }
    for t in [
        format!("{CMS}/%2e%2e/status"),
        "/api/v1/namespaces/ns/bogusres/%2e%2e".to_owned(),
    ] {
        let s = status_of(&send(&a, &Req::new(Method::Get, &t)));
        assert_eq!(
            (s["code"].clone(), s["message"].clone()),
            (json!(404), json!(ROUTE_NOT_FOUND)),
            "{t}"
        );
        assert_eq!(s["details"], json!({}), "{t}");
    }
    // Upstream `requestinfo.go:221`: a named GET with `?watch=true` keeps verb
    // `get` and reaches `KeyFunc`, returning 400 `Name parameter invalid`.
    let watch = format!("{target}?watch=true&timeoutSeconds=1");
    let watch_r = send(&a, &Req::new(Method::Get, &watch));
    assert_eq!(watch_r.code, 400, "named watch: {watch_r:?}");
    assert_eq!(
        status_of(&watch_r)["message"],
        "Name parameter invalid: \"..\": may not be '..'"
    );
    // Upstream `requestinfo.go:191` + `storage/interfaces.go:425`: a dot
    // namespace reaches storage `PrepareKey` and returns 500 `invalid key`;
    // storage was never mutated.
    let r = send(
        &a,
        &Req::new(Method::Get, "/api/v1/namespaces/%2e%2e/configmaps/c"),
    );
    assert_eq!(r.code, 500);
    assert_eq!(
        status_of(&r)["message"],
        "invalid key: \"/configmaps/../c\""
    );
    let (_, list) = json_of(call(&a, Method::Get, CMS, &Value::Null));
    let names: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["metadata"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["c"]);
}

/// Allows everything but `delete` of the object named `..`.
struct DenyDotDotDelete;

impl Authorizer for DenyDotDotDelete {
    fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
        if a.verb == "delete" && a.name == ".." {
            Decision::Deny(String::new())
        } else {
            Decision::Allow
        }
    }
}

/// R2 (a): the dot name is authorized as the resource request it is (name
/// `..`), before the `400`. Pre-body `authorize_request` derivation for
/// `%2e%2e` is owned by B6 R4 (`request_target_from_http`) and verified in
/// [`r3_p0_authz_derivation_after_b6_r4_rebase`] after rebasing onto B6 R4.
#[test]
fn r2_dot_names_are_authorized_as_resource_requests() {
    let a = ApiPipeline::new(MvccCacher::new()).with_authorizer(DenyDotDotDelete);
    let target = format!("{CMS}/%2e%2e");
    let r = send(&a, &Req::new(Method::Delete, &target));
    assert_eq!(r.code, 403);
    let msg = status_of(&r)["message"].as_str().unwrap().to_owned();
    assert!(msg.starts_with(r#"configmaps ".." is forbidden"#), "{msg}");
    assert_eq!(
        status_of(&send(&a, &Req::new(Method::Get, &target)))["code"],
        400
    );
    // P0-1 through `handle`: GET CM/%2e%2e?watch=true keeps verb `get` (get-only RBAC).
    struct GetOnlyConfigMaps;
    impl Authorizer for GetOnlyConfigMaps {
        fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
            if a.resource_request && a.resource == "configmaps" && a.verb == "get" {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        }
    }
    let get_only = ApiPipeline::new(MvccCacher::new()).with_authorizer(GetOnlyConfigMaps);
    let watch_dot = send(
        &get_only,
        &Req::new(Method::Get, &format!("{target}?watch=true")),
    );
    assert_eq!(watch_dot.code, 400, "{watch_dot:?}");
    assert_eq!(
        status_of(&watch_dot)["message"],
        "Name parameter invalid: \"..\": may not be '..'"
    );
    // P0-2 through `handle`: GET /api/v1/namespaces/%2e%2e/configmaps/c
    // authorizes as resource `configmaps`, namespace `..`, name `c`, then 500 `invalid key`.
    let ns_dot = send(
        &get_only,
        &Req::new(Method::Get, "/api/v1/namespaces/%2e%2e/configmaps/c"),
    );
    assert_eq!(ns_dot.code, 500, "{ns_dot:?}");
    assert_eq!(
        status_of(&ns_dot)["message"],
        "invalid key: \"/configmaps/../c\""
    );
}

/// Post-rebase verification test for the 3 P0 authorization-attribute
/// derivation findings owned by B6 R5 (`t3/a2-rbac-semantics-r5`):
/// - P0-1: pre-body `authorize_request` for `GET CM/%2e%2e?watch=true` keeps
///   resource verb `get` (`requestinfo.go:221`);
/// - P0-2: pre-body `authorize_request` for
///   `GET /api/v1/namespaces/%2e%2e/configmaps/c` classifies as resource
///   `configmaps`, namespace `..`, name `c` (`requestinfo.go:191`);
/// - P0-3: non-resource extension methods `OPTIONS` / `PROPFIND` lower to
///   verbs `"options"` / `"propfind"` (`requestinfo.go:132`).
#[test]
fn r3_p0_authz_derivation_after_b6_r4_rebase() {
    let a = ApiPipeline::new(MvccCacher::new()).with_authorizer(DenyDotDotDelete);
    let target = format!("{CMS}/%2e%2e");
    let id = Identity::new("system:admin").with_group("system:masters");
    let pre = |m| block_on(a.authorize_request(m, &target, &id));
    assert_eq!(pre(Method::Put).unwrap(), PreBodyDecision::Allow);
    assert_eq!(pre(Method::Delete).unwrap_err().code(), 403);

    let t1 = rk_apiserver::auth::request_target_from_http(
        Method::Get,
        "/api/v1/namespaces/default/configmaps/%2e%2e?watch=true",
    );
    assert!(t1.resource_request);
    assert_eq!(t1.verb, "get");
    assert_eq!(t1.name, "..");

    let t2 = rk_apiserver::auth::request_target_from_http(
        Method::Get,
        "/api/v1/namespaces/%2e%2e/configmaps/c",
    );
    assert!(t2.resource_request);
    assert_eq!(t2.resource, "configmaps");
    assert_eq!(t2.namespace, "..");
    assert_eq!(t2.name, "c");

    let t3_opts = rk_apiserver::auth::request_target_from_http_method("OPTIONS", "/version");
    assert!(!t3_opts.resource_request);
    assert_eq!(t3_opts.verb, "options");
    let t3_pf = rk_apiserver::auth::request_target_from_http_method("PROPFIND", "/version");
    assert!(!t3_pf.resource_request);
    assert_eq!(t3_pf.verb, "propfind");
}

/// R2 (b): `/apis`, `/apis/<g>` and `/openapi/*` are `NonGoRestfulMux`
/// handlers serving every method, the go-restful discovery services and
/// `/version` are GET-only (`server/handler.go:121-154`); anything outside
/// the go-restful roots is Go's plain-text `404 page not found`; a collection
/// PUT is the generic `405`.
#[test]
fn r2_non_resource_routes_match_upstream() {
    let a = api();
    for method in [Method::Post, Method::Put, Method::Delete, Method::Patch] {
        for target in [
            "/apis",
            "/apis/apps",
            "/openapi/v2",
            "/openapi/v3",
            "/openapi/v3/api/v1",
            "/openapi/v3/apis/apps/v1",
        ] {
            assert_eq!(
                send(&a, &Req::new(method, target)).code,
                200,
                "{method:?} {target}"
            );
        }
        for target in ["/api", "/api/v1", "/version"] {
            let r = send(&a, &Req::new(method, target));
            assert_eq!(status_of(&r)["message"], NOT_ALLOWED, "{method:?} {target}");
        }
        assert_eq!(
            send(&a, &Req::new(method, "/healthz")).code,
            200,
            "{method:?}"
        );
    }
    for target in ["/livez", "/readyz", "/healthz/ping", "/openapi/v3"] {
        assert_eq!(
            send(&a, &Req::new(Method::Head, target)).code,
            200,
            "HEAD {target}"
        );
    }
    for (method, target) in [
        (Method::Get, "/bogus"),
        (Method::Get, "/bogus/x"),
        (Method::Get, "/x/y/z"),
        (Method::Get, "/apis/bogus"),
        (Method::Get, "/apis/bogus.io/v1"),
        (Method::Get, "/apis/bogus.io/v1/namespaces/ns/foos"),
        (Method::Get, "/openapi/v9"),
        (Method::Get, "/healthz/bogus"),
        (Method::Get, "/metrics/x"),
        (Method::Post, "/bogus"),
    ] {
        let r = send(&a, &Req::new(method, target));
        assert_eq!(r.code, 404, "{method:?} {target}");
        assert_eq!(r.content_type, "text/plain; charset=utf-8", "{target}");
        assert_eq!(r.body, b"404 page not found\n", "{target}");
    }
    for target in [
        "/api/bogus",
        "/api/v9",
        "/api/v1/bogus",
        "/apis/apps/v9",
        "/apis/apps/v1/bogus",
        "/api/v1/namespaces/ns/namespaces/x",
        "/api/v1/namespaces/ns/namespaces",
    ] {
        let s = status_of(&send(&a, &Req::new(Method::Get, target)));
        assert_eq!(s["message"], ROUTE_NOT_FOUND, "{target}");
        assert_eq!(s["details"], json!({}), "{target}");
    }
    // An unknown OpenAPI v3 group-version: bare `404`, before `Accept`.
    let r = send(
        &a,
        &Req {
            accept: "text/html",
            ..Req::new(Method::Get, "/openapi/v3/bogus")
        },
    );
    assert_eq!((r.code, r.content_type, r.body.len()), (404, "", 0));
    for target in [
        CMS,
        "/api/v1/nodes",
        "/api/v1/configmaps",
        "/apis/apps/v1/namespaces/ns/deployments",
    ] {
        let r = send(
            &a,
            &Req {
                body: b"{}",
                ..Req::new(Method::Put, target)
            },
        );
        assert_eq!(r.code, 405, "PUT {target}");
        assert_eq!(status_of(&r)["message"], NOT_ALLOWED, "PUT {target}");
        assert_eq!(status_of(&r)["details"], json!({}), "PUT {target}");
    }
}

/// R2 (d): go-restful's route-level `Accept` check (`jsr311.go:132-154`,
/// `route.go:86-111`): a range must be `*/*` or exactly a `Produces` type.
#[test]
fn r2_go_restful_accept_check() {
    let a = api();
    let media = "application/json, application/yaml, application/vnd.kubernetes.protobuf";
    let item = format!("{CMS}/c");
    for (target, accept, available) in [
        (item.as_str(), "text/html", media.to_owned()),
        (item.as_str(), "application/*", media.to_owned()),
        (
            CMS,
            "text/html",
            format!(
                "{media}, application/json;stream=watch, application/vnd.kubernetes.protobuf;stream=watch"
            ),
        ),
    ] {
        let r = send(
            &a,
            &Req {
                accept,
                ..Req::new(Method::Get, target)
            },
        );
        assert_eq!(
            status_of(&r),
            json!({"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
                   "message": format!("406: Not Acceptable\n\nAvailable representations: {available}"),
                   "reason": "NotAcceptable", "details": {}, "code": 406}),
            "{target} {accept}"
        );
    }
    for accept in [
        "",
        "*/*",
        "text/html, application/json",
        "application/json;q=0.5, text/html",
        "text/html;q=1, */*;q=0.1",
    ] {
        let r = send(
            &a,
            &Req {
                accept,
                ..Req::new(Method::Get, &item)
            },
        );
        assert_eq!(r.code, 200, "{accept:?}");
    }
}

/// R2 (c): review bodies carry the same `transformDecodeError` framing, and
/// a body summary that does not start with `{` is hex (`rest.go:355-370`).
#[test]
fn r2_review_decode_errors_are_framed() {
    let a = api().with_auth_apis();
    let ssar = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews";
    let lsar = "/apis/authorization.k8s.io/v1/namespaces/ns/localsubjectaccessreviews";
    let peek = r#"json: cannot unmarshal array into Go value of type struct { APIVersion string "json:\"apiVersion,omitempty\""; Kind string "json:\"kind,omitempty\"" }"#;
    for (target, body, want) in [
        (
            ssar,
            &b""[..],
            "the object provided is unrecognized (must be of type SelfSubjectAccessReview): couldn't get version/kind; json parse error: unexpected end of JSON input (<empty>)".to_owned(),
        ),
        (
            ssar,
            b"[]",
            format!("the object provided is unrecognized (must be of type SelfSubjectAccessReview): couldn't get version/kind; json parse error: {peek} (5b5d)"),
        ),
        (
            CMS,
            b"[]",
            format!("the object provided is unrecognized (must be of type ConfigMap): couldn't get version/kind; json parse error: {peek} (5b5d)"),
        ),
        (
            ssar,
            br#"{"apiVersion":"v1","kind":"Pod"}"#,
            "Pod in version \"v1\" cannot be handled as a SelfSubjectAccessReview: converting (v1.Pod) to (authorization.SelfSubjectAccessReview): unknown conversion".to_owned(),
        ),
        (
            lsar,
            br#"{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview"}"#,
            "SubjectAccessReview in version \"v1\" cannot be handled as a LocalSubjectAccessReview: converting (v1.SubjectAccessReview) to (authorization.LocalSubjectAccessReview): unknown conversion".to_owned(),
        ),
        (
            ssar,
            br#"{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectAccessReview"}"#,
            "SelfSubjectAccessReview in version \"v1\" cannot be handled as a SelfSubjectAccessReview: no kind \"SelfSubjectAccessReview\" is registered for version \"authentication.k8s.io/v1\" in scheme \"pkg/api/legacyscheme/scheme.go:30\"".to_owned(),
        ),
    ] {
        let r = send(
            &a,
            &Req {
                body,
                ..Req::new(Method::Post, target)
            },
        );
        assert_eq!(r.code, 400, "{target} {}", String::from_utf8_lossy(body));
        assert_eq!(status_of(&r)["message"], want.as_str(), "{target}");
    }
    let s = status_of(&send(
        &a,
        &Req {
            body: b"{bad",
            ..Req::new(Method::Post, ssar)
        },
    ));
    let msg = s["message"].as_str().unwrap();
    assert_eq!(
        msg,
        "the object provided is unrecognized (must be of type SelfSubjectAccessReview): couldn't get version/kind; json parse error: invalid character 'b' looking for beginning of object key string ({bad)"
    );
}

/// A2-P2-HTTP R3: dot-namespace resource requests return upstream's 500
/// `invalid key: "<rel_key>"` (`storage/interfaces.go:420-432`).
#[test]
fn r3_dot_namespace_returns_upstream_500_invalid_key() {
    let a = api();
    for (target, want_key) in [
        ("/api/v1/namespaces/%2e%2e/configmaps/c", "/configmaps/../c"),
        ("/api/v1/namespaces/%2e/configmaps/c", "/configmaps/./c"),
        ("/api/v1/namespaces/%2e%2e/configmaps", "/configmaps/.."),
    ] {
        let r = send(&a, &Req::new(Method::Get, target));
        assert_eq!(r.code, 500, "{target}: {r:?}");
        let s = status_of(&r);
        let msg = format!("invalid key: {want_key:?}");
        assert_eq!(s["message"], msg, "{target}: {s}");
        assert!(s.get("reason").is_none(), "{target}: {s}");
        assert!(s.get("details").is_none(), "{target}: {s}");
    }
    // When BOTH namespace and name are `..`, KeyFunc's 400 `Name parameter
    // invalid` runs before storage `PrepareKey` (`store.go:290`).
    let r = send(
        &a,
        &Req::new(Method::Get, "/api/v1/namespaces/%2e%2e/configmaps/%2e%2e"),
    );
    assert_eq!(r.code, 400, "{r:?}");
    assert_eq!(
        status_of(&r)["message"],
        "Name parameter invalid: \"..\": may not be '..'"
    );
}

/// A2-P2-HTTP R3: `application/yaml` output for objects, lists and Status
/// errors (`codec_factory.go:72`) plus `Content-Type: application/yaml`
/// input on POST, PUT and DELETE.
#[test]
fn r3_yaml_responses_and_request_bodies() {
    let a = api();
    // Create with YAML body, covering multi-line strings, special chars,
    // YAML 1.1 keyword strings, empty maps, and numbers.
    let yaml_create = concat!(
        "apiVersion: v1\n",
        "kind: ConfigMap\n",
        "metadata:\n",
        "  name: yaml-cm\n",
        "  labels:\n",
        "    flag: \"true\"\n",
        "    num: \"42\"\n",
        "data:\n",
        "  multi: |\n",
        "    line1\n",
        "    line2\n",
        "  no_nl: |-\n",
        "    alpha\n",
        "    beta\n",
        "  colon: \"a: b\"\n",
        "  yes_str: \"yes\"\n",
        "  empty: \"\"\n",
    );
    let r = send(
        &a,
        &Req {
            accept: "application/yaml",
            content_type: "application/yaml",
            body: yaml_create.as_bytes(),
            ..Req::new(Method::Post, CMS)
        },
    );
    assert_eq!(r.code, 201, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.content_type, "application/yaml");
    let body_str = core::str::from_utf8(&r.body).unwrap();
    assert!(body_str.contains("apiVersion: v1\n"), "{body_str}");
    assert!(body_str.contains("kind: ConfigMap\n"), "{body_str}");
    assert!(body_str.contains("  colon: 'a: b'\n"), "{body_str}");
    assert!(body_str.contains("  empty: \"\"\n"), "{body_str}");
    assert!(
        body_str.contains("  multi: |\n    line1\n    line2\n"),
        "{body_str}"
    );
    assert!(
        body_str.contains("  no_nl: |-\n    alpha\n    beta\n"),
        "{body_str}"
    );
    assert!(body_str.contains("  yes_str: \"yes\"\n"), "{body_str}");

    // GET object as YAML.
    let item = format!("{CMS}/yaml-cm");
    let r = send(
        &a,
        &Req {
            accept: "application/yaml",
            ..Req::new(Method::Get, &item)
        },
    );
    assert_eq!(r.code, 200);
    assert_eq!(r.content_type, "application/yaml");
    let get_yaml = core::str::from_utf8(&r.body).unwrap();
    assert!(get_yaml.contains("  name: yaml-cm\n"), "{get_yaml}");
    assert!(get_yaml.contains("    flag: \"true\"\n"), "{get_yaml}");
    assert!(get_yaml.contains("    num: \"42\"\n"), "{get_yaml}");

    // GET list as YAML (compact `- ` sequence under `items:`).
    let r = send(
        &a,
        &Req {
            accept: "application/yaml",
            ..Req::new(Method::Get, CMS)
        },
    );
    assert_eq!(r.code, 200);
    assert_eq!(r.content_type, "application/yaml");
    let list_yaml = core::str::from_utf8(&r.body).unwrap();
    assert!(list_yaml.contains("kind: ConfigMapList\n"), "{list_yaml}");
    assert!(list_yaml.contains("items:\n- metadata:\n"), "{list_yaml}");

    // Missing object with `Accept: application/yaml` returns 404 YAML Status.
    let r = send(
        &a,
        &Req {
            accept: "application/yaml",
            ..Req::new(Method::Get, &format!("{CMS}/does-not-exist"))
        },
    );
    assert_eq!(r.code, 404);
    assert_eq!(r.content_type, "application/yaml");
    let err_yaml = core::str::from_utf8(&r.body).unwrap();
    assert!(err_yaml.contains("kind: Status\n"), "{err_yaml}");
    assert!(err_yaml.contains("code: 404\n"), "{err_yaml}");
    assert!(err_yaml.contains("reason: NotFound\n"), "{err_yaml}");

    // PUT and DELETE with `Content-Type: application/yaml`.
    let yaml_put =
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: yaml-cm\ndata:\n  k: updated\n";
    let r = send(
        &a,
        &Req {
            accept: "application/yaml",
            content_type: "application/yaml",
            body: yaml_put.as_bytes(),
            ..Req::new(Method::Put, &item)
        },
    );
    assert_eq!(r.code, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(
        core::str::from_utf8(&r.body)
            .unwrap()
            .contains("  k: updated\n"),
        "{}",
        String::from_utf8_lossy(&r.body)
    );
    let r = send(
        &a,
        &Req {
            accept: "application/yaml",
            content_type: "application/yaml",
            body: b"propagationPolicy: Background\n",
            ..Req::new(Method::Delete, &item)
        },
    );
    assert_eq!(r.code, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.content_type, "application/yaml");
}

/// A2-P2-HTTP R3 P2s:
/// - generic 405 (`details: {}`) for POST/OPTIONS on object path and POST on
///   all-namespaces collection (`/api/v1/configmaps`);
/// - `/api/v1` 406 representation list and `details: {}`;
/// - 415 checked before 406 on PATCH;
/// - review API `{"spec":{}}` 422 omits `details.kind` and renders `null`;
/// - DL15 UID-precondition conflict wording (`rest/delete.go:86`).
#[test]
fn r3_p2_http_envelopes_405_406_415_review_422_and_dl15() {
    let a = api().with_auth_apis();
    let item = format!("{CMS}/c");

    // P2-1: generic 405 for POST and OPTIONS on object path, and POST to
    // all-namespaces collection.
    for (method, target, body) in [
        (Method::Post, item.as_str(), &b"{}"[..]),
        (Method::Options, item.as_str(), &b""[..]),
        (Method::Post, "/api/v1/configmaps", &b"{}"[..]),
    ] {
        let r = send(
            &a,
            &Req {
                body,
                ..Req::new(method, target)
            },
        );
        assert_eq!(r.code, 405, "{method:?} {target}: {:?}", status_of(&r));
        assert_eq!(
            status_of(&r),
            json!({
                "kind": "Status",
                "apiVersion": "v1",
                "metadata": {},
                "status": "Failure",
                "message": NOT_ALLOWED,
                "reason": "MethodNotAllowed",
                "details": {},
                "code": 405
            }),
            "{method:?} {target}"
        );
    }
    // `LIST` with `?fieldSelector=metadata.name=<v>` populates `info.name`
    // for RBAC but must still route as a collection `200 ConfigMapList`
    // (both namespaced and all-namespaces).
    for target in [
        format!("{CMS}?fieldSelector=metadata.name%3Dc"),
        "/api/v1/configmaps?fieldSelector=metadata.name%3Dc".to_owned(),
    ] {
        let r = send(&a, &Req::new(Method::Get, &target));
        assert_eq!(r.code, 200, "{target}: {:?}", status_of(&r));
        assert_eq!(status_of(&r)["kind"], "ConfigMapList", "{target}");
    }

    // P2-4a: `/api/v1` 406 carries route-level representation list & `details: {}`.
    let r = send(
        &a,
        &Req {
            accept: "text/html",
            ..Req::new(Method::Get, "/api/v1")
        },
    );
    assert_eq!(
        status_of(&r),
        json!({
            "kind": "Status",
            "apiVersion": "v1",
            "metadata": {},
            "status": "Failure",
            "message": "406: Not Acceptable\n\nAvailable representations: application/json, application/yaml, application/vnd.kubernetes.protobuf",
            "reason": "NotAcceptable",
            "details": {},
            "code": 406
        })
    );

    // P2-4b: 415 is checked before 406 on PATCH (`go-restful/v3/jsr311.go:116`).
    let r = send(
        &a,
        &Req {
            accept: "text/html",
            content_type: "text/plain",
            body: b"{}",
            ..Req::new(Method::Patch, &item)
        },
    );
    assert_eq!(r.code, 415, "{:?}", status_of(&r));

    // P2-5: review API `{"spec":{}}` 422 omits `details.kind` and renders `null`.
    let r = send(
        &a,
        &Req {
            body: br#"{"spec":{}}"#,
            ..Req::new(
                Method::Post,
                "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
            )
        },
    );
    assert_eq!(r.code, 422);
    let s = status_of(&r);
    assert_eq!(s["details"]["group"], "authorization.k8s.io");
    assert!(
        s["details"].get("kind").is_none(),
        "details.kind must be omitted: {s}"
    );
    assert_eq!(
        s["details"]["causes"][0]["message"],
        "Invalid value: null: exactly one of nonResourceAttributes or resourceAttributes must be specified",
        "{s}"
    );
    assert_eq!(
        s["message"],
        ".authorization.k8s.io \"\" is invalid: spec: Invalid value: null: exactly one of nonResourceAttributes or resourceAttributes must be specified",
        "{s}"
    );

    // P2-6: DL15 UID-precondition conflict wording (`rest/delete.go:86`).
    let uid = status_of(&send(&a, &Req::new(Method::Get, &item)))["metadata"]["uid"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = send(
        &a,
        &Req {
            body: br#"{"preconditions":{"uid":"wrong"}}"#,
            ..Req::new(Method::Delete, &item)
        },
    );
    assert_eq!(r.code, 409);
    let s = status_of(&r);
    assert_eq!(
        s["message"],
        format!(
            "Operation cannot be fulfilled on ConfigMap \"c\": the UID in the precondition (wrong) does not match the UID in record ({uid}). The object might have been deleted and then recreated"
        ),
        "{s}"
    );
}

/// A2-P2-HTTP R4 P0 (rule 1): YAML and JSON `DeleteOptions` bodies share the
/// exact same `apiVersion`/`kind` validation (`handlers/delete.go:103-114`);
/// a wrong kind returns `400` and never deletes the target object.
#[test]
fn r4_yaml_delete_options_kind_validation_matches_json() {
    let a = api();
    let item = format!("{CMS}/del-guard");
    let created = send(
        &a,
        &Req {
            body: br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"del-guard"}}"#,
            ..Req::new(Method::Post, CMS)
        },
    );
    assert_eq!(created.code, 201, "{:?}", status_of(&created));

    for (ct, body) in [
        (
            "application/yaml",
            &b"apiVersion: v1\nkind: ConfigMap\n"[..],
        ),
        (
            "application/json",
            &br#"{"apiVersion":"v1","kind":"ConfigMap"}"#[..],
        ),
    ] {
        let r = send(
            &a,
            &Req {
                content_type: ct,
                body,
                ..Req::new(Method::Delete, &item)
            },
        );
        assert_eq!(r.code, 400, "{ct}: {:?}", status_of(&r));
        assert!(
            status_of(&r)["message"]
                .as_str()
                .unwrap_or("")
                .contains(r#"no kind "ConfigMap" is registered for version "v1""#),
            "{ct}: {}",
            status_of(&r)
        );
        // Object must NOT have been deleted.
        assert_eq!(send(&a, &Req::new(Method::Get, &item)).code, 200, "{ct}");
    }

    // Another meta kind (`ListOptions`) fails with the conversion error, still preserving `c`.
    let r = send(
        &a,
        &Req {
            content_type: "application/yaml",
            body: b"apiVersion: v1\nkind: ListOptions\n",
            ..Req::new(Method::Delete, &item)
        },
    );
    assert_eq!(r.code, 400, "{:?}", status_of(&r));
    assert_eq!(
        status_of(&r)["message"],
        "decoded object cannot be converted to DeleteOptions"
    );
    assert_eq!(send(&a, &Req::new(Method::Get, &item)).code, 200);

    // Valid YAML `DeleteOptions` deletes `c`.
    let r = send(
        &a,
        &Req {
            content_type: "application/yaml",
            body:
                b"apiVersion: meta.k8s.io/v1\nkind: DeleteOptions\npropagationPolicy: Background\n",
            ..Req::new(Method::Delete, &item)
        },
    );
    assert_eq!(r.code, 200, "{:?}", status_of(&r));
    assert_eq!(send(&a, &Req::new(Method::Get, &item)).code, 404);
}

/// A2-P2-HTTP R4 P1s (rules 1, 3):
/// - YAML block scalar preserves content whitespace beyond indent;
/// - YAML anchors & aliases work (and alias bombs fail closed);
/// - RK's own YAML GET output for a long annotation round-trips into YAML PUT;
/// - YAML PUT with `metadata.managedFields: []` clears field ownership;
/// - YAML Scale `spec.replicas: 2.0` is emitted as JSON `2` and accepted `200`.
#[test]
fn r4_yaml_block_ws_aliases_roundtrip_managed_fields_and_scale_float() {
    let a = api();

    // 1. Block scalar whitespace beyond indent (`scannerc.go:2270`).
    let r = send(
        &a,
        &Req {
            content_type: "application/yaml",
            body: concat!(
                "apiVersion: v1\n",
                "kind: ConfigMap\n",
                "metadata:\n",
                "  name: ws-cm\n",
                "data:\n",
                "  script: |-\n",
                "    A\n",
                "      \n",
                "    B\n",
            )
            .as_bytes(),
            ..Req::new(Method::Post, CMS)
        },
    );
    assert_eq!(r.code, 201, "{}", status_of(&r));
    assert_eq!(status_of(&r)["data"]["script"], "A\n  \nB");

    // 2. Anchors & aliases on YAML POST, plus alias bomb rejection.
    let r = send(
        &a,
        &Req {
            content_type: "application/yaml",
            body: b"{apiVersion: v1, kind: ConfigMap, metadata: {name: alias-cm}, data: {first: &value hello, second: *value}}",
            ..Req::new(Method::Post, CMS)
        },
    );
    assert_eq!(r.code, 201, "{}", status_of(&r));
    assert_eq!(status_of(&r)["data"]["first"], "hello");
    assert_eq!(status_of(&r)["data"]["second"], "hello");

    let bomb = concat!(
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: bomb-cm\n",
        "a: &a [1, 1, 1, 1, 1, 1, 1, 1, 1, 1]\n",
        "b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\n",
        "c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n",
        "d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\n",
    );
    let r = send(
        &a,
        &Req {
            content_type: "application/yaml",
            body: bomb.as_bytes(),
            ..Req::new(Method::Post, CMS)
        },
    );
    assert_eq!(r.code, 400, "{}", status_of(&r));

    // 3. Round-trip: RK's own YAML GET for long annotations (plain, single-quoted,
    // double-quoted > 80 cols) must be accepted by RK's YAML PUT.
    let long_plain = "word01 word02 word03 word04 word05 word06 word07 word08 word09 word10 word11 word12 word13 word14 word15";
    let long_single = "prefix: word01 word02 word03 word04 word05 word06 word07 word08 word09 word10 word11 word12 word13 word14";
    let long_double = "tab\tword01 word02 word03 word04 word05 word06 word07 word08 word09 word10 word11 word12 word13 word14";
    let create_rt = serde_json::to_vec(&json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": "rt-cm",
            "annotations": {
                "example.com/plain": long_plain,
                "example.com/single": long_single,
                "example.com/double": long_double
            }
        },
        "data": { "k": "v" }
    }))
    .unwrap();
    let r = send(
        &a,
        &Req {
            body: &create_rt,
            ..Req::new(Method::Post, CMS)
        },
    );
    assert_eq!(r.code, 201, "{}", status_of(&r));
    let rt_path = format!("{CMS}/rt-cm");
    let got = send(
        &a,
        &Req {
            accept: "application/yaml",
            ..Req::new(Method::Get, &rt_path)
        },
    );
    assert_eq!(got.code, 200);
    let got_yaml = String::from_utf8(got.body.clone()).unwrap();
    // Confirm RK's YAML emitter actually wrapped the long plain annotation.
    assert!(
        got_yaml.contains("\n      word"),
        "expected wrapped multi-line scalar in GET output:\n{got_yaml}"
    );
    let put = send(
        &a,
        &Req {
            content_type: "application/yaml",
            body: &got.body,
            ..Req::new(Method::Put, &rt_path)
        },
    );
    assert_eq!(put.code, 200, "{}", status_of(&put));
    let put_ann = &status_of(&put)["metadata"]["annotations"];
    assert_eq!(put_ann["example.com/plain"], long_plain);
    assert_eq!(put_ann["example.com/single"], long_single);
    assert_eq!(put_ann["example.com/double"], long_double);
}

/// A2-P2-HTTP R4 P1 (rule 3): YAML PUT with `metadata.managedFields: []`
/// clears prior field ownership (`fieldmanager.go:96`).
#[test]
fn r4_yaml_managed_fields_reset_clears_ownership() {
    let a = api();
    let ssa = send(
        &a,
        &Req {
            content_type: "application/apply-patch+yaml",
            body: b"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: mf-cm\ndata:\n  k: v\n",
            ..Req::new(
                Method::Patch,
                &format!("{CMS}/mf-cm?fieldManager=old-owner"),
            )
        },
    );
    assert_eq!(ssa.code, 201, "{}", status_of(&ssa));
    let rv = status_of(&ssa)["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let clear_yaml = format!(
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: mf-cm\n  resourceVersion: {rv:?}\n  managedFields: []\ndata:\n  k: v\n"
    );
    let cleared = send(
        &a,
        &Req {
            content_type: "application/yaml",
            body: clear_yaml.as_bytes(),
            ..Req::new(Method::Put, &format!("{CMS}/mf-cm?fieldManager=new-owner"))
        },
    );
    assert_eq!(cleared.code, 200, "{}", status_of(&cleared));
    let mf = status_of(&cleared)["metadata"]["managedFields"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        mf.iter().all(|e| e["manager"] != "old-owner"),
        "YAML managedFields: [] must clear old-owner: {mf:?}"
    );
}

/// A2-P2-HTTP R4 P1 (rule 3): YAML Scale `spec.replicas: 2.0` is emitted as
/// JSON `2` (`sigs.k8s.io/yaml@v1.6.0/yaml.go:174`) and accepted with `200`.
#[test]
fn r4_yaml_scale_integral_float_accepted() {
    let a = api();
    let deps = "/apis/apps/v1/namespaces/default/deployments";
    let dep_body = serde_json::to_vec(&json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": { "name": "scale-dep" },
        "spec": {
            "replicas": 1,
            "selector": { "matchLabels": { "app": "s" } },
            "template": {
                "metadata": { "labels": { "app": "s" } },
                "spec": { "containers": [{ "name": "c", "image": "busybox" }] }
            }
        }
    }))
    .unwrap();
    let d = send(
        &a,
        &Req {
            body: &dep_body,
            ..Req::new(Method::Post, deps)
        },
    );
    assert_eq!(d.code, 201, "{}", status_of(&d));
    let scale_put = send(
        &a,
        &Req {
            content_type: "application/yaml",
            body: b"apiVersion: autoscaling/v1\nkind: Scale\nmetadata:\n  name: scale-dep\n  namespace: default\nspec:\n  replicas: 2.0\n",
            ..Req::new(Method::Put, &format!("{deps}/scale-dep/scale"))
        },
    );
    assert_eq!(scale_put.code, 200, "{}", status_of(&scale_put));
    assert_eq!(status_of(&scale_put)["spec"]["replicas"], 2);
}
