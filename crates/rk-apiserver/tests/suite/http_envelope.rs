//! Regression tests for the round-2 audit P2 HTTP / error-envelope findings
//! (EK8, EK10, EK12 / PA-6 / DL15, EK13, EK14, EK15): every expectation is
//! the body upstream `kube-apiserver` v1.37.3 answers for the same request.

use rk_apiserver::ApiPipeline;
use rk_apiserver::rest::{RestReply, RestRequest, RestResponse};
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
}

impl<'a> Req<'a> {
    fn new(method: Method, target: &'a str) -> Self {
        Self {
            method,
            target,
            body: b"",
            content_type: "application/json",
            user_agent: "",
        }
    }
}

fn send(api: &ApiPipeline<MvccCacher>, r: &Req<'_>) -> RestResponse {
    let id = Identity::new("system:admin").with_group("system:masters");
    match block_on(api.handle(&RestRequest {
        method: r.method,
        target: r.target,
        accept: "application/json",
        content_type: r.content_type,
        body: r.body,
        identity: &id,
        user_agent: r.user_agent,
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    })) {
        RestReply::Response(resp) => resp,
        _ => panic!("unexpected stream reply for {}", r.target),
    }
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
