//! The two `404` bodies of upstream v1.38. A path no handler serves ends in
//! `notfoundhandler`, whose plain-text `404 page not found` became a JSON
//! `Status` (`staging/src/k8s.io/apiserver/pkg/util/notfoundhandler/not_found_handler.go:56-66`,
//! `not_found_handler_test.go`); an unknown resource below a built-in
//! group-version is go-restful's "could not find the requested resource".

use rk_apiserver::ApiPipeline;
use rk_apiserver::rest::RestReply;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::Value;

use crate::common::{call, call_raw, json_of};
use crate::crd::{api, create_crd};

const PAGE: &str = r#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"404 page not found","reason":"NotFound","code":404}"#;

fn get(a: &ApiPipeline<MvccCacher>, path: &str) -> (u16, &'static str, String) {
    let RestReply::Response(r) = call_raw(a, Method::Get, path, &[], "", "application/json") else {
        panic!("{path}: not a plain response");
    };
    let body = String::from_utf8_lossy(&r.body).trim_end().to_owned();
    (r.code, r.content_type, body)
}

#[test]
fn a_path_nothing_serves_is_a_status_404() {
    let a = api();
    create_crd(&a);
    for path in [
        "/foo",
        "/foo/bar",
        "/livez/bogus",
        "/readyz/bogus",
        "/api/v2",
        "/apis/nope.example",
        "/apis/nope.example/v1",
        "/apis/apps/v2",
        "/apis/nope.example/v1/things",
        "/apis/nope.example/v1/namespaces/default/things/x",
        "/apis/apps/v2/deployments",
        "/apis/example.com/v1/unknown",
        // Served, but in the other scope.
        "/apis/example.com/v1/widgets/w1",
        "/openid/v1/jwks",
        "/.well-known/openid-configuration",
    ] {
        let (code, content_type, body) = get(&a, path);
        assert_eq!(code, 404, "{path}: {body}");
        assert_eq!(content_type, "application/json", "{path}");
        assert_eq!(body, PAGE, "{path}");
    }
}

#[test]
fn an_unknown_resource_of_a_built_in_group_version_is_not_a_page() {
    let a = api();
    create_crd(&a);
    for path in [
        "/api/v1/foos",
        "/api/v1/namespaces/default/foos/x",
        "/apis/apps/v1/foos",
        "/apis/apps/v1/namespaces/default/deployments/d/bogus",
        "/apis/authorization.k8s.io/v1/foos",
        "/apis/apiextensions.k8s.io/v1/foos",
    ] {
        let (code, o) = json_of(call(&a, Method::Get, path, &Value::Null));
        assert_eq!(code, 404, "{path}: {o}");
        assert_eq!(o["reason"], "NotFound", "{path}: {o}");
        assert_eq!(
            o["message"], "the server could not find the requested resource",
            "{path}: {o}"
        );
    }
}
