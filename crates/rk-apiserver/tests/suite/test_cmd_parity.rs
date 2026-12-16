//! Upstream kubectl command suite (kubernetes `test/cmd`, `tools/kubectl-test-cmd`) parity:
//! server responses whose text the upstream scripts match.

use rk_apiserver::ApiPipeline;
use rk_apiserver::rest::{RestReply, RestRequest};
use rk_client_api::Identity;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;

use crate::common::{call_raw, json_of};

fn api() -> ApiPipeline<MvccCacher> {
    ApiPipeline::new(MvccCacher::new())
}

const VALID_POD_YAML: &[u8] = b"apiVersion: v1\nkind: Pod\nmetadata:\n  name: valid-pod\n  labels:\n    name: valid-pod\nspec:\n  containers:\n  - name: kubernetes-serve-hostname\n    image: registry.k8s.io/serve_hostname\n";

/// `test/cmd/create.sh` `run_kubectl_create_error_tests`: `kubectl create --raw
/// /api/v1/namespaces -f valid-pod.yaml` posts the YAML file without a content type; upstream
/// answers 400 `the object provided is unrecognized (must be of type Namespace): couldn't get
/// version/kind; json parse error: ... (<hex of the first 30 bytes> ...)`.
#[test]
fn yaml_body_without_content_type_is_an_unrecognized_object() {
    let a = api();
    let (code, o) = json_of(call_raw(
        &a,
        Method::Post,
        "/api/v1/namespaces",
        VALID_POD_YAML,
        "",
        "application/json",
    ));
    assert_eq!(code, 400, "{o}");
    assert_eq!(o["reason"], "BadRequest", "{o}");
    // The first 30 bytes, `apiVersion: v1\nkind: Pod\nmetad`, in hex.
    let hex = "61706956657273696f6e3a2076310a6b696e643a20506f640a6d65746164";
    assert_eq!(
        o["message"],
        format!(
            "the object provided is unrecognized (must be of type Namespace): couldn't get version/kind; \
             json parse error: invalid character 'a' looking for beginning of value ({hex} ...)"
        )
    );
    // Nothing was created from it.
    let (code, o) = json_of(call_raw(
        &a,
        Method::Get,
        "/api/v1/namespaces/valid-pod",
        b"",
        "",
        "application/json",
    ));
    assert_eq!(code, 404, "{o}");
}

/// A body that names its kind but does not decode: upstream `<Kind> in version "<v>" cannot be
/// handled as a <Kind>: <decode error>`.
#[test]
fn typed_decode_error_names_the_kind_and_version() {
    let a = api();
    let body = br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","labels":"invalid"},"spec":{"containers":[{"name":"c","image":"i"}]}}"#;
    let (code, o) = json_of(call_raw(
        &a,
        Method::Post,
        "/api/v1/namespaces/default/pods",
        body,
        "application/json",
        "application/json",
    ));
    assert_eq!(code, 400, "{o}");
    let msg = o["message"].as_str().unwrap_or_default();
    assert!(
        msg.starts_with("Pod in version \"v1\" cannot be handled as a Pod: "),
        "{msg}"
    );
    assert!(msg.contains("cannot unmarshal string"), "{msg}");
    // A namespaced group/version reports the version only, as upstream's gvk.Version.
    let body =
        br#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d","labels":"x"}}"#;
    let (code, o) = json_of(call_raw(
        &a,
        Method::Post,
        "/apis/apps/v1/namespaces/default/deployments",
        body,
        "application/json",
        "application/json",
    ));
    assert_eq!(code, 400, "{o}");
    let msg = o["message"].as_str().unwrap_or_default();
    assert!(
        msg.starts_with("Deployment in version \"v1\" cannot be handled as a Deployment: "),
        "{msg}"
    );
}

/// Malformed JSON that starts like an object: the summary is the body's text, cut at 30 bytes.
#[test]
fn truncated_json_body_summary_is_text() {
    let a = api();
    let body = br#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"#;
    let (code, o) = json_of(call_raw(
        &a,
        Method::Post,
        "/api/v1/namespaces",
        body,
        "application/json",
        "application/json",
    ));
    assert_eq!(code, 400, "{o}");
    let msg = o["message"].as_str().unwrap_or_default();
    assert!(
        msg.starts_with("the object provided is unrecognized (must be of type Namespace): couldn't get version/kind; json parse error: "),
        "{msg}"
    );
    assert!(
        msg.ends_with(r#"({"apiVersion":"v1","kind":"Nam ...)"#),
        "{msg}"
    );
}

/// Upstream `test/cmd/authorization.sh` (`run_authorization_tests`):
/// `curl -H "Content-Type:" .../apis/authorization.k8s.io/v1/subjectaccessreviews -XPOST -d @sar-v1.json`
/// greps for `'"allowed": true'` (pretty-printed JSON). Upstream
/// `negotiation.isPrettyPrint` defaults to pretty JSON for `curl`, `Wget`, and
/// `Mozilla/5.0` user agents unless overridden by an explicit non-empty
/// `?pretty=` query parameter, while `Accept: ...;pretty=1` always wins.
#[test]
fn authorization_sar_and_rest_pretty_print_for_human_user_agents() {
    let a = api().with_auth_apis();
    let admin = Identity::new("admin").with_group("system:masters");
    let sar_v1 = br#"{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "spec": {
    "user": "bob",
    "groups": ["the-group"],
    "resourceAttributes": {
      "namespace": "ns",
      "verb": "create",
      "group": "autoscaling",
      "resource": "horizontalpodautoscalers"
    }
  }
}"#;

    let post_sar = |target: &str, accept: &str, user_agent: &str| -> (u16, String) {
        let req = RestRequest {
            method: Method::Post,
            target,
            accept,
            content_type: "",
            body: sar_v1,
            identity: &admin,
            user_agent,
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        };
        let RestReply::Response(r) = block_on(a.handle(&req)) else {
            panic!("expected buffered response");
        };
        (r.code, String::from_utf8(r.body).expect("utf8"))
    };

    // Exact `run_authorization_tests` curl shape: empty Content-Type, `*/*` Accept, curl UA.
    for ua in [
        "curl/8.5.0",
        "Wget/1.21.4",
        "Mozilla/5.0 (X11; Linux x86_64)",
    ] {
        let (code, body) = post_sar(
            "/apis/authorization.k8s.io/v1/subjectaccessreviews",
            "*/*",
            ua,
        );
        assert_eq!(code, 201, "ua={ua}: {body}");
        assert!(
            body.contains("\"allowed\": true"),
            "expected pretty JSON with '\"allowed\": true' for {ua}, got:\n{body}"
        );
    }

    // Explicit `?pretty=false` / `?pretty=0` / invalid value overrides the `curl` User-Agent.
    for query in ["pretty=false", "pretty=0", "pretty=bogus"] {
        let target = format!("/apis/authorization.k8s.io/v1/subjectaccessreviews?{query}");
        let (code, body) = post_sar(&target, "*/*", "curl/8.5.0");
        assert_eq!(code, 201, "{query}: {body}");
        assert!(
            body.contains("\"allowed\":true") && !body.contains("\"allowed\": true"),
            "expected compact JSON for {query} with curl UA, got:\n{body}"
        );
    }

    // Empty `?pretty=` falls through to User-Agent (matches upstream `len(pp) > 0`).
    let (code, body) = post_sar(
        "/apis/authorization.k8s.io/v1/subjectaccessreviews?pretty=",
        "*/*",
        "curl/8.5.0",
    );
    assert_eq!(code, 201, "{body}");
    assert!(body.contains("\"allowed\": true"), "{body}");

    // `Accept: application/json;pretty=1` wins even over `?pretty=false`.
    let (code, body) = post_sar(
        "/apis/authorization.k8s.io/v1/subjectaccessreviews?pretty=false",
        "application/json;pretty=1",
        "kubectl/v1.37.3",
    );
    assert_eq!(code, 201, "{body}");
    assert!(body.contains("\"allowed\": true"), "{body}");

    // Programmatic clients (e.g. kubectl) remain compact by default.
    let (code, body) = post_sar(
        "/apis/authorization.k8s.io/v1/subjectaccessreviews",
        "application/json",
        "kubectl/v1.37.3 (linux/amd64)",
    );
    assert_eq!(code, 201, "{body}");
    assert!(
        body.contains("\"allowed\":true") && !body.contains("\"allowed\": true"),
        "expected compact JSON for kubectl UA, got:\n{body}"
    );

    // Regular resource endpoints and error Status responses honor the same rule.
    let get_ns = |target: &str, user_agent: &str| -> (u16, String) {
        let req = RestRequest {
            method: Method::Get,
            target,
            accept: "*/*",
            content_type: "",
            body: b"",
            identity: &admin,
            user_agent,
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        };
        let RestReply::Response(r) = block_on(a.handle(&req)) else {
            panic!("expected buffered response");
        };
        (r.code, String::from_utf8(r.body).expect("utf8"))
    };
    let (code, body) = get_ns("/api/v1/namespaces/does-not-exist", "curl/8.5.0");
    assert_eq!(code, 404, "{body}");
    assert!(
        body.starts_with("{\n") && body.contains("\"code\": 404"),
        "expected pretty Status error for curl UA:\n{body}"
    );
    let (code, body) = get_ns(
        "/api/v1/namespaces/does-not-exist?pretty=false",
        "curl/8.5.0",
    );
    assert_eq!(code, 404, "{body}");
    assert!(
        !body.starts_with("{\n") && body.contains("\"code\":404"),
        "expected compact Status error for curl UA with ?pretty=false:\n{body}"
    );
}
