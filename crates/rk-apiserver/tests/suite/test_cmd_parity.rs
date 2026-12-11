//! Upstream kubectl command suite (kubernetes `test/cmd`, `tools/kubectl-test-cmd`) parity:
//! server responses whose text the upstream scripts match.

use rk_apiserver::ApiPipeline;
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
        msg.ends_with(r#"({"apiVersion":"v1","kind":"Name ...)"#),
        "{msg}"
    );
}
