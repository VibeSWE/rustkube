//! Strategic merge patch shape errors in upstream's `FromUnstructured` words
//! (kubectl `test/cmd/core.sh` `run_pod_tests`: `kubectl patch pod valid-pod
//! -p '{"metadata":{"labels":"invalid"}}'` must fail with `cannot restore map
//! from string`).

use rk_apiserver::ApiPipeline;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::Value;

use crate::common::{call_raw, json_of};

const POD: &str = "/api/v1/namespaces/default/pods/valid-pod";
const SMP: &str = "application/strategic-merge-patch+json";

fn api_with_pod() -> ApiPipeline<MvccCacher> {
    let a = ApiPipeline::new(MvccCacher::new());
    let body = br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"valid-pod","labels":{"name":"valid-pod"}},"spec":{"containers":[{"name":"kubernetes-serve-hostname","image":"registry.k8s.io/serve_hostname"}]}}"#;
    let (code, o) = json_of(call_raw(
        &a,
        Method::Post,
        "/api/v1/namespaces/default/pods",
        body,
        "application/json",
        "application/json",
    ));
    assert_eq!(code, 201, "{o}");
    a
}

/// `422 Invalid` with one `patch` cause whose message is `detail`.
fn assert_smp_invalid(a: &ApiPipeline<MvccCacher>, patch: &[u8], detail: &str) {
    let (code, o) = json_of(call_raw(
        a,
        Method::Patch,
        POD,
        patch,
        SMP,
        "application/json",
    ));
    assert_eq!(code, 422, "{o}");
    assert_eq!(o["reason"], "Invalid", "{o}");
    let causes = o["details"]["causes"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(causes.len(), 1, "{o}");
    assert_eq!(causes[0]["field"], "patch", "{o}");
    assert_eq!(
        causes[0]["message"].as_str().map(|m| m.ends_with(detail)),
        Some(true),
        "{o}"
    );
    let msg = o["message"].as_str().unwrap_or_default();
    assert!(msg.ends_with(detail), "{msg}");
}

fn labels(a: &ApiPipeline<MvccCacher>) -> Value {
    let (code, o) = json_of(call_raw(a, Method::Get, POD, b"", "", "application/json"));
    assert_eq!(code, 200, "{o}");
    o["metadata"]["labels"].clone()
}

#[test]
fn smp_string_into_map_cannot_restore_map() {
    let a = api_with_pod();
    assert_smp_invalid(
        &a,
        br#"{"metadata":{"labels":"invalid"}}"#,
        "cannot restore map from string",
    );
    assert_eq!(labels(&a), serde_json::json!({"name": "valid-pod"}));
}

#[test]
fn smp_scalar_into_struct_cannot_restore_struct() {
    let a = api_with_pod();
    assert_smp_invalid(&a, br#"{"spec":"x"}"#, "cannot restore struct from: string");
    assert_smp_invalid(
        &a,
        br#"{"metadata":{"labels":["a"]}}"#,
        "cannot restore map from slice",
    );
    assert_eq!(labels(&a), serde_json::json!({"name": "valid-pod"}));
}
