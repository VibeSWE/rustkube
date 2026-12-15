//! [ADMISSION-EVICTION-DYNAMIC-HOOKS] A `pods/eviction` CREATE runs the
//! full admission chain, like upstream v1.37.3 (`endpoints/handlers/
//! create.go:182-206` builds the attributes and runs mutating admission
//! before the storage's `Create`; `pkg/registry/core/pod/storage/
//! eviction.go:130-157` checks the name, runs `propagateDryRun`, then
//! `createValidation`): built-in mutate, mutating webhooks and
//! `MutatingAdmissionPolicy`, built-in validate, then validating webhooks
//! and `ValidatingAdmissionPolicy`. The hooks see resource `pods`,
//! subresource `eviction`, kind `policy/v1` `Eviction` with the Eviction as
//! the object, the client's `CreateOptions` and the query `dryRun`
//! (`validating_dispatcher.go:248-256` and `mutating_dispatcher.go:248-255`
//! refuse a dry run to a hook with side effects). Before this, an eviction
//! ran only the built-in chain: a denying webhook or policy was never asked
//! and the pod was evicted anyway.
//!
//! A child of [`super`], sharing its mTLS mock webhooks and helpers.

use super::*;

const PODS: &str = "/api/v1/namespaces/default/pods";
const TAG: &str = "[ADMISSION-EVICTION-DYNAMIC-HOOKS]";

fn eviction_rule() -> Value {
    json!({"rules": [{"operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"],
                      "resources": ["pods/eviction"]}]})
}

fn pod(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name, "namespace": "default"},
        "spec": {"containers": [{"name": "c", "image": "registry.k8s.io/pause:3.10"}]}})
}

fn eviction(name: &str) -> Value {
    json!({"apiVersion": "policy/v1", "kind": "Eviction",
           "metadata": {"name": name, "namespace": "default"}})
}

async fn with_pod(api: &ApiPipeline<MvccCacher>, name: &str) {
    let r = req(api, Method::Post, PODS, &pod(name)).await;
    assert_eq!(r.code, 201, "pod {name}: {}", r.body);
}

async fn evict(api: &ApiPipeline<MvccCacher>, name: &str, query: &str) -> Resp {
    req(
        api,
        Method::Post,
        &format!("{PODS}/{name}/eviction{query}"),
        &eviction(name),
    )
    .await
}

/// Pod `name` is still running: present, not terminating, and without the
/// eviction's `DisruptionTarget` condition.
async fn assert_kept(api: &ApiPipeline<MvccCacher>, name: &str, what: &str) {
    let r = req(api, Method::Get, &format!("{PODS}/{name}"), &Value::Null).await;
    assert_eq!(r.code, 200, "{TAG} {what}: the pod is kept: {}", r.body);
    assert!(
        r.body["metadata"]["deletionTimestamp"].is_null(),
        "{TAG} {what}: the pod is not terminating: {}",
        r.body
    );
    let conditions = r.body["status"]["conditions"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        !conditions.iter().any(|c| c["type"] == "DisruptionTarget"),
        "{TAG} {what}: no DisruptionTarget: {conditions:?}"
    );
}

/// Pod `name` was evicted: gone, or terminating.
async fn assert_evicted(api: &ApiPipeline<MvccCacher>, name: &str, what: &str) {
    let r = req(api, Method::Get, &format!("{PODS}/{name}"), &Value::Null).await;
    assert!(
        r.code == 404 || !r.body["metadata"]["deletionTimestamp"].is_null(),
        "{TAG} {what}: the pod is evicted: {} {}",
        r.code,
        r.body
    );
}

/// The `request` of every review on `path` since `before`.
fn reviews(mock: &Mock, before: usize, path: &str) -> Vec<Value> {
    let calls = mock.calls();
    calls
        .get(before..)
        .unwrap_or_default()
        .iter()
        .filter(|(p, _)| p == path)
        .map(|(_, r)| r["request"].clone())
        .collect()
}

fn message(r: &Resp) -> &str {
    r.body["message"].as_str().unwrap_or_default()
}

/// (a) A validating webhook on `pods/eviction` that denies: the client gets
/// the webhook's status and the pod keeps running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eviction_validating_webhook_denial_keeps_the_pod() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|path, review| match path {
            "/v" => ok(deny(review, 403, "evictions are frozen")),
            _ => ok(allow(review)),
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true);
    let ca = ca_b64(&p);
    api.set_validating_webhook_configurations(&[validating(
        "v",
        vec![webhook(
            "v.example.com",
            url_client(&mock, "/v", &ca),
            &eviction_rule(),
        )],
    )])
    .unwrap();
    with_pod(&api, "a").await;
    let n = mock.calls().len();
    let r = evict(&api, "a", "").await;
    assert_eq!(r.code, 403, "{TAG} the webhook's status: {}", r.body);
    assert!(
        message(&r).contains("admission webhook \"v.example.com\" denied the request")
            && message(&r).contains("evictions are frozen"),
        "{TAG} {}",
        r.body
    );
    let calls = reviews(&mock, n, "/v");
    assert_eq!(calls.len(), 1, "{TAG} one call: {calls:?}");
    assert_kept(&api, "a", "denied eviction").await;
}

/// (b) A `ValidatingAdmissionPolicy` + binding matching `pods/eviction`
/// denies; the policy sees the Eviction as `object` (another pod's eviction
/// passes the same policy).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eviction_validating_admission_policy_denies() {
    let p = pki();
    let api = pipeline(&p, 1, true);
    let policy: ValidatingAdmissionPolicy = decode(&json!({
        "metadata": {"name": "no-evict"},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {"resourceRules": eviction_rule()["rules"]},
            "validations": [{
                "expression": "object.kind != 'Eviction' || object.metadata.name != 'vp'",
                "messageExpression": "'eviction of ' + object.metadata.name + ' refused'",
                "reason": "Forbidden"
            }]
        }
    }));
    let binding: ValidatingAdmissionPolicyBinding = decode(&json!({
        "metadata": {"name": "no-evict-binding"},
        "spec": {"policyName": "no-evict", "validationActions": ["Deny"]}
    }));
    api.set_validating_admission_policies(&[policy], &[binding])
        .unwrap();
    with_pod(&api, "vp").await;
    with_pod(&api, "free").await;
    let r = evict(&api, "vp", "").await;
    assert_eq!(r.code, 403, "{TAG} the policy denies: {}", r.body);
    assert_eq!(
        message(&r),
        "ValidatingAdmissionPolicy 'no-evict' with binding 'no-evict-binding' denied request: eviction of vp refused",
        "{TAG}"
    );
    assert_kept(&api, "vp", "policy-denied eviction").await;
    let r = evict(&api, "free", "").await;
    assert_eq!(r.code, 201, "{TAG} the policy admits: {}", r.body);
    assert_evicted(&api, "free", "policy-admitted eviction").await;
}

/// (c) A mutating webhook is shown the Eviction (resource `pods`,
/// subresource `eviction`, kind `policy/v1` `Eviction`, the client's
/// `CreateOptions`), and the eviction acts on what it returns: a patch
/// adding `deleteOptions.dryRun` keeps the pod, and the validating webhook
/// sees the patched Eviction.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eviction_mutating_webhook_sees_and_changes_the_eviction() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|path, review| match path {
            "/m" => ok(patch(
                review,
                &json!([{"op": "add", "path": "/deleteOptions",
                         "value": {"dryRun": ["All"]}}]),
            )),
            _ => ok(allow(review)),
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true);
    let ca = ca_b64(&p);
    api.set_mutating_webhook_configurations(&[mutating(
        "m",
        vec![webhook(
            "m.example.com",
            url_client(&mock, "/m", &ca),
            &eviction_rule(),
        )],
    )])
    .unwrap();
    api.set_validating_webhook_configurations(&[validating(
        "v",
        vec![webhook(
            "v.example.com",
            url_client(&mock, "/v", &ca),
            &eviction_rule(),
        )],
    )])
    .unwrap();
    with_pod(&api, "c").await;
    let n = mock.calls().len();
    let r = evict(&api, "c", "?fieldManager=evictor").await;
    assert_eq!(r.code, 201, "{TAG} {}", r.body);
    let m = reviews(&mock, n, "/m");
    assert_eq!(
        m.len(),
        1,
        "{TAG} the mutating webhook is called once: {m:?}"
    );
    let m = m.first().unwrap();
    assert_eq!(
        (
            &m["operation"],
            &m["subResource"],
            &m["name"],
            &m["namespace"]
        ),
        (
            &json!("CREATE"),
            &json!("eviction"),
            &json!("c"),
            &json!("default")
        ),
        "{TAG} {m}"
    );
    assert_eq!(
        (
            &m["kind"]["group"],
            &m["kind"]["version"],
            &m["kind"]["kind"]
        ),
        (&json!("policy"), &json!("v1"), &json!("Eviction")),
        "{TAG} {m}"
    );
    assert_eq!(
        (&m["resource"]["version"], &m["resource"]["resource"]),
        (&json!("v1"), &json!("pods")),
        "{TAG} {m}"
    );
    assert_eq!(
        (
            &m["object"]["apiVersion"],
            &m["object"]["kind"],
            &m["object"]["metadata"]["name"]
        ),
        (&json!("policy/v1"), &json!("Eviction"), &json!("c")),
        "{TAG} {m}"
    );
    assert_eq!(
        m["options"],
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "CreateOptions",
               "fieldManager": "evictor"}),
        "{TAG} {m}"
    );
    let v = reviews(&mock, n, "/v");
    assert_eq!(
        v.len(),
        1,
        "{TAG} the validating webhook is called once: {v:?}"
    );
    assert_eq!(
        v.first().unwrap()["object"]["deleteOptions"]["dryRun"],
        json!(["All"]),
        "{TAG} validation sees the mutated Eviction: {v:?}"
    );
    assert_kept(&api, "c", "eviction mutated to a dry run").await;
}

/// (d) `dryRun=All` evicts nothing; only hooks whose `sideEffects` allow a
/// dry run (`None`, `NoneOnDryRun`) are called, with `dryRun: true`, the
/// dry run in their `CreateOptions` and, when present, the Eviction's
/// `deleteOptions` at validation. A hook with side effects refuses the dry
/// run without being called.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn eviction_dry_run_calls_only_side_effect_free_hooks() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(allow(review)))).await;
    let api = pipeline(&p, mock.port, true);
    let ca = ca_b64(&p);
    let hook = |name: &str, path: &str, effects: &str| {
        let mut extra = eviction_rule();
        extra["sideEffects"] = json!(effects);
        extra["admissionReviewVersions"] = json!(["v1beta1", "v1"]);
        webhook(name, url_client(&mock, path, &ca), &extra)
    };
    api.set_mutating_webhook_configurations(&[mutating(
        "m",
        vec![hook("m.example.com", "/m", "NoneOnDryRun")],
    )])
    .unwrap();
    api.set_validating_webhook_configurations(&[validating(
        "v",
        vec![
            hook("none.example.com", "/none", "None"),
            hook("ondry.example.com", "/ondry", "NoneOnDryRun"),
        ],
    )])
    .unwrap();
    with_pod(&api, "d").await;
    let pod_path = format!("{PODS}/d");
    let before = req(&api, Method::Get, &pod_path, &Value::Null).await;
    assert_eq!(before.code, 200);
    let target = format!("{pod_path}/eviction?dryRun=All&fieldManager=evictor");
    for explicit in [false, true] {
        let mut body = eviction("d");
        if explicit {
            body["deleteOptions"] = json!({});
        }
        let n = mock.calls().len();
        let r = req(&api, Method::Post, &target, &body).await;
        assert_eq!(r.code, 201, "{TAG} {}", r.body);
        for path in ["/m", "/none", "/ondry"] {
            let calls = reviews(&mock, n, path);
            assert_eq!(calls.len(), 1, "{TAG} {path} is called once: {calls:?}");
            let c = calls.first().unwrap();
            assert_eq!(c["dryRun"], true, "{TAG} {path}: {c}");
            assert_eq!(
                c["options"],
                json!({"apiVersion": "meta.k8s.io/v1", "kind": "CreateOptions",
                       "dryRun": ["All"], "fieldManager": "evictor"}),
                "{TAG} {path}: {c}"
            );
            // Kubernetes v1.37.3 eviction.go:111-117,147-155 returns separate
            // options for an omitted field. Only an existing object is filled
            // between mutating and validating admission.
            let expected = match (explicit, path) {
                (false, _) => None,
                (true, "/m") => Some(json!({})),
                (true, _) => Some(json!({"dryRun": ["All"]})),
            };
            assert_eq!(
                c["object"].get("deleteOptions"),
                expected.as_ref(),
                "{TAG} {path} explicit={explicit}: {c}"
            );
        }
        assert_kept(&api, "d", "dry-run eviction").await;
        let after = req(&api, Method::Get, &pod_path, &Value::Null).await;
        assert_eq!(after.body, before.body, "{TAG} dry run changed the pod");
    }

    // A hook with side effects: the dry run is refused, the hook not called.
    api.set_validating_webhook_configurations(&[validating(
        "v",
        vec![
            hook("none.example.com", "/none", "None"),
            hook("some.example.com", "/some", "Some"),
        ],
    )])
    .unwrap();
    let n = mock.calls().len();
    let r = evict(&api, "d", "?dryRun=All").await;
    assert_eq!(r.code, 400, "{TAG} {}", r.body);
    assert!(
        message(&r).contains("does not support dry run"),
        "{TAG} {}",
        r.body
    );
    assert!(
        reviews(&mock, n, "/some").is_empty(),
        "{TAG} a hook with side effects is not called on a dry run"
    );
    assert_kept(&api, "d", "refused dry-run eviction").await;
    let after = req(&api, Method::Get, &pod_path, &Value::Null).await;
    assert_eq!(after.body, before.body, "{TAG} refusal changed the pod");
}

/// (e) A webhook that cannot be reached: `failurePolicy: Fail` refuses the
/// eviction and keeps the pod; `Ignore` lets it through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eviction_unreachable_webhook_follows_failure_policy() {
    let p = pki();
    let api = pipeline(&p, 1, true);
    let ca = ca_b64(&p);
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = dead.local_addr().unwrap().port();
    drop(dead);
    let client = json!({"url": format!("https://localhost:{port}/v"), "caBundle": ca});
    with_pod(&api, "e").await;
    for (policy, want) in [("Fail", 500), ("Ignore", 201)] {
        let mut extra = eviction_rule();
        extra["failurePolicy"] = json!(policy);
        extra["timeoutSeconds"] = json!(2);
        api.set_validating_webhook_configurations(&[validating(
            "v",
            vec![webhook("v.example.com", client.clone(), &extra)],
        )])
        .unwrap();
        let r = evict(&api, "e", "").await;
        assert_eq!(r.code, want, "{TAG} failurePolicy {policy}: {}", r.body);
        if want == 500 {
            assert!(
                message(&r).contains("failed calling webhook \"v.example.com\""),
                "{TAG} {}",
                r.body
            );
            assert_kept(&api, "e", "eviction with the webhook down").await;
        }
    }
    assert_evicted(&api, "e", "failurePolicy Ignore").await;
}

#[path = "admission_eviction_compat.rs"]
mod compatibility;
