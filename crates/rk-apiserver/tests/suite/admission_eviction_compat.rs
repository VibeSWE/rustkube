//! v1.37.3 namespaced create, typed changes and eviction storage order.
//! Separate tests keep a failed first leg from masking the next one.

use super::*;

const BUDGETS: &str = "/apis/policy/v1/namespaces/default/poddisruptionbudgets";
const PREVIEW: &str = "?dryRun=All";

struct Fixture {
    api: ApiPipeline<MvccCacher>,
    mock: Mock,
    before: (Value, Value),
}

async fn snapshot(api: &ApiPipeline<MvccCacher>) -> (Value, Value) {
    let p = req(api, Method::Get, &format!("{PODS}/a"), &Value::Null).await;
    let b = req(api, Method::Get, &format!("{BUDGETS}/b"), &Value::Null).await;
    assert_eq!((p.code, b.code), (200, 200));
    (p.body, b.body)
}

impl Fixture {
    async fn new(handler: Handler, second: bool, policy: &str, effects: &str) -> Self {
        let p = pki();
        let mock = serve(&p, handler).await;
        let api = pipeline(&p, mock.port, true);
        let ca = ca_b64(&p);
        let hook = |name: &str, path: &str, rule: &Value| {
            webhook(name, url_client(&mock, path, &ca), rule)
        };
        let mut hooks = vec![hook("first.example.com", "/first", &eviction_rule())];
        if second {
            hooks.push(hook("second.example.com", "/second", &eviction_rule()));
        }
        api.set_mutating_webhook_configurations(&[mutating("m", hooks)])
            .unwrap();
        let mut rule = eviction_rule();
        rule["failurePolicy"] = json!(policy);
        rule["sideEffects"] = json!(effects);
        rule["admissionReviewVersions"] = json!(["v1beta1", "v1"]);
        api.set_validating_webhook_configurations(&[validating(
            "v",
            vec![hook("v.example.com", "/v", &rule)],
        )])
        .unwrap();

        let mut obj = pod("a");
        obj["metadata"]["labels"] = json!({"app":"selected"});
        let mut r = req(&api, Method::Post, PODS, &obj).await;
        assert_eq!(r.code, 201, "{}", r.body);
        r.body["status"] =
            json!({"phase":"Running","conditions":[{"type":"Ready","status":"True"}]});
        let r = req(&api, Method::Put, &format!("{PODS}/a/status"), &r.body).await;
        assert_eq!(r.code, 200, "{}", r.body);
        let pdb = json!({"apiVersion":"policy/v1","kind":"PodDisruptionBudget","metadata":{"name":"b"},
            "spec":{"minAvailable":1,"selector":{"matchLabels":{"app":"selected"}}}});
        let mut r = req(&api, Method::Post, BUDGETS, &pdb).await;
        assert_eq!(r.code, 201, "{}", r.body);
        r.body["status"] = json!({"observedGeneration":1,"disruptionsAllowed":1,"currentHealthy":2,"desiredHealthy":1,"expectedPods":2});
        let r = req(&api, Method::Put, &format!("{BUDGETS}/b/status"), &r.body).await;
        assert_eq!(r.code, 200, "{}", r.body);
        let before = snapshot(&api).await;
        assert_eq!(before.1["status"]["disruptionsAllowed"], 1);
        assert!(mock.calls().is_empty());
        Self { api, mock, before }
    }

    async fn allowing() -> Self {
        Self::new(
            Arc::new(|_, review| ok(allow(review))),
            false,
            "Fail",
            "None",
        )
        .await
    }

    async fn check(&self, body: &Value, query: &str, code: u16, paths: &[&str]) -> Resp {
        let r = req(
            &self.api,
            Method::Post,
            &format!("{PODS}/a/eviction{query}"),
            body,
        )
        .await;
        let calls = self.mock.calls();
        let seen: Vec<_> = calls.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(snapshot(&self.api).await, self.before, "Pod or PDB changed");
        assert_eq!((r.code, seen.as_slice()), (code, paths), "{}", r.body);
        r
    }

    fn review(&self, path: &str) -> Value {
        let mut calls = reviews(&self.mock, 0, path);
        assert_eq!(calls.len(), 1, "{path}");
        calls.pop().unwrap()
    }
}

#[tokio::test]
async fn route_namespace_reaches_both_reviews() {
    let f = Fixture::allowing().await;
    let mut body = eviction("a");
    body["metadata"] = json!({"name":"a"});
    f.check(&body, PREVIEW, 201, &["/first", "/v"]).await;
    for path in ["/first", "/v"] {
        let r = f.review(path);
        assert_eq!(r["namespace"], "default");
        assert_eq!(
            r["object"]["metadata"]["namespace"], "default",
            "{path}: {r}"
        );
    }
}

#[tokio::test]
async fn namespace_mismatch_precedes_mutation() {
    let f = Fixture::allowing().await;
    let mut body = eviction("a");
    body["metadata"]["namespace"] = json!("other");
    f.check(&body, PREVIEW, 400, &[]).await;
}

fn unnamed() -> Value {
    let mut body = eviction("a");
    body["metadata"] = json!({"namespace":"default"});
    body
}

#[tokio::test]
async fn omitted_final_name_is_refused() {
    Fixture::allowing()
        .await
        .check(&unnamed(), PREVIEW, 400, &["/first"])
        .await;
}

#[tokio::test]
async fn empty_final_name_is_refused() {
    Fixture::allowing()
        .await
        .check(&eviction(""), PREVIEW, 400, &["/first"])
        .await;
}

#[tokio::test]
async fn different_final_name_is_refused() {
    Fixture::allowing()
        .await
        .check(&eviction("other"), PREVIEW, 400, &["/first"])
        .await;
}

#[tokio::test]
async fn mutator_can_supply_missing_name() {
    let f = Fixture::new(
        Arc::new(|path, r| match path {
            "/first" => ok(patch(
                r,
                &json!([{"op":"add","path":"/metadata/name","value":"a"}]),
            )),
            _ => ok(allow(r)),
        }),
        false,
        "Fail",
        "None",
    )
    .await;
    f.check(&unnamed(), PREVIEW, 201, &["/first", "/v"]).await;
    assert_eq!(f.review("/v")["object"]["metadata"]["name"], "a");
}

#[tokio::test]
async fn invalid_intermediate_change_cannot_be_repaired() {
    let f = Fixture::new(
        Arc::new(|path, r| match path {
            "/first" => ok(patch(
                r,
                &json!([{"op":"add","path":"/deleteOptions","value":{"gracePeriodSeconds":{}}}]),
            )),
            "/second" => ok(patch(
                r,
                &json!([{"op":"replace","path":"/deleteOptions","value":{}}]),
            )),
            _ => ok(allow(r)),
        }),
        true,
        "Fail",
        "None",
    )
    .await;
    let r = f.check(&eviction("a"), PREVIEW, 500, &["/first"]).await;
    assert!(message(&r).contains("invalid object"), "{}", r.body);
}

#[tokio::test]
async fn next_mutator_sees_typed_eviction() {
    let f = Fixture::new(
        Arc::new(|path, r| match path {
            "/first" => ok(patch(
                r,
                &json!([{"op":"add","path":"/deleteOptions","value":{"unknown":true}}]),
            )),
            _ => ok(allow(r)),
        }),
        true,
        "Fail",
        "None",
    )
    .await;
    f.check(&eviction("a"), PREVIEW, 201, &["/first", "/second", "/v"])
        .await;
    assert_eq!(f.review("/second")["object"]["deleteOptions"], json!({}));
    assert_eq!(
        f.review("/v")["object"]["deleteOptions"],
        json!({"dryRun":["All"]})
    );
}

#[tokio::test]
async fn bound_mutating_policy_can_change_eviction() {
    let f = Fixture::allowing().await;
    let map: MutatingAdmissionPolicy = decode(&json!({
        "metadata":{"name":"supply-name"},
        "spec":{"failurePolicy":"Fail","reinvocationPolicy":"IfNeeded",
          "matchConstraints":{"resourceRules":eviction_rule()["rules"]},
          "mutations":[{"patchType":"JSONPatch","jsonPatch":{
           "expression":"[JSONPatch{op: 'add', path: '/metadata/name', value: 'a'}]"}}]}
    }));
    let binding: MutatingAdmissionPolicyBinding = decode(
        &json!({"metadata":{"name":"supply-name-binding"},"spec":{"policyName":"supply-name"}}),
    );
    f.api
        .set_mutating_admission_policies(&[map], &[binding])
        .unwrap();
    f.check(&unnamed(), PREVIEW, 201, &["/first", "/v"]).await;
    assert_eq!(f.review("/v")["object"]["metadata"]["name"], "a");
}

async fn preview(explicit: bool) {
    let f = Fixture::allowing().await;
    let mut body = eviction("a");
    if explicit {
        body["deleteOptions"] = json!({});
    }
    f.check(
        &body,
        "?dryRun=All&dryRun=All&fieldManager=evictor",
        201,
        &["/first", "/v"],
    )
    .await;
    for path in ["/first", "/v"] {
        let r = f.review(path);
        assert_eq!(r["dryRun"], true);
        assert_eq!(
            r["options"],
            json!({"apiVersion":"meta.k8s.io/v1","kind":"CreateOptions","dryRun":["All","All"],"fieldManager":"evictor"})
        );
        let expected = explicit.then(|| {
            if path == "/first" {
                json!({})
            } else {
                json!({"dryRun":["All","All"]})
            }
        });
        assert_eq!(r["object"].get("deleteOptions"), expected.as_ref());
    }
}

#[tokio::test]
async fn repeated_preview_omitted_options() {
    preview(false).await;
}

#[tokio::test]
async fn repeated_preview_empty_options() {
    preview(true).await;
}

#[tokio::test]
async fn body_only_preview_preserves_request_options() {
    let f = Fixture::allowing().await;
    let mut body = eviction("a");
    body["deleteOptions"] = json!({"dryRun":["All"]});
    f.check(&body, "", 201, &["/first", "/v"]).await;
    for path in ["/first", "/v"] {
        let r = f.review(path);
        assert_eq!(r["dryRun"], false);
        assert_eq!(
            r["options"],
            json!({"apiVersion":"meta.k8s.io/v1","kind":"CreateOptions"})
        );
        assert_eq!(r["object"]["deleteOptions"], body["deleteOptions"]);
    }
}

#[tokio::test]
async fn mismatched_preview_stops_before_validation() {
    let f = Fixture::allowing().await;
    let mut body = eviction("a");
    body["deleteOptions"] = json!({"dryRun":["All"]});
    let r = f
        .check(&body, "?dryRun=All&dryRun=All", 500, &["/first"])
        .await;
    assert!(message(&r).contains("Non-matching dry-run"), "{}", r.body);
    assert_eq!(
        f.review("/first")["options"]["dryRun"],
        json!(["All", "All"])
    );
}

async fn failed_hook(policy: &str, want: u16) {
    let f = Fixture::new(
        Arc::new(|path, r| match path {
            "/v" => Reply {
                status: 500,
                ..ok(json!({}))
            },
            _ => ok(allow(r)),
        }),
        false,
        policy,
        "None",
    )
    .await;
    f.check(&eviction("a"), PREVIEW, want, &["/first", "/v"])
        .await;
    let r = f.review("/v");
    assert_eq!(r["dryRun"], true);
    assert_eq!(r["options"]["dryRun"], json!(["All"]));
}

#[tokio::test]
async fn failing_validation_attempted_fail() {
    failed_hook("Fail", 500).await;
}

#[tokio::test]
async fn failing_validation_attempted_ignore() {
    failed_hook("Ignore", 201).await;
}

#[tokio::test]
async fn refused_side_effects_keep_budget() {
    let f = Fixture::new(Arc::new(|_, r| ok(allow(r))), false, "Fail", "Some").await;
    let r = f.check(&eviction("a"), PREVIEW, 400, &["/first"]).await;
    assert!(message(&r).contains("does not support dry run"));
}

#[tokio::test]
async fn denied_live_eviction_keeps_budget() {
    let f = Fixture::new(
        Arc::new(|path, r| match path {
            "/v" => ok(deny(r, 403, "frozen")),
            _ => ok(allow(r)),
        }),
        false,
        "Fail",
        "None",
    )
    .await;
    f.check(&eviction("a"), "", 403, &["/first", "/v"]).await;
}

// R3-01. RustKube must refuse an invalid effective delete before the
// first persistent eviction effect. These are local consistency checks,
// not a claim about the upstream timing of semantic validation.
#[derive(Clone, Copy)]
enum Source {
    Direct,
    Mutated,
    Pinned,
}

impl Source {
    fn options(self) -> Value {
        match self {
            Self::Direct | Self::Mutated => json!({"propagationPolicy":"Bogus"}),
            // The request has no preconditions. Eviction adds them before
            // the inner delete, making this combination invalid.
            Self::Pinned => json!({"ignoreStoreReadErrorWithClusterBreakingPotential":true}),
        }
    }
}

async fn with_effective_options(source: Source, options: Value, query: &str) -> (Fixture, Resp) {
    let mut obj = eviction("a");
    let handler: Handler = match source {
        Source::Direct | Source::Pinned => {
            obj["deleteOptions"] = options.clone();
            Arc::new(|_, r| ok(allow(r)))
        }
        Source::Mutated => {
            let ops = json!([{"op":"add","path":"/deleteOptions","value":options}]);
            Arc::new(move |path, r| match path {
                "/first" => ok(patch(r, &ops)),
                _ => ok(allow(r)),
            })
        }
    };
    let f = Fixture::new(handler, false, "Fail", "None").await;
    let r = req(
        &f.api,
        Method::Post,
        &format!("{PODS}/a/eviction{query}"),
        &obj,
    )
    .await;
    let calls = f.mock.calls();
    assert_eq!(
        calls
            .iter()
            .map(|(path, _)| path.as_str())
            .collect::<Vec<_>>(),
        ["/first", "/v"]
    );
    let m = f.review("/first");
    let v = f.review("/v");
    assert_eq!(m["object"].get("deleteOptions"), obj.get("deleteOptions"));
    let mut expected = options;
    if query == PREVIEW {
        expected["dryRun"] = json!(["All"]);
    }
    assert_eq!(v["object"]["deleteOptions"], expected);
    assert_eq!(v["dryRun"], query == PREVIEW);
    (f, r)
}

async fn invalid_response(source: Source) {
    let (_, r) = with_effective_options(source, source.options(), "").await;
    assert_eq!(r.code, 422, "{}", r.body);
    let field = match source {
        Source::Pinned => ".preconditions",
        Source::Direct | Source::Mutated => "propagationPolicy",
    };
    assert!(message(&r).contains(field), "{}", r.body);
}

async fn invalid_keeps_pod(source: Source) {
    let (f, r) = with_effective_options(source, source.options(), "").await;
    let pod = req(&f.api, Method::Get, &format!("{PODS}/a"), &Value::Null).await;
    assert_eq!(pod.code, 200, "{}", pod.body);
    assert!(f.before.0["metadata"]["resourceVersion"].is_string());
    assert_eq!(pod.body, f.before.0, "Pod changed after status {}", r.code);
}

async fn invalid_keeps_budget(source: Source) {
    let (f, r) = with_effective_options(source, source.options(), "").await;
    let b = req(&f.api, Method::Get, &format!("{BUDGETS}/b"), &Value::Null).await;
    assert_eq!(b.code, 200, "{}", b.body);
    assert!(f.before.1["metadata"]["resourceVersion"].is_string());
    assert_eq!(b.body, f.before.1, "PDB changed after status {}", r.code);
}

#[tokio::test]
async fn direct_invalid_delete_returns_422() {
    invalid_response(Source::Direct).await;
}
#[tokio::test]
async fn direct_invalid_delete_preserves_pod() {
    invalid_keeps_pod(Source::Direct).await;
}
#[tokio::test]
async fn direct_invalid_delete_preserves_budget() {
    invalid_keeps_budget(Source::Direct).await;
}
#[tokio::test]
async fn mutated_invalid_delete_returns_422() {
    invalid_response(Source::Mutated).await;
}
#[tokio::test]
async fn mutated_invalid_delete_preserves_pod() {
    invalid_keeps_pod(Source::Mutated).await;
}
#[tokio::test]
async fn mutated_invalid_delete_preserves_budget() {
    invalid_keeps_budget(Source::Mutated).await;
}
#[tokio::test]
async fn injected_preconditions_return_422() {
    invalid_response(Source::Pinned).await;
}
#[tokio::test]
async fn injected_preconditions_preserve_pod() {
    invalid_keeps_pod(Source::Pinned).await;
}
#[tokio::test]
async fn injected_preconditions_preserve_budget() {
    invalid_keeps_budget(Source::Pinned).await;
}

#[tokio::test]
async fn valid_mutated_delete_charges_once_and_evicts() {
    let (f, r) = with_effective_options(
        Source::Mutated,
        json!({"propagationPolicy":"Background"}),
        "",
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    let b = req(&f.api, Method::Get, &format!("{BUDGETS}/b"), &Value::Null).await;
    assert_eq!(b.code, 200, "{}", b.body);
    assert_eq!(b.body["status"]["disruptionsAllowed"], 0);
    assert!(
        b.body["status"]["disruptedPods"]["a"].is_string(),
        "{}",
        b.body
    );
    assert_ne!(
        b.body["metadata"]["resourceVersion"],
        f.before.1["metadata"]["resourceVersion"]
    );
    assert_evicted(&f.api, "a", "valid policy").await;
}

#[tokio::test]
async fn valid_mutated_delete_preview_keeps_both_objects() {
    let (f, r) = with_effective_options(
        Source::Mutated,
        json!({"propagationPolicy":"Background"}),
        PREVIEW,
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(snapshot(&f.api).await, f.before);
}
