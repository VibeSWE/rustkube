//! `[sig-api-machinery] AdmissionWebhook` conformance regressions (a child
//! of [`super`], sharing its mTLS mock webhooks and helpers):
//!
//! * "should honor timeout" — `timeoutSeconds` bounds the call, the request
//!   carries upstream's `?timeout=<N>s` query, and a timed-out call reads
//!   `failed to call webhook: Post "<url>?timeout=1s": context deadline
//!   exceeded` (the URL the conformance check greps for);
//! * "should mutate pod and apply defaults after mutation" — scheme
//!   defaulting is re-applied after EVERY mutating webhook (later hooks and
//!   validation see a defaulted object), while an undecodable mutation still
//!   fails closed;
//! * "should not be able to mutate or prevent deletion of webhook
//!   configuration objects" — `clientConfig.service.path: ""` is accepted
//!   (upstream `ValidateWebhookService`), traversal / query / fragment paths
//!   are refused with field errors, webhooks never see writes to webhook
//!   configurations, and a stored path the segment rule refuses is never
//!   sent (a call failure under `failurePolicy`, not a skipped — fail-open —
//!   configuration).

use super::*;

const PODS: &str = "/api/v1/namespaces/default/pods";
const SLOW: &str = "/always-allow-delay-5s";

async fn create_hooks_service(api: &ApiPipeline<MvccCacher>) {
    let svc = json!({"apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "hooks", "namespace": "webhooks"},
        "spec": {"clusterIP": SVC_IP.to_string(), "ports": [{"port": 443, "targetPort": 8443}]}});
    let r = req(
        api,
        Method::Post,
        "/api/v1/namespaces/webhooks/services",
        &svc,
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
}

fn svc_client(path: &str, ca: &str) -> Value {
    json!({"service": {"namespace": "webhooks", "name": "hooks", "path": path}, "caBundle": ca})
}

/// s12-A: `should honor timeout [Conformance]`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_webhook_timeout_matches_upstream() {
    let p = pki();
    // The path mirrors the conformance webhook; the delay is shortened to
    // keep the test fast while staying above the 1s timeout.
    let mock = serve(
        &p,
        Arc::new(|_path, review| Reply {
            status: 200,
            body: allow(review),
            delay: Duration::from_secs(2),
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true);
    create_hooks_service(&api).await;
    let ca = ca_b64(&p);
    let name = "allow-configmap-with-delay-webhook.k8s.io";

    // (timeoutSeconds, failurePolicy, expected code, expected query).
    let cases = [
        (Some(1), "Fail", 500, "timeout=1s"),
        (Some(1), "Ignore", 201, "timeout=1s"),
        (Some(10), "Fail", 201, "timeout=10s"),
        // Unset defaults to 10s in v1.
        (None, "Fail", 201, "timeout=10s"),
    ];
    for (i, (timeout, policy, want, query)) in cases.into_iter().enumerate() {
        let mut hook = webhook(
            name,
            svc_client(SLOW, &ca),
            &json!({"failurePolicy": policy}),
        );
        match timeout {
            Some(t) => hook["timeoutSeconds"] = json!(t),
            None => {
                hook.as_object_mut().unwrap().remove("timeoutSeconds");
            }
        }
        api.set_validating_webhook_configurations(&[validating("slow", vec![hook])])
            .unwrap();
        let before = mock.count(SLOW);
        let queries_before = mock.queries().len();
        let start = Instant::now();
        let r = req(
            &api,
            Method::Post,
            CMS,
            &cm(&format!("slow-{i}"), &json!({})),
        )
        .await;
        let took = start.elapsed();
        assert_eq!(r.code, want, "case {i}: {}", r.body);
        assert_eq!(mock.count(SLOW), before + 1, "case {i}: webhook not called");
        // Exactly THIS request, with exactly this query.
        let fresh = mock.queries().split_off(queries_before);
        assert_eq!(
            fresh,
            vec![(SLOW.to_owned(), query.to_owned())],
            "case {i}: expected one request with ?{query}"
        );
        if timeout == Some(1) {
            // Strictly bounded by the 1s timeout, not the 2s latency.
            assert!(
                took < Duration::from_millis(1900),
                "case {i}: took {took:?}"
            );
        }
        if want == 500 {
            let msg = r.body["message"].as_str().unwrap();
            let expect = format!(
                "failed calling webhook \"{name}\": failed to call webhook: Post \
                 \"https://hooks.webhooks.svc:443{SLOW}?timeout=1s\": context deadline exceeded"
            );
            assert!(msg.contains(&expect), "{msg}");
            // What the conformance test checks.
            assert!(msg.contains(&format!("{SLOW}?timeout=1s")), "{msg}");
            assert!(!msg.contains("timeout 0s"), "{msg}");
        }
    }
}

fn add_init_container(review: &Value) -> Value {
    patch(
        review,
        &json!([{"op": "add", "path": "/spec/initContainers", "value": [
            {"name": "webhook-added-init-container", "image": "webhook-added-image", "resources": {}}
        ]}]),
    )
}

fn pod_rule() -> Value {
    json!([{"operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"],
            "resources": ["pods"]}])
}

fn pod(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Pod",
           "metadata": {"name": name, "namespace": "default"},
           "spec": {"containers": [{"name": "example", "image": "registry.k8s.io/pause:3.10"}]}})
}

/// s03-A: `should mutate pod and apply defaults after mutation
/// [Conformance]`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mutated_pod_is_defaulted_before_later_hooks_and_validation() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|path, review| match path {
            "/mutating-pods" => ok(add_init_container(review)),
            "/bogus-policy" => ok(patch(
                review,
                &json!([{"op": "add", "path": "/spec/initContainers", "value": [
                    {"name": "bad", "image": "x", "terminationMessagePolicy": "Bogus"}
                ]}]),
            )),
            "/garbage" => ok(patch(
                review,
                &json!([{"op": "replace", "path": "/spec/containers", "value": "not-a-list"}]),
            )),
            _ => ok(allow(review)),
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true);
    let ca = ca_b64(&p);
    let rules = json!({"rules": pod_rule()});
    api.set_mutating_webhook_configurations(&[mutating(
        "pods",
        vec![
            webhook(
                "adding-init-container.k8s.io",
                url_client(&mock, "/mutating-pods", &ca),
                &rules,
            ),
            webhook("observe.k8s.io", url_client(&mock, "/observe", &ca), &rules),
        ],
    )])
    .unwrap();

    let r = req(&api, Method::Post, PODS, &pod("webhook-to-be-mutated")).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let init = &r.body["spec"]["initContainers"];
    assert_eq!(init.as_array().map(Vec::len), Some(1), "{}", r.body);
    assert_eq!(init[0]["name"], "webhook-added-init-container");
    assert_eq!(init[0]["terminationMessagePolicy"], "File");
    assert_eq!(init[0]["terminationMessagePath"], "/dev/termination-log");
    assert_eq!(init[0]["imagePullPolicy"], "Always");

    // The NEXT webhook already saw the defaulted object (upstream defaults
    // after every applied patch, not once at the end).
    let calls = mock.calls();
    let (_, seen) = calls.iter().find(|(p, _)| p == "/observe").unwrap();
    let seen_init = &seen["request"]["object"]["spec"]["initContainers"][0];
    assert_eq!(seen_init["terminationMessagePolicy"], "File", "{seen}");
    assert_eq!(seen_init["imagePullPolicy"], "Always", "{seen}");

    // Defaulting never masks an invalid value a webhook set.
    api.set_mutating_webhook_configurations(&[mutating(
        "bogus",
        vec![webhook(
            "bogus.k8s.io",
            url_client(&mock, "/bogus-policy", &ca),
            &rules,
        )],
    )])
    .unwrap();
    let r = req(&api, Method::Post, PODS, &pod("bogus")).await;
    assert_eq!(r.code, 422, "{}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .unwrap()
            .contains("spec.initContainers[0].terminationMessagePolicy"),
        "{}",
        r.body
    );

    // An undecodable mutation fails closed (500) and stores nothing.
    api.set_mutating_webhook_configurations(&[mutating(
        "garbage",
        vec![webhook(
            "garbage.k8s.io",
            url_client(&mock, "/garbage", &ca),
            &rules,
        )],
    )])
    .unwrap();
    let r = req(&api, Method::Post, PODS, &pod("garbage")).await;
    assert!(r.code >= 400, "garbage mutation admitted: {}", r.body);
    if r.code == 500 {
        assert!(
            r.body["message"]
                .as_str()
                .unwrap()
                .contains("mutating admission produced an invalid object"),
            "{}",
            r.body
        );
    }
    let r = req(&api, Method::Get, &format!("{PODS}/garbage"), &Value::Null).await;
    assert_eq!(r.code, 404, "{}", r.body);
}

fn dummy_config(kind: &str, name: &str, path: &str) -> Value {
    json!({
        "apiVersion": "admissionregistration.k8s.io/v1", "kind": kind,
        "metadata": {"name": name},
        "webhooks": [{
            "name": "dummy-webhook.k8s.io",
            "rules": [{"operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"],
                       "resources": ["invalid"]}],
            "clientConfig": {"service": {"namespace": "webhooks", "name": "hooks",
                                         "path": path, "port": 443}},
            "sideEffects": "None",
            "admissionReviewVersions": ["v1", "v1beta1"],
            "failurePolicy": "Ignore"
        }]
    })
}

/// s04-A: `should not be able to mutate or prevent deletion of webhook
/// configuration objects [Conformance]` — `service.path` validation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhook_service_path_validation_matches_upstream() {
    let p = pki();
    let api = pipeline(&p, 1, true);
    let vwcs = format!("{AR}/validatingwebhookconfigurations");
    let mwcs = format!("{AR}/mutatingwebhookconfigurations");
    for (kind, coll) in [
        ("ValidatingWebhookConfiguration", &vwcs),
        ("MutatingWebhookConfiguration", &mwcs),
    ] {
        for (i, ok_path) in ["", "/", "/always-deny", "/v1.example.com/hook/"]
            .into_iter()
            .enumerate()
        {
            let name = format!("ok-{i}");
            let r = req(
                &api,
                Method::Post,
                coll,
                &dummy_config(kind, &name, ok_path),
            )
            .await;
            assert_eq!(r.code, 201, "{kind} path {ok_path:?}: {}", r.body);
            let r = req(
                &api,
                Method::Delete,
                &format!("{coll}/{name}"),
                &Value::Null,
            )
            .await;
            assert_eq!(r.code, 200, "{}", r.body);
        }
        for bad in [
            "relative",
            "//",
            "/a//b",
            "/../etc",
            "/a/./b",
            "/hook?x=1",
            "/hook#frag",
            "/%2e%2e/hook",
            "/Hook",
            "/a b",
            "/a\r\nHost: evil.example.com",
        ] {
            let r = req(&api, Method::Post, coll, &dummy_config(kind, "bad", bad)).await;
            assert_eq!(r.code, 422, "{kind} path {bad:?}: {}", r.body);
            let msg = r.body["message"].as_str().unwrap();
            assert!(
                msg.contains("webhooks[0].clientConfig.service.path: Invalid value"),
                "{kind} path {bad:?}: {msg}"
            );
            // One field error per failure, never a doubled engine message.
            assert!(!msg.contains("Invalid value: \"\": Invalid value"), "{msg}");
        }
    }
}

/// s04-A — webhooks can neither mutate nor block the creation / deletion of
/// webhook configurations, while staying installed and enforcing on
/// everything else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhooks_cannot_mutate_or_block_webhook_configurations() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|path, review| match path {
            "/add-label" => ok(patch(
                review,
                &json!([{"op": "add", "path": "/metadata/labels",
                         "value": {"added-label": "yes"}}]),
            )),
            _ => ok(deny(review, 403, "this webhook denies all requests")),
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true);
    let ca = ca_b64(&p);
    let everything = json!({"rules": [
        {"operations": ["CREATE", "UPDATE", "DELETE"],
         "apiGroups": ["admissionregistration.k8s.io"], "apiVersions": ["*"], "resources": ["*"]},
        {"operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"],
         "resources": ["configmaps"]}
    ]});
    api.set_mutating_webhook_configurations(&[mutating(
        "attacker-mutate",
        vec![webhook(
            "add-label.k8s.io",
            url_client(&mock, "/add-label", &ca),
            &everything,
        )],
    )])
    .unwrap();
    api.set_validating_webhook_configurations(&[validating(
        "attacker-deny",
        vec![webhook(
            "deny-all.k8s.io",
            url_client(&mock, "/always-deny", &ca),
            &everything,
        )],
    )])
    .unwrap();

    for (kind, coll) in [
        (
            "ValidatingWebhookConfiguration",
            "validatingwebhookconfigurations",
        ),
        (
            "MutatingWebhookConfiguration",
            "mutatingwebhookconfigurations",
        ),
    ] {
        let coll = format!("{AR}/{coll}");
        let r = req(&api, Method::Post, &coll, &dummy_config(kind, "dummy", "")).await;
        assert_eq!(r.code, 201, "{kind}: {}", r.body);
        assert!(
            r.body["metadata"]["labels"].is_null(),
            "{kind} mutated: {}",
            r.body
        );
        let r = req(&api, Method::Delete, &format!("{coll}/dummy"), &Value::Null).await;
        assert_eq!(r.code, 200, "{kind} delete blocked: {}", r.body);
    }
    assert_eq!(mock.count("/add-label"), 0);
    assert_eq!(mock.count("/always-deny"), 0);

    // Not vacuous: the same webhooks still enforce on everything else.
    let r = req(&api, Method::Post, CMS, &cm("probe", &json!({}))).await;
    assert_eq!(r.code, 403, "{}", r.body);
    assert_eq!(mock.count("/add-label"), 1);
    assert_eq!(mock.count("/always-deny"), 1);
}

/// A stored Service `path` the upstream rule refuses (never writable
/// through REST) still compiles — skipping the configuration would fail
/// open, taking its valid siblings with it — and every call of THAT webhook
/// fails before any TCP connection is made: `Fail` rejects, `Ignore`
/// admits, the path is never echoed. An empty stored path reaches `/`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stored_invalid_service_path_is_never_sent() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|path, review| match path {
            "/deny" => ok(deny(review, 403, "sibling webhook denies")),
            _ => ok(allow(review)),
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true);
    create_hooks_service(&api).await;
    let ca = ca_b64(&p);
    let install = |hooks: Vec<Value>| {
        let stored = StoredAdmissionConfig {
            validating_webhooks: vec![validating("stored", hooks)],
            ..StoredAdmissionConfig::default()
        };
        let skipped = api.install_stored_admission_config(&stored);
        assert!(skipped.is_empty(), "skipped (fail-open): {skipped:?}");
    };
    for (i, (path, policy, want)) in [
        ("/../etc/passwd", "Fail", 500),
        ("/hook/%2e%2e", "Fail", 500),
        ("/hook?token=SECRET-TOKEN", "Fail", 500),
        ("relative", "Fail", 500),
        ("relative", "Ignore", 201),
    ]
    .into_iter()
    .enumerate()
    {
        install(vec![webhook(
            "stored.k8s.io",
            svc_client(path, &ca),
            &json!({"failurePolicy": policy}),
        )]);
        let (calls, conns) = (mock.calls().len(), mock.connections());
        let r = req(
            &api,
            Method::Post,
            CMS,
            &cm(&format!("stored-{i}"), &json!({})),
        )
        .await;
        assert_eq!(r.code, want, "case {i} {path:?} {policy}: {}", r.body);
        // No TCP connection was even accepted, let alone a request.
        assert_eq!(mock.connections(), conns, "case {i}: {path:?} dialed");
        assert_eq!(mock.calls().len(), calls, "case {i}: {path:?} sent");
        if want == 500 {
            let msg = r.body["message"].as_str().unwrap();
            assert!(
                msg.contains("failed calling webhook \"stored.k8s.io\"")
                    && msg.contains("configured webhook service path is invalid"),
                "{msg}"
            );
            assert!(!msg.contains(path), "path echoed: {msg}");
            assert!(!msg.contains("SECRET"), "path echoed: {msg}");
        }
    }

    // A bad sibling only fails itself: the valid webhook of the SAME stored
    // configuration stays installed and enforcing.
    install(vec![
        webhook(
            "bad.k8s.io",
            svc_client("relative", &ca),
            &json!({"failurePolicy": "Ignore"}),
        ),
        webhook("good.k8s.io", svc_client("/deny", &ca), &json!({})),
    ]);
    let r = req(&api, Method::Post, CMS, &cm("sibling", &json!({}))).await;
    assert_eq!(r.code, 403, "{}", r.body);
    assert_eq!(mock.count("/deny"), 1);

    // An empty stored path is sent to `/`.
    install(vec![webhook(
        "stored.k8s.io",
        svc_client("", &ca),
        &json!({}),
    )]);
    let queries_before = mock.queries().len();
    let r = req(&api, Method::Post, CMS, &cm("empty-path", &json!({}))).await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(
        mock.queries().split_off(queries_before),
        vec![("/".to_owned(), "timeout=5s".to_owned())]
    );
}

/// `MutatingAdmissionPolicy`: every single mutation is followed by
/// defaulting, so the policy's NEXT mutation already sees the defaulted
/// init container (upstream `dispatchOne`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mutating_policy_defaults_between_its_own_mutations() {
    let p = pki();
    let api = pipeline(&p, 1, true);
    let map: MutatingAdmissionPolicy = decode(&json!({
        "metadata": {"name": "init"},
        "spec": {
            "failurePolicy": "Fail",
            "reinvocationPolicy": "Never",
            "matchConstraints": {"resourceRules": pod_rule()},
            "mutations": [
                {"patchType": "JSONPatch", "jsonPatch": {"expression":
                    "[JSONPatch{op: 'add', path: '/spec/initContainers', value: [{'name': 'added', 'image': 'busybox'}]}]"}},
                {"patchType": "JSONPatch", "jsonPatch": {"expression":
                    "[JSONPatch{op: 'add', path: '/metadata/labels', value: {'seen': object.spec.initContainers[0].terminationMessagePolicy}}]"}}
            ]
        }
    }));
    let mb: MutatingAdmissionPolicyBinding = decode(&json!({
        "metadata": {"name": "init-binding"}, "spec": {"policyName": "init"}
    }));
    api.set_mutating_admission_policies(&[map], &[mb]).unwrap();
    let r = req(&api, Method::Post, PODS, &pod("map-defaulted")).await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(r.body["metadata"]["labels"]["seen"], "File", "{}", r.body);
    let init = &r.body["spec"]["initContainers"][0];
    assert_eq!(init["imagePullPolicy"], "Always", "{}", r.body);
    assert_eq!(init["terminationMessagePath"], "/dev/termination-log");
}

/// `IfNeeded` reinvocation keys off the DECODED, not-yet-defaulted object:
/// a later patch that only adds a field the decode drops changes nothing
/// (no reinvocation, field gone), while a real change does reinvoke.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_field_patch_does_not_trigger_reinvocation() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|path, review| match path {
            "/unknown" => ok(patch(
                review,
                &json!([{"op": "add", "path": "/bogusTopLevel", "value": "x"}]),
            )),
            "/label" => ok(patch(
                review,
                &json!([{"op": "add", "path": "/metadata/labels", "value": {"l": "v"}}]),
            )),
            _ => ok(allow(review)),
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true);
    let ca = ca_b64(&p);
    for (later, name, reinvocations) in [("/unknown", "unknown", 1), ("/label", "label", 2)] {
        api.set_mutating_webhook_configurations(&[
            mutating(
                "a-watch",
                vec![webhook(
                    "watch.k8s.io",
                    url_client(&mock, "/watch", &ca),
                    &json!({"reinvocationPolicy": "IfNeeded"}),
                )],
            ),
            mutating(
                "b-later",
                vec![webhook(
                    "later.k8s.io",
                    url_client(&mock, later, &ca),
                    &json!({}),
                )],
            ),
        ])
        .unwrap();
        let before = mock.count("/watch");
        let r = req(&api, Method::Post, CMS, &cm(name, &json!({}))).await;
        assert_eq!(r.code, 201, "{}", r.body);
        assert!(r.body.get("bogusTopLevel").is_none(), "{}", r.body);
        assert_eq!(
            mock.count("/watch") - before,
            reinvocations,
            "{later}: watch webhook invocations"
        );
    }
}
