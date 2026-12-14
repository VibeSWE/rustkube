//! Delete-lifecycle regressions of `request.options` (RC16FB-02 audit2
//! round 2), against upstream v1.37.3:
//!
//! * R2-01: the first DELETE of a live Namespace / CRD
//!   (`StartTerminating`) never runs `rest.BeforeDelete`, so admission reads
//!   the client's own `gracePeriodSeconds` (`-1` stays `-1`) next to the
//!   pinned UID (namespace `storage.go`, CRD `etcd.go`);
//! * R2-02: retrying the DELETE of a Namespace still finalizing returns it
//!   after the precondition checks and before admission (zero reviews);
//! * R2-03: `?gracePeriodSeconds=-9223372036854775808` is a period, not
//!   "absent": a shortening Pod DELETE is admitted (normalized to `1`) and a
//!   collection review keeps the original signed value.
//!
//! A child of [`super`] (the delete-time option regressions), reusing its
//! mock webhooks and helpers.

use super::*;

const MIN: &str = "-9223372036854775808";

fn non_negative_grace_rule() -> &'static str {
    "!has(request.options.gracePeriodSeconds) || request.options.gracePeriodSeconds >= 0"
}

/// R2-01: Namespace and CRD first deletes keep `-1` (query, RV-only body
/// and dry run) in both reviews, and a policy refusing negative periods
/// refuses them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_namespace_and_crd_delete_keep_client_grace() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(allow(review)))).await;
    let api = pipeline(&p, mock.port, true);
    let mut rules = rule(&[""], &["namespaces"], &["DELETE"]);
    rules.as_array_mut().unwrap().extend(
        rule(
            &["apiextensions.k8s.io"],
            &["customresourcedefinitions"],
            &["DELETE"],
        )
        .as_array()
        .unwrap()
        .clone(),
    );
    hooks(&api, &mock, &p, &rules);
    let ns =
        |name: &str| json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name}});
    let uid_of = |v: &Value| v["metadata"]["uid"].as_str().unwrap().to_owned();

    // Dry run first: the review keeps -1 and the Namespace stays live.
    let a = create(&api, NSS, &ns("neg-a")).await;
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{NSS}/neg-a?gracePeriodSeconds=-1&dryRun=All"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n),
        vec![del_opts(
            &json!({"gracePeriodSeconds": -1, "dryRun": ["All"],
                              "preconditions": {"uid": uid_of(&a)}})
        )]
    );
    let live = req(&api, Method::Get, &format!("{NSS}/neg-a"), &Value::Null).await;
    assert!(
        live.body["metadata"]["deletionTimestamp"].is_null(),
        "{}",
        live.body
    );

    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{NSS}/neg-a?gracePeriodSeconds=-1"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n),
        vec![del_opts(
            &json!({"gracePeriodSeconds": -1, "preconditions": {"uid": uid_of(&a)}})
        )]
    );

    let b = create(&api, NSS, &ns("neg-b")).await;
    let rv = b["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{NSS}/neg-b"),
        &del_opts(&json!({"gracePeriodSeconds": -1, "preconditions": {"resourceVersion": rv}})),
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n),
        vec![del_opts(&json!({"gracePeriodSeconds": -1,
                              "preconditions": {"uid": uid_of(&b), "resourceVersion": rv}}))]
    );

    let crd = create(
        &api,
        CRDS,
        &crd_two_versions(("example.com", "knobs"), "Knob", &json!({})),
    )
    .await;
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{CRDS}/knobs.example.com?gracePeriodSeconds=-1"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n),
        vec![del_opts(
            &json!({"gracePeriodSeconds": -1, "preconditions": {"uid": uid_of(&crd)}})
        )]
    );

    // CEL: a policy refusing negative periods refuses both first deletes,
    // dry run included.
    api.set_mutating_webhook_configurations(&[]).unwrap();
    api.set_validating_webhook_configurations(&[]).unwrap();
    let (ps, bs) = policy("non-negative-grace", &rules, non_negative_grace_rule());
    api.set_validating_admission_policies(&ps, &bs).unwrap();
    create(&api, NSS, &ns("neg-c")).await;
    for q in [
        "?gracePeriodSeconds=-1&dryRun=All",
        "?gracePeriodSeconds=-1",
    ] {
        let r = req(
            &api,
            Method::Delete,
            &format!("{NSS}/neg-c{q}"),
            &Value::Null,
        )
        .await;
        assert_eq!(r.code, 422, "{q}: {}", r.body);
    }
    create(
        &api,
        CRDS,
        &crd_two_versions(("example.com", "dials"), "Dial", &json!({})),
    )
    .await;
    let r = req(
        &api,
        Method::Delete,
        &format!("{CRDS}/dials.example.com?gracePeriodSeconds=-1"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 422, "{}", r.body);
}

/// R2-02: a Namespace held in finalization returns on retry with zero
/// reviews and no policy decision; stale preconditions still conflict.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finalizing_namespace_retry_skips_admission() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(allow(review)))).await;
    let api = pipeline(&p, mock.port, true);
    let created = create(
        &api,
        NSS,
        &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "fin"}}),
    )
    .await;
    let r = req(&api, Method::Delete, &format!("{NSS}/fin"), &Value::Null).await;
    assert_eq!(r.code, 200, "{}", r.body);
    let held = req(&api, Method::Get, &format!("{NSS}/fin"), &Value::Null).await;
    assert!(
        !held.body["metadata"]["deletionTimestamp"].is_null(),
        "{}",
        held.body
    );
    assert!(
        !held.body["spec"]["finalizers"]
            .as_array()
            .unwrap()
            .is_empty(),
        "held in finalization: {}",
        held.body
    );

    hooks(&api, &mock, &p, &rule(&[""], &["namespaces"], &["DELETE"]));
    for q in ["", "?dryRun=All"] {
        let n = mock.calls().len();
        let r = req(&api, Method::Delete, &format!("{NSS}/fin{q}"), &Value::Null).await;
        assert_eq!(r.code, 200, "{q}: {}", r.body);
        assert_eq!(
            options_since(&mock, n),
            Vec::<Value>::new(),
            "{q}: no review"
        );
        assert_eq!(r.body["metadata"], held.body["metadata"], "{q}: unchanged");
    }
    let stale_uid = req(
        &api,
        Method::Delete,
        &format!("{NSS}/fin?uid=not-the-uid"),
        &Value::Null,
    )
    .await;
    assert_eq!(stale_uid.code, 409, "{}", stale_uid.body);
    let stale_rv = req(
        &api,
        Method::Delete,
        &format!("{NSS}/fin"),
        &del_opts(
            &json!({"preconditions": {"resourceVersion": created["metadata"]["resourceVersion"]}}),
        ),
    )
    .await;
    assert_eq!(stale_rv.code, 409, "{}", stale_rv.body);

    // CEL: a policy refusing a terminating Namespace whenever a UID
    // precondition is present never sees the plain retry.
    api.set_mutating_webhook_configurations(&[]).unwrap();
    api.set_validating_webhook_configurations(&[]).unwrap();
    let (ps, bs) = policy(
        "no-terminating-uid",
        &rule(&[""], &["namespaces"], &["DELETE"]),
        "!has(oldObject.metadata.deletionTimestamp) || !has(request.options.preconditions)",
    );
    api.set_validating_admission_policies(&ps, &bs).unwrap();
    let r = req(&api, Method::Delete, &format!("{NSS}/fin"), &Value::Null).await;
    assert_eq!(r.code, 200, "{}", r.body);
    let after = req(&api, Method::Get, &format!("{NSS}/fin"), &Value::Null).await;
    assert_eq!(after.body["metadata"], held.body["metadata"]);
}

/// R2-03: the minimum int64 period shortens a pending Pod deletion through
/// admission (query and body alike), and a collection review keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minimum_int64_grace_is_a_period() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(allow(review)))).await;
    let api = pipeline(&p, mock.port, true);
    hooks(&api, &mock, &p, &rule(&[""], &["pods"], &["DELETE"]));
    for (name, body) in [
        ("min-query", Value::Null),
        (
            "min-body",
            del_opts(&json!({"gracePeriodSeconds": i64::MIN})),
        ),
    ] {
        create(&api, PODS, &pod_on(name, "node-a")).await;
        let r = req(
            &api,
            Method::Delete,
            &format!("{PODS}/{name}"),
            &Value::Null,
        )
        .await;
        assert_eq!(
            r.body["metadata"]["deletionGracePeriodSeconds"], 30,
            "{}",
            r.body
        );
        let target = if body.is_null() {
            format!("{PODS}/{name}?gracePeriodSeconds={MIN}")
        } else {
            format!("{PODS}/{name}")
        };
        let n = mock.calls().len();
        let r = req(&api, Method::Delete, &target, &body).await;
        assert_eq!(r.code, 200, "{name}: {}", r.body);
        assert_eq!(
            options_since(&mock, n),
            vec![del_opts(&json!({"gracePeriodSeconds": 1}))],
            "{name}: a shortening request is admitted with the normalized period"
        );
        assert_eq!(
            r.body["metadata"]["deletionGracePeriodSeconds"], 1,
            "{name}"
        );
    }

    // A collection review keeps the original signed value.
    create(&api, PODS, &pod_on("min-coll", "node-a")).await;
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{PODS}?labelSelector=app%3Ddel&gracePeriodSeconds={MIN}"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    let seen = options_since(&mock, n);
    assert!(!seen.is_empty(), "the live Pod is admitted");
    assert!(
        seen.iter()
            .all(|o| *o == del_opts(&json!({"gracePeriodSeconds": i64::MIN}))),
        "{seen:?}"
    );

    // CEL: a policy refusing to shorten a terminating Pod refuses the
    // minimum period from the query and the body alike.
    api.set_mutating_webhook_configurations(&[]).unwrap();
    api.set_validating_webhook_configurations(&[]).unwrap();
    create(&api, PODS, &pod_on("min-cel", "node-a")).await;
    let r = req(
        &api,
        Method::Delete,
        &format!("{PODS}/min-cel"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    let (ps, bs) = policy(
        "no-shortening",
        &rule(&[""], &["pods"], &["DELETE"]),
        "!has(oldObject.metadata.deletionTimestamp)",
    );
    api.set_validating_admission_policies(&ps, &bs).unwrap();
    let r = req(
        &api,
        Method::Delete,
        &format!("{PODS}/min-cel?gracePeriodSeconds={MIN}"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 422, "query: {}", r.body);
    let r = req(
        &api,
        Method::Delete,
        &format!("{PODS}/min-cel"),
        &del_opts(&json!({"gracePeriodSeconds": i64::MIN})),
    )
    .await;
    assert_eq!(r.code, 422, "body: {}", r.body);
}
