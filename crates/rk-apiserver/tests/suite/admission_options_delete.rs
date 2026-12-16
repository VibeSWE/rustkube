//! RC16FB-02 audit2 regressions: delete-time `request.options` and
//! repeated `dryRun` values, against upstream v1.37.3 apiserver:
//!
//! * A2-01: a DELETE collection admits every item with the ORIGINAL
//!   options (`endpoints/handlers/delete.go` builds the admission attributes
//!   on them); only a named DELETE sees `rest.BeforeDelete`'s period;
//! * A2-02: a named Namespace / CRD DELETE carries the server-pinned UID
//!   in `preconditions` (namespace `storage.go`, CRD `etcd.go`), keeping an
//!   explicit `resourceVersion`;
//! * A2-03: a still-pending graceful Pod DELETE (period absent, equal or
//!   longer) returns before delete admission; a shortening one is admitted;
//! * A2-04: every repeated `dryRun=All` stays in the decoded list.
//!
//! Each is checked through mutating + validating webhook bodies and a
//! `ValidatingAdmissionPolicy` decision. A child of [`super`]; [`lifecycle`]
//! holds the delete-lifecycle regressions (first Namespace / CRD DELETE,
//! finalizing Namespace, minimum int64 period) and [`races`] the
//! write-conflict ones (a DELETE retried after a competing write),
//! [`delete_now`] the `errDeleteNow` outcome of the finalizer update and
//! [`flow`] the storage flow both resource paths share, and [`deadline`]
//! the request deadline a DELETE runs under.

#[path = "admission_options_delete_lifecycle.rs"]
mod lifecycle;

#[path = "admission_options_delete_races.rs"]
mod races;

#[path = "admission_options_delete_now.rs"]
mod delete_now;

#[path = "admission_options_delete_flow.rs"]
mod flow;

#[path = "admission_options_delete_deadline.rs"]
mod deadline;

use super::*;

const PODS: &str = "/api/v1/namespaces/default/pods";
const NSS: &str = "/api/v1/namespaces";
const WIDGETS: &str = "/apis/example.com/v1/namespaces/default/widgets";

fn rule(groups: &[&str], resources: &[&str], ops: &[&str]) -> Value {
    json!([{"operations": ops, "apiGroups": groups, "apiVersions": ["v1"],
            "resources": resources}])
}

/// Installs one mutating (`/m`) and one validating (`/v`) hook on `rules`.
fn hooks(api: &ApiPipeline<MvccCacher>, mock: &Mock, p: &Pki, rules: &Value) {
    let ca = ca_b64(p);
    let extra = json!({"rules": rules});
    api.set_mutating_webhook_configurations(&[mutating(
        "m",
        vec![webhook(
            "m.example.com",
            url_client(mock, "/m", &ca),
            &extra,
        )],
    )])
    .unwrap();
    api.set_validating_webhook_configurations(&[validating(
        "v",
        vec![webhook(
            "v.example.com",
            url_client(mock, "/v", &ca),
            &extra,
        )],
    )])
    .unwrap();
}

/// `request.options` of every review since `before`, per hook; both hooks
/// must have seen the same list.
fn options_since(mock: &Mock, before: usize) -> Vec<Value> {
    let calls = mock.calls();
    let new = calls.get(before..).unwrap_or_default();
    let of = |path: &str| -> Vec<Value> {
        new.iter()
            .filter(|(p, _)| p == path)
            .map(|(_, r)| r["request"]["options"].clone())
            .collect()
    };
    let (m, v) = (of("/m"), of("/v"));
    assert_eq!(m, v, "mutating and validating reviews disagree");
    v
}

fn del_opts(extra: &Value) -> Value {
    let mut o = json!({"apiVersion": "meta.k8s.io/v1", "kind": "DeleteOptions"});
    for (k, v) in extra.as_object().unwrap() {
        o[k] = v.clone();
    }
    o
}

fn pod_on(name: &str, node: &str) -> Value {
    let mut p = json!({"apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name, "namespace": "default", "labels": {"app": "del"}},
        "spec": {"containers": [{"name": "c", "image": "registry.k8s.io/pause:3.10"}]}});
    if !node.is_empty() {
        p["spec"]["nodeName"] = json!(node);
    }
    p
}

async fn create(api: &ApiPipeline<MvccCacher>, target: &str, body: &Value) -> Value {
    let r = req(api, Method::Post, target, body).await;
    assert_eq!(r.code, 201, "{target}: {}", r.body);
    r.body
}

fn policy(
    name: &str,
    rules: &Value,
    expression: &str,
) -> (
    Vec<ValidatingAdmissionPolicy>,
    Vec<ValidatingAdmissionPolicyBinding>,
) {
    let p: ValidatingAdmissionPolicy = decode(&json!({
        "metadata": {"name": name},
        "spec": {"failurePolicy": "Fail", "matchConstraints": {"resourceRules": rules},
                 "validations": [{"expression": expression, "message": format!("{name} denied")}]}
    }));
    let b: ValidatingAdmissionPolicyBinding = decode(&json!({
        "metadata": {"name": format!("{name}-binding")},
        "spec": {"policyName": name, "validationActions": ["Deny"]}
    }));
    (vec![p], vec![b])
}

/// A2-01: a Pod collection without a period admits both a scheduled and an
/// unscheduled Pod with the period omitted (a named DELETE gets the Pod
/// strategy's 30 s), and a custom resource collection keeps `-1` (a named
/// DELETE reads `1`). The unscheduled Pod's zero period is written first and
/// then removed, each step admitted (upstream `Store.Delete`:
/// `updateForGracefulDeletionAndFinalizers`, then `Storage.Delete`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_collection_admits_original_options() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(allow(review)))).await;
    let api = pipeline(&p, mock.port, true);
    create(
        &api,
        CRDS,
        &crd_two_versions(("example.com", "widgets"), "Widget", &json!({})),
    )
    .await;
    let mut rules = rule(&[""], &["pods"], &["DELETE"]);
    rules.as_array_mut().unwrap().extend(
        rule(&["example.com"], &["widgets"], &["DELETE"])
            .as_array()
            .unwrap()
            .clone(),
    );
    hooks(&api, &mock, &p, &rules);

    create(&api, PODS, &pod_on("sched", "node-a")).await;
    create(&api, PODS, &pod_on("unsched", "")).await;
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{PODS}?labelSelector=app%3Ddel"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n),
        vec![del_opts(&json!({})); 3],
        "collection items keep the original (period-less) options"
    );

    create(&api, PODS, &pod_on("named", "node-a")).await;
    let n = mock.calls().len();
    let r = req(&api, Method::Delete, &format!("{PODS}/named"), &Value::Null).await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n),
        vec![del_opts(&json!({"gracePeriodSeconds": 30}))],
        "a named DELETE reads the strategy's period"
    );

    let widget = |name: &str| {
        json!({"apiVersion": "example.com/v1", "kind": "Widget",
               "metadata": {"name": name, "namespace": "default"}, "spec": {"size": 1}})
    };
    create(&api, WIDGETS, &widget("w1")).await;
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{WIDGETS}?gracePeriodSeconds=-1"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n),
        vec![del_opts(&json!({"gracePeriodSeconds": -1}))]
    );
    create(&api, WIDGETS, &widget("w2")).await;
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{WIDGETS}/w2?gracePeriodSeconds=-1"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n),
        vec![del_opts(&json!({"gracePeriodSeconds": 1}))]
    );

    // CEL: a policy requiring an explicit period refuses the collection
    // (as upstream does), while the named DELETE passes.
    api.set_mutating_webhook_configurations(&[]).unwrap();
    api.set_validating_webhook_configurations(&[]).unwrap();
    let (ps, bs) = policy(
        "explicit-grace",
        &rule(&[""], &["pods"], &["DELETE"]),
        "has(request.options.gracePeriodSeconds)",
    );
    api.set_validating_admission_policies(&ps, &bs).unwrap();
    create(&api, PODS, &pod_on("c1", "node-a")).await;
    create(&api, PODS, &pod_on("c2", "")).await;
    let r = req(
        &api,
        Method::Delete,
        &format!("{PODS}?labelSelector=app%3Ddel"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 422, "{}", r.body);
    let r = req(&api, Method::Delete, &format!("{PODS}/c1"), &Value::Null).await;
    assert_eq!(r.code, 200, "{}", r.body);
}

/// A2-02: named Namespace / CRD deletes carry the pinned UID; an explicit
/// precondition is unchanged and an RV-only one keeps its version.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn namespace_and_crd_delete_admit_pinned_uid() {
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

    let a = create(&api, NSS, &ns("pin-absent")).await;
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{NSS}/pin-absent"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n),
        vec![del_opts(&json!({"preconditions": {"uid": uid_of(&a)}}))]
    );

    let b = create(&api, NSS, &ns("pin-rv")).await;
    let rv = b["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{NSS}/pin-rv"),
        &del_opts(&json!({"preconditions": {"resourceVersion": rv}})),
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n),
        vec![del_opts(
            &json!({"preconditions": {"uid": uid_of(&b), "resourceVersion": rv}})
        )]
    );

    let c = create(&api, NSS, &ns("pin-explicit")).await;
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{NSS}/pin-explicit?uid={}", uid_of(&c)),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n),
        vec![del_opts(&json!({"preconditions": {"uid": uid_of(&c)}}))]
    );

    let crd = create(
        &api,
        CRDS,
        &crd_two_versions(("example.com", "gadgets"), "Gadget", &json!({})),
    )
    .await;
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{CRDS}/gadgets.example.com"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n),
        vec![del_opts(&json!({"preconditions": {"uid": uid_of(&crd)}}))]
    );

    // CEL: a policy requiring the precondition to name the old object
    // admits an ordinary named Namespace DELETE.
    api.set_mutating_webhook_configurations(&[]).unwrap();
    api.set_validating_webhook_configurations(&[]).unwrap();
    let (ps, bs) = policy(
        "pinned-uid",
        &rule(&[""], &["namespaces"], &["DELETE"]),
        "has(request.options.preconditions) && has(request.options.preconditions.uid) \
         && request.options.preconditions.uid == oldObject.metadata.uid",
    );
    api.set_validating_admission_policies(&ps, &bs).unwrap();
    create(&api, NSS, &ns("pin-cel")).await;
    let r = req(
        &api,
        Method::Delete,
        &format!("{NSS}/pin-cel"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
}

/// A2-03: retrying the DELETE of a terminating Pod without a shorter period
/// is pending before admission (no review, object unchanged); a shorter
/// period is admitted with that period.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_graceful_pod_delete_skips_admission() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(allow(review)))).await;
    let api = pipeline(&p, mock.port, true);
    hooks(&api, &mock, &p, &rule(&[""], &["pods"], &["DELETE"]));
    create(&api, PODS, &pod_on("g", "node-a")).await;
    let n = mock.calls().len();
    let first = req(&api, Method::Delete, &format!("{PODS}/g"), &Value::Null).await;
    assert_eq!(first.code, 200, "{}", first.body);
    assert_eq!(
        options_since(&mock, n),
        vec![del_opts(&json!({"gracePeriodSeconds": 30}))]
    );
    assert_eq!(first.body["metadata"]["deletionGracePeriodSeconds"], 30);
    for query in ["", "?gracePeriodSeconds=30", "?gracePeriodSeconds=60"] {
        let n = mock.calls().len();
        let r = req(
            &api,
            Method::Delete,
            &format!("{PODS}/g{query}"),
            &Value::Null,
        )
        .await;
        assert_eq!(r.code, 200, "{query}: {}", r.body);
        assert_eq!(
            options_since(&mock, n),
            Vec::<Value>::new(),
            "{query}: no review"
        );
        assert_eq!(
            r.body["metadata"], first.body["metadata"],
            "{query}: unchanged"
        );
    }
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{PODS}/g?gracePeriodSeconds=5"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n),
        vec![del_opts(&json!({"gracePeriodSeconds": 5}))]
    );
    assert_eq!(r.body["metadata"]["deletionGracePeriodSeconds"], 5);

    // CEL: a policy refusing any DELETE of a terminating Pod never sees the
    // pending retry; the shortening request is refused.
    api.set_mutating_webhook_configurations(&[]).unwrap();
    api.set_validating_webhook_configurations(&[]).unwrap();
    let (ps, bs) = policy(
        "no-redelete",
        &rule(&[""], &["pods"], &["DELETE"]),
        "!has(oldObject.metadata.deletionTimestamp)",
    );
    api.set_validating_admission_policies(&ps, &bs).unwrap();
    let r = req(&api, Method::Delete, &format!("{PODS}/g"), &Value::Null).await;
    assert_eq!(r.code, 200, "pending retry is never admitted: {}", r.body);
    let r = req(
        &api,
        Method::Delete,
        &format!("{PODS}/g?gracePeriodSeconds=2"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 422, "{}", r.body);
}

/// A2-04: repeated `dryRun=All` query values and a body list reach
/// `request.options.dryRun` in full; nothing persists.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_dry_run_values_are_kept() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(allow(review)))).await;
    let api = pipeline(&p, mock.port, true);
    let ops = ["CREATE", "UPDATE", "DELETE"];
    hooks(&api, &mock, &p, &rule(&[""], &["configmaps"], &ops));
    let all2 = json!(["All", "All"]);

    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Post,
        &format!("{CMS}?dryRun=All&dryRun=All"),
        &cm("dd", &json!({})),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(
        options_since(&mock, n),
        vec![json!({"apiVersion": "meta.k8s.io/v1", "kind": "CreateOptions", "dryRun": all2})]
    );
    assert_eq!(
        req(&api, Method::Get, &format!("{CMS}/dd"), &Value::Null)
            .await
            .code,
        404
    );

    let live = create(&api, CMS, &cm("live", &json!({"a": "1"}))).await;
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Patch,
        &format!("{CMS}/live?dryRun=All&dryRun=All"),
        &json!({"data": {"a": "2"}}),
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n),
        vec![json!({"apiVersion": "meta.k8s.io/v1", "kind": "UpdateOptions", "dryRun": all2})]
    );
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{CMS}/live?dryRun=All&dryRun=All"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n),
        vec![del_opts(&json!({"dryRun": all2}))]
    );
    let n = mock.calls().len();
    let all3 = json!(["All", "All", "All"]);
    let r = req(
        &api,
        Method::Delete,
        &format!("{CMS}/live"),
        &del_opts(&json!({"dryRun": all3})),
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n),
        vec![del_opts(&json!({"dryRun": all3}))]
    );
    let r = req(&api, Method::Get, &format!("{CMS}/live"), &Value::Null).await;
    assert_eq!(r.code, 200, "dry runs persist nothing: {}", r.body);
    assert_eq!(
        r.body["metadata"]["resourceVersion"],
        live["metadata"]["resourceVersion"]
    );
    assert_eq!(r.body["data"]["a"], "1");

    // CEL decides on the list's size.
    api.set_mutating_webhook_configurations(&[]).unwrap();
    api.set_validating_webhook_configurations(&[]).unwrap();
    let (ps, bs) = policy(
        "one-dry-run",
        &rule(&[""], &["configmaps"], &ops),
        "!has(request.options.dryRun) || size(request.options.dryRun) < 2",
    );
    api.set_validating_admission_policies(&ps, &bs).unwrap();
    let r = req(
        &api,
        Method::Post,
        &format!("{CMS}?dryRun=All&dryRun=All"),
        &cm("x", &json!({})),
    )
    .await;
    assert_eq!(r.code, 422, "{}", r.body);
    let r = req(
        &api,
        Method::Post,
        &format!("{CMS}?dryRun=All"),
        &cm("x", &json!({})),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
}
