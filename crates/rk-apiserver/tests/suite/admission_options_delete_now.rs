//! `errDeleteNow` regressions of DELETE admission (RC16FB-02 audit2 round 4,
//! R4-01), against upstream v1.37.3 `Store.Delete`
//! (`staging/src/k8s.io/apiserver/pkg/registry/generic/registry/store.go:1119-1279`).
//! A ConfigMap held only by the `orphan` finalizer and deleted with
//! `propagationPolicy: Background` takes the graceful / finalizer update,
//! which admits it once and removes that finalizer, leaving nothing to keep.
//! That is `errDeleteNow` (`store.go:1157-1158,1188-1190`): nothing is written
//! and the update's output is never filled.
//!
//! * a dry run returns that empty output after the one review
//!   (`store.go:1272-1277`), with no removal admission;
//! * a `resourceVersion` precondition becomes the empty output's `""`
//!   (`store.go:1257-1265`) and conflicts in the storage precondition check
//!   before removal admission (`storage/interfaces.go:164-169`,
//!   `etcd3/store.go:390-417`); the ConfigMap stays;
//! * an unpinned live request (the control) is admitted again by the removal
//!   (`store.go:1279`) and the ConfigMap is gone.
//!
//! A child of [`super`] (the delete-time option regressions).

use super::*;

fn held_cm(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "ConfigMap",
           "metadata": {"name": name, "finalizers": ["orphan"]}, "data": {"a": "1"}})
}

/// `(mutating, validating)` review counts since `before`.
fn counts(mock: &Mock, before: usize) -> (usize, usize) {
    let calls = mock.calls();
    let new = calls.get(before..).unwrap_or_default();
    let of = |path: &str| new.iter().filter(|(p, _)| p == path).count();
    (of("/m"), of("/v"))
}

fn background(extra: &Value) -> Value {
    let mut o = del_opts(&json!({"propagationPolicy": "Background"}));
    for (k, v) in extra.as_object().unwrap() {
        o[k] = v.clone();
    }
    o
}

/// R4-01: dry run, `resourceVersion`-pinned and unpinned live Background
/// DELETEs of an `orphan`-held ConfigMap: hook counts, status, response body
/// and readback.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_delete_of_an_orphan_held_object_is_delete_now() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(allow(review)))).await;
    let api = pipeline(&p, mock.port, true);
    hooks(&api, &mock, &p, &rule(&[""], &["configmaps"], &["DELETE"]));
    let get = |name: &'static str| {
        let api = &api;
        async move { req(api, Method::Get, &format!("{CMS}/{name}"), &Value::Null).await }
    };

    // Dry run: one review per hook, the unfilled output, nothing changes.
    let created = create(&api, CMS, &held_cm("dry")).await;
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{CMS}/dry"),
        &background(&json!({"dryRun": ["All"]})),
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(counts(&mock, n), (1, 1), "no removal admission");
    assert_eq!(r.body["kind"], "ConfigMap", "{}", r.body);
    assert_eq!(r.body["apiVersion"], "v1", "{}", r.body);
    assert!(
        r.body["metadata"]["name"].is_null()
            && r.body["metadata"]["uid"].is_null()
            && r.body["metadata"]["resourceVersion"].is_null()
            && r.body["data"].is_null(),
        "the unfilled output: {}",
        r.body
    );
    let after = get("dry").await;
    assert_eq!(after.code, 200, "{}", after.body);
    assert_eq!(after.body["metadata"], created["metadata"], "unchanged");

    // resourceVersion-pinned: the empty output's "" conflicts before removal
    // admission; the ConfigMap is unchanged.
    let created = create(&api, CMS, &held_cm("pinned")).await;
    let rv = created["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{CMS}/pinned"),
        &background(&json!({"preconditions": {"resourceVersion": rv}})),
    )
    .await;
    assert_eq!(r.code, 409, "{}", r.body);
    assert_eq!(r.body["reason"], "Conflict", "{}", r.body);
    let want = format!(
        "Precondition failed: ResourceVersion in precondition: , ResourceVersion in object meta: {rv}"
    );
    assert!(
        r.body["message"].as_str().unwrap_or("").contains(&want),
        "{}",
        r.body
    );
    assert_eq!(counts(&mock, n), (1, 1), "no removal admission");
    let after = get("pinned").await;
    assert_eq!(after.code, 200, "{}", after.body);
    assert_eq!(after.body["metadata"], created["metadata"], "unchanged");

    // Unpinned live control: the removal is admitted again and the ConfigMap
    // is gone.
    create(&api, CMS, &held_cm("unpinned")).await;
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{CMS}/unpinned"),
        &background(&json!({})),
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["kind"], "Status", "{}", r.body);
    assert_eq!(r.body["details"]["name"], "unpinned", "{}", r.body);
    assert_eq!(counts(&mock, n), (2, 2), "update, then removal");
    assert_eq!(get("unpinned").await.code, 404);
}
