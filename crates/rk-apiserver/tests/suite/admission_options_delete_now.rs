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
//! Round 5 (R5-01): a live `errDeleteNow` is decided on the CURRENT state,
//! read again before any other review (the update ran on the watch cache's
//! copy, `storage/cacher/delegator.go:193-206`, `etcd3/store.go:527-560`;
//! then `Storage.Delete`, `store.go:1189-1192,1246-1256,1278-1288`,
//! `etcd3/store.go:382-414`): an object gone meanwhile is `404`, a
//! replacement fails an explicit UID precondition, a competing update fails a
//! `resourceVersion` precondition or is admitted again by the update. R5-02:
//! custom resources take the same path (`customresource/etcd.go:44-74` is the
//! generic store), the dry run returning the empty object of the request's
//! GVK.
//!
//! A child of [`super`] (the delete-time option regressions).

use super::races::{Gate, gated_mock, race, rv_of};
use super::*;

pub(super) fn held_cm(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "ConfigMap",
           "metadata": {"name": name, "finalizers": ["orphan"]}, "data": {"a": "1"}})
}

/// `(mutating, validating)` review counts since `before`.
pub(super) fn counts(mock: &Mock, before: usize) -> (usize, usize) {
    let calls = mock.calls();
    let new = calls.get(before..).unwrap_or_default();
    let of = |path: &str| new.iter().filter(|(p, _)| p == path).count();
    (of("/m"), of("/v"))
}

pub(super) fn background(extra: &Value) -> Value {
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

/// `(status, reason)` of a refusal.
fn refusal(r: &Resp) -> (u16, Value) {
    (r.code, r.body["reason"].clone())
}

/// `oldObject.metadata.labels.raced` of every `/m` review since `before`.
fn raced_seen(mock: &Mock, before: usize) -> Vec<Value> {
    let calls = mock.calls();
    calls
        .get(before..)
        .unwrap_or_default()
        .iter()
        .filter(|(p, _)| p == "/m")
        .map(|(_, r)| r["request"]["oldObject"]["metadata"]["labels"]["raced"].clone())
        .collect()
}

/// R5-01: A's Background DELETE of an `orphan`-held ConfigMap is paused in
/// its first (the update's) review while B changes the ConfigMap; A's
/// `errDeleteNow` is then decided on what is stored now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_now_is_decided_on_the_current_object() {
    let p = pki();
    let gate = Gate::default();
    let mock = gated_mock(&p, &gate).await;
    let api = pipeline(&p, mock.port, true);
    hooks(&api, &mock, &p, &rule(&[""], &["configmaps"], &["DELETE"]));

    // Gone meanwhile: 404, pinned or not, with no second review of A.
    for (name, pinned) in [("gone-pinned", true), ("gone-free", false)] {
        let created = create(&api, CMS, &held_cm(name)).await;
        let target = format!("{CMS}/{name}");
        let a_opts = if pinned {
            background(&json!({"preconditions": {"resourceVersion": rv_of(&created)}}))
        } else {
            background(&json!({}))
        };
        let n = mock.calls().len();
        let (a, b) = race(
            &gate,
            req(&api, Method::Delete, &target, &a_opts),
            req(&api, Method::Delete, &target, &background(&json!({}))),
        )
        .await;
        assert_eq!(b.code, 200, "{name} B: {}", b.body);
        assert_eq!(refusal(&a), (404, json!("NotFound")), "{name}: {}", a.body);
        assert_eq!(counts(&mock, n), (3, 3), "{name}: A's one review, B's two");
        let r = req(&api, Method::Get, &target, &Value::Null).await;
        assert_eq!(r.code, 404, "{name}");
    }

    // Replaced meanwhile: A's explicit UID precondition conflicts with the
    // replacement, which stays.
    let created = create(&api, CMS, &held_cm("replaced")).await;
    let uid = created["metadata"]["uid"].as_str().unwrap().to_owned();
    let target = format!("{CMS}/replaced");
    let n = mock.calls().len();
    let (a, b) = race(
        &gate,
        req(
            &api,
            Method::Delete,
            &target,
            &background(&json!({"preconditions": {"uid": uid}})),
        ),
        async {
            let d = req(&api, Method::Delete, &target, &background(&json!({}))).await;
            assert_eq!(d.code, 200, "B's delete: {}", d.body);
            req(&api, Method::Post, CMS, &held_cm("replaced")).await
        },
    )
    .await;
    assert_eq!(b.code, 201, "B's create: {}", b.body);
    let new_uid = b.body["metadata"]["uid"].as_str().unwrap();
    assert_eq!(refusal(&a), (409, json!("Conflict")), "{}", a.body);
    let want =
        format!("Precondition failed: UID in precondition: {uid}, UID in object meta: {new_uid}");
    assert!(
        a.body["message"].as_str().unwrap_or("").contains(&want),
        "{}",
        a.body
    );
    assert_eq!(counts(&mock, n), (3, 3), "A's one review, B's two");
    let r = req(&api, Method::Get, &target, &Value::Null).await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["metadata"]["uid"], new_uid);
    assert!(
        r.body["metadata"]["deletionTimestamp"].is_null(),
        "{}",
        r.body
    );

    // Relabelled meanwhile, resourceVersion-pinned: the update's storage
    // retry checks the client's revision against B's (not the empty
    // output's ""), before any other review; the ConfigMap stays.
    let relabel = json!({"metadata": {"labels": {"raced": "yes"}}});
    let created = create(&api, CMS, &held_cm("moved-pinned")).await;
    let target = format!("{CMS}/moved-pinned");
    let rv = rv_of(&created);
    let n = mock.calls().len();
    let (a, b) = race(
        &gate,
        req(
            &api,
            Method::Delete,
            &target,
            &background(&json!({"preconditions": {"resourceVersion": rv}})),
        ),
        req(&api, Method::Patch, &target, &relabel),
    )
    .await;
    assert_eq!(b.code, 200, "B: {}", b.body);
    assert_eq!(refusal(&a), (409, json!("Conflict")), "{}", a.body);
    let want = format!(
        "Precondition failed: ResourceVersion in precondition: {}, ResourceVersion in object meta: {}",
        rv.as_str().unwrap(),
        rv_of(&b.body).as_str().unwrap()
    );
    assert!(
        a.body["message"].as_str().unwrap_or("").contains(&want),
        "{}",
        a.body
    );
    assert_eq!(counts(&mock, n), (1, 1), "no other review");
    let r = req(&api, Method::Get, &target, &Value::Null).await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(rv_of(&r.body), rv_of(&b.body), "unchanged since B");

    // Relabelled meanwhile, unpinned: the update runs again on B's object
    // (a second review), ends in errDeleteNow on an unchanged object, and
    // the removal is admitted on it (a third).
    create(&api, CMS, &held_cm("moved-free")).await;
    let target = format!("{CMS}/moved-free");
    let n = mock.calls().len();
    let (a, b) = race(
        &gate,
        req(&api, Method::Delete, &target, &background(&json!({}))),
        req(&api, Method::Patch, &target, &relabel),
    )
    .await;
    assert_eq!(b.code, 200, "B: {}", b.body);
    assert_eq!(a.code, 200, "A: {}", a.body);
    assert_eq!(a.body["kind"], "Status", "{}", a.body);
    assert_eq!(counts(&mock, n), (3, 3), "update, update again, removal");
    assert_eq!(
        raced_seen(&mock, n),
        vec![Value::Null, json!("yes"), json!("yes")]
    );
    let r = req(&api, Method::Get, &target, &Value::Null).await;
    assert_eq!(r.code, 404, "{}", r.body);
}

pub(super) fn held_widget(name: &str) -> Value {
    json!({"apiVersion": "example.com/v1", "kind": "Widget",
           "metadata": {"name": name, "namespace": "default", "finalizers": ["orphan"],
                        "labels": {"set": name.trim_end_matches(char::is_numeric)}},
           "spec": {"size": 1}})
}

/// R5-02: the R4-01 matrix on a custom resource held only by `orphan`, plus
/// a refused removal review and a collection: the finalizer update admits it
/// once and ends in `errDeleteNow`, and the removal is admitted again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_delete_of_an_orphan_held_custom_resource_is_delete_now() {
    let p = pki();
    let refused = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&refused);
    let mock = serve(
        &p,
        Arc::new(move |path, review| {
            let mine = review["request"]["oldObject"]["metadata"]["name"] == "refused";
            if path == "/v" && mine && seen.fetch_add(1, Ordering::SeqCst) == 1 {
                ok(deny(review, 403, "second review refused"))
            } else {
                ok(allow(review))
            }
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true);
    create(
        &api,
        CRDS,
        &crd_two_versions(("example.com", "widgets"), "Widget", &json!({})),
    )
    .await;
    hooks(
        &api,
        &mock,
        &p,
        &rule(&["example.com"], &["widgets"], &["DELETE"]),
    );
    let get = |name: &'static str| {
        let api = &api;
        async move { req(api, Method::Get, &format!("{WIDGETS}/{name}"), &Value::Null).await }
    };

    // Dry run: one review per hook, the empty object of the request's GVK.
    let created = create(&api, WIDGETS, &held_widget("dry")).await;
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{WIDGETS}/dry"),
        &background(&json!({"dryRun": ["All"]})),
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        r.body,
        json!({"apiVersion": "example.com/v1", "kind": "Widget"}),
        "the unfilled output"
    );
    assert_eq!(counts(&mock, n), (1, 1), "no removal admission");
    let after = get("dry").await;
    assert_eq!(after.body["metadata"], created["metadata"], "unchanged");

    // resourceVersion-pinned: the empty output's "" conflicts before
    // removal admission; the Widget is unchanged.
    let created = create(&api, WIDGETS, &held_widget("pinned")).await;
    let rv = rv_of(&created);
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{WIDGETS}/pinned"),
        &background(&json!({"preconditions": {"resourceVersion": rv}})),
    )
    .await;
    assert_eq!(refusal(&r), (409, json!("Conflict")), "{}", r.body);
    let want = format!(
        "Precondition failed: ResourceVersion in precondition: , ResourceVersion in object meta: {}",
        rv.as_str().unwrap()
    );
    assert!(
        r.body["message"].as_str().unwrap_or("").contains(&want),
        "{}",
        r.body
    );
    assert_eq!(counts(&mock, n), (1, 1), "no removal admission");
    let after = get("pinned").await;
    assert_eq!(after.body["metadata"], created["metadata"], "unchanged");

    // Unpinned: the removal is admitted on the stored Widget (its orphan
    // finalizer still there) and the Widget is gone.
    create(&api, WIDGETS, &held_widget("unpinned")).await;
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{WIDGETS}/unpinned"),
        &background(&json!({})),
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["kind"], "Status", "{}", r.body);
    assert_eq!(r.body["status"], "Success", "{}", r.body);
    assert_eq!(r.body["details"]["name"], "unpinned", "{}", r.body);
    assert_eq!(counts(&mock, n), (2, 2), "update, then removal");
    let removal = mock.calls().last().cloned().unwrap();
    assert_eq!(
        removal.1["request"]["oldObject"]["metadata"]["finalizers"],
        json!(["orphan"]),
        "the removal admits the original object"
    );
    assert_eq!(get("unpinned").await.code, 404);

    // The removal review refuses: the Widget stays as it was.
    let created = create(&api, WIDGETS, &held_widget("refused")).await;
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{WIDGETS}/refused"),
        &background(&json!({})),
    )
    .await;
    assert_eq!(r.code, 403, "{}", r.body);
    assert_eq!(counts(&mock, n), (2, 2), "refused in the removal");
    let after = get("refused").await;
    assert_eq!(after.body["metadata"], created["metadata"], "unchanged");

    // Collection: every item is admitted twice with the original options.
    create(&api, WIDGETS, &held_widget("coll1")).await;
    create(&api, WIDGETS, &held_widget("coll2")).await;
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{WIDGETS}?labelSelector=set%3Dcoll"),
        &background(&json!({})),
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(options_since(&mock, n), vec![background(&json!({})); 4]);
    for name in ["coll1", "coll2"] {
        assert_eq!(get(name).await.code, 404, "{name}");
    }
}
