//! Write-conflict regressions of DELETE admission (RC16FB-02 audit2 round
//! 3), against upstream v1.37.3. Each test pauses one DELETE (A) inside its
//! first mutating review and commits a competing write (B) meanwhile, so A's
//! write deterministically loses its revision check and A retries:
//!
//! * R3-01: a first Namespace / CRD DELETE keeps its conditional update
//!   (namespace `storage.go:174-237`, CRD `etcd.go:119-159`, retried by
//!   `etcd3/store.go:509-527,617-625`): the retry admits the fresh,
//!   terminating object with the original options and pinned UID (`-1`
//!   stays `-1`). A webhook or policy refusing that object refuses A, and an
//!   allowed A keeps B's `deletionTimestamp` and finalizers;
//! * R3-02: a Pod DELETE carries its effective period into the retry
//!   (`generic/registry/store.go:1223-1231,1116-1199`). Against a competing
//!   longer deletion, the retry admits the terminating Pod with 30 and
//!   shortens it to 30 (or is refused). An unscheduled Pod's 0 survives a
//!   concurrent binding: the Pod is removed, and every step is admitted with
//!   0.
//!
//! Round 4 adds: a retry with nothing left to change writes nothing and keeps
//! B's resourceVersion (R4-02, `etcd3/store.go:555-585`), while one that does
//! change the object is written; and a retry that shortens a deletion whose
//! deadline has already passed stores 1 (R4-03, `rest/delete.go:124-147`,
//! under a controllable clock).
//!
//! A child of [`super`] (the delete-time option regressions).

use super::*;

use core::sync::atomic::{AtomicBool, AtomicI64};
use rk_api_meta::Time;
use rk_apiserver::Clock;
use tokio::sync::Notify;

/// A clock the test moves by hand (whole seconds).
#[derive(Clone)]
struct TestClock(Arc<AtomicI64>);

impl Clock for TestClock {
    fn now(&self) -> Time {
        Time::from_unix_seconds(self.0.load(Ordering::SeqCst))
    }
}

/// 2027-01-15T08:00:00Z.
const T0: i64 = 1_800_000_000;

fn rv_of(v: &Value) -> Value {
    v["metadata"]["resourceVersion"].clone()
}

/// After [`race`] arms it, the first `/m` review waits for `release`.
#[derive(Clone, Default)]
struct Gate {
    armed: Arc<AtomicBool>,
    arrived: Arc<Notify>,
    release: Arc<Notify>,
}

/// `/v` refuses an object labelled `guard: terminating` once it has a
/// `deletionTimestamp`, and one labelled `guard: bound` once it has a
/// `spec.nodeName`. Every other review is allowed.
fn guarded(review: &Value) -> Reply {
    let old = &review["request"]["oldObject"];
    let refuse = match old["metadata"]["labels"]["guard"].as_str() {
        Some("terminating") => !old["metadata"]["deletionTimestamp"].is_null(),
        Some("bound") => old["spec"]["nodeName"]
            .as_str()
            .is_some_and(|n| !n.is_empty()),
        _ => false,
    };
    if refuse {
        ok(deny(review, 403, "guarded"))
    } else {
        ok(allow(review))
    }
}

async fn gated_mock(p: &Pki, gate: &Gate) -> Mock {
    let g = gate.clone();
    let handler: AsyncHandler = Arc::new(move |path, review| {
        let g = g.clone();
        Box::pin(async move {
            if path == "/m" && g.armed.swap(false, Ordering::SeqCst) {
                g.arrived.notify_one();
                g.release.notified().await;
            }
            if path == "/v" {
                guarded(&review)
            } else {
                ok(allow(&review))
            }
        })
    });
    serve_async(p, handler).await
}

/// Runs `a` until its first mutating review is in, then `b` to completion,
/// then lets `a` finish.
async fn race(
    gate: &Gate,
    a: impl Future<Output = Resp>,
    b: impl Future<Output = Resp>,
) -> (Resp, Resp) {
    gate.armed.store(true, Ordering::SeqCst);
    let b = async {
        gate.arrived.notified().await;
        let rb = b.await;
        gate.release.notify_one();
        rb
    };
    tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(a, b) })
        .await
        .expect("the race finishes")
}

/// `(request.options, oldObject has a deletionTimestamp, oldObject's
/// spec.nodeName)` of every `path` review since `before` whose options
/// satisfy `mine`.
fn reviews(
    mock: &Mock,
    before: usize,
    path: &str,
    mine: impl Fn(&Value) -> bool,
) -> Vec<(Value, bool, String)> {
    let calls = mock.calls();
    calls
        .get(before..)
        .unwrap_or_default()
        .iter()
        .filter(|(p, r)| p == path && mine(&r["request"]["options"]))
        .map(|(_, r)| {
            let old = &r["request"]["oldObject"];
            (
                r["request"]["options"].clone(),
                !old["metadata"]["deletionTimestamp"].is_null(),
                old["spec"]["nodeName"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect()
}

fn get_ok(r: &Resp) -> &Value {
    assert_eq!(r.code, 200, "{}", r.body);
    &r.body
}

/// R3-01: two DELETEs race on a live Namespace and on a finalizer-held CRD.
/// A (`-1`) keeps the first-delete update and is admitted again on the
/// object B made terminating, through webhooks and a policy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_namespace_and_crd_delete_retry_reruns_the_first_delete() {
    let p = pki();
    let gate = Gate::default();
    let mock = gated_mock(&p, &gate).await;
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
    let ns = |name: &str, guard: &str| {
        json!({"apiVersion": "v1", "kind": "Namespace",
               "metadata": {"name": name, "labels": {"guard": guard}}})
    };
    let held_crd = |plural: &str, kind: &str, guard: &str| {
        let mut c = crd_two_versions(("example.com", plural), kind, &json!({}));
        c["metadata"]["finalizers"] = json!(["example.com/hold"]);
        c["metadata"]["labels"] = json!({"guard": guard});
        c
    };
    let neg = |o: &Value| o["gracePeriodSeconds"] == -1;
    let del = |target: String, q: &'static str| {
        let api = &api;
        async move { req(api, Method::Delete, &format!("{target}{q}"), &Value::Null).await }
    };

    // Allowed: A's retry admits the terminating object with -1 and the
    // pinned UID, and keeps B's deletion timestamp and finalizers.
    for (target, created) in [
        (
            format!("{NSS}/race-a"),
            create(&api, NSS, &ns("race-a", "none")).await,
        ),
        (
            format!("{CRDS}/racers.example.com"),
            create(&api, CRDS, &held_crd("racers", "Racer", "none")).await,
        ),
    ] {
        let n = mock.calls().len();
        let (a, b) = race(
            &gate,
            del(target.clone(), "?gracePeriodSeconds=-1"),
            del(target.clone(), ""),
        )
        .await;
        assert_eq!(b.code, 200, "{target} B: {}", b.body);
        assert_eq!(a.code, 200, "{target} A: {}", a.body);
        let want = del_opts(&json!({"gracePeriodSeconds": -1,
                                    "preconditions": {"uid": created["metadata"]["uid"]}}));
        for path in ["/m", "/v"] {
            assert_eq!(
                reviews(&mock, n, path, neg),
                vec![
                    (want.clone(), false, String::new()),
                    (want.clone(), true, String::new())
                ],
                "{target} {path}: admitted again on the terminating object"
            );
        }
        let held = req(&api, Method::Get, &target, &Value::Null).await;
        let held = get_ok(&held);
        assert_eq!(
            held["metadata"]["deletionTimestamp"], b.body["metadata"]["deletionTimestamp"],
            "{target}: B's deletion timestamp is kept"
        );
        if target.starts_with(NSS) {
            // R4-02: nothing left to change, so nothing written.
            assert_eq!(rv_of(&a.body), rv_of(&b.body), "{target}: A keeps B's RV");
            assert_eq!(rv_of(held), rv_of(&b.body), "{target}: no new revision");
        } else {
            // The CRD finalizer runs inside B's request (`after_crd_write`)
            // and settles the instance-free CRD before A retries, so A's
            // retry really changes it: it re-applies the cleanup finalizer
            // and condition, as upstream's callback does (`etcd.go:137-151`).
            assert_ne!(rv_of(&a.body), rv_of(&b.body), "{target}: A wrote");
        }
        let fins = held["metadata"]["finalizers"].as_array().cloned();
        if target.starts_with(NSS) {
            assert_eq!(held["spec"]["finalizers"], created["spec"]["finalizers"]);
            assert_eq!(held["status"]["phase"], "Terminating");
        } else {
            assert!(
                fins.unwrap_or_default()
                    .contains(&json!("example.com/hold")),
                "{held}"
            );
        }
    }

    // R4-02: a retry that does change the object is written. A's Orphan
    // policy adds the orphan finalizer to the Namespace B made terminating.
    create(&api, NSS, &ns("race-d", "none")).await;
    let target = format!("{NSS}/race-d");
    let n = mock.calls().len();
    let orphan = del_opts(&json!({"gracePeriodSeconds": -1, "propagationPolicy": "Orphan"}));
    let (a, b) = race(
        &gate,
        req(&api, Method::Delete, &target, &orphan),
        del(target.clone(), ""),
    )
    .await;
    assert_eq!(b.code, 200, "B: {}", b.body);
    assert_eq!(a.code, 200, "A: {}", a.body);
    let seen: Vec<bool> = reviews(&mock, n, "/m", neg)
        .into_iter()
        .map(|r| r.1)
        .collect();
    assert_eq!(
        seen,
        [false, true],
        "admitted again on the terminating object"
    );
    assert_ne!(rv_of(&a.body), rv_of(&b.body), "A wrote a new revision");
    let held = req(&api, Method::Get, &target, &Value::Null).await;
    let held = get_ok(&held);
    assert_eq!(rv_of(held), rv_of(&a.body));
    assert_eq!(
        held["metadata"]["deletionTimestamp"],
        b.body["metadata"]["deletionTimestamp"]
    );
    assert!(
        held["metadata"]["finalizers"]
            .as_array()
            .is_some_and(|f| f.contains(&json!("orphan"))),
        "{held}"
    );

    // Refused: a webhook refusing a terminating object refuses A's retry;
    // B's deletion stands.
    for (target, guarded_obj) in [
        (format!("{NSS}/race-b"), (NSS, ns("race-b", "terminating"))),
        (
            format!("{CRDS}/sprinters.example.com"),
            (CRDS, held_crd("sprinters", "Sprinter", "terminating")),
        ),
    ] {
        create(&api, guarded_obj.0, &guarded_obj.1).await;
        let n = mock.calls().len();
        let (a, b) = race(
            &gate,
            del(target.clone(), "?gracePeriodSeconds=-1"),
            del(target.clone(), ""),
        )
        .await;
        assert_eq!(b.code, 200, "{target} B: {}", b.body);
        assert_eq!(a.code, 403, "{target} A: {}", a.body);
        let seen: Vec<bool> = reviews(&mock, n, "/v", neg)
            .into_iter()
            .map(|r| r.1)
            .collect();
        assert_eq!(seen, [false, true], "{target}: refused on the retry");
        let held = req(&api, Method::Get, &target, &Value::Null).await;
        assert_eq!(
            get_ok(&held)["metadata"]["deletionTimestamp"],
            b.body["metadata"]["deletionTimestamp"]
        );
    }

    // CEL: a policy refusing a negative period on a terminating object
    // refuses A's retry of both kinds (the gate stays on `/m`).
    api.set_validating_webhook_configurations(&[]).unwrap();
    let (ps, bs) = policy(
        "no-negative-on-terminating",
        &rules,
        "!has(oldObject.metadata.deletionTimestamp) || \
         !has(request.options.gracePeriodSeconds) || request.options.gracePeriodSeconds >= 0",
    );
    api.set_validating_admission_policies(&ps, &bs).unwrap();
    create(&api, NSS, &ns("race-c", "none")).await;
    create(&api, CRDS, &held_crd("joggers", "Jogger", "none")).await;
    for target in [
        format!("{NSS}/race-c"),
        format!("{CRDS}/joggers.example.com"),
    ] {
        let (a, b) = race(
            &gate,
            del(target.clone(), "?gracePeriodSeconds=-1"),
            del(target.clone(), ""),
        )
        .await;
        assert_eq!(b.code, 200, "{target} B: {}", b.body);
        assert_eq!(a.code, 422, "{target} A: {}", a.body);
    }
}

/// R3-02: A (no period, effective 30) races B (60) on a scheduled Pod. The
/// retry admits the terminating Pod with 30 and shortens it to 30, or is
/// refused by a webhook or a policy, leaving B's 60.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pod_delete_retry_keeps_its_effective_grace() {
    let p = pki();
    let gate = Gate::default();
    let mock = gated_mock(&p, &gate).await;
    let api = pipeline(&p, mock.port, true);
    let rules = rule(&[""], &["pods"], &["DELETE"]);
    hooks(&api, &mock, &p, &rules);
    let pod = |name: &str, guard: &str| {
        let mut v = pod_on(name, "node-a");
        v["metadata"]["labels"]["guard"] = json!(guard);
        v
    };
    let thirty = |o: &Value| o["gracePeriodSeconds"] == 30;
    let del = |name: &'static str, q: &'static str| {
        let api = &api;
        async move {
            req(
                api,
                Method::Delete,
                &format!("{PODS}/{name}{q}"),
                &Value::Null,
            )
            .await
        }
    };
    let grace_of = |name: &'static str| {
        let api = &api;
        async move {
            let r = req(api, Method::Get, &format!("{PODS}/{name}"), &Value::Null).await;
            get_ok(&r)["metadata"]["deletionGracePeriodSeconds"].clone()
        }
    };

    create(&api, PODS, &pod("long-a", "none")).await;
    let n = mock.calls().len();
    let (a, b) = race(
        &gate,
        del("long-a", ""),
        del("long-a", "?gracePeriodSeconds=60"),
    )
    .await;
    assert_eq!(b.code, 200, "B: {}", b.body);
    assert_eq!(b.body["metadata"]["deletionGracePeriodSeconds"], 60);
    assert_eq!(a.code, 200, "A: {}", a.body);
    let want = del_opts(&json!({"gracePeriodSeconds": 30}));
    for path in ["/m", "/v"] {
        assert_eq!(
            reviews(&mock, n, path, thirty),
            vec![
                (want.clone(), false, "node-a".to_owned()),
                (want.clone(), true, "node-a".to_owned())
            ],
            "{path}: the retry reads the effective 30 on the terminating Pod"
        );
    }
    assert_eq!(a.body["metadata"]["deletionGracePeriodSeconds"], 30);
    assert_eq!(grace_of("long-a").await, 30, "shortened to A's 30");

    // Refused by a webhook: the terminating Pod keeps B's 60.
    create(&api, PODS, &pod("long-b", "terminating")).await;
    let n = mock.calls().len();
    let (a, b) = race(
        &gate,
        del("long-b", ""),
        del("long-b", "?gracePeriodSeconds=60"),
    )
    .await;
    assert_eq!(b.code, 200, "B: {}", b.body);
    assert_eq!(a.code, 403, "A: {}", a.body);
    let seen: Vec<bool> = reviews(&mock, n, "/v", thirty)
        .into_iter()
        .map(|r| r.1)
        .collect();
    assert_eq!(seen, [false, true], "refused on the retry");
    assert_eq!(grace_of("long-b").await, 60);

    // CEL: a policy refusing any DELETE of a terminating Pod refuses the
    // retry (the gate stays on `/m`).
    api.set_validating_webhook_configurations(&[]).unwrap();
    let (ps, bs) = policy(
        "no-redelete",
        &rules,
        "!has(oldObject.metadata.deletionTimestamp)",
    );
    api.set_validating_admission_policies(&ps, &bs).unwrap();
    create(&api, PODS, &pod("long-c", "none")).await;
    let (a, b) = race(
        &gate,
        del("long-c", ""),
        del("long-c", "?gracePeriodSeconds=60"),
    )
    .await;
    assert_eq!(b.code, 200, "B: {}", b.body);
    assert_eq!(a.code, 422, "A: {}", a.body);
    assert_eq!(grace_of("long-c").await, 60);
}

/// R3-02: A (no period) on an unscheduled Pod reads 0 and keeps it while B
/// binds the Pod. The retried update of the bound Pod and the removal are
/// each admitted with 0, and the Pod is removed. A webhook refusing a bound
/// Pod refuses the retry, and a policy allowing only an immediate DELETE of
/// a bound Pod allows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pod_delete_retry_keeps_zero_grace_across_a_binding() {
    let p = pki();
    let gate = Gate::default();
    let mock = gated_mock(&p, &gate).await;
    let api = pipeline(&p, mock.port, true);
    let rules = rule(&[""], &["pods"], &["DELETE"]);
    hooks(&api, &mock, &p, &rules);
    let pod = |name: &str, guard: &str| {
        let mut v = pod_on(name, "");
        v["metadata"]["labels"]["guard"] = json!(guard);
        v
    };
    let del = |name: &'static str| {
        let api = &api;
        async move { req(api, Method::Delete, &format!("{PODS}/{name}"), &Value::Null).await }
    };
    let bind = |name: &'static str| {
        let api = &api;
        let body = json!({"apiVersion": "v1", "kind": "Binding", "metadata": {"name": name},
                          "target": {"apiVersion": "v1", "kind": "Node", "name": "node-a"}});
        async move { req(api, Method::Post, &format!("{PODS}/{name}/binding"), &body).await }
    };
    let get = |name: &'static str| {
        let api = &api;
        async move { req(api, Method::Get, &format!("{PODS}/{name}"), &Value::Null).await }
    };

    create(&api, PODS, &pod("bind-a", "none")).await;
    let n = mock.calls().len();
    let (a, b) = race(&gate, del("bind-a"), bind("bind-a")).await;
    assert_eq!(b.code, 201, "B: {}", b.body);
    assert_eq!(a.code, 200, "A: {}", a.body);
    let zero = del_opts(&json!({"gracePeriodSeconds": 0}));
    for path in ["/m", "/v"] {
        assert_eq!(
            reviews(&mock, n, path, |_| true),
            vec![
                (zero.clone(), false, String::new()),
                (zero.clone(), false, "node-a".to_owned()),
                (zero.clone(), true, "node-a".to_owned())
            ],
            "{path}: the lost update, the retried update of the bound Pod, the removal"
        );
    }
    assert_eq!(get("bind-a").await.code, 404, "removed");

    // Refused by a webhook once bound: the Pod stays bound and live.
    create(&api, PODS, &pod("bind-b", "bound")).await;
    let (a, b) = race(&gate, del("bind-b"), bind("bind-b")).await;
    assert_eq!(b.code, 201, "B: {}", b.body);
    assert_eq!(a.code, 403, "A: {}", a.body);
    let live = get("bind-b").await;
    let live = get_ok(&live);
    assert_eq!(live["spec"]["nodeName"], "node-a");
    assert!(live["metadata"]["deletionTimestamp"].is_null(), "{live}");

    // CEL: a policy allowing only an immediate DELETE of a bound Pod allows
    // the retry and the removal (the gate stays on `/m`).
    api.set_validating_webhook_configurations(&[]).unwrap();
    let (ps, bs) = policy(
        "bound-only-now",
        &rules,
        "!has(oldObject.spec.nodeName) || oldObject.spec.nodeName == '' || \
         (has(request.options.gracePeriodSeconds) && request.options.gracePeriodSeconds == 0)",
    );
    api.set_validating_admission_policies(&ps, &bs).unwrap();
    create(&api, PODS, &pod("bind-c", "none")).await;
    let (a, b) = race(&gate, del("bind-c"), bind("bind-c")).await;
    assert_eq!(b.code, 201, "B: {}", b.body);
    assert_eq!(a.code, 200, "A: {}", a.body);
    assert_eq!(get("bind-c").await.code, 404, "removed");
}

/// R4-03: A (no period, the Pod's own 2 s) races B (60 s at T0) and resumes
/// at T0+3. The retry is admitted with 2 on the terminating Pod, and its
/// shortened deadline (T0+2) has passed, so the Pod is stored terminating at
/// T0+3 with a period of 1. A later 1-second DELETE is then pending with no
/// review.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pod_delete_retry_past_its_shortened_deadline_stores_one_second() {
    let p = pki();
    let gate = Gate::default();
    let mock = gated_mock(&p, &gate).await;
    let now = Arc::new(AtomicI64::new(T0));
    let api = pipeline(&p, mock.port, true).with_clock(TestClock(Arc::clone(&now)));
    hooks(&api, &mock, &p, &rule(&[""], &["pods"], &["DELETE"]));
    let mut pod = pod_on("late", "node-a");
    pod["spec"]["terminationGracePeriodSeconds"] = json!(2);
    create(&api, PODS, &pod).await;
    let target = format!("{PODS}/late");

    let n = mock.calls().len();
    let b = async {
        let r = req(
            &api,
            Method::Delete,
            &format!("{target}?gracePeriodSeconds=60"),
            &Value::Null,
        )
        .await;
        now.store(T0 + 3, Ordering::SeqCst);
        r
    };
    let (a, b) = race(&gate, req(&api, Method::Delete, &target, &Value::Null), b).await;
    assert_eq!(b.code, 200, "B: {}", b.body);
    assert_eq!(
        b.body["metadata"]["deletionTimestamp"],
        "2027-01-15T08:01:00Z"
    );
    assert_eq!(a.code, 200, "A: {}", a.body);
    let two = del_opts(&json!({"gracePeriodSeconds": 2}));
    for path in ["/m", "/v"] {
        assert_eq!(
            reviews(&mock, n, path, |o| o["gracePeriodSeconds"] == 2),
            vec![
                (two.clone(), false, "node-a".to_owned()),
                (two.clone(), true, "node-a".to_owned())
            ],
            "{path}: the shared options keep 2"
        );
    }
    let stored = req(&api, Method::Get, &target, &Value::Null).await;
    for (what, body) in [("response", &a.body), ("stored", get_ok(&stored))] {
        assert_eq!(
            body["metadata"]["deletionTimestamp"], "2027-01-15T08:00:03Z",
            "{what}: {body}"
        );
        assert_eq!(
            body["metadata"]["deletionGracePeriodSeconds"], 1,
            "{what}: {body}"
        );
    }

    // A later 1-second DELETE is pending: no review, nothing changes.
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{target}?gracePeriodSeconds=1"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(mock.calls().len(), n, "no review");
    assert_eq!(r.body["metadata"], get_ok(&stored)["metadata"]);
}
