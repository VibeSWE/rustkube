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
//! under a controllable clock). R4-04 covers the removal step: an object
//! that gains a finalizer meanwhile is kept (RustKube's one deviation),
//! and a zero-period removal races the Pod's disappearance and a competing
//! update (which itself removes the zero-period Pod).
//!
//! A child of [`super`] (the delete-time option regressions).

use super::*;

use core::sync::atomic::AtomicI64;
use rk_api_apiextensions::CustomResourceDefinition;
use rk_api_meta::{DeleteOptions, Time};
use rk_apiserver::{ClientOptions, Clock, DeleteOutcome};
use std::sync::Mutex;
use tokio::sync::Notify;

/// A clock the test moves by hand (whole seconds).
#[derive(Clone)]
pub(super) struct TestClock(pub(super) Arc<AtomicI64>);

impl Clock for TestClock {
    fn now(&self) -> Time {
        Time::from_unix_seconds(self.0.load(Ordering::SeqCst))
    }
}

/// 2027-01-15T08:00:00Z.
pub(super) const T0: i64 = 1_800_000_000;

pub(super) fn rv_of(v: &Value) -> Value {
    v["metadata"]["resourceVersion"].clone()
}

/// Once armed ([`race_nth`], [`race_twice`]), the chosen `/m` reviews
/// (counted from 1 since arming) wait for `release`.
#[derive(Clone, Default)]
pub(super) struct Gate {
    plan: Arc<Mutex<GatePlan>>,
    arrived: Arc<Notify>,
    release: Arc<Notify>,
}

#[derive(Default)]
struct GatePlan {
    seen: usize,
    pauses: Vec<usize>,
}

impl Gate {
    fn arm(&self, pauses: Vec<usize>) {
        *self.plan.lock().expect("gate lock") = GatePlan { seen: 0, pauses };
    }

    /// Counts a `/m` review: whether it pauses.
    fn hit(&self) -> bool {
        let mut plan = self.plan.lock().expect("gate lock");
        plan.seen += 1;
        plan.pauses.contains(&plan.seen)
    }
}

/// A `/v` refusal on top of [`guarded`]'s.
pub(super) type Refuse = Arc<dyn Fn(&Value) -> bool + Send + Sync>;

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

pub(super) async fn gated_mock(p: &Pki, gate: &Gate) -> Mock {
    gated_mock_refusing(p, gate, Arc::new(|_: &Value| false)).await
}

/// [`gated_mock`] whose `/v` also refuses every review `refuse` picks.
pub(super) async fn gated_mock_refusing(p: &Pki, gate: &Gate, refuse: Refuse) -> Mock {
    let g = gate.clone();
    let handler: AsyncHandler = Arc::new(move |path, review| {
        let (g, refuse) = (g.clone(), Arc::clone(&refuse));
        Box::pin(async move {
            if path == "/m" && g.hit() {
                g.arrived.notify_one();
                g.release.notified().await;
            }
            if path != "/v" {
                ok(allow(&review))
            } else if refuse(&review) {
                ok(deny(&review, 403, "refused"))
            } else {
                guarded(&review)
            }
        })
    });
    serve_async(p, handler).await
}

/// Runs `a` until its first mutating review is in, then `b` to completion,
/// then lets `a` finish.
pub(super) async fn race<A, B>(
    gate: &Gate,
    a: impl Future<Output = A>,
    b: impl Future<Output = B>,
) -> (A, B) {
    race_nth(gate, 1, a, b).await
}

/// [`race`], with `a` paused in its `nth` mutating review.
pub(super) async fn race_nth<A, B>(
    gate: &Gate,
    nth: usize,
    a: impl Future<Output = A>,
    b: impl Future<Output = B>,
) -> (A, B) {
    gate.arm(vec![nth]);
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

/// Runs `a` until its first mutating review is in, then `b` to
/// completion; lets `a` go on until its second one is in, then `c` to
/// completion; then lets `a` finish.
pub(super) async fn race_twice<A, B, C>(
    gate: &Gate,
    a: impl Future<Output = A>,
    b: impl Future<Output = B>,
    c: impl Future<Output = C>,
) -> (A, B, C) {
    gate.arm(vec![1, 2]);
    let bc = async {
        gate.arrived.notified().await;
        let rb = b.await;
        gate.release.notify_one();
        gate.arrived.notified().await;
        let rc = c.await;
        gate.release.notify_one();
        (rb, rc)
    };
    let (ra, (rb, rc)) =
        tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(a, bc) })
            .await
            .expect("the race finishes");
    (ra, rb, rc)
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

/// The cleanup finalizer of a terminating CRD.
const CLEANUP: &str = "customresourcecleanup.apiextensions.k8s.io";

/// `[status, reason]` of a CRD's `Terminating` condition.
fn terminating(crd: &Value) -> Value {
    let c = crd["status"]["conditions"]
        .as_array()
        .and_then(|cs| cs.iter().find(|c| c["type"] == "Terminating"))
        .cloned()
        .unwrap_or_default();
    json!([c["status"], c["reason"]])
}

/// `oldObject.metadata.resourceVersion` of the second `/m` review since
/// `before` whose options `mine` selects.
fn second_old_rv(mock: &Mock, before: usize, mine: impl Fn(&Value) -> bool) -> Value {
    let calls = mock.calls();
    calls
        .get(before..)
        .unwrap_or_default()
        .iter()
        .filter(|(p, r)| p == "/m" && mine(&r["request"]["options"]))
        .nth(1)
        .map(|(_, r)| rv_of(&r["request"]["oldObject"]))
        .unwrap_or_default()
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
            // In this gated fixture the CRD finalizer runs inside B's request
            // (`after_crd_write`) and settles the instance-free CRD before A
            // is released, so A's retry really changes it: it re-applies the
            // cleanup finalizer and the pending condition, as upstream's
            // callback does (`etcd.go:137-151`). A wrote: its reply is newer
            // than the object its retry admitted. (The unchanged retry is
            // `crd_first_delete_retry_with_nothing_to_change_writes_nothing`.)
            let second = second_old_rv(&mock, n, neg);
            assert_ne!(rv_of(&a.body), second, "{target}: A wrote");
            assert_ne!(rv_of(&a.body), rv_of(&b.body), "{target}: A wrote");
            assert!(
                a.body["metadata"]["finalizers"]
                    .as_array()
                    .is_some_and(|f| f.contains(&json!(CLEANUP))),
                "{target}: {}",
                a.body
            );
            assert_eq!(
                terminating(&a.body),
                json!(["True", "InstanceDeletionPending"])
            );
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

/// `oldObject.metadata.finalizers` of every `path` review since `before`.
fn finalizers_seen(mock: &Mock, before: usize, path: &str) -> Vec<Value> {
    let calls = mock.calls();
    calls
        .get(before..)
        .unwrap_or_default()
        .iter()
        .filter(|(p, _)| p == path)
        .map(|(_, r)| r["request"]["oldObject"]["metadata"]["finalizers"].clone())
        .collect()
}

/// R4-04: A's direct removal of a live ConfigMap is paused in its review
/// while B adds `example.com/hold`. RustKube's one deviation from upstream
/// (whose `Storage.Delete` retry would remove it, `etcd3/store.go:389-458`):
/// the fresh object is admitted again through the finalizer update and kept,
/// pending, until it is finalized.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removal_retry_keeps_an_object_that_gained_a_finalizer() {
    let p = pki();
    let gate = Gate::default();
    let mock = gated_mock(&p, &gate).await;
    let api = pipeline(&p, mock.port, true);
    hooks(&api, &mock, &p, &rule(&[""], &["configmaps"], &["DELETE"]));
    let target = format!("{CMS}/keep");
    create(
        &api,
        CMS,
        &json!({"apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "keep"}, "data": {"a": "1"}}),
    )
    .await;
    let n = mock.calls().len();
    let hold = json!({"metadata": {"finalizers": ["example.com/hold"]}});
    let (a, b) = race(
        &gate,
        req(&api, Method::Delete, &target, &Value::Null),
        req(&api, Method::Patch, &target, &hold),
    )
    .await;
    assert_eq!(b.code, 200, "B: {}", b.body);
    assert_eq!(a.code, 200, "A: {}", a.body);
    for path in ["/m", "/v"] {
        assert_eq!(
            finalizers_seen(&mock, n, path),
            vec![Value::Null, json!(["example.com/hold"])],
            "{path}: the fresh object is admitted again"
        );
    }
    let held = req(&api, Method::Get, &target, &Value::Null).await;
    for (what, body) in [("response", &a.body), ("stored", get_ok(&held))] {
        assert!(
            !body["metadata"]["deletionTimestamp"].is_null(),
            "{what}: {body}"
        );
        assert_eq!(
            body["metadata"]["finalizers"],
            json!(["example.com/hold"]),
            "{what}"
        );
    }
    // Finalized: clearing the finalizer removes it.
    let r = req(
        &api,
        Method::Patch,
        &target,
        &json!({"metadata": {"finalizers": null}}),
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    let gone = req(&api, Method::Get, &target, &Value::Null).await;
    assert_eq!(gone.code, 404, "{}", gone.body);
}

/// R4-04: A (`gracePeriodSeconds=0`) writes its zero-period update and is
/// paused in the removal's review. If B removes the Pod meanwhile, A's
/// removal finds nothing and returns the object its update wrote as deleted
/// (`ignoreNotFound`, `generic/registry/store.go:1180-1186,1281-1287`).
/// R5-03: that is `lastExisting`, whose `resourceVersion` storage cleared
/// before writing (`etcd3/store.go:1268-1281`,
/// `storage/api_object_versioner.go:63-70`), so the reply has none, while
/// the removal still admitted the rewritten revision. An ordinary removal
/// (the control) replies with the delete revision (`etcd3/store.go:462`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_grace_removal_after_the_pod_disappeared() {
    let p = pki();
    let gate = Gate::default();
    let mock = gated_mock(&p, &gate).await;
    let api = pipeline(&p, mock.port, true);
    hooks(&api, &mock, &p, &rule(&[""], &["pods"], &["DELETE"]));
    create(&api, PODS, &pod_on("gone", "node-a")).await;
    let target = format!("{PODS}/gone");
    let zero = del_opts(&json!({"gracePeriodSeconds": 0}));
    let n = mock.calls().len();
    let (a, b) = race_nth(
        &gate,
        2,
        req(
            &api,
            Method::Delete,
            &format!("{target}?gracePeriodSeconds=0"),
            &Value::Null,
        ),
        req(
            &api,
            Method::Delete,
            &format!("{target}?gracePeriodSeconds=0&propagationPolicy=Background"),
            &Value::Null,
        ),
    )
    .await;
    assert_eq!(b.code, 200, "B: {}", b.body);
    assert_eq!(a.code, 200, "A: {}", a.body);
    for path in ["/m", "/v"] {
        assert_eq!(
            reviews(&mock, n, path, |o| *o == zero),
            vec![
                (zero.clone(), false, "node-a".to_owned()),
                (zero.clone(), true, "node-a".to_owned())
            ],
            "{path}: the update, then the removal"
        );
    }
    assert!(
        !a.body["metadata"]["deletionTimestamp"].is_null(),
        "{}",
        a.body
    );
    assert_eq!(a.body["metadata"]["deletionGracePeriodSeconds"], 0);
    assert!(rv_of(&a.body).is_null(), "no resourceVersion: {}", a.body);
    assert!(revision(&second_old_rv(&mock, n, |o| *o == zero)) > 0);
    let r = req(&api, Method::Get, &target, &Value::Null).await;
    assert_eq!(r.code, 404, "{}", r.body);

    create(&api, PODS, &pod_on("stamped", "node-a")).await;
    let n = mock.calls().len();
    let r = req(
        &api,
        Method::Delete,
        &format!("{PODS}/stamped?gracePeriodSeconds=0"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    let rewritten = revision(&second_old_rv(&mock, n, |o| *o == zero));
    assert!(
        rewritten > 0 && revision(&rv_of(&r.body)) > rewritten,
        "the delete revision, after the rewrite at {rewritten}: {}",
        r.body
    );
}

/// A decimal `resourceVersion` (`0`: none).
fn revision(rv: &Value) -> u64 {
    rv.as_str().and_then(|s| s.parse().ok()).unwrap_or(0)
}

/// R4-04: A (`gracePeriodSeconds=0`) writes its update and is paused in the
/// removal's review while B relabels the Pod. The Pod now has a zero
/// `deletionGracePeriodSeconds` and no finalizers, so B's update removes it
/// (`ShouldDeleteDuringUpdate`, `generic/registry/store.go:633-654`, applied
/// in `Store.Update` at `store.go:845-870`). A's removal then finds nothing and returns the object
/// its own update wrote (`ignoreNotFound`, `store.go:1180-1186,1281-1287`):
/// storage reports NotFound before it checks A's `resourceVersion`
/// precondition (`etcd3/store.go:371-470`), so pinned and unpinned end the
/// same way, with no `resourceVersion` in the reply (R5-03). Admission reads
/// the request's own options both times, the client's original
/// `resourceVersion` included, and the removal the rewritten revision.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_grace_removal_after_a_competing_update() {
    let p = pki();
    let gate = Gate::default();
    let mock = gated_mock(&p, &gate).await;
    let api = pipeline(&p, mock.port, true);
    hooks(&api, &mock, &p, &rule(&[""], &["pods"], &["DELETE"]));
    let relabel = json!({"metadata": {"labels": {"raced": "yes"}}});
    for name in ["rv-pinned", "rv-free"] {
        let created = create(&api, PODS, &pod_on(name, "node-a")).await;
        let target = format!("{PODS}/{name}");
        let body = if name == "rv-pinned" {
            json!({"gracePeriodSeconds": 0,
                   "preconditions": {"resourceVersion": rv_of(&created)}})
        } else {
            json!({"gracePeriodSeconds": 0})
        };
        let opts = del_opts(&body);
        let n = mock.calls().len();
        let (a, b) = race_nth(
            &gate,
            2,
            req(&api, Method::Delete, &target, &opts),
            req(&api, Method::Patch, &target, &relabel),
        )
        .await;
        assert_eq!(b.code, 200, "{name} B: {}", b.body);
        assert_eq!(a.code, 200, "{name} A: {}", a.body);
        assert_eq!(
            reviews(&mock, n, "/m", |_| true),
            vec![
                (opts.clone(), false, "node-a".to_owned()),
                (opts.clone(), true, "node-a".to_owned())
            ],
            "{name}: the update, then the removal"
        );
        let meta = &a.body["metadata"];
        assert!(!meta["deletionTimestamp"].is_null(), "{name}: {}", a.body);
        assert_eq!(meta["deletionGracePeriodSeconds"], 0, "{name}");
        assert!(meta["labels"]["raced"].is_null(), "{name}: {}", a.body);
        assert!(meta["resourceVersion"].is_null(), "{name}: {}", a.body);
        let rewritten = revision(&second_old_rv(&mock, n, |_| true));
        assert!(rewritten > revision(&rv_of(&created)), "{name}");
        let r = req(&api, Method::Get, &target, &Value::Null).await;
        assert_eq!(r.code, 404, "{name}: {}", r.body);
    }
}

/// R5-04: a first CRD DELETE retried with nothing left to change, at the
/// typed pipeline boundary (no REST request, so no CRD finalizer runs between
/// B and A): A is paused in its first review while B makes the CRD
/// terminating, then A's retry admits that object and writes nothing
/// (`etcd3/store.go:555-585`). A's reply, the object its retry admitted and
/// GET carry B's revision, with the cleanup finalizer and pending condition.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crd_first_delete_retry_with_nothing_to_change_writes_nothing() {
    let p = pki();
    let gate = Gate::default();
    let mock = gated_mock(&p, &gate).await;
    let api = pipeline(&p, mock.port, true);
    let rules = rule(
        &["apiextensions.k8s.io"],
        &["customresourcedefinitions"],
        &["DELETE"],
    );
    hooks(&api, &mock, &p, &rules);
    let mut crd = crd_two_versions(("example.com", "idlers"), "Idler", &json!({}));
    crd["metadata"]["finalizers"] = json!(["example.com/hold"]);
    create(&api, CRDS, &crd).await;
    let name = "idlers.example.com";
    let admin = Identity::new("system:admin").with_group("system:masters");
    let (neg, plain) = (
        DeleteOptions {
            grace_period_seconds: Some(-1),
            ..DeleteOptions::default()
        },
        DeleteOptions::default(),
    );
    let wa = WriteOpts {
        options: ClientOptions::Delete(&neg),
        ..WriteOpts::new(&admin, false)
    };
    let wb = WriteOpts {
        options: ClientOptions::Delete(&plain),
        ..WriteOpts::new(&admin, false)
    };
    let n = mock.calls().len();
    let (a, b) = race(
        &gate,
        api.delete::<CustomResourceDefinition>("", name, &neg, &wa),
        api.delete::<CustomResourceDefinition>("", name, &plain, &wb),
    )
    .await;
    let pending = |o: Result<DeleteOutcome<CustomResourceDefinition>, _>| match o {
        Ok(DeleteOutcome::Pending(c)) => {
            let mut raw = Vec::new();
            rk_wire::encode_json(&c, &mut raw).unwrap();
            serde_json::from_slice::<Value>(&raw).unwrap()
        }
        other => panic!("not pending: {other:?}"),
    };
    let (a, b) = (pending(a), pending(b));
    let neg_opts = |o: &Value| o["gracePeriodSeconds"] == -1;
    assert_eq!(rv_of(&a), rv_of(&b), "A keeps B's revision: {a}");
    assert_eq!(
        second_old_rv(&mock, n, neg_opts),
        rv_of(&b),
        "A's retry admitted B's object"
    );
    let held = req(&api, Method::Get, &format!("{CRDS}/{name}"), &Value::Null).await;
    let held = get_ok(&held);
    assert_eq!(rv_of(held), rv_of(&b), "no new revision");
    for (what, c) in [("reply", &a), ("stored", held)] {
        assert_eq!(
            c["metadata"]["deletionTimestamp"], b["metadata"]["deletionTimestamp"],
            "{what}"
        );
        assert!(
            c["metadata"]["finalizers"].as_array().is_some_and(
                |f| f.contains(&json!(CLEANUP)) && f.contains(&json!("example.com/hold"))
            ),
            "{what}: {c}"
        );
        assert_eq!(
            terminating(c),
            json!(["True", "InstanceDeletionPending"]),
            "{what}"
        );
    }
}
