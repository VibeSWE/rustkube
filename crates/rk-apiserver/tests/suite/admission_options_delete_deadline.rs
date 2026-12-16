//! Request-deadline regressions of DELETE (RC16FB-02 audit2 round 8),
//! against upstream v1.37.3: a DELETE runs under its request context
//! (`endpoints/handlers/delete.go:72-74,168-172,328-330`), whose expiry the
//! finisher answers at once with `504 Timeout`
//! (`handlers/finisher/finisher.go:124-146`), and every webhook call is
//! bounded by it (`admission/plugin/webhook/mutating/dispatcher.go:275-297`).
//!
//! * R8-01: a DELETE with `timeout=1s` whose first mutating review is held
//!   for 1.5 s (within the webhook's own 10 s) answers `504` at its
//!   deadline and writes nothing, on a ConfigMap and a Widget; a two-item
//!   collection whose second review is held removes only the first item
//!   and answers `504`.
//!
//! And R8-04: a repeated custom resource DELETE is a no-op only when its
//! candidate encodes to the stored bytes (`etcd3/store.go:555-585`).
//! `markAsDeleting` moves a later `deletionTimestamp` back to now
//! (`generic/registry/store.go:1094-1101`), so after a clock step
//! backwards the candidate differs and is written at a new revision.
//!
//! A child of [`super`] (the delete-time option regressions).

use core::sync::atomic::AtomicI64;

use super::races::{Gate, T0, TestClock, gated_mock, race, race_nth, rv_of};
use super::*;

const HELD: Duration = Duration::from_millis(1500);
const TIMEOUT: Duration = Duration::from_secs(1);

fn cm(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "ConfigMap",
           "metadata": {"name": name, "labels": {"set": "pair"}}, "data": {"a": "1"}})
}

fn widget(name: &str) -> Value {
    json!({"apiVersion": "example.com/v1", "kind": "Widget",
           "metadata": {"name": name, "namespace": "default", "labels": {"set": "pair"}},
           "spec": {"size": 1}})
}

/// Hooks on ConfigMap and Widget DELETEs, behind the gate. Each case gets
/// its own: a review the gate still holds when its request is abandoned
/// must not leave a release for the next one.
async fn setup() -> (Gate, Mock, ApiPipeline<MvccCacher>) {
    let p = pki();
    let gate = Gate::default();
    let mock = gated_mock(&p, &gate).await;
    let api = pipeline(&p, mock.port, true);
    create(
        &api,
        CRDS,
        &crd_two_versions(("example.com", "widgets"), "Widget", &json!({})),
    )
    .await;
    let mut rules = rule(&[""], &["configmaps"], &["DELETE"]);
    rules.as_array_mut().unwrap().extend(
        rule(&["example.com"], &["widgets"], &["DELETE"])
            .as_array()
            .unwrap()
            .clone(),
    );
    hooks(&api, &mock, &p, &rules);
    (gate, mock, api)
}

/// `504 Timeout` of the finisher (`details: {}`).
fn assert_timeout(what: &str, r: &Resp) {
    assert_eq!(r.code, 504, "{what}: {}", r.body);
    assert_eq!(r.body["reason"], "Timeout", "{what}: {}", r.body);
    assert_eq!(
        r.body["message"],
        "Timeout: request did not complete within requested timeout - context deadline exceeded",
        "{what}"
    );
    assert_eq!(r.body["details"], json!({}), "{what}");
}

/// R8-01: A's first mutating review is held 1.5 s past A's 1 s deadline.
/// A answers `504` at its deadline, before the review is let go, and the
/// object is never removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_past_its_deadline_in_admission_writes_nothing() {
    for (what, coll, body) in [
        ("ConfigMap", CMS, cm("late")),
        ("Widget", WIDGETS, widget("late")),
    ] {
        let (gate, mock, api) = setup().await;
        create(&api, coll, &body).await;
        let target = format!("{coll}/late");
        let timed = format!("{target}?timeout=1s");
        let n = mock.calls().len();
        let (a, ()) = race(
            &gate,
            async {
                let started = Instant::now();
                let r = req(&api, Method::Delete, &timed, &Value::Null).await;
                (r, started.elapsed())
            },
            tokio::time::sleep(HELD),
        )
        .await;
        let (a, took) = a;
        assert_timeout(what, &a);
        assert!(
            took >= TIMEOUT && took < HELD,
            "{what}: answered at the deadline, not after the review: {took:?}"
        );
        let calls = mock.calls();
        let since = calls.get(n..).unwrap_or_default();
        assert!(
            since.iter().all(|(p, _)| p == "/m"),
            "{what}: no validating review: {since:?}"
        );
        let r = req(&api, Method::Get, &target, &Value::Null).await;
        assert_eq!(r.code, 200, "{what}: never removed: {}", r.body);
        assert!(r.body["metadata"]["deletionTimestamp"].is_null(), "{what}");
    }
}

/// R8-01: a two-item collection DELETE with `timeout=1s` whose second
/// item's mutating review is held past the deadline: the first item is
/// removed, the second is not, and the collection answers `504`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_collection_past_its_deadline_starts_no_further_item() {
    for (what, coll, mk) in [
        ("ConfigMap", CMS, cm as fn(&str) -> Value),
        ("Widget", WIDGETS, widget as fn(&str) -> Value),
    ] {
        let (gate, _mock, api) = setup().await;
        create(&api, coll, &mk("pair1")).await;
        create(&api, coll, &mk("pair2")).await;
        let timed = format!("{coll}?timeout=1s&labelSelector=set%3Dpair");
        let (a, ()) = race_nth(
            &gate,
            2,
            req(&api, Method::Delete, &timed, &Value::Null),
            tokio::time::sleep(HELD),
        )
        .await;
        assert_timeout(what, &a);
        let first = req(&api, Method::Get, &format!("{coll}/pair1"), &Value::Null).await;
        assert_eq!(first.code, 404, "{what}: the first item was removed");
        let second = req(&api, Method::Get, &format!("{coll}/pair2"), &Value::Null).await;
        assert_eq!(
            second.code, 200,
            "{what}: the second never: {}",
            second.body
        );
    }
}

/// R8-04: a Widget held by `example.com/hold` is deleted at T0+10; the
/// clock steps back to T0+5 and the live DELETE is repeated. Its candidate
/// carries T0+5, so it is written: the reply and a GET agree on T0+5 at a
/// new resourceVersion.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_delete_after_a_clock_step_back_writes_the_earlier_time() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(allow(review)))).await;
    let now = Arc::new(AtomicI64::new(T0));
    let api = pipeline(&p, mock.port, true).with_clock(TestClock(Arc::clone(&now)));
    create(
        &api,
        CRDS,
        &crd_two_versions(("example.com", "widgets"), "Widget", &json!({})),
    )
    .await;
    let mut held = widget("held");
    held["metadata"]["finalizers"] = json!(["example.com/hold"]);
    create(&api, WIDGETS, &held).await;
    let target = format!("{WIDGETS}/held");
    let opts = del_opts(&json!({"propagationPolicy": "Background"}));

    now.store(T0 + 10, Ordering::SeqCst);
    let first = req(&api, Method::Delete, &target, &opts).await;
    assert_eq!(first.code, 200, "{}", first.body);
    assert_eq!(
        first.body["metadata"]["deletionTimestamp"],
        "2027-01-15T08:00:10Z"
    );
    let r = rv_of(&first.body);

    now.store(T0 + 5, Ordering::SeqCst);
    let again = req(&api, Method::Delete, &target, &opts).await;
    assert_eq!(again.code, 200, "{}", again.body);
    let stored = req(&api, Method::Get, &target, &Value::Null).await;
    assert_eq!(stored.code, 200, "{}", stored.body);
    for (what, body) in [("reply", &again.body), ("stored", &stored.body)] {
        assert_eq!(
            body["metadata"]["deletionTimestamp"], "2027-01-15T08:00:05Z",
            "{what}: {body}"
        );
        assert_ne!(rv_of(body), r, "{what}: written at a new revision: {body}");
    }
    assert_eq!(
        rv_of(&again.body),
        rv_of(&stored.body),
        "reply and GET agree"
    );
}
