//! Storage-flow regressions of DELETE admission (RC16FB-02 audit2 round 6),
//! against upstream v1.37.3 `Store.Delete` over a watch-cached storage, on
//! a ConfigMap (built-in) and a Widget (custom resource) alike: both run the
//! same driver.
//!
//! * R6-01: the storage operation is chosen once, from the first read
//!   (`generic/registry/store.go:1237-1247`). An `orphan`-held object whose
//!   finalizer a PATCH clears during the update's first review is admitted
//!   by the update again on the patched object, which ends in `errDeleteNow`
//!   after that review (`store.go:1126-1163`), and then by the removal
//!   (`store.go:1278-1288`, `etcd3/store.go:417-446`): three reviews, the
//!   third able to refuse;
//! * R6-02: only the update's first, suggested state is retried after a
//!   failure (`storage/cacher/delegator.go:193-206`,
//!   `etcd3/store.go:495-552`). Once refreshed, `errDeleteNow` goes on to
//!   the removal even if the object moved again: two relabels are admitted
//!   as v0, v1 by the update and v2 once by the removal;
//! * R6-03: every conflict after the first read is a storage error
//!   (`storage/interfaces.go:155-170`, `storage/errors.go:123-126`) naming
//!   the key upstream reports and the plural resource
//!   (`apimachinery/pkg/api/errors/errors.go:232-244`);
//! * R7-01: a dry run reads storage once and runs the callback on that
//!   read (`registry/dryrun.go:49-59,74-107`): a change during its review
//!   is never seen, whatever the review answers;
//! * R7-02: an update that leaves the stored bytes as they are writes
//!   nothing, but on a suggested state storage is read again first
//!   (`etcd3/store.go:562-585`): a change during the review reruns the
//!   update on the changed object, client preconditions first; a deletion
//!   during it is `404`.
//!
//! A child of [`super`] (the delete-time option regressions).

use std::collections::BTreeMap;
use std::sync::Mutex;

use super::delete_now::{background, counts, held_cm, held_widget};
use super::races::{Gate, Refuse, gated_mock_refusing, race, race_twice, rv_of};
use super::*;

/// One resource path of the shared driver.
struct Res {
    what: &'static str,
    kind: &'static str,
    coll: &'static str,
    held: fn(&str) -> Value,
    /// `GroupResource.String()` in the conflict message.
    qr: &'static str,
    /// The storage key upstream reports, without the name.
    key: &'static str,
    group: Option<&'static str>,
    resource: &'static str,
}

const RES: [Res; 2] = [
    Res {
        what: "ConfigMap",
        kind: "ConfigMap",
        coll: CMS,
        held: held_cm,
        qr: "configmaps",
        key: "/registry/configmaps/default",
        group: None,
        resource: "configmaps",
    },
    Res {
        what: "Widget",
        kind: "Widget",
        coll: WIDGETS,
        held: held_widget,
        qr: "widgets.example.com",
        key: "/registry/example.com/widgets/default",
        group: Some("example.com"),
        resource: "widgets",
    },
];

impl Res {
    fn target(&self, name: &str) -> String {
        format!("{}/{name}", self.coll)
    }

    /// The storage `409` upstream returns for `name`.
    fn assert_conflict(&self, r: &Resp, name: &str, detail: &str) {
        let what = self.what;
        assert_eq!(r.code, 409, "{what} {name}: {}", r.body);
        let want = format!(
            "Operation cannot be fulfilled on {} \"{name}\": StorageError: invalid object, Code: 4, Key: {}/{name}, ResourceVersion: 0, AdditionalErrorMsg: Precondition failed: {detail}",
            self.qr, self.key
        );
        assert_eq!(r.body["message"], want, "{what} {name}");
        assert_eq!(r.body["status"], "Failure", "{what} {name}");
        assert_eq!(r.body["reason"], "Conflict", "{what} {name}");
        assert_eq!(r.body["code"], 409, "{what} {name}");
        let details = &r.body["details"];
        assert_eq!(details["name"], name, "{what} {name}");
        assert_eq!(details["kind"], self.resource, "{what} {name}");
        assert_eq!(
            details["group"],
            self.group.map_or(Value::Null, Value::from),
            "{what} {name}"
        );
    }
}

/// Refuses the `n`-th `/v` review of an object named `deny<n>-…`, counted
/// per kind and name.
fn refuse_nth() -> Refuse {
    let seen = Arc::new(Mutex::new(BTreeMap::<String, usize>::new()));
    Arc::new(move |review: &Value| {
        let old = &review["request"]["oldObject"];
        let name = old["metadata"]["name"].as_str().unwrap_or("").to_owned();
        let Some(n) = name
            .strip_prefix("deny")
            .and_then(|rest| rest.split('-').next())
            .and_then(|d| d.parse::<usize>().ok())
        else {
            return false;
        };
        let mut seen = seen.lock().expect("refuse lock");
        let kind = old["kind"].as_str().unwrap_or("");
        let count = seen.entry(format!("{kind}/{name}")).or_default();
        *count += 1;
        *count == n
    })
}

/// Hooks on ConfigMap and Widget DELETEs, behind `refuse`.
async fn setup(refuse: Refuse) -> (Gate, Mock, ApiPipeline<MvccCacher>) {
    let p = pki();
    let gate = Gate::default();
    let mock = gated_mock_refusing(&p, &gate, refuse).await;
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

/// `oldObject` at `pointer` in every `path` review since `before`.
fn seen(mock: &Mock, before: usize, path: &str, pointer: &str) -> Vec<Value> {
    let calls = mock.calls();
    calls
        .get(before..)
        .unwrap_or_default()
        .iter()
        .filter(|(p, _)| p == path)
        .map(|(_, r)| {
            r["request"]["oldObject"]
                .pointer(pointer)
                .cloned()
                .unwrap_or_default()
        })
        .collect()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

/// R6-01: a PATCH clears `orphan` while A's Background DELETE is in the
/// update's first review. The update runs again on the patched object and
/// ends in `errDeleteNow`; the removal admits it a third time, and refusing
/// that third review keeps it. An unheld object is removed directly after
/// one review.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finalizer_cleared_during_the_update_is_admitted_three_times() {
    let (gate, mock, api) = setup(refuse_nth()).await;
    let clear = json!({"metadata": {"finalizers": null}});
    for k in &RES {
        let what = k.what;
        for name in ["cleared", "deny3-cleared"] {
            create(&api, k.coll, &(k.held)(name)).await;
            let target = k.target(name);
            let n = mock.calls().len();
            let (a, b) = race(
                &gate,
                req(&api, Method::Delete, &target, &background(&json!({}))),
                req(&api, Method::Patch, &target, &clear),
            )
            .await;
            assert_eq!(b.code, 200, "{what} {name} B: {}", b.body);
            assert_eq!(counts(&mock, n), (3, 3), "{what} {name}");
            for path in ["/m", "/v"] {
                assert_eq!(
                    seen(&mock, n, path, "/metadata/finalizers"),
                    vec![json!(["orphan"]), Value::Null, Value::Null],
                    "{what} {name} {path}: update, update again, removal"
                );
            }
            let r = req(&api, Method::Get, &target, &Value::Null).await;
            if name == "cleared" {
                assert_eq!(a.code, 200, "{what} {name}: {}", a.body);
                assert_eq!(a.body["kind"], "Status", "{what} {name}: {}", a.body);
                assert_eq!(r.code, 404, "{what} {name}: {}", r.body);
            } else {
                assert_eq!(a.code, 403, "{what} {name}: {}", a.body);
                assert_eq!(r.code, 200, "{what} {name}: {}", r.body);
                let meta = &r.body["metadata"];
                assert!(meta["finalizers"].is_null(), "{what} {name}: {}", r.body);
                assert!(meta["deletionTimestamp"].is_null(), "{what}: {}", r.body);
            }
        }
        let mut unheld = (k.held)("unheld");
        unheld["metadata"]
            .as_object_mut()
            .unwrap()
            .remove("finalizers");
        create(&api, k.coll, &unheld).await;
        let n = mock.calls().len();
        let target = k.target("unheld");
        let r = req(&api, Method::Delete, &target, &background(&json!({}))).await;
        assert_eq!(r.code, 200, "{what} unheld: {}", r.body);
        assert_eq!(counts(&mock, n), (1, 1), "{what} unheld: direct removal");
        let r = req(&api, Method::Get, &target, &Value::Null).await;
        assert_eq!(r.code, 404, "{what} unheld");
    }
}

/// R6-02: B relabels during A's first update review, C during its second
/// (keeping `orphan`). The refreshed update's `errDeleteNow` goes on to the
/// removal on C's object: v0, v1 by the update, v2 once by the removal, so
/// a refusal of a fourth review changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_changes_during_the_update_are_admitted_once_by_the_removal() {
    let (gate, mock, api) = setup(refuse_nth()).await;
    let relabel = |v: &str| json!({"metadata": {"labels": {"raced": v}}});
    for k in &RES {
        let what = k.what;
        for name in ["twice", "deny4-twice"] {
            create(&api, k.coll, &(k.held)(name)).await;
            let target = k.target(name);
            let n = mock.calls().len();
            let (a, b, c) = race_twice(
                &gate,
                req(&api, Method::Delete, &target, &background(&json!({}))),
                req(&api, Method::Patch, &target, &relabel("1")),
                req(&api, Method::Patch, &target, &relabel("2")),
            )
            .await;
            assert_eq!(b.code, 200, "{what} {name} B: {}", b.body);
            assert_eq!(c.code, 200, "{what} {name} C: {}", c.body);
            assert_eq!(a.code, 200, "{what} {name}: {}", a.body);
            assert_eq!(a.body["kind"], "Status", "{what} {name}: {}", a.body);
            assert_eq!(counts(&mock, n), (3, 3), "{what} {name}");
            for path in ["/m", "/v"] {
                assert_eq!(
                    seen(&mock, n, path, "/metadata/labels/raced"),
                    vec![Value::Null, json!("1"), json!("2")],
                    "{what} {name} {path}: v0, v1 updated, v2 removed"
                );
            }
            let r = req(&api, Method::Get, &target, &Value::Null).await;
            assert_eq!(r.code, 404, "{what} {name}: {}", r.body);
        }
    }
}

/// R6-03: the full conflict envelope of an `orphan`-held object's pinned
/// Background DELETE when it stays unchanged (the removal's `""`), when B
/// relabels it during the update (the client's revision against B's),
/// when B replaces it (an explicit UID), and when B relabels an object held
/// by a non-GC finalizer so that A's update loses its write (storage checks
/// the client's revision on the fresh object, `etcd3/store.go:617-625`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_conflicts_are_upstream_storage_errors() {
    let (gate, _mock, api) = setup(Arc::new(|_: &Value| false)).await;
    let relabel = json!({"metadata": {"labels": {"raced": "yes"}}});
    for k in &RES {
        let pinned = |rv: &Value| background(&json!({"preconditions": {"resourceVersion": rv}}));

        let created = create(&api, k.coll, &(k.held)("stable")).await;
        let rv = rv_of(&created);
        let r = req(&api, Method::Delete, &k.target("stable"), &pinned(&rv)).await;
        let detail = format!(
            "ResourceVersion in precondition: , ResourceVersion in object meta: {}",
            s(&rv)
        );
        k.assert_conflict(&r, "stable", &detail);

        let created = create(&api, k.coll, &(k.held)("moved")).await;
        let rv = rv_of(&created);
        let target = k.target("moved");
        let (a, b) = race(
            &gate,
            req(&api, Method::Delete, &target, &pinned(&rv)),
            req(&api, Method::Patch, &target, &relabel),
        )
        .await;
        assert_eq!(b.code, 200, "{} moved B: {}", k.what, b.body);
        let detail = format!(
            "ResourceVersion in precondition: {}, ResourceVersion in object meta: {}",
            s(&rv),
            s(&rv_of(&b.body))
        );
        k.assert_conflict(&a, "moved", &detail);

        let created = create(&api, k.coll, &(k.held)("replaced")).await;
        let uid = created["metadata"]["uid"].clone();
        let target = k.target("replaced");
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
                assert_eq!(d.code, 200, "{} replaced B: {}", k.what, d.body);
                req(&api, Method::Post, k.coll, &(k.held)("replaced")).await
            },
        )
        .await;
        assert_eq!(b.code, 201, "{} replaced B: {}", k.what, b.body);
        let detail = format!(
            "UID in precondition: {}, UID in object meta: {}",
            s(&uid),
            s(&b.body["metadata"]["uid"])
        );
        k.assert_conflict(&a, "replaced", &detail);

        let mut hold = (k.held)("hold");
        hold["metadata"]["finalizers"] = json!(["example.com/hold"]);
        let created = create(&api, k.coll, &hold).await;
        let rv = rv_of(&created);
        let target = k.target("hold");
        let (a, b) = race(
            &gate,
            req(&api, Method::Delete, &target, &pinned(&rv)),
            req(&api, Method::Patch, &target, &relabel),
        )
        .await;
        assert_eq!(b.code, 200, "{} hold B: {}", k.what, b.body);
        let detail = format!(
            "ResourceVersion in precondition: {}, ResourceVersion in object meta: {}",
            s(&rv),
            s(&rv_of(&b.body))
        );
        k.assert_conflict(&a, "hold", &detail);
        let r = req(&api, Method::Get, &target, &Value::Null).await;
        assert_eq!(rv_of(&r.body), rv_of(&b.body), "{}: B's object", k.what);
        assert!(
            r.body["metadata"]["deletionTimestamp"].is_null(),
            "{}: A wrote nothing: {}",
            k.what,
            r.body
        );
    }
}

/// `held` with a non-GC finalizer in place of `orphan`.
fn on_hold(k: &Res, name: &str) -> Value {
    let mut o = (k.held)(name);
    o["metadata"]["finalizers"] = json!(["example.com/hold"]);
    o
}

/// `held` with no finalizer: removed directly.
fn unheld(k: &Res, name: &str) -> Value {
    let mut o = (k.held)(name);
    o["metadata"].as_object_mut().unwrap().remove("finalizers");
    o
}

/// The never filled output of a dry-run `errDeleteNow`: the request's
/// kind, no object data.
fn assert_unfilled(k: &Res, r: &Resp, name: &str) {
    let what = k.what;
    assert_eq!(r.code, 200, "{what} {name}: {}", r.body);
    assert_eq!(r.body["kind"], k.kind, "{what} {name}: {}", r.body);
    assert!(
        r.body["metadata"]["name"].is_null() && r.body["metadata"]["uid"].is_null(),
        "{what} {name}: the unfilled output: {}",
        r.body
    );
}

/// R7-01: B relabels each object while A's dry-run Background DELETE is in
/// its first review. A dry run never re-reads: an `orphan`-held object is
/// `errDeleteNow` after one review per hook, pinned to the revision A read
/// (no `409` against B's) or not, even when a second review would refuse;
/// a refused direct removal stays refused. Only B's change is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dry_run_reviews_once_the_object_it_read() {
    let (gate, mock, api) = setup(refuse_nth()).await;
    let relabel = json!({"metadata": {"labels": {"raced": "yes"}}});
    for k in &RES {
        let what = k.what;
        for name in ["dry-pinned", "deny2-dry", "deny1-dry-unheld"] {
            let obj = if name.ends_with("unheld") {
                unheld(k, name)
            } else {
                (k.held)(name)
            };
            let created = create(&api, k.coll, &obj).await;
            let mut opts = json!({"dryRun": ["All"]});
            if name == "dry-pinned" {
                opts["preconditions"] = json!({"resourceVersion": rv_of(&created)});
            }
            let target = k.target(name);
            let n = mock.calls().len();
            let (a, b) = race(
                &gate,
                req(&api, Method::Delete, &target, &background(&opts)),
                req(&api, Method::Patch, &target, &relabel),
            )
            .await;
            assert_eq!(b.code, 200, "{what} {name} B: {}", b.body);
            assert_eq!(counts(&mock, n), (1, 1), "{what} {name}: one read");
            if name.ends_with("unheld") {
                assert_eq!(a.code, 403, "{what} {name}: {}", a.body);
            } else {
                assert_unfilled(k, &a, name);
            }
            let r = req(&api, Method::Get, &target, &Value::Null).await;
            assert_eq!(r.code, 200, "{what} {name}: {}", r.body);
            assert_eq!(rv_of(&r.body), rv_of(&b.body), "{what} {name}: B's");
            let meta = &r.body["metadata"];
            assert_eq!(meta["labels"]["raced"], "yes", "{what} {name}");
            assert_eq!(meta["finalizers"], obj["metadata"]["finalizers"], "{what}");
            assert!(
                meta["deletionTimestamp"].is_null(),
                "{what} {name}: {}",
                r.body
            );
        }
    }
}

/// R7-02: a second live Background DELETE of an object already held by a
/// non-GC finalizer changes nothing. Unchanged, it writes nothing after one
/// review per hook. When B relabels during its first review, storage is
/// read again: pinned to the revision A read, it is storage's `409`
/// against B's; unpinned, the update reruns on B's object, whose refusal
/// stands; and when B clears the finalizer (so the object goes), it is
/// `404`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unchanged_update_rereads_storage_before_it_stands() {
    let (gate, mock, api) = setup(refuse_nth()).await;
    let relabel = json!({"metadata": {"labels": {"raced": "yes"}}});
    let clear = json!({"metadata": {"finalizers": null}});
    for k in &RES {
        let what = k.what;
        for name in ["noop", "noop-pinned", "deny3-noop", "noop-gone"] {
            create(&api, k.coll, &on_hold(k, name)).await;
            let target = k.target(name);
            let first = req(&api, Method::Delete, &target, &background(&json!({}))).await;
            assert_eq!(first.code, 200, "{what} {name}: {}", first.body);
            let pending = rv_of(&first.body);
            assert!(!first.body["metadata"]["deletionTimestamp"].is_null());
            let opts = if name == "noop-pinned" {
                background(&json!({"preconditions": {"resourceVersion": pending}}))
            } else {
                background(&json!({}))
            };
            let n = mock.calls().len();
            if name == "noop" {
                let a = req(&api, Method::Delete, &target, &opts).await;
                assert_eq!(a.code, 200, "{what} {name}: {}", a.body);
                assert_eq!(rv_of(&a.body), pending, "{what} {name}: nothing written");
                assert_eq!(counts(&mock, n), (1, 1), "{what} {name}");
                let r = req(&api, Method::Get, &target, &Value::Null).await;
                assert_eq!(rv_of(&r.body), pending, "{what} {name}");
                continue;
            }
            let patch = if name == "noop-gone" {
                &clear
            } else {
                &relabel
            };
            let (a, b) = race(
                &gate,
                req(&api, Method::Delete, &target, &opts),
                req(&api, Method::Patch, &target, patch),
            )
            .await;
            assert_eq!(b.code, 200, "{what} {name} B: {}", b.body);
            let r = req(&api, Method::Get, &target, &Value::Null).await;
            match name {
                "noop-pinned" => {
                    let detail = format!(
                        "ResourceVersion in precondition: {}, ResourceVersion in object meta: {}",
                        s(&pending),
                        s(&rv_of(&b.body))
                    );
                    k.assert_conflict(&a, name, &detail);
                    assert_eq!(counts(&mock, n), (1, 1), "{what} {name}: before admission");
                }
                "deny3-noop" => {
                    assert_eq!(a.code, 403, "{what} {name}: {}", a.body);
                    assert_eq!(counts(&mock, n), (2, 2), "{what} {name}");
                    for path in ["/m", "/v"] {
                        assert_eq!(
                            seen(&mock, n, path, "/metadata/labels/raced"),
                            vec![Value::Null, json!("yes")],
                            "{what} {name} {path}: A's read, then B's"
                        );
                    }
                }
                _ => {
                    assert_eq!(a.code, 404, "{what} {name}: {}", a.body);
                    assert_eq!(a.body["reason"], "NotFound", "{what} {name}");
                    assert_eq!(counts(&mock, n), (1, 1), "{what} {name}");
                    assert_eq!(r.code, 404, "{what} {name}: B removed it");
                    continue;
                }
            }
            assert_eq!(r.code, 200, "{what} {name}: {}", r.body);
            assert_eq!(rv_of(&r.body), rv_of(&b.body), "{what} {name}: B's");
            assert_eq!(
                r.body["metadata"]["finalizers"],
                json!(["example.com/hold"])
            );
        }
    }
}
