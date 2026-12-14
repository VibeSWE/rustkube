//! F-308 (F-297 residuals): every unconditional write retries lost write
//! races the way upstream `GuaranteedUpdate` does: a PATCH or PUT until the
//! request deadline (60 s), with a 1024-round backstop that answers
//! upstream's `504 Timeout`, never a `409` after a fixed small count; a
//! DELETE until its deadline only (RC16FB-02 audit2 R7-03: the request's
//! `timeout`, at most 34 s, `endpoints/handlers/delete.go:72-74`).
//!
//! [`RivalStore`] makes the races deterministic: right before each
//! compare-and-swap write (or delete) of the watched key it commits a
//! rival write to the same key straight into the store, so that CAS
//! loses. A custom resource (stored as JSON) gets a fresh
//! `rival-<n>` annotation each time; any other object is re-put byte for
//! byte (a new revision, same content). Before F-308 a PUT or DELETE
//! answered `409` on its 17th lost race.
//!
//! * [`put_and_delete_outlast_many_lost_races`] — an unconditional PUT and
//!   a DELETE of a `ConfigMap` each lose 40 races, then land.
//! * [`custom_resource_and_scale_writes_outlast_many_lost_races`] — a
//!   custom resource's merge PATCH (every rival annotation kept), its
//!   `/scale` PATCH and PUT, a `Deployment` `/scale` PATCH and the custom
//!   resource's DELETE each lose 40 races, then land.
//! * [`endless_races_end_in_504_at_the_backstop`] — a PUT and a custom
//!   resource PATCH that lose every race stop after 1024 rounds with
//!   `504 Timeout` (`details: {}`).
//! * [`delete_retries_until_its_deadline_not_a_round_count`] — a
//!   `ConfigMap` and a custom resource DELETE each lose 1024 races and land
//!   on the 1025th write; losing every race, each ends in `504 Timeout` at
//!   the request's `timeout`, the object kept.

use core::future::Future;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::sync::Mutex;
use std::time::Instant;

use rk_apiserver::ApiPipeline;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, ExpectRev, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest,
};
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call_raw, json_of};
use crate::crd::{CRDS, crd, widget};

const CMS: &str = "/api/v1/namespaces/default/configmaps";
const CM_KEY: &str = "/registry/configmaps/default/hot";
const WIDGETS: &str = "/apis/example.com/v1/namespaces/default/widgets";
const DEPLOYS: &str = "/apis/apps/v1/namespaces/default/deployments";
const DEPLOY_KEY: &str = "/registry/deployments/default/d1";
const MERGE: &str = "application/merge-patch+json";
const JSON: &str = "application/json";
const RIVALS: usize = 40;
/// `PATCH_MAX_ROUNDS` (`pipeline.rs`).
const BACKSTOP: usize = 1024;
/// `requestTimeoutUpperBound` (`endpoints/handlers/rest.go:54`).
const DELETE_BOUND: Duration = Duration::from_secs(34);

/// A `KvStore` that commits a rival write in front of the next `armed`
/// CAS writes (or deletes) of the watched key.
struct RivalStore {
    inner: MvccCacher,
    key: Mutex<Vec<u8>>,
    armed: AtomicUsize,
    rival_writes: AtomicUsize,
    cas_writes: AtomicUsize,
}

impl RivalStore {
    fn new() -> Self {
        Self {
            inner: MvccCacher::new(),
            key: Mutex::new(Vec::new()),
            armed: AtomicUsize::new(0),
            rival_writes: AtomicUsize::new(0),
            cas_writes: AtomicUsize::new(0),
        }
    }

    /// The next `n` CAS writes of `key` lose a race; counters restart.
    fn arm(&self, key: &str, n: usize) {
        *self.key.lock().unwrap() = key.as_bytes().to_vec();
        self.armed.store(n, Ordering::SeqCst);
        self.rival_writes.store(0, Ordering::SeqCst);
        self.cas_writes.store(0, Ordering::SeqCst);
    }

    fn counts(&self) -> (usize, usize) {
        (
            self.rival_writes.load(Ordering::SeqCst),
            self.cas_writes.load(Ordering::SeqCst),
        )
    }

    async fn before_write(&self, key: &[u8], expect: ExpectRev) {
        if !matches!(expect, ExpectRev::Exact(_)) || *self.key.lock().unwrap() != key {
            return;
        }
        self.cas_writes.fetch_add(1, Ordering::SeqCst);
        // One request at a time: a plain load / store is enough.
        let left = self.armed.load(Ordering::SeqCst);
        if left == 0 {
            return;
        }
        if left != usize::MAX {
            self.armed.store(left - 1, Ordering::SeqCst);
        }
        let n = self.rival_writes.fetch_add(1, Ordering::SeqCst);
        let (Some(cur), _) = self.inner.get(key, None).await.unwrap() else {
            panic!("rival: {} is gone", String::from_utf8_lossy(key));
        };
        let value = match serde_json::from_slice::<Value>(&cur.value) {
            Ok(mut v) if v.is_object() && n < RIVALS => {
                v["metadata"]["annotations"][format!("rival-{n}")] = json!("v");
                serde_json::to_vec(&v).unwrap()
            }
            _ => cur.value.to_vec(),
        };
        let out = self
            .inner
            .txn(TxnRequest::update(key.to_vec(), cur.mod_rev, value))
            .await
            .unwrap();
        assert!(
            matches!(out, TxnOutcome::Committed { .. }),
            "rival write lost"
        );
    }
}

impl KvStore for RivalStore {
    type Watch = <MvccCacher as KvStore>::Watch;

    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }

    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }

    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.read_index()
    }

    async fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> Result<(Option<KvEntry>, Revision), StoreError> {
        self.inner.get(key, at).await
    }

    async fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> Result<ListPage, StoreError> {
        self.inner.list_page(prefix, start_after, limit, at).await
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        self.before_write(&req.key, req.expect).await;
        self.inner.txn(req).await
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        let watched = self.key.lock().unwrap().clone();
        if let Some(op) = req.ops.iter().find(|o| *o.key == *watched) {
            self.before_write(&op.key, op.expect).await;
        }
        self.inner.batch_txn(req).await
    }

    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.compact(rev)
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.inner.subscribe(prefix, from_rev)
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.inner
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.inner.watch_list(prefix)
    }
}

type Api = ApiPipeline<RivalStore>;

fn send(api: &Api, method: Method, target: &str, body: &Value, ct: &str) -> (u16, Value) {
    let raw = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap()
    };
    json_of(call_raw(api, method, target, &raw, ct, JSON))
}

// The internal CR key includes the isolated CR storage root. Error
// messages expose the upstream key instead, which no CAS targets.
fn widget_key() -> String {
    format!(
        "{}default/w1",
        rk_crd::storage_prefix("example.com", "widgets")
    )
}

fn cm(v: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "hot", "namespace": "default"},
        "data": {"k": v},
    })
}

fn deployment() -> Value {
    json!({"apiVersion": "apps/v1", "kind": "Deployment",
           "metadata": {"name": "d1", "namespace": "default"},
           "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "d1"}},
                    "template": {"metadata": {"labels": {"app": "d1"}},
                                 "spec": {"containers": [{"name": "c", "image": "busybox"}]}}}})
}

/// A pipeline (with custom resources) holding the `hot` ConfigMap, the
/// `widgets.example.com` CRD with widget `w1`, and Deployment `d1`.
fn setup() -> Api {
    let api = ApiPipeline::new(RivalStore::new()).with_crds();
    for (target, body) in [
        (CMS, cm("seed")),
        (CRDS, crd()),
        (WIDGETS, widget("w1", 1)),
        (DEPLOYS, deployment()),
    ] {
        let (c, o) = send(&api, Method::Post, target, &body, JSON);
        assert_eq!(c, 201, "{target}: {o}");
    }
    api
}

/// Runs `write` with the next `n` CAS writes of `key` losing a race and
/// returns its answer plus `(rival writes, CAS writes)`.
fn raced(
    api: &Api,
    key: &str,
    n: usize,
    write: impl FnOnce(&Api) -> (u16, Value),
) -> ((u16, Value), (usize, usize)) {
    api.store().arm(key, n);
    let out = write(api);
    let counts = api.store().counts();
    api.store().arm("", 0);
    assert_ne!(counts.1, 0, "no CAS intercepted for {key}: {out:?}");
    (out, counts)
}

#[test]
fn put_and_delete_outlast_many_lost_races() {
    let api = setup();
    let target = format!("{CMS}/hot");
    // A ConfigMap allows an unconditional PUT (no resourceVersion).
    let ((c, o), (rivals, cas)) = raced(&api, CM_KEY, RIVALS, |a| {
        send(a, Method::Put, &target, &cm("mine"), JSON)
    });
    assert_eq!(c, 200, "an unconditional PUT must retry: {o}");
    assert_eq!((rivals, cas), (RIVALS, RIVALS + 1), "one CAS per round");
    let (_, got) = send(&api, Method::Get, &target, &Value::Null, "");
    assert_eq!(got["data"]["k"], "mine", "{got}");

    let ((c, o), (rivals, _)) = raced(&api, CM_KEY, RIVALS, |a| {
        send(a, Method::Delete, &target, &Value::Null, "")
    });
    assert_eq!(c, 200, "a DELETE must retry: {o}");
    assert_eq!(rivals, RIVALS);
    let (c, o) = send(&api, Method::Get, &target, &Value::Null, "");
    assert_eq!(c, 404, "deleted: {o}");
}

#[test]
fn custom_resource_and_scale_writes_outlast_many_lost_races() {
    let api = setup();
    let w1 = format!("{WIDGETS}/w1");

    // Merge PATCH: every rival annotation and the patch itself are kept.
    let ((c, o), (rivals, _)) = raced(&api, &widget_key(), RIVALS, |a| {
        let body = json!({"metadata": {"labels": {"mine": "v"}}});
        send(a, Method::Patch, &w1, &body, MERGE)
    });
    assert_eq!(c, 200, "custom resource PATCH: {o}");
    assert_eq!(rivals, RIVALS);
    let (_, got) = send(&api, Method::Get, &w1, &Value::Null, "");
    assert_eq!(got["metadata"]["labels"]["mine"], "v", "{got}");
    for n in 0..RIVALS {
        assert_eq!(
            got["metadata"]["annotations"][format!("rival-{n}")],
            "v",
            "lost rival-{n}: {got}"
        );
    }

    // `/scale` PATCH and an unconditional `/scale` PUT.
    let scale = format!("{w1}/scale");
    let ((c, o), (rivals, _)) = raced(&api, &widget_key(), RIVALS, |a| {
        send(
            a,
            Method::Patch,
            &scale,
            &json!({"spec": {"replicas": 3}}),
            MERGE,
        )
    });
    assert_eq!(
        (c, rivals),
        (200, RIVALS),
        "custom resource /scale PATCH: {o}"
    );
    assert_eq!(o["spec"]["replicas"], 3, "{o}");
    let body = json!({"apiVersion": "autoscaling/v1", "kind": "Scale",
                      "metadata": {"name": "w1", "namespace": "default"},
                      "spec": {"replicas": 4}});
    let ((c, o), (rivals, _)) = raced(&api, &widget_key(), RIVALS, |a| {
        send(a, Method::Put, &scale, &body, JSON)
    });
    assert_eq!(
        (c, rivals),
        (200, RIVALS),
        "custom resource /scale PUT: {o}"
    );
    assert_eq!(o["spec"]["replicas"], 4, "{o}");

    // A built-in `/scale` PATCH.
    let dscale = format!("{DEPLOYS}/d1/scale");
    let ((c, o), (rivals, _)) = raced(&api, DEPLOY_KEY, RIVALS, |a| {
        send(
            a,
            Method::Patch,
            &dscale,
            &json!({"spec": {"replicas": 5}}),
            MERGE,
        )
    });
    assert_eq!((c, rivals), (200, RIVALS), "Deployment /scale PATCH: {o}");
    assert_eq!(o["spec"]["replicas"], 5, "{o}");

    // DELETE of the custom resource.
    let ((c, o), (rivals, _)) = raced(&api, &widget_key(), RIVALS, |a| {
        send(a, Method::Delete, &w1, &Value::Null, "")
    });
    assert_eq!((c, rivals), (200, RIVALS), "custom resource DELETE: {o}");
    let (c, o) = send(&api, Method::Get, &w1, &Value::Null, "");
    assert_eq!(c, 404, "deleted: {o}");
}

#[test]
fn a_lost_race_does_not_relax_an_explicit_resource_version() {
    let api = setup();
    let target = format!("{WIDGETS}/w1");
    let (code, mut body) = send(&api, Method::Get, &target, &Value::Null, "");
    assert_eq!(code, 200);
    body["spec"]["size"] = json!(2);
    let ((code, status), counts) = raced(&api, &widget_key(), RIVALS, |a| {
        send(a, Method::Put, &target, &body, JSON)
    });
    assert_eq!(code, 409, "{status}");
    assert_eq!(counts, (1, 1), "stale PUT must not overwrite the winner");
    let (_, got) = send(&api, Method::Get, &target, &Value::Null, "");
    assert_eq!(got["spec"]["size"], 1);
    assert_eq!(got["metadata"]["annotations"]["rival-0"], "v");
}

#[test]
fn endless_races_end_in_504_at_the_backstop() {
    let api = setup();
    let timeout = |what: &str, (c, o): (u16, Value), cas: usize| {
        assert_timeout(what, &(c, o));
        assert_eq!(
            cas, BACKSTOP,
            "{what}: one CAS per round up to the backstop"
        );
    };
    let target = format!("{CMS}/hot");
    let (out, (_, cas)) = raced(&api, CM_KEY, usize::MAX, |a| {
        send(a, Method::Put, &target, &cm("mine"), JSON)
    });
    timeout("PUT", out, cas);
    let (out, (_, cas)) = raced(&api, &widget_key(), usize::MAX, |a| {
        let body = json!({"metadata": {"labels": {"mine": "v"}}});
        send(a, Method::Patch, &format!("{WIDGETS}/w1"), &body, MERGE)
    });
    timeout("custom resource PATCH", out, cas);
    // Nothing was written by the requests that timed out.
    let (c, got) = send(&api, Method::Get, &target, &Value::Null, "");
    assert_eq!((c, &got["data"]["k"]), (200, &json!("seed")), "{got}");
}

/// Upstream `NewTimeoutError`: `504`, `Timeout`, `details: {}`.
fn assert_timeout(what: &str, (c, o): &(u16, Value)) {
    assert_eq!(*c, 504, "{what}: {o}");
    assert_eq!(o["reason"], "Timeout", "{what}: {o}");
    assert_eq!(
        o["details"],
        json!({}),
        "{what}: upstream NewTimeoutError: {o}"
    );
}

/// R7-03: a DELETE has no round count (upstream retries under the request
/// context only, `etcd3/store.go:389-390,443-458,509-510,606-625`). A
/// `ConfigMap` and a custom resource each lose exactly 1024 races, as many
/// as the PATCH / PUT backstop allows, and the 1025th removal lands well
/// inside the DELETE's deadline. Losing every race, the request's own
/// `timeout=1s` ends each in `504 Timeout` no earlier than that, the object
/// kept.
#[test]
fn delete_retries_until_its_deadline_not_a_round_count() {
    let api = setup();
    let mut cold = cm("cold");
    cold["metadata"]["name"] = json!("cold");
    for (what, target, key, spare) in [
        (
            "ConfigMap",
            format!("{CMS}/hot"),
            CM_KEY.to_owned(),
            (CMS, cold),
        ),
        (
            "Widget",
            format!("{WIDGETS}/w1"),
            widget_key(),
            (WIDGETS, widget("w2", 1)),
        ),
    ] {
        let started = Instant::now();
        let ((c, o), counts) = raced(&api, &key, BACKSTOP, |a| {
            send(a, Method::Delete, &target, &Value::Null, "")
        });
        let took = started.elapsed();
        assert_eq!(c, 200, "{what}: the 1025th removal lands: {o}");
        assert_eq!(
            counts,
            (BACKSTOP, BACKSTOP + 1),
            "{what}: one CAS per round"
        );
        assert!(took < DELETE_BOUND, "{what}: inside the deadline: {took:?}");
        let (c, o) = send(&api, Method::Get, &target, &Value::Null, "");
        assert_eq!(c, 404, "{what}: deleted: {o}");

        // A spare object, whose removal loses every race.
        let (coll, body) = spare;
        let (c, o) = send(&api, Method::Post, coll, &body, JSON);
        assert_eq!(c, 201, "{what} spare: {o}");
        let target = target.replace("/hot", "/cold").replace("/w1", "/w2");
        let key = key.replace("/hot", "/cold").replace("/w1", "/w2");
        let started = Instant::now();
        let (out, _) = raced(&api, &key, usize::MAX, |a| {
            let timed = format!("{target}?timeout=1s");
            send(a, Method::Delete, &timed, &Value::Null, "")
        });
        let took = started.elapsed();
        assert_timeout(what, &out);
        assert!(
            took >= Duration::from_secs(1) && took < DELETE_BOUND,
            "{what}: ends at the request's timeout, not a count: {took:?}"
        );
        let (c, o) = send(&api, Method::Get, &target, &Value::Null, "");
        assert_eq!(c, 200, "{what}: kept: {o}");
    }
}
