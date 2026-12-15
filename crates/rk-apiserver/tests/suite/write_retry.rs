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
//! * RC16FB-02 audit2 R8-02, R8-03, R8-05: the request deadline is set
//!   once, at receipt, as upstream's request context
//!   (`endpoints/filters/request_deadline.go:69-99`), and covers the
//!   collection's list ([`a_collection_whose_list_uses_its_timeout_deletes_nothing`])
//!   and the whole eviction, retries included
//!   ([`an_eviction_keeps_its_request_timeout`]);
//!   a malformed `timeout` is `400` before dispatch
//!   ([`a_malformed_timeout_is_a_bad_request`]). [`RivalStore::slow_once`]
//!   holds one read of storage.

use core::future::Future;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rk_apiserver::ApiPipeline;
use rk_apiserver::RestRequest;
use rk_client_api::Identity;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, ExpectRev, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest,
};
use rk_wire::Method;
use serde_json::{Value, json};
use tokio::sync::Notify;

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
    /// `(key prefix, delay)` of the next read to hold.
    slow: Mutex<Option<(Vec<u8>, Duration)>>,
    /// Becomes [`Self::slow`] once a rival write lands.
    slow_after_race: Mutex<Option<(Vec<u8>, Duration)>>,
    /// `(key prefix, release)` of the next read to hold until released.
    gate: Mutex<Option<(Vec<u8>, Arc<Notify>)>>,
    /// Becomes [`Self::gate`] once its trigger committed.
    gate_after: Mutex<Option<GateAfter>>,
    /// Reads held by a gate so far.
    held: AtomicUsize,
}

/// A read gate armed by a commit ([`RivalStore::gate_after_race`],
/// [`RivalStore::gate_after_write`]).
struct GateAfter {
    /// The write that arms it (`None`: the next rival write).
    write: Option<Vec<u8>>,
    read: Vec<u8>,
    release: Arc<Notify>,
}

impl RivalStore {
    fn new() -> Self {
        Self {
            inner: MvccCacher::new(),
            key: Mutex::new(Vec::new()),
            armed: AtomicUsize::new(0),
            rival_writes: AtomicUsize::new(0),
            cas_writes: AtomicUsize::new(0),
            slow: Mutex::new(None),
            slow_after_race: Mutex::new(None),
            gate: Mutex::new(None),
            gate_after: Mutex::new(None),
            held: AtomicUsize::new(0),
        }
    }

    /// The next `get` / `list_page` of `read` after the next rival write
    /// waits until released (an asynchronous storage stall).
    fn gate_after_race(&self, read: &str) -> Arc<Notify> {
        self.arm_gate(None, read)
    }

    /// The next `get` / `list_page` of `read` after a commit writing
    /// `write` waits until released.
    fn gate_after_write(&self, write: &str, read: &str) -> Arc<Notify> {
        self.arm_gate(Some(write.as_bytes().to_vec()), read)
    }

    fn arm_gate(&self, write: Option<Vec<u8>>, read: &str) -> Arc<Notify> {
        let release = Arc::new(Notify::new());
        *self.gate_after.lock().unwrap() = Some(GateAfter {
            write,
            read: read.as_bytes().to_vec(),
            release: Arc::clone(&release),
        });
        self.held.store(0, Ordering::SeqCst);
        release
    }

    /// Installs the armed gate when `wrote` (`None`: a rival write)
    /// triggers it.
    fn trigger_gate(&self, wrote: Option<&[u8]>) {
        let mut armed = self.gate_after.lock().unwrap();
        let hit = armed.as_ref().is_some_and(|g| match (&g.write, wrote) {
            (None, None) => true,
            (Some(w), Some(k)) => k == w.as_slice(),
            _ => false,
        });
        if let Some(g) = armed.take_if(|_| hit) {
            *self.gate.lock().unwrap() = Some((g.read, g.release));
        }
    }

    async fn maybe_gate(&self, key: &[u8]) {
        let release = {
            let mut gate = self.gate.lock().unwrap();
            match gate.as_ref() {
                Some((p, _)) if key.starts_with(p) => gate.take().map(|(_, r)| r),
                _ => None,
            }
        };
        if let Some(release) = release {
            self.held.fetch_add(1, Ordering::SeqCst);
            release.notified().await;
        }
    }

    /// The next `get` of a key, or `list_page` of a prefix, starting with
    /// `prefix` blocks for `delay` first (a storage read that eats the
    /// request's budget; the sync tests poll without a timer).
    fn slow_once(&self, prefix: &str, delay: Duration) {
        *self.slow.lock().unwrap() = Some((prefix.as_bytes().to_vec(), delay));
    }

    /// [`Self::slow_once`], armed by the next rival write: the read that
    /// follows a lost race is held.
    fn slow_after_race(&self, prefix: &str, delay: Duration) {
        *self.slow_after_race.lock().unwrap() = Some((prefix.as_bytes().to_vec(), delay));
    }

    fn maybe_slow(&self, key: &[u8]) {
        let mut slow = self.slow.lock().unwrap();
        let delay = match slow.as_ref() {
            Some((p, d)) if key.starts_with(p) => *d,
            _ => return,
        };
        *slow = None;
        drop(slow);
        std::thread::sleep(delay);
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
        if let Some(next) = self.slow_after_race.lock().unwrap().take() {
            *self.slow.lock().unwrap() = Some(next);
        }
        self.trigger_gate(None);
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
        self.maybe_slow(key);
        self.maybe_gate(key).await;
        self.inner.get(key, at).await
    }

    async fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> Result<ListPage, StoreError> {
        self.maybe_slow(prefix);
        self.maybe_gate(prefix).await;
        self.inner.list_page(prefix, start_after, limit, at).await
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        self.before_write(&req.key, req.expect).await;
        let key = req.key.clone();
        let out = self.inner.txn(req).await;
        if matches!(out, Ok(TxnOutcome::Committed { .. })) {
            self.trigger_gate(Some(&key));
        }
        out
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        let watched = self.key.lock().unwrap().clone();
        if let Some(op) = req.ops.iter().find(|o| *o.key == *watched) {
            self.before_write(&op.key, op.expect).await;
        }
        let keys: Vec<_> = req.ops.iter().map(|o| o.key.clone()).collect();
        let out = self.inner.batch_txn(req).await;
        if out.is_ok() {
            for k in &keys {
                self.trigger_gate(Some(k));
            }
        }
        out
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

/// How long a held read takes: past the `timeout=1s` budget.
const HELD: Duration = Duration::from_millis(1500);

/// R8-02: the deadline is anchored at receipt, so a collection DELETE
/// whose list takes longer than its `timeout` answers `504` without
/// removing anything (upstream `handlers/delete.go:224-227,328-330` lists
/// and deletes under the one request context). A Widget collection with
/// one item, and a ConfigMap collection whose selector matches nothing.
#[test]
fn a_collection_whose_list_uses_its_timeout_deletes_nothing() {
    let api = setup();
    let widgets = rk_crd::storage_prefix("example.com", "widgets");
    for (what, prefix, target, kept) in [
        (
            "Widget",
            widgets.as_str(),
            format!("{WIDGETS}?timeout=1s"),
            format!("{WIDGETS}/w1"),
        ),
        (
            "ConfigMap (empty)",
            "/registry/configmaps/",
            format!("{CMS}?timeout=1s&labelSelector=none%3Dx"),
            format!("{CMS}/hot"),
        ),
    ] {
        api.store().slow_once(prefix, HELD);
        let out = send(&api, Method::Delete, &target, &Value::Null, "");
        assert!(
            api.store().slow.lock().unwrap().is_none(),
            "{what}: the list was held"
        );
        assert_timeout(what, &out);
        let (c, o) = send(&api, Method::Get, &kept, &Value::Null, "");
        assert_eq!(c, 200, "{what}: kept: {o}");
    }
}

fn eviction(name: &str) -> Value {
    json!({"apiVersion": "policy/v1", "kind": "Eviction",
           "metadata": {"name": name, "namespace": "default"},
           "deleteOptions": {"gracePeriodSeconds": 0}})
}

/// R8-03: an eviction runs under its own request deadline, its `timeout`
/// included (upstream `handlers/create.go:77-80,194-219` bounds the parent
/// CREATE, and `pod/storage/eviction.go:167-192,302,318-371` uses that
/// context for the Pod read, the condition write and the internal delete).
/// A Pod read that eats the second answers `504` with the Pod unchanged.
/// So does a retried eviction: its first attempt loses a race on the
/// condition write (a `409` the eviction re-evaluates), and the retry's Pod
/// read eats the rest; the retry gets no fresh budget.
#[test]
fn an_eviction_keeps_its_request_timeout() {
    let api = setup();
    let pod = json!({"apiVersion": "v1", "kind": "Pod",
                     "metadata": {"name": "p", "namespace": "default"},
                     "spec": {"containers": [{"name": "c", "image": "busybox"}]}});
    let pods = "/api/v1/namespaces/default/pods";
    let (c, o) = send(&api, Method::Post, pods, &pod, JSON);
    assert_eq!(c, 201, "{o}");
    let before = o["metadata"]["resourceVersion"].clone();
    let target = format!("{pods}/p");
    let evict = format!("{target}/eviction?timeout=1s");
    let key = "/registry/pods/default/p";
    let untouched = |what: &str| {
        let (c, got) = send(&api, Method::Get, &target, &Value::Null, "");
        assert_eq!(c, 200, "{what}: kept: {got}");
        assert!(
            got["metadata"]["deletionTimestamp"].is_null(),
            "{what}: {got}"
        );
        assert!(
            got["status"]["conditions"].is_null(),
            "{what}: no DisruptionTarget written: {got}"
        );
        got
    };

    api.store().slow_once(key, HELD);
    let out = send(&api, Method::Post, &evict, &eviction("p"), JSON);
    assert!(
        api.store().slow.lock().unwrap().is_none(),
        "the Pod read was held"
    );
    assert_timeout("held read", &out);
    let got = untouched("held read");
    assert_eq!(
        got["metadata"]["resourceVersion"], before,
        "unchanged: {got}"
    );

    api.store().slow_after_race(key, HELD);
    let (out, (rivals, _)) = raced(&api, key, 1, |a| {
        send(a, Method::Post, &evict, &eviction("p"), JSON)
    });
    assert_eq!(rivals, 1, "the first attempt lost a race: {out:?}");
    assert!(
        api.store().slow.lock().unwrap().is_none(),
        "the retry's read was held: {out:?}"
    );
    assert_timeout("retried eviction", &out);
    untouched("retried eviction");
}

/// R8-05: a nonempty `timeout` that is not a Go duration is `400` before
/// dispatch, whatever the verb (`filters/request_deadline.go:69-79`).
#[test]
fn a_malformed_timeout_is_a_bad_request() {
    let api = setup();
    let target = format!("{CMS}/hot?timeout=x");
    for method in [Method::Get, Method::Delete] {
        let (c, o) = send(&api, method, &target, &Value::Null, "");
        assert_eq!(c, 400, "{method:?}: {o}");
        assert_eq!(o["reason"], "BadRequest", "{method:?}: {o}");
        assert_eq!(
            o["message"],
            "invalid timeout specified in the request URL - time: invalid duration \"x\"",
            "{method:?}"
        );
    }
    let (c, o) = send(&api, Method::Get, &format!("{CMS}/hot"), &Value::Null, "");
    assert_eq!(c, 200, "kept: {o}");
}

/// One request as `system:admin`, awaited on the test's runtime (the
/// request deadline then runs on a real timer).
async fn send_async(api: &Api, method: Method, target: &str, body: &Value) -> (u16, Value) {
    let raw = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap()
    };
    let id = Identity::new("system:admin").with_group("system:masters");
    let reply = api
        .handle(&RestRequest {
            method,
            target,
            accept: JSON,
            content_type: JSON,
            body: &raw,
            identity: &id,
            user_agent: "",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        })
        .await;
    json_of(reply)
}

/// How long a gate stays closed: well past a `timeout=100ms` deadline.
const GATED: Duration = Duration::from_secs(1);

/// `send_async`, answered within `within` or reported as still pending.
async fn answered_within(
    api: &Api,
    method: Method,
    target: &str,
    body: &Value,
    within: Duration,
) -> ((u16, Value), Duration) {
    let started = Instant::now();
    let out = tokio::time::timeout(within, send_async(api, method, target, body))
        .await
        .unwrap_or_else(|_| panic!("{method:?} {target}: still pending after {within:?}"));
    (out, started.elapsed())
}

/// R9-03: a write that settled — an eviction's condition write that lost
/// its race — leaves nothing in flight, so the retry stalled on its Pod
/// read is answered `504` AT the deadline (upstream
/// `server/filters/timeout.go:96-147`, `finisher.go:124-146`), and it
/// changes nothing once the read is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_stalled_after_a_lost_race_answers_at_the_deadline() {
    let api = ApiPipeline::new(RivalStore::new());
    let pods = "/api/v1/namespaces/default/pods";
    let pod = json!({"apiVersion": "v1", "kind": "Pod",
                     "metadata": {"name": "p", "namespace": "default"},
                     "spec": {"containers": [{"name": "c", "image": "busybox"}]}});
    let (c, o) = send_async(&api, Method::Post, pods, &pod).await;
    assert_eq!(c, 201, "{o}");
    let key = "/registry/pods/default/p";
    let release = api.store().gate_after_race(key);
    api.store().arm(key, 1);
    let evict = format!("{pods}/p/eviction?timeout=100ms");
    let ((c, o), took) = answered_within(
        &api,
        Method::Post,
        &evict,
        &eviction("p"),
        Duration::from_millis(500),
    )
    .await;
    let (rivals, _) = api.store().counts();
    api.store().arm("", 0);
    assert_eq!(rivals, 1, "the condition write lost a race: {o}");
    assert_eq!(
        api.store().held.load(Ordering::SeqCst),
        1,
        "the retry's read was held"
    );
    assert_eq!((c, o["reason"].as_str()), (504, Some("Timeout")), "{o}");
    assert!(took < Duration::from_millis(500), "{took:?}");
    let (_, before) = send_async(&api, Method::Get, &format!("{pods}/p"), &Value::Null).await;
    tokio::time::sleep(GATED).await;
    release.notify_one();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (c, after) = send_async(&api, Method::Get, &format!("{pods}/p"), &Value::Null).await;
    assert_eq!(c, 200, "{after}");
    assert_eq!(
        after["metadata"]["resourceVersion"], before["metadata"]["resourceVersion"],
        "no change after the release: {after}"
    );
    assert!(after["status"]["conditions"].is_null(), "{after}");
}

/// R9-03: a collection DELETE whose second item's read stalls after the
/// first item's deletion settled answers `504` at the deadline; the second
/// item stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_collection_stalled_on_its_second_item_answers_at_the_deadline() {
    let api = ApiPipeline::new(RivalStore::new());
    for name in ["a", "b"] {
        let body = json!({"apiVersion": "v1", "kind": "ConfigMap",
                          "metadata": {"name": name, "namespace": "default",
                                       "labels": {"sel": "x"}}});
        let (c, o) = send_async(&api, Method::Post, CMS, &body).await;
        assert_eq!(c, 201, "{o}");
    }
    let release = api.store().gate_after_write(
        "/registry/configmaps/default/a",
        "/registry/configmaps/default/b",
    );
    let target = format!("{CMS}?timeout=100ms&labelSelector=sel%3Dx");
    let ((c, o), took) = answered_within(
        &api,
        Method::Delete,
        &target,
        &Value::Null,
        Duration::from_millis(500),
    )
    .await;
    assert_eq!(
        api.store().held.load(Ordering::SeqCst),
        1,
        "item b's read was held"
    );
    assert_eq!((c, o["reason"].as_str()), (504, Some("Timeout")), "{o}");
    assert!(took < Duration::from_millis(500), "{took:?}");
    tokio::time::sleep(GATED).await;
    release.notify_one();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (c, o) = send_async(&api, Method::Get, &format!("{CMS}/a"), &Value::Null).await;
    assert_eq!(c, 404, "the first item was deleted: {o}");
    let (c, o) = send_async(&api, Method::Get, &format!("{CMS}/b"), &Value::Null).await;
    assert_eq!(c, 200, "the second item stays: {o}");
}

/// R9-07: a refused `timeout` keeps Go's own `time.ParseDuration`
/// diagnostic: `missing unit`, `unknown unit`, `invalid duration`.
#[test]
fn a_malformed_timeout_keeps_gos_diagnostic() {
    let api = setup();
    let p = "invalid timeout specified in the request URL - time: ";
    for (raw, want) in [
        ("1", r#"missing unit in duration "1""#),
        ("1xyz", r#"unknown unit "xyz" in duration "1xyz""#),
        ("x", r#"invalid duration "x""#),
    ] {
        let target = format!("{CMS}/hot?timeout={raw}");
        let (c, o) = send(&api, Method::Get, &target, &Value::Null, "");
        assert_eq!(c, 400, "{raw}: {o}");
        assert_eq!(o["message"], format!("{p}{want}"), "{raw}");
    }
}
