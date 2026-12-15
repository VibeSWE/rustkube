//! F-297: a PATCH without a resourceVersion precondition retries lost
//! write races the way upstream `GuaranteedUpdate` does: each round
//! re-reads the LATEST object and re-applies the patch to it, so neither
//! this patch nor any concurrent writer's change is lost, and the retry is
//! bounded by the request deadline, not by a small round count.
//!
//! [`RivalStore`] makes the races deterministic: right before the
//! patch's compare-and-swap write it lets a rival writer commit through a
//! second pipeline on the same store, so that CAS loses. Before the fix
//! the 17th lost race answered `409 the object has been modified`.
//!
//! * [`unpinned_patches_outlast_many_lost_races`] — merge, strategic
//!   merge, JSON patch and server-side apply each lose 40 races, then land;
//!   every rival write and the patch itself are in the stored object.
//! * [`a_pinned_patch_keeps_its_409_after_a_lost_race`] — a patch carrying
//!   `metadata.resourceVersion` (merge patch and apply) is never re-applied
//!   to a newer object: one lost race gives `409`, and only the rival's
//!   write is stored.
//! * [`a_patch_never_lands_on_a_replacement_object`] — when the rival
//!   deletes and re-creates the object, a patch naming the old
//!   `metadata.uid` fails on the replacement instead of being applied to
//!   it.

use core::future::Future;
use core::sync::atomic::{AtomicUsize, Ordering};
use std::collections::BTreeMap;

use rk_apiserver::ApiPipeline;
use rk_apiserver::rest::{RestReply, RestRequest};
use rk_client_api::Identity;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, ExpectRev, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest,
};
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call_raw, json_of};

const CMS: &str = "/api/v1/namespaces/f297/configmaps";
const KEY: &[u8] = b"/registry/configmaps/f297/hot";
const MERGE: &str = "application/merge-patch+json";
const STRATEGIC: &str = "application/strategic-merge-patch+json";
const JSON_PATCH: &str = "application/json-patch+json";
const APPLY: &str = "application/apply-patch+yaml";

/// What the rival writer does before each intercepted CAS write.
#[derive(Clone, Copy)]
enum Rival {
    /// Merge-patches a fresh `rival-<n>` label and data key.
    AddKey,
    /// Deletes the object and creates a new one under the same name.
    Replace,
}

/// A `KvStore` that lets a rival writer win the race in front of the
/// first `rivals` CAS writes to [`KEY`].
struct RivalStore {
    inner: MvccCacher,
    /// A second pipeline over the same (shared-state) store: its writes
    /// are real API writes and are never intercepted.
    rival: ApiPipeline<MvccCacher>,
    mode: Rival,
    rivals_left: AtomicUsize,
    rival_writes: AtomicUsize,
    cas_writes: AtomicUsize,
}

impl RivalStore {
    fn new(mode: Rival, rivals: usize) -> Self {
        let inner = MvccCacher::new();
        Self {
            rival: ApiPipeline::new(inner.clone()),
            inner,
            mode,
            rivals_left: AtomicUsize::new(rivals),
            rival_writes: AtomicUsize::new(0),
            cas_writes: AtomicUsize::new(0),
        }
    }

    async fn before_write(&self, key: &[u8], expect: ExpectRev) {
        if key != KEY || !matches!(expect, ExpectRev::Exact(_)) {
            return;
        }
        self.cas_writes.fetch_add(1, Ordering::SeqCst);
        // One request at a time (the suite drives the pipeline on one
        // thread): a plain load / store is enough.
        let left = self.rivals_left.load(Ordering::SeqCst);
        if left == 0 {
            return;
        }
        self.rivals_left.store(left - 1, Ordering::SeqCst);
        let n = self.rival_writes.fetch_add(1, Ordering::SeqCst);
        match self.mode {
            Rival::AddKey => {
                let k = format!("rival-{n}");
                let body = json!({"metadata": {"labels": {&k: "v"}}, "data": {&k: "v"}});
                let (c, o) = self
                    .send(Method::Patch, &format!("{CMS}/hot"), &body, MERGE)
                    .await;
                assert_eq!(c, 200, "rival patch: {o}");
            }
            Rival::Replace => {
                let (c, o) = self
                    .send(Method::Delete, &format!("{CMS}/hot"), &Value::Null, "")
                    .await;
                assert_eq!(c, 200, "rival delete: {o}");
                let body = cm(&[("replacement", "v")]);
                let (c, o) = self
                    .send(Method::Post, CMS, &body, "application/json")
                    .await;
                assert_eq!(c, 201, "rival create: {o}");
            }
        }
    }

    async fn send(&self, method: Method, target: &str, body: &Value, ct: &str) -> (u16, Value) {
        let raw = if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(body).unwrap()
        };
        let id = Identity::new("system:admin").with_group("system:masters");
        let reply: RestReply = Box::pin(self.rival.handle(&RestRequest {
            method,
            target,
            accept: "application/json",
            content_type: ct,
            body: &raw,
            identity: &id,
            user_agent: "rival",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        }))
        .await;
        json_of(reply)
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
        if let Some(first) = req.ops.first() {
            self.before_write(&first.key, first.expect).await;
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

/// A `hot` ConfigMap carrying `kv` as both labels and data.
fn cm(kv: &[(&str, &str)]) -> Value {
    let m: serde_json::Map<String, Value> = kv
        .iter()
        .map(|(k, v)| ((*k).to_owned(), Value::from(*v)))
        .collect();
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "hot", "namespace": "f297", "labels": m},
        "data": m,
    })
}

fn send(api: &Api, method: Method, target: &str, body: &Value, ct: &str) -> (u16, Value) {
    let raw = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap()
    };
    json_of(call_raw(api, method, target, &raw, ct, "application/json"))
}

/// A pipeline whose `hot` ConfigMap exists; the next `rivals` CAS writes
/// to it lose a race against a rival writer.
fn setup(mode: Rival, rivals: usize) -> (Api, Value) {
    let api = ApiPipeline::new(RivalStore::new(mode, rivals));
    let (c, o) = send(
        &api,
        Method::Post,
        CMS,
        &cm(&[("seed", "v")]),
        "application/json",
    );
    assert_eq!(c, 201, "{o}");
    assert_eq!(api.store().cas_writes.load(Ordering::SeqCst), 0);
    (api, o)
}

fn stored(api: &Api) -> Value {
    let (c, o) = send(api, Method::Get, &format!("{CMS}/hot"), &Value::Null, "");
    assert_eq!(c, 200, "{o}");
    o
}

fn strs(v: &Value) -> BTreeMap<String, String> {
    let Some(m) = v.as_object() else {
        return BTreeMap::new();
    };
    m.iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
        .collect()
}

/// `(content type, target, body)` of a patch adding `mine` to labels and data.
fn mine_patch(ct: &'static str) -> (&'static str, String, Value) {
    let target = format!("{CMS}/hot");
    match ct {
        JSON_PATCH => (
            ct,
            target,
            json!([
                {"op": "add", "path": "/metadata/labels/mine", "value": "v"},
                {"op": "add", "path": "/data/mine", "value": "v"},
            ]),
        ),
        APPLY => (
            ct,
            format!("{target}?fieldManager=f297"),
            cm(&[("mine", "v")]),
        ),
        _ => (
            ct,
            target,
            json!({"metadata": {"labels": {"mine": "v"}}, "data": {"mine": "v"}}),
        ),
    }
}

#[test]
fn unpinned_patches_outlast_many_lost_races() {
    const RIVALS: usize = 40;
    for ct in [MERGE, STRATEGIC, JSON_PATCH, APPLY] {
        let (api, _) = setup(Rival::AddKey, RIVALS);
        let (ct, target, body) = mine_patch(ct);
        let (c, o) = send(&api, Method::Patch, &target, &body, ct);
        assert_eq!(
            c, 200,
            "{ct}: a patch without a precondition must retry: {o}"
        );
        let store = api.store();
        assert_eq!(store.rival_writes.load(Ordering::SeqCst), RIVALS, "{ct}");
        assert_eq!(
            store.cas_writes.load(Ordering::SeqCst),
            RIVALS + 1,
            "{ct}: one CAS per round, the last one wins"
        );
        let o = stored(&api);
        let (labels, data) = (strs(&o["metadata"]["labels"]), strs(&o["data"]));
        let mut want: Vec<String> = (0..RIVALS).map(|n| format!("rival-{n}")).collect();
        want.push("mine".to_owned());
        want.push("seed".to_owned());
        for k in &want {
            assert_eq!(
                labels.get(k).map(String::as_str),
                Some("v"),
                "{ct}: lost label {k}: {o}"
            );
            assert_eq!(
                data.get(k).map(String::as_str),
                Some("v"),
                "{ct}: lost data {k}: {o}"
            );
        }
        assert_eq!(labels.len(), want.len(), "{ct}: {o}");
    }
}

#[test]
fn a_pinned_patch_keeps_its_409_after_a_lost_race() {
    for ct in [MERGE, APPLY] {
        let (api, created) = setup(Rival::AddKey, 1);
        let rv = created["metadata"]["resourceVersion"].clone();
        let (ct, target, mut body) = mine_patch(ct);
        body["metadata"]["resourceVersion"] = rv;
        let (c, o) = send(&api, Method::Patch, &target, &body, ct);
        assert_eq!(c, 409, "{ct}: a pinned patch must not be re-applied: {o}");
        assert_eq!(o["reason"], "Conflict", "{ct}: {o}");
        assert_eq!(api.store().cas_writes.load(Ordering::SeqCst), 1, "{ct}");
        let o = stored(&api);
        let labels = strs(&o["metadata"]["labels"]);
        assert_eq!(
            labels.get("rival-0").map(String::as_str),
            Some("v"),
            "{ct}: {o}"
        );
        assert!(
            !labels.contains_key("mine"),
            "{ct}: pinned patch landed: {o}"
        );
    }
}

#[test]
fn a_patch_never_lands_on_a_replacement_object() {
    let (api, created) = setup(Rival::Replace, 1);
    let uid = created["metadata"]["uid"].clone();
    let (ct, target, mut body) = mine_patch(MERGE);
    body["metadata"]["uid"] = uid.clone();
    let (c, o) = send(&api, Method::Patch, &target, &body, ct);
    assert_ne!(
        c, 200,
        "a uid-carrying patch was applied to the replacement: {o}"
    );
    assert!(c == 409 || c == 422, "{o}");
    let o = stored(&api);
    assert_ne!(
        o["metadata"]["uid"], uid,
        "the rival replaced the object: {o}"
    );
    let labels = strs(&o["metadata"]["labels"]);
    assert_eq!(
        labels.get("replacement").map(String::as_str),
        Some("v"),
        "{o}"
    );
    assert!(
        !labels.contains_key("mine"),
        "patch landed on the replacement: {o}"
    );
}
