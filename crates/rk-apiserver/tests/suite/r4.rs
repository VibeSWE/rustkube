//! Regression tests for the R4 review findings (one section per finding;
//! the HTTP-only `Impersonate-*` UTF-8 check lives in `http.rs` and the
//! non-tokio `LoopbackWatch` deadline race in `src/loopback.rs`).
//!
//! Races and storage faults are made deterministic with [`FaultStore`]: an
//! `MvccCacher` wrapper that runs queued "concurrent writer" hooks right
//! after range reads of a chosen prefix (or point reads of a chosen key),
//! can cap the page size of a prefix, and injects one-shot `txn` /
//! `batch_txn` faults (`UncertainWrite` with or without the commit, a write
//! that never completes, or a write that is queued and applied later — a
//! Raft proposal outliving its cancelled caller) on writes touching a key
//! under a prefix. Batches are forwarded whole, so every per-op
//! `BatchOp::expect` precondition is honored by the inner store (also when
//! a queued batch is applied late).

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Waker};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use rk_apiserver::alloc::{NODE_PORT_RESERVATIONS, SERVICE_IP_RESERVATIONS, owner_token};
use rk_apiserver::rest::{RestReply, RestRequest};
use rk_apiserver::{ApiPipeline, Authorizer, AuthzAttributes, Decision, registry};
use rk_client_api::Identity;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest,
};
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, json_of};

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

type Hook = Box<dyn FnOnce() + Send>;

/// One-shot `txn` / `batch_txn` fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The write commits, then the caller sees `UncertainWrite`.
    CommitThenUncertain,
    /// The write does not commit; the caller sees `UncertainWrite`.
    UncertainNoCommit,
    /// The write never completes (the request future is then dropped).
    Hang,
    /// The write is queued (never completes for the caller) and applied
    /// later by [`FaultStore::apply_queued`].
    Queue,
}

#[derive(Clone, Default)]
pub(crate) struct FaultStore {
    pub(crate) inner: MvccCacher,
    hooks: Arc<Mutex<VecDeque<(String, Hook)>>>,
    page_cap: Arc<Mutex<Option<(String, usize)>>>,
    fault: Arc<Mutex<Option<(String, Fault)>>>,
    queued: Arc<Mutex<VecDeque<Queued>>>,
}

/// A write parked by [`Fault::Queue`].
#[derive(Debug)]
enum Queued {
    Txn(TxnRequest),
    Batch(BatchTxnRequest),
}

impl FaultStore {
    /// Queues `f` to run right after the next `list_page` of `prefix` (or
    /// `get` of exactly that key); hooks fire in FIFO order, one per
    /// matching read.
    pub(crate) fn hook(&self, prefix: String, f: impl FnOnce() + Send + 'static) {
        self.hooks.lock().unwrap().push_back((prefix, Box::new(f)));
    }

    pub(crate) fn hooks_left(&self) -> usize {
        self.hooks.lock().unwrap().len()
    }

    fn fire(&self, key: &[u8], allow_prefix: bool) {
        let hook = {
            let mut g = self.hooks.lock().unwrap();
            if g.front().is_some_and(|(p, _)| {
                p.as_bytes() == key
                    || (allow_prefix && p.ends_with('/') && key.starts_with(p.as_bytes()))
            }) {
                g.pop_front()
            } else {
                None
            }
        };
        if let Some((_, f)) = hook {
            f();
        }
    }

    fn cap_pages(&self, prefix: String, n: usize) {
        *self.page_cap.lock().unwrap() = Some((prefix, n));
    }

    pub(crate) fn inject(&self, prefix: String, f: Fault) {
        *self.fault.lock().unwrap() = Some((prefix, f));
    }

    /// Applies the oldest queued write (see [`Fault::Queue`]): its commit
    /// revision, or `Err(Conflict)` when a precondition no longer holds.
    pub(crate) fn apply_queued(&self) -> Result<Revision, StoreError> {
        let q = self
            .queued
            .lock()
            .unwrap()
            .pop_front()
            .expect("a queued write");
        match q {
            Queued::Txn(req) => match block_on(self.inner.txn(req))? {
                TxnOutcome::Committed { rev, .. } => Ok(rev),
                TxnOutcome::Conflict { current, .. } => Err(StoreError::Conflict {
                    current: current.map(|e| e.mod_rev),
                }),
            },
            Queued::Batch(req) => block_on(self.inner.batch_txn(req)).map(|r| r.rev),
        }
    }

    pub(crate) fn queued(&self) -> usize {
        self.queued.lock().unwrap().len()
    }

    /// Takes the armed fault when any of `keys` is under its prefix.
    fn take_fault<'k>(&self, mut keys: impl Iterator<Item = &'k [u8]>) -> Option<Fault> {
        let mut g = self.fault.lock().unwrap();
        let prefix = g.as_ref()?.0.clone();
        if keys.any(|k| k.starts_with(prefix.as_bytes())) {
            g.take().map(|(_, f)| f)
        } else {
            None
        }
    }
}

impl KvStore for FaultStore {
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
        let out = self.inner.get(key, at).await;
        self.fire(key, true);
        out
    }

    async fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> Result<ListPage, StoreError> {
        let cap = self
            .page_cap
            .lock()
            .unwrap()
            .as_ref()
            .filter(|(p, _)| p.as_bytes() == prefix)
            .map(|(_, n)| *n);
        let limit = match (cap, limit) {
            (Some(c), 0) => c,
            (Some(c), l) => l.min(c),
            (None, l) => l,
        };
        let page = self.inner.list_page(prefix, start_after, limit, at).await;
        self.fire(prefix, false);
        page
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        match self.take_fault(core::iter::once(req.key.as_ref())) {
            None => self.inner.txn(req).await,
            Some(Fault::UncertainNoCommit) => Err(StoreError::UncertainWrite),
            Some(Fault::CommitThenUncertain) => {
                let out = self.inner.txn(req).await;
                assert!(matches!(out, Ok(TxnOutcome::Committed { .. })), "{out:?}");
                Err(StoreError::UncertainWrite)
            }
            Some(Fault::Hang) => core::future::pending().await,
            Some(Fault::Queue) => {
                self.queued.lock().unwrap().push_back(Queued::Txn(req));
                core::future::pending().await
            }
        }
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        match self.take_fault(req.ops.iter().map(|o| o.key.as_ref())) {
            None => self.inner.batch_txn(req).await,
            Some(Fault::UncertainNoCommit) => Err(StoreError::UncertainWrite),
            Some(Fault::CommitThenUncertain) => {
                let out = self.inner.batch_txn(req).await;
                assert!(matches!(out, Ok(ref r) if r.mutated), "{out:?}");
                Err(StoreError::UncertainWrite)
            }
            Some(Fault::Hang) => core::future::pending().await,
            Some(Fault::Queue) => {
                self.queued.lock().unwrap().push_back(Queued::Batch(req));
                core::future::pending().await
            }
        }
    }

    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.compact(rev)
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.inner.subscribe(prefix, from_rev)
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.inner.watch_list(prefix)
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.inner
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
    }
}

pub(crate) fn req<S: KvStore>(a: &ApiPipeline<S>, m: Method, p: &str, body: Value) -> (u16, Value)
where
    S::Watch: 'static,
{
    json_of(call(a, m, p, &body))
}

pub(crate) fn msg(o: &Value) -> String {
    o["message"].as_str().unwrap_or_default().to_owned()
}

/// Polls one REST request exactly once (it must park on a hung store
/// write) and drops it: a cancelled request future.
pub(crate) fn poll_once_then_drop<S: KvStore>(
    a: &ApiPipeline<S>,
    m: Method,
    target: &str,
    body: &Value,
) where
    S::Watch: 'static,
{
    let raw = serde_json::to_vec(body).unwrap();
    let id = Identity::new("system:admin").with_group("system:masters");
    let r = RestRequest {
        method: m,
        target,
        accept: "application/json",
        content_type: "application/json",
        body: &raw,
        identity: &id,
        user_agent: "",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    };
    let fut = pin!(a.handle(&r));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(fut.poll(&mut cx).is_pending(), "{target}");
}

pub(crate) const PODS: &str = "/api/v1/namespaces/ns/pods";
pub(crate) const PDBS: &str = "/apis/policy/v1/namespaces/ns/poddisruptionbudgets";
pub(crate) const SVCS: &str = "/api/v1/namespaces/ns/services";
const CMS: &str = "/api/v1/namespaces/ns/configmaps";

pub(crate) fn svc(name: &str, ty: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": name},
           "spec": {"type": ty, "selector": {"app": "x"}, "ports": [{"port": 80}]}})
}

pub(crate) fn owner_of<S: KvStore>(a: &ApiPipeline<S>, key: &str) -> Option<String> {
    block_on(a.store().get(key.as_bytes(), None))
        .unwrap()
        .0
        .map(|e| String::from_utf8(e.value.to_vec()).unwrap())
}

pub(crate) fn reserved<S: KvStore>(a: &ApiPipeline<S>, key: &str) -> bool {
    owner_of(a, key).is_some()
}

pub(crate) fn ip_key(ip: &str) -> String {
    format!("{SERVICE_IP_RESERVATIONS}{ip}")
}

pub(crate) fn port_key(p: &Value) -> String {
    format!("{NODE_PORT_RESERVATIONS}{p}")
}

/// Every reservation key currently in storage.
pub(crate) fn all_reservations<S: KvStore>(a: &ApiPipeline<S>) -> Vec<String> {
    let mut out = Vec::new();
    for prefix in [SERVICE_IP_RESERVATIONS, NODE_PORT_RESERVATIONS] {
        let page = block_on(a.store().list_page(prefix.as_bytes(), None, 0, None)).unwrap();
        out.extend(
            page.entries
                .iter()
                .map(|e| String::from_utf8(e.key.to_vec()).unwrap()),
        );
    }
    out
}

/// The reservation keys a stored Service JSON holds.
pub(crate) fn keys_of(s: &Value) -> Vec<String> {
    let mut out = vec![ip_key(s["spec"]["clusterIP"].as_str().unwrap())];
    for p in s["spec"]["ports"].as_array().unwrap() {
        if p["nodePort"].as_i64().unwrap_or(0) > 0 {
            out.push(port_key(&p["nodePort"]));
        }
    }
    if s["spec"]["healthCheckNodePort"].as_i64().unwrap_or(0) > 0 {
        out.push(port_key(&s["spec"]["healthCheckNodePort"]));
    }
    out
}

pub(crate) fn lb_local(name: &str) -> Value {
    let mut s = svc(name, "LoadBalancer");
    s["spec"]["externalTrafficPolicy"] = json!("Local");
    s
}

// ---------------------------------------------------------------------------
// R4.1 generateName Services reserve under their final owner
// ---------------------------------------------------------------------------

#[test]
fn generate_name_service_releases_every_reservation_on_delete() {
    let a = ApiPipeline::new(MvccCacher::new());
    let mut s = lb_local("");
    s["metadata"] = json!({"generateName": "gen-"});
    let (c, o) = req(&a, Method::Post, SVCS, s);
    assert_eq!(c, 201, "{o}");
    let name = o["metadata"]["name"].as_str().unwrap().to_owned();
    assert!(name.starts_with("gen-") && name.len() == 9, "{name}");
    let keys = keys_of(&o);
    assert_eq!(
        keys.len(),
        3,
        "clusterIP, nodePort, healthCheckNodePort: {o}"
    );
    let uid = o["metadata"]["uid"].as_str().unwrap();
    for k in &keys {
        assert_eq!(
            owner_of(&a, k).unwrap(),
            format!("ns/{uid}"),
            "{k} is owned by the final Service identity"
        );
    }
    let (c, o) = req(&a, Method::Delete, &format!("{SVCS}/{name}"), Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_eq!(all_reservations(&a), Vec::<String>::new());
}

// ---------------------------------------------------------------------------
// R4.2 finalizer removal + NodePort change in one update
// ---------------------------------------------------------------------------

#[test]
fn finalizer_removal_with_node_port_change_leaks_no_port() {
    let a = ApiPipeline::new(MvccCacher::new());
    let mut s = svc("f", "NodePort");
    s["metadata"]["finalizers"] = json!(["example.com/hold"]);
    s["spec"]["ports"][0]["nodePort"] = json!(30010);
    let (c, o) = req(&a, Method::Post, SVCS, s);
    assert_eq!(c, 201, "{o}");
    let (c, o) = req(&a, Method::Delete, &format!("{SVCS}/f"), Value::Null);
    assert!(c == 200 || c == 202, "{c} {o}");
    let (_, mut o) = req(&a, Method::Get, &format!("{SVCS}/f"), Value::Null);
    assert!(o["metadata"]["deletionTimestamp"].is_string(), "{o}");
    o["metadata"]["finalizers"] = json!([]);
    o["spec"]["ports"][0]["nodePort"] = json!(30020);
    let (c, o) = req(&a, Method::Put, &format!("{SVCS}/f"), o);
    assert_eq!(c, 200, "{o}");
    assert_eq!(
        req(&a, Method::Get, &format!("{SVCS}/f"), Value::Null).0,
        404
    );
    assert_eq!(
        all_reservations(&a),
        Vec::<String>::new(),
        "neither the old nor the newly requested port may leak"
    );
    let mut n = svc("n", "NodePort");
    n["spec"]["ports"][0]["nodePort"] = json!(30020);
    assert_eq!(req(&a, Method::Post, SVCS, n).0, 201);
}

// ---------------------------------------------------------------------------
// R4.3 UncertainWrite + cancellation never orphan reservations
// ---------------------------------------------------------------------------

pub(crate) fn svc_prefix() -> String {
    registry::SERVICES.collection_prefix("")
}

#[test]
fn uncertain_service_create_is_resolved_by_rereading() {
    let store = FaultStore::default();
    let a = ApiPipeline::new(store.clone());
    // Committed although the store reported `UncertainWrite`: the client
    // sees `504`, the Service exists and keeps its reservations.
    store.inject(svc_prefix(), Fault::CommitThenUncertain);
    let (c, o) = req(&a, Method::Post, SVCS, svc("u1", "NodePort"));
    assert_eq!(c, 504, "{o}");
    let (c, u1) = req(&a, Method::Get, &format!("{SVCS}/u1"), Value::Null);
    assert_eq!(c, 200, "{u1}");
    let mut held = keys_of(&u1);
    held.sort();
    assert_eq!(all_reservations(&a), held, "kept exactly u1's values");
    // Not committed: nothing of u2 stays reserved.
    store.inject(svc_prefix(), Fault::UncertainNoCommit);
    let (c, o) = req(&a, Method::Post, SVCS, svc("u2", "NodePort"));
    assert_eq!(c, 504, "{o}");
    assert_eq!(
        req(&a, Method::Get, &format!("{SVCS}/u2"), Value::Null).0,
        404
    );
    assert_eq!(all_reservations(&a), held);
    // The same through an update that changes the NodePort.
    let mut upd = u1.clone();
    upd["spec"]["ports"][0]["nodePort"] = json!(30500);
    store.inject(svc_prefix(), Fault::UncertainNoCommit);
    assert_eq!(
        req(&a, Method::Put, &format!("{SVCS}/u1"), upd.clone()).0,
        504
    );
    assert!(!reserved(&a, &format!("{NODE_PORT_RESERVATIONS}30500")));
    assert_eq!(all_reservations(&a), held);
    store.inject(svc_prefix(), Fault::CommitThenUncertain);
    assert_eq!(req(&a, Method::Put, &format!("{SVCS}/u1"), upd).0, 504);
    let (_, u1) = req(&a, Method::Get, &format!("{SVCS}/u1"), Value::Null);
    assert_eq!(u1["spec"]["ports"][0]["nodePort"], 30500, "{u1}");
    let mut held = keys_of(&u1);
    held.sort();
    assert_eq!(all_reservations(&a), held, "old port released, new kept");
}

#[test]
fn uncertain_service_delete_releases_reservations() {
    let store = FaultStore::default();
    let a = ApiPipeline::new(store.clone());
    let (c, o) = req(&a, Method::Post, SVCS, lb_local("d"));
    assert_eq!(c, 201, "{o}");
    assert_eq!(all_reservations(&a).len(), 3);
    store.inject(svc_prefix(), Fault::CommitThenUncertain);
    let (c, o) = req(&a, Method::Delete, &format!("{SVCS}/d"), Value::Null);
    assert_eq!(c, 504, "{o}");
    assert_eq!(
        req(&a, Method::Get, &format!("{SVCS}/d"), Value::Null).0,
        404
    );
    assert_eq!(all_reservations(&a), Vec::<String>::new());
    // A delete that did not commit keeps everything.
    let (c, o) = req(&a, Method::Post, SVCS, lb_local("e"));
    assert_eq!(c, 201, "{o}");
    store.inject(svc_prefix(), Fault::UncertainNoCommit);
    assert_eq!(
        req(&a, Method::Delete, &format!("{SVCS}/e"), Value::Null).0,
        504
    );
    let mut held = keys_of(&o);
    held.sort();
    assert_eq!(all_reservations(&a), held);
}

#[test]
fn cancelled_service_create_update_and_delete_never_orphan_reservations() {
    let store = FaultStore::default();
    let a = ApiPipeline::new(store.clone());
    // Create: the one atomic batch (Service + reservations) never
    // completes and the request future is dropped: nothing was applied.
    store.inject(svc_prefix(), Fault::Hang);
    poll_once_then_drop(&a, Method::Post, SVCS, &svc("c1", "NodePort"));
    assert_eq!(all_reservations(&a), Vec::<String>::new());
    let (c, o) = req(&a, Method::Post, SVCS, svc("c2", "NodePort"));
    assert_eq!(c, 201, "{o}");
    let ip: std::net::Ipv4Addr = o["spec"]["clusterIP"].as_str().unwrap().parse().unwrap();
    assert!(
        u32::from(ip) >= u32::from(std::net::Ipv4Addr::new(10, 96, 1, 1)),
        "{o}"
    );
    let np = o["spec"]["ports"][0]["nodePort"].as_i64().unwrap();
    assert!((30086..=32767).contains(&np), "{o}");
    let mut held = keys_of(&o);
    held.sort();
    assert_eq!(all_reservations(&a), held);

    // Update to a new NodePort: hangs, dropped, nothing changed.
    let mut upd = o;
    upd["spec"]["ports"][0]["nodePort"] = json!(30100);
    store.inject(svc_prefix(), Fault::Hang);
    poll_once_then_drop(&a, Method::Put, &format!("{SVCS}/c2"), &upd);
    assert!(!reserved(&a, &format!("{NODE_PORT_RESERVATIONS}30100")));
    assert_eq!(all_reservations(&a), held);

    // Delete: hangs, dropped, the Service and its values stay.
    store.inject(svc_prefix(), Fault::Hang);
    poll_once_then_drop(&a, Method::Delete, &format!("{SVCS}/c2"), &json!({}));
    assert_eq!(
        req(&a, Method::Get, &format!("{SVCS}/c2"), Value::Null).0,
        200
    );
    assert_eq!(all_reservations(&a), held);
}

// ---------------------------------------------------------------------------
// R4.4 every accepted ClusterIP (IPv4 and IPv6) is reserved
// ---------------------------------------------------------------------------

fn dual(name: &str, v4: &str, v6: &str) -> Value {
    let mut s = svc(name, "ClusterIP");
    s["spec"]["clusterIP"] = json!(v4);
    s["spec"]["clusterIPs"] = json!([v4, v6]);
    s["spec"]["ipFamilies"] = json!(["IPv4", "IPv6"]);
    s["spec"]["ipFamilyPolicy"] = json!("RequireDualStack");
    s
}

#[test]
fn ipv6_secondary_cluster_ips_are_unique_and_released() {
    let shared = MvccCacher::new();
    let (pa, pb) = (
        ApiPipeline::new(shared.clone())
            .with_service_ip_families(rk_apiserver::alloc::ClusterIpFamilies::DualV4V6),
        ApiPipeline::new(shared)
            .with_service_ip_families(rk_apiserver::alloc::ClusterIpFamilies::DualV4V6),
    );
    let (c, o) = req(&pa, Method::Post, SVCS, dual("a", "10.96.0.10", "fd00::10"));
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["clusterIPs"][1], "fd00::10", "{o}");
    assert!(reserved(&pa, &ip_key("fd00::10")));
    // A different IPv4 primary cannot claim the same IPv6 secondary, on
    // either pipeline.
    for p in [&pa, &pb] {
        let (c, o) = req(p, Method::Post, SVCS, dual("b", "10.96.0.11", "fd00::10"));
        assert_eq!(c, 422, "{o}");
        assert!(msg(&o).contains("spec.clusterIPs[1]"), "{o}");
        assert!(msg(&o).contains("provided IP is already allocated"), "{o}");
    }
    assert!(
        !reserved(&pa, &ip_key("10.96.0.11")),
        "failed create released"
    );
    // Deleting the owner releases the IPv6 address too.
    assert_eq!(
        req(&pa, Method::Delete, &format!("{SVCS}/a"), Value::Null).0,
        200
    );
    assert!(!reserved(&pa, &ip_key("fd00::10")));
    assert!(!reserved(&pa, &ip_key("10.96.0.10")));
    let (c, o) = req(&pb, Method::Post, SVCS, dual("b", "10.96.0.11", "fd00::10"));
    assert_eq!(c, 201, "{o}");
}

// ---------------------------------------------------------------------------
// R4.5 healthCheckNodePort vs own traffic NodePorts
// ---------------------------------------------------------------------------

#[test]
fn health_check_node_port_never_collides_with_own_traffic_ports() {
    // Create: an explicit healthCheckNodePort is seeded before the
    // automatic traffic nodePort is picked.
    let a = ApiPipeline::new(MvccCacher::new());
    let mut s = lb_local("c");
    s["spec"]["healthCheckNodePort"] = json!(30000);
    let (c, o) = req(&a, Method::Post, SVCS, s);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["healthCheckNodePort"], 30000, "{o}");
    let np = o["spec"]["ports"][0]["nodePort"].as_i64().unwrap();
    assert!(np != 30000 && (30086..=32767).contains(&np), "{o}");
    // And the reverse: an explicit traffic port vs the automatic hc port.
    let mut s = lb_local("d");
    s["spec"]["ports"][0]["nodePort"] = json!(30002);
    let (c, o) = req(&a, Method::Post, SVCS, s);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["ports"][0]["nodePort"], 30002, "{o}");
    let hc = o["spec"]["healthCheckNodePort"].as_i64().unwrap();
    assert!(hc != 30002 && (30086..=32767).contains(&hc), "{o}");

    // Update: switching to `Local` never hands out the retained traffic
    // port as the healthCheckNodePort.
    let a = ApiPipeline::new(MvccCacher::new());
    let (c, mut o) = req(&a, Method::Post, SVCS, svc("u", "LoadBalancer"));
    assert_eq!(c, 201, "{o}");
    let np = o["spec"]["ports"][0]["nodePort"].as_i64().unwrap();
    assert!((30086..=32767).contains(&np), "{o}");
    o["spec"]["externalTrafficPolicy"] = json!("Local");
    let (c, o) = req(&a, Method::Put, &format!("{SVCS}/u"), o);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["spec"]["ports"][0]["nodePort"], np, "{o}");
    let hc = o["spec"]["healthCheckNodePort"].as_i64().unwrap();
    assert!(hc != np && (30086..=32767).contains(&hc), "{o}");
    let mut held = keys_of(&o);
    held.sort();
    let mut all = all_reservations(&a);
    all.retain(|k| k.starts_with(NODE_PORT_RESERVATIONS));
    held.retain(|k| k.starts_with(NODE_PORT_RESERVATIONS));
    assert_eq!(all, held);
    // An explicit hc port equal to the Service's own retained traffic port
    // is rejected.
    let (_, mut o) = req(&a, Method::Get, &format!("{SVCS}/u"), Value::Null);
    o["spec"]["healthCheckNodePort"] = json!(np);
    let (c, o) = req(&a, Method::Put, &format!("{SVCS}/u"), o);
    assert_eq!(c, 422, "{o}");
    assert!(msg(&o).contains("spec.healthCheckNodePort"), "{o}");
}

// ---------------------------------------------------------------------------
// R4.6 eviction: pinned pod UID, every charged PDB remembered
// ---------------------------------------------------------------------------

pub(crate) fn pod_json(name: &str, app: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Pod",
           "metadata": {"name": name, "labels": {"app": app}},
           "spec": {"nodeName": "n1", "containers": [{"name": "c", "image": "busybox"}]}})
}

pub(crate) fn running_pod<S: KvStore>(a: &ApiPipeline<S>, name: &str, app: &str) -> String
where
    S::Watch: 'static,
{
    let (c, mut o) = req(a, Method::Post, PODS, pod_json(name, app));
    assert_eq!(c, 201, "{o}");
    o["status"] = json!({"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]});
    let (c, o) = req(a, Method::Put, &format!("{PODS}/{name}/status"), o);
    assert_eq!(c, 200, "{o}");
    o["metadata"]["uid"].as_str().unwrap().to_owned()
}

pub(crate) fn pdb<S: KvStore>(a: &ApiPipeline<S>, name: &str, app: &str, allowed: i32)
where
    S::Watch: 'static,
{
    let p = json!({"apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
                   "metadata": {"name": name},
                   "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app": app}}}});
    let (c, mut o) = req(a, Method::Post, PDBS, p);
    assert_eq!(c, 201, "{o}");
    o["status"] = json!({"observedGeneration": 1, "disruptionsAllowed": allowed,
                         "currentHealthy": 3, "desiredHealthy": 1, "expectedPods": 3});
    let (c, o) = req(a, Method::Put, &format!("{PDBS}/{name}/status"), o);
    assert_eq!(c, 200, "{o}");
}

pub(crate) fn allowed<S: KvStore>(a: &ApiPipeline<S>, name: &str) -> i64
where
    S::Watch: 'static,
{
    req(a, Method::Get, &format!("{PDBS}/{name}"), Value::Null).1["status"]["disruptionsAllowed"]
        .as_i64()
        .unwrap()
}

pub(crate) fn evict<S: KvStore>(a: &ApiPipeline<S>, name: &str) -> (u16, Value)
where
    S::Watch: 'static,
{
    let ev = json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": name}});
    req(a, Method::Post, &format!("{PODS}/{name}/eviction"), ev)
}

pub(crate) fn pdb_prefix() -> String {
    registry::PODDISRUPTIONBUDGETS.collection_prefix("ns")
}

/// Queues a relabel of pod `p` (through a second pipeline) right after the
/// next PDB selection.
fn relabel_after_pdb_selection(store: &FaultStore, app: &'static str) {
    let side = ApiPipeline::new(store.inner.clone());
    store.hook(pdb_prefix(), move || {
        let (c, o) = req(
            &side,
            Method::Patch,
            &format!("{PODS}/p"),
            json!({"metadata": {"labels": {"app": app}}}),
        );
        assert_eq!(c, 200, "{o}");
    });
}

#[test]
fn eviction_moving_a_b_a_never_charges_a_budget_twice() {
    let store = FaultStore::default();
    let a = ApiPipeline::new(store.clone());
    running_pod(&a, "p", "a");
    pdb(&a, "pa", "a", 5);
    pdb(&a, "pb", "b", 5);
    // Attempt 0 charges pa, the pinned delete conflicts (pod moved to b);
    // attempt 1 charges pb, conflicts again (pod back in a); attempt 2
    // finds pa already charged and deletes.
    relabel_after_pdb_selection(&store, "b");
    relabel_after_pdb_selection(&store, "a");
    let (c, o) = evict(&a, "p");
    assert_eq!(store.hooks_left(), 0);
    assert_eq!(c, 201, "{o}");
    assert_eq!(allowed(&a, "pa"), 4, "pa charged exactly once");
    assert_eq!(allowed(&a, "pb"), 4, "pb charged exactly once");
    let (_, p) = req(&a, Method::Get, &format!("{PODS}/p"), Value::Null);
    assert!(p["metadata"]["deletionTimestamp"].is_string(), "{p}");
}

#[test]
fn eviction_never_adopts_a_pod_replaced_during_retry() {
    let store = FaultStore::default();
    let a = ApiPipeline::new(store.clone());
    let first = running_pod(&a, "p", "a");
    pdb(&a, "pa", "a", 5);
    // Right after the PDB selection the pod is deleted and re-created
    // under the same name (a new UID) through a second pipeline.
    let side = ApiPipeline::new(store.inner.clone());
    store.hook(pdb_prefix(), move || {
        let (c, o) = req(
            &side,
            Method::Delete,
            &format!("{PODS}/p"),
            json!({"gracePeriodSeconds": 0}),
        );
        assert_eq!(c, 200, "{o}");
        let (c, o) = req(&side, Method::Post, PODS, pod_json("p", "a"));
        assert_eq!(c, 201, "{o}");
    });
    let (c, o) = evict(&a, "p");
    assert_eq!(store.hooks_left(), 0);
    assert_eq!(c, 409, "{o}");
    assert!(msg(&o).contains(&first), "{o}");
    let (c, p) = req(&a, Method::Get, &format!("{PODS}/p"), Value::Null);
    assert_eq!(c, 200);
    assert_ne!(p["metadata"]["uid"], first.as_str());
    assert!(
        p["metadata"]["deletionTimestamp"].is_null(),
        "the replacement pod must survive: {p}"
    );
    assert_eq!(
        allowed(&a, "pa"),
        4,
        "only the original attempt was charged"
    );
}

// ---------------------------------------------------------------------------
// R4.7 eviction reads every PDB page
// ---------------------------------------------------------------------------

#[test]
fn eviction_finds_a_selecting_budget_on_a_later_page() {
    let store = FaultStore::default();
    let a = ApiPipeline::new(store.clone());
    running_pod(&a, "p", "x");
    pdb(&a, "a-other", "zzz", 5);
    pdb(&a, "b-match", "x", 0);
    store.cap_pages(pdb_prefix(), 1);
    let (c, o) = evict(&a, "p");
    assert_eq!(c, 429, "the page-2 budget has no disruptions left: {o}");
    let (_, p) = req(&a, Method::Get, &format!("{PODS}/p"), Value::Null);
    assert!(p["metadata"]["deletionTimestamp"].is_null(), "{p}");
    // With a disruption available it is charged (and only it).
    let (_, mut b) = req(&a, Method::Get, &format!("{PDBS}/b-match"), Value::Null);
    b["status"]["disruptionsAllowed"] = json!(1);
    assert_eq!(
        req(&a, Method::Put, &format!("{PDBS}/b-match/status"), b).0,
        200
    );
    let (c, o) = evict(&a, "p");
    assert_eq!(c, 201, "{o}");
    assert_eq!(allowed(&a, "b-match"), 0);
    assert_eq!(allowed(&a, "a-other"), 5);
}

// ---------------------------------------------------------------------------
// R4.8 percent-encoded `watch` keys on named routes
// ---------------------------------------------------------------------------

/// Only `watch` is allowed, so a fallback to GET would surface as `403`.
struct WatchOnly;

impl Authorizer for WatchOnly {
    fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
        if a.verb == "watch" || (a.identity.username == "system:admin" && a.verb != "get") {
            Decision::Allow
        } else {
            Decision::Deny(String::new())
        }
    }
}

#[test]
fn percent_encoded_named_watch_is_a_watch() {
    let a = ApiPipeline::new(MvccCacher::new()).with_authorizer(WatchOnly);
    let cm = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "a"}});
    assert_eq!(req(&a, Method::Post, CMS, cm).0, 201);
    // Upstream single-object watch uses collection `?fieldSelector=metadata.name=a&watch=...`
    // (`requestinfo.go:221-251`); percent-encoded `watch` keys classify as `watch`.
    for q in [
        "%77atch=true&timeoutSeconds=bad",
        "w%61tch=1&timeoutSeconds=bad",
        "%77%61%74%63%68=%74rue&timeoutSeconds=bad",
    ] {
        let reply = call(
            &a,
            Method::Get,
            &format!("{CMS}?fieldSelector=metadata.name%3Da&{q}"),
            &Value::Null,
        );
        assert!(!matches!(reply, RestReply::Watch(_)), "{q}");
        let (c, o) = json_of(reply);
        assert_eq!(c, 400, "{q}: {o}");
    }
    for q in ["%77atch=true&timeoutSeconds=5", "w%61tch=1"] {
        let reply = call(
            &a,
            Method::Get,
            &format!("{CMS}?fieldSelector=metadata.name%3Da&{q}"),
            &Value::Null,
        );
        assert!(matches!(reply, RestReply::Watch(_)), "{q}");
    }
    // Named GET carrying `?%77atch=true` keeps verb `get` (upstream `requestinfo.go:222`),
    // so `WatchOnly` denies it with 403.
    for q in [
        "%77atch=true",
        "%77atch=false&timeoutSeconds=bad",
        "%77atch=%30",
    ] {
        let (c, o) = json_of(call(&a, Method::Get, &format!("{CMS}/a?{q}"), &Value::Null));
        assert_eq!(c, 403, "{q}: {o}");
    }
}

// ---------------------------------------------------------------------------
// R4.11 retroactive PVC storageClassName must be a valid class name
// ---------------------------------------------------------------------------

#[test]
fn retroactive_pvc_storage_class_name_is_validated() {
    let a = ApiPipeline::new(MvccCacher::new());
    let pvcs = "/api/v1/namespaces/ns/persistentvolumeclaims";
    let pvc = json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": "c"},
        "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}}});
    assert_eq!(req(&a, Method::Post, pvcs, pvc).0, 201);
    let set = |class: &str| {
        let (_, mut o) = req(&a, Method::Get, &format!("{pvcs}/c"), Value::Null);
        o["spec"]["storageClassName"] = json!(class);
        req(&a, Method::Put, &format!("{pvcs}/c"), o)
    };
    for bad in ["bad/name", "Upper", "-x"] {
        let (c, o) = set(bad);
        assert_eq!(c, 422, "{bad}: {o}");
        assert_eq!(o["reason"], "Invalid", "{o}");
        assert!(msg(&o).contains("spec.storageClassName"), "{o}");
    }
    let (_, o) = req(&a, Method::Get, &format!("{pvcs}/c"), Value::Null);
    assert!(o["spec"]["storageClassName"].is_null(), "{o}");
    let (c, o) = set("fast");
    assert_eq!(c, 200, "{o}");
}

/// Owner tokens are `<namespace>/<uid>`.
#[test]
fn owner_token_is_namespace_and_uid() {
    let mut s = rk_api_core::Service::default();
    s.metadata.namespace = "ns".into();
    s.metadata.name = "n".into();
    assert_eq!(owner_token(&s), "ns/n");
    s.metadata.uid = "u-1".into();
    assert_eq!(owner_token(&s), "ns/u-1");
}
