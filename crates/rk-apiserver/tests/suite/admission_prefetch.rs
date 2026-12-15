//! Admission snapshot prefetch is driven by
//! `rk_admission::AdmissionChain::state_needs`: a Pod `status` write reads no
//! PriorityClass / LimitRange / ServiceAccount / RuntimeClass, while Pod
//! create, `pods/resize` (`LimitRanger`) and `pods/ephemeralcontainers`
//! (`ServiceAccount`) still read — and enforce — what their plugins need.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use rk_admission::AdmissionChain;
use rk_apiserver::{ApiPipeline, PipelineConfig};
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest,
};
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, json_of};

/// Records the key of every `get` and the prefix of every `list_page`
/// while armed.
struct RecordingStore {
    inner: MvccCacher,
    armed: AtomicBool,
    reads: Mutex<Vec<String>>,
}

impl RecordingStore {
    fn record(&self, key: &[u8]) {
        if self.armed.load(Ordering::SeqCst) {
            self.reads
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(key).into_owned());
        }
    }
}

impl KvStore for RecordingStore {
    type Watch = <MvccCacher as KvStore>::Watch;

    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }

    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }

    async fn read_index(&self) -> Result<Revision, StoreError> {
        self.inner.read_index().await
    }

    async fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> Result<(Option<KvEntry>, Revision), StoreError> {
        self.record(key);
        self.inner.get(key, at).await
    }

    async fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> Result<ListPage, StoreError> {
        self.record(prefix);
        self.inner.list_page(prefix, start_after, limit, at).await
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        self.inner.txn(req).await
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        self.inner.batch_txn(req).await
    }

    async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
        self.inner.compact(rev).await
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

type Api = ApiPipeline<RecordingStore>;

const PODS: &str = "/api/v1/namespaces/ns/pods";

fn req(a: &Api, m: Method, p: &str, body: &Value) -> (u16, Value) {
    json_of(call(a, m, p, body))
}

/// Runs one request with recording on; returns its reply and the
/// admission-state reads (`priorityclasses` / `limitranges` /
/// `serviceaccounts` / `runtimeclasses`) it made.
fn recorded(a: &Api, m: Method, p: &str, body: &Value) -> (u16, Value, Vec<String>) {
    a.store().reads.lock().unwrap().clear();
    a.store().armed.store(true, Ordering::SeqCst);
    let (c, b) = req(a, m, p, body);
    a.store().armed.store(false, Ordering::SeqCst);
    let reads = a
        .store()
        .reads
        .lock()
        .unwrap()
        .drain(..)
        .filter(|k| {
            [
                "/priorityclasses/",
                "/limitranges/",
                "/serviceaccounts/",
                "/runtimeclasses/",
            ]
            .iter()
            .any(|r| k.contains(r))
        })
        .collect();
    (c, b, reads)
}

fn reads_any(reads: &[String], what: &str) -> bool {
    reads.iter().any(|k| k.contains(what))
}

/// Namespace `ns` with a mountable-secrets-enforcing `default`
/// ServiceAccount (only `allowed` mountable) and a LimitRange capping
/// container cpu at `500m`.
fn setup() -> Api {
    let a = ApiPipeline::new(RecordingStore {
        inner: MvccCacher::new(),
        armed: AtomicBool::new(false),
        reads: Mutex::new(Vec::new()),
    })
    .with_config(PipelineConfig {
        elide_noop_updates: true,
        admission: Some(AdmissionChain::default()),
    });
    for (path, body) in [
        (
            "/api/v1/namespaces",
            json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "ns"}}),
        ),
        (
            "/api/v1/namespaces/ns/serviceaccounts",
            json!({"apiVersion": "v1", "kind": "ServiceAccount",
                "metadata": {"name": "default",
                    "annotations": {"kubernetes.io/enforce-mountable-secrets": "true"}},
                "secrets": [{"name": "allowed"}]}),
        ),
        (
            "/api/v1/namespaces/ns/limitranges",
            json!({"apiVersion": "v1", "kind": "LimitRange", "metadata": {"name": "lr"},
                "spec": {"limits": [{"type": "Container", "max": {"cpu": "500m"}}]}}),
        ),
    ] {
        let (c, b) = req(&a, Method::Post, path, &body);
        assert_eq!(c, 201, "{path}: {b}");
    }
    a
}

fn pod() -> Value {
    json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"},
        "spec": {"automountServiceAccountToken": false, "containers": [{
            "name": "c", "image": "busybox:1", "resources": {
                "limits": {"cpu": "200m", "memory": "128Mi"},
                "requests": {"cpu": "100m", "memory": "64Mi"}}}]}})
}

#[test]
fn pod_writes_prefetch_only_what_their_admission_reads() {
    let a = setup();

    // Create: unchanged, every per-pod lookup is prefetched.
    let (c, created, reads) = recorded(&a, Method::Post, PODS, &pod());
    assert_eq!(c, 201, "{created}");
    for what in [
        "/priorityclasses/",
        "/limitranges/ns/",
        "/serviceaccounts/ns/default",
    ] {
        assert!(
            reads_any(&reads, what),
            "create must read {what}: {reads:?}"
        );
    }

    // Status update: no plugin reads any of it, so nothing is fetched.
    let mut status = created.clone();
    status["status"] = json!({"phase": "Running"});
    let (c, b, reads) = recorded(&a, Method::Put, &format!("{PODS}/p/status"), &status);
    assert_eq!(c, 200, "{b}");
    assert!(reads.is_empty(), "status update read {reads:?}");

    // Main-resource update (labels): no plugin reads any of it either.
    let (c, b, reads) = recorded(
        &a,
        Method::Patch,
        &format!("{PODS}/p"),
        &json!({"metadata": {"labels": {"x": "y"}}}),
    );
    assert_eq!(c, 200, "{b}");
    assert!(reads.is_empty(), "label update read {reads:?}");

    // Resize: LimitRanger still runs (serving from watch-backed LimitRange cache
    // with zero redundant storage scan) and rejects cpu over the max ...
    let over = json!({"spec": {"containers": [{"name": "c", "image": "busybox:1",
        "resources": {"limits": {"cpu": "900m", "memory": "128Mi"},
                      "requests": {"cpu": "100m", "memory": "64Mi"}}}]}});
    let (c, b, reads) = recorded(&a, Method::Patch, &format!("{PODS}/p/resize"), &over);
    assert_eq!(c, 403, "{b}");
    assert!(
        b["message"]
            .as_str()
            .unwrap_or_default()
            .contains("maximum cpu usage per Container is 500m"),
        "{b}"
    );
    assert!(!reads_any(&reads, "/limitranges/ns/"), "{reads:?}");
    assert!(!reads_any(&reads, "/priorityclasses/"), "{reads:?}");
    assert!(!reads_any(&reads, "/serviceaccounts/"), "{reads:?}");
    // Updating the namespace's LimitRange invalidates its watch-backed entry so
    // the next resize re-reads `/limitranges/ns/` and enforces the new max.
    let (c, b) = req(
        &a,
        Method::Patch,
        "/api/v1/namespaces/ns/limitranges/lr",
        &json!({"spec": {"limits": [{"type": "Container", "max": {"cpu": "600m"}}]}}),
    );
    assert_eq!(c, 200, "{b}");
    let (c, b, reads) = recorded(&a, Method::Patch, &format!("{PODS}/p/resize"), &over);
    assert_eq!(c, 403, "{b}");
    assert!(
        b["message"]
            .as_str()
            .unwrap_or_default()
            .contains("maximum cpu usage per Container is 600m"),
        "{b}"
    );
    assert!(reads_any(&reads, "/limitranges/ns/"), "{reads:?}");
    assert!(!reads_any(&reads, "/priorityclasses/"), "{reads:?}");
    assert!(!reads_any(&reads, "/serviceaccounts/"), "{reads:?}");
    // ... and admits a resize within it.
    let ok = json!({"spec": {"containers": [{"name": "c", "image": "busybox:1",
        "resources": {"limits": {"cpu": "400m", "memory": "128Mi"},
                      "requests": {"cpu": "100m", "memory": "64Mi"}}}]}});
    let (c, b) = req(&a, Method::Patch, &format!("{PODS}/p/resize"), &ok);
    assert_eq!(c, 200, "{b}");

    // Ephemeral containers: ServiceAccount still enforces mountable secrets.
    let debugger = |secret: &str| {
        json!({"spec": {"ephemeralContainers": [{"name": "dbg", "image": "busybox:1",
            "envFrom": [{"secretRef": {"name": secret}}]}]}})
    };
    let at = format!("{PODS}/p/ephemeralcontainers");
    let (c, b, reads) = recorded(&a, Method::Patch, &at, &debugger("forbidden"));
    assert_eq!(c, 403, "{b}");
    assert!(
        b["message"]
            .as_str()
            .unwrap_or_default()
            .contains("does not reference that secret"),
        "{b}"
    );
    assert!(
        reads_any(&reads, "/serviceaccounts/ns/default"),
        "{reads:?}"
    );
    assert!(!reads_any(&reads, "/priorityclasses/"), "{reads:?}");
    let (c, b) = req(&a, Method::Patch, &at, &debugger("allowed"));
    assert_eq!(c, 200, "{b}");
}
