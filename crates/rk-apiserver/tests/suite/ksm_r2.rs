//! Regression tests for Phase-2 S `test-kube-state-metrics` R2 polish
//! (P1-2, P1-3, P1-4, P1-5, P1-6, P1-7, P2-1, P2-6, P2-7).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use rk_api_core::ConfigMap;
use rk_apiserver::{ApiPipeline, ApiServer, RestReply, RestRequest};
use rk_client_api::Identity;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest, WatchCursor, WatchEvent,
};
use rk_wire::{EventType, Method};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const JSON: &str = "application/json";
const TABLE_ACCEPT: &str = "application/json;as=Table;g=meta.k8s.io;v=v1";

fn api() -> ApiPipeline<MvccCacher> {
    ApiPipeline::new(MvccCacher::new())
}

fn req_as<S: KvStore>(
    a: &ApiPipeline<S>,
    id: &Identity,
    method: Method,
    target: &str,
    body: &Value,
    accept: &str,
) -> (u16, Value) {
    send(a, id, method, target, body, accept, JSON)
}

fn send<S: KvStore>(
    a: &ApiPipeline<S>,
    id: &Identity,
    method: Method,
    target: &str,
    body: &Value,
    accept: &str,
    content_type: &str,
) -> (u16, Value) {
    let raw = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap()
    };
    let r = RestRequest {
        method,
        target,
        accept,
        content_type,
        body: &raw,
        identity: id,
        user_agent: "ksm-r2-test",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    };
    match block_on(a.handle(&r)) {
        RestReply::Response(resp) => {
            let v: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
            (resp.code, v)
        }
        RestReply::Watch(_) | RestReply::List(_) => panic!("unexpected non-response reply"),
    }
}

fn req<S: KvStore>(a: &ApiPipeline<S>, method: Method, target: &str, body: Value) -> (u16, Value) {
    let admin = Identity::new("admin").with_group("system:masters");
    req_as(a, &admin, method, target, &body, JSON)
}

/// A real ECDSA P-256 PKCS#10 request (`CN=ksm-r2-test`, self-signature
/// valid; the throwaway private key was discarded when it was generated).
const CSR_PEM: &str = "-----BEGIN CERTIFICATE REQUEST-----
MIHPMHgCAQAwFjEUMBIGA1UEAwwLa3NtLXIyLXRlc3QwWTATBgcqhkjOPQIBBggq
hkjOPQMBBwNCAARrqAL8lhcbd65ROVhMslcyKYkLRQV5svGM40zkzVA+sQikCfLH
pQGF72/VcWz5oH6fosXu4KXb4HRelmOR8bB7oAAwCgYIKoZIzj0EAwIDRwAwRAIg
V9TIztTvTdOKqH10rni1ByK1zESbgEI4JrM50QMUqQoCIA3qVCph5JX2scLvwFXT
7Q2p+n19XY8QlHOyw/YSzSIW
-----END CERTIFICATE REQUEST-----
";

/// [`CSR_PEM`] with the last signature byte changed: still well-formed DER,
/// but the proof of possession no longer verifies.
fn tampered_csr_pem() -> String {
    CSR_PEM.replace("7Q2p+n19XY8QlHOyw/YSzSIW", "7Q2p+n19XY8QlHOyw/YSzSIX")
}

/// A real self-signed X.509 certificate for the same key.
const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBgTCCASegAwIBAgIUJnpdspEpoz62WszzDFIZgPL7kDMwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLa3NtLXIyLXRlc3QwHhcNMjYxMjA1MTgwNjAwWhcNMzYxMjAy
MTgwNjAwWjAWMRQwEgYDVQQDDAtrc20tcjItdGVzdDBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABGuoAvyWFxt3rlE5WEyyVzIpiQtFBXmy8YzjTOTNUD6xCKQJ8sel
AYXvb9VxbPmgfp+ixe7gpdvgdF6WY5HxsHujUzBRMB0GA1UdDgQWBBRNd8jDFtwk
qNg+OWE1+XegF6n26jAfBgNVHSMEGDAWgBRNd8jDFtwkqNg+OWE1+XegF6n26jAP
BgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIHsQUDXsVu08rDcFW//E
MYGQ67blwGWi1xw9EGvW/JQtAiEA5LEcxDdt4b1SbW8nFxqGPQCHVU+dU8UOZe4T
GfBgJO4=
-----END CERTIFICATE-----
";

// ---------------------------------------------------------------------------
// P1-2: v1 HPA main vs /status subresource isolation
// ---------------------------------------------------------------------------

#[test]
fn hpa_v1_status_and_main_updates_isolate_spec_and_status() {
    let a = api();
    let v2_col = "/apis/autoscaling/v2/namespaces/ns/horizontalpodautoscalers";
    let v1_item = "/apis/autoscaling/v1/namespaces/ns/horizontalpodautoscalers/ext";
    let v2_item = "/apis/autoscaling/v2/namespaces/ns/horizontalpodautoscalers/ext";

    let created_body = json!({
        "apiVersion": "autoscaling/v2",
        "kind": "HorizontalPodAutoscaler",
        "metadata": {"name": "ext", "annotations": {"keep": "yes"}},
        "spec": {
            "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"},
            "minReplicas": 2,
            "maxReplicas": 10,
            // CPU utilization FIRST: the `autoscaling/v1` view moves it behind
            // the annotation metrics, so a v1 `/status` write that rebuilt
            // `spec` from that view would reorder the stored metrics.
            "metrics": [
                {
                    "type": "Resource",
                    "resource": {
                        "name": "cpu",
                        "target": {"type": "Utilization", "averageUtilization": 70}
                    }
                },
                {
                    "type": "External",
                    "external": {
                        "metric": {"name": "queue_depth"},
                        "target": {"type": "Value", "value": "30"}
                    }
                }
            ],
            "behavior": {
                "scaleDown": {
                    "stabilizationWindowSeconds": 180,
                    "selectPolicy": "Min",
                    "policies": [{"type": "Pods", "value": 1, "periodSeconds": 60}]
                }
            }
        }
    });
    let (c, orig) = req(&a, Method::Post, v2_col, created_body);
    assert_eq!(c, 201, "{orig}");

    // 1. v1 `/status` PUT OMITTING synthesized metric/behavior annotations and
    //    sending a conflicting spec must NEVER alter stored v2 `spec`.
    let rv = orig["metadata"]["resourceVersion"].as_str().unwrap();
    let (c, st_out) = req(
        &a,
        Method::Put,
        &format!("{v1_item}/status"),
        json!({
            "apiVersion": "autoscaling/v1",
            "kind": "HorizontalPodAutoscaler",
            "metadata": {"name": "ext", "namespace": "ns", "resourceVersion": rv},
            "spec": {
                "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "wrong"},
                "maxReplicas": 99
            },
            "status": {
                "currentReplicas": 3,
                "desiredReplicas": 5,
                "currentCPUUtilizationPercentage": 64
            }
        }),
    );
    assert_eq!(c, 200, "{st_out}");
    let (c, v2_after_status) = req(&a, Method::Get, v2_item, Value::Null);
    assert_eq!(c, 200, "{v2_after_status}");
    assert_eq!(v2_after_status["spec"]["maxReplicas"], 10);
    assert_eq!(v2_after_status["spec"]["scaleTargetRef"]["name"], "web");
    assert_eq!(
        v2_after_status["spec"], orig["spec"],
        "a v1 /status write must leave the stored v2 spec byte-for-byte alone"
    );
    assert_eq!(
        v2_after_status["spec"]["metrics"][0]["resource"]["target"]["averageUtilization"],
        70
    );
    assert_eq!(
        v2_after_status["spec"]["metrics"][1]["external"]["metric"]["name"],
        "queue_depth"
    );
    assert_eq!(
        v2_after_status["spec"]["behavior"]["scaleDown"]["stabilizationWindowSeconds"],
        180
    );
    assert_eq!(v2_after_status["status"]["currentReplicas"], 3);
    assert_eq!(v2_after_status["status"]["desiredReplicas"], 5);

    // 2. Populate rich v2 status (currentMetrics + conditions), then send a v1
    //    main PUT omitting status annotations and carrying bogus status fields:
    //    stored v2 `status` must remain 100% untouched!
    let mut v2_st = v2_after_status.clone();
    v2_st["status"]["conditions"] = json!([{
        "type": "AbleToScale",
        "status": "True",
        "reason": "ReadyForNewScale",
        "message": "ok",
        "lastTransitionTime": "2026-01-02T03:04:05Z",
        "observedGeneration": 4
    }]);
    v2_st["status"]["currentMetrics"] = json!([{
        "type": "External",
        "external": {
            "metric": {"name": "queue_depth"},
            "current": {"value": "12"}
        }
    }]);
    let (c, v2_st) = req(&a, Method::Put, &format!("{v2_item}/status"), v2_st);
    assert_eq!(c, 200, "{v2_st}");

    let (c, mut v1_cur) = req(&a, Method::Get, v1_item, Value::Null);
    assert_eq!(c, 200, "{v1_cur}");
    // Strip status annotations and attempt to clobber status on main PUT.
    if let Some(ann) = v1_cur["metadata"]["annotations"].as_object_mut() {
        ann.remove("autoscaling.alpha.kubernetes.io/current-metrics");
        ann.remove("autoscaling.alpha.kubernetes.io/conditions");
    }
    v1_cur["metadata"]["labels"] = json!({"env": "prod"});
    v1_cur["spec"]["maxReplicas"] = json!(12);
    v1_cur["status"] = json!({"currentReplicas": 99, "desiredReplicas": 99});
    let (c, main_out) = req(&a, Method::Put, v1_item, v1_cur);
    assert_eq!(c, 200, "{main_out}");

    let (c, v2_after_main) = req(&a, Method::Get, v2_item, Value::Null);
    assert_eq!(c, 200, "{v2_after_main}");
    assert_eq!(v2_after_main["metadata"]["labels"]["env"], "prod");
    assert_eq!(v2_after_main["spec"]["maxReplicas"], 12);
    assert_eq!(v2_after_main["status"]["currentReplicas"], 3);
    assert_eq!(v2_after_main["status"]["desiredReplicas"], 5);
    assert_eq!(
        v2_after_main["status"]["currentMetrics"][0]["external"]["current"]["value"],
        "12"
    );
    assert_eq!(
        v2_after_main["status"], v2_st["status"],
        "a v1 main write must leave the stored v2 status alone"
    );
}

// ---------------------------------------------------------------------------
// P1-3: HPA condition observedGeneration survives v1 round-trip
// ---------------------------------------------------------------------------

#[test]
fn hpa_condition_observed_generation_preserved_across_v1_label_update() {
    let a = api();
    let v2_col = "/apis/autoscaling/v2/namespaces/ns/horizontalpodautoscalers";
    let v1_item = "/apis/autoscaling/v1/namespaces/ns/horizontalpodautoscalers/obs";
    let v2_item = "/apis/autoscaling/v2/namespaces/ns/horizontalpodautoscalers/obs";

    let (c, created) = req(
        &a,
        Method::Post,
        v2_col,
        json!({
            "apiVersion": "autoscaling/v2",
            "kind": "HorizontalPodAutoscaler",
            "metadata": {"name": "obs"},
            "spec": {
                "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"},
                "maxReplicas": 5
            }
        }),
    );
    assert_eq!(c, 201, "{created}");
    let mut st = created;
    st["status"]["conditions"] = json!([{
        "type": "ScalingActive",
        "status": "True",
        "reason": "ValidMetricFound",
        "message": "ok",
        "lastTransitionTime": "2026-01-02T03:04:05Z",
        "observedGeneration": 7
    }]);
    let (c, st) = req(&a, Method::Put, &format!("{v2_item}/status"), st);
    assert_eq!(c, 200, "{st}");

    // Read via v1, update a label, PUT back via v1.
    let (c, mut v1) = req(&a, Method::Get, v1_item, Value::Null);
    assert_eq!(c, 200, "{v1}");
    v1["metadata"]["labels"] = json!({"touched": "v1"});
    let (c, v1_put) = req(&a, Method::Put, v1_item, v1);
    assert_eq!(c, 200, "{v1_put}");

    // Read back via v2: observedGeneration MUST still be 7.
    let (c, v2) = req(&a, Method::Get, v2_item, Value::Null);
    assert_eq!(c, 200, "{v2}");
    assert_eq!(v2["metadata"]["labels"]["touched"], "v1");
    assert_eq!(v2["status"]["conditions"][0]["observedGeneration"], 7);
}

// ---------------------------------------------------------------------------
// P1-4: HPA CPU utilization selection & upstream PascalCase behavior REST round-trip
// ---------------------------------------------------------------------------

#[test]
fn hpa_v1_cpu_average_value_before_utilization_and_pascal_behavior_rest() {
    let a = api();
    let v2_col = "/apis/autoscaling/v2/namespaces/ns/horizontalpodautoscalers";
    let v1_col = "/apis/autoscaling/v1/namespaces/ns/horizontalpodautoscalers";

    // (a) CPU AverageValue followed by CPU AverageUtilization.
    let (c, created) = req(
        &a,
        Method::Post,
        v2_col,
        json!({
            "apiVersion": "autoscaling/v2",
            "kind": "HorizontalPodAutoscaler",
            "metadata": {"name": "dual-cpu"},
            "spec": {
                "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"},
                "maxReplicas": 8,
                "metrics": [
                    {
                        "type": "Resource",
                        "resource": {
                            "name": "cpu",
                            "target": {"type": "AverageValue", "averageValue": "500m"}
                        }
                    },
                    {
                        "type": "Resource",
                        "resource": {
                            "name": "cpu",
                            "target": {"type": "Utilization", "averageUtilization": 75}
                        }
                    }
                ]
            }
        }),
    );
    assert_eq!(c, 201, "{created}");
    let (c, mut v1) = req(&a, Method::Get, &format!("{v1_col}/dual-cpu"), Value::Null);
    assert_eq!(c, 200, "{v1}");
    assert_eq!(v1["spec"]["targetCPUUtilizationPercentage"], 75);
    v1["metadata"]["labels"] = json!({"roundtrip": "ok"});
    let (c, put_v1) = req(&a, Method::Put, &format!("{v1_col}/dual-cpu"), v1);
    assert_eq!(c, 200, "{put_v1}");
    let (c, v2) = req(&a, Method::Get, &format!("{v2_col}/dual-cpu"), Value::Null);
    assert_eq!(c, 200, "{v2}");
    let metrics = v2["spec"]["metrics"].as_array().unwrap();
    assert_eq!(metrics.len(), 2, "{v2}");
    assert_eq!(metrics[0]["resource"]["target"]["averageValue"], "500m");
    assert_eq!(metrics[1]["resource"]["target"]["averageUtilization"], 75);

    // (b) Upstream Go PascalCase behavior annotation via v1 POST.
    let behavior_ann = json!({
        "ScaleUp": {
            "StabilizationWindowSeconds": 15,
            "SelectPolicy": "Max",
            "Policies": [{"Type": "Percent", "Value": 50, "PeriodSeconds": 30}]
        },
        "ScaleDown": {
            "StabilizationWindowSeconds": 300,
            "SelectPolicy": "Min",
            "Policies": [{"Type": "Pods", "Value": 2, "PeriodSeconds": 60}]
        }
    })
    .to_string();
    let (c, out) = req(
        &a,
        Method::Post,
        v1_col,
        json!({
            "apiVersion": "autoscaling/v1",
            "kind": "HorizontalPodAutoscaler",
            "metadata": {
                "name": "pascal-beh",
                "annotations": {"autoscaling.alpha.kubernetes.io/behavior": behavior_ann}
            },
            "spec": {
                "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"},
                "maxReplicas": 6,
                "targetCPUUtilizationPercentage": 60
            }
        }),
    );
    assert_eq!(c, 201, "{out}");
    let (c, v2) = req(
        &a,
        Method::Get,
        &format!("{v2_col}/pascal-beh"),
        Value::Null,
    );
    assert_eq!(c, 200, "{v2}");
    assert_eq!(
        v2["spec"]["behavior"]["scaleUp"]["stabilizationWindowSeconds"],
        15
    );
    assert_eq!(v2["spec"]["behavior"]["scaleUp"]["selectPolicy"], "Max");
    assert_eq!(
        v2["spec"]["behavior"]["scaleUp"]["policies"][0]["type"],
        "Percent"
    );
    assert_eq!(
        v2["spec"]["behavior"]["scaleUp"]["policies"][0]["value"],
        50
    );
    assert_eq!(
        v2["spec"]["behavior"]["scaleUp"]["policies"][0]["periodSeconds"],
        30
    );
    assert_eq!(
        v2["spec"]["behavior"]["scaleDown"]["stabilizationWindowSeconds"],
        300
    );
    assert_eq!(
        v2["spec"]["behavior"]["scaleDown"]["policies"][0]["type"],
        "Pods"
    );
    assert_eq!(
        v2["spec"]["behavior"]["scaleDown"]["policies"][0]["value"],
        2
    );
}

// ---------------------------------------------------------------------------
// P1-5: Periodic bookmark never emitted for a partially delivered revision
// ---------------------------------------------------------------------------

struct PartialRevCursor {
    first: Option<WatchEvent>,
    second: Option<WatchEvent>,
    release_second: Arc<AtomicBool>,
    has_more: bool,
}

impl WatchCursor for PartialRevCursor {
    fn poll_event(&mut self, _cx: &mut Context<'_>) -> Poll<Result<WatchEvent, StoreError>> {
        if let Some(ev) = self.first.take() {
            self.has_more = true;
            return Poll::Ready(Ok(ev));
        }
        if self.release_second.load(Ordering::SeqCst) {
            if let Some(ev) = self.second.take() {
                self.has_more = false;
                return Poll::Ready(Ok(ev));
            }
        }
        Poll::Pending
    }

    fn rev_has_more(&self) -> bool {
        self.has_more
    }
}

#[derive(Clone)]
struct PartialRevStore {
    inner: MvccCacher,
    release_second: Arc<AtomicBool>,
    events: Arc<Mutex<(Option<WatchEvent>, Option<WatchEvent>)>>,
}

impl KvStore for PartialRevStore {
    type Watch = PartialRevCursor;

    async fn get(
        &self,
        key: &[u8],
        at_rev: Option<Revision>,
    ) -> Result<(Option<KvEntry>, Revision), StoreError> {
        self.inner.get(key, at_rev).await
    }

    async fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at_rev: Option<Revision>,
    ) -> Result<ListPage, StoreError> {
        self.inner
            .list_page(prefix, start_after, limit, at_rev)
            .await
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        self.inner.txn(req).await
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        self.inner.batch_txn(req).await
    }

    async fn read_index(&self) -> Result<Revision, StoreError> {
        self.inner.read_index().await
    }

    fn subscribe(&self, _prefix: &[u8], _after: Revision) -> Result<Self::Watch, StoreError> {
        let mut g = self.events.lock().unwrap();
        Ok(PartialRevCursor {
            first: g.0.take(),
            second: g.1.take(),
            release_second: Arc::clone(&self.release_second),
            has_more: false,
        })
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.subscribe(prefix, Revision(0))
    }

    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }

    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }

    async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
        self.inner.compact(rev).await
    }
}

fn cm_entry(name: &str, rev: u64) -> KvEntry {
    let mut cm = ConfigMap::default();
    cm.metadata.name = name.to_owned();
    cm.metadata.namespace = "ns".to_owned();
    let mut raw = Vec::new();
    rk_wire::encode_protobuf(&cm, &mut raw).unwrap();
    KvEntry {
        key: Bytes::from(format!("/registry/configmaps/ns/{name}")),
        value: Bytes::from(raw),
        create_rev: Revision(rev),
        mod_rev: Revision(rev),
        version: 1,
    }
}

#[test]
fn periodic_bookmark_blocked_until_multi_event_revision_completes() {
    let inner = MvccCacher::new();
    let r_batch = Revision(10);
    let release = Arc::new(AtomicBool::new(false));
    let ev1 = WatchEvent::Added {
        entry: cm_entry("a", r_batch.get()),
    };
    let ev2 = WatchEvent::Added {
        entry: cm_entry("b", r_batch.get()),
    };
    let store = PartialRevStore {
        inner,
        release_second: Arc::clone(&release),
        events: Arc::new(Mutex::new((Some(ev1), Some(ev2)))),
    };
    let a = ApiPipeline::new(store);
    let id = Identity::new("admin").with_group("system:masters");
    let watch_req = RestRequest {
        method: Method::Get,
        target: "/api/v1/namespaces/ns/configmaps?watch=true&resourceVersion=5&allowWatchBookmarks=true",
        accept: JSON,
        content_type: JSON,
        body: &[],
        identity: &id,
        user_agent: "test",
        raw_items: false,
        if_none_match: "",
        accept_encoding: "",
    };
    let RestReply::Watch(mut w) = block_on(a.handle(&watch_req)) else {
        panic!("expected Watch reply");
    };
    let mut cx = Context::from_waker(core::task::Waker::noop());

    // 1. Poll Event 1 of revision 10 (`rev_has_more() == true`).
    let Poll::Ready(Some(first)) = w.stream.poll_out(&mut cx) else {
        panic!("expected first event of batch");
    };
    assert_eq!(first.event, EventType::Added);
    assert_eq!(first.resource_version, "10");

    // 2. Event 2 is held back (`Pending` with `rev_has_more() == true`):
    //    a periodic bookmark tick MUST NOT emit a bookmark at 10 (or >10)!
    assert!(matches!(w.stream.poll_out(&mut cx), Poll::Pending));
    assert!(
        w.stream.progress_bookmark_at(r_batch).is_none(),
        "must not emit bookmark for partially delivered revision"
    );
    assert!(
        w.stream.progress_bookmark_at(Revision(15)).is_none(),
        "must not emit bookmark past partially delivered revision"
    );
    assert!(w.stream.progress_bookmark().is_none());

    // 3. Release Event 2 (`rev_has_more() == false`).
    release.store(true, Ordering::SeqCst);
    let Poll::Ready(Some(second)) = w.stream.poll_out(&mut cx) else {
        panic!("expected second event of batch");
    };
    assert_eq!(second.event, EventType::Added);
    assert_eq!(second.resource_version, "10");

    // 4. Now revision 10 is complete: periodic bookmark tick succeeds!
    let bm = w
        .stream
        .progress_bookmark_at(Revision(15))
        .expect("bookmark allowed once revision completes");
    assert_eq!(bm.event, EventType::Bookmark);
    assert_eq!(bm.resource_version, "15");
}

// ---------------------------------------------------------------------------
// P1-6: Live store-to-admission synchronization for admissionregistration.k8s.io/v1
// ---------------------------------------------------------------------------

#[test]
fn admission_policy_created_via_rest_immediately_enforces_and_delete_releases() {
    let a = api();
    let vaps = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies";
    let vapbs = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings";
    let maps = "/apis/admissionregistration.k8s.io/v1/mutatingadmissionpolicies";
    let mapbs = "/apis/admissionregistration.k8s.io/v1/mutatingadmissionpolicybindings";
    let pods = "/api/v1/namespaces/ns/pods";

    // Create a ValidatingAdmissionPolicy + Binding via REST.
    let (c, out) = req(
        &a,
        Method::Post,
        vaps,
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": "deny-bad-pods"},
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": {
                    "resourceRules": [{
                        "operations": ["CREATE"],
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "resources": ["pods"]
                    }]
                },
                "validations": [{
                    "expression": "object.metadata.name != 'forbidden'",
                    "message": "pod name forbidden by live VAP"
                }]
            }
        }),
    );
    assert_eq!(c, 201, "{out}");
    let (c, out) = req(
        &a,
        Method::Post,
        vapbs,
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": {"name": "deny-bad-pods-binding"},
            "spec": {
                "policyName": "deny-bad-pods",
                "validationActions": ["Deny"]
            }
        }),
    );
    assert_eq!(c, 201, "{out}");

    // Matching Pod MUST be rejected immediately!
    let pod = |name: &str| {
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": name},
            "spec": {"containers": [{"name": "c", "image": "busybox"}]}
        })
    };
    let (c, denied) = req(&a, Method::Post, pods, pod("forbidden"));
    assert_eq!(c, 422, "expected VAP rejection: {denied}");
    assert!(
        denied["message"]
            .as_str()
            .unwrap_or("")
            .contains("pod name forbidden by live VAP"),
        "{denied}"
    );
    // Non-matching Pod is allowed.
    let (c, ok) = req(&a, Method::Post, pods, pod("allowed"));
    assert_eq!(c, 201, "{ok}");

    // A dry-run delete of the binding changes nothing.
    let (c, dry) = req(
        &a,
        Method::Delete,
        &format!("{vapbs}/deny-bad-pods-binding?dryRun=All"),
        Value::Null,
    );
    assert_eq!(c, 200, "{dry}");
    let (c, still) = req(&a, Method::Post, pods, pod("forbidden"));
    assert_eq!(c, 422, "dry-run delete must not lift the policy: {still}");

    // PATCH (merge) of the stored policy takes effect immediately...
    let admin = Identity::new("admin").with_group("system:masters");
    let (c, patched) = send(
        &a,
        &admin,
        Method::Patch,
        &format!("{vaps}/deny-bad-pods"),
        &json!({"spec": {"validations": [{
            "expression": "object.metadata.name != 'patched'",
            "message": "pod name forbidden by patched VAP"
        }]}}),
        JSON,
        "application/merge-patch+json",
    );
    assert_eq!(c, 200, "{patched}");
    let (c, denied) = req(&a, Method::Post, pods, pod("patched"));
    assert_eq!(c, 422, "patched policy must enforce: {denied}");
    // ...and so does a PUT.
    let mut put = patched;
    put["spec"]["validations"][0]["expression"] = json!("object.metadata.name != 'replaced'");
    let (c, replaced) = req(&a, Method::Put, &format!("{vaps}/deny-bad-pods"), put);
    assert_eq!(c, 200, "{replaced}");
    let (c, ok) = req(&a, Method::Post, pods, pod("patched"));
    assert_eq!(c, 201, "the replaced expression no longer denies it: {ok}");
    let (c, denied) = req(&a, Method::Post, pods, pod("replaced"));
    assert_eq!(c, 422, "replaced policy must enforce: {denied}");

    // An invalid binding is rejected at write time (never stored unenforced).
    let (c, bad) = req(
        &a,
        Method::Post,
        vapbs,
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": {"name": "no-actions"},
            "spec": {"policyName": "deny-bad-pods"}
        }),
    );
    assert_eq!(c, 422, "binding without validationActions: {bad}");

    // Deleting the binding via REST immediately lifts the restriction.
    let (c, del) = req(
        &a,
        Method::Delete,
        &format!("{vapbs}/deny-bad-pods-binding"),
        Value::Null,
    );
    assert_eq!(c, 200, "{del}");
    let (c, now_ok) = req(&a, Method::Post, pods, pod("replaced"));
    assert_eq!(c, 201, "{now_ok}");

    // MutatingAdmissionPolicy + Binding created via REST immediately mutates.
    let (c, out) = req(
        &a,
        Method::Post,
        maps,
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "MutatingAdmissionPolicy",
            "metadata": {"name": "label-pods"},
            "spec": {
                "failurePolicy": "Fail",
                "reinvocationPolicy": "Never",
                "matchConstraints": {
                    "resourceRules": [{
                        "operations": ["CREATE"],
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "resources": ["pods"]
                    }]
                },
                "mutations": [{
                    "patchType": "ApplyConfiguration",
                    "applyConfiguration": {
                        "expression": "Object{metadata: Object.metadata{labels: {'mutated-by': 'live-map'}}}"
                    }
                }]
            }
        }),
    );
    assert_eq!(c, 201, "{out}");
    let (c, out) = req(
        &a,
        Method::Post,
        mapbs,
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "MutatingAdmissionPolicyBinding",
            "metadata": {"name": "label-pods-binding"},
            "spec": {"policyName": "label-pods"}
        }),
    );
    assert_eq!(c, 201, "{out}");
    let (c, mutated) = req(&a, Method::Post, pods, pod("labeled"));
    assert_eq!(c, 201, "{mutated}");
    assert_eq!(mutated["metadata"]["labels"]["mutated-by"], "live-map");
}

// ---------------------------------------------------------------------------
// P1-7: Upstream CSR write protections (create, main update, /approval, /status)
// ---------------------------------------------------------------------------

#[test]
fn csr_write_protections_create_update_approval_and_status() {
    use base64::Engine as _;
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    let a = api();
    let csrs = "/apis/certificates.k8s.io/v1/certificatesigningrequests";
    let (csr_b64, cert_b64) = (b64(CSR_PEM), b64(CERT_PEM));

    let mut extra = BTreeMap::new();
    extra.insert("env".to_owned(), vec!["prod".to_owned()]);
    let alice = Identity {
        username: "alice".to_owned(),
        uid: "u-alice-42".to_owned(),
        groups: vec!["devs".to_owned(), "system:authenticated".to_owned()],
        extra,
    };
    let csr = |name: &str, request: &str, signer: &str| {
        json!({
            "apiVersion": "certificates.k8s.io/v1",
            "kind": "CertificateSigningRequest",
            "metadata": {"name": name},
            "spec": {"request": request, "signerName": signer, "usages": ["client auth"]}
        })
    };
    let conditions = |v: &Value| -> Vec<String> {
        v["status"]["conditions"]
            .as_array()
            .map(|c| {
                c.iter()
                    .map(|c| c["type"].as_str().unwrap_or("").to_owned())
                    .collect()
            })
            .unwrap_or_default()
    };

    // (1a) CREATE validates `spec.request` (PEM, PKCS#10 structure AND the
    //      self-signature) and `spec.signerName`.
    let garbage = b64(
        "-----BEGIN CERTIFICATE REQUEST-----\nTUlJQmtzZWVk\n-----END CERTIFICATE REQUEST-----\n",
    );
    let tampered = b64(&tampered_csr_pem());
    let not_pem = b64("not a pem block");
    for (name, request, signer, field) in [
        (
            "garbage",
            garbage.as_str(),
            "example.com/test",
            "spec.request",
        ),
        (
            "bad-signature",
            tampered.as_str(),
            "example.com/test",
            "spec.request",
        ),
        (
            "not-pem",
            not_pem.as_str(),
            "example.com/test",
            "spec.request",
        ),
        ("no-request", "", "example.com/test", "spec.request"),
        (
            "bad-signer",
            csr_b64.as_str(),
            "invalid-no-slash",
            "spec.signerName",
        ),
        ("no-signer", csr_b64.as_str(), "", "spec.signerName"),
    ] {
        let (c, out) = req_as(
            &a,
            &alice,
            Method::Post,
            csrs,
            &csr(name, request, signer),
            JSON,
        );
        assert_eq!(c, 422, "{name}: {out}");
        assert!(
            out["message"].as_str().unwrap_or("").contains(field),
            "{name} must be rejected on {field}: {out}"
        );
    }

    // (1b) A valid CREATE records the authenticated requester (never the
    //      identity the body claims) and clears status.
    let mut body = csr("csr-1", &csr_b64, "example.com/ksm-test");
    body["spec"]["username"] = json!("spoofed-root");
    body["spec"]["uid"] = json!("spoofed-uid");
    body["spec"]["groups"] = json!(["system:masters"]);
    body["spec"]["extra"] = json!({"spoof": ["yes"]});
    body["status"] = json!({
        "certificate": cert_b64,
        "conditions": [{"type": "Approved", "status": "True"}]
    });
    let (c, created) = req_as(&a, &alice, Method::Post, csrs, &body, JSON);
    assert_eq!(c, 201, "{created}");
    assert_eq!(created["spec"]["username"], "alice");
    assert_eq!(created["spec"]["uid"], "u-alice-42");
    assert_eq!(
        created["spec"]["groups"],
        json!(["devs", "system:authenticated"])
    );
    assert_eq!(created["spec"]["extra"], json!({"env": ["prod"]}));
    assert!(created["status"]["certificate"].is_null(), "{created}");
    assert!(conditions(&created).is_empty(), "{created}");

    // (2) Main UPDATE: `spec` is immutable and `status` is not writable.
    let mut bad_main = created.clone();
    bad_main["spec"]["signerName"] = json!("example.com/other");
    let (c, err) = req(&a, Method::Put, &format!("{csrs}/csr-1"), bad_main);
    assert_eq!(c, 422, "mutating spec on main UPDATE must fail: {err}");

    let mut ok_main = created.clone();
    ok_main["metadata"]["labels"] = json!({"team": "sec"});
    ok_main["status"] = json!({
        "certificate": cert_b64,
        "conditions": [{"type": "Approved", "status": "True"}]
    });
    let (c, after_main) = req(&a, Method::Put, &format!("{csrs}/csr-1"), ok_main);
    assert_eq!(c, 200, "{after_main}");
    assert_eq!(after_main["metadata"]["labels"]["team"], "sec");
    assert!(
        after_main["status"]["certificate"].is_null(),
        "{after_main}"
    );
    assert!(conditions(&after_main).is_empty(), "{after_main}");

    // (3a) `/status` can never approve: an `Approved` condition it carries is
    //      dropped (upstream `preserveConditionInstances`).
    let mut status_approve = after_main.clone();
    status_approve["status"]["conditions"] = json!([{
        "type": "Approved", "status": "True", "reason": "Bypass"
    }]);
    let (c, out) = req(
        &a,
        Method::Put,
        &format!("{csrs}/csr-1/status"),
        status_approve,
    );
    assert_eq!(c, 200, "{out}");
    assert!(
        conditions(&out).is_empty(),
        "approved through /status: {out}"
    );

    // (3b) `/approval` sets `Approved` and nothing else: `spec` and
    //      `status.certificate` in the request are ignored.
    let mut approve = out.clone();
    approve["spec"]["signerName"] = json!("example.com/tampered");
    approve["status"]["certificate"] = json!(cert_b64);
    approve["status"]["conditions"] = json!([{
        "type": "Approved",
        "status": "True",
        "reason": "AutoApproved",
        "lastUpdateTime": "2026-01-02T03:04:05Z",
        "lastTransitionTime": "2026-01-02T03:04:05Z"
    }]);
    let (c, approved) = req(&a, Method::Put, &format!("{csrs}/csr-1/approval"), approve);
    assert_eq!(c, 200, "{approved}");
    assert_eq!(approved["spec"]["signerName"], "example.com/ksm-test");
    assert!(
        approved["status"]["certificate"].is_null(),
        "/approval must not issue a certificate: {approved}"
    );
    assert_eq!(conditions(&approved), ["Approved"]);
    let (c, got) = req(
        &a,
        Method::Get,
        &format!("{csrs}/csr-1/approval"),
        Value::Null,
    );
    assert_eq!(c, 200, "{got}");
    assert_eq!(conditions(&got), ["Approved"]);

    // An approval can be neither withdrawn nor turned into a denial.
    for conds in [
        json!([{"type": "Denied", "status": "True", "reason": "ChangedMind"}]),
        json!([]),
        json!([
            {"type": "Approved", "status": "True"},
            {"type": "Denied", "status": "True"}
        ]),
    ] {
        let mut flip = approved.clone();
        flip["status"]["conditions"] = conds;
        let (c, err) = req(&a, Method::Put, &format!("{csrs}/csr-1/approval"), flip);
        assert_eq!(c, 422, "{err}");
    }

    // (4) `/status` issues the certificate and records `Failed`; `spec` in
    //     the request is ignored and the approval survives a request that
    //     omits it.
    let mut sign = approved.clone();
    sign["spec"]["signerName"] = json!("example.com/tampered");
    sign["status"]["certificate"] = json!(cert_b64);
    sign["status"]["conditions"] = json!([{
        "type": "Failed", "status": "True", "reason": "SignerNote"
    }]);
    let (c, signed) = req(&a, Method::Put, &format!("{csrs}/csr-1/status"), sign);
    assert_eq!(c, 200, "{signed}");
    assert_eq!(signed["spec"]["signerName"], "example.com/ksm-test");
    assert_eq!(signed["status"]["certificate"], cert_b64);
    let mut have = conditions(&signed);
    have.sort();
    assert_eq!(have, ["Approved", "Failed"], "{signed}");

    // An issued certificate is immutable.
    let mut reissue = signed.clone();
    reissue["status"]["certificate"] = json!(b64(
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    ));
    let (c, err) = req(&a, Method::Put, &format!("{csrs}/csr-1/status"), reissue);
    assert_eq!(c, 422, "replacing an issued certificate must fail: {err}");
}

// ---------------------------------------------------------------------------
// P2-1: WatchCloser interrupts in-flight & backpressured watches promptly
// ---------------------------------------------------------------------------

/// Store cursor that reports its own drop. The watch pump owns the cursor,
/// so `live` returning to zero proves the pump task ended, without the
/// client having to read (reading would relieve the backpressure under test).
struct TrackedCursor {
    inner: <MvccCacher as KvStore>::Watch,
    live: Option<Arc<AtomicUsize>>,
}

impl WatchCursor for TrackedCursor {
    fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<Result<WatchEvent, StoreError>> {
        self.inner.poll_event(cx)
    }

    fn rev_has_more(&self) -> bool {
        self.inner.rev_has_more()
    }

    fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
}

impl Drop for TrackedCursor {
    fn drop(&mut self) {
        if let Some(live) = &self.live {
            live.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// [`MvccCacher`] wrapper counting live cursors over ConfigMap keys.
#[derive(Clone)]
struct CursorTrackingStore {
    inner: MvccCacher,
    live: Arc<AtomicUsize>,
}

impl CursorTrackingStore {
    fn track(&self, prefix: &[u8], inner: <MvccCacher as KvStore>::Watch) -> TrackedCursor {
        let tracked = prefix.windows(10).any(|w| w == b"configmaps");
        let live = tracked.then(|| {
            self.live.fetch_add(1, Ordering::SeqCst);
            Arc::clone(&self.live)
        });
        TrackedCursor { inner, live }
    }
}

impl KvStore for CursorTrackingStore {
    type Watch = TrackedCursor;

    async fn get(
        &self,
        key: &[u8],
        at_rev: Option<Revision>,
    ) -> Result<(Option<KvEntry>, Revision), StoreError> {
        self.inner.get(key, at_rev).await
    }

    async fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at_rev: Option<Revision>,
    ) -> Result<ListPage, StoreError> {
        self.inner
            .list_page(prefix, start_after, limit, at_rev)
            .await
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        self.inner.txn(req).await
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        self.inner.batch_txn(req).await
    }

    async fn read_index(&self) -> Result<Revision, StoreError> {
        self.inner.read_index().await
    }

    fn subscribe(&self, prefix: &[u8], after: Revision) -> Result<Self::Watch, StoreError> {
        Ok(self.track(prefix, self.inner.subscribe(prefix, after)?))
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        Ok(self.track(prefix, self.inner.watch_list(prefix)?))
    }

    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }

    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }

    async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
        self.inner.compact(rev).await
    }
}

/// Waits (bounded) until `live` equals `want`.
async fn wait_live(live: &AtomicUsize, want: usize, what: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while live.load(Ordering::SeqCst) != want {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what}: {} live ConfigMap watch cursors, want {want}",
            live.load(Ordering::SeqCst)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_closer_ends_backpressured_watch_stream() {
    let live = Arc::new(AtomicUsize::new(0));
    let store = CursorTrackingStore {
        inner: MvccCacher::new(),
        live: Arc::clone(&live),
    };
    let pipe = Arc::new(ApiPipeline::new(store));
    let handle = ApiServer::new(Arc::clone(&pipe))
        .with_bookmark_interval(Duration::from_secs(60))
        .bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = handle.local_addr();
    let closer = handle.watch_closer();

    // Open an HTTP/1.1 watch on configmaps and read only the response head.
    // A fixed, small receive buffer turns receive-window autotuning off, so
    // the kernel can absorb only a few MiB (the server's send buffer) once
    // the client stops reading.
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(64 * 1024).unwrap();
    let mut conn = sock.connect(addr).await.unwrap();
    let http_req = format!(
        "GET /api/v1/namespaces/ns/configmaps?watch=true HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    );
    conn.write_all(http_req.as_bytes()).await.unwrap();
    let mut hdr = Vec::new();
    let mut byte = [0u8; 1];
    while !hdr.ends_with(b"\r\n\r\n") {
        conn.read_exact(&mut byte).await.unwrap();
        hdr.push(byte[0]);
    }
    let hdr_str = String::from_utf8_lossy(&hdr);
    assert!(hdr_str.starts_with("HTTP/1.1 200"), "{hdr_str}");
    wait_live(&live, 1, "watch pump did not start").await;

    // Stop reading and write ~32 MiB of events: far more than the loopback
    // socket buffers plus the pump's bounded channel can absorb, so the pump
    // ends up parked inside its bounded send with the client not reading.
    const EVENTS: usize = 1024;
    const PAD: usize = 32 * 1024;
    let id = Identity::new("admin").with_group("system:masters");
    let w = rk_apiserver::WriteOpts::new(&id, false);
    let pad = "x".repeat(PAD);
    for i in 0..EVENTS {
        let mut cm = ConfigMap::default();
        cm.metadata.name = format!("cm-{i}");
        cm.data = Some([("pad".to_owned(), pad.clone())].into());
        pipe.create("ns", cm, &w).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        live.load(Ordering::SeqCst),
        1,
        "the watch must still be open before end_watches()"
    );

    // `end_watches()` must end the pump although nothing drains the stream:
    // the cursor it owns is dropped while the client still has not read a
    // single event byte.
    closer.end_watches();
    wait_live(
        &live,
        0,
        "backpressured watch pump must end on WatchCloser::end_watches() without the client reading",
    )
    .await;

    // The connection then closes cleanly once the client drains it. Most
    // events were never delivered, which proves the stream really was
    // backpressured when it was ended.
    let mut tail = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), conn.read_to_end(&mut tail))
        .await
        .expect("ended watch stream must close once drained")
        .unwrap();
    assert!(
        tail.len() < EVENTS * PAD / 2,
        "watch was not backpressured: {} of at least {} bytes delivered",
        tail.len(),
        EVENTS * PAD
    );

    handle.shutdown().await;
}

// ---------------------------------------------------------------------------
// P2-6: Job generateName retry regenerates labels & validates selector
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct FailFirstCreateStore {
    inner: MvccCacher,
    fails_left: Arc<AtomicUsize>,
}

impl KvStore for FailFirstCreateStore {
    type Watch = <MvccCacher as KvStore>::Watch;

    async fn get(
        &self,
        key: &[u8],
        at_rev: Option<Revision>,
    ) -> Result<(Option<KvEntry>, Revision), StoreError> {
        self.inner.get(key, at_rev).await
    }

    async fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at_rev: Option<Revision>,
    ) -> Result<ListPage, StoreError> {
        self.inner
            .list_page(prefix, start_after, limit, at_rev)
            .await
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        loop {
            let cur = self.fails_left.load(Ordering::SeqCst);
            if cur == 0 {
                break;
            }
            if self
                .fails_left
                .compare_exchange(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return Ok(TxnOutcome::Conflict {
                    rev: self.inner.current_revision(),
                    current: None,
                });
            }
        }
        self.inner.txn(req).await
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        self.inner.batch_txn(req).await
    }

    async fn read_index(&self) -> Result<Revision, StoreError> {
        self.inner.read_index().await
    }

    fn subscribe(&self, prefix: &[u8], after: Revision) -> Result<Self::Watch, StoreError> {
        self.inner.subscribe(prefix, after)
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.inner.watch_list(prefix)
    }

    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }

    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }

    async fn compact(&self, rev: Revision) -> Result<Revision, StoreError> {
        self.inner.compact(rev).await
    }
}

#[test]
fn job_generate_name_retry_regenerates_labels_and_validates_selector() {
    let store = FailFirstCreateStore {
        inner: MvccCacher::new(),
        fails_left: Arc::new(AtomicUsize::new(1)),
    };
    let a = ApiPipeline::new(store);
    let jobs = "/apis/batch/v1/namespaces/ns/jobs";

    // (1) First generateName collides (`AlreadyExists`); retry MUST stamp the
    //     final generated name into both `job-name` and `batch.kubernetes.io/job-name`.
    let (c, created) = req(
        &a,
        Method::Post,
        jobs,
        json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"generateName": "work-"},
            "spec": {
                "template": {
                    "spec": {
                        "restartPolicy": "Never",
                        "containers": [{"name": "c", "image": "busybox"}]
                    }
                }
            }
        }),
    );
    assert_eq!(c, 201, "{created}");
    let name = created["metadata"]["name"].as_str().unwrap();
    let uid = created["metadata"]["uid"].as_str().unwrap();
    assert!(name.starts_with("work-"), "{name}");
    assert_eq!(
        created["spec"]["template"]["metadata"]["labels"]["job-name"],
        name
    );
    assert_eq!(
        created["spec"]["template"]["metadata"]["labels"]["batch.kubernetes.io/job-name"],
        name
    );
    assert_eq!(
        created["spec"]["selector"]["matchLabels"]["batch.kubernetes.io/controller-uid"],
        uid
    );

    // (2) Custom selector without `manualSelector: true` rejected.
    let (c, err) = req(
        &a,
        Method::Post,
        jobs,
        json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"name": "bad-auto-sel"},
            "spec": {
                "selector": {"matchLabels": {"app": "x"}},
                "template": {
                    "metadata": {"labels": {"app": "x"}},
                    "spec": {"restartPolicy": "Never", "containers": [{"name": "c", "image": "busybox"}]}
                }
            }
        }),
    );
    assert_eq!(
        c, 422,
        "custom selector without manualSelector must fail: {err}"
    );

    // (3) Conflicting `job-name` template label rejected.
    let (c, err) = req(
        &a,
        Method::Post,
        jobs,
        json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"name": "bad-label"},
            "spec": {
                "template": {
                    "metadata": {"labels": {"job-name": "someone-else"}},
                    "spec": {"restartPolicy": "Never", "containers": [{"name": "c", "image": "busybox"}]}
                }
            }
        }),
    );
    assert_eq!(
        c, 422,
        "conflicting job-name template label must fail: {err}"
    );

    // (4) `manualSelector: true` with mismatched template labels rejected.
    let (c, err) = req(
        &a,
        Method::Post,
        jobs,
        json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"name": "bad-manual"},
            "spec": {
                "manualSelector": true,
                "selector": {"matchLabels": {"app": "want"}},
                "template": {
                    "metadata": {"labels": {"app": "other"}},
                    "spec": {"restartPolicy": "Never", "containers": [{"name": "c", "image": "busybox"}]}
                }
            }
        }),
    );
    assert_eq!(c, 422, "mismatched manualSelector must fail: {err}");

    // (5) `manualSelector: true` with matching template labels succeeds.
    let (c, ok) = req(
        &a,
        Method::Post,
        jobs,
        json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"name": "ok-manual"},
            "spec": {
                "manualSelector": true,
                "selector": {"matchLabels": {"app": "want"}},
                "template": {
                    "metadata": {"labels": {"app": "want"}},
                    "spec": {"restartPolicy": "Never", "containers": [{"name": "c", "image": "busybox"}]}
                }
            }
        }),
    );
    assert_eq!(c, 201, "{ok}");
}

// ---------------------------------------------------------------------------
// P2-7: HPA discovery shared storageVersionHash & v2 Table embeds v2 object
// ---------------------------------------------------------------------------

#[test]
fn hpa_discovery_hashes_v2_storage_gvk_and_v2_table_embeds_v2_object() {
    let a = api();
    let (c, d1) = req(&a, Method::Get, "/apis/autoscaling/v1", Value::Null);
    assert_eq!(c, 200, "{d1}");
    let (c, d2) = req(&a, Method::Get, "/apis/autoscaling/v2", Value::Null);
    assert_eq!(c, 200, "{d2}");
    let h1 = d1["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "horizontalpodautoscalers")
        .unwrap()["storageVersionHash"]
        .as_str()
        .unwrap();
    let h2 = d2["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "horizontalpodautoscalers")
        .unwrap()["storageVersionHash"]
        .as_str()
        .unwrap();
    assert_eq!(
        h1, h2,
        "v1 and v2 HPA must share autoscaling/v2 storageVersionHash"
    );
    assert_eq!(
        h2,
        rk_apiserver::catalog::storage_version_hash("autoscaling", "v2", "HorizontalPodAutoscaler")
    );

    // Create a v2 HPA and request it as a Table with `includeObject=Object`.
    let v2_col = "/apis/autoscaling/v2/namespaces/ns/horizontalpodautoscalers";
    let (c, created) = req(
        &a,
        Method::Post,
        v2_col,
        json!({
            "apiVersion": "autoscaling/v2",
            "kind": "HorizontalPodAutoscaler",
            "metadata": {"name": "tbl"},
            "spec": {
                "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"},
                "maxReplicas": 4,
                "metrics": [{
                    "type": "External",
                    "external": {
                        "metric": {"name": "qps"},
                        "target": {"type": "Value", "value": "50"}
                    }
                }]
            }
        }),
    );
    assert_eq!(c, 201, "{created}");

    let admin = Identity::new("admin").with_group("system:masters");
    let (c, table) = req_as(
        &a,
        &admin,
        Method::Get,
        &format!("{v2_col}/tbl?includeObject=Object"),
        &Value::Null,
        TABLE_ACCEPT,
    );
    assert_eq!(c, 200, "{table}");
    let embedded = &table["rows"][0]["object"];
    assert_eq!(
        embedded["apiVersion"], "autoscaling/v2",
        "v2 Table includeObject=Object must embed autoscaling/v2 object: {embedded}"
    );
    assert_eq!(embedded["kind"], "HorizontalPodAutoscaler");
    assert_eq!(embedded["spec"]["metrics"][0]["type"], "External");
    assert!(
        embedded["metadata"]["annotations"].is_null(),
        "v2 Table object must not leak synthesized v1 annotations: {embedded}"
    );
}
