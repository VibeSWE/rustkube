//! Consolidated integration test suite for `rk-controller-runtime`:
//! expectations, `client-go` Lease wire interop, informer-wired `Controller`,
//! and live vs dry-run `WriteSink`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use core::time::Duration;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rk_api_coordination::{Lease, LeaseSpec};
use rk_api_meta::{MicroTime, ObjectMeta};
use rk_client_api::mock::{MockClient, MockWatchStream};
use rk_client_api::{
    ClientError, ClientWatchEvent, CollectionRef, ContentFormat, CreateOptions,
    DeleteCollectionOptions, DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody,
    GetOptions, GroupVersionKind, GroupVersionResource, Identity, ListOptions, ListResult,
    NamespaceScope, ObjectRef, PatchBody, PatchOptions, RawObject, RequestContext, ResourceObject,
    RkClient, Subresource, UpdateOptions, WatchOptions, watch_typed_mapped,
};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ControllerErrorKind, ControllerExpectations,
    ControllerWriteSink, DEFAULT_EXPECTATIONS_TIMEOUT, DryRunOp, DryRunWriteSink, ElectionStep,
    LeaderElectionConfig, LeaseElector, LeaseResource, LiveWriteSink, ManualRuntimeClock,
    ReconcileAction, ReconcileContext, Reconciler, RuntimeClock, WriteSink,
};
use rk_informer::{
    InformerClock, InformerConfig, ManualClock as InformerManualClock, ObjectKey,
    SharedIndexInformer, ShutdownController,
};
use rk_workqueue::{ManualClock as QueueManualClock, QueueClock};

/// Thin wrapper around [`MockClient`] that assigns a non-empty server
/// `metadata.uid` on `Lease` CREATE (matching real Kubernetes apiserver
/// behavior).
#[derive(Clone)]
struct UidMockClient {
    inner: MockClient,
    next_uid: Arc<AtomicUsize>,
}

impl UidMockClient {
    fn new() -> Self {
        Self {
            inner: MockClient::with_format(ContentFormat::Json),
            next_uid: Arc::new(AtomicUsize::new(1)),
        }
    }
}

impl RkClient for UidMockClient {
    type Watch = MockWatchStream;
    type TypedWatch<T: ResourceObject> = rk_client_api::MappedWatchStream<Self::Watch, T>;

    fn preferred_format(&self) -> ContentFormat {
        self.inner.preferred_format()
    }

    async fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner.get(ctx, target, opts).await
    }

    async fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        self.inner.list(ctx, collection, opts).await
    }

    async fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        let body = if collection.gvr == LeaseResource::gvr() {
            let mut lease = LeaseResource::decode(&body)?;
            if lease.0.metadata.uid.is_empty() {
                let id = self.next_uid.fetch_add(1, Ordering::SeqCst);
                lease.0.metadata.uid = format!("mock-lease-uid-{id}");
            }
            lease.encode(self.inner.preferred_format())?
        } else {
            body
        };
        self.inner.create(ctx, collection, body, opts).await
    }

    async fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner.update(ctx, target, body, opts).await
    }

    async fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner.patch(ctx, target, patch, opts).await
    }

    async fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ClientError> {
        self.inner.delete(ctx, target, opts).await
    }

    async fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ClientError> {
        self.inner.delete_collection(ctx, collection, opts).await
    }

    async fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> Result<Self::Watch, ClientError> {
        self.inner.watch(ctx, collection, opts).await
    }

    async fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner
            .get_subresource(ctx, target, subresource, opts)
            .await
    }

    async fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner
            .update_subresource(ctx, target, subresource, body, opts)
            .await
    }

    async fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner
            .patch_subresource(ctx, target, subresource, patch, opts)
            .await
    }

    async fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        self.inner
            .create_subresource(ctx, target, subresource, body, opts)
            .await
    }

    async fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> Result<Self::TypedWatch<T>, ClientError> {
        watch_typed_mapped(self, ctx, namespace, opts).await
    }
}

/// Minimal typed `Pod` for end-to-end informer + controller + write-sink tests.
#[derive(Clone, Debug, Default, PartialEq)]
struct TestPod {
    meta: ObjectMeta,
    phase: String,
}

impl ResourceObject for TestPod {
    fn gvr() -> GroupVersionResource {
        GroupVersionResource::core_v1("pods")
    }

    fn gvk() -> GroupVersionKind {
        GroupVersionKind::core_v1("Pod")
    }

    fn is_namespaced() -> bool {
        true
    }

    fn metadata(&self) -> &ObjectMeta {
        &self.meta
    }

    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.meta
    }

    fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
        let s = format!(
            "{}|{}|{}|{}",
            self.meta.namespace, self.meta.name, self.meta.resource_version, self.phase
        );
        Ok(EncodedBody::new(format, s))
    }

    fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
        let s =
            core::str::from_utf8(body.as_slice()).map_err(|e| ClientError::codec(e.to_string()))?;
        let parts: Vec<&str> = s.splitn(4, '|').collect();
        if parts.len() != 4 {
            return Err(ClientError::codec("bad TestPod"));
        }
        Ok(Self {
            meta: ObjectMeta {
                namespace: parts[0].to_owned(),
                name: parts[1].to_owned(),
                resource_version: parts[2].to_owned(),
                ..ObjectMeta::default()
            },
            phase: parts[3].to_owned(),
        })
    }
}

#[test]
fn expectations_creations_deletions_and_monotonic_ttl_expiry() {
    assert_eq!(DEFAULT_EXPECTATIONS_TIMEOUT, Duration::from_secs(300));
    let clock = ManualRuntimeClock::paused();
    let exp = ControllerExpectations::with_ttl(
        DEFAULT_EXPECTATIONS_TIMEOUT,
        RuntimeClock::Manual(Arc::clone(&clock)),
    )
    .expect("valid ttl");

    let key = ObjectKey::namespaced("default", "rs-web");
    assert!(exp.satisfied_expectations(&key));

    // Expect 3 pod creations.
    exp.expect_creations(key.clone(), 3);
    assert!(!exp.satisfied_expectations(&key));
    assert_eq!(exp.len(), 1);

    // Huge NTP wall-clock jump forward must NOT expire monotonic TTL.
    clock.jump_wall_secs(3_600);
    assert!(!exp.satisfied_expectations(&key));

    exp.creation_observed(&key);
    exp.creation_observed(&key);
    assert!(!exp.satisfied_expectations(&key));
    let snap = exp.get_expectations(&key).expect("tracked");
    assert_eq!(
        (snap.adds, snap.dels, snap.fulfilled, snap.expired),
        (1, 0, false, false)
    );

    exp.creation_observed(&key);
    assert!(exp.satisfied_expectations(&key));
    // Auto-removed once fulfilled so completed keys never accumulate.
    assert!(exp.is_empty());

    // Expect 2 deletions, let 1 go unobserved, then advance monotonic clock to TTL.
    exp.expect_deletions(key.clone(), 2);
    exp.deletion_observed(&key);
    assert!(!exp.satisfied_expectations(&key));

    clock.advance(Duration::from_secs(299));
    assert!(!exp.satisfied_expectations(&key));
    clock.advance(Duration::from_secs(1));
    let snap2 = exp.get_expectations(&key).expect("tracked before eviction");
    assert!(snap2.expired);
    assert!(exp.satisfied_expectations(&key));
    // Auto-removed once expired on satisfied_expectations check!
    assert!(exp.is_empty());
    assert!(exp.get_expectations(&key).is_none());

    exp.delete_expectations(&key);
    assert!(exp.is_empty());
    assert!(exp.satisfied_expectations(&key));
}

/// `remaining_ttl` counts down from the timestamp recorded when the
/// expectations were SET (a retry never gets a fresh full TTL), reports
/// `ZERO` once expired, and `None` when nothing is pending.
#[test]
fn expectations_remaining_ttl_counts_from_the_recorded_timestamp() {
    let clock = ManualRuntimeClock::paused();
    let exp = ControllerExpectations::with_ttl(
        Duration::from_secs(300),
        RuntimeClock::Manual(Arc::clone(&clock)),
    )
    .expect("valid ttl");
    let key = ObjectKey::namespaced("default", "rs-web");
    assert_eq!(exp.remaining_ttl(&key), None);
    exp.expect_creations(key.clone(), 2);
    clock.advance(Duration::from_secs(240));
    exp.creation_observed(&key);
    assert_eq!(exp.remaining_ttl(&key), Some(Duration::from_secs(60)));
    clock.advance(Duration::from_secs(61));
    assert_eq!(exp.remaining_ttl(&key), Some(Duration::ZERO));
    exp.creation_observed(&key);
    assert_eq!(exp.remaining_ttl(&key), None, "fulfilled: nothing pending");
}

#[test]
fn expectations_bounds_memory_via_fulfillment_eviction_and_periodic_sweep() {
    let clock = ManualRuntimeClock::paused();
    let exp = ControllerExpectations::with_ttl(
        Duration::from_secs(10),
        RuntimeClock::Manual(Arc::clone(&clock)),
    )
    .expect("valid ttl");

    // Abandoned keys expire after TTL and are periodically swept on set_expectations.
    for i in 0..100usize {
        exp.expect_creations(
            ObjectKey::namespaced("default", format!("abandoned-{i}")),
            1,
        );
    }
    assert_eq!(exp.len(), 100);

    clock.advance(Duration::from_secs(10));
    // Perform 64 new set_expectations writes -> triggers periodic sweep removing all 100 expired keys!
    for i in 0..64usize {
        exp.expect_creations(ObjectKey::namespaced("default", format!("active-{i}")), 1);
    }
    assert_eq!(
        exp.len(),
        64,
        "periodic sweep must evict all 100 abandoned expired keys"
    );

    // Fulfilling every active key immediately evicts it.
    for i in 0..64usize {
        exp.creation_observed(&ObjectKey::namespaced("default", format!("active-{i}")));
    }
    assert!(exp.is_empty());
}

#[test]
fn lease_resource_roundtrips_json_and_protobuf_wire_formats() {
    let t = MicroTime::parse("2026-06-15T12:34:56.123456Z").expect("valid microtime");
    let lease = Lease {
        type_meta: rk_api_meta::TypeMeta::default(),
        metadata: ObjectMeta {
            namespace: "kube-system".to_owned(),
            name: "kube-controller-manager".to_owned(),
            resource_version: "42".to_owned(),
            ..ObjectMeta::default()
        },
        spec: LeaseSpec {
            holder_identity: Some("kcm-node-a".to_owned()),
            lease_duration_seconds: Some(15),
            acquire_time: Some(t),
            renew_time: Some(t),
            lease_transitions: Some(3),
            strategy: None,
            preferred_holder: None,
        },
    };
    let res = LeaseResource(lease);

    for fmt in [ContentFormat::Json, ContentFormat::Protobuf] {
        let encoded = res.encode(fmt).expect("encode");
        let decoded = LeaseResource::decode(&encoded).expect("decode");
        assert_eq!(decoded.0.metadata.namespace, "kube-system");
        assert_eq!(decoded.0.metadata.name, "kube-controller-manager");
        assert_eq!(decoded.0.metadata.resource_version, "42");
        assert_eq!(
            decoded.0.spec.holder_identity.as_deref(),
            Some("kcm-node-a")
        );
        assert_eq!(decoded.0.spec.lease_duration_seconds, Some(15));
        assert_eq!(decoded.0.spec.acquire_time, Some(t));
        assert_eq!(decoded.0.spec.renew_time, Some(t));
        assert_eq!(decoded.0.spec.lease_transitions, Some(3));
    }
}

#[tokio::test]
async fn lease_elector_client_go_interop_and_transition_semantics() {
    // Seed an exact upstream client-go JSON Lease held by "client-go-kcm-1".
    let mock = MockClient::with_format(ContentFormat::Json);
    let target = ObjectRef::namespaced(
        LeaseResource::gvr(),
        "kube-system",
        "kube-controller-manager",
    );
    let client_go_json = br#"{
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": {
            "name": "kube-controller-manager",
            "namespace": "kube-system",
            "uid": "client-go-lease-uid-1",
            "resourceVersion": "100"
        },
        "spec": {
            "holderIdentity": "client-go-kcm-1",
            "leaseDurationSeconds": 15,
            "acquireTime": "2026-01-01T00:00:00.000000Z",
            "renewTime": "2026-01-01T00:00:00.000000Z",
            "leaseTransitions": 7
        }
    }"#;
    mock.seed_object(
        &target,
        RawObject::new(ContentFormat::Json, &client_go_json[..]),
    )
    .expect("seed client-go lease");

    let clock = ManualRuntimeClock::paused();
    let cfg = LeaderElectionConfig::kube_system("kube-controller-manager", "rk-kcm-2")
        .with_clock(RuntimeClock::Manual(Arc::clone(&clock)));
    let elector = LeaseElector::new(mock.clone(), cfg).expect("elector");

    // First observation: must respect client-go's lease even if NTP jumps +1 hour!
    let step = elector.try_acquire_or_renew().await;
    assert!(matches!(
        step,
        ElectionStep::Observed { ref holder, lease_transitions: 7 }
        if holder.as_deref() == Some("client-go-kcm-1")
    ));
    assert_eq!(
        elector.observed_leader().as_deref(),
        Some("client-go-kcm-1")
    );

    clock.jump_wall_secs(3_600);
    clock.advance(Duration::from_secs(14));
    let step2 = elector.try_acquire_or_renew().await;
    assert!(matches!(step2, ElectionStep::Observed { .. }));

    // Simulate client-go renewing at t=14s -> must reset our monotonic expiry timer!
    let client_go_renewed = br#"{
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": {
            "name": "kube-controller-manager",
            "namespace": "kube-system",
            "uid": "client-go-lease-uid-1",
            "resourceVersion": "101"
        },
        "spec": {
            "holderIdentity": "client-go-kcm-1",
            "leaseDurationSeconds": 15,
            "acquireTime": "2026-01-01T00:00:00.000000Z",
            "renewTime": "2026-01-01T00:00:14.000000Z",
            "leaseTransitions": 7
        }
    }"#;
    mock.seed_object(
        &target,
        RawObject::new(ContentFormat::Json, &client_go_renewed[..]),
    )
    .expect("renew client-go lease");

    // Observe renewal at t=14s, then advance 10s (t=24s): still valid (< 15s since t=14s).
    assert!(matches!(
        elector.try_acquire_or_renew().await,
        ElectionStep::Observed { .. }
    ));
    clock.advance(Duration::from_secs(10));
    assert!(matches!(
        elector.try_acquire_or_renew().await,
        ElectionStep::Observed { .. }
    ));

    // Advance +5s (15s since renewal at t=14s): client-go expired -> clean takeover!
    clock.advance(Duration::from_secs(5));
    let term = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected Acquired, got {other:?}"),
    };
    assert_eq!(term.holder_identity(), "rk-kcm-2");
    assert_eq!(term.lease_transitions(), 8); // incremented from 7 -> 8 on takeover!
    assert!(term.is_valid());

    // Self-renewal must NOT increment leaseTransitions (stays 8) and keeps acquireTime!
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let before: LeaseResource = mock
        .get_typed(
            &ctx,
            NamespaceScope::namespaced("kube-system"),
            "kube-controller-manager",
            &Default::default(),
        )
        .await
        .expect("get after acquire");
    let orig_acquire_time = before.0.spec.acquire_time;

    clock.advance(Duration::from_secs(2));
    let renewed = match elector.try_acquire_or_renew().await {
        ElectionStep::Renewed(t) => t,
        other => panic!("expected Renewed, got {other:?}"),
    };
    assert_eq!(renewed.lease_transitions(), 8);

    let after: LeaseResource = mock
        .get_typed(
            &ctx,
            NamespaceScope::namespaced("kube-system"),
            "kube-controller-manager",
            &Default::default(),
        )
        .await
        .expect("get after renew");
    assert_eq!(after.0.spec.lease_transitions, Some(8));
    assert_eq!(after.0.spec.acquire_time, orig_acquire_time);
    assert!(after.0.spec.renew_time > orig_acquire_time);
}

#[tokio::test]
async fn lease_elector_404_create_and_pre_expiry_revocation() {
    let mock = UidMockClient::new();
    let clock = ManualRuntimeClock::paused();
    let cfg = LeaderElectionConfig::kube_system("sched-lease", "rk-sched-1")
        .with_timings(
            Duration::from_secs(15),
            Duration::from_secs(10),
            Duration::from_secs(2),
        )
        .with_clock(RuntimeClock::Manual(Arc::clone(&clock)));
    let elector = LeaseElector::new(mock.clone(), cfg).expect("elector");

    // 404 NotFound -> Create with leaseTransitions = 0.
    let term = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected Acquired on 404 create, got {other:?}"),
    };
    assert_eq!(term.lease_transitions(), 0);
    assert!(term.is_valid());
    let term_sig = term.shutdown_signal();
    assert!(!term_sig.is_triggered());

    // Advance 9s (< renew_deadline 10s): write gate still open.
    clock.advance(Duration::from_secs(9));
    assert!(term.check_write_gate().is_ok());

    // Advance +1s (10s == renew_deadline, 5s BEFORE lease_duration 15s!):
    // write gate MUST immediately reject and cancel the term's shutdown signal!
    clock.advance(Duration::from_secs(1));
    let err = term
        .check_write_gate()
        .expect_err("gate must close at renew_deadline");
    assert_eq!(err.kind(), ControllerErrorKind::LeaseLost);
    assert!(!term.is_valid());
    assert!(term_sig.is_triggered());
}

struct RecordingReconciler<S> {
    sink: S,
    seen: Arc<Mutex<Vec<(ObjectKey, usize)>>>,
    fail_once: Arc<Mutex<bool>>,
    requeue_after_once: Arc<Mutex<bool>>,
    done_count: Arc<AtomicUsize>,
}

impl<S: WriteSink + 'static> Reconciler<ObjectKey> for RecordingReconciler<S> {
    async fn reconcile(
        &self,
        key: ObjectKey,
        ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        let _token = ctx.check_lease()?;
        self.seen
            .lock()
            .unwrap()
            .push((key.clone(), ctx.requeue_count()));

        // Exercise error backoff once for pod-retry.
        if key.name() == "pod-retry" {
            let mut flag = self.fail_once.lock().unwrap();
            if *flag {
                *flag = false;
                return Err(ControllerError::reconcile("transient error"));
            }
        }
        // Exercise explicit RequeueAfter once for pod-delay.
        if key.name() == "pod-delay" {
            let mut flag = self.requeue_after_once.lock().unwrap();
            if *flag {
                *flag = false;
                return Ok(ReconcileAction::RequeueAfter(Duration::from_millis(50)));
            }
        }

        // Issue a status update through the configured WriteSink.
        let pod = TestPod {
            meta: ObjectMeta {
                namespace: key.namespace().to_owned(),
                name: key.name().to_owned(),
                ..ObjectMeta::default()
            },
            phase: "Running".to_owned(),
        };
        let req_ctx = RequestContext::new(Identity::kube_controller_manager());
        let _updated = self
            .sink
            .update_status(&req_ctx, &pod, &UpdateOptions::default())
            .await?;

        self.done_count.fetch_add(1, Ordering::SeqCst);
        Ok(ReconcileAction::Done)
    }
}

#[tokio::test]
async fn controller_wires_informer_to_workqueue_and_dry_run_sink() {
    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (watch_handle, watch_stream) = MockWatchStream::pair();
    api_mock.enqueue_watch(watch_stream);

    // Seed one pod in initial list.
    let pod1 = TestPod {
        meta: ObjectMeta {
            namespace: "default".to_owned(),
            name: "pod-retry".to_owned(),
            resource_version: "1".to_owned(),
            ..ObjectMeta::default()
        },
        phase: "Pending".to_owned(),
    };
    api_mock
        .seed_object(
            &pod1.object_ref().unwrap(),
            RawObject::from_body(pod1.encode(ContentFormat::Json).unwrap())
                .with_resource_version("1"),
        )
        .expect("seed pod1");

    let inf_clock = InformerManualClock::paused();
    let informer = SharedIndexInformer::<TestPod>::new(
        InformerConfig::new().with_clock(InformerClock::Manual(Arc::clone(&inf_clock))),
    )
    .expect("informer");

    let q_clock = QueueManualClock::paused();
    let dry_run = DryRunWriteSink::with_format(ContentFormat::Json);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let done_count = Arc::new(AtomicUsize::new(0));
    let reconciler = RecordingReconciler {
        sink: ControllerWriteSink::<MockClient>::DryRun(dry_run.clone()),
        seen: Arc::clone(&seen),
        fail_once: Arc::new(Mutex::new(true)),
        requeue_after_once: Arc::new(Mutex::new(true)),
        done_count: Arc::clone(&done_count),
    };

    let ctrl_cfg = ControllerConfig::new("pod-controller")
        .with_max_concurrent_reconciles(2)
        .with_clock(QueueClock::Manual(Arc::clone(&q_clock)));
    let controller = Arc::new(Controller::new(reconciler, ctrl_cfg).expect("controller"));
    controller.watch_informer_keys(&informer);

    let shutdown = ShutdownController::new();
    let inf_handle = {
        let informer = informer.clone();
        let client = api_mock.clone();
        let sig = shutdown.signal();
        tokio::spawn(async move { informer.run(&client, sig).await })
    };
    let ctrl_handle = {
        let controller = Arc::clone(&controller);
        let sig = shutdown.signal();
        tokio::spawn(async move { controller.run(sig).await })
    };

    informer.wait_for_sync().await.expect("informer synced");

    // Push a second pod over the watch stream (exercises RequeueAfter).
    let pod2 = TestPod {
        meta: ObjectMeta {
            namespace: "default".to_owned(),
            name: "pod-delay".to_owned(),
            resource_version: "2".to_owned(),
            ..ObjectMeta::default()
        },
        phase: "Pending".to_owned(),
    };
    watch_handle.push_event(ClientWatchEvent::Added(
        RawObject::from_body(pod2.encode(ContentFormat::Json).unwrap()).with_resource_version("2"),
    ));

    // Wait for initial attempts to enter delay heap, then advance virtual queue clock!
    tokio::time::timeout(Duration::from_secs(2), async {
        while done_count.load(Ordering::SeqCst) < 2 {
            q_clock.advance(Duration::from_millis(10));
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("both pods must finish reconciling");

    assert_eq!(done_count.load(Ordering::SeqCst), 2);
    // DryRunWriteSink must have recorded both status updates without issuing ANY writes to api_mock!
    let writes = dry_run.recorded_writes();
    assert_eq!(writes.len(), 2);
    assert!(
        writes
            .iter()
            .all(|w| matches!(w.op, DryRunOp::UpdateSubresource { .. }))
    );

    let api_calls = api_mock.recorded_calls();
    assert!(
        api_calls.iter().all(|c| matches!(
            c.verb,
            rk_client_api::mock::MockVerb::List | rk_client_api::mock::MockVerb::Watch
        )),
        "dry-run controller must never send mutations to API server: {api_calls:?}"
    );

    watch_handle.close();
    shutdown.shutdown();
    let stats = ctrl_handle.await.unwrap().expect("controller clean stop");
    inf_handle.await.unwrap().expect("informer clean stop");

    assert_eq!(stats.succeeded, 2);
    assert_eq!(stats.errors, 1);
    assert_eq!(stats.requeued_after, 1);
}

#[tokio::test]
async fn write_sinks_enforce_fencing_gate_and_record_all_verbs() {
    let api_mock = UidMockClient::new();
    let clock = ManualRuntimeClock::paused();
    let elector = LeaseElector::new(
        api_mock.clone(),
        LeaderElectionConfig::kube_system("gate-lease", "leader-a")
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock))),
    )
    .expect("elector");

    let term = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected acquired, got {other:?}"),
    };

    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let dry = DryRunWriteSink::with_format(ContentFormat::Json).with_lease_term(term.clone());
    let live = LiveWriteSink::new(api_mock.clone()).with_lease_term(term.clone());

    let pod = TestPod {
        meta: ObjectMeta {
            namespace: "default".to_owned(),
            name: "p1".to_owned(),
            ..ObjectMeta::default()
        },
        phase: "Pending".to_owned(),
    };

    // Exercise create, update, patch, update_status, patch_status, delete on DryRunWriteSink.
    let _c = dry
        .create_typed(&ctx, &pod, &CreateOptions::default())
        .await
        .unwrap();
    let _u = dry
        .update_typed(&ctx, &pod, &UpdateOptions::default())
        .await
        .unwrap();
    let _p = dry
        .patch_typed::<TestPod>(
            &ctx,
            NamespaceScope::namespaced("default"),
            "p1",
            PatchBody::merge_patch("{}"),
            &PatchOptions::default(),
        )
        .await
        .unwrap();
    let _us = dry
        .update_status(&ctx, &pod, &UpdateOptions::default())
        .await
        .unwrap();
    let _ps = dry
        .patch_status::<TestPod>(
            &ctx,
            NamespaceScope::namespaced("default"),
            "p1",
            PatchBody::merge_patch("{}"),
            &PatchOptions::default(),
        )
        .await
        .unwrap();
    let del = dry
        .delete_typed::<TestPod>(
            &ctx,
            NamespaceScope::namespaced("default"),
            "p1",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    assert!(matches!(del, rk_client_api::DeleteResult::Status(s) if s.is_success()));
    assert_eq!(dry.write_count(), 6);
    assert!(dry.recorded_writes().iter().all(|w| {
        w.fencing_token.as_ref().is_some_and(|ft| {
            ft.holder_identity.as_ref() == "leader-a" && ft.lease_transitions == 0
        })
    }));

    // LiveWriteSink succeeds while lease is valid.
    let created_live = live
        .create_typed(&ctx, &pod, &CreateOptions::default())
        .await
        .expect("live create inside lease");
    assert_eq!(created_live.meta.name, "p1");

    // Revoke term -> BOTH LiveWriteSink and DryRunWriteSink immediately refuse writes!
    term.revoke();
    let live_err = live
        .update_typed(&ctx, &pod, &UpdateOptions::default())
        .await
        .expect_err("live sink must reject after revoke");
    assert_eq!(live_err.kind(), ControllerErrorKind::LeaseLost);

    let dry_err = dry
        .update_typed(&ctx, &pod, &UpdateOptions::default())
        .await
        .expect_err("dry sink must reject after revoke");
    assert_eq!(dry_err.kind(), ControllerErrorKind::LeaseLost);
}

#[tokio::test]
async fn lease_release_on_cancel_and_controller_run_with_lease() {
    let api_mock = UidMockClient::new();
    let clock_a = ManualRuntimeClock::paused();
    let cfg_a = LeaderElectionConfig::kube_system("cm-lease", "node-a")
        .with_release_on_cancel(true)
        .with_clock(RuntimeClock::Manual(Arc::clone(&clock_a)));
    let elector_a = Arc::new(LeaseElector::new(api_mock.clone(), cfg_a).expect("elector_a"));

    let shutdown_a = ShutdownController::new();
    let drained = Arc::new(AtomicUsize::new(0));
    let dry_run = DryRunWriteSink::with_format(ContentFormat::Json);
    let started_tx = Arc::new(tokio::sync::Notify::new());

    let e_a = Arc::clone(&elector_a);
    let sig_a = shutdown_a.signal();
    let drained_clone = Arc::clone(&drained);
    let dry_clone = dry_run.clone();
    let started_clone = Arc::clone(&started_tx);
    let task_a = tokio::spawn(async move {
        e_a.run_once(sig_a, move |term| {
            let drained = Arc::clone(&drained_clone);
            let dry = dry_clone.clone().with_lease_term(term.clone());
            let started = Arc::clone(&started_clone);
            async move {
                let reconciler = RecordingReconciler {
                    sink: dry,
                    seen: Arc::new(Mutex::new(Vec::new())),
                    fail_once: Arc::new(Mutex::new(false)),
                    requeue_after_once: Arc::new(Mutex::new(false)),
                    done_count: Arc::new(AtomicUsize::new(0)),
                };
                let ctrl = Controller::new(reconciler, ControllerConfig::new("lease-bound"))
                    .expect("ctrl");
                ctrl.enqueue(ObjectKey::namespaced("default", "pod-lease-1"));
                started.notify_one();
                let stats = ctrl.run_with_lease(term).await.expect("ctrl exit");
                assert_eq!(stats.succeeded, 1);
                drained.fetch_add(1, Ordering::SeqCst);
            }
        })
        .await
        .expect("run_once ok");
    });

    started_tx.notified().await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(dry_run.write_count(), 1);

    // Clean shutdown: controller drains first, THEN elector_a releases the lease!
    shutdown_a.shutdown();
    task_a.await.unwrap();
    assert_eq!(drained.load(Ordering::SeqCst), 1);

    // Candidate B can immediately take over the released lease without waiting 15s,
    // and leaseTransitions increments from 0 -> 1!
    let clock_b = ManualRuntimeClock::paused();
    let cfg_b = LeaderElectionConfig::kube_system("cm-lease", "node-b")
        .with_clock(RuntimeClock::Manual(Arc::clone(&clock_b)));
    let elector_b = LeaseElector::new(api_mock, cfg_b).expect("elector_b");
    let term_b = match elector_b.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected immediate takeover of released lease, got {other:?}"),
    };
    assert_eq!(term_b.holder_identity(), "node-b");
    assert_eq!(term_b.lease_transitions(), 1);
}

#[tokio::test]
async fn controller_graceful_drain_and_abort_shutdown_no_deadlock() {
    struct CountingReconciler {
        started_first: Arc<tokio::sync::Notify>,
        release_first: Arc<tokio::sync::Notify>,
        seen: Arc<Mutex<Vec<u32>>>,
    }
    impl Reconciler<u32> for CountingReconciler {
        async fn reconcile(
            &self,
            key: u32,
            _ctx: &ReconcileContext,
        ) -> Result<ReconcileAction, ControllerError> {
            if key == 1 {
                self.started_first.notify_one();
                self.release_first.notified().await;
            }
            self.seen.lock().unwrap().push(key);
            Ok(ReconcileAction::Done)
        }
    }

    // 1. Graceful drain with 1 worker and 5 queued keys: MUST reconcile all 5 with zero deadlock!
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let ctrl = Arc::new(
        Controller::new(
            CountingReconciler {
                started_first: Arc::clone(&started),
                release_first: Arc::clone(&release),
                seen: Arc::clone(&seen),
            },
            ControllerConfig::new("graceful-drain")
                .with_max_concurrent_reconciles(1)
                .with_drain_on_shutdown(true),
        )
        .expect("ctrl"),
    );
    for k in 1..=5 {
        ctrl.enqueue(k);
    }

    let shutdown = ShutdownController::new();
    let ctrl_task = {
        let ctrl = Arc::clone(&ctrl);
        let sig = shutdown.signal();
        tokio::spawn(async move { ctrl.run(sig).await })
    };

    started.notified().await;
    // Trigger graceful shutdown while key 1 is in flight and keys 2..=5 are still queued!
    shutdown.shutdown();
    tokio::task::yield_now().await;
    release.notify_one();

    let stats = tokio::time::timeout(Duration::from_secs(2), ctrl_task)
        .await
        .expect("graceful drain must not deadlock")
        .expect("join ok")
        .expect("run ok");
    assert_eq!(stats.succeeded, 5);
    assert_eq!(*seen.lock().unwrap(), vec![1, 2, 3, 4, 5]);

    // 2. Immediate abort shutdown (`drain_on_shutdown = false`) with 1 worker and 5 queued keys:
    //    MUST discard unconsumed backlog and return promptly without hanging!
    let started2 = Arc::new(tokio::sync::Notify::new());
    let release2 = Arc::new(tokio::sync::Notify::new());
    let seen2 = Arc::new(Mutex::new(Vec::new()));
    let ctrl2 = Arc::new(
        Controller::new(
            CountingReconciler {
                started_first: Arc::clone(&started2),
                release_first: Arc::clone(&release2),
                seen: Arc::clone(&seen2),
            },
            ControllerConfig::new("abort-shutdown")
                .with_max_concurrent_reconciles(1)
                .with_drain_on_shutdown(false),
        )
        .expect("ctrl2"),
    );
    for k in 1..=5 {
        ctrl2.enqueue(k);
    }

    let shutdown2 = ShutdownController::new();
    let ctrl_task2 = {
        let ctrl = Arc::clone(&ctrl2);
        let sig = shutdown2.signal();
        tokio::spawn(async move { ctrl.run(sig).await })
    };

    started2.notified().await;
    shutdown2.shutdown();

    let stats2 = tokio::time::timeout(Duration::from_secs(2), ctrl_task2)
        .await
        .expect("abort shutdown must return promptly even with parked reconciler")
        .expect("join ok")
        .expect("run ok");
    assert_eq!(stats2.succeeded, 0);
    assert!(seen2.lock().unwrap().is_empty());
    assert_eq!(ctrl2.queue().len(), 0);
}

#[tokio::test]
async fn controller_run_with_lease_cancels_hung_reconciler_and_enforces_standalone_deadline() {
    struct HungReconciler {
        entered: Arc<tokio::sync::Notify>,
    }
    impl Reconciler<u32> for HungReconciler {
        async fn reconcile(
            &self,
            _key: u32,
            _ctx: &ReconcileContext,
        ) -> Result<ReconcileAction, ControllerError> {
            self.entered.notify_one();
            core::future::pending::<()>().await;
            Ok(ReconcileAction::Done)
        }
    }

    // (a) Explicit lease revocation cancels hung reconciler immediately.
    let api_mock = UidMockClient::new();
    let clock = ManualRuntimeClock::paused();
    let elector = LeaseElector::new(
        api_mock.clone(),
        LeaderElectionConfig::kube_system("hung-lease", "leader-a")
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock))),
    )
    .expect("elector");
    let term = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected acquired, got {other:?}"),
    };

    let entered = Arc::new(tokio::sync::Notify::new());
    let ctrl = Arc::new(
        Controller::new(
            HungReconciler {
                entered: Arc::clone(&entered),
            },
            ControllerConfig::new("hung-ctrl"),
        )
        .expect("ctrl"),
    );
    ctrl.enqueue(1);

    let ctrl_task = {
        let ctrl = Arc::clone(&ctrl);
        let term = term.clone();
        tokio::spawn(async move { ctrl.run_with_lease(term).await })
    };

    entered.notified().await;
    term.revoke();

    let stats = tokio::time::timeout(Duration::from_secs(2), ctrl_task)
        .await
        .expect("run_with_lease must cancel hung reconciler promptly on revocation")
        .expect("join ok")
        .expect("run ok");
    assert!(stats.lease_aborts >= 1);
    assert_eq!(ctrl.queue().processing_len(), 0);

    // (b) Standalone LeaseTerm (no LeaseElector watchdog!) expires at renew_deadline
    //     when virtual clock advances -> run_with_lease returns promptly and revokes term!
    let clock2 = ManualRuntimeClock::paused();
    let elector2 = LeaseElector::new(
        UidMockClient::new(),
        LeaderElectionConfig::kube_system("standalone-lease", "leader-b")
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock2))),
    )
    .expect("elector2");
    let term2 = match elector2.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected acquired, got {other:?}"),
    };
    let entered2 = Arc::new(tokio::sync::Notify::new());
    let ctrl2 = Arc::new(
        Controller::new(
            HungReconciler {
                entered: Arc::clone(&entered2),
            },
            ControllerConfig::new("standalone-ctrl"),
        )
        .expect("ctrl2"),
    );
    ctrl2.enqueue(42);
    let task2 = {
        let ctrl = Arc::clone(&ctrl2);
        let term = term2.clone();
        tokio::spawn(async move { ctrl.run_with_lease(term).await })
    };

    entered2.notified().await;
    // Advance standalone clock to renew_deadline (10s) without calling term2.revoke()!
    clock2.advance(Duration::from_secs(10));

    let stats2 = tokio::time::timeout(Duration::from_secs(2), task2)
        .await
        .expect("standalone LeaseTerm deadline must stop run_with_lease promptly")
        .expect("join ok")
        .expect("run ok");
    assert!(stats2.lease_aborts >= 1);
    assert!(!term2.is_valid());
    assert!(term2.shutdown_signal().is_triggered());
}

#[tokio::test]
async fn controller_waits_for_secondary_informer_sync_and_seeds_already_warm_informer() {
    // 1. Primary informer syncs first; secondary informer syncs later.
    //    Reconciler asserts secondary lister is ALREADY populated on first reconcile!
    let primary_mock = MockClient::with_format(ContentFormat::Json);
    let (primary_wh, primary_ws) = MockWatchStream::pair();
    primary_mock.enqueue_watch(primary_ws);
    let primary_pod = TestPod {
        meta: ObjectMeta {
            namespace: "default".to_owned(),
            name: "primary-1".to_owned(),
            resource_version: "1".to_owned(),
            ..ObjectMeta::default()
        },
        phase: "Running".to_owned(),
    };
    primary_mock
        .seed_object(
            &primary_pod.object_ref().unwrap(),
            RawObject::from_body(primary_pod.encode(ContentFormat::Json).unwrap())
                .with_resource_version("1"),
        )
        .unwrap();

    let secondary_mock = MockClient::with_format(ContentFormat::Json);
    let (secondary_wh, secondary_ws) = MockWatchStream::pair();
    secondary_mock.enqueue_watch(secondary_ws);
    let secondary_pod = TestPod {
        meta: ObjectMeta {
            namespace: "default".to_owned(),
            name: "secondary-dep".to_owned(),
            resource_version: "1".to_owned(),
            ..ObjectMeta::default()
        },
        phase: "Ready".to_owned(),
    };
    secondary_mock
        .seed_object(
            &secondary_pod.object_ref().unwrap(),
            RawObject::from_body(secondary_pod.encode(ContentFormat::Json).unwrap())
                .with_resource_version("1"),
        )
        .unwrap();

    let primary_inf = SharedIndexInformer::<TestPod>::new(InformerConfig::new()).unwrap();
    let secondary_inf = SharedIndexInformer::<TestPod>::new(InformerConfig::new()).unwrap();

    let shutdown = ShutdownController::new();
    // Warm up primary informer COMPLETELY before even attaching the controller!
    let primary_handle = {
        let inf = primary_inf.clone();
        let client = primary_mock.clone();
        let sig = shutdown.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    primary_inf.wait_for_sync().await.unwrap();
    assert_eq!(primary_inf.lister().list_all().len(), 1);

    struct SecondaryCheckReconciler {
        secondary_lister: rk_informer::Lister<TestPod>,
        seen_keys: Arc<Mutex<Vec<ObjectKey>>>,
        secondary_was_ready: Arc<AtomicUsize>,
        done: Arc<tokio::sync::Notify>,
    }
    impl Reconciler<ObjectKey> for SecondaryCheckReconciler {
        async fn reconcile(
            &self,
            key: ObjectKey,
            _ctx: &ReconcileContext,
        ) -> Result<ReconcileAction, ControllerError> {
            assert!(
                self.secondary_lister
                    .get("default", "secondary-dep")
                    .is_some(),
                "secondary cache MUST be synced before first reconcile runs"
            );
            self.secondary_was_ready.fetch_add(1, Ordering::SeqCst);
            self.seen_keys.lock().unwrap().push(key);
            self.done.notify_one();
            Ok(ReconcileAction::Done)
        }
    }

    let seen_keys = Arc::new(Mutex::new(Vec::new()));
    let secondary_was_ready = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(tokio::sync::Notify::new());
    let ctrl = Arc::new(
        Controller::new(
            SecondaryCheckReconciler {
                secondary_lister: secondary_inf.lister(),
                seen_keys: Arc::clone(&seen_keys),
                secondary_was_ready: Arc::clone(&secondary_was_ready),
                done: Arc::clone(&done),
            },
            ControllerConfig::new("sync-barrier-ctrl"),
        )
        .unwrap(),
    );
    // Attach to ALREADY-WARM primary informer + NOT-YET-SYNCED secondary informer!
    ctrl.watch_informer_keys(&primary_inf);
    ctrl.wait_for_informer_sync(&secondary_inf);

    let ctrl_task = {
        let ctrl = Arc::clone(&ctrl);
        let sig = shutdown.signal();
        tokio::spawn(async move { ctrl.run(sig).await })
    };

    // Yield several times: controller MUST wait because secondary_inf has not synced yet!
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(secondary_was_ready.load(Ordering::SeqCst), 0);

    // Now start secondary informer -> sync completes -> pre-existing primary-1 is seeded and reconciled!
    let secondary_handle = {
        let inf = secondary_inf.clone();
        let client = secondary_mock.clone();
        let sig = shutdown.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };

    tokio::time::timeout(Duration::from_secs(2), done.notified())
        .await
        .expect(
            "pre-existing warm primary object must be seeded and reconciled once secondary syncs",
        );
    assert_eq!(secondary_was_ready.load(Ordering::SeqCst), 1);
    assert_eq!(
        *seen_keys.lock().unwrap(),
        vec![ObjectKey::namespaced("default", "primary-1")]
    );

    primary_wh.close();
    secondary_wh.close();
    shutdown.shutdown();
    ctrl_task.await.unwrap().unwrap();
    primary_handle.await.unwrap().unwrap();
    secondary_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn controller_worker_survives_per_key_cancelled_and_supervisor_observes_panics() {
    // (a) Per-key Cancelled error must NOT kill the worker.
    struct CancelFirstReconciler {
        seen: Arc<Mutex<Vec<u32>>>,
        done_second: Arc<tokio::sync::Notify>,
    }
    impl Reconciler<u32> for CancelFirstReconciler {
        async fn reconcile(
            &self,
            key: u32,
            _ctx: &ReconcileContext,
        ) -> Result<ReconcileAction, ControllerError> {
            self.seen.lock().unwrap().push(key);
            if key == 1 {
                return Err(ControllerError::cancelled("single-key RPC timed out"));
            }
            self.done_second.notify_one();
            Ok(ReconcileAction::Done)
        }
    }

    let seen = Arc::new(Mutex::new(Vec::new()));
    let done_second = Arc::new(tokio::sync::Notify::new());
    let ctrl = Arc::new(
        Controller::new(
            CancelFirstReconciler {
                seen: Arc::clone(&seen),
                done_second: Arc::clone(&done_second),
            },
            ControllerConfig::new("survive-cancel").with_max_concurrent_reconciles(1),
        )
        .unwrap(),
    );
    ctrl.enqueue(1);
    ctrl.enqueue(2);

    let shutdown = ShutdownController::new();
    let task = {
        let ctrl = Arc::clone(&ctrl);
        let sig = shutdown.signal();
        tokio::spawn(async move { ctrl.run(sig).await })
    };

    tokio::time::timeout(Duration::from_secs(2), done_second.notified())
        .await
        .expect("worker must stay alive after per-key Cancelled and process key 2");
    shutdown.shutdown();
    let stats = task.await.unwrap().unwrap();
    assert_eq!(stats.lease_aborts, 1);
    assert_eq!(stats.succeeded, 1);
    assert_eq!(*seen.lock().unwrap(), vec![1, 2]);

    // (b) Worker panic MUST be observed immediately by Controller::run without waiting for shutdown!
    struct PanickingReconciler;
    impl Reconciler<u32> for PanickingReconciler {
        async fn reconcile(
            &self,
            _key: u32,
            _ctx: &ReconcileContext,
        ) -> Result<ReconcileAction, ControllerError> {
            panic!("boom inside reconciler");
        }
    }

    let panic_ctrl = Arc::new(
        Controller::new(
            PanickingReconciler,
            ControllerConfig::new("panic-ctrl").with_max_concurrent_reconciles(1),
        )
        .unwrap(),
    );
    panic_ctrl.enqueue(1);
    let never_shutdown = ShutdownController::new();
    let err = tokio::time::timeout(
        Duration::from_secs(2),
        panic_ctrl.run(never_shutdown.signal()),
    )
    .await
    .expect("supervisor must observe worker panic immediately without shutdown")
    .expect_err("panic must propagate as error");
    assert_eq!(err.kind(), ControllerErrorKind::Reconcile);
}

#[tokio::test]
async fn controller_reusable_across_multiple_lease_terms() {
    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (wh, ws) = MockWatchStream::pair();
    api_mock.enqueue_watch(ws);

    let pod1 = TestPod {
        meta: ObjectMeta {
            namespace: "default".to_owned(),
            name: "pod-1".to_owned(),
            resource_version: "1".to_owned(),
            ..ObjectMeta::default()
        },
        phase: "Running".to_owned(),
    };
    api_mock
        .seed_object(
            &pod1.object_ref().unwrap(),
            RawObject::from_body(pod1.encode(ContentFormat::Json).unwrap())
                .with_resource_version("1"),
        )
        .unwrap();

    let informer = SharedIndexInformer::<TestPod>::new(InformerConfig::new()).unwrap();
    let inf_shutdown = ShutdownController::new();
    let inf_task = {
        let inf = informer.clone();
        let client = api_mock.clone();
        let sig = inf_shutdown.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    informer.wait_for_sync().await.unwrap();

    struct MultiTermReconciler {
        seen: Arc<Mutex<Vec<(i32, ObjectKey)>>>,
        notify: Arc<tokio::sync::Notify>,
    }
    impl Reconciler<ObjectKey> for MultiTermReconciler {
        async fn reconcile(
            &self,
            key: ObjectKey,
            ctx: &ReconcileContext,
        ) -> Result<ReconcileAction, ControllerError> {
            let epoch = ctx.check_lease()?.expect("lease").lease_transitions;
            self.seen.lock().unwrap().push((epoch, key));
            self.notify.notify_one();
            Ok(ReconcileAction::Done)
        }
    }

    let seen = Arc::new(Mutex::new(Vec::new()));
    let notify = Arc::new(tokio::sync::Notify::new());
    let ctrl = Arc::new(
        Controller::new(
            MultiTermReconciler {
                seen: Arc::clone(&seen),
                notify: Arc::clone(&notify),
            },
            ControllerConfig::new("multi-term-ctrl"),
        )
        .unwrap(),
    );
    ctrl.watch_informer_keys(&informer);

    // Term 1 (epoch 0): acquires lease, seeds pod-1, reconciles it, then loses lease.
    let clock = ManualRuntimeClock::paused();
    let elector = LeaseElector::new(
        UidMockClient::new(),
        LeaderElectionConfig::kube_system("multi-term-lease", "node-a")
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock))),
    )
    .unwrap();
    let term1 = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected term1, got {other:?}"),
    };
    let t1_task = {
        let ctrl = Arc::clone(&ctrl);
        let t = term1.clone();
        tokio::spawn(async move { ctrl.run_with_lease(t).await })
    };
    tokio::time::timeout(Duration::from_secs(2), notify.notified())
        .await
        .expect("term1 reconciled pod-1");
    term1.revoke();
    t1_task.await.unwrap().unwrap();

    // Term 2 (new term after lease expiry): re-runs the SAME controller!
    clock.advance(Duration::from_secs(16));
    let term2 = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected term2, got {other:?}"),
    };
    let t2_task = {
        let ctrl = Arc::clone(&ctrl);
        let t = term2.clone();
        tokio::spawn(async move { ctrl.run_with_lease(t).await })
    };

    // Wait for re-seeded pod-1 in term 2.
    tokio::time::timeout(Duration::from_secs(2), notify.notified())
        .await
        .expect("term2 must re-seed pod-1");

    // Push a brand-new live watch event pod-2 during term 2 -> must route to new active queue!
    let pod2 = TestPod {
        meta: ObjectMeta {
            namespace: "default".to_owned(),
            name: "pod-2".to_owned(),
            resource_version: "2".to_owned(),
            ..ObjectMeta::default()
        },
        phase: "Running".to_owned(),
    };
    wh.push_event(ClientWatchEvent::Added(
        RawObject::from_body(pod2.encode(ContentFormat::Json).unwrap()).with_resource_version("2"),
    ));
    tokio::time::timeout(Duration::from_secs(2), notify.notified())
        .await
        .expect("term2 must receive live watch event pod-2");

    term2.revoke();
    t2_task.await.unwrap().unwrap();

    let recorded = seen.lock().unwrap().clone();
    assert_eq!(recorded.len(), 3);
    assert_eq!(recorded[0].1, ObjectKey::namespaced("default", "pod-1"));
    assert_eq!(recorded[1].1, ObjectKey::namespaced("default", "pod-1"));
    assert_eq!(recorded[2].1, ObjectKey::namespaced("default", "pod-2"));

    wh.close();
    inf_shutdown.shutdown();
    inf_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn controller_never_drops_retries_when_delay_heap_is_full() {
    struct RetryWhenFullReconciler {
        b_attempts: Arc<AtomicUsize>,
        b_done: Arc<tokio::sync::Notify>,
    }
    impl Reconciler<&'static str> for RetryWhenFullReconciler {
        async fn reconcile(
            &self,
            key: &'static str,
            _ctx: &ReconcileContext,
        ) -> Result<ReconcileAction, ControllerError> {
            if key == "hold-slot" {
                return Ok(ReconcileAction::RequeueAfter(Duration::from_secs(60)));
            }
            let n = self.b_attempts.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                return Err(ControllerError::reconcile(
                    "transient error while heap full",
                ));
            }
            self.b_done.notify_one();
            Ok(ReconcileAction::Done)
        }
    }

    let q_clock = QueueManualClock::paused();
    let b_attempts = Arc::new(AtomicUsize::new(0));
    let b_done = Arc::new(tokio::sync::Notify::new());
    let ctrl = Arc::new(
        Controller::new(
            RetryWhenFullReconciler {
                b_attempts: Arc::clone(&b_attempts),
                b_done: Arc::clone(&b_done),
            },
            ControllerConfig::new("heap-full-retry")
                .with_max_concurrent_reconciles(1)
                .with_max_delayed(1)
                .with_clock(QueueClock::Manual(Arc::clone(&q_clock))),
        )
        .unwrap(),
    );
    // First key occupies the single delay-heap slot; second key fails and MUST fall back
    // to ready-queue re-enqueue instead of being silently dropped!
    ctrl.enqueue("hold-slot");
    ctrl.enqueue("must-retry");

    let shutdown = ShutdownController::new();
    let task = {
        let ctrl = Arc::clone(&ctrl);
        let sig = shutdown.signal();
        tokio::spawn(async move { ctrl.run(sig).await })
    };

    tokio::time::timeout(Duration::from_secs(2), b_done.notified())
        .await
        .expect("failed key must converge even when delay heap is full");
    assert_eq!(b_attempts.load(Ordering::SeqCst), 2);

    shutdown.shutdown();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn dry_run_write_sink_concurrent_writes_preserve_strict_seq_order() {
    let sink = DryRunWriteSink::with_format(ContentFormat::Json);
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let target = ObjectRef::namespaced(
        GroupVersionResource::core_v1("pods"),
        "default",
        "concurrent-pod",
    );

    let mut handles = Vec::new();
    for _ in 0..16 {
        let s = sink.clone();
        let c = ctx.clone();
        let t = target.clone();
        handles.push(tokio::spawn(async move {
            for _ in 0..50 {
                s.update(
                    &c,
                    &t,
                    EncodedBody::new(ContentFormat::Json, "{}"),
                    &UpdateOptions::default(),
                )
                .await
                .unwrap();
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let writes = sink.recorded_writes();
    assert_eq!(writes.len(), 800);
    for (idx, w) in writes.iter().enumerate() {
        assert_eq!(
            w.seq,
            (idx as u64) + 1,
            "DryRunWriteSink snapshots must have strictly ordered monotonic seq"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn delay_heap_full_backpressure_never_starves_delay_driver_or_shutdown() {
    struct BackpressureReconciler {
        key1_runs: Arc<AtomicUsize>,
        key1_fired_again: Arc<tokio::sync::Notify>,
        key2_runs: Arc<AtomicUsize>,
    }
    impl Reconciler<&'static str> for BackpressureReconciler {
        async fn reconcile(
            &self,
            key: &'static str,
            _ctx: &ReconcileContext,
        ) -> Result<ReconcileAction, ControllerError> {
            if key == "key1" {
                let n = self.key1_runs.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    // Occupy the sole delay slot briefly so delay driver must wake and fire it.
                    return Ok(ReconcileAction::RequeueAfter(Duration::from_millis(25)));
                }
                self.key1_fired_again.notify_one();
                return Ok(ReconcileAction::Done);
            }
            self.key2_runs.fetch_add(1, Ordering::SeqCst);
            // Repeatedly request a 60s delay while delay heap is full (max_delayed = 1).
            Ok(ReconcileAction::RequeueAfter(Duration::from_secs(60)))
        }
    }

    let key1_runs = Arc::new(AtomicUsize::new(0));
    let key1_fired_again = Arc::new(tokio::sync::Notify::new());
    let key2_runs = Arc::new(AtomicUsize::new(0));

    let ctrl = Arc::new(
        Controller::new(
            BackpressureReconciler {
                key1_runs: Arc::clone(&key1_runs),
                key1_fired_again: Arc::clone(&key1_fired_again),
                key2_runs: Arc::clone(&key2_runs),
            },
            ControllerConfig::new("current-thread-backpressure")
                .with_max_concurrent_reconciles(1)
                .with_max_delayed(1)
                .with_drain_on_shutdown(true),
        )
        .unwrap(),
    );

    ctrl.enqueue("key1");
    ctrl.enqueue("key2");

    let shutdown = ShutdownController::new();
    let runner = {
        let ctrl = Arc::clone(&ctrl);
        let sig = shutdown.signal();
        tokio::spawn(async move { ctrl.run(sig).await })
    };

    // Delay driver MUST still fire key1 on this single-threaded runtime even while
    // key2 repeatedly hits CapacityExceeded on RequeueAfter(60s)!
    tokio::time::timeout(Duration::from_secs(1), key1_fired_again.notified())
        .await
        .expect("delay driver must not be starved on current_thread runtime");
    assert_eq!(key1_runs.load(Ordering::SeqCst), 2);
    assert!(key2_runs.load(Ordering::SeqCst) >= 1);

    // Default-mode shutdown MUST complete promptly (never spinning or waiting 60s)!
    shutdown.shutdown();
    tokio::time::timeout(Duration::from_millis(500), runner)
        .await
        .expect("default-mode shutdown must complete promptly without starvation")
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_with_lease_bounds_synchronously_blocked_worker_to_drain_timeout() {
    struct SyncBlockingReconciler {
        entered: Arc<tokio::sync::Notify>,
    }
    impl Reconciler<&'static str> for SyncBlockingReconciler {
        async fn reconcile(
            &self,
            _key: &'static str,
            _ctx: &ReconcileContext,
        ) -> Result<ReconcileAction, ControllerError> {
            self.entered.notify_one();
            // Intentionally block the worker thread synchronously inside poll so
            // Tokio's abort_all() cannot preempt it before the sleep finishes!
            std::thread::sleep(Duration::from_secs(2));
            Ok(ReconcileAction::Done)
        }
    }

    let lease_mock = UidMockClient::new();
    let rt_clock = ManualRuntimeClock::paused();
    let elector = LeaseElector::new(
        lease_mock,
        LeaderElectionConfig::kube_system("sync-block-lease", "leader-a")
            .with_clock(RuntimeClock::Manual(Arc::clone(&rt_clock))),
    )
    .unwrap();
    let term = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected Acquired, got {other:?}"),
    };

    let entered = Arc::new(tokio::sync::Notify::new());
    let drain_timeout = Duration::from_millis(80);
    let ctrl = Arc::new(
        Controller::new(
            SyncBlockingReconciler {
                entered: Arc::clone(&entered),
            },
            ControllerConfig::new("sync-block-ctrl")
                .with_max_concurrent_reconciles(1)
                .with_lease_loss_drain_timeout(drain_timeout),
        )
        .unwrap(),
    );
    ctrl.enqueue("blocking-key");

    let runner = {
        let ctrl = Arc::clone(&ctrl);
        let t = term.clone();
        tokio::spawn(async move { ctrl.run_with_lease(t).await })
    };

    tokio::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .expect("worker must enter reconcile");
    // Give the worker thread a moment to enter std::thread::sleep.
    tokio::time::sleep(Duration::from_millis(15)).await;

    let revoke_start = std::time::Instant::now();
    term.revoke();

    let res = tokio::time::timeout(Duration::from_millis(500), runner)
        .await
        .expect("run_with_lease must exit within lease_loss_drain_timeout even with a synchronously blocked worker")
        .expect("join ok");
    res.expect("run_with_lease ok");
    let elapsed = revoke_start.elapsed();
    assert!(
        elapsed < Duration::from_millis(400),
        "expected exit near {drain_timeout:?}, took {elapsed:?} (far below 2s sync block)"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn initial_enumeration_yields_cooperatively_and_aborts_early_on_lease_loss() {
    struct CountingReconciler(Arc<AtomicUsize>);
    impl Reconciler<ObjectKey> for CountingReconciler {
        async fn reconcile(
            &self,
            _key: ObjectKey,
            _ctx: &ReconcileContext,
        ) -> Result<ReconcileAction, ControllerError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(ReconcileAction::Done)
        }
    }

    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (_wh, ws) = MockWatchStream::pair();
    api_mock.enqueue_watch(ws);

    // Seed 512 objects (8 cooperative batches of 64).
    for idx in 0..512usize {
        let pod = TestPod {
            meta: ObjectMeta {
                namespace: "default".to_owned(),
                name: format!("seed-pod-{idx:04}"),
                resource_version: (idx + 1).to_string(),
                ..ObjectMeta::default()
            },
            phase: "Running".to_owned(),
        };
        api_mock
            .seed_object(
                &pod.object_ref().unwrap(),
                RawObject::from_body(pod.encode(ContentFormat::Json).unwrap())
                    .with_resource_version((idx + 1).to_string()),
            )
            .unwrap();
    }

    let inf_clock = InformerManualClock::paused();
    let informer = SharedIndexInformer::<TestPod>::new(
        InformerConfig::new().with_clock(InformerClock::Manual(inf_clock)),
    )
    .unwrap();
    let inf_shutdown = ShutdownController::new();
    let inf_task = {
        let inf = informer.clone();
        let client = api_mock.clone();
        let sig = inf_shutdown.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    informer.wait_for_sync().await.unwrap();

    let lease_mock = UidMockClient::new();
    let rt_clock = ManualRuntimeClock::paused();
    let elector = LeaseElector::new(
        lease_mock,
        LeaderElectionConfig::kube_system("seed-yield-lease", "leader-a")
            .with_clock(RuntimeClock::Manual(Arc::clone(&rt_clock))),
    )
    .unwrap();
    let term = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected Acquired, got {other:?}"),
    };

    let reconciles = Arc::new(AtomicUsize::new(0));
    let ctrl = Controller::new(
        CountingReconciler(Arc::clone(&reconciles)),
        ControllerConfig::new("seed-yield-ctrl"),
    )
    .unwrap();

    let mapped_count = Arc::new(AtomicUsize::new(0));
    let mapped_counter = Arc::clone(&mapped_count);
    ctrl.watch_informer(&informer, move |event| {
        mapped_counter.fetch_add(1, Ordering::SeqCst);
        ObjectKey::from_meta(event.object().metadata(), true).ok()
    });

    // Run controller seeding and a sibling watchdog via tokio::join! on the same
    // task (mirroring LeaseElector::lead_term). On the first cooperative yield
    // during seeding (after batch 1 = 64 items), the sibling revokes the lease!
    let sibling_ran_mid_seed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sibling_flag = Arc::clone(&sibling_ran_mid_seed);
    let mapped_for_sibling = Arc::clone(&mapped_count);
    let term_for_sibling = term.clone();

    let leading_fut = ctrl.run_with_lease(term);
    let sibling_fut = async move {
        // Yield until seeding has processed its first batch, then revoke!
        while mapped_for_sibling.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        let seen = mapped_for_sibling.load(Ordering::SeqCst);
        if seen < 512 {
            sibling_flag.store(true, Ordering::SeqCst);
        }
        term_for_sibling.revoke();
    };

    let (run_res, ()) = tokio::join!(leading_fut, sibling_fut);
    run_res.expect("run_with_lease exits cleanly on mid-seed lease loss");

    assert!(
        sibling_ran_mid_seed.load(Ordering::SeqCst),
        "sibling future in join! must get polled during large seed enumeration"
    );
    let total_mapped = mapped_count.load(Ordering::SeqCst);
    assert!(
        total_mapped < 512,
        "enumeration must abort early on lease loss instead of scanning all 512 items (mapped {total_mapped})"
    );
    assert_eq!(
        reconciles.load(Ordering::SeqCst),
        0,
        "no reconciles should start after lease loss during seeding"
    );

    inf_shutdown.shutdown();
    inf_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn keys_enqueued_between_runs_are_preserved_for_next_run() {
    struct CaptureReconciler {
        seen: Arc<Mutex<Vec<&'static str>>>,
        notify: Arc<tokio::sync::Notify>,
    }
    impl Reconciler<&'static str> for CaptureReconciler {
        async fn reconcile(
            &self,
            key: &'static str,
            _ctx: &ReconcileContext,
        ) -> Result<ReconcileAction, ControllerError> {
            self.seen.lock().unwrap().push(key);
            self.notify.notify_waiters();
            Ok(ReconcileAction::Done)
        }
    }

    let seen = Arc::new(Mutex::new(Vec::new()));
    let notify = Arc::new(tokio::sync::Notify::new());
    let ctrl = Arc::new(
        Controller::new(
            CaptureReconciler {
                seen: Arc::clone(&seen),
                notify: Arc::clone(&notify),
            },
            ControllerConfig::new("between-runs-ctrl"),
        )
        .unwrap(),
    );

    // Term 1: reconcile key-1 and shut down cleanly.
    ctrl.enqueue("term1-key");
    let shut1 = ShutdownController::new();
    let run1 = {
        let c = Arc::clone(&ctrl);
        let sig = shut1.signal();
        tokio::spawn(async move { c.run(sig).await })
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        while !seen.lock().unwrap().contains(&"term1-key") {
            notify.notified().await;
        }
    })
    .await
    .expect("term 1 key reconciled");
    shut1.shutdown();
    run1.await.unwrap().unwrap();

    // While idle between runs, the installed queue must already be fresh/active,
    // preserving manual_key for Term 2!
    assert!(
        !ctrl.queue().shutting_down(),
        "controller must install a fresh active queue before returning from run()"
    );
    ctrl.enqueue("manual-between-runs-key");

    // Term 2: must reconcile manual-between-runs-key without re-enqueueing it!
    let shut2 = ShutdownController::new();
    let run2 = {
        let c = Arc::clone(&ctrl);
        let sig = shut2.signal();
        tokio::spawn(async move { c.run(sig).await })
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        while !seen.lock().unwrap().contains(&"manual-between-runs-key") {
            notify.notified().await;
        }
    })
    .await
    .expect("key enqueued between runs must be reconciled in term 2");
    shut2.shutdown();
    run2.await.unwrap().unwrap();
}

#[test]
fn runtime_instant_saturating_add_is_strictly_monotonic_across_overflow() {
    let now = RuntimeClock::System.now_monotonic();
    let durations = [
        Duration::ZERO,
        Duration::from_secs(1),
        Duration::from_secs(365 * 86_400),
        Duration::from_secs(100 * 365 * 86_400),
        Duration::from_secs(200 * 365 * 86_400),
        Duration::from_secs(1_000 * 365 * 86_400),
        Duration::from_secs(u64::MAX / 2),
        Duration::MAX,
    ];
    let results: Vec<rk_controller_runtime::RuntimeInstant> =
        durations.iter().map(|&d| now.saturating_add(d)).collect();
    for pair in results.windows(2) {
        assert!(
            pair[0] <= pair[1],
            "RuntimeInstant::saturating_add must be monotonic: {:?} > {:?}",
            pair[0],
            pair[1]
        );
    }
    assert!(
        now.saturating_add(Duration::from_secs(200 * 365 * 86_400))
            <= now.saturating_add(Duration::MAX),
        "200y must never exceed Duration::MAX saturation"
    );
}

#[tokio::test]
async fn runtime_clock_system_sleep_until_duration_max_never_panics_and_cancels_cleanly() {
    let clock = RuntimeClock::System;
    let far_deadline = clock.now_monotonic().saturating_add(Duration::MAX);
    let timed_out =
        tokio::time::timeout(Duration::from_millis(20), clock.sleep_until(far_deadline)).await;
    assert!(
        timed_out.is_err(),
        "RuntimeClock::System::sleep_until(now + Duration::MAX) must stay parked until cancelled without panicking"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn current_thread_lease_watchdog_runs_concurrently_during_large_cache_seeding() {
    struct CountingReconciler {
        reconciled: Arc<AtomicUsize>,
        done_notify: Arc<tokio::sync::Notify>,
        target: usize,
    }
    impl Reconciler<ObjectKey> for CountingReconciler {
        async fn reconcile(
            &self,
            _key: ObjectKey,
            _ctx: &ReconcileContext,
        ) -> Result<ReconcileAction, ControllerError> {
            if self.reconciled.fetch_add(1, Ordering::SeqCst) + 1 >= self.target {
                self.done_notify.notify_waiters();
            }
            Ok(ReconcileAction::Done)
        }
    }

    const NUM_PODS: usize = 1024;
    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (_wh, ws) = MockWatchStream::pair();
    api_mock.enqueue_watch(ws);

    for idx in 0..NUM_PODS {
        let pod = TestPod {
            meta: ObjectMeta {
                namespace: "default".to_owned(),
                name: format!("large-seed-pod-{idx:04}"),
                resource_version: (idx + 1).to_string(),
                ..ObjectMeta::default()
            },
            phase: "Running".to_owned(),
        };
        api_mock
            .seed_object(
                &pod.object_ref().unwrap(),
                RawObject::from_body(pod.encode(ContentFormat::Json).unwrap())
                    .with_resource_version((idx + 1).to_string()),
            )
            .unwrap();
    }

    let inf_clock = InformerManualClock::paused();
    let informer = SharedIndexInformer::<TestPod>::new(
        InformerConfig::new().with_clock(InformerClock::Manual(inf_clock)),
    )
    .unwrap();
    let inf_shutdown = ShutdownController::new();
    let inf_task = {
        let inf = informer.clone();
        let client = api_mock.clone();
        let sig = inf_shutdown.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    informer.wait_for_sync().await.unwrap();

    let lease_mock = UidMockClient::new();
    let rt_clock = ManualRuntimeClock::paused();
    let elector = Arc::new(
        LeaseElector::new(
            lease_mock,
            LeaderElectionConfig::kube_system("current-thread-seed-lease", "leader-a")
                .with_timings(
                    Duration::from_secs(15),
                    Duration::from_secs(10),
                    Duration::from_secs(2),
                )
                .with_clock(RuntimeClock::Manual(Arc::clone(&rt_clock))),
        )
        .unwrap(),
    );

    let reconciled = Arc::new(AtomicUsize::new(0));
    let done_notify = Arc::new(tokio::sync::Notify::new());
    let ctrl = Arc::new(
        Controller::new(
            CountingReconciler {
                reconciled: Arc::clone(&reconciled),
                done_notify: Arc::clone(&done_notify),
                target: NUM_PODS,
            },
            ControllerConfig::new("current-thread-seed-ctrl").with_max_concurrent_reconciles(4),
        )
        .unwrap(),
    );

    let mapped_count = Arc::new(AtomicUsize::new(0));
    let first_mapped = Arc::new(tokio::sync::Notify::new());
    let mapped_for_cb = Arc::clone(&mapped_count);
    let first_mapped_cb = Arc::clone(&first_mapped);
    ctrl.watch_informer(&informer, move |event| {
        if mapped_for_cb.fetch_add(1, Ordering::SeqCst) == 0 {
            first_mapped_cb.notify_one();
        }
        ObjectKey::from_meta(event.object().metadata(), true).ok()
    });

    // Run real `LeaseElector::run_once` (which joins `renew_until_lost` watchdog
    // and `ctrl.run_with_lease(term)` on this single-threaded runtime).
    let leader_shutdown = ShutdownController::new();
    let active_term_slot: Arc<Mutex<Option<rk_controller_runtime::LeaseTerm>>> =
        Arc::new(Mutex::new(None));
    let term_slot_cb = Arc::clone(&active_term_slot);

    let run_task = {
        let elector = Arc::clone(&elector);
        let ctrl = Arc::clone(&ctrl);
        let sig = leader_shutdown.signal();
        tokio::spawn(async move {
            elector
                .run_once(sig, move |term| {
                    *term_slot_cb.lock().unwrap() = Some(term.clone());
                    let ctrl = Arc::clone(&ctrl);
                    async move {
                        ctrl.run_with_lease(term).await.expect("run_with_lease ok");
                    }
                })
                .await
        })
    };

    // Wait for seeding to complete `spawn_blocking(list_all)` and map batch 1
    // (64 items out of 1024), then yield on the current_thread runtime.
    tokio::time::timeout(Duration::from_secs(2), first_mapped.notified())
        .await
        .expect("seeding must begin mapping objects");
    let mapped_at_pause = mapped_count.load(Ordering::SeqCst);
    assert!(
        mapped_at_pause < NUM_PODS,
        "seeding must yield mid-way across 64-item batches (saw {mapped_at_pause}/{NUM_PODS})"
    );

    let term = active_term_slot
        .lock()
        .unwrap()
        .clone()
        .expect("active term installed");
    let init_dl = term.deadline();

    // Advance virtual clock by retry_period (2s) MID-SEEDING: the current-thread
    // lease renewal watchdog must fire and extend `term.deadline()` BEFORE seeding finishes!
    rt_clock.advance(Duration::from_secs(2));
    let mut renewed_mid_seed = false;
    for _ in 0..16 {
        tokio::task::yield_now().await;
        if term.deadline() > init_dl {
            renewed_mid_seed = mapped_count.load(Ordering::SeqCst) < NUM_PODS;
            break;
        }
    }

    assert!(
        renewed_mid_seed,
        "lease renewal watchdog must fire concurrently during large cache seeding on current_thread runtime (deadline={:?} vs init={:?}, mapped={}/{})",
        term.deadline(),
        init_dl,
        mapped_count.load(Ordering::SeqCst),
        NUM_PODS
    );

    // Wait for all 1024 seeded objects to reconcile cleanly.
    tokio::time::timeout(Duration::from_secs(3), async {
        while reconciled.load(Ordering::SeqCst) < NUM_PODS {
            done_notify.notified().await;
        }
    })
    .await
    .expect("all 1024 seeded pods must reconcile cleanly");

    leader_shutdown.shutdown();
    run_task.await.unwrap().unwrap();
    inf_shutdown.shutdown();
    inf_task.await.unwrap().unwrap();
}

#[test]
fn controller_reuses_queue_and_fires_delayed_key_across_dropped_and_new_tokio_runtimes() {
    struct CaptureReconciler {
        seen: Arc<Mutex<Vec<&'static str>>>,
        notify: Arc<tokio::sync::Notify>,
    }
    impl Reconciler<&'static str> for CaptureReconciler {
        async fn reconcile(
            &self,
            key: &'static str,
            _ctx: &ReconcileContext,
        ) -> Result<ReconcileAction, ControllerError> {
            self.seen.lock().unwrap().push(key);
            self.notify.notify_waiters();
            Ok(ReconcileAction::Done)
        }
    }

    let seen = Arc::new(Mutex::new(Vec::new()));
    let notify = Arc::new(tokio::sync::Notify::new());
    let ctrl = Arc::new(
        Controller::new(
            CaptureReconciler {
                seen: Arc::clone(&seen),
                notify: Arc::clone(&notify),
            },
            ControllerConfig::new("cross-runtime-ctrl"),
        )
        .unwrap(),
    );

    // Term 1 on Tokio Runtime A: reconcile a key, shut down cleanly, AND schedule
    // a delayed key while Runtime A is still alive (spawning a driver on Runtime A).
    let rt_a = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt_a");
    rt_a.block_on(async {
        ctrl.enqueue("term1-key");
        let shut1 = ShutdownController::new();
        let run1 = {
            let c = Arc::clone(&ctrl);
            let sig = shut1.signal();
            tokio::spawn(async move { c.run(sig).await })
        };
        tokio::time::timeout(Duration::from_secs(1), async {
            while !seen.lock().unwrap().contains(&"term1-key") {
                notify.notified().await;
            }
        })
        .await
        .expect("term 1 key reconciled");
        shut1.shutdown();
        run1.await.unwrap().unwrap();

        // Enqueue a delayed key on the fresh queue while Runtime A is still alive,
        // then drop Runtime A before it can fire!
        ctrl.queue()
            .try_add_after("delayed-before-drop", Duration::from_millis(40))
            .expect("enqueue delayed before dropping rt_a");
        tokio::task::yield_now().await;
    });
    // Drop Runtime A completely!
    drop(rt_a);

    // Also enqueue another delayed key outside any runtime (between Runtime A and B).
    ctrl.queue()
        .try_add_after("delayed-after-drop", Duration::from_millis(40))
        .expect("enqueue delayed after dropping rt_a");

    // Term 2 on brand-new Tokio Runtime B: both delayed keys MUST fire and reconcile!
    let rt_b = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt_b");
    rt_b.block_on(async {
        let shut2 = ShutdownController::new();
        let run2 = {
            let c = Arc::clone(&ctrl);
            let sig = shut2.signal();
            tokio::spawn(async move { c.run(sig).await })
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                {
                    let guard = seen.lock().unwrap();
                    if guard.contains(&"delayed-before-drop")
                        && guard.contains(&"delayed-after-drop")
                    {
                        break;
                    }
                }
                notify.notified().await;
            }
        })
        .await
        .expect("delayed keys must fire and reconcile cleanly on new Tokio Runtime B");

        shut2.shutdown();
        run2.await.unwrap().unwrap();
    });
}

/// Astra 6.2 R7 root cause (`controller.rs` startup-seed replay ordering):
/// live informer events (opaque-RV replacement and deletion) delivered while
/// startup seeding is in progress MUST NOT be followed by a stale replay of
/// those keys from the startup lister snapshot.
#[tokio::test(flavor = "current_thread")]
async fn startup_seed_never_replays_stale_snapshot_after_live_event() {
    struct NoopReconciler;
    impl Reconciler<ObjectKey> for NoopReconciler {
        async fn reconcile(
            &self,
            _key: ObjectKey,
            _ctx: &ReconcileContext,
        ) -> Result<ReconcileAction, ControllerError> {
            Ok(ReconcileAction::Done)
        }
    }

    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (watch_handle, watch_stream) = MockWatchStream::pair();
    api_mock.enqueue_watch(watch_stream);

    // Two full 64-item cooperative seed batches (`a-000..a-063`, `b-000..b-063`)
    // followed by two target keys in batch 3 (`z-deleted`, `z-replaced`).
    for (prefix, base) in [("a", 1u64), ("b", 100u64)] {
        for idx in 0..64u64 {
            let pod = TestPod {
                meta: ObjectMeta {
                    namespace: "default".to_owned(),
                    name: format!("{prefix}-{idx:03}"),
                    uid: format!("uid-{prefix}-{idx:03}"),
                    resource_version: (base + idx).to_string(),
                    ..ObjectMeta::default()
                },
                phase: "Running".to_owned(),
            };
            api_mock
                .seed_object(
                    &pod.object_ref().unwrap(),
                    RawObject::from_body(pod.encode(ContentFormat::Json).unwrap())
                        .with_resource_version((base + idx).to_string()),
                )
                .unwrap();
        }
    }
    let orig_replaced = TestPod {
        meta: ObjectMeta {
            namespace: "default".to_owned(),
            name: "z-replaced".to_owned(),
            uid: "uid-a".to_owned(),
            resource_version: "opaque-1".to_owned(),
            ..ObjectMeta::default()
        },
        phase: "Running".to_owned(),
    };
    api_mock
        .seed_object(
            &orig_replaced.object_ref().unwrap(),
            RawObject::from_body(orig_replaced.encode(ContentFormat::Json).unwrap())
                .with_resource_version("opaque-1"),
        )
        .unwrap();
    let orig_deleted = TestPod {
        meta: ObjectMeta {
            namespace: "default".to_owned(),
            name: "z-deleted".to_owned(),
            uid: "uid-del".to_owned(),
            resource_version: "opaque-1".to_owned(),
            ..ObjectMeta::default()
        },
        phase: "Running".to_owned(),
    };
    api_mock
        .seed_object(
            &orig_deleted.object_ref().unwrap(),
            RawObject::from_body(orig_deleted.encode(ContentFormat::Json).unwrap())
                .with_resource_version("opaque-1"),
        )
        .unwrap();

    let inf_clock = InformerManualClock::paused();
    let informer = SharedIndexInformer::<TestPod>::new(
        InformerConfig::new().with_clock(InformerClock::Manual(inf_clock)),
    )
    .unwrap();
    let inf_shutdown = ShutdownController::new();
    let inf_task = {
        let inf = informer.clone();
        let client = api_mock.clone();
        let sig = inf_shutdown.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    informer.wait_for_sync().await.unwrap();

    let ctrl = Arc::new(
        Controller::new(NoopReconciler, ControllerConfig::new("seed-order-ctrl")).unwrap(),
    );
    let batch1_done = Arc::new(tokio::sync::Notify::new());
    let live_seen = Arc::new(tokio::sync::Notify::new());
    type EventLog = Arc<Mutex<Vec<(&'static str, String, String, String)>>>;
    let log: EventLog = Arc::new(Mutex::new(Vec::new()));
    let count = Arc::new(AtomicUsize::new(0));

    let b1 = Arc::clone(&batch1_done);
    let ls = Arc::clone(&live_seen);
    let log_cb = Arc::clone(&log);
    let count_cb = Arc::clone(&count);
    ctrl.watch_informer_many(&informer, move |ev| {
        let tag = match ev {
            rk_informer::InformerEvent::Added(_) => "Added",
            rk_informer::InformerEvent::Modified { .. } => "Modified",
            rk_informer::InformerEvent::Deleted(_) => "Deleted",
            rk_informer::InformerEvent::Resync(_) => "Resync",
        };
        let m = ev.object().metadata();
        if m.name.starts_with("z-") {
            log_cb.lock().unwrap().push((
                tag,
                m.name.clone(),
                m.uid.clone(),
                m.resource_version.clone(),
            ));
            if tag == "Deleted" {
                ls.notify_one();
            }
        }
        if count_cb.fetch_add(1, Ordering::SeqCst) + 1 == 64 {
            b1.notify_one();
        }
        ObjectKey::from_meta(m, true).ok()
    });

    let ctrl_shut = ShutdownController::new();
    let ctrl_task = {
        let c = Arc::clone(&ctrl);
        let sig = ctrl_shut.signal();
        tokio::spawn(async move { c.run(sig).await })
    };

    // Wait for batch 1 (64 items) to finish, then push live replacement + live
    // deletion for batch 3 keys while seeding is still yielded mid-flight.
    tokio::time::timeout(Duration::from_secs(2), batch1_done.notified())
        .await
        .expect("batch 1 seeded");

    let live_replaced = TestPod {
        meta: ObjectMeta {
            namespace: "default".to_owned(),
            name: "z-replaced".to_owned(),
            uid: "uid-b".to_owned(),
            resource_version: "opaque-2".to_owned(),
            ..ObjectMeta::default()
        },
        phase: "Succeeded".to_owned(),
    };
    watch_handle.push_event(ClientWatchEvent::Modified(
        RawObject::from_body(live_replaced.encode(ContentFormat::Json).unwrap())
            .with_resource_version("opaque-2"),
    ));
    watch_handle.push_event(ClientWatchEvent::Deleted(
        RawObject::from_body(orig_deleted.encode(ContentFormat::Json).unwrap())
            .with_resource_version("opaque-2"),
    ));

    tokio::time::timeout(Duration::from_secs(2), live_seen.notified())
        .await
        .expect("live events delivered");

    // Wait for seeding to finish all remaining batches and reconciles to run.
    tokio::time::timeout(Duration::from_secs(2), async {
        while ctrl.stats().succeeded < 128 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("seeding and reconciles completed");

    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
    inf_shutdown.shutdown();
    inf_task.await.unwrap().unwrap();

    let entries = log.lock().unwrap().clone();
    let replaced_events: Vec<_> = entries
        .iter()
        .filter(|(_, name, _, _)| name == "z-replaced")
        .collect();
    let deleted_events: Vec<_> = entries
        .iter()
        .filter(|(_, name, _, _)| name == "z-deleted")
        .collect();

    assert!(
        !replaced_events.is_empty(),
        "expected live replacement event for z-replaced"
    );
    assert_eq!(
        replaced_events.last().map(|(_, _, _, rv)| rv.as_str()),
        Some("opaque-2"),
        "stale seed opaque-1 replayed after live opaque-RV replacement opaque-2: {replaced_events:?}"
    );
    assert!(
        !replaced_events
            .iter()
            .any(|(tag, _, _, rv)| *tag == "Added" && rv == "opaque-1"),
        "stale seed snapshot opaque-1 must not be delivered after live replacement: {replaced_events:?}"
    );
    assert_eq!(
        deleted_events.last().map(|(tag, _, _, _)| *tag),
        Some("Deleted"),
        "stale seed replayed after live Deleted: {deleted_events:?}"
    );
}

/// Astra 6.2 R8 P2-7: a live `InformerEvent::Resync` arriving during startup
/// seeding MUST NOT mark the coordinate as superseded in `SeedTracker`, so a
/// mapper that ignores `Resync` and maps `Added` still reconciles the object.
#[tokio::test(flavor = "current_thread")]
async fn r8_p2_7_resync_during_startup_seeding_never_suppresses_seed_added() {
    struct CaptureReconciler {
        seen: Arc<Mutex<Vec<ObjectKey>>>,
        notify: Arc<tokio::sync::Notify>,
    }
    impl Reconciler<ObjectKey> for CaptureReconciler {
        async fn reconcile(
            &self,
            key: ObjectKey,
            _ctx: &ReconcileContext,
        ) -> Result<ReconcileAction, ControllerError> {
            self.seen.lock().unwrap().push(key);
            self.notify.notify_waiters();
            Ok(ReconcileAction::Done)
        }
    }

    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (_watch_handle, watch_stream) = MockWatchStream::pair();
    api_mock.enqueue_watch(watch_stream);

    for (prefix, base) in [("a", 1u64), ("b", 100u64)] {
        for idx in 0..64u64 {
            let pod = TestPod {
                meta: ObjectMeta {
                    namespace: "default".to_owned(),
                    name: format!("{prefix}-{idx:03}"),
                    uid: format!("uid-{prefix}-{idx:03}"),
                    resource_version: (base + idx).to_string(),
                    ..ObjectMeta::default()
                },
                phase: "Running".to_owned(),
            };
            api_mock
                .seed_object(
                    &pod.object_ref().unwrap(),
                    RawObject::from_body(pod.encode(ContentFormat::Json).unwrap())
                        .with_resource_version((base + idx).to_string()),
                )
                .unwrap();
        }
    }
    let target = TestPod {
        meta: ObjectMeta {
            namespace: "default".to_owned(),
            name: "z-target".to_owned(),
            uid: "uid-z-target".to_owned(),
            resource_version: "500".to_owned(),
            ..ObjectMeta::default()
        },
        phase: "Running".to_owned(),
    };
    api_mock
        .seed_object(
            &target.object_ref().unwrap(),
            RawObject::from_body(target.encode(ContentFormat::Json).unwrap())
                .with_resource_version("500"),
        )
        .unwrap();

    let inf_clock = InformerManualClock::paused();
    let informer = SharedIndexInformer::<TestPod>::new(
        InformerConfig::new()
            .with_resync_period(Some(Duration::from_secs(10)))
            .with_clock(InformerClock::Manual(inf_clock.clone())),
    )
    .unwrap();
    let inf_shutdown = ShutdownController::new();
    let inf_task = {
        let inf = informer.clone();
        let client = api_mock.clone();
        let sig = inf_shutdown.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    informer.wait_for_sync().await.unwrap();

    let reconciled = Arc::new(Mutex::new(Vec::new()));
    let rec_notify = Arc::new(tokio::sync::Notify::new());
    let ctrl = Arc::new(
        Controller::new(
            CaptureReconciler {
                seen: Arc::clone(&reconciled),
                notify: Arc::clone(&rec_notify),
            },
            ControllerConfig::new("r8-p2-7-resync-seed"),
        )
        .unwrap(),
    );

    let batch1_done = Arc::new(tokio::sync::Notify::new());
    let resync_seen = Arc::new(tokio::sync::Notify::new());
    let seed_added_count = Arc::new(AtomicUsize::new(0));
    let target_seed_added = Arc::new(AtomicUsize::new(0));

    let b1 = Arc::clone(&batch1_done);
    let rs = Arc::clone(&resync_seen);
    let sc = Arc::clone(&seed_added_count);
    let tsa = Arc::clone(&target_seed_added);
    ctrl.watch_informer(&informer, move |ev| match ev {
        rk_informer::InformerEvent::Resync(p) => {
            if p.meta.name == "z-target" {
                rs.notify_one();
            }
            None
        }
        rk_informer::InformerEvent::Added(p) => {
            if sc.fetch_add(1, Ordering::SeqCst) + 1 == 64 {
                b1.notify_one();
            }
            if p.meta.name == "z-target" {
                tsa.fetch_add(1, Ordering::SeqCst);
            }
            ObjectKey::from_meta(&p.meta, true).ok()
        }
        _ => None,
    });

    let ctrl_shut = ShutdownController::new();
    let ctrl_task = {
        let c = Arc::clone(&ctrl);
        let sig = ctrl_shut.signal();
        tokio::spawn(async move { c.run(sig).await })
    };

    // Wait until batch 1 (64 items) has been seeded and yielded, then trigger a live Resync
    // BEFORE seeding reaches batch 3 (`z-target`).
    tokio::time::timeout(Duration::from_secs(2), batch1_done.notified())
        .await
        .expect("batch 1 seeded");
    inf_clock.advance(Duration::from_secs(10));
    tokio::time::timeout(Duration::from_secs(2), resync_seen.notified())
        .await
        .expect("live Resync for z-target observed mid-seed");

    let target_key = ObjectKey::namespaced("default", "z-target");
    tokio::time::timeout(Duration::from_secs(2), async {
        while !reconciled.lock().unwrap().contains(&target_key) {
            rec_notify.notified().await;
        }
    })
    .await
    .expect("z-target MUST still receive startup Added and reconcile after mid-seed Resync");

    assert_eq!(
        target_seed_added.load(Ordering::SeqCst),
        1,
        "z-target must have been mapped on startup Added despite mid-seed Resync"
    );

    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
    inf_shutdown.shutdown();
    inf_task.await.unwrap().unwrap();
}

/// Astra 6.2 R8 P2-8: `watch_informer_many` MUST materialize the mapper's
/// `IntoIterator` while holding the `SeedTracker` mutex, so a lazy iterator
/// like `std::iter::once_with(...)` whose side effect runs when iterated can
/// NEVER interleave out of order with a concurrent live watch event.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r8_p2_8_watch_informer_many_materializes_lazy_iterator_under_seed_tracker_lock() {
    struct NoopReconciler;
    impl Reconciler<ObjectKey> for NoopReconciler {
        async fn reconcile(
            &self,
            _key: ObjectKey,
            _ctx: &ReconcileContext,
        ) -> Result<ReconcileAction, ControllerError> {
            Ok(ReconcileAction::Done)
        }
    }

    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (watch_handle, watch_stream) = MockWatchStream::pair();
    api_mock.enqueue_watch(watch_stream);

    let seed_pod = TestPod {
        meta: ObjectMeta {
            namespace: "default".to_owned(),
            name: "z-lazy".to_owned(),
            uid: "uid-lazy".to_owned(),
            resource_version: "1".to_owned(),
            ..ObjectMeta::default()
        },
        phase: "Pending".to_owned(),
    };
    api_mock
        .seed_object(
            &seed_pod.object_ref().unwrap(),
            RawObject::from_body(seed_pod.encode(ContentFormat::Json).unwrap())
                .with_resource_version("1"),
        )
        .unwrap();

    let inf_clock = InformerManualClock::paused();
    let informer = SharedIndexInformer::<TestPod>::new(
        InformerConfig::new().with_clock(InformerClock::Manual(inf_clock)),
    )
    .unwrap();
    let inf_shutdown = ShutdownController::new();
    let inf_task = {
        let inf = informer.clone();
        let client = api_mock.clone();
        let sig = inf_shutdown.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    informer.wait_for_sync().await.unwrap();

    let ctrl = Arc::new(
        Controller::new(NoopReconciler, ControllerConfig::new("r8-p2-8-lazy-iter")).unwrap(),
    );

    let seed_entered = Arc::new(tokio::sync::Notify::new());
    let live_done = Arc::new(tokio::sync::Notify::new());
    let state_log = Arc::new(Mutex::new(Vec::<String>::new()));
    let latest_state = Arc::new(Mutex::new(String::new()));

    let se = Arc::clone(&seed_entered);
    let ld = Arc::clone(&live_done);
    let log_cb = Arc::clone(&state_log);
    let latest_cb = Arc::clone(&latest_state);
    ctrl.watch_informer_many(&informer, move |ev| {
        let is_seed_added = matches!(ev, rk_informer::InformerEvent::Added(_));
        let rv = ev.object().meta.resource_version.clone();
        let key = ObjectKey::from_meta(&ev.object().meta, true).ok();
        let se = Arc::clone(&se);
        let ld = Arc::clone(&ld);
        let log_cb = Arc::clone(&log_cb);
        let latest_cb = Arc::clone(&latest_cb);
        std::iter::once_with(move || {
            if is_seed_added {
                se.notify_one();
                // Pause inside the lazy iterator: if `SeedTracker` mutex were already
                // released before iterating, the concurrent live Modified("2") would
                // execute first and then this older seed("1") would overwrite it!
                std::thread::sleep(Duration::from_millis(80));
            }
            let tag = if is_seed_added {
                format!("seed-{rv}")
            } else {
                format!("live-{rv}")
            };
            log_cb.lock().unwrap().push(tag.clone());
            *latest_cb.lock().unwrap() = tag;
            if !is_seed_added {
                ld.notify_one();
            }
            key
        })
        .flatten()
    });

    let ctrl_shut = ShutdownController::new();
    let ctrl_task = {
        let c = Arc::clone(&ctrl);
        let sig = ctrl_shut.signal();
        tokio::spawn(async move { c.run(sig).await })
    };

    tokio::time::timeout(Duration::from_secs(2), seed_entered.notified())
        .await
        .expect("seed lazy iterator entered");

    // Push live Modified("2") while seed's `once_with` is sleeping inside iteration.
    let live_pod = TestPod {
        meta: ObjectMeta {
            namespace: "default".to_owned(),
            name: "z-lazy".to_owned(),
            uid: "uid-lazy".to_owned(),
            resource_version: "2".to_owned(),
            ..ObjectMeta::default()
        },
        phase: "Running".to_owned(),
    };
    watch_handle.push_event(ClientWatchEvent::Modified(
        RawObject::from_body(live_pod.encode(ContentFormat::Json).unwrap())
            .with_resource_version("2"),
    ));

    tokio::time::timeout(Duration::from_secs(2), live_done.notified())
        .await
        .expect("live lazy iterator completed");

    ctrl_shut.shutdown();
    ctrl_task.await.unwrap().unwrap();
    inf_shutdown.shutdown();
    inf_task.await.unwrap().unwrap();

    assert_eq!(
        *latest_state.lock().unwrap(),
        "live-2",
        "older seed lazy iterator overwrote newer live state!"
    );
    assert_eq!(
        *state_log.lock().unwrap(),
        vec!["seed-1".to_owned(), "live-2".to_owned()],
        "seed and live lazy iterators interleaved out of order!"
    );
}

// ---------------------------------------------------------------------------
// Allocation probes (`CountingAlloc`, thread-local counter).
//
// The counter is per thread so concurrently running tests in this binary
// never pollute each other; each probe drives everything on a
// `current_thread` runtime and only reads its own thread's count.
// ---------------------------------------------------------------------------

mod alloc_probe {
    use core::cell::Cell;
    use std::alloc::{GlobalAlloc, Layout, System};

    thread_local! {
        static THREAD_ALLOCS: Cell<usize> = const { Cell::new(0) };
    }

    fn bump() {
        let _ignored = THREAD_ALLOCS.try_with(|c| c.set(c.get().wrapping_add(1)));
    }

    /// Heap allocations (alloc / alloc_zeroed / realloc) made so far on the
    /// calling thread.
    pub(super) fn thread_allocs() -> usize {
        THREAD_ALLOCS.try_with(Cell::get).unwrap_or(0)
    }

    pub(super) struct CountingAlloc;

    #[allow(unsafe_code)]
    // SAFETY: forwards every call unchanged to `System`, which upholds the
    // `GlobalAlloc` contract; the counter is a const-initialised thread-local
    // `Cell` that never allocates.
    unsafe impl GlobalAlloc for CountingAlloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            bump();
            // SAFETY: same `layout` contract as the caller's.
            unsafe { System.alloc(l) }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            // SAFETY: `p` came from this allocator (`System`).
            unsafe { System.dealloc(p, l) }
        }
        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
            bump();
            // SAFETY: same `layout` contract as the caller's.
            unsafe { System.alloc_zeroed(l) }
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
            bump();
            // SAFETY: `p` came from this allocator with `l`, `new` is the new size.
            unsafe { System.realloc(p, l, new) }
        }
    }
}

#[global_allocator]
static COUNTING_ALLOC: alloc_probe::CountingAlloc = alloc_probe::CountingAlloc;

/// Cooperatively yields (no timers, no allocations) until `cond` holds.
async fn probe_yield_until(mut cond: impl FnMut() -> bool) {
    for _ in 0..100_000 {
        if cond() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("alloc probe: condition never reached");
}

/// `default/<name>` probe pod at `rv`: its [`ObjectRef`] and wire object.
fn probe_pod(name: &str, rv: usize) -> (ObjectRef, RawObject) {
    let pod = TestPod {
        meta: ObjectMeta {
            namespace: "default".to_owned(),
            name: name.to_owned(),
            resource_version: rv.to_string(),
            ..ObjectMeta::default()
        },
        phase: "Running".to_owned(),
    };
    let raw = RawObject::from_body(pod.encode(ContentFormat::Json).unwrap())
        .with_resource_version(rv.to_string());
    (pod.object_ref().unwrap(), raw)
}

/// Reconciler that returns `Done` and shuts the controller down after
/// `stop_after` reconciles.
struct ProbeStopAfterReconciler {
    reconciled: Arc<AtomicUsize>,
    stop_after: usize,
    stop: ShutdownController,
}

impl ProbeStopAfterReconciler {
    fn record(&self) -> Result<ReconcileAction, ControllerError> {
        if self.reconciled.fetch_add(1, Ordering::SeqCst) + 1 == self.stop_after {
            self.stop.shutdown();
        }
        Ok(ReconcileAction::Done)
    }
}

impl Reconciler<String> for ProbeStopAfterReconciler {
    async fn reconcile(
        &self,
        _key: String,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        self.record()
    }
}

impl Reconciler<ObjectKey> for ProbeStopAfterReconciler {
    async fn reconcile(
        &self,
        _key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        self.record()
    }
}

const PROBE_WARMUP_EVENTS: usize = 16;
const PROBE_MEASURED_EVENTS: usize = 64;
const PROBE_RECONCILES: usize = 64;

/// Probe: heap allocations on the live informer-event -> key -> enqueue path
/// (`watch_informer_keys`, `Option<ObjectKey>` mapper) for 64 steady-state
/// `Modified` events of one already-queued key (the queue coalesces it, so
/// the workqueue itself does not grow). Includes the informer's own
/// decode/store work, which is constant per event.
#[tokio::test(flavor = "current_thread")]
async fn alloc_probe_watch_event_to_enqueue_steady_state() {
    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (watch_handle, watch_stream) = MockWatchStream::pair();
    api_mock.enqueue_watch(watch_stream);
    let informer = SharedIndexInformer::<TestPod>::new(
        InformerConfig::new().with_clock(InformerClock::Manual(InformerManualClock::paused())),
    )
    .unwrap();
    let ctrl = Controller::<ObjectKey, _>::new(
        ProbeStopAfterReconciler {
            reconciled: Arc::new(AtomicUsize::new(0)),
            stop_after: usize::MAX,
            stop: ShutdownController::new(),
        },
        ControllerConfig::new("alloc-probe-events"),
    )
    .unwrap();
    ctrl.watch_informer_keys(&informer);
    // Registered after the controller's handler: sync handlers run in
    // registration order, synchronously per event.
    let delivered = Arc::new(AtomicUsize::new(0));
    let _count_guard = {
        let delivered = Arc::clone(&delivered);
        informer.add_sync_handler(move |_ev| {
            delivered.fetch_add(1, Ordering::SeqCst);
        })
    };

    let inf_shutdown = ShutdownController::new();
    let inf_task = {
        let inf = informer.clone();
        let client = api_mock.clone();
        let sig = inf_shutdown.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    informer.wait_for_sync().await.unwrap();

    let mut events = (0..PROBE_WARMUP_EVENTS + PROBE_MEASURED_EVENTS)
        .map(|i| {
            let (_target, raw) = probe_pod("probe-pod", i + 2);
            if i == 0 {
                ClientWatchEvent::Added(raw)
            } else {
                ClientWatchEvent::Modified(raw)
            }
        })
        .collect::<Vec<_>>()
        .into_iter();
    let mut target = 0usize;
    for ev in events.by_ref().take(PROBE_WARMUP_EVENTS) {
        target += 1;
        assert!(watch_handle.push_event(ev));
        probe_yield_until(|| delivered.load(Ordering::SeqCst) >= target).await;
    }
    assert_eq!(
        ctrl.queue().len(),
        1,
        "one key, coalesced in the ready queue"
    );

    let before = alloc_probe::thread_allocs();
    for ev in events {
        target += 1;
        assert!(watch_handle.push_event(ev));
        probe_yield_until(|| delivered.load(Ordering::SeqCst) >= target).await;
    }
    let n = alloc_probe::thread_allocs().wrapping_sub(before);

    assert_eq!(
        ctrl.queue().len(),
        1,
        "one key, coalesced in the ready queue"
    );
    watch_handle.close();
    inf_shutdown.shutdown();
    inf_task.await.unwrap().unwrap();

    const WATCH_EVENT_ENQUEUE_ALLOCS_BUDGET: usize = 960;
    assert!(
        n <= WATCH_EVENT_ENQUEUE_ALLOCS_BUDGET,
        "WATCH_EVENT_ENQUEUE_ALLOCS_BUDGET measured {n}"
    );
}

/// Probe: heap allocations for a full `Controller::run` that dequeues,
/// reconciles (`Done`) and forgets 64 pre-enqueued `String` keys on one
/// worker, then drains and stops (`String` keys make every per-reconcile key
/// clone visible as an allocation).
#[tokio::test(flavor = "current_thread")]
async fn alloc_probe_reconcile_dispatch_string_keys() {
    let stop = ShutdownController::new();
    let reconciled = Arc::new(AtomicUsize::new(0));
    let ctrl = Controller::<String, _>::new(
        ProbeStopAfterReconciler {
            reconciled: Arc::clone(&reconciled),
            stop_after: PROBE_RECONCILES,
            stop: stop.clone(),
        },
        ControllerConfig::new("alloc-probe-reconcile"),
    )
    .unwrap();
    for i in 0..PROBE_RECONCILES {
        ctrl.enqueue(format!("probe-key-{i:03}"));
    }
    let run = Box::pin(ctrl.run(stop.signal()));

    let before = alloc_probe::thread_allocs();
    let stats = run.await.unwrap();
    let n = alloc_probe::thread_allocs().wrapping_sub(before);

    let expected = u64::try_from(PROBE_RECONCILES).unwrap();
    assert_eq!(reconciled.load(Ordering::SeqCst), PROBE_RECONCILES);
    assert_eq!(stats.reconciles, expected);
    assert_eq!(stats.succeeded, expected);
    assert_eq!(stats.errors, 0);

    const RECONCILE_DISPATCH_ALLOCS_BUDGET: usize = 140;
    assert!(
        n <= RECONCILE_DISPATCH_ALLOCS_BUDGET,
        "RECONCILE_DISPATCH_ALLOCS_BUDGET measured {n}"
    );
}

/// Probe: heap allocations for a full `Controller::run` that seeds 64
/// already-cached pods from the informer lister (no live events during the
/// seed run), reconciles each key once (`Done`) and stops. The lister
/// snapshot itself runs on a blocking-pool thread and is not counted.
#[test]
fn alloc_probe_startup_seed_and_reconcile() {
    // Reuse the warmed worker even if it has yet to signal that it is idle.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(probe_startup_seed_and_reconcile());
}

async fn probe_startup_seed_and_reconcile() {
    let api_mock = MockClient::with_format(ContentFormat::Json);
    let (watch_handle, watch_stream) = MockWatchStream::pair();
    api_mock.enqueue_watch(watch_stream);
    for i in 0..PROBE_RECONCILES {
        let (target, raw) = probe_pod(&format!("seed-pod-{i:03}"), i + 1);
        api_mock.seed_object(&target, raw).unwrap();
    }
    let informer = SharedIndexInformer::<TestPod>::new(
        InformerConfig::new().with_clock(InformerClock::Manual(InformerManualClock::paused())),
    )
    .unwrap();
    let inf_shutdown = ShutdownController::new();
    let inf_task = {
        let inf = informer.clone();
        let client = api_mock.clone();
        let sig = inf_shutdown.signal();
        tokio::spawn(async move { inf.run(&client, sig).await })
    };
    informer.wait_for_sync().await.unwrap();
    // Start the blocking worker during the cache check. Otherwise libtest's
    // output capture hook allocates on the measured thread at first spawn.
    let lister = informer.lister();
    let cached = tokio::task::spawn_blocking(move || lister.list_all().len())
        .await
        .unwrap();
    assert_eq!(cached, PROBE_RECONCILES);

    let stop = ShutdownController::new();
    let reconciled = Arc::new(AtomicUsize::new(0));
    let ctrl = Controller::<ObjectKey, _>::new(
        ProbeStopAfterReconciler {
            reconciled: Arc::clone(&reconciled),
            stop_after: PROBE_RECONCILES,
            stop: stop.clone(),
        },
        ControllerConfig::new("alloc-probe-seed"),
    )
    .unwrap();
    // Registered after sync: every key comes from startup seeding.
    ctrl.watch_informer_keys(&informer);
    let run = Box::pin(ctrl.run(stop.signal()));

    let before = alloc_probe::thread_allocs();
    let stats = run.await.unwrap();
    let n = alloc_probe::thread_allocs().wrapping_sub(before);

    let expected = u64::try_from(PROBE_RECONCILES).unwrap();
    assert_eq!(reconciled.load(Ordering::SeqCst), PROBE_RECONCILES);
    assert_eq!(stats.reconciles, expected);
    assert_eq!(stats.succeeded, expected);
    watch_handle.close();
    inf_shutdown.shutdown();
    inf_task.await.unwrap().unwrap();

    const STARTUP_SEED_ALLOCS_BUDGET: usize = 228;
    assert!(
        n <= STARTUP_SEED_ALLOCS_BUDGET,
        "STARTUP_SEED_ALLOCS_BUDGET measured {n}"
    );
}
