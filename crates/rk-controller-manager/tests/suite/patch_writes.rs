//! End-to-end verification of targeted `PATCH` writes in `rk-controller-manager`:
//!
//! 1. **Payload byte reduction (>=60%)** on live controller reconciliation loops:
//!    * `NodeLifecycleController` tainting & `Unknown` condition updates on realistic
//!      multi-KiB `Node` objects.
//!    * `PvcProtectionController`, `PvProtectionController`, and
//!      `VacProtectionController` finalizer add/remove writes.
//!    * `DeploymentController`, `ReplicaSetController`, and `JobController`
//!      adoption, scaling, finalizer removal, and `/status` updates.
//! 2. **Optimistic concurrency (`409 Conflict` CAS)**: stale `resourceVersion`
//!    preconditions in emitted `PATCH` / `PATCH /status` payloads fail with
//!    `409 Conflict` and never silently clobber concurrent mutations.
//! 3. **Leader-fencing parity**: `ControllerManager::with_fencing` routes
//!    `patch` and `patch_subresource` through `FencedWriteClient::patch_fenced`
//!    / `patch_subresource_fenced` while leading and blocks writes after
//!    leadership takeover.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rk_api_apps::{Deployment, ReplicaSet};
use rk_api_batch::Job;
use rk_api_coordination::Lease;
use rk_api_core::{
    Container, ContainerImage, EnvVar, Node, NodeCondition, PersistentVolume,
    PersistentVolumeClaim, Pod, PodCondition, Volume, VolumeMount,
};
use rk_api_meta::{FieldsV1, ManagedFieldsEntry, ObjectMeta, Quantity, Time};
use rk_api_storage::VolumeAttributesClass;
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteCollectionOptions,
    DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody, GetOptions, Identity,
    ListOptions, ListResult, MappedWatchStream, NamespaceScope, ObjectRef, PatchBody, PatchOptions,
    RawObject, RequestContext, ResourceObject, RkClient, Subresource, UpdateOptions, WatchOptions,
    watch_typed_mapped,
};
use rk_controller_manager::resource::Kube;
use rk_controller_manager::sink::FencedCollectionWriteClient;
use rk_controller_manager::storage::{
    PvProtectionController, PvcProtectionController, VAC_PROTECTION_FINALIZER,
    VacProtectionController,
};
use rk_controller_manager::workloads::job::JOB_TRACKING_FINALIZER;
use rk_controller_manager::workloads::{
    NodeLifecycleConfig, NodeLifecycleController, NodeLifecycleInformers,
};
use rk_controller_manager::{ControllerManager, ControllerName};
use rk_controller_runtime::{
    ControllerConfig, ControllerError, FencedWriteClient, FencingToken, LeaderElectionConfig,
    LiveWriteSink, ManualRuntimeClock, RuntimeClock,
};
use rk_informer::{InformerConfig, SharedInformerFactory, ShutdownController};
use rk_volume_binding::{PV_PROTECTION_FINALIZER, PVC_PROTECTION_FINALIZER};

use super::fake::FakeServer;
use super::{
    base_config, consistently, deployment, deployment_done, eventually, labels, make_ns, meta,
    selector, stop,
};

fn anon_ctx() -> RequestContext {
    RequestContext::new(Identity::anonymous())
}

#[derive(Clone, Debug)]
struct RecordedWireWrite {
    verb: &'static str,
    fenced: bool,
    resource: String,
    name: String,
    bytes: usize,
    payload: Vec<u8>,
}

/// Transparent `RkClient` + `FencedWriteClient` wrapper around [`FakeServer`]
/// recording every mutating wire call and exact serialized payload size in
/// bytes.
#[derive(Clone)]
struct RecordingClient {
    inner: FakeServer,
    writes: Arc<Mutex<Vec<RecordedWireWrite>>>,
}

impl RecordingClient {
    fn new(inner: FakeServer) -> Self {
        Self {
            inner,
            writes: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn record(&self, verb: &'static str, fenced: bool, target: &ObjectRef, payload: &[u8]) {
        self.writes.lock().unwrap().push(RecordedWireWrite {
            verb,
            fenced,
            resource: target.gvr.resource.clone(),
            name: target.name.clone(),
            bytes: payload.len(),
            payload: payload.to_vec(),
        });
    }

    fn snapshot(&self) -> Vec<RecordedWireWrite> {
        self.writes.lock().unwrap().clone()
    }
}

impl RkClient for RecordingClient {
    type Watch = <FakeServer as RkClient>::Watch;
    type TypedWatch<T: ResourceObject> = MappedWatchStream<Self::Watch, T>;

    fn preferred_format(&self) -> ContentFormat {
        RkClient::preferred_format(&self.inner)
    }

    async fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        RkClient::get(&self.inner, ctx, target, opts).await
    }

    async fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        RkClient::list(&self.inner, ctx, collection, opts).await
    }

    async fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        RkClient::create(&self.inner, ctx, collection, body, opts).await
    }

    async fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        self.record("PUT", false, target, &body.bytes);
        RkClient::update(&self.inner, ctx, target, body, opts).await
    }

    async fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        self.record("PATCH", false, target, &patch.bytes);
        RkClient::patch(&self.inner, ctx, target, patch, opts).await
    }

    async fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ClientError> {
        RkClient::delete(&self.inner, ctx, target, opts).await
    }

    async fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ClientError> {
        RkClient::delete_collection(&self.inner, ctx, collection, opts).await
    }

    async fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> Result<Self::Watch, ClientError> {
        RkClient::watch(&self.inner, ctx, collection, opts).await
    }

    async fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        RkClient::get_subresource(&self.inner, ctx, target, subresource, opts).await
    }

    async fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        self.record("PUT_SUB", false, target, &body.bytes);
        RkClient::update_subresource(&self.inner, ctx, target, subresource, body, opts).await
    }

    async fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        self.record("PATCH_SUB", false, target, &patch.bytes);
        RkClient::patch_subresource(&self.inner, ctx, target, subresource, patch, opts).await
    }

    async fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        RkClient::create_subresource(&self.inner, ctx, target, subresource, body, opts).await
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

impl FencedWriteClient for RecordingClient {
    fn preferred_format(&self) -> ContentFormat {
        FencedWriteClient::preferred_format(&self.inner)
    }

    fn create_fenced(
        &self,
        ctx: &RequestContext,
        token: &FencingToken,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send {
        self.inner.create_fenced(ctx, token, collection, body, opts)
    }

    fn update_fenced(
        &self,
        ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send {
        self.record("PUT", true, target, &body.bytes);
        self.inner.update_fenced(ctx, token, target, body, opts)
    }

    fn patch_fenced(
        &self,
        ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send {
        self.record("PATCH", true, target, &patch.bytes);
        self.inner.patch_fenced(ctx, token, target, patch, opts)
    }

    fn delete_fenced(
        &self,
        ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ControllerError>> + Send {
        self.inner.delete_fenced(ctx, token, target, opts)
    }

    fn create_subresource_fenced(
        &self,
        ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send {
        self.inner
            .create_subresource_fenced(ctx, token, target, subresource, body, opts)
    }

    fn update_subresource_fenced(
        &self,
        ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send {
        self.record("PUT_SUB", true, target, &body.bytes);
        self.inner
            .update_subresource_fenced(ctx, token, target, subresource, body, opts)
    }

    fn patch_subresource_fenced(
        &self,
        ctx: &RequestContext,
        token: &FencingToken,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ControllerError>> + Send {
        self.record("PATCH_SUB", true, target, &patch.bytes);
        self.inner
            .patch_subresource_fenced(ctx, token, target, subresource, patch, opts)
    }
}

impl FencedCollectionWriteClient for RecordingClient {
    fn delete_collection_fenced(
        &self,
        ctx: &RequestContext,
        token: &FencingToken,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ControllerError>> + Send {
        self.inner
            .delete_collection_fenced(ctx, token, collection, opts)
    }
}

fn heavy_managed_fields(count: usize) -> Vec<ManagedFieldsEntry> {
    (0..count)
        .map(|i| ManagedFieldsEntry {
            manager: format!("kube-controller-manager-{i}"),
            operation: "Update".to_owned(),
            api_version: "v1".to_owned(),
            fields_type: "FieldsV1".to_owned(),
            fields_v1: Some(FieldsV1::new(
                br#"{"f:metadata":{"f:annotations":{},"f:labels":{}},"f:spec":{"f:containers":{},"f:volumes":{}}}"#.to_vec(),
            )),
            ..ManagedFieldsEntry::default()
        })
        .collect()
}

fn json_size<M: rk_api_meta::schema::Message>(msg: &M) -> usize {
    let mut buf = Vec::new();
    rk_wire::encode_json(msg, &mut buf).unwrap();
    buf.len()
}

fn realistic_node(name: &str, ready: &str, now: Time) -> Node {
    let mut n = Node {
        metadata: ObjectMeta {
            name: name.to_owned(),
            labels: Some(labels(&[
                ("kubernetes.io/hostname", name),
                ("topology.kubernetes.io/zone", "us-east-1a"),
                ("node-role.kubernetes.io/worker", ""),
            ])),
            annotations: Some(labels(&[(
                "volumes.kubernetes.io/controller-managed-attach-detach",
                "true",
            )])),
            managed_fields: heavy_managed_fields(8),
            creation_timestamp: now,
            ..ObjectMeta::default()
        },
        ..Node::default()
    };
    for i in 0..45 {
        n.status.images.push(ContainerImage {
            names: Some(vec![
                format!("registry.k8s.io/prod/workload-{i}@sha256:{i:064x}"),
                format!("registry.k8s.io/prod/workload-{i}:v1.37.{i}"),
            ]),
            size_bytes: 150_000_000,
        });
    }
    n.status.conditions.push(NodeCondition {
        type_: "Ready".to_owned(),
        status: ready.to_owned(),
        last_heartbeat_time: now,
        last_transition_time: now,
        reason: "KubeletReady".to_owned(),
        message: "kubelet is posting ready status".to_owned(),
    });
    n
}

fn realistic_container(name: &str, image: &str) -> Container {
    Container {
        name: name.to_owned(),
        image: image.to_owned(),
        env: (0..12)
            .map(|i| EnvVar {
                name: format!("APP_CONFIG_KEY_{i}"),
                value: format!("production-configuration-value-number-{i}"),
                ..EnvVar::default()
            })
            .collect(),
        volume_mounts: vec![VolumeMount {
            name: "app-config".to_owned(),
            mount_path: "/etc/app/config".to_owned(),
            ..VolumeMount::default()
        }],
        ..Container::default()
    }
}

/// Verifies `NodeLifecycleController` emits targeted `PATCH` (for taints) and
/// `PATCH /status` (for `Unknown` conditions & pod `Ready=False`) with >=60%
/// payload byte reduction vs full-object `PUT`, and preserves `409 Conflict`
/// CAS preconditions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nodelifecycle_uses_targeted_patches_with_cas_and_payload_reduction() {
    let server = FakeServer::new();
    let rec = RecordingClient::new(server.clone());
    make_ns(&server, "kube-node-lease").await;
    make_ns(&server, "default").await;

    let clock = Arc::new(ManualRuntimeClock::with_offsets(
        Duration::ZERO,
        1_700_000_000,
    ));
    let now = Time::from_unix_seconds(1_700_000_000);
    let node = realistic_node("worker-big", "True", now);
    let full_node_bytes = json_size(&node);
    assert!(
        full_node_bytes > 8_000,
        "realistic Node should exceed 8 KiB, got {full_node_bytes}B"
    );
    server.create_obj(node).await;

    let mut pod = Pod {
        metadata: meta("default", "app-0"),
        ..Pod::default()
    };
    pod.metadata.managed_fields = heavy_managed_fields(6);
    pod.spec.node_name = "worker-big".to_owned();
    pod.spec.containers = Some(vec![realistic_container("app", "registry.k8s.io/app:v1")]);
    pod.spec.volumes.push(Volume {
        name: "app-config".to_owned(),
        ..Volume::default()
    });
    pod.status.conditions.push(PodCondition {
        type_: "Ready".to_owned(),
        status: "True".to_owned(),
        ..PodCondition::default()
    });
    let full_pod_bytes = json_size(&pod);
    server.create_obj(pod).await;

    let factory = SharedInformerFactory::with_default_config(
        rec.clone(),
        InformerConfig::default().with_request_context(anon_ctx()),
    );
    let nodes = factory.informer::<Kube<Node>>().unwrap();
    let pods = factory.informer::<Kube<Pod>>().unwrap();
    let leases = factory.informer::<Kube<Lease>>().unwrap();

    let ctx = rk_controller_manager::util::ControllerContext::new(
        rec.clone(),
        LiveWriteSink::new(rec.clone()),
        anon_ctx(),
        RuntimeClock::Manual(Arc::clone(&clock)),
    );
    let ctrl = NodeLifecycleController::new(
        ctx,
        &NodeLifecycleInformers {
            nodes: nodes.clone(),
            pods: pods.clone(),
            leases: leases.clone(),
        },
        NodeLifecycleConfig {
            grace_period: Duration::from_secs(10),
            startup_grace_period: Duration::from_secs(10),
            ..NodeLifecycleConfig::default()
        },
    )
    .into_controller(
        ControllerConfig::new("nodelifecycle"),
        &NodeLifecycleInformers {
            nodes,
            pods,
            leases,
        },
    )
    .unwrap();

    let inf = factory.start().unwrap();
    let stop_ctrl = ShutdownController::new();
    let sig = stop_ctrl.signal();
    let task = tokio::spawn(async move {
        drop(ctrl.run(sig).await);
    });

    // Advance past grace period so NodeLifecycle marks conditions Unknown,
    // adds unreachable:NoSchedule + NoExecute taints, and marks Pod Ready=False.
    tokio::time::sleep(Duration::from_millis(80)).await;
    clock.advance(Duration::from_secs(15));

    eventually(
        &server,
        "",
        "node marked Unknown and tainted via PATCH",
        || {
            server.get::<Node>("", "worker-big").is_some_and(|n| {
                n.status
                    .conditions
                    .iter()
                    .any(|c| c.type_ == "Ready" && c.status == "Unknown")
                    && n.spec
                        .taints
                        .iter()
                        .any(|t| t.key == "node.kubernetes.io/unreachable")
            }) && server.get::<Pod>("default", "app-0").is_some_and(|p| {
                p.status
                    .conditions
                    .iter()
                    .any(|c| c.type_ == "Ready" && c.status == "False")
            })
        },
    )
    .await;

    stop_ctrl.shutdown();
    drop(task.await);
    drop(inf.shutdown_and_join().await);

    let writes = rec.snapshot();
    let node_puts: Vec<_> = writes
        .iter()
        .filter(|w| w.resource == "nodes" && (w.verb == "PUT" || w.verb == "PUT_SUB"))
        .collect();
    assert!(
        node_puts.is_empty(),
        "NodeLifecycle must not send full-Node PUTs, saw {node_puts:?}"
    );
    let node_taint_patches: Vec<_> = writes
        .iter()
        .filter(|w| w.resource == "nodes" && w.verb == "PATCH")
        .collect();
    assert!(
        !node_taint_patches.is_empty(),
        "expected at least one Node taint PATCH"
    );
    for w in &node_taint_patches {
        let v: serde_json::Value = serde_json::from_slice(&w.payload).unwrap();
        assert!(
            v["metadata"]["resourceVersion"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "Node taint PATCH must pin resourceVersion: {v}"
        );
        assert!(
            w.bytes * 100 <= full_node_bytes * 40,
            "Node taint PATCH ({}B) must reduce payload by >=60% vs full PUT ({full_node_bytes}B)",
            w.bytes
        );
    }

    let node_status_patches: Vec<_> = writes
        .iter()
        .filter(|w| w.resource == "nodes" && w.verb == "PATCH_SUB")
        .collect();
    assert!(
        !node_status_patches.is_empty(),
        "expected Node condition PATCH /status"
    );
    for w in &node_status_patches {
        let v: serde_json::Value = serde_json::from_slice(&w.payload).unwrap();
        assert!(
            v["metadata"]["resourceVersion"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "Node status PATCH must pin resourceVersion: {v}"
        );
        assert!(
            w.bytes * 100 <= full_node_bytes * 40,
            "Node status PATCH ({}B) must reduce payload by >=60% vs full PUT ({full_node_bytes}B)",
            w.bytes
        );
    }

    let pod_status_patches: Vec<_> = writes
        .iter()
        .filter(|w| w.resource == "pods" && w.verb == "PATCH_SUB")
        .collect();
    assert!(
        !pod_status_patches.is_empty(),
        "expected Pod Ready=False PATCH /status"
    );
    for w in &pod_status_patches {
        assert!(
            w.bytes * 100 <= full_pod_bytes * 40,
            "Pod status PATCH ({}B) must reduce payload by >=60% vs full PUT ({full_pod_bytes}B)",
            w.bytes
        );
    }

    // Replaying the captured Node taint PATCH against the now-newer Node RV must
    // fail with 409 Conflict (exact CAS parity with full-object PUT).
    let stale = node_taint_patches[0].payload.clone();
    let err = RkClient::patch(
        &server,
        &anon_ctx(),
        &ObjectRef::cluster(Kube::<Node>::gvr(), "worker-big"),
        PatchBody::merge_patch(stale),
        &PatchOptions::default(),
    )
    .await
    .expect_err("stale resourceVersion PATCH must conflict");
    assert!(
        err.is_conflict(),
        "expected 409 Conflict on stale Node PATCH, got {err:?}"
    );
}

/// Verifies `PvcProtectionController`, `PvProtectionController`, and
/// `VacProtectionController` use targeted `PATCH` with `resourceVersion` CAS
/// (both add and remove), achieve >=60% payload reduction, and reject stale-RV
/// patches with `409 Conflict`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn storage_protection_controllers_use_targeted_patches_with_cas_and_payload_reduction() {
    let server = FakeServer::new();
    let rec = RecordingClient::new(server.clone());
    make_ns(&server, "prot").await;

    let mut pvc = PersistentVolumeClaim {
        metadata: meta("prot", "data-0"),
        ..PersistentVolumeClaim::default()
    };
    pvc.metadata.managed_fields = heavy_managed_fields(6);
    pvc.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pvc.spec.storage_class_name = Some("fast".to_owned());
    pvc.spec.resources.requests = Some(BTreeMap::from([(
        "storage".to_owned(),
        "10Gi".parse::<Quantity>().unwrap(),
    )]));
    let full_pvc_bytes = json_size(&pvc);
    server.create_obj(pvc).await;

    let mut pv = PersistentVolume {
        metadata: ObjectMeta {
            name: "pv-0".to_owned(),
            managed_fields: heavy_managed_fields(6),
            ..ObjectMeta::default()
        },
        ..PersistentVolume::default()
    };
    pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
    pv.spec.storage_class_name = "fast".to_owned();
    let full_pv_bytes = json_size(&pv);
    server.create_obj(pv).await;

    let mut vac = VolumeAttributesClass {
        metadata: ObjectMeta {
            name: "vac-gold".to_owned(),
            managed_fields: heavy_managed_fields(6),
            ..ObjectMeta::default()
        },
        driver_name: "csi.example.com".to_owned(),
        parameters: Some(labels(&[
            ("iops", "10000"),
            ("throughput", "500Mi"),
            ("tier", "gold"),
        ])),
        ..VolumeAttributesClass::default()
    };
    vac.metadata.annotations = Some(labels(&[("description", "gold storage class")]));
    let full_vac_bytes = json_size(&vac);
    server.create_obj(vac).await;

    let factory = SharedInformerFactory::with_default_config(
        rec.clone(),
        InformerConfig::default().with_request_context(anon_ctx()),
    );
    let pods = factory.informer::<Kube<Pod>>().unwrap();
    let pvcs = factory.informer::<Kube<PersistentVolumeClaim>>().unwrap();
    let pvs = factory.informer::<Kube<PersistentVolume>>().unwrap();
    let vacs = factory.informer::<Kube<VolumeAttributesClass>>().unwrap();

    let ctx = rk_controller_manager::util::ControllerContext::new(
        rec.clone(),
        LiveWriteSink::new(rec.clone()),
        anon_ctx(),
        RuntimeClock::System,
    );
    let pvc_ctrl = PvcProtectionController::new(ctx.clone(), &pvcs, &pods)
        .into_controller(ControllerConfig::new("pvc-prot"), &pvcs, &pods)
        .unwrap();
    let pv_ctrl = PvProtectionController::new(ctx.clone(), &pvs)
        .into_controller(ControllerConfig::new("pv-prot"), &pvs)
        .unwrap();
    let vac_ctrl = VacProtectionController::new(ctx, &vacs, &pvcs, &pvs)
        .into_controller(ControllerConfig::new("vac-prot"), &vacs, &pvcs, &pvs)
        .unwrap();

    let inf = factory.start().unwrap();
    let stop_ctrl = ShutdownController::new();
    let (s1, s2, s3) = (stop_ctrl.signal(), stop_ctrl.signal(), stop_ctrl.signal());
    let t1 = tokio::spawn(async move {
        drop(pvc_ctrl.run(s1).await);
    });
    let t2 = tokio::spawn(async move {
        drop(pv_ctrl.run(s2).await);
    });
    let t3 = tokio::spawn(async move {
        drop(vac_ctrl.run(s3).await);
    });

    eventually(&server, "prot", "all protection finalizers added", || {
        server
            .get::<PersistentVolumeClaim>("prot", "data-0")
            .is_some_and(|c| {
                c.metadata
                    .finalizers
                    .iter()
                    .any(|f| f == PVC_PROTECTION_FINALIZER)
            })
            && server.get::<PersistentVolume>("", "pv-0").is_some_and(|v| {
                v.metadata
                    .finalizers
                    .iter()
                    .any(|f| f == PV_PROTECTION_FINALIZER)
            })
            && server
                .get::<VolumeAttributesClass>("", "vac-gold")
                .is_some_and(|v| {
                    v.metadata
                        .finalizers
                        .iter()
                        .any(|f| f == VAC_PROTECTION_FINALIZER)
                })
    })
    .await;

    // Verify stale-RV CAS rejection on PVC protection finalizer PATCH before deletion.
    let stale_pvc_patch = rec
        .snapshot()
        .into_iter()
        .find(|w| w.resource == "persistentvolumeclaims" && w.verb == "PATCH")
        .unwrap()
        .payload;
    let err = RkClient::patch(
        &server,
        &anon_ctx(),
        &ObjectRef::namespaced(Kube::<PersistentVolumeClaim>::gvr(), "prot", "data-0"),
        PatchBody::merge_patch(stale_pvc_patch),
        &PatchOptions::default(),
    )
    .await
    .expect_err("stale PVC finalizer PATCH must fail with 409 Conflict");
    assert!(err.is_conflict(), "expected 409 Conflict, got {err:?}");

    // Delete all three objects and verify protection controllers remove
    // finalizers via targeted PATCH too.
    server
        .delete_obj::<PersistentVolumeClaim>("prot", "data-0", None)
        .await
        .unwrap();
    server
        .delete_obj::<PersistentVolume>("", "pv-0", None)
        .await
        .unwrap();
    server
        .delete_obj::<VolumeAttributesClass>("", "vac-gold", None)
        .await
        .unwrap();

    eventually(&server, "prot", "all protected objects deleted", || {
        server
            .get::<PersistentVolumeClaim>("prot", "data-0")
            .is_none()
            && server.get::<PersistentVolume>("", "pv-0").is_none()
            && server
                .get::<VolumeAttributesClass>("", "vac-gold")
                .is_none()
    })
    .await;

    stop_ctrl.shutdown();
    drop((t1.await, t2.await, t3.await));
    drop(inf.shutdown_and_join().await);

    let writes = rec.snapshot();
    assert!(
        writes.iter().all(|w| w.verb == "PATCH"),
        "protection controllers must only emit PATCH writes, saw {writes:?}"
    );
    for (resource, full_bytes) in [
        ("persistentvolumeclaims", full_pvc_bytes),
        ("persistentvolumes", full_pv_bytes),
        ("volumeattributesclasses", full_vac_bytes),
    ] {
        let matching: Vec<_> = writes.iter().filter(|w| w.resource == resource).collect();
        assert!(
            matching.len() >= 2,
            "expected add + remove PATCHes for {resource}, got {}",
            matching.len()
        );
        for w in matching {
            let v: serde_json::Value = serde_json::from_slice(&w.payload).unwrap();
            assert!(
                v["metadata"]["resourceVersion"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty()),
                "{resource} PATCH must pin resourceVersion: {v}"
            );
            assert!(
                w.bytes * 100 <= full_bytes * 40,
                "{resource} PATCH ({}B) must reduce payload by >=60% vs full PUT ({full_bytes}B)",
                w.bytes
            );
        }
    }
}

/// Verifies `DeploymentController`, `ReplicaSetController`, and `JobController`
/// emit targeted `PATCH` / `PATCH /status` writes (zero full-object `PUT`s),
/// achieve >=60% payload reduction, and enforce `409 Conflict` CAS on stale RV.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn workload_controllers_use_targeted_patches_with_cas_and_payload_reduction() {
    let server = FakeServer::new();
    let rec = RecordingClient::new(server.clone());
    make_ns(&server, "wl").await;

    let cfg = base_config(&[
        ControllerName::Deployment,
        ControllerName::ReplicaSet,
        ControllerName::Job,
    ]);
    let h = ControllerManager::new(rec.clone(), cfg).start().unwrap();
    h.wait_for_cache_sync().await.unwrap();

    let mut dep = deployment("wl", "web", 2, "v1");
    dep.metadata.managed_fields = heavy_managed_fields(6);
    dep.spec.template.spec.containers = Some(vec![realistic_container(
        "web",
        "registry.k8s.io/prod/web:v1.37.0",
    )]);
    dep.spec.template.spec.volumes = vec![Volume {
        name: "app-config".to_owned(),
        ..Volume::default()
    }];
    let full_dep_bytes = json_size(&dep);
    server.create_obj(dep).await;

    // Also create a realistic Job whose Pod finishes so JobController removes
    // the tracking finalizer and patches Job /status.
    let mut job = Job {
        metadata: meta("wl", "batch-1"),
        ..Job::default()
    };
    job.metadata.managed_fields = heavy_managed_fields(6);
    job.spec.completions = Some(1);
    job.spec.parallelism = Some(1);
    job.spec.selector = selector("batch-1");
    job.spec.template.metadata.labels = Some(labels(&[("app", "batch-1")]));
    job.spec.template.spec = rk_api_core::PodSpec {
        containers: Some(vec![realistic_container(
            "worker",
            "registry.k8s.io/batch:v1",
        )]),
        volumes: vec![Volume {
            name: "app-config".to_owned(),
            ..Volume::default()
        }],
        restart_policy: "Never".to_owned(),
        ..rk_api_core::PodSpec::default()
    };
    let full_job_bytes = json_size(&job);
    server.create_obj(job).await;

    eventually(
        &server,
        "wl",
        "deployment ready and job pod created",
        || {
            server
                .get::<Deployment>("wl", "web")
                .is_some_and(|d| d.status.ready_replicas == 2)
                && server.list::<Pod>(Some("wl")).iter().any(|p| {
                    p.metadata.name.starts_with("batch-1-")
                        && p.metadata
                            .finalizers
                            .iter()
                            .any(|f| f == JOB_TRACKING_FINALIZER)
                })
        },
    )
    .await;

    // Mark the Job's pod Succeeded so JobController strips its tracking
    // finalizer via PATCH and patches Job /status.
    let mut jpod = server
        .list::<Pod>(Some("wl"))
        .into_iter()
        .find(|p| p.metadata.name.starts_with("batch-1-"))
        .unwrap();
    jpod.metadata.managed_fields = heavy_managed_fields(6);
    let full_jpod_bytes = json_size(&jpod);
    let jpod_name = jpod.metadata.name.clone();
    server.update_now(jpod);
    let mut jpod_status = server.get::<Pod>("wl", &jpod_name).unwrap();
    jpod_status.status.phase = "Succeeded".to_owned();
    server.update_status_now(jpod_status);

    eventually(&server, "wl", "job completed and finalizer removed", || {
        server
            .get::<Job>("wl", "batch-1")
            .is_some_and(|j| j.status.succeeded == 1)
    })
    .await;

    stop(h).await;

    let writes = rec.snapshot();
    let puts: Vec<_> = writes
        .iter()
        .filter(|w| {
            matches!(
                w.resource.as_str(),
                "deployments" | "replicasets" | "jobs" | "pods"
            ) && (w.verb == "PUT" || w.verb == "PUT_SUB")
        })
        .collect();
    assert!(
        puts.is_empty(),
        "workload controllers must not emit full-object PUTs, saw {puts:?}"
    );

    let dep_status_patches: Vec<_> = writes
        .iter()
        .filter(|w| w.resource == "deployments" && w.verb == "PATCH_SUB")
        .collect();
    assert!(!dep_status_patches.is_empty());
    for w in &dep_status_patches {
        assert!(
            w.bytes * 100 <= full_dep_bytes * 40,
            "Deployment /status PATCH ({}B) must be <=40% of full PUT ({full_dep_bytes}B)",
            w.bytes
        );
    }

    let job_status_patches: Vec<_> = writes
        .iter()
        .filter(|w| w.resource == "jobs" && w.verb == "PATCH_SUB")
        .collect();
    assert!(!job_status_patches.is_empty());
    for w in &job_status_patches {
        assert!(
            w.bytes * 100 <= full_job_bytes * 40,
            "Job /status PATCH ({}B) must be <=40% of full PUT ({full_job_bytes}B)",
            w.bytes
        );
    }

    let pod_fin_patches: Vec<_> = writes
        .iter()
        .filter(|w| w.resource == "pods" && w.verb == "PATCH" && w.name.starts_with("batch-1-"))
        .collect();
    assert!(!pod_fin_patches.is_empty());
    for w in &pod_fin_patches {
        assert!(
            w.bytes * 100 <= full_jpod_bytes * 40,
            "Job Pod finalizer PATCH ({}B) must be <=40% of full PUT ({full_jpod_bytes}B)",
            w.bytes
        );
    }

    // Stale-RV CAS check on Deployment /status patch.
    let stale = dep_status_patches[0].payload.clone();
    let cur_dep = server.get::<Deployment>("wl", "web").unwrap();
    let v: serde_json::Value = serde_json::from_slice(&stale).unwrap();
    assert_ne!(
        v["metadata"]["resourceVersion"].as_str(),
        Some(cur_dep.metadata.resource_version.as_str()),
        "initial Deployment /status patch RV should differ from final converged RV"
    );
    let err = RkClient::patch_subresource(
        &server,
        &anon_ctx(),
        &ObjectRef::namespaced(Kube::<Deployment>::gvr(), "wl", "web"),
        &Subresource::Status,
        PatchBody::merge_patch(stale),
        &PatchOptions::default(),
    )
    .await
    .expect_err("stale Deployment /status PATCH must return 409 Conflict");
    assert!(err.is_conflict(), "expected 409 Conflict, got {err:?}");
}

/// Verifies fenced leader-election `ControllerManager` routes controller
/// `PATCH` and `PATCH /status` mutations through `patch_fenced` /
/// `patch_subresource_fenced` while leading and blocks all patches after
/// leadership takeover.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fenced_manager_sink_routes_and_gates_patch_writes() {
    let server = FakeServer::new();
    let rec = RecordingClient::new(server.clone());
    make_ns(&server, "kube-system").await;
    make_ns(&server, "le-patch").await;
    server.set_fencing_lease("kube-system", "kcm-patch");

    let mut cfg = base_config(&[ControllerName::Deployment, ControllerName::ReplicaSet]);
    cfg.leader_election = Some(
        LeaderElectionConfig::new("kube-system", "kcm-patch", "me").with_timings(
            Duration::from_secs(3),
            Duration::from_secs(2),
            Duration::from_millis(200),
        ),
    );
    let h = ControllerManager::new(rec.clone(), cfg)
        .with_fencing(rec.clone())
        .start()
        .unwrap();
    h.wait_for_cache_sync().await.unwrap();
    eventually(&server, "le-patch", "leading", || h.is_leading()).await;

    server
        .create_obj(deployment("le-patch", "one", 2, "v1"))
        .await;
    eventually(&server, "le-patch", "reconciled while leading", || {
        deployment_done(&server, "le-patch", "one", 2, "v1")
    })
    .await;

    let before_takeover = rec.snapshot();
    assert!(
        before_takeover
            .iter()
            .any(|w| w.fenced && w.verb == "PATCH_SUB" && w.resource == "deployments"),
        "Deployment /status PATCH must go through patch_subresource_fenced"
    );
    assert!(
        before_takeover
            .iter()
            .any(|w| w.fenced && w.verb == "PATCH_SUB" && w.resource == "replicasets"),
        "ReplicaSet /status PATCH must go through patch_subresource_fenced"
    );
    assert!(
        before_takeover
            .iter()
            .all(|w| w.verb != "PUT" && w.verb != "PUT_SUB"),
        "no full-object PUT expected during normal Deployment/RS sync: {before_takeover:?}"
    );

    // Take over leadership; no further patches may commit.
    let mut lease = server.get::<Lease>("kube-system", "kcm-patch").unwrap();
    lease.spec.holder_identity = Some("intruder".to_owned());
    lease.spec.lease_transitions = Some(lease.spec.lease_transitions.unwrap_or(0) + 1);
    lease.spec.lease_duration_seconds = Some(3600);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    lease.spec.renew_time = Some(rk_api_meta::MicroTime::from_unix(
        i64::try_from(now.as_secs()).unwrap(),
        i64::from(now.subsec_micros()) * 1000,
    ));
    server.update_obj(lease).await.unwrap();
    eventually(&server, "le-patch", "stepped down", || !h.is_leading()).await;

    let patches_at_stepdown = rec.snapshot().len();
    server
        .create_obj(deployment("le-patch", "two", 2, "v1"))
        .await;
    consistently(
        "no fenced patches after losing the lease",
        Duration::from_millis(600),
        || {
            rec.snapshot().len() == patches_at_stepdown
                && server
                    .list::<ReplicaSet>(Some("le-patch"))
                    .iter()
                    .all(|r| !r.metadata.name.starts_with("two-"))
        },
    )
    .await;

    stop(h).await;
}
