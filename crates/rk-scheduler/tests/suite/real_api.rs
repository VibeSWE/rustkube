//! Scheduler against a REAL in-process `rk-apiserver` (`LoopbackClient` over
//! `ApiPipeline<MvccCacher>` with `resource.k8s.io/v1` `resourceclaims`
//! enabled): server-assigned UIDs and resourceVersions, `409 Conflict`,
//! finalizers / graceful deletion and the `/status` subresource split are the
//! apiserver's, not a mock's.
//!
//! * DRA PreBind persistence (delete-protection finalizer, allocation,
//!   `consumedCapacity`, UUID `shareID`, `reservedFor`) with a `409` retry.
//! * A bind completing before the claim informer catches up never
//!   double-books (watch-first and completion-first orders).
//! * A PreBind timing out half way rolls back every write it made; rollback
//!   never touches a replacement claim (new UID) nor other consumers.
//! * Real `DefaultPreemption`: `DisruptionTarget` on the victim, graceful
//!   delete, nomination, then the bind; and cancellation of a preemption
//!   whose preemptor was deleted mid-way.

// The in-process apiserver's request futures are large by design (the
// whole REST pipeline is inlined into the loopback call); test-only.
#![allow(
    clippy::large_futures,
    reason = "loopback apiserver request futures in tests"
)]

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

use rk_api_core::core_v1::{NodeStatus, PodResourceClaim};
use rk_api_meta::ObjectMeta;
use rk_api_resource::{
    AllocationResult, CapacityRequirements, Device, DeviceAllocationResult, DeviceCapacity,
    DeviceClaim, DeviceClass, DeviceClassSpec, DeviceRequest, DeviceRequestAllocationResult,
    ExactDeviceRequest, ResourceClaim, ResourceClaimConsumerReference, ResourceClaimSpec,
    ResourcePool, ResourceSlice, ResourceSliceSpec,
};
use rk_apiserver::{ApiPipeline, LoopbackClient};
use rk_mvcc_cacher::MvccCacher;
use rk_scheduler::{
    BindRequest, DeviceClassObject, DraEvent, DraOptions, PreemptionOptions, ResourceClaimObject,
    ResourceSliceObject, bind_pod_dra, prebind_and_bind_with_dra, rollback_dra_claims,
};
use rk_scheduler_core::{DELETE_PROTECTION_FINALIZER, is_lowercase_uuid};

type Api = LoopbackClient<MvccCacher>;

fn api() -> Api {
    LoopbackClient::new(Arc::new(
        ApiPipeline::new(MvccCacher::new()).with_dynamic_resources(),
    ))
}

fn admin() -> RequestContext {
    RequestContext::new(Identity::new("system:admin").with_group("system:masters"))
}

fn ns() -> NamespaceScope {
    NamespaceScope::namespaced("ns")
}

/// Strips the client-side identity a builder stamps (the server assigns it).
fn fresh(meta: &mut ObjectMeta) {
    meta.uid.clear();
    meta.resource_version.clear();
}

async fn create_pod(api: &Api, ctx: &RequestContext, mut p: Pod) -> Pod {
    fresh(&mut p.metadata);
    api.create_typed(ctx, &PodObject(p), &CreateOptions::default())
        .await
        .unwrap()
        .0
}

async fn get_pod(api: &Api, ctx: &RequestContext, name: &str) -> Option<Pod> {
    match api
        .get_typed::<PodObject>(ctx, ns(), name, &GetOptions::default())
        .await
    {
        Ok(p) => Some(p.0),
        Err(e) if e.is_not_found() => None,
        Err(e) => panic!("GET pod {name}: {e:?}"),
    }
}

async fn create_node(api: &Api, ctx: &RequestContext, mut n: Node) -> Node {
    fresh(&mut n.metadata);
    let status: NodeStatus = n.status.clone();
    let mut created = api
        .create_typed(ctx, &NodeObject(n), &CreateOptions::default())
        .await
        .unwrap()
        .0;
    created.status = status;
    api.update_status(ctx, &NodeObject(created), &UpdateOptions::default())
        .await
        .unwrap()
        .0
}

async fn create_claim(api: &Api, ctx: &RequestContext, mut c: ResourceClaim) -> ResourceClaim {
    fresh(&mut c.metadata);
    api.create_typed(ctx, &ResourceClaimObject(c), &CreateOptions::default())
        .await
        .unwrap()
        .0
}

async fn get_claim(api: &Api, ctx: &RequestContext, name: &str) -> Option<ResourceClaim> {
    match api
        .get_typed::<ResourceClaimObject>(ctx, ns(), name, &GetOptions::default())
        .await
    {
        Ok(c) => Some(c.0),
        Err(e) if e.is_not_found() => None,
        Err(e) => panic!("GET claim {name}: {e:?}"),
    }
}

fn added<T>(o: T) -> InformerEvent<T> {
    InformerEvent::Added(Arc::new(o))
}

fn modified<T>(old: T, new: T) -> InformerEvent<T> {
    InformerEvent::Modified {
        old: Arc::new(old),
        new: Arc::new(new),
    }
}

fn claim_spec(name: &str, memory: Option<&str>) -> ResourceClaim {
    ResourceClaim {
        metadata: ObjectMeta {
            namespace: "ns".to_owned(),
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: ResourceClaimSpec {
            devices: DeviceClaim {
                requests: Some(vec![DeviceRequest {
                    name: "gpu".to_owned(),
                    exactly: Some(Box::new(ExactDeviceRequest {
                        device_class_name: "gpu".to_owned(),
                        allocation_mode: "ExactCount".to_owned(),
                        count: 1,
                        capacity: memory.map(|m| {
                            Box::new(CapacityRequirements {
                                requests: Some(BTreeMap::from([("memory".to_owned(), q(m))])),
                            })
                        }),
                        ..ExactDeviceRequest::default()
                    })),
                    first_available: Vec::new(),
                }]),
                constraints: Vec::new(),
                config: Vec::new(),
            },
        },
        ..ResourceClaim::default()
    }
}

fn device(name: &str, shared: bool) -> Device {
    Device {
        name: name.to_owned(),
        capacity: Some(BTreeMap::from([(
            "memory".to_owned(),
            DeviceCapacity {
                value: q("16Gi"),
                request_policy: None,
            },
        )])),
        allow_multiple_allocations: shared.then_some(true),
        ..Device::default()
    }
}

fn with_claim(mut p: Pod, pod_claim: &str, claim: &str) -> Pod {
    p.spec.resource_claims.push(PodResourceClaim {
        name: pod_claim.to_owned(),
        resource_claim_name: Some(claim.to_owned()),
        resource_claim_template_name: None,
    });
    p
}

fn dra_opts() -> SchedulerOptions {
    SchedulerOptions {
        default_spread: false,
        dra: Some(DraOptions::default()),
        ..SchedulerOptions::default()
    }
}

/// A scheduler core with node `n1` and a node-local GPU pool.
fn dra_core(devices: Vec<Device>) -> SchedulerCore<Arc<FakeClock>> {
    let mut core = SchedulerCore::new(&dra_opts(), FakeClock::new());
    core.on_node_event(&added(NodeObject(node("n1", "4", "8Gi"))));
    core.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(
        DeviceClass {
            metadata: ObjectMeta {
                name: "gpu".to_owned(),
                uid: "uid-dc-gpu".to_owned(),
                resource_version: next_rv(),
                ..ObjectMeta::default()
            },
            spec: DeviceClassSpec::default(),
            ..DeviceClass::default()
        },
    ))));
    core.on_dra_event(&DraEvent::ResourceSlice(added(ResourceSliceObject(
        ResourceSlice {
            metadata: ObjectMeta {
                name: "n1-gpus".to_owned(),
                uid: "uid-rs-n1".to_owned(),
                resource_version: next_rv(),
                ..ObjectMeta::default()
            },
            spec: ResourceSliceSpec {
                driver: "gpu.example.com".to_owned(),
                pool: ResourcePool {
                    name: "n1".to_owned(),
                    generation: 1,
                    resource_slice_count: 1,
                },
                node_name: Some("n1".to_owned()),
                devices,
                ..ResourceSliceSpec::default()
            },
            ..ResourceSlice::default()
        },
    ))));
    core
}

fn claim_event(c: &ResourceClaim) -> DraEvent {
    DraEvent::ResourceClaim(added(ResourceClaimObject(c.clone())))
}

fn bind_req(out: Option<CycleOutcome>) -> BindRequest {
    match out {
        Some(CycleOutcome::Bind(req)) => req,
        other => panic!("expected a bind, got {other:?}"),
    }
}

fn is_unschedulable(out: &Option<CycleOutcome>) -> bool {
    matches!(out, Some(CycleOutcome::Unschedulable(_)))
}

// ---------------------------------------------------------------------------
// Gating client: stalls ONE matching write until released.
// ---------------------------------------------------------------------------

type GateMatch = fn(&str, &ObjectRef, Option<&Subresource>) -> bool;

struct Gate {
    armed: AtomicBool,
    matches: GateMatch,
    hit: Semaphore,
    release: Semaphore,
}

impl Gate {
    fn new(matches: GateMatch) -> Arc<Self> {
        Arc::new(Self {
            armed: AtomicBool::new(true),
            matches,
            hit: Semaphore::new(0),
            release: Semaphore::new(0),
        })
    }

    async fn pass(&self, verb: &str, target: &ObjectRef, sub: Option<&Subresource>) {
        if (self.matches)(verb, target, sub) && self.armed.swap(false, Ordering::SeqCst) {
            self.hit.add_permits(1);
            drop(self.release.acquire().await);
        }
    }

    async fn wait_hit(&self) {
        tokio::time::timeout(Duration::from_secs(60), self.hit.acquire())
            .await
            .expect("gated request within timeout")
            .unwrap()
            .forget();
    }
}

#[derive(Clone)]
struct Gated {
    inner: Api,
    gate: Arc<Gate>,
}

impl RkClient for Gated {
    type Watch = <Api as RkClient>::Watch;
    type TypedWatch<T: ResourceObject> = MappedWatchStream<Self::Watch, T>;

    fn preferred_format(&self) -> ContentFormat {
        self.inner.preferred_format()
    }

    fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get(ctx, target, opts)
    }

    fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
        self.inner.list(ctx, collection, opts)
    }

    fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.create(ctx, collection, body, opts)
    }

    fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let this = self.clone();
        let (ctx, target, opts) = (ctx.clone(), target.clone(), opts.clone());
        async move {
            this.gate.pass("update", &target, None).await;
            this.inner.update(&ctx, &target, body, &opts).await
        }
    }

    fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.patch(ctx, target, patch, opts)
    }

    fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send {
        let this = self.clone();
        let (ctx, target, opts) = (ctx.clone(), target.clone(), opts.clone());
        async move {
            this.gate.pass("delete", &target, None).await;
            this.inner.delete(&ctx, &target, &opts).await
        }
    }

    fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send {
        self.inner.delete_collection(ctx, collection, opts)
    }

    fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
        self.inner.watch(ctx, collection, opts)
    }

    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        watch_typed_mapped(self, ctx, namespace, opts)
    }

    fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get_subresource(ctx, target, subresource, opts)
    }

    fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let this = self.clone();
        let (ctx, target, sub, opts) = (
            ctx.clone(),
            target.clone(),
            subresource.clone(),
            opts.clone(),
        );
        async move {
            this.gate.pass("update", &target, Some(&sub)).await;
            this.inner
                .update_subresource(&ctx, &target, &sub, body, &opts)
                .await
        }
    }

    fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .patch_subresource(ctx, target, subresource, patch, opts)
    }

    fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .create_subresource(ctx, target, subresource, body, opts)
    }
}

// ---------------------------------------------------------------------------
// DRA PreBind persistence
// ---------------------------------------------------------------------------

/// B7/B8/A2/A4: PreBind persists the delete-protection finalizer (a metadata
/// write), then `status.allocation` with `consumedCapacity` + a UUID
/// `shareID` and `status.reservedFor`, retrying a `409` caused by a
/// concurrent claim update; the finalizer then protects the allocated claim
/// from deletion.
#[tokio::test]
async fn real_api_dra_prebind_persists_finalizer_allocation_consumed_capacity_and_share_id() {
    let (api, ctx) = (api(), admin());
    let claim = create_claim(&api, &ctx, claim_spec("c1", Some("4Gi"))).await;
    let p1 = create_pod(
        &api,
        &ctx,
        with_claim(pod("ns", "p1", "500m", "512Mi"), "gpu", "c1"),
    )
    .await;
    let mut core = dra_core(vec![device("g0", true)]);
    core.on_dra_event(&claim_event(&claim));
    core.on_pod_event(&added(PodObject(p1.clone())));
    let req = bind_req(core.schedule_one());

    // A concurrent writer bumps the claim: the plan's snapshot is stale and
    // the first write conflicts, refreshes and retries.
    let mut bumped = claim.clone();
    bumped.metadata.labels = Some(smap(&[("touched", "yes")]));
    api.update_typed(
        &ctx,
        &ResourceClaimObject(bumped),
        &UpdateOptions::default(),
    )
    .await
    .unwrap();

    let bound = prebind_and_bind_with_dra(&api, &ctx, &req, None, Some(DraOptions::default()))
        .await
        .expect("PreBind succeeds after a 409 retry");
    assert!(bound.is_ok(), "{bound:?}");

    let got = get_claim(&api, &ctx, "c1").await.unwrap();
    assert_eq!(got.metadata.uid, claim.metadata.uid);
    assert_eq!(
        got.metadata.finalizers,
        vec![DELETE_PROTECTION_FINALIZER.to_owned()]
    );
    assert_eq!(
        got.metadata.labels.as_ref().and_then(|l| l.get("touched")),
        Some(&"yes".to_owned()),
        "the concurrent update is preserved"
    );
    let alloc = got.status.allocation.as_deref().expect("allocated");
    let r = &alloc.devices.results[0];
    assert_eq!((r.request.as_str(), r.device.as_str()), ("gpu", "g0"));
    let share = r.share_id.as_deref().expect("shared device has a shareID");
    assert!(is_lowercase_uuid(share), "{share}");
    let consumed = r.consumed_capacity.as_ref().expect("consumedCapacity");
    assert_eq!(
        quantity_milli(&consumed["memory"]),
        quantity_milli(&q("4Gi"))
    );
    assert_eq!(got.status.reserved_for.len(), 1);
    assert_eq!(got.status.reserved_for[0].uid, p1.metadata.uid);
    assert_eq!(
        get_pod(&api, &ctx, "p1").await.unwrap().spec.node_name,
        "n1"
    );

    // Delete protection: an allocated claim only gets a deletionTimestamp.
    api.delete_typed::<ResourceClaimObject>(&ctx, ns(), "c1", &DeleteOptions::default())
        .await
        .unwrap();
    let deleting = get_claim(&api, &ctx, "c1").await.expect("still present");
    assert!(deleting.metadata.deletion_timestamp.is_some());
    assert!(deleting.status.allocation.is_some());

    // The scheduler keeps counting the deleting claim's consumed capacity:
    // 16Gi - 4Gi leaves 12Gi, so a 14Gi request does not fit.
    assert_eq!(
        core.on_bind_completion(&req.key, &req.uid, req.attempt, BindOutcome::Bound, None),
        BindCompletion::Applied
    );
    core.on_dra_event(&DraEvent::ResourceClaim(modified(
        ResourceClaimObject(claim.clone()),
        ResourceClaimObject(deleting),
    )));
    let big = create_claim(&api, &ctx, claim_spec("c-big", Some("14Gi"))).await;
    core.on_dra_event(&claim_event(&big));
    let p2 = create_pod(
        &api,
        &ctx,
        with_claim(pod("ns", "p2", "500m", "512Mi"), "gpu", "c-big"),
    )
    .await;
    core.on_pod_event(&added(PodObject(p2)));
    assert!(is_unschedulable(&core.schedule_one()));
}

/// A1: the device stays booked when the pod's bind (watch-first) and its
/// completion arrive before the claim informer observes the allocation, and
/// a stale claim event cannot release it.
#[tokio::test]
async fn real_api_dra_bind_before_claim_informer_never_double_books() {
    let (api, ctx) = (api(), admin());
    let c1 = create_claim(&api, &ctx, claim_spec("c1", None)).await;
    let c2 = create_claim(&api, &ctx, claim_spec("c2", None)).await;
    let p1 = create_pod(
        &api,
        &ctx,
        with_claim(pod("ns", "p1", "500m", "512Mi"), "gpu", "c1"),
    )
    .await;
    let mut core = dra_core(vec![device("g0", false)]);
    core.on_dra_event(&claim_event(&c1));
    core.on_dra_event(&claim_event(&c2));
    core.on_pod_event(&added(PodObject(p1.clone())));
    let req = bind_req(core.schedule_one());
    prebind_and_bind_with_dra(&api, &ctx, &req, None, Some(DraOptions::default()))
        .await
        .unwrap()
        .unwrap();

    // Watch-first: the Pod watch confirms the bind before the completion.
    let bound = get_pod(&api, &ctx, "p1").await.unwrap();
    core.on_pod_event(&modified(PodObject(p1), PodObject(bound)));
    assert_eq!(
        core.on_bind_completion(&req.key, &req.uid, req.attempt, BindOutcome::Bound, None),
        BindCompletion::AlreadyConfirmed
    );
    assert_eq!(core.dra_attempts_in_flight(), 0);

    // The claim informer has not seen the allocation yet.
    let p2 = create_pod(
        &api,
        &ctx,
        with_claim(pod("ns", "p2", "500m", "512Mi"), "gpu", "c2"),
    )
    .await;
    core.on_pod_event(&added(PodObject(p2)));
    assert!(
        is_unschedulable(&core.schedule_one()),
        "g0 must stay booked by the persisted write"
    );

    // A stale (pre-allocation) claim event changes nothing.
    core.on_dra_event(&DraEvent::ResourceClaim(modified(
        ResourceClaimObject(c1.clone()),
        ResourceClaimObject(c1.clone()),
    )));
    core.queue_mut().flush_backoff_completed();
    assert!(
        !matches!(core.schedule_one(), Some(CycleOutcome::Bind(_))),
        "g0 must not be double-booked"
    );
    assert_eq!(core.pending_len(), 1, "p2 still pending");

    // The informer catches up with the real allocated claim.
    let live = get_claim(&api, &ctx, "c1").await.unwrap();
    assert!(live.status.allocation.is_some());
    core.on_dra_event(&DraEvent::ResourceClaim(modified(
        ResourceClaimObject(c1),
        ResourceClaimObject(live),
    )));
    core.queue_mut().flush_backoff_completed();
    assert!(
        !matches!(core.schedule_one(), Some(CycleOutcome::Bind(_))),
        "g0 must not be double-booked"
    );
    assert_eq!(core.pending_len(), 1, "p2 still pending");
    assert!(
        get_claim(&api, &ctx, "c2")
            .await
            .unwrap()
            .status
            .allocation
            .is_none()
    );
}

/// A3: a PreBind that times out half way (the second claim's status write
/// never returns) is reconciled and rolled back outside the cancelled
/// future: no allocation, consumer or finalizer survives, and no binding is
/// issued.
#[tokio::test]
async fn real_api_dra_partial_prebind_timeout_rolls_back_every_write() {
    let (api, ctx) = (api(), admin());
    let ca = create_claim(&api, &ctx, claim_spec("ca", None)).await;
    let cb = create_claim(&api, &ctx, claim_spec("cb", None)).await;
    let p = with_claim(
        with_claim(pod("ns", "p1", "500m", "512Mi"), "a", "ca"),
        "b",
        "cb",
    );
    let p = create_pod(&api, &ctx, p).await;
    let mut core = dra_core(vec![device("g0", false), device("g1", false)]);
    core.on_dra_event(&claim_event(&ca));
    core.on_dra_event(&claim_event(&cb));
    core.on_pod_event(&added(PodObject(p)));
    let req = bind_req(core.schedule_one());
    assert_eq!(req.dra.as_ref().unwrap().updates.len(), 2);

    let gated = Gated {
        inner: api.clone(),
        gate: Gate::new(|verb, t, sub| {
            verb == "update"
                && t.gvr.resource == "resourceclaims"
                && t.name == "cb"
                && sub.is_some()
        }),
    };
    let opts = DraOptions {
        prebind_timeout: Duration::from_millis(300),
    };
    let err = prebind_and_bind_with_dra(&gated, &ctx, &req, None, Some(opts))
        .await
        .expect_err("PreBind must time out");
    assert!(err.contains("timed out"), "{err}");

    for name in ["ca", "cb"] {
        let c = get_claim(&api, &ctx, name).await.unwrap();
        assert!(
            c.status.allocation.is_none(),
            "{name}: allocation rolled back"
        );
        assert!(
            c.status.reserved_for.is_empty(),
            "{name}: consumer rolled back"
        );
        assert!(
            c.metadata.finalizers.is_empty(),
            "{name}: finalizer this attempt added is removed"
        );
    }
    assert!(
        get_pod(&api, &ctx, "p1")
            .await
            .unwrap()
            .spec
            .node_name
            .is_empty()
    );
    assert_eq!(
        core.on_bind_completion(&req.key, &req.uid, req.attempt, BindOutcome::Failed, None),
        BindCompletion::Applied
    );
    assert_eq!(core.dra_attempts_in_flight(), 0);
}

/// A4: rollback re-reads every claim and only undoes this attempt's own
/// writes: a replacement claim (same name, new UID) is never modified, and
/// on a shared pre-allocated claim only this pod's `reservedFor` entry is
/// removed (the allocation and foreign consumers stay).
#[tokio::test]
async fn real_api_dra_rollback_spares_replacement_claims_and_other_consumers() {
    let (api, ctx) = (api(), admin());
    let c1 = create_claim(&api, &ctx, claim_spec("c1", None)).await;
    // `shared` is already allocated to g1 and used by another consumer.
    let shared = create_claim(&api, &ctx, claim_spec("shared", None)).await;
    let mut st = shared.clone();
    st.status.allocation = Some(Box::new(AllocationResult {
        devices: DeviceAllocationResult {
            results: vec![DeviceRequestAllocationResult {
                request: "gpu".to_owned(),
                driver: "gpu.example.com".to_owned(),
                pool: "n1".to_owned(),
                device: "g1".to_owned(),
                ..DeviceRequestAllocationResult::default()
            }],
            config: Vec::new(),
        },
        node_selector: None,
        allocation_timestamp: None,
    }));
    st.status.reserved_for = vec![ResourceClaimConsumerReference {
        api_group: String::new(),
        resource: "pods".to_owned(),
        name: "other".to_owned(),
        uid: "uid-other".to_owned(),
    }];
    let shared = api
        .update_status(&ctx, &ResourceClaimObject(st), &UpdateOptions::default())
        .await
        .unwrap()
        .0;

    let p = with_claim(
        with_claim(pod("ns", "p1", "500m", "512Mi"), "own", "c1"),
        "sh",
        "shared",
    );
    let p = create_pod(&api, &ctx, p).await;
    let mut core = dra_core(vec![device("g0", false), device("g1", false)]);
    core.on_dra_event(&claim_event(&c1));
    core.on_dra_event(&claim_event(&shared));
    core.on_pod_event(&added(PodObject(p.clone())));
    let req = bind_req(core.schedule_one());
    let plan = req.dra.as_deref().unwrap();
    bind_pod_dra(&api, &ctx, plan, DraOptions::default())
        .await
        .unwrap();
    let joined = get_claim(&api, &ctx, "shared").await.unwrap();
    assert_eq!(joined.status.reserved_for.len(), 2);

    // c1 is force-replaced by a new incarnation allocated to someone else.
    let mut old = get_claim(&api, &ctx, "c1").await.unwrap();
    old.metadata.finalizers.clear();
    api.update_typed(&ctx, &ResourceClaimObject(old), &UpdateOptions::default())
        .await
        .unwrap();
    api.delete_typed::<ResourceClaimObject>(&ctx, ns(), "c1", &DeleteOptions::default())
        .await
        .unwrap();
    assert!(get_claim(&api, &ctx, "c1").await.is_none());
    let mut repl = create_claim(&api, &ctx, claim_spec("c1", None)).await;
    assert_ne!(repl.metadata.uid, c1.metadata.uid);
    repl.status = joined.status.clone();
    repl.status.reserved_for.retain(|r| r.uid == "uid-other");
    let repl = api
        .update_status(&ctx, &ResourceClaimObject(repl), &UpdateOptions::default())
        .await
        .unwrap()
        .0;

    rollback_dra_claims(&api, &ctx, plan, DraOptions::default()).await;

    let after = get_claim(&api, &ctx, "c1").await.unwrap();
    assert_eq!(after.metadata.uid, repl.metadata.uid);
    assert_eq!(
        after.metadata.resource_version,
        repl.metadata.resource_version
    );
    let after_shared = get_claim(&api, &ctx, "shared").await.unwrap();
    let uids: Vec<&str> = after_shared
        .status
        .reserved_for
        .iter()
        .map(|r| r.uid.as_str())
        .collect();
    assert_eq!(uids, vec!["uid-other"]);
    assert!(after_shared.status.allocation.is_some());
    assert!(
        after_shared.metadata.finalizers.is_empty(),
        "a finalizer this attempt never added is left alone"
    );
}

// ---------------------------------------------------------------------------
// DefaultPreemption against the real apiserver
// ---------------------------------------------------------------------------

fn preempt_opts() -> SchedulerOptions {
    SchedulerOptions {
        default_spread: false,
        preemption: Some(PreemptionOptions::default()),
        ..SchedulerOptions::default()
    }
}

fn run_scheduler<C: RkClient + Clone + Send + Sync + 'static>(
    client: C,
) -> (
    tokio::task::JoinHandle<RunStats>,
    ShutdownController,
    mpsc::Receiver<SchedulerEvent>,
) {
    let (tx, rx) = mpsc::channel(256);
    let ctl = ShutdownController::new();
    let sched = Scheduler::new(client, preempt_opts())
        .unwrap()
        .with_context(admin())
        .with_observer(tx);
    let signal = ctl.signal();
    let jh = tokio::spawn(async move { sched.run(signal).await.unwrap() });
    (jh, ctl, rx)
}

/// Waits for the first event `want` accepts (others are skipped).
async fn wait_for(
    rx: &mut mpsc::Receiver<SchedulerEvent>,
    want: impl Fn(&SchedulerEvent) -> bool,
) -> SchedulerEvent {
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(60), rx.recv())
            .await
            .expect("scheduler event within timeout")
            .expect("observer open");
        if want(&ev) {
            return ev;
        }
    }
}

fn disruption_target(p: &Pod) -> Option<&PodCondition> {
    p.status
        .conditions
        .iter()
        .find(|c| c.type_ == "DisruptionTarget")
}

async fn force_delete(api: &Api, ctx: &RequestContext, name: &str) {
    let opts = DeleteOptions {
        grace_period_seconds: Some(0),
        ..DeleteOptions::default()
    };
    match api.delete_typed::<PodObject>(ctx, ns(), name, &opts).await {
        Ok(_) => {}
        Err(e) if e.is_not_found() => {}
        Err(e) => panic!("force delete {name}: {e:?}"),
    }
}

/// C15/C18: the victim gets `DisruptionTarget=True` (reason
/// `PreemptionByScheduler`) before its graceful delete, the preemptor is
/// nominated, and binds once the victim is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_api_preemption_sets_disruption_target_nominates_and_binds() {
    let (api, ctx) = (api(), admin());
    create_node(&api, &ctx, node("n1", "2", "4Gi")).await;
    create_pod(
        &api,
        &ctx,
        with_priority(on_node(pod("ns", "victim", "1500m", "1Gi"), "n1"), 10),
    )
    .await;
    let hi = create_pod(
        &api,
        &ctx,
        with_priority(pod("ns", "preemptor", "1500m", "1Gi"), 100),
    )
    .await;
    let (jh, ctl, mut rx) = run_scheduler(api.clone());

    let ev = wait_for(&mut rx, |e| matches!(e, SchedulerEvent::Preempted { .. })).await;
    assert_eq!(
        ev,
        SchedulerEvent::Preempted {
            pod: "ns/preemptor".to_owned(),
            nominated_node: "n1".to_owned(),
            victims: vec!["ns/victim".to_owned()],
        }
    );
    if let Some(v) = get_pod(&api, &ctx, "victim").await {
        let c = disruption_target(&v).expect("DisruptionTarget condition");
        assert_eq!(
            (c.status.as_str(), c.reason.as_str()),
            ("True", "PreemptionByScheduler")
        );
        assert!(v.metadata.deletion_timestamp.is_some(), "graceful delete");
    }
    let nominated = get_pod(&api, &ctx, "preemptor").await.unwrap();
    assert_eq!(nominated.metadata.uid, hi.metadata.uid);
    assert_eq!(nominated.status.nominated_node_name, "n1");

    // The kubelet finishes the graceful deletion.
    force_delete(&api, &ctx, "victim").await;
    let ev = wait_for(&mut rx, |e| matches!(e, SchedulerEvent::Bound { .. })).await;
    assert_eq!(
        ev,
        SchedulerEvent::Bound {
            pod: "ns/preemptor".to_owned(),
            node: "n1".to_owned(),
        }
    );
    assert_eq!(
        get_pod(&api, &ctx, "preemptor")
            .await
            .unwrap()
            .spec
            .node_name,
        "n1"
    );
    let stats = stop(jh, &ctl).await;
    assert_eq!(stats.preemptions, 1);
    assert_eq!(stats.victims_evicted, 1);
    assert_eq!(stats.bound, 1);
    assert_eq!(stats.preemptions_cancelled, 0);
}

/// C15: a preemption whose preemptor is deleted while a victim delete is in
/// flight stops before its next victim write and never publishes a
/// nomination.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_api_preemption_cancelled_when_preemptor_deleted_mid_way() {
    let (api, ctx) = (api(), admin());
    create_node(&api, &ctx, label_node(node("n1", "2", "4Gi"), "pool", "a")).await;
    create_node(&api, &ctx, node("n2", "2", "4Gi")).await;
    for v in ["v1", "v2"] {
        create_pod(
            &api,
            &ctx,
            with_priority(on_node(pod("ns", v, "1000m", "1Gi"), "n1"), 10),
        )
        .await;
    }
    let mut hi = with_priority(pod("ns", "preemptor", "2000m", "1Gi"), 100);
    hi.spec.node_selector = Some(smap(&[("pool", "a")]));
    create_pod(&api, &ctx, hi).await;

    let gated = Gated {
        inner: api.clone(),
        gate: Gate::new(|verb, t, _| verb == "delete" && t.gvr.resource == "pods"),
    };
    let gate = Arc::clone(&gated.gate);
    let (jh, ctl, mut rx) = run_scheduler(gated);

    // The first victim delete is in flight: delete the preemptor.
    gate.wait_hit().await;
    force_delete(&api, &ctx, "preemptor").await;
    // A probe pod's bind proves the scheduler consumed the pod watch past
    // the preemptor's deletion (one ordered pod stream).
    create_pod(&api, &ctx, pod("ns", "probe", "500m", "512Mi")).await;
    let ev = wait_for(
        &mut rx,
        |e| matches!(e, SchedulerEvent::Bound { pod, .. } if pod == "ns/probe"),
    )
    .await;
    assert_eq!(
        ev,
        SchedulerEvent::Bound {
            pod: "ns/probe".to_owned(),
            node: "n2".to_owned(),
        }
    );
    gate.release.add_permits(1);
    let ev = wait_for(&mut rx, |e| {
        matches!(
            e,
            SchedulerEvent::PreemptionCancelled { .. } | SchedulerEvent::Preempted { .. }
        )
    })
    .await;
    assert_eq!(
        ev,
        SchedulerEvent::PreemptionCancelled {
            pod: "ns/preemptor".to_owned(),
        }
    );

    // Exactly one victim was evicted; the other was never touched.
    let mut untouched = 0;
    for v in ["v1", "v2"] {
        match get_pod(&api, &ctx, v).await {
            Some(p) if p.metadata.deletion_timestamp.is_none() => {
                assert!(disruption_target(&p).is_none(), "{v} untouched");
                untouched += 1;
            }
            _ => {}
        }
    }
    assert_eq!(untouched, 1);
    let stats = stop(jh, &ctl).await;
    assert_eq!(stats.preemptions, 1);
    assert_eq!(stats.victims_evicted, 1);
    assert_eq!(stats.preemptions_cancelled, 1);
}
