//! F-326 r9/r10 (D19, D21-D28, B5): the node controller's per-Node
//! rate-limited queue, its evidence-only settlement and its worker health
//! barrier, driven through ONE spec reconcile or the running controller
//! ([`run_node_controller_with_join`], `NodeLifecycle` health, agent join
//! unless stated) with Tokio time paused unless stated.

use std::sync::Arc;
use std::time::Duration;

use rk_informer::ShutdownController;
use rk_kubelet::clock::SystemClock;
use rk_kubelet::fake::FakeApiServer;

use super::imported_pod_cidr_tests::{
    assigned, block, node, policy, reconcile, report, spec_of, within,
};
use super::*;
use crate::node_ipam::gate_client::GateClient;
use crate::node_ipam::{FENCE_ANNOTATION, NodeCidrPolicy, WriteOutcome};
use crate::node_queue::RETRY_INITIAL;

/// F-326 D19: a fence answered with the unchanged Node at its old
/// resourceVersion (an elided update) proves nothing: the ambiguous write
/// it fences keeps its block, so a refused write of a frees nothing, b
/// gets a disjoint block, and the late commit leaves both disjoint.
#[tokio::test]
async fn d19_an_elided_fence_never_frees_the_write_it_fences() {
    let api = FakeApiServer::new(Arc::new(SystemClock));
    api.create(&node("a", 1, "", &[])).unwrap();
    api.create(&node("b", 2, "", &[])).unwrap();
    let client = GateClient::new(api.clone());
    let ipam = SharedIpam::new(policy());
    client.lose_next_update();
    assert!(!reconcile(&client, &ipam, "a", true).await, "504");
    // a's fence comes back unchanged; a's next write is refused.
    client.elide_next_update();
    client.refuse_next_update_of("a");
    let _fenced = reconcile(&client, &ipam, "a", true).await;
    assert!(reconcile(&client, &ipam, "b", true).await);
    let late = client.apply_lost().await;
    assert!(late.iter().all(Result::is_ok), "{late:?}");
    assert_eq!(spec_of(&api, "a"), block("10.244.0.0/24"));
    assert_eq!(
        spec_of(&api, "b"),
        block("10.244.1.0/24"),
        "b got the block a's late write commits"
    );
    assert!(report(&api, &ipam).is_empty(), "disjoint");
}

/// An API pipeline over an in-memory Raft store with identical updates
/// elided, as the server runs it.
fn pipeline_client() -> rk_apiserver::LoopbackClient<RaftStore> {
    pipeline_client_with(None)
}

/// [`pipeline_client`] with `plugin` as a configured admission plugin.
fn pipeline_client_with(
    plugin: Option<Arc<dyn rk_apiserver::AdmissionPlugin>>,
) -> rk_apiserver::LoopbackClient<RaftStore> {
    let geo = rk_wal::Geometry {
        segment_len: 4 << 20,
        slots: 4,
    };
    let (store, _) = RaftStore::open(
        rk_wal::MemStore::new(geo).expect("open mem wal"),
        rk_raft_store::MemCheckpointStore::default(),
        rk_raft_store::RaftConfig::default(),
    )
    .expect("open in-memory RaftStore");
    let mut pipeline =
        rk_apiserver::ApiPipeline::new(store).with_config(rk_apiserver::PipelineConfig {
            elide_noop_updates: true,
            admission: None,
        });
    if let Some(plugin) = plugin {
        pipeline = pipeline.with_admission_plugin(plugin);
    }
    rk_apiserver::LoopbackClient::new(Arc::new(pipeline))
}

/// A mutating admission plugin that, ONCE, answers a Node spec update by
/// restoring the stored Node (the update becomes identical: elided).
#[derive(Default)]
struct RestoreNodeOnce(std::sync::atomic::AtomicBool);

impl rk_apiserver::AdmissionPlugin for RestoreNodeOnce {
    fn admit(
        &self,
        attrs: &rk_admission::AdmissionAttributes,
        obj: &mut rk_admission::AdmissionObject,
        old: Option<&rk_admission::AdmissionObject>,
    ) -> Result<(), rk_admission::AdmissionError> {
        let spec_update = attrs.gvr.resource == "nodes"
            && attrs.subresource.is_none()
            && attrs.operation == rk_admission::AdmissionOperation::Update;
        if let (true, Some(stored @ rk_admission::AdmissionObject::Node(_))) = (spec_update, old) {
            if !self.0.swap(true, std::sync::atomic::Ordering::SeqCst) {
                *obj = stored.clone();
            }
        }
        Ok(())
    }
}

/// F-326 D27 through the real pipeline: a one-time mutating admission
/// restores the stored Node, so a's assignment comes back as a success at
/// the old resourceVersion (elided: nothing applied). That block is freed
/// now, never reserved for a: in a one-block pool b gets it, and once b
/// is gone a gets it on its retry.
#[tokio::test]
async fn d27_an_elided_assignment_frees_its_block() {
    let client = pipeline_client_with(Some(Arc::new(RestoreNodeOnce::default())));
    let ctx = RequestContext::new(node_controller_identity());
    for (name, created) in [("a", 1), ("b", 2)] {
        client
            .create_typed(
                &ctx,
                &Typed(node(name, created, "", &[])),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
    }
    let spec = |n: NodeObj| (n.0.spec.pod_cidr, n.0.spec.pod_cidrs);
    let get = |name: &'static str| {
        let (client, ctx) = (client.clone(), ctx.clone());
        async move {
            client
                .get_typed::<NodeObj>(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
                .await
                .unwrap()
        }
    };
    let ipam = SharedIpam::new(one_block());
    let a0 = get("a").await;
    assert!(
        !reconcile(&client, &ipam, "a", true).await,
        "an elided assignment is retried, never settled"
    );
    let a1 = get("a").await;
    assert_eq!(
        a1.0.metadata.resource_version, a0.0.metadata.resource_version,
        "the pipeline elided the restored update"
    );
    assert!(reconcile(&client, &ipam, "b", true).await);
    assert_eq!(
        spec(get("b").await),
        block("10.244.0.0/24"),
        "b got the block a's elided write never took"
    );
    client
        .delete_typed::<NodeObj>(
            &ctx,
            NamespaceScope::Cluster,
            "b",
            &rk_client_api::DeleteOptions::default(),
        )
        .await
        .unwrap();
    assert!(reconcile(&client, &ipam, "a", true).await);
    assert_eq!(
        spec(get("a").await),
        block("10.244.0.0/24"),
        "a after b left"
    );
}

/// F-326 D32: a mutating admission that, while on, takes the block out of
/// every Node assignment and marks the Node instead, so the update still
/// commits (a newer resourceVersion) naming no range. Counts assignments.
#[derive(Default)]
struct DropBlock {
    on: std::sync::atomic::AtomicBool,
    assignments: std::sync::atomic::AtomicUsize,
}

impl rk_apiserver::AdmissionPlugin for DropBlock {
    fn admit(
        &self,
        attrs: &rk_admission::AdmissionAttributes,
        obj: &mut rk_admission::AdmissionObject,
        _old: Option<&rk_admission::AdmissionObject>,
    ) -> Result<(), rk_admission::AdmissionError> {
        use std::sync::atomic::Ordering::SeqCst;
        let spec_update = attrs.gvr.resource == "nodes"
            && attrs.subresource.is_none()
            && attrs.operation == rk_admission::AdmissionOperation::Update;
        if let (true, rk_admission::AdmissionObject::Node(n)) = (spec_update, obj) {
            if !n.spec.pod_cidr.is_empty() {
                let count = self.assignments.fetch_add(1, SeqCst) + 1;
                if self.on.load(SeqCst) {
                    n.spec.pod_cidr.clear();
                    n.spec.pod_cidrs.clear();
                    n.metadata
                        .annotations
                        .get_or_insert_default()
                        .insert("d32.example/dropped".to_owned(), count.to_string());
                }
            }
        }
        Ok(())
    }
}

/// F-326 D32 through the real pipeline: an assignment whose response
/// advanced but names no range is a failure for backoff, never retried
/// at once from a fresh snapshot: one reconcile sends ONE assignment.
/// Once the mutator stops, the next reconcile assigns the block.
#[tokio::test]
async fn d32_an_advanced_assignment_naming_no_range_backs_off() {
    let plugin = Arc::new(DropBlock::default());
    plugin.on.store(true, std::sync::atomic::Ordering::SeqCst);
    let client = pipeline_client_with(Some(
        Arc::clone(&plugin) as Arc<dyn rk_apiserver::AdmissionPlugin>
    ));
    let ctx = RequestContext::new(node_controller_identity());
    client
        .create_typed(
            &ctx,
            &Typed(node("a", 1, "", &[])),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let ipam = SharedIpam::new(one_block());
    assert!(
        !reconcile(&client, &ipam, "a", true).await,
        "an advanced assignment naming no range is retried"
    );
    let sent = plugin.assignments.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        sent, 1,
        "assignments of one reconcile whose response named no range: {sent}"
    );
    plugin.on.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(reconcile(&client, &ipam, "a", true).await);
    let a = client
        .get_typed::<NodeObj>(&ctx, NamespaceScope::Cluster, "a", &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(
        (a.0.spec.pod_cidr, a.0.spec.pod_cidrs),
        block("10.244.0.0/24"),
        "a once the mutator stopped"
    );
}

/// F-326 D19 through the real pipeline (identical updates elided): an
/// imported Node already carries, as its fence annotation, the
/// resourceVersion its write produced, so a fence naming only that
/// resourceVersion is identical and comes back at the SAME
/// resourceVersion. The controller's fence names a value the Node does
/// not carry, commits (a newer resourceVersion) and only then is a
/// recomputed.
#[tokio::test]
async fn d19_a_fence_is_never_an_identical_update_through_the_pipeline() {
    let client = pipeline_client();
    let ctx = RequestContext::new(node_controller_identity());
    let a0 = client
        .create_typed(
            &ctx,
            &Typed(node("a", 1, "", &[])),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    let r0: u64 = a0.0.metadata.resource_version.parse().unwrap();
    let mut seeded = a0.0.clone();
    seeded
        .metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(FENCE_ANNOTATION.to_owned(), (r0 + 1).to_string());
    let a1 = client
        .update_typed(&ctx, &Typed(seeded), &UpdateOptions::default())
        .await
        .unwrap();
    let r1 = a1.0.metadata.resource_version.clone();
    assert_eq!(r1, (r0 + 1).to_string(), "an idle store");
    let same = client
        .update_typed(&ctx, &a1, &UpdateOptions::default())
        .await
        .unwrap();
    assert_eq!(
        same.0.metadata.resource_version, r1,
        "the pipeline elides an identical update"
    );

    // a's write at r1 had an ambiguous outcome: a is fenced next.
    let ipam = SharedIpam::new(policy());
    {
        let mut turn = ipam.begin_allocation().await;
        turn.refresh(&client, &ctx).await.unwrap();
        assert_eq!(
            turn.allocate("a", &r1),
            Assignment::Write("10.244.0.0/24".to_owned())
        );
        turn.record_outcome("a", WriteOutcome::Uncertain);
    }
    assert!(reconcile(&client, &ipam, "a", true).await);
    let a = client
        .get_typed::<NodeObj>(&ctx, NamespaceScope::Cluster, "a", &GetOptions::default())
        .await
        .unwrap();
    let fence =
        a.0.metadata
            .annotations
            .as_ref()
            .and_then(|m| m.get(FENCE_ANNOTATION))
            .cloned();
    assert_ne!(
        fence.as_deref(),
        Some(r1.as_str()),
        "the fence was identical to the stored Node (elided)"
    );
    assert_eq!(a.0.spec.pod_cidr, "10.244.0.0/24");
    let rv: u64 = a.0.metadata.resource_version.parse().unwrap();
    assert!(rv >= r0 + 3, "fence and write both committed: {rv}");
}

/// A fake with one unrelated object (an empty fake lists at
/// resourceVersion "0", which no informer accepts as a sync point).
fn seeded() -> FakeApiServer {
    let api = FakeApiServer::new(Arc::new(SystemClock));
    let mut cm = rk_api_core::ConfigMap::default();
    cm.metadata.name = "rv-seed".to_owned();
    cm.metadata.namespace = "default".to_owned();
    api.create(&cm).unwrap();
    api
}

fn one_block() -> NodeCidrPolicy {
    NodeCidrPolicy::new("10.244.0.0/24".parse().unwrap(), 24).unwrap()
}

fn run(
    client: &GateClient,
    ipam: &SharedIpam,
    initial: Option<oneshot::Sender<bool>>,
) -> (ShutdownController, tokio::task::JoinHandle<()>) {
    let ctl = ShutdownController::new();
    let task = tokio::spawn(run_node_controller_with_join(
        client.clone(),
        String::new(),
        ipam.clone(),
        Some(Duration::from_secs(40)),
        NodeHealthOwner::NodeLifecycle,
        initial,
        ctl.signal(),
    ));
    (ctl, task)
}

/// Lets every runnable task run WITHOUT advancing paused time (a
/// self-waking loop never lets the clock auto-advance, so a test that
/// slept here would hang instead of failing).
async fn spin_until(cond: impl Fn() -> bool) -> bool {
    for _ in 0..20_000 {
        if cond() {
            return true;
        }
        tokio::task::yield_now().await;
    }
    cond()
}

fn fence_of(api: &FakeApiServer, name: &str) -> Option<String> {
    api.get::<Node>("", name)
        .and_then(|n| n.metadata.annotations)
        .and_then(|m| m.get(FENCE_ANNOTATION).cloned())
}

/// F-326 D21: a Node whose every write is refused is retried with
/// backoff, never woken by the block its own refusal released; another
/// Node gets that block meanwhile. Real time on two workers: a
/// self-waking loop would starve a paused clock instead of failing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d21_a_refused_writer_never_wakes_itself() {
    let api = seeded();
    let client = GateClient::new(api.clone());
    let ipam = SharedIpam::new(one_block());
    let (tx, rx) = oneshot::channel();
    let (ctl, task) = run(&client, &ipam, Some(tx));
    assert_eq!(within("initial pass", rx).await.ok(), Some(true));
    client.fail_updates_of("a", u32::MAX, 422);
    api.create(&node("a", 1, "", &[])).unwrap();
    within("a's first write", async {
        while client.updates_of("a") == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        client.updates_of("a"),
        1,
        "a's writes within 500 ms of its first refusal"
    );
    api.create(&node("b", 2, "", &[])).unwrap();
    assert_eq!(assigned(&api, "b").await, block("10.244.0.0/24"));
    ctl.shutdown();
    within("controller stop", task).await.unwrap();
}

/// F-326 D22: events of other Nodes never postpone a Node's retry: its
/// deadline is absolute. a's first write fails `503`; an unrelated Node
/// changes every 500 ms; a is fenced and assigned at its deadline.
#[tokio::test(start_paused = true)]
async fn d22_other_nodes_events_never_postpone_a_retry() {
    let api = seeded();
    api.create(&node("pre", 1, "10.244.9.0/24", &["10.244.9.0/24"]))
        .unwrap();
    let client = GateClient::new(api.clone());
    let ipam = SharedIpam::new(policy());
    let (tx, rx) = oneshot::channel();
    let (ctl, task) = run(&client, &ipam, Some(tx));
    assert_eq!(within("initial pass", rx).await.ok(), Some(true));
    client.fail_updates_of("a", 1, 503);
    api.create(&node("a", 2, "", &[])).unwrap();
    let start = tokio::time::Instant::now();
    let mut tick = 0u32;
    while spec_of(&api, "a").0.is_empty() && start.elapsed() < Duration::from_secs(35) {
        tokio::time::sleep(Duration::from_millis(500)).await;
        tick += 1;
        let mut pre = api.get::<Node>("", "pre").unwrap();
        pre.metadata
            .labels
            .get_or_insert_with(BTreeMap::new)
            .insert("tick".to_owned(), tick.to_string());
        api.force_update(&pre).unwrap();
    }
    assert_eq!(
        spec_of(&api, "a"),
        block("10.244.0.0/24"),
        "a unassigned after {:?} of unrelated Node updates",
        start.elapsed()
    );
    assert!(fence_of(&api, "a").is_some(), "a was fenced first");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    ctl.shutdown();
    within("controller stop", task).await.unwrap();
}

/// F-326 D23: deleting a Node whose write is unsettled wakes the Node
/// waiting for a block (it gets the only one), and the deleted Node's
/// retries stop. B5: once its scheduled retry saw the `404`, the deleted
/// Node is never read again, whatever the periodic passes.
#[tokio::test(start_paused = true)]
async fn d23_deleting_an_unsettled_holder_wakes_the_waiter() {
    let api = seeded();
    let client = GateClient::new(api.clone());
    let ipam = SharedIpam::new(one_block());
    let (tx, rx) = oneshot::channel();
    let (ctl, task) = run(&client, &ipam, Some(tx));
    assert_eq!(within("initial pass", rx).await.ok(), Some(true));
    client.lose_next_update();
    api.create(&node("a", 1, "", &[])).unwrap();
    assert!(
        spin_until(|| client.updates_of("a") > 0).await,
        "a attempted"
    );
    api.create(&node("b", 2, "", &[])).unwrap();
    spin_until(|| false).await;
    assert_eq!(spec_of(&api, "b"), (String::new(), Vec::new()), "no block");
    api.delete::<Node>("", "a", None).unwrap();
    assert_eq!(assigned(&api, "b").await, block("10.244.0.0/24"));
    let tried = client.updates_of("a");
    // a's retry was due 1 s after its 504: it sees the 404.
    tokio::time::sleep(NODE_RESYNC_PERIOD).await;
    let read = client.gets_of("a");
    assert!(read > 0, "a's scheduled retry read it");
    tokio::time::sleep(NODE_RESYNC_PERIOD * 4).await;
    assert_eq!(client.updates_of("a"), tried, "a's retries stopped");
    assert_eq!(
        client.gets_of("a"),
        read,
        "a was read again after its retry saw 404, across 4 periodic passes"
    );
    ctl.shutdown();
    within("controller stop", task).await.unwrap();
}

/// F-326 D23: an ordinary deletion of the sole committed holder wakes the
/// Node waiting for a block.
#[tokio::test(start_paused = true)]
async fn d23_deleting_the_committed_holder_wakes_the_waiter() {
    let api = seeded();
    let client = GateClient::new(api.clone());
    let ipam = SharedIpam::new(one_block());
    let (tx, rx) = oneshot::channel();
    let (ctl, task) = run(&client, &ipam, Some(tx));
    assert_eq!(within("initial pass", rx).await.ok(), Some(true));
    api.create(&node("a", 1, "", &[])).unwrap();
    assert_eq!(assigned(&api, "a").await, block("10.244.0.0/24"));
    api.create(&node("b", 2, "", &[])).unwrap();
    spin_until(|| false).await;
    assert_eq!(spec_of(&api, "b"), (String::new(), Vec::new()), "no block");
    api.delete::<Node>("", "a", None).unwrap();
    assert_eq!(assigned(&api, "b").await, block("10.244.0.0/24"));
    ctl.shutdown();
    within("controller stop", task).await.unwrap();
}

/// F-326 D24: a failed write in the controller's FIRST pass is retried
/// like any other (no all-must-succeed gate): a Node present at start
/// whose first write fails `503` and a Node added later both get disjoint
/// blocks.
#[tokio::test(start_paused = true)]
async fn d24_a_failed_initial_write_is_retried_through_the_queue() {
    let api = seeded();
    api.create(&node("a", 1, "", &[])).unwrap();
    let client = GateClient::new(api.clone());
    client.fail_updates_of("a", 1, 503);
    let ipam = SharedIpam::new(policy());
    let (ctl, task) = run(&client, &ipam, None);
    within("a's first write", async {
        while client.updates_of("a") == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    api.create(&node("b", 2, "", &[])).unwrap();
    let b = assigned(&api, "b").await;
    let a = assigned(&api, "a").await;
    assert_ne!(a, b);
    assert!(report(&api, &ipam).is_empty(), "disjoint");
    ctl.shutdown();
    within("controller stop", task).await.unwrap();
}

/// The controller with `cp` as its own Node and no agent join: every other
/// Node is an abandoned former Node, cordoned.
fn run_abandoning(
    client: &GateClient,
    ipam: &SharedIpam,
    initial: oneshot::Sender<bool>,
) -> (ShutdownController, tokio::task::JoinHandle<()>) {
    let ctl = ShutdownController::new();
    let task = tokio::spawn(run_node_controller_with_join(
        client.clone(),
        "cp".to_owned(),
        ipam.clone(),
        None,
        NodeHealthOwner::NodeLifecycle,
        Some(initial),
        ctl.signal(),
    ));
    (ctl, task)
}

/// F-326 D28: an abandoned Node's cordon write fails. Another Node's
/// write then holds the only thread past the retry deadline, and an event
/// of the abandoned Node is read before the delay driver ran; that run
/// fails too. The retry already scheduled still runs and the cordon lands
/// (the Node names a range: no periodic pass would requeue it). Real time
/// on one thread.
#[tokio::test]
async fn d28_an_abandoned_nodes_failed_cordon_is_retried_until_it_lands() {
    let api = seeded();
    let client = GateClient::new(api.clone());
    let ipam = SharedIpam::new(policy());
    let (tx, rx) = oneshot::channel();
    let (ctl, task) = run_abandoning(&client, &ipam, tx);
    assert_eq!(within("initial pass", rx).await.ok(), Some(true));
    client.fail_updates_of("old", 2, 503);
    client.on_update_of("old", |api| {
        api.create(&node("slow", 3, "10.244.8.0/24", &["10.244.8.0/24"]))
            .unwrap();
    });
    client.on_update_of("slow", |api| {
        std::thread::sleep(RETRY_INITIAL + Duration::from_millis(300));
        let mut old = api.get::<Node>("", "old").unwrap();
        old.metadata
            .labels
            .get_or_insert_with(BTreeMap::new)
            .insert("touched".to_owned(), "true".to_owned());
        api.force_update(&old).unwrap();
    });
    api.create(&node("old", 2, "10.244.9.0/24", &["10.244.9.0/24"]))
        .unwrap();
    let cordoned = |name: &str| {
        api.get::<Node>("", name)
            .is_some_and(|n| n.spec.unschedulable)
    };
    within("slow cordoned", async {
        while !cordoned("slow") {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    let start = tokio::time::Instant::now();
    while !cordoned("old") && start.elapsed() < Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        cordoned("old"),
        "old uncordoned 10 s after slow; old's cordon writes: {}",
        client.updates_of("old")
    );
    assert!(
        client.updates_of("old") >= 3,
        "{}",
        client.updates_of("old")
    );
    ctl.shutdown();
    within("controller stop", task).await.unwrap();
}

/// A joined worker `name` from before a restart: untainted, naming no
/// range, its `Ready=True` and Lease `age_secs` old.
fn worker(api: &FakeApiServer, name: &str, created: i64, age_secs: i64) {
    let hb = unix_now() - age_secs;
    let mut n = node(name, created, "", &[]);
    n.metadata.labels = Some(BTreeMap::from([(
        "kubernetes.io/hostname".to_owned(),
        name.to_owned(),
    )]));
    n.status.conditions = vec![rk_api_core::NodeCondition {
        type_: "Ready".to_owned(),
        status: "True".to_owned(),
        last_heartbeat_time: rk_api_meta::Time::from_unix_seconds(hb),
        last_transition_time: rk_api_meta::Time::from_unix_seconds(hb),
        reason: "KubeletReady".to_owned(),
        message: "kubelet is posting ready status".to_owned(),
    }];
    n.status.allocatable = Some(BTreeMap::from([
        ("cpu".to_owned(), rk_api_meta::Quantity::parse("4").unwrap()),
        (
            "memory".to_owned(),
            rk_api_meta::Quantity::parse("8Gi").unwrap(),
        ),
        (
            "pods".to_owned(),
            rk_api_meta::Quantity::parse("110").unwrap(),
        ),
    ]));
    api.create(&n).unwrap();
    let mut lease = rk_api_coordination::Lease::default();
    lease.metadata.name = name.to_owned();
    lease.metadata.namespace = rk_authz::NODE_LEASE_NAMESPACE.to_owned();
    lease.spec.renew_time = Some(MicroTime::from_unix(hb, 0));
    api.create(&lease).unwrap();
}

fn barrier_tainted(api: &FakeApiServer, name: &str) -> bool {
    api.get::<Node>("", name)
        .is_some_and(|n| has_no_schedule(&n, TAINT_UNREACHABLE))
}

/// F-326 D26: a stale imported worker's first barrier write fails `503`
/// after its `Ready=Unknown` landed through `/status`. The barrier write is
/// retried on its own until the worker is tainted, under either health
/// owner (with NodeLifecycle, past the first pass too).
#[tokio::test(start_paused = true)]
async fn d26_a_failed_barrier_write_is_retried_until_the_worker_is_tainted() {
    for health in [NodeHealthOwner::NodeLifecycle, NodeHealthOwner::Server] {
        let api = seeded();
        worker(&api, "w-pod", 1, 600);
        let client = GateClient::new(api.clone());
        client.fail_updates_of("w-pod", 1, 503);
        let ipam = SharedIpam::new(policy());
        let (tx, rx) = oneshot::channel();
        let ctl = ShutdownController::new();
        let task = tokio::spawn(run_node_controller_with_join(
            client.clone(),
            String::new(),
            ipam.clone(),
            Some(Duration::from_secs(40)),
            health,
            Some(tx),
            ctl.signal(),
        ));
        assert_eq!(within("initial pass", rx).await.ok(), Some(true));
        let start = tokio::time::Instant::now();
        while !barrier_tainted(&api, "w-pod") && start.elapsed() < Duration::from_secs(10) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let w = api.get::<Node>("", "w-pod").unwrap();
        assert_eq!(
            node_condition(&w, "Ready").map(|c| c.status.as_str()),
            Some("Unknown")
        );
        assert!(
            barrier_tainted(&api, "w-pod"),
            "{health:?}: w-pod untainted 10 s after its failed barrier write: taints={:?} podCIDRs={:?}",
            w.spec.taints,
            w.spec.pod_cidrs
        );
        ctl.shutdown();
        within("controller stop", task).await.unwrap();
    }
}

/// One cycle of a real scheduler core over `nodes` (stored versions) and
/// a Pod pinned to `to`; `Some(node)` when it would bind.
fn schedule_onto(
    core: &mut rk_scheduler::SchedulerCore<Arc<rk_scheduler::FakeClock>>,
    clock: &rk_scheduler::FakeClock,
    nodes: &[Node],
    pod_name: &str,
    to: &str,
) -> Option<String> {
    for n in nodes {
        core.on_node_event(&InformerEvent::Added(Arc::new(rk_scheduler::NodeObject(
            n.clone(),
        ))));
    }
    let mut p = Pod::default();
    p.metadata.namespace = "default".to_owned();
    p.metadata.name = pod_name.to_owned();
    p.metadata.uid = format!("uid-{pod_name}");
    p.metadata.resource_version = "1".to_owned();
    p.spec.node_selector = Some(BTreeMap::from([(
        "kubernetes.io/hostname".to_owned(),
        to.to_owned(),
    )]));
    p.spec.containers = Some(vec![rk_api_core::core_v1::Container {
        name: "app".to_owned(),
        image: "img".to_owned(),
        ..rk_api_core::core_v1::Container::default()
    }]);
    p.status.phase = "Pending".to_owned();
    core.on_pod_event(&InformerEvent::Added(Arc::new(rk_scheduler::PodObject(p))));
    clock.advance(Duration::from_secs(600));
    match core.schedule_one() {
        Some(rk_scheduler::CycleOutcome::Bind(req)) => Some(req.node),
        _ => None,
    }
}

/// F-326 D26: at the startup signal the stale worker's barrier write has
/// failed (every write fails until then) and it is untainted
/// `Ready=Unknown`; the server's scheduler (held behind the controller's
/// [`WorkerBarrier`]) has no candidate for a Pod pinned to it, while a live
/// worker schedules at once. Once the retry lands the worker is released
/// and filtered by its taint. Both health owners (`--no-controllers` is
/// [`NodeHealthOwner::Server`]).
#[tokio::test(start_paused = true)]
async fn d26_no_pod_binds_to_an_unproven_worker_while_others_proceed() {
    for health in [NodeHealthOwner::NodeLifecycle, NodeHealthOwner::Server] {
        let api = seeded();
        worker(&api, "w-pod", 1, 600);
        worker(&api, "w-ok", 2, 0);
        let client = GateClient::new(api.clone());
        // Every write of w-pod fails until the startup signal was checked:
        // an event during its backoff may run it again before the signal.
        client.fail_updates_of("w-pod", u32::MAX, 503);
        let ipam = SharedIpam::new(policy());
        let barrier = WorkerBarrier::new();
        let (tx, rx) = oneshot::channel();
        let ctl = ShutdownController::new();
        let task = tokio::spawn(run_node_controller_with_barrier(
            client.clone(),
            String::new(),
            ipam.clone(),
            Some(Duration::from_secs(40)),
            health,
            Some(tx),
            Some(Arc::clone(&barrier)),
            ctl.signal(),
        ));
        assert_eq!(within("initial pass", rx).await.ok(), Some(true));
        let opts = rk_scheduler::SchedulerOptions {
            worker_barrier: Some(Arc::clone(&barrier)),
            ..rk_scheduler::SchedulerOptions::default()
        };
        let clock = rk_scheduler::FakeClock::new();
        let mut core = rk_scheduler::SchedulerCore::new(&opts, Arc::clone(&clock));
        let stored = api.list::<Node>();
        let w = api.get::<Node>("", "w-pod").unwrap();
        assert!(
            w.spec.taints.is_empty(),
            "{health:?}: the barrier write failed"
        );
        assert_eq!(
            node_condition(&w, "Ready").map(|c| c.status.as_str()),
            Some("Unknown")
        );
        assert_eq!(
            schedule_onto(&mut core, &clock, &stored, "to-w-pod", "w-pod"),
            None,
            "{health:?}: w-pod is a candidate at the startup signal"
        );
        assert_eq!(
            schedule_onto(&mut core, &clock, &[], "to-w-ok", "w-ok").as_deref(),
            Some("w-ok"),
            "{health:?}: a live worker schedules"
        );
        client.stop_failing_updates();
        let start = tokio::time::Instant::now();
        while !barrier_tainted(&api, "w-pod") && start.elapsed() < Duration::from_secs(10) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            barrier_tainted(&api, "w-pod"),
            "{health:?}: the retry landed"
        );
        let tainted = api.get::<Node>("", "w-pod").unwrap();
        assert_eq!(
            schedule_onto(&mut core, &clock, &[tainted], "to-w-pod-2", "w-pod"),
            None,
            "{health:?}: released w-pod is filtered by its taint"
        );
        ctl.shutdown();
        within("controller stop", task).await.unwrap();
    }
}

/// F-326 D32: a's assignments keep failing `503` while the fences that
/// settle them succeed. The first retry fences and fails its assignment;
/// that fence's own event never runs a again past its backoff, so in the
/// next 500 ms no further assignment is sent (two in all). Once the fault
/// clears, a is assigned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d32_a_successful_fence_never_retriggers_a_failing_assignment() {
    let api = seeded();
    let client = GateClient::new(api.clone());
    let ipam = SharedIpam::new(policy());
    let (tx, rx) = oneshot::channel();
    let (ctl, task) = run(&client, &ipam, Some(tx));
    assert_eq!(within("initial pass", rx).await.ok(), Some(true));
    client.fail_assignments_of("a", 503);
    api.create(&node("a", 1, "", &[])).unwrap();
    within("a's first retry", async {
        while client.assignments_of("a") < 2 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let sent = client.assignments_of("a");
    assert_eq!(
        sent, 2,
        "a's assignments 500 ms after its first retry (its own fence must not retrigger it): {sent}"
    );
    client.stop_failing_updates();
    let start = tokio::time::Instant::now();
    while spec_of(&api, "a").0.is_empty() && start.elapsed() < Duration::from_secs(15) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !spec_of(&api, "a").0.is_empty(),
        "a unassigned 15 s after the fault cleared ({} assignments)",
        client.assignments_of("a")
    );
    ctl.shutdown();
    within("controller stop", task).await.unwrap();
}

/// F-326 D31 (NEGATIVE CONTROL ONLY: r10's shared [`WorkerBarrier`],
/// which r11 deletes): a stale imported worker is tainted at startup
/// (Server health owner), then renews (fresh `Ready=True` and Lease) and
/// is untainted by the controller. A scheduler built after that, seeded
/// with the current untainted worker, must be able to bind to it.
#[tokio::test(start_paused = true)]
async fn d31_a_worker_untainted_after_its_renewal_is_a_candidate_for_a_later_scheduler() {
    let api = seeded();
    worker(&api, "w", 1, 600);
    let client = GateClient::new(api.clone());
    let ipam = SharedIpam::new(policy());
    let barrier = WorkerBarrier::new();
    let (tx, rx) = oneshot::channel();
    let ctl = ShutdownController::new();
    let task = tokio::spawn(run_node_controller_with_barrier(
        client.clone(),
        String::new(),
        ipam.clone(),
        Some(Duration::from_secs(40)),
        NodeHealthOwner::Server,
        Some(tx),
        Some(Arc::clone(&barrier)),
        ctl.signal(),
    ));
    assert_eq!(within("initial pass", rx).await.ok(), Some(true));
    let start = tokio::time::Instant::now();
    while !barrier_tainted(&api, "w") && start.elapsed() < Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(barrier_tainted(&api, "w"), "the stale worker is tainted");
    let mut w = api.get::<Node>("", "w").unwrap();
    w.status.conditions = vec![rk_api_core::NodeCondition {
        type_: "Ready".to_owned(),
        status: "True".to_owned(),
        last_heartbeat_time: rk_api_meta::Time::from_unix_seconds(unix_now()),
        last_transition_time: rk_api_meta::Time::from_unix_seconds(unix_now()),
        reason: "KubeletReady".to_owned(),
        message: "kubelet is posting ready status".to_owned(),
    }];
    api.force_update_status(&w).unwrap();
    let mut lease = api
        .get::<rk_api_coordination::Lease>(rk_authz::NODE_LEASE_NAMESPACE, "w")
        .unwrap();
    lease.spec.renew_time = Some(MicroTime::from_unix(unix_now(), 0));
    api.force_update(&lease).unwrap();
    let start = tokio::time::Instant::now();
    while barrier_tainted(&api, "w") && start.elapsed() < Duration::from_secs(60) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !barrier_tainted(&api, "w"),
        "the renewed worker is untainted"
    );
    let opts = rk_scheduler::SchedulerOptions {
        worker_barrier: Some(Arc::clone(&barrier)),
        ..rk_scheduler::SchedulerOptions::default()
    };
    let clock = rk_scheduler::FakeClock::new();
    let mut core = rk_scheduler::SchedulerCore::new(&opts, Arc::clone(&clock));
    let stored = api.list::<Node>();
    assert_eq!(
        schedule_onto(&mut core, &clock, &stored, "to-w", "w").as_deref(),
        Some("w"),
        "D31: a worker untainted by its renewal is no candidate for a later scheduler"
    );
    ctl.shutdown();
    within("controller stop", task).await.unwrap();
}
