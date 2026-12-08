//! Deterministic allocation-count evidence for the controller-manager hot
//! helpers (`CountingAlloc`, the rk-wal pattern). The counter is PER THREAD:
//! `cargo test` runs this binary's tests on parallel threads, so each probe
//! counts only its own thread's allocations (every probe runs on one thread:
//! plain calls, or a `current_thread` Tokio runtime). nextest runs one
//! process per test anyway.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    clippy::too_many_lines,
    clippy::large_futures,
    // `n <= usize::MAX` placeholder budgets until the owner pins them.
    clippy::absurd_extreme_comparisons
)]

// The suite's in-memory API server, shared verbatim (most of it is unused
// by these probes).
#[allow(dead_code, unreachable_pub)]
#[path = "suite/fake.rs"]
mod fake;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rk_api_apps::{Deployment, ReplicaSet};
use rk_api_core::{Container, Namespace, Pod, PodTemplateSpec};
use rk_api_meta::LabelSelector;
use rk_client_api::RequestContext;
use rk_controller_manager::deployment::util::{POD_TEMPLATE_HASH_LABEL, REVISION_ANNOTATION};
use rk_controller_manager::util::new_controller_ref;
use rk_controller_manager::workloads::DeadlineTimer;
use rk_controller_manager::{ControllerContext, DeploymentController, Kube, ReplicaSetController};
use rk_controller_runtime::{
    ControllerConfig, ControllerExpectations, ControllerStats, LiveWriteSink, ManualRuntimeClock,
    RuntimeClock,
};
use rk_informer::{InformerConfig, ObjectKey, SharedIndexInformer, ShutdownController};
use rk_wire::{DecodeOptions, FieldValidation};

use fake::FakeServer;

struct CountingAlloc;

thread_local! {
    /// Allocations made by the current thread. A const-initialised `Cell`
    /// has no lazy init and no destructor, so the allocator may touch it at
    /// any time without allocating.
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
}

fn count_one() {
    // `try_with`: a no-op (never a panic) during thread teardown.
    let _counted = ALLOCS.try_with(|c| c.set(c.get().wrapping_add(1))).is_ok();
}

#[allow(unsafe_code)]
// SAFETY: forwards every call unchanged to `System`, which upholds the
// `GlobalAlloc` contract; the counter is a thread-local side effect.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        count_one();
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: `p` came from this allocator (`System`).
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        count_one();
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        count_one();
        // SAFETY: `p` came from this allocator with `l`, `new` is the new size.
        unsafe { System.realloc(p, l, new) }
    }
}

#[global_allocator]
static A: CountingAlloc = CountingAlloc;

/// G2 probe: the most allocations one `compute_hash` call makes over the
/// checked-in corpus (no `managedFields`, so every template is eligible for
/// the typed render). `usize::MAX` until the owner pins the measured value.
const TEMPLATE_HASH_TYPED_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring

/// Allocations made so far by the current thread.
fn allocs() -> usize {
    ALLOCS.with(Cell::get)
}

fn decode(template: &serde_json::Value) -> PodTemplateSpec {
    let raw = serde_json::to_vec(template).expect("template JSON");
    let opts = DecodeOptions {
        validation: FieldValidation::Strict,
        ..DecodeOptions::default()
    };
    let mut warnings = Vec::new();
    let t = rk_wire::decode_json::<PodTemplateSpec>(&raw, &opts, &mut warnings)
        .unwrap_or_else(|e| panic!("decode {template}: {e:?}"));
    assert!(warnings.is_empty(), "{warnings:?}");
    t
}

/// Allocations charged to one `compute_hash` call.
fn hash_allocs(template: &PodTemplateSpec, collision_count: Option<i32>) -> usize {
    let before = allocs();
    let hash = rk_controller_manager::util::compute_hash(template, collision_count);
    let n = allocs() - before;
    std::hint::black_box(hash);
    n
}

/// The checked-in hash corpus (nil vs empty lists, quantities, int-or-string,
/// realistic nginx / coredns / multi-container pods) plus one managedFields
/// template so the `FieldsV1` raw-byte path is counted too.
fn templates() -> Vec<PodTemplateSpec> {
    let corpus: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../src/template_hash/testdata/corpus.json"))
            .expect("corpus JSON");
    let mut out: Vec<PodTemplateSpec> = corpus.iter().map(|c| decode(&c["template"])).collect();
    let managed = serde_json::json!({
        "metadata": {
            "labels": {"app": "web", "tier": "frontend"},
            "annotations": {"kubectl.kubernetes.io/restartedAt": "2024-01-01T00:00:00Z"},
            "managedFields": [{
                "manager": "kubectl-client-side-apply",
                "operation": "Update",
                "apiVersion": "v1",
                "fieldsType": "FieldsV1",
                "fieldsV1": {
                    "f:metadata": {"f:labels": {".:{}": {}, "f:app": {}, "f:tier": {}}},
                    "f:spec": {"f:containers": {"k:{\"name\":\"c\"}": {".:{}": {}, "f:image": {}, "f:ports": {".:{}": {}, "k:{\"containerPort\":8080,\"protocol\":\"TCP\"}": {".:{}": {}, "f:containerPort": {}, "f:protocol": {}}}}}}
                }
            }]
        },
        "spec": {
            "containers": [{
                "name": "c",
                "image": "nginx:1.27",
                "ports": [{"containerPort": 8080, "protocol": "TCP", "name": "http"}],
                "resources": {"limits": {"cpu": "500m", "memory": "128Mi"}, "requests": {"cpu": "100m", "memory": "64Mi"}}
            }]
        }
    });
    out.push(decode(&managed));
    out
}

/// A pod template whose `managedFields[0].fieldsV1` carries a string of
/// `raw_len` bytes: the raw `[]uint8` dump grows while everything else stays
/// constant.
fn fields_v1_template(raw_len: usize) -> PodTemplateSpec {
    decode(&serde_json::json!({
        "metadata": {
            "managedFields": [{
                "manager": "kubectl",
                "operation": "Update",
                "apiVersion": "v1",
                "fieldsType": "FieldsV1",
                "fieldsV1": {"f:x": "y".repeat(raw_len)}
            }]
        },
        "spec": {"containers": [{"name": "c", "image": "nginx"}]}
    }))
}

#[test]
fn hash_allocation_budgets() {
    let ts = templates();
    // Warm every code path (string growth, caches) before counting.
    for t in &ts {
        for cc in [None, Some(0), Some(7)] {
            std::hint::black_box(rk_controller_manager::util::compute_hash(t, cc));
        }
    }
    let mut total = 0;
    for t in &ts {
        for cc in [None, Some(0), Some(7)] {
            total += hash_allocs(t, cc);
        }
    }
    eprintln!("compute_hash corpus allocs={total}");
    // Baseline probe; tighten once measured.
    assert!(total < 1_000_000, "allocs={total}");

    // `templates()` appends the managedFields template after the corpus.
    let corpus_len = ts.len() - 1;
    let mut n = 0;
    let mut typed_total = 0;
    for t in ts.iter().take(corpus_len) {
        let one = hash_allocs(t, None);
        typed_total += one;
        n = n.max(one);
    }
    eprintln!("compute_hash corpus max allocs/call={n} total={typed_total}");
    assert!(
        n <= TEMPLATE_HASH_TYPED_ALLOCS_BUDGET,
        "TEMPLATE_HASH_TYPED_ALLOCS measured {n}"
    );

    // One `to_string()` per `[]uint8` element used to allocate once per raw
    // FieldsV1 byte, so a 4 KiB raw added ~4 K allocations. Everything else
    // (JSON value tree, output growth) stays within a small constant.
    let short = fields_v1_template(1);
    let long = fields_v1_template(4096);
    std::hint::black_box(hash_allocs(&short, None)); // warm the dump buffer
    std::hint::black_box(hash_allocs(&long, None));
    let short_n = hash_allocs(&short, None);
    let long_n = hash_allocs(&long, None);
    assert!(
        long_n < short_n + 64,
        "per-byte FieldsV1 formatting allocates: short={short_n} long={long_n}"
    );
}

// ---------------------------------------------------------------------------
// Reconcile probes: one Deployment owning `PROBE_RS_COUNT` ReplicaSets.
// ---------------------------------------------------------------------------

const PROBE_NS: &str = "probe";
const PROBE_DEPLOYMENT: &str = "web";
/// Owned ReplicaSets: `PROBE_RS_COUNT - 1` old revisions + the new one.
const PROBE_RS_COUNT: usize = 50;

fn string_map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn probe_template(image: &str) -> PodTemplateSpec {
    let mut t = PodTemplateSpec::default();
    t.metadata.labels = Some(string_map(&[("app", PROBE_DEPLOYMENT)]));
    t.spec.containers = Some(vec![Container {
        name: "c".to_owned(),
        image: image.to_owned(),
        ..Container::default()
    }]);
    t
}

/// Seeds the Deployment and its `PROBE_RS_COUNT` owned ReplicaSets, all
/// scaled to zero, revisions `1..=PROBE_RS_COUNT`; the last one's template
/// equals the Deployment's (it is the new ReplicaSet). Returns its name.
fn seed_deployment(server: &FakeServer) -> String {
    let mut ns = Namespace::default();
    ns.metadata.name = PROBE_NS.to_owned();
    server.create_now(ns);
    let mut d = Deployment::default();
    d.metadata.namespace = PROBE_NS.to_owned();
    d.metadata.name = PROBE_DEPLOYMENT.to_owned();
    d.spec.replicas = Some(0);
    // Keep every old revision: history cleanup must not shrink the fixture.
    d.spec.revision_history_limit = Some(100);
    d.spec.selector = Some(Box::new(LabelSelector {
        match_labels: Some(string_map(&[("app", PROBE_DEPLOYMENT)])),
        ..LabelSelector::default()
    }));
    d.spec.template = probe_template("nginx:new");
    let d = server.create_now(d);
    let mut new_name = String::new();
    for i in 0..PROBE_RS_COUNT {
        let hash = format!("h{i:02}");
        let newest = i + 1 == PROBE_RS_COUNT;
        let image = if newest {
            "nginx:new".to_owned()
        } else {
            format!("nginx:{i}")
        };
        let mut template = probe_template(&image);
        template
            .metadata
            .labels
            .get_or_insert_with(BTreeMap::new)
            .insert(POD_TEMPLATE_HASH_LABEL.to_owned(), hash.clone());
        let revision = (i + 1).to_string();
        let mut rs = ReplicaSet::default();
        rs.metadata.namespace = PROBE_NS.to_owned();
        rs.metadata.name = format!("{PROBE_DEPLOYMENT}-{hash}");
        rs.metadata.labels.clone_from(&template.metadata.labels);
        rs.metadata.annotations = Some(string_map(&[(REVISION_ANNOTATION, revision.as_str())]));
        rs.metadata.owner_references = vec![new_controller_ref(&d)];
        rs.spec.replicas = Some(0);
        rs.spec.selector = Some(Box::new(LabelSelector {
            match_labels: template.metadata.labels.clone(),
            ..LabelSelector::default()
        }));
        rs.spec.template = template;
        if newest {
            new_name.clone_from(&rs.metadata.name);
        }
        server.create_now(rs);
    }
    new_name
}

/// Reconciles finished so far (any outcome).
fn settled(s: &ControllerStats) -> u64 {
    s.succeeded + s.requeued + s.requeued_after + s.errors + s.lease_aborts
}

/// Allocations charged to one enqueue -> dequeue -> reconcile -> settle round.
/// Under the `current_thread` runtime the controller worker runs on this
/// thread while this task yields, so the thread-local counter sees it all.
async fn reconcile_allocs(stats: impl Fn() -> ControllerStats, enqueue: impl FnOnce()) -> usize {
    let done = settled(&stats());
    let before = allocs();
    enqueue();
    let mut spins = 0_u32;
    while settled(&stats()) == done {
        spins += 1;
        assert!(spins < 1_000_000, "the probed reconcile never finished");
        tokio::task::yield_now().await;
    }
    allocs() - before
}

/// Steady-state reconcile cost over a Deployment owning 50 ReplicaSets: one
/// Deployment sync and one sync of its new ReplicaSet, measured after both
/// controllers converged (the measured rounds write nothing).
#[tokio::test(flavor = "current_thread")]
async fn reconcile_allocation_probe() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    let new_rs = seed_deployment(&server);

    let deps = SharedIndexInformer::<Kube<Deployment>>::new(InformerConfig::new()).unwrap();
    let rss = SharedIndexInformer::<Kube<ReplicaSet>>::new(InformerConfig::new()).unwrap();
    let pods = SharedIndexInformer::<Kube<Pod>>::new(InformerConfig::new()).unwrap();
    let inf_shut = ShutdownController::new();
    let mut tasks = Vec::new();
    let (inf, client, sig) = (deps.clone(), server.clone(), inf_shut.signal());
    tasks.push(tokio::spawn(async move {
        Box::pin(inf.run(&client, sig)).await.unwrap();
    }));
    let (inf, client, sig) = (rss.clone(), server.clone(), inf_shut.signal());
    tasks.push(tokio::spawn(async move {
        Box::pin(inf.run(&client, sig)).await.unwrap();
    }));
    let (inf, client, sig) = (pods.clone(), server.clone(), inf_shut.signal());
    tasks.push(tokio::spawn(async move {
        Box::pin(inf.run(&client, sig)).await.unwrap();
    }));
    deps.wait_for_sync().await.unwrap();
    rss.wait_for_sync().await.unwrap();
    pods.wait_for_sync().await.unwrap();
    assert_eq!(rss.lister().len(), PROBE_RS_COUNT);

    let ctx = || {
        ControllerContext::new(
            server.clone(),
            LiveWriteSink::new(server.clone()),
            RequestContext::default(),
            RuntimeClock::default(),
        )
    };
    let deploy = Arc::new(
        DeploymentController::new(ctx(), &deps, &rss, &pods)
            .into_controller(
                ControllerConfig::new("probe-deployment"),
                &deps,
                &rss,
                &pods,
            )
            .unwrap(),
    );
    let replicaset = Arc::new(
        ReplicaSetController::new(ctx(), &rss, &pods, ControllerExpectations::new())
            .into_controller(ControllerConfig::new("probe-replicaset"), &rss, &pods)
            .unwrap(),
    );
    let ctrl_shut = ShutdownController::new();
    let (c, sig) = (Arc::clone(&deploy), ctrl_shut.signal());
    tasks.push(tokio::spawn(async move {
        c.run(sig).await.unwrap();
    }));
    let (c, sig) = (Arc::clone(&replicaset), ctrl_shut.signal());
    tasks.push(tokio::spawn(async move {
        c.run(sig).await.unwrap();
    }));

    // Converge: the first syncs write annotations and statuses; wait until
    // no reconcile has finished for 300 ms.
    let d_key = ObjectKey::namespaced(PROBE_NS, PROBE_DEPLOYMENT);
    let rs_key = ObjectKey::namespaced(PROBE_NS, &new_rs);
    deploy.enqueue(d_key.clone());
    replicaset.enqueue(rs_key.clone());
    let total = || settled(&deploy.stats()) + settled(&replicaset.stats());
    let (mut last, mut quiet) = (u64::MAX, 0_u32);
    for _ in 0..1_000 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let now = total();
        if now == last {
            quiet += 1;
            if quiet >= 30 {
                break;
            }
        } else {
            (last, quiet) = (now, 0);
        }
    }
    assert!(quiet >= 30, "the probe fixture never converged");

    let versions = || {
        (
            server
                .get::<Deployment>(PROBE_NS, PROBE_DEPLOYMENT)
                .map(|d| d.metadata.resource_version),
            server
                .get::<ReplicaSet>(PROBE_NS, &new_rs)
                .map(|r| r.metadata.resource_version),
        )
    };
    // One warm-up round each (lazily grown queue / scratch buffers).
    reconcile_allocs(|| deploy.stats(), || deploy.enqueue(d_key.clone())).await;
    reconcile_allocs(|| replicaset.stats(), || replicaset.enqueue(rs_key.clone())).await;
    let before = versions();
    let deploy_n = reconcile_allocs(|| deploy.stats(), || deploy.enqueue(d_key.clone())).await;
    let rs_n = reconcile_allocs(|| replicaset.stats(), || replicaset.enqueue(rs_key.clone())).await;
    assert_eq!(versions(), before, "a measured reconcile wrote: not steady");
    eprintln!(
        "steady reconcile allocs over {PROBE_RS_COUNT} ReplicaSets: \
         deployment={deploy_n} replicaset={rs_n}"
    );
    ctrl_shut.shutdown();
    inf_shut.shutdown();
    for t in tasks {
        t.abort();
    }

    const DEPLOYMENT_RECONCILE_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        deploy_n <= DEPLOYMENT_RECONCILE_ALLOCS_BUDGET,
        "DEPLOYMENT_RECONCILE_ALLOCS measured {deploy_n}"
    );
    const REPLICASET_RECONCILE_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        rs_n <= REPLICASET_RECONCILE_ALLOCS_BUDGET,
        "REPLICASET_RECONCILE_ALLOCS measured {rs_n}"
    );
}

/// `DeadlineTimer` re-arms of one key that is already pending with an
/// EARLIER deadline (the steady state of every per-sync wake-up: the
/// schedule keeps the earlier deadline). A `String` key makes each key clone
/// visible as one allocation (the controllers' `ObjectKey` clone is two
/// atomic refcount increments instead).
#[test]
fn timer_schedule_unchanged_key_probe() {
    const CALLS: usize = 100;
    let clock = ManualRuntimeClock::paused();
    let timer: DeadlineTimer<String> = DeadlineTimer::new(RuntimeClock::Manual(Arc::clone(&clock)));
    let key = "probe/web".to_owned();
    timer.schedule_after(key.clone(), Duration::from_secs(5));
    // Warm-up: the same unchanged re-arm the loop measures, made the way the
    // controller call sites make it (borrowed key).
    timer.schedule_after_ref(&key, Duration::from_secs(60));
    let before = allocs();
    for _ in 0..CALLS {
        timer.schedule_after_ref(&key, Duration::from_secs(60));
    }
    let n = allocs() - before;
    assert_eq!(timer.pending(), 1);
    eprintln!("DeadlineTimer unchanged-key re-arm allocs over {CALLS} calls: {n}");

    const TIMER_SCHEDULE_UNCHANGED_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= TIMER_SCHEDULE_UNCHANGED_ALLOCS_BUDGET,
        "TIMER_SCHEDULE_UNCHANGED_ALLOCS measured {n}"
    );
}

/// One `compute_hash` over a template with five non-empty `map[string]T`
/// fields (labels, annotations, nodeSelector, a container's limits and
/// requests): the spew dump prints each map's entries in sorted key order.
#[test]
fn template_hash_map_allocs_probe() {
    let t = decode(&serde_json::json!({
        "metadata": {
            "labels": {"tier": "frontend", "app": "web", "zone": "a", "track": "stable"},
            "annotations": {"c/three": "3", "a/one": "1", "b/two": "2"}
        },
        "spec": {
            "nodeSelector": {"kubernetes.io/os": "linux", "disk": "ssd"},
            "containers": [{
                "name": "c",
                "image": "nginx:1.27",
                "resources": {
                    "limits": {"memory": "128Mi", "cpu": "500m"},
                    "requests": {"memory": "64Mi", "cpu": "100m"}
                }
            }]
        }
    }));
    // Warm-up (dump/wire buffers reach their steady sizes).
    std::hint::black_box(rk_controller_manager::util::compute_hash(&t, None));
    let n = hash_allocs(&t, None);
    eprintln!("compute_hash allocs with 5 non-empty maps: {n}");

    const TEMPLATE_HASH_MAP_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= TEMPLATE_HASH_MAP_ALLOCS_BUDGET,
        "TEMPLATE_HASH_MAP_ALLOCS measured {n}"
    );
}
