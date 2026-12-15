//! TEST-GC-PROPAGATION-DST-SEED0: a dependent attached to a VIRTUAL owner
//! (a tombstone of a deleted owner, or an owner the graph never observed)
//! must always leave that owner pending verification, so a verified-absent
//! owner's dependents are collected (upstream `graph_builder.go`
//! `addDependentToOwners` :448-469 enqueues every virtual owner it creates;
//! `removeNode` :557-560 / :861 drops a deleted owner outright and enqueues
//! its dependents :865-869; `attemptToDeleteItem` `garbagecollector.go`
//! :520-531 turns a `404` into the virtual delete event).
//!
//! Witness (seed 0 of `rustkube-server-single`
//! `gc_propagation_dst::gc_propagation_matches_the_upstream_model`):
//! `n1` (owner: an absent ghost) is collected while `n3` (owner `n1`) and
//! `n4` (owner `n1`, `blockOwnerDeletion: true`) are created; the graph
//! sees `+n3 -n1 +n4 -n3`. Before the fix `-n1` kept `n1` as a virtual
//! tombstone holding `n3`, `+n4` joined it silently, `-n3` left it holding
//! only `n4`, and nothing ever re-verified `n1`: `n4` was never collected.

use std::collections::BTreeSet;
use std::sync::Arc;

use rk_api_core::ConfigMap;
use rk_api_meta::{ObjectMeta, OwnerReference, Time};
use rk_controller_manager::gc::FINALIZER_FOREGROUND;
use rk_controller_manager::{
    ControllerContext, GarbageCollector, GcKey, GcState, ResourceRegistry,
};
use rk_controller_runtime::{ControllerConfig, LiveWriteSink, RuntimeClock};
use rk_informer::ShutdownController;

use super::fake::FakeServer;
use super::regress_r3::owner_ref;
use super::{cm_with_owner, eventually, make_ns};

const NS: &str = "default";

fn cm_meta(name: &str, owner: Option<(&str, bool)>) -> ObjectMeta {
    ObjectMeta {
        uid: name.to_owned(),
        name: name.to_owned(),
        namespace: NS.to_owned(),
        owner_references: owner
            .map(|(o, block)| OwnerReference {
                uid: o.to_owned(),
                name: o.to_owned(),
                kind: "ConfigMap".to_owned(),
                api_version: "v1".to_owned(),
                block_owner_deletion: Some(block),
                controller: None,
            })
            .into_iter()
            .collect(),
        ..ObjectMeta::default()
    }
}

fn del(uid: &str) -> GcKey {
    GcKey::Delete(Arc::from(uid))
}

/// Drives [`GcState`] like the informers + collector would: every event's
/// work items are collected, and a queued VIRTUAL owner that the model's
/// API server no longer holds is resolved the way `resolve_virtual_owner`
/// resolves a `404` ([`GcState::remove_virtual_if_stable`]).
struct Sim {
    s: GcState,
    rv: u64,
    /// Names the model API server still holds (live lookups answer `200`).
    live: BTreeSet<String>,
    /// Every work item emitted after [`Sim::mark`].
    work: Vec<GcKey>,
}

impl Sim {
    fn new() -> Self {
        Self {
            s: GcState::default(),
            rv: 0,
            live: BTreeSet::new(),
            work: Vec::new(),
        }
    }

    fn mark(&mut self) {
        self.work.clear();
    }

    fn virtual_node(&self, uid: &str) -> bool {
        self.s
            .graph
            .lock()
            .unwrap()
            .node(uid)
            .is_some_and(|n| !n.observed)
    }

    fn resolve(&mut self, keys: Vec<GcKey>) {
        let mut queue = keys;
        while let Some(k) = queue.pop() {
            self.work.push(k.clone());
            let GcKey::Delete(uid) = k else { continue };
            if self.live.contains(uid.as_ref()) || !self.virtual_node(&uid) {
                continue;
            }
            let checked = BTreeSet::from([(
                "v1".to_owned(),
                "ConfigMap".to_owned(),
                NS.to_owned(),
                uid.to_string(),
            )]);
            let more = self
                .s
                .remove_virtual_if_stable(self.s.sync_epoch(), &uid, &checked)
                .expect("stable epoch");
            queue.extend(more);
        }
    }

    fn observe(&mut self, m: &mut ObjectMeta, old: Option<&ObjectMeta>, deleted: bool) {
        self.rv += 1;
        m.resource_version = self.rv.to_string();
        if deleted {
            self.live.remove(&m.name);
        } else {
            self.live.insert(m.name.clone());
        }
        let keys = self.s.observe_typed("v1", "ConfigMap", m, old, deleted);
        self.resolve(keys);
    }

    fn queued(&self, uid: &str) -> bool {
        self.work.contains(&del(uid))
    }
}

/// The seed-0 world: `n0`, `n1` (owner: absent `ghost`), `n2`; the ghost is
/// verified absent, which queues `n1`.
struct Seed0 {
    sim: Sim,
    n1: ObjectMeta,
    n3: ObjectMeta,
    n4: ObjectMeta,
}

fn seed0() -> Seed0 {
    let mut sim = Sim::new();
    let mut n0 = cm_meta("gc0-n0", None);
    let mut n1 = cm_meta("gc0-n1", Some(("gc0-ghost", false)));
    let mut n2 = cm_meta("gc0-n2", None);
    sim.observe(&mut n0, None, false);
    sim.observe(&mut n1, None, false);
    sim.observe(&mut n2, None, false);
    assert!(sim.queued("gc0-ghost") && sim.queued("gc0-n1"));
    assert!(!sim.virtual_node("gc0-ghost"), "ghost verified absent");
    Seed0 {
        sim,
        n1,
        n3: cm_meta("gc0-n3", Some(("gc0-n1", false))),
        n4: cm_meta("gc0-n4", Some(("gc0-n1", true))),
    }
}

fn run_seed0(order: &[&str]) -> Sim {
    let Seed0 {
        mut sim,
        mut n1,
        mut n3,
        mut n4,
    } = seed0();
    sim.mark();
    for op in order {
        match *op {
            "+3" => sim.observe(&mut n3, None, false),
            "+4" => sim.observe(&mut n4, None, false),
            "-1" => sim.observe(&mut n1, None, true),
            "-3" => sim.observe(&mut n3, None, true),
            other => panic!("unknown op {other}"),
        }
    }
    sim
}

/// `n4` is queued. The model never applies the collector's own deletions,
/// so a tombstone still holding a queued `n4` is not a stall by itself.
fn assert_n4_queued(order: &[&str]) -> Sim {
    let sim = run_seed0(order);
    assert!(
        sim.queued("gc0-n4"),
        "TEST-GC-PROPAGATION-DST-SEED0 {order:?}: n4 (owner n1 absent) never queued; \
         work {:?}, n1 {:?}",
        sim.work,
        sim.s.graph.lock().unwrap().node("gc0-n1"),
    );
    sim
}

/// (a) The witnessed interleaving.
#[test]
fn seed0_add_n3_del_n1_add_n4_del_n3_queues_n4() {
    let order = ["+3", "-1", "+4", "-3"];
    let sim = assert_n4_queued(&order);
    // The verified-absent owner is dropped, never left holding `n4`.
    assert!(
        !sim.virtual_node("gc0-n1"),
        "TEST-GC-PROPAGATION-DST-SEED0 {order:?}: absent n1 left as a virtual node"
    );
}

/// (a) Prefix of the witness: `n4` must already be queued when it joins
/// the tombstone, before `n3` goes.
#[test]
fn seed0_dependent_joining_a_tombstone_is_queued_at_once() {
    let sim = run_seed0(&["+3", "-1", "+4"]);
    assert!(
        sim.queued("gc0-n4"),
        "TEST-GC-PROPAGATION-DST-SEED0: n4 joined tombstone n1 without work: {:?}",
        sim.work
    );
}

/// (b) The witness's control orders.
#[test]
fn seed0_control_orders_still_queue_n4() {
    assert_n4_queued(&["+3", "+4", "-1", "-3"]);
    assert_n4_queued(&["+3", "-1", "-3", "+4"]);
    assert_n4_queued(&["-1", "+3", "+4", "-3"]);
}

/// (c) The dependent is added (and observed) before the owner's deletion is
/// observed: the deletion itself queues it.
#[test]
fn dependent_added_before_owner_delete_observed() {
    let mut sim = Sim::new();
    let mut o = cm_meta("o", None);
    let mut d = cm_meta("d", Some(("o", true)));
    sim.observe(&mut o, None, false);
    sim.observe(&mut d, None, false);
    sim.mark();
    sim.live.remove("o");
    sim.observe(&mut o, None, true);
    assert!(
        sim.queued("d"),
        "TEST-GC-PROPAGATION-DST-SEED0: {:?}",
        sim.work
    );
}

/// (c) A dependent already in the graph gains its reference to a tombstone
/// through an UPDATE (rewire path) after the owner's deletion was observed.
#[test]
fn dependent_updated_to_reference_tombstone_is_queued() {
    let mut sim = Sim::new();
    let mut o = cm_meta("o", None);
    let mut keep = cm_meta("keep", Some(("o", false)));
    let mut d = cm_meta("d", None);
    sim.observe(&mut o, None, false);
    sim.observe(&mut keep, None, false);
    sim.observe(&mut d, None, false);
    // `keep` is still being collected (its deletion is not observed yet), so
    // `o` is kept as a tombstone; `o` itself is gone from the server.
    sim.live.remove("keep");
    sim.observe(&mut o, None, true);
    sim.mark();
    let old = d.clone();
    d.owner_references = cm_meta("d", Some(("o", true))).owner_references;
    sim.observe(&mut d, Some(&old), false);
    assert!(
        sim.queued("d"),
        "TEST-GC-PROPAGATION-DST-SEED0: d re-pointed at tombstone o never queued: {:?}",
        sim.work
    );
}

/// (c) The owner is never observed by the graph: its virtual node was
/// verified PRESENT once (so its work item ended), then the owner vanished
/// without the graph ever seeing it. A later dependent must re-queue it.
#[test]
fn never_observed_owner_vanishing_after_verification() {
    let mut sim = Sim::new();
    // The owner exists on the model server but no informer delivers it.
    sim.live.insert("o".to_owned());
    let mut d1 = cm_meta("d1", Some(("o", false)));
    sim.observe(&mut d1, None, false);
    assert!(sim.queued("o") && sim.virtual_node("o"), "kept: owner live");
    // The owner is deleted; the graph never observed it, so no event comes.
    sim.live.remove("o");
    sim.mark();
    let mut d2 = cm_meta("d2", Some(("o", true)));
    sim.observe(&mut d2, None, false);
    assert!(
        sim.queued("d2") && sim.queued("d1"),
        "TEST-GC-PROPAGATION-DST-SEED0: dependents of vanished virtual owner o not queued: {:?}",
        sim.work
    );
    assert!(!sim.virtual_node("o"));
}

/// (c) The owner was foreground-deleted: its non-blocking dependent did not
/// hold it, so its final deletion is observed while that dependent's own
/// deletion is still in flight; a blocking dependent joining the tombstone
/// must be queued.
#[test]
fn foreground_deleted_owner_tombstone_queues_new_dependent() {
    let mut sim = Sim::new();
    let mut o = cm_meta("o", None);
    let mut d1 = cm_meta("d1", Some(("o", false)));
    sim.observe(&mut o, None, false);
    sim.observe(&mut d1, None, false);
    let old = o.clone();
    o.deletion_timestamp = Some(Time::from_unix_seconds(10));
    o.finalizers = vec![FINALIZER_FOREGROUND.to_owned()];
    sim.mark();
    sim.observe(&mut o, Some(&old), false);
    assert!(sim.queued("d1") && sim.queued("o"), "{:?}", sim.work);
    // `d1` does not block: the owner's finalizer is dropped and it goes.
    sim.live.remove("d1");
    o.finalizers.clear();
    sim.observe(&mut o, None, true);
    sim.mark();
    let mut d2 = cm_meta("d2", Some(("o", true)));
    sim.observe(&mut d2, None, false);
    let mut d1_gone = d1.clone();
    sim.observe(&mut d1_gone, None, true);
    assert!(
        sim.queued("d2"),
        "TEST-GC-PROPAGATION-DST-SEED0: blocking d2 of foreground-deleted o not queued: {:?}",
        sim.work
    );
    assert!(!sim.virtual_node("o"));
}

/// End to end through the real collector (live lookups against the fake API
/// server), feeding the witnessed event order by hand and enqueuing ONLY the
/// work items the graph returns: `n4` must be deleted from the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seed0_order_end_to_end_collects_n4() {
    let server = FakeServer::new();
    let ns = "rc17gcabsent";
    make_ns(&server, ns).await;

    let n1 = server.create_obj(cm_with_owner(ns, "n1", &[])).await;
    let u1 = n1.metadata.uid.clone();
    let mut n3 = cm_with_owner(ns, "n3", &[]);
    n3.metadata.owner_references = vec![owner_ref("v1", "ConfigMap", "n1", &u1, false)];
    let n3 = server.create_obj(n3).await;

    let ctx = ControllerContext::new(
        server.clone(),
        LiveWriteSink::new(server.clone()),
        rk_client_api::RequestContext::default(),
        RuntimeClock::default(),
    );
    let collector = GarbageCollector::new(ctx, ResourceRegistry::builtin());
    let state = collector.state();
    let ctrl = collector
        .into_controller(ControllerConfig::new("rc17-gc-absent-owner"))
        .unwrap();

    let mut keys = Vec::new();
    // +n1 +n3 (both live).
    keys.extend(state.observe_typed("v1", "ConfigMap", &n1.metadata, None, false));
    keys.extend(state.observe_typed("v1", "ConfigMap", &n3.metadata, None, false));
    // n1 is deleted; n4 is created against it before the GC reacts.
    server
        .delete_obj::<ConfigMap>(ns, "n1", Some("Background"))
        .await
        .unwrap();
    let mut n4 = cm_with_owner(ns, "n4", &[]);
    n4.metadata.owner_references = vec![owner_ref("v1", "ConfigMap", "n1", &u1, true)];
    let n4 = server.create_obj(n4).await;
    // -n1 +n4, then n3 goes and -n3.
    keys.extend(state.observe_typed("v1", "ConfigMap", &n1.metadata, None, true));
    keys.extend(state.observe_typed("v1", "ConfigMap", &n4.metadata, None, false));
    server
        .delete_obj::<ConfigMap>(ns, "n3", Some("Background"))
        .await
        .unwrap();
    keys.extend(state.observe_typed("v1", "ConfigMap", &n3.metadata, None, true));

    for k in keys {
        ctrl.enqueue(k);
    }
    let run_shut = ShutdownController::new();
    let run_task = {
        let c = Arc::clone(&ctrl);
        let sig = run_shut.signal();
        tokio::spawn(async move { c.run(sig).await })
    };
    eventually(
        &server,
        ns,
        "TEST-GC-PROPAGATION-DST-SEED0: n4 (owner n1 deleted) collected",
        || server.get::<ConfigMap>(ns, "n4").is_none(),
    )
    .await;
    run_shut.shutdown();
    run_task.await.unwrap().unwrap();
}
