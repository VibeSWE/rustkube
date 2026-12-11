//! Regression tests for the R5 review findings (one section per finding),
//! on the deterministic [`FaultStore`] harness of [`crate::r4`]: a
//! `Fault::Queue`d write models a Raft proposal that outlives its cancelled
//! caller and is applied later with `FaultStore::apply_queued`; hooks run a
//! "concurrent pipeline" at an exact point of a request.
//!
//! A Service write commits the Service and every reservation change in ONE
//! conditional `batch_txn`, so the invariant checked throughout is
//! [`assert_consistent`]: the stored reservations are exactly the values
//! held by the stored Services, and no value is held twice.

use rk_apiserver::{ApiPipeline, registry};
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{KvStore, StoreError, TxnOutcome, TxnRequest};
use rk_wire::Method;
use serde_json::{Value, json};

use crate::r4::{
    Fault, FaultStore, PDBS, PODS, SVCS, all_reservations, evict, ip_key, keys_of, lb_local,
    owner_of, pdb, pdb_prefix, poll_once_then_drop, port_key, req, reserved, running_pod, svc,
    svc_prefix,
};

fn port(p: i64) -> String {
    port_key(&json!(p))
}

/// Every distinct reservation key held by the given stored Services.
pub(crate) fn held_by(svcs: &[&Value]) -> Vec<String> {
    let mut v: Vec<String> = svcs.iter().flat_map(|s| keys_of(s)).collect();
    v.sort();
    v.dedup();
    v
}

pub(crate) fn get<S: KvStore>(a: &ApiPipeline<S>, name: &str) -> (u16, Value)
where
    S::Watch: 'static,
{
    req(a, Method::Get, &format!("{SVCS}/{name}"), Value::Null)
}

pub(crate) fn uid(o: &Value) -> String {
    o["metadata"]["uid"].as_str().unwrap().to_owned()
}

/// The stored reservations are exactly the values the stored Services hold,
/// and no value is held by two Services.
pub(crate) fn assert_consistent<S: KvStore>(a: &ApiPipeline<S>)
where
    S::Watch: 'static,
{
    let (c, l) = req(a, Method::Get, SVCS, Value::Null);
    assert_eq!(c, 200, "{l}");
    let items: Vec<&Value> = l["items"].as_array().unwrap().iter().collect();
    let per_svc: usize = items.iter().map(|s| held_by(&[s]).len()).sum();
    let held = held_by(&items);
    assert_eq!(per_svc, held.len(), "a value is held twice: {l}");
    assert_eq!(all_reservations(a), held, "{l}");
}

fn conflict(r: &Result<rk_store_api::Revision, StoreError>) -> bool {
    matches!(r, Err(StoreError::Conflict { .. }))
}

/// Rewrites the stored reservation values of `keys` to `owner`.
pub(crate) fn rewrite<S: KvStore>(a: &ApiPipeline<S>, keys: &[String], owner: &str) {
    for k in keys {
        let r = block_on(a.store().txn(TxnRequest::put(
            k.clone().into_bytes(),
            owner.to_owned().into_bytes(),
        )));
        assert!(matches!(r, Ok(TxnOutcome::Committed { .. })), "{k}");
    }
}

pub(crate) fn node_port(name: &str, p: i64) -> Value {
    let mut s = svc(name, "NodePort");
    s["spec"]["ports"][0]["nodePort"] = json!(p);
    s
}

// ---------------------------------------------------------------------------
// R5.1 a cancelled create whose queued batch applies late never duplicates
// ---------------------------------------------------------------------------

#[test]
fn cancelled_create_with_queued_batch_never_commits_duplicate_values() {
    let store = FaultStore::default();
    let a = ApiPipeline::new(store.clone());
    let b = ApiPipeline::new(store.clone());
    // A's single batch (Service + IP + port) is queued; A is cancelled.
    let mut q_req = node_port("q", 30000);
    q_req["spec"]["clusterIP"] = json!("10.96.0.1");
    store.inject(svc_prefix(), Fault::Queue);
    poll_once_then_drop(&a, Method::Post, SVCS, &q_req);
    assert_eq!(store.queued(), 1);
    assert_eq!(
        all_reservations(&a),
        Vec::<String>::new(),
        "nothing applied"
    );
    // B takes the same values meanwhile.
    let mut b_req = node_port("b", 30000);
    b_req["spec"]["clusterIP"] = json!("10.96.0.1");
    let (c, o) = req(&b, Method::Post, SVCS, b_req);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["clusterIP"], "10.96.0.1", "{o}");
    assert_eq!(o["spec"]["ports"][0]["nodePort"], 30000, "{o}");
    // A's batch applies late: its `Absent` preconditions fail as a whole.
    let late = store.apply_queued();
    assert!(conflict(&late), "{late:?}");
    assert_eq!(get(&a, "q").0, 404);
    assert_eq!(
        owner_of(&a, &ip_key("10.96.0.1")),
        Some(format!("ns/{}", uid(&o)))
    );
    assert_consistent(&a);

    // Without interference the late batch commits Service + values together.
    store.inject(svc_prefix(), Fault::Queue);
    poll_once_then_drop(&a, Method::Post, SVCS, &svc("q", "NodePort"));
    assert!(store.apply_queued().is_ok());
    let (c, q) = get(&a, "q");
    assert_eq!(c, 200, "{q}");
    let q_np = q["spec"]["ports"][0]["nodePort"].as_i64().unwrap();
    assert!(q_np != 30000 && (30086..=32767).contains(&q_np), "{q}");
    assert_consistent(&a);
}

// ---------------------------------------------------------------------------
// R5.2 a cancelled update whose queued batch applies late never duplicates
// ---------------------------------------------------------------------------

#[test]
fn cancelled_update_with_queued_batch_never_steals_a_reused_port() {
    let store = FaultStore::default();
    let a = ApiPipeline::new(store.clone());
    let (c, s) = req(&a, Method::Post, SVCS, node_port("s", 30000));
    assert_eq!(c, 201, "{s}");
    let mut upd = s.clone();
    upd["spec"]["ports"][0]["nodePort"] = json!(30100);
    store.inject(svc_prefix(), Fault::Queue);
    poll_once_then_drop(&a, Method::Put, &format!("{SVCS}/s"), &upd);
    assert!(!reserved(&a, &port(30100)), "nothing applied");
    // No grace period: 30100 is free for another Service right away.
    let (c, t) = req(&a, Method::Post, SVCS, node_port("t", 30100));
    assert_eq!(c, 201, "{t}");
    let late = store.apply_queued();
    assert!(conflict(&late), "{late:?}");
    let (_, s) = get(&a, "s");
    assert_eq!(s["spec"]["ports"][0]["nodePort"], 30000, "{s}");
    assert_eq!(owner_of(&a, &port(30100)), Some(format!("ns/{}", uid(&t))));
    assert_consistent(&a);

    // Without interference the late batch moves the port atomically.
    let mut upd = s;
    upd["spec"]["ports"][0]["nodePort"] = json!(30200);
    store.inject(svc_prefix(), Fault::Queue);
    poll_once_then_drop(&a, Method::Put, &format!("{SVCS}/s"), &upd);
    assert!(store.apply_queued().is_ok());
    let (_, s) = get(&a, "s");
    assert_eq!(s["spec"]["ports"][0]["nodePort"], 30200, "{s}");
    assert!(
        !reserved(&a, &port(30000)),
        "old port released in the same batch"
    );
    assert_consistent(&a);
}

// ---------------------------------------------------------------------------
// R5.3 concurrent pipelines: strict mutual exclusion, nothing orphaned
// ---------------------------------------------------------------------------

#[test]
fn concurrent_pipelines_racing_on_one_value_are_mutually_exclusive() {
    // Explicit NodePort: B reserves it between A's in-use scan and A's
    // commit; A fails with `422` at the field path and leaves nothing.
    let store = FaultStore::default();
    let a = ApiPipeline::new(store.clone());
    let side = ApiPipeline::new(store.inner.clone());
    store.hook(NODE_PORTS.to_owned(), move || {
        let (c, o) = req(&side, Method::Post, SVCS, node_port("b", 30000));
        assert_eq!(c, 201, "{o}");
    });
    let (c, o) = req(&a, Method::Post, SVCS, node_port("a", 30000));
    assert_eq!(store.hooks_left(), 0);
    assert_eq!(c, 422, "{o}");
    assert!(
        o["message"]
            .as_str()
            .unwrap()
            .contains("spec.ports[0].nodePort"),
        "{o}"
    );
    assert_eq!(get(&a, "a").0, 404);
    assert_consistent(&a);

    // Auto-allocated values: force a deterministic upper-band collision using a
    // 17-port NodePort range (offset 16 -> sole upper-band port `30016`): both
    // concurrent creates pick `30016`, `y` wins in the hook, and `x` retries via
    // `Commit::Raced` and falls back to the static band `30000..=30015`.
    let race_alloc = rk_apiserver::alloc::ServiceAllocConfig {
        primary_cidr: rk_apiserver::alloc::IpCidr::default_v4(),
        secondary_cidr: None,
        node_port_range: rk_apiserver::alloc::NodePortRange::new(30000, 30016).unwrap(),
    };
    let race_store = FaultStore::default();
    let ra = ApiPipeline::new(race_store.clone()).with_service_alloc(race_alloc);
    let rside = ApiPipeline::new(race_store.inner.clone()).with_service_alloc(race_alloc);
    race_store.hook(NODE_PORTS.to_owned(), move || {
        let (c, o) = req(&rside, Method::Post, SVCS, svc("y", "NodePort"));
        assert_eq!(c, 201, "{o}");
        assert_eq!(o["spec"]["ports"][0]["nodePort"], 30016, "{o}");
    });
    let (c, x) = req(&ra, Method::Post, SVCS, svc("x", "NodePort"));
    assert_eq!(race_store.hooks_left(), 0);
    assert_eq!(c, 201, "{x}");
    let x_np = x["spec"]["ports"][0]["nodePort"].as_i64().unwrap();
    let (_, y) = get(&ra, "y");
    assert_eq!(y["spec"]["ports"][0]["nodePort"], 30016, "{y}");
    assert!(
        (30000..=30015).contains(&x_np),
        "raced auto-alloc must retry into lower fallback band: {x}"
    );
    assert_ne!(x["spec"]["clusterIP"], y["spec"]["clusterIP"], "{x} vs {y}");
    assert_consistent(&ra);

    // Same Service: B's update commits first; A's (RV-conditional) update
    // fails with `409` and neither A's new port nor the old one leaks.
    // Use distinct static-band ports (`30001` / `30002`, outside dynamic
    // `30086..=32767` and `b`'s `30000`) so random allocations can never collide.
    let (c, x_default) = req(&a, Method::Post, SVCS, svc("x", "NodePort"));
    assert_eq!(c, 201, "{x_default}");
    let x_np = x_default["spec"]["ports"][0]["nodePort"].as_i64().unwrap();
    assert!((30086..=32767).contains(&x_np), "{x_default}");
    let (_, cur) = get(&a, "x");
    let side = ApiPipeline::new(store.inner.clone());
    store.hook(NODE_PORTS.to_owned(), move || {
        let (_, mut o) = get(&side, "x");
        o["spec"]["ports"][0]["nodePort"] = json!(30002);
        let (c, o) = req(&side, Method::Put, &format!("{SVCS}/x"), o);
        assert_eq!(c, 200, "{o}");
    });
    let mut upd = cur;
    upd["spec"]["ports"][0]["nodePort"] = json!(30001);
    let (c, o) = req(&a, Method::Put, &format!("{SVCS}/x"), upd);
    assert_eq!(store.hooks_left(), 0);
    assert_eq!(c, 409, "{o}");
    assert!(!reserved(&a, &port(30001)) && !reserved(&a, &port(x_np)));
    assert!(reserved(&a, &port(30002)));
    assert_consistent(&a);
}

pub(crate) const NODE_PORTS: &str = rk_apiserver::alloc::NODE_PORT_RESERVATIONS;

// ---------------------------------------------------------------------------
// R5.4 a stale delete never deletes a newer update's reservation
// ---------------------------------------------------------------------------

#[test]
fn stale_delete_racing_an_update_never_releases_the_new_values() {
    for precondition in [true, false] {
        let store = FaultStore::default();
        let a = ApiPipeline::new(store.clone());
        let (c, s) = req(&a, Method::Post, SVCS, node_port("s", 30000));
        assert_eq!(c, 201, "{s}");
        // Right after A's delete observed the 30000 reservation, B moves
        // the Service to 30100.
        let side = ApiPipeline::new(store.inner.clone());
        store.hook(port(30000), move || {
            let (_, mut o) = get(&side, "s");
            o["spec"]["ports"][0]["nodePort"] = json!(30100);
            let (c, o) = req(&side, Method::Put, &format!("{SVCS}/s"), o);
            assert_eq!(c, 200, "{o}");
        });
        let body = if precondition {
            json!({"preconditions": {"resourceVersion": s["metadata"]["resourceVersion"]}})
        } else {
            json!({})
        };
        let (c, o) = req(&a, Method::Delete, &format!("{SVCS}/s"), body);
        assert_eq!(store.hooks_left(), 0);
        if precondition {
            // The stale batch fails as a whole: `409`, 30100 stays.
            assert_eq!(c, 409, "{o}");
            let (_, s) = get(&a, "s");
            assert_eq!(s["spec"]["ports"][0]["nodePort"], 30100, "{s}");
            assert!(reserved(&a, &port(30100)));
        } else {
            // Unconditional: retried on the fresh object, everything goes.
            assert_eq!(c, 200, "{o}");
            assert_eq!(get(&a, "s").0, 404);
            assert_eq!(all_reservations(&a), Vec::<String>::new());
        }
        assert_consistent(&a);
    }

    // A cancelled delete whose batch is queued and applies after an update.
    let store = FaultStore::default();
    let a = ApiPipeline::new(store.clone());
    let (c, s) = req(&a, Method::Post, SVCS, node_port("s", 30000));
    assert_eq!(c, 201, "{s}");
    store.inject(svc_prefix(), Fault::Queue);
    poll_once_then_drop(&a, Method::Delete, &format!("{SVCS}/s"), &json!({}));
    let mut upd = s;
    upd["spec"]["ports"][0]["nodePort"] = json!(30200);
    let (c, o) = req(&a, Method::Put, &format!("{SVCS}/s"), upd);
    assert_eq!(c, 200, "{o}");
    let late = store.apply_queued();
    assert!(conflict(&late), "{late:?}");
    assert_eq!(get(&a, "s").0, 200);
    assert!(reserved(&a, &port(30200)));
    assert_consistent(&a);
}

// ---------------------------------------------------------------------------
// R5.5 UncertainWrite / cancellation: all or nothing
// ---------------------------------------------------------------------------

#[test]
fn uncertain_and_cancelled_service_writes_are_all_or_nothing() {
    let store = FaultStore::default();
    let a = ApiPipeline::new(store.clone());
    for fault in [
        Fault::CommitThenUncertain,
        Fault::UncertainNoCommit,
        Fault::Hang,
    ] {
        let name = format!("{fault:?}").to_lowercase();
        let path = format!("{SVCS}/{name}");
        let s = lb_local(&name);
        store.inject(svc_prefix(), fault);
        if fault == Fault::Hang {
            poll_once_then_drop(&a, Method::Post, SVCS, &s);
            assert_consistent(&a);
        } else {
            let (c, body) = req(&a, Method::Post, SVCS, s.clone());
            // F-309: the stored state is checked before the status, so an
            // unexpected answer still shows whether it left the Service and
            // its reservations all or nothing.
            assert_consistent(&a);
            assert_eq!(c, 504, "{fault:?}: {body}");
        }
        // Make sure the Service exists for the update / delete rounds.
        if get(&a, &name).0 == 404 {
            assert_eq!(req(&a, Method::Post, SVCS, s).0, 201, "{fault:?}");
        }
        let (_, mut cur) = get(&a, &name);
        // F-309: a port the Service does not hold already. A random
        // nodePort of 32000 made the update a no-op (200, no store write)
        // and a random healthCheckNodePort of 32000 made it 422 before the
        // store, so the injected fault was never reached (1 run in ~450).
        let held = [
            cur["spec"]["ports"][0]["nodePort"].as_u64(),
            cur["spec"]["healthCheckNodePort"].as_u64(),
        ];
        let port = (32000..=32767_u64)
            .find(|p| !held.contains(&Some(*p)))
            .unwrap_or(32000);
        cur["spec"]["ports"][0]["nodePort"] = json!(port);
        store.inject(svc_prefix(), fault);
        if fault == Fault::Hang {
            poll_once_then_drop(&a, Method::Put, &path, &cur);
            assert_consistent(&a);
        } else {
            let (c, body) = req(&a, Method::Put, &path, cur);
            assert_consistent(&a);
            assert_eq!(c, 504, "{fault:?}: {body}");
        }
        store.inject(svc_prefix(), fault);
        if fault == Fault::Hang {
            poll_once_then_drop(&a, Method::Delete, &path, &json!({}));
            assert_consistent(&a);
        } else {
            let (c, body) = req(&a, Method::Delete, &path, Value::Null);
            assert_consistent(&a);
            assert_eq!(c, 504, "{fault:?}: {body}");
        }
        // Clean up for the next round.
        let _ = req(&a, Method::Delete, &path, Value::Null);
        assert_consistent(&a);
    }
}

// ---------------------------------------------------------------------------
// R5.6 legacy (R3 `<ns>/<name>`, R4 `<ns>/<uid>`, R5 `v2:`) reservations are
// released atomically
// ---------------------------------------------------------------------------

#[test]
fn legacy_owned_reservations_are_released_on_update_and_delete() {
    for legacy in ["name", "uid", "v2"] {
        let a = ApiPipeline::new(MvccCacher::new());
        let (c, mut o) = req(&a, Method::Post, SVCS, lb_local("old"));
        assert_eq!(c, 201, "{o}");
        let keys = keys_of(&o);
        assert_eq!(keys.len(), 3, "{o}");
        let token = match legacy {
            "name" => "ns/old".to_owned(),
            "uid" => format!("ns/{}", uid(&o)),
            _ => format!("v2:ns/{}|00000000000000ab|1700000000", uid(&o)),
        };
        rewrite(&a, &keys, &token);
        // An update that drops the traffic NodePort releases its legacy
        // reservation and reserves the new one, in one batch.
        let before = o["spec"]["ports"][0]["nodePort"].clone();
        o["spec"]["ports"][0]["nodePort"] = json!(30200);
        let (c, o) = req(&a, Method::Put, &format!("{SVCS}/old"), o);
        assert_eq!(c, 200, "{legacy}: {o}");
        assert!(!reserved(&a, &port_key(&before)), "{legacy}");
        assert_eq!(owner_of(&a, &port(30200)), Some(format!("ns/{}", uid(&o))));
        assert_eq!(all_reservations(&a), held_by(&[&o]), "{legacy}");
        // The delete releases every remaining value, legacy or current.
        let (c, o) = req(&a, Method::Delete, &format!("{SVCS}/old"), Value::Null);
        assert_eq!(c, 200, "{legacy}: {o}");
        assert_eq!(all_reservations(&a), Vec::<String>::new(), "{legacy}");
    }
}

// ---------------------------------------------------------------------------
// R5.7 an unconditional update racing delete + re-create uses the new uid
// ---------------------------------------------------------------------------

#[test]
fn unconditional_update_racing_recreate_reserves_under_the_new_uid() {
    let store = FaultStore::default();
    let a = ApiPipeline::new(store.clone());
    let s = node_port("s", 30000);
    let (c, first) = req(&a, Method::Post, SVCS, s.clone());
    assert_eq!(c, 201, "{first}");
    let old_uid = uid(&first);
    // While the PUT allocates, `s` is deleted and re-created (new UID).
    let side = ApiPipeline::new(store.inner.clone());
    store.hook(svc_prefix(), move || {
        let (c, o) = req(&side, Method::Delete, &format!("{SVCS}/s"), Value::Null);
        assert_eq!(c, 200, "{o}");
        let (c, o) = req(&side, Method::Post, SVCS, s);
        assert_eq!(c, 201, "{o}");
    });
    let mut put = first.clone();
    let meta = put["metadata"].as_object_mut().unwrap();
    meta.remove("resourceVersion");
    meta.remove("uid");
    let spec = put["spec"].as_object_mut().unwrap();
    spec.remove("clusterIP");
    spec.remove("clusterIPs");
    put["spec"]["ports"][0]["nodePort"] = json!(30100);
    let (c, o) = req(&a, Method::Put, &format!("{SVCS}/s"), put);
    assert_eq!(store.hooks_left(), 0);
    assert_eq!(c, 200, "{o}");
    let new_uid = uid(&o);
    assert_ne!(new_uid, old_uid, "{o}");
    assert_eq!(o["spec"]["ports"][0]["nodePort"], 30100, "{o}");
    assert_eq!(owner_of(&a, &port(30100)), Some(format!("ns/{new_uid}")));
    assert_eq!(all_reservations(&a), held_by(&[&o]));
    let (c, o) = req(&a, Method::Delete, &format!("{SVCS}/s"), Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_eq!(all_reservations(&a), Vec::<String>::new());
}

// ---------------------------------------------------------------------------
// R5.8 an eviction retry re-checks a re-created or reset budget (and a
// dry-run retry never reuses its simulated charge)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum Reset {
    /// Deleted and re-created under the same name.
    Recreate(i32),
    /// The PDB controller dropped the pod from `disruptedPods` and the
    /// budget has no room left.
    ClearDisrupted,
}

fn evict_with_budget_reset(
    reset: Reset,
    dry_run: bool,
) -> (u16, Value, FaultStore, ApiPipeline<FaultStore>) {
    let store = FaultStore::default();
    let a = ApiPipeline::new(store.clone());
    running_pod(&a, "p", "a");
    pdb(&a, "pa", "a", 5);
    // Attempt 0: right after the PDB selection the pod changes (so the
    // pinned delete conflicts after `pa` was charged) ...
    let side = ApiPipeline::new(store.inner.clone());
    store.hook(pdb_prefix(), move || {
        let (c, o) = req(
            &side,
            Method::Patch,
            &format!("{PODS}/p"),
            json!({"metadata": {"annotations": {"bump": "1"}}}),
        );
        assert_eq!(c, 200, "{o}");
    });
    // ... and when the delete re-reads the pod, `pa` is reset.
    let side = ApiPipeline::new(store.inner.clone());
    store.hook(registry::PODS.key("ns", "p"), move || match reset {
        Reset::Recreate(allowed) => {
            let (c, o) = req(&side, Method::Delete, &format!("{PDBS}/pa"), Value::Null);
            assert_eq!(c, 200, "{o}");
            pdb(&side, "pa", "a", allowed);
        }
        Reset::ClearDisrupted => {
            let (_, mut o) = req(&side, Method::Get, &format!("{PDBS}/pa"), Value::Null);
            // A dry run never mutates the budget.
            let want = if dry_run { 5 } else { 4 };
            assert_eq!(o["status"]["disruptionsAllowed"], want, "{o}");
            assert_eq!(
                o["status"]["disruptedPods"]["p"].is_string(),
                !dry_run,
                "{o}"
            );
            o["status"]["disruptedPods"] = json!({});
            o["status"]["disruptionsAllowed"] = json!(0);
            let (c, o) = req(&side, Method::Put, &format!("{PDBS}/pa/status"), o);
            assert_eq!(c, 200, "{o}");
        }
    });
    let (c, o) = if dry_run {
        let ev = json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": "p"}});
        req(
            &a,
            Method::Post,
            &format!("{PODS}/p/eviction?dryRun=All"),
            ev,
        )
    } else {
        evict(&a, "p")
    };
    assert_eq!(store.hooks_left(), 0, "{reset:?}");
    (c, o, store, a)
}

#[test]
fn eviction_retry_rechecks_a_recreated_or_reset_budget() {
    for (reset, dry_run) in [
        (Reset::Recreate(0), false),
        (Reset::ClearDisrupted, false),
        (Reset::Recreate(0), true),
        (Reset::ClearDisrupted, true),
    ] {
        let (c, o, _store, a) = evict_with_budget_reset(reset, dry_run);
        assert_eq!(c, 429, "{reset:?} dry_run={dry_run}: {o}");
        let (_, p) = req(&a, Method::Get, &format!("{PODS}/p"), Value::Null);
        assert!(
            p["metadata"]["deletionTimestamp"].is_null(),
            "{reset:?}: the pod must survive: {p}"
        );
    }
    // A re-created budget with room is charged afresh.
    let (c, o, _store, a) = evict_with_budget_reset(Reset::Recreate(1), false);
    assert_eq!(c, 201, "{o}");
    let (_, b) = req(&a, Method::Get, &format!("{PDBS}/pa"), Value::Null);
    assert_eq!(b["status"]["disruptionsAllowed"], 0, "{b}");
    assert!(b["status"]["disruptedPods"]["p"].is_string(), "{b}");
}

// ---------------------------------------------------------------------------
// R5.9 NodePorts: explicit ports with allocateLoadBalancerNodePorts=false,
// and TCP + UDP sharing one NodePort
// ---------------------------------------------------------------------------

#[test]
fn lb_without_node_port_allocation_keeps_explicit_and_health_check_ports_apart() {
    let a = ApiPipeline::new(MvccCacher::new());
    let mut s = lb_local("lb");
    s["spec"]["allocateLoadBalancerNodePorts"] = json!(false);
    s["spec"]["ports"][0]["nodePort"] = json!(30000);
    let (c, o) = req(&a, Method::Post, SVCS, s);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["ports"][0]["nodePort"], 30000, "{o}");
    let hc = o["spec"]["healthCheckNodePort"].as_i64().unwrap();
    assert!(hc > 0 && hc != 30000, "{o}");
    assert!(reserved(&a, &port(30000)) && reserved(&a, &port(hc)));
    // Neither port can be handed out again.
    for p in [30000, hc] {
        let (c, o) = req(&a, Method::Post, SVCS, node_port("t", p));
        assert_eq!(c, 422, "{p}: {o}");
    }
    let (c, o) = req(&a, Method::Delete, &format!("{SVCS}/lb"), Value::Null);
    assert_eq!(c, 200, "{o}");
    assert_eq!(all_reservations(&a), Vec::<String>::new());
}

pub(crate) fn dns(name: &str, ty: &str, tcp: i64, udp: i64) -> Value {
    json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": name},
           "spec": {"type": ty, "selector": {"app": "dns"}, "ports": [
               {"name": "dns-tcp", "protocol": "TCP", "port": 53, "nodePort": tcp},
               {"name": "dns-udp", "protocol": "UDP", "port": 53, "nodePort": udp}]}})
}

#[test]
fn tcp_and_udp_ports_share_one_node_port() {
    let a = ApiPipeline::new(MvccCacher::new());
    let mut s = dns("dns", "LoadBalancer", 30053, 30053);
    s["spec"]["allocateLoadBalancerNodePorts"] = json!(false);
    s["spec"]["externalTrafficPolicy"] = json!("Local");
    let (c, o) = req(&a, Method::Post, SVCS, s);
    assert_eq!(c, 201, "{o}");
    assert_eq!(o["spec"]["ports"][0]["nodePort"], 30053, "{o}");
    assert_eq!(o["spec"]["ports"][1]["nodePort"], 30053, "{o}");
    let hc = o["spec"]["healthCheckNodePort"].as_i64().unwrap();
    assert!(hc > 0 && hc != 30053, "{o}");
    // Reserved once (plus the clusterIP and the health check port).
    let ports: Vec<String> = all_reservations(&a)
        .into_iter()
        .filter(|k| k.starts_with(NODE_PORTS))
        .collect();
    let mut want = vec![port(30053), port(hc)];
    want.sort();
    assert_eq!(ports, want);
    assert_consistent(&a);
    // A same-protocol duplicate is still rejected.
    let mut dup = dns("dup", "NodePort", 30060, 30060);
    dup["spec"]["ports"][1]["protocol"] = json!("TCP");
    dup["spec"]["ports"][1]["port"] = json!(54);
    let (c, o) = req(&a, Method::Post, SVCS, dup);
    assert_eq!(c, 422, "{o}");
    assert!(!reserved(&a, &port(30060)));
    // Automatic NodePorts of TCP + UDP on one port number are shared too.
    let (c, o) = req(&a, Method::Post, SVCS, dns("auto", "NodePort", 0, 0));
    assert_eq!(c, 201, "{o}");
    let np = &o["spec"]["ports"][0]["nodePort"];
    assert!(np.as_i64().unwrap() > 0, "{o}");
    assert_eq!(&o["spec"]["ports"][1]["nodePort"], np, "{o}");
    assert_consistent(&a);
    for n in ["dns", "auto"] {
        let (c, o) = req(&a, Method::Delete, &format!("{SVCS}/{n}"), Value::Null);
        assert_eq!(c, 200, "{o}");
    }
    assert_eq!(all_reservations(&a), Vec::<String>::new());
}
