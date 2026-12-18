//! Regression tests for the R6 review findings (one section per finding;
//! the `EtcdRevisions::batch_txn` revision translation is unit-tested in
//! `rk-etcd-shim/src/revision.rs`), on the deterministic [`FaultStore`]
//! harness of [`crate::r4`] and the consistency checks of [`crate::r5`].

use rk_apiserver::{ApiPipeline, registry};
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::r4::{
    FaultStore, PDBS, PODS, SVCS, all_reservations, ip_key, keys_of, lb_local, owner_of, pdb,
    pdb_prefix, port_key, req, reserved, running_pod, svc, svc_prefix,
};
use crate::r5::{NODE_PORTS, assert_consistent, dns, get, held_by, node_port, rewrite, uid};

fn port(p: i64) -> String {
    port_key(&json!(p))
}

fn message(o: &Value) -> &str {
    o["message"].as_str().unwrap_or_default()
}

// ---------------------------------------------------------------------------
// R6.1 a CREATE never adopts a legacy R3 `<ns>/<name>` reservation
// ---------------------------------------------------------------------------

#[test]
fn create_never_adopts_a_legacy_same_name_reservation() {
    for explicit in [false, true] {
        let store = FaultStore::default();
        let a = ApiPipeline::new(store.clone());
        let mut old_req = node_port("s", 30000);
        old_req["spec"]["clusterIP"] = json!("10.96.0.1");
        let (c, old) = req(&a, Method::Post, SVCS, old_req);
        assert_eq!(c, 201, "{old}");
        assert_eq!(old["spec"]["clusterIP"], "10.96.0.1", "{old}");
        // Pre-R6 (R3) storage: the reservations are owned by `<ns>/<name>`.
        rewrite(&a, &keys_of(&old), "ns/s");
        // Right after A's reservation scan for its CREATE of `s`, the old
        // `s` is deleted (releasing its legacy reservations) and `t` claims
        // the very same ClusterIP and NodePort.
        let side = ApiPipeline::new(store.inner.clone());
        store.hook(NODE_PORTS.to_owned(), move || {
            let (c, o) = req(&side, Method::Delete, &format!("{SVCS}/s"), Value::Null);
            assert_eq!(c, 200, "{o}");
            let mut t_req = node_port("t", 30000);
            t_req["spec"]["clusterIP"] = json!("10.96.0.1");
            let (c, o) = req(&side, Method::Post, SVCS, t_req);
            assert_eq!(c, 201, "{o}");
            assert_eq!(o["spec"]["clusterIP"], "10.96.0.1", "{o}");
        });
        let body = if explicit {
            node_port("s", 30000)
        } else {
            svc("s", "NodePort")
        };
        let (c, o) = req(&a, Method::Post, SVCS, body);
        assert_eq!(store.hooks_left(), 0);
        if explicit {
            assert_eq!(c, 422, "{o}");
            assert!(message(&o).contains("spec.ports[0].nodePort"), "{o}");
            assert_eq!(get(&a, "s").0, 404);
        } else {
            assert_eq!(c, 201, "{o}");
            assert_ne!(o["spec"]["clusterIP"], "10.96.0.1", "{o}");
            assert_ne!(o["spec"]["ports"][0]["nodePort"], 30000, "{o}");
        }
        // `t` keeps both values; nothing is held twice.
        let (_, t) = get(&a, "t");
        let owner = Some(format!("ns/{}", uid(&t)));
        assert_eq!(owner_of(&a, &port(30000)), owner, "explicit={explicit}");
        assert_eq!(owner_of(&a, &ip_key("10.96.0.1")), owner);
        assert_consistent(&a);
    }
}

// ---------------------------------------------------------------------------
// R6.3 one-time reclaim of pre-R6 orphan reservations
// ---------------------------------------------------------------------------

#[test]
fn reclaim_frees_pre_r6_orphans_and_keeps_live_reservations() {
    let a = ApiPipeline::new(MvccCacher::new());
    let (c, live) = req(&a, Method::Post, SVCS, lb_local("live"));
    assert_eq!(c, 201, "{live}");
    assert_eq!(keys_of(&live).len(), 3, "{live}");
    // A live value under a legacy R3 owner token is still held.
    let legacy = port_key(&live["spec"]["ports"][0]["nodePort"]);
    rewrite(&a, core::slice::from_ref(&legacy), "ns/live");
    // A pre-R6 process crashed after reserving a ClusterIP + NodePort and
    // before writing its Service; an R5 claim leaked one more NodePort.
    // Stay in the static-reserved NodePort band (30000..=30085), matching
    // 10.96.0.50 in the static IP band, so `rewrite` cannot overwrite `live`'s
    // dynamically allocated ports (30086..=32767).
    rewrite(&a, &[ip_key("10.96.0.50"), port(30050)], "ns/ghost");
    rewrite(&a, &[port(30051)], "v2:ns/gone|00000000000000ab|1700000000");
    assert_eq!(
        block_on(a.reclaim_legacy_orphan_service_reservations()).unwrap(),
        3
    );
    assert_eq!(all_reservations(&a), held_by(&[&live]));
    assert_eq!(owner_of(&a, &legacy), Some("ns/live".to_owned()));
    assert_consistent(&a);
    // Idempotent, and the freed values are allocatable again.
    assert_eq!(
        block_on(a.reclaim_legacy_orphan_service_reservations()).unwrap(),
        0
    );
    let (c, o) = req(&a, Method::Post, SVCS, node_port("n", 30050));
    assert_eq!(c, 201, "{o}");
    assert_consistent(&a);
}

#[test]
fn reclaim_is_race_free_against_concurrent_r6_writes() {
    let store = FaultStore::default();
    let a = ApiPipeline::new(store.clone());
    let (c, live) = req(&a, Method::Post, SVCS, lb_local("live"));
    assert_eq!(c, 201, "{live}");
    // Keep the orphan port in the static-reserved band (30000..=30085) so it
    // cannot collide with `live`'s dynamically allocated ports (30086..=32767).
    rewrite(&a, &[ip_key("10.96.0.50"), port(30050)], "ns/ghost");
    // Right after the reservations were read at `r1`: `live` is deleted
    // (its values released in the same batch, so the reclaim's `Exact`
    // deletes conflict) and `late` reserves new values (after `r1`).
    let side = ApiPipeline::new(store.inner.clone());
    store.hook(NODE_PORTS.to_owned(), move || {
        let (c, o) = req(&side, Method::Delete, &format!("{SVCS}/live"), Value::Null);
        assert_eq!(c, 200, "{o}");
        let (c, o) = req(&side, Method::Post, SVCS, lb_local("late"));
        assert_eq!(c, 201, "{o}");
    });
    assert_eq!(
        block_on(a.reclaim_legacy_orphan_service_reservations()).unwrap(),
        2
    );
    assert_eq!(store.hooks_left(), 0);
    let (c, late) = get(&a, "late");
    assert_eq!(c, 200, "{late}");
    assert_eq!(all_reservations(&a), held_by(&[&late]));
    assert_consistent(&a);
}

// ---------------------------------------------------------------------------
// R6.4 an UPDATE racing a re-create onto the requested port: 409 / retry
// ---------------------------------------------------------------------------

#[test]
fn update_racing_recreate_onto_the_requested_port() {
    for versioned in [true, false] {
        let store = FaultStore::default();
        let a = ApiPipeline::new(store.clone());
        let (c, first) = req(&a, Method::Post, SVCS, node_port("s", 30000));
        assert_eq!(c, 201, "{first}");
        // While the PUT allocates, `s` is deleted and re-created on the
        // NodePort the PUT requests (new UID).
        let side = ApiPipeline::new(store.inner.clone());
        store.hook(svc_prefix(), move || {
            let (c, o) = req(&side, Method::Delete, &format!("{SVCS}/s"), Value::Null);
            assert_eq!(c, 200, "{o}");
            let (c, o) = req(&side, Method::Post, SVCS, node_port("s", 30100));
            assert_eq!(c, 201, "{o}");
        });
        let mut put = first.clone();
        if !versioned {
            let meta = put["metadata"].as_object_mut().unwrap();
            meta.remove("resourceVersion");
            meta.remove("uid");
            let spec = put["spec"].as_object_mut().unwrap();
            spec.remove("clusterIP");
            spec.remove("clusterIPs");
        }
        put["spec"]["ports"][0]["nodePort"] = json!(30100);
        let (c, o) = req(&a, Method::Put, &format!("{SVCS}/s"), put);
        assert_eq!(store.hooks_left(), 0);
        let (_, cur) = get(&a, "s");
        assert_ne!(uid(&cur), uid(&first), "{cur}");
        if versioned {
            assert_eq!(c, 409, "{o}");
        } else {
            // Retried against the replacement, which already owns 30100.
            assert_eq!(c, 200, "{o}");
            assert_eq!(uid(&o), uid(&cur), "{o}");
            assert_eq!(o["spec"]["ports"][0]["nodePort"], 30100, "{o}");
        }
        assert_eq!(
            owner_of(&a, &port(30100)),
            Some(format!("ns/{}", uid(&cur)))
        );
        assert!(!reserved(&a, &port(30000)));
        assert_consistent(&a);
    }
}

// ---------------------------------------------------------------------------
// R6.5 a dry-run eviction never records a (simulated) PDB charge
// ---------------------------------------------------------------------------

#[test]
fn dry_run_eviction_retry_never_reuses_a_simulated_charge() {
    let store = FaultStore::default();
    let a = ApiPipeline::new(store.clone());
    running_pod(&a, "p", "a");
    pdb(&a, "pa", "a", 1);
    // Attempt 0: right after the PDB selection the pod changes, so the
    // pinned (dry-run) delete conflicts after the simulated charge ...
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
    // ... and meanwhile a concurrent real eviction charged `pa`: it records
    // `p` in `disruptedPods` and consumes the last allowance.
    let side = ApiPipeline::new(store.inner.clone());
    store.hook(registry::PODS.key("ns", "p"), move || {
        let (_, mut o) = req(&side, Method::Get, &format!("{PDBS}/pa"), Value::Null);
        assert_eq!(o["status"]["disruptionsAllowed"], 1, "dry run: {o}");
        o["status"]["disruptedPods"] = json!({"p": "2026-12-04T00:00:00Z"});
        o["status"]["disruptionsAllowed"] = json!(0);
        let (c, o) = req(&side, Method::Put, &format!("{PDBS}/pa/status"), o);
        assert_eq!(c, 200, "{o}");
    });
    let ev = json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": "p"}});
    let (c, o) = req(
        &a,
        Method::Post,
        &format!("{PODS}/p/eviction?dryRun=All"),
        ev,
    );
    assert_eq!(store.hooks_left(), 0);
    assert_eq!(c, 429, "{o}");
    let (_, p) = req(&a, Method::Get, &format!("{PODS}/p"), Value::Null);
    assert!(p["metadata"]["deletionTimestamp"].is_null(), "{p}");
}

// ---------------------------------------------------------------------------
// R6.6 automatic NodePort sharing never duplicates `(protocol, nodePort)`
// ---------------------------------------------------------------------------

fn dns_ports(udp53: Option<i64>) -> Value {
    let mut ports = vec![
        json!({"name": "dns-tcp", "protocol": "TCP", "port": 53, "nodePort": 30053}),
        json!({"name": "alt-udp", "protocol": "UDP", "port": 54, "nodePort": 30053}),
    ];
    if let Some(np) = udp53 {
        ports.push(json!({"name": "dns-udp", "protocol": "UDP", "port": 53, "nodePort": np}));
    }
    json!(ports)
}

#[test]
fn auto_node_port_sharing_never_duplicates_a_protocol_node_port() {
    let a = ApiPipeline::new(MvccCacher::new());
    let mut s = dns("dns", "NodePort", 30053, 30053);
    s["spec"]["ports"] = dns_ports(None);
    let (c, mut o) = req(&a, Method::Post, SVCS, s);
    assert_eq!(c, 201, "{o}");
    // Adding UDP/53 without a nodePort: TCP/53's 30053 is already taken
    // for UDP (by UDP/54), so UDP/53 gets a distinct free NodePort.
    o["spec"]["ports"] = dns_ports(Some(0));
    let (c, o) = req(&a, Method::Put, &format!("{SVCS}/dns"), o);
    assert_eq!(c, 200, "{o}");
    assert_eq!(o["spec"]["ports"][0]["nodePort"], 30053, "{o}");
    assert_eq!(o["spec"]["ports"][1]["nodePort"], 30053, "{o}");
    let p2 = o["spec"]["ports"][2]["nodePort"].as_i64().unwrap();
    assert!(p2 != 30053 && (30086..=32767).contains(&p2), "{o}");
    assert!(reserved(&a, &port(p2)));
    assert_consistent(&a);
    // Same on create.
    let mut s = dns("dns2", "NodePort", 0, 0);
    s["spec"]["ports"] = dns_ports(Some(0));
    s["spec"]["ports"][0]["nodePort"] = json!(30054);
    s["spec"]["ports"][1]["nodePort"] = json!(30054);
    let (c, o) = req(&a, Method::Post, SVCS, s);
    assert_eq!(c, 201, "{o}");
    let p2b = o["spec"]["ports"][2]["nodePort"].as_i64().unwrap();
    assert!(
        p2b != 30054 && p2b != p2 && (30086..=32767).contains(&p2b),
        "{o}"
    );
    assert_consistent(&a);
}

// ---------------------------------------------------------------------------
// R6.7 a lost shared explicit NodePort reports the client's field path
// ---------------------------------------------------------------------------

#[test]
fn lost_shared_explicit_node_port_reports_the_client_field() {
    let store = FaultStore::default();
    let a = ApiPipeline::new(store.clone());
    // Another Service wins 30053 between A's reservation scan and commit.
    let side = ApiPipeline::new(store.inner.clone());
    store.hook(NODE_PORTS.to_owned(), move || {
        let (c, o) = req(&side, Method::Post, SVCS, node_port("b", 30053));
        assert_eq!(c, 201, "{o}");
    });
    // ports[0] TCP/53 (automatic, shares 30053), ports[1] UDP/53 (30053).
    let (c, o) = req(&a, Method::Post, SVCS, dns("dns", "NodePort", 0, 30053));
    assert_eq!(store.hooks_left(), 0);
    assert_eq!(c, 422, "{o}");
    assert!(message(&o).contains("spec.ports[1].nodePort"), "{o}");
    assert!(!message(&o).contains("spec.ports[0]"), "{o}");
    assert_eq!(get(&a, "dns").0, 404);
    assert_consistent(&a);
}
