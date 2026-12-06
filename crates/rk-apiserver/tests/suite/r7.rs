//! Regression tests for the R7 review findings (one section per finding),
//! on the deterministic [`FaultStore`] harness of [`crate::r4`] and the
//! consistency checks of [`crate::r5`].

use rk_apiserver::{ApiPipeline, registry};
use rk_dst::block_on;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::r4::{FaultStore, SVCS, ip_key, owner_of, port_key, req, reserved, svc};
use crate::r5::{NODE_PORTS, assert_consistent, get, node_port, rewrite, uid};

fn port(p: i64) -> String {
    port_key(&json!(p))
}

fn message(o: &Value) -> &str {
    o["message"].as_str().unwrap_or_default()
}

// ---------------------------------------------------------------------------
// R7.1 an UPDATE onto a same-owner orphan reservation is preconditioned
// ---------------------------------------------------------------------------

#[test]
fn update_onto_same_owner_orphan_never_commits_a_duplicate() {
    for (legacy, race) in [(true, true), (false, true), (true, false)] {
        let store = FaultStore::default();
        let a = ApiPipeline::new(store.clone());
        let (c, s) = req(&a, Method::Post, SVCS, node_port("s", 30000));
        assert_eq!(c, 201, "{s}");
        // A pre-R6 orphan reservation of 30100 under `s`'s own owner token
        // (legacy R3 `<ns>/<name>`, or `<ns>/<uid>`); no Service holds it.
        let owner = if legacy {
            "ns/s".to_owned()
        } else {
            format!("ns/{}", uid(&s))
        };
        rewrite(&a, &[port(30100)], &owner);
        if race {
            // Right after the PUT's reservation scan: the one-time reclaim
            // deletes the orphan and Service `t` claims 30100.
            let side = ApiPipeline::new(store.inner.clone());
            store.hook(NODE_PORTS.to_owned(), move || {
                let n = block_on(side.reclaim_legacy_orphan_service_reservations()).unwrap();
                assert_eq!(n, 1);
                let (c, o) = req(&side, Method::Post, SVCS, node_port("t", 30100));
                assert_eq!(c, 201, "{o}");
            });
        }
        let mut put = s.clone();
        put["spec"]["ports"][0]["nodePort"] = json!(30100);
        let (c, o) = req(&a, Method::Put, &format!("{SVCS}/s"), put);
        assert_eq!(store.hooks_left(), 0);
        let (_, cur) = get(&a, "s");
        if race {
            assert_eq!(c, 422, "legacy={legacy}: {o}");
            assert!(message(&o).contains("spec.ports[0].nodePort"), "{o}");
            assert_eq!(cur["spec"]["ports"][0]["nodePort"], 30000, "{cur}");
            let (_, t) = get(&a, "t");
            assert_eq!(owner_of(&a, &port(30100)), Some(format!("ns/{}", uid(&t))));
            assert!(reserved(&a, &port(30000)));
        } else {
            // Uncontended: the orphan is adopted under the uid token.
            assert_eq!(c, 200, "{o}");
            assert_eq!(o["spec"]["ports"][0]["nodePort"], 30100, "{o}");
            assert_eq!(owner_of(&a, &port(30100)), Some(format!("ns/{}", uid(&s))));
            assert!(!reserved(&a, &port(30000)));
        }
        assert_consistent(&a);
    }
}

// ---------------------------------------------------------------------------
// R7.2 conflict diagnosis reads the Service and reservations at one revision
// ---------------------------------------------------------------------------

#[test]
fn diagnosis_never_reports_422_for_a_recreated_service() {
    for versioned in [true, false] {
        let store = FaultStore::default();
        let a = ApiPipeline::new(store.clone());
        let (c, first) = req(&a, Method::Post, SVCS, node_port("s", 30000));
        assert_eq!(c, 201, "{first}");
        // Fill the upper dynamic NodePort band except 30086 so ports[2]'s
        // auto-allocation deterministically picks 30086 and collides with `x`.
        let pad_keys: Vec<String> = (30087..=32767).filter(|&p| p != 30100).map(port).collect();
        rewrite(&a, &pad_keys, "ns/pad");
        // Right after the PUT's reservation scan, `x` takes the NodePort
        // the PUT auto-allocates for ports[2] (30086): the batch conflicts.
        let side = ApiPipeline::new(store.inner.clone());
        store.hook(NODE_PORTS.to_owned(), move || {
            let (c, o) = req(&side, Method::Post, SVCS, node_port("x", 30086));
            assert_eq!(c, 201, "{o}");
        });
        // Right after diagnosis re-reads the (unchanged) Service, `s` is
        // deleted and re-created on the explicitly requested 30100.
        let side = ApiPipeline::new(store.inner.clone());
        let inner_cleanup = store.inner.clone();
        store.hook(registry::SERVICES.key("ns", "s"), move || {
            let (c, o) = req(&side, Method::Delete, &format!("{SVCS}/s"), Value::Null);
            assert_eq!(c, 200, "{o}");
            let (c, o) = req(&side, Method::Post, SVCS, node_port("s", 30100));
            assert_eq!(c, 201, "{o}");
            for k in &pad_keys {
                let _ = block_on(rk_store_api::KvStore::txn(
                    &inner_cleanup,
                    rk_store_api::TxnRequest::delete(k.as_bytes().to_vec(), None),
                ))
                .unwrap();
            }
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
        put["spec"]["ports"] = json!([
            {"name": "a", "port": 80, "nodePort": 30000},
            {"name": "b", "port": 81, "nodePort": 30100},
            {"name": "c", "port": 82},
        ]);
        let (c, o) = req(&a, Method::Put, &format!("{SVCS}/s"), put);
        assert_eq!(store.hooks_left(), 0);
        let (_, cur) = get(&a, "s");
        assert_ne!(uid(&cur), uid(&first), "{cur}");
        if versioned {
            assert_eq!(c, 409, "{o}");
            assert_eq!(cur["spec"]["ports"][0]["nodePort"], 30100, "{cur}");
        } else {
            // Retried against the replacement, which already owns 30100.
            assert_eq!(c, 200, "{o}");
            assert_eq!(uid(&o), uid(&cur), "{o}");
            assert_eq!(o["spec"]["ports"][1]["nodePort"], 30100, "{o}");
            assert_ne!(o["spec"]["ports"][2]["nodePort"], 30086, "{o}");
        }
        assert_eq!(
            owner_of(&a, &port(30100)),
            Some(format!("ns/{}", uid(&cur)))
        );
        assert_consistent(&a);
    }
}

// ---------------------------------------------------------------------------
// R7.3 a lost explicit ClusterIP reports the field the client supplied
// ---------------------------------------------------------------------------

#[test]
fn lost_cluster_ip_reports_the_field_the_client_supplied() {
    for (field, want) in [
        ("clusterIP", "spec.clusterIP:"),
        ("clusterIPs", "spec.clusterIPs[0]"),
    ] {
        let store = FaultStore::default();
        let a = ApiPipeline::new(store.clone());
        // Another Service wins 10.96.0.42 between the reservation scan and
        // the commit.
        let side = ApiPipeline::new(store.inner.clone());
        store.hook(NODE_PORTS.to_owned(), move || {
            let mut b = svc("b", "ClusterIP");
            b["spec"]["clusterIP"] = json!("10.96.0.42");
            let (c, o) = req(&side, Method::Post, SVCS, b);
            assert_eq!(c, 201, "{o}");
        });
        // An old client sets only the scalar; a current one sets both (a
        // plural-only request is invalid upstream: `normalizeClusterIPs`
        // never derives `clusterIP` from `clusterIPs`).
        let mut s = svc("s", "ClusterIP");
        s["spec"]["clusterIP"] = json!("10.96.0.42");
        if field == "clusterIPs" {
            s["spec"]["clusterIPs"] = json!(["10.96.0.42"]);
        }
        let (c, o) = req(&a, Method::Post, SVCS, s);
        assert_eq!(store.hooks_left(), 0);
        assert_eq!(c, 422, "{o}");
        assert!(message(&o).contains(want), "{field}: {o}");
        if field == "clusterIP" {
            assert!(!message(&o).contains("clusterIPs"), "{o}");
        }
        assert_eq!(get(&a, "s").0, 404);
        let (_, b) = get(&a, "b");
        assert_eq!(
            owner_of(&a, &ip_key("10.96.0.42")),
            Some(format!("ns/{}", uid(&b)))
        );
        assert_consistent(&a);
    }
}
