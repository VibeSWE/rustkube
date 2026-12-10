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

// ---------------------------------------------------------------------------
// DRA R3: ResourceClaim validation (P1-6) & full resource.k8s.io/v1 (P1-7)
// ---------------------------------------------------------------------------

#[test]
fn dra_r3_resource_claim_validators_and_all_four_kinds() {
    let a = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new()).with_dynamic_resources();

    // P1-7: Discovery exposes all 4 DRA kinds under resource.k8s.io/v1.
    let (c, disc) = req(&a, Method::Get, "/apis/resource.k8s.io/v1", json!(null));
    assert_eq!(c, 200, "{disc}");
    let names: Vec<&str> = disc["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["name"].as_str())
        .collect();
    for expected in [
        "deviceclasses",
        "resourceclaims",
        "resourceclaims/status",
        "resourceclaimtemplates",
        "resourceslices",
    ] {
        assert!(names.contains(&expected), "missing {expected} in {names:?}");
    }

    // Create DeviceClass, ResourceSlice, and ResourceClaimTemplate cleanly (no 404).
    let (c, ns) = req(
        &a,
        Method::Post,
        "/api/v1/namespaces",
        json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "dra-ns"}}),
    );
    assert_eq!(c, 201, "{ns}");

    let (c, dc) = req(
        &a,
        Method::Post,
        "/apis/resource.k8s.io/v1/deviceclasses",
        json!({
            "apiVersion": "resource.k8s.io/v1",
            "kind": "DeviceClass",
            "metadata": {"name": "gpu"}
        }),
    );
    assert_eq!(c, 201, "{dc}");

    let (c, rs) = req(
        &a,
        Method::Post,
        "/apis/resource.k8s.io/v1/resourceslices",
        json!({
            "apiVersion": "resource.k8s.io/v1",
            "kind": "ResourceSlice",
            "metadata": {"name": "slice-n1"},
            "spec": {
                "driver": "gpu.example.com",
                "pool": {"name": "n1", "generation": 1, "resourceSliceCount": 1},
                "nodeName": "n1",
                "devices": [{"name": "g0"}]
            }
        }),
    );
    assert_eq!(c, 201, "{rs}");

    let (c, rct) = req(
        &a,
        Method::Post,
        "/apis/resource.k8s.io/v1/namespaces/dra-ns/resourceclaimtemplates",
        json!({
            "apiVersion": "resource.k8s.io/v1",
            "kind": "ResourceClaimTemplate",
            "metadata": {"name": "gpu-tpl", "namespace": "dra-ns"},
            "spec": {
                "spec": {
                    "devices": {
                        "requests": [{"name": "r1", "exactly": {"deviceClassName": "gpu"}}]
                    }
                }
            }
        }),
    );
    assert_eq!(c, 201, "{rct}");

    // P1-6: Create ResourceClaim.
    let claims_url = "/apis/resource.k8s.io/v1/namespaces/dra-ns/resourceclaims";
    let claim_url = format!("{claims_url}/c1");
    let status_url = format!("{claim_url}/status");
    let (c, mut rc) = req(
        &a,
        Method::Post,
        claims_url,
        json!({
            "apiVersion": "resource.k8s.io/v1",
            "kind": "ResourceClaim",
            "metadata": {"name": "c1", "namespace": "dra-ns"},
            "spec": {
                "devices": {
                    "requests": [{"name": "r1", "exactly": {"deviceClassName": "gpu"}}]
                }
            }
        }),
    );
    assert_eq!(c, 201, "{rc}");

    // 1. Main UPDATE mutating spec MUST be rejected (spec immutability).
    let mut bad_spec = rc.clone();
    bad_spec["spec"]["devices"]["requests"][0]["exactly"]["deviceClassName"] = json!("tpu");
    let (c, err) = req(&a, Method::Put, &claim_url, bad_spec);
    assert_eq!(c, 422, "mutating ResourceClaim spec must fail: {err}");

    // 2. Main UPDATE only adding finalizer (spec unchanged) succeeds.
    let mut with_fin = rc.clone();
    with_fin["metadata"]["finalizers"] = json!(["resource.kubernetes.io/delete-protection"]);
    let (c, updated) = req(&a, Method::Put, &claim_url, with_fin);
    assert_eq!(c, 200, "{updated}");
    rc = updated;

    // 3. Status update reserving an unallocated claim MUST be rejected.
    let mut reserve_unalloc = rc.clone();
    reserve_unalloc["status"]["reservedFor"] = json!([
        {"apiGroup": "", "resource": "pods", "name": "p1", "uid": "u1"}
    ]);
    let (c, err) = req(&a, Method::Put, &status_url, reserve_unalloc);
    assert_eq!(c, 422, "reserving unallocated claim must fail: {err}");

    // 4. Status update with invalid (uppercase/non-UUID) shareID MUST be rejected.
    let mut bad_share = rc.clone();
    bad_share["status"]["allocation"] = json!({
        "devices": {
            "results": [{
                "request": "r1",
                "driver": "gpu.example.com",
                "pool": "n1",
                "device": "g0",
                "shareID": "NOT-A-VALID-UUID"
            }]
        }
    });
    let (c, err) = req(&a, Method::Put, &status_url, bad_share);
    assert_eq!(c, 422, "invalid shareID must fail: {err}");

    let mut upper_share = rc.clone();
    upper_share["status"]["allocation"] = json!({
        "devices": {
            "results": [{
                "request": "r1",
                "driver": "gpu.example.com",
                "pool": "n1",
                "device": "g0",
                "shareID": "00000000-0000-5000-8000-0000000000AA"
            }]
        }
    });
    let (c, err) = req(&a, Method::Put, &status_url, upper_share);
    assert_eq!(c, 422, "uppercase shareID must fail: {err}");

    // 5. Status update with > 32 allocation results MUST be rejected.
    let mut too_many_res = rc.clone();
    let results_33: Vec<Value> = (0..33)
        .map(|i| {
            json!({
                "request": "r1",
                "driver": "gpu.example.com",
                "pool": "n1",
                "device": format!("g{i}")
            })
        })
        .collect();
    too_many_res["status"]["allocation"] = json!({"devices": {"results": results_33}});
    let (c, err) = req(&a, Method::Put, &status_url, too_many_res);
    assert_eq!(c, 422, ">32 allocation results must fail: {err}");

    // 6. Valid status allocation + consumer succeeds.
    let mut valid_alloc = rc.clone();
    valid_alloc["status"]["allocation"] = json!({
        "devices": {
            "results": [{
                "request": "r1",
                "driver": "gpu.example.com",
                "pool": "n1",
                "device": "g0",
                "shareID": "00000000-0000-5000-8000-0000000000aa"
            }]
        }
    });
    valid_alloc["status"]["reservedFor"] = json!([
        {"apiGroup": "", "resource": "pods", "name": "p1", "uid": "uid-p1"}
    ]);
    let (c, allocated) = req(&a, Method::Put, &status_url, valid_alloc);
    assert_eq!(c, 200, "{allocated}");

    // 7. Replacing populated status.allocation in place without deallocation MUST fail.
    let mut in_place = allocated.clone();
    in_place["status"]["allocation"]["devices"]["results"][0]["device"] = json!("g1");
    let (c, err) = req(&a, Method::Put, &status_url, in_place);
    assert_eq!(c, 422, "in-place allocation replacement must fail: {err}");

    // 8. Clearing status.allocation while reservedFor is non-empty MUST fail.
    let mut clear_while_reserved = allocated.clone();
    clear_while_reserved["status"]["allocation"] = json!(null);
    let (c, err) = req(&a, Method::Put, &status_url, clear_while_reserved);
    assert_eq!(
        c, 422,
        "deallocating while reservedFor non-empty must fail: {err}"
    );

    // 9. Duplicate UID in reservedFor MUST fail.
    let mut dup_uid = allocated.clone();
    dup_uid["status"]["reservedFor"] = json!([
        {"apiGroup": "", "resource": "pods", "name": "p1", "uid": "uid-p1"},
        {"apiGroup": "", "resource": "pods", "name": "p1-dup", "uid": "uid-p1"}
    ]);
    let (c, err) = req(&a, Method::Put, &status_url, dup_uid);
    assert_eq!(c, 422, "duplicate reservedFor UID must fail: {err}");

    // 10. > 256 consumers in reservedFor MUST fail.
    let mut too_many_resv = allocated.clone();
    let consumers_257: Vec<Value> = (0..257)
        .map(|i| json!({"apiGroup": "", "resource": "pods", "name": format!("p{i}"), "uid": format!("u{i}")}))
        .collect();
    too_many_resv["status"]["reservedFor"] = json!(consumers_257);
    let (c, err) = req(&a, Method::Put, &status_url, too_many_resv);
    assert_eq!(c, 422, ">256 reservedFor consumers must fail: {err}");

    // 11. Clearing reservedFor AND allocation together (atomic rollback) succeeds.
    let mut dealloc = allocated.clone();
    dealloc["status"]["reservedFor"] = json!([]);
    dealloc["status"]["allocation"] = json!(null);
    let (c, deallocated) = req(&a, Method::Put, &status_url, dealloc);
    assert_eq!(c, 200, "atomic deallocation must succeed: {deallocated}");
    assert!(deallocated["status"]["allocation"].is_null());
}
