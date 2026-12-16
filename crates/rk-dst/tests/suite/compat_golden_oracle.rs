//! Kubernetes compatibility: golden-transcript replay + seeded differential testing.
//!
//! * Upstream-shaped golden transcripts (`tests/golden/*.json`) are replayed against
//!   both the reference [`K8sModelOracle`] and the RustKube [`StoreBackedApi`] over a
//!   [`SimKvStore`]; normalised diffs must be empty and structural invariants (RV
//!   progression, 13-digit fixed-width RVs, Status bodies) must hold.
//! * Deliberately broken handlers prove the diff catches regressions in status codes,
//!   reasons, and watch event sequences.
//! * A seeded DST sweep generates random request sequences, records them against the
//!   model, and replays them against the store-backed handler (differential oracle).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]

use rk_dst::oracle::{
    ApiResponse, GoldenStep, ReplayOptions, WatchRecord, check_invariants, diff_runs,
    normalize_run, normalize_run_with_requests, replay, resolve_placeholders,
};
use rk_dst::{
    ApiHandler, ApiRequest, DstCtx, DstRng, FaultPlan, GoldenTranscript, K8sModelOracle,
    SimKvStore, StoreBackedApi, Sweep, dst_always, dst_sometimes,
};
use serde_json::{Value, json};

const CRUD: &str = include_str!("../golden/configmap_crud.json");
const WATCH: &str = include_str!("../golden/watch_semantics.json");
const WATCHLIST: &str = include_str!("../golden/watchlist.json");
const COMPACTION_410: &str = include_str!("../golden/compaction_410.json");
const PODS_STATUS: &str = include_str!("../golden/pods_status.json");
const BINDING: &str = include_str!("../golden/binding.json");
const EVICTION: &str = include_str!("../golden/eviction.json");

fn rustkube() -> StoreBackedApi<SimKvStore> {
    StoreBackedApi::new(SimKvStore::quiet())
}

fn assert_clean<H: ApiHandler>(raw: &str, handler: &mut H, fixed_width: bool) {
    let t = GoldenTranscript::from_json(raw).expect("valid transcript");
    let report = replay(
        &t,
        handler,
        ReplayOptions {
            fixed_width_rv: fixed_width,
        },
    );
    assert!(report.is_clean(), "{}", report.render());
}

#[test]
fn golden_configmap_crud_rustkube() {
    assert_clean(CRUD, &mut rustkube(), true);
}

#[test]
fn golden_configmap_crud_reference_model() {
    assert_clean(CRUD, &mut K8sModelOracle::new(), true);
}

#[test]
fn golden_watch_semantics_rustkube() {
    assert_clean(WATCH, &mut rustkube(), true);
}

#[test]
fn golden_watch_semantics_reference_model() {
    assert_clean(WATCH, &mut K8sModelOracle::new(), true);
}

#[test]
fn golden_watchlist_rustkube() {
    assert_clean(WATCHLIST, &mut rustkube(), true);
}

#[test]
fn golden_watchlist_reference_model() {
    assert_clean(WATCHLIST, &mut K8sModelOracle::new(), true);
}

#[test]
fn golden_compaction_410_rustkube() {
    assert_clean(COMPACTION_410, &mut rustkube(), true);
}

#[test]
fn golden_compaction_410_reference_model() {
    assert_clean(COMPACTION_410, &mut K8sModelOracle::new(), true);
}

fn assert_normalized_object(v: &Value, ctx: &str, expect_server_bound_pod_scheduled: bool) {
    assert!(
        v.pointer("/metadata/uid").is_none(),
        "{ctx}: uid must normalise away"
    );
    assert!(
        v.pointer("/metadata/creationTimestamp").is_none(),
        "{ctx}: creationTimestamp must normalise away"
    );
    assert!(
        v.pointer("/metadata/managedFields").is_none(),
        "{ctx}: managedFields must normalise away"
    );
    assert!(
        v.pointer("/metadata/selfLink").is_none(),
        "{ctx}: selfLink must normalise away"
    );
    if expect_server_bound_pod_scheduled {
        if let Some(conds) = v.pointer("/status/conditions").and_then(Value::as_array) {
            for c in conds {
                if c.get("type").and_then(Value::as_str) == Some("PodScheduled") {
                    assert!(
                        c.get("lastTransitionTime").is_none(),
                        "{ctx}: server-generated PodScheduled timestamp must normalise away"
                    );
                }
            }
        }
    }
}

fn assert_normalized_status(v: &Value, ctx: &str) {
    assert!(
        v.get("message").is_none(),
        "{ctx}: Status.message must normalise away"
    );
    assert!(
        v.pointer("/details/uid").is_none(),
        "{ctx}: Status.details.uid must normalise away"
    );
}

fn validate_upstream_fixture(raw: &str, expected_codes: &[u16]) -> GoldenTranscript {
    let t = GoldenTranscript::from_json(raw).expect("valid transcript");
    assert_eq!(
        GoldenTranscript::from_json(&t.to_json_pretty()).expect("roundtrip"),
        t
    );
    let codes: Vec<u16> = t.steps.iter().map(|s| s.response.code).collect();
    assert_eq!(codes, expected_codes, "status codes for {:?}", t.name);

    let reqs: Vec<ApiRequest> = t.steps.iter().map(|s| s.request.clone()).collect();
    let resps: Vec<ApiResponse> = t.steps.iter().map(|s| s.response.clone()).collect();
    let violations = check_invariants(&reqs, &resps, false);
    assert!(
        violations.is_empty(),
        "invariants for {:?}: {violations:?}",
        t.name
    );

    // Normalisation must be deterministic and strip volatile metadata/timestamps
    // across single objects, List body.items, and Watch resp.events[].object.
    let norm = normalize_run_with_requests(&reqs, &resps);
    assert_eq!(norm.len(), resps.len());
    let mut saw_binding = false;
    for (idx, resp) in norm.iter().enumerate() {
        if matches!(&reqs[idx], ApiRequest::Create { resource, subresource: Some(sub), .. } if resource == "pods" && sub == "binding")
            && resp.code < 300
        {
            saw_binding = true;
        }
        let step_ctx = format!("{} step {idx}", t.name);
        if resp.body.get("kind").and_then(Value::as_str) == Some("Status") {
            assert_normalized_status(&resp.body, &format!("{step_ctx} body"));
        } else if let Some(items) = resp.body.get("items").and_then(Value::as_array) {
            assert_normalized_object(&resp.body, &format!("{step_ctx} list meta"), false);
            for (item_idx, item) in items.iter().enumerate() {
                assert_normalized_object(
                    item,
                    &format!("{step_ctx} body.items[{item_idx}]"),
                    saw_binding,
                );
            }
        } else if resp.body.get("metadata").is_some() {
            assert_normalized_object(&resp.body, &format!("{step_ctx} body"), saw_binding);
        }
        for (ev_idx, ev) in resp.events.iter().enumerate() {
            let ev_ctx = format!("{step_ctx} events[{ev_idx}] ({})", ev.kind);
            if ev.kind == "ERROR" {
                assert_normalized_status(&ev.object, &ev_ctx);
            } else {
                assert_normalized_object(&ev.object, &ev_ctx, saw_binding);
            }
        }
    }
    t
}

/// Replay `t` against both `K8sModelOracle` and `StoreBackedApi<SimKvStore>`,
/// asserting matching HTTP status codes, clean structural invariants (with 13-digit RVs),
/// and zero normalised diffs between the two handlers.
fn replay_on_both(t: &GoldenTranscript) -> (Vec<ApiResponse>, Vec<ApiResponse>) {
    fn run<H: ApiHandler>(t: &GoldenTranscript, h: &mut H) -> (Vec<ApiRequest>, Vec<ApiResponse>) {
        let mut actual = Vec::with_capacity(t.steps.len());
        let mut resolved = Vec::with_capacity(t.steps.len());
        for step in &t.steps {
            let req = resolve_placeholders(&step.request, &actual);
            actual.push(h.handle(&req));
            resolved.push(req);
        }
        let violations = check_invariants(&resolved, &actual, true);
        assert!(
            violations.is_empty(),
            "invariants for {:?}: {violations:?}",
            t.name
        );
        let expected_codes: Vec<u16> = t.steps.iter().map(|s| s.response.code).collect();
        let actual_codes: Vec<u16> = actual.iter().map(|r| r.code).collect();
        assert_eq!(
            actual_codes, expected_codes,
            "status codes for {:?}",
            t.name
        );
        (resolved, actual)
    }
    let (model_reqs, model) = run(t, &mut K8sModelOracle::new());
    let (rk_reqs, rk) = run(t, &mut rustkube());
    let diffs = diff_runs(
        &normalize_run_with_requests(&model_reqs, &model),
        &normalize_run_with_requests(&rk_reqs, &rk),
    );
    assert!(
        diffs.is_empty(),
        "model vs rustkube diffs for {:?}: {diffs:?}",
        t.name
    );
    (model, rk)
}

#[test]
fn validate_upstream_fixture_checks_list_items_and_watch_events() {
    validate_upstream_fixture(CRUD, &[201, 409, 200, 200, 409, 404, 200, 409, 200, 404]);
    validate_upstream_fixture(
        WATCH,
        &[201, 201, 200, 200, 200, 200, 200, 200, 200, 200, 200],
    );
    validate_upstream_fixture(WATCHLIST, &[200, 201, 201, 201, 200, 200, 200, 200, 200]);
    validate_upstream_fixture(
        COMPACTION_410,
        &[201, 200, 200, 200, 200, 200, 200, 200, 200, 201, 200, 200],
    );
}

#[test]
fn all_golden_fixtures_carry_pinned_versions() {
    for (file, raw) in [
        ("configmap_crud.json", CRUD),
        ("watch_semantics.json", WATCH),
        ("watchlist.json", WATCHLIST),
        ("compaction_410.json", COMPACTION_410),
        ("pods_status.json", PODS_STATUS),
        ("binding.json", BINDING),
        ("eviction.json", EVICTION),
    ] {
        let t = GoldenTranscript::from_json(raw).unwrap_or_else(|e| panic!("{file}: {e}"));
        assert!(
            t.source.contains("Kubernetes v1.37.3"),
            "{file} missing pinned kube-apiserver version: {:?}",
            t.source
        );
        assert!(
            t.source.contains("etcd Version: 3.7.3"),
            "{file} missing pinned etcd version: {:?}",
            t.source
        );
    }
}

#[test]
fn golden_pods_status_upstream_invariants() {
    let t = validate_upstream_fixture(PODS_STATUS, &[201, 200, 200, 200, 409, 404, 404]);
    // Caller-supplied Ready.lastTransitionTime must survive normalisation intact.
    let norm = normalize_run(
        &t.steps
            .iter()
            .map(|s| s.response.clone())
            .collect::<Vec<_>>(),
    );
    assert_eq!(
        norm[2]
            .body
            .pointer("/status/conditions/0/lastTransitionTime"),
        Some(&json!("2026-01-01T00:00:00Z"))
    );

    let (model, rk) = replay_on_both(&t);
    for (label, resps) in [
        (
            "upstream",
            t.steps
                .iter()
                .map(|s| s.response.clone())
                .collect::<Vec<_>>(),
        ),
        ("K8sModelOracle", model),
        ("StoreBackedApi", rk),
    ] {
        assert_eq!(
            resps[0].body.pointer("/metadata/generation"),
            Some(&json!(1)),
            "{label} step 0 generation"
        );
        assert_eq!(
            resps[1].body.pointer("/metadata/generation"),
            Some(&json!(1)),
            "{label} step 1 generation"
        );
        // Step 2: PUT pods/status updates status while ignoring spec edits and leaving generation unchanged.
        let after = &resps[2].body;
        assert_eq!(
            after.pointer("/status/phase"),
            Some(&json!("Running")),
            "{label}"
        );
        assert_eq!(
            after.pointer("/status/podIP"),
            Some(&json!("10.42.0.10")),
            "{label}"
        );
        assert_eq!(
            after.pointer("/status/conditions/0/lastTransitionTime"),
            Some(&json!("2026-01-01T00:00:00Z")),
            "{label}"
        );
        assert_eq!(
            after.pointer("/spec/containers/0/image"),
            Some(&json!("registry.k8s.io/pause:3.10")),
            "{label}"
        );
        assert_eq!(
            after.pointer("/metadata/generation"),
            Some(&json!(1)),
            "{label}"
        );
        // Step 3: GET main pod reflects updated status and untouched spec.
        assert_eq!(
            resps[3].body.pointer("/status/phase"),
            Some(&json!("Running")),
            "{label}"
        );
        assert_eq!(
            resps[3].body.pointer("/spec/containers/0/image"),
            Some(&json!("registry.k8s.io/pause:3.10")),
            "{label}"
        );
        assert_eq!(
            resps[3].body.pointer("/metadata/generation"),
            Some(&json!(1)),
            "{label}"
        );
        // Step 4: stale RV on /status returns 409 Conflict.
        assert_eq!(
            resps[4].body.get("reason"),
            Some(&json!("Conflict")),
            "{label}"
        );
    }
}

#[test]
fn golden_binding_upstream_invariants() {
    let t = validate_upstream_fixture(BINDING, &[201, 201, 200, 409, 404]);
    let (model, rk) = replay_on_both(&t);
    for (label, resps) in [
        (
            "upstream",
            t.steps
                .iter()
                .map(|s| s.response.clone())
                .collect::<Vec<_>>(),
        ),
        ("K8sModelOracle", model),
        ("StoreBackedApi", rk),
    ] {
        assert_eq!(
            resps[1].body.get("status"),
            Some(&json!("Success")),
            "{label}"
        );
        let bound = &resps[2].body;
        assert_eq!(
            bound.pointer("/spec/nodeName"),
            Some(&json!("worker-1")),
            "{label}"
        );
        assert_eq!(
            bound.pointer("/status/conditions/0/type"),
            Some(&json!("PodScheduled")),
            "{label}"
        );
        assert_eq!(
            bound.pointer("/status/conditions/0/status"),
            Some(&json!("True")),
            "{label}"
        );
        assert_eq!(
            bound.pointer("/metadata/generation"),
            Some(&json!(1)),
            "{label}"
        );
        // Step 3: re-binding an already bound pod returns 409 Conflict with details.kind == "pods/binding".
        assert_eq!(
            resps[3].body.get("reason"),
            Some(&json!("Conflict")),
            "{label}"
        );
        assert_eq!(
            resps[3].body.pointer("/details/kind"),
            Some(&json!("pods/binding")),
            "{label}"
        );
    }
}

#[test]
fn golden_eviction_upstream_invariants() {
    let t = validate_upstream_fixture(
        EVICTION,
        &[201, 201, 404, 404, 201, 200, 201, 200, 429, 200],
    );
    // Caller-supplied Ready.lastTransitionTime must survive normalisation intact.
    let norm = normalize_run(
        &t.steps
            .iter()
            .map(|s| s.response.clone())
            .collect::<Vec<_>>(),
    );
    assert_eq!(
        norm[9]
            .body
            .pointer("/status/conditions/0/lastTransitionTime"),
        Some(&json!("2026-01-01T00:00:00Z"))
    );

    let (model, rk) = replay_on_both(&t);
    for (label, resps) in [
        (
            "upstream",
            t.steps
                .iter()
                .map(|s| s.response.clone())
                .collect::<Vec<_>>(),
        ),
        ("K8sModelOracle", model),
        ("StoreBackedApi", rk),
    ] {
        assert_eq!(
            resps[1].body.get("status"),
            Some(&json!("Success")),
            "{label}"
        );
        assert_eq!(resps[2].code, 404, "{label} evicted pod must be deleted");
        assert_eq!(
            resps[6].body.pointer("/metadata/generation"),
            Some(&json!(1)),
            "{label} PDB create generation"
        );
        assert_eq!(
            resps[7].body.pointer("/metadata/generation"),
            Some(&json!(1)),
            "{label} PDB status update keeps generation"
        );
        // Step 8: PDB with disruptionsAllowed=0 rejects eviction with 429 TooManyRequests / DisruptionBudget.
        assert_eq!(resps[8].code, 429, "{label}");
        assert_eq!(
            resps[8].body.get("reason"),
            Some(&json!("TooManyRequests")),
            "{label}"
        );
        assert_eq!(
            resps[8].body.pointer("/details/causes/0/reason"),
            Some(&json!("DisruptionBudget")),
            "{label}"
        );
        // Step 9: guarded pod remains present after 429.
        assert_eq!(resps[9].code, 200, "{label}");
        assert_eq!(
            resps[9].body.pointer("/metadata/name"),
            Some(&json!("evict-guarded")),
            "{label}"
        );
    }
}

#[test]
fn generation_tracking_and_status_isolation_on_both_handlers() {
    let reqs = vec![
        // 0: Create Pod -> generation == 1
        ApiRequest::Create {
            api_group: None,
            resource: "pods".into(),
            namespace: "gen".into(),
            name: None,
            subresource: None,
            body: json!({"metadata": {"name": "p1", "labels": {"v": "1"}}, "spec": {"containers": [{"name": "c", "image": "pause:3.10"}]}}),
        },
        // 1: PUT /status with attempted spec mutation -> status updates, spec ignored, generation stays 1
        ApiRequest::Update {
            api_group: None,
            resource: "pods".into(),
            namespace: "gen".into(),
            name: "p1".into(),
            subresource: Some("status".into()),
            body: json!({
                "metadata": {"name": "p1", "resourceVersion": "$rv:0"},
                "spec": {"containers": [{"name": "c", "image": "tampered:latest"}]},
                "status": {"phase": "Running"}
            }),
        },
        // 2: Main PUT with metadata-only change (spec unchanged) -> generation stays 1, status preserved
        ApiRequest::Update {
            api_group: None,
            resource: "pods".into(),
            namespace: "gen".into(),
            name: "p1".into(),
            subresource: None,
            body: json!({
                "metadata": {"name": "p1", "resourceVersion": "$rv:1", "labels": {"v": "2"}},
                "spec": {"containers": [{"name": "c", "image": "pause:3.10"}]}
            }),
        },
        // 3: Main PUT with spec change -> generation increments to 2
        ApiRequest::Update {
            api_group: None,
            resource: "pods".into(),
            namespace: "gen".into(),
            name: "p1".into(),
            subresource: None,
            body: json!({
                "metadata": {"name": "p1", "resourceVersion": "$rv:2", "labels": {"v": "2"}},
                "spec": {"containers": [{"name": "c", "image": "pause:3.11"}]}
            }),
        },
        // 4: PUT /status after spec bump -> generation stays 2
        ApiRequest::Update {
            api_group: None,
            resource: "pods".into(),
            namespace: "gen".into(),
            name: "p1".into(),
            subresource: Some("status".into()),
            body: json!({
                "metadata": {"name": "p1", "resourceVersion": "$rv:3"},
                "spec": {"containers": [{"name": "c", "image": "ignored-again"}]},
                "status": {"phase": "Succeeded"}
            }),
        },
        // 5: Create PDB -> generation == 1
        ApiRequest::Create {
            api_group: Some("policy/v1".into()),
            resource: "poddisruptionbudgets".into(),
            namespace: "gen".into(),
            name: None,
            subresource: None,
            body: json!({"metadata": {"name": "pdb1"}, "spec": {"minAvailable": 1, "selector": {"matchLabels": {"v": "2"}}}}),
        },
        // 6: PUT PDB /status -> generation stays 1
        ApiRequest::Update {
            api_group: Some("policy/v1".into()),
            resource: "poddisruptionbudgets".into(),
            namespace: "gen".into(),
            name: "pdb1".into(),
            subresource: Some("status".into()),
            body: json!({"metadata": {"name": "pdb1", "resourceVersion": "$rv:5"}, "spec": {"minAvailable": 99}, "status": {"disruptionsAllowed": 0}}),
        },
        // 7: Main PUT PDB spec change -> generation increments to 2
        ApiRequest::Update {
            api_group: Some("policy/v1".into()),
            resource: "poddisruptionbudgets".into(),
            namespace: "gen".into(),
            name: "pdb1".into(),
            subresource: None,
            body: json!({"metadata": {"name": "pdb1", "resourceVersion": "$rv:6"}, "spec": {"minAvailable": 2, "selector": {"matchLabels": {"v": "2"}}}}),
        },
    ];

    let t = GoldenTranscript::record(
        "generation-lifecycle",
        "K8sModelOracle",
        &mut K8sModelOracle::new(),
        reqs,
    );
    let report = replay(
        &t,
        &mut rustkube(),
        ReplayOptions {
            fixed_width_rv: true,
        },
    );
    assert!(report.is_clean(), "{}", report.render());

    for (label, resps) in [
        (
            "K8sModelOracle",
            t.steps
                .iter()
                .map(|s| s.response.clone())
                .collect::<Vec<_>>(),
        ),
        ("StoreBackedApi", report.actual),
    ] {
        assert_eq!(
            resps[0].body.pointer("/metadata/generation"),
            Some(&json!(1)),
            "{label}"
        );
        assert_eq!(
            resps[1].body.pointer("/metadata/generation"),
            Some(&json!(1)),
            "{label}"
        );
        assert_eq!(
            resps[1].body.pointer("/spec/containers/0/image"),
            Some(&json!("pause:3.10")),
            "{label}"
        );
        assert_eq!(
            resps[1].body.pointer("/status/phase"),
            Some(&json!("Running")),
            "{label}"
        );
        assert_eq!(
            resps[2].body.pointer("/metadata/generation"),
            Some(&json!(1)),
            "{label}"
        );
        assert_eq!(
            resps[2].body.pointer("/status/phase"),
            Some(&json!("Running")),
            "{label}"
        );
        assert_eq!(
            resps[3].body.pointer("/metadata/generation"),
            Some(&json!(2)),
            "{label}"
        );
        assert_eq!(
            resps[3].body.pointer("/spec/containers/0/image"),
            Some(&json!("pause:3.11")),
            "{label}"
        );
        assert_eq!(
            resps[4].body.pointer("/metadata/generation"),
            Some(&json!(2)),
            "{label}"
        );
        assert_eq!(
            resps[4].body.pointer("/spec/containers/0/image"),
            Some(&json!("pause:3.11")),
            "{label}"
        );
        assert_eq!(
            resps[4].body.pointer("/status/phase"),
            Some(&json!("Succeeded")),
            "{label}"
        );
        assert_eq!(
            resps[5].body.pointer("/metadata/generation"),
            Some(&json!(1)),
            "{label}"
        );
        assert_eq!(
            resps[6].body.pointer("/metadata/generation"),
            Some(&json!(1)),
            "{label}"
        );
        assert_eq!(
            resps[6].body.pointer("/spec/minAvailable"),
            Some(&json!(1)),
            "{label}"
        );
        assert_eq!(
            resps[7].body.pointer("/metadata/generation"),
            Some(&json!(2)),
            "{label}"
        );
    }
}

#[test]
fn strict_subresource_route_validation_and_binding_payload_checks() {
    fn check<H: ApiHandler>(label: &str, h: &mut H) {
        // Seed a ConfigMap and a Pod.
        assert_eq!(
            h.handle(&ApiRequest::Create {
                api_group: None,
                resource: "configmaps".into(),
                namespace: "rt".into(),
                name: None,
                subresource: None,
                body: json!({"metadata": {"name": "cfg"}, "data": {"k": "v"}}),
            })
            .code,
            201,
            "{label}"
        );
        assert_eq!(
            h.handle(&ApiRequest::Create {
                api_group: None,
                resource: "pods".into(),
                namespace: "rt".into(),
                name: None,
                subresource: None,
                body: json!({"metadata": {"name": "p1"}, "spec": {"containers": [{"name": "c", "image": "pause:3.10"}]}}),
            })
            .code,
            201,
            "{label}"
        );

        // POST configmaps/cfg/eviction MUST return 404 NotFound and NEVER delete the ConfigMap.
        let cm_evict = h.handle(&ApiRequest::Create {
            api_group: None,
            resource: "configmaps".into(),
            namespace: "rt".into(),
            name: Some("cfg".into()),
            subresource: Some("eviction".into()),
            body: json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": "cfg"}}),
        });
        assert_eq!(
            cm_evict.code, 404,
            "{label}: POST configmaps/eviction must be 404"
        );
        assert_eq!(
            cm_evict.body.get("reason"),
            Some(&json!("NotFound")),
            "{label}"
        );
        assert_eq!(
            h.handle(&ApiRequest::Get {
                api_group: None,
                resource: "configmaps".into(),
                namespace: "rt".into(),
                name: "cfg".into(),
                subresource: None
            })
            .code,
            200,
            "{label}: ConfigMap must survive rejected eviction"
        );

        // POST configmaps/cfg/binding -> 404.
        assert_eq!(
            h.handle(&ApiRequest::Create {
                api_group: None,
                resource: "configmaps".into(),
                namespace: "rt".into(),
                name: Some("cfg".into()),
                subresource: Some("binding".into()),
                body: json!({"target": {"kind": "Node", "name": "n1"}}),
            })
            .code,
            404,
            "{label}: POST configmaps/binding must be 404"
        );

        // ConfigMaps do not support /status -> 404 on GET and PUT.
        assert_eq!(
            h.handle(&ApiRequest::Get {
                api_group: None,
                resource: "configmaps".into(),
                namespace: "rt".into(),
                name: "cfg".into(),
                subresource: Some("status".into())
            })
            .code,
            404,
            "{label}: GET configmaps/status must be 404"
        );
        assert_eq!(
            h.handle(&ApiRequest::Update {
                api_group: None,
                resource: "configmaps".into(),
                namespace: "rt".into(),
                name: "cfg".into(),
                subresource: Some("status".into()),
                body: json!({"status": {}}),
            })
            .code,
            404,
            "{label}: PUT configmaps/status must be 404"
        );

        // Wrong verb on valid Pod subresources -> 404.
        for sub in ["binding", "eviction"] {
            assert_eq!(
                h.handle(&ApiRequest::Get {
                    api_group: None,
                    resource: "pods".into(),
                    namespace: "rt".into(),
                    name: "p1".into(),
                    subresource: Some(sub.into())
                })
                .code,
                404,
                "{label}: GET pods/{sub} must be 404"
            );
            assert_eq!(
                h.handle(&ApiRequest::Update {
                    api_group: None,
                    resource: "pods".into(),
                    namespace: "rt".into(),
                    name: "p1".into(),
                    subresource: Some(sub.into()),
                    body: json!({}),
                })
                .code,
                404,
                "{label}: PUT pods/{sub} must be 404"
            );
            assert_eq!(
                h.handle(&ApiRequest::Delete {
                    api_group: None,
                    resource: "pods".into(),
                    namespace: "rt".into(),
                    name: "p1".into(),
                    subresource: Some(sub.into()),
                    resource_version: None,
                })
                .code,
                404,
                "{label}: DELETE pods/{sub} must be 404"
            );
        }
        assert_eq!(
            h.handle(&ApiRequest::Create {
                api_group: None,
                resource: "pods".into(),
                namespace: "rt".into(),
                name: Some("p1".into()),
                subresource: Some("status".into()),
                body: json!({"status": {"phase": "Running"}}),
            })
            .code,
            404,
            "{label}: POST pods/status must be 404"
        );
        assert_eq!(
            h.handle(&ApiRequest::Delete {
                api_group: None,
                resource: "pods".into(),
                namespace: "rt".into(),
                name: "p1".into(),
                subresource: Some("status".into()),
                resource_version: None,
            })
            .code,
            404,
            "{label}: DELETE pods/status must be 404"
        );

        // Unknown subresources on GET/PUT/POST/DELETE -> 404 (never fall through!).
        assert_eq!(
            h.handle(&ApiRequest::Get {
                api_group: None,
                resource: "pods".into(),
                namespace: "rt".into(),
                name: "p1".into(),
                subresource: Some("bogus".into())
            })
            .code,
            404,
            "{label}: GET unknown subresource must be 404"
        );
        assert_eq!(
            h.handle(&ApiRequest::Update {
                api_group: None,
                resource: "pods".into(),
                namespace: "rt".into(),
                name: "p1".into(),
                subresource: Some("bogus".into()),
                body: json!({}),
            })
            .code,
            404,
            "{label}: PUT unknown subresource must be 404"
        );
        assert_eq!(
            h.handle(&ApiRequest::Create {
                api_group: None,
                resource: "pods".into(),
                namespace: "rt".into(),
                name: Some("p1".into()),
                subresource: Some("bogus".into()),
                body: json!({}),
            })
            .code,
            404,
            "{label}: POST unknown subresource must be 404"
        );
        assert_eq!(
            h.handle(&ApiRequest::Delete {
                api_group: None,
                resource: "pods".into(),
                namespace: "rt".into(),
                name: "p1".into(),
                subresource: Some("bogus".into()),
                resource_version: None,
            })
            .code,
            404,
            "{label}: DELETE unknown subresource must be 404"
        );

        // Mismatched Binding metadata.name -> 400 BadRequest BEFORE modifying the pod.
        let mismatch_bind = h.handle(&ApiRequest::Create {
            api_group: None,
            resource: "pods".into(),
            namespace: "rt".into(),
            name: Some("p1".into()),
            subresource: Some("binding".into()),
            body: json!({
                "apiVersion": "v1",
                "kind": "Binding",
                "metadata": {"name": "other-pod", "namespace": "rt"},
                "target": {"apiVersion": "v1", "kind": "Node", "name": "node-1"}
            }),
        });
        assert_eq!(
            mismatch_bind.code, 400,
            "{label}: mismatched Binding metadata.name must return 400"
        );
        assert_eq!(
            mismatch_bind.body.get("reason"),
            Some(&json!("BadRequest")),
            "{label}"
        );
        let pod_after_mismatch = h.handle(&ApiRequest::Get {
            api_group: None,
            resource: "pods".into(),
            namespace: "rt".into(),
            name: "p1".into(),
            subresource: None,
        });
        assert_eq!(pod_after_mismatch.code, 200, "{label}");
        assert!(
            pod_after_mismatch.body.pointer("/spec/nodeName").is_none(),
            "{label}: pod must remain unbound after 400 mismatch"
        );

        // Invalid binding payloads -> 422 Invalid, pod stays unbound.
        for (case, body) in [
            (
                "empty target.name",
                json!({"target": {"kind": "Node", "name": ""}}),
            ),
            ("missing target.name", json!({"target": {"kind": "Node"}})),
            (
                "wrong target.kind",
                json!({"target": {"kind": "Pod", "name": "node-1"}}),
            ),
        ] {
            let resp = h.handle(&ApiRequest::Create {
                api_group: None,
                resource: "pods".into(),
                namespace: "rt".into(),
                name: Some("p1".into()),
                subresource: Some("binding".into()),
                body,
            });
            assert!(
                resp.code == 400 || resp.code == 422,
                "{label} ({case}): expected 400/422, got {}",
                resp.code
            );
            let pod = h.handle(&ApiRequest::Get {
                api_group: None,
                resource: "pods".into(),
                namespace: "rt".into(),
                name: "p1".into(),
                subresource: None,
            });
            assert_eq!(pod.code, 200, "{label}");
            assert!(
                pod.body.pointer("/spec/nodeName").is_none(),
                "{label} ({case}): pod must remain unbound"
            );
        }

        // Valid binding with omitted target.kind succeeds (target.kind checked only when present).
        let ok_bind = h.handle(&ApiRequest::Create {
            api_group: None,
            resource: "pods".into(),
            namespace: "rt".into(),
            name: Some("p1".into()),
            subresource: Some("binding".into()),
            body: json!({"target": {"name": "node-ok"}}),
        });
        assert_eq!(
            ok_bind.code, 201,
            "{label}: binding with valid target.name and omitted target.kind"
        );
        let bound_pod = h.handle(&ApiRequest::Get {
            api_group: None,
            resource: "pods".into(),
            namespace: "rt".into(),
            name: "p1".into(),
            subresource: None,
        });
        assert_eq!(
            bound_pod.body.pointer("/spec/nodeName"),
            Some(&json!("node-ok")),
            "{label}"
        );
    }

    check("K8sModelOracle", &mut K8sModelOracle::new());
    check("StoreBackedApi", &mut rustkube());
}

#[test]
fn pdb_eviction_selectors_and_budget_rules_on_both_handlers() {
    fn check<H: ApiHandler>(label: &str, h: &mut H) {
        // 1. PDB in another namespace does not block pod eviction.
        assert_eq!(
            h.handle(&ApiRequest::Create {
                api_group: Some("policy/v1".into()),
                resource: "poddisruptionbudgets".into(),
                namespace: "other-ns".into(),
                name: None,
                subresource: None,
                body: json!({"metadata": {"name": "other-pdb"}, "spec": {"maxUnavailable": 0, "selector": {"matchLabels": {"app": "web"}}}}),
            })
            .code,
            201,
            "{label}"
        );
        assert_eq!(
            h.handle(&ApiRequest::Create {
                api_group: None,
                resource: "pods".into(),
                namespace: "ns1".into(),
                name: None,
                subresource: None,
                body: json!({"metadata": {"name": "web-free", "labels": {"app": "web"}}, "spec": {"containers": [{"name": "c", "image": "pause:3.10"}]}}),
            })
            .code,
            201,
            "{label}"
        );
        assert_eq!(
            h.handle(&ApiRequest::Create {
                api_group: None,
                resource: "pods".into(),
                namespace: "ns1".into(),
                name: Some("web-free".into()),
                subresource: Some("eviction".into()),
                body: json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": "web-free"}}),
            })
            .code,
            201,
            "{label}: PDB in other-ns must not block ns1 pod"
        );

        // 2. PDB using matchExpressions + spec.maxUnavailable=0 (no explicit status) blocks with 429 and preserves pod.
        assert_eq!(
            h.handle(&ApiRequest::Create {
                api_group: Some("policy/v1".into()),
                resource: "poddisruptionbudgets".into(),
                namespace: "ns1".into(),
                name: None,
                subresource: None,
                body: json!({
                    "metadata": {"name": "expr-pdb"},
                    "spec": {
                        "maxUnavailable": 0,
                        "selector": {
                            "matchExpressions": [{"key": "tier", "operator": "In", "values": ["db", "cache"]}]
                        }
                    }
                }),
            })
            .code,
            201,
            "{label}"
        );
        assert_eq!(
            h.handle(&ApiRequest::Create {
                api_group: None,
                resource: "pods".into(),
                namespace: "ns1".into(),
                name: None,
                subresource: None,
                body: json!({"metadata": {"name": "db-0", "labels": {"tier": "db"}}, "spec": {"containers": [{"name": "c", "image": "pause:3.10"}]}}),
            })
            .code,
            201,
            "{label}"
        );
        let blocked = h.handle(&ApiRequest::Create {
            api_group: None,
            resource: "pods".into(),
            namespace: "ns1".into(),
            name: Some("db-0".into()),
            subresource: Some("eviction".into()),
            body: json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": "db-0"}}),
        });
        assert_eq!(
            blocked.code, 429,
            "{label}: matchExpressions + maxUnavailable=0 must return 429"
        );
        assert_eq!(
            blocked.body.get("reason"),
            Some(&json!("TooManyRequests")),
            "{label}"
        );
        assert_eq!(
            blocked.body.pointer("/details/causes/0/reason"),
            Some(&json!("DisruptionBudget")),
            "{label}"
        );
        assert_eq!(
            h.handle(&ApiRequest::Get {
                api_group: None,
                resource: "pods".into(),
                namespace: "ns1".into(),
                name: "db-0".into(),
                subresource: None
            })
            .code,
            200,
            "{label}: protected pod must survive 429"
        );

        // 3. Updating PDB status to disruptionsAllowed=1 allows eviction.
        assert_eq!(
            h.handle(&ApiRequest::Update {
                api_group: Some("policy/v1".into()),
                resource: "poddisruptionbudgets".into(),
                namespace: "ns1".into(),
                name: "expr-pdb".into(),
                subresource: Some("status".into()),
                body: json!({"metadata": {"name": "expr-pdb"}, "status": {"disruptionsAllowed": 1}}),
            })
            .code,
            200,
            "{label}"
        );
        assert_eq!(
            h.handle(&ApiRequest::Create {
                api_group: None,
                resource: "pods".into(),
                namespace: "ns1".into(),
                name: Some("db-0".into()),
                subresource: Some("eviction".into()),
                body: json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": "db-0"}}),
            })
            .code,
            201,
            "{label}: disruptionsAllowed=1 allows eviction"
        );
        assert_eq!(
            h.handle(&ApiRequest::Get {
                api_group: None,
                resource: "pods".into(),
                namespace: "ns1".into(),
                name: "db-0".into(),
                subresource: None
            })
            .code,
            404,
            "{label}: evicted pod must be gone"
        );
    }

    check("K8sModelOracle", &mut K8sModelOracle::new());
    check("StoreBackedApi", &mut rustkube());
}

#[test]
fn pdb_eviction_consumes_disruptions_allowed_across_two_ready_pods_on_both_handlers() {
    let make_pod = |name: &str| ApiRequest::Create {
        api_group: None,
        resource: "pods".into(),
        namespace: "pdb-consume".into(),
        name: None,
        subresource: None,
        body: json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": name, "labels": {"app": "web"}},
            "spec": {"containers": [{"name": "c", "image": "registry.k8s.io/pause:3.10"}]}
        }),
    };
    let mark_ready = |name: &str, rv_ref: &str, ip: &str| ApiRequest::Update {
        api_group: None,
        resource: "pods".into(),
        namespace: "pdb-consume".into(),
        name: name.into(),
        subresource: Some("status".into()),
        body: json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": name, "namespace": "pdb-consume", "resourceVersion": rv_ref, "labels": {"app": "web"}},
            "status": {
                "phase": "Running",
                "podIP": ip,
                "conditions": [{"type": "Ready", "status": "True", "lastTransitionTime": "2026-01-01T00:00:00Z"}]
            }
        }),
    };
    let evict = |name: &str| ApiRequest::Create {
        api_group: None,
        resource: "pods".into(),
        namespace: "pdb-consume".into(),
        name: Some(name.into()),
        subresource: Some("eviction".into()),
        body: json!({
            "apiVersion": "policy/v1",
            "kind": "Eviction",
            "metadata": {"name": name, "namespace": "pdb-consume"}
        }),
    };

    let reqs = vec![
        // 0, 1: create two pods matching app=web
        make_pod("web-0"),
        make_pod("web-1"),
        // 2, 3: mark both Running + Ready
        mark_ready("web-0", "$rv:0", "10.42.0.1"),
        mark_ready("web-1", "$rv:1", "10.42.0.2"),
        // 4: create PDB with minAvailable=1
        ApiRequest::Create {
            api_group: Some("policy/v1".into()),
            resource: "poddisruptionbudgets".into(),
            namespace: "pdb-consume".into(),
            name: None,
            subresource: None,
            body: json!({
                "apiVersion": "policy/v1",
                "kind": "PodDisruptionBudget",
                "metadata": {"name": "web-pdb", "namespace": "pdb-consume"},
                "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app": "web"}}}
            }),
        },
        // 5: set PDB status to disruptionsAllowed=1 (2 healthy, 1 desired)
        ApiRequest::Update {
            api_group: Some("policy/v1".into()),
            resource: "poddisruptionbudgets".into(),
            namespace: "pdb-consume".into(),
            name: "web-pdb".into(),
            subresource: Some("status".into()),
            body: json!({
                "apiVersion": "policy/v1",
                "kind": "PodDisruptionBudget",
                "metadata": {"name": "web-pdb", "namespace": "pdb-consume", "resourceVersion": "$rv:4"},
                "status": {
                    "observedGeneration": 1,
                    "disruptionsAllowed": 1,
                    "currentHealthy": 2,
                    "desiredHealthy": 1,
                    "expectedPods": 2
                }
            }),
        },
        // 6: evict first pod -> 201 (consumes disruptionsAllowed: 1 -> 0)
        evict("web-0"),
        // 7: GET PDB confirms disruptionsAllowed decremented to 0
        ApiRequest::Get {
            api_group: Some("policy/v1".into()),
            resource: "poddisruptionbudgets".into(),
            namespace: "pdb-consume".into(),
            name: "web-pdb".into(),
            subresource: None,
        },
        // 8: evict second pod -> 429 TooManyRequests
        evict("web-1"),
        // 9: GET second pod -> 200 (preserved)
        ApiRequest::Get {
            api_group: None,
            resource: "pods".into(),
            namespace: "pdb-consume".into(),
            name: "web-1".into(),
            subresource: None,
        },
        // 10: GET first pod -> 404 (deleted)
        ApiRequest::Get {
            api_group: None,
            resource: "pods".into(),
            namespace: "pdb-consume".into(),
            name: "web-0".into(),
            subresource: None,
        },
    ];

    let t = GoldenTranscript::record(
        "pdb-consume-budget",
        "K8sModelOracle",
        &mut K8sModelOracle::new(),
        reqs,
    );
    let report = replay(
        &t,
        &mut rustkube(),
        ReplayOptions {
            fixed_width_rv: true,
        },
    );
    assert!(report.is_clean(), "{}", report.render());

    for (label, resps) in [
        (
            "K8sModelOracle",
            t.steps
                .iter()
                .map(|s| s.response.clone())
                .collect::<Vec<_>>(),
        ),
        ("StoreBackedApi", report.actual),
    ] {
        assert_eq!(resps[6].code, 201, "{label}: first eviction must succeed");
        assert_eq!(
            resps[7].body.pointer("/status/disruptionsAllowed"),
            Some(&json!(0)),
            "{label}: disruptionsAllowed must decrement 1 -> 0"
        );
        assert_eq!(
            resps[8].code, 429,
            "{label}: second eviction must be blocked with 429"
        );
        assert_eq!(
            resps[8].body.get("reason"),
            Some(&json!("TooManyRequests")),
            "{label}"
        );
        assert_eq!(
            resps[8].body.pointer("/details/causes/0/reason"),
            Some(&json!("DisruptionBudget")),
            "{label}"
        );
        assert_eq!(resps[9].code, 200, "{label}: second pod must be preserved");
        assert_eq!(
            resps[9].body.pointer("/metadata/name"),
            Some(&json!("web-1")),
            "{label}"
        );
        assert_eq!(resps[10].code, 404, "{label}: first pod must be deleted");
    }
}

#[test]
fn normalize_run_preserves_caller_timestamps_and_generation() {
    let pod = |generation: u64, ready_ts: &str, sched_ts: &str| ApiResponse {
        code: 200,
        body: json!({
            "kind": "Pod",
            "metadata": {"name": "p", "namespace": "ns", "resourceVersion": "10", "generation": generation, "uid": "u1"},
            "status": {
                "conditions": [
                    {"type": "Ready", "status": "True", "lastTransitionTime": ready_ts},
                    {"type": "PodScheduled", "status": "True", "lastTransitionTime": sched_ts}
                ]
            }
        }),
        events: vec![],
    };

    // Without a binding step, normalize_run MUST preserve caller-supplied timestamps on BOTH
    // Ready and PodScheduled (e.g. written via PUT pods/<name>/status).
    let a = normalize_run(&[pod(1, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")]);
    assert_eq!(
        a[0].body.pointer("/status/conditions/0/lastTransitionTime"),
        Some(&json!("2026-01-01T00:00:00Z"))
    );
    assert_eq!(
        a[0].body.pointer("/status/conditions/1/lastTransitionTime"),
        Some(&json!("2026-01-01T00:00:00Z"))
    );
    assert_eq!(a[0].body.pointer("/metadata/generation"), Some(&json!(1)));

    // Different caller-supplied PodScheduled timestamp MUST produce a diff when not server-bound.
    let b = normalize_run(&[pod(1, "2026-01-01T00:00:00Z", "2026-02-02T00:00:00Z")]);
    assert_ne!(
        a, b,
        "caller-supplied PodScheduled lastTransitionTime must be preserved and diffed"
    );

    // Different caller-supplied Ready timestamp MUST produce a diff.
    let c = normalize_run(&[pod(1, "2026-02-02T00:00:00Z", "2026-01-01T00:00:00Z")]);
    assert_ne!(
        a, c,
        "caller-supplied Ready lastTransitionTime must be preserved and diffed"
    );

    // Different metadata.generation MUST produce a diff.
    let d = normalize_run(&[pod(2, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")]);
    assert_ne!(a, d, "metadata.generation must be preserved and diffed");

    // With a preceding POST pods/p/binding step, normalize_run_with_requests strips the
    // server-synthesised PodScheduled.lastTransitionTime, and once a subsequent PUT pods/p/status
    // supplies PodScheduled.lastTransitionTime, it is preserved verbatim again.
    let reqs = vec![
        ApiRequest::Create {
            api_group: None,
            resource: "pods".into(),
            namespace: "ns".into(),
            name: Some("p".into()),
            subresource: Some("binding".into()),
            body: json!({"apiVersion": "v1", "kind": "Binding", "metadata": {"name": "p"}, "target": {"kind": "Node", "name": "node-1"}}),
        },
        ApiRequest::Get {
            api_group: None,
            resource: "pods".into(),
            namespace: "ns".into(),
            name: "p".into(),
            subresource: None,
        },
        ApiRequest::Update {
            api_group: None,
            resource: "pods".into(),
            namespace: "ns".into(),
            name: "p".into(),
            subresource: Some("status".into()),
            body: json!({
                "metadata": {"name": "p", "namespace": "ns"},
                "status": {
                    "conditions": [
                        {"type": "Ready", "status": "True", "lastTransitionTime": "2026-01-01T00:00:00Z"},
                        {"type": "PodScheduled", "status": "True", "lastTransitionTime": "2026-01-01T00:00:00Z"}
                    ]
                }
            }),
        },
    ];
    let binding_ok = ApiResponse {
        code: 201,
        body: json!({"kind": "Status", "status": "Success", "code": 201}),
        events: vec![],
    };
    let run_upstream = normalize_run_with_requests(
        &reqs,
        &[
            binding_ok.clone(),
            pod(1, "2026-01-01T00:00:00Z", "2026-12-03T19:16:21Z"),
            pod(1, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        ],
    );
    let run_local = normalize_run_with_requests(
        &reqs,
        &[
            binding_ok.clone(),
            pod(1, "2026-01-01T00:00:00Z", "1970-01-01T00:00:00Z"),
            pod(1, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        ],
    );
    assert_eq!(
        run_upstream, run_local,
        "server-synthesised PodScheduled timestamp after binding must normalise away"
    );
    assert!(
        run_upstream[1]
            .body
            .pointer("/status/conditions/1/lastTransitionTime")
            .is_none()
    );
    assert_eq!(
        run_upstream[2]
            .body
            .pointer("/status/conditions/1/lastTransitionTime"),
        Some(&json!("2026-01-01T00:00:00Z"))
    );

    let run_corrupted_status = normalize_run_with_requests(
        &reqs,
        &[
            binding_ok,
            pod(1, "2026-01-01T00:00:00Z", "1970-01-01T00:00:00Z"),
            pod(1, "2026-01-01T00:00:00Z", "1999-01-01T00:00:00Z"),
        ],
    );
    assert_ne!(
        run_upstream, run_corrupted_status,
        "corrupted caller PodScheduled timestamp on /status must produce a diff"
    );
}

#[test]
fn subresource_model_matches_rustkube() {
    let reqs = vec![
        ApiRequest::Create {
            api_group: None,
            resource: "pods".into(),
            namespace: "sub".into(),
            name: None,
            subresource: None,
            body: json!({"metadata": {"name": "p1"}, "spec": {"containers": [{"name": "c", "image": "pause:3.10"}]}, "status": {"phase": "Pending"}}),
        },
        ApiRequest::Update {
            api_group: None,
            resource: "pods".into(),
            namespace: "sub".into(),
            name: "p1".into(),
            subresource: Some("status".into()),
            body: json!({"metadata": {"name": "p1", "resourceVersion": "$rv:0"}, "spec": {"containers": [{"name": "c", "image": "ignored"}]}, "status": {"phase": "Running"}}),
        },
        ApiRequest::Update {
            api_group: None,
            resource: "pods".into(),
            namespace: "sub".into(),
            name: "p1".into(),
            subresource: Some("status".into()),
            body: json!({"metadata": {"name": "p1", "resourceVersion": "$rv:0"}, "status": {"phase": "Failed"}}),
        },
        ApiRequest::Create {
            api_group: None,
            resource: "pods".into(),
            namespace: "sub".into(),
            name: Some("p1".into()),
            subresource: Some("binding".into()),
            body: json!({"apiVersion": "v1", "kind": "Binding", "metadata": {"name": "p1"}, "target": {"kind": "Node", "name": "node-1"}}),
        },
        ApiRequest::Get {
            api_group: None,
            resource: "pods".into(),
            namespace: "sub".into(),
            name: "p1".into(),
            subresource: None,
        },
        ApiRequest::Create {
            api_group: None,
            resource: "pods".into(),
            namespace: "sub".into(),
            name: Some("p1".into()),
            subresource: Some("binding".into()),
            body: json!({"apiVersion": "v1", "kind": "Binding", "metadata": {"name": "p1"}, "target": {"kind": "Node", "name": "node-2"}}),
        },
        ApiRequest::Create {
            api_group: None,
            resource: "pods".into(),
            namespace: "sub".into(),
            name: Some("p1".into()),
            subresource: Some("eviction".into()),
            body: json!({"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": "p1"}}),
        },
        ApiRequest::Get {
            api_group: None,
            resource: "pods".into(),
            namespace: "sub".into(),
            name: "p1".into(),
            subresource: None,
        },
    ];
    let t = GoldenTranscript::record(
        "subresources-model",
        "K8sModelOracle",
        &mut K8sModelOracle::new(),
        reqs,
    );
    let report = replay(
        &t,
        &mut rustkube(),
        ReplayOptions {
            fixed_width_rv: true,
        },
    );
    assert!(report.is_clean(), "{}", report.render());
}

#[test]
fn status_codes_and_rv_progression_are_checked() {
    let t = GoldenTranscript::from_json(CRUD).unwrap();
    let codes: Vec<u16> = t.steps.iter().map(|s| s.response.code).collect();
    assert_eq!(codes, [201, 409, 200, 200, 409, 404, 200, 409, 200, 404]);
    let report = replay(
        &t,
        &mut rustkube(),
        ReplayOptions {
            fixed_width_rv: true,
        },
    );
    let rv = |i: usize| report.actual[i].body_rv().unwrap().parse::<u64>().unwrap();
    assert!(rv(3) > rv(0), "update RV must exceed create RV");
    assert_eq!(rv(0), rk_store_api::INITIAL_REVISION + 1);
    assert_eq!(
        report.actual[0].body_rv().unwrap().len(),
        13,
        "fixed-width RV (ADR-013)"
    );
}

/// A handler that "loses" CAS conflicts (returns 200 instead of 409).
struct LostUpdateBug(StoreBackedApi<SimKvStore>);

impl ApiHandler for LostUpdateBug {
    fn handle(&mut self, req: &ApiRequest) -> ApiResponse {
        let mut r = self.0.handle(req);
        if r.code == 409 && matches!(req, ApiRequest::Update { .. }) {
            r = ApiResponse {
                code: 200,
                body: json!({"kind": "ConfigMap"}),
                events: vec![],
            };
        }
        r
    }
}

/// A handler that delivers selector-exit as MODIFIED instead of DELETED and drops
/// the 410 ERROR event.
struct WatchBug(StoreBackedApi<SimKvStore>);

impl ApiHandler for WatchBug {
    fn handle(&mut self, req: &ApiRequest) -> ApiResponse {
        let mut r = self.0.handle(req);
        for ev in &mut r.events {
            if ev.kind == "DELETED" {
                ev.kind = "MODIFIED".into();
            }
        }
        r.events.retain(|e: &WatchRecord| e.kind != "ERROR");
        r
    }
}

#[test]
fn diff_detects_status_code_regressions() {
    let t = GoldenTranscript::from_json(CRUD).unwrap();
    let report = replay(&t, &mut LostUpdateBug(rustkube()), ReplayOptions::default());
    assert!(!report.is_clean());
    let d = report
        .diffs
        .iter()
        .find(|d| d.path == "/code")
        .expect("code diff");
    assert_eq!(
        (d.step, d.expected.clone(), d.actual.clone()),
        (4, json!(409), json!(200))
    );
    assert!(
        report
            .diffs
            .iter()
            .any(|d| d.path == "/body/reason" && d.expected == json!("Conflict"))
    );
    println!("{}", report.render());
}

#[test]
fn diff_detects_watch_sequence_regressions() {
    let t = GoldenTranscript::from_json(WATCH).unwrap();
    let report = replay(&t, &mut WatchBug(rustkube()), ReplayOptions::default());
    assert!(
        report
            .diffs
            .iter()
            .any(|d| d.step == 4 && d.path == "/events/0/type"),
        "{}",
        report.render()
    );
    assert!(
        report
            .diffs
            .iter()
            .any(|d| d.step == 8 && d.path == "/events"),
        "{}",
        report.render()
    );
}

#[test]
fn rv_normalisation_ignores_absolute_values_but_not_order() {
    let obj = |rv: &str| ApiResponse {
        code: 200,
        body: json!({"kind": "ConfigMap", "metadata": {"name": "x", "resourceVersion": rv, "uid": rv}}),
        events: vec![],
    };
    let upstream = normalize_run(&[obj("7"), obj("9")]);
    let ours = normalize_run(&[obj("1000000000001"), obj("1000000000002")]);
    assert_eq!(upstream, ours, "absolute RVs and uids are normalised away");
    let swapped = normalize_run(&[obj("1000000000002"), obj("1000000000001")]);
    assert_ne!(upstream, swapped, "RV ordering is still checked");
}

#[test]
fn transcript_json_roundtrip_and_placeholders() {
    let t = GoldenTranscript::from_json(WATCH).unwrap();
    assert_eq!(GoldenTranscript::from_json(&t.to_json_pretty()).unwrap(), t);
    let prior = vec![ApiResponse {
        code: 201,
        body: json!({"metadata": {"resourceVersion": "42"}}),
        events: vec![],
    }];
    let req = ApiRequest::Watch {
        api_group: None,
        resource: "pods".into(),
        namespace: "d".into(),
        resource_version: Some("$rv:0".into()),
        label_selector: None,
        send_initial_events: false,
    };
    match resolve_placeholders(&req, &prior) {
        ApiRequest::Watch {
            resource_version, ..
        } => assert_eq!(resource_version.as_deref(), Some("42")),
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Seeded differential sweep: model (reference) vs RustKube handler.
// ---------------------------------------------------------------------------

fn gen_request(rng: &mut DstRng, responses: &[ApiResponse]) -> ApiRequest {
    let names = ["a", "b", "c"];
    let name = (*rng.choose(&names).unwrap()).to_owned();
    let tier = if rng.gen_bool() { "fe" } else { "be" };
    let (res, ns) = ("configmaps".to_owned(), "dst".to_owned());
    let rv_steps: Vec<usize> = responses
        .iter()
        .enumerate()
        .filter(|(_, r)| r.body_rv().is_some())
        .map(|(i, _)| i)
        .collect();
    let pick_rv = |rng: &mut DstRng| rng.choose(&rv_steps).map(|i| format!("$rv:{i}"));
    let selector = |rng: &mut DstRng| match rng.gen_index(4) {
        0 => None,
        1 => Some("tier=be".to_owned()),
        2 => Some("tier=fe".to_owned()),
        _ => Some("tier in (be),!legacy".to_owned()),
    };
    match rng.gen_index(12) {
        0 | 1 => ApiRequest::Create {
            api_group: None,
            resource: res,
            namespace: ns,
            name: None,
            subresource: None,
            body: json!({"metadata": {"name": name, "labels": {"tier": tier}}, "data": {"n": rng.gen_range(0..100)}}),
        },
        2 => ApiRequest::Get {
            api_group: None,
            resource: res,
            namespace: ns,
            name,
            subresource: None,
        },
        3 | 4 => {
            let mut meta = json!({"name": name, "labels": {"tier": tier}});
            if let Some(rv) = pick_rv(rng).filter(|_| rng.chance(3, 4)) {
                meta["resourceVersion"] = json!(rv);
            }
            ApiRequest::Update {
                api_group: None,
                resource: res,
                namespace: ns,
                name,
                subresource: None,
                body: json!({"metadata": meta, "data": {"n": rng.gen_range(0..100)}}),
            }
        }
        5 | 6 => ApiRequest::Delete {
            api_group: None,
            resource: res,
            namespace: ns,
            name,
            subresource: None,
            resource_version: pick_rv(rng).filter(|_| rng.gen_bool()),
        },
        7 => ApiRequest::List {
            api_group: None,
            resource: res,
            namespace: ns,
            label_selector: selector(rng),
        },
        8..=10 => match pick_rv(rng) {
            Some(rv) if rng.chance(4, 5) => ApiRequest::Watch {
                api_group: None,
                resource: res,
                namespace: ns,
                resource_version: Some(rv),
                label_selector: selector(rng),
                send_initial_events: false,
            },
            _ => ApiRequest::Watch {
                api_group: None,
                resource: res,
                namespace: ns,
                resource_version: None,
                label_selector: selector(rng),
                send_initial_events: true,
            },
        },
        _ => ApiRequest::Compact,
    }
}

fn differential(ctx: &mut DstCtx) -> Result<(), String> {
    // Record a transcript against the reference model, generating each request from
    // the responses seen so far.
    let mut model = K8sModelOracle::new();
    let mut responses = Vec::new();
    let mut steps = Vec::new();
    for _ in 0..(40 + ctx.rng.gen_index(40)) {
        let req = gen_request(&mut ctx.rng, &responses);
        let resp = model.handle(&resolve_placeholders(&req, &responses));
        ctx.trace.push(format!(
            "{} -> {}",
            serde_json::to_string(&req).unwrap_or_default(),
            resp.code
        ));
        let codes = (
            resp.code,
            resp.events
                .iter()
                .map(|e| e.kind.as_str())
                .collect::<Vec<_>>(),
        );
        dst_sometimes!(
            codes.0 == 409 && matches!(req, ApiRequest::Update { .. }),
            "differential: CAS 409 Conflict exercised"
        );
        dst_sometimes!(
            codes.0 == 409 && matches!(req, ApiRequest::Create { .. }),
            "differential: 409 AlreadyExists exercised"
        );
        dst_sometimes!(codes.0 == 404, "differential: 404 NotFound exercised");
        dst_sometimes!(
            codes.1.contains(&"ERROR"),
            "differential: 410 Expired exercised"
        );
        dst_sometimes!(
            codes.1.contains(&"BOOKMARK"),
            "differential: WatchList bookmark exercised"
        );
        dst_sometimes!(
            matches!(
                &req,
                ApiRequest::Watch {
                    label_selector: Some(_),
                    send_initial_events: false,
                    ..
                }
            ) && codes.1.contains(&"DELETED"),
            "differential: selector watch DELETED exercised"
        );
        responses.push(resp.clone());
        steps.push(GoldenStep {
            note: String::new(),
            request: req,
            response: resp,
        });
    }
    let t = GoldenTranscript {
        name: format!("differential-seed-{}", ctx.seed),
        source: "K8sModelOracle".into(),
        description: String::new(),
        steps,
    };
    // Replay against RustKube over a store with seeded latency.
    let store = SimKvStore::new(ctx.fork_rng(9), ctx.trace.clone(), FaultPlan::none());
    let report = replay(
        &t,
        &mut StoreBackedApi::new(store),
        ReplayOptions {
            fixed_width_rv: true,
        },
    );
    dst_always!(
        report.is_clean(),
        "RustKube handler matches the reference model",
        "{}",
        report.render()
    );
    Ok(())
}

#[test]
fn compat_differential_model_vs_rustkube() {
    Sweep::new("compat_differential_model_vs_rustkube")
        .expect_sometimes(&[
            "differential: CAS 409 Conflict exercised",
            "differential: 409 AlreadyExists exercised",
            "differential: 404 NotFound exercised",
            "differential: 410 Expired exercised",
            "differential: WatchList bookmark exercised",
            "differential: selector watch DELETED exercised",
        ])
        .run(differential);
}
