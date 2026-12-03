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

use rk_dst::oracle::{ApiResponse, GoldenStep, ReplayOptions, WatchRecord, normalize_run, replay, resolve_placeholders};
use rk_dst::{ApiHandler, ApiRequest, DstCtx, DstRng, FaultPlan, GoldenTranscript, K8sModelOracle, SimKvStore, StoreBackedApi, Sweep, dst_always, dst_sometimes};
use serde_json::json;

const CRUD: &str = include_str!("golden/configmap_crud.json");
const WATCH: &str = include_str!("golden/watch_semantics.json");

fn rustkube() -> StoreBackedApi<SimKvStore> {
    StoreBackedApi::new(SimKvStore::quiet())
}

fn assert_clean<H: ApiHandler>(raw: &str, handler: &mut H, fixed_width: bool) {
    let t = GoldenTranscript::from_json(raw).expect("valid transcript");
    let report = replay(&t, handler, ReplayOptions { fixed_width_rv: fixed_width });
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
fn status_codes_and_rv_progression_are_checked() {
    let t = GoldenTranscript::from_json(CRUD).unwrap();
    let codes: Vec<u16> = t.steps.iter().map(|s| s.response.code).collect();
    assert_eq!(codes, [201, 409, 200, 200, 409, 404, 200, 409, 200, 404]);
    let report = replay(&t, &mut rustkube(), ReplayOptions { fixed_width_rv: true });
    let rv = |i: usize| report.actual[i].body_rv().unwrap().parse::<u64>().unwrap();
    assert!(rv(3) > rv(0), "update RV must exceed create RV");
    assert_eq!(rv(0), rk_store_api::INITIAL_REVISION + 1);
    assert_eq!(report.actual[0].body_rv().unwrap().len(), 13, "fixed-width RV (ADR-013)");
}

/// A handler that "loses" CAS conflicts (returns 200 instead of 409).
struct LostUpdateBug(StoreBackedApi<SimKvStore>);

impl ApiHandler for LostUpdateBug {
    fn handle(&mut self, req: &ApiRequest) -> ApiResponse {
        let mut r = self.0.handle(req);
        if r.code == 409 && matches!(req, ApiRequest::Update { .. }) {
            r = ApiResponse { code: 200, body: json!({"kind": "ConfigMap"}), events: vec![] };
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
    let d = report.diffs.iter().find(|d| d.path == "/code").expect("code diff");
    assert_eq!((d.step, d.expected.clone(), d.actual.clone()), (4, json!(409), json!(200)));
    assert!(report.diffs.iter().any(|d| d.path == "/body/reason" && d.expected == json!("Conflict")));
    println!("{}", report.render());
}

#[test]
fn diff_detects_watch_sequence_regressions() {
    let t = GoldenTranscript::from_json(WATCH).unwrap();
    let report = replay(&t, &mut WatchBug(rustkube()), ReplayOptions::default());
    assert!(report.diffs.iter().any(|d| d.step == 4 && d.path == "/events/0/type"), "{}", report.render());
    assert!(report.diffs.iter().any(|d| d.step == 8 && d.path == "/events"), "{}", report.render());
}

#[test]
fn rv_normalisation_ignores_absolute_values_but_not_order() {
    let obj = |rv: &str| ApiResponse { code: 200, body: json!({"kind": "ConfigMap", "metadata": {"name": "x", "resourceVersion": rv, "uid": rv}}), events: vec![] };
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
    let prior = vec![ApiResponse { code: 201, body: json!({"metadata": {"resourceVersion": "42"}}), events: vec![] }];
    let req = ApiRequest::Watch { resource: "pods".into(), namespace: "d".into(), resource_version: Some("$rv:0".into()), label_selector: None, send_initial_events: false };
    match resolve_placeholders(&req, &prior) {
        ApiRequest::Watch { resource_version, .. } => assert_eq!(resource_version.as_deref(), Some("42")),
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
    let rv_steps: Vec<usize> = responses.iter().enumerate().filter(|(_, r)| r.body_rv().is_some()).map(|(i, _)| i).collect();
    let pick_rv = |rng: &mut DstRng| rng.choose(&rv_steps).map(|i| format!("$rv:{i}"));
    let selector = |rng: &mut DstRng| match rng.gen_index(4) {
        0 => None,
        1 => Some("tier=be".to_owned()),
        2 => Some("tier=fe".to_owned()),
        _ => Some("tier in (be),!legacy".to_owned()),
    };
    match rng.gen_index(12) {
        0 | 1 => ApiRequest::Create { resource: res, namespace: ns, body: json!({"metadata": {"name": name, "labels": {"tier": tier}}, "data": {"n": rng.gen_range(0..100)}}) },
        2 => ApiRequest::Get { resource: res, namespace: ns, name },
        3 | 4 => {
            let mut meta = json!({"name": name, "labels": {"tier": tier}});
            if let Some(rv) = pick_rv(rng).filter(|_| rng.chance(3, 4)) {
                meta["resourceVersion"] = json!(rv);
            }
            ApiRequest::Update { resource: res, namespace: ns, name, body: json!({"metadata": meta, "data": {"n": rng.gen_range(0..100)}}) }
        }
        5 | 6 => ApiRequest::Delete { resource: res, namespace: ns, name, resource_version: pick_rv(rng).filter(|_| rng.gen_bool()) },
        7 => ApiRequest::List { resource: res, namespace: ns, label_selector: selector(rng) },
        8..=10 => match pick_rv(rng) {
            Some(rv) if rng.chance(4, 5) => ApiRequest::Watch { resource: res, namespace: ns, resource_version: Some(rv), label_selector: selector(rng), send_initial_events: false },
            _ => ApiRequest::Watch { resource: res, namespace: ns, resource_version: None, label_selector: selector(rng), send_initial_events: true },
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
        ctx.trace.push(format!("{} -> {}", serde_json::to_string(&req).unwrap_or_default(), resp.code));
        let codes = (resp.code, resp.events.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>());
        dst_sometimes!(codes.0 == 409 && matches!(req, ApiRequest::Update { .. }), "differential: CAS 409 Conflict exercised");
        dst_sometimes!(codes.0 == 409 && matches!(req, ApiRequest::Create { .. }), "differential: 409 AlreadyExists exercised");
        dst_sometimes!(codes.0 == 404, "differential: 404 NotFound exercised");
        dst_sometimes!(codes.1.contains(&"ERROR"), "differential: 410 Expired exercised");
        dst_sometimes!(codes.1.contains(&"BOOKMARK"), "differential: WatchList bookmark exercised");
        dst_sometimes!(
            matches!(&req, ApiRequest::Watch { label_selector: Some(_), send_initial_events: false, .. }) && codes.1.contains(&"DELETED"),
            "differential: selector watch DELETED exercised"
        );
        responses.push(resp.clone());
        steps.push(GoldenStep { note: String::new(), request: req, response: resp });
    }
    let t = GoldenTranscript { name: format!("differential-seed-{}", ctx.seed), source: "K8sModelOracle".into(), description: String::new(), steps };
    // Replay against RustKube over a store with seeded latency.
    let store = SimKvStore::new(ctx.fork_rng(9), ctx.trace.clone(), FaultPlan::none());
    let report = replay(&t, &mut StoreBackedApi::new(store), ReplayOptions { fixed_width_rv: true });
    dst_always!(report.is_clean(), "RustKube handler matches the reference model", "{}", report.render());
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
