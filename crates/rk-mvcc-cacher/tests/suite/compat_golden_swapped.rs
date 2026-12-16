//! Kubernetes compatibility against the real [`MvccCacher`]:
//!
//! * the upstream-shaped golden transcripts from `crates/rk-dst/tests/golden/` replayed
//!   through `rk_dst::StoreBackedApi<MvccCacher>` must diff clean against the recorded
//!   responses (status codes, reasons, Status bodies, watch event sequences incl.
//!   `410 Expired` and the WatchList `initial-events-end` bookmark, 13-digit RVs);
//! * deliberately broken handlers over `MvccCacher` must be caught by the diff;
//! * a seeded differential sweep records random request sequences against the
//!   reference `K8sModelOracle` and replays them against `MvccCacher`, both bare and
//!   behind the simulator's seeded latency adapter.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common::DstMvcc;
use rk_dst::oracle::{
    ApiResponse, GoldenStep, ReplayOptions, WatchRecord, replay, resolve_placeholders,
};
use rk_dst::{
    ApiHandler, ApiRequest, DstCtx, DstRng, FaultPlan, GoldenTranscript, K8sModelOracle,
    StoreBackedApi, Sweep, dst_always, dst_sometimes,
};
use rk_mvcc_cacher::MvccCacher;
use serde_json::json;

const CRUD: &str = include_str!("../../../rk-dst/tests/golden/configmap_crud.json");
const WATCH: &str = include_str!("../../../rk-dst/tests/golden/watch_semantics.json");

fn rustkube() -> StoreBackedApi<MvccCacher> {
    StoreBackedApi::new(MvccCacher::new())
}

fn assert_clean<H: ApiHandler>(raw: &str, handler: &mut H) {
    let t = GoldenTranscript::from_json(raw).expect("valid transcript");
    let report = replay(
        &t,
        handler,
        ReplayOptions {
            fixed_width_rv: true,
        },
    );
    assert!(report.is_clean(), "{}", report.render());
}

#[test]
fn golden_configmap_crud_mvcc_cacher() {
    assert_clean(CRUD, &mut rustkube());
}

#[test]
fn golden_watch_semantics_mvcc_cacher() {
    assert_clean(WATCH, &mut rustkube());
}

#[test]
fn golden_status_codes_and_fixed_width_rv() {
    let t = GoldenTranscript::from_json(CRUD).unwrap();
    let report = replay(
        &t,
        &mut rustkube(),
        ReplayOptions {
            fixed_width_rv: true,
        },
    );
    let codes: Vec<u16> = report.actual.iter().map(|r| r.code).collect();
    assert_eq!(codes, [201, 409, 200, 200, 409, 404, 200, 409, 200, 404]);
    let rv = |i: usize| report.actual[i].body_rv().unwrap().parse::<u64>().unwrap();
    assert_eq!(rv(0), rk_store_api::INITIAL_REVISION + 1);
    assert!(rv(3) > rv(0));
    assert_eq!(
        report.actual[0].body_rv().unwrap().len(),
        13,
        "fixed-width RV (ADR-013)"
    );
}

/// Loses CAS conflicts (200 instead of 409).
struct LostUpdateBug(StoreBackedApi<MvccCacher>);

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

/// Selector-exit as MODIFIED and drops the 410 ERROR event.
struct WatchBug(StoreBackedApi<MvccCacher>);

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
fn diff_catches_regressions_over_mvcc_cacher() {
    let t = GoldenTranscript::from_json(CRUD).unwrap();
    let report = replay(&t, &mut LostUpdateBug(rustkube()), ReplayOptions::default());
    assert!(
        report
            .diffs
            .iter()
            .any(|d| d.path == "/code" && d.step == 4),
        "{}",
        report.render()
    );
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

// ---------------------------------------------------------------------------
// Seeded differential sweep: reference model vs MvccCacher.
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
    let mut model = K8sModelOracle::new();
    let mut responses = Vec::new();
    let mut steps = Vec::new();
    for _ in 0..(40 + ctx.rng.gen_index(40)) {
        let req = gen_request(&mut ctx.rng, &responses);
        let resp = model.handle(&resolve_placeholders(&req, &responses));
        let kinds: Vec<&str> = resp.events.iter().map(|e| e.kind.as_str()).collect();
        dst_sometimes!(
            resp.code == 409 && matches!(req, ApiRequest::Update { .. }),
            "differential: CAS 409 Conflict exercised"
        );
        dst_sometimes!(resp.code == 404, "differential: 404 NotFound exercised");
        dst_sometimes!(
            kinds.contains(&"ERROR"),
            "differential: 410 Expired exercised"
        );
        dst_sometimes!(
            kinds.contains(&"BOOKMARK"),
            "differential: WatchList bookmark exercised"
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
    let bare = replay(
        &t,
        &mut StoreBackedApi::new(MvccCacher::new()),
        ReplayOptions {
            fixed_width_rv: true,
        },
    );
    dst_always!(
        bare.is_clean(),
        "MvccCacher handler matches the reference model",
        "{}",
        bare.render()
    );
    let store = DstMvcc::new(
        MvccCacher::new(),
        ctx.fork_rng(9),
        ctx.trace.clone(),
        FaultPlan::none(),
    );
    let slow = replay(
        &t,
        &mut StoreBackedApi::new(store),
        ReplayOptions {
            fixed_width_rv: true,
        },
    );
    dst_always!(
        slow.is_clean(),
        "MvccCacher behind seeded latency matches the reference model",
        "{}",
        slow.render()
    );
    Ok(())
}

#[test]
fn compat_differential_model_vs_mvcc_cacher() {
    Sweep::new("compat_differential_model_vs_mvcc_cacher")
        .expect_sometimes(&[
            "differential: CAS 409 Conflict exercised",
            "differential: 404 NotFound exercised",
            "differential: 410 Expired exercised",
            "differential: WatchList bookmark exercised",
        ])
        .run(differential);
}
