//! Golden-transcript replay (all 7 upstream fixtures) and the seeded
//! `K8sModelOracle` differential sweep against `ApiPipeline<MvccCacher>` and
//! `ApiPipeline<SimKvStore>`.

use rk_dst::oracle::{ApiResponse, GoldenStep, ReplayOptions, replay, resolve_placeholders};
use rk_dst::{
    ApiHandler, ApiRequest, DstCtx, DstRng, FaultPlan, GoldenTranscript, K8sModelOracle,
    SimKvStore, Sweep, dst_always, dst_sometimes,
};
use rk_mvcc_cacher::MvccCacher;
use serde_json::json;

use crate::common::{RestAdapter, golden_pipeline};

const GOLDEN: [(&str, &str); 7] = [
    (
        "configmap_crud",
        include_str!("../../../rk-dst/tests/golden/configmap_crud.json"),
    ),
    (
        "watch_semantics",
        include_str!("../../../rk-dst/tests/golden/watch_semantics.json"),
    ),
    (
        "watchlist",
        include_str!("../../../rk-dst/tests/golden/watchlist.json"),
    ),
    (
        "compaction_410",
        include_str!("../../../rk-dst/tests/golden/compaction_410.json"),
    ),
    (
        "pods_status",
        include_str!("../../../rk-dst/tests/golden/pods_status.json"),
    ),
    (
        "binding",
        include_str!("../../../rk-dst/tests/golden/binding.json"),
    ),
    (
        "eviction",
        include_str!("../../../rk-dst/tests/golden/eviction.json"),
    ),
];

fn assert_clean<H: ApiHandler>(name: &str, raw: &str, h: &mut H) {
    let t = GoldenTranscript::from_json(raw).expect("valid transcript");
    let report = replay(
        &t,
        h,
        ReplayOptions {
            fixed_width_rv: true,
        },
    );
    assert!(report.is_clean(), "{name}: {}", report.render());
}

#[test]
fn golden_transcripts_replay_clean_on_mvcc_cacher() {
    for (name, raw) in GOLDEN {
        assert_clean(
            name,
            raw,
            &mut RestAdapter::new(golden_pipeline(MvccCacher::new(), true)),
        );
    }
}

#[test]
fn golden_transcripts_replay_clean_on_sim_store() {
    for (name, raw) in GOLDEN {
        assert_clean(
            name,
            raw,
            &mut RestAdapter::new(golden_pipeline(SimKvStore::quiet(), true)),
        );
    }
}

/// Request generator mirrored from `rk-dst/tests/compat_golden_oracle.rs`.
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
            body: json!({"metadata": {"name": name, "labels": {"tier": tier}}, "data": {"n": rng.gen_range(0..100).to_string()}}),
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
                body: json!({"metadata": meta, "data": {"n": rng.gen_range(0..100).to_string()}}),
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

fn record(ctx: &mut DstCtx) -> GoldenTranscript {
    let mut model = K8sModelOracle::new();
    let mut responses = Vec::new();
    let mut steps = Vec::new();
    for _ in 0..(40 + ctx.rng.gen_index(40)) {
        let req = gen_request(&mut ctx.rng, &responses);
        let resp = model.handle(&resolve_placeholders(&req, &responses));
        let kinds: Vec<&str> = resp.events.iter().map(|e| e.kind.as_str()).collect();
        dst_sometimes!(
            resp.code == 409 && matches!(req, ApiRequest::Update { .. }),
            "apiserver differential: CAS 409 Conflict exercised"
        );
        dst_sometimes!(
            resp.code == 404,
            "apiserver differential: 404 NotFound exercised"
        );
        dst_sometimes!(
            kinds.contains(&"ERROR"),
            "apiserver differential: 410 Expired exercised"
        );
        dst_sometimes!(
            kinds.contains(&"BOOKMARK"),
            "apiserver differential: WatchList bookmark exercised"
        );
        dst_sometimes!(
            matches!(
                &req,
                ApiRequest::Watch {
                    label_selector: Some(_),
                    send_initial_events: false,
                    ..
                }
            ) && kinds.contains(&"DELETED"),
            "apiserver differential: selector watch DELETED exercised"
        );
        responses.push(resp.clone());
        steps.push(GoldenStep {
            note: String::new(),
            request: req,
            response: resp,
        });
    }
    GoldenTranscript {
        name: format!("apiserver-differential-seed-{}", ctx.seed),
        source: "K8sModelOracle".into(),
        description: String::new(),
        steps,
    }
}

fn differential(ctx: &mut DstCtx) -> Result<(), String> {
    let t = record(ctx);
    let opts = ReplayOptions {
        fixed_width_rv: true,
    };
    let mvcc = replay(
        &t,
        &mut RestAdapter::new(golden_pipeline(MvccCacher::new(), false)),
        opts,
    );
    dst_always!(
        mvcc.is_clean(),
        "ApiPipeline<MvccCacher> matches the reference model",
        "{}",
        mvcc.render()
    );
    let store = SimKvStore::new(ctx.fork_rng(9), ctx.trace.clone(), FaultPlan::none());
    let sim = replay(
        &t,
        &mut RestAdapter::new(golden_pipeline(store, false)),
        opts,
    );
    dst_always!(
        sim.is_clean(),
        "ApiPipeline<SimKvStore> matches the reference model",
        "{}",
        sim.render()
    );
    Ok(())
}

#[test]
fn oracle_differential_sweep_mvcc_and_sim_store() {
    Sweep::new("apiserver_oracle_differential")
        .expect_sometimes(&[
            "apiserver differential: CAS 409 Conflict exercised",
            "apiserver differential: 404 NotFound exercised",
            "apiserver differential: 410 Expired exercised",
            "apiserver differential: WatchList bookmark exercised",
            "apiserver differential: selector watch DELETED exercised",
        ])
        .run(differential);
}
