//! PodDisruptionBudget status against a reference model under a seeded
//! schedule (upstream `TestPDBWithScaleSubresource`, `TestEmptySelector`,
//! `TestSelectorsForPodsWithoutLabels`, `TestStalePodDisruption`; the
//! eviction side is `rk-apiserver`'s).
//!
//! Each round mutates the world — a pod's readiness flips, a pod is added,
//! deleted outright or left terminating behind a finalizer, the ReplicaSet
//! scale changes, or the controller manager restarts — and then the budget's
//! status must settle on the upstream `getExpectedPodCount` +
//! `countHealthyPods` + `updatePdbStatus` model: `expectedPods`,
//! `desiredHealthy`, `currentHealthy`, `disruptionsAllowed =
//! max(0, currentHealthy - desiredHealthy)` (zero when nothing is
//! expected), and a matching `DisruptionAllowed` condition.

use std::time::Duration;

use rk_api_apps::ReplicaSet;
use rk_api_core::Pod;
use rk_api_meta::IntOrString;
use rk_api_policy::PodDisruptionBudget;
use rk_controller_manager::ControllerName;

use super::{Chaos, is_ready, seeds};

const NS: &str = "dst-pdb";
const HOLD: &str = "dst.rustkube.io/hold";

#[derive(Clone, Copy, Debug)]
enum Budget {
    MinInt(i32),
    MinPct(i32),
    MaxInt(i32),
    MaxPct(i32),
}

impl Budget {
    fn spec(self) -> (Option<IntOrString>, Option<IntOrString>) {
        match self {
            Self::MinInt(n) => (Some(IntOrString::from(n)), None),
            Self::MinPct(p) => (Some(IntOrString::from(format!("{p}%"))), None),
            Self::MaxInt(n) => (None, Some(IntOrString::from(n))),
            Self::MaxPct(p) => (None, Some(IntOrString::from(format!("{p}%")))),
        }
    }
}

/// `GetScaledValueFromIntOrPercent(pct%, total, roundUp=true)`.
fn ceil_pct(pct: i32, total: i32) -> i32 {
    (pct * total + 99) / 100
}

/// `(expectedPods, desiredHealthy, currentHealthy, disruptionsAllowed)`.
fn model(budget: Budget, pods: &[Pod], scale: i32) -> (i32, i32, i32, i32) {
    let selected = i32::try_from(pods.len()).unwrap();
    // Every selected pod is controlled by the one ReplicaSet, so the
    // controller-scale sum is its scale whenever any pod exists.
    let scale_sum = if pods.is_empty() { 0 } else { scale };
    let (expected, desired) = match budget {
        Budget::MinInt(n) => (selected, n),
        Budget::MinPct(p) => (scale_sum, ceil_pct(p, scale_sum)),
        Budget::MaxInt(n) => (scale_sum, (scale_sum - n).max(0)),
        Budget::MaxPct(p) => (scale_sum, (scale_sum - ceil_pct(p, scale_sum)).max(0)),
    };
    let healthy = pods
        .iter()
        .filter(|p| p.metadata.deletion_timestamp.is_none() && is_ready(p))
        .count();
    let healthy = i32::try_from(healthy).unwrap();
    let allowed = if expected <= 0 {
        0
    } else {
        (healthy - desired).max(0)
    };
    (expected, desired, healthy, allowed)
}

fn status_gap(server: &super::FakeServer, budget: Budget, scale: i32) -> Result<(), String> {
    let pods: Vec<Pod> = server
        .list::<Pod>(Some(NS))
        .into_iter()
        .filter(|p| p.metadata.label("app") == Some("front"))
        .collect();
    let want = model(budget, &pods, scale);
    let Some(b) = server.get::<PodDisruptionBudget>(NS, "budget") else {
        return Err("budget missing".to_owned());
    };
    let st = &b.status;
    let got = (
        st.expected_pods,
        st.desired_healthy,
        st.current_healthy,
        st.disruptions_allowed,
    );
    let cond_ok = st.conditions.iter().any(|c| {
        c.type_ == "DisruptionAllowed"
            && (c.status == "True") == (want.3 > 0)
            && c.reason
                == if want.3 > 0 {
                    "SufficientPods"
                } else {
                    "InsufficientPods"
                }
    });
    if st.observed_generation == b.metadata.generation && got == want && cond_ok {
        Ok(())
    } else {
        Err(format!(
            "{budget:?} scale {scale}: got {got:?} (conditions {:?}), model {want:?}",
            st.conditions
        ))
    }
}

async fn add_pod(c: &mut Chaos, rs_uid: &str, n: usize, terminating_capable: bool) {
    let owner = super::super::controller_ref_to("ReplicaSet", "apps/v1", "front", rs_uid);
    let mut p = super::super::owned_pod(NS, &format!("front-{n}"), "front", Some(owner));
    if terminating_capable {
        p.metadata.finalizers = vec![HOLD.to_owned()];
    }
    let p = c.server.create_now(p);
    c.note(format!(
        "add {} (finalizer: {terminating_capable})",
        p.metadata.name
    ));
    if c.rng.chance(600) {
        c.make_ready(p).await;
    }
}

async fn mutate(c: &mut Chaos, rs_uid: &str, next: &mut usize, scale: &mut i32) {
    let pods: Vec<Pod> = c.live_pods();
    match c.rng.below(100) {
        0..=29 => {
            if let Some(p) = c.rng.pick(&pods).cloned() {
                if is_ready(&p) {
                    c.make_unready(p).await;
                } else {
                    c.make_ready(p).await;
                }
            }
        }
        30..=49 => {
            *next += 1;
            let fin = c.rng.chance(400);
            add_pod(c, rs_uid, *next, fin).await;
        }
        50..=64 => {
            if let Some(p) = c.rng.pick(&pods).cloned() {
                c.delete_pod(&p.metadata.name).await;
            }
        }
        65..=79 => {
            let s = c.rng.range(0, 6);
            super::super::update_retry::<ReplicaSet, _>(&c.server, NS, "front", |rs| {
                rs.spec.replicas = Some(s);
            });
            *scale = s;
            c.note(format!("scale ReplicaSet to {s}"));
        }
        80..=89 => c.restart().await,
        _ => c.toggle_pod_watch(),
    }
}

async fn run_seed(seed: u64) {
    let mut c = Chaos::new(seed, NS, &[ControllerName::Disruption]).await;
    let budget = match c.rng.below(4) {
        0 => Budget::MinInt(c.rng.range(0, 5)),
        1 => Budget::MinPct(25 * c.rng.range(0, 4)),
        2 => Budget::MaxInt(c.rng.range(0, 3)),
        _ => Budget::MaxPct(25 * c.rng.range(0, 4)),
    };
    let mut scale = c.rng.range(0, 6);
    let mut rs = ReplicaSet {
        metadata: super::super::meta(NS, "front"),
        ..ReplicaSet::default()
    };
    rs.spec.replicas = Some(scale);
    rs.spec.selector = super::super::selector("front");
    let rs = c.server.create_now(rs);
    let mut next = 0;
    for _ in 0..c.rng.range(0, 5) {
        next += 1;
        let fin = c.rng.chance(300);
        add_pod(&mut c, &rs.metadata.uid, next, fin).await;
    }
    let (min, max) = budget.spec();
    c.server
        .create_now(super::super::pdb(NS, "budget", "front", min, max));
    c.note(format!("{budget:?} scale {scale}"));
    for round in 0..12 {
        for _ in 0..c.rng.range(1, 3) {
            mutate(&mut c, &rs.metadata.uid, &mut next, &mut scale).await;
        }
        c.release_pod_watch();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            match status_gap(&c.server, budget, scale) {
                Ok(()) => break,
                Err(gap) if std::time::Instant::now() > deadline => {
                    c.fail(&format!(
                        "round {round}: status never matched the model: {gap}"
                    ));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    }
    // Let terminating pods go so the namespace can be torn down cleanly.
    for p in c.server.list::<Pod>(Some(NS)) {
        if p.metadata.finalizers.iter().any(|f| f == HOLD) {
            super::super::update_retry::<Pod, _>(&c.server, NS, &p.metadata.name, |p| {
                p.metadata.finalizers.retain(|f| f != HOLD);
            });
        }
    }
    c.shutdown().await;
}

/// Budget status converges to the upstream model after every round.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dst_pdb_status_matches_model_under_chaos() {
    for seed in seeds(0x5EED_0DB0, 6) {
        run_seed(seed).await;
    }
}
