//! Deployment + ReplicaSet under a chaos schedule (upstream
//! `TestDeploymentRollingUpdate`, `TestScaledRolloutDeployment`,
//! `TestDeletingAndFailedPods`, `TestReadyAndAvailableReplicas`,
//! `TestRollingUpdateAndProportionalScalingForDeploymentPodReplacement`).
//!
//! Oracles:
//! * **surge** — on every ReplicaSet write, the `spec.replicas` sum over the
//!   Deployment's ReplicaSets never exceeds `replicas + maxSurge`, through
//!   overlapping rollouts (rollover), pod failures, readiness flaps, delayed
//!   pod watches and controller restarts;
//! * **no over-creation** — on every pod write, a ReplicaSet never controls
//!   more active pods than the largest `spec.replicas` it ever had (the
//!   create expectations hold across delayed watches and restarts);
//! * **convergence** — once the schedule stops and pods go Ready, the last
//!   template is rolled out completely: `replicas` available pods of the new
//!   ReplicaSet, every old ReplicaSet at zero, revision annotations in step.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rk_api_apps::{Deployment, DeploymentStrategy, ReplicaSet, RollingUpdateDeployment};
use rk_api_core::Pod;
use rk_api_meta::IntOrString;
use rk_controller_manager::ControllerName;
use rk_controller_manager::deployment::util::{POD_TEMPLATE_HASH_LABEL, REVISION_ANNOTATION};

use super::{Chaos, controller_uid, is_ready, is_terminal, seeds};

const NS: &str = "dst-deploy";
const IMAGES: [&str; 3] = ["v1", "v2", "v3"];

/// Installs the surge and no-over-creation observers.
fn install_oracles(c: &Chaos, d_uid: &str, replicas: i32, surge: i32) {
    let max_spec: Arc<Mutex<HashMap<String, i32>>> = Arc::default();
    {
        let (v, max_spec, d_uid) = (
            c.violations.clone(),
            Arc::clone(&max_spec),
            d_uid.to_owned(),
        );
        c.server.set_rs_observer(move |rss| {
            let mine: Vec<&ReplicaSet> = rss
                .iter()
                .filter(|r| {
                    r.metadata.namespace == NS
                        && controller_uid(&r.metadata) == Some(d_uid.as_str())
                })
                .collect();
            let sum: i32 = mine.iter().map(|r| r.spec.replicas.unwrap_or(1)).sum();
            if sum > replicas + surge {
                v.push(format!(
                    "surge: sum(spec.replicas)={sum} > {replicas}+{surge}: {:?}",
                    mine.iter()
                        .map(|r| (r.metadata.name.as_str(), r.spec.replicas))
                        .collect::<Vec<_>>()
                ));
            }
            let mut m = max_spec.lock().unwrap();
            for r in &mine {
                let e = m.entry(r.metadata.uid.clone()).or_insert(0);
                *e = (*e).max(r.spec.replicas.unwrap_or(1));
            }
        });
    }
    let (v, server) = (c.violations.clone(), c.server.clone());
    c.server.set_observer(move |pods| {
        let mut active: HashMap<&str, usize> = HashMap::new();
        for p in pods
            .iter()
            .filter(|p| p.metadata.namespace == NS && !is_terminal(p))
        {
            if let Some(uid) = controller_uid(&p.metadata) {
                *active.entry(uid).or_default() += 1;
            }
        }
        if active.is_empty() {
            return;
        }
        let current: HashMap<String, i32> = server
            .list::<ReplicaSet>(Some(NS))
            .into_iter()
            .map(|r| (r.metadata.uid.clone(), r.spec.replicas.unwrap_or(1)))
            .collect();
        let m = max_spec.lock().unwrap();
        for (uid, n) in active {
            let bound = m
                .get(uid)
                .copied()
                .unwrap_or(0)
                .max(current.get(uid).copied().unwrap_or(0));
            if i32::try_from(n).unwrap() > bound {
                v.push(format!(
                    "over-creation: ReplicaSet {uid} controls {n} active pods > max spec {bound}"
                ));
            }
        }
    });
}

fn set_image(c: &Chaos, image: &str) {
    super::super::update_retry::<Deployment, _>(&c.server, NS, "web", |d| {
        if let Some(cs) = d.spec.template.spec.containers.as_mut() {
            for k in cs.iter_mut() {
                image.clone_into(&mut k.image);
            }
        }
    });
}

async fn step(c: &mut Chaos, image: &mut &'static str, rollouts: &mut u32) {
    let pods = c.live_pods();
    let roll = c.rng.below(100);
    match roll {
        0..=34 => {
            let cands: Vec<Pod> = pods
                .iter()
                .filter(|p| !is_terminal(p) && !is_ready(p))
                .cloned()
                .collect();
            if let Some(p) = c.rng.pick(&cands).cloned() {
                c.make_ready(p).await;
            }
        }
        35..=44 => {
            let cands: Vec<Pod> = pods.iter().filter(|p| is_ready(p)).cloned().collect();
            if let Some(p) = c.rng.pick(&cands).cloned() {
                c.make_unready(p).await;
            }
        }
        45..=52 => {
            let cands: Vec<Pod> = pods.iter().filter(|p| !is_terminal(p)).cloned().collect();
            if let Some(p) = c.rng.pick(&cands).cloned() {
                c.terminate(p, "Failed", 1).await;
            }
        }
        53..=59 => {
            if let Some(p) = c.rng.pick(&pods).cloned() {
                c.delete_pod(&p.metadata.name).await;
            }
        }
        60..=67 => c.toggle_pod_watch(),
        68..=71 => c.restart().await,
        72..=78 if *rollouts < 6 => {
            let next = *c.rng.pick(&IMAGES).unwrap();
            if next != *image {
                set_image(c, next);
                *image = next;
                *rollouts += 1;
                c.note(format!("rollout to {next}"));
            }
        }
        _ => {}
    }
    c.pause().await;
}

fn converged(server: &super::FakeServer, replicas: i32, image: &str) -> bool {
    if !crate::deployment_done(server, NS, "web", replicas, image) {
        return false;
    }
    let Some(d) = server.get::<Deployment>(NS, "web") else {
        return false;
    };
    let rss = crate::rs_of(server, &d);
    let Some(new_rs) = rss
        .iter()
        .find(|r| crate::image_of(&r.spec.template) == image)
    else {
        return false;
    };
    let hash = new_rs
        .metadata
        .label(POD_TEMPLATE_HASH_LABEL)
        .unwrap_or_default();
    let active: Vec<Pod> = server
        .list::<Pod>(Some(NS))
        .into_iter()
        .filter(|p| p.metadata.deletion_timestamp.is_none() && !is_terminal(p))
        .collect();
    let max_rev = rss
        .iter()
        .filter_map(|r| {
            r.metadata
                .annotation(REVISION_ANNOTATION)?
                .parse::<i64>()
                .ok()
        })
        .max();
    active.len() == usize::try_from(replicas).unwrap()
        && active
            .iter()
            .all(|p| p.metadata.label(POD_TEMPLATE_HASH_LABEL) == Some(hash) && is_ready(p))
        && new_rs
            .metadata
            .annotation(REVISION_ANNOTATION)
            .and_then(|r| r.parse::<i64>().ok())
            == max_rev
        && d.metadata.annotation(REVISION_ANNOTATION)
            == new_rs.metadata.annotation(REVISION_ANNOTATION)
}

async fn run_seed(seed: u64) {
    let mut c = Chaos::new(
        seed,
        NS,
        &[ControllerName::Deployment, ControllerName::ReplicaSet],
    )
    .await;
    let replicas = c.rng.range(1, 5);
    let surge = c.rng.range(0, 2);
    let unavailable = c.rng.range(if surge == 0 { 1 } else { 0 }, 2);
    let mut d = crate::deployment(NS, "web", replicas, "v1");
    d.spec.strategy = DeploymentStrategy {
        type_: "RollingUpdate".to_owned(),
        rolling_update: Some(Box::new(RollingUpdateDeployment {
            max_surge: Some(IntOrString::from(surge)),
            max_unavailable: Some(IntOrString::from(unavailable)),
        })),
    };
    let d = c.server.create_now(d);
    install_oracles(&c, &d.metadata.uid, replicas, surge);
    c.note(format!(
        "replicas={replicas} maxSurge={surge} maxUnavailable={unavailable}"
    ));
    let mut image = "v1";
    let mut rollouts = 0;
    for _ in 0..80 {
        step(&mut c, &mut image, &mut rollouts).await;
        c.check("during chaos");
    }
    c.converge("rollout complete", Duration::from_secs(30), |s| {
        if converged(s, replicas, image) {
            Ok(())
        } else {
            Err(format!("rollout of {image} not complete"))
        }
    })
    .await;
    c.check("after convergence");
    c.shutdown().await;
}

/// Seeded chaos schedules over rolling updates (see the module docs).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dst_deployment_rollout_bounds_hold_under_chaos_and_converge() {
    for seed in seeds(0x5EED_D000, 4) {
        run_seed(seed).await;
    }
}
