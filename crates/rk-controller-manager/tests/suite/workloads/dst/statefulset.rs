//! StatefulSet `OrderedReady` under a seeded schedule of scale changes,
//! template updates, slow kubelets and controller restarts (upstream
//! `TestSpecReplicasChange`, `TestStatefulSetAvailable`,
//! `TestDeletingPodForRollingUpdatePartition`, `TestStatefulSetPodSubdomain`,
//! `TestAutodeleteOwnerRefs`, `TestRecreateStatefulSetUpdate`).
//!
//! Oracles, on every pod write:
//! * **one at a time** — at most one live pod of the set is not Ready
//!   (creation, update and scale-down each wait for the previous pod);
//! * **ordered creation** — a pod is created only while every lower ordinal
//!   exists (a predecessor the controller itself deleted moments ago is
//!   tolerated for one cache-propagation grace period);
//! * **reverse scale-down** — a condemned ordinal (`>= replicas`) is removed
//!   only once every higher ordinal is gone;
//!
//! and after quiescence: exactly ordinals `0..replicas`, stable identity
//! (hostname, subdomain, pod-name / pod-index labels, claim volume), one
//! claim per ordinal owned per the retention policy, and a finished rollout
//! (`currentRevision == updateRevision`, every pod on it, all Ready).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rk_api_apps::{StatefulSet, StatefulSetPersistentVolumeClaimRetentionPolicy};
use rk_api_core::{PersistentVolumeClaim, Pod};
use rk_controller_manager::ControllerName;
use rk_controller_manager::workloads::history::CONTROLLER_REVISION_HASH_LABEL;
use rk_controller_manager::workloads::statefulset::{
    POD_INDEX_LABEL, POD_NAME_LABEL, parent_and_ordinal,
};

use super::{Chaos, Violations, is_ready, is_terminal, seeds};

const NS: &str = "dst-sts";
const IMAGES: [&str; 3] = ["v1", "v2", "v3"];
/// Informer propagation allowance for a predecessor the controller deleted.
const GRACE: Duration = Duration::from_millis(300);

fn ordinal(p: &Pod) -> Option<i32> {
    parent_and_ordinal(&p.metadata.name)
        .filter(|(parent, _)| *parent == "web")
        .map(|(_, o)| o)
}

#[derive(Default)]
struct Seen {
    live: BTreeSet<i32>,
    gone_at: HashMap<i32, Instant>,
}

fn install_oracles(c: &Chaos) {
    let seen: Arc<Mutex<Seen>> = Arc::default();
    let (v, server): (Violations, super::FakeServer) = (c.violations.clone(), c.server.clone());
    c.server.set_observer(move |pods| {
        let pods: Vec<&Pod> = pods
            .iter()
            .filter(|p| p.metadata.namespace == NS && !is_terminal(p) && ordinal(p).is_some())
            .collect();
        let now: BTreeMap<i32, &Pod> = pods
            .iter()
            .map(|p| (ordinal(p).unwrap_or(-1), *p))
            .collect();
        let unready: Vec<&str> = pods
            .iter()
            .filter(|p| !is_ready(p))
            .map(|p| p.metadata.name.as_str())
            .collect();
        if unready.len() > 1 {
            v.push(format!(
                "OrderedReady: {} pods not Ready at once: {unready:?}",
                unready.len()
            ));
        }
        let replicas = server
            .get::<StatefulSet>(NS, "web")
            .and_then(|s| s.spec.replicas)
            .unwrap_or(1);
        let mut s = seen.lock().unwrap();
        let t = Instant::now();
        let gone_now: Vec<i32> = s
            .live
            .iter()
            .copied()
            .filter(|o| !now.contains_key(o))
            .collect();
        for gone in gone_now {
            if gone >= replicas {
                if let Some(higher) = now.keys().find(|&&o| o > gone) {
                    v.push(format!(
                        "scale-down removed web-{gone} while web-{higher} still exists"
                    ));
                }
            }
            s.gone_at.insert(gone, t);
        }
        let created: Vec<i32> = now
            .keys()
            .copied()
            .filter(|o| !s.live.contains(o))
            .collect();
        for new in created {
            for pred in 0..new {
                let recently_gone = s
                    .gone_at
                    .get(&pred)
                    .is_some_and(|at| t.duration_since(*at) < GRACE);
                if !now.contains_key(&pred) && !recently_gone {
                    v.push(format!("web-{new} created while web-{pred} is missing"));
                }
            }
        }
        s.live = now.keys().copied().collect();
    });
}

fn set_image(c: &Chaos, image: &str) {
    super::super::update_retry::<StatefulSet, _>(&c.server, NS, "web", |s| {
        if let Some(cs) = s.spec.template.spec.containers.as_mut() {
            for k in cs.iter_mut() {
                image.clone_into(&mut k.image);
            }
        }
    });
}

async fn step(c: &mut Chaos, image: &mut &'static str, replicas: &mut i32) {
    match c.rng.below(100) {
        0..=54 => {
            let cands: Vec<Pod> = c.live_pods().into_iter().filter(|p| !is_ready(p)).collect();
            if let Some(p) = c.rng.pick(&cands).cloned() {
                c.make_ready(p).await;
            }
        }
        55..=64 => {
            let r = c.rng.range(0, 5);
            super::super::update_retry::<StatefulSet, _>(&c.server, NS, "web", |s| {
                s.spec.replicas = Some(r);
            });
            *replicas = r;
            c.note(format!("scale to {r}"));
        }
        65..=71 => {
            let next = *c.rng.pick(&IMAGES).unwrap();
            if next != *image {
                set_image(c, next);
                *image = next;
                c.note(format!("update to {next}"));
            }
        }
        72..=75 => c.restart().await,
        _ => {}
    }
    c.pause().await;
}

fn has_claim(p: &Pod, claim: &str) -> bool {
    p.spec.volumes.iter().any(|v| {
        v.name == "data"
            && v.volume_source
                .persistent_volume_claim
                .as_ref()
                .is_some_and(|c| c.claim_name == claim)
    })
}

/// Final identity / claims / rollout state, or a description of the gap.
fn final_gap(
    server: &super::FakeServer,
    replicas: i32,
    image: &str,
    set_owns_claims: bool,
) -> Option<String> {
    let set = server.get::<StatefulSet>(NS, "web")?;
    let st = &set.status;
    if st.observed_generation != set.metadata.generation
        || st.replicas != replicas
        || st.ready_replicas != replicas
        || st.updated_replicas != replicas
        || st.current_revision != st.update_revision
    {
        return Some(format!("status not settled: {st:?}"));
    }
    let pods: Vec<Pod> = server
        .list::<Pod>(Some(NS))
        .into_iter()
        .filter(|p| p.metadata.deletion_timestamp.is_none() && !is_terminal(p))
        .collect();
    let ords: BTreeSet<i32> = pods.iter().filter_map(ordinal).collect();
    if ords != (0..replicas).collect() || pods.len() != ords.len() {
        return Some(format!("ordinals {ords:?} != 0..{replicas}"));
    }
    for p in &pods {
        let name = p.metadata.name.as_str();
        let ord = ordinal(p).unwrap_or(-1).to_string();
        let claim = format!("data-{name}");
        let image_ok = p
            .spec
            .containers
            .as_ref()
            .and_then(|c| c.first())
            .is_some_and(|c| c.image == image);
        if !is_ready(p)
            || !image_ok
            || p.spec.hostname != name
            || p.spec.subdomain != "web"
            || p.metadata.label(POD_NAME_LABEL) != Some(name)
            || p.metadata.label(POD_INDEX_LABEL) != Some(ord.as_str())
            || p.metadata.label(CONTROLLER_REVISION_HASH_LABEL) != Some(st.update_revision.as_str())
            || !has_claim(p, &claim)
        {
            return Some(format!("pod {name} identity/revision/claim wrong"));
        }
        let Some(pvc) = server.get::<PersistentVolumeClaim>(NS, &claim) else {
            return Some(format!("claim {claim} missing"));
        };
        let set_ref = pvc
            .metadata
            .owner_references
            .iter()
            .any(|r| r.uid == set.metadata.uid && r.controller == Some(true));
        if set_ref != set_owns_claims
            || pvc
                .metadata
                .owner_references
                .iter()
                .any(|r| r.kind == "Pod")
        {
            return Some(format!(
                "claim {claim} owners {:?}",
                pvc.metadata.owner_references
            ));
        }
    }
    None
}

async fn run_seed(seed: u64) {
    let mut c = Chaos::new(seed, NS, &[ControllerName::StatefulSet]).await;
    let mut replicas = c.rng.range(1, 4);
    let set_owns_claims = c.rng.chance(500);
    let mut sts = super::super::statefulset(NS, "web", replicas, "v1");
    sts.spec.volume_claim_templates = vec![super::super::claim_template("data")];
    sts.spec.persistent_volume_claim_retention_policy =
        Some(Box::new(StatefulSetPersistentVolumeClaimRetentionPolicy {
            when_deleted: if set_owns_claims { "Delete" } else { "Retain" }.to_owned(),
            when_scaled: "Retain".to_owned(),
        }));
    install_oracles(&c);
    c.server.create_now(sts);
    c.note(format!(
        "replicas={replicas} whenDeleted-Delete={set_owns_claims}"
    ));
    let mut image = "v1";
    for _ in 0..90 {
        step(&mut c, &mut image, &mut replicas).await;
        c.check("during schedule");
    }
    c.converge("OrderedReady set settled", Duration::from_secs(30), |s| {
        final_gap(s, replicas, image, set_owns_claims).map_or(Ok(()), Err)
    })
    .await;
    c.check("after convergence");
    c.shutdown().await;
}

/// Seeded schedules over an `OrderedReady` set (see the module docs).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dst_statefulset_ordered_ready_identity_and_claims_under_chaos() {
    for seed in seeds(0x5EED_5750, 4) {
        run_seed(seed).await;
    }
}
