//! Job accounting under a chaos schedule (upstream `TestNonParallelJob`,
//! `TestParallelJob*`, `TestIndexedJob`, `TestJobPodsCreatedWithExponentialBackoff`,
//! `TestFinalizersClearedWhenBackoffLimitExceeded`,
//! `TestOrphanPodsFinalizersClearedOnRestart`, `TestSuspendJobControllerRestart`).
//!
//! The kubelet stand-in succeeds, fails and the schedule deletes pods while
//! the pod watch is delayed, the backoff clock jumps and the controller
//! manager restarts. Oracles:
//! * **monotone** — `status.succeeded` / `status.failed` never decrease, and
//!   `Complete` and `Failed` are never both true;
//! * **exactly once** — at the end `status.succeeded` equals the number of
//!   pods the kubelet moved to `Succeeded` while they carried the tracking
//!   finalizer (NonIndexed), or `completedIndexes` equals the set of indexes
//!   such a pod succeeded for and `succeeded == |completedIndexes|`
//!   (Indexed); `status.failed` is exactly the number of distinct tracked
//!   pods that either failed or were deleted before succeeding: upstream's
//!   `isPodFailed` counts a deleted pod as failed, and `deleteActivePods`
//!   keeps the tracking finalizer when the Job finishes, so the active pods
//!   the controller removes at that point count too (while scale-down and
//!   duplicate-index deletions drop the finalizer first and never count);
//! * **terminal conditions** — `Complete` only with `succeeded >= completions`,
//!   `Failed`/`BackoffLimitExceeded` only with `failed > backoffLimit`;
//! * **finalizers** — every tracking finalizer is gone once the Job finished
//!   and `uncountedTerminatedPods` is drained.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rk_api_batch::Job;
use rk_api_core::Pod;
use rk_controller_manager::ControllerName;
use rk_controller_manager::workloads::job::{
    COMPLETE, FAILED, JOB_COMPLETION_INDEX, JOB_TRACKING_FINALIZER, REASON_BACKOFF_LIMIT,
};

use super::{Chaos, is_terminal, seeds};

const NS: &str = "dst-job";

fn tracked(p: &Pod) -> bool {
    p.metadata
        .finalizers
        .iter()
        .any(|f| f == JOB_TRACKING_FINALIZER)
}

fn cond(j: &Job, ty: &str) -> Option<String> {
    j.status
        .conditions
        .iter()
        .find(|c| c.type_ == ty && c.status == "True")
        .map(|c| c.reason.clone())
}

/// Parses `completedIndexes` (`"0,2-4"`).
fn parse_indexes(s: &str) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    for part in s.split(',').filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((a, b)) => out.extend(a.parse::<u32>().unwrap()..=b.parse::<u32>().unwrap()),
            None => {
                out.insert(part.parse::<u32>().unwrap());
            }
        }
    }
    out
}

#[derive(Default)]
struct Ledger {
    /// UIDs moved to `Succeeded` while tracked, with their index.
    succeeded: Vec<(String, Option<u32>)>,
    /// UIDs moved to `Failed` while tracked.
    failed: BTreeSet<String>,
    /// Tracked active UIDs the schedule deleted.
    deleted_active: BTreeSet<String>,
    /// Every UID the pod observer saw deleted while still tracked and not
    /// `Succeeded` (the schedule's deletions and the controller's own).
    deleting: Arc<Mutex<BTreeSet<String>>>,
    max_succeeded: i32,
    max_failed: i32,
}

struct Spec {
    completions: i32,
    backoff_limit: i32,
    indexed: bool,
}

fn index_of(p: &Pod) -> Option<u32> {
    p.metadata
        .annotation(JOB_COMPLETION_INDEX)
        .and_then(|v| v.parse().ok())
}

/// Polled invariants (monotone counters, terminal-condition preconditions).
fn observe(c: &Chaos, spec: &Spec, ledger: &mut Ledger) {
    let Some(j) = c.server.get::<Job>(NS, "work") else {
        c.fail("job vanished");
    };
    let st = &j.status;
    if st.succeeded < ledger.max_succeeded || st.failed < ledger.max_failed {
        c.fail(&format!(
            "counter went backwards: succeeded {} (max {}), failed {} (max {})",
            st.succeeded, ledger.max_succeeded, st.failed, ledger.max_failed
        ));
    }
    ledger.max_succeeded = st.succeeded;
    ledger.max_failed = st.failed;
    let complete = cond(&j, COMPLETE);
    let failed = cond(&j, FAILED);
    if complete.is_some() && failed.is_some() {
        c.fail("both Complete and Failed");
    }
    if complete.is_some() && st.succeeded < spec.completions {
        c.fail(&format!(
            "Complete with succeeded {} < {}",
            st.succeeded, spec.completions
        ));
    }
    if failed.as_deref() == Some(REASON_BACKOFF_LIMIT) && st.failed <= spec.backoff_limit {
        c.fail(&format!(
            "BackoffLimitExceeded with failed {} <= backoffLimit {}",
            st.failed, spec.backoff_limit
        ));
    }
    let bound = ledger.failure_bound();
    if st.failed > bound {
        c.fail(&format!(
            "failed {} > {bound} distinct tracked pods that failed ({}) or were deleted unfinished \
             (schedule {}, all {})",
            st.failed,
            ledger.failed.len(),
            ledger.deleted_active.len(),
            ledger.deleting.lock().unwrap().len()
        ));
    }
}

impl Ledger {
    /// `|failed ∪ deleted_active ∪ deleting|`: the most failures a correct
    /// controller can have counted (and, once drained, exactly what it counts).
    fn failure_bound(&self) -> i32 {
        let mut all = self.failed.clone();
        all.extend(self.deleted_active.iter().cloned());
        all.extend(self.deleting.lock().unwrap().iter().cloned());
        i32::try_from(all.len()).unwrap()
    }
}

async fn step(c: &mut Chaos, ledger: &mut Ledger) {
    let active: Vec<Pod> = c
        .live_pods()
        .into_iter()
        .filter(|p| !is_terminal(p))
        .collect();
    match c.rng.below(100) {
        0..=29 => {
            if let Some(p) = c.rng.pick(&active).cloned() {
                let (uid, ix, t) = (p.metadata.uid.clone(), index_of(&p), tracked(&p));
                if c.terminate(p, "Succeeded", 0).await && t {
                    ledger.succeeded.push((uid, ix));
                }
            }
        }
        30..=41 => {
            if let Some(p) = c.rng.pick(&active).cloned() {
                let (uid, t) = (p.metadata.uid.clone(), tracked(&p));
                if c.terminate(p, "Failed", 1).await && t {
                    ledger.failed.insert(uid);
                }
            }
        }
        42..=47 => {
            if let Some(p) = c.rng.pick(&active).cloned() {
                if c.delete_pod(&p.metadata.name).await && tracked(&p) {
                    ledger.deleted_active.insert(p.metadata.uid.clone());
                }
            }
        }
        48..=59 => {
            if let Some(p) = c.rng.pick(&active).cloned() {
                c.make_ready(p).await;
            }
        }
        60..=67 => c.toggle_pod_watch(),
        68..=71 => c.restart().await,
        72..=81 => {
            let secs = [5u64, 10, 30, 120, 700][c.rng.below(5)];
            c.clock.advance(Duration::from_secs(secs));
            c.note(format!("clock +{secs}s"));
        }
        _ => {}
    }
    c.pause().await;
}

fn finished_and_drained(server: &super::FakeServer) -> bool {
    let Some(j) = server.get::<Job>(NS, "work") else {
        return false;
    };
    let drained = j
        .status
        .uncounted_terminated_pods
        .as_ref()
        .is_none_or(|u| u.succeeded.is_empty() && u.failed.is_empty());
    (cond(&j, COMPLETE).is_some() || cond(&j, FAILED).is_some())
        && drained
        && server.list::<Pod>(Some(NS)).iter().all(|p| !tracked(p))
}

async fn run_seed(seed: u64, indexed: bool) {
    let mut c = Chaos::new(seed, NS, &[ControllerName::Job]).await;
    let spec = Spec {
        completions: c.rng.range(1, 5),
        backoff_limit: c.rng.range(1, 6),
        indexed,
    };
    let parallelism = c.rng.range(1, 4);
    let mut j = super::super::job(NS, "work", Some(spec.completions), parallelism);
    j.spec.backoff_limit = Some(spec.backoff_limit);
    if spec.indexed {
        j.spec.completion_mode = Some("Indexed".to_owned());
    }
    c.server.create_now(j);
    c.note(format!(
        "completions={} parallelism={parallelism} backoffLimit={} indexed={indexed}",
        spec.completions, spec.backoff_limit
    ));
    let mut ledger = Ledger::default();
    // The observer sees pods that are not deleting; a pod that leaves that
    // set was deleted, and counts if its last state was tracked and not
    // `Succeeded` (a controller that drops the finalizer first is seen
    // untracked before the delete).
    let deleting = Arc::clone(&ledger.deleting);
    let last = Mutex::new(BTreeMap::<String, bool>::new());
    c.server.set_observer(move |pods| {
        let now: BTreeMap<String, bool> = pods
            .iter()
            .filter(|p| p.metadata.namespace == NS)
            .map(|p| {
                let open = tracked(p) && p.status.phase != "Succeeded";
                (p.metadata.uid.clone(), open)
            })
            .collect();
        let mut last = last.lock().unwrap();
        let mut d = deleting.lock().unwrap();
        for (uid, open) in last.iter() {
            if *open && !now.contains_key(uid) {
                d.insert(uid.clone());
            }
        }
        *last = now;
    });
    for _ in 0..90 {
        step(&mut c, &mut ledger).await;
        observe(&c, &spec, &mut ledger);
    }
    // Quiesce: every remaining pod succeeds; backoff waits are skipped.
    c.release_pod_watch();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !finished_and_drained(&c.server) {
        if std::time::Instant::now() > deadline {
            c.fail("job never finished and drained");
        }
        for p in c.live_pods().into_iter().filter(|p| !is_terminal(p)) {
            let (uid, ix, t) = (p.metadata.uid.clone(), index_of(&p), tracked(&p));
            if c.terminate(p, "Succeeded", 0).await && t {
                ledger.succeeded.push((uid, ix));
            }
        }
        c.clock.advance(Duration::from_secs(700));
        observe(&c, &spec, &mut ledger);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    observe(&c, &spec, &mut ledger);
    let j = c.server.get::<Job>(NS, "work").unwrap();
    if spec.indexed {
        let want: BTreeSet<u32> = ledger
            .succeeded
            .iter()
            .filter_map(|(_, ix)| *ix)
            .filter(|ix| i32::try_from(*ix).unwrap() < spec.completions)
            .collect();
        let got = parse_indexes(&j.status.completed_indexes);
        if got != want || usize::try_from(j.status.succeeded).unwrap() != got.len() {
            c.fail(&format!(
                "completedIndexes {:?} (succeeded {}) != indexes that succeeded {want:?}",
                j.status.completed_indexes, j.status.succeeded
            ));
        }
    } else if usize::try_from(j.status.succeeded).unwrap() != ledger.succeeded.len() {
        c.fail(&format!(
            "succeeded {} != {} tracked pods that succeeded",
            j.status.succeeded,
            ledger.succeeded.len()
        ));
    }
    if j.status.failed != ledger.failure_bound() {
        c.fail(&format!(
            "failed {} != {} distinct tracked pods that failed or were deleted unfinished",
            j.status.failed,
            ledger.failure_bound()
        ));
    }
    c.shutdown().await;
}

/// NonIndexed Jobs: every tracked success counted exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dst_job_non_indexed_counts_each_success_once_under_chaos() {
    for seed in seeds(0x5EED_10B0, 4) {
        run_seed(seed, false).await;
    }
}

/// Indexed Jobs: `completedIndexes` is exactly the set of succeeded indexes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dst_job_indexed_completed_indexes_exact_under_chaos() {
    for seed in seeds(0x5EED_1DE0, 4) {
        run_seed(seed, true).await;
    }
}
