//! W5b: concurrent evictions never overspend a PodDisruptionBudget
//! (upstream `test/integration/evictions` `TestConcurrentEvictionRequests`,
//! `TestEvictionWithFinalizers`).
//!
//! `pods` Running + Ready pods are selected by one budget whose status
//! allows `allowed` disruptions. `threads` OS threads, released together by
//! a barrier, evict them through one shared pipeline (a `409` is retried, as
//! `kubectl drain` does); with `duplicates` every pod is evicted by two
//! threads at once. Afterwards:
//!
//! * exactly `min(allowed, pods)` distinct pods were evicted — never more
//!   (no overspent budget), never fewer (no budget charged twice for one
//!   pod, no lost decrement);
//! * every refused eviction is a `429`, every evicted pod is terminating, and
//!   no other pod was touched;
//! * the budget's `disruptionsAllowed` is `allowed - evicted` and its
//!   `disruptedPods` names exactly the evicted pods.
//!
//! Each configuration repeats with fresh state to sample interleavings;
//! `RK_DST_ITERS` raises the repeat count.

use std::collections::BTreeSet;
use std::sync::{Arc, Barrier};

use rk_apiserver::ApiPipeline;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::Value;

use crate::r4::{PDBS, PODS, evict, pdb, req, running_pod};

/// One eviction outcome: `(pod, final status code)`.
type Outcome = (String, u16);

fn evict_retrying(a: &ApiPipeline<MvccCacher>, name: &str) -> Outcome {
    for _ in 0..64 {
        let (c, o) = evict(a, name);
        match c {
            409 => continue,
            200 | 201 | 404 | 429 => return (name.to_owned(), c),
            _ => panic!("eviction of {name}: unexpected {c}: {o}"),
        }
    }
    panic!("eviction of {name} kept conflicting");
}

fn run(pods: usize, allowed: i32, threads: usize, duplicates: bool) {
    let a = Arc::new(ApiPipeline::new(MvccCacher::new()));
    for i in 0..pods {
        running_pod(&a, &format!("p{i}"), "x");
    }
    pdb(&a, "b", "x", allowed);
    let mut work: Vec<String> = (0..pods).map(|i| format!("p{i}")).collect();
    if duplicates {
        work.extend((0..pods).map(|i| format!("p{i}")));
    }
    let work = Arc::new(work);
    let barrier = Arc::new(Barrier::new(threads));
    #[expect(
        clippy::needless_collect,
        reason = "spawn every thread before joining any: a lazy chain would join each \
                  thread before spawning the next and deadlock the barrier"
    )]
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let (a, barrier, work) = (Arc::clone(&a), Arc::clone(&barrier), Arc::clone(&work));
            std::thread::spawn(move || {
                barrier.wait();
                work.iter()
                    .skip(t)
                    .step_by(threads)
                    .map(|name| evict_retrying(&a, name))
                    .collect::<Vec<Outcome>>()
            })
        })
        .collect();
    let outcomes: Vec<Outcome> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    let what = format!("pods={pods} allowed={allowed} threads={threads} duplicates={duplicates}");

    let (c, list) = req(&a, Method::Get, PODS, Value::Null);
    assert_eq!(c, 200, "{list}");
    let terminating: BTreeSet<String> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["metadata"]["deletionTimestamp"].is_string())
        .map(|p| p["metadata"]["name"].as_str().unwrap().to_owned())
        .collect();
    let present = list["items"].as_array().unwrap().len();
    let gone = pods - present;
    let evicted = terminating.len() + gone;
    let want = usize::try_from(allowed).unwrap().min(pods);
    assert_eq!(
        evicted, want,
        "{what}: {evicted} pods disrupted, budget allows exactly {want}; outcomes {outcomes:?}"
    );
    let ok: BTreeSet<&str> = outcomes
        .iter()
        .filter(|(_, c)| *c == 200 || *c == 201)
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(
        ok.len(),
        want,
        "{what}: successful evictions {ok:?}; outcomes {outcomes:?}"
    );
    assert!(
        ok.iter().all(|n| terminating.contains(*n)) || gone > 0,
        "{what}: an evicted pod is not terminating: {ok:?} vs {terminating:?}"
    );
    for (n, c) in &outcomes {
        if !ok.contains(n.as_str()) {
            assert_eq!(*c, 429, "{what}: {n} refused with {c}");
        }
    }

    let (c, b) = req(&a, Method::Get, &format!("{PDBS}/b"), Value::Null);
    assert_eq!(c, 200, "{b}");
    let left = b["status"]["disruptionsAllowed"].as_i64().unwrap();
    assert_eq!(
        left,
        i64::from(allowed) - i64::try_from(want).unwrap(),
        "{what}: budget left {left}: {b}"
    );
    let disrupted: BTreeSet<String> = b["status"]["disruptedPods"]
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    let ok_owned: BTreeSet<String> = ok.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(disrupted, ok_owned, "{what}: disruptedPods {b}");
}

#[test]
fn concurrent_evictions_never_overspend_or_double_charge_a_budget() {
    let iters = std::env::var("RK_DST_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3usize);
    let configs = [
        (6, 2, 3),
        (8, 8, 4),
        (5, 0, 5),
        (10, 3, 8),
        (7, 4, 7),
        (4, 9, 4),
    ];
    for _ in 0..iters {
        for (pods, allowed, threads) in configs {
            run(pods, allowed, threads, false);
            run(pods, allowed, threads, true);
        }
    }
}

/// Deterministic regression for the concurrent duplicate-eviction race:
/// when a first eviction has already recorded `p0` in `status.disruptedPods`
/// and decremented `disruptionsAllowed` but has not yet written
/// `deletionTimestamp` onto `p0`, a second non-dry-run eviction of `p0` must
/// not decrement `disruptionsAllowed` a second time.
#[test]
fn concurrent_duplicate_eviction_after_pdb_charge_never_double_charges() {
    let a = ApiPipeline::new(MvccCacher::new());
    running_pod(&a, "p0", "x");
    running_pod(&a, "p1", "x");
    running_pod(&a, "p2", "x");
    pdb(&a, "b", "x", 2);

    // Simulate request 1 having charged `b` for `p0` (2 -> 1) before
    // deleting `p0`.
    let (c, mut b) = req(&a, Method::Get, &format!("{PDBS}/b"), Value::Null);
    assert_eq!(c, 200, "{b}");
    b["status"]["disruptionsAllowed"] = serde_json::json!(1);
    b["status"]["disruptedPods"] = serde_json::json!({"p0": "2026-12-16T00:00:00Z"});
    let (c, o) = req(&a, Method::Put, &format!("{PDBS}/b/status"), b);
    assert_eq!(c, 200, "{o}");

    // Request 2 evicting `p0` must reuse the recorded charge, leaving 1
    // disruption available for `p1`.
    let (c, o) = evict(&a, "p0");
    assert_eq!(c, 201, "{o}");
    let (c, b) = req(&a, Method::Get, &format!("{PDBS}/b"), Value::Null);
    assert_eq!(c, 200, "{b}");
    assert_eq!(b["status"]["disruptionsAllowed"], 1, "double-charged: {b}");

    // `p1` consumes the remaining allowance (1 -> 0).
    let (c, o) = evict(&a, "p1");
    assert_eq!(c, 201, "{o}");
    let (c, mut b) = req(&a, Method::Get, &format!("{PDBS}/b"), Value::Null);
    assert_eq!(c, 200, "{b}");
    assert_eq!(b["status"]["disruptionsAllowed"], 0, "{b}");

    // Even at `disruptionsAllowed == 0`, a non-dry-run eviction of a pod
    // already listed in `disruptedPods` succeeds without going negative.
    b["status"]["disruptedPods"]["p2"] = serde_json::json!("2026-12-16T00:00:00Z");
    let (c, o) = req(&a, Method::Put, &format!("{PDBS}/b/status"), b);
    assert_eq!(c, 200, "{o}");
    let (c, o) = evict(&a, "p2");
    assert_eq!(c, 201, "{o}");
    let (c, b) = req(&a, Method::Get, &format!("{PDBS}/b"), Value::Null);
    assert_eq!(c, 200, "{b}");
    assert_eq!(b["status"]["disruptionsAllowed"], 0, "{b}");
}
