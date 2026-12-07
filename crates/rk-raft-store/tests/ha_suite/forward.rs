//! `three-node-ha`: follower → leader write forwarding ([`HaConfig::forward_writes`]),
//! graceful leader step-down ([`TRANSFER_TO_BEST`]) and crash failover, on the
//! deterministic 3-voter harness (1 step = 1 ms, tick = 10 ms, so the election timeout
//! is 100..200 ms).
//!
//! Invariants checked by every test: no split brain, no replica disagreement, and every
//! client write either succeeds exactly once, fails with a retryable `503` proving it
//! was never applied, or is `504` (unknown) — a forwarded write is never retried after
//! an answer that could hide a commit.

use bytes::Bytes;
use rk_raft_store::ha::replica::{NOT_LEADER, ReqId, Response};
use rk_raft_store::ha::{HaConfig, Request, TRANSFER_TO_BEST};
use rk_raft_store::{Proposal, ProposalResult};
use rk_store_api::{BatchOp, BatchTxnRequest, ExpectRev, StoreError, TxnOutcome, TxnRequest};

use crate::sim::{Cluster, ClusterSpec, TICK_MS, call};

/// Largest randomized election timeout of the harness, in steps (ms).
const ELECTION_MAX_MS: u64 = 2 * 10 * TICK_MS;

fn forwarding(c: &mut HaConfig) {
    c.forward_writes = true;
}

fn cluster(seed: u64, forward: bool) -> Cluster {
    let mut spec = ClusterSpec::new(&[1, 2, 3], seed);
    if forward {
        spec.tune = forwarding;
    }
    Cluster::new(&spec)
}

fn put(key: &str, value: &str) -> Request {
    Request::Propose(Proposal::Txn(TxnRequest::put(
        key.to_owned(),
        value.to_owned(),
    )))
}

fn committed_rev(r: &Response) -> Option<u64> {
    match r {
        Response::Proposal(Ok(ProposalResult::Txn(TxnOutcome::Committed { rev, .. }))) => {
            Some(rev.get())
        }
        _ => None,
    }
}

fn follower_of(c: &Cluster, leader: u64) -> u64 {
    c.alive().into_iter().find(|&id| id != leader).unwrap()
}

fn assert_clean(c: &mut Cluster) {
    c.flush_history();
    assert!(c.violations.is_empty(), "{:?}", c.violations);
    assert!(
        c.history.disagreements.is_empty(),
        "{:?}",
        c.history.disagreements
    );
}

/// How many recorded revisions wrote `value` (a write applied twice would show twice).
fn times_applied(c: &Cluster, value: &[u8]) -> usize {
    c.history
        .revs
        .values()
        .filter(|set| set.iter().any(|(_, v)| v.as_deref() == Some(value)))
        .count()
}

#[test]
fn follower_write_is_forwarded_once_and_visible_on_the_origin_when_answered() {
    let mut c = cluster(0xF0_01, true);
    let leader = c.wait_leader(2_000);
    let f = follower_of(&c, leader);
    let mut next: ReqId = 0;

    let resp = call(&mut c, f, put("/registry/fw/a", "a1"), &mut next, 2_000).unwrap();
    let rev = committed_rev(&resp).unwrap_or_else(|| panic!("{resp:?}\n{}", c.describe()));
    // Read-your-writes on the origin: its own state machine already applied it.
    let (got, _) = c
        .replica(f)
        .unwrap()
        .mvcc()
        .get_sync(b"/registry/fw/a", None)
        .unwrap();
    let got = got.expect("forwarded write visible on the origin when answered");
    assert_eq!(got.value.as_ref(), b"a1");
    assert_eq!(got.mod_rev.get(), rev);

    // CAS is evaluated once, on the leader: a create of an existing key conflicts.
    let create = Request::Propose(Proposal::Txn(TxnRequest::create(
        &b"/registry/fw/a"[..],
        &b"other"[..],
    )));
    match call(&mut c, f, create, &mut next, 2_000).unwrap() {
        Response::Proposal(Ok(ProposalResult::Txn(TxnOutcome::Conflict { current, .. }))) => {
            assert_eq!(current.unwrap().mod_rev.get(), rev);
        }
        other => panic!("expected a CAS conflict, got {other:?}"),
    }

    // A Lease-fence style batch (compare-only check + put) keeps its per-op results.
    let fenced = BatchTxnRequest::new(vec![
        BatchOp::check(&b"/registry/fw/a"[..], ExpectRev::Exact(got.mod_rev)),
        BatchOp::put(&b"/registry/fw/b"[..], &b"b1"[..]),
    ]);
    match call(
        &mut c,
        f,
        Request::Propose(Proposal::Batch(fenced)),
        &mut next,
        2_000,
    )
    .unwrap()
    {
        Response::Proposal(Ok(ProposalResult::Batch(b))) => {
            assert!(b.mutated);
            assert_eq!(b.results.len(), 2, "{b:?}");
            assert!(!b.results[0].mutated && b.results[1].mutated, "{b:?}");
        }
        other => panic!("expected a fenced batch commit, got {other:?}"),
    }
    // A stale fence token is refused atomically.
    let stale = BatchTxnRequest::new(vec![
        BatchOp::check(
            &b"/registry/fw/a"[..],
            ExpectRev::Exact(rk_store_api::Revision(1)),
        ),
        BatchOp::put(&b"/registry/fw/c"[..], &b"never"[..]),
    ]);
    let resp = call(
        &mut c,
        f,
        Request::Propose(Proposal::Batch(stale)),
        &mut next,
        2_000,
    )
    .unwrap();
    assert!(
        matches!(resp, Response::Proposal(Err(StoreError::Conflict { .. }))),
        "{resp:?}"
    );

    let fs = c.replica(f).unwrap().stats();
    let ls = c.replica(leader).unwrap().stats();
    assert!(fs.writes_forwarded >= 4, "{fs:?}");
    assert!(ls.forwards_served >= 4, "{ls:?}");
    c.run(200);
    assert_clean(&mut c);
    assert_eq!(times_applied(&c, b"a1"), 1);
    assert!(!c.history.contains_value(b"never"));
}

#[test]
fn without_forwarding_a_follower_still_answers_not_leader() {
    let mut c = cluster(0xF0_02, false);
    let leader = c.wait_leader(2_000);
    let f = follower_of(&c, leader);
    let mut next: ReqId = 0;
    let resp = call(&mut c, f, put("/registry/fw/x", "x"), &mut next, 2_000).unwrap();
    assert_eq!(resp, Response::Proposal(Err(NOT_LEADER)));
    assert_clean(&mut c);
}

#[test]
fn graceful_step_down_moves_leadership_fast_and_drops_no_write() {
    for seed in 0..8u64 {
        let mut c = cluster(0xF0_10 + seed, true);
        let old = c.wait_leader(2_000);
        let mut next: ReqId = 100;
        // Writes in flight on every voter, then the leader steps down.
        let mut ids = Vec::new();
        for (i, node) in c.alive().into_iter().enumerate() {
            next += 1;
            assert!(c.submit(node, next, put(&format!("/registry/gs/{i}"), "pre")));
            ids.push(next);
        }
        next += 1;
        let transfer = next;
        assert!(c.submit(old, transfer, Request::Transfer(TRANSFER_TO_BEST)));
        // More writes on the stepping-down leader while the transfer runs.
        for i in 0..5 {
            next += 1;
            assert!(c.submit(old, next, put(&format!("/registry/gs/during-{i}"), "mid")));
            ids.push(next);
        }
        let started = c.now;
        let new = match c.await_response(transfer, 1_000) {
            Some(Response::Transfer(Ok(n))) => n,
            other => panic!("seed {seed}: transfer answered {other:?}\n{}", c.describe()),
        };
        let took = c.now - started;
        assert_ne!(new, old, "seed {seed}");
        assert!(
            took <= ELECTION_MAX_MS,
            "seed {seed}: graceful handoff took {took} ms (> one max election timeout)"
        );
        for id in ids {
            let resp = c
                .await_response(id, 2_000)
                .unwrap_or_else(|| panic!("seed {seed}: request {id} unanswered"));
            assert!(
                committed_rev(&resp).is_some(),
                "seed {seed}: write {id} not committed across the handoff: {resp:?}"
            );
        }
        // The deposed leader keeps serving writes (forwarded) as a follower.
        let resp = call(
            &mut c,
            old,
            put("/registry/gs/after", "post"),
            &mut next,
            2_000,
        );
        assert!(
            resp.as_ref().and_then(committed_rev).is_some(),
            "seed {seed}: {resp:?}"
        );
        assert_eq!(c.leader(), Some(new), "seed {seed}");
        c.run(200);
        assert_clean(&mut c);
        assert_eq!(times_applied(&c, b"post"), 1, "seed {seed}");
    }
}

#[test]
fn step_down_on_a_follower_is_refused_without_side_effects() {
    let mut c = cluster(0xF0_20, true);
    let leader = c.wait_leader(2_000);
    let f = follower_of(&c, leader);
    let mut next: ReqId = 0;
    let resp = call(
        &mut c,
        f,
        Request::Transfer(TRANSFER_TO_BEST),
        &mut next,
        500,
    )
    .unwrap();
    assert!(
        matches!(resp, Response::Transfer(Err(StoreError::Transient(_)))),
        "{resp:?}"
    );
    c.run(500);
    assert_eq!(c.leader(), Some(leader));
    assert_clean(&mut c);
}

#[test]
fn leader_crash_fails_over_within_budget_and_parked_follower_writes_commit() {
    for seed in 0..8u64 {
        let mut c = cluster(0xF0_30 + seed, true);
        let old = c.wait_leader(2_000);
        let mut next: ReqId = 0;
        assert!(
            call(
                &mut c,
                old,
                put("/registry/kill/before", "b"),
                &mut next,
                2_000
            )
            .as_ref()
            .and_then(committed_rev)
            .is_some()
        );
        c.run(50);
        c.crash(old);
        let crashed_at = c.now;
        let f = c.alive()[0];
        // Sent to the dead leader before `f` noticed: unknown outcome (never a retry),
        // answered within two election timeouts of `f` noticing, not at the full
        // proposal timeout.
        next += 1;
        let orphan = next;
        assert!(c.submit(f, orphan, put("/registry/kill/orphan", "o")));
        // A write while `f` knows no leader parks until there is one.
        assert!(c.run_until(1_000, |c| {
            c.replica(f).is_some_and(|r| r.node().leader() != old)
        }));
        next += 1;
        let parked = next;
        assert!(c.submit(f, parked, put("/registry/kill/parked", "p")));
        let new = c.wait_leader(5_000);
        let failover = c.now - crashed_at;
        // Detection (one max election timeout) + at most one failed pre-vote round.
        assert!(
            failover <= 3 * ELECTION_MAX_MS,
            "seed {seed}: failover took {failover} ms\n{}",
            c.describe()
        );
        assert_ne!(new, old);
        let resp = c.await_response(parked, 2_000).unwrap();
        assert!(committed_rev(&resp).is_some(), "seed {seed}: {resp:?}");
        // Forwarded to the dead leader: unknown, answered within two election
        // timeouts of `f` noticing; still queued when it noticed: committed once.
        let orphan_resp = c.await_response(orphan, 3 * ELECTION_MAX_MS).unwrap();
        let orphan_committed = match &orphan_resp {
            Response::Proposal(Err(StoreError::UncertainWrite)) => false,
            r if committed_rev(r).is_some() => true,
            other => panic!("seed {seed}: orphan answered {other:?}"),
        };
        // Zero lost acknowledged writes.
        let (got, _) = c
            .replica(new)
            .unwrap()
            .mvcc()
            .get_sync(b"/registry/kill/before", None)
            .unwrap();
        assert_eq!(got.unwrap().value, Bytes::from_static(b"b"));
        c.start(old);
        assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
        assert_clean(&mut c);
        assert_eq!(times_applied(&c, b"p"), 1);
        // An unknown orphan never reached a live leader and nobody re-sent it.
        let expect = usize::from(orphan_committed);
        assert_eq!(times_applied(&c, b"o"), expect, "seed {seed}");
    }
}

#[test]
fn a_leader_that_never_answers_probes_keeps_the_plain_not_leader_answer() {
    let mut c = cluster(0xF0_40, true);
    // Every peer drops what replica 3 sends (an older binary refusing the new frames
    // looks the same to the prober); 3 still follows the leader {1, 2} elect.
    let f = 3;
    for id in [1, 2] {
        c.nodes.get_mut(&id).unwrap().cut_from.insert(f);
    }
    let leader = c.wait_leader(2_000);
    assert_ne!(leader, f);
    assert!(c.run_until(2_000, |c| {
        c.replica(f).is_some_and(|r| r.node().leader() == leader)
    }));
    let mut next: ReqId = 0;
    let started = c.now;
    let resp = call(&mut c, f, put("/registry/old/x", "x"), &mut next, 2_000).unwrap();
    assert_eq!(
        resp,
        Response::Proposal(Err(NOT_LEADER)),
        "{}",
        c.describe()
    );
    assert!(c.now - started <= 3 * 10 * TICK_MS, "probe window too long");
    for id in [1, 2] {
        c.nodes.get_mut(&id).unwrap().cut_from.clear();
    }
    c.run(500);
    assert!(!c.history.contains_value(b"x"));
    assert_clean(&mut c);
}

#[test]
fn duplicated_and_reordered_forwards_are_staged_exactly_once() {
    let mut c = cluster(0xF0_50, true);
    let leader = c.wait_leader(2_000);
    let f = follower_of(&c, leader);
    c.set_net_faults(true, 0, 400);
    let mut ids = Vec::new();
    for i in 0..40u64 {
        let id = 1_000 + i;
        assert!(c.submit(f, id, put(&format!("/registry/dup/{i}"), &format!("v{i}"))));
        ids.push((i, id));
        c.run(1);
    }
    for (i, id) in ids {
        let resp = c.await_response(id, 3_000).unwrap();
        assert!(committed_rev(&resp).is_some(), "write {i}: {resp:?}");
    }
    c.set_net_faults(false, 0, 0);
    c.run(500);
    assert_clean(&mut c);
    for i in 0..40u64 {
        assert_eq!(times_applied(&c, format!("v{i}").as_bytes()), 1, "v{i}");
    }
}

#[test]
fn a_lost_forward_is_unknown_never_retried() {
    let mut c = cluster(0xF0_60, true);
    let leader = c.wait_leader(2_000);
    let f = follower_of(&c, leader);
    let mut next: ReqId = 0;
    // Learn the capability first.
    assert!(
        call(&mut c, f, put("/registry/lost/warm", "w"), &mut next, 2_000)
            .as_ref()
            .and_then(committed_rev)
            .is_some()
    );
    // Every forward from now on is lost in flight (the leader still hears the rest
    // of the cluster and stays leader), so the origin can never learn the outcome.
    next += 1;
    let id = next;
    c.nodes.get_mut(&leader).unwrap().cut_from.insert(f);
    assert!(c.submit(f, id, put("/registry/lost/x", "lost")));
    let resp = c.await_response(id, 5_000).unwrap();
    assert_eq!(resp, Response::Proposal(Err(StoreError::UncertainWrite)));
    c.nodes.get_mut(&leader).unwrap().cut_from.clear();
    c.run(1_000);
    // Never re-sent behind the client's back.
    assert!(!c.history.contains_value(b"lost"));
    assert_clean(&mut c);
}
