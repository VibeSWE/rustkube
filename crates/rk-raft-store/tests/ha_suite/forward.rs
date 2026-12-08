//! `three-node-ha`: follower → leader write forwarding ([`HaConfig::forward_writes`]),
//! graceful leader step-down ([`TRANSFER_TO_BEST`]) and crash failover, on the
//! deterministic 3-voter harness (1 step = 1 ms, tick = 10 ms, so the election timeout
//! is 100..200 ms).
//!
//! Invariants checked by every test: no split brain, no replica disagreement, and every
//! client write either succeeds exactly once, fails with a retryable `503` proving it
//! was never applied, or is `504` (unknown) — a forwarded write is never retried after
//! an answer that could hide a commit.

use std::cell::RefCell;
use std::rc::Rc;

use bytes::Bytes;
use rk_raft_store::ha::replica::{NOT_LEADER, ReqId, Response};
use rk_raft_store::ha::{ConfChange, HaConfig, Message, MsgBody, Request, TRANSFER_TO_BEST};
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
        // Detection (one max election timeout) + at most one failed pre-vote round + wire/fsync RTT.
        assert!(
            failover <= 3 * ELECTION_MAX_MS + 100,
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

// ---------------------------------------------------------------------- Astra R1

/// Forward frames between one origin and one leader seen on delivery; `hold_*` drops
/// them (they stay captured for a replay).
#[derive(Default)]
struct Tap {
    origin: u64,
    leader: u64,
    hold_forwards: bool,
    hold_answers: bool,
    forwards: Vec<Message>,
    answers: Vec<Message>,
}

fn tap(c: &mut Cluster, origin: u64, leader: u64) -> Rc<RefCell<Tap>> {
    let t = Rc::new(RefCell::new(Tap {
        origin,
        leader,
        ..Tap::default()
    }));
    let h = Rc::clone(&t);
    c.intercept = Some(Box::new(move |m: &Message| {
        let mut t = h.borrow_mut();
        match &m.body {
            MsgBody::Forward { data, .. }
                if m.from == t.origin && m.to == t.leader && !data.is_empty() =>
            {
                t.forwards.push(m.clone());
                !t.hold_forwards
            }
            MsgBody::ForwardResp { data, .. }
                if m.from == t.leader && m.to == t.origin && !data.is_empty() =>
            {
                t.answers.push(m.clone());
                !t.hold_answers
            }
            _ => true,
        }
    }));
    t
}

/// The wire form of a refusal certificate of `term` (`fwd::refused_reply`: version 1,
/// tag 15, little-endian term).
fn refusal(term: u64) -> Bytes {
    let mut v = vec![1u8, 15];
    v.extend_from_slice(&term.to_le_bytes());
    Bytes::from(v)
}

fn has_value(c: &Cluster, node: u64, key: &str, value: &[u8]) -> bool {
    c.replica(node).is_some_and(|r| {
        r.mvcc()
            .get_sync(key.as_bytes(), None)
            .ok()
            .and_then(|(e, _)| e)
            .is_some_and(|e| e.value.as_ref() == value)
    })
}

/// Hands leadership to `to` (retrying a transfer that raced another election).
fn move_leadership(c: &mut Cluster, to: u64, next: &mut ReqId) {
    for _ in 0..8 {
        if c.leader() == Some(to) {
            return;
        }
        let from = c.wait_leader(5_000);
        if from == to {
            return;
        }
        let _ = call(c, from, Request::Transfer(to), next, 3_000);
        c.run_until(1_000, |c| c.leader() == Some(to));
    }
    panic!("leadership never moved to {to}\n{}", c.describe());
}

fn warm(c: &mut Cluster, origin: u64, next: &mut ReqId) {
    let resp = call(c, origin, put("/registry/warm/x", "warm"), next, 2_000);
    assert!(resp.as_ref().and_then(committed_rev).is_some(), "{resp:?}");
}

/// Delivers copies of `frames` to every live replica (as if each were addressed to it).
fn replay_everywhere(c: &mut Cluster, frames: &[Message]) {
    for id in c.alive() {
        for f in frames {
            let mut m = f.clone();
            m.to = id;
            if m.from != id {
                c.inject(m);
            }
        }
    }
}

/// P0: a stale duplicate of a forward the leader of term `T` already committed,
/// delivered after the term advanced (the old leader deposed — or restarted, losing
/// every volatile record — and later leading again), is never staged again and is
/// never answered with anything the origin could take as a re-route proof: the write
/// applies exactly once.
#[test]
fn a_stale_duplicate_forward_after_a_term_advance_applies_at_most_once() {
    for restart in [false, true] {
        for seed in 0..4u64 {
            let mut c = cluster(0xF0_70 + seed + u64::from(restart) * 0x100, true);
            let leader = c.wait_leader(2_000);
            let f = follower_of(&c, leader);
            let mut next: ReqId = 0;
            warm(&mut c, f, &mut next);
            let t = tap(&mut c, f, leader);
            t.borrow_mut().hold_answers = true;
            next += 1;
            let w = next;
            assert!(c.submit(f, w, put("/registry/stale/w", "once")));
            // Committed on the leader; its answer never reaches the origin.
            assert!(c.run_until(2_000, |c| {
                has_value(c, leader, "/registry/stale/w", b"once")
            }));
            c.run(20);
            let frames = t.borrow().forwards.clone();
            assert_eq!(frames.len(), 1, "seed {seed}");
            c.intercept = None;
            if restart {
                c.crash(leader);
                c.start(leader);
                c.wait_leader(5_000);
            } else {
                let other = c
                    .alive()
                    .into_iter()
                    .find(|&id| id != leader && id != f)
                    .unwrap();
                move_leadership(&mut c, other, &mut next);
            }
            // The term advanced: every replica sees the stale duplicate.
            replay_everywhere(&mut c, &frames);
            c.run(300);
            // The old leader leads again (a higher term): still a stale duplicate.
            move_leadership(&mut c, leader, &mut next);
            replay_everywhere(&mut c, &frames);
            c.run(300);
            let resp = c.await_response(w, 5_000).unwrap();
            assert!(
                committed_rev(&resp).is_some()
                    || resp == Response::Proposal(Err(StoreError::UncertainWrite)),
                "seed {seed} restart {restart}: {resp:?}"
            );
            c.run(500);
            assert_clean(&mut c);
            assert_eq!(
                times_applied(&c, b"once"),
                1,
                "seed {seed} restart {restart}: a stale duplicate was staged again"
            );
        }
    }
}

fn slow_expiry(c: &mut HaConfig) {
    c.forward_writes = true;
    c.node.election_ticks = 40;
    c.proposal_timeout_ticks = 400;
}

/// P1: a refusal certificate scopes to the `(leader, term)` the attempt addressed: a
/// refusal of term `T1` delivered late, after the same replica was re-elected in a
/// later term, re-routes that write (it is certified never staged) without parking
/// the queue for the new term — the write and every later one commit, once.
#[test]
fn a_delayed_refusal_after_re_election_does_not_stall_the_new_term() {
    let mut spec = ClusterSpec::new(&[1, 2, 3], 0xF0_80);
    spec.tune = slow_expiry;
    let mut c = Cluster::new(&spec);
    let leader = c.wait_leader(10_000);
    let f = follower_of(&c, leader);
    let other = c
        .alive()
        .into_iter()
        .find(|&id| id != leader && id != f)
        .unwrap();
    let mut next: ReqId = 0;
    warm(&mut c, f, &mut next);
    let t = tap(&mut c, f, leader);
    {
        let mut t = t.borrow_mut();
        t.hold_forwards = true;
        t.hold_answers = true;
    }
    next += 1;
    let w = next;
    assert!(c.submit(f, w, put("/registry/refuse/w", "w1")));
    assert!(c.run_until(500, |_| !t.borrow().forwards.is_empty()));
    let frames = t.borrow().forwards.clone();
    let sent_term = frames[0].term;
    // Deposed (still alive), it is handed the frame: certified refusal of `sent_term`.
    move_leadership(&mut c, other, &mut next);
    for m in &frames {
        c.inject(m.clone());
    }
    assert!(c.run_until(500, |_| !t.borrow().answers.is_empty()));
    let answer = t.borrow().answers[0].clone();
    match &answer.body {
        MsgBody::ForwardResp { data, .. } => assert_eq!(data, &refusal(sent_term)),
        _ => panic!("expected ForwardResp message"),
    }
    // Re-elected in a later term; only then does the refusal arrive.
    move_leadership(&mut c, leader, &mut next);
    assert!(c.replica(leader).unwrap().node().term() > sent_term);
    c.intercept = None;
    c.inject(answer);
    let resp = c.await_response(w, 3_000).unwrap();
    assert!(committed_rev(&resp).is_some(), "{resp:?}\n{}", c.describe());
    let resp = call(
        &mut c,
        f,
        put("/registry/refuse/after", "a1"),
        &mut next,
        2_000,
    );
    assert!(resp.as_ref().and_then(committed_rev).is_some(), "{resp:?}");
    c.run(500);
    assert_clean(&mut c);
    assert_eq!(times_applied(&c, b"w1"), 1);
    assert_eq!(times_applied(&c, b"a1"), 1);
}

/// P1: forwarding frames are validated before any consensus transition: from a
/// learner or a removed member (even claiming a far higher term) they are dropped
/// without moving the receiver's term or leader, and never staged.
#[test]
fn forwards_from_a_learner_or_a_removed_member_never_touch_consensus() {
    let mut spec = ClusterSpec::new(&[1, 2, 3], 0xF0_90);
    spec.joiners = vec![4];
    spec.tune = forwarding;
    let mut c = Cluster::new(&spec);
    let leader = c.wait_leader(5_000);
    let f = follower_of(&c, leader);
    let mut next: ReqId = 0;
    warm(&mut c, f, &mut next);
    // A genuine frame's payload, held back from the leader.
    let t = tap(&mut c, f, leader);
    t.borrow_mut().hold_forwards = true;
    next += 1;
    assert!(c.submit(f, next, put("/registry/forged/x", "forged")));
    assert!(c.run_until(500, |_| !t.borrow().forwards.is_empty()));
    let genuine = t.borrow().forwards[0].clone();
    c.intercept = None;
    let resp = call(
        &mut c,
        leader,
        Request::Conf {
            change: ConfChange::AddLearner(4),
            force: false,
        },
        &mut next,
        3_000,
    );
    assert!(matches!(resp, Some(Response::Conf(Ok(_)))), "{resp:?}");

    let forge = |c: &mut Cluster, from: u64, ctx: u64| {
        let (term, before) = {
            let r = c.replica(leader).unwrap();
            (r.node().term(), r.node().stats().forwards_dropped)
        };
        for claimed in [term, term + 7] {
            let mut m = genuine.clone();
            m.from = from;
            m.to = leader;
            m.term = claimed;
            if let MsgBody::Forward { ctx: c0, boot, .. } = &mut m.body {
                *c0 = ctx;
                *boot = 0xB00 + from;
            }
            assert!(c.inject(m));
        }
        c.run(100);
        let r = c.replica(leader).unwrap();
        assert_eq!(r.node().term(), term, "a forged frame moved the term");
        assert_eq!(c.leader(), Some(leader));
        assert!(r.node().stats().forwards_dropped >= before + 2);
    };
    forge(&mut c, 4, 1); // learner
    let resp = call(
        &mut c,
        leader,
        Request::Conf {
            change: ConfChange::RemoveMember(4),
            force: false,
        },
        &mut next,
        3_000,
    );
    assert!(matches!(resp, Some(Response::Conf(Ok(_)))), "{resp:?}");
    // Down, so its own (refused) campaigns never move the term under the check.
    c.crash(4);
    forge(&mut c, 4, 2); // removed
    forge(&mut c, 9, 3); // never a member
    c.run(1_500);
    assert!(!c.history.contains_value(b"forged"));
    assert_clean(&mut c);
}

/// P1: a `ForwardResp` is only an answer to an outstanding forward of this origin
/// incarnation from the replica it was sent to: a wrong boot nonce, an unknown `ctx`,
/// another sender or a refusal of another term never re-routes it (and never moves
/// the term).
#[test]
fn bogus_forward_answers_never_re_route_a_write() {
    let mut c = cluster(0xF0_A0, true);
    let leader = c.wait_leader(2_000);
    let f = follower_of(&c, leader);
    let other = c
        .alive()
        .into_iter()
        .find(|&id| id != leader && id != f)
        .unwrap();
    let mut next: ReqId = 0;
    warm(&mut c, f, &mut next);
    let t = tap(&mut c, f, leader);
    t.borrow_mut().hold_forwards = true;
    next += 1;
    let w = next;
    assert!(c.submit(f, w, put("/registry/bogus/w", "bogus")));
    assert!(c.run_until(500, |_| !t.borrow().forwards.is_empty()));
    let frame = t.borrow().forwards[0].clone();
    let (ctx, boot) = match &frame.body {
        MsgBody::Forward { ctx, boot, .. } => (*ctx, *boot),
        _ => panic!("expected Forward message"),
    };
    let term = frame.term;
    let answer = |from: u64, msg_term: u64, ctx: u64, boot: u64, data: Bytes| Message {
        cluster_id: frame.cluster_id,
        from,
        to: f,
        term: msg_term,
        lineage_id: frame.lineage_id,
        body: MsgBody::ForwardResp {
            ctx,
            boot,
            index: 0,
            data,
        },
    };
    let f_term = c.replica(f).unwrap().node().term();
    for m in [
        answer(leader, term, ctx, boot ^ 1, refusal(term)), // another incarnation
        answer(leader, term + 9, ctx + 1_000, boot, refusal(term)), // unknown ctx
        answer(other, term, ctx, boot, refusal(term)),      // not the addressee
    ] {
        assert!(c.inject(m));
    }
    c.run(50);
    assert!(
        !c.responses.iter().any(|(_, id, _)| *id == w),
        "a bogus answer resolved the write"
    );
    assert_eq!(c.replica(f).unwrap().node().term(), f_term);
    assert_eq!(c.replica(f).unwrap().stats().forwards_rerouted, 0);
    // From the addressee, but certifying another term: unknown outcome, never a retry.
    assert!(c.inject(answer(leader, term, ctx, boot, refusal(term + 1))));
    let resp = c.await_response(w, 500).unwrap();
    assert_eq!(resp, Response::Proposal(Err(StoreError::UncertainWrite)));
    c.intercept = None;
    c.run(1_000);
    assert_eq!(c.replica(f).unwrap().stats().forwards_rerouted, 0);
    assert!(!c.history.contains_value(b"bogus"));
    assert_clean(&mut c);
}

// ------------------------------------------------------------------------------------
// Large objects: the etcd / Kubernetes 1.5 MiB object limit end to end
// ------------------------------------------------------------------------------------

/// Automatic entry limit (`max_entry_bytes = 0`) over a production-like WAL (4 MiB
/// segments), forwarding on, and frequent snapshots so restarts recover large values from
/// a snapshot as well as from the WAL.
fn big_objects(c: &mut HaConfig) {
    c.forward_writes = true;
    c.max_entry_bytes = 0;
    c.checkpoint_every_entries = 3;
}

fn big_cluster(seed: u64) -> Cluster {
    let mut spec = ClusterSpec::new(&[1, 2, 3], seed);
    spec.disk = ((4 << 20) + 4096, 6);
    spec.tune = big_objects;
    Cluster::new(&spec)
}

fn blob(len: usize, salt: u8) -> Bytes {
    let v: Vec<u8> = (0..len).map(|i| (i % 251) as u8 ^ salt).collect();
    Bytes::from(v)
}

fn put_bytes(key: &str, value: Bytes) -> Request {
    Request::Propose(Proposal::Txn(TxnRequest::put(key.to_owned(), value)))
}

#[test]
fn objects_up_to_1_5_mib_commit_forward_and_survive_restart_and_larger_are_413() {
    let mut c = big_cluster(0xB1_6B);
    let leader = c.wait_leader(2_000);
    let f = follower_of(&c, leader);
    let mut next: ReqId = 0;
    for id in c.alive() {
        let cfg = c.replica(id).unwrap().config();
        assert_eq!(
            cfg.max_entry_bytes,
            rk_raft_store::ha::replica::DEFAULT_MAX_ENTRY_BYTES,
            "auto entry limit on a 4 MiB-segment WAL"
        );
    }

    // 1 MiB on the leader, a 1.5 MiB (etcd limit) object forwarded by a follower.
    let one = blob(1 << 20, 1);
    let max = blob(rk_store_api::MAX_OBJECT_BYTES - 40, 2);
    let writes = [
        (leader, "/registry/secrets/default/big-1m", one),
        (f, "/registry/secrets/default/big-1500k", max),
    ];
    for (node, key, value) in &writes {
        let req = put_bytes(key, value.clone());
        let resp = call(&mut c, *node, req, &mut next, 5_000);
        assert!(
            resp.as_ref().and_then(committed_rev).is_some(),
            "{key}: {resp:?}\n{}",
            c.describe()
        );
        assert!(
            has_value(&c, *node, key, value),
            "{key}: visible when answered"
        );
    }

    // Over the entry limit: 413 on the leader and through the forward, never applied.
    let huge = blob(rk_raft_store::ha::replica::DEFAULT_MAX_ENTRY_BYTES + 1, 3);
    for node in [leader, f] {
        let req = put_bytes("/registry/secrets/default/huge", huge.clone());
        let resp = call(&mut c, node, req, &mut next, 5_000);
        match resp {
            Some(Response::Proposal(Err(StoreError::EntityTooLarge))) => {}
            other => panic!("node {node}: expected 413 EntityTooLarge, got {other:?}"),
        }
    }
    c.flush_history();
    assert!(
        !c.history.contains_value(&huge),
        "an oversized write is never applied"
    );

    // A few small writes push every replica past a snapshot holding the large values.
    for i in 0..6 {
        let req = put(&format!("/registry/fill/{i}"), "x");
        let resp = call(&mut c, f, req, &mut next, 5_000);
        assert!(resp.as_ref().and_then(committed_rev).is_some(), "{resp:?}");
    }
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());

    // Power-cut every voter and restart: WAL replay + snapshot restore keep both objects.
    for id in [1, 2, 3] {
        c.crash(id);
    }
    for id in [1, 2, 3] {
        c.start(id);
    }
    let leader = c.wait_leader(5_000);
    let f = follower_of(&c, leader);
    let req = put("/registry/after/restart", "y");
    let resp = call(&mut c, f, req, &mut next, 5_000);
    assert!(resp.as_ref().and_then(committed_rev).is_some(), "{resp:?}");
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    for id in [1, 2, 3] {
        for (_, key, value) in &writes {
            assert!(has_value(&c, id, key, value), "replica {id} lost {key}");
        }
    }
    assert_clean(&mut c);
}

/// F-022: while a configured member has not advertised WAL v3 (a pre-v3 release in a
/// rolling upgrade), an entry over `LEGACY_WAL_ENTRY_BYTES` is refused with a retryable
/// `503` naming the reason, on the leader and through a forward. It is never applied, no
/// replica stops, and entries under the legacy frame still commit. Once every member
/// advertises v3 the same write commits.
#[test]
fn entries_over_1_mib_wait_until_every_member_advertises_wal_v3() {
    use rk_raft_store::ha::replica::LEGACY_WAL_ENTRY_BYTES;

    let mut c = big_cluster(0xF0_22);
    let leader = c.wait_leader(2_000);
    let f = follower_of(&c, leader);
    let old = 6 - leader - f;
    let mut next: ReqId = 0;
    c.faults.lock().unwrap().pre_wal_v3.insert(old);

    let small = blob(LEGACY_WAL_ENTRY_BYTES / 2, 4);
    let resp = call(
        &mut c,
        leader,
        put_bytes("/registry/secrets/default/small", small.clone()),
        &mut next,
        5_000,
    );
    assert!(resp.as_ref().and_then(committed_rev).is_some(), "{resp:?}");

    let big = blob(LEGACY_WAL_ENTRY_BYTES + 1, 5);
    for node in [leader, f] {
        let resp = call(
            &mut c,
            node,
            put_bytes("/registry/secrets/default/big", big.clone()),
            &mut next,
            5_000,
        );
        match resp {
            Some(Response::Proposal(Err(StoreError::Transient(why)))) => {
                assert!(why.contains("WAL format v3"), "node {node}: {why}");
            }
            other => panic!("node {node}: expected a WAL v3 refusal, got {other:?}"),
        }
    }
    assert_eq!(c.replica(leader).unwrap().wal_v3_missing(), &[old]);
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    c.flush_history();
    assert!(
        !c.history.contains_value(&big),
        "a refused write is never applied"
    );
    for id in [1, 2, 3] {
        let r = c.replica(id).unwrap();
        assert!(
            !r.is_poisoned(),
            "replica {id} stopped: {:?}",
            r.poison_reason()
        );
        assert!(has_value(&c, id, "/registry/secrets/default/small", &small));
    }

    // The upgrade completes: the same write commits everywhere.
    c.faults.lock().unwrap().pre_wal_v3.clear();
    let resp = call(
        &mut c,
        f,
        put_bytes("/registry/secrets/default/big", big.clone()),
        &mut next,
        5_000,
    );
    assert!(resp.as_ref().and_then(committed_rev).is_some(), "{resp:?}");
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    for id in [1, 2, 3] {
        assert!(
            has_value(&c, id, "/registry/secrets/default/big", &big),
            "replica {id}"
        );
    }
    assert_clean(&mut c);
}
