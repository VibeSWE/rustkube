//! Exit criteria 2 and 3 (deterministic simulation):
//! * a learner joining after log + WAL compaction catches up from a chunked, CRC-checked
//!   zstd snapshot, is promoted, and serves linearizable reads with byte-identical keys
//!   and revisions (and recovers the installed snapshot across a crash);
//! * one follower's WAL fsync stalled for 12 s does not slow the leader + the healthy
//!   follower: writes commit and ReadIndex reads complete at normal latency.

use bytes::Bytes;
use rk_raft_store::ha::replica::{ReqId, Response};
use rk_raft_store::ha::snapshot::decode_snapshot_meta;
use rk_raft_store::ha::{ConfChange, HaConfig, Request};
use rk_raft_store::{Proposal, ProposalResult};
use rk_store_api::{BatchOp, BatchTxnRequest, KvEntry, StoreError, TxnOutcome, TxnRequest};

use crate::sim::{Cluster, ClusterSpec, call};

fn put(key: &str, val: Bytes) -> Request {
    Request::Propose(Proposal::Txn(TxnRequest::put(
        Bytes::from(key.to_owned()),
        val,
    )))
}

fn all_entries(c: &Cluster, id: u64) -> (Vec<KvEntry>, u64) {
    let r = c.replica(id).unwrap();
    let page = r
        .mvcc()
        .list_page_counted(b"", None, 1_000_000, None)
        .unwrap()
        .page;
    (page.entries, page.rev.get())
}

fn catchup_tune(cfg: &mut HaConfig) {
    cfg.checkpoint_every_entries = 0;
    cfg.log_retain_entries = 8;
    cfg.node.snapshot_chunk_bytes = 4096;
}

#[test]
fn learner_catches_up_from_chunked_zstd_snapshot_then_promotes() {
    let mut spec = ClusterSpec::new(&[1, 2, 3], 0xCA7C);
    spec.joiners = vec![4];
    spec.tune = catchup_tune;
    let mut c = Cluster::new(&spec);
    let mut ids: ReqId = 0;
    let leader = c.wait_leader(5_000);

    // 600 writes (puts, overwrites, deletes, batches) with compressible ~300 B values.
    for i in 0..600u64 {
        let val = Bytes::from(format!("{i:06}-{}", "payload-".repeat(36)));
        let req = match i % 10 {
            7 => Request::Propose(Proposal::Txn(TxnRequest::delete(
                Bytes::from(format!("/obj/{}", (i - 3) % 450)),
                None,
            ))),
            9 => Request::Propose(Proposal::Batch(BatchTxnRequest::new(vec![
                BatchOp::put(Bytes::from(format!("/batch/{i}/a")), val.clone()),
                BatchOp::put(Bytes::from(format!("/batch/{i}/b")), val),
            ]))),
            _ => put(&format!("/obj/{}", i % 450), val),
        };
        let resp = call(&mut c, leader, req, &mut ids, 2_000).unwrap();
        assert!(
            matches!(resp, Response::Proposal(Ok(_))),
            "write {i}: {resp:?}"
        );
    }
    assert!(c.run_until(2_000, Cluster::converged), "{}", c.describe());

    // Snapshot every voter: the log and the WAL get compacted below it.
    for id in [1, 2, 3] {
        c.replica_mut(id).unwrap().request_snapshot();
    }
    assert!(c.run_until(2_000, |c| [1, 2, 3].iter().all(|&id| {
        let r = c.replica(id).unwrap();
        r.latest_snapshot().is_some_and(|b| b.index == r.applied())
    })));
    c.run(50);
    let lr = c.replica(leader).unwrap();
    let info = lr.latest_snapshot().unwrap();
    assert!(
        lr.node().snapshot_source_meta().is_some(),
        "leader missing snapshot source metadata"
    );
    assert!(
        lr.node().snapshot_source().is_none(),
        "idle leader must not pin full compressed snapshot bytes in RAM"
    );
    assert!(
        lr.node().log().first_index() > 100,
        "leader log not compacted"
    );
    let chunks_before = lr.node().stats().snapshot_chunks_sent;
    let snap_bytes = c.latest_snapshot_bytes(leader).unwrap();
    let (meta, raw_len, payload) = decode_snapshot_meta(&snap_bytes).unwrap();
    assert_eq!(
        (meta.index, meta.membership.voters()),
        (info.index, &[1, 2, 3][..])
    );
    assert!(meta.wal_floor > 0, "WAL floor did not advance");
    assert!(
        (payload.len() as u64) * 4 < raw_len,
        "zstd payload {} vs raw {raw_len}",
        payload.len()
    );

    // Join replica 4 as a learner: it must be fed the snapshot (in 4 KiB chunks).
    let resp = call(
        &mut c,
        leader,
        Request::Conf {
            change: ConfChange::AddLearner(4),
            force: false,
        },
        &mut ids,
        3_000,
    );
    match resp {
        Some(Response::Conf(Ok(m))) => assert!(m.is_learner(4)),
        other => panic!("add learner: {other:?}"),
    }
    // Keep writing while it catches up.
    for i in 0..40u64 {
        let resp = call(
            &mut c,
            leader,
            put(&format!("/late/{i}"), Bytes::from("late")),
            &mut ids,
            2_000,
        )
        .unwrap();
        assert!(matches!(resp, Response::Proposal(Ok(_))));
    }
    assert!(
        c.run_until(10_000, Cluster::converged),
        "learner never caught up"
    );
    let lr = c.replica(leader).unwrap();
    assert!(
        lr.node().snapshot_source().is_none(),
        "leader must drop in-RAM snapshot bytes once transfer completes"
    );
    let sent = lr.node().stats().snapshot_chunks_sent - chunks_before;
    let expect_chunks = info.wire_len.div_ceil(4096);
    assert!(
        sent >= expect_chunks,
        "{sent} chunks sent for a {} B snapshot",
        info.wire_len
    );
    let r4 = c.replica(4).unwrap();
    assert_eq!(r4.stats().snapshots_installed, 1);
    assert!(r4.node().log().snapshot_index() >= info.index);

    // Promote and read linearizably on the new voter.
    let resp = call(
        &mut c,
        leader,
        Request::Conf {
            change: ConfChange::PromoteLearner(4),
            force: false,
        },
        &mut ids,
        3_000,
    );
    match resp {
        Some(Response::Conf(Ok(m))) => assert!(m.is_voter(4) && m.voters().len() == 4),
        other => panic!("promote: {other:?}"),
    }
    let resp = call(&mut c, 4, Request::Read, &mut ids, 2_000);
    assert!(matches!(resp, Some(Response::Read(Ok(_)))), "{resp:?}");
    let (on4, rev4) = all_entries(&c, 4);
    let (onl, revl) = all_entries(&c, leader);
    assert_eq!(rev4, revl);
    assert_eq!(
        on4, onl,
        "learner state differs (keys / values / create / mod revs / versions)"
    );
    assert!(on4.len() > 400);

    // The installed snapshot (+ WAL suffix) survives a crash of the new voter.
    c.crash(4);
    c.start(4);
    assert!(c.run_until(5_000, Cluster::converged));
    assert_eq!(all_entries(&c, 4), all_entries(&c, leader));
}

#[test]
fn stalled_follower_fsync_does_not_slow_the_quorum() {
    let mut c = Cluster::new(&ClusterSpec::new(&[1, 2, 3], 0x57A1));
    let mut ids: ReqId = 0;
    let leader = c.wait_leader(5_000);
    let term = c.replica(leader).unwrap().node().term();
    let mut followers: Vec<u64> = [1, 2, 3].into_iter().filter(|&i| i != leader).collect();
    let (stalled, healthy) = (followers.remove(0), followers.remove(0));
    for i in 0..50 {
        call(
            &mut c,
            leader,
            put(&format!("/warm/{i}"), Bytes::from("w")),
            &mut ids,
            1_000,
        )
        .unwrap();
    }
    assert!(c.run_until(1_000, Cluster::converged));

    // Stall the follower's disk for 12 s of simulated time.
    let stall_ms = 12_000;
    let start = c.now;
    c.nodes.get_mut(&stalled).unwrap().stall_until = start + stall_ms;
    let persisted_at_stall = c.replica(stalled).unwrap().node().persisted();
    let (mut writes, mut reads) = (Vec::new(), Vec::new());
    let mut i = 0u64;
    while c.now < start + 10_500 {
        i += 1;
        let t0 = c.now;
        let resp = call(
            &mut c,
            leader,
            put(&format!("/s/{}", i % 64), Bytes::from(format!("{i}"))),
            &mut ids,
            5_000,
        );
        match resp {
            Some(Response::Proposal(Ok(ProposalResult::Txn(TxnOutcome::Committed { .. })))) => {
                writes.push(c.now - t0);
            }
            other => panic!("write during stall: {other:?}"),
        }
        let reader = if i.is_multiple_of(2) { leader } else { healthy };
        let t0 = c.now;
        match call(&mut c, reader, Request::Read, &mut ids, 5_000) {
            Some(Response::Read(Ok(_))) => reads.push(c.now - t0),
            other => panic!("ReadIndex on {reader} during stall: {other:?}"),
        }
        c.run(5);
    }
    let r = c.replica(stalled).unwrap();
    assert_eq!(
        r.node().persisted(),
        persisted_at_stall,
        "the stalled disk completed a write"
    );
    let lr = c.replica(leader).unwrap();
    assert_eq!(
        (lr.node().term(), lr.node().role()),
        (term, rk_raft_store::ha::Role::Leader),
        "leadership churned"
    );
    writes.sort_unstable();
    reads.sort_unstable();
    let p = |v: &[u64], q: usize| v[(v.len() - 1) * q / 100];
    eprintln!(
        "stall {stall_ms} ms on replica {stalled}: {} writes p50/p99/max = {}/{}/{} ms, {} ReadIndex p50/p99/max = {}/{}/{} ms",
        writes.len(),
        p(&writes, 50),
        p(&writes, 99),
        writes[writes.len() - 1],
        reads.len(),
        p(&reads, 50),
        p(&reads, 99),
        reads[reads.len() - 1],
    );
    assert!(writes.len() > 500 && reads.len() > 500);
    assert!(writes[writes.len() - 1] <= 25, "write latency {writes:?}");
    assert!(reads[reads.len() - 1] <= 25, "read latency {reads:?}");

    // After the stall the follower catches up and converges.
    assert!(
        c.run_until(10_000, Cluster::converged),
        "stalled follower never caught up:\n    {}",
        c.describe()
    );
    let page = |id| {
        let r = c.replica(id).unwrap();
        r.mvcc().current_revision()
    };
    assert_eq!(page(stalled), page(leader));
}

fn conf_err(
    c: &mut Cluster,
    node: u64,
    change: ConfChange,
    force: bool,
    ids: &mut ReqId,
) -> &'static str {
    match call(c, node, Request::Conf { change, force }, ids, 2_000) {
        Some(Response::Conf(Err(StoreError::Transient(why)))) => why,
        other => panic!("{change:?} (force {force}) on {node}: expected a refusal, got {other:?}"),
    }
}

#[test]
fn membership_and_leadership_admin_is_validated_and_quorum_safe() {
    let mut c = Cluster::new(&ClusterSpec::new(&[1, 2, 3], 0xAD31));
    let mut ids: ReqId = 0;
    let leader = c.wait_leader(5_000);
    let followers: Vec<u64> = [1, 2, 3].into_iter().filter(|&i| i != leader).collect();

    // Member-ID validation and leader-only admin.
    assert!(
        conf_err(&mut c, leader, ConfChange::AddLearner(0), false, &mut ids)
            .contains("invalid node id")
    );
    assert!(
        conf_err(
            &mut c,
            leader,
            ConfChange::AddLearner(followers[0]),
            false,
            &mut ids
        )
        .contains("already")
    );
    assert!(
        conf_err(
            &mut c,
            leader,
            ConfChange::PromoteLearner(9),
            false,
            &mut ids
        )
        .contains("learner")
    );
    assert!(
        conf_err(&mut c, leader, ConfChange::RemoveMember(9), false, &mut ids)
            .contains("not a member")
    );
    assert!(
        conf_err(
            &mut c,
            leader,
            ConfChange::RemoveMember(leader),
            false,
            &mut ids
        )
        .contains("transfer leadership")
    );
    assert!(
        conf_err(
            &mut c,
            followers[0],
            ConfChange::AddLearner(4),
            false,
            &mut ids
        )
        .contains("leader")
    );
    match call(&mut c, leader, Request::Transfer(9), &mut ids, 1_000) {
        Some(Response::Transfer(Err(_))) => {}
        other => panic!("transfer to a non-member: {other:?}"),
    }

    // Leadership transfer to a caught-up follower.
    let target = followers[1];
    match call(&mut c, leader, Request::Transfer(target), &mut ids, 3_000) {
        Some(Response::Transfer(Ok(t))) => assert_eq!(t, target),
        other => panic!("transfer: {other:?}"),
    }
    let leader = c.wait_leader(3_000);
    assert_eq!(leader, target);
    let (down, healthy): (u64, u64) = {
        let f: Vec<u64> = [1, 2, 3].into_iter().filter(|&i| i != leader).collect();
        (f[0], f[1])
    };

    // One voter down: removing the *healthy* one would leave no healthy quorum.
    c.crash(down);
    c.run(500);
    let why = conf_err(
        &mut c,
        leader,
        ConfChange::RemoveMember(healthy),
        false,
        &mut ids,
    );
    assert!(why.contains("healthy quorum"), "{why}");
    // `force` overrides the preflight check and appends C_new = {leader, down}
    // immediately (Raft §4.1); because `down` is offline, C_new cannot commit until
    // `down` returns.
    let expected = {
        let mut v = vec![leader, down];
        v.sort_unstable();
        v
    };
    ids += 1;
    let force_id = ids;
    assert!(c.submit(
        leader,
        force_id,
        Request::Conf {
            change: ConfChange::RemoveMember(healthy),
            force: true,
        },
    ));
    c.run(50);
    assert_eq!(
        c.replica(leader).unwrap().node().membership().voters(),
        expected.as_slice()
    );
    assert!(
        c.responses.iter().all(|(_, r, _)| *r != force_id),
        "C_new must not commit while `down` is offline"
    );
    // Once the downed voter returns, {leader, down} commits the removal and makes progress.
    c.start(down);
    match c.await_response(force_id, 3_000) {
        Some(Response::Conf(Ok(m))) => assert_eq!(m.voters(), expected.as_slice()),
        other => panic!("forced removal after `down` returned: {other:?}"),
    }
    assert!(c.run_until(5_000, Cluster::converged));
    let leader = c.wait_leader(5_000);
    let resp = call(
        &mut c,
        leader,
        put("/after-removal", Bytes::from("ok")),
        &mut ids,
        3_000,
    );
    assert!(matches!(resp, Some(Response::Proposal(Ok(_)))), "{resp:?}");
}

/// `checkpoint_every_bytes` triggers periodic snapshots before `checkpoint_every_entries`,
/// and `log_retain_bytes` bounds the retained in-memory `RaftLog` payload bytes after
/// snapshot compaction.
#[test]
fn byte_budget_triggers_snapshot_and_bounds_retained_log() {
    let mut spec = ClusterSpec::new(&[1, 2, 3], 0x22_B17E);
    spec.tune = |c| {
        c.checkpoint_every_entries = 10_000;
        c.checkpoint_every_bytes = 32 * 1024;
        c.log_retain_entries = 10_000;
        c.log_retain_bytes = 16 * 1024;
    };
    let mut c = Cluster::new(&spec);
    let mut ids: ReqId = 0;
    let leader = c.wait_leader(3_000);
    let payload = Bytes::from(vec![b'b'; 1024]);
    for i in 0..100u64 {
        let resp = call(
            &mut c,
            leader,
            put(&format!("/bytes/{i:04}"), payload.clone()),
            &mut ids,
            2_000,
        )
        .unwrap();
        assert!(matches!(resp, Response::Proposal(Ok(_))));
    }
    assert!(c.run_until(3_000, |c| {
        [1, 2, 3].iter().all(|&id| {
            c.replica(id)
                .and_then(rk_raft_store::ha::Replica::latest_snapshot)
                .is_some_and(|s| s.index > 80)
        })
    }));
    let lr = c.replica(leader).unwrap();
    assert!(
        lr.stats().snapshots_published >= 1,
        "byte threshold did not trigger periodic snapshot"
    );
    assert!(
        lr.node().log().first_index() > 15,
        "log_retain_bytes did not compact log below log_retain_entries (first_index={})",
        lr.node().log().first_index()
    );
    assert!(
        lr.node().snapshot_source().is_none(),
        "idle leader must not retain snapshot bytes in RAM"
    );
}
