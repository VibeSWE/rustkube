//! Regression tests for dynamic 1→5 growth + full authoritative checkpoints + minority
//! partition safety, unsupported `"RC"` membership record version rejection, and textbook
//! Raft voting rules.

use bytes::Bytes;
use rk_raft_store::ha::log::HaEntry;
use rk_raft_store::ha::node::Role;
use rk_raft_store::ha::replica::ReqId;
use rk_raft_store::ha::{ConfChange, HaConfig, Membership, Replica};
use rk_raft_store::{CodecError, ErrorKind};
use rk_wal::{BatchBuf, ChainBreakPolicy, EngineOptions, WalEngine, WalRecordKind};

use crate::regress_r5::{Joiner, file_is_authoritative};
use crate::regress_r7::{checkpoint, join_and_promote, no_violations, ok_write};
use crate::sim::{CLUSTER, Cluster, ClusterSpec, Disk, SimCkpts};

/// Founder `[1]` grows dynamically to `{1, 2, 3, 4, 5}` (joiners `2..5` start with empty
/// `initial_voters`). All joiners checkpoint full authoritative `{1, 2, 3, 4, 5}`
/// (including founder `1`). After a full cluster restart from checkpoints, partitioning
/// `{4, 5}` from `{1, 2, 3}` guarantees `{4, 5}` NEVER elects a leader while `{1, 2, 3}`
/// elects and commits cleanly; healing converges all 5 with zero violations.
#[test]
fn dynamic_growth_1_to_5_full_checkpoints_restart_and_minority_partition() {
    let mut spec = ClusterSpec::new(&[1], 0x8101);
    spec.joiners = vec![2, 3, 4, 5];
    spec.tune = |c| c.checkpoint_every_entries = 0;
    let mut c = Cluster::new(&spec);
    let mut ids: ReqId = 0;
    assert_eq!(c.wait_leader(5_000), 1);
    ok_write(&mut c, 1, "/boot", &mut ids);

    for id in [2, 3, 4, 5] {
        join_and_promote(&mut c, 1, id, &mut ids);
    }
    for i in 0..8 {
        ok_write(&mut c, 1, &format!("/grow/{i}"), &mut ids);
    }
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());

    let applied = c.replica(1).unwrap().applied();
    for id in 1..=5 {
        assert_eq!(
            c.replica(id).unwrap().node().membership().voters(),
            &[1, 2, 3, 4, 5][..],
            "replica {id} missing full voter set"
        );
        let idx = checkpoint(&mut c, id, applied);
        assert!(
            file_is_authoritative(&mut c.nodes.get_mut(&id).unwrap().ckpts, idx),
            "replica {id} checkpoint lacks authoritative bit"
        );
    }

    // Full cluster restart from checkpoints (joiners 2..5 keep `initial_voters = []`).
    for id in 1..=5 {
        c.crash(id);
    }
    for id in 1..=5 {
        c.start(id);
        assert_eq!(
            c.replica(id).unwrap().node().membership().voters(),
            &[1, 2, 3, 4, 5][..],
            "restarted replica {id} did not recover full {{1..5}}"
        );
    }
    let l = c.wait_leader(5_000);
    ok_write(&mut c, l, "/post-restart", &mut ids);
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());

    // Partition minority `{4, 5}` from majority `{1, 2, 3}`. If 4 or 5 happened to be
    // leader before the partition, check-quorum steps it down; thereafter `{4, 5}` can
    // never elect a leader.
    c.partition(&[4, 5], &[1, 2, 3]);
    assert!(
        c.run_until(1_000, |c| {
            [4, 5]
                .iter()
                .all(|&id| c.replica(id).unwrap().node().role() != Role::Leader)
        }),
        "isolated minority leader never stepped down\n    {}",
        c.describe()
    );
    let won_minority = c.run_until(3_000, |c| {
        [4, 5]
            .iter()
            .any(|&id| c.replica(id).unwrap().node().role() == Role::Leader)
    });
    assert!(
        !won_minority,
        "minority {{4, 5}} elected a leader!\n    {}",
        c.describe()
    );

    // Majority `{1, 2, 3}` elects and commits writes cleanly.
    assert!(
        c.run_until(5_000, |c| {
            c.leader().is_some_and(|l| [1, 2, 3].contains(&l))
        }),
        "majority {{1, 2, 3}} failed to elect\n    {}",
        c.describe()
    );
    let maj_leader = c.leader().unwrap();
    assert!([1, 2, 3].contains(&maj_leader));
    for i in 0..5 {
        ok_write(&mut c, maj_leader, &format!("/maj/{i}"), &mut ids);
    }
    for id in [4, 5] {
        assert_ne!(c.replica(id).unwrap().node().role(), Role::Leader);
    }

    // Heal and verify convergence.
    c.heal();
    let l2 = c.wait_leader(5_000);
    ok_write(&mut c, l2, "/healed", &mut ids);
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    c.flush_history();
    no_violations(&c);
}

/// Encodes a malformed/legacy `"RC"` record with version `ver` (no full membership) and a
/// valid CRC32C.
fn raw_rc_version(ver: u8, term: u64, index: u64, node: u64) -> Bytes {
    let mut raw = b"RC".to_vec();
    raw.extend_from_slice(&[ver, 1]); // ver, AddLearner
    raw.extend_from_slice(&term.to_le_bytes());
    raw.extend_from_slice(&index.to_le_bytes());
    raw.extend_from_slice(&node.to_le_bytes());
    let crc = rk_wal::crc32c(&raw);
    raw.extend_from_slice(&crc.to_le_bytes());
    Bytes::from(raw)
}

/// Decoding any unsupported `"RC"` membership record version (including legacy partial
/// `v1`) fails cleanly with `CodecError::BadVersion`, and opening a WAL containing one
/// fails closed with `ErrorKind::EntryCorrupt`.
#[test]
fn legacy_partial_rc_versions_rejected_on_decode_and_wal_open() {
    for bad_ver in [0u8, 1, 3, u8::MAX] {
        let raw = raw_rc_version(bad_ver, 1, 2, 4);
        assert_eq!(
            HaEntry::from_raw(raw).unwrap_err(),
            CodecError::BadVersion(u16::from(bad_ver)),
            "version {bad_ver} accepted"
        );
    }

    // Write a legacy v1 RC entry into a WAL and verify `Replica::open` fails closed.
    let disk = Disk::new(64 << 10, 4);
    {
        let opts = EngineOptions {
            chain_break: ChainBreakPolicy::Refuse,
            compacted_index: 0,
        };
        let mut wal = WalEngine::open(disk.clone(), opts).unwrap();
        let mut batch = BatchBuf::new();
        let noop = HaEntry::store(1, 1, rk_raft_store::EntryKind::Noop).unwrap();
        assert!(batch.push(WalRecordKind::Entry, &noop.raw));
        assert!(batch.push(WalRecordKind::Entry, &raw_rc_version(1, 1, 2, 4)));
        wal.commit(&batch).unwrap();
    }
    let mut ck = SimCkpts::default();
    let mut cfg = HaConfig::new(CLUSTER, 4, &[]);
    cfg.node.boot_nonce = 4;
    cfg.max_entry_bytes = 16 << 10;
    let err = Replica::open(cfg, disk, &mut ck).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::EntryCorrupt);
    assert_eq!(err.codec(), Some(CodecError::BadVersion(1)));
}

/// Textbook Raft §4.1/§5.2 vote rules:
/// - Only an active voter campaigns; learners and non-voting members never campaign.
/// - Active leader lease (Ongaro §4.2.3) blocks disruptive `(Pre)Vote` requests from
///   non-voters / unknown nodes without bumping term or granting votes.
/// - Once the leader lease expires, any joined replica (non-empty voter set) evaluates
///   standard Raft term, durable-vote, and log-up-to-date rules so partial promotion
///   delivery never deadlocks elections.
/// - An uninitialized joiner (empty voter set) never campaigns and never grants votes.
#[test]
fn textbook_raft_vote_rules_enforce_lease_uninitialized_and_voter_only_campaign() {
    // Voter 1 of `{1, 2, 3}` with learner 4 and active leader 2: blocks disruptive votes
    // from learner 4 and unknown 9 while leader 2's lease is active.
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let mut cfg = HaConfig::new(CLUSTER, 1, &[1, 2, 3]);
    cfg.node.boot_nonce = 1;
    cfg.max_entry_bytes = 16 << 10;
    let mut n = Joiner::open(&cfg, &disk, &mut ck);
    n.pump(&mut ck);
    let with_learner = Membership::with_voters(&[1, 2, 3])
        .apply(ConfChange::AddLearner(4))
        .unwrap();
    n.r.step(rk_raft_store::ha::msg::Message {
        cluster_id: CLUSTER,
        from: 2,
        to: 1,
        term: 1,
        lineage_id: 0,
        body: rk_raft_store::ha::msg::MsgBody::Append {
            prev_index: 0,
            prev_term: 0,
            commit: 1,
            entries: vec![HaEntry::conf(
                1,
                1,
                ConfChange::AddLearner(4),
                &with_learner,
            )],
        },
    });
    n.pump(&mut ck);
    assert!(n.r.node().membership().is_learner(4));

    // Active leader lease: disruptive (Pre)Votes from learner 4 or unknown 9 are dropped
    // without granting a vote or bumping term.
    let lease_term = n.r.node().term();
    for disruptor in [4, 9] {
        for pre in [true, false] {
            assert_eq!(
                n.vote_answer(&mut ck, disruptor, lease_term + 2, pre),
                None,
                "active leader lease did not drop disruptive vote from {disruptor} (pre={pre})"
            );
            assert_eq!(
                n.r.node().term(),
                lease_term,
                "active leader lease bumped term for disruptor {disruptor}"
            );
        }
    }

    // Expire leader lease: joined voter evaluates standard Raft term / up-to-date rules,
    // granting at most one vote per term.
    for _ in 0..50 {
        n.r.tick();
    }
    let t = n.r.node().term() + 2;
    assert_eq!(n.vote_answer(&mut ck, 2, t, true), Some(true));
    assert_eq!(n.vote_answer(&mut ck, 2, t, false), Some(true));
    // Already voted for 2 in term `t`: refuses a second candidate in the same term.
    assert_eq!(n.vote_answer(&mut ck, 4, t, false), Some(false));

    // Non-voter `4` opened with `initial_voters = [1, 2, 3]` (does not contain self):
    // never campaigns even after hundreds of ticks.
    let disk4 = Disk::new(64 << 10, 4);
    let mut ck4 = SimCkpts::default();
    let mut cfg4 = HaConfig::new(CLUSTER, 4, &[1, 2, 3]);
    cfg4.node.boot_nonce = 4;
    cfg4.max_entry_bytes = 16 << 10;
    let mut n4 = Joiner::open(&cfg4, &disk4, &mut ck4);
    for _ in 0..300 {
        n4.r.tick();
        n4.pump(&mut ck4);
    }
    assert_eq!(n4.r.node().stats().elections, 0, "non-voter campaigned");

    // Completely uninitialized joiner (`initial_voters = []`): never campaigns AND never
    // grants votes.
    let disk5 = Disk::new(64 << 10, 4);
    let mut ck5 = SimCkpts::default();
    let mut cfg5 = HaConfig::new(CLUSTER, 5, &[]);
    cfg5.node.boot_nonce = 5;
    cfg5.max_entry_bytes = 16 << 10;
    let mut n5 = Joiner::open(&cfg5, &disk5, &mut ck5);
    for _ in 0..300 {
        n5.r.tick();
        n5.pump(&mut ck5);
    }
    assert_eq!(
        n5.r.node().stats().elections,
        0,
        "uninitialized joiner campaigned"
    );
    for pre in [true, false] {
        assert_eq!(
            n5.vote_answer(&mut ck5, 1, 2, pre),
            Some(false),
            "uninitialized joiner granted vote (pre={pre})"
        );
    }
}
