//! Regression tests, one (or more) per finding of the Astra 6.2 R3 review of
//! `rk-raft-store-ha`: `P1-1` … `P1-7` (consensus / crash-recovery / WAL safety) and
//! `P2-8` … `P2-10`.
//!
//! Replica-level tests reuse the hand-driven follower [`Rig`] of [`crate::regress_r2`]
//! (replica `1`; leader traffic injected as messages; every WAL job through the
//! production durable protocol; a crash drops the replica + writer and reopens both).
//! `P1-6` drives two bare [`RaftNode`]s against each other.

use std::collections::BTreeMap;

use bytes::Bytes;
use rk_raft_store::ha::log::{HaEntry, RaftLog};
use rk_raft_store::ha::msg::{Message, MsgBody};
use rk_raft_store::ha::node::{
    HardState, LogMark, NodeConfig, NodeState, PersistJob, RaftNode, Role,
};
use rk_raft_store::ha::persist::{ReplayBase, WalWriter, load_hard_state};
use rk_raft_store::ha::{ConfChange, HaConfig, Membership, Replica};
use rk_raft_store::{EntryKind, PutEntry};
use rk_store_api::Revision;
use rk_wal::ChainBreakPolicy;

use crate::regress_r2::{
    Rig, append, append_resps, empty_snapshot_msg, max_acked, msg, noops, put_entry, rig_cfg,
    snapshot_acked, snapshot_msg, snapshot_requires_reset, vote_granted, vote_req,
};
use crate::sim::{CLUSTER, Disk, SimCkpts};

// ---------------------------------------------------------------------- helpers

fn truncating() -> HaConfig {
    rig_cfg(|c| c.chain_break = ChainBreakPolicy::TruncateToPrefix)
}

/// Raw WAL device images (to tear everything written after them).
fn images(f: &Rig) -> Vec<Vec<u8>> {
    f.disk.store().images().to_vec()
}

/// Corrupts every byte written since `before` (a torn tail: `TruncateToPrefix` drops it).
fn tear_since(f: &Rig, before: &[Vec<u8>]) {
    let mut st = f.disk.store();
    let mut torn = 0;
    for (slot, old) in before.iter().enumerate() {
        let img = st.image_mut(slot as u32).unwrap();
        if let Some(first) = img.iter().zip(old).position(|(a, b)| a != b) {
            for byte in img.iter_mut().skip(first) {
                *byte ^= 0x5A;
            }
            torn += 1;
        }
    }
    assert!(torn > 0, "nothing was written since the image");
}

/// Ticks past any leader lease (the replica never campaigns while behind its watermark).
fn outlive_lease(f: &mut Rig) {
    for _ in 0..200 {
        f.r.tick();
        f.advance();
    }
    assert_ne!(f.r.node().role(), Role::Leader);
}

/// Replay floor of the newest local snapshot (kept local: the in-memory blob is the
/// wire form, which never carries it).
fn min_replay_lsn(r: &Replica) -> u64 {
    assert!(r.latest_snapshot().is_some());
    r.min_replay_lsn()
}

/// A `Put` of `/k/<index>` whose value names the term that wrote it.
fn tagged_put(term: u64, index: u64, rev: u64) -> HaEntry {
    HaEntry::store(
        term,
        index,
        EntryKind::Put(PutEntry {
            key: Bytes::from(format!("/k/{index:08}")),
            value: Bytes::from(format!("term-{term}")),
            create_rev: Revision(rev),
            mod_rev: Revision(rev),
            version: 1,
            lease_ttl_secs: None,
        }),
    )
    .unwrap()
}

fn value_of(r: &Replica, index: u64) -> Option<Bytes> {
    let (e, _) = r
        .mvcc()
        .get_sync(format!("/k/{index:08}").as_bytes(), None)
        .unwrap();
    e.map(|e| e.value)
}

// ---------------------------------------------------------------------- P1-1

/// A (2) and B (1) acknowledged `(1, 11)`, C (3) holds only 10. B's WAL loses 10..=11
/// (`TruncateToPrefix`: it recovers 9), then installs A's snapshot at `(10, 1)` — a
/// same-term partial repair below the acknowledged entry. The watermark stays `(1, 11)`
/// (durably), so when A fails B refuses C's (pre-)vote.
#[test]
fn p1_1_partial_repair_below_the_watermark_never_lowers_it() {
    let mut b = Rig::new(truncating());
    b.step(append(2, 1, (0, 0), 0, noops(1, 1..=9)));
    b.pump();
    let before = images(&b);
    b.step(append(2, 1, (9, 1), 0, noops(1, 10..=11)));
    b.pump();
    assert_eq!(max_acked(&b.sent), 11);
    assert_eq!(b.r.node().watermark(), LogMark::at(11, 1));

    tear_since(&b, &before);
    b.crash();
    assert_eq!(b.log_end(), (9, 1));
    assert_eq!(b.r.node().watermark(), LogMark::at(11, 1));

    // A repairs B with a snapshot at (10, 1): still below the acknowledged entry 11.
    b.step(empty_snapshot_msg(2, 1, 10));
    b.pump();
    assert!(snapshot_acked(&b.sent, 10));
    assert_eq!(b.log_end(), (10, 1));
    assert_eq!(
        b.r.node().watermark(),
        LogMark::at(11, 1),
        "snapshot install lowered the watermark"
    );
    assert_eq!(
        load_hard_state(&mut b.ck).unwrap().watermark,
        LogMark::at(11, 1)
    );
    assert!(b.r.node().behind_watermark());

    // A fails; C (log ends at (10, 1)) campaigns in term 2: refused.
    outlive_lease(&mut b);
    let mark = b.sent.len();
    b.step(vote_req(3, 2, (10, 1), true));
    b.step(vote_req(3, 2, (10, 1), false));
    b.pump();
    let sent = b.sent_since(mark).to_vec();
    assert_eq!(vote_granted(&sent, 3, true), Some(false), "{sent:?}");
    assert_eq!(vote_granted(&sent, 3, false), Some(false), "{sent:?}");

    // Also after another restart (the watermark is durable).
    b.crash();
    assert_eq!(b.r.node().watermark(), LogMark::at(11, 1));
    outlive_lease(&mut b);
    let mark = b.sent.len();
    b.step(vote_req(3, 3, (10, 1), false));
    b.pump();
    assert_eq!(vote_granted(b.sent_since(mark), 3, false), Some(false));

    // A higher-term overwrite raises it again (never lowers it): A (term 4) heals B.
    b.step(vote_req(2, 4, (11, 1), false));
    b.pump();
    b.step(append(2, 4, (10, 1), 0, {
        let mut e = noops(1, 11..=11);
        e.extend(noops(4, 12..=12));
        e
    }));
    b.pump();
    assert_eq!(b.r.node().watermark(), LogMark::at(12, 4));
    assert!(!b.r.node().behind_watermark());
}

/// A leader overwrite below an acknowledged entry only ever raises the watermark: the
/// replacement has a higher term.
#[test]
fn p1_1_overwrite_raises_the_watermark_in_term_order() {
    let mut f = Rig::new(rig_cfg(|_| {}));
    f.step(append(2, 1, (0, 0), 0, noops(1, 1..=11)));
    f.pump();
    assert_eq!(f.r.node().watermark(), LogMark::at(11, 1));
    // Term 2 replaces 5.. with a shorter log: (2, 5) > (1, 11).
    f.step(append(3, 2, (4, 1), 0, noops(2, 5..=5)));
    // Before the replacement is cut the watermark is untouched (never lowered).
    assert_eq!(f.r.node().watermark(), LogMark::at(11, 1));
    f.pump();
    assert_eq!(f.r.node().watermark(), LogMark::at(5, 2));
    assert_eq!(
        load_hard_state(&mut f.ck).unwrap().watermark,
        LogMark::at(5, 2)
    );
}

// ---------------------------------------------------------------------- P1-2

/// Entry 11 reached the WAL but the crash hit before its watermark publish (the sidecar
/// says 10). `Replica::open` raises the sidecar to `(1, 11)` on disk before it returns,
/// i.e. before any RPC. (Unreleased pre-lineage `"HV"` / `"HW"` sidecars are refused
/// outright since R16: `regress_r14::p2_4_*`, `regress_r15`.)
#[test]
fn p1_2_open_persists_the_recovered_tip_before_any_rpc() {
    let mut f = Rig::new(rig_cfg(|_| {}));
    f.step(append(2, 1, (0, 0), 0, noops(1, 1..=10)));
    f.pump();
    assert_eq!(
        load_hard_state(&mut f.ck).unwrap().watermark,
        LogMark::at(10, 1)
    );
    f.step(append(2, 1, (10, 1), 0, noops(1, 11..=11)));
    f.advance();
    let job = f.queue.pop_front().unwrap();
    f.wal.write(&job).unwrap(); // WAL commit only: no watermark publish, no report
    assert_eq!(
        load_hard_state(&mut f.ck).unwrap().watermark,
        LogMark::at(10, 1)
    );

    f.crash();
    assert_eq!(f.log_end(), (11, 1));
    assert_eq!(
        load_hard_state(&mut f.ck).unwrap().watermark,
        LogMark::at(11, 1),
        "recovered tip not durable before open returned"
    );
    assert_eq!(f.r.node().watermark(), LogMark::at(11, 1));
    // A duplicate append is acknowledged on a durable watermark.
    let mark = f.sent.len();
    f.step(append(2, 1, (10, 1), 0, noops(1, 11..=11)));
    f.pump();
    assert_eq!(max_acked(f.sent_since(mark)), 11);
}

// ---------------------------------------------------------------------- P1-3

/// The WAL holds term-1 `1..=120`, then a durable term-2 overwrite `51..=100`. The
/// follower applies term-2 entries through 106 while its ring is full (101..=106 not
/// durable yet) and snapshots at 106 to free it. `TruncateToPrefix` later cuts the WAL
/// before the overwrite: replay must not attach the old term-1 `107..=120` to the
/// term-2 snapshot (its replay floor skips the superseded run).
#[test]
fn p1_3_ring_full_snapshot_never_resurrects_a_pre_overwrite_suffix() {
    let mut f = Rig::new(truncating());
    f.step(append(2, 1, (0, 0), 0, noops(1, 1..=120)));
    f.pump();
    let before = images(&f);
    f.step(append(3, 2, (50, 1), 0, noops(2, 51..=100)));
    f.pump();
    assert_eq!((f.r.node().persisted(), f.log_end()), (100, (100, 2)));
    assert!(!f.r.node().stale_suffix_outstanding());

    f.step(append(3, 2, (100, 2), 106, noops(2, 101..=110)));
    f.advance(); // 101..=110 queued, not durable
    assert_eq!((f.r.applied(), f.r.node().persisted()), (106, 100));
    f.r.on_ring_full();
    f.advance();
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(106));
    assert!(!snapshot_requires_reset(&f.r));
    let floor = min_replay_lsn(&f.r);
    assert!(floor > 0, "local snapshot without a replay floor");

    tear_since(&f, &before);
    f.crash();
    let log = f.r.node().log();
    assert_eq!(
        (log.snapshot_index(), log.last_index(), log.last_term()),
        (106, 106, 2),
        "the old term-1 suffix was re-attached to the term-2 snapshot"
    );
    assert_eq!(f.r.node().log().term(107), None);
    assert!(
        min_replay_lsn(&f.r) <= f.wal.wal().durable_index() + 1,
        "new records would land below the replay floor"
    );

    // The replica is healthy: the term-2 suffix replicates on top of the snapshot.
    f.step(append(3, 2, (106, 2), 106, noops(2, 107..=110)));
    f.pump();
    f.crash();
    assert_eq!(f.log_end(), (110, 2));
}

/// The replay floor follows the latest overwrite at or below the snapshot, also across a
/// restart (recovered runs) and a later snapshot.
#[test]
fn p1_3_replay_floor_survives_restart_and_stays_monotonic() {
    let mut f = Rig::new(rig_cfg(|_| {}));
    f.step(append(2, 1, (0, 0), 0, noops(1, 1..=40)));
    f.pump();
    f.step(append(3, 2, (20, 1), 30, noops(2, 21..=35)));
    f.pump();
    f.r.request_snapshot();
    f.pump();
    let first = min_replay_lsn(&f.r);
    assert!(first > 1);
    f.crash();
    assert_eq!(f.log_end(), (35, 2));
    f.step(append(3, 2, (35, 2), 35, noops(2, 36..=38)));
    f.pump();
    f.r.request_snapshot();
    f.pump();
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(35));
    assert!(min_replay_lsn(&f.r) >= first);
    f.crash();
    assert_eq!(f.log_end(), (38, 2));
}

// ---------------------------------------------------------------------- P1-4

/// A background snapshot at 20 starts while a term-2 overwrite `21..=25` is not durable
/// yet. The overwrite completes and the follower acknowledges 25 while the snapshot is
/// still being built; the snapshot then publishes and the replica crashes. Recovery must
/// keep entry 25 (no reset barrier is ever queued behind an acknowledged suffix).
#[test]
fn p1_4_background_snapshot_never_discards_an_entry_acknowledged_while_it_builds() {
    let mut f = Rig::new(rig_cfg(|_| {}));
    f.step(append(2, 1, (0, 0), 20, noops(1, 1..=30)));
    f.pump();
    assert_eq!(f.r.applied(), 20);
    f.step(append(3, 2, (20, 1), 20, noops(2, 21..=25)));
    f.r.request_snapshot();
    let ready = f.r.advance(&mut f.ck);
    f.sent.extend(ready.messages);
    f.queue.extend(ready.persist);
    assert!(f.r.node().stale_suffix_outstanding());
    let task = ready.snapshot.expect("background snapshot at 20");
    assert_eq!(task.index(), 20);

    // While it builds: 21..=25 become durable and are acknowledged (to the term-2 leader).
    let mark = f.sent.len();
    assert!(f.write());
    f.advance();
    assert_eq!(f.r.node().persisted(), 25);
    assert_eq!(max_acked(f.sent_since(mark)), 25);

    // The snapshot publishes, then the power fails.
    let run = task.run(&mut f.ck);
    f.r.on_snapshot_done(run);
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(20));
    assert!(!snapshot_requires_reset(&f.r));
    assert!(
        !f.r.node().reset_outstanding(),
        "reset barrier behind an ack"
    );
    f.crash();
    assert_eq!(f.log_end(), (25, 2), "acknowledged entry 25 lost");
    assert_eq!(f.r.node().log().snapshot_index(), 20);
}

// ---------------------------------------------------------------------- P1-5

/// B acknowledged term-2 `1..=20`, but its WAL lost the overwrite and it reopens with the
/// old term-1 `1..=20`. The surviving leader (remembering `matched = 20`) sends a
/// `Heartbeat` committing 20: B must not apply the obsolete entries; it asks for an
/// `Append` instead, which repairs it to term 2.
#[test]
fn p1_5_heartbeat_never_commits_an_unverified_recovered_log() {
    let mut b = Rig::new(truncating());
    let rev0 = b.r.mvcc().current_revision().get();
    let old: Vec<HaEntry> = (1..=20).map(|i| tagged_put(1, i, rev0 + i)).collect();
    b.step(append(3, 1, (0, 0), 0, old));
    b.pump();
    let before = images(&b);
    let new: Vec<HaEntry> = (1..=20).map(|i| tagged_put(2, i, rev0 + i)).collect();
    b.step(append(2, 2, (0, 0), 0, new.clone()));
    b.pump();
    assert_eq!(max_acked(&b.sent), 20);
    assert_eq!(b.r.node().watermark(), LogMark::at(20, 2));

    tear_since(&b, &before);
    b.crash();
    assert_eq!(b.log_end(), (20, 1));
    assert_eq!(b.r.node().verified(), 0);

    let mark = b.sent.len();
    b.step(msg(2, 2, MsgBody::Heartbeat { commit: 20, ctx: 1 }));
    b.pump();
    assert_eq!(
        b.r.node().commit(),
        0,
        "heartbeat committed an unverified log"
    );
    assert_eq!(b.r.applied(), 0);
    assert_eq!(value_of(&b.r, 1), None);
    let resps = append_resps(b.sent_since(mark));
    assert!(
        resps.contains(&(true, 20)),
        "no append verification requested: {resps:?}"
    );
    assert!(
        b.sent_since(mark)
            .iter()
            .any(|m| matches!(m.body, MsgBody::HeartbeatResp { ctx: 1 }))
    );

    // The leader verifies and repairs; only now does anything apply — term 2.
    b.step(append(2, 2, (0, 0), 20, new));
    b.pump();
    assert_eq!((b.r.applied(), b.log_end()), (20, (20, 2)));
    for i in [1, 20] {
        assert_eq!(value_of(&b.r, i).as_deref(), Some(&b"term-2"[..]));
    }
    // Verified now: a heartbeat commits at full speed with no extra round trip.
    let mark = b.sent.len();
    b.step(msg(2, 2, MsgBody::Heartbeat { commit: 20, ctx: 2 }));
    b.pump();
    assert!(append_resps(b.sent_since(mark)).is_empty());
}

// ---------------------------------------------------------------------- P1-6

/// Two bare consensus cores (`1` = A, `2` = B) with voter `3` (C) offline; every persist
/// job completes at once.
struct Pair {
    nodes: BTreeMap<u64, RaftNode>,
}

impl Pair {
    fn cfg(id: u64) -> NodeConfig {
        let mut c = NodeConfig::new(CLUSTER, id);
        c.boot_nonce = id;
        c
    }

    fn pump(&mut self) {
        for _ in 0..10_000 {
            let mut out: Vec<Message> = Vec::new();
            for n in self.nodes.values_mut() {
                let (msgs, jobs) = n.take_ready();
                out.extend(msgs);
                for j in jobs {
                    n.on_persisted(j.seq, j.last());
                }
                let (msgs, _) = n.take_ready();
                out.extend(msgs);
            }
            if out.is_empty() {
                return;
            }
            for m in out {
                if let Some(n) = self.nodes.get_mut(&m.to) {
                    n.step(m);
                }
            }
        }
        panic!("message storm");
    }

    fn node(&mut self, id: u64) -> &mut RaftNode {
        self.nodes.get_mut(&id).unwrap()
    }

    fn propose(&mut self, n: u64) {
        let a = self.node(1);
        for _ in 0..n {
            let (term, index) = a.next_entry_pos();
            a.append(HaEntry::store(term, index, EntryKind::Noop).unwrap())
                .unwrap();
        }
        self.pump();
    }
}

/// A and B commit 11 (C offline); B's WAL loses entry 11 and it reopens at 10. The
/// leader remembers `matched = 11`: B's rejection of `prev = 11` must rewind it, or the
/// probe is clamped back to 12 forever. A repairs B and commits entry 12.
#[test]
fn p1_6_leader_repairs_a_follower_below_its_remembered_match() {
    let membership = Membership::with_voters(&[1, 2, 3]);
    let state = NodeState {
        membership: membership.clone(),
        ..NodeState::default()
    };
    let mut p = Pair {
        nodes: [1, 2]
            .into_iter()
            .map(|id| (id, RaftNode::new(Pair::cfg(id), state.clone())))
            .collect(),
    };
    for _ in 0..100 {
        if p.node(1).is_leader() {
            break;
        }
        p.node(1).tick();
        p.pump();
    }
    assert!(p.node(1).is_leader());
    let start = p.node(1).log().last_index();
    p.propose(11 - start);
    assert_eq!(p.node(1).commit(), 11);
    assert_eq!(p.node(1).match_index(2), Some(11));

    // B restarts with entry 11 gone (its watermark still says (term, 11)).
    let b = p.nodes.remove(&2).unwrap();
    let mut log = RaftLog::new(0, 0);
    for i in 1..=10 {
        log.push(b.log().entry(i).unwrap().clone());
    }
    let reopened = RaftNode::new(
        Pair::cfg(2),
        NodeState {
            hard_state: HardState {
                commit: 10,
                lineage_id: 0,
                ..b.hard_state()
            },
            log,
            membership,
            pending_reset: None,
            watermark: b.watermark(),
        },
    );
    assert!(reopened.behind_watermark());
    p.nodes.insert(2, reopened);

    p.propose(1);
    assert_eq!(p.node(2).log().last_index(), 12, "B never repaired");
    assert_eq!(p.node(1).commit(), 12, "entry 12 never committed");
    assert_eq!(p.node(1).match_index(2), Some(12));
    assert!(!p.node(2).behind_watermark());
}

/// A delayed rejection of an older `Append` (below the match index) never rewinds a
/// healthy pipeline.
#[test]
fn p1_6_stale_rejection_never_rewinds_the_match() {
    let state = NodeState {
        membership: Membership::with_voters(&[1, 2, 3]),
        ..NodeState::default()
    };
    let mut p = Pair {
        nodes: [1, 2]
            .into_iter()
            .map(|id| (id, RaftNode::new(Pair::cfg(id), state.clone())))
            .collect(),
    };
    while !p.node(1).is_leader() {
        p.node(1).tick();
        p.pump();
    }
    p.propose(20);
    let matched = p.node(1).match_index(2).unwrap();
    let term = p.node(1).term();
    p.node(1).step(Message {
        cluster_id: CLUSTER,
        from: 2,
        to: 1,
        term,
        lineage_id: 0,
        body: MsgBody::AppendResp {
            reject: true,
            index: 5,
            hint: 4,
        },
    });
    assert_eq!(p.node(1).match_index(2), Some(matched));
    assert_eq!(p.node(1).progress(2).unwrap().state, "replicate");
}

// ---------------------------------------------------------------------- P1-7

/// The ring is nearly full; the replica restarts (`jobs` = one synthetic span covering
/// the recovered WAL) and a write larger than the free space blocks on `RingFull`. A
/// snapshot covering the whole recovered WAL arrives: its floor releases the entire
/// completed WAL at once, the blocked pre-install job is dropped (never ahead of the
/// reset marker) and the marker is written and acknowledged.
#[test]
fn p1_7_install_after_restart_on_a_full_ring_never_deadlocks() {
    let mut f = Rig::new(rig_cfg(|_| {}));
    let mut last = 0;
    while f.ring_full == 0 {
        let es: Vec<HaEntry> = (1..=2)
            .map(|k| put_entry(1, last + k, 1, 8 << 10))
            .collect();
        f.step(append(2, 1, (last, if last == 0 { 0 } else { 1 }), 0, es));
        last += 2;
        f.pump();
        assert!(last < 400, "ring never filled");
    }
    f.crash(); // the stuck job is lost; the ring stays full of the recovered WAL
    let recovered = f.r.node().log().last_index();
    let wal_last = f.wal.wal().durable_index();
    // A new write larger than the remaining space blocks.
    let es: Vec<HaEntry> = (1..=2)
        .map(|k| put_entry(1, recovered + k, 1, 8 << 10))
        .collect();
    f.step(append(2, 1, (recovered, 1), 0, es));
    f.pump();
    assert!(
        f.ring_full >= 2 && !f.queue.is_empty(),
        "the write did not block"
    );

    let s = recovered + 1_000;
    f.step(empty_snapshot_msg(2, 1, s));
    let ready = f.r.advance(&mut f.ck);
    let floor = ready.wal_floor.expect("install must release the WAL");
    assert!(
        floor >= wal_last,
        "floor {floor} keeps part of the superseded WAL (end {wal_last})"
    );
    f.sent.extend(ready.messages);
    f.wal.advance_floor(floor).unwrap();
    f.queue.extend(ready.persist);
    assert!(
        f.queue.len() >= 2,
        "the marker queued behind the blocked job"
    );
    f.pump();
    assert!(f.queue.is_empty(), "the reset marker was never written");
    assert!(snapshot_acked(&f.sent, s), "snapshot never acknowledged");
    assert_eq!(
        f.wal.wal().durable_index() - wal_last,
        2,
        "only the marker job (marker + hard state) is written: the superseded write is dropped"
    );
    f.crash();
    assert_eq!(f.log_end(), (s, 1));
    assert!(!f.r.node().reset_outstanding());
}

// ---------------------------------------------------------------------- P2-8

/// Repeated `RingFull` reports with an unchanged floor never re-send it to the writer.
#[test]
fn p2_8_an_unchanged_wal_floor_is_never_resent() {
    let mut f = Rig::new(rig_cfg(|c| c.retain_snapshots = 2));
    let mut last = 0;
    let mut floors = Vec::new();
    for round in 0..2 {
        for _ in 0..3 {
            let rev0 = f.r.mvcc().current_revision().get();
            let es: Vec<HaEntry> = (1..=2)
                .map(|k| put_entry(1, last + k, rev0 + k, 2 << 10))
                .collect();
            f.step(append(
                2,
                1,
                (last, if last == 0 { 0 } else { 1 }),
                last + 2,
                es,
            ));
            last += 2;
            f.pump();
        }
        f.r.request_snapshot();
        let ready = f.r.advance(&mut f.ck);
        f.queue.extend(ready.persist);
        let run = ready.snapshot.unwrap().run(&mut f.ck);
        f.r.on_snapshot_done(run);
        floors.push((round, f.r.advance(&mut f.ck).wal_floor));
        f.pump();
    }
    // The first snapshot released its floor; the second keeps the older one retained.
    assert!(matches!(floors[0], (0, Some(fl)) if fl > 0), "{floors:?}");
    assert_eq!(floors[1].1, None, "the unchanged floor was re-sent");
    // The ring fills: the first report drops to the newest snapshot's floor...
    f.r.on_ring_full();
    let raised = f.r.advance(&mut f.ck).wal_floor;
    assert!(raised.is_some_and(|r| Some(r) > floors[0].1), "{raised:?}");
    // ...and every further report with nothing new sends nothing (no busy wakeups).
    for _ in 0..10 {
        f.r.on_ring_full();
        assert_eq!(f.r.advance(&mut f.ck).wal_floor, None);
    }
}

// ---------------------------------------------------------------------- P2-9

/// A snapshot published under the old (larger) cap still recovers once the replica is
/// configured with a 64 KiB publication / transfer cap, while new publications and
/// transfers over the cap are refused.
#[test]
fn p2_9_recovery_reads_snapshots_over_the_publication_cap() {
    let mut f = Rig::new(rig_cfg(|_| {}));
    let rev0 = f.r.mvcc().current_revision().get();
    for k in 0..5u64 {
        let es: Vec<HaEntry> = (1..=4)
            .map(|i| put_entry(1, k * 4 + i, rev0 + k * 4 + i, 8 << 10))
            .collect();
        let prev = (k * 4, if k == 0 { 0 } else { 1 });
        f.step(append(2, 1, prev, k * 4 + 4, es));
        f.pump();
    }
    f.r.request_snapshot();
    f.pump();
    let big = f.r.latest_snapshot().unwrap().bytes.len() as u64;
    assert_eq!(f.r.latest_snapshot().unwrap().index, 20);
    let cap = 64u64 << 10;
    assert!(
        big > cap,
        "snapshot of {big} B does not exceed the 64 KiB cap"
    );

    f.cfg.max_snapshot_file_bytes = cap;
    f.cfg.node.max_snapshot_bytes = cap;
    f.reopen()
        .expect("a pre-upgrade snapshot over the new cap must still open");
    assert_eq!(f.r.applied(), 20);
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(20));
    assert_eq!(f.r.snapshot_limits().max_file, cap);

    // New local publication over the cap: refused, nothing published.
    let es: Vec<HaEntry> = (21..=22)
        .map(|i| put_entry(1, i, rev0 + i, 8 << 10))
        .collect();
    f.step(append(2, 1, (20, 1), 22, es));
    f.pump();
    f.r.request_snapshot();
    f.pump();
    assert!(f.r.stats().snapshot_failures >= 1);
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(20));

    // A transfer over the cap: refused.
    let mark = f.sent.len();
    let snap = snapshot_msg(2, 1, 100, &f.r);
    f.step(snap);
    f.pump();
    assert!(
        f.sent_since(mark).iter().any(|m| matches!(
            m.body,
            MsgBody::SnapshotResp {
                index: 100,
                reject: true,
                ..
            }
        )),
        "oversize transfer accepted"
    );
    assert_eq!(f.r.applied(), 22);
}

// ---------------------------------------------------------------------- P2-10

/// A joiner bootstrapped with empty `initial_voters` replays full-membership `RC`
/// entries and converges on the exact cluster membership (never a partial set).
#[test]
fn p2_10_full_membership_replay_on_a_joiner_with_no_initial_voters() {
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    {
        let (mut w, _) = WalWriter::open(
            disk.clone(),
            0,
            ChainBreakPolicy::Refuse,
            ReplayBase::default(),
        )
        .unwrap();
        let m1 = Membership::with_voters(&[1, 2, 3])
            .apply(ConfChange::AddLearner(4))
            .unwrap();
        let m2 = m1.apply(ConfChange::PromoteLearner(4)).unwrap();
        let m3 = m2.apply(ConfChange::AddLearner(7)).unwrap();
        let mut entries = noops(1, 1..=1);
        entries.push(HaEntry::conf(1, 2, ConfChange::AddLearner(4), &m1));
        entries.push(HaEntry::conf(1, 3, ConfChange::PromoteLearner(4), &m2));
        entries.push(HaEntry::conf(1, 4, ConfChange::AddLearner(7), &m3));
        let job = PersistJob {
            seq: 1,
            reset: None,
            entries,
            hard_state: HardState {
                term: 1,
                vote: 0,
                commit: 4,
                lineage_id: 0,
            },
            watermark: LogMark::at(4, 1),
        };
        w.persist(&job, &mut ck).unwrap();
    }
    let mut cfg = HaConfig::new(CLUSTER, 7, &[]);
    cfg.node.boot_nonce = 0x7;
    cfg.max_entry_bytes = 16 << 10;
    let (r, _) = Replica::open(cfg, disk, &mut ck).unwrap();
    assert_eq!(r.applied(), 4);
    let m = r.node().membership();
    assert_eq!(m.voters(), &[1, 2, 3, 4][..], "{m:?}");
    assert_eq!(m.learners(), &[7][..], "{m:?}");
    assert!(!r.node().is_leader());
}
