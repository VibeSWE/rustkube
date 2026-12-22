//! A snapshot of entries a follower already holds durably must not replace its log.
//!
//! Found by the nemesis campaign (GHA run 51093444623, seed `0xbe568180f031b0`).
//! A follower acknowledged entries up to `N` but had not yet learned that `S < N` is
//! committed when a delayed snapshot at `S` completed. Installing it published a
//! `requires_reset` snapshot, which voids the WAL suffix until its reset marker is
//! durable: a crash in between lost `S + 1..=N`, which the leader had already counted.

use bytes::Bytes;
use rk_raft_store::ha::log::{HaEntry, RaftLog};
use rk_raft_store::ha::msg::{Message, MsgBody, SnapshotChunk};
use rk_raft_store::ha::node::{HardState, NodeConfig, NodeState, PersistJob, RaftNode};
use rk_raft_store::ha::replica::ReqId;
use rk_raft_store::ha::snapshot::SnapshotBlob;
use rk_raft_store::ha::{HaConfig, Membership, lineage};

use crate::regress_r5::Joiner;
use crate::regress_r7::{checkpoint, ok_write};
use crate::sim::{CLUSTER, Cluster, ClusterSpec, Disk, SimCkpts};

/// Entries `1..=N` of a real three-voter history and its snapshot at `S < N`.
fn history() -> (Vec<HaEntry>, SnapshotBlob) {
    let mut spec = ClusterSpec::new(&[1, 2, 3], 0x5A4);
    spec.tune = |c| c.checkpoint_every_entries = 0;
    let mut c = Cluster::new(&spec);
    let mut ids: ReqId = 0;
    let l = c.wait_leader(5_000);
    for i in 0..4 {
        ok_write(&mut c, l, &format!("/held/{i}"), &mut ids);
    }
    let node = c.replica(l).unwrap().node();
    let mut log = node.log().entries_from(1, usize::MAX, usize::MAX);
    assert_eq!(log[0].index, 1, "history already compacted");
    let applied = c.replica(l).unwrap().applied();
    let s = checkpoint(&mut c, l, applied);
    for i in 4..8 {
        ok_write(&mut c, l, &format!("/held/{i}"), &mut ids);
    }
    let have = log.last().unwrap().index;
    let node = c.replica(l).unwrap().node();
    log.extend(node.log().entries_from(have + 1, usize::MAX, usize::MAX));
    assert!(log.windows(2).all(|w| w[1].index == w[0].index + 1));
    assert!(log.last().unwrap().index >= s + 4);
    let snap = c.load_latest_wire_snapshot(l).unwrap();
    assert_eq!(snap.index, s);
    (log, SnapshotBlob::clone(&snap))
}

struct Follower {
    j: Joiner,
    ck: SimCkpts,
    disk: Disk,
    cfg: HaConfig,
    term: u64,
    lineage: u64,
}

impl Follower {
    fn new(term: u64) -> Self {
        let mut cfg = HaConfig::new(CLUSTER, 2, &[1, 2, 3]);
        cfg.node.boot_nonce = 1;
        cfg.max_entry_bytes = 16 << 10;
        cfg.checkpoint_every_entries = 0;
        let disk = Disk::new(256 << 10, 8);
        let mut ck = SimCkpts::default();
        let j = Joiner::open(&cfg, &disk, &mut ck);
        Follower {
            j,
            ck,
            disk,
            cfg,
            term,
            lineage: lineage::fresh(CLUSTER, &[1, 2, 3]),
        }
    }

    fn step(&mut self, body: MsgBody) {
        self.j.r.step(Message {
            cluster_id: CLUSTER,
            from: 1,
            to: 2,
            term: self.term,
            lineage_id: self.lineage,
            body,
        });
    }

    fn append(&mut self, entries: &[HaEntry]) {
        self.step(MsgBody::Append {
            prev_index: 0,
            prev_term: 0,
            commit: 0,
            entries: entries.to_vec(),
        });
    }

    fn snapshot(&mut self, s: &SnapshotBlob) {
        self.step(MsgBody::Snapshot(SnapshotChunk {
            index: s.index,
            term: s.term,
            total_len: s.bytes.len() as u64,
            total_crc: s.crc,
            offset: 0,
            data: Bytes::clone(&s.bytes),
        }));
    }

    /// The WAL writer finishes `jobs`.
    fn persist(&mut self, jobs: &[PersistJob]) {
        assert!(!jobs.is_empty());
        for job in jobs {
            let done = self.j.w.persist(job, &mut self.ck).unwrap();
            self.j.r.on_persisted(done);
        }
    }

    fn acked(&self) -> u64 {
        let acks = self.j.sent.iter().filter_map(|m| match m.body {
            MsgBody::AppendResp {
                reject: false,
                index,
                ..
            } => Some(index),
            _ => None,
        });
        acks.max().unwrap_or(0)
    }

    /// Power loss: nothing handed out by the last `advance` reached the disk.
    fn crash(mut self) -> Joiner {
        drop(self.j);
        self.cfg.node.boot_nonce += 1;
        Joiner::open(&self.cfg, &self.disk, &mut self.ck)
    }
}

#[test]
fn a_late_snapshot_never_voids_acknowledged_entries() {
    let (log, snap) = history();
    let last = log.last().unwrap();
    let mut f = Follower::new(last.term);
    f.append(&log);
    f.j.pump(&mut f.ck);
    assert_eq!(f.acked(), last.index, "the leader counts these entries");
    assert_eq!(f.j.r.node().commit(), 0);

    f.snapshot(&snap);
    let ready = f.j.r.advance(&mut f.ck);
    let (stats, commit) = (f.j.r.stats(), f.j.r.node().commit());

    let j = f.crash();
    let held = j.r.node().log();
    assert_eq!(
        (held.last_index(), held.last_term()),
        (last.index, last.term),
        "acknowledged entries lost"
    );
    assert!(!j.r.node().behind_watermark());

    assert_eq!(stats.snapshots_installed, 0, "log replaced");
    assert_eq!(commit, snap.index, "the snapshot proves the commit");
    assert!(
        ready.messages.iter().any(|m| matches!(
            m.body,
            MsgBody::SnapshotResp { index, next_offset, reject: false }
                if index == snap.index && next_offset == snap.bytes.len() as u64
        )),
        "the leader never leaves its snapshot state: {:?}",
        ready.messages
    );
}

/// The entries become durable (and are acknowledged) between the snapshot's arrival and
/// its install.
#[test]
fn entries_acknowledged_while_a_snapshot_waits_are_not_voided() {
    let (log, snap) = history();
    let last = log.last().unwrap();
    let mut f = Follower::new(last.term);
    f.append(&log);
    let writing = f.j.r.advance(&mut f.ck).persist;
    assert_eq!(f.acked(), 0);

    f.snapshot(&snap);
    f.persist(&writing);
    let ready = f.j.r.advance(&mut f.ck);
    f.j.sent.extend(ready.messages);
    assert_eq!(f.acked(), last.index, "the leader counts these entries");

    let j = f.crash();
    assert_eq!(
        j.r.node().log().last_index(),
        last.index,
        "acknowledged entries lost"
    );
}

/// The leader reads the answer as "this replica holds the snapshot's entries": it waits
/// until they are on disk (seed `0xbe5ecc20e02037`).
#[test]
fn a_held_snapshot_is_confirmed_only_once_its_entries_are_durable() {
    let (log, snap) = history();
    let mut f = Follower::new(log.last().unwrap().term);
    f.append(&log);
    let writing = f.j.r.advance(&mut f.ck).persist;
    let confirmed = |sent: &[Message]| {
        let done = |m: &Message| matches!(m.body, MsgBody::SnapshotResp { reject: false, .. });
        sent.iter().filter(|m| done(m)).count()
    };
    for _ in 0..2 {
        f.snapshot(&snap);
        let ready = f.j.r.advance(&mut f.ck);
        assert!(ready.persist.is_empty(), "log rewritten");
        assert_eq!(confirmed(&ready.messages), 0, "confirmed before the write");
    }
    assert_eq!(f.j.r.node().commit(), snap.index);

    f.persist(&writing);
    let ready = f.j.r.advance(&mut f.ck);
    assert_eq!(confirmed(&ready.messages), 1);
    assert_eq!(f.j.r.stats().snapshots_installed, 0);
}

/// A log that ends below the snapshot needs it.
#[test]
fn a_snapshot_beyond_the_log_is_still_installed() {
    let (log, snap) = history();
    let mut f = Follower::new(log.last().unwrap().term);
    f.append(&log[..2]);
    f.j.pump(&mut f.ck);
    f.snapshot(&snap);
    f.j.pump(&mut f.ck);
    assert_eq!(f.j.r.stats().snapshots_installed, 1);
    assert_eq!(f.j.r.applied(), snap.index);
}

/// A durable entry of another term at the snapshot's index is not the snapshot's entry.
#[test]
fn a_snapshot_still_replaces_a_conflicting_log() {
    let (log, snap) = history();
    let term = log.last().unwrap().term;
    let mut f = Follower::new(term);
    f.append(&log);
    f.j.pump(&mut f.ck);
    f.term = term + 1;
    let other = SnapshotBlob {
        term: term + 1,
        ..snap
    };
    f.snapshot(&other);
    drop(f.j.r.advance(&mut f.ck));
    assert_eq!(
        f.j.r.node().commit(),
        0,
        "a conflicting entry was committed"
    );
}

/// A message that does not name its lineage may come from another cluster: only the full
/// install checks the lineage inside the snapshot, so its header commits nothing.
#[test]
fn a_snapshot_message_without_a_lineage_is_checked_in_full() {
    let (log, snap) = history();
    let mut f = Follower::new(log.last().unwrap().term);
    f.append(&log);
    f.j.pump(&mut f.ck);
    f.lineage = 0;
    f.snapshot(&snap);
    assert_eq!(f.j.r.node().commit(), 0);
}

/// A replica voted for itself in term 3, then got a snapshot that ends in term 4 and lost
/// power before its new term was durable. It recovers in term 4, where it has not voted.
#[test]
fn a_vote_is_not_carried_into_the_term_of_a_recovered_snapshot() {
    let recover = |hs_term: u64| {
        let mut n = RaftNode::new(
            NodeConfig::new(CLUSTER, 2),
            NodeState {
                hard_state: HardState {
                    term: hs_term,
                    vote: 2,
                    ..HardState::default()
                },
                log: RaftLog::new(378, 4),
                membership: Membership::with_voters(&[1, 2, 3]),
                pending_reset: Some((378, 4)),
                ..NodeState::default()
            },
        );
        let (_, jobs) = n.take_ready();
        let written = jobs.last().expect("the reset marker").hard_state;
        assert_eq!(
            (written.term, written.vote),
            (n.term(), n.hard_state().vote)
        );
        (written.term, written.vote)
    };
    assert_eq!(
        recover(3),
        (4, 0),
        "the vote of term 3 is not one of term 4"
    );
    assert_eq!(
        recover(4),
        (4, 2),
        "a vote of the snapshot's own term stays"
    );
}
