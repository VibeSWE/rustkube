//! Regression tests for Astra 6.2 R15 findings (2 P1), both closed by construction in
//! R16: the `"HL"` sidecar + `lineage_id` protocol had no flaw of its own — both P1s
//! needed an artifact of an *unreleased* pre-lineage draft (an `"HV"` / `"HW"` sidecar
//! or a lineage-free authoritative HA snapshot) to boot an established voter at lineage
//! `0`, which could then adopt a foreign lineage. Only `rk-raft-store-single` (raw `RKCK`
//! checkpoints + legacy WAL, never an HA sidecar or HA snapshot) ever shipped, so:
//!
//! * `P1-1`: `"HL"` is the only sidecar format — an `"HV"` / `"HW"` sidecar over a
//!   genuine HA store is `CheckpointCorrupt` before the WAL is opened (no write, no
//!   scrub, no false commit), and every authoritative HA snapshot on disk must carry its
//!   nonzero lineage (a lineage-free one is `CheckpointCorrupt`, every file left in
//!   place); a lineage-free wire snapshot is never installed;
//! * `P1-2`: [`RaftNode::may_adopt_lineage`] limits adoption to an unassigned joining
//!   learner (no lineage, not a voter, nothing committed, no snapshot): an established
//!   voter — even one somehow at lineage `0` — never adopts a foreign lineage.

use rk_mvcc_cacher::MvccCacher;
use rk_raft_store::ha::conf::Membership;
use rk_raft_store::ha::lineage;
use rk_raft_store::ha::log::RaftLog;
use rk_raft_store::ha::msg::{Message, MsgBody};
use rk_raft_store::ha::node::{HardState, NodeConfig, NodeState, RaftNode};
use rk_raft_store::ha::persist::{HARD_STATE_INDEX, load_hard_state};
use rk_raft_store::ha::snapshot::{decode_snapshot_meta, encode_snapshot};
use rk_raft_store::ha::{HaConfig, Replica};
use rk_raft_store::{CheckpointStore, ErrorKind};
use rk_store_api::KvStore;

use crate::regress_r2::{noops, snapshot_chunk};
use crate::regress_r5::Joiner;
use crate::regress_r7::{checkpoint, ok_write};
use crate::sim::{CLUSTER, Cluster, ClusterSpec, Disk, SimCkpts};

const FOREIGN: u64 = 0xF0E1_0000_0000_0001;

fn copy(ck: &SimCkpts) -> SimCkpts {
    SimCkpts {
        inner: ck.inner.clone(),
        ..SimCkpts::default()
    }
}

fn node(id: u64, state: NodeState) -> RaftNode {
    RaftNode::new(NodeConfig::new(CLUSTER, id), state)
}

/// A same-term-or-higher `Append` from leader `1` carrying `lineage_id`.
fn append(to: u64, term: u64, prev: (u64, u64), lineage_id: u64) -> Message {
    Message {
        cluster_id: CLUSTER,
        from: 1,
        to,
        term,
        lineage_id,
        body: MsgBody::Append {
            prev_index: prev.0,
            prev_term: prev.1,
            commit: 0,
            entries: Vec::new(),
        },
    }
}

// ---------------------------------------------------------------------- P1-2

/// Only an unassigned joining learner adopts a lineage. A voter, a learner with a
/// commit, and a learner restored from a snapshot all stay at lineage `0` when a leader's
/// `Append` carries a foreign one; the genuine joiner adopts it once and is then fenced
/// against any other.
#[test]
fn p1_2_established_voter_never_adopts_a_foreign_lineage() {
    // Established voter of `{1, 2, 3}` (at lineage 0 only through a forged artifact).
    let mut voter = node(
        2,
        NodeState {
            membership: Membership::with_voters(&[1, 2, 3]),
            ..NodeState::default()
        },
    );
    assert!(!voter.may_adopt_lineage());
    voter.step(append(2, 1, (0, 0), FOREIGN));
    assert_eq!(voter.term(), 1, "the Append was stepped");
    assert_eq!(
        voter.lineage_id(),
        0,
        "an established voter adopted a lineage"
    );
    assert_eq!(voter.hard_state().lineage_id, 0);

    // A learner with committed state.
    let mut log = RaftLog::new(0, 0);
    for e in noops(1, 1..=3) {
        log.push(e);
    }
    let mut committed = node(
        4,
        NodeState {
            hard_state: HardState {
                term: 1,
                vote: 0,
                commit: 3,
                lineage_id: 0,
            },
            log,
            membership: Membership::with_voters(&[1, 2, 3]),
            ..NodeState::default()
        },
    );
    assert!(!committed.may_adopt_lineage());
    committed.step(append(4, 1, (3, 1), FOREIGN));
    assert_eq!(
        committed.lineage_id(),
        0,
        "a committed learner adopted a lineage"
    );

    // A learner restored from a snapshot.
    let mut restored = node(
        4,
        NodeState {
            log: RaftLog::new(5, 1),
            membership: Membership::with_voters(&[1, 2, 3]),
            ..NodeState::default()
        },
    );
    assert!(!restored.may_adopt_lineage());
    restored.step(append(4, 1, (5, 1), FOREIGN));
    assert_eq!(
        restored.lineage_id(),
        0,
        "a restored learner adopted a lineage"
    );

    // The genuine joining learner: adopts once, then fences every other lineage.
    let mut joiner = node(
        4,
        NodeState {
            membership: Membership::with_voters(&[1, 2, 3]),
            ..NodeState::default()
        },
    );
    assert!(joiner.may_adopt_lineage());
    let ours = lineage::fresh(CLUSTER, &[1, 2, 3]);
    joiner.step(append(4, 1, (0, 0), ours));
    assert_eq!(joiner.lineage_id(), ours);
    assert!(!joiner.may_adopt_lineage());
    joiner.step(append(4, 2, (0, 0), FOREIGN));
    assert_eq!(joiner.lineage_id(), ours);
    assert_eq!(joiner.term(), 1, "a foreign lineage stepped our term");
    assert_eq!(joiner.stats().foreign_lineage, 1);
}

/// A wire snapshot without a lineage is never installed, not even by a joining learner
/// (which would otherwise persist an authoritative file without one); the same snapshot
/// carrying its lineage installs and is adopted.
#[test]
fn p1_2_lineage_free_wire_snapshot_is_never_installed() {
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let cfg = {
        let mut c = HaConfig::new(CLUSTER, 4, &[1, 2, 3]);
        c.node.boot_nonce = 1;
        c.max_entry_bytes = 8 << 10;
        c
    };
    let mut n = Joiner::open(&cfg, &disk, &mut ck);
    n.pump(&mut ck);
    assert_eq!(n.r.node().lineage_id(), 0);
    let m = n.r.mvcc();
    let ours = lineage::fresh(CLUSTER, &[1, 2, 3]);
    let wire = |index: u64, lineage_id: u64| {
        let meta = rk_raft_store::ha::snapshot::HaSnapMeta {
            cluster_id: CLUSTER,
            index,
            term: 2,
            wal_floor: 0,
            membership: Membership::with_voters(&[1, 2, 3]),
            requires_reset: false,
            min_replay_lsn: 0,
            authoritative_membership: false,
            lineage_id,
        };
        encode_snapshot(
            &meta,
            m.current_revision(),
            m.compacted_revision(),
            &m.snapshot(),
            1,
        )
        .unwrap()
        .bytes
    };
    let to_4 = |bytes: &bytes::Bytes| Message {
        to: 4,
        lineage_id: 0,
        ..snapshot_chunk(1, 2, bytes)
    };
    let (lineage_free, carrying) = (wire(7, 0), wire(8, ours));
    n.r.step(to_4(&lineage_free));
    n.pump(&mut ck);
    assert_eq!(
        n.r.stats().snapshots_installed,
        0,
        "lineage-free snapshot installed"
    );
    assert_eq!(n.r.applied(), 0);
    assert_eq!(n.r.node().lineage_id(), 0);
    assert!(ck.list().unwrap().iter().all(|&i| i == HARD_STATE_INDEX));

    n.r.step(to_4(&carrying));
    n.pump(&mut ck);
    assert_eq!(n.r.stats().snapshots_installed, 1);
    assert_eq!(n.r.applied(), 8);
    assert_eq!(n.r.node().lineage_id(), ours);
    assert_eq!(load_hard_state(&mut ck).unwrap().lineage_id, ours);
    drop(n);
    let n = Joiner::open(&cfg, &disk, &mut ck);
    assert_eq!((n.r.applied(), n.r.node().lineage_id()), (8, ours));
}

// ---------------------------------------------------------------------- P1-1

/// A genuine HA voter (fresh `[1]`, writes, checkpoint, more writes) whose files were
/// replaced by unreleased pre-lineage artifacts — an `"HV"` / `"HW"` sidecar, or a
/// lineage-free authoritative snapshot — never opens: `CheckpointCorrupt` before the WAL
/// is opened, with no WAL write, no orphan scrub, no snapshot removed and the sidecar
/// untouched, whatever `initial_voters` says. Restoring the genuine files reopens the
/// voter at its own lineage with every write intact (no false commit, no lost entry).
#[test]
fn p1_1_pre_lineage_artifacts_fail_closed_without_touching_the_wal() {
    let spec = ClusterSpec::new(&[1], 0x7151);
    let mut c = Cluster::new(&spec);
    let mut ids = 0;
    assert_eq!(c.wait_leader(5_000), 1);
    ok_write(&mut c, 1, "/a", &mut ids);
    let at = c.replica(1).unwrap().applied();
    let idx = checkpoint(&mut c, 1, at);
    ok_write(&mut c, 1, "/b", &mut ids);
    let ours = lineage::fresh(CLUSTER, &[1]);
    assert_eq!(c.replica(1).unwrap().node().lineage_id(), ours);
    let commit = c.replica(1).unwrap().node().commit();
    c.crash(1);

    let disk = c.nodes[&1].disk.clone();
    let genuine = copy(&c.nodes[&1].ckpts);
    let mut probe = copy(&genuine);
    let side = load_hard_state(&mut probe).unwrap();
    assert_eq!(side.lineage_id, ours);
    let snap = probe.read(idx, u64::MAX).unwrap();
    let (mut meta, _, _) = decode_snapshot_meta(&snap).unwrap();
    assert!(meta.authoritative_membership);
    assert_eq!(meta.lineage_id, ours);

    // The same authoritative header without its lineage (CRC-valid envelope).
    let lineage_free = {
        meta.lineage_id = 0;
        let m = MvccCacher::new();
        let (cur, cmp) = (
            KvStore::current_revision(&m),
            KvStore::compacted_revision(&m),
        );
        encode_snapshot(&meta, cur, cmp, &m.snapshot(), 1)
            .unwrap()
            .bytes
    };
    let sealed = |magic: &[u8], fields: &[u64]| {
        let mut out = magic.to_vec();
        for v in fields {
            out.extend_from_slice(&v.to_le_bytes());
        }
        let crc = rk_wal::crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    };
    let w = side.watermark;
    // (label, planted sidecar, planted snapshot at `idx`)
    type Variant<'a> = (&'a str, Option<Vec<u8>>, Option<&'a [u8]>);
    let variants: [Variant<'_>; 3] = [
        (
            "HV sidecar",
            Some(sealed(b"HV", &[side.term, side.vote])),
            None,
        ),
        (
            "HW sidecar",
            Some(sealed(b"HW", &[side.term, side.vote, w.term, w.index])),
            None,
        ),
        ("lineage-free snapshot", None, Some(&lineage_free)),
    ];
    for (label, sidecar, snapshot) in variants {
        let mut ck = copy(&genuine);
        if let Some(s) = &sidecar {
            ck.publish(HARD_STATE_INDEX, s).unwrap();
        }
        if let Some(s) = snapshot {
            ck.publish(idx, s).unwrap();
        }
        let files: Vec<(u64, Vec<u8>)> = {
            let mut l = ck.list().unwrap();
            l.sort_unstable();
            l.into_iter()
                .map(|i| (i, ck.read(i, u64::MAX).unwrap()))
                .collect()
        };
        for boot in [&[1][..], &[1, 2, 3][..], &[][..]] {
            let before_images = disk.store().images().to_vec();
            let before_writes = disk.store().writes();
            let mut cfg = c.nodes[&1].cfg.clone();
            cfg.initial_voters = boot.to_vec();
            let e = Replica::open(cfg, disk.clone(), &mut ck).unwrap_err();
            assert_eq!(
                e.kind(),
                ErrorKind::CheckpointCorrupt,
                "{label} boot={boot:?}"
            );
            assert_eq!(disk.store().writes(), before_writes, "{label}: WAL written");
            assert_eq!(
                disk.store().images(),
                before_images.as_slice(),
                "{label}: WAL scrubbed"
            );
            let mut after = ck.list().unwrap();
            after.sort_unstable();
            let after: Vec<(u64, Vec<u8>)> = after
                .into_iter()
                .map(|i| (i, ck.read(i, u64::MAX).unwrap()))
                .collect();
            assert_eq!(after, files, "{label}: checkpoint files changed");
        }
    }

    // Every failed open only touched copies: the genuine node restarts at its own
    // lineage with no entry lost (a fresh write commits on top of both).
    c.start(1);
    assert_eq!(c.wait_leader(5_000), 1);
    ok_write(&mut c, 1, "/c", &mut ids);
    let r = c.replica(1).unwrap();
    assert_eq!(r.node().lineage_id(), ours);
    assert!(r.node().commit() > commit);
    for key in ["/a", "/b", "/c"] {
        assert!(
            r.mvcc().get_sync(key.as_bytes(), None).unwrap().0.is_some(),
            "{key} lost"
        );
    }
}
