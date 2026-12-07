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
use rk_raft_store::ha::log::{HaEntry, RaftLog};
use rk_raft_store::ha::msg::{Message, MsgBody};
use rk_raft_store::ha::node::{HardState, NodeConfig, NodeState, RaftNode};
use rk_raft_store::ha::persist::{HARD_STATE_INDEX, load_hard_state};
use rk_raft_store::ha::snapshot::{SNAPSHOT_MAGIC, decode_snapshot_meta, encode_snapshot};
use rk_raft_store::ha::{ConfChange, HaConfig, Replica};
use rk_raft_store::{CheckpointStore, CodecError, EntryKind, ErrorKind, LogEntry};
use rk_store_api::KvStore;
use rk_wal::{BatchBuf, ChainBreakPolicy, EngineOptions, WalEngine, WalRecordKind};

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

// ---------------------------------------------------------------------- P1-2 (upgrade-rollback R2)

fn future_ha_checkpoint_variants(snap: &[u8], idx: u64) -> [(&'static str, Vec<u8>); 5] {
    let (_, _, payload) = decode_snapshot_meta(snap).unwrap();
    let hdr_len = snap.len() - payload.len() - 4;

    let mut rkhs_v2 = snap.to_vec();
    rkhs_v2[4..6].copy_from_slice(&2u16.to_le_bytes());
    let hcrc = rk_wal::crc32c(&rkhs_v2[..hdr_len]);
    rkhs_v2[hdr_len..hdr_len + 4].copy_from_slice(&hcrc.to_le_bytes());

    let mut rkhs_flag = snap.to_vec();
    let fl = u16::from_le_bytes([rkhs_flag[6], rkhs_flag[7]]) | 0x0010;
    rkhs_flag[6..8].copy_from_slice(&fl.to_le_bytes());
    let hcrc = rk_wal::crc32c(&rkhs_flag[..hdr_len]);
    rkhs_flag[hdr_len..hdr_len + 4].copy_from_slice(&hcrc.to_le_bytes());

    // Extended-header future RKHS v2 moving the compressed payload past byte 4096 with
    // valid separate header and payload CRCs (Blocker 2).
    let mut rkhs_ext_v2 = Vec::new();
    rkhs_ext_v2.extend_from_slice(&SNAPSHOT_MAGIC);
    rkhs_ext_v2.extend_from_slice(&2u16.to_le_bytes());
    rkhs_ext_v2.extend_from_slice(&0u16.to_le_bytes());
    rkhs_ext_v2.extend_from_slice(&[0xA5u8; 5120]);
    rkhs_ext_v2.extend_from_slice(&rk_wal::crc32c(payload).to_le_bytes());
    let ext_hcrc = rk_wal::crc32c(&rkhs_ext_v2);
    rkhs_ext_v2.extend_from_slice(&ext_hcrc.to_le_bytes());
    rkhs_ext_v2.extend_from_slice(payload);

    // Unrecognized extended-header future RKHS v2 with a non-zstd payload (integrity
    // indeterminate to a v1 reader, Blocker 2).
    let mut rkhs_ext_indeterminate = Vec::new();
    rkhs_ext_indeterminate.extend_from_slice(&SNAPSHOT_MAGIC);
    rkhs_ext_indeterminate.extend_from_slice(&2u16.to_le_bytes());
    rkhs_ext_indeterminate.extend_from_slice(&0u16.to_le_bytes());
    rkhs_ext_indeterminate.extend_from_slice(&[0x5Au8; 5120]);
    rkhs_ext_indeterminate.extend_from_slice(b"LZ4-future-payload-bytes");

    let mut raw_rkck_v3 = Vec::new();
    let meta = rk_raft_store::CheckpointMeta {
        term: 1,
        applied_index: idx,
        current_rev: rk_store_api::Revision(rk_store_api::INITIAL_REVISION),
        compacted_rev: rk_raft_store::NEVER_COMPACTED,
    };
    rk_raft_store::encode_checkpoint(&meta, &mut std::iter::empty(), &mut raw_rkck_v3).unwrap();
    raw_rkck_v3[4..6].copy_from_slice(&3u16.to_le_bytes());
    let body = raw_rkck_v3.len() - 4;
    let crc = rk_wal::crc32c(&raw_rkck_v3[..body]);
    raw_rkck_v3[body..].copy_from_slice(&crc.to_le_bytes());

    [
        ("rkhs-v2", rkhs_v2),
        ("rkhs-unknown-flags", rkhs_flag),
        ("rkhs-ext-hdr-v2", rkhs_ext_v2),
        ("rkhs-ext-indeterminate", rkhs_ext_indeterminate),
        ("raw-rkck-v3", raw_rkck_v3),
    ]
}

/// P1-2 regression: HA recovery (`Replica::open`) must distinguish valid-CRC
/// future-format checkpoints (`RKHS` future version / unknown flags, raw `RKCK`
/// future version, and future checkpoints older than a newer valid snapshot) from
/// genuinely torn/bit-rotted files — refusing startup with `ErrorKind::UnsupportedFormat`
/// BEFORE deleting any checkpoint or writing the WAL, leaving every file byte-identical.
#[test]
fn ha_recovery_refuses_future_format_checkpoint_without_deleting_or_writing() {
    let spec = ClusterSpec::new(&[1], 0x7152);
    let mut c = Cluster::new(&spec);
    let mut ids = 0;
    assert_eq!(c.wait_leader(5_000), 1);
    ok_write(&mut c, 1, "/a", &mut ids);
    let at1 = c.replica(1).unwrap().applied();
    let idx1 = checkpoint(&mut c, 1, at1);
    ok_write(&mut c, 1, "/b", &mut ids);
    let at2 = c.replica(1).unwrap().applied();
    let idx2 = checkpoint(&mut c, 1, at2);
    assert!(idx2 > idx1);
    c.crash(1);

    let disk = c.nodes[&1].disk.clone();
    let genuine = copy(&c.nodes[&1].ckpts);
    let mut probe = copy(&genuine);
    let snap2 = probe.read(idx2, u64::MAX).unwrap();
    let snapshot_all = |ck: &mut SimCkpts| -> Vec<(u64, Vec<u8>)> {
        let mut l = ck.list().unwrap();
        l.sort_unstable();
        l.into_iter()
            .map(|i| (i, ck.read(i, u64::MAX).unwrap()))
            .collect()
    };

    for (label, future_bytes) in future_ha_checkpoint_variants(&snap2, idx2) {
        // Case A: future-format newest checkpoint alongside an even newer corrupt file.
        let mut ck = copy(&genuine);
        ck.publish(idx2, &future_bytes).unwrap();
        ck.publish(idx2 + 5, b"RKHS-corrupt-garbage").unwrap();
        let before_ck = snapshot_all(&mut ck);
        let before_images = disk.store().images().to_vec();
        let before_writes = disk.store().writes();
        let e = Replica::open(c.nodes[&1].cfg.clone(), disk.clone(), &mut ck).unwrap_err();
        assert_eq!(
            e.kind(),
            ErrorKind::UnsupportedFormat,
            "{label} newest: {e}"
        );
        assert_eq!(
            snapshot_all(&mut ck),
            before_ck,
            "{label} newest: ckpt modified"
        );
        assert_eq!(
            disk.store().writes(),
            before_writes,
            "{label} newest: WAL written"
        );
        assert_eq!(disk.store().images(), before_images.as_slice());

        // Case B: future-format checkpoint older than the newest valid snapshot.
        let mut ck = copy(&genuine);
        ck.publish(idx1, &future_bytes).unwrap();
        let before_ck = snapshot_all(&mut ck);
        let before_writes = disk.store().writes();
        let e = Replica::open(c.nodes[&1].cfg.clone(), disk.clone(), &mut ck).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{label} older: {e}");
        assert_eq!(
            snapshot_all(&mut ck),
            before_ck,
            "{label} older: ckpt modified"
        );
        assert_eq!(
            disk.store().writes(),
            before_writes,
            "{label} older: WAL written"
        );
    }

    // Positive control: bit rot in the version byte (CRC mismatch) is NOT UnsupportedFormat;
    // HA recovery skips and removes the rotted newest snapshot and opens cleanly from disk.
    let mut ck = copy(&genuine);
    let mut rotted = snap2;
    rotted[4] ^= 0x04;
    ck.publish(idx2 + 1, &rotted).unwrap();
    let (r, _w) = Replica::open(c.nodes[&1].cfg.clone(), disk.fork(), &mut ck).unwrap();
    assert_eq!(r.latest_snapshot().map(|b| b.index), Some(idx2));
    assert!(!ck.list().unwrap().contains(&(idx2 + 1)));
}

/// Blocker 1 regression (HA): when `latest` is valid and an older snapshot either exceeds
/// `max_snapshot_raw_bytes` or returns a read error (`EIO`), `Replica::open` must refuse
/// startup and leave every checkpoint file and the WAL completely untouched.
#[test]
fn ha_open_refuses_older_over_limit_or_unreadable_snapshot_and_keeps_all_files() {
    let spec = ClusterSpec::new(&[1], 0x7153);
    let mut c = Cluster::new(&spec);
    let mut ids = 0;
    assert_eq!(c.wait_leader(5_000), 1);
    for i in 0..12u32 {
        ok_write(&mut c, 1, &format!("/big/{i:02}"), &mut ids);
    }
    let at1 = c.replica(1).unwrap().applied();
    let idx1 = checkpoint(&mut c, 1, at1);
    let snap1 = c
        .nodes
        .get_mut(&1)
        .unwrap()
        .ckpts
        .read(idx1, u64::MAX)
        .unwrap();
    ok_write(&mut c, 1, "/after", &mut ids);
    let at2 = c.replica(1).unwrap().applied();
    let idx2 = checkpoint(&mut c, 1, at2);
    assert!(idx2 > idx1);
    c.crash(1);

    let disk = c.nodes[&1].disk.clone();
    let genuine = copy(&c.nodes[&1].ckpts);
    let mut probe = copy(&genuine);
    let snap2 = probe.read(idx2, u64::MAX).unwrap();
    let (meta2, _, _) = decode_snapshot_meta(&snap2).unwrap();
    let (_, raw1, _) = decode_snapshot_meta(&snap1).unwrap();

    // Replace `idx2` with a smaller valid snapshot (empty MVCC) so `raw2 < raw1`.
    let empty_mvcc = MvccCacher::new();
    let small_snap2 = encode_snapshot(
        &meta2,
        KvStore::current_revision(&empty_mvcc),
        KvStore::compacted_revision(&empty_mvcc),
        &empty_mvcc.snapshot(),
        1,
    )
    .unwrap();
    let (_, raw2, _) = decode_snapshot_meta(&small_snap2.bytes).unwrap();
    assert!(
        raw1 > raw2,
        "older snapshot raw ({raw1}) must exceed newer ({raw2})"
    );

    let snapshot_all = |ck: &mut SimCkpts| -> Vec<(u64, Vec<u8>)> {
        let mut l = ck.list().unwrap();
        l.sort_unstable();
        l.into_iter()
            .map(|i| (i, ck.read(i, u64::MAX).unwrap()))
            .collect()
    };

    // Case 1: older snapshot exceeds `max_snapshot_raw_bytes` after `latest` is selected.
    let mut ck = copy(&genuine);
    ck.publish(idx1, &snap1).unwrap();
    ck.publish(idx2, &small_snap2.bytes).unwrap();
    let before_ck = snapshot_all(&mut ck);
    let before_writes = disk.store().writes();
    let mut cfg = c.nodes[&1].cfg.clone();
    cfg.max_snapshot_raw_bytes = raw2;
    let e = Replica::open(cfg, disk.clone(), &mut ck).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::CheckpointIo, "{e}");
    assert_eq!(snapshot_all(&mut ck), before_ck, "every file must survive");
    assert_eq!(disk.store().writes(), before_writes, "WAL untouched");

    // Case 2: read error (`EIO`) on an older snapshot after `latest` is selected.
    struct FailOneRead {
        inner: SimCkpts,
        fail: u64,
    }
    impl CheckpointStore for FailOneRead {
        fn bind(&mut self, owner: u64) {
            self.inner.bind(owner);
        }
        fn bound_owner(&self) -> u64 {
            self.inner.bound_owner()
        }
        fn list(&mut self) -> std::io::Result<Vec<u64>> {
            self.inner.list()
        }
        fn read(&mut self, index: u64, max_len: u64) -> std::io::Result<Vec<u8>> {
            if index == self.fail {
                return Err(std::io::Error::from_raw_os_error(5));
            }
            self.inner.read(index, max_len)
        }
        fn publish(&mut self, index: u64, bytes: &[u8]) -> std::io::Result<()> {
            self.inner.publish(index, bytes)
        }
        fn remove(&mut self, index: u64) -> std::io::Result<()> {
            self.inner.remove(index)
        }
    }
    let mut failing = FailOneRead {
        inner: ck,
        fail: idx1,
    };
    let e = Replica::open(c.nodes[&1].cfg.clone(), disk.clone(), &mut failing).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::CheckpointIo, "{e}");
    assert_eq!(
        snapshot_all(&mut failing.inner),
        before_ck,
        "EIO on older snapshot must preserve every file"
    );
    assert_eq!(disk.store().writes(), before_writes, "WAL untouched on EIO");
}

/// Blocker 3 regression (HA): under `TruncateToPrefix`, when the surviving WAL prefix
/// contains a CRC-valid future `RE` entry while another slot has a corrupt header,
/// `Replica::open` must detect `UnsupportedFormat` BEFORE preparing or scrubbing the WAL
/// (zero writes, every slot byte-identical).
#[test]
fn ha_open_under_truncate_to_prefix_detects_future_entry_before_scrubbing() {
    let disk = Disk::new(16 * 1024, 4);
    let mut future_re = Vec::new();
    LogEntry {
        term: 1,
        index: 1,
        kind: EntryKind::Noop,
    }
    .encode_into(&mut future_re)
    .unwrap();
    future_re[2] = 2; // CRC-valid future RE version
    let body = future_re.len() - 4;
    let ecrc = rk_wal::crc32c(&future_re[..body]);
    future_re[body..].copy_from_slice(&ecrc.to_le_bytes());

    let mut noop_v1 = Vec::new();
    LogEntry {
        term: 1,
        index: 2,
        kind: EntryKind::Noop,
    }
    .encode_into(&mut noop_v1)
    .unwrap();

    // Commit record 1 (future RE v2) into slot 0, then reopen (seal-on-open) and commit
    // record 2 into slot 1 so the ring has two activated segments.
    {
        let mut wal = WalEngine::open(disk.clone(), EngineOptions::default()).unwrap();
        let mut b = BatchBuf::new();
        assert!(b.push(WalRecordKind::Entry, &future_re));
        wal.commit(&b).unwrap();
    }
    {
        let mut wal = WalEngine::open(disk.clone(), EngineOptions::default()).unwrap();
        let mut b = BatchBuf::new();
        assert!(b.push(WalRecordKind::Entry, &noop_v1));
        wal.commit(&b).unwrap();
    }
    // Corrupt slot 1's header so `TruncateToPrefix` would otherwise scrub slot 1.
    disk.store().image_mut(1).unwrap()[9] ^= 1;

    let before_images = disk.store().images().to_vec();
    let before_writes = disk.store().writes();
    let mut ck = SimCkpts::default();
    let mut cfg = HaConfig::new(CLUSTER, 1, &[1]);
    cfg.node.boot_nonce = 1;
    cfg.chain_break = ChainBreakPolicy::TruncateToPrefix;
    cfg.max_entry_bytes = 4096;

    let e = Replica::open(cfg, disk.clone(), &mut ck).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{e}");
    assert_eq!(
        disk.store().writes(),
        before_writes,
        "HA open must write zero WAL bytes before rejecting future RE entry"
    );
    assert_eq!(
        disk.store().images(),
        before_images.as_slice(),
        "damaged WAL slot must not be scrubbed before format rejection"
    );
    assert!(
        ck.list().unwrap().is_empty(),
        "no sidecar or snapshot written"
    );
}

/// Re-seals `raw` (an `RE` / `RC` entry) with format version byte `version` and a valid
/// trailing CRC32C, producing a CRC-valid future-format entry.
fn reseal_future(mut raw: Vec<u8>, version: u8) -> Vec<u8> {
    raw[2] = version;
    let body = raw.len() - 4;
    let crc = rk_wal::crc32c(&raw[..body]);
    raw[body..].copy_from_slice(&crc.to_le_bytes());
    raw
}

/// Commits each record in its own WAL open so every record lands in a fresh slot.
fn commit_one_per_slot(disk: &Disk, records: &[&[u8]]) {
    for rec in records {
        let mut wal = WalEngine::open(disk.clone(), EngineOptions::default()).unwrap();
        let mut b = BatchBuf::new();
        assert!(b.push(WalRecordKind::Entry, rec));
        wal.commit(&b).unwrap();
    }
}

/// Astra R3 P1 #4 regression (`rk-wal` orphan payload validator): a known WAL record kind
/// (`Entry`) carrying a CRC-valid future `RE` (v2) or `RC` (v3) payload that lives ONLY in
/// an orphan segment (past the committed prefix, so plain replay never visits it) must make
/// `Replica::open` under `TruncateToPrefix` refuse with `UnsupportedFormat` BEFORE any
/// prepare/scrub: zero WAL writes, every slot byte-identical. Removing the orphan-record
/// validation in `WalEngine::open_checked` lets the scrub erase the future record and turns
/// this test red.
#[test]
fn ha_open_refuses_future_entry_hidden_in_orphan_segment_without_scrubbing() {
    let entry = |index: u64| {
        let mut out = Vec::new();
        LogEntry {
            term: 1,
            index,
            kind: EntryKind::Noop,
        }
        .encode_into(&mut out)
        .unwrap();
        out
    };
    let future_re = reseal_future(entry(3), 2);
    assert_eq!(
        LogEntry::decode(&future_re).unwrap_err(),
        CodecError::BadVersion(2),
        "fixture must be a CRC-valid future RE"
    );
    let m1 = Membership::with_voters(&[1])
        .apply(ConfChange::AddLearner(4))
        .unwrap();
    let conf = HaEntry::conf(1, 3, ConfChange::AddLearner(4), &m1);
    let future_rc = reseal_future(conf.raw.to_vec(), 3);
    assert_eq!(
        HaEntry::from_raw(future_rc.clone().into()).unwrap_err(),
        CodecError::BadVersion(3),
        "fixture must be a CRC-valid future RC"
    );
    let (noop1, noop2) = (entry(1), entry(2));

    for (label, future) in [("RE v2", &future_re), ("RC v3", &future_rc)] {
        // slot 0 = [1], slot 1 = [2], slot 2 = [3: future]. Bit rot in slot 1's header
        // breaks the chain, so the committed prefix is slot 0 only and slot 2 is an orphan.
        let disk = Disk::new(16 * 1024, 4);
        commit_one_per_slot(
            &disk,
            &[noop1.as_slice(), noop2.as_slice(), future.as_slice()],
        );
        disk.store().image_mut(1).unwrap()[9] ^= 1;

        {
            let ro = WalEngine::open_read_only(disk.clone(), ChainBreakPolicy::TruncateToPrefix)
                .unwrap();
            assert_eq!(ro.durable_index(), 1, "{label}: prefix must stop at slot 0");
            assert_eq!(
                ro.recovery().orphan_segments,
                1,
                "{label}: future record must sit in an orphan segment"
            );
        }

        let before_images = disk.store().images().to_vec();
        let before_writes = disk.store().writes();
        let mut ck = SimCkpts::default();
        let mut cfg = HaConfig::new(CLUSTER, 1, &[1]);
        cfg.node.boot_nonce = 1;
        cfg.chain_break = ChainBreakPolicy::TruncateToPrefix;
        cfg.max_entry_bytes = 4096;

        let e = Replica::open(cfg, disk.clone(), &mut ck).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{label}: {e}");
        assert_eq!(
            disk.store().writes(),
            before_writes,
            "{label}: zero WAL writes before rejecting the orphan's future entry"
        );
        assert_eq!(
            disk.store().images(),
            before_images.as_slice(),
            "{label}: orphan and damaged slots must not be scrubbed"
        );
        assert!(
            ck.list().unwrap().is_empty(),
            "{label}: no sidecar or snapshot written"
        );
    }
}
