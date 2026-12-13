//! Regression tests for checkpoint authority, forged peer snapshots, periodic checkpoint
//! retries (`P2-1`) and oversized RingFull deduplication (`P2-2`).

use rk_raft_store::ha::log::HaEntry;
use rk_raft_store::ha::msg::Message;
use rk_raft_store::ha::snapshot::{HaSnapMeta, decode_snapshot_meta, encode_snapshot};
use rk_raft_store::ha::{HaConfig, Membership, Replica, Request};
use rk_raft_store::{CheckpointStore, ErrorKind, Proposal};
use rk_store_api::TxnRequest;

use crate::regress_r2::{Rig, append, latest_floor, noops, put_entry, rig_cfg, snapshot_chunk};
use crate::regress_r5::{Joiner, file_is_authoritative};
use crate::sim::{CLUSTER, Disk, SimCkpts};

// ---------------------------------------------------------------------- P1

pub(crate) fn joiner_cfg() -> HaConfig {
    let mut cfg = HaConfig::new(CLUSTER, 4, &[]);
    cfg.node.boot_nonce = 0x4;
    cfg.max_entry_bytes = 16 << 10;
    cfg
}

/// Wire form of a snapshot of `r`'s applied keyspace at `(index, term)` with `membership`
/// (no local-only membership flag bits).
pub(crate) fn snapshot_of(
    r: &Replica,
    index: u64,
    term: u64,
    membership: Membership,
) -> bytes::Bytes {
    let m = r.mvcc();
    let meta = HaSnapMeta {
        cluster_id: CLUSTER,
        index,
        term,
        wal_floor: 0,
        membership,
        requires_reset: false,
        min_replay_lsn: 0,
        authoritative_membership: false,
        lineage_id: crate::regress_r2::rig_lineage(),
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
}

/// Re-seals `bytes` with flag word `flags` (header CRC recomputed).
pub(crate) fn with_flags(bytes: &[u8], flags: u16) -> bytes::Bytes {
    let (_, _, payload) = decode_snapshot_meta(bytes).unwrap();
    let mut buf = bytes.to_vec();
    buf[6..8].copy_from_slice(&flags.to_le_bytes());
    let header_len = buf.len() - payload.len() - 4;
    let crc = rk_wal::crc32c(&buf[..header_len]);
    buf[header_len..header_len + 4].copy_from_slice(&crc.to_le_bytes());
    buf.into()
}

/// An uncertified local checkpoint carrying non-empty voters (`{4}`) fails closed on open
/// regardless of `initial_voters`. A forged peer snapshot carrying the local-only bit (8)
/// is refused; a genuine wire peer snapshot installs, persists with the authoritative bit
/// set, strips it from outbound transfers, and recovers cleanly with empty `initial_voters`.
#[test]
fn p1_uncertified_checkpoint_fails_closed_and_peer_snapshot_installs_authoritatively() {
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let cfg = joiner_cfg();

    let mut n = Joiner::open(&cfg, &disk, &mut ck);
    n.pump(&mut ck);
    let uncertified = snapshot_of(&n.r, 3, 1, Membership::with_voters(&[4]));
    assert_eq!(
        uncertified[6..8],
        [4, 0],
        "lineage only, no authoritative bit"
    );
    drop(n);
    ck.publish(3, &uncertified).unwrap();
    assert!(!file_is_authoritative(&mut ck, 3));

    // Uncertified non-empty checkpoint fails closed for both empty and non-empty bootstrap.
    for boot in [&[][..], &[1, 2, 3, 4][..], &[4][..]] {
        let mut c = cfg.clone();
        c.initial_voters = boot.to_vec();
        let mut copy = SimCkpts {
            inner: ck.inner.clone(),
            ..SimCkpts::default()
        };
        let err = Replica::open(c, disk.fork(), &mut copy).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CheckpointCorrupt, "boot {boot:?}");
    }

    // Fresh joiner receiving a forged vs genuine peer snapshot.
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let mut n = Joiner::open(&cfg, &disk, &mut ck);
    let full = Membership::with_voters(&[1, 2, 3, 4]);
    let term = 2;
    let genuine = snapshot_of(&n.r, 10, term, full.clone());
    // Lineage (bit 2) kept, local-only authoritative bit (8) forged on.
    let forged = with_flags(&snapshot_of(&n.r, 9, term, full), 4 | 8);
    let to_4 = |bytes: &bytes::Bytes| Message {
        to: 4,
        ..snapshot_chunk(1, term, bytes)
    };
    n.r.step(to_4(&forged));
    n.pump(&mut ck);
    assert_eq!(n.r.node().stats().snapshots_received, 1);
    assert_eq!(n.r.stats().snapshots_installed, 0, "forged flag accepted");
    assert_eq!(n.r.applied(), 0);

    n.r.step(to_4(&genuine));
    n.pump(&mut ck);
    assert_eq!(n.r.stats().snapshots_installed, 1);
    assert_eq!(n.r.applied(), 10);
    assert!(
        file_is_authoritative(&mut ck, 10),
        "installed peer snapshot persisted without authoritative bit"
    );
    assert!(
        n.r.node().snapshot_source_meta().is_some(),
        "no send source metadata"
    );
    assert!(
        n.r.node().snapshot_source().is_none(),
        "idle snapshot pinned in RAM"
    );
    let src =
        n.r.load_latest_wire_snapshot(&mut ck)
            .unwrap()
            .expect("no send source");
    assert_eq!(src.bytes[6] & 8, 0, "the local-only bit is streamed");
    drop(n);

    let n = Joiner::open(&cfg, &disk, &mut ck);
    assert_eq!(n.r.applied(), 10);
    assert_eq!(n.r.node().membership().voters(), &[1, 2, 3, 4][..]);
    assert!(n.r.node().snapshot_source_meta().is_some());
    assert!(n.r.node().snapshot_source().is_none());
}

/// An authoritative HA checkpoint recovers its committed membership even when reopened
/// with empty `initial_voters` and remains a valid send source.
#[test]
fn p1_authoritative_checkpoint_recovers_with_empty_initial_voters() {
    let mut f = Rig::new(rig_cfg(|_| {}));
    f.step(append(2, 1, (0, 0), 5, noops(1, 1..=5)));
    f.pump();
    assert_eq!(f.r.applied(), 5);
    f.r.request_snapshot();
    f.pump();
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(5));
    assert!(
        file_is_authoritative(&mut f.ck, 5),
        "checkpoint lacks the bit"
    );
    let src =
        f.r.load_latest_wire_snapshot(&mut f.ck)
            .unwrap()
            .expect("no wire snapshot");
    assert_eq!(src.bytes[6] & 8, 0);

    f.cfg.initial_voters = Vec::new();
    f.reopen().unwrap();
    assert_eq!(f.r.applied(), 5);
    assert_eq!(f.r.node().membership().voters(), &[1, 2, 3][..]);
    assert!(f.r.node().snapshot_source_meta().is_some());
    assert!(f.r.node().snapshot_source().is_none());
}

// ---------------------------------------------------------------------- P2-1

/// A sole voter reaches `checkpoint_every_entries`; that periodic checkpoint fails once
/// with `ENOSPC` before the rename. Space is freed and the cluster stays idle (ticks
/// only, zero new writes): the checkpoint is retried once the backoff expires, publishes
/// at the same applied index and advances the WAL floor.
#[test]
fn p2_1_periodic_checkpoint_retries_after_transient_enospc_on_an_idle_cluster() {
    let mut f = Rig::new(rig_cfg(|c| {
        c.initial_voters = vec![1];
        c.checkpoint_every_entries = 4;
    }));
    f.pump();
    assert!(f.r.node().is_leader());
    f.ck.fail_publish = true;
    for i in 0..10 {
        if f.r.stats().snapshot_failures > 0 {
            break;
        }
        let req = Request::Propose(Proposal::Txn(TxnRequest::put(format!("/p/{i}"), "v")));
        f.r.submit(100 + i, req);
        f.pump();
    }
    assert_eq!(f.r.stats().snapshot_failures, 1, "no periodic attempt");
    assert!(f.r.latest_snapshot().is_none());
    let applied = f.r.applied();
    let log_end = f.log_end();

    f.ck.fail_publish = false;
    let mut ticks = 0;
    while f.r.latest_snapshot().is_none() {
        ticks += 1;
        assert!(
            ticks <= 200,
            "periodic checkpoint never retried after ENOSPC"
        );
        f.r.tick();
        f.pump();
    }
    assert_eq!(f.log_end(), log_end, "the retry needed a new write");
    assert_eq!(f.r.applied(), applied);
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(applied));
    assert_eq!(f.r.stats().snapshots_published, 1);
    assert_eq!(f.r.stats().snapshot_failures, 1);
    assert!(latest_floor(&mut f) > 0, "the WAL floor did not advance");
    assert!(f.ck.read(applied, u64::MAX).is_ok());
}

// ---------------------------------------------------------------------- P2-2

/// A follower holds `applied == 4 <= persisted` (state over the raw publication cap) and
/// its writer is blocked on a full ring. The first `RingFull` attempts one snapshot, which
/// fails deterministically; every later `RingFull` report leaves the encoder alone while
/// `applied` is unchanged. An explicit request still encodes, and so does a full ring once
/// `applied` advanced.
#[test]
fn p2_2_full_ring_never_rebuilds_an_oversized_checkpoint_at_the_same_index() {
    let mut f = Rig::new(rig_cfg(|c| c.max_snapshot_raw_bytes = 1024));
    let rev0 = f.r.mvcc().current_revision().get();
    let es: Vec<HaEntry> = (1..=4)
        .map(|i| put_entry(1, i, rev0 + i, 1 << 10))
        .collect();
    f.step(append(2, 1, (0, 0), 4, es));
    f.pump();
    assert_eq!(f.r.applied(), 4);
    assert_eq!(f.r.stats().snapshot_failures, 0);
    let mut last = 4;
    while f.ring_full == 0 {
        let es: Vec<HaEntry> = (1..=2)
            .map(|k| put_entry(1, last + k, rev0 + last + k, 8 << 10))
            .collect();
        f.step(append(2, 1, (last, 1), 4, es));
        last += 2;
        f.pump();
        assert!(last < 400, "ring never filled");
    }
    assert_eq!(f.r.applied(), 4);
    assert!(f.r.node().persisted() >= 4);
    assert_eq!(
        f.r.stats().snapshot_failures,
        1,
        "no RingFull snapshot attempt"
    );
    assert!(f.r.latest_snapshot().is_none());

    // Repeated RingFull reports (the writer retries) and a few ticks: no re-encode.
    let reports = f.ring_full;
    for _ in 0..40 {
        f.r.on_ring_full();
        f.pump();
    }
    for _ in 0..3 {
        f.r.tick();
        f.pump();
    }
    assert!(
        f.ring_full >= reports + 40,
        "writer stopped reporting RingFull"
    );
    assert_eq!(f.r.applied(), 4);
    assert_eq!(
        f.r.stats().snapshot_failures,
        1,
        "the same oversized state was re-encoded at the same applied index"
    );

    // An explicit request still encodes (once).
    f.r.request_snapshot();
    f.pump();
    f.pump();
    assert_eq!(
        f.r.stats().snapshot_failures,
        2,
        "explicit request suppressed"
    );

    // `applied` advances: the full ring triggers one new attempt at the new index.
    f.step(append(2, 1, (last, 1), 5, Vec::new()));
    f.pump();
    assert_eq!(f.r.applied(), 5);
    for _ in 0..10 {
        f.r.on_ring_full();
        f.pump();
    }
    assert_eq!(f.r.stats().snapshot_failures, 3);
}
