//! Regression tests for Astra 6.2 R14 findings (2 P1 + 4 P2), all closed by the
//! persisted, wire-carried cluster lineage ([`rk_raft_store::ha::lineage`]) plus two
//! open / snapshot ordering fixes:
//!
//! * `P1-1`: an upgraded founder that durably promoted `2` and `3` and later lost the
//!   promotion WAL suffix (`TruncateToPrefix` back to `{1}`) shares their lineage, so the
//!   leader they elect repairs it (`Append` + `InstallSnapshot`) instead of being fenced
//!   off by a "sole voter" heuristic; a fresh `[1, 2, 3]` quorum's snapshot (another
//!   lineage) is still refused even when its message carries no lineage;
//! * `P1-2`: a genuine HA replica whose first group commit was torn after its first entry
//!   frame (no `"HS"` record) carries its lineage in the sidecar, so it is never
//!   misclassified as a legacy WAL: `[1, 2, 3]` reopens without a false commit and `[1]`
//!   fails closed before touching the WAL;
//! * `P2-3`: a removed voter that advanced its term while partitioned (pre-vote off) and
//!   is re-added as a learner under `{1}` makes the founder adopt its higher term, catch
//!   it up and promote it;
//! * `P2-4`: a lineage-free (zero-lineage `"HL"`) sidecar with a nonzero `(term, vote)`
//!   never bypasses the damaged-legacy-WAL rejection, and (R16) an unreleased
//!   pre-lineage `"HV"` / `"HW"` sidecar is refused as corrupt before the WAL is touched;
//! * `P2-5`: a runtime `RingFull` at `applied == newest` reseals the verified local
//!   snapshot payload with the raised WAL floor (never re-encoding it under today's
//!   publication cap), so a replica that recovered an above-cap snapshot unwedges;
//! * `P2-6`: WAL limits are validated before the snapshot store is read, so an invalid
//!   configuration never removes a corrupt checkpoint file.

use rk_raft_store::ha::lineage;
use rk_raft_store::ha::log::HaEntry;
use rk_raft_store::ha::msg::{Message, MsgBody, SnapshotChunk};
use rk_raft_store::ha::node::{HardState, LogMark, PersistJob};
use rk_raft_store::ha::persist::{HARD_STATE_INDEX, ReplayBase, WalWriter, load_hard_state};
use rk_raft_store::ha::replica::{ReqId, Response};
use rk_raft_store::ha::snapshot::{decode_snapshot_meta, wire_blob};
use rk_raft_store::ha::{ConfChange, HaConfig, Replica, Request};
use rk_raft_store::{
    CheckpointStore, EntryKind, ErrorKind, Proposal, RaftConfig, RaftCore, Round, Slot,
};
use rk_store_api::TxnRequest;
use rk_wal::{BatchBuf, BlockStore, ChainBreakPolicy, EngineOptions, WalEngine, WalRecordKind};

use crate::regress_r5::Joiner;
use crate::regress_r7::{checkpoint, conf_ok, join_and_promote, no_violations, ok_write};
use crate::sim::{CLUSTER, Cluster, ClusterSpec, Disk, SimCkpts, call};

/// A pre-HA single-node (`RaftCore`) store holding `keys`, no checkpoint.
fn legacy_store(keys: &[(&'static str, &'static str)]) -> (Disk, SimCkpts, u64) {
    let disk = Disk::new(256 << 10, 8);
    let mut ck = SimCkpts::default();
    let rcfg = RaftConfig {
        checkpoint_every_entries: 0,
        ..RaftConfig::default()
    };
    let (mut core, _) = RaftCore::open(disk.clone(), &mut ck, rcfg).unwrap();
    let mut s: Vec<Slot> = keys
        .iter()
        .map(|&(k, v)| Slot::new(Proposal::Txn(TxnRequest::put(k, v))))
        .collect();
    core.stage(&mut s);
    assert_eq!(core.commit_staged(&mut s), Round::Done);
    let n = core.applied_index();
    drop(core);
    (disk, ck, n)
}

fn has_key(c: &Cluster, id: u64, key: &str) -> bool {
    c.replica(id)
        .is_some_and(|r| r.mvcc().get_sync(key.as_bytes(), None).unwrap().0.is_some())
}

fn copy(ck: &SimCkpts) -> SimCkpts {
    SimCkpts {
        inner: ck.inner.clone(),
        ..SimCkpts::default()
    }
}

// ---------------------------------------------------------------------- P1-1

/// Astra 6.2 R14 P1-1: founder 1 upgrades `{1}` (upgrade lineage), snapshots `{1}`,
/// durably promotes `2` and `3` (which adopt its lineage), then loses the promotion WAL
/// suffix (`TruncateToPrefix` back to the pre-promotion WAL: its voters revert to `{1}`
/// while its sidecar still remembers the acknowledged watermark). `2` and `3` elect a
/// leader that compacts past founder 1's log; founder 1 accepts that leader's `Append` /
/// `InstallSnapshot` (same lineage) and catches up to `{1, 2, 3}`.
#[test]
fn p1_1_wal_truncated_founder_is_repaired_by_the_quorum_it_promoted() {
    let (disk, ck, legacy_n) = legacy_store(&[("/founder/a", "1"), ("/founder/b", "2")]);
    let mut spec = ClusterSpec::new(&[1], 0x1401);
    spec.joiners = vec![2, 3];
    spec.tune = |c| {
        c.checkpoint_every_entries = 0;
        c.log_retain_entries = 0;
    };
    let mut c = Cluster::new(&spec);
    c.crash(1);
    {
        let n1 = c.nodes.get_mut(&1).unwrap();
        n1.disk = disk;
        n1.ckpts = ck;
    }
    c.start(1);
    assert_eq!(c.wait_leader(5_000), 1);
    let l_up = lineage::upgrade(CLUSTER, 1, legacy_n);
    assert_eq!(c.replica(1).unwrap().node().lineage_id(), l_up);
    for id in [2, 3] {
        assert_eq!(c.replica(id).unwrap().node().lineage_id(), 0, "joiner {id}");
    }

    let mut ids: ReqId = 0;
    ok_write(&mut c, 1, "/pre/a", &mut ids);
    let applied = c.replica(1).unwrap().applied();
    let s = checkpoint(&mut c, 1, applied);
    // The WAL a later `TruncateToPrefix` leaves behind: everything after the `{1}`
    // snapshot (the promotions) is gone.
    let lost = c.nodes.get(&1).unwrap().disk.fork();

    join_and_promote(&mut c, 1, 2, &mut ids);
    join_and_promote(&mut c, 1, 3, &mut ids);
    ok_write(&mut c, 1, "/post/a", &mut ids);
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    for id in [1, 2, 3] {
        let n = c.replica(id).unwrap().node();
        assert_eq!(n.membership().voters(), &[1, 2, 3][..]);
        assert_eq!(n.lineage_id(), l_up, "replica {id} lineage");
    }
    assert_eq!(
        c.replica(1).unwrap().latest_snapshot().unwrap().index,
        s,
        "no snapshot after the promotions: founder 1 recovers from `{{1}}`"
    );

    // Founder 1 loses its promotion suffix.
    c.crash(1);
    c.nodes.get_mut(&1).unwrap().disk = lost;
    assert!(
        c.run_until(10_000, |c| [2, 3].into_iter().any(|id| c
            .replica(id)
            .is_some_and(|r| r.node().is_leader() && r.node().can_propose()))),
        "{{2, 3}} failed to elect\n    {}",
        c.describe()
    );
    let l = [2, 3]
        .into_iter()
        .find(|&id| c.replica(id).is_some_and(|r| r.node().is_leader()))
        .unwrap();
    for i in 0..6 {
        ok_write(&mut c, l, &format!("/repair/{i}"), &mut ids);
    }
    let applied = c.replica(l).unwrap().applied();
    let repaired_at = checkpoint(&mut c, l, applied);
    assert!(
        c.replica(l).unwrap().node().log().first_index() > s + 1,
        "leader log not compacted past founder 1's tip"
    );

    c.start(1);
    // The lost suffix is the scenario under test, not a harness violation.
    c.violations
        .retain(|v| !v.starts_with("replica 1 lost durable entries"));
    {
        let n1 = c.replica(1).unwrap().node();
        assert_eq!(n1.membership().voters(), &[1][..], "suffix not truncated");
        assert!(n1.behind_watermark(), "founder 1 must not campaign alone");
        assert_eq!(n1.lineage_id(), l_up);
    }
    assert!(
        c.run_until(20_000, |c| {
            c.replica(1).is_some_and(|r| {
                r.node().membership().voters() == [1, 2, 3] && r.applied() >= repaired_at
            }) && has_key(c, 1, "/repair/5")
        }),
        "founder 1 never repaired by its own quorum\n    {}",
        c.describe()
    );
    let r1 = c.replica(1).unwrap();
    assert!(
        r1.stats().snapshots_installed >= 1,
        "no InstallSnapshot repair"
    );
    assert_eq!(r1.stats().node.foreign_lineage, 0);
    assert!(has_key(&c, 1, "/founder/a") && has_key(&c, 1, "/post/a"));
    let l = c.wait_leader(5_000);
    ok_write(&mut c, l, "/after-repair", &mut ids);
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    c.flush_history();
    no_violations(&c);
}

/// Astra 6.2 R14 P1-1 (companion): the fresh-quorum fence does not depend on the
/// message header alone. A fresh `[1, 2, 3]` cluster's snapshot (fresh lineage) streamed
/// to an upgraded founder in a message that carries *no* lineage passes the node-level
/// fence but is refused by `Replica::install` (its envelope carries the foreign lineage).
#[test]
fn p1_1_foreign_lineage_snapshot_is_refused_even_without_a_message_lineage() {
    let mut spec = ClusterSpec::new(&[1, 2, 3], 0x1411);
    spec.tune = |c| c.checkpoint_every_entries = 0;
    let mut c = Cluster::new(&spec);
    let mut ids: ReqId = 0;
    let l = c.wait_leader(5_000);
    for i in 0..4 {
        ok_write(&mut c, l, &format!("/fresh/{i}"), &mut ids);
    }
    let applied = c.replica(l).unwrap().applied();
    checkpoint(&mut c, l, applied);
    let blob = c.replica(l).unwrap().latest_snapshot().unwrap().clone();
    let wire = wire_blob(&blob).unwrap_or(blob);
    let (meta, _, _) = decode_snapshot_meta(&wire.bytes).unwrap();
    assert_eq!(meta.lineage_id, lineage::fresh(CLUSTER, &[1, 2, 3]));

    let (disk, mut ck, legacy_n) = legacy_store(&[("/founder/a", "keep")]);
    let mut cfg = HaConfig::new(CLUSTER, 1, &[1]);
    cfg.node.boot_nonce = 1;
    cfg.max_entry_bytes = 16 << 10;
    cfg.checkpoint_every_entries = 0;
    let mut f = Joiner::open(&cfg, &disk, &mut ck);
    f.pump(&mut ck);
    assert!(f.r.node().is_leader());
    assert_eq!(
        f.r.node().lineage_id(),
        lineage::upgrade(CLUSTER, 1, legacy_n)
    );
    let term = f.r.node().term() + 1;
    let mark = f.sent.len();
    f.r.step(Message {
        cluster_id: CLUSTER,
        from: 2,
        to: 1,
        term,
        lineage_id: 0,
        body: MsgBody::Snapshot(SnapshotChunk {
            index: wire.index,
            term: wire.term,
            total_len: wire.bytes.len() as u64,
            total_crc: wire.crc,
            offset: 0,
            data: wire.bytes.clone(),
        }),
    });
    f.pump(&mut ck);
    assert_eq!(
        f.r.stats().snapshots_installed,
        0,
        "foreign snapshot installed"
    );
    assert!(
        f.sent[mark..]
            .iter()
            .any(|m| matches!(m.body, MsgBody::SnapshotResp { reject: true, .. })),
        "foreign snapshot not rejected"
    );
    assert_eq!(
        f.r.node().lineage_id(),
        lineage::upgrade(CLUSTER, 1, legacy_n)
    );
    assert!(
        f.r.mvcc()
            .get_sync(b"/founder/a", None)
            .unwrap()
            .0
            .is_some()
    );
    assert!(f.r.mvcc().get_sync(b"/fresh/0", None).unwrap().0.is_none());
}

// ---------------------------------------------------------------------- P1-2

/// Astra 6.2 R14 P1-2: a fresh `[1, 2, 3]` follower accepts its first `Append` (3
/// entries, term 1, commit 0) from leader 2. Production order publishes the sidecar
/// (term 1 + lineage) first; the crash then tears the group commit after the first
/// entry frame, so the WAL holds one store entry and no `"HS"` record.
/// 1. Reopening with `[1, 2, 3]` succeeds as HA (never a legacy upgrade): commit stays
///    `0`, the lone entry stays uncommitted;
/// 2. Reopening with `[1]` fails closed (`InvalidConfig`, lineage mismatch) before any
///    WAL write — it never seals the uncommitted entry as a 1-voter commit.
#[test]
fn p1_2_torn_first_ha_group_commit_is_never_a_legacy_wal() {
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let mut cfg = HaConfig::new(CLUSTER, 1, &[1, 2, 3]);
    cfg.node.boot_nonce = 1;
    cfg.max_entry_bytes = 8 << 10;
    cfg.checkpoint_every_entries = 0;
    let l = lineage::fresh(CLUSTER, &[1, 2, 3]);
    let job = {
        let (mut r, mut w) = Replica::open(cfg.clone(), disk.clone(), &mut ck).unwrap();
        assert_eq!(r.node().lineage_id(), l);
        r.step(Message {
            cluster_id: CLUSTER,
            from: 2,
            to: 1,
            term: 1,
            lineage_id: l,
            body: MsgBody::Append {
                prev_index: 0,
                prev_term: 0,
                commit: 0,
                entries: (1..=3)
                    .map(|i| HaEntry::store(1, i, EntryKind::Noop).unwrap())
                    .collect(),
            },
        });
        let ready = r.advance(&mut ck);
        assert_eq!(ready.persist.len(), 1);
        let job = ready.persist[0].clone();
        assert_eq!(job.hard_state.lineage_id, l);
        assert_eq!(job.entries.len(), 3);
        // Sidecar first (production order) ...
        assert!(w.needs_hard_state(&job));
        w.persist_hard_state(&job, &mut ck).unwrap();
        job
    };
    // ... then the torn group commit: only the first entry frame reached the media.
    {
        let mut eng = WalEngine::open(
            disk.clone(),
            EngineOptions {
                chain_break: ChainBreakPolicy::TruncateToPrefix,
                compacted_index: 0,
            },
        )
        .unwrap();
        let mut b = BatchBuf::new();
        assert!(b.push(WalRecordKind::Entry, &job.entries[0].raw));
        eng.commit(&b).unwrap();
    }
    let side = load_hard_state(&mut ck).unwrap();
    assert_eq!((side.term, side.lineage_id), (1, l));
    assert_eq!(ck.list().unwrap(), vec![HARD_STATE_INDEX]);

    // 1. `[1, 2, 3]`: HA reopen, no false commit.
    {
        let mut ck2 = copy(&ck);
        let (r, _w) = Replica::open(cfg.clone(), disk.fork(), &mut ck2).unwrap();
        let n = r.node();
        assert_eq!(n.lineage_id(), l);
        assert_eq!(n.membership().voters(), &[1, 2, 3][..]);
        assert_eq!(n.log().last_index(), 1, "torn entry not replayed");
        assert_eq!(n.commit(), 0, "uncommitted entry falsely committed");
        assert_eq!(r.applied(), 0);
        assert_eq!(n.term(), 1);
    }
    // 2. `[1]`: fails closed before touching the WAL or the snapshot store.
    {
        let before_images = disk.store().images().to_vec();
        let before_writes = disk.store().writes();
        let mut solo = cfg.clone();
        solo.initial_voters = vec![1];
        let e = Replica::open(solo, disk.clone(), &mut ck).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidConfig);
        assert_eq!(disk.store().writes(), before_writes);
        assert_eq!(disk.store().images(), before_images.as_slice());
        assert_eq!(ck.list().unwrap(), vec![HARD_STATE_INDEX]);
    }
}

// ---------------------------------------------------------------------- P2-3

/// Astra 6.2 R14 P2-3: `{1, 2}` with pre-vote off; `2` is partitioned, removed (forced)
/// and keeps campaigning, advancing its term past founder 1's. Re-added as a learner of
/// `{1}` and healed, its higher-term `AppendResp` reaches founder 1 (same lineage), which
/// adopts the term, wins `{1}` again, catches `2` up and promotes it.
#[test]
fn p2_3_removed_voter_rejoins_as_a_learner_at_a_higher_term() {
    let mut spec = ClusterSpec::new(&[1], 0x1403);
    spec.joiners = vec![2];
    spec.tune = |c| {
        c.checkpoint_every_entries = 0;
        c.node.pre_vote = false;
    };
    let mut c = Cluster::new(&spec);
    let mut ids: ReqId = 0;
    assert_eq!(c.wait_leader(5_000), 1);
    ok_write(&mut c, 1, "/a", &mut ids);
    join_and_promote(&mut c, 1, 2, &mut ids);
    ok_write(&mut c, 1, "/b", &mut ids);
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    let l = lineage::fresh(CLUSTER, &[1]);
    assert_eq!(c.replica(2).unwrap().node().lineage_id(), l);

    // `2` never learns its removal.
    c.partition(&[1], &[2]);
    let resp = call(
        &mut c,
        1,
        Request::Conf {
            change: ConfChange::RemoveMember(2),
            force: true,
        },
        &mut ids,
        3_000,
    );
    assert!(
        matches!(resp, Some(Response::Conf(Ok(_)))),
        "{resp:?}\n    {}",
        c.describe()
    );
    assert_eq!(c.replica(1).unwrap().node().membership().voters(), &[1][..]);
    assert!(
        c.run_until(20_000, |c| {
            c.replica(2).unwrap().node().term() > c.replica(1).unwrap().node().term() + 3
        }),
        "partitioned voter 2 never advanced its term\n    {}",
        c.describe()
    );
    conf_ok(&mut c, 1, ConfChange::AddLearner(2), &mut ids);
    let t2 = c.replica(2).unwrap().node().term();
    assert!(t2 > c.replica(1).unwrap().node().term());

    c.heal();
    assert!(
        c.run_until(20_000, |c| {
            let n1 = c.replica(1).unwrap().node();
            n1.is_leader()
                && n1.term() > t2
                && n1.match_index(2) == Some(n1.commit())
                && n1.reachable(2)
        }),
        "founder 1 never caught up the higher-term learner\n    {}",
        c.describe()
    );
    conf_ok(&mut c, 1, ConfChange::PromoteLearner(2), &mut ids);
    ok_write(&mut c, 1, "/c", &mut ids);
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    for id in [1, 2] {
        let n = c.replica(id).unwrap().node();
        assert_eq!(n.membership().voters(), &[1, 2][..]);
        assert_eq!(n.lineage_id(), l);
    }
    assert!(has_key(&c, 2, "/c"));
    c.flush_history();
    no_violations(&c);
}

// ---------------------------------------------------------------------- P2-4

/// Two-segment legacy WAL whose first frame is corrupt while segment 1 is intact
/// (`TruncateToPrefix` would recover 0 records and scrub the orphan segment).
fn damaged_legacy_wal() -> Disk {
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let rcfg = RaftConfig {
        checkpoint_every_entries: 0,
        ..RaftConfig::default()
    };
    for (k, v) in [("/k1", "v1"), ("/k2", "v2")] {
        let (mut core, _) = RaftCore::open(disk.clone(), &mut ck, rcfg).unwrap();
        let mut s = vec![Slot::new(Proposal::Txn(TxnRequest::put(k, v)))];
        core.stage(&mut s);
        assert_eq!(core.commit_staged(&mut s), Round::Done);
    }
    disk.store().image_mut(0).unwrap()[4096] ^= 0xff;
    assert!(ck.list().unwrap().is_empty());
    disk
}

/// Astra 6.2 R14 P2-4: a sidecar with a nonzero `(term, vote)` but no lineage — a
/// zero-lineage `"HL"` one — is no proof of HA origin: combined with a corrupt first WAL
/// frame and an intact orphan segment, `[1, 2, 3]` is still rejected with `InvalidConfig`
/// before anything on disk is scrubbed. Since R16 an unreleased pre-lineage `"HV"` /
/// `"HW"` sidecar never even decodes: the open stops with `CheckpointCorrupt`, equally
/// before anything on disk is touched.
#[test]
fn p2_4_lineage_free_sidecar_never_bypasses_damaged_legacy_wal_rejection() {
    for variant in ["HV (unreleased)", "HW (unreleased)", "HL (lineage 0)"] {
        let disk = damaged_legacy_wal();
        let mut ck = SimCkpts::default();
        let legacy = !variant.starts_with("HL");
        if legacy {
            let (magic, fields): (&[u8], &[u64]) = if variant.starts_with("HV") {
                (b"HV", &[1, 1])
            } else {
                (b"HW", &[1, 1, 0, 0])
            };
            let mut old = magic.to_vec();
            for v in fields {
                old.extend_from_slice(&v.to_le_bytes());
            }
            let crc = rk_wal::crc32c(&old);
            old.extend_from_slice(&crc.to_le_bytes());
            ck.publish(HARD_STATE_INDEX, &old).unwrap();
            assert_eq!(
                load_hard_state(&mut ck).unwrap_err().kind(),
                ErrorKind::CheckpointCorrupt,
                "{variant}"
            );
        } else {
            // Published by a writer over a scratch WAL (the damaged one stays intact).
            let (mut w, _) = WalWriter::open(
                Disk::new(64 << 10, 4),
                0,
                ChainBreakPolicy::TruncateToPrefix,
                ReplayBase::default(),
            )
            .unwrap();
            let job = PersistJob {
                seq: 1,
                reset: None,
                entries: Vec::new(),
                hard_state: HardState {
                    term: 1,
                    vote: 1,
                    commit: 0,
                    lineage_id: 0,
                },
                watermark: LogMark::default(),
            };
            w.persist_hard_state(&job, &mut ck).unwrap();
            let side = load_hard_state(&mut ck).unwrap();
            assert_eq!(
                (side.term, side.vote, side.lineage_id),
                (1, 1, 0),
                "{variant}"
            );
        }
        let sidecar_bytes = ck.read(HARD_STATE_INDEX, 64).unwrap();

        let before_images = disk.store().images().to_vec();
        let before_writes = disk.store().writes();
        let mut cfg = HaConfig::new(CLUSTER, 1, &[1, 2, 3]);
        cfg.node.boot_nonce = 1;
        cfg.max_entry_bytes = 8 << 10;
        assert_eq!(cfg.chain_break, ChainBreakPolicy::TruncateToPrefix);
        let e = Replica::open(cfg, disk.clone(), &mut ck).unwrap_err();
        let want = if legacy {
            ErrorKind::CheckpointCorrupt
        } else {
            ErrorKind::InvalidConfig
        };
        assert_eq!(e.kind(), want, "{variant}");
        assert_eq!(
            disk.store().writes(),
            before_writes,
            "{variant}: WAL written"
        );
        assert_eq!(
            disk.store().images(),
            before_images.as_slice(),
            "{variant}: orphan segment scrubbed"
        );
        assert_eq!(ck.list().unwrap(), vec![HARD_STATE_INDEX]);
        assert_eq!(ck.read(HARD_STATE_INDEX, 64).unwrap(), sidecar_bytes);
    }
}

// ---------------------------------------------------------------------- P2-5

/// Astra 6.2 R14 P2-5: replica 1 checkpoints at `N`, restarts with a publication cap
/// far below that snapshot (it still recovers: the recovery read limit is larger) and is
/// partitioned with pre-vote off, so every election it starts is a hard-state-only job
/// while `applied == newest == N`. Each `RingFull` reseals the verified local file at
/// `N` with the raised WAL floor (same payload, no re-encode under the cap): the ring
/// never wedges, no snapshot failure is latched, and after healing replica 1 commits
/// new writes.
#[test]
fn p2_5_runtime_ring_full_floor_refresh_reuses_an_above_cap_local_snapshot() {
    let mut spec = ClusterSpec::new(&[1, 2, 3], 0x1405);
    spec.disk = (64 << 10, 4);
    spec.tune = |c| {
        c.checkpoint_every_entries = 0;
        c.max_entry_bytes = 8 << 10;
        c.node.pre_vote = false;
    };
    let mut c = Cluster::new(&spec);
    let mut ids: ReqId = 0;
    let l = c.wait_leader(5_000);
    for i in 0..8 {
        ok_write(&mut c, l, &format!("/cap/{i:02}"), &mut ids);
    }
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    let n = c.replica(1).unwrap().applied();
    assert_eq!(checkpoint(&mut c, 1, n), n);
    c.crash(1);

    const CAP: u64 = 96;
    let before = c
        .nodes
        .get_mut(&1)
        .unwrap()
        .ckpts
        .read(n, u64::MAX)
        .unwrap();
    assert!(before.len() as u64 > CAP, "snapshot not above the cap");
    let (m0, _, payload0) = decode_snapshot_meta(&before).unwrap();
    let payload0 = payload0.to_vec();
    c.nodes.get_mut(&1).unwrap().cfg.max_snapshot_file_bytes = CAP;
    c.partition(&[1], &[2, 3]);
    c.start(1);
    let floor0 = decode_snapshot_meta(
        &c.nodes
            .get_mut(&1)
            .unwrap()
            .ckpts
            .read(n, u64::MAX)
            .unwrap(),
    )
    .unwrap()
    .0
    .wal_floor;
    let r1 = c.replica(1).unwrap();
    assert_eq!((r1.applied(), r1.latest_snapshot().unwrap().index), (n, n));
    assert!(r1.snapshot_limits().max_file < before.len() as u64);
    let term0 = r1.node().term();

    // ~60 one-block hard-state jobs fill the 4 x 64 KiB ring: 150 elections need at
    // least two floor refreshes.
    assert!(
        c.run_until(150_000, |c| c.replica(1).unwrap().node().term()
            > term0 + 150),
        "replica 1 wedged on a full ring at term {} (from {term0}): {:?}\n    {}",
        c.replica(1).unwrap().node().term(),
        c.replica(1).unwrap().stats(),
        c.describe()
    );
    let r1 = c.replica(1).unwrap();
    assert_eq!(r1.applied(), n);
    assert_eq!(r1.stats().snapshot_failures, 0, "a cap failure was latched");
    let after = c
        .nodes
        .get_mut(&1)
        .unwrap()
        .ckpts
        .read(n, u64::MAX)
        .unwrap();
    let (m1, _, payload1) = decode_snapshot_meta(&after).unwrap();
    assert!(
        m1.wal_floor > floor0,
        "floor never raised ({floor0} -> {})",
        m1.wal_floor
    );
    assert_eq!(payload1, payload0.as_slice(), "payload re-encoded");
    assert_eq!(
        (m1.index, m1.term, m1.lineage_id, &m1.membership),
        (m0.index, m0.term, m0.lineage_id, &m0.membership)
    );
    assert!(m1.authoritative_membership && !m1.requires_reset);

    c.heal();
    let l = c.wait_leader(20_000);
    for i in 0..3 {
        ok_write(&mut c, l, &format!("/after/{i}"), &mut ids);
    }
    assert!(
        c.run_until(20_000, |c| has_key(c, 1, "/after/2")),
        "replica 1 never applied new writes\n    {}",
        c.describe()
    );
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    c.flush_history();
    no_violations(&c);
}

// ---------------------------------------------------------------------- P2-6

/// Astra 6.2 R14 P2-6: a corrupt checkpoint file sits in the snapshot store and the
/// configuration's `max_entry_bytes` is out of range for the WAL geometry: `open`
/// returns `InvalidConfig` and the corrupt file is still on disk, byte for byte (only a
/// valid configuration may run the snapshot load that removes corrupt files).
#[test]
fn p2_6_invalid_wal_limits_never_remove_a_corrupt_checkpoint() {
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let corrupt = b"RKHS-not-a-valid-envelope".to_vec();
    ck.publish(7, &corrupt).unwrap();
    let (max_record, ring) = WalWriter::<Disk>::limits_for_geometry(disk.geometry()).unwrap();
    for bad in [
        usize::try_from(max_record + 1).unwrap(),
        usize::try_from(ring / 4).unwrap(),
    ] {
        let mut cfg = HaConfig::new(CLUSTER, 1, &[1]);
        cfg.node.boot_nonce = 1;
        cfg.max_entry_bytes = bad;
        let before_writes = disk.store().writes();
        let e = Replica::open(cfg, disk.clone(), &mut ck).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidConfig, "max_entry_bytes {bad}");
        assert_eq!(ck.list().unwrap(), vec![7], "corrupt checkpoint removed");
        assert_eq!(ck.read(7, u64::MAX).unwrap(), corrupt);
        assert_eq!(disk.store().writes(), before_writes);
    }
    // Positive control: a valid configuration does remove it (genuinely corrupt).
    let mut cfg = HaConfig::new(CLUSTER, 1, &[1]);
    cfg.node.boot_nonce = 1;
    cfg.max_entry_bytes = 8 << 10;
    let (r, _w) = Replica::open(cfg, disk, &mut ck).unwrap();
    assert!(r.latest_snapshot().is_none());
    assert!(!ck.list().unwrap().contains(&7));
}
