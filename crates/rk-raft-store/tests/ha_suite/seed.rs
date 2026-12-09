//! F-060: HA replicas seeded offline (`ha::seed`) from one archive checkpoint, with an
//! empty WAL and no hard-state sidecar, open, elect a leader, serve the archive's
//! keyspace at its revision and accept new writes. Voters seeded from different
//! archives carry different lineages and never form a quorum together.

use rk_raft_store::checkpoint::encode_checkpoint;
use rk_raft_store::ha::Request;
use rk_raft_store::ha::seed::{SeedSpec, encode_seed, seed_snapshot_store};
use rk_raft_store::ha::snapshot::SnapshotLimits;
use rk_raft_store::{CheckpointMeta, Proposal};
use rk_store_api::{INITIAL_REVISION, KvEntry, Revision, TxnRequest};

use crate::sim::{CLUSTER, Cluster, ClusterSpec, Disk, SimCkpts, call};

const VOTERS: [u64; 3] = [1, 2, 3];
const KEYS: u64 = 20;
/// The archive's head revision.
const HEAD: u64 = INITIAL_REVISION + KEYS;

/// The archive's checkpoint at the restore point `(index 1, term 1)`: `KEYS` keys at
/// revisions `HEAD - KEYS + 1..=HEAD`.
fn archive_checkpoint() -> Vec<u8> {
    let entries: Vec<KvEntry> = (0..KEYS)
        .map(|i| KvEntry {
            key: format!("/registry/seeded/{i:03}").into(),
            value: format!("v{i}").into_bytes().into(),
            create_rev: Revision(INITIAL_REVISION + 1 + i),
            mod_rev: Revision(INITIAL_REVISION + 1 + i),
            version: 1,
        })
        .collect();
    let meta = CheckpointMeta {
        term: 1,
        applied_index: 1,
        current_rev: Revision(HEAD),
        compacted_rev: Revision(INITIAL_REVISION),
    };
    let mut out = Vec::new();
    encode_checkpoint(&meta, &mut entries.iter(), &mut out).unwrap();
    out
}

fn spec(archive: u8) -> SeedSpec {
    SeedSpec {
        cluster_id: CLUSTER,
        voters: VOTERS.to_vec(),
        archive_sha256: [archive; 32],
    }
}

/// Stops every voter of a fresh cluster and replaces each one's storage with a store
/// seeded from archive `archive_of(id)` plus an empty WAL disk.
fn seeded_cluster(seed: u64, archive_of: fn(u64) -> u8) -> Cluster {
    let spec_c = ClusterSpec::new(&VOTERS, seed);
    let (seg, slots) = spec_c.disk;
    let mut c = Cluster::new(&spec_c);
    let raw = archive_checkpoint();
    for id in VOTERS {
        c.crash(id);
        let s = spec(archive_of(id));
        let blob = encode_seed(&s, &raw, 3, SnapshotLimits::UNBOUNDED).unwrap();
        let mut ckpts = SimCkpts::default();
        seed_snapshot_store(&mut ckpts.inner, &s, &blob, SnapshotLimits::UNBOUNDED).unwrap();
        c.replace_storage(id, ckpts, Disk::new(seg, slots));
    }
    for id in VOTERS {
        c.start(id);
    }
    c
}

fn put(key: &str) -> Request {
    Request::Propose(Proposal::Txn(TxnRequest::put(
        key.to_owned(),
        "new".to_owned(),
    )))
}

#[test]
fn seeded_voters_elect_serve_the_archive_and_accept_writes() {
    let mut c = seeded_cluster(0x5eed_0060, |_| 1);
    for id in VOTERS {
        let r = c.replica(id).unwrap();
        assert_eq!(r.node().lineage_id(), spec(1).lineage(), "voter {id}");
        assert_eq!(r.mvcc().current_revision(), Revision(HEAD));
    }
    let leader = c.wait_leader(5_000);
    let mut next = 1;
    let resp = call(
        &mut c,
        leader,
        put("/registry/after-seed"),
        &mut next,
        2_000,
    );
    assert!(resp.is_some(), "write after seed\n{}", c.describe());
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    for id in VOTERS {
        let m = c.replica(id).unwrap().mvcc();
        let (e, _) = m.get_sync(b"/registry/seeded/007", None).unwrap();
        assert_eq!(e.unwrap().value.as_ref(), b"v7", "voter {id}");
        let (e, _) = m.get_sync(b"/registry/after-seed", None).unwrap();
        assert!(e.is_some(), "voter {id} applied the post-seed write");
        assert!(m.current_revision() > Revision(HEAD));
    }
    assert!(c.violations.is_empty(), "{:?}", c.violations);
}

#[test]
fn voters_seeded_from_different_archives_never_form_a_quorum() {
    // Voter 1 from archive A, voters 2 and 3 from archive B: only {2, 3} may elect.
    let mut c = seeded_cluster(0x5eed_0061, |id| if id == 1 { 0xa } else { 0xb });
    c.crash(3);
    c.run(20_000);
    assert_eq!(
        c.leader(),
        None,
        "{{1 (A), 2 (B)}} must never elect\n{}",
        c.describe()
    );
    c.start(3);
    let leader = c.wait_leader(5_000);
    assert_ne!(leader, 1);
    let mut next = 1;
    assert!(call(&mut c, leader, put("/registry/b-only"), &mut next, 2_000).is_some());
    c.run(2_000);
    let one = c.replica(1).unwrap();
    assert_eq!(one.node().lineage_id(), spec(0xa).lineage());
    // The drops are counted with the foreign sender and lineage (the log line's fields).
    let stats = one.node().stats();
    assert!(stats.foreign_lineage > 0);
    assert_eq!(
        stats.last_foreign_lineage.1,
        spec(0xb).lineage(),
        "{stats:?}"
    );
    let (e, _) = one.mvcc().get_sync(b"/registry/b-only", None).unwrap();
    assert!(
        e.is_none(),
        "voter 1 (archive A) applied archive B's history"
    );
}

/// F-098 (Astra rc2 #1): a replica opened with the [`SeedFence`] of its seed record
/// refuses empty media (an incomplete copy: no genesis fallback), a foreign lineage
/// (another archive's seed) and a snapshot below the archived head, before its WAL is
/// opened; the intact seed opens.
#[test]
fn seed_fence_refuses_empty_foreign_and_stale_media_before_the_wal() {
    use rk_raft_store::ErrorKind;
    use rk_raft_store::ha::{HaConfig, Replica, SeedFence};
    let (seg, slots) = ClusterSpec::new(&VOTERS, 0x5eed_0098).disk;
    let raw = archive_checkpoint();
    let seeded = |archive: u8| {
        let s = spec(archive);
        let blob = encode_seed(&s, &raw, 3, SnapshotLimits::UNBOUNDED).unwrap();
        let mut ckpts = SimCkpts::default();
        seed_snapshot_store(&mut ckpts.inner, &s, &blob, SnapshotLimits::UNBOUNDED).unwrap();
        ckpts
    };
    let fenced = |min_rev: u64| {
        let mut cfg = HaConfig::new(CLUSTER, 1, &VOTERS);
        cfg.seed_fence = Some(SeedFence {
            lineage: spec(1).lineage(),
            min_rev,
        });
        cfg
    };
    let open = |cfg: HaConfig, mut ckpts: SimCkpts| {
        Replica::open(cfg, Disk::new(seg, slots), &mut ckpts.inner).map(|_| ())
    };
    let empty = open(fenced(HEAD), SimCkpts::default()).unwrap_err();
    assert_eq!(empty.kind(), ErrorKind::CheckpointCorrupt, "{empty}");
    assert!(
        empty.to_string().contains("no authoritative snapshot"),
        "{empty}"
    );
    let foreign = open(fenced(HEAD), seeded(2)).unwrap_err();
    assert_eq!(foreign.kind(), ErrorKind::InvalidConfig, "{foreign}");
    assert!(foreign.to_string().contains("another lineage"), "{foreign}");
    let stale = open(fenced(HEAD + 1), seeded(1)).unwrap_err();
    assert!(
        stale.to_string().contains("older than the archived head"),
        "{stale}"
    );
    open(fenced(HEAD), seeded(1)).expect("the intact seed opens");
    // Unfenced (no seed record), empty media is a fresh cluster, as before.
    open(HaConfig::new(CLUSTER, 1, &VOTERS), SimCkpts::default()).expect("genesis");
}
