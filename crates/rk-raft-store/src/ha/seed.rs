//! Offline seeding of a fresh HA replica's snapshot store from one cold checkpoint
//! (`rustkube ctl snapshot restore --ha-seed`, F-060).
//!
//! A seeded replica starts from exactly one published snapshot and nothing else (empty
//! WAL, no hard-state sidecar):
//!
//! * the snapshot is the archive's checkpoint (its `(index, term)`, normally the restore
//!   point `(1, 1)`), wrapped in the HA envelope with **authoritative** membership
//!   [`Membership::bootstrap`] of the seeded voter set, `wal_floor = 0` and the
//!   [`lineage::seeded`] lineage of `(cluster_id, voters, archive SHA-256)`;
//! * every voter seeded from the same archive with the same cluster ID and voter set
//!   holds a byte-identical snapshot, so voters seeded on different hosts agree on the
//!   history they share; a voter seeded from another archive (or for another voter set)
//!   carries another lineage and is fenced ([`crate::ha::lineage`]);
//! * [`seed_snapshot_store`] refuses a non-empty store, publishes, syncs and then proves
//!   the store loads back exactly that snapshot (cluster ID, lineage, membership) before
//!   reporting success.

use crate::checkpoint::{CheckpointStore, decode_checkpoint};
use crate::error::{ErrorKind, Result, codec_err, err, io_err};
use crate::ha::conf::{Membership, NodeId};
use crate::ha::lineage;
use crate::ha::snapshot::{HaSnapMeta, SnapshotBlob, SnapshotLimits, envelope, load_snapshots};

/// Identity of a seeded cluster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedSpec {
    /// HA cluster ID (the server derives it from `--cluster-id`).
    pub cluster_id: u64,
    /// The voter set every seeded replica starts with.
    pub voters: Vec<NodeId>,
    /// SHA-256 of the archive the checkpoint was restored from.
    pub archive_sha256: [u8; 32],
}

impl SeedSpec {
    /// The seeded lineage ([`lineage::seeded`]).
    #[must_use]
    pub fn lineage(&self) -> u64 {
        lineage::seeded(self.cluster_id, &self.voters, &self.archive_sha256)
    }
}

/// What [`seed_snapshot_store`] published (and read back).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedReport {
    /// The published snapshot's header.
    pub meta: HaSnapMeta,
    /// Keys in the seeded keyspace.
    pub keys: usize,
    /// Size of the published envelope.
    pub bytes: u64,
}

#[cold]
#[inline(never)]
fn seed_err(kind: ErrorKind, what: &'static str) -> crate::error::Error {
    err(kind, what)
}

/// Wraps the raw checkpoint `raw` (the codec [`decode_checkpoint`] verifies) into the
/// seed snapshot of `spec` (module docs), compressing at zstd `level` and refusing,
/// before compressing, a checkpoint over `limits`.
///
/// # Errors
///
/// [`ErrorKind::InvalidConfig`] for an invalid voter set or a size over `limits`;
/// [`ErrorKind::CheckpointCorrupt`] when `raw` does not verify; [`ErrorKind::CheckpointIo`]
/// when compression fails.
pub fn encode_seed(
    spec: &SeedSpec,
    raw: &[u8],
    level: i32,
    limits: SnapshotLimits,
) -> Result<SnapshotBlob> {
    if spec.voters.is_empty() || spec.voters.contains(&0) {
        return Err(seed_err(
            ErrorKind::InvalidConfig,
            "seed voter set is empty or names voter 0",
        ));
    }
    let membership = Membership::bootstrap(&spec.voters)
        .map_err(|why| seed_err(ErrorKind::InvalidConfig, why))?;
    if spec.cluster_id == 0 {
        return Err(seed_err(ErrorKind::InvalidConfig, "seed cluster ID is 0"));
    }
    let raw_len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
    if raw_len > limits.max_raw {
        return Err(seed_err(
            ErrorKind::InvalidConfig,
            "seed checkpoint exceeds max_snapshot_raw_bytes",
        ));
    }
    let ck = decode_checkpoint(raw)
        .map_err(|e| codec_err(ErrorKind::CheckpointCorrupt, "verify seed checkpoint", e))?;
    let meta = HaSnapMeta {
        cluster_id: spec.cluster_id,
        index: ck.meta.applied_index,
        term: ck.meta.term,
        wal_floor: 0,
        membership,
        requires_reset: false,
        min_replay_lsn: 0,
        authoritative_membership: true,
        lineage_id: spec.lineage(),
    };
    if meta.index == 0 || meta.term == 0 {
        return Err(seed_err(
            ErrorKind::CheckpointCorrupt,
            "seed checkpoint has no (index, term)",
        ));
    }
    let z = zstd::bulk::compress(raw, level).map_err(|e| io_err("zstd compress seed", e))?;
    let out = envelope(&meta, raw_len, &z);
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > limits.max_file {
        return Err(seed_err(
            ErrorKind::InvalidConfig,
            "seed snapshot exceeds max_snapshot_file_bytes",
        ));
    }
    Ok(SnapshotBlob {
        index: meta.index,
        term: meta.term,
        crc: rk_wal::crc32c(&out),
        bytes: out.into(),
    })
}

/// Publishes the seed `blob` (from [`encode_seed`] for `spec`) into the **empty** snapshot
/// store `dst`, syncs it, and verifies that `dst` loads back exactly that snapshot.
///
/// # Errors
///
/// [`ErrorKind::InvalidConfig`] for a non-empty store; [`ErrorKind::CheckpointIo`] for an
/// I/O failure; [`ErrorKind::CheckpointCorrupt`] when the store does not load the seed
/// back (another snapshot, cluster, lineage or membership).
pub fn seed_snapshot_store(
    dst: &mut dyn CheckpointStore,
    spec: &SeedSpec,
    blob: &SnapshotBlob,
    limits: SnapshotLimits,
) -> Result<SeedReport> {
    let occupied = dst.list().map_err(|e| io_err("list seed target", e))?;
    let marks = dst
        .read_mark_slots()
        .map_err(|e| io_err("read seed target mark file", e))?;
    if !occupied.is_empty() || marks.is_some() {
        return Err(seed_err(
            ErrorKind::InvalidConfig,
            "seed target snapshot store is not empty",
        ));
    }
    dst.publish(blob.index, &blob.bytes)
        .map_err(|e| io_err("publish seed snapshot", e))?;
    dst.sync()
        .map_err(|e| io_err("sync seed snapshot store", e))?;
    let loaded = load_snapshots(dst, spec.cluster_id, limits.max_file, limits.max_raw)?;
    let Some((meta, ck, back)) = loaded.latest else {
        return Err(seed_err(
            ErrorKind::CheckpointCorrupt,
            "seeded snapshot store loads no snapshot",
        ));
    };
    let want = Membership::bootstrap(&spec.voters)
        .map_err(|why| seed_err(ErrorKind::InvalidConfig, why))?;
    if back.bytes != blob.bytes
        || meta.lineage_id != spec.lineage()
        || meta.membership != want
        || !meta.authoritative_membership
    {
        return Err(seed_err(
            ErrorKind::CheckpointCorrupt,
            "seeded snapshot store loads another snapshot than the seed",
        ));
    }
    Ok(SeedReport {
        meta,
        keys: ck.entries.len(),
        bytes: u64::try_from(blob.bytes.len()).unwrap_or(u64::MAX),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use rk_store_api::{INITIAL_REVISION, KvEntry, Revision};

    use super::*;
    use crate::CheckpointMeta;
    use crate::checkpoint::{MemCheckpointStore, encode_checkpoint};

    fn raw(keys: usize) -> Vec<u8> {
        let n = u64::try_from(keys).unwrap();
        let entries: Vec<KvEntry> = (0..n)
            .map(|i| KvEntry {
                key: format!("/registry/k/{i:03}").into(),
                value: vec![b'v'; 40].into(),
                create_rev: Revision(INITIAL_REVISION + 1 + i),
                mod_rev: Revision(INITIAL_REVISION + 1 + i),
                version: 1,
            })
            .collect();
        let meta = CheckpointMeta {
            term: 1,
            applied_index: 1,
            current_rev: Revision(INITIAL_REVISION + n),
            compacted_rev: Revision(INITIAL_REVISION),
        };
        let mut out = Vec::new();
        encode_checkpoint(&meta, &mut entries.iter(), &mut out).unwrap();
        out
    }

    fn spec(sha: u8) -> SeedSpec {
        SeedSpec {
            cluster_id: 0x5eed,
            voters: vec![1, 2, 3],
            archive_sha256: [sha; 32],
        }
    }

    #[test]
    fn seed_round_trips_and_is_identical_across_voters() {
        let raw = raw(5);
        let blob = encode_seed(&spec(1), &raw, 3, SnapshotLimits::UNBOUNDED).unwrap();
        let again = encode_seed(&spec(1), &raw, 3, SnapshotLimits::UNBOUNDED).unwrap();
        assert_eq!(
            blob, again,
            "independently seeded voters hold the same bytes"
        );
        let mut store = MemCheckpointStore::default();
        let rep =
            seed_snapshot_store(&mut store, &spec(1), &blob, SnapshotLimits::UNBOUNDED).unwrap();
        assert_eq!((rep.meta.index, rep.meta.term, rep.keys), (1, 1, 5));
        assert_eq!(rep.meta.lineage_id, spec(1).lineage());
        assert_ne!(spec(1).lineage(), spec(2).lineage());
        // A non-empty store is refused.
        assert_eq!(
            seed_snapshot_store(&mut store, &spec(1), &blob, SnapshotLimits::UNBOUNDED)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidConfig
        );
    }

    #[test]
    fn invalid_seeds_are_refused() {
        let raw = raw(2);
        let tight = SnapshotLimits {
            max_raw: 8,
            max_file: u64::MAX,
        };
        assert!(encode_seed(&spec(1), &raw, 3, tight).is_err());
        assert!(
            encode_seed(
                &spec(1),
                &raw[..raw.len() - 1],
                3,
                SnapshotLimits::UNBOUNDED
            )
            .is_err()
        );
        let none = SeedSpec {
            voters: Vec::new(),
            ..spec(1)
        };
        assert!(encode_seed(&none, &raw, 3, SnapshotLimits::UNBOUNDED).is_err());
        let voter0 = SeedSpec {
            voters: vec![0, 1],
            ..spec(1)
        };
        assert!(encode_seed(&voter0, &raw, 3, SnapshotLimits::UNBOUNDED).is_err());
        let zero = SeedSpec {
            cluster_id: 0,
            ..spec(1)
        };
        assert!(encode_seed(&zero, &raw, 3, SnapshotLimits::UNBOUNDED).is_err());
        // Loading under another cluster ID fails closed.
        let blob = encode_seed(&spec(1), &raw, 3, SnapshotLimits::UNBOUNDED).unwrap();
        let other = SeedSpec {
            cluster_id: 0xbad,
            ..spec(1)
        };
        let mut store = MemCheckpointStore::default();
        assert!(seed_snapshot_store(&mut store, &other, &blob, SnapshotLimits::UNBOUNDED).is_err());
    }
}
