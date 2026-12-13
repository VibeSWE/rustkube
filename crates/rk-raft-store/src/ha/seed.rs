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

use std::fs::File;
use std::io::{self, BufWriter, Seek as _, SeekFrom, Write as _};

use rk_wal::crc32c_append;

use crate::checkpoint::{CheckpointMeta, CheckpointStore, scan_checkpoint_reader};
use crate::error::{ErrorKind, Result, codec_err, err, io_err};
use crate::ha::conf::{Membership, NodeId};
use crate::ha::lineage;
use crate::ha::snapshot::{
    HaSnapMeta, SnapshotBlob, SnapshotLimits, encode_rkhs_header_placeholder, finalize_rkhs_header,
    scan_rkhs_reader,
};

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

fn validated_seed_meta(spec: &SeedSpec, index: u64, term: u64) -> Result<HaSnapMeta> {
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
    if index == 0 || term == 0 {
        return Err(seed_err(
            ErrorKind::CheckpointCorrupt,
            "seed checkpoint has no (index, term)",
        ));
    }
    Ok(HaSnapMeta {
        cluster_id: spec.cluster_id,
        index,
        term,
        wal_floor: 0,
        membership,
        requires_reset: false,
        min_replay_lsn: 0,
        authoritative_membership: true,
        lineage_id: spec.lineage(),
    })
}

struct SeedCrcWriter<W> {
    out: W,
    crc: u32,
    written: u64,
    max_payload: u64,
    overflow: bool,
}

impl<W: io::Write> io::Write for SeedCrcWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        if self.written.saturating_add(len) > self.max_payload {
            self.overflow = true;
            return Err(crate::checkpoint::too_large());
        }
        self.out.write_all(buf)?;
        self.crc = crc32c_append(self.crc, buf);
        self.written = self.written.saturating_add(len);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Wraps the raw checkpoint `raw` (the codec [`crate::checkpoint::decode_checkpoint`]
/// verifies) into the seed snapshot of `spec` (module docs), compressing at zstd `level`
/// and refusing, before compressing, a checkpoint over `limits`.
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
    let raw_len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
    if raw_len > limits.max_raw {
        return Err(seed_err(
            ErrorKind::InvalidConfig,
            "seed checkpoint exceeds max_snapshot_raw_bytes",
        ));
    }
    let scanned = scan_checkpoint_reader(
        &mut io::Cursor::new(raw),
        raw_len,
        false,
        |_, _, _, _, _| Ok(()),
    )
    .map_err(|e| io_err("verify seed checkpoint", e))?
    .map_err(|e| codec_err(ErrorKind::CheckpointCorrupt, "verify seed checkpoint", e))?;
    let meta = validated_seed_meta(spec, scanned.meta.applied_index, scanned.meta.term)?;
    let mut out = Vec::with_capacity(128);
    let offsets = encode_rkhs_header_placeholder(&meta, &mut out);
    let header_len = u64::try_from(out.len()).unwrap_or(u64::MAX);
    if header_len > limits.max_file {
        return Err(seed_err(
            ErrorKind::InvalidConfig,
            "seed snapshot exceeds max_snapshot_file_bytes",
        ));
    }
    let max_payload = limits.max_file.saturating_sub(header_len);
    let (z_written, z_crc) = {
        let z_writer = SeedCrcWriter {
            out: &mut out,
            crc: 0,
            written: 0,
            max_payload,
            overflow: false,
        };
        let mut enc = zstd::stream::write::Encoder::new(z_writer, level)
            .map_err(|e| io_err("zstd compress seed", e))?;
        if let Err(e) = enc.write_all(raw) {
            if enc.get_ref().overflow {
                return Err(seed_err(
                    ErrorKind::InvalidConfig,
                    "seed snapshot exceeds max_snapshot_file_bytes",
                ));
            }
            return Err(io_err("zstd compress seed", e));
        }
        let z_writer = match enc.finish() {
            Ok(w) => w,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                return Err(seed_err(
                    ErrorKind::InvalidConfig,
                    "seed snapshot exceeds max_snapshot_file_bytes",
                ));
            }
            Err(e) => return Err(io_err("zstd compress seed", e)),
        };
        (z_writer.written, z_writer.crc)
    };
    finalize_rkhs_header(&mut out, offsets, raw_len, z_written, z_crc);
    Ok(SnapshotBlob {
        index: meta.index,
        term: meta.term,
        crc: rk_wal::crc32c(&out),
        bytes: out.into(),
    })
}

/// Streams a verified `RKCK` checkpoint from `raw_reader` directly into a seekable
/// `RKHS` seed file `out_file` (256 KiB buffers, zero full-dataset RAM allocation).
///
/// The caller must already have verified the checkpoint stream and pass its verified
/// `(ck_meta, raw_len)`; this function compresses `raw_len` bytes, checks exact length
/// and `limits`, writes the finalized `RKHS` header at offset 0 and returns
/// `(HaSnapMeta, total_file_bytes)`.
pub fn encode_seed_file(
    spec: &SeedSpec,
    ck_meta: &CheckpointMeta,
    raw_len: u64,
    raw_reader: &mut dyn io::Read,
    out_file: &mut File,
    level: i32,
    limits: SnapshotLimits,
) -> Result<(HaSnapMeta, u64)> {
    if raw_len > limits.max_raw {
        return Err(seed_err(
            ErrorKind::InvalidConfig,
            "seed checkpoint exceeds max_snapshot_raw_bytes",
        ));
    }
    let meta = validated_seed_meta(spec, ck_meta.applied_index, ck_meta.term)?;
    let mut hdr = Vec::with_capacity(128);
    let offsets = encode_rkhs_header_placeholder(&meta, &mut hdr);
    let header_len = u64::try_from(hdr.len()).unwrap_or(u64::MAX);
    if header_len > limits.max_file {
        return Err(seed_err(
            ErrorKind::InvalidConfig,
            "seed snapshot exceeds max_snapshot_file_bytes",
        ));
    }
    out_file
        .write_all(&hdr)
        .map_err(|e| io_err("write seed snapshot header", e))?;
    let max_payload = limits.max_file.saturating_sub(header_len);
    let z_writer = SeedCrcWriter {
        out: BufWriter::with_capacity(
            256 * 1024,
            out_file
                .try_clone()
                .map_err(|e| io_err("clone seed file", e))?,
        ),
        crc: 0,
        written: 0,
        max_payload,
        overflow: false,
    };
    let mut enc = zstd::stream::write::Encoder::new(z_writer, level)
        .map_err(|e| io_err("zstd compress seed", e))?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut copied = 0u64;
    loop {
        let n = match raw_reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_err("read staged seed checkpoint", e)),
        };
        copied = copied.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if copied > raw_len {
            return Err(seed_err(
                ErrorKind::CheckpointCorrupt,
                "staged seed checkpoint grew while compressing",
            ));
        }
        if let Err(e) = enc.write_all(buf.get(..n).unwrap_or_default()) {
            if enc.get_ref().overflow {
                return Err(seed_err(
                    ErrorKind::InvalidConfig,
                    "seed snapshot exceeds max_snapshot_file_bytes",
                ));
            }
            return Err(io_err("zstd compress seed", e));
        }
    }
    if copied != raw_len {
        return Err(seed_err(
            ErrorKind::CheckpointCorrupt,
            "staged seed checkpoint truncated while compressing",
        ));
    }
    let mut z_writer = match enc.finish() {
        Ok(w) => w,
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            return Err(seed_err(
                ErrorKind::InvalidConfig,
                "seed snapshot exceeds max_snapshot_file_bytes",
            ));
        }
        Err(e) => return Err(io_err("zstd compress seed", e)),
    };
    z_writer
        .out
        .flush()
        .map_err(|e| io_err("flush seed snapshot", e))?;
    let total_bytes = header_len.saturating_add(z_writer.written);
    finalize_rkhs_header(&mut hdr, offsets, raw_len, z_writer.written, z_writer.crc);
    out_file
        .seek(SeekFrom::Start(0))
        .map_err(|e| io_err("seek seed snapshot header", e))?;
    out_file
        .write_all(&hdr)
        .map_err(|e| io_err("finalize seed snapshot header", e))?;
    out_file
        .sync_all()
        .map_err(|e| io_err("sync seed snapshot", e))?;
    Ok((meta, total_bytes))
}

/// Stream-verifies an `RKHS` seed snapshot from `reader` against `spec` and `limits`
/// without decoding `Vec<KvEntry>` into memory.
pub fn verify_seed_reader(
    spec: &SeedSpec,
    reader: &mut dyn io::Read,
    limits: SnapshotLimits,
) -> Result<SeedReport> {
    let want = Membership::bootstrap(&spec.voters)
        .map_err(|why| seed_err(ErrorKind::InvalidConfig, why))?;
    let (meta, scanned, total_bytes) = scan_rkhs_reader(
        reader,
        limits.max_file,
        limits.max_raw,
        false,
        |_, _, _, _, _| Ok(()),
    )
    .map_err(|e| io_err("read seed snapshot", e))?
    .map_err(|e| codec_err(ErrorKind::CheckpointCorrupt, "verify seed snapshot", e))?;
    if meta.cluster_id != spec.cluster_id
        || meta.lineage_id != spec.lineage()
        || meta.membership != want
        || !meta.authoritative_membership
    {
        return Err(seed_err(
            ErrorKind::CheckpointCorrupt,
            "seeded snapshot store loads another snapshot than the seed",
        ));
    }
    let keys = usize::try_from(scanned.entry_count).unwrap_or(usize::MAX);
    Ok(SeedReport {
        meta,
        keys,
        bytes: total_bytes,
    })
}

/// Reader adapter that verifies a stream matches `expected` byte-for-byte while passing
/// the bytes through to a downstream streaming verifier.
struct ExactMatchReader<'a, R> {
    inner: R,
    expected: &'a [u8],
    pos: usize,
    mismatch: bool,
}

impl<R: io::Read> io::Read for ExactMatchReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let got = buf.get(..n).unwrap_or_default();
        let end = self.pos.saturating_add(n);
        if self.expected.get(self.pos..end) != Some(got) {
            self.mismatch = true;
        }
        self.pos = end;
        Ok(n)
    }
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
    let (reader, _) = dst
        .open_read(blob.index, limits.max_file)
        .map_err(|e| io_err("read back seed snapshot", e))?;
    let mut matcher = ExactMatchReader {
        inner: reader,
        expected: &blob.bytes,
        pos: 0,
        mismatch: false,
    };
    let rep = verify_seed_reader(spec, &mut matcher, limits)?;
    if matcher.mismatch || matcher.pos != blob.bytes.len() || rep.meta.index != blob.index {
        return Err(seed_err(
            ErrorKind::CheckpointCorrupt,
            "seeded snapshot store loads another snapshot than the seed",
        ));
    }
    Ok(rep)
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
