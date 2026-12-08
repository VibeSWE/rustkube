//! `restore --ha-seed` (F-060): one archive (an F-046 HA cold save or a single-node
//! save) → seeded HA replica data dirs.
//!
//! Each target becomes `<data-dir>/ha/{checkpoints,wal}` holding exactly the seed
//! snapshot of [`rk_raft_store::ha::seed`] (authoritative membership of the seeded
//! voters, the [`rk_raft_store::ha::lineage::seeded`] lineage of `(cluster_id, voters,
//! archive SHA-256)`), an empty WAL directory and the CRC-sealed [`SEED_FILE`] record
//! naming that identity — and **no** `rk-cluster.manifest` (the HA server refuses a
//! single-node restored dir). Voters seeded one per host (`--voter-id N --data-dir d`)
//! from the same archive, voter set and cluster ID hold byte-identical snapshots. The
//! voter's mTLS material is not part of the seed: install `raft-tls/` after seeding (or
//! point the server at it with `--raft-tls-dir`).
//!
//! Every step reuses the single-node restore's protocol (the [`super`] module docs): every
//! target's parent is locked before anything is read; the archive is fully verified
//! (and, with [`HaSeedOptions::expect_sha256`], bound to the archive a caller already
//! checked, e.g. for its encryption keys) before any staging directory exists; each
//! target is staged in a private directory of its own parent through the pinned parent
//! fd, `fsync`ed file by file and directory by directory, and renamed into place only
//! after every target was staged. Targets must be absent or empty (no `force`).

use rk_raft_store::checkpoint::{DirCheckpointOptions, DirCheckpointStore};
use rk_raft_store::ha::replica::MAX_RECOVERY_SNAPSHOT_BYTES;
use rk_raft_store::ha::seed::{SeedSpec, encode_seed, seed_snapshot_store};
use rk_raft_store::ha::snapshot::SnapshotLimits;

use super::*;
use crate::error::store_err;
use crate::save::HA_SUBDIR;

/// The seed record, at the data dir's root.
pub const SEED_FILE: &str = "rk-ha-seed";
/// The seed record once the first HA start accepted it (renamed by the server).
pub const SEED_CONSUMED_FILE: &str = "rk-ha-seed.consumed";
const TEMP_CHECKPOINT: &str = "seed.rkck";
const RECORD_MAGIC: &str = "rk-ha-seed v1";

/// The identity one seeded data dir starts with (module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HaSeedRecord {
    /// SHA-256 of the seeded archive.
    pub archive_sha256: [u8; 32],
    /// HA cluster ID (from the server's `--cluster-id` token).
    pub cluster_id: u64,
    /// The seeded voter set, ascending.
    pub voters: Vec<u64>,
    /// The voter this data dir belongs to.
    pub voter: u64,
    /// The seeded lineage.
    pub lineage: u64,
    /// The archive's head revision.
    pub head_rev: u64,
}

impl HaSeedRecord {
    /// Line-oriented text sealed by a trailing CRC32C line.
    #[must_use]
    pub fn encode(&self) -> String {
        let voters: Vec<String> = self.voters.iter().map(u64::to_string).collect();
        let body = format!(
            "{RECORD_MAGIC}\narchive_sha256={}\ncluster_id={:016x}\nvoters={}\nvoter={}\nlineage={:016x}\nhead_rev={}\n",
            hex(&self.archive_sha256),
            self.cluster_id,
            voters.join(","),
            self.voter,
            self.lineage,
            self.head_rev,
        );
        let crc = rk_wal::crc32c(body.as_bytes());
        format!("{body}crc32c={crc:08x}\n")
    }

    /// Parses and verifies [`Self::encode`]'s output.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Corrupt`] for a damaged or foreign record.
    pub fn decode(text: &str) -> Result<Self> {
        let bad = |what: &str| err(ErrorKind::Corrupt, format!("HA seed record: {what}"));
        let (body, crc_line) = text
            .trim_end_matches('\n')
            .rsplit_once('\n')
            .ok_or_else(|| bad("truncated"))?;
        let body = format!("{body}\n");
        let crc = crc_line
            .strip_prefix("crc32c=")
            .and_then(|c| u32::from_str_radix(c, 16).ok())
            .ok_or_else(|| bad("no CRC"))?;
        if crc != rk_wal::crc32c(body.as_bytes()) {
            return Err(bad("CRC mismatch"));
        }
        let mut lines = body.lines();
        if lines.next() != Some(RECORD_MAGIC) {
            return Err(bad("unknown version"));
        }
        let mut field = |name: &str| {
            lines
                .next()
                .and_then(|l| l.strip_prefix(name))
                .and_then(|l| l.strip_prefix('='))
                .map(str::to_owned)
                .ok_or_else(|| bad(name))
        };
        let sha = field("archive_sha256")?;
        let cluster_id =
            u64::from_str_radix(&field("cluster_id")?, 16).map_err(|_e| bad("cluster_id"))?;
        let voters = field("voters")?
            .split(',')
            .map(str::parse)
            .collect::<core::result::Result<Vec<u64>, _>>()
            .map_err(|_e| bad("voters"))?;
        let voter = field("voter")?.parse().map_err(|_e| bad("voter"))?;
        let lineage = u64::from_str_radix(&field("lineage")?, 16).map_err(|_e| bad("lineage"))?;
        let head_rev = field("head_rev")?.parse().map_err(|_e| bad("head_rev"))?;
        let mut archive_sha256 = [0u8; 32];
        if sha.len() != 64 {
            return Err(bad("archive_sha256"));
        }
        for (o, pair) in archive_sha256
            .iter_mut()
            .zip(sha.as_bytes().chunks_exact(2))
        {
            let s = core::str::from_utf8(pair).map_err(|_e| bad("archive_sha256"))?;
            *o = u8::from_str_radix(s, 16).map_err(|_e| bad("archive_sha256"))?;
        }
        Ok(HaSeedRecord {
            archive_sha256,
            cluster_id,
            voters,
            voter,
            lineage,
            head_rev,
        })
    }
}

/// One data dir to seed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HaSeedTarget {
    /// Its voter (a member of [`HaSeedOptions::voters`]).
    pub voter: u64,
    /// The data dir (absent or empty).
    pub data_dir: PathBuf,
}

/// `--ha-seed` knobs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HaSeedOptions {
    /// HA cluster ID (the server's `HaVoterConfig::cluster_id()` of `--cluster-id`).
    pub cluster_id: u64,
    /// The full voter set (`--initial-cluster` ids).
    pub voters: Vec<u64>,
    /// Largest checkpoint (decompressed snapshot) to produce.
    pub max_checkpoint_bytes: u64,
    /// Permit a volatile filesystem (tests only).
    pub allow_volatile: bool,
    /// Refuse unless the archive's SHA-256 is this one (the archive a caller checked).
    pub expect_sha256: Option<[u8; 32]>,
}

/// What [`seed_ha`] produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HaSeedReport {
    /// The archive's verified header.
    pub header: SnapshotHeader,
    /// The archive's SHA-256.
    pub sha256: [u8; 32],
    /// The seeded lineage.
    pub lineage: u64,
    /// The data dirs seeded.
    pub seeded: Vec<HaSeedTarget>,
    /// Size of the (identical) seed snapshot in each data dir.
    pub snapshot_bytes: u64,
}

#[cold]
#[inline(never)]
fn invalid(what: String) -> crate::Error {
    err(ErrorKind::InvalidArgument, what)
}

/// Seeds `targets` from `snapshot` (module docs). Nothing is created before every
/// refusal (targets, locks, archive verification, [`HaSeedOptions::expect_sha256`])
/// passed; on a failure staged dirs are removed and already renamed targets named.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for a bad voter set or target;
/// [`ErrorKind::Refused`] for a locked parent or an archive other than the expected one;
/// the archive's own verification errors; [`ErrorKind::Io`] / [`ErrorKind::Store`].
pub fn seed_ha(
    snapshot: &Path,
    targets: &[HaSeedTarget],
    opts: &HaSeedOptions,
) -> Result<HaSeedReport> {
    let mut voters = opts.voters.clone();
    voters.sort_unstable();
    voters.dedup();
    if voters.len() != opts.voters.len() || voters.is_empty() || voters.contains(&0) {
        return Err(invalid(format!("invalid HA voter set {:?}", opts.voters)));
    }
    if opts.cluster_id == 0 {
        return Err(invalid("HA cluster ID is 0".to_owned()));
    }
    let named: Vec<Voter> = voters
        .iter()
        .map(|id| Voter {
            name: id.to_string(),
            peer_url: format!("ha-seed://{id}"),
        })
        .collect();
    let rtargets: Vec<RestoreTarget> = targets
        .iter()
        .map(|t| RestoreTarget {
            node: t.voter.to_string(),
            data_dir: t.data_dir.clone(),
        })
        .collect();
    let ropts = RestoreOptions {
        max_checkpoint_bytes: opts.max_checkpoint_bytes,
        ..RestoreOptions::default()
    };
    let mut held = preflight(&named, &rtargets, false, None)?;
    let mut staged: Vec<Staged> = Vec::with_capacity(targets.len());
    let res = match stage_seeds(
        snapshot,
        &rtargets,
        &voters,
        opts,
        &ropts,
        &held,
        &mut staged,
    ) {
        Ok(done) => swap_seeds(done, targets, &staged, &mut held),
        Err(e) => {
            cleanup(&staged, &held);
            Err(e)
        }
    };
    match (res, held.release()) {
        (res, Ok(())) => res,
        (Ok(_), Err(e)) => Err(err(e.kind(), format!("every target was seeded, but {e}"))),
        (Err(e), Err(r)) => Err(err(e.kind(), format!("{e}; additionally: {r}"))),
    }
}

struct SeedsStaged {
    header: SnapshotHeader,
    sha256: [u8; 32],
    lineage: u64,
    snapshot_bytes: u64,
}

/// Creates target `i`'s private staging dir through its pinned parent fd.
fn seed_staging(
    held: &Held,
    i: usize,
    t: &RestoreTarget,
    staged: &mut Vec<Staged>,
) -> Result<(OwnedFd, PathBuf)> {
    let p = held.parent(i)?;
    let staging_name = format!(
        ".{}.rk-ha-seed-{}",
        leaf_name(&t.data_dir)?,
        unique_suffix()
    );
    let staging = parent_of(&t.data_dir).join(&staging_name);
    let sfd = mkdir_at(p.fd.as_fd(), &staging_name, &staging)?;
    staged.push(Staged {
        index: i,
        staging_name,
        target: t.clone(),
    });
    Ok((sfd, staging))
}

/// Streams the archive's checkpoint into a private temp file of the first staging dir,
/// verifies it, and returns its bytes (bounded by `max_checkpoint_bytes`).
fn staged_checkpoint(
    snapshot: &Path,
    sfd: BorrowedFd<'_>,
    staging: &Path,
    ropts: &RestoreOptions,
    verified: &VerifiedArchive,
) -> Result<(Streamed, Vec<u8>)> {
    let path = staging.join(TEMP_CHECKPOINT);
    let file = create_file_at(sfd, TEMP_CHECKPOINT, &path)?;
    let streamed = stream_checkpoint(snapshot, file, &path, ropts, verified)?;
    let reopen = || open_file_at(sfd, TEMP_CHECKPOINT).map_err(|e| io_err("open", &path, e.into()));
    let max = ropts.max_checkpoint_bytes;
    let (len, sha) = verify_staged_checkpoint(
        reopen()?,
        &path,
        &streamed.meta,
        streamed.header.key_count,
        max,
    )?;
    if len != streamed.checkpoint_bytes || sha != streamed.checkpoint_sha256 {
        return Err(self_check(
            "length or SHA-256 differs from what was written",
        ));
    }
    let cap = usize::try_from(len).map_err(|_e| too_large("checkpoint", max))?;
    let mut raw = Vec::with_capacity(cap);
    reopen()?
        .take(len)
        .read_to_end(&mut raw)
        .map_err(|e| io_err("read staged checkpoint", &path, e))?;
    if raw.len() != cap {
        return Err(self_check("staged checkpoint changed while reading it"));
    }
    rustix::fs::unlinkat(sfd, TEMP_CHECKPOINT, rustix::fs::AtFlags::empty())
        .map_err(|e| io_err("remove", &path, e.into()))?;
    Ok((streamed, raw))
}

fn stage_seeds(
    snapshot: &Path,
    targets: &[RestoreTarget],
    voters: &[u64],
    opts: &HaSeedOptions,
    ropts: &RestoreOptions,
    held: &Held,
    staged: &mut Vec<Staged>,
) -> Result<SeedsStaged> {
    let first = targets
        .first()
        .ok_or_else(|| invalid("no restore target".to_owned()))?;
    let verified = verify_for_restore(snapshot, ropts)?;
    if opts
        .expect_sha256
        .is_some_and(|want| want != verified.sha256)
    {
        return Err(err(
            ErrorKind::Refused,
            "the archive differs from the one checked before seeding",
        ));
    }
    let (first_fd, first_staging) = seed_staging(held, 0, first, staged)?;
    let (streamed, raw) =
        staged_checkpoint(snapshot, first_fd.as_fd(), &first_staging, ropts, &verified)?;
    let spec = SeedSpec {
        cluster_id: opts.cluster_id,
        voters: voters.to_vec(),
        archive_sha256: streamed.sha256,
    };
    let limits = SnapshotLimits {
        max_raw: ropts.max_checkpoint_bytes,
        // What an HA voter opens from its own checkpoint dir at startup.
        max_file: MAX_RECOVERY_SNAPSHOT_BYTES,
    };
    let blob =
        encode_seed(&spec, &raw, 3, limits).map_err(|e| store_err("encode seed snapshot", &e))?;
    drop(raw);
    let mut first_fd = Some((first_fd, first_staging));
    for (i, t) in targets.iter().enumerate() {
        let (sfd, staging) = match first_fd.take() {
            Some(f) => f,
            None => seed_staging(held, i, t, staged)?,
        };
        let voter: u64 = t
            .node
            .parse()
            .map_err(|_e| invalid(format!("voter `{}`", t.node)))?;
        let ha_path = staging.join(HA_SUBDIR);
        let ha = mkdir_at(sfd.as_fd(), HA_SUBDIR, &ha_path)?;
        let ck_path = ha_path.join(CHECKPOINT_DIR_NAME);
        let ck = mkdir_at(ha.as_fd(), CHECKPOINT_DIR_NAME, &ck_path)?;
        let wal_path = ha_path.join(WAL_DIR_NAME);
        let wal = mkdir_at(ha.as_fd(), WAL_DIR_NAME, &wal_path)?;
        let mut store = DirCheckpointStore::open_with(
            &ck_path,
            DirCheckpointOptions {
                allow_volatile: opts.allow_volatile,
            },
        )
        .map_err(|e| store_err("open seed snapshot store", &e))?;
        seed_snapshot_store(&mut store, &spec, &blob, limits)
            .map_err(|e| store_err("seed snapshot store", &e))?;
        let record = HaSeedRecord {
            archive_sha256: streamed.sha256,
            cluster_id: opts.cluster_id,
            voters: voters.to_vec(),
            voter,
            lineage: spec.lineage(),
            head_rev: streamed.header.head_rev.get(),
        };
        write_new_file_at(
            sfd.as_fd(),
            SEED_FILE,
            &staging.join(SEED_FILE),
            record.encode().as_bytes(),
        )?;
        sync_fd(ck.as_fd(), &ck_path)?;
        sync_fd(wal.as_fd(), &wal_path)?;
        sync_fd(ha.as_fd(), &ha_path)?;
        sync_fd(sfd.as_fd(), &staging)?;
        sync_fd(held.parent(i)?.fd.as_fd(), &parent_of(&t.data_dir))?;
    }
    Ok(SeedsStaged {
        header: streamed.header,
        sha256: streamed.sha256,
        lineage: spec.lineage(),
        snapshot_bytes: u64::try_from(blob.bytes.len()).unwrap_or(u64::MAX),
    })
}

fn swap_seeds(
    done: SeedsStaged,
    targets: &[HaSeedTarget],
    staged: &[Staged],
    held: &mut Held,
) -> Result<HaSeedReport> {
    let mut seeded = Vec::with_capacity(staged.len());
    for (i, s) in staged.iter().enumerate() {
        let target = targets.get(s.index).cloned();
        match swap(s, false, held) {
            Ok(_) => seeded.extend(target),
            Err(fail) => {
                let (e, from) = match fail {
                    SwapFail::Untouched(e) => (e, i),
                    SwapFail::Restored(e) => {
                        seeded.extend(target);
                        (e, i + 1)
                    }
                };
                cleanup(staged.get(from..).unwrap_or_default(), held);
                let names: Vec<String> = seeded
                    .iter()
                    .map(|t| t.data_dir.display().to_string())
                    .collect();
                return Err(err(
                    e.kind(),
                    format!("{e} (already seeded: [{}])", names.join(", ")),
                ));
            }
        }
    }
    Ok(HaSeedReport {
        header: done.header,
        sha256: done.sha256,
        lineage: done.lineage,
        seeded,
        snapshot_bytes: done.snapshot_bytes,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn seed_record_round_trips_and_detects_damage() {
        let r = HaSeedRecord {
            archive_sha256: [0xab; 32],
            cluster_id: 0x0123_4567_89ab_cdef,
            voters: vec![1, 2, 3],
            voter: 2,
            lineage: 0x7fff_0000_0000_0001,
            head_rev: 42,
        };
        let text = r.encode();
        assert_eq!(HaSeedRecord::decode(&text).unwrap(), r);
        let damaged = text.replace("voter=2", "voter=3");
        assert_eq!(
            HaSeedRecord::decode(&damaged).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
        assert!(HaSeedRecord::decode("rk-ha-seed v2\ncrc32c=0\n").is_err());
    }
}
