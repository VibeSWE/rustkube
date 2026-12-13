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

use rk_raft_store::checkpoint::{CheckpointStore, DirCheckpointOptions, DirCheckpointStore};
use rk_raft_store::ha::replica::MAX_RECOVERY_SNAPSHOT_BYTES;
use rk_raft_store::ha::seed::{SeedSpec, encode_seed_file, verify_seed_reader};
use rk_raft_store::ha::snapshot::SnapshotLimits;

use super::*;
use crate::error::store_err;
use crate::save::HA_SUBDIR;

/// The seed record, at the data dir's root.
pub const SEED_FILE: &str = "rk-ha-seed";
/// The seed record once the first HA start accepted it (renamed by the server).
pub const SEED_CONSUMED_FILE: &str = "rk-ha-seed.consumed";
const TEMP_CHECKPOINT: &str = "seed.rkck";
const TEMP_SEED_SNAPSHOT: &str = "seed.rkhs";
/// F-098: v2 binds the seeded checkpoint ([`HaSeedRecord::checkpoint`]).
const RECORD_MAGIC: &str = "rk-ha-seed v2";
/// F-060 (rc2) records: no checkpoint binding. Still decoded (a consumed one fences
/// restarts by its lineage and head), never accepted as a pending seed.
const RECORD_MAGIC_V1: &str = "rk-ha-seed v1";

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
    /// F-098: the seeded checkpoint as `(index, SHA-256 of its file bytes)` under
    /// `ha/checkpoints/`; `None` for a v1 record, which binds none.
    pub checkpoint: Option<(u64, [u8; 32])>,
}

impl HaSeedRecord {
    /// Line-oriented text sealed by a trailing CRC32C line.
    #[must_use]
    pub fn encode(&self) -> String {
        let voters: Vec<String> = self.voters.iter().map(u64::to_string).collect();
        let magic = if self.checkpoint.is_some() {
            RECORD_MAGIC
        } else {
            RECORD_MAGIC_V1
        };
        let mut body = format!(
            "{magic}\narchive_sha256={}\ncluster_id={:016x}\nvoters={}\nvoter={}\nlineage={:016x}\nhead_rev={}\n",
            hex(&self.archive_sha256),
            self.cluster_id,
            voters.join(","),
            self.voter,
            self.lineage,
            self.head_rev,
        );
        if let Some((index, sha)) = &self.checkpoint {
            body.push_str("checkpoint_index=");
            body.push_str(&index.to_string());
            body.push_str("\ncheckpoint_sha256=");
            body.push_str(&hex(sha));
            body.push('\n');
        }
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
        let v2 = match lines.next() {
            Some(RECORD_MAGIC) => true,
            Some(RECORD_MAGIC_V1) => false,
            _ => return Err(bad("unknown version")),
        };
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
        let archive_sha256 = parse_sha256(&sha).ok_or_else(|| bad("archive_sha256"))?;
        let checkpoint = if v2 {
            let index = field("checkpoint_index")?
                .parse()
                .map_err(|_e| bad("checkpoint_index"))?;
            let sha = parse_sha256(&field("checkpoint_sha256")?)
                .ok_or_else(|| bad("checkpoint_sha256"))?;
            Some((index, sha))
        } else {
            None
        };
        if lines.next().is_some() {
            return Err(bad("trailing fields"));
        }
        Ok(HaSeedRecord {
            archive_sha256,
            cluster_id,
            voters,
            voter,
            lineage,
            head_rev,
            checkpoint,
        })
    }

    /// F-098: checks that `data_dir`'s `ha/checkpoints/` holds exactly the checkpoint
    /// this (pending) record was sealed with: that one `.chk` file, a regular file whose
    /// bytes hash to [`Self::checkpoint`]. An incomplete copy (no or a truncated
    /// checkpoint) or a foreign one (another archive's seed, an extra newer checkpoint)
    /// would otherwise open as an empty or different history. Reads only.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Refused`] naming the mismatch (a v1 record binds no checkpoint);
    /// [`ErrorKind::Io`] when the directory cannot be read.
    pub fn verify_seeded_media(&self, data_dir: &Path) -> Result<()> {
        let refuse = |why: String| err(ErrorKind::Refused, why);
        let Some((index, want)) = self.checkpoint else {
            return Err(refuse(format!(
                "its {SEED_FILE} record was written by an older release and binds no \
                 checkpoint; re-seed it with this release"
            )));
        };
        let dir = data_dir.join(HA_SUBDIR).join(CHECKPOINT_DIR_NAME);
        if !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            return Err(refuse(format!("{} is missing", dir.display())));
        }
        let mut found = false;
        for entry in fs::read_dir(&dir).map_err(|e| io_err("read", &dir, e))? {
            let entry = entry.map_err(|e| io_err("read", &dir, e))?;
            let name = entry.file_name();
            match name.to_str().and_then(parse_checkpoint_file_name) {
                Some((i, false)) if i == index => found = true,
                Some((_, false)) => {
                    return Err(refuse(format!(
                        "{} holds checkpoint {} that is not the seeded one",
                        dir.display(),
                        name.to_string_lossy()
                    )));
                }
                _ => {}
            }
        }
        let name = checkpoint_file_name(index, false);
        let path = dir.join(&name);
        if !found || !fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
            return Err(refuse(format!(
                "the seeded checkpoint {} is missing",
                path.display()
            )));
        }
        let mut file = fs::File::open(&path).map_err(|e| io_err("open", &path, e))?;
        let mut ctx = digest::Context::new(&digest::SHA256);
        let mut buf = vec![0u8; 1 << 20];
        let mut total = 0u64;
        loop {
            let n = file.read(&mut buf).map_err(|e| io_err("read", &path, e))?;
            let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
                break;
            };
            total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            if total > MAX_RECOVERY_SNAPSHOT_BYTES {
                return Err(refuse(format!("{} is too large", path.display())));
            }
            ctx.update(chunk);
        }
        if ctx.finish().as_ref() != want.as_slice() {
            return Err(refuse(format!(
                "the seeded checkpoint {} does not match its {SEED_FILE} record (an \
                 incomplete or foreign copy)",
                path.display()
            )));
        }
        Ok(())
    }
}

fn parse_sha256(text: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    if text.len() != 64 {
        return None;
    }
    for (o, pair) in out.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *o = u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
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

struct Sha256Reader<R> {
    inner: R,
    ctx: digest::Context,
    read: u64,
}

impl<R: Read> Read for Sha256Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.ctx.update(buf.get(..n).unwrap_or_default());
        self.read = self
            .read
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }
}

/// Streams the archive's checkpoint into a private temp file `seed.rkck`, stream-verifies
/// it, stream-compresses it into `seed.rkhs` (removing `seed.rkck`), and stream-verifies
/// `seed.rkhs` while computing its SHA-256 (zero full-dataset RAM allocation).
fn stage_seed_snapshot(
    snapshot: &Path,
    sfd: BorrowedFd<'_>,
    staging: &Path,
    ropts: &RestoreOptions,
    verified: &VerifiedArchive,
    spec: &SeedSpec,
    limits: SnapshotLimits,
) -> Result<(Streamed, u64, u64, [u8; 32])> {
    let ck_path = staging.join(TEMP_CHECKPOINT);
    let file = create_file_at(sfd, TEMP_CHECKPOINT, &ck_path)?;
    let streamed = stream_checkpoint(snapshot, file, &ck_path, ropts, verified)?;
    let reopen_ck =
        || open_file_at(sfd, TEMP_CHECKPOINT).map_err(|e| io_err("open", &ck_path, e.into()));
    let max = ropts.max_checkpoint_bytes;
    let (len, sha) = verify_staged_checkpoint(
        reopen_ck()?,
        &ck_path,
        &streamed.meta,
        streamed.header.key_count,
        max,
    )?;
    if len != streamed.checkpoint_bytes || sha != streamed.checkpoint_sha256 {
        return Err(self_check(
            "length or SHA-256 differs from what was written",
        ));
    }
    let rkhs_path = staging.join(TEMP_SEED_SNAPSHOT);
    let mut rkhs_file = create_file_at(sfd, TEMP_SEED_SNAPSHOT, &rkhs_path)?;
    let mut raw_reader = BufReader::with_capacity(256 * 1024, reopen_ck()?);
    let (meta, snap_bytes) = encode_seed_file(
        spec,
        &streamed.meta,
        len,
        &mut raw_reader,
        &mut rkhs_file,
        3,
        limits,
    )
    .map_err(|e| store_err("encode seed snapshot", &e))?;
    drop(raw_reader);
    drop(rkhs_file);
    rustix::fs::unlinkat(sfd, TEMP_CHECKPOINT, rustix::fs::AtFlags::empty())
        .map_err(|e| io_err("remove", &ck_path, e.into()))?;
    // Stream-verify the staged RKHS envelope and compute its F-098 SHA-256 in one pass.
    let verify_file =
        open_file_at(sfd, TEMP_SEED_SNAPSHOT).map_err(|e| io_err("open", &rkhs_path, e.into()))?;
    let mut sha_reader = Sha256Reader {
        inner: BufReader::with_capacity(256 * 1024, verify_file),
        ctx: digest::Context::new(&digest::SHA256),
        read: 0,
    };
    let rep = verify_seed_reader(spec, &mut sha_reader, limits)
        .map_err(|e| store_err("verify staged seed snapshot", &e))?;
    if rep.meta.index != meta.index || rep.bytes != snap_bytes || sha_reader.read != snap_bytes {
        return Err(self_check(
            "staged seed snapshot changed while verifying it",
        ));
    }
    let mut snap_sha = [0u8; 32];
    snap_sha.copy_from_slice(sha_reader.ctx.finish().as_ref());
    Ok((streamed, meta.index, snap_bytes, snap_sha))
}

struct StagedSeed<'a> {
    src_dir: BorrowedFd<'a>,
    src_path: &'a Path,
    index: u64,
    expected_bytes: u64,
    expected_sha: &'a [u8; 32],
}

/// Publishes the staged `seed.rkhs` file into an empty `DirCheckpointStore` by streaming
/// in 256 KiB chunks and verifies the published file back by streaming SHA-256 + RKHS
/// verification.
fn publish_staged_seed(
    store: &mut DirCheckpointStore,
    staged: &StagedSeed<'_>,
    spec: &SeedSpec,
    limits: SnapshotLimits,
) -> Result<()> {
    let StagedSeed {
        src_dir,
        src_path,
        index,
        expected_bytes,
        expected_sha,
    } = *staged;
    let occupied = store
        .list()
        .map_err(|e| io_err("list seed target", store.dir(), e))?;
    let marks = store
        .read_mark_slots()
        .map_err(|e| io_err("read seed target mark file", store.dir(), e))?;
    if !occupied.is_empty() || marks.is_some() {
        return Err(err(
            ErrorKind::Refused,
            "seed target snapshot store is not empty",
        ));
    }
    let mut copy_sha = [0u8; 32];
    let written = store
        .publish_stream(index, &mut |w| {
            let src = open_file_at(src_dir, TEMP_SEED_SNAPSHOT).map_err(io::Error::from)?;
            let mut reader = BufReader::with_capacity(256 * 1024, src);
            let mut ctx = digest::Context::new(&digest::SHA256);
            let mut buf = vec![0u8; 256 * 1024];
            let mut total = 0u64;
            loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                };
                let chunk = buf.get(..n).unwrap_or_default();
                ctx.update(chunk);
                w.write_all(chunk)?;
                total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            }
            copy_sha.copy_from_slice(ctx.finish().as_ref());
            Ok(total)
        })
        .map_err(|e| io_err("publish seed snapshot", src_path, e))?;
    if written != expected_bytes || &copy_sha != expected_sha {
        return Err(self_check("staged seed snapshot changed while copying it"));
    }
    store
        .sync()
        .map_err(|e| io_err("sync seed snapshot store", store.dir(), e))?;
    let (reader, _) = store
        .open_read(index, limits.max_file)
        .map_err(|e| io_err("read back seed snapshot", store.dir(), e))?;
    let mut back_reader = Sha256Reader {
        inner: reader,
        ctx: digest::Context::new(&digest::SHA256),
        read: 0,
    };
    let rep = verify_seed_reader(spec, &mut back_reader, limits)
        .map_err(|e| store_err("verify published seed snapshot", &e))?;
    if rep.meta.index != index
        || rep.bytes != expected_bytes
        || back_reader.read != expected_bytes
        || back_reader.ctx.finish().as_ref() != expected_sha.as_slice()
    {
        return Err(self_check(
            "published seed snapshot differs from staged seed",
        ));
    }
    Ok(())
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
    let spec = SeedSpec {
        cluster_id: opts.cluster_id,
        voters: voters.to_vec(),
        archive_sha256: verified.sha256,
    };
    let limits = SnapshotLimits {
        max_raw: ropts.max_checkpoint_bytes,
        // What an HA voter opens from its own checkpoint dir at startup.
        max_file: MAX_RECOVERY_SNAPSHOT_BYTES,
    };
    let (streamed, snap_index, snap_bytes, snap_sha) = stage_seed_snapshot(
        snapshot,
        first_fd.as_fd(),
        &first_staging,
        ropts,
        &verified,
        &spec,
        limits,
    )?;
    let spec = SeedSpec {
        archive_sha256: streamed.sha256,
        ..spec
    };
    let rkhs_path = first_staging.join(TEMP_SEED_SNAPSHOT);
    // F-098: every record binds the exact checkpoint bytes published below.
    let checkpoint = Some((snap_index, snap_sha));
    let mut staged_dirs: Vec<(OwnedFd, PathBuf)> = Vec::with_capacity(targets.len());
    staged_dirs.push((first_fd, first_staging));
    for (i, t) in targets.iter().enumerate() {
        if i > 0 {
            staged_dirs.push(seed_staging(held, i, t, staged)?);
        }
        let Some((sfd, staging)) = staged_dirs.get(i) else {
            return Err(self_check("missing staged dir"));
        };
        let Some((src_fd, _)) = staged_dirs.first() else {
            return Err(self_check("missing first staged dir"));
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
        publish_staged_seed(
            &mut store,
            &StagedSeed {
                src_dir: src_fd.as_fd(),
                src_path: &rkhs_path,
                index: snap_index,
                expected_bytes: snap_bytes,
                expected_sha: &snap_sha,
            },
            &spec,
            limits,
        )?;
        let record = HaSeedRecord {
            archive_sha256: streamed.sha256,
            cluster_id: opts.cluster_id,
            voters: voters.to_vec(),
            voter,
            lineage: spec.lineage(),
            head_rev: streamed.header.head_rev.get(),
            checkpoint,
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
        sync_fd(sfd.as_fd(), staging)?;
        sync_fd(held.parent(i)?.fd.as_fd(), &parent_of(&t.data_dir))?;
    }
    if let Some((first_fd, first_staging)) = staged_dirs.first() {
        rustix::fs::unlinkat(
            first_fd.as_fd(),
            TEMP_SEED_SNAPSHOT,
            rustix::fs::AtFlags::empty(),
        )
        .map_err(|e| io_err("remove", &rkhs_path, e.into()))?;
        sync_fd(first_fd.as_fd(), first_staging)?;
    }
    Ok(SeedsStaged {
        header: streamed.header,
        sha256: streamed.sha256,
        lineage: spec.lineage(),
        snapshot_bytes: snap_bytes,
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
            checkpoint: Some((7, [0xcd; 32])),
        };
        let text = r.encode();
        assert!(text.starts_with("rk-ha-seed v2\n"), "{text}");
        assert_eq!(HaSeedRecord::decode(&text).unwrap(), r);
        // F-060 v1 records still decode, binding no checkpoint.
        let v1 = HaSeedRecord {
            checkpoint: None,
            ..r.clone()
        };
        let text1 = v1.encode();
        assert!(text1.starts_with("rk-ha-seed v1\n"), "{text1}");
        assert_eq!(HaSeedRecord::decode(&text1).unwrap(), v1);
        let damaged = text.replace("voter=2", "voter=3");
        assert_eq!(
            HaSeedRecord::decode(&damaged).unwrap_err().kind(),
            ErrorKind::Corrupt
        );
        assert!(HaSeedRecord::decode("rk-ha-seed v3\ncrc32c=0\n").is_err());
    }
}
