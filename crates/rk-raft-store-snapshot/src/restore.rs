//! Restoring an archive into one or more fresh `rk-raft-store` data dirs.
//!
//! Restore never replays writes (that would renumber revisions). It writes the
//! archive's exact keyspace as the store's own canonical `RKCK` v2 checkpoint at
//! `(term, index) = (RESTORE_TERM, RESTORE_INDEX)` plus a sealed
//! [`ClusterManifest`]; `rk-wal` starts the empty log at `RESTORE_INDEX + 1`, so
//! `RaftStore::open_linux` recovers every key with its exact `create_rev`, `mod_rev`,
//! `version` and value bytes, the exact head revision and the exact replicated compaction
//! floor, and the next write commits at `head + 1`.
//!
//! **Protocol** (every voter, all before any swap):
//! 1. validate voters, targets and refusals (symlink, `..`, non-empty target without
//!    `force`) — before reading a byte of the archive;
//! 2. stream and fully verify the archive (header CRC, record CRCs, order, revisions,
//!    SHA-256, EOF);
//! 3. encode the checkpoint once (all voters get identical bytes) and self-verify it with
//!    the store's own decoder;
//! 4. stage `<parent>/.<name>.rk-restore-<nonce>/{rk-checkpoints/checkpoint-….chk,
//!    rk-cluster.manifest}` with `fsync` of every file and directory;
//! 5. swap: `rename(staging, target)` (absent or empty target) or, with `force`,
//!    `rename(target, <name>.pre-restore-<nonce>)` first — the previous data dir is kept,
//!    never deleted — then `fsync(parent)`.

use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use ring::digest;
use rk_raft_store::checkpoint::{checkpoint_file_name, decode_checkpoint};
use rk_raft_store::{CheckpointMeta, encode_checkpoint};
use rk_store_api::KvEntry;

use crate::error::{ErrorKind, Result, err, io_err};
use crate::format::{SnapshotHeader, SnapshotReader, hex};
use crate::fsx::{
    check_target, create_private_dir, is_absent_or_empty_dir, leaf_name, parent_of, sync_dir,
    unique_suffix, write_new_file,
};
use crate::manifest::{
    ClusterManifest, MANIFEST_FILE, Voter, is_valid_cluster_id, validate_voters,
};
use crate::save::CHECKPOINT_SUBDIR;

/// Raft term of every restored checkpoint (a brand-new cluster's first term).
pub const RESTORE_TERM: u64 = 1;
/// Raft log index of every restored checkpoint (the new log starts at index 2).
pub const RESTORE_INDEX: u64 = 1;
/// Default `--initial-cluster-token` mixed into a derived cluster ID.
pub const DEFAULT_CLUSTER_TOKEN: &str = "rustkube-restore";

/// Restore knobs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreOptions {
    /// Move a non-empty target aside (`<name>.pre-restore-<nonce>`) instead of refusing.
    pub force: bool,
    /// Explicit new cluster ID; `None` derives one ([`derive_cluster_id`]).
    pub cluster_id: Option<String>,
    /// Token mixed into a derived cluster ID (default [`DEFAULT_CLUSTER_TOKEN`]): restore
    /// the same archive into two independent clusters with two different tokens.
    pub cluster_token: Option<String>,
}

/// One data dir to produce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreTarget {
    /// The voter this data dir belongs to.
    pub node: String,
    /// The data dir (absent, an empty directory, or anything with `force`).
    pub data_dir: PathBuf,
}

/// One produced data dir.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredVoter {
    /// Its voter.
    pub node_id: String,
    /// Its data dir.
    pub data_dir: PathBuf,
    /// Where a previous non-empty data dir was moved (`force` only).
    pub replaced: Option<PathBuf>,
}

/// What a restore produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreReport {
    /// The archive's verified header.
    pub header: SnapshotHeader,
    /// The archive's verified SHA-256.
    pub sha256: [u8; 32],
    /// The new cluster ID.
    pub cluster_id: String,
    /// The new voter set.
    pub voters: Vec<Voter>,
    /// The data dirs written.
    pub restored: Vec<RestoredVoter>,
    /// Size of the (identical) checkpoint file written into each data dir.
    pub checkpoint_bytes: u64,
}

/// A fully verified archive's contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedSnapshot {
    /// Header.
    pub header: SnapshotHeader,
    /// SHA-256.
    pub sha256: [u8; 32],
    /// Every record, ascending keys.
    pub entries: Vec<KvEntry>,
}

/// Reads and fully verifies `path`, returning every entry. A record carrying a TTL is
/// [`ErrorKind::Unsupported`] (the store cannot persist it; never silently dropped).
pub fn load_verified(path: &Path) -> Result<LoadedSnapshot> {
    let f = fs::File::open(path).map_err(|e| io_err("open snapshot", path, e))?;
    let mut inp = BufReader::with_capacity(256 * 1024, f);
    let mut r = SnapshotReader::open(&mut inp)?;
    let cap = usize::try_from(r.header().key_count)
        .unwrap_or(0)
        .min(1 << 20);
    let mut entries = Vec::with_capacity(cap);
    while let Some(rec) = r.next_record()? {
        if rec.ttl_secs.is_some() {
            return Err(err(
                ErrorKind::Unsupported,
                "snapshot record carries a lease TTL, which this rk-raft-store cannot persist",
            ));
        }
        entries.push(rec.entry);
    }
    let sha256 = r
        .sha256()
        .ok_or_else(|| err(ErrorKind::Corrupt, "archive not fully verified"))?;
    Ok(LoadedSnapshot {
        header: r.header().clone(),
        sha256,
        entries,
    })
}

/// Deterministic new cluster ID: the first 16 bytes (32 hex digits) of
/// `SHA-256("rk-snapshot-restore/v1" ‖ archive SHA-256 ‖ token ‖ voters)`. Every node
/// restoring the same archive with the same `--initial-cluster` and token derives the
/// same ID independently; a different token yields an unrelated cluster.
#[must_use]
pub fn derive_cluster_id(sha256: &[u8; 32], token: &str, voters: &[Voter]) -> String {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"rk-snapshot-restore/v1\0");
    ctx.update(sha256);
    ctx.update(b"\0");
    ctx.update(token.as_bytes());
    for v in voters {
        ctx.update(b"\0");
        ctx.update(v.to_string().as_bytes());
    }
    let d = ctx.finish();
    hex(d.as_ref().get(..16).unwrap_or_default())
}

fn preflight(voters: &[Voter], targets: &[RestoreTarget], force: bool) -> Result<()> {
    validate_voters(voters)?;
    if targets.is_empty() {
        return Err(err(ErrorKind::InvalidArgument, "no restore target"));
    }
    for (i, t) in targets.iter().enumerate() {
        if !voters.iter().any(|v| v.name == t.node) {
            return Err(err(
                ErrorKind::InvalidArgument,
                format!("node `{}` is not in the initial cluster", t.node),
            ));
        }
        let dup = targets
            .iter()
            .skip(i + 1)
            .any(|o| o.node == t.node || o.data_dir == t.data_dir);
        if dup {
            return Err(err(
                ErrorKind::InvalidArgument,
                format!("duplicate restore target node or data dir `{}`", t.node),
            ));
        }
        check_target(&t.data_dir)?;
        leaf_name(&t.data_dir)?;
        let parent = parent_of(&t.data_dir);
        if !parent.is_dir() {
            return Err(err(
                ErrorKind::InvalidArgument,
                format!(
                    "parent `{}` of the data dir does not exist",
                    parent.display()
                ),
            ));
        }
        if !force && !is_absent_or_empty_dir(&t.data_dir)? {
            return Err(err(
                ErrorKind::Refused,
                format!(
                    "data dir `{}` exists and is not empty (pass --force to move it aside)",
                    t.data_dir.display()
                ),
            ));
        }
    }
    Ok(())
}

struct Staged {
    staging: PathBuf,
    target: RestoreTarget,
}

fn stage(t: &RestoreTarget, ckpt: &[u8], manifest: &str) -> Result<PathBuf> {
    let parent = parent_of(&t.data_dir);
    let staging = parent.join(format!(
        ".{}.rk-restore-{}",
        leaf_name(&t.data_dir)?,
        unique_suffix()
    ));
    create_private_dir(&staging)?;
    match fill_staging(&staging, &parent, ckpt, manifest) {
        Ok(()) => Ok(staging),
        Err(e) => {
            drop(fs::remove_dir_all(&staging));
            Err(e)
        }
    }
}

fn fill_staging(staging: &Path, parent: &Path, ckpt: &[u8], manifest: &str) -> Result<()> {
    let ckpt_dir = staging.join(CHECKPOINT_SUBDIR);
    create_private_dir(&ckpt_dir)?;
    write_new_file(
        &ckpt_dir.join(checkpoint_file_name(RESTORE_INDEX, false)),
        ckpt,
    )?;
    sync_dir(&ckpt_dir)?;
    write_new_file(&staging.join(MANIFEST_FILE), manifest.as_bytes())?;
    sync_dir(staging)?;
    sync_dir(parent)
}

fn swap(s: &Staged, force: bool) -> Result<Option<PathBuf>> {
    let target = &s.target.data_dir;
    let parent = parent_of(target);
    check_target(target)?;
    let mut replaced = None;
    if !is_absent_or_empty_dir(target)? {
        if !force {
            return Err(err(
                ErrorKind::Refused,
                format!(
                    "data dir `{}` became non-empty during the restore",
                    target.display()
                ),
            ));
        }
        let backup = parent.join(format!(
            "{}.pre-restore-{}",
            leaf_name(target)?,
            unique_suffix()
        ));
        fs::rename(target, &backup).map_err(|e| io_err("move aside", target, e))?;
        replaced = Some(backup);
    }
    // `rename(2)` atomically replaces an absent or *empty* directory.
    fs::rename(&s.staging, target).map_err(|e| io_err("rename into place", target, e))?;
    sync_dir(&parent)?;
    Ok(replaced)
}

/// Restores `snapshot` into `targets` (a subset — usually one, or all — of `voters`).
///
/// All targets get bit-identical checkpoints and manifests that differ only in
/// `node_id`. Fails before touching any target when a refusal applies; on a failure
/// mid-way, staged directories are removed and already swapped targets are reported in
/// the error detail.
pub fn restore(
    snapshot: &Path,
    voters: &[Voter],
    targets: &[RestoreTarget],
    opts: &RestoreOptions,
) -> Result<RestoreReport> {
    preflight(voters, targets, opts.force)?;
    let loaded = load_verified(snapshot)?;
    let header = loaded.header;
    let token = opts
        .cluster_token
        .as_deref()
        .unwrap_or(DEFAULT_CLUSTER_TOKEN);
    let cluster_id = opts
        .cluster_id
        .clone()
        .unwrap_or_else(|| derive_cluster_id(&loaded.sha256, token, voters));
    if !is_valid_cluster_id(&cluster_id) {
        return Err(err(
            ErrorKind::InvalidArgument,
            "cluster ID must match [A-Za-z0-9._-]{1,64}",
        ));
    }
    if !header.identity.cluster_id.is_empty() && header.identity.cluster_id == cluster_id {
        return Err(err(
            ErrorKind::Refused,
            "the restored cluster ID equals the source cluster's (split-brain risk): choose another --cluster-id",
        ));
    }
    let meta = CheckpointMeta {
        term: RESTORE_TERM,
        applied_index: RESTORE_INDEX,
        current_rev: header.head_rev,
        compacted_rev: header.compacted_rev,
    };
    let mut ckpt = Vec::new();
    encode_checkpoint(&meta, &mut loaded.entries.iter(), &mut ckpt).map_err(|e| {
        err(
            ErrorKind::InvalidArgument,
            format!("encode checkpoint: {e:?}"),
        )
    })?;
    let key_count = loaded.entries.len();
    drop(loaded.entries);
    // Self-check with the store's own decoder (CRC, order, revision sanity).
    let check = decode_checkpoint(&ckpt)
        .map_err(|e| err(ErrorKind::Corrupt, format!("checkpoint self-check: {e:?}")))?;
    if check.entries.len() != key_count || check.meta != meta {
        return Err(err(ErrorKind::Corrupt, "checkpoint self-check mismatch"));
    }
    drop(check);
    let mut staged: Vec<Staged> = Vec::with_capacity(targets.len());
    for t in targets {
        let manifest = ClusterManifest {
            cluster_id: cluster_id.clone(),
            node_id: t.node.clone(),
            voters: voters.to_vec(),
            restored_from_sha256: hex(&loaded.sha256),
            restored_head_rev: header.head_rev,
            restored_compacted_rev: header.compacted_rev,
            restore_term: RESTORE_TERM,
            restore_index: RESTORE_INDEX,
        }
        .encode()?;
        match stage(t, &ckpt, &manifest) {
            Ok(staging) => staged.push(Staged {
                staging,
                target: t.clone(),
            }),
            Err(e) => {
                cleanup(&staged);
                return Err(e);
            }
        }
    }
    let mut restored = Vec::with_capacity(staged.len());
    for (i, s) in staged.iter().enumerate() {
        match swap(s, opts.force) {
            Ok(replaced) => restored.push(RestoredVoter {
                node_id: s.target.node.clone(),
                data_dir: s.target.data_dir.clone(),
                replaced,
            }),
            Err(e) => {
                cleanup(staged.get(i..).unwrap_or_default());
                let done: Vec<String> = restored
                    .iter()
                    .map(|r| r.data_dir.display().to_string())
                    .collect();
                return Err(err(
                    e.kind(),
                    format!("{e} (already restored: [{}])", done.join(", ")),
                ));
            }
        }
    }
    Ok(RestoreReport {
        header,
        sha256: loaded.sha256,
        cluster_id,
        voters: voters.to_vec(),
        restored,
        checkpoint_bytes: u64::try_from(ckpt.len()).unwrap_or(u64::MAX),
    })
}

fn cleanup(staged: &[Staged]) {
    for s in staged {
        drop(fs::remove_dir_all(&s.staging));
    }
}

/// Restores every voter into `<root>/<voter name>` (creating `root` if needed) — the
/// whole cluster on one host (drills, tests) or a shared staging area to copy from.
pub fn restore_all_voters(
    snapshot: &Path,
    voters: &[Voter],
    root: &Path,
    opts: &RestoreOptions,
) -> Result<RestoreReport> {
    validate_voters(voters)?;
    check_target(root)?;
    if !root.is_dir() {
        let parent = parent_of(root);
        fs::create_dir_all(root).map_err(|e| io_err("create directory", root, e))?;
        sync_dir(&parent)?;
    }
    let targets: Vec<RestoreTarget> = voters
        .iter()
        .map(|v| RestoreTarget {
            node: v.name.clone(),
            data_dir: root.join(&v.name),
        })
        .collect();
    restore(snapshot, voters, &targets, opts)
}
