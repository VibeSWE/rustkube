//! Writes a [`Plan`] as the store of a `rustkube-server-single` data dir:
//!
//! ```text
//! <data-dir>/store/checkpoints/checkpoint-00000000000000000001.chk   RKCK v2, term 1, index 1
//! <data-dir>/store/wal/                                              empty, 0700
//! <data-dir>/rk-cluster.manifest                                     sealed, 0600
//! ```
//!
//! exactly the layout `rustkube ctl snapshot restore` leaves for one voter, so the
//! server opens it only through the restore guard
//! (`rk_raft_store_snapshot::open_restored_single_voter`, RC16FA-02): the manifest
//! binds the import checkpoint's exact SHA-256, index, head revision and compaction
//! floor, and a removed, truncated or replaced checkpoint — or one the store skipped —
//! fails startup instead of opening an empty store on an empty WAL.
//!
//! * **Target layout (RC16FA-08).** Import writes only a single-node `store/`. A data
//!   dir holding an HA replica (`ha/`), an HA seed record, the legacy shim layout or
//!   the manifest of `ctl snapshot restore` is refused even with `--force`, before
//!   anything is written; a previous import's manifest is replaced (and kept) together
//!   with its store. The manifest also makes the HA and ephemeral servers refuse the
//!   imported dir, so they never serve an empty cluster beside it.
//! * **Locks (RC16FA-08-A).** From the last layout check until the publication is
//!   durable the import holds the data dir's parent and own `flock`s and
//!   `<data-dir>/.init.lock` (`lock`): no server start, snapshot operation or second
//!   import interleaves, and a server start that waited re-checks the restore gate.
//! * **Interrupted publication (RC16FA-02-A/B).** Before anything moves in, an
//!   [`IMPORT_PENDING_FILE`] marker is made durable (created exclusively; an existing
//!   entry is reused only when it is a verified marker, `marker`). Then the manifest is
//!   placed and synced **before** the store becomes visible, and the marker is removed
//!   only once both are in place and synced. Every server mode and both snapshot save
//!   modes refuse a data dir carrying the marker; and since the manifest precedes the
//!   store, an older server that does not know the marker still finds the restore
//!   guard (it refuses the missing or foreign checkpoint) rather than an unguarded
//!   store. Re-run the import with `--force` to finish. A failed store swap restores
//!   the previous manifest and removes the marker only if that rollback succeeded.
//!
//! * **Size bound.** The checkpoint must fit the server's own
//!   `RaftConfig::default().max_checkpoint_bytes` ([`server_max_checkpoint_bytes`]):
//!   the server skips a larger checkpoint at open (and, with an empty WAL, would start
//!   with an empty keyspace), so a larger import is refused before anything is
//!   written, and the read-back uses the same bound.
//! * **Staging.** The store is built in a `0700` staging directory inside the data
//!   dir, published through `rk-raft-store`'s own atomic, `fsync`ed checkpoint
//!   publication and decoded back with the store's own decoder.
//! * **Publication.** Without `--force` the staged store is moved into place with
//!   `renameat2(RENAME_NOREPLACE)` **only** — a `store/` that appeared after the
//!   emptiness check (a concurrent import) is never replaced. With `--force` an
//!   existing store is swapped with `renameat2(RENAME_EXCHANGE)` **only** while this
//!   import holds the `flock` it took on that store's WAL directory before staging (a
//!   running server holds it, so it is never swapped out from under) and `store/wal`
//!   is still that locked directory; it is kept as `store.pre-import-<nonce>`, never
//!   deleted. A forced import that locked no WAL (no `store/wal` at the lock check)
//!   publishes with `RENAME_NOREPLACE` like an unforced one, so a `store/` a server
//!   created (and locked) while the import staged is never exchanged.
//!   If keeping it under that name fails, the staging directory — which then holds
//!   the previous store — is left in place and its exact path is reported.
//! * **Durability.** Before success is reported, the data dir, every directory the
//!   import created on the way to it, and the pre-existing parent of the first one
//!   are `fsync`ed, so a fresh import survives a power loss.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rk_raft_store::{
    CheckpointMeta, CheckpointStore, DirCheckpointOptions, DirCheckpointStore, RaftConfig,
    decode_checkpoint, encode_checkpoint,
};
pub use rk_raft_store_snapshot::IMPORT_PENDING_FILE;
use rk_raft_store_snapshot::{
    ClusterManifest, HA_SUBDIR, LEGACY_CHECKPOINT_SUBDIR, LEGACY_WAL_SUBDIR, MANIFEST_FILE,
    SEED_CONSUMED_FILE, SEED_FILE, Voter, derive_cluster_id, hex,
};
use rk_store_api::{INITIAL_REVISION, MAX_REVISION, Revision};
use rustix::fs::{FlockOperation, RenameFlags};

use super::plan::Plan;
use super::{Error, ErrorKind};

mod lock;
mod marker;

/// `<data-dir>/store`.
pub const STORE_SUBDIR: &str = "store";
/// `<data-dir>/store/wal`.
pub const WAL_SUBDIR: &str = "wal";
/// `<data-dir>/store/checkpoints`.
pub const CHECKPOINT_SUBDIR: &str = "checkpoints";
/// Raft term of the import checkpoint.
pub const IMPORT_TERM: u64 = 1;
/// Raft index of the import checkpoint (the empty WAL starts after it).
pub const IMPORT_INDEX: u64 = 1;
/// The single voter of an imported data dir's manifest (the default of
/// `ctl snapshot restore`).
pub const IMPORT_NODE: &str = "default";
/// That voter's peer URL (the default of `ctl snapshot restore`).
pub const IMPORT_PEER_URL: &str = "http://localhost:2380";
/// Mixed into the derived cluster ID of an imported data dir, so an import manifest
/// is recognisable (and never mistaken for a restored archive's).
pub const IMPORT_CLUSTER_TOKEN: &str = "rustkube-migrate-import";
// The import checkpoint stands where a one-voter restore puts its own.
const _: () = assert!(IMPORT_INDEX == rk_raft_store_snapshot::RESTORE_INDEX);
const _: () = assert!(IMPORT_TERM == rk_raft_store_snapshot::RESTORE_TERM);

/// The largest checkpoint `rustkube-server-single` loads at open: it opens its store
/// with `RaftConfig::default()`, whose `max_checkpoint_bytes` this returns (one source
/// of truth, never a copy that could drift).
#[must_use]
pub fn server_max_checkpoint_bytes() -> u64 {
    RaftConfig::default().max_checkpoint_bytes
}

/// The encoded, self-verified checkpoint.
#[derive(Debug)]
pub struct Encoded {
    /// RKCK bytes.
    pub bytes: Vec<u8>,
    /// SHA-256 of [`Self::bytes`] (identical for identical imports).
    pub sha256: [u8; 32],
    /// Head revision recorded in the checkpoint.
    pub head_rev: u64,
    /// Compaction floor recorded in the checkpoint.
    pub compacted_rev: u64,
}

/// Where the import went.
#[derive(Debug)]
pub struct Written {
    /// The previous store, when `--force` replaced one.
    pub replaced: Option<PathBuf>,
    /// The replaced store held a byte-identical checkpoint.
    pub previous_identical: bool,
    /// Where a previous import's manifest was kept, when one was replaced.
    pub replaced_manifest: Option<PathBuf>,
}

fn io_err(what: &str, path: &Path, e: &io::Error) -> Error {
    Error::new(ErrorKind::Io, format!("{what} `{}`: {e}", path.display()))
}

/// Refuses a checkpoint of `len` bytes above `max` (what the server would skip).
fn check_size(len: usize, max: u64) -> Result<(), Error> {
    let len = u64::try_from(len).unwrap_or(u64::MAX);
    if len > max {
        return Err(Error::new(
            ErrorKind::Refused,
            format!(
                "the imported checkpoint is {len} bytes, above the server's max_checkpoint_bytes ({max}): rustkube-server-single would skip it at open and start with an empty keyspace"
            ),
        ));
    }
    Ok(())
}

/// Revisions an import must leave free above its head (RC16FA-04-B): at least one
/// `INITIAL_REVISION` span, decades of writes at any realistic rate. The planner clamps
/// its head to [`MAX_REVISION`], and a store at (or near) that bound cannot allocate the
/// bootstrap marker's completion or any later write.
pub const MIN_WRITE_HEADROOM: u64 = INITIAL_REVISION;

/// Refuses a plan whose head leaves fewer than [`MIN_WRITE_HEADROOM`] revisions.
fn check_headroom(plan: &Plan) -> Result<(), Error> {
    if plan.head_rev > MAX_REVISION - MIN_WRITE_HEADROOM {
        return Err(Error::new(
            ErrorKind::Refused,
            format!(
                "the source head revision {} maps to {}, which leaves fewer than {MIN_WRITE_HEADROOM} of the store's revisions (max {MAX_REVISION}) for writes after the import; nothing was written",
                plan.source_head_rev, plan.head_rev
            ),
        ));
    }
    Ok(())
}

/// Encodes `plan` as an RKCK checkpoint and decodes it back with the store's own
/// decoder (the exact checks every open runs). Refused when the checkpoint exceeds
/// [`server_max_checkpoint_bytes`].
pub fn encode(plan: &Plan) -> Result<Encoded, Error> {
    encode_with_limit(plan, server_max_checkpoint_bytes())
}

fn encode_with_limit(plan: &Plan, max: u64) -> Result<Encoded, Error> {
    check_headroom(plan)?;
    let meta = CheckpointMeta {
        term: IMPORT_TERM,
        applied_index: IMPORT_INDEX,
        current_rev: Revision(plan.head_rev),
        compacted_rev: Revision(plan.compacted_rev),
    };
    let mut bytes = Vec::new();
    encode_checkpoint(&meta, &mut plan.entries.iter(), &mut bytes)
        .map_err(|e| Error::new(ErrorKind::Io, format!("encode checkpoint: {e}")))?;
    check_size(bytes.len(), max)?;
    let back = decode_checkpoint(&bytes)
        .map_err(|e| Error::new(ErrorKind::Io, format!("checkpoint self-check: {e}")))?;
    if back.meta != meta || back.entries.len() != plan.entries.len() {
        return Err(Error::new(
            ErrorKind::Io,
            "checkpoint self-check: decoded checkpoint differs",
        ));
    }
    let mut sha256 = [0u8; 32];
    for (o, b) in sha256
        .iter_mut()
        .zip(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref())
    {
        *o = *b;
    }
    Ok(Encoded {
        bytes,
        sha256,
        head_rev: plan.head_rev,
        compacted_rev: plan.compacted_rev,
    })
}

fn import_voters() -> Vec<Voter> {
    vec![Voter {
        name: IMPORT_NODE.to_owned(),
        peer_url: IMPORT_PEER_URL.to_owned(),
    }]
}

/// The sealed one-voter manifest binding `enc` (what `ctl snapshot restore` writes for
/// a single voter, with the import checkpoint's digest standing in for the archive's).
#[must_use]
pub fn import_manifest(enc: &Encoded) -> ClusterManifest {
    let voters = import_voters();
    ClusterManifest {
        cluster_id: derive_cluster_id(&enc.sha256, IMPORT_CLUSTER_TOKEN, &voters),
        node_id: IMPORT_NODE.to_owned(),
        voters,
        restored_from_sha256: hex(&enc.sha256),
        restored_head_rev: Revision(enc.head_rev),
        restored_compacted_rev: Revision(enc.compacted_rev),
        restore_term: IMPORT_TERM,
        restore_index: IMPORT_INDEX,
        bootstrap_checkpoint_sha256: enc.sha256,
    }
}

/// Whether `m` is a manifest [`import_manifest`] wrote (not a restored archive's).
fn is_import_manifest(m: &ClusterManifest) -> bool {
    let voters = import_voters();
    m.voters == voters
        && m.node_id == IMPORT_NODE
        && m.restored_from_sha256 == hex(&m.bootstrap_checkpoint_sha256)
        && m.cluster_id
            == derive_cluster_id(
                &m.bootstrap_checkpoint_sha256,
                IMPORT_CLUSTER_TOKEN,
                &voters,
            )
}

fn present(p: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(p) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_err("stat", p, &e)),
    }
}

/// RC16FA-08: refuses a target the single-node server would not open as this import's
/// store — an HA replica or seed, the legacy shim layout, or a restored archive's
/// manifest — even with `--force`, before anything is written.
fn check_target_layout(data_dir: &Path) -> Result<(), Error> {
    let refuse = |why: String| {
        Error::new(
            ErrorKind::Refused,
            format!(
                "data dir `{}` {why}: import writes only a single-node store/ and never mixes \
                 layouts, even with --force (import into a fresh data dir; for HA, run \
                 `rustkube ctl snapshot save --from-checkpoint` on the completed, never-started \
                 import (it saves the import checkpoint and omits any later WAL writes), \
                 verify it, then `ctl snapshot restore --ha-seed` it into fresh voter dirs); \
                 nothing was written",
                data_dir.display()
            ),
        )
    };
    for (name, what) in [
        (HA_SUBDIR, "holds an HA replica (ha/)"),
        (SEED_FILE, "is a seeded HA voter dir"),
        (SEED_CONSUMED_FILE, "is a seeded HA voter dir"),
        (LEGACY_WAL_SUBDIR, "holds the legacy rk-wal/ layout"),
        (
            LEGACY_CHECKPOINT_SUBDIR,
            "holds the legacy rk-checkpoints/ layout",
        ),
    ] {
        if present(&data_dir.join(name))? {
            return Err(refuse(what.to_owned()));
        }
    }
    // RC16FA-02-B: an entry at the marker path that is not a marker is never touched.
    marker::inherited(data_dir)?;
    if present(&data_dir.join(MANIFEST_FILE))? {
        let m = ClusterManifest::load(data_dir)
            .map_err(|e| refuse(format!("has an unreadable {MANIFEST_FILE} ({e})")))?;
        if !is_import_manifest(&m) {
            return Err(refuse(format!(
                "was restored by `ctl snapshot restore` (its {MANIFEST_FILE} binds cluster \
                 `{}`)",
                m.cluster_id
            )));
        }
    }
    Ok(())
}

/// Writes the sealed manifest of `enc` as `staging/rk-cluster.manifest` (`0600`).
fn stage_manifest(staging: &Path, enc: &Encoded) -> Result<(), Error> {
    let text = import_manifest(enc)
        .encode()
        .map_err(|e| Error::new(ErrorKind::Io, format!("encode {MANIFEST_FILE}: {e}")))?;
    let p = staging.join(MANIFEST_FILE);
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&p)
        .and_then(|mut f| {
            io::Write::write_all(&mut f, text.as_bytes())?;
            f.sync_all()
        })
        .map_err(|e| io_err("write", &p, &e))?;
    // What reads back is exactly what the server's guard will load.
    let back = ClusterManifest::load(staging)
        .map_err(|e| Error::new(ErrorKind::Io, format!("read back {MANIFEST_FILE}: {e}")))?;
    if back != import_manifest(enc) {
        return Err(Error::new(
            ErrorKind::Io,
            format!("{MANIFEST_FILE} does not read back identically"),
        ));
    }
    Ok(())
}

/// Moves `staging/rk-cluster.manifest` into place (RC16FA-02-A: before the store),
/// keeping a previous import's manifest as `rk-cluster.manifest.pre-import-<n>`;
/// `kept` names it as soon as it moved.
fn place_manifest(
    data_dir: &Path,
    staging: &Path,
    n: &str,
    kept: &mut Option<PathBuf>,
) -> Result<(), Error> {
    let target = data_dir.join(MANIFEST_FILE);
    if present(&target)? {
        let b = data_dir.join(format!("{MANIFEST_FILE}.pre-import-{n}"));
        fs::rename(&target, &b).map_err(|e| io_err("keep the previous manifest as", &b, &e))?;
        *kept = Some(b);
    }
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        staging.join(MANIFEST_FILE),
        rustix::fs::CWD,
        &target,
        RenameFlags::NOREPLACE,
    )
    .map_err(|e| io_err("install", &target, &e.into()))?;
    sync_dir(data_dir)
}

/// Undoes [`place_manifest`] when the store did not move: removes this import's
/// manifest (only if it is exactly `enc`'s) and puts the kept one back, durably.
fn unplace_manifest(data_dir: &Path, enc: &Encoded, kept: Option<&Path>) -> Result<(), Error> {
    let target = data_dir.join(MANIFEST_FILE);
    if present(&target)? {
        if !ClusterManifest::load(data_dir).is_ok_and(|m| m == import_manifest(enc)) {
            return Err(Error::new(
                ErrorKind::Io,
                format!("`{}` is not this import's manifest", target.display()),
            ));
        }
        if kept.is_none() {
            fs::remove_file(&target).map_err(|e| io_err("remove", &target, &e))?;
        }
    }
    if let Some(b) = kept {
        fs::rename(b, &target).map_err(|e| io_err("restore the previous manifest from", b, &e))?;
    }
    sync_dir(data_dir)
}

/// Test hook at each publication boundary (`staged`, `manifest-placed`,
/// `store-placed`): a test may assert what is held there, or panic to model a crash
/// (nothing after the boundary runs, nothing is cleaned up).
#[cfg(test)]
fn boundary(at: &str, data_dir: &Path) {
    tests::BOUNDARY.with(|h| {
        if let Some(f) = h.borrow_mut().as_mut() {
            f(at, data_dir);
        }
    });
}

#[cfg(not(test))]
#[inline(always)]
const fn boundary(_at: &str, _data_dir: &Path) {}

fn mkdir_private(p: &Path) -> Result<(), Error> {
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(p)
        .map_err(|e| io_err("create directory", p, &e))
}

fn sync_dir(p: &Path) -> Result<(), Error> {
    File::open(p)
        .and_then(|f| f.sync_all())
        .map_err(|e| io_err("fsync directory", p, &e))
}

/// The parent directory of `p` (`.` for a relative single component).
fn parent_of(p: &Path) -> PathBuf {
    match p.parent() {
        Some(q) if !q.as_os_str().is_empty() => q.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Creates `dir` and every missing ancestor (`0700`), top-down. Returns the
/// directories that were missing (whoever created them), shallowest first.
fn create_dir_chain(dir: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut missing = Vec::new();
    let mut cur = Some(dir);
    while let Some(p) = cur {
        if p.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(p) {
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                missing.push(p.to_path_buf());
                cur = p.parent();
            }
            Err(e) => return Err(io_err("stat", p, &e)),
        }
    }
    missing.reverse();
    for p in &missing {
        match fs::DirBuilder::new().mode(0o700).create(p) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && p.is_dir() => {}
            Err(e) => return Err(io_err("create directory", p, &e)),
        }
    }
    Ok(missing)
}

/// Every directory whose entries must be `fsync`ed before success: each newly
/// created one (deepest first) and the pre-existing parent of the shallowest.
fn dirs_to_sync(created: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = created.iter().rev().cloned().collect();
    if let Some(top) = created.first() {
        out.push(parent_of(top));
    }
    out
}

fn nonce() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{}-{nanos}", std::process::id())
}

/// `true` when `dir` exists and has any entry; refuses symlinks and non-directories.
fn inspect(dir: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => Err(Error::new(
            ErrorKind::Refused,
            format!(
                "data dir `{}` is a symlink: pass the real directory",
                dir.display()
            ),
        )),
        Ok(m) if !m.is_dir() => Err(Error::new(
            ErrorKind::Refused,
            format!("data dir `{}` is not a directory", dir.display()),
        )),
        // The server's (and this import's) empty `.init.lock` alone is not content.
        Ok(_) => fs::read_dir(dir)
            .map(|mut it| {
                it.any(|e| match e {
                    Ok(e) => e.file_name().as_os_str() != lock::INIT_LOCK_FILE,
                    Err(_) => true,
                })
            })
            .map_err(|e| io_err("read data dir", dir, &e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_err("stat data dir", dir, &e)),
    }
}

/// The exclusive `flock` this import holds on an existing store's WAL directory,
/// with that directory's identity. Dropping it releases the lock.
#[derive(Debug)]
struct WalLock {
    _file: File,
    dev: u64,
    ino: u64,
}

impl WalLock {
    /// Whether `store` is a real directory whose `wal` is still the directory this
    /// lock holds (not a store that replaced it since the lock was taken).
    fn guards(&self, store: &Path) -> bool {
        let real_dir = fs::symlink_metadata(store).is_ok_and(|m| m.file_type().is_dir());
        real_dir
            && fs::symlink_metadata(store.join(WAL_SUBDIR))
                .is_ok_and(|m| m.file_type().is_dir() && m.dev() == self.dev && m.ino() == self.ino)
    }
}

/// Takes the exclusive `flock` the running store holds on its WAL directory
/// (`None` when there is no `store/wal` to lock).
fn lock_existing_wal(data_dir: &Path) -> Result<Option<WalLock>, Error> {
    let wal = data_dir.join(STORE_SUBDIR).join(WAL_SUBDIR);
    let f = match File::open(&wal) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err("open", &wal, &e)),
    };
    match rustix::fs::flock(&f, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {
            let m = f.metadata().map_err(|e| io_err("stat", &wal, &e))?;
            Ok(Some(WalLock {
                _file: f,
                dev: m.dev(),
                ino: m.ino(),
            }))
        }
        Err(rustix::io::Errno::WOULDBLOCK) => Err(Error::new(
            ErrorKind::Refused,
            format!(
                "`{}` is locked by a running server: stop it first",
                wal.display()
            ),
        )),
        Err(e) => Err(io_err("flock", &wal, &e.into())),
    }
}

/// Builds the store in `staging` (`staging/store/{wal,checkpoints}`).
fn stage(staging: &Path, enc: &Encoded, allow_volatile: bool) -> Result<PathBuf, Error> {
    let max = server_max_checkpoint_bytes();
    check_size(enc.bytes.len(), max)?;
    let store = staging.join(STORE_SUBDIR);
    let ckpt = store.join(CHECKPOINT_SUBDIR);
    mkdir_private(&store.join(WAL_SUBDIR))?;
    mkdir_private(&ckpt)?;
    let mut cs = DirCheckpointStore::open_with(&ckpt, DirCheckpointOptions { allow_volatile })
        .map_err(|e| {
            let kind = if allow_volatile {
                ErrorKind::Io
            } else {
                ErrorKind::Refused
            };
            Error::new(
                kind,
                format!(
                    "open checkpoint dir `{}`: {e} (tests on tmpfs: --unsafe-allow-volatile)",
                    ckpt.display()
                ),
            )
        })?;
    cs.publish(IMPORT_INDEX, &enc.bytes)
        .map_err(|e| io_err("publish checkpoint in", &ckpt, &e))?;
    let listed = cs.list().map_err(|e| io_err("list", &ckpt, &e))?;
    // The server's own bound: what reads back here is what the server loads.
    let back = cs
        .read(IMPORT_INDEX, max)
        .map_err(|e| io_err("read back checkpoint in", &ckpt, &e))?;
    if listed != [IMPORT_INDEX] || back != enc.bytes {
        return Err(Error::new(
            ErrorKind::Io,
            "published checkpoint does not read back identically",
        ));
    }
    stage_manifest(staging, enc)?;
    sync_dir(&store)?;
    sync_dir(staging)?;
    Ok(store)
}

/// Whether the replaced store held a checkpoint byte-identical to `enc`.
fn previous_identical(old_store: &Path, enc: &Encoded) -> bool {
    let Ok(rd) = fs::read_dir(old_store.join(CHECKPOINT_SUBDIR)) else {
        return false;
    };
    rd.flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".chk"))
        .any(|e| fs::read(e.path()).is_ok_and(|b| b == enc.bytes))
}

/// Installs `enc` as `<data_dir>/store` (see the module docs).
pub fn install(
    data_dir: &Path,
    enc: &Encoded,
    force: bool,
    allow_volatile: bool,
) -> Result<Written, Error> {
    check_size(enc.bytes.len(), server_max_checkpoint_bytes())?;
    let non_empty = inspect(data_dir)?;
    if non_empty {
        check_target_layout(data_dir)?;
    }
    if non_empty && !force {
        return Err(Error::new(
            ErrorKind::Refused,
            format!(
                "data dir `{}` is not empty: refusing to overwrite it (pass --force to replace its store; the old one is kept as store.pre-import-*)",
                data_dir.display()
            ),
        ));
    }
    let created = create_dir_chain(data_dir)?;
    // RC16FA-08-A: held until the publication is durable (see the module docs).
    let held = lock::acquire(data_dir)?;
    // Held until publication: the only licence to exchange an existing store.
    let wal_lock = lock_existing_wal(data_dir)?;
    // Again under the locks: a server or another import may have written meanwhile.
    check_target_layout(data_dir)?;
    if !force && inspect(data_dir)? {
        return Err(Error::new(
            ErrorKind::Refused,
            format!(
                "data dir `{}` is no longer empty: refusing to overwrite it",
                data_dir.display()
            ),
        ));
    }
    // A verified marker left by an interrupted import keeps guarding until this one
    // finishes; any other entry there was refused above.
    let inherited_pending = marker::inherited(data_dir)?;
    let n = nonce();
    let staging = data_dir.join(format!(".rk-import-{n}"));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .map_err(|e| io_err("create directory", &staging, &e))?;
    if let Err(e) =
        stage(&staging, enc, allow_volatile).and_then(|_| marker::mark(data_dir, inherited_pending))
    {
        // Nothing was published: staging holds only the new store.
        drop(fs::remove_dir_all(&staging));
        return Err(e);
    }
    boundary("staged", data_dir);
    let written = publish(
        data_dir,
        &staging,
        &n,
        enc,
        force,
        wal_lock.as_ref(),
        !inherited_pending,
    )?;
    drop(wal_lock);
    // The manifest and the store are durable before the marker goes.
    sync_dir(data_dir)?;
    boundary("store-placed", data_dir);
    marker::clear(data_dir)?;
    for d in dirs_to_sync(&created) {
        sync_dir(&d)?;
    }
    drop(held);
    Ok(written)
}

/// How a failed [`swap`] left the staging directory.
enum SwapError {
    /// Nothing moved: staging still holds the new store (safe to delete).
    Untouched(Error),
    /// The previous store was swapped into staging: it must never be deleted.
    PreviousInStaging(Error),
}

/// Places the manifest, then moves `staging/store` into place, and cleans up
/// `staging` — except when the swap left the previous store in it, which is then
/// preserved and reported. `lock` is the WAL lock [`install`] took before staging
/// (`None` when there was no store). `own_pending`: the [`IMPORT_PENDING_FILE`] marker
/// is this import's own, so it is removed again when nothing moved and the previous
/// manifest is back (an inherited one stays). Any other failure keeps the marker.
fn publish(
    data_dir: &Path,
    staging: &Path,
    n: &str,
    enc: &Encoded,
    force: bool,
    lock: Option<&WalLock>,
    own_pending: bool,
) -> Result<Written, Error> {
    let mut kept = None;
    let placed = place_manifest(data_dir, staging, n, &mut kept);
    if placed.is_ok() {
        boundary("manifest-placed", data_dir);
    }
    let swapped = match placed {
        Ok(()) => swap(data_dir, &staging.join(STORE_SUBDIR), n, enc, force, lock),
        Err(e) => Err(SwapError::Untouched(e)),
    };
    match swapped {
        Ok(mut w) => {
            w.replaced_manifest = kept;
            // Both paths moved `staging/store` out: only an empty directory remains.
            drop(fs::remove_dir(staging));
            Ok(w)
        }
        Err(SwapError::Untouched(e)) => {
            drop(fs::remove_dir_all(staging));
            // The store did not move: put the previous manifest back.
            if let Err(r) = unplace_manifest(data_dir, enc, kept.as_deref()) {
                return Err(Error::new(
                    e.kind(),
                    format!(
                        "{e}; restoring the previous {MANIFEST_FILE} failed too ({r}): `{}` keeps every server from starting on this data dir; re-run the import with --force",
                        data_dir.join(IMPORT_PENDING_FILE).display()
                    ),
                ));
            }
            if own_pending {
                drop(marker::clear(data_dir));
            }
            Err(e)
        }
        Err(SwapError::PreviousInStaging(e)) => {
            drop(sync_dir(data_dir));
            Err(e)
        }
    }
}

fn swap(
    data_dir: &Path,
    staged: &Path,
    n: &str,
    enc: &Encoded,
    force: bool,
    lock: Option<&WalLock>,
) -> Result<Written, SwapError> {
    let target = data_dir.join(STORE_SUBDIR);
    // Exchange only a store whose WAL this import has held locked since before
    // staging. Otherwise (no --force, or no store/wal at the lock check, or a store
    // that replaced the locked one) RENAME_NOREPLACE fails with EEXIST on any
    // `store/` that appeared since: a concurrent import, or a server that started,
    // created and locked `store/wal` meanwhile, is never swapped out.
    let exchange = force && lock.is_some_and(|l| l.guards(&target));
    let flags = if exchange {
        RenameFlags::EXCHANGE
    } else {
        RenameFlags::NOREPLACE
    };
    if let Err(e) =
        rustix::fs::renameat_with(rustix::fs::CWD, staged, rustix::fs::CWD, &target, flags)
    {
        let err = if e == rustix::io::Errno::EXIST && force && lock.is_some() {
            Error::new(
                ErrorKind::Refused,
                format!(
                    "`{}` was replaced while importing (a server or a concurrent import?): it is no longer the store whose WAL this import locked, refusing to exchange it",
                    target.display()
                ),
            )
        } else if e == rustix::io::Errno::EXIST && force {
            Error::new(
                ErrorKind::Refused,
                format!(
                    "`{}` has no lockable `{WAL_SUBDIR}/` (or appeared while importing: a server or a concurrent import?): --force only replaces a store whose WAL it holds locked, refusing to exchange it",
                    target.display()
                ),
            )
        } else if e == rustix::io::Errno::EXIST {
            Error::new(
                ErrorKind::Refused,
                format!(
                    "`{}` appeared while importing (a concurrent import?): refusing to replace it (pass --force to replace a store)",
                    target.display()
                ),
            )
        } else {
            io_err("move the imported store into", &target, &e.into())
        };
        return Err(SwapError::Untouched(err));
    }
    if !exchange {
        return Ok(Written {
            replaced: None,
            previous_identical: false,
            replaced_manifest: None,
        });
    }
    // `staged` now names the previous store.
    let backup = data_dir.join(format!("{STORE_SUBDIR}.pre-import-{n}"));
    if let Err(e) = fs::rename(staged, &backup) {
        return Err(SwapError::PreviousInStaging(Error::new(
            ErrorKind::Io,
            format!(
                "the import was installed as `{}`, but keeping the previous store as `{}` failed: {e}; the previous store is preserved at `{}` (move it back to `{}` to recover it)",
                target.display(),
                backup.display(),
                staged.display(),
                target.display()
            ),
        )));
    }
    let previous_identical = previous_identical(&backup, enc);
    Ok(Written {
        replaced: Some(backup),
        previous_identical,
        replaced_manifest: None,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

    use std::cell::RefCell;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use super::*;
    use crate::migrate::plan::Report;

    /// A [`boundary`] hook.
    type Hook = Box<dyn FnMut(&str, &Path)>;

    thread_local! {
        pub(super) static BOUNDARY: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// A fresh directory inside its own unique parent: an import locks its data dir's
    /// parent (non-blocking), so tests running in parallel processes must never share
    /// one (a shared `/tmp` parent would refuse a concurrent test's import as busy).
    fn tmp(name: &str) -> PathBuf {
        let parent = std::env::temp_dir().join(format!(
            "rk-migrate-write-{name}-{}-{}",
            std::process::id(),
            nonce()
        ));
        let d = parent.join("d");
        drop(fs::remove_dir_all(&parent));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn empty_plan() -> Plan {
        Plan {
            entries: Vec::new(),
            head_rev: INITIAL_REVISION + 1,
            compacted_rev: 0,
            source_head_rev: 1,
            report: Report::default(),
        }
    }

    /// RC16FA-04-B: a head at or near `MAX_REVISION` (where the planner clamps an
    /// unrepresentable mapping) is refused before anything is encoded.
    #[test]
    fn a_head_without_write_headroom_is_refused() {
        let mut p = empty_plan();
        p.head_rev = MAX_REVISION - MIN_WRITE_HEADROOM;
        assert!(encode_with_limit(&p, u64::MAX).is_ok());
        for head in [p.head_rev + 1, MAX_REVISION] {
            p.head_rev = head;
            let e = encode_with_limit(&p, u64::MAX).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        }
    }

    /// A store directory with a marker file, as `<dir>/store`.
    fn fake_store(dir: &Path, marker: &str) -> PathBuf {
        let s = dir.join(STORE_SUBDIR);
        fs::create_dir_all(s.join(CHECKPOINT_SUBDIR)).unwrap();
        fs::create_dir_all(s.join(WAL_SUBDIR)).unwrap();
        fs::write(s.join("marker"), marker).unwrap();
        s
    }

    /// A staged import (`<dir>/store` plus the manifest of `encode(&empty_plan())`),
    /// as `<dir>/store`.
    fn fake_staging(dir: &Path, marker: &str) -> PathBuf {
        let s = fake_store(dir, marker);
        let m = import_manifest(&encode(&empty_plan()).unwrap());
        fs::write(dir.join(MANIFEST_FILE), m.encode().unwrap()).unwrap();
        s
    }

    /// The entries of `dd`, sorted, without `.init.lock` and staging directories.
    fn entries(dd: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dd)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != lock::INIT_LOCK_FILE && !n.starts_with(".rk-import-"))
            .collect();
        v.sort();
        v
    }

    /// Whether another open file description can take `LOCK_EX | LOCK_NB` on `p`.
    fn lockable(p: &Path) -> bool {
        let f = File::open(p).unwrap();
        rustix::fs::flock(&f, FlockOperation::NonBlockingLockExclusive).is_ok()
    }

    #[test]
    fn checkpoint_size_bound_is_the_servers() {
        assert_eq!(
            server_max_checkpoint_bytes(),
            RaftConfig::default().max_checkpoint_bytes
        );
        assert_eq!(server_max_checkpoint_bytes(), 8_u64 << 30);
        assert!(check_size(8, 8).is_ok());
        let e = check_size(9, 8).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused);
        assert!(e.to_string().contains("max_checkpoint_bytes"), "{e}");
        let plan = empty_plan();
        let ok = encode(&plan).unwrap();
        let len = u64::try_from(ok.bytes.len()).unwrap();
        assert!(encode_with_limit(&plan, len).is_ok());
        let e = encode_with_limit(&plan, len - 1).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused);
    }

    #[test]
    fn failed_backup_rename_preserves_the_previous_store_in_staging() {
        let dd = tmp("backup-fail");
        fake_store(&dd, "previous");
        let staging = dd.join(".rk-import-t");
        fake_staging(&staging, "imported");
        // A non-empty directory already at the backup name makes rename(2) fail.
        let n = "fixed";
        let backup = dd.join(format!("{STORE_SUBDIR}.pre-import-{n}"));
        fs::create_dir_all(backup.join("occupied")).unwrap();
        let enc = encode(&empty_plan()).unwrap();

        let lock = lock_existing_wal(&dd).unwrap().unwrap();
        let e = publish(&dd, &staging, n, &enc, true, Some(&lock), false).unwrap_err();
        let kept = staging.join(STORE_SUBDIR);
        assert_eq!(e.kind(), ErrorKind::Io);
        assert!(
            e.to_string().contains(&kept.display().to_string()),
            "error names the recovery path: {e}"
        );
        // The previous store survives, intact, at the reported path.
        assert_eq!(fs::read_to_string(kept.join("marker")).unwrap(), "previous");
        assert_eq!(
            fs::read_to_string(dd.join(STORE_SUBDIR).join("marker")).unwrap(),
            "imported"
        );
        assert!(backup.join("occupied").is_dir());
        drop(fs::remove_dir_all(&dd));
    }

    #[test]
    fn force_exchange_keeps_the_previous_store_and_cleans_staging() {
        let dd = tmp("exchange");
        fake_store(&dd, "previous");
        let staging = dd.join(".rk-import-t");
        fake_staging(&staging, "imported");
        let enc = encode(&empty_plan()).unwrap();
        let lock = lock_existing_wal(&dd).unwrap().unwrap();
        let w = publish(&dd, &staging, "n1", &enc, true, Some(&lock), false).unwrap();
        let backup = w.replaced.unwrap();
        assert_eq!(
            fs::read_to_string(backup.join("marker")).unwrap(),
            "previous"
        );
        assert_eq!(
            fs::read_to_string(dd.join(STORE_SUBDIR).join("marker")).unwrap(),
            "imported"
        );
        assert!(!staging.exists());
        drop(fs::remove_dir_all(&dd));
    }

    #[test]
    fn without_force_a_concurrently_installed_store_is_never_replaced() {
        let dd = tmp("noreplace");
        // Another import published `store/` after this one's emptiness check.
        fake_store(&dd, "concurrent");
        let staging = dd.join(".rk-import-t");
        fake_staging(&staging, "imported");
        let enc = encode(&empty_plan()).unwrap();
        let e = publish(&dd, &staging, "n2", &enc, false, None, false).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        assert_eq!(
            fs::read_to_string(dd.join(STORE_SUBDIR).join("marker")).unwrap(),
            "concurrent"
        );
        assert!(
            fs::read_dir(&dd)
                .unwrap()
                .flatten()
                .all(|e| !e.file_name().to_string_lossy().contains("pre-import")),
            "nothing was swapped out"
        );
        // Nothing moved, so the staged copy (only the new store) was cleaned up.
        assert!(!staging.exists());

        // Into an absent `store/` the same call publishes.
        let dd2 = tmp("noreplace-fresh");
        let staging2 = dd2.join(".rk-import-t");
        fake_staging(&staging2, "imported");
        let w = publish(&dd2, &staging2, "n3", &enc, false, None, false).unwrap();
        assert!(w.replaced.is_none());
        assert_eq!(
            fs::read_to_string(dd2.join(STORE_SUBDIR).join("marker")).unwrap(),
            "imported"
        );
        drop(fs::remove_dir_all(&dd));
        drop(fs::remove_dir_all(&dd2));
    }

    /// Nothing named `store.pre-import-*` exists in `dd` (nothing was swapped out).
    fn nothing_swapped_out(dd: &Path) -> bool {
        fs::read_dir(dd)
            .unwrap()
            .flatten()
            .all(|e| !e.file_name().to_string_lossy().contains("pre-import"))
    }

    /// A server that starts after a forced import's lock check: `store/` was absent
    /// (so no WAL lock was taken), then the server creates and locks `store/wal`
    /// while the import stages. Publication must refuse, never exchange it.
    #[test]
    fn force_without_a_held_wal_lock_never_exchanges_a_store_that_appeared() {
        let dd = tmp("force-race");
        let enc = encode(&empty_plan()).unwrap();
        // The lock check of a forced import into a data dir without a store.
        let lock = lock_existing_wal(&dd).unwrap();
        assert!(lock.is_none());
        let staging = dd.join(".rk-import-t");
        fake_staging(&staging, "imported");
        // Meanwhile a server starts: creates `store/` and holds its WAL lock.
        let live = fake_store(&dd, "server");
        let server_lock = File::open(live.join(WAL_SUBDIR)).unwrap();
        rustix::fs::flock(&server_lock, FlockOperation::NonBlockingLockExclusive).unwrap();

        let e = publish(&dd, &staging, "n4", &enc, true, lock.as_ref(), false).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        assert!(e.to_string().contains("refusing to exchange"), "{e}");
        // The running server's store is untouched and still in place.
        assert_eq!(
            fs::read_to_string(dd.join(STORE_SUBDIR).join("marker")).unwrap(),
            "server"
        );
        assert!(nothing_swapped_out(&dd), "nothing was swapped out");
        assert!(
            !staging.exists(),
            "the untouched staged copy was cleaned up"
        );
        drop(server_lock);

        // The same holds through `install` for a forced import whose `store/` has no
        // lockable WAL: refused, the existing store kept in place.
        let dd2 = tmp("force-no-wal");
        let s = dd2.join(STORE_SUBDIR);
        fs::create_dir_all(&s).unwrap();
        fs::write(s.join("marker"), "walless").unwrap();
        let e = install(&dd2, &enc, true, true).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        assert_eq!(fs::read_to_string(s.join("marker")).unwrap(), "walless");
        assert!(nothing_swapped_out(&dd2));
        assert_eq!(
            entries(&dd2),
            [STORE_SUBDIR],
            "staging and the manifest removed"
        );
        assert!(!dd2.join(".rk-import-t").exists());
        drop(fs::remove_dir_all(&dd));
        drop(fs::remove_dir_all(&dd2));
    }

    /// A store that replaced the locked one before publication (the locked store was
    /// moved away and another `store/` put in its place) is never exchanged either.
    #[test]
    fn force_never_exchanges_a_store_other_than_the_locked_one() {
        let dd = tmp("force-replaced");
        let enc = encode(&empty_plan()).unwrap();
        fake_store(&dd, "locked");
        let lock = lock_existing_wal(&dd).unwrap().unwrap();
        assert!(lock.guards(&dd.join(STORE_SUBDIR)));
        fs::rename(dd.join(STORE_SUBDIR), dd.join("moved")).unwrap();
        fake_store(&dd, "other");
        assert!(!lock.guards(&dd.join(STORE_SUBDIR)));
        let staging = dd.join(".rk-import-t");
        fake_staging(&staging, "imported");
        fs::write(dd.join(MANIFEST_FILE), "previous manifest").unwrap();

        let e = publish(&dd, &staging, "n5", &enc, true, Some(&lock), false).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        assert_eq!(
            fs::read_to_string(dd.join(STORE_SUBDIR).join("marker")).unwrap(),
            "other"
        );
        // RC16FA-02-A: the manifest went in first and is rolled back with nothing kept.
        assert_eq!(
            fs::read_to_string(dd.join(MANIFEST_FILE)).unwrap(),
            "previous manifest"
        );
        assert!(nothing_swapped_out(&dd));
        assert!(!staging.exists());
        drop(fs::remove_dir_all(&dd));
    }

    #[test]
    fn every_newly_created_ancestor_and_its_existing_parent_are_synced() {
        let root = tmp("ancestors");
        let dd = root.join("a").join("b").join("data");
        let created = create_dir_chain(&dd).unwrap();
        assert_eq!(
            created,
            [root.join("a"), root.join("a").join("b"), dd.clone()]
        );
        assert!(dd.is_dir());
        assert_eq!(
            dirs_to_sync(&created),
            [
                dd.clone(),
                root.join("a").join("b"),
                root.join("a"),
                root.clone()
            ]
        );
        // An existing data dir creates (and needs) nothing beyond itself.
        assert!(create_dir_chain(&dd).unwrap().is_empty());
        assert!(dirs_to_sync(&[]).is_empty());
        assert_eq!(parent_of(Path::new("data")), PathBuf::from("."));

        // The whole install path through a missing ancestor chain.
        let dd2 = root.join("x").join("y").join("data");
        let enc = encode(&empty_plan()).unwrap();
        let w = install(&dd2, &enc, false, true).unwrap();
        assert!(w.replaced.is_none());
        assert!(dd2.join(STORE_SUBDIR).join(WAL_SUBDIR).is_dir());
        let mut only: Vec<String> = fs::read_dir(&dd2)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        only.sort();
        assert_eq!(
            only,
            [lock::INIT_LOCK_FILE, MANIFEST_FILE, STORE_SUBDIR],
            "staging and the pending marker removed"
        );
        let m = ClusterManifest::load(&dd2).unwrap();
        assert_eq!(m, import_manifest(&enc));
        assert!(is_import_manifest(&m));
        drop(fs::remove_dir_all(&root));
    }

    /// RC16FA-02-A/08-A: at every publication boundary the import holds `.init.lock`
    /// and the data dir's lock, the marker is durable, and the manifest precedes the
    /// store. A crash there leaves exactly that state, which a snapshot save refuses
    /// and a forced retry finishes.
    #[test]
    fn publication_boundaries_are_guarded_and_a_retry_finishes() {
        let enc = encode(&empty_plan()).unwrap();
        let cases: [(&str, &[&str]); 3] = [
            // Sorted, like `entries`.
            ("staged", &[IMPORT_PENDING_FILE]),
            ("manifest-placed", &[MANIFEST_FILE, IMPORT_PENDING_FILE]),
            (
                "store-placed",
                &[MANIFEST_FILE, IMPORT_PENDING_FILE, STORE_SUBDIR],
            ),
        ];
        for (crash_at, want) in cases {
            let dd = tmp(crash_at);
            let seen = std::rc::Rc::new(RefCell::new(Vec::new()));
            let log = std::rc::Rc::clone(&seen);
            BOUNDARY.with(|h| {
                *h.borrow_mut() = Some(Box::new(move |at: &str, d: &Path| {
                    assert!(!lockable(&d.join(lock::INIT_LOCK_FILE)), "{at}: init lock");
                    assert!(!lockable(d), "{at}: data dir lock");
                    log.borrow_mut().push(at.to_owned());
                    assert!(at != crash_at, "crash at {at}");
                }));
            });
            let r = catch_unwind(AssertUnwindSafe(|| install(&dd, &enc, false, true)));
            BOUNDARY.with(|h| h.borrow_mut().take());
            assert!(r.is_err(), "{crash_at}: the crash happened: {r:?}");
            assert_eq!(seen.borrow().last().map(String::as_str), Some(crash_at));
            assert_eq!(entries(&dd), want, "{crash_at}");
            assert!(marker::inherited(&dd).unwrap());
            let out = dd.with_extension("rksnap");
            let opts = rk_raft_store_snapshot::SaveOptions::default();
            let e = rk_raft_store_snapshot::save_checkpoint_only(&dd, &out, u64::MAX, &opts)
                .unwrap_err();
            assert!(
                e.to_string().contains(IMPORT_PENDING_FILE),
                "{crash_at}: {e}"
            );
            assert!(!out.exists());
            // Unforced, the leftover is refused; forced, the retry finishes.
            assert_eq!(
                install(&dd, &enc, false, true).unwrap_err().kind(),
                ErrorKind::Refused
            );
            install(&dd, &enc, true, true).unwrap();
            assert!(!dd.join(IMPORT_PENDING_FILE).exists(), "{crash_at}");
            assert_eq!(ClusterManifest::load(&dd).unwrap(), import_manifest(&enc));
            assert!(dd.join(STORE_SUBDIR).join(WAL_SUBDIR).is_dir());
            drop(fs::remove_dir_all(&dd));
        }
    }

    /// RC16FA-08-A: a held `.init.lock` (a server initializing), data-dir lock (a
    /// snapshot operation, a restored-store open or another import) or parent lock (a
    /// forced restore) refuses the import before anything is published.
    #[test]
    fn a_held_lock_refuses_the_import() {
        let enc = encode(&empty_plan()).unwrap();
        for which in ["init", "dir", "parent"] {
            let root = tmp(&format!("held-{which}"));
            let dd = root.join("data");
            fs::create_dir_all(&dd).unwrap();
            let p = match which {
                "init" => {
                    fs::write(dd.join(lock::INIT_LOCK_FILE), b"").unwrap();
                    dd.join(lock::INIT_LOCK_FILE)
                }
                "dir" => dd.clone(),
                _ => root.clone(),
            };
            let holder = File::open(&p).unwrap();
            rustix::fs::flock(&holder, FlockOperation::NonBlockingLockExclusive).unwrap();
            let e = install(&dd, &enc, false, true).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Refused, "{which}: {e}");
            assert!(e.to_string().contains("retry"), "{which}: {e}");
            assert!(entries(&dd).is_empty(), "{which}: nothing published");
            drop(holder);
            install(&dd, &enc, false, true).unwrap();
            drop(fs::remove_dir_all(&root));
        }
    }

    /// RC16FA-02-B: only a verified marker is reused and removed; any other entry at
    /// the marker path refuses the import and is left exactly as it was.
    #[test]
    fn an_unrelated_entry_at_the_marker_path_is_never_touched() {
        let enc = encode(&empty_plan()).unwrap();
        let root = tmp("marker");
        let precious = root.join("precious.json");
        fs::write(&precious, b"{\"items\": []}").unwrap();
        type Setup = fn(&Path, &Path);
        let setups: [(&str, Setup); 5] = [
            ("other-bytes", |m, _| fs::write(m, b"not a marker").unwrap()),
            ("symlink", |m, p| std::os::unix::fs::symlink(p, m).unwrap()),
            ("directory", |m, _| fs::create_dir(m).unwrap()),
            ("hard-link", |m, p| {
                fs::write(p, marker::TEXT).unwrap();
                fs::hard_link(p, m).unwrap();
            }),
            ("longer", |m, _| {
                fs::write(m, [marker::TEXT, b"x"].concat()).unwrap();
            }),
        ];
        for (name, setup) in setups {
            let dd = root.join(name);
            fs::create_dir_all(&dd).unwrap();
            let m = dd.join(IMPORT_PENDING_FILE);
            setup(&m, &precious);
            let before = (
                fs::symlink_metadata(&m).unwrap().file_type(),
                fs::read(&precious).unwrap(),
            );
            let e = install(&dd, &enc, true, true).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Refused, "{name}: {e}");
            assert_eq!(entries(&dd), [IMPORT_PENDING_FILE], "{name}");
            let after = (
                fs::symlink_metadata(&m).unwrap().file_type(),
                fs::read(&precious).unwrap(),
            );
            assert_eq!(before, after, "{name}");
            if name == "other-bytes" {
                assert_eq!(fs::read(&m).unwrap(), b"not a marker");
            }
            fs::write(&precious, b"{\"items\": []}").unwrap();
        }
        // A marker an interrupted import left is reused, then removed.
        let dd = root.join("verified");
        fs::create_dir_all(&dd).unwrap();
        fs::write(dd.join(IMPORT_PENDING_FILE), marker::TEXT).unwrap();
        install(&dd, &enc, true, true).unwrap();
        assert_eq!(entries(&dd), [MANIFEST_FILE, STORE_SUBDIR]);
        drop(fs::remove_dir_all(&root));
    }
}
