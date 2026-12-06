//! Writes a [`Plan`] as the store of a `rustkube-server-single` data dir:
//!
//! ```text
//! <data-dir>/store/checkpoints/checkpoint-00000000000000000001.chk   RKCK v2, term 1, index 1
//! <data-dir>/store/wal/                                              empty, 0700
//! ```
//!
//! exactly the layout the server's durable `RaftStore::open_linux` recovers from: it
//! loads the checkpoint (every key with its revisions, the head revision and the
//! compaction floor) and starts the empty WAL after index 1.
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
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use rk_raft_store::{
    CheckpointMeta, CheckpointStore, DirCheckpointOptions, DirCheckpointStore, RaftConfig,
    decode_checkpoint, encode_checkpoint,
};
use rk_store_api::Revision;
use rustix::fs::{FlockOperation, RenameFlags};

use super::plan::Plan;
use super::{Error, ErrorKind};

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
}

/// Where the import went.
#[derive(Debug)]
pub struct Written {
    /// The previous store, when `--force` replaced one.
    pub replaced: Option<PathBuf>,
    /// The replaced store held a byte-identical checkpoint.
    pub previous_identical: bool,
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

/// Encodes `plan` as an RKCK checkpoint and decodes it back with the store's own
/// decoder (the exact checks every open runs). Refused when the checkpoint exceeds
/// [`server_max_checkpoint_bytes`].
pub fn encode(plan: &Plan) -> Result<Encoded, Error> {
    encode_with_limit(plan, server_max_checkpoint_bytes())
}

fn encode_with_limit(plan: &Plan, max: u64) -> Result<Encoded, Error> {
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
    Ok(Encoded { bytes, sha256 })
}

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
        Ok(_) => fs::read_dir(dir)
            .map(|mut it| it.next().is_some())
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
    if inspect(data_dir)? && !force {
        return Err(Error::new(
            ErrorKind::Refused,
            format!(
                "data dir `{}` is not empty: refusing to overwrite it (pass --force to replace its store; the old one is kept as store.pre-import-*)",
                data_dir.display()
            ),
        ));
    }
    let created = create_dir_chain(data_dir)?;
    // Held until publication: the only licence to exchange an existing store.
    let wal_lock = lock_existing_wal(data_dir)?;
    let n = nonce();
    let staging = data_dir.join(format!(".rk-import-{n}"));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .map_err(|e| io_err("create directory", &staging, &e))?;
    if let Err(e) = stage(&staging, enc, allow_volatile) {
        // Nothing was published: staging holds only the new store.
        drop(fs::remove_dir_all(&staging));
        return Err(e);
    }
    let written = publish(data_dir, &staging, &n, enc, force, wal_lock.as_ref())?;
    drop(wal_lock);
    sync_dir(data_dir)?;
    for d in dirs_to_sync(&created) {
        sync_dir(&d)?;
    }
    Ok(written)
}

/// How a failed [`swap`] left the staging directory.
enum SwapError {
    /// Nothing moved: staging still holds the new store (safe to delete).
    Untouched(Error),
    /// The previous store was swapped into staging: it must never be deleted.
    PreviousInStaging(Error),
}

/// Moves `staging/store` into place and cleans up `staging` — except when the swap
/// left the previous store in it, which is then preserved and reported. `lock` is
/// the WAL lock [`install`] took before staging (`None` when there was no store).
fn publish(
    data_dir: &Path,
    staging: &Path,
    n: &str,
    enc: &Encoded,
    force: bool,
    lock: Option<&WalLock>,
) -> Result<Written, Error> {
    match swap(data_dir, &staging.join(STORE_SUBDIR), n, enc, force, lock) {
        Ok(w) => {
            // Both paths moved `staging/store` out: only an empty directory remains.
            drop(fs::remove_dir(staging));
            Ok(w)
        }
        Err(SwapError::Untouched(e)) => {
            drop(fs::remove_dir_all(staging));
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
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

    use super::*;
    use crate::migrate::plan::Report;
    use rk_store_api::INITIAL_REVISION;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "rk-migrate-write-{name}-{}-{}",
            std::process::id(),
            nonce()
        ));
        drop(fs::remove_dir_all(&d));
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

    /// A store directory with a marker file, as `<dir>/store`.
    fn fake_store(dir: &Path, marker: &str) -> PathBuf {
        let s = dir.join(STORE_SUBDIR);
        fs::create_dir_all(s.join(CHECKPOINT_SUBDIR)).unwrap();
        fs::create_dir_all(s.join(WAL_SUBDIR)).unwrap();
        fs::write(s.join("marker"), marker).unwrap();
        s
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
        fake_store(&staging, "imported");
        // A non-empty directory already at the backup name makes rename(2) fail.
        let n = "fixed";
        let backup = dd.join(format!("{STORE_SUBDIR}.pre-import-{n}"));
        fs::create_dir_all(backup.join("occupied")).unwrap();
        let enc = encode(&empty_plan()).unwrap();

        let lock = lock_existing_wal(&dd).unwrap().unwrap();
        let e = publish(&dd, &staging, n, &enc, true, Some(&lock)).unwrap_err();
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
        fake_store(&staging, "imported");
        let enc = encode(&empty_plan()).unwrap();
        let lock = lock_existing_wal(&dd).unwrap().unwrap();
        let w = publish(&dd, &staging, "n1", &enc, true, Some(&lock)).unwrap();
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
        fake_store(&staging, "imported");
        let enc = encode(&empty_plan()).unwrap();
        let e = publish(&dd, &staging, "n2", &enc, false, None).unwrap_err();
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
        fake_store(&staging2, "imported");
        let w = publish(&dd2, &staging2, "n3", &enc, false, None).unwrap();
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
        fake_store(&staging, "imported");
        // Meanwhile a server starts: creates `store/` and holds its WAL lock.
        let live = fake_store(&dd, "server");
        let server_lock = File::open(live.join(WAL_SUBDIR)).unwrap();
        rustix::fs::flock(&server_lock, FlockOperation::NonBlockingLockExclusive).unwrap();

        let e = publish(&dd, &staging, "n4", &enc, true, lock.as_ref()).unwrap_err();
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
        let left: Vec<_> = fs::read_dir(&dd2).unwrap().flatten().collect();
        assert_eq!(left.len(), 1, "staging removed: {left:?}");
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
        fake_store(&staging, "imported");

        let e = publish(&dd, &staging, "n5", &enc, true, Some(&lock)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
        assert_eq!(
            fs::read_to_string(dd.join(STORE_SUBDIR).join("marker")).unwrap(),
            "other"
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
        let only: Vec<_> = fs::read_dir(&dd2).unwrap().flatten().collect();
        assert_eq!(only.len(), 1, "staging removed: {only:?}");
        drop(fs::remove_dir_all(&root));
    }
}
