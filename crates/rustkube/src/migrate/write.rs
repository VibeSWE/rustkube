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
//! The store is built in a `0700` staging directory inside the data dir, published
//! through `rk-raft-store`'s own atomic, `fsync`ed checkpoint publication, decoded back
//! with the store's own decoder, and only then moved into place: with `rename(2)`
//! into an absent `store/`, or — with `--force` — `renameat2(RENAME_EXCHANGE)` with the
//! existing one (kept as `store.pre-import-<nonce>`, never deleted) while holding the
//! existing WAL directory's `flock`, so a running server (which holds that lock) is
//! never swapped out from under.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use rk_raft_store::{
    CheckpointMeta, CheckpointStore, DirCheckpointOptions, DirCheckpointStore, decode_checkpoint,
    encode_checkpoint,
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

/// Encodes `plan` as an RKCK checkpoint and decodes it back with the store's own
/// decoder (the exact checks every open runs).
pub fn encode(plan: &Plan) -> Result<Encoded, Error> {
    let meta = CheckpointMeta {
        term: IMPORT_TERM,
        applied_index: IMPORT_INDEX,
        current_rev: Revision(plan.head_rev),
        compacted_rev: Revision(plan.compacted_rev),
    };
    let mut bytes = Vec::new();
    encode_checkpoint(&meta, &mut plan.entries.iter(), &mut bytes)
        .map_err(|e| Error::new(ErrorKind::Io, format!("encode checkpoint: {e}")))?;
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

/// Takes the exclusive `flock` the running store holds on its WAL directory.
fn lock_existing_wal(data_dir: &Path) -> Result<Option<File>, Error> {
    let wal = data_dir.join(STORE_SUBDIR).join(WAL_SUBDIR);
    let f = match File::open(&wal) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err("open", &wal, &e)),
    };
    match rustix::fs::flock(&f, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(f)),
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
    let back = cs
        .read(
            IMPORT_INDEX,
            u64::try_from(enc.bytes.len()).unwrap_or(u64::MAX),
        )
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
    if inspect(data_dir)? && !force {
        return Err(Error::new(
            ErrorKind::Refused,
            format!(
                "data dir `{}` is not empty: refusing to overwrite it (pass --force to replace its store; the old one is kept as store.pre-import-*)",
                data_dir.display()
            ),
        ));
    }
    mkdir_private(data_dir)?;
    let _wal_lock = lock_existing_wal(data_dir)?;
    let n = nonce();
    let staging = data_dir.join(format!(".rk-import-{n}"));
    mkdir_private(&staging)?;
    let result =
        stage(&staging, enc, allow_volatile).and_then(|staged| swap(data_dir, &staged, &n, enc));
    drop(fs::remove_dir_all(&staging));
    let written = result?;
    sync_dir(data_dir)?;
    Ok(written)
}

fn swap(data_dir: &Path, staged: &Path, n: &str, enc: &Encoded) -> Result<Written, Error> {
    let target = data_dir.join(STORE_SUBDIR);
    let exists = fs::symlink_metadata(&target).is_ok();
    let flags = if exists {
        RenameFlags::EXCHANGE
    } else {
        RenameFlags::NOREPLACE
    };
    rustix::fs::renameat_with(rustix::fs::CWD, staged, rustix::fs::CWD, &target, flags)
        .map_err(|e| io_err("move the imported store into", &target, &e.into()))?;
    if !exists {
        return Ok(Written {
            replaced: None,
            previous_identical: false,
        });
    }
    // `staged` now names the previous store.
    let backup = data_dir.join(format!("{STORE_SUBDIR}.pre-import-{n}"));
    fs::rename(staged, &backup).map_err(|e| io_err("keep the previous store as", &backup, &e))?;
    let previous_identical = previous_identical(&backup, enc);
    Ok(Written {
        replaced: Some(backup),
        previous_identical,
    })
}
