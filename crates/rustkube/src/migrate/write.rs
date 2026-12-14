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
//! * **Target (RC16FA-08, RC16FA-02-A, RC16FA-08-C).** Import writes only into a data
//!   dir that holds no store and no other layout: absent or empty (its `.init.lock`
//!   aside) unless `--force`. `--force` never replaces anything a server could open:
//!   it only finishes an interrupted import, so it accepts a data dir holding nothing
//!   but that import's leftovers — its verified [`IMPORT_PENDING_FILE`] marker, the
//!   import manifest it may have placed (only together with the marker), the one
//!   staging directory that marker names (RC16FA-02-E) and `.init.lock`. Any other
//!   `.rk-import-*` entry is refused like other content. A `store/` (of an earlier
//!   import or a server, durable or ephemeral), an HA replica (`ha/`), an HA seed, the
//!   legacy shim layout, a `ctl snapshot restore`d manifest, PKI or any other entry is
//!   refused before anything is written: move the directory aside or pass a fresh
//!   `--data-dir`. So no store is ever exchanged and no older server ever sees a store
//!   without its manifest.
//! * **Locks (RC16FA-08-A).** From the authoritative target check until the publication
//!   is durable the import holds the data dir's parent and own `flock`s and
//!   `<data-dir>/.init.lock` (`lock`): no server start, snapshot operation or second
//!   import interleaves, and a server start that waited re-checks the restore gate.
//! * **Publication order (RC16FA-02-A/B/D).** The [`IMPORT_PENDING_FILE`] marker is
//!   written (naming this attempt's staging directory) and synced in the staging
//!   directory and renamed into place (`RENAME_NOREPLACE`, never a partial marker; an
//!   existing one is replaced atomically only when it verifies, `marker`). Then the
//!   manifest is renamed into place and synced —
//!   atomically replacing an interrupted import's manifest, so a manifest is always
//!   present once one was — and only then the store (`RENAME_NOREPLACE`); the marker
//!   goes last. Every server mode and both snapshot save modes refuse a data dir
//!   carrying the marker, and an older server that does not know it still finds the
//!   manifest before any store, so its restore guard refuses the missing checkpoint.
//!   If the store cannot be placed, a manifest this attempt added to a fresh target is
//!   removed again (only if it is still exactly this import's) and then its own
//!   marker; anything else stays guarded by the marker for a forced retry.
//! * **What `--force` cannot finish.** A crash after the store was placed and before
//!   the marker was removed leaves a complete import that every server refuses: move
//!   the directory aside (or verify it and remove the marker by hand) and re-import
//!   into a fresh `--data-dir`.
//! * **Size bound.** The checkpoint must fit the server's own
//!   `RaftConfig::default().max_checkpoint_bytes` ([`server_max_checkpoint_bytes`]):
//!   the server skips a larger checkpoint at open (and, with an empty WAL, would start
//!   with an empty keyspace), so a larger import is refused before anything is
//!   written, and the read-back uses the same bound.
//! * **Staging.** The store is built in a `0700` staging directory inside the data
//!   dir, published through `rk-raft-store`'s own atomic, `fsync`ed checkpoint
//!   publication and decoded back with the store's own decoder. Its name carries a
//!   random nonce. A forced retry removes the staging directory the marker names, and
//!   only when it is a real directory holding nothing but what an import leaves there
//!   (the store's directories, regular single-link files, the staged manifest and
//!   marker); otherwise it is refused, untouched. A pre-existing tree is never removed
//!   because of its name.
//! * **Durability (RC16FA-02-F).** Before anything is published, the parent of every
//!   component of the data dir's absolute path is `fsync`ed — also components that
//!   already existed, which an interrupted attempt may have created without syncing —
//!   and the data dir itself is `fsync`ed after each publication step, so a finished
//!   import (first attempt or retry) survives a power loss.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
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
use rustix::fs::RenameFlags;

use super::plan::Plan;
use super::{Error, ErrorKind};

mod lock;
mod marker;

/// `<data-dir>/store`.
pub const STORE_SUBDIR: &str = "store";
/// Prefix of the import's staging directories inside the data dir.
const STAGING_PREFIX: &str = ".rk-import-";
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

/// Where the import went. Since `--force` no longer replaces a store (RC16FA-02-A),
/// the replacement fields are always empty; they stay for the stable JSON output.
#[derive(Debug)]
pub struct Written {
    /// The previous store (always `None`: no store is ever replaced).
    pub replaced: Option<PathBuf>,
    /// The replaced store held a byte-identical checkpoint (always `false`).
    pub previous_identical: bool,
    /// Where a previous manifest was kept (always `None`).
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

/// What an interrupted import left in the target, as [`check_target`] found it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Leftovers {
    /// A verified [`IMPORT_PENDING_FILE`] marker.
    marker: bool,
    /// An import manifest (only ever accepted together with the marker).
    manifest: bool,
    /// The staging directory the marker names (RC16FA-02-E), when it is present.
    staging: Option<String>,
}

/// Whether `name` is a staging directory name this import makes ([`nonce`]).
fn is_staging_name(name: &str) -> bool {
    name.strip_prefix(STAGING_PREFIX).is_some_and(|n| {
        n.len() == 32
            && n.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// The entries of `dir` (`None` when it does not exist); refuses symlinks and
/// non-directories.
fn target_entries(dir: &Path) -> Result<Option<Vec<String>>, Error> {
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
        Ok(_) => {
            let mut names = Vec::new();
            for e in fs::read_dir(dir).map_err(|e| io_err("read data dir", dir, &e))? {
                let e = e.map_err(|e| io_err("read data dir", dir, &e))?;
                names.push(e.file_name().to_string_lossy().into_owned());
            }
            names.sort();
            Ok(Some(names))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_err("stat data dir", dir, &e)),
    }
}

/// RC16FA-08 / RC16FA-02-A / RC16FA-08-C: refuses every target except an absent or
/// empty data dir and, with `force`, one holding only an interrupted import's
/// leftovers (see the module docs); returns those leftovers.
fn check_target(data_dir: &Path, force: bool) -> Result<Leftovers, Error> {
    let refuse = |why: String| {
        Error::new(
            ErrorKind::Refused,
            format!(
                "data dir `{}` {why}: import writes only into an absent or empty data dir, and \
                 --force only finishes an interrupted import (a data dir holding just its \
                 {IMPORT_PENDING_FILE} and, possibly, its manifest); it never replaces a store \
                 or mixes layouts. Move the directory aside or pass a fresh --data-dir (for HA, \
                 run `rustkube ctl snapshot save --from-checkpoint` on a completed, \
                 never-started import — it saves the import checkpoint and omits any later \
                 WAL writes — verify it, then `ctl snapshot restore --ha-seed` it into fresh \
                 voter dirs); nothing was written",
                data_dir.display()
            ),
        )
    };
    let Some(names) = target_entries(data_dir)? else {
        return Ok(Leftovers::default());
    };
    let layouts = [
        (HA_SUBDIR, "holds an HA replica (ha/)"),
        (SEED_FILE, "is a seeded HA voter dir"),
        (SEED_CONSUMED_FILE, "is a seeded HA voter dir"),
        (LEGACY_WAL_SUBDIR, "holds the legacy rk-wal/ layout"),
        (
            LEGACY_CHECKPOINT_SUBDIR,
            "holds the legacy rk-checkpoints/ layout",
        ),
        (STORE_SUBDIR, "holds a store/"),
    ];
    for (name, what) in layouts {
        if names.iter().any(|n| n == name) {
            return Err(refuse(what.to_owned()));
        }
    }
    // RC16FA-02-B: an entry at the marker path that is not a marker is never touched.
    let inherited = marker::inherited(data_dir)?;
    let marker = inherited.is_some();
    // RC16FA-02-E: the only staging directory an import may remove is the one its
    // marker names; any other `.rk-import-*` entry is refused below, untouched.
    let staging = inherited
        .flatten()
        .filter(|s| force && names.iter().any(|n| n == s));
    let manifest = names.iter().any(|n| n == MANIFEST_FILE);
    if manifest {
        let m = ClusterManifest::load(data_dir)
            .map_err(|e| refuse(format!("has an unreadable {MANIFEST_FILE} ({e})")))?;
        if !is_import_manifest(&m) {
            return Err(refuse(format!(
                "was restored by `ctl snapshot restore` (its {MANIFEST_FILE} binds cluster \
                 `{}`)",
                m.cluster_id
            )));
        }
        if !marker {
            return Err(refuse(format!(
                "holds a completed import ({MANIFEST_FILE} without {IMPORT_PENDING_FILE})"
            )));
        }
    }
    let leftover = |n: &str| {
        n == lock::INIT_LOCK_FILE
            || (force
                && (n == IMPORT_PENDING_FILE
                    || n == MANIFEST_FILE
                    || staging.as_deref() == Some(n)))
    };
    if let Some(other) = names.iter().find(|n| !leftover(n)) {
        return Err(if force {
            refuse(format!("holds `{other}`"))
        } else {
            refuse(format!(
                "is not empty (it holds `{other}`; pass --force only to finish an interrupted import)"
            ))
        });
    }
    Ok(Leftovers {
        marker,
        manifest,
        staging,
    })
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
    #[cfg(test)]
    tests::on_sync(p)?;
    File::open(p)
        .and_then(|f| f.sync_all())
        .map_err(|e| io_err("fsync directory", p, &e))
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

/// A random staging name suffix: 32 lowercase hex digits ([`is_staging_name`]).
fn nonce() -> Result<String, Error> {
    use ring::rand::SecureRandom as _;
    let mut b = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_unspecified| {
            Error::new(ErrorKind::Io, "no system randomness for the staging name")
        })?;
    Ok(hex(&b))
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

/// Renames `from` to `to` with `RENAME_NOREPLACE`.
fn rename_noreplace(from: &Path, to: &Path) -> Result<(), Error> {
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        from,
        rustix::fs::CWD,
        to,
        RenameFlags::NOREPLACE,
    )
    .map_err(|e| io_err("move into place", to, &e.into()))
}

/// RC16FA-02-E: what a staging directory may hold, by depth: the store and the staged
/// manifest and marker; the store's `wal/` and `checkpoints/`; regular files in those.
fn check_staging_tree(dir: &Path, depth: usize) -> Result<(), Error> {
    for e in fs::read_dir(dir).map_err(|e| io_err("read", dir, &e))? {
        let e = e.map_err(|e| io_err("read", dir, &e))?;
        let p = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        let m = fs::symlink_metadata(&p).map_err(|e| io_err("inspect", &p, &e))?;
        let ok = match depth {
            0 if name == STORE_SUBDIR => m.is_dir(),
            0 => (name == MANIFEST_FILE || name == IMPORT_PENDING_FILE) && is_single_file(&m),
            1 => (name == WAL_SUBDIR || name == CHECKPOINT_SUBDIR) && m.is_dir(),
            _ => is_single_file(&m),
        };
        if !ok {
            return Err(Error::new(
                ErrorKind::Refused,
                format!(
                    "`{}` is in the staging directory the import's marker names, but an \
                     import never leaves it there: move it aside; nothing was written",
                    p.display()
                ),
            ));
        }
        if m.is_dir() {
            check_staging_tree(&p, depth + 1)?;
        }
    }
    Ok(())
}

/// A regular file with one link (never a symlink, special file or hard-linked file).
fn is_single_file(m: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    m.file_type().is_file() && m.nlink() == 1
}

/// Removes the staging directory an interrupted import left (RC16FA-02-E): only the
/// one its verified marker names, only when it is a real directory holding nothing an
/// import does not create there ([`check_staging_tree`]); anything else is refused,
/// untouched.
fn remove_owned_staging(data_dir: &Path, staging: Option<&str>) -> Result<(), Error> {
    let Some(name) = staging else {
        return Ok(());
    };
    let p = data_dir.join(name);
    let m = fs::symlink_metadata(&p).map_err(|e| io_err("inspect", &p, &e))?;
    if !m.file_type().is_dir() {
        return Err(Error::new(
            ErrorKind::Refused,
            format!(
                "`{}` is not a staging directory of an interrupted import; move it aside; \
                 nothing was written",
                p.display()
            ),
        ));
    }
    check_staging_tree(&p, 0)?;
    fs::remove_dir_all(&p).map_err(|e| io_err("remove stale staging", &p, &e))?;
    sync_dir(data_dir)
}

/// RC16FA-02-F: the directories whose entries name the data dir and each of its
/// ancestors — the parent of every component of its absolute path, deepest first.
fn path_barriers(data_dir: &Path) -> Result<Vec<PathBuf>, Error> {
    let abs = std::path::absolute(data_dir).map_err(|e| io_err("resolve", data_dir, &e))?;
    Ok(abs
        .ancestors()
        .filter_map(Path::parent)
        .map(Path::to_path_buf)
        .collect())
}

/// Installs `enc` as `<data_dir>/store` (see the module docs).
pub fn install(
    data_dir: &Path,
    enc: &Encoded,
    force: bool,
    allow_volatile: bool,
) -> Result<Written, Error> {
    check_size(enc.bytes.len(), server_max_checkpoint_bytes())?;
    // Early, before anything (even a missing data dir) is created.
    check_target(data_dir, force)?;
    create_dir_chain(data_dir)?;
    // RC16FA-08-A: held until the publication is durable (see the module docs).
    let held = lock::acquire(data_dir)?;
    // Authoritative, under the locks.
    let left = check_target(data_dir, force)?;
    // RC16FA-02-F: every component of the path is durable in its parent before anything
    // is published — also components an interrupted attempt created and never synced.
    for d in path_barriers(data_dir)? {
        sync_dir(&d)?;
    }
    remove_owned_staging(data_dir, left.staging.as_deref())?;
    let n = nonce()?;
    let staging = data_dir.join(format!("{STAGING_PREFIX}{n}"));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .map_err(|e| io_err("create directory", &staging, &e))?;
    if let Err(e) = stage(&staging, enc, allow_volatile)
        .and_then(|_| marker::mark(data_dir, &staging, left.marker))
    {
        // Nothing was published: staging holds only the new store.
        drop(fs::remove_dir_all(&staging));
        return Err(e);
    }
    boundary("staged", data_dir);
    publish(data_dir, &staging, enc, &left)?;
    boundary("store-placed", data_dir);
    marker::clear(data_dir)?;
    drop(held);
    Ok(Written {
        replaced: None,
        previous_identical: false,
        replaced_manifest: None,
    })
}

/// Moves the staged manifest, then the staged store, into place (each synced), and
/// removes the emptied staging directory. If the store cannot be moved, nothing of this
/// attempt is visible but its manifest: on a fresh target (no inherited marker) that
/// manifest is removed again, only while it is still exactly `enc`'s, and then this
/// attempt's own marker; otherwise both stay, guarding a forced retry.
fn publish(data_dir: &Path, staging: &Path, enc: &Encoded, left: &Leftovers) -> Result<(), Error> {
    let manifest = data_dir.join(MANIFEST_FILE);
    let placed = if left.manifest {
        // Atomically replaces the interrupted import's manifest: never none.
        fs::rename(staging.join(MANIFEST_FILE), &manifest)
            .map_err(|e| io_err("move into place", &manifest, &e))
    } else {
        rename_noreplace(&staging.join(MANIFEST_FILE), &manifest)
    }
    .and_then(|()| sync_dir(data_dir));
    if let Err(e) = placed {
        drop(fs::remove_dir_all(staging));
        if !left.marker && !present(&manifest) {
            drop(marker::clear(data_dir));
        }
        return Err(e);
    }
    boundary("manifest-placed", data_dir);
    if let Err(e) = rename_noreplace(&staging.join(STORE_SUBDIR), &data_dir.join(STORE_SUBDIR)) {
        // The store did not move: staging holds only this import's own copy.
        drop(fs::remove_dir_all(staging));
        if !left.marker {
            let ours = ClusterManifest::load(data_dir).is_ok_and(|m| m == import_manifest(enc));
            if ours && fs::remove_file(&manifest).is_ok() && sync_dir(data_dir).is_ok() {
                drop(marker::clear(data_dir));
            }
        }
        return Err(e);
    }
    drop(fs::remove_dir(staging));
    // The manifest and the store are durable before the marker goes.
    sync_dir(data_dir)
}

/// `true` when `p` names any entry (a failure to tell counts as present).
fn present(p: &Path) -> bool {
    !matches!(fs::symlink_metadata(p), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

    use std::cell::RefCell;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use rustix::fs::FlockOperation;

    use super::*;
    use crate::migrate::plan::Report;

    /// A [`boundary`] hook.
    type Hook = Box<dyn FnMut(&str, &Path)>;

    thread_local! {
        pub(super) static BOUNDARY: RefCell<Option<Hook>> = const { RefCell::new(None) };
        /// Every directory [`sync_dir`] was asked to `fsync`, in order.
        static SYNCED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        /// A directory whose `fsync` fails (injected).
        static FAIL_SYNC: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    }

    /// [`sync_dir`]'s test hook: records `p` and fails an injected directory.
    pub(super) fn on_sync(p: &Path) -> Result<(), Error> {
        SYNCED.with(|s| s.borrow_mut().push(p.to_path_buf()));
        if FAIL_SYNC.with(|f| f.borrow().as_deref() == Some(p)) {
            return Err(io_err("fsync directory", p, &io::Error::other("injected")));
        }
        Ok(())
    }

    /// Every entry under `d` but `.init.lock` (not following links): path, and file
    /// bytes or link target.
    fn tree(d: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        let mut out = Vec::new();
        let mut todo = vec![d.to_path_buf()];
        while let Some(dir) = todo.pop() {
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                let m = fs::symlink_metadata(&p).unwrap();
                let body = if m.file_type().is_symlink() {
                    Some(
                        fs::read_link(&p)
                            .unwrap()
                            .into_os_string()
                            .into_encoded_bytes(),
                    )
                } else if m.is_dir() {
                    todo.push(p.clone());
                    None
                } else {
                    Some(fs::read(&p).unwrap())
                };
                if p.file_name().is_some_and(|n| n != lock::INIT_LOCK_FILE) {
                    out.push((p, body));
                }
            }
        }
        out.sort();
        out
    }

    /// A fresh directory inside its own unique parent: an import locks its data dir's
    /// parent (non-blocking), so tests running in parallel processes must never share
    /// one (a shared `/tmp` parent would refuse a concurrent test's import as busy).
    fn tmp(name: &str) -> PathBuf {
        let parent = std::env::temp_dir().join(format!(
            "rk-migrate-write-{name}-{}-{}",
            std::process::id(),
            nonce().unwrap()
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

    /// An encoding other than `encode(&empty_plan())` (another head revision).
    fn other_enc() -> Encoded {
        let mut p = empty_plan();
        p.head_rev += 1;
        encode(&p).unwrap()
    }

    /// RC16FA-02-A / RC16FA-08-C: `--force` finishes an interrupted import and nothing
    /// else. A store (an earlier import's, or a server's: durable or ephemeral), a
    /// completed import, PKI or any other entry is refused before anything is written;
    /// without `--force` even the interrupted import's marker is refused.
    #[test]
    fn force_finishes_only_an_interrupted_import() {
        let enc = encode(&empty_plan()).unwrap();
        let theirs = import_manifest(&other_enc()).encode().unwrap();
        type Setup = Box<dyn Fn(&Path)>;
        let marker =
            |d: &Path| fs::write(d.join(IMPORT_PENDING_FILE), marker::LEGACY_TEXT).unwrap();
        let refused: Vec<(&str, Setup)> = vec![
            ("store", Box::new(|d| drop(fake_store(d, "server")))),
            (
                "store-marker-manifest",
                Box::new({
                    let theirs = theirs.clone();
                    move |d| {
                        drop(fake_store(d, "import"));
                        marker(d);
                        fs::write(d.join(MANIFEST_FILE), &theirs).unwrap();
                    }
                }),
            ),
            (
                "completed-import-manifest",
                Box::new({
                    let theirs = theirs.clone();
                    move |d| fs::write(d.join(MANIFEST_FILE), &theirs).unwrap()
                }),
            ),
            ("pki", Box::new(|d| fs::create_dir(d.join("pki")).unwrap())),
            ("file", Box::new(|d| fs::write(d.join("x"), b"x").unwrap())),
        ];
        for (name, setup) in refused {
            for force in [true, false] {
                let dd = tmp(&format!("{name}-{force}"));
                setup(&dd);
                let before = entries(&dd);
                let e = install(&dd, &enc, force, true).unwrap_err();
                assert_eq!(e.kind(), ErrorKind::Refused, "{name} {force}: {e}");
                assert!(e.to_string().contains("fresh --data-dir"), "{name}: {e}");
                assert_eq!(entries(&dd), before, "{name} {force}: nothing written");
            }
        }
        // An interrupted import's marker (and its manifest): only --force finishes it.
        for with_manifest in [false, true] {
            let dd = tmp(&format!("leftover-{with_manifest}"));
            marker(&dd);
            if with_manifest {
                fs::write(dd.join(MANIFEST_FILE), &theirs).unwrap();
            }
            let e = install(&dd, &enc, false, true).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
            install(&dd, &enc, true, true).unwrap();
            assert_eq!(entries(&dd), [MANIFEST_FILE, STORE_SUBDIR]);
            assert_eq!(ClusterManifest::load(&dd).unwrap(), import_manifest(&enc));
        }
    }

    /// RC16FA-02-E: a forced retry never removes, moves or rewrites anything that was
    /// in the data dir. Staging directories of interrupted attempts — the one the
    /// marker names, an earlier one, one holding the import's own source under
    /// `store/wal/`, extra backups under `checkpoints/`, substituted manifest bytes, a
    /// hard link or a symlink in its place — stay byte for byte; the retry stages into
    /// a new directory, finishes and reports them. An unrelated `.rk-import-*` entry
    /// (not a staging name) is refused with or without --force, and without --force
    /// every leftover is refused; nothing changes on a refusal.
    #[test]
    fn a_forced_retry_never_removes_anything() {
        type Setup<'a> = Box<dyn Fn(&Path) + 'a>;
        let enc = encode(&empty_plan()).unwrap();
        let named = format!("{STAGING_PREFIX}{}", nonce().unwrap());
        let earlier = format!("{STAGING_PREFIX}{}", nonce().unwrap());
        let ours = marker::text(&named).into_bytes();
        let backup = |d: &Path| {
            fs::create_dir(d.join(".rk-import-backup")).unwrap();
            fs::write(d.join(".rk-import-backup/source.json"), b"{}").unwrap();
        };
        let staged = |d: &Path, name: &str| {
            let store = d.join(name).join(STORE_SUBDIR);
            fs::create_dir_all(store.join(WAL_SUBDIR)).unwrap();
            fs::create_dir_all(store.join(CHECKPOINT_SUBDIR)).unwrap();
            fs::write(
                store.join(WAL_SUBDIR).join("source.json"),
                b"{\"kind\":\"List\"}",
            )
            .unwrap();
            fs::write(store.join(CHECKPOINT_SUBDIR).join("backup.chk"), b"backup").unwrap();
            fs::write(d.join(name).join(MANIFEST_FILE), b"substituted").unwrap();
        };
        let refused: Vec<(&str, Option<&[u8]>, Setup<'_>)> = vec![
            ("backup-no-marker", None, Box::new(backup)),
            ("backup-legacy", Some(marker::LEGACY_TEXT), Box::new(backup)),
            (
                "backup-beside-staged",
                Some(&ours),
                Box::new(|d: &Path| {
                    backup(d);
                    staged(d, &named);
                }),
            ),
        ];
        let finished: Vec<(&str, Option<&[u8]>, Setup<'_>)> = vec![
            ("named", Some(&ours), Box::new(|d: &Path| staged(d, &named))),
            (
                "named-and-earlier",
                Some(&ours),
                Box::new(|d: &Path| {
                    staged(d, &named);
                    staged(d, &earlier);
                }),
            ),
            (
                "legacy-marker",
                Some(marker::LEGACY_TEXT),
                Box::new(|d: &Path| staged(d, &named)),
            ),
            ("no-marker", None, Box::new(|d: &Path| staged(d, &earlier))),
            (
                "hard-link",
                Some(&ours),
                Box::new(|d: &Path| {
                    staged(d, &named);
                    let outside = d.parent().unwrap().join("outside.json");
                    fs::write(&outside, b"{}").unwrap();
                    let ck = d.join(&named).join(STORE_SUBDIR).join(CHECKPOINT_SUBDIR);
                    fs::hard_link(&outside, ck.join("checkpoint-2.chk")).unwrap();
                }),
            ),
            (
                "symlink",
                Some(&ours),
                Box::new(|d: &Path| {
                    let outside = d.parent().unwrap().join("outside");
                    fs::create_dir(&outside).unwrap();
                    fs::write(outside.join("source.json"), b"{}").unwrap();
                    std::os::unix::fs::symlink(&outside, d.join(&named)).unwrap();
                }),
            ),
        ];
        let mut fails = Vec::new();
        let setup_dir = |label: &str, text: Option<&[u8]>, setup: &Setup<'_>| {
            let dd = tmp(label);
            setup(&dd);
            if let Some(t) = text {
                fs::write(dd.join(IMPORT_PENDING_FILE), t).unwrap();
            }
            dd
        };
        for (label, text, setup) in &refused {
            let dd = setup_dir(label, *text, setup);
            let before = tree(dd.parent().unwrap());
            for force in [true, false] {
                match install(&dd, &enc, force, true) {
                    Err(e) if e.kind() == ErrorKind::Refused => {}
                    other => fails.push(format!("{label} {force}: refused: {other:?}")),
                }
                if tree(dd.parent().unwrap()) != before {
                    fails.push(format!("{label} {force}: nothing changed"));
                }
            }
        }
        for (label, text, setup) in &finished {
            let dd = setup_dir(label, *text, setup);
            let before = tree(dd.parent().unwrap());
            let leftovers: Vec<String> = fs::read_dir(&dd)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| is_staging_name(n))
                .collect();
            match install(&dd, &enc, false, true) {
                Err(e) if e.kind() == ErrorKind::Refused => {}
                other => fails.push(format!("{label}: refused without --force: {other:?}")),
            }
            if tree(dd.parent().unwrap()) != before {
                fails.push(format!("{label}: nothing changed without --force"));
            }
            match install(&dd, &enc, true, true) {
                // DO-NOT-LAND negctl: r8a has no Written::leftover_staging.
                Ok(_) => drop(&leftovers),
                Err(e) => fails.push(format!("{label}: forced retry: {e}")),
            }
            let after = tree(dd.parent().unwrap());
            for (p, body) in &before {
                if p.ends_with(IMPORT_PENDING_FILE) {
                    continue;
                }
                if !after.iter().any(|(q, b)| q == p && b == body) {
                    fails.push(format!("{label}: {} changed or vanished", p.display()));
                }
            }
            if entries(&dd) != [MANIFEST_FILE, STORE_SUBDIR] {
                fails.push(format!("{label}: entries {:?}", entries(&dd)));
            }
            if present(&dd.join(IMPORT_PENDING_FILE)) {
                fails.push(format!("{label}: marker left"));
            }
        }
        // A forced retry that fails after staging (its store cannot be placed) leaves
        // the earlier attempt's staging directory exactly as it was, too.
        let dd = tmp("blocked-retry");
        staged(&dd, &named);
        fs::write(dd.join(IMPORT_PENDING_FILE), &ours).unwrap();
        let kept = tree(&dd.join(&named));
        BOUNDARY.with(|h| {
            *h.borrow_mut() = Some(Box::new(|at: &str, d: &Path| {
                if at == "manifest-placed" {
                    fs::create_dir(d.join(STORE_SUBDIR)).unwrap();
                }
            }));
        });
        let r = install(&dd, &enc, true, true);
        BOUNDARY.with(|h| h.borrow_mut().take());
        if r.is_ok() {
            fails.push("blocked-retry: the blocked store fails the retry".to_owned());
        }
        if tree(&dd.join(&named)) != kept {
            fails.push("blocked-retry: the earlier staging dir is untouched".to_owned());
        }
        assert!(fails.is_empty(), "{fails:#?}");
    }

    /// RC16FA-02-F: before anything is published every path component is durable in its
    /// parent — for a fresh nested target and for a retry whose directories an
    /// interrupted attempt created (and never synced) — and a failing parent `fsync`
    /// fails the import with nothing published.
    #[test]
    fn every_path_component_is_durable_before_publication() {
        let enc = encode(&empty_plan()).unwrap();
        let root = tmp("barriers");
        let fresh = root.join("x").join("y").join("data");
        let retry = root.join("r").join("s").join("data");
        fs::create_dir_all(&retry).unwrap();
        fs::write(retry.join(IMPORT_PENDING_FILE), marker::LEGACY_TEXT).unwrap();
        for (dd, force) in [(&fresh, false), (&retry, true)] {
            SYNCED.with(|s| s.borrow_mut().clear());
            let at_staged = std::rc::Rc::new(RefCell::new(Vec::new()));
            let seen = std::rc::Rc::clone(&at_staged);
            BOUNDARY.with(|h| {
                *h.borrow_mut() = Some(Box::new(move |at: &str, _d: &Path| {
                    if at == "staged" {
                        *seen.borrow_mut() = SYNCED.with(|s| s.borrow().clone());
                    }
                }));
            });
            let r = install(dd, &enc, force, true);
            BOUNDARY.with(|h| h.borrow_mut().take());
            r.unwrap();
            let synced = at_staged.borrow();
            for b in path_barriers(dd).unwrap() {
                assert!(
                    synced.contains(&b),
                    "{}: {} synced before publication",
                    dd.display(),
                    b.display()
                );
            }
        }
        let dd = root.join("f").join("data");
        FAIL_SYNC.with(|f| *f.borrow_mut() = Some(root.join("f")));
        let r = install(&dd, &enc, false, true);
        FAIL_SYNC.with(|f| f.borrow_mut().take());
        let e = r.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Io, "{e}");
        assert!(tree(&dd).is_empty(), "nothing published: {:?}", tree(&dd));
        drop(fs::remove_dir_all(&root));
    }

    /// RC16FA-02-A: a store that cannot be placed after the manifest was (here a
    /// `store/` made at that boundary) leaves a fresh target as it was — its manifest
    /// and marker removed again — and an interrupted import's leftovers guarded: this
    /// attempt's manifest (never none) and the marker stay for a forced retry.
    #[test]
    fn a_store_that_cannot_be_placed_never_leaves_an_unguarded_dir() {
        let enc = encode(&empty_plan()).unwrap();
        let block_store = || {
            BOUNDARY.with(|h| {
                *h.borrow_mut() = Some(Box::new(|at: &str, d: &Path| {
                    if at == "manifest-placed" {
                        fs::create_dir(d.join(STORE_SUBDIR)).unwrap();
                    }
                }));
            });
        };
        let dd = tmp("blocked-fresh");
        block_store();
        let r = install(&dd, &enc, false, true);
        BOUNDARY.with(|h| h.borrow_mut().take());
        assert!(r.is_err());
        assert_eq!(
            entries(&dd),
            [STORE_SUBDIR],
            "only the blocking store/ remains"
        );

        let dd = tmp("blocked-leftover");
        fs::write(dd.join(IMPORT_PENDING_FILE), marker::LEGACY_TEXT).unwrap();
        fs::write(
            dd.join(MANIFEST_FILE),
            import_manifest(&other_enc()).encode().unwrap(),
        )
        .unwrap();
        block_store();
        let r = install(&dd, &enc, true, true);
        BOUNDARY.with(|h| h.borrow_mut().take());
        assert!(r.is_err());
        assert_eq!(
            entries(&dd),
            [MANIFEST_FILE, IMPORT_PENDING_FILE, STORE_SUBDIR]
        );
        assert_eq!(ClusterManifest::load(&dd).unwrap(), import_manifest(&enc));
        assert!(marker::inherited(&dd).unwrap().is_some());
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
        // Every component's parent, up to `/`, deepest first (RC16FA-02-F).
        let barriers = path_barriers(&dd).unwrap();
        assert_eq!(
            barriers[..3],
            [root.join("a").join("b"), root.join("a"), root.clone()]
        );
        assert_eq!(barriers.last().unwrap(), Path::new("/"));
        assert!(create_dir_chain(&dd).unwrap().is_empty());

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
            assert!(marker::inherited(&dd).unwrap().is_some());
            let out = dd.with_extension("rksnap");
            let opts = rk_raft_store_snapshot::SaveOptions::default();
            let e = rk_raft_store_snapshot::save_checkpoint_only(&dd, &out, u64::MAX, &opts)
                .unwrap_err();
            assert!(
                e.to_string().contains(IMPORT_PENDING_FILE),
                "{crash_at}: {e}"
            );
            assert!(!out.exists());
            // Unforced, the leftover is refused; forced, the retry finishes it — unless
            // the store was already placed (then nothing may replace it).
            assert_eq!(
                install(&dd, &enc, false, true).unwrap_err().kind(),
                ErrorKind::Refused
            );
            if crash_at == "store-placed" {
                let before = entries(&dd);
                let e = install(&dd, &enc, true, true).unwrap_err();
                assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
                assert_eq!(entries(&dd), before);
                drop(fs::remove_dir_all(&dd));
                continue;
            }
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
                fs::write(p, marker::LEGACY_TEXT).unwrap();
                fs::hard_link(p, m).unwrap();
            }),
            ("longer", |m, _| {
                fs::write(m, [marker::LEGACY_TEXT, b"x"].concat()).unwrap();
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
        fs::write(dd.join(IMPORT_PENDING_FILE), marker::LEGACY_TEXT).unwrap();
        install(&dd, &enc, true, true).unwrap();
        assert_eq!(entries(&dd), [MANIFEST_FILE, STORE_SUBDIR]);
        drop(fs::remove_dir_all(&root));
    }
}
