//! Saving a snapshot: cold ([`save_data_dir`]), read-only ([`save_checkpoint_only`]) and
//! live ([`save_live`] / [`save_mvcc_snapshot`]).
//!
//! | mode | how | sees | touches the data dir |
//! | :--- | :--- | :--- | :--- |
//! | cold | `RaftStore::open_linux_pinned` on fds of the locked data dir (exclusive `flock`, checkpoint + WAL replay; a restored data dir: the strict, manifest-verified open of `open_restored_single_voter`) | every acknowledged write | like a restart: one term-start `Noop` (never while another process holds the lock: refused) |
//! | checkpoint-only | reads the newest valid `checkpoint-*.chk` | state at that checkpoint's index (not the WAL tail after it) | never (safe next to a running store) |
//! | live | `RaftStore::mvcc().snapshot()` in-process | the applied head, point-in-time | never (zero-stall `Arc` snapshot) |
//!
//! Every mode pins the output's parent directory as one fd when it starts and writes the
//! archive relative to it with [`crate::fsx`]'s temp → `fsync` → publish → `fsync(dir)`
//! protocol, `0600`, refusing an existing output unless [`SaveOptions::overwrite`] —
//! atomically (a no-replace `linkat(2)`), so two concurrent saves to one path never
//! clobber each other and re-pointing a parent symlink mid-save never redirects the
//! publication. The data-dir modes pin the source data dir as one fd too (manifest and
//! checkpoints are read relative to it) and refuse an output whose pinned parent — or any
//! directory on its `..` chain — is the data dir or any directory inside it (by
//! `(dev, ino)` against a scan of the whole data-dir tree, so a bind mount of
//! `data/store/checkpoints` is caught too), or that is any of its files at any depth (hard
//! link or bind mount), even with `overwrite`. Values are copied as raw bytes:
//! `k8s:enc:` envelopes stay encrypted and no KMS / AEAD key is ever consulted.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use bytes::Bytes;
use ring::digest;
use rk_mvcc_cacher::Snapshot;
use rk_raft_store::checkpoint::{
    checkpoint_file_name, parse_checkpoint_file_name, scan_checkpoint_reader,
};
use rk_raft_store::ha::snapshot::{SNAPSHOT_MAGIC, scan_rkhs_reader};
use rk_raft_store::{RaftConfig, RaftStore, StoreCapture};
use rk_store_api::{KvEntry, Revision};
use rk_wal::device::{SegmentName, parse_segment_name};
use rk_wal::{Geometry, LinuxStoreConfig, ProbeConfig, SyncChoice};

use crate::error::{ErrorKind, Result, err, io_err, store_err};
use crate::format::{
    FORMAT_VERSION, Finished, InventoryBuilder, SnapshotHeader, SnapshotWriter, SourceIdentity,
    SourceKind, TOOL,
};
use crate::fsx::{
    DataDirLock, OutputFile, SourceDir, fd_id, list_names, open_file_at, open_subdir_checked,
    stat_at, unix_now,
};
use crate::manifest::{ClusterManifest, IMPORT_PENDING_FILE, MANIFEST_FILE};

/// Single-node store subdirectory below a data dir (`<data-dir>/store`).
pub const STORE_SUBDIR: &str = "store";
/// HA voter store subdirectory below a data dir (`<data-dir>/ha`).
pub const HA_SUBDIR: &str = "ha";
/// Leaf name of the WAL directory inside [`STORE_SUBDIR`] or [`HA_SUBDIR`].
pub const WAL_DIR_NAME: &str = "wal";
/// Leaf name of the checkpoint directory inside [`STORE_SUBDIR`] or [`HA_SUBDIR`].
pub const CHECKPOINT_DIR_NAME: &str = "checkpoints";
/// WAL directory path relative to a single-node data dir (`store/wal`).
pub const WAL_SUBDIR: &str = "store/wal";
/// Checkpoint directory path relative to a single-node data dir (`store/checkpoints`).
pub const CHECKPOINT_SUBDIR: &str = "store/checkpoints";
/// Top-level WAL directory of the `rk-etcd-shim` layout (`<data-dir>/rk-wal`, written
/// by the shipped `rk-etcd-shim` binary's `raft` backend).
pub const LEGACY_WAL_SUBDIR: &str = "rk-wal";
/// Top-level checkpoint directory of the `rk-etcd-shim` layout
/// (`<data-dir>/rk-checkpoints`).
pub const LEGACY_CHECKPOINT_SUBDIR: &str = "rk-checkpoints";

/// On-disk store layout under a pinned data directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StoreLayout {
    /// Single-node store: `<data-dir>/store/{wal,checkpoints}`.
    Single,
    /// HA voter store: `<data-dir>/ha/{wal,checkpoints}`.
    Ha,
    /// `rk-etcd-shim` store: `<data-dir>/{rk-wal,rk-checkpoints}`.
    Shim,
}

impl StoreLayout {
    /// `(WAL dir, checkpoint dir)` names relative to [`Self::open_base`]'s fd.
    pub(crate) const fn leaves(self) -> (&'static str, &'static str) {
        match self {
            Self::Single | Self::Ha => (WAL_DIR_NAME, CHECKPOINT_DIR_NAME),
            Self::Shim => (LEGACY_WAL_SUBDIR, LEGACY_CHECKPOINT_SUBDIR),
        }
    }

    /// Path of the directory holding [`Self::leaves`].
    pub(crate) fn base_path(self, data_dir: &Path) -> PathBuf {
        match self {
            Self::Single => data_dir.join(STORE_SUBDIR),
            Self::Ha => data_dir.join(HA_SUBDIR),
            Self::Shim => data_dir.to_path_buf(),
        }
    }

    /// Opens the directory holding [`Self::leaves`] relative to the pinned data dir
    /// (`O_NOFOLLOW`; the data dir itself for the shim layout).
    pub(crate) fn open_base(self, src: &SourceDir, data_dir: &Path) -> Result<OwnedFd> {
        match self {
            Self::Single => src.subdir(STORE_SUBDIR, "store directory"),
            Self::Ha => src.subdir(HA_SUBDIR, "HA store directory"),
            Self::Shim => src
                .fd
                .try_clone()
                .map_err(|e| io_err("duplicate data dir fd", data_dir, e)),
        }
    }
}

/// Classifies `src`'s on-disk layout relative to its pinned fd (`AT_SYMLINK_NOFOLLOW`).
///
/// Fails closed with [`ErrorKind::Refused`] when:
/// * both `store/` and `ha/` exist (ambiguous);
/// * `store/` or `ha/` coexists with the shim's `rk-wal`/`rk-checkpoints` (ambiguous);
/// * none of the three layouts exists.
pub(crate) fn detect_layout(src: &SourceDir) -> Result<StoreLayout> {
    let fd = src.fd.as_fd();
    let has_store = stat_at(fd, STORE_SUBDIR, &src.path.join(STORE_SUBDIR))?.is_some();
    let has_ha = stat_at(fd, HA_SUBDIR, &src.path.join(HA_SUBDIR))?.is_some();
    let has_legacy = stat_at(fd, LEGACY_WAL_SUBDIR, &src.path.join(LEGACY_WAL_SUBDIR))?.is_some()
        || stat_at(
            fd,
            LEGACY_CHECKPOINT_SUBDIR,
            &src.path.join(LEGACY_CHECKPOINT_SUBDIR),
        )?
        .is_some();

    if has_store && has_ha {
        return Err(err(
            ErrorKind::Refused,
            format!(
                "`{}` contains both `{STORE_SUBDIR}/` and `{HA_SUBDIR}/` store layouts (ambiguous): pass a data dir holding a single store layout",
                src.path.display()
            ),
        ));
    }
    if has_store && has_legacy {
        return Err(err(
            ErrorKind::Refused,
            format!(
                "`{}` contains both `{STORE_SUBDIR}/` and legacy `{LEGACY_WAL_SUBDIR}`/`{LEGACY_CHECKPOINT_SUBDIR}` directories (ambiguous): remove the unused legacy directories",
                src.path.display()
            ),
        ));
    }
    if has_ha && has_legacy {
        return Err(err(
            ErrorKind::Refused,
            format!(
                "`{}` contains both `{HA_SUBDIR}/` and legacy `{LEGACY_WAL_SUBDIR}`/`{LEGACY_CHECKPOINT_SUBDIR}` directories (ambiguous): remove the unused legacy directories",
                src.path.display()
            ),
        ));
    }
    if has_legacy {
        return Ok(StoreLayout::Shim);
    }
    if has_ha {
        return Ok(StoreLayout::Ha);
    }
    if has_store {
        return Ok(StoreLayout::Single);
    }
    Err(err(
        ErrorKind::Refused,
        format!(
            "`{}` is missing: not an rk-raft-store data dir (expected `{STORE_SUBDIR}/{{{WAL_DIR_NAME},{CHECKPOINT_DIR_NAME}}}`)",
            src.path.join(STORE_SUBDIR).display()
        ),
    ))
}

/// `true` when checkpoint dir `ck` holds the HA hard-state sidecar
/// ([`rk_raft_store::ha::persist::HARD_STATE_INDEX`]), i.e. it belongs to an HA voter.
fn has_hard_state_sidecar(ck: std::os::fd::BorrowedFd<'_>, ckpt_dir: &Path) -> Result<bool> {
    let name = checkpoint_file_name(rk_raft_store::ha::persist::HARD_STATE_INDEX, false);
    Ok(stat_at(ck, &name, &ckpt_dir.join(&name))?.is_some())
}

#[cold]
#[inline(never)]
fn ha_cold_save_refused(data_dir: &Path) -> crate::Error {
    err(
        ErrorKind::Refused,
        format!(
            "`{}` holds an HA voter store (`{HA_SUBDIR}/`, or an `rk-etcd-shim` raft-ha voter), which cannot be opened for a cold single-voter save (that would write a standalone WAL entry into an HA voter): save every stopped voter's committed state with --ha-data-dirs, or use --from-checkpoint to snapshot its newest HA checkpoint read-only",
            data_dir.display()
        ),
    )
}

/// Output options shared by every save mode.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SaveOptions {
    /// Fixed creation time (deterministic archives); `None` = now.
    pub created_unix_secs: Option<u64>,
    /// Source identity overrides. Data-dir modes start from
    /// `<data-dir>/rk-cluster.manifest` (when present) and replace only the fields given
    /// here non-empty, so `--node-id n1` alone keeps the manifest's `cluster_id` and
    /// voters; the live modes record exactly this (default: unknown).
    pub identity: Option<SourceIdentity>,
    /// Replace an existing output file.
    pub overwrite: bool,
}

/// How a cold save opens the source store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataDirOptions {
    /// WAL durability mode selection (default: the start-up probe, like the server).
    pub sync: SyncChoice,
    /// Permit a volatile filesystem (tests only).
    pub allow_volatile: bool,
    /// Store configuration (periodic checkpoints are disabled during the save).
    pub raft: RaftConfig,
}

impl Default for DataDirOptions {
    fn default() -> Self {
        DataDirOptions {
            sync: SyncChoice::Probe(ProbeConfig::default()),
            allow_volatile: false,
            raft: RaftConfig::default(),
        }
    }
}

/// What a save produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaveReport {
    /// The archive path.
    pub path: PathBuf,
    /// Its header.
    pub header: SnapshotHeader,
    /// Its SHA-256.
    pub sha256: [u8; 32],
    /// Its length in bytes.
    pub file_len: u64,
}

/// The captured state's revisions and provenance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureMeta {
    /// Head revision.
    pub head_rev: Revision,
    /// Replicated compaction floor (`0` = never compacted).
    pub compacted_rev: Revision,
    /// Raft term (`0` = unknown).
    pub term: u64,
    /// Raft log index (`0` = unknown).
    pub applied_index: u64,
    /// How it was captured.
    pub source: SourceKind,
}

/// Borrowed live keyspace in ascending key order.
pub(crate) enum Entries<'a> {
    Snap(&'a Snapshot),
    Slice(&'a [KvEntry]),
}

impl Entries<'_> {
    fn iter(&self) -> Box<dyn Iterator<Item = &KvEntry> + '_> {
        match self {
            Entries::Snap(s) => Box::new(s.iter_prefix(b"").map(|e| &**e)),
            Entries::Slice(v) => Box::new(v.iter()),
        }
    }
}

/// Optional per-entry TTL metadata paired with [`Entries`].
#[derive(Clone, Copy)]
pub(crate) enum TtlSource<'a> {
    None,
    /// `key -> ttl_secs` captured atomically alongside an MVCC snapshot.
    Map(&'a BTreeMap<Bytes, u32>),
}

fn write_entries(
    out: &mut dyn Write,
    entries: &Entries<'_>,
    ttls: TtlSource<'_>,
    meta: &CaptureMeta,
    identity: &SourceIdentity,
    created_unix_secs: u64,
) -> Result<(SnapshotHeader, Finished)> {
    let mut inv = InventoryBuilder::default();
    let (mut keys, mut value_bytes) = (0u64, 0u64);
    for e in entries.iter() {
        inv.observe(&e.key, &e.value);
        keys += 1;
        value_bytes = value_bytes.saturating_add(u64::try_from(e.value.len()).unwrap_or(u64::MAX));
    }
    let header = SnapshotHeader {
        format_version: FORMAT_VERSION,
        created_unix_secs,
        head_rev: meta.head_rev,
        compacted_rev: meta.compacted_rev,
        source_term: meta.term,
        source_applied_index: meta.applied_index,
        key_count: keys,
        value_bytes,
        source: meta.source,
        identity: identity.clone(),
        tool: TOOL.to_owned(),
        inventory: inv.finish(),
    };
    let mut w = SnapshotWriter::begin(out, &header)?;
    for e in entries.iter() {
        let ttl = match ttls {
            TtlSource::None => None,
            TtlSource::Map(m) => m.get(&e.key).copied().filter(|&t| t > 0),
        };
        w.push(e, ttl)?;
    }
    let fin = w.finish()?;
    Ok((header, fin))
}

/// Streams an archive of `capture` (applied MVCC snapshot plus its live TTL map) to
/// `out` without creating local files or touching `CheckpointStore`.
///
/// The caller supplies `meta` (typically `SourceKind::Live` with the capture's exact
/// `head_rev`, `compacted_rev`, `term`, and `applied_index`) and `identity`.
pub fn write_mvcc_snapshot(
    out: &mut dyn Write,
    capture: &StoreCapture,
    meta: &CaptureMeta,
    identity: &SourceIdentity,
    created_unix_secs: u64,
) -> Result<(SnapshotHeader, Finished)> {
    let ttl_src = capture
        .ttls
        .as_deref()
        .map_or(TtlSource::None, TtlSource::Map);
    write_entries(
        out,
        &Entries::Snap(&capture.snapshot),
        ttl_src,
        meta,
        identity,
        created_unix_secs,
    )
}

/// Streams a raw `RKSNAP` byte stream (e.g. from `POST /raft/snapshot`) into a staged
/// temp file next to `path`, verifies the full archive (header CRC, every record CRC,
/// key order, SHA-256 trailer, EOF) and optional minimum `fence_rev`, `fsync`s it, and
/// only then atomically publishes `path`.
///
/// On any write, truncation, corruption, or fence error the temp file is removed and
/// `path` is untouched.
pub fn save_verified_stream(
    path: &Path,
    overwrite: bool,
    fence_rev: Option<Revision>,
    fill: &mut dyn FnMut(&mut dyn Write) -> Result<()>,
) -> Result<SaveReport> {
    let out = OutputFile::open(path, overwrite)?;
    let rep = out.write_verified(fill, &mut |r| {
        let verified = crate::format::verify_reader(r)?;
        if let Some(min_rev) = fence_rev {
            if verified.header.head_rev < min_rev {
                return Err(err(
                    ErrorKind::Refused,
                    format!(
                        "snapshot head revision {} is below the fence revision {}: \
                         nothing written",
                        verified.header.head_rev.get(),
                        min_rev.get()
                    ),
                ));
            }
        }
        Ok(verified)
    })?;
    Ok(SaveReport {
        path: path.to_path_buf(),
        header: rep.header,
        sha256: rep.sha256,
        file_len: rep.file_len,
    })
}

/// Streams an archive of `entries` (ascending keys) to `out` (no file handling).
pub fn write_archive(
    out: &mut dyn Write,
    entries: &[KvEntry],
    meta: &CaptureMeta,
    identity: &SourceIdentity,
    created_unix_secs: u64,
) -> Result<(SnapshotHeader, Finished)> {
    write_entries(
        out,
        &Entries::Slice(entries),
        TtlSource::None,
        meta,
        identity,
        created_unix_secs,
    )
}

pub(crate) fn save_to(
    out: &OutputFile,
    path: &Path,
    entries: &Entries<'_>,
    ttls: TtlSource<'_>,
    meta: &CaptureMeta,
    identity: &SourceIdentity,
    opts: &SaveOptions,
) -> Result<SaveReport> {
    let created = opts.created_unix_secs.unwrap_or_else(unix_now);
    let (header, fin) =
        out.write(&mut |w| write_entries(w, entries, ttls, meta, identity, created))?;
    Ok(SaveReport {
        path: path.to_path_buf(),
        header,
        sha256: fin.sha256,
        file_len: fin.len,
    })
}

/// Saves an in-process atomic [`StoreCapture`] (applied MVCC snapshot,
/// replicated compaction floor, and live TTL table) to `path`.
pub fn save_mvcc_snapshot(
    capture: &StoreCapture,
    path: &Path,
    opts: &SaveOptions,
) -> Result<SaveReport> {
    let out = OutputFile::open(path, opts.overwrite)?;
    save_snapshot_to(&out, capture, path, opts)
}

fn save_snapshot_to(
    out: &OutputFile,
    capture: &StoreCapture,
    path: &Path,
    opts: &SaveOptions,
) -> Result<SaveReport> {
    let meta = CaptureMeta {
        head_rev: capture.snapshot.revision(),
        compacted_rev: capture.compacted_rev.min(capture.snapshot.revision()),
        term: 0,
        applied_index: 0,
        source: SourceKind::Live,
    };
    let identity = opts.identity.clone().unwrap_or_default();
    let ttl_src = capture
        .ttls
        .as_deref()
        .map_or(TtlSource::None, TtlSource::Map);
    save_to(
        out,
        path,
        &Entries::Snap(&capture.snapshot),
        ttl_src,
        &meta,
        &identity,
        opts,
    )
}

/// Live save from a running in-process [`RaftStore`]: a point-in-time snapshot of the
/// applied head together with its live TTL table (the writer keeps going; nothing is
/// written to the store).
pub fn save_live(store: &RaftStore, path: &Path, opts: &SaveOptions) -> Result<SaveReport> {
    let out = OutputFile::open(path, opts.overwrite)?;
    if store.is_fenced() {
        return Err(err(
            ErrorKind::Store,
            "source store is shut down or poisoned (reopen it, or save its data dir cold)",
        ));
    }
    let cap = store
        .capture_blocking()
        .map_err(|e| err(ErrorKind::Store, format!("capture live store: {e}")))?;
    save_snapshot_to(&out, &cap, path, opts)
}

/// The data dir's recorded identity (`rk-cluster.manifest`, read relative to the pinned
/// `src`, when present) with every non-empty field of `opts.identity` applied on top.
///
/// Takes the manifest the caller already read **once** ([`restored_manifest`]): the
/// archive identity and the strict-recovery dispatch of [`save_data_dir`] derive from the
/// very same read, so a manifest vanishing between two reads can never pair the restored
/// identity with a lenient open (Astra 6.2 R5 P1-3).
pub(crate) fn identity_for(
    manifest: Option<&ClusterManifest>,
    opts: &SaveOptions,
) -> SourceIdentity {
    let mut id = manifest.map_or_else(SourceIdentity::default, |m| SourceIdentity {
        voters: m.voters.iter().map(ToString::to_string).collect(),
        cluster_id: m.cluster_id.clone(),
        node_id: m.node_id.clone(),
    });
    if let Some(o) = &opts.identity {
        if !o.cluster_id.is_empty() {
            id.cluster_id.clone_from(&o.cluster_id);
        }
        if !o.node_id.is_empty() {
            id.node_id.clone_from(&o.node_id);
        }
        if !o.voters.is_empty() {
            id.voters.clone_from(&o.voters);
        }
    }
    id
}

/// The ring geometry of an existing WAL directory (read-only): `slots` = highest
/// `seg-NNNN.wal` + 1 (every slot below it must be present: [`ErrorKind::Corrupt`]
/// otherwise), `segment_len` = their common length. Opening with anything else
/// would grow (write) or be refused, so the cold save never guesses.
pub fn infer_wal_geometry(wal_dir: &Path) -> Result<Geometry> {
    let fd = crate::fsx::open_dir_path(wal_dir, false)
        .map_err(|e| io_err("read WAL directory", wal_dir, e.into()))?;
    infer_wal_geometry_at(fd.as_fd(), wal_dir)
}

/// [`infer_wal_geometry`] of the already pinned WAL directory `dir` (`wal_dir` only
/// names it in errors): listed and `fstatat`ed relative to the fd, never by path.
pub(crate) fn infer_wal_geometry_at(
    dir: std::os::fd::BorrowedFd<'_>,
    wal_dir: &Path,
) -> Result<Geometry> {
    let mut slots_seen: BTreeSet<u32> = BTreeSet::new();
    let mut seg_len: Option<u64> = None;
    for name in list_names(dir, wal_dir)? {
        let slot = match parse_segment_name(name.as_bytes()) {
            None => continue,
            Some(SegmentName::NonCanonical) => {
                return Err(err(
                    ErrorKind::Refused,
                    "non-canonical seg-*.wal name in the WAL directory",
                ));
            }
            Some(SegmentName::Slot(s)) => s,
        };
        let path = wal_dir.join(&name);
        let st = crate::fsx::stat_at(dir, &name, &path)?.ok_or_else(|| {
            err(
                ErrorKind::Refused,
                format!("WAL segment `{}` vanished", path.display()),
            )
        })?;
        if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile {
            return Err(err(
                ErrorKind::Refused,
                format!("WAL segment `{}` is not a regular file", path.display()),
            ));
        }
        let len = u64::try_from(st.st_size).unwrap_or(0);
        if seg_len.is_some_and(|l| l != len) {
            return Err(err(
                ErrorKind::Refused,
                "WAL segments have different lengths",
            ));
        }
        seg_len = Some(len);
        slots_seen.insert(slot);
    }
    let (Some(&slot), Some(segment_len)) = (slots_seen.last(), seg_len) else {
        return Err(err(
            ErrorKind::Refused,
            format!("no WAL segments in `{}`", wal_dir.display()),
        ));
    };
    let slots = slot
        .checked_add(1)
        .ok_or_else(|| err(ErrorKind::Refused, "WAL slot index overflow"))?;
    // The ring is `seg-0000 .. seg-(N-1)` with no hole: a gap (or a stray huge slot
    // number) means a lost segment, never a geometry to open with.
    if usize::try_from(slots).ok() != Some(slots_seen.len()) {
        return Err(err(
            ErrorKind::Corrupt,
            format!(
                "WAL segments in `{}` are not a contiguous ring 0..{slots} ({} present)",
                wal_dir.display(),
                slots_seen.len()
            ),
        ));
    }
    Geometry { segment_len, slots }
        .validate()
        .map_err(|e| err(ErrorKind::Refused, format!("WAL geometry: {e}")))
}

/// Cold save: pins `data_dir`, takes its parent's and its own exclusive `flock`s (a
/// concurrent `restore --force` or manifest-aware open makes this
/// [`ErrorKind::Refused`]) and re-verifies the path under them, then opens the store
/// **through descriptors pinned relative to that locked fd** — `store/`, `store/wal/` and
/// `store/checkpoints/` are opened component-wise with `O_NOFOLLOW` and never resolved by
/// path again, so re-pointing an ancestor symlink alias cannot redirect the save to
/// another data dir (Astra 6.2 R4 P1-2) — exclusively (`store/wal`'s `flock`; a running
/// store makes this [`ErrorKind::Refused`] before anything is touched), recovers
/// checkpoint + WAL exactly like a restart, captures the recovered state, shuts the store
/// down, then writes the archive.
///
/// **A restored data dir** (one holding `rk-cluster.manifest`) is opened exactly like
/// [`crate::open_restored_single_voter`] opens it (Astra 6.2 R4 P1-3): the restored
/// checkpoint pre-check (exact `bootstrap_checkpoint_sha256`, or continuity of a later
/// checkpoint), the strict, non-destructive store open and the post-open check that the
/// store loaded exactly that checkpoint and stands at or above the restored head and
/// compaction floor. A restored voter whose bootstrap checkpoint is unreadable or does
/// not match its manifest — e.g. one whose first startup stopped after allocating its
/// WAL ring, before any commit — therefore fails closed: no archive is written (never a
/// checksummed empty backup carrying the restored cluster's identity).
///
/// The recorded `(source_term, source_applied_index)` is the open's term-start `Noop`
/// entry — `(OpenReport::term, OpenReport::last_replayed_index + 1)` — the exact log
/// position of the captured state.
///
/// **Layouts** (crate docs, "Data-dir layouts"): the single-node `store/{wal,checkpoints}`
/// and the `rk-etcd-shim` `{rk-wal,rk-checkpoints}` layouts are saved alike (for the shim
/// layout read `rk-wal/` / `rk-checkpoints/` for `store/wal/` / `store/checkpoints/`
/// above). [`ErrorKind::Refused`], with nothing written, for: no layout, an ambiguous mix
/// of layouts, a symlinked or non-directory component, an HA voter (`ha/`, or a shim dir
/// holding the HA hard-state sidecar: use [`save_checkpoint_only`]) and a shim dir next
/// to `rk-cluster.manifest`.
pub fn save_data_dir(
    data_dir: &Path,
    path: &Path,
    dopts: &DataDirOptions,
    opts: &SaveOptions,
) -> Result<SaveReport> {
    let out = OutputFile::open(path, opts.overwrite)?;
    let src = SourceDir::open(data_dir)?;
    refuse_pending_import(&src)?;
    let layout = detect_layout(&src)?;
    if layout == StoreLayout::Ha {
        return Err(ha_cold_save_refused(data_dir));
    }
    let (wal_name, ckpt_name) = layout.leaves();
    let store_dir = layout.base_path(data_dir);
    let wal_dir = store_dir.join(wal_name);
    let ckpt_dir = store_dir.join(ckpt_name);
    {
        let store_fd = layout.open_base(&src, data_dir)?;
        drop(open_subdir_checked(
            store_fd.as_fd(),
            wal_name,
            &wal_dir,
            "WAL directory",
        )?);
        let ck_fd = open_subdir_checked(
            store_fd.as_fd(),
            ckpt_name,
            &ckpt_dir,
            "checkpoint directory",
        )?;
        // `rk-etcd-shim --backend=raft-ha` uses the same `{rk-wal,rk-checkpoints}` names:
        // its voters always hold the hard-state sidecar (published before any WAL job),
        // and a cold single-voter open would append a standalone entry to an HA WAL.
        if layout == StoreLayout::Shim && has_hard_state_sidecar(ck_fd.as_fd(), &ckpt_dir)? {
            return Err(ha_cold_save_refused(data_dir));
        }
    }
    out.refuse_inside(&src)?;
    // Astra 6.2 R3 P1-3: lock the parent, then the pinned data dir (global lock order),
    // and re-verify under both locks that the path still names the pinned directory. A
    // forced restore holds the parent lock across its exchange, so the pinned directory
    // cannot be swapped until this lock drops; everything below is fd-relative.
    let fd = src
        .fd
        .try_clone()
        .map_err(|e| io_err("duplicate data dir fd", data_dir, e))?;
    let lock = DataDirLock::lock_pinned(fd, data_dir)?;
    let manifest = restored_manifest(&src)?;
    if manifest.is_some() && layout == StoreLayout::Shim {
        return Err(err(
            ErrorKind::Refused,
            format!(
                "`{}` holds `{MANIFEST_FILE}` next to the `{LEGACY_WAL_SUBDIR}`/`{LEGACY_CHECKPOINT_SUBDIR}` layout: restored data dirs use `{STORE_SUBDIR}/{{{WAL_DIR_NAME},{CHECKPOINT_DIR_NAME}}}`",
                data_dir.display()
            ),
        ));
    }
    let identity = identity_for(manifest.as_ref(), opts);
    crate::fsx::fault::hit("save:after-manifest", data_dir)?;
    let geometry = {
        let store_fd = layout.open_base(&src, data_dir)?;
        let wal_fd = open_subdir_checked(store_fd.as_fd(), wal_name, &wal_dir, "WAL directory")?;
        infer_wal_geometry_at(wal_fd.as_fd(), &wal_dir)?
    };
    let wal = LinuxStoreConfig {
        geometry,
        sync: dopts.sync,
        allow_volatile: dopts.allow_volatile,
        ..LinuxStoreConfig::new(&wal_dir)
    };
    let raft = RaftConfig {
        checkpoint_every_entries: 0,
        ..dopts.raft
    };
    crate::fsx::fault::hit("save:before-store", data_dir)?;
    let (store, report) = match &manifest {
        Some(m) => crate::open_restored_pinned(&lock, data_dir, m, wal, raft)?,
        None => {
            let store_fd = layout.open_base(&src, data_dir)?;
            let wal_fd =
                open_subdir_checked(store_fd.as_fd(), wal_name, &wal_dir, "WAL directory")?;
            let ck_fd = open_subdir_checked(
                store_fd.as_fd(),
                ckpt_name,
                &ckpt_dir,
                "checkpoint directory",
            )?;
            // Both leaves exist: re-`fsync` their parents (what `create_dir_durable` did).
            crate::fsx::sync_fd(store_fd.as_fd(), &store_dir)?;
            crate::fsx::sync_fd(src.fd.as_fd(), data_dir)?;
            RaftStore::open_linux_pinned(wal, wal_fd, ck_fd, ckpt_dir, raft)
                .map_err(|e| store_err("open source store", &e))?
        }
    };
    let captured = store
        .capture_blocking()
        .map_err(|e| err(ErrorKind::Store, format!("capture cold store: {e}")));
    store.shutdown();
    drop(store);
    drop(lock);
    let cap = captured?;
    // Provenance of one log entry: the open appended exactly one term-start `Noop` at
    // `(report.term, last_replayed_index + 1)` and nothing else ran, so the captured
    // keyspace is the state *at that entry* (a `Noop` leaves it unchanged). Never pair
    // the new term with the pre-open index.
    let meta = CaptureMeta {
        head_rev: cap.snapshot.revision(),
        compacted_rev: cap.compacted_rev,
        term: report.term,
        applied_index: report.last_replayed_index.saturating_add(1),
        source: SourceKind::DataDir,
    };
    let ttl_src = cap.ttls.as_deref().map_or(TtlSource::None, TtlSource::Map);
    save_to(
        &out,
        path,
        &Entries::Snap(&cap.snapshot),
        ttl_src,
        &meta,
        &identity,
        opts,
    )
}

/// RC16FA-02-A: [`ErrorKind::Refused`] while the pinned data dir carries
/// [`IMPORT_PENDING_FILE`] (any entry): an import that did not finish publishing its
/// manifest and store, which no save may open or export.
fn refuse_pending_import(src: &SourceDir) -> Result<()> {
    let marker = src.path.join(IMPORT_PENDING_FILE);
    if crate::fsx::stat_at(src.fd.as_fd(), IMPORT_PENDING_FILE, &marker)?.is_some() {
        return Err(err(
            ErrorKind::Refused,
            format!(
                "`{}` holds `{IMPORT_PENDING_FILE}`: a `rustkube migrate import-snapshot` did not finish publishing into it; re-run the import with --force (once it has placed `store/`, --force refuses: move the directory aside and import into a fresh --data-dir), then save",
                src.path.display()
            ),
        ));
    }
    Ok(())
}

/// The pinned data dir's `rk-cluster.manifest`, when it has one (a restored data dir).
/// Refuses an unfinished import ([`refuse_pending_import`]) first.
fn restored_manifest(src: &SourceDir) -> Result<Option<ClusterManifest>> {
    refuse_pending_import(src)?;
    let present =
        crate::fsx::stat_at(src.fd.as_fd(), MANIFEST_FILE, &src.path.join(MANIFEST_FILE))?
            .is_some();
    if !present {
        return Ok(None);
    }
    ClusterManifest::load_at(src.fd.as_fd(), &src.path).map(Some)
}

/// Read-only save from the newest checkpoint of `data_dir` that reads and verifies
/// (bounded by `max_checkpoint_bytes`). Never writes into the data dir, so it is safe
/// next to a running store; it captures the state **at that checkpoint** (trigger one
/// first, e.g. `RaftStore::checkpoint`, to bound how much of the WAL tail is left out).
/// In a restored data dir the selected checkpoint must continue the manifest that names
/// the archive identity (`continues_manifest`, incl. `bootstrap_checkpoint_sha256` at the
/// restore index); otherwise it fails closed with [`ErrorKind::Corrupt`] before writing.
///
/// It reads `store/checkpoints/` (`RKCK`), `ha/checkpoints/` or the `rk-etcd-shim`'s
/// `rk-checkpoints/` (`RKCK`, or an HA voter's `RKHS` envelopes, whose embedded checkpoint
/// must match the envelope and file index; the hard-state sidecar is skipped). No layout
/// or an ambiguous mix of layouts is [`ErrorKind::Refused`] before anything is read.
struct HashingReader<R> {
    inner: R,
    ctx: Option<digest::Context>,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if let Some(ctx) = self.ctx.as_mut() {
            ctx.update(buf.get(..n).unwrap_or_default());
        }
        Ok(n)
    }
}

struct StreamCheckpointCtx<'a> {
    is_rkhs: bool,
    index: u64,
    max_checkpoint_bytes: u64,
    src: &'a SourceDir,
    manifest: Option<&'a ClusterManifest>,
    ckpt_path: &'a Path,
    out: &'a OutputFile,
    path: &'a Path,
    identity: &'a SourceIdentity,
    opts: &'a SaveOptions,
}

type ScannedArchiveHeader = (SnapshotHeader, Vec<(u64, u32)>);

/// Pass 1 of [`stream_checkpoint_to_archive`]: stream-verify the checkpoint, compute its
/// inventory + optional manifest SHA-256, and build the [`SnapshotHeader`] + TTL table.
fn scan_checkpoint_for_archive(
    file: &mut std::fs::File,
    ctx: &StreamCheckpointCtx<'_>,
) -> Result<Option<ScannedArchiveHeader>> {
    let need_sha = ctx.manifest.is_some_and(|m| ctx.index == m.restore_index);
    let mut inv = InventoryBuilder::default();
    let (mut keys, mut value_bytes) = (0u64, 0u64);
    let mut hr = HashingReader {
        inner: BufReader::with_capacity(256 * 1024, file),
        ctx: need_sha.then(|| digest::Context::new(&digest::SHA256)),
    };
    let (ck_meta, ttls) = if ctx.is_rkhs {
        let Ok(Ok((ha_meta, scanned, _))) = scan_rkhs_reader(
            &mut hr,
            ctx.max_checkpoint_bytes,
            ctx.max_checkpoint_bytes,
            true,
            |key, value, _c, _m, _v| {
                inv.observe(key, value);
                keys = keys.saturating_add(1);
                value_bytes =
                    value_bytes.saturating_add(u64::try_from(value.len()).unwrap_or(u64::MAX));
                Ok(())
            },
        ) else {
            return Ok(None);
        };
        if ha_meta.index != ctx.index || scanned.meta.applied_index != ctx.index {
            return Ok(None);
        }
        (scanned.meta, scanned.ttls)
    } else {
        let Ok(Ok(scanned)) = scan_checkpoint_reader(
            &mut hr,
            ctx.max_checkpoint_bytes,
            true,
            |key, value, _c, _m, _v| {
                inv.observe(key, value);
                keys = keys.saturating_add(1);
                value_bytes =
                    value_bytes.saturating_add(u64::try_from(value.len()).unwrap_or(u64::MAX));
                Ok(())
            },
        ) else {
            return Ok(None);
        };
        if scanned.meta.applied_index != ctx.index {
            return Ok(None);
        }
        (scanned.meta, scanned.ttls)
    };
    let sha = hr.ctx.map(|c| {
        let mut out_sha = [0u8; 32];
        out_sha.copy_from_slice(c.finish().as_ref());
        out_sha
    });
    // Astra 6.2 R6 P1: a restored dir's checkpoint must continue its manifest (the
    // exact `bootstrap_checkpoint_sha256` at the restore index) — fail closed before
    // any archive byte, never a foreign checkpoint under this cluster's identity.
    if let Some(m) = ctx.manifest {
        crate::restore::continues_manifest(ctx.index, &ck_meta, sha.as_ref(), m)
            .map_err(|why| crate::restore::not_restored(ctx.ckpt_path, &why))?;
    }
    let created = ctx.opts.created_unix_secs.unwrap_or_else(unix_now);
    let header = SnapshotHeader {
        format_version: FORMAT_VERSION,
        created_unix_secs: created,
        head_rev: ck_meta.current_rev,
        compacted_rev: ck_meta.compacted_rev,
        source_term: ck_meta.term,
        source_applied_index: ck_meta.applied_index,
        key_count: keys,
        value_bytes,
        source: SourceKind::CheckpointOnly,
        identity: ctx.identity.clone(),
        tool: TOOL.to_owned(),
        inventory: inv.finish(),
    };
    Ok(Some((header, ttls)))
}

/// Streams a verified `RKCK` or `RKHS` checkpoint file directly into an `RKSNAP` archive
/// using two bounded-memory sequential passes over the pinned file descriptor (Pass 1:
/// verify + inventory + optional manifest SHA-256; Pass 2: stream records into
/// [`SnapshotWriter`]).
fn stream_checkpoint_to_archive(
    mut file: std::fs::File,
    ctx: &StreamCheckpointCtx<'_>,
) -> Result<Option<SaveReport>> {
    let Some((header, ttls)) = scan_checkpoint_for_archive(&mut file, ctx)? else {
        return Ok(None);
    };
    // RC16FA-02-C: re-verify, after the checkpoint was opened and before any archive
    // byte, that the pinned dir still names the identity read above (and gained no
    // pending import).
    if restored_manifest(ctx.src)?.as_ref() != ctx.manifest {
        return Err(err(
            ErrorKind::Refused,
            format!(
                "`{}` changed its `{MANIFEST_FILE}` while the save ran; nothing was written",
                ctx.src.path.display()
            ),
        ));
    }
    let (header, fin) = ctx.out.write(&mut |w| {
        file.seek(SeekFrom::Start(0))
            .map_err(|e| io_err("rewind checkpoint", ctx.ckpt_path, e))?;
        let mut reader = BufReader::with_capacity(256 * 1024, &mut file);
        let mut writer = SnapshotWriter::begin(w, &header)?;
        let mut ttl_cursor = 0usize;
        let mut entry_idx = 0u64;
        let mut write_err: Option<crate::Error> = None;
        let mut push_entry =
            |key: &[u8],
             value: &[u8],
             create_rev: Revision,
             mod_rev: Revision,
             version: u64|
             -> core::result::Result<(), rk_raft_store::codec::CodecError> {
                let mut ttl = None;
                while let Some(&(t_idx, t_secs)) = ttls.get(ttl_cursor) {
                    if t_idx < entry_idx {
                        ttl_cursor += 1;
                    } else {
                        if t_idx == entry_idx && t_secs > 0 {
                            ttl = Some(t_secs);
                            ttl_cursor += 1;
                        }
                        break;
                    }
                }
                entry_idx = entry_idx.saturating_add(1);
                let e = KvEntry {
                    key: Bytes::copy_from_slice(key),
                    value: Bytes::copy_from_slice(value),
                    create_rev,
                    mod_rev,
                    version,
                };
                if let Err(err) = writer.push(&e, ttl) {
                    write_err = Some(err);
                    return Err(rk_raft_store::codec::CodecError::Invalid(
                        "archive write failed",
                    ));
                }
                Ok(())
            };
        let scan_ok = if ctx.is_rkhs {
            scan_rkhs_reader(
                &mut reader,
                ctx.max_checkpoint_bytes,
                ctx.max_checkpoint_bytes,
                true,
                &mut push_entry,
            )
            .map(|r| r.is_ok())
        } else {
            scan_checkpoint_reader(&mut reader, ctx.max_checkpoint_bytes, true, &mut push_entry)
                .map(|r| r.is_ok())
        };
        if let Some(err) = write_err {
            return Err(err);
        }
        match scan_ok {
            Ok(true) => {}
            Ok(false) => {
                return Err(err(
                    ErrorKind::Corrupt,
                    "checkpoint changed while streaming into archive",
                ));
            }
            Err(e) => return Err(io_err("read checkpoint", ctx.ckpt_path, e)),
        }
        let fin = writer.finish()?;
        Ok((header.clone(), fin))
    })?;
    Ok(Some(SaveReport {
        path: ctx.path.to_path_buf(),
        header,
        sha256: fin.sha256,
        file_len: fin.len,
    }))
}

/// Saves the newest valid checkpoint from `data_dir` without acquiring the WAL lock or
/// replaying tail WAL entries (safe to run alongside a live store; writes an archive
/// stamped [`SourceKind::CheckpointOnly`]).
pub fn save_checkpoint_only(
    data_dir: &Path,
    path: &Path,
    max_checkpoint_bytes: u64,
    opts: &SaveOptions,
) -> Result<SaveReport> {
    let out = OutputFile::open(path, opts.overwrite)?;
    // One pinned source: the manifest and every checkpoint come from this directory even
    // if `--data-dir` is exchanged (`restore --force`) while the save runs.
    let src = SourceDir::open(data_dir)?;
    refuse_pending_import(&src)?;
    let layout = detect_layout(&src)?;
    let ckpt_what = match layout {
        StoreLayout::Ha => "HA checkpoint directory",
        StoreLayout::Single | StoreLayout::Shim => "checkpoint directory",
    };
    let (_, ckpt_name) = layout.leaves();
    let ckpt_dir = layout.base_path(data_dir).join(ckpt_name);
    let base_fd = layout.open_base(&src, data_dir)?;
    let ckpt_fd = open_subdir_checked(base_fd.as_fd(), ckpt_name, &ckpt_dir, ckpt_what)?;
    out.refuse_inside(&src)?;
    // RC16FA-02-C: the same parent-then-data-dir locks as the cold save (taken, like
    // there, after the layout checks), held until the archive is written. An import
    // publishes (and a restore exchanges) only under them, so the store, its checkpoints
    // and the manifest read below cannot be replaced while this save runs; a busy lock
    // refuses. A running node does not hold them (it drops them once its store holds
    // `store/wal`'s lock), so saving next to it still works. Under the locks, the store
    // directory opened above must still be the one the pinned dir names.
    let fd = src
        .fd
        .try_clone()
        .map_err(|e| io_err("duplicate data dir fd", data_dir, e))?;
    let _lock = DataDirLock::lock_pinned(fd, data_dir)?;
    let base_path = layout.base_path(data_dir);
    let again = layout.open_base(&src, data_dir)?;
    if fd_id(again.as_fd(), &base_path)? != fd_id(base_fd.as_fd(), &base_path)? {
        return Err(err(
            ErrorKind::Refused,
            format!(
                "`{}` was replaced while the save opened it; nothing was written",
                base_path.display()
            ),
        ));
    }
    drop(again);
    // One manifest read: it names the archive identity *and* binds the exported checkpoint.
    let manifest = restored_manifest(&src)?;
    let identity = identity_for(manifest.as_ref(), opts);
    crate::fsx::fault::hit("save:after-identity", data_dir)?;
    // HA voters (`ha/`, or an `rk-etcd-shim` raft-ha voter in the shim layout) keep
    // `RKHS` snapshot envelopes plus the hard-state sidecar at `HARD_STATE_INDEX`, which
    // is never a checkpoint; a single-node `store/` only ever holds `RKCK` checkpoints.
    let ha_capable = layout != StoreLayout::Single;
    let mut indexes: Vec<(u64, String)> = list_names(ckpt_fd.as_fd(), &ckpt_dir)?
        .into_iter()
        .filter_map(|n| match parse_checkpoint_file_name(&n) {
            Some((index, false)) if index != rk_raft_store::ha::persist::HARD_STATE_INDEX => {
                Some((index, n))
            }
            _ => None,
        })
        .collect();
    indexes.sort_unstable_by_key(|&(index, _)| core::cmp::Reverse(index));
    for (index, name) in indexes {
        // `O_NOFOLLOW | O_NONBLOCK`: a symlink is skipped and a FIFO named like a
        // checkpoint can never block; anything but a regular file within the bound is
        // skipped, and so is a checkpoint pruned by a running store meanwhile.
        let Ok(mut file) = open_file_at(ckpt_fd.as_fd(), name.as_str()) else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.is_file() || meta.len() > max_checkpoint_bytes {
            continue;
        }
        let mut magic = [0u8; 4];
        if file.read_exact(&mut magic).is_err() || file.seek(SeekFrom::Start(0)).is_err() {
            continue;
        }
        let is_rkhs = ha_capable && magic == SNAPSHOT_MAGIC;
        let ckpt_path = ckpt_dir.join(&name);
        if let Some(report) = stream_checkpoint_to_archive(
            file,
            &StreamCheckpointCtx {
                is_rkhs,
                index,
                max_checkpoint_bytes,
                src: &src,
                manifest: manifest.as_ref(),
                ckpt_path: &ckpt_path,
                out: &out,
                path,
                identity: &identity,
                opts,
            },
        )? {
            return Ok(report);
        }
    }
    Err(err(
        ErrorKind::Refused,
        format!("no valid checkpoint in `{}`", ckpt_dir.display()),
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::fs;

    use bytes::Bytes;
    use rk_raft_store::CheckpointMeta;
    use rk_raft_store::checkpoint::encode_checkpoint;

    use super::*;
    use crate::fsx::{fault, unique_suffix};
    use crate::manifest::parse_initial_cluster;
    use crate::restore::load_verified;

    fn data_dir(at: &Path, cluster: &str, value: &'static [u8]) {
        let ck = at.join(CHECKPOINT_SUBDIR);
        fs::create_dir_all(&ck).unwrap();
        let head = Revision(rk_store_api::INITIAL_REVISION + 5);
        let entries = [KvEntry {
            key: Bytes::from_static(b"/registry/things/ns/k"),
            value: Bytes::from_static(value),
            create_rev: head,
            mod_rev: head,
            version: 1,
        }];
        let meta = CheckpointMeta {
            term: 3,
            applied_index: 7,
            current_rev: head,
            compacted_rev: Revision(0),
        };
        let mut raw = Vec::new();
        encode_checkpoint(&meta, &mut entries.iter(), &mut raw).unwrap();
        fs::write(ck.join(checkpoint_file_name(7, false)), raw).unwrap();
        let m = ClusterManifest {
            cluster_id: cluster.into(),
            node_id: "n1".into(),
            voters: parse_initial_cluster("n1=http://h:1").unwrap(),
            restored_from_sha256: "00".into(),
            restored_head_rev: head,
            restored_compacted_rev: Revision(0),
            restore_term: 1,
            restore_index: 1,
            bootstrap_checkpoint_sha256: [0; 32],
        };
        fs::write(at.join(MANIFEST_FILE), m.encode().unwrap()).unwrap();
    }

    /// Astra 6.2 R2 P2-9: `--data-dir` is exchanged with another cluster's data dir
    /// right after the manifest was read; the save still reads the checkpoint of the
    /// pinned (original) directory — never cluster A's identity with cluster B's data.
    #[test]
    fn checkpoint_only_save_never_mixes_two_data_dirs() {
        let dir = std::env::temp_dir().join(format!("rk-save-pin-{}", unique_suffix()));
        let (a, b) = (dir.join("data"), dir.join("other"));
        data_dir(&a, "cluster-a", b"from-a");
        data_dir(&b, "cluster-b", b"from-b");
        let (a2, b2) = (a.clone(), b);
        fault::set_hook(move |point| {
            if point == "save:after-identity" {
                crate::fsx::exchange(&a2, &b2).unwrap();
            }
        });
        let out = dir.join("out.rksnap");
        let rep = save_checkpoint_only(&a, &out, 1 << 20, &SaveOptions::default());
        fault::clear_hook();
        let rep = rep.unwrap();
        assert_eq!(rep.header.identity.cluster_id, "cluster-a");
        let loaded = load_verified(&out).unwrap();
        assert_eq!(&loaded.entries[0].value[..], b"from-a");
        // The path now names cluster B's directory, which a fresh save does read.
        assert_eq!(ClusterManifest::load(&a).unwrap().cluster_id, "cluster-b");
        drop(fs::remove_dir_all(&dir));
    }

    /// RC16FA-02-C: between opening the checkpoint dir and reading the manifest the
    /// save holds the data-dir lock an import or restore publishes under: one taken at
    /// that barrier is refused as busy, and the archive is the pinned dir's, coherent.
    #[test]
    fn checkpoint_only_save_holds_the_publication_lock() {
        let dir = std::env::temp_dir().join(format!("rk-save-lock-{}", unique_suffix()));
        let a = dir.join("data");
        data_dir(&a, "cluster-a", b"from-a");
        let a2 = a.clone();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let seen2 = std::sync::Arc::clone(&seen);
        fault::set_hook(move |point| {
            if point == "save:after-identity" {
                let kind = crate::fsx::DataDirLock::acquire(&a2)
                    .map(drop)
                    .err()
                    .map(|e| e.kind());
                *seen2.lock().unwrap() = Some(kind);
            }
        });
        let out = dir.join("out.rksnap");
        let rep = save_checkpoint_only(&a, &out, 1 << 20, &SaveOptions::default());
        fault::clear_hook();
        assert_eq!(
            *seen.lock().unwrap(),
            Some(Some(ErrorKind::Refused)),
            "busy"
        );
        assert_eq!(rep.unwrap().header.identity.cluster_id, "cluster-a");
        assert_eq!(
            &load_verified(&out).unwrap().entries[0].value[..],
            b"from-a"
        );
        // Released afterwards.
        drop(crate::fsx::DataDirLock::acquire(&a).unwrap());
        drop(fs::remove_dir_all(&dir));
    }
}
