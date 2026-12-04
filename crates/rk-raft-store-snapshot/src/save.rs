//! Saving a snapshot: cold ([`save_data_dir`]), read-only ([`save_checkpoint_only`]) and
//! live ([`save_live`] / [`save_mvcc_snapshot`]).
//!
//! | mode | how | sees | touches the data dir |
//! | :--- | :--- | :--- | :--- |
//! | cold | `RaftStore::open_linux` (exclusive `flock`, checkpoint + WAL replay) | every acknowledged write | like a restart: one term-start `Noop` (never while another process holds the lock: refused) |
//! | checkpoint-only | reads the newest valid `checkpoint-*.chk` | state at that checkpoint's index (not the WAL tail after it) | never (safe next to a running store) |
//! | live | `RaftStore::mvcc().snapshot()` in-process | the applied head, point-in-time | never (zero-stall `Arc` snapshot) |
//!
//! Every mode writes the archive with [`crate::fsx`]'s temp → `fsync` → `rename` →
//! `fsync(dir)` protocol, `0600`, refusing an existing output unless
//! [`SaveOptions::overwrite`]. Values are copied as raw bytes: `k8s:enc:` envelopes stay
//! encrypted and no KMS / AEAD key is ever consulted.

use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rk_mvcc_cacher::Snapshot;
use rk_raft_store::checkpoint::{decode_checkpoint, parse_checkpoint_file_name};
use rk_raft_store::{RaftConfig, RaftStore};
use rk_store_api::{KvEntry, Revision};
use rk_wal::device::{SegmentName, parse_segment_name};
use rk_wal::{Geometry, LinuxStoreConfig, ProbeConfig, SyncChoice};

use crate::error::{ErrorKind, Result, err, io_err, store_err};
use crate::format::{
    FORMAT_VERSION, Finished, InventoryBuilder, SnapshotHeader, SnapshotWriter, SourceIdentity,
    SourceKind, TOOL,
};
use crate::fsx::{precheck_output, unix_now, write_atomic};
use crate::manifest::{ClusterManifest, MANIFEST_FILE};

/// WAL directory below a data dir (the `rk-etcd-shim` / `rustkube` layout).
pub const WAL_SUBDIR: &str = "rk-wal";
/// Checkpoint directory below a data dir.
pub const CHECKPOINT_SUBDIR: &str = "rk-checkpoints";

/// Output options shared by every save mode.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SaveOptions {
    /// Fixed creation time (deterministic archives); `None` = now.
    pub created_unix_secs: Option<u64>,
    /// Source identity to record; `None` = read `<data-dir>/rk-cluster.manifest` when
    /// present (data-dir modes), else unknown.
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
enum Entries<'a> {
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

fn write_entries(
    out: &mut dyn Write,
    entries: &Entries<'_>,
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
        w.push(e, None)?;
    }
    let fin = w.finish()?;
    Ok((header, fin))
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
        meta,
        identity,
        created_unix_secs,
    )
}

fn save_to(
    path: &Path,
    entries: &Entries<'_>,
    meta: &CaptureMeta,
    identity: &SourceIdentity,
    opts: &SaveOptions,
) -> Result<SaveReport> {
    let created = opts.created_unix_secs.unwrap_or_else(unix_now);
    let (header, fin) = write_atomic(path, opts.overwrite, &mut |w| {
        write_entries(w, entries, meta, identity, created)
    })?;
    Ok(SaveReport {
        path: path.to_path_buf(),
        header,
        sha256: fin.sha256,
        file_len: fin.len,
    })
}

/// Saves an in-process `rk-mvcc-cacher` snapshot (any `MvccCacher`, e.g. a test store or
/// the API server's cache) with replicated compaction floor `compacted_rev`.
pub fn save_mvcc_snapshot(
    snapshot: &Snapshot,
    compacted_rev: Revision,
    path: &Path,
    opts: &SaveOptions,
) -> Result<SaveReport> {
    let meta = CaptureMeta {
        head_rev: snapshot.revision(),
        compacted_rev: compacted_rev.min(snapshot.revision()),
        term: 0,
        applied_index: 0,
        source: SourceKind::Live,
    };
    let identity = opts.identity.clone().unwrap_or_default();
    save_to(path, &Entries::Snap(snapshot), &meta, &identity, opts)
}

/// Live save from a running in-process [`RaftStore`]: a point-in-time snapshot of the
/// applied head (the writer keeps going; nothing is paused or written to the store).
pub fn save_live(store: &RaftStore, path: &Path, opts: &SaveOptions) -> Result<SaveReport> {
    precheck_output(path, opts.overwrite)?;
    if store.is_fenced() {
        return Err(err(
            ErrorKind::Store,
            "source store is shut down or poisoned (reopen it, or save its data dir cold)",
        ));
    }
    // Read the replicated floor *before* pinning the snapshot: a compaction committed
    // in between can only target a revision <= the later snapshot's head.
    let compacted = store.compacted_rev();
    let snap = store.mvcc().snapshot();
    save_mvcc_snapshot(&snap, compacted, path, opts)
}

fn require_dir(path: &Path, what: &str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => Err(err(
            ErrorKind::Refused,
            format!("`{}` is not a directory ({what})", path.display()),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(err(
            ErrorKind::Refused,
            format!(
                "`{}` is missing: not an rk-raft-store data dir ({what})",
                path.display()
            ),
        )),
        Err(e) => Err(io_err("stat", path, e)),
    }
}

fn identity_for(data_dir: &Path, opts: &SaveOptions) -> Result<SourceIdentity> {
    if let Some(id) = &opts.identity {
        return Ok(id.clone());
    }
    if !data_dir.join(MANIFEST_FILE).exists() {
        return Ok(SourceIdentity::default());
    }
    let m = ClusterManifest::load(data_dir)?;
    Ok(SourceIdentity {
        voters: m.voters.iter().map(ToString::to_string).collect(),
        cluster_id: m.cluster_id,
        node_id: m.node_id,
    })
}

/// The ring geometry of an existing WAL directory (read-only): `slots` = highest
/// `seg-NNNN.wal` + 1, `segment_len` = their common length. Opening with anything else
/// would grow (write) or be refused, so the cold save never guesses.
pub fn infer_wal_geometry(wal_dir: &Path) -> Result<Geometry> {
    let mut max_slot: Option<u32> = None;
    let mut seg_len: Option<u64> = None;
    let rd = fs::read_dir(wal_dir).map_err(|e| io_err("read WAL directory", wal_dir, e))?;
    for entry in rd {
        let entry = entry.map_err(|e| io_err("read WAL directory", wal_dir, e))?;
        let name = entry.file_name();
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
        let path = entry.path();
        let m = fs::symlink_metadata(&path).map_err(|e| io_err("stat", &path, e))?;
        if !m.is_file() {
            return Err(err(
                ErrorKind::Refused,
                format!("WAL segment `{}` is not a regular file", path.display()),
            ));
        }
        if seg_len.is_some_and(|l| l != m.len()) {
            return Err(err(
                ErrorKind::Refused,
                "WAL segments have different lengths",
            ));
        }
        seg_len = Some(m.len());
        max_slot = Some(max_slot.map_or(slot, |s| s.max(slot)));
    }
    let (Some(slot), Some(segment_len)) = (max_slot, seg_len) else {
        return Err(err(
            ErrorKind::Refused,
            format!("no WAL segments in `{}`", wal_dir.display()),
        ));
    };
    let slots = slot
        .checked_add(1)
        .ok_or_else(|| err(ErrorKind::Refused, "WAL slot index overflow"))?;
    Geometry { segment_len, slots }
        .validate()
        .map_err(|e| err(ErrorKind::Refused, format!("WAL geometry: {e}")))
}

/// Cold save: opens `data_dir` exclusively (`rk-wal`'s `flock`; a running store makes
/// this [`ErrorKind::Refused`] before anything is touched), recovers checkpoint + WAL
/// exactly like a restart, captures the recovered state, shuts the store down, then
/// writes the archive.
pub fn save_data_dir(
    data_dir: &Path,
    path: &Path,
    dopts: &DataDirOptions,
    opts: &SaveOptions,
) -> Result<SaveReport> {
    precheck_output(path, opts.overwrite)?;
    let wal_dir = data_dir.join(WAL_SUBDIR);
    let ckpt_dir = data_dir.join(CHECKPOINT_SUBDIR);
    require_dir(data_dir, "data dir")?;
    require_dir(&wal_dir, "WAL directory")?;
    require_dir(&ckpt_dir, "checkpoint directory")?;
    let identity = identity_for(data_dir, opts)?;
    let geometry = infer_wal_geometry(&wal_dir)?;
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
    let (store, report) = RaftStore::open_linux(wal, &ckpt_dir, raft)
        .map_err(|e| store_err("open source store", &e))?;
    let compacted = store.compacted_rev();
    let snap = store.mvcc().snapshot();
    store.shutdown();
    drop(store);
    let meta = CaptureMeta {
        head_rev: snap.revision(),
        compacted_rev: compacted,
        term: report.term,
        applied_index: report.last_replayed_index,
        source: SourceKind::DataDir,
    };
    save_to(path, &Entries::Snap(&snap), &meta, &identity, opts)
}

/// Read-only save from the newest checkpoint of `data_dir` that reads and verifies
/// (bounded by `max_checkpoint_bytes`). Never writes into the data dir, so it is safe
/// next to a running store; it captures the state **at that checkpoint** (trigger one
/// first, e.g. `RaftStore::checkpoint`, to bound how much of the WAL tail is left out).
pub fn save_checkpoint_only(
    data_dir: &Path,
    path: &Path,
    max_checkpoint_bytes: u64,
    opts: &SaveOptions,
) -> Result<SaveReport> {
    precheck_output(path, opts.overwrite)?;
    let ckpt_dir = data_dir.join(CHECKPOINT_SUBDIR);
    require_dir(&ckpt_dir, "checkpoint directory")?;
    let identity = identity_for(data_dir, opts)?;
    let mut indexes = Vec::new();
    let rd = fs::read_dir(&ckpt_dir).map_err(|e| io_err("read directory", &ckpt_dir, e))?;
    for entry in rd {
        let entry = entry.map_err(|e| io_err("read directory", &ckpt_dir, e))?;
        if let Some((index, false)) = entry
            .file_name()
            .to_str()
            .and_then(parse_checkpoint_file_name)
        {
            indexes.push((index, entry.path()));
        }
    }
    indexes.sort_unstable_by_key(|&(index, _)| core::cmp::Reverse(index));
    for (index, p) in indexes {
        // A checkpoint pruned by a running store between listing and reading is skipped.
        let Ok(m) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !m.is_file() || m.len() > max_checkpoint_bytes {
            continue;
        }
        let Ok(raw) = fs::read(&p) else {
            continue;
        };
        let Ok(c) = decode_checkpoint(&raw) else {
            continue;
        };
        if c.meta.applied_index != index {
            continue;
        }
        drop(raw);
        let meta = CaptureMeta {
            head_rev: c.meta.current_rev,
            compacted_rev: c.meta.compacted_rev,
            term: c.meta.term,
            applied_index: c.meta.applied_index,
            source: SourceKind::CheckpointOnly,
        };
        return save_to(path, &Entries::Slice(&c.entries), &meta, &identity, opts);
    }
    Err(err(
        ErrorKind::Refused,
        format!("no valid checkpoint in `{}`", ckpt_dir.display()),
    ))
}
