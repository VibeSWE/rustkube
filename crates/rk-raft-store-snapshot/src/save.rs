//! Saving a snapshot: cold ([`save_data_dir`]), read-only ([`save_checkpoint_only`]) and
//! live ([`save_live`] / [`save_mvcc_snapshot`]).
//!
//! | mode | how | sees | touches the data dir |
//! | :--- | :--- | :--- | :--- |
//! | cold | `RaftStore::open_linux` (exclusive `flock`, checkpoint + WAL replay) | every acknowledged write | like a restart: one term-start `Noop` (never while another process holds the lock: refused) |
//! | checkpoint-only | reads the newest valid `checkpoint-*.chk` | state at that checkpoint's index (not the WAL tail after it) | never (safe next to a running store) |
//! | live | `RaftStore::mvcc().snapshot()` in-process | the applied head, point-in-time | never (zero-stall `Arc` snapshot) |
//!
//! Every mode writes the archive with [`crate::fsx`]'s temp → `fsync` → publish →
//! `fsync(dir)` protocol, `0600`, refusing an existing output unless
//! [`SaveOptions::overwrite`] — atomically (a no-replace `link(2)`), so two concurrent
//! saves to one path never clobber each other. The data-dir modes refuse an output path
//! inside the source data dir (or a hard link to any of its files), even with
//! `overwrite`. Values are copied as raw bytes: `k8s:enc:` envelopes stay encrypted and
//! no KMS / AEAD key is ever consulted.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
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
use crate::fsx::{
    canonical_target, file_ids_below, open_nofollow, precheck_output, unix_now, write_atomic,
};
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
    let (snap, compacted) = consistent_capture(store)?;
    save_mvcc_snapshot(&snap, compacted, path, opts)
}

/// Bound on [`consistent_capture`] retries (each one lost a race with a compaction).
const CAPTURE_RETRIES: u32 = 64;

/// Pins a snapshot together with **the** replicated compaction floor it was taken at.
///
/// The writer publishes a `Compact` entry's floor right after applying it and before
/// applying any later entry, so reading the floor, pinning the snapshot and reading the
/// floor again yields an exact pair whenever both reads agree; a compaction racing the
/// pin makes them differ and the capture is retried (bounded).
fn consistent_capture(store: &RaftStore) -> Result<(std::sync::Arc<Snapshot>, Revision)> {
    for _ in 0..CAPTURE_RETRIES {
        let before = store.compacted_rev();
        let snap = store.mvcc().snapshot();
        let after = store.compacted_rev();
        if before == after {
            return Ok((snap, after));
        }
    }
    Err(err(
        ErrorKind::Store,
        "compactions kept racing the snapshot: could not pair a head revision with its compaction floor",
    ))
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

/// The data dir's recorded identity (`rk-cluster.manifest`, when present) with every
/// non-empty field of `opts.identity` applied on top.
fn identity_for(data_dir: &Path, opts: &SaveOptions) -> Result<SourceIdentity> {
    let mut id = match fs::symlink_metadata(data_dir.join(MANIFEST_FILE)) {
        Ok(_) => {
            let m = ClusterManifest::load(data_dir)?;
            SourceIdentity {
                voters: m.voters.iter().map(ToString::to_string).collect(),
                cluster_id: m.cluster_id,
                node_id: m.node_id,
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SourceIdentity::default(),
        Err(e) => return Err(io_err("stat", &data_dir.join(MANIFEST_FILE), e)),
    };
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
    Ok(id)
}

/// Refuses (even with `overwrite`) an archive path that lies inside the source data dir
/// (resolved through symlinked parents) or that is a hard link to any file the data dir
/// holds (`.chk`, WAL segment, manifest, …): a save must never destroy its own source.
fn refuse_output_in_data_dir(data_dir: &Path, dest: &Path) -> Result<()> {
    let root = fs::canonicalize(data_dir).map_err(|e| io_err("resolve data dir", data_dir, e))?;
    let out = canonical_target(dest)?;
    let refuse = || {
        err(
            ErrorKind::Refused,
            format!(
                "output `{}` is inside (or links into) the source data dir `{}`",
                dest.display(),
                data_dir.display()
            ),
        )
    };
    if out.starts_with(&root) {
        return Err(refuse());
    }
    if let Ok(m) = fs::metadata(&out) {
        let id = (m.dev(), m.ino());
        if file_ids_below(&root, 4)?.contains(&id) {
            return Err(refuse());
        }
    }
    Ok(())
}

/// The ring geometry of an existing WAL directory (read-only): `slots` = highest
/// `seg-NNNN.wal` + 1 (every slot below it must be present: [`ErrorKind::Corrupt`]
/// otherwise), `segment_len` = their common length. Opening with anything else
/// would grow (write) or be refused, so the cold save never guesses.
pub fn infer_wal_geometry(wal_dir: &Path) -> Result<Geometry> {
    let mut slots_seen: BTreeSet<u32> = BTreeSet::new();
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

/// Cold save: opens `data_dir` exclusively (`rk-wal`'s `flock`; a running store makes
/// this [`ErrorKind::Refused`] before anything is touched), recovers checkpoint + WAL
/// exactly like a restart, captures the recovered state, shuts the store down, then
/// writes the archive.
///
/// The recorded `(source_term, source_applied_index)` is the open's term-start `Noop`
/// entry — `(OpenReport::term, OpenReport::last_replayed_index + 1)` — the exact log
/// position of the captured state.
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
    refuse_output_in_data_dir(data_dir, path)?;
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
    let captured = consistent_capture(&store);
    store.shutdown();
    drop(store);
    let (snap, compacted) = captured?;
    // Provenance of one log entry: the open appended exactly one term-start `Noop` at
    // `(report.term, last_replayed_index + 1)` and nothing else ran, so the captured
    // keyspace is the state *at that entry* (a `Noop` leaves it unchanged). Never pair
    // the new term with the pre-open index.
    let meta = CaptureMeta {
        head_rev: snap.revision(),
        compacted_rev: compacted,
        term: report.term,
        applied_index: report.last_replayed_index.saturating_add(1),
        source: SourceKind::DataDir,
    };
    save_to(path, &Entries::Snap(&snap), &meta, &identity, opts)
}

/// One `O_NOFOLLOW` open of `path`, then a read of at most `max_bytes + 1` bytes from
/// that same descriptor: `None` when it is missing, not a regular file, or larger than
/// `max_bytes` — even if it is replaced or grows between the size check and the read.
fn read_bounded(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    let f = open_nofollow(path).ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() || m.len() > max_bytes {
        return None;
    }
    let cap = usize::try_from(m.len()).ok()?;
    let mut raw = Vec::with_capacity(cap);
    f.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .ok()?;
    (u64::try_from(raw.len()).ok()? <= max_bytes).then_some(raw)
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
    refuse_output_in_data_dir(data_dir, path)?;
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
        let Some(raw) = read_bounded(&p, max_checkpoint_bytes) else {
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
