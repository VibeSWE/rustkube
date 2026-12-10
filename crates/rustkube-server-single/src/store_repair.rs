//! Offline single-key store repair for `rustkube-server-single`.
//!
//! Upstream Kubernetes does not implement `rest.CorruptObjectDeleterProvider`
//! for `namespaces`, `roles`, `rolebindings`, `clusterroles`, or
//! `clusterrolebindings` (`staging/src/k8s.io/apiserver/pkg/endpoints/handlers/delete.go:147`,
//! `pkg/registry/core/namespace/storage/storage.go:44`,
//! `pkg/registry/rbac/rest/storage_rbac.go:110-125`), so operators repair a
//! corrupt RBAC or Namespace entry by deleting that single raw key directly in
//! the backing KV store (`test/integration/examples/apiserver_test.go:214`).
//!
//! `rustkube-server-single store delete-key` provides the equivalent offline
//! operator path for the shipped single-node native store layout
//! (`<data-dir>/store/{wal,checkpoints,wal-geometry}`):
//! - Refuses immediately if the server (or another process) holds the
//!   `<data-dir>/.init.lock` or `<data-dir>/store/wal` exclusive `flock`.
//! - Establishes the ring geometry independently from the atomic, CRC32C-sealed
//!   sidecar `<data-dir>/store/wal-geometry` persisted by the server when the
//!   store is created (or on first start for legacy stores). Writable repair
//!   **requires** this sidecar (refusing if absent so a missing trailing slot
//!   on a >4-slot or legacy store can never be misread under default flags);
//!   explicit `--wal-slots` / `--wal-segment-mib` flags may only restate the
//!   sidecar's values. Every expected slot `0..slots` must already exist as a
//!   regular file of exact length `segment_len`, with no extra or non-canonical
//!   `seg-*.wal` entries and consistent segment headers.
//! - `--dry-run` performs a **100% read-only** replay of the newest valid
//!   checkpoint ([`rk_raft_store::load_latest`]) plus the WAL tail
//!   ([`rk_wal::WalEngine::open_read_only`]) with zero appends, zero
//!   checkpoints, zero file creations, and zero `fsync`s of `store/`. When the
//!   sidecar is absent, `--dry-run` may still inspect read-only and reports
//!   that geometry is unverified.
//! - Real deletion runs the read-only preflight first (so a missing key writes
//!   zero bytes) and checks whether the WAL ring has enough unused/reclaimable
//!   slots for the term-start `Noop` plus single `Delete` without hitting
//!   `RingFull` (`raft.rs:802`). When all slots are pinned with uncheckpointed
//!   history, it refuses before any writable open so it never forces a
//!   checkpoint that would advance the next boot's watch compaction floor.

use core::ops::ControlFlow;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use rk_raft_store::checkpoint::parse_checkpoint_file_name;
use rk_raft_store::{
    BatchMutation, CheckpointStore, EntryKind, LogEntry, RaftConfig, RaftStore, load_latest,
};
use rk_store_api::{KvStore as _, Revision, TxnRequest};
use rk_wal::crc32c::crc32c;
use rk_wal::device::{SegmentName, parse_segment_name};
use rk_wal::error::{Result as WalResult, WalErrorKind, err as wal_err};
use rk_wal::frame::{BLOCK_U64, RECORD_PREFIX_LEN, WalRecordKind, frame_len_for};
use rk_wal::recovery::{ChainBreakPolicy, SegmentInfo, SlotState};
use rk_wal::{
    BlockStore, Geometry, LinuxStoreConfig, ProbeConfig, SyncChoice, SyncMode, WalEngine,
};

use crate::config::{WalSync, WalTuning};
use crate::error::{ServerError, err_config, err_io, err_storage};
use crate::pki::{try_acquire_init_lock, try_acquire_init_lock_readonly};

/// Filename of the durable WAL geometry sidecar inside `<data-dir>/store/`.
///
/// Plain-text key/value format sealed with CRC32C (`rk_wal::crc32c`):
/// ```text
/// version=1
/// slots=<u32>
/// segment_len=<u64>
/// crc32c=<8 lowercase hex digits>
/// ```
pub const WAL_GEOMETRY_SIDECAR: &str = "wal-geometry";

/// Maximum accepted byte length of `<data-dir>/store/wal-geometry`.
const MAX_SIDECAR_BYTES: u64 = 256;

/// Configuration for `rustkube-server-single store delete-key`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreDeleteKeyConfig {
    /// Server data directory (`<data-dir>/store/{wal,checkpoints,wal-geometry}`).
    pub data_dir: PathBuf,
    /// Exact raw storage key to inspect or delete (e.g. `/registry/clusterroles/bad`).
    pub key: String,
    /// When `true`, perform read-only replay and report key + value size without modifying disk.
    pub dry_run: bool,
    /// WAL geometry and durability flags (`--wal-slots`, `--wal-segment-mib`, sync, volatile).
    pub wal: WalTuning,
    /// Whether `--wal-slots` was explicitly provided on the CLI.
    pub wal_slots_explicit: bool,
    /// Whether `--wal-segment-mib` was explicitly provided on the CLI.
    pub wal_segment_mib_explicit: bool,
}

impl StoreDeleteKeyConfig {
    /// Creates a default config targeting `data_dir` and `key` using the
    /// shipped server's default [`WalTuning`] (`4` slots × `64 MiB`, `Probe`).
    #[must_use]
    pub fn new(data_dir: impl Into<PathBuf>, key: impl Into<String>) -> Self {
        Self {
            data_dir: data_dir.into(),
            key: key.into(),
            dry_run: false,
            wal: WalTuning::default(),
            wal_slots_explicit: false,
            wal_segment_mib_explicit: false,
        }
    }

    /// Expected WAL ring [`Geometry`] derived from [`Self::wal`].
    #[must_use]
    pub const fn expected_geometry(&self) -> Geometry {
        Geometry {
            segment_len: self.wal.segment_bytes,
            slots: self.wal.slots,
        }
    }

    /// Validates configuration invariants before touching disk.
    ///
    /// # Errors
    /// [`ServerError`] when `data_dir`, `key`, or `wal` geometry is invalid.
    pub fn validate(&self) -> Result<(), ServerError> {
        if self.data_dir.as_os_str().is_empty() {
            return Err(err_config("--data-dir must not be empty"));
        }
        if self.key.is_empty() {
            return Err(err_config("key must not be empty"));
        }
        if self.key.as_bytes().contains(&0) {
            return Err(err_config("key must not contain NUL bytes"));
        }
        if self.wal.slots < 2 || self.wal.segment_bytes < (1 << 20) {
            return Err(err_config(
                "WAL ring needs >= 2 segments of >= 1 MiB (--wal-segment-mib, --wal-slots)",
            ));
        }
        self.expected_geometry()
            .validate()
            .map_err(|e| err_config(format!("invalid WAL geometry: {e}")))?;
        Ok(())
    }
}

/// Outcome of `rustkube-server-single store delete-key`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteKeyOutcome {
    /// Exact raw key that was inspected or deleted.
    pub key: String,
    /// Length in bytes of the stored value before deletion.
    pub value_bytes: usize,
    /// Previous `mod_rev` of the key.
    pub prev_mod_revision: u64,
    /// New store revision after deletion, or `None` when `--dry-run` was set.
    pub delete_revision: Option<u64>,
    /// `true` only on `--dry-run` when `<data-dir>/store/wal-geometry` was absent.
    pub geometry_unverified: bool,
}

/// Read-only inspection summary returned by [`inspect_key_readonly`].
#[derive(Clone, Debug, PartialEq, Eq)]
struct ReadOnlyInspect {
    /// Target key state if present: `(value_bytes, mod_rev)`.
    found: Option<(usize, Revision)>,
    /// Durable WAL index observed during read-only recovery.
    durable_index: u64,
    /// Free + reclaimable WAL slots available before any `RingFull` checkpoint.
    available_slots: usize,
    /// WAL slots required for term-start `Noop` + single `Delete(target_key)`.
    needed_slots: usize,
}

fn encode_sidecar(geo: Geometry) -> String {
    let body = format!(
        "version=1\nslots={}\nsegment_len={}\n",
        geo.slots, geo.segment_len
    );
    let sum = crc32c(body.as_bytes());
    format!("{body}crc32c={sum:08x}\n")
}

fn decode_sidecar(raw: &str, path: &Path) -> Result<Geometry, ServerError> {
    let lines: Vec<&str> = raw.lines().collect();
    if lines.len() != 4 {
        return Err(err_storage(format!(
            "corrupt WAL geometry sidecar {}: expected 4 lines, got {}",
            path.display(),
            lines.len()
        )));
    }
    let l0 = lines.first().copied().unwrap_or("");
    let l1 = lines.get(1).copied().unwrap_or("");
    let l2 = lines.get(2).copied().unwrap_or("");
    let l3 = lines.get(3).copied().unwrap_or("");
    if l0 != "version=1" {
        return Err(err_storage(format!(
            "unsupported WAL geometry sidecar {} version line {l0:?}",
            path.display()
        )));
    }
    let slots: u32 = l1
        .strip_prefix("slots=")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| {
            err_storage(format!(
                "corrupt WAL geometry sidecar {}: invalid slots line {l1:?}",
                path.display()
            ))
        })?;
    let segment_len: u64 = l2
        .strip_prefix("segment_len=")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| {
            err_storage(format!(
                "corrupt WAL geometry sidecar {}: invalid segment_len line {l2:?}",
                path.display()
            ))
        })?;
    let expected_crc_hex = l3.strip_prefix("crc32c=").ok_or_else(|| {
        err_storage(format!(
            "corrupt WAL geometry sidecar {}: missing crc32c line",
            path.display()
        ))
    })?;
    let expected_crc = u32::from_str_radix(expected_crc_hex, 16).map_err(|e| {
        err_storage(format!(
            "corrupt WAL geometry sidecar {}: invalid crc32c {expected_crc_hex:?}: {e}",
            path.display()
        ))
    })?;
    let body = format!("{l0}\n{l1}\n{l2}\n");
    let actual_crc = crc32c(body.as_bytes());
    if actual_crc != expected_crc {
        return Err(err_storage(format!(
            "corrupt WAL geometry sidecar {}: crc32c mismatch (stored {expected_crc:08x}, computed {actual_crc:08x})",
            path.display()
        )));
    }
    if slots < 2 || segment_len < (1 << 20) {
        return Err(err_storage(format!(
            "corrupt WAL geometry sidecar {}: out-of-range geometry ({slots} slots x {segment_len} bytes)",
            path.display()
        )));
    }
    Geometry { segment_len, slots }.validate().map_err(|e| {
        err_storage(format!(
            "invalid WAL geometry sidecar {}: {e}",
            path.display()
        ))
    })
}

/// Reads and verifies `<store_dir>/wal-geometry` strictly read-only.
///
/// Returns `Ok(None)` if the sidecar does not exist; returns `Err` if it is a
/// symlink, non-regular file, truncated, or fails CRC32C/geometry validation.
pub(crate) fn read_wal_geometry_sidecar(store_dir: &Path) -> Result<Option<Geometry>, ServerError> {
    let path = store_dir.join(WAL_GEOMETRY_SIDECAR);
    match fs::symlink_metadata(&path) {
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(err_storage(format!(
                "WAL geometry sidecar {} must be a regular file (not a symlink or directory)",
                path.display()
            )));
        }
        Ok(meta) if meta.len() > MAX_SIDECAR_BYTES => {
            return Err(err_storage(format!(
                "WAL geometry sidecar {} exceeds {MAX_SIDECAR_BYTES} bytes",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(err_io(format!(
                "stat WAL geometry sidecar {}: {e}",
                path.display()
            )));
        }
    }
    let file = open_regular_readonly(&path)?;
    let mut text = String::new();
    file.take(MAX_SIDECAR_BYTES.saturating_add(1))
        .read_to_string(&mut text)
        .map_err(|e| err_io(format!("read WAL geometry sidecar {}: {e}", path.display())))?;
    if u64::try_from(text.len())
        .ok()
        .is_none_or(|n| n > MAX_SIDECAR_BYTES)
    {
        return Err(err_storage(format!(
            "WAL geometry sidecar {} grew past {MAX_SIDECAR_BYTES} bytes",
            path.display()
        )));
    }
    decode_sidecar(&text, &path).map(Some)
}

/// Atomically writes `<store_dir>/wal-geometry` (tmp file `0600` -> `fsync` ->
/// `rename` -> `fsync(store_dir)`).
pub(crate) fn write_wal_geometry_sidecar(
    store_dir: &Path,
    geo: Geometry,
) -> Result<(), ServerError> {
    geo.validate()
        .map_err(|e| err_config(format!("invalid WAL geometry for sidecar: {e}")))?;
    let payload = encode_sidecar(geo);
    let final_path = store_dir.join(WAL_GEOMETRY_SIDECAR);
    let tmp_path = store_dir.join(format!(
        ".{WAL_GEOMETRY_SIDECAR}.tmp.{}",
        std::process::id()
    ));

    #[cfg(unix)]
    let mut tmp = {
        use rustix::fs::{Mode, OFlags};

        let fd = rustix::fs::open(
            &tmp_path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| err_io(format!("create sidecar tmp {}: {e}", tmp_path.display())))?;
        File::from(fd)
    };
    #[cfg(not(unix))]
    let mut tmp = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)
        .map_err(|e| err_io(format!("create sidecar tmp {}: {e}", tmp_path.display())))?;

    let write_res = tmp
        .write_all(payload.as_bytes())
        .and_then(|()| tmp.sync_all());
    drop(tmp);
    if let Err(e) = write_res {
        let _ignored = fs::remove_file(&tmp_path);
        return Err(err_io(format!(
            "write/fsync sidecar tmp {}: {e}",
            tmp_path.display()
        )));
    }
    if let Err(e) = fs::rename(&tmp_path, &final_path) {
        let _ignored = fs::remove_file(&tmp_path);
        return Err(err_io(format!(
            "rename sidecar {} -> {}: {e}",
            tmp_path.display(),
            final_path.display()
        )));
    }
    sync_dir(store_dir)?;
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), ServerError> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags};

        let fd = rustix::fs::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| err_io(format!("open {} for fsync: {e}", dir.display())))?;
        File::from(fd)
            .sync_all()
            .map_err(|e| err_io(format!("fsync directory {}: {e}", dir.display())))?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

fn require_existing_dir(path: &Path, label: &str) -> Result<(), ServerError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        err_storage(format!(
            "{label} {} does not exist or cannot be stated: {e}",
            path.display()
        ))
    })?;
    if !meta.file_type().is_dir() {
        return Err(err_storage(format!(
            "{label} {} must be a real directory (not a symlink or file)",
            path.display()
        )));
    }
    Ok(())
}

/// Resolves the authoritative WAL geometry from `<store_dir>/wal-geometry` and
/// cross-checks any explicit CLI flags against it.
///
/// Returns `(geometry, geometry_unverified)`.
fn resolve_repair_geometry(
    store_dir: &Path,
    cfg: &StoreDeleteKeyConfig,
) -> Result<(Geometry, bool), ServerError> {
    let sidecar_path = store_dir.join(WAL_GEOMETRY_SIDECAR);
    match read_wal_geometry_sidecar(store_dir)? {
        Some(recorded) => {
            if cfg.wal_slots_explicit && cfg.wal.slots != recorded.slots {
                return Err(err_storage(format!(
                    "--wal-slots={} disagrees with recorded WAL geometry sidecar {} ({} slots x {} bytes)",
                    cfg.wal.slots,
                    sidecar_path.display(),
                    recorded.slots,
                    recorded.segment_len
                )));
            }
            if cfg.wal_segment_mib_explicit && cfg.wal.segment_bytes != recorded.segment_len {
                return Err(err_storage(format!(
                    "--wal-segment-mib ({} bytes) disagrees with recorded WAL geometry sidecar {} ({} slots x {} bytes)",
                    cfg.wal.segment_bytes,
                    sidecar_path.display(),
                    recorded.slots,
                    recorded.segment_len
                )));
            }
            Ok((recorded, false))
        }
        None => {
            if !cfg.dry_run {
                return Err(err_storage(format!(
                    "WAL geometry sidecar {} is missing; start the server once to record WAL geometry, then retry",
                    sidecar_path.display()
                )));
            }
            Ok((cfg.expected_geometry(), true))
        }
    }
}

/// Strictly validates that `<data-dir>/store/wal` contains **every** expected
/// segment `seg-0000.wal .. seg-(slots-1).wal` of exact length `segment_len`,
/// with no missing slots, no extra slots, no symlinks, and no non-canonical
/// `seg-*.wal` entries.
pub(crate) fn validate_expected_wal_segments(
    wal_dir: &Path,
    expected: Geometry,
) -> Result<(), ServerError> {
    expected
        .validate()
        .map_err(|e| err_config(format!("invalid expected WAL geometry: {e}")))?;
    require_existing_dir(wal_dir, "WAL directory")?;

    let mut slots_seen: BTreeSet<u32> = BTreeSet::new();
    let entries = fs::read_dir(wal_dir)
        .map_err(|e| err_io(format!("read WAL directory {}: {e}", wal_dir.display())))?;
    for entry in entries {
        let entry =
            entry.map_err(|e| err_io(format!("read WAL entry in {}: {e}", wal_dir.display())))?;
        let name = entry.file_name();
        #[cfg(unix)]
        let raw_name = {
            use std::os::unix::ffi::OsStrExt as _;
            name.as_bytes()
        };
        #[cfg(not(unix))]
        let raw_name = name.to_string_lossy().into_owned();
        #[cfg(not(unix))]
        let raw_name = raw_name.as_bytes();

        let slot = match parse_segment_name(raw_name) {
            None => continue,
            Some(SegmentName::NonCanonical) => {
                return Err(err_storage(format!(
                    "non-canonical seg-*.wal name in WAL directory {}",
                    wal_dir.display()
                )));
            }
            Some(SegmentName::Slot(slot)) => slot,
        };

        if slot >= expected.slots {
            return Err(err_storage(format!(
                "unexpected WAL segment seg-{slot:04}.wal in {} (slot {slot} >= expected {} slots)",
                wal_dir.display(),
                expected.slots
            )));
        }

        let meta = fs::symlink_metadata(entry.path())
            .map_err(|e| err_io(format!("stat WAL segment {}: {e}", entry.path().display())))?;
        if !meta.file_type().is_file() {
            return Err(err_storage(format!(
                "WAL segment {} must be a regular file (not a symlink or directory)",
                entry.path().display()
            )));
        }
        let len = meta.len();
        if len != expected.segment_len {
            return Err(err_storage(format!(
                "WAL segment {} length {len} differs from expected {} bytes",
                entry.path().display(),
                expected.segment_len
            )));
        }
        slots_seen.insert(slot);
    }

    let missing: Vec<String> = (0..expected.slots)
        .filter(|s| !slots_seen.contains(s))
        .map(|s| format!("seg-{s:04}.wal"))
        .collect();
    if !missing.is_empty() {
        return Err(err_storage(format!(
            "missing expected WAL segment(s) in {}: {} (expected {} slots of {} bytes; refusing to open to avoid forking history)",
            wal_dir.display(),
            missing.join(", "),
            expected.slots,
            expected.segment_len
        )));
    }
    Ok(())
}

/// Exclusive non-blocking `flock` guard on `<data-dir>/store/wal`.
#[cfg(unix)]
struct WalLockGuard {
    _fd: rustix::fd::OwnedFd,
}

/// Acquires `<data-dir>/store/wal`'s exclusive non-blocking `flock` without
/// creating or modifying any files. Refuses immediately if a running server
/// holds the WAL lock.
#[cfg(unix)]
fn lock_wal_dir_exclusive(wal_dir: &Path) -> Result<WalLockGuard, ServerError> {
    use rustix::fs::{FlockOperation, Mode, OFlags};

    let fd = rustix::fs::open(
        wal_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| err_io(format!("open WAL directory {}: {e}", wal_dir.display())))?;
    loop {
        match rustix::fs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(WalLockGuard { _fd: fd }),
            Err(rustix::io::Errno::INTR) => {}
            Err(rustix::io::Errno::WOULDBLOCK) => {
                return Err(err_storage(format!(
                    "data-dir WAL lock on {} is held by a running server; stop rustkube-server-single before running store delete-key",
                    wal_dir.display()
                )));
            }
            Err(e) => {
                return Err(err_io(format!(
                    "flock WAL directory {}: {e}",
                    wal_dir.display()
                )));
            }
        }
    }
}

/// Strictly read-only [`BlockStore`] over an existing WAL directory.
struct ReadOnlyWalFiles {
    geo: Geometry,
    files: Vec<File>,
}

impl ReadOnlyWalFiles {
    fn open(wal_dir: &Path, geo: Geometry) -> Result<Self, ServerError> {
        let cap = usize::try_from(geo.slots)
            .map_err(|e| err_config(format!("WAL slot count exceeds platform usize: {e}")))?;
        let mut files = Vec::with_capacity(cap);
        for slot in 0..geo.slots {
            let path = wal_dir.join(format!("seg-{slot:04}.wal"));
            let file = open_regular_readonly(&path)?;
            let meta = file
                .metadata()
                .map_err(|e| err_io(format!("stat WAL segment {}: {e}", path.display())))?;
            if !meta.file_type().is_file() || meta.len() != geo.segment_len {
                return Err(err_storage(format!(
                    "WAL segment {} changed or does not match expected {} bytes",
                    path.display(),
                    geo.segment_len
                )));
            }
            files.push(file);
        }
        Ok(Self { geo, files })
    }
}

impl BlockStore for ReadOnlyWalFiles {
    fn geometry(&self) -> Geometry {
        self.geo
    }

    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> WalResult<()> {
        let idx = usize::try_from(slot)
            .map_err(|_overflow| wal_err(WalErrorKind::InvalidConfig, "slot over usize"))?;
        let Some(file) = self.files.get_mut(idx) else {
            return Err(wal_err(WalErrorKind::InvalidConfig, "slot out of range"));
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt as _;
            file.read_exact_at(buf, offset)
                .map_err(|_io| wal_err(WalErrorKind::Io, "read WAL segment failed"))
        }
        #[cfg(not(unix))]
        {
            use std::io::{Seek as _, SeekFrom};
            file.seek(SeekFrom::Start(offset))
                .and_then(|_| file.read_exact(buf))
                .map_err(|_io| wal_err(WalErrorKind::Io, "read WAL segment failed"))
        }
    }

    fn write_durable(&mut self, _slot: u32, _offset: u64, _data: &[u8]) -> WalResult<()> {
        Err(wal_err(
            WalErrorKind::Io,
            "write attempted on read-only WAL store",
        ))
    }

    fn prepare_for_writes(&mut self) -> WalResult<()> {
        Err(wal_err(
            WalErrorKind::Io,
            "prepare_for_writes attempted on read-only WAL store",
        ))
    }
}

/// Strictly read-only [`CheckpointStore`] over `<data-dir>/store/checkpoints`.
struct ReadOnlyCheckpointDir {
    dir: PathBuf,
    owner: u64,
}

impl ReadOnlyCheckpointDir {
    fn new(dir: PathBuf) -> Self {
        Self { dir, owner: 0 }
    }
}

impl CheckpointStore for ReadOnlyCheckpointDir {
    fn bind(&mut self, owner: u64) {
        self.owner = owner;
    }

    fn bound_owner(&self) -> u64 {
        self.owner
    }

    fn list(&mut self) -> io::Result<Vec<u64>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if let Some((index, false)) = parse_checkpoint_file_name(&name) {
                out.push(index);
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    fn read(&mut self, index: u64, max_len: u64) -> io::Result<Vec<u8>> {
        let path = self.dir.join(format!("checkpoint-{index:020}.chk"));
        let file = open_regular_readonly(&path).map_err(|e| io::Error::other(e.to_string()))?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "checkpoint entry is not a regular file",
            ));
        }
        if meta.len() > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "checkpoint exceeds max_checkpoint_bytes",
            ));
        }
        let cap = usize::try_from(meta.len()).unwrap_or(0);
        let mut buf = Vec::with_capacity(cap);
        file.take(max_len.saturating_add(1)).read_to_end(&mut buf)?;
        if u64::try_from(buf.len()).ok().is_none_or(|n| n > max_len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "checkpoint grew past max_checkpoint_bytes during read",
            ));
        }
        Ok(buf)
    }

    fn publish(&mut self, _index: u64, _bytes: &[u8]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "publish attempted on read-only checkpoint store",
        ))
    }

    fn remove(&mut self, _index: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "remove attempted on read-only checkpoint store",
        ))
    }

    fn sync(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn open_regular_readonly(path: &Path) -> Result<File, ServerError> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags};

        let fd = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| err_io(format!("open {} read-only: {e}", path.display())))?;
        Ok(File::from(fd))
    }
    #[cfg(not(unix))]
    {
        File::open(path).map_err(|e| err_io(format!("open {} read-only: {e}", path.display())))
    }
}

fn apply_entry_readonly(kind: EntryKind, target_key: &[u8], found: &mut Option<(usize, Revision)>) {
    match kind {
        EntryKind::Noop | EntryKind::Compact { .. } => {}
        EntryKind::Put(p) => {
            if p.key.as_ref() == target_key {
                *found = Some((p.value.len(), p.mod_rev));
            }
        }
        EntryKind::Delete { key, .. } => {
            if key.as_ref() == target_key {
                *found = None;
            }
        }
        EntryKind::Batch { ops, .. } => {
            for m in ops {
                match m {
                    BatchMutation::Put(p) => {
                        if p.key.as_ref() == target_key {
                            *found = Some((p.value.len(), p.mod_rev));
                        }
                    }
                    BatchMutation::Delete { key } => {
                        if key.as_ref() == target_key {
                            *found = None;
                        }
                    }
                }
            }
        }
    }
}

/// Computes the exact number of free/reclaimable WAL slots that `WalEngine`
/// can activate on open without hitting `RingFull` (matching
/// `WalEngine::reclaimable_slots(false)` in `rk-wal/src/engine.rs:760-777`).
fn count_available_wal_slots(slots: &[SlotState], chain: &[SegmentInfo], floor: u64) -> usize {
    let unused = slots
        .iter()
        .filter(|s| matches!(s, SlotState::Unused))
        .count();
    let newest_ok = unused > 0 || chain.len() > 1;
    let limit = if newest_ok {
        chain.len()
    } else {
        chain.len().saturating_sub(1)
    };
    let recyclable = chain
        .iter()
        .take(limit)
        .take_while(|seg| seg.last_index() <= floor)
        .count();
    unused.saturating_add(recyclable)
}

/// Computes how many fresh WAL slot activations are required to append one
/// term-start `Noop` plus one `Delete(target_key)` on a newly opened (sealed)
/// WAL segment.
fn needed_wal_slots_for_delete(segment_len: u64, key_len: usize) -> Result<usize, ServerError> {
    let mut scratch = Vec::new();
    LogEntry {
        term: 1,
        index: 1,
        kind: EntryKind::Noop,
    }
    .encode_into(&mut scratch)
    .map_err(|e| err_storage(format!("size noop entry: {e}")))?;
    let noop_payload = scratch.len().saturating_add(RECORD_PREFIX_LEN);
    let noop_frame =
        frame_len_for(noop_payload).ok_or_else(|| err_storage("noop frame size overflow"))?;

    scratch.clear();
    LogEntry {
        term: 1,
        index: 2,
        kind: EntryKind::Delete {
            key: bytes::Bytes::from(vec![0u8; key_len]),
            mod_rev: Revision::INITIAL,
        },
    }
    .encode_into(&mut scratch)
    .map_err(|e| err_storage(format!("size delete entry: {e}")))?;
    let del_payload = scratch.len().saturating_add(RECORD_PREFIX_LEN);
    let del_frame = frame_len_for(del_payload)
        .ok_or_else(|| err_storage("delete key exceeds maximum WAL frame size"))?;

    let noop_u64 = u64::try_from(noop_frame)
        .map_err(|e| err_storage(format!("noop frame length exceeds u64: {e}")))?;
    let del_u64 = u64::try_from(del_frame)
        .map_err(|e| err_storage(format!("delete frame length exceeds u64: {e}")))?;
    let both = BLOCK_U64
        .checked_add(noop_u64)
        .and_then(|n| n.checked_add(del_u64));
    if both.is_some_and(|end| end <= segment_len) {
        Ok(1)
    } else {
        Ok(2)
    }
}

/// Replays the latest valid checkpoint plus the durable WAL tail strictly
/// read-only to inspect `target_key`, cross-check segment headers & checkpoint
/// bounds, and compute free/reclaimable WAL slot availability (zero appends,
/// zero checkpoints, zero `fsync`s).
fn inspect_key_readonly(
    wal_dir: &Path,
    ckpt_dir: &Path,
    expected_geo: Geometry,
    target_key: &[u8],
) -> Result<ReadOnlyInspect, ServerError> {
    let raft_cfg = RaftConfig::default();
    let mut ro_ckpts = ReadOnlyCheckpointDir::new(ckpt_dir.to_path_buf());
    let loaded = load_latest(
        &mut ro_ckpts,
        raft_cfg.retain_checkpoints,
        raft_cfg.max_checkpoint_bytes,
    )
    .map_err(|e| err_storage(format!("load checkpoints read-only: {e}")))?;

    let base_index = loaded.latest.as_ref().map_or(0, |c| c.meta.applied_index);
    let floor = loaded
        .retained_valid
        .iter()
        .chain(&loaded.skipped)
        .chain(&loaded.stale)
        .copied()
        .fold(base_index, u64::min);

    let (mut term, mut found) = match loaded.latest {
        Some(ckpt) => {
            let hit = ckpt
                .entries
                .iter()
                .find(|kv| kv.key.as_ref() == target_key)
                .map(|kv| (kv.value.len(), kv.mod_rev));
            (ckpt.meta.term, hit)
        }
        None => (0u64, None),
    };

    let ro_wal = ReadOnlyWalFiles::open(wal_dir, expected_geo)?;
    let mut wal = WalEngine::open_read_only(ro_wal, ChainBreakPolicy::Refuse)
        .map_err(|e| err_storage(format!("recover WAL read-only: {e}")))?;
    let chain: Vec<SegmentInfo> = wal.segments().collect();
    for seg in &chain {
        if seg.slot >= expected_geo.slots {
            return Err(err_storage(format!(
                "WAL segment header slot {} exceeds expected slot count {}",
                seg.slot, expected_geo.slots
            )));
        }
    }
    let durable_index = wal.durable_index();
    if base_index > durable_index {
        return Err(err_storage("WAL ends below the latest checkpoint index"));
    }
    if durable_index > base_index && wal.first_index() > base_index.saturating_add(1) {
        return Err(err_storage(format!(
            "WAL is missing records between checkpoint index {base_index} and WAL start {}",
            wal.first_index()
        )));
    }

    let available_slots = count_available_wal_slots(wal.slots(), &chain, floor);
    let needed_slots = needed_wal_slots_for_delete(expected_geo.segment_len, target_key.len())?;

    let mut expect = base_index.saturating_add(1);
    let mut replay_err: Option<ServerError> = None;
    if durable_index > base_index {
        wal.replay(expect, u64::MAX, |rec| {
            if rec.kind != WalRecordKind::Entry {
                replay_err = Some(err_storage("unexpected WAL record kind during replay"));
                return ControlFlow::Break(());
            }
            let entry = match LogEntry::decode(rec.data) {
                Ok(e) => e,
                Err(e) => {
                    replay_err = Some(err_storage(format!("decode WAL entry: {e}")));
                    return ControlFlow::Break(());
                }
            };
            if entry.index != rec.index || entry.index != expect {
                replay_err = Some(err_storage("WAL log index is not contiguous"));
                return ControlFlow::Break(());
            }
            if entry.term < term {
                replay_err = Some(err_storage("WAL log term regressed"));
                return ControlFlow::Break(());
            }
            term = entry.term;
            apply_entry_readonly(entry.kind, target_key, &mut found);
            expect = expect.saturating_add(1);
            ControlFlow::Continue(())
        })
        .map_err(|e| err_storage(format!("replay WAL read-only: {e}")))?;
    }
    if let Some(e) = replay_err {
        return Err(e);
    }
    let last_replayed = expect.saturating_sub(1);
    if last_replayed != durable_index.max(base_index) {
        return Err(err_storage(format!(
            "read-only WAL replay stopped at {last_replayed}, expected {}",
            durable_index.max(base_index)
        )));
    }
    Ok(ReadOnlyInspect {
        found,
        durable_index,
        available_slots,
        needed_slots,
    })
}

/// Returns the durable WAL index via read-only recovery (used by tests to
/// assert exact WAL append counts without mutating the store).
#[doc(hidden)]
pub fn read_only_durable_index(data_dir: &Path, expected: Geometry) -> Result<u64, ServerError> {
    let wal_dir = data_dir.join("store").join("wal");
    let ckpt_dir = data_dir.join("store").join("checkpoints");
    validate_expected_wal_segments(&wal_dir, expected)?;
    Ok(inspect_key_readonly(&wal_dir, &ckpt_dir, expected, b"")?.durable_index)
}

async fn shutdown_store_blocking(store: RaftStore) {
    let _joined = tokio::task::spawn_blocking(move || {
        store.shutdown();
    })
    .await;
}

/// Opens `<data-dir>/store` offline under the exclusive data-dir and WAL locks,
/// verifies the persisted WAL geometry sidecar and expected segment ring, and
/// either reports key + value size via pure read-only replay (`--dry-run`) or
/// deletes that single key through the crash-safe `RaftStore` / `rk-wal` write
/// path (refusing before any writable open if the WAL ring has no free slot).
///
/// # Errors
/// [`ServerError`] when validation fails, the data directory is missing or
/// locked by a running server, the geometry sidecar is missing (writable mode)
/// or disagrees with CLI flags, any expected WAL segment is missing/mismatched,
/// all WAL slots are pinned (would force a `RingFull` checkpoint), the key does
/// not exist, or storage I/O fails.
pub async fn delete_key(cfg: &StoreDeleteKeyConfig) -> Result<DeleteKeyOutcome, ServerError> {
    cfg.validate()?;

    let cfg_cloned = cfg.clone();
    let key_bytes = cfg.key.as_bytes().to_vec();

    // Phase 1: lock + sidecar geometry check + strict segment check + read-only replay.
    // For `--dry-run`, missing keys, or a full/pinned WAL ring, we return from
    // this phase without ever opening a writable store or touching a byte on disk.
    let preflight = tokio::task::spawn_blocking(move || {
        require_existing_dir(&cfg_cloned.data_dir, "data-dir")?;
        let store_dir = cfg_cloned.data_dir.join("store");
        let wal_dir = store_dir.join("wal");
        let ckpt_dir = store_dir.join("checkpoints");
        if !store_dir.exists() && cfg_cloned.data_dir.join("ha").is_dir() {
            return Err(err_config(format!(
                "`store delete-key` only supports single-node stores ({}), not HA voter stores ({})",
                store_dir.display(),
                cfg_cloned.data_dir.join("ha").display(),
            )));
        }
        require_existing_dir(&store_dir, "store directory")?;
        require_existing_dir(&wal_dir, "WAL directory")?;
        require_existing_dir(&ckpt_dir, "checkpoint directory")?;

        let init_lock = if cfg_cloned.dry_run {
            try_acquire_init_lock_readonly(&cfg_cloned.data_dir)?
        } else {
            Some(try_acquire_init_lock(&cfg_cloned.data_dir)?)
        };
        #[cfg(unix)]
        let wal_lock = lock_wal_dir_exclusive(&wal_dir)?;

        let (expected_geo, geometry_unverified) = resolve_repair_geometry(&store_dir, &cfg_cloned)?;
        validate_expected_wal_segments(&wal_dir, expected_geo)?;
        let inspect = inspect_key_readonly(&wal_dir, &ckpt_dir, expected_geo, &key_bytes)?;
        #[cfg(unix)]
        drop(wal_lock);

        let Some((value_bytes, prev_mod_rev)) = inspect.found else {
            drop(init_lock);
            return Err(err_storage(format!(
                "key not found: {:?}",
                String::from_utf8_lossy(&key_bytes)
            )));
        };

        if cfg_cloned.dry_run {
            drop(init_lock);
            return Ok((None, value_bytes, prev_mod_rev, geometry_unverified));
        }

        if inspect.available_slots < inspect.needed_slots {
            drop(init_lock);
            return Err(err_storage(format!(
                "WAL ring has no free or reclaimable slot ({} available, need {}); deleting now would force a RingFull checkpoint; start the server once so it checkpoints, then retry",
                inspect.available_slots, inspect.needed_slots
            )));
        }

        // Phase 2 (write): still holding `_init_lock`, open RaftStore with
        // periodic checkpoints disabled (`checkpoint_every_entries = 0`) so
        // only the minimum term-start Noop + single CAS Delete are appended.
        let mut wal_cfg = LinuxStoreConfig::new(wal_dir);
        wal_cfg.geometry = expected_geo;
        wal_cfg.sync = match cfg_cloned.wal.sync {
            WalSync::Probe => SyncChoice::Probe(ProbeConfig::default()),
            WalSync::Fdatasync => SyncChoice::Fixed(SyncMode::BufferedFdatasync),
        };
        wal_cfg.allow_volatile = cfg_cloned.wal.allow_volatile;
        let raft_cfg = RaftConfig {
            checkpoint_every_entries: 0,
            ..RaftConfig::default()
        };
        let (store, _report) = RaftStore::open_linux(wal_cfg, ckpt_dir, raft_cfg)
            .map_err(|e| err_storage(format!("open durable RaftStore: {e}")))?;
        Ok::<_, ServerError>((
            Some((init_lock, store)),
            value_bytes,
            prev_mod_rev,
            geometry_unverified,
        ))
    })
    .await
    .map_err(|e| err_storage(format!("store repair task failed: {e}")))??;

    let (write_handle, value_bytes, prev_mod_rev, geometry_unverified) = preflight;
    let Some((init_lock, store)) = write_handle else {
        return Ok(DeleteKeyOutcome {
            key: cfg.key.clone(),
            value_bytes,
            prev_mod_revision: prev_mod_rev.0,
            delete_revision: None,
            geometry_unverified,
        });
    };

    let result = commit_single_delete(&store, cfg, value_bytes, prev_mod_rev).await;
    shutdown_store_blocking(store).await;
    drop(init_lock);
    result
}

async fn commit_single_delete(
    store: &RaftStore,
    cfg: &StoreDeleteKeyConfig,
    value_bytes: usize,
    prev_mod_rev: Revision,
) -> Result<DeleteKeyOutcome, ServerError> {
    let outcome = store
        .txn(TxnRequest::delete(
            bytes::Bytes::copy_from_slice(cfg.key.as_bytes()),
            Some(prev_mod_rev),
        ))
        .await
        .map_err(|e| err_storage(format!("delete key {:?}: {e}", cfg.key)))?;
    let Some(delete_rev) = outcome.committed_rev() else {
        return Err(err_storage(format!(
            "delete key {:?} did not commit (mod_revision {prev_mod_rev} changed concurrently)",
            cfg.key
        )));
    };
    Ok(DeleteKeyOutcome {
        key: cfg.key.clone(),
        value_bytes,
        prev_mod_revision: prev_mod_rev.0,
        delete_revision: Some(delete_rev.0),
        geometry_unverified: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::acquire_init_lock;

    const TEST_SEG_LEN: u64 = 1 << 20;
    const TEST_SLOTS: u32 = 4;

    fn test_wal_tuning() -> WalTuning {
        WalTuning {
            segment_bytes: TEST_SEG_LEN,
            slots: TEST_SLOTS,
            sync: WalSync::Fdatasync,
            allow_volatile: true,
        }
    }

    async fn seed_store(data_dir: &Path, pairs: &[(&[u8], &[u8])], with_sidecar: bool) {
        let store_dir = data_dir.join("store");
        let wal_dir = store_dir.join("wal");
        let ckpt_dir = store_dir.join("checkpoints");
        fs::create_dir_all(&wal_dir).unwrap();
        fs::create_dir_all(&ckpt_dir).unwrap();

        let geo = Geometry {
            segment_len: TEST_SEG_LEN,
            slots: TEST_SLOTS,
        };
        let mut wal_cfg = LinuxStoreConfig::new(wal_dir);
        wal_cfg.geometry = geo;
        wal_cfg.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
        wal_cfg.allow_volatile = true;
        let (store, _report) =
            RaftStore::open_linux(wal_cfg, ckpt_dir, RaftConfig::default()).unwrap();
        if with_sidecar {
            write_wal_geometry_sidecar(&store_dir, geo).unwrap();
        }
        for (k, v) in pairs {
            store
                .txn(TxnRequest::put(
                    bytes::Bytes::copy_from_slice(k),
                    bytes::Bytes::copy_from_slice(v),
                ))
                .await
                .unwrap();
        }
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .unwrap();
    }

    async fn read_key(data_dir: &Path, key: &[u8]) -> Option<Vec<u8>> {
        let store_dir = data_dir.join("store");
        let wal_dir = store_dir.join("wal");
        let ckpt_dir = store_dir.join("checkpoints");
        let mut wal_cfg = LinuxStoreConfig::new(&wal_dir);
        wal_cfg.geometry = Geometry {
            segment_len: TEST_SEG_LEN,
            slots: TEST_SLOTS,
        };
        wal_cfg.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
        wal_cfg.allow_volatile = true;
        let (store, _report) =
            RaftStore::open_linux(wal_cfg, ckpt_dir, RaftConfig::default()).unwrap();
        let val = store
            .get(key, None)
            .await
            .unwrap()
            .0
            .map(|kv| kv.value.to_vec());
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .unwrap();
        val
    }

    fn repair_cfg(data_dir: &Path, key: &str, dry_run: bool) -> StoreDeleteKeyConfig {
        StoreDeleteKeyConfig {
            data_dir: data_dir.to_path_buf(),
            key: key.to_owned(),
            dry_run,
            wal: test_wal_tuning(),
            wal_slots_explicit: true,
            wal_segment_mib_explicit: true,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dry_run_reports_size_and_delete_removes_exactly_one_key_durably() {
        let dir = tempfile::tempdir().unwrap();
        let corrupt = b"\xff\xff\xff\xff\x00corrupt-protobuf";
        let keeper = b"{\"kind\":\"ClusterRole\"}";
        seed_store(
            dir.path(),
            &[
                (b"/registry/clusterroles/bad", corrupt),
                (b"/registry/clusterroles/good", keeper),
            ],
            true,
        )
        .await;

        let geo = Geometry {
            segment_len: TEST_SEG_LEN,
            slots: TEST_SLOTS,
        };
        let idx_before = read_only_durable_index(dir.path(), geo).unwrap();

        // --dry-run inspects read-only without advancing durable_index or deleting.
        let dry = delete_key(&repair_cfg(dir.path(), "/registry/clusterroles/bad", true))
            .await
            .unwrap();
        assert_eq!(dry.key, "/registry/clusterroles/bad");
        assert_eq!(dry.value_bytes, corrupt.len());
        assert!(dry.delete_revision.is_none());
        assert!(!dry.geometry_unverified);
        assert_eq!(
            read_only_durable_index(dir.path(), geo).unwrap(),
            idx_before,
            "dry-run must append zero WAL entries"
        );

        // Real delete appends ONLY term-start Noop + single Delete (delta == 2).
        let del = delete_key(&repair_cfg(dir.path(), "/registry/clusterroles/bad", false))
            .await
            .unwrap();
        assert_eq!(del.key, "/registry/clusterroles/bad");
        assert_eq!(del.value_bytes, corrupt.len());
        assert_eq!(del.prev_mod_revision, dry.prev_mod_revision);
        assert!(
            del.delete_revision
                .is_some_and(|r| r > dry.prev_mod_revision)
        );
        let idx_after = read_only_durable_index(dir.path(), geo).unwrap();
        assert_eq!(
            idx_after,
            idx_before + 2,
            "real delete must append only term-start Noop + 1 Delete"
        );

        // Deleting a missing key fails read-only (zero WAL entries appended).
        let missing = delete_key(&repair_cfg(dir.path(), "/registry/clusterroles/bad", false))
            .await
            .unwrap_err();
        assert!(missing.message().contains("key not found"), "{missing}");
        assert_eq!(
            read_only_durable_index(dir.path(), geo).unwrap(),
            idx_after,
            "missing-key delete must append zero WAL entries"
        );

        // Reopen store: deleted key is gone, sibling key survives untouched.
        assert_eq!(
            read_key(dir.path(), b"/registry/clusterroles/bad").await,
            None
        );
        assert_eq!(
            read_key(dir.path(), b"/registry/clusterroles/good")
                .await
                .as_deref(),
            Some(keeper.as_slice())
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refuses_while_wal_or_init_lock_is_held_and_on_missing_or_mismatched_geometry() {
        let dir = tempfile::tempdir().unwrap();
        // Uninitialized dir is refused without creating WAL files.
        let uninit = delete_key(&repair_cfg(dir.path(), "/registry/clusterroles/x", true))
            .await
            .unwrap_err();
        assert!(
            uninit.message().contains("does not exist"),
            "unexpected error: {uninit}"
        );
        assert!(!dir.path().join("store").exists());

        seed_store(
            dir.path(),
            &[(b"/registry/clusterroles/bad", b"corrupt")],
            false,
        )
        .await;

        // Without sidecar: writable delete refuses; dry-run succeeds with geometry_unverified=true.
        let no_sc = delete_key(&repair_cfg(dir.path(), "/registry/clusterroles/bad", false))
            .await
            .unwrap_err();
        assert!(
            no_sc
                .message()
                .contains("start the server once to record WAL geometry, then retry"),
            "{no_sc}"
        );
        let dry_unverified =
            delete_key(&repair_cfg(dir.path(), "/registry/clusterroles/bad", true))
                .await
                .unwrap();
        assert!(dry_unverified.geometry_unverified);

        // Write sidecar and verify explicit flag mismatch is refused.
        let geo = Geometry {
            segment_len: TEST_SEG_LEN,
            slots: TEST_SLOTS,
        };
        write_wal_geometry_sidecar(&dir.path().join("store"), geo).unwrap();
        let wrong_geo = StoreDeleteKeyConfig {
            data_dir: dir.path().to_path_buf(),
            key: "/registry/clusterroles/bad".to_owned(),
            dry_run: true,
            wal: WalTuning {
                allow_volatile: true,
                sync: WalSync::Fdatasync,
                ..WalTuning::default()
            },
            wal_slots_explicit: false,
            wal_segment_mib_explicit: true,
        };
        let geo_err = delete_key(&wrong_geo).await.unwrap_err();
        assert!(
            geo_err.message().contains("disagrees with recorded"),
            "{geo_err}"
        );

        // 1. Holding the WAL lock (running RaftStore) must refuse both dry-run and delete.
        let store_dir = dir.path().join("store");
        let wal_dir = store_dir.join("wal");
        let mut wal_cfg = LinuxStoreConfig::new(&wal_dir);
        wal_cfg.geometry = geo;
        wal_cfg.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
        wal_cfg.allow_volatile = true;
        let (live_store, _) = RaftStore::open_linux(
            wal_cfg,
            store_dir.join("checkpoints"),
            RaftConfig::default(),
        )
        .unwrap();

        for dry in [true, false] {
            let err = delete_key(&repair_cfg(dir.path(), "/registry/clusterroles/bad", dry))
                .await
                .unwrap_err();
            assert!(
                err.message().contains("lock"),
                "dry={dry}: expected lock error, got {err}"
            );
        }
        tokio::task::spawn_blocking(move || live_store.shutdown())
            .await
            .unwrap();

        // 2. Holding `.init.lock` (server initializing) must also refuse immediately.
        let init_guard = acquire_init_lock(dir.path()).unwrap();
        let err = delete_key(&repair_cfg(dir.path(), "/registry/clusterroles/bad", true))
            .await
            .unwrap_err();
        assert!(err.message().contains("lock"), "{err}");
        drop(init_guard);

        // Once locks are released, dry-run succeeds with verified geometry.
        let ok = delete_key(&repair_cfg(dir.path(), "/registry/clusterroles/bad", true))
            .await
            .unwrap();
        assert_eq!(ok.value_bytes, 7);
        assert!(!ok.geometry_unverified);
    }
}
