//! Content-addressed OCI blob, layer, and manifest store with atomic commits,
//! crash-safe layer durability ([`LayerDurability`]), generation-coupled
//! `meta.json` markers, `0o700` directory confinement, and RAII
//! temporary-file cleanup.
//!
//! ## Layer durability protocol
//! [`ImageStore::open`] classifies the store filesystem ONCE
//! ([`classify_layer_durability`]) and every staging directory from
//! [`ImageStore::create_temp_dir`] inherits that mode:
//! * [`LayerDurability::SyncFs`] (ext4 / XFS / btrfs / tmpfs on Linux
//!   `>= 5.8`): the [`TempDirGuard`] pins an `O_RDONLY | O_DIRECTORY` fd
//!   opened BEFORE anything is unpacked into it (the per-superblock writeback
//!   `errseq` sample point). [`unpack_layer_file_staged`](crate::unpack_layer_file_staged)
//!   skips the per-file `sync_data`, and
//!   [`ImageStore::commit_layer_with_meta`] issues exactly one `syncfs(2)` on
//!   that pinned fd instead of walking the tree; any error (including a
//!   background writeback error since the fd was opened) fails the commit
//!   closed and the staged tree is removed unpublished.
//! * [`LayerDurability::PerFile`] (everything else: overlayfs, NFS, FUSE,
//!   unknown magic, older or unparsable kernel): every regular file is
//!   `sync_data()`'d while its writable fd is open during unpack and every
//!   staged directory is `fsync`ed deepest-first before the commit `rename`.
//!
//! Both modes then write + `fsync` `meta.json`, `fsync` the bundle
//! directory, atomically `rename` the bundle into `layers/sha256/<hex>`, and
//! `fsync` the parent directory.
//!
//! Layout under `<root>/` (all store directories enforced to `0o700`):
//! * `blobs/sha256/<hex>` — immutable compressed/raw blobs verified by SHA-256
//! * `layers/sha256/<hex>/` — atomic generation-coupled layer bundle keyed by uncompressed `diff_id`:
//!   * `layers/sha256/<hex>/rootfs/` — unpacked OCI layer rootfs (used as overlayfs `lowerdir`)
//!   * `layers/sha256/<hex>/meta.json` — JSON [`LayerMeta`] (`privileged`,
//!     `has_fallback_whiteouts`, `uncompressed_bytes`), written & fsynced inside the
//!     staging directory BEFORE the single atomic `rename`
//! * `manifests/<ref-platform-hash>.json` — atomic metadata records for pulled image references
//! * `blob_diff_links/sha256/<blob-hex>` — durable **verified** JSON
//!   [`VerifiedLayerDescriptor`] `(blob, diff_id, compression,
//!   compressed_size)`, written atomically ONLY after the blob was
//!   downloaded (size-checked), decompressed with exactly `compression`, and
//!   `sha256(uncompressed) == diff_id` was verified (see
//!   [`ImageStore::write_blob_diff_link`]). Legacy plain-text links are
//!   treated as absent (fail closed: re-verify).
//! * `tmp/` — `0o700` staging directory with `getrandom` nonces for atomic write + `fsync` + `rename` commits

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, PoisonError};

use rustix::fs::{FlockOperation, Mode, OFlags, fstatfs, fsync, openat, syncfs};
use serde::{Deserialize, Serialize};

use crate::digest::{Digest, Sha256Hasher};
use crate::error::{Error, Result};
use crate::manifest::{ImageConfig, LayerCompression, Platform};
use crate::reference::ImageReference;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Result returned after successfully pulling and unpacking an OCI image.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PulledImage {
    /// Canonical normalized OCI image reference.
    pub reference: ImageReference,
    /// Verified SHA-256 digest of the resolved platform-specific manifest.
    pub manifest_digest: Digest,
    /// Verified SHA-256 digest of the image configuration blob.
    pub config_digest: Digest,
    /// Parsed OCI image configuration.
    pub config: ImageConfig,
    /// Unpacked layer directories ordered base-first (`layers[0]` = base, `layers[n-1]` = top).
    pub layer_dirs: Vec<PathBuf>,
}

impl PulledImage {
    /// Returns unpacked layer directories in Linux `overlayfs` `lowerdir` order
    /// (topmost first). Repeated content digests share a directory. OverlayFS
    /// rejects a repeated lowerdir, and the topmost copy shadows all others.
    #[must_use]
    pub fn overlay_lower_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::with_capacity(self.layer_dirs.len());
        for path in self.layer_dirs.iter().rev() {
            if !dirs.contains(path) {
                dirs.push(path.clone());
            }
        }
        dirs
    }
}

/// Current [`StoredManifestRecord::record_version`]. Records below this
/// version are cache misses on [`ImageStore::load_image`] so they are
/// re-pulled and re-verified: pre-R8 records (`< 2`) carry no
/// [`StoredManifestRecord::verified_layers`], and `2` (R8-era) records were
/// written before the strict size + digest verification of every cached
/// blob (their descriptors may record a wrong compressed size).
pub const MANIFEST_RECORD_VERSION: u32 = 3;

/// Format version of every `blob_diff_links/sha256/<blob>` record
/// (`"version"` field). A link without it — plain-text (legacy) or the
/// R8-era JSON body written before R9's strict size + digest verification
/// (which could record `99` bytes for a `100`-byte blob) — or with any
/// other version is NEVER a verified association: the layer is a cache
/// miss and its blob is re-verified end to end.
pub const BLOB_DIFF_LINK_VERSION: u32 = 3;

const _: () = assert!(BLOB_DIFF_LINK_VERSION >= 3 && MANIFEST_RECORD_VERSION >= 3);

/// A manifest layer whose compressed blob was verified end to end on this
/// node: downloaded with exactly `compressed_size` bytes hashing to
/// `blob_digest`, decompressed with `compression`, and the uncompressed
/// stream hashed to `diff_id`.
///
/// Persisted both as the `blob_diff_links/sha256/<blob>` record and, in
/// manifest order, on every [`StoredManifestRecord`]. Also the in-flight
/// layer dedup key: two manifests differing in ANY field never share a
/// verification.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct VerifiedLayerDescriptor {
    /// Compressed (manifest descriptor) blob digest.
    pub blob_digest: Digest,
    /// Uncompressed layer digest (`rootfs.diff_ids[i]`).
    pub diff_id: Digest,
    /// Compression the blob was verified to decode with.
    pub compression: LayerCompression,
    /// Exact compressed byte size of the blob.
    pub compressed_size: u64,
}

/// On-disk JSON body of `blob_diff_links/sha256/<blob>` (the blob digest is
/// the file name).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BlobDiffLinkRecord {
    /// [`BLOB_DIFF_LINK_VERSION`]; required (pre-v3 records lack it).
    version: u32,
    diff_id: Digest,
    compression: LayerCompression,
    compressed_size: u64,
}

/// On-disk JSON record written atomically under `manifests/<key-hash>.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StoredManifestRecord {
    /// Record schema version; see [`MANIFEST_RECORD_VERSION`]. Absent on
    /// legacy (pre-R8) records, which deserialize as `0`.
    #[serde(default)]
    pub record_version: u32,
    /// Canonical image reference string.
    pub reference: String,
    /// Target platform (`os`/`architecture`/`variant`) for which this manifest was resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<Platform>,
    /// Resolved platform manifest digest.
    pub manifest_digest: Digest,
    /// Image config blob digest.
    pub config_digest: Digest,
    /// Ordered layer `diff_id` digests (base-first).
    pub diff_ids: Vec<Digest>,
    /// Ordered (base-first) verified layer descriptors, one per `diff_ids`
    /// entry. Absent on legacy records (⇒ cache miss on load).
    #[serde(default)]
    pub verified_layers: Vec<VerifiedLayerDescriptor>,
}

/// Generation-coupled metadata file (`layers/sha256/<hex>/meta.json`) written
/// and `fsync`ed inside the staging bundle directory alongside `rootfs/` BEFORE
/// the single atomic `rename(tmp_dir, layers/sha256/<hex>)`.
///
/// Stored outside `rootfs/` so it never leaks into mounted container filesystems,
/// while guaranteeing `rootfs/` and `meta.json` are atomically published together
/// and a losing concurrent publisher can never overwrite the winner's metadata.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LayerMeta {
    /// Whether the layer was unpacked with full whiteout/xattr/chown privilege.
    pub privileged: bool,
    /// Whether any whiteout or privileged metadata degraded to an unprivileged fallback.
    pub has_fallback_whiteouts: bool,
    /// Total uncompressed tar byte count of this layer (required; never defaults to 0).
    pub uncompressed_bytes: u64,
}

impl LayerMeta {
    /// Serializes this metadata record as canonical JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self)
            .map_err(|err| Error::store(None, format!("serialize layer meta.json: {err}")))
    }

    /// Parses a `meta.json` payload; returns `None` if malformed or missing any required field.
    #[must_use]
    pub fn from_json_slice(bytes: &[u8]) -> Option<Self> {
        serde_json::from_slice(bytes).ok()
    }

    /// Returns `true` if this cached layer satisfies a `StrictPrivileged` pull.
    #[must_use]
    pub const fn satisfies_strict_privileged(&self) -> bool {
        self.privileged && !self.has_fallback_whiteouts
    }
}

/// `statfs.f_type` of ext4 (also ext2/ext3).
pub const EXT4_SUPER_MAGIC: u64 = 0xEF53;
/// `statfs.f_type` of XFS.
pub const XFS_SUPER_MAGIC: u64 = 0x5846_5342;
/// `statfs.f_type` of btrfs.
pub const BTRFS_SUPER_MAGIC: u64 = 0x9123_683E;
/// `statfs.f_type` of tmpfs.
pub const TMPFS_MAGIC: u64 = 0x0102_1994;
/// `statfs.f_type` of overlayfs (never [`LayerDurability::SyncFs`]).
pub const OVERLAYFS_SUPER_MAGIC: u64 = 0x794C_7630;

/// Filesystems whose `syncfs(2)` flushes every dirty inode AND commits the
/// journal / log / transaction, so directory entries are durable too.
pub const SYNCFS_FS_MAGIC_ALLOWLIST: [u64; 4] = [
    EXT4_SUPER_MAGIC,
    XFS_SUPER_MAGIC,
    BTRFS_SUPER_MAGIC,
    TMPFS_MAGIC,
];

/// First Linux `(major, minor)` whose `syncfs(2)` reports writeback errors
/// through the per-superblock `errseq` sampled when the fd was opened
/// (commit `735e4ae5ba28`, v5.8). Older kernels may return `0` after a lost
/// write, so they always get [`LayerDurability::PerFile`].
pub const SYNCFS_MIN_KERNEL: (u32, u32) = (5, 8);

const _: () = assert!(SYNCFS_MIN_KERNEL.0 == 5 && SYNCFS_MIN_KERNEL.1 == 8);

/// How an unpacked layer tree is made crash-durable before it is published.
///
/// Decided ONLY by the store ([`ImageStore::open`] via
/// [`classify_layer_durability`]); callers can downgrade to
/// [`Self::PerFile`] ([`ImageStore::open_with_durability`]) but never force
/// [`Self::SyncFs`] onto a filesystem that was not classified as such.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum LayerDurability {
    /// One `syncfs(2)` per layer on the staging directory fd pinned by
    /// [`ImageStore::create_temp_dir`] (before any unpack write); per-file
    /// `sync_data` and the per-directory tree `fsync` are skipped.
    SyncFs,
    /// `sync_data()` per extracted regular file plus `fsync` of every staged
    /// directory (deepest-first) before the commit `rename`.
    PerFile,
}

/// Pure classifier: `SyncFs` iff `fs_magic` is in
/// [`SYNCFS_FS_MAGIC_ALLOWLIST`] AND `kernel_release` (`uname -r`) parses to
/// at least [`SYNCFS_MIN_KERNEL`]; anything else (overlayfs, NFS, FUSE,
/// unknown magic, older or unparsable release) is `PerFile`.
#[must_use]
pub fn classify_layer_durability(fs_magic: u64, kernel_release: &str) -> LayerDurability {
    if !SYNCFS_FS_MAGIC_ALLOWLIST.contains(&fs_magic) {
        return LayerDurability::PerFile;
    }
    match parse_kernel_major_minor(kernel_release) {
        Some(version) if version >= SYNCFS_MIN_KERNEL => LayerDurability::SyncFs,
        _ => LayerDurability::PerFile,
    }
}

/// Parses the leading `<major>.<minor>` of a kernel release string; any
/// suffix after the minor digits (`.10-200.fc44.x86_64`, `-rc1`) is ignored.
fn parse_kernel_major_minor(release: &str) -> Option<(u32, u32)> {
    fn leading_digits(s: &str) -> Option<u32> {
        let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        let digits = s.get(..end)?;
        if digits.is_empty() {
            return None;
        }
        digits.parse().ok()
    }
    let (major_raw, rest) = release.split_once('.')?;
    if major_raw.is_empty() || !major_raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let major = major_raw.parse().ok()?;
    Some((major, leading_digits(rest)?))
}

/// Classifies the running kernel + the filesystem of every directory in
/// `dirs`; `SyncFs` only if ALL of them are (any probe failure is `PerFile`).
fn probe_layer_durability(dirs: &[&Path]) -> LayerDurability {
    let uname = rustix::system::uname();
    let Ok(release) = uname.release().to_str() else {
        return LayerDurability::PerFile;
    };
    for dir in dirs {
        let Ok(fd) = openat(
            rustix::fs::CWD,
            *dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return LayerDurability::PerFile;
        };
        let Ok(st) = fstatfs(&fd) else {
            return LayerDurability::PerFile;
        };
        // `f_type` is a signed `long` on 64-bit and `u32` on some 32-bit
        // ABIs; a value that does not fit is never allowlisted.
        let Ok(magic) = u64::try_from(st.f_type) else {
            return LayerDurability::PerFile;
        };
        if classify_layer_durability(magic, release) != LayerDurability::SyncFs {
            return LayerDurability::PerFile;
        }
    }
    LayerDurability::SyncFs
}

/// Layer-commit sync counters (and the test-only [`LayerCommitHook`])
/// shared by every clone of one [`ImageStore`].
#[derive(Debug, Default)]
struct LayerSyncCounters {
    syncfs_calls: AtomicU64,
    tree_dir_fsyncs: AtomicU64,
    commit_hook: CommitHookSlot,
}

/// One durability-relevant step of [`ImageStore::commit_layer_with_meta`],
/// reported to a [`LayerCommitHook`] right AFTER the step succeeded (so
/// [`Self::Renamed`] means the bundle is already published).
///
/// The crash-safety contract the durability negative tests pin: the staged
/// tree flush ([`Self::StagedTreeSyncFs`] in [`LayerDurability::SyncFs`]
/// mode, every [`Self::StagedTreeDirFsync`] in [`LayerDurability::PerFile`]
/// mode) strictly precedes [`Self::MetaWritten`] (the commit marker), which
/// strictly precedes [`Self::Renamed`] (publication).
#[doc(hidden)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum LayerCommitOp {
    /// `syncfs(2)` on the staging fd pinned before unpack returned `Ok`.
    StagedTreeSyncFs,
    /// One staged-tree directory `fsync` (deepest-first) returned `Ok`.
    StagedTreeDirFsync,
    /// Staged tree renamed into the private bundle as `<bundle>/rootfs`.
    RootfsStaged,
    /// `meta.json` (the commit marker) written into the bundle.
    MetaWritten,
    /// `meta.json` `sync_data` returned `Ok`.
    MetaSynced,
    /// Bundle directory `fsync` returned `Ok`.
    BundleDirFsynced,
    /// An invalid / under-privileged `layers/sha256/<hex>` moved aside.
    StaleMovedAside,
    /// Atomic `rename(bundle, layers/sha256/<hex>)` returned `Ok`.
    Renamed,
    /// `fsync` of `layers/sha256/` after the rename returned `Ok`.
    ParentDirFsynced,
}

/// Test-only observer of [`LayerCommitOp`]s, keyed by the layer `diff_id`
/// ([`ImageStore::set_layer_commit_hook`]). Production never installs one.
#[doc(hidden)]
pub type LayerCommitHook = Arc<dyn Fn(Digest, LayerCommitOp) + Send + Sync>;

/// `Mutex<Option<LayerCommitHook>>` with a `Debug` impl.
#[derive(Default)]
struct CommitHookSlot(Mutex<Option<LayerCommitHook>>);

impl std::fmt::Debug for CommitHookSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let set = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some();
        f.debug_struct("CommitHookSlot").field("set", &set).finish()
    }
}

impl CommitHookSlot {
    /// Invokes the hook (if any) OUTSIDE the lock, so a hook may abort,
    /// panic, or re-enter the store.
    fn fire(&self, diff_id: Digest, op: LayerCommitOp) {
        let hook = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook(diff_id, op);
        }
    }
}

/// Snapshot of the layer-commit sync work an [`ImageStore`] (and its clones)
/// performed: perf/regression tests assert these instead of timing.
#[doc(hidden)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct LayerSyncCounts {
    /// `syncfs(2)` calls issued by [`LayerDurability::SyncFs`] commits.
    pub syncfs_calls: u64,
    /// Staged-tree directory `fsync`s issued by [`LayerDurability::PerFile`]
    /// commits (excludes the bundle and parent directory `fsync`s, which
    /// both modes always perform).
    pub tree_dir_fsyncs: u64,
}

/// Maximum number of verified-blob stat stamps kept in memory per [`ImageStore`].
const MAX_VERIFIED_BLOB_STAMPS: usize = 4096;

/// On-disk identity of an already-verified immutable blob file.
///
/// Any replacement, truncation, chmod, or overwrite updates one or more of
/// `(dev, ino, mode, len, mtime, ctime)` and forces a full SHA-256 re-hash.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct BlobStatStamp {
    dev: u64,
    ino: u64,
    mode: u32,
    len: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

impl BlobStatStamp {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            mode: meta.mode(),
            len: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }
}

/// Content-addressed OCI image store rooted at a local directory.
#[derive(Clone, Debug)]
pub struct ImageStore {
    root: PathBuf,
    durability: LayerDurability,
    sync_counters: Arc<LayerSyncCounters>,
    verified_blobs: Arc<Mutex<HashMap<Digest, BlobStatStamp>>>,
    blob_fast_hits: Arc<AtomicU64>,
    blob_full_hashes: Arc<AtomicU64>,
}

impl ImageStore {
    /// Opens (or initializes) an OCI content store at `root`.
    ///
    /// Creates and enforces `0o700` permissions on `root`, `blobs/sha256`,
    /// `layers/sha256`, `manifests`, and `tmp/`, then classifies the
    /// [`LayerDurability`] of `root` and `tmp/` once (`fstatfs` + `uname`).
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        let mut store = Self {
            root,
            durability: LayerDurability::PerFile,
            sync_counters: Arc::default(),
            verified_blobs: Arc::new(Mutex::new(HashMap::new())),
            blob_fast_hits: Arc::new(AtomicU64::new(0)),
            blob_full_hashes: Arc::new(AtomicU64::new(0)),
        };
        store.ensure_layout()?;
        store.durability = probe_layer_durability(&[&store.root, &store.tmp_dir()]);
        Ok(store)
    }

    /// Like [`Self::open`] but with an explicit [`LayerDurability`].
    ///
    /// Downgrade-only: [`LayerDurability::PerFile`] is always honoured;
    /// [`LayerDurability::SyncFs`] is an `Err` unless [`Self::open`] itself
    /// classified this store as `SyncFs`, so no caller can skip per-file
    /// syncs on a filesystem outside [`SYNCFS_FS_MAGIC_ALLOWLIST`] or on a
    /// kernel older than [`SYNCFS_MIN_KERNEL`].
    pub fn open_with_durability(
        root: impl Into<PathBuf>,
        durability: LayerDurability,
    ) -> Result<Self> {
        let mut store = Self::open(root)?;
        if durability == LayerDurability::SyncFs && store.durability != LayerDurability::SyncFs {
            return Err(Error::store(
                Some(store.root),
                "refusing LayerDurability::SyncFs: store filesystem/kernel was classified PerFile",
            ));
        }
        store.durability = durability;
        Ok(store)
    }

    /// The store's [`LayerDurability`], inherited by every
    /// [`Self::create_temp_dir`] staging directory.
    #[must_use]
    pub const fn durability(&self) -> LayerDurability {
        self.durability
    }

    /// Layer-commit sync counters (shared across clones of this store).
    #[doc(hidden)]
    #[must_use]
    pub fn layer_sync_counts(&self) -> LayerSyncCounts {
        LayerSyncCounts {
            syncfs_calls: self.sync_counters.syncfs_calls.load(Ordering::Relaxed),
            tree_dir_fsyncs: self.sync_counters.tree_dir_fsyncs.load(Ordering::Relaxed),
        }
    }

    /// Installs (or with `None` removes) the test-only [`LayerCommitHook`]
    /// on this store and every clone of it. The durability negative tests
    /// use it to log the commit op order and to kill a child process at an
    /// exact crash point; production never sets it (one uncontended lock
    /// per commit step when unset).
    #[doc(hidden)]
    pub fn set_layer_commit_hook(&self, hook: Option<LayerCommitHook>) {
        *self
            .sync_counters
            .commit_hook
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = hook;
    }

    fn commit_op(&self, diff_id: Digest, op: LayerCommitOp) {
        self.sync_counters.commit_hook.fire(diff_id, op);
    }

    /// Root directory of the store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Path to a content-addressed blob (`<root>/blobs/sha256/<hex>`).
    #[must_use]
    pub fn blob_path(&self, digest: Digest) -> PathBuf {
        self.root.join("blobs").join("sha256").join(digest.hex())
    }

    /// Path to an atomic layer bundle directory (`<root>/layers/sha256/<hex>`),
    /// containing `rootfs/` and `meta.json`.
    #[must_use]
    pub fn layer_dir(&self, diff_id: Digest) -> PathBuf {
        self.root.join("layers").join("sha256").join(diff_id.hex())
    }

    /// Path to the unpacked OCI layer rootfs (`<root>/layers/sha256/<hex>/rootfs`)
    /// passed as an OverlayFS `lowerdir`.
    #[must_use]
    pub fn layer_rootfs_dir(&self, diff_id: Digest) -> PathBuf {
        self.layer_dir(diff_id).join("rootfs")
    }

    /// Path to the generation-coupled layer metadata file (`<root>/layers/sha256/<hex>/meta.json`).
    #[must_use]
    pub fn layer_meta_path(&self, diff_id: Digest) -> PathBuf {
        self.layer_dir(diff_id).join("meta.json")
    }

    /// Path to a persisted manifest metadata record (`<root>/manifests/<key-hash>.json`).
    #[must_use]
    pub fn manifest_record_path(&self, reference_key: &str) -> PathBuf {
        let ref_hash = Digest::sha256(reference_key.as_bytes()).hex();
        self.root.join("manifests").join(format!("{ref_hash}.json"))
    }

    /// Path to the verified `compressed blob -> diff_id` association record
    /// (`<root>/blob_diff_links/sha256/<blob-hex>`).
    #[must_use]
    pub fn blob_diff_link_path(&self, blob_digest: Digest) -> PathBuf {
        self.root
            .join("blob_diff_links")
            .join("sha256")
            .join(blob_digest.hex())
    }

    /// Reads the verified `diff_id` recorded for compressed `blob_digest`.
    ///
    /// Returns `None` when no association exists or the record is malformed
    /// or legacy (fail closed: the caller must download, decompress and
    /// verify).
    #[must_use]
    pub fn read_blob_diff_link(&self, blob_digest: Digest) -> Option<Digest> {
        self.read_verified_layer(blob_digest).map(|d| d.diff_id)
    }

    /// Reads the full verified descriptor recorded for compressed
    /// `blob_digest`; `None` when absent, malformed, a legacy (plain-text
    /// `diff_id`) record lacking compression and size, or any record whose
    /// format version is not [`BLOB_DIFF_LINK_VERSION`] (e.g. an R8-era
    /// link written before strict size verification).
    #[must_use]
    pub fn read_verified_layer(&self, blob_digest: Digest) -> Option<VerifiedLayerDescriptor> {
        let raw = fs::read(self.blob_diff_link_path(blob_digest)).ok()?;
        let rec: BlobDiffLinkRecord = serde_json::from_slice(&raw).ok()?;
        if rec.version != BLOB_DIFF_LINK_VERSION {
            return None;
        }
        Some(VerifiedLayerDescriptor {
            blob_digest,
            diff_id: rec.diff_id,
            compression: rec.compression,
            compressed_size: rec.compressed_size,
        })
    }

    /// Atomically records that compressed `desc.blob_digest` (exactly
    /// `desc.compressed_size` bytes) was verified to decompress with
    /// `desc.compression` to `desc.diff_id`.
    ///
    /// Callers MUST only invoke this after the blob download (size + digest
    /// checked) AND unpacking with `expected_diff_id = Some(diff_id)`
    /// succeeded. Cache reuse of an unpacked `diff_id` keyed by a manifest's
    /// layer descriptor requires this record to match in every field
    /// ([`Self::cached_layer_for_blob`]).
    pub fn write_blob_diff_link(&self, desc: &VerifiedLayerDescriptor) -> Result<PathBuf> {
        let dst = self.blob_diff_link_path(desc.blob_digest);
        if self.read_verified_layer(desc.blob_digest).as_ref() == Some(desc) {
            return Ok(dst);
        }
        let body = serde_json::to_vec(&BlobDiffLinkRecord {
            version: BLOB_DIFF_LINK_VERSION,
            diff_id: desc.diff_id,
            compression: desc.compression,
            compressed_size: desc.compressed_size,
        })
        .map_err(|err| Error::store(None, format!("serialize blob diff link: {err}")))?;
        let (mut tmp, mut file) = self.create_temp_file("blob-diff-link")?;
        file.write_all(&body).map_err(|err| {
            Error::io(
                format!("write blob diff link {}", tmp.path().display()),
                err,
            )
        })?;
        file.sync_data().map_err(|err| {
            Error::io(
                format!("fsync blob diff link {}", tmp.path().display()),
                err,
            )
        })?;
        drop(file);
        fs::rename(tmp.path(), &dst).map_err(|err| {
            Error::io(
                format!(
                    "commit blob diff link {} -> {}",
                    tmp.path().display(),
                    dst.display()
                ),
                err,
            )
        })?;
        tmp.disarm();
        sync_parent_dir(&dst)?;
        Ok(dst)
    }

    /// Cache lookup for a manifest layer descriptor.
    ///
    /// Requires BOTH a valid committed `diff_id` bundle satisfying
    /// `require_privileged` ([`Self::cached_layer_for_mode`]) AND a verified
    /// association record for `desc.blob_digest` matching `desc` in EVERY
    /// field (`diff_id`, `compression`, `compressed_size`). Any mismatch is a
    /// cache miss: an inconsistent manifest (wrong diff_id, media type, or
    /// descriptor size) must fail identically on cold and warm nodes.
    ///
    /// When the compressed blob is still present in the store, its true
    /// on-disk length must also equal `desc.compressed_size` (anything other
    /// than a regular file of exactly that length is a miss, so the blob is
    /// re-verified); an absent blob relies on the [`BLOB_DIFF_LINK_VERSION`]
    /// link alone, which is only ever written after strict size + digest
    /// verification.
    #[must_use]
    pub fn cached_layer_for_blob(
        &self,
        desc: &VerifiedLayerDescriptor,
        require_privileged: bool,
    ) -> Option<(PathBuf, LayerMeta)> {
        if self.read_verified_layer(desc.blob_digest).as_ref() != Some(desc) {
            return None;
        }
        match fs::symlink_metadata(self.blob_path(desc.blob_digest)) {
            Ok(meta) if meta.is_file() && meta.len() == desc.compressed_size => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) | Err(_) => return None,
        }
        self.cached_layer_for_mode(desc.diff_id, require_privileged)
    }

    /// Path to the private `0o700` temporary staging directory.
    #[must_use]
    pub fn tmp_dir(&self) -> PathBuf {
        self.root.join("tmp")
    }

    /// Returns `true` if the content-addressed blob already exists on disk.
    #[must_use]
    pub fn has_blob(&self, digest: Digest) -> bool {
        self.blob_path(digest).is_file()
    }

    /// Returns `true` if a valid committed layer bundle (`rootfs/` AND readable
    /// `meta.json`) already exists on disk.
    #[must_use]
    pub fn has_layer(&self, diff_id: Digest) -> bool {
        self.cached_layer_for_mode(diff_id, false).is_some()
    }

    /// Reads the generation-coupled [`LayerMeta`] (`meta.json`) for `diff_id`,
    /// if present and valid.
    #[must_use]
    pub fn read_layer_meta(&self, diff_id: Digest) -> Option<LayerMeta> {
        let raw = fs::read(self.layer_meta_path(diff_id)).ok()?;
        LayerMeta::from_json_slice(&raw)
    }

    /// Returns the committed `(rootfs_dir, LayerMeta)` if `diff_id` is validly
    /// cached on disk (`rootfs/` directory exists AND `meta.json` is readable and
    /// valid) AND satisfies the requested privilege requirement.
    ///
    /// Fails closed (returns `None`) whenever `meta.json` is missing or unreadable
    /// so `uncompressed_bytes` is never silently defaulted to `0`.
    #[must_use]
    pub fn cached_layer_for_mode(
        &self,
        diff_id: Digest,
        require_privileged: bool,
    ) -> Option<(PathBuf, LayerMeta)> {
        let rootfs = self.layer_rootfs_dir(diff_id);
        if !rootfs.is_dir() {
            return None;
        }
        let meta = self.read_layer_meta(diff_id)?;
        if require_privileged && !meta.satisfies_strict_privileged() {
            return None;
        }
        Some((rootfs, meta))
    }

    /// Returns `true` if `diff_id` is validly cached on disk AND satisfies the
    /// requested privilege requirement.
    ///
    /// Missing/unreadable `meta.json` ALWAYS returns `false` (fail closed), and
    /// when `require_privileged` is `true`, an unprivileged or fallback-whiteout
    /// cached layer ALWAYS returns `false` so the caller re-unpacks it with full
    /// privilege.
    #[must_use]
    pub fn has_layer_for_mode(&self, diff_id: Digest, require_privileged: bool) -> bool {
        self.cached_layer_for_mode(diff_id, require_privileged)
            .is_some()
    }

    /// Reads an existing blob from the store (for small blobs such as image configs).
    pub fn read_blob_bounded(&self, digest: Digest, max_bytes: u64) -> Result<Vec<u8>> {
        let path = self.blob_path(digest);
        let meta = fs::metadata(&path)
            .map_err(|err| Error::io(format!("stat blob {}", path.display()), err))?;
        if meta.len() > max_bytes {
            return Err(Error::size_limit_exceeded(
                format!("blob {digest}"),
                max_bytes,
                meta.len(),
            ));
        }
        let data = fs::read(&path)
            .map_err(|err| Error::io(format!("read blob {}", path.display()), err))?;
        let actual = Digest::sha256(&data);
        if actual != digest {
            return Err(Error::digest_mismatch(
                digest.as_canonical_string(),
                actual.as_canonical_string(),
            ));
        }
        Ok(data)
    }

    /// `(fast_stat_hits, full_rehashes)` performed by [`Self::verify_cached_blob_fast`]
    /// and [`Self::verify_cached_blob`].
    #[doc(hidden)]
    #[must_use]
    pub fn blob_verify_counts(&self) -> (u64, u64) {
        (
            self.blob_fast_hits.load(Ordering::Relaxed),
            self.blob_full_hashes.load(Ordering::Relaxed),
        )
    }

    fn record_verified_blob(&self, digest: Digest, stamp: BlobStatStamp) {
        let mut map = self
            .verified_blobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if map.len() >= MAX_VERIFIED_BLOB_STAMPS && !map.contains_key(&digest) {
            map.clear();
        }
        map.insert(digest, stamp);
    }

    fn forget_verified_blob(&self, digest: Digest) {
        self.verified_blobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&digest);
    }

    fn is_verified_stamp(&self, digest: Digest, stamp: BlobStatStamp) -> bool {
        self.verified_blobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&digest)
            .copied()
            == Some(stamp)
    }

    /// Re-verifies a blob already present in the content store before it is
    /// reused without a matching verified descriptor.
    ///
    /// Always streams the open descriptor through SHA-256 (explicit verify path).
    pub fn verify_cached_blob(
        &self,
        digest: Digest,
        expected_size: Option<u64>,
        max_bytes: u64,
    ) -> Result<Option<(PathBuf, u64)>> {
        self.verify_cached_blob_inner(digest, expected_size, max_bytes, false)
    }

    /// Fast-path cached blob check used by `ensure_blob`: when this store
    /// already verified the exact on-disk `(dev, ino, mode, len, mtime, ctime)`
    /// stamp (e.g. on initial `commit_blob` or an earlier verification), avoids
    /// re-reading & re-hashing the multi-100 MiB compressed blob from disk.
    /// Any stat mismatch falls back to full SHA-256 verification.
    pub fn verify_cached_blob_fast(
        &self,
        digest: Digest,
        expected_size: Option<u64>,
        max_bytes: u64,
    ) -> Result<Option<(PathBuf, u64)>> {
        self.verify_cached_blob_inner(digest, expected_size, max_bytes, true)
    }

    fn verify_cached_blob_inner(
        &self,
        digest: Digest,
        expected_size: Option<u64>,
        max_bytes: u64,
        allow_fast_stat: bool,
    ) -> Result<Option<(PathBuf, u64)>> {
        let path = self.blob_path(digest);
        let Ok(mut file) = OpenOptions::new()
            .read(true)
            .custom_flags(libc_o_nofollow_nonblock())
            .open(&path)
        else {
            self.forget_verified_blob(digest);
            return Ok(None);
        };
        let meta = file
            .metadata()
            .map_err(|err| Error::io(format!("stat blob {}", path.display()), err))?;
        if !meta.is_file() {
            self.forget_verified_blob(digest);
            return Ok(None);
        }
        let len = meta.len();
        if len > max_bytes || expected_size.is_some_and(|exp| len != exp) {
            // Truncated / oversized local copy: corrupt cache entry, never
            // proof that the descriptor is wrong. Re-download.
            self.forget_verified_blob(digest);
            return Ok(None);
        }
        let stamp = BlobStatStamp::from_metadata(&meta);
        if allow_fast_stat && self.is_verified_stamp(digest, stamp) {
            self.blob_fast_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(Some((path, len)));
        }
        self.blob_full_hashes.fetch_add(1, Ordering::Relaxed);
        let mut hasher = Sha256Hasher::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut read_total: u64 = 0;
        loop {
            let n = file.read(&mut buf).map_err(|err| {
                Error::io(format!("read blob {} for verify", path.display()), err)
            })?;
            if n == 0 {
                break;
            }
            read_total = read_total.saturating_add(n as u64);
            if read_total > len {
                // Grew underneath us: not the immutable blob we stat'ed.
                self.forget_verified_blob(digest);
                return Ok(None);
            }
            if let Some(slice) = buf.get(..n) {
                hasher.update(slice);
            }
        }
        if read_total != len || hasher.finalize() != digest {
            self.forget_verified_blob(digest);
            return Ok(None);
        }
        // Re-stat the SAME open file descriptor after hashing so we never
        // record a verified stamp if the file was mutated while hashing.
        if let Ok(after_meta) = file.metadata() {
            let after_stamp = BlobStatStamp::from_metadata(&after_meta);
            if after_stamp == stamp {
                self.record_verified_blob(digest, stamp);
            }
        }
        Ok(Some((path, len)))
    }

    /// Creates a private (`0o600`) temporary file inside `<root>/tmp/` guarded by RAII cleanup.
    pub fn create_temp_file(&self, prefix: &str) -> Result<(TempFileGuard, File)> {
        let path = self.unique_tmp_path(prefix);
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .read(true)
            .mode(0o600)
            .open(&path)
            .map_err(|err| Error::io(format!("create temp file {}", path.display()), err))?;
        Ok((TempFileGuard::new(path), file))
    }

    /// Creates a private (`0o700`) temporary directory inside `<root>/tmp/` guarded by RAII cleanup.
    ///
    /// The guard inherits [`Self::durability`]. In
    /// [`LayerDurability::SyncFs`] mode it pins an
    /// `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` fd to the new
    /// directory NOW, before anything is written into it: `syncfs(2)` on
    /// that fd at commit reports every writeback error on the filesystem
    /// since this point.
    pub fn create_temp_dir(&self, prefix: &str) -> Result<TempDirGuard> {
        let path = self.unique_tmp_path(prefix);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|err| Error::io(format!("create temp dir {}", path.display()), err))?;
        let mut guard = TempDirGuard::new(path);
        if self.durability == LayerDurability::SyncFs {
            // On error `guard` drops and removes the empty directory.
            let fd = openat(
                rustix::fs::CWD,
                guard.path(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|errno| {
                Error::errno(
                    format!("open temp dir {} for syncfs", guard.path().display()),
                    errno,
                )
            })?;
            guard.sync = StagingSync::SyncFs(fd);
        }
        Ok(guard)
    }

    /// Atomically commits a staged, already-verified temporary blob file to `blobs/sha256/<hex>`.
    ///
    /// If a file already exists at the destination, it is reused only when it
    /// is a regular file of exactly the verified `tmp` length that hashes to
    /// `digest`; anything else — a symlink or other non-regular file, an
    /// oversized (e.g. huge sparse) or truncated file — is atomically
    /// replaced with `tmp` WITHOUT ever being hashed.
    pub fn commit_blob(&self, mut tmp: TempFileGuard, digest: Digest) -> Result<PathBuf> {
        let dst = self.blob_path(digest);
        let tmp_meta = fs::symlink_metadata(tmp.path())
            .map_err(|err| Error::io(format!("stat temp blob {}", tmp.path().display()), err))?;
        let verified_len = tmp_meta.len();
        let tmp_stamp = BlobStatStamp::from_metadata(&tmp_meta);
        if let Some(existing_stamp) = existing_blob_intact(&dst, digest, verified_len) {
            // Existing blob verified intact on its own open fd; drop temp file cleanly.
            drop(tmp);
            self.record_verified_blob(digest, existing_stamp);
            return Ok(dst);
        }
        fs::rename(tmp.path(), &dst).map_err(|err| {
            Error::io(
                format!("commit blob {} -> {}", tmp.path().display(), dst.display()),
                err,
            )
        })?;
        tmp.disarm();
        sync_parent_dir(&dst)?;
        // Only record a verified stamp if `dst` still points to the EXACT
        // inode we just renamed (prevents pathname TOCTOU if replaced).
        if let Ok(post_meta) = fs::symlink_metadata(&dst) {
            if post_meta.is_file() {
                let post_stamp = BlobStatStamp::from_metadata(&post_meta);
                if post_stamp.dev == tmp_stamp.dev
                    && post_stamp.ino == tmp_stamp.ino
                    && post_stamp.len == verified_len
                {
                    self.record_verified_blob(digest, post_stamp);
                }
            }
        }
        Ok(dst)
    }

    /// Atomically commits a verified small byte slice as a blob.
    pub fn write_blob_bytes(&self, digest: Digest, bytes: &[u8]) -> Result<PathBuf> {
        let actual = Digest::sha256(bytes);
        if actual != digest {
            return Err(Error::digest_mismatch(
                digest.as_canonical_string(),
                actual.as_canonical_string(),
            ));
        }
        let dst = self.blob_path(digest);
        if existing_blob_intact(&dst, digest, bytes.len() as u64).is_some() {
            return Ok(dst);
        }
        let (tmp, mut file) = self.create_temp_file("blob")?;
        file.write_all(bytes)
            .map_err(|err| Error::io(format!("write temp blob {}", tmp.path().display()), err))?;
        file.sync_data()
            .map_err(|err| Error::io(format!("fsync temp blob {}", tmp.path().display()), err))?;
        drop(file);
        self.commit_blob(tmp, digest)
    }

    /// Atomically commits an unpacked layer directory into `layers/sha256/<hex>/rootfs`
    /// along with generation-coupled `meta.json`, returning the committed `rootfs/` path.
    pub fn commit_layer(&self, tmp: TempDirGuard, diff_id: Digest) -> Result<PathBuf> {
        let meta = LayerMeta {
            privileged: false,
            has_fallback_whiteouts: false,
            uncompressed_bytes: 0,
        };
        let (rootfs, _) = self.commit_layer_with_meta(tmp, diff_id, &meta, false)?;
        Ok(rootfs)
    }

    /// Crash-safe atomic commit of an unpacked layer rootfs coupled with its
    /// `meta.json` inside ONE atomic directory `layers/sha256/<hex>/`.
    ///
    /// First makes the staged tree durable per the guard's
    /// [`LayerDurability`] (fixed when `tmp` was created): `SyncFs` issues
    /// one `syncfs(2)` on the fd pinned at [`Self::create_temp_dir`] time;
    /// `PerFile` `fsync`s every staged directory deepest-first. Any error
    /// fails closed: `tmp` is dropped (staged tree removed) and nothing is
    /// published.
    ///
    /// Then stages BOTH `rootfs/` and `meta.json` (written and `fsync`ed)
    /// inside a private `tmp/` bundle directory, `fsync`s the bundle
    /// directory, and publishes via a single atomic
    /// `rename(bundle_tmp, layers/sha256/<hex>)`.
    ///
    /// On collision (another publisher already committed a valid layer), NEVER
    /// overwrites the winner's `meta.json` — discards the losing staged bundle
    /// and returns the winner's committed `(rootfs_dir, meta)` after verifying
    /// it satisfies `require_privileged`.
    ///
    /// When upgrading an unprivileged/fallback cached layer under
    /// `require_privileged = true` or healing an invalid/legacy directory missing
    /// `rootfs/` or readable `meta.json`, moves the stale directory aside into a
    /// `TempDirGuard` inside `tmp/` before renaming the new bundle into place.
    pub fn commit_layer_with_meta(
        &self,
        mut tmp: TempDirGuard,
        diff_id: Digest,
        meta: &LayerMeta,
        require_privileged: bool,
    ) -> Result<(PathBuf, LayerMeta)> {
        if require_privileged && !meta.satisfies_strict_privileged() {
            return Err(Error::store(
                Some(self.layer_dir(diff_id)),
                "refusing to commit unprivileged/fallback layer under StrictPrivileged mode",
            ));
        }

        // Crash durability of the staged rootfs tree BEFORE assembling the
        // atomic `<hex>/{rootfs,meta.json}` bundle (see `LayerDurability`).
        self.sync_staged_tree(&tmp, diff_id)?;

        // Assemble atomic bundle directory in `tmp/` containing BOTH `rootfs/`
        // and `meta.json` prior to the single atomic `rename`.
        let mut bundle_tmp = self.create_temp_dir("layer-bundle")?;
        let staged_rootfs = bundle_tmp.path().join("rootfs");
        fs::rename(tmp.path(), &staged_rootfs).map_err(|err| {
            Error::io(
                format!(
                    "stage layer rootfs {} -> {}",
                    tmp.path().display(),
                    staged_rootfs.display()
                ),
                err,
            )
        })?;
        tmp.disarm();
        self.commit_op(diff_id, LayerCommitOp::RootfsStaged);

        let staged_meta = bundle_tmp.path().join("meta.json");
        let meta_json = meta.to_json_bytes()?;
        let mut meta_file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&staged_meta)
            .map_err(|err| {
                Error::io(
                    format!("create staged layer meta {}", staged_meta.display()),
                    err,
                )
            })?;
        meta_file.write_all(&meta_json).map_err(|err| {
            Error::io(
                format!("write staged layer meta {}", staged_meta.display()),
                err,
            )
        })?;
        self.commit_op(diff_id, LayerCommitOp::MetaWritten);
        meta_file.sync_data().map_err(|err| {
            Error::io(
                format!("fsync staged layer meta {}", staged_meta.display()),
                err,
            )
        })?;
        self.commit_op(diff_id, LayerCommitOp::MetaSynced);
        drop(meta_file);
        sync_dir_fd(bundle_tmp.path())?;
        self.commit_op(diff_id, LayerCommitOp::BundleDirFsynced);

        let dst = self.layer_dir(diff_id);
        let dst_rootfs = self.layer_rootfs_dir(diff_id);

        // If `dst` already exists: reuse if valid & satisfies privilege mode
        // (NEVER overwriting winner's `meta.json`); otherwise move stale/invalid
        // or under-privileged dir aside into a `TempDirGuard`.
        let _stale_guard = if dst.exists() {
            if let Some((winner_rootfs, winner_meta)) =
                self.cached_layer_for_mode(diff_id, require_privileged)
            {
                drop(bundle_tmp);
                return Ok((winner_rootfs, winner_meta));
            }
            let backup_path = self.unique_tmp_path("stale-layer");
            match fs::rename(&dst, &backup_path) {
                Ok(()) => {
                    self.commit_op(diff_id, LayerCommitOp::StaleMovedAside);
                    Some(TempDirGuard::new(backup_path))
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => {
                    return Err(Error::io(
                        format!(
                            "move stale layer {} -> {}",
                            dst.display(),
                            backup_path.display()
                        ),
                        err,
                    ));
                }
            }
        } else {
            None
        };

        match fs::rename(bundle_tmp.path(), &dst) {
            Ok(()) => {
                bundle_tmp.disarm();
                self.commit_op(diff_id, LayerCommitOp::Renamed);
                sync_parent_dir(&dst)?;
                self.commit_op(diff_id, LayerCommitOp::ParentDirFsynced);
                Ok((dst_rootfs, *meta))
            }
            Err(_err) if dst.is_dir() => {
                // Another publisher concurrently committed the layer! NEVER
                // overwrite the winner's `meta.json`: discard our losing staged
                // bundle and verify the winner's committed `meta.json`.
                drop(bundle_tmp);
                let Some(winner_meta) = self.read_layer_meta(diff_id) else {
                    return Err(Error::store(
                        Some(dst),
                        "concurrently committed layer is missing readable meta.json",
                    ));
                };
                if !dst_rootfs.is_dir() {
                    return Err(Error::store(
                        Some(dst),
                        "concurrently committed layer is missing rootfs directory",
                    ));
                }
                if require_privileged && !winner_meta.satisfies_strict_privileged() {
                    return Err(Error::store(
                        Some(dst),
                        "concurrently committed layer does not satisfy StrictPrivileged mode",
                    ));
                }
                Ok((dst_rootfs, winner_meta))
            }
            Err(err) => Err(Error::io(
                format!(
                    "commit layer {} -> {}",
                    bundle_tmp.path().display(),
                    dst.display()
                ),
                err,
            )),
        }
    }

    /// Loads a previously pulled image of `reference` for `platform` from the
    /// on-disk store (manifest record → verified config blob → every committed
    /// layer bundle), so locally cached images survive a process restart.
    ///
    /// Returns `Ok(None)` when the record is absent, unparsable, refers to a
    /// different reference, is a legacy record without verified layer
    /// descriptors ([`MANIFEST_RECORD_VERSION`]), or any blob / layer /
    /// verified `blob_diff_links` entry is missing or disagrees with the
    /// persisted descriptor (fail closed: the caller re-pulls and
    /// re-verifies).
    ///
    /// # Errors
    /// I/O failures other than `NotFound`, and config-blob parse failures.
    pub fn load_image(
        &self,
        reference: &ImageReference,
        platform: &Platform,
    ) -> Result<Option<PulledImage>> {
        let key = crate::pull::platform_record_key(reference, platform);
        let path = self.manifest_record_path(&key);
        let raw = match fs::read(&path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(Error::io(
                    format!("read manifest record {}", path.display()),
                    err,
                ));
            }
        };
        let Ok(record) = serde_json::from_slice::<StoredManifestRecord>(&raw) else {
            return Ok(None);
        };
        if record.reference != reference.canonical() || !self.has_blob(record.config_digest) {
            return Ok(None);
        }
        let config_bytes = self.read_blob_bounded(
            record.config_digest,
            crate::registry::DEFAULT_MAX_CONFIG_BYTES,
        )?;
        let config = crate::manifest::parse_image_config(&config_bytes)?;
        if config.rootfs.diff_ids != record.diff_ids {
            return Ok(None);
        }
        // Legacy (pre-R8) records carry no verified layer descriptors: they
        // may describe an image whose blobs were never checked against their
        // diff_ids, so they never survive a restart as a cache hit.
        if record.record_version < MANIFEST_RECORD_VERSION
            || record.verified_layers.len() != record.diff_ids.len()
        {
            return Ok(None);
        }
        let mut layer_dirs = Vec::with_capacity(record.diff_ids.len());
        for (desc, diff_id) in record.verified_layers.iter().zip(&record.diff_ids) {
            if desc.diff_id != *diff_id {
                return Ok(None);
            }
            match self.cached_layer_for_blob(desc, false) {
                Some((dir, _)) => layer_dirs.push(dir),
                None => return Ok(None),
            }
        }
        Ok(Some(PulledImage {
            reference: reference.clone(),
            manifest_digest: record.manifest_digest,
            config_digest: record.config_digest,
            config,
            layer_dirs,
        }))
    }

    /// Every image recorded in the store, by reading only the manifest
    /// records: blobs and layers are not verified ([`Self::load_image`] does
    /// that before an image is used). Unreadable and pre-R8 records are
    /// skipped, since they never load either.
    ///
    /// # Errors
    /// The manifests directory cannot be read.
    pub fn list_records(&self) -> Result<Vec<StoredManifestRecord>> {
        let dir = self.root.join("manifests");
        let entries = fs::read_dir(&dir)
            .map_err(|err| Error::io(format!("read manifests dir {}", dir.display()), err))?;
        let mut out: Vec<StoredManifestRecord> = entries
            .filter_map(std::result::Result::ok)
            .map(|ent| ent.path())
            .filter(|path| path.extension().is_some_and(|e| e == "json"))
            .filter_map(|path| fs::read(path).ok())
            .filter_map(|raw| serde_json::from_slice(&raw).ok())
            .filter(|r: &StoredManifestRecord| r.record_version >= MANIFEST_RECORD_VERSION)
            .collect();
        out.sort_by(|a, b| a.reference.cmp(&b.reference));
        Ok(out)
    }

    /// Atomically writes a [`StoredManifestRecord`] to `manifests/<key-hash>.json`.
    pub fn write_manifest_record(
        &self,
        reference_key: &str,
        record: &StoredManifestRecord,
    ) -> Result<PathBuf> {
        let json = serde_json::to_vec_pretty(record)
            .map_err(|err| Error::store(None, format!("serialize manifest record: {err}")))?;
        let dst = self.manifest_record_path(reference_key);
        let (mut tmp, mut file) = self.create_temp_file("manifest")?;
        file.write_all(&json).map_err(|err| {
            Error::io(
                format!("write manifest record {}", tmp.path().display()),
                err,
            )
        })?;
        file.sync_data().map_err(|err| {
            Error::io(
                format!("fsync manifest record {}", tmp.path().display()),
                err,
            )
        })?;
        drop(file);
        fs::rename(tmp.path(), &dst).map_err(|err| {
            Error::io(
                format!(
                    "commit manifest record {} -> {}",
                    tmp.path().display(),
                    dst.display()
                ),
                err,
            )
        })?;
        tmp.disarm();
        sync_parent_dir(&dst)?;
        Ok(dst)
    }

    /// Makes a staged layer tree durable according to the mode pinned in
    /// `tmp` at creation: the deferral of per-file syncs during unpack
    /// ([`TempDirGuard::defers_file_sync`]) and the `syncfs` here are keyed
    /// on the SAME [`StagingSync::SyncFs`] fd, so per-file syncs can never be
    /// skipped without this `syncfs`.
    fn sync_staged_tree(&self, tmp: &TempDirGuard, diff_id: Digest) -> Result<()> {
        match &tmp.sync {
            StagingSync::SyncFs(fd) => {
                self.sync_counters
                    .syncfs_calls
                    .fetch_add(1, Ordering::Relaxed);
                syncfs(fd).map_err(|errno| {
                    Error::errno(
                        format!("syncfs staged layer {}", tmp.path().display()),
                        errno,
                    )
                })?;
                self.commit_op(diff_id, LayerCommitOp::StagedTreeSyncFs);
                Ok(())
            }
            StagingSync::PerFile => sync_dir_tree(
                tmp.path(),
                || {
                    self.sync_counters
                        .tree_dir_fsyncs
                        .fetch_add(1, Ordering::Relaxed);
                },
                || self.commit_op(diff_id, LayerCommitOp::StagedTreeDirFsync),
            ),
        }
    }

    fn ensure_layout(&self) -> Result<()> {
        let dirs = [
            self.root.clone(),
            self.root.join("blobs"),
            self.root.join("blobs/sha256"),
            self.root.join("layers"),
            self.root.join("layers/sha256"),
            self.root.join("manifests"),
            self.root.join("blob_diff_links"),
            self.root.join("blob_diff_links/sha256"),
            self.pins_dir(),
            self.tmp_dir(),
        ];
        for dir in &dirs {
            if !dir.exists() {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)
                    .map_err(|err| Error::io(format!("create store dir {}", dir.display()), err))?;
            }
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
                Error::io(format!("enforce 0700 on store dir {}", dir.display()), err)
            })?;
        }
        Ok(())
    }

    fn pins_dir(&self) -> PathBuf {
        self.root.join("pins")
    }

    fn gc_lock_path(&self) -> PathBuf {
        self.pins_dir().join("gc.lock")
    }

    /// Acquires the exclusive store-wide GC coordination lock (`<root>/pins/gc.lock`).
    ///
    /// Serializes GC manifest/pin scanning + unlinking against in-flight pull
    /// pin registration so GC can never unlink a shared layer or blob that a
    /// concurrent pull has begun reusing before publishing its manifest.
    pub fn acquire_gc_lock(&self) -> Result<GcLockGuard> {
        let pins = self.pins_dir();
        if !pins.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&pins)
                .map_err(|err| Error::io(format!("create pins dir {}", pins.display()), err))?;
        }
        let lock_path = self.gc_lock_path();
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|err| Error::io(format!("open gc lock {}", lock_path.display()), err))?;
        rustix::fs::flock(&file, FlockOperation::LockExclusive).map_err(|e| {
            Error::io(
                format!("flock gc lock {}", lock_path.display()),
                io::Error::from(e),
            )
        })?;
        Ok(GcLockGuard {
            pins_dir: pins,
            _file: file,
        })
    }

    /// Opens a live RAII [`PullPin`] under `<root>/pins/` holding an exclusive
    /// `flock` until the pull completes (after manifest publication) or aborts.
    ///
    /// The store-wide `gc.lock` is held across BOTH the `.pin` file creation
    /// and its `flock` acquisition, so a concurrent GC pass (which scans pins
    /// only under that same exclusive lock) can never observe a newly created
    /// but not-yet-locked `.pin`, classify it as stale, and unlink it — which
    /// would leave this pull writing its digests to an invisible inode.
    pub fn begin_pull_pin(&self) -> Result<PullPin> {
        let gc_lock = self.acquire_gc_lock()?;
        let pins = gc_lock.pins_dir.clone();
        let pid = std::process::id();
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = random_nonce_u64();
        let path = pins.join(format!("pull-{pid}-{seq}-{nonce:016x}.pin"));
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .map_err(|err| Error::io(format!("create pull pin {}", path.display()), err))?;
        if let Err(e) = rustix::fs::flock(&file, FlockOperation::LockExclusive) {
            fs::remove_file(&path).ok();
            return Err(Error::io(
                format!("flock pull pin {}", path.display()),
                io::Error::from(e),
            ));
        }
        // Only now — with the pin file flocked — may GC see it.
        drop(gc_lock);
        Ok(PullPin {
            store: self.clone(),
            path,
            file,
        })
    }

    fn unique_tmp_path(&self, prefix: &str) -> PathBuf {
        let pid = std::process::id();
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = random_nonce_u64();
        self.tmp_dir()
            .join(format!("{prefix}-{pid}-{seq}-{nonce:016x}"))
    }
}

/// Exclusive store-wide GC coordination lock (`<root>/pins/gc.lock`).
#[derive(Debug)]
pub struct GcLockGuard {
    pins_dir: PathBuf,
    _file: File,
}

impl GcLockGuard {
    /// Collects all 64-char SHA-256 hex digests pinned by **live** in-flight
    /// pulls (each live `.pin` file holds an exclusive `flock`). Stale `.pin`
    /// files left behind by crashed processes (whose `NonBlockingLockExclusive`
    /// probe succeeds) are removed automatically.
    ///
    /// Must be called BEFORE scanning `manifests/*.json` while holding this
    /// lock, ensuring no race window between pull pin release and manifest
    /// publication.
    pub fn collect_pinned_hex(&self) -> Result<HashSet<String>> {
        let entries = match fs::read_dir(&self.pins_dir) {
            Ok(it) => it,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(HashSet::new()),
            Err(err) => {
                return Err(Error::io(
                    format!("read pins dir {}", self.pins_dir.display()),
                    err,
                ));
            }
        };
        let mut pinned = HashSet::new();
        for ent in entries {
            let ent = ent.map_err(|err| {
                Error::io(
                    format!("read pins dir entry {}", self.pins_dir.display()),
                    err,
                )
            })?;
            let path = ent.path();
            if path.extension().and_then(std::ffi::OsStr::to_str) != Some("pin") {
                continue;
            }
            let mut file = match OpenOptions::new().read(true).write(true).open(&path) {
                Ok(f) => f,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(Error::io(format!("open pull pin {}", path.display()), err));
                }
            };
            match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
                Err(rustix::io::Errno::WOULDBLOCK) => {
                    // Live in-flight pull: every digest listed in this file is pinned.
                    let mut text = String::new();
                    file.read_to_string(&mut text).map_err(|err| {
                        Error::io(format!("read live pull pin {}", path.display()), err)
                    })?;
                    for line in text.lines() {
                        let hex = line.trim();
                        if hex.is_empty() {
                            continue;
                        }
                        if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                            pinned.insert(hex.to_ascii_lowercase());
                        } else {
                            return Err(Error::store(
                                Some(path),
                                format!("malformed digest in live pull pin: {hex:?}"),
                            ));
                        }
                    }
                }
                Ok(()) => {
                    // Stale pin from an exited/crashed pull: clean up while locked.
                    fs::remove_file(&path).ok();
                }
                Err(e) => {
                    return Err(Error::io(
                        format!("probe flock on pull pin {}", path.display()),
                        io::Error::from(e),
                    ));
                }
            }
        }
        Ok(pinned)
    }
}

/// RAII pin protecting blobs and layers referenced by an in-flight OCI pull
/// against concurrent image GC until after manifest publication.
#[derive(Debug)]
pub struct PullPin {
    store: ImageStore,
    path: PathBuf,
    file: File,
}

impl PullPin {
    /// Registers `digests` as pinned under the store-wide GC coordination lock
    /// so no concurrent GC pass can unlink any of them before this pin drops.
    pub fn pin_digests(&mut self, digests: &[Digest]) -> Result<()> {
        if digests.is_empty() {
            return Ok(());
        }
        let _gc_lock = self.store.acquire_gc_lock()?;
        for d in digests {
            let hex = d.hex();
            self.file
                .write_all(hex.as_bytes())
                .and_then(|()| self.file.write_all(b"\n"))
                .map_err(|err| Error::io(format!("write pull pin {}", self.path.display()), err))?;
        }
        self.file
            .flush()
            .map_err(|err| Error::io(format!("flush pull pin {}", self.path.display()), err))?;
        Ok(())
    }
}

impl Drop for PullPin {
    fn drop(&mut self) {
        fs::remove_file(&self.path).ok();
    }
}

fn random_nonce_u64() -> u64 {
    let mut bytes = [0u8; 8];
    let mut filled = 0usize;
    while filled < bytes.len() {
        let Some(dst) = bytes.get_mut(filled..) else {
            break;
        };
        match rustix::rand::getrandom(dst, rustix::rand::GetRandomFlags::empty()) {
            Ok(n) if n > 0 => filled += n,
            Err(rustix::io::Errno::INTR) => continue,
            Ok(_) | Err(_) => break,
        }
    }
    u64::from_le_bytes(bytes)
}

/// `O_NOFOLLOW | O_NONBLOCK` for [`OpenOptionsExt::custom_flags`]: a cache
/// probe never follows a planted symlink nor blocks on a FIFO.
fn libc_o_nofollow_nonblock() -> i32 {
    i32::try_from((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits()).unwrap_or(0)
}

/// Enforces a blob's **true** on-disk length against `max_bytes` and the
/// caller's descriptor `expected_size` (every caller, including in-flight
/// singleflight followers and warm-cache hits, validates its own limits).
pub(crate) fn check_blob_len(
    digest: Digest,
    actual: u64,
    expected_size: Option<u64>,
    max_bytes: u64,
) -> Result<()> {
    if actual > max_bytes {
        return Err(Error::size_limit_exceeded(
            format!("blob {digest}"),
            max_bytes,
            actual,
        ));
    }
    if let Some(exp) = expected_size {
        if actual != exp {
            return Err(Error::size_limit_exceeded(
                format!("blob {digest} size mismatch"),
                exp,
                actual,
            ));
        }
    }
    Ok(())
}

/// Streams a file on disk through SHA-256 (64 KiB stack/heap chunk) and returns
/// `true` iff its exact digest matches `expected`.
/// `true` only when `path` is a regular file (opened `O_NOFOLLOW`, checked
/// on the open descriptor) of exactly `verified_len` bytes whose content
/// hashes to `expected`.
///
/// The type and length are inspected FIRST: a symlink / non-regular file or
/// a file of any other length (e.g. a huge sparse file planted at the blob
/// path) is never read at all, so replacing it costs O(1), never a hash of
/// the whole file. At most `verified_len + 1` bytes are ever read (a file
/// growing underneath the check is not intact). Any I/O error is `false`
/// (the caller atomically replaces the file with its verified copy).
fn existing_blob_intact(path: &Path, expected: Digest, verified_len: u64) -> Option<BlobStatStamp> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc_o_nofollow_nonblock())
        .open(path)
        .ok()?;
    let before_meta = file.metadata().ok()?;
    if !before_meta.is_file() || before_meta.len() != verified_len {
        return None;
    }
    let before_stamp = BlobStatStamp::from_metadata(&before_meta);
    let mut limited = file.take(verified_len.saturating_add(1));
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut read_total: u64 = 0;
    loop {
        let n = limited.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        read_total = read_total.saturating_add(n as u64);
        if read_total > verified_len {
            return None;
        }
        if let Some(slice) = buf.get(..n) {
            hasher.update(slice);
        }
    }
    if read_total != verified_len || hasher.finalize() != expected {
        return None;
    }
    let after_meta = limited.into_inner().metadata().ok()?;
    let after_stamp = BlobStatStamp::from_metadata(&after_meta);
    (after_stamp == before_stamp).then_some(before_stamp)
}

/// Iteratively (non-recursively) `fsync`s all directories inside `root`
/// deepest-first so an atomic `rename` never exposes un-flushed directory
/// entries after a power loss or kernel panic.
///
/// Fails closed on any `read_dir`, `DirEntry`, `file_type`, `openat`, or
/// `fsync` error (never silently swallowing errors). Non-directory entries
/// (regular files, symlinks, FIFOs, whiteout devices) are skipped here because
/// in [`LayerDurability::PerFile`] mode regular files are durably
/// `sync_data()`'d inside `unpack.rs` while their writable FD is still open
/// (before `fchmod`, including mode-`000` files). Calls `before_fsync`
/// before each directory `fsync` and `after_fsync` after each successful one.
fn sync_dir_tree(
    root: &Path,
    mut before_fsync: impl FnMut(),
    mut after_fsync: impl FnMut(),
) -> Result<()> {
    let mut stack = vec![root.to_path_buf()];
    let mut dirs_to_sync = Vec::new();

    while let Some(dir) = stack.pop() {
        dirs_to_sync.push(dir.clone());
        let rd = fs::read_dir(&dir)
            .map_err(|err| Error::io(format!("read dir {} for fsync", dir.display()), err))?;
        for entry_res in rd {
            let entry = entry_res.map_err(|err| {
                Error::io(
                    format!("read dir entry in {} for fsync", dir.display()),
                    err,
                )
            })?;
            let path = entry.path();
            let ft = entry.file_type().map_err(|err| {
                Error::io(format!("stat dir entry {} for fsync", path.display()), err)
            })?;
            if ft.is_dir() {
                stack.push(path);
            }
        }
    }

    // Sync directories deepest-first so directory entries are durable before root rename.
    for dir in dirs_to_sync.into_iter().rev() {
        before_fsync();
        sync_dir_fd(&dir)?;
        after_fsync();
    }

    Ok(())
}

/// RAII guard for a staged temporary file; unlinks the file on drop unless disarmed.
#[derive(Debug)]
pub struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    /// Path to the temporary file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Disarms automatic deletion after a successful atomic `rename`.
    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            // Best-effort temp file cleanup during Drop.
            drop(fs::remove_file(&self.path));
        }
    }
}

/// How a staged directory will be made durable at commit (fixed at creation).
#[derive(Debug)]
enum StagingSync {
    /// Per-file `sync_data` during unpack + tree `fsync` at commit.
    PerFile,
    /// One `syncfs(2)` at commit on this fd, opened before any unpack write
    /// (the writeback `errseq` sample point).
    SyncFs(OwnedFd),
}

/// RAII guard for a staged temporary directory; removes the tree on drop unless disarmed.
///
/// Guards from [`ImageStore::create_temp_dir`] carry the store's
/// [`LayerDurability`] (and, for `SyncFs`, the pinned directory fd);
/// [`crate::unpack_layer_file_staged`] and
/// [`ImageStore::commit_layer_with_meta`] both read it from here, so the
/// per-file sync deferral and the commit `syncfs` cannot disagree.
#[derive(Debug)]
pub struct TempDirGuard {
    path: PathBuf,
    armed: bool,
    sync: StagingSync,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            armed: true,
            sync: StagingSync::PerFile,
        }
    }

    /// Path to the temporary directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Durability mode this staging directory will be committed with.
    #[must_use]
    pub const fn durability(&self) -> LayerDurability {
        match self.sync {
            StagingSync::PerFile => LayerDurability::PerFile,
            StagingSync::SyncFs(_) => LayerDurability::SyncFs,
        }
    }

    /// `true` iff unpacking into this directory may skip per-file
    /// `sync_data` because [`ImageStore::commit_layer_with_meta`] will
    /// `syncfs` the pinned fd (only [`LayerDurability::SyncFs`] guards).
    #[must_use]
    pub(crate) const fn defers_file_sync(&self) -> bool {
        matches!(self.sync, StagingSync::SyncFs(_))
    }

    /// Disarms automatic cleanup after a successful atomic `rename`.
    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.armed {
            // Best-effort temp directory cleanup during Drop.
            drop(remove_dir_tree_best_effort(&self.path));
        }
    }
}

fn sync_dir_fd(dir: &Path) -> Result<()> {
    let fd = openat(
        rustix::fs::CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| Error::errno(format!("open dir {} for fsync", dir.display()), errno))?;
    fsync(&fd).map_err(|errno| Error::errno(format!("fsync dir {}", dir.display()), errno))?;
    Ok(())
}

fn sync_parent_dir(path: &Path) -> Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    let dir = File::open(parent).map_err(|err| {
        Error::io(
            format!("open parent dir {} for fsync", parent.display()),
            err,
        )
    })?;
    dir.sync_all()
        .map_err(|err| Error::io(format!("fsync parent dir {}", parent.display()), err))?;
    Ok(())
}

/// Removes a staging directory even when extracted subdirectories have
/// restrictive permissions (e.g. `0o555` read-only directories).
fn remove_dir_tree_best_effort(path: &Path) -> std::io::Result<()> {
    if fs::remove_dir_all(path).is_ok() {
        return Ok(());
    }
    make_tree_writable_best_effort(path);
    fs::remove_dir_all(path)
}

/// Iteratively (non-recursively, explicit stack) makes all directories in a
/// tree writable (`0o700`) so arbitrarily deep staging trees never overflow
/// the thread stack during cleanup.
fn make_tree_writable_best_effort(root: &Path) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        // Best-effort chmod while tearing down a staging directory tree.
        drop(fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)));
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if let Ok(ft) = entry.file_type() {
                if ft.is_dir() {
                    stack.push(entry.path());
                }
            }
        }
    }
}

#[cfg(test)]
mod load_tests {
    use super::*;

    #[test]
    fn overlay_lower_dirs_preserve_topmost_repeated_layer() {
        let image = PulledImage {
            reference: ImageReference::parse("registry.local/app:1.0").unwrap(),
            manifest_digest: Digest::sha256(b"manifest"),
            config_digest: Digest::sha256(b"config"),
            config: serde_json::from_str(r#"{"rootfs":{"type":"layers","diff_ids":[]}}"#).unwrap(),
            layer_dirs: ["base", "repeat", "middle", "repeat", "top"]
                .map(PathBuf::from)
                .to_vec(),
        };
        assert_eq!(
            image.overlay_lower_dirs(),
            ["top", "repeat", "middle", "base"].map(PathBuf::from)
        );
        assert_eq!(image.layer_dirs.len(), 5);
    }

    #[test]
    fn load_image_reads_persisted_record_and_fails_closed_on_missing_layers() {
        let root = std::env::temp_dir().join(format!(
            "rk-oci-load-{}-{}",
            std::process::id(),
            random_nonce_u64()
        ));
        let store = ImageStore::open(&root).expect("open");
        let reference = ImageReference::parse("registry.local/app:1.0").expect("ref");
        let platform = Platform::host_linux();
        assert!(
            store
                .load_image(&reference, &platform)
                .expect("absent")
                .is_none()
        );

        let diff_id = Digest::sha256(b"layer-0");
        let config = format!(
            "{{\"architecture\":\"{}\",\"os\":\"linux\",\"config\":{{\"User\":\"1000:1000\"}},\"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[\"{diff_id}\"]}}}}",
            platform.architecture
        );
        let config_digest = Digest::sha256(config.as_bytes());
        store
            .write_blob_bytes(config_digest, config.as_bytes())
            .expect("config blob");
        let layer = VerifiedLayerDescriptor {
            blob_digest: Digest::sha256(b"blob-0"),
            diff_id,
            compression: LayerCompression::Gzip,
            compressed_size: 6,
        };
        let record = StoredManifestRecord {
            record_version: MANIFEST_RECORD_VERSION,
            reference: reference.canonical(),
            platform: Some(platform.clone()),
            manifest_digest: Digest::sha256(b"manifest"),
            config_digest,
            diff_ids: vec![diff_id],
            verified_layers: vec![layer],
        };
        store
            .write_manifest_record(
                &crate::pull::platform_record_key(&reference, &platform),
                &record,
            )
            .expect("record");
        assert!(
            store
                .load_image(&reference, &platform)
                .expect("load")
                .is_none(),
            "a missing layer bundle fails closed"
        );

        let bundle = store.layer_dir(diff_id);
        fs::create_dir_all(bundle.join("rootfs")).expect("rootfs");
        let meta = LayerMeta {
            privileged: false,
            has_fallback_whiteouts: false,
            uncompressed_bytes: 1,
        };
        fs::write(
            store.layer_meta_path(diff_id),
            meta.to_json_bytes().expect("meta"),
        )
        .expect("meta.json");
        assert!(
            store
                .load_image(&reference, &platform)
                .expect("load")
                .is_none(),
            "a layer without a verified blob_diff_links entry fails closed"
        );
        store.write_blob_diff_link(&layer).expect("link");
        let img = store
            .load_image(&reference, &platform)
            .expect("load")
            .expect("present after restart");
        assert_eq!(img.manifest_digest, record.manifest_digest);
        assert_eq!(img.layer_dirs, vec![store.layer_rootfs_dir(diff_id)]);
        assert_eq!(
            img.config.config.and_then(|c| c.user).as_deref(),
            Some("1000:1000")
        );
        fs::remove_dir_all(&root).ok();
    }

    /// R10 P2-5: a huge (1 GiB sparse) file at a blob's cache path is never
    /// hashed before being replaced by the verified small download: its
    /// length differs from the verified length, so `commit_blob` and
    /// `write_blob_bytes` replace it in O(1). A symlink there is replaced
    /// too (never followed), and an intact same-length blob is reused.
    #[test]
    fn commit_blob_replaces_oversized_sparse_file_without_hashing_it() {
        let root = std::env::temp_dir().join(format!(
            "rk-oci-sparse-{}-{}",
            std::process::id(),
            random_nonce_u64()
        ));
        let store = ImageStore::open(&root).expect("open");
        let bytes = b"small valid blob";
        let digest = Digest::sha256(bytes);
        let dst = store.blob_path(digest);
        let plant_sparse = || {
            let f = File::create(&dst).expect("plant");
            f.set_len(1 << 30).expect("1 GiB sparse");
        };

        plant_sparse();
        let (tmp, mut file) = store.create_temp_file("blob").expect("tmp");
        file.write_all(bytes).expect("write");
        drop(file);
        let start = std::time::Instant::now();
        let path = store.commit_blob(tmp, digest).expect("commit");
        let took = start.elapsed();
        assert_eq!(path, dst);
        assert_eq!(fs::read(&dst).expect("read"), bytes);
        assert!(
            took < std::time::Duration::from_millis(500),
            "never hashed the 1 GiB file: {took:?}"
        );

        plant_sparse();
        let start = std::time::Instant::now();
        store
            .write_blob_bytes(digest, bytes)
            .expect("write_blob_bytes");
        assert!(start.elapsed() < std::time::Duration::from_millis(500));
        assert_eq!(fs::read(&dst).expect("read"), bytes);

        // A symlink at the blob path (even to an intact copy) is replaced.
        let elsewhere = root.join("elsewhere");
        fs::write(&elsewhere, bytes).expect("elsewhere");
        fs::remove_file(&dst).expect("rm");
        std::os::unix::fs::symlink(&elsewhere, &dst).expect("symlink");
        store
            .write_blob_bytes(digest, bytes)
            .expect("replace symlink");
        assert!(
            fs::symlink_metadata(&dst).expect("lstat").is_file(),
            "symlink replaced by a regular file"
        );

        // Same-length corrupt content is hashed and replaced; intact reused.
        fs::write(&dst, b"SMALL VALID BLOB").expect("same-length corrupt");
        store.write_blob_bytes(digest, bytes).expect("heal");
        assert_eq!(fs::read(&dst).expect("read"), bytes);
        let (tmp, mut file) = store.create_temp_file("blob").expect("tmp");
        file.write_all(bytes).expect("write");
        drop(file);
        let tmp_path = tmp.path().to_path_buf();
        store.commit_blob(tmp, digest).expect("reuse");
        assert!(!tmp_path.exists(), "losing temp file cleaned up");
        assert_eq!(fs::read(&dst).expect("read"), bytes);
        fs::remove_dir_all(&root).ok();
    }

    /// R3 blocker 8A regression: `begin_pull_pin` holds `gc.lock` across
    /// `.pin` creation AND its `flock`, so a GC pass holding `gc.lock` can
    /// never observe an unlocked fresh `.pin` (and unlink it as stale).
    #[test]
    fn pull_pin_creation_is_serialized_with_gc_lock() {
        let root = std::env::temp_dir().join(format!(
            "rk-oci-pin-gc-{}-{}",
            std::process::id(),
            random_nonce_u64()
        ));
        let store = ImageStore::open(&root).expect("open");
        let pins_dir = root.join("pins");
        let pin_files = || -> Vec<PathBuf> {
            fs::read_dir(&pins_dir)
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.path())
                        .filter(|p| p.extension().and_then(std::ffi::OsStr::to_str) == Some("pin"))
                        .collect()
                })
                .unwrap_or_default()
        };

        // GC holds the store-wide lock: a pull starting now must not create
        // its `.pin` until GC is done.
        let gc = store.acquire_gc_lock().expect("gc lock");
        let (tx, rx) = std::sync::mpsc::sync_channel(4);
        let store2 = store.clone();
        let puller = std::thread::spawn(move || {
            let pin = store2.begin_pull_pin();
            tx.send(()).ok();
            pin
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "begin_pull_pin must block while GC holds gc.lock"
        );
        assert!(
            pin_files().is_empty(),
            "no .pin may be visible to the GC pass holding gc.lock"
        );
        // Whatever GC does while holding the lock never sees (or reaps) it.
        assert!(gc.collect_pinned_hex().expect("scan").is_empty());
        drop(gc);

        let mut pin = puller.join().expect("join").expect("pin");
        let files = pin_files();
        assert_eq!(files.len(), 1, "pin created once GC released gc.lock");
        // The pin is flocked from the first moment GC can see it: a GC
        // pass classifies it live (never stale) and never unlinks it.
        let digest = Digest::sha256(b"layer-under-pull");
        pin.pin_digests(&[digest]).expect("pin digests");
        let gc = store.acquire_gc_lock().expect("gc lock 2");
        assert!(
            gc.collect_pinned_hex()
                .expect("scan")
                .contains(&digest.hex())
        );
        assert!(files.iter().all(|p| p.exists()), "live pin never reaped");
        drop(gc);
        drop(pin);
        assert!(pin_files().is_empty(), "pin removed on drop");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn verify_cached_blob_fast_skips_rehash_until_stat_changes() {
        let root = std::env::temp_dir().join(format!(
            "rk-oci-fast-blob-{}-{}",
            std::process::id(),
            random_nonce_u64()
        ));
        let store = ImageStore::open(&root).expect("open");
        let payload = b"cached compressed layer payload for fast stat verify";
        let digest = Digest::sha256(payload);
        let path = store.write_blob_bytes(digest, payload).expect("write");

        // `commit_blob` recorded the verified stat stamp: first fast verify
        // hits without re-hashing.
        assert_eq!(store.blob_verify_counts(), (0, 0));
        let hit = store
            .verify_cached_blob_fast(digest, Some(payload.len() as u64), u64::MAX)
            .expect("fast verify");
        assert_eq!(hit, Some((path.clone(), payload.len() as u64)));
        assert_eq!(store.blob_verify_counts(), (1, 0));

        // Explicit `verify_cached_blob` always performs a full SHA-256 hash.
        let explicit = store
            .verify_cached_blob(digest, Some(payload.len() as u64), u64::MAX)
            .expect("explicit verify");
        assert_eq!(explicit, Some((path.clone(), payload.len() as u64)));
        assert_eq!(store.blob_verify_counts(), (1, 1));

        // Replacing the file (new inode) invalidates the stamp and detects corruption.
        let bad_tmp = root.join("bad-blob");
        let mut tampered = payload.to_vec();
        tampered[0] ^= 0xff;
        fs::write(&bad_tmp, &tampered).expect("write tampered");
        fs::rename(&bad_tmp, &path).expect("replace inode");
        let miss = store
            .verify_cached_blob_fast(digest, Some(payload.len() as u64), u64::MAX)
            .expect("tampered verify");
        assert_eq!(miss, None, "replaced corrupt inode must miss");
        assert_eq!(store.blob_verify_counts(), (1, 2));

        fs::remove_dir_all(&root).ok();
    }
}
