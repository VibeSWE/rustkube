//! Content-addressed OCI blob, layer, and manifest store with atomic commits,
//! crash-safe tree `fsync`, generation-coupled `meta.json` markers, `0o700`
//! directory confinement, and RAII temporary-file cleanup.
//!
//! Layout under `<root>/` (all store directories enforced to `0o700`):
//! * `blobs/sha256/<hex>` — immutable compressed/raw blobs verified by SHA-256
//! * `layers/sha256/<hex>/` — atomic generation-coupled layer bundle keyed by uncompressed `diff_id`:
//!   * `layers/sha256/<hex>/rootfs/` — unpacked OCI layer rootfs (used as overlayfs `lowerdir`)
//!   * `layers/sha256/<hex>/meta.json` — JSON [`LayerMeta`] (`privileged`,
//!     `has_fallback_whiteouts`, `uncompressed_bytes`), written & fsynced inside the
//!     staging directory BEFORE the single atomic `rename`
//! * `manifests/<ref-platform-hash>.json` — atomic metadata records for pulled image references
//! * `tmp/` — `0o700` staging directory with `getrandom` nonces for atomic write + `fsync` + `rename` commits

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{Mode, OFlags, fsync, openat};
use serde::{Deserialize, Serialize};

use crate::digest::{Digest, Sha256Hasher};
use crate::error::{Error, Result};
use crate::manifest::{ImageConfig, Platform};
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
    /// (topmost layer first, base layer last).
    #[must_use]
    pub fn overlay_lower_dirs(&self) -> Vec<PathBuf> {
        self.layer_dirs.iter().rev().cloned().collect()
    }
}

/// On-disk JSON record written atomically under `manifests/<key-hash>.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StoredManifestRecord {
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

/// Content-addressed OCI image store rooted at a local directory.
#[derive(Clone, Debug)]
pub struct ImageStore {
    root: PathBuf,
}

impl ImageStore {
    /// Opens (or initializes) an OCI content store at `root`.
    ///
    /// Creates and enforces `0o700` permissions on `root`, `blobs/sha256`,
    /// `layers/sha256`, `manifests`, and `tmp/`.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        let store = Self { root };
        store.ensure_layout()?;
        Ok(store)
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
    pub fn create_temp_dir(&self, prefix: &str) -> Result<TempDirGuard> {
        let path = self.unique_tmp_path(prefix);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|err| Error::io(format!("create temp dir {}", path.display()), err))?;
        Ok(TempDirGuard::new(path))
    }

    /// Atomically commits a staged, already-verified temporary blob file to `blobs/sha256/<hex>`.
    ///
    /// If a file already exists at the destination, verifies its SHA-256 digest
    /// before reusing it; if corrupted on disk, atomically replaces it with `tmp`.
    pub fn commit_blob(&self, mut tmp: TempFileGuard, digest: Digest) -> Result<PathBuf> {
        let dst = self.blob_path(digest);
        if dst.is_file() && verify_file_digest(&dst, digest).unwrap_or(false) {
            // Existing blob verified intact; drop temp file cleanly.
            drop(tmp);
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
        if dst.is_file() && verify_file_digest(&dst, digest).unwrap_or(false) {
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
    /// Stages BOTH `rootfs/` and `meta.json` (written and `fsync`ed) inside a
    /// private `tmp/` bundle directory, `fsync`s the bundle directory, and
    /// publishes via a single atomic `rename(bundle_tmp, layers/sha256/<hex>)`.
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

        // Crash durability: fsync every directory inside the staged rootfs tree
        // BEFORE assembling the atomic `<hex>/{rootfs,meta.json}` bundle.
        sync_dir_tree(tmp.path())?;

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
        meta_file.sync_data().map_err(|err| {
            Error::io(
                format!("fsync staged layer meta {}", staged_meta.display()),
                err,
            )
        })?;
        drop(meta_file);
        sync_dir_fd(bundle_tmp.path())?;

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
                Ok(()) => Some(TempDirGuard::new(backup_path)),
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
                sync_parent_dir(&dst)?;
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

    fn ensure_layout(&self) -> Result<()> {
        let dirs = [
            self.root.clone(),
            self.root.join("blobs"),
            self.root.join("blobs/sha256"),
            self.root.join("layers"),
            self.root.join("layers/sha256"),
            self.root.join("manifests"),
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

    fn unique_tmp_path(&self, prefix: &str) -> PathBuf {
        let pid = std::process::id();
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = random_nonce_u64();
        self.tmp_dir()
            .join(format!("{prefix}-{pid}-{seq}-{nonce:016x}"))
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

/// Streams a file on disk through SHA-256 (64 KiB stack/heap chunk) and returns
/// `true` iff its exact digest matches `expected`.
fn verify_file_digest(path: &Path, expected: Digest) -> Result<bool> {
    let mut file = File::open(path)
        .map_err(|err| Error::io(format!("open blob {} for verify", path.display()), err))?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| Error::io(format!("read blob {} for verify", path.display()), err))?;
        if n == 0 {
            break;
        }
        if let Some(slice) = buf.get(..n) {
            hasher.update(slice);
        }
    }
    Ok(hasher.finalize() == expected)
}

/// Iteratively (non-recursively) `fsync`s all directories inside `root`
/// deepest-first so an atomic `rename` never exposes un-flushed directory
/// entries after a power loss or kernel panic.
///
/// Fails closed on any `read_dir`, `DirEntry`, `file_type`, `openat`, or
/// `fsync` error (never silently swallowing errors). Non-directory entries
/// (regular files, symlinks, FIFOs, whiteout devices) are skipped here because
/// regular files are durably `sync_data()`'d inside `unpack.rs` while their
/// writable FD is still open (before `fchmod`, including mode-`000` files).
fn sync_dir_tree(root: &Path) -> Result<()> {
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
        sync_dir_fd(&dir)?;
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

/// RAII guard for a staged temporary directory; removes the tree on drop unless disarmed.
#[derive(Debug)]
pub struct TempDirGuard {
    path: PathBuf,
    armed: bool,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    /// Path to the temporary directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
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
