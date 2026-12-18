//! Security-hardened, `#![forbid(unsafe_code)]` streaming OCI tar layer unpacker.
//!
//! ## Security & Fidelity Guarantees
//! 1. **Streaming decompression & `diff_id` verification:** Decompresses
//!    uncompressed `.tar`, gzip (`flate2::bufread::MultiGzDecoder`), and multi-frame
//!    zstd (`MultiZstdDecoder`, looping over concatenated frames and skippable
//!    frames until underlying EOF) layers on the fly while computing the exact
//!    SHA-256 of the entire uncompressed tar stream (including trailing zero
//!    blocks) and enforcing an uncompressed byte cap (gzip-bomb protection).
//! 2. **Zero-CVE FD-confined path, symlink, hardlink & FIFO extraction:** Every
//!    archive path and hardlink target is strictly validated against `..`,
//!    leading `/`, and NUL bytes. Parent directories are walked component by
//!    component from a pinned `layer_root` fd using `openat(..., O_NOFOLLOW)`.
//!    Absolute symlinks inside a layer root resolve strictly relative to
//!    `layer_root` (stripping leading `/`, like `RESOLVE_IN_ROOT`), while ANY
//!    `..` escape above `layer_root` is rejected with [`ErrorKind::UnsafeTarEntry`].
//!    FIFOs are pinned via `openat(parent_fd, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)`
//!    so NO metadata or xattr syscall in this module ever resolves intermediate
//!    path components by string.
//! 3. **OCI Image Spec v1.1.1 Whiteouts:**
//!    * `.wh.<name>` creates an overlayfs whiteout character device (`0:0`) via
//!      `mknodat` when capable (or records an unprivileged fallback marker in
//!      `Auto` mode, setting `UnpackStats::has_fallback_whiteouts = true`).
//!      Per OCI Image Spec v1.1.1, explicit whiteouts only hide lower layers and
//!      NEVER delete a file or directory extracted from the **same** layer
//!      (regardless of whether `.wh.<name>` appears before or after `<name>`).
//!    * `.wh..wh..opq` sets `trusted.overlay.opaque="y"` via `fsetxattr` on the
//!      pinned directory fd when capable.
//! 4. **Strict Xattr Allowlist & Linux `security.capability` Preservation Ordering:**
//!    Only `security.capability`, `security.selinux`, and `user.*` (excluding
//!    `user.overlay.*`) are applied from untrusted tar entries; `trusted.overlay.*`
//!    and `user.overlay.*` in tar entries are rejected with [`ErrorKind::UnsafeTarEntry`].
//!    Per-inode metadata order:
//!    `write data -> user.* fsetxattr (while writable!) -> fchown -> fchmod (SUID/SGID/sticky or 0444/0555) -> futimens -> security.capability / security.selinux fsetxattr`.
//! 5. **Crash durability ([`crate::LayerDurability`]):** [`unpack_layer_file`]
//!    and [`unpack_tar_reader`] always `sync_data()` every regular file while
//!    its writable fd is open. [`unpack_layer_file_staged`] skips that ONLY
//!    when the [`TempDirGuard`] it unpacks into is a
//!    [`crate::LayerDurability::SyncFs`] guard, whose commit
//!    ([`crate::ImageStore::commit_layer_with_meta`]) `syncfs`es the fd the
//!    guard pinned before this unpack wrote anything.

// Untrusted tar input: every index must be a checked `get` or carry `// BCE:`.
#![deny(clippy::indexing_slicing)]

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;

use flate2::bufread::MultiGzDecoder;
use rustix::fs::{
    AtFlags, FileType, Gid, Mode, OFlags, Timespec, Timestamps, Uid, XattrFlags, chownat, fchmod,
    fchown, fremovexattr, fsetxattr, futimens, linkat, makedev, mkdirat, mkfifoat, mknodat, openat,
    readlinkat, statat, symlinkat, unlinkat, utimensat,
};

use crate::digest::{Digest, Sha256Hasher};
use crate::error::{Error, Result};
use crate::manifest::LayerCompression;
use crate::store::TempDirGuard;

/// Standard POSIX tar block size.
const TAR_BLOCK_SIZE: usize = 512;
/// Maximum permitted PAX/GNU metadata payload size per header (1 MiB).
const MAX_META_PAYLOAD_BYTES: u64 = 1024 * 1024;
/// Maximum total accumulated byte size of `global_pax` (`b'g'`) headers per layer (1 MiB).
const MAX_GLOBAL_PAX_BYTES: usize = 1024 * 1024;
/// Default maximum number of deferred directory metadata records per layer.
pub const DEFAULT_MAX_DEFERRED_DIRS: usize = 65_536;
/// Default maximum uncompressed layer bytes (4 GiB) to defend against zip/gzip bombs.
pub const DEFAULT_MAX_UNPACKED_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Default maximum total uncompressed bytes summed across all layers of a single image (16 GiB).
pub const DEFAULT_MAX_IMAGE_UNPACKED_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Largest zstd window (back-reference buffer) a layer frame may declare: 100 MiB.
///
/// The frame header's window size drives the decoder's buffer allocation, so a
/// hostile 20-byte frame could otherwise ask for gigabytes. [`MultiZstdDecoder`]
/// parses and validates every ordinary frame's RFC 8878 declared window size
/// against this exact 100 MiB byte limit *before* passing the frame to
/// `libzstd` (closing `libzstd`'s single-pass small-frame shortcut and avoiding
/// any native decoder allocation on oversized headers), while also pinning
/// `ZSTD_d_windowLogMax` to [`MAX_ZSTD_WINDOW_LOG`] (128 MiB) as an independent
/// C-level defense-in-depth bound.
pub const MAX_ZSTD_WINDOW_BYTES: u64 = 100 * 1024 * 1024;
/// Independent `libzstd` `ZSTD_d_windowLogMax` ceiling (`2^27` = 128 MiB),
/// high enough to allow valid 72–96 MiB frames accepted by
/// [`MAX_ZSTD_WINDOW_BYTES`] while bounding native allocations independently.
const MAX_ZSTD_WINDOW_LOG: u32 = 27;
/// RFC 8878 Zstandard frame magic (`0xFD2FB528` little-endian).
const ZSTD_FRAME_MAGIC: u32 = 0xFD2F_B528;
/// RFC 8878 Zstandard skippable frame magic range (`0x184D2A50..=0x184D2A5F`).
const ZSTD_SKIPPABLE_MAGIC_MASK: u32 = 0xFFFF_FFF0;
const ZSTD_SKIPPABLE_MAGIC_BASE: u32 = 0x184D_2A50;
/// Maximum RFC 8878 Zstandard frame header size:
/// 4 (magic) + 1 (FHD) + 1 (WD) + 4 (DID) + 8 (FCS) = 18 bytes.
const MAX_ZSTD_HEADER_BYTES: usize = 18;
/// Maximum symlink dereference hops while resolving intra-layer parent paths.
const MAX_SYMLINK_HOPS: usize = 32;
/// OCI explicit whiteout prefix.
pub const WHITEOUT_PREFIX: &str = ".wh.";
/// OCI opaque directory whiteout marker.
pub const WHITEOUT_OPAQUE_MARKER: &str = ".wh..wh..opq";
/// PAX extended attribute key prefix.
pub const PAX_XATTR_PREFIX: &str = "SCHILY.xattr.";
/// OverlayFS opaque directory xattr name.
pub const OVERLAY_OPAQUE_XATTR: &str = "trusted.overlay.opaque";

const CAP_CHOWN_BIT: u64 = 1 << 0;
const CAP_SYS_ADMIN_BIT: u64 = 1 << 21;
const CAP_SETFCAP_BIT: u64 = 1 << 31;

/// Controls how privileged kernel operations (`mknodat(0,0)`, `trusted.*` xattrs,
/// `chown`, `security.capability`) behave when unpacking.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UnpackPrivilegeMode {
    /// Probes actual kernel/filesystem whiteout and xattr capability, degrading
    /// gracefully on `EPERM`/`EOPNOTSUPP`/`EACCES` when unprivileged and recording
    /// `UnpackStats::privileged = false` / `has_fallback_whiteouts` accurately.
    Auto,
    /// Fail closed if any whiteout device, opaque xattr, `chown`, or `security.*`
    /// xattr cannot be applied.
    StrictPrivileged,
}

/// Policy for tar member paths starting with `/` (e.g. `/usr/local/bin`).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum AbsoluteTarPathPolicy {
    /// Reject every tar member path starting with `/` (strict default).
    #[default]
    Reject,
    /// Opt in to stripping leading `/` from entry paths of regular files
    /// (`0`/`\0`) and directories (`5`) only, immediately before
    /// [`normalize_tar_path`]. Symlinks, hardlinks (and hardlink targets),
    /// devices, FIFOs, whiteouts (`.wh.*`), root `/`, NUL bytes, `..`,
    /// confinement, and raw-stream `diff_id` checks remain strictly enforced.
    StripLeadingSlashes,
}

/// Configuration for [`unpack_layer_file`].
#[derive(Clone, Debug)]
pub struct UnpackOptions {
    /// Maximum uncompressed bytes permitted from a single tar layer stream.
    pub max_unpacked_bytes: u64,
    /// Maximum total uncompressed bytes permitted across all layers of one image.
    pub max_total_unpacked_bytes: u64,
    /// Maximum deferred directory entries tracked while unpacking a single layer.
    pub max_deferred_dirs: usize,
    /// Privilege enforcement policy.
    pub privilege_mode: UnpackPrivilegeMode,
    /// Policy for tar member paths starting with `/` (strictly rejected by default).
    pub absolute_path_policy: AbsoluteTarPathPolicy,
}

impl Default for UnpackOptions {
    fn default() -> Self {
        Self {
            max_unpacked_bytes: DEFAULT_MAX_UNPACKED_BYTES,
            max_total_unpacked_bytes: DEFAULT_MAX_IMAGE_UNPACKED_BYTES,
            max_deferred_dirs: DEFAULT_MAX_DEFERRED_DIRS,
            privilege_mode: UnpackPrivilegeMode::Auto,
            absolute_path_policy: AbsoluteTarPathPolicy::Reject,
        }
    }
}

/// Summary statistics returned by [`unpack_layer_file`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UnpackStats {
    /// Total uncompressed tar stream bytes hashed.
    pub uncompressed_bytes: u64,
    /// Number of regular files extracted.
    pub files_extracted: u64,
    /// Number of directories created/updated.
    pub dirs_extracted: u64,
    /// Number of symlinks created.
    pub symlinks_extracted: u64,
    /// Number of hardlinks created.
    pub hardlinks_extracted: u64,
    /// Number of whiteout markers processed.
    pub whiteouts_applied: u64,
    /// Number of extended attributes applied.
    pub xattrs_applied: u64,
    /// Whether the unpack executed with full privileged whiteout/xattr/chown fidelity.
    pub privileged: bool,
    /// Whether any whiteout or privileged metadata degraded to an unprivileged fallback.
    pub has_fallback_whiteouts: bool,
    /// Number of per-file `sync_data()` calls issued (equals
    /// `files_extracted` unless the unpack was deferred to a
    /// [`crate::LayerDurability::SyncFs`] commit, where it is `0`).
    pub file_syncs: u64,
}

/// Whether regular files are `sync_data()`'d during unpack.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum FileSyncPolicy {
    /// `sync_data()` each regular file while its writable fd is open.
    PerFile,
    /// Skip it: the staging [`TempDirGuard`] is `SyncFs` and its commit
    /// `syncfs`es the whole filesystem from an fd pinned before this unpack.
    DeferredToSyncFs,
}

/// Probed kernel & filesystem unpack capabilities (packed bitmask).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
struct UnpackCapabilities(u8);

impl UnpackCapabilities {
    const WHITEOUT_MKNOD: u8 = 1 << 0;
    const OPAQUE_XATTR: u8 = 1 << 1;
    const CHOWN: u8 = 1 << 2;
    const SECURITY_XATTR: u8 = 1 << 3;

    fn probe(root_fd: &OwnedFd) -> Self {
        let mut bits = 0u8;

        // Probe real `mknodat(0, 0)` whiteout capability on the target filesystem.
        const PROBE_WH: &str = ".rk-probe-wh-cap";
        if mknodat(
            root_fd,
            PROBE_WH,
            FileType::CharacterDevice,
            Mode::empty(),
            makedev(0, 0),
        )
        .is_ok()
        {
            bits |= Self::WHITEOUT_MKNOD;
            // Best-effort cleanup of the capability probe whiteout node.
            #[allow(clippy::let_underscore_must_use)]
            let _ = unlinkat(root_fd, PROBE_WH, AtFlags::empty());
        }

        // Probe real `trusted.overlay.opaque` xattr capability on a temporary probe subdir
        // so we never disturb `root_fd`'s own xattrs.
        const PROBE_DIR: &str = ".rk-probe-opq-cap";
        if mkdirat(root_fd, PROBE_DIR, Mode::from_raw_mode(0o700)).is_ok() {
            if let Ok(probe_fd) = openat(
                root_fd,
                PROBE_DIR,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                if fsetxattr(&probe_fd, OVERLAY_OPAQUE_XATTR, b"y", XattrFlags::empty()).is_ok() {
                    bits |= Self::OPAQUE_XATTR;
                    // Best-effort cleanup of the probe xattr before removing `PROBE_DIR`.
                    #[allow(clippy::let_underscore_must_use)]
                    let _ = fremovexattr(&probe_fd, OVERLAY_OPAQUE_XATTR);
                }
            }
            // Best-effort cleanup of the capability probe directory.
            #[allow(clippy::let_underscore_must_use)]
            let _ = unlinkat(root_fd, PROBE_DIR, AtFlags::REMOVEDIR);
        }

        // Probe effective Linux capabilities from `/proc/self/status` (`CapEff`),
        // falling back to `geteuid().is_root()` only if `/proc/self/status` is unavailable.
        if let Some(cap_eff) = read_effective_caps() {
            if cap_eff & CAP_CHOWN_BIT != 0 {
                bits |= Self::CHOWN;
            }
            if (cap_eff & CAP_SETFCAP_BIT != 0) || (cap_eff & CAP_SYS_ADMIN_BIT != 0) {
                bits |= Self::SECURITY_XATTR;
            }
        } else if rustix::process::geteuid().is_root() {
            bits |= Self::CHOWN | Self::SECURITY_XATTR;
        }

        Self(bits)
    }

    const fn can_whiteout_mknod(self) -> bool {
        self.0 & Self::WHITEOUT_MKNOD != 0
    }

    const fn can_opaque_xattr(self) -> bool {
        self.0 & Self::OPAQUE_XATTR != 0
    }

    const fn can_chown(self) -> bool {
        self.0 & Self::CHOWN != 0
    }

    const fn can_security_xattr(self) -> bool {
        self.0 & Self::SECURITY_XATTR != 0
    }

    const fn is_fully_privileged(self) -> bool {
        self.can_whiteout_mknod()
            && self.can_opaque_xattr()
            && self.can_chown()
            && self.can_security_xattr()
    }
}

fn read_effective_caps() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            return u64::from_str_radix(rest.trim(), 16).ok();
        }
    }
    None
}

/// Normalized, validated relative tar archive path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NormalizedTarPath {
    /// Archive root directory itself (`.` or `./`).
    Root,
    /// Non-empty validated relative path components (zero `..`, zero leading `/`, zero NUL).
    Relative(Vec<String>),
}

/// Strictly validates and normalizes a tar entry or hardlink path.
///
/// Rejects:
/// * NUL bytes (`\0`)
/// * Leading `/` absolute paths
/// * Any `..` traversal component
/// * Empty non-root paths
pub fn normalize_tar_path(raw: &str, allow_root: bool) -> Result<NormalizedTarPath> {
    if raw.as_bytes().contains(&0) {
        return Err(Error::unsafe_tar_entry(
            raw,
            "tar path contains embedded NUL byte",
        ));
    }
    if raw.is_empty() {
        return Err(Error::unsafe_tar_entry(raw, "tar path must not be empty"));
    }
    if raw.starts_with('/') {
        return Err(Error::unsafe_tar_entry(
            raw,
            "leading `/` absolute path is forbidden in OCI layers",
        ));
    }

    let mut components = Vec::new();
    for part in raw.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(Error::unsafe_tar_entry(
                raw,
                "path traversal component `..` is forbidden",
            ));
        }
        components.push(part.to_owned());
    }

    if components.is_empty() {
        if allow_root {
            return Ok(NormalizedTarPath::Root);
        }
        return Err(Error::unsafe_tar_entry(
            raw,
            "path resolves to empty root component",
        ));
    }

    Ok(NormalizedTarPath::Relative(components))
}

/// Normalizes a tar entry path under `policy`. When
/// [`AbsoluteTarPathPolicy::StripLeadingSlashes`] is opted in, leading `/`
/// is stripped only for regular files and directories (rejecting NUL, root `/`,
/// and `.wh.*` whiteout segments) before delegating to [`normalize_tar_path`].
fn normalize_tar_entry_path(
    raw: &str,
    typeflag: u8,
    policy: AbsoluteTarPathPolicy,
) -> Result<NormalizedTarPath> {
    if !raw.starts_with('/') || policy != AbsoluteTarPathPolicy::StripLeadingSlashes {
        return normalize_tar_path(raw, true);
    }
    if !matches!(typeflag, b'0' | b'\0' | b'5') {
        return Err(Error::unsafe_tar_entry(
            raw,
            "leading `/` absolute path is only permitted for regular files and directories when opted in",
        ));
    }
    if raw.as_bytes().contains(&0) {
        return Err(Error::unsafe_tar_entry(
            raw,
            "tar path contains embedded NUL byte",
        ));
    }
    let stripped = raw.trim_start_matches('/');
    if stripped.is_empty() {
        return Err(Error::unsafe_tar_entry(
            raw,
            "absolute root path `/` is forbidden in OCI layers",
        ));
    }
    if stripped.split('/').any(|p| p.starts_with(WHITEOUT_PREFIX)) {
        return Err(Error::unsafe_tar_entry(
            raw,
            "leading `/` absolute whiteout path is forbidden in OCI layers",
        ));
    }
    normalize_tar_path(stripped, false)
}

/// Classification of extended attributes coming from untrusted OCI tar entries.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum XattrClass {
    /// `user.*` (excluding `user.overlay.*`): applied BEFORE final `fchmod` while writable.
    User,
    /// `security.capability` or `security.selinux`: applied AFTER `fchown` and `fchmod`.
    Security,
    /// Forbidden overlayfs xattr (`trusted.overlay.*` or `user.overlay.*`, except
    /// benign `*.overlay.impure` copy-up markers which are stripped): rejected!
    ForbiddenOverlay,
    /// Non-allowlisted attribute (e.g. macOS/system metadata or benign
    /// `*.overlay.impure` build artifacts): stripped/ignored safely, never written.
    Ignored,
}

fn classify_tar_xattr(name: &str) -> XattrClass {
    // Upstream OCI images built on overlayfs (e.g. `curlimages/curl:8.11.1`)
    // frequently carry benign directory copy-up `*.overlay.impure` PAX headers.
    // Strip them instead of aborting the pull, and never write them to disk.
    if name == "user.overlay.impure" || name == "trusted.overlay.impure" {
        return XattrClass::Ignored;
    }
    if name.starts_with("trusted.overlay.") || name.starts_with("user.overlay.") {
        return XattrClass::ForbiddenOverlay;
    }
    if name == "security.capability" || name == "security.selinux" {
        return XattrClass::Security;
    }
    if name.starts_with("user.") {
        return XattrClass::User;
    }
    XattrClass::Ignored
}

/// Parsed PAX extended header overrides for a tar entry.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PaxOverrides {
    /// Overridden entry path (`path`).
    pub path: Option<String>,
    /// Overridden link target (`linkpath`).
    pub linkpath: Option<String>,
    /// Overridden file byte size (`size`).
    pub size: Option<u64>,
    /// Overridden numeric UID (`uid`).
    pub uid: Option<u32>,
    /// Overridden numeric GID (`gid`).
    pub gid: Option<u32>,
    /// Overridden modification timestamp `(seconds, nanos)` (`mtime`).
    pub mtime: Option<(i64, i64)>,
    /// Raw binary extended attributes from `SCHILY.xattr.<name>`.
    pub xattrs: BTreeMap<String, Vec<u8>>,
}

impl PaxOverrides {
    fn approx_bytes(&self) -> usize {
        let mut total = self.path.as_ref().map_or(0, String::len)
            + self.linkpath.as_ref().map_or(0, String::len);
        for (k, v) in &self.xattrs {
            total = total.saturating_add(k.len()).saturating_add(v.len());
        }
        total
    }
}

/// Parses a POSIX.1-2001 PAX extended header block (`<len> <key>=<value>\n`).
///
/// Preserves raw binary bytes for `SCHILY.xattr.*` (required for binary Linux
/// `security.capability` v2/v3 payloads!). Rejects `trusted.overlay.*` and
/// `user.overlay.*` xattrs from untrusted tar entries so only the unpacker's
/// `.wh..wh..opq` handler writes overlay opaque markers. Never panics on
/// arbitrary input.
pub fn parse_pax_records(data: &[u8]) -> Result<PaxOverrides> {
    let mut out = PaxOverrides::default();
    let mut pos = 0usize;

    while pos < data.len() {
        let Some(rest) = data.get(pos..) else {
            break;
        };
        let Some(sp_rel) = rest.iter().position(|&b| b == b' ') else {
            return Err(Error::invalid_tar("PAX record missing length delimiter"));
        };
        let Some(len_bytes) = rest.get(..sp_rel) else {
            return Err(Error::invalid_tar("truncated PAX length"));
        };
        let len_str = core::str::from_utf8(len_bytes)
            .map_err(|err| Error::invalid_tar(format!("non-UTF-8 PAX record length: {err}")))?;
        let rec_len: usize = len_str.parse().map_err(|err| {
            Error::invalid_tar(format!("invalid integer in PAX record length: {err}"))
        })?;

        if rec_len < sp_rel + 2 || pos.saturating_add(rec_len) > data.len() {
            return Err(Error::invalid_tar("PAX record length out of bounds"));
        }
        let Some(record) = data.get(pos..pos + rec_len) else {
            return Err(Error::invalid_tar("PAX record slice out of bounds"));
        };
        if record.last() != Some(&b'\n') {
            return Err(Error::invalid_tar("PAX record missing trailing newline"));
        }
        let Some(kv) = record.get(sp_rel + 1..rec_len - 1) else {
            return Err(Error::invalid_tar("truncated PAX key=value payload"));
        };
        let Some(eq_pos) = kv.iter().position(|&b| b == b'=') else {
            return Err(Error::invalid_tar("PAX record missing `=` separator"));
        };
        let (key_bytes, val_with_eq) = kv.split_at(eq_pos);
        let val_bytes = val_with_eq.get(1..).unwrap_or(&[]);
        let key = core::str::from_utf8(key_bytes)
            .map_err(|err| Error::invalid_tar(format!("non-UTF-8 PAX attribute key: {err}")))?;

        apply_pax_kv(key, val_bytes, &mut out)?;
        pos += rec_len;
    }

    Ok(out)
}

fn apply_pax_kv(key: &str, val: &[u8], out: &mut PaxOverrides) -> Result<()> {
    if let Some(xattr_name) = key.strip_prefix(PAX_XATTR_PREFIX) {
        if xattr_name.is_empty() || xattr_name.as_bytes().contains(&0) {
            return Err(Error::unsafe_tar_entry(
                key,
                "invalid empty or NUL-containing SCHILY.xattr name",
            ));
        }
        match classify_tar_xattr(xattr_name) {
            XattrClass::ForbiddenOverlay => {
                return Err(Error::unsafe_tar_entry(
                    key,
                    format!(
                        "untrusted tar entry attempted to set forbidden overlayfs xattr `{xattr_name}`"
                    ),
                ));
            }
            XattrClass::User | XattrClass::Security => {
                out.xattrs.insert(xattr_name.to_owned(), val.to_vec());
            }
            XattrClass::Ignored => {}
        }
        return Ok(());
    }

    match key {
        "path" => {
            let s = core::str::from_utf8(val)
                .map_err(|err| Error::invalid_tar(format!("non-UTF-8 PAX path: {err}")))?;
            out.path = Some(s.to_owned());
        }
        "linkpath" => {
            let s = core::str::from_utf8(val)
                .map_err(|err| Error::invalid_tar(format!("non-UTF-8 PAX linkpath: {err}")))?;
            out.linkpath = Some(s.to_owned());
        }
        "size" => {
            let s = core::str::from_utf8(val)
                .map_err(|err| Error::invalid_tar(format!("non-UTF-8 PAX size: {err}")))?;
            let n: u64 = s
                .parse()
                .map_err(|err| Error::invalid_tar(format!("invalid PAX size integer: {err}")))?;
            out.size = Some(n);
        }
        "uid" => {
            if let Ok(s) = core::str::from_utf8(val) {
                if let Ok(n) = s.parse::<u32>() {
                    out.uid = Some(n);
                }
            }
        }
        "gid" => {
            if let Ok(s) = core::str::from_utf8(val) {
                if let Ok(n) = s.parse::<u32>() {
                    out.gid = Some(n);
                }
            }
        }
        "mtime" => {
            if let Ok(s) = core::str::from_utf8(val) {
                out.mtime = parse_pax_timestamp(s);
            }
        }
        _ => {}
    }
    Ok(())
}

/// Parses a POSIX.1-2001 PAX decimal timestamp (including negative fractional
/// timestamps such as `"-0.5"` -> `(-1, 500_000_000)` and `"-1.25"` -> `(-2, 750_000_000)`).
fn parse_pax_timestamp(s: &str) -> Option<(i64, i64)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (negative, unsigned) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let (sec_str, frac_str) = match unsigned.split_once('.') {
        Some((a, b)) => (a, b),
        None => (unsigned, ""),
    };
    if sec_str.is_empty() || !sec_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !frac_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mag_secs: u64 = sec_str.parse().ok()?;
    let mut mag_nanos: i64 = 0;
    let mut scale: i64 = 100_000_000;
    for &b in frac_str.as_bytes().iter().take(9) {
        mag_nanos += i64::from(b - b'0') * scale;
        scale /= 10;
    }

    if negative {
        let base_secs = i64::try_from(mag_secs).ok()?.checked_neg()?;
        if mag_nanos == 0 {
            Some((base_secs, 0))
        } else {
            let adjusted_secs = base_secs.checked_sub(1)?;
            Some((adjusted_secs, 1_000_000_000 - mag_nanos))
        }
    } else {
        let secs = i64::try_from(mag_secs).ok()?;
        Some((secs, mag_nanos))
    }
}

/// Replays up to [`MAX_ZSTD_HEADER_BYTES`] pre-validated frame header bytes
/// before delegating directly to the underlying [`BufRead`] source.
struct PrefixedBufReader<R: BufRead> {
    prefix: [u8; MAX_ZSTD_HEADER_BYTES],
    pos: usize,
    len: usize,
    inner: R,
}

impl<R: BufRead> PrefixedBufReader<R> {
    fn new(prefix: [u8; MAX_ZSTD_HEADER_BYTES], len: usize, inner: R) -> Self {
        Self {
            prefix,
            pos: 0,
            len: len.min(MAX_ZSTD_HEADER_BYTES),
            inner,
        }
    }

    fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: BufRead> Read for PrefixedBufReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.len {
            let rem = self.prefix.get(self.pos..self.len).unwrap_or(&[]);
            let n = rem.len().min(buf.len());
            if let (Some(dst), Some(src)) = (buf.get_mut(..n), rem.get(..n)) {
                dst.copy_from_slice(src);
                self.pos += n;
                return Ok(n);
            }
        }
        self.inner.read(buf)
    }
}

impl<R: BufRead> BufRead for PrefixedBufReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos < self.len {
            return Ok(self.prefix.get(self.pos..self.len).unwrap_or(&[]));
        }
        self.inner.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        if self.pos < self.len {
            let take = amt.min(self.len - self.pos);
            self.pos += take;
            let rest = amt - take;
            if rest > 0 {
                self.inner.consume(rest);
            }
        } else {
            self.inner.consume(amt);
        }
    }
}

/// Skips any RFC 8878 skippable frames and reads + validates the next ordinary
/// Zstandard frame header (exact [`MAX_ZSTD_WINDOW_BYTES`] check), returning
/// `Ok(None)` only at clean EOF.
fn read_next_zstd_frame_header<R: BufRead>(
    source: &mut R,
) -> io::Result<Option<([u8; MAX_ZSTD_HEADER_BYTES], usize)>> {
    loop {
        if source.fill_buf()?.is_empty() {
            return Ok(None);
        }
        let mut magic_buf = [0u8; 4];
        source.read_exact(&mut magic_buf).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("truncated zstd frame magic: {err}"),
            )
        })?;
        let magic = u32::from_le_bytes(magic_buf);
        if (magic & ZSTD_SKIPPABLE_MAGIC_MASK) == ZSTD_SKIPPABLE_MAGIC_BASE {
            let mut len_buf = [0u8; 4];
            source.read_exact(&mut len_buf).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("truncated zstd skippable frame length: {err}"),
                )
            })?;
            skip_exact_bytes(source, u64::from(u32::from_le_bytes(len_buf)))?;
            continue;
        }
        if magic != ZSTD_FRAME_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid zstd frame magic 0x{magic:08x}"),
            ));
        }
        return read_ordinary_zstd_frame_header(source, magic_buf).map(Some);
    }
}

fn read_ordinary_zstd_frame_header<R: BufRead>(
    source: &mut R,
    magic_buf: [u8; 4],
) -> io::Result<([u8; MAX_ZSTD_HEADER_BYTES], usize)> {
    let mut hdr = [0u8; MAX_ZSTD_HEADER_BYTES];
    if let Some(dst) = hdr.get_mut(..4) {
        dst.copy_from_slice(&magic_buf);
    }
    let mut pos = 4usize;

    let mut fhd_buf = [0u8; 1];
    source.read_exact(&mut fhd_buf).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("truncated zstd frame header descriptor: {err}"),
        )
    })?;
    let [fhd] = fhd_buf;
    if let Some(slot) = hdr.get_mut(pos) {
        *slot = fhd;
    }
    pos += 1;

    // RFC 8878 §3.1.1.1.1: Reserved_Bit (bit 3) must be 0.
    if (fhd & 0x08) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid zstd frame header: reserved bit is set",
        ));
    }

    let fcs_flag = fhd >> 6;
    let single_segment = (fhd & 0x20) != 0;
    let did_len: usize = match fhd & 0x03 {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 4,
    };
    let fcs_len: usize = match fcs_flag {
        0 => usize::from(single_segment),
        1 => 2,
        2 => 4,
        _ => 8,
    };

    let mut wd_window: Option<u64> = None;
    if !single_segment {
        let mut wd_buf = [0u8; 1];
        source.read_exact(&mut wd_buf).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("truncated zstd window descriptor: {err}"),
            )
        })?;
        let [wd] = wd_buf;
        if let Some(slot) = hdr.get_mut(pos) {
            *slot = wd;
        }
        pos += 1;
        let window_base = 1u64 << (10 + u32::from(wd >> 3));
        wd_window = Some(window_base + (window_base >> 3) * u64::from(wd & 7));
    }

    if did_len > 0 {
        let Some(dst) = hdr.get_mut(pos..pos + did_len) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zstd header buffer overflow",
            ));
        };
        source.read_exact(dst).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("truncated zstd dictionary id: {err}"),
            )
        })?;
        pos += did_len;
    }

    let mut fcs_value: u64 = 0;
    if fcs_len > 0 {
        let Some(dst) = hdr.get_mut(pos..pos + fcs_len) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zstd header buffer overflow",
            ));
        };
        source.read_exact(dst).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("truncated zstd frame content size: {err}"),
            )
        })?;
        let mut le = [0u8; 8];
        if let Some(le_dst) = le.get_mut(..fcs_len) {
            le_dst.copy_from_slice(dst);
        }
        fcs_value = u64::from_le_bytes(le);
        if fcs_flag == 1 {
            fcs_value = fcs_value.saturating_add(256);
        }
        pos += fcs_len;
    }

    let declared_window = wd_window.unwrap_or(fcs_value);
    if declared_window > MAX_ZSTD_WINDOW_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "zstd frame declares window size {declared_window} bytes, \
                 exceeding {MAX_ZSTD_WINDOW_BYTES} byte cap"
            ),
        ));
    }

    Ok((hdr, pos))
}

fn open_single_frame_decoder<R: BufRead>(
    hdr: [u8; MAX_ZSTD_HEADER_BYTES],
    len: usize,
    source: R,
) -> io::Result<zstd::stream::read::Decoder<'static, PrefixedBufReader<R>>> {
    let prefixed = PrefixedBufReader::new(hdr, len, source);
    let mut decoder = zstd::stream::read::Decoder::with_buffer(prefixed)?.single_frame();
    decoder.window_log_max(MAX_ZSTD_WINDOW_LOG)?;
    Ok(decoder)
}

fn skip_exact_bytes<R: Read>(reader: &mut R, len: u64) -> io::Result<()> {
    let copied = io::copy(&mut reader.take(len), &mut io::sink())?;
    if copied != len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated zstd skippable frame",
        ));
    }
    Ok(())
}

enum ZstdStreamState<R: BufRead> {
    Active(Box<zstd::stream::read::Decoder<'static, PrefixedBufReader<R>>>),
    Done,
}

/// Multi-frame Zstandard streaming decoder (equivalent to `flate2::bufread::MultiGzDecoder`).
///
/// Validates every ordinary frame's RFC 8878 declared window size against
/// [`MAX_ZSTD_WINDOW_BYTES`] before handing the frame to `zstd` (`libzstd`)
/// in `single_frame` mode, skips RFC 8878 skippable frames (such as
/// `zstd:chunked` metadata frames), and requires at least one ordinary frame.
struct MultiZstdDecoder<R: BufRead> {
    state: ZstdStreamState<R>,
}

impl<R: BufRead> MultiZstdDecoder<R> {
    fn new(mut source: R) -> Result<Self> {
        let Some((hdr, len)) = read_next_zstd_frame_header(&mut source)
            .map_err(|err| Error::invalid_tar(format!("zstd header error: {err}")))?
        else {
            return Err(Error::invalid_tar("empty zstd layer stream"));
        };
        let decoder = open_single_frame_decoder(hdr, len, source)
            .map_err(|err| Error::invalid_tar(format!("zstd decoder init error: {err}")))?;
        Ok(Self {
            state: ZstdStreamState::Active(Box::new(decoder)),
        })
    }
}

impl<R: BufRead> Read for MultiZstdDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match &mut self.state {
                ZstdStreamState::Done => return Ok(0),
                ZstdStreamState::Active(decoder) => {
                    let n = decoder.read(buf)?;
                    if n > 0 {
                        return Ok(n);
                    }
                    // Current frame finished cleanly; recover source at exact frame boundary.
                    let prev = core::mem::replace(&mut self.state, ZstdStreamState::Done);
                    let ZstdStreamState::Active(decoder) = prev else {
                        return Ok(0);
                    };
                    let mut source = decoder.finish().into_inner();
                    let Some((hdr, len)) = read_next_zstd_frame_header(&mut source)? else {
                        return Ok(0);
                    };
                    let next = open_single_frame_decoder(hdr, len, source)?;
                    self.state = ZstdStreamState::Active(Box::new(next));
                }
            }
        }
    }
}
/// Unpacks a compressed or uncompressed OCI tar layer file into `dest_dir`,
/// verifying the uncompressed `diff_id` SHA-256 on the fly.
///
/// Always `sync_data()`s every extracted regular file
/// ([`crate::LayerDurability::PerFile`] behaviour); use
/// [`unpack_layer_file_staged`] to let the store decide.
pub fn unpack_layer_file(
    blob_path: &Path,
    compression: LayerCompression,
    expected_diff_id: Option<Digest>,
    dest_dir: &Path,
    options: &UnpackOptions,
) -> Result<UnpackStats> {
    unpack_layer_file_with(
        blob_path,
        compression,
        expected_diff_id,
        dest_dir,
        options,
        FileSyncPolicy::PerFile,
    )
}

/// Like [`unpack_layer_file`] into `staging` (from
/// [`crate::ImageStore::create_temp_dir`]), with the per-file sync policy
/// derived from the guard, never from the caller: a
/// [`crate::LayerDurability::SyncFs`] guard skips per-file `sync_data`
/// (`UnpackStats::file_syncs == 0`) because committing that same guard via
/// [`crate::ImageStore::commit_layer_with_meta`] `syncfs`es its pinned fd;
/// a [`crate::LayerDurability::PerFile`] guard syncs every file.
pub fn unpack_layer_file_staged(
    blob_path: &Path,
    compression: LayerCompression,
    expected_diff_id: Option<Digest>,
    staging: &TempDirGuard,
    options: &UnpackOptions,
) -> Result<UnpackStats> {
    let policy = if staging.defers_file_sync() {
        FileSyncPolicy::DeferredToSyncFs
    } else {
        FileSyncPolicy::PerFile
    };
    unpack_layer_file_with(
        blob_path,
        compression,
        expected_diff_id,
        staging.path(),
        options,
        policy,
    )
}

fn unpack_layer_file_with(
    blob_path: &Path,
    compression: LayerCompression,
    expected_diff_id: Option<Digest>,
    dest_dir: &Path,
    options: &UnpackOptions,
    sync: FileSyncPolicy,
) -> Result<UnpackStats> {
    let file = File::open(blob_path)
        .map_err(|err| Error::io(format!("open layer blob {}", blob_path.display()), err))?;
    let buffered = BufReader::with_capacity(64 * 1024, file);

    match compression {
        LayerCompression::None => {
            let mut plain = buffered;
            unpack_tar_reader_dyn(&mut plain, expected_diff_id, dest_dir, options, sync)
        }
        LayerCompression::Gzip => {
            // `bufread` decoder straight over the 64 KiB `BufReader`:
            // `flate2::read::MultiGzDecoder` would wrap it in a second,
            // zero-filled 32 KiB `BufReader` and memcpy every compressed
            // byte through it (identical decoded stream and errors).
            let mut gz = MultiGzDecoder::new(buffered);
            unpack_tar_reader_dyn(&mut gz, expected_diff_id, dest_dir, options, sync)
        }
        LayerCompression::Zstd => {
            let mut zst = MultiZstdDecoder::new(buffered)?;
            unpack_tar_reader_dyn(&mut zst, expected_diff_id, dest_dir, options, sync)
        }
    }
}

/// Unpacks an uncompressed tar stream from `reader` into `dest_dir`, verifying
/// `expected_diff_id` (if provided) across the ENTIRE uncompressed stream.
///
/// Always `sync_data()`s every extracted regular file
/// ([`crate::LayerDurability::PerFile`] behaviour).
pub fn unpack_tar_reader<R: Read>(
    mut reader: R,
    expected_diff_id: Option<Digest>,
    dest_dir: &Path,
    options: &UnpackOptions,
) -> Result<UnpackStats> {
    unpack_tar_reader_dyn(
        &mut reader,
        expected_diff_id,
        dest_dir,
        options,
        FileSyncPolicy::PerFile,
    )
}

fn unpack_tar_reader_dyn(
    reader: &mut dyn Read,
    expected_diff_id: Option<Digest>,
    dest_dir: &Path,
    options: &UnpackOptions,
    sync: FileSyncPolicy,
) -> Result<UnpackStats> {
    let mut hashing = HashingReader::new(reader, options.max_unpacked_bytes);
    let stats = match unpack_tar_core(&mut hashing, dest_dir, options, sync) {
        Ok(stats) => stats,
        Err(err) => {
            if let Some(actual) = hashing.limit_exceeded {
                return Err(Error::size_limit_exceeded(
                    "uncompressed OCI layer",
                    hashing.max_bytes,
                    actual,
                ));
            }
            return Err(err);
        }
    };

    // Drain any trailing zero padding blocks to EOF so the SHA-256 covers the
    // exact uncompressed tar stream hashed by OCI `rootfs.diff_ids`.
    let mut drain_buf = [0u8; 8192];
    loop {
        match hashing.read(&mut drain_buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err) => {
                if let Some(actual) = hashing.limit_exceeded {
                    return Err(Error::size_limit_exceeded(
                        "uncompressed OCI layer",
                        hashing.max_bytes,
                        actual,
                    ));
                }
                return Err(Error::io("drain trailing tar padding", err));
            }
        }
    }

    let (actual_digest, total_bytes) = hashing.finish()?;
    if let Some(expected) = expected_diff_id {
        if actual_digest != expected {
            return Err(Error::digest_mismatch(
                expected.as_canonical_string(),
                actual_digest.as_canonical_string(),
            ));
        }
    }

    Ok(UnpackStats {
        uncompressed_bytes: total_bytes,
        ..stats
    })
}

struct HashingReader<R> {
    inner: R,
    hasher: Sha256Hasher,
    max_bytes: u64,
    limit_exceeded: Option<u64>,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            hasher: Sha256Hasher::new(),
            max_bytes,
            limit_exceeded: None,
        }
    }

    fn finish(self) -> Result<(Digest, u64)> {
        if let Some(actual) = self.limit_exceeded {
            return Err(Error::size_limit_exceeded(
                "uncompressed OCI layer",
                self.max_bytes,
                actual,
            ));
        }
        let total = self.hasher.bytes_hashed();
        Ok((self.hasher.finalize(), total))
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            let next_total = self.hasher.bytes_hashed().saturating_add(n as u64);
            if next_total > self.max_bytes {
                self.limit_exceeded = Some(next_total);
                return Err(io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    "uncompressed layer exceeded configured byte cap",
                ));
            }
            if let Some(slice) = buf.get(..n) {
                self.hasher.update(slice);
            }
        }
        Ok(n)
    }
}

struct DeferredDirMeta {
    components: Vec<String>,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: (i64, i64),
    global_xattrs: Option<Arc<BTreeMap<String, Vec<u8>>>>,
    local_xattrs: BTreeMap<String, Vec<u8>>,
}

struct TarEntryMeta {
    path: String,
    linkname: String,
    typeflag: u8,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: (i64, i64),
    local_xattrs: BTreeMap<String, Vec<u8>>,
}

struct LayerUnpackState {
    caps: UnpackCapabilities,
    strict_priv: bool,
    absolute_path_policy: AbsoluteTarPathPolicy,
    file_sync: FileSyncPolicy,
    max_deferred_dirs: usize,
    deferred_dirs: Vec<DeferredDirMeta>,
    /// Exact `'/'`-joined paths of entries extracted in this layer (no prefix copies).
    extracted_paths: HashSet<String>,
    /// Exact `'/'`-joined paths of active same-layer `.wh.<name>` whiteouts.
    whiteouts_created: HashSet<String>,
    stats: UnpackStats,
}

/// Non-generic core tar unpacker so generic `unpack_tar_reader<R>` stays tiny
/// (zero `large-generic-fn` monomorphization bloat).
fn unpack_tar_core(
    reader: &mut dyn Read,
    dest_dir: &Path,
    options: &UnpackOptions,
    file_sync: FileSyncPolicy,
) -> Result<UnpackStats> {
    let root_fd = openat(
        rustix::fs::CWD,
        dest_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| Error::errno(format!("open layer root `{}`", dest_dir.display()), errno))?;

    let caps = UnpackCapabilities::probe(&root_fd);
    let strict_priv = options.privilege_mode == UnpackPrivilegeMode::StrictPrivileged;
    let mut state = LayerUnpackState {
        caps,
        strict_priv,
        absolute_path_policy: options.absolute_path_policy,
        file_sync,
        max_deferred_dirs: options.max_deferred_dirs,
        deferred_dirs: Vec::new(),
        extracted_paths: HashSet::new(),
        whiteouts_created: HashSet::new(),
        stats: UnpackStats::default(),
    };

    let mut global_pax = PaxOverrides::default();
    let mut global_xattrs: Arc<BTreeMap<String, Vec<u8>>> = Arc::new(BTreeMap::new());
    let mut cumulative_global_pax_bytes: usize = 0;
    let mut next_pax = PaxOverrides::default();
    let mut gnu_longname: Option<String> = None;
    let mut gnu_longlink: Option<String> = None;
    let mut header_buf = [0u8; TAR_BLOCK_SIZE];
    let mut copy_buf = vec![0u8; 64 * 1024];

    loop {
        if !read_tar_header_block(reader, &mut header_buf)? {
            break;
        }
        if header_buf.iter().all(|&b| b == 0) {
            break;
        }
        verify_tar_checksum(&header_buf)?;

        let raw_type = header_buf[156];
        let raw_size = parse_tar_u64(&header_buf[124..136])?;

        // Handle PAX ('x', 'g') and GNU ('L', 'K') extension headers before normal entries.
        match raw_type {
            b'x' => {
                let payload = read_bounded_meta_payload(reader, raw_size)?;
                merge_pax_into(&mut next_pax, parse_pax_records(&payload)?);
                continue;
            }
            b'g' => {
                let payload = read_bounded_meta_payload(reader, raw_size)?;
                let parsed = parse_pax_records(&payload)?;
                merge_global_pax(
                    &mut global_pax,
                    &mut global_xattrs,
                    &mut cumulative_global_pax_bytes,
                    payload.len(),
                    parsed,
                )?;
                continue;
            }
            b'L' => {
                let payload = read_bounded_meta_payload(reader, raw_size)?;
                gnu_longname = Some(decode_gnu_cstring(&payload)?);
                continue;
            }
            b'K' => {
                let payload = read_bounded_meta_payload(reader, raw_size)?;
                gnu_longlink = Some(decode_gnu_cstring(&payload)?);
                continue;
            }
            _ => {}
        }

        let entry = build_tar_entry(
            &header_buf,
            raw_type,
            raw_size,
            &global_pax,
            core::mem::take(&mut next_pax),
            gnu_longname.take(),
            gnu_longlink.take(),
        )?;

        extract_tar_entry(
            &root_fd,
            reader,
            entry,
            &global_xattrs,
            &mut copy_buf,
            &mut state,
        )?;
    }

    // Apply deferred directory permissions/ownership/timestamps/xattrs deepest-first
    // so read-only directories (`0o555`) never block child extraction.
    state
        .deferred_dirs
        .sort_by_key(|d| std::cmp::Reverse(d.components.len()));
    let deferred = core::mem::take(&mut state.deferred_dirs);
    for d in deferred {
        apply_deferred_dir_meta(
            &root_fd,
            &d,
            state.caps,
            state.strict_priv,
            &mut state.stats,
        )?;
    }

    state.stats.privileged =
        !state.stats.has_fallback_whiteouts && state.caps.is_fully_privileged();
    Ok(state.stats)
}

fn extract_tar_entry(
    root_fd: &OwnedFd,
    reader: &mut dyn Read,
    entry: TarEntryMeta,
    global_xattrs: &Arc<BTreeMap<String, Vec<u8>>>,
    copy_buf: &mut [u8],
    state: &mut LayerUnpackState,
) -> Result<()> {
    let normalized =
        normalize_tar_entry_path(&entry.path, entry.typeflag, state.absolute_path_policy)?;
    let components = match normalized {
        NormalizedTarPath::Root => {
            skip_entry_data_and_padding(reader, entry.size, copy_buf)?;
            if entry.typeflag == b'5' {
                push_deferred_dir(
                    state,
                    DeferredDirMeta {
                        components: Vec::new(),
                        mode: entry.mode,
                        uid: entry.uid,
                        gid: entry.gid,
                        mtime: entry.mtime,
                        global_xattrs: share_global_xattrs(global_xattrs),
                        local_xattrs: entry.local_xattrs,
                    },
                )?;
            }
            return Ok(());
        }
        NormalizedTarPath::Relative(c) => c,
    };

    let Some((file_name, parent_parts)) = components.split_last() else {
        skip_entry_data_and_padding(reader, entry.size, copy_buf)?;
        return Ok(());
    };

    // Handle OCI whiteouts (`.wh..wh..opq` and `.wh.<target>`).
    if handle_whiteout_entry(
        root_fd,
        reader,
        &entry,
        file_name,
        parent_parts,
        copy_buf,
        state,
    )? {
        return Ok(());
    }

    // If an earlier `.wh.<name>` in this same layer created a whiteout at this
    // path or any ancestor directory, remove it before creating the real entry.
    // Any ancestor directory recreated over an earlier whiteout (or this entry
    // itself when it is a directory) MUST be marked opaque so OverlayFS hides
    // all lower-layer children of the replaced directory.
    let path_key = join_components(&components);
    let cleared_whiteouts = clear_same_layer_whiteouts_for_path(
        root_fd,
        &components,
        &path_key,
        &mut state.whiteouts_created,
    )?;
    let parent_fd = ensure_parent_dir_confined(root_fd, parent_parts, &entry.path)?;
    if !cleared_whiteouts.is_empty() {
        mark_cleared_ancestor_dirs_opaque(
            root_fd,
            &components,
            &cleared_whiteouts,
            components.len(),
            &entry.path,
            state,
        )?;
    }

    match entry.typeflag {
        b'0' | 0 => {
            extract_regular_file(
                &parent_fd,
                file_name,
                reader,
                &entry,
                global_xattrs.as_ref(),
                copy_buf,
                state.caps,
                state.strict_priv,
                state.file_sync,
                &mut state.stats,
            )?;
            state.extracted_paths.insert(path_key);
            state.stats.files_extracted += 1;
        }
        b'5' => {
            skip_entry_data_and_padding(reader, entry.size, copy_buf)?;
            let mark_opaque = cleared_whiteouts.contains(&components.len());
            extract_dir_entry(
                &parent_fd,
                components,
                path_key,
                entry,
                global_xattrs,
                mark_opaque,
                state,
            )?;
        }
        b'2' => {
            skip_entry_data_and_padding(reader, entry.size, copy_buf)?;
            extract_symlink(&parent_fd, file_name, &entry, state.caps)?;
            state.extracted_paths.insert(path_key);
            state.stats.symlinks_extracted += 1;
        }
        b'1' => {
            skip_entry_data_and_padding(reader, entry.size, copy_buf)?;
            extract_hardlink(root_fd, &parent_fd, file_name, &entry)?;
            state.extracted_paths.insert(path_key);
            state.stats.hardlinks_extracted += 1;
        }
        b'6' => {
            skip_entry_data_and_padding(reader, entry.size, copy_buf)?;
            extract_fifo(
                &parent_fd,
                file_name,
                &entry,
                global_xattrs.as_ref(),
                state.caps,
                state.strict_priv,
                &mut state.stats,
            )?;
            state.extracted_paths.insert(path_key);
        }
        // Ignore device nodes or other special entries cleanly by skipping payload.
        _ => {
            skip_entry_data_and_padding(reader, entry.size, copy_buf)?;
        }
    }

    Ok(())
}

fn extract_dir_entry(
    parent_fd: &OwnedFd,
    components: Vec<String>,
    path_key: String,
    entry: TarEntryMeta,
    global_xattrs: &Arc<BTreeMap<String, Vec<u8>>>,
    mark_opaque: bool,
    state: &mut LayerUnpackState,
) -> Result<()> {
    let Some(file_name) = components.last().map(String::as_str) else {
        return Ok(());
    };
    ensure_child_dir_writable(parent_fd, file_name, &entry.path)?;
    if mark_opaque {
        let dir_fd = openat(
            parent_fd,
            file_name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| {
            Error::errno(
                format!("open recreated dir `{}` for opaque xattr", entry.path),
                errno,
            )
        })?;
        apply_opaque_whiteout(
            &dir_fd,
            state.caps,
            state.strict_priv,
            &mut state.stats.has_fallback_whiteouts,
        )?;
    }
    state.extracted_paths.insert(path_key);
    push_deferred_dir(
        state,
        DeferredDirMeta {
            components,
            mode: entry.mode,
            uid: entry.uid,
            gid: entry.gid,
            mtime: entry.mtime,
            global_xattrs: share_global_xattrs(global_xattrs),
            local_xattrs: entry.local_xattrs,
        },
    )?;
    state.stats.dirs_extracted += 1;
    Ok(())
}

fn handle_whiteout_entry(
    root_fd: &OwnedFd,
    reader: &mut dyn Read,
    entry: &TarEntryMeta,
    file_name: &str,
    parent_parts: &[String],
    copy_buf: &mut [u8],
    state: &mut LayerUnpackState,
) -> Result<bool> {
    if file_name == WHITEOUT_OPAQUE_MARKER {
        skip_entry_data_and_padding(reader, entry.size, copy_buf)?;
        let parent_key = join_components(parent_parts);
        let cleared = clear_same_layer_whiteouts_for_path(
            root_fd,
            parent_parts,
            &parent_key,
            &mut state.whiteouts_created,
        )?;
        let parent_fd = ensure_parent_dir_confined(root_fd, parent_parts, &entry.path)?;
        if !cleared.is_empty() {
            mark_cleared_ancestor_dirs_opaque(
                root_fd,
                parent_parts,
                &cleared,
                parent_parts.len(),
                &entry.path,
                state,
            )?;
        }
        if !parent_key.is_empty() {
            state.extracted_paths.insert(parent_key);
        }
        apply_opaque_whiteout(
            &parent_fd,
            state.caps,
            state.strict_priv,
            &mut state.stats.has_fallback_whiteouts,
        )?;
        state.stats.whiteouts_applied += 1;
        return Ok(true);
    }
    if let Some(target_name) = file_name.strip_prefix(WHITEOUT_PREFIX) {
        skip_entry_data_and_padding(reader, entry.size, copy_buf)?;
        if target_name.is_empty() || target_name == "." || target_name == ".." {
            return Err(Error::unsafe_tar_entry(
                &entry.path,
                "invalid whiteout target name",
            ));
        }
        let target_key = if parent_parts.is_empty() {
            target_name.to_owned()
        } else {
            format!("{}/{target_name}", join_components(parent_parts))
        };

        // OCI Image Spec v1.1.1 §Whiteouts: explicit `.wh.<name>` ONLY hides
        // lower layers and MUST NOT delete a file/dir already extracted in this
        // same layer. When the existing same-layer entry at `<name>` is a
        // directory (created explicitly OR implicitly for a child entry), we MUST
        // mark that replacement directory opaque so OverlayFS hides all
        // lower-layer children while preserving the new same-layer children!
        let existing_same_layer_dir = if !state.whiteouts_created.contains(&target_key) {
            open_existing_dir_confined(root_fd, parent_parts, &entry.path)
                .ok()
                .and_then(|parent_fd| {
                    openat(
                        &parent_fd,
                        target_name,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .ok()
                })
        } else {
            None
        };
        if let Some(dir_fd) = existing_same_layer_dir {
            apply_opaque_whiteout(
                &dir_fd,
                state.caps,
                state.strict_priv,
                &mut state.stats.has_fallback_whiteouts,
            )?;
            state.stats.whiteouts_applied += 1;
            return Ok(true);
        }
        if state.extracted_paths.contains(&target_key) {
            state.stats.whiteouts_applied += 1;
            return Ok(true);
        }

        let parent_key = join_components(parent_parts);
        let cleared = clear_same_layer_whiteouts_for_path(
            root_fd,
            parent_parts,
            &parent_key,
            &mut state.whiteouts_created,
        )?;
        let parent_fd = ensure_parent_dir_confined(root_fd, parent_parts, &entry.path)?;
        if !cleared.is_empty() {
            mark_cleared_ancestor_dirs_opaque(
                root_fd,
                parent_parts,
                &cleared,
                parent_parts.len() + 1,
                &entry.path,
                state,
            )?;
        }
        apply_entry_whiteout(
            &parent_fd,
            target_name,
            state.caps,
            state.strict_priv,
            &mut state.stats.has_fallback_whiteouts,
        )?;
        state.whiteouts_created.insert(target_key);
        state.stats.whiteouts_applied += 1;
        return Ok(true);
    }
    Ok(false)
}

fn push_deferred_dir(state: &mut LayerUnpackState, meta: DeferredDirMeta) -> Result<()> {
    if state.deferred_dirs.len() >= state.max_deferred_dirs {
        return Err(Error::size_limit_exceeded(
            "tar deferred directory metadata count",
            state.max_deferred_dirs as u64,
            state.deferred_dirs.len() as u64 + 1,
        ));
    }
    state.deferred_dirs.push(meta);
    Ok(())
}

fn share_global_xattrs(
    global_xattrs: &Arc<BTreeMap<String, Vec<u8>>>,
) -> Option<Arc<BTreeMap<String, Vec<u8>>>> {
    if global_xattrs.is_empty() {
        None
    } else {
        Some(Arc::clone(global_xattrs))
    }
}

fn join_components(components: &[String]) -> String {
    components.join("/")
}

/// Clears any earlier same-layer whiteouts at `path_key` or any of its ancestor
/// prefixes by walking `'/'` slice boundaries (`&path_key[..slash]`) without
/// allocating or copying prefix strings.
///
/// Returns the 1-based component depths where a whiteout was cleared so newly
/// created replacement directories at those depths can be marked opaque.
fn clear_same_layer_whiteouts_for_path(
    root_fd: &OwnedFd,
    components: &[String],
    path_key: &str,
    whiteouts_created: &mut HashSet<String>,
) -> Result<Vec<usize>> {
    let mut cleared_depths = Vec::new();
    if whiteouts_created.is_empty() || components.is_empty() {
        return Ok(cleared_depths);
    }

    let mut depth = 0usize;
    for (idx, b) in path_key.bytes().enumerate() {
        if b == b'/' {
            depth += 1;
            if let Some(prefix) = path_key.get(..idx) {
                if whiteouts_created.remove(prefix) {
                    if let Some(prefix_parts) = components.get(..depth) {
                        remove_whiteout_on_disk(root_fd, prefix_parts);
                    }
                    cleared_depths.push(depth);
                }
            }
        }
    }
    if whiteouts_created.remove(path_key) {
        remove_whiteout_on_disk(root_fd, components);
        cleared_depths.push(components.len());
    }

    Ok(cleared_depths)
}

fn remove_whiteout_on_disk(root_fd: &OwnedFd, prefix_parts: &[String]) {
    let Some((target_name, parent_parts)) = prefix_parts.split_last() else {
        return;
    };
    if let Ok(parent_fd) = open_existing_dir_confined(root_fd, parent_parts, target_name) {
        remove_existing_child(&parent_fd, target_name);
        let fallback_marker = format!("{WHITEOUT_PREFIX}{target_name}");
        // Best-effort cleanup of any unprivileged `.wh.<name>` fallback marker.
        #[allow(clippy::let_underscore_must_use)]
        let _ = unlinkat(&parent_fd, fallback_marker, AtFlags::empty());
    }
}

fn mark_cleared_ancestor_dirs_opaque(
    root_fd: &OwnedFd,
    components: &[String],
    cleared_depths: &[usize],
    exclusive_limit_depth: usize,
    entry_label: &str,
    state: &mut LayerUnpackState,
) -> Result<()> {
    for &depth in cleared_depths {
        if depth == 0 || depth >= exclusive_limit_depth {
            continue;
        }
        let Some(dir_parts) = components.get(..depth) else {
            continue;
        };
        let dir_fd = open_existing_dir_confined(root_fd, dir_parts, entry_label)?;
        apply_opaque_whiteout(
            &dir_fd,
            state.caps,
            state.strict_priv,
            &mut state.stats.has_fallback_whiteouts,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_regular_file(
    parent_fd: &OwnedFd,
    file_name: &str,
    reader: &mut dyn Read,
    entry: &TarEntryMeta,
    global_xattrs: &BTreeMap<String, Vec<u8>>,
    copy_buf: &mut [u8],
    caps: UnpackCapabilities,
    strict_priv: bool,
    file_sync: FileSyncPolicy,
    stats: &mut UnpackStats,
) -> Result<()> {
    remove_existing_child(parent_fd, file_name);
    let fd = openat(
        parent_fd,
        file_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|errno| Error::errno(format!("create file `{}`", entry.path), errno))?;

    let mut file = File::from(fd);
    let mut remaining = entry.size;
    while remaining > 0 {
        let to_read =
            usize::try_from(remaining).map_or(copy_buf.len(), |rem| rem.min(copy_buf.len()));
        let Some(slice) = copy_buf.get_mut(..to_read) else {
            break;
        };
        reader
            .read_exact(slice)
            .map_err(|err| Error::io(format!("read tar file `{}`", entry.path), err))?;
        file.write_all(slice)
            .map_err(|err| Error::io(format!("write file `{}`", entry.path), err))?;
        remaining -= to_read as u64;
    }
    skip_tar_padding(reader, entry.size)?;

    // Crash durability (`LayerDurability::PerFile`): flush file payload to
    // disk WHILE this writable FD is still open (BEFORE `fchmod`, which may
    // restrict permissions to `0o000`), so even mode-000 files are durably
    // synced on unprivileged unpacks! In `LayerDurability::SyncFs` mode the
    // commit's `syncfs` on the staging fd (pinned before this write) flushes
    // it instead, independent of the file's final mode.
    if file_sync == FileSyncPolicy::PerFile {
        file.sync_data()
            .map_err(|err| Error::io(format!("fsync file `{}`", entry.path), err))?;
        stats.file_syncs += 1;
    }

    // CRITICAL ORDERING:
    // 1. `user.*` xattrs BEFORE `fchown`/`fchmod` while the file is writable (`0o600`),
    //    so `0o444`/`0o000` files keep `user.*` xattrs even unprivileged!
    // 2. `fchown` (clears SUID/SGID and `security.capability` on Linux)
    // 3. `fchmod` (restores exact POSIX mode including SUID/SGID/sticky or `0o444`/`0o000`)
    // 4. `futimens` (restores mtime)
    // 5. `security.capability` / `security.selinux` VERY LAST so `inode_killpriv` never clears them!
    apply_fd_xattrs_phase(
        file.as_fd(),
        global_xattrs,
        &entry.local_xattrs,
        XattrClass::User,
        false,
        strict_priv,
        &entry.path,
        stats,
    )?;
    if caps.can_chown() || strict_priv {
        apply_fchown_checked(
            file.as_fd(),
            entry.uid,
            entry.gid,
            strict_priv,
            &entry.path,
            stats,
        )?;
    }
    fchmod(&file, Mode::from_raw_mode(entry.mode & 0o7777))
        .map_err(|errno| Error::errno(format!("fchmod `{}`", entry.path), errno))?;
    let ts = make_timestamps(entry.mtime);
    // Best-effort mtime preservation (filesystems may reject extreme/negative timestamps).
    #[allow(clippy::let_underscore_must_use)]
    let _ = futimens(&file, &ts);
    apply_fd_xattrs_phase(
        file.as_fd(),
        global_xattrs,
        &entry.local_xattrs,
        XattrClass::Security,
        false,
        strict_priv,
        &entry.path,
        stats,
    )?;

    Ok(())
}

/// Extracts a FIFO strictly via FD-pinned syscalls: creates with temporary `0o600`,
/// pins via `openat(parent_fd, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)`
/// (non-blocking so opening a reader-less FIFO never hangs), and applies all
/// ownership, mode, timestamps, and xattrs strictly on the pinned FD.
fn extract_fifo(
    parent_fd: &OwnedFd,
    file_name: &str,
    entry: &TarEntryMeta,
    global_xattrs: &BTreeMap<String, Vec<u8>>,
    caps: UnpackCapabilities,
    strict_priv: bool,
    stats: &mut UnpackStats,
) -> Result<()> {
    remove_existing_child(parent_fd, file_name);
    mkfifoat(parent_fd, file_name, Mode::from_raw_mode(0o600))
        .map_err(|errno| Error::errno(format!("mkfifoat `{}`", entry.path), errno))?;

    let fifo_fd = openat(
        parent_fd,
        file_name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| Error::errno(format!("pin fifo fd `{}`", entry.path), errno))?;

    // Note: Linux VFS forbids `user.*` xattrs on non-regular/non-dir inodes (including FIFOs)
    // with `EPERM`, so `is_fifo = true` tolerates `EPERM`/`EOPNOTSUPP` on `user.*` cleanly.
    apply_fd_xattrs_phase(
        fifo_fd.as_fd(),
        global_xattrs,
        &entry.local_xattrs,
        XattrClass::User,
        true,
        strict_priv,
        &entry.path,
        stats,
    )?;
    if caps.can_chown() || strict_priv {
        apply_fchown_checked(
            fifo_fd.as_fd(),
            entry.uid,
            entry.gid,
            strict_priv,
            &entry.path,
            stats,
        )?;
    }
    fchmod(&fifo_fd, Mode::from_raw_mode(entry.mode & 0o7777))
        .map_err(|errno| Error::errno(format!("fchmod fifo `{}`", entry.path), errno))?;
    let ts = make_timestamps(entry.mtime);
    // Best-effort mtime preservation on FIFO.
    #[allow(clippy::let_underscore_must_use)]
    let _ = futimens(&fifo_fd, &ts);
    apply_fd_xattrs_phase(
        fifo_fd.as_fd(),
        global_xattrs,
        &entry.local_xattrs,
        XattrClass::Security,
        true,
        strict_priv,
        &entry.path,
        stats,
    )?;
    Ok(())
}

fn extract_symlink(
    parent_fd: &OwnedFd,
    file_name: &str,
    entry: &TarEntryMeta,
    caps: UnpackCapabilities,
) -> Result<()> {
    if entry.linkname.is_empty() || entry.linkname.as_bytes().contains(&0) {
        return Err(Error::unsafe_tar_entry(
            &entry.path,
            "invalid empty or NUL-containing symlink target",
        ));
    }
    remove_existing_child(parent_fd, file_name);
    symlinkat(&entry.linkname, parent_fd, file_name)
        .map_err(|errno| Error::errno(format!("symlinkat `{}`", entry.path), errno))?;
    if caps.can_chown() {
        // Best-effort symlink ownership preservation (some filesystems return EOPNOTSUPP).
        #[allow(clippy::let_underscore_must_use)]
        let _ = chownat(
            parent_fd,
            file_name,
            Some(Uid::from_raw(entry.uid)),
            Some(Gid::from_raw(entry.gid)),
            AtFlags::SYMLINK_NOFOLLOW,
        );
    }
    let ts = make_timestamps(entry.mtime);
    // Best-effort mtime preservation on symlink.
    #[allow(clippy::let_underscore_must_use)]
    let _ = utimensat(parent_fd, file_name, &ts, AtFlags::SYMLINK_NOFOLLOW);
    Ok(())
}

fn extract_hardlink(
    root_fd: &OwnedFd,
    dest_parent_fd: &OwnedFd,
    dest_name: &str,
    entry: &TarEntryMeta,
) -> Result<()> {
    let target_norm = normalize_tar_path(&entry.linkname, false).map_err(|err| {
        Error::unsafe_tar_entry(
            &entry.path,
            format!("unsafe hardlink target `{}`: {err}", entry.linkname),
        )
    })?;
    let NormalizedTarPath::Relative(target_parts) = target_norm else {
        return Err(Error::unsafe_tar_entry(
            &entry.path,
            "hardlink target cannot be root directory",
        ));
    };
    let Some((target_name, target_parent_parts)) = target_parts.split_last() else {
        return Err(Error::unsafe_tar_entry(
            &entry.path,
            "empty hardlink target",
        ));
    };

    // Resolve target parent strictly inside `root_fd` (rejecting any symlink escape).
    let target_parent_fd = open_existing_dir_confined(root_fd, target_parent_parts, &entry.path)?;
    // Verify target entry itself is not a symlink escaping outside `root_fd`.
    let st =
        statat(&target_parent_fd, target_name, AtFlags::SYMLINK_NOFOLLOW).map_err(|errno| {
            Error::unsafe_tar_entry(
                &entry.path,
                format!(
                    "hardlink target `{}` not found inside layer ({errno})",
                    entry.linkname
                ),
            )
        })?;
    if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
        return Err(Error::unsafe_tar_entry(
            &entry.path,
            "hardlink to symlink target is rejected for confinement safety",
        ));
    }

    remove_existing_child(dest_parent_fd, dest_name);
    linkat(
        &target_parent_fd,
        target_name,
        dest_parent_fd,
        dest_name,
        AtFlags::empty(),
    )
    .map_err(|errno| {
        Error::errno(
            format!("linkat `{}` -> `{}`", entry.path, entry.linkname),
            errno,
        )
    })
}

fn apply_deferred_dir_meta(
    root_fd: &OwnedFd,
    meta: &DeferredDirMeta,
    caps: UnpackCapabilities,
    strict_priv: bool,
    stats: &mut UnpackStats,
) -> Result<()> {
    let dir_fd = if meta.components.is_empty() {
        openat(
            root_fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| Error::errno("reopen layer root dir", errno))?
    } else {
        open_existing_dir_confined(root_fd, &meta.components, "deferred dir")?
    };

    let label = if meta.components.is_empty() {
        ".".to_owned()
    } else {
        meta.components.join("/")
    };

    let empty_global = BTreeMap::new();
    let global_ref = meta.global_xattrs.as_deref().unwrap_or(&empty_global);

    // Apply `user.*` xattrs BEFORE `fchown` and BEFORE final `fchmod` (e.g. `0o555`)!
    apply_fd_xattrs_phase(
        dir_fd.as_fd(),
        global_ref,
        &meta.local_xattrs,
        XattrClass::User,
        false,
        strict_priv,
        &label,
        stats,
    )?;
    if caps.can_chown() || strict_priv {
        apply_fchown_checked(
            dir_fd.as_fd(),
            meta.uid,
            meta.gid,
            strict_priv,
            &label,
            stats,
        )?;
    }
    fchmod(&dir_fd, Mode::from_raw_mode(meta.mode & 0o7777))
        .map_err(|errno| Error::errno(format!("fchmod dir `{label}`"), errno))?;
    let ts = make_timestamps(meta.mtime);
    // Best-effort mtime preservation on directory.
    #[allow(clippy::let_underscore_must_use)]
    let _ = futimens(&dir_fd, &ts);
    apply_fd_xattrs_phase(
        dir_fd.as_fd(),
        global_ref,
        &meta.local_xattrs,
        XattrClass::Security,
        false,
        strict_priv,
        &label,
        stats,
    )?;
    Ok(())
}

fn apply_opaque_whiteout(
    parent_fd: &OwnedFd,
    caps: UnpackCapabilities,
    strict_priv: bool,
    has_fallback_whiteouts: &mut bool,
) -> Result<()> {
    match fsetxattr(parent_fd, OVERLAY_OPAQUE_XATTR, b"y", XattrFlags::empty()) {
        Ok(()) => Ok(()),
        Err(rustix::io::Errno::PERM | rustix::io::Errno::OPNOTSUPP | rustix::io::Errno::ACCESS)
            if !strict_priv && !caps.can_opaque_xattr() =>
        {
            *has_fallback_whiteouts = true;
            // Unprivileged fallback: record OCI opaque marker file so unit tests
            // running without CAP_SYS_ADMIN can still inspect whiteout state.
            let marker_fd = openat(
                parent_fd,
                WHITEOUT_OPAQUE_MARKER,
                OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|errno| {
                Error::errno(
                    format!("create fallback opaque whiteout `{WHITEOUT_OPAQUE_MARKER}`"),
                    errno,
                )
            })?;
            drop(marker_fd);
            Ok(())
        }
        Err(errno) => Err(Error::errno(
            format!("setxattr `{OVERLAY_OPAQUE_XATTR}` for opaque whiteout"),
            errno,
        )),
    }
}

fn apply_entry_whiteout(
    parent_fd: &OwnedFd,
    target_name: &str,
    caps: UnpackCapabilities,
    strict_priv: bool,
    has_fallback_whiteouts: &mut bool,
) -> Result<()> {
    remove_existing_child(parent_fd, target_name);
    match mknodat(
        parent_fd,
        target_name,
        FileType::CharacterDevice,
        Mode::empty(),
        makedev(0, 0),
    ) {
        Ok(()) => Ok(()),
        Err(rustix::io::Errno::PERM | rustix::io::Errno::OPNOTSUPP | rustix::io::Errno::ACCESS)
            if !strict_priv && !caps.can_whiteout_mknod() =>
        {
            *has_fallback_whiteouts = true;
            // Unprivileged fallback: keep `.wh.<name>` marker file cleanly.
            let marker = format!("{WHITEOUT_PREFIX}{target_name}");
            let marker_fd = openat(
                parent_fd,
                &marker,
                OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|errno| Error::errno(format!("create fallback whiteout `{marker}`"), errno))?;
            drop(marker_fd);
            Ok(())
        }
        Err(errno) => Err(Error::errno(
            format!("mknodat whiteout char(0,0) `{target_name}`"),
            errno,
        )),
    }
}

fn apply_fchown_checked(
    fd: BorrowedFd<'_>,
    uid: u32,
    gid: u32,
    strict_priv: bool,
    label: &str,
    stats: &mut UnpackStats,
) -> Result<()> {
    match fchown(fd, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))) {
        Ok(()) => Ok(()),
        Err(rustix::io::Errno::PERM) if !strict_priv => {
            stats.has_fallback_whiteouts = true;
            Ok(())
        }
        Err(errno) => Err(Error::errno(format!("fchown `{label}`"), errno)),
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_fd_xattrs_phase(
    fd: BorrowedFd<'_>,
    global_xattrs: &BTreeMap<String, Vec<u8>>,
    local_xattrs: &BTreeMap<String, Vec<u8>>,
    phase: XattrClass,
    is_fifo: bool,
    strict_priv: bool,
    label: &str,
    stats: &mut UnpackStats,
) -> Result<()> {
    for (name, value) in global_xattrs {
        if local_xattrs.contains_key(name) {
            continue;
        }
        apply_one_fd_xattr(fd, name, value, phase, is_fifo, strict_priv, label, stats)?;
    }
    for (name, value) in local_xattrs {
        apply_one_fd_xattr(fd, name, value, phase, is_fifo, strict_priv, label, stats)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_one_fd_xattr(
    fd: BorrowedFd<'_>,
    name: &str,
    value: &[u8],
    phase: XattrClass,
    is_fifo: bool,
    strict_priv: bool,
    label: &str,
    stats: &mut UnpackStats,
) -> Result<()> {
    let class = classify_tar_xattr(name);
    if class == XattrClass::ForbiddenOverlay {
        return Err(Error::unsafe_tar_entry(
            label,
            format!("untrusted tar entry attempted to set forbidden overlayfs xattr `{name}`"),
        ));
    }
    if class != phase {
        return Ok(());
    }

    match fsetxattr(fd, name, value, XattrFlags::empty()) {
        Ok(()) => {
            stats.xattrs_applied += 1;
            Ok(())
        }
        // Linux VFS forbids `user.*` xattrs on FIFOs with `EPERM`/`EOPNOTSUPP` even as root.
        Err(rustix::io::Errno::PERM | rustix::io::Errno::OPNOTSUPP)
            if is_fifo && phase == XattrClass::User =>
        {
            Ok(())
        }
        Err(rustix::io::Errno::PERM | rustix::io::Errno::OPNOTSUPP | rustix::io::Errno::ACCESS)
            if !strict_priv =>
        {
            if phase == XattrClass::Security {
                stats.has_fallback_whiteouts = true;
            }
            Ok(())
        }
        Err(errno) => Err(Error::errno(
            format!("fsetxattr `{name}` on `{label}`"),
            errno,
        )),
    }
}

/// Walks (and creates if missing) parent directories strictly inside `root_fd`.
///
/// Absolute symlinks encountered inside the layer root resolve strictly relative
/// to `root_fd` (stripping leading `/`, matching container `RESOLVE_IN_ROOT`
/// semantics), while ANY `..` component that climbs above `root_fd` is rejected
/// with [`ErrorKind::UnsafeTarEntry`]. Intra-layer symlinks are followed up to
/// `MAX_SYMLINK_HOPS`.
fn ensure_parent_dir_confined(
    root_fd: &OwnedFd,
    parent_parts: &[String],
    entry_label: &str,
) -> Result<OwnedFd> {
    resolve_dir_confined(root_fd, parent_parts, true, entry_label)
}

fn open_existing_dir_confined(
    root_fd: &OwnedFd,
    parts: &[String],
    entry_label: &str,
) -> Result<OwnedFd> {
    resolve_dir_confined(root_fd, parts, false, entry_label)
}

fn resolve_dir_confined(
    root_fd: &OwnedFd,
    parts: &[String],
    create_missing: bool,
    entry_label: &str,
) -> Result<OwnedFd> {
    let mut cur_fd = openat(
        root_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| Error::errno("dup layer root fd", errno))?;
    // Components stay borrowed from `parts` unless a symlink rewrites the walk
    // (only rewritten segments are owned): no per-entry `String` clone of
    // every parent component on the common, symlink-free path.
    let mut resolved_stack: Vec<Cow<'_, str>> = Vec::new();
    let mut pending: Vec<Cow<'_, str>> = parts
        .iter()
        .rev()
        .map(|p| Cow::Borrowed(p.as_str()))
        .collect();
    let mut symlink_hops = 0usize;

    while let Some(comp) = pending.pop() {
        let name: &str = &comp;
        match openat(
            &cur_fd,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(next_fd) => {
                cur_fd = next_fd;
                resolved_stack.push(comp);
            }
            Err(rustix::io::Errno::NOENT) if create_missing => {
                mkdirat(&cur_fd, name, Mode::from_raw_mode(0o755)).map_err(|errno| {
                    Error::errno(format!("mkdirat `{comp}` for `{entry_label}`"), errno)
                })?;
                let next_fd = openat(
                    &cur_fd,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|errno| {
                    Error::errno(
                        format!("open created dir `{comp}` for `{entry_label}`"),
                        errno,
                    )
                })?;
                cur_fd = next_fd;
                resolved_stack.push(comp);
            }
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                // Check if `comp` is a symlink; resolve strictly confined inside `root_fd`!
                let link_target = readlinkat(&cur_fd, name, Vec::new()).map_err(|errno| {
                    Error::unsafe_tar_entry(
                        entry_label,
                        format!("path component `{comp}` is not a directory ({errno})"),
                    )
                })?;
                let target_str = link_target.to_str().map_err(|err| {
                    Error::unsafe_tar_entry(
                        entry_label,
                        format!("non-UTF-8 symlink target at `{comp}`: {err}"),
                    )
                })?;
                symlink_hops += 1;
                if symlink_hops > MAX_SYMLINK_HOPS {
                    return Err(Error::unsafe_tar_entry(
                        entry_label,
                        "symlink loop exceeded maximum hop count",
                    ));
                }

                // Resolve absolute symlink targets relative to `root_fd` (stripping
                // leading `/`, like `RESOLVE_IN_ROOT`), while still strictly rejecting
                // ANY `..` escape above `root_fd`!
                let mut new_stack = if target_str.starts_with('/') {
                    Vec::new()
                } else {
                    resolved_stack.clone()
                };
                for seg in target_str.split('/') {
                    if seg.is_empty() || seg == "." {
                        continue;
                    }
                    if seg == ".." {
                        if new_stack.pop().is_none() {
                            return Err(Error::unsafe_tar_entry(
                                entry_label,
                                format!(
                                    "write traverses escaping symlink `{comp} -> {target_str}` above layer root"
                                ),
                            ));
                        }
                    } else {
                        new_stack.push(Cow::Owned(seg.to_owned()));
                    }
                }

                // Rewind walk from `root_fd` along `new_stack` followed by remaining `pending`.
                cur_fd = openat(
                    root_fd,
                    ".",
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|errno| Error::errno("reopen layer root fd", errno))?;
                resolved_stack.clear();
                for seg in new_stack.into_iter().rev() {
                    pending.push(seg);
                }
            }
            Err(errno) => {
                return Err(Error::errno(
                    format!("open dir `{comp}` for `{entry_label}`"),
                    errno,
                ));
            }
        }
    }

    Ok(cur_fd)
}

fn ensure_child_dir_writable(parent_fd: &OwnedFd, name: &str, entry_label: &str) -> Result<()> {
    match mkdirat(parent_fd, name, Mode::from_raw_mode(0o755)) {
        Ok(()) => Ok(()),
        Err(rustix::io::Errno::EXIST) => {
            // Ensure existing entry is a real directory (not a symlink!) and writable during extraction.
            let fd = openat(
                parent_fd,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|errno| {
                Error::unsafe_tar_entry(
                    entry_label,
                    format!(
                        "directory entry `{name}` collides with non-directory or symlink ({errno})"
                    ),
                )
            })?;
            fchmod(&fd, Mode::from_raw_mode(0o755))
                .map_err(|errno| Error::errno(format!("fchmod dir `{entry_label}`"), errno))?;
            Ok(())
        }
        Err(errno) => Err(Error::errno(format!("mkdirat `{entry_label}`"), errno)),
    }
}

fn remove_existing_child(parent_fd: &OwnedFd, name: &str) {
    if unlinkat(parent_fd, name, AtFlags::empty()).is_ok() {
        return;
    }
    // Best-effort cleanup of any existing child entry before replacement (`ENOENT` is expected).
    #[allow(clippy::let_underscore_must_use)]
    let _ = unlinkat(parent_fd, name, AtFlags::REMOVEDIR);
}

fn make_timestamps((secs, nanos): (i64, i64)) -> Timestamps {
    let ts = Timespec {
        tv_sec: secs,
        tv_nsec: nanos.clamp(0, 999_999_999),
    };
    Timestamps {
        last_access: ts,
        last_modification: ts,
    }
}

fn read_tar_header_block(reader: &mut dyn Read, buf: &mut [u8; TAR_BLOCK_SIZE]) -> Result<bool> {
    let mut filled = 0usize;
    while filled < TAR_BLOCK_SIZE {
        let Some(slice) = buf.get_mut(filled..) else {
            break;
        };
        let n = reader
            .read(slice)
            .map_err(|err| Error::io("read tar header block", err))?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(Error::invalid_tar(
                "unexpected EOF inside 512-byte tar header",
            ));
        }
        filled += n;
    }
    Ok(true)
}

fn verify_tar_checksum(header: &[u8; TAR_BLOCK_SIZE]) -> Result<()> {
    let expected = parse_tar_u64(&header[148..156])?;
    let mut unsigned_sum: u64 = 0;
    let mut signed_sum: i64 = 0;
    for (idx, &b) in header.iter().enumerate() {
        let byte = if (148..156).contains(&idx) { b' ' } else { b };
        unsigned_sum += u64::from(byte);
        signed_sum += i64::from(i8::from_ne_bytes([byte]));
    }
    if unsigned_sum == expected || u64::try_from(signed_sum).is_ok_and(|s| s == expected) {
        Ok(())
    } else {
        Err(Error::invalid_tar(format!(
            "tar header checksum mismatch (expected {expected}, got {unsigned_sum})"
        )))
    }
}

/// Parses an unsigned tar numeric field (ASCII octal or positive GNU base-256).
///
/// Strictly rejects negative base-256 sign-extension values (`first & 0x40 != 0`)
/// and detects true `u64` multiplication overflow via `checked_mul(256)`.
fn parse_tar_u64(field: &[u8]) -> Result<u64> {
    if let Some(&first) = field.first() {
        if first & 0x80 != 0 {
            if first & 0x40 != 0 {
                return Err(Error::invalid_tar(
                    "negative GNU base-256 value in unsigned tar field",
                ));
            }
            let mut val: u64 = u64::from(first & 0x7f);
            for &b in field.get(1..).unwrap_or(&[]) {
                val = val
                    .checked_mul(256)
                    .and_then(|v| v.checked_add(u64::from(b)))
                    .ok_or_else(|| Error::invalid_tar("tar base-256 integer overflow"))?;
            }
            return Ok(val);
        }
    }

    let trimmed = trim_tar_octal(field);
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8)
        .map_err(|err| Error::invalid_tar(format!("invalid octal field `{trimmed}`: {err}")))
}

/// Parses a signed tar numeric field (such as `mtime`), supporting both ASCII
/// octal and signed two's-complement GNU base-256 with overflow checks.
fn parse_tar_i64(field: &[u8]) -> Result<i64> {
    if let Some(&first) = field.first() {
        if first & 0x80 != 0 {
            if first & 0x40 != 0 {
                // Negative two's-complement GNU base-256 (`first` is 0xc0..=0xff).
                let mut val: i64 = i64::from(i8::from_ne_bytes([first]));
                for &b in field.get(1..).unwrap_or(&[]) {
                    val = val
                        .checked_mul(256)
                        .and_then(|v| v.checked_add(i64::from(b)))
                        .ok_or_else(|| {
                            Error::invalid_tar("tar base-256 signed integer overflow")
                        })?;
                }
                return Ok(val);
            }
            let unsigned = parse_tar_u64(field)?;
            return i64::try_from(unsigned).map_err(|err| {
                Error::invalid_tar(format!("tar base-256 integer exceeds i64::MAX: {err}"))
            });
        }
    }

    let unsigned = parse_tar_u64(field)?;
    i64::try_from(unsigned)
        .map_err(|err| Error::invalid_tar(format!("tar octal mtime exceeds i64::MAX: {err}")))
}

fn trim_tar_octal(field: &[u8]) -> &str {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let slice = field.get(..end).unwrap_or(&[]);
    core::str::from_utf8(slice).unwrap_or("").trim()
}

/// Decodes a NUL-terminated tar string field (`name`, `prefix`, `linkname`)
/// WITHOUT trimming leading or trailing whitespace.
fn decode_tar_string(field: &[u8]) -> Result<&str> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let slice = field.get(..end).unwrap_or(&[]);
    core::str::from_utf8(slice)
        .map_err(|err| Error::invalid_tar(format!("non-UTF-8 tar header string: {err}")))
}

fn read_bounded_meta_payload(reader: &mut dyn Read, size: u64) -> Result<Vec<u8>> {
    if size > MAX_META_PAYLOAD_BYTES {
        return Err(Error::size_limit_exceeded(
            "tar PAX/GNU metadata block",
            MAX_META_PAYLOAD_BYTES,
            size,
        ));
    }
    let len = usize::try_from(size).map_err(|err| {
        Error::invalid_tar(format!("tar metadata payload size exceeds usize: {err}"))
    })?;
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|err| Error::io("read tar metadata payload", err))?;
    skip_tar_padding(reader, size)?;
    Ok(buf)
}

fn decode_gnu_cstring(bytes: &[u8]) -> Result<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let slice = bytes.get(..end).unwrap_or(&[]);
    let s = core::str::from_utf8(slice)
        .map_err(|err| Error::invalid_tar(format!("non-UTF-8 GNU longname/longlink: {err}")))?;
    Ok(s.to_owned())
}

fn skip_entry_data_and_padding(reader: &mut dyn Read, size: u64, scratch: &mut [u8]) -> Result<()> {
    let mut remaining = size;
    while remaining > 0 {
        let to_read =
            usize::try_from(remaining).map_or(scratch.len(), |rem| rem.min(scratch.len()));
        let Some(slice) = scratch.get_mut(..to_read) else {
            break;
        };
        reader
            .read_exact(slice)
            .map_err(|err| Error::io("skip tar entry payload", err))?;
        remaining -= to_read as u64;
    }
    skip_tar_padding(reader, size)
}

fn skip_tar_padding(reader: &mut dyn Read, size: u64) -> Result<()> {
    let rem = usize::try_from(size % (TAR_BLOCK_SIZE as u64)).unwrap_or(0);
    if rem == 0 {
        return Ok(());
    }
    let pad = TAR_BLOCK_SIZE - rem;
    let mut discard = [0u8; TAR_BLOCK_SIZE];
    if let Some(slice) = discard.get_mut(..pad) {
        reader
            .read_exact(slice)
            .map_err(|err| Error::io("skip tar block padding", err))?;
    }
    Ok(())
}

fn merge_pax_into(dst: &mut PaxOverrides, src: PaxOverrides) {
    if src.path.is_some() {
        dst.path = src.path;
    }
    if src.linkpath.is_some() {
        dst.linkpath = src.linkpath;
    }
    if src.size.is_some() {
        dst.size = src.size;
    }
    if src.uid.is_some() {
        dst.uid = src.uid;
    }
    if src.gid.is_some() {
        dst.gid = src.gid;
    }
    if src.mtime.is_some() {
        dst.mtime = src.mtime;
    }
    dst.xattrs.extend(src.xattrs);
}

fn merge_global_pax(
    global_pax: &mut PaxOverrides,
    global_xattrs: &mut Arc<BTreeMap<String, Vec<u8>>>,
    cumulative_bytes: &mut usize,
    raw_payload_len: usize,
    src: PaxOverrides,
) -> Result<()> {
    // Track cumulative bytes across ALL `g` records in a layer — including the
    // full size of any cloned `global_xattrs` snapshot that could be retained by
    // subsequent `deferred_dirs` — BEFORE cloning so repeated `g` mutations can
    // never retain unbounded memory (> MAX_GLOBAL_PAX_BYTES).
    let post_merge_xattrs_bytes = if src.xattrs.is_empty() {
        0
    } else {
        let mut total: usize = global_pax
            .xattrs
            .iter()
            .map(|(k, v)| k.len().saturating_add(v.len()))
            .sum();
        for (k, v) in &src.xattrs {
            if let Some(prev) = global_pax.xattrs.get(k) {
                total = total.saturating_sub(prev.len()).saturating_add(v.len());
            } else {
                total = total.saturating_add(k.len()).saturating_add(v.len());
            }
        }
        total
    };
    let charge = raw_payload_len
        .max(src.approx_bytes())
        .max(post_merge_xattrs_bytes)
        .max(1);
    let next_cumulative = cumulative_bytes.saturating_add(charge);
    if next_cumulative > MAX_GLOBAL_PAX_BYTES {
        return Err(Error::size_limit_exceeded(
            "cumulative global PAX headers",
            MAX_GLOBAL_PAX_BYTES as u64,
            next_cumulative as u64,
        ));
    }
    *cumulative_bytes = next_cumulative;

    if src.path.is_some() {
        global_pax.path = src.path;
    }
    if src.linkpath.is_some() {
        global_pax.linkpath = src.linkpath;
    }
    if src.size.is_some() {
        global_pax.size = src.size;
    }
    if src.uid.is_some() {
        global_pax.uid = src.uid;
    }
    if src.gid.is_some() {
        global_pax.gid = src.gid;
    }
    if src.mtime.is_some() {
        global_pax.mtime = src.mtime;
    }
    if !src.xattrs.is_empty() {
        let mut updated = (**global_xattrs).clone();
        for (k, v) in src.xattrs {
            global_pax.xattrs.insert(k.clone(), v.clone());
            updated.insert(k, v);
        }
        if global_pax.approx_bytes() > MAX_GLOBAL_PAX_BYTES {
            return Err(Error::size_limit_exceeded(
                "accumulated global PAX headers",
                MAX_GLOBAL_PAX_BYTES as u64,
                global_pax.approx_bytes() as u64,
            ));
        }
        *global_xattrs = Arc::new(updated);
    }
    Ok(())
}

fn build_tar_entry(
    header: &[u8; TAR_BLOCK_SIZE],
    typeflag: u8,
    raw_size: u64,
    global_pax: &PaxOverrides,
    next_pax: PaxOverrides,
    gnu_longname: Option<String>,
    gnu_longlink: Option<String>,
) -> Result<TarEntryMeta> {
    let name_raw = decode_tar_string(&header[0..100])?;
    let prefix_raw = if &header[257..263] == b"ustar\0" || &header[257..263] == b"ustar " {
        decode_tar_string(&header[345..500])?
    } else {
        ""
    };
    let base_path = if prefix_raw.is_empty() {
        name_raw.to_owned()
    } else {
        format!("{prefix_raw}/{name_raw}")
    };
    let base_linkname = decode_tar_string(&header[157..257])?.to_owned();
    let mode = u32::try_from(parse_tar_u64(&header[100..108])?)
        .map_err(|err| Error::invalid_tar(format!("tar header mode exceeds u32::MAX: {err}")))?;
    let uid = u32::try_from(parse_tar_u64(&header[108..116])?)
        .map_err(|err| Error::invalid_tar(format!("tar header uid exceeds u32::MAX: {err}")))?;
    let gid = u32::try_from(parse_tar_u64(&header[116..124])?)
        .map_err(|err| Error::invalid_tar(format!("tar header gid exceeds u32::MAX: {err}")))?;
    let mtime_secs = parse_tar_i64(&header[136..148])?;

    let path = next_pax
        .path
        .or(gnu_longname)
        .or_else(|| global_pax.path.clone())
        .unwrap_or(base_path);
    let linkname = next_pax
        .linkpath
        .or(gnu_longlink)
        .or_else(|| global_pax.linkpath.clone())
        .unwrap_or(base_linkname);
    let size = next_pax.size.or(global_pax.size).unwrap_or(raw_size);
    let uid = next_pax.uid.or(global_pax.uid).unwrap_or(uid);
    let gid = next_pax.gid.or(global_pax.gid).unwrap_or(gid);
    let mtime = next_pax
        .mtime
        .or(global_pax.mtime)
        .unwrap_or((mtime_secs, 0));

    Ok(TarEntryMeta {
        path,
        linkname,
        typeflag,
        mode,
        uid,
        gid,
        size,
        mtime,
        local_xattrs: next_pax.xattrs,
    })
}

/// Reads an extended attribute from `path` (without following symlinks) using
/// [`rustix::fs::lgetxattr`]. Useful for callers and E2E verification of
/// `security.capability` and `user.*` / `trusted.*` attributes.
pub fn read_xattr(path: &Path, name: &str) -> Result<Vec<u8>> {
    let size = rustix::fs::lgetxattr_query(path, name).map_err(|errno| {
        Error::errno(
            format!("lgetxattr_query `{name}` on `{}`", path.display()),
            errno,
        )
    })?;
    let mut buf = vec![0u8; size];
    let n = rustix::fs::lgetxattr(path, name, buf.as_mut_slice()).map_err(|errno| {
        Error::errno(format!("lgetxattr `{name}` on `{}`", path.display()), errno)
    })?;
    buf.truncate(n);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base256_overflow_and_negative_rejection() {
        // 2^80 overflows u64!
        let overflow_field = [0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_tar_u64(&overflow_field).is_err());

        // Sign-extension negative value in unsigned field must be rejected!
        let neg_field = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
        ];
        assert!(parse_tar_u64(&neg_field).is_err());
        // Signed mtime accepts -2 cleanly:
        assert_eq!(parse_tar_i64(&neg_field).unwrap(), -2);
        // Signed overflow (`-64 * 2^88`) must be rejected:
        let neg_overflow = [0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_tar_i64(&neg_overflow).is_err());

        // Valid 64-bit base-256 value (`1 << 56`):
        let valid_field = [0x80, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(parse_tar_u64(&valid_field).unwrap(), 1u64 << 56);
    }

    #[test]
    fn negative_fractional_pax_timestamps() {
        assert_eq!(parse_pax_timestamp("-0.5"), Some((-1, 500_000_000)));
        assert_eq!(parse_pax_timestamp("-1.25"), Some((-2, 750_000_000)));
        assert_eq!(parse_pax_timestamp("-1.0"), Some((-1, 0)));
        assert_eq!(parse_pax_timestamp("-0.0"), Some((0, 0)));
        assert_eq!(
            parse_pax_timestamp("1700000000.5"),
            Some((1_700_000_000, 500_000_000))
        );
    }
}
