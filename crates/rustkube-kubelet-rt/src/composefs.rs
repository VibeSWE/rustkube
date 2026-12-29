//! ComposeFS/EROFS read-only image mounts with a content-addressed object store
//! and a writable overlayfs upper/work layer on top.
//!
//! Layout under `<state_dir>`:
//! * `<state_dir>/objects/<aa>/<sha256>`: immutable `0444` content-addressed
//!   regular-file blobs deduplicated across images and containers.
//! * `<state_dir>/images/<erofs_sha256>.erofs`: immutable `0444` EROFS v1
//!   metadata image encoding the flattened directory hierarchy, permissions,
//!   ownership, symlinks, device nodes, preserved xattrs, and
//!   `trusted.overlay.metacopy` + `trusted.overlay.redirect` pointing into
//!   `<state_dir>/objects`.
//! * `<state_dir>/containers/<id>/erofs`: file-backed read-only EROFS mount
//!   (`fsopen("erofs")` + `fsconfig("source", img)` + `ro`, Linux 6.12+
//!   `CONFIG_EROFS_FS_BACKED_BY_FILE`, zero `/dev/loopN` devices and zero
//!   external binaries).
//! * `<state_dir>/containers/<id>/{upper,work,merged}`: writable `nodev`
//!   overlayfs mounted via the new mount API (`fsopen("overlay")` with
//!   `lowerdir+=erofs`, `datadir+=objects`, `upperdir`, `workdir`,
//!   `metacopy=on`, `redirect_dir=on`).
//! * `<state_dir>/containers/<id>/rootfs-backend`: records the active backend
//!   (`composefs-erofs` or `overlay`) for diagnostics and clean teardown.
//!
//! Selection policy ([`RootfsBackend`], overridable via `RK_ROOTFS_BACKEND`):
//! * [`RootfsBackend::Auto`] (default): attempts ComposeFS/EROFS first; if the
//!   kernel or backing filesystem reports feature unavailability (`ENODEV`,
//!   `ENOSYS`, `EOPNOTSUPP`, `ENOTBLK`, `EINVAL`), rolls back any partial
//!   mount and falls back to standard multi-layer overlayfs.
//! * [`RootfsBackend::ComposeFs`]: requires ComposeFS/EROFS and fails closed
//!   if the kernel or backing filesystem cannot mount it.
//! * [`RootfsBackend::Overlay`]: uses standard multi-layer overlayfs directly.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::CString;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use rustix::fs::{FlockOperation, Mode, OFlags, StatVfsMountFlags};
use rustix::mount::{
    FsMountFlags, FsOpenFlags, MountAttrFlags, MoveMountFlags, OpenTreeFlags, UnmountFlags,
};

/// Environment variable selecting the container rootfs backend.
pub const ROOTFS_BACKEND_ENV: &str = "RK_ROOTFS_BACKEND";
/// File inside `<state_dir>/containers/<id>/` recording which backend mounted
/// the container rootfs (`composefs-erofs` or `overlay`).
pub const ROOTFS_BACKEND_MARKER: &str = "rootfs-backend";
/// File inside `<state_dir>/containers/<id>/` recording the SHA-256 hex of the
/// ComposeFS EROFS image pinned by this container.
pub const COMPOSEFS_IMAGE_MARKER: &str = "composefs-image";
/// Backend label written when ComposeFS/EROFS is active.
pub const BACKEND_LABEL_COMPOSEFS: &str = "composefs-erofs";
/// Backend label written when standard overlayfs is active.
pub const BACKEND_LABEL_OVERLAY: &str = "overlay";

/// Linux `EROFS_SUPER_MAGIC_V1` (`<linux/magic.h>`).
pub const EROFS_SUPER_MAGIC_V1: u32 = 0xE0F5_E1E2;
/// Linux `OVERLAYFS_SUPER_MAGIC` (`<linux/magic.h>`).
pub const OVERLAYFS_SUPER_MAGIC: u32 = 0x794C_7630;

const EROFS_BLKSZBITS: u8 = 12;
const EROFS_BLOCK_SIZE: usize = 1 << EROFS_BLKSZBITS; // 4096
const EROFS_SUPER_OFFSET: usize = 1024;
const EROFS_SUPER_SIZE: usize = 128;
const EROFS_INODE_EXT_SIZE: usize = 64;
const EROFS_INODE_SLOT_SIZE: usize = 32;
const EROFS_XATTR_IBODY_HEADER_SIZE: usize = 12;
const EROFS_DIRENT_SIZE: usize = 12;

const EROFS_FEATURE_INCOMPAT_ZERO_PADDING: u32 = 0x0000_0001;
const EROFS_FEATURE_INCOMPAT_CHUNKED_FILE: u32 = 0x0000_0004;

const EROFS_INODE_LAYOUT_EXTENDED: u16 = 1;
const EROFS_INODE_FLAT_PLAIN: u16 = 0;
const EROFS_INODE_CHUNK_BASED: u16 = 4;
const EROFS_NULL_ADDR: u32 = 0xFFFF_FFFF;

const EROFS_FT_REG_FILE: u8 = 1;
const EROFS_FT_DIR: u8 = 2;
const EROFS_FT_CHRDEV: u8 = 3;
const EROFS_FT_BLKDEV: u8 = 4;
const EROFS_FT_FIFO: u8 = 5;
const EROFS_FT_SOCK: u8 = 6;
const EROFS_FT_SYMLINK: u8 = 7;

const EROFS_XATTR_INDEX_USER: u8 = 1;
const EROFS_XATTR_INDEX_POSIX_ACL_ACCESS: u8 = 2;
const EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT: u8 = 3;
const EROFS_XATTR_INDEX_TRUSTED: u8 = 4;
const EROFS_XATTR_INDEX_LUSTRE: u8 = 5;
const EROFS_XATTR_INDEX_SECURITY: u8 = 6;

const S_IFMT: u32 = 0o170_000;
const S_IFIFO: u32 = 0o010_000;
const S_IFCHR: u32 = 0o020_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFBLK: u32 = 0o060_000;
const S_IFREG: u32 = 0o100_000;
const S_IFLNK: u32 = 0o120_000;
const S_IFSOCK: u32 = 0o140_000;

const _: () = assert!(EROFS_BLOCK_SIZE == 4096);
const _: () = assert!(EROFS_INODE_EXT_SIZE == 64);
const _: () = assert!(EROFS_SUPER_SIZE == 128);
const _: () = assert!(EROFS_DIRENT_SIZE == 12);

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Container rootfs mount backend selection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RootfsBackend {
    /// Prefer ComposeFS/EROFS; fall back to standard overlayfs only when the
    /// kernel or backing filesystem reports feature unavailability.
    #[default]
    Auto,
    /// Require ComposeFS/EROFS (fail closed if unavailable).
    ComposeFs,
    /// Use standard multi-layer overlayfs directly.
    Overlay,
}

impl RootfsBackend {
    /// Parses a backend selector string (`auto`, `composefs`, `overlay`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Some(Self::Auto),
            "composefs" | "composefs-erofs" | "erofs" => Some(Self::ComposeFs),
            "overlay" | "overlayfs" => Some(Self::Overlay),
            _ => None,
        }
    }

    /// Reads [`ROOTFS_BACKEND_ENV`], defaulting to [`Self::Auto`] when unset
    /// or empty.
    #[must_use]
    pub fn from_env() -> Self {
        std::env::var(ROOTFS_BACKEND_ENV)
            .ok()
            .and_then(|v| Self::parse(&v))
            .unwrap_or(Self::Auto)
    }
}

/// Outcome of attempting to mount ComposeFS/EROFS for a container.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ComposeFsOutcome {
    /// Mounted `<container_dir>/erofs` (read-only EROFS) and
    /// `<container_dir>/merged` (writable overlayfs with `datadir+` objects).
    Mounted {
        /// Path to the mounted EROFS metadata image in `<state_dir>/images`.
        image_path: PathBuf,
    },
    /// Kernel or backing filesystem does not support ComposeFS/EROFS; safe to
    /// fall back to overlayfs in [`RootfsBackend::Auto`] mode.
    Unavailable(String),
}

// ============================================================================
// Pure-Rust FIPS 180-4 SHA-256 (zero external crypto dependencies)
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    const fn new() -> Self {
        Self {
            state: SHA256_IV,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (dst, chunk) in w.iter_mut().take(16).zip(block.chunks_exact(4)) {
            if let Ok(arr) = <[u8; 4]>::try_from(chunk) {
                *dst = u32::from_be_bytes(arr);
            }
        }
        for i in 16..64 {
            let Some(&w15) = w.get(i - 15) else { break };
            let Some(&w2) = w.get(i - 2) else { break };
            let Some(&w16) = w.get(i - 16) else { break };
            let Some(&w7) = w.get(i - 7) else { break };
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            if let Some(dst) = w.get_mut(i) {
                *dst = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (&k, &wi) in SHA256_K.iter().zip(&w) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(self.buf_len..self.buf_len + take),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
            }
            self.buf_len += take;
            data = data.get(take..).unwrap_or_default();
            if self.buf_len == 64 {
                let blk = self.buf;
                Self::compress(&mut self.state, &blk);
                self.buf_len = 0;
            }
        }
        let chunks = data.chunks_exact(64);
        let rem = chunks.remainder();
        for chunk in chunks {
            if let Ok(arr) = <&[u8; 64]>::try_from(chunk) {
                Self::compress(&mut self.state, arr);
            }
        }
        if !rem.is_empty() {
            if let Some(dst) = self.buf.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }
            self.buf_len = rem.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bits = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        if self.buf_len > 56 {
            if let Some(z) = self.buf.get_mut(self.buf_len..) {
                z.fill(0);
            }
            let blk = self.buf;
            Self::compress(&mut self.state, &blk);
            self.buf_len = 0;
        }
        if let Some(z) = self.buf.get_mut(self.buf_len..56) {
            z.fill(0);
        }
        if let Some(dst) = self.buf.get_mut(56..64) {
            dst.copy_from_slice(&bits.to_be_bytes());
        }
        let blk = self.buf;
        Self::compress(&mut self.state, &blk);
        let mut out = [0u8; 32];
        for (dst, &word) in out.chunks_exact_mut(4).zip(&self.state) {
            dst.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

fn hex_encode(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in digest {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}

// ============================================================================
// Content-addressed object store (<state_dir>/objects/<aa>/<sha256>)
// ============================================================================

/// Streams `src` into `<objects_dir>/<aa>/<sha256>` (mode `0444`), returning
/// `(sha256_hex, size)`. Concurrent writers race safely via unique temp files
/// and atomic rename/dedup.
fn store_object(objects_dir: &Path, src: &Path) -> io::Result<(String, u64)> {
    let mut f = std::fs::File::open(src)?;
    let tmp_dir = objects_dir.join(".tmp");
    std::fs::create_dir_all(&tmp_dir)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = tmp_dir.join(format!("obj-{}-{seq}", std::process::id()));

    let write_res = (|| -> io::Result<(String, u64)> {
        let mut out = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 16 * 1024];
        let mut total = 0u64;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let slice = buf.get(..n).unwrap_or_default();
            hasher.update(slice);
            out.write_all(slice)?;
            total = total.saturating_add(n as u64);
        }
        out.set_permissions(std::fs::Permissions::from_mode(0o444))?;
        drop(out);
        let hex = hex_encode(&hasher.finalize());
        let prefix = hex.get(..2).unwrap_or("00");
        let bucket = objects_dir.join(prefix);
        std::fs::create_dir_all(&bucket)?;
        let final_path = bucket.join(&hex);
        if final_path.exists() {
            std::fs::remove_file(&tmp_path).ok();
        } else if let Err(e) = std::fs::rename(&tmp_path, &final_path) {
            if !final_path.exists() {
                return Err(e);
            }
            std::fs::remove_file(&tmp_path).ok();
        }
        Ok((hex, total))
    })();

    if write_res.is_err() {
        std::fs::remove_file(&tmp_path).ok();
    }
    write_res
}

/// Atomically writes an EROFS image to `<images_dir>/<sha256>.erofs` (mode
/// `0444`), deduplicated by content hash.
fn store_erofs_image(images_dir: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    std::fs::create_dir_all(images_dir)?;
    let hex = hex_encode(&sha256_bytes(bytes));
    let final_path = images_dir.join(format!("{hex}.erofs"));
    if final_path.exists() {
        return Ok(final_path);
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = images_dir.join(format!(".tmp-{}-{seq}.erofs", std::process::id()));
    let write_res = (|| -> io::Result<()> {
        let mut out = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        out.write_all(bytes)?;
        out.set_permissions(std::fs::Permissions::from_mode(0o444))?;
        drop(out);
        if final_path.exists() {
            std::fs::remove_file(&tmp_path).ok();
        } else if let Err(e) = std::fs::rename(&tmp_path, &final_path) {
            if !final_path.exists() {
                return Err(e);
            }
            std::fs::remove_file(&tmp_path).ok();
        }
        Ok(())
    })();
    if let Err(e) = write_res {
        std::fs::remove_file(&tmp_path).ok();
        return Err(e);
    }
    Ok(final_path)
}

// ============================================================================
// Flattened VFS tree + xattr extraction + EROFS v1 metadata writer
// ============================================================================

#[derive(Clone, Debug)]
struct XattrEntry {
    prefix_idx: u8,
    suffix: Vec<u8>,
    value: Vec<u8>,
}

#[derive(Clone, Debug)]
enum NodePayload {
    Dir(BTreeMap<Vec<u8>, usize>),
    EmptyReg,
    ExternalReg { size: u64 },
    Symlink(Vec<u8>),
    Device(u32),
    Special,
}

#[derive(Clone, Debug)]
struct FsNode {
    mode: u16,
    uid: u32,
    gid: u32,
    mtime: u64,
    mtime_nsec: u32,
    nlink: u32,
    xattrs: Vec<XattrEntry>,
    payload: NodePayload,
}

impl FsNode {
    fn erofs_file_type(&self) -> u8 {
        match u32::from(self.mode) & S_IFMT {
            S_IFDIR => EROFS_FT_DIR,
            S_IFCHR => EROFS_FT_CHRDEV,
            S_IFBLK => EROFS_FT_BLKDEV,
            S_IFIFO => EROFS_FT_FIFO,
            S_IFSOCK => EROFS_FT_SOCK,
            S_IFLNK => EROFS_FT_SYMLINK,
            _ => EROFS_FT_REG_FILE,
        }
    }
}

fn split_xattr_name(name: &[u8]) -> Option<(u8, &[u8])> {
    if let Some(s) = name.strip_prefix(b"user.") {
        Some((EROFS_XATTR_INDEX_USER, s))
    } else if let Some(s) = name.strip_prefix(b"system.posix_acl_access") {
        if s.is_empty() {
            Some((EROFS_XATTR_INDEX_POSIX_ACL_ACCESS, s))
        } else {
            None
        }
    } else if let Some(s) = name.strip_prefix(b"system.posix_acl_default") {
        if s.is_empty() {
            Some((EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT, s))
        } else {
            None
        }
    } else if let Some(s) = name.strip_prefix(b"trusted.") {
        Some((EROFS_XATTR_INDEX_TRUSTED, s))
    } else if let Some(s) = name.strip_prefix(b"lustre.") {
        Some((EROFS_XATTR_INDEX_LUSTRE, s))
    } else if let Some(s) = name.strip_prefix(b"security.") {
        Some((EROFS_XATTR_INDEX_SECURITY, s))
    } else {
        None
    }
}

/// Reads extended attributes on `path` without following symlinks, filtering
/// out `trusted.overlay.*` (returned separately as `is_opaque` for dirs).
fn read_xattrs(path: &Path) -> io::Result<(Vec<XattrEntry>, bool)> {
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return Ok((Vec::new(), false));
    };
    let mut list_buf = vec![0u8; 1024];
    let list_len = loop {
        match rustix::fs::llistxattr(&cpath, &mut list_buf) {
            Ok(n) => break n,
            Err(rustix::io::Errno::RANGE) if list_buf.len() < 64 * 1024 => {
                list_buf.resize(list_buf.len() * 2, 0);
            }
            Err(
                rustix::io::Errno::OPNOTSUPP
                | rustix::io::Errno::ACCESS
                | rustix::io::Errno::PERM
                | rustix::io::Errno::NOENT,
            ) => return Ok((Vec::new(), false)),
            Err(e) => return Err(e.into()),
        }
    };
    let mut entries = Vec::new();
    let mut opaque = false;
    let names = list_buf.get(..list_len).unwrap_or_default();
    for raw_name in names.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let Ok(cname) = CString::new(raw_name) else {
            continue;
        };
        let mut val_buf = vec![0u8; 256];
        let val_len = loop {
            match rustix::fs::lgetxattr(&cpath, &cname, &mut val_buf) {
                Ok(n) => break n,
                Err(rustix::io::Errno::RANGE) if val_buf.len() < 64 * 1024 => {
                    val_buf.resize(val_buf.len() * 2, 0);
                }
                Err(_) => break usize::MAX,
            }
        };
        if val_len == usize::MAX {
            continue;
        }
        val_buf.truncate(val_len);
        if raw_name == b"trusted.overlay.opaque" && val_buf == b"y" {
            opaque = true;
            continue;
        }
        if raw_name.starts_with(b"trusted.overlay.") {
            continue;
        }
        if let Some((prefix_idx, suffix)) = split_xattr_name(raw_name) {
            if u8::try_from(suffix.len()).is_ok() && u16::try_from(val_buf.len()).is_ok() {
                entries.push(XattrEntry {
                    prefix_idx,
                    suffix: suffix.to_vec(),
                    value: val_buf,
                });
            }
        }
    }
    Ok((entries, opaque))
}

/// Linux `new_encode_dev(dev_t)` used in `erofs_inode_extended.i_u.rdev`.
fn encode_erofs_rdev(rdev: u64) -> u32 {
    let major = ((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff);
    let minor = (rdev & 0xff) | ((rdev >> 12) & !0xff);
    let encoded = (minor & 0xff) | ((major & 0xfff) << 8) | ((minor & !0xff) << 12);
    u32::try_from(encoded & 0xFFFF_FFFF).unwrap_or(0)
}

/// Flattens `layers` (ordered **topmost first**, matching [`rk_kubelet::runtime::ImageRef::layers`])
/// into an in-memory node table while deduplicating regular files into `objects_dir`.
fn flatten_layers(layers: &[PathBuf], objects_dir: &Path) -> io::Result<Vec<FsNode>> {
    let mut nodes = vec![FsNode {
        mode: u16::try_from(S_IFDIR | 0o755).unwrap_or(0),
        uid: 0,
        gid: 0,
        mtime: 0,
        mtime_nsec: 0,
        nlink: 2,
        xattrs: Vec::new(),
        payload: NodePayload::Dir(BTreeMap::new()),
    }];

    // Iterate base -> top so upper layers override lower layers and whiteouts
    // remove lower-layer entries.
    for layer_root in layers.iter().rev() {
        let meta = std::fs::symlink_metadata(layer_root)?;
        if !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("layer {} is not a directory", layer_root.display()),
            ));
        }
        if let Some(root) = nodes.get_mut(0) {
            root.mode = u16::try_from(meta.mode() & 0xFFFF).unwrap_or(root.mode);
            root.uid = meta.uid();
            root.gid = meta.gid();
            root.mtime = u64::try_from(meta.mtime()).unwrap_or(0);
            root.mtime_nsec = u32::try_from(meta.mtime_nsec()).unwrap_or(0);
        }
        let mut hardlinks: BTreeMap<(u64, u64), usize> = BTreeMap::new();
        apply_dir_layer(&mut nodes, 0, layer_root, objects_dir, &mut hardlinks, 0)?;
    }

    recompute_nlinks(&mut nodes);
    Ok(nodes)
}

const MAX_LAYER_DEPTH: usize = 64;

fn remove_dir_child(nodes: &mut [FsNode], dir_idx: usize, name: &[u8]) {
    if let Some(NodePayload::Dir(children)) = nodes.get_mut(dir_idx).map(|n| &mut n.payload) {
        children.remove(name);
    }
}

fn insert_dir_child(nodes: &mut [FsNode], dir_idx: usize, name: Vec<u8>, child_idx: usize) {
    if let Some(NodePayload::Dir(children)) = nodes.get_mut(dir_idx).map(|n| &mut n.payload) {
        children.insert(name, child_idx);
    }
}

fn apply_non_dir_entry(
    nodes: &mut Vec<FsNode>,
    dir_idx: usize,
    name: Vec<u8>,
    path: &Path,
    meta: &std::fs::Metadata,
    objects_dir: &Path,
    hardlinks: &mut BTreeMap<(u64, u64), usize>,
) -> io::Result<()> {
    let ftype = meta.mode() & S_IFMT;
    if ftype == S_IFREG && meta.nlink() > 1 {
        if let Some(&shared_idx) = hardlinks.get(&(meta.dev(), meta.ino())) {
            insert_dir_child(nodes, dir_idx, name, shared_idx);
            return Ok(());
        }
    }
    let (mut xattrs, _) = read_xattrs(path)?;
    let payload = match ftype {
        S_IFREG if meta.len() == 0 => NodePayload::EmptyReg,
        S_IFREG => {
            let (hex, size) = store_object(objects_dir, path)?;
            let prefix = hex.get(..2).unwrap_or("00");
            let redirect = format!("/{prefix}/{hex}");
            xattrs.push(XattrEntry {
                prefix_idx: EROFS_XATTR_INDEX_TRUSTED,
                suffix: b"overlay.metacopy".to_vec(),
                value: Vec::new(),
            });
            xattrs.push(XattrEntry {
                prefix_idx: EROFS_XATTR_INDEX_TRUSTED,
                suffix: b"overlay.redirect".to_vec(),
                value: redirect.into_bytes(),
            });
            NodePayload::ExternalReg { size }
        }
        S_IFLNK => {
            let target = std::fs::read_link(path)?;
            NodePayload::Symlink(target.as_os_str().as_bytes().to_vec())
        }
        S_IFCHR | S_IFBLK => NodePayload::Device(encode_erofs_rdev(meta.rdev())),
        S_IFIFO | S_IFSOCK => NodePayload::Special,
        _ => return Ok(()),
    };
    let idx = nodes.len();
    nodes.push(FsNode {
        mode: u16::try_from(meta.mode() & 0xFFFF).unwrap_or(0),
        uid: meta.uid(),
        gid: meta.gid(),
        mtime: u64::try_from(meta.mtime()).unwrap_or(0),
        mtime_nsec: u32::try_from(meta.mtime_nsec()).unwrap_or(0),
        nlink: 1,
        xattrs,
        payload,
    });
    if ftype == S_IFREG && meta.nlink() > 1 {
        hardlinks.insert((meta.dev(), meta.ino()), idx);
    }
    insert_dir_child(nodes, dir_idx, name, idx);
    Ok(())
}

fn ensure_subdir_node(
    nodes: &mut Vec<FsNode>,
    dir_idx: usize,
    name: Vec<u8>,
    meta: &std::fs::Metadata,
) -> usize {
    let existing = nodes.get(dir_idx).and_then(|n| match &n.payload {
        NodePayload::Dir(children) => children.get(&name).copied(),
        _ => None,
    });
    if let Some(idx) = existing {
        if matches!(
            nodes.get(idx).map(|n| &n.payload),
            Some(NodePayload::Dir(_))
        ) {
            if let Some(child) = nodes.get_mut(idx) {
                child.mode = u16::try_from(meta.mode() & 0xFFFF).unwrap_or(child.mode);
                child.uid = meta.uid();
                child.gid = meta.gid();
                child.mtime = u64::try_from(meta.mtime()).unwrap_or(0);
                child.mtime_nsec = u32::try_from(meta.mtime_nsec()).unwrap_or(0);
            }
            return idx;
        }
    }
    let idx = nodes.len();
    nodes.push(FsNode {
        mode: u16::try_from(meta.mode() & 0xFFFF).unwrap_or(0),
        uid: meta.uid(),
        gid: meta.gid(),
        mtime: u64::try_from(meta.mtime()).unwrap_or(0),
        mtime_nsec: u32::try_from(meta.mtime_nsec()).unwrap_or(0),
        nlink: 2,
        xattrs: Vec::new(),
        payload: NodePayload::Dir(BTreeMap::new()),
    });
    insert_dir_child(nodes, dir_idx, name, idx);
    idx
}

fn apply_dir_layer(
    nodes: &mut Vec<FsNode>,
    dir_idx: usize,
    host_dir: &Path,
    objects_dir: &Path,
    hardlinks: &mut BTreeMap<(u64, u64), usize>,
    depth: usize,
) -> io::Result<()> {
    if depth > MAX_LAYER_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "layer directory nesting exceeds limit",
        ));
    }
    let (dir_xattrs, mut opaque) = read_xattrs(host_dir)?;
    let mut raw_entries: Vec<(Vec<u8>, PathBuf)> = Vec::new();
    for ent in std::fs::read_dir(host_dir)? {
        let ent = ent?;
        let name = ent.file_name().as_bytes().to_vec();
        if name == b".wh..wh..opq" {
            opaque = true;
            continue;
        }
        raw_entries.push((name, ent.path()));
    }
    raw_entries.sort_by(|a, b| a.0.cmp(&b.0));

    if let Some(node) = nodes.get_mut(dir_idx) {
        if opaque {
            if let NodePayload::Dir(children) = &mut node.payload {
                children.clear();
            }
        }
        if !dir_xattrs.is_empty() {
            node.xattrs = dir_xattrs;
        }
    }

    for (name, path) in raw_entries {
        if let Some(target) = name.strip_prefix(b".wh.") {
            if !target.is_empty() {
                remove_dir_child(nodes, dir_idx, target);
            }
            continue;
        }
        let meta = std::fs::symlink_metadata(&path)?;
        let ftype = meta.mode() & S_IFMT;
        if ftype == S_IFCHR && meta.rdev() == 0 {
            remove_dir_child(nodes, dir_idx, &name);
            continue;
        }
        if ftype == S_IFDIR {
            let child_idx = ensure_subdir_node(nodes, dir_idx, name, &meta);
            apply_dir_layer(nodes, child_idx, &path, objects_dir, hardlinks, depth + 1)?;
        } else {
            apply_non_dir_entry(nodes, dir_idx, name, &path, &meta, objects_dir, hardlinks)?;
        }
    }
    Ok(())
}

/// Recomputes accurate `nlink` counts over reachable nodes from root (`0`).
fn recompute_nlinks(nodes: &mut [FsNode]) {
    let mut counts = vec![0u32; nodes.len()];
    let mut stack = vec![0usize];
    let mut visited_dirs = vec![false; nodes.len()];
    if let Some(c0) = counts.get_mut(0) {
        *c0 = 2; // root "." and ".."
    }
    while let Some(dir_idx) = stack.pop() {
        if visited_dirs.get(dir_idx).copied().unwrap_or(true) {
            continue;
        }
        if let Some(v) = visited_dirs.get_mut(dir_idx) {
            *v = true;
        }
        let children: Vec<usize> = match nodes.get(dir_idx).map(|n| &n.payload) {
            Some(NodePayload::Dir(map)) => map.values().copied().collect(),
            _ => Vec::new(),
        };
        for child_idx in children {
            let is_dir = matches!(
                nodes.get(child_idx).map(|n| &n.payload),
                Some(NodePayload::Dir(_))
            );
            if is_dir {
                if let Some(pc) = counts.get_mut(dir_idx) {
                    *pc = pc.saturating_add(1);
                }
                if let Some(cc) = counts.get_mut(child_idx) {
                    *cc = (*cc).max(2);
                }
                stack.push(child_idx);
            } else if let Some(cc) = counts.get_mut(child_idx) {
                *cc = cc.saturating_add(1);
            }
        }
    }
    for (node, count) in nodes.iter_mut().zip(counts) {
        node.nlink = count.max(1);
    }
}

fn align_up(v: usize, align: usize) -> usize {
    let rem = v % align;
    if rem == 0 { v } else { v + (align - rem) }
}

/// Encodes inline xattrs (`erofs_xattr_ibody_header` + entries) and returns
/// `(i_xattr_icount, bytes)`. Returns `(0, empty)` when `xattrs` is empty.
fn encode_inline_xattrs(xattrs: &[XattrEntry]) -> io::Result<(u16, Vec<u8>)> {
    if xattrs.is_empty() {
        return Ok((0, Vec::new()));
    }
    let mut out = vec![0u8; EROFS_XATTR_IBODY_HEADER_SIZE];
    for x in xattrs {
        let name_len = u8::try_from(x.suffix.len()).map_err(|_err| {
            io::Error::new(io::ErrorKind::InvalidData, "xattr name exceeds 255 bytes")
        })?;
        let val_len = u16::try_from(x.value.len()).map_err(|_err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "xattr value exceeds 65535 bytes",
            )
        })?;
        out.push(name_len);
        out.push(x.prefix_idx);
        out.extend_from_slice(&val_len.to_le_bytes());
        out.extend_from_slice(&x.suffix);
        out.extend_from_slice(&x.value);
        let padded = align_up(out.len(), 4);
        out.resize(padded, 0);
    }
    let body_bytes = out.len().saturating_sub(EROFS_XATTR_IBODY_HEADER_SIZE);
    let icount = u16::try_from(1 + body_bytes / 4).map_err(|_err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "inline xattrs exceed EROFS u16 icount",
        )
    })?;
    Ok((icount, out))
}

/// Chooses `chunkbits` (`12..=43`) so a regular file of `size > 0` bytes fits
/// in a single sparse (`EROFS_NULL_ADDR`) chunk entry.
fn chunkbits_for_size(size: u64) -> u16 {
    let bits = if size <= 1 {
        u32::from(EROFS_BLKSZBITS)
    } else {
        (64 - (size - 1).leading_zeros()).clamp(u32::from(EROFS_BLKSZBITS), 43)
    };
    u16::try_from(bits).unwrap_or(u16::from(EROFS_BLKSZBITS))
}

/// Encodes a directory's sorted entries (including `.` and `..`) into 4 KiB
/// EROFS dirent blocks, returning `(erofs_i_size, blocks_bytes)`.
fn encode_dir_blocks(entries: &[(Vec<u8>, u64, u8)]) -> io::Result<(u64, Vec<u8>)> {
    let mut blocks = Vec::new();
    let mut pos = 0usize;
    let mut last_used = 0usize;
    while pos < entries.len() {
        let mut count = 0usize;
        let mut names_len = 0usize;
        while let Some((name, _, _)) = entries.get(pos + count) {
            if name.len() > EROFS_BLOCK_SIZE - EROFS_DIRENT_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "directory entry name exceeds EROFS block size",
                ));
            }
            let next_count = count + 1;
            let next_names = names_len + name.len();
            if next_count * EROFS_DIRENT_SIZE + next_names > EROFS_BLOCK_SIZE {
                break;
            }
            count = next_count;
            names_len = next_names;
        }
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cannot fit directory entry in EROFS block",
            ));
        }
        let slice = entries.get(pos..pos + count).unwrap_or_default();
        let mut blk = vec![0u8; EROFS_BLOCK_SIZE];
        let mut nameoff = count * EROFS_DIRENT_SIZE;
        for (i, (name, nid, ftype)) in slice.iter().enumerate() {
            let hdr_off = i * EROFS_DIRENT_SIZE;
            if let Some(dst) = blk.get_mut(hdr_off..hdr_off + 8) {
                dst.copy_from_slice(&nid.to_le_bytes());
            }
            let off16 = u16::try_from(nameoff).unwrap_or(0);
            if let Some(dst) = blk.get_mut(hdr_off + 8..hdr_off + 10) {
                dst.copy_from_slice(&off16.to_le_bytes());
            }
            if let Some(dst) = blk.get_mut(hdr_off + 10) {
                *dst = *ftype;
            }
            if let Some(dst) = blk.get_mut(nameoff..nameoff + name.len()) {
                dst.copy_from_slice(name);
            }
            nameoff += name.len();
        }
        last_used = nameoff;
        blocks.extend_from_slice(&blk);
        pos += count;
    }
    let total_blocks = blocks.len() / EROFS_BLOCK_SIZE;
    let dir_size = if total_blocks == 0 {
        0
    } else {
        ((total_blocks - 1) * EROFS_BLOCK_SIZE + last_used) as u64
    };
    Ok((dir_size, blocks))
}

fn put_bytes(buf: &mut [u8], off: usize, src: &[u8]) {
    if let Some(dst) = buf.get_mut(off..off + src.len()) {
        dst.copy_from_slice(src);
    }
}

struct PlacedInode {
    node_idx: usize,
    meta_off: usize,
    nid: u64,
    xattr_icount: u16,
    xattr_bytes: Vec<u8>,
    chunk_bytes: Vec<u8>,
}

fn collect_reachable_order(nodes: &[FsNode]) -> (Vec<usize>, Vec<usize>) {
    let mut order: Vec<usize> = Vec::with_capacity(nodes.len());
    let mut parents: Vec<usize> = vec![0; nodes.len()];
    let mut seen: Vec<bool> = vec![false; nodes.len()];
    let mut queue = std::collections::VecDeque::new();
    if let Some(s0) = seen.get_mut(0) {
        *s0 = true;
    }
    order.push(0);
    queue.push_back(0usize);
    while let Some(idx) = queue.pop_front() {
        if let Some(NodePayload::Dir(children)) = nodes.get(idx).map(|n| &n.payload) {
            for &child in children.values() {
                if !seen.get(child).copied().unwrap_or(true) {
                    if let Some(s) = seen.get_mut(child) {
                        *s = true;
                    }
                    if let Some(p) = parents.get_mut(child) {
                        *p = idx;
                    }
                    order.push(child);
                    queue.push_back(child);
                }
            }
        }
    }
    (order, parents)
}

fn layout_erofs_inodes(nodes: &[FsNode], order: &[usize]) -> io::Result<(Vec<PlacedInode>, usize)> {
    let mut placed = Vec::with_capacity(order.len());
    let mut meta_cursor = 0usize;
    for &node_idx in order {
        let Some(node) = nodes.get(node_idx) else {
            continue;
        };
        let (xattr_icount, xattr_bytes) = encode_inline_xattrs(&node.xattrs)?;
        let chunk_bytes = match node.payload {
            NodePayload::ExternalReg { .. } => EROFS_NULL_ADDR.to_le_bytes().to_vec(),
            _ => Vec::new(),
        };
        let total = EROFS_INODE_EXT_SIZE + xattr_bytes.len() + chunk_bytes.len();
        let in_blk = meta_cursor % EROFS_BLOCK_SIZE;
        if total <= EROFS_BLOCK_SIZE && in_blk + total > EROFS_BLOCK_SIZE {
            meta_cursor = align_up(meta_cursor, EROFS_BLOCK_SIZE);
        }
        let nid = (meta_cursor / EROFS_INODE_SLOT_SIZE) as u64;
        placed.push(PlacedInode {
            node_idx,
            meta_off: meta_cursor,
            nid,
            xattr_icount,
            xattr_bytes,
            chunk_bytes,
        });
        meta_cursor = align_up(meta_cursor + total, EROFS_INODE_SLOT_SIZE);
    }
    let meta_size = align_up(meta_cursor.max(EROFS_BLOCK_SIZE), EROFS_BLOCK_SIZE);
    Ok((placed, meta_size))
}

fn encode_node_payload(
    nodes: &[FsNode],
    parents: &[usize],
    nid_by_node: &[Option<u64>],
    p: &PlacedInode,
    data_start_blk: usize,
    data_buf: &mut Vec<u8>,
) -> io::Result<(u16, u64, [u8; 4])> {
    let Some(node) = nodes.get(p.node_idx) else {
        return Ok((EROFS_INODE_LAYOUT_EXTENDED, 0, [0; 4]));
    };
    match &node.payload {
        NodePayload::Dir(children) => {
            let parent_idx = parents.get(p.node_idx).copied().unwrap_or(0);
            let mut dirents: Vec<(Vec<u8>, u64, u8)> = Vec::with_capacity(children.len() + 2);
            dirents.push((b".".to_vec(), p.nid, EROFS_FT_DIR));
            let parent_nid = nid_by_node.get(parent_idx).copied().flatten().unwrap_or(0);
            dirents.push((b"..".to_vec(), parent_nid, EROFS_FT_DIR));
            for (name, &cidx) in children {
                let Some(cnid) = nid_by_node.get(cidx).copied().flatten() else {
                    continue;
                };
                let ftype = nodes
                    .get(cidx)
                    .map_or(EROFS_FT_REG_FILE, FsNode::erofs_file_type);
                dirents.push((name.clone(), cnid, ftype));
            }
            dirents.sort_by(|a, b| a.0.cmp(&b.0));
            let blk_addr = u32::try_from(data_start_blk + data_buf.len() / EROFS_BLOCK_SIZE)
                .map_err(|_err| {
                    io::Error::new(io::ErrorKind::InvalidData, "EROFS block overflow")
                })?;
            let (dir_size, dir_blocks) = encode_dir_blocks(&dirents)?;
            data_buf.extend_from_slice(&dir_blocks);
            Ok((
                EROFS_INODE_LAYOUT_EXTENDED | (EROFS_INODE_FLAT_PLAIN << 1),
                dir_size,
                blk_addr.to_le_bytes(),
            ))
        }
        NodePayload::EmptyReg | NodePayload::Special => Ok((
            EROFS_INODE_LAYOUT_EXTENDED | (EROFS_INODE_FLAT_PLAIN << 1),
            0,
            0u32.to_le_bytes(),
        )),
        NodePayload::ExternalReg { size } => {
            let chunkbits = chunkbits_for_size(*size);
            let cfmt = chunkbits.saturating_sub(u16::from(EROFS_BLKSZBITS));
            let mut iu = [0u8; 4];
            put_bytes(&mut iu, 0, &cfmt.to_le_bytes());
            Ok((
                EROFS_INODE_LAYOUT_EXTENDED | (EROFS_INODE_CHUNK_BASED << 1),
                *size,
                iu,
            ))
        }
        NodePayload::Symlink(target) if target.is_empty() => Ok((
            EROFS_INODE_LAYOUT_EXTENDED | (EROFS_INODE_FLAT_PLAIN << 1),
            0,
            0u32.to_le_bytes(),
        )),
        NodePayload::Symlink(target) => {
            let blk_addr = u32::try_from(data_start_blk + data_buf.len() / EROFS_BLOCK_SIZE)
                .map_err(|_err| {
                    io::Error::new(io::ErrorKind::InvalidData, "EROFS block overflow")
                })?;
            let padded = align_up(target.len(), EROFS_BLOCK_SIZE);
            let start = data_buf.len();
            data_buf.resize(start + padded, 0);
            put_bytes(data_buf, start, target);
            Ok((
                EROFS_INODE_LAYOUT_EXTENDED | (EROFS_INODE_FLAT_PLAIN << 1),
                target.len() as u64,
                blk_addr.to_le_bytes(),
            ))
        }
        NodePayload::Device(rdev) => Ok((
            EROFS_INODE_LAYOUT_EXTENDED | (EROFS_INODE_FLAT_PLAIN << 1),
            0,
            rdev.to_le_bytes(),
        )),
    }
}

/// Serializes `nodes` (with root at index `0`) into a complete EROFS v1
/// ComposeFS metadata image.
fn build_erofs_image(nodes: &[FsNode]) -> io::Result<Vec<u8>> {
    let (order, parents) = collect_reachable_order(nodes);
    let (placed, meta_size) = layout_erofs_inodes(nodes, &order)?;
    let meta_blocks = meta_size / EROFS_BLOCK_SIZE;
    let data_start_blk = 1 + meta_blocks;

    let mut nid_by_node: Vec<Option<u64>> = vec![None; nodes.len()];
    for p in &placed {
        if let Some(slot) = nid_by_node.get_mut(p.node_idx) {
            *slot = Some(p.nid);
        }
    }

    let mut meta_buf = vec![0u8; meta_size];
    let mut data_buf: Vec<u8> = Vec::new();
    for (ino_seq, p) in placed.iter().enumerate() {
        let Some(node) = nodes.get(p.node_idx) else {
            continue;
        };
        let (i_format, i_size, i_u) = encode_node_payload(
            nodes,
            &parents,
            &nid_by_node,
            p,
            data_start_blk,
            &mut data_buf,
        )?;
        let ino = u32::try_from(ino_seq + 1).unwrap_or(u32::MAX);
        let mut hdr = [0u8; EROFS_INODE_EXT_SIZE];
        put_bytes(&mut hdr, 0, &i_format.to_le_bytes());
        put_bytes(&mut hdr, 2, &p.xattr_icount.to_le_bytes());
        put_bytes(&mut hdr, 4, &node.mode.to_le_bytes());
        put_bytes(&mut hdr, 8, &i_size.to_le_bytes());
        put_bytes(&mut hdr, 16, &i_u);
        put_bytes(&mut hdr, 20, &ino.to_le_bytes());
        put_bytes(&mut hdr, 24, &node.uid.to_le_bytes());
        put_bytes(&mut hdr, 28, &node.gid.to_le_bytes());
        put_bytes(&mut hdr, 32, &node.mtime.to_le_bytes());
        put_bytes(&mut hdr, 40, &node.mtime_nsec.to_le_bytes());
        put_bytes(&mut hdr, 44, &node.nlink.to_le_bytes());

        let mut cur = p.meta_off;
        put_bytes(&mut meta_buf, cur, &hdr);
        cur += EROFS_INODE_EXT_SIZE;
        if !p.xattr_bytes.is_empty() {
            put_bytes(&mut meta_buf, cur, &p.xattr_bytes);
            cur += p.xattr_bytes.len();
        }
        if !p.chunk_bytes.is_empty() {
            put_bytes(&mut meta_buf, cur, &p.chunk_bytes);
        }
    }

    let total_blocks =
        u32::try_from(1 + meta_blocks + data_buf.len() / EROFS_BLOCK_SIZE).map_err(|_err| {
            io::Error::new(io::ErrorKind::InvalidData, "EROFS total blocks overflow")
        })?;
    let mut img = vec![0u8; EROFS_BLOCK_SIZE];
    let sb = img
        .get_mut(EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + EROFS_SUPER_SIZE)
        .ok_or_else(|| io::Error::other("superblock slice"))?;
    put_bytes(sb, 0, &EROFS_SUPER_MAGIC_V1.to_le_bytes());
    if let Some(b) = sb.get_mut(12) {
        *b = EROFS_BLKSZBITS;
    }
    put_bytes(sb, 16, &(placed.len() as u64).to_le_bytes());
    put_bytes(sb, 36, &total_blocks.to_le_bytes());
    put_bytes(sb, 40, &1u32.to_le_bytes());
    put_bytes(sb, 64, b"rustkube-cfs");
    let incompat = EROFS_FEATURE_INCOMPAT_ZERO_PADDING | EROFS_FEATURE_INCOMPAT_CHUNKED_FILE;
    put_bytes(sb, 80, &incompat.to_le_bytes());

    img.extend_from_slice(&meta_buf);
    img.extend_from_slice(&data_buf);
    Ok(img)
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn collect_object_hexes(nodes: &[FsNode]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for node in nodes {
        for x in &node.xattrs {
            if x.prefix_idx == EROFS_XATTR_INDEX_TRUSTED && x.suffix == b"overlay.redirect" {
                if let Ok(s) = std::str::from_utf8(&x.value) {
                    if let Some(hex) = s.rsplit('/').next().filter(|h| is_sha256_hex(h)) {
                        out.insert(hex.to_owned());
                    }
                }
            }
        }
    }
    out
}

fn store_blobs_manifest(
    images_dir: &Path,
    img_hex: &str,
    objects: &BTreeSet<String>,
) -> io::Result<()> {
    let final_path = images_dir.join(format!("{img_hex}.blobs"));
    if final_path.exists() {
        return Ok(());
    }
    let mut body = String::with_capacity(objects.len() * 65);
    for hex in objects {
        body.push_str(hex);
        body.push('\n');
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = images_dir.join(format!(".tmp-{}-{seq}.blobs", std::process::id()));
    let write_res = (|| -> io::Result<()> {
        let mut out = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        out.write_all(body.as_bytes())?;
        out.set_permissions(std::fs::Permissions::from_mode(0o444))?;
        drop(out);
        if final_path.exists() {
            std::fs::remove_file(&tmp_path).ok();
        } else if let Err(e) = std::fs::rename(&tmp_path, &final_path) {
            if !final_path.exists() {
                return Err(e);
            }
            std::fs::remove_file(&tmp_path).ok();
        }
        Ok(())
    })();
    if write_res.is_err() {
        std::fs::remove_file(&tmp_path).ok();
    }
    write_res
}

fn acquire_gc_lock(state_dir: &Path) -> io::Result<OwnedFd> {
    std::fs::create_dir_all(state_dir)?;
    let lock_path = state_dir.join(".composefs-gc.lock");
    let fd = rustix::fs::open(
        &lock_path,
        OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(io::Error::from)?;
    rustix::fs::flock(&fd, FlockOperation::LockExclusive).map_err(io::Error::from)?;
    Ok(fd)
}

fn image_hex_of(image_path: &Path) -> Option<&str> {
    image_path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .and_then(|n| n.strip_suffix(".erofs"))
        .filter(|h| is_sha256_hex(h))
}

/// Builds (or reuses) the ComposeFS/EROFS metadata image, writes its companion
/// `.blobs` manifest, and populates the content-addressed object store
/// `<state_dir>/objects` from `layers` (topmost first).
///
/// # Errors
/// Returns an I/O error if a layer directory is unreadable or an object /
/// image file cannot be written.
pub fn build_image_from_layers(state_dir: &Path, layers: &[PathBuf]) -> io::Result<PathBuf> {
    let objects_dir = state_dir.join("objects");
    let images_dir = state_dir.join("images");
    std::fs::create_dir_all(&objects_dir)?;
    let nodes = flatten_layers(layers, &objects_dir)?;
    let objects = collect_object_hexes(&nodes);
    let bytes = build_erofs_image(&nodes)?;
    let image_path = store_erofs_image(&images_dir, &bytes)?;
    if let Some(hex) = image_hex_of(&image_path) {
        store_blobs_manifest(&images_dir, hex, &objects)?;
    }
    Ok(image_path)
}

/// Max entries of the process-wide built-image memo ([`build_image_cached`]);
/// the memo is simply cleared when full (a miss only costs one rebuild).
const IMAGE_MEMO_MAX: usize = 256;

/// Identity of one extracted layer directory: its path plus the root
/// directory's `(dev, ino, ctime)`. Layer directories are content-addressed
/// (`layers/sha256/<diff_id>/rootfs`) and never modified once extracted; a
/// re-extraction (image GC + re-pull) creates a new directory inode, so the
/// identity changes and the memo misses.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct LayerIdent {
    path: PathBuf,
    dev: u64,
    ino: u64,
    ctime: i64,
    ctime_nsec: i64,
}

/// Memo key: the object store root plus every layer identity (topmost first).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct ImageMemoKey {
    state_dir: PathBuf,
    layers: Vec<LayerIdent>,
}

type ImageMemo = HashMap<ImageMemoKey, PathBuf>;

fn image_memo() -> MutexGuard<'static, ImageMemo> {
    static MEMO: OnceLock<Mutex<ImageMemo>> = OnceLock::new();
    MEMO.get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn image_memo_key(state_dir: &Path, layers: &[PathBuf]) -> Option<ImageMemoKey> {
    let mut idents = Vec::with_capacity(layers.len());
    for path in layers {
        let meta = std::fs::symlink_metadata(path).ok()?;
        if !meta.is_dir() {
            return None;
        }
        idents.push(LayerIdent {
            path: path.clone(),
            dev: meta.dev(),
            ino: meta.ino(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        });
    }
    Some(ImageMemoKey {
        state_dir: state_dir.to_path_buf(),
        layers: idents,
    })
}

/// `true` when the memoized `image_path` and every object its `.blobs`
/// manifest lists are still in the store (GC may have reclaimed them since).
fn memoized_image_intact(state_dir: &Path, image_path: &Path) -> bool {
    let Some(hex) = image_hex_of(image_path) else {
        return false;
    };
    if !image_path.is_file() {
        return false;
    }
    let manifest = state_dir.join("images").join(format!("{hex}.blobs"));
    let Ok(body) = std::fs::read_to_string(manifest) else {
        return false;
    };
    let objects = state_dir.join("objects");
    body.lines().all(|obj| match obj.get(..2) {
        Some(prefix) if is_sha256_hex(obj) => objects.join(prefix).join(obj).is_file(),
        _ => false,
    })
}

/// [`build_image_from_layers`] memoized per layer set for this process.
///
/// Building copies and SHA-256 hashes every regular file of every layer and
/// re-encodes the whole EROFS image; [`mount_rootfs`] does it under the
/// node-wide exclusive GC `flock`, so without the memo EVERY container
/// create of the node serialized on a full image rebuild (a 50-pod burst
/// of one image started at ~3 pods/s). A hit is re-validated against the
/// store (image, manifest and every listed object present) and costs a
/// few `stat`s. The caller MUST hold the GC lock ([`acquire_gc_lock`]), so
/// [`gc_unused_artifacts`] cannot reclaim the image between the check and
/// the caller pinning it.
///
/// # Errors
/// As [`build_image_from_layers`] on a miss.
fn build_image_cached(state_dir: &Path, layers: &[PathBuf]) -> io::Result<PathBuf> {
    let key = image_memo_key(state_dir, layers);
    if let Some(k) = &key {
        let hit = image_memo().get(k).cloned();
        if let Some(path) = hit {
            if memoized_image_intact(state_dir, &path) {
                return Ok(path);
            }
            image_memo().remove(k);
        }
    }
    let path = build_image_from_layers(state_dir, layers)?;
    if let Some(k) = key {
        let mut memo = image_memo();
        if memo.len() >= IMAGE_MEMO_MAX {
            memo.clear();
        }
        memo.insert(k, path.clone());
    }
    Ok(path)
}

/// Result of scanning `<state_dir>/containers/*` for ComposeFS users.
struct LiveComposeFs {
    /// Image digests pinned by post-R3 containers' `composefs-image` markers
    /// plus the images legacy (pre-R3, marker-less) containers are proven
    /// to have mounted (their `erofs` mount source).
    images: HashSet<String>,
    /// A legacy ComposeFS container exists whose image cannot be identified
    /// from its actual EROFS mount: it may reference ANY image/blob, so
    /// nothing may be reclaimed. Wall-clock `mtime` is never used to bound
    /// what it may reference (a backward clock step would make a live image
    /// look newer than the container that mounts it).
    unpinned_legacy: bool,
}

/// `<hex>` of the ComposeFS image backing mount `id` in raw
/// `/proc/self/mountinfo` bytes: an `erofs` mount whose source is
/// `.../<sha256 hex>.erofs`. `None` for any other mount, or a missing /
/// unparsable entry.
///
/// Line format: `id parent maj:min root mountpoint opts [optional...] -
/// fstype source superopts` (the final source component is a plain
/// `<hex>.erofs`, never octal-escaped).
fn erofs_image_hex_from_mountinfo(info: &[u8], id: u64) -> Option<String> {
    let id = id.to_string();
    let line = info
        .split(|&b| b == b'\n')
        .find(|line| line.split(|&b| b == b' ').next() == Some(id.as_bytes()))?;
    let mut tail = line
        .split(|&b| b == b' ')
        .skip(6)
        .skip_while(|field| *field != b"-");
    let _separator = tail.next()?;
    if tail.next()? != b"erofs" {
        return None;
    }
    let name = tail.next()?.rsplit(|&b| b == b'/').next()?;
    let hex = std::str::from_utf8(name).ok()?.strip_suffix(".erofs")?;
    is_sha256_hex(hex).then(|| hex.to_owned())
}

/// The image a legacy container actually has mounted at `<cdir>/erofs`
/// (resolved through its mount ID, never through timestamps). `None` when
/// it is not an active EROFS mount or its source cannot be read.
fn legacy_mounted_image(cdir: &Path) -> Option<String> {
    let erofs_dir = cdir.join("erofs");
    if !is_mount_point(&erofs_dir) {
        return None;
    }
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = rustix::fs::open(erofs_dir.as_path(), flags, Mode::empty()).ok()?;
    let id = rk_mount::mount_id(&fd).ok()?;
    let info = std::fs::read("/proc/self/mountinfo").ok()?;
    erofs_image_hex_from_mountinfo(&info, id)
}

/// Scans `<state_dir>/containers/*` to collect live ComposeFS EROFS image
/// digests and whether an unidentifiable legacy (pre-R3, marker-less)
/// container exists. Returns `Ok(None)` when the scan cannot be trusted at
/// all (unreadable entry or marker, malformed marker): the caller then
/// reclaims nothing.
fn scan_live_composefs_images(state_dir: &Path) -> io::Result<Option<LiveComposeFs>> {
    let containers_dir = state_dir.join("containers");
    let mut out = LiveComposeFs {
        images: HashSet::new(),
        unpinned_legacy: false,
    };
    let entries = match std::fs::read_dir(&containers_dir) {
        Ok(it) => it,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Some(out)),
        Err(e) => return Err(e),
    };
    for ent in entries {
        let Ok(ent) = ent else {
            return Ok(None);
        };
        let cdir = ent.path();
        if !cdir.is_dir() {
            continue;
        }
        let marker = cdir.join(COMPOSEFS_IMAGE_MARKER);
        match std::fs::read_to_string(&marker) {
            Ok(text) => {
                let hex = text.trim();
                if !is_sha256_hex(hex) {
                    return Ok(None);
                }
                out.images.insert(hex.to_owned());
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let is_legacy_cfs = std::fs::read_to_string(cdir.join(ROOTFS_BACKEND_MARKER))
                    .is_ok_and(|s| s.trim() == BACKEND_LABEL_COMPOSEFS)
                    || is_mount_point(&cdir.join("erofs"));
                if is_legacy_cfs {
                    match legacy_mounted_image(&cdir) {
                        Some(hex) => {
                            out.images.insert(hex);
                        }
                        None => out.unpinned_legacy = true,
                    }
                }
            }
            Err(_) => return Ok(None),
        }
    }
    Ok(Some(out))
}

/// Blob references of the live images; `None` when a live image has no
/// readable manifest (pre-R3 image or I/O error): its blob set is unknown,
/// so no blob may be deleted.
fn collect_live_objects(images_dir: &Path, live: &LiveComposeFs) -> Option<HashSet<String>> {
    let mut objects = HashSet::new();
    for hex in &live.images {
        let text = std::fs::read_to_string(images_dir.join(format!("{hex}.blobs"))).ok()?;
        for line in text.lines() {
            let h = line.trim();
            if is_sha256_hex(h) {
                objects.insert(h.to_owned());
            }
        }
    }
    Some(objects)
}

/// Deletes object files not in `live_objects`.
fn sweep_unused_objects(objects_dir: &Path, live_objects: &HashSet<String>) -> usize {
    let Ok(buckets) = std::fs::read_dir(objects_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for bucket in buckets.flatten() {
        let bpath = bucket.path();
        if !bpath.is_dir() {
            continue;
        }
        let Ok(files) = std::fs::read_dir(&bpath) else {
            continue;
        };
        let mut remaining = 0usize;
        for f in files.flatten() {
            let fpath = f.path();
            let name = f.file_name();
            let Some(name_str) = name.to_str() else {
                remaining += 1;
                continue;
            };
            if name_str.starts_with(".tmp-") || live_objects.contains(name_str) {
                remaining += 1;
                continue;
            }
            if std::fs::remove_file(&fpath).is_ok() {
                removed += 1;
            } else {
                remaining += 1;
            }
        }
        if remaining == 0 {
            std::fs::remove_dir(&bpath).ok();
        }
    }
    removed
}

/// Reclaims ComposeFS EROFS images, `.blobs` manifests, and content-addressed
/// object files under `<state_dir>/{images,objects}` that no running
/// container can reference.
///
/// Post-R3 containers pin their image by `composefs-image` marker; a legacy
/// pre-R3 ComposeFS container (no marker) pins the image its `erofs` mount
/// actually uses (mount ID → `/proc/self/mountinfo` source). While any
/// legacy container's image cannot be identified that way, GC reclaims
/// nothing — wall-clock `mtime` cutoffs are never trusted to decide what
/// it may reference. A live image without a `.blobs` manifest keeps every
/// blob (its references are unknown); images referenced by no live
/// container are always reclaimed.
///
/// Serialized against concurrent [`mount_rootfs`] builds via an exclusive
/// `flock` on `<state_dir>/.composefs-gc.lock`. Returns the number of files
/// deleted.
///
/// # Errors
/// Returns an I/O error if the GC lock or container state directory cannot be
/// opened.
pub fn gc_unused_artifacts(state_dir: &Path) -> io::Result<usize> {
    let _lock = acquire_gc_lock(state_dir)?;
    let Some(live) = scan_live_composefs_images(state_dir)? else {
        return Ok(0);
    };
    if live.unpinned_legacy {
        return Ok(0);
    }
    let images_dir = state_dir.join("images");
    let objs = collect_live_objects(&images_dir, &live);
    let mut removed = 0usize;
    if let Ok(entries) = std::fs::read_dir(&images_dir) {
        for ent in entries.flatten() {
            let path = ent.path();
            let Some(name) = ent.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.starts_with(".tmp-") {
                continue;
            }
            let hex = name
                .strip_suffix(".erofs")
                .or_else(|| name.strip_suffix(".blobs"));
            let Some(hex) = hex.filter(|h| is_sha256_hex(h)) else {
                continue;
            };
            if !live.images.contains(hex) && std::fs::remove_file(&path).is_ok() {
                removed += 1;
            }
        }
    }
    if let Some(objects) = objs {
        removed += sweep_unused_objects(&state_dir.join("objects"), &objects);
    }
    if removed > 0 {
        let mut memo = image_memo();
        memo.retain(|k, p| k.state_dir != state_dir || p.is_file());
        if memo.is_empty() && memo.capacity() > 0 {
            *memo = HashMap::new();
        }
    }
    Ok(removed)
}

// ============================================================================
// Mount / verify / teardown (new Linux mount API, zero unsafe)
// ============================================================================

/// Returns `true` for errnos indicating the kernel or backing filesystem does
/// not support file-backed EROFS or overlayfs `datadir+` / `metacopy=on`.
#[must_use]
pub fn is_feature_unavailable(err: rustix::io::Errno) -> bool {
    matches!(
        err,
        rustix::io::Errno::NODEV
            | rustix::io::Errno::NOSYS
            | rustix::io::Errno::OPNOTSUPP
            | rustix::io::Errno::NOTBLK
            | rustix::io::Errno::INVAL
            | rustix::io::Errno::NOENT
    )
}

/// Returns `true` when `p` is an active mountpoint — including a
/// same-filesystem bind mount (such as idmapped `rw`, `objects-idmap`, or
/// `lowers/*`) whose `st_dev` equals its parent's `st_dev`.
pub(crate) fn is_mount_point(p: &Path) -> bool {
    let Some(parent) = p.parent() else {
        return false;
    };
    let Some(name) = p.file_name() else {
        return false;
    };
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let Ok(parent_fd) = rustix::fs::open(parent, flags, Mode::empty()) else {
        return false;
    };
    let Ok(child_fd) = rustix::fs::openat(&parent_fd, name, flags, Mode::empty()) else {
        return false;
    };
    rk_mount::is_mount_root(&parent_fd, &child_fd).unwrap_or(false)
}

/// Verifies `erofs_dir` is mounted as read-only EROFS (`EROFS_SUPER_MAGIC_V1`
/// + `ST_RDONLY`).
pub fn verify_erofs_mount(erofs_dir: &Path) -> io::Result<()> {
    let fd = rustix::fs::open(
        erofs_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let sfs = rustix::fs::fstatfs(&fd).map_err(io::Error::from)?;
    let f_type = u32::try_from(sfs.f_type).unwrap_or(0);
    if f_type != EROFS_SUPER_MAGIC_V1 {
        return Err(io::Error::other(format!(
            "erofs mount {} has f_type {:#x}, expected EROFS_SUPER_MAGIC_V1 ({:#x})",
            erofs_dir.display(),
            f_type,
            EROFS_SUPER_MAGIC_V1
        )));
    }
    let svfs = rustix::fs::fstatvfs(&fd).map_err(io::Error::from)?;
    if !svfs.f_flag.contains(StatVfsMountFlags::RDONLY) {
        return Err(io::Error::other(format!(
            "erofs mount {} is not read-only (ST_RDONLY missing)",
            erofs_dir.display()
        )));
    }
    Ok(())
}

/// Verified sandbox user-namespace handle and its KEP-127 host ID start.
#[derive(Debug)]
struct OpenedUserNs {
    fd: OwnedFd,
    host_start: u32,
}

/// Opens a pinned sandbox user-namespace fd (`<run_dir>/sandboxes/<uid>/user`)
/// and verifies its sibling `userns.map` and nsfs pin identity (fail-closed).
fn open_userns_pin(pin: &Path) -> io::Result<OpenedUserNs> {
    let sandbox_dir = pin.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "userns pin {} has no parent sandbox directory",
                pin.display()
            ),
        )
    })?;
    let mapping = rustkube_rt::userns::read_sandbox_map_file(sandbox_dir).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "missing or invalid {} beside userns pin {}",
                rustkube_rt::userns::USERNS_MAP_FILE,
                pin.display()
            ),
        )
    })?;
    if !rustkube_rt::userns::verify_sandbox_userns_pin(sandbox_dir, mapping) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "userns pin {} is not a verified nsfs user namespace distinct from host",
                pin.display()
            ),
        ));
    }
    let fd = rustix::fs::open(
        pin,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("open userns pin {}: {e}", pin.display()),
        )
    })?;
    Ok(OpenedUserNs {
        fd,
        host_start: mapping.host_start,
    })
}

/// Verifies `fstatvfs` flags for a newly mounted writable container overlayfs:
/// requires `ST_NODEV` and rejects `ST_RDONLY` (catching Linux `ovl_fill_super`
/// silent `SB_RDONLY` downgrades when `ovl_make_workdir` fails).
///
/// # Errors
/// Missing `ST_NODEV` or unexpected `ST_RDONLY`.
pub fn check_overlay_mount_flags(flags: StatVfsMountFlags) -> io::Result<()> {
    if !flags.contains(StatVfsMountFlags::NODEV) {
        return Err(io::Error::other("overlayfs rootfs is missing ST_NODEV"));
    }
    if flags.contains(StatVfsMountFlags::RDONLY) {
        return Err(io::Error::other(
            "overlayfs rootfs mounted read-only unexpectedly (kernel overlayfs downgraded to SB_RDONLY)",
        ));
    }
    Ok(())
}

/// Verifies the root inode ownership `(uid, gid)` of a mounted overlayfs
/// rootfs matches `expected_host_start` when running in a pod user namespace.
///
/// # Errors
/// Ownership mismatch against `expected_host_start`.
pub fn check_overlay_root_owner(
    uid: u32,
    gid: u32,
    expected_host_start: Option<u32>,
) -> io::Result<()> {
    if let Some(host_start) = expected_host_start {
        if uid != host_start || gid != host_start {
            return Err(io::Error::other(format!(
                "overlayfs rootfs owner {uid}:{gid} does not match userns host_start {host_start}:{host_start}"
            )));
        }
    }
    Ok(())
}

/// Verifies `merged` is a live writable `nodev` overlayfs (`OVERLAYFS_SUPER_MAGIC`,
/// `ST_NODEV`, not `ST_RDONLY`), and for user-namespaced pods that its root
/// inode is owned by `host_start:host_start`.
fn verify_overlay_mount(merged: &Path, expected_host_start: Option<u32>) -> io::Result<()> {
    let fd = rustix::fs::open(
        merged,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let sfs = rustix::fs::fstatfs(&fd).map_err(io::Error::from)?;
    let f_type = u32::try_from(sfs.f_type).unwrap_or(0);
    if f_type != OVERLAYFS_SUPER_MAGIC {
        return Err(io::Error::other(format!(
            "overlayfs mount {} has f_type {:#x}, expected OVERLAYFS_SUPER_MAGIC ({:#x})",
            merged.display(),
            f_type,
            OVERLAYFS_SUPER_MAGIC
        )));
    }
    let svfs = rustix::fs::fstatvfs(&fd).map_err(io::Error::from)?;
    check_overlay_mount_flags(svfs.f_flag)?;
    let st = rustix::fs::fstat(&fd).map_err(io::Error::from)?;
    check_overlay_root_owner(st.st_uid, st.st_gid, expected_host_start)
}

/// Clones `src` into a detached mount tree, applies `MOUNT_ATTR_IDMAP | extra`
/// for `userns_fd`, and attaches it at `dst`.
fn bind_idmapped_dir(
    src: &Path,
    dst: &Path,
    userns_fd: BorrowedFd<'_>,
    extra_attrs: u64,
) -> io::Result<()> {
    std::fs::create_dir_all(dst)?;
    if is_mount_point(dst) {
        return Ok(());
    }
    let src_fd = rustix::fs::open(
        src,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("open {} for idmap: {e}", src.display()),
        )
    })?;
    let tree = rustix::mount::open_tree(
        &src_fd,
        "",
        OpenTreeFlags::AT_EMPTY_PATH
            | OpenTreeFlags::OPEN_TREE_CLONE
            | OpenTreeFlags::OPEN_TREE_CLOEXEC,
    )
    .map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("open_tree({}): {e}", src.display()),
        )
    })?;
    rustkube_rt::sys::mount_setattr_idmap(&tree, userns_fd, extra_attrs).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("mount_setattr(MOUNT_ATTR_IDMAP) on {}: {e}", src.display()),
        )
    })?;
    rustix::mount::move_mount(
        &tree,
        "",
        rustix::fs::CWD,
        dst,
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
    )
    .map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("move_mount(idmapped -> {}): {e}", dst.display()),
        )
    })?;
    Ok(())
}

/// Mounts a file-backed read-only EROFS image at `target` via the Linux 6.12+
/// `fsopen("erofs")` API, optionally idmapping the detached EROFS mount before
/// attaching (`erofs_fs_type` supports `FS_ALLOW_IDMAP`).
fn mount_erofs_file(
    img_path: &Path,
    target: &Path,
    userns_fd: Option<BorrowedFd<'_>>,
) -> Result<(), (String, rustix::io::Errno)> {
    let img_str = img_path.to_str().ok_or_else(|| {
        (
            "non-UTF-8 EROFS image path".to_owned(),
            rustix::io::Errno::INVAL,
        )
    })?;
    let fs = rustix::mount::fsopen("erofs", FsOpenFlags::FSOPEN_CLOEXEC)
        .map_err(|e| (format!("fsopen(erofs): {e}"), e))?;
    rustix::mount::fsconfig_set_string(&fs, "source", img_str)
        .map_err(|e| (format!("fsconfig(erofs, source={img_str}): {e}"), e))?;
    rustix::mount::fsconfig_set_flag(&fs, "ro")
        .map_err(|e| (format!("fsconfig(erofs, ro): {e}"), e))?;
    rustix::mount::fsconfig_create(&fs)
        .map_err(|e| (format!("fsconfig(erofs, create): {e}"), e))?;
    let mnt = rustix::mount::fsmount(
        &fs,
        FsMountFlags::FSMOUNT_CLOEXEC,
        MountAttrFlags::MOUNT_ATTR_RDONLY | MountAttrFlags::MOUNT_ATTR_NODEV,
    )
    .map_err(|e| (format!("fsmount(erofs): {e}"), e))?;
    if let Some(ufd) = userns_fd {
        rustkube_rt::sys::mount_setattr_idmap(&mnt, ufd, 0).map_err(|e| {
            let errno = e.raw_os_error().map_or(
                rustix::io::Errno::INVAL,
                rustix::io::Errno::from_raw_os_error,
            );
            (format!("mount_setattr(erofs, idmap): {e}"), errno)
        })?;
    }
    rustix::mount::move_mount(
        &mnt,
        "",
        rustix::fs::CWD,
        target,
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
    )
    .map_err(|e| (format!("move_mount(erofs -> {}): {e}", target.display()), e))?;
    Ok(())
}

fn path_str<'a>(label: &str, p: &'a Path) -> Result<&'a str, (String, rustix::io::Errno)> {
    p.to_str().ok_or_else(|| {
        (
            format!("non-UTF-8 {label} path: {}", p.display()),
            rustix::io::Errno::INVAL,
        )
    })
}

/// Mounts a writable ComposeFS overlayfs (`lowerdir+=erofs`,
/// `datadir+=objects`, `upperdir`, `workdir`, `metacopy=on`,
/// `redirect_dir=on`, `MOUNT_ATTR_NODEV`) at `merged`.
fn mount_composefs_overlay(
    erofs_dir: &Path,
    objects_dir: &Path,
    upper: &Path,
    work: &Path,
    merged: &Path,
) -> Result<(), (String, rustix::io::Errno)> {
    let erofs_s = path_str("erofs", erofs_dir)?;
    let objects_s = path_str("objects", objects_dir)?;
    let upper_s = path_str("upper", upper)?;
    let work_s = path_str("work", work)?;

    let fs = rustix::mount::fsopen("overlay", FsOpenFlags::FSOPEN_CLOEXEC)
        .map_err(|e| (format!("fsopen(overlay): {e}"), e))?;
    rustix::mount::fsconfig_set_string(&fs, "lowerdir+", erofs_s)
        .map_err(|e| (format!("fsconfig(overlay, lowerdir+={erofs_s}): {e}"), e))?;
    rustix::mount::fsconfig_set_string(&fs, "datadir+", objects_s)
        .map_err(|e| (format!("fsconfig(overlay, datadir+={objects_s}): {e}"), e))?;
    rustix::mount::fsconfig_set_string(&fs, "upperdir", upper_s)
        .map_err(|e| (format!("fsconfig(overlay, upperdir={upper_s}): {e}"), e))?;
    rustix::mount::fsconfig_set_string(&fs, "workdir", work_s)
        .map_err(|e| (format!("fsconfig(overlay, workdir={work_s}): {e}"), e))?;
    rustix::mount::fsconfig_set_string(&fs, "metacopy", "on")
        .map_err(|e| (format!("fsconfig(overlay, metacopy=on): {e}"), e))?;
    rustix::mount::fsconfig_set_string(&fs, "redirect_dir", "on")
        .map_err(|e| (format!("fsconfig(overlay, redirect_dir=on): {e}"), e))?;
    rustix::mount::fsconfig_create(&fs)
        .map_err(|e| (format!("fsconfig(overlay, create): {e}"), e))?;
    let mnt = rustix::mount::fsmount(
        &fs,
        FsMountFlags::FSMOUNT_CLOEXEC,
        MountAttrFlags::MOUNT_ATTR_NODEV,
    )
    .map_err(|e| (format!("fsmount(overlay): {e}"), e))?;
    rustix::mount::move_mount(
        &mnt,
        "",
        rustix::fs::CWD,
        merged,
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
    )
    .map_err(|e| {
        (
            format!("move_mount(overlay -> {}): {e}", merged.display()),
            e,
        )
    })?;
    Ok(())
}

fn rollback_mounts(paths: &[PathBuf]) {
    for p in paths.iter().rev() {
        rustix::mount::unmount(p, UnmountFlags::DETACH).ok();
    }
}

/// Prepares plain (non-idmapped) `<container_dir>/{upper,work}` directories
/// for an overlayfs rootfs.
///
/// For `hostUsers: false` pods (`userns_host_start = Some(host_start)`), only
/// the read-only lower layers (`erofs` + `objects-idmap` or `lowers/*`) are
/// idmapped with `MOUNT_ATTR_IDMAP`. `upper` and `work` stay plain host
/// directories so OverlayFS's host-root `creator_cred` (`fsuid=0, fsgid=0`)
/// can create `work/work`, copy up files, and create whiteouts without
/// hitting `-EOVERFLOW` (which causes Linux `ovl_make_workdir` to silently
/// downgrade the overlay superblock to `SB_RDONLY`). `upper` is `fchown`ed to
/// `host_start:host_start` (`0755`) through a `O_NOFOLLOW | O_DIRECTORY` fd so
/// the container root `/` is owned by container `0:0`.
fn prepare_upper_work(
    container_dir: &Path,
    userns_host_start: Option<u32>,
) -> io::Result<(PathBuf, PathBuf)> {
    let upper = container_dir.join("upper");
    let work = container_dir.join("work");
    std::fs::create_dir_all(&upper)?;
    std::fs::create_dir_all(&work)?;
    let ufd = rustix::fs::open(
        &upper,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("open upperdir {}: {e}", upper.display()),
        )
    })?;
    if let Some(host_start) = userns_host_start {
        rustix::fs::fchown(
            &ufd,
            Some(rustix::fs::Uid::from_raw(host_start)),
            Some(rustix::fs::Gid::from_raw(host_start)),
        )
        .map_err(|e| {
            io::Error::new(
                io::Error::from(e).kind(),
                format!(
                    "fchown upperdir {} to {host_start}:{host_start}: {e}",
                    upper.display()
                ),
            )
        })?;
    }
    // Always set `upper` to 0755 (not only when idmapped) so a restrictive
    // inherited parent umask (e.g. 077) cannot leave the overlayfs container
    // root `/` at 0700 and deny non-root container processes traversal/exec,
    // while keeping enclosing `container_dir` and `work` modes untouched.
    rustix::fs::fchmod(&ufd, Mode::from_raw_mode(0o755)).map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("fchmod upperdir {} 0755: {e}", upper.display()),
        )
    })?;
    Ok((upper, work))
}

fn cleanup_failed_composefs_attempt(state_dir: &Path, container_dir: &Path, rollback: &[PathBuf]) {
    rollback_mounts(rollback);
    std::fs::remove_file(container_dir.join(COMPOSEFS_IMAGE_MARKER)).ok();
    std::fs::remove_dir(container_dir.join("erofs")).ok();
    std::fs::remove_dir(container_dir.join("objects-idmap")).ok();
    gc_unused_artifacts(state_dir).ok();
}

/// Prepares a ComposeFS/EROFS container rootfs under `container_dir`.
///
/// When `userns_pin` is `Some` (a `hostUsers: false` pod), the read-only EROFS
/// mount and `objects-idmap` data layer are idmapped to the pod's user
/// namespace before mounting overlayfs, while `<container_dir>/{upper,work}`
/// remain non-idmapped host directories with `upper` chowned to
/// `host_start:host_start` (Linux `ovl_fs_type` supports idmapped lower layers
/// with a non-idmapped upper layer; idmapping `workdir`/`upperdir` makes
/// `ovl_make_workdir` under host `creator_cred` fail with `EOVERFLOW` and
/// silently mount read-only).
///
/// Rolls back every newly mounted path on any partial failure.
///
/// # Errors
/// Returns an I/O error on hard failures. Feature-unavailability errnos return
/// `Ok(ComposeFsOutcome::Unavailable(reason))` so the caller can fall back
/// (`Auto`) or fail closed (`ComposeFs`).
pub fn mount_rootfs(
    state_dir: &Path,
    container_dir: &Path,
    layers: &[PathBuf],
    userns_pin: Option<&Path>,
) -> io::Result<ComposeFsOutcome> {
    let userns = userns_pin.map(open_userns_pin).transpose()?;
    let host_start = userns.as_ref().map(|u| u.host_start);
    let erofs_dir = container_dir.join("erofs");
    let merged = container_dir.join("merged");
    std::fs::create_dir_all(&erofs_dir)?;
    std::fs::create_dir_all(&merged)?;
    // Build the EROFS image + blobs and pin its digest in `<container_dir>/composefs-image`
    // atomically under the GC lock so a concurrent GC pass can never delete
    // newly written artifacts before this container finishes mounting.
    let image_path = {
        let _lock = acquire_gc_lock(state_dir)?;
        let path = build_image_cached(state_dir, layers)?;
        if let Some(hex) = image_hex_of(&path) {
            std::fs::write(container_dir.join(COMPOSEFS_IMAGE_MARKER), hex)?;
        }
        path
    };
    let objects_dir = state_dir.join("objects");

    let mut rollback: Vec<PathBuf> = Vec::new();
    let data_dir = if let Some(u) = userns.as_ref() {
        let obj_idmap = container_dir.join("objects-idmap");
        if !is_mount_point(&obj_idmap) {
            if let Err(e) = bind_idmapped_dir(
                &objects_dir,
                &obj_idmap,
                u.fd.as_fd(),
                rustkube_rt::sys::MOUNT_ATTR_RDONLY | rustkube_rt::sys::MOUNT_ATTR_NODEV,
            ) {
                cleanup_failed_composefs_attempt(state_dir, container_dir, &rollback);
                return Err(e);
            }
            rollback.push(obj_idmap.clone());
        }
        obj_idmap
    } else {
        objects_dir
    };
    let (upper, work) = match prepare_upper_work(container_dir, host_start) {
        Ok(pair) => pair,
        Err(e) => {
            cleanup_failed_composefs_attempt(state_dir, container_dir, &rollback);
            return Err(e);
        }
    };

    if !is_mount_point(&erofs_dir) {
        match mount_erofs_file(
            &image_path,
            &erofs_dir,
            userns.as_ref().map(|u| u.fd.as_fd()),
        ) {
            Ok(()) => rollback.push(erofs_dir.clone()),
            Err((msg, errno)) if is_feature_unavailable(errno) => {
                cleanup_failed_composefs_attempt(state_dir, container_dir, &rollback);
                return Ok(ComposeFsOutcome::Unavailable(msg));
            }
            Err((msg, errno)) => {
                cleanup_failed_composefs_attempt(state_dir, container_dir, &rollback);
                return Err(io::Error::new(io::Error::from(errno).kind(), msg));
            }
        }
    }

    if let Err(e) = verify_erofs_mount(&erofs_dir) {
        cleanup_failed_composefs_attempt(state_dir, container_dir, &rollback);
        return Err(e);
    }

    if let Err((msg, errno)) =
        mount_composefs_overlay(&erofs_dir, &data_dir, &upper, &work, &merged)
    {
        cleanup_failed_composefs_attempt(state_dir, container_dir, &rollback);
        if is_feature_unavailable(errno) {
            return Ok(ComposeFsOutcome::Unavailable(msg));
        }
        return Err(io::Error::new(io::Error::from(errno).kind(), msg));
    }
    rollback.push(merged.clone());

    if let Err(e) = verify_overlay_mount(&merged, host_start) {
        cleanup_failed_composefs_attempt(state_dir, container_dir, &rollback);
        return Err(e);
    }

    if let Err(e) = std::fs::write(
        container_dir.join(ROOTFS_BACKEND_MARKER),
        BACKEND_LABEL_COMPOSEFS,
    ) {
        cleanup_failed_composefs_attempt(state_dir, container_dir, &rollback);
        return Err(e);
    }
    Ok(ComposeFsOutcome::Mounted { image_path })
}

/// Mounts standard multi-layer overlayfs at `<container_dir>/merged`, idmapping
/// every read-only lower layer when `userns_pin` is `Some` and keeping
/// `<container_dir>/{upper,work}` non-idmapped with `upper` chowned to
/// `host_start:host_start`.
///
/// # Errors
/// Returns an I/O error if any idmap, ownership, overlayfs mount, or
/// writability verification fails (rolling back newly attached mounts on
/// failure).
pub fn mount_overlay_rootfs(
    container_dir: &Path,
    layers: &[PathBuf],
    userns_pin: Option<&Path>,
    flags: rustkube_oci::MountFlags,
) -> io::Result<()> {
    let userns = userns_pin.map(open_userns_pin).transpose()?;
    let host_start = userns.as_ref().map(|u| u.host_start);
    let merged = container_dir.join("merged");
    std::fs::create_dir_all(&merged)?;
    let mut rollback: Vec<PathBuf> = Vec::new();

    let eff_layers = if let Some(u) = userns.as_ref() {
        let lowers_root = container_dir.join("lowers");
        std::fs::create_dir_all(&lowers_root)?;
        let mut mapped = Vec::with_capacity(layers.len());
        for (i, layer) in layers.iter().enumerate() {
            let dst = lowers_root.join(i.to_string());
            if !is_mount_point(&dst) {
                if let Err(e) = bind_idmapped_dir(
                    layer,
                    &dst,
                    u.fd.as_fd(),
                    rustkube_rt::sys::MOUNT_ATTR_RDONLY | rustkube_rt::sys::MOUNT_ATTR_NODEV,
                ) {
                    rollback_mounts(&rollback);
                    return Err(e);
                }
                rollback.push(dst.clone());
            }
            mapped.push(dst);
        }
        mapped
    } else {
        layers.to_vec()
    };
    let (upper, work) = match prepare_upper_work(container_dir, host_start) {
        Ok(pair) => pair,
        Err(e) => {
            rollback_mounts(&rollback);
            return Err(e);
        }
    };

    let mounted = rustkube_oci::mount_overlayfs_with_options(
        &eff_layers,
        &upper,
        &work,
        &merged,
        rustkube_oci::OverlayMountOptions::with_flags(flags),
    )
    .map_err(|e| {
        rollback_mounts(&rollback);
        io::Error::other(e.to_string())
    })?;
    let _merged = mounted.disarm();
    rollback.push(merged.clone());
    if let Err(e) = verify_overlay_mount(&merged, host_start) {
        rollback_mounts(&rollback);
        return Err(e);
    }
    if let Err(e) = std::fs::write(
        container_dir.join(ROOTFS_BACKEND_MARKER),
        BACKEND_LABEL_OVERLAY,
    ) {
        rollback_mounts(&rollback);
        return Err(e);
    }
    Ok(())
}

/// Unmount ordering abstraction for crash-safe teardown testing.
pub trait MountTable {
    /// Returns `true` if `path` is currently a mount point.
    fn is_mounted(&self, path: &Path) -> bool;
    /// Unmounts `path`.
    ///
    /// # Errors
    /// Returns an I/O error if the unmount fails.
    fn unmount(&mut self, path: &Path) -> io::Result<()>;
}

/// Real Linux mount table backed by `stat()` device-ID check + `umount2`.
pub struct RealMountTable;

impl MountTable for RealMountTable {
    fn is_mounted(&self, path: &Path) -> bool {
        is_mount_point(path)
    }

    fn unmount(&mut self, path: &Path) -> io::Result<()> {
        match rustix::mount::unmount(path, UnmountFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOENT) => Ok(()),
            Err(rustix::io::Errno::BUSY) => {
                rustix::mount::unmount(path, UnmountFlags::DETACH).map_err(io::Error::from)
            }
            Err(e) => Err(e.into()),
        }
    }
}

/// Unmounts `merged` BEFORE `erofs`, `objects-idmap`, `rw`, and `lowers/*`,
/// removes all subdirectories, and removes `container_dir` (and its `pod-uid`
/// marker) LAST so a partial failure stays discoverable and retryable.
///
/// # Errors
/// Returns the first unmount or removal error.
pub fn release_rootfs_with(container_dir: &Path, mounts: &mut impl MountTable) -> io::Result<()> {
    let unmount_all = |p: &Path, mounts: &mut dyn MountTable| -> io::Result<()> {
        for _ in 0..8 {
            if !mounts.is_mounted(p) {
                return Ok(());
            }
            mounts.unmount(p)?;
        }
        if mounts.is_mounted(p) {
            return Err(io::Error::other(format!(
                "mount point {} remained mounted after repeated unmount attempts",
                p.display()
            )));
        }
        Ok(())
    };
    for rel in ["merged", "erofs", "objects-idmap", "rw"] {
        let p = container_dir.join(rel);
        unmount_all(&p, mounts)?;
    }
    let lowers = container_dir.join("lowers");
    if let Ok(rd) = std::fs::read_dir(&lowers) {
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            unmount_all(&p, mounts)?;
        }
    }
    let gone = |r: io::Result<()>| match r {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    };
    for sub in [
        "merged",
        "work",
        "upper",
        "erofs",
        "objects-idmap",
        "rw",
        "lowers",
    ] {
        gone(std::fs::remove_dir_all(container_dir.join(sub)))?;
    }
    gone(std::fs::remove_dir_all(container_dir))
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "rk-composefs-{tag}-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::remove_dir_all(&p).ok();
        std::fs::create_dir_all(&p).expect("mkdir");
        p
    }

    /// Pod-burst start latency: a container create reuses the image built for
    /// the same (immutable) layer set instead of re-hashing every layer file
    /// under the node-wide GC lock, and a memo hit whose image the store no
    /// longer holds is rebuilt.
    #[test]
    fn image_memo_skips_rebuilds_and_revalidates_the_store() {
        let root = scratch("memo");
        let state = root.join("state");
        let layer = root.join("layer");
        std::fs::create_dir_all(layer.join("etc")).unwrap();
        std::fs::write(layer.join("etc/a"), b"one").unwrap();
        let layers = [layer.clone()];
        let first = build_image_cached(&state, &layers).unwrap();
        assert!(memoized_image_intact(&state, &first));
        // A hit never re-walks the layer: an (out-of-contract) in-place edit
        // deep inside it is not observed.
        std::fs::write(layer.join("etc/a"), b"two").unwrap();
        assert_eq!(build_image_cached(&state, &layers).unwrap(), first);
        // GC reclaimed the memoized image: re-validated and rebuilt.
        std::fs::remove_file(&first).unwrap();
        assert!(!memoized_image_intact(&state, &first));
        let rebuilt = build_image_cached(&state, &layers).unwrap();
        assert_ne!(rebuilt, first, "rebuilt from the current layer contents");
        assert!(memoized_image_intact(&state, &rebuilt));
        // A reclaimed object also invalidates the hit.
        let hex = image_hex_of(&rebuilt).unwrap().to_owned();
        let manifest = state.join("images").join(format!("{hex}.blobs"));
        let objects = std::fs::read_to_string(manifest).unwrap();
        let obj = objects.lines().next().expect("one object");
        std::fs::remove_file(state.join("objects").join(&obj[..2]).join(obj)).unwrap();
        assert!(!memoized_image_intact(&state, &rebuilt));
        assert_eq!(build_image_cached(&state, &layers).unwrap(), rebuilt);
        assert!(memoized_image_intact(&state, &rebuilt));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn sha256_matches_fips_180_4_vectors() {
        assert_eq!(
            hex_encode(&sha256_bytes(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256_bytes(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_encode(&sha256_bytes(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn backend_selector_parses_known_values() {
        assert_eq!(RootfsBackend::parse(""), Some(RootfsBackend::Auto));
        assert_eq!(RootfsBackend::parse("auto"), Some(RootfsBackend::Auto));
        assert_eq!(
            RootfsBackend::parse("composefs"),
            Some(RootfsBackend::ComposeFs)
        );
        assert_eq!(
            RootfsBackend::parse("composefs-erofs"),
            Some(RootfsBackend::ComposeFs)
        );
        assert_eq!(
            RootfsBackend::parse("overlay"),
            Some(RootfsBackend::Overlay)
        );
        assert_eq!(RootfsBackend::parse("unknown"), None);
    }

    /// Minimal pure-Rust EROFS v1 parser verifying the binary layout our writer
    /// emits (superblock, extended inodes, sorted dirents, inline xattrs,
    /// chunk-based external files).
    fn read_le_u16(b: &[u8], off: usize) -> u16 {
        u16::from_le_bytes(b.get(off..off + 2).expect("u16").try_into().expect("u16"))
    }
    fn read_le_u32(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(b.get(off..off + 4).expect("u32").try_into().expect("u32"))
    }
    fn read_le_u64(b: &[u8], off: usize) -> u64 {
        u64::from_le_bytes(b.get(off..off + 8).expect("u64").try_into().expect("u64"))
    }

    fn parse_dir(img: &[u8], nid: u64) -> Vec<(String, u64, u8)> {
        let meta_blkaddr = read_le_u32(img, EROFS_SUPER_OFFSET + 40) as usize;
        let off = meta_blkaddr * EROFS_BLOCK_SIZE + (nid as usize) * EROFS_INODE_SLOT_SIZE;
        let i_format = read_le_u16(img, off);
        assert_eq!(i_format, EROFS_INODE_LAYOUT_EXTENDED);
        let i_size = read_le_u64(img, off + 8) as usize;
        let blk = read_le_u32(img, off + 16) as usize;
        let data = img
            .get(blk * EROFS_BLOCK_SIZE..blk * EROFS_BLOCK_SIZE + i_size)
            .expect("dir data");
        let mut out = Vec::new();
        let mut blk_off = 0usize;
        while blk_off < data.len() {
            let blk_end = (blk_off + EROFS_BLOCK_SIZE).min(data.len());
            let slice = data.get(blk_off..blk_end).expect("blk");
            let first_nameoff = read_le_u16(slice, 8) as usize;
            let count = first_nameoff / EROFS_DIRENT_SIZE;
            for i in 0..count {
                let d_nid = read_le_u64(slice, i * EROFS_DIRENT_SIZE);
                let nameoff = read_le_u16(slice, i * EROFS_DIRENT_SIZE + 8) as usize;
                let ftype = *slice.get(i * EROFS_DIRENT_SIZE + 10).expect("ftype");
                let next_off = if i + 1 < count {
                    read_le_u16(slice, (i + 1) * EROFS_DIRENT_SIZE + 8) as usize
                } else {
                    slice.len()
                };
                let raw = slice.get(nameoff..next_off).expect("name");
                let trimmed = raw
                    .iter()
                    .position(|&c| c == 0)
                    .map_or(raw, |z| raw.get(..z).expect("trim"));
                out.push((String::from_utf8_lossy(trimmed).into_owned(), d_nid, ftype));
            }
            blk_off += EROFS_BLOCK_SIZE;
        }
        out
    }

    fn parse_xattrs(img: &[u8], nid: u64) -> Vec<(u8, String, Vec<u8>)> {
        let meta_blkaddr = read_le_u32(img, EROFS_SUPER_OFFSET + 40) as usize;
        let off = meta_blkaddr * EROFS_BLOCK_SIZE + (nid as usize) * EROFS_INODE_SLOT_SIZE;
        let icount = read_le_u16(img, off + 2) as usize;
        if icount == 0 {
            return Vec::new();
        }
        let body_len = EROFS_XATTR_IBODY_HEADER_SIZE + (icount - 1) * 4;
        let xbuf = img
            .get(off + EROFS_INODE_EXT_SIZE..off + EROFS_INODE_EXT_SIZE + body_len)
            .expect("xbuf");
        let mut cur = EROFS_XATTR_IBODY_HEADER_SIZE;
        let mut out = Vec::new();
        while cur < xbuf.len() {
            let nlen = usize::from(*xbuf.get(cur).expect("nlen"));
            let idx = *xbuf.get(cur + 1).expect("idx");
            let vlen = usize::from(read_le_u16(xbuf, cur + 2));
            let name = String::from_utf8_lossy(xbuf.get(cur + 4..cur + 4 + nlen).expect("name"))
                .into_owned();
            let val = xbuf
                .get(cur + 4 + nlen..cur + 4 + nlen + vlen)
                .expect("val")
                .to_vec();
            out.push((idx, name, val));
            cur = align_up(cur + 4 + nlen + vlen, 4);
        }
        out
    }

    #[test]
    fn erofs_builder_flattens_layers_whiteouts_opaque_hardlinks_and_objects() {
        let root = scratch("build");
        let state = root.join("state");
        let base = root.join("layer-base");
        let top = root.join("layer-top");

        std::fs::create_dir_all(base.join("etc")).unwrap();
        std::fs::create_dir_all(base.join("olddir")).unwrap();
        std::fs::write(base.join("etc/keep.txt"), b"hello composefs").unwrap();
        std::fs::write(base.join("etc/remove-me"), b"gone").unwrap();
        std::fs::write(base.join("etc/empty"), b"").unwrap();
        std::fs::write(base.join("olddir/stale"), b"opaque-wiped").unwrap();
        std::os::unix::fs::symlink("keep.txt", base.join("etc/link")).unwrap();

        std::fs::create_dir_all(top.join("etc")).unwrap();
        std::fs::create_dir_all(top.join("olddir")).unwrap();
        // OCI whiteout removes `etc/remove-me`.
        std::fs::write(top.join("etc/.wh.remove-me"), b"").unwrap();
        // Opaque dir wipes `olddir/stale` and adds `olddir/fresh`.
        std::fs::write(top.join("olddir/.wh..wh..opq"), b"").unwrap();
        std::fs::write(top.join("olddir/fresh"), b"new-content").unwrap();
        // Hardlink inside `top` layer shares one EROFS NID.
        std::fs::write(top.join("etc/hl1"), b"shared-payload").unwrap();
        std::fs::hard_link(top.join("etc/hl1"), top.join("etc/hl2")).unwrap();

        // Layers are topmost-first (OCI / ImageRef convention).
        let img_path = build_image_from_layers(&state, &[top, base]).expect("build erofs");
        assert!(img_path.exists());
        let img = std::fs::read(&img_path).unwrap();
        assert_eq!(img.len() % EROFS_BLOCK_SIZE, 0);
        assert_eq!(read_le_u32(&img, EROFS_SUPER_OFFSET), EROFS_SUPER_MAGIC_V1);
        assert_eq!(
            img.get(EROFS_SUPER_OFFSET + 12).copied(),
            Some(EROFS_BLKSZBITS)
        );
        assert_eq!(read_le_u16(&img, EROFS_SUPER_OFFSET + 14), 0); // root_nid

        let root_ents = parse_dir(&img, 0);
        let root_names: Vec<&str> = root_ents.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(root_names, vec![".", "..", "etc", "olddir"]);

        let etc_nid = root_ents.iter().find(|e| e.0 == "etc").unwrap().1;
        let etc_ents = parse_dir(&img, etc_nid);
        let etc_names: Vec<&str> = etc_ents.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(
            etc_names,
            vec![".", "..", "empty", "hl1", "hl2", "keep.txt", "link"]
        );
        // Hardlinks share the same NID and have nlink == 2.
        let hl1_nid = etc_ents.iter().find(|e| e.0 == "hl1").unwrap().1;
        let hl2_nid = etc_ents.iter().find(|e| e.0 == "hl2").unwrap().1;
        assert_eq!(hl1_nid, hl2_nid);
        let hl_off = EROFS_BLOCK_SIZE + (hl1_nid as usize) * EROFS_INODE_SLOT_SIZE;
        assert_eq!(read_le_u32(&img, hl_off + 44), 2, "hardlink nlink");

        // Regular non-empty file has CHUNK_BASED + metacopy + redirect to object store.
        let keep_nid = etc_ents.iter().find(|e| e.0 == "keep.txt").unwrap().1;
        let keep_off = EROFS_BLOCK_SIZE + (keep_nid as usize) * EROFS_INODE_SLOT_SIZE;
        assert_eq!(
            read_le_u16(&img, keep_off),
            EROFS_INODE_LAYOUT_EXTENDED | (EROFS_INODE_CHUNK_BASED << 1)
        );
        assert_eq!(read_le_u64(&img, keep_off + 8), 15);
        let xattrs = parse_xattrs(&img, keep_nid);
        assert!(
            xattrs
                .iter()
                .any(|(i, n, v)| *i == EROFS_XATTR_INDEX_TRUSTED
                    && n == "overlay.metacopy"
                    && v.is_empty())
        );
        let redir = xattrs
            .iter()
            .find(|(i, n, _)| *i == EROFS_XATTR_INDEX_TRUSTED && n == "overlay.redirect")
            .expect("redirect xattr");
        let expected_hex = hex_encode(&sha256_bytes(b"hello composefs"));
        let prefix = expected_hex.get(..2).expect("prefix");
        let expected_redir = format!("/{prefix}/{expected_hex}");
        assert_eq!(String::from_utf8_lossy(&redir.2), expected_redir);
        // Object exists in content-addressed store and is read-only (0444).
        let obj = state.join("objects").join(prefix).join(&expected_hex);
        assert_eq!(std::fs::read(&obj).unwrap(), b"hello composefs");
        assert_eq!(std::fs::metadata(&obj).unwrap().mode() & 0o777, 0o444);

        // Empty regular file is FLAT_PLAIN with no xattrs.
        let empty_nid = etc_ents.iter().find(|e| e.0 == "empty").unwrap().1;
        let empty_off = EROFS_BLOCK_SIZE + (empty_nid as usize) * EROFS_INODE_SLOT_SIZE;
        assert_eq!(read_le_u16(&img, empty_off), EROFS_INODE_LAYOUT_EXTENDED);
        assert_eq!(read_le_u16(&img, empty_off + 2), 0);

        // Opaque dir wiped `stale` and kept `fresh`.
        let olddir_nid = root_ents.iter().find(|e| e.0 == "olddir").unwrap().1;
        let olddir_ents = parse_dir(&img, olddir_nid);
        let olddir_names: Vec<&str> = olddir_ents.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(olddir_names, vec![".", "..", "fresh"]);

        // Rebuilding the exact same layers deduplicates to the exact same image path.
        let img_path2 =
            build_image_from_layers(&state, &[root.join("layer-top"), root.join("layer-base")])
                .unwrap();
        assert_eq!(img_path, img_path2);

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn release_rootfs_unmounts_merged_before_erofs_and_preserves_marker_on_failure() {
        struct FakeMounts {
            mounted: std::collections::HashSet<PathBuf>,
            unmounted: Vec<PathBuf>,
            fail_on: Option<PathBuf>,
        }
        impl MountTable for FakeMounts {
            fn is_mounted(&self, path: &Path) -> bool {
                self.mounted.contains(path)
            }
            fn unmount(&mut self, path: &Path) -> io::Result<()> {
                if self.fail_on.as_deref() == Some(path) {
                    return Err(io::Error::other("injected EBUSY"));
                }
                self.mounted.remove(path);
                self.unmounted.push(path.to_path_buf());
                Ok(())
            }
        }

        let root = scratch("release");
        let cdir = root.join("ctr-1");
        for sub in ["merged", "work", "upper", "erofs"] {
            std::fs::create_dir_all(cdir.join(sub)).unwrap();
        }
        std::fs::write(cdir.join("pod-uid"), "pod-1").unwrap();
        std::fs::write(cdir.join(ROOTFS_BACKEND_MARKER), BACKEND_LABEL_COMPOSEFS).unwrap();

        // Failure while unmounting `merged` leaves `erofs` mounted and `pod-uid` intact.
        let mut fm = FakeMounts {
            mounted: [cdir.join("merged"), cdir.join("erofs")]
                .into_iter()
                .collect(),
            unmounted: Vec::new(),
            fail_on: Some(cdir.join("merged")),
        };
        assert!(release_rootfs_with(&cdir, &mut fm).is_err());
        assert!(
            cdir.join("pod-uid").exists(),
            "pod-uid marker kept for retry"
        );
        assert!(fm.mounted.contains(&cdir.join("erofs")));

        // Retry succeeds: `merged` is unmounted strictly BEFORE `erofs`, then dir is gone.
        fm.fail_on = None;
        release_rootfs_with(&cdir, &mut fm).expect("retry release");
        assert_eq!(fm.unmounted, vec![cdir.join("merged"), cdir.join("erofs")]);
        assert!(!cdir.exists());

        // Idempotent when already removed.
        release_rootfs_with(&cdir, &mut fm).expect("idempotent release");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn release_rootfs_unmounts_idmapped_rw_objects_and_lowers_after_merged() {
        struct FakeMounts {
            mounted: std::collections::HashSet<PathBuf>,
            unmounted: Vec<PathBuf>,
        }
        impl MountTable for FakeMounts {
            fn is_mounted(&self, path: &Path) -> bool {
                self.mounted.contains(path)
            }
            fn unmount(&mut self, path: &Path) -> io::Result<()> {
                self.mounted.remove(path);
                self.unmounted.push(path.to_path_buf());
                Ok(())
            }
        }

        let root = scratch("release-idmap");
        let cdir = root.join("ctr-userns");
        for sub in [
            "merged",
            "erofs",
            "objects-idmap",
            "rw/upper",
            "rw/work",
            "lowers/0",
            "lowers/1",
        ] {
            std::fs::create_dir_all(cdir.join(sub)).unwrap();
        }
        let mut fm = FakeMounts {
            mounted: [
                cdir.join("merged"),
                cdir.join("erofs"),
                cdir.join("objects-idmap"),
                cdir.join("rw"),
                cdir.join("lowers/0"),
                cdir.join("lowers/1"),
            ]
            .into_iter()
            .collect(),
            unmounted: Vec::new(),
        };
        release_rootfs_with(&cdir, &mut fm).expect("release idmapped rootfs");
        assert_eq!(
            fm.unmounted,
            vec![
                cdir.join("merged"),
                cdir.join("erofs"),
                cdir.join("objects-idmap"),
                cdir.join("rw"),
                cdir.join("lowers/0"),
                cdir.join("lowers/1"),
            ]
        );
        assert!(fm.mounted.is_empty());
        assert!(!cdir.exists());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn overlay_mount_flags_require_nodev_and_reject_rdonly() {
        check_overlay_mount_flags(StatVfsMountFlags::NODEV).expect("rw nodev overlay passes");
        let ro_err =
            check_overlay_mount_flags(StatVfsMountFlags::NODEV | StatVfsMountFlags::RDONLY)
                .unwrap_err();
        assert!(
            ro_err.to_string().contains("SB_RDONLY"),
            "unexpected error: {ro_err}"
        );
        let nodev_err = check_overlay_mount_flags(StatVfsMountFlags::empty()).unwrap_err();
        assert!(
            nodev_err.to_string().contains("ST_NODEV"),
            "unexpected error: {nodev_err}"
        );
    }

    #[test]
    fn overlay_root_owner_enforces_userns_host_start() {
        check_overlay_root_owner(0, 0, None).expect("host-userns accepts 0:0");
        check_overlay_root_owner(65_536, 65_536, Some(65_536)).expect("matching host_start passes");
        assert!(check_overlay_root_owner(0, 0, Some(65_536)).is_err());
        assert!(check_overlay_root_owner(65_536, 0, Some(65_536)).is_err());
        assert!(check_overlay_root_owner(0, 65_536, Some(65_536)).is_err());
    }

    #[test]
    fn open_userns_pin_fails_closed_without_valid_map_or_nsfs_pin() {
        let root = scratch("userns-pin-fail-closed");
        let pin = root.join(rustkube_rt::userns::USERNS_PIN_NAME);
        std::fs::write(&pin, b"").unwrap();
        // Missing userns.map must fail closed.
        let e1 = open_userns_pin(&pin).unwrap_err();
        assert!(e1.to_string().contains("userns.map"), "{e1}");
        // Valid userns.map with a plain regular file (not an nsfs pin) must fail closed.
        rustkube_rt::userns::write_sandbox_map_file(
            &root,
            rustkube_rt::api::UserNsMapping {
                host_start: 65_536,
                length: 65_536,
            },
        )
        .unwrap();
        let e2 = open_userns_pin(&pin).unwrap_err();
        assert!(e2.to_string().contains("nsfs"), "{e2}");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn prepare_upper_work_uses_plain_dirs_not_rw_submount() {
        let root = scratch("upper-work");
        let cdir = root.join("ctr-0");
        let (upper, work) = prepare_upper_work(&cdir, None).expect("prepare upper/work");
        assert_eq!(upper, cdir.join("upper"));
        assert_eq!(work, cdir.join("work"));
        assert!(upper.is_dir());
        assert!(work.is_dir());
        assert!(!cdir.join("rw").exists());
        assert_eq!(
            std::fs::metadata(&upper).unwrap().permissions().mode() & 0o777,
            0o755
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn prepare_upper_work_sets_upper_0755_without_widening_enclosing_dirs() {
        let root = scratch("upper-work-umask");
        let cdir = root.join("ctr-0");
        let upper_pre = cdir.join("upper");
        let work_pre = cdir.join("work");
        std::fs::create_dir_all(&upper_pre).unwrap();
        std::fs::create_dir_all(&work_pre).unwrap();
        // Simulate restrictive parent umask (077) creating 0700 directories.
        std::fs::set_permissions(&cdir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&upper_pre, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&work_pre, std::fs::Permissions::from_mode(0o700)).unwrap();

        let (upper, work) = prepare_upper_work(&cdir, None).expect("prepare upper/work");
        assert_eq!(
            std::fs::metadata(&upper).unwrap().permissions().mode() & 0o777,
            0o755,
            "upper (container root `/`) must be 0755 for non-root workloads"
        );
        assert_eq!(
            std::fs::metadata(&cdir).unwrap().permissions().mode() & 0o777,
            0o700,
            "enclosing container_dir must stay private"
        );
        assert_eq!(
            std::fs::metadata(&work).unwrap().permissions().mode() & 0o777,
            0o700,
            "overlay work dir must stay private"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    fn dir_bytes(dir: &Path) -> u64 {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return 0;
        };
        let mut total = 0u64;
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                total += dir_bytes(&p);
            } else if let Ok(m) = ent.metadata() {
                total += m.len();
            }
        }
        total
    }

    /// Blocker 8 regression: ComposeFS blobs and EROFS images are reclaimed by
    /// `gc_unused_artifacts` (keeping live containers' images and shared blobs
    /// intact) and cleaned up immediately on overlay fallback / teardown.
    #[test]
    fn composefs_gc_reclaims_unused_blobs_images_and_overlay_fallback_artifacts() {
        let root = scratch("composefs-gc");
        let state = root.join("state");
        let layer_shared = root.join("layer-shared");
        let layer_a = root.join("layer-a");
        let layer_b = root.join("layer-b");
        std::fs::create_dir_all(&layer_shared).unwrap();
        std::fs::create_dir_all(&layer_a).unwrap();
        std::fs::create_dir_all(&layer_b).unwrap();
        std::fs::write(layer_shared.join("shared.bin"), [0x11u8; 4096]).unwrap();
        std::fs::write(layer_a.join("only-a.bin"), [0x22u8; 8192]).unwrap();
        std::fs::write(layer_b.join("only-b.bin"), [0x33u8; 12288]).unwrap();

        let img_a = build_image_from_layers(&state, &[layer_a, layer_shared.clone()]).unwrap();
        let img_b = build_image_from_layers(&state, &[layer_b, layer_shared]).unwrap();
        let hex_a = image_hex_of(&img_a).unwrap().to_owned();
        let hex_b = image_hex_of(&img_b).unwrap().to_owned();

        // Pin container A to `img_a`; leave `img_b` unreferenced (like an unused
        // or torn-down container / overlay fallback).
        let ctr_a = state.join("containers/ctr-a");
        std::fs::create_dir_all(&ctr_a).unwrap();
        std::fs::write(ctr_a.join(COMPOSEFS_IMAGE_MARKER), &hex_a).unwrap();

        let before_bytes = dir_bytes(&state.join("objects")) + dir_bytes(&state.join("images"));
        let removed = gc_unused_artifacts(&state).unwrap();
        assert!(
            removed >= 3,
            "expected img_b .erofs + .blobs + only-b blob removed, got {removed}"
        );
        assert!(img_a.exists(), "live container image must survive GC");
        assert!(
            !img_b.exists(),
            "unreferenced EROFS image must be reclaimed"
        );
        assert!(
            !state.join("images").join(format!("{hex_b}.blobs")).exists(),
            "unreferenced .blobs manifest must be reclaimed"
        );
        let after_partial = dir_bytes(&state.join("objects")) + dir_bytes(&state.join("images"));
        assert!(
            after_partial < before_bytes,
            "state bytes must shrink after reclaiming unused image ({after_partial} vs {before_bytes})"
        );
        // Shared blob referenced by live container A must remain intact.
        let shared_hex = hex_encode(&sha256_bytes(&[0x11u8; 4096]));
        assert!(
            state
                .join("objects")
                .join(shared_hex.get(..2).unwrap())
                .join(&shared_hex)
                .exists(),
            "shared blob still referenced by live container A must survive GC"
        );

        // Simulate overlay fallback / teardown of container A: cleanup removes
        // its marker and reclaims ALL remaining ComposeFS images and blobs.
        cleanup_failed_composefs_attempt(&state, &ctr_a, &[]);
        assert_eq!(
            dir_bytes(&state.join("objects")),
            0,
            "all ComposeFS objects must be reclaimed when no ComposeFS container remains"
        );
        assert_eq!(
            dir_bytes(&state.join("images")),
            0,
            "all ComposeFS EROFS images must be reclaimed when no ComposeFS container remains"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    fn set_mtime(p: &Path, t: std::time::SystemTime) {
        std::fs::File::open(p)
            .and_then(|f| f.set_modified(t))
            .unwrap_or_else(|e| panic!("set mtime of {}: {e}", p.display()));
    }

    fn object_path(state: &Path, content: &[u8]) -> PathBuf {
        let hex = hex_encode(&sha256_bytes(content));
        state.join("objects").join(hex.get(..2).unwrap()).join(&hex)
    }

    /// R4 blocker 3 regression: a backward wall-clock step between building
    /// an image and setting up the pre-R3 (marker-less) container that
    /// mounts it leaves the live image's `mtime` AFTER the container's
    /// timestamps. GC must never use `mtime` to decide what such a container
    /// may reference: while its image cannot be identified from its actual
    /// mount, every image and blob is retained — including ones that look
    /// "newer" than the container. Once it is gone, GC reclaims normally.
    #[test]
    fn composefs_gc_keeps_everything_for_unpinned_legacy_container_despite_clock_jump() {
        use std::time::{Duration, SystemTime};

        let root = scratch("composefs-gc-clock-jump");
        let state = root.join("state");
        let mk_layer = |name: &str, file: &str, content: &[u8]| {
            let l = root.join(name);
            std::fs::create_dir_all(&l).unwrap();
            std::fs::write(l.join(file), content).unwrap();
            l
        };
        let shared = [0x51u8; 4096];
        let only_legacy = [0x52u8; 8192];
        let only_retired = [0x53u8; 12288];
        let only_live = [0x54u8; 2048];
        let l_shared = mk_layer("l-shared", "shared.bin", &shared);
        let l_legacy = mk_layer("l-legacy", "legacy.bin", &only_legacy);
        let l_retired = mk_layer("l-retired", "retired.bin", &only_retired);
        let l_live = mk_layer("l-live", "live.bin", &only_live);

        let now = SystemTime::now();
        // The clock stepped back one hour after the image was built: the
        // image (and its blobs) carry the pre-step time, the container the
        // post-step time.
        let t_image = now + Duration::from_secs(3600);
        let t_legacy_ctr = now;

        // 1. Pre-R3 image (no `.blobs` manifest), built before the step.
        let img_legacy = build_image_from_layers(&state, &[l_legacy, l_shared.clone()]).unwrap();
        let hex_legacy = image_hex_of(&img_legacy).unwrap().to_owned();
        std::fs::remove_file(state.join("images").join(format!("{hex_legacy}.blobs"))).unwrap();
        set_mtime(&img_legacy, t_image);
        for c in [&shared[..], &only_legacy[..]] {
            set_mtime(&object_path(&state, c), t_image);
        }

        // 2. The running pre-R3 container: composefs backend marker, no
        //    `composefs-image` marker, no identifiable EROFS mount, set up
        //    "before" its image according to the stepped-back clock.
        let ctr_legacy = state.join("containers/ctr-legacy");
        std::fs::create_dir_all(ctr_legacy.join("work")).unwrap();
        std::fs::write(
            ctr_legacy.join(ROOTFS_BACKEND_MARKER),
            BACKEND_LABEL_COMPOSEFS,
        )
        .unwrap();
        std::fs::write(ctr_legacy.join("pod-uid"), "pod-legacy").unwrap();
        for p in [
            ctr_legacy.join(ROOTFS_BACKEND_MARKER),
            ctr_legacy.join("work"),
            ctr_legacy.clone(),
        ] {
            set_mtime(&p, t_legacy_ctr);
        }
        assert!(
            std::fs::metadata(&img_legacy).unwrap().modified().unwrap()
                > std::fs::metadata(&ctr_legacy).unwrap().modified().unwrap(),
            "the live image looks newer than the container mounting it"
        );

        // 3. A retired post-R3 image and a live marker-pinned post-R3 pod.
        let img_retired = build_image_from_layers(&state, &[l_retired, l_shared.clone()]).unwrap();
        let hex_retired = image_hex_of(&img_retired).unwrap().to_owned();
        let img_live = build_image_from_layers(&state, &[l_live, l_shared]).unwrap();
        let hex_live = image_hex_of(&img_live).unwrap().to_owned();
        let ctr_live = state.join("containers/ctr-live");
        std::fs::create_dir_all(&ctr_live).unwrap();
        std::fs::write(ctr_live.join(COMPOSEFS_IMAGE_MARKER), &hex_live).unwrap();

        // Unidentifiable legacy container: nothing is reclaimed.
        assert_eq!(gc_unused_artifacts(&state).unwrap(), 0);
        for img in [&img_legacy, &img_retired, &img_live] {
            assert!(img.exists(), "{} must survive GC", img.display());
        }
        for c in [
            &shared[..],
            &only_legacy[..],
            &only_retired[..],
            &only_live[..],
        ] {
            assert!(object_path(&state, c).exists(), "every blob kept");
        }

        // The legacy container is gone: retired + legacy images and their
        // unique blobs are reclaimed; the live pod keeps its image + blobs.
        std::fs::remove_dir_all(&ctr_legacy).unwrap();
        let removed = gc_unused_artifacts(&state).unwrap();
        assert!(removed >= 5, "legacy/retired images + blobs, got {removed}");
        assert!(!img_legacy.exists() && !img_retired.exists());
        assert!(
            !state
                .join("images")
                .join(format!("{hex_retired}.blobs"))
                .exists()
        );
        assert!(!object_path(&state, &only_legacy).exists());
        assert!(!object_path(&state, &only_retired).exists());
        assert!(img_live.exists());
        assert!(object_path(&state, &only_live).exists());
        assert!(object_path(&state, &shared).exists());
        assert_eq!(gc_unused_artifacts(&state).unwrap(), 0);
        std::fs::remove_dir_all(&root).ok();
    }

    /// A legacy container's image is identified from the mount it actually
    /// has (mount ID → `/proc/self/mountinfo` source), never from mtimes.
    #[test]
    fn erofs_mount_source_identifies_legacy_image() {
        let hex = "ab".repeat(32);
        let info = format!(
            "21 1 0:20 / / rw shared:1 - ext4 /dev/sda1 rw\n\
             97 21 0:51 / /var/lib/rk/containers/c1/erofs ro,relatime shared:9 - erofs \
             /var/lib/rk/images/{hex}.erofs ro,user_xattr\n\
             98 21 0:52 / /var/lib/rk/containers/c2/erofs ro - erofs /var/lib/rk/images/x.erofs ro\n\
             99 21 0:53 / /var/lib/rk/containers/c3/merged rw - overlay overlay rw\n"
        );
        let info = info.as_bytes();
        assert_eq!(erofs_image_hex_from_mountinfo(info, 97), Some(hex));
        assert_eq!(
            erofs_image_hex_from_mountinfo(info, 98),
            None,
            "not a digest"
        );
        assert_eq!(erofs_image_hex_from_mountinfo(info, 99), None, "not erofs");
        assert_eq!(erofs_image_hex_from_mountinfo(info, 21), None, "not erofs");
        assert_eq!(
            erofs_image_hex_from_mountinfo(info, 7),
            None,
            "no such mount"
        );
        // No mount at `erofs/`: not identifiable (GC stays conservative).
        let root = scratch("composefs-unmounted-legacy");
        std::fs::create_dir_all(root.join("erofs")).unwrap();
        assert_eq!(legacy_mounted_image(&root), None);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn gc_unused_artifacts_evicts_reclaimed_images_from_memo() {
        let root = scratch("composefs-gc-memo");
        let state = root.join("state");
        let layer = root.join("layer");
        std::fs::create_dir_all(&layer).unwrap();
        std::fs::write(layer.join("hello"), b"hi").unwrap();

        let img = build_image_cached(&state, std::slice::from_ref(&layer)).unwrap();
        let key = image_memo_key(&state, std::slice::from_ref(&layer)).unwrap();
        assert!(image_memo().contains_key(&key));
        assert!(img.is_file());

        // No live containers pin `img`: GC removes it and evicts its memo entry.
        assert!(gc_unused_artifacts(&state).unwrap() > 0);
        assert!(!img.exists());
        assert!(
            !image_memo().contains_key(&key),
            "GC must evict reclaimed images from the process-global composefs memo"
        );
        std::fs::remove_dir_all(&root).ok();
    }
}
