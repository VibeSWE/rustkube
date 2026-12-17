//! The crate's single audited kernel adapter: raw `bpf(2)` and `SO_NETNS_COOKIE` syscalls.
//!
//! This is the only module allowed `unsafe` (`unsafe_code = "deny"` at
//! package level, `#![forbid(unsafe_code)]` in every other module). Each
//! wrapper builds a zero-padded `union bpf_attr` image whose embedded
//! pointers are derived from borrows that outlive the syscall, and checks
//! buffer lengths before the call so the kernel never reads or writes past
//! a Rust buffer. Everything above this module is safe Rust.

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

/// `BPF_MAP_CREATE`.
const BPF_MAP_CREATE: u32 = 0;
/// `BPF_MAP_LOOKUP_ELEM`.
const BPF_MAP_LOOKUP_ELEM: u32 = 1;
/// `BPF_MAP_UPDATE_ELEM`.
const BPF_MAP_UPDATE_ELEM: u32 = 2;
/// `BPF_MAP_DELETE_ELEM`.
const BPF_MAP_DELETE_ELEM: u32 = 3;
/// `BPF_MAP_GET_NEXT_KEY`.
const BPF_MAP_GET_NEXT_KEY: u32 = 4;
/// `BPF_PROG_LOAD`.
const BPF_PROG_LOAD: u32 = 5;
/// `BPF_OBJ_PIN` (pin a map / link fd at a bpffs path).
const BPF_OBJ_PIN: u32 = 6;
/// `BPF_OBJ_GET` (reopen a pinned bpffs object).
const BPF_OBJ_GET: u32 = 7;
/// `BPF_OBJ_GET_INFO_BY_FD`.
const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;
/// `BPF_BTF_LOAD` (needed to supply key/value BTF types for `BPF_MAP_TYPE_SK_STORAGE`).
const BPF_BTF_LOAD: u32 = 18;
/// `BPF_LINK_CREATE` (Linux >= 5.7: the link detaches when its fd closes,
/// so a crashed proxy never leaves programs attached to stale maps).
const BPF_LINK_CREATE: u32 = 28;
/// `BPF_LINK_UPDATE` (atomically swap the program behind a link, Linux >= 5.7).
const BPF_LINK_UPDATE: u32 = 29;

/// Linux `SO_NETNS_COOKIE` (`include/uapi/asm-generic/socket.h`, Linux >= 5.7).
const SO_NETNS_COOKIE: libc::c_int = 71;

/// Size of the `union bpf_attr` image passed to the kernel (zero tail).
const ATTR_BYTES: usize = 128;

/// Zero-initialised, 8-byte aligned `union bpf_attr` image.
#[repr(C, align(8))]
struct BpfAttr([u8; ATTR_BYTES]);

const _: () = assert!(core::mem::size_of::<BpfAttr>() == ATTR_BYTES);
const _: () = assert!(core::mem::align_of::<BpfAttr>() == 8);

impl BpfAttr {
    const fn new() -> Self {
        Self([0; ATTR_BYTES])
    }

    fn put(&mut self, off: usize, bytes: &[u8]) {
        if let Some(dst) = self.0.get_mut(off..off.saturating_add(bytes.len())) {
            dst.copy_from_slice(bytes);
        }
    }

    fn put_u32(&mut self, off: usize, v: u32) {
        self.put(off, &v.to_ne_bytes());
    }

    fn put_u64(&mut self, off: usize, v: u64) {
        self.put(off, &v.to_ne_bytes());
    }

    fn put_ptr(&mut self, off: usize, p: *const u8) {
        self.put_u64(off, p as usize as u64);
    }
}

/// Issues `bpf(cmd, attr, sizeof(attr))`.
#[allow(unsafe_code)]
fn sys_bpf(cmd: u32, attr: &mut BpfAttr) -> io::Result<i64> {
    // SAFETY: `attr` is a live, exclusively borrowed 128-byte buffer that the
    // kernel reads (and for some commands writes) only within `ATTR_BYTES`.
    // Every pointer stored inside it was derived by the calling wrapper from
    // a borrow that is still alive for the whole duration of this call, with
    // its length validated against what the kernel will access.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            libc::c_long::from(cmd),
            attr.0.as_mut_ptr(),
            libc::c_ulong::try_from(ATTR_BYTES).unwrap_or(0),
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

/// Wraps a freshly returned fd.
#[allow(unsafe_code)]
fn own_fd(ret: i64) -> io::Result<OwnedFd> {
    let fd = i32::try_from(ret).map_err(io::Error::other)?;
    // SAFETY: `fd` was just returned by a successful syscall that creates a
    // new file descriptor; nothing else owns or closes it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fd_u32(fd: BorrowedFd<'_>) -> u32 {
    u32::try_from(fd.as_raw_fd()).unwrap_or(u32::MAX)
}

/// Returns the calling thread's kernel network-namespace cookie
/// (`getsockopt(SOL_SOCKET, SO_NETNS_COOKIE)`), matching
/// `bpf_get_netns_cookie(ctx)` for sockets in this network namespace.
#[allow(unsafe_code)]
pub(crate) fn current_netns_cookie() -> io::Result<u64> {
    // SAFETY: creates a fresh datagram socket fd with CLOEXEC and no pointers.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let sock = own_fd(i64::from(raw))?;
    let mut cookie: u64 = 0;
    let mut len: libc::socklen_t =
        libc::socklen_t::try_from(core::mem::size_of::<u64>()).unwrap_or(8);
    // SAFETY: `sock` is a live open socket fd; `cookie` is a writable 8-byte
    // aligned local and `len` is initialised to `sizeof(cookie)`.
    let ret = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_NETNS_COOKIE,
            (&raw mut cookie).cast(),
            &raw mut len,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(cookie)
    }
}

/// `BPF_BTF_LOAD`: uploads a minimal BTF blob to the kernel and returns its fd.
pub(crate) fn btf_load(btf: &[u8]) -> io::Result<OwnedFd> {
    let size = u32::try_from(btf.len()).map_err(io::Error::other)?;
    let mut attr = BpfAttr::new();
    attr.put_ptr(0, btf.as_ptr());
    attr.put_u32(16, size);
    own_fd(sys_bpf(BPF_BTF_LOAD, &mut attr)?)
}

/// Typed BPF map file descriptor carrying the kernel-authoritative
/// `(key_size, value_size)` pair verified at creation or via
/// `BPF_OBJ_GET_INFO_BY_FD`.
///
/// Every map operation validates slice lengths against `(key_size, value_size)`
/// inside this audited `sys` module before issuing `bpf(2)`, so safe callers
/// can never pass an undersized buffer for the kernel to read or write past.
#[derive(Debug)]
pub(crate) struct BpfMapFd {
    fd: OwnedFd,
    key_size: usize,
    value_size: usize,
}

impl AsFd for BpfMapFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl AsRawFd for BpfMapFd {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.fd.as_raw_fd()
    }
}

impl BpfMapFd {
    fn check_key(&self, key: &[u8]) -> io::Result<()> {
        if key.len() == self.key_size {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(libc::EINVAL))
        }
    }

    fn check_value(&self, value: &[u8]) -> io::Result<()> {
        if value.len() == self.value_size {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(libc::EINVAL))
        }
    }

    /// Wraps a pinned map fd reopened via [`obj_get`], querying
    /// `BPF_OBJ_GET_INFO_BY_FD` to bind the kernel's authoritative
    /// `(key_size, value_size)`.
    pub(crate) fn from_pinned_fd(fd: OwnedFd) -> io::Result<Self> {
        // `struct bpf_map_info` layout: type@0, id@4, key_size@8, value_size@12.
        let mut info = [0u8; 32];
        let written = obj_info(fd.as_fd(), &mut info)?;
        if written < 16 {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let key_bytes: [u8; 4] = info
            .get(8..12)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        let val_bytes: [u8; 4] = info
            .get(12..16)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        let key_size = usize::try_from(u32::from_ne_bytes(key_bytes))
            .map_err(|_err| io::Error::from_raw_os_error(libc::EINVAL))?;
        let value_size = usize::try_from(u32::from_ne_bytes(val_bytes))
            .map_err(|_err| io::Error::from_raw_os_error(libc::EINVAL))?;
        if key_size == 0 || value_size == 0 {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        Ok(Self {
            fd,
            key_size,
            value_size,
        })
    }

    /// `BPF_MAP_UPDATE_ELEM` (`BPF_ANY`) after verifying `key` and `value`
    /// match this map's exact kernel-enforced sizes.
    pub(crate) fn update(&self, key: &[u8], value: &[u8]) -> io::Result<()> {
        self.check_key(key)?;
        self.check_value(value)?;
        let mut attr = BpfAttr::new();
        attr.put_u32(0, fd_u32(self.fd.as_fd()));
        attr.put_ptr(8, key.as_ptr());
        attr.put_ptr(16, value.as_ptr());
        attr.put_u64(24, 0);
        sys_bpf(BPF_MAP_UPDATE_ELEM, &mut attr).map(drop)
    }

    /// `BPF_MAP_LOOKUP_ELEM` into `value` after verifying `key` and `value`
    /// match this map's exact kernel-enforced sizes.
    pub(crate) fn lookup(&self, key: &[u8], value: &mut [u8]) -> io::Result<bool> {
        self.check_key(key)?;
        self.check_value(value)?;
        let mut attr = BpfAttr::new();
        attr.put_u32(0, fd_u32(self.fd.as_fd()));
        attr.put_ptr(8, key.as_ptr());
        attr.put_ptr(16, value.as_mut_ptr());
        match sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut attr) {
            Ok(_) => Ok(true),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// `BPF_MAP_DELETE_ELEM`; `Ok(false)` on `ENOENT`. Verifies `key` matches
    /// this map's exact kernel-enforced key size.
    pub(crate) fn delete(&self, key: &[u8]) -> io::Result<bool> {
        self.check_key(key)?;
        let mut attr = BpfAttr::new();
        attr.put_u32(0, fd_u32(self.fd.as_fd()));
        attr.put_ptr(8, key.as_ptr());
        match sys_bpf(BPF_MAP_DELETE_ELEM, &mut attr) {
            Ok(_) => Ok(true),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// `BPF_MAP_GET_NEXT_KEY`; `Ok(false)` at the end of the map. Verifies
    /// `key` (when `Some`) and `next` match this map's exact key size.
    pub(crate) fn next_key(&self, key: Option<&[u8]>, next: &mut [u8]) -> io::Result<bool> {
        if let Some(k) = key {
            self.check_key(k)?;
        }
        self.check_key(next)?;
        let mut attr = BpfAttr::new();
        attr.put_u32(0, fd_u32(self.fd.as_fd()));
        attr.put_ptr(8, key.map_or(core::ptr::null(), <[u8]>::as_ptr));
        attr.put_ptr(16, next.as_mut_ptr());
        match sys_bpf(BPF_MAP_GET_NEXT_KEY, &mut attr) {
            Ok(_) => Ok(true),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

/// `BPF_MAP_CREATE` with optional BTF metadata (required by `BPF_MAP_TYPE_SK_STORAGE`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn map_create(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    flags: u32,
    name: &str,
    btf: Option<(BorrowedFd<'_>, u32, u32)>,
) -> io::Result<BpfMapFd> {
    let key_len =
        usize::try_from(key_size).map_err(|_err| io::Error::from_raw_os_error(libc::EINVAL))?;
    let val_len =
        usize::try_from(value_size).map_err(|_err| io::Error::from_raw_os_error(libc::EINVAL))?;
    let mut attr = BpfAttr::new();
    attr.put_u32(0, map_type);
    attr.put_u32(4, key_size);
    attr.put_u32(8, value_size);
    attr.put_u32(12, max_entries);
    attr.put_u32(16, flags);
    let name = name.as_bytes();
    attr.put(28, name.get(..name.len().min(15)).unwrap_or_default());
    if let Some((btf_fd, key_type_id, value_type_id)) = btf {
        attr.put_u32(48, fd_u32(btf_fd));
        attr.put_u32(52, key_type_id);
        attr.put_u32(56, value_type_id);
    }
    let fd = own_fd(sys_bpf(BPF_MAP_CREATE, &mut attr)?)?;
    Ok(BpfMapFd {
        fd,
        key_size: key_len,
        value_size: val_len,
    })
}

/// `BPF_PROG_LOAD`. `insns` is the flat 8-byte-per-instruction image;
/// `log` (when non-empty) receives the verifier log (`log_level = 1`).
pub(crate) fn prog_load(
    prog_type: u32,
    insns: &[u8],
    license: &CStr,
    name: &str,
    expected_attach_type: u32,
    log: &mut [u8],
) -> io::Result<OwnedFd> {
    let insn_cnt = u32::try_from(insns.len() / 8).map_err(io::Error::other)?;
    let log_size = u32::try_from(log.len()).unwrap_or(u32::MAX);
    let mut attr = BpfAttr::new();
    attr.put_u32(0, prog_type);
    attr.put_u32(4, insn_cnt);
    attr.put_ptr(8, insns.as_ptr());
    attr.put_ptr(16, license.as_ptr().cast());
    if log_size > 0 {
        attr.put_u32(24, 1);
        attr.put_u32(28, log_size);
        attr.put_ptr(32, log.as_mut_ptr());
    }
    let name = name.as_bytes();
    attr.put(48, name.get(..name.len().min(15)).unwrap_or_default());
    attr.put_u32(68, expected_attach_type);
    own_fd(sys_bpf(BPF_PROG_LOAD, &mut attr)?)
}

/// `BPF_LINK_CREATE` attaching `prog` to the cgroup `target`.
pub(crate) fn link_create(
    prog: BorrowedFd<'_>,
    target: BorrowedFd<'_>,
    attach_type: u32,
) -> io::Result<OwnedFd> {
    let mut attr = BpfAttr::new();
    attr.put_u32(0, fd_u32(prog));
    attr.put_u32(4, fd_u32(target));
    attr.put_u32(8, attach_type);
    attr.put_u32(12, 0);
    own_fd(sys_bpf(BPF_LINK_CREATE, &mut attr)?)
}

/// `BPF_LINK_UPDATE`: atomically replaces the program behind `link` with `prog`.
pub(crate) fn link_update(link: BorrowedFd<'_>, prog: BorrowedFd<'_>) -> io::Result<()> {
    let mut attr = BpfAttr::new();
    attr.put_u32(0, fd_u32(link));
    attr.put_u32(4, fd_u32(prog));
    attr.put_u32(8, 0);
    sys_bpf(BPF_LINK_UPDATE, &mut attr).map(drop)
}

/// `BPF_OBJ_PIN`: pins `fd` (map or link) at the bpffs path `path`.
pub(crate) fn obj_pin(fd: BorrowedFd<'_>, path: &CStr) -> io::Result<()> {
    let mut attr = BpfAttr::new();
    attr.put_ptr(0, path.as_ptr().cast());
    attr.put_u32(8, fd_u32(fd));
    sys_bpf(BPF_OBJ_PIN, &mut attr).map(drop)
}

/// `BPF_OBJ_GET`: reopens the object pinned at the bpffs path `path`.
pub(crate) fn obj_get(path: &CStr) -> io::Result<OwnedFd> {
    let mut attr = BpfAttr::new();
    attr.put_ptr(0, path.as_ptr().cast());
    own_fd(sys_bpf(BPF_OBJ_GET, &mut attr)?)
}

/// `BPF_OBJ_GET_INFO_BY_FD` into `info` (`struct bpf_map_info` /
/// `struct bpf_link_info` image; the kernel writes at most `info.len()`
/// bytes). Returns the number of bytes the kernel filled in.
pub(crate) fn obj_info(fd: BorrowedFd<'_>, info: &mut [u8]) -> io::Result<usize> {
    let len = u32::try_from(info.len()).map_err(io::Error::other)?;
    let mut attr = BpfAttr::new();
    attr.put_u32(0, fd_u32(fd));
    attr.put_u32(4, len);
    attr.put_ptr(8, info.as_mut_ptr());
    sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)?;
    let mut out = [0u8; 4];
    out.copy_from_slice(attr.0.get(4..8).unwrap_or(&[0; 4]));
    Ok(usize::try_from(u32::from_ne_bytes(out)).unwrap_or(0))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn bpf_map_fd_enforces_exact_key_and_value_sizes_before_syscall() {
        let devnull = std::fs::File::open("/dev/null").unwrap();
        let handle = BpfMapFd {
            fd: OwnedFd::from(devnull),
            key_size: 8,
            value_size: 16,
        };
        let short_key = [0u8; 4];
        let good_key = [0u8; 8];
        let mut short_val = [0u8; 8];
        let mut good_val = [0u8; 16];
        let mut short_next = [0u8; 4];

        assert_eq!(
            handle
                .update(&short_key, &good_val)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
        assert_eq!(
            handle
                .update(&good_key, &short_val)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
        assert_eq!(
            handle
                .lookup(&short_key, &mut good_val)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
        assert_eq!(
            handle
                .lookup(&good_key, &mut short_val)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
        assert_eq!(
            handle.delete(&short_key).unwrap_err().raw_os_error(),
            Some(libc::EINVAL)
        );
        assert_eq!(
            handle
                .next_key(Some(&short_key), &mut [0u8; 8])
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
        assert_eq!(
            handle
                .next_key(None, &mut short_next)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
    }
}
