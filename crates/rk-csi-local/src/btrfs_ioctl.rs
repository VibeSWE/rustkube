//! The crate's single audited kernel adapter: `BTRFS_IOC_GET_SUBVOL_INFO`
//! issued directly on a held directory fd.
//!
//! The ioctl (Linux >= 4.18) is **unprivileged** (no `CAP_SYS_ADMIN`, unlike
//! the tree search `btrfs subvolume show` needs) and acts on the very inode
//! the fd pins, so a subvolume's `uuid` / `parent_uuid` are read without any
//! path resolution (no `realpath()` of `/proc/<pid>/fd/<n>`, no race). It is
//! the only `unsafe` in the crate (`unsafe_code = "deny"` at package level,
//! `#![forbid(unsafe_code)]` in every other module); everything else goes
//! through `rustix` / `rk-mount`.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

/// `BTRFS_UUID_SIZE`.
pub const UUID_SIZE: usize = 16;

/// `struct btrfs_ioctl_timespec` (`__u64 sec; __u32 nsec;`, padded to 16 B).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct BtrfsIoctlTimespec {
    sec: u64,
    nsec: u32,
    pad: u32,
}

/// `struct btrfs_ioctl_get_subvol_info_args` (`include/uapi/linux/btrfs.h`),
/// field for field.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct BtrfsIoctlGetSubvolInfoArgs {
    treeid: u64,
    name: [u8; 256],
    parent_id: u64,
    dirid: u64,
    generation: u64,
    flags: u64,
    uuid: [u8; UUID_SIZE],
    parent_uuid: [u8; UUID_SIZE],
    received_uuid: [u8; UUID_SIZE],
    ctransid: u64,
    otransid: u64,
    stransid: u64,
    rtransid: u64,
    ctime: BtrfsIoctlTimespec,
    otime: BtrfsIoctlTimespec,
    stime: BtrfsIoctlTimespec,
    rtime: BtrfsIoctlTimespec,
    reserved: [u64; 8],
}

impl BtrfsIoctlGetSubvolInfoArgs {
    const fn zeroed() -> Self {
        const T: BtrfsIoctlTimespec = BtrfsIoctlTimespec {
            sec: 0,
            nsec: 0,
            pad: 0,
        };
        Self {
            treeid: 0,
            name: [0; 256],
            parent_id: 0,
            dirid: 0,
            generation: 0,
            flags: 0,
            uuid: [0; UUID_SIZE],
            parent_uuid: [0; UUID_SIZE],
            received_uuid: [0; UUID_SIZE],
            ctransid: 0,
            otransid: 0,
            stransid: 0,
            rtransid: 0,
            ctime: T,
            otime: T,
            stime: T,
            rtime: T,
            reserved: [0; 8],
        }
    }
}

/// `sizeof(struct btrfs_ioctl_get_subvol_info_args)`, verified with the C
/// compiler against `/usr/include/linux/btrfs.h` (Linux 6.x uapi): 504 B,
/// `uuid` at 296, `parent_uuid` at 312, `ctransid` at 344, `ctime` at 376,
/// `reserved` at 440.
const ARGS_SIZE: u32 = 504;

const _: () = assert!(core::mem::size_of::<BtrfsIoctlGetSubvolInfoArgs>() == ARGS_SIZE as usize);
const _: () = assert!(core::mem::size_of::<BtrfsIoctlTimespec>() == 16);
const _: () = assert!(core::mem::offset_of!(BtrfsIoctlGetSubvolInfoArgs, name) == 8);
const _: () = assert!(core::mem::offset_of!(BtrfsIoctlGetSubvolInfoArgs, parent_id) == 264);
const _: () = assert!(core::mem::offset_of!(BtrfsIoctlGetSubvolInfoArgs, uuid) == 296);
const _: () = assert!(core::mem::offset_of!(BtrfsIoctlGetSubvolInfoArgs, parent_uuid) == 312);
const _: () = assert!(core::mem::offset_of!(BtrfsIoctlGetSubvolInfoArgs, received_uuid) == 328);
const _: () = assert!(core::mem::offset_of!(BtrfsIoctlGetSubvolInfoArgs, ctransid) == 344);
const _: () = assert!(core::mem::offset_of!(BtrfsIoctlGetSubvolInfoArgs, ctime) == 376);
const _: () = assert!(core::mem::offset_of!(BtrfsIoctlGetSubvolInfoArgs, reserved) == 440);

/// `BTRFS_IOCTL_MAGIC`.
const BTRFS_IOCTL_MAGIC: u32 = 0x94;

/// `_IOR(type, nr, size)` for the architecture's ioctl encoding.
const fn ior(ty: u32, nr: u32, size: u32) -> u32 {
    #[cfg(any(
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "sparc",
        target_arch = "sparc64"
    ))]
    {
        (2 << 29) | ((size & 0x1fff) << 16) | (ty << 8) | nr
    }
    #[cfg(not(any(
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "sparc",
        target_arch = "sparc64"
    )))]
    {
        (2 << 30) | ((size & 0x3fff) << 16) | (ty << 8) | nr
    }
}

/// `BTRFS_IOC_GET_SUBVOL_INFO = _IOR(0x94, 60, struct
/// btrfs_ioctl_get_subvol_info_args)`.
pub const BTRFS_IOC_GET_SUBVOL_INFO: u32 = ior(BTRFS_IOCTL_MAGIC, 60, ARGS_SIZE);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86"))]
const _: () = assert!(BTRFS_IOC_GET_SUBVOL_INFO == 0x81f8_943c);

/// What `BTRFS_IOC_GET_SUBVOL_INFO` reports for a subvolume.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawSubvolInfo {
    /// Subvolume (tree) id.
    pub treeid: u64,
    /// The subvolume's UUID.
    pub uuid: [u8; UUID_SIZE],
    /// UUID of the subvolume it was snapshotted from (all zero: none).
    pub parent_uuid: [u8; UUID_SIZE],
}

/// `ioctl(fd, BTRFS_IOC_GET_SUBVOL_INFO)` on the held fd. The kernel
/// reports the subvolume *containing* the inode, so callers that need a
/// subvolume root check `st_ino == 256` (see
/// [`crate::btrfs::subvolume_info_of_fd`]).
///
/// # Errors
/// The ioctl's errno: `ENOTTY` (not btrfs / kernel < 4.18), `EPERM` /
/// `EACCES`, `EBADF` (an `O_PATH` fd: reopen it first), ...
#[allow(unsafe_code, clippy::cast_lossless, clippy::cast_possible_wrap)]
pub fn get_subvol_info(fd: BorrowedFd<'_>) -> io::Result<RawSubvolInfo> {
    let mut args = BtrfsIoctlGetSubvolInfoArgs::zeroed();
    // SAFETY: `fd` is a valid open descriptor borrowed for the duration of
    // the call; the request is `_IOR` with exactly `ARGS_SIZE` bytes (layout
    // asserted above against the uapi header), and `args` is an exclusively
    // borrowed, properly aligned, fully initialized buffer of that size that
    // the kernel only writes into. No pointer outlives the call.
    let rc = unsafe {
        libc::ioctl(
            fd.as_raw_fd(),
            BTRFS_IOC_GET_SUBVOL_INFO as libc::Ioctl,
            core::ptr::from_mut(&mut args),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(RawSubvolInfo {
        treeid: args.treeid,
        uuid: args.uuid,
        parent_uuid: args.parent_uuid,
    })
}

/// Canonical `8-4-4-4-12` lower-case form of a UUID (as `btrfs-progs`
/// prints it).
#[must_use]
pub fn format_uuid(u: &[u8; UUID_SIZE]) -> String {
    let mut s = String::with_capacity(36);
    for (i, b) in u.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        for nibble in [b >> 4, b & 0xf] {
            if let Some(c) = char::from_digit(u32::from(nibble), 16) {
                s.push(c);
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_formatting_and_request_encoding() {
        let mut u = [0u8; UUID_SIZE];
        for (i, b) in u.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap() * 17;
        }
        assert_eq!(format_uuid(&u), "00112233-4455-6677-8899-aabbccddeeff");
        assert_eq!(BTRFS_IOC_GET_SUBVOL_INFO & 0xffff, 0x943c);
        assert_eq!((BTRFS_IOC_GET_SUBVOL_INFO >> 16) & 0x1fff, ARGS_SIZE);
    }

    #[test]
    fn not_btrfs_is_an_error_never_a_success() {
        // A non-btrfs fd (a character device) fails with the kernel's errno.
        use std::os::fd::AsFd;
        let null = std::fs::File::open("/dev/null").unwrap();
        assert!(get_subvol_info(null.as_fd()).is_err());
    }
}
