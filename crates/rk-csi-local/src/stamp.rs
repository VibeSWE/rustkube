//! F-084: provisioning identity stamp on a provisioned volume's directory.
//!
//! The driver's volume records live in its state directory, so a node whose
//! state was wiped (a re-cutover with a fresh store and driver state on the
//! same data dir) has none. To re-seed a record for a PV that
//! `migrate import-snapshot` restored from an `exported-local-pv` marker, the
//! driver re-verifies the directory itself. These `user.*` extended
//! attributes, written when the volume is created ([`XATTR_VOLUME`]) and
//! when its PV is bound ([`XATTR_PV_UID`]), let it check that the directory
//! was provisioned for that volume id and PV.
//!
//! F-103: the stamp is REQUIRED for an automatic re-seed. Both attributes
//! must be present and match the volume id and the restored PV uid; a
//! directory without them (created before F-084, on a filesystem without user
//! xattrs, or whose attributes were lost in a copy) stays pending until an
//! operator has verified its provenance and contents and then stamps it
//! (`setfattr -n <name> -v <value> <dir>`, both attributes; the
//! `FailedMount` reason names them). rc2 builds wrote the volume id under
//! [`XATTR_VOLUME_LEGACY`], which is still read.
//!
//! The stamp is a consistency check, not authentication: whoever can write
//! the directory (its Pods too) can change `user.*` attributes.
#![forbid(unsafe_code)]

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rk_mount::rustix::fs::{self as rfs, Mode, OFlags, XattrFlags};
use rk_mount::rustix::io::Errno;

/// Volume id the directory was provisioned for (canonical name).
pub const XATTR_VOLUME: &str = "user.rustkube.csi-volume";
/// The name rc2 builds wrote [`XATTR_VOLUME`] under; read, never written.
pub const XATTR_VOLUME_LEGACY: &str = "user.rustkube.csi.volume";
/// UID of the PersistentVolume the volume was bound to.
pub const XATTR_PV_UID: &str = "user.rustkube.csi.pv-uid";

/// Longest stamp value read back (volume ids and UIDs are far shorter).
const MAX_VALUE: usize = 256;

/// A readable (`O_RDONLY`) handle on the directory `dir` pins, which may be
/// an `O_PATH` fd (`f*xattr` refuses those).
fn reopen(dir: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    rfs::openat(
        dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// Best-effort: sets stamp `name` = `value` on the directory `dir` pins.
/// Returns whether it was written (`false` when the filesystem has no user
/// xattrs or the write failed). There is no fallback (F-103): a restored
/// volume without both stamps stays pending until an operator verifies and
/// stamps it.
pub fn write(dir: BorrowedFd<'_>, name: &str, value: &str) -> bool {
    reopen(dir)
        .and_then(|fd| rfs::fsetxattr(fd.as_fd(), name, value.as_bytes(), XattrFlags::empty()))
        .is_ok()
}

/// Reads stamp `name` of the directory `dir` pins: `Ok(None)` when it has
/// none (or the filesystem has no user xattrs).
///
/// # Errors
/// Any other failure, including a value longer than 256 bytes or not UTF-8.
pub fn read(dir: BorrowedFd<'_>, name: &str) -> Result<Option<String>, String> {
    let fd = reopen(dir).map_err(|e| format!("open for {name}: {e}"))?;
    let mut buf = [0u8; MAX_VALUE];
    match rfs::fgetxattr(fd.as_fd(), name, &mut buf) {
        Ok(n) => buf
            .get(..n)
            .and_then(|v| std::str::from_utf8(v).ok())
            .map(|v| Some(v.to_owned()))
            .ok_or_else(|| format!("{name} is not valid UTF-8")),
        // `ENOTSUP` == `EOPNOTSUPP` on Linux.
        Err(Errno::NODATA | Errno::OPNOTSUPP) => Ok(None),
        Err(e) => Err(format!("read {name}: {e}")),
    }
}
