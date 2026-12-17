//! Local observation of a publication or stage root (rc17 audit2 r7, rules
//! R1 / R2).
//!
//! A [`Root`] is the identity of what a target (or staging) path showed
//! when its last setup completed: `(dev, ino, mnt_id)` of the directory the
//! path opens to, and, for the built-in driver's symlink publications, the
//! symlink text. [`pin`] opens the path once as an `O_PATH` descriptor and
//! verifies *that descriptor* against the recorded root: the caller hands
//! the same descriptor on, so nothing re-resolves the path afterwards.
//!
//! The answer is three-valued ([`Observed`]): every metadata or mount-table
//! error is [`Observed::Unknown`] (hold, never assume intact); only a
//! successful read showing something else is [`Observed::Lost`].

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use rk_mount::rustix::fs::{self as rfs, AtFlags, CWD, Mode, OFlags, StatxFlags};
use rk_mount::rustix::io::Errno;

/// How a captured root was published.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RootKind {
    /// A kernel mount point verified against the mount table.
    Mount,
    /// The driver's declared symlink publication; the destination is verified.
    Link(PathBuf),
    /// A plain directory created by an external CSI driver whose
    /// `NodePublishVolume` does not mount a filesystem (e.g. CSI mock driver).
    Directory,
    /// A raw block device node (`volumeMode: Block`) published at the path.
    Block,
}

/// What a target / staging path opened to when its last setup completed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Root {
    dev: (u32, u32),
    ino: u64,
    mnt_id: u64,
    kind: RootKind,
}

/// The result of one local observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Observed {
    /// The path still opens to the recorded root.
    Intact,
    /// Confirmed loss: the mount table and the path were read and show
    /// something else (no mount point, nothing there, or another root).
    Lost(String),
    /// Nothing can be concluded (a read failed, or no root was recorded).
    Unknown(String),
}

/// `(dev, ino, mnt_id)` of an open descriptor. The mount ID comes from
/// `statx(STATX_MNT_ID)`, else from `/proc/self/fdinfo`; it is never
/// skipped.
fn identity(fd: BorrowedFd<'_>) -> io::Result<((u32, u32), u64, u64)> {
    let x = rfs::statx(
        fd,
        "",
        AtFlags::EMPTY_PATH,
        StatxFlags::INO | StatxFlags::MNT_ID,
    )?;
    let mnt_id = if x.stx_mask & StatxFlags::MNT_ID.bits() != 0 {
        x.stx_mnt_id
    } else {
        fdinfo_mnt_id(fd)?
    };
    Ok(((x.stx_dev_major, x.stx_dev_minor), x.stx_ino, mnt_id))
}

/// `mnt_id:` of `/proc/self/fdinfo/<fd>`.
fn fdinfo_mnt_id(fd: BorrowedFd<'_>) -> io::Result<u64> {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))?;
    info.lines()
        .find_map(|l| l.strip_prefix("mnt_id:"))
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| io::Error::other("no mnt_id in fdinfo"))
}

fn open_dir(path: &Path, follow: bool) -> Result<OwnedFd, Errno> {
    let mut flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    if !follow {
        flags |= OFlags::NOFOLLOW;
    }
    rfs::open(path, flags, Mode::empty())
}

fn read_link(path: &Path) -> Result<Option<PathBuf>, Errno> {
    use std::os::unix::ffi::OsStringExt as _;
    match rfs::readlinkat(CWD, path, Vec::new()) {
        Ok(text) => Ok(Some(PathBuf::from(std::ffi::OsString::from_vec(
            text.into_bytes(),
        )))),
        // Not a symlink.
        Err(Errno::INVAL) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `path` opened `O_PATH` (following symlinks; a directory or a file).
///
/// # Errors
/// The open failure.
pub(crate) fn open_path(path: &Path) -> io::Result<OwnedFd> {
    rfs::open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).map_err(io::Error::from)
}

/// Whether `path` itself is a block device node (`O_PATH | O_NOFOLLOW`,
/// never following a symlink).
pub(crate) fn is_block_path(path: &Path) -> bool {
    let Ok(fd) = rfs::open(
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return false;
    };
    rfs::fstat(fd.as_fd())
        .is_ok_and(|st| rfs::FileType::from_raw_mode(st.st_mode) == rfs::FileType::BlockDevice)
}

/// Opens `path` `O_PATH | O_NOFOLLOW` and requires the exact inode to be a
/// block device node (no symlink follow, no directory, no regular file).
fn open_block(path: &Path) -> io::Result<OwnedFd> {
    let fd = rfs::open(
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let st = rfs::fstat(fd.as_fd()).map_err(io::Error::from)?;
    if rfs::FileType::from_raw_mode(st.st_mode) != rfs::FileType::BlockDevice {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a block device node",
        ));
    }
    Ok(fd)
}

impl Root {
    /// Whether the root is the driver's symlink (no mount point of its own).
    pub(crate) const fn is_link(&self) -> bool {
        matches!(self.kind, RootKind::Link(_))
    }

    /// Whether the root is a raw block device node.
    pub(crate) const fn is_block(&self) -> bool {
        matches!(self.kind, RootKind::Block)
    }

    /// Whether observing this root requires `path` to appear as a mount point.
    const fn requires_mount(&self) -> bool {
        matches!(self.kind, RootKind::Mount)
    }

    fn link(&self) -> Option<&Path> {
        match &self.kind {
            RootKind::Link(p) => Some(p.as_path()),
            RootKind::Mount | RootKind::Directory | RootKind::Block => None,
        }
    }

    /// The durable form of a stage root ([`crate::journal::StageGeneration`]).
    pub(crate) const fn generation(&self) -> crate::journal::StageGeneration {
        crate::journal::StageGeneration {
            major: self.dev.0,
            minor: self.dev.1,
            ino: self.ino,
            mnt_id: self.mnt_id,
        }
    }
}

/// Records a raw block device root at `path` (non-directory `O_PATH |
/// O_NOFOLLOW`, requiring `S_ISBLK`; rejects dirs, symlinks, regular files).
///
/// # Errors
/// The open, type or metadata failure.
pub(crate) fn capture_block(path: &Path) -> io::Result<Root> {
    let fd = open_block(path)?;
    let (dev, ino, mnt_id) = identity(fd.as_fd())?;
    Ok(Root {
        dev,
        ino,
        mnt_id,
        kind: RootKind::Block,
    })
}

/// Records a raw block publication root right after `NodePublishVolume`,
/// returning the `O_PATH | O_NOFOLLOW` descriptor verified.
///
/// # Errors
/// Why `path` is not a verifiable block device publication.
pub(crate) fn capture_publication_block(path: &Path) -> Result<(Root, OwnedFd), String> {
    let fd = open_block(path).map_err(|e| format!("open raw block target: {e}"))?;
    let (dev, ino, mnt_id) = identity(fd.as_fd()).map_err(|e| format!("statx: {e}"))?;
    Ok((
        Root {
            dev,
            ino,
            mnt_id,
            kind: RootKind::Block,
        },
        fd,
    ))
}

/// Records the root `path` opens to now (right after a successful setup).
///
/// # Errors
/// Any metadata failure: the setup is not verifiable and must not count.
pub(crate) fn capture(path: &Path) -> io::Result<Root> {
    let link = read_link(path)?;
    let fd = open_dir(path, link.is_some())?;
    let (dev, ino, mnt_id) = identity(fd.as_fd())?;
    let kind = match link {
        Some(text) => RootKind::Link(text),
        None => RootKind::Mount,
    };
    Ok(Root {
        dev,
        ino,
        mnt_id,
        kind,
    })
}

/// Captures a target right after its `NodePublishVolume` (rc17 audit2
/// RC16FC-05-J-capture): the root and the `O_PATH` descriptor it was read
/// from, only when the path is the driver's publication.
///
/// * A symlink is accepted only when the driver reported it as this very
///   publication (`link_source`, [`crate::VolumeBackend::publication_link`])
///   and its text is exactly that source; the destination is opened. A
///   publication the driver reports as a link must be one (r9 R9-7).
/// * When `mount_id` is present, its mount ID must match the descriptor's own:
///   a directory swapped in under or over the driver's mount is refused.
/// * When neither a mount point nor a declared symlink is present, a plain
///   directory is accepted only if `allow_directory` is set (external CSI
///   drivers such as the upstream CSI mock driver that publish by creating
///   `target_path` without calling `mount(2)`).
///
/// # Errors
/// Why the path is not (verifiably) the publication.
pub(crate) fn capture_publication(
    path: &Path,
    mount_id: Option<u64>,
    link_source: Option<&Path>,
    allow_directory: bool,
) -> Result<(Root, OwnedFd), String> {
    let link = read_link(path).map_err(|e| format!("readlink: {e}"))?;
    match (&link, link_source) {
        (Some(text), Some(source)) if text == source => {}
        (Some(text), _) => {
            return Err(format!(
                "a symlink to {} that the driver does not report as this publication",
                text.display()
            ));
        }
        // rc17 audit2 r9 R9-7 (RC16FC-05-J-directory): a declared link
        // publication must be that link; a directory swapped in for it is
        // never certified as a mount instead.
        (None, Some(source)) => {
            return Err(format!(
                "the driver reports a symlink to {} but the path is not one",
                source.display()
            ));
        }
        (None, None) => {}
    }
    let fd = open_dir(path, link.is_some()).map_err(|e| format!("open: {e}"))?;
    let (dev, ino, mnt_id) = identity(fd.as_fd()).map_err(|e| format!("statx: {e}"))?;
    let kind = if let Some(text) = link {
        RootKind::Link(text)
    } else {
        match mount_id {
            Some(id) if id == mnt_id => RootKind::Mount,
            Some(id) => {
                return Err(format!(
                    "the mount there ({id}) is not the mount the path opens to ({mnt_id})"
                ));
            }
            None if allow_directory => RootKind::Directory,
            None => return Err("neither a mount point nor the driver's symlink".to_owned()),
        }
    };
    let root = Root {
        dev,
        ino,
        mnt_id,
        kind,
    };
    Ok((root, fd))
}

/// Whether an open error shows the path is no longer the publication
/// (`Some(why)`), rather than that it could not be read.
fn lost_errno(e: Errno) -> Option<&'static str> {
    match e {
        Errno::NOENT => Some("nothing is there"),
        Errno::NOTDIR => Some("not a directory"),
        Errno::LOOP => Some("replaced by a symlink"),
        _ => None,
    }
}

/// Opens `path` once and verifies that descriptor against `expected`
/// (`mounted`: the mount table read, and whether `path` is a mount point
/// there). The descriptor is returned only when it is the recorded root.
pub(crate) fn pin(
    path: &Path,
    expected: Option<&Root>,
    mounted: io::Result<bool>,
) -> Result<OwnedFd, Observed> {
    let mounted = mounted.map_err(|e| Observed::Unknown(format!("mount table: {e}")))?;
    let expected =
        expected.ok_or_else(|| Observed::Unknown("no verified root recorded".to_owned()))?;
    // A symlink or external plain-directory publication has no mount point of
    // its own; a captured mount point must remain mounted.
    if !mounted && expected.requires_mount() {
        return Err(Observed::Lost("no longer a mount point".to_owned()));
    }
    let classify = |what: &str, e: Errno| match lost_errno(e) {
        Some(why) => Observed::Lost(format!("{what}: {why}")),
        None => Observed::Unknown(format!("{what}: {e}")),
    };
    if let Some(want) = expected.link() {
        match read_link(path) {
            Ok(Some(have)) if have == want => {}
            Ok(Some(have)) => {
                return Err(Observed::Lost(format!(
                    "the symlink now points to {}",
                    have.display()
                )));
            }
            Ok(None) => return Err(Observed::Lost("no longer the driver's symlink".to_owned())),
            Err(e) => return Err(classify("readlink", e)),
        }
    }
    if expected.is_block() {
        let fd = open_block(path).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                Observed::Lost("nothing is there".to_owned())
            } else if e.kind() == io::ErrorKind::InvalidInput {
                Observed::Lost("not a block device node".to_owned())
            } else {
                Observed::Unknown(format!("open: {e}"))
            }
        })?;
        let (dev, ino, mnt_id) =
            identity(fd.as_fd()).map_err(|e| Observed::Unknown(format!("statx: {e}")))?;
        return if (dev, ino, mnt_id) == (expected.dev, expected.ino, expected.mnt_id) {
            Ok(fd)
        } else {
            Err(Observed::Lost(
                "another block device or mount is there now".to_owned(),
            ))
        };
    }
    let fd = open_dir(path, expected.is_link()).map_err(|e| classify("open", e))?;
    let (dev, ino, mnt_id) =
        identity(fd.as_fd()).map_err(|e| Observed::Unknown(format!("statx: {e}")))?;
    if (dev, ino, mnt_id) == (expected.dev, expected.ino, expected.mnt_id) {
        Ok(fd)
    } else {
        Err(Observed::Lost(
            "another directory or mount is there now".to_owned(),
        ))
    }
}

/// [`pin`] without keeping the descriptor.
pub(crate) fn observe(path: &Path, expected: Option<&Root>, mounted: io::Result<bool>) -> Observed {
    match pin(path, expected, mounted) {
        Ok(_) => Observed::Intact,
        Err(o) => o,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replaced_or_missing_root_is_lost_and_an_unread_table_unknown() {
        let tmp = tempfile::tempdir().expect("tmp");
        let target = tmp.path().join("mount");
        std::fs::create_dir(&target).expect("mkdir");
        let root = capture(&target).expect("capture");
        assert_eq!(observe(&target, Some(&root), Ok(true)), Observed::Intact);
        assert!(matches!(
            observe(&target, Some(&root), Err(io::Error::other("x"))),
            Observed::Unknown(_)
        ));
        assert!(matches!(
            observe(&target, None, Ok(true)),
            Observed::Unknown(_)
        ));
        assert!(matches!(
            observe(&target, Some(&root), Ok(false)),
            Observed::Lost(_)
        ));
        // Replaced by another directory, by a symlink, or gone.
        std::fs::remove_dir(&target).expect("rm");
        let other = tmp.path().join("other");
        std::fs::create_dir(&other).expect("mkdir other");
        std::os::unix::fs::symlink(&other, &target).expect("symlink");
        assert!(matches!(
            observe(&target, Some(&root), Ok(true)),
            Observed::Lost(_)
        ));
        std::fs::remove_file(&target).expect("rm link");
        assert!(matches!(
            observe(&target, Some(&root), Ok(true)),
            Observed::Lost(_)
        ));
        // A symlink publication: its destination is verified.
        std::os::unix::fs::symlink(&other, &target).expect("symlink");
        let linked = capture(&target).expect("capture link");
        assert_eq!(observe(&target, Some(&linked), Ok(true)), Observed::Intact);
        std::fs::remove_file(&target).expect("rm link");
        std::fs::create_dir(&target).expect("bare dir");
        assert!(matches!(
            observe(&target, Some(&linked), Ok(true)),
            Observed::Lost(_)
        ));
    }

    /// rc17 audit2 RC16FC-05-J-capture: a capture accepts a symlink only
    /// when the driver reports exactly that source, and a mount only when
    /// the table's mount ID is the descriptor's own.
    #[test]
    fn a_capture_accepts_only_the_drivers_link_or_its_own_mount() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (source, other) = (tmp.path().join("source"), tmp.path().join("other"));
        std::fs::create_dir(&source).expect("mkdir source");
        std::fs::create_dir(&other).expect("mkdir other");
        let target = tmp.path().join("target");
        std::os::unix::fs::symlink(&other, &target).expect("symlink");
        assert!(
            capture_publication(&target, None, None, false).is_err(),
            "unreported link"
        );
        assert!(
            capture_publication(&target, None, Some(&source), false).is_err(),
            "a link to another source"
        );
        std::fs::remove_file(&target).expect("rm link");
        std::os::unix::fs::symlink(&source, &target).expect("symlink");
        let (root, _fd) =
            capture_publication(&target, None, Some(&source), false).expect("driver link");
        assert!(root.is_link());
        std::fs::remove_file(&target).expect("rm link");
        std::fs::create_dir(&target).expect("mkdir target");
        assert!(
            capture_publication(&target, None, None, false).is_err(),
            "not a mount"
        );
        let own = identity(open_dir(&target, false).expect("open").as_fd())
            .expect("identity")
            .2;
        assert!(capture_publication(&target, Some(own.wrapping_add(1)), None, false).is_err());
        let (root, _fd) = capture_publication(&target, Some(own), None, false).expect("own mount");
        assert!(!root.is_link());
    }

    #[test]
    fn directory_publication_is_captured_only_when_allowed_and_pinned_by_identity() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (source, other) = (tmp.path().join("source"), tmp.path().join("other"));
        std::fs::create_dir(&source).expect("mkdir source");
        std::fs::create_dir(&other).expect("mkdir other");
        let target = tmp.path().join("target");
        std::fs::create_dir(&target).expect("mkdir target");

        // Disallowed by default (built-in local driver path).
        assert!(capture_publication(&target, None, None, false).is_err());
        // Declared link still cannot degrade to a directory even with allow_directory.
        assert!(capture_publication(&target, None, Some(&source), true).is_err());
        // Allowed for external drivers returning a plain directory.
        let (root, _fd) =
            capture_publication(&target, None, None, true).expect("directory publication");
        assert!(!root.is_link());
        assert!(!root.requires_mount());
        assert_eq!(observe(&target, Some(&root), Ok(false)), Observed::Intact);
        assert!(matches!(
            observe(&target, Some(&root), Err(io::Error::other("x"))),
            Observed::Unknown(_)
        ));
        // Replaced by a symlink or another directory is detected as Lost.
        std::fs::remove_dir(&target).expect("rm target");
        std::os::unix::fs::symlink(&other, &target).expect("symlink");
        assert!(capture_publication(&target, None, None, true).is_err());
        assert!(matches!(
            observe(&target, Some(&root), Ok(false)),
            Observed::Lost(_)
        ));
        std::fs::remove_file(&target).expect("rm link");
        std::fs::create_dir(&target).expect("recreate dir");
        assert!(matches!(
            observe(&target, Some(&root), Ok(false)),
            Observed::Lost(_)
        ));
    }

    /// rc17 audit2 r9 R9-7 (RC16FC-05-J-directory): a directory that
    /// replaced the driver's declared symlink publication is refused, even
    /// with the mount ID a synthetic mount-point entry derives from it; a
    /// node driver's link membership never certifies a mount ID at all.
    #[test]
    fn a_directory_in_place_of_a_declared_link_is_refused() {
        let tmp = tempfile::tempdir().expect("tmp");
        let source = tmp.path().join("source");
        std::fs::create_dir(&source).expect("mkdir source");
        let target = tmp.path().join("target");
        std::fs::create_dir(&target).expect("a directory replaced the link");
        let synthetic = crate::mountinfo::MountTable::default()
            .with_mount_points([target.clone()])
            .mount_id_at(&target);
        let own = identity(open_dir(&target, false).expect("open").as_fd())
            .expect("identity")
            .2;
        for id in [synthetic, Some(own)] {
            let err = capture_publication(&target, id, Some(&source), true).expect_err("certified");
            assert!(err.contains("not one"), "{err}");
        }
        let linked = crate::mountinfo::MountTable::default().with_link_points([target.clone()]);
        assert!(linked.is_mount_point(&target), "membership kept");
        assert_eq!(linked.mount_id_at(&target), None, "a link point certified");
    }
    #[test]
    fn a_block_root_requires_s_isblk_and_pins_identity() {
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = tmp.path().join("dir");
        std::fs::create_dir(&dir).expect("mkdir");
        let file = tmp.path().join("file");
        std::fs::write(&file, b"x").expect("file");
        assert!(capture_block(&dir).is_err());
        assert!(capture_block(&file).is_err());
        assert!(capture_publication_block(&file).is_err());
        let Some(dev) = [
            "/dev/zram0",
            "/dev/dm-0",
            "/dev/nvme0n1",
            "/dev/sda",
            "/dev/vda",
        ]
        .into_iter()
        .find(|p| open_block(Path::new(p)).is_ok()) else {
            return;
        };
        let dir_root = capture_block(Path::new(dev)).expect("block device root");
        assert!(dir_root.is_block() && !dir_root.is_link());
        assert_eq!(
            observe(Path::new(dev), Some(&dir_root), Ok(false)),
            Observed::Intact
        );
        let (pub_root, fd) = capture_publication_block(Path::new(dev)).expect("block publication");
        assert_eq!(pub_root, dir_root);
        assert!(is_block_path(Path::new(dev)));
        let pinned = pin(Path::new(dev), Some(&dir_root), Ok(false)).expect("pin block");
        assert_eq!(
            identity(pinned.as_fd()).expect("identity"),
            identity(fd.as_fd()).expect("identity")
        );
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(dev, &link).expect("symlink");
        assert!(capture_block(&link).is_err(), "symlink is never followed");
        assert!(capture_publication_block(&link).is_err());
        assert!(matches!(
            observe(&file, Some(&dir_root), Ok(true)),
            Observed::Lost(_)
        ));
        assert!(matches!(
            observe(&dir, Some(&dir_root), Ok(true)),
            Observed::Lost(_)
        ));
    }
}
