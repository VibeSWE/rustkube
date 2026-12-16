//! `hostPath` type validation. The checked inode is returned pinned as an
//! `O_PATH` fd so the later bind mount ([`rk_mount::clone_tree`]) publishes
//! exactly what was validated (no check-then-mount TOCTOU).

use rk_mount::rustix::fd::OwnedFd;
use rk_mount::rustix::fs::{self, CWD, FileType, Mode, OFlags, ResolveFlags};
use rk_mount::{Errno, MountAttrs, Resolved};

use crate::error::{Error, Result};

/// Mode for directories created by `DirectoryOrCreate` (upstream `0755`).
pub const HOST_PATH_DIR_MODE: u32 = 0o755;
/// Mode for files created by `FileOrCreate` (upstream `0644`).
pub const HOST_PATH_FILE_MODE: u32 = 0o644;

/// `hostPath.type`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HostPathType {
    /// `""`: no checks.
    #[default]
    Unset,
    /// `DirectoryOrCreate`.
    DirectoryOrCreate,
    /// `Directory`.
    Directory,
    /// `FileOrCreate`.
    FileOrCreate,
    /// `File`.
    File,
    /// `Socket`.
    Socket,
    /// `CharDevice`.
    CharDevice,
    /// `BlockDevice`.
    BlockDevice,
}

impl HostPathType {
    /// Parses the API string.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "" => Self::Unset,
            "DirectoryOrCreate" => Self::DirectoryOrCreate,
            "Directory" => Self::Directory,
            "FileOrCreate" => Self::FileOrCreate,
            "File" => Self::File,
            "Socket" => Self::Socket,
            "CharDevice" => Self::CharDevice,
            "BlockDevice" => Self::BlockDevice,
            _ => return None,
        })
    }

    fn expected(self) -> Option<FileType> {
        match self {
            Self::Unset => None,
            Self::DirectoryOrCreate | Self::Directory => Some(FileType::Directory),
            Self::FileOrCreate | Self::File => Some(FileType::RegularFile),
            Self::Socket => Some(FileType::Socket),
            Self::CharDevice => Some(FileType::CharacterDevice),
            Self::BlockDevice => Some(FileType::BlockDevice),
        }
    }
}

fn type_name(t: FileType) -> &'static str {
    match t {
        FileType::Directory => "found a directory",
        FileType::RegularFile => "found a regular file",
        FileType::Socket => "found a socket",
        FileType::CharacterDevice => "found a character device",
        FileType::BlockDevice => "found a block device",
        FileType::Fifo => "found a FIFO",
        FileType::Symlink => "found a symlink",
        FileType::Unknown => "found an unknown file type",
    }
}

/// Validates the `hostPath.path` string: absolute, no `..` component, no NUL.
///
/// # Errors
/// [`Error::HostPath`].
pub fn validate_host_path(path: &str, ty: HostPathType) -> Result<()> {
    let bad = |reason| Error::HostPath {
        path: path.to_owned(),
        expected: ty,
        reason,
    };
    if !path.starts_with('/') {
        return Err(bad("must be an absolute path"));
    }
    if path.contains('\0') {
        return Err(bad("contains a NUL byte"));
    }
    if path.split('/').any(|c| c == "..") {
        return Err(bad("must not contain '..'"));
    }
    Ok(())
}

fn open_host(path: &str, oflags: OFlags, mode: Mode) -> core::result::Result<OwnedFd, Errno> {
    // Host paths are administrator-chosen and may legitimately traverse
    // symlinks (`/var/run -> /run`); magic links are still refused.
    fs::openat2(
        CWD,
        path,
        oflags | OFlags::CLOEXEC,
        mode,
        ResolveFlags::NO_MAGICLINKS,
    )
}

fn mkdir_all(path: &str) -> Result<()> {
    let mut cur = open_host("/", OFlags::PATH | OFlags::DIRECTORY, Mode::empty())
        .map_err(Error::sys("openat2(/)"))?;
    for comp in path.split('/').filter(|c| !c.is_empty() && *c != ".") {
        match fs::mkdirat(&cur, comp, Mode::from_raw_mode(HOST_PATH_DIR_MODE)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(errno) => return Err(Error::sys("mkdirat")(errno)),
        }
        cur = fs::openat2(
            &cur,
            comp,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_MAGICLINKS,
        )
        .map_err(Error::sys("openat2(dir)"))?;
    }
    Ok(())
}

/// Checks (and when missing, creates) `path` per `ty`, returning the
/// validated inode pinned by an fd (`O_PATH`, or the `O_RDONLY` creation fd
/// for a freshly created `FileOrCreate` file), ready for
/// [`rk_mount::clone_tree`].
///
/// An untyped (`Unset`) missing source is created as a `0755` directory,
/// matching the CRI runtime's `WithMounts` behavior (containerd
/// `pkg/cri/opts/spec_linux_opts.go`: it `MkdirAll`s any missing host path
/// before binding it) while the kubelet's hostPath plugin accepts `Unset`
/// without existence checks.
///
/// # Errors
/// [`Error::HostPath`] on validation / type mismatch, [`Error::Mount`] on
/// syscall failures.
pub fn prepare_host_path(path: &str, ty: HostPathType) -> Result<Resolved> {
    validate_host_path(path, ty)?;
    let bad = |reason| Error::HostPath {
        path: path.to_owned(),
        expected: ty,
        reason,
    };
    let pinned = match open_host(path, OFlags::PATH, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => match ty {
            HostPathType::DirectoryOrCreate | HostPathType::Unset => {
                mkdir_all(path)?;
                open_host(path, OFlags::PATH, Mode::empty())
                    .map_err(Error::sys("openat2(hostPath)"))?
            }
            HostPathType::FileOrCreate => open_host(
                path,
                OFlags::RDONLY | OFlags::CREATE,
                Mode::from_raw_mode(HOST_PATH_FILE_MODE),
            )
            .map_err(|errno| match errno {
                Errno::NOENT => bad("parent directory does not exist"),
                _ => Error::sys("openat2(O_CREAT)")(errno),
            })?,
            _ => return Err(bad("does not exist")),
        },
        Err(errno) => return Err(Error::sys("openat2(hostPath)")(errno)),
    };
    let resolved = Resolved::from_fd(pinned)?;
    if let Some(want) = ty.expected() {
        let have = resolved.file_type();
        if have != want {
            return Err(bad(type_name(have)));
        }
    }
    Ok(resolved)
}

/// Per-mount attributes for publishing a validated `hostPath`: `base` with
/// `nodev` cleared when the pinned inode is a character or block device
/// (`CharDevice` / `BlockDevice`, or an untyped path that resolved to a
/// device) — a `nodev` bind of a device node would make it unusable. Flags
/// already set on the source mount are still preserved by
/// [`rk_mount::DetachedTree::attach`].
#[must_use]
pub fn host_path_mount_attrs(resolved: &Resolved, base: MountAttrs) -> MountAttrs {
    let mut attrs = base;
    if matches!(
        resolved.file_type(),
        FileType::CharacterDevice | FileType::BlockDevice
    ) {
        attrs.nodev = false;
    }
    attrs
}
