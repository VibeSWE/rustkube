//! `hostPath` type validation. The checked inode is returned pinned as an
//! `O_PATH` fd so the later bind mount ([`rk_mount::clone_tree`]) publishes
//! exactly what was validated (no check-then-mount TOCTOU).

#[cfg(target_os = "linux")]
use rk_mount::rustix::fd::OwnedFd;
#[cfg(target_os = "linux")]
use rk_mount::rustix::fs::{self, CWD, FileType, Mode, OFlags, ResolveFlags};
#[cfg(target_os = "linux")]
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

    #[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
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

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::MetadataExt as _;

    use super::*;

    #[test]
    fn prepare_host_path_follows_legacy_container_log_symlink() {
        let base = std::env::temp_dir().join(format!(
            "rk-projected-legacy-log-link-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&base).ok();
        let pod_dir = base.join("pods/default_logger_uid-1/app");
        let ctr_dir = base.join("containers");
        std::fs::create_dir_all(&pod_dir).expect("pod log dir");
        std::fs::create_dir_all(&ctr_dir).expect("containers dir");

        let log_file = pod_dir.join("0.log");
        let payload = "2026-01-01T00:00:00Z stdout F hello-from-legacy-symlink\n";
        std::fs::write(&log_file, payload).expect("write log");
        let target_meta = std::fs::metadata(&log_file).expect("stat log");

        let legacy_link = ctr_dir.join("logger_default_app-k1234-0.log");
        std::os::unix::fs::symlink("../pods/default_logger_uid-1/app/0.log", &legacy_link)
            .expect("create legacy symlink");

        for ty in [
            HostPathType::Unset,
            HostPathType::File,
            HostPathType::FileOrCreate,
        ] {
            let resolved = prepare_host_path(legacy_link.to_str().expect("utf8"), ty)
                .expect("prepare_host_path resolves legacy container log symlink");
            assert_eq!(resolved.file_type(), FileType::RegularFile);
            let fd = resolved.into_fd();
            let st = fs::fstat(&fd).expect("fstat pinned");
            assert_eq!(
                (st.st_dev, st.st_ino),
                (target_meta.dev(), target_meta.ino()),
                "pinned fd must name the underlying regular log file for {ty:?}"
            );
            let read_back = std::fs::read_to_string(format!("/proc/self/fd/{}", fd.as_raw_fd()))
                .expect("read via pinned O_PATH fd");
            assert_eq!(read_back, payload);
        }

        std::fs::remove_dir_all(&base).ok();
    }
}
