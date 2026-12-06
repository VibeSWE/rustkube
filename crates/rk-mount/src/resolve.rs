//! Kernel-enforced path resolution relative to a pinned volume-root dirfd
//! (ADR-009).
//!
//! * **User `subPath` / `subPathExpr`** → [`resolve_subpath_beneath`]:
//!   `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)`. Any symlink, `..` or
//!   chained-symlink walk that would leave the root fails with `EXDEV`
//!   ([`Error::Escape`]) and the container start fails closed, matching
//!   upstream Kubernetes semantics.
//! * **Kubelet-internal walks** → [`resolve_internal_in_root`]:
//!   `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`, which *clamps*
//!   escaping symlinks to the root (chroot-like) instead of failing.
//!
//! Both return an `O_PATH` fd that pins the resolved inode, so the later
//! `open_tree`/`move_mount` publication (see [`crate::clone_tree`]) operates on
//! exactly the inode that was checked — there is no TOCTOU window between
//! "resolve" and "mount".

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{self, FileType, Mode, OFlags, ResolveFlags, Stat};

use crate::error::{Errno, Error, Result};

/// Maximum accepted relative path length (bytes), matching upstream
/// `maxPathLength`.
pub const MAX_PATH_LEN: usize = 4096;
/// Maximum accepted path component length (bytes), matching `NAME_MAX`.
pub const MAX_COMPONENT_LEN: usize = 255;

/// `openat2` returns `EAGAIN` for `RESOLVE_BENEATH`/`RESOLVE_IN_ROOT` lookups
/// that raced with a concurrent rename or mount anywhere on the system (the
/// kernel cannot prove `..` stayed beneath). Retrying is safe; giving up is
/// fail-closed.
const MAX_EAGAIN_RETRIES: u32 = 64;

/// Lexically validates a user-supplied relative path (`subPath`, projected
/// item `path`): non-absolute, no `..` component, no NUL, bounded length.
///
/// This mirrors API-server validation and is *defence in depth only*: the
/// real guarantee comes from the kernel (`RESOLVE_BENEATH`), which also
/// covers symlinks that this lexical check cannot see.
///
/// # Errors
/// [`Error::InvalidPath`] describing the first violation found.
pub fn validate_relative_path(path: &str) -> Result<()> {
    let invalid = |reason| Error::InvalidPath {
        path: path.to_owned(),
        reason,
    };
    if path.len() > MAX_PATH_LEN {
        return Err(invalid("longer than 4096 bytes"));
    }
    if path.contains('\0') {
        return Err(invalid("contains a NUL byte"));
    }
    if path.starts_with('/') {
        return Err(invalid("must be a relative path"));
    }
    for component in path.split('/') {
        if component == ".." {
            return Err(invalid("must not contain '..'"));
        }
        if component.len() > MAX_COMPONENT_LEN {
            return Err(invalid("path component longer than 255 bytes"));
        }
    }
    Ok(())
}

/// An `O_PATH` fd pinning a resolved inode plus its `fstat` metadata.
#[derive(Debug)]
pub struct Resolved {
    fd: OwnedFd,
    stat: Stat,
}

impl Resolved {
    /// Wraps an already-open fd, `fstat`ing it.
    ///
    /// # Errors
    /// [`Error::Sys`] if `fstat` fails.
    pub fn from_fd(fd: OwnedFd) -> Result<Self> {
        let stat = fs::fstat(&fd).map_err(Error::sys("fstat"))?;
        Ok(Self { fd, stat })
    }

    /// The pinned `O_PATH` fd.
    #[must_use]
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Consumes `self`, returning the pinned fd.
    #[must_use]
    pub fn into_fd(self) -> OwnedFd {
        self.fd
    }

    /// `fstat` metadata captured at resolution time.
    #[must_use]
    pub fn stat(&self) -> &Stat {
        &self.stat
    }

    /// File type of the pinned inode.
    #[must_use]
    pub fn file_type(&self) -> FileType {
        FileType::from_raw_mode(self.stat.st_mode)
    }

    /// `true` if the pinned inode is a directory.
    #[must_use]
    pub fn is_dir(&self) -> bool {
        self.file_type() == FileType::Directory
    }
}

fn openat2_retry(
    dirfd: BorrowedFd<'_>,
    path: &str,
    oflags: OFlags,
    mode: Mode,
    resolve: ResolveFlags,
) -> core::result::Result<OwnedFd, Errno> {
    let mut attempts = 0;
    loop {
        match fs::openat2(dirfd, path, oflags | OFlags::CLOEXEC, mode, resolve) {
            Err(Errno::AGAIN) if attempts < MAX_EAGAIN_RETRIES => attempts += 1,
            other => return other,
        }
    }
}

fn map_resolve_err<'a>(path: &'a str, op: &'static str) -> impl FnOnce(Errno) -> Error + 'a {
    move |errno| match errno {
        Errno::XDEV => Error::Escape {
            path: path.to_owned(),
        },
        Errno::NOSYS => Error::Unsupported {
            what: "openat2(2) (Linux >= 5.6)",
            errno,
        },
        _ => Error::Sys { op, errno },
    }
}

fn non_empty(path: &str) -> &str {
    if path.is_empty() { "." } else { path }
}

/// Kernel-only primitive: `openat2(root, rel, oflags, RESOLVE_BENEATH |
/// RESOLVE_NO_MAGICLINKS)`. Performs **no** lexical validation, so `..`,
/// absolute paths and symlinks are judged purely by the kernel.
///
/// # Errors
/// [`Error::Escape`] (`EXDEV`) if resolution would leave `root`;
/// [`Error::Unsupported`] if the kernel lacks `openat2`; otherwise
/// [`Error::Sys`].
pub fn open_beneath(root: impl AsFd, rel: &str, oflags: OFlags) -> Result<OwnedFd> {
    let rel = non_empty(rel);
    openat2_retry(
        root.as_fd(),
        rel,
        oflags,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(map_resolve_err(rel, "openat2(RESOLVE_BENEATH)"))
}

/// [`open_beneath`] that additionally refuses to cross any mount point
/// (`RESOLVE_NO_XDEV`): every component, including bind mounts of the same
/// filesystem, must stay on `root`'s mount. Used to pin the parent of a
/// path that is about to receive a publication, so the path can never lie
/// inside another (already mounted) volume.
///
/// # Errors
/// [`Error::Escape`] (`EXDEV`) for an escape *or* a mount crossing;
/// otherwise as [`open_beneath`].
pub fn open_beneath_no_xdev(root: impl AsFd, rel: &str, oflags: OFlags) -> Result<OwnedFd> {
    let rel = non_empty(rel);
    openat2_retry(
        root.as_fd(),
        rel,
        oflags,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(map_resolve_err(
        rel,
        "openat2(RESOLVE_BENEATH|RESOLVE_NO_XDEV)",
    ))
}

/// Kernel-only primitive: `openat2(root, rel, oflags, RESOLVE_IN_ROOT |
/// RESOLVE_NO_MAGICLINKS)`. Absolute paths, `..` and absolute symlink
/// targets are interpreted relative to `root` (clamped), never escaping it.
///
/// # Errors
/// [`Error::Unsupported`] if the kernel lacks `openat2`; otherwise
/// [`Error::Sys`].
pub fn open_in_root(root: impl AsFd, rel: &str, oflags: OFlags) -> Result<OwnedFd> {
    let rel = non_empty(rel);
    openat2_retry(
        root.as_fd(),
        rel,
        oflags,
        Mode::empty(),
        ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(map_resolve_err(rel, "openat2(RESOLVE_IN_ROOT)"))
}

/// Resolves a user `subPath` beneath the volume root dirfd and pins the
/// result with an `O_PATH` fd (ADR-009).
///
/// The path is first validated lexically ([`validate_relative_path`]); then
/// the kernel walks it with `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS`, so a
/// symlink anywhere in the chain that points outside `root` — absolute,
/// `..`-relative or chained through other symlinks — fails with `EXDEV`.
/// An empty `subpath` resolves to the root itself.
///
/// # Errors
/// [`Error::InvalidPath`], [`Error::Escape`], [`Error::Unsupported`] or
/// [`Error::Sys`] (e.g. `ENOENT`).
pub fn resolve_subpath_beneath(root: impl AsFd, subpath: &str) -> Result<Resolved> {
    validate_relative_path(subpath)?;
    Resolved::from_fd(open_beneath(root, subpath, OFlags::PATH)?)
}

/// Kernel-only primitive: `openat2(root, rel, oflags, RESOLVE_BENEATH |
/// RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`. Like [`open_beneath`], but
/// **every** symlink on the walk (including in-tree ones and the final
/// component) fails with `ELOOP`, so a writer racing symlinks into a shared
/// volume can never steer the lookup at all.
///
/// # Errors
/// [`Error::Escape`] (`EXDEV`) for `..`/absolute escapes,
/// [`Error::Sys`] with `ELOOP` for any symlink, [`Error::Unsupported`]
/// without `openat2`, otherwise [`Error::Sys`].
pub fn open_beneath_no_symlinks(root: impl AsFd, rel: &str, oflags: OFlags) -> Result<OwnedFd> {
    let rel = non_empty(rel);
    openat2_retry(
        root.as_fd(),
        rel,
        oflags,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(map_resolve_err(
        rel,
        "openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)",
    ))
}

/// Strict [`resolve_subpath_beneath`]: lexical validation, then
/// [`open_beneath_no_symlinks`] (no symlink may appear anywhere on the
/// walk). Used for every volume a container can write to, where an in-tree
/// symlink is attacker-controlled.
///
/// # Errors
/// [`Error::InvalidPath`], [`Error::Escape`], [`Error::Unsupported`] or
/// [`Error::Sys`] (`ELOOP` for any symlink, `ENOENT`, ...).
pub fn resolve_subpath_beneath_strict(root: impl AsFd, subpath: &str) -> Result<Resolved> {
    validate_relative_path(subpath)?;
    Resolved::from_fd(open_beneath_no_symlinks(root, subpath, OFlags::PATH)?)
}

/// Resolves a kubelet-internal relative path with `RESOLVE_IN_ROOT`
/// (escaping symlinks are clamped to `root`, never followed outside it) and
/// pins the result with an `O_PATH` fd.
///
/// # Errors
/// [`Error::InvalidPath`] for NUL bytes, otherwise as [`open_in_root`].
pub fn resolve_internal_in_root(root: impl AsFd, rel: &str) -> Result<Resolved> {
    if rel.contains('\0') {
        return Err(Error::InvalidPath {
            path: rel.to_owned(),
            reason: "contains a NUL byte",
        });
    }
    Resolved::from_fd(open_in_root(root, rel, OFlags::PATH)?)
}

/// `mkdir -p` beneath `root`, kernel-enforced: existing prefixes are resolved
/// with `RESOLVE_BENEATH` (symlinks allowed only if they stay inside), and
/// every newly created component is created with `mkdirat` and re-opened with
/// `O_NOFOLLOW | RESOLVE_NO_SYMLINKS`, so a racing symlink swap can never
/// redirect creation outside the root. Returns the pinned final directory.
///
/// Every directory *created* here is `fchmod`ed to exactly `mode` (including
/// `setgid`/sticky bits) so the kubelet's umask never strips permission
/// bits; pre-existing directories are left untouched.
///
/// # Errors
/// As [`resolve_subpath_beneath`]; [`Error::WrongType`] if an existing
/// component is not a directory.
pub fn ensure_dir_beneath(root: impl AsFd, rel: &str, mode: Mode) -> Result<Resolved> {
    ensure_dir_beneath_inner(root, rel, mode, false)
}

/// Strict [`ensure_dir_beneath`]: every existing component (and every newly
/// created component) is opened with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
/// RESOLVE_NO_MAGICLINKS`, so **no** symlink anywhere on the walk — including
/// in-tree symlinks inside a container-writable volume — can steer creation
/// or bind mounting.
///
/// # Errors
/// As [`resolve_subpath_beneath_strict`]; [`Error::WrongType`] if an existing
/// component is not a directory.
pub fn ensure_dir_beneath_strict(root: impl AsFd, rel: &str, mode: Mode) -> Result<Resolved> {
    ensure_dir_beneath_inner(root, rel, mode, true)
}

fn ensure_dir_beneath_inner(
    root: impl AsFd,
    rel: &str,
    mode: Mode,
    strict: bool,
) -> Result<Resolved> {
    validate_relative_path(rel)?;
    let root = root.as_fd();
    let components: Vec<&str> = rel
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    let dir_flags = OFlags::PATH | OFlags::DIRECTORY;
    let open_step = |path: &str| {
        if strict {
            open_beneath_no_symlinks(root, path, dir_flags)
        } else {
            open_beneath(root, path, dir_flags)
        }
    };
    let mut current = open_step(".")?;
    let mut prefix = String::with_capacity(rel.len());
    for component in components {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(component);
        current = match open_step(&prefix) {
            Ok(fd) => fd,
            Err(Error::Sys {
                errno: Errno::NOENT,
                ..
            }) => {
                let created = match fs::mkdirat(&current, component, mode) {
                    Ok(()) => true,
                    Err(Errno::EXIST) => false,
                    Err(errno) => {
                        return Err(Error::Sys {
                            op: "mkdirat",
                            errno,
                        });
                    }
                };
                let resolve =
                    ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
                if created {
                    // `fchmod` needs a real (non-`O_PATH`) fd on the new inode.
                    let rd = openat2_retry(
                        current.as_fd(),
                        component,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
                        Mode::empty(),
                        resolve,
                    )
                    .map_err(map_resolve_err(rel, "openat2(created dir)"))?;
                    fs::fchmod(&rd, mode).map_err(Error::sys("fchmod(created dir)"))?;
                    fs::openat(&rd, ".", dir_flags | OFlags::CLOEXEC, Mode::empty())
                        .map_err(Error::sys("openat(created dir)"))?
                } else {
                    openat2_retry(
                        current.as_fd(),
                        component,
                        dir_flags | OFlags::NOFOLLOW,
                        Mode::empty(),
                        resolve,
                    )
                    .map_err(map_resolve_err(rel, "openat2(created dir)"))?
                }
            }
            Err(Error::Sys {
                errno: Errno::NOTDIR,
                ..
            }) => {
                return Err(Error::WrongType {
                    path: prefix,
                    expected: "directory",
                });
            }
            Err(e) => return Err(e),
        };
    }
    Resolved::from_fd(current)
}
