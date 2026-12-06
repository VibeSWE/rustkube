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

use core::sync::atomic::{AtomicU64, Ordering};

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, RenameFlags, ResolveFlags, Stat};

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
/// every missing component is created through a private staging directory
/// (see below), so a racing symlink swap can never redirect creation outside
/// the root. Returns the pinned final directory.
///
/// Every directory *created* here gets exactly `mode` (including
/// `setgid`/sticky bits) so the kubelet's umask never strips permission
/// bits; pre-existing directories are left untouched — **never** re-moded.
///
/// A missing component is never `mkdirat`ed under its final name and then
/// re-opened by name for `fchmod` (a writer of the parent could substitute
/// another directory in between and have its permissions widened). Instead
/// a uniquely named `0o700` staging directory is created, opened
/// `O_NOFOLLOW`, verified to be a fresh, empty, private directory owned by
/// this process' euid on the parent's device (fail closed, touching nothing,
/// otherwise), `fchmod`ed through that fd while still private, and then
/// atomically moved to the final name with `renameat2(RENAME_NOREPLACE)`.
/// If the final name appeared meanwhile, the staging directory is removed
/// and the existing directory is opened without changing its mode. On a
/// filesystem without `RENAME_NOREPLACE` (`EINVAL`) the component is created
/// with a plain `mkdirat(mode)` (umask applies) and never `fchmod`ed by name.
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
            }) => match create_dir_exclusive(current.as_fd(), component, mode, &mut |_, _| {})? {
                Created::New(fd) => fd,
                Created::Existing => openat2_retry(
                    current.as_fd(),
                    component,
                    dir_flags | OFlags::NOFOLLOW,
                    Mode::empty(),
                    STRICT_RESOLVE,
                )
                .map_err(map_resolve_err(rel, "openat2(existing dir)"))?,
            },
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

/// `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`.
const STRICT_RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

/// Name prefix of the private staging directories of [`create_dir_exclusive`].
pub(crate) const STAGING_PREFIX: &str = ".rk-mkdir-";

/// Staging-name collisions tolerated before giving up (`EEXIST`).
const MAX_STAGING_ATTEMPTS: u32 = 16;

/// Per-process staging-name sequence (uniqueness within the process).
static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

/// Outcome of [`create_dir_exclusive`].
enum Created {
    /// A new directory carrying exactly the requested mode, pinned (`O_PATH`)
    /// from the very fd it was prepared through (never re-resolved by name).
    New(OwnedFd),
    /// The final name already exists (a concurrent creator won the
    /// `RENAME_NOREPLACE` race) or was created by the `EINVAL` fallback: the
    /// caller re-resolves it strictly and never changes its mode.
    Existing,
}

/// A fresh, unpredictable staging-directory name.
fn staging_name() -> String {
    let mut rnd = [0_u8; 8];
    // Best effort: the pid + per-process sequence already make it unique.
    rustix::rand::getrandom(&mut rnd, rustix::rand::GetRandomFlags::empty()).ok();
    format!(
        "{STAGING_PREFIX}{}-{:x}-{:016x}",
        rustix::process::getpid().as_raw_nonzero(),
        STAGING_SEQ.fetch_add(1, Ordering::Relaxed),
        u64::from_ne_bytes(rnd)
    )
}

/// `true` iff `parent/name` (not following symlinks) is the inode of `fd`.
fn same_inode_at(parent: BorrowedFd<'_>, name: &str, fd: &OwnedFd) -> bool {
    match (
        fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW),
        fs::fstat(fd),
    ) {
        (Ok(a), Ok(b)) => a.st_dev == b.st_dev && a.st_ino == b.st_ino,
        _ => false,
    }
}

/// Best-effort removal of our (empty) staging directory: only while
/// `parent/staging` still names the inode we created.
fn remove_staging(parent: BorrowedFd<'_>, staging: &str, ours: &OwnedFd) {
    if same_inode_at(parent, staging, ours) {
        fs::unlinkat(parent, staging, AtFlags::REMOVEDIR).ok();
    }
}

/// Proves `dir` is a staging directory this process just created: a
/// directory on `parent`'s device, owned by our euid, with no group/other
/// permission bits and no entries. A writer of `parent` that swapped another
/// directory in under the staging name fails this check (unless it is an
/// empty private directory owned by our own euid, which no other principal
/// can be harmed by), so it is never `fchmod`ed, renamed or removed.
fn verify_fresh_staging(parent: BorrowedFd<'_>, dir: &OwnedFd) -> Result<()> {
    let refuse = |op: &'static str| Error::Sys {
        op,
        errno: Errno::PERM,
    };
    let st = fs::fstat(dir).map_err(Error::sys("fstat(staging dir)"))?;
    let pst = fs::fstat(parent).map_err(Error::sys("fstat(staging parent)"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory || st.st_dev != pst.st_dev {
        return Err(refuse(
            "verify staging dir: not a directory on the parent's device",
        ));
    }
    if st.st_uid != rustix::process::geteuid().as_raw() {
        return Err(refuse("verify staging dir: foreign owner"));
    }
    if st.st_mode & 0o077 != 0 {
        return Err(refuse("verify staging dir: not private"));
    }
    let entries = fs::Dir::read_from(dir).map_err(Error::sys("read staging dir"))?;
    for entry in entries {
        let entry = entry.map_err(Error::sys("read staging dir"))?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            return Err(refuse("verify staging dir: not empty"));
        }
    }
    Ok(())
}

/// Creates `parent/name` with exactly `mode` without ever applying `mode`
/// to an inode looked up by a name a writer of `parent` controls (see
/// [`ensure_dir_beneath`]). `before_open` runs between the staging `mkdirat`
/// and its `O_NOFOLLOW` open (a no-op outside tests, where it injects a
/// substitution race).
fn create_dir_exclusive(
    parent: BorrowedFd<'_>,
    name: &str,
    mode: Mode,
    before_open: &mut dyn FnMut(BorrowedFd<'_>, &str),
) -> Result<Created> {
    let mut attempts = 0;
    let staging = loop {
        let candidate = staging_name();
        match fs::mkdirat(parent, candidate.as_str(), Mode::from_raw_mode(0o700)) {
            Ok(()) => break candidate,
            Err(Errno::EXIST) if attempts < MAX_STAGING_ATTEMPTS => attempts += 1,
            Err(errno) => {
                return Err(Error::Sys {
                    op: "mkdirat(staging dir)",
                    errno,
                });
            }
        }
    };
    before_open(parent, &staging);
    // `fchmod` needs a real (non-`O_PATH`) fd on the new inode.
    let rd = openat2_retry(
        parent,
        &staging,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
        STRICT_RESOLVE,
    )
    .map_err(map_resolve_err(name, "openat2(staging dir)"))?;
    // Not provably ours: fail closed without touching it.
    verify_fresh_staging(parent, &rd)?;
    // Still private (`0o700`, only reachable by our euid): applying the
    // final mode here can never widen anybody else's directory.
    if let Err(errno) = fs::fchmod(&rd, mode) {
        remove_staging(parent, &staging, &rd);
        return Err(Error::Sys {
            op: "fchmod(staging dir)",
            errno,
        });
    }
    match fs::renameat_with(
        parent,
        staging.as_str(),
        parent,
        name,
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => {
            // The staging name may have been swapped after our open: then the
            // final name binds a foreign inode and ours was never published.
            if !same_inode_at(parent, name, &rd) {
                return Err(Error::Sys {
                    op: "renameat2(staging dir): substituted before publication",
                    errno: Errno::PERM,
                });
            }
            let pinned = fs::openat(
                &rd,
                ".",
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(Error::sys("openat(created dir)"))?;
            Ok(Created::New(pinned))
        }
        Err(Errno::EXIST) => {
            remove_staging(parent, &staging, &rd);
            Ok(Created::Existing)
        }
        Err(Errno::INVAL) => {
            // No `RENAME_NOREPLACE` on this filesystem: plain `mkdirat`
            // (umask applies), never a by-name `fchmod`.
            remove_staging(parent, &staging, &rd);
            match fs::mkdirat(parent, name, mode) {
                Ok(()) | Err(Errno::EXIST) => Ok(Created::Existing),
                Err(errno) => Err(Error::Sys {
                    op: "mkdirat",
                    errno,
                }),
            }
        }
        Err(errno) => {
            remove_staging(parent, &staging, &rd);
            Err(Error::Sys {
                op: "renameat2(RENAME_NOREPLACE)",
                errno,
            })
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use super::{Created, STAGING_PREFIX, create_dir_exclusive, ensure_dir_beneath_strict};
    use rustix::fd::{AsFd, OwnedFd};
    use rustix::fs::{self, Mode, OFlags};

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "rk-mount-unit-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn open_dir(p: &Path) -> OwnedFd {
        fs::open(
            p,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    }

    fn mode_of(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
    }

    fn set_mode(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn staging_leftovers(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.starts_with(STAGING_PREFIX))
            .collect()
    }

    /// Newly created components get exactly the requested mode (setgid
    /// included); an existing private sibling and an existing prefix are
    /// never re-moded; no staging directory is left behind.
    #[test]
    fn created_dirs_get_exact_mode_and_existing_siblings_are_never_widened() {
        let t = scratch("exact");
        std::fs::create_dir(t.join("victim")).unwrap();
        std::fs::write(t.join("victim/secret"), b"s").unwrap();
        set_mode(&t.join("victim"), 0o700);
        std::fs::create_dir(t.join("pre")).unwrap();
        set_mode(&t.join("pre"), 0o750);
        let root = open_dir(&t);
        let want = 0o2777;
        let d = ensure_dir_beneath_strict(&root, "pre/a/b", Mode::from_raw_mode(want)).unwrap();
        assert!(d.is_dir());
        for p in ["pre/a", "pre/a/b"] {
            assert_eq!(mode_of(&t.join(p)), want, "{p}");
        }
        assert_eq!(mode_of(&t.join("pre")), 0o750, "existing prefix untouched");
        assert_eq!(mode_of(&t.join("victim")), 0o700, "sibling untouched");
        // Idempotent: an existing target is opened, never re-moded.
        set_mode(&t.join("pre/a/b"), 0o700);
        ensure_dir_beneath_strict(&root, "pre/a/b", Mode::from_raw_mode(want)).unwrap();
        assert_eq!(mode_of(&t.join("pre/a/b")), 0o700);
        for dir in [t.clone(), t.join("pre"), t.join("pre/a")] {
            assert!(staging_leftovers(&dir).is_empty(), "{}", dir.display());
        }
        std::fs::remove_dir_all(&t).ok();
    }

    /// A writer of the parent swaps another directory in under the staging
    /// name between `mkdirat` and the open: it is refused (never `fchmod`ed,
    /// renamed or removed) and nothing appears under the final name.
    #[test]
    fn substituted_staging_dir_is_never_chmoded_or_published() {
        let t = scratch("swap");
        // Non-empty private sibling (another container's directory).
        std::fs::create_dir(t.join("victim")).unwrap();
        std::fs::write(t.join("victim/secret"), b"s").unwrap();
        set_mode(&t.join("victim"), 0o700);
        // Empty but non-private sibling.
        std::fs::create_dir(t.join("shared")).unwrap();
        set_mode(&t.join("shared"), 0o755);
        let root = open_dir(&t);
        for (victim, mode) in [("victim", 0o700), ("shared", 0o755)] {
            let mut swapped = String::new();
            let res = create_dir_exclusive(
                root.as_fd(),
                "target",
                Mode::from_raw_mode(0o777),
                &mut |parent, staging| {
                    fs::renameat(parent, staging, parent, format!("moved-{victim}")).unwrap();
                    fs::renameat(parent, victim, parent, staging).unwrap();
                    staging.clone_into(&mut swapped);
                },
            );
            assert!(res.is_err(), "{victim}: substitution must fail closed");
            assert!(!t.join("target").exists(), "{victim}: nothing published");
            assert_eq!(mode_of(&t.join(&swapped)), mode, "{victim}: never re-moded");
            // Restore for the next round.
            std::fs::rename(t.join(&swapped), t.join(victim)).unwrap();
            std::fs::remove_dir(t.join(format!("moved-{victim}"))).unwrap();
        }
        assert!(t.join("victim/secret").exists());
        std::fs::remove_dir_all(&t).ok();
    }

    /// The final name appearing concurrently (here: before the call) wins:
    /// `RENAME_NOREPLACE` refuses, the staging directory is removed and the
    /// existing directory keeps its mode.
    #[test]
    fn racing_existing_target_is_kept_and_staging_removed() {
        let t = scratch("race");
        std::fs::create_dir(t.join("target")).unwrap();
        set_mode(&t.join("target"), 0o700);
        let root = open_dir(&t);
        let got = create_dir_exclusive(
            root.as_fd(),
            "target",
            Mode::from_raw_mode(0o777),
            &mut |_, _| {},
        )
        .unwrap();
        assert!(matches!(got, Created::Existing));
        assert_eq!(mode_of(&t.join("target")), 0o700);
        assert!(staging_leftovers(&t).is_empty());
        std::fs::remove_dir_all(&t).ok();
    }
}
