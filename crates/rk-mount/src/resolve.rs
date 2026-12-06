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

#![forbid(unsafe_code)]

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{self, FileType, Mode, OFlags, ResolveFlags, Stat};

use crate::acl;
use crate::error::{Errno, Error, Result};
use crate::mkdir::{Mkdir, mkdirat_exact};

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
/// every missing component is created by one `mkdirat` relative to the pinned
/// parent fd and then pinned `O_NOFOLLOW` with `RESOLVE_BENEATH |
/// RESOLVE_NO_SYMLINKS`, so a racing symlink swap can never redirect creation
/// outside the root. Returns the pinned final directory.
///
/// Every directory *created* here gets `mode`'s permission and sticky bits,
/// applied by the kernel inside the creating `mkdirat` itself with the umask
/// cleared on a private helper thread (see `crate::mkdir`); the process umask
/// is never changed, so group write survives any umask on every filesystem
/// (NFS included). `setgid` is inherited from a `setgid` parent as
/// `mkdir(2)` does everywhere (never cleared here), and — like upstream
/// `doSafeMakeDir`, which re-applies the requested mode to every component it
/// creates — `mode`'s `S_ISGID` is added below a non-`setgid` existing prefix,
/// and permission bits that the parent's POSIX default ACL masked away are
/// restored (see `settle_created_mode`). Ownership is whatever the
/// filesystem assigns — the caller's fsuid, or e.g. the anonymous UID of a
/// root-squashed NFS export — and is deliberately not checked.
///
/// That post-creation step is **add-only and proof-gated**: it runs only for
/// a name this call's `mkdirat` created (never after `EEXIST`), only on an
/// empty directory, never clears or narrows a bit, never touches a directory
/// whose `rwx` bits differ from `mode` unless the parent's default ACL
/// predicts exactly those bits and ACLs, and never widens a directory that
/// has no group or other access at all. A directory that a writer swaps in
/// under a just-created name — in particular an empty private `0700`
/// directory owned by the same UID — is therefore opened like a pre-existing
/// one and keeps its mode. There is no staging directory and no rename, so
/// no stray entry is left behind on any error or retry (a failing `fchmod`
/// leaves only the requested component itself, which a retry adopts).
///
/// # Errors
/// As [`resolve_subpath_beneath`]; [`Error::WrongType`] if an existing
/// component is not a directory; [`Error::Unsupported`] if the umask cannot
/// be cleared privately (`unshare(CLONE_FS)` denied) and would strip
/// requested bits; [`Error::Sys`] if re-applying the requested mode to a
/// directory this call created fails (`fchmod`).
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
/// component is not a directory; [`Error::Unsupported`] as
/// [`ensure_dir_beneath`]; [`Error::Sys`] if re-applying the requested
/// mode to a directory this call created fails (`fchmod`).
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
            }) => create_dir_component(current.as_fd(), component, &prefix, mode, |_, _| {})?,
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

/// Creates the single component `parent/name` with `mode` (see
/// [`ensure_dir_beneath`]) and pins whatever directory then holds that name
/// with a strict `O_PATH | O_NOFOLLOW` open beneath `parent`.
///
/// If a concurrent creator won the name (`EEXIST`) the directory is adopted
/// exactly like a pre-existing component and never modified. Only when this
/// call's `mkdirat` created the name does [`settle_created_mode`] inspect the
/// pinned inode — which a writer of `parent` may have swapped — and add
/// missing requested bits only under its proofs. `before_open` runs between
/// the `mkdirat` and the open (a no-op outside tests, where it injects that
/// race). `path` names the component in errors.
fn create_dir_component(
    parent: BorrowedFd<'_>,
    name: &str,
    path: &str,
    mode: Mode,
    mut before_open: impl FnMut(BorrowedFd<'_>, &str),
) -> Result<OwnedFd> {
    let parent_before = fs::fstat(parent).map_err(Error::sys("fstat(parent dir)"))?;
    let made = mkdirat_exact(parent, name, mode)?;
    before_open(parent, name);
    let pinned = openat2_retry(
        parent,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
        STRICT_RESOLVE,
    )
    .map_err(|errno| match errno {
        Errno::NOTDIR => Error::WrongType {
            path: path.to_owned(),
            expected: "directory",
        },
        _ => map_resolve_err(path, "openat2(created dir)")(errno),
    })?;
    if made == Mkdir::Created {
        settle_created_mode(parent, &parent_before, pinned.as_fd(), mode)?;
    }
    Ok(pinned)
}

/// Permission bits (`S_IRWXUGO`): what the umask or a default ACL can mask.
const PERM_BITS: u32 = 0o777;
/// Group + other permission bits: a directory with none of them is private.
const SHARED_PERM_BITS: u32 = 0o077;
/// Special bits that may be *added* to a directory this call created:
/// `S_ISGID` (which `mkdir(2)` only ever inherits) and `S_ISVTX`.
const ADDABLE_SPECIAL_BITS: u32 = 0o3000;

/// Re-applies `mode` to the directory pinned at a name this call's `mkdirat`
/// just created — upstream `doSafeMakeDir`'s `fchmod` — but only where that
/// provably cannot widen a directory a writer of `parent` swapped in:
///
/// * the change only **adds** bits: inherited `setgid` and every existing
///   bit are kept, nothing is cleared or narrowed;
/// * the directory is empty (read through `"."` of the pinned inode, which no
///   writer can swap);
/// * **Case A** — its `rwx` bits already equal `mode`'s, and only `S_ISGID`
///   (a non-`setgid` existing prefix: `mkdir(2)` never takes it from
///   `mode`) or `S_ISVTX` is missing: no access bit changes at all, so a
///   swapped private `0700` directory (`rwx` differ) never qualifies;
/// * **Case B** — its `rwx` bits differ: re-applied only if the parent's
///   POSIX default ACL explains them exactly ([`default_acl_explains`]).
///
/// Anything else — no default ACL, unreadable ACLs, a non-empty or foreign
/// directory — is adopted unchanged like a pre-existing component (the
/// pre-`fchmod` behavior). `fchmod` on the reopened fd (the caller's own
/// fsuid: owner, or `CAP_FOWNER`, also on a root-squashed export where the
/// server maps it to the directory's anonymous owner) is the only failure
/// reported.
fn settle_created_mode(
    parent: BorrowedFd<'_>,
    parent_before: &Stat,
    pinned: BorrowedFd<'_>,
    mode: Mode,
) -> Result<()> {
    let want = mode.as_raw_mode() & 0o7777;
    let st = fs::fstat(pinned).map_err(Error::sys("fstat(created dir)"))?;
    let have = st.st_mode & 0o7777;
    let target = (want & PERM_BITS) | ((have | want) & ADDABLE_SPECIAL_BITS);
    // Add-only: nothing to add, or a bit would be cleared/narrowed.
    if target == have || have & !target != 0 {
        return Ok(());
    }
    let Some(dir) = reopen_empty_dir(pinned) else {
        return Ok(());
    };
    let rwx_exact = have & PERM_BITS == want & PERM_BITS;
    if !rwx_exact && !default_acl_explains(parent, parent_before, &st, dir.as_fd(), want) {
        return Ok(());
    }
    fs::fchmod(&dir, Mode::from_raw_mode(target)).map_err(Error::sys("fchmod(created dir)"))
}

/// `true` only if `parent`'s POSIX default ACL accounts exactly for the
/// state of the empty directory `dir` (`st`), i.e. it is indistinguishable
/// from what `mkdirat(parent, _, want)` itself produced (`acl(5)`):
///
/// 1. its `rwx` bits equal the ACL-masked `want` ([`acl::inherit`]) — so
///    under `u::rwx,g::r-x,o::---` a swapped `0700` directory (`!= 0750`)
///    never qualifies;
/// 2. those bits grant group or other access: a directory created private
///    (e.g. `g::---,o::---`) is indistinguishable from a swapped private
///    directory and stays as the default ACL made it;
/// 3. its `ctime` is not older than `parent`'s before the `mkdirat`;
/// 4. its access ACL is exactly the inherited one (none when
///    mode-equivalent), and its default ACL is exactly `parent`'s.
fn default_acl_explains(
    parent: BorrowedFd<'_>,
    parent_before: &Stat,
    st: &Stat,
    dir: BorrowedFd<'_>,
    want: u32,
) -> bool {
    let Some(parent_dir) = reopen_dir(parent) else {
        return false;
    };
    let Ok(Some(default)) = acl::read(parent_dir.as_fd(), acl::DEFAULT) else {
        return false;
    };
    let Some(inherited) = acl::inherit(&default, want) else {
        return false;
    };
    let have = st.st_mode & PERM_BITS;
    have == inherited.perm_bits
        && have & SHARED_PERM_BITS != 0
        && ctime(st) >= ctime(parent_before)
        && acl::read(dir, acl::ACCESS) == Ok(inherited.access)
        && acl::read(dir, acl::DEFAULT) == Ok(Some(default))
}

/// `(st_ctime, st_ctime_nsec)`, widened losslessly on every architecture.
fn ctime(st: &Stat) -> (i128, i128) {
    (i128::from(st.st_ctime), i128::from(st.st_ctime_nsec))
}

/// Reopens a pinned directory for reading through `"."` — which names the
/// pinned inode itself, so no writer can substitute another — as needed by
/// `fchmod`, `fgetxattr` and `getdents` (an `O_PATH` fd refuses them).
fn reopen_dir(pinned: BorrowedFd<'_>) -> Option<OwnedFd> {
    fs::openat(
        pinned,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()
}

/// [`reopen_dir`], returned only if the directory has no entry besides `.`
/// and `..` (by `getdents`, not `st_nlink`, which e.g. btrfs keeps at 1).
fn reopen_empty_dir(pinned: BorrowedFd<'_>) -> Option<OwnedFd> {
    let dir = reopen_dir(pinned)?;
    for entry in fs::Dir::read_from(&dir).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            return None;
        }
    }
    Some(dir)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::print_stderr)]
mod tests {
    use std::collections::BTreeSet;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use super::{create_dir_component, ensure_dir_beneath, ensure_dir_beneath_strict};
    use crate::error::{Errno, Error};
    use crate::mkdir::{
        Mkdir, mkdirat_after_unshare, parse_status_umask, thread_umask, unshare_fs,
    };
    use rustix::fd::{AsFd, OwnedFd};
    use rustix::fs::{self, AtFlags, Gid, Mode, OFlags, Uid, XattrFlags};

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

    /// Every entry of `dir`: a leaked staging directory would show up here.
    fn entries(dir: &Path) -> BTreeSet<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .collect()
    }

    fn set<const N: usize>(names: [&str; N]) -> BTreeSet<String> {
        names.into_iter().map(str::to_owned).collect()
    }

    fn same_file(fd: &OwnedFd, p: &Path) -> bool {
        let (a, b) = (fs::fstat(fd).unwrap(), fs::lstat(p).unwrap());
        a.st_dev == b.st_dev && a.st_ino == b.st_ino
    }

    /// The process umask (the thread-group leader's `fs_struct`).
    fn process_umask() -> u32 {
        parse_status_umask(&std::fs::read_to_string("/proc/self/status").unwrap()).unwrap()
    }

    /// Runs `f` on a fresh scoped thread with a private (`unshare(CLONE_FS)`)
    /// umask of `mask`, so no other test observes it. Afterwards asserts that
    /// `mask` is still in force on that thread (the creation helper's
    /// `umask(0)` never leaked into its caller) and that the process umask is
    /// unchanged. `None` (test skipped) where `unshare(CLONE_FS)` is denied.
    fn with_thread_umask<R: Send>(mask: u32, f: impl FnOnce() -> R + Send) -> Option<R> {
        let process_before = process_umask();
        let out = std::thread::scope(|s| {
            s.spawn(move || {
                if let Err(errno) = unshare_fs() {
                    eprintln!("skipping: unshare(CLONE_FS) denied ({errno})");
                    return None;
                }
                rustix::process::umask(Mode::from_raw_mode(mask));
                let out = f();
                assert_eq!(thread_umask(), Some(mask), "caller umask mutated");
                Some(out)
            })
            .join()
            .unwrap()
        });
        assert_eq!(process_umask(), process_before, "process umask mutated");
        out
    }

    /// Astra R2 P1 (Rule 3, `RENAME_NOREPLACE` fallback): under umask 0022
    /// and 0077 a `02770` request below a `02770` parent yields `02770` on
    /// every created component (group write kept, setgid inherited), and a
    /// `0777` / `01777` request is exact too. No rename is involved at all,
    /// so filesystems rejecting rename flags (Linux NFS) behave the same.
    #[test]
    fn created_dirs_keep_group_write_and_setgid_under_any_umask() {
        for mask in [0o022, 0o077] {
            let t = scratch("umask");
            set_mode(&t, 0o2770);
            assert_eq!(mode_of(&t), 0o2770, "fixture parent must be setgid");
            std::fs::create_dir(t.join("plain")).unwrap();
            set_mode(&t.join("plain"), 0o755);
            let root = open_dir(&t);
            let Some(()) = with_thread_umask(mask, || {
                let d =
                    ensure_dir_beneath_strict(&root, "a/b/c", Mode::from_raw_mode(0o2770)).unwrap();
                assert!(d.is_dir());
                ensure_dir_beneath(&root, "plain/w", Mode::from_raw_mode(0o777)).unwrap();
                ensure_dir_beneath(&root, "plain/s", Mode::from_raw_mode(0o1777)).unwrap();
            }) else {
                return;
            };
            for p in ["a", "a/b", "a/b/c"] {
                assert_eq!(mode_of(&t.join(p)), 0o2770, "umask {mask:o}: {p}");
            }
            assert_eq!(mode_of(&t.join("plain/w")), 0o777, "umask {mask:o}");
            assert_eq!(mode_of(&t.join("plain/s")), 0o1777, "umask {mask:o}");
            assert_eq!(entries(&t), set(["a", "plain"]));
            assert_eq!(entries(&t.join("plain")), set(["s", "w"]));
            std::fs::remove_dir_all(&t).ok();
        }
    }

    /// Newly created components get exactly the requested mode (setgid via
    /// the setgid parent); an existing private sibling and an existing prefix
    /// are never re-moded; an existing target is opened, never re-moded.
    #[test]
    fn created_dirs_get_exact_mode_and_existing_dirs_are_never_widened() {
        let t = scratch("exact");
        std::fs::create_dir(t.join("victim")).unwrap();
        std::fs::write(t.join("victim/secret"), b"s").unwrap();
        set_mode(&t.join("victim"), 0o700);
        std::fs::create_dir(t.join("pre")).unwrap();
        set_mode(&t.join("pre"), 0o2750);
        // Empty, private and owned by our euid: passed every R2 check.
        std::fs::create_dir(t.join("pre/empty")).unwrap();
        set_mode(&t.join("pre/empty"), 0o700);
        let root = open_dir(&t);
        let want = 0o2777;
        let Some(()) = with_thread_umask(0o077, || {
            let d = ensure_dir_beneath_strict(&root, "pre/a/b", Mode::from_raw_mode(want)).unwrap();
            assert!(d.is_dir());
            let e =
                ensure_dir_beneath_strict(&root, "pre/empty", Mode::from_raw_mode(want)).unwrap();
            assert!(same_file(&e.into_fd(), &t.join("pre/empty")));
        }) else {
            return;
        };
        for p in ["pre/a", "pre/a/b"] {
            assert_eq!(mode_of(&t.join(p)), want, "{p}");
        }
        assert_eq!(mode_of(&t.join("pre")), 0o2750, "existing prefix untouched");
        assert_eq!(
            mode_of(&t.join("pre/empty")),
            0o700,
            "existing target untouched"
        );
        assert_eq!(mode_of(&t.join("victim")), 0o700, "sibling untouched");
        // Idempotent: an existing target is opened, never re-moded.
        set_mode(&t.join("pre/a/b"), 0o700);
        ensure_dir_beneath_strict(&root, "pre/a/b", Mode::from_raw_mode(want)).unwrap();
        assert_eq!(mode_of(&t.join("pre/a/b")), 0o700);
        assert_eq!(entries(&t), set(["pre", "victim"]));
        assert_eq!(entries(&t.join("pre")), set(["a", "empty"]));
        assert_eq!(entries(&t.join("pre/a")), set(["b"]));
        std::fs::remove_dir_all(&t).ok();
    }

    /// Astra R2 P1 (Rule 2): a writer of the parent swaps an empty, private
    /// directory owned by our own euid (another root workload's directory on
    /// a shared volume) in under the just-created name before it is opened.
    /// It is adopted like a pre-existing directory and keeps `0700`: nothing
    /// is ever `fchmod`ed, while the inode we created already carried the
    /// exact mode from its `mkdirat`.
    #[test]
    fn substituted_component_is_adopted_never_widened() {
        let t = scratch("swap");
        std::fs::create_dir(t.join("victim")).unwrap();
        set_mode(&t.join("victim"), 0o700);
        let root = open_dir(&t);
        let Some(res) = with_thread_umask(0o022, || {
            create_dir_component(
                root.as_fd(),
                "target",
                "target",
                Mode::from_raw_mode(0o777),
                |parent, name| {
                    fs::renameat(parent, name, parent, "ours").unwrap();
                    fs::renameat(parent, "victim", parent, name).unwrap();
                },
            )
        }) else {
            return;
        };
        let pinned = res.unwrap();
        assert!(
            same_file(&pinned, &t.join("target")),
            "pins the name's holder"
        );
        assert_eq!(mode_of(&t.join("target")), 0o700, "never widened");
        assert_eq!(mode_of(&t.join("ours")), 0o777, "exact at creation");
        assert_eq!(entries(&t), set(["ours", "target"]));
        std::fs::remove_dir_all(&t).ok();
    }

    /// Astra R2 P1 (Rule 3, root-squashed NFS): a new directory owned by a
    /// UID other than our euid (the server's anonymous UID; emulated with
    /// `chown` when running as root) is accepted with its exact mode, and
    /// failing creations — retried — never leave anything behind.
    #[test]
    fn server_mapped_owner_is_accepted_and_nothing_is_left_behind() {
        let t = scratch("squash");
        std::fs::write(t.join("file"), b"x").unwrap();
        let root = open_dir(&t);
        let root_user = rustix::process::geteuid().is_root();
        let Some(res) = with_thread_umask(0o022, || {
            create_dir_component(
                root.as_fd(),
                "sub",
                "sub",
                Mode::from_raw_mode(0o770),
                |parent, name| {
                    if root_user {
                        fs::chownat(
                            parent,
                            name,
                            Some(Uid::from_raw(65534)),
                            Some(Gid::from_raw(65534)),
                            AtFlags::SYMLINK_NOFOLLOW,
                        )
                        .unwrap();
                    }
                },
            )
        }) else {
            return;
        };
        let pinned = res.unwrap();
        assert!(same_file(&pinned, &t.join("sub")));
        assert_eq!(mode_of(&t.join("sub")), 0o770);
        if root_user {
            assert_eq!(
                std::fs::symlink_metadata(t.join("sub")).unwrap().uid(),
                65534
            );
        }
        // A retried creation over a non-directory fails closed, cleanly.
        for _ in 0..3 {
            let err = create_dir_component(
                root.as_fd(),
                "file",
                "file",
                Mode::from_raw_mode(0o750),
                |_, _| {},
            )
            .unwrap_err();
            assert!(matches!(err, Error::WrongType { .. }), "{err}");
        }
        // A refused `mkdirat` (unprivileged only: root bypasses `EACCES`).
        std::fs::create_dir(t.join("ro")).unwrap();
        set_mode(&t.join("ro"), 0o555);
        if !root_user {
            for _ in 0..3 {
                let err = ensure_dir_beneath_strict(&root, "ro/x", Mode::from_raw_mode(0o750))
                    .unwrap_err();
                assert_eq!(err.errno(), Some(Errno::ACCESS), "{err}");
            }
        }
        assert!(entries(&t.join("ro")).is_empty());
        assert_eq!(entries(&t), set(["file", "ro", "sub"]));
        set_mode(&t.join("ro"), 0o755);
        std::fs::remove_dir_all(&t).ok();
    }

    /// Where `unshare(CLONE_FS)` is denied, plain `mkdirat` is used only if
    /// the (shared, never modified) umask strips none of the requested
    /// bits; otherwise creation fails closed and creates nothing.
    #[test]
    fn denied_unshare_falls_back_only_when_exact() {
        let t = scratch("fallback");
        let root = open_dir(&t);
        let denied = Err(Errno::PERM);
        let Some(()) = with_thread_umask(0o022, || {
            let m = Mode::from_raw_mode;
            let got = mkdirat_after_unshare(root.as_fd(), "ok", m(0o755), denied).unwrap();
            assert_eq!(got, Mkdir::Created);
            let got = mkdirat_after_unshare(root.as_fd(), "ok", m(0o755), denied).unwrap();
            assert_eq!(got, Mkdir::Exists);
            let err = mkdirat_after_unshare(root.as_fd(), "gw", m(0o775), denied).unwrap_err();
            assert!(
                matches!(
                    err,
                    Error::Unsupported {
                        errno: Errno::PERM,
                        ..
                    }
                ),
                "{err}"
            );
        }) else {
            return;
        };
        assert_eq!(mode_of(&t.join("ok")), 0o755);
        assert_eq!(entries(&t), set(["ok"]));
        std::fs::remove_dir_all(&t).ok();
    }

    /// The public API never changes the umask of its caller or the process,
    /// whether or not `unshare(CLONE_FS)` is permitted here (`0700` is exact
    /// under every umask, so this runs everywhere).
    #[test]
    fn process_and_caller_umask_are_never_mutated() {
        let t = scratch("procmask");
        let root = open_dir(&t);
        let (process_before, caller_before) = (process_umask(), thread_umask());
        ensure_dir_beneath_strict(&root, "x/y", Mode::from_raw_mode(0o700)).unwrap();
        assert_eq!(process_umask(), process_before);
        assert_eq!(thread_umask(), caller_before);
        assert_eq!(mode_of(&t.join("x/y")), 0o700);
        std::fs::remove_dir_all(&t).ok();
    }

    /// `u::<u>,g::<g>,o::<o>` as a `system.posix_acl_*` xattr value.
    fn minimal_acl(u: u16, g: u16, o: u16) -> Vec<u8> {
        let mut v = 2_u32.to_le_bytes().to_vec();
        for (tag, perm) in [(0x01_u16, u), (0x04, g), (0x20, o)] {
            v.extend_from_slice(&tag.to_le_bytes());
            v.extend_from_slice(&perm.to_le_bytes());
            v.extend_from_slice(&u32::MAX.to_le_bytes());
        }
        v
    }

    /// Sets the default ACL of `dir`; `false` (test skipped) only where the
    /// filesystem has no POSIX ACL support (`EOPNOTSUPP`).
    fn set_default_acl(dir: &Path, acl: &[u8]) -> bool {
        match fs::fsetxattr(
            open_dir(dir),
            "system.posix_acl_default",
            acl,
            XattrFlags::empty(),
        ) {
            Ok(()) => true,
            Err(Errno::OPNOTSUPP) => {
                eprintln!("skipping: no POSIX ACL support on {}", dir.display());
                false
            }
            Err(errno) => panic!("fsetxattr(posix_acl_default): {errno}"),
        }
    }

    /// Astra R3 P1 (Rule 3, default ACL): below a `02770` volume root whose
    /// default ACL is `u::rwx,g::r-x,o::---`, `mkdirat` itself yields
    /// `02750` (`acl(5)`, umask irrelevant). Every created component is
    /// re-moded to the requested `02770`, so `fsGroup` members keep group
    /// write; an existing component is never re-moded.
    #[test]
    fn default_acl_cannot_strip_group_write() {
        let t = scratch("acl");
        set_mode(&t, 0o2770);
        if !set_default_acl(&t, &minimal_acl(7, 5, 0)) {
            return;
        }
        std::fs::create_dir(t.join("old")).unwrap();
        assert_eq!(mode_of(&t.join("old")), 0o2750, "fixture: ACL-masked");
        let root = open_dir(&t);
        let want = Mode::from_raw_mode(0o2770);
        let Some(()) = with_thread_umask(0o022, || {
            let d = ensure_dir_beneath_strict(&root, "a/b", want).unwrap();
            assert!(same_file(&d.into_fd(), &t.join("a/b")));
            ensure_dir_beneath(&root, "old/x", want).unwrap();
        }) else {
            return;
        };
        for p in ["a", "a/b", "old/x"] {
            assert_eq!(mode_of(&t.join(p)), 0o2770, "{p}");
        }
        assert_eq!(mode_of(&t.join("old")), 0o2750, "existing never re-moded");
        // Idempotent: an existing target is opened, never re-moded.
        set_mode(&t.join("a/b"), 0o2750);
        ensure_dir_beneath_strict(&root, "a/b", want).unwrap();
        assert_eq!(mode_of(&t.join("a/b")), 0o2750);
        assert_eq!(entries(&t), set(["a", "old"]));
        std::fs::remove_dir_all(&t).ok();
    }

    /// Astra R2/R3 Rule 2 under a default ACL: an empty private `0700`
    /// directory (owned by our own euid) swapped in under a just-created
    /// name keeps `0700` whether or not the parent has the default ACL
    /// `u::rwx,g::r-x,o::---`, and whether the victim predates the ACL or
    /// inherited it. Our own (renamed-away) directory is never touched
    /// either: only the inode holding the name is ever considered.
    #[test]
    fn swapped_private_dir_is_never_widened_with_or_without_default_acl() {
        for with_acl in [false, true] {
            let t = scratch("aclswap");
            set_mode(&t, 0o2770);
            std::fs::create_dir(t.join("victim1")).unwrap();
            set_mode(&t.join("victim1"), 0o700);
            if with_acl && !set_default_acl(&t, &minimal_acl(7, 5, 0)) {
                return;
            }
            std::fs::create_dir(t.join("victim2")).unwrap();
            set_mode(&t.join("victim2"), 0o700);
            let root = open_dir(&t);
            for (victim, target, ours) in [("victim1", "t1", "o1"), ("victim2", "t2", "o2")] {
                let Some(res) = with_thread_umask(0o022, || {
                    create_dir_component(
                        root.as_fd(),
                        target,
                        target,
                        Mode::from_raw_mode(0o2770),
                        |parent, name| {
                            fs::renameat(parent, name, parent, ours).unwrap();
                            fs::renameat(parent, victim, parent, name).unwrap();
                        },
                    )
                }) else {
                    return;
                };
                assert!(same_file(&res.unwrap(), &t.join(target)), "{victim}");
                assert_eq!(mode_of(&t.join(target)), 0o700, "acl={with_acl} {victim}");
                let created = if with_acl { 0o2750 } else { 0o2770 };
                assert_eq!(mode_of(&t.join(ours)), created, "acl={with_acl} {ours}");
            }
            assert_eq!(entries(&t), set(["o1", "o2", "t1", "t2"]));
            std::fs::remove_dir_all(&t).ok();
        }
    }

    /// A default ACL that makes new directories private (`g::---,o::---`):
    /// the created `02700` is indistinguishable from a swapped-in private
    /// directory, so it keeps exactly what the ACL dictates — never widened —
    /// and so does a swapped `0700` victim.
    #[test]
    fn private_default_acl_result_is_never_widened() {
        let t = scratch("aclpriv");
        set_mode(&t, 0o2770);
        if !set_default_acl(&t, &minimal_acl(7, 0, 0)) {
            return;
        }
        std::fs::create_dir(t.join("victim")).unwrap();
        set_mode(&t.join("victim"), 0o700);
        let root = open_dir(&t);
        let want = Mode::from_raw_mode(0o2770);
        let Some(()) = with_thread_umask(0o022, || {
            ensure_dir_beneath_strict(&root, "p", want).unwrap();
            create_dir_component(root.as_fd(), "s", "s", want, |parent, name| {
                fs::renameat(parent, name, parent, "ours").unwrap();
                fs::renameat(parent, "victim", parent, name).unwrap();
            })
            .unwrap();
        }) else {
            return;
        };
        assert_eq!(mode_of(&t.join("p")), 0o2700);
        assert_eq!(mode_of(&t.join("s")), 0o700);
        assert_eq!(entries(&t), set(["ours", "p", "s"]));
        std::fs::remove_dir_all(&t).ok();
    }

    /// Astra R3 P1 (Rule 3, non-`setgid` prefix): below a `02770` volume
    /// root, an existing `0770` prefix `pre` would make `mkdirat` create
    /// `pre/new` as `00770`. The missing `S_ISGID` is added (no access bit
    /// changes), so `pre/new` and `pre/new/deep` are `02770` under any
    /// umask, while `pre` itself is untouched. An inherited `setgid` is
    /// never cleared when `mode` lacks it.
    #[test]
    fn non_setgid_prefix_does_not_break_setgid_inheritance() {
        for mask in [0o022, 0o077] {
            let t = scratch("prefix");
            set_mode(&t, 0o2770);
            std::fs::create_dir(t.join("pre")).unwrap();
            set_mode(&t.join("pre"), 0o770);
            let root = open_dir(&t);
            let Some(()) = with_thread_umask(mask, || {
                let m = Mode::from_raw_mode;
                ensure_dir_beneath_strict(&root, "pre/new/deep", m(0o2770)).unwrap();
                ensure_dir_beneath_strict(&root, "pre/plain", m(0o770)).unwrap();
                ensure_dir_beneath_strict(&root, "pre/new/keep", m(0o770)).unwrap();
            }) else {
                return;
            };
            assert_eq!(mode_of(&t.join("pre")), 0o770, "umask {mask:o}: existing");
            for p in ["pre/new", "pre/new/deep", "pre/new/keep"] {
                assert_eq!(mode_of(&t.join(p)), 0o2770, "umask {mask:o}: {p}");
            }
            assert_eq!(mode_of(&t.join("pre/plain")), 0o770, "umask {mask:o}");
            assert_eq!(entries(&t.join("pre")), set(["new", "plain"]));
            assert_eq!(entries(&t.join("pre/new")), set(["deep", "keep"]));
            std::fs::remove_dir_all(&t).ok();
        }
    }
}
