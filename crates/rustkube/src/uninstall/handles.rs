//! F-324 R7-5 / R7-6 (U5): uninstall acts only through directory handles.
//!
//! Each fixed root (data, run, `/etc` and unit dirs, cgroup parents, pin
//! roots, the binary's directory) is opened ONCE: its parent with
//! `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` from `/` (a separately
//! mounted `/var` is fine), then the root itself as one component with
//! `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`, so a mount AT
//! the root (`EXDEV`) or a symlink (`ELOOP`) refuses it. Its mount ID (from
//! `/proc/self/fdinfo`) must be the one `/proc/self/mountinfo` lists for
//! the mount that holds it, and mount points strictly below it are noted.
//!
//! Every removal, cgroup walk, control-file access and CNI journal read
//! then resolves below such a handle with the three `RESOLVE_*` flags: a
//! mount anywhere beneath a root (`EXDEV`) skips that subtree, which is
//! reported and never emptied; nothing is re-resolved from `/` by name.
//! Before acting on a root the handle is checked against what its name
//! resolves to now: a mount placed at it, or a replacement, since it was
//! opened skips everything under it. Kernels without `openat2` (before
//! 5.6) are refused.

use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

/// Largest control or journal file read through a handle.
pub const READ_CAP: u64 = 1 << 20;

/// What a directory is: device, inode and mount ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ident {
    /// `st_dev`.
    pub dev: u64,
    /// `st_ino`.
    pub ino: u64,
    /// The mount ID (`/proc/self/fdinfo/<fd>` `mnt_id`).
    pub mnt: u64,
}

/// A root as opened.
#[derive(Debug)]
enum Kind {
    /// Absent when opened: nothing to act on.
    Missing,
    /// A directory, with its identity.
    Dir(OwnedFd, Ident),
    /// Not a directory (a file root is unlinked whole).
    File,
}

#[derive(Debug)]
struct Root {
    path: PathBuf,
    /// The parent directory (`O_PATH`); `None` when it is absent.
    parent: Option<OwnedFd>,
    name: OsString,
    kind: Kind,
}

/// The fixed roots of one uninstall, opened once.
#[derive(Debug, Default)]
pub struct Handles {
    roots: Vec<Root>,
    /// Roots that were not opened, with why (never acted on).
    refused: Vec<(PathBuf, String)>,
    /// Mount points strictly below a root when it was opened: those
    /// subtrees are never acted on.
    nested: Vec<PathBuf>,
    /// CNI journal dirs the scan read, with the directory it read.
    journals: std::cell::RefCell<Vec<(PathBuf, Ident)>>,
    /// The mount table the roots were checked against (F-322: CNI plugin
    /// dirs are checked against it too, [`Handles::plugin_dir`]).
    mounts: Vec<MountRow>,
}

/// One `/proc/self/mountinfo` line: mount ID, filesystem (`major:minor`),
/// the directory of that filesystem mounted (not `/` for a bind mount of a
/// subdirectory) and where.
#[derive(Clone, Debug)]
struct MountRow {
    id: u64,
    dev: String,
    root: PathBuf,
    point: PathBuf,
}

fn mount_rows(text: &str) -> Vec<MountRow> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.split(' ');
            let id = f.next()?.parse().ok()?;
            let dev = f.nth(1)?.to_owned();
            let root = PathBuf::from(super::scan::unescape_octal(f.next()?));
            let point = PathBuf::from(super::scan::unescape_octal(f.next()?));
            Some(MountRow {
                id,
                dev,
                root,
                point,
            })
        })
        .collect()
}

/// The prefix of a step result whose CNI journal changed provenance
/// between the scan and the act: its `DEL` and the link deletions only it
/// justified are dropped.
pub const PROVENANCE: &str = "skipped: provenance:";

/// `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`.
fn strict() -> ResolveFlags {
    ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV
}

fn dot(rel: &Path) -> &Path {
    if rel.as_os_str().is_empty() {
        Path::new(".")
    } else {
        rel
    }
}

/// Opens directory `rel` below `dir` for reading, resolved with `flags`.
fn open_dir(dir: BorrowedFd<'_>, rel: &Path, flags: ResolveFlags) -> rustix::io::Result<OwnedFd> {
    rustix::fs::openat2(
        dir,
        dot(rel),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        flags,
    )
}

/// The mount ID of `fd`.
fn mnt_id(fd: BorrowedFd<'_>) -> Option<u64> {
    let t = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
    t.lines()
        .find_map(|l| l.strip_prefix("mnt_id:"))
        .and_then(|v| v.trim().parse().ok())
}

/// The identity of the directory `fd`.
#[must_use]
pub fn ident(fd: BorrowedFd<'_>) -> Option<Ident> {
    let st = rustix::fs::fstat(fd).ok()?;
    Some(Ident {
        dev: st.st_dev,
        ino: st.st_ino,
        mnt: mnt_id(fd)?,
    })
}

/// `(mount ID, mount point)` of every line of a mountinfo text.
#[must_use]
pub fn mount_ids(text: &str) -> Vec<(u64, PathBuf)> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.split(' ');
            let id = f.next()?.parse().ok()?;
            let point = f.nth(3)?;
            Some((id, PathBuf::from(super::scan::unescape_octal(point))))
        })
        .collect()
}

/// `/proc/<pid>/fd/<n>` for `fd`: a path that resolves through the handle
/// (for library calls that take a path).
#[must_use]
pub fn fd_path(fd: BorrowedFd<'_>) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

/// The fixed roots of `layout`: its data, run, `/etc` and unit dirs,
/// cgroup parents, pin roots, the parents of unit files elsewhere, the
/// binary's directory (its aliases live there) and the logind drop-in's
/// directory (F-342).
#[must_use]
pub fn roots(layout: &super::Layout) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = layout
        .data_dirs
        .iter()
        .chain(&layout.run_dirs)
        .chain(&layout.cgroup_parents)
        .chain(&layout.bpf_pin_roots)
        .chain([&layout.etc_dir, &layout.unit_dir])
        .cloned()
        .collect();
    v.extend(
        layout
            .unit_files
            .iter()
            .filter_map(|(_, f)| f.parent().map(Path::to_path_buf)),
    );
    v.extend(layout.bin.parent().map(Path::to_path_buf));
    // F-342: the logind drop-in is read and removed through its directory.
    v.extend(layout.logind_dropin.parent().map(Path::to_path_buf));
    v
}

impl Handles {
    /// Opens `roots` (see the module docs) against `mountinfo` (the text
    /// of `/proc/self/mountinfo`).
    ///
    /// # Errors
    /// A kernel without `openat2` (before Linux 5.6), or `/` cannot be
    /// opened.
    pub fn open(roots: &[PathBuf], mountinfo: &str) -> Result<Self, String> {
        let slash = rustix::fs::openat2(
            rustix::fs::CWD,
            "/",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::empty(),
        )
        .map_err(|e| match e {
            Errno::NOSYS => "rustkube uninstall needs Linux 5.6 or newer: it removes only \
                             through openat2(2) handles, which this kernel does not have"
                .to_owned(),
            e => format!("open /: {e}"),
        })?;
        let table = mount_ids(mountinfo);
        let mut h = Self {
            mounts: mount_rows(mountinfo),
            ..Self::default()
        };
        let mut sorted: Vec<&PathBuf> = roots.iter().collect();
        sorted.sort();
        sorted.dedup();
        for path in sorted {
            match open_root(slash.as_fd(), path, &table) {
                Ok(r) => {
                    if matches!(r.kind, Kind::Dir(..)) {
                        h.nested.extend(
                            table
                                .iter()
                                .filter(|(_, m)| m.starts_with(path) && m != path)
                                .map(|(_, m)| m.clone()),
                        );
                    }
                    h.roots.push(r);
                }
                Err(why) => h.refused.push((path.clone(), why)),
            }
        }
        h.nested.sort();
        h.nested.dedup();
        Ok(h)
    }

    /// Roots that were not opened, with why.
    #[must_use]
    pub fn refused(&self) -> &[(PathBuf, String)] {
        &self.refused
    }

    /// Mount points below a root when it was opened.
    #[must_use]
    pub fn nested(&self) -> &[PathBuf] {
        &self.nested
    }

    /// The root `target` lies in (the deepest), and `target` relative to it.
    fn locate<'a>(&self, target: &'a Path) -> Result<(&Root, &'a Path), String> {
        if let Some((p, why)) = self.refused.iter().find(|(p, _)| target.starts_with(p)) {
            return Err(format!("skipped: {}: {why}", p.display()));
        }
        if let Some(m) = self.nested.iter().find(|m| target.starts_with(m)) {
            return Err(format!(
                "skipped: {} is a mount point below a fixed root: that subtree is never acted on",
                m.display()
            ));
        }
        self.roots
            .iter()
            .filter(|r| target.starts_with(&r.path))
            .max_by_key(|r| r.path.components().count())
            .and_then(|r| Some((r, target.strip_prefix(&r.path).ok()?)))
            .ok_or_else(|| {
                format!(
                    "skipped: {} is below no root this uninstall opened",
                    target.display()
                )
            })
    }

    /// `r` is still what its name resolves to (same directory, same mount).
    fn current(r: &Root) -> Result<(), String> {
        let (Kind::Dir(_, id), Some(parent)) = (&r.kind, &r.parent) else {
            return Ok(());
        };
        let changed = |what: &str| {
            format!(
                "skipped: {} {what} since this uninstall opened it: nothing below it is touched",
                r.path.display()
            )
        };
        match open_dir(parent.as_fd(), Path::new(&r.name), strict()) {
            Ok(fd) if ident(fd.as_fd()).as_ref() == Some(id) => Ok(()),
            Ok(_) => Err(changed("was replaced")),
            Err(Errno::XDEV) => Err(changed("became a mount point")),
            Err(e) => Err(changed(&format!("cannot be opened again ({e})"))),
        }
    }

    /// The directory `target` (a root or below one), opened through its
    /// root's handle; `None`: absent.
    ///
    /// # Errors
    /// `target` is in no opened root, lies in or behind a mount or symlink
    /// below it, or its root changed.
    pub fn dir(&self, target: &Path) -> Result<Option<OwnedFd>, String> {
        let (root, rel) = self.locate(target)?;
        Self::current(root)?;
        let Kind::Dir(fd, _) = &root.kind else {
            return Ok(None);
        };
        match open_dir(fd.as_fd(), rel, strict()) {
            Ok(d) => Ok(Some(d)),
            Err(Errno::NOENT) => Ok(None),
            Err(e) => Err(below(target, e)),
        }
    }

    /// `target`'s parent directory (through the handle) and its name; a
    /// root's own parent is the one held since it was opened. `None`:
    /// absent.
    fn parent_of<'a>(
        &'a self,
        target: &'a Path,
    ) -> Result<Option<(Parent<'a>, &'a OsStr)>, String> {
        let (root, rel) = self.locate(target)?;
        Self::current(root)?;
        let Some(name) = rel.file_name() else {
            return Ok(match (&root.kind, &root.parent) {
                (Kind::Missing, _) | (_, None) => None,
                (_, Some(p)) => Some((Parent::Borrowed(p.as_fd()), root.name.as_os_str())),
            });
        };
        let Kind::Dir(fd, _) = &root.kind else {
            return Ok(None);
        };
        match open_dir(fd.as_fd(), rel.parent().unwrap_or(Path::new("")), strict()) {
            Ok(d) => Ok(Some((Parent::Owned(d), name))),
            Err(Errno::NOENT) => Ok(None),
            Err(e) => Err(below(target, e)),
        }
    }

    /// Removes `target` (a root or below one) and everything under it,
    /// through the handles: a mount below it skips that subtree (reported,
    /// never emptied); a symlink is removed, never followed.
    ///
    /// # Errors
    /// A skipped subtree, a changed root, or a failed removal.
    pub fn remove_tree(&self, target: &Path) -> Result<(), String> {
        let mut skipped = Vec::new();
        let (root, rel) = self.locate(target)?;
        Self::current(root)?;
        if let (Kind::Dir(fd, _), true) = (&root.kind, rel.as_os_str().is_empty()) {
            // The root: its contents through the held handle, then the
            // root itself if it is still that directory.
            remove_contents(fd.as_fd(), target, &mut skipped)?;
            if skipped.is_empty() {
                Self::current(root)?;
                if let Some(p) = &root.parent {
                    rmdir(p.as_fd(), &root.name, target)?;
                }
            }
        } else if let Some((parent, name)) = self.parent_of(target)? {
            remove_entry(parent.fd(), name, target, &mut skipped)?;
        }
        if skipped.is_empty() {
            return Ok(());
        }
        let names: Vec<String> = skipped.iter().map(|p| p.display().to_string()).collect();
        Err(format!(
            "kept (a mount point below {}, never emptied): {}",
            target.display(),
            names.join(", ")
        ))
    }

    /// Removes the file (or symlink) `target` through its parent's handle.
    ///
    /// # Errors
    /// As [`Self::remove_tree`], or `target` is a directory.
    pub fn remove_file(&self, target: &Path) -> Result<(), String> {
        let Some((parent, name)) = self.parent_of(target)? else {
            return Ok(());
        };
        unlink(parent.fd(), name, target)
    }

    /// Removes the empty directory `target` (a cgroup) through its parent's
    /// handle, retrying `EBUSY` for up to `within`.
    ///
    /// # Errors
    /// As [`Self::remove_tree`], or still busy.
    pub fn rmdir(&self, target: &Path, within: std::time::Duration) -> Result<(), String> {
        let Some((parent, name)) = self.parent_of(target)? else {
            return Ok(());
        };
        let deadline = std::time::Instant::now() + within;
        loop {
            match rustix::fs::unlinkat(parent.fd(), name, AtFlags::REMOVEDIR) {
                Ok(()) | Err(Errno::NOENT) => return Ok(()),
                Err(Errno::BUSY) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
                Err(e) => return Err(format!("rmdir {}: {e}", target.display())),
            }
        }
    }

    /// Every directory at and below `root` (parents first, sorted), walked
    /// through the handle; a mount below it is not entered and goes to
    /// `skipped` with why.
    pub fn walk(&self, root: &Path, out: &mut Vec<PathBuf>, skipped: &mut Vec<(PathBuf, String)>) {
        match self.dir(root) {
            Ok(Some(fd)) => walk_fd(fd.as_fd(), root, out, skipped),
            Ok(None) => {}
            Err(e) => skipped.push((root.to_path_buf(), e)),
        }
    }

    /// Unmounts `target` (a mount point below a root, as planned): its
    /// parent is resolved below the handle without symlinks (planned mounts
    /// may stack), the mount point itself is not followed.
    ///
    /// # Errors
    /// `target` is in no opened root, or the unmount failed.
    pub fn unmount(&self, target: &Path) -> Result<(), String> {
        use rustix::mount::{UnmountFlags, unmount};
        let (root, rel) = self.locate_mounted(target)?;
        Self::current(root)?;
        let (Kind::Dir(fd, _), Some(name)) = (&root.kind, rel.file_name()) else {
            return Err(format!("{} is no mount below a root", target.display()));
        };
        let parent = rel.parent().unwrap_or(Path::new(""));
        let pfd = match open_dir(
            fd.as_fd(),
            parent,
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        ) {
            Ok(p) => p,
            Err(Errno::NOENT) => return Ok(()),
            Err(e) => return Err(below(target, e)),
        };
        let through = fd_path(pfd.as_fd()).join(name);
        match unmount(&through, UnmountFlags::DETACH | UnmountFlags::NOFOLLOW) {
            // EINVAL: no longer a mount point; ENOENT: gone.
            Ok(()) | Err(Errno::INVAL | Errno::NOENT) => Ok(()),
            Err(e) => Err(format!("umount {}: {e}", target.display())),
        }
    }

    /// F-322 (U5/U6): opens the CNI plugin dir `path`, which a CNI `DEL`
    /// runs plugins from, if it is safe to: from `/` with
    /// `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` (a symlink at or above it
    /// refuses it; it may be on another mount), and never in, at or holding
    /// a root of this uninstall, neither by name (refused roots included)
    /// nor by where it really is: its mount ID (from the opened handle)
    /// must be the mount `/proc/self/mountinfo` lists for it, and that
    /// mount's filesystem and directory place it ([`Self::location`]); a
    /// bind mount of a root, of a directory in one, or of one holding a
    /// root, is that root's tree. `None`: absent.
    ///
    /// # Errors
    /// Why it is not safe (the `DEL` must not run plugins from it).
    pub fn plugin_dir(&self, path: &Path) -> Result<Option<OwnedFd>, String> {
        if !super::is_normalized_absolute(path) {
            return Err("not a plain absolute path".to_owned());
        }
        let named = self
            .roots
            .iter()
            .map(|r| &r.path)
            .chain(self.refused.iter().map(|(p, _)| p));
        for r in named {
            if path.starts_with(r) || r.starts_with(path) {
                return Err(format!(
                    "it lies in or holds {}, a tree this uninstall removes",
                    r.display()
                ));
            }
        }
        let slash = rustix::fs::openat2(
            rustix::fs::CWD,
            "/",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::empty(),
        )
        .map_err(|e| format!("open /: {e}"))?;
        let rel = path.strip_prefix("/").unwrap_or(path);
        let fd = match open_dir(
            slash.as_fd(),
            rel,
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) => return Err("a symlink at or above it (never followed)".to_owned()),
            // `O_NOFOLLOW | O_DIRECTORY` on a final symlink is `ENOTDIR`.
            Err(Errno::NOTDIR) => {
                return Err(
                    match rustix::fs::statat(&slash, dot(rel), AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Symlink => {
                            "a symlink at or above it (never followed)".to_owned()
                        }
                        _ => "not a directory".to_owned(),
                    },
                );
            }
            Err(e) => return Err(format!("it cannot be opened ({e})")),
        };
        let id = ident(fd.as_fd()).ok_or("its identity cannot be read")?;
        // NEGATIVE CONTROL M9: not placed by the mount of its handle.
        if id.mnt > 0 || id.mnt == 0 {
            return Ok(Some(fd));
        }
        let (dev, at) = self.location(path, id.mnt)?;
        for r in &self.roots {
            let Kind::Dir(_, rid) = &r.kind else {
                continue;
            };
            let Ok((rdev, rat)) = self.location(&r.path, rid.mnt) else {
                continue;
            };
            if rdev == dev && (at.starts_with(&rat) || rat.starts_with(&at)) {
                return Err(format!(
                    "it is {} of filesystem {dev}, which lies in or holds {} ({}): a bind mount \
                     of a tree this uninstall removes",
                    at.display(),
                    r.path.display(),
                    rat.display()
                ));
            }
        }
        Ok(Some(fd))
    }

    /// Where `path`, opened on mount `mnt`, really is: the filesystem and
    /// the directory in it, by the mount table the roots were checked
    /// against.
    ///
    /// # Errors
    /// `mnt` is not the mount that table lists for `path` (the deepest
    /// mount point holding it; the last listed wins).
    fn location(&self, path: &Path, mnt: u64) -> Result<(String, PathBuf), String> {
        let holder = self
            .mounts
            .iter()
            .enumerate()
            .filter(|(_, m)| path.starts_with(&m.point))
            .max_by_key(|(i, m)| (m.point.components().count(), *i))
            .map(|(_, m)| m);
        match holder {
            Some(m) if m.id == mnt => {
                let rel = path.strip_prefix(&m.point).unwrap_or(Path::new(""));
                Ok((m.dev.clone(), m.root.join(rel)))
            }
            other => Err(format!(
                "its mount ({mnt}) is not the one /proc/self/mountinfo lists for it ({:?})",
                other.map(|m| m.id)
            )),
        }
    }

    /// The CNI journal dir `dir` for the scan, through the handles; the
    /// directory read is recorded ([`Self::journal_now`]).
    ///
    /// # Errors
    /// As [`Self::dir`].
    pub fn journal_for_scan(&self, dir: &Path) -> Result<Option<OwnedFd>, String> {
        let fd = self.dir(dir)?;
        if let Some(id) = fd.as_ref().and_then(|f| ident(f.as_fd())) {
            self.journals.borrow_mut().push((dir.to_path_buf(), id));
        }
        Ok(fd)
    }

    /// The CNI journal dir `dir` at the act: through the handles, and only
    /// if it is still the directory the scan read.
    ///
    /// # Errors
    /// A [`PROVENANCE`] message: not read by the scan, gone, or another
    /// directory now; or as [`Self::dir`].
    pub fn journal_now(&self, dir: &Path) -> Result<OwnedFd, String> {
        let want = self
            .journals
            .borrow()
            .iter()
            .find(|(p, _)| p == dir)
            .map(|(_, id)| *id);
        let changed = |what: &str| format!("{PROVENANCE} CNI journal {} {what}", dir.display());
        let Some(want) = want else {
            return Err(changed("was not read by this uninstall's scan"));
        };
        match self.dir(dir) {
            Ok(Some(fd)) if ident(fd.as_fd()) == Some(want) => Ok(fd),
            Ok(Some(_)) => Err(changed("is another directory since the scan")),
            Ok(None) => Err(changed("is gone since the scan")),
            Err(e) => Err(changed(&format!("cannot be opened again: {e}"))),
        }
    }

    /// The entries of directory `dir`, through the handles (empty when it
    /// cannot be opened).
    #[must_use]
    pub fn entries(&self, dir: &Path) -> Vec<PathBuf> {
        match self.dir(dir) {
            Ok(Some(fd)) => names(fd.as_fd(), dir)
                .unwrap_or_default()
                .into_iter()
                .map(|n| dir.join(n))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// [`Self::locate`] for a planned mount point: the nested-mount list
    /// does not refuse it (it is what is unmounted).
    fn locate_mounted<'a>(&self, target: &'a Path) -> Result<(&Root, &'a Path), String> {
        if let Some((p, why)) = self.refused.iter().find(|(p, _)| target.starts_with(p)) {
            return Err(format!("skipped: {}: {why}", p.display()));
        }
        self.roots
            .iter()
            .filter(|r| target.starts_with(&r.path) && target != r.path)
            .max_by_key(|r| r.path.components().count())
            .and_then(|r| Some((r, target.strip_prefix(&r.path).ok()?)))
            .ok_or_else(|| format!("skipped: {} is below no opened root", target.display()))
    }
}

/// A parent directory: a root's held parent, or one opened below a root.
enum Parent<'a> {
    Borrowed(BorrowedFd<'a>),
    Owned(OwnedFd),
}

impl Parent<'_> {
    fn fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Borrowed(fd) => *fd,
            Self::Owned(fd) => fd.as_fd(),
        }
    }
}

fn below(target: &Path, e: Errno) -> String {
    match e {
        Errno::XDEV => format!(
            "skipped: a mount point at or above {} below its fixed root: never acted on",
            target.display()
        ),
        // A symlink in the path, or in its last component opened as a
        // directory (`O_DIRECTORY` then fails with `ENOTDIR`).
        Errno::LOOP | Errno::NOTDIR => format!(
            "skipped: a symlink (or a non-directory) at or above {} below its fixed root: never \
             followed",
            target.display()
        ),
        e => format!("open {}: {e}", target.display()),
    }
}

fn open_root(slash: BorrowedFd<'_>, path: &Path, table: &[(u64, PathBuf)]) -> Result<Root, String> {
    if !super::is_normalized_absolute(path) {
        return Err("not a plain absolute path".to_owned());
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err("the filesystem root is never a root of an uninstall".to_owned());
    };
    let rel = parent.strip_prefix("/").unwrap_or(parent);
    let pfd = match rustix::fs::openat2(
        slash,
        dot(rel),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    ) {
        Ok(p) => p,
        Err(Errno::NOENT) => {
            return Ok(Root {
                path: path.to_path_buf(),
                parent: None,
                name: name.to_owned(),
                kind: Kind::Missing,
            });
        }
        Err(Errno::LOOP) => return Err("a symlink above it (never followed)".to_owned()),
        Err(e) => return Err(format!("its parent cannot be opened ({e})")),
    };
    let kind = match open_dir(pfd.as_fd(), Path::new(name), strict()) {
        Ok(fd) => {
            let id = ident(fd.as_fd()).ok_or("its identity cannot be read")?;
            check_mount(path, id.mnt, table)?;
            Kind::Dir(fd, id)
        }
        Err(Errno::NOENT) => Kind::Missing,
        Err(Errno::XDEV) => {
            return Err("a mount point (a fixed root that is a mount is never emptied)".to_owned());
        }
        Err(Errno::LOOP) => return Err("a symlink (never followed)".to_owned()),
        Err(Errno::NOTDIR) => match rustix::fs::statat(&pfd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Symlink => {
                return Err("a symlink (never followed)".to_owned());
            }
            Ok(_) => Kind::File,
            Err(e) => return Err(format!("stat: {e}")),
        },
        Err(e) => return Err(format!("cannot be opened ({e})")),
    };
    Ok(Root {
        path: path.to_path_buf(),
        parent: Some(pfd),
        name: name.to_owned(),
        kind,
    })
}

/// `path`'s mount (`mnt`) must be the deepest mount of `table` that holds
/// it, and no mount may sit at `path`.
fn check_mount(path: &Path, mnt: u64, table: &[(u64, PathBuf)]) -> Result<(), String> {
    if table.iter().any(|(_, m)| m == path) {
        return Err("a mount point (a fixed root that is a mount is never emptied)".to_owned());
    }
    // The last listed mount on the deepest point covers the earlier ones.
    let holder = table
        .iter()
        .enumerate()
        .filter(|(_, (_, m))| path.starts_with(m))
        .max_by_key(|(i, (_, m))| (m.components().count(), *i))
        .map(|(_, (id, _))| *id);
    if holder == Some(mnt) {
        Ok(())
    } else {
        Err(format!(
            "its mount ({mnt}) is not the one /proc/self/mountinfo lists for it ({holder:?})"
        ))
    }
}

fn unlink(dir: BorrowedFd<'_>, name: &OsStr, at: &Path) -> Result<(), String> {
    match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(format!("rm {}: {e}", at.display())),
    }
}

fn rmdir(dir: BorrowedFd<'_>, name: &OsStr, at: &Path) -> Result<(), String> {
    match rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(format!("rmdir {}: {e}", at.display())),
    }
}

/// The names in directory `dir` (not `.` / `..`).
fn names(dir: BorrowedFd<'_>, at: &Path) -> Result<Vec<OsString>, String> {
    let d = rustix::fs::Dir::read_from(dir).map_err(|e| format!("read {}: {e}", at.display()))?;
    let mut out = Vec::new();
    for e in d {
        let e = e.map_err(|e| format!("read {}: {e}", at.display()))?;
        let n = OsStr::from_bytes(e.file_name().to_bytes());
        if n.as_bytes() != b"." && n.as_bytes() != b".." {
            out.push(n.to_owned());
        }
    }
    out.sort();
    Ok(out)
}

fn remove_contents(
    dir: BorrowedFd<'_>,
    at: &Path,
    skipped: &mut Vec<PathBuf>,
) -> Result<(), String> {
    for n in names(dir, at)? {
        remove_entry(dir, &n, &at.join(&n), skipped)?;
    }
    Ok(())
}

/// Removes entry `name` of `dir` (at path `at`, for messages): a directory
/// through a handle opened below `dir` (a mount there: skipped), anything
/// else unlinked (a mounted file: skipped).
fn remove_entry(
    dir: BorrowedFd<'_>,
    name: &OsStr,
    at: &Path,
    skipped: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let st = match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(s) => s,
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => return Err(format!("stat {}: {e}", at.display())),
    };
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(Errno::BUSY) => {
                skipped.push(at.to_path_buf());
                Ok(())
            }
            Err(e) => Err(format!("rm {}: {e}", at.display())),
        };
    }
    match open_dir(dir, Path::new(name), strict()) {
        Ok(child) => {
            let before = skipped.len();
            remove_contents(child.as_fd(), at, skipped)?;
            if skipped.len() == before {
                rmdir(dir, name, at)?;
            }
            Ok(())
        }
        Err(Errno::XDEV) => {
            skipped.push(at.to_path_buf());
            Ok(())
        }
        Err(Errno::NOENT) => Ok(()),
        // Replaced by a symlink or a file since the stat: that goes.
        Err(Errno::LOOP | Errno::NOTDIR) => unlink(dir, name, at),
        Err(e) => Err(format!("open {}: {e}", at.display())),
    }
}

fn walk_fd(
    dir: BorrowedFd<'_>,
    at: &Path,
    out: &mut Vec<PathBuf>,
    skipped: &mut Vec<(PathBuf, String)>,
) {
    if out.iter().any(|p| p == at) {
        return;
    }
    out.push(at.to_path_buf());
    let Ok(kids) = names(dir, at) else {
        return;
    };
    for n in kids {
        let p = at.join(&n);
        match rustix::fs::statat(dir, n.as_os_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Directory => {}
            _ => continue,
        }
        match open_dir(dir, Path::new(&n), strict()) {
            Ok(c) => walk_fd(c.as_fd(), &p, out, skipped),
            Err(Errno::XDEV) => skipped.push((
                p,
                "a mount point below a fixed root: its subtree is not scanned or acted on"
                    .to_owned(),
            )),
            Err(_) => {}
        }
    }
}

/// Reads the regular file `name` of `dir` (at most [`READ_CAP`] bytes)
/// through the handle; `None`: absent, not a regular file, or unreadable.
#[must_use]
pub fn read_in(dir: BorrowedFd<'_>, name: &str) -> Option<String> {
    use std::io::Read as _;
    let fd = rustix::fs::openat2(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        strict(),
    )
    .ok()?;
    let st = rustix::fs::fstat(&fd).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return None;
    }
    let mut s = String::new();
    std::fs::File::from(fd)
        .take(READ_CAP)
        .read_to_string(&mut s)
        .ok()?;
    Some(s)
}

/// Writes `bytes` to the existing regular file `name` of `dir` through the
/// handle; `Ok(false)`: no such file.
///
/// # Errors
/// It is not a regular file, or the write failed.
pub fn write_in(dir: BorrowedFd<'_>, name: &str, bytes: &[u8], at: &Path) -> Result<bool, String> {
    use std::io::Write as _;
    let fd = match rustix::fs::openat2(
        dir,
        name,
        OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        strict(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(false),
        Err(e) => return Err(format!("open {}/{name}: {e}", at.display())),
    };
    let st = rustix::fs::fstat(&fd).map_err(|e| format!("stat {}/{name}: {e}", at.display()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(format!("{}/{name} is not a regular file", at.display()));
    }
    std::fs::File::from(fd)
        .write_all(bytes)
        .map(|()| true)
        .map_err(|e| format!("write {}/{name}: {e}", at.display()))
}

/// The directories directly below `dir` that are on its mount (a mount
/// point is skipped: never traversed), opened through the handle.
#[must_use]
pub fn subdirs(dir: BorrowedFd<'_>, at: &Path) -> Vec<(PathBuf, OwnedFd)> {
    let Ok(kids) = names(dir, at) else {
        return Vec::new();
    };
    kids.into_iter()
        .filter_map(|n| {
            let st = rustix::fs::statat(dir, n.as_os_str(), AtFlags::SYMLINK_NOFOLLOW).ok()?;
            (FileType::from_raw_mode(st.st_mode) == FileType::Directory).then_some(())?;
            let fd = open_dir(dir, Path::new(&n), strict()).ok()?;
            Some((at.join(&n), fd))
        })
        .collect()
}

#[cfg(test)]
mod tests;
