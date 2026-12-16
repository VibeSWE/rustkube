//! Node-side publication of a volume directory at a CO path
//! (`NodeStageVolume` staging path or `NodePublishVolume` target).
//!
//! * [`PublishMode::BindMount`]: the volume directory is pinned with an
//!   `O_PATH` fd and attached with `open_tree(OPEN_TREE_CLONE)` +
//!   `move_mount` (`rk-mount`, fd-only, no string-path `mount(2)`), with
//!   `MOUNT_ATTR_RDONLY` for read-only publications. Needs `CAP_SYS_ADMIN`.
//! * [`PublishMode::Symlink`]: unprivileged fallback for CI / rootless
//!   nodes: the CO path becomes a symlink to the volume directory. A
//!   symlink cannot be made read-only, so read-only publications are
//!   **refused** (`FAILED_PRECONDITION`) in this mode, never silently
//!   published writable.
//!
//! Every target is a [`Target`]: its parent directory is pinned by an fd
//! opened beneath an allowed kubelet root, and the final component is only
//! ever inspected / created / unmounted / removed relative to that fd. An
//! idempotent retry is only satisfied by a publication with the requested
//! read-only attribute (checked on the live mount with `fstatvfs`
//! `ST_RDONLY`); teardown only detaches a mount whose root is the expected
//! volume inode and only unlinks a symlink pointing at the expected volume
//! directory.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use rk_csi_node::{Code, Status};
use rk_mount::rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags, StatVfsMountFlags};
use rk_mount::rustix::mount::{UnmountFlags, unmount};
use rk_mount::{Errno, MountAttrs, clone_tree};

use crate::confine::{InodeId, TargetRootIdentity, fd_path};
use crate::error;

/// How volumes are published on this node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PublishMode {
    /// Bind mounts when running with `CAP_SYS_ADMIN` (euid 0), symlinks
    /// otherwise.
    #[default]
    Auto,
    /// fd-only bind mounts.
    BindMount,
    /// Symlinks (unprivileged fallback; no read-only publications).
    Symlink,
}

impl PublishMode {
    /// Resolves [`Self::Auto`].
    #[must_use]
    pub fn resolve(self) -> Self {
        match self {
            Self::Auto => {
                if rk_mount::rustix::process::geteuid().is_root() {
                    Self::BindMount
                } else {
                    Self::Symlink
                }
            }
            other => other,
        }
    }

    /// `bind` / `symlink` / `auto`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::BindMount => "bind",
            Self::Symlink => "symlink",
        }
    }
}

/// A confined stage / publish target: the pinned parent directory and the
/// final path component.
#[derive(Debug)]
pub struct Target {
    pub(crate) parent: OwnedFd,
    pub(crate) name: String,
    /// Canonical absolute path (publication record key).
    pub(crate) path: PathBuf,
    /// Live identity of the allowed target root the parent was resolved
    /// beneath (recorded at publication; re-proven before teardown).
    pub(crate) root_identity: TargetRootIdentity,
    /// Live identity of the pinned parent directory (recorded at
    /// publication; re-proven before teardown, a publish retry and before
    /// recovery accepts a missing target as gone).
    pub(crate) parent_identity: TargetRootIdentity,
    /// The normalized path the CO requested (may differ from [`Self::path`]
    /// beneath a symlinked target root).
    pub(crate) requested: PathBuf,
    /// [`Self::requested`] relative to the configured allowed target root
    /// it was confined beneath (the root-relative suffix a legacy record's
    /// canonical target is matched against).
    pub(crate) requested_rel: PathBuf,
    /// Key of the publication record this target was resolved (and proven)
    /// against, re-looked up first under the operation lock.
    pub(crate) record_key: Option<PathBuf>,
}

impl Target {
    /// Canonical absolute path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// What a target currently holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AtTarget {
    /// Nothing.
    Missing,
    /// An empty, unmounted directory (CO-created).
    EmptyDir,
    /// A mount root.
    Mount {
        /// `(st_dev, st_ino)` of the mounted root.
        identity: InodeId,
        /// The mount is read-only (`ST_RDONLY`).
        readonly: bool,
    },
    /// A symlink.
    Symlink {
        /// Its target.
        link: PathBuf,
        /// What it resolves to, if anything.
        identity: Option<InodeId>,
    },
    /// Anything else (non-empty directory, file, ...).
    Occupied,
}

const DIR_PATH: OFlags = OFlags::PATH
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

fn io_err_path(op: &str, path: &Path, e: Errno) -> Status {
    error::io(&format!("{op} {}", path.display()), &e.into())
}

fn io_err(op: &str, t: &Target, e: Errno) -> Status {
    io_err_path(op, &t.path, e)
}

fn open_child_at(parent: BorrowedFd<'_>, name: &str, path: &Path) -> Result<OwnedFd, Status> {
    rfs::openat(parent, name, DIR_PATH, Mode::empty()).map_err(|e| io_err_path("open", path, e))
}

fn open_child(t: &Target) -> Result<OwnedFd, Status> {
    open_child_at(t.parent.as_fd(), t.name.as_str(), &t.path)
}

/// Whether `child` (the target opened beneath `parent`) is a mount root.
///
/// A failed check is an **error**, never "not a mount": teardown must not
/// conclude a target is unmounted (and drop its deletion guard) when it
/// could not tell, and publish must not stack a mount over one it could
/// not see.
fn is_mount_root_at(parent: BorrowedFd<'_>, path: &Path, child: &OwnedFd) -> Result<bool, Status> {
    #[cfg(test)]
    if let Some(scripted) = fault::next_mount_root_check() {
        return scripted.map_err(|e| io_err_path("mount-root check", path, e));
    }
    rk_mount::is_mount_root(parent, child)
        .map_err(|e| error::mount(&format!("mount-root check {}", path.display()), &e))
}

fn is_mount_root(t: &Target, child: &OwnedFd) -> Result<bool, Status> {
    is_mount_root_at(t.parent.as_fd(), &t.path, child)
}

/// Scripted mount-root checks for unit tests (per thread: the driver's
/// synchronous node methods run on the calling test thread).
#[cfg(test)]
pub(crate) mod fault {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use rk_mount::Errno;

    thread_local! {
        static MOUNT_ROOT: RefCell<VecDeque<Result<bool, Errno>>> =
            const { RefCell::new(VecDeque::new()) };
    }

    /// The next mount-root checks on this thread return `outcomes`, in
    /// order, instead of asking the kernel.
    pub(crate) fn script_mount_root_checks(outcomes: &[Result<bool, Errno>]) {
        MOUNT_ROOT.with(|q| q.borrow_mut().extend(outcomes.iter().copied()));
    }

    /// Scripted outcomes not consumed yet.
    pub(crate) fn pending_mount_root_checks() -> usize {
        MOUNT_ROOT.with(|q| q.borrow().len())
    }

    pub(super) fn next_mount_root_check() -> Option<Result<bool, Errno>> {
        MOUNT_ROOT.with(|q| q.borrow_mut().pop_front())
    }

    thread_local! {
        static UNMOUNTS: RefCell<VecDeque<Result<(), Errno>>> =
            const { RefCell::new(VecDeque::new()) };
    }

    /// The next `detach` unmounts on this thread return `outcomes`, in
    /// order, instead of calling `umount2`.
    pub(crate) fn script_unmounts(outcomes: &[Result<(), Errno>]) {
        UNMOUNTS.with(|q| q.borrow_mut().extend(outcomes.iter().copied()));
    }

    /// Scripted unmounts not consumed yet.
    pub(crate) fn pending_unmounts() -> usize {
        UNMOUNTS.with(|q| q.borrow().len())
    }

    pub(super) fn next_unmount() -> Option<Result<(), Errno>> {
        UNMOUNTS.with(|q| q.borrow_mut().pop_front())
    }

    thread_local! {
        static IDENTITIES: RefCell<VecDeque<crate::confine::InodeId>> =
            const { RefCell::new(VecDeque::new()) };
    }

    /// The next mount roots `detach` classifies on this thread report
    /// `identities` (in order) instead of their `fstat` identity: a stacked
    /// foreign mount without real mounts.
    pub(crate) fn script_mount_identities(identities: &[crate::confine::InodeId]) {
        IDENTITIES.with(|q| q.borrow_mut().extend(identities.iter().copied()));
    }

    /// Scripted identities not consumed yet.
    pub(crate) fn pending_mount_identities() -> usize {
        IDENTITIES.with(|q| q.borrow().len())
    }

    pub(super) fn next_mount_identity() -> Option<crate::confine::InodeId> {
        IDENTITIES.with(|q| q.borrow_mut().pop_front())
    }

    thread_local! {
        static INSPECTED: RefCell<VecDeque<crate::confine::InodeId>> =
            const { RefCell::new(VecDeque::new()) };
        static CROSSINGS: RefCell<usize> = const { RefCell::new(0) };
    }

    /// The next mount roots [`super::inspect`] finds on this thread report
    /// `identities` (in order) instead of their `fstat` identity: e.g. a
    /// foreign mount carrying a volume's stale pre-remount `(dev, ino)`.
    pub(crate) fn script_inspect_identities(identities: &[crate::confine::InodeId]) {
        INSPECTED.with(|q| q.borrow_mut().extend(identities.iter().copied()));
    }

    /// Scripted inspect identities not consumed yet.
    pub(crate) fn pending_inspect_identities() -> usize {
        INSPECTED.with(|q| q.borrow().len())
    }

    pub(super) fn next_inspect_identity() -> Option<crate::confine::InodeId> {
        INSPECTED.with(|q| q.borrow_mut().pop_front())
    }

    /// The next `n` target-parent resolutions on this thread fail with a
    /// mount crossing (`EXDEV`): a foreign mount covering an ancestor of
    /// the target, without real mounts.
    pub(crate) fn script_parent_crossings(n: usize) {
        CROSSINGS.with(|c| *c.borrow_mut() += n);
    }

    /// Scripted parent crossings not consumed yet.
    pub(crate) fn pending_parent_crossings() -> usize {
        CROSSINGS.with(|c| *c.borrow())
    }

    pub(crate) fn next_parent_crossing() -> bool {
        CROSSINGS.with(|c| {
            let mut c = c.borrow_mut();
            let hit = *c > 0;
            *c = c.saturating_sub(1);
            hit
        })
    }

    thread_local! {
        static ROOTS: RefCell<VecDeque<crate::confine::TargetRootIdentity>> =
            const { RefCell::new(VecDeque::new()) };
        static FOLLOWS: RefCell<VecDeque<Errno>> = const { RefCell::new(VecDeque::new()) };
    }

    /// The next target-root identity reads on this thread report `roots`
    /// (in order) instead of the reopened root's: e.g. a foreign mount
    /// covering the configured target root itself, without real mounts.
    pub(crate) fn script_root_identities(roots: &[crate::confine::TargetRootIdentity]) {
        ROOTS.with(|q| q.borrow_mut().extend(roots.iter().cloned()));
    }

    /// Scripted root identities not consumed yet.
    pub(crate) fn pending_root_identities() -> usize {
        ROOTS.with(|q| q.borrow().len())
    }

    pub(crate) fn next_root_identity() -> Option<crate::confine::TargetRootIdentity> {
        ROOTS.with(|q| q.borrow_mut().pop_front())
    }

    /// The next symlink-following `statat`s of [`super::inspect`] on this
    /// thread fail with `errnos` (in order).
    pub(crate) fn script_follow_stats(errnos: &[Errno]) {
        FOLLOWS.with(|q| q.borrow_mut().extend(errnos.iter().copied()));
    }

    /// Scripted follow-stat failures not consumed yet.
    pub(crate) fn pending_follow_stats() -> usize {
        FOLLOWS.with(|q| q.borrow().len())
    }

    pub(super) fn next_follow_stat() -> Option<Errno> {
        FOLLOWS.with(|q| q.borrow_mut().pop_front())
    }
}

/// What a recorded publication's target is, as far as tearing it down —
/// and dropping the durable record that blocks `DeleteVolume` — is
/// concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetMountState {
    /// The target is (resolves to) a publication of the expected volume
    /// inode: a mount root of it, or a symlink to it.
    Ours,
    /// The target is definitively not a mount point at all: missing, a
    /// plain (unmounted) directory, a dangling or foreign symlink.
    NotMounted,
    /// The target is a mount root of a *different* inode. Mounts stack: a
    /// foreign mount at the target may cover a live lower mount of the
    /// volume that cannot be observed through it, so this is
    /// **inconclusive** — never "unmounted". Teardown fails and recovery
    /// keeps the publication record (the `DeleteVolume` guard) until the
    /// foreign mount is gone.
    ForeignMount {
        /// `(st_dev, st_ino)` of the foreign mount's root.
        identity: InodeId,
    },
}

/// Reads the btrfs subvolume UUID of the directory an fd pins (`Ok(None)`:
/// provably not a subvolume root); failures are inconclusive.
pub type SubvolUuidOf<'a> = &'a dyn Fn(BorrowedFd<'_>) -> Result<Option<String>, Status>;

/// Classifies the target `child` (opened beneath `t.parent`) against the
/// recorded publication `owned`: a mount root is ours only when its
/// `(st_dev, st_ino)` is the volume inode **and** the btrfs subvolume UUID
/// read through `child` — probed on *every* `(st_dev, st_ino)` match,
/// whether or not the publication records one — equals the recorded
/// [`Owned::subvol_uuid`]. A btrfs subvolume root at the target is thus
/// never ours when the (legacy) record carries no UUID or another one: a
/// different subvolume reusing the `(dev, ino = 256)` pair (after a
/// remount) is a [`TargetMountState::ForeignMount`]. An unreadable UUID
/// (permission / I/O error, as opposed to "not a subvolume root") is an
/// error (inconclusive), never "ours".
fn mount_state(
    t: &Target,
    child: &OwnedFd,
    owned: Owned<'_>,
    uuid_of: SubvolUuidOf<'_>,
) -> Result<TargetMountState, Status> {
    if !is_mount_root(t, child)? {
        return Ok(TargetMountState::NotMounted);
    }
    let st = rfs::fstat(child).map_err(|e| io_err("fstat", t, e))?;
    let live = identity_of_stat(&st);
    #[cfg(test)]
    let live = fault::next_mount_identity().unwrap_or(live);
    if live != owned.identity {
        return Ok(TargetMountState::ForeignMount { identity: live });
    }
    let got = uuid_of(child.as_fd())?;
    if got.as_deref() != owned.subvol_uuid {
        return Ok(TargetMountState::ForeignMount { identity: live });
    }
    Ok(TargetMountState::Ours)
}

#[cold]
#[inline(never)]
fn foreign_mount(t: &Target, ours: InodeId, foreign: InodeId) -> Status {
    error::status(
        Code::FailedPrecondition,
        format!(
            "a foreign mount ({foreign:?}) covers {}: whether a lower mount of volume inode \
             {ours:?} is still attached beneath it cannot be verified; the publication record \
             is kept (DeleteVolume stays blocked) until the foreign mount is removed",
            t.path.display()
        ),
    )
}

#[cold]
#[inline(never)]
fn foreign_subvolume(t: &Target, ours: InodeId, want: Option<&str>) -> Status {
    let want = want.map_or_else(
        || "the (unrecorded) subvolume of this publication".to_owned(),
        |w| format!("btrfs subvolume {w}"),
    );
    error::status(
        Code::FailedPrecondition,
        format!(
            "the mount at {} has the volume's inode {ours:?} but is not {want} (a different \
             subvolume reusing the same (st_dev, st_ino), or a subvolume the record cannot \
             vouch for); it is never detached and the publication record is kept (DeleteVolume \
             stays blocked)",
            t.path.display()
        ),
    )
}

#[allow(clippy::useless_conversion)]
fn identity_of_stat(st: &rfs::Stat) -> InodeId {
    InodeId {
        dev: u64::from(st.st_dev),
        ino: u64::from(st.st_ino),
    }
}

fn dir_is_empty(child: &OwnedFd) -> Result<bool, Status> {
    let fd = rfs::openat(
        child,
        c".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| error::io("open target dir", &e.into()))?;
    let mut dir = rfs::Dir::new(fd).map_err(|e| error::io("opendir", &e.into()))?;
    while let Some(entry) = dir.read() {
        let entry = entry.map_err(|e| error::io("getdents64", &e.into()))?;
        let n = entry.file_name();
        if n != c"." && n != c".." {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Inspects the target (never following a final symlink except to report
/// what it points at).
///
/// # Errors
/// I/O failures, including any failure other than `ENOENT` to resolve a
/// symlink at the target.
pub fn inspect(t: &Target) -> Result<AtTarget, Status> {
    inspect_child(t.parent.as_fd(), t.name.as_str(), &t.path)
}

/// Inspects `name` beneath a pinned `parent` fd (for a replaced parent
/// directory that cannot be wrapped in a proven [`Target`]).
///
/// # Errors
/// As [`inspect`].
pub(crate) fn inspect_child(
    parent: BorrowedFd<'_>,
    name: &str,
    path: &Path,
) -> Result<AtTarget, Status> {
    let st = match rfs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(Errno::NOENT) => return Ok(AtTarget::Missing),
        Err(e) => return Err(io_err_path("lstat", path, e)),
    };
    match FileType::from_raw_mode(st.st_mode) {
        FileType::Symlink => {
            let link = rfs::readlinkat(parent, name, Vec::new())
                .map_err(|e| io_err_path("readlink", path, e))?;
            // Only `ENOENT` proves a dangling symlink; `EACCES`, `EIO`, ...
            // are inconclusive and must never read as "points nowhere"
            // (which would drop a publication guard).
            let identity = match follow_stat_at(parent, name) {
                Ok(s) => Some(identity_of_stat(&s)),
                Err(Errno::NOENT) => None,
                Err(e) => return Err(io_err_path("stat (following the symlink)", path, e)),
            };
            Ok(AtTarget::Symlink {
                link: PathBuf::from(OsString::from_vec(link.into_bytes())),
                identity,
            })
        }
        FileType::Directory => {
            let child = open_child_at(parent, name, path)?;
            if is_mount_root_at(parent, path, &child)? {
                let fst = rfs::fstat(&child).map_err(|e| io_err_path("fstat", path, e))?;
                let vfs = rfs::fstatvfs(&child).map_err(|e| io_err_path("fstatvfs", path, e))?;
                let identity = identity_of_stat(&fst);
                #[cfg(test)]
                let identity = fault::next_inspect_identity().unwrap_or(identity);
                return Ok(AtTarget::Mount {
                    identity,
                    readonly: vfs.f_flag.contains(StatVfsMountFlags::RDONLY),
                });
            }
            Ok(if dir_is_empty(&child)? {
                AtTarget::EmptyDir
            } else {
                AtTarget::Occupied
            })
        }
        _ => Ok(AtTarget::Occupied),
    }
}

/// `stat` of what the symlink `name` beneath `parent` resolves to.
fn follow_stat_at(parent: BorrowedFd<'_>, name: &str) -> Result<rfs::Stat, Errno> {
    #[cfg(test)]
    if let Some(e) = fault::next_follow_stat() {
        return Err(e);
    }
    rfs::statat(parent, name, AtFlags::empty())
}

/// Whether `t` currently holds a live bind mount owned by `owned` (matching
/// both volume inode and btrfs subvolume UUID).
pub(crate) fn is_owned_mount(
    t: &Target,
    owned: Owned<'_>,
    uuid_of: SubvolUuidOf<'_>,
) -> Result<bool, Status> {
    let child = match open_child(t) {
        Ok(c) => c,
        Err(e) if e.code() == Code::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    Ok(mount_state(t, &child, owned, uuid_of)? == TargetMountState::Ours)
}

/// [`TargetMountState`] of the confined target `t` (its parent pinned
/// beneath an allowed target root **without crossing a mount point**, so a
/// foreign mount covering the parent or any other ancestor never reaches
/// this point) for the volume inode `expected`: recovery's re-verification
/// of a recorded publication. The final component is only inspected
/// relative to the pinned parent fd ([`inspect`]), never resolved by path.
///
/// A symlink is [`TargetMountState::Ours`] when it resolves to `expected`,
/// else [`TargetMountState::NotMounted`]; a mount root of another inode is
/// [`TargetMountState::ForeignMount`] (inconclusive, never "unmounted");
/// a missing target, a plain directory or a file is
/// [`TargetMountState::NotMounted`].
///
/// # Errors
/// Inconclusive inspections (`EACCES`, I/O, a failed mount-root check).
pub fn target_state(t: &Target, expected: InodeId) -> Result<TargetMountState, Status> {
    Ok(match inspect(t)? {
        AtTarget::Mount { identity, .. } if identity == expected => TargetMountState::Ours,
        AtTarget::Mount { identity, .. } => TargetMountState::ForeignMount { identity },
        AtTarget::Symlink { identity, .. } if identity == Some(expected) => TargetMountState::Ours,
        AtTarget::Symlink { .. } | AtTarget::Missing | AtTarget::EmptyDir | AtTarget::Occupied => {
            TargetMountState::NotMounted
        }
    })
}

#[cold]
#[inline(never)]
fn occupied(t: &Target, what: &str) -> Status {
    error::status(
        Code::AlreadyExists,
        format!("{} already holds {what}", t.path.display()),
    )
}

/// Publishes the volume directory pinned by `src` (identity `id`, path
/// `source`) at `t`. Idempotent: `Ok(false)` when `t` already holds this
/// very publication *with the requested read-only attribute*.
///
/// # Errors
/// `FAILED_PRECONDITION` for a read-only symlink publication;
/// `ALREADY_EXISTS` when `t` holds anything else (including this volume
/// with the other read-only attribute); mount / I/O failures otherwise.
pub fn publish(
    mode: PublishMode,
    src: &OwnedFd,
    source: &Path,
    id: InodeId,
    t: &Target,
    read_only: bool,
) -> Result<bool, Status> {
    let mode = mode.resolve();
    if mode == PublishMode::Symlink && read_only {
        return Err(error::status(
            Code::FailedPrecondition,
            format!(
                "read-only publication of {} requested, but symlink publish mode cannot \
                 enforce read-only (run the driver with CAP_SYS_ADMIN for bind mounts)",
                t.path.display()
            ),
        ));
    }
    let existing = inspect(t)?;
    match existing {
        AtTarget::Mount { identity, readonly }
            if identity == id && mode != PublishMode::Symlink =>
        {
            if readonly == read_only {
                return Ok(false);
            }
            return Err(occupied(
                t,
                &format!(
                    "this volume published {} (requested {})",
                    if readonly { "read-only" } else { "read-write" },
                    if read_only { "read-only" } else { "read-write" },
                ),
            ));
        }
        AtTarget::Symlink { ref link, identity }
            if mode == PublishMode::Symlink && link == source && identity == Some(id) =>
        {
            return Ok(false);
        }
        AtTarget::Missing | AtTarget::EmptyDir => {}
        AtTarget::Mount { .. } => return Err(occupied(t, "a different mount")),
        AtTarget::Symlink { .. } => return Err(occupied(t, "a foreign symlink")),
        AtTarget::Occupied => return Err(occupied(t, "data (not an empty directory)")),
    }
    match mode {
        PublishMode::Symlink => {
            if existing == AtTarget::EmptyDir {
                rfs::unlinkat(&t.parent, t.name.as_str(), AtFlags::REMOVEDIR)
                    .map_err(|e| io_err("replace empty target dir", t, e))?;
            }
            rfs::symlinkat(source, &t.parent, t.name.as_str())
                .map_err(|e| io_err("symlink", t, e))?;
        }
        PublishMode::BindMount | PublishMode::Auto => {
            if existing == AtTarget::Missing {
                match rfs::mkdirat(&t.parent, t.name.as_str(), Mode::from_raw_mode(0o750)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => return Err(io_err("mkdir", t, e)),
                }
            }
            let tgt = open_child(t)?;
            let attrs = MountAttrs::default().read_only(read_only);
            let attached = clone_tree(src, false)
                .and_then(|tree| tree.attach(&tgt, &attrs))
                .map_err(|e| error::mount(&format!("bind {}", t.path.display()), &e))?;
            // The mount stays attached; only the pinning fd is released.
            drop(attached.into_fd());
        }
    }
    Ok(true)
}

/// What a teardown may remove: the publication this driver recorded.
#[derive(Clone, Copy, Debug)]
pub struct Owned<'a> {
    /// The volume inode the mount root / symlink must resolve to.
    pub identity: InodeId,
    /// For a symlink publication: the directory it must point at.
    pub symlink_source: Option<&'a Path>,
    /// The volume's recorded btrfs subvolume UUID, if any: a mount root is
    /// only detached when the UUID read through it is this one (`None`:
    /// only when it is provably not a btrfs subvolume root).
    pub subvol_uuid: Option<&'a str>,
}

/// Most stacked mounts of one volume that a single [`detach`] removes.
pub(crate) const MAX_STACKED_UNMOUNTS: usize = 16;

/// Detaches every stacked mount at `t` whose root is `owned.identity`
/// (and, for a btrfs volume, whose subvolume UUID is `owned.subvol_uuid`).
///
/// `Ok(())` only once the target is *conclusively* not a mount point at
/// all ([`TargetMountState::NotMounted`]: gone or a plain directory): a
/// mount-root check that fails is propagated, so the caller keeps the
/// durable publication record (and with it the `DeleteVolume` guard).
/// A **foreign** mount root ([`TargetMountState::ForeignMount`]) — found
/// after popping this volume's upper layers, e.g. `[ours, foreign, ours]`
/// — is never "unmounted": it may cover a live lower mount of `identity`,
/// so this fails with `FAILED_PRECONDITION` and the record is kept.
/// Likewise, if the target is *still* a mount of `identity` after
/// [`MAX_STACKED_UNMOUNTS`] unmounts, this fails with the retryable
/// `ABORTED` instead of claiming success: a retry continues the teardown.
fn detach(t: &Target, owned: Owned<'_>, uuid_of: SubvolUuidOf<'_>) -> Result<(), Status> {
    let identity = owned.identity;
    let mut unmounted = 0;
    loop {
        let child = match open_child(t) {
            Ok(c) => c,
            Err(e) if e.code() == Code::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        match mount_state(t, &child, owned, uuid_of)? {
            TargetMountState::NotMounted => return Ok(()),
            TargetMountState::ForeignMount { identity: other } => {
                return Err(if other == identity {
                    foreign_subvolume(t, identity, owned.subvol_uuid)
                } else {
                    foreign_mount(t, identity, other)
                });
            }
            TargetMountState::Ours => {}
        }
        if unmounted == MAX_STACKED_UNMOUNTS {
            return Err(error::status(
                Code::Aborted,
                format!(
                    "{} is still mounted after {MAX_STACKED_UNMOUNTS} stacked unmounts; \
                     retry to finish the teardown",
                    t.path.display()
                ),
            ));
        }
        unmount_root(&child).map_err(|e| io_err("umount", t, e))?;
        unmounted += 1;
    }
}

/// Lazily detaches the mount whose root `child` pins:
/// `/proc/self/fd/<n>` resolves to exactly the verified mount root.
fn unmount_root(child: &OwnedFd) -> Result<(), Errno> {
    #[cfg(test)]
    if let Some(scripted) = fault::next_unmount() {
        return scripted;
    }
    unmount(fd_path(child.as_fd()), UnmountFlags::DETACH)
}

/// Removes the publication `owned` at `t` (unmount / unlink). Idempotent.
/// When `keep_dir`, an empty directory is left (CO-created staging paths);
/// otherwise the target directory is removed when empty. Anything that is
/// not the recorded publication is never touched.
///
/// # Errors
/// `FAILED_PRECONDITION` when `t` holds something else — in particular a
/// foreign mount, at the top or uncovered by popping this volume's upper
/// layers ([`TargetMountState::ForeignMount`]: a lower mount of the volume
/// may still be attached beneath it, so the caller must keep its
/// publication record), including a mount of a *different* btrfs
/// subvolume that reproduces the volume's `(st_dev, st_ino)` (checked with
/// `uuid_of` against [`Owned::subvol_uuid`]); unmount / I/O failures.
pub fn unpublish(
    t: &Target,
    owned: Owned<'_>,
    keep_dir: bool,
    uuid_of: SubvolUuidOf<'_>,
) -> Result<(), Status> {
    match inspect(t)? {
        AtTarget::Missing => return Ok(()),
        AtTarget::Mount { identity, .. } if identity == owned.identity => {
            detach(t, owned, uuid_of)?;
        }
        AtTarget::Mount { identity, .. } => {
            return Err(foreign_mount(t, owned.identity, identity));
        }
        AtTarget::Symlink { link, .. } if Some(link.as_path()) == owned.symlink_source => {
            rfs::unlinkat(&t.parent, t.name.as_str(), AtFlags::empty())
                .map_err(|e| io_err("unlink", t, e))?;
            if keep_dir {
                match rfs::mkdirat(&t.parent, t.name.as_str(), Mode::from_raw_mode(0o750)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => return Err(io_err("restore target dir", t, e)),
                }
            }
            return Ok(());
        }
        AtTarget::EmptyDir => {}
        AtTarget::Symlink { .. } | AtTarget::Occupied => {
            return Err(error::status(
                Code::FailedPrecondition,
                format!(
                    "{} does not hold this driver's publication; refusing to touch it",
                    t.path.display()
                ),
            ));
        }
    }
    if !keep_dir {
        match rfs::unlinkat(&t.parent, t.name.as_str(), AtFlags::REMOVEDIR) {
            // Not empty: data that is not ours, left in place.
            Ok(()) | Err(Errno::NOENT | Errno::NOTEMPTY | Errno::BUSY) => {}
            Err(e) => return Err(io_err("rmdir", t, e)),
        }
    }
    Ok(())
}
