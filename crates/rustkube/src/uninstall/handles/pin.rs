//! F-324 R8 (r9, P1): ONE primitive for every destructive step of an
//! uninstall. [`Handles::pin_plan`] captures, right after the plan and
//! before [`crate::testhook`] point `u5-plan-act`, a [`Pinned`] target for
//! each step that removes, unmounts, replays a CNI `DEL` or deletes a link:
//! an `O_PATH` descriptor opened with `openat2` `RESOLVE_BENEATH |
//! RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV` from a held handle, its device,
//! inode and mount ID (`statx` `STATX_MNT_ID`), and its kind (a symlink's
//! target, a mount's parent mount, a CNI record's identity, a link's
//! index). [`Handles::act_pinned`] re-verifies the target and its ancestry
//! right before it acts (its root resolved again from `/`, its parent
//! opened again below the root, the entry compared by identity); a
//! mismatch is skipped and reported, never acted on. Nothing is acted on
//! by name without it.

use std::ffi::OsString;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use super::super::{CniAttachment, Layout, Step, UNINSTALL_SCRIPT, UNINSTALL_SCRIPT_MARKER};
use super::{Handles, Ident, Kind, below, ident, mnt_id, open_dir, open_path, strict};

/// What a target was when the plan pinned it.
#[derive(Debug)]
enum Target {
    /// Nothing there at plan: nothing is acted on.
    Absent,
    /// A filesystem entry below (or at) a root.
    Entry {
        /// `O_PATH` descriptor, held from the plan to the act so the inode
        /// stays allocated and its number cannot name a new file in
        /// between (the identity check stays sound). `None`: the root
        /// itself, whose handle the root holds.
        _hold: Option<OwnedFd>,
        /// Device, inode, mount ID.
        id: Ident,
        /// Directory, file or symlink (with its target).
        kind: EntryKind,
        /// The uninstall script: its marker must still be in it.
        marker: bool,
    },
    /// A mount layer at a mount point below a root.
    Mount {
        /// The top layer's `O_PATH` descriptor (`None`: a lower layer,
        /// hidden at plan; verified once it is the visible top). Released
        /// right before the unmount (R9-3: a held descriptor keeps the
        /// mount busy).
        fd: std::cell::RefCell<Option<OwnedFd>>,
        /// Its mount ID.
        mnt: u64,
        /// Its parent mount ID.
        parent: u64,
        /// The mounts the plan pinned, plus the root's: the only mounts the
        /// path to it may cross.
        allowed: Vec<u64>,
    },
    /// A CNI attachment's journal dir and its records at plan.
    Records {
        /// The journal dir's identity.
        dir: Ident,
        /// R9-4: the attachment's whole record set (deleting, committed and
        /// pending names, in that order): each present one with its
        /// identity and full bytes, `None` for an absent name (its absence
        /// is bound too: a deleting intent that appears takes priority).
        records: Vec<(OsString, Option<Record>)>,
    },
    /// A host network interface by index.
    Link(u32),
}

/// A CNI record as read at plan (R9-4).
#[derive(Debug, Eq, PartialEq)]
struct Record {
    id: Ident,
    bytes: Vec<u8>,
}

/// The largest CNI record read (a record is a small JSON document).
const RECORD_MAX: u64 = 1 << 20;

/// What an entry was.
#[derive(Clone, Debug, Eq, PartialEq)]
enum EntryKind {
    Dir,
    File,
    Symlink(Vec<u8>),
}

/// A step's target as the plan pinned it ([`Handles::pin_plan`]).
#[derive(Debug)]
pub struct Pinned {
    /// The path (for messages and to find its root).
    pub path: PathBuf,
    target: Target,
}

/// What [`Handles::act_pinned`] does to a verified target.
pub enum Op<'a> {
    /// Remove a directory recursively (a mount below it: kept, reported);
    /// a non-directory target is only unlinked.
    RemoveTree,
    /// Unlink a file or symlink.
    Unlink,
    /// `rmdir` an empty directory (a cgroup), retrying `EBUSY` this long.
    Rmdir(Duration),
    /// Run this on the verified directory (a cgroup kill).
    InDir(&'a dyn Fn(BorrowedFd<'_>) -> Result<(), String>),
    /// Unmount the pinned mount (R9-3: a plain `umount2`, never lazy).
    Detach,
    /// Replay the CNI `DEL` through the verified journal dir.
    CniDel(&'a dyn Fn(BorrowedFd<'_>) -> Result<(), String>),
    /// Delete the pinned link by index.
    DeleteLink,
}

/// The pins of one plan, one per step (index for index).
#[derive(Debug, Default)]
pub struct Pins(Vec<Option<Result<Pinned, String>>>);

impl Pins {
    /// Step `i`'s pin: `None` for a step that needs none (units, rules,
    /// routes …), `Err` when it could not be pinned (that step is skipped).
    #[must_use]
    pub fn get(&self, i: usize) -> Option<&Result<Pinned, String>> {
        self.0.get(i).and_then(Option::as_ref)
    }
}

/// `skipped:` message for a target that changed since the plan.
fn changed(path: &Path, what: &str) -> String {
    format!(
        "skipped: {} {what} since the plan: left as it is",
        path.display()
    )
}

/// `(dev, ino)` of an identity.
fn same_inode(a: &Ident, b: &Ident) -> bool {
    a.dev == b.dev && a.ino == b.ino
}

/// What `fd` (an `O_PATH` entry opened below `parent` as `name`) is.
fn entry_kind(fd: BorrowedFd<'_>, parent: BorrowedFd<'_>, name: &Path) -> Option<EntryKind> {
    let st = rustix::fs::fstat(fd).ok()?;
    Some(match FileType::from_raw_mode(st.st_mode) {
        FileType::Directory => EntryKind::Dir,
        FileType::Symlink => EntryKind::Symlink(
            rustix::fs::readlinkat(parent, name, Vec::new())
                .ok()?
                .into_bytes(),
        ),
        _ => EntryKind::File,
    })
}

/// `true` when the regular file `name` of `dir` (identity `id`) carries the
/// uninstall script's marker in its first five lines.
fn marked(dir: BorrowedFd<'_>, name: &Path, id: &Ident) -> bool {
    use std::io::Read as _;
    let Ok(fd) = rustix::fs::openat2(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        strict(),
    ) else {
        return false;
    };
    if ident(fd.as_fd()).is_none_or(|now| !same_inode(&now, id)) {
        return false;
    }
    let mut text = String::new();
    std::fs::File::from(fd)
        .take(4096)
        .read_to_string(&mut text)
        .is_ok()
        && text.lines().take(5).any(|l| l == UNINSTALL_SCRIPT_MARKER)
}

/// One `mountinfo` line: mount ID, parent mount ID, mount point.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Row {
    id: u64,
    parent: u64,
    point: PathBuf,
}

fn rows(mountinfo: &str) -> Vec<Row> {
    mountinfo
        .lines()
        .filter_map(|l| {
            let mut f = l.split(' ');
            let id = f.next()?.parse().ok()?;
            let parent = f.next()?.parse().ok()?;
            let point = f.nth(2)?;
            Some(Row {
                id,
                parent,
                point: PathBuf::from(super::super::scan::unescape_octal(point)),
            })
        })
        .collect()
}

/// The layers stacked at `point`, top first.
fn layers(table: &[Row], point: &Path) -> Vec<Row> {
    let at: Vec<&Row> = table.iter().filter(|r| r.point == point).collect();
    let Some(top) = at
        .iter()
        .find(|r| !at.iter().any(|o| o.parent == r.id))
        .copied()
    else {
        return Vec::new();
    };
    let mut out = vec![top.clone()];
    while let Some(next) = out
        .last()
        .and_then(|l| at.iter().find(|r| r.id == l.parent))
    {
        if out.iter().any(|o| o.id == next.id) {
            break;
        }
        out.push((*next).clone());
    }
    out
}

impl Handles {
    /// F-324 R8 (r9): pins every destructive step of `steps` (the plan of
    /// `layout`) against `mountinfo` (`/proc/self/mountinfo` now): tree and
    /// file removals, cgroup kills and removals, unmounts, CNI `DEL`s and
    /// link deletions. A step that cannot be pinned is skipped when it
    /// would act.
    #[must_use]
    pub fn pin_plan(&self, layout: &Layout, steps: &[Step], mountinfo: &str) -> Pins {
        let table = rows(mountinfo);
        let mut allowed: Vec<u64> = Vec::new();
        let mut seen: Vec<&Path> = Vec::new();
        let mut mounts = Vec::new();
        for st in steps {
            if let Step::Unmount(m) = st {
                let k = seen.iter().filter(|s| **s == m.as_path()).count();
                seen.push(m.as_path());
                let layer = layers(&table, m).get(k).cloned();
                allowed.extend(layer.as_ref().map(|l| l.id));
                mounts.push(layer);
            }
        }
        let script = layout.bin.with_file_name(UNINSTALL_SCRIPT);
        let mut mounts = mounts.into_iter();
        let pins = steps
            .iter()
            .map(|st| match st {
                Step::RemoveTree(p) | Step::RemoveCgroup(p) | Step::KillCgroup(p) => {
                    Some(self.pin_entry(p, false))
                }
                Step::RemoveFile(p) if is_alias(&layout.bin, p) => Some(self.pin_alias(p)),
                Step::RemoveFile(p) => Some(self.pin_entry(p, *p == script)),
                Step::Unmount(m) => Some(
                    mounts
                        .next()
                        .flatten()
                        .ok_or_else(|| format!("{}: no such mount layer now", m.display()))
                        .and_then(|l| self.pin_mount(m, &l, &allowed)),
                ),
                Step::CniDel(a) => Some(self.pin_records(a)),
                Step::DeleteLink(l) => Some(pin_link(l)),
                _ => None,
            })
            .collect();
        Pins(pins)
    }

    /// Pins the entry `path` (a root or below one); `marker`: the uninstall
    /// script, whose marker must be in it at plan and at the act.
    fn pin_entry(&self, path: &Path, marker: bool) -> Result<Pinned, String> {
        let (root, rel) = self.locate(path)?;
        self.current(root)?;
        let pinned = |target| Pinned {
            path: path.to_path_buf(),
            target,
        };
        let Some(name) = rel.file_name() else {
            return Ok(pinned(match &root.kind {
                Kind::Missing => Target::Absent,
                Kind::Dir(_, id) => Target::Entry {
                    _hold: None,
                    id: *id,
                    kind: EntryKind::Dir,
                    marker: false,
                },
                Kind::File(_, id) => Target::Entry {
                    _hold: None,
                    id: *id,
                    kind: EntryKind::File,
                    marker,
                },
            }));
        };
        let Kind::Dir(rfd, _) = &root.kind else {
            return Ok(pinned(Target::Absent));
        };
        let pfd = match open_dir(rfd.as_fd(), rel.parent().unwrap_or(Path::new("")), strict()) {
            Ok(p) => p,
            Err(Errno::NOENT) => return Ok(pinned(Target::Absent)),
            Err(e) => return Err(below(path, e)),
        };
        let fd = match open_path(pfd.as_fd(), Path::new(name)) {
            Ok(f) => f,
            Err(Errno::NOENT) => return Ok(pinned(Target::Absent)),
            Err(e) => return Err(below(path, e)),
        };
        let id = ident(fd.as_fd()).ok_or_else(|| format!("{}: no identity", path.display()))?;
        let kind = entry_kind(fd.as_fd(), pfd.as_fd(), Path::new(name))
            .ok_or_else(|| format!("{}: cannot be read", path.display()))?;
        if marker && !marked(pfd.as_fd(), Path::new(name), &id) {
            return Err(format!(
                "{} no longer carries RustKube's marker: not removed",
                path.display()
            ));
        }
        Ok(pinned(Target::Entry {
            _hold: Some(fd),
            id,
            kind,
            marker,
        }))
    }

    /// F-324 R9-5: pins the alias `path` only as the very entry the scan
    /// found ours ([`Handles::record_alias`]: device, inode and, for a
    /// symlink, its target); an alias the scan did not find ours, or one
    /// replaced since (before this pin), is not removed.
    fn pin_alias(&self, path: &Path) -> Result<Pinned, String> {
        let Some(found) = self.alias(path) else {
            return Err(format!(
                "skipped: {} was not found to be RustKube's by this uninstall's scan: not \
                 removed",
                path.display()
            ));
        };
        let pinned = self.pin_entry(path, false)?;
        let same = match &pinned.target {
            Target::Entry { id, kind, .. } => {
                id.dev == found.dev
                    && id.ino == found.ino
                    && match kind {
                        EntryKind::Symlink(t) => found.link.as_ref() == Some(t),
                        EntryKind::File => found.link.is_none(),
                        EntryKind::Dir => false,
                    }
            }
            _ => false,
        };
        if !same {
            return Err(changed(
                path,
                "was replaced (it is not the alias the scan found)",
            ));
        }
        Ok(pinned)
    }

    /// Pins mount layer `layer` at `m`: its parent must be the root's
    /// mount or another mount the plan pins; the top layer is opened.
    fn pin_mount(&self, m: &Path, layer: &Row, allowed: &[u64]) -> Result<Pinned, String> {
        let (root, rel) = self.locate_mounted(m)?;
        self.current(root)?;
        let (Kind::Dir(rfd, rid), Some(name)) = (&root.kind, rel.file_name()) else {
            return Err(format!("{} is no mount below a root", m.display()));
        };
        let mut ok: Vec<u64> = allowed.to_vec();
        ok.push(rid.mnt);
        if !ok.contains(&layer.parent) {
            return Err(format!(
                "{}: its parent mount {} is not one this plan pins (an intervening mount): not \
                 unmounted",
                m.display(),
                layer.parent
            ));
        }
        let visible =
            mount_now(rfd.as_fd(), rel, name, &ok).map_err(|e| format!("{}: {e}", m.display()))?;
        let fd = match visible {
            (_, fd, now) if now == layer.id => Some(fd),
            _ => None,
        };
        Ok(Pinned {
            path: m.to_path_buf(),
            target: Target::Mount {
                fd: std::cell::RefCell::new(fd),
                mnt: layer.id,
                parent: layer.parent,
                allowed: ok,
            },
        })
    }

    /// Pins attachment `a`'s journal dir and the records present in it.
    fn pin_records(&self, a: &CniAttachment) -> Result<Pinned, String> {
        let dir = self.journal_now(&a.state_dir)?;
        let id = ident(dir.as_fd()).ok_or("the journal dir has no identity")?;
        Ok(Pinned {
            path: a.state_dir.clone(),
            target: Target::Records {
                dir: id,
                records: present_records(dir.as_fd(), a)?,
            },
        })
    }

    /// F-324 R8 (r9): acts on `pin` with `op` after re-verifying it: its
    /// root resolved again from `/` ([`Self::current`]), its parent opened
    /// again below the root, and the target compared with what the plan
    /// pinned (identity; a symlink's target; the script's marker; a mount
    /// still the visible top layer with its parent; the CNI journal dir and
    /// its records; a link's index and name). A mismatch is a `skipped:`
    /// error and nothing is acted on.
    ///
    /// # Errors
    /// A changed target (skipped), or the act failed.
    pub fn act_pinned(&self, pin: &Pinned, op: Op<'_>) -> Result<(), String> {
        match (&pin.target, op) {
            (Target::Absent, _) => Ok(()),
            (Target::Entry { .. }, op) => self.act_entry(pin, op),
            (Target::Mount { .. }, Op::Detach) => self.detach(pin),
            (Target::Records { dir, records }, Op::CniDel(del)) => {
                let fd = self.journal_now(&pin.path)?;
                if ident(fd.as_fd()).is_none_or(|now| now != *dir) {
                    return Err(changed(&pin.path, "is another journal dir"));
                }
                verify_records(fd.as_fd(), &pin.path, records)?;
                del(fd.as_fd())
            }
            (Target::Link(index), Op::DeleteLink) => delete_link(&pin.path, *index),
            _ => Err(format!(
                "{}: not an action for this target",
                pin.path.display()
            )),
        }
    }

    /// [`Self::act_pinned`] for a filesystem entry.
    fn act_entry(&self, pin: &Pinned, op: Op<'_>) -> Result<(), String> {
        let Target::Entry { id, kind, .. } = &pin.target else {
            return Err(format!("{}: not an entry", pin.path.display()));
        };
        let (root, rel) = self.locate(&pin.path)?;
        self.current(root)?;
        let Some(name) = rel.file_name() else {
            return act_root(root, &pin.path, kind, op, || {
                self.parent_current(root).map(drop)
            });
        };
        let Kind::Dir(rfd, _) = &root.kind else {
            return Err(changed(&pin.path, "has no root directory"));
        };
        let pfd = open_dir(rfd.as_fd(), rel.parent().unwrap_or(Path::new("")), strict())
            .map_err(|e| below(&pin.path, e))?;
        let name = Path::new(name);
        verify_entry(pin, pfd.as_fd(), name)?;
        match (kind, op) {
            // R9-6: staged in its parent, then removed; the parent must
            // still be where the root's handle reaches it.
            (EntryKind::Dir, Op::RemoveTree) => {
                let still_here = || {
                    self.current(root)?;
                    let again =
                        open_dir(rfd.as_fd(), rel.parent().unwrap_or(Path::new("")), strict())
                            .map_err(|e| below(&pin.path, e))?;
                    if ident(again.as_fd()) == ident(pfd.as_fd()) {
                        Ok(())
                    } else {
                        Err(changed(&pin.path, "has another parent directory"))
                    }
                };
                super::remove_staged(pfd.as_fd(), name.as_os_str(), &pin.path, id, still_here)
            }
            (EntryKind::Dir, Op::Rmdir(within)) => {
                rmdir_retry(pfd.as_fd(), name, &pin.path, id, within)
            }
            (EntryKind::Dir, Op::InDir(f)) => {
                let child =
                    open_dir(pfd.as_fd(), name, strict()).map_err(|e| below(&pin.path, e))?;
                if ident(child.as_fd()).is_none_or(|now| !same_inode(&now, id)) {
                    return Err(changed(&pin.path, "was replaced"));
                }
                f(child.as_fd())
            }
            (EntryKind::File | EntryKind::Symlink(_), Op::RemoveTree | Op::Unlink) => {
                // R9-5: the entry is checked once more through the pinned
                // parent right before the unlink. `unlinkat` itself still
                // looks the name up: an entry swapped in between this check
                // and that call (a POSIX limit; only root can do it here)
                // is the residual recorded as disputed with the r10 ruling.
                let now = rustix::fs::statat(pfd.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW)
                    .map_err(|e| changed(&pin.path, &format!("cannot be read ({e})")))?;
                if now.st_dev != id.dev || now.st_ino != id.ino {
                    return Err(changed(&pin.path, "was replaced"));
                }
                super::unlink(pfd.as_fd(), name.as_os_str(), &pin.path)
            }
            (EntryKind::Dir, Op::Unlink) => Err(format!(
                "{} is a directory: not removed as a file",
                pin.path.display()
            )),
            _ => Err(format!(
                "{}: not an action for this entry",
                pin.path.display()
            )),
        }
    }
}

/// The entry `name` of `parent` is still the pinned one: identity, kind, a
/// symlink's target and the script's marker.
fn verify_entry(pin: &Pinned, parent: BorrowedFd<'_>, name: &Path) -> Result<(), String> {
    let Target::Entry {
        id, kind, marker, ..
    } = &pin.target
    else {
        return Err(format!("{}: not an entry", pin.path.display()));
    };
    let now = match open_path(parent, name) {
        Ok(f) => f,
        Err(Errno::NOENT) => return Err(changed(&pin.path, "is gone")),
        Err(e) => return Err(below(&pin.path, e)),
    };
    if ident(now.as_fd()).is_none_or(|n| n != *id) {
        return Err(changed(&pin.path, "was replaced"));
    }
    if entry_kind(now.as_fd(), parent, name).as_ref() != Some(kind) {
        return Err(changed(
            &pin.path,
            "changed (another kind or symlink target)",
        ));
    }
    if *marker && !marked(parent, name, id) {
        return Err(changed(&pin.path, "lost RustKube's marker"));
    }
    Ok(())
}

impl Handles {
    /// [`Self::act_pinned`] for a mount: still listed with its parent,
    /// reached only across the mounts the plan pinned, the visible top
    /// layer at its mount point, the pinned layer itself, and (R9-3) no
    /// mount below it left (the plan's own are unmounted first, deepest
    /// first: one still there was not planned, or was kept). Then every
    /// descriptor of this run on it is released and it is unmounted with a
    /// plain `umount2(<its parent>/<name>, UMOUNT_NOFOLLOW)`, never
    /// `MNT_DETACH`: a mount placed below it meanwhile, or a process using
    /// it, fails the call (`EBUSY`) and it stays, reported. Afterwards the
    /// pinned mount must be gone from the table.
    fn detach(&self, pin: &Pinned) -> Result<(), String> {
        let Target::Mount {
            fd,
            mnt,
            parent,
            allowed,
        } = &pin.target
        else {
            return Err(format!("{}: not a mount", pin.path.display()));
        };
        let (root, rel) = self.locate_mounted(&pin.path)?;
        self.current(root)?;
        let (Kind::Dir(rfd, _), Some(name)) = (&root.kind, rel.file_name()) else {
            return Err(format!("{} is no mount below a root", pin.path.display()));
        };
        let table = mount_rows()?;
        let Some(row) = table.iter().find(|r| r.id == *mnt) else {
            return Ok(());
        };
        if row.parent != *parent || row.point != pin.path {
            return Err(changed(&pin.path, "moved (another parent mount or point)"));
        }
        // A layer stacked on the same point is over it, not below it (the
        // top-layer check reports that one).
        if let Some(child) = table
            .iter()
            .find(|r| r.parent == *mnt && r.point != pin.path)
        {
            return Err(changed(
                &pin.path,
                &format!(
                    "has a mount below it that this plan did not unmount ({}, mount {})",
                    child.point.display(),
                    child.id
                ),
            ));
        }
        let (pfd, now, top) = mount_now(rfd.as_fd(), rel, name, allowed)
            .map_err(|e| format!("skipped: {}: {e}", pin.path.display()))?;
        if top != *mnt {
            return Err(changed(
                &pin.path,
                "is no longer the visible top layer (another mount was placed over it)",
            ));
        }
        {
            let held = fd.borrow();
            if held
                .as_ref()
                .is_some_and(|h| ident(h.as_fd()) != ident(now.as_fd()))
            {
                return Err(changed(&pin.path, "was replaced"));
            }
        }
        // R9-3: no descriptor of ours may keep it busy.
        drop(now);
        drop(fd.borrow_mut().take());
        let through = super::fd_path(pfd.as_fd()).join(name);
        let r = rustix::mount::unmount(&through, rustix::mount::UnmountFlags::NOFOLLOW);
        if r == Err(Errno::BUSY) {
            return Err(format!(
                "kept: {} is busy (a mount below it, or a process using it): not unmounted",
                pin.path.display()
            ));
        }
        // The table decides: the pinned mount gone is success.
        let still = mount_rows()?.iter().any(|row| row.id == *mnt);
        match (r, still) {
            (_, false) => Ok(()),
            (Ok(()), true) => Err(format!(
                "{}: the planned mount {mnt} is still mounted (a mount placed over it after the \
                 check was unmounted instead): left as it is",
                pin.path.display()
            )),
            (Err(e), true) => Err(format!("umount {}: {e}", pin.path.display())),
        }
    }
}

/// The current mount table.
fn mount_rows() -> Result<Vec<Row>, String> {
    std::fs::read_to_string("/proc/self/mountinfo")
        .map(|t| rows(&t))
        .map_err(|e| format!("read /proc/self/mountinfo: {e}"))
}

/// The mount visible at `rel` (below `root`, last component `name`): its
/// parent directory resolved without symlinks across only `allowed`
/// mounts, then the mount point itself; `(parent fd, fd, its mount ID)`.
fn mount_now(
    root: BorrowedFd<'_>,
    rel: &Path,
    name: &std::ffi::OsStr,
    allowed: &[u64],
) -> Result<(OwnedFd, OwnedFd, u64), String> {
    let flags = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS;
    let pfd = rustix::fs::openat2(
        root,
        super::dot(rel.parent().unwrap_or(Path::new(""))),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        flags,
    )
    .map_err(|e| format!("its parent cannot be opened ({e})"))?;
    match mnt_id(pfd.as_fd()) {
        Some(m) if allowed.contains(&m) => {}
        m => {
            return Err(format!(
                "its parent directory lies on mount {m:?}, which this plan did not pin (an \
                 intervening mount): left as it is"
            ));
        }
    }
    let fd = rustix::fs::openat2(
        pfd.as_fd(),
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        flags,
    )
    .map_err(|e| format!("cannot be opened ({e})"))?;
    let id = mnt_id(fd.as_fd()).ok_or("its mount ID cannot be read")?;
    Ok((pfd, fd, id))
}

/// A root's own act (its parent held since it was opened): a directory's
/// contents through its handle, then the directory once `current` holds
/// again; a file root only unlinked, never recursed.
fn act_root(
    root: &super::Root,
    path: &Path,
    kind: &EntryKind,
    op: Op<'_>,
    parent_current: impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    let Some(parent) = &root.parent else {
        return Ok(());
    };
    match (&root.kind, kind, op) {
        // R9-6: staged in its held parent, then removed.
        (Kind::Dir(_, id), EntryKind::Dir, Op::RemoveTree) => {
            super::remove_staged(parent.as_fd(), &root.name, path, id, parent_current)
        }
        (Kind::Dir(_, id), EntryKind::Dir, Op::Rmdir(within)) => {
            rmdir_retry(parent.as_fd(), Path::new(&root.name), path, id, within)
        }
        (Kind::Dir(fd, _), EntryKind::Dir, Op::InDir(f)) => f(fd.as_fd()),
        (Kind::File(..), EntryKind::File, Op::RemoveTree | Op::Unlink) => {
            super::unlink(parent.as_fd(), &root.name, path)
        }
        _ => Err(format!("{}: not an action for this root", path.display())),
    }
}

/// `rmdir` of `name` in `dir` (a cgroup), retrying `EBUSY` for `within`,
/// and (R9-6) only while `name` is still the pinned directory `id`.
fn rmdir_retry(
    dir: BorrowedFd<'_>,
    name: &Path,
    at: &Path,
    id: &Ident,
    within: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + within;
    loop {
        match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if st.st_dev == id.dev && st.st_ino == id.ino => {}
            Ok(_) => return Err(changed(at, "was replaced")),
            Err(Errno::NOENT) => return Ok(()),
            Err(e) => return Err(format!("stat {}: {e}", at.display())),
        }
        match rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT) => return Ok(()),
            Err(Errno::BUSY) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => return Err(format!("rmdir {}: {e}", at.display())),
        }
    }
}

/// `path` is one of [`super::super::BIN_ALIASES`] next to `bin`.
fn is_alias(bin: &Path, path: &Path) -> bool {
    path.parent() == bin.parent()
        && path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|n| super::super::BIN_ALIASES.contains(&n))
}

/// The record names of attachment `a` (deleting, committed, pending).
fn record_names(a: &CniAttachment) -> Vec<OsString> {
    let j = rk_cni::ResultJournal::new(Path::new("/"));
    let (n, c, i) = (
        a.network.as_str(),
        a.container_id.as_str(),
        a.ifname.as_str(),
    );
    [
        j.deleting_path(n, c, i),
        j.committed_path(n, c, i),
        j.pending_path(n, c, i),
    ]
    .iter()
    .filter_map(|p| p.file_name().map(std::ffi::OsStr::to_os_string))
    .collect()
}

/// R8-4 / R9-4: the whole record set of `a` in journal dir `dir`, in
/// [`record_names`] order: each record opened as one component without
/// symlinks or mount crossings, non-blocking, a regular file of at most
/// [`RECORD_MAX`] bytes, read whole (`None`: absent).
///
/// # Errors
/// A record that cannot be read so, or no record at all.
fn present_records(
    dir: BorrowedFd<'_>,
    a: &CniAttachment,
) -> Result<Vec<(OsString, Option<Record>)>, String> {
    let mut out = Vec::new();
    for name in record_names(a) {
        let r = read_record(dir, &name).map_err(|e| {
            format!(
                "CNI record {} in {}: not read ({e}): no CNI DEL",
                String::from_utf8_lossy(name.as_bytes()),
                a.state_dir.display()
            )
        })?;
        out.push((name, r));
    }
    if out.iter().all(|(_, r)| r.is_none()) {
        return Err(format!(
            "no CNI record of {} in {} at plan: no CNI DEL",
            a.container_id,
            a.state_dir.display()
        ));
    }
    Ok(out)
}

/// One CNI record `name` in `dir` ([`present_records`]).
fn read_record(dir: BorrowedFd<'_>, name: &OsString) -> Result<Option<Record>, String> {
    use std::io::Read as _;
    let fd = match rustix::fs::openat2(
        dir,
        Path::new(name),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        strict(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::XDEV) => return Err("on another mount".to_owned()),
        Err(e) => return Err(e.to_string()),
    };
    let st = rustix::fs::fstat(&fd).map_err(|e| e.to_string())?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err("not a regular file".to_owned());
    }
    let len = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    if len > RECORD_MAX {
        return Err(format!("{len} bytes, over {RECORD_MAX}"));
    }
    let id = ident(fd.as_fd()).ok_or("no identity")?;
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take(RECORD_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > RECORD_MAX {
        return Err(format!("over {RECORD_MAX} bytes"));
    }
    Ok(Some(Record { id, bytes }))
}

/// R8-4 / R9-4: the record set in `dir` is exactly the pinned one: the
/// same names present and absent (a new deleting intent, a removed or an
/// added record all count), each present record the same file with the
/// same bytes.
fn verify_records(
    dir: BorrowedFd<'_>,
    at: &Path,
    pinned: &[(OsString, Option<Record>)],
) -> Result<(), String> {
    for (name, was) in pinned {
        let now = read_record(dir, name)
            .map_err(|e| changed(at, &format!("holds an unreadable CNI record ({e})")))?;
        let shown = String::from_utf8_lossy(name.as_bytes());
        match (was, now) {
            (None, Some(_)) => {
                return Err(changed(at, &format!("gained a CNI record ({shown})")));
            }
            (Some(_), None) => return Err(changed(at, &format!("lost a CNI record ({shown})"))),
            (Some(w), Some(n)) if w.id != n.id => {
                return Err(changed(
                    at,
                    &format!("holds a replaced CNI record ({shown})"),
                ));
            }
            (Some(w), Some(n)) if w.bytes != n.bytes => {
                return Err(changed(
                    at,
                    &format!("holds a rewritten CNI record ({shown})"),
                ));
            }
            (None, None) | (Some(_), Some(_)) => {}
        }
    }
    Ok(())
}

/// The index of link `name` now (`Absent` when there is none).
fn pin_link(name: &str) -> Result<Pinned, String> {
    let links = rk_cni::overlay::list_links().map_err(|e| format!("list links: {e}"))?;
    Ok(Pinned {
        path: PathBuf::from(name),
        target: links
            .iter()
            .find(|l| l.name == name)
            .map_or(Target::Absent, |l| Target::Link(l.index)),
    })
}

/// Deletes link `index` if it still carries `name`.
fn delete_link(name: &Path, index: u32) -> Result<(), String> {
    let links = rk_cni::overlay::list_links().map_err(|e| format!("list links: {e}"))?;
    match links.iter().find(|l| l.index == index) {
        None => Ok(()),
        Some(l) if Path::new(&l.name) == name => rk_cni::overlay::delete_link(index)
            .map_err(|e| format!("delete link {}: {e}", name.display())),
        Some(_) => Err(changed(name, "is another link (renamed or replaced)")),
    }
}
