//! Fail-closed `/proc/self/mountinfo` verification for missing or replaced
//! publication parent directories (Homelab Finding #3).
//!
//! When an operator follows the manual recovery hint (drain pod, unmount the
//! CSI target by hand, remove the pod CSI directory), a recorded bind-mount
//! publication's parent directory is gone (`ENOENT`) or later recreated with a
//! fresh inode. Blindly trusting "parent missing" would break Astra R9 P1-1
//! (a parent directory renamed away while its bind mount is still attached
//! inside it).
//!
//! Instead, for a **complete bind-mount publication** whose allowed target root
//! is still proven (no covering mount on the root or any ancestor), we can
//! prove the publication is truly detached by scanning `/proc/self/mountinfo`:
//!
//! 1. Open and verify the volume's backing directory fd (`src_fd`), read its
//!    canonical path (`real_path`) and its `/proc/self/mountinfo` mount ID
//!    (`statx(STATX_MNT_ID)` / `/proc/self/fdinfo`).
//! 2. Look up `src_fd`'s own mount entry in `/proc/self/mountinfo` to obtain
//!    the superblock `major:minor` (works on btrfs subvolumes too, where
//!    `stat().st_dev` is the subvolume's anonymous device while `mountinfo`
//!    prints the superblock's `s_dev`) and compute the exact `root` field any
//!    bind mount of `src_fd` carries (`src_mnt.root` joined with `src_real`
//!    relative to `src_mnt.mountpoint`).
//! 3. Parse **every** line of `/proc/self/mountinfo` strictly (fail closed on
//!    any I/O or parse error). Any mount at or beneath `p.target`, or any mount
//!    on `src_mnt.dev` whose `root` is equal to or beneath `expected_bind_root`
//!    (excluding `src_fd`'s own containing mount), must be accounted for by a
//!    single provably-intact peer publication of the same volume (proven on its
//!    original root and parent identities, exact volume root mount, at most one
//!    mount per peer).
//! 4. Only when **zero** unaccounted mounts exist is the publication proven
//!    detached; any unaccounted mount (such as a renamed-away parent still
//!    holding the bind mount) returns [`DetachedCheck::StillMounted`] with the
//!    exact live mountpoint path(s) so teardown fails closed with an actionable
//!    diagnostic.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
#[cfg(test)]
use std::ffi::OsStr;
use std::ffi::OsString;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
#[cfg(test)]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use rk_csi_node::{Code, Status};

use crate::confine::{ConfinedRoot, InodeId, TargetRootIdentity, overlaps, real_path};
use crate::driver::Inner;
use crate::error;
use crate::node::{
    Resolve, Want, covered_ancestor, live_root_identity, missing_parent, op_keys,
    op_keys_for_paths, open_target_parent, require, verify_same_target, verify_target_parent,
    verify_target_root,
};
use crate::publish::{AtTarget, Owned, Target, inspect_child, is_owned_mount};
use crate::state::{PublicationKind, PublicationRecord};

/// Why a recorded bind-mount publication's parent directory could not be
/// proven by [`TargetRootIdentity::proves`], eligible for the fail-closed
/// `/proc/self/mountinfo` detachment check during teardown / recovery.
#[derive(Clone, Debug)]
pub(crate) enum UnprovenParentReason {
    /// `openat2(RESOLVE_BENEATH | RESOLVE_NO_XDEV)` returned `ENOENT` (no
    /// mount crossing).
    MissingParent(String),
    /// The parent exists beneath the proven target root without crossing a
    /// mount point, but its directory identity `(fs_id, ino, subvol_uuid)`
    /// differs from the recorded parent (e.g., deleted and recreated).
    DifferentParent(String),
}

/// Metadata needed to re-verify under the operation lock (or during start-up
/// recovery) whether a recorded bind-mount publication whose parent is missing
/// or replaced is truly detached in `/proc/self/mountinfo`.
#[derive(Clone, Debug)]
pub(crate) struct UnprovenParent {
    pub(crate) configured_root: PathBuf,
    pub(crate) rel: PathBuf,
    pub(crate) requested: PathBuf,
    pub(crate) canonical: PathBuf,
    pub(crate) record_key: PathBuf,
    pub(crate) reason: UnprovenParentReason,
}

/// Resolution result for teardown (`NodeUnpublishVolume` / `NodeUnstageVolume`)
/// and start-up publication recovery.
#[derive(Debug)]
pub(crate) enum TeardownTarget {
    /// Normal path: allowed target root and original parent directory are
    /// proven (or no record exists at this path).
    Proven(Target),
    /// Complete bind-mount record whose allowed target root is proven (with no
    /// request-path conflict or ancestor mount crossing), whose parent is
    /// missing (`ENOENT`) or replaced by a different directory.
    UnprovenParent(UnprovenParent),
}

impl TeardownTarget {
    pub(crate) fn path(&self) -> &Path {
        match self {
            Self::Proven(t) => t.path(),
            Self::UnprovenParent(u) => &u.canonical,
        }
    }

    pub(crate) fn op_keys(&self, volume_id: &str) -> Vec<String> {
        match self {
            Self::Proven(t) => op_keys(volume_id, t),
            Self::UnprovenParent(u) => op_keys_for_paths(volume_id, &u.canonical, &u.requested),
        }
    }
}

/// Whether `record` is eligible for the `/proc/self/mountinfo` detachment
/// proof when its parent directory is missing or replaced. Symlink
/// publications (never tracked in `mountinfo`) and legacy/incomplete records
/// always stay strictly fail-closed.
pub(crate) fn can_verify_detached_parent(
    record: &PublicationRecord,
    want: Option<Want<'_>>,
) -> bool {
    !record.symlink
        && record.requested_target_paths_complete
        && record.target_root_identity.is_some()
        && record.target_parent_identity.is_some()
        && want.is_none_or(|w| record.volume_id == w.volume_id && record.kind == w.kind)
}

impl Inner {
    pub(crate) fn resolve_target_inner(
        &self,
        what: &str,
        raw: &str,
        mode: Resolve<'_>,
        allow_unproven_parent: bool,
    ) -> Result<TeardownTarget, Status> {
        require(what, raw)?;
        let p = Path::new(raw);
        let normalized = raw.strip_prefix('/').is_some_and(|rest| {
            rest.split('/')
                .all(|c| !c.is_empty() && c != "." && c != "..")
        });
        if !normalized {
            return Err(error::invalid(format!(
                "{what} {raw:?} must be a normalized absolute path (no '.', '..', '//' or trailing '/')"
            )));
        }
        for configured in &self.config.allowed_target_roots {
            let Ok(root) = ConfinedRoot::open(configured, false) else {
                continue;
            };
            let rel = p
                .strip_prefix(configured)
                .ok()
                .or_else(|| p.strip_prefix(root.path()).ok())
                .and_then(Path::to_str)
                .filter(|r| !r.is_empty());
            let Some(rel) = rel else {
                continue;
            };
            return self.resolve_under_root(
                what,
                raw,
                configured,
                &root,
                rel,
                mode,
                allow_unproven_parent,
            );
        }
        Err(error::status(
            Code::PermissionDenied,
            format!(
                "{what} {raw:?} is outside the allowed target roots {:?}",
                self.config.allowed_target_roots
            ),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_under_root(
        &self,
        what: &str,
        raw: &str,
        configured: &Path,
        root: &ConfinedRoot,
        rel: &str,
        mode: Resolve<'_>,
        allow_unproven_parent: bool,
    ) -> Result<TeardownTarget, Status> {
        let p = Path::new(raw);
        let want_opt = match mode {
            Resolve::Retry(want) | Resolve::Recorded(want) => Some(want),
            Resolve::Fresh | Resolve::RecordedOf(_) => None,
        };
        let root_identity = live_root_identity(root);
        let lexical = root.path().join(rel);
        let scope = match mode {
            Resolve::Retry(want) => Some((want, true)),
            Resolve::Recorded(want) => Some((want, false)),
            Resolve::Fresh | Resolve::RecordedOf(_) => None,
        };
        let conflicts = |canonical: &Path| {
            scope.map_or(Ok(()), |(want, any_volume)| {
                self.check_request_conflicts(what, canonical, p, Path::new(rel), want, any_volume)
            })
        };
        let (recorded, record) = match mode {
            Resolve::Fresh => (false, None),
            Resolve::RecordedOf(record) => (true, Some(record.clone())),
            Resolve::Retry(want) | Resolve::Recorded(want) => {
                let record = self.recorded_at(&[lexical.as_path(), p], p, want);
                (
                    matches!(mode, Resolve::Recorded(_)) || record.is_some(),
                    record,
                )
            }
        };
        if let Some(record) = &record {
            verify_target_root(what, raw, record, root_identity.as_ref())?;
        }
        let root_identity = root_identity?;
        let (parent, name) = match open_target_parent(root, rel) {
            Ok(pair) => pair,
            Err(e) => {
                conflicts(&lexical)?;
                if recorded && e.is_escape() {
                    return Err(covered_ancestor(what, raw, &e));
                }
                if let Some(record) = &record {
                    if e.errno() == Some(rk_mount::Errno::NOENT) {
                        if allow_unproven_parent
                            && can_verify_detached_parent(record, want_opt)
                            && lexical == record.target
                        {
                            self.check_not_foreign_root(what, raw, &lexical, root.path())?;
                            return Ok(TeardownTarget::UnprovenParent(UnprovenParent {
                                configured_root: configured.to_path_buf(),
                                rel: PathBuf::from(rel),
                                requested: p.to_path_buf(),
                                canonical: lexical,
                                record_key: record.target.clone(),
                                reason: UnprovenParentReason::MissingParent(e.to_string()),
                            }));
                        }
                        return Err(missing_parent(what, raw, &e));
                    }
                }
                return Err(error::mount(
                    &format!(
                        "open the parent of {rel} beneath {} without crossing a mount point",
                        root.path().display()
                    ),
                    &e,
                ));
            }
        };
        let parent_identity = TargetRootIdentity::of_fd(parent.as_fd());
        if let Some(record) = &record {
            if let Err(parent_err) =
                verify_target_parent(what, raw, record, parent_identity.as_ref())
            {
                if allow_unproven_parent && can_verify_detached_parent(record, want_opt) {
                    if let (Some(rec_parent), Ok(live_parent)) =
                        (&record.target_parent_identity, &parent_identity)
                    {
                        if rec_parent.is_replaced_dir(live_parent) {
                            let path = real_path(parent.as_fd())?.join(name);
                            self.check_not_foreign_root(what, raw, &path, root.path())?;
                            conflicts(&path)?;
                            verify_same_target(what, raw, record, &path)?;
                            let why = rec_parent
                                .proves(live_parent)
                                .err()
                                .unwrap_or_else(|| "parent directory changed".to_owned());
                            return Ok(TeardownTarget::UnprovenParent(UnprovenParent {
                                configured_root: configured.to_path_buf(),
                                rel: PathBuf::from(rel),
                                requested: p.to_path_buf(),
                                canonical: path,
                                record_key: record.target.clone(),
                                reason: UnprovenParentReason::DifferentParent(why),
                            }));
                        }
                    }
                }
                return Err(parent_err);
            }
        }
        let parent_identity = parent_identity?;
        let path = real_path(parent.as_fd())?.join(name);
        self.check_not_foreign_root(what, raw, &path, root.path())?;
        conflicts(&path)?;
        if let Some(record) = &record {
            verify_same_target(what, raw, record, &path)?;
        }
        Ok(TeardownTarget::Proven(Target {
            parent,
            name: name.to_owned(),
            path,
            root_identity,
            parent_identity,
            requested: p.to_path_buf(),
            requested_rel: PathBuf::from(rel),
            record_key: record.map(|r| r.target),
        }))
    }

    pub(crate) fn check_not_foreign_root(
        &self,
        what: &str,
        raw: &str,
        path: &Path,
        root_path: &Path,
    ) -> Result<(), Status> {
        let foreign = overlaps(path, self.root.path())
            || self
                .local_path_roots
                .iter()
                .any(|r| overlaps(path, r.path()));
        if foreign || !path.starts_with(root_path) {
            return Err(error::status(
                Code::PermissionDenied,
                format!("{what} {raw:?} overlaps the driver's storage or a local-path root"),
            ));
        }
        Ok(())
    }
}

/// One parsed `/proc/self/mountinfo` row (`proc(5)`), as raw bytes so an
/// unrelated mount with a non-UTF-8 path never breaks parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MountEntry<'a> {
    /// Mount ID (field 1).
    pub id: u64,
    /// Parent mount ID (field 2).
    pub parent: u64,
    /// `major:minor` of the superblock `s_dev` (field 3).
    pub dev: &'a [u8],
    /// Root of the mount within its filesystem (field 4), octal-escaped.
    pub root: &'a [u8],
    /// Mount point relative to the process root (field 5), octal-escaped.
    pub mountpoint: &'a [u8],
}

impl<'a> MountEntry<'a> {
    /// Strictly parses one `/proc/self/mountinfo` line; `None` when malformed.
    #[must_use]
    pub(crate) fn parse(line: &'a [u8]) -> Option<Self> {
        let sep = line.windows(3).position(|w| w == b" - ")?;
        let head = line.get(..sep)?;
        let tail = line.get(sep.checked_add(3)?..)?;
        let num = |f: &[u8]| -> Option<u64> { core::str::from_utf8(f).ok()?.parse().ok() };
        let mut fields = head.split(|&b| b == b' ');
        let id = num(fields.next()?)?;
        let parent = num(fields.next()?)?;
        let dev = fields.next().filter(|d| is_major_minor(d))?;
        let root = fields.next().filter(|r| !r.is_empty())?;
        let mountpoint = fields.next().filter(|m| m.starts_with(b"/"))?;
        let _mount_opts = fields.next()?;
        let _fs_type = tail
            .split(|&b| b == b' ')
            .next()
            .filter(|t| !t.is_empty())?;
        Some(Self {
            id,
            parent,
            dev,
            root,
            mountpoint,
        })
    }
}

fn is_major_minor(raw: &[u8]) -> bool {
    let Some(colon) = raw.iter().position(|&b| b == b':') else {
        return false;
    };
    let (Some(maj), Some(min)) = (raw.get(..colon), raw.get(colon.saturating_add(1)..)) else {
        return false;
    };
    !maj.is_empty()
        && !min.is_empty()
        && maj.iter().all(u8::is_ascii_digit)
        && min.iter().all(u8::is_ascii_digit)
}

/// Decodes a Linux `mangle_path` octal-escaped path field (`\040`, `\011`,
/// `\012`, `\134`, etc.) into raw OS bytes. Fails closed (`None`) on any
/// malformed escape sequence.
#[must_use]
pub(crate) fn unescape_path(raw: &[u8]) -> Option<PathBuf> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while let Some(&b) = raw.get(i) {
        if b == b'\\' {
            let d1 = raw.get(i.checked_add(1)?)?;
            let d2 = raw.get(i.checked_add(2)?)?;
            let d3 = raw.get(i.checked_add(3)?)?;
            if !(matches!(d1, b'0'..=b'3')
                && matches!(d2, b'0'..=b'7')
                && matches!(d3, b'0'..=b'7'))
            {
                return None;
            }
            let val = ((d1 - b'0') << 6) | ((d2 - b'0') << 3) | (d3 - b'0');
            out.push(val);
            i = i.checked_add(4)?;
        } else {
            out.push(b);
            i = i.checked_add(1)?;
        }
    }
    Some(PathBuf::from(OsString::from_vec(out)))
}

/// Escapes `path` like the kernel's `mangle_path(..., " \t\n\\")` (used by
/// unit tests to synthesize faithful `/proc/self/mountinfo` entries).
#[cfg(test)]
#[must_use]
pub(crate) fn escape_path(path: &Path) -> Vec<u8> {
    let bytes = path.as_os_str().as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b' ' => out.extend_from_slice(b"\\040"),
            b'\t' => out.extend_from_slice(b"\\011"),
            b'\n' => out.extend_from_slice(b"\\012"),
            b'\\' => out.extend_from_slice(b"\\134"),
            other => out.push(other),
        }
    }
    out
}

/// Component-wise check: whether `candidate` equals `base` or lies beneath it.
#[must_use]
pub(crate) fn path_is_or_under(candidate: &Path, base: &Path) -> bool {
    candidate == base || candidate.starts_with(base)
}

/// Joins a mount's filesystem root (`src_root`, e.g. `/` or `/@`) with the
/// path of a directory relative to that mount's mountpoint (`rel`).
#[must_use]
pub(crate) fn join_mount_root(mnt_root: &Path, rel: &Path) -> PathBuf {
    if rel.as_os_str().is_empty() {
        mnt_root.to_path_buf()
    } else {
        mnt_root.join(rel)
    }
}

/// `/proc/self/mountinfo` mount ID (field 1) of the mount `fd` lives on:
/// `statx(STATX_MNT_ID)` first, then `/proc/self/fdinfo/<fd>` `mnt_id:`.
pub(crate) fn legacy_mount_id_of(fd: BorrowedFd<'_>) -> Option<u64> {
    if let Ok(id) = rk_mount::mount_id(fd) {
        return Some(id);
    }
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
    info.lines()
        .find_map(|l| l.strip_prefix("mnt_id:"))
        .and_then(|v| v.trim().parse().ok())
}

fn read_mountinfo() -> Result<Vec<u8>, String> {
    #[cfg(test)]
    if let Some(scripted) = fault::next_mountinfo() {
        return scripted;
    }
    std::fs::read("/proc/self/mountinfo").map_err(|e| format!("read /proc/self/mountinfo: {e}"))
}

/// Result of verifying via `/proc/self/mountinfo` whether a bind-mount
/// publication whose parent directory is missing or replaced is truly detached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DetachedCheck {
    /// Provably detached: zero mounts sit at or beneath `p.target`, and every
    /// mount of `p`'s volume source (if any) is accounted for by a provably
    /// intact peer publication of the same volume.
    Detached,
    /// One or more unaccounted live mounts of `p`'s volume (or a mount at or
    /// beneath `p.target`) are still attached in `/proc/self/mountinfo`.
    StillMounted(Vec<PathBuf>),
    /// Could not prove detachment (symlink publication, legacy record,
    /// unreadable `/proc/self/mountinfo`, missing/abnormal volume source, ...);
    /// callers must fail closed and keep the publication record.
    Inconclusive(String),
}

fn resolve_volume_source_mount(
    inner: &Inner,
    p: &PublicationRecord,
    expected_identity: InodeId,
) -> Result<(PathBuf, u64), String> {
    if p.symlink {
        return Err("symlink publications are not tracked in /proc/self/mountinfo".into());
    }
    if !p.requested_target_paths_complete
        || p.target_root_identity.is_none()
        || p.target_parent_identity.is_none()
    {
        return Err(
            "legacy or incomplete publication record cannot be proven detached via mountinfo"
                .into(),
        );
    }
    let (rec, abnormal) = {
        let t = inner.tables();
        (
            t.volumes.get(&p.volume_id).cloned(),
            t.conditions.get(&p.volume_id).cloned(),
        )
    };
    if let Some(why) = abnormal {
        return Err(format!("volume {} is abnormal ({why})", p.volume_id));
    }
    let Some(rec) = rec else {
        return Err(format!(
            "volume record {} is missing, so its backing directory cannot be verified",
            p.volume_id
        ));
    };
    if rec.path != p.source
        || rec.identity != expected_identity
        || p.identity.ino != expected_identity.ino
        || rec.subvol_uuid != p.subvol_uuid
    {
        return Err(format!(
            "volume {} record does not match the recorded publication source/identity",
            p.volume_id
        ));
    }
    let src_fd = inner.open_volume(&rec).map_err(|e| {
        format!(
            "volume {} backing directory could not be verified ({})",
            p.volume_id,
            e.message()
        )
    })?;
    let src_real = real_path(src_fd.as_fd()).map_err(|e| {
        format!(
            "cannot resolve canonical path of volume {} ({})",
            p.volume_id,
            e.message()
        )
    })?;
    let src_mnt_id = legacy_mount_id_of(src_fd.as_fd()).ok_or_else(|| {
        format!(
            "cannot read /proc/self/mountinfo mount id for volume {}",
            p.volume_id
        )
    })?;
    Ok((src_real, src_mnt_id))
}

/// Verifies via `/proc/self/mountinfo` whether `p` is truly detached.
///
/// `expected_identity` is the volume's verified live inode (equal to
/// `p.identity` during teardown; during start-up recovery, the volume's
/// refreshed identity when `p.identity.ino == expected_identity.ino`).
/// `peers` are the other recorded publications of the same volume.
pub(crate) fn check_detached(
    inner: &Inner,
    p: &PublicationRecord,
    expected_identity: InodeId,
    peers: &[PublicationRecord],
) -> DetachedCheck {
    let (src_real, src_mnt_id) = match resolve_volume_source_mount(inner, p, expected_identity) {
        Ok(pair) => pair,
        Err(why) => return DetachedCheck::Inconclusive(why),
    };
    let raw = match read_mountinfo() {
        Ok(bytes) => bytes,
        Err(why) => return DetachedCheck::Inconclusive(why),
    };
    let mut entries = Vec::new();
    for line in raw.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let Some(entry) = MountEntry::parse(line) else {
            return DetachedCheck::Inconclusive(
                "malformed line in /proc/self/mountinfo; failing closed".into(),
            );
        };
        entries.push(entry);
    }
    let Some(src_mnt) = entries.iter().copied().find(|m| m.id == src_mnt_id) else {
        return DetachedCheck::Inconclusive(format!(
            "mount id {src_mnt_id} of volume {} not found in /proc/self/mountinfo",
            p.volume_id
        ));
    };
    let (Some(src_mp), Some(src_root)) = (
        unescape_path(src_mnt.mountpoint),
        unescape_path(src_mnt.root),
    ) else {
        return DetachedCheck::Inconclusive(
            "cannot decode volume source entry in /proc/self/mountinfo".into(),
        );
    };
    let Ok(rel_under_mp) = src_real.strip_prefix(&src_mp) else {
        return DetachedCheck::Inconclusive(format!(
            "volume source {} does not lie beneath its mountpoint {}",
            src_real.display(),
            src_mp.display()
        ));
    };
    let expected_bind_root = join_mount_root(&src_root, rel_under_mp);

    let mut accounted_peers: BTreeSet<PathBuf> = BTreeSet::new();
    let mut live_mounts: Vec<PathBuf> = Vec::new();

    for m in &entries {
        let Some(mp) = unescape_path(m.mountpoint) else {
            return DetachedCheck::Inconclusive(
                "malformed mountpoint escape in /proc/self/mountinfo".into(),
            );
        };
        if path_is_or_under(&mp, &p.target) {
            live_mounts.push(mp);
            continue;
        }
        if m.id == src_mnt_id || m.dev != src_mnt.dev {
            continue;
        }
        let Some(m_root) = unescape_path(m.root) else {
            return DetachedCheck::Inconclusive(
                "malformed mount root escape in /proc/self/mountinfo".into(),
            );
        };
        if !path_is_or_under(&m_root, &expected_bind_root) {
            continue;
        }
        let accounted = m_root == expected_bind_root
            && !accounted_peers.contains(&mp)
            && peers.iter().any(|q| {
                q.volume_id == p.volume_id
                    && !q.symlink
                    && q.target != p.target
                    && q.target == mp
                    && peer_is_provably_intact(inner, q, expected_identity)
            });
        if accounted {
            accounted_peers.insert(mp);
        } else {
            live_mounts.push(mp);
        }
    }

    if live_mounts.is_empty() {
        DetachedCheck::Detached
    } else {
        live_mounts.sort();
        live_mounts.dedup();
        DetachedCheck::StillMounted(live_mounts)
    }
}

/// Strictly verifies (without any missing-parent fallback) that peer
/// publication `q` is still intact at its original root and original parent
/// directory and currently holds a bind mount of `expected_identity` (and
/// matching btrfs subvolume UUID).
fn peer_is_provably_intact(
    inner: &Inner,
    q: &PublicationRecord,
    expected_identity: InodeId,
) -> bool {
    let Some(raw) = q.target.to_str() else {
        return false;
    };
    let Ok(t) = inner.recorded_target_of("peer publication target", raw, q) else {
        return false;
    };
    let owned = Owned {
        identity: expected_identity,
        symlink_source: None,
        subvol_uuid: q.subvol_uuid.as_deref(),
    };
    is_owned_mount(&t, owned, &|fd| inner.storage.subvolume_root_uuid(fd)).unwrap_or(false)
}

/// Formats `mounts` as a comma-separated list for operator diagnostics.
#[must_use]
pub(crate) fn format_mount_list(mounts: &[PathBuf]) -> String {
    mounts
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Re-verifies a missing/replaced-parent bind publication under the operation
/// lock: drops the stale record only when `/proc/self/mountinfo` proves zero
/// unaccounted mounts of the volume remain attached anywhere.
pub(crate) fn unpublish_unproven_parent(
    inner: &Inner,
    what: &str,
    volume_id: &str,
    u: &UnprovenParent,
    kind: PublicationKind,
) -> Result<(), Status> {
    let want = Want { volume_id, kind };
    inner.check_request_conflicts(what, &u.canonical, &u.requested, &u.rel, want, false)?;
    let requested_str = u.requested.to_string_lossy();
    let recorded = inner.recorded_at(
        &[u.record_key.as_path(), u.canonical.as_path()],
        &u.requested,
        want,
    );
    let p = match recorded {
        Some(p) if p.volume_id == volume_id && p.kind == kind => p,
        Some(_) => return Ok(()),
        None => {
            if !inner.tables().volumes.contains_key(volume_id) {
                return Err(error::not_found(format!(
                    "volume {volume_id} does not exist"
                )));
            }
            return Ok(());
        }
    };
    verify_same_target(what, &requested_str, &p, &u.canonical)?;
    if !can_verify_detached_parent(&p, Some(want)) {
        return Err(parent_inconclusive(
            what,
            &requested_str,
            &u.reason,
            &p,
            "record is not a complete bind-mount publication",
        ));
    }
    let root = ConfinedRoot::open(&u.configured_root, false)?;
    let root_identity = live_root_identity(&root);
    verify_target_root(what, &requested_str, &p, root_identity.as_ref())?;
    let root_identity = root_identity?;
    let Some(rel_str) = u.rel.to_str() else {
        return Err(error::invalid(format!(
            "{what} {requested_str:?} is not UTF-8"
        )));
    };
    let reason = match open_target_parent(&root, rel_str) {
        Ok((parent, name)) => {
            let parent_identity = TargetRootIdentity::of_fd(parent.as_fd());
            let Err(parent_err) =
                verify_target_parent(what, &requested_str, &p, parent_identity.as_ref())
            else {
                // The original parent was moved back before we took the lock:
                // finish through the normal proven-parent teardown path.
                let parent_identity = parent_identity?;
                let path = real_path(parent.as_fd())?.join(name);
                inner.check_not_foreign_root(what, &requested_str, &path, root.path())?;
                verify_same_target(what, &requested_str, &p, &path)?;
                let t = Target {
                    parent,
                    name: name.to_owned(),
                    path,
                    root_identity,
                    parent_identity,
                    requested: u.requested.clone(),
                    requested_rel: u.rel.clone(),
                    record_key: Some(p.target),
                };
                return inner.unpublish_recorded(volume_id, &t, kind);
            };
            let (Some(rec_parent), Ok(live_parent)) = (&p.target_parent_identity, &parent_identity)
            else {
                return Err(parent_err);
            };
            if !rec_parent.is_replaced_dir(live_parent) {
                return Err(parent_err);
            }
            let path = real_path(parent.as_fd())?.join(name);
            inner.check_not_foreign_root(what, &requested_str, &path, root.path())?;
            verify_same_target(what, &requested_str, &p, &path)?;
            let why_parent = rec_parent
                .proves(live_parent)
                .err()
                .unwrap_or_else(|| "parent directory changed".to_owned());
            let live_reason = UnprovenParentReason::DifferentParent(why_parent);
            match inspect_child(parent.as_fd(), name, &path)? {
                AtTarget::Missing | AtTarget::EmptyDir => live_reason,
                AtTarget::Mount { .. } | AtTarget::Symlink { .. } | AtTarget::Occupied => {
                    return Err(parent_inconclusive(
                        what,
                        &requested_str,
                        &live_reason,
                        &p,
                        "the replacement parent directory holds a mount, symlink, or non-empty target entry",
                    ));
                }
            }
        }
        Err(e) if e.is_escape() => return Err(covered_ancestor(what, &requested_str, &e)),
        Err(e) if e.errno() == Some(rk_mount::Errno::NOENT) => {
            UnprovenParentReason::MissingParent(e.to_string())
        }
        Err(e) => {
            return Err(error::mount(
                &format!(
                    "open the parent of {rel_str} beneath {} without crossing a mount point",
                    root.path().display()
                ),
                &e,
            ));
        }
    };
    let peers: Vec<PublicationRecord> = inner
        .tables()
        .publications
        .values()
        .filter(|q| q.volume_id == p.volume_id && q.target != p.target)
        .cloned()
        .collect();
    match check_detached(inner, &p, p.identity, &peers) {
        DetachedCheck::Detached => inner.remove_publication(&p.target),
        DetachedCheck::StillMounted(mounts) => {
            Err(parent_still_mounted(what, &requested_str, &reason, &mounts))
        }
        DetachedCheck::Inconclusive(why) => {
            Err(parent_inconclusive(what, &requested_str, &reason, &p, &why))
        }
    }
}

/// Recovery-time counterpart of [`unpublish_unproven_parent`]: returns `Ok(())`
/// iff `/proc/self/mountinfo` proves `p` is detached (zero unaccounted mounts
/// of `p`'s volume, and if the parent was recreated, its target slot is missing
/// or an empty unmounted directory).
pub(crate) fn verify_unproven_parent_detached_for_recovery(
    inner: &Inner,
    what: &str,
    raw: &str,
    u: &UnprovenParent,
    p: &PublicationRecord,
    expected: InodeId,
    persisted: &[PublicationRecord],
) -> Result<(), Status> {
    let root = ConfinedRoot::open(&u.configured_root, false)?;
    let root_identity = live_root_identity(&root);
    verify_target_root(what, raw, p, root_identity.as_ref())?;
    let Some(rel_str) = u.rel.to_str() else {
        return Err(error::invalid(format!("{what} {raw:?} is not UTF-8")));
    };
    let reason = match open_target_parent(&root, rel_str) {
        Ok((parent, name)) => {
            let parent_identity = TargetRootIdentity::of_fd(parent.as_fd());
            let (Some(rec_parent), Ok(live_parent)) = (&p.target_parent_identity, &parent_identity)
            else {
                verify_target_parent(what, raw, p, parent_identity.as_ref())?;
                return Err(parent_inconclusive(
                    what,
                    raw,
                    &u.reason,
                    p,
                    "target parent directory reappeared during recovery",
                ));
            };
            if !rec_parent.is_replaced_dir(live_parent) {
                verify_target_parent(what, raw, p, parent_identity.as_ref())?;
                return Err(parent_inconclusive(
                    what,
                    raw,
                    &u.reason,
                    p,
                    "target parent directory reappeared during recovery",
                ));
            }
            let path = real_path(parent.as_fd())?.join(name);
            inner.check_not_foreign_root(what, raw, &path, root.path())?;
            verify_same_target(what, raw, p, &path)?;
            let why_parent = rec_parent
                .proves(live_parent)
                .err()
                .unwrap_or_else(|| "parent directory changed".to_owned());
            let live_reason = UnprovenParentReason::DifferentParent(why_parent);
            match inspect_child(parent.as_fd(), name, &path)? {
                AtTarget::Missing | AtTarget::EmptyDir => live_reason,
                AtTarget::Mount { .. } | AtTarget::Symlink { .. } | AtTarget::Occupied => {
                    return Err(parent_inconclusive(
                        what,
                        raw,
                        &live_reason,
                        p,
                        "the replacement parent directory holds a mount, symlink, or non-empty target entry",
                    ));
                }
            }
        }
        Err(e) if e.is_escape() => return Err(covered_ancestor(what, raw, &e)),
        Err(e) if e.errno() == Some(rk_mount::Errno::NOENT) => {
            UnprovenParentReason::MissingParent(e.to_string())
        }
        Err(e) => {
            return Err(error::mount(
                &format!(
                    "open the parent of {rel_str} beneath {} without crossing a mount point",
                    root.path().display()
                ),
                &e,
            ));
        }
    };
    let peers: Vec<PublicationRecord> = persisted
        .iter()
        .filter(|q| q.volume_id == p.volume_id && q.target != p.target)
        .cloned()
        .collect();
    match check_detached(inner, p, expected, &peers) {
        DetachedCheck::Detached => Ok(()),
        DetachedCheck::StillMounted(mounts) => {
            Err(parent_still_mounted(what, raw, &reason, &mounts))
        }
        DetachedCheck::Inconclusive(why) => Err(parent_inconclusive(what, raw, &reason, p, &why)),
    }
}

#[cold]
#[inline(never)]
fn parent_still_mounted(
    what: &str,
    raw: &str,
    reason: &UnprovenParentReason,
    mounts: &[PathBuf],
) -> Status {
    let prefix = match reason {
        UnprovenParentReason::MissingParent(e) => {
            format!("{what} {raw:?}: the target's parent directory is missing ({e})")
        }
        UnprovenParentReason::DifferentParent(why) => {
            format!(
                "{what} {raw:?}: the target's parent directory is not provably the one this \
                 publication was made in ({why})"
            )
        }
    };
    error::status(
        Code::FailedPrecondition,
        format!(
            "{prefix}; live mount(s) of this volume are still attached at {}; the publication \
             record is kept (DeleteVolume stays blocked). Hint: drain any pod still using this \
             volume, unmount the live mount(s) (or move the original parent directory back), and \
             retry teardown",
            format_mount_list(mounts)
        ),
    )
}

#[cold]
#[inline(never)]
fn parent_inconclusive(
    what: &str,
    raw: &str,
    reason: &UnprovenParentReason,
    p: &PublicationRecord,
    why: &str,
) -> Status {
    let prefix = match reason {
        UnprovenParentReason::MissingParent(e) => {
            format!("{what} {raw:?}: the target's parent directory is missing ({e})")
        }
        UnprovenParentReason::DifferentParent(parent_why) => {
            format!(
                "{what} {raw:?}: the target's parent directory is not provably the one this \
                 publication was made in ({parent_why})"
            )
        }
    };
    error::status(
        Code::FailedPrecondition,
        format!(
            "{prefix}; could not prove the publication detached via /proc/self/mountinfo ({why}), \
             so the publication record is kept (DeleteVolume stays blocked) until the original \
             parent is back, or while the server is stopped and all consumers are confirmed \
             stopped across all mount namespaces run: `rustkube-server-single \
             csi-clear-stale-publication --data-dir <DATA_DIR> --volume {} --target {} \
             --confirm-consumers-stopped`",
            p.volume_id,
            p.target.display()
        ),
    )
}

/// Builds a synthetic `/proc/self/mountinfo` table derived from the real host
/// table plus extra bind-mount rows for `src` mounted at each path in
/// `extra_targets` (for unprivileged unit tests).
#[cfg(test)]
pub(crate) fn synthesize_mountinfo_with_binds(src: &Path, extra_targets: &[&Path]) -> Vec<u8> {
    use rk_mount::rustix::fs::{self as rfs, Mode, OFlags};

    let fd = rfs::open(
        src,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .expect("open source dir");
    let src_real = real_path(fd.as_fd()).expect("real_path");
    let src_mnt_id = legacy_mount_id_of(fd.as_fd()).expect("legacy mount id");
    let mut raw = std::fs::read("/proc/self/mountinfo").expect("read host mountinfo");
    if !raw.ends_with(b"\n") {
        raw.push(b'\n');
    }
    let src_entry = raw
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .filter_map(MountEntry::parse)
        .find(|m| m.id == src_mnt_id)
        .expect("source mount in host mountinfo");
    let dev = src_entry.dev.to_vec();
    let src_mp = unescape_path(src_entry.mountpoint).expect("unescape mp");
    let src_root = unescape_path(src_entry.root).expect("unescape root");
    let rel = src_real
        .strip_prefix(&src_mp)
        .expect("src beneath mountpoint");
    let bind_root = escape_path(&join_mount_root(&src_root, rel));
    let base_id = raw
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .filter_map(MountEntry::parse)
        .map(|m| m.id)
        .max()
        .unwrap_or(1000)
        + 100;
    for (next_id, tgt) in (base_id..).zip(extra_targets.iter()) {
        let mp = escape_path(tgt);
        raw.extend_from_slice(format!("{next_id} {src_mnt_id} ").as_bytes());
        raw.extend_from_slice(&dev);
        raw.push(b' ');
        raw.extend_from_slice(&bind_root);
        raw.push(b' ');
        raw.extend_from_slice(&mp);
        raw.extend_from_slice(b" rw,relatime - tmpfs tmpfs rw\n");
    }
    raw
}

/// Scripted `/proc/self/mountinfo` reads for unit tests (per thread).
#[cfg(test)]
pub(crate) mod fault {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    thread_local! {
        static MOUNTINFO: RefCell<VecDeque<Result<Vec<u8>, String>>> =
            const { RefCell::new(VecDeque::new()) };
    }

    /// Scripts the next `/proc/self/mountinfo` reads on this thread.
    pub(crate) fn script_mountinfo(tables: Vec<Result<Vec<u8>, String>>) {
        MOUNTINFO.with(|q| q.borrow_mut().extend(tables));
    }

    /// Scripted `/proc/self/mountinfo` reads not consumed yet.
    pub(crate) fn pending_mountinfo() -> usize {
        MOUNTINFO.with(|q| q.borrow().len())
    }

    pub(super) fn next_mountinfo() -> Option<Result<Vec<u8>, String>> {
        MOUNTINFO.with(|q| q.borrow_mut().pop_front())
    }
}

/// Helper for tests that inspect raw bytes without UTF-8 assumptions.
#[cfg(test)]
fn os_bytes(p: &Path) -> &[u8] {
    OsStr::as_bytes(p.as_os_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mountinfo_lines_strictly() {
        let btrfs = b"7050 4493 0:30 /@home /home rw,relatime shared:195 - btrfs /dev/mapper/root rw,subvol=/@home";
        let m = MountEntry::parse(btrfs).unwrap();
        assert_eq!(m.id, 7050);
        assert_eq!(m.parent, 4493);
        assert_eq!(m.dev, b"0:30");
        assert_eq!(m.root, b"/@home");
        assert_eq!(m.mountpoint, b"/home");

        let no_opt = b"10 1 259:2 / / rw - ext4 /dev/nvme0n1p2 rw";
        let m2 = MountEntry::parse(no_opt).unwrap();
        assert_eq!(
            (m2.id, m2.parent, m2.dev, m2.root, m2.mountpoint),
            (10, 1, &b"259:2"[..], &b"/"[..], &b"/"[..])
        );

        // Non-UTF-8 mountpoint bytes stay parseable.
        let non_utf8 = b"11 1 0:58 / /tmp/caf\xe9 rw - tmpfs tmpfs rw";
        let m3 = MountEntry::parse(non_utf8).unwrap();
        assert_eq!(
            os_bytes(&unescape_path(m3.mountpoint).unwrap()),
            b"/tmp/caf\xe9"
        );

        // Malformed lines are rejected (fail closed).
        for bad in [
            &b""[..],
            b"10 1 259:2 / / rw",
            b"10 1 notdev / / rw - ext4 /dev/sda rw",
            b"10 1 259:2 / relative rw - ext4 /dev/sda rw",
            b"10 1 259:2 / / rw - ",
            b"abc 1 259:2 / / rw - ext4 /dev/sda rw",
        ] {
            assert!(
                MountEntry::parse(bad).is_none(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn unescape_and_escape_roundtrip_and_reject_bad_escapes() {
        let decoded = unescape_path(b"/var/tmp/a\\040b\\011c\\012d\\134e").unwrap();
        assert_eq!(os_bytes(&decoded), b"/var/tmp/a b\tc\nd\\e");
        assert_eq!(escape_path(&decoded), b"/var/tmp/a\\040b\\011c\\012d\\134e");

        for bad in [
            &b"/bad\\"[..],
            b"/bad\\04",
            b"/bad\\089",
            b"/bad\\400",
            b"/bad\\x20",
        ] {
            assert!(
                unescape_path(bad).is_none(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn join_mount_root_and_component_prefix_checks() {
        assert_eq!(
            join_mount_root(Path::new("/"), Path::new("var/lib/v1")),
            Path::new("/var/lib/v1")
        );
        assert_eq!(
            join_mount_root(Path::new("/@"), Path::new("var/lib/v1")),
            Path::new("/@/var/lib/v1")
        );
        assert_eq!(
            join_mount_root(Path::new("/@sub"), Path::new("")),
            Path::new("/@sub")
        );

        assert!(path_is_or_under(Path::new("/a/b"), Path::new("/a/b")));
        assert!(path_is_or_under(Path::new("/a/b/c"), Path::new("/a/b")));
        assert!(!path_is_or_under(Path::new("/a/bc"), Path::new("/a/b")));
        assert!(!path_is_or_under(Path::new("/a"), Path::new("/a/b")));
    }

    use std::sync::Arc;

    use rk_csi_node::csi::{
        AccessModeKind, CapacityRange, NodePublishVolumeRequest, NodeUnpublishVolumeRequest,
        NodeUnstageVolumeRequest, VolumeCapability,
    };

    use crate::driver::{LocalDriver, LocalDriverConfig};
    use crate::proto::{CreateVolumeRequest, DeleteVolumeRequest};
    use crate::publish::PublishMode;
    use crate::publish::fault::{
        pending_mount_identities, pending_mount_root_checks, script_mount_identities,
        script_mount_root_checks,
    };
    use crate::state::VolumeRecord;
    use crate::storage::BackendSelection;
    use crate::testing::FakeBtrfs;

    fn root_of(base: &Path) -> TargetRootIdentity {
        TargetRootIdentity::of_fd(ConfinedRoot::open(base, false).unwrap().fd()).unwrap()
    }

    fn parent_of(target: &Path) -> TargetRootIdentity {
        TargetRootIdentity::of_fd(
            ConfinedRoot::open(target.parent().unwrap(), false)
                .unwrap()
                .fd(),
        )
        .unwrap()
    }

    fn config(tmp: &Path, stage_unstage: bool) -> LocalDriverConfig {
        let lp = tmp.join("local-path");
        std::fs::create_dir_all(&lp).unwrap();
        let mut c = LocalDriverConfig::new("node-a", tmp.join("storage"));
        c.backend = BackendSelection::Portable;
        c.publish_mode = PublishMode::BindMount;
        c.stage_unstage = stage_unstage;
        c.local_path_roots = vec![lp];
        c.allowed_target_roots = vec![tmp.to_path_buf()];
        c.adopt_local_path_on_start = false;
        c
    }

    fn open_driver(tmp: &Path, stage_unstage: bool) -> LocalDriver {
        LocalDriver::open_with_runner(config(tmp, stage_unstage), Arc::new(FakeBtrfs::new()))
            .unwrap()
    }

    fn create(d: &LocalDriver, id: &str) {
        d.create_volume(&CreateVolumeRequest {
            name: id.to_owned(),
            capacity_range: Some(CapacityRange {
                required_bytes: 1 << 20,
                limit_bytes: 0,
            }),
            volume_capabilities: vec![VolumeCapability::mount(
                "",
                Vec::new(),
                AccessModeKind::SingleNodeWriter,
            )],
            ..CreateVolumeRequest::default()
        })
        .unwrap();
    }

    fn publish_req(id: &str, target: &Path) -> NodePublishVolumeRequest {
        NodePublishVolumeRequest {
            volume_id: id.into(),
            target_path: target.to_string_lossy().into_owned(),
            volume_capability: Some(VolumeCapability::mount(
                "",
                Vec::new(),
                AccessModeKind::SingleNodeWriter,
            )),
            ..NodePublishVolumeRequest::default()
        }
    }

    fn unpublish(d: &LocalDriver, id: &str, target: &Path) -> Result<(), Status> {
        d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
            volume_id: id.to_owned(),
            target_path: target.to_string_lossy().into_owned(),
        })
        .map(drop)
    }

    fn delete(d: &LocalDriver, id: &str) -> Result<(), Status> {
        d.delete_volume(&DeleteVolumeRequest {
            volume_id: id.to_owned(),
            ..DeleteVolumeRequest::default()
        })
        .map(drop)
    }

    fn assert_record_kept(d: &LocalDriver, id: &str, p: &PublicationRecord) {
        assert_eq!(d.publication_records(), vec![p.clone()]);
        assert_eq!(
            d.inner.store.load_publications().unwrap(),
            vec![p.clone()],
            "the durable record survives"
        );
        let e = delete(d, id).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(d.volume(id).is_some_and(|v| v.path.is_dir()));
    }

    fn complete_bind_record(
        volume_id: &str,
        target: &Path,
        kind: PublicationKind,
        rec: &VolumeRecord,
        base: &Path,
    ) -> PublicationRecord {
        PublicationRecord {
            volume_id: volume_id.into(),
            target: target.to_path_buf(),
            kind,
            readonly: false,
            symlink: false,
            source: rec.path.clone(),
            identity: rec.identity,
            subvol_uuid: rec.subvol_uuid.clone(),
            target_root_identity: Some(root_of(base)),
            target_parent_identity: Some(parent_of(target)),
            requested_target_paths: BTreeSet::from([target.to_path_buf()]),
            requested_target_paths_complete: true,
        }
    }

    /// Homelab Finding #3 (fail-closed guard): a complete bind-mount
    /// publication whose parent directory is renamed away while the bind mount
    /// is STILL active in `/proc/self/mountinfo` MUST fail `FAILED_PRECONDITION`
    /// on `NodeUnpublishVolume` and `NodePublishVolume`, keep the record on
    /// recovery, and block `DeleteVolume` — both when the parent is missing
    /// and when a fresh directory is recreated at its path. The diagnostic
    /// names the live mount path and the safe operator recovery step.
    #[test]
    fn missing_or_recreated_parent_with_live_mount_in_mountinfo_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let d = open_driver(&base, false);
        create(&d, "v");
        let parent = base.join("pods/p1");
        let target = parent.join("mount");
        std::fs::create_dir_all(&target).unwrap();
        let rec = d.volume("v").unwrap();
        let publication = complete_bind_record("v", &target, PublicationKind::Publish, &rec, &base);
        d.inner.add_publication(publication.clone()).unwrap();

        let moved = base.join("pods/p1-moved");
        let live_moved = moved.join("mount");
        std::fs::rename(&parent, &moved).unwrap();
        let table_with_live = synthesize_mountinfo_with_binds(&rec.path, &[live_moved.as_path()]);

        let mut d = d;
        for (recreated, why) in [
            (false, "parent directory is missing"),
            (true, "parent directory is not provably the one"),
        ] {
            if recreated {
                std::fs::create_dir(&parent).unwrap();
            }
            fault::script_mountinfo(vec![Ok(table_with_live.clone())]);
            let e = unpublish(&d, "v", &target).unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert_eq!(fault::pending_mountinfo(), 0);
            assert!(e.message().contains(why), "{e}");
            assert!(
                e.message().contains(&*live_moved.to_string_lossy()),
                "error must name the live mount path: {e}"
            );
            assert!(
                e.message().contains("unmount the live mount(s)"),
                "error must include safe recovery hint: {e}"
            );
            assert_record_kept(&d, "v", &publication);

            // Publish retry never consults mountinfo and always fails closed.
            let e = d
                .node_publish_volume(&publish_req("v", &target))
                .unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(e.message().contains(why), "{e}");
            assert!(!target.exists());
            assert_record_kept(&d, "v", &publication);

            // Restart recovery keeps the record as inconclusive while mounted.
            drop(d);
            fault::script_mountinfo(vec![Ok(table_with_live.clone())]);
            d = open_driver(&base, false);
            assert_eq!(fault::pending_mountinfo(), 0);
            let r = d.recovery_report();
            assert!(r.stale_publications.is_empty(), "{r:?}");
            assert_eq!(r.inconclusive_publications.len(), 1, "{r:?}");
            assert!(r.inconclusive_publications[0].1.contains(why), "{r:?}");
            assert!(
                r.inconclusive_publications[0]
                    .1
                    .contains(&*live_moved.to_string_lossy()),
                "{r:?}"
            );
            assert_record_kept(&d, "v", &publication);
        }
    }

    /// Homelab Finding #3 (recovery path): when the operator unmounts a bind
    /// publication by hand and removes its parent directory (or recreates an
    /// empty parent directory with a fresh inode), and `/proc/self/mountinfo`
    /// proves zero matching mounts exist, `NodeUnpublishVolume` and start-up
    /// recovery cleanly remove the stale publication record and unblock
    /// `DeleteVolume`. If a recreated parent holds a non-empty/occupied target
    /// entry, teardown still fails closed.
    #[test]
    fn missing_or_recreated_parent_with_zero_mounts_clears_stale_publication() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let d = open_driver(&base, false);
        create(&d, "v");
        let rec = d.volume("v").unwrap();

        // Case 1: parent removed after operator unmounted target (ENOENT).
        let parent = base.join("pods/p1");
        let target = parent.join("mount");
        std::fs::create_dir_all(&target).unwrap();
        let pub1 = complete_bind_record("v", &target, PublicationKind::Publish, &rec, &base);
        d.inner.add_publication(pub1).unwrap();
        std::fs::remove_dir_all(&parent).unwrap();
        unpublish(&d, "v", &target).unwrap();
        assert!(d.publication_records().is_empty());
        assert!(d.inner.store.load_publications().unwrap().is_empty());

        // Case 2: parent deleted and recreated empty (different inode, target
        // missing, then target as an empty directory).
        for create_empty_target in [false, true] {
            let p2 = base.join(if create_empty_target {
                "pods/p2-empty"
            } else {
                "pods/p2-missing"
            });
            let t2 = p2.join("mount");
            std::fs::create_dir_all(&t2).unwrap();
            let pub2 = complete_bind_record("v", &t2, PublicationKind::Publish, &rec, &base);
            d.inner.add_publication(pub2).unwrap();
            std::fs::remove_dir_all(&p2).unwrap();
            if create_empty_target {
                std::fs::create_dir_all(&t2).unwrap();
            } else {
                std::fs::create_dir_all(&p2).unwrap();
            }
            unpublish(&d, "v", &t2).unwrap();
            assert!(d.publication_records().is_empty());
            assert!(p2.is_dir(), "recreated parent is left untouched");
        }

        // Case 3: parent deleted and recreated with an occupied target dir ->
        // MUST fail closed and keep the record.
        let p3 = base.join("pods/p3");
        let t3 = p3.join("mount");
        std::fs::create_dir_all(&t3).unwrap();
        let pub3 = complete_bind_record("v", &t3, PublicationKind::Publish, &rec, &base);
        d.inner.add_publication(pub3.clone()).unwrap();
        std::fs::remove_dir_all(&p3).unwrap();
        std::fs::create_dir_all(&t3).unwrap();
        std::fs::write(t3.join("keep"), b"data").unwrap();
        let e = unpublish(&d, "v", &t3).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert_record_kept(&d, "v", &pub3);
        // Removing the foreign data lets teardown clear the stale record.
        std::fs::remove_file(t3.join("keep")).unwrap();
        unpublish(&d, "v", &t3).unwrap();
        assert!(d.publication_records().is_empty());

        // Case 4: start-up recovery drops a missing-parent bind publication
        // when mountinfo proves zero mounts remain.
        let p4 = base.join("pods/p4");
        let t4 = p4.join("mount");
        std::fs::create_dir_all(&t4).unwrap();
        let pub4 = complete_bind_record("v", &t4, PublicationKind::Publish, &rec, &base);
        d.inner.add_publication(pub4).unwrap();
        std::fs::remove_dir_all(&p4).unwrap();
        drop(d);
        let d = open_driver(&base, false);
        assert_eq!(d.recovery_report().stale_publications, vec![t4]);
        assert!(d.publication_records().is_empty());
        delete(&d, "v").unwrap();
    }

    /// Homelab Finding #3 (staged volume): while `globalmount` (`Stage`) is
    /// still live and intact, `NodeUnpublishVolume` for a removed-parent pod
    /// publication accounts for the intact `globalmount` peer mount and
    /// succeeds — while STILL failing closed if an unaccounted mount (such as
    /// the renamed pod parent) also exists in `/proc/self/mountinfo`.
    #[test]
    fn missing_parent_accounts_for_intact_stage_peer_and_rejects_extra_mount() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let d = open_driver(&base, true);
        create(&d, "v");
        let rec = d.volume("v").unwrap();
        let stage_parent = base.join("plugins/pv1");
        let stage_target = stage_parent.join("globalmount");
        let pod_parent = base.join("pods/p1");
        let pod_target = pod_parent.join("mount");
        std::fs::create_dir_all(&stage_target).unwrap();
        std::fs::create_dir_all(&pod_target).unwrap();

        let stage_rec =
            complete_bind_record("v", &stage_target, PublicationKind::Stage, &rec, &base);
        let pod_rec = complete_bind_record("v", &pod_target, PublicationKind::Publish, &rec, &base);
        d.inner.add_publication(stage_rec.clone()).unwrap();
        d.inner.add_publication(pod_rec).unwrap();

        let moved = base.join("pods/p1-moved/mount");
        std::fs::remove_dir_all(&pod_parent).unwrap();

        // Subtest 1: mountinfo has BOTH intact globalmount AND moved pod mount.
        let both =
            synthesize_mountinfo_with_binds(&rec.path, &[stage_target.as_path(), moved.as_path()]);
        fault::script_mountinfo(vec![Ok(both)]);
        // Peer check on globalmount sees our volume mount.
        script_mount_root_checks(&[Ok(true)]);
        script_mount_identities(&[rec.identity]);
        let e = unpublish(&d, "v", &pod_target).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(e.message().contains(&*moved.to_string_lossy()), "{e}");
        assert_eq!(
            (
                fault::pending_mountinfo(),
                pending_mount_root_checks(),
                pending_mount_identities()
            ),
            (0, 0, 0)
        );
        assert_eq!(d.publication_records().len(), 2);

        // Subtest 2: operator unmounted pod target -> mountinfo has ONLY intact
        // globalmount. NodeUnpublishVolume cleanly clears the stale pod record
        // while keeping globalmount.
        let stage_only = synthesize_mountinfo_with_binds(&rec.path, &[stage_target.as_path()]);
        fault::script_mountinfo(vec![Ok(stage_only)]);
        script_mount_root_checks(&[Ok(true)]);
        script_mount_identities(&[rec.identity]);
        unpublish(&d, "v", &pod_target).unwrap();
        assert_eq!(
            (
                fault::pending_mountinfo(),
                pending_mount_root_checks(),
                pending_mount_identities()
            ),
            (0, 0, 0)
        );
        assert_eq!(d.publication_records(), vec![stage_rec]);

        // Subtest 3: operator also unmounts globalmount and removes its parent;
        // NodeUnstageVolume cleanly clears the stale stage record.
        std::fs::remove_dir_all(&stage_parent).unwrap();
        d.node_unstage_volume(&NodeUnstageVolumeRequest {
            volume_id: "v".into(),
            staging_target_path: stage_target.to_string_lossy().into_owned(),
        })
        .unwrap();
        assert!(d.publication_records().is_empty());
        delete(&d, "v").unwrap();
    }

    /// Homelab Finding #3 (fail-closed edges): symlink publications (not
    /// tracked in `mountinfo`), unreadable `/proc/self/mountinfo`, and
    /// malformed `/proc/self/mountinfo` lines all fail closed with
    /// `FAILED_PRECONDITION` and keep the publication record.
    #[test]
    fn missing_parent_fails_closed_for_symlink_and_bad_mountinfo() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let d = open_driver(&base, false);
        create(&d, "v");
        let rec = d.volume("v").unwrap();

        // Symlink publication with missing parent: never cleared via mountinfo.
        let sym_parent = base.join("pods/sym");
        let sym_target = sym_parent.join("mount");
        std::fs::create_dir_all(&sym_parent).unwrap();
        let mut sym_rec =
            complete_bind_record("v", &sym_target, PublicationKind::Publish, &rec, &base);
        sym_rec.symlink = true;
        d.inner.add_publication(sym_rec.clone()).unwrap();
        std::fs::remove_dir_all(&sym_parent).unwrap();
        let e = unpublish(&d, "v", &sym_target).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("parent directory is missing"), "{e}");
        assert_record_kept(&d, "v", &sym_rec);
        d.inner.remove_publication(&sym_target).unwrap();

        // Bind publication with unreadable or malformed /proc/self/mountinfo.
        let bind_parent = base.join("pods/bind");
        let bind_target = bind_parent.join("mount");
        std::fs::create_dir_all(&bind_target).unwrap();
        let bind_rec =
            complete_bind_record("v", &bind_target, PublicationKind::Publish, &rec, &base);
        d.inner.add_publication(bind_rec.clone()).unwrap();
        std::fs::remove_dir_all(&bind_parent).unwrap();
        for bad in [
            Err("permission denied".to_owned()),
            Ok(b"not a valid mountinfo row\n".to_vec()),
        ] {
            fault::script_mountinfo(vec![bad]);
            let e = unpublish(&d, "v", &bind_target).unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert_eq!(fault::pending_mountinfo(), 0);
            assert!(
                e.message().contains("csi-clear-stale-publication"),
                "inconclusive error should surface offline recovery command: {e}"
            );
            assert_record_kept(&d, "v", &bind_rec);
        }
    }
}
