//! Blocking filesystem steps of volume operations (always run on the
//! blocking pool). Directory creation and removal go through `rk-mount`'s
//! fd-only primitives anchored at the kubelet root fd; nothing is removed
//! while the mount table still shows a mount at or beneath it.

use std::borrow::Cow;
use std::fs::File;
use std::os::fd::AsFd;
use std::path::Path;

use rk_mount::rustix::fs::{Mode, OFlags};
use rk_mount::{Errno, FsGroupOptions, TmpfsMount, TmpfsOptions};
use rk_projected::{AtomicWriter, EmptyDirMedium};

use crate::error::{Error, ErrorKind, Result};
use crate::journal::{DurableDirs, JournalState, VolData};
use crate::mountinfo::MountTable;
use crate::paths::KubeletPaths;
use crate::types::{PodUid, VolumePlugin, VolumeSpec};

const DIR_MODE: u32 = 0o750;

fn is_noent(e: &rk_mount::Error) -> bool {
    e.errno() == Some(Errno::NOENT)
}

/// `mkdir -p root/rel` (refusing symlinked components).
pub(crate) fn ensure_dir(root: &File, rel: &str) -> Result<()> {
    rk_mount::ensure_dir_beneath(root, rel, Mode::from_raw_mode(DIR_MODE))?;
    Ok(())
}

fn refuse_if_mounted(mounts: &MountTable, dir: &Path) -> Result<()> {
    let under = mounts.mounts_under(dir);
    if let Some(first) = under.first() {
        return Err(Error::new(
            ErrorKind::StillMounted,
            format!(
                "refusing to remove {}: {} is still a mount point",
                dir.display(),
                first.display()
            ),
        ));
    }
    Ok(())
}

/// Removes `root/<rel_parent>/<name>` (fd-only, never crossing mounts) and
/// then `rel_parent` itself if it became empty.
fn remove_child(root: &File, paths: &KubeletPaths, rel_parent: &str, name: &str) -> Result<()> {
    match rk_mount::resolve_internal_in_root(root, rel_parent) {
        Ok(parent) => match rk_mount::remove_tree_at(parent.fd(), name) {
            Ok(()) => {}
            Err(e) if is_noent(&e) => {}
            Err(e) => return Err(e.into()),
        },
        Err(e) if is_noent(&e) => return Ok(()),
        Err(e) => return Err(e.into()),
    }
    // Best effort: a sibling may still live in the parent.
    let _not_empty = std::fs::remove_dir(paths.root().join(rel_parent));
    Ok(())
}

/// Removes `root/<rel_parent>/<name>` unless something beneath it is mounted.
pub(crate) fn cleanup_dir(
    root: &File,
    paths: &KubeletPaths,
    mounts: &MountTable,
    rel_parent: &str,
    name: &str,
) -> Result<()> {
    refuse_if_mounted(mounts, &paths.root().join(rel_parent).join(name))?;
    remove_child(root, paths, rel_parent, name)
}

// ------------------------------------------------------------------ CSI

/// Proof that this attempt created the intent at an empty location.
/// An existing record can describe an ambiguous earlier driver call, even
/// when it is still pending and its fields match the requested publication.
pub(crate) struct NewIntent {
    record: Box<VolData>,
    file: File,
}

impl NewIntent {
    fn new(mut journal: VolData, file: File) -> Self {
        journal.format = crate::journal::RECORD_FORMAT;
        Self {
            record: Box::new(journal),
            file,
        }
    }

    /// Called on the blocking pool with the volume actor still exclusive.
    /// Keep replaced journals and unexpected layouts for reconciliation.
    pub(crate) fn discard(self, dir: &Path, leaf: &str) -> Result<bool> {
        use crate::paths::VOL_DATA_FILE;
        use std::os::unix::fs::MetadataExt;
        // A temporary journal may belong to another writer. Do not
        // remove either file, even if the live journal is unchanged.
        if is_symlink(dir) || !has_only_manager_layout(dir, &[leaf], &[VOL_DATA_FILE])? {
            return Ok(false);
        }
        let Some(current) = VolData::load(dir)? else {
            return Ok(true);
        };
        if current != *self.record
            || current.state != JournalState::Pending
            || current.completed_once()
            || current.mount_required()
        {
            return Ok(false);
        }
        let original = self.file.metadata()?;
        let path = dir.join(VOL_DATA_FILE);
        let now = std::fs::symlink_metadata(&path)?;
        if !now.is_file() || (now.dev(), now.ino()) != (original.dev(), original.ino()) {
            return Ok(false);
        }
        std::fs::remove_file(path)?;
        Ok(true)
    }
}

/// Creates the global dir + staging path and records the stage intent
/// *before* `NodeStageVolume` (stage state only: no owners, rc17 audit2 r8
/// S1). A `complete` record of the same volume is kept as it is (rewritten
/// only to record the actor's proven mount requirement, `journal`'s); any
/// other is replaced by the intent, keeping its sticky mount requirement.
/// A record naming another volume or PV, or a foreign one, is refused
/// (held, unchanged). Every path (fresh journal *or* a retry reusing an
/// existing one, rewritten or not) `fsync`s the global dir and its whole
/// ancestor chain through `dirs` before returning (zero cache, see
/// [`DurableDirs`]), so neither a failed `fsync` of an earlier attempt nor
/// a sibling created concurrently by another actor is ever skipped.
pub(crate) fn prepare_stage(
    root: &File,
    paths: &KubeletPaths,
    dirs: &DurableDirs,
    journal: &VolData,
    prior: Option<&VolData>,
    allow_uid_promote: bool,
    replaced: impl FnOnce(),
) -> Result<Option<NewIntent>> {
    let rel = paths.rel_csi_global_dir(&journal.driver_name, &journal.volume_handle);
    ensure_dir(
        root,
        &format!("{rel}/{}", crate::paths::CSI_GLOBAL_MOUNT_DIR),
    )?;
    let dir = paths.root().join(&rel);
    let previous = VolData::load(&dir)?;
    let first = previous.is_none();
    let update = match previous {
        Some(existing) => {
            check_record_identity(&dir, &existing, journal)?;
            if prior.is_some_and(|saved| saved != &existing) {
                return Err(Error::new(
                    ErrorKind::StillMounted,
                    "unstage intent was replaced",
                ));
            }
            if existing.state == JournalState::Complete {
                let promote_mount = journal.stage_mount_required && !existing.mount_required();
                let can_uid = crate::journal::can_promote_uid(&existing, journal);
                let promote_uid = allow_uid_promote && can_uid;
                let record_pending =
                    !allow_uid_promote && can_uid && existing.pending_pv_uid != journal.pv_uid;
                (promote_mount || promote_uid || record_pending).then(|| VolData {
                    stage_mount_required: existing.stage_mount_required || promote_mount,
                    pv_uid: if promote_uid {
                        journal.pv_uid.clone()
                    } else {
                        existing.pv_uid.clone()
                    },
                    pending_pv_uid: if promote_uid {
                        String::new()
                    } else if record_pending {
                        journal.pv_uid.clone()
                    } else {
                        existing.pending_pv_uid.clone()
                    },
                    ..existing
                })
            } else {
                let mut j = journal.clone();
                if existing.pv_name.is_empty() {
                    j.pv_name.clear();
                    j.pv_uid.clear();
                    j.pending_pv_uid.clear();
                } else if !allow_uid_promote && existing.pv_uid.is_empty() {
                    j.pv_uid.clear();
                    if !journal.pv_uid.is_empty() {
                        j.pending_pv_uid.clone_from(&journal.pv_uid);
                    } else {
                        j.pending_pv_uid.clone_from(&existing.pending_pv_uid);
                    }
                } else if j.pv_uid.is_empty() {
                    j.pv_uid.clone_from(&existing.pv_uid);
                    j.pending_pv_uid.clone_from(&existing.pending_pv_uid);
                } else {
                    j.pending_pv_uid.clear();
                }
                j.ever_completed |= existing.completed_once();
                j.stage_mount_required |= existing.mount_required();
                j.stage_generation = existing.stage_generation;
                Some(j)
            }
        }
        None => {
            let mut j = journal.clone();
            if !allow_uid_promote && !j.pv_name.is_empty() && !j.pv_uid.is_empty() {
                j.pending_pv_uid = std::mem::take(&mut j.pv_uid);
            }
            Some(j)
        }
    };
    let created = if let Some(j) = update {
        let file = j.write_renamed_file(&dir)?;
        // The previous intent is no longer the comparison point, even
        // when the mandatory ancestor sync or the driver fails next.
        replaced();
        first.then(|| NewIntent::new(j, file))
    } else {
        None
    };
    dirs.sync_chain(&dir, paths.root())?;
    Ok(created)
}

/// Whether `path` itself is a symlink (never followed).
pub(crate) fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

/// Refuses a record whose identity (driver, volume handle, and the PV and
/// pod when both name one) is not `want`'s (rc17 audit2 r8 S1; r10 (D),
/// RC16FC-05-R9-08 for pod journals): the stage or publication is held and
/// reported, never adopted for another volume, PV or pod.
pub(crate) fn check_record_identity(dir: &Path, have: &VolData, want: &VolData) -> Result<()> {
    let differs = |a: &str, b: &str| !a.is_empty() && !b.is_empty() && a != b;
    if have.driver_name != want.driver_name
        || have.volume_handle != want.volume_handle
        || differs(&have.pv_name, &want.pv_name)
        || differs(&have.pv_uid, &want.pv_uid)
        || differs(&have.pv_uid, &have.pending_pv_uid)
        || (have.pv_name.is_empty() && !have.pending_pv_uid.is_empty())
        || differs(&have.pending_pv_uid, &want.pv_uid)
        || differs(&have.pv_uid, &want.pending_pv_uid)
        || differs(&have.pending_pv_uid, &want.pending_pv_uid)
        || differs(&have.pod_uid, &want.pod_uid)
        || differs(&have.spec_vol_id, &want.spec_vol_id)
        || differs(&have.volume_lifecycle_mode, &want.volume_lifecycle_mode)
        || (want.volume_lifecycle_mode == "Ephemeral"
            && (!have.pv_name.is_empty()
                || !have.pv_uid.is_empty()
                || !have.pending_pv_uid.is_empty()))
    {
        return Err(identity_conflict(dir, have, want));
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn identity_conflict(dir: &Path, have: &VolData, want: &VolData) -> Error {
    Error::new(
        ErrorKind::InvalidSpec,
        format!(
            "the record in {} names {}^{} (PV {:?}, pod {:?}), not {}^{} (PV {:?}, pod {:?}): held",
            dir.display(),
            have.driver_name,
            have.volume_handle,
            have.pv_name,
            have.pod_uid,
            want.driver_name,
            want.volume_handle,
            want.pv_name,
            want.pod_uid
        ),
    )
}

/// RC16FC-05-R10-06. Only a matching pod journal can authorize
/// teardown. A driver-confirmed orphan can lack its journal. Even then,
/// a record appearing at this path must match the proven identity.
pub(crate) fn check_unpublish(
    dir: &Path,
    want: &VolData,
    orphan: bool,
    intent: Option<(&KubeletPaths, &DurableDirs)>,
) -> Result<()> {
    let Some(mut have) = VolData::load(dir)? else {
        if orphan {
            return Ok(());
        }
        return Err(Error::new(
            ErrorKind::NotPublished,
            format!("missing pod journal in {}: held", dir.display()),
        ));
    };
    check_record_identity(dir, &have, want)?;
    if let Some((paths, dirs)) = intent {
        let mut changed = have.state != JournalState::TearingDown;
        if crate::journal::can_promote_uid(&have, want) {
            have.pv_uid.clone_from(&want.pv_uid);
            changed = true;
        }
        if changed {
            have.state = JournalState::TearingDown;
            have.store_durable(dir, paths.root(), dirs)?;
        } else {
            dirs.sync_chain(dir, paths.root())?;
        }
    } else if have.state != JournalState::TearingDown {
        return Err(Error::new(
            ErrorKind::StillMounted,
            format!("pod journal replaced in {}: held", dir.display()),
        ));
    }
    Ok(())
}

/// Records a completed publication (no ownership owed any more), durably;
/// the pod journal must exist and name `want`'s pod and volume
/// ([`VolData::set_complete`]).
pub(crate) fn set_journal_complete(
    paths: &KubeletPaths,
    dirs: &DurableDirs,
    dir: &Path,
    want: &VolData,
) -> Result<()> {
    VolData::set_complete(dir, want, paths.root(), dirs)
}

/// Removes the global dir after a successful unstage.
pub(crate) fn cleanup_stage(
    root: &File,
    paths: &KubeletPaths,
    mounts: &MountTable,
    driver: &str,
    volume_handle: &str,
) -> Result<()> {
    let name = crate::paths::sha256_hex(volume_handle.as_bytes());
    cleanup_dir(
        root,
        paths,
        mounts,
        &paths.rel_csi_driver_dir(driver),
        &name,
    )
}

/// Durably records the `pending` journal of a CSI publish before its
/// bind, and returns whether the publication completed before (rc17
/// audit2 r8 S2): a journal already at the directory that is `complete` or
/// [`VolData::ever_completed`] makes this setup walk-free whatever the
/// caller believed (`rkEverCompleted` set, nothing owed). An existing
/// journal that cannot be read holds the setup until a retry can prove
/// whether ownership is owed. A target already showing a publication
/// (`target_live`: a mount point or a symlink there) counts as completed with no
/// journal at all (rc17 audit2 r9 R9-6, RC16FC-05-I-complete): a live
/// unattributed target may have been handed off before its journal was
/// lost, so it is never taken for a first-ever completion and never walked.
/// A journal there naming another pod, volume or PV, or a foreign one, is
/// refused unchanged (rc17 audit2 r10 (D), RC16FC-05-R9-08).
pub(crate) fn prepare_publish(
    root: &File,
    paths: &KubeletPaths,
    dirs: &DurableDirs,
    pod: &PodUid,
    dir_name: &str,
    mut journal: VolData,
    target_live: bool,
) -> Result<(bool, Option<NewIntent>)> {
    let rel = format!(
        "{}/{dir_name}",
        paths.rel_pod_plugin_dir(pod, VolumePlugin::Csi)
    );
    ensure_dir(root, &rel)?;
    let dir = paths.root().join(rel);
    // RC16FC-05-R10-11. A failed read cannot prove an earlier
    // completion. Preserve a pending journal and its ownership debt.
    let previous = VolData::load(&dir)?;
    let first = previous.is_none() && !target_live;
    let before = match previous {
        Some(j) => {
            check_record_identity(&dir, &j, &journal)?;
            if journal.pv_uid.is_empty() {
                journal.pv_uid.clone_from(&j.pv_uid);
            }
            j.completed_once()
        }
        None => target_live,
    };
    if before {
        journal.ever_completed = true;
        journal.ownership_owed = false;
    }
    let file = journal.write_renamed_file(&dir)?;
    dirs.sync_chain(&dir, paths.root())?;
    Ok((
        journal.ever_completed,
        first.then(|| NewIntent::new(journal, file)),
    ))
}

/// Applies `fsGroup` to a freshly published CSI target (drivers without
/// `VOLUME_MOUNT_GROUP`, upstream `ReadWriteOnceWithFSType` policy), on the
/// root captured right after its `NodePublishVolume` (rc17 audit2
/// RC16FC-05-J-capture): `fd` is reopened `O_RDONLY | O_DIRECTORY |
/// O_NOFOLLOW`, never resolved from the path again.
pub(crate) fn apply_fs_group_to_root(
    fd: &impl AsFd,
    gid: u32,
    read_only: bool,
    policy: rk_mount::FsGroupChangePolicy,
) -> Result<()> {
    let dir = rk_mount::rustix::fs::openat(
        fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| Error::new(ErrorKind::Io, format!("reopen the captured root: {e}")))?;
    let mut opts = FsGroupOptions::new(gid).with_policy(policy);
    opts.read_only = read_only;
    rk_mount::apply_fs_group(&dir, &opts)?;
    Ok(())
}

/// Removes a pod's volume dir (journal + leftover target) after teardown.
pub(crate) fn cleanup_pod_volume(
    root: &File,
    paths: &KubeletPaths,
    mounts: &MountTable,
    pod: &PodUid,
    plugin: VolumePlugin,
    spec_name: &str,
) -> Result<()> {
    if !plugin.has_pod_dir() {
        return Ok(());
    }
    cleanup_dir(
        root,
        paths,
        mounts,
        &paths.rel_pod_plugin_dir(pod, plugin),
        spec_name,
    )
}

// ------------------------------------------------------------------ built-in

/// How memory-backed built-in volumes (`emptyDir.medium: Memory`, Secrets,
/// bound tokens) get their `tmpfs`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum MemoryBacking {
    /// A real, size-capped, hardened `tmpfs` (needs `CAP_SYS_ADMIN`).
    #[default]
    Tmpfs,
    /// Simulates a `tmpfs` mount failure (`EPERM`) without touching the
    /// kernel: exercises the fail-closed path deterministically in tests.
    FailMount,
}

/// Memory-backed volume policy (from `VolumeManagerConfig`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MemoryPolicy {
    pub(crate) backing: MemoryBacking,
    /// Degrade to a disk directory when the tmpfs cannot be mounted
    /// (never the default: Secrets must not silently land on disk).
    pub(crate) allow_disk_fallback: bool,
}

impl MemoryPolicy {
    /// Mounts the tmpfs via `mount`, honouring the backing / fallback policy.
    fn setup(
        self,
        what: &str,
        mount: impl FnOnce() -> rk_projected::Result<rk_projected::EmptyDirVolume>,
        disk: impl FnOnce() -> rk_projected::Result<rk_projected::EmptyDirVolume>,
    ) -> Result<rk_projected::EmptyDirVolume> {
        let err = match self.backing {
            MemoryBacking::Tmpfs => match mount() {
                Ok(v) => return Ok(v),
                Err(e) => Error::from(e),
            },
            MemoryBacking::FailMount => Error::new(
                ErrorKind::Io,
                "mount tmpfs: Operation not permitted (EPERM, simulated)",
            ),
        };
        if self.allow_disk_fallback {
            return Ok(disk()?);
        }
        Err(Error::new(
            err.kind(),
            format!(
                "{what}: memory-backed volume needs a tmpfs and disk fallback is disabled: {err}"
            ),
        ))
    }
}

/// Sets up (or refreshes) a built-in volume.
pub(crate) fn setup_builtin(
    root: &File,
    paths: &KubeletPaths,
    pod: &PodUid,
    spec_name: &str,
    spec: &VolumeSpec,
    fs_group: Option<u32>,
    memory: MemoryPolicy,
) -> Result<()> {
    let plugin = spec.plugin();
    if let VolumeSpec::HostPath {
        path,
        host_path_type,
    } = spec
    {
        rk_projected::prepare_host_path(path, *host_path_type)?;
        return Ok(());
    }
    let rel_parent = paths.rel_pod_plugin_dir(pod, plugin);
    let parent = rk_mount::ensure_dir_beneath(root, &rel_parent, Mode::from_raw_mode(DIR_MODE))?;
    match spec {
        VolumeSpec::EmptyDir { medium } => {
            let vol = match medium {
                EmptyDirMedium::Disk => {
                    rk_projected::setup_empty_dir(parent.fd(), spec_name, EmptyDirMedium::Disk)?
                }
                EmptyDirMedium::Memory { .. } => memory.setup(
                    spec_name,
                    || rk_projected::setup_empty_dir(parent.fd(), spec_name, *medium),
                    || rk_projected::setup_empty_dir(parent.fd(), spec_name, EmptyDirMedium::Disk),
                )?,
            };
            if let Some(gid) = fs_group {
                rk_mount::apply_fs_group(vol.dir(), &FsGroupOptions::new(gid))?;
            }
        }
        VolumeSpec::ConfigMap(p)
        | VolumeSpec::Secret(p)
        | VolumeSpec::DownwardApi(p)
        | VolumeSpec::Projected(p) => {
            let vol = if p.memory_backed {
                memory.setup(
                    spec_name,
                    || rk_projected::setup_memory_backed_dir(parent.fd(), spec_name, None),
                    || {
                        rk_projected::setup_volume_dir(
                            parent.fd(),
                            spec_name,
                            EmptyDirMedium::Disk,
                            0o755,
                        )
                    },
                )?
            } else {
                rk_projected::setup_volume_dir(parent.fd(), spec_name, EmptyDirMedium::Disk, 0o755)?
            };
            let validated = rk_projected::validate_payload(&p.payload)?;
            let mut writer = AtomicWriter::new(vol.dir())?;
            if let Some(gid) = fs_group {
                let mut opts = FsGroupOptions::new(gid);
                opts.read_only = true;
                writer.set_fs_group(Some(opts));
            }
            writer.write(&validated)?;
        }
        VolumeSpec::HostPath { .. } | VolumeSpec::Csi(_) => {
            return Err(Error::new(
                ErrorKind::InvalidSpec,
                format!("volume {spec_name:?} is not a built-in pod-directory volume"),
            ));
        }
    }
    Ok(())
}

/// Tears down a built-in volume (unmounting a memory-backed tmpfs first).
///
/// Strict descendant mounts are checked *before* anything is detached: if
/// any mount lives beneath the volume directory the teardown is refused and
/// both the volume mount and the child mount are left untouched (a lazy
/// `MNT_DETACH` of the parent would otherwise hide a live child mount).
pub(crate) fn teardown_builtin(
    root: &File,
    paths: &KubeletPaths,
    mounts: &MountTable,
    pod: &PodUid,
    plugin: VolumePlugin,
    spec_name: &str,
) -> Result<()> {
    if !plugin.has_pod_dir() {
        return Ok(());
    }
    let dir = paths.pod_volume_dir(pod, plugin, spec_name);
    if let Some(child) = mounts
        .mounts_under(&dir)
        .into_iter()
        .find(|p| *p != dir.as_path())
    {
        return Err(Error::new(
            ErrorKind::StillMounted,
            format!(
                "refusing to tear down {}: descendant mount {} is still a mount point (nothing was detached)",
                dir.display(),
                child.display()
            ),
        ));
    }
    // Borrowed unless the tmpfs is unmounted below: no per-teardown deep
    // copy of the whole node mount table.
    let mut mounts = Cow::Borrowed(mounts);
    if mounts.is_mount_point(&dir) {
        let parent =
            rk_mount::resolve_internal_in_root(root, &paths.rel_pod_plugin_dir(pod, plugin))?;
        let fd = rk_mount::open_beneath(
            parent.fd(),
            spec_name,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        )?;
        let want = TmpfsOptions {
            size_bytes: None,
            ..TmpfsOptions::default()
        };
        if let Some(tmpfs) = TmpfsMount::adopt(parent.fd(), &fd, &want)? {
            tmpfs.mount.unmount()?;
        }
        mounts = Cow::Owned(mounts.without(&dir));
    }
    cleanup_pod_volume(root, paths, &mounts, pod, plugin, spec_name)
}

/// Whether `<root>/pods/<uid>/volumes` still holds any volume directory.
///
/// Fails closed: any I/O error other than "the directory does not exist"
/// (permission denied, `EIO`, a failing entry) counts as "still present", so
/// the deletion gate never opens on an unreadable tree.
pub(crate) fn pod_volume_dirs_remaining(paths: &KubeletPaths, pod: &PodUid) -> bool {
    fn non_empty(dir: &Path) -> std::io::Result<bool> {
        match std::fs::read_dir(dir) {
            Ok(mut it) => it.next().transpose().map(|e| e.is_some()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
    let plugins = match std::fs::read_dir(paths.pod_volumes_dir(pod)) {
        Ok(it) => it,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    for plugin in plugins {
        let Ok(plugin) = plugin else {
            return true;
        };
        if non_empty(&plugin.path()).unwrap_or(true) {
            return true;
        }
    }
    false
}

/// Whether `dir` contains nothing but the manager-owned `allowed` layout:
/// every entry is either an *empty* directory named in `dirs` or a regular
/// file named in `files`. Anything else (unknown names, symlinks, non-empty
/// leaves) means the directory is not ours to delete.
///
/// # Errors
/// Enumeration failures (callers must treat them as "not ours").
pub(crate) fn has_only_manager_layout(
    dir: &Path,
    dirs: &[&str],
    files: &[&str],
) -> std::io::Result<bool> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Ok(false);
        };
        let ok = if ty.is_dir() && dirs.contains(&name) {
            std::fs::read_dir(entry.path())?.next().is_none()
        } else {
            ty.is_file() && files.contains(&name)
        };
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::path::PathBuf;

    use crate::mountinfo::{MountTable, probe};
    use crate::paths::KubeletPaths;
    use crate::types::{PodUid, VolumePlugin};

    /// Probe: [`MountTable`] entries deep-copied by one built-in volume
    /// teardown (`emptyDir`, not a mount point) against a 256-entry table
    /// of unrelated mounts. Temp-dir only; nothing is mounted or unmounted.
    #[test]
    fn teardown_builtin_table_clone_probe() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = KubeletPaths::new(tmp.path());
        let root = File::open(tmp.path()).unwrap();
        let pod = PodUid::new("probe-pod").unwrap();
        let dir = paths.pod_volume_dir(&pod, VolumePlugin::EmptyDir, "scratch");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/file"), b"x").unwrap();
        let mounts = MountTable::from_mount_points(
            (0..256).map(|i| PathBuf::from(format!("/var/lib/other/{i}/mount"))),
        );
        probe::take_entries_cloned();
        super::teardown_builtin(
            &root,
            &paths,
            &mounts,
            &pod,
            VolumePlugin::EmptyDir,
            "scratch",
        )
        .unwrap();
        let n = probe::take_entries_cloned();
        assert!(!dir.exists(), "the volume dir was removed");
        assert_eq!(mounts.entries().len(), 256);

        const TEARDOWN_TABLE_CLONE_BUDGET: usize = 0;
        assert_eq!(
            n, TEARDOWN_TABLE_CLONE_BUDGET,
            "TEARDOWN_TABLE_CLONE measured {n}"
        );
    }
}
