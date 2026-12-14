//! Blocking filesystem steps of volume operations (always run on the
//! blocking pool). Directory creation and removal go through `rk-mount`'s
//! fd-only primitives anchored at the kubelet root fd; nothing is removed
//! while the mount table still shows a mount at or beneath it.

use std::borrow::Cow;
use std::fs::File;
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

/// Creates the global dir + staging path and records the stage intent and
/// its consumers (merged with any already journaled) *before*
/// `NodeStageVolume`. Every path (fresh journal *or* a retry reusing an
/// existing one, rewritten or not) `fsync`s the global dir and its whole
/// ancestor chain through `dirs` before returning (zero cache, see
/// [`DurableDirs`]), so neither a failed `fsync` of an earlier attempt nor
/// a sibling created concurrently by another actor is ever skipped.
pub(crate) fn prepare_stage(
    root: &File,
    paths: &KubeletPaths,
    dirs: &DurableDirs,
    journal: &VolData,
) -> Result<()> {
    let rel = paths.rel_csi_global_dir(&journal.driver_name, &journal.volume_handle);
    ensure_dir(
        root,
        &format!("{rel}/{}", crate::paths::CSI_GLOBAL_MOUNT_DIR),
    )?;
    let dir = paths.root().join(&rel);
    let update = match VolData::load(&dir)? {
        Some(mut existing) if existing.state == JournalState::Complete => existing
            .merge_consumers(&journal.consumers)
            .then_some(existing),
        Some(existing) => {
            let mut j = journal.clone();
            j.merge_consumers(&existing.consumers);
            Some(j)
        }
        None => Some(journal.clone()),
    };
    match update {
        Some(j) => j.store_durable(&dir, paths.root(), dirs),
        None => dirs.sync_chain(&dir, paths.root()),
    }
}

/// Records `pod` as a consumer of the global stage in `global_dir` (before
/// a staged `NodePublishVolume`, and before an unpublish deletes the pod
/// journal), durably: the directory chain is `fsync`ed through `dirs` on
/// every call, even when `pod` is already listed (see
/// [`VolData::add_consumers`]).
pub(crate) fn add_stage_consumer(
    paths: &KubeletPaths,
    dirs: &DurableDirs,
    global_dir: &Path,
    pod: &PodUid,
) -> Result<()> {
    VolData::add_consumers(global_dir, &[pod.as_str().to_owned()], paths.root(), dirs)
}

/// Records completion (or teardown intent) in a journal directory.
pub(crate) fn set_journal_state(dir: &Path, state: JournalState) -> Result<()> {
    VolData::set_state(dir, state)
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

/// Creates the pod volume dir (parent of the publish target, named by the
/// durable `dir_name`) and records the publish intent.
pub(crate) fn prepare_publish(
    root: &File,
    paths: &KubeletPaths,
    dirs: &DurableDirs,
    pod: &PodUid,
    dir_name: &str,
    journal: &VolData,
) -> Result<()> {
    let rel = format!(
        "{}/{dir_name}",
        paths.rel_pod_plugin_dir(pod, VolumePlugin::Csi)
    );
    ensure_dir(root, &rel)?;
    journal.store_durable(&paths.root().join(rel), paths.root(), dirs)
}

/// Applies `fsGroup` to a freshly published CSI target (drivers without
/// `VOLUME_MOUNT_GROUP`, upstream `ReadWriteOnceWithFSType` policy).
pub(crate) fn apply_fs_group_to_target(
    root: &File,
    paths: &KubeletPaths,
    target: &Path,
    gid: u32,
    read_only: bool,
    policy: rk_mount::FsGroupChangePolicy,
) -> Result<()> {
    let Some(rel) = paths.relative(target) else {
        return Ok(());
    };
    let fd = rk_mount::open_in_root(
        root,
        &rel.to_string_lossy(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
    )?;
    let mut opts = FsGroupOptions::new(gid).with_policy(policy);
    opts.read_only = read_only;
    rk_mount::apply_fs_group(&fd, &opts)?;
    Ok(())
}

/// Whether some pod volume directory other than `me`'s `my_dir` holds a
/// persistent CSI publication journal (`vol_data.json`, any state) of
/// `driver` / `handle`: live publications and those recovered after a
/// restart alike (the journal is written before `NodePublishVolume` and
/// removed only after teardown). Global stage journals live elsewhere and
/// never count. Fails closed: an unreadable directory or journal counts as
/// another publication.
pub(crate) fn other_csi_publications(
    paths: &KubeletPaths,
    driver: &str,
    handle: &str,
    me: &PodUid,
    my_dir: &str,
) -> bool {
    let subdirs = |dir: &Path| -> Option<Vec<String>> {
        let it = match std::fs::read_dir(dir) {
            Ok(it) => it,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(Vec::new()),
            Err(_) => return None,
        };
        let mut out = Vec::new();
        for entry in it {
            let entry = entry.ok()?;
            if entry.file_type().ok()?.is_dir() {
                out.push(entry.file_name().into_string().ok()?);
            }
        }
        Some(out)
    };
    let Some(uids) = subdirs(&paths.pods_dir()) else {
        return true;
    };
    for uid in uids {
        let Ok(pod) = PodUid::new(uid) else {
            continue;
        };
        let plugin_dir = paths
            .root()
            .join(paths.rel_pod_plugin_dir(&pod, VolumePlugin::Csi));
        let Some(names) = subdirs(&plugin_dir) else {
            return true;
        };
        for name in names {
            if pod == *me && name == my_dir {
                continue;
            }
            match VolData::load(&plugin_dir.join(&name)) {
                Ok(Some(j)) => {
                    if j.driver_name == driver
                        && j.volume_handle == handle
                        && j.volume_lifecycle_mode != "Ephemeral"
                    {
                        return true;
                    }
                }
                Ok(None) => {}
                Err(_) => return true,
            }
        }
    }
    false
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

    /// RC16FC-05-A: another pod's persistent publication journal (live or
    /// left from before a restart) makes the volume shared; the caller's
    /// own directory, other volumes and inline volumes do not.
    #[test]
    fn other_csi_publications_counts_other_pods_journals_only() {
        let dir = tempfile::tempdir().unwrap();
        let paths = KubeletPaths::new(dir.path());
        let write = |pod: &str, name: &str, handle: &str, mode: &str| {
            let pod = PodUid::new(pod).unwrap();
            let d = paths.pod_volume_dir(&pod, VolumePlugin::Csi, name);
            std::fs::create_dir_all(&d).unwrap();
            let j = crate::journal::VolData {
                driver_name: "local.csi.rustkube.io".into(),
                volume_handle: handle.into(),
                volume_lifecycle_mode: mode.into(),
                ..crate::journal::VolData::default()
            };
            std::fs::write(
                d.join(crate::paths::VOL_DATA_FILE),
                serde_json::to_vec(&j).unwrap(),
            )
            .unwrap();
        };
        let me = PodUid::new("me").unwrap();
        let others = |handle: &str| {
            super::other_csi_publications(&paths, "local.csi.rustkube.io", handle, &me, "pv-a")
        };
        assert!(!others("pv-a"), "no pods directory yet");
        write("me", "pv-a", "pv-a", "Persistent");
        write("eph", "inline", "pv-a", "Ephemeral");
        write("b", "pv-b", "pv-b", "Persistent");
        assert!(
            !others("pv-a"),
            "own, inline and other volumes do not count"
        );
        write("a", "pv-a", "pv-a", "Persistent");
        assert!(others("pv-a"), "another pod's publication journal");
        std::fs::write(
            paths
                .pod_volume_dir(&PodUid::new("b").unwrap(), VolumePlugin::Csi, "pv-b")
                .join(crate::paths::VOL_DATA_FILE),
            b"{not json",
        )
        .unwrap();
        assert!(others("pv-b"), "an unreadable journal fails closed");
    }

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
