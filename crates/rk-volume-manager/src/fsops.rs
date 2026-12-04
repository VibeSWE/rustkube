//! Blocking filesystem steps of volume operations (always run on the
//! blocking pool). Directory creation and removal go through `rk-mount`'s
//! fd-only primitives anchored at the kubelet root fd; nothing is removed
//! while the mount table still shows a mount at or beneath it.

use std::fs::File;
use std::path::Path;

use rk_mount::rustix::fs::{Mode, OFlags};
use rk_mount::{Errno, FsGroupOptions, TmpfsMount, TmpfsOptions};
use rk_projected::{AtomicWriter, EmptyDirMedium};

use crate::error::{Error, ErrorKind, Result};
use crate::journal::{JournalState, VolData};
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

/// Creates the global dir + staging path and records the stage intent.
pub(crate) fn prepare_stage(root: &File, paths: &KubeletPaths, journal: &VolData) -> Result<()> {
    let rel = paths.rel_csi_global_dir(&journal.driver_name, &journal.volume_handle);
    ensure_dir(
        root,
        &format!("{rel}/{}", crate::paths::CSI_GLOBAL_MOUNT_DIR),
    )?;
    let dir = paths.root().join(&rel);
    match VolData::load(&dir)? {
        Some(existing) if existing.state == JournalState::Complete => Ok(()),
        _ => journal.store(&dir),
    }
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

/// Creates the pod volume dir (parent of the publish target) and records
/// the publish intent.
pub(crate) fn prepare_publish(
    root: &File,
    paths: &KubeletPaths,
    pod: &PodUid,
    spec_name: &str,
    journal: &VolData,
) -> Result<()> {
    let rel = format!(
        "{}/{spec_name}",
        paths.rel_pod_plugin_dir(pod, VolumePlugin::Csi)
    );
    ensure_dir(root, &rel)?;
    journal.store(&paths.root().join(rel))
}

/// Applies `fsGroup` to a freshly published CSI target (drivers without
/// `VOLUME_MOUNT_GROUP`, upstream `ReadWriteOnceWithFSType` policy).
pub(crate) fn apply_fs_group_to_target(
    root: &File,
    paths: &KubeletPaths,
    target: &Path,
    gid: u32,
    read_only: bool,
) -> Result<()> {
    let Some(rel) = paths.relative(target) else {
        return Ok(());
    };
    let fd = rk_mount::open_in_root(
        root,
        &rel.to_string_lossy(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
    )?;
    let mut opts = FsGroupOptions::new(gid);
    opts.read_only = read_only;
    rk_mount::apply_fs_group(&fd, &opts)?;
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

/// Sets up (or refreshes) a built-in volume.
pub(crate) fn setup_builtin(
    root: &File,
    paths: &KubeletPaths,
    pod: &PodUid,
    spec_name: &str,
    spec: &VolumeSpec,
    fs_group: Option<u32>,
    memory_ok: bool,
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
            let medium = if memory_ok {
                *medium
            } else {
                EmptyDirMedium::Disk
            };
            let vol = rk_projected::setup_empty_dir(parent.fd(), spec_name, medium)?;
            if let Some(gid) = fs_group {
                rk_mount::apply_fs_group(vol.dir(), &FsGroupOptions::new(gid))?;
            }
        }
        VolumeSpec::ConfigMap(p)
        | VolumeSpec::Secret(p)
        | VolumeSpec::DownwardApi(p)
        | VolumeSpec::Projected(p) => {
            let vol = if p.memory_backed && memory_ok {
                rk_projected::setup_memory_backed_dir(parent.fd(), spec_name, None)?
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
    let mut mounts = mounts.clone();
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
        mounts = mounts.without(&dir);
    }
    cleanup_pod_volume(root, paths, &mounts, pod, plugin, spec_name)
}

/// Whether `<root>/pods/<uid>/volumes` still holds any volume directory.
pub(crate) fn pod_volume_dirs_remaining(paths: &KubeletPaths, pod: &PodUid) -> bool {
    let Ok(plugins) = std::fs::read_dir(paths.pod_volumes_dir(pod)) else {
        return false;
    };
    plugins
        .filter_map(std::result::Result::ok)
        .any(|plugin| std::fs::read_dir(plugin.path()).is_ok_and(|mut it| it.next().is_some()))
}
