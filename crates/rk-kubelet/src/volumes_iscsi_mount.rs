//! Mounting of [`crate::volumes_iscsi`] volumes: the disk is mounted once per
//! node at `<root>/plugins/kubernetes.io/iscsi/mounts/<disk>` and bound into
//! each pod; a raw block volume gets a link to the disk in `devices/<disk>`
//! instead.
//!
//! What a pod uses is written to `<pod>/iscsi-volumes/<volume>` before the
//! login and removed after everything was undone. These markers are the only
//! state: whoever removes the last one that names a disk (or a target)
//! unmounts the disk (or logs out), also after a kubelet restart. One lock
//! per target keeps a login and a logout apart.
//!
//! A single-node volume is only logged in to once the attach/detach controller
//! gave it to this node (`IscsiVolume::not_attached`). [`InUse`] is what the
//! node tells the controller in return.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rk_mount::rustix::fs::{AtFlags, syncfs, unlinkat};
use rk_mount::rustix::io::Errno;
use rk_mount::rustix::mount::{MountPropagationFlags, mount_change};
use rk_mount::{FsGroupOptions, MountAttrs};

use crate::error::{Error, ErrorKind, Result, err};
use crate::volumes_iscsi::{IscsiVolume, validate};
use crate::volumes_iscsi_session::{Chap, KernelNode, Node, Sessions, Target, warn_not_flushed};
use crate::volumes_local::{
    LocalTeardown, command_output_with_timeout, detach_staging_if_mounted, ensure_staging_dir,
    format_block_device, fs_group_policy, open_dir_at, open_dir_path, pin_staging, probe_block_fs,
    proc_fd_path, read_marker_bytes, read_marker_names, remove_marker_file, rollback_failure,
    scan_marker_files, select_block_fs, write_marker_bytes,
};

/// Kubelet-owned sibling of `<pod>/volumes` with one marker per `iscsi`
/// volume of the pod.
pub(crate) const ISCSI_MARKERS_DIR: &str = "iscsi-volumes";
const PLUGIN_DIR: &str = "plugins/kubernetes.io/iscsi";
const MOUNT_TIMEOUT: Duration = Duration::from_secs(60);
const FSCK_TIMEOUT: Duration = Duration::from_secs(300);
/// `fsck`: "Filesystem errors left uncorrected".
const FSCK_UNCORRECTED: i32 = 4;

static TARGET_LOCKS: [Mutex<()>; 16] = [const { Mutex::new(()) }; 16];

fn lock_target(iqn: &str) -> MutexGuard<'static, ()> {
    let [first, ..] = &TARGET_LOCKS;
    let id = crate::runtime::fnv1a64(&[iqn.as_bytes()]);
    let stripe = usize::try_from(id % 16).unwrap_or(0);
    TARGET_LOCKS
        .get(stripe)
        .unwrap_or(first)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn iscsi_err(what: impl Into<String>) -> Error {
    err(ErrorKind::Volume, what.into())
}

/// The volumes in `Node.status.volumesInUse`, by pod: from before a volume may
/// be attached until its disk is gone from the node.
#[derive(Debug, Default)]
pub(crate) struct InUse(Mutex<InUseState>);

#[derive(Debug, Default)]
struct InUseState {
    /// The markers a previous kubelet left were read.
    loaded: bool,
    pods: BTreeMap<String, BTreeSet<String>>,
}

impl InUse {
    fn state(&self) -> MutexGuard<'_, InUseState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn insert(&self, pod_uid: &str, unique_name: &str) {
        let mut st = self.state();
        let volumes = st.pods.entry(pod_uid.to_owned()).or_default();
        volumes.insert(unique_name.to_owned());
    }

    fn remove(&self, pod_uid: &str) {
        self.state().pods.remove(pod_uid);
    }

    fn load(&self, pods: &Path) -> Result<MutexGuard<'_, InUseState>> {
        let mut st = self.state();
        if !st.loaded {
            // `others` of no pod: every volume.
            for v in others(pods, "", "")? {
                st.pods
                    .entry(v.pod)
                    .or_default()
                    .insert(v.marker.unique_name);
            }
            st.loaded = true;
        }
        Ok(st)
    }

    /// Whether [`Self::add_to`] is complete.
    ///
    /// # Errors
    /// The markers of a previous kubelet cannot be read.
    pub(crate) fn synced(&self, pods: &Path) -> std::result::Result<(), String> {
        self.load(pods).map(drop).map_err(|e| e.detail().to_owned())
    }

    /// Adds the volumes to `names`.
    pub(crate) fn add_to(&self, mut names: Vec<String>, pods: &Path) -> Vec<String> {
        let st = self.load(pods).unwrap_or_else(|_| self.state());
        let mine: BTreeSet<&String> = st.pods.values().flatten().collect();
        names.extend(mine.into_iter().cloned());
        names
    }
}

/// The volume to set up, under the pod's stripe lock.
#[derive(Clone, Copy)]
pub(crate) struct SetupCtx<'a> {
    pub(crate) pods: &'a Path,
    pub(crate) kubelet_root: &'a Path,
    pub(crate) parent: &'a File,
    pub(crate) marker_dir: Option<&'a File>,
    pub(crate) pod_uid: &'a str,
    pub(crate) name: &'a str,
    pub(crate) in_use: &'a InUse,
}

/// What one pod volume uses.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Marker {
    target: Target,
    block: bool,
    unique_name: String,
    /// How it is mounted; only compared, to notice a changed volume.
    how: String,
}

impl Marker {
    fn of(iv: &IscsiVolume) -> Self {
        Self {
            target: Target::of(iv),
            block: iv.block,
            unique_name: iv.unique_name.clone(),
            how: format!(
                "{};{};{};{:?};{:?};{}",
                iv.fs_type,
                iv.source_read_only,
                iv.read_only,
                iv.mount_options,
                iv.fs_group,
                iv.fs_group_change_policy.replace('\0', "")
            ),
        }
    }

    fn encode(&self) -> Vec<u8> {
        let t = &self.target;
        [
            "v1",
            &t.portals.join(","),
            &t.iqn,
            &t.lun.to_string(),
            &t.iface,
            &t.initiator,
            if self.block { "block" } else { "fs" },
            &self.unique_name,
            &self.how,
        ]
        .join("\0")
        .into_bytes()
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let text = core::str::from_utf8(bytes).ok()?;
        let fields: Vec<&str> = text.split('\0').collect();
        let [
            "v1",
            portals,
            iqn,
            lun,
            iface,
            initiator,
            mode,
            unique_name,
            how,
        ] = fields.as_slice()
        else {
            return None;
        };
        Some(Self {
            target: Target {
                portals: portals.split(',').map(str::to_owned).collect(),
                iqn: (*iqn).to_owned(),
                lun: lun.parse().ok()?,
                iface: (*iface).to_owned(),
                initiator: (*initiator).to_owned(),
            },
            block: match *mode {
                "block" => true,
                "fs" => false,
                _ => return None,
            },
            unique_name: (*unique_name).to_owned(),
            how: (*how).to_owned(),
        })
    }

    fn read(dir: &File, name: &str) -> Result<Option<Self>> {
        read_marker_bytes(dir, name)?
            .map(|b| {
                Self::parse(&b)
                    .ok_or_else(|| iscsi_err(format!("malformed iSCSI volume marker {name:?}")))
            })
            .transpose()
    }
}

/// A marker of some other pod volume on this node.
struct Other {
    pod: String,
    name: String,
    marker: Marker,
}

fn others(pods: &Path, pod_uid: &str, name: &str) -> Result<Vec<Other>> {
    let mut out = Vec::new();
    for (pod, volume, bytes) in scan_marker_files(pods, ISCSI_MARKERS_DIR)? {
        if pod == pod_uid && volume == name {
            continue;
        }
        let marker = Marker::parse(&bytes)
            .ok_or_else(|| iscsi_err(format!("malformed iSCSI volume marker {pod}/{volume}")))?;
        out.push(Other {
            pod,
            name: volume,
            marker,
        });
    }
    Ok(out)
}

/// Directory name of a disk: readable, and unique through its hash.
fn disk_key(t: &Target) -> String {
    let portals = t.portals.join(",");
    let id = crate::runtime::fnv1a64(&[
        portals.as_bytes(),
        t.iqn.as_bytes(),
        &t.lun.to_le_bytes(),
        t.iface.as_bytes(),
        t.initiator.as_bytes(),
    ]);
    let iqn: String = t
        .iqn
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || ".:-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{iqn}-lun-{}-{id:016x}", t.lun)
}

fn global_mount(kubelet_root: &Path, t: &Target) -> PathBuf {
    kubelet_root
        .join(PLUGIN_DIR)
        .join("mounts")
        .join(disk_key(t))
}

/// Where the disk of a raw block volume is found once it is set up. Fixed, so
/// that it is known before the login; the link follows the disk's real name.
pub(crate) fn device_link(kubelet_root: &Path, iv: &IscsiVolume) -> PathBuf {
    link_path(kubelet_root, &Target::of(iv))
}

fn link_path(kubelet_root: &Path, t: &Target) -> PathBuf {
    kubelet_root
        .join(PLUGIN_DIR)
        .join("devices")
        .join(disk_key(t))
}

fn sessions<'a, N>(node: &'a N, kubelet_root: &Path) -> Sessions<'a, N> {
    Sessions {
        node,
        records: kubelet_root.join(PLUGIN_DIR).join("sessions"),
    }
}

/// The disk side of a mount, replaced in unit tests.
pub(crate) trait Mounter {
    /// Mounts `disk` at `dir` (formatting an empty disk) unless something is
    /// mounted there.
    fn mount_disk(&self, iv: &IscsiVolume, disk: &Path, dir: &Path) -> Result<()>;
    /// Unmounts and removes `dir`; fine if it is not there.
    fn unmount_disk(&self, dir: &Path) -> Result<()>;
    /// Binds `dir` at `parent/name`.
    fn bind(&self, dir: &OwnedFd, parent: &File, name: &str) -> Result<()>;
    /// Whether `parent/name` is a mount.
    fn is_bound(&self, parent: &File, name: &str) -> bool;
}

/// The real mounts.
pub(crate) struct KernelMounter;

fn run(cmd: &mut Command, timeout: Duration, what: &str) -> Result<std::process::Output> {
    command_output_with_timeout(cmd, timeout).map_err(|e| iscsi_err(format!("{what}: {e}")))
}

/// Repairs what a crash left behind (upstream `checkAndRepairFilesystem`):
/// only errors `fsck` could not correct stop the mount.
fn check_filesystem(disk: &Path) -> Result<()> {
    let out =
        match command_output_with_timeout(Command::new("fsck").arg("-a").arg(disk), FSCK_TIMEOUT) {
            Ok(out) => out,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(iscsi_err(format!("run fsck on {}: {e}", disk.display()))),
        };
    if out.status.code() == Some(FSCK_UNCORRECTED) {
        return Err(iscsi_err(format!(
            "fsck found errors on {} it could not correct: {}",
            disk.display(),
            String::from_utf8_lossy(&out.stdout).trim()
        )));
    }
    Ok(())
}

/// `-o` value of the disk's mount.
fn mount_options(iv: &IscsiVolume) -> String {
    let mode = if iv.source_read_only { "ro" } else { "rw" };
    core::iter::once(mode)
        .chain(iv.mount_options.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(",")
}

impl Mounter for KernelMounter {
    fn mount_disk(&self, iv: &IscsiVolume, disk: &Path, dir: &Path) -> Result<()> {
        crate::volumes::create_kubelet_dirs(dir)
            .map_err(|e| iscsi_err(format!("mkdir {}: {e}", dir.display())))?;
        if mount_at(dir)?.is_some() {
            return Ok(());
        }
        let device = disk.to_string_lossy();
        let existing = probe_block_fs(&device)?;
        let (fs_type, format) = select_block_fs(existing.as_deref(), &iv.fs_type);
        if format {
            if iv.source_read_only {
                return Err(iscsi_err(format!(
                    "iSCSI disk {device} has no filesystem and the volume is read-only"
                )));
            }
            format_block_device(&device, &fs_type)?;
        } else if !iv.source_read_only {
            check_filesystem(disk)?;
        }
        let what = format!("mount {device} at {}", dir.display());
        let out = run(
            Command::new("mount")
                .args(["-t", &fs_type, "-o", &mount_options(iv), "--"])
                .arg(disk)
                .arg(dir),
            MOUNT_TIMEOUT,
            &what,
        )?;
        if !out.status.success() {
            return Err(iscsi_err(format!(
                "{what} ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let mounted =
            mount_at(dir)?.ok_or_else(|| iscsi_err(format!("{what}: nothing is mounted")))?;
        mount_change(
            proc_fd_path(mounted.as_fd()),
            MountPropagationFlags::PRIVATE,
        )
        .map_err(|e| iscsi_err(format!("{what}: make it private: {e}")))
    }

    fn unmount_disk(&self, dir: &Path) -> Result<()> {
        if !dir.exists() {
            return Ok(());
        }
        if let Some(mounted) = mount_at(dir)? {
            // The unmount is lazy, and the disk is removed right after it. A
            // failure is the server's, and must not keep the mount.
            if let Err(e) = syncfs(&mounted) {
                warn_not_flushed(dir, &e.into());
            }
            crate::image_volume::detach_fd(mounted.as_fd())
                .map_err(|e| iscsi_err(format!("unmount {}: {e}", dir.display())))?;
        }
        let (parent, name) = split(dir)?;
        match unlinkat(&parent, name, AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(iscsi_err(format!("rmdir {}: {e}", dir.display()))),
        }
    }

    fn bind(&self, dir: &OwnedFd, parent: &File, name: &str) -> Result<()> {
        let staging = ensure_staging_dir(parent, name)?;
        rk_mount::clone_tree(dir.as_fd(), false)
            .and_then(|tree| tree.attach(staging.as_fd(), &MountAttrs::hardened()))
            .map(drop)
            .map_err(|e| iscsi_err(format!("bind the iSCSI disk at {name:?}: {e}")))
    }

    fn is_bound(&self, parent: &File, name: &str) -> bool {
        pin_staging(parent, name)
            .is_ok_and(|dir| rk_mount::is_mount_root(parent, &dir).unwrap_or(false))
    }
}

fn split(dir: &Path) -> Result<(OwnedFd, &str)> {
    let name = dir.file_name().and_then(|n| n.to_str());
    let (Some(parent), Some(name)) = (dir.parent(), name) else {
        return Err(iscsi_err(format!("bad mount directory {}", dir.display())));
    };
    Ok((open_dir_path(parent)?, name))
}

/// The root of the filesystem mounted at `dir`, if one is.
fn mount_at(dir: &Path) -> Result<Option<OwnedFd>> {
    let (parent, name) = split(dir)?;
    let child = open_dir_at(&parent, name)?;
    let mounted = rk_mount::is_mount_root(&parent, &child)
        .map_err(|e| iscsi_err(format!("check mount {}: {e}", dir.display())))?;
    Ok(mounted.then_some(child))
}

/// Points `link` at `disk`, atomically.
fn link_disk(link: &Path, disk: &Path) -> Result<()> {
    let failed = |e: std::io::Error| iscsi_err(format!("link {}: {e}", link.display()));
    let dir = link
        .parent()
        .ok_or_else(|| iscsi_err("device link has no parent"))?;
    crate::volumes::create_kubelet_dirs(dir).map_err(failed)?;
    let mut new = link.as_os_str().to_owned();
    new.push(".new");
    let new = PathBuf::from(new);
    remove_link(&new)?;
    std::os::unix::fs::symlink(disk, &new).map_err(failed)?;
    std::fs::rename(&new, link)
        .and_then(|()| File::open(dir)?.sync_all())
        .map_err(failed)
}

fn remove_link(link: &Path) -> Result<()> {
    match std::fs::remove_file(link) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(iscsi_err(format!("remove {}: {e}", link.display())))
        }
        _ => Ok(()),
    }
}

struct Plugin<'a, N, M> {
    node: &'a N,
    mounter: &'a M,
    pods: &'a Path,
    kubelet_root: &'a Path,
    in_use: &'a InUse,
}

impl<N: Node, M: Mounter> Plugin<'_, N, M> {
    /// Undoes what `marker` stands for, except what other pod volumes use.
    /// The pod's own mount must be gone; the target's lock is held.
    fn release(&self, pod_uid: &str, name: &str, marker: &Marker) -> Result<()> {
        let others = others(self.pods, pod_uid, name)?;
        let key = disk_key(&marker.target);
        let used = others
            .iter()
            .any(|o| o.marker.block == marker.block && disk_key(&o.marker.target) == key);
        if !used {
            if marker.block {
                remove_link(&link_path(self.kubelet_root, &marker.target))?;
            } else {
                self.mounter
                    .unmount_disk(&global_mount(self.kubelet_root, &marker.target))?;
            }
        }
        let targets: Vec<Target> = others.into_iter().map(|o| o.marker.target).collect();
        sessions(self.node, self.kubelet_root).detach(&marker.target, &targets)
    }

    /// Whether another pod has this disk mounted right now. A marker alone is
    /// not enough: after a reboot every pod still has one.
    fn mounted_elsewhere(&self, pod_uid: &str, name: &str, t: &Target) -> Result<bool> {
        Ok(others(self.pods, pod_uid, name)?.iter().any(|o| {
            o.marker.target.same_disk(t)
                && open_dir_path(&self.pods.join(&o.pod).join("volumes"))
                    .is_ok_and(|dir| self.mounter.is_bound(&File::from(dir), &o.name))
        }))
    }

    fn attach(&self, ctx: &SetupCtx<'_>, iv: &IscsiVolume, t: &Target) -> Result<Option<OwnedFd>> {
        let chap = Chap {
            discovery: iv.chap_discovery,
            session: iv.chap_session,
            secrets: &iv.secrets,
            missing: &iv.secrets_error,
        };
        let disk = sessions(self.node, self.kubelet_root).attach(t, chap)?;
        if iv.block {
            link_disk(&link_path(self.kubelet_root, t), &disk)?;
            return Ok(None);
        }
        let dir = global_mount(self.kubelet_root, t);
        self.mounter.mount_disk(iv, &disk, &dir)?;
        let root = open_dir_path(&dir)?;
        // Before the bind: a pod volume that is bound has its ownership.
        if let Some(gid) = iv.fs_group {
            if !self.mounted_elsewhere(ctx.pod_uid, ctx.name, t)? {
                let mut opts = FsGroupOptions::new(gid)
                    .with_policy(fs_group_policy(&iv.fs_group_change_policy));
                opts.read_only = iv.read_only;
                rk_mount::apply_fs_group(&root, &opts).map_err(|e| {
                    iscsi_err(format!("iSCSI volume {:?}: fsGroup {gid}: {e}", ctx.name))
                })?;
            }
        }
        self.mounter.bind(&root, ctx.parent, ctx.name)?;
        pin_staging(ctx.parent, ctx.name).map(Some)
    }

    fn setup(&self, ctx: &SetupCtx<'_>, iv: &IscsiVolume) -> Result<Option<OwnedFd>> {
        validate(iv, ctx.name)?;
        self.in_use.insert(ctx.pod_uid, &iv.unique_name);
        let markers = ctx
            .marker_dir
            .ok_or_else(|| iscsi_err("iSCSI volume marker directory missing"))?;
        let marker = Marker::of(iv);
        let old = Marker::read(markers, ctx.name)?;
        if let Some(old) = old.as_ref().filter(|m| **m != marker) {
            detach_staging_if_mounted(ctx.parent, ctx.name)?;
            let target = lock_target(&old.target.iqn);
            self.release(ctx.pod_uid, ctx.name, old)?;
            remove_marker_file(markers, ctx.name)?;
            drop(target);
        }
        let target = lock_target(&iv.iqn);
        if !iv.block && old.as_ref() == Some(&marker) && self.mounter.is_bound(ctx.parent, ctx.name)
        {
            return pin_staging(ctx.parent, ctx.name).map(Some);
        }
        // Of a pod that has the volume, only what the node already is logged in
        // to is used: after a reboot, another node may have it.
        if !iv.not_attached.is_empty()
            && !(old.as_ref() == Some(&marker)
                && sessions(self.node, self.kubelet_root).logged_in(&marker.target))
        {
            return Err(err(
                ErrorKind::VolumeNotAttached,
                format!(
                    "iSCSI volume {:?} is not attached: {}",
                    ctx.name, iv.not_attached
                ),
            ));
        }
        write_marker_bytes(markers, ctx.name, &marker.encode())?;
        let out = match self.attach(ctx, iv, &marker.target) {
            Err(cause) => {
                let undone = detach_staging_if_mounted(ctx.parent, ctx.name)
                    .and_then(|()| self.release(ctx.pod_uid, ctx.name, &marker))
                    .and_then(|()| remove_marker_file(markers, ctx.name));
                Err(rollback_failure(undone, cause))
            }
            done => done,
        };
        drop(target);
        out
    }

    fn release_pod(&self, markers: &File, pod_uid: &str) -> Result<()> {
        for name in read_marker_names(markers)? {
            let Some(marker) = Marker::read(markers, &name)? else {
                continue;
            };
            let target = lock_target(&marker.target.iqn);
            self.release(pod_uid, &name, &marker)?;
            remove_marker_file(markers, &name)?;
            drop(target);
        }
        self.in_use.remove(pod_uid);
        Ok(())
    }
}

/// Sets up one `iscsi` volume under the pod's stripe lock: the pinned mount,
/// or `None` for a raw block volume ([`device_link`]).
pub(crate) fn setup_locked(ctx: &SetupCtx<'_>, iv: &IscsiVolume) -> Result<Option<OwnedFd>> {
    Plugin {
        node: &KernelNode,
        mounter: &KernelMounter,
        pods: ctx.pods,
        kubelet_root: ctx.kubelet_root,
        in_use: ctx.in_use,
    }
    .setup(ctx, iv)
}

/// Releases every `iscsi` volume of `pod_uid` after its mounts were detached.
/// Idempotent; a failure keeps the marker, so the next try resumes.
pub(crate) fn release_pod(
    dirs: &LocalTeardown<'_>,
    markers: Option<&File>,
    pod_uid: &str,
) -> Result<()> {
    let Some(markers) = markers else {
        dirs.registry.iscsi.remove(pod_uid);
        return Ok(());
    };
    Plugin {
        node: &KernelNode,
        mounter: &KernelMounter,
        pods: dirs.pods_dir,
        kubelet_root: dirs.kubelet_root,
        in_use: &dirs.registry.iscsi,
    }
    .release_pod(markers, pod_uid)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::volumes_iscsi_session::tests::{FakeNode, target};

    /// Mounts in memory: the global mounts and the pods' binds.
    #[derive(Default)]
    struct FakeMounter {
        disks: RefCell<BTreeSet<PathBuf>>,
        binds: RefCell<BTreeSet<PathBuf>>,
        mounts: RefCell<usize>,
        fail_bind: RefCell<bool>,
    }

    fn path_of(parent: &File, name: &str) -> PathBuf {
        std::fs::read_link(proc_fd_path(parent.as_fd()))
            .expect("fd path")
            .join(name)
    }

    impl Mounter for FakeMounter {
        fn mount_disk(&self, _iv: &IscsiVolume, _disk: &Path, dir: &Path) -> Result<()> {
            std::fs::create_dir_all(dir).expect("mkdir");
            if self.disks.borrow_mut().insert(dir.to_owned()) {
                *self.mounts.borrow_mut() += 1;
            }
            Ok(())
        }
        fn unmount_disk(&self, dir: &Path) -> Result<()> {
            self.disks.borrow_mut().remove(dir);
            Ok(())
        }
        fn bind(&self, _dir: &OwnedFd, parent: &File, name: &str) -> Result<()> {
            if *self.fail_bind.borrow() {
                return Err(iscsi_err("injected"));
            }
            drop(ensure_staging_dir(parent, name)?);
            self.binds.borrow_mut().insert(path_of(parent, name));
            Ok(())
        }
        fn is_bound(&self, parent: &File, name: &str) -> bool {
            self.binds.borrow().contains(&path_of(parent, name))
        }
    }

    struct Rig {
        root: tempfile::TempDir,
        node: FakeNode,
        mounter: FakeMounter,
        in_use: InUse,
    }

    impl Rig {
        fn new() -> Self {
            let root = tempfile::tempdir().expect("tempdir");
            std::fs::create_dir_all(root.path().join("pods")).expect("pods");
            Self {
                root,
                node: FakeNode::new(),
                mounter: FakeMounter::default(),
                in_use: InUse::default(),
            }
        }

        fn pod_dirs(&self, pod: &str) -> (File, File) {
            let pod = self.root.path().join("pods").join(pod);
            let open = |sub: &str| {
                let dir = pod.join(sub);
                std::fs::create_dir_all(&dir).expect("mkdir");
                File::open(dir).expect("open")
            };
            (open("volumes"), open(ISCSI_MARKERS_DIR))
        }

        fn with<R>(&self, f: impl FnOnce(&Plugin<'_, FakeNode, FakeMounter>) -> R) -> R {
            let pods = self.root.path().join("pods");
            f(&Plugin {
                node: &self.node,
                mounter: &self.mounter,
                pods: &pods,
                kubelet_root: self.root.path(),
                in_use: &self.in_use,
            })
        }

        fn setup(&self, pod: &str, iv: &IscsiVolume) -> Result<Option<OwnedFd>> {
            let (parent, markers) = self.pod_dirs(pod);
            self.with(|p| {
                p.setup(
                    &SetupCtx {
                        pods: p.pods,
                        kubelet_root: p.kubelet_root,
                        parent: &parent,
                        marker_dir: Some(&markers),
                        pod_uid: pod,
                        name: "data",
                        in_use: p.in_use,
                    },
                    iv,
                )
            })
        }

        /// The kubelet's teardown: the bind goes first, then the release.
        fn teardown(&self, pod: &str) -> Result<()> {
            let (parent, markers) = self.pod_dirs(pod);
            self.mounter
                .binds
                .borrow_mut()
                .remove(&path_of(&parent, "data"));
            self.with(|p| p.release_pod(&markers, pod))
        }

        fn markers(&self) -> usize {
            scan_marker_files(&self.root.path().join("pods"), ISCSI_MARKERS_DIR)
                .expect("scan")
                .len()
        }
    }

    fn volume(lun: i32, block: bool) -> IscsiVolume {
        let t = target(lun);
        IscsiVolume {
            portals: t.portals,
            iqn: t.iqn,
            lun,
            iface: t.iface,
            block,
            unique_name: format!("kubernetes.io/iscsi/disk-{lun}"),
            ..IscsiVolume::default()
        }
    }

    #[test]
    fn markers_round_trip() {
        for block in [false, true] {
            let mut iv = volume(3, block);
            iv.portals.push("[fd00::1]:3260".to_owned());
            iv.initiator = "iqn.2026-01.io.example:pod".to_owned();
            let m = Marker::of(&iv);
            assert_eq!(Marker::parse(&m.encode()), Some(m));
        }
        assert_eq!(Marker::parse(b"v1\0a\0b"), None);
        assert_eq!(Marker::parse(b""), None);
    }

    #[test]
    fn two_pods_share_one_mount_until_the_last_leaves() {
        let rig = Rig::new();
        let iv = volume(0, false);
        assert!(rig.setup("pod-a", &iv).expect("a").is_some());
        assert!(rig.setup("pod-a", &iv).expect("a again").is_some());
        assert!(rig.setup("pod-b", &iv).expect("b").is_some());
        assert_eq!(*rig.mounter.mounts.borrow(), 1);
        assert_eq!(rig.node.count("--login"), 1);

        rig.teardown("pod-a").expect("a leaves");
        assert_eq!(rig.mounter.disks.borrow().len(), 1);
        assert_eq!(rig.node.state().0, 1);
        rig.teardown("pod-b").expect("b leaves");
        assert!(rig.mounter.disks.borrow().is_empty());
        assert_eq!(rig.node.state(), (0, Vec::new()));
        assert_eq!(rig.markers(), 0);
    }

    #[test]
    fn a_failed_setup_leaves_nothing_behind() {
        let rig = Rig::new();
        let iv = volume(0, false);
        *rig.mounter.fail_bind.borrow_mut() = true;
        assert!(rig.setup("pod-a", &iv).is_err());
        assert!(rig.mounter.disks.borrow().is_empty());
        assert_eq!(rig.node.state(), (0, Vec::new()));
        assert_eq!(rig.markers(), 0);

        // It takes nothing from a pod that already runs.
        *rig.mounter.fail_bind.borrow_mut() = false;
        rig.setup("pod-a", &iv).expect("a");
        *rig.mounter.fail_bind.borrow_mut() = true;
        assert!(rig.setup("pod-b", &iv).is_err());
        assert_eq!(rig.mounter.disks.borrow().len(), 1);
        assert_eq!((rig.node.state().0, rig.markers()), (1, 1));
    }

    /// What the node reports, by this kubelet and by the next one.
    fn reported(rig: &Rig) -> (Vec<String>, Vec<String>) {
        let pods = rig.root.path().join("pods");
        let next = InUse::default();
        next.synced(&pods).expect("markers");
        (
            rig.in_use.add_to(Vec::new(), &pods),
            next.add_to(Vec::new(), &pods),
        )
    }

    #[test]
    fn a_volume_is_reported_in_use_and_waits_for_the_controller() {
        for block in [false, true] {
            let rig = Rig::new();
            let mut iv = volume(0, block);
            let name = vec![iv.unique_name.clone()];
            iv.not_attached = "another node".to_owned();
            let e = rig.setup("pod-a", &iv).expect_err("must wait");
            assert_eq!(e.kind(), ErrorKind::VolumeNotAttached);
            assert_eq!(rig.node.count("--login"), 0);
            assert_eq!(rig.markers(), 0);
            // Reported all the same: the controller waits for that.
            assert_eq!(reported(&rig), (name.clone(), Vec::new()));

            iv.not_attached.clear();
            rig.setup("pod-a", &iv).expect("attached");
            assert_eq!(reported(&rig), (name.clone(), name.clone()));
            // A refresh that cannot read the node takes nothing away.
            iv.not_attached = "read node".to_owned();
            rig.setup("pod-a", &iv).expect("still there");
            assert!(rig.setup("pod-b", &iv).is_err());
            rig.teardown("pod-b").expect("never had it");
            assert_eq!(reported(&rig), (name.clone(), name.clone()));

            *rig.node.fail.borrow_mut() = Some("--logout");
            assert!(rig.teardown("pod-a").is_err());
            assert_eq!(reported(&rig).0, name);
            *rig.node.fail.borrow_mut() = None;
            rig.teardown("pod-a").expect("released");
            assert_eq!(reported(&rig), (Vec::new(), Vec::new()));
        }
    }

    #[test]
    fn after_a_reboot_the_controller_is_asked_again() {
        let rig = Rig::new();
        let mut iv = volume(0, true);
        rig.setup("pod-a", &iv).expect("setup");
        rig.node.reboot();
        iv.not_attached = "another node".to_owned();
        assert!(rig.setup("pod-a", &iv).is_err());
        assert_eq!(rig.node.count("--login"), 1);
        assert_eq!(rig.markers(), 1, "still to be released");
        iv.not_attached.clear();
        rig.setup("pod-a", &iv).expect("attached again");
        assert_eq!(rig.node.count("--login"), 2);
    }

    #[test]
    fn a_failed_release_is_resumed() {
        let rig = Rig::new();
        rig.setup("pod-a", &volume(0, false)).expect("setup");
        *rig.node.fail.borrow_mut() = Some("--logout");
        assert!(rig.teardown("pod-a").is_err());
        assert_eq!(rig.markers(), 1);
        *rig.node.fail.borrow_mut() = None;
        rig.teardown("pod-a").expect("retry");
        assert_eq!((rig.node.state().0, rig.markers()), (0, 0));
    }

    #[test]
    fn a_block_volume_is_a_link_that_follows_the_disk() {
        let rig = Rig::new();
        let iv = volume(1, true);
        assert!(rig.setup("pod-a", &iv).expect("setup").is_none());
        let link = device_link(rig.root.path(), &iv);
        let disk = std::fs::read_link(&link).expect("link");
        assert!(disk.ends_with("sd1l1"), "{}", disk.display());
        assert!(rig.mounter.disks.borrow().is_empty(), "never mounted");

        // The next login finds the disk under another name.
        rig.teardown("pod-a").expect("teardown");
        assert!(!link.exists() && std::fs::read_link(&link).is_err());
        rig.setup("pod-a", &iv).expect("again");
        assert!(std::fs::read_link(&link).expect("link").ends_with("sd2l1"));
    }

    #[test]
    fn a_changed_volume_gives_up_the_old_target() {
        let rig = Rig::new();
        rig.setup("pod-a", &volume(0, false)).expect("lun 0");
        let mut other = volume(0, false);
        other.iqn = "iqn.2003-01.io.k8s:e2e.volume-2".to_owned();
        // The fake has no kernel mount for the kubelet to detach.
        rig.mounter.binds.borrow_mut().clear();
        rig.setup("pod-a", &other).expect("other target");
        assert_eq!(rig.node.count("--logout"), 1);
        assert_eq!((rig.node.state().0, rig.markers()), (1, 1));
    }

    #[test]
    fn disk_names_are_plain_and_distinct() {
        let mut a = target(0);
        a.iqn = "iqn.2003-01.io.k8s:../x y".to_owned();
        let key = disk_key(&a);
        assert!(!key.contains(['/', ' ']), "{key}");
        let mut b = a.clone();
        b.iqn = "iqn.2003-01.io.k8s:..-x_y".to_owned();
        assert_ne!(key, disk_key(&b));
        b = a.clone();
        b.portals = vec!["10.0.0.2:3260".to_owned()];
        assert_ne!(key, disk_key(&b));
    }

    #[test]
    fn the_disk_is_mounted_read_only_only_when_its_source_is() {
        let mut iv = volume(0, false);
        iv.read_only = true;
        iv.mount_options = vec!["noatime".to_owned()];
        assert_eq!(mount_options(&iv), "rw,noatime");
        iv.source_read_only = true;
        assert_eq!(mount_options(&iv), "ro,noatime");
    }
}
