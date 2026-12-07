//! `image` volumes (KEP-4639 `ImageVolumeSource`, GA in Kubernetes 1.35):
//! the unpacked layers of an OCI image, mounted **read-only** into the pod.
//!
//! The kubelet resolves the image with its own [`crate::runtime::ImageService`]
//! (`pullPolicy`, `imagePullSecrets`, credential provenance — exactly like a
//! container image), then [`mount_image_volume`] materialises it at
//! `<root>/pods/<uid>/volumes/<name>` as an overlayfs whose lower layers are
//! the image's unpacked layer directories:
//!
//! * **read-only by construction and by flags**: the overlay has no
//!   `upperdir`/`workdir` (the kernel forces `SB_RDONLY`), is mounted
//!   `MS_RDONLY | MS_NOSUID | MS_NODEV`, and those flags are re-read with
//!   `fstatvfs` before the volume is handed out (fail closed). Every
//!   container bind of it is forced read-only as well
//!   ([`crate::volumes::forced_read_only`]), whatever
//!   `volumeMounts[].readOnly` says, so no container can ever write into a
//!   (shared) image layer;
//! * **fd-pinned**: every layer directory and the target directory are
//!   opened `O_PATH | O_DIRECTORY | O_NOFOLLOW` first; the overlay names its
//!   lower layers as `/proc/self/fd/<n>` of those pinned fds and is mounted
//!   onto the target's `/proc/self/fd/<n>` — no path is re-resolved between
//!   check and mount, and a symlink swapped in anywhere is never followed.
//!   The resulting root is re-pinned by name and must be the very mount
//!   (`(st_dev, st_ino)`, an overlayfs mount root) that was just created;
//! * **no propagation**: the mount is made `rprivate` (a submount made
//!   beneath the pods directory never propagates into it, and it never
//!   propagates out); its binds are always `MountPropagation::None`
//!   ([`crate::volumes::validate_mount_propagation`] refuses any propagating
//!   mode on a read-only mount);
//! * **own device**: even a single-layer image is an overlay (stacked on a
//!   kubelet-owned, verified-empty base directory), so the volume never
//!   shares `st_dev` with the pods filesystem — per-pod disk accounting
//!   (which stays on one device) never counts image bytes as pod usage;
//! * **clean teardown**: the pod-deletion pass of
//!   [`crate::volumes::HostVolumeManager`] detaches every mount found in the
//!   pod's volume directory (image layers stay untouched — they are only
//!   ever lower layers) before the directory is removed; the next setup of
//!   a pod whose volume is still mounted (kubelet restart) detaches the old
//!   mount and stacks nothing.

use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::PathBuf;

use rk_mount::rustix;
use rustix::fs::{CWD, FileType, Mode, OFlags, StatVfsMountFlags, fstat, mkdirat, openat};
use rustix::io::Errno;
use rustix::mount::{MountFlags, MountPropagationFlags, UnmountFlags};

use crate::error::{ErrorKind, Result, err};

/// One resolved `image` volume: what [`mount_image_volume`] stacks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImageVolume {
    /// `ImageVolumeSource.reference` as written in the pod spec.
    pub reference: String,
    /// The resolved `imageID` (`repo@sha256:…`).
    pub image_id: String,
    /// Unpacked layer directories, **topmost first** (overlayfs `lowerdir`
    /// order, [`crate::runtime::ImageRef::layers`]).
    pub layers: Vec<PathBuf>,
}

/// Upper bound on the layers of one image volume (the `mount(2)` option
/// string holds one `/proc/self/fd/<n>` per layer and must fit a page;
/// OCI tooling caps images at ~127 layers).
pub const MAX_IMAGE_VOLUME_LAYERS: usize = 128;

/// `OVERLAYFS_SUPER_MAGIC` (`include/uapi/linux/magic.h`).
pub const OVERLAYFS_SUPER_MAGIC: i64 = 0x794c_7630;

/// Kubelet-owned sibling of `<pod>/volumes`: the empty bottom-most lower
/// layer of every image-volume overlay of the pod (overlayfs needs two
/// lower layers without an `upperdir`). Removed with the pod directory.
pub const IMAGE_VOLUME_BASE_DIR: &str = "image-volume-base";

/// How many stale mounts stacked on one image-volume directory (e.g. left
/// by a crashed kubelet) [`mount_image_volume`] detaches before it gives up.
const MAX_STALE_MOUNTS: usize = 8;

/// The `mount(2)` data limit (one page).
const MAX_MOUNT_DATA: usize = 4000;

/// Validates the layer list of an image volume: at least one layer, at most
/// [`MAX_IMAGE_VOLUME_LAYERS`], every one an absolute path.
///
/// # Errors
/// [`ErrorKind::Volume`].
pub fn validate_image_layers(name: &str, layers: &[PathBuf]) -> Result<()> {
    if layers.is_empty() {
        return Err(err(
            ErrorKind::Volume,
            format!("image volume {name:?}: the image has no layers"),
        ));
    }
    if layers.len() > MAX_IMAGE_VOLUME_LAYERS {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "image volume {name:?}: {} layers exceed the supported {MAX_IMAGE_VOLUME_LAYERS}",
                layers.len()
            ),
        ));
    }
    if let Some(bad) = layers.iter().find(|l| !l.is_absolute()) {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "image volume {name:?}: layer path {} is not absolute",
                bad.display()
            ),
        ));
    }
    Ok(())
}

/// `/proc/self/fd/<n>` of a pinned fd.
fn proc_fd(fd: BorrowedFd<'_>) -> String {
    format!("/proc/self/fd/{}", fd.as_raw_fd())
}

/// The overlayfs option string stacking the pinned `lowers` (topmost
/// first) by their `/proc/self/fd/<n>` links.
///
/// # Errors
/// [`ErrorKind::Volume`] when the string would not fit `mount(2)`'s page.
pub fn overlay_lower_data(lowers: &[BorrowedFd<'_>]) -> Result<String> {
    let mut data = String::from("lowerdir=");
    for (i, fd) in lowers.iter().enumerate() {
        if i > 0 {
            data.push(':');
        }
        data.push_str(&proc_fd(*fd));
    }
    if data.len() > MAX_MOUNT_DATA {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "image volume: {} lower layers do not fit one overlay mount",
                lowers.len()
            ),
        ));
    }
    Ok(data)
}

fn sys_err(name: &str, what: &str, e: Errno) -> crate::error::Error {
    err(
        ErrorKind::Volume,
        format!("image volume {name:?}: {what}: {e}"),
    )
}

/// `O_PATH | O_DIRECTORY | O_NOFOLLOW` of `name` beneath `parent`.
fn pin_dir(parent: BorrowedFd<'_>, name: &str) -> core::result::Result<OwnedFd, Errno> {
    openat(
        parent,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

fn dev_ino(fd: BorrowedFd<'_>) -> core::result::Result<(u64, u64), Errno> {
    fstat(fd).map(|st| (st.st_dev, st.st_ino))
}

/// Lazily detaches the mount whose root `fd` pins (by its magic link).
fn detach(fd: BorrowedFd<'_>) -> core::result::Result<(), Errno> {
    rustix::mount::unmount(proc_fd(fd), UnmountFlags::DETACH)
}

/// Opens (creating it `0555` when missing) the pod's
/// [`IMAGE_VOLUME_BASE_DIR`] beneath `pod_dir` and proves it is a real,
/// kubelet-owned, **empty** directory — anything planted in it would show
/// through every image volume of the pod, so a non-empty base fails closed.
///
/// # Errors
/// [`ErrorKind::Volume`].
pub fn open_image_volume_base(pod_dir: &std::fs::File) -> Result<std::fs::File> {
    let name = IMAGE_VOLUME_BASE_DIR;
    match mkdirat(pod_dir, name, Mode::from_raw_mode(0o555)) {
        Ok(()) => {}
        Err(e) if e == Errno::EXIST => {}
        Err(e) => return Err(sys_err(name, "mkdir base layer", e)),
    }
    let fd = openat(
        pod_dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| sys_err(name, "open base layer", e))?;
    let st = fstat(&fd).map_err(|e| sys_err(name, "stat base layer", e))?;
    if st.st_uid != rustix::process::geteuid().as_raw() || st.st_mode & 0o022 != 0 {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "image volume base layer is not kubelet-private (uid {}, mode {:o})",
                st.st_uid,
                st.st_mode & 0o7777
            ),
        ));
    }
    let dir = std::fs::File::from(fd);
    let mut buf = [core::mem::MaybeUninit::<u8>::uninit(); 512];
    let mut it = rustix::fs::RawDir::new(&dir, &mut buf);
    while let Some(entry) = it.next() {
        let entry = entry.map_err(|e| sys_err(name, "read base layer", e))?;
        let n = entry.file_name().to_bytes();
        if n != b"." && n != b".." {
            return Err(err(
                ErrorKind::Volume,
                "image volume base layer is not empty",
            ));
        }
    }
    Ok(dir)
}

/// Mounts the image volume `name` (layers topmost first, `base` = the pod's
/// [`open_image_volume_base`]) read-only at `parent/name` and returns the
/// pinned `O_PATH` handle on its root. See the module documentation for the
/// invariants. Any stale mount already at `parent/name` is detached first;
/// on any failure after the mount, the new mount is detached again (nothing
/// half-verified is ever left attached).
///
/// # Errors
/// [`ErrorKind::Volume`].
pub fn mount_image_volume(
    parent: &std::fs::File,
    base: &std::fs::File,
    name: &str,
    layers: &[PathBuf],
) -> Result<OwnedFd> {
    validate_image_layers(name, layers)?;
    rk_projected::validate_volume_name(name)
        .map_err(|e| err(ErrorKind::Volume, format!("image volume {name:?}: {e}")))?;
    // 1. Pin every lower layer (kubelet image store) before anything else.
    let mut pinned = Vec::with_capacity(layers.len());
    for layer in layers {
        let fd = openat(
            CWD,
            layer.as_path(),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| sys_err(name, &format!("open layer {}", layer.display()), e))?;
        pinned.push(fd);
    }
    let mut lowers: Vec<BorrowedFd<'_>> = pinned.iter().map(AsFd::as_fd).collect();
    lowers.push(base.as_fd());
    let data = overlay_lower_data(&lowers)?;
    // 2. The target directory, with any stale mount stacked on it detached.
    match mkdirat(parent, name, Mode::from_raw_mode(0o755)) {
        Ok(()) => {}
        Err(e) if e == Errno::EXIST => {}
        Err(e) => return Err(sys_err(name, "mkdir", e)),
    }
    let mut target = pin_dir(parent.as_fd(), name).map_err(|e| sys_err(name, "pin target", e))?;
    let mut stale = 0usize;
    while is_mount_root(parent, &target, name)? {
        if stale >= MAX_STALE_MOUNTS {
            return Err(err(
                ErrorKind::Volume,
                format!("image volume {name:?}: too many stale mounts stacked on the volume"),
            ));
        }
        detach(target.as_fd()).map_err(|e| sys_err(name, "detach stale mount", e))?;
        stale += 1;
        target = pin_dir(parent.as_fd(), name).map_err(|e| sys_err(name, "re-pin target", e))?;
    }
    let target_id = dev_ino(target.as_fd()).map_err(|e| sys_err(name, "stat target", e))?;
    // 3. Mount the read-only overlay onto the pinned target.
    let c_data = std::ffi::CString::new(data)
        .map_err(|e| err(ErrorKind::Volume, format!("image volume {name:?}: {e}")))?;
    rustix::mount::mount(
        "overlay",
        proc_fd(target.as_fd()),
        "overlay",
        MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
        Some(c_data.as_c_str()),
    )
    .map_err(|e| sys_err(name, "mount overlay", e))?;
    // 4. Re-pin by name: it must be exactly the overlay just mounted.
    let root = match pin_dir(parent.as_fd(), name) {
        Ok(fd) => fd,
        Err(e) => {
            // Only the kubelet writes beneath its pods directory; should the
            // name be gone anyway, the stale mount is detached by the pod's
            // teardown (every mount in the volume directory) or by the next
            // setup (stale mounts on the target are detached first).
            return Err(sys_err(name, "pin mounted volume", e));
        }
    };
    if let Err(e) = verify_mounted(parent, &root, name, target_id)
        .and_then(|()| {
            rustix::mount::mount_change(
                proc_fd(root.as_fd()),
                MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
            )
            .map_err(|e| sys_err(name, "make mount rprivate", e))
        })
        .and_then(|()| verify_flags(&root, name))
    {
        let _rolled_back = detach(root.as_fd()).is_err();
        return Err(e);
    }
    Ok(root)
}

fn is_mount_root(parent: &std::fs::File, fd: &OwnedFd, name: &str) -> Result<bool> {
    rk_mount::is_mount_root(parent, fd).map_err(|e| {
        err(
            ErrorKind::Volume,
            format!("image volume {name:?}: mount-root check: {e}"),
        )
    })
}

/// `root` (re-pinned at `parent/name`) is an overlayfs mount root that is
/// not the directory `target_id` it was mounted on.
fn verify_mounted(
    parent: &std::fs::File,
    root: &OwnedFd,
    name: &str,
    target_id: (u64, u64),
) -> Result<()> {
    let id = dev_ino(root.as_fd()).map_err(|e| sys_err(name, "stat mounted volume", e))?;
    let ty = fstat(root).map_err(|e| sys_err(name, "stat mounted volume", e))?;
    if id == target_id
        || !is_overlay(root.as_fd())
        || FileType::from_raw_mode(ty.st_mode) != FileType::Directory
        || !is_mount_root(parent, root, name)?
    {
        return Err(err(
            ErrorKind::Volume,
            format!("image volume {name:?}: the mounted volume is not the overlay just created"),
        ));
    }
    Ok(())
}

/// The per-mount flags in effect (`fstatvfs`) carry `ro`, `nosuid` and
/// `nodev` ([`check_image_volume_flags`]).
fn verify_flags(root: &OwnedFd, name: &str) -> Result<()> {
    let vfs = rustix::fs::fstatvfs(root).map_err(|e| sys_err(name, "statvfs", e))?;
    check_image_volume_flags(vfs.f_flag)
        .map_err(|why| err(ErrorKind::Volume, format!("image volume {name:?}: {why}")))
}

/// Pure check of an image volume's effective mount flags: `ST_RDONLY`,
/// `ST_NOSUID` and `ST_NODEV` must all be set.
///
/// # Errors
/// A description of the first missing flag.
pub fn check_image_volume_flags(f: StatVfsMountFlags) -> core::result::Result<(), &'static str> {
    if !f.contains(StatVfsMountFlags::RDONLY) {
        return Err("mount is not read-only");
    }
    if !f.contains(StatVfsMountFlags::NOSUID) {
        return Err("mount is not nosuid");
    }
    if !f.contains(StatVfsMountFlags::NODEV) {
        return Err("mount is not nodev");
    }
    Ok(())
}

/// `true` when `fd` pins the root of an image-volume overlay (diagnostics /
/// tests).
#[must_use]
pub fn is_overlay(fd: BorrowedFd<'_>) -> bool {
    // `f_type`'s width differs per architecture (as in `rk-mount`).
    let Ok(st) = rustix::fs::fstatfs(fd) else {
        return false;
    };
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let f_type = st.f_type as i64;
    f_type == OVERLAYFS_SUPER_MAGIC
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layers_are_validated_before_anything_is_mounted() {
        assert!(validate_image_layers("v", &[]).is_err());
        assert!(validate_image_layers("v", &[PathBuf::from("rel/layer")]).is_err());
        let many: Vec<PathBuf> = (0..=MAX_IMAGE_VOLUME_LAYERS)
            .map(|i| PathBuf::from(format!("/l/{i}")))
            .collect();
        assert!(validate_image_layers("v", &many).is_err());
        assert!(validate_image_layers("v", &many[..MAX_IMAGE_VOLUME_LAYERS]).is_ok());
        assert!(validate_image_layers("v", &[PathBuf::from("/l/0")]).is_ok());
    }

    /// Lower layers are named only by their pinned `/proc/self/fd/<n>`
    /// links, topmost first, and the whole stack fits `mount(2)`'s page.
    #[test]
    fn overlay_data_names_pinned_fds_topmost_first() {
        let a = std::fs::File::open("/").expect("open /");
        let b = std::fs::File::open("/").expect("open /");
        let d = overlay_lower_data(&[a.as_fd(), b.as_fd()]).expect("data");
        assert_eq!(
            d,
            format!(
                "lowerdir=/proc/self/fd/{}:/proc/self/fd/{}",
                a.as_raw_fd(),
                b.as_raw_fd()
            )
        );
        let many: Vec<BorrowedFd<'_>> = (0..=MAX_IMAGE_VOLUME_LAYERS).map(|_| a.as_fd()).collect();
        assert!(overlay_lower_data(&many).is_ok(), "max layers + base fit");
        let too_many: Vec<BorrowedFd<'_>> = (0..400).map(|_| a.as_fd()).collect();
        assert!(overlay_lower_data(&too_many).is_err());
    }

    #[test]
    fn effective_flags_must_be_ro_nosuid_nodev() {
        use StatVfsMountFlags as F;
        assert!(check_image_volume_flags(F::RDONLY | F::NOSUID | F::NODEV).is_ok());
        assert!(check_image_volume_flags(F::NOSUID | F::NODEV).is_err());
        assert!(check_image_volume_flags(F::RDONLY | F::NODEV).is_err());
        assert!(check_image_volume_flags(F::RDONLY | F::NOSUID).is_err());
    }

    /// The base layer must be empty and kubelet-private (fail closed).
    #[test]
    fn base_layer_is_created_empty_and_tampering_fails_closed() {
        let root = std::env::temp_dir().join(format!("rk-imgvol-base-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&root).is_err();
        std::fs::create_dir_all(&root).expect("pod dir");
        let pod = std::fs::File::open(&root).expect("open pod dir");
        let base = open_image_volume_base(&pod).expect("fresh base");
        let st = fstat(&base).expect("stat");
        assert_eq!(st.st_mode & 0o777, 0o555);
        drop(base);
        assert!(open_image_volume_base(&pod).is_ok(), "idempotent");
        let path = root.join(IMAGE_VOLUME_BASE_DIR);
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("chmod");
        std::fs::write(path.join("planted"), b"x").expect("plant");
        assert!(open_image_volume_base(&pod).is_err(), "non-empty base");
        std::fs::remove_file(path.join("planted")).expect("unplant");
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o777))
            .expect("chmod");
        assert!(
            open_image_volume_base(&pod).is_err(),
            "group/world-writable base"
        );
        let _cleanup = std::fs::remove_dir_all(&root).is_err();
    }
}

/// Real mounts (overlayfs, `MNT_DETACH`) in an unprivileged
/// `unshare -Urm` user + mount namespace. `#[ignore]`d like the other
/// mount-namespace tests: it FAILS (never passes vacuously) where such
/// mounts are unavailable. Run with `--include-ignored` (gboat / root).
#[cfg(test)]
mod privileged_tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use rk_api_core::core_v1 as v1;

    use super::*;
    use crate::volumes::{
        HostVolumeManager, VolumeKind, VolumeManager, VolumePlan, container_mounts,
    };

    const CHILD_ENV: &str = "RK_KUBELET_IMAGE_VOLUME_ROOT";
    const TEST: &str =
        "image_volume::privileged_tests::image_volumes_mount_read_only_overlays_and_tear_down";

    fn mounts_at(path: &Path) -> usize {
        let info = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
        let want = path.to_str().expect("utf-8 scratch path");
        info.lines()
            .filter(|l| l.split(' ').nth(4) == Some(want))
            .count()
    }

    fn write(path: &Path, data: &str) {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(path, data).expect("write");
    }

    fn plan(name: &str, layers: Vec<PathBuf>) -> VolumePlan {
        VolumePlan {
            name: name.to_owned(),
            kind: VolumeKind::Image(Box::new(ImageVolume {
                reference: format!("registry.local/{name}:1"),
                image_id: format!("registry.local/{name}@sha256:00"),
                layers,
            })),
        }
    }

    fn vm(sub: &str, propagation: Option<&str>) -> v1::VolumeMount {
        v1::VolumeMount {
            name: "volume".to_owned(),
            mount_path: "/volume".to_owned(),
            sub_path: sub.to_owned(),
            read_only: false,
            mount_propagation: propagation.map(str::to_owned),
            ..v1::VolumeMount::default()
        }
    }

    #[allow(clippy::too_many_lines)]
    fn in_namespace(root: &Path) {
        // `kitten:1.8`-like two-layer image + a single-layer image.
        let (top, base, single) = (
            root.join("layers/top"),
            root.join("layers/base"),
            root.join("layers/single"),
        );
        write(&top.join("file"), "2");
        write(&base.join("dir/file"), "1");
        write(&base.join("file"), "shadowed");
        std::os::unix::fs::symlink("/etc", base.join("escape")).expect("symlink");
        std::os::unix::fs::symlink("../../..", base.join("dir/up")).expect("symlink");
        write(&single.join("only"), "solo");
        let plans = vec![
            plan("volume", vec![top.clone(), base.clone()]),
            plan("single", vec![single.clone()]),
        ];
        let uid = "pod-image-volume";
        let vols_dir = root.join("pods").join(uid).join("volumes");
        let (vol, one) = (vols_dir.join("volume"), vols_dir.join("single"));

        let mgr = HostVolumeManager::new(root, false);
        let v = mgr.setup(uid, &plans).expect("setup");
        assert_eq!(
            v.images,
            BTreeSet::from(["single".to_owned(), "volume".to_owned()])
        );
        assert!(v.kubelet_managed.is_empty() && v.managed.is_empty());
        // Merged, top layer wins; single-layer images work too.
        assert_eq!(
            std::fs::read_to_string(vol.join("dir/file")).expect("r"),
            "1"
        );
        assert_eq!(std::fs::read_to_string(vol.join("file")).expect("r"), "2");
        assert_eq!(
            std::fs::read_to_string(one.join("only")).expect("r"),
            "solo"
        );
        let vols_dev = fstat(std::fs::File::open(&vols_dir).expect("open"))
            .expect("st")
            .st_dev;
        for name in ["volume", "single"] {
            let h = v.handles.get(name).expect("handle");
            assert!(is_overlay(h.as_fd()), "{name} is an overlay");
            let f = rustix::fs::fstatvfs(h.as_fd()).expect("statvfs").f_flag;
            check_image_volume_flags(f).expect("ro,nosuid,nodev");
            assert_ne!(fstat(h.as_fd()).expect("st").st_dev, vols_dev, "own device");
        }
        // Read-only: nothing can be created, changed or removed.
        for (what, r) in [
            ("create", std::fs::write(vol.join("new"), b"x")),
            ("overwrite", std::fs::write(vol.join("file"), b"x")),
            ("remove", std::fs::remove_file(vol.join("dir/file"))),
            ("create single", std::fs::write(one.join("new"), b"x")),
        ] {
            assert_eq!(
                r.expect_err(what).raw_os_error(),
                Some(Errno::ROFS.raw_os_error()),
                "{what}"
            );
        }
        // Every bind is read-only, never atomic-writer, never propagating,
        // and resolves `subPath` without following any symlink.
        let c = v1::Container {
            name: "c".to_owned(),
            volume_mounts: vec![
                vm("", None),
                vm("dir", None),
                vm("escape", None),
                vm("dir/up", None),
            ],
            ..v1::Container::default()
        };
        let mounts =
            container_mounts(&c, &v, &BTreeSet::new(), false, &str::to_owned).expect("mounts");
        for m in &mounts {
            assert!(m.read_only && !m.atomic_writer && !m.create_missing_sub_path);
            assert_eq!(m.propagation, rk_mount::MountPropagation::None);
        }
        let opened: Vec<bool> = mounts.iter().map(|m| m.open_source().is_ok()).collect();
        assert_eq!(
            opened,
            vec![true, true, false, false],
            "symlink subPaths refused"
        );
        for prop in ["HostToContainer", "Bidirectional"] {
            let c = v1::Container {
                volume_mounts: vec![vm("", Some(prop))],
                ..v1::Container::default()
            };
            assert!(
                container_mounts(&c, &v, &BTreeSet::new(), false, &str::to_owned).is_err(),
                "{prop} on an image volume"
            );
        }
        // Idempotent re-setup reuses the very mounts (nothing stacked).
        let id = |v: &crate::volumes::PodVolumes| {
            dev_ino(v.handles.get("volume").expect("h").as_fd()).expect("id")
        };
        let again = mgr.setup(uid, &plans).expect("re-setup");
        assert_eq!(id(&again), id(&v));
        assert_eq!((mounts_at(&vol), mounts_at(&one)), (1, 1));
        // A restarted kubelet (no cache) replaces the stale mounts in place.
        let restarted = HostVolumeManager::new(root, false);
        let fresh = restarted.setup(uid, &plans).expect("restart setup");
        assert_eq!((mounts_at(&vol), mounts_at(&one)), (1, 1));
        assert_eq!(std::fs::read_to_string(vol.join("file")).expect("r"), "2");
        assert!(is_overlay(fresh.handles.get("volume").expect("h").as_fd()));
        // Pod deletion detaches both mounts and removes the pod directory;
        // the image layers are untouched.
        drop((v, again, fresh));
        restarted.teardown(uid).expect("teardown");
        assert_eq!((mounts_at(&vol), mounts_at(&one)), (0, 0));
        assert!(!root.join("pods").join(uid).exists());
        assert_eq!(std::fs::read_to_string(top.join("file")).expect("r"), "2");
        assert_eq!(
            std::fs::read_to_string(base.join("dir/file")).expect("r"),
            "1"
        );
        assert_eq!(
            std::fs::read_to_string(single.join("only")).expect("r"),
            "solo"
        );
        // A layer swapped for a symlink is never followed (fail closed).
        std::fs::rename(&single, root.join("layers/moved")).expect("mv");
        std::os::unix::fs::symlink(root.join("layers/moved"), &single).expect("symlink");
        assert!(mgr.setup(uid, &plans).is_err(), "symlinked layer refused");
        restarted.teardown(uid).expect("teardown after refusal");
        assert_eq!(mounts_at(&vol), 0, "nothing left mounted");
    }

    #[test]
    #[ignore = "requires CAP_SYS_ADMIN / userns mount"]
    fn image_volumes_mount_read_only_overlays_and_tear_down() {
        use std::process::{Command, Stdio};
        if let Some(root) = std::env::var_os(CHILD_ENV) {
            in_namespace(Path::new(&root));
            return;
        }
        let root = std::env::temp_dir().join(format!("rk-kubelet-imgvol-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&root).is_err();
        std::fs::create_dir_all(&root).expect("scratch root");
        let probe = Command::new("unshare")
            .args(["-Urm", "mount", "-t", "tmpfs", "rk-probe"])
            .arg(&root)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !probe.is_ok_and(|s| s.success()) {
            let _cleanup = std::fs::remove_dir_all(&root).is_err();
            panic!("no mount in an unprivileged `unshare -Urm` (run where it is allowed)");
        }
        let out = Command::new("unshare")
            .args(["-Urm", "--"])
            .arg(std::env::current_exe().expect("current_exe"))
            .args([
                "--exact",
                TEST,
                "--include-ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, &root)
            .output()
            .expect("spawn unshare");
        let _cleanup = std::fs::remove_dir_all(&root).is_err();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains("1 passed"), "child ran the test: {stdout}");
    }
}
