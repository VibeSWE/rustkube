//! `image` volumes (KEP-4639 `ImageVolumeSource`, GA in Kubernetes 1.35):
//! the unpacked layers of an OCI image, mounted **read-only** into the pod.
//!
//! The kubelet resolves the image with its own [`crate::runtime::ImageService`]
//! (`pullPolicy`, `imagePullSecrets`, credential provenance — exactly like a
//! container image), then [`mount_image_volume`] materialises it at
//! `<root>/pods/<uid>/volumes/<name>` as an overlayfs whose lower layers are
//! the image's unpacked layer directories in the kubelet image store:
//!
//! * **trusted, fd-relative resolution**: every layer must be a
//!   `layers/sha256/<diff_id>/rootfs` directory of the configured image
//!   store and is opened component by component beneath the pinned store
//!   root (`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`); the pod's
//!   directories are pinned the same way beneath the pinned pods root, so
//!   no symlink anywhere is ever followed;
//! * **overlayfs-compatible layers only**: a layer whose generation-coupled
//!   `meta.json` records fallback `.wh.*` whiteouts (an unprivileged unpack
//!   overlayfs would show as plain files, resurrecting deleted content) is
//!   refused — on a fresh pull and on cache reuse alike, since the check is
//!   made on the pinned layer directory at mount time;
//! * **claimed, then shielded**: the name is recorded as an image volume
//!   ([`ImageVolumeRecord::claim`]) before anything is mounted on it; the
//!   kubelet-owned `0700` volume directory is then self-bound
//!   (`open_tree(OPEN_TREE_CLONE)`) as a **private shield** — recorded
//!   before the attach, made `MS_PRIVATE` right after it — and overlays are
//!   only ever attached below that shield, so their `move_mount` can never
//!   propagate peer copies into a shared host mount group;
//! * **verified before publication**: the overlay is built with the mount
//!   API (`fsopen("overlay")` + `fsconfig` with the pinned layer fds —
//!   falling back to `/proc/self/fd` strings and then a legacy `lowerdir=`
//!   on `EINVAL` / `EOPNOTSUPP`, e.g. Linux 6.1 — +
//!   `fsmount(MOUNT_ATTR_RDONLY | NOSUID | NODEV)`), has no
//!   `upperdir`/`workdir` (the kernel forces `SB_RDONLY`), and is verified
//!   on the still-detached mount fd (overlayfs, `ro,nosuid,nodev` via
//!   `fstatvfs`) before `move_mount` attaches it onto the pinned shield,
//!   then re-verified as the top mount. Any failure detaches it again —
//!   only after re-verifying it is the current top mount; a failing
//!   rollback is reported with the cause, never discarded;
//! * **kubelet-owned mounts only**: an [`ImageVolumeRecord`] (mount IDs and
//!   root `(st_dev, st_ino)` of the shield and the overlay, reference,
//!   image ID and layers) is written atomically to the kubelet-private
//!   `<pod>/image-volumes/<name>` BEFORE each mount is published. Warm
//!   re-setup, adoption after a kubelet restart and pod deletion only ever
//!   touch the CURRENT top mount when it is exactly a recorded one (and
//!   unmount it through that pinned fd, never by path); any other mount
//!   found on an image volume — even on a claimed name the kubelet never
//!   mounted — is refused and never detached (fail closed);
//! * **one generation per pod UID**: a recorded mount is adopted by the next
//!   setup (kubelet restart) instead of being re-pulled and replaced, the
//!   record survives the node-shutdown release, and its manifest / layer
//!   digests are image-GC roots until the pod directory is gone;
//! * **own device**: even a single-layer image is an overlay (stacked on a
//!   kubelet-owned, verified-empty base directory), so the volume never
//!   shares `st_dev` with the pods filesystem — per-pod disk accounting
//!   never counts image bytes as pod usage;
//! * **read-only binds**: every container bind of it is forced read-only,
//!   resolves `subPath` without following any symlink and never propagates
//!   ([`crate::volumes::container_mounts`]).

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use rk_mount::rustix;
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, StatVfsMountFlags, fstat, mkdirat, openat, renameat, unlinkat,
};
use rustix::io::Errno;
use rustix::mount::{
    FsMountFlags, FsOpenFlags, MountAttrFlags, MountPropagationFlags, MoveMountFlags, UnmountFlags,
};

use crate::error::{Error, ErrorKind, Result, err};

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

/// Upper bound on the layers of one image volume (OCI tooling caps images
/// at ~127 layers).
pub const MAX_IMAGE_VOLUME_LAYERS: usize = 128;

/// `OVERLAYFS_SUPER_MAGIC` (`include/uapi/linux/magic.h`).
pub const OVERLAYFS_SUPER_MAGIC: i64 = 0x794c_7630;

/// Kubelet-owned sibling of `<pod>/volumes`: the empty bottom-most lower
/// layer of every image-volume overlay of the pod (overlayfs needs two
/// lower layers without an `upperdir`). Removed with the pod directory.
pub const IMAGE_VOLUME_BASE_DIR: &str = "image-volume-base";

/// Kubelet-private (`0700`) sibling of `<pod>/volumes` holding one
/// [`ImageVolumeRecord`] per mounted image volume. Removed with the pod
/// directory.
pub const IMAGE_VOLUME_RECORDS_DIR: &str = "image-volumes";

/// First line of every encoded [`ImageVolumeRecord`].
const RECORD_HEADER: &str = "rustkube-image-volume v2";

/// Largest record file read back.
const MAX_RECORD_BYTES: u64 = 64 * 1024;

/// Largest layer `meta.json` read back.
const MAX_LAYER_META_BYTES: u64 = 4096;

/// `fsconfig(FSCONFIG_SET_STRING)` copies at most 256 bytes (NUL included).
const FSCONFIG_STRING_MAX: usize = 255;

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

/// The `diff_id` hex of a `rustkube-oci` layer rootfs path: only plain
/// components (never `.` / `..`), the last four exactly
/// `layers/sha256/<64 lower-case hex>/rootfs`.
#[must_use]
pub fn layer_hex(layer: &Path) -> Option<&str> {
    if layer
        .components()
        .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return None;
    }
    let mut it = layer.components().rev();
    let (
        Some(Component::Normal(rootfs)),
        Some(Component::Normal(hex)),
        Some(Component::Normal(algo)),
        Some(Component::Normal(layers)),
    ) = (it.next(), it.next(), it.next(), it.next())
    else {
        return None;
    };
    if rootfs != "rootfs" || algo != "sha256" || layers != "layers" {
        return None;
    }
    let hex = hex.to_str()?;
    (hex.len() == 64 && hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))).then_some(hex)
}

/// The `diff_id` hex of `layer` when it is a layer rootfs of the image store
/// rooted at `store_root` (exactly `<store_root>/layers/sha256/<hex>/rootfs`).
#[must_use]
pub fn store_layer_hex<'a>(store_root: &Path, layer: &'a Path) -> Option<&'a str> {
    let rel = layer.strip_prefix(store_root).ok()?;
    if rel.components().count() != 4 {
        return None;
    }
    layer_hex(rel)
}

/// Image-GC roots of `v`: its reference, its image ID (manifest digest) and
/// the `sha256:<diff_id>` of every layer it stacks. Every layer must be a
/// strict layer path ([`layer_hex`]) — of the configured image store
/// `store_root` when given ([`store_layer_hex`]).
///
/// # Errors
/// [`ErrorKind::Volume`] when any layer is not: the caller then skips image
/// GC altogether (fail closed — a root is never silently dropped).
pub fn gc_roots(v: &ImageVolume, store_root: Option<&Path>) -> Result<Vec<String>> {
    let mut out: Vec<String> = [&v.reference, &v.image_id]
        .into_iter()
        .filter(|s| !s.is_empty())
        .cloned()
        .collect();
    for l in &v.layers {
        let hex = match store_root {
            Some(root) => store_layer_hex(root, l),
            None => layer_hex(l),
        };
        let Some(hex) = hex else {
            return Err(err(
                ErrorKind::Volume,
                format!(
                    "image volume record of {:?}: layer {} is not an image-store layer",
                    v.reference,
                    l.display()
                ),
            ));
        };
        out.push(format!("sha256:{hex}"));
    }
    Ok(out)
}

/// `/proc/self/fd/<n>` of a pinned fd.
fn proc_fd(fd: BorrowedFd<'_>) -> String {
    format!("/proc/self/fd/{}", fd.as_raw_fd())
}

fn sys_err(name: &str, what: &str, e: Errno) -> Error {
    err(
        ErrorKind::Volume,
        format!("image volume {name:?}: {what}: {e}"),
    )
}

fn dev_ino(fd: BorrowedFd<'_>) -> core::result::Result<(u64, u64), Errno> {
    fstat(fd).map(|st| (st.st_dev, st.st_ino))
}

/// Lazily detaches the mount whose root `fd` pins, through its magic link
/// (the pinned mount itself; no path is resolved again). Image volumes only
/// ever call it on a top mount just re-pinned and verified
/// ([`release_image_volume`]).
///
/// # Errors
/// The `umount2(2)` errno.
pub fn detach_fd(fd: BorrowedFd<'_>) -> core::result::Result<(), Errno> {
    rustix::mount::unmount(proc_fd(fd), UnmountFlags::DETACH)
}

/// The kubelet's ownership record of image volume `name`, kept in
/// `<pod>/`[`IMAGE_VOLUME_RECORDS_DIR`]`/<name>`. It is written as a bare
/// **claim** (no mount IDs) before anything is mounted on the name, then
/// updated BEFORE each kubelet mount becomes reachable: first the private
/// **shield** (a self-bind of the `0700` volume directory, made
/// `MS_PRIVATE` before anything is attached below it), then the overlay
/// stacked on the shield's root. A mount ID of `0` means "none".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImageVolumeRecord {
    /// The resolved image generation the overlay stacks.
    pub volume: ImageVolume,
    /// Mount ID (`statx(STATX_MNT_ID)`) of the overlay (`0`: none).
    pub mount_id: u64,
    /// `st_dev` of the overlay root.
    pub dev: u64,
    /// `st_ino` of the overlay root.
    pub ino: u64,
    /// Mount ID of the private shield bind (`0`: none).
    pub shield_id: u64,
    /// `st_dev` of the shield root (the volume directory).
    pub shield_dev: u64,
    /// `st_ino` of the shield root.
    pub shield_ino: u64,
}

fn record_field<'a>(line: Option<&'a str>, key: &str) -> Option<&'a str> {
    line?.strip_prefix(key)?.strip_prefix(' ')
}

/// A record field value: non-empty, without any line break.
fn clean_field(s: &str) -> bool {
    !s.is_empty() && !s.contains(['\n', '\r'])
}

impl ImageVolumeRecord {
    /// A bare claim of `volume` (nothing kubelet-owned mounted yet).
    #[must_use]
    pub fn claim(volume: ImageVolume) -> Self {
        Self {
            volume,
            ..Self::default()
        }
    }

    /// This record without its overlay (detached).
    #[must_use]
    pub fn without_overlay(&self) -> Self {
        Self {
            mount_id: 0,
            dev: 0,
            ino: 0,
            ..self.clone()
        }
    }

    /// This record without its shield (detached).
    #[must_use]
    pub fn without_shield(&self) -> Self {
        Self {
            shield_id: 0,
            shield_dev: 0,
            shield_ino: 0,
            ..self.clone()
        }
    }

    /// Whether an overlay is recorded as attached.
    #[must_use]
    pub const fn has_overlay(&self) -> bool {
        self.mount_id != 0
    }

    /// Line-based encoding (`None` when a field cannot be represented:
    /// empty, non-UTF-8, containing a line break, or a layer that is not a
    /// strict layer path).
    #[must_use]
    pub fn encode(&self) -> Option<String> {
        let v = &self.volume;
        if !clean_field(&v.reference) || !clean_field(&v.image_id) || v.layers.is_empty() {
            return None;
        }
        let mut lines = vec![
            RECORD_HEADER.to_owned(),
            format!("reference {}", v.reference),
            format!("image_id {}", v.image_id),
            format!("mount_id {}", self.mount_id),
            format!("dev {}", self.dev),
            format!("ino {}", self.ino),
            format!("shield_id {}", self.shield_id),
            format!("shield_dev {}", self.shield_dev),
            format!("shield_ino {}", self.shield_ino),
        ];
        for l in &v.layers {
            layer_hex(l)?;
            let l = l.to_str().filter(|l| clean_field(l))?;
            lines.push(format!("layer {l}"));
        }
        let mut out = lines.join("\n");
        out.push('\n');
        Some(out)
    }

    /// Strict inverse of [`Self::encode`] (`None` for anything else —
    /// including any layer that is not a strict, absolute layer path).
    #[must_use]
    pub fn decode(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        if lines.next()? != RECORD_HEADER {
            return None;
        }
        let reference = record_field(lines.next(), "reference")?.to_owned();
        let image_id = record_field(lines.next(), "image_id")?.to_owned();
        let mut num = |key: &str| record_field(lines.next(), key)?.parse::<u64>().ok();
        let (mount_id, dev, ino) = (num("mount_id")?, num("dev")?, num("ino")?);
        let (shield_id, shield_dev, shield_ino) =
            (num("shield_id")?, num("shield_dev")?, num("shield_ino")?);
        let mut layers = Vec::new();
        for l in lines {
            let layer = PathBuf::from(record_field(Some(l), "layer")?);
            layer_hex(&layer)?;
            layers.push(layer);
        }
        if !clean_field(&reference)
            || !clean_field(&image_id)
            || validate_image_layers("record", &layers).is_err()
        {
            return None;
        }
        Some(Self {
            volume: ImageVolume {
                reference,
                image_id,
                layers,
            },
            mount_id,
            dev,
            ino,
            shield_id,
            shield_dev,
            shield_ino,
        })
    }
}

/// Reads the record of image volume `name` from the pinned records
/// directory: `Ok(None)` when there is none. The record must be a regular
/// kubelet-owned file that no group / other may write (never a symlink),
/// and must decode strictly — anything else fails closed.
///
/// # Errors
/// [`ErrorKind::Volume`].
pub fn read_record(records: &std::fs::File, name: &str) -> Result<Option<ImageVolumeRecord>> {
    rk_projected::validate_volume_name(name)
        .map_err(|e| err(ErrorKind::Volume, format!("image volume {name:?}: {e}")))?;
    let fd = match openat(
        records,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(e) if e == Errno::NOENT => return Ok(None),
        Err(e) => return Err(sys_err(name, "open record", e)),
    };
    let st = fstat(&fd).map_err(|e| sys_err(name, "stat record", e))?;
    let size_ok = u64::try_from(st.st_size).is_ok_and(|n| n <= MAX_RECORD_BYTES);
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != rustix::process::geteuid().as_raw()
        || st.st_mode & 0o022 != 0
        || !size_ok
    {
        return Err(err(
            ErrorKind::Volume,
            format!("image volume {name:?}: the record is not a kubelet-private file"),
        ));
    }
    let mut text = String::new();
    std::fs::File::from(fd)
        .take(MAX_RECORD_BYTES)
        .read_to_string(&mut text)
        .map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("image volume {name:?}: read record: {e}"),
            )
        })?;
    ImageVolumeRecord::decode(&text).map(Some).ok_or_else(|| {
        err(
            ErrorKind::Volume,
            format!("image volume {name:?}: the record is corrupt"),
        )
    })
}

/// Atomically (exclusive temp file, `fsync`, `rename`, directory `fsync`)
/// writes the record of image volume `name`.
///
/// # Errors
/// [`ErrorKind::Volume`].
pub fn write_record(records: &std::fs::File, name: &str, rec: &ImageVolumeRecord) -> Result<()> {
    rk_projected::validate_volume_name(name)
        .map_err(|e| err(ErrorKind::Volume, format!("image volume {name:?}: {e}")))?;
    // Pod volume names are DNS labels: a leading '.' is reserved for temp
    // files (and skipped by [`read_records`], so it could never be a root).
    if name.starts_with('.') {
        return Err(err(
            ErrorKind::Volume,
            format!("image volume {name:?}: not a DNS-label volume name"),
        ));
    }
    let text = rec.encode().ok_or_else(|| {
        err(
            ErrorKind::Volume,
            format!("image volume {name:?}: the record cannot be encoded"),
        )
    })?;
    let tmp = format!(".{name}.tmp");
    match unlinkat(records, tmp.as_str(), AtFlags::empty()) {
        Ok(()) => {}
        Err(e) if e == Errno::NOENT => {}
        Err(e) => return Err(sys_err(name, "remove stale record temp", e)),
    }
    let fd = openat(
        records,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| sys_err(name, "create record", e))?;
    let mut f = std::fs::File::from(fd);
    f.write_all(text.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("image volume {name:?}: write record: {e}"),
            )
        })?;
    drop(f);
    renameat(records, tmp.as_str(), records, name)
        .map_err(|e| sys_err(name, "publish record", e))?;
    rustix::fs::fsync(records).map_err(|e| sys_err(name, "fsync records", e))
}

/// Removes the record of image volume `name` (idempotent).
///
/// # Errors
/// [`ErrorKind::Volume`].
pub fn remove_record(records: &std::fs::File, name: &str) -> Result<()> {
    rk_projected::validate_volume_name(name)
        .map_err(|e| err(ErrorKind::Volume, format!("image volume {name:?}: {e}")))?;
    match unlinkat(records, name, AtFlags::empty()) {
        Ok(()) => rustix::fs::fsync(records).map_err(|e| sys_err(name, "fsync records", e)),
        Err(e) if e == Errno::NOENT => Ok(()),
        Err(e) => Err(sys_err(name, "remove record", e)),
    }
}

/// Every record in the pinned records directory, by volume name (temp files
/// are skipped; any unreadable entry fails the whole read — fail closed).
///
/// # Errors
/// [`ErrorKind::Volume`].
pub fn read_records(records: &std::fs::File) -> Result<BTreeMap<String, ImageVolumeRecord>> {
    // A fresh open file description: enumeration always starts at offset 0.
    let dir = openat(
        records,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| sys_err(IMAGE_VOLUME_RECORDS_DIR, "open records", e))?;
    let mut buf = [core::mem::MaybeUninit::<u8>::uninit(); 4096];
    let mut it = rustix::fs::RawDir::new(&dir, &mut buf);
    let mut out = BTreeMap::new();
    while let Some(entry) = it.next() {
        let entry = entry.map_err(|e| sys_err(IMAGE_VOLUME_RECORDS_DIR, "read records", e))?;
        let raw = entry.file_name().to_bytes();
        if raw.first() == Some(&b'.') {
            continue;
        }
        let Ok(name) = core::str::from_utf8(raw) else {
            return Err(err(
                ErrorKind::Volume,
                "image volume records: a non-UTF-8 entry",
            ));
        };
        if let Some(rec) = read_record(records, name)? {
            out.insert(name.to_owned(), rec);
        }
    }
    Ok(out)
}

/// Whether `fd` pins the root of exactly the overlay mount `rec` records:
/// same (non-zero) mount ID, same root `(st_dev, st_ino)`, overlayfs, and
/// still `ro,nosuid,nodev`.
#[must_use]
pub fn record_matches_mount(fd: BorrowedFd<'_>, rec: &ImageVolumeRecord) -> bool {
    rec.mount_id != 0
        && rk_mount::mount_id(fd).ok() == Some(rec.mount_id)
        && dev_ino(fd).ok() == Some((rec.dev, rec.ino))
        && is_overlay(fd)
        && rustix::fs::fstatvfs(fd).is_ok_and(|v| check_image_volume_flags(v.f_flag).is_ok())
}

/// Whether `fd` pins the root of exactly the private shield bind `rec`
/// records (same non-zero mount ID and root identity).
#[must_use]
pub fn record_matches_shield(fd: BorrowedFd<'_>, rec: &ImageVolumeRecord) -> bool {
    rec.shield_id != 0
        && rk_mount::mount_id(fd).ok() == Some(rec.shield_id)
        && dev_ino(fd).ok() == Some((rec.shield_dev, rec.shield_ino))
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

/// Opens the layer rootfs `layer` beneath the pinned image store `store`
/// (configured at `store_root`): `layer` must be exactly
/// `<store_root>/layers/sha256/<diff_id>/rootfs`, every component is
/// resolved beneath `store` without following any symlink, and the layer's
/// generation-coupled `meta.json` must prove an overlayfs-compatible unpack
/// (no fallback `.wh.*` whiteouts). Returns an `O_RDONLY | O_DIRECTORY` fd
/// of the rootfs.
///
/// # Errors
/// [`ErrorKind::Volume`].
pub fn open_store_layer(
    store: &std::fs::File,
    store_root: &Path,
    name: &str,
    layer: &Path,
) -> Result<OwnedFd> {
    let Some(hex) = store_layer_hex(store_root, layer) else {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "image volume {name:?}: layer {} is not a layer of the kubelet image store {}",
                layer.display(),
                store_root.display()
            ),
        ));
    };
    let layer_dir = open_layer_part(
        store.as_fd(),
        &format!("layers/sha256/{hex}"),
        OFlags::RDONLY | OFlags::DIRECTORY,
        name,
        hex,
    )?;
    let meta = open_layer_part(
        layer_dir.as_fd(),
        "meta.json",
        OFlags::RDONLY | OFlags::NONBLOCK,
        name,
        hex,
    )?;
    let st = fstat(&meta).map_err(|e| sys_err(name, "stat layer meta.json", e))?;
    let size_ok = u64::try_from(st.st_size).is_ok_and(|n| n <= MAX_LAYER_META_BYTES);
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || !size_ok {
        return Err(err(
            ErrorKind::Volume,
            format!("image volume {name:?}: layer sha256:{hex} has no valid meta.json"),
        ));
    }
    let mut raw = Vec::new();
    std::fs::File::from(meta)
        .take(MAX_LAYER_META_BYTES)
        .read_to_end(&mut raw)
        .map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("image volume {name:?}: read layer sha256:{hex} meta.json: {e}"),
            )
        })?;
    let Some(meta) = rustkube_oci::store::LayerMeta::from_json_slice(&raw) else {
        return Err(err(
            ErrorKind::Volume,
            format!("image volume {name:?}: layer sha256:{hex} meta.json is malformed"),
        ));
    };
    if meta.has_fallback_whiteouts {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "image volume {name:?}: layer sha256:{hex} was unpacked with fallback `.wh.*` whiteouts, which overlayfs does not honour (refused)"
            ),
        ));
    }
    open_layer_part(
        layer_dir.as_fd(),
        "rootfs",
        OFlags::RDONLY | OFlags::DIRECTORY,
        name,
        hex,
    )
}

/// `rel` beneath `dir` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`).
fn open_layer_part(
    dir: BorrowedFd<'_>,
    rel: &str,
    flags: OFlags,
    name: &str,
    hex: &str,
) -> Result<OwnedFd> {
    rk_mount::open_beneath_no_symlinks(dir, rel, flags | OFlags::CLOEXEC).map_err(|e| {
        err(
            ErrorKind::Volume,
            format!("image volume {name:?}: open layer sha256:{hex} {rel}: {e}"),
        )
    })
}

/// The legacy single-string `lowerdir=` value naming `lowers` (topmost
/// first) by their `/proc/self/fd/<n>` links, when it fits one
/// `fsconfig` string (kernels before per-layer `lowerdir+`).
#[must_use]
pub fn legacy_lower_list(lowers: &[BorrowedFd<'_>]) -> Option<String> {
    let list = lowers
        .iter()
        .map(|fd| proc_fd(*fd))
        .collect::<Vec<_>>()
        .join(":");
    (list.len() <= FSCONFIG_STRING_MAX).then_some(list)
}

/// How the lower layers are handed to overlayfs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LowerSpec {
    /// `lowerdir+` with `FSCONFIG_SET_FD` (Linux >= 6.13): no path at all.
    Fds,
    /// `lowerdir+` with one `/proc/self/fd/<n>` string per layer (>= 6.8).
    ProcPaths,
    /// One `lowerdir=` string (older kernels, short stacks only).
    Legacy,
}

/// The overlay-creation step that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OverlayStep {
    /// `fsconfig` of the lower layers (`FSCONFIG_SET_FD` / `_SET_STRING`).
    Lowers,
    /// `fsconfig(FSCONFIG_CMD_CREATE)`.
    Create,
    /// `fsmount`.
    Mount,
}

impl OverlayStep {
    const fn what(self, how: LowerSpec) -> &'static str {
        match (self, how) {
            (Self::Lowers, LowerSpec::Fds) => "fsconfig(lowerdir+, FSCONFIG_SET_FD)",
            (Self::Lowers, LowerSpec::ProcPaths) => "fsconfig(lowerdir+)",
            (Self::Lowers, LowerSpec::Legacy) => "fsconfig(lowerdir)",
            (Self::Create, _) => "fsconfig(FSCONFIG_CMD_CREATE)",
            (Self::Mount, _) => "fsmount",
        }
    }
}

/// Whether `e` at `step` means "this kernel does not support the `how`
/// form": retry with the next form on a fresh context. Linux 6.1's
/// overlayfs has no `fs_context` of its own (legacy monolithic options):
/// `FSCONFIG_SET_FD` is refused with `EINVAL`, and an unknown `lowerdir+`
/// string only fails at `FSCONFIG_CMD_CREATE`; `EOPNOTSUPP` is treated
/// alike. The legacy form is the last one, and `fsmount` errors are real.
fn lower_form_unsupported(how: LowerSpec, step: OverlayStep, e: Errno) -> bool {
    how != LowerSpec::Legacy
        && step != OverlayStep::Mount
        && (e == Errno::INVAL || e == Errno::OPNOTSUPP)
}

fn configure_lowers(
    fs: &OwnedFd,
    how: LowerSpec,
    lowers: &[BorrowedFd<'_>],
) -> core::result::Result<(), Errno> {
    match how {
        LowerSpec::Fds => {
            for fd in lowers {
                rustix::mount::fsconfig_set_fd(fs, "lowerdir+", *fd)?;
            }
            Ok(())
        }
        LowerSpec::ProcPaths => {
            for fd in lowers {
                rustix::mount::fsconfig_set_string(fs, "lowerdir+", proc_fd(*fd).as_str())?;
            }
            Ok(())
        }
        LowerSpec::Legacy => {
            let list = legacy_lower_list(lowers).ok_or(Errno::NAMETOOLONG)?;
            rustix::mount::fsconfig_set_string(fs, "lowerdir", list.as_str())
        }
    }
}

/// A new, still **detached** read-only overlay mount (`fsmount` fd) stacking
/// `lowers` (topmost first), with `MOUNT_ATTR_RDONLY | NOSUID | NODEV`.
fn new_overlay(name: &str, lowers: &[BorrowedFd<'_>]) -> Result<OwnedFd> {
    let mut last = Errno::INVAL;
    for how in [LowerSpec::Fds, LowerSpec::ProcPaths, LowerSpec::Legacy] {
        let fs = rustix::mount::fsopen("overlay", FsOpenFlags::FSOPEN_CLOEXEC)
            .map_err(|e| sys_err(name, "fsopen(overlay)", e))?;
        let created = configure_lowers(&fs, how, lowers)
            .map_err(|e| (OverlayStep::Lowers, e))
            .and_then(|()| {
                rustix::mount::fsconfig_create(&fs).map_err(|e| (OverlayStep::Create, e))
            });
        match created {
            Ok(()) => {}
            // Not supported by this kernel: a fresh context, the next form.
            Err((step, e)) if lower_form_unsupported(how, step, e) => {
                last = e;
                continue;
            }
            Err((step, e)) => return Err(sys_err(name, step.what(how), e)),
        }
        return rustix::mount::fsmount(
            &fs,
            FsMountFlags::FSMOUNT_CLOEXEC,
            MountAttrFlags::MOUNT_ATTR_RDONLY
                | MountAttrFlags::MOUNT_ATTR_NOSUID
                | MountAttrFlags::MOUNT_ATTR_NODEV,
        )
        .map_err(|e| sys_err(name, OverlayStep::Mount.what(how), e));
    }
    Err(sys_err(name, "configure overlay lower layers", last))
}

/// `fd` pins an overlayfs directory root whose effective flags are
/// `ro,nosuid,nodev`.
fn verify_overlay_root(fd: BorrowedFd<'_>, name: &str) -> Result<()> {
    let st = fstat(fd).map_err(|e| sys_err(name, "stat overlay", e))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory || !is_overlay(fd) {
        return Err(err(
            ErrorKind::Volume,
            format!("image volume {name:?}: the new mount is not an overlayfs directory"),
        ));
    }
    let vfs = rustix::fs::fstatvfs(fd).map_err(|e| sys_err(name, "statvfs", e))?;
    check_image_volume_flags(vfs.f_flag)
        .map_err(|why| err(ErrorKind::Volume, format!("image volume {name:?}: {why}")))
}

/// Pins the current top of `volumes/name` (`O_PATH`, beneath, no symlink
/// anywhere).
fn pin_target(volumes: &std::fs::File, name: &str) -> Result<OwnedFd> {
    rk_mount::open_beneath_no_symlinks(
        volumes,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
    )
    .map_err(|e| {
        err(
            ErrorKind::Volume,
            format!("image volume {name:?}: pin target: {e}"),
        )
    })
}

fn is_mount_root(parent: &std::fs::File, fd: &OwnedFd, name: &str) -> Result<bool> {
    rk_mount::is_mount_root(parent, fd).map_err(|e| {
        err(
            ErrorKind::Volume,
            format!("image volume {name:?}: mount-root check: {e}"),
        )
    })
}

fn foreign_mount(name: &str) -> Error {
    err(
        ErrorKind::Volume,
        format!(
            "image volume {name:?}: the volume directory carries a mount the kubelet did not record (refusing to use or detach a foreign mount)"
        ),
    )
}

/// `cause`, extended with a failed cleanup step (never discarded).
fn with_cleanup(cause: Error, cleanup: Result<()>) -> Error {
    match cleanup {
        Ok(()) => cause,
        Err(c) => err(
            cause.kind(),
            format!("{}; cleanup failed: {}", cause.detail(), c.detail()),
        ),
    }
}

/// What the current top mount of an image volume's directory is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Top {
    /// Nothing is mounted on the directory.
    Unmounted,
    /// Exactly the recorded overlay ([`record_matches_mount`]).
    Overlay,
    /// Exactly the recorded private shield ([`record_matches_shield`]).
    Shield,
    /// Anything else: never used, never detached.
    Foreign,
}

fn classify(
    volumes: &std::fs::File,
    top: &OwnedFd,
    rec: &ImageVolumeRecord,
    name: &str,
) -> Result<Top> {
    if !is_mount_root(volumes, top, name)? {
        return Ok(Top::Unmounted);
    }
    Ok(if record_matches_mount(top.as_fd(), rec) {
        Top::Overlay
    } else if record_matches_shield(top.as_fd(), rec) {
        Top::Shield
    } else {
        Top::Foreign
    })
}

/// Detaches the CURRENT top mount of `volumes/name` (re-pinned by name
/// right now) only when it is exactly the kubelet-owned mount `want` says
/// it is (mount ID + root identity), through that very pinned fd. With
/// the shield private no peer propagation can stack anything on it; any
/// other top mount is refused and nothing is unmounted (fail closed).
fn detach_top(
    volumes: &std::fs::File,
    name: &str,
    want: Top,
    rec: &ImageVolumeRecord,
) -> Result<()> {
    let top = pin_target(volumes, name)?;
    let found = classify(volumes, &top, rec, name)?;
    if found != want {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "image volume {name:?}: the current top mount is {found:?}, not the kubelet's {want:?} (refusing to detach)"
            ),
        ));
    }
    detach_fd(top.as_fd()).map_err(|e| sys_err(name, "detach", e))
}

/// The pinned kubelet-owned directories an image volume is materialised
/// with.
#[derive(Clone, Copy, Debug)]
pub struct ImageVolumeDirs<'a> {
    /// `<pod>/volumes`: the volume's mount point lives here.
    pub volumes: &'a std::fs::File,
    /// `<pod>/`[`IMAGE_VOLUME_RECORDS_DIR`].
    pub records: &'a std::fs::File,
    /// `<pod>/`[`IMAGE_VOLUME_BASE_DIR`] ([`open_image_volume_base`]).
    pub base: &'a std::fs::File,
    /// The pinned kubelet image store root.
    pub store: &'a std::fs::File,
    /// Its configured path (layer paths are checked against it).
    pub store_root: &'a Path,
}

/// Publishes the private shield on the bare volume directory `target`
/// (pinned, nothing mounted on it): a self-bind (`open_tree(OPEN_TREE_CLONE)`)
/// of the kubelet-owned `0700` directory, recorded before the attach, made
/// `MS_PRIVATE` right after it and re-verified as the top mount. Overlays
/// are only ever attached below it, so `move_mount` of an overlay never
/// propagates into a shared host peer group. Returns the pinned shield
/// root.
fn publish_shield(
    dirs: ImageVolumeDirs<'_>,
    name: &str,
    target: &OwnedFd,
    rec: &mut ImageVolumeRecord,
) -> Result<OwnedFd> {
    use rustix::mount::OpenTreeFlags;
    // The bare directory: kubelet-owned, never group / other accessible.
    let dir = rk_mount::open_beneath_no_symlinks(
        dirs.volumes,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
    )
    .map_err(|e| {
        err(
            ErrorKind::Volume,
            format!("image volume {name:?}: open volume directory: {e}"),
        )
    })?;
    let st = fstat(&dir).map_err(|e| sys_err(name, "stat volume directory", e))?;
    if st.st_uid != rustix::process::geteuid().as_raw()
        || dev_ino(dir.as_fd()).ok() != dev_ino(target.as_fd()).ok()
    {
        return Err(err(
            ErrorKind::Volume,
            format!("image volume {name:?}: the volume directory is not kubelet-owned"),
        ));
    }
    if st.st_mode & 0o077 != 0 {
        rustix::fs::fchmod(&dir, Mode::from_raw_mode(0o700))
            .map_err(|e| sys_err(name, "chmod volume directory 0700", e))?;
    }
    let shield = rustix::mount::open_tree(
        target,
        "",
        OpenTreeFlags::OPEN_TREE_CLONE
            | OpenTreeFlags::OPEN_TREE_CLOEXEC
            | OpenTreeFlags::AT_EMPTY_PATH,
    )
    .map_err(|e| sys_err(name, "open_tree(shield)", e))?;
    rec.shield_id = rk_mount::mount_id(&shield).map_err(|e| {
        err(
            ErrorKind::Volume,
            format!("image volume {name:?}: shield mount id: {e}"),
        )
    })?;
    (rec.shield_dev, rec.shield_ino) =
        dev_ino(shield.as_fd()).map_err(|e| sys_err(name, "stat shield", e))?;
    // Recorded BEFORE it becomes reachable.
    write_record(dirs.records, name, rec)?;
    if let Err(e) = rustix::mount::move_mount(
        &shield,
        "",
        target,
        "",
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
    ) {
        // Never attached: dropping `shield` dissolves it.
        *rec = rec.without_shield();
        return Err(with_cleanup(
            sys_err(name, "move_mount(shield)", e),
            write_record(dirs.records, name, rec),
        ));
    }
    // Leave the parent's peer group before anything is attached below it.
    let published =
        rustix::mount::mount_change(proc_fd(shield.as_fd()), MountPropagationFlags::PRIVATE)
            .map_err(|e| sys_err(name, "make shield private", e))
            .and_then(|()| {
                let top = pin_target(dirs.volumes, name)?;
                if classify(dirs.volumes, &top, rec, name)? == Top::Shield {
                    Ok(top)
                } else {
                    Err(err(
                        ErrorKind::Volume,
                        format!("image volume {name:?}: the published shield is not the top mount"),
                    ))
                }
            });
    match published {
        Ok(top) => Ok(top),
        Err(cause) => match detach_top(dirs.volumes, name, Top::Shield, rec) {
            Ok(()) => {
                *rec = rec.without_shield();
                Err(with_cleanup(cause, write_record(dirs.records, name, rec)))
            }
            // The record stays: teardown re-verifies before detaching.
            Err(e) => Err(with_cleanup(cause, Err(e))),
        },
    }
}

/// Mounts image volume `name` read-only at `volumes/name` and returns the
/// pinned `O_PATH` handle on its root. See the module documentation for the
/// invariants. The name is claimed (recorded) before anything is mounted
/// on it. The recorded overlay of the same image generation is adopted
/// (after re-pinning and re-checking every layer, exactly like a fresh
/// mount); the recorded overlay of another generation is detached (only
/// after re-verifying it is the current top mount); any other mount is
/// refused. On any failure after publication the new mount is detached
/// again (verified first); nothing half-verified is left attached.
///
/// # Errors
/// [`ErrorKind::Volume`].
pub fn mount_image_volume(
    dirs: ImageVolumeDirs<'_>,
    name: &str,
    iv: &ImageVolume,
) -> Result<OwnedFd> {
    validate_image_layers(name, &iv.layers)?;
    rk_projected::validate_volume_name(name)
        .map_err(|e| err(ErrorKind::Volume, format!("image volume {name:?}: {e}")))?;
    // 1. Claim the name before anything can be mounted on it: pod deletion
    //    never treats what is found there as an ordinary volume.
    let mut rec = if let Some(rec) = read_record(dirs.records, name)? {
        rec
    } else {
        let claim = ImageVolumeRecord::claim(iv.clone());
        write_record(dirs.records, name, &claim)?;
        claim
    };
    // 2. Pin every lower layer beneath the image store (and check it).
    let mut pinned = Vec::with_capacity(iv.layers.len());
    for layer in &iv.layers {
        pinned.push(open_store_layer(dirs.store, dirs.store_root, name, layer)?);
    }
    let mut lowers: Vec<BorrowedFd<'_>> = pinned.iter().map(AsFd::as_fd).collect();
    lowers.push(dirs.base.as_fd());
    // 3. The kubelet-private target directory: adopt, replace or refuse.
    match mkdirat(dirs.volumes, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => {}
        Err(e) if e == Errno::EXIST => {}
        Err(e) => return Err(sys_err(name, "mkdir", e)),
    }
    let mut top = pin_target(dirs.volumes, name)?;
    let mut found = classify(dirs.volumes, &top, &rec, name)?;
    if found == Top::Overlay {
        if rec.volume == *iv {
            // The same generation (kubelet restart / warm re-setup).
            rustix::mount::mount_change(
                proc_fd(top.as_fd()),
                MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
            )
            .map_err(|e| sys_err(name, "make adopted mount rprivate", e))?;
            return Ok(top);
        }
        // The kubelet's own overlay of another generation: replace it.
        detach_top(dirs.volumes, name, Top::Overlay, &rec)?;
        rec = rec.without_overlay();
        write_record(dirs.records, name, &rec)?;
        top = pin_target(dirs.volumes, name)?;
        found = classify(dirs.volumes, &top, &rec, name)?;
    }
    let shield = match found {
        Top::Unmounted => publish_shield(dirs, name, &top, &mut rec)?,
        Top::Shield => {
            rustix::mount::mount_change(proc_fd(top.as_fd()), MountPropagationFlags::PRIVATE)
                .map_err(|e| sys_err(name, "make shield private", e))?;
            top
        }
        Top::Overlay | Top::Foreign => return Err(foreign_mount(name)),
    };
    // 4. Create and verify the overlay while it is still detached.
    let mnt = new_overlay(name, &lowers)?;
    verify_overlay_root(mnt.as_fd(), name)?;
    let mount_id = rk_mount::mount_id(&mnt).map_err(|e| {
        err(
            ErrorKind::Volume,
            format!("image volume {name:?}: mount id: {e}"),
        )
    })?;
    let (dev, ino) = dev_ino(mnt.as_fd()).map_err(|e| sys_err(name, "stat overlay", e))?;
    let rec = ImageVolumeRecord {
        volume: iv.clone(),
        mount_id,
        dev,
        ino,
        ..rec
    };
    // 5. Record ownership BEFORE the mount becomes reachable.
    write_record(dirs.records, name, &rec)?;
    // 6. Publish onto the private shield's root (no propagation).
    if let Err(e) = rustix::mount::move_mount(
        &mnt,
        "",
        &shield,
        "",
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
    ) {
        // Never attached: dropping `mnt` dissolves it.
        return Err(with_cleanup(
            sys_err(name, "move_mount", e),
            write_record(dirs.records, name, &rec.without_overlay()),
        ));
    }
    // 7. Private (recursively), then re-pin by name: it must be exactly the
    //    recorded overlay.
    let published = rustix::mount::mount_change(
        proc_fd(mnt.as_fd()),
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(|e| sys_err(name, "make mount rprivate", e))
    .and_then(|()| {
        let root = pin_target(dirs.volumes, name)?;
        if classify(dirs.volumes, &root, &rec, name)? == Top::Overlay {
            Ok(root)
        } else {
            Err(err(
                ErrorKind::Volume,
                format!(
                    "image volume {name:?}: the published volume is not the overlay just created"
                ),
            ))
        }
    });
    match published {
        Ok(root) => Ok(root),
        Err(cause) => match detach_top(dirs.volumes, name, Top::Overlay, &rec) {
            Ok(()) => Err(with_cleanup(
                cause,
                write_record(dirs.records, name, &rec.without_overlay()),
            )),
            // The record stays: teardown re-verifies before detaching.
            Err(e) => Err(with_cleanup(cause, Err(e))),
        },
    }
}

/// Teardown of the recorded image volume `name` (pod deletion: `detach`;
/// node-shutdown release: keep). Top-down, each step re-pins the CURRENT
/// top mount of `volumes/name` and acts only when it is exactly the
/// recorded overlay or shield (detached through that pinned fd on pod
/// deletion, kept otherwise); any other mount — including one found on a
/// claimed name before the kubelet mounted anything — is refused: nothing
/// is detached and the pass fails (the pod directory is kept). Returns the
/// number of mounts detached.
///
/// # Errors
/// [`ErrorKind::Volume`].
pub fn release_image_volume(
    volumes: &std::fs::File,
    name: &str,
    rec: &ImageVolumeRecord,
    detach: bool,
) -> Result<usize> {
    let mut detached = 0usize;
    // At most the overlay and the shield are kubelet-owned.
    for _ in 0..3 {
        let top = match openat(
            volumes,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(e) if e == Errno::NOENT => return Ok(detached),
            Err(e) => return Err(sys_err(name, "pin volume", e)),
        };
        match classify(volumes, &top, rec, name)? {
            Top::Unmounted => return Ok(detached),
            Top::Foreign => return Err(foreign_mount(name)),
            Top::Overlay | Top::Shield if !detach => return Ok(detached),
            Top::Overlay | Top::Shield => {
                detach_fd(top.as_fd()).map_err(|e| sys_err(name, "detach", e))?;
                detached = detached.saturating_add(1);
            }
        }
    }
    Err(err(
        ErrorKind::Volume,
        format!("image volume {name:?}: still mounted after detaching the kubelet's mounts"),
    ))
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

/// `true` when `fd` lives on an overlayfs.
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

    fn scratch(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("rk-imgvol-{tag}-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&root).is_err();
        std::fs::create_dir_all(&root).expect("scratch");
        root
    }

    fn hex(c: char) -> String {
        core::iter::repeat_n(c, 64).collect()
    }

    fn record() -> ImageVolumeRecord {
        ImageVolumeRecord {
            volume: ImageVolume {
                reference: "registry.k8s.io/e2e-test-images/kitten:1.8".to_owned(),
                image_id: format!("registry.k8s.io/e2e-test-images/kitten@sha256:{}", hex('c')),
                layers: vec![
                    PathBuf::from(format!(
                        "/var/lib/rk/images/layers/sha256/{}/rootfs",
                        hex('a')
                    )),
                    PathBuf::from(format!(
                        "/var/lib/rk/images/layers/sha256/{}/rootfs",
                        hex('b')
                    )),
                ],
            },
            mount_id: 4242,
            dev: 77,
            ino: 2,
            shield_id: 4241,
            shield_dev: 76,
            shield_ino: 3,
        }
    }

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

    /// Only exact `<store>/layers/sha256/<diff_id>/rootfs` paths of the
    /// configured store are layers.
    #[test]
    fn layer_paths_must_be_exact_store_layers() {
        let store = Path::new("/var/lib/rk/images");
        let ok = store.join(format!("layers/sha256/{}/rootfs", hex('a')));
        assert_eq!(store_layer_hex(store, &ok), Some(hex('a').as_str()));
        for bad in [
            format!("/var/lib/rk/other/layers/sha256/{}/rootfs", hex('a')),
            format!("/var/lib/rk/images/x/layers/sha256/{}/rootfs", hex('a')),
            format!("/var/lib/rk/images/layers/sha256/{}/rootfs/..", hex('a')),
            format!("/var/lib/rk/images/layers/sha256/{}", hex('a')),
            format!("/var/lib/rk/images/layers/sha512/{}/rootfs", hex('a')),
            format!("/var/lib/rk/images/layers/sha256/{}/rootfs", hex('A')),
            "/var/lib/rk/images/layers/sha256/abc/rootfs".to_owned(),
        ] {
            assert_eq!(store_layer_hex(store, Path::new(&bad)), None, "{bad}");
        }
    }

    #[test]
    fn legacy_lower_list_fits_one_fsconfig_string_or_is_refused() {
        let a = std::fs::File::open("/").expect("open /");
        let b = std::fs::File::open("/").expect("open /");
        assert_eq!(
            legacy_lower_list(&[a.as_fd(), b.as_fd()]),
            Some(format!(
                "/proc/self/fd/{}:/proc/self/fd/{}",
                a.as_raw_fd(),
                b.as_raw_fd()
            ))
        );
        let many: Vec<BorrowedFd<'_>> = (0..40).map(|_| a.as_fd()).collect();
        assert_eq!(legacy_lower_list(&many), None);
    }

    #[test]
    fn effective_flags_must_be_ro_nosuid_nodev() {
        use StatVfsMountFlags as F;
        assert!(check_image_volume_flags(F::RDONLY | F::NOSUID | F::NODEV).is_ok());
        assert!(check_image_volume_flags(F::NOSUID | F::NODEV).is_err());
        assert!(check_image_volume_flags(F::RDONLY | F::NODEV).is_err());
        assert!(check_image_volume_flags(F::RDONLY | F::NOSUID).is_err());
    }

    /// Records round-trip exactly; anything else never decodes; fields that
    /// cannot be represented are never encoded.
    #[test]
    fn records_round_trip_strictly() {
        let rec = record();
        let text = rec.encode().expect("encode");
        assert_eq!(ImageVolumeRecord::decode(&text), Some(rec.clone()));
        for bad in [
            text.replace(RECORD_HEADER, "rustkube-image-volume v0"),
            text.replace("mount_id 4242", "mount_id x"),
            text.replace("dev 77\n", ""),
            text.replace("layer /var", "layer var"),
            text.replace("shield_id 4241", "shield_id -1"),
            text.lines().take(9).collect::<Vec<_>>().join("\n"),
            format!("{text}junk\n"),
            // Only strict `layers/sha256/<hex>/rootfs` layer paths decode.
            text.replace("/rootfs\n", "/rootfs/..\n"),
            text.replace("/var/lib/rk/images/layers", "/var/lib/rk/../layers"),
            text.replace(&format!("/{}/", hex('a')), "/abc/"),
            format!("{text}layer /etc\n"),
        ] {
            assert_eq!(ImageVolumeRecord::decode(&bad), None, "{bad}");
        }
        let mut nl = rec.clone();
        nl.volume.reference.push_str("\nlayer /etc");
        assert_eq!(nl.encode(), None);
        let mut bad_layer = rec.clone();
        bad_layer.volume.layers.push(PathBuf::from("/etc"));
        assert_eq!(bad_layer.encode(), None);
        let claim = ImageVolumeRecord::claim(rec.volume.clone());
        assert!(!claim.has_overlay() && claim.shield_id == 0);
        assert_eq!(
            ImageVolumeRecord::decode(&claim.encode().expect("claim")),
            Some(claim)
        );
        assert_eq!(rec.without_overlay().mount_id, 0);
        assert_eq!(rec.without_shield().shield_id, 0);
        let mut empty = rec;
        empty.volume.layers.clear();
        assert_eq!(empty.encode(), None);
    }

    /// The manifest digest and every layer `diff_id` are GC roots.
    #[test]
    fn gc_roots_cover_manifest_and_layer_digests() {
        let rec = record();
        let want = vec![
            rec.volume.reference.clone(),
            rec.volume.image_id.clone(),
            format!("sha256:{}", hex('a')),
            format!("sha256:{}", hex('b')),
        ];
        assert_eq!(gc_roots(&rec.volume, None).expect("roots"), want);
        let store = Path::new("/var/lib/rk/images");
        assert_eq!(gc_roots(&rec.volume, Some(store)).expect("roots"), want);
        // Fail closed: a layer outside the store, or not a strict layer
        // path, fails the whole root set (image GC is then skipped).
        assert!(gc_roots(&rec.volume, Some(Path::new("/other/images"))).is_err());
        let mut bad = rec.volume;
        bad.layers
            .push(PathBuf::from("/var/lib/rk/images/layers/sha256/x/rootfs"));
        assert!(gc_roots(&bad, None).is_err());
    }

    /// Linux 6.1 (legacy overlayfs options): `EINVAL` / `EOPNOTSUPP` at
    /// `FSCONFIG_SET_FD` or at `FSCONFIG_CMD_CREATE` falls back to the next
    /// form; the legacy form, `fsmount` and any other errno never do.
    #[test]
    fn unsupported_lower_forms_fall_back_to_legacy_lowerdir() {
        for e in [Errno::INVAL, Errno::OPNOTSUPP] {
            for step in [OverlayStep::Lowers, OverlayStep::Create] {
                assert!(
                    lower_form_unsupported(LowerSpec::Fds, step, e),
                    "{step:?} {e}"
                );
                assert!(
                    lower_form_unsupported(LowerSpec::ProcPaths, step, e),
                    "{step:?} {e}"
                );
                assert!(
                    !lower_form_unsupported(LowerSpec::Legacy, step, e),
                    "{step:?} {e}"
                );
            }
            assert!(!lower_form_unsupported(
                LowerSpec::Fds,
                OverlayStep::Mount,
                e
            ));
        }
        for e in [Errno::PERM, Errno::NOENT, Errno::NAMETOOLONG, Errno::BADF] {
            assert!(!lower_form_unsupported(
                LowerSpec::Fds,
                OverlayStep::Lowers,
                e
            ));
            assert!(!lower_form_unsupported(
                LowerSpec::ProcPaths,
                OverlayStep::Create,
                e
            ));
        }
    }

    /// Records are written atomically, read back strictly, enumerated, and
    /// removed; a symlinked or group/world-writable record fails closed.
    #[test]
    fn record_files_are_kubelet_private_and_fail_closed() {
        let root = scratch("records");
        let dir = std::fs::File::open(&root).expect("open");
        assert_eq!(read_record(&dir, "volume").expect("absent"), None);
        let rec = record();
        write_record(&dir, "volume", &rec).expect("write");
        write_record(&dir, "volume", &rec).expect("rewrite");
        assert_eq!(
            read_record(&dir, "volume").expect("read"),
            Some(rec.clone())
        );
        let all = read_records(&dir).expect("all");
        assert_eq!(all.keys().collect::<Vec<_>>(), vec!["volume"]);
        assert!(
            read_record(&dir, "../volume").is_err(),
            "names are validated"
        );
        std::fs::set_permissions(
            root.join("volume"),
            std::os::unix::fs::PermissionsExt::from_mode(0o666),
        )
        .expect("chmod");
        assert!(
            read_record(&dir, "volume").is_err(),
            "world-writable record"
        );
        assert!(read_records(&dir).is_err(), "enumeration fails closed");
        remove_record(&dir, "volume").expect("remove");
        remove_record(&dir, "volume").expect("idempotent");
        std::fs::write(root.join("target"), rec.encode().expect("enc")).expect("w");
        std::os::unix::fs::symlink(root.join("target"), root.join("linked")).expect("ln");
        assert!(read_record(&dir, "linked").is_err(), "symlinked record");
        std::fs::write(root.join("corrupt"), b"rustkube-image-volume v1\n").expect("w");
        assert!(read_record(&dir, "corrupt").is_err(), "corrupt record");
        let _cleanup = std::fs::remove_dir_all(&root).is_err();
    }

    fn write_layer(store: &Path, h: &str, fallback: bool) -> PathBuf {
        let dir = store.join("layers/sha256").join(h);
        std::fs::create_dir_all(dir.join("rootfs")).expect("layer");
        std::fs::write(
            dir.join("meta.json"),
            format!(
                r#"{{"privileged":true,"has_fallback_whiteouts":{fallback},"uncompressed_bytes":1}}"#
            ),
        )
        .expect("meta");
        dir.join("rootfs")
    }

    /// Layers are opened beneath the pinned store without following any
    /// symlink, and only with overlayfs-compatible unpack metadata.
    #[test]
    fn store_layers_are_pinned_beneath_the_store_and_need_kernel_whiteouts() {
        let root = scratch("store");
        let store_root = root.join("images");
        let good = write_layer(&store_root, &hex('a'), false);
        let fallback = write_layer(&store_root, &hex('b'), true);
        let store = std::fs::File::open(&store_root).expect("store");
        let fd = open_store_layer(&store, &store_root, "v", &good).expect("good layer");
        assert_eq!(
            FileType::from_raw_mode(fstat(&fd).expect("st").st_mode),
            FileType::Directory
        );
        let e = open_store_layer(&store, &store_root, "v", &fallback).expect_err("fallback");
        assert!(e.detail().contains(".wh.*"), "{}", e.detail());
        // Outside the store, or not a layer rootfs.
        assert!(open_store_layer(&store, &store_root, "v", &root.join("rootfs")).is_err());
        assert!(open_store_layer(&store, &store_root, "v", good.parent().expect("p")).is_err());
        // Missing / malformed / symlinked meta.json.
        let meta = good.parent().expect("p").join("meta.json");
        std::fs::write(&meta, b"{}").expect("w");
        assert!(open_store_layer(&store, &store_root, "v", &good).is_err());
        std::fs::remove_file(&meta).expect("rm");
        assert!(open_store_layer(&store, &store_root, "v", &good).is_err());
        let other = write_layer(&store_root, &hex('c'), false);
        std::os::unix::fs::symlink(other.parent().expect("p").join("meta.json"), &meta)
            .expect("ln");
        assert!(open_store_layer(&store, &store_root, "v", &good).is_err());
        // A layer directory swapped for a symlink is never followed.
        let moved = root.join("moved");
        std::fs::rename(other.parent().expect("p"), &moved).expect("mv");
        std::os::unix::fs::symlink(&moved, other.parent().expect("p")).expect("ln");
        assert!(open_store_layer(&store, &store_root, "v", &other).is_err());
        let _cleanup = std::fs::remove_dir_all(&root).is_err();
    }

    /// The base layer must be empty and kubelet-private (fail closed).
    #[test]
    fn base_layer_is_created_empty_and_tampering_fails_closed() {
        let root = scratch("base");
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

/// Real mounts (overlayfs via the mount API, `MNT_DETACH`) in an
/// unprivileged `unshare -Urm` user + mount namespace. `#[ignore]`d like
/// the other mount-namespace tests: it FAILS (never passes vacuously) where
/// such mounts are unavailable. Run with `--include-ignored` (gboat / root).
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

    /// A store layer `<store>/layers/sha256/<c * 64>/rootfs` (kernel
    /// whiteouts unless `fallback`).
    fn layer(store: &Path, c: char, fallback: bool) -> PathBuf {
        let h: String = core::iter::repeat_n(c, 64).collect();
        let dir = store.join("layers/sha256").join(h);
        std::fs::create_dir_all(dir.join("rootfs")).expect("layer");
        std::fs::write(
            dir.join("meta.json"),
            format!(
                r#"{{"privileged":true,"has_fallback_whiteouts":{fallback},"uncompressed_bytes":1}}"#
            ),
        )
        .expect("meta");
        dir.join("rootfs")
    }

    fn plan(name: &str, layers: Vec<PathBuf>) -> VolumePlan {
        VolumePlan {
            name: name.to_owned(),
            kind: VolumeKind::Image(Box::new(ImageVolume {
                reference: format!("registry.local/{name}:1"),
                image_id: format!("registry.local/{name}@sha256:{}", "0".repeat(64)),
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

    fn root_id(v: &crate::volumes::PodVolumes, name: &str) -> (u64, u64) {
        dev_ino(v.handles.get(name).expect("handle").as_fd()).expect("id")
    }

    #[allow(clippy::too_many_lines)]
    fn in_namespace(root: &Path) {
        // `kitten:1.8`-like two-layer image + a single-layer image, in the
        // image store `<root>/images` next to the kubelet root.
        let store = root.join("images");
        let (top, base, single) = (
            layer(&store, 'a', false),
            layer(&store, 'b', false),
            layer(&store, 'c', false),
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
        let pod_dir = root.join("kubelet/pods").join(uid);
        let vols_dir = pod_dir.join("volumes");
        let (vol, one) = (vols_dir.join("volume"), vols_dir.join("single"));

        let mgr = HostVolumeManager::new(&root.join("kubelet"), false);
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
        // Every mount is recorded (mount ID + root identity) before use.
        let records = std::fs::File::open(pod_dir.join(IMAGE_VOLUME_RECORDS_DIR)).expect("rec");
        let recs = read_records(&records).expect("records");
        for name in ["volume", "single"] {
            let h = v.handles.get(name).expect("handle");
            assert!(is_overlay(h.as_fd()), "{name} is an overlay");
            let f = rustix::fs::fstatvfs(h.as_fd()).expect("statvfs").f_flag;
            check_image_volume_flags(f).expect("ro,nosuid,nodev");
            assert_ne!(fstat(h.as_fd()).expect("st").st_dev, vols_dev, "own device");
            let rec = recs.get(name).expect("rec");
            assert!(record_matches_mount(h.as_fd(), rec));
            assert!(
                rec.shield_id != 0 && rec.shield_id != rec.mount_id,
                "shielded"
            );
        }
        // The shield is a private self-bind of the `0700` volume directory.
        let info = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
        let want = vol.to_str().expect("utf-8");
        for l in info.lines().filter(|l| l.split(' ').nth(4) == Some(want)) {
            let optional = l.split(" - ").next().unwrap_or_default();
            assert!(!optional.contains("shared:"), "never shared: {l}");
        }
        assert_eq!(mgr.recorded_image_volumes(uid).expect("recorded").len(), 2);
        let roots = mgr.image_volume_gc_roots().expect("gc roots");
        for l in [&top, &base, &single] {
            let h = layer_hex(l).expect("hex");
            assert!(roots.contains(&format!("sha256:{h}")), "{roots:?}");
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
        // Idempotent re-setup reuses the very mounts (nothing stacked):
        // shield + overlay per volume.
        let again = mgr.setup(uid, &plans).expect("re-setup");
        assert_eq!(root_id(&again, "volume"), root_id(&v, "volume"));
        assert_eq!((mounts_at(&vol), mounts_at(&one)), (2, 2));
        // A warm cache hit re-verifies the record like an adoption: a bind
        // of the overlay stacked on it (same root dev/ino, another mount
        // ID) is foreign — refused, never used.
        {
            use rustix::mount::{MoveMountFlags as M, OpenTreeFlags as T};
            let bind = rustix::mount::open_tree(
                rustix::fs::CWD,
                &vol,
                T::OPEN_TREE_CLONE | T::OPEN_TREE_CLOEXEC,
            )
            .expect("clone overlay");
            rustix::mount::move_mount(&bind, "", rustix::fs::CWD, &vol, M::MOVE_MOUNT_F_EMPTY_PATH)
                .expect("stack bind");
        }
        assert!(mgr.setup(uid, &plans).is_err(), "same-inode bind refused");
        rustix::mount::unmount(&vol, UnmountFlags::empty()).expect("drop bind");
        assert_eq!(mounts_at(&vol), 2);
        // The node-shutdown release keeps the recorded overlays, and a
        // restarted kubelet (no cache) ADOPTS them: same generation, same
        // mount, nothing replaced under running containers.
        assert_eq!(
            mgr.release_memory_volumes(uid, &BTreeSet::new())
                .expect("release"),
            0
        );
        assert_eq!((mounts_at(&vol), mounts_at(&one)), (2, 2));
        let restarted = HostVolumeManager::new(&root.join("kubelet"), false);
        let adopted = restarted.setup(uid, &plans).expect("restart setup");
        assert_eq!(root_id(&adopted, "volume"), root_id(&v, "volume"));
        assert_eq!((mounts_at(&vol), mounts_at(&one)), (2, 2));
        // A foreign mount stacked on an image volume is refused — never
        // used, never detached — by setup and teardown alike.
        rustix::mount::mount(
            "tmpfs",
            &vol,
            "tmpfs",
            rustix::mount::MountFlags::empty(),
            None::<&std::ffi::CStr>,
        )
        .expect("foreign tmpfs");
        let fresh = HostVolumeManager::new(&root.join("kubelet"), false);
        assert!(fresh.setup(uid, &plans).is_err(), "foreign mount refused");
        assert!(fresh.teardown(uid).is_err(), "foreign mount not detached");
        assert_eq!(
            mounts_at(&vol),
            3,
            "nothing below the foreign mount detached"
        );
        assert!(pod_dir.exists(), "the pod directory is kept");
        rustix::mount::unmount(&vol, UnmountFlags::empty()).expect("drop foreign");
        // Another generation of the recorded mount is replaced in place.
        let next = vec![
            plan("volume", vec![top.clone()]),
            plan("single", vec![single.clone()]),
        ];
        let replaced = fresh.setup(uid, &next).expect("new generation");
        assert_ne!(root_id(&replaced, "volume"), root_id(&v, "volume"));
        assert_eq!(mounts_at(&vol), 2, "same shield, new overlay");
        assert!(!vol.join("dir/file").exists(), "the old generation is gone");
        // Fallback `.wh.*` layers are refused on any setup.
        let wh = layer(&store, 'd', true);
        let bad = vec![plan("other", vec![wh])];
        assert!(
            fresh.setup(uid, &bad).is_err(),
            "fallback whiteouts refused"
        );
        // Pod deletion detaches every recorded mount and removes the pod
        // directory; the image layers are untouched.
        drop((v, again, adopted, replaced));
        fresh.teardown(uid).expect("teardown");
        assert_eq!((mounts_at(&vol), mounts_at(&one)), (0, 0));
        assert!(!pod_dir.exists());
        assert_eq!(std::fs::read_to_string(top.join("file")).expect("r"), "2");
        assert_eq!(
            std::fs::read_to_string(base.join("dir/file")).expect("r"),
            "1"
        );
        assert_eq!(
            std::fs::read_to_string(single.join("only")).expect("r"),
            "solo"
        );
        // A layer directory swapped for a symlink is never followed.
        let single_dir = single.parent().expect("layer dir");
        std::fs::rename(single_dir, root.join("moved")).expect("mv");
        std::os::unix::fs::symlink(root.join("moved"), single_dir).expect("symlink");
        assert!(mgr.setup(uid, &plans).is_err(), "symlinked layer refused");
        mgr.teardown(uid).expect("teardown after refusal");
        assert_eq!(mounts_at(&vol), 0, "nothing left mounted");
        first_setup_foreign_mount_is_never_detached(root, &plans);
    }

    /// A foreign mount already on an image volume's directory at the FIRST
    /// setup (no kubelet mount ever made): setup refuses it, and pod
    /// deletion neither falls back to a generic unmount nor removes the pod
    /// directory — the claim marks the name as an image volume.
    fn first_setup_foreign_mount_is_never_detached(root: &Path, plans: &[VolumePlan]) {
        let uid = "pod-foreign-first";
        let pod_dir = root.join("kubelet/pods").join(uid);
        let vol = pod_dir.join("volumes/volume");
        std::fs::create_dir_all(&vol).expect("mkdir");
        rustix::mount::mount(
            "tmpfs",
            &vol,
            "tmpfs",
            rustix::mount::MountFlags::empty(),
            None::<&std::ffi::CStr>,
        )
        .expect("foreign tmpfs");
        let mgr = HostVolumeManager::new(&root.join("kubelet"), false);
        assert!(mgr.setup(uid, plans).is_err(), "foreign mount refused");
        let records = std::fs::File::open(pod_dir.join(IMAGE_VOLUME_RECORDS_DIR)).expect("rec");
        let claim = read_record(&records, "volume")
            .expect("read")
            .expect("claimed");
        assert!(!claim.has_overlay() && claim.shield_id == 0);
        assert!(mgr.teardown(uid).is_err(), "never detached on pod deletion");
        assert_eq!(mounts_at(&vol), 1);
        assert!(pod_dir.exists(), "the pod directory is kept");
        rustix::mount::unmount(&vol, UnmountFlags::empty()).expect("drop foreign");
        mgr.teardown(uid)
            .expect("teardown once the foreign mount is gone");
        assert!(!pod_dir.exists());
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
