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
//! * **private destination, never per-pod propagation**: overlays live in
//!   `<kubelet root>/pods/`[`IMAGE_VOLUME_ROOT_DIR`]`/<uid>/<name>` — ONE
//!   persistent kubelet-level `MS_PRIVATE` self-bind of a `0700`
//!   kubelet-owned directory, created once before the first overlay
//!   ([`ensure_private_image_root`]) and never detached; right before every
//!   `move_mount` the destination mount is re-verified to have no `shared:`
//!   peer group in `/proc/self/mountinfo` (fail closed), so no per-pod
//!   mount can ever propagate a copy into, or leak from, a shared group;
//! * **verified before publication**: the overlay is built with the mount
//!   API (`fsopen("overlay")` + `fsconfig` with the pinned layer fds —
//!   falling back to `/proc/self/fd` strings and then a legacy `lowerdir=`
//!   on `EINVAL` / `EOPNOTSUPP`, e.g. Linux 6.1 — +
//!   `fsmount(MOUNT_ATTR_RDONLY | NOSUID | NODEV)`), has no
//!   `upperdir`/`workdir` (the kernel forces `SB_RDONLY`), and EVERY check
//!   (overlayfs magic, `ro,nosuid,nodev`, root directory) runs on the
//!   still-detached `fsmount` fd: a failure just drops it. After the attach
//!   it is re-verified as the current top mount;
//! * **kubelet-owned mounts only**: an [`ImageVolumeRecord`] (unique mount
//!   ID where the kernel has `STATX_MNT_ID_UNIQUE`, `mountinfo` ID, root
//!   `(st_dev, st_ino)`, reference, image ID and layers; at most 64 KiB) is
//!   written atomically to the kubelet-private `<pod>/image-volumes/<name>`
//!   — as a bare claim when setup reaches the volume, then BEFORE the
//!   overlay is published. Warm re-setup, adoption after a kubelet restart
//!   and pod deletion only ever touch the CURRENT top mount when it is
//!   exactly the recorded overlay ([`unmount_verified`]); every entry of a
//!   pod's image-volume directory goes through that check — a mount there
//!   without a matching record (even one setup never reached) is refused
//!   and never detached (fail closed);
//! * **one generation per pod UID**: a recorded mount is adopted by the next
//!   setup (kubelet restart) instead of being re-pulled and replaced, the
//!   record survives the node-shutdown release, and its manifest / layer
//!   digests are image-GC roots until the pod directory is gone;
//! * **own device**: even a single-layer image is an overlay (stacked on a
//!   kubelet-owned, verified-empty base directory), so the volume never
//!   shares `st_dev` with the pods filesystem — per-pod disk accounting
//!   never counts image bytes as pod usage;
//! * **read-only binds**: every container bind of it is forced read-only,
//!   resolves `subPath` without following symlinks and refuses bidirectional propagation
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

/// The kubelet's node-level image-volume root, INSIDE the pods directory
/// (`<kubelet root>/pods/.image-volumes-root`, `0700`; the leading `.` can
/// never be a pod UID, and the container runtime's `--volume-root` covers
/// it, so image volumes are bound straight from their pinned private
/// overlay, never staged): ONE persistent private self-bind
/// ([`ensure_private_image_root`]) holding one `0700` directory per pod UID
/// with that pod's overlay mount points. Nothing but image volumes ever
/// lives there, so pod deletion checks every entry against its record.
pub const IMAGE_VOLUME_ROOT_DIR: &str = ".image-volumes-root";

/// First line of every encoded [`ImageVolumeRecord`].
const RECORD_HEADER: &str = "rustkube-image-volume v3";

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
/// (generic, non-image volumes). Image volumes never use it: see
/// [`unmount_verified`].
///
/// # Errors
/// The `umount2(2)` errno.
pub fn detach_fd(fd: BorrowedFd<'_>) -> core::result::Result<(), Errno> {
    rustix::mount::unmount(proc_fd(fd), UnmountFlags::DETACH)
}

/// `STATX_MNT_ID_UNIQUE` (Linux >= 6.8; not yet named by `rustix` 1.1).
const STATX_MNT_ID_UNIQUE: rustix::fs::StatxFlags =
    rustix::fs::StatxFlags::from_bits_retain(0x4000);

/// The never-reused 64-bit mount ID (`statx(STATX_MNT_ID_UNIQUE)`) of the
/// mount `fd` lives on, `None` before Linux 6.8.
#[must_use]
pub fn unique_mount_id(fd: BorrowedFd<'_>) -> Option<u64> {
    let stx = rustix::fs::statx(fd, "", AtFlags::EMPTY_PATH, STATX_MNT_ID_UNIQUE).ok()?;
    rustix::fs::StatxFlags::from_bits_retain(stx.stx_mask)
        .contains(STATX_MNT_ID_UNIQUE)
        .then_some(stx.stx_mnt_id)
}

/// Which kernel mount-ID namespace [`ImageVolumeRecord::mount_id`] is in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MountIdKind {
    /// `STATX_MNT_ID_UNIQUE`: never reused (Linux >= 6.8).
    Unique,
    /// `STATX_MNT_ID` (the `/proc/self/mountinfo` ID): reusable after an
    /// unmount, so it is only ever trusted together with the root
    /// `(st_dev, st_ino)`, overlayfs magic and `mountinfo` checks.
    #[default]
    Legacy,
}

impl MountIdKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Unique => "unique",
            Self::Legacy => "legacy",
        }
    }
}

/// `(kind, id of that kind, mountinfo ID)` of the mount `fd` lives on.
fn mount_identity(fd: BorrowedFd<'_>, name: &str) -> Result<(MountIdKind, u64, u64)> {
    let legacy = rk_mount::mount_id(fd).map_err(|e| {
        err(
            ErrorKind::Volume,
            format!("image volume {name:?}: mount id: {e}"),
        )
    })?;
    Ok(match unique_mount_id(fd) {
        Some(unique) => (MountIdKind::Unique, unique, legacy),
        None => (MountIdKind::Legacy, legacy, legacy),
    })
}

/// One parsed `/proc/self/mountinfo` line (`proc(5)`), as raw bytes: the
/// kernel prints paths byte for byte (only ` \t\n\\` are octal-escaped), so
/// an unrelated mount with a non-UTF-8 path never makes the table
/// unreadable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountInfo<'a> {
    /// Mount ID (field 1).
    pub id: u64,
    /// Parent mount ID (field 2).
    pub parent: u64,
    /// `major:minor` of the filesystem (field 3).
    pub dev: &'a [u8],
    /// Root of the mount within its filesystem (field 4), octal-escaped.
    /// Opaque here: usually a path, but e.g. `nsfs` rows print
    /// `net:[4026531833]`; path checks belong to the caller.
    pub root: &'a [u8],
    /// Mount point (field 5), octal-escaped as the kernel prints it
    /// ([`escape_mountinfo_path`]).
    pub mountpoint: &'a [u8],
    /// Per-mount options (field 6), e.g. `ro,nosuid,nodev,relatime`.
    pub mount_opts: &'a [u8],
    /// Whether an optional field names a `shared:` peer group.
    pub shared: bool,
    /// Filesystem type (first field after `-`).
    pub fs_type: &'a [u8],
}

impl<'a> MountInfo<'a> {
    /// Parses one line; `None` when malformed.
    #[must_use]
    pub fn parse(line: &'a [u8]) -> Option<Self> {
        let sep = line.windows(3).position(|w| w == b" - ")?;
        let (head, tail) = (line.get(..sep)?, line.get(sep.checked_add(3)?..)?);
        let num = |f: &[u8]| -> Option<u64> { core::str::from_utf8(f).ok()?.parse().ok() };
        let mut fields = head.split(|&b| b == b' ');
        let id = num(fields.next()?)?;
        let parent = num(fields.next()?)?;
        let dev = fields.next().filter(|d| d.contains(&b':'))?;
        let root = fields.next().filter(|r| !r.is_empty())?;
        let mountpoint = fields.next().filter(|m| m.starts_with(b"/"))?;
        let mount_opts = fields.next()?;
        let shared = fields.any(|f| f.starts_with(b"shared:"));
        let fs_type = tail
            .split(|&b| b == b' ')
            .next()
            .filter(|t| !t.is_empty())?;
        Some(Self {
            id,
            parent,
            dev,
            root,
            mountpoint,
            mount_opts,
            shared,
            fs_type,
        })
    }

    /// Whether the per-mount options include `ro`.
    #[must_use]
    pub fn read_only(&self) -> bool {
        self.mount_opts.split(|&b| b == b',').any(|o| o == b"ro")
    }
}

/// The non-empty lines of a raw `/proc/self/mountinfo` table.
fn mountinfo_lines(table: &[u8]) -> impl Iterator<Item = &[u8]> {
    table.split(|&b| b == b'\n').filter(|l| !l.is_empty())
}

/// `path` octal-escaped like a `/proc/self/mountinfo` mount point (the
/// kernel's `seq_path(..., " \t\n\\")`), byte for byte.
#[must_use]
pub fn escape_mountinfo_path(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len());
    for &b in path {
        match b {
            b' ' => out.extend_from_slice(b"\\040"),
            b'\t' => out.extend_from_slice(b"\\011"),
            b'\n' => out.extend_from_slice(b"\\012"),
            b'\\' => out.extend_from_slice(b"\\134"),
            b => out.push(b),
        }
    }
    out
}

/// Whether ANY `/proc/self/mountinfo` entry satisfies `pred` (`None`: an
/// unreadable or malformed table — callers fail closed).
fn any_mountinfo(pred: impl Fn(&MountInfo<'_>) -> bool) -> Option<bool> {
    let table = std::fs::read("/proc/self/mountinfo").ok()?;
    let mut any = false;
    for line in mountinfo_lines(&table) {
        any |= pred(&MountInfo::parse(line)?);
    }
    Some(any)
}

/// `f` over the `/proc/self/mountinfo` entry of mount `id` (`None`: no
/// such mount, or an unreadable / malformed table — callers fail closed).
fn with_mountinfo<T>(id: u64, f: impl FnOnce(&MountInfo<'_>) -> T) -> Option<T> {
    let table = std::fs::read("/proc/self/mountinfo").ok()?;
    let mut found = None;
    for line in mountinfo_lines(&table) {
        let info = MountInfo::parse(line)?;
        if info.id == id {
            found = Some(info);
        }
    }
    found.as_ref().map(f)
}

/// The kubelet's ownership record of image volume `name`, kept in the
/// kubelet-private `<pod>/`[`IMAGE_VOLUME_RECORDS_DIR`]`/<name>`. It is
/// written as a bare **claim** (no mount) when setup first reaches the
/// volume, and updated BEFORE the overlay becomes reachable. A
/// `mount_id` of `0` means "no overlay".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImageVolumeRecord {
    /// The resolved image generation the overlay stacks.
    pub volume: ImageVolume,
    /// The namespace of [`Self::mount_id`].
    pub mount_id_kind: MountIdKind,
    /// Mount ID of the overlay (`0`: none).
    pub mount_id: u64,
    /// Its `/proc/self/mountinfo` ID (`STATX_MNT_ID`).
    pub legacy_mount_id: u64,
    /// `st_dev` of the overlay root.
    pub dev: u64,
    /// `st_ino` of the overlay root.
    pub ino: u64,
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

    /// This record without its overlay (detached / never attached).
    #[must_use]
    pub fn without_overlay(&self) -> Self {
        Self::claim(self.volume.clone())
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
            format!("mount_id_kind {}", self.mount_id_kind.as_str()),
            format!("mount_id {}", self.mount_id),
            format!("legacy_mount_id {}", self.legacy_mount_id),
            format!("dev {}", self.dev),
            format!("ino {}", self.ino),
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
        let mount_id_kind = match record_field(lines.next(), "mount_id_kind")? {
            "unique" => MountIdKind::Unique,
            "legacy" => MountIdKind::Legacy,
            _ => return None,
        };
        let mut num = |key: &str| record_field(lines.next(), key)?.parse::<u64>().ok();
        let (mount_id, legacy_mount_id) = (num("mount_id")?, num("legacy_mount_id")?);
        let (dev, ino) = (num("dev")?, num("ino")?);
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
            mount_id_kind,
            mount_id,
            legacy_mount_id,
            dev,
            ino,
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
    // Never write what the reader would refuse ([`read_record`]'s cap):
    // checked before any write — and so before any `move_mount`.
    if !u64::try_from(text.len()).is_ok_and(|n| n <= MAX_RECORD_BYTES) {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "image volume {name:?}: the record ({} bytes) exceeds {MAX_RECORD_BYTES} bytes",
                text.len()
            ),
        ));
    }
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
/// the same (non-zero) mount ID — never reused when it is a
/// `STATX_MNT_ID_UNIQUE` — and `mountinfo` ID, the same root
/// `(st_dev, st_ino)`, `OVERLAYFS_SUPER_MAGIC`, effective `ro,nosuid,nodev`
/// (`fstatvfs`), and a `/proc/self/mountinfo` entry of type `overlay` with
/// the `ro` mount option.
#[must_use]
pub fn record_matches_mount(fd: BorrowedFd<'_>, rec: &ImageVolumeRecord) -> bool {
    let id_matches = match rec.mount_id_kind {
        MountIdKind::Unique => unique_mount_id(fd) == Some(rec.mount_id),
        MountIdKind::Legacy => {
            unique_mount_id(fd).is_none() && rk_mount::mount_id(fd).ok() == Some(rec.mount_id)
        }
    };
    rec.mount_id != 0
        && id_matches
        && rk_mount::mount_id(fd).ok() == Some(rec.legacy_mount_id)
        && dev_ino(fd).ok() == Some((rec.dev, rec.ino))
        && is_overlay(fd)
        && rustix::fs::fstatvfs(fd).is_ok_and(|v| check_image_volume_flags(v.f_flag).is_ok())
        && with_mountinfo(rec.legacy_mount_id, |m| {
            m.fs_type == b"overlay" && m.read_only()
        }) == Some(true)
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
    let created = match mkdirat(pod_dir, name, Mode::from_raw_mode(0o555)) {
        Ok(()) => true,
        Err(e) if e == Errno::EXIST => false,
        Err(e) => return Err(sys_err(name, "mkdir base layer", e)),
    };
    let fd = openat(
        pod_dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| sys_err(name, "open base layer", e))?;
    if created {
        // Exact `0555` whatever the process umask (F-107).
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o555))
            .map_err(|e| sys_err(name, "chmod base layer", e))?;
    }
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
    /// Anything else: never used, never detached.
    Foreign,
}

fn classify(
    mounts: &std::fs::File,
    top: &OwnedFd,
    rec: Option<&ImageVolumeRecord>,
    name: &str,
) -> Result<Top> {
    if !is_mount_root(mounts, top, name)? {
        return Ok(Top::Unmounted);
    }
    Ok(match rec {
        Some(rec) if record_matches_mount(top.as_fd(), rec) => Top::Overlay,
        _ => Top::Foreign,
    })
}

/// Fails closed when any `/proc/self/mountinfo` entry has the recorded
/// overlay as its parent (a mount nested beneath it), or the table cannot
/// be read.
fn no_nested_mounts(rec: &ImageVolumeRecord, name: &str) -> Result<()> {
    if any_mountinfo(|m| m.parent == rec.legacy_mount_id) == Some(false) {
        Ok(())
    } else {
        Err(err(
            ErrorKind::Volume,
            format!(
                "image volume {name:?}: a mount is nested beneath the overlay (refusing to unmount)"
            ),
        ))
    }
}

/// Pins whatever is currently at `mounts/name` (`O_PATH | O_NOFOLLOW`, one
/// component: never through a symlink); `None` when absent.
fn pin_entry(mounts: &std::fs::File, name: &str) -> Result<Option<OwnedFd>> {
    match openat(
        mounts,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(Some(fd)),
        Err(e) if e == Errno::NOENT => Ok(None),
        Err(e) => Err(sys_err(name, "pin volume", e)),
    }
}

/// Unmounts the recorded overlay at `mounts/name` — and only it.
///
/// Linux has no fd-based unmount (`umount2(2)` takes a path; `ksys_umount`
/// resolves it), so this is the tightest guard the kernel API allows:
/// * the parent `mounts` directory is the kubelet-owned `0700` per-pod
///   directory on the kubelet's private image-volume root mount
///   ([`ensure_private_image_root`]): no peer propagation can ever stack a
///   mount on it, and no unprivileged process can reach or swap it;
/// * the CURRENT top mount at `mounts/name` is re-pinned and must be exactly
///   the recorded overlay ([`record_matches_mount`]: unique mount ID where
///   the kernel has one, `mountinfo` ID, root identity, overlayfs, `ro`),
///   with NO mount nested beneath it (no `mountinfo` entry has it as its
///   parent — `MNT_DETACH` would take a descendant along);
/// * the path handed to `umount2` is the pinned parent's
///   `/proc/self/fd/<n>` link plus the single final component, with
///   `UMOUNT_NOFOLLOW` (the final component is never followed);
/// * afterwards the directory must no longer be a mount root (nothing else
///   was below or above it).
///
/// Anything else fails closed and `umount2` is never called.
///
/// # Errors
/// [`ErrorKind::Volume`].
pub fn unmount_verified(mounts: &std::fs::File, name: &str, rec: &ImageVolumeRecord) -> Result<()> {
    rk_projected::validate_volume_name(name)
        .map_err(|e| err(ErrorKind::Volume, format!("image volume {name:?}: {e}")))?;
    let Some(top) = pin_entry(mounts, name)? else {
        return Err(err(
            ErrorKind::Volume,
            format!("image volume {name:?}: nothing to unmount"),
        ));
    };
    let found = classify(mounts, &top, Some(rec), name)?;
    if found != Top::Overlay {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "image volume {name:?}: the current top mount is {found:?}, not the kubelet's recorded overlay (refusing to unmount)"
            ),
        ));
    }
    // Nothing may be mounted INSIDE the overlay either: `MNT_DETACH` would
    // take such a (foreign) descendant along.
    no_nested_mounts(rec, name)?;
    let path = format!("{}/{name}", proc_fd(mounts.as_fd()));
    rustix::mount::unmount(path.as_str(), UnmountFlags::DETACH | UnmountFlags::NOFOLLOW)
        .map_err(|e| sys_err(name, "umount2", e))?;
    if let Some(after) = pin_entry(mounts, name)? {
        if is_mount_root(mounts, &after, name)? {
            return Err(err(
                ErrorKind::Volume,
                format!("image volume {name:?}: still a mount point after unmounting the overlay"),
            ));
        }
    }
    Ok(())
}

fn root_err(what: &str, e: &dyn core::fmt::Display) -> Error {
    err(
        ErrorKind::Volume,
        format!("image-volume root {IMAGE_VOLUME_ROOT_DIR}: {what}: {e}"),
    )
}

/// Opens the kubelet's image-volume root [`IMAGE_VOLUME_ROOT_DIR`] beneath
/// the pinned pods root `pods` — `O_DIRECTORY | O_NOFOLLOW`, one component:
/// a symlinked root is never followed — and verifies it is a kubelet-owned
/// directory no group / other may write. Setup and teardown use exactly
/// this; `Ok(None)` when it does not exist.
///
/// # Errors
/// [`ErrorKind::Volume`] (a symlink, a non-directory or a foreign owner
/// fails closed).
pub fn open_trusted_image_root(pods: &std::fs::File) -> Result<Option<OwnedFd>> {
    let dir = match openat(
        pods,
        IMAGE_VOLUME_ROOT_DIR,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(e) if e == Errno::NOENT => return Ok(None),
        Err(e) => return Err(root_err("open (O_NOFOLLOW)", &e)),
    };
    let st = fstat(&dir).map_err(|e| root_err("stat", &e))?;
    if st.st_uid != rustix::process::geteuid().as_raw() || st.st_mode & 0o022 != 0 {
        return Err(root_err("owner / mode", &"not a kubelet-private directory"));
    }
    Ok(Some(dir))
}

/// Verifies that the mount `dir` — pinned at `pods/`[`IMAGE_VOLUME_ROOT_DIR`]
/// and the root of a mount — is exactly the kubelet's own self-bind of that
/// directory, BEFORE anything about it (mode, propagation) is changed or
/// used. In `/proc/self/mountinfo` it must:
/// * be mounted directly on the mount `pods` lives on (parent mount ID),
///   at exactly `<pods>/`[`IMAGE_VOLUME_ROOT_DIR`];
/// * be on the same filesystem (`st_dev`, `major:minor`, filesystem type);
/// * have as its root exactly that directory of that filesystem (the
///   `pods` mount's root plus `pods`' path below its mount point, plus
///   [`IMAGE_VOLUME_ROOT_DIR`]): a mount of anything else — another
///   filesystem, or another directory of the same one — is foreign.
///
/// Returns `(mount ID, whether it is in a shared peer group)`.
fn verify_root_bind(pods: &std::fs::File, dir: BorrowedFd<'_>) -> Result<(u64, bool)> {
    let foreign = |why: &str| {
        root_err(
            "existing mount",
            &format!(
                "{why}: not the kubelet's self-bind of the root (refusing to change or use it)"
            ),
        )
    };
    let pods_id = rk_mount::mount_id(pods).map_err(|e| root_err("pods mount id", &e))?;
    let id = rk_mount::mount_id(dir).map_err(|e| root_err("mount id", &e))?;
    let pods_dev = fstat(pods).map_err(|e| root_err("stat pods", &e))?.st_dev;
    if fstat(dir).map_err(|e| root_err("stat", &e))?.st_dev != pods_dev {
        return Err(foreign("another filesystem device"));
    }
    let pods_path =
        std::fs::read_link(proc_fd(pods.as_fd())).map_err(|e| root_err("readlink pods", &e))?;
    let pods_at = escape_mountinfo_path(std::os::unix::ffi::OsStrExt::as_bytes(
        pods_path.as_os_str(),
    ));
    let table =
        std::fs::read("/proc/self/mountinfo").map_err(|e| root_err("read mountinfo", &e))?;
    let shared = check_root_bind(&table, pods_id, id, &pods_at).map_err(foreign)?;
    Ok((id, shared))
}

/// The `/proc/self/mountinfo` side of `verify_root_bind`, over the raw
/// `table` (byte for byte: unrelated non-UTF-8 paths are fine): mount `id`
/// must sit directly on mount `pods_id` at `<pods_at>/`
/// [`IMAGE_VOLUME_ROOT_DIR`] (`pods_at`: the pods root's escaped path),
/// with the same `major:minor` and filesystem type, and its root must be
/// exactly that directory of that filesystem. Returns whether it is in a
/// shared peer group.
fn check_root_bind(
    table: &[u8],
    pods_id: u64,
    id: u64,
    pods_at: &[u8],
) -> core::result::Result<bool, &'static str> {
    let (mut parent, mut me) = (None, None);
    for line in mountinfo_lines(table) {
        let m = MountInfo::parse(line).ok_or("a malformed mountinfo line")?;
        if m.id == pods_id {
            parent = Some(m);
        }
        if m.id == id {
            me = Some(m);
        }
    }
    let (Some(parent), Some(me)) = (parent, me) else {
        return Err("not in mountinfo");
    };
    // Only these two mounts' roots must be paths (`MountInfo::root` is
    // opaque in general).
    if !parent.root.starts_with(b"/") || !me.root.starts_with(b"/") {
        return Err("a non-path mount root");
    }
    // `pods`' path below its mount point, as a path of that filesystem.
    let below = if parent.mountpoint == b"/" {
        Some(pods_at)
    } else {
        pods_at
            .strip_prefix(parent.mountpoint)
            .filter(|r| r.is_empty() || r.starts_with(b"/"))
    };
    let Some(below) = below else {
        return Err("the pods root is not below its own mount point");
    };
    let base: &[u8] = if parent.root == b"/" {
        b""
    } else {
        parent.root
    };
    let name = IMAGE_VOLUME_ROOT_DIR.as_bytes();
    let slash: &[u8] = b"/";
    let want_root: Vec<u8> = [base, below, slash, name].concat();
    let want_point: Vec<u8> = [pods_at, slash, name].concat();
    if me.parent != parent.id
        || me.mountpoint != want_point.as_slice()
        || me.root != want_root.as_slice()
        || me.dev != parent.dev
        || me.fs_type != parent.fs_type
    {
        return Err("another mount");
    }
    Ok(me.shared)
}

/// Teardown's check of the image-volume root `root` (as opened by
/// [`open_trusted_image_root`]): when it is a mount root it must be exactly
/// the kubelet's self-bind (`verify_root_bind`; whatever its propagation —
/// nothing is changed). A foreign mount covering the root (even a
/// kubelet-owned `0700`/`0750` tmpfs) fails the pass BEFORE anything below
/// it — an absent `<uid>` included — is trusted.
///
/// # Errors
/// [`ErrorKind::Volume`].
pub fn verify_image_root(pods: &std::fs::File, root: &OwnedFd) -> Result<()> {
    if rk_mount::is_mount_root(pods, root).map_err(|e| root_err("mount-root check", &e))? {
        verify_root_bind(pods, root.as_fd())?;
    }
    Ok(())
}

/// Opens (creating it `0700`) the kubelet's image-volume root beneath the
/// pinned pods root `pods` ([`open_trusted_image_root`]) and makes it the
/// ONE persistent kubelet-level mount every image volume is attached below:
/// a self-bind of the kubelet-owned `0700` directory, made `MS_PRIVATE`
/// and verified non-shared in `/proc/self/mountinfo`. It is created once
/// per boot (before the first overlay is ever attached), never per pod and
/// never detached, so no per-pod mount ever touches a shared peer group.
/// Callers serialise it. Fail-closed rules:
/// * before the initial (non-recursive) self-bind, ANY mount already at or
///   beneath the root fails closed: the bind could otherwise cover — hide
///   — a pre-existing foreign mount;
/// * a mount already AT the root is first verified to be exactly the
///   kubelet's self-bind (`verify_root_bind`) — any other mount is
///   refused without changing its mode or propagation. Normally it is
///   already private (a restarted kubelet); a still-shared one (a kubelet
///   that died between the bind and `MS_PRIVATE`) is only accepted while
///   NOTHING is mounted beneath it (no `mountinfo` entry has it as parent),
///   so no propagated mount is ever adopted;
/// * mode (`0700`) and `MS_PRIVATE` are only ever applied to the verified
///   self-bind (or, before the bind, to the plain kubelet directory), and
///   the result is re-verified (self-bind, mount root, not shared).
///
/// # Errors
/// [`ErrorKind::Volume`].
pub fn ensure_private_image_root(pods: &std::fs::File) -> Result<std::fs::File> {
    use rustix::mount::OpenTreeFlags;
    match mkdirat(pods, IMAGE_VOLUME_ROOT_DIR, Mode::from_raw_mode(0o700)) {
        Ok(()) => {}
        Err(e) if e == Errno::EXIST => {}
        Err(e) => return Err(root_err("mkdir", &e)),
    }
    let missing = || root_err("open", &"vanished");
    let mut dir = open_trusted_image_root(pods)?.ok_or_else(missing)?;
    let mounted =
        rk_mount::is_mount_root(pods, &dir).map_err(|e| root_err("mount-root check", &e))?;
    if mounted {
        // Verified BEFORE its mode or propagation is touched.
        let (id, shared) = verify_root_bind(pods, dir.as_fd())?;
        if shared && any_mountinfo(|m| m.parent == id) != Some(false) {
            return Err(root_err(
                "existing mount",
                &"shared with mounts beneath it (refusing to adopt propagated mounts)",
            ));
        }
    } else {
        // Where the root really is (as `mountinfo` prints mount points).
        let real =
            std::fs::read_link(proc_fd(dir.as_fd())).map_err(|e| root_err("readlink", &e))?;
        let at = escape_mountinfo_path(std::os::unix::ffi::OsStrExt::as_bytes(real.as_os_str()));
        let beneath: Vec<u8> = [at.as_slice(), b"/".as_slice()].concat();
        let occupied = any_mountinfo(|m| {
            m.mountpoint == at.as_slice() || m.mountpoint.starts_with(beneath.as_slice())
        });
        if occupied != Some(false) {
            return Err(root_err(
                "initial self-bind",
                &"a mount already exists at or beneath the root (refusing to cover it)",
            ));
        }
        let bind = rustix::mount::open_tree(
            &dir,
            "",
            OpenTreeFlags::OPEN_TREE_CLONE
                | OpenTreeFlags::OPEN_TREE_CLOEXEC
                | OpenTreeFlags::AT_EMPTY_PATH,
        )
        .map_err(|e| root_err("open_tree", &e))?;
        rustix::mount::move_mount(
            &bind,
            "",
            &dir,
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )
        .map_err(|e| root_err("move_mount", &e))?;
        dir = open_trusted_image_root(pods)?.ok_or_else(missing)?;
        if !rk_mount::is_mount_root(pods, &dir).map_err(|e| root_err("mount-root check", &e))? {
            return Err(root_err(
                "initial self-bind",
                &"not a mount root after binding",
            ));
        }
        verify_root_bind(pods, dir.as_fd())?;
    }
    // Only the verified kubelet self-bind is ever changed.
    let st = fstat(&dir).map_err(|e| root_err("stat", &e))?;
    if st.st_mode & 0o077 != 0 {
        rustix::fs::fchmod(&dir, Mode::from_raw_mode(0o700))
            .map_err(|e| root_err("chmod 0700", &e))?;
    }
    rustix::mount::mount_change(proc_fd(dir.as_fd()), MountPropagationFlags::PRIVATE)
        .map_err(|e| root_err("make private", &e))?;
    if !rk_mount::is_mount_root(pods, &dir).map_err(|e| root_err("mount-root check", &e))?
        || verify_root_bind(pods, dir.as_fd())?.1
    {
        return Err(root_err("propagation", &"not a private kubelet mount"));
    }
    Ok(std::fs::File::from(dir))
}

/// Opens (with `create`: creating it `0700`) the pod's image-volume
/// directory `<image-volume root>/<pod_uid>` beneath the pinned root
/// `root` — `RESOLVE_BENEATH | RESOLVE_NO_XDEV`, `O_NOFOLLOW`: a symlink,
/// or ANY mount covering it (even an empty bind of the same filesystem),
/// fails closed — and re-checks that it lives on `root`'s mount (same mount
/// ID) and is a kubelet-owned directory no group / other may write.
/// Setup, teardown and the pre-CSI verify-only pass all use exactly this;
/// `Ok(None)` when it does not exist and `create` is false.
///
/// # Errors
/// [`ErrorKind::Volume`].
pub fn open_pod_image_dir(
    root: &std::fs::File,
    pod_uid: &str,
    create: bool,
) -> Result<Option<std::fs::File>> {
    let fail = |what: &str, e: &dyn core::fmt::Display| {
        err(
            ErrorKind::Volume,
            format!("image volumes of pod {pod_uid:?}: {what}: {e}"),
        )
    };
    rk_projected::validate_volume_name(pod_uid).map_err(|e| fail("pod uid", &e))?;
    if pod_uid.starts_with('.') {
        return Err(fail("pod uid", &"a dot entry is never a pod"));
    }
    if create {
        match mkdirat(root, pod_uid, Mode::from_raw_mode(0o700)) {
            Ok(()) => {}
            Err(e) if e == Errno::EXIST => {}
            Err(e) => return Err(fail("mkdir", &e)),
        }
    }
    let dir = match rk_mount::open_beneath_no_xdev(
        root,
        pod_uid,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
    ) {
        Ok(fd) => fd,
        Err(e) if !create && e.errno() == Some(Errno::NOENT) => return Ok(None),
        Err(e) if e.is_escape() => {
            return Err(fail(
                "open (RESOLVE_NO_XDEV)",
                &"a mount covers the directory (refusing to use or remove it)",
            ));
        }
        Err(e) => return Err(fail("open (RESOLVE_NO_XDEV)", &e)),
    };
    let same_mount = rk_mount::mount_id(&dir).map_err(|e| fail("mount id", &e))?
        == rk_mount::mount_id(root).map_err(|e| fail("root mount id", &e))?;
    if !same_mount {
        return Err(fail("mount", &"not on the image-volume root mount"));
    }
    let st = fstat(&dir).map_err(|e| fail("stat", &e))?;
    if st.st_uid != rustix::process::geteuid().as_raw() || st.st_mode & 0o022 != 0 {
        return Err(fail("owner / mode", &"not a kubelet-private directory"));
    }
    if create && st.st_mode & 0o077 != 0 {
        rustix::fs::fchmod(&dir, Mode::from_raw_mode(0o700)).map_err(|e| fail("chmod 0700", &e))?;
    }
    Ok(Some(std::fs::File::from(dir)))
}

/// Fails closed unless the mount `target` lives on (the destination parent
/// of the next `move_mount`) has NO `shared:` peer group in
/// `/proc/self/mountinfo`: attaching below it can never propagate a copy.
fn verify_unshared(target: BorrowedFd<'_>, name: &str) -> Result<()> {
    let id = rk_mount::mount_id(target).map_err(|e| {
        err(
            ErrorKind::Volume,
            format!("image volume {name:?}: mount id: {e}"),
        )
    })?;
    if with_mountinfo(id, |m| m.shared) == Some(false) {
        Ok(())
    } else {
        Err(err(
            ErrorKind::Volume,
            format!(
                "image volume {name:?}: the destination mount is shared or unknown (refusing to attach)"
            ),
        ))
    }
}

/// The pinned kubelet-owned directories an image volume is materialised
/// with.
#[derive(Clone, Copy, Debug)]
pub struct ImageVolumeDirs<'a> {
    /// `<image-volume root>/<pod uid>` (`0700`, on the private image-volume
    /// root mount): the volume's mount point lives here.
    pub mounts: &'a std::fs::File,
    /// `<pod>/`[`IMAGE_VOLUME_RECORDS_DIR`].
    pub records: &'a std::fs::File,
    /// `<pod>/`[`IMAGE_VOLUME_BASE_DIR`] ([`open_image_volume_base`]).
    pub base: &'a std::fs::File,
    /// The pinned kubelet image store root.
    pub store: &'a std::fs::File,
    /// Its configured path (layer paths are checked against it).
    pub store_root: &'a Path,
}

/// Mounts image volume `name` read-only at `mounts/name` and returns the
/// pinned `O_PATH` handle on its root. See the module documentation for the
/// invariants. The name is claimed (recorded) first. The recorded overlay
/// of the same image generation is adopted (after re-pinning and
/// re-checking every layer, exactly like a fresh mount, and only with no
/// mount nested beneath it — `no_nested_mounts`); the recorded
/// overlay of another generation is unmounted ([`unmount_verified`]); any
/// other mount is refused. Everything about the new overlay is verified on
/// the still-detached `fsmount` fd (a failure just drops it); only a
/// failed post-attach re-verification needs a (verified) unmount.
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
    // 1. Claim the name.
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
    match mkdirat(dirs.mounts, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => {}
        Err(e) if e == Errno::EXIST => {}
        Err(e) => return Err(sys_err(name, "mkdir", e)),
    }
    let mut top = pin_target(dirs.mounts, name)?;
    match classify(dirs.mounts, &top, Some(&rec), name)? {
        Top::Overlay if rec.volume == *iv => {
            // Adopted only with NOTHING mounted inside it: the runtime's
            // recursive bind of the volume would otherwise hand a nested
            // (foreign) mount to a new container.
            no_nested_mounts(&rec, name)?;
            return Ok(top);
        }
        Top::Overlay => {
            // The kubelet's own overlay of another generation.
            unmount_verified(dirs.mounts, name, &rec)?;
            rec = rec.without_overlay();
            write_record(dirs.records, name, &rec)?;
            top = pin_target(dirs.mounts, name)?;
            if classify(dirs.mounts, &top, Some(&rec), name)? != Top::Unmounted {
                return Err(foreign_mount(name));
            }
        }
        Top::Unmounted => {}
        Top::Foreign => return Err(foreign_mount(name)),
    }
    let dir = rk_mount::open_beneath_no_symlinks(
        dirs.mounts,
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
        || dev_ino(dir.as_fd()).ok() != dev_ino(top.as_fd()).ok()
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
    // 4. Create the overlay and verify EVERYTHING on the detached fd: any
    //    failure here just drops it (nothing to unmount).
    let mnt = new_overlay(name, &lowers)?;
    verify_overlay_root(mnt.as_fd(), name)?;
    let (mount_id_kind, mount_id, legacy_mount_id) = mount_identity(mnt.as_fd(), name)?;
    let (dev, ino) = dev_ino(mnt.as_fd()).map_err(|e| sys_err(name, "stat overlay", e))?;
    let rec = ImageVolumeRecord {
        volume: iv.clone(),
        mount_id_kind,
        mount_id,
        legacy_mount_id,
        dev,
        ino,
    };
    // 5. Record ownership BEFORE the mount becomes reachable (the 64 KiB
    //    record cap is enforced here, before any attach).
    write_record(dirs.records, name, &rec)?;
    // 6. Publish below a verified non-shared mount: the detached overlay
    //    is private and stays private (no peer group to join).
    let attached = verify_unshared(top.as_fd(), name).and_then(|()| {
        rustix::mount::move_mount(
            &mnt,
            "",
            &top,
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )
        .map_err(|e| sys_err(name, "move_mount", e))
    });
    if let Err(cause) = attached {
        // Never attached: dropping `mnt` dissolves it.
        return Err(with_cleanup(
            cause,
            write_record(dirs.records, name, &rec.without_overlay()),
        ));
    }
    drop(mnt);
    // 7. Re-pin by name: it must be exactly the recorded overlay.
    let root = pin_target(dirs.mounts, name)?;
    if classify(dirs.mounts, &root, Some(&rec), name)? == Top::Overlay {
        return Ok(root);
    }
    let cause = err(
        ErrorKind::Volume,
        format!("image volume {name:?}: the published volume is not the overlay just created"),
    );
    match unmount_verified(dirs.mounts, name, &rec) {
        Ok(()) => Err(with_cleanup(
            cause,
            write_record(dirs.records, name, &rec.without_overlay()),
        )),
        // The record stays: teardown re-verifies before unmounting.
        Err(e) => Err(with_cleanup(cause, Err(e))),
    }
}

/// Teardown of the image volume entry `mounts/name` (pod deletion:
/// `detach`; node-shutdown release: keep). Every entry of a pod's
/// image-volume directory is an image volume — recorded or not — so a
/// mount there is only ever the recorded overlay (unmounted through
/// [`unmount_verified`] on pod deletion, kept otherwise); any other mount,
/// or a mount without a valid record (e.g. setup failed before reaching
/// this volume), is refused: nothing is unmounted and the pass fails (the
/// pod directory is kept). Returns the number of mounts detached.
///
/// # Errors
/// [`ErrorKind::Volume`].
pub fn release_image_volume(
    mounts: &std::fs::File,
    name: &str,
    rec: Option<&ImageVolumeRecord>,
    detach: bool,
) -> Result<usize> {
    let Some(top) = pin_entry(mounts, name)? else {
        return Ok(0);
    };
    match classify(mounts, &top, rec, name)? {
        Top::Unmounted => Ok(0),
        Top::Foreign => Err(foreign_mount(name)),
        Top::Overlay if !detach => rec.map_or(Ok(0), |rec| no_nested_mounts(rec, name).map(|()| 0)),
        Top::Overlay => match rec {
            Some(rec) => unmount_verified(mounts, name, rec).map(|()| 1),
            None => Err(foreign_mount(name)),
        },
    }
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
            mount_id_kind: MountIdKind::Unique,
            mount_id: 4242,
            legacy_mount_id: 17,
            dev: 77,
            ino: 2,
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
            text.replace("legacy_mount_id 17", "legacy_mount_id -1"),
            text.replace("mount_id_kind unique", "mount_id_kind other"),
            text.replace("mount_id_kind unique\n", ""),
            text.lines().take(8).collect::<Vec<_>>().join("\n"),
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
        assert!(!claim.has_overlay() && claim.legacy_mount_id == 0);
        assert_eq!(
            ImageVolumeRecord::decode(&claim.encode().expect("claim")),
            Some(claim.clone())
        );
        assert_eq!(rec.without_overlay(), claim);
        let mut legacy = rec.clone();
        legacy.mount_id_kind = MountIdKind::Legacy;
        assert_eq!(
            ImageVolumeRecord::decode(&legacy.encode().expect("legacy")),
            Some(legacy)
        );
        let mut empty = rec;
        empty.volume.layers.clear();
        assert_eq!(empty.encode(), None);
    }

    /// The writer enforces the reader's 64 KiB cap BEFORE writing anything
    /// (and so before any overlay is attached): an oversized record is
    /// rejected cleanly and no file (nor temp file) is created.
    #[test]
    fn oversized_records_are_rejected_before_write() {
        let root = scratch("oversized");
        let dir = std::fs::File::open(&root).expect("open");
        let long = format!("/{}", "d".repeat(500));
        let mut rec = record();
        rec.volume.layers = (0..MAX_IMAGE_VOLUME_LAYERS)
            .map(|i| PathBuf::from(format!("{long}/images/layers/sha256/{i:064x}/rootfs")))
            .collect();
        let text = rec.encode().expect("representable");
        assert!(u64::try_from(text.len()).expect("len") > MAX_RECORD_BYTES);
        let e = write_record(&dir, "volume", &rec).expect_err("oversized");
        assert!(e.detail().contains("exceeds"), "{}", e.detail());
        assert_eq!(
            std::fs::read_dir(&root).expect("ls").count(),
            0,
            "nothing written"
        );
        let _cleanup = std::fs::remove_dir_all(&root).is_err();
    }

    /// `/proc/self/mountinfo` lines: ID, per-mount options, `shared:` peer
    /// group and filesystem type.
    #[test]
    fn mountinfo_lines_parse_strictly() {
        let p = |l: &'static str| MountInfo::parse(l.as_bytes());
        let b = str::as_bytes;
        let shared = p(
            "36 35 98:0 /mnt1 /mnt/a rw,noatime master:1 shared:7 - ext3 /dev/root rw,errors=continue",
        )
        .expect("parse");
        assert_eq!(
            (shared.id, shared.parent, shared.mountpoint),
            (36, 35, b("/mnt/a"))
        );
        assert!(shared.shared && !shared.read_only());
        assert_eq!(shared.fs_type, b("ext3"));
        assert_eq!((shared.dev, shared.root), (b("98:0"), b("/mnt1")));
        let ovl = p(
            "512 40 0:77 / /var/lib/k/image-volumes-root/u/v ro,nosuid,nodev,relatime - overlay overlay ro,lowerdir+=x",
        )
        .expect("parse");
        assert!(!ovl.shared && ovl.read_only() && ovl.fs_type == b("overlay"));
        let slave = p("7 1 0:5 / /x rw master:3 - tmpfs tmpfs rw").expect("parse");
        assert!(!slave.shared, "a pure slave never propagates out");
        // Real CNI hosts: `nsfs` rows carry a non-path root.
        let nsfs = p("600 28 0:4 net:[4026531833] /run/netns/cni-1 rw shared:300 - nsfs nsfs rw")
            .expect("nsfs row");
        assert_eq!(
            (nsfs.root, nsfs.mountpoint, nsfs.fs_type),
            (b("net:[4026531833]"), b("/run/netns/cni-1"), b("nsfs"))
        );
        // Paths are raw bytes: a non-UTF-8 mount point parses too.
        let raw = MountInfo::parse(b"77 22 0:50 / /tmp/caf\xe9\xff\\040x rw - tmpfs tmpfs rw")
            .expect("non-UTF-8 row");
        assert_eq!(raw.mountpoint, b"/tmp/caf\xe9\xff\\040x".as_slice());
        assert_eq!(
            escape_mountinfo_path(b"/tmp/caf\xe9\xff x"),
            b"/tmp/caf\xe9\xff\\040x".to_vec()
        );
        let spaced = p("8 7 0:6 / /a\\040b\\134c rw - tmpfs t rw").expect("parse");
        assert_eq!(
            spaced.mountpoint,
            escape_mountinfo_path(b"/a b\\c").as_slice()
        );
        assert_eq!(
            escape_mountinfo_path(b"/x\ty\nz"),
            b"/x\\011y\\012z".to_vec()
        );
        for bad in [
            "",
            "x 1 0:5 / /x rw - tmpfs t rw",
            "7 1 0:5 / /x rw tmpfs t rw",
            "7 1 0:5 / /x rw - ",
            "7 1 0:5  /x rw - tmpfs t rw",
            "7 1 05 / /x rw - tmpfs t rw",
        ] {
            assert_eq!(p(bad), None, "{bad:?}");
        }
    }

    /// The `mountinfo` side of `verify_root_bind` over a raw table: an
    /// unrelated mount with a non-UTF-8 path (and an `nsfs` row) never
    /// fails the check; the kubelet's self-bind passes; anything else
    /// (another directory, another parent, another device or filesystem
    /// type, another mount point) is foreign.
    #[test]
    fn root_bind_check_reads_raw_mountinfo() {
        let pods_at: &[u8] = b"/var/lib/kubelet/pods";
        let table = |me: &[u8]| -> Vec<u8> {
            let rows: [&[u8]; 5] = [
                b"1 0 8:1 / / rw shared:1 - ext4 /dev/sda1 rw\n".as_slice(),
                b"77 1 0:50 / /tmp/caf\xe9\xff\\040x rw - tmpfs tmpfs rw\n",
                b"600 1 0:4 net:[4026531833] /run/netns/cni-1 rw - nsfs nsfs rw\n",
                me,
                b"\n",
            ];
            rows.concat()
        };
        let own: &[u8] = b"90 1 8:1 /var/lib/kubelet/pods/.image-volumes-root /var/lib/kubelet/pods/.image-volumes-root rw - ext4 /dev/sda1 rw";
        assert!(
            core::str::from_utf8(&table(own)).is_err(),
            "the table is not UTF-8"
        );
        assert_eq!(check_root_bind(&table(own), 1, 90, pods_at), Ok(false));
        let shared: &[u8] = b"90 1 8:1 /var/lib/kubelet/pods/.image-volumes-root /var/lib/kubelet/pods/.image-volumes-root rw shared:9 - ext4 /dev/sda1 rw";
        assert_eq!(check_root_bind(&table(shared), 1, 90, pods_at), Ok(true));
        // `pods` on its own mount (root `/data` of the device, mounted at
        // `/var/lib/kubelet/pods`).
        let sub: [&[u8]; 2] = [
            b"5 1 8:2 /data /var/lib/kubelet/pods rw - xfs /dev/sdb rw\n".as_slice(),
            b"91 5 8:2 /data/.image-volumes-root /var/lib/kubelet/pods/.image-volumes-root rw - xfs /dev/sdb rw\n",
        ];
        let sub = sub.concat();
        assert_eq!(
            check_root_bind(&table(sub.as_slice()), 5, 91, pods_at),
            Ok(false)
        );
        let foreigns: [&[u8]; 7] = [
            // A bind of another directory of the same filesystem.
            b"90 1 8:1 /var/lib/kubelet/pods/other /var/lib/kubelet/pods/.image-volumes-root rw - ext4 /dev/sda1 rw".as_slice(),
            // Another filesystem (tmpfs) covering the root.
            b"90 1 0:60 / /var/lib/kubelet/pods/.image-volumes-root rw - tmpfs tmpfs rw",
            // Stacked on something else, not on the pods mount.
            b"90 77 8:1 /var/lib/kubelet/pods/.image-volumes-root /var/lib/kubelet/pods/.image-volumes-root rw - ext4 /dev/sda1 rw",
            // Another device / filesystem type.
            b"90 1 8:9 /var/lib/kubelet/pods/.image-volumes-root /var/lib/kubelet/pods/.image-volumes-root rw - ext4 /dev/sdz rw",
            b"90 1 8:1 /var/lib/kubelet/pods/.image-volumes-root /var/lib/kubelet/pods/.image-volumes-root rw - xfs /dev/sda1 rw",
            // Another mount point, or a non-path root.
            b"90 1 8:1 /var/lib/kubelet/pods/.image-volumes-root /elsewhere rw - ext4 /dev/sda1 rw",
            b"90 1 8:1 net:[1] /var/lib/kubelet/pods/.image-volumes-root rw - ext4 /dev/sda1 rw",
        ];
        for foreign in foreigns {
            assert!(
                check_root_bind(&table(foreign), 1, 90, pods_at).is_err(),
                "{}",
                String::from_utf8_lossy(foreign)
            );
        }
        // Missing mounts and malformed lines fail closed.
        assert!(check_root_bind(&table(own), 1, 99, pods_at).is_err());
        assert!(check_root_bind(&table(b"garbage".as_slice()), 1, 90, pods_at).is_err());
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
        let info = std::fs::read("/proc/self/mountinfo").expect("mountinfo");
        let want = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str());
        mountinfo_lines(&info)
            .filter_map(MountInfo::parse)
            .filter(|m| m.mountpoint == want)
            .count()
    }

    /// Whether any mount at `path` is in a shared peer group.
    fn shared_at(path: &Path) -> bool {
        let info = std::fs::read("/proc/self/mountinfo").expect("mountinfo");
        let want = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str());
        mountinfo_lines(&info)
            .filter_map(MountInfo::parse)
            .any(|m| m.mountpoint == want && m.shared)
    }

    fn mode_of(path: &Path) -> u32 {
        fstat(std::fs::File::open(path).expect("open"))
            .expect("st")
            .st_mode
            & 0o777
    }

    fn tmpfs(path: &Path, data: Option<&std::ffi::CStr>) {
        rustix::mount::mount(
            "tmpfs",
            path,
            "tmpfs",
            rustix::mount::MountFlags::empty(),
            data,
        )
        .expect("tmpfs");
    }

    /// A non-recursive bind of `source` onto `target`.
    fn bind(source: &Path, target: &Path) {
        use rustix::mount::{MoveMountFlags as M, OpenTreeFlags as T};
        let tree = rustix::mount::open_tree(
            rustix::fs::CWD,
            source,
            T::OPEN_TREE_CLONE | T::OPEN_TREE_CLOEXEC,
        )
        .expect("clone");
        rustix::mount::move_mount(
            &tree,
            "",
            rustix::fs::CWD,
            target,
            M::MOVE_MOUNT_F_EMPTY_PATH,
        )
        .expect("bind");
    }

    /// A foreign mount directly AT the not-yet-initialised image-volume
    /// root — another filesystem (shared or private), or a bind of another
    /// directory of the very same filesystem — is refused, and neither its
    /// mode nor its propagation is ever changed.
    fn foreign_mount_at_the_root_is_refused(
        mgr: &HostVolumeManager,
        uid: &str,
        plans: &[VolumePlan],
        image_root: &Path,
    ) {
        std::fs::create_dir_all(image_root).expect("mkdir root");
        tmpfs(image_root, Some(c"mode=0750"));
        rustix::mount::mount_change(image_root, MountPropagationFlags::SHARED).expect("shared");
        assert!(mgr.setup(uid, plans).is_err(), "shared foreign root mount");
        assert_eq!(mode_of(image_root), 0o750, "mode untouched");
        assert!(shared_at(image_root), "propagation untouched");
        rustix::mount::mount_change(image_root, MountPropagationFlags::PRIVATE).expect("private");
        assert!(mgr.setup(uid, plans).is_err(), "private foreign root mount");
        assert_eq!(mode_of(image_root), 0o750, "mode untouched");
        // Teardown (the pre-CSI verify-only pass and the deletion pass)
        // never trusts an absent `<uid>` below a foreign root mount: the
        // kubelet-owned `0750` tmpfs fails it and the pod directory and
        // its records are kept.
        let pod_dir = image_root.with_file_name(uid);
        assert!(
            !image_root.join(uid).exists(),
            "<uid> is absent below the cover"
        );
        assert!(mgr.teardown(uid).is_err(), "covered root: teardown refused");
        assert!(
            pod_dir.join(IMAGE_VOLUME_RECORDS_DIR).is_dir(),
            "the pod directory and its records are kept"
        );
        assert_eq!(mounts_at(image_root), 1, "nothing bound over it");
        rustix::mount::unmount(image_root, UnmountFlags::empty()).expect("drop foreign");
        // Same filesystem, same parent mount, but another directory.
        let other = image_root.with_file_name("other-dir");
        std::fs::create_dir_all(&other).expect("mkdir other");
        std::fs::set_permissions(&other, std::os::unix::fs::PermissionsExt::from_mode(0o750))
            .expect("chmod");
        bind(&other, image_root);
        assert!(mgr.setup(uid, plans).is_err(), "bind of another directory");
        assert_eq!(mode_of(&other), 0o750, "mode untouched");
        assert_eq!(mounts_at(image_root), 1, "nothing bound over it");
        rustix::mount::unmount(image_root, UnmountFlags::empty()).expect("drop bind");
        std::fs::remove_dir(&other).expect("rmdir other");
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

    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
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
        let image_root = root.join("kubelet/pods").join(IMAGE_VOLUME_ROOT_DIR);
        let pod_mounts = image_root.join(uid);
        let (vol, one) = (pod_mounts.join("volume"), pod_mounts.join("single"));

        let mgr = HostVolumeManager::new(&root.join("kubelet"), false);
        foreign_mount_at_the_root_is_refused(&mgr, uid, &plans, &image_root);
        // A foreign mount below the NOT-yet-initialised image-volume root:
        // the initial (non-recursive) self-bind would hide it — refused.
        let planted = image_root.join("planted");
        std::fs::create_dir_all(&planted).expect("mkdir");
        rustix::mount::mount(
            "tmpfs",
            &planted,
            "tmpfs",
            rustix::mount::MountFlags::empty(),
            None::<&std::ffi::CStr>,
        )
        .expect("foreign tmpfs");
        assert!(mgr.setup(uid, &plans).is_err(), "root over a foreign mount");
        assert_eq!(mounts_at(&image_root), 0, "no root bind was made");
        rustix::mount::unmount(&planted, UnmountFlags::empty()).expect("drop foreign");
        std::fs::remove_dir(&planted).expect("rmdir");
        let v = mgr.setup(uid, &plans).expect("setup");
        assert!(
            !mgr.list_pods()
                .expect("pods")
                .iter()
                .any(|p| p.starts_with('.')),
            "the image-volume root is never a pod"
        );
        assert_eq!(v.paths.get("volume"), Some(&vol), "below the image root");
        // ONE persistent private kubelet-level root mount (0700).
        assert_eq!(mounts_at(&image_root), 1);
        assert_eq!(
            fstat(std::fs::File::open(&image_root).expect("root"))
                .expect("st")
                .st_mode
                & 0o777,
            0o700
        );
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
            assert_eq!(
                rec.mount_id_kind == MountIdKind::Unique,
                unique_mount_id(h.as_fd()).is_some()
            );
        }
        // Neither the root nor any overlay is ever in a shared peer group.
        let info = std::fs::read("/proc/self/mountinfo").expect("mountinfo");
        for path in [&image_root, &vol, &one] {
            let want = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str());
            for l in mountinfo_lines(&info) {
                let m = MountInfo::parse(l).expect("mountinfo line");
                assert!(m.mountpoint != want || !m.shared, "never shared: {m:?}");
            }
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
        // By default each bind is private, read-only, never atomic-writer,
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
        let mounts = container_mounts(&c, &v, &BTreeSet::new(), false, true, &str::to_owned)
            .expect("mounts");
        for m in &mounts {
            assert!(
                m.read_only
                    && !m.non_recursive_read_only
                    && !m.atomic_writer
                    && !m.create_missing_sub_path
            );
            assert_eq!(m.propagation, rk_mount::MountPropagation::None);
        }
        let opened: Vec<bool> = mounts.iter().map(|m| m.open_source().is_ok()).collect();
        assert_eq!(
            opened,
            vec![true, true, false, false],
            "symlink subPaths refused"
        );
        // The shared Linux policy allows one-way propagation on read-only
        // mounts outside user namespaces. It must not make an image writable.
        let propagated = |prop, userns| {
            let c = v1::Container {
                volume_mounts: vec![vm("", Some(prop))],
                ..v1::Container::default()
            };
            container_mounts(&c, &v, &BTreeSet::new(), userns, true, &str::to_owned)
        };
        let one_way = propagated("HostToContainer", false).expect("one-way image mount");
        let [mount] = one_way.as_slice() else {
            panic!("expected one image mount");
        };
        assert!(mount.read_only && !mount.non_recursive_read_only);
        assert_eq!(
            mount.propagation,
            rk_mount::MountPropagation::HostToContainer
        );
        assert!(propagated("HostToContainer", true).is_err());
        assert!(propagated("Bidirectional", false).is_err());
        drop(one_way);
        // Idempotent re-setup reuses the very mounts (nothing stacked).
        let again = mgr.setup(uid, &plans).expect("re-setup");
        assert_eq!(root_id(&again, "volume"), root_id(&v, "volume"));
        assert_eq!((mounts_at(&vol), mounts_at(&one)), (1, 1));
        assert_eq!(
            mounts_at(&image_root),
            1,
            "the root mount is never re-bound"
        );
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
        assert_eq!(mounts_at(&vol), 1);
        // A mount nested INSIDE the overlay: unmounting the overlay would
        // take it along — teardown refuses and keeps everything.
        let nested = vol.join("dir");
        rustix::mount::mount(
            "tmpfs",
            &nested,
            "tmpfs",
            rustix::mount::MountFlags::empty(),
            None::<&std::ffi::CStr>,
        )
        .expect("nested tmpfs");
        assert!(mgr.teardown(uid).is_err(), "nested mount refused");
        assert_eq!((mounts_at(&vol), mounts_at(&nested)), (1, 1));
        assert!(pod_dir.exists(), "the pod directory is kept");
        // ... and never adopted: a re-setup (warm or restarted) would hand
        // the nested mount to a new container through the recursive bind.
        assert!(mgr.setup(uid, &plans).is_err(), "nested mount not adopted");
        let cold = HostVolumeManager::new(&root.join("kubelet"), false);
        assert!(
            cold.setup(uid, &plans).is_err(),
            "nested mount not adopted after a restart"
        );
        assert_eq!((mounts_at(&vol), mounts_at(&nested)), (1, 1));
        rustix::mount::unmount(&nested, UnmountFlags::empty()).expect("drop nested");
        // The node-shutdown release keeps the recorded overlays, and a
        // restarted kubelet (no cache) ADOPTS them: same generation, same
        // mount, nothing replaced under running containers.
        assert_eq!(
            mgr.release_memory_volumes(uid, &BTreeSet::new())
                .expect("release"),
            0
        );
        assert_eq!((mounts_at(&vol), mounts_at(&one)), (1, 1));
        let restarted = HostVolumeManager::new(&root.join("kubelet"), false);
        let adopted = restarted.setup(uid, &plans).expect("restart setup");
        assert_eq!(root_id(&adopted, "volume"), root_id(&v, "volume"));
        assert_eq!((mounts_at(&vol), mounts_at(&one)), (1, 1));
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
            2,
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
        assert_eq!(mounts_at(&vol), 1, "one overlay, the new one");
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
        assert!(!pod_dir.exists() && !pod_mounts.exists());
        assert_eq!(mounts_at(&image_root), 1, "the root mount persists");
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
        pod_image_dir_covered_by_a_mount_is_refused(root);
    }

    /// A mount directly on `<image-volume root>/<uid>` — an empty tmpfs, or
    /// a self-bind of the same filesystem — hides the pod's overlays: setup
    /// and teardown (including the pre-CSI verify-only pass) refuse it
    /// (`RESOLVE_NO_XDEV`) before enumerating, unmounting or removing
    /// anything.
    fn pod_image_dir_covered_by_a_mount_is_refused(root: &Path) {
        let uid = "pod-covered";
        let pod_dir = root.join("kubelet/pods").join(uid);
        let pod_mounts = root
            .join("kubelet/pods")
            .join(IMAGE_VOLUME_ROOT_DIR)
            .join(uid);
        let vol = pod_mounts.join("volume");
        let plans = vec![plan(
            "volume",
            vec![layer(&root.join("images"), 'f', false)],
        )];
        let mgr = HostVolumeManager::new(&root.join("kubelet"), false);
        let v = mgr.setup(uid, &plans).expect("setup");
        drop(v);
        assert_eq!(mounts_at(&vol), 1);
        for cover in ["tmpfs", "self-bind"] {
            if cover == "tmpfs" {
                tmpfs(&pod_mounts, None);
            } else {
                bind(&pod_mounts, &pod_mounts);
            }
            assert!(mgr.setup(uid, &plans).is_err(), "{cover}: setup refused");
            assert!(mgr.teardown(uid).is_err(), "{cover}: teardown refused");
            assert_eq!(mounts_at(&pod_mounts), 1, "{cover}: the cover is kept");
            assert!(pod_dir.exists(), "{cover}: the pod directory is kept");
            rustix::mount::unmount(&pod_mounts, UnmountFlags::empty()).expect("drop cover");
            assert_eq!(mounts_at(&vol), 1, "{cover}: the overlay is untouched");
        }
        mgr.teardown(uid).expect("teardown once uncovered");
        assert_eq!(mounts_at(&vol), 0);
        assert!(!pod_dir.exists() && !pod_mounts.exists());
    }

    /// Volume 1 fails setup, so setup never reaches (never claims) image
    /// volume 2, which already carries a foreign mount: pod deletion still
    /// runs EVERY entry of the pod's image-volume directory through the
    /// strict ownership check — it never falls back to a generic unmount —
    /// refuses to detach it and keeps the pod directory.
    fn first_setup_foreign_mount_is_never_detached(root: &Path, plans: &[VolumePlan]) {
        let uid = "pod-foreign-first";
        let pod_dir = root.join("kubelet/pods").join(uid);
        let vol = root
            .join("kubelet/pods")
            .join(IMAGE_VOLUME_ROOT_DIR)
            .join(uid)
            .join("volume");
        std::fs::create_dir_all(&vol).expect("mkdir");
        rustix::mount::mount(
            "tmpfs",
            &vol,
            "tmpfs",
            rustix::mount::MountFlags::empty(),
            None::<&std::ffi::CStr>,
        )
        .expect("foreign tmpfs");
        let store = root.join("images");
        let mut failing = vec![plan("broken", vec![layer(&store, 'e', true)])];
        failing.extend(plans.iter().cloned());
        let mgr = HostVolumeManager::new(&root.join("kubelet"), false);
        assert!(mgr.setup(uid, &failing).is_err(), "volume 1 fails setup");
        let records = std::fs::File::open(pod_dir.join(IMAGE_VOLUME_RECORDS_DIR)).expect("rec");
        assert_eq!(
            read_record(&records, "volume").expect("read"),
            None,
            "volume 2 was never reached"
        );
        assert!(mgr.teardown(uid).is_err(), "never detached on pod deletion");
        assert_eq!(mounts_at(&vol), 1);
        assert!(pod_dir.exists(), "the pod directory is kept");
        rustix::mount::unmount(&vol, UnmountFlags::empty()).expect("drop foreign");
        mgr.teardown(uid)
            .expect("teardown once the foreign mount is gone");
        assert!(!pod_dir.exists() && !vol.exists());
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
