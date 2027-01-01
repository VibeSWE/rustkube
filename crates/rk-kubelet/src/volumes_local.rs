//! Kubelet `local` persistent volume plugin support (`spec.local`): directory
//! and block-device filesystem volumes are bind-mounted into a kubelet-owned
//! per-pod staging path with an explicit global mount and refcounted
//! `fsGroup` for block devices, while raw block (`volumeMode: Block`) exposes
//! the source device path without holding any persistent descriptor.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, PoisonError};

use rk_mount::rustix::fs::{
    AtFlags, FileType, Mode, OFlags, RawDir, fchmod, fstat, mkdirat, open, openat, renameat,
    unlinkat,
};
use rk_mount::rustix::io::Errno;
use rk_mount::rustix::mount::{MountFlags, MountPropagationFlags, mount, mount_change};
use rk_mount::{FsGroupChangePolicy, FsGroupOptions, MountAttrs};

use rk_api_core::core_v1 as v1;

use crate::error::{Error, ErrorKind, Result, err};
use crate::volumes::{ClaimSource, VolumeKind};

/// Kubelet-owned sibling of `<pod>/volumes` carrying one marker per local PV
/// mount of the pod (used by teardown/orphan cleanup after a restart).
pub(crate) const LOCAL_MARKERS_DIR: &str = "local-volumes";
const DIR_MODE: u32 = 0o755;
const GLOBAL_MOUNT_SUBDIR: &str = "plugins/kubernetes.io/local-volume/mounts";

/// A planned `local` PV (`spec.local`): directory, block-device filesystem
/// (`volumeMode: Filesystem`) or raw block (`volumeMode: Block`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalVolume {
    /// PV name (`spec.local` backing identity, also the global mount dir).
    pub pv_name: String,
    /// `spec.local.path` (directory or block device).
    pub path: String,
    /// `spec.local.fsType` (empty: probe / default `ext4`).
    pub fs_type: String,
    /// `spec.volumeMode == "Block"` (raw block, exposed via `volumeDevices`).
    pub block: bool,
    /// `persistentVolumeClaim.readOnly`.
    pub read_only: bool,
    /// Pod `securityContext.fsGroup`.
    pub fs_group: Option<u32>,
    /// Pod `securityContext.fsGroupChangePolicy`.
    pub fs_group_change_policy: String,
}

/// Prepared/fingerprint half of one local volume plan (computed before the
/// pod stripe lock, like the other volume kinds).
#[derive(Clone, Copy, Debug)]
pub(crate) struct LocalPrepared {
    fingerprint: u64,
}

/// Per-local-PV reference state. The lock order is always per-pod stripe
/// lock first, then this registry lock.
#[derive(Debug, Default)]
struct LocalState {
    /// Active pod UIDs (with the pod volume names binding this local PV).
    pods: BTreeMap<String, BTreeSet<String>>,
    /// Global mount path for a block-device filesystem local PV.
    global_mount: Option<PathBuf>,
    global_mounted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct LocalKey {
    pv_name: String,
    path: String,
    raw_mode: bool,
    source_is_block: bool,
}

impl LocalKey {
    fn of(m: &Marker) -> Self {
        Self {
            pv_name: m.pv_name.clone(),
            path: m.path.clone(),
            raw_mode: m.raw_mode,
            source_is_block: m.source_is_block,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Marker {
    pv_name: String,
    path: String,
    fs_type: String,
    raw_mode: bool,
    source_is_block: bool,
    fingerprint: u64,
}

impl Marker {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(b"v1\0");
        for field in [
            self.pv_name.as_str(),
            self.path.as_str(),
            self.fs_type.as_str(),
            if self.raw_mode { "block" } else { "fs" },
            if self.source_is_block { "block" } else { "dir" },
        ] {
            out.extend_from_slice(field.as_bytes());
            out.push(0);
        }
        out.extend_from_slice(format!("{:x}", self.fingerprint).as_bytes());
        out.push(0);
        out
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut parts = bytes.split(|&b| b == 0);
        if parts.next()? != b"v1" {
            return None;
        }
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).ok();
        let pv_name = text(parts.next()?)?;
        let path = text(parts.next()?)?;
        let fs_type = text(parts.next()?)?;
        let raw_mode = match parts.next()? {
            b"block" => true,
            b"fs" => false,
            _ => return None,
        };
        let source_is_block = match parts.next()? {
            b"block" => true,
            b"dir" => false,
            _ => return None,
        };
        let fingerprint =
            u64::from_str_radix(core::str::from_utf8(parts.next()?).ok()?, 16).ok()?;
        Some(Self {
            pv_name,
            path,
            fs_type,
            raw_mode,
            source_is_block,
            fingerprint,
        })
    }
}

/// Reference-counted local PV registry (a field of [`crate::volumes::HostVolumeManager`]).
#[derive(Debug, Default)]
pub(crate) struct LocalVolumes {
    inner: Mutex<BTreeMap<LocalKey, LocalState>>,
    /// The node's `iscsi` volumes.
    pub(crate) iscsi: crate::volumes_iscsi_mount::InUse,
}

/// Teardown context needed to release markers and unmount idle global mounts.
pub(crate) struct LocalTeardown<'a> {
    pub(crate) registry: &'a LocalVolumes,
    pub(crate) pods_dir: &'a Path,
    pub(crate) kubelet_root: &'a Path,
}

/// Setup context passed under the pod stripe lock.
#[derive(Clone, Copy)]
pub(crate) struct SetupCtx<'a> {
    pub(crate) registry: &'a LocalVolumes,
    pub(crate) pods_dir: &'a Path,
    pub(crate) kubelet_root: &'a Path,
    pub(crate) parent: &'a File,
    pub(crate) marker_dir: Option<&'a File>,
    pub(crate) pod_uid: &'a str,
    pub(crate) name: &'a str,
}

fn local_err(what: impl Into<String>) -> Error {
    err(ErrorKind::Volume, what.into())
}

pub(crate) fn valid_component(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.contains('/') && !s.contains('\0')
}

fn validate_local(lv: &LocalVolume, name: &str) -> Result<()> {
    if !valid_component(name) {
        return Err(local_err(format!("invalid local volume name {name:?}")));
    }
    if !valid_component(&lv.pv_name) {
        return Err(local_err(format!("invalid local PV name {:?}", lv.pv_name)));
    }
    if !lv.path.starts_with('/') || lv.path.contains('\0') {
        return Err(local_err(format!(
            "local PV {:?}: path {:?} must be an absolute path without NUL",
            lv.pv_name, lv.path
        )));
    }
    Ok(())
}

struct Fnv(u64);
impl Fnv {
    const fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
    }
    fn write_len(&mut self, n: usize) {
        self.write(&u64::try_from(n).unwrap_or(u64::MAX).to_le_bytes());
    }
}

/// Fingerprints a local volume plan (including `fsGroup` and
/// `fsGroupChangePolicy`) before the stripe lock is taken.
pub(crate) fn prepare(_pod_uid: &str, name: &str, lv: &LocalVolume) -> Result<LocalPrepared> {
    validate_local(lv, name)?;
    let mut fp = Fnv::new();
    fp.write(b"local");
    for s in [
        lv.pv_name.as_str(),
        lv.path.as_str(),
        lv.fs_type.as_str(),
        lv.fs_group_change_policy.as_str(),
    ] {
        fp.write_len(s.len());
        fp.write(s.as_bytes());
    }
    fp.write(&[u8::from(lv.block), u8::from(lv.read_only)]);
    match lv.fs_group {
        Some(gid) => {
            fp.write(b"gid");
            fp.write(&gid.to_le_bytes());
        }
        None => fp.write(b"nogid"),
    }
    Ok(LocalPrepared { fingerprint: fp.0 })
}

fn open_source(lv: &LocalVolume) -> Result<(OwnedFd, FileType)> {
    let fd = open(
        lv.path.as_str(),
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| local_err(format!("open local PV {:?}: {e}", lv.path)))?;
    let st = fstat(&fd).map_err(|e| local_err(format!("stat local PV {:?}: {e}", lv.path)))?;
    Ok((fd, FileType::from_raw_mode(st.st_mode)))
}

pub(crate) fn open_dir_path(path: &Path) -> Result<OwnedFd> {
    open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| local_err(format!("open directory {}: {e}", path.display())))
}

pub(crate) fn open_dir_at(parent: impl AsFd, name: &str) -> Result<OwnedFd> {
    openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| local_err(format!("open directory {name:?}: {e}")))
}

pub(crate) fn ensure_staging_dir(parent: &File, name: &str) -> Result<OwnedFd> {
    match openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(fd),
        Err(Errno::NOENT) => {
            match mkdirat(parent, name, Mode::from_raw_mode(DIR_MODE)) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(e) => return Err(local_err(format!("mkdir staging {name:?}: {e}"))),
            }
            let fd = openat(
                parent,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| local_err(format!("open staging {name:?}: {e}")))?;
            fchmod(fd.as_fd(), Mode::from_raw_mode(DIR_MODE))
                .map_err(|e| local_err(format!("chmod staging {name:?}: {e}")))?;
            Ok(fd)
        }
        Err(e) => Err(local_err(format!("open staging {name:?}: {e}"))),
    }
}

pub(crate) fn pin_staging(parent: &File, name: &str) -> Result<OwnedFd> {
    openat(
        parent,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| local_err(format!("pin staging {name:?}: {e}")))
}

pub(crate) fn detach_staging_if_mounted(parent: &File, name: &str) -> Result<()> {
    let dir = match openat(
        parent,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => return Err(local_err(format!("open staging {name:?}: {e}"))),
    };
    if rk_mount::is_mount_root(parent, &dir).unwrap_or(false) {
        crate::image_volume::detach_fd(dir.as_fd())
            .map_err(|e| local_err(format!("detach staging {name:?}: {e}")))?;
    }
    Ok(())
}

fn global_mount_path(kubelet_root: &Path, pv_name: &str) -> Result<PathBuf> {
    if !valid_component(pv_name) {
        return Err(local_err(format!("invalid local PV name {pv_name:?}")));
    }
    Ok(kubelet_root.join(GLOBAL_MOUNT_SUBDIR).join(pv_name))
}

pub(crate) fn read_marker_names(dir: &File) -> Result<Vec<String>> {
    // The pinned directory can predate the markers. Btrfs may omit entries
    // added after open, and a previous scan may have consumed the cursor.
    // Reopen relative to the pin so each scan sees the current directory.
    let scan = open_dir_at(dir, ".")?;
    let mut buf = vec![core::mem::MaybeUninit::<u8>::uninit(); 4096];
    let mut names = Vec::new();
    let mut it = RawDir::new(&scan, &mut buf);
    while let Some(entry) = it.next() {
        let entry = entry.map_err(|e| local_err(format!("read local markers: {e}")))?;
        let raw = entry.file_name();
        let Ok(name) = raw.to_str() else {
            return Err(local_err("local marker with non-UTF-8 name"));
        };
        if name == "." || name == ".." || name.starts_with('.') {
            continue;
        }
        names.push(name.to_owned());
    }
    Ok(names)
}

/// The contents of marker `name`, `None` if there is no such marker.
pub(crate) fn read_marker_bytes(dir: &File, name: &str) -> Result<Option<Vec<u8>>> {
    let fd = match openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(local_err(format!("open local marker {name:?}: {e}"))),
    };
    let mut file = File::from(fd);
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut bytes)
        .map_err(|e| local_err(format!("read local marker {name:?}: {e}")))?;
    Ok(Some(bytes))
}

fn read_marker_file(dir: &File, name: &str) -> Result<Option<Marker>> {
    read_marker_bytes(dir, name)?
        .map(|bytes| {
            Marker::parse(&bytes)
                .ok_or_else(|| local_err(format!("malformed local marker {name:?}")))
        })
        .transpose()
}

fn write_marker_file(dir: &File, name: &str, marker: &Marker) -> Result<()> {
    write_marker_bytes(dir, name, &marker.encode())
}

/// Replaces marker `name` atomically and durably.
pub(crate) fn write_marker_bytes(dir: &File, name: &str, bytes: &[u8]) -> Result<()> {
    let tmp = format!(".{name}.tmp");
    match unlinkat(dir, tmp.as_str(), AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => {
            return Err(local_err(format!(
                "remove stale local marker {name:?}: {e}"
            )));
        }
    }
    let fd = openat(
        dir,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| local_err(format!("create local marker {name:?}: {e}")))?;
    let mut file = File::from(fd);
    file.write_all(bytes)
        .map_err(|e| local_err(format!("write local marker {name:?}: {e}")))?;
    file.sync_all()
        .map_err(|e| local_err(format!("fsync local marker {name:?}: {e}")))?;
    renameat(dir, tmp.as_str(), dir, name)
        .map_err(|e| local_err(format!("rename local marker {name:?}: {e}")))?;
    dir.sync_all()
        .map_err(|e| local_err(format!("fsync local marker dir for {name:?}: {e}")))?;
    Ok(())
}

pub(crate) fn remove_marker_file(dir: &File, name: &str) -> Result<()> {
    match unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(local_err(format!("remove local marker {name:?}: {e}"))),
    }
}

fn scan_markers(pods_dir: &Path) -> Result<Vec<(String, String, Marker)>> {
    scan_marker_files(pods_dir, LOCAL_MARKERS_DIR)?
        .into_iter()
        .map(|(pod, name, bytes)| match Marker::parse(&bytes) {
            Some(marker) => Ok((pod, name, marker)),
            None => Err(local_err(format!("malformed local marker {name:?}"))),
        })
        .collect()
}

/// Every marker `<pods_dir>/<pod>/<sub>/<volume>` as `(pod, volume, contents)`.
pub(crate) fn scan_marker_files(
    pods_dir: &Path,
    sub: &str,
) -> Result<Vec<(String, String, Vec<u8>)>> {
    let mut out = Vec::new();
    let rd = match std::fs::read_dir(pods_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(local_err(format!("scan local markers: {e}"))),
    };
    for entry in rd {
        let entry = entry.map_err(|e| local_err(format!("scan local markers: {e}")))?;
        let Ok(pod) = entry.file_name().into_string() else {
            continue;
        };
        if pod.starts_with('.') || !valid_component(&pod) {
            continue;
        }
        let dir = entry.path().join(sub);
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(local_err(format!(
                    "scan local markers {}: {e}",
                    dir.display()
                )));
            }
        };
        for file in rd {
            let file = file.map_err(|e| local_err(format!("scan local markers: {e}")))?;
            let Ok(name) = file.file_name().into_string() else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            let bytes = match std::fs::read(file.path()) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(local_err(format!("read local marker {name:?}: {e}"))),
            };
            out.push((pod.clone(), name, bytes));
        }
    }
    Ok(out)
}

fn sync_state_from_disk(state: &mut BTreeMap<LocalKey, LocalState>, pods_dir: &Path) -> Result<()> {
    for (pod, name, marker) in scan_markers(pods_dir)? {
        let key = LocalKey::of(&marker);
        let st = state.entry(key).or_default();
        st.pods.entry(pod).or_default().insert(name);
    }
    Ok(())
}

fn marker_used_elsewhere(pods_dir: &Path, exclude_pod: &str, marker: &Marker) -> Result<bool> {
    let key = LocalKey::of(marker);
    for (pod, _, other) in scan_markers(pods_dir)? {
        if pod != exclude_pod && LocalKey::of(&other) == key {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Pure selection of the filesystem type for a block-device local PV and
/// whether it must be formatted first.
pub(crate) fn select_block_fs(existing: Option<&str>, configured: &str) -> (String, bool) {
    let configured = configured.trim();
    match existing.map(str::trim).filter(|s| !s.is_empty()) {
        Some(fs) => (
            if configured.is_empty() {
                fs.to_owned()
            } else {
                configured.to_owned()
            },
            false,
        ),
        None => (
            if configured.is_empty() {
                "ext4".to_owned()
            } else {
                configured.to_owned()
            },
            true,
        ),
    }
}

const PROBE_FS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const MKFS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

pub(crate) fn command_output_with_timeout(
    cmd: &mut Command,
    timeout: std::time::Duration,
) -> std::io::Result<std::process::Output> {
    use std::io::Read as _;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_reader = std::thread::Builder::new()
        .name("local-vol-stdout".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = stdout_pipe {
                drop(r.read_to_end(&mut buf));
            }
            buf
        });
    let stderr_reader = std::thread::Builder::new()
        .name("local-vol-stderr".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = stderr_pipe {
                drop(r.read_to_end(&mut buf));
            }
            buf
        });
    let deadline = Instant::now() + timeout;
    let mut poll_delay = Duration::from_millis(1);
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None => {
                let now = Instant::now();
                if now >= deadline {
                    drop(child.kill());
                    drop(child.wait());
                    drop(stdout_reader);
                    drop(stderr_reader);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("command timed out after {}s", timeout.as_secs()),
                    ));
                }
                std::thread::sleep(poll_delay.min(deadline.saturating_duration_since(now)));
                poll_delay = (poll_delay * 2).min(Duration::from_millis(25));
            }
        }
    };
    let stdout = stdout_reader
        .ok()
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_reader
        .ok()
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// How much of each end of a device must be readable before it may count as
/// empty: every signature `blkid` looks for is inside.
const PROBE_SPAN: u64 = 2 * 1024 * 1024;

/// Reads both ends of `device`, and returns it open: while it is, `blkid`
/// sees the device just read.
fn open_readable(device: &str) -> std::io::Result<std::fs::File> {
    use std::io::{Error, Read as _, Seek as _, SeekFrom};
    let mut file = std::fs::File::open(device)?;
    let size = file.seek(SeekFrom::End(0))?;
    if size == 0 {
        return Err(Error::other("the device has no size"));
    }
    for start in [0, size.saturating_sub(PROBE_SPAN)] {
        file.seek(SeekFrom::Start(start))?;
        let want = PROBE_SPAN.min(size);
        let got = std::io::copy(&mut (&file).take(want), &mut std::io::sink())?;
        if got != want {
            return Err(Error::other(format!("read {got} of {want} bytes")));
        }
    }
    Ok(file)
}

/// The filesystem on `device`; `None` only when it is certain that there is
/// nothing, because the caller then formats the device.
///
/// `blkid` alone (upstream `GetDiskFormat`) cannot tell: it also exits with 2
/// for a device it could not open or read, and a disk that was just attached
/// has a device node some milliseconds before the kernel lets it be opened.
pub(crate) fn probe_block_fs(device: &str) -> Result<Option<String>> {
    let readable =
        open_readable(device).map_err(|e| local_err(format!("probe filesystem {device}: {e}")))?;
    let mut cmd = Command::new("blkid");
    cmd.args(["-p", "-s", "TYPE", "-s", "PTTYPE", "-o", "export", device]);
    let output = command_output_with_timeout(&mut cmd, PROBE_FS_TIMEOUT)
        .map_err(|e| local_err(format!("probe filesystem {device}: run blkid: {e}")))?;
    drop(readable);
    let said = String::from_utf8_lossy(&output.stderr);
    if output.status.code() == Some(2) && !said.trim().is_empty() {
        return Err(local_err(format!(
            "probe filesystem {device}: {}",
            said.trim()
        )));
    }
    read_blkid(
        output.status.code(),
        &String::from_utf8_lossy(&output.stdout),
    )
    .map_err(|why| local_err(format!("probe filesystem {device}: {why}")))
}

/// What `blkid -p -o export` said. Exit code 2 means nothing was found; any
/// other failure (8: contradictory signatures) says nothing about the data.
fn read_blkid(code: Option<i32>, stdout: &str) -> std::result::Result<Option<String>, String> {
    match code {
        Some(0) => {}
        Some(2) => return Ok(None),
        Some(code) => return Err(format!("blkid exited with {code}")),
        None => return Err("blkid was killed".to_owned()),
    }
    let value = |key: &str| {
        stdout
            .lines()
            .filter_map(|l| l.split_once('='))
            .find(|(k, v)| k.trim() == key && !v.trim().is_empty())
            .map(|(_, v)| v.trim().to_owned())
    };
    match (value("TYPE"), value("PTTYPE")) {
        (Some(fs), _) => Ok(Some(fs)),
        (None, Some(table)) => Err(format!(
            "the device has a {table} partition table; it is not formatted"
        )),
        (None, None) => Err("blkid reported neither a filesystem nor its absence".to_owned()),
    }
}

pub(crate) fn format_block_device(device: &str, fs_type: &str) -> Result<()> {
    let mut cmd = Command::new("mkfs");
    cmd.args(["-t", fs_type]);
    if matches!(fs_type, "ext2" | "ext3" | "ext4") {
        // Avoid interactive prompts on whole block devices (e.g. loop devices)
        // when stdin is closed, matching upstream mount-utils.
        cmd.arg("-F");
    }
    cmd.arg(device);
    let output = command_output_with_timeout(&mut cmd, MKFS_TIMEOUT)
        .map_err(|e| local_err(format!("format block device {device}: run mkfs: {e}")))?;
    if !output.status.success() {
        return Err(local_err(format!(
            "format block device {device} as {fs_type}: mkfs exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

pub(crate) fn proc_fd_path(fd: std::os::fd::BorrowedFd<'_>) -> String {
    format!("/proc/self/fd/{}", fd.as_raw_fd())
}

fn ensure_global_mount_dir(
    kubelet_root: &Path,
    pv_name: &str,
) -> Result<(PathBuf, OwnedFd, OwnedFd)> {
    let path = global_mount_path(kubelet_root, pv_name)?;
    crate::volumes::create_kubelet_dirs(&path)
        .map_err(|e| local_err(format!("mkdir {}: {e}", path.display())))?;
    let parent = open_dir_path(
        path.parent()
            .ok_or_else(|| local_err("global mount has no parent"))?,
    )?;
    let child = open_dir_at(&parent, pv_name)?;
    Ok((path, parent, child))
}

fn ensure_global_mount(
    lv: &LocalVolume,
    source_fd: &OwnedFd,
    kubelet_root: &Path,
) -> Result<(PathBuf, bool)> {
    let (path, parent, child) = ensure_global_mount_dir(kubelet_root, &lv.pv_name)?;
    if rk_mount::is_mount_root(&parent, &child).unwrap_or(false) {
        return Ok((path, false));
    }
    drop(child);
    let existing = probe_block_fs(&lv.path)?;
    let (fs_type, format) = select_block_fs(existing.as_deref(), &lv.fs_type);
    if format {
        format_block_device(&lv.path, &fs_type)?;
    }
    let source = proc_fd_path(source_fd.as_fd());
    mount(
        source.as_str(),
        path.as_path(),
        fs_type.as_str(),
        MountFlags::empty(),
        None,
    )
    .map_err(|e| local_err(format!("mount {} at {}: {e}", lv.path, path.display())))?;
    let mounted = open_dir_path(&path)?;
    if let Err(e) = mount_change(
        proc_fd_path(mounted.as_fd()),
        MountPropagationFlags::PRIVATE,
    ) {
        if let Err(rollback) = crate::image_volume::detach_fd(mounted.as_fd()) {
            return Err(local_err(format!(
                "make global mount private: {e}; rollback: {rollback}"
            )));
        }
        return Err(local_err(format!("make global mount private: {e}")));
    }
    Ok((path, true))
}

fn unmount_global_mount(kubelet_root: &Path, pv_name: &str) -> Result<()> {
    let path = global_mount_path(kubelet_root, pv_name)?;
    let Some(parent_path) = path.parent() else {
        return Ok(());
    };
    let parent = match open_dir_path(parent_path) {
        Ok(fd) => fd,
        Err(_) if !path.exists() => return Ok(()),
        Err(e) => return Err(e),
    };
    let child = match open_dir_at(&parent, pv_name) {
        Ok(fd) => fd,
        Err(_) if !path.exists() => return Ok(()),
        Err(e) => return Err(e),
    };
    if rk_mount::is_mount_root(&parent, &child).unwrap_or(false) {
        crate::image_volume::detach_fd(child.as_fd())
            .map_err(|e| local_err(format!("unmount global mount {}: {e}", path.display())))?;
    }
    drop(child);
    match unlinkat(&parent, pv_name, AtFlags::REMOVEDIR) {
        Ok(()) | Err(Errno::NOENT | Errno::BUSY | Errno::NOTEMPTY) => {}
        Err(e) => {
            return Err(local_err(format!(
                "rmdir global mount {}: {e}",
                path.display()
            )));
        }
    }
    Ok(())
}

pub(crate) fn fs_group_policy(policy: &str) -> FsGroupChangePolicy {
    if policy == "OnRootMismatch" {
        FsGroupChangePolicy::OnRootMismatch
    } else {
        FsGroupChangePolicy::Always
    }
}

fn release_marker_under_lock(
    state: &mut BTreeMap<LocalKey, LocalState>,
    pods_dir: &Path,
    kubelet_root: &Path,
    pod_uid: &str,
    volume_name: &str,
    marker: &Marker,
) -> Result<()> {
    let key = LocalKey::of(marker);
    if let Some(st) = state.get_mut(&key) {
        if let Some(vols) = st.pods.get_mut(pod_uid) {
            vols.remove(volume_name);
            if vols.is_empty() {
                st.pods.remove(pod_uid);
            }
        }
    }
    let still_used = state.get(&key).is_some_and(|st| !st.pods.is_empty())
        || marker_used_elsewhere(pods_dir, pod_uid, marker)?;
    if !still_used && marker.source_is_block && !marker.raw_mode {
        unmount_global_mount(kubelet_root, &marker.pv_name)?;
        if let Some(st) = state.get_mut(&key) {
            st.global_mounted = false;
            st.global_mount = None;
        }
    }
    if state
        .get(&key)
        .is_some_and(|st| st.pods.is_empty() && !st.global_mounted && st.global_mount.is_none())
    {
        state.remove(&key);
    }
    Ok(())
}

#[allow(clippy::print_stderr)]
fn warn_already_mounted(
    pod_uid: &str,
    name: &str,
    lv: &LocalVolume,
    requested: u32,
    have: Option<u32>,
) {
    eprintln!(
        "fs_group_already_mounted pod={pod_uid} volume={name} pv={} requested_fs_group={requested} \
         volume_gid={have:?} note=\"the volume is in use by another pod and keeps its ownership; \
         it may not be shareable\"",
        lv.pv_name
    );
}

pub(crate) fn rollback_failure(rollback: Result<()>, cause: Error) -> Error {
    match rollback {
        Ok(()) => cause,
        Err(rb) => local_err(format!("{cause}; rollback failed: {rb}")),
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn setup_inner(
    ctx: &SetupCtx<'_>,
    lv: &LocalVolume,
    marker: &Marker,
    marker_preexisting_same: bool,
) -> Result<Option<OwnedFd>> {
    let (src_fd, ft) = open_source(lv)?;
    let source_is_block = match ft {
        FileType::Directory => false,
        FileType::BlockDevice => true,
        _ => {
            return Err(local_err(format!(
                "local PV {:?}: path {:?} is neither a directory nor a block device",
                lv.pv_name, lv.path
            )));
        }
    };
    if source_is_block != marker.source_is_block {
        return Err(local_err("local source type changed during setup"));
    }
    let marker_dir = ctx
        .marker_dir
        .ok_or_else(|| local_err("local volume marker directory missing"))?;
    let old_marker = read_marker_file(marker_dir, ctx.name)?;
    let old_differs = old_marker.as_ref().is_some_and(|m| *m != *marker);

    let mut guard = ctx
        .registry
        .inner
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    sync_state_from_disk(&mut guard, ctx.pods_dir)?;
    if old_differs {
        detach_staging_if_mounted(ctx.parent, ctx.name)?;
        if let Some(old) = old_marker.as_ref() {
            release_marker_under_lock(
                &mut guard,
                ctx.pods_dir,
                ctx.kubelet_root,
                ctx.pod_uid,
                ctx.name,
                old,
            )?;
        }
        remove_marker_file(marker_dir, ctx.name)?;
    }
    let key = LocalKey::of(marker);
    let was_active = guard.get(&key).is_some_and(|st| {
        st.pods
            .get(ctx.pod_uid)
            .is_some_and(|v| v.contains(ctx.name))
    });
    let staging_dir = ensure_staging_dir(ctx.parent, ctx.name)?;
    if !marker_preexisting_same {
        write_marker_file(marker_dir, ctx.name, marker)?;
    }

    let mut mounted_global_now = false;
    let rollback =
        |guard: &mut BTreeMap<LocalKey, LocalState>, mounted_global_now: bool| -> Result<()> {
            if !was_active {
                if let Some(st) = guard.get_mut(&key) {
                    if let Some(vols) = st.pods.get_mut(ctx.pod_uid) {
                        vols.remove(ctx.name);
                        if vols.is_empty() {
                            st.pods.remove(ctx.pod_uid);
                        }
                    }
                }
            }
            if mounted_global_now && guard.get(&key).is_none_or(|st| st.pods.is_empty()) {
                unmount_global_mount(ctx.kubelet_root, &marker.pv_name)?;
                if let Some(st) = guard.get_mut(&key) {
                    st.global_mounted = false;
                    st.global_mount = None;
                }
            }
            if !marker_preexisting_same {
                remove_marker_file(marker_dir, ctx.name)?;
            }
            Ok(())
        };

    let prepared_source = (|| -> Result<OwnedFd> {
        if source_is_block {
            let (global_path, newly) = ensure_global_mount(lv, &src_fd, ctx.kubelet_root)?;
            mounted_global_now = newly;
            let st = guard.entry(key.clone()).or_default();
            st.global_mount = Some(global_path.clone());
            st.global_mounted = true;
            drop(src_fd);
            open_dir_path(&global_path)
        } else {
            Ok(src_fd)
        }
    })();
    let source_dir_fd = match prepared_source {
        Ok(fd) => fd,
        Err(e) => {
            return Err(rollback_failure(
                rollback(&mut guard, mounted_global_now),
                e,
            ));
        }
    };
    let mount_result = (|| -> Result<()> {
        let already_mounted = rk_mount::is_mount_root(ctx.parent, &staging_dir).unwrap_or(false);
        if !already_mounted {
            let tree = rk_mount::clone_tree(source_dir_fd.as_fd(), false)
                .map_err(|e| local_err(format!("clone local PV source: {e}")))?;
            let attached = tree
                .attach(staging_dir.as_fd(), &MountAttrs::hardened())
                .map_err(|e| local_err(format!("bind local PV at staging: {e}")))?;
            drop(attached);
        }
        Ok(())
    })();
    drop(staging_dir);
    drop(source_dir_fd);
    if let Err(e) = mount_result {
        return Err(rollback_failure(
            rollback(&mut guard, mounted_global_now),
            e,
        ));
    }
    let mounted_fd = match open_dir_at(ctx.parent, ctx.name) {
        Ok(fd) => fd,
        Err(e) => {
            return Err(rollback_failure(
                rollback(&mut guard, mounted_global_now),
                e,
            ));
        }
    };
    let other_active = guard
        .get(&key)
        .is_some_and(|st| st.pods.keys().any(|p| p != ctx.pod_uid));
    if let Some(gid) = lv.fs_group {
        if !other_active {
            let mut opts =
                FsGroupOptions::new(gid).with_policy(fs_group_policy(&lv.fs_group_change_policy));
            opts.read_only = lv.read_only;
            if let Err(e) = rk_mount::apply_fs_group(&mounted_fd, &opts) {
                drop(mounted_fd);
                return Err(rollback_failure(
                    rollback(&mut guard, mounted_global_now),
                    local_err(format!("local volume {:?}: fsGroup {gid}: {e}", ctx.name)),
                ));
            }
        } else {
            let have = fstat(&mounted_fd).ok().map(|st| st.st_gid);
            if have != Some(gid) {
                warn_already_mounted(ctx.pod_uid, ctx.name, lv, gid, have);
            }
        }
    }
    drop(mounted_fd);
    let handle = pin_staging(ctx.parent, ctx.name)?;
    let st = guard.entry(key).or_default();
    st.pods
        .entry(ctx.pod_uid.to_owned())
        .or_default()
        .insert(ctx.name.to_owned());
    Ok(Some(handle))
}

/// Sets up one filesystem or raw-block local volume under the pod stripe lock.
pub(crate) fn setup_locked(
    ctx: SetupCtx<'_>,
    lv: &LocalVolume,
    prep: LocalPrepared,
) -> Result<Option<OwnedFd>> {
    validate_local(lv, ctx.name)?;
    let (_, ft) = open_source(lv)?;
    if lv.block {
        if ft != FileType::BlockDevice {
            return Err(err(
                ErrorKind::Volume,
                format!(
                    "local PV {:?}: raw block path {:?} is not a block device",
                    lv.pv_name, lv.path
                ),
            ));
        }
        return Ok(None);
    }
    let source_is_block = match ft {
        FileType::Directory => false,
        FileType::BlockDevice => true,
        _ => {
            return Err(local_err(format!(
                "local PV {:?}: path {:?} is neither a directory nor a block device",
                lv.pv_name, lv.path
            )));
        }
    };
    let marker = Marker {
        pv_name: lv.pv_name.clone(),
        path: lv.path.clone(),
        fs_type: lv.fs_type.clone(),
        raw_mode: false,
        source_is_block,
        fingerprint: prep.fingerprint,
    };
    let marker_dir = ctx
        .marker_dir
        .ok_or_else(|| local_err("local volume marker directory missing"))?;
    let same = read_marker_file(marker_dir, ctx.name)?.is_some_and(|m| m == marker);
    setup_inner(&ctx, lv, &marker, same)
}

/// Releases every local PV reference of `pod_uid` after its bind mounts were
/// detached, unmounting any block-filesystem global mount whose refcount
/// reached zero. Idempotent; markers are removed only after release succeeds.
pub(crate) fn release_pod(
    teardown: &LocalTeardown<'_>,
    marker_dir: Option<&File>,
    pod_uid: &str,
) -> Result<()> {
    let Some(marker_dir) = marker_dir else {
        return Ok(());
    };
    let mut markers = Vec::new();
    for name in read_marker_names(marker_dir)? {
        if let Some(marker) = read_marker_file(marker_dir, &name)? {
            markers.push((name, marker));
        }
    }
    let mut state = teardown
        .registry
        .inner
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    for (name, marker) in &markers {
        release_marker_under_lock(
            &mut state,
            teardown.pods_dir,
            teardown.kubelet_root,
            pod_uid,
            name,
            marker,
        )?;
        remove_marker_file(marker_dir, name)?;
    }
    Ok(())
}

/// The [`ClaimSource`] of a `hostPath` or `local` PV that is not an adopted
/// `rancher.io/local-path` volume. Raw block `hostPath` stays unsupported;
/// `local` supports `Block` (raw block device) and block-device filesystems.
pub(crate) fn host_path_claim(pv_name: &str, pv: &v1::PersistentVolume) -> ClaimSource {
    let src = &pv.spec.persistent_volume_source;
    if let Some(local) = src.local.as_deref() {
        return ClaimSource::Local {
            pv_name: pv_name.to_owned(),
            path: local.path.clone(),
            fs_type: local.fs_type.clone().unwrap_or_default(),
            block: pv.spec.volume_mode.as_deref() == Some("Block"),
        };
    }
    let Some(hp) = src.host_path.as_deref() else {
        return ClaimSource::Unsupported(format!(
            "persistentvolume {pv_name} is not a CSI, hostPath, local, nfs or local-path volume"
        ));
    };
    if pv.spec.volume_mode.as_deref() == Some("Block") {
        return ClaimSource::Unsupported(format!(
            "persistentvolume {pv_name}: raw block (volumeMode: Block) hostPath volumes \
             are not supported"
        ));
    }
    ClaimSource::HostPath {
        path: hp.path.clone(),
        type_: hp.type_.clone().unwrap_or_default(),
    }
}

/// Plans a claim bound to a `local` PV after the upstream volume-mode check.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_claim(
    pod: &v1::Pod,
    name: &str,
    pv_name: &str,
    path: &str,
    fs_type: &str,
    block: bool,
    read_only: bool,
    fs_group: Option<u32>,
    fs_group_change_policy: String,
) -> Result<VolumeKind> {
    let source = format!("persistentvolume {pv_name}");
    crate::csi_claim::check_claim_volume_mode(pod, name, &source, block)?;
    Ok(VolumeKind::Local(Box::new(LocalVolume {
        pv_name: pv_name.to_owned(),
        path: path.to_owned(),
        fs_type: fs_type.to_owned(),
        block,
        read_only,
        fs_group,
        fs_group_change_policy,
    })))
}

/// Whether a volume root already carries `fs_group` as it was applied: the
/// group and `setgid` (always `true` without fsGroup). An `fstat` failure
/// answers `false` (the volume is set up again).
pub(crate) fn fs_group_root_ok(root: std::os::fd::BorrowedFd<'_>, fs_group: Option<u32>) -> bool {
    const SETGID: u32 = 0o2000;
    let Some(gid) = fs_group else {
        return true;
    };
    fstat(root).is_ok_and(|st| st.st_gid == gid && st.st_mode & SETGID != 0)
}

/// Removes `name` from a kind-marker directory (idempotent: an absent marker
/// or directory is fine; never follows a symlink).
pub(crate) fn unmark_volume(markers: Option<&File>, name: &str) -> Result<()> {
    let Some(markers) = markers else {
        return Ok(());
    };
    remove_marker_file(markers, name)
}

/// Maps an upstream `/var/lib/kubelet/...` hostPath to this server's actual
/// kubelet layout (`<root>/csi/{pods,plugins}`, `<root>/plugins_registry`).
pub(crate) fn host_path_for(kubelet_root: &Path, path: &str) -> PathBuf {
    let raw = Path::new(path);
    let Some(rest) = raw.strip_prefix("/var/lib/kubelet").ok() else {
        return raw.to_path_buf();
    };
    if rest.as_os_str().is_empty() {
        return kubelet_root.to_path_buf();
    }
    let rest = rest.strip_prefix("/").unwrap_or(rest);
    let mut components = rest.components();
    let first = components.next().map(std::path::Component::as_os_str);
    let tail = components.as_path();
    let base = match first {
        Some(f) if f == "pods" => kubelet_root.join("csi").join("pods"),
        Some(f) if f == "plugins" => kubelet_root.join("csi").join("plugins"),
        Some(f) if f == "plugins_registry" => kubelet_root.join("plugins_registry"),
        Some(f) if f == "pod-resources" => kubelet_root.join("pod-resources"),
        Some(f) if f == "csi" => kubelet_root.join("csi"),
        _ => return raw.to_path_buf(),
    };
    if tail.as_os_str().is_empty() {
        base
    } else {
        base.join(tail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;

    use crate::volumes::{HostVolumeManager, VolumeManager, VolumePlan};
    use crate::volumes::{PodVolumes, VolumeKind};

    fn scratch(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("rk-local-{name}-"))
            .tempdir()
            .expect("tempdir")
    }

    fn local_plan(
        name: &str,
        pv: &str,
        path: &Path,
        block: bool,
        read_only: bool,
        fs_group: Option<u32>,
        policy: &str,
    ) -> VolumePlan {
        VolumePlan {
            name: name.to_owned(),
            kind: VolumeKind::Local(Box::new(LocalVolume {
                pv_name: pv.to_owned(),
                path: path.to_string_lossy().into_owned(),
                fs_type: String::new(),
                block,
                read_only,
                fs_group,
                fs_group_change_policy: policy.to_owned(),
            })),
        }
    }

    fn can_mount_dir(path: &Path) -> bool {
        std::fs::File::open(path)
            .ok()
            .is_some_and(|f| rk_mount::clone_tree(&f, false).is_ok())
    }

    fn is_root() -> bool {
        rk_mount::rustix::process::geteuid().as_raw() == 0
    }

    #[test]
    fn fingerprint_covers_fs_group_and_policy() {
        let lv = LocalVolume {
            pv_name: "pv".to_owned(),
            path: "/mnt/disk".to_owned(),
            fs_type: String::new(),
            block: false,
            read_only: false,
            fs_group: None,
            fs_group_change_policy: String::new(),
        };
        let base = prepare("uid", "data", &lv).expect("prepare").fingerprint;
        let mut gid = lv.clone();
        gid.fs_group = Some(1234);
        let gid_fp = prepare("uid", "data", &gid).expect("prepare").fingerprint;
        assert_ne!(base, gid_fp);
        let mut policy = gid;
        policy.fs_group_change_policy = "OnRootMismatch".to_owned();
        assert_ne!(
            gid_fp,
            prepare("uid", "data", &policy)
                .expect("prepare")
                .fingerprint
        );
        let mut ro = lv;
        ro.read_only = true;
        assert_ne!(
            base,
            prepare("uid", "data", &ro).expect("prepare").fingerprint
        );
    }

    #[test]
    fn marker_scan_sees_new_entries_and_does_not_consume_the_pin() {
        let dir = scratch("rescan");
        let pin = File::open(dir.path()).unwrap();
        assert!(read_marker_names(&pin).unwrap().is_empty());
        write_marker_bytes(&pin, "first", b"v1").unwrap();
        assert_eq!(read_marker_names(&pin).unwrap(), ["first"]);
        assert_eq!(read_marker_names(&pin).unwrap(), ["first"]);
        remove_marker_file(&pin, "first").unwrap();
        write_marker_bytes(&pin, "second", b"v2").unwrap();
        assert_eq!(read_marker_names(&pin).unwrap(), ["second"]);
    }

    #[test]
    fn marker_round_trips_and_rejects_garbage() {
        let m = Marker {
            pv_name: "pv-1".to_owned(),
            path: "/mnt/disk".to_owned(),
            fs_type: "ext4".to_owned(),
            raw_mode: false,
            source_is_block: true,
            fingerprint: 0xdead_beef,
        };
        let bytes = m.encode();
        assert_eq!(Marker::parse(&bytes), Some(m));
        assert_eq!(Marker::parse(b"v1\0pv\0"), None);
        assert_eq!(Marker::parse(b"v2\0"), None);
    }

    #[test]
    fn block_fs_selection_covers_existing_configured_and_default() {
        assert_eq!(select_block_fs(None, ""), ("ext4".to_owned(), true));
        assert_eq!(select_block_fs(None, "xfs"), ("xfs".to_owned(), true));
        assert_eq!(
            select_block_fs(Some("ext4"), ""),
            ("ext4".to_owned(), false)
        );
        assert_eq!(
            select_block_fs(Some("ext4"), "ext4"),
            ("ext4".to_owned(), false)
        );
        assert_eq!(
            select_block_fs(Some("ext4"), "xfs"),
            ("xfs".to_owned(), false)
        );
    }

    /// `blkid` exits with 2 ("nothing found") for these too, and the caller
    /// would format a disk that holds data.
    #[test]
    fn a_device_that_cannot_be_read_is_never_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let empty = dir.path().join("no-size");
        std::fs::write(&empty, "").expect("write");
        let unreadable = dir.path().to_path_buf();
        for device in [dir.path().join("missing"), empty, unreadable] {
            let device = device.to_str().expect("utf-8");
            assert!(probe_block_fs(device).is_err(), "{device}");
        }
        for len in [512, PROBE_SPAN + 512, 3 * PROBE_SPAN] {
            let disk = dir.path().join("disk");
            std::fs::File::create(&disk)
                .and_then(|f| f.set_len(len))
                .expect("disk");
            open_readable(disk.to_str().expect("utf-8")).expect("a readable disk");
        }
    }

    /// Only a device `blkid` found empty may be formatted.
    #[test]
    fn only_a_certainly_empty_device_reads_as_unformatted() {
        assert_eq!(read_blkid(Some(2), ""), Ok(None));
        assert_eq!(
            read_blkid(Some(0), "DEVNAME=/dev/sdb\nTYPE=ext4\n"),
            Ok(Some("ext4".to_owned()))
        );
        assert_eq!(
            read_blkid(Some(0), "TYPE=vfat\nPTTYPE=dos\n"),
            Ok(Some("vfat".to_owned()))
        );
        assert!(read_blkid(Some(0), "PTTYPE=gpt\n").is_err_and(|e| e.contains("gpt")));
        for (code, out) in [(Some(8), ""), (Some(4), ""), (None, ""), (Some(0), "")] {
            assert!(read_blkid(code, out).is_err(), "{code:?} {out:?}");
        }
    }

    #[test]
    fn local_directory_bind_stages_elsewhere_and_teardown_detaches() {
        let tmp = scratch("bind");
        let root = tmp.path().join("kubelet-root");
        let source = tmp.path().join("source");
        std::fs::create_dir_all(&source).expect("source");
        std::fs::write(source.join("data"), b"local").expect("data");
        if !can_mount_dir(&source) {
            return;
        }
        let mgr = HostVolumeManager::new(&root, false);
        let plan = local_plan("data", "pv-local", &source, false, false, None, "");
        let vols = mgr.setup("uid-bind", &[plan]).expect("setup");
        let staging = &vols.paths["data"];
        assert!(
            staging.starts_with(root.join("pods/uid-bind/volumes")),
            "staging path {staging:?} is per-pod"
        );
        assert_eq!(std::fs::read(staging.join("data")).expect("read"), b"local");
        let src_mnt = rk_mount::mount_id(std::fs::File::open(&source).expect("open")).expect("src");
        let pinned_mnt = rk_mount::mount_id(&vols.handles["data"]).expect("pinned");
        assert_ne!(
            src_mnt, pinned_mnt,
            "the pinned handle must live on the staging bind mount, never the source mount"
        );
        assert!(vols.kubelet_managed.contains("data"));
        assert!(!vols.host_paths.contains("data"));
        mgr.teardown("uid-bind").expect("teardown");
        assert!(
            source.join("data").exists(),
            "source data survives teardown"
        );
    }

    #[test]
    fn local_directory_source_mount_can_be_unmounted_after_pod_delete() {
        let tmp = scratch("unmount");
        let root = tmp.path().join("kubelet-root");
        let real = tmp.path().join("real");
        let mounted = tmp.path().join("mounted");
        std::fs::create_dir_all(&real).expect("real");
        std::fs::create_dir_all(&mounted).expect("mountpoint");
        std::fs::write(real.join("sentinel"), b"keep").expect("write");
        if !is_root() || !can_mount_dir(&real) {
            return;
        }
        if let Err(e) = rk_mount::rustix::mount::mount_bind(&real, &mounted) {
            eprintln!("SKIP local source mount test: {e}");
            return;
        }
        let mgr = HostVolumeManager::new(&root, false);
        let plan = local_plan("data", "pv-mounted", &mounted, false, false, None, "");
        let vols = mgr.setup("uid-mounted", &[plan]).expect("setup");
        assert_eq!(
            std::fs::read(vols.paths["data"].join("sentinel")).expect("read"),
            b"keep"
        );
        mgr.teardown("uid-mounted").expect("teardown");
        rk_mount::rustix::mount::unmount(&mounted, rk_mount::rustix::mount::UnmountFlags::empty())
            .expect("host source mount must not be busy after pod delete");
    }

    #[test]
    #[allow(clippy::print_stderr)]
    fn local_fs_group_first_pod_only_and_rewalks_after_last_delete() {
        let tmp = scratch("fsgroup");
        let root = tmp.path().join("kubelet-root");
        let source = tmp.path().join("source");
        std::fs::create_dir_all(&source).expect("source");
        std::fs::write(source.join("child"), b"x").expect("write");
        if !is_root() || !can_mount_dir(&source) {
            return;
        }
        let (gid1, gid2) = (4242_u32, 4343_u32);
        let mgr = HostVolumeManager::new(&root, false);
        let p1 = local_plan("data", "pv-fsg", &source, false, false, Some(gid1), "");
        let _v1 = mgr.setup("uid-a", &[p1]).expect("pod a");
        let st = std::fs::metadata(&source).expect("stat");
        assert_eq!(st.gid(), gid1);
        assert_ne!(st.mode() & 0o2000, 0, "setgid applied");

        // A second pod joining while the first is active keeps ownership.
        let p2 = local_plan("data", "pv-fsg", &source, false, false, Some(gid2), "");
        let _v2 = mgr.setup("uid-b", &[p2]).expect("pod b");
        assert_eq!(std::fs::metadata(&source).expect("stat").gid(), gid1);

        // Both leave: the next first pod re-applies ownership with its gid.
        mgr.teardown("uid-a").expect("teardown a");
        mgr.teardown("uid-b").expect("teardown b");
        let p3 = local_plan("data", "pv-fsg", &source, false, false, Some(gid2), "");
        let _v3 = mgr.setup("uid-c", &[p3]).expect("pod c");
        assert_eq!(std::fs::metadata(&source).expect("stat").gid(), gid2);

        // OnRootMismatch: root already matches gid2; a late wrong-gid file
        // is not walked.
        mgr.teardown("uid-c").expect("teardown c");
        let late = source.join("late");
        std::fs::write(&late, b"late").expect("late");
        std::os::unix::fs::chown(&late, None, Some(0)).expect("chown late");
        let p4 = local_plan(
            "data",
            "pv-fsg",
            &source,
            false,
            false,
            Some(gid2),
            "OnRootMismatch",
        );
        let _v4 = mgr.setup("uid-d", &[p4]).expect("pod d");
        assert_eq!(
            std::fs::metadata(&late).expect("stat").gid(),
            0,
            "OnRootMismatch must skip the walk when the root already matches"
        );
        // Always walks and fixes the late file.
        let p5 = local_plan(
            "data",
            "pv-fsg",
            &source,
            false,
            false,
            Some(gid2),
            "Always",
        );
        mgr.teardown("uid-d").expect("teardown d");
        let _v5 = mgr.setup("uid-e", &[p5]).expect("pod e");
        assert_eq!(std::fs::metadata(&late).expect("stat").gid(), gid2);
        mgr.teardown("uid-e").expect("teardown e");
    }

    #[test]
    fn raw_block_local_exposes_device_without_pinning_a_handle() {
        let Some(dev) = [
            "/dev/zram0",
            "/dev/dm-0",
            "/dev/nvme0n1",
            "/dev/sda",
            "/dev/vda",
        ]
        .into_iter()
        .find(|p| {
            open(*p, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())
                .and_then(|fd| fstat(&fd))
                .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::BlockDevice)
        }) else {
            return;
        };
        let tmp = scratch("raw-block");
        let root = tmp.path().join("kubelet-root");
        let mgr = HostVolumeManager::new(&root, false);
        let plan = local_plan("raw", "pv-raw", Path::new(dev), true, false, None, "");
        let vols: PodVolumes = mgr.setup("uid-raw", &[plan]).expect("raw setup");
        assert_eq!(vols.paths["raw"], PathBuf::from(dev));
        assert!(
            !vols.handles.contains_key("raw"),
            "raw block must not keep a persistent fd on the source device"
        );
        let c = v1::Container {
            volume_devices: vec![v1::VolumeDevice {
                name: "raw".to_owned(),
                device_path: "/dev/xvda".to_owned(),
            }],
            ..v1::Container::default()
        };
        let mappings = crate::volumes::container_volume_devices(&c, &vols, &BTreeSet::new())
            .expect("volumeDevices");
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].host_path, dev);
        assert_eq!(mappings[0].container_path, "/dev/xvda");
        assert_eq!(mappings[0].permissions, "rwm");
        mgr.teardown("uid-raw").expect("teardown");
    }

    #[test]
    fn ensure_and_unmount_global_mount_dir_creates_and_cleans_pv_leaf() {
        let tmp = scratch("global-dir");
        let root = tmp.path().join("kubelet-root");
        std::fs::create_dir_all(&root).expect("root");
        let (path, parent, child) = ensure_global_mount_dir(&root, "local-pv-1").expect("create");
        assert!(path.is_dir(), "expected global mount leaf at {path:?}");
        assert!(!rk_mount::is_mount_root(&parent, &child).unwrap_or(false));
        drop((parent, child));
        // Idempotent when the leaf already exists.
        let (path2, _, _) = ensure_global_mount_dir(&root, "local-pv-1").expect("idempotent");
        assert_eq!(path2, path);
        // Unmounting an unmounted leaf removes the empty directory and is idempotent.
        unmount_global_mount(&root, "local-pv-1").expect("cleanup");
        assert!(!path.exists(), "empty global mount leaf should be removed");
        unmount_global_mount(&root, "local-pv-1").expect("cleanup idempotent");
    }
}
