//! Kubelet in-tree `nfs` volume plugin support (`spec.volumes[].nfs` and
//! `persistentVolume.spec.nfs`): mounts the remote NFS export (NFSv3/NFSv4)
//! directly at the pod's volume directory `<root>/pods/<uid>/volumes/<name>`
//! via `mount -t nfs` (delegating to `/sbin/mount.nfs` when `nfs-common` is
//! installed), honouring `pv.spec.mountOptions`, `readOnly` (PV, PVC, inline,
//! or trailing `ro` mount option), and `subPath` (via the kubelet's pinned
//! `O_PATH` root).
//!
//! Matches upstream `pkg/volume/nfs/nfs.go`:
//! - Each pod volume gets its own mount point (no global stage/refcount).
//! - NFS does not support `volumeMode: Block` or `fsGroup` ownership chowing.
//! - Pod deletion unmounts through [`crate::volumes_nfs_teardown`] before the
//!   pod directory is removed, so remote export contents are never touched.

use std::ffi::OsString;
use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_mount::rustix::fs::{AtFlags, Mode, OFlags, openat, renameat, unlinkat};
use rk_mount::rustix::io::Errno;
use rk_mount::rustix::mount::{MountPropagationFlags, mount_change};

use crate::error::{Error, ErrorKind, Result, err};
use crate::volumes::{ClaimSource, VolumeKind};
use crate::volumes_local::{
    command_output_with_timeout, ensure_staging_dir, pin_staging, proc_fd_path, valid_component,
};

/// Kubelet-owned sibling of `<pod>/volumes` carrying one marker per mounted NFS
/// volume of the pod (used to adopt unchanged mounts across resyncs/restarts
/// and detect spec drift).
pub(crate) const NFS_MARKERS_DIR: &str = "nfs-volumes";

/// Upper bound on a single `mount -t nfs` invocation so an unreachable NFS
/// server does not pin a kubelet blocking worker indefinitely.
const NFS_MOUNT_TIMEOUT: Duration = Duration::from_secs(60);

/// A planned in-tree `nfs` volume (inline `spec.volumes[].nfs` or PVC-backed
/// `pv.spec.nfs`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NfsVolume {
    /// Bound PV name (empty for inline `spec.volumes[].nfs` volumes).
    pub pv_name: String,
    /// `nfs.server` hostname or IPv4/IPv6 address.
    pub server: String,
    /// `nfs.path` exported absolute path on the server.
    pub path: String,
    /// Effective read-only flag (`pv.spec.nfs.readOnly`, `pvc.readOnly`,
    /// inline `nfs.readOnly`, or effective `ro` in `mount_options`).
    pub read_only: bool,
    /// `pv.spec.mountOptions` (empty for inline NFS volumes).
    pub mount_options: Vec<String>,
}

/// Prepared/fingerprint half of one NFS volume plan (computed before the pod
/// stripe lock, like [`crate::volumes_local::LocalPrepared`]).
#[derive(Clone, Copy, Debug)]
pub(crate) struct NfsPrepared {
    fingerprint: u64,
}

/// Setup context passed under the pod stripe lock.
#[derive(Clone, Copy)]
pub(crate) struct SetupCtx<'a> {
    pub(crate) parent: &'a File,
    pub(crate) volumes_dir: &'a Path,
    pub(crate) marker_dir: Option<&'a File>,
    pub(crate) name: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Marker {
    server: String,
    path: String,
    read_only: bool,
    fingerprint: u64,
}

impl Marker {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.server.len() + self.path.len() + 32);
        out.extend_from_slice(b"v1\0");
        out.extend_from_slice(self.server.as_bytes());
        out.push(0);
        out.extend_from_slice(self.path.as_bytes());
        out.push(0);
        out.extend_from_slice(if self.read_only { b"ro\0" } else { b"rw\0" });
        out.extend_from_slice(format!("{:x}", self.fingerprint).as_bytes());
        out.push(0);
        out
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut parts = bytes.split(|&b| b == 0);
        if parts.next()? != b"v1" {
            return None;
        }
        let server = String::from_utf8(parts.next()?.to_vec()).ok()?;
        let path = String::from_utf8(parts.next()?.to_vec()).ok()?;
        let read_only = match parts.next()? {
            b"ro" => true,
            b"rw" => false,
            _ => return None,
        };
        let fingerprint =
            u64::from_str_radix(core::str::from_utf8(parts.next()?).ok()?, 16).ok()?;
        Some(Self {
            server,
            path,
            read_only,
            fingerprint,
        })
    }
}

fn nfs_err(what: impl Into<String>) -> Error {
    err(ErrorKind::Volume, what.into())
}

fn has_forbidden_server_byte(b: u8) -> bool {
    b == 0 || b == b'/' || b == b',' || b.is_ascii_whitespace()
}

fn has_forbidden_option_byte(b: u8) -> bool {
    b == 0 || b == b',' || b == b'\r' || b == b'\n' || b.is_ascii_whitespace()
}

/// Validates an NFS volume plan against malformed or option-injecting fields.
pub(crate) fn validate_nfs(nv: &NfsVolume, name: &str) -> Result<()> {
    if !valid_component(name) {
        return Err(nfs_err(format!("invalid NFS volume name {name:?}")));
    }
    if nv.server.is_empty()
        || nv.server.starts_with('-')
        || nv.server.bytes().any(has_forbidden_server_byte)
    {
        return Err(nfs_err(format!(
            "NFS volume {name:?}: invalid server {:?}",
            nv.server
        )));
    }
    if !nv.path.starts_with('/') || nv.path.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(nfs_err(format!(
            "NFS volume {name:?}: path {:?} must be an absolute path without NUL or newlines",
            nv.path
        )));
    }
    for opt in &nv.mount_options {
        if opt.is_empty() || opt.bytes().any(has_forbidden_option_byte) {
            return Err(nfs_err(format!(
                "NFS volume {name:?}: invalid mount option {opt:?}"
            )));
        }
    }
    Ok(())
}

/// Formats `server` and `path` as a `mount.nfs` source string, bracketing bare
/// IPv6 literals.
#[must_use]
pub(crate) fn format_source(server: &str, path: &str) -> String {
    if server.contains(':') && !(server.starts_with('[') && server.ends_with(']')) {
        format!("[{server}]:{path}")
    } else {
        format!("{server}:{path}")
    }
}

/// Builds the comma-separated `-o` option list for `mount -t nfs`.
///
/// When `nv.read_only` is true, any explicit `rw` entry is stripped and `ro` is
/// ensured (without duplicating an existing `ro`).
#[must_use]
pub(crate) fn build_mount_options(nv: &NfsVolume) -> Option<String> {
    let mut opts: Vec<&str> =
        Vec::with_capacity(nv.mount_options.len() + usize::from(nv.read_only));
    let mut has_ro = false;
    for opt in &nv.mount_options {
        if nv.read_only && opt == "rw" {
            continue;
        }
        if opt == "ro" {
            has_ro = true;
        }
        opts.push(opt.as_str());
    }
    if nv.read_only && !has_ro {
        opts.push("ro");
    }
    (!opts.is_empty()).then(|| opts.join(","))
}

/// Builds the argument vector passed to `mount` for an NFS volume.
#[must_use]
pub(crate) fn build_mount_args(nv: &NfsVolume, target: &Path) -> Vec<OsString> {
    let mut args = Vec::with_capacity(7);
    args.push(OsString::from("-t"));
    args.push(OsString::from("nfs"));
    if let Some(opts) = build_mount_options(nv) {
        args.push(OsString::from("-o"));
        args.push(OsString::from(opts));
    }
    args.push(OsString::from("--"));
    args.push(OsString::from(format_source(&nv.server, &nv.path)));
    args.push(target.as_os_str().to_os_string());
    args
}

fn mount_options_read_only(options: &[String]) -> bool {
    options
        .iter()
        .rev()
        .find(|o| o.as_str() == "ro" || o.as_str() == "rw")
        .is_some_and(|o| o.as_str() == "ro")
}

/// The [`ClaimSource`] of a `PersistentVolume` backed by `spec.nfs`.
pub(crate) fn nfs_claim(
    pv_name: &str,
    pv: &v1::PersistentVolume,
    nfs: &v1::NFSVolumeSource,
) -> ClaimSource {
    if pv.spec.volume_mode.as_deref() == Some("Block") {
        return ClaimSource::Unsupported(format!(
            "persistentvolume {pv_name}: raw block (volumeMode: Block) NFS volumes \
             are not supported"
        ));
    }
    ClaimSource::Nfs(Box::new(NfsVolume {
        pv_name: pv_name.to_owned(),
        server: nfs.server.clone(),
        path: nfs.path.clone(),
        read_only: nfs.read_only,
        mount_options: crate::csi_claim::pv_mount_options(pv),
    }))
}

/// Plans a claim bound to an `nfs` PV after the upstream volume-mode check.
pub(crate) fn plan_claim(
    pod: &v1::Pod,
    name: &str,
    nv: &NfsVolume,
    claim_read_only: bool,
) -> Result<VolumeKind> {
    let source = format!("persistentvolume {}", nv.pv_name);
    crate::csi_claim::check_claim_volume_mode(pod, name, &source, false)?;
    let mut planned = nv.clone();
    planned.read_only |= claim_read_only || mount_options_read_only(&planned.mount_options);
    validate_nfs(&planned, name)?;
    Ok(VolumeKind::Nfs(Box::new(planned)))
}

/// Plans an inline `spec.volumes[].nfs` volume after the upstream volume-mode
/// check.
pub(crate) fn plan_inline(
    pod: &v1::Pod,
    name: &str,
    nfs: &v1::NFSVolumeSource,
) -> Result<VolumeKind> {
    let source = format!("nfs volume {name}");
    crate::csi_claim::check_claim_volume_mode(pod, name, &source, false)?;
    let planned = NfsVolume {
        pv_name: String::new(),
        server: nfs.server.clone(),
        path: nfs.path.clone(),
        read_only: nfs.read_only,
        mount_options: Vec::new(),
    };
    validate_nfs(&planned, name)?;
    Ok(VolumeKind::Nfs(Box::new(planned)))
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

/// Validates and fingerprints an NFS volume plan before the stripe lock is
/// taken.
pub(crate) fn prepare(_pod_uid: &str, name: &str, nv: &NfsVolume) -> Result<NfsPrepared> {
    validate_nfs(nv, name)?;
    let mut fp = Fnv::new();
    fp.write(b"nfs");
    for s in [nv.pv_name.as_str(), nv.server.as_str(), nv.path.as_str()] {
        fp.write_len(s.len());
        fp.write(s.as_bytes());
    }
    fp.write(&[u8::from(nv.read_only)]);
    fp.write_len(nv.mount_options.len());
    for opt in &nv.mount_options {
        fp.write_len(opt.len());
        fp.write(opt.as_bytes());
    }
    Ok(NfsPrepared { fingerprint: fp.0 })
}

fn read_marker_file(dir: &File, name: &str) -> Result<Option<Marker>> {
    let fd = match openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(nfs_err(format!("open NFS marker {name:?}: {e}"))),
    };
    let mut file = File::from(fd);
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut bytes)
        .map_err(|e| nfs_err(format!("read NFS marker {name:?}: {e}")))?;
    Marker::parse(&bytes)
        .map(Some)
        .ok_or_else(|| nfs_err(format!("malformed NFS marker {name:?}")))
}

fn write_marker_file(dir: &File, name: &str, marker: &Marker) -> Result<()> {
    let tmp = format!(".{name}.tmp");
    match unlinkat(dir, tmp.as_str(), AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => return Err(nfs_err(format!("remove stale NFS marker {name:?}: {e}"))),
    }
    let fd = openat(
        dir,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| nfs_err(format!("create NFS marker {name:?}: {e}")))?;
    let mut file = File::from(fd);
    file.write_all(&marker.encode())
        .map_err(|e| nfs_err(format!("write NFS marker {name:?}: {e}")))?;
    file.sync_all()
        .map_err(|e| nfs_err(format!("fsync NFS marker {name:?}: {e}")))?;
    renameat(dir, tmp.as_str(), dir, name)
        .map_err(|e| nfs_err(format!("rename NFS marker {name:?}: {e}")))?;
    dir.sync_all()
        .map_err(|e| nfs_err(format!("fsync NFS marker dir for {name:?}: {e}")))?;
    Ok(())
}

fn remove_marker_file(dir: &File, name: &str) -> Result<()> {
    match unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(nfs_err(format!("remove NFS marker {name:?}: {e}"))),
    }
}

/// Mount/unmount side of NFS setup, statically dispatched for unit tests.
trait NfsMounter {
    fn is_mount_root(&self, parent: &File, dir: &OwnedFd) -> bool;
    fn mount(&self, nv: &NfsVolume, target: &Path) -> Result<()>;
    fn make_private(&self, dir: &OwnedFd) -> Result<()>;
    fn detach(&self, dir: &OwnedFd) -> Result<()>;
}

struct KernelNfsMounter;

impl NfsMounter for KernelNfsMounter {
    fn is_mount_root(&self, parent: &File, dir: &OwnedFd) -> bool {
        rk_mount::is_mount_root(parent, dir).unwrap_or(false)
    }

    fn mount(&self, nv: &NfsVolume, target: &Path) -> Result<()> {
        let mut cmd = Command::new("mount");
        cmd.args(build_mount_args(nv, target));
        let output = command_output_with_timeout(&mut cmd, NFS_MOUNT_TIMEOUT).map_err(|e| {
            nfs_err(format!(
                "mount NFS {} at {}: run mount: {e}",
                format_source(&nv.server, &nv.path),
                target.display()
            ))
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = stderr.trim();
            return Err(nfs_err(format!(
                "mount NFS {} at {} failed ({}): {detail}",
                format_source(&nv.server, &nv.path),
                target.display(),
                output.status
            )));
        }
        Ok(())
    }

    fn make_private(&self, dir: &OwnedFd) -> Result<()> {
        mount_change(proc_fd_path(dir.as_fd()), MountPropagationFlags::PRIVATE)
            .map_err(|e| nfs_err(format!("make NFS mount private: {e}")))
    }

    fn detach(&self, dir: &OwnedFd) -> Result<()> {
        crate::image_volume::detach_fd(dir.as_fd())
            .map_err(|e| nfs_err(format!("detach NFS mount: {e}")))
    }
}

/// Ensures `parent/name` exists and pins it with `O_PATH` so an already-mounted
/// root-squashed NFS export (e.g. mode `0700` owned by a non-root UID) can be
/// opened without `EACCES`.
fn ensure_and_pin_dir(parent: &File, name: &str) -> Result<OwnedFd> {
    match openat(
        parent,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(fd),
        Err(Errno::NOENT) => {
            let _created = ensure_staging_dir(parent, name)?;
            pin_staging(parent, name)
        }
        Err(e) => Err(nfs_err(format!("open NFS mountpoint {name:?}: {e}"))),
    }
}

fn rollback_failure(rollback: Result<()>, cause: Error) -> Error {
    match rollback {
        Ok(()) => cause,
        Err(rb) => nfs_err(format!("{cause}; rollback failed: {rb}")),
    }
}

fn setup_locked_with<M: NfsMounter>(
    ctx: SetupCtx<'_>,
    nv: &NfsVolume,
    prep: NfsPrepared,
    mounter: &M,
) -> Result<Option<OwnedFd>> {
    validate_nfs(nv, ctx.name)?;
    let marker_dir = ctx
        .marker_dir
        .ok_or_else(|| nfs_err("NFS volume marker directory missing"))?;
    let marker = Marker {
        server: nv.server.clone(),
        path: nv.path.clone(),
        read_only: nv.read_only,
        fingerprint: prep.fingerprint,
    };
    let old_marker = read_marker_file(marker_dir, ctx.name)?;
    let same_marker = old_marker.as_ref() == Some(&marker);

    let staging = ensure_and_pin_dir(ctx.parent, ctx.name)?;
    let already_mounted = mounter.is_mount_root(ctx.parent, &staging);
    if already_mounted && same_marker {
        return Ok(Some(staging));
    }
    if already_mounted {
        mounter.detach(&staging)?;
        remove_marker_file(marker_dir, ctx.name)?;
    }
    drop(staging);

    write_marker_file(marker_dir, ctx.name, &marker)?;
    let target: PathBuf = ctx.volumes_dir.join(ctx.name);
    if let Err(e) = mounter.mount(nv, &target) {
        return Err(rollback_failure(
            remove_marker_file(marker_dir, ctx.name),
            e,
        ));
    }

    let mounted = match pin_staging(ctx.parent, ctx.name) {
        Ok(fd) => fd,
        Err(e) => {
            return Err(rollback_failure(
                remove_marker_file(marker_dir, ctx.name),
                e,
            ));
        }
    };
    if !mounter.is_mount_root(ctx.parent, &mounted) {
        return Err(rollback_failure(
            remove_marker_file(marker_dir, ctx.name),
            nfs_err(format!(
                "mount NFS {} at {} succeeded but target is not a mount root",
                format_source(&nv.server, &nv.path),
                target.display()
            )),
        ));
    }
    if let Err(e) = mounter.make_private(&mounted) {
        let detach_res = mounter.detach(&mounted);
        let rm_res = remove_marker_file(marker_dir, ctx.name);
        return Err(rollback_failure(detach_res.and(rm_res), e));
    }
    Ok(Some(mounted))
}

/// Sets up one NFS volume under the pod stripe lock.
pub(crate) fn setup_locked(
    ctx: SetupCtx<'_>,
    nv: &NfsVolume,
    prep: NfsPrepared,
) -> Result<Option<OwnedFd>> {
    setup_locked_with(ctx, nv, prep, &KernelNfsMounter)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn scratch(label: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("rk-kubelet-nfs-{label}-{}-{n}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&dir).is_err();
        std::fs::create_dir_all(&dir).expect("mkdir scratch");
        dir
    }

    #[derive(Default)]
    struct FakeMounter {
        mounted: RefCell<bool>,
        mounts: RefCell<Vec<Vec<OsString>>>,
        privates: RefCell<usize>,
        detaches: RefCell<usize>,
        fail_mount: bool,
        fail_private: bool,
        skip_mark_mounted: bool,
    }

    impl NfsMounter for FakeMounter {
        fn is_mount_root(&self, _parent: &File, _dir: &OwnedFd) -> bool {
            *self.mounted.borrow()
        }
        fn mount(&self, nv: &NfsVolume, target: &Path) -> Result<()> {
            self.mounts.borrow_mut().push(build_mount_args(nv, target));
            if self.fail_mount {
                return Err(nfs_err("injected mount failure"));
            }
            if !self.skip_mark_mounted {
                *self.mounted.borrow_mut() = true;
            }
            Ok(())
        }
        fn make_private(&self, _dir: &OwnedFd) -> Result<()> {
            if self.fail_private {
                return Err(nfs_err("injected private failure"));
            }
            *self.privates.borrow_mut() += 1;
            Ok(())
        }
        fn detach(&self, _dir: &OwnedFd) -> Result<()> {
            *self.detaches.borrow_mut() += 1;
            *self.mounted.borrow_mut() = false;
            Ok(())
        }
    }

    fn sample_nfs() -> NfsVolume {
        NfsVolume {
            pv_name: "pv-nfs".to_owned(),
            server: "10.244.1.5".to_owned(),
            path: "/export/data".to_owned(),
            read_only: false,
            mount_options: vec!["vers=3".to_owned(), "hard".to_owned()],
        }
    }

    #[test]
    fn format_source_handles_ipv4_hostname_and_ipv6() {
        assert_eq!(format_source("10.0.0.1", "/exp"), "10.0.0.1:/exp");
        assert_eq!(format_source("nfs.default.svc", "/"), "nfs.default.svc:/");
        assert_eq!(format_source("2001:db8::1", "/exp"), "[2001:db8::1]:/exp");
        assert_eq!(format_source("[2001:db8::1]", "/exp"), "[2001:db8::1]:/exp");
    }

    #[test]
    fn build_mount_options_and_args_enforce_read_only() {
        let mut nv = NfsVolume {
            server: "10.0.0.1".to_owned(),
            path: "/export".to_owned(),
            read_only: false,
            mount_options: Vec::new(),
            ..NfsVolume::default()
        };
        assert_eq!(build_mount_options(&nv), None);
        assert_eq!(
            build_mount_args(&nv, Path::new("/mnt/v")),
            vec!["-t", "nfs", "--", "10.0.0.1:/export", "/mnt/v"]
        );

        nv.mount_options = vec!["vers=3".to_owned(), "rw".to_owned(), "nolock".to_owned()];
        nv.read_only = true;
        assert_eq!(
            build_mount_options(&nv).as_deref(),
            Some("vers=3,nolock,ro")
        );
        assert_eq!(
            build_mount_args(&nv, Path::new("/mnt/v")),
            vec![
                "-t",
                "nfs",
                "-o",
                "vers=3,nolock,ro",
                "--",
                "10.0.0.1:/export",
                "/mnt/v",
            ]
        );

        nv.mount_options = vec!["vers=4.1".to_owned(), "ro".to_owned()];
        assert_eq!(build_mount_options(&nv).as_deref(), Some("vers=4.1,ro"));
    }

    #[test]
    fn validate_nfs_rejects_bad_inputs() {
        let good = sample_nfs();
        validate_nfs(&good, "data").expect("valid");
        assert!(validate_nfs(&good, "../bad").is_err());

        for bad_server in ["", "-o", "10.0.0.1/x", "10.0.0.1,ro", "a b", "a\0b"] {
            let mut nv = good.clone();
            nv.server = bad_server.to_owned();
            assert!(validate_nfs(&nv, "data").is_err(), "server={bad_server:?}");
        }
        for bad_path in ["", "relative", "/a\0b", "/a\nb", "/a\rb"] {
            let mut nv = good.clone();
            nv.path = bad_path.to_owned();
            assert!(validate_nfs(&nv, "data").is_err(), "path={bad_path:?}");
        }
        for bad_opt in ["", "a,b", "a b", "a\0b", "a\nb"] {
            let mut nv = good.clone();
            nv.mount_options = vec![bad_opt.to_owned()];
            assert!(validate_nfs(&nv, "data").is_err(), "opt={bad_opt:?}");
        }
    }

    #[test]
    fn marker_roundtrip_and_fingerprint_sensitivity() {
        let m = Marker {
            server: "10.0.0.1".to_owned(),
            path: "/export".to_owned(),
            read_only: true,
            fingerprint: 0xdead_beef_cafe_babe,
        };
        assert_eq!(Marker::parse(&m.encode()), Some(m));
        assert_eq!(Marker::parse(b"v2\0a\0/b\0ro\x001\0"), None);
        assert_eq!(Marker::parse(b"v1\0a\0/b\0xx\x001\0"), None);

        let a = sample_nfs();
        let mut b = a.clone();
        b.mount_options.push("nolock".to_owned());
        let mut c = a.clone();
        c.read_only = true;
        let fps: BTreeSet<u64> = [&a, &b, &c]
            .into_iter()
            .map(|v| prepare("pod-1", "data", v).expect("prep").fingerprint)
            .collect();
        assert_eq!(fps.len(), 3);
    }

    #[test]
    fn setup_locked_mounts_adopts_replaces_and_rolls_back() {
        let root = scratch("lifecycle");
        let vols_dir = root.join("volumes");
        let markers_dir = root.join(NFS_MARKERS_DIR);
        std::fs::create_dir_all(&vols_dir).unwrap();
        std::fs::create_dir_all(&markers_dir).unwrap();
        let parent = File::open(&vols_dir).unwrap();
        let markers = File::open(&markers_dir).unwrap();
        let ctx = SetupCtx {
            parent: &parent,
            volumes_dir: &vols_dir,
            marker_dir: Some(&markers),
            name: "data",
        };
        let nv = sample_nfs();
        let prep = prepare("pod-1", "data", &nv).unwrap();

        // 1. Mount failure rolls back the marker.
        let fail_m = FakeMounter {
            fail_mount: true,
            ..FakeMounter::default()
        };
        assert!(setup_locked_with(ctx, &nv, prep, &fail_m).is_err());
        assert!(!markers_dir.join("data").exists());

        // 2. make_private failure detaches and rolls back the marker.
        let fail_p = FakeMounter {
            fail_private: true,
            ..FakeMounter::default()
        };
        assert!(setup_locked_with(ctx, &nv, prep, &fail_p).is_err());
        assert_eq!(*fail_p.detaches.borrow(), 1);
        assert!(!markers_dir.join("data").exists());

        // 3. Initial mount succeeds, writes marker, makes private.
        let m = FakeMounter::default();
        assert!(setup_locked_with(ctx, &nv, prep, &m).unwrap().is_some());
        assert_eq!(m.mounts.borrow().len(), 1);
        assert_eq!(*m.privates.borrow(), 1);
        assert!(markers_dir.join("data").is_file());

        // 4. Re-setup with identical spec adopts without remounting.
        assert!(setup_locked_with(ctx, &nv, prep, &m).unwrap().is_some());
        assert_eq!(m.mounts.borrow().len(), 1);
        assert_eq!(*m.detaches.borrow(), 0);

        // 5. Re-setup with changed options detaches and remounts.
        let mut nv2 = nv;
        nv2.read_only = true;
        let prep2 = prepare("pod-1", "data", &nv2).unwrap();
        assert!(setup_locked_with(ctx, &nv2, prep2, &m).unwrap().is_some());
        assert_eq!(*m.detaches.borrow(), 1);
        assert_eq!(m.mounts.borrow().len(), 2);

        let _cleanup = std::fs::remove_dir_all(&root).is_err();
    }

    #[test]
    fn nfs_claim_reads_beta_mount_options_annotation() {
        let nfs = v1::NFSVolumeSource {
            server: "10.244.0.9".to_owned(),
            path: "/export/pvc-123".to_owned(),
            read_only: false,
        };
        let mut pv = v1::PersistentVolume::default();
        pv.metadata.annotations = Some(std::collections::BTreeMap::from([(
            crate::csi_claim::MOUNT_OPTION_ANNOTATION.to_owned(),
            "vers=3,ro".to_owned(),
        )]));
        let ClaimSource::Nfs(nv) = nfs_claim("pv-nfs", &pv, &nfs) else {
            panic!("expected ClaimSource::Nfs");
        };
        assert_eq!(nv.mount_options, vec!["vers=3", "ro"]);
        let pod = v1::Pod::default();
        let VolumeKind::Nfs(planned) = plan_claim(&pod, "data", &nv, false).expect("plan") else {
            panic!("expected VolumeKind::Nfs");
        };
        assert!(planned.read_only);
        assert_eq!(build_mount_options(&planned).as_deref(), Some("vers=3,ro"));
    }
}
