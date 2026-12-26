//! Hardened portable [`VolumeManager`] for non-Linux worker nodes (Windows &
//! macOS, N6).
//!
//! Enforces every invariant formally proved in
//! `RustKube.N6WindowsDnsAndVolumes`:
//! - Materializes ONLY `emptyDir` and `Payload` (`configMap`, `secret`,
//!   `downwardAPI`, `projected`) volumes beneath
//!   `<root>/pods/<pod_uid>/volumes/<plugin>/<name>`.
//! - Refuses `hostPath`, `csi`, `local`, `nfs`, and `image` volumes fail-closed.
//! - Rejects NTFS Alternate Data Streams / drive letters (`:`), traversal
//!   (`.` / `..`), path separators, control chars, trailing dots/spaces,
//!   case-insensitive collisions, and Windows reserved device names (`CON`,
//!   `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM1`..`COM9`, `LPT1`..`LPT9`,
//!   superscript `COM¹`..`LPT³`) at every segment.
//! - Protects `<root>/pods` with `0700` on Unix and a protected inheritable
//!   `SYSTEM` + `Administrators` DACL on Windows (`icacls` well-known SIDs).
//! - Validates the entire payload before mutating disk, skips unchanged files,
//!   writes updates atomically via `create_new` temp file + `rename`, and
//!   prunes stale entries last.
//! - Tears down real directories via `std::fs::remove_dir_all` (iterative,
//!   handle-based, symlink/junction-safe) and removes directory symlinks /
//!   Windows junctions via `remove_dir` on Windows.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rk_projected::{Payload, validate_payload, validate_volume_name};

use crate::error::{ErrorKind, Result, err};
use crate::runtime::VolumeHandle;
use crate::volumes::{PodVolumes, VolumeKind, VolumeManager, VolumePlan};

/// Windows reserved device basenames rejected on every portable node.
const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CONIN$",
    "CONOUT$",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "COM\u{00B9}",
    "COM\u{00B2}",
    "COM\u{00B3}",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
    "LPT\u{00B9}",
    "LPT\u{00B2}",
    "LPT\u{00B3}",
];

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn vol_err(msg: impl Into<String>) -> crate::error::Error {
    err(ErrorKind::Volume, msg)
}

/// `true` when `seg` is safe on Windows NTFS, macOS APFS, and Linux ext4
/// (mirrors `RustKube.N6WindowsDnsAndVolumes.isSafePortableSegment`).
#[must_use]
pub fn is_safe_portable_segment(seg: &str) -> bool {
    if seg.is_empty() || seg.len() > 255 || seg == "." || seg == ".." {
        return false;
    }
    if seg.ends_with('.') || seg.ends_with(' ') {
        return false;
    }
    if seg.bytes().any(|b| {
        b <= 0x1f
            || b == 0x7f
            || matches!(
                b,
                b'/' | b'\\' | b':' | b'*' | b'?' | b'"' | b'<' | b'>' | b'|'
            )
    }) {
        return false;
    }
    // Windows treats `CON.txt` and `NUL .txt` identically to `CON`/`NUL`.
    let stem = seg.split('.').next().unwrap_or(seg).trim_end_matches(' ');
    !WINDOWS_RESERVED_DEVICES
        .iter()
        .any(|d| d.eq_ignore_ascii_case(stem))
}

fn ensure_real_dir(path: &Path, private: bool) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(vol_err(format!(
                    "{} is not a real directory (symlink or file refused)",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[allow(unused_mut)]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            if private {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            #[cfg(not(unix))]
            let _ = private;
            builder
                .create(path)
                .map_err(|io_err| vol_err(format!("create directory {}: {io_err}", path.display())))
        }
        Err(e) => Err(vol_err(format!("stat {}: {e}", path.display()))),
    }
}

#[cfg(windows)]
fn protect_windows_pods_dacl(pods_dir: &Path) -> Result<()> {
    // Locale-independent well-known SIDs: NT AUTHORITY\SYSTEM (*S-1-5-18) and
    // BUILTIN\Administrators (*S-1-5-32-544) with object+container inheritance.
    let status = std::process::Command::new("icacls")
        .arg(pods_dir)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ])
        .status()
        .map_err(|e| vol_err(format!("protect ACL on {}: {e}", pods_dir.display())))?;
    if !status.success() {
        return Err(vol_err(format!(
            "icacls failed protecting {} (exit {status}); refusing to store Secrets without ACL protection",
            pods_dir.display()
        )));
    }
    Ok(())
}

fn ensure_dir_chain(base: &Path, segments: &[&str], private: bool) -> Result<PathBuf> {
    let mut cur = base.to_path_buf();
    ensure_real_dir(&cur, private)?;
    for &seg in segments {
        if !is_safe_portable_segment(seg) {
            return Err(vol_err(format!(
                "unsafe portable volume path segment {seg:?}"
            )));
        }
        cur.push(seg);
        ensure_real_dir(&cur, private)?;
    }
    Ok(cur)
}

fn remove_entry_safely(path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(vol_err(format!("stat {}: {e}", path.display()))),
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileTypeExt as _;
            if ft.is_symlink_dir() {
                return fs::remove_dir(path).map_err(|e| {
                    vol_err(format!("remove directory link {}: {e}", path.display()))
                });
            }
        }
        return fs::remove_file(path)
            .map_err(|e| vol_err(format!("unlink symlink {}: {e}", path.display())));
    }
    if ft.is_dir() {
        // std::fs::remove_dir_all is iterative, does not follow symlinks or
        // Windows junctions, and operates by handle on Windows.
        fs::remove_dir_all(path)
            .map_err(|e| vol_err(format!("remove_dir_all {}: {e}", path.display())))
    } else {
        fs::remove_file(path).map_err(|e| vol_err(format!("remove_file {}: {e}", path.display())))
    }
}

#[cfg(target_os = "linux")]
fn pin_handle(path: &Path) -> Result<VolumeHandle> {
    use rk_mount::rustix::fs::{Mode, OFlags, open};
    let fd = open(
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| vol_err(format!("pin handle {}: {e}", path.display())))?;
    Ok(VolumeHandle::new(fd))
}

#[cfg(not(target_os = "linux"))]
fn pin_handle(path: &Path) -> Result<VolumeHandle> {
    Ok(VolumeHandle::new(path.to_path_buf()))
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if let Ok(dir) = fs::File::open(parent) {
            let _synced = dir.sync_all().is_ok();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn write_file_atomic(path: &Path, data: &[u8], mode: Option<u32>) -> Result<()> {
    // Skip rewrite if an existing regular file already has identical bytes.
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || meta.file_type().is_dir() {
            return Err(vol_err(format!(
                "refusing to overwrite symlink or directory at {}",
                path.display()
            )));
        }
        if meta.len() == data.len() as u64 {
            if let Ok(existing) = fs::read(path) {
                if existing == data {
                    return Ok(());
                }
            }
        }
    }
    let Some(parent) = path.parent() else {
        return Err(vol_err(format!("path {} has no parent", path.display())));
    };
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".rk-tmp-{}-{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(m & 0o777);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()
    })();
    if let Err(e) = write_res {
        let _cleaned = fs::remove_file(&tmp).is_err();
        return Err(vol_err(format!("write {}: {e}", tmp.display())));
    }
    // PERF-ALLOW(unfsynced-dir-rename): portable non-Linux atomic file update; parent dir is synced below on Unix.
    if let Err(e) = fs::rename(&tmp, path) {
        let _cleaned = fs::remove_file(&tmp).is_err();
        return Err(vol_err(format!(
            "rename {} -> {}: {e}",
            tmp.display(),
            path.display()
        )));
    }
    sync_parent_dir(path);
    Ok(())
}

fn prune_stale_entries(dir: &Path, prefix: &str, keep_paths: &HashSet<String>) -> Result<()> {
    let rd = fs::read_dir(dir)
        .map_err(|e| vol_err(format!("read_dir {} for pruning: {e}", dir.display())))?;
    for entry in rd {
        let entry = entry.map_err(|e| vol_err(format!("read_dir entry: {e}")))?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            remove_entry_safely(&entry.path())?;
            continue;
        };
        let rel = if prefix.is_empty() {
            name_str.to_owned()
        } else {
            format!("{prefix}/{name_str}")
        };
        let lower = rel.to_ascii_lowercase();
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| vol_err(format!("stat {}: {e}", path.display())))?;
        if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
            let has_descendant = keep_paths
                .iter()
                .any(|k| k.starts_with(&format!("{lower}/")));
            if has_descendant {
                prune_stale_entries(&path, &rel, keep_paths)?;
            } else {
                remove_entry_safely(&path)?;
            }
        } else if !keep_paths.contains(&lower) {
            remove_entry_safely(&path)?;
        }
    }
    Ok(())
}

fn write_payload_dir(vol_dir: &Path, payload: &Payload, restrict_secret: bool) -> Result<()> {
    let cleaned =
        validate_payload(payload).map_err(|e| vol_err(format!("invalid payload: {e}")))?;

    // Phase 1: Validate EVERY item path and detect NTFS/APFS case collisions
    // BEFORE mutating any file on disk (so a bad refresh never empties a live volume).
    let mut seen_lower = HashSet::with_capacity(cleaned.len());
    let mut validated: Vec<(Vec<&str>, &str, &rk_projected::FileProjection)> =
        Vec::with_capacity(cleaned.len());
    for (rel, proj) in &cleaned {
        if rel.starts_with('/') || rel.starts_with('\\') || rel.contains('\\') {
            return Err(vol_err(format!(
                "invalid portable projected item path {rel:?}"
            )));
        }
        let lower = rel.to_ascii_lowercase();
        if !seen_lower.insert(lower) {
            return Err(vol_err(format!(
                "case-insensitive collision on portable filesystem for projected path {rel:?}"
            )));
        }
        let parts: Vec<&str> = rel.split('/').collect();
        let Some((&file_name, parent_segs)) = parts.split_last() else {
            return Err(vol_err("empty projected item path"));
        };
        for &seg in parent_segs {
            if !is_safe_portable_segment(seg) {
                return Err(vol_err(format!(
                    "unsafe portable projected directory {seg:?} in {rel:?}"
                )));
            }
        }
        if !is_safe_portable_segment(file_name) {
            return Err(vol_err(format!(
                "unsafe portable projected filename {file_name:?} in {rel:?}"
            )));
        }
        validated.push((parent_segs.to_vec(), file_name, proj));
    }

    // Phase 2: Atomically write/update every validated file.
    for (parent_segs, file_name, proj) in validated {
        let parent = ensure_dir_chain(vol_dir, &parent_segs, restrict_secret)?;
        let file_path = parent.join(file_name);
        let eff_mode = if restrict_secret {
            Some(proj.mode & 0o600)
        } else {
            Some(proj.mode & 0o755)
        };
        write_file_atomic(&file_path, &proj.data, eff_mode)?;
    }

    // Phase 3: Prune stale entries LAST, propagating any I/O error.
    prune_stale_entries(vol_dir, "", &seen_lower)?;
    Ok(())
}

/// Hardened portable [`VolumeManager`] for Windows and macOS worker nodes.
#[derive(Clone, Debug)]
pub struct PortableVolumeManager {
    root: PathBuf,
}

impl PortableVolumeManager {
    /// Creates a portable volume manager rooted at `root`.
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn pods_root(&self) -> Result<PathBuf> {
        fs::create_dir_all(&self.root)
            .map_err(|e| vol_err(format!("create volume root {}: {e}", self.root.display())))?;
        let pods = ensure_dir_chain(&self.root, &["pods"], true)?;
        #[cfg(windows)]
        protect_windows_pods_dacl(&pods)?;
        Ok(pods)
    }
}

impl VolumeManager for PortableVolumeManager {
    fn setup(&self, pod_uid: &str, plans: &[VolumePlan]) -> Result<PodVolumes> {
        if !is_safe_portable_segment(pod_uid) {
            return Err(vol_err(format!("invalid pod UID {pod_uid:?}")));
        }
        let pods_dir = self.pods_root()?;
        let volumes_dir = ensure_dir_chain(&pods_dir, &[pod_uid, "volumes"], true)?;

        let mut out = PodVolumes::default();
        for plan in plans {
            validate_volume_name(&plan.name)
                .map_err(|e| vol_err(format!("volume {:?}: {e}", plan.name)))?;
            if !is_safe_portable_segment(&plan.name) {
                return Err(vol_err(format!(
                    "volume name {:?} is not safe on portable filesystems",
                    plan.name
                )));
            }
            match &plan.kind {
                VolumeKind::EmptyDir { .. } => {
                    let dir = ensure_dir_chain(&volumes_dir, &["empty-dir", &plan.name], false)?;
                    let handle = pin_handle(&dir)?;
                    out.paths.insert(plan.name.clone(), dir);
                    out.handles.insert(plan.name.clone(), handle);
                    out.managed.insert(plan.name.clone());
                    out.kubelet_managed.insert(plan.name.clone());
                }
                VolumeKind::Payload {
                    plugin,
                    payload,
                    memory,
                    ..
                } => {
                    let restrict = *memory || *plugin == "secret";
                    let dir = ensure_dir_chain(&volumes_dir, &[plugin, &plan.name], restrict)?;
                    write_payload_dir(&dir, payload, restrict)?;
                    let handle = pin_handle(&dir)?;
                    out.paths.insert(plan.name.clone(), dir);
                    out.handles.insert(plan.name.clone(), handle);
                    out.managed.insert(plan.name.clone());
                    out.kubelet_managed.insert(plan.name.clone());
                }
                VolumeKind::HostPath { .. } => {
                    return Err(vol_err(format!(
                        "volume {:?}: hostPath is disabled on portable worker nodes (fail-closed)",
                        plan.name
                    )));
                }
                VolumeKind::Csi(_)
                | VolumeKind::Image(_)
                | VolumeKind::Local(_)
                | VolumeKind::Nfs(_)
                | VolumeKind::Iscsi(_)
                | VolumeKind::Flex(_) => {
                    return Err(err(
                        ErrorKind::Unsupported,
                        format!(
                            "volume {:?}: volume kind is not supported on portable worker nodes",
                            plan.name
                        ),
                    ));
                }
            }
        }
        Ok(out)
    }

    fn teardown(&self, pod_uid: &str) -> Result<()> {
        if !is_safe_portable_segment(pod_uid) {
            return Err(vol_err(format!("invalid pod UID {pod_uid:?}")));
        }
        let pod_dir = self.root.join("pods").join(pod_uid);
        remove_entry_safely(&pod_dir)
    }

    fn list_pods(&self) -> Result<Vec<String>> {
        let pods_dir = self.root.join("pods");
        let rd = match fs::read_dir(&pods_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(vol_err(format!("read_dir {}: {e}", pods_dir.display()))),
        };
        let mut uids = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|e| vol_err(format!("read_dir entry: {e}")))?;
            if let Some(name) = entry.file_name().to_str() {
                if is_safe_portable_segment(name) {
                    uids.push(name.to_owned());
                }
            }
        }
        uids.sort();
        Ok(uids)
    }

    fn write_pod_file(
        &self,
        pod_uid: &str,
        name: &str,
        content: &[u8],
    ) -> Result<Option<(PathBuf, VolumeHandle)>> {
        if !is_safe_portable_segment(pod_uid) || !is_safe_portable_segment(name) {
            return Err(vol_err(format!(
                "invalid pod file target {pod_uid:?}/{name:?}"
            )));
        }
        let pods_dir = self.pods_root()?;
        let pod_dir = ensure_dir_chain(&pods_dir, &[pod_uid], true)?;
        let file_path = pod_dir.join(name);
        write_file_atomic(&file_path, content, Some(0o644))?;
        let handle = pin_handle(&file_path)?;
        Ok(Some((file_path, handle)))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use rk_projected::FileProjection;

    #[test]
    fn portable_segment_rejects_ads_reserved_devices_and_traversal() {
        assert!(is_safe_portable_segment("app-config.yaml"));
        assert!(is_safe_portable_segment("pod-uid-1234"));
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            r"a\b",
            "secret:ads",
            "C:",
            "CON",
            "con.txt",
            "CONIN$",
            "CONOUT$",
            "nul",
            "NUL .txt",
            "COM1",
            "COM\u{00B9}",
            "LPT9.log",
            "LPT\u{00B3}",
            "trailing.",
            "trailing ",
            "has\0nul",
        ] {
            assert!(!is_safe_portable_segment(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn setup_materializes_empty_dir_and_payload_and_refuses_host_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mgr = PortableVolumeManager::new(dir.path().to_path_buf());

        let mut payload = BTreeMap::new();
        payload.insert(
            "nested/app.conf".to_owned(),
            FileProjection::new(b"k=v".to_vec(), 0o644),
        );
        payload.insert(
            "run.sh".to_owned(),
            FileProjection::new(b"#!/bin/sh\n".to_vec(), 0o755),
        );
        let plans = vec![
            VolumePlan {
                name: "scratch".to_owned(),
                kind: VolumeKind::EmptyDir {
                    memory: false,
                    size_limit: None,
                    mode: None,
                    fs_group: None,
                },
            },
            VolumePlan {
                name: "cfg".to_owned(),
                kind: VolumeKind::Payload {
                    plugin: "configMap",
                    payload,
                    memory: false,
                    fs_group: None,
                },
            },
        ];
        let vols = mgr.setup("pod-uid-1", &plans).expect("setup");
        assert!(vols.paths["scratch"].is_dir());
        assert_eq!(
            fs::read(vols.paths["cfg"].join("nested/app.conf")).expect("read"),
            b"k=v"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(vols.paths["cfg"].join("run.sh"))
                .expect("stat")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode & 0o100, 0o100, "execute bit must be preserved");
        }
        assert_eq!(mgr.list_pods().expect("list"), vec!["pod-uid-1"]);

        // Refresh with a bad key (e.g. `aux.conf`) MUST fail BEFORE wiping existing live files.
        let mut bad_refresh = BTreeMap::new();
        bad_refresh.insert(
            "nested/app.conf".to_owned(),
            FileProjection::new(b"k=v2".to_vec(), 0o644),
        );
        bad_refresh.insert(
            "aux.conf".to_owned(),
            FileProjection::new(b"bad".to_vec(), 0o644),
        );
        let bad_refresh_plan = vec![VolumePlan {
            name: "cfg".to_owned(),
            kind: VolumeKind::Payload {
                plugin: "configMap",
                payload: bad_refresh,
                memory: false,
                fs_group: None,
            },
        }];
        assert!(mgr.setup("pod-uid-1", &bad_refresh_plan).is_err());
        assert_eq!(
            fs::read(vols.paths["cfg"].join("nested/app.conf")).expect("preserved"),
            b"k=v",
            "failed refresh must leave existing live files untouched"
        );

        // Case-insensitive collision (`Token` vs `token`) must fail closed.
        let mut case_collision = BTreeMap::new();
        case_collision.insert(
            "Token".to_owned(),
            FileProjection::new(b"A".to_vec(), 0o600),
        );
        case_collision.insert(
            "token".to_owned(),
            FileProjection::new(b"B".to_vec(), 0o600),
        );
        let collision_plan = vec![VolumePlan {
            name: "sec".to_owned(),
            kind: VolumeKind::Payload {
                plugin: "secret",
                payload: case_collision,
                memory: true,
                fs_group: None,
            },
        }];
        assert!(mgr.setup("pod-uid-4", &collision_plan).is_err());

        // HostPath must fail closed.
        let bad_hp = vec![VolumePlan {
            name: "host".to_owned(),
            kind: VolumeKind::HostPath {
                path: "/etc".to_owned(),
                type_: String::new(),
                read_only: true,
            },
        }];
        assert!(mgr.setup("pod-uid-2", &bad_hp).is_err());

        // Directory symlink inside emptyDir must be removed cleanly without following target.
        let outside = tempfile::tempdir().expect("outside");
        fs::write(outside.path().join("keep.txt"), b"safe").expect("write");
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path(), vols.paths["scratch"].join("escape"))
            .expect("symlink");

        mgr.teardown("pod-uid-1").expect("teardown");
        assert!(!dir.path().join("pods/pod-uid-1").exists());
        assert!(
            outside.path().join("keep.txt").exists(),
            "teardown must never follow symlinks outside the pod directory"
        );
    }
}
