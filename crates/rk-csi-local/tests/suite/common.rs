//! Shared helpers.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rk_csi_local::proto::{CreateVolumeRequest, CreateVolumeResponse};
use rk_csi_local::testing::FakeBtrfs;
use rk_csi_local::{BackendSelection, LocalDriver, LocalDriverConfig, PublishMode};
use rk_csi_node::csi::{
    AccessModeKind, CapacityRange, NodePublishVolumeRequest, NodeStageVolumeRequest,
    VolumeCapability,
};

pub(crate) const MIB: u64 = 1 << 20;

pub(crate) fn cap() -> VolumeCapability {
    VolumeCapability::mount("", Vec::new(), AccessModeKind::SingleNodeWriter)
}

/// `<tmp>/storage` portable driver, symlink publications, local-path root
/// `<tmp>/local-path` (created), stage / publish targets confined to `<tmp>`.
pub(crate) fn portable_config(tmp: &Path) -> LocalDriverConfig {
    let lp = tmp.join("local-path");
    std::fs::create_dir_all(&lp).unwrap();
    let mut c = LocalDriverConfig::new("node-a", tmp.join("storage"));
    c.backend = BackendSelection::Portable;
    c.publish_mode = PublishMode::Symlink;
    c.local_path_roots = vec![lp];
    c.allowed_target_roots = vec![tmp.to_path_buf()];
    c.adopt_local_path_on_start = false;
    c
}

pub(crate) fn portable(tmp: &Path) -> LocalDriver {
    LocalDriver::open(portable_config(tmp)).unwrap()
}

/// The full btrfs state machine over `FakeBtrfs`.
pub(crate) fn fake_btrfs(tmp: &Path) -> (LocalDriver, FakeBtrfs) {
    let fake = FakeBtrfs::new();
    let mut c = portable_config(tmp);
    c.backend = BackendSelection::Btrfs;
    let d = LocalDriver::open_with_runner(c, Arc::new(fake.clone())).unwrap();
    (d, fake)
}

pub(crate) fn create_req(name: &str, bytes: u64) -> CreateVolumeRequest {
    CreateVolumeRequest {
        name: name.to_owned(),
        capacity_range: Some(CapacityRange {
            required_bytes: i64::try_from(bytes).unwrap(),
            limit_bytes: 0,
        }),
        volume_capabilities: vec![cap()],
        ..CreateVolumeRequest::default()
    }
}

pub(crate) fn create(d: &LocalDriver, name: &str, bytes: u64) -> CreateVolumeResponse {
    d.create_volume(&create_req(name, bytes)).unwrap()
}

pub(crate) fn stage_req(
    id: &str,
    staging: &Path,
    ctx: &BTreeMap<String, String>,
) -> NodeStageVolumeRequest {
    NodeStageVolumeRequest {
        volume_id: id.to_owned(),
        staging_target_path: staging.to_string_lossy().into_owned(),
        volume_capability: Some(cap()),
        volume_context: ctx.clone(),
        ..NodeStageVolumeRequest::default()
    }
}

pub(crate) fn publish_req(
    id: &str,
    staging: &Path,
    target: &Path,
    ctx: &BTreeMap<String, String>,
) -> NodePublishVolumeRequest {
    NodePublishVolumeRequest {
        volume_id: id.to_owned(),
        staging_target_path: staging.to_string_lossy().into_owned(),
        target_path: target.to_string_lossy().into_owned(),
        volume_capability: Some(cap()),
        volume_context: ctx.clone(),
        ..NodePublishVolumeRequest::default()
    }
}

/// Per-entry `(ino, mtime, mtime_nsec, content-or-link-target)` of a tree:
/// equal fingerprints prove the data was neither copied nor touched.
pub(crate) type Fingerprint = BTreeMap<PathBuf, (u64, i64, i64, Vec<u8>)>;

pub(crate) fn fingerprint(root: &Path) -> Fingerprint {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            let md = std::fs::symlink_metadata(&p).unwrap();
            let content = if md.file_type().is_symlink() {
                std::fs::read_link(&p)
                    .unwrap()
                    .into_os_string()
                    .into_encoded_bytes()
            } else if md.is_file() {
                std::fs::read(&p).unwrap()
            } else {
                stack.push(p.clone());
                Vec::new()
            };
            out.insert(
                p.strip_prefix(root).unwrap().to_path_buf(),
                (md.ino(), md.mtime(), md.mtime_nsec(), content),
            );
        }
    }
    out
}

/// A `local-path-provisioner` style PV directory with some data.
pub(crate) fn local_path_dir(root: &Path, pv: &str, ns: &str, pvc: &str) -> PathBuf {
    let dir = root.join(format!("{pv}_{ns}_{pvc}"));
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("db.sqlite"), vec![7u8; 64 * 1024]).unwrap();
    std::fs::write(dir.join("sub/notes.txt"), b"hello from local-path").unwrap();
    std::os::unix::fs::symlink("db.sqlite", dir.join("link")).unwrap();
    dir
}

pub(crate) fn ino(p: &Path) -> (u64, u64) {
    let md = std::fs::metadata(p).unwrap();
    (md.dev(), md.ino())
}
