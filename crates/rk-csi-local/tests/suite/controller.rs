//! Controller service semantics.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Barrier};

use rk_csi_local::proto::{
    ControllerExpandVolumeRequest, ControllerRpcType, CreateSnapshotRequest, CreateVolumeRequest,
    DeleteSnapshotRequest, DeleteVolumeRequest, GetCapacityRequest, ListSnapshotsRequest,
    ListVolumesRequest, TopologyRequirement, ValidateVolumeCapabilitiesRequest,
    VolumeContentSource,
};
use rk_csi_local::{
    BackendKind, BackendSelection, CloneMethod, LocalDriver, Origin, QuotaMode, TOPOLOGY_KEY,
};
use rk_csi_node::Code;
use rk_csi_node::csi::{
    AccessModeKind, CapacityRange, NodeGetVolumeStatsRequest, Topology, VolumeCapability,
};

use rk_csi_local::state::StateStore;
use rk_csi_local::testing::FakeBtrfs;

use crate::common::{MIB, cap, create, create_req, fake_btrfs, portable, portable_config};

/// Whether `a` is a pinned `/proc/<pid>/fd/<n>[/...]` path of this process
/// (what the driver hands the `btrfs` CLI instead of a redirectable path).
fn pinned(a: &str) -> bool {
    a.starts_with(&format!("/proc/{}/fd/", std::process::id()))
}

/// The pinned path argument of the single `btrfs` argv starting with
/// `prefix`.
fn pinned_arg(calls: &[Vec<String>], prefix: &[&str]) -> String {
    let hits: Vec<&String> = calls
        .iter()
        .filter(|c| c.starts_with(&s(prefix)))
        .filter_map(|c| c.iter().find(|a| pinned(a)))
        .collect();
    assert_eq!(hits.len(), 1, "{prefix:?} in {calls:?}");
    hits[0].clone()
}

/// Asserts `call` is `prefix` followed by exactly one pinned path (and then
/// `suffix`), returning that path.
fn assert_pinned_call(call: &[String], prefix: &[&str], suffix: &[&str]) -> String {
    let n = prefix.len();
    assert_eq!(call.len(), n + 1 + suffix.len(), "{call:?}");
    assert_eq!(call[..n], s(prefix)[..], "{call:?}");
    assert!(pinned(&call[n]), "{call:?}");
    assert_eq!(call[n + 1..], s(suffix)[..], "{call:?}");
    call[n].clone()
}

/// No private staging / tombstone entry is left behind in `dir`.
fn no_private_leftovers(dir: &Path) {
    let left: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".rk-"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}

fn expand(d: &LocalDriver, id: &str, req: i64, lim: i64) -> Result<i64, rk_csi_node::Status> {
    d.controller_expand_volume(&ControllerExpandVolumeRequest {
        volume_id: id.into(),
        capacity_range: Some(CapacityRange {
            required_bytes: req,
            limit_bytes: lim,
        }),
        ..ControllerExpandVolumeRequest::default()
    })
    .map(|r| r.capacity_bytes)
}

fn snap(d: &LocalDriver, name: &str, src: &str) -> rk_csi_local::proto::Snapshot {
    d.create_snapshot(&CreateSnapshotRequest {
        source_volume_id: src.into(),
        name: name.into(),
        ..CreateSnapshotRequest::default()
    })
    .unwrap()
    .snapshot
    .unwrap()
}

fn stats_condition(d: &LocalDriver, id: &str) -> rk_csi_node::csi::VolumeCondition {
    let path = d.volume(id).unwrap().path;
    d.node_get_volume_stats(&NodeGetVolumeStatsRequest {
        volume_id: id.into(),
        volume_path: path.to_string_lossy().into_owned(),
        ..NodeGetVolumeStatsRequest::default()
    })
    .unwrap()
    .volume_condition
    .unwrap()
}

#[test]
fn identity_and_capabilities() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    let info = d.get_plugin_info();
    assert_eq!(info.name, "local.csi.rustkube.io");
    assert_eq!(
        info.manifest.get("backend").map(String::as_str),
        Some("portable")
    );
    assert_eq!(
        info.manifest.get("quota").map(String::as_str),
        Some("advisory")
    );
    assert!(d.probe().is_ready());
    let caps: Vec<ControllerRpcType> = d
        .controller_get_capabilities()
        .capabilities
        .iter()
        .map(|c| ControllerRpcType::from_i32(c.rpc.as_ref().unwrap().r#type))
        .collect();
    for want in [
        ControllerRpcType::CreateDeleteVolume,
        ControllerRpcType::CreateDeleteSnapshot,
        ControllerRpcType::ListSnapshots,
        ControllerRpcType::ExpandVolume,
        ControllerRpcType::GetCapacity,
        ControllerRpcType::ListVolumes,
        ControllerRpcType::CloneVolume,
    ] {
        assert!(caps.contains(&want), "{want:?} missing from {caps:?}");
    }
    let info = d.node_get_info();
    assert_eq!(info.node_id, "node-a");
    assert_eq!(
        info.accessible_topology
            .unwrap()
            .segments
            .get(TOPOLOGY_KEY)
            .map(String::as_str),
        Some("node-a")
    );
    assert_eq!(d.get_plugin_capabilities().capabilities.len(), 3);
}

#[test]
fn create_delete_idempotency_and_argument_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    let v1 = create(&d, "pvc-1", MIB).volume.unwrap();
    assert_eq!(
        (v1.volume_id.as_str(), v1.capacity_bytes),
        ("pvc-1", 1 << 20)
    );
    assert_eq!(
        v1.volume_context
            .get("local.csi.rustkube.io/origin")
            .map(String::as_str),
        Some("provisioned")
    );
    assert_eq!(
        v1.accessible_topology[0]
            .segments
            .get(TOPOLOGY_KEY)
            .map(String::as_str),
        Some("node-a")
    );
    // Same name + compatible range: same volume.
    assert_eq!(create(&d, "pvc-1", MIB).volume.unwrap(), v1);
    assert_eq!(create(&d, "pvc-1", MIB / 2).volume.unwrap(), v1);
    // Same name, incompatible range.
    let e = d.create_volume(&create_req("pvc-1", 2 * MIB)).unwrap_err();
    assert_eq!(e.code(), Code::AlreadyExists, "{e}");
    // Argument errors.
    let mut r = create_req("", MIB);
    assert_eq!(
        d.create_volume(&r).unwrap_err().code(),
        Code::InvalidArgument
    );
    r.name = "bad/name".into();
    assert_eq!(
        d.create_volume(&r).unwrap_err().code(),
        Code::InvalidArgument
    );
    r.name = "pvc-2".into();
    r.volume_capabilities.clear();
    assert_eq!(
        d.create_volume(&r).unwrap_err().code(),
        Code::InvalidArgument
    );
    r.volume_capabilities = vec![VolumeCapability::block(AccessModeKind::SingleNodeWriter)];
    assert_eq!(
        d.create_volume(&r).unwrap_err().code(),
        Code::InvalidArgument
    );
    let mut r = create_req("pvc-2", MIB);
    r.capacity_range = Some(CapacityRange {
        required_bytes: 10,
        limit_bytes: 5,
    });
    assert_eq!(d.create_volume(&r).unwrap_err().code(), Code::OutOfRange);
    // Delete is idempotent.
    let path = d.volume("pvc-1").unwrap().path;
    assert!(path.is_dir());
    for _ in 0..2 {
        d.delete_volume(&DeleteVolumeRequest {
            volume_id: "pvc-1".into(),
            ..DeleteVolumeRequest::default()
        })
        .unwrap();
    }
    assert!(!path.exists());
    assert!(d.volume("pvc-1").is_none());
    assert_eq!(
        d.delete_volume(&DeleteVolumeRequest::default())
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
}

#[test]
fn topology_and_capability_validation() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    let mut r = create_req("pvc-t", MIB);
    let other = Topology {
        segments: BTreeMap::from([(TOPOLOGY_KEY.to_owned(), "node-b".to_owned())]),
    };
    r.accessibility_requirements = Some(TopologyRequirement {
        requisite: vec![other.clone()],
        preferred: vec![],
    });
    assert_eq!(
        d.create_volume(&r).unwrap_err().code(),
        Code::ResourceExhausted
    );
    r.accessibility_requirements = Some(TopologyRequirement {
        requisite: vec![
            other.clone(),
            d.node_get_info().accessible_topology.unwrap(),
        ],
        preferred: vec![],
    });
    d.create_volume(&r).unwrap();
    let ok = d
        .validate_volume_capabilities(&ValidateVolumeCapabilitiesRequest {
            volume_id: "pvc-t".into(),
            volume_capabilities: vec![cap()],
            ..ValidateVolumeCapabilitiesRequest::default()
        })
        .unwrap();
    assert!(ok.confirmed.is_some());
    let no = d
        .validate_volume_capabilities(&ValidateVolumeCapabilitiesRequest {
            volume_id: "pvc-t".into(),
            volume_capabilities: vec![VolumeCapability::block(AccessModeKind::SingleNodeWriter)],
            ..ValidateVolumeCapabilitiesRequest::default()
        })
        .unwrap();
    assert!(
        no.confirmed.is_none() && no.message.contains("block"),
        "{no:?}"
    );
    assert_eq!(
        d.validate_volume_capabilities(&ValidateVolumeCapabilitiesRequest {
            volume_id: "nope".into(),
            volume_capabilities: vec![cap()],
            ..ValidateVolumeCapabilitiesRequest::default()
        })
        .unwrap_err()
        .code(),
        Code::NotFound
    );
    // Foreign topology / block: zero capacity.
    let c = d
        .get_capacity(&GetCapacityRequest {
            accessible_topology: Some(other),
            ..GetCapacityRequest::default()
        })
        .unwrap();
    assert_eq!(c.available_capacity, 0);
}

#[test]
fn deterministic_pool_capacity_and_expansion_semantics() {
    let tmp = tempfile::tempdir().unwrap();
    let mut c = portable_config(tmp.path());
    c.pool_capacity_bytes = Some(10 * MIB);
    let d = LocalDriver::open(c).unwrap();
    create(&d, "a", 6 * MIB);
    let e = d.create_volume(&create_req("b", 6 * MIB)).unwrap_err();
    assert_eq!(e.code(), Code::ResourceExhausted, "{e}");
    assert!(e.message().contains("insufficient capacity"), "{e}");
    let cap = d.get_capacity(&GetCapacityRequest::default()).unwrap();
    assert_eq!(cap.available_capacity, 4 << 20);
    assert_eq!(cap.maximum_volume_size.unwrap().value, 4 << 20);
    // Expansion: beyond the pool is OUT_OF_RANGE, within succeeds, shrink is
    // a no-op, inverted / negative ranges are OUT_OF_RANGE.
    let e = expand(&d, "a", 12 << 20, 0).unwrap_err();
    assert_eq!(e.code(), Code::OutOfRange, "{e}");
    assert_eq!(expand(&d, "a", 8 << 20, 0).unwrap(), 8 << 20);
    assert_eq!(expand(&d, "a", 1 << 20, 0).unwrap(), 8 << 20);
    assert_eq!(
        expand(&d, "a", 9 << 20, 1 << 20).unwrap_err().code(),
        Code::OutOfRange
    );
    assert_eq!(expand(&d, "a", -1, 0).unwrap_err().code(), Code::OutOfRange);
    assert_eq!(expand(&d, "zz", 1, 0).unwrap_err().code(), Code::NotFound);
    assert_eq!(d.volume("a").unwrap().capacity_bytes, 8 * MIB);
    // Persisted.
    drop(d);
    let mut c = portable_config(tmp.path());
    c.pool_capacity_bytes = Some(10 * MIB);
    let d = LocalDriver::open(c).unwrap();
    assert_eq!(d.volume("a").unwrap().capacity_bytes, 8 * MIB);
}

#[test]
fn advisory_quota_overuse_is_reported_as_abnormal_condition() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    create(&d, "small", 4096);
    let path = d.volume("small").unwrap().path;
    assert!(!stats_condition(&d, "small").abnormal);
    std::fs::write(path.join("big"), vec![0u8; 16 * 1024]).unwrap();
    let c = stats_condition(&d, "small");
    assert!(c.abnormal, "{c:?}");
    assert!(
        c.message.contains("capacity exceeded") && c.message.contains("advisory"),
        "{c:?}"
    );
}

#[test]
fn fake_btrfs_exact_argv_quota_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, fake) = fake_btrfs(tmp.path());
    assert_eq!(d.backend_kind(), BackendKind::Btrfs);
    assert_eq!(d.quota_mode(), QuotaMode::Enforced);
    let root = d.config().storage_root.canonicalize().unwrap();
    assert_eq!(
        fake.calls(),
        vec![
            s(&["--version"]),
            s(&["quota", "enable", root.to_str().unwrap()])
        ]
    );
    fake.clear_calls();
    create(&d, "pvc-q", 2 * MIB);
    let p = root.join("volumes/pvc-q");
    let ps = p.to_str().unwrap();
    // Created as `<staging>/d` through the pinned staging directory; the
    // limit is applied through the pinned new subvolume.
    let calls = fake.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    let created = assert_pinned_call(&calls[0], &["subvolume", "create"], &[]);
    assert!(created.ends_with("/d"), "{created}");
    assert_pinned_call(&calls[1], &["qgroup", "limit", "2097152"], &[]);
    no_private_leftovers(&root.join("volumes"));
    let rec = d.volume("pvc-q").unwrap();
    assert!(rec.subvolume && rec.quota_enforced);
    assert_eq!(fake.limit(&p), Some(2 * MIB));
    // Online expansion updates max_rfer (through the verified, pinned
    // volume fd — never by path); a smaller request changes nothing.
    fake.clear_calls();
    assert_eq!(expand(&d, "pvc-q", 3 << 20, 0).unwrap(), 3 << 20);
    assert_eq!(expand(&d, "pvc-q", 1 << 20, 0).unwrap(), 3 << 20);
    let calls = fake.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_pinned_call(&calls[0], &["qgroup", "limit", "3145728"], &[]);
    assert_eq!(fake.subvol_info_calls(), vec![p.clone()]);
    assert_eq!(fake.limit(&p), Some(3 * MIB));
    // Stats come from `qgroup show`; exceeding max_rfer is abnormal.
    fake.clear_calls();
    assert!(!stats_condition(&d, "pvc-q").abnormal);
    assert!(
        fake.calls()
            .contains(&s(&["qgroup", "show", "-re", "-f", "--raw", ps]))
    );
    std::fs::write(p.join("blob"), vec![1u8; 4 << 20]).unwrap();
    let c = stats_condition(&d, "pvc-q");
    assert!(c.abnormal && c.message.contains("enforced"), "{c:?}");
    fake.clear_calls();
    d.delete_volume(&DeleteVolumeRequest {
        volume_id: "pvc-q".into(),
        ..DeleteVolumeRequest::default()
    })
    .unwrap();
    // Ownership-checked: the verified subvolume is renamed to a private
    // tombstone and removed through its pinned fd (made writable through
    // it, emptied relative to it, `rmdir`ed only while it still is that
    // inode — never a path-based `subvolume delete`); its level-0 qgroup
    // (read through the pinned fd) is destroyed afterwards.
    let calls = fake.calls();
    let vols = root.join("volumes");
    assert_eq!(calls.len(), 3, "{calls:?}");
    let tomb = assert_pinned_call(&calls[0], &["qgroup", "show", "-re", "-f", "--raw"], &[]);
    assert_eq!(
        calls[1],
        s(&["property", "set", "-ts", &tomb, "ro", "false"])
    );
    assert_eq!(calls[2][..2], s(&["qgroup", "destroy"])[..]);
    assert!(calls[2][2].starts_with("0/"), "{calls:?}");
    assert!(pinned(&calls[2][3]), "{calls:?}");
    assert!(
        !calls
            .iter()
            .any(|c| c.starts_with(&s(&["subvolume", "delete"]))),
        "{calls:?}"
    );
    assert_eq!(fake.destroyed_qgroups().len(), 1);
    assert!(!p.exists() && !fake.is_subvolume(&p));
    no_private_leftovers(&vols);
}

#[test]
fn fake_btrfs_failures_are_classified_and_rolled_back() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, fake) = fake_btrfs(tmp.path());
    let root = d.config().storage_root.canonicalize().unwrap();
    let p = root.join("volumes/pvc-e");
    fake.fail_next(
        &["subvolume", "create"],
        1,
        "ERROR: cannot create subvolume: Operation not permitted",
    );
    let e = d.create_volume(&create_req("pvc-e", MIB)).unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied, "{e}");
    assert!(e.message().contains("btrfs subvolume create"), "{e}");
    assert!(d.volume("pvc-e").is_none() && !p.exists());
    assert!(!root.join("state/volumes/pvc-e.json").exists());
    // A failed quota rolls the fresh subvolume back.
    fake.fail_next(
        &["qgroup", "limit"],
        1,
        "ERROR: unable to limit requested quota group: Invalid argument",
    );
    fake.clear_calls();
    let e = d.create_volume(&create_req("pvc-e", MIB)).unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument, "{e}");
    pinned_arg(&fake.calls(), &["property", "set", "-ts"]);
    assert!(!p.exists());
    no_private_leftovers(&root.join("volumes"));
    assert!(!root.join("state/volumes/pvc-e.json").exists());
    // Retry succeeds (idempotent CO retry).
    create(&d, "pvc-e", MIB);
    assert!(fake.is_subvolume(&p));
}

#[test]
fn fake_btrfs_quota_denied_degrades_to_advisory_unless_required() {
    let tmp = tempfile::tempdir().unwrap();
    let fake = rk_csi_local::testing::FakeBtrfs::new();
    fake.deny_quota("ERROR: quota command failed: Operation not permitted");
    let mut c = portable_config(tmp.path());
    c.backend = BackendSelection::Btrfs;
    let d = LocalDriver::open_with_runner(c.clone(), Arc::new(fake.clone())).unwrap();
    assert!(
        matches!(d.quota_mode(), QuotaMode::Advisory(ref why) if why.contains("not permitted"))
    );
    fake.clear_calls();
    create(&d, "pvc-a", MIB);
    assert!(
        fake.calls().iter().all(|c| c[0] != "qgroup"),
        "{:?}",
        fake.calls()
    );
    assert!(!d.volume("pvc-a").unwrap().quota_enforced);
    drop(d);
    c.require_quota = true;
    let e = LocalDriver::open_with_runner(c.clone(), Arc::new(fake)).unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
    // A missing CLI with an explicit btrfs backend fails fast.
    c.require_quota = false;
    c.btrfs_program = "/missing/btrfs".into();
    let e = LocalDriver::open_with_runner(c, Arc::new(rk_csi_local::testing::FakeBtrfs::new()))
        .unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
}

fn assert_isolated(
    snapshot: &std::path::Path,
    restored: &std::path::Path,
    source: &std::path::Path,
) {
    assert_eq!(std::fs::read(restored.join("data")).unwrap(), b"v1");
    // Writes to the restored volume never reach the snapshot or the source.
    std::fs::write(restored.join("data"), b"restored-write").unwrap();
    std::fs::write(restored.join("new"), b"x").unwrap();
    assert_eq!(std::fs::read(snapshot.join("data")).unwrap(), b"v1");
    assert!(!snapshot.join("new").exists());
    assert_eq!(std::fs::read(source.join("data")).unwrap(), b"v2");
    // Writes to the source never reach the snapshot or the restore.
    std::fs::write(source.join("data"), b"v3").unwrap();
    assert_eq!(std::fs::read(snapshot.join("data")).unwrap(), b"v1");
    assert_eq!(
        std::fs::read(restored.join("data")).unwrap(),
        b"restored-write"
    );
}

fn restore_req(name: &str, bytes: u64, snap: &str) -> CreateVolumeRequest {
    let mut r = create_req(name, bytes);
    r.volume_content_source = Some(VolumeContentSource::snapshot(snap));
    r
}

#[test]
fn snapshot_restore_clone_portable_copy_on_write_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    create(&d, "src", MIB);
    let src = d.volume("src").unwrap().path;
    std::fs::write(src.join("data"), b"v1").unwrap();
    std::fs::create_dir(src.join("dir")).unwrap();
    std::os::unix::fs::symlink("../data", src.join("dir/link")).unwrap();
    let sn = snap(&d, "snap-1", "src");
    assert!(sn.ready_to_use && sn.size_bytes >= 2 && sn.creation_time.is_some());
    assert_eq!(sn.source_volume_id, "src");
    // Idempotent; name reuse for another source is ALREADY_EXISTS.
    assert_eq!(snap(&d, "snap-1", "src"), sn);
    create(&d, "other", MIB);
    let e = d
        .create_snapshot(&CreateSnapshotRequest {
            source_volume_id: "other".into(),
            name: "snap-1".into(),
            ..CreateSnapshotRequest::default()
        })
        .unwrap_err();
    assert_eq!(e.code(), Code::AlreadyExists);
    let e = d
        .create_snapshot(&CreateSnapshotRequest {
            source_volume_id: "missing".into(),
            name: "snap-x".into(),
            ..CreateSnapshotRequest::default()
        })
        .unwrap_err();
    assert_eq!(e.code(), Code::NotFound);
    let rec = d.snapshot("snap-1").unwrap();
    assert!(matches!(
        rec.method,
        CloneMethod::Reflink | CloneMethod::Copy
    ));
    std::fs::write(src.join("data"), b"v2").unwrap();
    // Restore: too small is OUT_OF_RANGE, unknown snapshot NOT_FOUND.
    assert_eq!(
        d.create_volume(&restore_req("r", 1, "snap-1"))
            .unwrap_err()
            .code(),
        Code::OutOfRange
    );
    assert_eq!(
        d.create_volume(&restore_req("r", MIB, "nope"))
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    let v = d
        .create_volume(&restore_req("r", MIB, "snap-1"))
        .unwrap()
        .volume
        .unwrap();
    assert_eq!(
        v.content_source,
        Some(VolumeContentSource::snapshot("snap-1"))
    );
    let restored = d.volume("r").unwrap().path;
    assert_eq!(
        std::fs::read_link(restored.join("dir/link")).unwrap(),
        std::path::Path::new("../data")
    );
    assert_isolated(&rec.path, &restored, &src);
    // Clone from a volume.
    let mut r = create_req("clone", MIB);
    r.volume_content_source = Some(VolumeContentSource::volume("src"));
    d.create_volume(&r).unwrap();
    assert_eq!(
        std::fs::read(d.volume("clone").unwrap().path.join("data")).unwrap(),
        b"v3"
    );
    // List / filter / page.
    snap(&d, "snap-2", "other");
    let all = d.list_snapshots(&ListSnapshotsRequest::default()).unwrap();
    assert_eq!(all.entries.len(), 2);
    let by_src = d
        .list_snapshots(&ListSnapshotsRequest {
            source_volume_id: "other".into(),
            ..ListSnapshotsRequest::default()
        })
        .unwrap();
    assert_eq!(by_src.entries.len(), 1);
    let none = d
        .list_snapshots(&ListSnapshotsRequest {
            snapshot_id: "nope".into(),
            ..ListSnapshotsRequest::default()
        })
        .unwrap();
    assert!(none.entries.is_empty());
    let p1 = d
        .list_snapshots(&ListSnapshotsRequest {
            max_entries: 1,
            ..ListSnapshotsRequest::default()
        })
        .unwrap();
    assert_eq!((p1.entries.len(), p1.next_token.as_str()), (1, "1"));
    // Delete: idempotent, independent of the restored volume.
    for _ in 0..2 {
        d.delete_snapshot(&DeleteSnapshotRequest {
            snapshot_id: "snap-1".into(),
            ..DeleteSnapshotRequest::default()
        })
        .unwrap();
    }
    assert!(!rec.path.exists());
    assert_eq!(
        std::fs::read(restored.join("data")).unwrap(),
        b"restored-write"
    );
}

/// `p` is `<dir>/<prefix><nonce>/d`: a staged entry.
fn assert_staged_entry(p: &Path, dir: &Path, prefix: &str) {
    assert!(p.ends_with("d"), "{}", p.display());
    let stage = p.parent().unwrap();
    assert_eq!(stage.parent().unwrap(), dir, "{}", p.display());
    assert!(
        stage
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(prefix),
        "{}",
        p.display()
    );
}

#[test]
fn fake_btrfs_snapshots_use_readonly_subvolume_snapshots() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, fake) = fake_btrfs(tmp.path());
    let root = d.config().storage_root.canonicalize().unwrap();
    create(&d, "src", MIB);
    let src = root.join("volumes/src");
    std::fs::write(src.join("data"), b"v1").unwrap();
    fake.clear_calls();
    snap(&d, "s1", "src");
    let sp = root.join("snapshots/s1");
    // Snapshotted from the pinned source into a private staging directory
    // (both handed over as pinned fds), its origin proven (`parent_uuid`
    // read with BTRFS_IOC_GET_SUBVOL_INFO on the held source and snapshot
    // fds — never a path-resolving `subvolume show`), then renamed into
    // place without replacing anything. Staged writable (a read-only
    // subvolume cannot be moved to a new parent: EROFS), sealed read-only
    // through its pinned fd only once in place.
    let calls = fake.calls();
    assert_eq!(calls.len(), 3, "{calls:?}");
    assert_eq!(
        calls[0],
        s(&[
            "qgroup",
            "show",
            "-re",
            "-f",
            "--raw",
            src.to_str().unwrap()
        ])
    );
    assert_eq!(calls[1].len(), 4, "{calls:?}");
    assert_eq!(calls[1][..2], s(&["subvolume", "snapshot"])[..]);
    let (pinned_src, staged) = (calls[1][2].clone(), calls[1][3].clone());
    assert!(pinned(&pinned_src) && pinned(&staged) && staged.ends_with("/d"));
    assert!(
        !calls
            .iter()
            .any(|c| c.starts_with(&s(&["subvolume", "show"])))
    );
    let entry = assert_pinned_call(&calls[2], &["property", "set", "-ts"], &["ro", "true"]);
    assert!(pinned(&entry));
    // The pinned source's recorded subvolume UUID is re-verified on its fd,
    // the new snapshot's own UUID is read through the pinned staging fd
    // (and persisted with its identity), then the snapshot's parent_uuid
    // is proven to be the source's uuid.
    let ioctls = fake.subvol_info_calls();
    assert_eq!(ioctls.len(), 4, "{ioctls:?}");
    assert_eq!(ioctls[0], src);
    assert_staged_entry(&ioctls[1], &root.join("snapshots"), ".rk-new-s-");
    assert_eq!(ioctls[2], src);
    assert_eq!(ioctls[3], ioctls[1]);
    no_private_leftovers(&root.join("snapshots"));
    assert!(fake.is_readonly(&sp));
    assert_eq!(d.snapshot("s1").unwrap().method, CloneMethod::BtrfsSnapshot);
    std::fs::write(src.join("data"), b"v2").unwrap();
    fake.clear_calls();
    d.create_volume(&restore_req("r", MIB, "s1")).unwrap();
    let rp = root.join("volumes/r");
    let calls = fake.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert_eq!(calls[0][..2], s(&["subvolume", "snapshot"])[..]);
    assert!(calls[0][2..].iter().all(|a| pinned(a)), "{calls:?}");
    assert_pinned_call(&calls[1], &["qgroup", "limit", "1048576"], &[]);
    // The pinned snapshot's recorded subvolume UUID is verified on its fd,
    // the new subvolume's UUID is recorded, then its parent_uuid is proven
    // to be the pinned snapshot's uuid — all through held fds.
    let ioctls = fake.subvol_info_calls();
    assert_eq!(ioctls.len(), 4, "{ioctls:?}");
    assert_eq!(ioctls[0], sp);
    assert_staged_entry(&ioctls[1], &root.join("volumes"), ".rk-new-v-");
    assert_eq!(ioctls[2], sp);
    assert_eq!(ioctls[3], ioctls[1]);
    assert!(d.volume("r").unwrap().subvol_uuid.is_some());
    assert_eq!(fake.limit(&rp), Some(MIB));
    no_private_leftovers(&root.join("volumes"));
    assert!(!fake.is_readonly(&rp));
    assert_isolated(&sp, &rp, &src);
}

#[test]
fn snapshot_with_a_foreign_parent_uuid_is_rolled_back() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, fake) = fake_btrfs(tmp.path());
    let root = d.config().storage_root.canonicalize().unwrap();
    create(&d, "src", MIB);
    // The kernel reports the new snapshot was cut from another subvolume
    // (the source was swapped while it was being snapshotted).
    fake.forge_next_snapshot_parent();
    let e = d
        .create_snapshot(&CreateSnapshotRequest {
            source_volume_id: "src".into(),
            name: "s1".into(),
            ..CreateSnapshotRequest::default()
        })
        .unwrap_err();
    assert_eq!(e.code(), Code::Aborted, "{e}");
    assert!(e.message().contains("Parent UUID"), "{e}");
    assert!(d.snapshot("s1").is_none());
    assert!(!root.join("state/snapshots/s1.json").exists());
    assert!(!root.join("snapshots/s1").exists());
    no_private_leftovers(&root.join("snapshots"));
    // The same check guards a native restore / clone.
    snap(&d, "s1", "src");
    fake.forge_next_snapshot_parent();
    let e = d.create_volume(&restore_req("r", MIB, "s1")).unwrap_err();
    assert_eq!(e.code(), Code::Aborted, "{e}");
    assert!(d.volume("r").is_none() && !root.join("volumes/r").exists());
    no_private_leftovers(&root.join("volumes"));
    // Retries (genuine parent) converge.
    d.create_volume(&restore_req("r", MIB, "s1")).unwrap();
    assert!(fake.is_subvolume(&root.join("volumes/r")));
}

/// P1-7: the snapshot origin proof never degrades to success: an
/// `EPERM` / `EACCES` from `BTRFS_IOC_GET_SUBVOL_INFO` (on the source or
/// on the new snapshot) fails the creation and rolls it back.
#[test]
fn snapshot_origin_permission_failure_is_never_success() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, fake) = fake_btrfs(tmp.path());
    let root = d.config().storage_root.canonicalize().unwrap();
    create(&d, "src", MIB);
    for errno in [1, 13] {
        fake.fail_next_subvol_info(errno);
        let e = d
            .create_snapshot(&CreateSnapshotRequest {
                source_volume_id: "src".into(),
                name: "s1".into(),
                ..CreateSnapshotRequest::default()
            })
            .unwrap_err();
        assert_eq!(e.code(), Code::PermissionDenied, "{e}");
        assert!(d.snapshot("s1").is_none());
        assert!(!root.join("state/snapshots/s1.json").exists());
        assert!(!root.join("snapshots/s1").exists());
        no_private_leftovers(&root.join("snapshots"));
    }
    // A native restore / clone verifies the snapshot's recorded UUID,
    // records the new subvolume's UUID, then proves its origin: a failure
    // at any step rolls it back.
    snap(&d, "s1", "src");
    for skip in 0..4 {
        for errno in [1, 13] {
            fake.fail_subvol_info_after(skip, errno);
            let e = d.create_volume(&restore_req("r", MIB, "s1")).unwrap_err();
            assert_eq!(e.code(), Code::PermissionDenied, "{e}");
            assert!(d.volume("r").is_none() && !root.join("volumes/r").exists());
            no_private_leftovers(&root.join("volumes"));
        }
    }
    d.create_volume(&restore_req("r", MIB, "s1")).unwrap();
}

#[test]
fn list_volumes_pages_and_reports_condition() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    for i in 0..5 {
        create(&d, &format!("v{i}"), MIB);
    }
    let mut seen = Vec::new();
    let mut token = String::new();
    loop {
        let page = d
            .list_volumes(&ListVolumesRequest {
                max_entries: 2,
                starting_token: token.clone(),
            })
            .unwrap();
        for e in &page.entries {
            seen.push(e.volume.as_ref().unwrap().volume_id.clone());
            let c = e
                .status
                .as_ref()
                .unwrap()
                .volume_condition
                .as_ref()
                .unwrap();
            assert!(!c.abnormal, "{c:?}");
        }
        if page.next_token.is_empty() {
            break;
        }
        token = page.next_token;
    }
    assert_eq!(seen, ["v0", "v1", "v2", "v3", "v4"]);
    let e = d
        .list_volumes(&ListVolumesRequest {
            max_entries: 0,
            starting_token: "garbage".into(),
        })
        .unwrap_err();
    assert_eq!(e.code(), Code::Aborted);
}

#[test]
fn concurrent_operations_are_safe_and_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    // Same name from 16 threads: exactly one volume, everyone else gets the
    // same volume or ABORTED (operation pending), and a retry converges.
    let barrier = Arc::new(Barrier::new(16));
    let handles: Vec<_> = (0..16)
        .map(|_| {
            let (d, b) = (d.clone(), Arc::clone(&barrier));
            std::thread::spawn(move || {
                b.wait();
                d.create_volume(&create_req("same", MIB))
            })
        })
        .collect();
    let mut ok = 0;
    for h in handles {
        match h.join().unwrap() {
            Ok(r) => {
                assert_eq!(r.volume.unwrap().volume_id, "same");
                ok += 1;
            }
            Err(e) => assert_eq!(e.code(), Code::Aborted, "{e}"),
        }
    }
    assert!(ok >= 1);
    assert_eq!(create(&d, "same", MIB).volume.unwrap().volume_id, "same");
    assert_eq!(d.volumes().len(), 1);
    // Distinct names proceed in parallel.
    let barrier = Arc::new(Barrier::new(16));
    let handles: Vec<_> = (0..16)
        .map(|i| {
            let (d, b) = (d.clone(), Arc::clone(&barrier));
            std::thread::spawn(move || {
                b.wait();
                d.create_volume(&create_req(&format!("p{i}"), MIB))
                    .map(drop)?;
                let id = format!("p{i}");
                std::fs::write(d.volume(&id).unwrap().path.join("f"), id.as_bytes()).unwrap();
                d.create_snapshot(&CreateSnapshotRequest {
                    source_volume_id: id,
                    name: format!("s{i}"),
                    ..CreateSnapshotRequest::default()
                })
                .map(drop)
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    assert_eq!(d.volumes().len(), 17);
    for i in 0..16 {
        let sp = d.snapshot(&format!("s{i}")).unwrap().path;
        assert_eq!(
            std::fs::read(sp.join("f")).unwrap(),
            format!("p{i}").as_bytes()
        );
    }
    // Every volume is provisioned (none adopted) and recorded on disk.
    assert!(d.volumes().iter().all(|v| v.origin == Origin::Provisioned));
    let records = std::fs::read_dir(tmp.path().join("storage/state/volumes"))
        .unwrap()
        .count();
    assert_eq!(records, 17);
}

#[test]
fn pool_reservation_is_atomic_across_concurrent_creates() {
    let tmp = tempfile::tempdir().unwrap();
    let mut c = portable_config(tmp.path());
    c.pool_capacity_bytes = Some(3 * MIB);
    let d = LocalDriver::open(c).unwrap();
    // 16 different names, 2 MiB each, 3 MiB pool: exactly one fits.
    let barrier = Arc::new(Barrier::new(16));
    let handles: Vec<_> = (0..16)
        .map(|i| {
            let (d, b) = (d.clone(), Arc::clone(&barrier));
            std::thread::spawn(move || {
                b.wait();
                d.create_volume(&create_req(&format!("v{i}"), 2 * MIB))
            })
        })
        .collect();
    // All threads are spawned before any is joined (the barrier needs 16).
    let mut results = Vec::new();
    for h in handles {
        results.push(h.join().unwrap());
    }
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(
        results
            .iter()
            .filter_map(|r| r.as_ref().err())
            .all(|e| e.code() == Code::ResourceExhausted)
    );
    assert_eq!(d.volumes().len(), 1);
    assert_eq!(d.available_capacity().unwrap(), MIB);
}

#[test]
fn create_volume_rejects_mount_flags_and_overlong_names() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    let mut req = create_req("flags", MIB);
    req.volume_capabilities = vec![VolumeCapability::mount(
        "",
        vec!["noexec".to_owned()],
        AccessModeKind::SingleNodeWriter,
    )];
    let e = d.create_volume(&req).unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument, "{e}");
    assert!(e.message().contains("mount_flags"), "{e}");
    assert!(d.volume("flags").is_none());
    // Ids are bounded so every derived state / temp file name fits NAME_MAX.
    let max = "a".repeat(240);
    create(&d, &max, MIB);
    let e = d
        .create_volume(&create_req(&"a".repeat(241), MIB))
        .unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument, "{e}");
}

#[test]
fn clone_from_a_live_volume_is_consistency_checked() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    create(&d, "src", 4 * MIB);
    let src = d.volume("src").unwrap().path;
    for i in 0..64 {
        std::fs::write(src.join(format!("f{i}")), vec![1u8; 4096]).unwrap();
    }
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = {
        let (stop, src) = (Arc::clone(&stop), src);
        std::thread::spawn(move || {
            let mut n = 0u64;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                // Alternating sizes: detectable even with coarse timestamps.
                let len = if n.is_multiple_of(2) { 8 } else { 16 };
                std::fs::write(src.join(format!("f{}", n % 64)), vec![0u8; len]).unwrap();
                n += 1;
            }
        })
    };
    let clone_req = |name: &str| {
        let mut r = create_req(name, 4 * MIB);
        r.volume_content_source = Some(VolumeContentSource::volume("src"));
        r
    };
    // While the source is being written, a clone either is consistent or
    // fails with ABORTED and leaves nothing behind.
    let mut aborted = 0;
    for i in 0..20 {
        let name = format!("c{i}");
        match d.create_volume(&clone_req(&name)) {
            Ok(_) => {}
            Err(e) => {
                assert_eq!(e.code(), Code::Aborted, "{e}");
                assert!(d.volume(&name).is_none());
                assert!(!tmp.path().join("storage/volumes").join(&name).exists());
                aborted += 1;
            }
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    writer.join().unwrap();
    assert!(
        aborted > 0,
        "a concurrently written source was never detected"
    );
    // Quiescent source: the clone succeeds.
    d.create_volume(&clone_req("quiet")).unwrap();
}

/// The fake driver over a caller-held `FakeBtrfs` (survives restarts).
fn fake_driver(c: &rk_csi_local::LocalDriverConfig, fake: &FakeBtrfs) -> LocalDriver {
    LocalDriver::open_with_runner(c.clone(), Arc::new(fake.clone())).unwrap()
}

fn btrfs_config(tmp: &Path) -> rk_csi_local::LocalDriverConfig {
    let mut c = portable_config(tmp);
    c.backend = BackendSelection::Btrfs;
    c
}

fn state(c: &rk_csi_local::LocalDriverConfig) -> StateStore {
    StateStore::open(&c.storage_root.join("state")).unwrap()
}

/// Astra R6 P1-1 (a): a native (btrfs) snapshot records its subvolume
/// UUID, read through the pinned staging fd and persisted together with
/// its identity; a failed read rolls the new snapshot back through the
/// held fds (no record, no snapshot, no leftovers).
#[test]
fn btrfs_snapshot_persists_its_subvol_uuid_from_the_pinned_staging_fd() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, fake) = fake_btrfs(tmp.path());
    let root = d.config().storage_root.canonicalize().unwrap();
    create(&d, "src", MIB);
    let src_uuid = d.volume("src").unwrap().subvol_uuid.unwrap();
    for errno in [1, 13] {
        // Source check succeeds; the new snapshot's UUID read fails.
        fake.fail_subvol_info_after(1, errno);
        let e = d
            .create_snapshot(&CreateSnapshotRequest {
                source_volume_id: "src".into(),
                name: "s1".into(),
                ..CreateSnapshotRequest::default()
            })
            .unwrap_err();
        assert_eq!(e.code(), Code::PermissionDenied, "{e}");
        assert!(d.snapshot("s1").is_none());
        assert!(!root.join("state/snapshots/s1.json").exists());
        assert!(!root.join("snapshots/s1").exists());
        no_private_leftovers(&root.join("snapshots"));
    }
    fake.clear_calls();
    snap(&d, "s1", "src");
    let rec = d.snapshot("s1").unwrap();
    let uuid = rec
        .subvol_uuid
        .clone()
        .expect("snapshot subvolume UUID recorded");
    assert!(rec.subvolume && uuid != src_uuid, "{rec:?}");
    // Read through the pinned staging fd (before install), not the path.
    let ioctls = fake.subvol_info_calls();
    assert_staged_entry(&ioctls[1], &root.join("snapshots"), ".rk-new-s-");
    // Durable, and survives a restart.
    let json = std::fs::read_to_string(root.join("state/snapshots/s1.json")).unwrap();
    assert!(
        json.contains(&format!("\"subvolUuid\": \"{uuid}\"")),
        "{json}"
    );
    drop(d);
    let d = fake_driver(&btrfs_config(tmp.path()), &fake);
    assert_eq!(
        d.snapshot("s1").unwrap().subvol_uuid.as_deref(),
        Some(&*uuid)
    );
    assert!(
        d.recovery_report().abnormal.is_empty(),
        "{:?}",
        d.recovery_report()
    );
    // A portable (reflink) snapshot is no subvolume and records none.
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    create(&d, "src", MIB);
    snap(&d, "s1", "src");
    assert!(d.snapshot("s1").unwrap().subvol_uuid.is_none());
}

/// Astra R6 P1-2 (a)/(b): `ControllerExpandVolume` opens and verifies the
/// volume on one pinned fd (full identity + recorded subvolume UUID) and
/// applies the new qgroup limit through that fd; a replacement subvolume
/// (mismatched UUID) or a subvolume recorded without a UUID (flagged
/// abnormal at start-up) is refused and **no** `qgroup limit` is issued.
#[test]
fn expansion_refuses_unproven_subvolumes_and_limits_through_the_pinned_fd() {
    let tmp = tempfile::tempdir().unwrap();
    let c = btrfs_config(tmp.path());
    let fake = FakeBtrfs::new();
    let d = fake_driver(&c, &fake);
    let root = c.storage_root.canonicalize().unwrap();
    create(&d, "x", MIB);
    create(&d, "y", MIB);
    let (px, py) = (root.join("volumes/x"), root.join("volumes/y"));
    // Proven: the limit goes through the pinned, verified fd.
    fake.clear_calls();
    assert_eq!(expand(&d, "x", 2 << 20, 0).unwrap(), 2 << 20);
    let calls = fake.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_pinned_call(&calls[0], &["qgroup", "limit", "2097152"], &[]);
    assert_eq!(fake.subvol_info_calls(), vec![px.clone()]);
    assert_eq!(fake.limit(&px), Some(2 * MIB));
    // Mismatched: a replacement subvolume with the same (st_dev, st_ino).
    fake.replace_subvolume_in_place(&px);
    fake.clear_calls();
    let e = expand(&d, "x", 3 << 20, 0).unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
    assert!(e.message().contains("subvolume UUID"), "{e}");
    assert!(
        !fake
            .calls()
            .iter()
            .any(|c| c.starts_with(&s(&["qgroup", "limit"]))),
        "{:?}",
        fake.calls()
    );
    assert_eq!(d.volume("x").unwrap().capacity_bytes, 2 * MIB);
    // Missing: a legacy subvolume record without a UUID.
    let mut legacy = d.volume("y").unwrap();
    drop(d);
    legacy.subvol_uuid = None;
    state(&c).put_volume(&legacy).unwrap();
    let d = fake_driver(&c, &fake);
    assert!(
        d.recovery_report().abnormal.iter().any(|(id, _)| id == "y"),
        "{:?}",
        d.recovery_report()
    );
    fake.clear_calls();
    let e = expand(&d, "y", 3 << 20, 0).unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
    assert!(
        !fake
            .calls()
            .iter()
            .any(|c| c.starts_with(&s(&["qgroup", "limit"]))),
        "{:?}",
        fake.calls()
    );
    assert_eq!(fake.limit(&py), Some(MIB));
    assert_eq!(d.volume("y").unwrap().capacity_bytes, MIB);
}

/// Astra R1 P1-1 & P1-10: `claim_uid` / `pv_uid` ownership binding prevents a
/// replacement PV reusing the same volume id from deleting retained data, and
/// `delete_uncommitted_volume` only removes uncommitted volumes (never
/// committed / established ones).
#[test]
fn volume_owner_binding_protects_retained_data_and_uncommitted_cleanup_is_scoped() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    let mut params = BTreeMap::new();
    params.insert(
        rk_csi_local::local_path::PARAM_CLAIM_UID.to_owned(),
        "claim-uid-1".to_owned(),
    );
    params.insert(
        rk_csi_local::local_path::PARAM_UNCOMMITTED.to_owned(),
        "true".to_owned(),
    );
    d.create_volume(&CreateVolumeRequest {
        name: "pvc-1".to_owned(),
        capacity_range: Some(CapacityRange {
            required_bytes: 1 << 20,
            limit_bytes: 0,
        }),
        volume_capabilities: vec![VolumeCapability::mount(
            "",
            Vec::new(),
            AccessModeKind::SingleNodeWriter,
        )],
        parameters: params.clone(),
        ..CreateVolumeRequest::default()
    })
    .unwrap();
    let rec = d.volume("pvc-1").unwrap();
    assert!(rec.uncommitted);
    assert_eq!(rec.claim_uid.as_deref(), Some("claim-uid-1"));
    assert_eq!(d.uncommitted_volumes().len(), 1);
    std::fs::write(rec.path.join("data.txt"), b"keep").unwrap();

    // Commit ownership to PV UID `pv-uid-1`.
    d.commit_volume_owner("pvc-1", "pv-uid-1", "claim-uid-1")
        .unwrap();
    assert!(d.uncommitted_volumes().is_empty());
    // Committed volume is never deleted by uncommitted cleanup.
    assert!(!d.delete_uncommitted_volume("pvc-1", "claim-uid-1").unwrap());
    assert!(rec.path.join("data.txt").is_file());

    // A replacement PV with a different PV UID (even copying the claim UID!) is refused.
    let del_req = DeleteVolumeRequest {
        volume_id: "pvc-1".to_owned(),
        ..DeleteVolumeRequest::default()
    };
    let e = d
        .delete_volume_owned(&del_req, "pv-uid-replacement", Some("claim-uid-1"))
        .unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied, "{e}");
    assert!(rec.path.join("data.txt").is_file());

    // A replacement PV with a different claim UID is also refused.
    let e2 = d
        .delete_volume_owned(&del_req, "pv-uid-1", Some("claim-uid-other"))
        .unwrap_err();
    assert_eq!(e2.code(), Code::PermissionDenied, "{e2}");
    assert!(rec.path.join("data.txt").is_file());

    // Original owner succeeds.
    d.delete_volume_owned(&del_req, "pv-uid-1", Some("claim-uid-1"))
        .unwrap();
    assert!(!rec.path.exists());

    // Uncommitted volume with matching claim UID is cleanly removed on rollback.
    d.create_volume(&CreateVolumeRequest {
        name: "pvc-uncommitted".to_owned(),
        capacity_range: Some(CapacityRange {
            required_bytes: 1 << 20,
            limit_bytes: 0,
        }),
        volume_capabilities: vec![VolumeCapability::mount(
            "",
            Vec::new(),
            AccessModeKind::SingleNodeWriter,
        )],
        parameters: params,
        ..CreateVolumeRequest::default()
    })
    .unwrap();
    let urec = d.volume("pvc-uncommitted").unwrap();
    assert!(
        !d.delete_uncommitted_volume("pvc-uncommitted", "wrong-claim")
            .unwrap()
    );
    assert!(urec.path.is_dir());
    assert!(
        d.delete_uncommitted_volume("pvc-uncommitted", "claim-uid-1")
            .unwrap()
    );
    assert!(!urec.path.exists());
}

/// Astra R2 P1-1: an actual R1-format volume record (deserialized with both
/// `pv_uid` and `claim_uid` absent) has no positive ownership proof:
/// `delete_volume_owned` and `commit_volume_owner` refuse with
/// `PERMISSION_DENIED`, preserving the original directory and its contents.
#[test]
fn legacy_r1_record_without_owner_uids_survives_owned_delete_and_cannot_be_claimed() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = portable_config(tmp.path());
    let d = LocalDriver::open(cfg.clone()).unwrap();
    let v = create(&d, "pvc-r1-legacy", MIB);
    let rec = d.volume("pvc-r1-legacy").unwrap();
    assert_eq!(v.volume.unwrap().volume_id, "pvc-r1-legacy");
    std::fs::write(rec.path.join("precious.txt"), b"r1 retained payload").unwrap();
    drop(d);

    // Overwrite the persisted record with an actual R1-format JSON document
    // (predating `claimUid`, `pvUid`, `uncommitted`, and `publishAttempted`).
    let r1_json = serde_json::json!({
        "id": rec.id,
        "path": rec.path,
        "subvolume": rec.subvolume,
        "origin": { "kind": "provisioned" },
        "capacityBytes": rec.capacity_bytes,
        "quotaEnforced": rec.quota_enforced,
        "source": null,
        "identity": { "dev": rec.identity.dev, "ino": rec.identity.ino },
        "fsid": rec.fsid,
        "phase": "ready",
        "createdUnix": rec.created_unix
    });
    let state_file = cfg
        .storage_root
        .join("state/volumes")
        .join("pvc-r1-legacy.json");
    std::fs::write(&state_file, serde_json::to_vec_pretty(&r1_json).unwrap()).unwrap();

    // Reopen driver: R1 record loads with both owner UIDs absent.
    let d = LocalDriver::open(cfg).unwrap();
    let loaded = d.volume("pvc-r1-legacy").unwrap();
    assert!(loaded.pv_uid.is_none());
    assert!(loaded.claim_uid.is_none());
    assert!(!loaded.uncommitted);
    assert!(!loaded.publish_attempted);

    // Replacement Delete PV reusing the exact name/handle cannot delete it.
    let del_req = DeleteVolumeRequest {
        volume_id: "pvc-r1-legacy".to_owned(),
        ..DeleteVolumeRequest::default()
    };
    let e = d
        .delete_volume_owned(
            &del_req,
            "replacement-pv-uid",
            Some("replacement-claim-uid"),
        )
        .unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied, "{e}");
    assert_eq!(
        std::fs::read(rec.path.join("precious.txt")).unwrap(),
        b"r1 retained payload"
    );
    assert!(d.volume("pvc-r1-legacy").is_some());

    // A replacement PV cannot retroactively claim ownership of an R1 record either.
    let claim_err = d
        .commit_volume_owner(
            "pvc-r1-legacy",
            "replacement-pv-uid",
            "replacement-claim-uid",
        )
        .unwrap_err();
    assert_eq!(claim_err.code(), Code::PermissionDenied, "{claim_err}");
    assert_eq!(
        std::fs::read(rec.path.join("precious.txt")).unwrap(),
        b"r1 retained payload"
    );
}

/// Astra R2 P1-10: when `delete_uncommitted_volume` fails transiently after
/// persisting `Phase::Deleting`, `uncommitted_volumes()` still enumerates it
/// so in-process retry finishes the deletion, releases the allocation, and
/// `CreateVolume` resumes in the same process.
#[test]
fn transient_uncommitted_delete_failure_is_enumerated_retried_and_resumes_in_process() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, fake) = fake_btrfs(tmp.path());
    let mut params = BTreeMap::new();
    params.insert(
        rk_csi_local::local_path::PARAM_CLAIM_UID.to_owned(),
        "claim-retry-1".to_owned(),
    );
    params.insert(
        rk_csi_local::local_path::PARAM_UNCOMMITTED.to_owned(),
        "true".to_owned(),
    );
    let mut req = create_req("pvc-retry-del", MIB);
    req.parameters = params;
    d.create_volume(&req).unwrap();
    let path = d.volume("pvc-retry-del").unwrap().path;

    // Inject a one-time removal failure during rollback.
    fake.fail_next(&["property", "set", "-ts"], 1, "transient removal failure");
    let err = d
        .delete_uncommitted_volume("pvc-retry-del", "claim-retry-1")
        .unwrap_err();
    assert!(err.message().contains("transient removal failure"), "{err}");
    assert_eq!(
        d.volume("pvc-retry-del").unwrap().phase,
        rk_csi_local::state::Phase::Deleting
    );
    // While Deleting, CreateVolume returns Aborted, AND uncommitted_volumes()
    // MUST still enumerate the unfinished deletion so recovery can retry it.
    assert_eq!(d.create_volume(&req).unwrap_err().code(), Code::Aborted);
    let pending = d.uncommitted_volumes();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, "pvc-retry-del");
    assert_eq!(pending[0].phase, rk_csi_local::state::Phase::Deleting);

    // Retry finishes deletion and releases the allocation in the same process.
    assert!(
        d.delete_uncommitted_volume("pvc-retry-del", "claim-retry-1")
            .unwrap()
    );
    assert!(d.volume("pvc-retry-del").is_none());
    assert!(!path.exists());
    assert!(d.uncommitted_volumes().is_empty());

    // Provisioning for the same ID resumes cleanly in the same process.
    d.create_volume(&req).unwrap();
    assert_eq!(
        d.volume("pvc-retry-del").unwrap().phase,
        rk_csi_local::state::Phase::Ready
    );
}

#[test]
fn staged_writer_requires_native_snapshot_for_online_clone() {
    for native in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let driver = if native {
            fake_btrfs(tmp.path()).0
        } else {
            portable(tmp.path())
        };
        create(&driver, "src", MIB);
        let stage = tmp.path().join("stage");
        driver
            .node_stage_volume(&crate::common::stage_req("src", &stage, &BTreeMap::new()))
            .unwrap();
        let mut req = create_req("dst", MIB);
        req.volume_content_source = Some(VolumeContentSource::volume("src"));
        let result = driver.create_volume(&req);
        if native {
            result.unwrap();
        } else {
            let err = result.unwrap_err();
            assert_eq!(err.code(), Code::Aborted);
            assert!(err.message().contains("active writable"));
            assert!(driver.volume("dst").is_none());
        }
    }
}

#[test]
fn portable_clone_preserves_fifo_and_cross_directory_hard_links() {
    use rk_mount::rustix::fs::{CWD, Mode, mkfifoat};
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    create(&d, "src", MIB);
    let stage = tmp.path().join("stage");
    d.node_stage_volume(&crate::common::stage_req("src", &stage, &BTreeMap::new()))
        .unwrap();
    std::fs::create_dir(stage.join("dir")).unwrap();
    std::fs::write(stage.join("data"), b"hello").unwrap();
    std::fs::hard_link(stage.join("data"), stage.join("dir/alias")).unwrap();
    let fifo = stage.join("pipe");
    mkfifoat(CWD, &fifo, Mode::RUSR).unwrap();
    std::fs::set_permissions(&fifo, std::fs::Permissions::from_mode(0o622)).unwrap();
    std::fs::hard_link(&fifo, stage.join("dir/pipe2")).unwrap();
    // PR52-A2-09-R4-01: hard-linked symbolic links (no-follow linkat) must
    // preserve shared symlink inode, nlink == 2, and unchanged link target.
    std::os::unix::fs::symlink("data", stage.join("s")).unwrap();
    rk_mount::rustix::fs::linkat(
        CWD,
        stage.join("s"),
        CWD,
        stage.join("dir/s2"),
        rk_mount::rustix::fs::AtFlags::empty(),
    )
    .unwrap();
    assert_eq!(
        stage.join("s").symlink_metadata().unwrap().ino(),
        stage.join("dir/s2").symlink_metadata().unwrap().ino(),
        "fixture source symlinks must share one inode"
    );
    // PR52-A2-09-R2-01: explicit source root mode 0770 (distinct from default
    // umask 022) must be preserved on the cloned volume root.
    std::fs::set_permissions(&stage, std::fs::Permissions::from_mode(0o770)).unwrap();
    d.node_unstage_volume(&rk_csi_node::csi::NodeUnstageVolumeRequest {
        volume_id: "src".into(),
        staging_target_path: stage.to_string_lossy().into_owned(),
    })
    .unwrap();
    let src = d.volume("src").unwrap().path;
    let mut req = create_req("dst", MIB);
    req.volume_content_source = Some(VolumeContentSource::volume("src"));
    d.create_volume(&req).unwrap();
    let dst = d.volume("dst").unwrap().path;
    let src_root_meta = src.metadata().unwrap();
    let dst_root_meta = dst.metadata().unwrap();
    assert_eq!(
        dst_root_meta.mode() & 0o7777,
        0o770,
        "cloned root must preserve source mode 0770"
    );
    assert_eq!(dst_root_meta.uid(), src_root_meta.uid());
    assert_eq!(dst_root_meta.gid(), src_root_meta.gid());
    let data = dst.join("data").metadata().unwrap();
    assert_ne!(data.ino(), src.join("data").metadata().unwrap().ino());
    assert_eq!(data.ino(), dst.join("dir/alias").metadata().unwrap().ino());
    assert_eq!(data.nlink(), 2);
    let pipe = dst.join("pipe").symlink_metadata().unwrap();
    let pipe2 = dst.join("dir/pipe2").symlink_metadata().unwrap();
    assert!(pipe.file_type().is_fifo());
    assert!(pipe2.file_type().is_fifo());
    assert_eq!(pipe.mode() & 0o777, 0o622);
    assert_eq!(
        pipe.ino(),
        pipe2.ino(),
        "hard-linked FIFO aliases must share one inode in the clone"
    );
    assert_eq!(pipe.nlink(), 2);
    let sym = dst.join("s").symlink_metadata().unwrap();
    let sym2 = dst.join("dir/s2").symlink_metadata().unwrap();
    assert!(sym.file_type().is_symlink());
    assert!(sym2.file_type().is_symlink());
    assert_eq!(
        sym.ino(),
        sym2.ino(),
        "hard-linked symlink aliases must share one inode in the clone"
    );
    assert_eq!(sym.nlink(), 2);
    assert_eq!(
        std::fs::read_link(dst.join("s")).unwrap(),
        Path::new("data")
    );
    assert_eq!(
        std::fs::read_link(dst.join("dir/s2")).unwrap(),
        Path::new("data")
    );
    for path in ["data", "dir", "pipe"] {
        assert_eq!(
            src.join(path).metadata().unwrap().modified().unwrap(),
            dst.join(path).metadata().unwrap().modified().unwrap()
        );
    }
}

/// [PR52-A2-09-R4-02] Portable clones must preserve application `user.*`
/// extended attributes on regular files (both non-empty byte-copy/reflink and
/// empty reflink fast path) and directories (including the cloned root) while
/// keeping the driver's own `user.rustkube.*` root stamps destination-specific.
///
/// Explicitly requires `user.*` xattr support on the test filesystem (no
/// conditional skip).
#[test]
fn portable_clone_preserves_user_xattrs_and_isolates_root_stamp() {
    use rk_mount::rustix::fs::{self as rfs, Mode, OFlags, XattrFlags};
    use rk_mount::rustix::io::Errno;

    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    create(&d, "src", MIB);
    let src = d.volume("src").unwrap().path;
    let probe = src.join("data");
    std::fs::write(&probe, b"payload").unwrap();
    rfs::setxattr(&probe, "user.app.revision", b"42", XattrFlags::empty())
        .expect("test filesystem must support user.* extended attributes (no conditional skip)");
    let mut check_buf = [0u8; 64];
    let n = rfs::getxattr(&probe, "user.app.revision", &mut check_buf).unwrap();
    assert_eq!(check_buf.get(..n), Some(b"42".as_slice()));

    let read_xattr = |p: &Path, name: &str| -> Result<Vec<u8>, Errno> {
        let fd = rfs::openat(
            rfs::CWD,
            p,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let mut buf = [0u8; 64];
        let n = rfs::fgetxattr(&fd, name, &mut buf)?;
        Ok(buf.get(..n).unwrap().to_vec())
    };

    // Confirm the source root carries its own driver identity stamp before
    // cloning, and also plant a source PV-UID stamp that must stay isolated.
    assert_eq!(
        read_xattr(&src, "user.rustkube.csi-volume").unwrap(),
        b"src",
        "source root must carry its own user.rustkube.csi-volume stamp before clone"
    );
    rfs::setxattr(
        &src,
        "user.rustkube.csi.pv-uid",
        b"pv-uid-src",
        XattrFlags::empty(),
    )
    .unwrap();

    // Empty file exercises the `len == 0` reflinked branch; subdir and root
    // exercise directory xattr preservation + root stamp isolation.
    let empty_file = src.join("empty");
    std::fs::write(&empty_file, b"").unwrap();
    rfs::setxattr(&empty_file, "user.app.empty", b"", XattrFlags::empty()).unwrap();
    let plain_file = src.join("plain");
    std::fs::write(&plain_file, b"no-xattr").unwrap();
    let sub = src.join("sub");
    std::fs::create_dir(&sub).unwrap();
    rfs::setxattr(&sub, "user.app.dir", b"child-dir", XattrFlags::empty()).unwrap();
    rfs::setxattr(&src, "user.app.root", b"keep-root", XattrFlags::empty()).unwrap();

    let mut req = create_req("dst", MIB);
    req.volume_content_source = Some(VolumeContentSource::volume("src"));
    d.create_volume(&req).unwrap();
    let dst = d.volume("dst").unwrap().path;

    assert_eq!(
        read_xattr(&dst.join("data"), "user.app.revision").unwrap(),
        b"42",
        "non-empty file user.app.revision xattr must be preserved"
    );
    assert_eq!(
        read_xattr(&dst.join("empty"), "user.app.empty").unwrap(),
        b"",
        "empty (reflinked) file user.app.empty xattr must be preserved"
    );
    assert_eq!(
        read_xattr(&dst.join("sub"), "user.app.dir").unwrap(),
        b"child-dir",
        "child directory user.app.dir xattr must be preserved"
    );
    assert_eq!(
        read_xattr(&dst, "user.app.root").unwrap(),
        b"keep-root",
        "cloned root workload xattr must be preserved"
    );
    assert_eq!(
        read_xattr(&dst, "user.rustkube.csi-volume").unwrap(),
        b"dst",
        "driver root identity stamp must remain destination-specific"
    );
    assert_eq!(
        read_xattr(&dst, "user.rustkube.csi.pv-uid"),
        Err(Errno::NODATA),
        "source root PV-UID driver stamp must not leak onto cloned root"
    );
    assert_eq!(
        std::fs::read(dst.join("plain")).unwrap(),
        b"no-xattr",
        "xattr-free sibling file must still clone cleanly"
    );
}

/// [PR52-A2-08-R4-01] In a stage-disabled symlink configuration, a rejected
/// `readonly=true` retry on an already-writable target must leave the
/// persisted `publications.json` record writable (`readonly: false`), and a
/// synthetic driver reopen/recovery on the same storage root must keep the
/// writable publication intact and continue deferring portable clones until
/// `NodeUnpublishVolume`.
#[test]
fn rejected_ro_retry_preserves_persisted_publications_and_reopen_recovery() {
    use rk_csi_node::csi::NodeUnpublishVolumeRequest;

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = portable_config(tmp.path());
    cfg.stage_unstage = false;

    let d = LocalDriver::open(cfg.clone()).unwrap();
    create(&d, "src", MIB);

    let target = tmp.path().join("pods/writer");
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    let mut rw_req = crate::common::publish_req("src", Path::new(""), &target, &BTreeMap::new());
    rw_req.staging_target_path.clear();
    d.node_publish_volume(&rw_req).unwrap();
    std::fs::write(target.join("data"), b"live-data").unwrap();

    // Conflicting read-only retry on the same writable target is refused in
    // symlink mode and must leave persisted `publications.json` writable.
    let mut ro_req = rw_req.clone();
    ro_req.readonly = true;
    let err = d.node_publish_volume(&ro_req).unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition, "{err}");

    let state_dir = tmp.path().join("storage/state");
    let raw_pubs = std::fs::read_to_string(state_dir.join("publications.json")).unwrap();
    assert!(
        raw_pubs.contains("\"readonly\": false") || raw_pubs.contains("\"readonly\":false"),
        "persisted publications.json must retain readonly=false: {raw_pubs}"
    );
    let persisted = StateStore::open(&state_dir)
        .unwrap()
        .load_publications()
        .unwrap();
    assert_eq!(persisted.len(), 1, "expected one persisted publication");
    let rec = persisted.first().unwrap();
    assert_eq!(rec.volume_id, "src");
    assert!(!rec.readonly, "persisted publication must remain writable");
    assert!(rec.symlink, "synthetic symlink publication expected");

    // Synthetic reopen / recovery on the same storage root (no real mounts):
    // recovered publication must stay writable and block portable cloning.
    drop(d);
    let d2 = LocalDriver::open(cfg).unwrap();
    let recovered = d2.publication_records();
    assert_eq!(recovered.len(), 1, "expected one recovered publication");
    let rec2 = recovered.first().unwrap();
    assert_eq!(rec2.volume_id, "src");
    assert!(
        !rec2.readonly,
        "recovered publication must stay writable after synthetic reopen"
    );

    let mut clone_req = create_req("dst", MIB);
    clone_req.volume_content_source = Some(VolumeContentSource::volume("src"));
    let clone_err = d2.create_volume(&clone_req).unwrap_err();
    assert_eq!(clone_err.code(), Code::Aborted, "{clone_err}");
    assert!(
        clone_err.message().contains("active writable"),
        "{clone_err}"
    );
    assert!(d2.volume("dst").is_none());

    // Once unpublished, persisted publications clear and the clone succeeds.
    d2.node_unpublish_volume(&NodeUnpublishVolumeRequest {
        volume_id: "src".to_owned(),
        target_path: target.to_string_lossy().into_owned(),
    })
    .unwrap();
    assert!(d2.publication_records().is_empty());
    assert!(
        StateStore::open(&state_dir)
            .unwrap()
            .load_publications()
            .unwrap()
            .is_empty()
    );
    d2.create_volume(&clone_req).unwrap();
    let dst = d2.volume("dst").unwrap().path;
    assert_eq!(std::fs::read(dst.join("data")).unwrap(), b"live-data");
}

#[test]
fn rebind_volume_claim_owner_tracks_populator_rebind_and_keeps_pv_guard() {
    let dir = tempfile::tempdir().unwrap();
    let d = portable(dir.path());
    let mut params = BTreeMap::new();
    params.insert(
        rk_csi_local::local_path::PARAM_CLAIM_UID.to_owned(),
        "prime-claim-uid".to_owned(),
    );
    params.insert(
        rk_csi_local::local_path::PARAM_UNCOMMITTED.to_owned(),
        "true".to_owned(),
    );
    d.create_volume(&CreateVolumeRequest {
        name: "pvc-prime".to_owned(),
        capacity_range: Some(CapacityRange {
            required_bytes: 1 << 20,
            limit_bytes: 0,
        }),
        volume_capabilities: vec![VolumeCapability::mount(
            "",
            Vec::new(),
            AccessModeKind::SingleNodeWriter,
        )],
        parameters: params,
        ..CreateVolumeRequest::default()
    })
    .unwrap();

    // Uncommitted volume (no pv_uid yet) cannot be rebound.
    let err = d
        .rebind_volume_claim_owner(
            "pvc-prime",
            "pv-uid-1",
            "prime-claim-uid",
            "target-claim-uid",
        )
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied, "{err}");

    d.commit_volume_owner("pvc-prime", "pv-uid-1", "prime-claim-uid")
        .unwrap();

    // Wrong PV UID or wrong expected old claim UID is refused.
    let err = d
        .rebind_volume_claim_owner(
            "pvc-prime",
            "pv-uid-other",
            "prime-claim-uid",
            "target-claim-uid",
        )
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied, "{err}");
    let err = d
        .rebind_volume_claim_owner("pvc-prime", "pv-uid-1", "wrong-old-uid", "target-claim-uid")
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied, "{err}");

    // Matching PV UID and expected old claim UID rebinds and is idempotent.
    d.rebind_volume_claim_owner(
        "pvc-prime",
        "pv-uid-1",
        "prime-claim-uid",
        "target-claim-uid",
    )
    .unwrap();
    d.rebind_volume_claim_owner(
        "pvc-prime",
        "pv-uid-1",
        "prime-claim-uid",
        "target-claim-uid",
    )
    .unwrap();
    let rec = d.volume("pvc-prime").unwrap();
    assert_eq!(rec.pv_uid.as_deref(), Some("pv-uid-1"));
    assert_eq!(rec.claim_uid.as_deref(), Some("target-claim-uid"));

    // Old claim UID and mismatched PV UID are refused; rebound owner succeeds.
    let del_req = DeleteVolumeRequest {
        volume_id: "pvc-prime".to_owned(),
        ..DeleteVolumeRequest::default()
    };
    assert_eq!(
        d.delete_volume_owned(&del_req, "pv-uid-1", Some("prime-claim-uid"))
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        d.delete_volume_owned(&del_req, "pv-uid-other", Some("target-claim-uid"))
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    d.delete_volume_owned(&del_req, "pv-uid-1", Some("target-claim-uid"))
        .unwrap();
    assert!(!rec.path.exists());
}

#[test]
fn directory_mode_fences_owners_and_replaced_paths() {
    use rk_csi_local::local_path::{PARAM_CLAIM_UID, PARAM_UNCOMMITTED};
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let driver = portable(tmp.path());
    let mut req = create_req("pvc-mode", MIB);
    req.parameters
        .insert(PARAM_CLAIM_UID.into(), "claim".into());
    req.parameters
        .insert(PARAM_UNCOMMITTED.into(), "true".into());
    driver.create_volume(&req).unwrap();
    let path = driver.volume("pvc-mode").unwrap().path;
    let mode = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
    let apply = |owner, pv, bits| driver.set_directory_mode("pvc-mode", owner, pv, bits);
    apply("claim", None, 0o750).unwrap();
    assert_eq!(mode(), 0o750);
    driver
        .commit_volume_owner("pvc-mode", "pv", "claim")
        .unwrap();
    assert!(apply("other", Some("pv"), 0o700).is_err());
    assert!(apply("claim", Some("old"), 0o700).is_err());
    assert!(apply("claim", Some("pv"), 0o777).is_err());
    assert_eq!(mode(), 0o750);
    apply("claim", Some("pv"), 0o700).unwrap();
    assert_eq!(mode(), 0o700);
    std::fs::rename(&path, tmp.path().join("moved")).unwrap();
    std::fs::create_dir(&path).unwrap();
    let original = mode();
    assert!(apply("claim", Some("pv"), 0o770).is_err());
    assert_eq!(mode(), original);
}

#[test]
fn raw_block_images_keep_mode_and_data_across_restore_and_restart() {
    // Isolate the opt-in from all default-mode tests running in parallel.
    if !rk_csi_local::block_enabled() {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "controller::raw_block_images_keep_mode_and_data_across_restore_and_restart",
            ])
            .env("RK_LOCAL_CSI_BLOCK", "1")
            .status()
            .unwrap();
        assert!(result.success());
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    let block = |name: &str| {
        let mut req = create_req(name, MIB);
        req.volume_capabilities = vec![VolumeCapability::block(AccessModeKind::SingleNodeWriter)];
        req
    };
    d.create_volume(&block("source")).unwrap();
    let mut mixed = block("mixed");
    mixed.volume_capabilities.push(cap());
    assert_eq!(
        d.create_volume(&mixed).unwrap_err().code(),
        Code::InvalidArgument
    );
    let capacity = d
        .get_capacity(&GetCapacityRequest {
            volume_capabilities: mixed.volume_capabilities,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(capacity.available_capacity, 0);
    for required_bytes in [MIB, 2 * MIB] {
        let error = d
            .controller_expand_volume(&ControllerExpandVolumeRequest {
                volume_id: "source".into(),
                volume_capability: Some(cap()),
                capacity_range: Some(CapacityRange {
                    required_bytes: i64::try_from(required_bytes).unwrap(),
                    limit_bytes: 0,
                }),
                ..Default::default()
            })
            .unwrap_err();
        assert_eq!(error.code(), Code::InvalidArgument);
    }
    let image = d.volume("source").unwrap().path.join("disk.raw");
    assert_eq!(image.metadata().unwrap().len(), MIB);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open(&image)
        .unwrap();
    std::io::Write::write_all(&mut f, b"original").unwrap();
    drop(f);
    snap(&d, "point", "source");
    let mut wrong = create_req("wrong", MIB);
    wrong.volume_content_source = Some(VolumeContentSource::snapshot("point"));
    assert_eq!(
        d.create_volume(&wrong).unwrap_err().code(),
        Code::InvalidArgument
    );
    assert!(d.create_volume(&create_req("source", MIB)).is_err());
    drop(d);
    let d = portable(tmp.path());
    for (name, source) in [
        ("restore", VolumeContentSource::snapshot("point")),
        ("clone", VolumeContentSource::volume("source")),
    ] {
        let mut req = block(name);
        req.volume_content_source = Some(source);
        d.create_volume(&req).unwrap();
        let rec = d.volume(name).unwrap();
        assert!(rec.raw_block);
        assert!(
            std::fs::read(rec.path.join("disk.raw"))
                .unwrap()
                .starts_with(b"original")
        );
    }
}
