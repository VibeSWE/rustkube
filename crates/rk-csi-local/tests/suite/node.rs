//! Node service lifecycle, idempotency and CSI error codes.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use rk_csi_local::LocalDriver;
use rk_csi_local::proto::DeleteVolumeRequest;
use rk_csi_node::Code;
use rk_csi_node::csi::{
    AccessModeKind, CapacityRange, NodeExpandVolumeRequest, NodeGetVolumeStatsRequest,
    NodePublishVolumeRequest, NodeRpcType, NodeUnpublishVolumeRequest, NodeUnstageVolumeRequest,
    UsageUnit, VolumeCapability,
};

use crate::common::{MIB, create, ino, portable, publish_req, stage_req};

fn assert_node_capabilities(d: &LocalDriver) {
    let caps: Vec<NodeRpcType> = d
        .node_get_capabilities()
        .capabilities
        .iter()
        .map(|c| NodeRpcType::from_i32(c.rpc.as_ref().unwrap().r#type))
        .collect();
    assert_eq!(
        caps,
        [
            NodeRpcType::StageUnstageVolume,
            NodeRpcType::GetVolumeStats,
            NodeRpcType::ExpandVolume,
            NodeRpcType::VolumeCondition,
            NodeRpcType::SingleNodeMultiWriter,
        ]
    );
}

#[test]
fn node_lifecycle_idempotency_and_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    assert_node_capabilities(&d);
    create(&d, "v", MIB);
    create(&d, "w", MIB);
    let vol = d.volume("v").unwrap().path;
    let k = tmp.path().join("kubelet");
    let (staging, target) = (k.join("v/globalmount"), k.join("pod/v/mount"));
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    let ctx = BTreeMap::new();

    // Argument validation.
    let mut bad = stage_req("v", &staging, &ctx);
    bad.volume_capability = None;
    assert_eq!(
        d.node_stage_volume(&bad).unwrap_err().code(),
        Code::InvalidArgument
    );
    bad = stage_req("v", &staging, &ctx);
    bad.volume_capability = Some(VolumeCapability::block(AccessModeKind::SingleNodeWriter));
    assert_eq!(
        d.node_stage_volume(&bad).unwrap_err().code(),
        Code::InvalidArgument
    );
    assert_eq!(
        d.node_stage_volume(&stage_req("missing", &staging, &ctx))
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert_eq!(
        d.node_publish_volume(&NodePublishVolumeRequest::default())
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    // Publish before stage: FAILED_PRECONDITION.
    let e = d
        .node_publish_volume(&publish_req("v", &staging, &target, &ctx))
        .unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");

    d.node_stage_volume(&stage_req("v", &staging, &ctx))
        .unwrap();
    d.node_stage_volume(&stage_req("v", &staging, &ctx))
        .unwrap();
    // Another volume cannot be staged over it.
    assert_eq!(
        d.node_stage_volume(&stage_req("w", &staging, &ctx))
            .unwrap_err()
            .code(),
        Code::AlreadyExists
    );
    d.node_publish_volume(&publish_req("v", &staging, &target, &ctx))
        .unwrap();
    d.node_publish_volume(&publish_req("v", &staging, &target, &ctx))
        .unwrap();
    assert_eq!(ino(&target), ino(&vol));
    assert!(d.publications().contains(&target) && d.publications().contains(&staging));
    // The volume cannot be deleted while published here.
    let e = d
        .delete_volume(&DeleteVolumeRequest {
            volume_id: "v".into(),
            ..DeleteVolumeRequest::default()
        })
        .unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");

    stats_and_expansion(&d, &target);

    // Teardown is idempotent and removes what the driver created.
    let unpub = NodeUnpublishVolumeRequest {
        volume_id: "v".into(),
        target_path: target.to_string_lossy().into_owned(),
    };
    d.node_unpublish_volume(&unpub).unwrap();
    d.node_unpublish_volume(&unpub).unwrap();
    assert!(std::fs::symlink_metadata(&target).is_err());
    let unstage = NodeUnstageVolumeRequest {
        volume_id: "v".into(),
        staging_target_path: staging.to_string_lossy().into_owned(),
    };
    d.node_unstage_volume(&unstage).unwrap();
    d.node_unstage_volume(&unstage).unwrap();
    assert!(staging.is_dir());
    assert!(d.publications().is_empty());
    assert_eq!(
        d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
            volume_id: "nope".into(),
            target_path: target.to_string_lossy().into_owned(),
        })
        .unwrap_err()
        .code(),
        Code::NotFound
    );
    // Reopen the driver, attach at a different pod and reclaim the backing directory.
    drop(d);
    let d = portable(tmp.path());
    let next = k.join("second/v/mount");
    std::fs::create_dir_all(next.parent().unwrap()).unwrap();
    d.node_stage_volume(&stage_req("v", &staging, &ctx))
        .unwrap();
    d.node_publish_volume(&publish_req("v", &staging, &next, &ctx))
        .unwrap();
    assert_eq!(std::fs::read(next.join("f")).unwrap(), vec![0; 1000]);
    d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
        volume_id: "v".into(),
        target_path: next.to_string_lossy().into_owned(),
    })
    .unwrap();
    d.node_unstage_volume(&unstage).unwrap();
    d.delete_volume(&DeleteVolumeRequest {
        volume_id: "v".into(),
        ..Default::default()
    })
    .unwrap();
    assert!(!vol.try_exists().unwrap());
    assert!(d.volume("v").is_none());
}

#[test]
fn publish_without_stage_capability() {
    let tmp = tempfile::tempdir().unwrap();
    let mut c = crate::common::portable_config(tmp.path());
    c.stage_unstage = false;
    let d = rk_csi_local::LocalDriver::open(c).unwrap();
    assert!(
        d.node_get_capabilities()
            .capabilities
            .iter()
            .all(|c| NodeRpcType::from_i32(c.rpc.as_ref().unwrap().r#type)
                != NodeRpcType::StageUnstageVolume)
    );
    create(&d, "v", MIB);
    let target = tmp.path().join("t");
    let mut req = publish_req("v", std::path::Path::new(""), &target, &BTreeMap::new());
    req.staging_target_path.clear();
    // A symlink cannot enforce read-only: refused, nothing is created.
    req.readonly = true;
    let e = d.node_publish_volume(&req).unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
    assert!(e.message().contains("read-only"), "{e}");
    assert!(std::fs::symlink_metadata(&target).is_err());
    assert!(d.publications().is_empty());
    req.readonly = false;
    d.node_publish_volume(&req).unwrap();
    assert_eq!(ino(&target), ino(&d.volume("v").unwrap().path));
    // An existing read-write publication never satisfies a read-only retry.
    req.readonly = true;
    assert_eq!(
        d.node_publish_volume(&req).unwrap_err().code(),
        Code::FailedPrecondition
    );
}

fn no_stage(tmp: &Path) -> LocalDriver {
    let mut c = crate::common::portable_config(tmp);
    c.stage_unstage = false;
    LocalDriver::open(c).unwrap()
}

fn publish_at(d: &LocalDriver, id: &str, target: &Path) -> Result<(), rk_csi_node::Status> {
    let mut req = publish_req(id, Path::new(""), target, &BTreeMap::new());
    req.staging_target_path.clear();
    d.node_publish_volume(&req).map(drop)
}

/// CSI `NodePublishVolume`: a `SINGLE_NODE_SINGLE_WRITER` volume published
/// at one target is `FAILED_PRECONDITION` at a second (csi-sanity "should
/// fail when volume with single node single writer access mode is already
/// mounted at a different target path"); the same target stays idempotent,
/// and once unpublished the volume publishes elsewhere. `SINGLE_NODE_WRITER`
/// (`ReadWriteOnce`: several pods on one node) is never limited.
#[test]
fn single_node_single_writer_publishes_at_one_target() {
    let tmp = tempfile::tempdir().unwrap();
    let d = no_stage(tmp.path());
    create(&d, "v", MIB);
    let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
    let snsw = |target: &Path| {
        let mut req = publish_req("v", Path::new(""), target, &BTreeMap::new());
        req.staging_target_path.clear();
        req.volume_capability = Some(VolumeCapability::mount(
            "",
            Vec::new(),
            AccessModeKind::SingleNodeSingleWriter,
        ));
        d.node_publish_volume(&req).map(drop)
    };
    snsw(&a).unwrap();
    snsw(&a).unwrap();
    let e = snsw(&b).unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
    assert!(e.message().contains("SINGLE_NODE_SINGLE_WRITER"), "{e}");
    assert!(
        std::fs::symlink_metadata(&b).is_err(),
        "nothing created at b"
    );
    assert_eq!(d.publications().len(), 1);
    unpublish_at(&d, "v", &a).unwrap();
    snsw(&b).unwrap();
    // SINGLE_NODE_WRITER: a second target on the node is fine.
    publish_at(&d, "v", &a).unwrap();
    assert_eq!(d.publications().len(), 2);
}

fn unpublish_at(d: &LocalDriver, id: &str, target: &Path) -> Result<(), rk_csi_node::Status> {
    d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
        volume_id: id.into(),
        target_path: target.to_string_lossy().into_owned(),
    })
    .map(drop)
}

#[test]
fn targets_are_confined_to_the_allowed_roots() {
    let tmp = tempfile::tempdir().unwrap();
    let d = no_stage(tmp.path());
    create(&d, "v", MIB);
    let outside = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("pods")).unwrap();
    let invalid = [
        String::new(),
        "relative/target".to_owned(),
        format!("{}/pods/../escape", tmp.path().display()),
        format!("{}/pods/./t", tmp.path().display()),
    ];
    for raw in &invalid {
        let e = publish_at(&d, "v", Path::new(raw)).unwrap_err();
        assert_eq!(e.code(), Code::InvalidArgument, "{raw:?}: {e}");
    }
    // Outside every allowed root, or inside the driver's own storage /
    // a local-path root: PERMISSION_DENIED.
    let storage = d.config().storage_root.join("volumes/v/t");
    let lp = d.config().local_path_roots[0].join("t");
    for t in [
        outside.path().join("t"),
        storage,
        lp,
        tmp.path().to_path_buf(),
    ] {
        let e = publish_at(&d, "v", &t).unwrap_err();
        assert_eq!(e.code(), Code::PermissionDenied, "{}: {e}", t.display());
    }
    // A parent symlink that escapes the root is never followed.
    std::os::unix::fs::symlink(outside.path(), tmp.path().join("pods/evil")).unwrap();
    let e = publish_at(&d, "v", &tmp.path().join("pods/evil/t")).unwrap_err();
    assert_ne!(e.code(), Code::Ok, "{e}");
    assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
    // Teardown is confined the same way: nothing outside is touched.
    let victim = outside.path().join("victim");
    std::fs::create_dir(&victim).unwrap();
    assert_eq!(
        unpublish_at(&d, "v", &victim).unwrap_err().code(),
        Code::PermissionDenied
    );
    assert!(victim.is_dir());
    assert!(d.publications().is_empty());
}

#[test]
fn targets_reached_across_a_mount_point_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let mut c = crate::common::portable_config(tmp.path());
    c.stage_unstage = false;
    // `/` as a (last-resort) allowed root: any directory reached from it
    // by crossing a mount point (`/proc`, `/dev/shm`, another volume's
    // bind publication …) is still never a target.
    c.allowed_target_roots.push(std::path::PathBuf::from("/"));
    let d = LocalDriver::open(c).unwrap();
    create(&d, "v", MIB);
    for t in ["/proc/sys/kernel/rk-target", "/proc/self/rk-target"] {
        let e = publish_at(&d, "v", Path::new(t)).unwrap_err();
        assert_eq!(e.code(), Code::PermissionDenied, "{t}: {e}");
    }
    // A writable directory on another mount: only the mount crossing
    // stops it.
    if let Ok(shm) = tempfile::Builder::new()
        .prefix("rk-xdev-")
        .tempdir_in("/dev/shm")
    {
        let e = publish_at(&d, "v", &shm.path().join("t")).unwrap_err();
        assert_eq!(e.code(), Code::PermissionDenied, "{e}");
        assert!(e.message().contains("mount point"), "{e}");
        assert!(std::fs::read_dir(shm.path()).unwrap().next().is_none());
    }
    assert!(d.publications().is_empty());
    // Targets on the allowed root's own mount still work.
    std::fs::create_dir_all(tmp.path().join("pods")).unwrap();
    publish_at(&d, "v", &tmp.path().join("pods/t")).unwrap();
    assert_eq!(d.publications().len(), 1);
}

#[test]
fn delayed_teardown_after_target_reuse_never_touches_the_new_owner() {
    let tmp = tempfile::tempdir().unwrap();
    let d = no_stage(tmp.path());
    create(&d, "a", MIB);
    create(&d, "b", MIB);
    let pods = tmp.path().join("pods");
    std::fs::create_dir_all(&pods).unwrap();
    let t = pods.join("mount");
    publish_at(&d, "a", &t).unwrap();
    unpublish_at(&d, "a", &t).unwrap();
    // The CO reuses the path for B; a late / duplicated teardown of A
    // arrives afterwards.
    publish_at(&d, "b", &t).unwrap();
    unpublish_at(&d, "a", &t).unwrap();
    assert_eq!(ino(&t), ino(&d.volume("b").unwrap().path));
    let recs = d.publication_records();
    assert_eq!(recs.len(), 1);
    assert_eq!(
        (recs[0].volume_id.as_str(), recs[0].target.as_path()),
        ("b", t.as_path())
    );
    // Nor can A be published over B's target.
    assert_eq!(
        publish_at(&d, "a", &t).unwrap_err().code(),
        Code::AlreadyExists
    );
    // A foreign entry the driver never published is left alone too.
    unpublish_at(&d, "b", &t).unwrap();
    let foreign = pods.join("foreign");
    std::os::unix::fs::symlink(d.volume("a").unwrap().path, &foreign).unwrap();
    unpublish_at(&d, "a", &foreign).unwrap();
    assert!(
        std::fs::symlink_metadata(&foreign)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn publications_survive_a_restart_and_block_delete_volume() {
    let tmp = tempfile::tempdir().unwrap();
    let pods = tmp.path().join("pods");
    std::fs::create_dir_all(&pods).unwrap();
    let t = pods.join("mount");
    {
        let d = no_stage(tmp.path());
        create(&d, "v", MIB);
        publish_at(&d, "v", &t).unwrap();
    }
    // Driver restart: the persisted publication is re-adopted.
    let d = no_stage(tmp.path());
    assert_eq!(d.recovery_report().publications, vec![t.clone()]);
    let del = DeleteVolumeRequest {
        volume_id: "v".into(),
        ..DeleteVolumeRequest::default()
    };
    let e = d.delete_volume(&del).unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
    assert!(d.volume("v").unwrap().path.is_dir());
    unpublish_at(&d, "v", &t).unwrap();
    assert!(std::fs::symlink_metadata(&t).is_err());
    d.delete_volume(&del).unwrap();
    // A publication whose target vanished while the driver was down is
    // dropped as stale on the next start.
    drop(d);
    let d = no_stage(tmp.path());
    create(&d, "w", MIB);
    publish_at(&d, "w", &t).unwrap();
    drop(d);
    std::fs::remove_file(&t).unwrap();
    let d = no_stage(tmp.path());
    assert_eq!(d.recovery_report().stale_publications, vec![t]);
    d.delete_volume(&DeleteVolumeRequest {
        volume_id: "w".into(),
        ..DeleteVolumeRequest::default()
    })
    .unwrap();
}

#[test]
fn node_expand_validates_target_and_range() {
    let tmp = tempfile::tempdir().unwrap();
    let d = no_stage(tmp.path());
    create(&d, "v", MIB);
    create(&d, "w", MIB);
    let t = tmp.path().join("pods/t");
    std::fs::create_dir_all(t.parent().unwrap()).unwrap();
    publish_at(&d, "v", &t).unwrap();
    let req = |id: &str, required: i64, limit: i64| NodeExpandVolumeRequest {
        volume_id: id.into(),
        volume_path: t.to_string_lossy().into_owned(),
        capacity_range: Some(CapacityRange {
            required_bytes: required,
            limit_bytes: limit,
        }),
        ..NodeExpandVolumeRequest::default()
    };
    let mut wrong_mode = req("v", 2 << 20, 0);
    wrong_mode.volume_capability = Some(VolumeCapability::block(AccessModeKind::SingleNodeWriter));
    assert_eq!(
        d.node_expand_volume(&wrong_mode).unwrap_err().code(),
        Code::InvalidArgument
    );
    assert_eq!(d.volume("v").unwrap().capacity_bytes, MIB);
    // `volume_path` must be a publication of `volume_id`.
    assert_eq!(
        d.node_expand_volume(&req("w", 2 << 20, 0))
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert_eq!(d.volume("w").unwrap().capacity_bytes, MIB);
    for (r, l) in [(2 << 20, -1), (-1, 0), (3 << 20, 2 << 20)] {
        assert_eq!(
            d.node_expand_volume(&req("v", r, l)).unwrap_err().code(),
            Code::OutOfRange,
            "{r} {l}"
        );
    }
    assert_eq!(d.volume("v").unwrap().capacity_bytes, MIB);
    assert_eq!(
        d.node_expand_volume(&req("v", 2 << 20, 0))
            .unwrap()
            .capacity_bytes,
        2 << 20
    );
    // Only a *recorded* stage / publish path of the volume qualifies:
    // neither the raw data directory nor an unrecorded symlink resolving to
    // the very same inode.
    let raw = d.volume("v").unwrap().path;
    let rogue = tmp.path().join("pods/rogue");
    std::os::unix::fs::symlink(&raw, &rogue).unwrap();
    assert_eq!(
        std::fs::metadata(&rogue).unwrap().ino(),
        std::fs::metadata(&t).unwrap().ino()
    );
    for p in [&raw, &rogue] {
        let mut r = req("v", 4 << 20, 0);
        r.volume_path = p.to_string_lossy().into_owned();
        let e = d.node_expand_volume(&r).unwrap_err();
        assert_eq!(e.code(), Code::NotFound, "{}: {e}", p.display());
    }
    assert_eq!(d.volume("v").unwrap().capacity_bytes, 2 << 20);
}

#[test]
fn publish_retry_whose_record_cannot_be_persisted_keeps_the_deletion_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let d = no_stage(tmp.path());
    create(&d, "v", MIB);
    create(&d, "w", MIB);
    let t = tmp.path().join("pods/t");
    std::fs::create_dir_all(t.parent().unwrap()).unwrap();
    publish_at(&d, "v", &t).unwrap();
    std::fs::write(t.join("data"), b"live").unwrap();
    // `publications.json` can no longer be replaced (a directory is in the
    // way of the atomic rename, also for root): every persist fails.
    let pubs = tmp.path().join("storage/state/publications.json");
    std::fs::remove_file(&pubs).unwrap();
    std::fs::create_dir(&pubs).unwrap();
    // The idempotent retry cannot re-persist its record and fails ...
    let e = publish_at(&d, "v", &t).unwrap_err();
    // ... but the publication is live, so its guard is kept: DeleteVolume
    // refuses and the data survives.
    assert!(d.publications().contains(&t), "{e}");
    let del = d
        .delete_volume(&DeleteVolumeRequest {
            volume_id: "v".into(),
            ..DeleteVolumeRequest::default()
        })
        .unwrap_err();
    assert_eq!(del.code(), Code::FailedPrecondition, "{del}");
    assert_eq!(std::fs::read(t.join("data")).unwrap(), b"live");
    // A fresh publication whose intent record cannot be persisted publishes
    // nothing (intent first).
    let t2 = tmp.path().join("pods/t2");
    publish_at(&d, "w", &t2).unwrap_err();
    assert!(std::fs::symlink_metadata(&t2).is_err(), "nothing published");
    assert!(!d.publications().contains(&t2));
    // Persistence restored: the retry succeeds and teardown / deletion work.
    std::fs::remove_dir(&pubs).unwrap();
    publish_at(&d, "v", &t).unwrap();
    d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
        volume_id: "v".into(),
        target_path: t.to_string_lossy().into_owned(),
    })
    .unwrap();
    d.delete_volume(&DeleteVolumeRequest {
        volume_id: "v".into(),
        ..DeleteVolumeRequest::default()
    })
    .unwrap();
}

/// `NodeGetVolumeStats` and `NodeExpandVolume` through a published target.
fn stats_and_expansion(d: &rk_csi_local::LocalDriver, target: &std::path::Path) {
    // Stats through the published path.
    std::fs::write(target.join("f"), vec![0u8; 1000]).unwrap();
    let st = d
        .node_get_volume_stats(&NodeGetVolumeStatsRequest {
            volume_id: "v".into(),
            volume_path: target.to_string_lossy().into_owned(),
            ..NodeGetVolumeStatsRequest::default()
        })
        .unwrap();
    let bytes = st
        .usage
        .iter()
        .find(|u| u.unit == UsageUnit::Bytes.as_i32())
        .unwrap();
    assert_eq!((bytes.total, bytes.used), (1 << 20, 1000));
    assert_eq!(bytes.available, (1 << 20) - 1000);
    assert!(
        st.usage
            .iter()
            .any(|u| u.unit == UsageUnit::Inodes.as_i32())
    );
    assert!(!st.volume_condition.unwrap().abnormal);
    let wrong = d
        .node_get_volume_stats(&NodeGetVolumeStatsRequest {
            volume_id: "w".into(),
            volume_path: target.to_string_lossy().into_owned(),
            ..NodeGetVolumeStatsRequest::default()
        })
        .unwrap_err();
    assert_eq!(wrong.code(), Code::NotFound);

    // Node expansion reports (and if needed applies) the size.
    let r = d
        .node_expand_volume(&NodeExpandVolumeRequest {
            volume_id: "v".into(),
            volume_path: target.to_string_lossy().into_owned(),
            capacity_range: Some(CapacityRange {
                required_bytes: 2 << 20,
                limit_bytes: 0,
            }),
            ..NodeExpandVolumeRequest::default()
        })
        .unwrap();
    assert_eq!(r.capacity_bytes, 2 << 20);
    assert_eq!(
        d.node_expand_volume(&NodeExpandVolumeRequest {
            volume_id: "v".into(),
            ..NodeExpandVolumeRequest::default()
        })
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );
}

/// Stages `id` at `<kubelet>/<id>/globalmount`; returns `(staging, target)`.
fn staged(d: &LocalDriver, k: &Path, id: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let (staging, target) = (k.join(id).join("globalmount"), k.join("pod").join(id));
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(k.join("pod")).unwrap();
    d.node_stage_volume(&stage_req(id, &staging, &BTreeMap::new()))
        .unwrap();
    (staging, target)
}

/// P1-4: a replacement subvolume that reproduces the recorded `(st_dev,
/// st_ino)` exactly (inode 256, reused anonymous `st_dev`) but carries a
/// different subvolume UUID is never staged or published.
#[test]
fn replacement_subvolume_with_the_same_inode_is_never_staged_or_published() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, fake) = crate::common::fake_btrfs(tmp.path());
    create(&d, "v", MIB);
    let rec = d.volume("v").unwrap();
    assert!(rec.subvolume && rec.subvol_uuid.is_some(), "{rec:?}");
    let k = tmp.path().join("kubelet");
    let (staging, target) = staged(&d, &k, "v");
    let before = d.publications();
    // Replaced in place: same directory, same (st_dev, st_ino).
    fake.replace_subvolume_in_place(&rec.path);
    assert_eq!(ino(&rec.path), (rec.identity.dev, rec.identity.ino));
    let ctx = BTreeMap::new();
    let e = d
        .node_publish_volume(&publish_req("v", &staging, &target, &ctx))
        .unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
    assert!(e.message().contains("subvolume UUID"), "{e}");
    // Neither a stage retry nor a fresh stage elsewhere accepts it.
    for s in [staging, k.join("v2/globalmount")] {
        std::fs::create_dir_all(&s).unwrap();
        let e = d.node_stage_volume(&stage_req("v", &s, &ctx)).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("subvolume UUID"), "{e}");
    }
    assert_eq!(d.publications(), before);
    assert!(std::fs::symlink_metadata(&target).is_err());
}

/// P1-4: a contradictory persistent fsid (same `(st_dev, st_ino)`) flags
/// the volume abnormal at start-up, and an abnormal volume is never
/// staged or published.
#[test]
fn contradictory_persistent_fsid_blocks_stage_and_publish() {
    let tmp = tempfile::tempdir().unwrap();
    let c = crate::common::portable_config(tmp.path());
    let d = LocalDriver::open(c.clone()).unwrap();
    create(&d, "v", MIB);
    let mut rec = d.volume("v").unwrap();
    if rec.fsid == 0 {
        eprintln!("SKIP: filesystem reports no f_fsid");
        return;
    }
    let k = tmp.path().join("kubelet");
    let (staging, target) = staged(&d, &k, "v");
    drop(d);
    // The record now claims another filesystem / subvolume for the very
    // same (st_dev, st_ino).
    rec.fsid ^= 0x5a5a_5a5a;
    rk_csi_local::state::StateStore::open(&c.storage_root.join("state"))
        .unwrap()
        .put_volume(&rec)
        .unwrap();
    let d = LocalDriver::open(c).unwrap();
    assert!(
        d.recovery_report().abnormal.iter().any(|(id, _)| id == "v"),
        "{:?}",
        d.recovery_report()
    );
    let ctx = BTreeMap::new();
    let e = d
        .node_publish_volume(&publish_req("v", &staging, &target, &ctx))
        .unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
    assert!(e.message().contains("abnormal"), "{e}");
    let fresh = k.join("v2/globalmount");
    std::fs::create_dir_all(&fresh).unwrap();
    let e = d
        .node_stage_volume(&stage_req("v", &fresh, &ctx))
        .unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
    assert!(std::fs::symlink_metadata(&target).is_err());
}

/// A `FakeBtrfs` subvolume `<local-path>/<pv>_ns_data` holding data.
fn local_path_subvolume(
    d: &LocalDriver,
    fake: &rk_csi_local::testing::FakeBtrfs,
    pv: &str,
) -> std::path::PathBuf {
    use rk_csi_local::CommandRunner;
    let root = d.config().local_path_roots[0].canonicalize().unwrap();
    let p = root.join(format!("{pv}_ns_data"));
    let out = fake
        .run(
            "btrfs",
            &[
                "subvolume".into(),
                "create".into(),
                p.to_string_lossy().into_owned(),
            ],
        )
        .unwrap();
    assert_eq!(out.status, 0, "{out:?}");
    std::fs::write(p.join("data"), b"ours").unwrap();
    assert!(fake.is_subvolume(&p));
    p
}

fn reopen(d: LocalDriver, fake: &rk_csi_local::testing::FakeBtrfs) -> LocalDriver {
    let c = d.config().clone();
    drop(d);
    LocalDriver::open_with_runner(c, std::sync::Arc::new(fake.clone())).unwrap()
}

fn persisted(d: &LocalDriver, id: &str) -> rk_csi_local::VolumeRecord {
    rk_csi_local::state::StateStore::open(&d.config().storage_root.join("state"))
        .unwrap()
        .load()
        .unwrap()
        .volumes
        .into_iter()
        .map(|(_, r)| r)
        .find(|r| r.id == id)
        .unwrap()
}

fn put(d: &LocalDriver, rec: &rk_csi_local::VolumeRecord) {
    rk_csi_local::state::StateStore::open(&d.config().storage_root.join("state"))
        .unwrap()
        .put_volume(rec)
        .unwrap();
}

/// A stage at a fresh staging path of `id` fails with `FAILED_PRECONDITION`
/// whose message contains `why`.
fn stage_refused(d: &LocalDriver, k: &Path, id: &str, why: &str) {
    let fresh = k.join(format!("{id}-fresh/globalmount"));
    std::fs::create_dir_all(&fresh).unwrap();
    let e = d
        .node_stage_volume(&stage_req(id, &fresh, &BTreeMap::new()))
        .unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
    assert!(e.message().contains(why), "{e}");
}

/// Astra R4 P1-4 (a): adopting a directory that is a btrfs subvolume
/// root records its subvolume UUID (persisted with the record), and every
/// stage / publish — and every restart — re-verifies it: a replacement
/// subvolume with the same `(st_dev, st_ino)` is refused.
#[test]
fn adopted_btrfs_subvolume_records_and_enforces_its_uuid() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, fake) = crate::common::fake_btrfs(tmp.path());
    let p = local_path_subvolume(&d, &fake, "pv-a");
    let rec = d.adopt_local_path("pv-a", &p, MIB).unwrap();
    d.handoff_adopted_volume("pv-a").unwrap();
    let uuid = rec
        .subvol_uuid
        .clone()
        .expect("adoption records the subvolume UUID");
    assert_eq!(
        persisted(&d, "pv-a").subvol_uuid.as_deref(),
        Some(uuid.as_str())
    );
    let k = tmp.path().join("kubelet");
    let (staging, target) = staged(&d, &k, "pv-a");
    let ctx = BTreeMap::new();
    d.node_publish_volume(&publish_req("pv-a", &staging, &target, &ctx))
        .unwrap();
    // A plain local-path directory records no UUID (and needs none).
    let plain = crate::common::local_path_dir(
        &d.config().local_path_roots[0].canonicalize().unwrap(),
        "pv-plain",
        "ns",
        "data",
    );
    assert!(
        d.adopt_local_path("pv-plain", &plain, 0)
            .unwrap()
            .subvol_uuid
            .is_none()
    );
    d.handoff_adopted_volume("pv-plain").unwrap();
    staged(&d, &k, "pv-plain");
    // Replaced in place: same (st_dev, st_ino), new UUID.
    fake.replace_subvolume_in_place(&p);
    assert_eq!(ino(&p), (rec.identity.dev, rec.identity.ino));
    stage_refused(&d, &k, "pv-a", "subvolume UUID");
    let d = reopen(d, &fake);
    assert!(
        d.recovery_report()
            .abnormal
            .iter()
            .any(|(id, _)| id == "pv-a"),
        "{:?}",
        d.recovery_report()
    );
    stage_refused(&d, &k, "pv-a", "abnormal");
}

fn delete(d: &LocalDriver, id: &str) -> Result<(), rk_csi_node::Status> {
    d.delete_volume(&DeleteVolumeRequest {
        volume_id: id.to_owned(),
        ..DeleteVolumeRequest::default()
    })
    .map(drop)
}

/// Astra R5 P1-1: a legacy record of a btrfs subvolume without a
/// subvolume UUID is **never** upgraded — not even with a matching
/// non-zero persistent fsid, since btrfs can reuse a deleted subvolume's
/// root object id after a remount (a replacement reproduces `f_fsid` and
/// inode 256 exactly) — but flagged abnormal: stage, publish and
/// `DeleteVolume` are all refused and the data is left untouched, whether
/// the subvolume on disk is the original or a replacement.
#[test]
fn legacy_btrfs_record_without_uuid_is_abnormal_never_backfilled_and_refused() {
    for replaced in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let fake = rk_csi_local::testing::FakeBtrfs::new();
        let mut c = crate::common::portable_config(tmp.path());
        c.backend = rk_csi_local::BackendSelection::Btrfs;
        c.adopted_delete_policy = rk_csi_local::AdoptedDeletePolicy::Delete;
        let d = LocalDriver::open_with_runner(c, std::sync::Arc::new(fake.clone())).unwrap();
        let p = local_path_subvolume(&d, &fake, "pv-b");
        let _ = d.adopt_local_path("pv-b", &p, MIB).unwrap();
        let rec = d.handoff_adopted_volume("pv-b").unwrap();
        assert_ne!(rec.fsid, 0, "statvfs f_fsid of the test filesystem");
        // Staged while the record still carried its UUID.
        let k = tmp.path().join("kubelet");
        let (staging, target) = staged(&d, &k, "pv-b");
        let mut legacy = rec.clone();
        legacy.subvol_uuid = None;
        put(&d, &legacy);
        if replaced {
            fake.replace_subvolume_in_place(&p);
            assert_eq!(ino(&p), (rec.identity.dev, rec.identity.ino));
        }
        let d = reopen(d, &fake);
        let r = d.recovery_report();
        let why = &r
            .abnormal
            .iter()
            .find(|(id, _)| id == "pv-b")
            .unwrap_or_else(|| panic!("{r:?}"))
            .1;
        assert!(why.contains("without a subvolume UUID"), "{why}");
        assert!(why.contains("never backfilled"), "{why}");
        // Nothing observed was adopted as the record's identity.
        assert!(d.volume("pv-b").unwrap().subvol_uuid.is_none());
        assert!(persisted(&d, "pv-b").subvol_uuid.is_none());
        stage_refused(&d, &k, "pv-b", "abnormal");
        let e = d
            .node_publish_volume(&publish_req("pv-b", &staging, &target, &BTreeMap::new()))
            .unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("abnormal"), "{e}");
        // Tearing the old stage down is allowed; deleting the data is not.
        d.node_unstage_volume(&NodeUnstageVolumeRequest {
            volume_id: "pv-b".into(),
            staging_target_path: staging.to_string_lossy().into_owned(),
        })
        .unwrap();
        assert!(d.publications().is_empty());
        let e = delete(&d, "pv-b").unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert_eq!(std::fs::read(p.join("data")).unwrap(), b"ours");
        assert!(fake.is_subvolume(&p));
        assert!(d.volume("pv-b").is_some());
    }
}

/// Astra R5 P1-2 (a): `DeleteVolume` never empties or deletes a btrfs
/// subvolume whose UUID — read through the very fd that would be removed
/// — is not the recorded one: a replacement subvolume with the same
/// `(st_dev, st_ino)` and `f_fsid` (mismatch), or a record that carries no
/// UUID at all (missing), even when the volume was not flagged abnormal
/// first.
#[test]
fn delete_volume_refuses_a_subvolume_with_missing_or_mismatched_uuid() {
    for missing in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let (d, fake) = crate::common::fake_btrfs(tmp.path());
        create(&d, "v", MIB);
        let rec = d.volume("v").unwrap();
        assert!(rec.subvolume && rec.subvol_uuid.is_some(), "{rec:?}");
        std::fs::write(rec.path.join("data"), b"keep").unwrap();
        let d = if missing {
            #[allow(clippy::redundant_clone)]
            let mut legacy = rec.clone();
            legacy.subvol_uuid = None;
            put(&d, &legacy);
            reopen(d, &fake)
        } else {
            fake.replace_subvolume_in_place(&rec.path);
            d
        };
        assert_eq!(ino(&rec.path), (rec.identity.dev, rec.identity.ino));
        for _retry in 0..2 {
            let e = delete(&d, "v").unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert_eq!(std::fs::read(rec.path.join("data")).unwrap(), b"keep");
            assert!(fake.is_subvolume(&rec.path));
            assert!(d.volume("v").is_some());
        }
        let left: Vec<_> = std::fs::read_dir(rec.path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, ["v"], "nothing was tombstoned");
    }
}

/// Astra R4 P1-4 (c): a legacy record of a btrfs subvolume without a
/// subvolume UUID whose fsid is zero (nothing persistent to prove the
/// subvolume is the recorded one), or whose UUID cannot be read, is
/// flagged abnormal — never served without UUID verification.
#[test]
fn legacy_btrfs_record_without_provable_identity_is_abnormal_and_refused() {
    for ioctl_fails in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let (d, fake) = crate::common::fake_btrfs(tmp.path());
        let p = local_path_subvolume(&d, &fake, "pv-c");
        let _ = d.adopt_local_path("pv-c", &p, MIB).unwrap();
        let rec = d.handoff_adopted_volume("pv-c").unwrap();
        // Staged while the record still carried its UUID.
        let k = tmp.path().join("kubelet");
        let (staging, target) = staged(&d, &k, "pv-c");
        let mut legacy = rec;
        legacy.subvol_uuid = None;
        if ioctl_fails {
            fake.fail_next_subvol_info(1);
        } else {
            legacy.fsid = 0;
        }
        put(&d, &legacy);
        let d = reopen(d, &fake);
        let r = d.recovery_report();
        let why = &r
            .abnormal
            .iter()
            .find(|(id, _)| id == "pv-c")
            .unwrap_or_else(|| panic!("{r:?}"))
            .1;
        assert!(why.contains("without a subvolume UUID"), "{why}");
        assert!(persisted(&d, "pv-c").subvol_uuid.is_none());
        stage_refused(&d, &k, "pv-c", "abnormal");
        // The surviving stage is no way around it: publish is refused too.
        let before = d.publications();
        assert_eq!(before.len(), 1, "{before:?}");
        let e = d
            .node_publish_volume(&publish_req("pv-c", &staging, &target, &BTreeMap::new()))
            .unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("abnormal"), "{e}");
        assert!(std::fs::symlink_metadata(&target).is_err());
        assert_eq!(d.publications(), before);
    }
}

/// Astra R2 P1-5: Rancher `local-path` adoption always opens the requested
/// directory beneath an allowed root and verifies its canonical path +
/// identity against any existing driver record before staging or publishing.
/// A restored same-name PV pointing to directory B never mounts retained
/// directory A.
#[allow(clippy::too_many_lines)]
#[test]
fn local_path_adoption_verifies_requested_directory_against_existing_record() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    let lp_root = d.config().local_path_roots[0].canonicalize().unwrap();
    let dir_a = lp_root.join("pvc-same-handle_default_claim-a");
    let dir_b = lp_root.join("pvc-same-handle_default_claim-b");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    std::fs::write(dir_a.join("marker.txt"), b"from-directory-A").unwrap();
    std::fs::write(dir_b.join("marker.txt"), b"from-directory-B").unwrap();

    let ctx_for = |p: &Path| {
        BTreeMap::from([
            (
                rk_csi_local::local_path::CTX_ORIGIN.to_owned(),
                "local-path".to_owned(),
            ),
            (
                rk_csi_local::local_path::CTX_PATH.to_owned(),
                p.to_string_lossy().into_owned(),
            ),
            (
                rk_csi_local::local_path::CTX_OWNERSHIP_HANDOFF.to_owned(),
                "true".to_owned(),
            ),
        ])
    };

    let k = tmp.path().join("kubelet");
    let stage_a = k.join("stage-a/globalmount");
    let target_a = k.join("pod-a/mount");
    std::fs::create_dir_all(&stage_a).unwrap();
    std::fs::create_dir_all(target_a.parent().unwrap()).unwrap();

    // First PV with handle "pvc-same-handle" adopts and publishes dir_a.
    let ctx_a = ctx_for(&dir_a);
    d.node_stage_volume(&stage_req("pvc-same-handle", &stage_a, &ctx_a))
        .unwrap();
    d.node_publish_volume(&publish_req("pvc-same-handle", &stage_a, &target_a, &ctx_a))
        .unwrap();
    assert_eq!(ino(&target_a), ino(&dir_a));
    assert_eq!(
        std::fs::read(target_a.join("marker.txt")).unwrap(),
        b"from-directory-A"
    );

    // Tear down pod A (driver keeps the retained record for "pvc-same-handle").
    d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
        volume_id: "pvc-same-handle".to_owned(),
        target_path: target_a.to_string_lossy().into_owned(),
    })
    .unwrap();
    d.node_unstage_volume(&NodeUnstageVolumeRequest {
        volume_id: "pvc-same-handle".to_owned(),
        staging_target_path: stage_a.to_string_lossy().into_owned(),
    })
    .unwrap();

    // Restored same-name PV pointing to dir_b MUST be refused at stage AND
    // publish (never silently mounting dir_a!).
    let stage_b = k.join("stage-b/globalmount");
    let target_b = k.join("pod-b/mount");
    std::fs::create_dir_all(&stage_b).unwrap();
    std::fs::create_dir_all(target_b.parent().unwrap()).unwrap();
    let ctx_b = ctx_for(&dir_b);
    let stage_err = d
        .node_stage_volume(&stage_req("pvc-same-handle", &stage_b, &ctx_b))
        .unwrap_err();
    assert_eq!(stage_err.code(), Code::FailedPrecondition, "{stage_err}");
    assert!(d.publications().is_empty());

    // Even if dir_a is staged, publishing with ctx_b MUST still be refused.
    d.node_stage_volume(&stage_req("pvc-same-handle", &stage_a, &ctx_a))
        .unwrap();
    let pub_err = d
        .node_publish_volume(&publish_req("pvc-same-handle", &stage_a, &target_b, &ctx_b))
        .unwrap_err();
    assert_eq!(pub_err.code(), Code::FailedPrecondition, "{pub_err}");
    assert!(std::fs::symlink_metadata(&target_b).is_err());

    // A requested path outside allowed local-path roots is also refused even
    // though "pvc-same-handle" already has a Ready record.
    let outside = tmp.path().join("outside-dir");
    std::fs::create_dir_all(&outside).unwrap();
    let ctx_out = ctx_for(&outside);
    let out_err = d
        .node_publish_volume(&publish_req(
            "pvc-same-handle",
            &stage_a,
            &target_b,
            &ctx_out,
        ))
        .unwrap_err();
    assert_eq!(out_err.code(), Code::PermissionDenied, "{out_err}");

    // Matching ctx_a still succeeds and mounts dir_a.
    d.node_publish_volume(&publish_req("pvc-same-handle", &stage_a, &target_a, &ctx_a))
        .unwrap();
    assert_eq!(
        std::fs::read(target_a.join("marker.txt")).unwrap(),
        b"from-directory-A"
    );
}

/// F-077: a re-imported exported PV is verified HERE, on the node its
/// marker named: the node serves a `provisioned` volume context only when
/// its own Ready record for the id is the same directory, and an id it has
/// no record of stays `NOT_FOUND` (the import never vouches for another
/// node's disk).
#[test]
fn f077_provisioned_context_must_name_the_recorded_directory() {
    use rk_csi_local::local_path::{CTX_ORIGIN, CTX_PATH};
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    let ctx_of = |path: &str| {
        BTreeMap::from([
            (CTX_PATH.to_owned(), path.to_owned()),
            (CTX_ORIGIN.to_owned(), "provisioned".to_owned()),
        ])
    };
    let good = create(&d, "pvc-exp", MIB).volume.unwrap().volume_context;
    let vol = d.volume("pvc-exp").unwrap().path;
    assert_eq!(good.get(CTX_PATH).map(String::as_str), vol.to_str());
    assert_eq!(
        good.get(CTX_ORIGIN).map(String::as_str),
        Some("provisioned")
    );
    let k = tmp.path().join("kubelet");
    let staging = k.join("pvc-exp/globalmount");
    std::fs::create_dir_all(&staging).unwrap();

    // Same id, another directory (e.g. a marker whose path was rewritten,
    // or an unrelated volume of the same name): refused, nothing staged.
    let elsewhere = tmp.path().join("local-path/pvc-exp");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let e = d
        .node_stage_volume(&stage_req(
            "pvc-exp",
            &staging,
            &ctx_of(elsewhere.to_str().unwrap()),
        ))
        .unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
    assert!(e.message().contains("volume context names"), "{e}");
    assert!(!d.publications().contains(&staging));
    let target = k.join("pod/pvc-exp/mount");
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    let e = d
        .node_publish_volume(&publish_req(
            "pvc-exp",
            &staging,
            &target,
            &ctx_of(elsewhere.to_str().unwrap()),
        ))
        .unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");

    // No record on this node (the PV's data lives on another node, or was
    // never here): NOT_FOUND even though the directory exists locally.
    let e = d
        .node_stage_volume(&stage_req(
            "pvc-other",
            &staging,
            &ctx_of(elsewhere.to_str().unwrap()),
        ))
        .unwrap_err();
    assert_eq!(e.code(), Code::NotFound, "{e}");

    // The recorded directory (also with a trailing slash) is served.
    d.node_stage_volume(&stage_req("pvc-exp", &staging, &good))
        .unwrap();
    let slash = ctx_of(&format!("{}/", vol.display()));
    d.node_stage_volume(&stage_req("pvc-exp", &staging, &slash))
        .unwrap();
}

/// F-084/F-103: a PV `migrate import-snapshot` restored from an
/// `exported-local-pv` marker is mountable again on its own node after a
/// re-cutover that wiped the driver's state (same data dir): the driver
/// re-verifies the directory there, including BOTH stamps, and re-seeds the
/// record. Every other case (unstamped or half-stamped included) stays
/// pending (`FAILED_PRECONDITION`) and writes nothing; an operator who has
/// verified an unstamped directory stamps it, and a later inode swap is
/// refused.
#[test]
fn f084_restored_volume_is_reseeded_only_after_verification_on_its_node() {
    use rk_csi_local::Origin;
    // On the target dir's filesystem (user xattrs), not a possibly old tmpfs.
    let tmp_root = env!("CARGO_TARGET_TMPDIR");
    std::fs::create_dir_all(tmp_root).unwrap();
    let tmp = tempfile::tempdir_in(tmp_root).unwrap();
    let (d, [vol, old, link, other, outside, half]) = f084_volumes(tmp.path());
    drop(d);
    // Re-cutover on the same data dir: fresh driver state.
    std::fs::remove_dir_all(tmp.path().join("storage/state")).unwrap();
    let d = portable(tmp.path());
    assert!(d.volume("pvc-rs").is_none());

    let k = tmp.path().join("kubelet");
    let staging = k.join("globalmount");
    std::fs::create_dir_all(&staging).unwrap();
    for (what, id, ctx, needle) in [
        (
            "marker names another node",
            "pvc-rs",
            f084_ctx(&vol, "node-b", "uid-pv"),
            "names node",
        ),
        (
            "PV uid differs from the stamp",
            "pvc-rs",
            f084_ctx(&vol, "node-a", "uid-other"),
            "pv-uid stamp",
        ),
        (
            "directory outside the storage root",
            "pvc-rs",
            f084_ctx(&outside, "node-a", "uid-pv"),
            "is not this node's",
        ),
        (
            "symlinked directory",
            "pvc-ln",
            f084_ctx(&link, "node-a", "uid-pv"),
            "pending node verification",
        ),
        (
            "stamped for another volume id",
            "pvc-x",
            f084_ctx(&other, "node-a", "uid-pv"),
            "csi-volume stamp",
        ),
        (
            "unstamped (pre-F-084 or xattrs lost)",
            "pvc-old",
            f084_ctx(&old, "node-a", "uid-old"),
            "has no user.rustkube.csi-volume stamp",
        ),
        (
            "volume stamp only, no PV uid stamp",
            "pvc-half",
            f084_ctx(&half, "node-a", "uid-half"),
            "has no user.rustkube.csi.pv-uid stamp",
        ),
    ] {
        let e = d
            .node_stage_volume(&stage_req(id, &staging, &ctx))
            .unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{what}: {e}");
        assert!(e.message().contains(needle), "{what}: {e}");
        assert!(d.volume(id).is_none(), "{what}: a record was written");
    }
    assert!(!d.publications().contains(&staging));

    // Verified on its own node: re-seeded, then staged as usual.
    d.node_stage_volume(&stage_req(
        "pvc-rs",
        &staging,
        &f084_ctx(&vol, "node-a", "uid-pv"),
    ))
    .unwrap();
    let rec = d.volume("pvc-rs").unwrap();
    assert_eq!(rec.path, vol);
    assert_eq!(rec.origin, Origin::Provisioned);
    assert_eq!(rec.pv_uid.as_deref(), Some("uid-pv"));
    assert_eq!(rec.claim_uid.as_deref(), Some("uid-claim"));
    assert_eq!(ino(&rec.path), ino(&vol));
    assert_eq!(
        std::fs::read(staging.join("payload")).unwrap(),
        b"f084-data"
    );

    // The operator verified the unstamped volume and stamped it (the
    // volume id under the rc2 name, still read).
    f103_stamp(
        &old,
        &[
            (rk_csi_local::stamp::XATTR_VOLUME_LEGACY, "pvc-old"),
            (rk_csi_local::stamp::XATTR_PV_UID, "uid-old"),
        ],
    );
    let staging_old = k.join("globalmount-old");
    std::fs::create_dir_all(&staging_old).unwrap();
    d.node_stage_volume(&stage_req(
        "pvc-old",
        &staging_old,
        &f084_ctx(&old, "node-a", "uid-old"),
    ))
    .unwrap();
    assert_eq!(
        d.volume("pvc-old").unwrap().pv_uid.as_deref(),
        Some("uid-old")
    );

    // Durable: a restart recovers both records; nothing re-seeds.
    drop(d);
    let d = portable(tmp.path());
    assert_eq!(d.volume("pvc-rs").unwrap().identity, rec.identity);
    assert!(d.volume("pvc-old").is_some());
    assert!(d.volume("pvc-ln").is_none());

    f103_swapped_inode_is_refused(&d, tmp.path(), &vol, &staging);
    assert_eq!(d.volume("pvc-rs").unwrap().identity, rec.identity);
}

/// Sets each `(xattr, value)` stamp on `dir`.
fn f103_stamp(dir: &Path, stamps: &[(&str, &str)]) {
    let fd = std::fs::File::open(dir).unwrap();
    for (name, value) in stamps {
        assert!(rk_csi_local::stamp::write(
            std::os::fd::AsFd::as_fd(&fd),
            name,
            value
        ));
    }
}

/// F-103: a same-name directory swapped in after the re-seed (stamps copied)
/// is not the recorded inode: staging it is refused.
fn f103_swapped_inode_is_refused(d: &LocalDriver, tmp: &Path, vol: &Path, staging: &Path) {
    use rk_csi_local::stamp::{XATTR_PV_UID, XATTR_VOLUME};
    d.node_unstage_volume(&NodeUnstageVolumeRequest {
        volume_id: "pvc-rs".into(),
        staging_target_path: staging.to_string_lossy().into_owned(),
    })
    .unwrap();
    std::fs::rename(vol, tmp.join("pvc-rs.moved")).unwrap();
    std::fs::create_dir(vol).unwrap();
    f103_stamp(vol, &[(XATTR_VOLUME, "pvc-rs"), (XATTR_PV_UID, "uid-pv")]);
    let e = d
        .node_stage_volume(&stage_req(
            "pvc-rs",
            staging,
            &f084_ctx(vol, "node-a", "uid-pv"),
        ))
        .unwrap_err();
    assert!(
        !d.publications().contains(staging),
        "swapped inode staged: {e}"
    );
}

/// F-084 fixture: a stamped volume `pvc-rs` (bound to PV `uid-pv`), an
/// unstamped pre-F-084 `pvc-old`, a symlink `pvc-ln` to `pvc-rs`, a `pvc-x`
/// stamped for `pvc-rs`, a copy outside the storage root, and `pvc-half`
/// with only its volume stamp. Returns the still-open driver and those paths.
fn f084_volumes(tmp: &Path) -> (LocalDriver, [std::path::PathBuf; 6]) {
    use rk_csi_local::local_path::PARAM_CLAIM_UID;
    use rk_csi_local::stamp::{XATTR_PV_UID, XATTR_VOLUME};
    let d = portable(tmp);
    let mut req = crate::common::create_req("pvc-rs", MIB);
    req.parameters
        .insert(PARAM_CLAIM_UID.to_owned(), "uid-claim".to_owned());
    d.create_volume(&req).unwrap();
    d.commit_volume_owner("pvc-rs", "uid-pv", "uid-claim")
        .unwrap();
    let vol = d.volume("pvc-rs").unwrap().path;
    std::fs::write(vol.join("payload"), b"f084-data").unwrap();
    let dirfd = std::fs::File::open(&vol).unwrap();
    for (name, want) in [(XATTR_VOLUME, "pvc-rs"), (XATTR_PV_UID, "uid-pv")] {
        assert_eq!(
            rk_csi_local::stamp::read(std::os::fd::AsFd::as_fd(&dirfd), name).unwrap(),
            Some(want.to_owned()),
            "{name}: the target dir's filesystem must support user xattrs"
        );
    }
    // A pre-F-084 volume: the driver's own name, no stamp.
    let old = vol.with_file_name("pvc-old");
    std::fs::create_dir(&old).unwrap();
    std::fs::write(old.join("payload"), b"old-data").unwrap();
    // A symlink beneath the root to the real volume.
    let link = vol.with_file_name("pvc-ln");
    std::os::unix::fs::symlink(&vol, &link).unwrap();
    // A directory under its own name stamped for another volume.
    let other = vol.with_file_name("pvc-x");
    std::fs::create_dir(&other).unwrap();
    let other_fd = std::fs::File::open(&other).unwrap();
    assert!(rk_csi_local::stamp::write(
        std::os::fd::AsFd::as_fd(&other_fd),
        XATTR_VOLUME,
        "pvc-rs"
    ));
    // A copy outside the storage root.
    let outside = tmp.join("elsewhere/pvc-rs");
    std::fs::create_dir_all(&outside).unwrap();
    // Its volume stamp only (e.g. never bound before the export).
    let half = vol.with_file_name("pvc-half");
    std::fs::create_dir(&half).unwrap();
    f103_stamp(&half, &[(XATTR_VOLUME, "pvc-half")]);
    (d, [vol, old, link, other, outside, half])
}

/// F-084: the volume context of a PV restored from an export marker.
fn f084_ctx(path: &Path, node: &str, pv_uid: &str) -> BTreeMap<String, String> {
    use rk_csi_local::local_path::{
        CTX_CLAIM_UID, CTX_ORIGIN, CTX_PATH, CTX_RESTORED_NODE, CTX_RESTORED_PV_UID,
    };
    BTreeMap::from([
        (CTX_PATH.to_owned(), path.to_str().unwrap().to_owned()),
        (CTX_ORIGIN.to_owned(), "provisioned".to_owned()),
        (CTX_RESTORED_NODE.to_owned(), node.to_owned()),
        (CTX_RESTORED_PV_UID.to_owned(), pv_uid.to_owned()),
        (CTX_CLAIM_UID.to_owned(), "uid-claim".to_owned()),
    ])
}
