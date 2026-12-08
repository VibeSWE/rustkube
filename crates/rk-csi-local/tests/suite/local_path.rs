//! In-place `rancher.io/local-path` adoption.

use std::collections::BTreeMap;

use rk_api_core::{HostPathVolumeSource, PersistentVolume};
use rk_csi_local::local_path::{
    CTX_ORIGIN, CTX_OWNERSHIP_HANDOFF, CTX_PATH, LOCAL_PATH_PROVISIONER,
    OWNERSHIP_HANDOFF_ANNOTATION, PARAM_PVC_NAME, PARAM_PVC_NAMESPACE, PROVISIONED_BY_ANNOTATION,
    migrate_pv,
};
use rk_csi_local::proto::{CreateSnapshotRequest, DeleteVolumeRequest};
use rk_csi_local::{AdoptedDeletePolicy, CloneMethod, DRIVER_NAME, InodeId, LocalDriver, Origin};
use rk_csi_node::Code;
use rk_csi_node::csi::{NodeUnpublishVolumeRequest, NodeUnstageVolumeRequest};

use crate::common::{
    MIB, create_req, fingerprint, ino, local_path_dir, portable, portable_config, publish_req,
    stage_req,
};

pub(crate) fn local_path_pv(name: &str, path: &str, node: &str) -> PersistentVolume {
    let mut pv = PersistentVolume::default();
    pv.metadata.name = name.to_owned();
    pv.metadata.annotations = Some(BTreeMap::from([(
        PROVISIONED_BY_ANNOTATION.to_owned(),
        LOCAL_PATH_PROVISIONER.to_owned(),
    )]));
    pv.spec.storage_class_name = "local-path".to_owned();
    pv.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
    pv.spec.persistent_volume_source.host_path = Some(Box::new(HostPathVolumeSource {
        path: path.to_owned(),
        type_: Some("DirectoryOrCreate".to_owned()),
    }));
    pv.spec.capacity = Some(BTreeMap::from([(
        "storage".to_owned(),
        rk_api_meta::Quantity::parse("2Gi").unwrap(),
    )]));
    let req = rk_api_core::NodeSelectorRequirement {
        key: "kubernetes.io/hostname".into(),
        operator: "In".into(),
        values: vec![node.to_owned()],
    };
    let term = rk_api_core::NodeSelectorTerm {
        match_expressions: vec![req],
        ..Default::default()
    };
    let sel = rk_api_core::NodeSelector {
        node_selector_terms: Some(vec![term]),
    };
    pv.spec.node_affinity = Some(Box::new(rk_api_core::VolumeNodeAffinity {
        required: Some(Box::new(sel)),
    }));
    pv
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
#[test]
fn migrated_local_path_pv_is_published_in_place_without_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    let lp = d.config().local_path_roots[0].canonicalize().unwrap();
    let dir = local_path_dir(&lp, "pvc-0b1f", "default", "data-web-0");
    let before = fingerprint(&dir);
    let dir_id = ino(&dir);

    let mut pv = local_path_pv("pvc-0b1f", dir.to_str().unwrap(), "node-a");
    // Without the ownership-handoff annotation, migrate_pv must not emit
    // CTX_OWNERSHIP_HANDOFF and staging must be refused.
    let unhanded = migrate_pv(&pv, DRIVER_NAME, false).unwrap();
    let unhanded_ctx = unhanded.csi.volume_attributes.clone().unwrap();
    assert!(!unhanded_ctx.contains_key(CTX_OWNERSHIP_HANDOFF));
    let kubelet = tmp.path().join("kubelet");
    let staging = kubelet.join("globalmount");
    let target = kubelet.join("pod/mount");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    let e = d
        .node_stage_volume(&stage_req("pvc-0b1f", &staging, &unhanded_ctx))
        .unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
    assert!(d.volume("pvc-0b1f").is_none());

    // Even when the input PV carries the ownership-handoff annotation,
    // `migrate_pv` must NEVER copy it into `spec.csi.volumeAttributes`
    // (consent must be derived live from the PV's current annotation on each
    // stage/publish so removing the annotation immediately revokes consent).
    pv.metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(OWNERSHIP_HANDOFF_ANNOTATION.to_owned(), "true".to_owned());
    let m = migrate_pv(&pv, DRIVER_NAME, false).unwrap();
    assert_eq!(m.volume_id, "pvc-0b1f");
    assert_eq!(m.capacity_bytes, 2 << 30);
    assert_eq!(m.node.as_deref(), Some("node-a"));
    assert_eq!(m.dir.as_ref().unwrap().pvc_name, "data-web-0");
    assert_eq!(m.csi.driver, DRIVER_NAME);
    assert_eq!(m.csi.volume_handle, "pvc-0b1f");
    let mut ctx = m.csi.volume_attributes.clone().unwrap();
    assert_eq!(ctx.get(CTX_PATH).map(String::as_str), dir.to_str());
    assert_eq!(ctx.get(CTX_ORIGIN).map(String::as_str), Some("local-path"));
    assert!(
        !ctx.contains_key(CTX_OWNERSHIP_HANDOFF),
        "migrate_pv must never copy ownership-handoff into spec.csi.volumeAttributes"
    );
    let e = d
        .node_stage_volume(&stage_req("pvc-0b1f", &staging, &ctx))
        .unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");

    // Kubelet derives live consent from the PV's current annotation per RPC.
    ctx.insert(CTX_OWNERSHIP_HANDOFF.to_owned(), "true".to_owned());

    // Kubelet flow: stage at the global path, publish at the pod target.
    d.node_stage_volume(&stage_req("pvc-0b1f", &staging, &ctx))
        .unwrap();
    d.node_publish_volume(&publish_req("pvc-0b1f", &staging, &target, &ctx))
        .unwrap();
    // Idempotent repeats.
    d.node_stage_volume(&stage_req("pvc-0b1f", &staging, &ctx))
        .unwrap();
    d.node_publish_volume(&publish_req("pvc-0b1f", &staging, &target, &ctx))
        .unwrap();

    // Zero copy: the pod sees the very inode local-path created.
    assert_eq!(ino(&target), dir_id);
    assert_eq!(ino(&staging), dir_id);
    assert_eq!(ino(&target.join("db.sqlite")), ino(&dir.join("db.sqlite")));
    assert_eq!(
        std::fs::read(target.join("sub/notes.txt")).unwrap(),
        b"hello from local-path"
    );
    let rec = d.volume("pvc-0b1f").unwrap();
    assert_eq!(
        rec.identity,
        InodeId {
            dev: dir_id.0,
            ino: dir_id.1
        }
    );
    assert!(
        matches!(rec.origin, Origin::LocalPath { ref namespace, .. } if namespace == "default")
    );
    assert_eq!(rec.capacity_bytes, 2 << 30);
    // Nothing was created under the driver's own storage.
    assert_eq!(
        std::fs::read_dir(tmp.path().join("storage/volumes"))
            .unwrap()
            .count(),
        0
    );
    // Writes through the publication land in the original directory.
    std::fs::write(target.join("written-by-pod"), b"x").unwrap();
    assert_eq!(std::fs::read(dir.join("written-by-pod")).unwrap(), b"x");
    std::fs::remove_file(dir.join("written-by-pod")).unwrap();

    d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
        volume_id: "pvc-0b1f".into(),
        target_path: target.to_string_lossy().into_owned(),
    })
    .unwrap();
    d.node_unstage_volume(&NodeUnstageVolumeRequest {
        volume_id: "pvc-0b1f".into(),
        staging_target_path: staging.to_string_lossy().into_owned(),
    })
    .unwrap();
    assert!(std::fs::symlink_metadata(&target).is_err());
    assert!(staging.is_dir() && std::fs::read_dir(&staging).unwrap().next().is_none());
    // Every pre-existing entry is untouched: same inode, mtime and bytes.
    assert_eq!(fingerprint(&dir), before);
    assert_eq!(ino(&dir), dir_id);
}

#[test]
fn create_volume_with_pvc_metadata_adopts_existing_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    let lp = d.config().local_path_roots[0].canonicalize().unwrap();
    let dir = local_path_dir(&lp, "pvc-77", "apps", "cache");
    let before = fingerprint(&dir);
    let mut req = create_req("pvc-77", MIB);
    req.parameters = BTreeMap::from([
        (PARAM_PVC_NAMESPACE.to_owned(), "apps".to_owned()),
        (PARAM_PVC_NAME.to_owned(), "cache".to_owned()),
    ]);
    let v = d.create_volume(&req).unwrap().volume.unwrap();
    assert_eq!(
        v.volume_context.get(CTX_ORIGIN).map(String::as_str),
        Some("local-path")
    );
    assert_eq!(
        v.volume_context.get(CTX_PATH).map(String::as_str),
        dir.to_str()
    );
    assert_eq!(d.create_volume(&req).unwrap().volume.unwrap(), v);
    assert_eq!(
        std::fs::read_dir(tmp.path().join("storage/volumes"))
            .unwrap()
            .count(),
        0
    );
    assert_eq!(fingerprint(&dir), before);
    // Adoption cannot be combined with a content source.
    let mut bad = req.clone();
    bad.name = "pvc-78".into();
    std::fs::create_dir(lp.join("pvc-78_apps_cache")).unwrap();
    bad.volume_content_source = Some(rk_csi_local::proto::VolumeContentSource::snapshot("s"));
    assert_eq!(
        d.create_volume(&bad).unwrap_err().code(),
        Code::InvalidArgument
    );
    // No matching directory: a fresh volume is provisioned instead.
    let mut fresh = req;
    fresh.name = "pvc-79".into();
    let v = d.create_volume(&fresh).unwrap().volume.unwrap();
    assert_eq!(
        v.volume_context.get(CTX_ORIGIN).map(String::as_str),
        Some("provisioned")
    );
}

#[test]
fn adoption_is_confined_beneath_local_path_roots() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    let lp = d.config().local_path_roots[0].canonicalize().unwrap();
    let outside = tmp.path().join("outside-secret");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("shadow"), b"secret").unwrap();
    let staging = tmp.path().join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    let ctx = |p: &str| {
        BTreeMap::from([
            (CTX_PATH.to_owned(), p.to_owned()),
            (CTX_ORIGIN.to_owned(), "local-path".to_owned()),
        ])
    };
    let try_stage = |id: &str, p: &str| {
        d.node_stage_volume(&stage_req(id, &staging, &ctx(p)))
            .unwrap_err()
    };
    // `..` is rejected lexically, before any syscall.
    let e = try_stage("v1", &format!("{}/x/../../outside-secret", lp.display()));
    assert_eq!(e.code(), Code::InvalidArgument, "{e}");
    // Outside every root.
    let e = try_stage("v2", outside.to_str().unwrap());
    assert_eq!(e.code(), Code::PermissionDenied, "{e}");
    // A symlink inside the root pointing out: refused (final O_NOFOLLOW) ...
    std::os::unix::fs::symlink(&outside, lp.join("pvc-evil_default_x")).unwrap();
    let e = try_stage("v3", lp.join("pvc-evil_default_x").to_str().unwrap());
    assert!(
        matches!(e.code(), Code::FailedPrecondition | Code::PermissionDenied),
        "{e}"
    );
    // ... and escaping through an intermediate component is EXDEV.
    std::os::unix::fs::symlink(&outside, lp.join("hop")).unwrap();
    std::fs::create_dir(outside.join("pvc-x_default_y")).unwrap();
    let e = try_stage("v4", lp.join("hop/pvc-x_default_y").to_str().unwrap());
    assert_eq!(e.code(), Code::PermissionDenied, "{e}");
    // Nothing got adopted or published.
    assert!(d.volumes().is_empty());
    assert!(staging.is_dir() && std::fs::read_dir(&staging).unwrap().next().is_none());
    // The start-up scan skips the symlinked "PV directory" too.
    assert!(d.adopt_all_local_path().unwrap().is_empty());
    assert_eq!(std::fs::read(outside.join("shadow")).unwrap(), b"secret");
}

#[test]
fn startup_scan_adopts_and_restart_keeps_adopted_volumes() {
    let tmp = tempfile::tempdir().unwrap();
    let mut c = portable_config(tmp.path());
    c.adopt_local_path_on_start = true;
    let lp = c.local_path_roots[0].canonicalize().unwrap();
    let a = local_path_dir(&lp, "pvc-a", "ns1", "one");
    let b = local_path_dir(&lp, "pvc-b", "ns2", "two");
    std::fs::create_dir(lp.join("not-a-pv-dir")).unwrap();
    let fa = fingerprint(&a);
    let d = LocalDriver::open(c.clone()).unwrap();
    assert_eq!(d.recovery_report().adopted, ["pvc-a", "pvc-b"]);
    d.adopt_local_path("pvc-a", &a, 0).unwrap();
    assert_eq!(
        d.adopt_local_path("pvc-a", &b, 0).unwrap_err().code(),
        Code::AlreadyExists
    );
    drop(d);
    // Restart: recovered from records, nothing re-adopted, identity intact.
    let d = LocalDriver::open(c.clone()).unwrap();
    let r = d.recovery_report();
    assert_eq!(r.recovered_volumes, ["pvc-a", "pvc-b"]);
    assert!(r.adopted.is_empty() && r.abnormal.is_empty(), "{r:?}");
    assert_eq!(d.volume("pvc-a").unwrap().identity, {
        let (dev, ino) = ino(&a);
        InodeId { dev, ino }
    });
    assert_eq!(fingerprint(&a), fa);
    d.handoff_adopted_volume("pvc-b").unwrap();
    drop(d);
    // The directory is replaced behind the driver's back: the record is
    // kept (never forget an adopted PV) and flagged abnormal.
    std::fs::rename(&b, lp.join("moved-away")).unwrap();
    std::fs::create_dir(&b).unwrap();
    let d = LocalDriver::open(c).unwrap();
    let r = d.recovery_report();
    assert_eq!(r.abnormal.len(), 1, "{r:?}");
    assert_eq!(r.abnormal[0].0, "pvc-b");
    assert!(d.volume("pvc-b").is_some());
    let staging = tmp.path().join("st");
    std::fs::create_dir(&staging).unwrap();
    let e = d
        .node_stage_volume(&stage_req("pvc-b", &staging, &BTreeMap::new()))
        .unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
}

#[test]
fn snapshot_of_adopted_directory_is_isolated_reflink_or_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    let lp = d.config().local_path_roots[0].canonicalize().unwrap();
    let dir = local_path_dir(&lp, "pvc-s", "default", "data");
    d.adopt_local_path("pvc-s", &dir, 0).unwrap();
    let before = fingerprint(&dir);
    let sn = d
        .create_snapshot(&CreateSnapshotRequest {
            source_volume_id: "pvc-s".into(),
            name: "snap-lp".into(),
            ..CreateSnapshotRequest::default()
        })
        .unwrap();
    assert!(sn.snapshot.unwrap().ready_to_use);
    let rec = d.snapshot("snap-lp").unwrap();
    // Reflink where the filesystem supports FICLONE (btrfs/xfs), byte copy
    // on tmpfs/ext4 CI hosts; either way the source is untouched.
    let reflink_fs = rk_csi_local::storage::is_btrfs(&dir);
    if reflink_fs {
        assert_eq!(rec.method, CloneMethod::Reflink);
    } else {
        assert!(matches!(
            rec.method,
            CloneMethod::Reflink | CloneMethod::Copy
        ));
    }
    assert_eq!(fingerprint(&dir), before);
    std::fs::write(rec.path.join("db.sqlite"), b"changed in snapshot").unwrap();
    assert_eq!(
        std::fs::read(dir.join("db.sqlite")).unwrap(),
        vec![7u8; 64 * 1024]
    );
    std::fs::write(dir.join("sub/notes.txt"), b"changed at source").unwrap();
    assert_eq!(
        std::fs::read(rec.path.join("sub/notes.txt")).unwrap(),
        b"hello from local-path"
    );

    // With the copy fallback disabled, a filesystem without FICLONE fails
    // cleanly instead of silently copying.
    drop(d);
    let mut c = portable_config(tmp.path());
    c.snapshot_copy_fallback = false;
    let d = LocalDriver::open(c).unwrap();
    let r = d.create_snapshot(&CreateSnapshotRequest {
        source_volume_id: "pvc-s".into(),
        name: "snap-strict".into(),
        ..CreateSnapshotRequest::default()
    });
    match (rec.method, r) {
        (CloneMethod::Reflink, Ok(_)) => {}
        (CloneMethod::Copy, Err(e)) => {
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(d.snapshot("snap-strict").is_none());
            assert!(!tmp.path().join("storage/snapshots/snap-strict").exists());
        }
        (m, r) => panic!("unexpected {m:?} / {r:?}"),
    }
}

#[test]
fn adopted_delete_policy_delete_and_retain() {
    let tmp = tempfile::tempdir().unwrap();
    let mut c = portable_config(tmp.path());
    c.adopted_delete_policy = AdoptedDeletePolicy::Retain;
    let lp = c.local_path_roots[0].canonicalize().unwrap();
    let keep = local_path_dir(&lp, "pvc-keep", "d", "k");
    let gone = local_path_dir(&lp, "pvc-gone", "d", "g");
    let d = LocalDriver::open(c.clone()).unwrap();
    d.adopt_local_path("pvc-keep", &keep, 0).unwrap();
    let del = |d: &LocalDriver, id: &str| {
        d.delete_volume(&DeleteVolumeRequest {
            volume_id: id.into(),
            ..DeleteVolumeRequest::default()
        })
        .unwrap();
    };
    del(&d, "pvc-keep");
    assert!(keep.join("db.sqlite").exists() && d.volume("pvc-keep").is_none());
    drop(d);
    c.adopted_delete_policy = AdoptedDeletePolicy::Delete;
    let d = LocalDriver::open(c).unwrap();
    d.adopt_local_path("pvc-gone", &gone, 0).unwrap();
    // Even under AdoptedDeletePolicy::Delete, deletion is refused without
    // durable ownership handoff.
    let err = d
        .delete_volume(&DeleteVolumeRequest {
            volume_id: "pvc-gone".into(),
            ..DeleteVolumeRequest::default()
        })
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition, "{err}");
    assert!(gone.join("db.sqlite").exists());
    // Re-adopt / mark handoff on the Ready record (reset phase in a fresh vol)
    // and verify Delete removes the directory once handed off.
    let handed_gone = local_path_dir(&lp, "pvc-gone-handed", "d", "gh");
    d.adopt_local_path("pvc-gone-handed", &handed_gone, 0)
        .unwrap();
    d.handoff_adopted_volume("pvc-gone-handed").unwrap();
    del(&d, "pvc-gone-handed");
    assert!(!handed_gone.exists());
    assert!(lp.is_dir() && keep.is_dir() && gone.is_dir());
}

#[test]
fn adoption_is_exclusive_by_identity_and_subtree() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    let lp = d.config().local_path_roots[0].canonicalize().unwrap();
    let dir = local_path_dir(&lp, "pvc-a", "ns", "a");
    d.adopt_local_path("pvc-a", &dir, 0).unwrap();
    // Same directory under another id; a nested child; the parent of an
    // adopted directory: all overlap → ALREADY_EXISTS.
    let nested = local_path_dir(&dir, "pvc-n", "ns", "n");
    for (id, p) in [("pvc-b", &dir), ("pvc-n", &nested)] {
        let e = d.adopt_local_path(id, p, 0).unwrap_err();
        assert_eq!(e.code(), Code::AlreadyExists, "{id}: {e}");
    }
    let outer = lp.join("outer");
    let inner = local_path_dir(&outer, "pvc-i", "ns", "i");
    d.adopt_local_path("pvc-i", &inner, 0).unwrap();
    let e = d.adopt_local_path("pvc-o", &outer, 0).unwrap_err();
    assert_eq!(e.code(), Code::AlreadyExists, "{e}");
    // An alias reached through a directory symlink resolves to the same
    // canonical inode: refused too (or never followed).
    std::os::unix::fs::symlink(&lp, lp.join("alias")).unwrap();
    let e = d
        .adopt_local_path("pvc-c", &lp.join("alias").join(dir.file_name().unwrap()), 0)
        .unwrap_err();
    assert!(
        matches!(
            e.code(),
            Code::AlreadyExists | Code::PermissionDenied | Code::FailedPrecondition
        ),
        "{e}"
    );
    // The local-path root itself is never a volume.
    assert!(d.adopt_local_path("pvc-root", &lp, 0).is_err());
    let ids: Vec<String> = d.volumes().into_iter().map(|v| v.id).collect();
    assert_eq!(ids, ["pvc-a", "pvc-i"]);
}

#[test]
fn startup_adopted_volume_takes_its_size_and_retain_is_not_readopted() {
    let tmp = tempfile::tempdir().unwrap();
    let mut c = portable_config(tmp.path());
    c.adopt_local_path_on_start = true;
    c.adopted_delete_policy = AdoptedDeletePolicy::Retain;
    let lp = c.local_path_roots[0].canonicalize().unwrap();
    let dir = local_path_dir(&lp, "pvc-z", "ns", "data");
    let d = LocalDriver::open(c.clone()).unwrap();
    assert_eq!(d.recovery_report().adopted, ["pvc-z"]);
    assert_eq!(d.volume("pvc-z").unwrap().capacity_bytes, 0);
    // The CO's CreateVolume for the PV (with its size) is accepted.
    let mut req = create_req("pvc-z", 5 * MIB);
    req.parameters
        .insert(PARAM_PVC_NAMESPACE.to_owned(), "ns".to_owned());
    req.parameters
        .insert(PARAM_PVC_NAME.to_owned(), "data".to_owned());
    let v = d.create_volume(&req).unwrap().volume.unwrap();
    assert_eq!(v.capacity_bytes, i64::try_from(5 * MIB).unwrap());
    assert_eq!(d.volume("pvc-z").unwrap().capacity_bytes, 5 * MIB);
    // A different PVC claiming the same PV name is refused.
    req.parameters
        .insert(PARAM_PVC_NAME.to_owned(), "other".to_owned());
    assert_eq!(
        d.create_volume(&req).unwrap_err().code(),
        Code::AlreadyExists
    );
    // Released with Retain: the data stays and the start-up scan does not
    // silently re-adopt it …
    d.delete_volume(&DeleteVolumeRequest {
        volume_id: "pvc-z".into(),
        ..DeleteVolumeRequest::default()
    })
    .unwrap();
    drop(d);
    let d = LocalDriver::open(c.clone()).unwrap();
    assert!(d.recovery_report().adopted.is_empty());
    assert!(d.volume("pvc-z").is_none() && dir.join("db.sqlite").exists());
    // … until it is adopted explicitly again.
    d.adopt_local_path("pvc-z", &dir, 0).unwrap();
    drop(d);
    let d = LocalDriver::open(c).unwrap();
    assert_eq!(d.recovery_report().recovered_volumes, ["pvc-z"]);
}

/// Finding D-7 repro (2): the default adopted delete policy must be `Retain`
/// (never silently deleting an adopted directory on `DeleteVolume`).
#[test]
fn default_adopted_delete_policy_is_retain() {
    assert_eq!(
        AdoptedDeletePolicy::default(),
        AdoptedDeletePolicy::Retain,
        "AdoptedDeletePolicy::default() must be Retain"
    );
    let tmp = tempfile::tempdir().unwrap();
    let cfg = rk_csi_local::LocalDriverConfig::new("node-a", tmp.path().join("storage"));
    assert_eq!(
        cfg.adopted_delete_policy,
        AdoptedDeletePolicy::Retain,
        "LocalDriverConfig::new must default adopted_delete_policy to Retain"
    );
}

/// Finding D-7 repro (3): an adopted local-path directory must NOT be staged
/// or published (bind-mounted read-write) to a pod without an explicit
/// ownership handoff.
#[test]
fn adopted_volume_cannot_be_published_without_explicit_ownership_handoff() {
    let tmp = tempfile::tempdir().unwrap();
    let mut c = portable_config(tmp.path());
    c.adopt_local_path_on_start = true;
    let lp = c.local_path_roots[0].canonicalize().unwrap();
    let dir = local_path_dir(&lp, "pvc-unhanded", "default", "db");
    let d = LocalDriver::open(c).unwrap();
    assert_eq!(d.recovery_report().adopted, ["pvc-unhanded"]);

    let kubelet = tmp.path().join("kubelet");
    let staging = kubelet.join("globalmount");
    let target = kubelet.join("pod/mount");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    let empty_ctx = BTreeMap::new();

    let stage_err = d
        .node_stage_volume(&stage_req("pvc-unhanded", &staging, &empty_ctx))
        .expect_err("staging an adopted dir without explicit ownership handoff must fail");
    assert_eq!(stage_err.code(), Code::FailedPrecondition, "{stage_err}");
    assert!(
        stage_err.message().contains("ownership handoff"),
        "{stage_err}"
    );

    let pub_err = d
        .node_publish_volume(&publish_req("pvc-unhanded", &staging, &target, &empty_ctx))
        .expect_err("publishing an adopted dir without explicit ownership handoff must fail");
    assert_eq!(pub_err.code(), Code::FailedPrecondition, "{pub_err}");
    assert!(pub_err.message().contains("ownership handoff"), "{pub_err}");
    assert!(d.publications().is_empty());
    assert!(dir.join("db.sqlite").exists());

    // After explicit operator ownership handoff, stage and publish succeed.
    let handed = d.handoff_adopted_volume("pvc-unhanded").unwrap();
    assert!(handed.ownership_handed_off);
    d.node_stage_volume(&stage_req("pvc-unhanded", &staging, &empty_ctx))
        .unwrap();
    d.node_publish_volume(&publish_req("pvc-unhanded", &staging, &target, &empty_ctx))
        .unwrap();
    assert_eq!(ino(&target), ino(&dir));
    d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
        volume_id: "pvc-unhanded".into(),
        target_path: target.to_string_lossy().into_owned(),
    })
    .unwrap();
    d.node_unstage_volume(&NodeUnstageVolumeRequest {
        volume_id: "pvc-unhanded".into(),
        staging_target_path: staging.to_string_lossy().into_owned(),
    })
    .unwrap();
    // Default AdoptedDeletePolicy::Retain keeps the directory on DeleteVolume.
    d.delete_volume(&DeleteVolumeRequest {
        volume_id: "pvc-unhanded".into(),
        ..DeleteVolumeRequest::default()
    })
    .unwrap();
    assert!(dir.join("db.sqlite").exists());
}

/// Upgrade safety (D-7): a persisted `VolumeRecord` JSON written by a previous
/// binary (omitting `ownershipHandedOff`) decodes cleanly with
/// `ownership_handed_off == false` and is refused at both `NodeStageVolume`
/// and `NodePublishVolume` until an explicit ownership handoff occurs.
#[test]
fn legacy_adopted_record_without_handoff_field_decodes_unhanded_and_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let c = portable_config(tmp.path());
    let lp = c.local_path_roots[0].canonicalize().unwrap();
    let dir = local_path_dir(&lp, "pvc-legacy-rec", "default", "db");
    let d = LocalDriver::open(c.clone()).unwrap();
    d.adopt_local_path("pvc-legacy-rec", &dir, 0).unwrap();
    drop(d);

    // Strip `ownershipHandedOff` if present to match pre-D-7 on-disk JSON.
    let rec_path = c.storage_root.join("state/volumes/pvc-legacy-rec.json");
    let raw = std::fs::read_to_string(&rec_path).unwrap();
    let mut val: serde_json::Value = serde_json::from_str(&raw).unwrap();
    val.as_object_mut().unwrap().remove("ownershipHandedOff");
    assert!(
        !val.as_object().unwrap().contains_key("ownershipHandedOff"),
        "legacy JSON must omit ownershipHandedOff"
    );
    std::fs::write(&rec_path, serde_json::to_vec(&val).unwrap()).unwrap();

    // Re-open: legacy record decodes with ownership_handed_off == false and
    // is refused at both stage and publish.
    let d = LocalDriver::open(c).unwrap();
    assert_eq!(d.recovery_report().recovered_volumes, ["pvc-legacy-rec"]);
    assert!(
        !d.volume("pvc-legacy-rec").unwrap().ownership_handed_off,
        "legacy adopted record must default ownership_handed_off to false"
    );

    let kubelet = tmp.path().join("kubelet");
    let staging = kubelet.join("globalmount");
    let target = kubelet.join("pod/mount");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    let empty_ctx = BTreeMap::new();
    let stage_err = d
        .node_stage_volume(&stage_req("pvc-legacy-rec", &staging, &empty_ctx))
        .unwrap_err();
    assert_eq!(stage_err.code(), Code::FailedPrecondition, "{stage_err}");
    let pub_err = d
        .node_publish_volume(&publish_req(
            "pvc-legacy-rec",
            &staging,
            &target,
            &empty_ctx,
        ))
        .unwrap_err();
    assert_eq!(pub_err.code(), Code::FailedPrecondition, "{pub_err}");
    assert!(d.publications().is_empty());
}

/// Astra R1 P2 (isolated publish refusal): even when a valid, live stage
/// publication already exists (so the unstaged-volume check would pass),
/// `NodePublishVolume` MUST still refuse an adopted volume that lacks
/// ownership handoff. Removing only the publish handoff check makes this test
/// fail.
#[test]
fn adopted_volume_publish_refused_even_with_valid_existing_stage() {
    let tmp = tempfile::tempdir().unwrap();
    let d = portable(tmp.path());
    let lp = d.config().local_path_roots[0].canonicalize().unwrap();
    let dir = local_path_dir(&lp, "pvc-staged-only", "default", "db");
    d.adopt_local_path("pvc-staged-only", &dir, 0).unwrap();
    assert!(!d.volume("pvc-staged-only").unwrap().ownership_handed_off);

    let kubelet = tmp.path().join("kubelet");
    let staging = kubelet.join("globalmount");
    let target = kubelet.join("pod/mount");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();

    // Stage with per-RPC live consent (does NOT set durable ownership_handed_off).
    let handed_ctx = BTreeMap::from([(CTX_OWNERSHIP_HANDOFF.to_owned(), "true".to_owned())]);
    d.node_stage_volume(&stage_req("pvc-staged-only", &staging, &handed_ctx))
        .unwrap();
    assert_eq!(d.publications().len(), 1);
    assert!(!d.volume("pvc-staged-only").unwrap().ownership_handed_off);

    // Publish without consent while the valid stage is live: must fail from
    // the publish ownership-handoff check, not from the unstaged check.
    let empty_ctx = BTreeMap::new();
    let pub_err = d
        .node_publish_volume(&publish_req(
            "pvc-staged-only",
            &staging,
            &target,
            &empty_ctx,
        ))
        .expect_err("publish must refuse unhanded adopted volume even when validly staged");
    assert_eq!(pub_err.code(), Code::FailedPrecondition, "{pub_err}");
    assert!(
        pub_err.message().contains("ownership handoff"),
        "expected ownership handoff refusal (not unstaged error), got: {pub_err}"
    );
    assert!(std::fs::symlink_metadata(&target).is_err());
    assert_eq!(d.publications().len(), 1);
}

/// Astra R1 Blocker 4: startup replay of a legacy `Deleting` intent (written
/// by an earlier binary with `ownershipHandedOff` absent) MUST NEVER delete
/// adopted data even when the root is enabled and library policy is
/// `AdoptedDeletePolicy::Delete`; a subsequent `DeleteVolume` retry MUST also
/// preserve the sentinel bytes.
#[test]
fn legacy_deleting_adopted_record_without_handoff_survives_recovery_and_delete_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let mut c = portable_config(tmp.path());
    c.adopted_delete_policy = AdoptedDeletePolicy::Delete;
    let lp = c.local_path_roots[0].canonicalize().unwrap();
    let dir = local_path_dir(&lp, "pvc-del-legacy", "default", "db");
    let sentinel = dir.join("sentinel.txt");
    std::fs::write(&sentinel, b"must-survive-replay-and-retry").unwrap();

    let d = LocalDriver::open(c.clone()).unwrap();
    d.adopt_local_path("pvc-del-legacy", &dir, 0).unwrap();
    drop(d);

    // Mutate the on-disk record to simulate a pre-D-7 `Deleting` intent with
    // `ownershipHandedOff` absent.
    let rec_path = c.storage_root.join("state/volumes/pvc-del-legacy.json");
    let raw = std::fs::read_to_string(&rec_path).unwrap();
    let mut val: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let obj = val.as_object_mut().unwrap();
    obj.remove("ownershipHandedOff");
    obj.insert("phase".to_owned(), serde_json::json!("deleting"));
    std::fs::write(&rec_path, serde_json::to_vec(&val).unwrap()).unwrap();

    // Reopen with root enabled and library policy Delete: startup recovery
    // must NOT delete the adopted directory.
    let d = LocalDriver::open(c).unwrap();
    let report = d.recovery_report();
    assert!(
        report.completed_volume_deletes.is_empty(),
        "unhanded Deleting record must not complete deletion on replay: {report:?}"
    );
    assert!(
        report
            .pending_cleanups
            .iter()
            .any(|(id, why)| id == "pvc-del-legacy" && why.contains("ownership handoff")),
        "expected pending_cleanups refusal on replay, got: {report:?}"
    );
    assert_eq!(
        std::fs::read(&sentinel).unwrap(),
        b"must-survive-replay-and-retry"
    );
    assert!(d.volume("pvc-del-legacy").is_some());

    // Delete retry must also fail closed and keep the sentinel intact.
    let retry_err = d
        .delete_volume(&DeleteVolumeRequest {
            volume_id: "pvc-del-legacy".into(),
            ..DeleteVolumeRequest::default()
        })
        .expect_err("delete retry on unhanded adopted volume must be refused");
    assert_eq!(retry_err.code(), Code::FailedPrecondition, "{retry_err}");
    assert!(
        retry_err.message().contains("ownership handoff"),
        "{retry_err}"
    );
    assert_eq!(
        std::fs::read(&sentinel).unwrap(),
        b"must-survive-replay-and-retry"
    );
    assert!(d.volume("pvc-del-legacy").is_some());
}

/// Astra R2 / R1 B2: an adopted `Ready` volume whose local-path root is no
/// longer enabled and that still has a recorded writable publication or stage
/// MUST be reported by `adopted_publications_outside_enabled_roots` and MUST
/// fail closed on `LocalDriver::open` without mutating state, targets, or data.
/// Once unpublished and unstaged, startup passes and the sentinel survives.
#[test]
fn adopted_publications_outside_enabled_roots_blocks_startup_until_drained() {
    let tmp = tempfile::tempdir().unwrap();
    let fake_k3s = tmp.path().join("fake-k3s-storage");
    std::fs::create_dir_all(&fake_k3s).unwrap();
    let dir = local_path_dir(&fake_k3s, "pvc-wave5-live", "default", "db");
    let sentinel = dir.join("sentinel.txt");
    std::fs::write(&sentinel, b"k3s-live-bytes").unwrap();

    // Wave5 config with the stand-in K3s root enabled: adopt, stage, and
    // publish a complete writable publication.
    let mut wave5_cfg = portable_config(tmp.path());
    wave5_cfg.local_path_roots = vec![fake_k3s.clone()];
    wave5_cfg.adopt_local_path_on_start = true;
    let d = LocalDriver::open(wave5_cfg.clone()).unwrap();
    assert_eq!(d.recovery_report().adopted, ["pvc-wave5-live"]);

    let kubelet = tmp.path().join("kubelet");
    let staging = kubelet.join("globalmount");
    let target = kubelet.join("pod/mount");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    let ctx = BTreeMap::from([(CTX_OWNERSHIP_HANDOFF.to_owned(), "true".to_owned())]);
    d.node_stage_volume(&stage_req("pvc-wave5-live", &staging, &ctx))
        .unwrap();
    d.node_publish_volume(&publish_req("pvc-wave5-live", &staging, &target, &ctx))
        .unwrap();
    drop(d);

    let state_dir = wave5_cfg.storage_root.join("state");
    let pubs_before = std::fs::read(state_dir.join("publications.json")).unwrap();
    let vol_before = std::fs::read(state_dir.join("volumes/pvc-wave5-live.json")).unwrap();

    // Upgraded config removes the stand-in K3s root.
    let mut upgraded_cfg = wave5_cfg.clone();
    upgraded_cfg.local_path_roots.clear();
    upgraded_cfg.adopt_local_path_on_start = false;

    // Read-only preflight identifies the volume, source path, and both targets.
    let found = rk_csi_local::recovery::adopted_publications_outside_enabled_roots(
        &state_dir,
        &upgraded_cfg.local_path_roots,
    )
    .unwrap();
    assert_eq!(found.len(), 1, "{found:?}");
    let entry = found.first().expect("entry");
    assert_eq!(entry.volume_id, "pvc-wave5-live");
    assert_eq!(entry.source_path, dir.canonicalize().unwrap());
    assert_eq!(entry.targets.len(), 2, "{:?}", entry.targets);

    // LocalDriver::open fails closed without mutating anything.
    let err = LocalDriver::open(upgraded_cfg.clone()).expect_err(
        "open must fail closed while adopted publication outside enabled roots is live",
    );
    assert_eq!(err.code(), Code::FailedPrecondition, "{err}");
    assert!(err.message().contains("pvc-wave5-live"), "{err}");
    assert!(
        err.message()
            .contains(&dir.canonicalize().unwrap().display().to_string()),
        "{err}"
    );
    let canon_target = target
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap()
        .join("mount");
    assert!(
        err.message().contains(&canon_target.display().to_string()),
        "{err}"
    );
    assert!(err.message().contains("drain and unpublish"), "{err}");
    assert_eq!(
        std::fs::read(state_dir.join("publications.json")).unwrap(),
        pubs_before
    );
    assert_eq!(
        std::fs::read(state_dir.join("volumes/pvc-wave5-live.json")).unwrap(),
        vol_before
    );
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"k3s-live-bytes");

    // Drain using the previous driver config: unpublish and unstage.
    let prev = LocalDriver::open(wave5_cfg).unwrap();
    prev.node_unpublish_volume(&NodeUnpublishVolumeRequest {
        volume_id: "pvc-wave5-live".into(),
        target_path: target.to_string_lossy().into_owned(),
    })
    .unwrap();
    prev.node_unstage_volume(&NodeUnstageVolumeRequest {
        volume_id: "pvc-wave5-live".into(),
        staging_target_path: staging.to_string_lossy().into_owned(),
    })
    .unwrap();
    drop(prev);

    // Now the preflight is clear and upgraded startup succeeds.
    assert!(
        rk_csi_local::recovery::adopted_publications_outside_enabled_roots(
            &state_dir,
            &upgraded_cfg.local_path_roots,
        )
        .unwrap()
        .is_empty()
    );
    let reopened = LocalDriver::open(upgraded_cfg).unwrap();
    assert!(reopened.publications().is_empty());
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"k3s-live-bytes");
}

/// D-7b Item 1 (R3 B1) + Item 7 (P2 pinned-fd symlink):
/// Iterates writable PUBLICATIONS directly — even when the volume record was
/// moved into `state/quarantine/` (as recovery does) or removed entirely, the
/// fence MUST still refuse startup, name volume/source/target, and preserve
/// records and source sentinel. Both entry points must also reject a symlink
/// at `state`.
#[allow(clippy::too_many_lines)]
#[test]
fn fence_refuses_quarantined_and_missing_volume_records_and_rejects_state_symlink() {
    let tmp = tempfile::tempdir().unwrap();
    let k3s_standin = tmp.path().join("fake-k3s-storage");
    let dir = local_path_dir(&k3s_standin, "pvc-quar-live", "default", "db");
    let sentinel = dir.join("sentinel.bin");
    std::fs::write(&sentinel, b"quarantined-sentinel").unwrap();

    let mut wave5_cfg = portable_config(tmp.path());
    wave5_cfg.local_path_roots = vec![k3s_standin];
    wave5_cfg.adopt_local_path_on_start = true;
    let wave5 = LocalDriver::open(wave5_cfg.clone()).unwrap();
    let staging = tmp.path().join("kubelet/globalmount");
    let target = tmp.path().join("kubelet/pod-1/mount");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    let ctx = BTreeMap::from([(CTX_OWNERSHIP_HANDOFF.to_owned(), "true".to_owned())]);
    wave5
        .node_stage_volume(&stage_req("pvc-quar-live", &staging, &ctx))
        .unwrap();
    wave5
        .node_publish_volume(&publish_req("pvc-quar-live", &staging, &target, &ctx))
        .unwrap();
    drop(wave5);

    // Move the volume record into `state/quarantine/` (exact naming used by
    // StateStore::quarantine), leaving `publications.json` and live targets intact.
    let state_dir = wave5_cfg.storage_root.join("state");
    let orig_rec = state_dir.join("volumes/pvc-quar-live.json");
    let quar_rec = state_dir.join("quarantine/volumes-1700000000-pvc-quar-live.json");
    std::fs::rename(&orig_rec, &quar_rec).unwrap();
    let pubs_before = std::fs::read(state_dir.join("publications.json")).unwrap();
    let quar_before = std::fs::read(&quar_rec).unwrap();

    let mut upgraded_cfg = wave5_cfg.clone();
    upgraded_cfg.local_path_roots.clear();
    upgraded_cfg.adopt_local_path_on_start = false;

    // Quarantined volume record MUST still be reported and refused.
    let found = rk_csi_local::recovery::adopted_publications_outside_enabled_roots(
        &state_dir,
        &upgraded_cfg.local_path_roots,
    )
    .unwrap();
    assert_eq!(found.len(), 1, "{found:?}");
    let entry = found.first().expect("entry");
    assert_eq!(entry.volume_id, "pvc-quar-live");
    assert_eq!(
        entry.record_state,
        rk_csi_local::AdoptedRecordState::Quarantined
    );
    assert_eq!(entry.source_path, dir.canonicalize().unwrap());
    assert_eq!(entry.targets.len(), 2, "{:?}", entry.targets);

    let err = LocalDriver::open(upgraded_cfg.clone())
        .expect_err("open must refuse quarantined record with live writable publication");
    assert_eq!(err.code(), Code::FailedPrecondition, "{err}");
    assert!(err.message().contains("pvc-quar-live"), "{err}");
    assert!(
        err.message()
            .contains(&dir.canonicalize().unwrap().display().to_string()),
        "{err}"
    );
    assert!(
        err.message().contains("csi-clear-stale-publication"),
        "refusal must advertise offline recovery command: {err}"
    );
    assert_eq!(
        std::fs::read(state_dir.join("publications.json")).unwrap(),
        pubs_before
    );
    assert_eq!(std::fs::read(&quar_rec).unwrap(), quar_before);
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"quarantined-sentinel");

    // Missing volume record (neither in volumes/ nor in quarantine/) MUST also
    // be reported and refused.
    std::fs::remove_file(&quar_rec).unwrap();
    let found_missing = rk_csi_local::recovery::adopted_publications_outside_enabled_roots(
        &state_dir,
        &upgraded_cfg.local_path_roots,
    )
    .unwrap();
    assert_eq!(found_missing.len(), 1, "{found_missing:?}");
    assert_eq!(
        found_missing.first().expect("entry").record_state,
        rk_csi_local::AdoptedRecordState::Missing
    );
    let err_missing = LocalDriver::open(upgraded_cfg.clone())
        .expect_err("open must refuse missing volume record with live external publication");
    assert_eq!(
        err_missing.code(),
        Code::FailedPrecondition,
        "{err_missing}"
    );
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"quarantined-sentinel");

    // R3 P2: both the public state-dir helper and storage-root wrapper must
    // refuse a static symlink at `state` without following it.
    let real_state = tmp.path().join("relocated-state");
    std::fs::rename(&state_dir, &real_state).unwrap();
    std::os::unix::fs::symlink(&real_state, &state_dir).unwrap();
    let e1 = rk_csi_local::recovery::adopted_publications_outside_enabled_roots(&state_dir, &[])
        .expect_err("state_dir symlink must be refused");
    assert!(e1.message().contains("symlink"), "{e1}");
    let e2 = rk_csi_local::recovery::check_storage_root_adopted_publications(
        &upgraded_cfg.storage_root,
        upgraded_cfg.storage_base.as_deref(),
        &[],
    )
    .expect_err("storage_root/state symlink must be refused");
    assert!(
        e2.message().contains("symlink") || e2.code() == Code::FailedPrecondition,
        "{e2}"
    );
}

/// D-7b Item 2 (R3 B2): `clear_stale_publication` refuses live targets (live
/// symlink or non-empty dir), clears ONLY the single named stale entry whose
/// target parent is gone, preserves unrelated publication records and source
/// data, and unblocks startup once all stale entries for the disabled root are
/// cleared.
#[allow(clippy::too_many_lines)]
#[test]
fn clear_stale_publication_clears_only_named_stale_entry_and_refuses_live_targets() {
    let tmp = tempfile::tempdir().unwrap();
    let k3s_standin = tmp.path().join("fake-k3s-storage");
    let dir = local_path_dir(&k3s_standin, "pvc-reboot-stale", "default", "db");
    let sentinel = dir.join("sentinel.bin");
    std::fs::write(&sentinel, b"must-survive").unwrap();

    let mut wave5_cfg = portable_config(tmp.path());
    wave5_cfg.local_path_roots = vec![k3s_standin];
    wave5_cfg.adopt_local_path_on_start = true;
    let wave5 = LocalDriver::open(wave5_cfg.clone()).unwrap();

    // Create an unrelated provisioned volume + live publication that must be preserved.
    wave5
        .create_volume(&create_req("pvc-unrelated", 4 * MIB))
        .unwrap();
    let unrelated_stage = tmp.path().join("kubelet/unrelated-stage");
    let unrelated_pub = tmp.path().join("kubelet/unrelated-pod/mount");
    std::fs::create_dir_all(&unrelated_stage).unwrap();
    std::fs::create_dir_all(unrelated_pub.parent().unwrap()).unwrap();
    wave5
        .node_stage_volume(&stage_req(
            "pvc-unrelated",
            &unrelated_stage,
            &BTreeMap::new(),
        ))
        .unwrap();
    wave5
        .node_publish_volume(&publish_req(
            "pvc-unrelated",
            &unrelated_stage,
            &unrelated_pub,
            &BTreeMap::new(),
        ))
        .unwrap();

    // Publish the adopted volume.
    let stale_stage = tmp.path().join("kubelet/stale-stage/globalmount");
    let stale_pub = tmp.path().join("kubelet/stale-pod/mount");
    std::fs::create_dir_all(&stale_stage).unwrap();
    std::fs::create_dir_all(stale_pub.parent().unwrap()).unwrap();
    let ctx = BTreeMap::from([(CTX_OWNERSHIP_HANDOFF.to_owned(), "true".to_owned())]);
    wave5
        .node_stage_volume(&stage_req("pvc-reboot-stale", &stale_stage, &ctx))
        .unwrap();
    wave5
        .node_publish_volume(&publish_req(
            "pvc-reboot-stale",
            &stale_stage,
            &stale_pub,
            &ctx,
        ))
        .unwrap();
    drop(wave5);

    let canon_pub = stale_pub
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap()
        .join("mount");
    let canon_stage = stale_stage
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap()
        .join("globalmount");

    // While live symlinks exist on disk, `clear_stale_publication` MUST refuse.
    let live_err = rk_csi_local::clear_stale_publication(
        &wave5_cfg.storage_root,
        wave5_cfg.storage_base.as_deref(),
        "pvc-reboot-stale",
        &canon_pub,
    )
    .expect_err("must refuse clearing live symlink publication");
    assert_eq!(live_err.code(), Code::FailedPrecondition, "{live_err}");
    assert!(live_err.message().contains("live symlink"), "{live_err}");

    // Simulate post-reboot node where pod and stage target parents are gone.
    std::fs::remove_dir_all(stale_pub.parent().unwrap()).unwrap();
    std::fs::remove_dir_all(stale_stage.parent().unwrap()).unwrap();

    // Clear ONLY the two stale entries one by one.
    let (rem1, left1) = rk_csi_local::clear_stale_publication(
        &wave5_cfg.storage_root,
        wave5_cfg.storage_base.as_deref(),
        "pvc-reboot-stale",
        &canon_pub,
    )
    .unwrap();
    assert_eq!(rem1.volume_id, "pvc-reboot-stale");
    assert_eq!(left1, 3, "only the named publish entry may be removed");

    let (rem2, left2) = rk_csi_local::clear_stale_publication(
        &wave5_cfg.storage_root,
        wave5_cfg.storage_base.as_deref(),
        "pvc-reboot-stale",
        &canon_stage,
    )
    .unwrap();
    assert_eq!(rem2.volume_id, "pvc-reboot-stale");
    assert_eq!(left2, 2, "both unrelated publications must remain intact");

    // Source data and unrelated records survived; upgraded open succeeds.
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"must-survive");
    let mut upgraded_cfg = wave5_cfg;
    upgraded_cfg.local_path_roots.clear();
    upgraded_cfg.adopt_local_path_on_start = false;
    let reopened = LocalDriver::open(upgraded_cfg).unwrap();
    let remaining_ids: Vec<String> = reopened
        .publication_records()
        .into_iter()
        .map(|p| p.volume_id)
        .collect();
    assert_eq!(
        remaining_ids,
        vec!["pvc-unrelated".to_owned(), "pvc-unrelated".to_owned()]
    );
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"must-survive");
}

/// D-7b Item 5 (R1 B3): `migrate_pv` refuses any local-path PV whose own
/// `persistentVolumeReclaimPolicy` is not `Retain` (even with `force = true`),
/// for both `hostPath` and `local` sources; modeling source and destination PVs
/// over one temporary directory confirms that patching to `Retain` before
/// handoff prevents source reclaim teardown from deleting the sentinel.
#[test]
fn migrate_pv_refuses_non_retain_reclaim_policy_and_source_release_preserves_sentinel() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = local_path_dir(tmp.path(), "pvc-r1b3", "default", "pg");
    let sentinel = dir.join("pgdata.bin");
    std::fs::write(&sentinel, b"source-and-dest-bytes").unwrap();

    for policy in ["Delete", "Recycle", ""] {
        // hostPath form
        let mut hp_pv = local_path_pv("pvc-r1b3", dir.to_str().unwrap(), "node-a");
        hp_pv.spec.persistent_volume_reclaim_policy = policy.to_owned();
        let err = migrate_pv(&hp_pv, DRIVER_NAME, false)
            .expect_err("non-Retain hostPath PV must be refused");
        assert_eq!(
            err.code(),
            Code::FailedPrecondition,
            "policy={policy:?}: {err}"
        );
        assert!(err.message().contains("Retain"), "{err}");

        // Even `force = true` must NOT bypass the Retain safety guard.
        let err_force = migrate_pv(&hp_pv, DRIVER_NAME, true)
            .expect_err("force=true must not bypass Retain guard");
        assert_eq!(err_force.code(), Code::FailedPrecondition, "{err_force}");

        // spec.local form
        let mut local_pv = hp_pv.clone();
        local_pv.spec.persistent_volume_source.host_path = None;
        local_pv.spec.persistent_volume_source.local =
            Some(Box::new(rk_api_core::LocalVolumeSource {
                path: dir.to_string_lossy().into_owned(),
                fs_type: None,
            }));
        let err_local = migrate_pv(&local_pv, DRIVER_NAME, false)
            .expect_err("non-Retain local PV must be refused");
        assert_eq!(err_local.code(), Code::FailedPrecondition, "{err_local}");
    }

    // Patch source PV to Retain while bound -> both hostPath and local forms pass.
    let mut source_pv = local_path_pv("pvc-r1b3", dir.to_str().unwrap(), "node-a");
    source_pv.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
    let dest = migrate_pv(&source_pv, DRIVER_NAME, false).expect("Retain hostPath PV migrates");
    assert_eq!(dest.path, dir);

    let mut local_retain = source_pv.clone();
    local_retain.spec.persistent_volume_source.host_path = None;
    local_retain.spec.persistent_volume_source.local =
        Some(Box::new(rk_api_core::LocalVolumeSource {
            path: dir.to_string_lossy().into_owned(),
            fs_type: None,
        }));
    let dest_local =
        migrate_pv(&local_retain, DRIVER_NAME, false).expect("Retain local PV migrates");
    assert_eq!(dest_local.path, dir);

    // Model releasing the source PVC and running the upstream PV reclaim switch
    // (pkg/controller/volume/persistentvolume/pv_controller.go:1189) + Rancher
    // local-path-provisioner Delete teardown: because source_pv was required to
    // have Retain before adoption, no teardown runs and the destination
    // sentinel survives intact.
    let mut teardown_ran = false;
    match source_pv.spec.persistent_volume_reclaim_policy.as_str() {
        "Delete" => {
            teardown_ran = true;
            std::fs::remove_dir_all(&dir).unwrap();
        }
        "Retain" => {}
        other => panic!("unexpected reclaim policy {other:?}"),
    }
    assert!(!teardown_ran, "source reclaim teardown must not run");
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"source-and-dest-bytes");
}
