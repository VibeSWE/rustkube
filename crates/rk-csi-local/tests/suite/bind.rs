//! Real fd-only bind-mount publications (`open_tree` + `move_mount`),
//! gated on `CAP_SYS_ADMIN` (euid 0). Unprivileged hosts that allow user
//! namespaces can run them with `unshare -Urm <suite> bind::`; set
//! `RK_REQUIRE_PRIVILEGED=1` to fail instead of skipping.

use std::collections::BTreeMap;

use rk_csi_local::{LocalDriver, PublishMode};
use rk_csi_node::csi::{NodeUnpublishVolumeRequest, NodeUnstageVolumeRequest};

use crate::common::{
    MIB, create, fingerprint, ino, local_path_dir, portable_config, publish_req, stage_req,
};

fn privileged(test: &str) -> bool {
    if rk_mount::rustix::process::geteuid().is_root() {
        return true;
    }
    assert!(
        std::env::var("RK_REQUIRE_PRIVILEGED").as_deref() != Ok("1"),
        "[{test}] RK_REQUIRE_PRIVILEGED=1 but not running as root"
    );
    eprintln!("[{test}] SKIP: needs CAP_SYS_ADMIN (run under `unshare -Urm`)");
    false
}

fn is_mount_root(p: &std::path::Path) -> bool {
    let parent = rk_mount::rustix::fs::open(
        p.parent().unwrap(),
        rk_mount::rustix::fs::OFlags::PATH,
        rk_mount::rustix::fs::Mode::empty(),
    )
    .unwrap();
    let child = rk_mount::rustix::fs::open(
        p,
        rk_mount::rustix::fs::OFlags::PATH,
        rk_mount::rustix::fs::Mode::empty(),
    )
    .unwrap();
    rk_mount::is_mount_root(&parent, &child).unwrap()
}

#[test]
fn bind_mount_publish_readonly_and_local_path_zero_copy() {
    if !privileged("bind_mount_publish") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut c = portable_config(tmp.path());
    c.publish_mode = PublishMode::BindMount;
    let d = LocalDriver::open(c).unwrap();
    assert_eq!(d.publish_mode(), PublishMode::BindMount);
    let lp = d.config().local_path_roots[0].canonicalize().unwrap();
    let dir = local_path_dir(&lp, "pvc-b", "default", "data");
    let before = fingerprint(&dir);
    d.adopt_local_path("pvc-b", &dir, 0).unwrap();
    d.handoff_adopted_volume("pvc-b").unwrap();
    create(&d, "rw", MIB);

    let k = tmp.path().join("kubelet");
    let staging = k.join("globalmount");
    let (rw_t, ro_t) = (k.join("pod/rw"), k.join("pod/ro"));
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(k.join("pod")).unwrap();
    let ctx = BTreeMap::new();
    d.node_stage_volume(&stage_req("pvc-b", &staging, &ctx))
        .unwrap();
    assert!(is_mount_root(&staging));
    d.node_publish_volume(&publish_req("pvc-b", &staging, &rw_t, &ctx))
        .unwrap();
    let mut ro = publish_req("pvc-b", &staging, &ro_t, &ctx);
    ro.readonly = true;
    d.node_publish_volume(&ro).unwrap();
    d.node_publish_volume(&ro).unwrap();
    assert!(is_mount_root(&rw_t) && is_mount_root(&ro_t));
    assert_eq!(ino(&rw_t), ino(&dir));
    assert_eq!(ino(&ro_t), ino(&dir));
    // Read-only is kernel-enforced on the RO bind only.
    let e = std::fs::write(ro_t.join("x"), b"x").unwrap_err();
    assert_eq!(e.raw_os_error(), Some(30), "{e}");
    std::fs::write(rw_t.join("x"), b"x").unwrap();
    assert_eq!(std::fs::read(dir.join("x")).unwrap(), b"x");
    std::fs::remove_file(dir.join("x")).unwrap();

    for t in [&rw_t, &ro_t] {
        d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
            volume_id: "pvc-b".into(),
            target_path: t.to_string_lossy().into_owned(),
        })
        .unwrap();
        assert!(!t.exists());
    }
    d.node_unstage_volume(&NodeUnstageVolumeRequest {
        volume_id: "pvc-b".into(),
        staging_target_path: staging.to_string_lossy().into_owned(),
    })
    .unwrap();
    assert!(staging.is_dir() && !is_mount_root(&staging));
    assert_eq!(fingerprint(&dir), before);
}

#[test]
fn bind_retry_never_downgrades_read_only_and_teardown_is_owned() {
    if !privileged("bind_retry") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut c = portable_config(tmp.path());
    c.publish_mode = PublishMode::BindMount;
    c.stage_unstage = false;
    let d = LocalDriver::open(c).unwrap();
    create(&d, "a", MIB);
    create(&d, "b", MIB);
    let pods = tmp.path().join("pods");
    std::fs::create_dir_all(&pods).unwrap();
    let ctx = BTreeMap::new();
    let req = |id: &str, t: &std::path::Path, ro: bool| {
        let mut r = publish_req(id, std::path::Path::new(""), t, &ctx);
        r.staging_target_path.clear();
        r.readonly = ro;
        r
    };
    let unpublish = |id: &str, t: &std::path::Path| {
        d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
            volume_id: id.into(),
            target_path: t.to_string_lossy().into_owned(),
        })
    };
    // A writable bind never satisfies a read-only retry (and vice versa).
    let (rw, ro) = (pods.join("rw"), pods.join("ro"));
    d.node_publish_volume(&req("a", &rw, false)).unwrap();
    let e = d.node_publish_volume(&req("a", &rw, true)).unwrap_err();
    assert_eq!(e.code(), rk_csi_node::Code::AlreadyExists, "{e}");
    std::fs::write(rw.join("w"), b"w").unwrap();
    d.node_publish_volume(&req("a", &ro, true)).unwrap();
    d.node_publish_volume(&req("a", &ro, true)).unwrap();
    let e = d.node_publish_volume(&req("a", &ro, false)).unwrap_err();
    assert_eq!(e.code(), rk_csi_node::Code::AlreadyExists, "{e}");
    assert_eq!(
        std::fs::write(ro.join("x"), b"x")
            .unwrap_err()
            .raw_os_error(),
        Some(30)
    );
    // Delayed teardown of A after the target was reused by B.
    unpublish("a", &rw).unwrap();
    d.node_publish_volume(&req("b", &rw, false)).unwrap();
    unpublish("a", &rw).unwrap();
    assert!(is_mount_root(&rw));
    assert_eq!(ino(&rw), ino(&d.volume("b").unwrap().path));
    for (id, t) in [("b", &rw), ("a", &ro)] {
        unpublish(id, t).unwrap();
        assert!(!t.exists());
    }
}

#[test]
fn targets_inside_another_bind_publication_are_refused() {
    if !privileged("targets_inside_another_bind_publication") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut c = portable_config(tmp.path());
    c.publish_mode = PublishMode::BindMount;
    c.stage_unstage = false;
    let d = LocalDriver::open(c).unwrap();
    create(&d, "a", MIB);
    create(&d, "b", MIB);
    let pods = tmp.path().join("pods");
    std::fs::create_dir_all(&pods).unwrap();
    let publish = |id: &str, t: &std::path::Path| {
        let mut req = publish_req(id, std::path::Path::new(""), t, &BTreeMap::new());
        req.staging_target_path.clear();
        d.node_publish_volume(&req).map(drop)
    };
    let a_t = pods.join("a");
    publish("a", &a_t).unwrap();
    assert!(is_mount_root(&a_t));
    let a_dir = d.volume("a").unwrap().path;
    let before = fingerprint(&a_dir);
    // Publishing `b` beneath `a`'s bind mount would plant a target (and a
    // nested mount) inside volume `a`'s data.
    let e = publish("b", &a_t.join("nested")).unwrap_err();
    assert_eq!(e.code(), rk_csi_node::Code::PermissionDenied, "{e}");
    assert!(!a_dir.join("nested").exists());
    assert_eq!(fingerprint(&a_dir), before);
    assert_eq!(d.publications().len(), 1);
    d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
        volume_id: "a".into(),
        target_path: a_t.to_string_lossy().into_owned(),
    })
    .unwrap();
    assert!(!a_t.exists());
}

/// Stacks a bind mount of `src` on top of whatever is mounted at `target`
/// (fd-only `open_tree` + `move_mount`).
fn stack_bind(src: &std::path::Path, target: &std::path::Path) {
    use rk_mount::rustix::fs::{Mode, OFlags, open};
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let s = open(src, flags, Mode::empty()).unwrap();
    let t = open(target, flags, Mode::empty()).unwrap();
    let attached = rk_mount::clone_tree(&s, false)
        .and_then(|tree| tree.attach(&t, &rk_mount::MountAttrs::default()))
        .unwrap();
    drop(attached.into_fd());
}

fn lazy_unmount(target: &std::path::Path) {
    rk_mount::rustix::mount::unmount(target, rk_mount::rustix::mount::UnmountFlags::DETACH)
        .unwrap();
}

/// Astra R6 P1-3: real stacked mounts. With `[ours, foreign, ours]` at a
/// recorded target, `NodeUnpublishVolume` pops our top layer, finds the
/// foreign mount and fails (`FAILED_PRECONDITION`) instead of reporting
/// the target unmounted: the publication record is kept and `DeleteVolume`
/// stays blocked while our lower mount is still attached beneath the
/// foreign one — also across a driver restart (recovery keeps the record).
/// Once the foreign mount is removed the teardown completes.
#[test]
fn foreign_mount_stacked_over_a_publication_keeps_the_record() {
    if !privileged("foreign_mount_stacked_over_a_publication") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut c = portable_config(tmp.path());
    c.publish_mode = PublishMode::BindMount;
    c.stage_unstage = false;
    let d = LocalDriver::open(c.clone()).unwrap();
    create(&d, "a", MIB);
    let vol = d.volume("a").unwrap().path;
    std::fs::write(vol.join("data"), b"ours").unwrap();
    let pods = tmp.path().join("pods");
    let foreign = tmp.path().join("foreign");
    std::fs::create_dir_all(&pods).unwrap();
    std::fs::create_dir_all(&foreign).unwrap();
    let t = pods.join("a");
    let mut req = publish_req("a", std::path::Path::new(""), &t, &BTreeMap::new());
    req.staging_target_path.clear();
    d.node_publish_volume(&req).unwrap();
    // [ours (driver), foreign, ours (again)].
    stack_bind(&foreign, &t);
    stack_bind(&vol, &t);
    assert_eq!(ino(&t), ino(&vol));
    let unpublish = |d: &LocalDriver| {
        d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
            volume_id: "a".into(),
            target_path: t.to_string_lossy().into_owned(),
        })
    };
    let delete = |d: &LocalDriver| {
        d.delete_volume(&rk_csi_local::proto::DeleteVolumeRequest {
            volume_id: "a".into(),
            ..Default::default()
        })
    };
    let assert_guarded = |d: &LocalDriver| {
        assert_eq!(d.publications().len(), 1);
        let e = delete(d).unwrap_err();
        assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
        assert_eq!(std::fs::read(vol.join("data")).unwrap(), b"ours");
    };
    for _retry in 0..2 {
        let e = unpublish(&d).unwrap_err();
        assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("foreign mount"), "{e}");
        // Our top layer is gone, the foreign one now covers ours.
        assert!(is_mount_root(&t));
        assert_eq!(ino(&t), ino(&foreign));
        assert_guarded(&d);
    }
    // Restart: recovery sees only the foreign mount and keeps the record.
    drop(d);
    let d = LocalDriver::open(c).unwrap();
    let r = d.recovery_report();
    assert!(r.stale_publications.is_empty(), "{r:?}");
    assert_eq!(r.inconclusive_publications.len(), 1, "{r:?}");
    assert_guarded(&d);
    // The operator removes the foreign mount: our lower mount reappears and
    // the teardown completes.
    lazy_unmount(&t);
    assert!(is_mount_root(&t));
    assert_eq!(ino(&t), ino(&vol));
    unpublish(&d).unwrap();
    assert!(!t.exists());
    assert!(d.publications().is_empty());
    delete(&d).unwrap();
}

/// Astra R7 P1-1: real mounts. A foreign mount covering the **parent**
/// directory of a recorded bind publication hides the target from any
/// path lookup (it looks missing in the covering filesystem) while our
/// bind mount is still attached underneath. `NodeUnpublishVolume` fails
/// `FAILED_PRECONDITION` (the parent cannot be reached without crossing a
/// mount point), a restart keeps the publication record (inconclusive),
/// and `DeleteVolume` stays blocked throughout. Once the covering mount is
/// removed the teardown completes.
#[test]
fn foreign_mount_covering_the_target_parent_keeps_the_record() {
    if !privileged("foreign_mount_covering_the_target_parent") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut c = portable_config(tmp.path());
    c.publish_mode = PublishMode::BindMount;
    c.stage_unstage = false;
    let d = LocalDriver::open(c.clone()).unwrap();
    create(&d, "a", MIB);
    let vol = d.volume("a").unwrap().path;
    std::fs::write(vol.join("data"), b"ours").unwrap();
    let pod = tmp.path().join("pods/p1");
    let foreign = tmp.path().join("foreign");
    std::fs::create_dir_all(&pod).unwrap();
    std::fs::create_dir_all(&foreign).unwrap();
    let t = pod.join("a");
    let mut req = publish_req("a", std::path::Path::new(""), &t, &BTreeMap::new());
    req.staging_target_path.clear();
    d.node_publish_volume(&req).unwrap();
    assert!(is_mount_root(&t));
    // A foreign mount covers the target's parent: by path, the target is
    // simply gone.
    stack_bind(&foreign, &pod);
    assert!(!t.exists());
    let unpublish = |d: &LocalDriver| {
        d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
            volume_id: "a".into(),
            target_path: t.to_string_lossy().into_owned(),
        })
    };
    let assert_guarded = |d: &LocalDriver| {
        assert_eq!(d.publications().len(), 1);
        let e = d
            .delete_volume(&rk_csi_local::proto::DeleteVolumeRequest {
                volume_id: "a".into(),
                ..Default::default()
            })
            .unwrap_err();
        assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
        assert_eq!(std::fs::read(vol.join("data")).unwrap(), b"ours");
    };
    for _retry in 0..2 {
        let e = unpublish(&d).unwrap_err();
        assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("covered by a foreign mount"), "{e}");
        assert_guarded(&d);
    }
    // Restart: recovery must not take "missing by path" for "unpublished".
    drop(d);
    let d = LocalDriver::open(c).unwrap();
    let r = d.recovery_report();
    assert!(r.stale_publications.is_empty(), "{r:?}");
    assert_eq!(r.inconclusive_publications.len(), 1, "{r:?}");
    assert_eq!(
        r.inconclusive_publications[0].0,
        tmp.path().canonicalize().unwrap().join("pods/p1/a")
    );
    assert!(
        r.inconclusive_publications[0]
            .1
            .contains("covered by a foreign mount"),
        "{r:?}"
    );
    assert_guarded(&d);
    let e = unpublish(&d).unwrap_err();
    assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
    assert_guarded(&d);
    // The operator removes the covering mount: our bind mount reappears
    // and the teardown completes.
    lazy_unmount(&pod);
    assert!(is_mount_root(&t));
    assert_eq!(ino(&t), ino(&vol));
    unpublish(&d).unwrap();
    assert!(!t.exists());
    assert!(d.publications().is_empty());
    d.delete_volume(&rk_csi_local::proto::DeleteVolumeRequest {
        volume_id: "a".into(),
        ..Default::default()
    })
    .unwrap();
}

/// Astra R8 P1-1: real mounts. A mount covering the configured target
/// root **itself** makes every lookup start inside the covering mount
/// (`RESOLVE_NO_XDEV` beneath the reopened root cannot notice): with a
/// foreign directory over the root the target is simply missing, and with
/// a non-recursive bind of the root over itself (same filesystem, same
/// directory, new mount id) it is an empty directory — while our bind
/// mount stays attached underneath either way. The reopened root is proven
/// against the root identity recorded at publication, so
/// `NodeUnpublishVolume` fails `FAILED_PRECONDITION` (never `rmdir`s or
/// drops the record), a restart keeps the record (inconclusive) and
/// `DeleteVolume` stays blocked. Once the cover is removed the teardown
/// completes.
#[test]
fn foreign_mount_covering_the_target_root_keeps_the_record() {
    if !privileged("foreign_mount_covering_the_target_root") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let k = tmp.path().join("kubelet");
    let foreign = tmp.path().join("foreign");
    std::fs::create_dir_all(k.join("pods/p1")).unwrap();
    std::fs::create_dir_all(&foreign).unwrap();
    let mut c = portable_config(tmp.path());
    c.publish_mode = PublishMode::BindMount;
    c.stage_unstage = false;
    c.allowed_target_roots = vec![k.clone()];
    let d = LocalDriver::open(c.clone()).unwrap();
    create(&d, "a", MIB);
    let vol = d.volume("a").unwrap().path;
    std::fs::write(vol.join("data"), b"ours").unwrap();
    let t = k.join("pods/p1/a");
    let mut req = publish_req("a", std::path::Path::new(""), &t, &BTreeMap::new());
    req.staging_target_path.clear();
    d.node_publish_volume(&req).unwrap();
    assert!(is_mount_root(&t));
    assert_eq!(ino(&t), ino(&vol));
    let unpublish = |d: &LocalDriver| {
        d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
            volume_id: "a".into(),
            target_path: t.to_string_lossy().into_owned(),
        })
    };
    let delete = |d: &LocalDriver| {
        d.delete_volume(&rk_csi_local::proto::DeleteVolumeRequest {
            volume_id: "a".into(),
            ..Default::default()
        })
    };
    let assert_guarded = |d: &LocalDriver| {
        assert_eq!(d.publications().len(), 1);
        let e = delete(d).unwrap_err();
        assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
        assert_eq!(std::fs::read(vol.join("data")).unwrap(), b"ours");
    };
    let mut d = d;
    for self_bind in [false, true] {
        if self_bind {
            // The root bound over itself (non-recursive: our bind mount at
            // the target is not carried along).
            stack_bind(&k, &k);
            assert!(t.is_dir() && !is_mount_root(&t));
            assert_eq!(std::fs::read_dir(&t).unwrap().count(), 0);
        } else {
            stack_bind(&foreign, &k);
            assert!(!t.exists());
        }
        for _retry in 0..2 {
            let e = unpublish(&d).unwrap_err();
            assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
            assert!(e.message().contains("not provably the one"), "{e}");
            assert_eq!(t.is_dir(), self_bind, "the covered view is never touched");
            assert_guarded(&d);
        }
        // Restart: recovery must not take "missing" / "empty" under the
        // cover for "unpublished".
        drop(d);
        d = LocalDriver::open(c.clone()).unwrap();
        let r = d.recovery_report();
        assert!(r.stale_publications.is_empty(), "{r:?}");
        assert_eq!(r.inconclusive_publications.len(), 1, "{r:?}");
        assert!(
            r.inconclusive_publications[0]
                .1
                .contains("not provably the one"),
            "{r:?}"
        );
        assert_guarded(&d);
        let e = unpublish(&d).unwrap_err();
        assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
        assert_guarded(&d);
        // The operator removes the cover: our bind mount reappears.
        lazy_unmount(&k);
        assert!(is_mount_root(&t));
        assert_eq!(ino(&t), ino(&vol));
    }
    unpublish(&d).unwrap();
    assert!(!t.exists());
    assert!(d.publications().is_empty());
    delete(&d).unwrap();
}

/// Astra R9 P1-1: real mounts. The directory holding a published target
/// is renamed away — the bind mount stays attached inside the renamed
/// directory — first leaving nothing at the original path, then with a
/// fresh directory recreated there (the target root is unchanged, the
/// target simply looks missing). The parent identity recorded at
/// publication is re-proven: `NodeUnpublishVolume` and a
/// `NodePublishVolume` retry fail `FAILED_PRECONDITION`, a restart keeps
/// the record (inconclusive, never stale) and `DeleteVolume` stays
/// blocked. Moving the original parent back lets the teardown detach the
/// mount and complete.
#[test]
fn renamed_target_parent_keeps_the_record() {
    if !privileged("renamed_target_parent") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let k = tmp.path().join("kubelet");
    let parent = k.join("pods/p1");
    let moved = k.join("pods/p1-moved");
    std::fs::create_dir_all(&parent).unwrap();
    let mut c = portable_config(tmp.path());
    c.publish_mode = PublishMode::BindMount;
    c.stage_unstage = false;
    c.allowed_target_roots = vec![k];
    let d = LocalDriver::open(c.clone()).unwrap();
    create(&d, "a", MIB);
    let vol = d.volume("a").unwrap().path;
    std::fs::write(vol.join("data"), b"ours").unwrap();
    let t = parent.join("a");
    let mut req = publish_req("a", std::path::Path::new(""), &t, &BTreeMap::new());
    req.staging_target_path.clear();
    d.node_publish_volume(&req).unwrap();
    assert!(is_mount_root(&t));
    assert_eq!(ino(&t), ino(&vol));
    let unpublish = |d: &LocalDriver| {
        d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
            volume_id: "a".into(),
            target_path: t.to_string_lossy().into_owned(),
        })
    };
    let delete = |d: &LocalDriver| {
        d.delete_volume(&rk_csi_local::proto::DeleteVolumeRequest {
            volume_id: "a".into(),
            ..Default::default()
        })
    };
    let assert_guarded = |d: &LocalDriver| {
        assert_eq!(d.publications().len(), 1);
        let e = delete(d).unwrap_err();
        assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
        assert_eq!(std::fs::read(vol.join("data")).unwrap(), b"ours");
        // The original bind mount is still attached in the renamed parent.
        assert!(is_mount_root(&moved.join("a")));
        assert_eq!(ino(&moved.join("a")), ino(&vol));
    };
    std::fs::rename(&parent, &moved).unwrap();
    let mut d = d;
    for (recreated, why) in [
        (false, "parent directory is missing"),
        (true, "parent directory is not provably the one"),
    ] {
        if recreated {
            std::fs::create_dir(&parent).unwrap();
        }
        assert!(!t.exists());
        for _retry in 0..2 {
            let e = unpublish(&d).unwrap_err();
            assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
            assert!(e.message().contains(why), "{e}");
            assert!(
                e.message().contains(&*moved.join("a").to_string_lossy()),
                "error must name the live renamed mount: {e}"
            );
            assert_guarded(&d);
        }
        let e = d.node_publish_volume(&req).unwrap_err();
        assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
        assert!(e.message().contains(why), "{e}");
        assert!(
            !t.exists(),
            "no second publication in the replacement parent"
        );
        assert_guarded(&d);
        // Restart: recovery must not take the missing target for gone.
        drop(d);
        d = LocalDriver::open(c.clone()).unwrap();
        let r = d.recovery_report();
        assert!(r.stale_publications.is_empty(), "{r:?}");
        assert_eq!(r.inconclusive_publications.len(), 1, "{r:?}");
        assert!(r.inconclusive_publications[0].1.contains(why), "{r:?}");
        assert_guarded(&d);
        let e = unpublish(&d).unwrap_err();
        assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
        assert_guarded(&d);
    }
    // The operator moves the original parent back.
    std::fs::remove_dir(&parent).unwrap();
    std::fs::rename(&moved, &parent).unwrap();
    assert!(is_mount_root(&t));
    unpublish(&d).unwrap();
    assert!(!t.exists());
    assert!(d.publications().is_empty());
    delete(&d).unwrap();
}

/// Atomically points the symlink `link` at `to`.
fn retarget(link: &std::path::Path, to: &std::path::Path) {
    let next = link.with_extension("next");
    std::os::unix::fs::symlink(to, &next).unwrap();
    std::fs::rename(&next, link).unwrap();
}

/// Astra R10 P1: the allowed target root `k` is a symlink to `a`; a bind
/// mount requested at `k/pod/mount` lives at (and is recorded under) the
/// canonical `a/pod/mount`. After `k` is retargeted to `b` (with `b/pod`
/// existing) the same request resolves to `b/pod/mount`: the record is
/// still found by its request path, so `NodeUnpublishVolume` and a
/// `NodePublishVolume` retry fail `FAILED_PRECONDITION` — never "already
/// gone", never a second bind under `b` — the bind at `a/pod/mount` and its
/// record are kept and `DeleteVolume` stays blocked (across a restart too).
/// Switching `k` back to `a` lets the teardown complete cleanly.
#[test]
fn retargeted_symlinked_target_root_keeps_the_record() {
    if !privileged("retargeted_target_root") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let (a, b, k) = (base.join("a"), base.join("b"), base.join("k"));
    std::fs::create_dir_all(a.join("pod")).unwrap();
    std::fs::create_dir_all(b.join("pod")).unwrap();
    std::os::unix::fs::symlink(&a, &k).unwrap();
    let mut c = portable_config(&base);
    c.publish_mode = PublishMode::BindMount;
    c.stage_unstage = false;
    c.allowed_target_roots = vec![k.clone()];
    let d = LocalDriver::open(c.clone()).unwrap();
    create(&d, "a", MIB);
    let vol = d.volume("a").unwrap().path;
    std::fs::write(vol.join("data"), b"ours").unwrap();
    let t = k.join("pod/mount");
    let (live, moved) = (a.join("pod/mount"), b.join("pod/mount"));
    let mut req = publish_req("a", std::path::Path::new(""), &t, &BTreeMap::new());
    req.staging_target_path.clear();
    d.node_publish_volume(&req).unwrap();
    assert!(is_mount_root(&live));
    assert_eq!(ino(&live), ino(&vol));
    let records = d.publication_records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].target, live);
    assert_eq!(
        records[0].requested_target_paths,
        std::collections::BTreeSet::from([t.clone()])
    );
    let unpublish = |d: &LocalDriver| {
        d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
            volume_id: "a".into(),
            target_path: t.to_string_lossy().into_owned(),
        })
    };
    let delete = |d: &LocalDriver| {
        d.delete_volume(&rk_csi_local::proto::DeleteVolumeRequest {
            volume_id: "a".into(),
            ..Default::default()
        })
    };
    let assert_guarded = |d: &LocalDriver| {
        assert_eq!(d.publication_records(), records);
        let e = delete(d).unwrap_err();
        assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
        assert_eq!(std::fs::read(vol.join("data")).unwrap(), b"ours");
        // The original bind is still attached under the old root.
        assert!(is_mount_root(&live));
        assert_eq!(ino(&live), ino(&vol));
        assert!(!moved.exists(), "no second bind under the new root");
    };

    retarget(&k, &b);
    let mut d = d;
    for _restart in 0..2 {
        for _retry in 0..2 {
            let e = unpublish(&d).unwrap_err();
            assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
            assert_guarded(&d);
            let e = d.node_publish_volume(&req).unwrap_err();
            assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
            assert_guarded(&d);
        }
        // Restart: recovery cannot prove the publication gone.
        drop(d);
        d = LocalDriver::open(c.clone()).unwrap();
        let r = d.recovery_report();
        assert!(r.stale_publications.is_empty(), "{r:?}");
        assert_eq!(r.inconclusive_publications.len(), 1, "{r:?}");
        assert_guarded(&d);
    }

    retarget(&k, &a);
    d.node_publish_volume(&req).unwrap();
    assert_eq!(d.publication_records(), records);
    unpublish(&d).unwrap();
    assert!(!live.exists());
    assert!(d.publications().is_empty());
    delete(&d).unwrap();
}

/// Homelab Finding #3 (real bind mounts): when an operator follows the
/// manual recovery hint — unmounting a pod CSI target by hand and deleting
/// its parent directory (or recreating an empty parent directory with a fresh
/// inode) — `NodeUnpublishVolume` and start-up recovery verify via
/// `/proc/self/mountinfo` that no unaccounted mount of the volume remains
/// (accounting for any provably intact `globalmount` stage peer) and cleanly
/// clear the stale publication record, unblocking `NodeUnstageVolume` and
/// `DeleteVolume`.
#[test]
fn unmounted_and_removed_parent_clears_stale_publication_even_while_staged() {
    if !privileged("unmounted_and_removed_parent") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let k = base.join("kubelet");
    let stage_parent = k.join("plugins/pv1");
    let staging = stage_parent.join("globalmount");
    std::fs::create_dir_all(&staging).unwrap();
    let mut c = portable_config(&base);
    c.publish_mode = PublishMode::BindMount;
    c.stage_unstage = true;
    c.allowed_target_roots = vec![k.clone()];
    let d = LocalDriver::open(c.clone()).unwrap();
    create(&d, "v", MIB);
    let ctx = BTreeMap::new();
    d.node_stage_volume(&stage_req("v", &staging, &ctx))
        .unwrap();
    assert!(is_mount_root(&staging));

    // Case 1: operator unmounts pod target and removes the pod CSI parent
    // while `globalmount` stays live -> NodeUnpublishVolume succeeds.
    let pod1_parent = k.join("pods/p1/volumes/kubernetes.io~csi/pv1");
    let pod1_mount = pod1_parent.join("mount");
    std::fs::create_dir_all(&pod1_parent).unwrap();
    d.node_publish_volume(&publish_req("v", &staging, &pod1_mount, &ctx))
        .unwrap();
    assert!(is_mount_root(&pod1_mount));
    lazy_unmount(&pod1_mount);
    std::fs::remove_dir_all(&pod1_parent).unwrap();
    d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
        volume_id: "v".into(),
        target_path: pod1_mount.to_string_lossy().into_owned(),
    })
    .unwrap();
    assert_eq!(d.publication_records().len(), 1);
    assert_eq!(d.publication_records()[0].target, staging);

    // Case 2: operator unmounts pod target, deletes parent, AND recreates an
    // empty parent directory (new inode) -> NodeUnpublishVolume succeeds.
    let pod2_parent = k.join("pods/p2/volumes/kubernetes.io~csi/pv1");
    let pod2_mount = pod2_parent.join("mount");
    std::fs::create_dir_all(&pod2_parent).unwrap();
    d.node_publish_volume(&publish_req("v", &staging, &pod2_mount, &ctx))
        .unwrap();
    assert!(is_mount_root(&pod2_mount));
    lazy_unmount(&pod2_mount);
    std::fs::remove_dir_all(&pod2_parent).unwrap();
    std::fs::create_dir_all(&pod2_parent).unwrap();
    d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
        volume_id: "v".into(),
        target_path: pod2_mount.to_string_lossy().into_owned(),
    })
    .unwrap();
    assert_eq!(d.publication_records().len(), 1);
    assert!(pod2_parent.is_dir());

    // Case 3: operator unmounts pod target, deletes parent, and restarts the
    // driver -> start-up recovery drops only the stale pod publication and
    // keeps the intact `globalmount`.
    let pod3_parent = k.join("pods/p3/volumes/kubernetes.io~csi/pv1");
    let pod3_mount = pod3_parent.join("mount");
    std::fs::create_dir_all(&pod3_parent).unwrap();
    d.node_publish_volume(&publish_req("v", &staging, &pod3_mount, &ctx))
        .unwrap();
    assert!(is_mount_root(&pod3_mount));
    lazy_unmount(&pod3_mount);
    std::fs::remove_dir_all(&pod3_parent).unwrap();
    drop(d);
    let d = LocalDriver::open(c).unwrap();
    assert_eq!(d.recovery_report().stale_publications, vec![pod3_mount]);
    assert_eq!(d.recovery_report().publications, vec![staging.clone()]);
    assert_eq!(d.publication_records().len(), 1);

    // Finally operator unmounts `globalmount` and removes its parent ->
    // NodeUnstageVolume and DeleteVolume both succeed.
    lazy_unmount(&staging);
    std::fs::remove_dir_all(&stage_parent).unwrap();
    d.node_unstage_volume(&NodeUnstageVolumeRequest {
        volume_id: "v".into(),
        staging_target_path: staging.to_string_lossy().into_owned(),
    })
    .unwrap();
    assert!(d.publication_records().is_empty());
    d.delete_volume(&rk_csi_local::proto::DeleteVolumeRequest {
        volume_id: "v".into(),
        ..Default::default()
    })
    .unwrap();
}

/// Homelab Finding #3 (adversarial peer-spoofing guard, real bind mounts):
/// if a volume has two publications (`stage/mount` and `pods/p1/mount`) and
/// `stage/mount` is unmounted, `stage` removed, and `pods/p1` (with its bind
/// mount STILL attached) renamed onto `stage`, then `/proc/self/mountinfo`
/// shows a mount at `stage/mount` — but `stage`'s recorded
/// `target_parent_identity` does NOT match the renamed directory, so the
/// peer check rejects it and `NodeUnpublishVolume(pods/p1/mount)` MUST stay
/// `FAILED_PRECONDITION` and keep both records!
#[test]
fn renamed_publish_moved_onto_unmounted_stage_fails_closed() {
    if !privileged("renamed_publish_moved_onto_unmounted_stage") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let k = base.join("kubelet");
    let stage_parent = k.join("stage");
    let staging = stage_parent.join("mount");
    let pod_parent = k.join("pods/p1");
    let pod_mount = pod_parent.join("mount");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(&pod_parent).unwrap();

    let mut c = portable_config(&base);
    c.publish_mode = PublishMode::BindMount;
    c.stage_unstage = true;
    c.allowed_target_roots = vec![k];
    let d = LocalDriver::open(c).unwrap();
    create(&d, "v", MIB);
    let ctx = BTreeMap::new();
    d.node_stage_volume(&stage_req("v", &staging, &ctx))
        .unwrap();
    d.node_publish_volume(&publish_req("v", &staging, &pod_mount, &ctx))
        .unwrap();
    assert!(is_mount_root(&staging) && is_mount_root(&pod_mount));

    // Unmount `stage/mount`, remove `stage`, and rename `pods/p1` onto `stage`
    // while `pods/p1/mount` is still mounted inside it.
    lazy_unmount(&staging);
    std::fs::remove_dir_all(&stage_parent).unwrap();
    std::fs::rename(&pod_parent, &stage_parent).unwrap();
    assert!(is_mount_root(&staging));

    let e = d
        .node_unpublish_volume(&NodeUnpublishVolumeRequest {
            volume_id: "v".into(),
            target_path: pod_mount.to_string_lossy().into_owned(),
        })
        .unwrap_err();
    assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
    assert!(e.message().contains(&*staging.to_string_lossy()), "{e}");
    assert_eq!(d.publication_records().len(), 2);

    // Cleanup: move the directory back to `pods/p1`, unpublish, unstage.
    std::fs::rename(&stage_parent, &pod_parent).unwrap();
    d.node_unpublish_volume(&NodeUnpublishVolumeRequest {
        volume_id: "v".into(),
        target_path: pod_mount.to_string_lossy().into_owned(),
    })
    .unwrap();
    d.node_unstage_volume(&NodeUnstageVolumeRequest {
        volume_id: "v".into(),
        staging_target_path: staging.to_string_lossy().into_owned(),
    })
    .unwrap();
    assert!(d.publication_records().is_empty());
    d.delete_volume(&rk_csi_local::proto::DeleteVolumeRequest {
        volume_id: "v".into(),
        ..Default::default()
    })
    .unwrap();
}
