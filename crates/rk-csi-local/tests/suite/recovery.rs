//! Crash recovery from persisted intent records.

use std::path::Path;
use std::sync::Arc;

use rk_csi_local::proto::{CreateSnapshotRequest, DeleteVolumeRequest, VolumeContentSource};
use rk_csi_local::state::StateStore;
use rk_csi_local::testing::FakeBtrfs;
use rk_csi_local::{
    AdoptedDeletePolicy, BackendSelection, CloneMethod, InodeId, LocalDriver, LocalDriverConfig,
    Origin, Phase, SnapshotRecord,
};
use rk_csi_node::Code;

use crate::common::{MIB, create, create_req, fingerprint, ino, local_path_dir, portable_config};

fn store(tmp: &Path) -> StateStore {
    StateStore::open(&tmp.join("storage/state")).unwrap()
}

fn snap_req(name: &str, src: &str) -> CreateSnapshotRequest {
    CreateSnapshotRequest {
        source_volume_id: src.into(),
        name: name.into(),
        ..CreateSnapshotRequest::default()
    }
}

/// An orphan directory carrying operator data.
fn orphan(p: &Path) {
    std::fs::create_dir_all(p).unwrap();
    std::fs::write(p.join("keep"), b"operator data").unwrap();
}

fn orphan_intact(p: &Path) {
    assert_eq!(std::fs::read(p.join("keep")).unwrap(), b"operator data");
}

fn configs(tmp: &Path) -> Vec<(LocalDriverConfig, Option<FakeBtrfs>)> {
    let portable = portable_config(&tmp.join("p"));
    let mut btrfs = portable_config(&tmp.join("b"));
    btrfs.backend = BackendSelection::Btrfs;
    vec![(portable, None), (btrfs, Some(FakeBtrfs::new()))]
}

fn open(c: &LocalDriverConfig, fake: Option<&FakeBtrfs>) -> LocalDriver {
    match fake {
        Some(f) => LocalDriver::open_with_runner(c.clone(), Arc::new(f.clone())).unwrap(),
        None => LocalDriver::open(c.clone()).unwrap(),
    }
}

#[test]
fn snapshot_onto_a_preexisting_orphan_never_deletes_it() {
    let tmp = tempfile::tempdir().unwrap();
    for (c, fake) in configs(tmp.path()) {
        let base = c.storage_root.parent().unwrap().to_path_buf();
        let d = open(&c, fake.as_ref());
        create(&d, "src", MIB);
        let dst = c.storage_root.join("snapshots/s1");
        orphan(&dst);
        // Immediate error: refused before any intent, nothing touched.
        let e = d.create_snapshot(&snap_req("s1", "src")).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(d.snapshot("s1").is_none());
        assert!(!c.storage_root.join("state/snapshots/s1.json").exists());
        orphan_intact(&dst);
        let src = d.volume("src").unwrap();
        drop(d);
        // Crash right after the intent (before anything was created): the
        // intent owns no inode, so recovery forgets it and deletes nothing.
        let mut intent = SnapshotRecord {
            id: "s1".into(),
            source_volume_id: "src".into(),
            path: dst.clone(),
            subvolume: fake.is_some(),
            method: CloneMethod::Copy,
            size_bytes: 0,
            created_unix: 0,
            created_nanos: 0,
            phase: Phase::Creating,
            identity: InodeId::default(),
            fsid: 0,
            staging: None,
            subvol_uuid: None,
        };
        store(&base).put_snapshot(&intent).unwrap();
        let d = open(&c, fake.as_ref());
        assert_eq!(d.recovery_report().rolled_back_snapshots, ["s1"]);
        orphan_intact(&dst);
        drop(d);
        // An intent naming a *different* inode (e.g. a stale record) is
        // never honoured: the cleanup stays pending, the orphan stays.
        intent.identity = src.identity;
        intent.fsid = src.fsid;
        store(&base).put_snapshot(&intent).unwrap();
        let d = open(&c, fake.as_ref());
        let pending = &d.recovery_report().pending_cleanups;
        assert_eq!(pending.len(), 1, "{pending:?}");
        assert_eq!(pending[0].0, "s1");
        orphan_intact(&dst);
        assert_eq!(d.snapshot("s1").unwrap().phase, Phase::Creating);
        let e = d.create_snapshot(&snap_req("s1", "src")).unwrap_err();
        assert_eq!(e.code(), Code::Aborted, "{e}");
        orphan_intact(&dst);
    }
}

#[test]
fn records_outside_the_current_layout_are_quarantined() {
    let tmp = tempfile::tempdir().unwrap();
    let c = portable_config(tmp.path());
    let d = LocalDriver::open(c.clone()).unwrap();
    create(&d, "v", MIB);
    let good = d.volume("v").unwrap();
    drop(d);
    // A record from an old storage root (e.g. a restored state dir) and
    // an adopted record pointing outside its local-path root.
    let foreign = tmp.path().join("old-root/volumes/stale");
    orphan(&foreign);
    let mut stale = good.clone();
    stale.id = "stale".into();
    stale.path = foreign.clone();
    stale.phase = Phase::Deleting;
    stale.identity = InodeId::of_path(&foreign).unwrap();
    let outside = tmp.path().join("elsewhere/pvc-x");
    orphan(&outside);
    let mut adopted = good.clone();
    adopted.id = "pvc-x".into();
    adopted.path = outside.clone();
    adopted.origin = Origin::LocalPath {
        root: c.local_path_roots[0].clone(),
        namespace: String::new(),
        pvc_name: String::new(),
    };
    adopted.phase = Phase::Deleting;
    let st = store(tmp.path());
    st.put_volume(&stale).unwrap();
    st.put_volume(&adopted).unwrap();
    // A record file renamed to another volume's name.
    let state = tmp.path().join("storage/state/volumes");
    let mut renamed = good;
    renamed.id = "other".into();
    std::fs::write(
        state.join("mismatch.json"),
        serde_json::to_vec(&renamed).unwrap(),
    )
    .unwrap();
    let d = LocalDriver::open(c).unwrap();
    let q = &d.recovery_report().quarantined;
    assert_eq!(q.len(), 3, "{q:?}");
    assert!(
        q.iter()
            .all(|(p, _)| p.starts_with(tmp.path().join("storage/state/quarantine")))
    );
    orphan_intact(&foreign);
    orphan_intact(&outside);
    assert!(d.volume("stale").is_none() && d.volume("pvc-x").is_none());
    assert!(d.volume("other").is_none() && d.volume("v").is_some());
    assert!(!state.join("stale.json").exists() && !state.join("mismatch.json").exists());
}

#[test]
fn a_swapped_directory_is_never_deleted() {
    let tmp = tempfile::tempdir().unwrap();
    let c = portable_config(tmp.path());
    let d = LocalDriver::open(c.clone()).unwrap();
    create(&d, "v", MIB);
    let p = d.volume("v").unwrap().path;
    // Someone moves the volume away and puts other data at its path.
    std::fs::rename(&p, p.with_file_name("v.moved")).unwrap();
    orphan(&p);
    let del = DeleteVolumeRequest {
        volume_id: "v".into(),
        ..DeleteVolumeRequest::default()
    };
    let e = d.delete_volume(&del).unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
    orphan_intact(&p);
    // The intent is kept (not forgotten, not retried destructively) …
    assert_eq!(d.volume("v").unwrap().phase, Phase::Deleting);
    assert_eq!(
        d.create_volume(&create_req("v", MIB)).unwrap_err().code(),
        Code::Aborted
    );
    drop(d);
    // … also across a restart.
    let d = LocalDriver::open(c).unwrap();
    assert_eq!(d.recovery_report().pending_cleanups.len(), 1);
    orphan_intact(&p);
    assert!(p.with_file_name("v.moved").is_dir());
    // Putting the real directory back lets the delete finish.
    std::fs::remove_dir_all(&p).unwrap();
    std::fs::rename(p.with_file_name("v.moved"), &p).unwrap();
    d.delete_volume(&del).unwrap();
    assert!(!p.exists() && d.volume("v").is_none());
}

#[test]
fn reboot_changed_st_dev_with_matching_persistent_identity_is_accepted() {
    let tmp = tempfile::tempdir().unwrap();
    let c = portable_config(tmp.path());
    let d = LocalDriver::open(c.clone()).unwrap();
    create(&d, "v", MIB);
    let rec = d.volume("v").unwrap();
    assert_ne!(rec.fsid, 0, "statvfs f_fsid of the test filesystem");
    drop(d);
    // After a reboot the anonymous st_dev differs; ino + fsid do not.
    let mut rebooted = rec.clone();
    rebooted.identity.dev ^= 0x5a5a;
    store(tmp.path()).put_volume(&rebooted).unwrap();
    let d = LocalDriver::open(c.clone()).unwrap();
    let r = d.recovery_report();
    assert_eq!(r.identities_refreshed, ["v"]);
    assert!(r.abnormal.is_empty(), "{:?}", r.abnormal);
    assert_eq!(
        d.volume("v").unwrap().identity,
        InodeId::of_path(&rec.path).unwrap()
    );
    drop(d);
    // A different inode (or a different filesystem) is not the volume.
    for (dev, ino_delta, fsid) in [(0, 1, rec.fsid), (0x5a5a, 0, rec.fsid ^ 1)] {
        let mut other = rec.clone();
        other.identity.dev ^= dev;
        other.identity.ino += ino_delta;
        other.fsid = fsid;
        store(tmp.path()).put_volume(&other).unwrap();
        let d = LocalDriver::open(c.clone()).unwrap();
        assert_eq!(d.recovery_report().abnormal.len(), 1);
        assert!(d.recovery_report().identities_refreshed.is_empty());
        let e = d
            .delete_volume(&DeleteVolumeRequest {
                volume_id: "v".into(),
                ..DeleteVolumeRequest::default()
            })
            .unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        assert!(rec.path.is_dir());
        drop(d);
        store(tmp.path()).put_volume(&rec).unwrap();
    }
}

#[test]
fn readonly_snapshot_left_by_a_creating_intent_is_rolled_back() {
    let tmp = tempfile::tempdir().unwrap();
    let fake = FakeBtrfs::new();
    let mut c = portable_config(tmp.path());
    c.backend = BackendSelection::Btrfs;
    let d = LocalDriver::open_with_runner(c.clone(), Arc::new(fake.clone())).unwrap();
    create(&d, "src", MIB);
    d.create_snapshot(&snap_req("s1", "src")).unwrap();
    let mut s = d.snapshot("s1").unwrap();
    assert!(s.subvolume && fake.is_readonly(&s.path));
    drop(d);
    // Crash after the kernel created the read-only snapshot.
    s.phase = Phase::Creating;
    store(tmp.path()).put_snapshot(&s).unwrap();
    // First restart: the delete fails (busy) → the intent is kept.
    fake.fail_next(
        &["property", "set", "-ts"],
        1,
        "ERROR: Device or resource busy",
    );
    let d = LocalDriver::open_with_runner(c.clone(), Arc::new(fake.clone())).unwrap();
    assert_eq!(d.recovery_report().pending_cleanups.len(), 1);
    assert_eq!(d.snapshot("s1").unwrap().phase, Phase::Creating);
    assert!(
        s.path.exists()
            || tmp
                .path()
                .join("storage/snapshots")
                .read_dir()
                .unwrap()
                .count()
                > 0
    );
    drop(d);
    // Second restart: the read-only subvolume is made writable through its
    // pinned fd first (an unlink walk into a read-only one would fail),
    // then removed anchored to that fd.
    fake.clear_calls();
    let d = LocalDriver::open_with_runner(c, Arc::new(fake.clone())).unwrap();
    assert_eq!(d.recovery_report().rolled_back_snapshots, ["s1"]);
    let pinned = format!("/proc/{}/fd/", std::process::id());
    assert!(
        fake.calls().iter().any(|c| c.len() == 6
            && c[..3] == ["property", "set", "-ts"]
            && c[3].starts_with(&pinned)
            && c[4..] == ["ro", "false"]),
        "{:?}",
        fake.calls()
    );
    assert!(!s.path.exists() && !fake.is_subvolume(&s.path));
    assert!(
        tmp.path()
            .join("storage/snapshots")
            .read_dir()
            .unwrap()
            .next()
            .is_none()
    );
    assert!(ino(&d.volume("src").unwrap().path).1 > 0);
}

#[test]
fn quota_enforcement_is_recorded_accurately_on_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let fake = FakeBtrfs::new();
    let mut c = portable_config(tmp.path());
    c.backend = BackendSelection::Btrfs;
    let d = LocalDriver::open_with_runner(c.clone(), Arc::new(fake.clone())).unwrap();
    create(&d, "q", MIB);
    assert!(d.volume("q").unwrap().quota_enforced);
    drop(d);
    // Restarted without quota privileges: the limit is advisory now.
    let unprivileged = FakeBtrfs::new();
    unprivileged.deny_quota("ERROR: quota command failed: Operation not permitted");
    let d = LocalDriver::open_with_runner(c, Arc::new(unprivileged)).unwrap();
    assert!(d.recovery_report().quotas_reapplied.is_empty());
    assert!(!d.volume("q").unwrap().quota_enforced);
}

#[test]
fn half_created_volume_is_rolled_back_and_retry_converges() {
    let tmp = tempfile::tempdir().unwrap();
    let c = portable_config(tmp.path());
    let d = LocalDriver::open(c.clone()).unwrap();
    create(&d, "pvc-c", MIB);
    let mut rec = d.volume("pvc-c").unwrap();
    drop(d);
    // Simulate a crash after the intent + storage, before the final record.
    rec.phase = Phase::Creating;
    let store = StateStore::open(&tmp.path().join("storage/state")).unwrap();
    store.put_volume(&rec).unwrap();
    std::fs::write(rec.path.join("partial"), b"x").unwrap();
    let d = LocalDriver::open(c).unwrap();
    assert_eq!(d.recovery_report().rolled_back_volumes, ["pvc-c"]);
    assert!(d.volume("pvc-c").is_none() && !rec.path.exists());
    // The CO's retry recreates it cleanly.
    create(&d, "pvc-c", MIB);
    assert!(
        d.volume("pvc-c")
            .unwrap()
            .path
            .read_dir()
            .unwrap()
            .next()
            .is_none()
    );
}

#[test]
fn half_deleted_volume_and_snapshot_are_finished() {
    let tmp = tempfile::tempdir().unwrap();
    let c = portable_config(tmp.path());
    let d = LocalDriver::open(c.clone()).unwrap();
    create(&d, "pvc-d", MIB);
    d.create_snapshot(&CreateSnapshotRequest {
        source_volume_id: "pvc-d".into(),
        name: "snap-d".into(),
        ..CreateSnapshotRequest::default()
    })
    .unwrap();
    let mut v = d.volume("pvc-d").unwrap();
    let mut s = d.snapshot("snap-d").unwrap();
    drop(d);
    let store = StateStore::open(&tmp.path().join("storage/state")).unwrap();
    v.phase = Phase::Deleting;
    s.phase = Phase::Deleting;
    store.put_volume(&v).unwrap();
    store.put_snapshot(&s).unwrap();
    let d = LocalDriver::open(c).unwrap();
    let r = d.recovery_report();
    assert_eq!(r.completed_volume_deletes, ["pvc-d"]);
    assert_eq!(r.completed_snapshot_deletes, ["snap-d"]);
    assert!(!v.path.exists() && !s.path.exists());
    assert!(d.volume("pvc-d").is_none() && d.snapshot("snap-d").is_none());
}

#[test]
fn half_created_snapshot_rolled_back_and_orphans_reported_not_deleted() {
    let tmp = tempfile::tempdir().unwrap();
    let c = portable_config(tmp.path());
    let d = LocalDriver::open(c.clone()).unwrap();
    create(&d, "pvc-s", MIB);
    d.create_snapshot(&CreateSnapshotRequest {
        source_volume_id: "pvc-s".into(),
        name: "snap-s".into(),
        ..CreateSnapshotRequest::default()
    })
    .unwrap();
    let mut s = d.snapshot("snap-s").unwrap();
    drop(d);
    s.phase = Phase::Creating;
    StateStore::open(&tmp.path().join("storage/state"))
        .unwrap()
        .put_snapshot(&s)
        .unwrap();
    let orphan = tmp.path().join("storage/volumes/unknown");
    std::fs::create_dir(&orphan).unwrap();
    std::fs::write(orphan.join("keep"), b"operator data").unwrap();
    let d = LocalDriver::open(c).unwrap();
    let r = d.recovery_report();
    assert_eq!(r.rolled_back_snapshots, ["snap-s"]);
    assert!(!s.path.exists());
    assert_eq!(r.orphans.len(), 1);
    assert!(r.orphans[0].ends_with("volumes/unknown"));
    assert_eq!(
        std::fs::read(orphan.join("keep")).unwrap(),
        b"operator data"
    );
    // Provisioning never clobbers an orphan of the same name.
    let e = d
        .create_volume(&crate::common::create_req("unknown", MIB))
        .unwrap_err();
    assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
    assert!(orphan.join("keep").exists());
}

#[test]
fn quotas_are_reapplied_after_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let fake = FakeBtrfs::new();
    let mut c = portable_config(tmp.path());
    c.backend = BackendSelection::Btrfs;
    let d = LocalDriver::open_with_runner(c.clone(), Arc::new(fake.clone())).unwrap();
    create(&d, "pvc-q", 3 * MIB);
    let p = d.volume("pvc-q").unwrap().path;
    drop(d);
    fake.clear_calls();
    let d = LocalDriver::open_with_runner(c.clone(), Arc::new(fake.clone())).unwrap();
    assert_eq!(d.recovery_report().quotas_reapplied, ["pvc-q"]);
    // Astra R6 P1-2 (b): re-applied through `/proc/<pid>/fd/<n>` of the
    // very fd the identity + subvolume UUID were verified on (kept open
    // until the CLI exited), never by re-resolving the recorded path.
    let limits: Vec<Vec<String>> = fake
        .calls()
        .into_iter()
        .filter(|c| c.starts_with(&["qgroup".into(), "limit".into()]))
        .collect();
    assert_eq!(limits.len(), 1, "{limits:?}");
    assert_eq!(limits[0][2], "3145728");
    assert!(
        limits[0][3].starts_with(&format!("/proc/{}/fd/", std::process::id())),
        "{limits:?}"
    );
    assert_eq!(fake.subvol_info_calls(), vec![p.clone()]);
    assert_eq!(fake.limit(&p), Some(3 * MIB));
    let rec = d.volume("pvc-q").unwrap();
    assert!(rec.quota_enforced && rec.subvolume);
    drop(d);
    // A replacement subvolume at the path never receives the limit.
    fake.replace_subvolume_in_place(&p);
    fake.clear_calls();
    let d = LocalDriver::open_with_runner(c, Arc::new(fake.clone())).unwrap();
    assert!(d.recovery_report().quotas_reapplied.is_empty());
    assert!(
        d.recovery_report()
            .abnormal
            .iter()
            .any(|(id, why)| id == "pvc-q" && why.contains("UUID")),
        "{:?}",
        d.recovery_report()
    );
    assert!(
        !fake
            .calls()
            .iter()
            .any(|c| c.starts_with(&["qgroup".into(), "limit".into()])),
        "{:?}",
        fake.calls()
    );
}

#[test]
fn torn_and_corrupt_records_do_not_block_startup() {
    let tmp = tempfile::tempdir().unwrap();
    let c = portable_config(tmp.path());
    let d = LocalDriver::open(c.clone()).unwrap();
    create(&d, "ok", MIB);
    drop(d);
    let state = tmp.path().join("storage/state/volumes");
    std::fs::write(state.join(".torn.json.tmp"), b"{\"id\":").unwrap();
    std::fs::write(state.join("corrupt.json"), b"garbage").unwrap();
    let d = LocalDriver::open(c).unwrap();
    assert_eq!(d.recovery_report().recovered_volumes, ["ok"]);
    assert_eq!(d.recovery_report().corrupt_records.len(), 1);
    assert!(!state.join(".torn.json.tmp").exists());
}

#[test]
fn overlapping_records_are_all_quarantined_and_never_replayed() {
    let tmp = tempfile::tempdir().unwrap();
    let mut c = portable_config(tmp.path());
    c.adopted_delete_policy = AdoptedDeletePolicy::Delete;
    let lp = c.local_path_roots[0].canonicalize().unwrap();
    let dir = local_path_dir(&lp, "pvc-a", "ns", "a");
    let d = LocalDriver::open(c.clone()).unwrap();
    d.adopt_local_path("pvc-a", &dir, 0).unwrap();
    let a = d.volume("pvc-a").unwrap();
    drop(d);
    // A second record claiming the same directory whose Delete-policy
    // delete was interrupted, and a third claiming a nested directory.
    let mut b = a.clone();
    b.id = "pvc-b".into();
    b.phase = Phase::Deleting;
    store(tmp.path()).put_volume(&b).unwrap();
    let mut n = a.clone();
    n.id = "pvc-n".into();
    n.path = dir.join("sub");
    (n.identity.dev, n.identity.ino) = ino(&n.path);
    store(tmp.path()).put_volume(&n).unwrap();
    let before = fingerprint(&dir);
    let d = LocalDriver::open(c.clone()).unwrap();
    let r = d.recovery_report();
    // Every conflicting record is quarantined; none is replayed.
    assert_eq!(r.quarantined.len(), 3, "{:?}", r.quarantined);
    assert!(r.completed_volume_deletes.is_empty(), "{r:?}");
    assert!(r.pending_cleanups.is_empty(), "{r:?}");
    let mut flagged: Vec<&str> = r.abnormal.iter().map(|(id, _)| id.as_str()).collect();
    flagged.sort_unstable();
    assert_eq!(flagged, ["pvc-a", "pvc-b", "pvc-n"]);
    assert!(d.volumes().is_empty());
    assert_eq!(fingerprint(&dir), before);
    for id in ["pvc-a", "pvc-b", "pvc-n"] {
        assert!(
            !c.storage_root
                .join(format!("state/volumes/{id}.json"))
                .exists()
        );
    }
    drop(d);
    // Quarantined records stay out of every later start.
    let d = LocalDriver::open(c).unwrap();
    assert!(d.recovery_report().quarantined.is_empty());
    assert!(d.volumes().is_empty());
    assert_eq!(fingerprint(&dir), before);
}

/// Moves the (ready) snapshot `rec` back into a fresh staging directory
/// and rewrites its record as the `Creating` intent persisted right
/// before the rename: what a crash between claiming the staged snapshot
/// and installing it leaves behind.
fn crash_staged(base: &Path, rec: &SnapshotRecord, installed: bool) -> SnapshotRecord {
    let stage = ".rk-new-s-0123456789abcdef";
    let staged_dir = rec.path.with_file_name(stage);
    std::fs::create_dir(&staged_dir).unwrap();
    if !installed {
        std::fs::rename(&rec.path, staged_dir.join("d")).unwrap();
    }
    let mut intent = rec.clone();
    intent.phase = Phase::Creating;
    intent.staging = Some(stage.into());
    store(base).put_snapshot(&intent).unwrap();
    intent
}

#[test]
fn crash_between_staging_and_install_cleans_only_the_recorded_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    for (c, fake) in configs(tmp.path()) {
        let base = c.storage_root.parent().unwrap().to_path_buf();
        let snaps = c.storage_root.join("snapshots");
        let only_snapshots = |want: &[&str]| {
            let mut names: Vec<String> = std::fs::read_dir(&snaps)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            assert_eq!(names, want);
        };
        let d = open(&c, fake.as_ref());
        create(&d, "src", MIB);
        drop(d);
        for installed in [false, true] {
            let d = open(&c, fake.as_ref());
            d.create_snapshot(&snap_req("s1", "src")).unwrap();
            let rec = d.snapshot("s1").unwrap();
            drop(d);
            // Crash: the staged snapshot (still in staging, or already
            // renamed into place) is recorded, but never became Ready.
            crash_staged(&base, &rec, installed);
            let d = open(&c, fake.as_ref());
            assert_eq!(
                d.recovery_report().rolled_back_snapshots,
                ["s1"],
                "installed={installed}"
            );
            assert!(d.recovery_report().pending_cleanups.is_empty());
            only_snapshots(&[]);
            assert!(d.snapshot("s1").is_none());
            if let Some(f) = &fake {
                assert!(!f.is_subvolume(&rec.path));
            }
        }
        // A *foreign* directory swapped in at the final path (ours moved
        // away) is never deleted; the intent is rolled back without it.
        let d = open(&c, fake.as_ref());
        d.create_snapshot(&snap_req("s1", "src")).unwrap();
        let rec = d.snapshot("s1").unwrap();
        drop(d);
        crash_staged(&base, &rec, true);
        std::fs::rename(&rec.path, base.join("moved-away")).unwrap();
        orphan(&rec.path);
        let d = open(&c, fake.as_ref());
        assert_eq!(d.recovery_report().rolled_back_snapshots, ["s1"]);
        orphan_intact(&rec.path);
        only_snapshots(&["s1"]);
        drop(d);
        std::fs::remove_dir_all(&rec.path).unwrap();
        // A foreign directory planted *in* the staging directory is never
        // deleted either: the cleanup stays pending.
        let d = open(&c, fake.as_ref());
        d.create_snapshot(&snap_req("s1", "src")).unwrap();
        let rec = d.snapshot("s1").unwrap();
        drop(d);
        crash_staged(&base, &rec, false);
        let staged = snaps.join(".rk-new-s-0123456789abcdef/d");
        std::fs::rename(&staged, base.join("moved-away-2")).unwrap();
        orphan(&staged);
        let d = open(&c, fake.as_ref());
        let pending = &d.recovery_report().pending_cleanups;
        assert_eq!(pending.len(), 1, "{pending:?}");
        orphan_intact(&staged);
        assert_eq!(d.snapshot("s1").unwrap().phase, Phase::Creating);
        // The pending staging directory is accounted for, not an orphan.
        assert!(
            !d.recovery_report()
                .orphans
                .iter()
                .any(|o| o.ends_with(".rk-new-s-0123456789abcdef")),
            "{:?}",
            d.recovery_report().orphans
        );
    }
}

#[test]
fn ready_snapshot_without_identity_is_quarantined_and_never_restored() {
    let tmp = tempfile::tempdir().unwrap();
    for (c, fake) in configs(tmp.path()) {
        let base = c.storage_root.parent().unwrap().to_path_buf();
        let d = open(&c, fake.as_ref());
        create(&d, "src", MIB);
        d.create_snapshot(&snap_req("s1", "src")).unwrap();
        let mut rec = d.snapshot("s1").unwrap();
        drop(d);
        // A Ready record that proves nothing about the directory at its
        // path (e.g. tampered / restored state, or a foreign directory).
        rec.identity = InodeId::default();
        rec.fsid = 0;
        store(&base).put_snapshot(&rec).unwrap();
        let d = open(&c, fake.as_ref());
        let q = &d.recovery_report().quarantined;
        assert_eq!(q.len(), 1, "{q:?}");
        assert!(q[0].1.contains("no recorded identity"), "{q:?}");
        assert!(d.snapshot("s1").is_none());
        let mut req = create_req("r", MIB);
        req.volume_content_source = Some(VolumeContentSource::snapshot("s1"));
        let e = d.create_volume(&req).unwrap_err();
        assert_eq!(e.code(), Code::NotFound, "{e}");
        assert!(d.volume("r").is_none());
        // The directory itself is left for the operator.
        assert!(rec.path.is_dir());
    }
}

/// The two-records-one-directory set-up of the overlap test: `pvc-a`
/// (Ready, adopted) and `pvc-b` (an interrupted Delete-policy delete of
/// the same directory). Returns the directory.
fn conflicting_pair(c: &LocalDriverConfig) -> std::path::PathBuf {
    let lp = c.local_path_roots[0].canonicalize().unwrap();
    let dir = local_path_dir(&lp, "pvc-a", "ns", "a");
    let mut first = c.clone();
    first.adopt_local_path_on_start = false;
    let d = LocalDriver::open(first).unwrap();
    d.adopt_local_path("pvc-a", &dir, 0).unwrap();
    let mut b = d.volume("pvc-a").unwrap();
    drop(d);
    b.id = "pvc-b".into();
    b.phase = Phase::Deleting;
    let base = c.storage_root.parent().unwrap();
    store(base).put_volume(&b).unwrap();
    dir
}

fn conflict_files(c: &LocalDriverConfig) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(c.storage_root.join("state/conflicts"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect()
}

/// P1-5 (a): the conflict record is durable *before* anything is
/// quarantined, so a crash mid-quarantine that leaves only the `Deleting`
/// record behind never replays it against the shared data.
#[test]
fn crash_mid_quarantine_never_replays_a_lone_deleting_record() {
    let tmp = tempfile::tempdir().unwrap();
    let mut c = portable_config(tmp.path());
    c.adopted_delete_policy = AdoptedDeletePolicy::Delete;
    let dir = conflicting_pair(&c);
    let before = fingerprint(&dir);
    let d = LocalDriver::open(c.clone()).unwrap();
    let r = d.recovery_report();
    assert_eq!(r.quarantined.len(), 2, "{r:?}");
    assert_eq!(r.conflict_records.len(), 1, "{r:?}");
    let files = conflict_files(&c);
    assert_eq!(files, r.conflict_records);
    let rec: rk_csi_local::state::ConflictRecord =
        serde_json::from_slice(&std::fs::read(&files[0]).unwrap()).unwrap();
    let mut ids = rec.volume_ids.clone();
    ids.sort();
    assert_eq!(ids, ["pvc-a", "pvc-b"]);
    assert!(rec.paths.iter().all(|p| *p == dir), "{rec:?}");
    drop(d);
    // Simulated crash mid-quarantine: the Deleting record never made it
    // into quarantine/ (the worst case: only it remains).
    let q = c.storage_root.join("state/quarantine");
    let b = std::fs::read_dir(&q)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with("pvc-b.json"))
        .unwrap();
    std::fs::rename(&b, c.storage_root.join("state/volumes/pvc-b.json")).unwrap();
    let d = LocalDriver::open(c.clone()).unwrap();
    let r = d.recovery_report();
    assert!(r.completed_volume_deletes.is_empty(), "{r:?}");
    assert!(r.pending_cleanups.is_empty(), "{r:?}");
    assert_eq!(r.quarantined.len(), 1, "{r:?}");
    assert!(r.quarantined[0].1.contains("conflict record"), "{r:?}");
    // Already covered: no second conflict record.
    assert!(r.conflict_records.is_empty(), "{r:?}");
    assert!(d.volumes().is_empty());
    assert_eq!(fingerprint(&dir), before);
}

/// P1-5 (b): the default start-up local-path scan (and every other
/// adoption path) never re-adopts a directory a conflict record covers,
/// until an operator removes the record.
#[test]
fn quarantined_directory_is_never_re_adopted() {
    let tmp = tempfile::tempdir().unwrap();
    let mut c = portable_config(tmp.path());
    c.adopted_delete_policy = AdoptedDeletePolicy::Delete;
    c.adopt_local_path_on_start = true;
    let dir = conflicting_pair(&c);
    let before = fingerprint(&dir);
    for _ in 0..2 {
        let d = LocalDriver::open(c.clone()).unwrap();
        let r = d.recovery_report();
        assert!(r.adopted.is_empty(), "{r:?}");
        assert!(d.volumes().is_empty());
        assert!(d.adopt_all_local_path().unwrap().is_empty());
        for id in ["pvc-a", "pvc-z"] {
            let e = d.adopt_local_path(id, &dir, 0).unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
            assert!(e.message().contains("conflict record"), "{e}");
        }
        assert_eq!(fingerprint(&dir), before);
    }
    // The operator resolved the conflict and removed the record.
    for f in conflict_files(&c) {
        std::fs::remove_file(f).unwrap();
    }
    let d = LocalDriver::open(c).unwrap();
    assert_eq!(d.recovery_report().adopted, ["pvc-a"]);
}

/// P1-2: a publication whose target cannot be inspected conclusively at
/// start-up (`EACCES`) keeps its deletion guard: `DeleteVolume` is refused.
#[test]
fn inconclusive_target_inspection_keeps_the_deletion_guard() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let tmp = tempfile::tempdir().unwrap();
    if std::fs::metadata(tmp.path()).unwrap().uid() == 0 {
        eprintln!("SKIP: root bypasses directory permissions");
        return;
    }
    let base = tmp.path().canonicalize().unwrap();
    let c = portable_config(&base);
    let d = LocalDriver::open(c.clone()).unwrap();
    create(&d, "v", MIB);
    let k = base.join("kubelet");
    let (staging, target) = (k.join("v/globalmount"), k.join("pod/v"));
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(k.join("pod")).unwrap();
    let ctx = std::collections::BTreeMap::new();
    d.node_stage_volume(&crate::common::stage_req("v", &staging, &ctx))
        .unwrap();
    d.node_publish_volume(&crate::common::publish_req("v", &staging, &target, &ctx))
        .unwrap();
    let published = d.publications();
    assert_eq!(published.len(), 2);
    drop(d);
    // The kubelet directory becomes unsearchable: lstat of both targets
    // fails with EACCES — not proof that anything was unpublished.
    std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o000)).unwrap();
    let reopened = LocalDriver::open(c.clone());
    std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o755)).unwrap();
    let d = reopened.unwrap();
    let r = d.recovery_report();
    assert_eq!(r.inconclusive_publications.len(), 2, "{r:?}");
    assert!(r.stale_publications.is_empty(), "{r:?}");
    assert_eq!(d.publications(), published);
    let e = d
        .delete_volume(&DeleteVolumeRequest {
            volume_id: "v".into(),
            ..DeleteVolumeRequest::default()
        })
        .unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
    assert!(d.volume("v").is_some());
    // The guard was persisted, not just kept in memory.
    drop(d);
    let d = LocalDriver::open(c).unwrap();
    assert_eq!(d.recovery_report().publications.len(), 2);
    assert!(d.volume("v").unwrap().path.is_dir());
}

/// P1-6: a rollback that crashed after renaming the installed entry to
/// its tombstone (final name gone, `Creating` intent still on disk), or
/// after moving it into its private trash slot, is finished by the next
/// start — the tombstone / slot is located by its deterministic name,
/// verified against the intent's identity and removed *before* the intent
/// (and its reservation) is released.
#[test]
fn rollback_crash_after_tombstoning_the_installed_entry_is_finished() {
    use rk_csi_local::state::tombstone_name;
    use rk_csi_local::storage::{TRASH_DIR, TRASH_ENTRY};
    use std::os::unix::fs::DirBuilderExt;
    let tmp = tempfile::tempdir().unwrap();
    for (c, fake) in configs(tmp.path()) {
        let base = c.storage_root.parent().unwrap().to_path_buf();
        let vols = c.storage_root.join("volumes");
        for (id, in_slot, phase) in [
            ("t1", false, Phase::Creating),
            ("t2", true, Phase::Creating),
            ("t3", true, Phase::Deleting),
        ] {
            let d = open(&c, fake.as_ref());
            create(&d, id, MIB);
            let mut rec = d.volume(id).unwrap();
            drop(d);
            std::fs::write(rec.path.join("data"), b"half-rolled-back").unwrap();
            let tomb = tombstone_name('v', id);
            let moved = if in_slot {
                let slot = c.storage_root.join(TRASH_DIR).join(&tomb);
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&slot)
                    .unwrap();
                slot.join(TRASH_ENTRY)
            } else {
                vols.join(&tomb)
            };
            std::fs::rename(&rec.path, &moved).unwrap();
            rec.phase = phase;
            if phase == Phase::Creating {
                rec.staging = Some(".rk-new-v-0123456789abcdef".into());
            }
            store(&base).put_volume(&rec).unwrap();
            let d = open(&c, fake.as_ref());
            let r = d.recovery_report();
            assert!(r.pending_cleanups.is_empty(), "{id}: {r:?}");
            if phase == Phase::Creating {
                assert_eq!(r.rolled_back_volumes, [id], "{r:?}");
            } else {
                assert_eq!(r.completed_volume_deletes, [id], "{r:?}");
            }
            assert!(!moved.exists(), "{id}: {} survived", moved.display());
            assert!(!c.storage_root.join(TRASH_DIR).join(&tomb).exists());
            assert!(d.volume(id).is_none());
            let left: Vec<_> = std::fs::read_dir(&vols)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert!(left.is_empty(), "{left:?}");
        }
    }
}

/// Astra R5 P1-2 (b): the crash replay of a `Deleting` intent verifies the
/// subvolume UUID of a tombstoned or trash-slotted entry through the
/// pinned fd before emptying it: a replacement subvolume (same `(st_dev,
/// st_ino)` and `f_fsid`, new UUID) or a record without a UUID is never
/// removed — the intent stays pending and the data is untouched.
#[test]
fn deleting_replay_refuses_tombstone_or_trash_subvolume_without_matching_uuid() {
    use rk_csi_local::state::tombstone_name;
    use rk_csi_local::storage::{TRASH_DIR, TRASH_ENTRY};
    use std::os::unix::fs::DirBuilderExt;
    for in_slot in [false, true] {
        for missing in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let fake = FakeBtrfs::new();
            let mut c = portable_config(tmp.path());
            c.backend = BackendSelection::Btrfs;
            let d = open(&c, Some(&fake));
            create(&d, "z", MIB);
            let mut rec = d.volume("z").unwrap();
            drop(d);
            assert!(rec.subvolume && rec.subvol_uuid.is_some(), "{rec:?}");
            std::fs::write(rec.path.join("data"), b"half-deleted").unwrap();
            let tomb = tombstone_name('v', "z");
            let moved = if in_slot {
                let slot = c.storage_root.join(TRASH_DIR).join(&tomb);
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&slot)
                    .unwrap();
                slot.join(TRASH_ENTRY)
            } else {
                c.storage_root.join("volumes").join(&tomb)
            };
            std::fs::rename(&rec.path, &moved).unwrap();
            if missing {
                rec.subvol_uuid = None;
            } else {
                fake.replace_subvolume_in_place(&moved);
            }
            assert!(fake.is_subvolume(&moved));
            rec.phase = Phase::Deleting;
            store(tmp.path()).put_volume(&rec).unwrap();
            for _restart in 0..2 {
                let d = open(&c, Some(&fake));
                let r = d.recovery_report();
                assert_eq!(r.pending_cleanups.len(), 1, "{r:?}");
                assert!(r.completed_volume_deletes.is_empty(), "{r:?}");
                assert_eq!(
                    std::fs::read(moved.join("data")).unwrap(),
                    b"half-deleted",
                    "slot {in_slot}, missing {missing}"
                );
                assert!(fake.is_subvolume(&moved));
                assert_eq!(d.volume("z").unwrap().phase, Phase::Deleting);
            }
        }
    }
}

/// P1-6: a *foreign* directory at the tombstone name is never removed and
/// keeps the intent (and its reservation) pending.
#[test]
fn foreign_tombstone_keeps_the_rollback_pending() {
    use rk_csi_local::state::tombstone_name;
    let tmp = tempfile::tempdir().unwrap();
    let c = portable_config(tmp.path());
    let base = c.storage_root.parent().unwrap().to_path_buf();
    let d = LocalDriver::open(c.clone()).unwrap();
    create(&d, "f", MIB);
    let mut rec = d.volume("f").unwrap();
    drop(d);
    let tomb = c
        .storage_root
        .join("volumes")
        .join(tombstone_name('v', "f"));
    std::fs::rename(&rec.path, base.join("ours-moved-away")).unwrap();
    orphan(&tomb);
    rec.phase = Phase::Creating;
    rec.staging = Some(".rk-new-v-0123456789abcdef".into());
    store(&base).put_volume(&rec).unwrap();
    let d = LocalDriver::open(c).unwrap();
    assert_eq!(d.recovery_report().pending_cleanups.len(), 1);
    orphan_intact(&tomb);
    assert_eq!(d.volume("f").unwrap().phase, Phase::Creating);
}

/// Astra R4 P1-5 (a): a `state/conflicts/` directory that cannot be read
/// completely fails start-up (fail closed) instead of loading an empty
/// conflict set and replaying the lone `Deleting` record it guards.
#[test]
fn unreadable_conflicts_dir_fails_recovery_instead_of_replaying_deletes() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let tmp = tempfile::tempdir().unwrap();
    if std::fs::metadata(tmp.path()).unwrap().uid() == 0 {
        eprintln!("SKIP: root bypasses directory permissions");
        return;
    }
    let mut c = portable_config(tmp.path());
    c.adopted_delete_policy = AdoptedDeletePolicy::Delete;
    let dir = conflicting_pair(&c);
    let before = fingerprint(&dir);
    drop(LocalDriver::open(c.clone()).unwrap());
    assert_eq!(conflict_files(&c).len(), 1);
    // Crash mid-quarantine: only the Deleting record is left to replay.
    let q = c.storage_root.join("state/quarantine");
    let b = std::fs::read_dir(&q)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with("pvc-b.json"))
        .unwrap();
    std::fs::rename(&b, c.storage_root.join("state/volumes/pvc-b.json")).unwrap();
    let conflicts = c.storage_root.join("state/conflicts");
    std::fs::set_permissions(&conflicts, std::fs::Permissions::from_mode(0o300)).unwrap();
    let opened = LocalDriver::open(c.clone());
    std::fs::set_permissions(&conflicts, std::fs::Permissions::from_mode(0o755)).unwrap();
    let e = opened.unwrap_err();
    assert!(e.message().contains("conflicts"), "{e}");
    assert_eq!(fingerprint(&dir), before, "nothing was replayed");
    assert!(c.storage_root.join("state/volumes/pvc-b.json").is_file());
    // Readable again: the conflict record quarantines the lone record.
    let d = LocalDriver::open(c).unwrap();
    let r = d.recovery_report();
    assert!(r.completed_volume_deletes.is_empty(), "{r:?}");
    assert_eq!(r.quarantined.len(), 1, "{r:?}");
    assert_eq!(fingerprint(&dir), before);
}

/// Astra R4 P1-5 (b): `CreateVolume` of an id (or of an id whose
/// provisioned directory) a persisted conflict record covers fails with
/// `FAILED_PRECONDITION` before any capacity is reserved or storage is
/// created — with and without local-path PVC parameters.
#[test]
fn create_volume_of_a_conflicted_id_fails_before_provisioning() {
    use rk_csi_local::state::{ClaimedIdentity, ConflictRecord};
    let tmp = tempfile::tempdir().unwrap();
    let mut c = portable_config(tmp.path());
    c.pool_capacity_bytes = Some(4 * MIB);
    let dir = conflicting_pair(&c);
    let base = c.storage_root.parent().unwrap().to_path_buf();
    let vols = c.storage_root.canonicalize().unwrap().join("volumes");
    // A second record covering a provisioned directory by path only.
    store(&base)
        .put_conflict(&ConflictRecord {
            volume_ids: vec!["other".into()],
            paths: vec![vols.join("pvc-p")],
            identities: vec![ClaimedIdentity {
                identity: InodeId { dev: 1, ino: 2 },
                fsid: 0,
            }],
            reasons: vec!["test".into()],
            created_unix: 1,
        })
        .unwrap();
    let before = fingerprint(&dir);
    let d = LocalDriver::open(c.clone()).unwrap();
    assert!(d.volumes().is_empty());
    let mut with_pvc = create_req("pvc-a", MIB);
    with_pvc
        .parameters
        .insert("csi.storage.k8s.io/pvc/namespace".into(), "ns".into());
    with_pvc
        .parameters
        .insert("csi.storage.k8s.io/pvc/name".into(), "a".into());
    for req in [
        create_req("pvc-a", MIB),
        create_req("pvc-b", MIB),
        with_pvc,
        create_req("pvc-p", MIB),
    ] {
        let e = d.create_volume(&req).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{}: {e}", req.name);
        assert!(e.message().contains("conflict record"), "{e}");
        assert!(d.volume(&req.name).is_none());
    }
    // Nothing was provisioned: no directory, no staging entry; the
    // pool is still whole.
    assert_eq!(std::fs::read_dir(&vols).unwrap().count(), 0, "{vols:?}");
    assert_eq!(fingerprint(&dir), before);
    create(&d, "pvc-ok", 4 * MIB);
}

/// Astra R6 P1-1 (b)/(c): a btrfs snapshot whose recorded subvolume UUID is
/// missing (legacy record) or no longer the live one (a replacement
/// subvolume reproducing `(fsid, ino)` after a remount) is flagged abnormal
/// at start-up (never backfilled) and refused by restore
/// (`CreateVolume` from it), by `DeleteSnapshot` and by the crash replay of
/// its `Deleting` intent — at the live path and at its tombstone: the data
/// is never touched.
#[test]
fn snapshot_restore_delete_and_replay_require_the_recorded_subvol_uuid() {
    use rk_csi_local::state::tombstone_name;
    for missing in [false, true] {
        for tombstoned in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let fake = FakeBtrfs::new();
            let mut c = portable_config(tmp.path());
            c.backend = BackendSelection::Btrfs;
            let d = open(&c, Some(&fake));
            create(&d, "src", MIB);
            std::fs::write(d.volume("src").unwrap().path.join("data"), b"snap").unwrap();
            d.create_snapshot(&snap_req("s1", "src")).unwrap();
            let mut rec = d.snapshot("s1").unwrap();
            assert!(rec.subvolume && rec.subvol_uuid.is_some(), "{rec:?}");
            let sp = rec.path.clone();
            drop(d);
            if missing {
                rec.subvol_uuid = None;
                store(tmp.path()).put_snapshot(&rec).unwrap();
            } else {
                fake.replace_subvolume_in_place(&sp);
            }
            let d = open(&c, Some(&fake));
            let r = d.recovery_report();
            assert!(
                r.abnormal.iter().any(|(id, _)| id == "s1"),
                "missing {missing}: {r:?}"
            );
            assert_eq!(d.snapshot("s1").unwrap().subvol_uuid, rec.subvol_uuid);
            // Restore refused before anything is created.
            let e = d
                .create_volume(&{
                    let mut q = create_req("r", MIB);
                    q.volume_content_source = Some(VolumeContentSource::snapshot("s1"));
                    q
                })
                .unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "missing {missing}: {e}");
            assert!(d.volume("r").is_none());
            assert!(!c.storage_root.join("volumes/r").exists());
            // DeleteSnapshot refused; the intent is kept, the data intact.
            let e = d
                .delete_snapshot(&rk_csi_local::proto::DeleteSnapshotRequest {
                    snapshot_id: "s1".into(),
                    ..Default::default()
                })
                .unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "missing {missing}: {e}");
            assert_eq!(d.snapshot("s1").unwrap().phase, Phase::Deleting);
            assert_eq!(std::fs::read(sp.join("data")).unwrap(), b"snap");
            drop(d);
            // Crash replay of the `Deleting` intent (at the live path, or
            // after a crash right after tombstoning) never removes it.
            let at = if tombstoned {
                let tomb = c
                    .storage_root
                    .join("snapshots")
                    .join(tombstone_name('s', "s1"));
                std::fs::rename(&sp, &tomb).unwrap();
                tomb
            } else {
                sp.clone()
            };
            for _restart in 0..2 {
                let d = open(&c, Some(&fake));
                let r = d.recovery_report();
                assert_eq!(r.pending_cleanups.len(), 1, "{r:?}");
                assert_eq!(r.pending_cleanups[0].0, "s1");
                assert!(r.completed_snapshot_deletes.is_empty(), "{r:?}");
                assert_eq!(d.snapshot("s1").unwrap().phase, Phase::Deleting);
                assert_eq!(
                    std::fs::read(at.join("data")).unwrap(),
                    b"snap",
                    "missing {missing}, tombstoned {tombstoned}"
                );
                assert!(fake.is_subvolume(&at));
            }
        }
    }
}

/// Astra R7 P1-3: a snapshot recovery flags abnormal — its recorded
/// subvolume UUID is missing (legacy record) or no longer the live one (a
/// replacement subvolume reproducing `(fsid, ino)` after a remount) — is
/// never reported ready: `ListSnapshots` returns `ready_to_use: false` for
/// it (a healthy snapshot stays ready) and an idempotent `CreateSnapshot`
/// retry fails `FAILED_PRECONDITION` instead of claiming a usable snapshot.
#[test]
fn abnormal_snapshots_are_never_reported_ready_to_use() {
    use rk_csi_local::proto::ListSnapshotsRequest;
    for missing in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let fake = FakeBtrfs::new();
        let mut c = portable_config(tmp.path());
        c.backend = BackendSelection::Btrfs;
        let d = open(&c, Some(&fake));
        create(&d, "src", MIB);
        for s in ["s1", "s2"] {
            let snap = d.create_snapshot(&snap_req(s, "src")).unwrap();
            assert!(snap.snapshot.unwrap().ready_to_use);
        }
        let mut rec = d.snapshot("s1").unwrap();
        assert!(rec.subvolume && rec.subvol_uuid.is_some(), "{rec:?}");
        drop(d);
        if missing {
            rec.subvol_uuid = None;
            store(tmp.path()).put_snapshot(&rec).unwrap();
        } else {
            fake.replace_subvolume_in_place(&rec.path);
        }
        for _restart in 0..2 {
            let d = open(&c, Some(&fake));
            let r = d.recovery_report();
            assert!(
                r.abnormal.iter().any(|(id, _)| id == "s1"),
                "missing {missing}: {r:?}"
            );
            assert!(!r.abnormal.iter().any(|(id, _)| id == "s2"), "{r:?}");
            let ready: Vec<(String, bool)> = d
                .list_snapshots(&ListSnapshotsRequest::default())
                .unwrap()
                .entries
                .into_iter()
                .map(|e| {
                    let s = e.snapshot.unwrap();
                    (s.snapshot_id, s.ready_to_use)
                })
                .collect();
            assert_eq!(
                ready,
                [("s1".to_owned(), false), ("s2".to_owned(), true)],
                "missing {missing}"
            );
            let by_id = d
                .list_snapshots(&ListSnapshotsRequest {
                    snapshot_id: "s1".into(),
                    ..ListSnapshotsRequest::default()
                })
                .unwrap();
            assert!(!by_id.entries[0].snapshot.as_ref().unwrap().ready_to_use);
            // Idempotent retry of the abnormal snapshot: refused.
            let e = d.create_snapshot(&snap_req("s1", "src")).unwrap_err();
            assert_eq!(e.code(), Code::FailedPrecondition, "missing {missing}: {e}");
            assert!(e.message().contains("abnormal"), "{e}");
            // Nothing changed: still Ready on record, data untouched.
            assert_eq!(d.snapshot("s1").unwrap().phase, Phase::Ready);
            assert!(fake.is_subvolume(&rec.path));
            // The healthy snapshot's retry still succeeds, ready.
            let ok = d.create_snapshot(&snap_req("s2", "src")).unwrap();
            assert!(ok.snapshot.unwrap().ready_to_use);
        }
    }
}
