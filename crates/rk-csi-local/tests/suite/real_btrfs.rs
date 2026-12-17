//! Real btrfs kernel coverage: subvolumes, read-only snapshots, writable
//! restores, `FICLONE` reflinks and (as root) qgroup `max_rfer` enforcement.
//!
//! Gated on a btrfs-backed scratch directory: `RK_CSI_LOCAL_BTRFS_DIR`, else
//! `$TMPDIR` / `$HOME/.cache` when they are on btrfs. With
//! `RK_REQUIRE_BTRFS=1` a missing btrfs fails instead of skipping (and
//! `RK_REQUIRE_BTRFS_QUOTA=1` likewise for qgroups), so gated runs can never
//! be vacuous.

#![allow(clippy::cast_possible_truncation)]
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use rk_csi_local::proto::{CreateSnapshotRequest, DeleteSnapshotRequest, DeleteVolumeRequest};
use rk_csi_local::storage::is_btrfs;
use rk_csi_local::{BackendKind, BackendSelection, CloneMethod, LocalDriver, QuotaMode};
use rk_csi_node::csi::CapacityRange;

use crate::common::{MIB, create, create_req, local_path_dir};

fn btrfs_scratch(test: &str) -> Option<tempfile::TempDir> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = std::env::var_os("RK_CSI_LOCAL_BTRFS_DIR") {
        candidates.push(p.into());
    }
    candidates.push(std::env::temp_dir());
    if let Some(h) = std::env::var_os("HOME") {
        candidates.push(PathBuf::from(h).join(".cache"));
    }
    for c in candidates {
        if std::fs::create_dir_all(&c).is_ok() && is_btrfs(&c) {
            if let Ok(t) = tempfile::Builder::new()
                .prefix("rk-csi-local-")
                .tempdir_in(&c)
            {
                eprintln!("[{test}] real btrfs scratch: {}", t.path().display());
                return Some(t);
            }
        }
    }
    // Fail closed: a run that demands btrfs (or btrfs qgroups, which imply
    // btrfs) must never pass vacuously by skipping.
    for var in ["RK_REQUIRE_BTRFS", "RK_REQUIRE_BTRFS_QUOTA"] {
        assert!(
            std::env::var(var).as_deref() != Ok("1"),
            "[{test}] {var}=1 but no btrfs-backed scratch directory was found"
        );
    }
    eprintln!("[{test}] SKIP: no btrfs-backed scratch directory (set RK_CSI_LOCAL_BTRFS_DIR)");
    None
}

fn driver(tmp: &std::path::Path) -> LocalDriver {
    let mut c = crate::common::portable_config(tmp);
    c.backend = BackendSelection::Auto;
    LocalDriver::open(c).unwrap()
}

#[test]
fn real_btrfs_subvolumes_snapshots_restores_and_reflinks() {
    let Some(tmp) = btrfs_scratch("real_btrfs_subvolumes") else {
        return;
    };
    if std::process::Command::new("btrfs")
        .arg("--version")
        .output()
        .is_err()
    {
        assert!(
            std::env::var("RK_REQUIRE_BTRFS").as_deref() != Ok("1"),
            "btrfs CLI missing"
        );
        eprintln!("SKIP: btrfs-progs not installed");
        return;
    }
    let d = driver(tmp.path());
    assert_eq!(d.backend_kind(), BackendKind::Btrfs);
    eprintln!("quota mode: {:?}", d.quota_mode());
    create(&d, "vol", MIB);
    let rec = d.volume("vol").unwrap();
    assert!(rec.subvolume);
    // A real subvolume root.
    assert_eq!(
        std::fs::metadata(&rec.path).unwrap().ino(),
        rk_csi_local::btrfs::BTRFS_SUBVOL_ROOT_INO
    );
    std::fs::write(rec.path.join("data"), b"v1").unwrap();

    d.create_snapshot(&CreateSnapshotRequest {
        source_volume_id: "vol".into(),
        name: "snap".into(),
        ..CreateSnapshotRequest::default()
    })
    .unwrap();
    let sn = d.snapshot("snap").unwrap();
    assert_eq!(sn.method, CloneMethod::BtrfsSnapshot);
    assert!(sn.subvolume);
    // Astra R6 P1-1: the snapshot's recorded subvolume UUID is the one the
    // kernel reports for it (read unprivileged through a pinned fd).
    let kernel_uuid = {
        use std::os::fd::AsFd;
        let f = std::fs::File::open(&sn.path).unwrap();
        rk_csi_local::btrfs::subvolume_info_of_fd(f.as_fd())
            .unwrap()
            .uuid
    };
    assert_eq!(sn.subvol_uuid.as_deref(), Some(kernel_uuid.as_str()));
    assert_ne!(sn.subvol_uuid, rec.subvol_uuid);
    // Kernel-enforced read-only snapshot.
    let e = std::fs::write(sn.path.join("data"), b"tamper").unwrap_err();
    assert_eq!(e.raw_os_error(), Some(30), "expected EROFS, got {e}");
    std::fs::write(rec.path.join("data"), b"v2").unwrap();

    let mut r = create_req("restored", MIB);
    r.volume_content_source = Some(rk_csi_local::proto::VolumeContentSource::snapshot("snap"));
    d.create_volume(&r).unwrap();
    let restored = d.volume("restored").unwrap();
    assert!(restored.subvolume);
    assert_eq!(
        std::fs::metadata(&restored.path).unwrap().ino(),
        rk_csi_local::btrfs::BTRFS_SUBVOL_ROOT_INO
    );
    assert_eq!(std::fs::read(restored.path.join("data")).unwrap(), b"v1");
    std::fs::write(restored.path.join("data"), b"restored").unwrap();
    assert_eq!(std::fs::read(sn.path.join("data")).unwrap(), b"v1");
    assert_eq!(std::fs::read(rec.path.join("data")).unwrap(), b"v2");

    // Adopted local-path directory (plain dir, not a subvolume): FICLONE.
    let lp = d.config().local_path_roots[0].canonicalize().unwrap();
    let dir = local_path_dir(&lp, "pvc-r", "default", "x");
    d.adopt_local_path("pvc-r", &dir, 0).unwrap();
    d.create_snapshot(&CreateSnapshotRequest {
        source_volume_id: "pvc-r".into(),
        name: "snap-r".into(),
        ..CreateSnapshotRequest::default()
    })
    .unwrap();
    let snr = d.snapshot("snap-r").unwrap();
    assert_eq!(snr.method, CloneMethod::Reflink, "btrfs supports FICLONE");
    // The reflinked snapshot is sealed read-only by the kernel too.
    let e = std::fs::write(snr.path.join("db.sqlite"), b"tamper").unwrap_err();
    assert_eq!(e.raw_os_error(), Some(30), "expected EROFS, got {e}");
    // CoW isolation: a restore shares extents yet diverges independently.
    let mut r = create_req("restored-r", MIB);
    r.volume_content_source = Some(rk_csi_local::proto::VolumeContentSource::snapshot("snap-r"));
    d.create_volume(&r).unwrap();
    let rr = d.volume("restored-r").unwrap().path;
    assert_eq!(
        std::fs::read(rr.join("db.sqlite")).unwrap(),
        vec![7u8; 64 * 1024]
    );
    std::fs::write(rr.join("db.sqlite"), b"cow").unwrap();
    assert_eq!(
        std::fs::read(dir.join("db.sqlite")).unwrap(),
        vec![7u8; 64 * 1024]
    );
    assert_eq!(
        std::fs::read(snr.path.join("db.sqlite")).unwrap(),
        vec![7u8; 64 * 1024]
    );

    // Teardown works unprivileged too (rmdir of empty subvolumes).
    for s in ["snap", "snap-r"] {
        d.delete_snapshot(&DeleteSnapshotRequest {
            snapshot_id: s.into(),
            ..DeleteSnapshotRequest::default()
        })
        .unwrap();
    }
    for v in ["vol", "restored", "restored-r"] {
        d.delete_volume(&DeleteVolumeRequest {
            volume_id: v.into(),
            ..DeleteVolumeRequest::default()
        })
        .unwrap();
    }
    assert!(!sn.path.exists() && !rec.path.exists() && !restored.path.exists());
}

/// P1-7 on a real kernel: `BTRFS_IOC_GET_SUBVOL_INFO` works through held
/// fds without privileges and positively proves `snapshot.parent_uuid ==
/// source.uuid` for the driver's snapshots and restores (which already
/// refuse to install without that proof); the recorded subvolume UUID is
/// the live one.
#[test]
fn real_btrfs_subvol_info_ioctl_proves_parent_uuid_unprivileged() {
    use std::os::fd::AsFd;
    let Some(tmp) = btrfs_scratch("real_btrfs_subvol_info") else {
        return;
    };
    if std::process::Command::new("btrfs")
        .arg("--version")
        .output()
        .is_err()
    {
        assert!(
            std::env::var("RK_REQUIRE_BTRFS").as_deref() != Ok("1"),
            "btrfs CLI missing"
        );
        eprintln!("SKIP: btrfs-progs not installed");
        return;
    }
    eprintln!(
        "euid-owned scratch uid={}",
        std::fs::metadata(tmp.path()).unwrap().uid()
    );
    let d = driver(tmp.path());
    assert_eq!(d.backend_kind(), BackendKind::Btrfs);
    create(&d, "vol", MIB);
    let vol = d.volume("vol").unwrap();
    d.create_snapshot(&CreateSnapshotRequest {
        source_volume_id: "vol".into(),
        name: "snap".into(),
        ..CreateSnapshotRequest::default()
    })
    .unwrap();
    let snap = d.snapshot("snap").unwrap();
    assert_eq!(snap.method, CloneMethod::BtrfsSnapshot);
    let mut r = create_req("restored", MIB);
    r.volume_content_source = Some(rk_csi_local::proto::VolumeContentSource::snapshot("snap"));
    d.create_volume(&r).unwrap();
    let mut c = create_req("clone", MIB);
    c.volume_content_source = Some(rk_csi_local::proto::VolumeContentSource::volume("vol"));
    d.create_volume(&c).unwrap();
    let info = |p: &std::path::Path| {
        let f = std::fs::File::open(p).unwrap();
        rk_csi_local::btrfs::subvolume_info_of_fd(f.as_fd()).unwrap()
    };
    let (vi, si) = (info(&vol.path), info(&snap.path));
    let ri = info(&d.volume("restored").unwrap().path);
    let ci = info(&d.volume("clone").unwrap().path);
    eprintln!("vol={vi:?} snap={si:?} restored={ri:?} clone={ci:?}");
    assert_eq!(vol.subvol_uuid.as_deref(), Some(vi.uuid.as_str()));
    assert_eq!(si.parent_uuid.as_deref(), Some(vi.uuid.as_str()));
    assert_eq!(ri.parent_uuid.as_deref(), Some(si.uuid.as_str()));
    assert_eq!(ci.parent_uuid.as_deref(), Some(vi.uuid.as_str()));
    assert_eq!(
        d.volume("restored").unwrap().subvol_uuid.as_deref(),
        Some(ri.uuid.as_str())
    );
    let uuids = [&vi.uuid, &si.uuid, &ri.uuid, &ci.uuid];
    for (i, a) in uuids.iter().enumerate() {
        assert_eq!(a.len(), 36, "{a}");
        assert!(uuids.iter().skip(i + 1).all(|b| b != a), "{uuids:?}");
    }
    // A plain directory inside a subvolume is never reported as one.
    let plain = vol.path.join("plain");
    std::fs::create_dir(&plain).unwrap();
    let f = std::fs::File::open(&plain).unwrap();
    assert!(rk_csi_local::btrfs::subvolume_info_of_fd(f.as_fd()).is_err());
    drop(f);
    // Teardown through the private trash slots works on real btrfs too.
    d.delete_snapshot(&DeleteSnapshotRequest {
        snapshot_id: "snap".into(),
        ..DeleteSnapshotRequest::default()
    })
    .unwrap();
    for v in ["vol", "restored", "clone"] {
        d.delete_volume(&DeleteVolumeRequest {
            volume_id: v.into(),
            ..DeleteVolumeRequest::default()
        })
        .unwrap();
    }
    assert!(!vol.path.exists() && !snap.path.exists());
    let trash = d
        .config()
        .storage_root
        .join(rk_csi_local::storage::TRASH_DIR);
    assert_eq!(std::fs::read_dir(trash).unwrap().count(), 0);
}

#[test]
fn real_btrfs_qgroup_quota_is_enforced_and_expandable() {
    let Some(tmp) = btrfs_scratch("real_btrfs_qgroup") else {
        return;
    };
    let d = driver(tmp.path());
    if d.quota_mode() != QuotaMode::Enforced {
        assert!(
            std::env::var("RK_REQUIRE_BTRFS_QUOTA").as_deref() != Ok("1"),
            "RK_REQUIRE_BTRFS_QUOTA=1 but quotas are {:?}",
            d.quota_mode()
        );
        eprintln!(
            "SKIP: btrfs qgroups not enforceable here: {:?}",
            d.quota_mode()
        );
        return;
    }
    create(&d, "q", 4 * MIB);
    let p = d.volume("q").unwrap().path;
    let write = |name: &str, mib: usize| -> std::io::Result<()> {
        let mut f = std::fs::File::create(p.join(name))?;
        // Use deterministic incompressible bytes so btrfs mounts with
        // `compress=zstd` still allocate physical extents against the qgroup.
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut chunk = vec![0u8; MIB as usize];
        for _ in 0..mib {
            for word in chunk.chunks_exact_mut(8) {
                state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                word.copy_from_slice(&(z ^ (z >> 31)).to_le_bytes());
            }
            f.write_all(&chunk)?;
            f.sync_data()?;
        }
        Ok(())
    };
    let e = write("big", 16).unwrap_err();
    assert_eq!(e.raw_os_error(), Some(122), "expected EDQUOT, got {e}");
    std::fs::remove_file(p.join("big")).unwrap();
    // Wait for the qgroup accounting of the freed extents to settle.
    drop(std::process::Command::new("sync").status());
    d.controller_expand_volume(&rk_csi_local::proto::ControllerExpandVolumeRequest {
        volume_id: "q".into(),
        capacity_range: Some(CapacityRange {
            required_bytes: 64 << 20,
            limit_bytes: 0,
        }),
        ..Default::default()
    })
    .unwrap();
    write("big", 16).unwrap();
    // Delete: `btrfs subvolume delete` + the level-0 qgroup is destroyed.
    let subvol_id =
        rk_csi_local::Btrfs::new(std::sync::Arc::new(rk_csi_local::SystemRunner), "btrfs")
            .qgroup_show(&p)
            .unwrap()
            .subvol_id;
    d.delete_volume(&DeleteVolumeRequest {
        volume_id: "q".into(),
        ..DeleteVolumeRequest::default()
    })
    .unwrap();
    assert!(!p.exists());
    let out = std::process::Command::new("btrfs")
        .args(["qgroup", "show", "-f"])
        .arg(tmp.path())
        .output()
        .unwrap();
    let listing = String::from_utf8_lossy(&out.stdout);
    assert!(
        !listing
            .lines()
            .any(|l| l.split_whitespace().next() == Some(&format!("0/{subvol_id}"))),
        "qgroup 0/{subvol_id} survived: {listing}"
    );
}

#[test]
fn real_btrfs_readonly_snapshot_from_a_creating_intent_is_rolled_back() {
    let Some(tmp) = btrfs_scratch("real_btrfs_ro_rollback") else {
        return;
    };
    let c = {
        let mut c = crate::common::portable_config(tmp.path());
        c.backend = BackendSelection::Auto;
        c
    };
    let d = LocalDriver::open(c.clone()).unwrap();
    if d.backend_kind() != BackendKind::Btrfs {
        assert!(
            std::env::var("RK_REQUIRE_BTRFS").as_deref() != Ok("1"),
            "RK_REQUIRE_BTRFS=1 but the btrfs backend is unavailable"
        );
        eprintln!("SKIP: btrfs backend unavailable");
        return;
    }
    create(&d, "src", MIB);
    std::fs::write(d.volume("src").unwrap().path.join("data"), b"v1").unwrap();
    d.create_snapshot(&CreateSnapshotRequest {
        source_volume_id: "src".into(),
        name: "ro".into(),
        ..CreateSnapshotRequest::default()
    })
    .unwrap();
    let mut sn = d.snapshot("ro").unwrap();
    assert!(sn.subvolume);
    let e = std::fs::write(sn.path.join("data"), b"x").unwrap_err();
    assert_eq!(e.raw_os_error(), Some(30), "expected EROFS, got {e}");
    drop(d);
    // Crash after the kernel created the read-only snapshot, before Ready.
    sn.phase = rk_csi_local::Phase::Creating;
    rk_csi_local::state::StateStore::open(&tmp.path().join("storage/state"))
        .unwrap()
        .put_snapshot(&sn)
        .unwrap();
    let d = LocalDriver::open(c).unwrap();
    let r = d.recovery_report();
    assert_eq!(r.rolled_back_snapshots, ["ro"], "{r:?}");
    assert!(r.pending_cleanups.is_empty(), "{r:?}");
    assert!(!sn.path.exists());
    assert!(
        tmp.path()
            .join("storage/snapshots")
            .read_dir()
            .unwrap()
            .next()
            .is_none()
    );
    assert_eq!(
        std::fs::read(d.volume("src").unwrap().path.join("data")).unwrap(),
        b"v1"
    );
}
