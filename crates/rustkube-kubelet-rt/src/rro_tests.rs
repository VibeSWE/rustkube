//! Tests for `Mount::non_recursive_read_only` forwarding and validation across
//! `rustkube-kubelet-rt` (`mount_spec`, `mount_spec_with_fd`, `prepare_mounts`,
//! and runtime handler capability reporting).

use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use rk_kubelet::ErrorKind;
use rk_kubelet::runtime::{Mount, PodRuntime, VolumeHandle};
use rustkube_rt::api::MountSpec;

use crate::{
    RtPodRuntime, RtRuntimeConfig, is_native_handler, mount_spec, mount_spec_with_fd,
    mount_spec_with_fd_as, prepare_mounts,
};

fn pin_dir(p: &Path) -> VolumeHandle {
    let fd = rustix::fs::open(
        p,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .expect("pin dir");
    VolumeHandle::new(fd)
}

fn temp_dir(tag: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!(
        "rk-krt-rro-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).expect("mkdir");
    d
}

fn base_mount(dir: &Path, dst: &str, read_only: bool, non_recursive_read_only: bool) -> Mount {
    Mount {
        host_path: dir.to_path_buf(),
        root: Some(pin_dir(dir)),
        sub_path: String::new(),
        container_path: dst.to_owned(),
        read_only,
        non_recursive_read_only,
        atomic_writer: false,
        kubelet_managed: true,
        create_missing_sub_path: false,
        is_host_path: false,
        propagation: rk_mount::MountPropagation::None,
    }
}

#[test]
fn mount_spec_propagates_non_recursive_read_only_for_path_and_passed_fd_mounts() {
    let root = temp_dir("prop");
    let vol = root.join("pods/u1/volumes/mnt");
    let host = root.join("host");
    let csi = root.join("csi-pub");
    std::fs::create_dir_all(&vol).unwrap();
    std::fs::create_dir_all(&host).unwrap();
    std::fs::create_dir_all(&csi).unwrap();

    // 1. Volume under `--volume-root` (`source_fd: false`): recursive RO vs non-recursive RO.
    let m_rro = base_mount(&vol, "/mnt-rro", true, false);
    let (s_rro, fd_rro) = mount_spec_with_fd(&m_rro).expect("rro");
    assert!(s_rro.read_only && !s_rro.non_recursive_read_only && !s_rro.source_fd);
    assert!(fd_rro.is_none());

    let m_non_rro = base_mount(&vol, "/mnt-ro", true, true);
    let (s_non_rro, fd_non_rro) = mount_spec_with_fd(&m_non_rro).expect("non-rro");
    assert!(s_non_rro.read_only && s_non_rro.non_recursive_read_only && !s_non_rro.source_fd);
    assert!(fd_non_rro.is_none());

    // 2. Passed-fd `hostPath` (`source_fd: true`): both recursive RO and non-recursive RO.
    let mut hp_rro = base_mount(&host, "/hp-rro", true, false);
    hp_rro.is_host_path = true;
    hp_rro.kubelet_managed = false;
    let (s_hp_rro, fd_hp_rro) = mount_spec_with_fd(&hp_rro).expect("hp rro");
    assert!(
        s_hp_rro.read_only
            && !s_hp_rro.non_recursive_read_only
            && s_hp_rro.source_fd
            && s_hp_rro.host_path
    );
    assert!(fd_hp_rro.as_ref().is_some_and(|f| f.as_raw_fd() >= 0));

    let mut hp_non_rro = base_mount(&host, "/hp-ro", true, true);
    hp_non_rro.is_host_path = true;
    hp_non_rro.kubelet_managed = false;
    let (s_hp_non_rro, fd_hp_non_rro) = mount_spec_with_fd(&hp_non_rro).expect("hp non-rro");
    assert!(
        s_hp_non_rro.read_only
            && s_hp_non_rro.non_recursive_read_only
            && s_hp_non_rro.source_fd
            && s_hp_non_rro.host_path
    );
    assert!(fd_hp_non_rro.is_some());

    // 3. Passed-fd CSI publish outside `--volume-root` (`pass_fd: true, host_path: false`).
    let csi_m = base_mount(&csi, "/csi-ro", true, true);
    let (s_csi, fd_csi) = mount_spec_with_fd_as(&csi_m, true).expect("csi non-rro");
    assert!(
        s_csi.read_only && s_csi.non_recursive_read_only && s_csi.source_fd && !s_csi.host_path
    );
    assert!(fd_csi.is_some());

    // 4. `prepare_mounts` batch preserves each mount's policy cleanly.
    let (specs, fds): (Vec<MountSpec>, _) = prepare_mounts(
        Some(&root.join("pods")),
        &[m_rro, m_non_rro, hp_rro, hp_non_rro],
    )
    .expect("prepare_mounts");
    assert_eq!(fds.len(), 2);
    let summary: Vec<(&str, bool, bool, bool)> = specs
        .iter()
        .map(|s| {
            (
                s.container_path.as_str(),
                s.read_only,
                s.non_recursive_read_only,
                s.source_fd,
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            ("/mnt-rro", true, false, false),
            ("/mnt-ro", true, true, false),
            ("/hp-rro", true, false, true),
            ("/hp-ro", true, true, true),
        ]
    );

    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn mount_spec_rejects_non_recursive_read_only_on_writable_mount() {
    let dir = temp_dir("invalid");
    let bad = base_mount(&dir, "/bad", false, true);
    let e = mount_spec(&bad).expect_err("writable + non_recursive_read_only must fail");
    assert_eq!(e.kind(), ErrorKind::Config);
    let mut bad_hp = bad;
    bad_hp.is_host_path = true;
    let e = mount_spec_with_fd(&bad_hp).expect_err("hostPath writable + non_recursive_read_only");
    assert_eq!(e.kind(), ErrorKind::Config);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn native_handler_reports_recursive_read_only_support() {
    assert!(is_native_handler(""));
    assert!(is_native_handler("test-handler"));
    assert!(!is_native_handler("kata"));
    // Compile-time check that `RtPodRuntime` implements the trait method.
    let _check: fn(&RtPodRuntime, &str) -> bool =
        PodRuntime::supports_recursive_read_only_for_handler;
    let _cfg = RtRuntimeConfig::default();
}
