use std::os::fd::AsRawFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;

use rk_kubelet::runtime::Mount;

use crate::mount_spec_with_fd;

/// Node E2E `ContainerLogPath`: a `hostPath` targeting a legacy
/// `/var/log/containers/<pod>_<ns>_<container>-<id>.log` symlink resolves
/// on open (without `O_NOFOLLOW`) to the underlying regular CRI log file,
/// passes `mount_spec_with_fd` (`source_fd: true`, matching `(st_dev,
/// st_ino)`), and is adopted by `rustkube-rt`'s `adopt_passed_mount_source`
/// — while raw symlink fds (`O_NOFOLLOW`) and symlinked `subPath` entries
/// remain strictly refused.
#[test]
#[allow(clippy::too_many_lines)]
fn legacy_container_log_symlink_host_path_resolves_without_weakening_confinement() {
    let base = std::env::temp_dir().join(format!(
        "rk-kubelet-rt-legacy-log-link-{}",
        std::process::id()
    ));
    std::fs::remove_dir_all(&base).ok();
    let layout = rk_kubelet::LogLayout::from_pod_logs_dir(base.join("pods")).unwrap();
    let pod_dir = layout
        .pod_logs_dir
        .join("default_producer_uid-1")
        .join("app");
    std::fs::create_dir_all(&pod_dir).expect("pod log dir");
    let log_file = pod_dir.join("0.log");
    let expected = "2026-01-01T00:00:00Z stdout F legacy-log-ok\n";
    std::fs::write(&log_file, expected).expect("write cri log");
    let target_meta = std::fs::metadata(&log_file).expect("stat log");

    rk_kubelet::log_layout::create_legacy_container_log_symlink(
        &layout,
        "default",
        "producer",
        "uid-1",
        "app",
        "rustkube://k1234-0",
        0,
    )
    .expect("create legacy symlink");
    let legacy_path = layout
        .container_logs_dir
        .join("producer_default_app-k1234-0.log");

    // Exact `rk_projected::prepare_host_path` open (`O_PATH`, no `O_NOFOLLOW`,
    // `RESOLVE_NO_MAGICLINKS`): follows the legacy symlink to the regular log file.
    let resolved_fd = rustix::fs::openat2(
        rustix::fs::CWD,
        &legacy_path,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::NO_MAGICLINKS,
    )
    .expect("openat2 follows legacy log symlink");
    let m = Mount {
        host_path: legacy_path.clone(),
        root: Some(rk_kubelet::runtime::VolumeHandle::new(resolved_fd)),
        sub_path: String::new(),
        container_path: "/mnt/legacy.log".to_owned(),
        read_only: true,
        non_recursive_read_only: false,
        atomic_writer: false,
        kubelet_managed: false,
        create_missing_sub_path: false,
        is_host_path: true,
        propagation: Default::default(),
    };
    let (spec, passed_fd) =
        mount_spec_with_fd(&m).expect("legacy log symlink resolves to regular file");
    assert!(spec.source_fd && spec.host_path);
    assert_eq!(
        spec.root_identity,
        Some((target_meta.dev(), target_meta.ino()))
    );
    let launch_mount = rustkube_rt::launch::LaunchMount {
        source_root: PathBuf::from(&spec.source_root),
        sub_path: spec.sub_path.clone(),
        container_path: PathBuf::from(&spec.container_path),
        read_only: spec.read_only,
        non_recursive_read_only: spec.non_recursive_read_only,
        subpath_symlinks_beneath: spec.subpath_symlinks_beneath,
        root_identity: spec.root_identity,
        host_path: spec.host_path,
        propagation: spec.propagation,
        devices: spec.devices,
        source_fd: spec.source_fd,
    };
    let adopted = rustkube_rt::launch::adopt_passed_mount_source(&launch_mount, passed_fd)
        .expect("rustkube-rt adopts pinned regular log fd");
    let content = std::fs::read_to_string(format!("/proc/self/fd/{}", adopted.as_raw_fd()))
        .expect("read adopted log fd");
    assert_eq!(content, expected);

    // Confinement stays intact: a raw `O_PATH | O_NOFOLLOW` symlink fd is
    // still refused by `mount_spec_with_fd`.
    let raw_sym_fd = rustix::fs::open(
        &legacy_path,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .expect("open raw symlink");
    let bad_raw = Mount {
        host_path: legacy_path,
        root: Some(rk_kubelet::runtime::VolumeHandle::new(raw_sym_fd)),
        sub_path: String::new(),
        container_path: "/mnt/raw-link".to_owned(),
        read_only: true,
        non_recursive_read_only: false,
        atomic_writer: false,
        kubelet_managed: false,
        create_missing_sub_path: false,
        is_host_path: true,
        propagation: Default::default(),
    };
    assert!(
        mount_spec_with_fd(&bad_raw).is_err(),
        "raw symlink fd must still be rejected"
    );

    // And a symlinked `subPath` inside `container_logs_dir` is still refused.
    let ctr_dir_fd = rustix::fs::open(
        &layout.container_logs_dir,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .expect("open containers dir");
    let bad_sub = Mount {
        host_path: layout.container_logs_dir,
        root: Some(rk_kubelet::runtime::VolumeHandle::new(ctr_dir_fd)),
        sub_path: "producer_default_app-k1234-0.log".to_owned(),
        container_path: "/mnt/sub-link".to_owned(),
        read_only: true,
        non_recursive_read_only: false,
        atomic_writer: false,
        kubelet_managed: false,
        create_missing_sub_path: false,
        is_host_path: true,
        propagation: Default::default(),
    };
    assert!(
        mount_spec_with_fd(&bad_sub).is_err(),
        "symlinked subPath must still be rejected by RESOLVE_NO_SYMLINKS"
    );

    std::fs::remove_dir_all(&base).ok();
}
