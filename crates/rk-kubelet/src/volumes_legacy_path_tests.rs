use super::*;

#[test]
fn existing_volume_root_reopens_the_translated_kubelet_directory() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let mgr = HostVolumeManager::new(tmp.path(), false);
    let logical = "/var/lib/kubelet/plugins/volume-restart-test";
    let actual = tmp.path().join("csi/plugins/volume-restart-test");
    assert!(
        mgr.existing_volume_root("uid", "source", Some(logical))
            .unwrap()
            .is_none()
    );
    assert!(!actual.exists());
    std::fs::create_dir_all(&actual).unwrap();
    let original = std::fs::metadata(&actual).unwrap();
    let (path, handle) = mgr
        .existing_volume_root("uid", "source", Some(logical))
        .unwrap()
        .expect("reopen the mapped volume after a restart");
    assert_eq!(path, actual);
    std::fs::rename(&actual, tmp.path().join("old")).unwrap();
    std::fs::create_dir(&actual).unwrap();
    let pin = rk_mount::rustix::fs::fstat(&handle).unwrap();
    assert_eq!(pin.st_ino, original.ino());
    assert_ne!(pin.st_ino, std::fs::metadata(&actual).unwrap().ino());
    let (direct, _) = mgr
        .existing_volume_root("uid", "source", actual.to_str())
        .unwrap()
        .expect("already physical paths retain their location");
    assert_eq!(direct, actual);
}

#[test]
fn legacy_kubelet_host_paths_map_to_the_data_dir_layout() {
    let mgr = HostVolumeManager::new(Path::new("/data/kubelet"), false);
    assert_eq!(
        mgr.host_path_for("/var/lib/kubelet/plugins_registry"),
        Path::new("/data/kubelet/plugins_registry")
    );
    assert_eq!(
        mgr.host_path_for("/var/lib/kubelet/pod-resources/kubelet.sock"),
        Path::new("/data/kubelet/pod-resources/kubelet.sock")
    );
    assert_eq!(
        mgr.host_path_for("/var/lib/kubelet/plugins/csi-mock/csi.sock"),
        Path::new("/data/kubelet/csi/plugins/csi-mock/csi.sock")
    );
    assert_eq!(
        mgr.host_path_for("/var/lib/kubelet/plugins/kubernetes.io/csi"),
        Path::new("/data/kubelet/csi/plugins/kubernetes.io/csi")
    );
    assert_eq!(
        mgr.host_path_for("/var/lib/kubelet/pods/uid/volumes"),
        Path::new("/data/kubelet/csi/pods/uid/volumes")
    );
    assert_eq!(
        mgr.host_path_for("/var/lib/kubelet/csi/volumes"),
        Path::new("/data/kubelet/csi/volumes")
    );
    assert_eq!(
        mgr.host_path_for("/data/kubelet/plugins/seaweedfs/csi.sock"),
        Path::new("/data/kubelet/plugins/seaweedfs/csi.sock")
    );
    assert_eq!(mgr.host_path_for("/dev"), Path::new("/dev"));
}

#[test]
fn non_internal_kubelet_host_paths_stay_literal() {
    let mgr = HostVolumeManager::new(Path::new("/data/kubelet"), false);
    // Upstream e2e mount-propagation hostPath: must remain in the host
    // mount namespace, not be redirected into the server data dir.
    assert_eq!(
        mgr.host_path_for("/var/lib/kubelet/mount-propagation-1234"),
        Path::new("/var/lib/kubelet/mount-propagation-1234")
    );
    assert_eq!(
        mgr.host_path_for("/var/lib/kubelet/plugins-extra/x"),
        Path::new("/var/lib/kubelet/plugins-extra/x")
    );
}
