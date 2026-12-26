//! Pod deletion of [`HostVolumeManager`] during an NFS server outage.

use std::time::Duration;

use super::shutdown_plan_tests::{FakeMounts, SECRET, payload};
use super::*;
use crate::volumes_nfs_teardown::fake::FakeNfs;

/// An NFS server outage keeps the pod directory and the NFS mount, still
/// releases the pod's other volumes, and never reaches the lazy detach.
/// Once the server is back the same teardown completes.
#[test]
fn nfs_outage_keeps_the_pod_directory_until_the_server_returns() {
    let root = std::env::temp_dir().join(format!("rk-kubelet-nfsdown-{}", std::process::id()));
    let _fresh = std::fs::remove_dir_all(&root).is_err();
    let mut mgr = HostVolumeManager::new(&root, false);
    let host = Arc::new(FakeNfs::default());
    mgr.nfs = NfsTeardown::with_host(host.clone(), Duration::from_millis(50));
    let uid = "pod-nfs";
    let pod = root.join("pods").join(uid);
    let base = pod.join("volumes");
    mgr.setup(uid, &[payload("secret", SECRET)]).expect("setup");
    std::fs::create_dir(base.join("nfs-vol")).expect("mkdir nfs-vol");
    std::fs::create_dir(pod.join(NFS_MARKERS_DIR)).expect("mkdir markers");
    std::fs::write(pod.join(NFS_MARKERS_DIR).join("nfs-vol"), b"").expect("marker");
    // Listed in both tables: the lazy detach would find it.
    let mounts = FakeMounts::default();
    mounts.mount(base.join("nfs-vol"));
    mounts.mount(base.join(SECRET));
    host.mount("nfs-vol", 7);
    host.set_down(true);

    for _ in 0..2 {
        let e = mgr
            .teardown_counted_with(&mounts, uid)
            .expect_err("server is down");
        assert!(e.to_string().contains("does not respond"), "{e}");
        assert!(base.join("nfs-vol").is_dir(), "volume directory kept");
        assert!(!mounts.mounted(&base.join(SECRET)), "secret released");
    }
    assert_eq!(host.calls(), (1, 0));

    host.set_down(false);
    mgr.nfs = NfsTeardown::with_host(host, Duration::from_secs(30));
    assert_eq!(
        mgr.teardown_counted_with(&mounts, uid).expect("teardown"),
        (2, 1)
    );
    assert!(!pod.exists());
    assert!(
        mounts.mounted(&base.join("nfs-vol")),
        "never detached lazily"
    );
    let _c = std::fs::remove_dir_all(&root).is_err();
}
