//! DO NOT LAND: F-324 r8 negative control (R7-6) on r7b, root-gated.

use super::*;

#[cfg(test)]
fn as_root(test: &str) -> bool {
    if rustix::process::geteuid().is_root() {
        return true;
    }
    assert!(
        std::env::var_os("RK_REQUIRE_PRIVILEGED").is_none(),
        "{test}: RK_REQUIRE_PRIVILEGED is set but this is not root"
    );
    eprintln!("{test}: skipped (set RK_REQUIRE_PRIVILEGED=1 and run as root)");
    false
}

/// R7-6: the cgroup walk crosses a same-device mount at a parent's child
/// `pod-a`: its external directories become removal targets.
#[test]
fn nc_r7_6_root_a_mount_below_a_cgroup_parent_is_walked() {
    if !as_root("nc_r7_6_root_a_mount_below_a_cgroup_parent_is_walked") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let parent = tmp.path().join("rustkube-agent");
    std::fs::create_dir_all(parent.join("pod-a")).unwrap();
    let ext = tmp.path().join("ext");
    std::fs::create_dir_all(ext.join("empty")).unwrap();
    rustix::mount::mount_bind(&ext, &parent.join("pod-a")).unwrap();
    let mut out = Vec::new();
    walk_dirs(&parent, &mut out);
    drop(rustix::mount::unmount(
        &parent.join("pod-a"),
        rustix::mount::UnmountFlags::DETACH,
    ));
    assert!(
        !out.contains(&parent.join("pod-a/empty")),
        "R7-6 DEFECT: the cgroup walk crossed the mount at {}: {out:?}",
        parent.join("pod-a").display()
    );
}
