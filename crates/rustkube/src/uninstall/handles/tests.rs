//! F-324 U5 (R7-5, R7-6): the handles, on real directories, fds and
//! `/proc/self/mountinfo`. The bind-mount cases are root-gated (the root
//! CI job runs them in a private mount namespace).

use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};

use super::super::exec;
use super::super::{Layout, Step};
use super::{Handles, check_mount, mount_ids, subdirs};

fn mountinfo() -> String {
    std::fs::read_to_string("/proc/self/mountinfo").unwrap()
}

fn open(roots: &[&Path]) -> Handles {
    let roots: Vec<PathBuf> = roots.iter().map(|p| p.to_path_buf()).collect();
    Handles::open(&roots, &mountinfo()).unwrap()
}

/// [`exec::execute`] (plan → pins → [`crate::testhook`] `u5-plan-act` →
/// act) of `steps` through `h`.
fn act(h: &Handles, steps: &[Step]) -> Vec<Result<(), String>> {
    let mut sink = Vec::new();
    let pins = h.pin_plan(&Layout::default(), steps, &mountinfo());
    exec::execute(h, &pins, &Layout::default(), steps, &mut sink, true)
}

fn touch(p: &Path) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, b"x").unwrap();
}

/// Root-gated: `true` as root; otherwise skipped, or a failure under
/// `RK_REQUIRE_PRIVILEGED` (the root CI job). `#[cfg(test)]` marks it a
/// gate helper for `scripts/root-gated-tests.py`.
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

fn bind(src: &Path, dst: &Path) {
    rustix::mount::mount_bind(src, dst).unwrap();
}

fn unbind(dst: &Path) {
    if let Err(e) = rustix::mount::unmount(dst, rustix::mount::UnmountFlags::DETACH) {
        eprintln!("umount {}: {e}", dst.display());
    }
}

#[test]
fn a_tree_is_removed_through_its_handle_without_following_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside");
    touch(&outside.join("keep"));
    let root = tmp.path().join("data");
    touch(&root.join("a/b/c/f"));
    std::os::unix::fs::symlink(&outside, root.join("a/link")).unwrap();
    std::os::unix::fs::symlink("/nonexistent", root.join("dangling")).unwrap();
    let h = open(&[&root]);
    assert_eq!(act(&h, &[Step::RemoveTree(root.clone())]), [Ok(())]);
    assert!(!root.exists());
    assert!(outside.join("keep").exists());
    // Missing tree: nothing to do.
    assert_eq!(
        act(&open(&[&root]), &[Step::RemoveTree(root.clone())]),
        [Ok(())]
    );
}

/// A root that is a symlink, or lies under one, is never opened or acted
/// on (r7 followed a symlinked parent of a single-role root).
#[test]
fn a_symlinked_root_or_parent_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    touch(&real.join("data/keep"));
    std::os::unix::fs::symlink(&real, tmp.path().join("plink")).unwrap();
    std::os::unix::fs::symlink(real.join("data"), tmp.path().join("rlink")).unwrap();
    let under = tmp.path().join("plink/data");
    let at = tmp.path().join("rlink");
    let h = open(&[&under, &at]);
    let why: Vec<&str> = h.refused().iter().map(|(_, w)| w.as_str()).collect();
    assert_eq!(
        why,
        [
            "a symlink above it (never followed)",
            "a symlink (never followed)"
        ]
    );
    for t in [&under, &at] {
        let e = act(&h, &[Step::RemoveTree(t.clone())])
            .remove(0)
            .unwrap_err();
        assert!(e.starts_with("skipped:"), "{e}");
    }
    assert!(real.join("data/keep").exists());
}

/// R7-5, deterministic: the root is replaced between the plan and the act
/// ([`crate::testhook`] `u5-plan-act`): nothing below either directory is
/// touched, and the step reports it.
#[test]
fn a_root_replaced_between_plan_and_act_is_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("data");
    touch(&root.join("planned"));
    let h = open(&[&root]);
    let (r, old) = (root.clone(), tmp.path().join("data.old"));
    let _hook = crate::testhook::set(move |p| {
        if p == "u5-plan-act" {
            std::fs::rename(&r, &old).unwrap();
            touch(&r.join("marker"));
        }
    });
    let e = act(&h, &[Step::RemoveTree(root.clone())])
        .remove(0)
        .unwrap_err();
    assert!(
        e.contains("was replaced") && e.contains("nothing below it is touched"),
        "{e}"
    );
    assert!(root.join("marker").exists());
    assert!(tmp.path().join("data.old/planned").exists());
}

/// A directory below a root swapped for a symlink after the plan: the
/// changed entry is skipped (R8, r9: never acted on), its target never
/// followed; a path absent at plan has nothing to act on.
#[test]
fn a_symlink_swapped_in_below_a_root_is_never_followed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("data");
    let outside = tmp.path().join("outside");
    touch(&root.join("sub/f"));
    touch(&outside.join("keep"));
    let h = open(&[&root]);
    let (sub, out) = (root.join("sub"), outside.clone());
    let _hook = crate::testhook::set(move |p| {
        if p == "u5-plan-act" {
            std::fs::remove_dir_all(&sub).unwrap();
            std::os::unix::fs::symlink(&out, &sub).unwrap();
        }
    });
    let steps = [
        Step::RemoveTree(root.join("sub/keep")),
        Step::RemoveTree(root.join("sub")),
    ];
    let r = act(&h, &steps);
    assert_eq!(r.first(), Some(&Ok(())));
    let e = r.get(1).cloned().unwrap().unwrap_err();
    assert!(e.contains("skipped") && e.contains("since the plan"), "{e}");
    assert!(outside.join("keep").exists());
    assert!(
        root.join("sub")
            .symlink_metadata()
            .is_ok_and(|m| m.is_symlink())
    );
}

#[test]
fn mount_ids_are_read_and_a_root_must_sit_on_its_listed_mount() {
    let t = "22 1 0:21 / /var rw - ext4 /dev/sda2 rw\n\
             23 22 0:22 / /var/lib/a\\040b rw - tmpfs t rw\n\
             24 22 0:23 / /var/lib/x rw - tmpfs t rw\n";
    let ids = mount_ids(t);
    assert_eq!(
        ids,
        [
            (22, PathBuf::from("/var")),
            (23, PathBuf::from("/var/lib/a b")),
            (24, PathBuf::from("/var/lib/x")),
        ]
    );
    assert_eq!(check_mount(Path::new("/var/lib/rk"), 22, &ids), Ok(()));
    let e = check_mount(Path::new("/var/lib/rk"), 99, &ids).unwrap_err();
    assert!(
        e.contains("is not the one /proc/self/mountinfo lists"),
        "{e}"
    );
    let e = check_mount(Path::new("/var/lib/x"), 24, &ids).unwrap_err();
    assert!(e.contains("a mount point"), "{e}");
}

/// R7-5 proof hint, root-gated: a plain empty data root, a same-device
/// bind of a separate marker directory placed ON it between the plan and
/// the act: the marker survives and the step is skipped.
#[test]
fn r7_5_a_mount_placed_at_a_root_between_plan_and_act_is_skipped() {
    if !as_root("r7_5_a_mount_placed_at_a_root_between_plan_and_act_is_skipped") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("data");
    std::fs::create_dir(&root).unwrap();
    let marker = tmp.path().join("marker");
    touch(&marker.join("keep"));
    let h = open(&[&root]);
    let (r, m) = (root.clone(), marker.clone());
    let _hook = crate::testhook::set(move |p| {
        if p == "u5-plan-act" {
            bind(&m, &r);
        }
    });
    let res = act(&h, &[Step::RemoveTree(root.clone())]);
    let kept = marker.join("keep").exists() && root.join("keep").exists();
    unbind(&root);
    let e = res.into_iter().next().unwrap().unwrap_err();
    assert!(e.contains("became a mount point"), "{e}");
    assert!(kept, "the bind-mounted marker was touched");
}

/// R7-5, root-gated: a mount placed BELOW a root between the plan and the
/// act: that subtree is kept (reported), the rest goes.
#[test]
fn r7_5_a_mount_placed_below_a_root_is_never_emptied() {
    if !as_root("r7_5_a_mount_placed_below_a_root_is_never_emptied") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("data");
    touch(&root.join("other/f"));
    std::fs::create_dir_all(root.join("sub")).unwrap();
    let marker = tmp.path().join("marker");
    touch(&marker.join("keep"));
    let h = open(&[&root]);
    let (s, m) = (root.join("sub"), marker.clone());
    let _hook = crate::testhook::set(move |p| {
        if p == "u5-plan-act" {
            bind(&m, &s);
        }
    });
    let res = act(&h, &[Step::RemoveTree(root.clone())]);
    let kept = marker.join("keep").exists();
    let other = root.join("other").exists();
    unbind(&root.join("sub"));
    let e = res.into_iter().next().unwrap().unwrap_err();
    assert!(
        e.contains("never emptied") && e.contains("/data/sub"),
        "{e}"
    );
    assert!(kept, "the bind-mounted marker was touched");
    assert!(!other, "the rest of the root was not removed");
}

/// Root-gated: a root that already is a mount point when the uninstall
/// opens it is refused, never emptied (r7 emptied it).
#[test]
fn a_root_that_is_a_mount_point_is_refused_not_emptied() {
    if !as_root("a_root_that_is_a_mount_point_is_refused_not_emptied") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("data");
    std::fs::create_dir(&root).unwrap();
    let marker = tmp.path().join("marker");
    touch(&marker.join("keep"));
    bind(&marker, &root);
    let h = open(&[&root]);
    let res = act(&h, &[Step::RemoveTree(root.clone())]);
    let kept = marker.join("keep").exists();
    unbind(&root);
    let e = res.into_iter().next().unwrap().unwrap_err();
    assert!(e.contains("skipped") && e.contains("a mount point"), "{e}");
    assert!(kept);
}

/// R7-6 proof hint, root-gated: a plain cgroup parent with a same-device
/// mount at its child `pod-a` (not at the parent): the walk does not enter
/// it (reported), the fallback PID traversal does not see it, and no
/// removal below it runs.
#[test]
fn r7_6_a_mount_below_a_cgroup_parent_is_neither_walked_nor_acted_on() {
    if !as_root("r7_6_a_mount_below_a_cgroup_parent_is_neither_walked_nor_acted_on") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let parent = tmp.path().join("rustkube-agent");
    std::fs::create_dir_all(parent.join("pod-a")).unwrap();
    std::fs::create_dir_all(parent.join("pod-b/c")).unwrap();
    let ext = tmp.path().join("ext");
    std::fs::create_dir_all(ext.join("empty")).unwrap();
    bind(&ext, &parent.join("pod-a"));
    let h = open(&[&parent]);
    let (mut out, mut skipped) = (Vec::new(), Vec::new());
    h.walk(&parent, &mut out, &mut skipped);
    let fd = h.dir(&parent).unwrap().unwrap();
    let kids: Vec<PathBuf> = subdirs(fd.as_fd(), &parent)
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    let rm = act(&h, &[Step::RemoveCgroup(parent.join("pod-a/empty"))]);
    let still = ext.join("empty").is_dir();
    unbind(&parent.join("pod-a"));
    assert_eq!(
        out,
        [parent.clone(), parent.join("pod-b"), parent.join("pod-b/c")]
    );
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert!(skipped.iter().all(|(p, _)| *p == parent.join("pod-a")));
    assert_eq!(kids, [parent.join("pod-b")]);
    let e = rm.into_iter().next().unwrap().unwrap_err();
    assert!(e.contains("skipped") && e.contains("pod-a"), "{e}");
    assert!(still, "a directory below the mount was removed");
}

mod r10_nc_handles;
mod r9;
