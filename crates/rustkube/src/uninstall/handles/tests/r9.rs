//! F-324 r9 (R8-5, R8-6, R8-8): every destructive step acts through
//! [`Handles::act_pinned`] on what the plan pinned. Root-gated: the root CI
//! job runs these in a private mount namespace; each fails on the r8 head
//! with its own `R8-n DEFECT` message.

use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};

use super::super::super::{Layout, Step, UNINSTALL_SCRIPT, UNINSTALL_SCRIPT_MARKER, exec, scan};
use super::{Handles, act, as_root, bind, mountinfo, open, touch, unbind};

/// The mount ID visible at `p` (`statx` on an `O_PATH` open).
pub(super) fn mnt_at(p: &Path) -> u64 {
    let fd = rustix::fs::open(
        p,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    super::super::mnt_id(fd.as_fd()).unwrap()
}

/// `true` when `p` is a mount point now.
pub(super) fn mounted(p: &Path) -> bool {
    super::super::mount_ids(&mountinfo())
        .iter()
        .any(|(_, m)| m == p)
}

/// F-324 R8-5 proof hint: a data root whose PARENT is renamed away and
/// recreated (with a new `data`) between the plan and the act: the root's
/// full path no longer resolves to the held directory, so both trees are
/// kept and the step is reported.
#[test]
fn r8_5_a_replaced_root_parent_keeps_both_trees() {
    if !as_root("r8_5_a_replaced_root_parent_keeps_both_trees") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let parent = tmp.path().join("parent");
    let root = parent.join("data");
    touch(&root.join("planned"));
    let h = open(&[&root]);
    let (p, saved) = (parent.clone(), tmp.path().join("saved"));
    let _hook = crate::testhook::set(move |at| {
        if at == "u5-plan-act" {
            std::fs::rename(&p, &saved).unwrap();
            touch(&p.join("data/new"));
        }
    });
    let r = act(&h, &[Step::RemoveTree(root.clone())]);
    let old = tmp.path().join("saved/data/planned").exists();
    let new = root.join("new").exists();
    assert!(
        old && new,
        "R8-5 DEFECT: a root whose parent was replaced after the plan was acted on (old tree \
         kept: {old}, new tree kept: {new}, result {r:?})"
    );
    let e = r.into_iter().next().unwrap().unwrap_err();
    assert!(e.contains("another parent directory"), "{e}");
}

/// F-324 R8-5 proof hint: a regular file opened as a single-role run root
/// and replaced by a directory with a marker before the act: a file root is
/// only unlinked after its identity check, never recursed, so the new
/// directory and its marker stay.
#[test]
fn r8_5_a_file_root_replaced_by_a_directory_is_kept() {
    if !as_root("r8_5_a_file_root_replaced_by_a_directory_is_kept") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("run");
    std::fs::write(&root, b"a file root").unwrap();
    let h = open(&[&root]);
    let r2 = root.clone();
    let hook = crate::testhook::set(move |at| {
        if at == "u5-plan-act" {
            std::fs::remove_file(&r2).unwrap();
            touch(&r2.join("marker"));
        }
    });
    let r = act(&h, &[Step::RemoveTree(root.clone())]);
    drop(hook);
    assert!(
        root.join("marker").exists(),
        "R8-5 DEFECT: a file root replaced by a directory after the plan was removed \
         recursively (result {r:?})"
    );
    let e = r.into_iter().next().unwrap().unwrap_err();
    assert!(e.contains("was replaced"), "{e}");
    // Unchanged, a file root is unlinked.
    let file = tmp.path().join("pin");
    std::fs::write(&file, b"x").unwrap();
    assert_eq!(
        act(&open(&[&file]), &[Step::RemoveTree(file.clone())]),
        [Ok(())]
    );
    assert!(file.symlink_metadata().is_err());
}

/// F-324 R8-8 proof hint: one planned unmount of a fixture mount below a
/// data root, and a second mount placed over it between the plan and the
/// act: the pinned mount is no longer the visible top layer, so the step
/// is skipped and the replacement stays (same mount ID before and after).
#[test]
fn r8_8_a_mount_placed_over_a_planned_mount_is_kept() {
    if !as_root("r8_8_a_mount_placed_over_a_planned_mount_is_kept") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("data");
    let m = root.join("m");
    std::fs::create_dir_all(&m).unwrap();
    let (planned, other) = (tmp.path().join("planned"), tmp.path().join("other"));
    touch(&planned.join("p"));
    touch(&other.join("o"));
    bind(&planned, &m);
    let h = open(&[&root]);
    let (m2, o2) = (m.clone(), other.clone());
    let placed = std::rc::Rc::new(std::cell::Cell::new(0_u64));
    let seen = placed.clone();
    let _hook = crate::testhook::set(move |at| {
        if at == "u5-plan-act" {
            bind(&o2, &m2);
            seen.set(mnt_at(&m2));
        }
    });
    let r = act(&h, &[Step::Unmount(m.clone())]);
    let now = mnt_at(&m);
    let replacement = m.join("o").exists();
    unbind(&m);
    unbind(&m);
    assert!(
        replacement && now == placed.get(),
        "R8-8 DEFECT: the mount placed over the planned one after the plan was unmounted \
         (visible mount {now}, the replacement was {}; result {r:?})",
        placed.get()
    );
    let e = r.into_iter().next().unwrap().unwrap_err();
    assert!(e.contains("no longer the visible top layer"), "{e}");
}

/// F-324 R8-8, root-gated: planned mounts stacked on one point (top layer
/// first, then the one it hid) and nested (the inner one first) are all
/// detached through their pinned descriptors.
#[test]
fn r9_stacked_and_nested_planned_mounts_are_detached() {
    if !as_root("r9_stacked_and_nested_planned_mounts_are_detached") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("data");
    let (s, n) = (root.join("s"), root.join("n"));
    std::fs::create_dir_all(&s).unwrap();
    std::fs::create_dir_all(&n).unwrap();
    let src: Vec<PathBuf> = (0..4).map(|i| tmp.path().join(format!("src{i}"))).collect();
    for d in &src {
        std::fs::create_dir_all(d.join("inner")).unwrap();
    }
    let (Some(a), Some(b), Some(c), Some(d)) = (src.first(), src.get(1), src.get(2), src.get(3))
    else {
        panic!("four sources");
    };
    bind(a, &s);
    bind(b, &s);
    bind(c, &n);
    bind(d, &n.join("inner"));
    let h = open(&[&root]);
    let steps = [
        Step::Unmount(n.join("inner")),
        Step::Unmount(s.clone()),
        Step::Unmount(s.clone()),
        Step::Unmount(n.clone()),
    ];
    let r = act(&h, &steps);
    let left: Vec<PathBuf> = [n.join("inner"), s.clone(), n.clone()]
        .into_iter()
        .filter(|p| mounted(p))
        .collect();
    for p in &left {
        unbind(p);
        unbind(p);
    }
    assert_eq!(r, [Ok(()), Ok(()), Ok(()), Ok(())]);
    assert!(left.is_empty(), "still mounted: {left:?}");
}

/// F-324 R8-6 proof hint: the marked uninstall script, found ours by the
/// scan, replaced before the act by an unrelated script (a new file, and
/// one rewritten in place): the planned removal is skipped and the
/// unrelated script stays.
#[test]
fn r8_6_a_replaced_wrapper_is_kept() {
    if !as_root("r8_6_a_replaced_wrapper_is_kept") {
        return;
    }
    for in_place in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().join("bin");
        let bin = d.join("rustkube");
        touch(&bin);
        let wrapper = d.join(UNINSTALL_SCRIPT);
        std::fs::write(
            &wrapper,
            format!("#!/bin/sh\n{UNINSTALL_SCRIPT_MARKER}\nexec rustkube uninstall \"$@\"\n"),
        )
        .unwrap();
        let h = open(&[&d]);
        assert!(scan::our_aliases(&h, &bin).contains(&wrapper));
        let layout = Layout {
            bin: bin.clone(),
            ..Layout::default()
        };
        let steps = [Step::RemoveFile(wrapper.clone())];
        let pins = h.pin_plan(&layout, &steps, &mountinfo());
        let w = wrapper.clone();
        let _hook = crate::testhook::set(move |at| {
            if at == "u5-plan-act" {
                if in_place {
                    std::fs::write(&w, "#!/bin/sh\necho mine\n").unwrap();
                } else {
                    let new = w.with_extension("new");
                    std::fs::write(&new, "#!/bin/sh\necho mine\n").unwrap();
                    std::fs::rename(&new, &w).unwrap();
                }
            }
        });
        let r = exec::execute(&h, &pins, &layout, &steps, &mut Vec::<u8>::new(), true);
        let text = std::fs::read_to_string(&wrapper).unwrap_or_default();
        assert!(
            text.contains("echo mine"),
            "R8-6 DEFECT: the uninstall script was replaced by an unrelated one after the plan \
             (in place: {in_place}) and was removed (result {r:?})"
        );
        let e = r.into_iter().next().unwrap().unwrap_err();
        assert!(e.contains("skipped") && e.contains("since the plan"), "{e}");
    }
}

/// [`Handles`] unchanged: an unchanged wrapper is removed.
#[test]
fn an_unchanged_wrapper_is_removed() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path().join("bin");
    let bin = d.join("rustkube");
    touch(&bin);
    let wrapper = d.join(UNINSTALL_SCRIPT);
    std::fs::write(&wrapper, format!("#!/bin/sh\n{UNINSTALL_SCRIPT_MARKER}\n")).unwrap();
    let h: Handles = open(&[&d]);
    let layout = Layout {
        bin,
        ..Layout::default()
    };
    let steps = [Step::RemoveFile(wrapper.clone())];
    let pins = h.pin_plan(&layout, &steps, &mountinfo());
    let r = exec::execute(&h, &pins, &layout, &steps, &mut Vec::<u8>::new(), true);
    assert_eq!(r, [Ok(())]);
    assert!(wrapper.symlink_metadata().is_err());
}
