//! DO-NOT-LAND: the r9 handle defect tests (R8-5, R8-6, R8-8) on the r8
//! head, each expected to FAIL with its `R8-n DEFECT` message.

use std::os::fd::AsFd as _;
use std::path::Path;

use super::super::super::{Layout, Step, UNINSTALL_SCRIPT, UNINSTALL_SCRIPT_MARKER, exec, scan};
use super::{act, as_root, bind, open, touch, unbind};

fn mnt_at(p: &Path) -> u64 {
    let fd = rustix::fs::open(
        p,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    super::super::mnt_id(fd.as_fd()).unwrap()
}

#[test]
fn nc_r8_5_root_a_replaced_root_parent_keeps_both_trees() {
    if !as_root("nc_r8_5_root_a_replaced_root_parent_keeps_both_trees") {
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
}

#[test]
fn nc_r8_5_root_a_file_root_replaced_by_a_directory_is_kept() {
    if !as_root("nc_r8_5_root_a_file_root_replaced_by_a_directory_is_kept") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("run");
    std::fs::write(&root, b"a file root").unwrap();
    let h = open(&[&root]);
    let r2 = root.clone();
    let _hook = crate::testhook::set(move |at| {
        if at == "u5-plan-act" {
            std::fs::remove_file(&r2).unwrap();
            touch(&r2.join("marker"));
        }
    });
    let r = act(&h, &[Step::RemoveTree(root.clone())]);
    assert!(
        root.join("marker").exists(),
        "R8-5 DEFECT: a file root replaced by a directory after the plan was removed \
         recursively (result {r:?})"
    );
}

#[test]
fn nc_r8_8_root_a_mount_placed_over_a_planned_mount_is_kept() {
    if !as_root("nc_r8_8_root_a_mount_placed_over_a_planned_mount_is_kept") {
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
}

#[test]
fn nc_r8_6_root_a_replaced_wrapper_is_kept() {
    if !as_root("nc_r8_6_root_a_replaced_wrapper_is_kept") {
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
        assert!(scan::our_aliases(&bin).contains(&wrapper));
        let layout = Layout {
            bin: bin.clone(),
            ..Layout::default()
        };
        let steps = [Step::RemoveFile(wrapper.clone())];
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
        let r = exec::execute(&h, &layout, &steps, &mut Vec::<u8>::new(), true);
        let text = std::fs::read_to_string(&wrapper).unwrap_or_default();
        assert!(
            text.contains("echo mine"),
            "R8-6 DEFECT: the uninstall script was replaced by an unrelated one after the plan \
             (in place: {in_place}) and was removed (result {r:?})"
        );
    }
}
