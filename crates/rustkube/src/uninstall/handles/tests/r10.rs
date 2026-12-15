//! F-324 r10 (R9-3): planned mounts are unmounted with a plain `umount2`,
//! deepest first, and a mount whose subtree changed stays. Root-gated (the
//! root CI job runs these in a private mount namespace); each fails on the
//! r9 head with its own `R9-n DEFECT` message.

use std::path::{Path, PathBuf};

use super::super::super::{Layout, Step, exec, scan};
use super::r9::{mnt_at, mounted};
use super::{act, as_root, bind, mountinfo, open, touch, unbind};

/// Unmounts whatever is still mounted at `points` (deepest first, every
/// layer).
fn cleanup(points: &[&Path]) {
    for p in points {
        while mounted(p) {
            unbind(p);
        }
    }
}

/// F-324 R9-3 proof hint: only the mount at `data/n` is planned; at
/// `u5-plan-act` another mount is placed below it (`data/n/inner`). The
/// planned parent must stay (reported) and both mount IDs stay visible.
/// On the r9 head the parent is detached lazily, taking the new child
/// with it.
#[test]
fn r9_3_an_unplanned_mount_below_a_planned_one_keeps_both() {
    if !as_root("r9_3_an_unplanned_mount_below_a_planned_one_keeps_both") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("data");
    let n = root.join("n");
    std::fs::create_dir_all(&n).unwrap();
    let (planned, other) = (tmp.path().join("planned"), tmp.path().join("other"));
    std::fs::create_dir_all(planned.join("inner")).unwrap();
    touch(&other.join("o"));
    bind(&planned, &n);
    let parent_id = mnt_at(&n);
    let h = open(&[&root]);
    let inner = n.join("inner");
    let (i2, o2) = (inner.clone(), other.clone());
    let placed = std::rc::Rc::new(std::cell::Cell::new(0_u64));
    let seen = placed.clone();
    let hook = crate::testhook::set(move |at| {
        if at == "u5-plan-act" {
            bind(&o2, &i2);
            seen.set(mnt_at(&i2));
        }
    });
    let r = act(&h, &[Step::Unmount(n.clone())]);
    drop(hook);
    let (parent_now, child_now) = (
        mounted(&n).then(|| mnt_at(&n)),
        mounted(&inner).then(|| mnt_at(&inner)),
    );
    cleanup(&[&inner, &n]);
    assert!(
        parent_now == Some(parent_id) && child_now == Some(placed.get()),
        "R9-3 DEFECT: the planned mount {} was unmounted with an unplanned mount placed below \
         it after the plan (parent now {parent_now:?}, was {parent_id}; child now \
         {child_now:?}, was {}; result {r:?})",
        n.display(),
        placed.get()
    );
    let e = r.into_iter().next().unwrap().unwrap_err();
    assert!(e.starts_with("skipped:") || e.starts_with("kept:"), "{e}");
}

/// F-324 R9-3 proof hint, the overmounted planned child: both `data/n`
/// and `data/n/inner` are planned (deepest first); at `u5-plan-act`
/// another mount is placed over the planned child. The child step is
/// skipped (no longer the top layer), and so its parent is skipped too:
/// all three mount IDs stay. On the r9 head the parent is detached lazily
/// with the changed child below it.
#[test]
fn r9_3_an_overmounted_planned_child_keeps_its_parent() {
    if !as_root("r9_3_an_overmounted_planned_child_keeps_its_parent") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("data");
    let n = root.join("n");
    std::fs::create_dir_all(&n).unwrap();
    let src: Vec<PathBuf> = (0..3).map(|i| tmp.path().join(format!("src{i}"))).collect();
    for d in &src {
        std::fs::create_dir_all(d.join("inner")).unwrap();
    }
    let (Some(a), Some(b), Some(c)) = (src.first(), src.get(1), src.get(2)) else {
        panic!("three sources");
    };
    let inner = n.join("inner");
    bind(a, &n);
    bind(b, &inner);
    let (parent_id, child_id) = (mnt_at(&n), mnt_at(&inner));
    let h = open(&[&root]);
    let (i2, c2) = (inner.clone(), c.clone());
    let hook = crate::testhook::set(move |at| {
        if at == "u5-plan-act" {
            bind(&c2, &i2);
        }
    });
    let r = act(
        &h,
        &[Step::Unmount(inner.clone()), Step::Unmount(n.clone())],
    );
    drop(hook);
    let ids = super::super::mount_ids(&std::fs::read_to_string("/proc/self/mountinfo").unwrap());
    let parent_kept = ids.iter().any(|(id, _)| *id == parent_id);
    let child_kept = ids.iter().any(|(id, _)| *id == child_id);
    cleanup(&[&inner, &n]);
    assert!(
        parent_kept && child_kept,
        "R9-3 DEFECT: a planned mount was unmounted although the planned mount below it was \
         overmounted after the plan and kept (parent {} kept: {parent_kept}; child kept: \
         {child_kept}; result {r:?})",
        n.display()
    );
    assert!(r.iter().all(Result::is_err), "{r:?}");
}

/// An installed binary `<tmp>/bin/rustkube` with its `rustkube-rt` hard
/// link, found ours by the scan through fresh handles; the layout and the
/// handles.
fn hard_linked_alias(tmp: &Path) -> (PathBuf, PathBuf, Layout, super::Handles) {
    let d = tmp.join("bin");
    let bin = d.join("rustkube");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(&bin, b"\x7fELF rustkube").unwrap();
    let alias = d.join("rustkube-rt");
    std::fs::hard_link(&bin, &alias).unwrap();
    let h = open(&[&d]);
    assert!(scan::our_aliases(&h, &bin).contains(&alias));
    let layout = Layout {
        bin,
        ..Layout::default()
    };
    (d, alias, layout, h)
}

/// The removal of `alias` pinned and run through `h`.
fn remove_alias(h: &super::Handles, layout: &Layout, alias: &Path) -> Vec<Result<(), String>> {
    let steps = [Step::RemoveFile(alias.to_path_buf())];
    let pins = h.pin_plan(layout, &steps, &mountinfo());
    exec::execute(h, &pins, layout, &steps, &mut Vec::<u8>::new(), true)
}

/// F-324 R9-5 proof hint: the `rustkube-rt` hard link found ours by the
/// scan is replaced, BEFORE the pin, by an unrelated regular file renamed
/// onto it: its removal is skipped and reported, and the file's bytes stay.
/// On the r9 head the pin takes the unrelated file and removes it.
#[test]
fn r9_5_an_alias_replaced_before_the_pin_is_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, alias, layout, h) = hard_linked_alias(tmp.path());
    let other = d.join("unrelated");
    std::fs::write(&other, b"someone else's file").unwrap();
    std::fs::rename(&other, &alias).unwrap();
    let r = remove_alias(&h, &layout, &alias);
    let kept = std::fs::read(&alias).ok();
    assert!(
        kept.as_deref() == Some(&b"someone else's file"[..]),
        "R9-5 DEFECT: an unrelated file renamed onto the alias after the scan, before the pin, \
         was removed as the alias (now {kept:?}; result {r:?})"
    );
    let e = r.into_iter().next().unwrap().unwrap_err();
    assert!(e.starts_with("skipped:"), "{e}");
}

/// F-324 R9-5: the same replacement AFTER the pin is kept too, and an
/// unchanged alias is removed (the binary stays).
#[test]
fn r9_5_an_alias_replaced_after_the_pin_is_kept_an_unchanged_one_removed() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, alias, layout, h) = hard_linked_alias(tmp.path());
    let steps = [Step::RemoveFile(alias.clone())];
    let pins = h.pin_plan(&layout, &steps, &mountinfo());
    let other = d.join("unrelated");
    std::fs::write(&other, b"someone else's file").unwrap();
    std::fs::rename(&other, &alias).unwrap();
    let r = exec::execute(&h, &pins, &layout, &steps, &mut Vec::<u8>::new(), true);
    assert_eq!(
        std::fs::read(&alias).ok().as_deref(),
        Some(&b"someone else's file"[..]),
        "{r:?}"
    );
    assert!(r.iter().all(Result::is_err), "{r:?}");
    let tmp = tempfile::tempdir().unwrap();
    let (_, alias, layout, h) = hard_linked_alias(tmp.path());
    assert_eq!(remove_alias(&h, &layout, &alias), [Ok(())]);
    assert!(alias.symlink_metadata().is_err());
    assert!(layout.bin.is_file());
}

/// F-324 R9-6 proof hint: the parent rename and replacement of
/// `r8_5_a_replaced_root_parent_keeps_both_trees`, at a barrier after the
/// root's path check and right before its removal starts (test point
/// `u6-stage`): the saved tree keeps its marker, the new tree stays, and
/// the step reports the replacement; for a root and for a tree below one.
/// On the r9 head (with only that test point added, DO-NOT-LAND) the
/// saved tree is emptied through the old descriptor before the second
/// check notices the move.
#[test]
fn r9_6_a_root_whose_parent_moves_before_its_removal_keeps_both_trees() {
    for below_root in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path().join("parent");
        let root = parent.join("data");
        let target = if below_root {
            root.join("sub")
        } else {
            root.clone()
        };
        touch(&target.join("planned"));
        let h = open(&[&root]);
        let (p, saved) = (parent.clone(), tmp.path().join("saved"));
        let hook = crate::testhook::set(move |at| {
            if at == "u6-stage" && !saved.exists() {
                std::fs::rename(&p, &saved).unwrap();
                touch(&p.join("data/new"));
            }
        });
        let r = act(&h, &[Step::RemoveTree(target.clone())]);
        drop(hook);
        let rel = target.strip_prefix(&parent).unwrap();
        let old = tmp.path().join("saved").join(rel).join("planned").exists();
        let new = root.join("new").exists();
        assert!(
            old && new,
            "R9-6 DEFECT ({}): a tree whose parent was moved after its path check was emptied \
             (saved tree kept: {old}, new tree kept: {new}, result {r:?})",
            if below_root { "below a root" } else { "a root" }
        );
        let e = r.into_iter().next().unwrap().unwrap_err();
        assert!(e.starts_with("skipped:"), "{e}");
    }
}
