//! F-324 r10 (R9-3): planned mounts are unmounted with a plain `umount2`,
//! deepest first, and a mount whose subtree changed stays. Root-gated (the
//! root CI job runs these in a private mount namespace); each fails on the
//! r9 head with its own `R9-n DEFECT` message.

use std::path::{Path, PathBuf};

use super::super::super::Step;
use super::r9::{mnt_at, mounted};
use super::{act, as_root, bind, open, touch, unbind};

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
