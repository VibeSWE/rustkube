//! F-324 r9 (R8-4, R8-7, R8-10): CNI records, the quiescence gate and the
//! execution scan's report. Each fails on the r8 head with its own
//! `R8-n DEFECT` message; the root-gated ones run in the root CI job.

use std::path::{Path, PathBuf};

use super::super::*;
use super::{as_root, commit_record, mountinfo};

/// The CNI attachments `cni_sources` finds under data dir `data`, with its
/// warnings, through fresh handles.
pub(super) fn scan_cni(data: &Path) -> (handles::Handles, Vec<CniAttachment>, Vec<String>) {
    let h = handles::Handles::open(&[data.to_path_buf()], &mountinfo()).unwrap();
    let (mut found, mut warnings) = (Vec::new(), Vec::new());
    scan::cni_sources(
        &[data.to_path_buf()],
        &[],
        &crate::colocation::Host,
        Some(&[][..]),
        &h,
        &mut found,
        &mut warnings,
    );
    (h, found, warnings)
}

/// The only file in `dir`.
fn only_file(dir: &Path) -> PathBuf {
    let mut names: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .collect();
    assert_eq!(names.len(), 1, "{names:?}");
    names.pop().unwrap()
}

/// F-324 R8-4 proof hint, root-gated: a valid committed record from
/// outside bind-mounted over a same-named placeholder in an ordinary CNI
/// dir: it is on another mount than its journal dir, so it is reported and
/// yields no CNI `DEL` and no link deletion.
#[test]
fn r8_4_a_record_mounted_into_the_journal_is_not_used() {
    if !as_root("r8_4_a_record_mounted_into_the_journal_is_not_used") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let ext = root.join("ext/cni");
    commit_record(&ext, "0123456789abcdef", "rk-r84-veth0");
    let record = only_file(&ext);
    let data = root.join("data");
    let cni = data.join("cni");
    std::fs::create_dir_all(&cni).unwrap();
    let placeholder = cni.join(record.file_name().unwrap());
    std::fs::write(&placeholder, b"").unwrap();
    rustix::mount::mount_bind(&record, &placeholder).unwrap();
    let (_h, found, warnings) = scan_cni(&data);
    let unmounted = rustix::mount::unmount(&placeholder, rustix::mount::UnmountFlags::DETACH);
    unmounted.unwrap();
    let layout = Layout {
        data_dirs: vec![data.clone()],
        ..Layout::default()
    };
    let scanned = Scan {
        cni: found.clone(),
        links: vec!["rk-r84-veth0".to_owned()],
        ..Scan::default()
    };
    let steps = plan(&layout, &scanned, Options::default()).steps;
    let acting: Vec<&Step> = steps
        .iter()
        .filter(|s| matches!(s, Step::CniDel(_) | Step::DeleteLink(_)))
        .collect();
    assert!(
        found.is_empty() && acting.is_empty(),
        "R8-4 DEFECT: a record bind-mounted into the CNI journal was used: {found:?}, steps \
         {acting:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("not used") && w.contains("another mount")),
        "{warnings:?}"
    );
}

/// F-324 R8-4 proof hint: the record that justified a CNI `DEL` disappears
/// between the plan and the act: the `DEL` is fail-closed (an error, not
/// "already torn down") and the link only that record names is skipped.
#[test]
fn r8_4_a_record_gone_at_the_act_drops_its_del_and_link() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().canonicalize().unwrap().join("data");
    let cni = data.join("cni");
    commit_record(&cni, "0123456789abcdef", "rk-r84-veth1");
    let record = only_file(&cni);
    let (h, found, warnings) = scan_cni(&data);
    assert_eq!(found.len(), 1, "{warnings:?}");
    let steps: Vec<Step> = found
        .iter()
        .cloned()
        .map(Step::CniDel)
        .chain([Step::DeleteLink("rk-r84-veth1".to_owned())])
        .collect();
    let pins = h.pin_plan(&Layout::default(), &steps, &mountinfo());
    let _hook = crate::testhook::set(move |p| {
        if p == "u5-plan-act" {
            std::fs::remove_file(&record).unwrap();
        }
    });
    let r = exec::execute(
        &h,
        &pins,
        &Layout::default(),
        &steps,
        &mut Vec::<u8>::new(),
        true,
    );
    assert!(
        r.iter().all(Result::is_err),
        "R8-4 DEFECT: the CNI record disappeared after the plan, and its DEL or the link it \
         alone named still ran: {r:?}"
    );
    let e = r.first().cloned().unwrap().unwrap_err();
    assert!(e.contains("lost a CNI record"), "{e}");
}

/// F-324 R8-7 proof hint, root-gated: a role whose stop failed is not
/// torn down: no tree of it is removed, each stop's result is reported,
/// and the run refuses. An active unit or a stray process in the scan
/// after the stops refuses the same way; a unit file left behind does not.
#[test]
fn r8_7_a_live_role_after_the_stop_keeps_its_state() {
    if !as_root("r8_7_a_live_role_after_the_stop_keeps_its_state") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let data = root.join("data");
    std::fs::create_dir_all(data.join("pki")).unwrap();
    let layout = filesystem_layout(&root);
    let pl = Plan {
        steps: vec![Step::StopUnit("synthetic-stop.service".to_owned())],
        kept: Vec::new(),
        reboot: None,
    };
    let r = stop_then_act_with(
        &layout,
        &pl,
        &[],
        Options::default(),
        &mut Vec::<u8>::new(),
        true,
        Execution {
            stop: |_, steps, _, _| {
                steps
                    .iter()
                    .map(|s| {
                        assert!(matches!(s, Step::StopUnit(n) if n == "synthetic-stop.service"));
                        Err("injected stop failure".to_owned())
                    })
                    .collect()
            },
            ..super::fixture(&|_| panic!("no manager query for synthetic stops"))
        },
    );
    let kept = data.join("pki").is_dir();
    assert!(
        r.is_err() && kept,
        "R8-7 DEFECT: a stop failed and the run went on to its destructive steps (data root \
         kept: {kept}): {r:?}"
    );
    let Err(e) = r else {
        panic!("accepted after a failed stop");
    };
    assert!(
        e.contains("stop-unit synthetic-stop.service: failed")
            && e.contains("injected stop failure")
            && e.contains("nothing was removed"),
        "{e}"
    );
    // R9-2: the gate reads the checked manager answer, not the scan.
    let unit = |active: bool, load: &str| crate::hostroles::UnitState {
        name: crate::service::SERVER_UNIT.to_owned(),
        active,
        load_state: load.to_owned(),
        active_state: if active { "active" } else { "inactive" }.to_owned(),
        ..crate::hostroles::UnitState::default()
    };
    let units = [crate::service::SERVER_UNIT.to_owned()];
    let e = quiescent(&[], &[], &units, &Ok(vec![unit(true, "masked")]), &[]).unwrap_err();
    assert!(e.contains("rustkube.service is still active"), "{e}");
    assert!(quiescent(&[], &[], &[], &Ok(Vec::new()), &[4242]).is_err());
    assert_eq!(
        quiescent(&[], &[], &units, &Ok(vec![unit(false, "masked")]), &[]),
        Ok(())
    );
}

/// F-324 R8-10: the execution pass's own scan reports what it refused: a
/// root found unsafe when the act opened it is a warning of the run.
#[test]
fn r8_10_the_execution_scan_reports_its_refused_roots() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let real = root.join("real");
    std::fs::create_dir_all(real.join("pki")).unwrap();
    let data = root.join("data");
    std::os::unix::fs::symlink(&real, &data).unwrap();
    let layout = filesystem_layout(&root);
    let pl = Plan::default();
    let (done, results, warnings) = match stop_then_act_with(
        &layout,
        &pl,
        &[],
        Options::default(),
        &mut Vec::<u8>::new(),
        true,
        super::fixture(&crate::hostroles::query_named),
    ) {
        Ok(r) => r,
        Err(e) => panic!("refused: {e}"),
    };
    let reported = warnings
        .iter()
        .any(|w| w.contains(&*data.to_string_lossy()) && w.contains("not removed or read, unsafe"));
    assert!(
        reported,
        "R8-10 DEFECT: the execution scan's refused root {} is not reported: {warnings:?} \
         ({done:?}, {results:?})",
        data.display()
    );
    assert!(real.join("pki").is_dir());
}

pub(super) fn filesystem_layout(root: &Path) -> Layout {
    Layout {
        keep_node_network: true,
        data_dirs: vec![root.join("data")],
        bin: root.join("bin/rustkube"),
        etc_dir: root.join("etc"),
        unit_dir: root.join("units"),
        ..Layout::default()
    }
}
