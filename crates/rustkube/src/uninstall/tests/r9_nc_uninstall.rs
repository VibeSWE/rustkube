//! DO-NOT-LAND: the r9 uninstall defect tests (R8-3, R8-4, R8-7, R8-10) on
//! the r8 head, each expected to FAIL with its `R8-n DEFECT` message.

use std::path::{Path, PathBuf};

use super::super::*;
use super::{NoHost, commit_record, mountinfo, pb};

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

fn scan_cni(data: &Path) -> (handles::Handles, Vec<CniAttachment>, Vec<String>) {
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

fn only_file(dir: &Path) -> PathBuf {
    let mut names: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .collect();
    assert_eq!(names.len(), 1, "{names:?}");
    names.pop().unwrap()
}

#[test]
fn nc_r8_3_root_a_symlinked_default_config_without_a_unit_never_enters_the_plan() {
    if !as_root("nc_r8_3_root_a_symlinked_default_config_without_a_unit_never_enters_the_plan") {
        return;
    }
    let etc = Path::new(crate::service::ETC_DIR);
    let made = !etc.exists();
    if made {
        std::fs::create_dir(etc).unwrap();
    }
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("real.yaml"),
        "proxy-bpf-pin-root: /srv/rk-r83-pins\n",
    )
    .unwrap();
    std::os::unix::fs::symlink("real.yaml", tmp.path().join("config.yaml")).unwrap();
    rustix::mount::mount_bind(tmp.path(), etc).unwrap();
    let mut layout = Layout::defaults();
    let mut warnings = Vec::new();
    let r = resolve_roles(
        &mut layout,
        Role::All,
        false,
        Ok(Vec::new()),
        &crate::hostroles::read_file,
        &NoHost,
        &mut warnings,
    );
    let unmounted = rustix::mount::unmount(etc, rustix::mount::UnmountFlags::DETACH);
    if made {
        drop(std::fs::remove_dir(etc));
    }
    unmounted.unwrap();
    let pins = pb("/srv/rk-r83-pins");
    assert!(
        r.is_ok() && !layout.bpf_pin_roots.contains(&pins),
        "R8-3 DEFECT: a symlinked default config (no server unit) put {} in the plan: {:?} \
         ({r:?})",
        pins.display(),
        layout.bpf_pin_roots
    );
}

#[test]
fn nc_r8_4_root_a_record_mounted_into_the_journal_is_not_used() {
    if !as_root("nc_r8_4_root_a_record_mounted_into_the_journal_is_not_used") {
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
    let (_h, found, _warnings) = scan_cni(&data);
    rustix::mount::unmount(&placeholder, rustix::mount::UnmountFlags::DETACH).unwrap();
    let mut layout = Layout::default();
    layout.data_dirs = vec![data.clone()];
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
}

#[test]
fn nc_r8_4_a_record_gone_at_the_act_drops_its_del_and_link() {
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
    let _hook = crate::testhook::set(move |p| {
        if p == "u5-plan-act" {
            std::fs::remove_file(&record).unwrap();
        }
    });
    let r = exec::execute(&h, &Layout::default(), &steps, &mut Vec::<u8>::new(), true);
    assert!(
        r.iter().all(Result::is_err),
        "R8-4 DEFECT: the CNI record disappeared after the plan, and its DEL or the link it \
         alone named still ran: {r:?}"
    );
}

#[test]
fn nc_r8_7_root_a_live_role_after_the_stop_keeps_its_state() {
    if !as_root("nc_r8_7_root_a_live_role_after_the_stop_keeps_its_state") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let data = root.join("data");
    std::fs::create_dir_all(data.join("pki")).unwrap();
    let mut layout = Layout::default();
    layout.data_dirs = vec![data.clone()];
    layout.bin = root.join("bin/rustkube");
    let pl = Plan {
        steps: vec![Step::StopUnit("rk-r87-no-such.service".to_owned())],
        kept: Vec::new(),
        reboot: None,
    };
    let r = stop_then_act(
        &layout,
        &pl,
        &[],
        Options::default(),
        &mut Vec::<u8>::new(),
        true,
    );
    let kept = data.join("pki").is_dir();
    assert!(
        r.is_err() && kept,
        "R8-7 DEFECT: a stop failed and the run went on to its destructive steps (data root \
         kept: {kept}): {r:?}"
    );
}

#[test]
fn nc_r8_10_the_execution_scan_reports_its_refused_roots() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let real = root.join("real");
    std::fs::create_dir_all(real.join("pki")).unwrap();
    let data = root.join("data");
    std::os::unix::fs::symlink(&real, &data).unwrap();
    let mut layout = Layout::default();
    layout.data_dirs = vec![data.clone()];
    layout.bin = root.join("bin/rustkube");
    let (done, results) = match stop_then_act(
        &layout,
        &Plan::default(),
        &[],
        Options::default(),
        &mut Vec::<u8>::new(),
        true,
    ) {
        Ok(r) => r,
        Err(e) => panic!("refused: {e}"),
    };
    let text = format!("{done:?} {results:?}");
    assert!(
        text.contains("not removed or read, unsafe"),
        "R8-10 DEFECT: the execution scan's refused root {} is not reported (the execution \
         pass returns only {text})",
        data.display()
    );
}
