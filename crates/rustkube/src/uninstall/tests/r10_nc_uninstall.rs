//! DO-NOT-LAND: the r10 uninstall defect tests (R9-1, R9-2, R9-4) on the
//! r9 head, each expected to FAIL with its `R9-n DEFECT` message. The
//! root-gated ones drive the host's real systemd with disposable
//! `rk-r92-*` units.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::super::*;
use super::{EnvLink, VOTER_WORDS, as_root, dual_units, pb};

/// systemd's first unit search directory (the head's runtime mask).
const MASK_DIR: &str = "/run/systemd/system.control";

/// Root-gated on a systemd host: [`as_root`], and systemd must run here
/// (required under `RK_REQUIRE_PRIVILEGED`, the root CI job; elsewhere,
/// e.g. a root container without systemd, the test is skipped).
#[cfg(test)]
fn systemd_root(test: &str) -> bool {
    if !as_root(test) {
        return false;
    }
    if crate::service::systemd_booted() {
        return true;
    }
    assert!(
        std::env::var_os("RK_REQUIRE_PRIVILEGED").is_none(),
        "{test}: RK_REQUIRE_PRIVILEGED is set but systemd is not running here"
    );
    eprintln!("{test}: skipped (needs a systemd host)");
    false
}

fn systemctl(args: &[&str]) -> bool {
    Command::new("systemctl")
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn main_pid(unit: &str) -> u32 {
    Command::new("systemctl")
        .args(["show", "-p", "MainPID", "--value", unit])
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
        .unwrap_or(0)
}

/// A disposable unit `/etc/systemd/system/<name>` running `exec`.
struct TestUnit {
    name: String,
}

impl TestUnit {
    fn new(name: &str, exec: &str) -> Self {
        let file = Path::new("/etc/systemd/system").join(name);
        std::fs::write(
            &file,
            format!("[Unit]\nDescription=r10 fixture\n[Service]\nExecStart={exec}\n"),
        )
        .unwrap();
        assert!(systemctl(&["daemon-reload"]));
        Self {
            name: name.to_owned(),
        }
    }
}

impl Drop for TestUnit {
    fn drop(&mut self) {
        drop(std::fs::remove_file(Path::new(MASK_DIR).join(&self.name)));
        drop(std::fs::remove_file(
            Path::new("/etc/systemd/system").join(&self.name),
        ));
        systemctl(&["daemon-reload"]);
        systemctl(&["stop", &self.name]);
        systemctl(&["reset-failed", &self.name]);
    }
}

fn data_layout(root: &Path, units: &[&str]) -> (PathBuf, Layout) {
    let data = root.join("data");
    std::fs::create_dir_all(data.join("pki")).unwrap();
    std::fs::write(data.join("pki/marker"), b"r10").unwrap();
    let layout = Layout {
        data_dirs: vec![data.clone()],
        bin: root.join("bin/rustkube"),
        units: units.iter().map(|u| (*u).to_owned()).collect(),
        ..Layout::default()
    };
    (data, layout)
}

fn stop_and_remove(unit: &str, data: &Path) -> Plan {
    Plan {
        steps: vec![
            Step::StopUnit(unit.to_owned()),
            Step::DisableUnit(unit.to_owned()),
            Step::RemoveTree(data.to_path_buf()),
        ],
        kept: Vec::new(),
        reboot: None,
    }
}

/// R9-1 (head: `an_unsafe_agent_env_is_never_read_in_a_fixed_uninstall`):
/// an unsafe agent environment on a dual host is refused before planning
/// under both `--keep-data` values. The r9 head warns and plans the fixed
/// paths.
#[test]
fn nc_r9_1_an_unsafe_agent_env_is_refused_before_any_plan() {
    let units = dual_units(&format!("{VOTER_WORDS} --pod-network-backend host-gw"));
    let files = units.1.clone();
    for keep_data in [false, true] {
        let reads = std::cell::RefCell::new(Vec::new());
        let read = |p: &Path| {
            reads.borrow_mut().push(p.to_path_buf());
            files
                .get(p)
                .cloned()
                .ok_or_else(|| std::io::ErrorKind::NotFound.into())
        };
        let mut layout = Layout::defaults();
        let mut warnings = Vec::new();
        let r = resolve_roles(
            &mut layout,
            Role::All,
            keep_data,
            Ok(units.0.clone()),
            &read,
            &EnvLink,
            &mut warnings,
        );
        let env = pb(crate::service::AGENT_ENV_FILE);
        assert!(!reads.borrow().contains(&env), "read: {:?}", reads.borrow());
        let refused = r.as_ref().err().is_some_and(|e| {
            e.contains(crate::service::AGENT_ENV_FILE) && e.contains("nothing was changed")
        });
        assert!(
            refused,
            "R9-1 DEFECT (keep_data {keep_data}): an unsafe agent environment on a dual host \
             was not refused before planning: {r:?} (warnings {warnings:?})"
        );
    }
}

/// R9-2, root: a unit started again at `u5-plan-act` (after the stop,
/// scan and plan) must be refused. On the r9 head the start succeeds and
/// the data root is removed while it runs.
#[test]
fn nc_r9_2_root_a_unit_started_after_the_stop_cannot_run_during_removal() {
    if !systemd_root("nc_r9_2_root_a_unit_started_after_the_stop_cannot_run_during_removal") {
        return;
    }
    let name = "rk-r92-live.service";
    let unit = TestUnit::new(name, "/bin/sleep infinity");
    assert!(systemctl(&["start", name]));
    assert_ne!(main_pid(name), 0);
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let (data, layout) = data_layout(&root, &[name]);
    let pl = stop_and_remove(name, &data);
    let seen = std::rc::Rc::new(std::cell::Cell::new(None));
    let at_act = seen.clone();
    let hook = crate::testhook::set(move |p| {
        if p == "u5-plan-act" {
            let started = systemctl(&["start", name]);
            at_act.set(Some((started, main_pid(name))));
        }
    });
    let r = stop_then_act(
        &layout,
        &pl,
        &[],
        Options::default(),
        &mut Vec::<u8>::new(),
        true,
    );
    drop(hook);
    let (started, pid) = seen.get().unwrap_or((false, 0));
    let removed = !data.join("pki/marker").exists();
    assert!(
        !started && pid == 0,
        "R9-2 DEFECT: {name} was started again after the stop, before the removal (start ok: \
         {started}, MainPID {pid}), and the data root was then {} while it ran: {r:?}",
        if removed { "removed" } else { "kept" }
    );
    drop(unit);
}

/// R9-2, root: the manager's answer for a removed unit cannot be read
/// after the stop. The r9 head has no injectable query; its equivalent is
/// a unit `systemctl is-active` answers only with an error (an invalid
/// unit name): it takes that for inactive and removes the data root.
#[test]
fn nc_r9_2_root_a_failed_unit_query_after_the_stop_removes_nothing() {
    if !systemd_root("nc_r9_2_root_a_failed_unit_query_after_the_stop_removes_nothing") {
        return;
    }
    let bad = "rk r92 query.service";
    assert!(!systemctl(&["is-active", bad]));
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let (data, layout) = data_layout(&root, &[bad]);
    let pl = Plan {
        steps: vec![Step::RemoveTree(data.clone())],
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
    let kept = data.join("pki/marker").exists();
    assert!(
        r.is_err() && kept,
        "R9-2 DEFECT: the units' state could not be read after the stop, and the run went on \
         (data root kept: {kept}): {r:?}"
    );
}

/// R9-2, root: a live process of a second installed executable (not
/// `layout.bin`) after the stop. The r9 head matches only `layout.bin`:
/// the process still runs at `u5-plan-act`.
#[test]
fn nc_r9_2_root_a_process_of_a_second_executable_is_stopped_before_removal() {
    if !as_root("nc_r9_2_root_a_process_of_a_second_executable_is_stopped_before_removal") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let other = root.join("worker/rustkube");
    std::fs::create_dir_all(other.parent().unwrap()).unwrap();
    std::fs::copy("/bin/sleep", &other).unwrap();
    let mut child = Command::new(&other).arg("1000").spawn().unwrap();
    let (data, layout) = data_layout(&root, &[]);
    let pl = Plan {
        steps: vec![
            Step::StopProcesses {
                exe: layout.bin.clone(),
                pids: Vec::new(),
            },
            Step::RemoveTree(data.clone()),
        ],
        kept: Vec::new(),
        reboot: None,
    };
    let alive = std::rc::Rc::new(std::cell::Cell::new(None));
    let at_act = alive.clone();
    let pid = child.id();
    let hook = crate::testhook::set(move |p| {
        if p == "u5-plan-act" {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            let zombie = stat
                .rsplit(')')
                .next()
                .is_some_and(|r| r.trim_start().starts_with('Z'));
            at_act.set(Some(!stat.is_empty() && !zombie));
        }
    });
    let r = stop_then_act(
        &layout,
        &pl,
        &[],
        Options::default(),
        &mut Vec::<u8>::new(),
        true,
    );
    drop(hook);
    let running = alive.get().unwrap_or(true);
    drop(child.kill());
    drop(child.wait());
    assert!(
        !running,
        "R9-2 DEFECT: a process of the second installed executable {} still ran when the \
         removal began: {r:?}",
        other.display()
    );
}

fn pinned_record(tmp: &Path) -> (PathBuf, handles::Handles, Vec<Step>, handles::Pins) {
    let data = tmp.join("data");
    let cni = data.join("cni");
    super::commit_record(&cni, "0123456789abcdef", "rk-r94-veth0");
    let (h, found, warnings) = super::r9::scan_cni(&data);
    assert_eq!(found.len(), 1, "{warnings:?}");
    let steps: Vec<Step> = found
        .iter()
        .cloned()
        .map(Step::CniDel)
        .chain([Step::DeleteLink("rk-r94-veth0".to_owned())])
        .collect();
    let pins = h.pin_plan(&Layout::default(), &steps, &super::mountinfo());
    (cni, h, steps, pins)
}

fn recorded_del(h: &handles::Handles, pins: &handles::Pins) -> (Result<(), String>, bool) {
    let ran = std::cell::Cell::new(false);
    let del = |_: std::os::fd::BorrowedFd<'_>| {
        ran.set(true);
        Ok(())
    };
    let Some(Ok(pin)) = pins.get(0) else {
        panic!("the DEL was not pinned: {:?}", pins.get(0));
    };
    let r = h.act_pinned(pin, handles::Op::CniDel(&del));
    (r, ran.get())
}

/// R9-4: a same-key deleting intent (another netns, no result) written
/// after the pin must stop the `DEL`. The r9 head checks only the records
/// present at plan: the callback runs.
#[test]
fn nc_r9_4_a_deleting_intent_after_the_plan_drops_the_del() {
    let tmp = tempfile::tempdir().unwrap();
    let (cni, h, _, pins) = pinned_record(&tmp.path().canonicalize().unwrap());
    let cfg = rk_cni::NetworkConfigList::from_json_str(
        r#"{"cniVersion":"1.1.0","name":"rustkube","plugins":[{"type":"loopback"}]}"#,
        true,
    )
    .unwrap();
    let att = rk_cni::Attachment::new("0123456789abcdef", "/run/netns/rk-r94-other");
    rk_cni::ResultJournal::new(&cni)
        .write_deleting(&rk_cni::JournalEntry::new_deleting(&cfg, &att, None))
        .unwrap();
    let (r, ran) = recorded_del(&h, &pins);
    assert!(
        !ran && r.is_err(),
        "R9-4 DEFECT: a deleting intent written after the plan (another netns, no result) did \
         not stop the CNI DEL (callback ran: {ran}): {r:?}"
    );
}

/// R9-4: the committed record rewritten in place after the pin (same
/// file, another netns) must stop the `DEL`. The r9 head does not bind
/// the record's bytes: the callback runs.
#[test]
fn nc_r9_4_a_record_rewritten_after_the_plan_drops_the_del_and_its_link() {
    let tmp = tempfile::tempdir().unwrap();
    let (cni, h, _steps, pins) = pinned_record(&tmp.path().canonicalize().unwrap());
    let committed = std::fs::read_dir(&cni)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.is_file())
        .unwrap();
    let text = std::fs::read_to_string(&committed).unwrap();
    assert!(text.contains("/run/netns/sb1"), "{text}");
    let rewritten = text.replace("/run/netns/sb1", "/run/netns/sb9");
    std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&committed)
        .and_then(|mut f| std::io::Write::write_all(&mut f, rewritten.as_bytes()))
        .unwrap();
    let (r, ran) = recorded_del(&h, &pins);
    assert!(
        !ran && r.is_err(),
        "R9-4 DEFECT: the CNI record was rewritten in place after the plan and the DEL still \
         ran (callback ran: {ran}): {r:?}"
    );
}
