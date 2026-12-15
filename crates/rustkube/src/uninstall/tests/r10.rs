//! F-324 r10 (R9-2): quiescence by construction. The root-gated tests
//! drive the host's real systemd (the root CI job runs as root on a
//! systemd host) with disposable `rk-r92-*` units; each fails on the r9
//! head with its own `R9-2 DEFECT` message.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::super::*;
use super::as_root;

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

/// A disposable unit `/etc/systemd/system/<name>` running `exec`
/// (removed, stopped and unmasked again on drop).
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
        drop(std::fs::remove_file(
            Path::new(crate::quiesce::MASK_DIR).join(&self.name),
        ));
        drop(std::fs::remove_file(
            Path::new("/etc/systemd/system").join(&self.name),
        ));
        systemctl(&["daemon-reload"]);
        systemctl(&["stop", &self.name]);
        systemctl(&["reset-failed", &self.name]);
    }
}

/// A data root with a `pki` marker under `root`, and a layout that
/// removes it and the units `units`.
fn data_layout(root: &Path, units: &[&str]) -> (PathBuf, Layout) {
    let data = root.join("data");
    std::fs::create_dir_all(data.join("pki")).unwrap();
    std::fs::write(data.join("pki/marker"), b"r10").unwrap();
    // Every root plain and absolute (an empty one would be refused and
    // hide the data root's state).
    let layout = Layout {
        data_dirs: vec![data.clone()],
        bin: root.join("bin/rustkube"),
        etc_dir: root.join("etc"),
        unit_dir: root.join("units"),
        units: units.iter().map(|u| (*u).to_owned()).collect(),
        ..Layout::default()
    };
    (data, layout)
}

/// The stop steps for `unit` and a removal of `data`.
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

/// F-324 R9-2 proof hint, root-gated, the host's real systemd: a running
/// unit of the removed role is stopped normally, then at `u5-plan-act`
/// (after the execution scan and plan, before any removal) something
/// starts it again. The start must be refused (the unit is masked for the
/// run), so the data root is removed with nothing of the role running;
/// afterwards the mask is gone. On the r9 head the start succeeds and the
/// data root is removed while the unit runs.
#[test]
fn r9_2_a_unit_started_after_the_stop_cannot_run_during_removal() {
    if !systemd_root("r9_2_a_unit_started_after_the_stop_cannot_run_during_removal") {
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
    assert!(r.is_ok() && removed, "{r:?}");
    assert!(
        Path::new(crate::quiesce::MASK_DIR)
            .join(name)
            .symlink_metadata()
            .is_err(),
        "the runtime mask of {name} was left behind"
    );
    assert!(
        systemctl(&["start", name]),
        "{name} cannot start after the run"
    );
    drop(unit);
}

/// F-324 R9-2 proof hint, root-gated: the manager's answer cannot be read
/// after the stop (a failed query): nothing is removed and the mask is
/// removed again. On the r9 head no such answer is required (the scan's
/// text filter takes an unreadable state for inactive): the data root is
/// removed.
#[test]
fn r9_2_a_failed_unit_query_after_the_stop_removes_nothing() {
    if !systemd_root("r9_2_a_failed_unit_query_after_the_stop_removes_nothing") {
        return;
    }
    let name = "rk-r92-query.service";
    let unit = TestUnit::new(name, "/bin/sleep infinity");
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let (data, layout) = data_layout(&root, &[name]);
    let pl = stop_and_remove(name, &data);
    let failing = |_: &[&str]| -> Result<Vec<crate::hostroles::UnitState>, String> {
        Err("systemctl show: connection refused".to_owned())
    };
    let r = stop_then_act_with(
        &layout,
        &pl,
        &[],
        Options::default(),
        &mut Vec::<u8>::new(),
        true,
        &failing,
    );
    let kept = data.join("pki/marker").exists();
    assert!(
        r.is_err() && kept,
        "R9-2 DEFECT: the units' state could not be read after the stop, and the run went on \
         (data root kept: {kept}): {r:?}"
    );
    let e = r.unwrap_err();
    assert!(
        e.contains("could not be established") && e.contains("nothing was removed"),
        "{e}"
    );
    assert!(
        Path::new(crate::quiesce::MASK_DIR)
            .join(name)
            .symlink_metadata()
            .is_err(),
        "the runtime mask of {name} was left after the refusal"
    );
    drop(unit);
}

/// F-324 R9-2 proof hint, root-gated: a live process of a SECOND
/// installed executable (the program another removed unit runs, not
/// `layout.bin`) outside any unit after the stop. It is stopped before
/// any removal. On the r9 head only `layout.bin` is matched: the process
/// still runs at `u5-plan-act`.
#[test]
fn r9_2_a_process_of_a_second_executable_is_stopped_before_removal() {
    if !as_root("r9_2_a_process_of_a_second_executable_is_stopped_before_removal") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let other = root.join("worker/rustkube");
    std::fs::create_dir_all(other.parent().unwrap()).unwrap();
    std::fs::copy("/bin/sleep", &other).unwrap();
    let mut child = Command::new(&other).arg("1000").spawn().unwrap();
    let (data, mut layout) = data_layout(&root, &[]);
    layout.exes = vec![other.clone()];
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

/// F-324 R9-2: the gate needs positive proof for each masked unit: a
/// failed query, a missing answer, a live unit (also only a main process,
/// or a transitional or maintenance state) or an unmasked one blocks it.
#[test]
fn r9_2_the_gate_needs_positive_proof_of_inactivity() {
    let u = crate::service::AGENT_UNIT;
    let units = [u.to_owned()];
    let state = |active_state: &str, pid: u32, load: &str| {
        let mut s = crate::hostroles::parse_show(
            &format!(
                "Id={u}\nLoadState={load}\nActiveState={active_state}\nSubState=x\nMainPID={pid}\n"
            ),
            &[u],
        );
        s.pop().unwrap()
    };
    let gate = |states: Result<Vec<crate::hostroles::UnitState>, String>| {
        quiescent(&[], &[], &units, &states, &[])
    };
    assert!(gate(Err("no bus".to_owned())).is_err());
    assert!(gate(Ok(Vec::new())).is_err());
    for live in [
        "active",
        "activating",
        "deactivating",
        "reloading",
        "maintenance",
    ] {
        assert!(gate(Ok(vec![state(live, 0, "masked")])).is_err(), "{live}");
    }
    assert!(gate(Ok(vec![state("inactive", 7, "masked")])).is_err());
    assert!(gate(Ok(vec![state("inactive", 0, "loaded")])).is_err());
    assert_eq!(gate(Ok(vec![state("inactive", 0, "masked")])), Ok(()));
    assert_eq!(gate(Ok(vec![state("failed", 0, "masked")])), Ok(()));
}

/// F-324 R9-2: every installed executable is matched: the binary, each
/// alias next to it, and the programs the removed units run, read from
/// their units (the worker's own binary on a dual-role host).
#[test]
fn r9_2_every_installed_executable_is_matched() {
    let mut units = super::dual_units(&format!(
        "{} --pod-network-backend host-gw",
        super::VOTER_WORDS
    ));
    // The worker's units run their own binary.
    for name in [crate::service::AGENT_UNIT, crate::service::AGENT_RT_UNIT] {
        let f = Path::new(crate::service::DEFAULT_UNIT_DIR).join(name);
        let text = units.1.get(&f).unwrap().replace(
            &format!("ExecStart={}", crate::service::DEFAULT_BIN),
            "ExecStart=/opt/rk-r92-worker/rustkube",
        );
        assert!(text.contains("/opt/rk-r92-worker/rustkube"), "{text}");
        units.1.insert(f, text);
    }
    let files = units.1.clone();
    let read = |p: &Path| {
        files
            .get(p)
            .cloned()
            .ok_or_else(|| std::io::ErrorKind::NotFound.into())
    };
    let mut layout = Layout::defaults();
    let mut warnings = Vec::new();
    resolve_roles(
        &mut layout,
        Role::All,
        false,
        Ok(units.0.clone()),
        &read,
        &super::NoHost,
        &mut warnings,
    )
    .unwrap();
    let all = layout.all_exes();
    assert!(
        all.contains(&PathBuf::from("/opt/rk-r92-worker/rustkube")),
        "{all:?}"
    );
    for a in BIN_ALIASES {
        assert!(
            all.contains(&Path::new(crate::service::DEFAULT_BIN).with_file_name(a)),
            "{a}"
        );
    }
    let programs: Vec<PathBuf> = units
        .0
        .iter()
        .filter(|u| u.present())
        .filter_map(|u| {
            let text = files.get(u.fragment.as_ref()?)?;
            let s = crate::hostroles::unit_settings(core::slice::from_ref(text));
            Some(PathBuf::from(s.exec_start?.split_whitespace().next()?))
        })
        .collect();
    assert!(!programs.is_empty());
    for p in programs {
        assert!(all.contains(&p), "{} not matched: {all:?}", p.display());
    }
}
