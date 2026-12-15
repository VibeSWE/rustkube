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
    if !as_root(test) || std::env::var_os("RK_REQUIRE_PRIVILEGED").is_none() {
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

/// Only the explicit privileged job on a disposable systemd runner may
/// create a unit. Keep its original file open through cleanup, and leave
/// mask ownership exclusively to RuntimeMask.
struct TestUnit {
    name: String,
    file: PathBuf,
    owned: std::fs::File,
}

impl TestUnit {
    fn reserve(dir: &Path, masks: &Path, name: &str) -> std::io::Result<Self> {
        match masks.join(name).symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
            Ok(_) => return Err(std::io::ErrorKind::AlreadyExists.into()),
        }
        let file = dir.join(name);
        let owned = std::fs::File::create_new(&file)?;
        Ok(Self {
            name: name.to_owned(),
            file,
            owned,
        })
    }

    fn new() -> Self {
        use std::io::Write as _;
        let nonce = tempfile::Builder::new()
            .prefix("rk-r92-")
            .rand_bytes(16)
            .tempdir()
            .unwrap();
        let name = format!(
            "{}.service",
            nonce.path().file_name().unwrap().to_str().unwrap()
        );
        let states = crate::hostroles::query_named(&[&name]).unwrap();
        assert!(matches!(states.as_slice(), [u] if u.load_state == "not-found" && !u.evidenced()));
        let mut unit = Self::reserve(
            Path::new("/etc/systemd/system"),
            Path::new(crate::quiesce::MASK_DIR),
            &name,
        )
        .unwrap();
        unit.owned
            .write_all(
                b"[Unit]\nDescription=r12 fixture\n[Service]\nExecStart=/bin/sleep infinity\n",
            )
            .unwrap();
        assert!(systemctl(&["daemon-reload"]));
        unit
    }

    fn ours(&self) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        matches!((self.file.symlink_metadata(),self.owned.metadata()),
            (Ok(a),Ok(b)) if a.dev()==b.dev() && a.ino()==b.ino())
    }
}

impl Drop for TestUnit {
    fn drop(&mut self) {
        if !self.ours() {
            return;
        }
        let real = self.file.parent() == Some(Path::new("/etc/systemd/system"));
        if real {
            systemctl(&["stop", &self.name]);
            systemctl(&["reset-failed", &self.name]);
        }
        if self.ours() {
            drop(std::fs::remove_file(&self.file));
        }
        if real {
            systemctl(&["daemon-reload"]);
        }
    }
}

#[test]
fn r11_4_fixture_does_not_take_over_files_or_masks() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let masks = dir.join("masks");
    std::fs::create_dir(&masks).unwrap();
    let name = "synthetic.service";
    std::os::unix::fs::symlink("/dev/null", masks.join(name)).unwrap();
    assert!(TestUnit::reserve(dir, &masks, name).is_err());
    std::fs::remove_file(masks.join(name)).unwrap();
    let unit = TestUnit::reserve(dir, &masks, name).unwrap();
    assert!(TestUnit::reserve(dir, &masks, name).is_err());
    std::fs::rename(dir.join(name), dir.join("original")).unwrap();
    std::fs::write(dir.join(name), b"replacement").unwrap();
    std::os::unix::fs::symlink("/dev/null", masks.join(name)).unwrap();
    drop(unit);
    assert_eq!(std::fs::read(dir.join(name)).unwrap(), b"replacement");
    assert_eq!(
        std::fs::read_link(masks.join(name)).unwrap(),
        Path::new("/dev/null")
    );
}

/// A data root with a `pki` marker under `root`, and a layout that
/// removes it and the units `units`.
pub(super) fn data_layout(root: &Path, units: &[&str]) -> (PathBuf, Layout) {
    let data = root.join("data");
    std::fs::create_dir_all(data.join("pki")).unwrap();
    std::fs::write(data.join("pki/marker"), b"r10").unwrap();
    // Every root plain and absolute (an empty one would be refused and
    // hide the data root's state).
    let layout = Layout {
        keep_node_network: true,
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
    let unit = TestUnit::new();
    let name = unit.name.as_str();
    assert!(systemctl(&["start", name]));
    assert_ne!(main_pid(name), 0);
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let (data, layout) = data_layout(&root, &[name]);
    let pl = stop_and_remove(name, &data);
    let seen = std::rc::Rc::new(std::cell::Cell::new(None));
    let at_act = seen.clone();
    let start_name = name.to_owned();
    let hook = crate::testhook::set(move |p| {
        if p == "u5-plan-act" {
            let name = start_name.as_str();
            let started = systemctl(&["start", name]);
            at_act.set(Some((started, main_pid(name))));
        }
    });
    let r = stop_then_act_with(
        &layout,
        &pl,
        &[],
        Options::default(),
        &mut Vec::<u8>::new(),
        true,
        super::fixture(&crate::hostroles::query_named),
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
    let unit = TestUnit::new();
    let name = unit.name.as_str();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let (data, layout) = data_layout(&root, &[name]);
    let pl = stop_and_remove(name, &data);
    assert!(systemctl(&["start", name]));
    assert_ne!(main_pid(name), 0);
    let queried = std::cell::Cell::new(false);
    let failing = |names: &[&str]| -> Result<Vec<crate::hostroles::UnitState>, String> {
        assert_eq!(names, &[name]);
        assert_eq!(main_pid(name), 0, "query must follow the stop");
        queried.set(true);
        Err("systemctl show: connection refused".to_owned())
    };
    let r = stop_then_act_with(
        &layout,
        &pl,
        &[],
        Options::default(),
        &mut Vec::<u8>::new(),
        true,
        super::fixture(&failing),
    );
    assert!(queried.get());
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
    let r = stop_then_act_with(
        &layout,
        &pl,
        &[],
        Options::default(),
        &mut Vec::<u8>::new(),
        true,
        super::fixture(&crate::hostroles::query_named),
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
/// proven alias by identity, and the programs the removed units run, read from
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
            !all.contains(&Path::new(crate::service::DEFAULT_BIN).with_file_name(a)),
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

/// The CNI attachment of one committed record (`rk-r94-veth0`) in
/// `<tmp>/data/cni`, its journal dir, the handles and the pins of its `DEL`
/// and its link deletion.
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

/// [`handles::Handles::act_pinned`] of the `DEL` pin with a recording
/// callback: `(result, the callback ran)`.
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

/// F-324 R9-4 proof hint: after the pin, a same-key deleting intent with
/// another netns and no result appears (the committed record untouched).
/// It would take priority in the `DEL`: the `DEL` must not run. On the r9
/// head only the records present at plan are checked: the callback runs.
#[test]
fn r9_4_a_deleting_intent_after_the_plan_drops_the_del() {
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
    let e = r.unwrap_err();
    assert!(
        e.starts_with("skipped:") && e.contains("gained a CNI record"),
        "{e}"
    );
}

/// F-324 R9-4: the committed record rewritten in place after the pin (the
/// same file, another netns): the `DEL` and the link deletion only that
/// record justified are dropped, each with a reported `skipped:` result.
/// On the r9 head the record's bytes are not bound: the callback runs.
#[test]
fn r9_4_a_record_rewritten_after_the_plan_drops_the_del_and_its_link() {
    let tmp = tempfile::tempdir().unwrap();
    let (cni, h, steps, pins) = pinned_record(&tmp.path().canonicalize().unwrap());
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
    let results = exec::execute(
        &h,
        &pins,
        &Layout::default(),
        &steps,
        &mut Vec::<u8>::new(),
        true,
    );
    assert!(
        results.first().is_some_and(|r| r
            .as_ref()
            .is_err_and(|e| e.contains("rewritten CNI record"))),
        "{results:?}"
    );
    assert!(
        results
            .get(1)
            .is_some_and(|r| r.as_ref().is_err_and(|e| e.starts_with("skipped:"))),
        "the link deletion ran: {results:?}"
    );
}
