//! R12 controls only inspect private trees and synthetic service evidence.
use super::*;

/// Exercise the actual plan, pin, stage, rollback, retry and record
/// retirement on private ordinary storage. The basename has to work on
/// bpffs too. A real bpffs mount is separate verifier coverage.
#[test]
fn r11_3_proxy_pin_root_stages_without_a_dot_and_retries() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let pins = root.join("rustkube-proxy");
    std::fs::create_dir(&pins).unwrap();
    let sibling = root.join("rk-uninstall-other");
    std::fs::create_dir(&sibling).unwrap();
    let l = Layout {
        bpf_pin_roots: vec![pins.clone()],
        bin: root.join("bin/rustkube"),
        etc_dir: root.join("etc"),
        unit_dir: root.join("units"),
        ..Layout::default()
    };
    let sc = Scan {
        existing: vec![pins.clone()],
        ..Scan::default()
    };
    for keep_data in [false, true] {
        let steps = plan(&l, &sc, Options { keep_data }).steps;
        assert_eq!(steps, [Step::RemoveTree(pins.clone())]);
        let h = open_handles(&l).unwrap();
        let p = h.pin_plan(&l, &steps, &mountinfo());
        let pin = p.get(0).unwrap().as_ref().unwrap();
        let parent = root.clone();
        let hook = crate::testhook::set(move |point| {
            if point == "u11-staged" || point == "u11-rmdir" {
                let staged = std::fs::read_dir(&parent)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .find(|p| p.file_name().unwrap() != "rk-uninstall-other")
                    .unwrap();
                assert!(
                    !staged.file_name().unwrap().to_string_lossy().contains('.'),
                    "R11-3 DEFECT: staging component contains a dot: {staged:?}"
                );
                if !keep_data && point == "u11-rmdir" {
                    std::fs::write(staged.join("late"), b"pin").unwrap();
                }
            }
        });
        let result = h.act_pinned(pin, handles::Op::RemoveTree);
        drop(hook);
        if keep_data {
            result.unwrap();
            assert!(!pins.exists());
        } else {
            assert!(result.unwrap_err().contains("rmdir"));
            assert!(pins.join("late").exists());
        }
        assert!(sibling.is_dir());
        pending::check().unwrap();
    }
}

#[test]
fn r11_5_retry_reports_surviving_masks_without_empty_removal_commands() {
    let worker = service::AGENT_UNIT;
    let units = crate::hostroles::parse_show(
        &format!(
            "Id={worker}\nLoadState=masked\nActiveState=inactive\nMainPID=0\nFragmentPath=/dev/null\n"
        ),
        &[worker],
    );
    let record = pending::Record::prepare(
        Path::new("/fixture/original"),
        Path::new("/fixture/staged"),
        &handles::Ident {
            dev: 1,
            ino: 2,
            mnt: 3,
        },
    )
    .unwrap();
    assert!(pending::check().is_err());
    // Simulate the manual reconciliation of a record before the rename.
    record.cancel().unwrap();
    pending::check().unwrap();
    for keep in [false, true] {
        let (r, _) = resolved(Role::All, keep, Ok((units.clone(), Default::default())));
        let message = r.unwrap_err();
        assert!(
            message.contains("reboot")
                && message.contains(crate::quiesce::MASK_DIR)
                && message.contains("masks set by others")
                && !message.contains("rm -f")
                && !message.contains("disable --now"),
            "R11-5 DEFECT: masked worker recovery guidance: {message}"
        );
    }
    let guidance = service::remove_worker_units(&crate::hostroles::Roles::default());
    assert!(!guidance.contains("disable --now") && !guidance.contains("rm -f"));
}

fn generated_pair(voter: &Path, worker: &Path) -> Units {
    let join = service::AgentJoin {
        server: "https://10.0.0.5:6443".to_owned(),
        ca_cert: pb("/fixture/ca.crt"),
        token_file: None,
        node_name: "worker-1".to_owned(),
        data_dir: pb(service::AGENT_DATA_DIR),
    };
    let mut rendered = service::render(&service::Mode::Server, voter, true).unwrap();
    rendered.extend(service::render(&service::Mode::Agent(join), worker, true).unwrap());
    let (units, mut files) = dual_units(VOTER_WORDS);
    for (name, text) in rendered {
        files.insert(Path::new(service::DEFAULT_UNIT_DIR).join(name), text);
    }
    files.insert(
        pb(service::AGENT_ENV_FILE),
        "RUSTKUBE_AGENT_ARGS=--pod-network-backend host-gw\n".to_owned(),
    );
    files.insert(
        pb(service::CONFIG_FILE),
        "disable-agent: true\npod-network-backend: host-gw\n".to_owned(),
    );
    (units, files)
}

#[test]
fn r11_2_generated_custom_binaries_have_one_rollback() {
    let voter = pb("/opt/voter/rk-v");
    let worker = pb("/opt/worker/rk-w");
    let (units, files) = generated_pair(&voter, &worker);
    let read = |p: &Path| {
        files
            .get(p)
            .cloned()
            .ok_or_else(|| std::io::ErrorKind::NotFound.into())
    };
    for (first, second) in [(&voter, &worker), (&worker, &voter)] {
        for keep_data in [false, true] {
            let args = parse(&[
                "--bin".to_owned(),
                first.display().to_string(),
                format!("--bin={}", second.display()),
            ])
            .unwrap()
            .unwrap();
            let mut l = Layout::defaults();
            if let Some(b) = args.bin.clone() {
                l.bin = b;
            }
            let resolved = resolve_roles(
                &mut l,
                Role::All,
                keep_data,
                Ok(units.clone()),
                &read,
                &NoHost,
                &mut Vec::new(),
            );
            assert!(
                resolved.is_ok(),
                "R11-2 DEFECT: generated two-name rollback refused: {resolved:?}"
            );
            assert_eq!(&l.bin, first);
            assert!(l.all_exes().contains(first) && l.all_exes().contains(second));
            let mut existing = l.data_dirs.clone();
            existing.extend([first.clone(), second.clone()]);
            let steps = plan(
                &l,
                &Scan {
                    existing,
                    ..Scan::default()
                },
                Options { keep_data },
            )
            .steps;
            assert!(steps.contains(&Step::RemoveFile(first.clone())));
            assert!(!steps.contains(&Step::RemoveFile(second.clone())));
            for d in &l.data_dirs {
                assert_eq!(steps.contains(&Step::RemoveTree(d.clone())), !keep_data);
            }
        }
    }
}

#[test]
fn additional_binary_must_match_a_generated_role_before_selection() {
    let (units, mut files) = generated_pair(
        Path::new(service::DEFAULT_BIN),
        Path::new(service::DEFAULT_BIN),
    );
    let args = parse(&[
        "--bin".to_owned(),
        service::DEFAULT_BIN.to_owned(),
        "--bin=/bin/sh".to_owned(),
    ])
    .unwrap()
    .unwrap();
    let resolve = |f: &std::collections::BTreeMap<PathBuf, String>| {
        let mut l = Layout::defaults();
        if let Some(b) = args.bin.clone() {
            l.bin = b;
        }
        let read = |p: &Path| {
            f.get(p)
                .cloned()
                .ok_or_else(|| std::io::ErrorKind::NotFound.into())
        };
        resolve_roles(
            &mut l,
            Role::All,
            false,
            Ok(units.clone()),
            &read,
            &NoHost,
            &mut Vec::new(),
        )
        .map(|()| l)
    };
    assert!(!resolve(&files).unwrap().all_exes().contains(&pb("/bin/sh")));
    files.insert(
        Path::new(service::DEFAULT_UNIT_DIR).join(service::SERVER_UNIT),
        "[Service]\nExecStart=/bin/sh server\n".to_owned(),
    );
    assert!(resolve(&files).is_err());
}

/// A checked server unit and its temporary configuration. Everything
/// beneath proc/ and group/ is a regular fixture file or link.
fn runtime_layout(root: &Path, separate: bool) -> Layout {
    let bin = root.join("rustkube");
    std::fs::write(&bin, b"server").unwrap();
    let name = service::SERVER_UNIT;
    let fragment = root.join(name);
    let config = root.join("config.yaml");
    let group = root.join("group");
    std::fs::create_dir_all(&group).unwrap();
    std::fs::write(group.join("cgroup.events"), "populated 0\n").unwrap();
    let mut text = "single-node: true\nspawn-runtime: true\nnode-name: synthetic\n".to_owned();
    if separate {
        text.push_str("runtime-bin-dir: ");
        text.push_str(root.to_str().unwrap());
        text.push('\n');
    }
    std::fs::write(&config, text).unwrap();
    let unit = crate::hostroles::UnitState {
        name: name.to_owned(),
        loaded: true,
        fragment: Some(fragment.clone()),
        cgroup: Some(group),
        ..Default::default()
    };
    let (_, body) = service::render(&service::Mode::Server, &bin, true)
        .unwrap()
        .pop()
        .unwrap();
    let read = |p: &Path| {
        if p == fragment {
            Ok(body.clone())
        } else if p == Path::new(service::ENV_FILE) {
            Ok(format!("RUSTKUBE_CONFIG={}\n", config.display()))
        } else if p == config {
            std::fs::read_to_string(p)
        } else {
            Err(std::io::ErrorKind::NotFound.into())
        }
    };
    let mut l = Layout::defaults();
    l.bin = bin;
    let mut warnings = Vec::new();
    resolve_roles(
        &mut l,
        Role::All,
        true,
        Ok(vec![unit]),
        &read,
        &NoHost,
        &mut warnings,
    )
    .unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    l
}

fn runtime_gate(layout: &Layout, procfs: &Path) -> Result<(), String> {
    let name = service::SERVER_UNIT;
    let masked = crate::hostroles::parse_show(
        &format!("Id={name}\nLoadState=masked\nActiveState=inactive\nMainPID=0\n"),
        &[name],
    );
    let pids = scan::stray_pids_at(procfs, &layout.all_exes(), &layout.spared_cgroups());
    assert!(
        pids.is_empty(),
        "an unproven process became a signal target: {pids:?}"
    );
    quiescent(
        &[Step::StopUnit(name.to_owned())],
        &[Ok(())],
        &[name.to_owned()],
        &Ok(masked),
        &pids,
    )
}

fn survivor(adopted: bool, anchor: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let l = runtime_layout(&root, !adopted);
    let procfs = root.join("proc");
    let pid = procfs.join("42424242");
    std::fs::create_dir_all(&pid).unwrap();
    let executable = if adopted {
        root.join("old/rustkube")
    } else if anchor {
        root.join("rustkube-anchor")
    } else {
        root.join("rustkube-rt")
    };
    std::fs::create_dir_all(executable.parent().unwrap()).unwrap();
    std::fs::write(&executable, b"separate inode").unwrap();
    std::os::unix::fs::symlink(&executable, pid.join("exe")).unwrap();
    std::fs::write(pid.join("cgroup"), "0::/system.slice/rustkube.service\n").unwrap();
    let rt = if adopted {
        "/proc/self/exe\0__rt".to_owned()
    } else {
        root.join("rustkube-rt").display().to_string()
    };
    let prefix = if anchor {
        let program = if adopted {
            "rustkube-anchor".to_owned()
        } else {
            executable.display().to_string()
        };
        format!("{program}\0--socket\0rustkube-anchor-42\0--\0")
    } else {
        String::new()
    };
    std::fs::write(
        pid.join("cmdline"),
        format!(
            "{prefix}{rt}\0--anchor\0rustkube-anchor-42\0--run-dir\0{}\0--launch\0/proc/self/exe\0",
            service::RUN_DIR
        ),
    )
    .unwrap();
    let result = runtime_gate(&l, &procfs);
    assert!(
        result
            .as_ref()
            .is_err_and(|e| e.contains("42424242") && e.contains("nothing was removed")),
        "R11-1 DEFECT: admitted a surviving supervisor (adopted={adopted}, anchor={anchor}): {result:?}"
    );
}

#[test]
fn r11_1_separate_anchor_blocks_teardown() {
    survivor(false, true);
}
#[test]
fn r11_1_separate_runtime_blocks_teardown() {
    survivor(false, false);
}
#[test]
fn r11_1_adopted_anchor_on_old_path_blocks_teardown() {
    survivor(true, true);
}
#[test]
fn r11_1_adopted_runtime_on_old_path_blocks_teardown() {
    survivor(true, false);
}

#[test]
fn r11_1_populated_unit_blocks_even_after_main_pid_disappears() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let l = runtime_layout(&root, false);
    let procfs = root.join("proc");
    std::fs::create_dir(&procfs).unwrap();
    let events = root.join("group/cgroup.events");
    std::fs::write(&events, "populated 1\n").unwrap();
    assert!(
        runtime_gate(&l, &procfs).is_err(),
        "R11-1 DEFECT: admitted populated server cgroup"
    );
    std::fs::remove_file(events).unwrap();
    assert!(runtime_gate(&l, &procfs).is_err());
    assert!(runtime_gate(&l, &root.join("missing-proc")).is_err());
}

#[test]
fn unrelated_siblings_neither_block_nor_authorize_signals() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let l = runtime_layout(&root, false);
    let procfs = root.join("proc");
    for (pid, name) in [("4100", "rustkube-anchor"), ("4200", "rustkube-rt")] {
        let dir = procfs.join(pid);
        std::fs::create_dir_all(&dir).unwrap();
        let path = root.join(name);
        std::fs::write(&path, b"unrelated").unwrap();
        std::os::unix::fs::symlink(&path, dir.join("exe")).unwrap();
        std::fs::write(
            dir.join("cmdline"),
            format!("{}\0--socket\0other\0", path.display()),
        )
        .unwrap();
    }
    runtime_gate(&l, &procfs).unwrap();
}

// Only manager I/O and the paths in the old TestUnit are substituted.
mod old_fixture {
    use super::*;
    thread_local! {static ROOT: tempfile::TempDir=tempfile::tempdir().unwrap();}
    fn units() -> PathBuf {
        ROOT.with(|r| r.path().join("units"))
    }
    fn masks() -> PathBuf {
        ROOT.with(|r| r.path().join("masks"))
    }
    fn systemctl(_: &[&str]) -> bool {
        true
    }
    struct TestUnit {
        name: String,
    }

    impl TestUnit {
        fn new(name: &str, exec: &str) -> Self {
            let file = &units().join(name);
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
            drop(std::fs::remove_file(&masks().join(&self.name)));
            drop(std::fs::remove_file(&units().join(&self.name)));
            systemctl(&["daemon-reload"]);
            systemctl(&["stop", &self.name]);
            systemctl(&["reset-failed", &self.name]);
        }
    }

    #[test]
    fn r11_4_fixture_does_not_take_over_files_or_masks() {
        std::fs::create_dir(units()).unwrap();
        std::fs::create_dir(masks()).unwrap();
        let name = "synthetic.service";
        std::fs::write(units().join(name), b"original").unwrap();
        std::os::unix::fs::symlink("/dev/null", masks().join(name)).unwrap();
        drop(TestUnit::new(name, "synthetic"));
        assert!(
            std::fs::read(units().join(name)).is_ok_and(|b| b == b"original")
                && masks().join(name).symlink_metadata().is_ok(),
            "R11-4 DEFECT: old fixture removed pre-existing unit or mask"
        );
    }
}
