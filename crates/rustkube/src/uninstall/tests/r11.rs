//! Regressions exercising only private fixtures and pure plans.

use super::*;

fn partial_worker() -> Units {
    let mut units = dual_units(&format!("{VOTER_WORDS} --pod-network-backend host-gw"));
    for u in &mut units.0 {
        if u.name == service::SERVER_UNIT {
            u.active = true;
            u.fragment = None;
        } else {
            let f = u.fragment.as_ref().unwrap();
            let text = units.1.get_mut(f).unwrap();
            *text = text.replace(service::DEFAULT_BIN, "/opt/worker/rustkube");
        }
    }
    units
}

#[test]
fn r10_2_missing_voter_does_not_hide_an_unsafe_worker_env() {
    let (units, files) = partial_worker();
    let env = Path::new(service::AGENT_ENV_FILE);
    let read = |p: &Path| {
        assert_ne!(p, env);
        files
            .get(p)
            .cloned()
            .ok_or_else(|| std::io::ErrorKind::NotFound.into())
    };
    let r = resolve_roles(
        &mut Layout::defaults(),
        Role::All,
        false,
        Ok(units),
        &read,
        &EnvLink,
        &mut Vec::new(),
    );
    assert!(
        r.as_ref()
            .is_err_and(|e| e.contains("agent.env") && e.contains("nothing was changed")),
        "R10-2 DEFECT: unsafe worker environment not refused before plan: {r:?}"
    );
}

#[test]
fn r10_2_missing_voter_keeps_worker_facts_and_executable() {
    let (mut units, mut files) = partial_worker();
    files.insert(
        pb(service::AGENT_ENV_FILE),
        "RUSTKUBE_AGENT_ARGS=--pod-network-backend host-gw\n".to_owned(),
    );
    for _ in 0..2 {
        let (l, warnings) = resolved(Role::All, false, Ok((units.clone(), files.clone())));
        let l = l.unwrap();
        assert!(l.fixed_layout && !warnings.is_empty());
        assert!(
            l.agent
                .as_ref()
                .is_some_and(|a| a.data_dir == Path::new(service::AGENT_DATA_DIR)
                    && a.args.iter().any(|w| w == "host-gw"))
                && l.all_exes().contains(&pb("/opt/worker/rustkube")),
            "R10-2 DEFECT: worker facts or executable lost: {:?}, {:?}",
            l.agent,
            l.all_exes()
        );
        units.reverse();
    }
}

#[test]
fn r10_2_unreadable_worker_or_unknown_manager_refuses_plain_all() {
    let mut units = partial_worker();
    units
        .1
        .remove(&Path::new(service::DEFAULT_UNIT_DIR).join(service::AGENT_UNIT));
    for state in [Ok(units), Err("manager unavailable".to_owned())] {
        assert!(
            resolved(Role::All, false, state).0.is_err(),
            "R10-2 DEFECT: plain all without worker discovery was accepted"
        );
    }
}

#[test]
fn r10_1_aliases_do_not_claim_unrelated_processes() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path().join("bin");
    std::fs::create_dir(&d).unwrap();
    let other = tmp.path().join("other");
    let bin = d.join("rustkube");
    let alias = d.join("rustkube-rt");
    let unrelated = d.join("rustkube-launch");
    let independent = d.join("rustkube-anchor");
    for p in [&bin, &other, &independent] {
        std::fs::copy("/bin/cat", p).unwrap();
    }
    std::os::unix::fs::symlink(&other, &unrelated).unwrap();
    std::fs::hard_link(&bin, &alias).unwrap();
    let h = handles::Handles::open(std::slice::from_ref(&d), &mountinfo()).unwrap();
    assert_eq!(scan::our_aliases(&h, &bin), std::slice::from_ref(&alias));
    let layout = Layout {
        bin,
        ..Layout::default()
    };
    // No signals. Each private child exits by itself on EOF.
    for (path, ours) in [(other, false), (independent, false), (alias, true)] {
        let mut child = std::process::Command::new(path)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let found = scan::stray_pids(&layout.all_exes(), &[]).contains(&child.id());
        assert!(child.wait().unwrap().success());
        assert_eq!(
            found, ours,
            "R10-1 DEFECT: wrong process ownership for alias"
        );
    }
}

#[test]
fn r10_1_wrappers_are_not_dedicated_role_executables() {
    for cmd in [
        "/bin/sh -c something",
        "/usr/bin/env server",
        "/bin/sh server",
    ] {
        let mut units = dual_units(VOTER_WORDS);
        units.1.insert(
            Path::new(service::DEFAULT_UNIT_DIR).join(service::SERVER_UNIT),
            format!("[Service]\nExecStart={cmd}\n"),
        );
        let (r, _) = resolved(Role::All, false, Ok(units));
        assert!(
            r.is_err(),
            "R10-1 DEFECT: accepted wrapper {cmd} for process selection"
        );
    }
}

#[test]
fn deleted_installed_worker_still_matches() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("rustkube");
    std::fs::copy("/bin/cat", &path).unwrap();
    let mut child = std::process::Command::new(&path)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    let found = scan::stray_pids(&[path], &[]).contains(&child.id());
    assert!(child.wait().unwrap().success());
    assert!(found);
}

fn remove_data(layout: &Layout, data: PathBuf) -> Result<(), String> {
    let h = open_handles(layout)?;
    let pins = h.pin_plan(layout, &[Step::RemoveTree(data)], &mountinfo());
    let pin = pins.get(0).unwrap().as_ref().unwrap();
    h.act_pinned(pin, handles::Op::RemoveTree)
}

#[test]
fn r10_4_retry_reports_the_interrupted_tree_without_sweeping_siblings() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let (data, layout) = r10::data_layout(&root, &[]);
    let sibling = root.join(format!(".rk-uninstall-{}-0", std::process::id()));
    let staged = root.join(format!(".rk-uninstall-{}-1", std::process::id()));
    std::fs::create_dir(&sibling).unwrap();
    std::fs::write(sibling.join("keep"), b"unrelated").unwrap();
    let hook = crate::testhook::set(|point| {
        assert_ne!(point, "u11-staged", "simulated interruption after rename");
    });
    let interrupted = std::panic::catch_unwind(|| remove_data(&layout, data.clone()));
    drop(hook);
    assert!(interrupted.is_err() && !data.exists());
    assert_eq!(std::fs::read(staged.join("pki/marker")).unwrap(), b"r10");
    // Fresh handles, no previous plan, no installed commands or host scan.
    let retry = open_handles(&layout).map(|h| {
        let (scan, _) = (fixture(&|_| Ok(Vec::new())).scan)(&layout, &h);
        plan(&layout, &scan, Options::default()).steps
    });
    assert_eq!(std::fs::read(sibling.join("keep")).unwrap(), b"unrelated");
    assert!(
        retry
            .as_ref()
            .is_err_and(|e| e.contains("incomplete uninstall")
                && e.contains(&*data.to_string_lossy())
                && e.contains(&*staged.to_string_lossy())
                && e.contains("device")
                && e.contains("inode")),
        "R10-4 DEFECT: retry lost the staged tree: {retry:?}"
    );
}

#[test]
fn r10_4_final_rmdir_failure_restores_the_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let (data, layout) = r10::data_layout(&root, &[]);
    let staged = root.join(format!(".rk-uninstall-{}-0", std::process::id()));
    let hook = crate::testhook::set(move |point| {
        if point == "u11-rmdir" {
            std::fs::write(staged.join("late"), b"keep").unwrap();
        }
    });
    let failed = remove_data(&layout, data.clone());
    drop(hook);
    assert!(
        failed.as_ref().is_err_and(|e| e.contains("rmdir")),
        "{failed:?}"
    );
    assert!(
        data.join("late").exists() && open_handles(&layout).is_ok(),
        "R10-4 DEFECT: failed final rmdir stranded a staged tree"
    );
    remove_data(&layout, data).unwrap();
}

#[test]
fn failed_del_preserves_retry_inputs_through_a_fresh_scan() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().canonicalize().unwrap().join("data");
    let cni = data.join("cni");
    commit_record(&cni, "0123456789abcdef", "fixture-veth0");
    let config = data.join("worker.env");
    std::fs::write(&config, b"fixture").unwrap();
    let (h, found, warnings) = r9::scan_cni(&data);
    assert_eq!(found.len(), 1, "{warnings:?}");
    let mut steps: Vec<_> = found.into_iter().map(Step::CniDel).collect();
    steps.extend([
        Step::RemoveFile(config.clone()),
        Step::RemoveTree(data.clone()),
    ]);
    let layout = Layout {
        keep_node_network: true,
        ..Layout::default()
    };
    let pins = h.pin_plan(&layout, &steps, &mountinfo());
    let results = exec::execute(&h, &pins, &layout, &steps, &mut Vec::new(), true);
    assert!(
        results
            .first()
            .unwrap()
            .as_ref()
            .is_err_and(|e| e.contains("CNI DEL recorded")),
        "{results:?}"
    );
    assert!(
        results.iter().skip(1).all(|r| r
            .as_ref()
            .is_err_and(|e| e.contains("retaining retry inputs"))),
        "{results:?}"
    );
    drop(h);
    let (_, again, warnings) = r9::scan_cni(&data);
    assert_eq!(again.len(), 1, "{warnings:?}");
    assert_eq!(std::fs::read(config).unwrap(), b"fixture");
}

#[test]
fn r10_7_selected_unit_query_failure_after_stop_blocks_removal() {
    let name = service::SERVER_UNIT.to_owned();
    let stops = [Step::StopUnit(name.clone())];
    let results = [Ok(())];
    let units = [name];
    let states = Err("recorded manager query failure after stop".to_owned());
    let r = quiescent(&stops, &results, &units, &states, &[]);
    assert!(
        r.as_ref()
            .is_err_and(|e| e.contains("recorded manager query failure after stop")
                && e.contains("nothing was removed")),
        "R10-7 DEFECT: a failed selected-unit query after stop admitted removal: {r:?}"
    );
}
