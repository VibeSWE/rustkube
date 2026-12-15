//! F-324 r9 install-service tests (R8-1, R8-2, R8-9), each failing on the
//! r8 head with its own `R8-n DEFECT` message.

use super::*;

/// The state systemd reports for a unit without a process.
fn dead() -> colocation::UnitRun {
    colocation::UnitRun {
        active_state: "inactive".to_owned(),
        sub_state: "dead".to_owned(),
        main_pid: 0,
    }
}

/// F-324 R8-1 proof hint: a runtime absent at discovery (`MainPID` 0)
/// that is active/running with `MainPID` 13 by `u2-confirm` is refused:
/// the absent runtime is queried again before preflight succeeds.
#[test]
fn r8_1_an_absent_runtime_is_queried_again_before_preflight_ends() {
    let probe = TestProbe::default();
    probe
        .runs
        .borrow_mut()
        .insert(AGENT_RT_UNIT.to_owned(), dead());
    assert!(
        dual_checks(hostroles::Roles::default(), &Mode::Server, &probe).is_ok(),
        "a lone server install was refused"
    );
    let runs = probe.runs.clone();
    let _hook = crate::testhook::set(move |p| {
        if p == "u2-confirm" {
            runs.borrow_mut()
                .insert(AGENT_RT_UNIT.to_owned(), running(13));
        }
    });
    match dual_checks(hostroles::Roles::default(), &Mode::Server, &probe) {
        Err(Stop::Refused(e)) => assert!(
            e.contains("appeared during this install's checks") && e.contains("MainPID 13"),
            "{e}"
        ),
        Err(Stop::Failed(e)) => panic!("failed, not refused: {e}"),
        Ok(_) => panic!(
            "R8-1 DEFECT: {AGENT_RT_UNIT} was absent at discovery and active/running with \
             MainPID 13 at u2-confirm, and preflight accepted it (confirm_rt(Absent) does not \
             query again)"
        ),
    }
}

/// The R6-2 fixture with the worker's unit files rendered for `bin` on
/// disk (`roles.agent` from that text) and the live runtime still running
/// the default binary's command.
fn worker_on(bin: &str) -> (hostroles::Roles, TestProbe) {
    let (mut roles, mut probe, _) = running_rt_dual(None);
    let agent_mode = Mode::Agent(join("https://10.0.0.5:6443"));
    let worker = render(&agent_mode, Path::new(bin), true).unwrap();
    let etc = Path::new(DEFAULT_UNIT_DIR);
    for (n, t) in &worker {
        probe.files.insert(etc.join(n), t.clone());
    }
    roles.agent = Some(hostroles::unit_settings(&[worker[1].1.clone()]));
    (roles, probe)
}

/// F-324 R8-2 proof hint: a server install (incoming binary the default)
/// beside a worker whose units run `/opt/worker/rustkube`, while the live
/// runtime runs the default binary's command: the live argv is compared
/// with the runtime the admitted worker unit implies, so it is refused
/// before any write.
#[test]
fn r8_2_the_live_runtime_is_compared_with_the_admitted_workers_command() {
    let (roles, probe) = worker_on("/opt/worker/rustkube");
    let want = rt_want(&Mode::Server, &[], &roles).unwrap().unwrap();
    assert_eq!(
        want.first().map(String::as_str),
        Some("/opt/worker/rustkube"),
        "{want:?}"
    );
    match dual_checks(roles, &Mode::Server, &probe) {
        Err(Stop::Refused(e)) => assert!(
            e.contains("is running and is never restarted by an install")
                && e.contains("/opt/worker/rustkube"),
            "{e}"
        ),
        Err(Stop::Failed(e)) => panic!("failed, not refused: {e}"),
        Ok(plan) => panic!(
            "R8-2 DEFECT: the live runtime runs the default binary's command, the admitted \
             worker unit implies {:?}, and preflight accepted it (the live-anchor check used \
             the incoming server's binary)",
            plan.rt_expected
        ),
    }
}

/// [`TestProbe`] whose read of the installed runtime unit fails.
struct NoRtRead(TestProbe, std::cell::Cell<u32>);

impl colocation::Probe for NoRtRead {
    fn meta(&self, p: &Path) -> Option<colocation::Meta> {
        self.0.meta(p)
    }
    fn list(&self, p: &Path) -> Vec<String> {
        self.0.list(p)
    }
    fn read(&self, p: &Path) -> std::io::Result<String> {
        if p == Path::new(DEFAULT_UNIT_DIR).join(AGENT_RT_UNIT) {
            self.1.set(self.1.get() + 1);
            return Err(std::io::Error::other("transient read error"));
        }
        self.0.read(p)
    }
    fn cmdline_bytes(&self, pid: u32) -> Option<Vec<u8>> {
        self.0.cmdline_bytes(pid)
    }
    fn start_time(&self, pid: u32) -> Option<u64> {
        self.0.start_time(pid)
    }
    fn unit_run(&self, name: &str) -> Option<colocation::UnitRun> {
        self.0.unit_run(name)
    }
    fn executable(&self, p: &Path) -> bool {
        self.0.executable(p)
    }
}

/// F-324 R8-2: the runtime command is established or the install stops;
/// never `None` where a runtime is installed. A transient read error on
/// the runtime unit refuses (the command comes from the admitted worker
/// unit, and the unit file must be read to be admitted); so does a worker
/// unit from which no command follows, and a runtime unit without its
/// agent unit.
#[test]
fn r8_2_a_runtime_command_that_cannot_be_established_refuses() {
    let (roles, probe, _) = running_rt_dual(None);
    let probe = NoRtRead(probe, std::cell::Cell::new(0));
    let e = match checks_with_probe(discovered(roles.clone(), &probe), &Mode::Server, &probe) {
        Err(Stop::Refused(e)) => e,
        Err(Stop::Failed(e)) => panic!("failed, not refused: {e}"),
        Ok(plan) => panic!(
            "R8-2 DEFECT: the runtime unit could not be read and preflight accepted (expected \
             command {:?})",
            plan.rt_expected
        ),
    };
    assert!(e.contains(AGENT_RT_UNIT), "{e}");
    let mut bad = roles.clone();
    bad.agent = Some(hostroles::unit_settings(&[format!(
        "[Service]\nExecStart={DEFAULT_BIN} agent --node-name worker-1\n"
    )]));
    let e = rt_want(&Mode::Server, &[], &bad).unwrap_err();
    assert!(e.contains("cannot be established"), "{e}");
    let mut rt_only = roles;
    rt_only.agent = None;
    let e = rt_want(&Mode::Server, &[], &rt_only).unwrap_err();
    assert!(e.contains("without rustkube-agent.service"), "{e}");
    assert_eq!(
        rt_want(&Mode::Server, &[], &hostroles::Roles::default()),
        Ok(None)
    );
}

/// [`checks`] on the dual-role fixture with any probe.
fn checks_with_probe(
    roles: hostroles::Roles,
    mode: &Mode,
    probe: &dyn colocation::Probe,
) -> Result<Plan, Stop> {
    let c = configs();
    let units = render(mode, Path::new(DEFAULT_BIN), true).unwrap();
    let read = |p: &Path| -> std::io::Result<String> {
        if p == Path::new(AGENT_ENV_FILE) {
            Ok(HOST_GW_ENV.to_owned())
        } else if p == Path::new(ENV_FILE) {
            Err(std::io::ErrorKind::NotFound.into())
        } else {
            std::fs::read_to_string(p)
        }
    };
    let inputs = Inputs {
        unit_dir: Path::new(DEFAULT_UNIT_DIR),
        bin: Path::new(DEFAULT_BIN),
        check_config: Some(&c.voter),
        no_start: false,
        server: None,
    };
    checks(mode, &units, roles, &read, probe, &inputs)
}

/// F-324 R8-9 proof hint: a server install beside a running legacy worker
/// (its generated units still `Type=simple`) rewrites the live runtime's
/// unit without restarting it, so it reports the restart as pending, and
/// the summary says so.
#[test]
fn r8_9_rewriting_a_live_legacy_runtime_unit_reports_restart_pending() {
    let (roles, mut probe, _) = running_rt_dual(None);
    let agent_mode = Mode::Agent(join("https://10.0.0.5:6443"));
    let etc = Path::new(DEFAULT_UNIT_DIR);
    for (n, t) in render(&agent_mode, Path::new(DEFAULT_BIN), true).unwrap() {
        probe.files.insert(etc.join(n), legacy(&t));
    }
    let plan = match dual_checks(roles, &Mode::Server, &probe) {
        Ok(plan) => plan,
        Err(Stop::Refused(e) | Stop::Failed(e)) => panic!("refused: {e}"),
    };
    let rewritten: Vec<&str> = plan.peers.iter().map(|(n, _)| *n).collect();
    assert_eq!(rewritten, [AGENT_RT_UNIT, AGENT_UNIT]);
    assert!(
        plan.rt == RtUnit::RestartPending,
        "R8-9 DEFECT: a server install rewrites the running legacy {AGENT_RT_UNIT} without \
         restarting it and reports {:?}, not RestartPending",
        plan.rt
    );
    let units = render(&Mode::Server, Path::new(DEFAULT_BIN), true).unwrap();
    let mut out = Vec::new();
    summary(
        &mut out,
        &Args::default(),
        &Mode::Server,
        Path::new(DEFAULT_BIN),
        etc,
        &units,
        &Outcome {
            rt: plan.rt,
            both_roles: true,
            kubeconfig: plan.kubeconfig.clone(),
        },
    );
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("runtime restart pending"), "{out}");
}

#[test]
fn r10_6_runtime_checks_use_the_captured_fragment() {
    let (roles, probe, _) = running_rt_dual(None);
    let roles = discovered(roles, &probe);
    let probe = NoRtRead(probe, std::cell::Cell::new(0));
    let result = checks_with_probe(roles, &Mode::Server, &probe);
    assert_eq!(
        probe.1.get(),
        0,
        "R10-6 DEFECT: checked runtime fragment reopened"
    );
    if let Err(Stop::Refused(e) | Stop::Failed(e)) = result {
        panic!("cached fragment refused: {e}");
    }
}
