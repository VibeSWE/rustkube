//! DO-NOT-LAND: the r9 install-service defect tests on the r8 head, each
//! expected to FAIL with its `R8-n DEFECT` message.

use super::*;

fn dead() -> colocation::UnitRun {
    colocation::UnitRun {
        active_state: "inactive".to_owned(),
        sub_state: "dead".to_owned(),
        main_pid: 0,
    }
}

#[test]
fn nc_r8_1_an_absent_runtime_is_queried_again_before_preflight_ends() {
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
    if dual_checks(hostroles::Roles::default(), &Mode::Server, &probe).is_ok() {
        panic!(
            "R8-1 DEFECT: {AGENT_RT_UNIT} was absent at discovery and active/running with \
             MainPID 13 at u2-confirm, and preflight accepted it (confirm_rt(Absent) does not \
             query again)"
        );
    }
}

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

#[test]
fn nc_r8_2_the_live_runtime_is_compared_with_the_admitted_workers_command() {
    let (roles, probe) = worker_on("/opt/worker/rustkube");
    match dual_checks(roles, &Mode::Server, &probe) {
        Err(Stop::Refused(e)) => assert!(
            e.contains("is running and is never restarted by an install"),
            "refused for another reason: {e}"
        ),
        Err(Stop::Failed(e)) => panic!("failed, not refused: {e}"),
        Ok(plan) => panic!(
            "R8-2 DEFECT: the live runtime runs the default binary's command, the admitted \
             worker unit implies /opt/worker/rustkube, and preflight accepted it (expected \
             command {:?})",
            plan.rt_expected
        ),
    }
}

struct NoRtRead(TestProbe);

impl colocation::Probe for NoRtRead {
    fn meta(&self, p: &Path) -> Option<colocation::Meta> {
        self.0.meta(p)
    }
    fn list(&self, p: &Path) -> Vec<String> {
        self.0.list(p)
    }
    fn read(&self, p: &Path) -> std::io::Result<String> {
        if p == Path::new(DEFAULT_UNIT_DIR).join(AGENT_RT_UNIT) {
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

#[test]
fn nc_r8_2_a_runtime_command_that_cannot_be_established_refuses() {
    let (roles, probe, _) = running_rt_dual(None);
    let units = render(&Mode::Server, Path::new(DEFAULT_BIN), true).unwrap();
    let got = rt_expected(&Mode::Server, &units, &roles, &NoRtRead(probe));
    assert!(
        got.is_some(),
        "R8-2 DEFECT: a transient read error on the runtime unit gave no expected runtime \
         command (None), not an error"
    );
}

#[test]
fn nc_r8_3_check_config_is_read_safely_on_a_lone_server() {
    let c = configs();
    let units = render(&Mode::Server, Path::new(DEFAULT_BIN), true).unwrap();
    let dir = c.voter.parent().unwrap().to_path_buf();
    let fifo = dir.join("fifo.yaml");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let link = dir.join("link.yaml");
    std::os::unix::fs::symlink(&c.voter, &link).unwrap();
    for (case, cfg) in [("a FIFO", fifo), ("a symlink to valid YAML", link)] {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let u = units.clone();
        let p = cfg.clone();
        std::thread::spawn(move || {
            let etc = Path::new(DEFAULT_UNIT_DIR);
            let none = hostroles::Roles::default();
            drop(tx.send(check_with(
                &Mode::Server,
                &u,
                &none,
                (None, None),
                etc,
                Some(&p),
            )));
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(5));
        assert!(
            matches!(&got, Ok(Err(e)) if e.contains("--check-config") && e.contains("(not read)")),
            "R8-3 DEFECT: a lone server install with --check-config {} ({case}) was not \
             refused unread within 5 s: {got:?}",
            cfg.display()
        );
    }
}

#[test]
fn nc_r8_9_rewriting_a_live_legacy_runtime_unit_reports_restart_pending() {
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
    assert!(
        plan.rt == RtUnit::RestartPending,
        "R8-9 DEFECT: a server install rewrites the running legacy {AGENT_RT_UNIT} without \
         restarting it and reports {:?}, not RestartPending",
        plan.rt
    );
}
