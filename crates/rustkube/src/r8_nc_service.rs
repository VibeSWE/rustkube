//! DO NOT LAND: F-324 r8 negative controls for install-service on r7b
//! (5395a020a), each expected to FAIL with its "R7-<n> DEFECT" message.

use super::*;
use colocation::Probe as _;

/// R7-1 (port of r8 `an_evidenced_but_unresolved_peer_is_refused`): a
/// voter systemd does not load (`bad-setting`, its unit file in place) or
/// its unit file alone is no peer for an agent install with a nondefault
/// data root; an agent without its runtime unit, or with an unloadable
/// one, is no peer for a server install. Each is admitted on r7b.
#[test]
fn nc_r7_1_an_evidenced_but_unresolved_peer_is_admitted() {
    let etc = Path::new(DEFAULT_UNIT_DIR);
    let bin = Path::new(DEFAULT_BIN);
    let unloaded = |name: &str| hostroles::UnitState {
        name: name.to_owned(),
        load_state: "bad-setting".to_owned(),
        fragment: Some(etc.join(name)),
        ..hostroles::UnitState::default()
    };
    let roles = hostroles::discover(vec![unloaded(SERVER_UNIT)], &|_| Ok(String::new())).unwrap();
    let mut srv = join("https://10.0.0.5:6443");
    srv.data_dir = PathBuf::from("/srv/worker");
    let agent_mode = Mode::Agent(srv);
    let probe = TestProbe::default();
    let mut admitted = Vec::new();
    let r = dual_check(&roles, &agent_mode, &probe, bin);
    if r.is_ok() {
        admitted.push(format!("agent beside a bad-setting voter: {r:?}"));
    }
    let mut file_only = TestProbe::default();
    file_only.files.insert(etc.join(SERVER_UNIT), String::new());
    let none = hostroles::Roles::default();
    let r = dual_check(&none, &agent_mode, &file_only, bin);
    if r.is_ok() {
        admitted.push(format!("agent beside a voter unit file alone: {r:?}"));
    }
    let agent_units = render(&Mode::Agent(join("https://10.0.0.5:6443")), bin, true).unwrap();
    let mut no_rt = running_dual(&agent_units[1].1);
    no_rt.units.retain(|u| u.name != AGENT_RT_UNIT);
    no_rt.agent_rt = false;
    let r = dual_check(&no_rt, &Mode::Server, &probe, bin);
    if r.is_ok() {
        admitted.push(format!(
            "server beside a worker without its runtime unit: {r:?}"
        ));
    }
    let mut bad_rt = no_rt.clone();
    bad_rt.units.push(unloaded(AGENT_RT_UNIT));
    let r = dual_check(&bad_rt, &Mode::Server, &probe, bin);
    if r.is_ok() {
        admitted.push(format!(
            "server beside a worker with a bad-setting runtime: {r:?}"
        ));
    }
    assert!(
        admitted.is_empty(),
        "R7-1 DEFECT: evidenced but unresolved peers were admitted: {}",
        admitted.join("; ")
    );
}

/// R7-2: the production decoder (`/proc/<pid>/cmdline`) drops an empty
/// argument, so a runtime with an extra empty argument reads as rendered.
#[test]
fn nc_r7_2_the_production_decoder_drops_an_empty_argument() {
    let argv = ["sh", "-c", "sleep 30; :", "x", ""];
    let mut child = std::process::Command::new(argv[0])
        .args(&argv[1..])
        .spawn()
        .unwrap();
    let pid = child.id();
    let mut got = None;
    for _ in 0..100 {
        got = colocation::Host.cmdline(pid);
        if got
            .as_ref()
            .and_then(|g| g.get(1))
            .is_some_and(|w| w == "-c")
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    drop(child.kill());
    drop(child.wait());
    let want: Vec<String> = argv.iter().map(|w| (*w).to_owned()).collect();
    assert_eq!(
        got.as_ref(),
        Some(&want),
        "R7-2 DEFECT: the production decoder reads {got:?} for argv {want:?}: an empty \
         argument is lost"
    );
}

/// R7-3: a stopped runtime is put in the restart job (not started, never
/// observed again): one started in between is restarted with its pods.
#[test]
fn nc_r7_3_a_stopped_runtime_is_in_a_restart_job() {
    let targets = restart_targets(&[AGENT_RT_UNIT, AGENT_UNIT], RtUnit::Started);
    assert!(
        !targets.contains(&AGENT_RT_UNIT),
        "R7-3 DEFECT: `systemctl restart {}` includes {AGENT_RT_UNIT}: a runtime started in \
         between is restarted (its pods stop), and nothing observes it again",
        targets.join(" ")
    );
}

/// R7-4: a dual agent install restarts the voter but writes only its own
/// units: a legacy Type=simple voter unit is restarted as it is.
#[test]
fn nc_r7_4_a_legacy_peer_is_restarted_without_its_unit_rendered() {
    let agent_mode = Mode::Agent(join("https://10.0.0.5:6443"));
    let units = render(&agent_mode, Path::new(DEFAULT_BIN), true).unwrap();
    let roles = running_dual(&units[1].1);
    let r = dual_check(
        &roles,
        &agent_mode,
        &TestProbe::default(),
        Path::new(DEFAULT_BIN),
    );
    assert!(
        r.is_ok(),
        "NC setup: the dual agent install was refused: {r:?}"
    );
    let written: Vec<&str> = units.iter().map(|(n, _)| *n).collect();
    assert!(
        !(r == Ok(Some(SERVER_UNIT)) && !written.contains(&SERVER_UNIT)),
        "R7-4 DEFECT: the install restarts {SERVER_UNIT} but writes only {written:?}: a legacy \
         Type=simple voter unit is restarted as it is, so an exec failure is not reported"
    );
}

/// [`TestProbe`] with [`AGENT_ENV_FILE`] a symlink.
struct EnvLink(TestProbe);

impl colocation::Probe for EnvLink {
    fn meta(&self, p: &Path) -> Option<colocation::Meta> {
        if p == Path::new(AGENT_ENV_FILE) {
            return Some(colocation::Meta {
                symlink: true,
                dir: false,
                dev: 1,
            });
        }
        self.0.meta(p)
    }
    fn list(&self, p: &Path) -> Vec<String> {
        self.0.list(p)
    }
    fn read(&self, p: &Path) -> std::io::Result<String> {
        self.0.read(p)
    }
    fn cmdline(&self, pid: u32) -> Option<Vec<String>> {
        self.0.cmdline(pid)
    }
    fn executable(&self, p: &Path) -> bool {
        self.0.executable(p)
    }
}

/// R7-7 (install): a dual install reads a symlinked agent env before any
/// check.
#[test]
fn nc_r7_7_a_dual_install_reads_a_symlinked_env() {
    let c = configs();
    let agent_mode = Mode::Agent(join("https://10.0.0.5:6443"));
    let units = render(&agent_mode, Path::new(DEFAULT_BIN), true).unwrap();
    let roles = running_dual(&units[1].1);
    let reads = std::cell::RefCell::new(Vec::new());
    let read = |p: &Path| -> std::io::Result<String> {
        reads.borrow_mut().push(p.to_path_buf());
        if p == Path::new(AGENT_ENV_FILE) {
            Ok(HOST_GW_ENV.to_owned())
        } else {
            Err(std::io::ErrorKind::NotFound.into())
        }
    };
    let probe = EnvLink(TestProbe::default());
    let host = HostView {
        roles: &roles,
        read: &read,
        probe: &probe,
    };
    let inputs = Inputs {
        unit_dir: Path::new(DEFAULT_UNIT_DIR),
        bin: Path::new(DEFAULT_BIN),
        check_config: Some(&c.voter),
        no_start: false,
    };
    let r = check_host(&agent_mode, &units, &host, &inputs);
    let env = PathBuf::from(AGENT_ENV_FILE);
    assert!(
        !reads.borrow().contains(&env),
        "R7-7 DEFECT: a dual install read {AGENT_ENV_FILE} (a symlink) before any check: {r:?}"
    );
}
