//! DO NOT LAND: install-service r7 negative controls, run on the r6 head
//! ed62f7b6e. Each test fails there with its "R6-<n> DEFECT" message.

use super::*;

/// [`check_host`] on a dual-role host with the default units and host-gw
/// configuration, `bin` the incoming binary.
fn nc_dual_check(
    roles: &hostroles::Roles,
    mode: &Mode,
    probe: &dyn colocation::Probe,
    bin: &Path,
) -> Result<Option<&'static str>, String> {
    let c = configs();
    let units = render(mode, bin, true).unwrap();
    let read = |p: &Path| -> std::io::Result<String> {
        if p == Path::new(AGENT_ENV_FILE) {
            Ok(HOST_GW_ENV.to_owned())
        } else if p == Path::new(ENV_FILE) {
            Err(std::io::ErrorKind::NotFound.into())
        } else {
            std::fs::read_to_string(p)
        }
    };
    let host = HostView {
        roles,
        read: &read,
        probe,
    };
    let inputs = Inputs {
        unit_dir: Path::new(DEFAULT_UNIT_DIR),
        bin,
        check_config: Some(&c.voter),
        no_start: false,
    };
    check_host(mode, &units, &host, &inputs)
}

/// R6-2: a running runtime started for /srv/worker (default unit files
/// restored since) must refuse a dual install, both orders.
#[test]
fn nc_r6_2_a_drifted_running_runtime_is_refused() {
    let agent_mode = Mode::Agent(join("https://10.0.0.5:6443"));
    let units = render(&agent_mode, Path::new(DEFAULT_BIN), true).unwrap();
    let rt_fragment = Path::new(DEFAULT_UNIT_DIR).join(AGENT_RT_UNIT);
    let mut roles = running_dual(&units[1].1);
    roles.units.push(hostroles::UnitState {
        name: AGENT_RT_UNIT.to_owned(),
        loaded: true,
        active: true,
        fragment: Some(rt_fragment.clone()),
        main_pid: Some(13),
        ..hostroles::UnitState::default()
    });
    roles.agent_rt = true;
    let drifted: Vec<String> = units[0]
        .1
        .lines()
        .find_map(|l| l.strip_prefix("ExecStart="))
        .unwrap()
        .replace(AGENT_DATA_DIR, "/srv/worker")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let mut probe = TestProbe::default();
    probe.files.insert(rt_fragment, units[0].1.clone());
    probe.cmdlines.insert(13, drifted);
    for mode in [&agent_mode, &Mode::Server] {
        match nc_dual_check(&roles, mode, &probe, Path::new(DEFAULT_BIN)) {
            Ok(_) => panic!(
                "R6-2 DEFECT: a dual install beside a runtime running /srv/worker passes ({})",
                if matches!(mode, Mode::Server) {
                    "server"
                } else {
                    "agent"
                }
            ),
            Err(e) => assert!(
                e.contains("stop rustkube-agent and rustkube-agent-rt"),
                "R6-2 DEFECT: refused without the coordinated stop: {e}"
            ),
        }
    }
}

/// R6-5: a voter that runs /opt/old/rustkube (not an executable file on
/// this host) must refuse an agent install from another binary; the units
/// must be Type=exec.
#[test]
fn nc_r6_5_a_peer_that_could_not_start_again_is_refused() {
    let agent_mode = Mode::Agent(join("https://10.0.0.5:6443"));
    let new = Path::new("/opt/rk-nc-new/rustkube");
    let mut roles = running_dual(&render(&agent_mode, new, true).unwrap()[1].1);
    roles.server = Some(hostroles::unit_settings(&[format!(
        "[Service]\nEnvironmentFile=-{ENV_FILE}\nExecStart=/opt/rk-nc-old/rustkube server\n"
    )]));
    let r = nc_dual_check(&roles, &agent_mode, &TestProbe::default(), new);
    assert!(
        r.as_ref()
            .is_err_and(|e| e.contains("rustkube.service runs /opt/rk-nc-old/rustkube")),
        "R6-5 DEFECT: an agent install restarts a voter whose executable cannot start: {r:?}"
    );
}

/// R6-5: every rendered unit is Type=exec (an exec failure fails the job).
#[test]
fn nc_r6_5_units_are_type_exec() {
    let units = render(&Mode::Server, Path::new(DEFAULT_BIN), true).unwrap();
    assert!(
        units[0].1.lines().any(|l| l == "Type=exec"),
        "R6-5 DEFECT: the server unit is not Type=exec, so a failed exec after a restart \
         is reported as success"
    );
}

/// R6-6: a server install beside the rc16 worker pair names the sequence.
#[test]
fn nc_r6_6_a_server_beside_an_rc16_worker_gets_the_sequence() {
    let rc16 = format!(
        "[Service]\nEnvironmentFile=-{ENV_FILE}\nExecStart={DEFAULT_BIN} agent --join \
         https://10.0.0.5:6443 --token-file /etc/rustkube/join-token --data-dir \
         {AGENT_DATA_DIR} $RUSTKUBE_AGENT_ARGS\n"
    );
    let unit = |name: &str| hostroles::UnitState {
        name: name.to_owned(),
        loaded: true,
        fragment: Some(Path::new(DEFAULT_UNIT_DIR).join(name)),
        ..hostroles::UnitState::default()
    };
    let roles = hostroles::Roles {
        units: vec![unit(AGENT_UNIT), unit(AGENT_RT_UNIT)],
        agent: Some(hostroles::unit_settings(&[rc16])),
        agent_rt: true,
        ..hostroles::Roles::default()
    };
    let r = nc_dual_check(
        &roles,
        &Mode::Server,
        &TestProbe::default(),
        Path::new(DEFAULT_BIN),
    );
    let e = r.expect_err("refused");
    assert!(
        e.contains("`systemctl disable --now"),
        "R6-6 DEFECT: a server install beside the rc16 worker gives no sequence: {e}"
    );
}
