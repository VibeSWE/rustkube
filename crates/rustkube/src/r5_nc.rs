//! DO NOT LAND: install-service r5 negative controls. Each test states the
//! r5 contract for one audit2 round-4 blocker against the r4 code
//! (5acd7d3c2), through the function r4's preflight calls, and must FAIL
//! on it with "R4-<n> DEFECT".

use std::collections::BTreeMap;

use super::*;

const TOKEN: &str = "abcdef.0123456789abcdef";
const HOST_GW_ENV: &str = "RUSTKUBE_AGENT_ARGS=--pod-network-backend host-gw\n";

/// A host: file texts with mtimes, process start times and argv by pid.
#[derive(Default)]
struct Host {
    files: BTreeMap<PathBuf, (String, i64)>,
    metas: BTreeMap<PathBuf, colocation::Meta>,
    started: Option<i64>,
    cmdlines: BTreeMap<u32, Vec<String>>,
}

impl colocation::Probe for Host {
    fn meta(&self, p: &Path) -> Option<colocation::Meta> {
        self.metas.get(p).copied().or_else(|| {
            self.files.get(p).map(|(_, mtime)| colocation::Meta {
                mtime: *mtime,
                ..colocation::Meta::default()
            })
        })
    }
    fn list(&self, _: &Path) -> Vec<String> {
        Vec::new()
    }
    fn read(&self, p: &Path) -> std::io::Result<String> {
        self.files
            .get(p)
            .map(|(t, _)| t.clone())
            .ok_or_else(|| std::io::ErrorKind::NotFound.into())
    }
    fn started(&self, _: u32) -> Option<i64> {
        self.started
    }
    fn cmdline(&self, pid: u32) -> Option<Vec<String>> {
        self.cmdlines.get(&pid).cloned()
    }
}

fn join() -> AgentJoin {
    AgentJoin {
        server: "https://10.0.0.5:6443".to_owned(),
        ca_cert: PathBuf::from("/root/ca.crt"),
        token_file: None,
        node_name: "worker-1".to_owned(),
        data_dir: PathBuf::from(AGENT_DATA_DIR),
    }
}

/// A voter configuration file: the default data dir plus `extra`.
fn voter_yaml(dir: &Path, extra: &str) -> PathBuf {
    let p = dir.join("voter.yaml");
    std::fs::write(
        &p,
        format!(
            "data-dir: {}\ndisable-agent: true\nenable-agent-join: true\n\
             pod-network-backend: host-gw\n{extra}",
            rustkube_server_single::DEFAULT_DATA_DIR
        ),
    )
    .unwrap();
    p
}

/// The installed server unit (its environment from `rustkube.env`).
fn server_settings() -> hostroles::UnitSettings {
    hostroles::unit_settings(&[format!(
        "[Service]\nEnvironmentFile=-{ENV_FILE}\nExecStart={DEFAULT_BIN} server\n"
    )])
}

/// r4's admission ([`check_host`]) for `mode` on `roles`, the server's env
/// file `server_env`, the agent's `agent_env`, `check_config`, `probe`.
fn admit(
    mode: &Mode,
    roles: &hostroles::Roles,
    env: (Option<&str>, Option<&str>),
    check_config: Option<&Path>,
    probe: &Host,
) -> Result<(), String> {
    let units = render(mode, Path::new(DEFAULT_BIN), true).unwrap();
    let read = |p: &Path| -> std::io::Result<String> {
        let pick = |v: Option<&str>| {
            v.map(str::to_owned)
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
        };
        if p == Path::new(ENV_FILE) {
            pick(env.0)
        } else if p == Path::new(AGENT_ENV_FILE) {
            pick(env.1)
        } else {
            std::fs::read_to_string(p)
        }
    };
    let host = HostView {
        roles,
        read: &read,
        probe,
    };
    check_host(
        mode,
        &units,
        &host,
        Path::new(DEFAULT_UNIT_DIR),
        check_config,
    )
}

fn unit(name: &str, active: bool, pid: u32) -> hostroles::UnitState {
    hostroles::UnitState {
        name: name.to_owned(),
        loaded: true,
        active,
        fragment: Some(Path::new(DEFAULT_UNIT_DIR).join(name)),
        main_pid: Some(pid),
        ..hostroles::UnitState::default()
    }
}

fn agent_roles() -> hostroles::Roles {
    let units = render(&Mode::Agent(join()), Path::new(DEFAULT_BIN), true).unwrap();
    hostroles::Roles {
        agent: Some(hostroles::unit_settings(core::slice::from_ref(&units[1].1))),
        agent_rt: true,
        ..hostroles::Roles::default()
    }
}

/// R4-1 / D1: a voter whose BPF pin root is its PKI (or store) is refused
/// on a dual-role host.
#[test]
fn nc_r4_1_a_pin_root_in_the_voters_pki_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    for dir in ["pki", "store"] {
        let yaml = voter_yaml(
            tmp.path(),
            &format!("proxy-bpf-pin-root: /var/lib/rustkube/{dir}\n"),
        );
        let roles = hostroles::Roles {
            server: Some(server_settings()),
            ..hostroles::Roles::default()
        };
        let env = format!("RUSTKUBE_CONFIG={}\n", yaml.display());
        let r = admit(
            &Mode::Agent(join()),
            &roles,
            (Some(&env), Some(HOST_GW_ENV)),
            None,
            &Host::default(),
        );
        assert!(
            r.is_err(),
            "R4-1 DEFECT: a worker is admitted beside a voter whose \
             proxy-bpf-pin-root is /var/lib/rustkube/{dir}"
        );
    }
}

/// R4-2 / D1: the voter's configuration in another file (its env file
/// names it) is refused.
#[test]
fn nc_r4_2_the_voters_config_elsewhere_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let yaml = voter_yaml(tmp.path(), "");
    let env = format!("RUSTKUBE_CONFIG={}\n", yaml.display());
    let roles = hostroles::Roles {
        server: Some(server_settings()),
        ..hostroles::Roles::default()
    };
    let r = admit(
        &Mode::Agent(join()),
        &roles,
        (Some(&env), Some(HOST_GW_ENV)),
        None,
        &Host::default(),
    );
    assert!(
        r.is_err(),
        "R4-2 DEFECT: a worker is admitted beside a voter reading its configuration from {} \
         (not /etc/rustkube/config.yaml)",
        yaml.display()
    );
}

/// R4-2 / D2: a symlinked default PKI dir is refused.
#[test]
fn nc_r4_2_a_symlinked_default_pki_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let yaml = voter_yaml(tmp.path(), "");
    let roles = hostroles::Roles {
        server: Some(server_settings()),
        ..hostroles::Roles::default()
    };
    let mut host = Host::default();
    host.metas.insert(
        PathBuf::from("/var/lib/rustkube/pki"),
        colocation::Meta {
            symlink: true,
            dev: 1,
            ..colocation::Meta::default()
        },
    );
    let env = format!("RUSTKUBE_CONFIG={}\n", yaml.display());
    let r = admit(
        &Mode::Agent(join()),
        &roles,
        (Some(&env), Some(HOST_GW_ENV)),
        None,
        &host,
    );
    assert!(
        r.is_err(),
        "R4-2 DEFECT: a worker is admitted although /var/lib/rustkube/pki is a symlink"
    );
}

/// R4-4: a running worker started on vxlan, its agent.env now host-gw with
/// an older mtime: adding the voter is refused (live argv differ).
#[test]
fn nc_r4_4_a_running_worker_is_compared_by_its_live_argv() {
    let tmp = tempfile::tempdir().unwrap();
    let yaml = voter_yaml(tmp.path(), "");
    let mut roles = agent_roles();
    roles.units = vec![unit(AGENT_UNIT, true, 12)];
    let mut host = Host {
        started: Some(1000),
        ..Host::default()
    };
    host.files
        .insert(PathBuf::from(AGENT_ENV_FILE), (HOST_GW_ENV.to_owned(), 900));
    let units = render(&Mode::Agent(join()), Path::new(DEFAULT_BIN), true).unwrap();
    let settings = hostroles::unit_settings(core::slice::from_ref(&units[1].1));
    let env: BTreeMap<String, String> = [(
        "RUSTKUBE_AGENT_ARGS".to_owned(),
        "--pod-network-backend vxlan".to_owned(),
    )]
    .into();
    let mut live = vec![DEFAULT_BIN.to_owned(), "agent".to_owned()];
    live.extend(hostroles::agent_config(&settings, &env).unwrap().1);
    host.cmdlines.insert(12, live);
    let r = admit(
        &Mode::Server,
        &roles,
        (None, Some(HOST_GW_ENV)),
        Some(&yaml),
        &host,
    );
    assert!(
        r.is_err(),
        "R4-4 DEFECT: a voter is admitted beside a worker still running vxlan (agent.env \
         rewritten to host-gw with a preserved mtime)"
    );
}

/// R4-4: a running voter whose start settings cannot be established (no
/// record) is "restart it first".
#[test]
fn nc_r4_4_a_running_voter_without_a_record_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let yaml = voter_yaml(tmp.path(), "");
    let roles = hostroles::Roles {
        server: Some(server_settings()),
        units: vec![unit(SERVER_UNIT, true, 11)],
        ..hostroles::Roles::default()
    };
    let host = Host {
        started: Some(1000),
        ..Host::default()
    };
    let env = format!("RUSTKUBE_CONFIG={}\n", yaml.display());
    let r = admit(
        &Mode::Agent(join()),
        &roles,
        (Some(&env), Some(HOST_GW_ENV)),
        None,
        &host,
    );
    assert!(
        r.is_err(),
        "R4-4 DEFECT: a worker is admitted beside a running voter whose settings at start \
         are unknown (file times only)"
    );
}

/// R4-5: agent.env overriding --data-dir is refused on a single-role
/// agent install, and adding the voter checks the worker's runtime.
#[test]
fn nc_r4_5_the_agents_final_command_and_runtime_are_checked() {
    let env = "RUSTKUBE_AGENT_ARGS=--pod-network-backend host-gw --data-dir /srv/other\n";
    let r = admit(
        &Mode::Agent(join()),
        &hostroles::Roles::default(),
        (None, Some(env)),
        None,
        &Host::default(),
    );
    let tmp = tempfile::tempdir().unwrap();
    let yaml = voter_yaml(tmp.path(), "");
    let mut roles = agent_roles();
    roles.units = vec![unit(AGENT_RT_UNIT, true, 13)];
    let mut host = Host::default();
    host.cmdlines.insert(
        13,
        [
            "/usr/local/bin/rustkube",
            "__rt",
            "--anchor",
            "rustkube-agent-rt",
        ]
        .map(str::to_owned)
        .into_iter()
        .chain(
            "--run-dir /run/rustkube --log-root /srv/x/logs --cgroup-parent \
                 /sys/fs/cgroup/rustkube"
                .split(' ')
                .map(str::to_owned),
        )
        .collect(),
    );
    let s = admit(
        &Mode::Server,
        &roles,
        (None, Some(HOST_GW_ENV)),
        Some(&yaml),
        &host,
    );
    assert!(
        r.is_err() && s.is_err(),
        "R4-5 DEFECT: agent.env --data-dir /srv/other admitted: {r:?}; a voter admitted \
         beside a worker runtime on the legacy layout: {s:?}"
    );
}

/// R4-6: a token source inside a tree the production removal plan removes
/// (a retained server config's run dir) is refused.
#[test]
fn nc_r4_6_token_sources_follow_the_real_removal_plan() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let srv = root.join("srv/rk");
    let yaml = root.join("retained.yaml");
    std::fs::write(
        &yaml,
        format!(
            "data-dir: {}\nruntime-socket: {}/rt.sock\n",
            rustkube_server_single::DEFAULT_DATA_DIR,
            srv.display()
        ),
    )
    .unwrap();
    let cmd = rustkube_server_single::cli::parse_args_with_config_env(
        ["server"],
        Some(yaml.display().to_string().as_str()),
    )
    .unwrap();
    let rustkube_server_single::cli::Command::RunSingleNode(cfg) = cmd else {
        panic!("not a server");
    };
    let mut layout = crate::uninstall::Layout::defaults();
    layout.add_server(&cfg);
    std::fs::create_dir_all(&srv).unwrap();
    let removed = RemovedTrees::host(Path::new(AGENT_DATA_DIR));
    let missed: Vec<&PathBuf> = layout
        .run_dirs
        .iter()
        .filter(|d| removed.holding(&d.join("token")).is_none())
        .collect();
    let bind = std::env::var("RK_NC_BIND").ok().map(PathBuf::from);
    let alias_missed = bind.as_ref().is_some_and(|b| {
        let r = RemovedTrees {
            trees: vec![b.join("voter")],
            rustkube_children_of: Vec::new(),
        };
        r.holding(&b.join("agent/token")).is_none()
    });
    assert!(
        missed.is_empty() && !alias_missed,
        "R4-6 DEFECT: uninstall removes {missed:?} but a token source there passes; a bind \
         alias of a removed dir passes: {alias_missed}"
    );
}

/// R4-7: RUSTKUBE_JOIN_TOKEN with an explicit (missing) --token-file is an
/// error.
#[test]
fn nc_r4_7_an_env_token_and_a_token_file_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let ca = rk_authn::ClusterCa::generate(
        &rk_authn::CaBootstrapConfig::default(),
        &rk_authn::SystemClock,
    )
    .unwrap();
    let src = root.join("ca.crt");
    std::fs::write(&src, ca.cert_pem()).unwrap();
    let mut j = join();
    j.ca_cert = src;
    j.token_file = Some(root.join("absent"));
    let etc = root.join("etc");
    let removed = RemovedTrees {
        trees: vec![etc.clone()],
        rustkube_children_of: Vec::new(),
    };
    let r = write_agent_files(
        &j,
        Some(TOKEN),
        &etc.join("join-token"),
        &etc.join("ca.crt"),
        &etc.join("kc"),
        &removed,
    );
    assert!(
        r.is_err(),
        "R4-7 DEFECT: RUSTKUBE_JOIN_TOKEN with --token-file {} (missing) wrote the env token",
        root.join("absent").display()
    );
}

/// R4-8: the data-root check of the preflight refuses a symlinked
/// kubelet/pods.
#[test]
fn nc_r4_8_the_volume_root_is_real_all_the_way_down() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("worker");
    std::fs::create_dir_all(data.join("kubelet")).unwrap();
    std::os::unix::fs::symlink(tmp.path(), data.join("kubelet/pods")).unwrap();
    assert!(
        real_dirs("--data-dir", &data).is_err(),
        "R4-8 DEFECT: the preflight accepts {} with kubelet/pods a symlink",
        data.display()
    );
}

/// R4-10: --print with --check is refused; --check-config must parse with
/// no worker on the host.
#[test]
fn nc_r4_10_check_modes_check() {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    let both = parse(&s(&["--print", "--check"])).is_err();
    let missing = admit(
        &Mode::Server,
        &hostroles::Roles::default(),
        (None, None),
        Some(Path::new("/nonexistent/config.yaml")),
        &Host::default(),
    );
    assert!(
        both && missing.is_err(),
        "R4-10 DEFECT: --print --check accepted: {}; --check-config of a missing file on a \
         server-only host passes: {missing:?}",
        !both
    );
}
