//! DO NOT LAND: install-service r4 negative controls. Each test states the
//! r4 contract for one audit2 round-3 blocker against the r3 code
//! (be26a3f24) and must FAIL on it with "R3-<n> DEFECT".

use std::os::unix::fs::PermissionsExt as _;

use rustkube_server_single::pod_overlay::PodNetworkBackend;

use super::*;

const TOKEN: &str = "abcdef.0123456789abcdef";

fn voter(data: &str, route_only: bool, backend: PodNetworkBackend) -> hostroles::ServerFacts {
    hostroles::ServerFacts {
        data_dir: PathBuf::from(data),
        state_roots: vec![PathBuf::from(data)],
        runs_node: false,
        route_only,
        backend,
    }
}

fn worker(backend: Option<PodNetworkBackend>) -> hostroles::AgentFacts {
    hostroles::AgentFacts {
        data_dir: PathBuf::from(AGENT_DATA_DIR),
        env_files: vec![PathBuf::from(AGENT_ENV_FILE)],
        args: Vec::new(),
        backend,
    }
}

fn join(data_dir: &Path, token_file: PathBuf, ca_cert: PathBuf) -> AgentJoin {
    AgentJoin {
        server: "https://cp.example:6443".to_owned(),
        ca_cert,
        token_file,
        node_name: "worker-1".to_owned(),
        data_dir: data_dir.to_path_buf(),
    }
}

/// A CA file, a 0600 token source and the managed destinations under a
/// fresh temp root.
struct Files {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    ca: PathBuf,
    tok_dst: PathBuf,
    ca_dst: PathBuf,
    kc_dst: PathBuf,
}

fn files() -> Files {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let ca = rk_authn::ClusterCa::generate(
        &rk_authn::CaBootstrapConfig::default(),
        &rk_authn::SystemClock,
    )
    .unwrap();
    let src = root.join("ca-src.crt");
    std::fs::write(&src, ca.cert_pem()).unwrap();
    let agent = root.join("etc/rustkube/agent");
    Files {
        tok_dst: agent.join("join-token"),
        ca_dst: agent.join("ca.crt"),
        kc_dst: agent.join("bootstrap.kubeconfig"),
        _tmp: tmp,
        root,
        ca: src,
    }
}

fn token_at(p: &Path) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, format!("{TOKEN}\n")).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn nc_r3_1_a_voter_root_inside_the_agent_etc_dir_is_refused() {
    // Agent removal erases /etc/rustkube/agent with everything in it.
    let r = may_coexist(
        &voter("/etc/rustkube/agent/voter", true, PodNetworkBackend::HostGw),
        &worker(Some(PodNetworkBackend::HostGw)),
    );
    assert!(
        r.is_err(),
        "R3-1 DEFECT: a voter data root inside /etc/rustkube/agent (removed with the worker) \
         shares the host with a worker"
    );
}

#[test]
fn nc_r3_2_a_bind_mounted_agent_root_is_refused() {
    // The nc leg mounts RK_NC_BIND/voter/store onto RK_NC_BIND/agent.
    let dir = PathBuf::from(
        std::env::var("RK_NC_BIND").unwrap_or_else(|_| panic!("the bind fixture is missing")),
    );
    let r = hostroles::check_disjoint(&[dir.join("agent")], &[dir.join("voter")]);
    assert!(
        r.is_err(),
        "R3-2 DEFECT: an agent root bind-mounted from inside the voter's root passes the alias \
         check (removing the worker empties the voter's store)"
    );
}

#[test]
fn nc_r3_4_an_active_voter_whose_config_changed_is_refused() {
    // The running server started as a node; its YAML now says voter but it
    // was never restarted (the file is newer than any process start).
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "disable-agent: true\nenable-agent-join: true\ndata-dir: {}\n",
            tmp.path().join("voter").display()
        ),
    )
    .unwrap();
    let roles = hostroles::Roles {
        units: vec![hostroles::UnitState {
            name: SERVER_UNIT.to_owned(),
            loaded: true,
            active: true,
            fragment: Some(PathBuf::from("/etc/systemd/system/rustkube.service")),
            ..hostroles::UnitState::default()
        }],
        server: Some(hostroles::unit_settings(&[format!(
            "[Service]\nExecStart={DEFAULT_BIN} server --config {}\n",
            config.display()
        )])),
        ..hostroles::Roles::default()
    };
    let agent = Mode::Agent(join(
        Path::new(AGENT_DATA_DIR),
        PathBuf::from(JOIN_TOKEN_FILE),
        PathBuf::from("/root/ca.crt"),
    ));
    let units = render(&agent, Path::new(DEFAULT_BIN), true).unwrap();
    let r = check_host(&agent, &units, &roles, &|p: &Path| {
        if p == Path::new(AGENT_ENV_FILE) {
            Err(std::io::ErrorKind::NotFound.into())
        } else {
            std::fs::read_to_string(p)
        }
    });
    assert!(
        r.is_err(),
        "R3-4 DEFECT: an active server whose config changed after it started (still a node \
         until restarted) admits a worker"
    );
}

#[test]
fn nc_r3_5_both_roles_must_name_host_gw() {
    // A voter that routes nothing (explicit cni-conf-dir) on vxlan.
    let r = may_coexist(
        &voter("/var/lib/rustkube", false, PodNetworkBackend::Vxlan),
        &worker(Some(PodNetworkBackend::HostGw)),
    );
    assert!(
        r.is_err(),
        "R3-5 DEFECT: a non-routing vxlan voter shares the host with a worker"
    );
    // A worker without an explicit backend adopts a published overlay.
    let r = may_coexist(
        &voter("/var/lib/rustkube", true, PodNetworkBackend::HostGw),
        &worker(None),
    );
    assert!(
        r.is_err(),
        "R3-5 DEFECT: a worker with no explicit host-gw (it may adopt the cluster's overlay) \
         shares the host with a voter"
    );
}

#[test]
fn nc_r3_6_the_agent_is_never_restarted_against_a_legacy_runtime() {
    let tmp = tempfile::tempdir().unwrap();
    let agent = Mode::Agent(join(
        Path::new(AGENT_DATA_DIR),
        tmp.path().join("token"),
        PathBuf::from("/root/ca.crt"),
    ));
    let units = render(&agent, Path::new(DEFAULT_BIN), true).unwrap();
    let new = &units.iter().find(|(n, _)| *n == AGENT_RT_UNIT).unwrap().1;
    // The ea28ca319 runtime unit: /run/rustkube, still running.
    let legacy = new.replace(
        &format!("--run-dir {AGENT_RUN_DIR}"),
        &format!("--run-dir {RUN_DIR}"),
    );
    assert_ne!(&legacy, new);
    let rt = rt_unit_state(Some(&legacy), Some(new));
    let names: Vec<&str> = units.iter().map(|(n, _)| *n).collect();
    let targets = restart_targets(&names, rt);
    assert!(
        !targets.contains(&AGENT_UNIT),
        "R3-6 DEFECT: the new agent is restarted against a running legacy runtime that listens \
         under /run/rustkube: {targets:?}"
    );
}

#[test]
fn nc_r3_7_a_token_source_in_a_removed_tree_is_refused() {
    // Uninstall removes all of /etc/rustkube, not only its agent/ dir.
    let f = files();
    let src = f.root.join("etc/rustkube/operator-token");
    token_at(&src);
    let j = join(&f.root.join("worker"), src, f.ca.clone());
    let r = write_agent_files(&j, None, &f.tok_dst, &f.ca_dst, &f.kc_dst);
    assert!(
        r.is_err(),
        "R3-7 DEFECT: a --token-file source inside /etc/rustkube (removed by uninstall) is \
         accepted: {r:?}"
    );
}

#[test]
fn nc_r3_8_an_explicit_missing_token_file_is_refused() {
    let f = files();
    let j = join(
        &f.root.join("worker"),
        f.root.join("no-such-token"),
        f.ca.clone(),
    );
    let r = write_agent_files(&j, None, &f.tok_dst, &f.ca_dst, &f.kc_dst);
    let wrote = f.ca_dst.exists();
    assert!(
        r.is_err() && !wrote,
        "R3-8 DEFECT: an explicit --token-file that does not exist is accepted ({r:?}; files \
         written: {wrote})"
    );
}

#[test]
fn nc_r3_9_a_symlinked_agent_data_root_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let agent = Mode::Agent(join(
        &link.join("worker"),
        PathBuf::from(JOIN_TOKEN_FILE),
        PathBuf::from("/root/ca.crt"),
    ));
    let r = render(&agent, Path::new(DEFAULT_BIN), true);
    assert!(
        r.is_err(),
        "R3-9 DEFECT: an agent --data-dir under a symlink is accepted (uninstall removes it by \
         path)"
    );
}
