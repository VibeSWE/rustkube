use std::collections::BTreeMap;
use std::io;

use super::*;
use crate::hostroles::{self, UnitState};

fn pb(s: &str) -> PathBuf {
    PathBuf::from(s)
}

fn sv(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

/// A host for [`Probe`]: `lstat` results, directory listings, files and
/// one process.
#[derive(Default)]
struct Fake {
    metas: BTreeMap<PathBuf, Meta>,
    dirs: BTreeMap<PathBuf, Vec<String>>,
    files: BTreeMap<PathBuf, String>,
    started: Option<i64>,
}

impl Fake {
    /// Every root and its ancestors as plain directories on device 1.
    fn default_host() -> Self {
        let mut f = Self::default();
        for root in ROOTS.map(Path::new) {
            for p in root.ancestors() {
                f.metas.insert(
                    p.to_path_buf(),
                    Meta {
                        dev: 1,
                        ..Meta::default()
                    },
                );
            }
        }
        f
    }
}

impl Probe for Fake {
    fn meta(&self, p: &Path) -> Option<Meta> {
        self.metas.get(p).copied()
    }
    fn list(&self, dir: &Path) -> Vec<String> {
        self.dirs.get(dir).cloned().unwrap_or_default()
    }
    fn read(&self, p: &Path) -> io::Result<String> {
        self.files
            .get(p)
            .cloned()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }
    fn started(&self, _: u32) -> Option<i64> {
        self.started
    }
    fn cmdline(&self, _: u32) -> Option<Vec<String>> {
        None
    }
}

/// The voter's layout from the real server parser with `yaml` as its
/// configuration file (plus the default `data-dir`, which a non-root test
/// run would otherwise move to the user's home).
fn voter(yaml: &str) -> ServerLayout {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("voter.yaml");
    std::fs::write(&path, format!("data-dir: {VOTER_DATA_DIR}\n{yaml}")).unwrap();
    let config = path.to_str().unwrap();
    let argv = rustkube_server_single::config_file::with_config_args(
        Vec::new(),
        Some(config),
        Path::new("/nonexistent"),
    )
    .unwrap();
    let cmd =
        rustkube_server_single::cli::parse_args_with_config_env(["server"], Some(config)).unwrap();
    ServerLayout::of(&cmd, argv).unwrap()
}

const VOTER: &str = "disable-agent: true\npod-network-backend: host-gw\n";

/// The default agent layout from the real agent parser, plus `extra`.
fn agent(extra: &[&str]) -> AgentLayout {
    let mut argv = sv(&[
        "--bootstrap-kubeconfig",
        "/etc/rustkube/agent/bootstrap-kubeconfig",
        "--node-name",
        "w1",
        "--client-ca-file",
        "/etc/rustkube/agent/cluster-ca.crt",
        "--kubelet-port",
        "0",
        "--data-dir",
        AGENT_DATA_DIR,
        "--runtime-socket",
        AGENT_RUNTIME_SOCKET,
        "--cgroup-parent",
        AGENT_CGROUP_PARENT,
    ]);
    argv.extend(sv(extra));
    let crate::agent::AgentCommand::Run(cfg) = crate::agent::parse_args(&argv).unwrap() else {
        panic!("not a run command");
    };
    AgentLayout::of(&cfg, argv)
}

const HOST_GW: [&str; 2] = ["--pod-network-backend", "host-gw"];

#[test]
fn the_default_layout_passes() {
    let s = voter(VOTER);
    assert_eq!(s.data_dir, pb(VOTER_DATA_DIR));
    check_server(&s, true).unwrap();
    let a = agent(&HOST_GW);
    assert_eq!(a.runtime_socket, Some(pb(AGENT_RUNTIME_SOCKET)));
    check_agent(&a, true).unwrap();
    check_roots(&Fake::default_host()).unwrap();
    check_units(&[], &Fake::default_host()).unwrap();
}

/// R3-1 / R3-3: custom roots, a Raft TLS dir in the agent's tree, a
/// runtime socket elsewhere and any other server path inside the agent's
/// trees are refused.
#[test]
fn custom_server_paths_are_refused() {
    let mut s = voter(VOTER);
    s.data_dir = pb("/srv/voter");
    let e = check_server(&s, true).unwrap_err();
    assert!(e.contains("data-dir is /srv/voter"), "{e}");
    let e = check_server(
        &voter(&format!("{VOTER}runtime-socket: /srv/rk/rt.sock\n")),
        true,
    )
    .unwrap_err();
    assert!(e.contains("runtime-socket"), "{e}");
    let mut s = voter(VOTER);
    s.raft_tls_dir = Some(pb("/var/lib/rustkube-agent/peer"));
    let e = check_server(&s, true).unwrap_err();
    assert!(e.contains("raft-tls-dir"), "{e}");
    s.raft_tls_dir = Some(pb(VOTER_PKI_DIR));
    check_server(&s, true).unwrap();
    let e = check_server(
        &voter(&format!(
            "{VOTER}kubeconfig: /etc/rustkube/agent/admin.kubeconfig\n"
        )),
        true,
    )
    .unwrap_err();
    assert!(e.contains("inside the agent's trees"), "{e}");
}

/// R3-5: host-gw named explicitly by both roles, whatever the voter's
/// routing; an agent without one would take a published or cached
/// (possibly overlay) backend.
#[test]
fn both_roles_must_name_host_gw() {
    // A voter that routes nothing (no default CNI) still needs it.
    for yaml in [
        "disable-agent: true\n",
        "disable-agent: true\nno-default-cni: true\npod-network-backend: vxlan\n",
        "disable-agent: true\npod-network-backend: auto\n",
    ] {
        let e = check_server(&voter(yaml), true).unwrap_err();
        assert!(
            e.contains("pod-network-backend: host-gw") && e.contains("L2"),
            "{e}"
        );
        check_server(&voter(yaml), false).unwrap();
    }
    for extra in [&[][..], &["--pod-network-backend", "vxlan"][..]] {
        let e = check_agent(&agent(extra), true).unwrap_err();
        assert!(e.contains("RUSTKUBE_AGENT_ARGS"), "{e}");
    }
    assert_eq!(
        explicit_backend(&sv(&["--pod-network-backend=auto"])).as_deref(),
        Some("auto")
    );
    assert_eq!(
        explicit_backend(&sv(&[
            "--pod-network-backend=vxlan",
            "--pod-network-backend",
            "host-gw"
        ]))
        .as_deref(),
        Some("host-gw")
    );
}

#[test]
fn custom_agent_paths_are_refused() {
    let mut a = agent(&HOST_GW);
    a.data_dir = pb("/srv/worker");
    let e = check_agent(&a, true).unwrap_err();
    assert!(e.contains("data-dir is /srv/worker"), "{e}");
    let mut a = agent(&HOST_GW);
    a.runtime_socket = Some(pb("/run/rustkube/rt.sock"));
    assert!(
        check_agent(&a, true)
            .unwrap_err()
            .contains("runtime-socket")
    );
    let mut a = agent(&HOST_GW);
    a.argv
        .push("--device-plugin-dir=/var/lib/rustkube/plugins".to_owned());
    let e = check_agent(&a, true).unwrap_err();
    assert!(e.contains("inside the server's trees"), "{e}");
}

/// R3-4: units only as plain `/etc/systemd/system` fragments; any RustKube
/// drop-in, a shadowing copy and a generic drop-in that changes the
/// environment are refused; a harmless generic drop-in is not.
#[test]
fn units_must_be_plain_etc_fragments() {
    let unit = |name: &str, fragment: &str| UnitState {
        name: name.to_owned(),
        loaded: true,
        fragment: Some(pb(fragment)),
        ..UnitState::default()
    };
    let host = Fake::default_host();
    let ok = unit("rustkube.service", "/etc/systemd/system/rustkube.service");
    check_units(core::slice::from_ref(&ok), &host).unwrap();
    let e = check_units(
        &[unit(
            "rustkube.service",
            "/run/systemd/system/rustkube.service",
        )],
        &host,
    )
    .unwrap_err();
    assert!(e.contains("loaded from /run/systemd/system"), "{e}");
    let mut with_dropin = ok.clone();
    with_dropin.dropins = vec![pb("/etc/systemd/system/rustkube.service.d/env.conf")];
    assert!(
        check_units(&[with_dropin], &host)
            .unwrap_err()
            .contains("drop-in")
    );
    for (dir, name) in [
        ("/etc/systemd/system", "rustkube.service.d"),
        ("/run/systemd/system", "rustkube-agent.service.d"),
        ("/usr/lib/systemd/system", "rustkube-.service.d"),
        ("/run/systemd/system", "rustkube.service"),
    ] {
        let mut h = Fake::default_host();
        h.dirs.insert(pb(dir), vec![name.to_owned()]);
        let e = check_units(&[], &h).unwrap_err();
        assert!(e.contains(name), "{e}");
    }
    let mut h = Fake::default_host();
    h.dirs
        .insert(pb("/usr/lib/systemd/system"), vec!["service.d".to_owned()]);
    h.dirs.insert(
        pb("/usr/lib/systemd/system/service.d"),
        vec!["10-timeout-abort.conf".to_owned()],
    );
    let conf = pb("/usr/lib/systemd/system/service.d/10-timeout-abort.conf");
    h.files.insert(
        conf.clone(),
        "[Service]\nTimeoutStopFailureMode=abort\n".to_owned(),
    );
    check_units(&[], &h).unwrap();
    h.files.insert(
        conf,
        "[Service]\nEnvironment=RUSTKUBE_CONFIG=/srv/node.yaml\n".to_owned(),
    );
    assert!(check_units(&[], &h).unwrap_err().contains("every service"));
}

/// R3-2 / R3-9: no symlink at or above a root, no mount point at a root.
#[test]
fn symlinked_and_mounted_roots_are_refused() {
    let mut h = Fake::default_host();
    h.metas.insert(
        pb(AGENT_DATA_DIR),
        Meta {
            dev: 2,
            ..Meta::default()
        },
    );
    let e = check_roots(&h).unwrap_err();
    assert!(
        e.contains("mount point") && e.contains(AGENT_DATA_DIR),
        "{e}"
    );
    let mut h = Fake::default_host();
    h.metas.insert(
        pb("/var/lib"),
        Meta {
            symlink: true,
            dev: 1,
            ..Meta::default()
        },
    );
    let e = check_roots(&h).unwrap_err();
    assert!(e.contains("/var/lib is a symlink"), "{e}");
    // Missing roots are fine (a fresh host).
    let mut h = Fake::default_host();
    h.metas.remove(Path::new(AGENT_RUN_DIR));
    check_roots(&h).unwrap();
}

/// R3-2: a same-filesystem bind mount keeps the device; the mount table
/// tells it.
#[test]
fn a_bind_mount_from_the_mount_table_is_refused() {
    let mut h = Fake::default_host();
    h.files.insert(
        pb(MOUNTINFO),
        format!(
            "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             90 22 8:1 /srv/w {AGENT_DATA_DIR} rw - ext4 /dev/sda1 rw\n"
        ),
    );
    let e = check_roots(&h).unwrap_err();
    assert!(
        e.contains("mount point") && e.contains(AGENT_DATA_DIR),
        "{e}"
    );
    assert_eq!(
        mount_points("36 35 98:0 /mnt1 /mnt\\040two\\134x rw - ext3 /dev/r rw\n"),
        vec![pb("/mnt two\\x")]
    );
}

/// R3-2 with a real bind mount (same filesystem, same device): the verify
/// workflow binds `RK_R4_BIND_FIXTURE` onto another directory and the
/// real [`Host`] probe refuses it as a root.
#[test]
fn a_real_bind_mount_is_a_mount_point() {
    let Ok(dir) = std::env::var("RK_R4_BIND_FIXTURE") else {
        return;
    };
    let root = Path::new(&dir);
    let e = roots_are_plain(&[root], &Host).unwrap_err();
    assert!(e.contains("mount point"), "{e}");
    roots_are_plain(&[root.parent().unwrap()], &Host).unwrap();
}

/// R3-4: a running role whose files changed after it started is refused.
#[test]
fn a_running_role_must_run_its_files() {
    let mut u = UnitState {
        name: "rustkube.service".to_owned(),
        loaded: true,
        active: true,
        main_pid: Some(42),
        ..UnitState::default()
    };
    let mut h = Fake::default_host();
    let config = pb("/etc/rustkube/config.yaml");
    h.metas.insert(
        config.clone(),
        Meta {
            mtime: 100,
            ..Meta::default()
        },
    );
    h.started = Some(100);
    not_drifted(&u, core::slice::from_ref(&config), &h).unwrap();
    h.metas.insert(
        config.clone(),
        Meta {
            mtime: 101,
            ..Meta::default()
        },
    );
    let e = not_drifted(&u, core::slice::from_ref(&config), &h).unwrap_err();
    assert!(e.contains("changed after rustkube.service started"), "{e}");
    h.started = None;
    assert!(not_drifted(&u, core::slice::from_ref(&config), &h).is_err());
    u.active = false;
    not_drifted(&u, &[config], &h).unwrap();
}

#[test]
fn a_running_voter_must_show_no_node() {
    let u = UnitState {
        name: "rustkube.service".to_owned(),
        active: true,
        ..UnitState::default()
    };
    let mut h = Fake::default_host();
    voter_runs_no_node(&u, &h).unwrap();
    h.files.insert(
        pb("/sys/fs/cgroup/rustkube/cgroup.events"),
        "populated 1\nfrozen 0\n".to_owned(),
    );
    assert!(
        voter_runs_no_node(&u, &h)
            .unwrap_err()
            .contains("node of its own")
    );
    h.files.clear();
    h.metas.insert(pb(VOTER_RUNTIME_SOCKET), Meta::default());
    assert!(voter_runs_no_node(&u, &h).is_err());
}

/// R3-6: the running runtime's settings, from its real argv, must match.
#[test]
fn an_incompatible_running_runtime_is_refused() {
    let new = sv(&[
        "--anchor",
        "rustkube-agent-rt",
        "--run-dir",
        AGENT_RUN_DIR,
        "--launch",
        "/usr/local/bin/rustkube",
        "--log-root",
        "/var/lib/rustkube-agent/logs",
        "--volume-root",
        "/var/lib/rustkube-agent/kubelet/pods",
        "--cgroup-parent",
        AGENT_CGROUP_PARENT,
    ]);
    let mut running = sv(&["/usr/local/bin/rustkube", "__anchor", "--socket", "x", "--"]);
    running.extend(sv(&["/usr/local/bin/rustkube", "__rt"]));
    running.extend(new.clone());
    let args = rt_args_of(&running).unwrap();
    rt_compatible(&args, &new).unwrap();
    // The legacy layout: its runtime listens under /run/rustkube.
    let legacy: Vec<String> = args
        .iter()
        .map(|w| {
            if w == AGENT_RUN_DIR {
                "/run/rustkube".to_owned()
            } else {
                w.clone()
            }
        })
        .collect();
    let e = rt_compatible(&legacy, &new).unwrap_err();
    assert!(
        e.contains("run dir (socket) /run/rustkube -> /run/rustkube-agent"),
        "{e}"
    );
    assert!(
        e.contains("systemctl stop rustkube-agent rustkube-agent-rt"),
        "{e}"
    );
    let moved: Vec<String> = new
        .iter()
        .map(|w| w.replace("/var/lib/rustkube-agent", "/srv/worker"))
        .collect();
    let e = rt_compatible(&args, &moved).unwrap_err();
    assert!(e.contains("volume root") && e.contains("log root"), "{e}");
    assert!(rt_compatible(&sv(&["--bogus"]), &new).is_err());
    assert_eq!(rt_args_of(&sv(&["/bin/sleep", "1"])), None);
}

#[test]
fn process_start_reads_proc() {
    let stat = "42 (rust kube) S 1 42 42 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 12345 0 0";
    assert_eq!(process_start(stat, "cpu 1 2\nbtime 1000\n"), Some(1123));
    assert_eq!(process_start("garbage", "btime 1"), None);
}

#[test]
fn main_pid_is_parsed() {
    let units = hostroles::parse_show(
        "Id=rustkube.service\nActiveState=active\nMainPID=4242\n\nId=x\nMainPID=0\n",
        &["rustkube.service", "x"],
    );
    assert_eq!(units[0].main_pid, Some(4242));
    assert_eq!(units[1].main_pid, None);
}
