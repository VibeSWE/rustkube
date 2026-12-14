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
/// one process (read only by the r5 API, removed by the last r6 slice).
#[derive(Default)]
struct Fake {
    metas: BTreeMap<PathBuf, Meta>,
    dirs: BTreeMap<PathBuf, Vec<String>>,
    files: BTreeMap<PathBuf, String>,
    cmdline: Option<Vec<String>>,
}

/// A plain directory on device 1.
const DIR: Meta = Meta {
    symlink: false,
    dir: true,
    dev: 1,
};

impl Fake {
    /// Every rendered directory and file at or below a role root
    /// ([`RENDERED_PATHS`]) with its ancestors: plain directories on device
    /// 1, the files plain files (no voter runtime socket: a voter beside a
    /// worker runs no node).
    fn default_host() -> Self {
        let mut f = Self::default();
        for (path, kind) in RENDERED_PATHS {
            if kind == PathKind::Outside || path == VOTER_RUNTIME_SOCKET {
                continue;
            }
            for p in Path::new(path).ancestors() {
                f.metas.entry(p.to_path_buf()).or_insert(DIR);
            }
            if kind == PathKind::File {
                f.metas.insert(pb(path), Meta { dir: false, ..DIR });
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
    fn cmdline(&self, _: u32) -> Option<Vec<String>> {
        self.cmdline.clone()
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
    assert_eq!(
        rendered_path_problems(&Fake::default_host(), None),
        Ok(Vec::new())
    );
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
            "{VOTER}audit-log: /etc/rustkube/agent/audit.jsonl\n"
        )),
        true,
    )
    .unwrap_err();
    assert!(e.contains("inside the agent's trees"), "{e}");
}

/// D1 / R4-1 / R4-2: any explicit path setting other than the fixed value
/// is refused, from the final argv (configuration flags, then unit words:
/// every occurrence, so the last one cannot hide); the PKI and store as a
/// pin root included; an explicit fixed value is no override.
#[test]
fn explicit_path_overrides_are_refused() {
    for yaml in [
        "proxy-bpf-pin-root: /var/lib/rustkube/pki\n",
        "proxy-bpf-pin-root: /var/lib/rustkube/store\n",
        "cni-conf-dir: /etc/cni/net.d\n",
        "pki-dir: /srv/pki\n",
        "kubeconfig: /etc/rustkube/agent/admin.kubeconfig\n",
    ] {
        let e = check_server(&voter(&format!("{VOTER}{yaml}")), true).unwrap_err();
        let flag = yaml.split(':').next().unwrap();
        assert!(e.contains(&format!("sets --{flag} ")), "{yaml}: {e}");
    }
    let mut s = voter(&format!("{VOTER}pki-dir: {VOTER_PKI_DIR}\n"));
    check_server(&s, true).unwrap();
    s.argv.extend(sv(&["--data-dir", "/srv/voter"]));
    assert!(check_server(&s, true).unwrap_err().contains("/srv/voter"));
    // The configuration file itself: --config or RUSTKUBE_CONFIG.
    let mut s = voter(VOTER);
    s.config_files = sv(&[CONFIG_FILE]);
    check_server(&s, true).unwrap();
    s.config_files
        .push("/etc/rustkube/agent/voter.yaml".to_owned());
    let e = check_server(&s, true).unwrap_err();
    assert!(e.contains("/etc/rustkube/agent/voter.yaml"), "{e}");
    // The agent: the last of two --data-dir wins in the parser; both are
    // read here.
    let a = agent(&["--pod-network-backend", "host-gw", "--data-dir", "/srv/w"]);
    assert_eq!(a.data_dir, pb("/srv/w"));
    assert!(
        check_agent(&a, true)
            .unwrap_err()
            .contains("--data-dir /srv/w")
    );
    for extra in [
        ["--cni-conf-dir", "/etc/cni/net.d"],
        ["--cni-bin-dir", "/opt/cni/bin"],
        ["--cgroup-parent", "/sys/fs/cgroup/rustkube"],
    ] {
        let mut argv = HOST_GW.to_vec();
        argv.extend(extra);
        let e = check_agent(&agent(&argv), true).unwrap_err();
        assert!(e.contains(&format!("sets {} ", extra[0])), "{e}");
    }
    let mut a = agent(&HOST_GW);
    a.argv.push(format!("--data-dir={AGENT_DATA_DIR}"));
    check_agent(&a, true).unwrap();
    assert_eq!(
        flag_values(&sv(&["--x", "1", "--x=2", "--xy=3", "--x"]), "--x"),
        sv(&["1", "2"])
    );
}

/// D1: the layout from a unit and its environment names every
/// configuration file the voter could read; the `--check-config` stand-in
/// counts as the default.
#[test]
fn the_unit_names_its_configuration_files() {
    let tmp = tempfile::tempdir().unwrap();
    let c = tmp.path().join("voter.yaml");
    std::fs::write(&c, format!("data-dir: {VOTER_DATA_DIR}\n{VOTER}")).unwrap();
    let unit = |words: &str| {
        hostroles::unit_settings(&[format!(
            "[Service]\nExecStart=/usr/local/bin/rustkube server{words}\n"
        )])
    };
    let env = |v: Option<&Path>| {
        v.map(|p| ("RUSTKUBE_CONFIG".to_owned(), p.display().to_string()))
            .into_iter()
            .collect::<BTreeMap<_, _>>()
    };
    let s = ServerLayout::of_unit(&unit(""), &env(Some(c.as_path())), Some(c.as_path())).unwrap();
    assert!(s.config_files.is_empty(), "{:?}", s.config_files);
    check_server(&s, true).unwrap();
    let s = ServerLayout::of_unit(&unit(""), &env(Some(c.as_path())), None).unwrap();
    assert_eq!(s.config_files, vec![c.display().to_string()]);
    assert!(check_server(&s, true).is_err());
    let words = format!(" --config {}", c.display());
    let s = ServerLayout::of_unit(&unit(&words), &env(None), None).unwrap();
    assert_eq!(s.config_files, vec![c.display().to_string()]);
    assert!(
        check_server(&s, true)
            .unwrap_err()
            .contains("RUSTKUBE_CONFIG")
    );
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
        .push("--node-labels=/var/lib/rustkube/plugins".to_owned());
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

/// D2 / R4-2 / R4-8: every component of every fixed path is real: no
/// symlink (the default PKI and `kubelet/pods` included), a directory (the
/// config a file), no mount point at or below a role root.
#[test]
fn every_fixed_component_must_be_real() {
    for (path, meta, want) in [
        (AGENT_DATA_DIR, Meta { dev: 2, ..DIR }, "mount point"),
        (VOTER_PKI_DIR, Meta { dev: 2, ..DIR }, "mount point"),
        (
            "/var/lib",
            Meta {
                symlink: true,
                ..DIR
            },
            "/var/lib is a symlink",
        ),
        (
            VOTER_PKI_DIR,
            Meta {
                symlink: true,
                ..DIR
            },
            "pki is a symlink",
        ),
        (
            AGENT_PODS_DIR,
            Meta {
                symlink: true,
                ..DIR
            },
            "pods is a symlink",
        ),
        (
            AGENT_KUBELET_DIR,
            Meta {
                symlink: true,
                ..DIR
            },
            "kubelet is a symlink",
        ),
        (
            AGENT_KUBELET_DIR,
            Meta { dir: false, ..DIR },
            "not a directory",
        ),
        (
            CONFIG_FILE,
            Meta {
                symlink: true,
                ..DIR
            },
            "config.yaml is a symlink",
        ),
        (CONFIG_FILE, DIR, "a directory, not a file"),
        (JOIN_TOKEN_FILE, DIR, "a directory, not a file"),
        // R5-4: the runtime's log root, a symlink (e.g. into the voter's
        // tree) or a file.
        (
            AGENT_LOGS_DIR,
            Meta {
                symlink: true,
                ..DIR
            },
            "logs is a symlink",
        ),
        (
            AGENT_LOGS_DIR,
            Meta { dir: false, ..DIR },
            "not a directory",
        ),
        (AGENT_LOGS_DIR, Meta { dev: 2, ..DIR }, "mount point"),
        (VOTER_PIN_ROOT, Meta { dev: 2, ..DIR }, "mount point"),
    ] {
        let mut h = Fake::default_host();
        h.metas.insert(pb(path), meta);
        let e = check_rendered_paths(&h, None).unwrap_err();
        assert!(e.contains(want), "{path}: {e}");
        let problems = rendered_path_problems(&h, None).unwrap();
        assert!(
            problems.iter().any(|(p, _)| p.starts_with(path)),
            "{path}: {problems:?}"
        );
    }
    // Missing paths are fine (a fresh host); so is a mounted /var.
    let mut h = Fake::default_host();
    h.metas.remove(Path::new(AGENT_RUN_DIR));
    h.metas.remove(Path::new(CONFIG_FILE));
    h.metas.insert(pb("/var"), Meta { dev: 3, ..DIR });
    h.metas.insert(pb("/var/lib"), Meta { dev: 3, ..DIR });
    for d in [VOTER_DATA_DIR, VOTER_PKI_DIR, VOTER_STORE_DIR] {
        h.metas.insert(pb(d), Meta { dev: 3, ..DIR });
    }
    for d in [
        AGENT_DATA_DIR,
        AGENT_KUBELET_DIR,
        AGENT_PODS_DIR,
        AGENT_LOGS_DIR,
    ] {
        h.metas.insert(pb(d), Meta { dev: 3, ..DIR });
    }
    check_rendered_paths(&h, None).unwrap();
}

/// S4 / R5-3: a path a unit uses outside the roles' trees (the binary,
/// the CNI dirs) may not be, hold or lie in a removed tree: by path, or
/// through a bind mount (the problem names the tree a removal must not
/// reach).
#[test]
fn outside_paths_stay_out_of_the_removed_trees() {
    let h = Fake::default_host();
    for (bin, root) in [
        ("/var/lib/rustkube/bin/rustkube", VOTER_DATA_DIR),
        ("/var/lib/rustkube-agent/bin/rustkube", AGENT_DATA_DIR),
        ("/etc/rustkube/rustkube", ETC_DIR),
        ("/run/rustkube-agent/rustkube", AGENT_RUN_DIR),
    ] {
        let problems = rendered_path_problems(&h, Some(Path::new(bin))).unwrap();
        assert_eq!(problems.len(), 1, "{bin}: {problems:?}");
        assert_eq!(problems[0].0, pb(root), "{bin}");
        assert!(problems[0].1.contains(bin) && problems[0].1.contains("lies in"));
        let e = check_rendered_paths(&h, Some(Path::new(bin))).unwrap_err();
        assert!(e.contains(bin), "{e}");
    }
    check_rendered_paths(&h, Some(Path::new("/usr/local/bin/rustkube"))).unwrap();
    // /opt/x is a bind mount of the voter's data root: a binary there is
    // the voter's tree too.
    let mut h = Fake::default_host();
    h.files.insert(
        pb(MOUNTINFO),
        "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n\
         2 1 8:1 /var/lib/rustkube /opt/rk-x rw - ext4 /dev/sda1 rw\n"
            .to_owned(),
    );
    let problems = rendered_path_problems(&h, Some(Path::new("/opt/rk-x/rustkube"))).unwrap();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert_eq!(problems[0].0, pb(VOTER_DATA_DIR));
}

/// R3-2 / R4-2: a same-filesystem bind mount keeps the device; the mount
/// table tells it, at a root or below one.
#[test]
fn a_bind_mount_from_the_mount_table_is_refused() {
    for at in [
        AGENT_DATA_DIR,
        VOTER_PKI_DIR,
        AGENT_PODS_DIR,
        AGENT_LOGS_DIR,
    ] {
        let mut h = Fake::default_host();
        h.files.insert(
            pb(MOUNTINFO),
            format!(
                "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                 90 22 8:1 /srv/w {at} rw - ext4 /dev/sda1 rw\n"
            ),
        );
        let e = check_rendered_paths(&h, None).unwrap_err();
        assert!(e.contains("mount point") && e.contains(at), "{e}");
    }
    assert_eq!(
        mount_points("36 35 98:0 /mnt1 /mnt\\040two\\134x rw - ext3 /dev/r rw\n"),
        vec![pb("/mnt two\\x")]
    );
}

/// D3 / R4-6: aliases by mount-table location: a bind mount of a
/// subdirectory is inside the directory, also below the mount point;
/// another filesystem is not.
#[test]
fn bind_aliases_are_located() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    for d in ["voter/store", "alias", "other"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    let r = root.display();
    let mounts = mount_table(&format!(
        "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n\
         2 1 8:1 {r}/voter/store {r}/alias rw - ext4 /dev/sda1 rw\n\
         3 1 0:40 / {r}/other rw - tmpfs tmpfs rw\n"
    ));
    assert_eq!(
        location(&root.join("alias/x"), &mounts),
        Some(("8:1".to_owned(), root.join("voter/store/x")))
    );
    assert!(aliased(&root.join("alias"), &root.join("voter"), &mounts));
    assert!(aliased(&root.join("voter"), &root.join("alias/x"), &mounts));
    assert!(!aliased(&root.join("other"), &root.join("voter"), &mounts));
    assert!(!aliased(
        &root.join("voter/a"),
        &root.join("voter/b"),
        &mounts
    ));
    // Without the table only the path and inode checks apply.
    assert!(!aliased(&root.join("alias"), &root.join("voter"), &[]));
}

/// D2 / D3 with a real bind mount (same filesystem, same device): the
/// verify workflow binds `<dir>/src` onto `RK_R4_BIND_FIXTURE` (`<dir>/dst`);
/// the real mount table shows it and locates it at its source.
#[test]
fn a_real_bind_mount_is_located_at_its_source() {
    let Ok(dir) = std::env::var("RK_R4_BIND_FIXTURE") else {
        return;
    };
    let dst = Path::new(&dir);
    let src = dst.parent().unwrap().join("src");
    let text = std::fs::read_to_string(MOUNTINFO).unwrap();
    assert!(mount_points(&text).iter().any(|p| p == dst));
    let mounts = Mount::host().unwrap();
    assert!(aliased(dst, &src, &mounts));
    assert!(aliased(&dst.join("x"), &src, &mounts));
}

/// R4-4: a running agent runs what its files say, from its live argv: a
/// preserved mtime or a same-second edit changes nothing here, and an
/// unreadable argv is "restart it first".
#[test]
fn a_running_agent_must_run_its_files() {
    let mut u = UnitState {
        name: "rustkube-agent.service".to_owned(),
        loaded: true,
        active: true,
        main_pid: Some(42),
        ..UnitState::default()
    };
    let now = agent(&HOST_GW).argv;
    let mut h = Fake::default_host();
    let mut live = sv(&["/usr/local/bin/rustkube", "agent"]);
    live.extend(now.clone());
    h.cmdline = Some(live.clone());
    live_agent_matches(&u, &now, &h).unwrap();
    // Started with vxlan; agent.env rewritten to host-gw since (whatever
    // its mtime says).
    let started = agent(&["--pod-network-backend", "vxlan"]).argv;
    let mut old = sv(&["/usr/local/bin/rustkube", "agent"]);
    old.extend(started);
    h.cmdline = Some(old);
    let e = live_agent_matches(&u, &now, &h).unwrap_err();
    assert!(e.contains("restart rustkube-agent.service first"), "{e}");
    h.cmdline = None;
    assert!(
        live_agent_matches(&u, &now, &h)
            .unwrap_err()
            .contains("cannot be read")
    );
    u.active = false;
    live_agent_matches(&u, &now, &h).unwrap();
}

/// R4-4: a running voter runs what its files say, from its start record:
/// a deleted override (its record is of the other configuration), another
/// process, no record at all.
#[test]
fn a_running_voter_must_run_its_files() {
    let u = UnitState {
        name: "rustkube.service".to_owned(),
        active: true,
        main_pid: Some(42),
        ..UnitState::default()
    };
    let now = voter(VOTER).argv;
    let mut h = Fake::default_host();
    let e = live_server_matches(&u, &now, &h).unwrap_err();
    assert!(e.contains("cannot be established"), "{e}");
    h.files.insert(
        pb(SERVER_ARGV_RECORD),
        format!("42 {}\n", argv_digest(&now)),
    );
    live_server_matches(&u, &now, &h).unwrap();
    let with_override = voter(&format!("{VOTER}pod-network-backend: vxlan\n")).argv;
    h.files.insert(
        pb(SERVER_ARGV_RECORD),
        format!("42 {}\n", argv_digest(&with_override)),
    );
    let e = live_server_matches(&u, &now, &h).unwrap_err();
    assert!(e.contains("restart rustkube.service first"), "{e}");
    h.files.insert(
        pb(SERVER_ARGV_RECORD),
        format!("41 {}\n", argv_digest(&now)),
    );
    assert!(live_server_matches(&u, &now, &h).is_err());
    assert_ne!(argv_digest(&sv(&["a b"])), argv_digest(&sv(&["a", "b"])));
    assert_eq!(argv_digest(&[]).len(), 64);
}

/// No node runtime on the voter's paths, from files only: a populated
/// voter runtime cgroup or a voter runtime socket is refused, running
/// voter or not, with a sequence that works under S1.
#[test]
fn no_node_runtime_on_the_voters_paths() {
    let u = UnitState {
        name: "rustkube.service".to_owned(),
        active: true,
        ..UnitState::default()
    };
    let mut h = Fake::default_host();
    no_node_on_voter_paths(Some(&u), None, &h).unwrap();
    h.files.insert(
        pb("/sys/fs/cgroup/rustkube/cgroup.events"),
        "populated 1\nfrozen 0\n".to_owned(),
    );
    let e = no_node_on_voter_paths(Some(&u), None, &h).unwrap_err();
    assert!(
        e.contains("was left") && e.contains("rustkube.service is running"),
        "{e}"
    );
    assert!(
        e.contains("`rustkube uninstall --role all --keep-data`") && e.contains("reboot"),
        "{e}"
    );
    h.files.clear();
    h.metas.insert(pb(VOTER_RUNTIME_SOCKET), Meta::default());
    let e = no_node_on_voter_paths(None, None, &h).unwrap_err();
    assert!(
        e.contains(VOTER_RUNTIME_SOCKET) && !e.contains(".service is running"),
        "{e}"
    );
}

/// An rc16-layout `rustkube-agent-rt` (its socket under /run/rustkube) is
/// named, with how to stop it, instead of blaming the voter; a runtime on
/// the agent's own paths leaves the voter's refusal as it is.
#[test]
fn an_rc16_layout_runtime_is_named_with_the_stop_command() {
    let u = UnitState {
        name: "rustkube.service".to_owned(),
        active: true,
        ..UnitState::default()
    };
    let unit_file = pb("/etc/systemd/system/rustkube-agent-rt.service");
    let rt = UnitState {
        name: "rustkube-agent-rt.service".to_owned(),
        active: true,
        fragment: Some(unit_file.clone()),
        ..UnitState::default()
    };
    let exec = |run_dir: &str| {
        format!(
            "[Service]\nExecStart=/usr/local/bin/rustkube __anchor --socket x -- \
             /usr/local/bin/rustkube __rt --anchor rustkube-agent-rt --run-dir {run_dir} \
             --launch /usr/local/bin/rustkube --log-root /var/lib/rustkube-agent/logs \
             --volume-root /var/lib/rustkube-agent/kubelet/pods --cgroup-parent \
             {AGENT_CGROUP_PARENT}\n"
        )
    };
    let mut h = Fake::default_host();
    h.metas.insert(pb(VOTER_RUNTIME_SOCKET), Meta::default());
    h.files.insert(unit_file.clone(), exec(VOTER_RUN_DIR));
    let e = no_node_on_voter_paths(Some(&u), Some(&rt), &h).unwrap_err();
    assert!(
        e.contains("an rc16-layout runtime (rustkube-agent-rt) is running")
            && e.contains("stop it with `systemctl stop rustkube-agent-rt`")
            && e.contains("and re-run")
            && !e.contains("disable-agent"),
        "{e}"
    );
    h.files.insert(unit_file, exec(AGENT_RUN_DIR));
    let e = no_node_on_voter_paths(Some(&u), Some(&rt), &h).unwrap_err();
    assert!(e.contains("was left"), "{e}");
    let stopped = UnitState {
        active: false,
        ..rt
    };
    let e = no_node_on_voter_paths(Some(&u), Some(&stopped), &h).unwrap_err();
    assert!(e.contains("was left"), "{e}");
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
fn main_pid_is_parsed() {
    let units = hostroles::parse_show(
        "Id=rustkube.service\nActiveState=active\nMainPID=4242\n\nId=x\nMainPID=0\n",
        &["rustkube.service", "x"],
    );
    assert_eq!(units[0].main_pid, Some(4242));
    assert_eq!(units[1].main_pid, None);
}
