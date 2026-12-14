use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use super::*;
use crate::service;

fn pb(s: &str) -> PathBuf {
    PathBuf::from(s)
}

const SHOW: &str = "\
Id=rustkube.service
LoadState=loaded
ActiveState=active
FragmentPath=/run/systemd/system/rustkube.service
DropInPaths=/etc/systemd/system/rustkube.service.d/proxy.conf
ControlGroup=/system.slice/rustkube.service

Id=rustkube-agent.service
LoadState=not-found
ActiveState=inactive
FragmentPath=
DropInPaths=
ControlGroup=

Id=rustkube-agent-rt.service
LoadState=not-found
ActiveState=active
FragmentPath=
DropInPaths=
ControlGroup=/system.slice/rustkube-agent-rt.service
";

#[test]
fn systemctl_show_is_parsed_per_unit() {
    let u = parse_show(SHOW, &service::ALL_UNITS);
    assert_eq!(u.len(), 3);
    assert_eq!(u[0].name, service::SERVER_UNIT);
    assert!(u[0].loaded && u[0].active && u[0].present());
    assert_eq!(
        u[0].fragment.as_deref(),
        Some(Path::new("/run/systemd/system/rustkube.service"))
    );
    assert_eq!(
        u[0].dropins,
        [pb("/etc/systemd/system/rustkube.service.d/proxy.conf")]
    );
    assert_eq!(
        u[0].cgroup.as_deref(),
        Some(Path::new("/sys/fs/cgroup/system.slice/rustkube.service"))
    );
    assert!(!u[1].present() && u[1].fragment.is_none() && u[1].cgroup.is_none());
    // Running with its unit file gone: present, and unresolvable.
    assert!(u[2].active && !u[2].loaded && u[2].present());
    // R6-1: the raw load state is kept; evidence is any state but an
    // inactive not-found unit without a file.
    assert_eq!(u[0].load_state, "loaded");
    assert!(u[0].evidenced() && !u[1].evidenced() && u[2].evidenced());
    let bad = parse_show(
        "Id=rustkube.service\nLoadState=bad-setting\nActiveState=inactive\n\
         FragmentPath=/etc/systemd/system/rustkube.service\n",
        &service::ALL_UNITS[..1],
    );
    assert!(!bad[0].loaded && !bad[0].present() && bad[0].evidenced());
    assert_eq!(bad[0].load_state, "bad-setting");
}

fn reader(files: &[(&str, &str)]) -> impl Fn(&Path) -> io::Result<String> {
    let files: BTreeMap<PathBuf, String> = files
        .iter()
        .map(|(p, t)| (pb(p), (*t).to_owned()))
        .collect();
    move |p: &Path| {
        files
            .get(p)
            .cloned()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }
}

const SERVER_UNIT_TEXT: &str = "\
[Unit]
Description=x
[Service]
Type=simple
EnvironmentFile=-/etc/rustkube/rustkube.env
ExecStart=/usr/local/bin/rustkube server
";

#[test]
fn units_in_any_search_dir_are_found_and_unresolved_ones_fail_closed() {
    let read = reader(&[
        ("/run/systemd/system/rustkube.service", SERVER_UNIT_TEXT),
        (
            "/etc/systemd/system/rustkube.service.d/proxy.conf",
            "[Service]\nEnvironment=HTTPS_PROXY=http://p:3128\n",
        ),
    ]);
    let mut units = parse_show(SHOW, &service::ALL_UNITS);
    // The active agent-rt without a unit file is refused, never "absent".
    let e = discover(units.clone(), &read).unwrap_err();
    assert!(e.contains("rustkube-agent-rt.service is running"), "{e}");
    units[2].active = false;
    let roles = discover(units.clone(), &read).unwrap();
    let server = roles.server.as_ref().unwrap();
    assert_eq!(
        server.exec_start.as_deref(),
        Some("/usr/local/bin/rustkube server")
    );
    assert_eq!(
        server.environment,
        [("HTTPS_PROXY".to_owned(), "http://p:3128".to_owned())]
    );
    assert!(!roles.has_agent());
    assert!(roles.unit(service::SERVER_UNIT).is_some());
    // A loaded unit whose file cannot be read is refused too.
    units[0].fragment = Some(pb("/run/systemd/system/gone.service"));
    let e = discover(units, &read).unwrap_err();
    assert!(e.contains("cannot read its unit file"), "{e}");
}

#[test]
fn file_units_without_systemd() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join(service::AGENT_UNIT), "x").unwrap();
    let u = file_units(tmp.path());
    assert!(!u[0].present());
    assert!(u[1].present() && !u[1].active);
    assert_eq!(u[1].fragment, Some(tmp.path().join(service::AGENT_UNIT)));
}

#[test]
fn unit_environment_follows_systemd_precedence() {
    let s = unit_settings(&[
        "[Service]\nEnvironment=A=1 \"B=two\"\nEnvironmentFile=-/e/opt.env\n\
         EnvironmentFile=/e/req.env\nExecStart=/bin/rustkube server --x\n"
            .to_owned(),
        "[Service]\nExecStart=\nExecStart=/bin/rustkube server --y\n".to_owned(),
    ]);
    assert_eq!(s.exec_start.as_deref(), Some("/bin/rustkube server --y"));
    let read = reader(&[("/e/req.env", "# c\nA=from-file\nC='3'\n")]);
    let env = unit_env(&s, &read).unwrap();
    assert_eq!(env.get("A").map(String::as_str), Some("from-file"));
    assert_eq!(env.get("B").map(String::as_str), Some("two"));
    assert_eq!(env.get("C").map(String::as_str), Some("3"));
    // A missing required file, or one that cannot be read, is an error.
    assert!(unit_env(&s, &reader(&[])).is_err());
    let denied = |_: &Path| -> io::Result<String> { Err(io::ErrorKind::PermissionDenied.into()) };
    let opt_only = unit_settings(&["[Service]\nEnvironmentFile=-/e/opt.env\n".to_owned()]);
    assert!(unit_env(&opt_only, &denied).is_err());
    assert!(unit_env(&opt_only, &reader(&[])).unwrap().is_empty());
}

#[test]
fn exec_args_expand_only_what_systemd_would() {
    let env: BTreeMap<String, String> = [(
        "RUSTKUBE_AGENT_ARGS".to_owned(),
        "--node-ip 10.0.0.9".to_owned(),
    )]
    .into();
    assert_eq!(
        exec_args(
            "/b/rustkube agent --data-dir /d $RUSTKUBE_AGENT_ARGS",
            "agent",
            &env
        )
        .unwrap(),
        ["--data-dir", "/d", "--node-ip", "10.0.0.9"]
    );
    assert_eq!(
        exec_args("-/b/rustkube agent $UNSET", "agent", &env).unwrap(),
        Vec::<String>::new()
    );
    for bad in [
        "/b/rustkube server",
        "/b/rustkube agent ${RUSTKUBE_AGENT_ARGS}",
        "/b/rustkube agent --data-dir=%h/x",
        "/b/rustkube agent --data-dir \"/a b\"",
    ] {
        assert!(exec_args(bad, "agent", &env).is_err(), "{bad}");
    }
    // F-322 ruling: an expanded value is split on whitespace only, so a
    // quoted, escaped or `$` word in it is refused, never mis-split.
    for value in [
        "--cni-bin-dir \"/opt/my cni\"",
        "--cni-bin-dir '/opt/my cni'",
        "--cni-bin-dir /opt/my\\ cni",
        "--cni-bin-dir $HOME/cni",
    ] {
        let env: BTreeMap<String, String> =
            [("RUSTKUBE_AGENT_ARGS".to_owned(), value.to_owned())].into();
        let e = exec_args("/b/rustkube agent $RUSTKUBE_AGENT_ARGS", "agent", &env).unwrap_err();
        assert!(e.contains("plain words"), "{value}: {e}");
    }
}

fn server_settings(env_file: &Path) -> UnitSettings {
    unit_settings(&[format!(
        "[Service]\nEnvironmentFile=-{}\nExecStart=/usr/local/bin/rustkube server\n",
        env_file.display()
    )])
}

/// A2-5: the server config is the one the UNIT runs with (its env file's
/// RUSTKUBE_CONFIG), in both directions, and one that does not parse is
/// refused.
#[test]
fn server_config_comes_from_the_units_environment() {
    let tmp = tempfile::tempdir().unwrap();
    let voter = tmp.path().join("voter.yaml");
    std::fs::write(
        &voter,
        format!(
            "disable-agent: true\nenable-agent-join: true\ndata-dir: {}\n",
            tmp.path().join("voter-data").display()
        ),
    )
    .unwrap();
    let node = tmp.path().join("node.yaml");
    std::fs::write(
        &node,
        format!(
            "single-node: true\ndata-dir: {}\n",
            tmp.path().join("node-data").display()
        ),
    )
    .unwrap();
    let env_file = tmp.path().join("rustkube.env");
    let facts = |config: &Path| {
        std::fs::write(&env_file, format!("RUSTKUBE_CONFIG={}\n", config.display())).unwrap();
        let s = server_settings(&env_file);
        let env = unit_env(&s, &read_file).unwrap();
        server_facts(&s, &env)
    };
    let v = facts(&voter).unwrap();
    assert!(!v.runs_node && v.route_only, "{v:?}");
    assert_eq!(v.data_dir, tmp.path().join("voter-data"));
    assert_eq!(v.backend, PodNetworkBackend::HostGw);
    let n = facts(&node).unwrap();
    assert!(n.runs_node && !n.route_only, "{n:?}");
    assert_eq!(n.state_roots, [tmp.path().join("node-data")]);
    // The installer's own RUSTKUBE_CONFIG never leaks in: only the unit's.
    std::fs::write(&voter, "disable-agent: true\nno-such-setting: 1\n").unwrap();
    let e = facts(&voter).unwrap_err();
    assert!(e.contains("does not parse"), "{e}");
    std::fs::write(&env_file, "RUSTKUBE_CONFIG=/nonexistent/config.yaml\n").unwrap();
    let s = server_settings(&env_file);
    assert!(server_facts(&s, &unit_env(&s, &read_file).unwrap()).is_err());
    std::fs::write(
        &voter,
        "disable-agent: true\nenable-agent-join: true\npod-network-backend: vxlan\n",
    )
    .unwrap();
    assert_eq!(facts(&voter).unwrap().backend, PodNetworkBackend::Vxlan);
}

#[test]
fn agent_facts_use_the_real_agent_parser() {
    let unit = service::render(
        &service::Mode::Agent(service::AgentJoin {
            server: "https://10.0.0.5:6443".to_owned(),
            ca_cert: pb("/root/ca.crt"),
            token_file: None,
            node_name: "w1".to_owned(),
            data_dir: pb("/srv/worker"),
        }),
        Path::new(service::DEFAULT_BIN),
        false,
    )
    .unwrap();
    let s = unit_settings(&[unit[1].1.clone()]);
    let none = reader(&[]);
    let a = agent_facts(&s, &unit_env(&s, &none).unwrap()).unwrap();
    assert_eq!(a.data_dir, pb("/srv/worker"));
    assert_eq!(a.env_files, [pb(service::AGENT_ENV_FILE)]);
    assert_eq!(a.backend, None);
    let with_args = reader(&[(
        service::AGENT_ENV_FILE,
        "RUSTKUBE_AGENT_ARGS=--pod-network-backend vxlan\n",
    )]);
    let a = agent_facts(&s, &unit_env(&s, &with_args).unwrap()).unwrap();
    assert_eq!(a.backend, Some(PodNetworkBackend::Vxlan));
    assert_eq!(a.args.last().map(String::as_str), Some("vxlan"));
    let bad = reader(&[(
        service::AGENT_ENV_FILE,
        "RUSTKUBE_AGENT_ARGS=--no-such-flag\n",
    )]);
    assert!(agent_facts(&s, &unit_env(&s, &bad).unwrap()).is_err());
}

/// A2-2: equal, nested and aliased roots overlap, in both directions.
#[test]
fn equal_nested_and_aliased_roots_overlap() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    std::fs::create_dir_all(t.join("srv/rk/worker")).unwrap();
    std::fs::create_dir_all(t.join("other")).unwrap();
    std::os::unix::fs::symlink(t.join("srv/rk"), t.join("alias")).unwrap();
    let p = |s: &str| t.join(s);
    for (a, b) in [
        ("srv/rk", "srv/rk"),
        ("srv/rk", "srv/rk/worker"),
        ("srv/rk/worker", "srv/rk"),
        ("alias", "srv/rk"),
        ("alias/worker", "srv/rk"),
        ("srv/rk", "alias/new-not-yet-created"),
        ("srv/rk/missing/deeper", "srv/rk"),
    ] {
        assert!(roots_overlap(&p(a), &p(b)), "{a} vs {b}");
        assert!(roots_overlap(&p(b), &p(a)), "{b} vs {a}");
    }
    for (a, b) in [
        ("srv/rk", "other"),
        ("srv/rk-agent", "srv/rk"),
        ("x/y", "x/z"),
    ] {
        assert!(!roots_overlap(&p(a), &p(b)), "{a} vs {b}");
    }
    let e = check_disjoint(&[p("srv/rk/worker")], &[p("other"), p("srv/rk")]).unwrap_err();
    assert!(e.contains("one holds the other"), "{e}");
    assert!(check_disjoint(&[p("other")], &[p("srv/rk")]).is_ok());
}

/// A2-3: on a voter + worker host the two node-network passes alternate.
/// On host-gw they want the very same `proto 82` routes (the voter, with no
/// node of its own, skips the worker on its own host), so neither pass ever
/// undoes the other's. On vxlan the voter (no pod CIDR of its own) would
/// delete the worker's table-82 reply routes on every pass: why
/// [`crate::colocation::check_server`] and [`crate::colocation::check_agent`]
/// require host-gw on both roles.
#[test]
fn alternating_voter_and_worker_passes_agree_on_host_gw_only() {
    use std::net::Ipv4Addr;

    use rustkube_server_single::config::Ipv4Cidr;
    use rustkube_server_single::node_ipam::NodeCidrPolicy;
    use rustkube_server_single::node_network::{
        HostRoute, PeerNode, RT_TABLE_LOCAL, RT_TABLE_MAIN, RTPROT_RUSTKUBE, diff_routes,
        plan_peers,
    };
    use rustkube_server_single::pod_overlay::{
        OverlayKernel, OverlayPeer, REPLY_TABLE, diff_overlay,
    };

    let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
    let cidr = |s: &str| s.parse::<Ipv4Cidr>().unwrap();
    let route = |table: u32, protocol: u8, route_type: u8, dst: &str, len: u8, gw: Option<&str>| {
        HostRoute {
            table,
            protocol,
            route_type,
            dst: Some(ip(dst)),
            dst_len: len,
            gateway: gw.map(ip),
            oif: Some(2),
            onlink: false,
            prefsrc: None,
        }
    };
    // This host is 10.0.0.5 on 10.0.0.0/24; the worker here is w1.
    let host = vec![
        route(RT_TABLE_LOCAL, 2, 2, "10.0.0.5", 32, None),
        route(RT_TABLE_MAIN, 2, 1, "10.0.0.0", 24, None),
    ];
    let peer = |name: &str, pod: &str, at: &str| PeerNode {
        name: name.to_owned(),
        pod_cidr: pod.to_owned(),
        internal_ip: Some(ip(at)),
        vtep_mac: None,
        backend: None,
        vxlan: None,
    };
    let peers = [
        peer("w1", "10.42.1.0/24", "10.0.0.5"),
        peer("w2", "10.42.2.0/24", "10.0.0.6"),
        peer("w3", "10.42.3.0/24", "10.0.0.7"),
    ];
    let policy = NodeCidrPolicy::new(cidr("10.42.0.0/16"), 24).unwrap();
    let pass = |own: &str, own_cidr: Option<Ipv4Cidr>, kernel: &[HostRoute]| {
        plan_peers(
            own,
            own_cidr,
            Some(policy),
            &peers,
            kernel,
            PodNetworkBackend::HostGw,
            None,
        )
    };
    let voter = pass("", None, &host);
    let worker = pass("w1", Some(cidr("10.42.1.0/24")), &host);
    assert!(voter.problems.is_empty(), "{:?}", voter.problems);
    assert!(worker.problems.is_empty(), "{:?}", worker.problems);
    assert_eq!(voter.routes, worker.routes);
    assert_eq!(voter.routes.len(), 2, "{:?}", voter.routes);
    // Alternate: each pass applied, then the other diffs against the result.
    let mut kernel = host.clone();
    for r in &voter.routes {
        let gw = r.via.to_string();
        kernel.push(route(
            RT_TABLE_MAIN,
            RTPROT_RUSTKUBE,
            1,
            &r.dst.to_string(),
            r.dst_len,
            Some(gw.as_str()),
        ));
    }
    for _ in 0..3 {
        for desired in [&worker.routes, &voter.routes] {
            let d = diff_routes(desired, &kernel, RTPROT_RUSTKUBE);
            assert!(d.install.is_empty() && d.remove.is_empty(), "{d:?}");
        }
    }
    // vxlan: the worker's reply route to a peer host is the voter's to delete.
    let overlay_peer = OverlayPeer {
        dst: ip("10.42.2.0"),
        dst_len: 24,
        node_ip: ip("10.0.0.6"),
        mac: [0x0e, 0x6b, 10, 0, 0, 6],
        name: "w2".to_owned(),
    };
    let mut reply = route(
        u32::from(REPLY_TABLE),
        RTPROT_RUSTKUBE,
        1,
        "10.0.0.6",
        32,
        Some("10.0.0.6"),
    );
    reply.oif = Some(7);
    let routes = [reply];
    let k = OverlayKernel {
        routes: &routes,
        ..OverlayKernel::default()
    };
    let peers = core::slice::from_ref(&overlay_peer);
    let w = diff_overlay(
        peers,
        Some(7),
        Some(cidr("10.42.1.0/24")),
        &k,
        RTPROT_RUSTKUBE,
    );
    assert!(w.reply_del.is_empty() && w.reply_set.is_empty(), "{w:?}");
    let v = diff_overlay(peers, Some(7), None, &k, RTPROT_RUSTKUBE);
    assert_eq!(v.reply_del, [(ip("10.0.0.6"), 32)], "{v:?}");
}

/// `f()` on another thread, or `None` if it has not returned within 5 s
/// (a read that blocks, e.g. on a FIFO without a writer).
fn within_5s<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || drop(tx.send(f())));
    rx.recv_timeout(std::time::Duration::from_secs(5)).ok()
}

/// F-324 R7-7 (U6): the input reader opens without following links or
/// crossing a mount and reads only a regular file within the cap: a
/// symlink (or one above it), a FIFO without a writer (returns at once,
/// never blocks), a directory or an oversized file is refused unread.
#[test]
fn inputs_are_opened_safely_before_they_are_read() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path().canonicalize().unwrap();
    std::fs::write(d.join("agent.env"), "A=1\n").unwrap();
    assert_eq!(read_file(&d.join("agent.env")).unwrap(), "A=1\n");
    std::os::unix::fs::symlink(d.join("agent.env"), d.join("link.env")).unwrap();
    std::fs::create_dir(d.join("real")).unwrap();
    std::fs::write(d.join("real/x.env"), "B=2\n").unwrap();
    std::os::unix::fs::symlink(d.join("real"), d.join("via")).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        d.join("fifo.env"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    std::fs::write(d.join("big.env"), vec![b'#'; 2 << 20]).unwrap();
    for (name, want) in [
        ("link.env", "a symlink"),
        ("via/x.env", "a symlink"),
        ("fifo.env", "not a regular file"),
        ("real", "not a regular file"),
        ("big.env", "larger than"),
    ] {
        let p = d.join(name);
        let got = within_5s(move || read_file(&p).map_err(|e| e.to_string()));
        let e = got
            .unwrap_or_else(|| panic!("{name}: the read blocked"))
            .unwrap_err();
        assert!(e.contains(want) && e.contains("not read"), "{name}: {e}");
    }
    let e = read_file(&d.join("missing.env")).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::NotFound);
    // A server configuration that is a FIFO refuses before the parser
    // reads it.
    let settings = unit_settings(&[format!(
        "[Service]\nExecStart={} server\n",
        service::DEFAULT_BIN
    )]);
    let env = BTreeMap::from([(
        "RUSTKUBE_CONFIG".to_owned(),
        d.join("fifo.env").display().to_string(),
    )]);
    let got = within_5s(move || server_command(&settings, &env).map(drop));
    let e = got.expect("the configuration read blocked").unwrap_err();
    assert!(e.contains("not a regular file"), "{e}");
}

/// F-324 R8-1 proof hint: `systemctl show` for a runtime whose unit file
/// is gone (`LoadState=not-found`, `inactive/dead`) but which still has
/// `MainPID=13`: the main process is evidence, so discovery refuses it
/// (never "absent"), and scoped uninstall counts the role (U1). Every
/// requested unit's answer must be complete, or the query refuses.
#[test]
fn r8_1_a_main_process_is_evidence_without_a_unit_file() {
    let block = |id: &str, load: &str, active: &str, sub: &str, pid: u32| {
        format!(
            "Id={id}\nLoadState={load}\nActiveState={active}\nSubState={sub}\nFragmentPath=\n\
             DropInPaths=\nControlGroup=\nMainPID={pid}\n"
        )
    };
    let show = [
        block(service::SERVER_UNIT, "not-found", "inactive", "dead", 0),
        block(service::AGENT_UNIT, "not-found", "inactive", "dead", 0),
        block(service::AGENT_RT_UNIT, "not-found", "inactive", "dead", 13),
    ]
    .join("\n");
    let units = check_show(&show, &service::ALL_UNITS).unwrap();
    let rt = &units[2];
    assert!(rt.active && rt.present() && rt.evidenced(), "{rt:?}");
    match discover(units.clone(), &reader(&[])) {
        Err(e) => assert!(
            e.contains("rustkube-agent-rt.service is running") && e.contains("no unit file"),
            "{e}"
        ),
        Ok(roles) => panic!(
            "R8-1 DEFECT: {} with MainPID=13 and no unit file was discovered as absent \
             (agent_rt={}, unit={:?})",
            service::AGENT_RT_UNIT,
            roles.agent_rt,
            roles.unit(service::AGENT_RT_UNIT)
        ),
    }
    let ev = role_evidence(Some(&units), &crate::colocation::Host);
    assert!(ev.rt_unit && ev.agent(), "{ev:?}");
    // A transitional state is evidence too.
    let moving = [
        block(service::SERVER_UNIT, "not-found", "inactive", "dead", 0),
        block(service::AGENT_UNIT, "not-found", "inactive", "dead", 0),
        block(service::AGENT_RT_UNIT, "not-found", "maintenance", "x", 0),
    ]
    .join("\n");
    assert!(check_show(&moving, &service::ALL_UNITS).unwrap()[2].present());
    // Incomplete answers refuse: a missing unit, a missing property, a
    // non-numeric MainPID, another unit's Id.
    let two = show.split("\n\n").take(2).collect::<Vec<_>>().join("\n\n");
    let no_pid = show.replace("MainPID=13\n", "");
    let bad_pid = show.replace("MainPID=13", "MainPID=x");
    let other = show.replace("Id=rustkube-agent-rt.service", "Id=other.service");
    for (case, text) in [
        ("a unit missing", two),
        ("no MainPID", no_pid),
        ("MainPID not a number", bad_pid),
        ("another Id", other),
    ] {
        let e = check_show(&text, &service::ALL_UNITS).unwrap_err();
        assert!(e.contains("incomplete answer"), "{case}: {e}");
    }
}
