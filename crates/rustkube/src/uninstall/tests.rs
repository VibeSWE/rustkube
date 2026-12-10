//! Tests of `rustkube uninstall` (plan, report, install scripts).

use std::path::{Path, PathBuf};

use super::*;
use crate::service;

fn pb(s: &str) -> PathBuf {
    PathBuf::from(s)
}

/// A host with a full default server install, pods running, and K3s
/// installed side by side.
fn busy_host() -> (Layout, Scan) {
    let layout = Layout::defaults();
    let scan = Scan {
        unit_files: vec![service::SERVER_UNIT.to_owned(), "k3s.service".to_owned()],
        active_units: vec![service::SERVER_UNIT.to_owned(), "k3s.service".to_owned()],
        stray_pids: vec![],
        mounts: vec![
            pb("/"),
            pb("/var/lib/rustkube"),
            pb("/var/lib/rustkube/cni/netns/cni-1"),
            pb("/var/lib/rustkube/kubelet/pods/u1/volumes/kubernetes.io~empty-dir/t"),
            pb("/var/lib/rustkube/kubelet/pods/u1/volumes/kubernetes.io~empty-dir/t"),
            pb("/run/rustkube/netns/sb1"),
            pb("/var/lib/rancher/k3s/agent/containerd/x/rootfs"),
            pb("/run/k3s/containerd/io.containerd.grpc.v1.cri/sandboxes/y/shm"),
            pb("/var/lib/kubelet/pods/z/volumes/kubernetes.io~projected/kube-api-access"),
            pb("/var/lib/rustkube-other/m"),
        ],
        cgroups: vec![
            pb("/sys/fs/cgroup/rustkube"),
            pb("/sys/fs/cgroup/rustkube/rk-managed-10-ab"),
            pb("/sys/fs/cgroup/rustkube/rk-managed-10-ab/pod-u1"),
            pb("/sys/fs/cgroup/rustkube/rk-managed-10-ab/pod-u1/c1"),
        ],
        cni: vec![CniAttachment {
            state_dir: pb("/var/lib/rustkube/cni/results"),
            network: "rustkube".to_owned(),
            container_id: "ab".repeat(32),
            ifname: "eth0".to_owned(),
            host_ifaces: vec!["veth1234abcd".to_owned()],
        }],
        links: vec![
            "lo".to_owned(),
            "cni0".to_owned(),
            "flannel.1".to_owned(),
            "veth1234abcd".to_owned(),
            "vethk3s0001".to_owned(),
        ],
        nft_tables: vec![
            ("inet".to_owned(), "rustkube_proxy".to_owned()),
            ("inet".to_owned(), "rustkube_netpol".to_owned()),
            ("ip".to_owned(), "nat".to_owned()),
            ("inet".to_owned(), "kube-proxy".to_owned()),
            ("ip".to_owned(), "cni_plugins_masquerade".to_owned()),
        ],
        nft_unprobed: vec![],
        owned_routes: vec![],
        hostport: vec![],
        existing: vec![
            pb("/usr/local/bin/rustkube"),
            pb("/etc/rustkube"),
            pb("/var/lib/rustkube"),
            pb("/run/rustkube"),
            pb("/sys/fs/bpf/rustkube-proxy"),
            pb("/var/lib/rancher"),
        ],
        aliases: vec![pb("/usr/local/bin/rustkube-uninstall.sh")],
        data_dirs_with_state: vec![pb("/var/lib/rustkube")],
    };
    (layout, scan)
}

fn rendered(p: &Plan) -> Vec<String> {
    p.steps
        .iter()
        .map(|s| format!("{} {}", s.action(), s.target()))
        .collect()
}

#[test]
fn full_plan_is_ordered_and_never_touches_k3s() {
    let (layout, scan) = busy_host();
    let p = plan(&layout, &scan, Options::default());
    let cid = "ab".repeat(32);
    assert_eq!(
        rendered(&p),
        [
            "stop-unit rustkube.service".to_owned(),
            "disable-unit rustkube.service".to_owned(),
            "stop-processes /usr/local/bin/rustkube (any left after the unit stop)".to_owned(),
            "kill-cgroup /sys/fs/cgroup/rustkube".to_owned(),
            format!("cni-del rustkube/{cid}/eth0 (/var/lib/rustkube/cni/results)"),
            // Deepest first; the stacked layer twice; the data dir's own
            // mount (a user's filesystem) stays.
            "unmount /var/lib/rustkube/kubelet/pods/u1/volumes/kubernetes.io~empty-dir/t"
                .to_owned(),
            "unmount /var/lib/rustkube/kubelet/pods/u1/volumes/kubernetes.io~empty-dir/t"
                .to_owned(),
            "unmount /var/lib/rustkube/cni/netns/cni-1".to_owned(),
            "unmount /run/rustkube/netns/sb1".to_owned(),
            "remove-cgroup /sys/fs/cgroup/rustkube/rk-managed-10-ab/pod-u1/c1".to_owned(),
            "remove-cgroup /sys/fs/cgroup/rustkube/rk-managed-10-ab/pod-u1".to_owned(),
            "remove-cgroup /sys/fs/cgroup/rustkube/rk-managed-10-ab".to_owned(),
            "remove-cgroup /sys/fs/cgroup/rustkube".to_owned(),
            "delete-link veth1234abcd".to_owned(),
            "delete-nft-table inet rustkube_proxy".to_owned(),
            "delete-nft-table inet rustkube_netpol".to_owned(),
            "remove-tree /sys/fs/bpf/rustkube-proxy".to_owned(),
            "remove-tree /run/rustkube".to_owned(),
            "remove-tree /var/lib/rustkube".to_owned(),
            "remove-tree /etc/rustkube".to_owned(),
            "remove-file /etc/systemd/system/rustkube.service".to_owned(),
            "daemon-reload systemd".to_owned(),
            "remove-file /usr/local/bin/rustkube-uninstall.sh".to_owned(),
            "remove-file /usr/local/bin/rustkube".to_owned(),
        ]
    );
    let all = rendered(&p).join("\n");
    for k3s in [
        "k3s",
        "rancher",
        "/var/lib/kubelet",
        "cni0",
        "flannel",
        "vethk3s",
        " nat",
        "inet kube-proxy",
        "cni_plugins",
    ] {
        assert!(!all.contains(k3s), "plan touches {k3s}:\n{all}");
    }
    assert!(render_plan(&p).contains("kill-cgroup"));
}

#[test]
fn keep_data_keeps_data_and_config_but_still_stops_and_unmounts() {
    let (layout, scan) = busy_host();
    let p = plan(&layout, &scan, Options { keep_data: true });
    let r = rendered(&p).join("\n");
    assert!(!r.contains("remove-tree /var/lib/rustkube"), "{r}");
    assert!(!r.contains("remove-tree /etc/rustkube"), "{r}");
    assert!(
        r.contains("unmount /var/lib/rustkube/cni/netns/cni-1"),
        "{r}"
    );
    assert!(r.contains("kill-cgroup /sys/fs/cgroup/rustkube"), "{r}");
    assert!(r.contains("remove-tree /run/rustkube"), "{r}");
    assert!(r.contains("remove-file /usr/local/bin/rustkube"), "{r}");
    let kept: Vec<&str> = p.kept.iter().map(|k| k.what.as_str()).collect();
    assert_eq!(kept, ["/var/lib/rustkube", "/etc/rustkube"]);
}

#[test]
fn configured_paths_into_k3s_or_system_dirs_are_kept_not_removed() {
    let (mut layout, mut scan) = busy_host();
    // A config.yaml pointing the data dir at K3s' tree or at /var/lib,
    // and the runtime cgroup parent at the cgroup root.
    layout.data_dirs = vec![pb("/var/lib/rancher/k3s/rk"), pb("/var/lib")];
    layout.cgroup_parents = vec![pb("/sys/fs/cgroup")];
    scan.existing
        .extend([pb("/var/lib/rancher/k3s/rk"), pb("/var/lib")]);
    scan.mounts.push(pb("/var/lib/rancher/k3s/rk/m"));
    let p = plan(&layout, &scan, Options::default());
    let r = rendered(&p).join("\n");
    assert!(!r.contains("rancher"), "{r}");
    assert!(!r.contains("remove-tree /var/lib\n"), "{r}");
    assert!(!r.contains("kill-cgroup"), "{r}");
    assert!(!r.contains("remove-cgroup"), "{r}");
    let kept: Vec<&str> = p.kept.iter().map(|k| k.what.as_str()).collect();
    assert!(kept.contains(&"/var/lib/rancher/k3s/rk"), "{kept:?}");
    assert!(kept.contains(&"/var/lib"), "{kept:?}");
    assert!(kept.contains(&"/sys/fs/cgroup"), "{kept:?}");
    // Mounts below /var/lib other than K3s' / kubelet's are ours only
    // because /var/lib was (mis)configured: still never K3s'.
    assert!(!r.contains("/var/lib/kubelet"), "{r}");
}

#[test]
fn configured_data_dir_is_removed_only_with_rustkube_state() {
    let (mut layout, mut scan) = busy_host();
    layout.data_dirs.push(pb("/home/me"));
    layout.data_dirs.push(pb("/srv/rk"));
    scan.existing.extend([pb("/home/me"), pb("/srv/rk")]);
    scan.data_dirs_with_state = vec![pb("/srv/rk")];
    let p = plan(&layout, &scan, Options::default());
    let r = rendered(&p).join("\n");
    assert!(r.contains("remove-tree /srv/rk"), "{r}");
    assert!(!r.contains("/home/me"), "{r}");
    assert!(p.kept.iter().any(|k| k.what == "/home/me"), "{:?}", p.kept);
    // The default data dir needs no marker.
    assert!(r.contains("remove-tree /var/lib/rustkube"), "{r}");
}

#[test]
fn shared_cgroup_parent_only_loses_its_rk_managed_children() {
    let (mut layout, mut scan) = busy_host();
    layout.cgroup_parents = vec![pb("/sys/fs/cgroup/kubepods.slice")];
    scan.cgroups = vec![
        pb("/sys/fs/cgroup/kubepods.slice"),
        pb("/sys/fs/cgroup/kubepods.slice/burstable"),
        pb("/sys/fs/cgroup/kubepods.slice/rk-managed-7-01"),
        pb("/sys/fs/cgroup/kubepods.slice/rk-managed-7-01/p"),
    ];
    let p = plan(&layout, &scan, Options::default());
    let r = rendered(&p);
    let cg: Vec<&String> = r.iter().filter(|s| s.contains("cgroup")).collect();
    assert_eq!(
        cg,
        [
            "kill-cgroup /sys/fs/cgroup/kubepods.slice/rk-managed-7-01",
            "remove-cgroup /sys/fs/cgroup/kubepods.slice/rk-managed-7-01/p",
            "remove-cgroup /sys/fs/cgroup/kubepods.slice/rk-managed-7-01",
        ]
    );
}

#[test]
fn agent_install_stops_agent_before_its_runtime_and_stray_processes() {
    let layout = Layout::defaults();
    let scan = Scan {
        unit_files: vec![
            service::AGENT_RT_UNIT.to_owned(),
            service::AGENT_UNIT.to_owned(),
        ],
        stray_pids: vec![4242],
        existing: vec![pb("/var/lib/rustkube-agent"), pb("/usr/local/bin/rustkube")],
        ..Scan::default()
    };
    let p = plan(&layout, &scan, Options::default());
    assert_eq!(
        rendered(&p),
        [
            "stop-unit rustkube-agent.service",
            "disable-unit rustkube-agent.service",
            "stop-unit rustkube-agent-rt.service",
            "disable-unit rustkube-agent-rt.service",
            "stop-processes /usr/local/bin/rustkube (pids 4242)",
            "remove-tree /var/lib/rustkube-agent",
            "remove-file /etc/systemd/system/rustkube-agent.service",
            "remove-file /etc/systemd/system/rustkube-agent-rt.service",
            "daemon-reload systemd",
            "remove-file /usr/local/bin/rustkube",
        ]
    );
}

#[test]
fn pod_network_routes_and_podnet_table_are_removed() {
    let mut scan = Scan {
        nft_tables: vec![
            ("ip".to_owned(), "nat".to_owned()),
            ("ip".to_owned(), "rustkube_podnet".to_owned()),
        ],
        owned_routes: vec![
            ("10.42.2.0".parse().unwrap(), 24),
            ("10.42.1.0".parse().unwrap(), 24),
        ],
        ..Scan::default()
    };
    let p = plan(&Layout::defaults(), &scan, Options::default());
    assert_eq!(
        rendered(&p),
        [
            "delete-route 10.42.1.0/24 proto 82",
            "delete-route 10.42.2.0/24 proto 82",
            "delete-nft-table ip rustkube_podnet",
        ]
    );
    // No `nft` CLI: the unlistable table is deleted unconditionally,
    // once even when it was also listed.
    scan.owned_routes.clear();
    scan.nft_unprobed = vec![
        ("ip".to_owned(), "rustkube_podnet".to_owned()),
        ("ip".to_owned(), "nat".to_owned()),
    ];
    let p = plan(&Layout::defaults(), &scan, Options::default());
    assert_eq!(rendered(&p), ["delete-nft-table ip rustkube_podnet"]);
}

/// `iptables-save` of a host running RustKube (two leaked mappings, one
/// with an orphaned chain) next to K3s (flannel's `cbr0`) and another
/// CNI network whose name merely starts with ours.
const SAVE: &str = r#"# Generated by iptables-save v1.8.10 (nf_tables)
*filter
:INPUT ACCEPT [0:0]
-A INPUT -m comment --comment "dnat name: \"rustkube\" id: \"filter-table\"" -j ACCEPT
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
:CNI-HOSTPORT-DNAT - [0:0]
:CNI-DN-aaaa - [0:0]
:CNI-DN-bbbb - [0:0]
:CNI-DN-k3s0 - [0:0]
:CNI-DN-cccc - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j CNI-HOSTPORT-DNAT
-A CNI-HOSTPORT-DNAT -p tcp -m comment --comment "dnat name: \"rustkube\" id: \"c1\"" -m multiport --dports 18080 -j CNI-DN-aaaa
-A CNI-HOSTPORT-DNAT -p tcp -m comment --comment "dnat name: \"cbr0\" id: \"k1\"" -m multiport --dports 8080 -j CNI-DN-k3s0
-A CNI-HOSTPORT-DNAT -p tcp -m comment --comment "dnat name: \"rustkube-other\" id: \"o1\"" -m multiport --dports 9090 -j CNI-DN-cccc
-A CNI-DN-aaaa -s 10.42.0.5/32 -p tcp -m tcp --dport 18080 -j CNI-HOSTPORT-SETMARK
-A CNI-DN-aaaa -p tcp -m tcp --dport 18080 -j DNAT --to-destination 10.42.0.5:8080
-A CNI-DN-bbbb -p tcp -m comment --comment "dnat name: \"rustkube\" id: \"c2\"" -m tcp --dport 18081 -j DNAT --to-destination 10.42.0.6:8080
-A CNI-DN-k3s0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 10.43.0.9:8080
-A CNI-HOSTPORT-MASQ -m mark --mark 0x2000/0x2000 -j MASQUERADE
COMMIT
"#;

#[test]
fn hostport_sweep_takes_only_our_network_in_the_nat_table() {
    let h = parse_hostport("iptables-nft", SAVE, CNI_NETWORK);
    assert_eq!(h.tool, "iptables-nft");
    assert_eq!(
        h.rules,
        [
            r#"-A CNI-HOSTPORT-DNAT -p tcp -m comment --comment "dnat name: \"rustkube\" id: \"c1\"" -m multiport --dports 18080 -j CNI-DN-aaaa"#
        ]
    );
    // The jump target and the orphaned chain holding our rule; never
    // K3s's chain, the other network's, or the shared MASQ / SETMARK.
    assert_eq!(h.chains, ["CNI-DN-aaaa", "CNI-DN-bbbb"]);
    assert_eq!(
        h.restore_script(),
        "*nat\n\
         -D CNI-HOSTPORT-DNAT -p tcp -m comment --comment \"dnat name: \\\"rustkube\\\" id: \\\"c1\\\"\" -m multiport --dports 18080 -j CNI-DN-aaaa\n\
         -F CNI-DN-aaaa\n-F CNI-DN-bbbb\n-X CNI-DN-aaaa\n-X CNI-DN-bbbb\nCOMMIT\n"
    );
    assert!(parse_hostport("iptables", "*nat\nCOMMIT\n", CNI_NETWORK).is_empty());
    // A plain-quoted comment (another iptables front end) matches too.
    let plain = "*nat\n-A CNI-HOSTPORT-DNAT -m comment --comment 'dnat name: \"rustkube\" id: \"x\"' -j CNI-DN-dddd\n";
    assert_eq!(
        parse_hostport("iptables", plain, CNI_NETWORK).chains,
        ["CNI-DN-dddd"]
    );
}

#[test]
fn hostport_leftovers_are_planned_after_the_cni_del() {
    let h = parse_hostport("iptables", SAVE, CNI_NETWORK);
    let scan = Scan {
        hostport: vec![h, HostportRules::default()],
        ..Scan::default()
    };
    let p = plan(&Layout::defaults(), &scan, Options::default());
    assert_eq!(
        rendered(&p),
        ["delete-hostport-rules iptables nat: 1 rule(s), chains [CNI-DN-aaaa,CNI-DN-bbbb]"]
    );
}

#[test]
fn cni_network_is_the_default_conflist_name() {
    let conf = rustkube_server_single::default_cni::render(
        Path::new("/var/lib/rustkube"),
        "10.42.0.0/24",
        None,
    );
    let v: serde_json::Value = serde_json::from_str(&conf).unwrap();
    assert_eq!(
        v.get("name").and_then(serde_json::Value::as_str),
        Some(CNI_NETWORK)
    );
    let plugins: Vec<&str> = v
        .get("plugins")
        .and_then(serde_json::Value::as_array)
        .unwrap()
        .iter()
        .filter_map(|p| p.get("type").and_then(serde_json::Value::as_str))
        .collect();
    assert!(plugins.contains(&"portmap"), "{plugins:?}");
}

#[test]
fn cni_journals_are_scanned_where_the_runtime_writes_them() {
    assert_eq!(
        scan::cni_journal_dirs(Path::new("/var/lib/rustkube")),
        [
            pb("/var/lib/rustkube/cni"),
            pb("/var/lib/rustkube/cni/results")
        ]
    );
}

#[test]
fn known_tables_and_route_protocol_match_their_owners() {
    let known: Vec<(&str, &str)> = KNOWN_NFT_TABLES.to_vec();
    assert!(known.contains(&("inet", rk_proxy::rk_proxy_nft::RUSTKUBE_TABLE)));
    assert!(known.contains(&("ip", rustkube_server_single::pod_masq::TABLE)));
    assert!(known.iter().all(|(_, n)| n.starts_with(NFT_TABLE_PREFIX)));
    assert_eq!(
        OWNED_ROUTE_PROTOCOL,
        rustkube_server_single::node_network::RTPROT_RUSTKUBE
    );
}

#[test]
fn clean_host_has_an_empty_plan() {
    let p = plan(&Layout::defaults(), &Scan::default(), Options::default());
    assert!(p.steps.is_empty());
    assert!(render_plan(&p).contains("not installed"));
    // No unit and no process: no stop-processes step either.
    assert!(!rendered(&p).iter().any(|s| s.starts_with("stop-processes")));
    // Housekeeping alone is never "left behind".
    assert!(Step::DaemonReload.is_housekeeping());
    assert!(!Step::RemoveFile(pb("/x")).is_housekeeping());
}

/// The installer's `cleanup` EXIT trap runs under `set -eu`: a false
/// test as its last command once made every `--binary` install (no
/// download temp file) exit 1 after a successful install.
#[test]
fn install_sh_exit_trap_keeps_a_successful_exit_status() {
    let installer = include_str!("../../../../install/install.sh");
    let cleanup = installer
        .lines()
        .find(|l| l.starts_with("cleanup()"))
        .expect("install.sh defines cleanup()");
    for shell in ["sh", "bash"] {
        if std::process::Command::new(shell)
            .args(["-c", "true"])
            .status()
            .is_err()
        {
            continue;
        }
        for with_tmp in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let tmp = dir.path().join("download");
            let pki = dir.path().join("pki");
            std::fs::write(&tmp, b"x").unwrap();
            std::fs::create_dir(&pki).unwrap();
            let (t, k) = if with_tmp {
                (tmp.display().to_string(), pki.display().to_string())
            } else {
                (String::new(), String::new())
            };
            let script =
                format!("set -eu\nTMP='{t}'\nPKI='{k}'\n{cleanup}\ntrap cleanup EXIT\ntrue\n");
            let st = std::process::Command::new(shell)
                .args(["-c", &script])
                .status()
                .unwrap();
            assert!(st.success(), "{shell} (temp files: {with_tmp}): {st}");
            assert_eq!(tmp.exists(), !with_tmp, "{shell}");
            assert_eq!(pki.exists(), !with_tmp, "{shell}");
        }
    }
}

#[test]
fn install_sh_embeds_the_marked_uninstall_wrapper_verbatim() {
    let wrapper = include_str!("../../../../install/rustkube-uninstall.sh");
    let installer = include_str!("../../../../install/install.sh");
    assert!(
        installer.contains(wrapper),
        "install.sh drifted from rustkube-uninstall.sh"
    );
    assert_eq!(wrapper.lines().nth(1), Some(UNINSTALL_SCRIPT_MARKER));
    assert!(wrapper.contains("exec \"$BIN\" uninstall --bin \"$BIN\" \"$@\""));
    // The installer drives the binary's own unit generator.
    assert!(installer.contains("set -- install-service --bin \"$BIN\""));
    assert!(installer.contains("--url needs --sha256"));
}

#[test]
fn protection_rules() {
    for p in [
        "/",
        "/etc",
        "/var/lib",
        "/usr/local/bin",
        "/sys/fs/cgroup",
        "/var/lib/rancher",
        "/var/lib/rancher/k3s",
        "/etc/rancher/k3s/k3s.yaml",
        "/var/lib/kubelet/pods",
        "/etc/cni/net.d",
        "/opt/cni/bin",
        "/run/k3s",
        "relative/x",
        "/var/lib/../etc",
    ] {
        assert!(protected(Path::new(p)).is_some(), "{p}");
    }
    for p in [
        "/var/lib/rustkube",
        "/etc/rustkube",
        "/run/rustkube",
        "/usr/local/bin/rustkube",
        "/sys/fs/bpf/rustkube-proxy",
        "/srv/rk-data",
    ] {
        assert!(protected(Path::new(p)).is_none(), "{p}");
    }
}

#[test]
fn args_and_json_shapes() {
    assert!(parse(&["--bin".to_owned(), "rel".to_owned()]).is_err());
    assert!(parse(&["--bin".to_owned()]).is_err());
    assert!(parse(&["--frobnicate".to_owned()]).is_err());
    let a = parse(&[
        "--dry-run".to_owned(),
        "--keep-data".to_owned(),
        "--bin=/opt/rk/rustkube".to_owned(),
    ])
    .unwrap()
    .unwrap();
    assert!(a.dry_run && a.keep_data);
    assert_eq!(a.bin, Some(pb("/opt/rk/rustkube")));
    assert!(parse(&["-h".to_owned()]).unwrap().is_none());
    let (layout, scan) = busy_host();
    let p = plan(&layout, &scan, Options::default());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = report(&mut out, &mut err, true, true, &p, None, &[], &[]);
    assert_eq!(code, 0);
    let s = String::from_utf8(out).unwrap();
    assert!(
        s.starts_with("{\"ok\":true,\"command\":\"uninstall\",\"dry_run\":true"),
        "{s}"
    );
    assert!(s.contains("{\"action\":\"kill-cgroup\",\"target\":\"/sys/fs/cgroup/rustkube\",\"status\":\"planned\"}"), "{s}");
    // A failed step or anything left behind is exit 1.
    let results: Vec<Result<(), String>> = p.steps.iter().map(|_| Err("x".to_owned())).collect();
    let mut out = Vec::new();
    assert_eq!(
        report(
            &mut out,
            &mut err,
            true,
            false,
            &p,
            Some(&results),
            &[],
            &[]
        ),
        1
    );
    let mut out = Vec::new();
    assert_eq!(
        report(
            &mut out,
            &mut err,
            false,
            false,
            &p,
            None,
            &[Step::RemoveFile(pb("/x"))],
            &[]
        ),
        1
    );
}
