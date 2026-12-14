//! Tests of `rustkube uninstall` (plan, report, install scripts).

use std::path::{Path, PathBuf};

use rk_cni::overlay::{
    AF_BRIDGE, FR_ACT_TO_TBL, KernelNeigh, KernelRule, LinkDetails, NUD_PERMANENT,
};
use rustkube_server_single::node_network::HostRoute;
use rustkube_server_single::pod_overlay::{self, REPLY_TABLE};

use super::*;
use crate::service;

/// The journal scan of `scan` ([`scan::cni_sources`]) over `layout`'s data
/// dirs (opened as uninstall opens them), on an empty mount table: no
/// source of these layouts is unsafe (asserted). Unreadable dirs and
/// records go to `unverified`.
fn journal_scan(layout: &Layout, unverified: &mut Vec<(PathBuf, String)>) -> Vec<CniAttachment> {
    let h = handles::Handles::open(&layout.data_dirs, &mountinfo()).unwrap();
    journal_scan_in(&h, layout, unverified)
}

/// [`journal_scan`] through `h` (an act through `h` may then use what it
/// read: [`handles::Handles::journal_now`]).
fn journal_scan_in(
    h: &handles::Handles,
    layout: &Layout,
    unverified: &mut Vec<(PathBuf, String)>,
) -> Vec<CniAttachment> {
    let (mut out, mut warnings) = (Vec::new(), Vec::new());
    let (dirs, unsafe_paths) = (&layout.data_dirs, &layout.unsafe_paths);
    let probe = crate::colocation::Host;
    scan::cni_sources(
        dirs,
        unsafe_paths,
        &probe,
        Some(&[]),
        h,
        &mut out,
        unverified,
        &mut warnings,
    );
    assert!(warnings.is_empty(), "{warnings:?}");
    out
}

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
        forward_accept: vec![],
        vxlan_links: vec![],
        vxlan_fdb: vec![],
        overlay_rules: vec![],
        reply_table_routes: vec![],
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
        etc_children: vec![],
        unverified_journals: vec![],
        logind_dropin: LogindDropin::Absent,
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

/// F-323: an HA voter + agent host. The agent's own run dir, cgroup
/// parent and a custom `install-service --agent --data-dir` are removed
/// along with the server's.
#[test]
fn voter_plus_agent_host_removes_the_agent_paths_too() {
    let mut layout = Layout::defaults();
    layout.add_agent(&worker_facts("/srv/rk-agent"));
    assert!(
        layout.data_dirs.contains(&pb("/srv/rk-agent")),
        "{layout:?}"
    );
    let scan = Scan {
        unit_files: vec![
            service::SERVER_UNIT.to_owned(),
            service::AGENT_UNIT.to_owned(),
            service::AGENT_RT_UNIT.to_owned(),
        ],
        cgroups: vec![
            pb("/sys/fs/cgroup/rustkube-agent"),
            pb("/sys/fs/cgroup/rustkube-agent/pod-u1"),
        ],
        existing: vec![
            pb("/run/rustkube"),
            pb("/run/rustkube-agent"),
            pb("/var/lib/rustkube"),
            pb("/srv/rk-agent"),
        ],
        data_dirs_with_state: vec![pb("/srv/rk-agent")],
        ..Scan::default()
    };
    let p = plan(&layout, &scan, Options::default());
    let r = rendered(&p).join("\n");
    for want in [
        "kill-cgroup /sys/fs/cgroup/rustkube-agent",
        "remove-cgroup /sys/fs/cgroup/rustkube-agent",
        "remove-tree /run/rustkube-agent",
        "remove-tree /run/rustkube",
        "remove-tree /srv/rk-agent",
        "remove-tree /var/lib/rustkube",
        "stop-unit rustkube-agent.service",
    ] {
        assert!(r.contains(want), "missing {want:?} in\n{r}");
    }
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
fn f270_forward_accept_chain_is_found_only_in_filter_and_removed() {
    let docker = "*nat\n:PREROUTING ACCEPT [0:0]\n-A POSTROUTING -j RUSTKUBE-FORWARD-NOT\nCOMMIT\n\
                  *filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:DOCKER-USER - [0:0]\n\
                  -A FORWARD -j DOCKER-USER\nCOMMIT\n";
    assert!(!has_forward_accept(docker));
    let ours = docker.replace(
        "-A FORWARD -j DOCKER-USER\n",
        "-A FORWARD -j DOCKER-USER\n-A FORWARD -j RUSTKUBE-FORWARD\n",
    );
    assert!(has_forward_accept(&ours));
    // Only the chain left (the jump already gone): still ours to delete.
    let chain_only = docker.replace(":DOCKER-USER", ":RUSTKUBE-FORWARD - [0:0]\n:DOCKER-USER");
    assert!(has_forward_accept(&chain_only));
    let scan = Scan {
        forward_accept: vec!["iptables-nft".to_owned()],
        ..Scan::default()
    };
    let p = plan(&Layout::defaults(), &scan, Options::default());
    assert_eq!(
        rendered(&p),
        ["delete-forward-accept iptables-nft filter: FORWARD jumps + RUSTKUBE-FORWARD"]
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
            // The private staging dir (R4-9) and the PKI scratch dir.
            let tmp = dir.path().join("stage");
            let pki = dir.path().join("pki");
            std::fs::create_dir(&tmp).unwrap();
            std::fs::write(tmp.join("rustkube"), b"x").unwrap();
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
    let code = report_role(
        &mut out,
        &mut err,
        true,
        true,
        Role::All,
        &p,
        None,
        &[],
        &[],
        &[],
        &Retry::default(),
    );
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
        report_role(
            &mut out,
            &mut err,
            true,
            false,
            Role::All,
            &p,
            Some(&results),
            &[],
            &[],
            &[],
            &Retry::default(),
        ),
        1
    );
    let mut out = Vec::new();
    assert_eq!(
        report_role(
            &mut out,
            &mut err,
            false,
            false,
            Role::All,
            &p,
            None,
            &[Step::RemoveFile(pb("/x"))],
            &[],
            &[],
            &Retry::default(),
        ),
        1
    );
}

fn vxlan_link(index: u32, name: &str, mac: [u8; 6]) -> LinkDetails {
    LinkDetails {
        index,
        flags: 1,
        name: name.to_owned(),
        mtu: Some(1450),
        mac: Some(mac),
        kind: Some("vxlan".to_owned()),
        vxlan: None,
    }
}

fn fdb(ifindex: u32, mac: [u8; 6], dst: &str) -> KernelNeigh {
    KernelNeigh {
        family: AF_BRIDGE,
        ifindex,
        state: NUD_PERMANENT,
        flags: 2,
        dst: Some(dst.parse().unwrap()),
        lladdr: Some(mac),
    }
}

fn rule(priority: u32, table: u32, src: &str, src_len: u8, protocol: Option<u8>) -> KernelRule {
    KernelRule {
        family: 2,
        src_len,
        dst_len: 0,
        action: FR_ACT_TO_TBL,
        table,
        src: Some(src.parse().unwrap()),
        priority: Some(priority),
        protocol,
    }
}

fn table_route(dst: &str, dst_len: u8, protocol: u8) -> HostRoute {
    HostRoute {
        table: u32::from(REPLY_TABLE),
        protocol,
        route_type: 1,
        dst: Some(dst.parse().unwrap()),
        dst_len,
        gateway: dst.parse().ok(),
        oif: Some(7),
        onlink: true,
        prefsrc: None,
    }
}

const OUR_MAC: [u8; 6] = [0x0e, 0x6b, 10, 0, 0, 1];
const FLANNEL_MAC: [u8; 6] = [0x6a, 0x11, 0x22, 0x33, 0x44, 0x55];

/// A VXLAN overlay node (`rk.vxlan`, two peers) that also runs K3s
/// Flannel (`flannel.1`, its own FDB) and has an administrator's policy
/// rule and table-82 route.
fn overlay_host() -> Scan {
    Scan {
        owned_routes: vec![("10.42.2.0".parse().unwrap(), 24)],
        vxlan_links: vec![
            vxlan_link(7, pod_overlay::DEFAULT_DEVICE, OUR_MAC),
            vxlan_link(8, "flannel.1", FLANNEL_MAC),
        ],
        vxlan_fdb: vec![
            fdb(7, [0x0e, 0x6b, 10, 0, 0, 3], "10.0.0.3"),
            fdb(7, [0x0e, 0x6b, 10, 0, 0, 2], "10.0.0.2"),
            fdb(8, [0x6a, 0, 0, 0, 0, 9], "10.0.0.9"),
        ],
        overlay_rules: vec![
            rule(82, 82, "10.42.1.0", 24, Some(OWNED_ROUTE_PROTOCOL)),
            rule(82, 100, "198.51.100.0", 24, None),
        ],
        reply_table_routes: vec![
            table_route("10.0.0.2", 32, OWNED_ROUTE_PROTOCOL),
            table_route("10.0.0.3", 32, OWNED_ROUTE_PROTOCOL),
            table_route("172.16.0.0", 12, 4),
        ],
        ..Scan::default()
    }
}

#[test]
fn overlay_device_fdb_rule_and_reply_routes_are_removed_and_foreign_state_kept() {
    let layout = Layout::defaults();
    assert_eq!(layout.vxlan_devices, [pod_overlay::DEFAULT_DEVICE]);
    let scan = overlay_host();
    let p = plan(&layout, &scan, Options::default());
    assert_eq!(
        rendered(&p),
        [
            "delete-route 10.42.2.0/24 proto 82",
            "delete-rule from 10.42.1.0/24 lookup 82 pref 82",
            "delete-route 10.0.0.2/32 table 82 proto 82",
            "delete-route 10.0.0.3/32 table 82 proto 82",
            "delete-vxlan rk.vxlan (vxlan; fdb 0e:6b:0a:00:00:02 dst 10.0.0.2, \
             0e:6b:0a:00:00:03 dst 10.0.0.3)",
        ]
    );
    // Flannel's device and FDB, the foreign rule and the foreign route stay.
    let all = rendered(&p).join("\n");
    for foreign in ["flannel.1", "10.0.0.9", "198.51.100.0", "172.16.0.0"] {
        assert!(!all.contains(foreign), "{foreign} planned: {all}");
    }
    assert!(p.kept.is_empty());
    // The dry run lists every overlay item.
    let dry = render_plan(&p);
    assert!(
        dry.contains("delete-vxlan     rk.vxlan (vxlan; fdb"),
        "{dry}"
    );
    assert!(dry.contains("delete-rule      from 10.42.1.0/24"), "{dry}");
    assert!(dry.contains("10.0.0.3/32 table 82 proto 82"), "{dry}");
    // The rule (priority 82 but table 100) and the proto-4 table-82 route
    // are reported as residue, never removed; flannel.1 is not ours at all.
    let residue = overlay::overlay_residue(&layout, &scan);
    assert_eq!(residue.len(), 2, "{residue:?}");
    assert!(
        residue
            .first()
            .is_some_and(|r| r.contains("pref 82 from 198.51.100.0/24 lookup 100"))
    );
    assert!(
        residue
            .get(1)
            .is_some_and(|r| r.contains("172.16.0.0/12 in table 82 (proto 4)"))
    );
    assert!(!residue.iter().any(|r| r.contains("flannel.1")));
    // Old kernels drop FRA_PROTOCOL: table + priority still prove the rule.
    let mut old = scan.clone();
    if let Some(r) = old.overlay_rules.first_mut() {
        r.protocol = None;
    }
    assert!(
        rendered(&plan(&layout, &old, Options::default()))
            .contains(&"delete-rule from 10.42.1.0/24 lookup 82 pref 82".to_owned())
    );
}

/// F-235: a rule is ours only by the full owned-rule identity. Rules that
/// share our source prefix but look up another table, or sit at another
/// priority, are residue: reported, never planned for removal.
#[test]
fn a_rule_sharing_only_our_source_prefix_is_residue_not_ours() {
    let layout = Layout::defaults();
    let mut scan = overlay_host();
    scan.overlay_rules.extend([
        rule(82, 100, "10.42.1.0", 24, None),
        rule(100, 82, "10.42.1.0", 24, None),
    ]);
    let steps = rendered(&plan(&layout, &scan, Options::default()));
    let rules: Vec<&String> = steps
        .iter()
        .filter(|s| s.starts_with("delete-rule"))
        .collect();
    assert_eq!(
        rules,
        ["delete-rule from 10.42.1.0/24 lookup 82 pref 82"],
        "{steps:?}"
    );
    let residue = overlay::overlay_residue(&layout, &scan);
    for impostor in [
        "pref 82 from 10.42.1.0/24 lookup 100",
        "pref 100 from 10.42.1.0/24 lookup 82",
    ] {
        assert!(
            residue.iter().any(|r| r.contains(impostor)),
            "{impostor} not reported as not-ours: {residue:?}"
        );
    }
    // Our exact rule is ours: planned above and never residue.
    assert!(
        !residue
            .iter()
            .any(|r| r.contains("pref 82 from 10.42.1.0/24 lookup 82 ")),
        "{residue:?}"
    );
    assert_eq!(residue.len(), 4, "{residue:?}");
}

#[test]
fn a_vxlan_device_under_our_name_without_our_mac_prefix_is_kept() {
    let layout = Layout::defaults();
    let scan = Scan {
        vxlan_links: vec![vxlan_link(7, pod_overlay::DEFAULT_DEVICE, FLANNEL_MAC)],
        vxlan_fdb: vec![fdb(7, [0x0e, 0x6b, 10, 0, 0, 2], "10.0.0.2")],
        ..Scan::default()
    };
    let p = plan(&layout, &scan, Options::default());
    assert!(p.steps.is_empty(), "{:?}", rendered(&p));
    assert_eq!(
        p.kept.iter().map(|k| k.what.as_str()).collect::<Vec<_>>(),
        ["vxlan device rk.vxlan"]
    );
    // A foreign rule alone (another table at our priority) plans nothing.
    let scan = Scan {
        overlay_rules: vec![rule(82, 100, "198.51.100.0", 24, None)],
        ..Scan::default()
    };
    assert!(plan(&layout, &scan, Options::default()).steps.is_empty());
}

#[test]
fn a_custom_vxlan_device_is_removed_only_when_configured() {
    let scan = Scan {
        vxlan_links: vec![vxlan_link(9, "rk.custom", OUR_MAC)],
        ..Scan::default()
    };
    let mut layout = Layout::defaults();
    // Unknown name: our MAC prefix alone proves nothing; reported only.
    assert!(plan(&layout, &scan, Options::default()).steps.is_empty());
    let residue = overlay::overlay_residue(&layout, &scan);
    assert_eq!(residue.len(), 1);
    assert!(
        residue
            .first()
            .is_some_and(|r| r.starts_with("vxlan device rk.custom has RustKube's vtep MAC prefix"))
    );
    // A configured --vxlan-device of that name is ours.
    layout.vxlan_devices.push("rk.custom".to_owned());
    assert_eq!(
        rendered(&plan(&layout, &scan, Options::default())),
        ["delete-vxlan rk.custom (vxlan)"]
    );
    assert!(overlay::overlay_residue(&layout, &scan).is_empty());
}

#[test]
fn overlay_residue_is_reported_in_text_and_json() {
    let layout = Layout::defaults();
    let scan = overlay_host();
    let p = plan(&layout, &scan, Options::default());
    let residue = overlay::overlay_residue(&layout, &scan);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        report_role(
            &mut out,
            &mut err,
            false,
            true,
            Role::All,
            &p,
            None,
            &[],
            &residue,
            &[],
            &Retry::default(),
        ),
        0
    );
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("not-ours         policy rule pref 82"),
        "{text}"
    );
    let mut out = Vec::new();
    report_role(
        &mut out,
        &mut err,
        true,
        true,
        Role::All,
        &p,
        None,
        &[],
        &residue,
        &[],
        &Retry::default(),
    );
    let json = String::from_utf8(out).unwrap();
    assert!(
        json.contains("\"residue\":[\"policy rule pref 82"),
        "{json}"
    );
    assert!(json.contains("\"action\":\"delete-vxlan\""), "{json}");
    // Residue after a real run is reported but never fails the uninstall.
    let mut out = Vec::new();
    let results: Vec<Result<(), String>> = p.steps.iter().map(|_| Ok(())).collect();
    assert_eq!(
        report_role(
            &mut out,
            &mut err,
            false,
            false,
            Role::All,
            &p,
            Some(&results),
            &[],
            &residue,
            &[],
            &Retry::default(),
        ),
        0
    );
    let e = String::from_utf8(err).unwrap();
    assert!(
        e.contains("not removed (not proven RustKube's): policy rule"),
        "{e}"
    );
}

/// RC16FC-07-R5-5: records the nf_tables / conntrack calls of the table steps
/// and fails the ones asked to.
#[derive(Default)]
struct FakeNftCleanup {
    calls: Vec<String>,
    fail: &'static str,
}

impl exec::NftCleanup for FakeNftCleanup {
    fn delete_table(&mut self, family: &str, name: &str) -> Result<(), String> {
        self.calls.push(format!("delete {family} {name}"));
        if self.fail == "delete" && name == PROXY_TABLE.1 {
            return Err("injected delete failure".to_owned());
        }
        Ok(())
    }

    fn read_proxy_frontends(
        &mut self,
        name: &str,
    ) -> Result<rk_proxy::rk_proxy_nft::UdpStaleFilter, String> {
        self.calls.push(format!("read {name}"));
        if self.fail == "read" {
            return Err("injected read failure".to_owned());
        }
        let mut f = rk_proxy::rk_proxy_nft::UdpStaleFilter::default();
        f.add_ip_frontend(std::net::IpAddr::from([10, 96, 0, 10]), 53, []);
        Ok(f)
    }

    fn flush_udp(&mut self, _: &rk_proxy::rk_proxy_nft::UdpStaleFilter) -> Result<(), String> {
        self.calls.push("flush".to_owned());
        if self.fail == "flush" {
            return Err("injected flush failure".to_owned());
        }
        Ok(())
    }
}

/// RC16FC-07-R5-5, R5-4: an inconclusive proxy table discovery (netlink cannot
/// be opened, or the owner probe fails) still plans the idempotent retirement;
/// the executor attempts the deletion whatever fails (frontend read, delete,
/// conntrack flush), a failure is exit 1, and the report requires a reboot.
#[test]
fn rc16fc07_inconclusive_proxy_discovery_still_retires_the_table() {
    use rk_proxy::rk_proxy_nft::{FakeNftBackend, NftError, NftErrorKind};

    let layout = Layout::defaults();
    let proxy = (PROXY_TABLE.0.to_owned(), PROXY_TABLE.1.to_owned());
    let mut warnings = Vec::new();
    let mut sc = Scan::default();
    sc.nft_tables = scan::nft_tables_via_netlink(
        || Err::<FakeNftBackend, _>("injected open failure".to_owned()),
        &mut sc.nft_unprobed,
        &mut warnings,
    );
    assert!(sc.nft_tables.is_empty());
    assert!(sc.nft_unprobed.contains(&proxy), "{:?}", sc.nft_unprobed);

    let probed = FakeNftBackend::new();
    probed.inject_probe_error(NftError::new(NftErrorKind::Io, "probe", "injected"));
    let mut unprobed = Vec::new();
    let found = scan::nft_tables_via_netlink(|| Ok(probed), &mut unprobed, &mut warnings);
    assert!(found.is_empty(), "absent or unknown");
    assert!(unprobed.contains(&proxy), "a failed probe is not absent");
    assert!(
        !unprobed.contains(&("inet".to_owned(), "rustkube_netpol".to_owned())),
        "the next probe found it absent"
    );

    let p = plan(&layout, &sc, Options { keep_data: true });
    let proxy_step = Step::DeleteNftTable {
        family: proxy.0.clone(),
        name: proxy.1.clone(),
    };
    assert!(p.steps.contains(&proxy_step), "{:?}", rendered(&p));
    assert_eq!(p.reboot, Some(REBOOT_PROXY_UNPROBED));

    for fail in ["", "read", "delete", "flush"] {
        let mut nft = FakeNftCleanup {
            fail,
            ..FakeNftCleanup::default()
        };
        let results = exec::execute_with(&layout, &p.steps, &mut Vec::new(), true, &mut nft);
        assert!(
            nft.calls.contains(&format!("delete inet {}", proxy.1)),
            "{fail}: {:?}",
            nft.calls
        );
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = report(
            &mut out,
            &mut err,
            false,
            false,
            &p,
            Some(&results),
            &[],
            &[],
            &warnings,
        );
        assert_eq!(code, u8::from(!fail.is_empty()), "{fail}");
        let err = String::from_utf8_lossy(&err);
        assert!(err.contains("reboot required"), "{fail}: {err}");
    }
}

/// RC16FC-07-R5-4 (verifier `rollback_rc16_proxy_on`): every successful run
/// that deleted the proxy table requires a reboot (untranslated UDP flows can
/// stay unanswered under an older proxy), in JSON and text; a failed
/// retirement says so; an installed host without the table (retired earlier)
/// requires one too.
#[test]
fn rc16fc07_a_deleted_proxy_table_always_requires_a_reboot() {
    let layout = Layout::defaults();
    let proxy = (PROXY_TABLE.0.to_owned(), PROXY_TABLE.1.to_owned());
    let found = Scan {
        nft_tables: vec![proxy.clone()],
        ..Scan::default()
    };
    let p = plan(&layout, &found, Options { keep_data: true });
    assert_eq!(p.reboot, Some(REBOOT_PROXY_RETIRED));
    let mut nft = FakeNftCleanup::default();
    let results = exec::execute_with(&layout, &p.steps, &mut Vec::new(), true, &mut nft);
    assert_eq!(
        nft.calls,
        vec![
            format!("read {}", proxy.1),
            format!("delete inet {}", proxy.1),
            "flush".to_owned(),
        ]
    );
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = report(
        &mut out,
        &mut err,
        true,
        false,
        &p,
        Some(&results),
        &[],
        &[],
        &[],
    );
    assert_eq!(code, 0);
    assert!(
        String::from_utf8_lossy(&out).contains("\"reboot_required\":true"),
        "{}",
        String::from_utf8_lossy(&out)
    );
    assert!(String::from_utf8_lossy(&out).contains("stay unanswered under an older proxy"));
    let (mut text, mut text_err) = (Vec::new(), Vec::new());
    let code = report(
        &mut text,
        &mut text_err,
        false,
        false,
        &p,
        Some(&results),
        &[],
        &[],
        &[],
    );
    assert_eq!(code, 0);
    assert!(
        String::from_utf8_lossy(&text_err).contains("reboot required"),
        "every successful run that deleted a proxy table says so"
    );
    let mut nft = FakeNftCleanup {
        fail: "flush",
        ..FakeNftCleanup::default()
    };
    let results = exec::execute_with(&layout, &p.steps, &mut Vec::new(), true, &mut nft);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = report(
        &mut out,
        &mut err,
        true,
        false,
        &p,
        Some(&results),
        &[],
        &[],
        &[],
    );
    assert_eq!(code, 1);
    assert!(String::from_utf8_lossy(&out).contains(REBOOT_PROXY_CLEANUP_FAILED));

    // Installed without a proxy table (retired earlier): a reboot is required.
    let (layout, mut busy) = busy_host();
    busy.nft_tables.retain(|t| *t != proxy);
    assert_eq!(
        plan(&layout, &busy, Options::default()).reboot,
        Some(REBOOT_PROXY_NOT_FOUND)
    );
}

/// F-324: an HA voter (`disable-agent: true`) and an agent on one host,
/// pods running on the agent's node.
fn voter_and_agent_host(unit_dir: &Path) -> (Layout, Scan) {
    let mut layout = Layout::defaults();
    layout.unit_dir = unit_dir.to_path_buf();
    let cid = "cd".repeat(32);
    let scan = Scan {
        unit_files: service::ALL_UNITS.iter().map(|u| (*u).to_owned()).collect(),
        active_units: service::ALL_UNITS.iter().map(|u| (*u).to_owned()).collect(),
        mounts: vec![
            pb("/run/rustkube-agent/netns/sb1"),
            pb("/var/lib/rustkube-agent/kubelet/pods/u1/volumes/kubernetes.io~empty-dir/t"),
        ],
        cgroups: vec![
            pb("/sys/fs/cgroup/rustkube-agent"),
            pb("/sys/fs/cgroup/rustkube-agent/pod-u1"),
        ],
        cni: vec![CniAttachment {
            state_dir: pb("/var/lib/rustkube-agent/cni"),
            network: "rustkube".to_owned(),
            container_id: cid,
            ifname: "eth0".to_owned(),
            host_ifaces: vec!["veth0000aaaa".to_owned()],
        }],
        links: vec!["lo".to_owned(), "veth0000aaaa".to_owned()],
        nft_tables: vec![("inet".to_owned(), "rustkube_proxy".to_owned())],
        existing: vec![
            pb("/usr/local/bin/rustkube"),
            pb("/etc/rustkube"),
            pb("/var/lib/rustkube"),
            pb("/var/lib/rustkube-agent"),
            pb("/run/rustkube"),
            pb("/run/rustkube-agent"),
            pb("/sys/fs/bpf/rustkube-proxy"),
        ],
        aliases: vec![pb("/usr/local/bin/rustkube-uninstall.sh")],
        data_dirs_with_state: vec![pb("/var/lib/rustkube"), pb("/var/lib/rustkube-agent")],
        etc_children: vec![
            pb("/etc/rustkube/agent"),
            pb("/etc/rustkube/bootstrap-tokens"),
            pb("/etc/rustkube/config.yaml"),
            pb("/etc/rustkube/rustkube.env"),
        ],
        unverified_journals: vec![],
        logind_dropin: LogindDropin::Absent,
        ..Scan::default()
    };
    (layout, scan)
}

fn has_line(r: &[String], line: &str) -> bool {
    r.iter().any(|l| l == line)
}

#[test]
fn an_omitted_role_removes_both_roles_like_role_all() {
    // A2-1: the rollback (`uninstall --keep-data`, direct or through the
    // `rustkube-uninstall.sh` wrapper, which passes no --role) keeps its
    // meaning on a two-role host: the plan equals the explicit `--role all`.
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    let explicit = parse(&s(&["--role", "all", "--keep-data"]))
        .unwrap()
        .unwrap();
    assert_eq!(explicit.role, Some(Role::All));
    let plan_of = |a: &Args| {
        let (mut layout, scan) = voter_and_agent_host(Path::new("/etc/systemd/system"));
        let role = choose_role(a.role);
        assert_eq!(role, Role::All);
        layout.scope(role, None);
        plan(
            &layout,
            &scan,
            Options {
                keep_data: a.keep_data,
            },
        )
    };
    let want = plan_of(&explicit);
    for args in [
        s(&["--keep-data"]),
        s(&["--bin", "/usr/local/bin/rustkube", "--keep-data"]),
    ] {
        let a = parse(&args).unwrap().unwrap();
        assert_eq!(a.role, None);
        let got = plan_of(&a);
        assert_eq!(rendered(&got), rendered(&want), "{args:?}");
        assert_eq!(got.kept, want.kept, "{args:?}");
    }
    let r = rendered(&want);
    for line in [
        "stop-unit rustkube.service",
        "stop-unit rustkube-agent.service",
        "stop-unit rustkube-agent-rt.service",
        "unmount /run/rustkube-agent/netns/sb1",
        "delete-nft-table inet rustkube_proxy",
    ] {
        assert!(has_line(&r, line), "missing {line:?} in {r:#?}");
    }
    // --keep-data keeps both roles' data and /etc/rustkube.
    for kept in [
        "/var/lib/rustkube",
        "/var/lib/rustkube-agent",
        "/etc/rustkube",
    ] {
        assert!(
            !has_line(&r, &format!("remove-tree {kept}")),
            "{kept} removed: {r:#?}"
        );
        assert!(
            want.kept.iter().any(|k| k.what == kept),
            "{kept} not reported kept: {:#?}",
            want.kept
        );
    }
    assert_eq!(choose_role(Some(Role::Agent)), Role::Agent);
    assert_eq!(Role::parse("agent"), Ok(Role::Agent));
    assert!(Role::parse("both").is_err());
    let a = parse(&s(&["--role=server", "--dry-run"])).unwrap().unwrap();
    assert_eq!(a.role, Some(Role::Server));
    assert!(parse(&s(&["--role", "x"])).is_err());
}

#[test]
fn removing_the_agent_keeps_everything_of_the_voter() {
    let (mut layout, scan) = voter_and_agent_host(Path::new("/etc/systemd/system"));
    layout.scope(Role::Agent, Some(&voter_staying(StayingNetwork::None)));
    assert!(
        layout
            .keep_cgroups
            .contains(&pb("/sys/fs/cgroup/system.slice/rustkube.service")),
        "{layout:?}"
    );
    let r = rendered(&plan(&layout, &scan, Options::default()));
    for want in [
        "stop-unit rustkube-agent.service",
        "stop-unit rustkube-agent-rt.service",
        "kill-cgroup /sys/fs/cgroup/rustkube-agent",
        "unmount /run/rustkube-agent/netns/sb1",
        "delete-link veth0000aaaa",
        "delete-nft-table inet rustkube_proxy",
        "remove-tree /run/rustkube-agent",
        "remove-tree /var/lib/rustkube-agent",
        "remove-file /etc/systemd/system/rustkube-agent.service",
        "remove-file /etc/systemd/system/rustkube-agent-rt.service",
    ] {
        assert!(has_line(&r, want), "missing {want:?} in\n{}", r.join("\n"));
    }
    // The agent's node network goes (the voter runs no node) ...
    assert!(r.iter().any(|l| l.starts_with("cni-del ")), "{r:?}");
    // ... and nothing of the voter.
    for l in &r {
        assert!(!l.contains("rustkube.service"), "{l}");
        assert_ne!(l, "remove-tree /var/lib/rustkube");
        assert_ne!(l, "remove-tree /run/rustkube");
        assert_ne!(l, "remove-tree /etc/rustkube");
        assert_ne!(l, "kill-cgroup /sys/fs/cgroup/rustkube");
        assert!(!l.starts_with("remove-file /usr/local/bin/"), "{l}");
    }
}

#[test]
fn removing_the_voter_keeps_everything_of_the_agent() {
    let (mut layout, scan) = voter_and_agent_host(Path::new("/etc/systemd/system"));
    layout.scope(Role::Server, Some(&agent_staying(service::AGENT_DATA_DIR)));
    let p = plan(&layout, &scan, Options::default());
    let r = rendered(&p);
    for want in [
        "stop-unit rustkube.service",
        "remove-tree /run/rustkube",
        "remove-tree /var/lib/rustkube",
        "remove-tree /etc/rustkube/config.yaml",
        "remove-tree /etc/rustkube/rustkube.env",
        "remove-tree /etc/rustkube/bootstrap-tokens",
        "remove-file /etc/systemd/system/rustkube.service",
    ] {
        assert!(has_line(&r, want), "missing {want:?} in\n{}", r.join("\n"));
    }
    for l in &r {
        assert!(!l.contains("rustkube-agent"), "{l}");
        assert!(!l.contains("/etc/rustkube/agent"), "{l}");
        assert_ne!(l, "remove-tree /etc/rustkube");
        assert!(!l.starts_with("cni-del "), "{l}");
        assert!(!l.starts_with("delete-link "), "{l}");
        assert!(!l.starts_with("delete-nft-table "), "{l}");
        assert!(!l.contains("/sys/fs/bpf/rustkube-proxy"), "{l}");
        assert!(!l.starts_with("remove-file /usr/local/bin/"), "{l}");
    }
    let kept: Vec<&str> = p.kept.iter().map(|k| k.what.as_str()).collect();
    assert!(kept.contains(&"/usr/local/bin/rustkube"), "{kept:?}");
    assert!(
        kept.iter().any(|k| k.starts_with("node network")),
        "{kept:?}"
    );
    // The agent's processes and pods are never signalled.
    let spared = layout.spared_cgroups();
    for cg in [
        "/sys/fs/cgroup/rustkube-agent",
        "/sys/fs/cgroup/system.slice/rustkube-agent.service",
        "/sys/fs/cgroup/system.slice/rustkube-agent-rt.service",
    ] {
        assert!(spared.contains(&pb(cg)), "{spared:?}");
    }
}

fn worker_facts(data: &str) -> crate::hostroles::AgentFacts {
    crate::hostroles::AgentFacts {
        data_dir: pb(data),
        env_files: vec![pb(service::AGENT_ENV_FILE)],
        args: Vec::new(),
        backend: None,
    }
}

/// The staying voter of [`voter_and_agent_host`] (default paths).
fn voter_staying(network: StayingNetwork) -> Staying {
    Staying {
        cgroups: vec![
            pb("/sys/fs/cgroup/rustkube"),
            pb("/sys/fs/cgroup/system.slice/rustkube.service"),
        ],
        state_roots: vec![pb("/var/lib/rustkube")],
        network,
    }
}

/// The staying agent of [`voter_and_agent_host`].
fn agent_staying(data: &str) -> Staying {
    Staying {
        cgroups: vec![
            pb("/sys/fs/cgroup/rustkube-agent"),
            pb("/sys/fs/cgroup/system.slice/rustkube-agent.service"),
            pb("/sys/fs/cgroup/system.slice/rustkube-agent-rt.service"),
        ],
        state_roots: vec![pb(data)],
        network: StayingNetwork::Node,
    }
}

/// A2-4: removing the worker next to a staying route-only voter keeps the
/// `proto 82` pod routes (and, on an overlay backend, the device) the voter
/// reaches webhook / aggregated-API pods through; the worker's CNI, tables
/// and reply path still go. Host-gw and vxlan.
#[test]
fn removing_the_worker_keeps_the_staying_voters_routes() {
    for overlay_device in [false, true] {
        let (mut layout, mut scan) = voter_and_agent_host(Path::new("/etc/systemd/system"));
        let o = overlay_host();
        scan.owned_routes = o.owned_routes;
        scan.vxlan_links = o.vxlan_links;
        scan.vxlan_fdb = o.vxlan_fdb;
        scan.overlay_rules = o.overlay_rules;
        scan.reply_table_routes = o.reply_table_routes;
        layout.scope(
            Role::Agent,
            Some(&voter_staying(StayingNetwork::Routes { overlay_device })),
        );
        let p = plan(&layout, &scan, Options::default());
        let r = rendered(&p);
        assert!(
            !has_line(&r, "delete-route 10.42.2.0/24 proto 82"),
            "{r:#?}"
        );
        // The worker-only reply path, CNI and proxy table go.
        for want in [
            "delete-rule from 10.42.1.0/24 lookup 82 pref 82",
            "delete-route 10.0.0.2/32 table 82 proto 82",
            "delete-nft-table inet rustkube_proxy",
            "delete-link veth0000aaaa",
        ] {
            assert!(has_line(&r, want), "missing {want:?} in {r:#?}");
        }
        assert!(r.iter().any(|l| l.starts_with("cni-del ")), "{r:#?}");
        let device_deleted = r.iter().any(|l| l.starts_with("delete-vxlan rk.vxlan"));
        assert_eq!(device_deleted, !overlay_device, "{r:#?}");
        let kept: Vec<&str> = p.kept.iter().map(|k| k.what.as_str()).collect();
        assert!(kept.iter().any(|k| k.starts_with("pod routes")), "{kept:?}");
        // After the removal, the voter's route is no residue either.
        let mut after = Scan {
            owned_routes: vec![("10.42.2.0".parse().unwrap(), 24)],
            ..Scan::default()
        };
        if overlay_device {
            after.vxlan_links = overlay_host().vxlan_links;
        }
        assert!(plan(&layout, &after, Options::default()).steps.is_empty());
    }
}

/// A2-2: a role uninstall whose dirs overlap the staying role's state
/// refuses before anything happens (nested, equal and default-swapped).
#[test]
fn overlapping_state_roots_refuse_a_role_uninstall() {
    for (agent_data, voter_root) in [
        ("/srv/rk/worker", "/srv/rk"),
        ("/srv/rk", "/srv/rk/voter"),
        ("/srv/rk", "/srv/rk"),
        (service::AGENT_DATA_DIR, service::AGENT_DATA_DIR),
    ] {
        let mut layout = Layout::defaults();
        layout.add_agent(&worker_facts(agent_data));
        let mut st = voter_staying(StayingNetwork::None);
        st.state_roots = vec![pb(voter_root)];
        layout.scope(Role::Agent, Some(&st));
        let o = layout.overlapping_roots();
        assert!(!o.is_empty(), "{agent_data} vs {voter_root}: {layout:?}");
        // The agent's scope holds only its own data dir, never the default
        // next to a custom one.
        assert_eq!(layout.data_dirs, [pb(agent_data)]);
    }
    for (agent_data, voter_root) in [("/srv/rk/worker", "/srv/rk"), ("/srv/rk", "/srv/rk")] {
        let mut layout = Layout::defaults();
        layout.add_server(&rustkube_server_single::ServerConfig::for_tests(voter_root));
        layout.add_agent(&worker_facts(agent_data));
        layout.scope(Role::Server, Some(&agent_staying(agent_data)));
        assert!(
            !layout.overlapping_roots().is_empty(),
            "{agent_data} vs {voter_root}"
        );
    }
    // Disjoint roots plan normally.
    let mut layout = Layout::defaults();
    layout.add_agent(&worker_facts("/srv/worker"));
    layout.scope(Role::Agent, Some(&voter_staying(StayingNetwork::None)));
    assert!(layout.overlapping_roots().is_empty(), "{layout:?}");
}

/// A2-6: unit files live where systemd loaded them from, not only in
/// `/etc/systemd/system`.
#[test]
fn unit_files_come_from_systemd() {
    let mut layout = Layout::defaults();
    layout.unit_files.push((
        service::SERVER_UNIT.to_owned(),
        pb("/run/systemd/system/rustkube.service"),
    ));
    assert_eq!(
        layout.unit_file(service::SERVER_UNIT),
        pb("/run/systemd/system/rustkube.service")
    );
    assert_eq!(
        layout.unit_file(service::AGENT_UNIT),
        pb("/etc/systemd/system/rustkube-agent.service")
    );
    let scan = Scan {
        unit_files: vec![service::SERVER_UNIT.to_owned()],
        ..Scan::default()
    };
    let r = rendered(&plan(&layout, &scan, Options::default()));
    assert!(
        has_line(&r, "remove-file /run/systemd/system/rustkube.service"),
        "{r:#?}"
    );
}

/// Install, uninstall one role, reinstall it, in both orders: the other
/// role's unit files survive every step and the reinstall is allowed.
#[test]
fn install_uninstall_reinstall_in_both_orders() {
    let tmp = tempfile::tempdir().unwrap();
    let units = tmp.path();
    let bin = Path::new(service::DEFAULT_BIN);
    let join = service::AgentJoin {
        server: "https://10.0.0.5:6443".to_owned(),
        ca_cert: pb("/root/ca.crt"),
        token_file: None,
        node_name: "worker-1".to_owned(),
        data_dir: pb(service::AGENT_DATA_DIR),
    };
    let install = |mode: &service::Mode| {
        let other = match mode {
            service::Mode::Server => service::AGENT_UNIT,
            service::Mode::Agent(_) => service::SERVER_UNIT,
        };
        if units.join(other).exists() {
            // A host-gw voter (`disable-agent: true`) next to the worker.
            let voter = crate::hostroles::ServerFacts {
                data_dir: pb("/var/lib/rustkube"),
                state_roots: vec![pb("/var/lib/rustkube")],
                runs_node: false,
                route_only: true,
                backend: pod_overlay::PodNetworkBackend::HostGw,
            };
            let worker = crate::hostroles::AgentFacts {
                data_dir: pb(service::AGENT_DATA_DIR),
                env_files: vec![pb(service::AGENT_ENV_FILE)],
                args: Vec::new(),
                backend: None,
            };
            service::may_coexist(&voter, &worker).unwrap();
            let node = crate::hostroles::ServerFacts {
                runs_node: true,
                ..voter
            };
            assert!(service::may_coexist(&node, &worker).is_err());
        }
        for (name, text) in service::render(mode, bin, false).unwrap() {
            std::fs::write(units.join(name), text).unwrap();
        }
    };
    let uninstall = |role: Role| {
        let installed = installed_roles(units);
        assert_eq!(installed, (true, true));
        let mut layout = Layout::defaults();
        layout.unit_dir = units.to_path_buf();
        let staying = match role {
            Role::Agent => voter_staying(StayingNetwork::Routes {
                overlay_device: false,
            }),
            _ => agent_staying(service::AGENT_DATA_DIR),
        };
        layout.scope(role, Some(&staying));
        assert!(layout.overlapping_roots().is_empty(), "{layout:?}");
        let scan = Scan {
            unit_files: service::ALL_UNITS
                .iter()
                .filter(|u| units.join(u).exists())
                .map(|u| (*u).to_owned())
                .collect(),
            ..Scan::default()
        };
        for step in plan(&layout, &scan, Options::default()).steps {
            if let Step::RemoveFile(f) = step {
                assert!(f.starts_with(units), "{}", f.display());
                std::fs::remove_file(f).unwrap();
            }
        }
    };
    let agent = service::Mode::Agent(join);
    for (first, second, role) in [
        (&service::Mode::Server, &agent, Role::Agent),
        (&agent, &service::Mode::Server, Role::Server),
    ] {
        install(first);
        install(second);
        uninstall(role);
        let left = installed_roles(units);
        match role {
            Role::Agent => assert_eq!(left, (true, false)),
            _ => assert_eq!(left, (false, true)),
        }
        install(second);
        assert_eq!(installed_roles(units), (true, true));
        uninstall(if role == Role::Agent {
            Role::Server
        } else {
            Role::Agent
        });
        uninstall_all(units);
    }
}

/// `(server, agent)` installed in `units`, as uninstall discovers them
/// without systemd.
fn installed_roles(units: &Path) -> (bool, bool) {
    let roles = crate::hostroles::discover(
        crate::hostroles::file_units(units),
        &crate::hostroles::read_file,
    )
    .unwrap();
    (roles.server.is_some(), roles.has_agent())
}

/// Removes whatever is left (a plain `rustkube uninstall` on one role).
fn uninstall_all(units: &Path) {
    assert_eq!(choose_role(None), Role::All);
    for u in service::ALL_UNITS {
        drop(std::fs::remove_file(units.join(u)));
    }
    assert_eq!(installed_roles(units), (false, false));
}

/// A host with nothing on it beyond what a test names: no roots, no
/// mounts, no processes.
struct NoHost;

impl crate::colocation::Probe for NoHost {
    fn meta(&self, _: &Path) -> Option<crate::colocation::Meta> {
        None
    }
    fn list(&self, _: &Path) -> Vec<String> {
        Vec::new()
    }
    fn read(&self, _: &Path) -> std::io::Result<String> {
        Err(std::io::ErrorKind::NotFound.into())
    }
    fn cmdline(&self, _: u32) -> Option<Vec<String>> {
        None
    }
}

/// The default voter's unit words (no configuration file needed).
const VOTER_WORDS: &str = "--data-dir /var/lib/rustkube --disable-agent";

/// A dual-role host's roles: the server unit running `server <words>`,
/// the agent installed with data root `agent_data`.
fn dual_roles(words: &str, agent_data: &str) -> crate::hostroles::Roles {
    crate::hostroles::Roles {
        server: Some(crate::hostroles::unit_settings(&[format!(
            "[Service]\nExecStart={} server {words}\n",
            service::DEFAULT_BIN
        )])),
        agent: Some(crate::hostroles::unit_settings(&[agent_unit(agent_data)])),
        agent_rt: true,
        ..crate::hostroles::Roles::default()
    }
}

/// The rendered agent unit for data root `data`.
fn agent_unit(data: &str) -> String {
    let join = service::AgentJoin {
        server: "https://10.0.0.5:6443".to_owned(),
        ca_cert: pb("/root/ca.crt"),
        token_file: None,
        node_name: "worker-1".to_owned(),
        data_dir: pb(data),
    };
    let units = service::render(
        &service::Mode::Agent(join),
        Path::new(service::DEFAULT_BIN),
        true,
    )
    .unwrap();
    units[1].1.clone()
}

/// F-324 r4/r5 (S1, R3-1, R3-3, D1): uninstall on a host with both roles
/// reads each role from its unit and accepts only the fixed default
/// layout: a custom voter data root, runtime socket, pin root (the PKI or
/// the store), configuration file, or a custom worker data root is refused
/// before anything is planned. R3-11: the plan keeps what was resolved
/// about the agent.
#[test]
fn a_colocated_host_must_be_in_the_default_layout() {
    let read = crate::hostroles::read_file;
    let default = service::AGENT_DATA_DIR;
    colocated_layout(&dual_roles(VOTER_WORDS, default), &read, &NoHost).unwrap();
    for (words, agent_data, want) in [
        (
            "--data-dir /srv/voter --disable-agent",
            default,
            "/srv/voter",
        ),
        (
            "--data-dir /var/lib/rustkube --disable-agent --runtime-socket /srv/rk/rt.sock",
            default,
            "/srv/rk/rt.sock",
        ),
        (
            "--disable-agent --proxy-bpf-pin-root /var/lib/rustkube/pki",
            default,
            "--proxy-bpf-pin-root /var/lib/rustkube/pki",
        ),
        (
            "--disable-agent --proxy-bpf-pin-root /var/lib/rustkube/store",
            default,
            "/var/lib/rustkube/store",
        ),
        (VOTER_WORDS, "/srv/rk/worker", "/srv/rk/worker"),
    ] {
        let e = colocated_layout(&dual_roles(words, agent_data), &read, &NoHost).unwrap_err();
        assert!(e.contains(want), "{want}: {e}");
    }
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("voter.yaml");
    std::fs::write(&config, "disable-agent: true\n").unwrap();
    let words = format!("{VOTER_WORDS} --config {}", config.display());
    let e = colocated_layout(&dual_roles(&words, default), &read, &NoHost).unwrap_err();
    assert!(e.contains("voter.yaml"), "{e}");
    // One role alone keeps today's behaviour.
    let mut alone = dual_roles("--data-dir /srv/voter", default);
    alone.agent = None;
    colocated_layout(&alone, &read, &NoHost).unwrap();
    // R3-11: the agent's resolved facts stay in the layout.
    let facts = crate::hostroles::AgentFacts {
        data_dir: pb(service::AGENT_DATA_DIR),
        env_files: vec![pb(service::AGENT_ENV_FILE)],
        args: vec!["--pod-network-backend".to_owned(), "host-gw".to_owned()],
        backend: Some(pod_overlay::PodNetworkBackend::HostGw),
    };
    let mut layout = Layout::defaults();
    layout.add_agent(&facts);
    assert_eq!(layout.agent, Some(facts));
}

/// The unit files of a dual-role host (server `server <words>`, the
/// default agent and its runtime) in /etc/systemd/system, as systemd lists
/// them, with their texts.
type Units = (
    Vec<crate::hostroles::UnitState>,
    std::collections::BTreeMap<PathBuf, String>,
);

fn dual_units(words: &str) -> Units {
    let rt = format!(
        "[Service]\nExecStart={} __anchor --socket rustkube-agent-rt\n",
        service::DEFAULT_BIN
    );
    let server = format!(
        "[Service]\nExecStart={} server {words}\n",
        service::DEFAULT_BIN
    );
    let mut out = (Vec::new(), std::collections::BTreeMap::new());
    for (name, text) in [
        (service::SERVER_UNIT, server),
        (service::AGENT_UNIT, agent_unit(service::AGENT_DATA_DIR)),
        (service::AGENT_RT_UNIT, rt),
    ] {
        let f = Path::new(service::DEFAULT_UNIT_DIR).join(name);
        out.1.insert(f.clone(), text);
        out.0.push(crate::hostroles::UnitState {
            name: name.to_owned(),
            loaded: true,
            fragment: Some(f),
            ..crate::hostroles::UnitState::default()
        });
    }
    out
}

/// [`resolve_roles`] on `units` (`Err`: a failed discovery), unit files
/// read from `files` (anything else from disk), on an empty host: the
/// layout or the refusal, and the warnings.
fn resolved(
    role: Role,
    keep_data: bool,
    units: Result<Units, String>,
) -> (Result<Layout, String>, Vec<String>) {
    let files = units.as_ref().map(|u| u.1.clone()).unwrap_or_default();
    let read = move |p: &Path| match files.get(p) {
        Some(t) => Ok(t.clone()),
        None => crate::hostroles::read_file(p),
    };
    let mut layout = Layout::defaults();
    let mut warnings = Vec::new();
    let r = resolve_roles(
        &mut layout,
        role,
        keep_data,
        units.map(|u| u.0),
        &read,
        &NoHost,
        &mut warnings,
    );
    (r.map(|()| layout), warnings)
}

/// S1: on a host with both roles a role uninstall is refused before any
/// step, whichever role is named, with or without --keep-data, and
/// whatever order systemd lists the units in; the refusal names the
/// sequence that works. A single-role host keeps its role scope.
#[test]
fn a_role_scope_is_refused_on_a_dual_role_host() {
    let units = dual_units(&format!("{VOTER_WORDS} --pod-network-backend host-gw"));
    let mut reversed = units.clone();
    reversed.0.reverse();
    for u in [&units, &reversed] {
        for role in [Role::Agent, Role::Server] {
            for keep in [false, true] {
                let (r, _) = resolved(role, keep, Ok(u.clone()));
                let e = r.err().unwrap();
                assert_eq!(e, DUAL_ROLE_SCOPE, "{role:?} {keep}");
                assert!(e.contains(
                    "dual-role host: run `rustkube uninstall --role all --keep-data`, then \
                     reinstall the role you want to keep"
                ));
            }
        }
    }
    // A failed discovery with both roles' unit files on disk is a dual
    // host too.
    let both_on_disk = OnDisk(vec![
        Path::new(service::DEFAULT_UNIT_DIR).join(service::SERVER_UNIT),
        Path::new(service::DEFAULT_UNIT_DIR).join(service::AGENT_UNIT),
    ]);
    let mut layout = Layout::defaults();
    let r = resolve_roles(
        &mut layout,
        Role::Agent,
        false,
        Err("no systemd".to_owned()),
        &crate::hostroles::read_file,
        &both_on_disk,
        &mut Vec::new(),
    );
    assert_eq!(r, Err(DUAL_ROLE_SCOPE.to_owned()));
    // One role: its scope still works.
    let mut agent_only = units;
    agent_only.0.retain(|u| u.name != service::SERVER_UNIT);
    let (l, _) = resolved(Role::Agent, false, Ok(agent_only));
    assert!(!l.unwrap().fixed_layout);
}

/// F-324 R6-1: partial discovery is still a dual host ("when in doubt,
/// it's dual"): a voter inactive with LoadState=bad-setting and its
/// fragment on disk, a voter running with no fragment (discovery fails),
/// or a voter's data root beside the worker's units. Scoped removal is
/// refused, and plain `--role all` resolves to the fixed plan, nothing
/// read from configuration.
#[test]
fn partial_discovery_is_still_a_dual_host() {
    let units = dual_units(&format!("{VOTER_WORDS} --proxy-bpf-pin-root /srv/shared"));
    let server_ix = units
        .0
        .iter()
        .position(|u| u.name == service::SERVER_UNIT)
        .unwrap();
    let mut bad_setting = units.clone();
    let u = &mut bad_setting.0[server_ix];
    u.loaded = false;
    u.active = false;
    "bad-setting".clone_into(&mut u.load_state);
    let mut no_fragment = units.clone();
    let u = &mut no_fragment.0[server_ix];
    u.loaded = false;
    u.active = true;
    u.fragment = None;
    "not-found".clone_into(&mut u.load_state);
    for (name, case) in [("bad-setting", bad_setting), ("no fragment", no_fragment)] {
        for role in [Role::Agent, Role::Server] {
            let (r, _) = resolved(role, false, Ok(case.clone()));
            assert_eq!(r, Err(DUAL_ROLE_SCOPE.to_owned()), "{name} {role:?}");
        }
        let (l, _) = resolved(Role::All, false, Ok(case));
        let l = l.unwrap_or_else(|e| panic!("{name}: plain all: {e}"));
        assert!(l.fixed_layout, "{name}: plain all must use the fixed plan");
        let mut existing = l.recursive_roots();
        existing.push(pb("/srv/shared"));
        let sc = Scan {
            existing,
            ..Scan::default()
        };
        let pl = plan(&l, &sc, Options { keep_data: false });
        for st in &pl.steps {
            if let Step::RemoveTree(t) = st {
                assert!(
                    crate::colocation::REMOVED_ROOTS
                        .iter()
                        .any(|r| t == Path::new(r)),
                    "{name}: {}",
                    t.display()
                );
            }
        }
    }
    // A voter's data root beside the worker's units is evidence too.
    let mut worker = units;
    worker.0.retain(|u| u.name != service::SERVER_UNIT);
    let files = worker.1.clone();
    let read = move |p: &Path| match files.get(p) {
        Some(t) => Ok(t.clone()),
        None => crate::hostroles::read_file(p),
    };
    let voter_data = OnDisk(vec![pb(crate::colocation::VOTER_DATA_DIR)]);
    let r = resolve_roles(
        &mut Layout::defaults(),
        Role::Agent,
        false,
        Ok(worker.0),
        &read,
        &voter_data,
        &mut Vec::new(),
    );
    assert_eq!(r, Err(DUAL_ROLE_SCOPE.to_owned()));
    // An inactive, not-found unit with no file is no evidence.
    let gone = crate::hostroles::UnitState {
        name: service::SERVER_UNIT.to_owned(),
        load_state: "not-found".to_owned(),
        ..crate::hostroles::UnitState::default()
    };
    assert!(!gone.evidenced());
}

/// [`NoHost`] with these paths present (plain files).
struct OnDisk(Vec<PathBuf>);

impl crate::colocation::Probe for OnDisk {
    fn meta(&self, p: &Path) -> Option<crate::colocation::Meta> {
        self.0
            .iter()
            .any(|q| q == p)
            .then(crate::colocation::Meta::default)
    }
    fn list(&self, _: &Path) -> Vec<String> {
        Vec::new()
    }
    fn read(&self, _: &Path) -> std::io::Result<String> {
        Err(std::io::ErrorKind::NotFound.into())
    }
    fn cmdline(&self, pid: u32) -> Option<Vec<String>> {
        panic!("process {pid} read")
    }
}

/// S2 / R5-1: on a host with both roles the plan's trees are ALWAYS the
/// fixed defaults, never paths read from configuration: a voter whose
/// configuration names an unrelated, populated pin root or socket dir
/// warns, and the plan (omitted or explicit `--role all`, with or without
/// --keep-data) never removes that dir.
#[test]
fn a_dual_role_plan_uses_fixed_paths_only() {
    assert_eq!(choose_role(None), Role::All);
    let defaults = Layout::defaults();
    for words in [
        format!("{VOTER_WORDS} --proxy-bpf-pin-root /srv/shared"),
        format!("{VOTER_WORDS} --proxy-bpf-pin-root /var/lib/rustkube/pki"),
        format!("{VOTER_WORDS} --runtime-socket /srv/sock/rt.sock"),
        "--data-dir /srv/voter --disable-agent".to_owned(),
    ] {
        for keep in [false, true] {
            let (l, warnings) = resolved(choose_role(None), keep, Ok(dual_units(&words)));
            let l = l.unwrap();
            assert!(l.fixed_layout, "{words}");
            assert!(
                warnings
                    .iter()
                    .any(|w| w.contains("only the fixed default paths")),
                "{words}: {warnings:?}"
            );
            assert_eq!(l.data_dirs, defaults.data_dirs, "{words}");
            assert_eq!(l.run_dirs, defaults.run_dirs, "{words}");
            assert_eq!(l.bpf_pin_roots, defaults.bpf_pin_roots, "{words}");
            assert_eq!(l.cgroup_parents, defaults.cgroup_parents, "{words}");
            assert!(l.protect_roots.is_empty() && l.agent.is_some());
            let mut existing = l.recursive_roots();
            existing.extend(["/srv/shared", "/srv/sock", "/srv/voter"].map(pb));
            let sc = Scan {
                existing,
                ..Scan::default()
            };
            let pl = plan(&l, &sc, Options { keep_data: keep });
            for st in &pl.steps {
                if let Step::RemoveTree(t) = st {
                    assert!(
                        crate::colocation::REMOVED_ROOTS
                            .iter()
                            .any(|r| t == Path::new(r)),
                        "{words}: {}",
                        t.display()
                    );
                }
            }
        }
    }
}

/// S2 / R5-4: a fixed tree that fails the rendered-path checks on a dual
/// host is skipped and reported, never removed: the worker's log root
/// symlinked (into the voter's tree), a file where a directory belongs, a
/// bind-mounted run dir, or the tree an outside path aliases.
#[test]
fn unsafe_fixed_trees_are_skipped_and_reported() {
    let units = dual_units(&format!("{VOTER_WORDS} --pod-network-backend host-gw"));
    let (l, _) = resolved(Role::All, false, Ok(units));
    let l = l.unwrap();
    let sc = Scan {
        existing: l.recursive_roots(),
        ..Scan::default()
    };
    let agent = pb(service::AGENT_DATA_DIR);
    let voter = pb(crate::colocation::VOTER_DATA_DIR);
    let logs = crate::colocation::AGENT_LOGS_DIR;
    let pods = crate::colocation::AGENT_PODS_DIR;
    let run = service::AGENT_RUN_DIR;
    for (problem, skipped, removed) in [
        (logs, vec![agent.clone()], vec![voter.clone(), pb(run)]),
        (pods, vec![agent.clone()], vec![voter.clone()]),
        (run, vec![pb(run)], vec![agent.clone(), voter.clone()]),
        (
            crate::colocation::VOTER_DATA_DIR,
            vec![voter.clone()],
            vec![agent.clone()],
        ),
        (
            "/var/lib",
            vec![voter.clone(), agent.clone()],
            vec![pb(run)],
        ),
    ] {
        let mut pl = plan(&l, &sc, Options { keep_data: false });
        for t in skipped.iter().chain(&removed) {
            assert!(
                pl.steps.contains(&Step::RemoveTree(t.clone())),
                "{}",
                t.display()
            );
        }
        skip_unsafe_targets(&mut pl, &[(pb(problem), "it is a symlink".to_owned())]);
        for t in &skipped {
            assert!(
                !pl.steps.contains(&Step::RemoveTree(t.clone())),
                "{problem}"
            );
            assert!(
                pl.kept.iter().any(|k| Path::new(&k.what) == t
                    && k.why.contains("not removed, unsafe: it is a symlink")),
                "{problem}: {:?}",
                pl.kept
            );
        }
        for t in &removed {
            assert!(pl.steps.contains(&Step::RemoveTree(t.clone())), "{problem}");
        }
    }
    // From the real checks: the log root a symlink.
    let logs_link = LogsLink;
    let problems = crate::colocation::rendered_path_problems(&logs_link, None).unwrap();
    let mut pl = plan(&l, &sc, Options { keep_data: false });
    skip_unsafe_targets(&mut pl, &problems);
    assert!(!pl.steps.contains(&Step::RemoveTree(agent)));
    assert!(
        pl.steps
            .contains(&Step::RemoveTree(pb(service::AGENT_RUN_DIR)))
    );
}

/// A dual host whose worker cgroup parent is a same-device bind mount
/// and whose worker CNI journal dir is a symlink (R6-3 / R6-4).
struct AliasedSources;

impl crate::colocation::Probe for AliasedSources {
    fn meta(&self, p: &Path) -> Option<crate::colocation::Meta> {
        let dir = crate::colocation::Meta {
            symlink: false,
            dir: true,
            dev: 1,
        };
        if p == Path::new(crate::colocation::AGENT_CNI_DIRS[0]) {
            return Some(crate::colocation::Meta {
                symlink: true,
                ..dir
            });
        }
        [
            "/sys/fs/cgroup",
            service::AGENT_CGROUP_PARENT,
            service::AGENT_DATA_DIR,
        ]
        .iter()
        .any(|d| p == Path::new(d))
        .then_some(dir)
    }
    fn list(&self, _: &Path) -> Vec<String> {
        Vec::new()
    }
    fn read(&self, p: &Path) -> std::io::Result<String> {
        if p == Path::new(crate::colocation::MOUNTINFO) {
            return Ok(format!(
                "30 1 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n\
                 31 30 0:26 /system.slice/other {} rw - cgroup2 cgroup2 rw\n",
                service::AGENT_CGROUP_PARENT
            ));
        }
        Err(std::io::ErrorKind::NotFound.into())
    }
    fn cmdline(&self, pid: u32) -> Option<Vec<String>> {
        panic!("process {pid} read")
    }
}

/// F-324 R6-3 / R6-4: on a dual host a bind-mounted worker cgroup parent
/// and a symlinked worker CNI journal dir are found by the real checks;
/// the production filter then drops the cgroup kill and removals and the
/// journal's CNI DEL with the link only it names, with and without
/// --keep-data, and reports them. Nothing is executed.
#[test]
fn unsafe_cgroup_and_journal_sources_drive_no_step() {
    let units = dual_units(&format!("{VOTER_WORDS} --pod-network-backend host-gw"));
    let (l, _) = resolved(Role::All, false, Ok(units));
    let l = l.unwrap();
    let problems = crate::colocation::rendered_path_problems(&AliasedSources, None).unwrap();
    let cg = pb(service::AGENT_CGROUP_PARENT);
    let cni = pb(crate::colocation::AGENT_CNI_DIRS[0]);
    for p in [&cg, &cni] {
        assert!(
            problems.iter().any(|(q, _)| q == p),
            "{}: {problems:?}",
            p.display()
        );
    }
    let e = crate::colocation::check_rendered_paths(&AliasedSources, None).unwrap_err();
    assert!(e.contains("mount point") || e.contains("symlink"), "{e}");
    let attachment = |dir: &Path, iface: &str| CniAttachment {
        state_dir: dir.to_path_buf(),
        network: CNI_NETWORK.to_owned(),
        container_id: "0123456789abcdef".to_owned(),
        ifname: "eth0".to_owned(),
        host_ifaces: vec![iface.to_owned()],
    };
    let voter_cni = pb(crate::colocation::VOTER_CNI_DIRS[0]);
    let sc = Scan {
        existing: l.recursive_roots(),
        cgroups: vec![cg.clone(), cg.join("pod-a")],
        cni: vec![
            attachment(&cni, "vethext"),
            attachment(&voter_cni, "vethok"),
        ],
        links: vec!["vethext".to_owned(), "vethok".to_owned()],
        ..Scan::default()
    };
    for keep_data in [false, true] {
        let mut pl = plan(&l, &sc, Options { keep_data });
        assert!(
            pl.steps.contains(&Step::KillCgroup(cg.clone())),
            "{keep_data}"
        );
        assert!(
            pl.steps
                .iter()
                .any(|s| matches!(s, Step::CniDel(a) if a.state_dir == cni))
        );
        skip_unsafe_targets(&mut pl, &problems);
        for st in &pl.steps {
            match st {
                Step::KillCgroup(t) | Step::RemoveCgroup(t) => {
                    assert!(!t.starts_with(&cg), "{keep_data}: {st:?}");
                }
                Step::CniDel(a) => assert_ne!(a.state_dir, cni, "{keep_data}"),
                Step::DeleteLink(n) => assert_ne!(n, "vethext", "{keep_data}"),
                _ => {}
            }
        }
        assert!(
            pl.steps
                .iter()
                .any(|s| matches!(s, Step::CniDel(a) if a.state_dir == voter_cni))
        );
        assert!(pl.steps.contains(&Step::DeleteLink("vethok".to_owned())));
        for want in [
            "not killed, unsafe",
            "no CNI DEL, unsafe",
            "not deleted, unsafe",
        ] {
            assert!(
                pl.kept.iter().any(|k| k.why.starts_with(want)),
                "{want}: {:?}",
                pl.kept
            );
        }
    }
}

/// F-324 R6-3: the scan reads no CNI journal through a symlinked journal
/// dir (`<data>/cni` or `<data>/cni/results`) or a path found unsafe
/// before the scan: an external committed record yields no attachment
/// (so no CNI DEL, no link deletion); the same record in a real dir does.
#[test]
fn journals_behind_an_alias_are_not_read() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let commit = |dir: &Path| {
        let journal = rk_cni::ResultJournal::new(dir);
        let cfg = rk_cni::NetworkConfigList::from_json_str(
            r#"{"cniVersion":"1.1.0","name":"podnet","plugins":[{"type":"loopback"}]}"#,
            true,
        )
        .unwrap();
        let att = rk_cni::Attachment::new("0123456789abcdef", "/run/netns/sb1");
        let pending = rk_cni::JournalEntry::new_pending(&cfg, &att);
        journal.write_pending(&pending).unwrap();
        let result = rk_cni::CniResult {
            cni_version: "1.1.0".to_owned(),
            ..Default::default()
        };
        journal.commit(&pending, result).unwrap();
    };
    let external = root.join("external");
    commit(&external.join("cni"));
    commit(&external.join("results"));
    let real = root.join("real");
    commit(&real.join("cni"));
    let cni_link = root.join("cni-link");
    std::fs::create_dir_all(&cni_link).unwrap();
    std::os::unix::fs::symlink(external.join("cni"), cni_link.join("cni")).unwrap();
    let results_link = root.join("results-link");
    std::fs::create_dir_all(results_link.join("cni")).unwrap();
    std::os::unix::fs::symlink(external.join("results"), results_link.join("cni/results")).unwrap();
    let read = |dirs: &[PathBuf], unsafe_paths: &[(PathBuf, String)]| {
        let (mut out, mut warnings) = (Vec::new(), Vec::new());
        let probe = crate::colocation::Host;
        let h = handles::Handles::open(dirs, &mountinfo()).unwrap();
        scan::cni_sources(
            dirs,
            unsafe_paths,
            &probe,
            Some(&[][..]),
            &h,
            &mut out,
            &mut Vec::new(),
            &mut warnings,
        );
        (out, warnings)
    };
    let (out, _) = read(core::slice::from_ref(&real), &[]);
    assert_eq!(out.len(), 1, "the fixture record is valid");
    for dir in [&cni_link, &results_link] {
        let (out, warnings) = read(core::slice::from_ref(dir), &[]);
        assert!(out.is_empty(), "{}: {out:?}", dir.display());
        assert!(
            warnings.iter().any(|w| w.contains("not read, unsafe")),
            "{warnings:?}"
        );
    }
    let flagged = [(real.clone(), "it is a symlink".to_owned())];
    let (out, warnings) = read(core::slice::from_ref(&real), &flagged);
    assert!(out.is_empty() && warnings.iter().any(|w| w.contains("it is a symlink")));
    // Without a mount table nothing is read.
    let (mut out, mut warnings) = (Vec::new(), Vec::new());
    scan::cni_sources(
        core::slice::from_ref(&real),
        &[],
        &crate::colocation::Host,
        None,
        &handles::Handles::open(core::slice::from_ref(&real), &mountinfo()).unwrap(),
        &mut out,
        &mut Vec::new(),
        &mut warnings,
    );
    assert!(out.is_empty());
}

fn mountinfo() -> String {
    std::fs::read_to_string("/proc/self/mountinfo").unwrap()
}

/// A committed CNI record for `id` naming host interface `iface`, in
/// journal dir `dir`.
fn commit_record(dir: &Path, id: &str, iface: &str) {
    let journal = rk_cni::ResultJournal::new(dir);
    let cfg = rk_cni::NetworkConfigList::from_json_str(
        r#"{"cniVersion":"1.1.0","name":"rustkube","plugins":[{"type":"loopback"}]}"#,
        true,
    )
    .unwrap();
    let att = rk_cni::Attachment::new(id, "/run/netns/sb1");
    let pending = rk_cni::JournalEntry::new_pending(&cfg, &att);
    journal.write_pending(&pending).unwrap();
    let result = rk_cni::CniResult {
        cni_version: "1.1.0".to_owned(),
        interfaces: vec![rk_cni::Interface {
            name: iface.to_owned(),
            ..Default::default()
        }],
        ..Default::default()
    };
    journal.commit(&pending, result).unwrap();
}

/// F-324 R7-5 (U5), deterministic: the CNI journal dir is swapped for
/// another between the plan and the act ([`crate::testhook`]
/// `u5-plan-act`): its `DEL` is dropped as a provenance change, and so is
/// the deletion of the link only it names; the swapped-in records are not
/// read. Unswapped, the `DEL` runs (and fails here: no plugins), so R8-4
/// drops the link deletion it alone justified.
#[test]
fn a_journal_swapped_between_plan_and_act_drops_its_del_and_links() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().canonicalize().unwrap().join("data");
    let cni = data.join("cni");
    commit_record(&cni, "0123456789abcdef", "rk-nc-veth0");
    let run = |swap: bool| {
        let h = handles::Handles::open(core::slice::from_ref(&data), &mountinfo()).unwrap();
        let (mut found, mut warnings) = (Vec::new(), Vec::new());
        scan::cni_sources(
            core::slice::from_ref(&data),
            &[],
            &crate::colocation::Host,
            Some(&[][..]),
            &h,
            &mut found,
            &mut Vec::new(),
            &mut warnings,
        );
        assert_eq!(found.len(), 1, "{warnings:?}");
        let steps: Vec<Step> = found
            .iter()
            .cloned()
            .map(Step::CniDel)
            .chain([Step::DeleteLink("rk-nc-veth0".to_owned())])
            .collect();
        let c = cni.clone();
        let _hook = crate::testhook::set(move |p| {
            if p == "u5-plan-act" && swap {
                std::fs::rename(&c, c.with_extension("old")).unwrap();
                commit_record(&c, "fedcba9876543210", "rk-nc-veth0");
            }
        });
        let pins = h.pin_plan(&Layout::default(), &steps, &mountinfo());
        exec::execute(
            &h,
            &pins,
            &Layout::default(),
            &steps,
            &mut Vec::<u8>::new(),
            true,
        )
    };
    let r = run(true);
    let e = r.first().cloned().unwrap().unwrap_err();
    assert!(
        e.starts_with(handles::PROVENANCE) && e.contains("another directory"),
        "{e}"
    );
    let e = r.get(1).cloned().unwrap().unwrap_err();
    assert!(e.contains("whose DEL did not succeed"), "{e}");
    assert!(cni.with_extension("old").is_dir() && cni.is_dir());
    let r = run(false);
    let e = r.first().cloned().unwrap().unwrap_err();
    assert!(
        !e.starts_with(handles::PROVENANCE) && e.contains("CNI DEL"),
        "{e}"
    );
    let e = r.get(1).cloned().unwrap().unwrap_err();
    assert!(e.contains("whose DEL did not succeed"), "{e}");
}

/// A host whose worker log root is a symlink (and nothing else exists).
struct LogsLink;

impl crate::colocation::Probe for LogsLink {
    fn meta(&self, p: &Path) -> Option<crate::colocation::Meta> {
        (p == Path::new(crate::colocation::AGENT_LOGS_DIR)).then_some(crate::colocation::Meta {
            symlink: true,
            dir: false,
            dev: 1,
        })
    }
    fn list(&self, _: &Path) -> Vec<String> {
        Vec::new()
    }
    fn read(&self, _: &Path) -> std::io::Result<String> {
        Err(std::io::ErrorKind::NotFound.into())
    }
    fn cmdline(&self, pid: u32) -> Option<Vec<String>> {
        panic!("process {pid} read")
    }
}

/// D4 / R4-3: with --keep-data or a role uninstall, a failed discovery,
/// an unreadable unit file or a runtime unit without its agent unit is a
/// refusal; only plain `--role all` warns and goes on.
#[test]
fn unresolved_roles_refuse_when_anything_is_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let unreadable: Units = (
        vec![crate::hostroles::UnitState {
            name: service::SERVER_UNIT.to_owned(),
            loaded: true,
            fragment: Some(tmp.path().join("missing.service")),
            ..crate::hostroles::UnitState::default()
        }],
        std::collections::BTreeMap::new(),
    );
    let mut rt_only = dual_units(VOTER_WORDS);
    rt_only.0.retain(|u| u.name == service::AGENT_RT_UNIT);
    for (name, units) in [
        ("failed", Err("no systemd".to_owned())),
        ("unreadable", Ok(unreadable)),
        ("runtime only", Ok(rt_only)),
    ] {
        for (role, keep) in [
            (Role::All, true),
            (Role::Agent, false),
            (Role::Server, true),
        ] {
            let (r, _) = resolved(role, keep, units.clone());
            let e = r
                .err()
                .unwrap_or_else(|| panic!("{name} {role:?} keep={keep}"));
            // S6: never a command the strict rules refuse.
            assert!(!e.contains("--role agent`"), "{name}: {e}");
        }
        let (r, _) = resolved(Role::All, false, units);
        assert!(r.is_ok(), "{name}: plain --role all goes on: {:?}", r.err());
    }
}

/// D3 / R4-1 / R4-3: no removal may equal, hold or lie in a kept path,
/// also through a bind mount of a subdirectory.
#[test]
fn removals_never_reach_what_stays() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    for d in ["var/lib/rustkube/store", "run/rustkube-agent", "other"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    let voter = root.join("var/lib/rustkube");
    let kept = [&voter];
    let rm = |p: PathBuf| vec![Step::RemoveTree(p)];
    guard_with(&kept, &rm(root.join("other")), &[]).unwrap();
    for t in [voter.join("pki"), voter.clone(), root.join("var/lib")] {
        let e = guard_with(&kept, &rm(t.clone()), &[]).unwrap_err();
        assert!(e.contains("is, holds or lies in"), "{}: {e}", t.display());
    }
    let alias = root.join("run/rustkube-agent");
    guard_with(&kept, &rm(alias.clone()), &[]).unwrap();
    let mounts = crate::colocation::mount_table(&format!(
        "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n\
         2 1 8:1 {}/store {} rw - ext4 /dev/sda1 rw\n",
        voter.display(),
        alias.display()
    ));
    assert!(guard_with(&kept, &rm(alias), &mounts).is_err());
    let file = vec![Step::RemoveFile(voter.join("store/wal"))];
    assert!(guard_with(&kept, &file, &[]).is_err());
}

/// The documented rollback, `rustkube uninstall --role all --keep-data`
/// then a reboot, runs unattended on the default dual-role layout: it
/// resolves strictly without a refusal or warning, keeps both data roots
/// and /etc/rustkube, removes the run dirs, and passes the guard.
#[test]
fn the_rollback_runs_unattended_on_the_default_dual_role_layout() {
    let units = dual_units(&format!("{VOTER_WORDS} --pod-network-backend host-gw"));
    let (l, warnings) = resolved(Role::All, true, Ok(units));
    let l = l.unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert!(l.protect_roots.is_empty() && l.fixed_layout);
    let sc = Scan {
        existing: l.recursive_roots(),
        ..Scan::default()
    };
    let mut pl = plan(&l, &sc, Options { keep_data: true });
    let before = pl.clone();
    skip_unsafe_targets(&mut pl, &[]);
    assert_eq!(pl, before);
    let kept: Vec<&str> = pl.kept.iter().map(|k| k.what.as_str()).collect();
    for d in [
        crate::colocation::VOTER_DATA_DIR,
        service::AGENT_DATA_DIR,
        service::ETC_DIR,
    ] {
        assert!(kept.contains(&d), "{d}: {kept:?}");
        assert!(!pl.steps.contains(&Step::RemoveTree(pb(d))), "{d}");
    }
    for d in [service::RUN_DIR, service::AGENT_RUN_DIR] {
        assert!(pl.steps.contains(&Step::RemoveTree(pb(d))), "{d}");
    }
    let keep: Vec<&PathBuf> = l.data_dirs.iter().chain([&l.etc_dir]).collect();
    guard_with(&keep, &pl.steps, &[]).unwrap();
}

/// The rc16 worker's unit files (f46f3178c): `agent --join … --token-file
/// …` (this binary's agent parser cannot read it) and its runtime on
/// /run/rustkube.
fn rc16_worker_units() -> Units {
    let b = service::DEFAULT_BIN;
    let agent = format!(
        "[Service]\nEnvironmentFile=-/etc/rustkube/rustkube.env\nExecStart={b} agent --join \
         https://10.0.0.5:6443 --token-file /etc/rustkube/join-token --data-dir \
         /var/lib/rustkube-agent $RUSTKUBE_AGENT_ARGS\n"
    );
    let rt = format!(
        "[Service]\nEnvironmentFile=-/etc/rustkube/rustkube.env\nExecStart={b} __anchor \
         --socket rustkube-agent-rt -- {b} __rt --anchor rustkube-agent-rt --run-dir \
         /run/rustkube --launch {b} --log-root /var/lib/rustkube-agent/logs --volume-root \
         /var/lib/rustkube-agent/kubelet/pods --cgroup-parent /sys/fs/cgroup/rustkube-agent\n"
    );
    let mut out = (Vec::new(), std::collections::BTreeMap::new());
    for (name, text) in [(service::AGENT_UNIT, agent), (service::AGENT_RT_UNIT, rt)] {
        let f = Path::new(service::DEFAULT_UNIT_DIR).join(name);
        out.1.insert(f.clone(), text);
        out.0.push(crate::hostroles::UnitState {
            name: name.to_owned(),
            loaded: true,
            fragment: Some(f),
            ..crate::hostroles::UnitState::default()
        });
    }
    out
}

/// Applies the S6 sequence a refusal names (`systemctl disable --now
/// UNITS`, `rm -f FILES`, `systemctl daemon-reload`) to `units`: the named
/// units and files are gone afterwards.
fn apply_sequence(refusal: &str, units: &Units) -> Units {
    let between = |a: &str, b: &str| {
        let rest = refusal.split_once(a).map(|x| x.1).unwrap_or_default();
        rest.split_once(b)
            .map(|x| x.0.to_owned())
            .unwrap_or_default()
    };
    let disabled = between("`systemctl disable --now ", "`");
    let removed = between("`rm -f ", "`");
    assert!(refusal.contains("`systemctl daemon-reload`"), "{refusal}");
    let mut out = units.clone();
    out.0.retain(|u| !disabled.split(' ').any(|n| n == u.name));
    out.1
        .retain(|f, _| !removed.split(' ').any(|r| Path::new(r) == f.as_path()));
    for u in &out.0 {
        let f = u.fragment.as_ref().unwrap();
        assert!(
            out.1.contains_key(f),
            "{} still named but its file is gone",
            u.name
        );
    }
    out
}

/// S6 / R5-9: a single-role `--keep-data` uninstall of the rc16 worker and
/// of a runtime-only host refuses with a sequence that works: applied to
/// the same fragments, the next `uninstall --keep-data` resolves strictly
/// and keeps the worker's data. On a dual host the rc16 worker only warns
/// (fixed trees).
#[test]
fn refusals_name_a_sequence_that_works() {
    let rc16 = rc16_worker_units();
    let mut rt_only = rc16.clone();
    rt_only.0.retain(|u| u.name == service::AGENT_RT_UNIT);
    for (name, units, want) in [
        ("rc16 worker", rc16.clone(), 2),
        ("runtime only", rt_only, 1),
    ] {
        let (r, _) = resolved(Role::All, true, Ok(units.clone()));
        let e = r.err().unwrap_or_else(|| panic!("{name}: not refused"));
        assert!(
            e.contains("keep its data") && e.contains("then re-run"),
            "{name}: {e}"
        );
        let after = apply_sequence(&e, &units);
        assert_eq!(units.0.len() - after.0.len(), want, "{name}: {e}");
        let (l, warnings) = resolved(Role::All, true, Ok(after));
        let l = l.unwrap_or_else(|e| panic!("{name}: the sequence did not work: {e}"));
        assert!(warnings.is_empty(), "{name}: {warnings:?}");
        let sc = Scan {
            existing: l.recursive_roots(),
            ..Scan::default()
        };
        let pl = plan(&l, &sc, Options { keep_data: true });
        assert!(
            pl.kept.iter().any(|k| k.what == service::AGENT_DATA_DIR),
            "{name}: {:?}",
            pl.kept
        );
    }
    // The rc16 worker beside a voter: plain and --keep-data go on with a
    // warning, on the fixed trees.
    let mut dual = dual_units(&format!("{VOTER_WORDS} --pod-network-backend host-gw"));
    dual.0.retain(|u| u.name == service::SERVER_UNIT);
    dual.0.extend(rc16.0);
    dual.1.extend(rc16.1);
    for keep in [false, true] {
        let (l, warnings) = resolved(Role::All, keep, Ok(dual.clone()));
        let l = l.unwrap();
        assert!(l.fixed_layout && l.agent.is_none());
        assert!(
            warnings.iter().any(|w| w.contains("--join")),
            "{warnings:?}"
        );
    }
}

/// A dual host whose agent environment file is a symlink.
struct EnvLink;

impl crate::colocation::Probe for EnvLink {
    fn meta(&self, p: &Path) -> Option<crate::colocation::Meta> {
        (p == Path::new(service::AGENT_ENV_FILE)).then_some(crate::colocation::Meta {
            symlink: true,
            dir: false,
            dev: 1,
        })
    }
    fn list(&self, _: &Path) -> Vec<String> {
        Vec::new()
    }
    fn read(&self, _: &Path) -> std::io::Result<String> {
        Err(std::io::ErrorKind::NotFound.into())
    }
}

/// F-324 R7-7 proof hint: plain `--role all` on the dual fixture, the
/// agent environment file a symlink: it is never read (a reader records
/// every access). F-322 R3-3: the agent's settings then do not resolve (its
/// data root and plugin dirs are unknown), so the uninstall refuses before
/// any plan, naming the unsafe file.
#[test]
fn an_unsafe_agent_env_is_never_read_in_a_fixed_uninstall() {
    let units = dual_units(&format!("{VOTER_WORDS} --pod-network-backend host-gw"));
    let files = units.1.clone();
    let reads = std::cell::RefCell::new(Vec::new());
    let read = |p: &Path| {
        reads.borrow_mut().push(p.to_path_buf());
        files
            .get(p)
            .cloned()
            .ok_or_else(|| std::io::ErrorKind::NotFound.into())
    };
    let mut layout = Layout::defaults();
    let mut warnings = Vec::new();
    let e = resolve_roles(
        &mut layout,
        Role::All,
        false,
        Ok(units.0),
        &read,
        &EnvLink,
        &mut warnings,
    )
    .unwrap_err();
    assert!(layout.fixed_layout);
    let env = pb(service::AGENT_ENV_FILE);
    assert!(!reads.borrow().contains(&env), "read: {:?}", reads.borrow());
    assert!(
        e.contains("not read, unsafe")
            && e.contains(&format!("{} is a symlink", service::AGENT_ENV_FILE))
            && e.contains("replace it with the real file")
            && e.contains("nothing was changed")
            && e.contains("systemctl disable --now"),
        "{e}"
    );
}

/// F-324 R8-3: without a server unit the default configuration goes
/// through the one checked reader: a symlink there (naming a separate
/// `proxy-bpf-pin-root`) is refused with a warning, never parsed, so its
/// pin root never enters the plan.
#[test]
fn a_symlinked_default_config_without_a_unit_never_enters_the_plan() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path().canonicalize().unwrap();
    std::fs::write(
        d.join("real.yaml"),
        "proxy-bpf-pin-root: /srv/rk-r83-pins\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(d.join("real.yaml"), d.join("config.yaml")).unwrap();
    let link = d.join("config.yaml");
    let read = |p: &Path| {
        if p == Path::new(rustkube_server_single::config_file::DEFAULT_CONFIG_PATH) {
            crate::hostroles::read_file(&link)
        } else {
            Err(std::io::ErrorKind::NotFound.into())
        }
    };
    let mut layout = Layout::defaults();
    let mut warnings = Vec::new();
    resolve_roles(
        &mut layout,
        Role::All,
        false,
        Ok(Vec::new()),
        &read,
        &NoHost,
        &mut warnings,
    )
    .unwrap();
    let pins = pb("/srv/rk-r83-pins");
    assert!(
        !layout.bpf_pin_roots.contains(&pins) && !handles::roots(&layout).contains(&pins),
        "R8-3 DEFECT: a symlinked default config (no server unit) put {} in the plan: {:?}",
        pins.display(),
        layout.bpf_pin_roots
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("a symlink") && w.contains("(not read)")),
        "{warnings:?}"
    );
}

/// Root-gated: `true` as root; otherwise skipped, or a failure under
/// `RK_REQUIRE_PRIVILEGED` (the root CI job). `#[cfg(test)]` marks it a
/// gate helper for `scripts/root-gated-tests.py`.
#[cfg(test)]
fn as_root(test: &str) -> bool {
    if rustix::process::geteuid().is_root() {
        return true;
    }
    assert!(
        std::env::var_os("RK_REQUIRE_PRIVILEGED").is_none(),
        "{test}: RK_REQUIRE_PRIVILEGED is set but this is not root"
    );
    eprintln!("{test}: skipped (set RK_REQUIRE_PRIVILEGED=1 and run as root)");
    false
}

/// F-324 R8-3, root-gated (private mount namespace): the REAL default
/// configuration path, a symlink (`/etc/rustkube/config.yaml` ->
/// `real.yaml`, bound over `/etc/rustkube`) naming a separate
/// `proxy-bpf-pin-root`, with no server unit and the production reader:
/// refused with a warning, never parsed, so the pin root never enters the
/// plan.
#[test]
fn r8_3_a_symlinked_default_config_without_a_unit_never_enters_the_plan() {
    if !as_root("r8_3_a_symlinked_default_config_without_a_unit_never_enters_the_plan") {
        return;
    }
    let etc = Path::new(service::ETC_DIR);
    let made = !etc.exists();
    if made {
        std::fs::create_dir(etc).unwrap();
    }
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("real.yaml"),
        "proxy-bpf-pin-root: /srv/rk-r83-pins\n",
    )
    .unwrap();
    std::os::unix::fs::symlink("real.yaml", tmp.path().join("config.yaml")).unwrap();
    rustix::mount::mount_bind(tmp.path(), etc).unwrap();
    let mut layout = Layout::defaults();
    let mut warnings = Vec::new();
    let r = resolve_roles(
        &mut layout,
        Role::All,
        false,
        Ok(Vec::new()),
        &crate::hostroles::read_file,
        &NoHost,
        &mut warnings,
    );
    let unmounted = rustix::mount::unmount(etc, rustix::mount::UnmountFlags::DETACH);
    if made {
        drop(std::fs::remove_dir(etc));
    }
    unmounted.unwrap();
    let pins = pb("/srv/rk-r83-pins");
    assert!(
        r.is_ok() && !layout.bpf_pin_roots.contains(&pins),
        "R8-3 DEFECT: a symlinked default config (no server unit) put {} in the plan: {:?} \
         ({r:?})",
        pins.display(),
        layout.bpf_pin_roots
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("a symlink") && w.contains("(not read)")),
        "{warnings:?}"
    );
}

/// The default CNI search path: `/opt/cni/bin`, then the distro dirs.
fn default_cni_search_path() -> Vec<PathBuf> {
    vec![
        pb("/opt/cni/bin"),
        pb("/usr/libexec/cni"),
        pb("/usr/lib/cni"),
    ]
}

#[test]
fn f322_cni_del_searches_the_journals_nodes_persisted_then_configured_path() {
    let mut layout = Layout::default();
    layout.data_dirs.push(pb("/srv/rk"));
    let conf = |l: &mut Layout, dirs: &[&str]| {
        l.set_cni_path(
            Path::new("/srv/rk"),
            dirs.iter().map(|d| pb(d)).collect(),
            CniPathSource::Configured,
        );
    };
    conf(&mut layout, &["/opt/rk-rehearsal-cni", "/opt/other"]);
    // Both journal layouts of that data dir, in the configured order.
    for state_dir in ["/srv/rk/cni", "/srv/rk/cni/results"] {
        assert_eq!(
            layout.cni_search_path(Path::new(state_dir)),
            [pb("/opt/rk-rehearsal-cni"), pb("/opt/other")],
            "{state_dir}"
        );
    }
    // Another node's journals keep their own (here: unknown) path.
    assert_eq!(
        layout.cni_search_path(Path::new("/var/lib/rustkube-agent/cni")),
        default_cni_search_path()
    );
    // The configured default dir alone searches the distro dirs too, as
    // the default pod network's ADD did.
    conf(&mut layout, &["/opt/cni/bin"]);
    assert_eq!(
        layout.cni_search_path(Path::new("/srv/rk/cni")),
        default_cni_search_path()
    );
    // A persisted path comes first, the configured one after it (what a
    // rollback to a binary that persists nothing ADDs with).
    layout.set_cni_path(
        Path::new("/srv/rk"),
        vec![pb("/opt/cni/bin")],
        CniPathSource::Persisted,
    );
    conf(&mut layout, &["/opt/elsewhere"]);
    assert_eq!(
        layout.cni_search_path(Path::new("/srv/rk/cni")),
        [pb("/opt/cni/bin"), pb("/opt/elsewhere")]
    );
    // Persisted with nothing configured: the record alone.
    let mut alone = Layout::default();
    alone.set_cni_path(
        Path::new("/srv/rk"),
        vec![pb("/opt/rk")],
        CniPathSource::Persisted,
    );
    assert_eq!(
        alone.cni_search_path(Path::new("/srv/rk/cni")),
        [pb("/opt/rk")]
    );
    assert_eq!(
        cni_data_dir(Path::new("/srv/rk/cni/results")),
        Path::new("/srv/rk")
    );
    assert_eq!(cni_data_dir(Path::new("/srv/rk/cni")), Path::new("/srv/rk"));
}

#[test]
fn f322_each_role_carries_the_cni_bin_dir_of_its_own_unit() {
    use crate::hostroles::{agent_facts, unit_env, unit_settings};
    let tmp = tempfile::TempDir::new().unwrap();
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
    let agent_env = |text: &'static str| {
        move |p: &Path| {
            if p == Path::new(service::AGENT_ENV_FILE) {
                Ok(text.to_owned())
            } else {
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            }
        }
    };
    // Its agent.env names a plugin dir: the agent's journals use it.
    let read = agent_env("RUSTKUBE_AGENT_ARGS=--cni-bin-dir /opt/k3s-cni\n");
    let a = agent_facts(&s, &unit_env(&s, &read).unwrap()).unwrap();
    let mut layout = Layout::default();
    layout.add_agent(&a);
    assert_eq!(layout.data_dirs, [pb("/srv/worker")]);
    assert_eq!(
        layout.cni_search_path(Path::new("/srv/worker/cni")),
        [pb("/opt/k3s-cni")]
    );
    // None given: the agent's default, which also searches the distro dirs.
    let read = agent_env("");
    let a = agent_facts(&s, &unit_env(&s, &read).unwrap()).unwrap();
    let mut layout = Layout::default();
    layout.add_agent(&a);
    assert_eq!(
        layout.cni_search_path(Path::new("/srv/worker/cni")),
        default_cni_search_path()
    );
    // The server: its config's repeatable cni-bin-dir, in order, keyed by
    // its own data dir (never the agent's).
    let yaml = tmp.path().join("node.yaml");
    std::fs::write(
        &yaml,
        format!(
            "single-node: true\ndata-dir: {}\ncni-bin-dir:\n  - /opt/a\n  - /opt/b\n",
            tmp.path().join("data").display()
        ),
    )
    .unwrap();
    let cmd = rustkube_server_single::cli::parse_args_with_config_env(
        ["server"],
        Some(yaml.to_str().unwrap()),
    )
    .unwrap();
    let rustkube_server_single::cli::Command::RunSingleNode(cfg) = cmd else {
        panic!("not a server");
    };
    layout.add_server(&cfg);
    assert_eq!(
        layout.cni_search_path(&tmp.path().join("data/cni")),
        [pb("/opt/a"), pb("/opt/b")]
    );
    assert_eq!(
        layout.cni_search_path(Path::new("/srv/worker/cni")),
        default_cni_search_path()
    );
}

#[test]
fn f322_persisted_settings_come_before_the_configuration() {
    let tmp = tempfile::TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let record = rustkube_server_single::node_cni_settings::record;
    record(&data, Path::new("/etc/cni/net.d"), &[pb("/opt/old")]).unwrap();
    record(&data, Path::new("/etc/cni/net.d"), &[pb("/opt/new")]).unwrap();
    let mut layout = Layout::default();
    layout.data_dirs.push(data.clone());
    layout.set_cni_path(
        &data,
        vec![pb("/opt/configured")],
        CniPathSource::Configured,
    );
    let mut warnings = Vec::new();
    layout.add_persisted_cni(&mut warnings);
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(
        layout.cni_search_path(&data.join("cni")),
        [pb("/opt/new"), pb("/opt/old"), pb("/opt/configured")]
    );
    // A malformed record: a warning, and the configured dirs apply.
    std::fs::write(rustkube_server_single::node_cni_settings::path(&data), "{").unwrap();
    let mut layout = Layout::default();
    layout.data_dirs.push(data.clone());
    layout.set_cni_path(
        &data,
        vec![pb("/opt/configured")],
        CniPathSource::Configured,
    );
    layout.add_persisted_cni(&mut warnings);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(
        layout.cni_search_path(&data.join("cni")),
        [pb("/opt/configured")]
    );
    // U6: a record behind a symlink (here: the data dir's) is not read.
    let real = tmp.path().join("real");
    record(&real, Path::new("/etc/cni/net.d"), &[pb("/opt/elsewhere")]).unwrap();
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let mut layout = Layout::default();
    layout.data_dirs.push(link.clone());
    let mut warnings = Vec::new();
    layout.add_persisted_cni(&mut warnings);
    assert!(
        warnings.len() == 1 && warnings[0].contains("a symlink at or above it"),
        "a record behind a symlink was read: {warnings:?}"
    );
    assert_eq!(
        layout.cni_search_path(&link.join("cni")),
        default_cni_search_path()
    );
}

/// R3-3: inputs systemd could read differently than uninstall's line
/// reader refuse; install-service's own units and plain env files pass;
/// the rc16 `--join` unit is told apart.
#[test]
fn f322_unit_inputs_must_be_plain() {
    use crate::hostroles::{UnitState, unit_settings};
    use std::collections::BTreeMap;
    let check = |unit: &str, env: &str| {
        let files: BTreeMap<PathBuf, String> = [
            (pb("/u/a.service"), unit.to_owned()),
            (pb("/e/a.env"), env.to_owned()),
        ]
        .into_iter()
        .collect();
        let read = move |p: &Path| {
            files
                .get(p)
                .cloned()
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
        };
        let u = UnitState {
            name: "a.service".to_owned(),
            loaded: true,
            fragment: Some(pb("/u/a.service")),
            ..UnitState::default()
        };
        unit_input::check_plain(&u, &read, &NoHost)
    };
    let unit = "[Service]\nEnvironmentFile=-/e/a.env\nExecStart=/b/rustkube agent $ARGS\n";
    check(
        unit,
        "ARGS=--data-dir /srv/w --cni-bin-dir /opt/c\n# it's a comment\n",
    )
    .unwrap();
    for env in [
        "ARGS=--data-dir '/srv/w'\n",
        "ARGS=\"--data-dir /srv/w\"\n",
        "ARGS=--data-dir /srv/w\\ x\n",
        "ARGS=--data-dir $HOME\n",
        "ARGS=--data-dir /srv/w \\\n",
        "  # x \\\nARGS=--data-dir /srv/w\n",
    ] {
        let e = check(unit, env).unwrap_err();
        assert!(
            e.contains("/e/a.env") && e.contains("nothing was changed"),
            "{env:?}: {e}"
        );
    }
    for unit in [
        "[Service]\nEnvironment=\"ARGS=--data-dir /srv/w\"\nExecStart=/b/rustkube agent\n",
        "[Service]\nExecStart=/b/rustkube agent --data-dir=$D\n",
        "[Service]\nExecStart=/b/rustkube agent ${ARGS}\n",
        "[Service]\nExecStart=/b/rustkube agent '--data-dir' /srv/w\n",
        "[Service]\nExecStart=/b/rustkube agent \\\n  --data-dir /srv/w\n",
    ] {
        let e = check(unit, "").unwrap_err();
        assert!(e.contains("/u/a.service"), "{unit:?}: {e}");
    }
    // install-service's units pass.
    for mode in [
        service::Mode::Server,
        service::Mode::Agent(service::AgentJoin {
            server: "https://10.0.0.5:6443".to_owned(),
            ca_cert: pb("/root/ca.crt"),
            token_file: None,
            node_name: "w1".to_owned(),
            data_dir: pb("/srv/worker"),
        }),
    ] {
        for (name, text) in service::render(&mode, Path::new(service::DEFAULT_BIN), false).unwrap()
        {
            check(&text, "").unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }
    let legacy = |exec: &str| {
        unit_input::is_legacy_join_unit(&unit_settings(&[format!("[Service]\nExecStart={exec}\n")]))
    };
    assert!(legacy(
        "/usr/local/bin/rustkube agent --join https://h:6443 $RUSTKUBE_AGENT_ARGS"
    ));
    assert!(legacy(
        "/usr/local/bin/rustkube agent --join=https://h:6443"
    ));
    assert!(!legacy(
        "/usr/local/bin/rustkube agent --bootstrap-kubeconfig /k"
    ));
    assert!(!legacy(
        "/usr/local/bin/rustkube server --join https://h:6443"
    ));
}

/// R3-1: once a CNI `DEL` failed, every discovery input (unit files, the
/// binary and aliases, `/etc/rustkube` and its entries) and the tree with
/// that journal are kept (failed steps); other steps still run, and
/// without a failure nothing is held.
#[test]
fn f322_a_failed_del_keeps_what_a_rerun_needs() {
    let layout = Layout::defaults();
    let att = CniAttachment {
        state_dir: pb("/var/lib/rustkube-agent/cni"),
        network: CNI_NETWORK.to_owned(),
        container_id: "c1".to_owned(),
        ifname: "eth0".to_owned(),
        host_ifaces: Vec::new(),
    };
    let steps = vec![
        Step::StopUnit(service::AGENT_UNIT.to_owned()),
        Step::CniDel(att),
        Step::DeleteLink("rk0".to_owned()),
        Step::RemoveTree(pb("/run/rustkube-agent")),
        Step::RemoveTree(pb("/var/lib/rustkube-agent")),
        Step::RemoveTree(pb("/var/lib/rustkube")),
        Step::RemoveTree(pb("/etc/rustkube")),
        Step::RemoveTree(pb("/etc/rustkube/agent")),
        Step::RemoveFile(pb("/etc/systemd/system/rustkube-agent.service")),
        Step::DaemonReload,
        Step::RemoveFile(pb("/usr/local/bin/rustkube-ctl")),
        Step::RemoveFile(pb("/usr/local/bin/rustkube")),
    ];
    let run = |del: Result<(), String>| {
        let mut err = Vec::new();
        let pins = handles::Pins::default();
        exec::execute_by(
            &pins,
            &layout,
            &steps,
            &mut err,
            true,
            &mut |st, _| match st {
                Step::CniDel(_) => del.clone(),
                _ => Ok(()),
            },
        )
    };
    let held: Vec<bool> = run(Err("CNI DEL: portmap not found".to_owned()))
        .iter()
        .map(|r| r.as_ref().is_err_and(|e| e.starts_with("kept:")))
        .collect();
    assert_eq!(
        held,
        [
            false, false, false, false, true, false, true, true, true, false, true, true
        ]
    );
    assert!(run(Ok(())).iter().all(Result::is_ok));
}

/// R3-5: a journal record that cannot be read is never "already gone": at
/// scan time it is unverified and its data dir is kept; read between scan
/// and `DEL` it fails the `DEL` and the tree holding it is kept.
#[test]
fn f322_unreadable_journal_records_keep_their_root() {
    use rk_cni::{Attachment, CniResult, JournalEntry, NetworkConfigList, ResultJournal};
    let tmp = tempfile::TempDir::new().unwrap();
    let data = tmp.path().join("data");
    std::fs::create_dir_all(data.join("pki")).unwrap();
    let journal = ResultJournal::new(data.join("cni"));
    let cfg = NetworkConfigList::from_json_str(
        &format!(r#"{{"cniVersion":"1.1.0","name":"{CNI_NETWORK}","plugins":[{{"type":"ptp"}}]}}"#),
        true,
    )
    .unwrap();
    let entry = JournalEntry::new_pending(&cfg, &Attachment::new("c1", data.join("netns/c1")));
    journal.write_pending(&entry).unwrap();
    journal
        .commit(
            &entry,
            CniResult {
                cni_version: "1.1.0".to_owned(),
                ..CniResult::default()
            },
        )
        .unwrap();
    let mut layout = Layout::default();
    layout.data_dirs.push(data.clone());
    let h = handles::Handles::open(&layout.data_dirs, &mountinfo()).unwrap();
    let mut unverified = Vec::new();
    let cni = journal_scan_in(&h, &layout, &mut unverified);
    assert!(unverified.is_empty(), "{unverified:?}");
    assert_eq!(cni.len(), 1);
    let sc = Scan {
        cni,
        existing: vec![data.clone()],
        data_dirs_with_state: vec![data.clone()],
        ..Scan::default()
    };
    let steps = plan(&layout, &sc, Options::default()).steps;
    assert_eq!(
        steps
            .iter()
            .filter(|s| matches!(s, Step::RemoveTree(_)))
            .count(),
        1
    );
    let pins = h.pin_plan(&layout, &steps, &mountinfo());
    // Between the plan and the DEL: a garbled `deleting` record appears.
    let committed = std::fs::read_dir(data.join("cni"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with(".rkcni.committed"))
        .unwrap();
    let deleting = PathBuf::from(
        committed
            .to_string_lossy()
            .replace(".rkcni.committed", ".rkcni.deleting"),
    );
    std::fs::write(&deleting, "{garbled").unwrap();
    let mut err = Vec::new();
    let results = exec::execute(&h, &pins, &layout, &steps, &mut err, true);
    for (st, r) in steps.iter().zip(&results) {
        let e = r.as_ref().unwrap_err();
        match st {
            Step::CniDel(_) => assert!(e.contains("no CNI DEL"), "{e}"),
            _ => assert!(e.contains("whose DEL failed"), "{st:?}: {e}"),
        }
    }
    assert!(data.join("cni").is_dir());
    // A rescan: the garbled record is unverified and the root kept.
    let mut unverified = Vec::new();
    let cni = journal_scan(&layout, &mut unverified);
    assert_eq!(unverified.len(), 1, "{unverified:?}");
    let sc = Scan {
        cni,
        existing: vec![data.clone()],
        data_dirs_with_state: vec![data.clone()],
        unverified_journals: unverified,
        ..Scan::default()
    };
    let pl = plan(&layout, &sc, Options::default());
    assert!(
        !pl.steps.iter().any(|s| matches!(s, Step::RemoveTree(_))),
        "{:?}",
        pl.steps
    );
    assert!(
        pl.kept.iter().any(|k| k.what == data.display().to_string()),
        "{:?}",
        pl.kept
    );
}

/// A data dir with one committed CNI attachment (network [`CNI_NETWORK`],
/// plugin `ptp`), in a temp dir.
fn f322_node_with_one_attachment() -> (tempfile::TempDir, PathBuf) {
    use rk_cni::{Attachment, CniResult, JournalEntry, NetworkConfigList, ResultJournal};
    let tmp = tempfile::TempDir::new().unwrap();
    let data = tmp.path().join("data");
    std::fs::create_dir_all(data.join("pki")).unwrap();
    let journal = ResultJournal::new(data.join("cni"));
    let cfg = NetworkConfigList::from_json_str(
        &format!(r#"{{"cniVersion":"1.1.0","name":"{CNI_NETWORK}","plugins":[{{"type":"ptp"}}]}}"#),
        true,
    )
    .unwrap();
    let entry = JournalEntry::new_pending(&cfg, &Attachment::new("c1", data.join("netns/c1")));
    journal.write_pending(&entry).unwrap();
    let result = CniResult {
        cni_version: "1.1.0".to_owned(),
        ..CniResult::default()
    };
    journal.commit(&entry, result).unwrap();
    (tmp, data)
}

/// F-322 / R6-3 (U5/U6): each node's CNI plugin dirs are opened through
/// the uninstall's handles ([`handles::Handles::plugin_dir`]). A node whose
/// search path has an unsafe dir (one the path table found unsafe, a
/// symlink on the way, a dir in a root): its journals are not read, so no
/// CNI `DEL` runs (it would run plugins from a tree uninstall removes); the
/// journal is unverified, so its data dir is kept and the uninstall fails,
/// naming the dir. A plugin dir outside the trees changes nothing.
#[test]
fn f322_an_unsafe_cni_plugin_dir_gets_no_del() {
    let (tmp, data) = f322_node_with_one_attachment();
    // Another root of this uninstall (the agent's data root, say).
    let root = tmp.path().join("agent-root");
    let in_root = root.join("cni-bin");
    std::fs::create_dir_all(&in_root).unwrap();
    let open = || handles::Handles::open(&[data.clone(), root.clone()], &mountinfo()).unwrap();
    let probe = crate::colocation::Host;
    let mut layout = Layout::default();
    layout.data_dirs.push(data.clone());
    // Outside every tree: no problem, the journal is read.
    let outside = tmp.path().join("plugins");
    let other = tmp.path().join("other-plugins");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    layout.set_cni_path(&data, vec![outside.clone()], CniPathSource::Configured);
    assert_eq!(cni_bin_problems(&layout, &[], &open()), vec![]);
    // One the table found unsafe (a symlink, say): its why.
    let listed = [(outside.clone(), "a symlink".to_owned())];
    let bins = cni_bin_problems(&layout, &listed, &open());
    let why = format!("CNI plugin dir {}: a symlink", outside.display());
    assert_eq!(
        bins,
        [(data.join("cni"), why)],
        "a listed plugin dir is not a problem"
    );
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let cases = [
        (link, "a symlink at or above it"),
        (in_root, "a tree this uninstall removes"),
    ];
    for (source, (dir, want)) in [CniPathSource::Configured, CniPathSource::Persisted]
        .into_iter()
        .flat_map(|s| cases.iter().map(move |c| (s, c)))
    {
        let mut layout = Layout::default();
        layout.data_dirs.push(data.clone());
        layout.set_cni_path(&data, vec![other.clone(), dir.clone()], source);
        let h = open();
        let bins = cni_bin_problems(&layout, &[], &h);
        let why = format!("CNI plugin dir {}: ", dir.display());
        assert!(
            bins.len() == 1
                && bins.iter().all(|(j, w)| {
                    *j == data.join("cni") && w.starts_with(&why) && w.contains(want)
                }),
            "{source:?} {want}: the unsafe plugin dir is not a problem: {bins:?}"
        );
        layout.unsafe_paths.clone_from(&bins);
        let (mut cni, mut unverified, mut warnings) = (Vec::new(), Vec::new(), Vec::new());
        let (dirs, unsafe_paths) = (&layout.data_dirs, &layout.unsafe_paths);
        scan::cni_sources(
            dirs,
            unsafe_paths,
            &probe,
            Some(&[]),
            &h,
            &mut cni,
            &mut unverified,
            &mut warnings,
        );
        assert!(cni.is_empty(), "{source:?}: the journal was read: {cni:?}");
        assert!(warnings.iter().any(|w| w.contains(&why)), "{warnings:?}");
        let mut sc = Scan {
            cni,
            existing: vec![data.clone()],
            data_dirs_with_state: vec![data.clone()],
            ..Scan::default()
        };
        unread_cni_journals(&mut sc, &bins);
        let mut pl = plan(&layout, &sc, Options::default());
        skip_unsafe_targets(&mut pl, &bins);
        assert!(
            !pl.steps
                .iter()
                .any(|s| matches!(s, Step::CniDel(_) | Step::RemoveTree(_))),
            "{source:?}: {:?}",
            pl.steps
        );
        let kept = pl
            .kept
            .iter()
            .find(|k| k.what == data.display().to_string());
        assert!(kept.is_some_and(|k| k.why.contains(&why)), "{:?}", pl.kept);
        assert_eq!(sc.unverified_journals, bins, "the run must fail");
    }
}

/// F-322 (U5/U6): a plugin dir is placed by the mount its handle is on: a
/// bind mount of a root's directory (a mount table line placing it there,
/// on the mount it really is on) is that root's tree, and a handle on a
/// mount the table does not list for it is refused. The same dir without
/// those lines is fine.
#[test]
fn f322_plugin_dirs_are_placed_by_the_mount_of_their_handle() {
    use std::os::fd::AsFd as _;
    let (tmp, data) = f322_node_with_one_attachment();
    let root = tmp.path().join("agent-root");
    std::fs::create_dir_all(&root).unwrap();
    let plugins = tmp.path().join("plugins");
    std::fs::create_dir_all(&plugins).unwrap();
    let mnt = handles::ident(std::fs::File::open(&plugins).unwrap().as_fd())
        .unwrap()
        .mnt;
    let table = mountinfo();
    let row: Vec<&str> = table
        .lines()
        .map(|l| l.split(' ').collect::<Vec<_>>())
        .find(|f| f.first() == Some(&mnt.to_string().as_str()))
        .unwrap();
    let (dev, fs_root, point) = (row[2], Path::new(row[3]), Path::new(row[4]));
    let root_at = fs_root.join(root.strip_prefix(point).unwrap());
    let place = |id: u64, at: &Path| {
        format!(
            "{id} 1 {dev} {} {} rw - fake fake rw\n",
            at.display(),
            plugins.display()
        )
    };
    let open = |extra: &str| {
        let table = format!("{table}{extra}");
        handles::Handles::open(&[data.clone(), root.clone()], &table).unwrap()
    };
    assert!(open("").plugin_dir(&plugins).unwrap().is_some());
    for (extra, want) in [
        (
            place(mnt, &root_at),
            "a bind mount of a tree this uninstall removes",
        ),
        (
            place(u64::from(u32::MAX), fs_root),
            "is not the one /proc/self/mountinfo lists for it",
        ),
    ] {
        let e = open(&extra).plugin_dir(&plugins);
        assert!(
            e.as_ref().is_err_and(|e| e.contains(want)),
            "{want}: a plugin dir placed elsewhere by its mount is not refused: {:?}",
            e.map(|fd| fd.is_some())
        );
    }
}

/// F-322 (U5/U6): the `DEL` opens the plugin dirs through its own handles
/// again: with the scan's check skipped, an unsafe plugin dir still runs no
/// plugin (the step fails, so its journal is kept).
#[test]
fn f322_the_del_opens_plugin_dirs_through_its_handles() {
    let (tmp, data) = f322_node_with_one_attachment();
    let outside = tmp.path().join("plugins");
    std::fs::create_dir_all(&outside).unwrap();
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let mut layout = Layout::default();
    layout.data_dirs.push(data.clone());
    layout.set_cni_path(&data, vec![link], CniPathSource::Configured);
    let h = handles::Handles::open(core::slice::from_ref(&data), &mountinfo()).unwrap();
    let (mut cni, mut unverified, mut warnings) = (Vec::new(), Vec::new(), Vec::new());
    scan::cni_sources(
        &layout.data_dirs,
        &[],
        &crate::colocation::Host,
        Some(&[]),
        &h,
        &mut cni,
        &mut unverified,
        &mut warnings,
    );
    assert_eq!(cni.len(), 1, "{warnings:?} {unverified:?}");
    let steps: Vec<Step> = cni.into_iter().map(Step::CniDel).collect();
    let pins = h.pin_plan(&layout, &steps, &mountinfo());
    let res = exec::execute(&h, &pins, &layout, &steps, &mut Vec::<u8>::new(), true);
    assert!(
        res.len() == 1
            && res[0].as_ref().is_err_and(|e| {
                e.contains("a symlink at or above it") && e.contains("no plugin was run")
            }),
        "the DEL ran plugins from an unsafe dir: {res:?}"
    );
}

#[test]
fn f322_rerun_command_is_exact() {
    let mut layout = Layout::defaults();
    assert_eq!(
        rerun_command(&layout, Role::All, false),
        "sudo /usr/local/bin/rustkube uninstall --role all"
    );
    layout.bin = pb("/opt/rk/rustkube");
    assert_eq!(
        rerun_command(&layout, Role::Agent, true),
        "sudo /opt/rk/rustkube uninstall --role agent --keep-data --bin /opt/rk/rustkube"
    );
}

/// F-342: a drop-in the kubelet wrote, in a temp dir.
fn own_dropin(dir: &Path) -> PathBuf {
    let f = dir.join(rk_kubelet::logind::DROPIN_NAME);
    std::fs::write(
        &f,
        rk_kubelet::logind::dropin_contents(std::time::Duration::from_secs(95)),
    )
    .unwrap();
    f
}

/// `dir` opened as uninstall opens the drop-in's directory.
fn dropin_handles(dir: &Path) -> handles::Handles {
    handles::Handles::open(&[dir.to_path_buf()], &mountinfo()).unwrap()
}

/// The drop-in step on `f` as uninstall runs it: `dir` opened, the step
/// pinned, then acted on (logind's bus at `bus`).
fn remove_dropin(dir: &Path, f: &Path, bus: &Path) -> Result<(), String> {
    let h = dropin_handles(dir);
    let steps = [Step::RemoveLogindDropin(f.to_path_buf())];
    let pins = h.pin_plan(&Layout::default(), &steps, &mountinfo());
    match pins.get(0) {
        Some(Ok(pin)) => exec::remove_logind_dropin(&h, pin, f, bus),
        Some(Err(e)) => Err(e.clone()),
        None => Err("not pinned".to_owned()),
    }
}

fn dropin_plan(f: &Path, keep: bool, found: LogindDropin) -> Plan {
    let layout = Layout {
        logind_dropin: f.to_path_buf(),
        keep_logind_dropin: keep,
        ..Layout::default()
    };
    let scan = Scan {
        logind_dropin: found,
        ..Scan::default()
    };
    plan(&layout, &scan, Options::default())
}

#[test]
fn f342_our_logind_dropin_is_removed_and_logind_reloaded() {
    assert_eq!(
        Layout::defaults().logind_dropin,
        pb("/etc/systemd/logind.conf.d/99-rustkube.conf")
    );
    let tmp = tempfile::tempdir().unwrap();
    let f = own_dropin(tmp.path());
    assert_eq!(
        scan::logind_dropin(&dropin_handles(tmp.path()), &f),
        LogindDropin::Ours
    );
    let pl = dropin_plan(&f, false, LogindDropin::Ours);
    assert_eq!(pl.steps, vec![Step::RemoveLogindDropin(f.clone())]);
    assert!(pl.kept.is_empty(), "{:?}", pl.kept);
    assert_eq!(pl.steps[0].action(), "remove-logind-dropin");
    // No system bus: no logind to reload.
    remove_dropin(tmp.path(), &f, &tmp.path().join("no-bus")).unwrap();
    assert!(!f.exists());
    assert_eq!(
        scan::logind_dropin(&dropin_handles(tmp.path()), &f),
        LogindDropin::Absent
    );
    assert_eq!(
        dropin_plan(&f, false, LogindDropin::Absent),
        Plan::default()
    );
    // A bus that cannot be reached: removed, and the failed reload reported.
    let f = own_dropin(tmp.path());
    let bus = tmp.path().join("not-a-socket");
    std::fs::write(&bus, b"").unwrap();
    let e = remove_dropin(tmp.path(), &f, &bus).unwrap_err();
    assert!(!f.exists());
    assert!(
        e.contains("logind did not reload") && e.contains("InhibitDelayMaxSec stays"),
        "{e}"
    );
}

#[test]
fn f342_logind_dropin_stays_for_the_staying_role() {
    let tmp = tempfile::tempdir().unwrap();
    let f = own_dropin(tmp.path());
    let pl = dropin_plan(&f, true, LogindDropin::Ours);
    assert!(pl.steps.is_empty(), "{:?}", pl.steps);
    assert_eq!(pl.kept.len(), 1, "{:?}", pl.kept);
    assert_eq!(pl.kept[0].what, f.display().to_string());
    assert!(pl.kept[0].why.contains("stays installed"), "{:?}", pl.kept);
    assert!(f.exists());
}

#[test]
fn f342_a_foreign_logind_dropin_is_never_touched() {
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join(rk_kubelet::logind::DROPIN_NAME);
    let foreign = "[Login]\nInhibitDelayMaxSec=95\n";
    std::fs::write(&f, foreign).unwrap();
    assert_eq!(
        scan::logind_dropin(&dropin_handles(tmp.path()), &f),
        LogindDropin::Foreign
    );
    for keep in [false, true] {
        let pl = dropin_plan(&f, keep, LogindDropin::Foreign);
        assert!(pl.steps.is_empty(), "{:?}", pl.steps);
        assert!(
            pl.kept
                .iter()
                .any(|k| k.why.contains("not written by RustKube")),
            "{:?}",
            pl.kept
        );
    }
    let pl = dropin_plan(&f, false, LogindDropin::Unreadable("EACCES".to_owned()));
    assert!(
        pl.steps.is_empty() && pl.kept[0].why.contains("EACCES"),
        "{pl:?}"
    );
    // Swapped in after the scan: the step re-verifies and leaves it alone.
    let e = remove_dropin(tmp.path(), &f, &tmp.path().join("no-bus")).unwrap_err();
    assert!(e.contains("left alone"), "{e}");
    assert_eq!(std::fs::read_to_string(&f).unwrap(), foreign);
    // A symlink of that name (even to RustKube's own content) is never
    // followed through the handle: unreadable, so kept.
    let other = tmp.path().join("elsewhere");
    std::fs::create_dir(&other).unwrap();
    let target = own_dropin(&other);
    std::fs::remove_file(&f).unwrap();
    std::os::unix::fs::symlink(&target, &f).unwrap();
    let found = scan::logind_dropin(&dropin_handles(tmp.path()), &f);
    assert!(matches!(found, LogindDropin::Unreadable(_)), "{found:?}");
    let e = remove_dropin(tmp.path(), &f, &tmp.path().join("no-bus")).unwrap_err();
    assert!(e.contains("left alone"), "{e}");
    assert!(f.symlink_metadata().is_ok() && target.exists());
}

mod r9;
