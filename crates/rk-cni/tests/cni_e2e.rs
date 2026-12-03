//! End-to-end integration tests for `rk-cni` executing real stock CNI 1.0/1.1
//! plugins in `/opt/cni/bin` (`bridge`, `ptp`, `host-local`, `loopback`,
//! `portmap`) against real `nsfs`-pinned Linux network namespaces.

use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rk_cni::{
    Attachment, CniErrorKind, CniRuntime, CniRuntimeConfig, EncapOverhead, FailPoint,
    MtuClampMode, MtuPolicy, NetworkConfigList, PodArgs, PortMapping, RuntimeConfigInput,
    ValidAttachment, derive_sandbox_container_id, get_link_info_in_netns, list_routes_in_netns,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir()
            .join(format!("rk-cni-e2e-{label}-{}-{seq}-{nanos}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn subdir(&self, name: &str) -> PathBuf {
        let p = self.root.join(name);
        fs::create_dir_all(&p).unwrap();
        p
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn make_runtime(ws: &TempWorkspace, mtu_policy: MtuPolicy, sysfs_net_dir: PathBuf) -> CniRuntime {
    CniRuntime::new(CniRuntimeConfig {
        conf_dir: ws.subdir("net.d"),
        bin_dirs: vec![PathBuf::from("/opt/cni/bin")],
        state_dir: ws.subdir("results"),
        netns_dir: ws.subdir("netns"),
        timeout: Duration::from_secs(20),
        mtu_policy,
        sysfs_net_dir,
    })
}

fn write_executable(path: &Path, script: &str) {
    fs::write(path, script).unwrap();
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).unwrap();
}

#[test]
fn real_cni_1_1_bridge_host_local_portmap_lifecycle() {
    let ws = TempWorkspace::new("bridge-portmap");
    let ipam_dir = ws.subdir("ipam");
    let empty_sysfs = ws.subdir("sysfs");
    let rt = make_runtime(&ws, MtuPolicy::Disabled, empty_sysfs.clone());

    // Lexicographical config discovery: 10-test.conflist must beat 20-other.conf.
    let conflist_json = format!(
        r#"{{
            "cniVersion": "1.1.0",
            "name": "rk-bridge-test",
            "plugins": [
                {{
                    "type": "bridge",
                    "bridge": "rkbr0",
                    "isGateway": true,
                    "ipMasq": false,
                    "ipam": {{
                        "type": "host-local",
                        "dataDir": "{ipam}",
                        "ranges": [[
                            {{
                                "subnet": "10.241.0.0/24",
                                "rangeStart": "10.241.0.10",
                                "rangeEnd": "10.241.0.20",
                                "gateway": "10.241.0.1"
                            }}
                        ]],
                        "routes": [
                            {{ "dst": "0.0.0.0/0" }}
                        ]
                    }}
                }},
                {{
                    "type": "portmap",
                    "capabilities": {{ "portMappings": true }},
                    "snat": false
                }}
            ]
        }}"#,
        ipam = ipam_dir.display()
    );
    fs::write(rt.config().conf_dir.join("10-test.conflist"), conflist_json).unwrap();
    fs::write(
        rt.config().conf_dir.join("20-other.conf"),
        r#"{"cniVersion":"1.1.0","name":"aaa-second","type":"loopback"}"#,
    )
    .unwrap();
    fs::write(
        rt.config().conf_dir.join(".00-hidden.conflist"),
        r#"{"cniVersion":"1.1.0","name":"hidden","plugins":[{"type":"loopback"}]}"#,
    )
    .unwrap();

    let cfg = rt.discover_default_network().unwrap();
    assert_eq!(cfg.name, "rk-bridge-test");
    assert_eq!(cfg.cni_version, "1.1.0");
    assert_eq!(cfg.plugins.len(), 2);

    // 1. CNI 1.1.0 STATUS
    rt.status(&cfg).expect("CNI 1.1.0 STATUS on bridge + portmap should succeed");

    // 2. Create real nsfs-pinned netns (verifies unshare + lo UP + bind-mount with zero unsafe).
    let ns = rt.netns().create("rk-e2e-bridge-1").unwrap();
    assert!(ns.path.exists());
    assert!(ns.inode > 0);

    // Verify `lo` was brought UP inside the netns without iproute2 (via NETLINK_ROUTE).
    let lo_info = get_link_info_in_netns(&ns.path, "lo")
        .unwrap()
        .expect("lo interface must exist inside fresh netns");
    assert!(lo_info.is_up(), "lo interface must have IFF_UP set");

    // 3. Forward ADD with capabilities -> runtimeConfig.portMappings.
    let cid = derive_sandbox_container_id("pod-uid-bridge-1", 0);
    let att = Attachment::new(&cid, &ns.path)
        .with_ifname("eth0")
        .with_pod_args(PodArgs {
            pod_namespace: "default".to_string(),
            pod_name: "web-bridge-0".to_string(),
            pod_infra_container_id: cid.clone(),
            pod_uid: "pod-uid-bridge-1".to_string(),
            ..Default::default()
        })
        .with_runtime_config(RuntimeConfigInput {
            port_mappings: vec![PortMapping {
                host_port: 18080,
                container_port: 80,
                protocol: "tcp".to_string(),
                host_ip: String::new(),
            }],
            ..Default::default()
        });

    let result = rt.add(&cfg, &att).expect("CNI ADD on bridge + portmap should succeed");
    let pod_ips = result.pod_ips("eth0", false);
    assert_eq!(pod_ips.len(), 1);
    assert_eq!(pod_ips[0], "10.241.0.10".parse::<IpAddr>().unwrap());

    // Committed journal must exist; pending file must be gone.
    assert!(rt.journal().load_committed(&cfg.name, &cid, "eth0").unwrap().is_some());
    assert!(rt.journal().load_pending(&cfg.name, &cid, "eth0").unwrap().is_none());

    // 4. Simulate node-agent restart: construct a fresh CniRuntime on the same state_dir
    //    and run CHECK + GC + DEL using the persisted prevResult!
    let restarted = CniRuntime::new(rt.config().clone());
    restarted.check(&cfg, &att).expect("CNI CHECK after restart should succeed");

    // 5. CNI 1.1.0 GC with the active attachment present must keep it valid.
    let live = vec![att.to_valid_attachment()];
    restarted.gc(&cfg, &live).expect("CNI 1.1.0 GC with live attachment should succeed");
    assert!(restarted.journal().load_committed(&cfg.name, &cid, "eth0").unwrap().is_some());

    // 6. Strict reverse DEL (portmap -> bridge -> host-local).
    restarted.del(&cfg, &att).expect("CNI DEL on bridge + portmap should succeed");
    assert!(restarted.journal().load_committed(&cfg.name, &cid, "eth0").unwrap().is_none());

    // Verify host-local IPAM released 10.241.0.10.
    let ip_file = ipam_dir.join("rk-bridge-test").join("10.241.0.10");
    assert!(!ip_file.exists(), "host-local IP file must be removed after DEL");

    // 7. DEL is idempotent even when netns is already deleted/empty.
    restarted.netns().delete(&ns.path).unwrap();
    assert!(!ns.path.exists());
    let att_empty_ns = Attachment::new(&cid, PathBuf::new()).with_ifname("eth0");
    restarted.del(&cfg, &att_empty_ns).expect("idempotent DEL with empty netns should succeed");
}

#[test]
fn real_cni_1_0_ptp_and_loopback_lifecycle() {
    let ws = TempWorkspace::new("ptp-loopback");
    let ipam_dir = ws.subdir("ipam");
    let empty_sysfs = ws.subdir("sysfs");
    let rt = make_runtime(&ws, MtuPolicy::Disabled, empty_sysfs);

    let lo_cfg = NetworkConfigList::from_json_str(
        r#"{"cniVersion":"1.0.0","name":"lo-net","type":"loopback"}"#,
        false,
    )
    .unwrap();
    let ptp_cfg = NetworkConfigList::from_json_str(
        &format!(
            r#"{{
                "cniVersion": "1.0.0",
                "name": "rk-ptp-test",
                "plugins": [
                    {{
                        "type": "ptp",
                        "ipam": {{
                            "type": "host-local",
                            "dataDir": "{ipam}",
                            "ranges": [[
                                {{
                                    "subnet": "10.242.0.0/24",
                                    "rangeStart": "10.242.0.5",
                                    "rangeEnd": "10.242.0.10"
                                }}
                            ]],
                            "routes": [{{ "dst": "0.0.0.0/0" }}]
                        }}
                    }}
                ]
            }}"#,
            ipam = ipam_dir.display()
        ),
        true,
    )
    .unwrap();

    let ns = rt.netns().create("rk-e2e-ptp-1").unwrap();
    let cid = derive_sandbox_container_id("pod-uid-ptp-1", 0);

    // Loopback plugin ADD + CHECK + DEL.
    let lo_att = Attachment::new(&cid, &ns.path).with_ifname("lo");
    rt.add(&lo_cfg, &lo_att).expect("loopback ADD should succeed");
    rt.check(&lo_cfg, &lo_att).expect("loopback CHECK should succeed");

    // ptp + host-local ADD + CHECK + DEL.
    let ptp_att = Attachment::new(&cid, &ns.path).with_ifname("eth0");
    let ptp_res = rt.add(&ptp_cfg, &ptp_att).expect("ptp ADD should succeed");
    let ips = ptp_res.pod_ips("eth0", false);
    assert_eq!(ips, vec!["10.242.0.5".parse::<IpAddr>().unwrap()]);

    rt.check(&ptp_cfg, &ptp_att).expect("ptp CHECK should succeed");
    rt.del(&ptp_cfg, &ptp_att).expect("ptp DEL should succeed");
    rt.del(&lo_cfg, &lo_att).expect("loopback DEL should succeed");

    // Verify CNI 1.0.0 rejects STATUS/GC cleanly with UnsupportedVersion.
    let status_err = rt.status(&ptp_cfg).unwrap_err();
    assert!(matches!(status_err.kind(), CniErrorKind::UnsupportedVersion { .. }));
    let gc_err = rt.gc(&ptp_cfg, &[]).unwrap_err();
    assert!(matches!(gc_err.kind(), CniErrorKind::UnsupportedVersion { .. }));

    rt.netns().delete(&ns.path).unwrap();
}

#[test]
fn strict_chain_ordering_and_rollback_on_add_failure() {
    let ws = TempWorkspace::new("chain-order");
    let bin_dir = ws.subdir("bin");
    let trace_file = ws.root.join("trace.log");

    let make_trace_plugin = |name: &str, fail_on_add: bool| -> String {
        let fail_block = if fail_on_add {
            r#"if [ "$CNI_COMMAND" = "ADD" ]; then
  echo '{"cniVersion":"1.1.0","code":101,"msg":"simulated plugin failure","details":"injected"}'
  exit 1
fi"#
        } else {
            ""
        };
        format!(
            r#"#!/usr/bin/env bash
set -e
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}}'
  exit 0
fi
STDIN="$(cat)"
HAS_PREV=0
HAS_VA=0
echo "$STDIN" | grep -q '"prevResult"' && HAS_PREV=1 || true
echo "$STDIN" | grep -q '"cni.dev/valid-attachments"' && HAS_VA=1 || true
echo "{name}:$CNI_COMMAND:prev=$HAS_PREV:va=$HAS_VA" >> "{trace}"
{fail_block}
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo '{{"cniVersion":"1.1.0","interfaces":[{{"name":"eth0","sandbox":"/run/netns/x"}}],"ips":[{{"address":"10.243.0.2/24","interface":0}}]}}'
fi
exit 0
"#,
            name = name,
            trace = trace_file.display(),
            fail_block = fail_block
        )
    };

    write_executable(&bin_dir.join("order-a"), &make_trace_plugin("order-a", false));
    write_executable(&bin_dir.join("order-b"), &make_trace_plugin("order-b", false));
    write_executable(&bin_dir.join("order-fail"), &make_trace_plugin("order-fail", true));

    let rt = CniRuntime::new(CniRuntimeConfig {
        conf_dir: ws.subdir("net.d"),
        bin_dirs: vec![bin_dir],
        state_dir: ws.subdir("results"),
        netns_dir: ws.subdir("netns"),
        timeout: Duration::from_secs(10),
        mtu_policy: MtuPolicy::Disabled,
        sysfs_net_dir: ws.subdir("sysfs"),
    });

    let cfg = NetworkConfigList::from_json_str(
        r#"{
            "cniVersion": "1.1.0",
            "name": "order-net",
            "plugins": [
                { "type": "order-a" },
                { "type": "order-b" }
            ]
        }"#,
        true,
    )
    .unwrap();

    let cid = derive_sandbox_container_id("pod-order", 0);
    let att = Attachment::new(&cid, "/run/netns/fake");

    rt.add(&cfg, &att).unwrap();
    rt.check(&cfg, &att).unwrap();
    rt.status(&cfg).unwrap();
    rt.gc(&cfg, &[ValidAttachment { container_id: cid.clone(), ifname: "eth0".to_string() }])
        .unwrap();
    rt.del(&cfg, &att).unwrap();

    let lines: Vec<String> =
        fs::read_to_string(&trace_file).unwrap().lines().map(str::to_string).collect();
    assert_eq!(
        lines,
        vec![
            // ADD forward (prevResult threaded to plugin 1)
            "order-a:ADD:prev=0:va=0",
            "order-b:ADD:prev=1:va=0",
            // CHECK forward (both receive cached prevResult)
            "order-a:CHECK:prev=1:va=0",
            "order-b:CHECK:prev=1:va=0",
            // STATUS forward
            "order-a:STATUS:prev=0:va=0",
            "order-b:STATUS:prev=0:va=0",
            // GC reverse with cni.dev/valid-attachments
            "order-b:GC:prev=0:va=1",
            "order-a:GC:prev=0:va=1",
            // DEL STRICT REVERSE (order-b BEFORE order-a, both receive cached prevResult)
            "order-b:DEL:prev=1:va=0",
            "order-a:DEL:prev=1:va=0",
        ]
    );

    // Now test rollback on failure in plugin 2: must run DEL on order-fail then order-a!
    fs::write(&trace_file, "").unwrap();
    let fail_cfg = NetworkConfigList::from_json_str(
        r#"{
            "cniVersion": "1.1.0",
            "name": "order-fail-net",
            "plugins": [
                { "type": "order-a" },
                { "type": "order-fail" }
            ]
        }"#,
        true,
    )
    .unwrap();

    let err = rt.add(&fail_cfg, &att).unwrap_err();
    let perr = err.plugin_error().expect("must decode structured CNI plugin error");
    assert_eq!(perr.code, 101);
    assert_eq!(perr.msg, "simulated plugin failure");
    assert_eq!(perr.details, "injected");

    let rollback_lines: Vec<String> =
        fs::read_to_string(&trace_file).unwrap().lines().map(str::to_string).collect();
    assert_eq!(
        rollback_lines,
        vec![
            "order-a:ADD:prev=0:va=0",
            "order-fail:ADD:prev=1:va=0",
            "order-fail:DEL:prev=1:va=0",
            "order-a:DEL:prev=1:va=0",
        ]
    );
    assert!(rt.journal().list_pending().unwrap().is_empty());
}

#[test]
fn crash_between_add_and_journal_commit_reclaims_host_local_ipam_zero_leaks() {
    // Exit Criterion 2:
    // Use a 1-IP host-local IPAM pool so any leak immediately exhausts the pool!
    let ws = TempWorkspace::new("crash-recovery");
    let ipam_dir = ws.subdir("ipam");
    let empty_sysfs = ws.subdir("sysfs");
    let rt = make_runtime(&ws, MtuPolicy::Disabled, empty_sysfs);

    let cfg = NetworkConfigList::from_json_str(
        &format!(
            r#"{{
                "cniVersion": "1.1.0",
                "name": "rk-crash-pool",
                "plugins": [
                    {{
                        "type": "ptp",
                        "ipam": {{
                            "type": "host-local",
                            "dataDir": "{ipam}",
                            "ranges": [[
                                {{
                                    "subnet": "10.244.99.0/24",
                                    "rangeStart": "10.244.99.10",
                                    "rangeEnd": "10.244.99.10",
                                    "gateway": "10.244.99.1"
                                }}
                            ]],
                            "routes": [{{ "dst": "0.0.0.0/0" }}]
                        }}
                    }}
                ]
            }}"#,
            ipam = ipam_dir.display()
        ),
        true,
    )
    .unwrap();

    let ns1 = rt.netns().create("rk-crash-sb1").unwrap();
    let ns2 = rt.netns().create("rk-crash-sb2").unwrap();
    let cid1 = derive_sandbox_container_id("pod-crash-1", 0);
    let cid2 = derive_sandbox_container_id("pod-crash-2", 0);
    let att1 = Attachment::new(&cid1, &ns1.path).with_ifname("eth0");
    let att2 = Attachment::new(&cid2, &ns2.path).with_ifname("eth0");

    // 1. Inject crash AFTER real `ptp` + `host-local` ADD succeeded and BEFORE journal commit!
    let crash_err = rt
        .add_with_failpoint(&cfg, &att1, FailPoint::AfterAddBeforeCommit)
        .unwrap_err();
    assert!(matches!(
        crash_err.kind(),
        CniErrorKind::SimulatedCrash { point: "AfterAddBeforeCommit" }
    ));

    // Confirm write-ahead `.pending` exists on disk, committed record does NOT exist,
    // AND real `host-local` IPAM holds the single IP `10.244.99.10`!
    assert!(rt.journal().load_pending(&cfg.name, &cid1, "eth0").unwrap().is_some());
    assert!(rt.journal().load_committed(&cfg.name, &cid1, "eth0").unwrap().is_none());
    let ip_file = ipam_dir.join("rk-crash-pool").join("10.244.99.10");
    assert!(ip_file.exists(), "host-local IPAM must have allocated 10.244.99.10 before crash");

    // Prove the 1-IP pool is currently exhausted before crash recovery runs.
    let exhausted_err = rt.add(&cfg, &att2).unwrap_err();
    assert!(
        exhausted_err.plugin_error().is_some(),
        "second ADD before recovery must fail due to IPAM pool exhaustion, got: {exhausted_err}"
    );

    // 2. Simulate process restart: instantiate a brand-new CniRuntime on the same state_dir
    //    and run `recover_pending()`.
    let restarted = CniRuntime::new(rt.config().clone());
    let report = restarted.recover_pending().expect("crash recovery must succeed");
    assert_eq!(report.reclaimed, vec![att1.to_valid_attachment()]);
    assert!(report.failed.is_empty());

    // 3. Prove ZERO IP leak: `10.244.99.10` is reclaimed from host-local IPAM,
    //    no pending records remain, and a new sandbox immediately allocates `10.244.99.10`!
    assert!(!ip_file.exists(), "host-local IPAM file must be reclaimed by crash recovery");
    assert!(restarted.journal().list_pending().unwrap().is_empty());

    let res2 = restarted
        .add(&cfg, &att2)
        .expect("ADD after crash recovery must immediately reuse reclaimed IP");
    assert_eq!(res2.pod_ips("eth0", false), vec!["10.244.99.10".parse::<IpAddr>().unwrap()]);

    restarted.del(&cfg, &att2).unwrap();
    assert!(!ip_file.exists());
    restarted.netns().delete(&ns1.path).unwrap();
    restarted.netns().delete(&ns2.path).unwrap();
}

#[test]
fn tailscale0_auto_mtu_clamp_1280_per_route_rtax_mtu_and_reject_flannel_host_gw() {
    // Exit Criterion 3:
    // 1. Detect tailscale0 L3 TUN (ARPHRD_NONE = 65534, mtu = 1280).
    // 2. Reject flannel host-gw over L3 TUN tailscale0.
    // 3. Auto-clamp pod default route to RTAX_MTU=1280 via NETLINK_ROUTE while
    //    keeping pod veth device MTU at 1500+GSO/GRO (ADR-023)!
    // 4. Also verify PluginConfigMtu mode clamps the pod veth device MTU itself to 1280.
    let ws = TempWorkspace::new("tailscale-mtu");
    let sysfs = ws.subdir("sysfs");
    let ts_dir = sysfs.join("tailscale0");
    fs::create_dir_all(&ts_dir).unwrap();
    fs::write(ts_dir.join("mtu"), "1280\n").unwrap();
    fs::write(ts_dir.join("type"), "65534\n").unwrap();

    let ipam_dir = ws.subdir("ipam");
    let rt = make_runtime(
        &ws,
        MtuPolicy::Auto {
            underlay_iface: None,
            encap: EncapOverhead::None,
            mode: MtuClampMode::PerRouteRtaxMtu,
        },
        sysfs.clone(),
    );

    let plan = rt.resolve_mtu_plan().unwrap();
    assert_eq!(plan.clamp_mtu, Some(1280));
    assert!(plan.underlay.as_ref().unwrap().is_l3_tun);

    // Reject flannel host-gw over L3 TUN tailscale0.
    let ns_reject = rt.netns().create("rk-ts-reject").unwrap();
    let flannel_host_gw = NetworkConfigList::from_json_str(
        r#"{
            "cniVersion": "1.0.0",
            "name": "cbr0",
            "plugins": [
                { "type": "flannel", "backend": { "type": "host-gw" } }
            ]
        }"#,
        true,
    )
    .unwrap();
    let reject_att = Attachment::new(derive_sandbox_container_id("pod-flannel", 0), &ns_reject.path);
    let reject_err = rt.add(&flannel_host_gw, &reject_att).unwrap_err();
    assert!(
        matches!(reject_err.kind(), CniErrorKind::IncompatibleUnderlay { .. }),
        "flannel host-gw over tailscale0 must be rejected, got: {reject_err}"
    );
    rt.netns().delete(&ns_reject.path).unwrap();

    // Real ptp + host-local ADD with default route -> verify kernel RTAX_MTU=1280 AND veth MTU=1500!
    let ptp_cfg = NetworkConfigList::from_json_str(
        &format!(
            r#"{{
                "cniVersion": "1.1.0",
                "name": "rk-ts-ptp",
                "plugins": [
                    {{
                        "type": "ptp",
                        "ipam": {{
                            "type": "host-local",
                            "dataDir": "{ipam}",
                            "ranges": [[
                                {{
                                    "subnet": "10.245.0.0/24",
                                    "rangeStart": "10.245.0.10",
                                    "rangeEnd": "10.245.0.20"
                                }}
                            ]],
                            "routes": [{{ "dst": "0.0.0.0/0" }}]
                        }}
                    }}
                ]
            }}"#,
            ipam = ipam_dir.display()
        ),
        true,
    )
    .unwrap();

    let ns1 = rt.netns().create("rk-ts-rtax").unwrap();
    let cid1 = derive_sandbox_container_id("pod-ts-rtax", 0);
    let att1 = Attachment::new(&cid1, &ns1.path).with_ifname("eth0");

    let res1 = rt.add(&ptp_cfg, &att1).expect("ptp ADD with tailscale0 RTAX_MTU clamp must succeed");
    assert_eq!(res1.routes.first().and_then(|r| r.mtu), Some(1280));

    // Read actual kernel routes inside the pod netns via pure-Rust NETLINK_ROUTE!
    let routes = list_routes_in_netns(&ns1.path).unwrap();
    let default_route = routes
        .iter()
        .find(|r| r.family == 2 && r.dst_len == 0)
        .expect("default IPv4 route must exist in pod netns");
    assert_eq!(
        default_route.mtu,
        Some(1280),
        "kernel default route inside pod netns must have RTAX_MTU=1280"
    );

    // ADR-023: pod veth device MTU remains 1500 to preserve intra-node GSO/GRO!
    let eth0_info = get_link_info_in_netns(&ns1.path, "eth0")
        .unwrap()
        .expect("eth0 must exist inside pod netns");
    assert_eq!(eth0_info.mtu, Some(1500), "ADR-023: pod veth MTU must stay 1500 while RTAX_MTU=1280");

    rt.del(&ptp_cfg, &att1).unwrap();
    rt.netns().delete(&ns1.path).unwrap();

    // Also verify PluginConfigMtu mode clamps pod eth0 device MTU directly to 1280!
    let rt_dev = make_runtime(
        &ws,
        MtuPolicy::Auto {
            underlay_iface: None,
            encap: EncapOverhead::None,
            mode: MtuClampMode::PluginConfigMtu,
        },
        sysfs,
    );
    let ns2 = rt_dev.netns().create("rk-ts-devmtu").unwrap();
    let cid2 = derive_sandbox_container_id("pod-ts-devmtu", 0);
    let att2 = Attachment::new(&cid2, &ns2.path).with_ifname("eth0");

    rt_dev.add(&ptp_cfg, &att2).expect("ptp ADD with PluginConfigMtu must succeed");
    let eth0_clamped = get_link_info_in_netns(&ns2.path, "eth0")
        .unwrap()
        .expect("eth0 must exist inside pod netns");
    assert_eq!(eth0_clamped.mtu, Some(1280), "PluginConfigMtu mode must clamp pod eth0 MTU to 1280");

    rt_dev.del(&ptp_cfg, &att2).unwrap();
    rt_dev.netns().delete(&ns2.path).unwrap();
}
