//! End-to-end integration tests for `rk-cni` executing real stock CNI 1.0/1.1
//! plugins in `/opt/cni/bin` (`bridge`, `ptp`, `host-local`, `loopback`,
//! `portmap`) against real `nsfs`-pinned Linux network namespaces.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stderr,
    clippy::too_many_lines
)]

use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rk_cni::{
    Attachment, CniErrorKind, CniResult, CniRuntime, CniRuntimeConfig, EncapOverhead, FailPoint,
    JournalEntry, JournalRecordScan, JournalState, MtuClampMode, MtuPolicy, NetnsManager,
    NetworkConfigList, PodArgs, PortMapping, RuntimeConfigInput, ValidAttachment,
    derive_sandbox_container_id, get_link_info_in_netns, list_routes_in_netns,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn env_truthy(key: &str) -> bool {
    std::env::var_os(key).is_some_and(|v| !v.is_empty() && v != "0")
}

fn netns_create_supported() -> &'static Result<(), String> {
    static PROBE: OnceLock<Result<(), String>> = OnceLock::new();
    PROBE.get_or_init(|| {
        let ws = TempWorkspace::new("netns-probe");
        let mgr = NetnsManager::new(ws.subdir("netns"));
        match mgr.create("rk-probe") {
            Ok(ns) => {
                drop(mgr.delete(&ns.path));
                Ok(())
            }
            Err(err) => Err(format!(
                "cannot create/pin Linux netns (requires root / CAP_SYS_ADMIN): {err}"
            )),
        }
    })
}

/// Gate tests that require privileged Linux netns creation (`unshare(CLONE_NEWNET)` +
/// bind-mount) and stock CNI plugin binaries under `/opt/cni/bin`.
///
/// Mirrors `rk-mount` (`RK_REQUIRE_PRIVILEGED=1`) and `rk-stream`
/// (`RK_STREAM_REQUIRE_GO=1`):
/// - When `RK_CNI_REQUIRE_E2E=1` or `RK_REQUIRE_PRIVILEGED=1` is set (Tier-2 /
///   privileged CI), missing plugins or insufficient privileges FAIL loudly.
/// - Otherwise (unprivileged Tier-1 runners), prints a clear diagnostic message
///   and returns `false` so the test skips cleanly while all unprivileged tests
///   continue to execute.
fn require_privileged_cni(test_name: &str, required_plugins: &[&str]) -> bool {
    let required = env_truthy("RK_CNI_REQUIRE_E2E") || env_truthy("RK_REQUIRE_PRIVILEGED");
    let mut reasons = Vec::new();

    if let Err(reason) = netns_create_supported() {
        reasons.push(reason.clone());
    }

    let missing_plugins: Vec<&str> = required_plugins
        .iter()
        .copied()
        .filter(|plugin| {
            let path = Path::new("/opt/cni/bin").join(plugin);
            !fs::metadata(&path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        })
        .collect();
    if !missing_plugins.is_empty() {
        reasons.push(format!(
            "missing executable stock CNI plugin(s) in /opt/cni/bin: {}",
            missing_plugins.join(", ")
        ));
    }

    if reasons.is_empty() {
        return true;
    }

    let detail = reasons.join("; ");
    assert!(
        !required,
        "{test_name}: RK_CNI_REQUIRE_E2E / RK_REQUIRE_PRIVILEGED is set, but prerequisites are unavailable: {detail}"
    );
    eprintln!(
        "SKIP {test_name}: {detail} (set RK_CNI_REQUIRE_E2E=1 or RK_REQUIRE_PRIVILEGED=1 to fail instead of skipping)"
    );
    false
}

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "rk-cni-e2e-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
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
        drop(fs::remove_dir_all(&self.root));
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
        flannel_net_conf_path: ws.root.join("flannel-net-conf.json"),
    })
}

fn write_executable(path: &Path, script: &str) {
    fs::write(path, script).unwrap();
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).unwrap();
}

/// An unprivileged stand-in for a LIVE pinned netns at `path` (inside the
/// test's own workspace): a symlink to `/proc/self/ns/net`, which `statfs`
/// follows to `nsfs`, so `DEL` passes `path` verbatim as `CNI_NETNS`
/// ([`rk_cni::DelNetns::Namespace`]). A plain empty file would be a
/// DETACHED pin and be omitted.
fn live_netns_standin(path: &Path) {
    std::os::unix::fs::symlink("/proc/self/ns/net", path).unwrap();
    assert_eq!(
        rk_cni::classify_del_netns(path),
        rk_cni::DelNetns::Namespace
    );
}

#[test]
fn real_cni_1_1_bridge_host_local_portmap_lifecycle() {
    if !require_privileged_cni(
        "real_cni_1_1_bridge_host_local_portmap_lifecycle",
        &["bridge", "host-local", "portmap"],
    ) {
        return;
    }
    let ws = TempWorkspace::new("bridge-portmap");
    let ipam_dir = ws.subdir("ipam");
    let empty_sysfs = ws.subdir("sysfs");
    let rt = make_runtime(&ws, MtuPolicy::Disabled, empty_sysfs);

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
    rt.status(&cfg)
        .expect("CNI 1.1.0 STATUS on bridge + portmap should succeed");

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

    let result = rt
        .add(&cfg, &att)
        .expect("CNI ADD on bridge + portmap should succeed");
    let pod_ips = result.pod_ips("eth0", false);
    assert_eq!(pod_ips.len(), 1);
    assert_eq!(pod_ips[0], "10.241.0.10".parse::<IpAddr>().unwrap());

    // Committed journal must exist; pending file must be gone.
    assert!(
        rt.journal()
            .load_committed(&cfg.name, &cid, "eth0")
            .unwrap()
            .is_some()
    );
    assert!(
        rt.journal()
            .load_pending(&cfg.name, &cid, "eth0")
            .unwrap()
            .is_none()
    );

    // 4. Simulate node-agent restart: construct a fresh CniRuntime on the same state_dir
    //    and run CHECK + GC + DEL using the persisted prevResult!
    let restarted = CniRuntime::new(rt.config().clone());
    restarted
        .check(&cfg, &att)
        .expect("CNI CHECK after restart should succeed");

    // 5. CNI 1.1.0 GC with the active attachment present must keep it valid.
    let live = vec![att.to_valid_attachment()];
    restarted
        .gc(&cfg, &live)
        .expect("CNI 1.1.0 GC with live attachment should succeed");
    assert!(
        restarted
            .journal()
            .load_committed(&cfg.name, &cid, "eth0")
            .unwrap()
            .is_some()
    );

    // 6. Strict reverse DEL (portmap -> bridge -> host-local).
    restarted
        .del(&cfg, &att)
        .expect("CNI DEL on bridge + portmap should succeed");
    assert!(
        restarted
            .journal()
            .load_committed(&cfg.name, &cid, "eth0")
            .unwrap()
            .is_none()
    );

    // Verify host-local IPAM released 10.241.0.10.
    let ip_file = ipam_dir.join("rk-bridge-test").join("10.241.0.10");
    assert!(
        !ip_file.exists(),
        "host-local IP file must be removed after DEL"
    );

    // 7. DEL is idempotent even when netns is already deleted/empty.
    restarted.netns().delete(&ns.path).unwrap();
    assert!(!ns.path.exists());
    let att_empty_ns = Attachment::new(&cid, PathBuf::new()).with_ifname("eth0");
    restarted
        .del(&cfg, &att_empty_ns)
        .expect("idempotent DEL with empty netns should succeed");
}

#[test]
fn real_cni_1_0_ptp_and_loopback_lifecycle() {
    if !require_privileged_cni(
        "real_cni_1_0_ptp_and_loopback_lifecycle",
        &["ptp", "host-local", "loopback"],
    ) {
        return;
    }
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
    rt.add(&lo_cfg, &lo_att)
        .expect("loopback ADD should succeed");
    rt.check(&lo_cfg, &lo_att)
        .expect("loopback CHECK should succeed");

    // ptp + host-local ADD + CHECK + DEL.
    let ptp_att = Attachment::new(&cid, &ns.path).with_ifname("eth0");
    let ptp_res = rt.add(&ptp_cfg, &ptp_att).expect("ptp ADD should succeed");
    let ips = ptp_res.pod_ips("eth0", false);
    assert_eq!(ips, vec!["10.242.0.5".parse::<IpAddr>().unwrap()]);

    rt.check(&ptp_cfg, &ptp_att)
        .expect("ptp CHECK should succeed");
    rt.del(&ptp_cfg, &ptp_att).expect("ptp DEL should succeed");
    rt.del(&lo_cfg, &lo_att)
        .expect("loopback DEL should succeed");

    // Verify CNI 1.0.0 rejects STATUS/GC cleanly with UnsupportedVersion.
    let status_err = rt.status(&ptp_cfg).unwrap_err();
    assert!(matches!(
        status_err.kind(),
        CniErrorKind::UnsupportedVersion { .. }
    ));
    let gc_err = rt.gc(&ptp_cfg, &[]).unwrap_err();
    assert!(matches!(
        gc_err.kind(),
        CniErrorKind::UnsupportedVersion { .. }
    ));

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
HAS_ATT=0
echo "$STDIN" | grep -q '"prevResult"' && HAS_PREV=1 || true
echo "$STDIN" | grep -q '"cni.dev/valid-attachments"' && HAS_VA=1 || true
echo "$STDIN" | grep -q '"cni.dev/attachments"' && HAS_ATT=1 || true
echo "{name}:$CNI_COMMAND:prev=$HAS_PREV:va=$HAS_VA:att=$HAS_ATT" >> "{trace}"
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

    write_executable(
        &bin_dir.join("order-a"),
        &make_trace_plugin("order-a", false),
    );
    write_executable(
        &bin_dir.join("order-b"),
        &make_trace_plugin("order-b", false),
    );
    write_executable(
        &bin_dir.join("order-fail"),
        &make_trace_plugin("order-fail", true),
    );

    let rt = CniRuntime::new(CniRuntimeConfig {
        conf_dir: ws.subdir("net.d"),
        bin_dirs: vec![bin_dir],
        state_dir: ws.subdir("results"),
        netns_dir: ws.subdir("netns"),
        timeout: Duration::from_secs(10),
        mtu_policy: MtuPolicy::Disabled,
        sysfs_net_dir: ws.subdir("sysfs"),
        flannel_net_conf_path: ws.root.join("flannel-net-conf.json"),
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
    rt.gc(
        &cfg,
        &[ValidAttachment {
            container_id: cid,
            ifname: "eth0".to_string(),
        }],
    )
    .unwrap();
    rt.del(&cfg, &att).unwrap();

    let lines: Vec<String> = fs::read_to_string(&trace_file)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        lines,
        vec![
            // ADD forward (prevResult threaded to plugin 1)
            "order-a:ADD:prev=0:va=0:att=0",
            "order-b:ADD:prev=1:va=0:att=0",
            // CHECK forward (both receive cached prevResult)
            "order-a:CHECK:prev=1:va=0:att=0",
            "order-b:CHECK:prev=1:va=0:att=0",
            // STATUS forward
            "order-a:STATUS:prev=0:va=0:att=0",
            "order-b:STATUS:prev=0:va=0:att=0",
            // GC configuration (forward) order with BOTH cni.dev/valid-attachments & cni.dev/attachments
            "order-a:GC:prev=0:va=1:att=1",
            "order-b:GC:prev=0:va=1:att=1",
            // DEL STRICT REVERSE (order-b BEFORE order-a, both receive cached prevResult)
            "order-b:DEL:prev=1:va=0:att=0",
            "order-a:DEL:prev=1:va=0:att=0",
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
    let perr = err
        .plugin_error()
        .expect("must decode structured CNI plugin error");
    assert_eq!(perr.code, 101);
    assert_eq!(perr.msg, "simulated plugin failure");
    assert_eq!(perr.details, "injected");

    let rollback_lines: Vec<String> = fs::read_to_string(&trace_file)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        rollback_lines,
        vec![
            "order-a:ADD:prev=0:va=0:att=0",
            "order-fail:ADD:prev=1:va=0:att=0",
            "order-fail:DEL:prev=1:va=0:att=0",
            "order-a:DEL:prev=1:va=0:att=0",
        ]
    );
    assert!(rt.journal().list_pending().unwrap().is_empty());
}

#[test]
fn crash_between_add_and_journal_commit_reclaims_host_local_ipam_zero_leaks() {
    if !require_privileged_cni(
        "crash_between_add_and_journal_commit_reclaims_host_local_ipam_zero_leaks",
        &["ptp", "host-local"],
    ) {
        return;
    }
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
        CniErrorKind::SimulatedCrash {
            point: "AfterAddBeforeCommit"
        }
    ));

    // Confirm write-ahead `.pending` exists on disk, committed record does NOT exist,
    // AND real `host-local` IPAM holds the single IP `10.244.99.10`!
    assert!(
        rt.journal()
            .load_pending(&cfg.name, &cid1, "eth0")
            .unwrap()
            .is_some()
    );
    assert!(
        rt.journal()
            .load_committed(&cfg.name, &cid1, "eth0")
            .unwrap()
            .is_none()
    );
    let ip_file = ipam_dir.join("rk-crash-pool").join("10.244.99.10");
    assert!(
        ip_file.exists(),
        "host-local IPAM must have allocated 10.244.99.10 before crash"
    );

    // Prove the 1-IP pool is currently exhausted before crash recovery runs.
    let exhausted_err = rt.add(&cfg, &att2).unwrap_err();
    assert!(
        exhausted_err.plugin_error().is_some(),
        "second ADD before recovery must fail due to IPAM pool exhaustion, got: {exhausted_err}"
    );

    // 2. Simulate process restart: instantiate a brand-new CniRuntime on the same state_dir
    //    and run `recover_pending()`.
    let restarted = CniRuntime::new(rt.config().clone());
    let report = restarted
        .recover_pending()
        .expect("crash recovery must succeed");
    assert_eq!(report.reclaimed, vec![att1.to_valid_attachment()]);
    assert!(report.failed.is_empty());

    // 3. Prove ZERO IP leak: `10.244.99.10` is reclaimed from host-local IPAM,
    //    no pending records remain, and a new sandbox immediately allocates `10.244.99.10`!
    assert!(
        !ip_file.exists(),
        "host-local IPAM file must be reclaimed by crash recovery"
    );
    assert!(restarted.journal().list_pending().unwrap().is_empty());

    let res2 = restarted
        .add(&cfg, &att2)
        .expect("ADD after crash recovery must immediately reuse reclaimed IP");
    assert_eq!(
        res2.pod_ips("eth0", false),
        vec!["10.244.99.10".parse::<IpAddr>().unwrap()]
    );

    restarted.del(&cfg, &att2).unwrap();
    assert!(!ip_file.exists());
    restarted.netns().delete(&ns1.path).unwrap();
    restarted.netns().delete(&ns2.path).unwrap();
}

#[test]
fn tailscale0_auto_mtu_clamp_1280_per_route_rtax_mtu_and_reject_flannel_host_gw() {
    if !require_privileged_cni(
        "tailscale0_auto_mtu_clamp_1280_per_route_rtax_mtu_and_reject_flannel_host_gw",
        &["ptp", "host-local"],
    ) {
        return;
    }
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
    let reject_att = Attachment::new(
        derive_sandbox_container_id("pod-flannel", 0),
        &ns_reject.path,
    );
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

    let res1 = rt
        .add(&ptp_cfg, &att1)
        .expect("ptp ADD with tailscale0 RTAX_MTU clamp must succeed");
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
    assert_eq!(
        eth0_info.mtu,
        Some(1500),
        "ADR-023: pod veth MTU must stay 1500 while RTAX_MTU=1280"
    );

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

    rt_dev
        .add(&ptp_cfg, &att2)
        .expect("ptp ADD with PluginConfigMtu must succeed");
    let eth0_clamped = get_link_info_in_netns(&ns2.path, "eth0")
        .unwrap()
        .expect("eth0 must exist inside pod netns");
    assert_eq!(
        eth0_clamped.mtu,
        Some(1280),
        "PluginConfigMtu mode must clamp pod eth0 MTU to 1280"
    );

    rt_dev.del(&ptp_cfg, &att2).unwrap();
    rt_dev.netns().delete(&ns2.path).unwrap();
}

#[test]
fn tailscale0_auto_mtu_clamp_leaves_ptp_1230_routes_untouched() {
    if !require_privileged_cni(
        "tailscale0_auto_mtu_clamp_leaves_ptp_1230_routes_untouched",
        &["ptp", "host-local"],
    ) {
        return;
    }
    let ws = TempWorkspace::new("tailscale-mtu-1230");
    let sysfs = ws.subdir("sysfs");
    let ts_dir = sysfs.join("tailscale0");
    fs::create_dir_all(&ts_dir).unwrap();
    fs::write(ts_dir.join("mtu"), "1280\n").unwrap();
    fs::write(ts_dir.join("type"), "65534\n").unwrap();

    let ipam_dir = ws.subdir("ipam");
    let rt = make_runtime(&ws, MtuPolicy::default(), sysfs);
    let ptp_cfg = NetworkConfigList::from_json_str(
        &format!(
            r#"{{
                "cniVersion": "1.0.0",
                "name": "rk-ts-ptp-1230",
                "plugins": [
                    {{
                        "type": "ptp",
                        "mtu": 1230,
                        "ipam": {{
                            "type": "host-local",
                            "dataDir": "{ipam}",
                            "ranges": [[
                                {{
                                    "subnet": "10.246.0.0/24",
                                    "rangeStart": "10.246.0.10",
                                    "rangeEnd": "10.246.0.20"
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

    let ns = rt.netns().create("rk-ts-1230").unwrap();
    let cid = derive_sandbox_container_id("pod-ts-1230", 0);
    let att = Attachment::new(&cid, &ns.path).with_ifname("eth0");

    let res = rt
        .add(&ptp_cfg, &att)
        .expect("ptp 1230 ADD with tailscale0 must succeed");
    assert!(
        res.routes.iter().all(|r| r.mtu.is_none_or(|m| m <= 1230)),
        "CniResult routes must not be raised to 1280: {:?}",
        res.routes
    );

    let routes = list_routes_in_netns(&ns.path).unwrap();
    for route in routes
        .iter()
        .filter(|r| r.family == 2 && (r.dst_len == 0 || r.gateway.is_some()))
    {
        assert_eq!(
            route.mtu, None,
            "ptp 1230 routed route must inherit eth0 MTU instead of getting RTAX_MTU=1280: {route:?}"
        );
    }

    let eth0_info = get_link_info_in_netns(&ns.path, "eth0")
        .unwrap()
        .expect("eth0 must exist");
    assert_eq!(eth0_info.mtu, Some(1230));

    rt.del(&ptp_cfg, &att).unwrap();
    rt.netns().delete(&ns.path).unwrap();
}

/// Real-kernel netlink regression test using an unprivileged `unshare -Urn`
/// namespace (no root or `/opt/cni/bin` required): verifies `CniRuntime::add`
/// under `MtuPolicy::default()` (`tailscale0` MTU 1280) never raises routes on
/// a 1230-MTU `eth0` to `RTAX_MTU=1280`, preserves explicit lower route MTUs
/// and sibling metrics, lowers explicit `RTAX_MTU > min(max, oif)` to `1230`,
/// still clamps a 1500-MTU interface to `1280`, and mirrors only actually
/// clamped routes into `CniResult` and the committed journal.
#[test]
fn clamp_routes_mtu_respects_egress_link_mtu_in_userns() {
    use std::net::{IpAddr, Ipv4Addr};
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    const INNER_ENV: &str = "RK_CNI_TEST_MTU_USERNS_INNER";
    if std::env::var_os(INNER_ENV).is_none() {
        // Prefer plain `unshare -n` when already privileged so `execve` keeps
        // DAC_OVERRIDE on test binaries owned by another UID (e.g. `sudo` in CI);
        // otherwise fall back to an unprivileged user+net namespace (`-Urn`).
        let mut selected_flag = None;
        let mut last_err = String::new();
        for flag in ["-n", "-Urn"] {
            match Command::new("unshare")
                .args([flag, "sh", "-c", "command -v ip >/dev/null"])
                .output()
            {
                Ok(out) if out.status.success() => {
                    selected_flag = Some(flag);
                    break;
                }
                Ok(out) => {
                    last_err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                }
                Err(e) => {
                    eprintln!(
                        "SKIP clamp_routes_mtu_respects_egress_link_mtu_in_userns: cannot spawn unshare ({e})"
                    );
                    return;
                }
            }
        }
        let Some(flag) = selected_flag else {
            eprintln!(
                "SKIP clamp_routes_mtu_respects_egress_link_mtu_in_userns: unshare / ip unavailable ({last_err})"
            );
            return;
        };
        let exe = std::env::current_exe().expect("current_exe");
        let out = Command::new("unshare")
            .arg(flag)
            .arg(&exe)
            .args([
                "--exact",
                "clamp_routes_mtu_respects_egress_link_mtu_in_userns",
                "--nocapture",
            ])
            .env(INNER_ENV, "1")
            .output()
            .expect("re-exec under unshare");
        assert!(
            out.status.success(),
            "inner userns test failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }

    let run_ip = |args: &[&str]| {
        let out = Command::new("ip").args(args).output().expect("run ip");
        assert!(
            out.status.success(),
            "ip {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    // Match the real ptp + rk.vxlan pod topology (eth0 mtu 1230, peer /32, /24 + default via gw)
    // alongside a 1500-MTU interface (eth1) and explicit route MTUs / sibling metrics.
    run_ip(&[
        "link", "add", "eth0", "mtu", "1230", "type", "veth", "peer", "name", "host0", "mtu",
        "1230",
    ]);
    run_ip(&["link", "set", "eth0", "up"]);
    run_ip(&["link", "set", "host0", "up"]);
    run_ip(&[
        "addr",
        "add",
        "10.42.1.2/32",
        "peer",
        "10.42.1.1/32",
        "dev",
        "eth0",
    ]);
    run_ip(&[
        "route",
        "add",
        "10.42.1.0/24",
        "via",
        "10.42.1.1",
        "dev",
        "eth0",
        "src",
        "10.42.1.2",
    ]);
    run_ip(&["route", "add", "default", "via", "10.42.1.1", "dev", "eth0"]);
    run_ip(&[
        "route",
        "add",
        "10.99.1.0/24",
        "via",
        "10.42.1.1",
        "dev",
        "eth0",
        "mtu",
        "1200",
    ]);
    run_ip(&[
        "route",
        "add",
        "10.99.2.0/24",
        "via",
        "10.42.1.1",
        "dev",
        "eth0",
        "mtu",
        "1280",
        "advmss",
        "1100",
    ]);

    run_ip(&[
        "link", "add", "eth1", "mtu", "1500", "type", "veth", "peer", "name", "host1", "mtu",
        "1500",
    ]);
    run_ip(&["link", "set", "eth1", "up"]);
    run_ip(&["link", "set", "host1", "up"]);
    run_ip(&["addr", "add", "10.50.0.2/24", "dev", "eth1"]);
    run_ip(&[
        "route",
        "add",
        "10.99.3.0/24",
        "via",
        "10.50.0.1",
        "dev",
        "eth1",
    ]);
    run_ip(&[
        "route",
        "add",
        "10.99.4.0/24",
        "via",
        "10.50.0.1",
        "dev",
        "eth1",
        "mtu",
        "1180",
    ]);

    let ws = TempWorkspace::new("mtu-userns");
    let sysfs = ws.subdir("sysfs");
    let ts_dir = sysfs.join("tailscale0");
    fs::create_dir_all(&ts_dir).unwrap();
    fs::write(ts_dir.join("mtu"), "1280\n").unwrap();
    fs::write(ts_dir.join("type"), "65534\n").unwrap();

    let bin_dir = ws.subdir("bin");
    let plugin_path = bin_dir.join("mocknet");
    let plugin_script = r#"#!/bin/sh
case "$CNI_COMMAND" in
  VERSION)
    printf '{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}\n'
    ;;
  ADD)
    printf '{"cniVersion":"1.1.0","interfaces":[{"name":"eth0","sandbox":"%s"}],"ips":[{"interface":0,"address":"10.42.1.2/32","gateway":"10.42.1.1"}],"routes":[{"dst":"0.0.0.0/0","gw":"10.42.1.1"},{"dst":"10.99.1.0/24","gw":"10.42.1.1","mtu":1200},{"dst":"10.99.2.0/24","gw":"10.42.1.1","mtu":1280,"advmss":1100},{"dst":"10.99.3.0/24","gw":"10.50.0.1"},{"dst":"10.99.4.0/24","gw":"10.50.0.1","mtu":1180}]}\n' "$CNI_NETNS"
    ;;
  DEL)
    ;;
esac
"#;
    fs::write(&plugin_path, plugin_script).unwrap();
    fs::set_permissions(&plugin_path, fs::Permissions::from_mode(0o755)).unwrap();

    let cfg = NetworkConfigList::from_json_str(
        r#"{"cniVersion":"1.1.0","name":"mocknet","plugins":[{"type":"mocknet","mtu":1230}]}"#,
        true,
    )
    .unwrap();

    let rt = CniRuntime::new(CniRuntimeConfig {
        conf_dir: ws.subdir("net.d"),
        bin_dirs: vec![bin_dir],
        state_dir: ws.subdir("state"),
        netns_dir: ws.subdir("netns"),
        mtu_policy: MtuPolicy::default(),
        sysfs_net_dir: sysfs,
        ..CniRuntimeConfig::default()
    });
    let cid = derive_sandbox_container_id("pod-userns-mtu", 0);
    let att = Attachment::new(&cid, "/proc/self/ns/net").with_ifname("eth0");
    let res = rt.add(&cfg, &att).expect("mock CNI ADD");

    // 1. Verify kernel routes inside the namespace.
    let routes = list_routes_in_netns(std::path::Path::new("/proc/self/ns/net")).unwrap();
    let find_route = |dst: Option<Ipv4Addr>, len: u8| {
        routes
            .iter()
            .find(|r| r.family == 2 && r.dst_len == len && r.dst == dst.map(IpAddr::V4))
            .unwrap_or_else(|| panic!("missing route {dst:?}/{len} in {routes:?}"))
    };
    assert_eq!(
        find_route(None, 0).mtu,
        None,
        "default on 1230 eth0 stays unset"
    );
    assert_eq!(
        find_route(Some(Ipv4Addr::new(10, 42, 1, 0)), 24).mtu,
        None,
        "pod subnet route on 1230 eth0 stays unset"
    );
    assert_eq!(
        find_route(Some(Ipv4Addr::new(10, 99, 1, 0)), 24).mtu,
        Some(1200),
        "explicit lower route MTU 1200 preserved"
    );
    assert_eq!(
        find_route(Some(Ipv4Addr::new(10, 99, 2, 0)), 24).mtu,
        Some(1230),
        "explicit 1280 on 1230 eth0 clamped to 1230"
    );
    assert_eq!(
        find_route(Some(Ipv4Addr::new(10, 99, 3, 0)), 24).mtu,
        Some(1280),
        "unset route on 1500 eth1 still clamped to 1280"
    );
    assert_eq!(
        find_route(Some(Ipv4Addr::new(10, 99, 4, 0)), 24).mtu,
        Some(1180),
        "explicit lower route MTU 1180 on 1500 eth1 preserved"
    );

    let route_get = run_ip(&["route", "get", "10.43.0.1"]);
    assert!(
        !route_get.contains("mtu 1280"),
        "ip route get must not report mtu 1280: {route_get}"
    );
    let route_show_2 = run_ip(&["route", "show", "10.99.2.0/24"]);
    assert!(
        route_show_2.contains("mtu 1230") && route_show_2.contains("advmss 1100"),
        "10.99.2.0/24 must have mtu 1230 and preserve advmss 1100: {route_show_2}"
    );

    // 2. Verify returned CniResult and committed journal record match kernel.
    let expected_mtus = [None, Some(1200), Some(1230), Some(1280), Some(1180)];
    let got_mtus: Vec<Option<u32>> = res.routes.iter().map(|r| r.mtu).collect();
    assert_eq!(
        got_mtus, expected_mtus,
        "CniResult routes: {:?}",
        res.routes
    );
    assert_eq!(res.routes[2].advmss, Some(1100));

    let committed = rt
        .journal()
        .load_committed("mocknet", &cid, "eth0")
        .unwrap()
        .expect("committed record")
        .result
        .expect("cached result");
    let cached_mtus: Vec<Option<u32>> = committed.routes.iter().map(|r| r.mtu).collect();
    assert_eq!(cached_mtus, expected_mtus);
    assert_eq!(committed.routes[2].advmss, Some(1100));

    // 3. Verify PluginConfigMtu mode does not stamp route MTU into CniResult.
    let rt_plugin_only = CniRuntime::new(CniRuntimeConfig {
        conf_dir: ws.subdir("net2.d"),
        bin_dirs: vec![ws.root.join("bin")],
        state_dir: ws.subdir("state2"),
        netns_dir: ws.subdir("netns2"),
        mtu_policy: MtuPolicy::Fixed {
            mtu: 1280,
            mode: MtuClampMode::PluginConfigMtu,
        },
        sysfs_net_dir: ws.root.join("sysfs"),
        ..CniRuntimeConfig::default()
    });
    let cid2 = derive_sandbox_container_id("pod-userns-mtu-2", 0);
    let att2 = Attachment::new(&cid2, "/proc/self/ns/net").with_ifname("eth0");
    let res2 = rt_plugin_only
        .add(&cfg, &att2)
        .expect("PluginConfigMtu ADD");
    assert_eq!(
        res2.routes.iter().map(|r| r.mtu).collect::<Vec<_>>(),
        vec![None, Some(1200), Some(1280), None, Some(1180)]
    );
}

#[test]
fn gc_empty_after_netns_removal_reclaims_real_host_local_lease() {
    if !require_privileged_cni(
        "gc_empty_after_netns_removal_reclaims_real_host_local_lease",
        &["ptp", "host-local"],
    ) {
        return;
    }
    let ws = TempWorkspace::new("gc-reclaim");
    let ipam_dir = ws.subdir("ipam");
    let empty_sysfs = ws.subdir("sysfs");
    let rt = make_runtime(&ws, MtuPolicy::Disabled, empty_sysfs);

    let cfg = NetworkConfigList::from_json_str(
        &format!(
            r#"{{
                "cniVersion": "1.1.0",
                "name": "rk-gc-reclaim",
                "plugins": [
                    {{
                        "type": "ptp",
                        "ipam": {{
                            "type": "host-local",
                            "dataDir": "{ipam}",
                            "ranges": [[
                                {{
                                    "subnet": "10.246.1.0/24",
                                    "rangeStart": "10.246.1.10",
                                    "rangeEnd": "10.246.1.10",
                                    "gateway": "10.246.1.1"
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

    let ns1 = rt.netns().create("rk-gc-sb1").unwrap();
    let cid1 = derive_sandbox_container_id("pod-gc-1", 0);
    let att1 = Attachment::new(&cid1, &ns1.path).with_ifname("eth0");

    let res1 = rt.add(&cfg, &att1).expect("initial ADD must succeed");
    assert_eq!(
        res1.pod_ips("eth0", false),
        vec!["10.246.1.10".parse::<IpAddr>().unwrap()]
    );

    let ip_file = ipam_dir.join("rk-gc-reclaim").join("10.246.1.10");
    assert!(ip_file.exists(), "host-local lease must exist after ADD");
    assert!(
        rt.journal()
            .load_committed(&cfg.name, &cid1, "eth0")
            .unwrap()
            .is_some()
    );

    // Delete the netns WITHOUT calling DEL, simulating a vanished pod sandbox.
    rt.netns().delete(&ns1.path).unwrap();
    assert!(!ns1.path.exists());

    // Running GC with empty valid_attachments must run reverse DEL (omitting dead CNI_NETNS),
    // reclaim the real host-local IPAM lease, and remove the stale committed journal record!
    rt.gc(&cfg, &[])
        .expect("GC(&[]) must reclaim stale attachment and host-local lease");

    assert!(
        !ip_file.exists(),
        "host-local IP file must be reclaimed by GC(&[])"
    );
    assert!(
        rt.journal()
            .load_committed(&cfg.name, &cid1, "eth0")
            .unwrap()
            .is_none(),
        "stale committed journal entry must be pruned after successful GC DEL"
    );

    // Prove the 1-IP pool is immediately reusable.
    let ns2 = rt.netns().create("rk-gc-sb2").unwrap();
    let cid2 = derive_sandbox_container_id("pod-gc-2", 0);
    let att2 = Attachment::new(&cid2, &ns2.path).with_ifname("eth0");
    let res2 = rt
        .add(&cfg, &att2)
        .expect("ADD after GC must reuse reclaimed 10.246.1.10");
    assert_eq!(
        res2.pod_ips("eth0", false),
        vec!["10.246.1.10".parse::<IpAddr>().unwrap()]
    );

    rt.del(&cfg, &att2).unwrap();
    rt.netns().delete(&ns2.path).unwrap();
}

#[test]
fn network_name_with_dot_tmp_dot_recovers_pending_crash_record_cleanly() {
    if !require_privileged_cni(
        "network_name_with_dot_tmp_dot_recovers_pending_crash_record_cleanly",
        &["ptp", "host-local"],
    ) {
        return;
    }
    let ws = TempWorkspace::new("review-tmp-net");
    let ipam_dir = ws.subdir("ipam");
    let empty_sysfs = ws.subdir("sysfs");
    let rt = make_runtime(&ws, MtuPolicy::Disabled, empty_sysfs);

    let cfg = NetworkConfigList::from_json_str(
        &format!(
            r#"{{
                "cniVersion": "1.1.0",
                "name": "review.tmp.net",
                "plugins": [
                    {{
                        "type": "ptp",
                        "ipam": {{
                            "type": "host-local",
                            "dataDir": "{ipam}",
                            "ranges": [[
                                {{
                                    "subnet": "10.246.2.0/24",
                                    "rangeStart": "10.246.2.10",
                                    "rangeEnd": "10.246.2.10",
                                    "gateway": "10.246.2.1"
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

    let ns = rt.netns().create("rk-dottmp-sb").unwrap();
    let cid = derive_sandbox_container_id("pod-dottmp", 0);
    let att = Attachment::new(&cid, &ns.path).with_ifname("eth0");

    let err = rt
        .add_with_failpoint(&cfg, &att, FailPoint::AfterAddBeforeCommit)
        .unwrap_err();
    assert!(matches!(
        err.kind(),
        CniErrorKind::SimulatedCrash {
            point: "AfterAddBeforeCommit"
        }
    ));

    let ip_file = ipam_dir.join("review.tmp.net").join("10.246.2.10");
    assert!(
        ip_file.exists(),
        "host-local IP must be allocated before crash"
    );

    let restarted = CniRuntime::new(rt.config().clone());
    let report = restarted
        .recover_pending()
        .expect("recover_pending must handle review.tmp.net");
    assert_eq!(report.reclaimed, vec![att.to_valid_attachment()]);
    assert!(report.failed.is_empty());
    assert!(
        !ip_file.exists(),
        "review.tmp.net IP lease must be reclaimed by recover_pending"
    );
    assert!(restarted.journal().list_pending().unwrap().is_empty());

    restarted.netns().delete(&ns.path).unwrap();
}

#[test]
fn retrying_add_on_committed_attachment_does_not_tear_down_live_lease() {
    if !require_privileged_cni(
        "retrying_add_on_committed_attachment_does_not_tear_down_live_lease",
        &["ptp", "host-local"],
    ) {
        return;
    }
    let ws = TempWorkspace::new("retry-add-live");
    let ipam_dir = ws.subdir("ipam");
    let empty_sysfs = ws.subdir("sysfs");
    let rt = make_runtime(&ws, MtuPolicy::Disabled, empty_sysfs);

    let cfg = NetworkConfigList::from_json_str(
        &format!(
            r#"{{
                "cniVersion": "1.1.0",
                "name": "rk-retry-add",
                "plugins": [
                    {{
                        "type": "ptp",
                        "ipam": {{
                            "type": "host-local",
                            "dataDir": "{ipam}",
                            "ranges": [[
                                {{
                                    "subnet": "10.246.3.0/24",
                                    "rangeStart": "10.246.3.10",
                                    "rangeEnd": "10.246.3.10",
                                    "gateway": "10.246.3.1"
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

    let ns = rt.netns().create("rk-retry-sb").unwrap();
    let cid = derive_sandbox_container_id("pod-retry-add", 0);
    let att = Attachment::new(&cid, &ns.path).with_ifname("eth0");

    let first = rt.add(&cfg, &att).expect("first ADD must succeed");
    let ip_file = ipam_dir.join("rk-retry-add").join("10.246.3.10");
    assert!(ip_file.exists());

    // Retrying ADD on the exact same (network, container_id, ifname) must converge on the
    // cached committed result without invoking rollback DEL or releasing the live lease!
    let retried = rt
        .add(&cfg, &att)
        .expect("retried ADD must return cached committed result");
    assert_eq!(retried, first);
    assert!(
        ip_file.exists(),
        "live host-local lease MUST remain intact after retried ADD"
    );
    rt.check(&cfg, &att)
        .expect("live attachment must still pass CHECK after retried ADD");

    rt.del(&cfg, &att).unwrap();
    assert!(!ip_file.exists());
    rt.netns().delete(&ns.path).unwrap();
}

#[test]
fn interrupted_del_leaves_durable_deleting_state_and_recover_pending_completes_teardown() {
    if !require_privileged_cni(
        "interrupted_del_leaves_durable_deleting_state_and_recover_pending_completes_teardown",
        &["ptp", "host-local"],
    ) {
        return;
    }
    let ws = TempWorkspace::new("interrupted-del");
    let ipam_dir = ws.subdir("ipam");
    let empty_sysfs = ws.subdir("sysfs");
    let rt = make_runtime(&ws, MtuPolicy::Disabled, empty_sysfs);

    let cfg = NetworkConfigList::from_json_str(
        &format!(
            r#"{{
                "cniVersion": "1.1.0",
                "name": "rk-del-crash",
                "plugins": [
                    {{
                        "type": "ptp",
                        "ipam": {{
                            "type": "host-local",
                            "dataDir": "{ipam}",
                            "ranges": [[
                                {{
                                    "subnet": "10.246.4.0/24",
                                    "rangeStart": "10.246.4.10",
                                    "rangeEnd": "10.246.4.10",
                                    "gateway": "10.246.4.1"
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

    let ns = rt.netns().create("rk-delcrash-sb").unwrap();
    let cid = derive_sandbox_container_id("pod-del-crash", 0);
    let att = Attachment::new(&cid, &ns.path).with_ifname("eth0");

    rt.add(&cfg, &att).expect("ADD must succeed");
    let ip_file = ipam_dir.join("rk-del-crash").join("10.246.4.10");
    assert!(ip_file.exists());

    // Inject crash immediately after durable `.deleting` intent is persisted, before DEL runs.
    let err = rt
        .del_with_failpoint(&cfg, &att, FailPoint::AfterDeletingIntent)
        .unwrap_err();
    assert!(matches!(
        err.kind(),
        CniErrorKind::SimulatedCrash {
            point: "AfterDeletingIntent"
        }
    ));

    assert!(
        rt.journal()
            .load_deleting(&cfg.name, &cid, "eth0")
            .unwrap()
            .is_some(),
        "durable .deleting intent must remain on disk after interrupted DEL"
    );
    assert!(
        ip_file.exists(),
        "IPAM lease still exists prior to recovery"
    );

    // Simulate restart and run recover_pending() -> must replay `.deleting` and reclaim IPAM!
    let restarted = CniRuntime::new(rt.config().clone());
    let report = restarted
        .recover_pending()
        .expect("recover_pending must replay .deleting");
    assert_eq!(report.reclaimed, vec![att.to_valid_attachment()]);
    assert!(report.failed.is_empty());
    assert!(
        !ip_file.exists(),
        "host-local IP lease must be reclaimed by .deleting recovery"
    );
    assert!(
        restarted
            .journal()
            .load_deleting(&cfg.name, &cid, "eth0")
            .unwrap()
            .is_none()
    );
    assert!(
        restarted
            .journal()
            .load_committed(&cfg.name, &cid, "eth0")
            .unwrap()
            .is_none()
    );

    restarted.netns().delete(&ns.path).unwrap();
}

#[test]
fn restart_del_with_ids_only_replays_saved_runtime_config_and_pod_args() {
    let ws = TempWorkspace::new("replay-rc");
    let bin_dir = ws.subdir("bin");
    let del_stdin_log = ws.root.join("del-stdin.json");
    let del_env_log = ws.root.join("del-env.log");

    write_executable(
        &bin_dir.join("capture-plugin"),
        &format!(
            r#"#!/usr/bin/env bash
set -e
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}}'
  exit 0
fi
STDIN="$(cat)"
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo '{{"cniVersion":"1.1.0","interfaces":[{{"name":"eth0","sandbox":"'"$CNI_NETNS"'"}}],"ips":[{{"address":"10.246.5.2/24","interface":0}}]}}'
  exit 0
fi
if [ "$CNI_COMMAND" = "DEL" ]; then
  printf '%s' "$STDIN" > "{stdin_log}"
  printf 'NETNS=%s\nARGS=%s\n' "$CNI_NETNS" "$CNI_ARGS" > "{env_log}"
  exit 0
fi
exit 0
"#,
            stdin_log = del_stdin_log.display(),
            env_log = del_env_log.display()
        ),
    );

    let rt = CniRuntime::new(CniRuntimeConfig {
        conf_dir: ws.subdir("net.d"),
        bin_dirs: vec![bin_dir],
        state_dir: ws.subdir("results"),
        netns_dir: ws.subdir("netns"),
        timeout: Duration::from_secs(10),
        mtu_policy: MtuPolicy::Disabled,
        sysfs_net_dir: ws.subdir("sysfs"),
        flannel_net_conf_path: ws.root.join("flannel-net-conf.json"),
    });

    let cfg = NetworkConfigList::from_json_str(
        r#"{
            "cniVersion": "1.1.0",
            "name": "rk-replay-net",
            "plugins": [
                {
                    "type": "capture-plugin",
                    "capabilities": { "portMappings": true }
                }
            ]
        }"#,
        true,
    )
    .unwrap();

    // A live-namespace stand-in so DEL passes it as `CNI_NETNS`.
    let netns_file = ws.root.join("pinned-ns");
    live_netns_standin(&netns_file);

    let cid = derive_sandbox_container_id("pod-replay-rc", 0);
    let add_att = Attachment::new(&cid, &netns_file)
        .with_ifname("eth0")
        .with_pod_args(PodArgs {
            pod_namespace: "prod".to_string(),
            pod_name: "api-0".to_string(),
            pod_infra_container_id: cid.clone(),
            pod_uid: "uid-replay".to_string(),
            ..Default::default()
        })
        .with_runtime_config(RuntimeConfigInput {
            port_mappings: vec![PortMapping {
                host_port: 19090,
                container_port: 9090,
                protocol: "tcp".to_string(),
                host_ip: String::new(),
            }],
            ..Default::default()
        });

    rt.add(&cfg, &add_att).expect("ADD must succeed");

    // Simulate restart: caller invokes DEL with ONLY container_id + ifname (empty netns,
    // empty pod_args, empty runtime_config)!
    let restarted = CniRuntime::new(rt.config().clone());
    let ids_only_att = Attachment::new(&cid, PathBuf::new()).with_ifname("eth0");
    restarted
        .del(&cfg, &ids_only_att)
        .expect("restart DEL with IDs only must succeed");

    let stdin_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&del_stdin_log).unwrap()).unwrap();
    assert!(
        stdin_json.get("capabilities").is_none(),
        "capabilities must be stripped from plugin stdin"
    );
    assert_eq!(
        stdin_json["runtimeConfig"]["portMappings"][0]["hostPort"], 19090,
        "restart DEL must replay saved journaled portMappings"
    );
    assert!(
        stdin_json["prevResult"].is_object(),
        "restart DEL must replay saved prevResult"
    );

    let env_text = fs::read_to_string(&del_env_log).unwrap();
    assert!(
        env_text.contains(&format!("NETNS={}", netns_file.display())),
        "restart DEL must replay existing journaled netns, got: {env_text}"
    );
    assert!(
        env_text.contains("K8S_POD_NAMESPACE=prod") && env_text.contains("K8S_POD_NAME=api-0"),
        "restart DEL must replay saved journaled pod_args, got: {env_text}"
    );
}

#[test]
fn same_container_eth0_and_net1_serialize_under_sandbox_lock() {
    let ws = TempWorkspace::new("sandbox-lock");
    let bin_dir = ws.subdir("bin");
    let events_file = ws.root.join("events.log");

    write_executable(
        &bin_dir.join("slow-plugin"),
        &format!(
            r#"#!/usr/bin/env bash
set -e
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}}'
  exit 0
fi
cat >/dev/null
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo "ENTER:$CNI_IFNAME" >> "{events}"
  sleep 0.15
  echo "EXIT:$CNI_IFNAME" >> "{events}"
  echo '{{"cniVersion":"1.1.0","interfaces":[{{"name":"'"$CNI_IFNAME"'","sandbox":"/run/netns/x"}}]}}'
fi
exit 0
"#,
            events = events_file.display()
        ),
    );

    let rt = std::sync::Arc::new(CniRuntime::new(CniRuntimeConfig {
        conf_dir: ws.subdir("net.d"),
        bin_dirs: vec![bin_dir],
        state_dir: ws.subdir("results"),
        netns_dir: ws.subdir("netns"),
        timeout: Duration::from_secs(10),
        mtu_policy: MtuPolicy::Disabled,
        sysfs_net_dir: ws.subdir("sysfs"),
        flannel_net_conf_path: ws.root.join("flannel-net-conf.json"),
    }));

    let cfg = std::sync::Arc::new(
        NetworkConfigList::from_json_str(
            r#"{
                "cniVersion": "1.1.0",
                "name": "rk-lock-net",
                "plugins": [{ "type": "slow-plugin" }]
            }"#,
            true,
        )
        .unwrap(),
    );

    // Pre-warm VERSION cache so both threads hit ADD concurrently.
    rt.version("slow-plugin").unwrap();

    let cid = derive_sandbox_container_id("pod-same-container", 0);
    let rt1 = std::sync::Arc::clone(&rt);
    let cfg1 = std::sync::Arc::clone(&cfg);
    let cid1 = cid.clone();
    let t1 = std::thread::spawn(move || {
        let att = Attachment::new(cid1, "/run/netns/fake-lock").with_ifname("eth0");
        rt1.add(&cfg1, &att).unwrap();
    });

    let rt2 = std::sync::Arc::clone(&rt);
    let cfg2 = std::sync::Arc::clone(&cfg);
    let cid2 = cid;
    let t2 = std::thread::spawn(move || {
        let att = Attachment::new(cid2, "/run/netns/fake-lock").with_ifname("net1");
        rt2.add(&cfg2, &att).unwrap();
    });

    t1.join().unwrap();
    t2.join().unwrap();

    let lines: Vec<String> = fs::read_to_string(&events_file)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        lines.len(),
        4,
        "expected 4 enter/exit events, got: {lines:?}"
    );
    // Strict serialization: first attachment must ENTER then EXIT before second ENTERs!
    let first_iface = lines[0]
        .strip_prefix("ENTER:")
        .expect("first event must be ENTER");
    assert_eq!(
        lines[1],
        format!("EXIT:{first_iface}"),
        "same container_id eth0 & net1 must NOT overlap, events: {lines:?}"
    );
    let second_iface = lines[2]
        .strip_prefix("ENTER:")
        .expect("third event must be ENTER");
    assert_ne!(first_iface, second_iface);
    assert_eq!(lines[3], format!("EXIT:{second_iface}"));
}

#[test]
fn stock_flannel_net_conf_host_gw_is_rejected_over_tailscale0() {
    let ws = TempWorkspace::new("stock-flannel");
    let sysfs = ws.subdir("sysfs");
    let ts_dir = sysfs.join("tailscale0");
    fs::create_dir_all(&ts_dir).unwrap();
    fs::write(ts_dir.join("mtu"), "1280\n").unwrap();
    fs::write(ts_dir.join("type"), "65534\n").unwrap();

    let flannel_net_conf = ws.root.join("net-conf.json");
    fs::write(
        &flannel_net_conf,
        r#"{
            "Network": "10.244.0.0/16",
            "Backend": {
                "Type": "host-gw"
            }
        }"#,
    )
    .unwrap();

    let rt = CniRuntime::new(CniRuntimeConfig {
        conf_dir: ws.subdir("net.d"),
        bin_dirs: vec![PathBuf::from("/opt/cni/bin")],
        state_dir: ws.subdir("results"),
        netns_dir: ws.subdir("netns"),
        timeout: Duration::from_secs(10),
        mtu_policy: MtuPolicy::default(),
        sysfs_net_dir: sysfs,
        flannel_net_conf_path: flannel_net_conf,
    });

    // Stock Flannel CNI conflist has NO inline backend field — backend comes from net-conf.json.
    let stock_flannel_cfg = NetworkConfigList::from_json_str(
        r#"{
            "cniVersion": "1.0.0",
            "name": "cbr0",
            "plugins": [
                {
                    "type": "flannel",
                    "delegate": {
                        "hairpinMode": true,
                        "isDefaultGateway": true
                    }
                }
            ]
        }"#,
        true,
    )
    .unwrap();

    let cid = derive_sandbox_container_id("pod-stock-flannel", 0);
    let att = Attachment::new(&cid, "/run/netns/fake-flannel");
    let err = rt.add(&stock_flannel_cfg, &att).unwrap_err();
    assert!(
        matches!(err.kind(), CniErrorKind::IncompatibleUnderlay { .. }),
        "stock Flannel net-conf.json host-gw must be rejected over tailscale0, got: {err}"
    );
}

#[test]
fn normal_del_stops_on_first_plugin_error_preserving_journal() {
    let ws = TempWorkspace::new("del-stop-first");
    let bin_dir = ws.subdir("bin");
    let trace_file = ws.root.join("trace.log");

    write_executable(
        &bin_dir.join("del-first"),
        &format!(
            r#"#!/usr/bin/env bash
set -e
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.1.0"]}}'
  exit 0
fi
cat >/dev/null
echo "del-first:$CNI_COMMAND" >> "{trace}"
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo '{{"cniVersion":"1.1.0"}}'
fi
exit 0
"#,
            trace = trace_file.display()
        ),
    );
    write_executable(
        &bin_dir.join("del-fail"),
        &format!(
            r#"#!/usr/bin/env bash
set -e
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.1.0"]}}'
  exit 0
fi
cat >/dev/null
echo "del-fail:$CNI_COMMAND" >> "{trace}"
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo '{{"cniVersion":"1.1.0"}}'
  exit 0
fi
if [ "$CNI_COMMAND" = "DEL" ]; then
  echo '{{"cniVersion":"1.1.0","code":102,"msg":"del failed"}}'
  exit 1
fi
exit 0
"#,
            trace = trace_file.display()
        ),
    );

    let rt = CniRuntime::new(CniRuntimeConfig {
        conf_dir: ws.subdir("net.d"),
        bin_dirs: vec![bin_dir],
        state_dir: ws.subdir("results"),
        netns_dir: ws.subdir("netns"),
        timeout: Duration::from_secs(10),
        mtu_policy: MtuPolicy::Disabled,
        sysfs_net_dir: ws.subdir("sysfs"),
        flannel_net_conf_path: ws.root.join("flannel-net-conf.json"),
    });

    let cfg = NetworkConfigList::from_json_str(
        r#"{
            "cniVersion": "1.1.0",
            "name": "del-stop-net",
            "plugins": [
                { "type": "del-first" },
                { "type": "del-fail" }
            ]
        }"#,
        true,
    )
    .unwrap();

    let cid = derive_sandbox_container_id("pod-del-stop", 0);
    let att = Attachment::new(&cid, "/run/netns/fake-stop");
    rt.add(&cfg, &att).unwrap();

    fs::write(&trace_file, "").unwrap();
    let err = rt.del(&cfg, &att).unwrap_err();
    assert_eq!(err.plugin_error().unwrap().code, 102);

    // Normal DEL must STOP on del-fail and NOT call del-first, while preserving journal!
    let lines: Vec<String> = fs::read_to_string(&trace_file)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(lines, vec!["del-fail:DEL"]);
    // R4 P1-2: once the durable `.deleting` intent exists the attachment is
    // `PendingDel`: the committed marker is dropped (a half-torn-down
    // network is never reported live), while the teardown record keeps the
    // recorded config and `prevResult` so `DEL` is still replayed.
    assert!(
        rt.journal()
            .load_committed(&cfg.name, &cid, "eth0")
            .unwrap()
            .is_none(),
        "committed marker is dropped once DEL started"
    );
    let deleting = rt
        .journal()
        .load_deleting(&cfg.name, &cid, "eth0")
        .unwrap()
        .expect("deleting intent must be preserved when normal DEL fails");
    assert!(
        deleting.result.is_some(),
        "the teardown record keeps prevResult"
    );
    assert_eq!(deleting.config_list.plugins.len(), 2);
    // A retried DEL replays the full chain from the teardown record.
    fs::write(&trace_file, "").unwrap();
    assert!(rt.del(&cfg, &att).is_err());
    let lines: Vec<String> = fs::read_to_string(&trace_file)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(lines, vec!["del-fail:DEL"]);
    // ADD never runs over the unfinished teardown.
    assert!(rt.add(&cfg, &att).is_err());
}

#[test]
fn mid_chain_add_invalid_json_stdout_triggers_reverse_del_rollback() {
    let ws = TempWorkspace::new("add-bad-json-rollback");
    let bin_dir = ws.subdir("bin");
    let trace_file = ws.root.join("trace.log");

    write_executable(
        &bin_dir.join("good-p0"),
        &format!(
            r#"#!/usr/bin/env bash
set -e
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.1.0"]}}'
  exit 0
fi
cat >/dev/null
echo "good-p0:$CNI_COMMAND" >> "{trace}"
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo '{{"cniVersion":"1.1.0"}}'
fi
exit 0
"#,
            trace = trace_file.display()
        ),
    );
    write_executable(
        &bin_dir.join("bad-json-p1"),
        &format!(
            r#"#!/usr/bin/env bash
set -e
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.1.0"]}}'
  exit 0
fi
cat >/dev/null
echo "bad-json-p1:$CNI_COMMAND" >> "{trace}"
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo 'NOT_VALID_JSON'
fi
exit 0
"#,
            trace = trace_file.display()
        ),
    );

    let rt = CniRuntime::new(CniRuntimeConfig {
        conf_dir: ws.subdir("net.d"),
        bin_dirs: vec![bin_dir],
        state_dir: ws.subdir("results"),
        netns_dir: ws.subdir("netns"),
        timeout: Duration::from_secs(10),
        mtu_policy: MtuPolicy::Disabled,
        sysfs_net_dir: ws.subdir("sysfs"),
        flannel_net_conf_path: ws.root.join("flannel-net-conf.json"),
    });

    let cfg = NetworkConfigList::from_json_str(
        r#"{
            "cniVersion": "1.1.0",
            "name": "bad-json-net",
            "plugins": [
                { "type": "good-p0" },
                { "type": "bad-json-p1" }
            ]
        }"#,
        true,
    )
    .unwrap();

    let cid = derive_sandbox_container_id("pod-bad-json", 0);
    let att = Attachment::new(&cid, "/run/netns/fake-badjson");
    let err = rt.add(&cfg, &att).unwrap_err();
    assert!(matches!(err.kind(), CniErrorKind::Json { .. }));

    let lines: Vec<String> = fs::read_to_string(&trace_file)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        lines,
        vec![
            "good-p0:ADD",
            "bad-json-p1:ADD",
            "bad-json-p1:DEL",
            "good-p0:DEL",
        ]
    );
    assert!(rt.journal().list_pending().unwrap().is_empty());
}

#[test]
fn retrying_add_resolves_existing_pending_intent_with_different_ipam_dir_zero_leaks() {
    if !require_privileged_cni(
        "retrying_add_resolves_existing_pending_intent_with_different_ipam_dir_zero_leaks",
        &["ptp", "host-local"],
    ) {
        return;
    }
    let ws = TempWorkspace::new("retry-pending-ipam-change");
    let ipam_dir_1 = ws.subdir("ipam-old");
    let ipam_dir_2 = ws.subdir("ipam-new");
    let empty_sysfs = ws.subdir("sysfs");
    let rt = make_runtime(&ws, MtuPolicy::Disabled, empty_sysfs);

    let cfg_old = NetworkConfigList::from_json_str(
        &format!(
            r#"{{
                "cniVersion": "1.1.0",
                "name": "rk-pending-retry",
                "plugins": [
                    {{
                        "type": "ptp",
                        "ipam": {{
                            "type": "host-local",
                            "dataDir": "{ipam}",
                            "ranges": [[
                                {{
                                    "subnet": "10.246.6.0/24",
                                    "rangeStart": "10.246.6.10",
                                    "rangeEnd": "10.246.6.10",
                                    "gateway": "10.246.6.1"
                                }}
                            ]],
                            "routes": [{{ "dst": "0.0.0.0/0" }}]
                        }}
                    }}
                ]
            }}"#,
            ipam = ipam_dir_1.display()
        ),
        true,
    )
    .unwrap();

    let cfg_new = NetworkConfigList::from_json_str(
        &format!(
            r#"{{
                "cniVersion": "1.1.0",
                "name": "rk-pending-retry",
                "plugins": [
                    {{
                        "type": "ptp",
                        "ipam": {{
                            "type": "host-local",
                            "dataDir": "{ipam}",
                            "ranges": [[
                                {{
                                    "subnet": "10.246.7.0/24",
                                    "rangeStart": "10.246.7.10",
                                    "rangeEnd": "10.246.7.10",
                                    "gateway": "10.246.7.1"
                                }}
                            ]],
                            "routes": [{{ "dst": "0.0.0.0/0" }}]
                        }}
                    }}
                ]
            }}"#,
            ipam = ipam_dir_2.display()
        ),
        true,
    )
    .unwrap();

    let ns = rt.netns().create("rk-pending-retry-sb").unwrap();
    let cid = derive_sandbox_container_id("pod-pending-retry", 0);
    let att = Attachment::new(&cid, &ns.path).with_ifname("eth0");

    // 1. Interrupted ADD allocates 10.246.6.10 in ipam_dir_1 and leaves `.rkcni.pending`.
    let crash_err = rt
        .add_with_failpoint(&cfg_old, &att, FailPoint::AfterAddBeforeCommit)
        .unwrap_err();
    assert!(matches!(
        crash_err.kind(),
        CniErrorKind::SimulatedCrash {
            point: "AfterAddBeforeCommit"
        }
    ));
    let old_ip_file = ipam_dir_1.join("rk-pending-retry").join("10.246.6.10");
    assert!(
        old_ip_file.exists(),
        "interrupted ADD must have allocated original IP in ipam_dir_1"
    );
    assert!(
        rt.journal()
            .load_pending("rk-pending-retry", &cid, "eth0")
            .unwrap()
            .is_some()
    );

    // 2. Retry ADD directly with a different IPAM dataDir (without calling recover_pending):
    //    must reverse-DEL the saved pending intent first so ipam_dir_1's lease is NOT leaked!
    let res = rt
        .add(&cfg_new, &att)
        .expect("retried ADD with new IPAM dir must resolve pending intent and succeed");
    assert_eq!(
        res.pod_ips("eth0", false),
        vec!["10.246.7.10".parse::<IpAddr>().unwrap()]
    );
    assert!(
        !old_ip_file.exists(),
        "original host-local lease in ipam_dir_1 must be reclaimed before writing new pending intent"
    );
    let new_ip_file = ipam_dir_2.join("rk-pending-retry").join("10.246.7.10");
    assert!(
        new_ip_file.exists(),
        "new host-local lease in ipam_dir_2 must be allocated"
    );
    assert!(
        rt.journal()
            .load_pending("rk-pending-retry", &cid, "eth0")
            .unwrap()
            .is_none()
    );
    assert!(
        rt.journal()
            .load_committed("rk-pending-retry", &cid, "eth0")
            .unwrap()
            .is_some()
    );

    rt.del(&cfg_new, &att).unwrap();
    assert!(!new_ip_file.exists());
    rt.netns().delete(&ns.path).unwrap();
}

#[test]
fn gc_reclaims_stale_committed_lease_even_when_current_config_has_missing_plugin() {
    if !require_privileged_cni(
        "gc_reclaims_stale_committed_lease_even_when_current_config_has_missing_plugin",
        &["ptp", "host-local"],
    ) {
        return;
    }
    let ws = TempWorkspace::new("gc-missing-plugin");
    let ipam_dir = ws.subdir("ipam");
    let empty_sysfs = ws.subdir("sysfs");
    let rt = make_runtime(&ws, MtuPolicy::Disabled, empty_sysfs);

    let cfg_old = NetworkConfigList::from_json_str(
        &format!(
            r#"{{
                "cniVersion": "1.1.0",
                "name": "rk-gc-missing",
                "plugins": [
                    {{
                        "type": "ptp",
                        "ipam": {{
                            "type": "host-local",
                            "dataDir": "{ipam}",
                            "ranges": [[
                                {{
                                    "subnet": "10.246.8.0/24",
                                    "rangeStart": "10.246.8.10",
                                    "rangeEnd": "10.246.8.10",
                                    "gateway": "10.246.8.1"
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

    let ns = rt.netns().create("rk-gc-missing-sb").unwrap();
    let cid = derive_sandbox_container_id("pod-gc-missing", 0);
    let att = Attachment::new(&cid, &ns.path).with_ifname("eth0");

    rt.add(&cfg_old, &att).expect("initial ADD must succeed");
    let ip_file = ipam_dir.join("rk-gc-missing").join("10.246.8.10");
    assert!(ip_file.exists());

    // Delete netns without DEL to simulate a vanished sandbox.
    rt.netns().delete(&ns.path).unwrap();

    // Current network config adds a plugin binary that does not exist on disk.
    let cfg_with_missing = NetworkConfigList::from_json_str(
        &format!(
            r#"{{
                "cniVersion": "1.1.0",
                "name": "rk-gc-missing",
                "plugins": [
                    {{
                        "type": "ptp",
                        "ipam": {{
                            "type": "host-local",
                            "dataDir": "{ipam}",
                            "ranges": [[
                                {{
                                    "subnet": "10.246.8.0/24",
                                    "rangeStart": "10.246.8.10",
                                    "rangeEnd": "10.246.8.10",
                                    "gateway": "10.246.8.1"
                                }}
                            ]],
                            "routes": [{{ "dst": "0.0.0.0/0" }}]
                        }}
                    }},
                    {{ "type": "newly-added-missing-plugin" }}
                ]
            }}"#,
            ipam = ipam_dir.display()
        ),
        true,
    )
    .unwrap();

    let err = rt.gc(&cfg_with_missing, &[]).unwrap_err();
    assert!(
        matches!(
            err.kind(),
            CniErrorKind::PluginNotFound { plugin, .. } if plugin == "newly-added-missing-plugin"
        ),
        "GC should report missing plugin in current config, got: {err}"
    );
    assert!(
        !ip_file.exists(),
        "stale committed attachment IPAM lease MUST be reclaimed BEFORE version-negotiating current config"
    );
    assert!(
        rt.journal()
            .load_committed("rk-gc-missing", &cid, "eth0")
            .unwrap()
            .is_none(),
        "stale committed journal entry must be removed after reverse DEL succeeds"
    );
    assert!(
        rt.journal()
            .load_deleting("rk-gc-missing", &cid, "eth0")
            .unwrap()
            .is_none()
    );
}

#[test]
fn restart_check_and_del_preserve_recorded_empty_pod_args_and_runtime_config() {
    let ws = TempWorkspace::new("preserve-empty-journal");
    let bin_dir = ws.subdir("bin");
    let check_stdin_log = ws.root.join("check-stdin.json");
    let check_env_log = ws.root.join("check-env.log");
    let del_stdin_log = ws.root.join("del-stdin.json");
    let del_env_log = ws.root.join("del-env.log");

    write_executable(
        &bin_dir.join("strict-replay-plugin"),
        &format!(
            r#"#!/usr/bin/env bash
set -e
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}}'
  exit 0
fi
STDIN="$(cat)"
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo '{{"cniVersion":"1.1.0","interfaces":[{{"name":"eth0","sandbox":"'"$CNI_NETNS"'"}}],"ips":[{{"address":"10.246.9.2/24","interface":0}}]}}'
  exit 0
fi
if [ "$CNI_COMMAND" = "CHECK" ]; then
  printf '%s' "$STDIN" > "{check_stdin}"
  printf '%s' "$CNI_ARGS" > "{check_env}"
  exit 0
fi
if [ "$CNI_COMMAND" = "DEL" ]; then
  printf '%s' "$STDIN" > "{del_stdin}"
  printf '%s' "$CNI_ARGS" > "{del_env}"
  exit 0
fi
exit 0
"#,
            check_stdin = check_stdin_log.display(),
            check_env = check_env_log.display(),
            del_stdin = del_stdin_log.display(),
            del_env = del_env_log.display()
        ),
    );

    let rt = CniRuntime::new(CniRuntimeConfig {
        conf_dir: ws.subdir("net.d"),
        bin_dirs: vec![bin_dir],
        state_dir: ws.subdir("results"),
        netns_dir: ws.subdir("netns"),
        timeout: Duration::from_secs(10),
        mtu_policy: MtuPolicy::Disabled,
        sysfs_net_dir: ws.subdir("sysfs"),
        flannel_net_conf_path: ws.root.join("flannel-net-conf.json"),
    });

    let cfg = NetworkConfigList::from_json_str(
        r#"{
            "cniVersion": "1.1.0",
            "name": "rk-empty-replay",
            "plugins": [
                {
                    "type": "strict-replay-plugin",
                    "capabilities": { "mac": true, "portMappings": true }
                }
            ]
        }"#,
        true,
    )
    .unwrap();

    let netns_file = ws.root.join("pinned-empty-ns");
    live_netns_standin(&netns_file);
    let cid = derive_sandbox_container_id("pod-empty-replay", 0);

    // ADD with empty pod_args and empty runtime_config!
    let add_att = Attachment::new(&cid, &netns_file).with_ifname("eth0");
    rt.add(&cfg, &add_att).expect("ADD must succeed");

    // Simulate restart where caller passes extra MAC / pod_args that were NOT present at ADD.
    let restarted = CniRuntime::new(rt.config().clone());
    let mut caller_with_extras = Attachment::new(&cid, &netns_file)
        .with_ifname("eth0")
        .with_pod_args(PodArgs {
            pod_namespace: "unexpected-ns".to_string(),
            pod_name: "unexpected-pod".to_string(),
            ..Default::default()
        })
        .with_runtime_config(RuntimeConfigInput {
            mac: Some("02:de:ad:be:ef:01".to_string()),
            port_mappings: vec![PortMapping {
                host_port: 19999,
                container_port: 80,
                protocol: "tcp".to_string(),
                host_ip: String::new(),
            }],
            ..Default::default()
        });
    caller_with_extras
        .pod_args
        .extra
        .insert("EXTRA".to_string(), "should-not-inject".to_string());

    // 1. CHECK must replay the recorded EMPTY pod_args and runtime_config verbatim!
    restarted
        .check(&cfg, &caller_with_extras)
        .expect("CHECK must succeed");
    let check_stdin: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&check_stdin_log).unwrap()).unwrap();
    assert!(
        check_stdin.get("runtimeConfig").is_none(),
        "CHECK must NOT inject caller MAC/portMappings absent during ADD, got: {check_stdin}"
    );
    let check_args = fs::read_to_string(&check_env_log).unwrap();
    assert_eq!(
        check_args, "IgnoreUnknown=1",
        "CHECK must preserve recorded empty pod_args, got: {check_args}"
    );

    // 2. DEL while journal record exists must replay recorded EMPTY pod_args & runtime_config!
    restarted
        .del(&cfg, &caller_with_extras)
        .expect("journaled DEL must succeed");
    let del_stdin: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&del_stdin_log).unwrap()).unwrap();
    assert!(
        del_stdin.get("runtimeConfig").is_none(),
        "journaled DEL must NOT inject caller MAC/portMappings absent during ADD, got: {del_stdin}"
    );
    let del_args = fs::read_to_string(&del_env_log).unwrap();
    assert_eq!(
        del_args, "IgnoreUnknown=1",
        "journaled DEL must preserve recorded empty pod_args, got: {del_args}"
    );

    // 3. Subsequent DEL when NO journal record exists must use caller pod_args & runtime_config.
    restarted
        .del(&cfg, &caller_with_extras)
        .expect("unjournaled DEL must succeed");
    let fallback_stdin: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&del_stdin_log).unwrap()).unwrap();
    assert_eq!(
        fallback_stdin["runtimeConfig"]["mac"], "02:de:ad:be:ef:01",
        "DEL with no journal record must use caller runtime_config"
    );
    let fallback_args = fs::read_to_string(&del_env_log).unwrap();
    assert!(
        fallback_args.contains("K8S_POD_NAMESPACE=unexpected-ns")
            && fallback_args.contains("EXTRA=should-not-inject"),
        "DEL with no journal record must use caller pod_args, got: {fallback_args}"
    );
}

#[test]
fn combined_cni_version_0_4_and_cni_versions_1_1_negotiates_highest_mutually_supported() {
    let ws = TempWorkspace::new("cni-versions-union");
    let bin_dir = ws.subdir("bin");
    let seen_ver_log = ws.root.join("seen-version.log");

    write_executable(
        &bin_dir.join("ver-11-plugin"),
        &format!(
            r#"#!/usr/bin/env bash
set -e
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["0.4.0","1.0.0","1.1.0"]}}'
  exit 0
fi
STDIN="$(cat)"
VER="$(printf '%s' "$STDIN" | sed -n 's/.*"cniVersion":"\([^"]*\)".*/\1/p')"
echo "ver-11-plugin:$CNI_COMMAND:$VER" >> "{log}"
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo '{{"cniVersion":"'"$VER"'"}}'
fi
exit 0
"#,
            log = seen_ver_log.display()
        ),
    );
    write_executable(
        &bin_dir.join("ver-10-only-plugin"),
        &format!(
            r#"#!/usr/bin/env bash
set -e
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.0.0","supportedVersions":["0.4.0","1.0.0"]}}'
  exit 0
fi
STDIN="$(cat)"
VER="$(printf '%s' "$STDIN" | sed -n 's/.*"cniVersion":"\([^"]*\)".*/\1/p')"
echo "ver-10-only-plugin:$CNI_COMMAND:$VER" >> "{log}"
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo '{{"cniVersion":"'"$VER"'"}}'
fi
exit 0
"#,
            log = seen_ver_log.display()
        ),
    );

    let rt = CniRuntime::new(CniRuntimeConfig {
        conf_dir: ws.subdir("net.d"),
        bin_dirs: vec![bin_dir],
        state_dir: ws.subdir("results"),
        netns_dir: ws.subdir("netns"),
        timeout: Duration::from_secs(10),
        mtu_policy: MtuPolicy::Disabled,
        sysfs_net_dir: ws.subdir("sysfs"),
        flannel_net_conf_path: ws.root.join("flannel-net-conf.json"),
    });

    // 1. cniVersion: "0.4.0" + cniVersions: ["1.1.0"] -> accepted and runs at 1.1.0!
    let cfg_11 = NetworkConfigList::from_json_str(
        r#"{
            "cniVersion": "0.4.0",
            "cniVersions": ["1.1.0"],
            "name": "union-11-net",
            "plugins": [{ "type": "ver-11-plugin" }]
        }"#,
        true,
    )
    .unwrap();
    let cid1 = derive_sandbox_container_id("pod-union-11", 0);
    let att1 = Attachment::new(&cid1, "/run/netns/fake-union-11");
    let res1 = rt.add(&cfg_11, &att1).expect("ADD at 1.1.0 must succeed");
    assert_eq!(res1.cni_version, "1.1.0");
    rt.status(&cfg_11).expect("STATUS at 1.1.0 must succeed");
    rt.del(&cfg_11, &att1).unwrap();

    // 2. cniVersion: "0.4.0" + cniVersions: ["1.0.0", "1.1.0"] with a 1.0.0-only plugin
    //    must negotiate down to 1.0.0 (highest mutually supported)!
    let cfg_mixed = NetworkConfigList::from_json_str(
        r#"{
            "cniVersion": "0.4.0",
            "cniVersions": ["1.0.0", "1.1.0"],
            "name": "union-10-net",
            "plugins": [
                { "type": "ver-11-plugin" },
                { "type": "ver-10-only-plugin" }
            ]
        }"#,
        true,
    )
    .unwrap();
    let cid2 = derive_sandbox_container_id("pod-union-10", 0);
    let att2 = Attachment::new(&cid2, "/run/netns/fake-union-10");
    let res2 = rt
        .add(&cfg_mixed, &att2)
        .expect("mixed chain must negotiate 1.0.0");
    assert_eq!(res2.cni_version, "1.0.0");
    rt.del(&cfg_mixed, &att2).unwrap();

    let lines: Vec<String> = fs::read_to_string(&seen_ver_log)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        lines,
        vec![
            "ver-11-plugin:ADD:1.1.0",
            "ver-11-plugin:STATUS:1.1.0",
            "ver-11-plugin:DEL:1.1.0",
            "ver-11-plugin:ADD:1.0.0",
            "ver-10-only-plugin:ADD:1.0.0",
            "ver-10-only-plugin:DEL:1.0.0",
            "ver-11-plugin:DEL:1.0.0",
        ]
    );
}

// ============================================================================
// R7 P2-1 / P2-3: corrupt committed record never blocks DEL; strict default
// network discovery never skips a corrupt first config.
// ============================================================================

fn fake_plugin_runtime(ws: &TempWorkspace, fail_del: bool) -> (CniRuntime, PathBuf) {
    let bin_dir = ws.subdir("bin");
    let trace = ws.root.join("trace.log");
    let del_exit = if fail_del {
        r#"echo '{"cniVersion":"1.1.0","code":11,"msg":"busy"}'; exit 1"#
    } else {
        "exit 0"
    };
    write_executable(
        &bin_dir.join("fake"),
        &format!(
            r#"#!/usr/bin/env bash
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.1.0"]}}'
  exit 0
fi
stdin=$(cat)
echo "fake:$CNI_COMMAND:$stdin" >> "{trace}"
if [ "$CNI_COMMAND" = "DEL" ]; then
  {del_exit}
fi
exit 0
"#,
            trace = trace.display()
        ),
    );
    let rt = CniRuntime::new(CniRuntimeConfig {
        conf_dir: ws.subdir("net.d"),
        bin_dirs: vec![bin_dir],
        state_dir: ws.subdir("results"),
        netns_dir: ws.subdir("netns"),
        timeout: Duration::from_secs(10),
        mtu_policy: MtuPolicy::Disabled,
        sysfs_net_dir: ws.subdir("sysfs"),
        flannel_net_conf_path: ws.root.join("flannel-net-conf.json"),
    });
    (rt, trace)
}

#[test]
fn del_with_corrupt_committed_record_runs_plugin_del_and_removes_it_after() {
    let cfg = NetworkConfigList::from_json_str(
        r#"{"cniVersion":"1.1.0","name":"corrupt-net","plugins":[{"type":"fake"}]}"#,
        true,
    )
    .unwrap();
    let cid = derive_sandbox_container_id("pod-corrupt", 0);
    let att = Attachment::new(&cid, "/run/netns/rk-corrupt");

    // DEL fails: the corrupt record is kept (nothing is released yet).
    let ws = TempWorkspace::new("del-corrupt-fail");
    let (rt, trace) = fake_plugin_runtime(&ws, true);
    let committed = rt.journal().committed_path("corrupt-net", &cid, "eth0");
    fs::write(&committed, b"{\"schema_version\":1,\"state\":\"comm").unwrap();
    assert!(rt.del(&cfg, &att).is_err());
    assert!(
        fs::read_to_string(&trace).unwrap().contains("fake:DEL"),
        "the plugin DEL ran despite the corrupt record"
    );
    assert!(committed.exists(), "kept until DEL succeeds");
    assert!(
        rt.journal()
            .load_deleting("corrupt-net", &cid, "eth0")
            .unwrap()
            .is_some(),
        "durable deleting intent for replay"
    );

    // DEL succeeds: plugin DEL without a cached prevResult, record removed.
    let ws = TempWorkspace::new("del-corrupt-ok");
    let (rt, trace) = fake_plugin_runtime(&ws, false);
    let committed = rt.journal().committed_path("corrupt-net", &cid, "eth0");
    fs::write(&committed, b"{not json").unwrap();
    rt.del(&cfg, &att).unwrap();
    let log = fs::read_to_string(&trace).unwrap();
    assert!(log.contains("fake:DEL"), "{log}");
    assert!(!log.contains("prevResult"), "no cached prevResult: {log}");
    assert!(!committed.exists(), "corrupt record removed after DEL");
    let scan = rt.journal().scan_committed().unwrap();
    assert!(scan.entries.is_empty() && scan.malformed.is_empty());
    assert!(rt.journal().list_deleting().unwrap().is_empty());
}

#[test]
fn strict_default_network_discovery_never_skips_a_corrupt_first_config() {
    let ws = TempWorkspace::new("strict-discovery");
    let (rt, _) = fake_plugin_runtime(&ws, false);
    let conf = ws.subdir("net.d");
    // Empty directory: "no network configured".
    let empty = rt.discover_default_network_strict().unwrap_err();
    assert!(
        matches!(empty.kind(), CniErrorKind::NoNetworkConfigured { .. }),
        "{empty}"
    );
    fs::write(conf.join("10-a.conflist"), b"{ not json").unwrap();
    fs::write(
        conf.join("20-b.conflist"),
        r#"{"cniVersion":"1.1.0","name":"net-b","plugins":[{"type":"fake"}]}"#,
    )
    .unwrap();
    assert_eq!(
        rt.discover_default_network().unwrap().name,
        "net-b",
        "lenient discovery (ADD) skips the corrupt file"
    );
    let err = rt.discover_default_network_strict().unwrap_err();
    assert!(
        !matches!(err.kind(), CniErrorKind::NoNetworkConfig { .. }),
        "a corrupt first config is never 'no network': {err}"
    );
    fs::write(
        conf.join("10-a.conflist"),
        r#"{"cniVersion":"1.1.0","name":"net-a","plugins":[{"type":"fake"}]}"#,
    )
    .unwrap();
    assert_eq!(rt.discover_default_network_strict().unwrap().name, "net-a");
}

// ------------------------------------------------------------ R8

fn fake_net(name: &str) -> NetworkConfigList {
    NetworkConfigList::from_json_str(
        &format!(r#"{{"cniVersion":"1.1.0","name":"{name}","plugins":[{{"type":"fake"}}]}}"#),
        true,
    )
    .unwrap()
}

fn trace_of(trace: &Path) -> String {
    fs::read_to_string(trace).unwrap_or_default()
}

/// R8 [P1-3]: a journal record name that is a symlink — dangling (target
/// `NotFound`) or not — is a malformed record in every strict scan and an
/// `Err` from every loader, never "absent".
#[test]
fn r8_symlinked_journal_records_are_malformed_never_absent() {
    use std::os::unix::fs::symlink;
    let ws = TempWorkspace::new("r8-symlink");
    let (rt, trace) = fake_plugin_runtime(&ws, false);
    let j = rt.journal();
    let cfg = fake_net("sym-net");
    let cid = derive_sandbox_container_id("pod-sym", 0);
    let att = Attachment::new(&cid, "/run/netns/rk-sym");
    let committed = j
        .commit(&JournalEntry::new_pending(&cfg, &att), CniResult::default())
        .unwrap();
    assert_eq!(j.scan_committed().unwrap().entries.len(), 1);

    // (a) Dangling `.committed` symlink.
    let saved = ws.root.join("saved.json");
    fs::rename(&committed, &saved).unwrap();
    symlink(ws.root.join("gone.json"), &committed).unwrap();
    let scan = j.scan_committed().unwrap();
    assert!(scan.entries.is_empty());
    assert_eq!(scan.malformed.len(), 1, "{:?}", scan.malformed);
    assert!(
        scan.malformed[0].1.contains("symlink"),
        "{:?}",
        scan.malformed
    );
    let err = j.load_committed("sym-net", &cid, "eth0").unwrap_err();
    assert!(
        matches!(err.kind(), CniErrorKind::MalformedRecord { .. }),
        "O_NOFOLLOW: a symlink is malformed, never Ok(None): {err}"
    );

    // (b) A symlink to a perfectly valid record is just as malformed.
    fs::remove_file(&committed).unwrap();
    symlink(&saved, &committed).unwrap();
    assert_eq!(j.scan_committed().unwrap().malformed.len(), 1);
    assert!(j.list_committed().unwrap().is_empty());
    assert!(j.load_committed("sym-net", &cid, "eth0").is_err());
    fs::remove_file(&committed).unwrap();

    // (c) Dangling `.deleting` / `.pending` symlinks.
    symlink(
        ws.root.join("gone-d.json"),
        j.deleting_path("sym-net", &cid, "eth0"),
    )
    .unwrap();
    symlink(
        ws.root.join("gone-p.json"),
        j.pending_path("sym-net", &cid, "eth0"),
    )
    .unwrap();
    for scan in [j.scan_deleting().unwrap(), j.scan_pending().unwrap()] {
        assert!(scan.entries.is_empty());
        assert_eq!(scan.malformed.len(), 1, "{:?}", scan.malformed);
    }
    assert!(j.load_deleting("sym-net", &cid, "eth0").is_err());
    assert!(j.load_pending("sym-net", &cid, "eth0").is_err());
    // Teardown never treats them as absent: no plugin DEL, nothing rewritten.
    assert!(rt.del(&cfg, &att).is_err());
    assert!(!trace_of(&trace).contains("fake:DEL"));
    assert!(
        fs::symlink_metadata(j.deleting_path("sym-net", &cid, "eth0"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

/// R8 [P1-4]: every record's `state` must match its file suffix; a
/// `.deleting` file holding `state: "committed"` + a result (or a
/// `.pending` file holding `state: "deleting"`) is malformed — reported by
/// the strict scans with its decoded owner, skipped by the lenient lists,
/// and an `Err` from the loaders.
#[test]
fn r8_journal_record_state_must_match_its_suffix() {
    let ws = TempWorkspace::new("r8-suffix-state");
    let (rt, _) = fake_plugin_runtime(&ws, false);
    let j = rt.journal();
    let cfg = fake_net("st-net");
    let cid = derive_sandbox_container_id("pod-st", 0);
    let att = Attachment::new(&cid, "/run/netns/rk-st");
    let committed = j
        .commit(&JournalEntry::new_pending(&cfg, &att), CniResult::default())
        .unwrap();
    let deleting = j.deleting_path("st-net", &cid, "eth0");
    fs::rename(&committed, &deleting).unwrap();

    let scan = j.scan_deleting().unwrap();
    assert!(scan.entries.is_empty(), "never a valid deleting intent");
    assert_eq!(scan.malformed.len(), 1);
    assert_eq!(scan.malformed_entries.len(), 1);
    assert_eq!(scan.malformed_entries[0].state, JournalState::Committed);
    assert!(scan.malformed_entries[0].result.is_some());
    assert!(j.list_deleting().unwrap().is_empty());
    assert!(
        j.list_committed().unwrap().is_empty(),
        "never a live attachment"
    );
    let err = j.load_deleting("st-net", &cid, "eth0").unwrap_err();
    assert!(
        matches!(err.kind(), CniErrorKind::MalformedRecord { .. }),
        "{err}"
    );
    assert!(err.is_corrupt_record());

    // `.pending` holding a deleting intent.
    let bytes = fs::read(&deleting).unwrap();
    fs::remove_file(&deleting).unwrap();
    j.write_deleting(&JournalEntry::new_deleting(&cfg, &att, None))
        .unwrap();
    let pending = j.pending_path("st-net", &cid, "eth0");
    fs::rename(&deleting, &pending).unwrap();
    let scan = j.scan_pending().unwrap();
    assert!(scan.entries.is_empty());
    assert_eq!(scan.malformed_entries[0].state, JournalState::Deleting);
    assert!(j.list_pending().unwrap().is_empty());
    assert!(j.load_pending("st-net", &cid, "eth0").is_err());
    fs::remove_file(&pending).unwrap();

    // A well-formed `.committed` still loads.
    fs::write(j.committed_path("st-net", &cid, "eth0"), bytes).unwrap();
    assert!(j.load_committed("st-net", &cid, "eth0").unwrap().is_some());
    assert_eq!(j.scan_committed().unwrap().entries.len(), 1);
}

/// R8 [P2-7]: `del()` never discards a corrupt `.deleting` or `.pending`
/// intent (it may be the only record of the IPAM chain holding the lease):
/// it fails without running a replacement chain or overwriting the intent.
/// Only a corrupt `.committed` record keeps the "DEL without prevResult"
/// fallback.
#[test]
fn r8_del_never_discards_a_corrupt_intent() {
    let cfg = fake_net("intent-net");
    let cid = derive_sandbox_container_id("pod-intent", 0);
    let att = Attachment::new(&cid, "/run/netns/rk-intent");
    for kind in ["deleting", "pending"] {
        let ws = TempWorkspace::new(&format!("r8-intent-{kind}"));
        let (rt, trace) = fake_plugin_runtime(&ws, false);
        let j = rt.journal();
        let path = if kind == "deleting" {
            j.deleting_path("intent-net", &cid, "eth0")
        } else {
            j.pending_path("intent-net", &cid, "eth0")
        };
        fs::write(&path, b"{ corrupt intent").unwrap();
        let err = rt.del(&cfg, &att).unwrap_err();
        assert!(err.is_corrupt_record(), "{kind}: {err}");
        assert!(
            !trace_of(&trace).contains("fake:DEL"),
            "{kind}: no replacement chain ran"
        );
        assert_eq!(
            fs::read(&path).unwrap(),
            b"{ corrupt intent",
            "{kind}: the intent is never overwritten"
        );
        if kind == "pending" {
            assert!(
                !j.deleting_path("intent-net", &cid, "eth0").exists(),
                "no replacement deleting intent written"
            );
        }
    }

    // A decodable `.deleting` intent with the wrong state is refused too.
    let ws = TempWorkspace::new("r8-intent-state");
    let (rt, trace) = fake_plugin_runtime(&ws, false);
    let j = rt.journal();
    let committed = j
        .commit(&JournalEntry::new_pending(&cfg, &att), CniResult::default())
        .unwrap();
    let deleting = j.deleting_path("intent-net", &cid, "eth0");
    fs::copy(&committed, &deleting).unwrap();
    let before = fs::read(&deleting).unwrap();
    assert!(rt.del(&cfg, &att).is_err());
    assert!(!trace_of(&trace).contains("fake:DEL"));
    assert_eq!(fs::read(&deleting).unwrap(), before);
    assert!(committed.exists(), "nothing released");
}

/// R9 [P2-8]: a FIFO (or directory / socket) planted under a sandbox's
/// `.pending` / `.deleting` record name is malformed — reported by the strict
/// scan, `MalformedRecord` from the loaders and `DEL` — and NEVER opened in
/// blocking mode (a plain `O_RDONLY` open of a FIFO with no writer would hang
/// forever with the sandbox lock held).
#[test]
fn r9_nonregular_journal_record_never_hangs_teardown() {
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;
    let cfg = fake_net("fifo-net");
    let cid = derive_sandbox_container_id("pod-fifo", 0);
    let att = Attachment::new(&cid, "/run/netns/rk-fifo");
    for (state, kind) in [
        ("pending", "fifo"),
        ("deleting", "fifo"),
        ("committed", "fifo"),
        ("deleting", "dir"),
        ("pending", "socket"),
    ] {
        let ws = TempWorkspace::new(&format!("r9-nonreg-{state}-{kind}"));
        let (rt, trace) = fake_plugin_runtime(&ws, false);
        let j = rt.journal().clone();
        // Make sure the journal directory exists.
        let committed = j
            .commit(&JournalEntry::new_pending(&cfg, &att), CniResult::default())
            .unwrap();
        fs::remove_file(&committed).unwrap();
        let path = match state {
            "pending" => j.pending_path("fifo-net", &cid, "eth0"),
            "deleting" => j.deleting_path("fifo-net", &cid, "eth0"),
            _ => j.committed_path("fifo-net", &cid, "eth0"),
        };
        let _listener = match kind {
            "fifo" => {
                rustix::fs::mknodat(
                    rustix::fs::CWD,
                    &path,
                    rustix::fs::FileType::Fifo,
                    rustix::fs::Mode::from_raw_mode(0o600),
                    0,
                )
                .unwrap();
                None
            }
            "dir" => {
                fs::create_dir(&path).unwrap();
                None
            }
            _ => {
                // `sun_path` is short: bind nearby, then rename into place.
                let short = std::env::temp_dir().join(format!("rk9-{}.sock", std::process::id()));
                drop(fs::remove_file(&short));
                let l = UnixListener::bind(&short).unwrap();
                fs::rename(&short, &path).unwrap();
                Some(l)
            }
        };

        // Every loader + DEL runs on a watchdog thread: a blocking open of the
        // FIFO would never return.
        let (tx, rx) = mpsc::sync_channel(1);
        let (j2, cfg2, att2, cid2) = (j.clone(), cfg.clone(), att.clone(), cid.clone());
        std::thread::spawn(move || {
            let loads = [
                j2.load_pending("fifo-net", &cid2, "eth0").map(|_| ()),
                j2.load_deleting("fifo-net", &cid2, "eth0").map(|_| ()),
                j2.load_committed("fifo-net", &cid2, "eth0").map(|_| ()),
            ];
            let del = rt.del(&cfg2, &att2);
            drop(tx.send((loads, del)));
        });
        let (loads, del) = rx
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| {
                panic!("{state}/{kind}: loader or DEL hung on a non-regular record")
            });
        let failed: Vec<_> = loads.iter().filter_map(|r| r.as_ref().err()).collect();
        assert_eq!(failed.len(), 1, "{state}/{kind}: {loads:?}");
        assert!(
            matches!(failed[0].kind(), CniErrorKind::MalformedRecord { .. }),
            "{state}/{kind}: {}",
            failed[0]
        );
        let scan = match state {
            "pending" => j.scan_pending().unwrap(),
            "deleting" => j.scan_deleting().unwrap(),
            _ => {
                // DEL succeeded and retired the corrupt committed record.
                let c = j.scan_committed().unwrap();
                assert!(
                    c.malformed.is_empty() && c.entries.is_empty(),
                    "{state}/{kind}"
                );
                assert!(fs::symlink_metadata(&path).is_err(), "{state}/{kind}");
                JournalRecordScan::default()
            }
        };
        if state != "committed" {
            assert_eq!(
                scan.malformed.len(),
                1,
                "{state}/{kind}: {:?}",
                scan.malformed
            );
            // A corrupt intent is never discarded: DEL fails, no plugin ran.
            let err = del.expect_err("DEL must refuse a non-regular intent");
            assert!(err.is_corrupt_record(), "{state}/{kind}: {err}");
            assert!(!trace_of(&trace).contains("fake:DEL"), "{state}/{kind}");
            assert!(
                fs::symlink_metadata(&path).is_ok(),
                "{state}/{kind}: the record is left for an operator"
            );
        } else {
            // A corrupt committed result never blocks teardown.
            del.expect("DEL tolerates a non-regular committed record");
        }
    }
}

/// R8 [P2-9]: candidate names are sorted BEFORE any of them is inspected:
/// a healthy `10-a.conflist` wins even when a later `90-b.conflist` is a
/// symlink loop (`ELOOP`), for both lenient (ADD) and strict discovery.
#[test]
fn r8_discovery_never_inspects_candidates_after_a_valid_first_one() {
    use std::os::unix::fs::symlink;
    let ws = TempWorkspace::new("r8-sort-first");
    let (rt, _) = fake_plugin_runtime(&ws, false);
    let conf = ws.subdir("net.d");
    fs::write(
        conf.join("10-a.conflist"),
        r#"{"cniVersion":"1.1.0","name":"net-a","plugins":[{"type":"fake"}]}"#,
    )
    .unwrap();
    symlink("90-b.conflist", conf.join("90-b.conflist")).unwrap();
    assert!(fs::metadata(conf.join("90-b.conflist")).is_err(), "ELOOP");
    assert_eq!(rt.discover_default_network().unwrap().name, "net-a");
    assert_eq!(rt.discover_default_network_strict().unwrap().name, "net-a");

    // The loop sorted FIRST: strict discovery fails (never skipped, never
    // "no network"); lenient discovery still finds net-a.
    symlink("05-loop.conflist", conf.join("05-loop.conflist")).unwrap();
    let err = rt.discover_default_network_strict().unwrap_err();
    assert!(!err.is_no_network_configured(), "{err}");
    assert_eq!(rt.discover_default_network().unwrap().name, "net-a");
}

/// R8 [P2-8]: strict discovery distinguishes "no network configured"
/// (missing directory, or zero candidate config files) from a dangling
/// first candidate, which is an error — never skipped to `20-b.conflist`.
#[test]
fn r8_strict_discovery_never_skips_a_dangling_first_candidate() {
    use std::os::unix::fs::symlink;
    let ws = TempWorkspace::new("r8-dangling-first");
    let (rt, _) = fake_plugin_runtime(&ws, false);
    let conf = ws.subdir("net.d");
    // Empty directory, then one with only non-candidates.
    assert!(
        rt.discover_default_network_strict()
            .unwrap_err()
            .is_no_network_configured()
    );
    fs::write(conf.join("README.txt"), "not a config").unwrap();
    assert!(
        rt.discover_default_network_strict()
            .unwrap_err()
            .is_no_network_configured()
    );
    assert!(
        rt.discover_default_network()
            .unwrap_err()
            .is_no_network_configured()
    );

    symlink(ws.root.join("gone.conflist"), conf.join("10-a.conflist")).unwrap();
    fs::write(
        conf.join("20-b.conflist"),
        r#"{"cniVersion":"1.1.0","name":"net-b","plugins":[{"type":"fake"}]}"#,
    )
    .unwrap();
    let err = rt.discover_default_network_strict().unwrap_err();
    assert!(!err.is_no_network_configured(), "{err}");
    assert!(
        matches!(err.kind(), CniErrorKind::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound),
        "a dangling first candidate is an I/O error: {err}"
    );
    assert_eq!(rt.discover_default_network().unwrap().name, "net-b");

    // Missing directory: "no network configured".
    fs::remove_dir_all(&conf).unwrap();
    assert!(
        rt.discover_default_network_strict()
            .unwrap_err()
            .is_no_network_configured()
    );
}

// ------------------------------------------------------------ R10

/// Runtime with one `tracer` plugin logging
/// `COMMAND|CNI_CONTAINERID|CNI_NETNS|CNI_ARGS` per invocation.
fn tracer_runtime(ws: &TempWorkspace) -> (CniRuntime, PathBuf) {
    let bin_dir = ws.subdir("bin");
    let trace = ws.root.join("trace.log");
    write_executable(
        &bin_dir.join("tracer"),
        &format!(
            r#"#!/usr/bin/env bash
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.1.0"]}}'
  exit 0
fi
cat >/dev/null
echo "$CNI_COMMAND|$CNI_CONTAINERID|$CNI_NETNS|$CNI_ARGS" >> "{trace}"
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo '{{"cniVersion":"1.1.0","ips":[{{"address":"10.88.0.5/24"}}]}}'
fi
exit 0
"#,
            trace = trace.display()
        ),
    );
    let rt = CniRuntime::new(CniRuntimeConfig {
        conf_dir: ws.subdir("net.d"),
        bin_dirs: vec![bin_dir],
        state_dir: ws.subdir("results"),
        netns_dir: ws.subdir("netns"),
        timeout: Duration::from_secs(10),
        mtu_policy: MtuPolicy::Disabled,
        sysfs_net_dir: ws.subdir("sysfs"),
        flannel_net_conf_path: ws.root.join("flannel-net-conf.json"),
    });
    (rt, trace)
}

/// R9 [P1-1]: sandbox `B`'s `.committed` file holding sandbox `A`'s
/// otherwise valid committed record is malformed (owner unknown) on the
/// keyed read: `DEL(B)` replays NOTHING of `A`'s record — the plugin sees
/// `B`'s own `CNI_CONTAINERID` and netns, never `A`'s — and `A`'s own
/// record is untouched.
#[test]
fn r10_del_never_replays_another_sandboxs_record_stored_under_its_name() {
    let ws = TempWorkspace::new("r10-identity");
    let (rt, trace) = tracer_runtime(&ws);
    let cfg = NetworkConfigList::from_json_str(
        r#"{"cniVersion":"1.1.0","name":"id-net","plugins":[{"type":"tracer"}]}"#,
        true,
    )
    .unwrap();
    let netns = ws.subdir("pinned");
    let (ns_a, ns_b) = (netns.join("ns-a"), netns.join("ns-b"));
    live_netns_standin(&ns_a);
    live_netns_standin(&ns_b);
    let cid_a = derive_sandbox_container_id("pod-a", 0);
    let cid_b = derive_sandbox_container_id("pod-b", 0);
    let att_a = Attachment::new(&cid_a, &ns_a);
    let att_b = Attachment::new(&cid_b, &ns_b);
    rt.add(&cfg, &att_a).unwrap();
    rt.add(&cfg, &att_b).unwrap();
    let j = rt.journal();
    let a_path = j.committed_path("id-net", &cid_a, "eth0");
    let b_path = j.committed_path("id-net", &cid_b, "eth0");
    fs::copy(&a_path, &b_path).unwrap();

    let err = j.load_committed("id-net", &cid_b, "eth0").unwrap_err();
    assert!(
        matches!(err.kind(), CniErrorKind::MalformedRecord { .. }),
        "{err}"
    );
    let scan = j.scan_committed().unwrap();
    assert_eq!(scan.entries.len(), 1);
    assert_eq!(scan.entries[0].container_id, cid_a);
    assert_eq!(scan.malformed.len(), 1);
    assert_eq!(scan.malformed[0].0, b_path);
    assert!(scan.malformed_entries.is_empty(), "owner unknown");

    fs::write(&trace, "").unwrap();
    rt.del(&cfg, &att_b).unwrap();
    let log = trace_of(&trace);
    let dels: Vec<&str> = log.lines().filter(|l| l.starts_with("DEL|")).collect();
    assert_eq!(dels.len(), 1, "{log}");
    assert!(
        dels[0].starts_with(&format!("DEL|{cid_b}|{}|", ns_b.display())),
        "DEL(B) ran with B's own identity: {log}"
    );
    assert!(
        !log.contains(&cid_a),
        "A's container id never replayed: {log}"
    );
    assert!(!log.contains("ns-a"), "A's netns never replayed: {log}");
    assert!(
        !b_path.exists(),
        "the corrupt record is retired after DEL(B)"
    );
    assert!(
        j.load_committed("id-net", &cid_a, "eth0")
            .unwrap()
            .is_some(),
        "A's own record is untouched"
    );
}

/// R9 [P2-3]: a default network discovered from a non-UTF-8 file name
/// (`b"10-\xff.conflist"`) completes a fresh `ADD`, `STATUS` and `DEL`:
/// the source path is never serialized into the journal record.
#[test]
fn r10_non_utf8_config_file_name_add_status_del() {
    use std::os::unix::ffi::OsStrExt as _;
    let ws = TempWorkspace::new("r10-non-utf8");
    let (rt, trace) = tracer_runtime(&ws);
    let conf = ws.subdir("net.d");
    let file = conf.join(std::ffi::OsStr::from_bytes(b"10-\xff.conflist"));
    fs::write(
        &file,
        r#"{"cniVersion":"1.1.0","name":"raw-net","plugins":[{"type":"tracer"}]}"#,
    )
    .unwrap();
    let cfg = rt.discover_default_network().unwrap();
    assert_eq!(cfg.name, "raw-net");
    assert_eq!(cfg.source_path.as_deref(), Some(file.as_path()));
    assert_eq!(
        rt.discover_default_network_strict().unwrap().source_path,
        Some(file)
    );

    let cid = derive_sandbox_container_id("pod-raw", 0);
    let att = Attachment::new(&cid, "/run/netns/rk-raw");
    let res = rt
        .add(&cfg, &att)
        .expect("fresh ADD with a non-UTF-8 source path");
    assert_eq!(res.ips.len(), 1);
    rt.status(&cfg).unwrap();
    let committed = rt
        .journal()
        .load_committed("raw-net", &cid, "eth0")
        .unwrap()
        .expect("committed");
    assert_eq!(committed.config_list.source_path, None, "never journaled");
    assert_eq!(committed.config_list.plugins.len(), 1);

    rt.del(&cfg, &att).unwrap();
    let log = trace_of(&trace);
    let cmds: Vec<&str> = log.lines().filter_map(|l| l.split('|').next()).collect();
    assert_eq!(cmds, vec!["ADD", "STATUS", "DEL"], "{log}");
    let j = rt.journal();
    assert!(j.scan_committed().unwrap().entries.is_empty());
    assert!(j.list_pending().unwrap().is_empty());
    assert!(j.list_deleting().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Detached netns pin on DEL (sonobuoy-quick teardown blocker): a sandbox netns
// pin whose `nsfs` bind mount was already detached leaves an empty mountpoint
// FILE (on `tmpfs`: `0x01021994`). Passed as `CNI_NETNS`, every stock plugin
// (`ns.GetNS`) answers "unknown FS magic" forever; it is classified ONCE, up
// front, and omitted.
// ---------------------------------------------------------------------------

/// A `ptp`-faithful plugin: `ADD` takes a lease; `DEL` releases the lease
/// FIRST (like `ptp`'s `ipam.ExecDel`), then — when `CNI_NETNS` is set —
/// requires the path to be `nsfs` / `procfs` (`stat -f %t` follows links,
/// like `ns.GetNS`'s `statfs`) or missing, else code 999 "unknown FS
/// magic". `fail_del` instead fails every `DEL` with code 11. Every call is
/// traced as `NAME:COMMAND|CNI_NETNS` (`<unset>` when absent).
fn ptp_like_plugin(name: &str, trace: &Path, lease: &Path, fail_del: bool) -> String {
    let del = if fail_del {
        r#"echo '{"cniVersion":"1.1.0","code":11,"msg":"injected DEL failure"}'
  exit 1"#
            .to_owned()
    } else {
        format!(
            r#"rm -f "{lease}"
  if [ -n "$CNI_NETNS" ]; then
    magic=$(stat -L -f -c %t "$CNI_NETNS" 2>/dev/null) || magic=missing
    case "$magic" in
      6e736673|9fa0|missing) ;;
      *) echo "{{\"cniVersion\":\"1.1.0\",\"code\":999,\"msg\":\"unknown FS magic on $CNI_NETNS: $magic\"}}"; exit 1 ;;
    esac
  fi"#,
            lease = lease.display()
        )
    };
    format!(
        r#"#!/bin/sh
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}}'
  exit 0
fi
cat >/dev/null
echo "{name}:$CNI_COMMAND|${{CNI_NETNS-<unset>}}" >> "{trace}"
case "$CNI_COMMAND" in
ADD)
  : > "{lease}"
  echo '{{"cniVersion":"1.1.0","ips":[{{"address":"10.242.0.5/24"}}]}}'
  ;;
DEL)
  {del}
  ;;
esac
exit 0
"#,
        trace = trace.display(),
        lease = lease.display(),
    )
}

/// A runtime over the `(name, fail_del)` plugin chain ([`ptp_like_plugin`],
/// one lease file per plugin: `lease-<name>`).
fn ptp_like_runtime(ws: &TempWorkspace, chain: &[(&str, bool)]) -> (CniRuntime, NetworkConfigList) {
    let bin_dir = ws.subdir("bin");
    for &(name, fail_del) in chain {
        write_executable(
            &bin_dir.join(name),
            &ptp_like_plugin(
                name,
                &ws.root.join("trace.log"),
                &ws.root.join(format!("lease-{name}")),
                fail_del,
            ),
        );
    }
    let rt = CniRuntime::new(CniRuntimeConfig {
        conf_dir: ws.subdir("net.d"),
        bin_dirs: vec![bin_dir],
        state_dir: ws.subdir("results"),
        netns_dir: ws.subdir("netns"),
        timeout: Duration::from_secs(10),
        mtu_policy: MtuPolicy::Disabled,
        sysfs_net_dir: ws.subdir("sysfs"),
        flannel_net_conf_path: ws.root.join("flannel-net-conf.json"),
    });
    let plugins = chain
        .iter()
        .map(|(name, _)| format!(r#"{{"type":"{name}"}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let cfg = NetworkConfigList::from_json_str(
        &format!(r#"{{"cniVersion":"1.1.0","name":"dead-pin-net","plugins":[{plugins}]}}"#),
        true,
    )
    .unwrap();
    (rt, cfg)
}

fn trace_lines(ws: &TempWorkspace) -> Vec<String> {
    fs::read_to_string(ws.root.join("trace.log"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// A detached pin: the empty mountpoint FILE an `nsfs` bind mount leaves
/// behind once detached (exclusively created inside the test workspace).
fn detached_pin(ws: &TempWorkspace) -> PathBuf {
    let pin = ws.subdir("sandboxes").join("net");
    drop(
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&pin)
            .unwrap(),
    );
    assert_eq!(rk_cni::classify_del_netns(&pin), rk_cni::DelNetns::Detached);
    pin
}

/// `DEL` against a detached pin omits `CNI_NETNS` UP FRONT: the plugin runs
/// exactly once (never with the dead path), its IPAM lease is released,
/// the committed journal record retired, and a repeated `DEL` stays
/// idempotent — the sandbox can never wedge in teardown on it.
#[test]
fn del_with_detached_netns_pin_omits_cni_netns_up_front_and_releases_ipam() {
    let ws = TempWorkspace::new("dead-pin");
    let (rt, cfg) = ptp_like_runtime(&ws, &[("ptp-like", false)]);
    let pin = detached_pin(&ws);
    let cid = derive_sandbox_container_id("pod-dead-pin", 0);
    let att = Attachment::new(&cid, &pin);
    rt.add(&cfg, &att).expect("ADD (stand-in pin)");
    let lease = ws.root.join("lease-ptp-like");
    assert!(lease.exists(), "IPAM lease held after ADD");
    let committed = rt.journal().committed_path("dead-pin-net", &cid, "eth0");
    assert!(committed.exists(), "committed record after ADD");

    rt.del(&cfg, &att)
        .expect("DEL must succeed against a detached netns pin");
    assert_eq!(
        trace_lines(&ws),
        vec![
            format!("ptp-like:ADD|{}", pin.display()),
            "ptp-like:DEL|<unset>".to_owned(),
        ],
        "one DEL, never with the detached pin"
    );
    assert!(!lease.exists(), "IPAM lease released");
    assert!(!committed.exists(), "committed record retired");
    assert!(pin.exists(), "rk-cni never removes the caller's pin path");

    rt.del(&cfg, &att).expect("repeated DEL stays idempotent");
    let j = rt.journal();
    assert!(j.list_pending().unwrap().is_empty());
    assert!(j.list_deleting().unwrap().is_empty());
}

/// CNI single-attempt semantics with a detached pin: a reverse chain whose
/// LAST plugin fails `DEL` for an unrelated reason halts on that first
/// error — every plugin runs at most once, the earlier plugin is never
/// reached, nothing is retried, and the journal keeps the attachment.
#[test]
fn detached_pin_del_halts_the_reverse_chain_on_the_first_error_without_retry() {
    let ws = TempWorkspace::new("dead-pin-halt");
    let (rt, cfg) = ptp_like_runtime(&ws, &[("first", false), ("last", true)]);
    let pin = detached_pin(&ws);
    let cid = derive_sandbox_container_id("pod-dead-pin-halt", 0);
    let att = Attachment::new(&cid, &pin);
    rt.add(&cfg, &att).expect("ADD");
    fs::write(ws.root.join("trace.log"), "").unwrap();

    let err = rt.del(&cfg, &att).unwrap_err();
    assert_eq!(err.plugin_error().expect("plugin error").code, 11, "{err}");
    assert_eq!(
        trace_lines(&ws),
        vec!["last:DEL|<unset>".to_owned()],
        "exactly one invocation; the chain halts before `first`"
    );
    assert!(
        ws.root.join("lease-first").exists(),
        "`first` never ran its DEL"
    );
    let j = rt.journal();
    assert!(
        j.committed_path("dead-pin-net", &cid, "eth0").exists()
            || !j.list_deleting().unwrap().is_empty(),
        "a failed DEL keeps the attachment's journal state for the retry"
    );
}

/// A LIVE namespace always keeps `CNI_NETNS` (here `/proc/self/ns/net`,
/// which `statfs` follows to `nsfs`): a failing `DEL` surfaces after
/// exactly one invocation, with the namespace passed.
#[test]
fn del_against_a_live_namespace_always_passes_cni_netns_once() {
    let ws = TempWorkspace::new("live-ns-fail");
    let (rt, cfg) = ptp_like_runtime(&ws, &[("ptp-like", true)]);
    let live = PathBuf::from("/proc/self/ns/net");
    assert_eq!(
        rk_cni::classify_del_netns(&live),
        rk_cni::DelNetns::Namespace
    );
    let cid = derive_sandbox_container_id("pod-live-ns", 0);
    let att = Attachment::new(&cid, &live);
    rt.add(&cfg, &att).expect("ADD");

    let err = rt.del(&cfg, &att).unwrap_err();
    assert_eq!(err.plugin_error().expect("plugin error").code, 11, "{err}");
    assert_eq!(
        trace_lines(&ws),
        vec![
            "ptp-like:ADD|/proc/self/ns/net".to_owned(),
            "ptp-like:DEL|/proc/self/ns/net".to_owned(),
        ],
        "exactly one DEL, always with CNI_NETNS"
    );
}

/// An unprovable netns lookup (`EACCES` on a parent directory) is never
/// mistaken for a gone namespace: `DEL` passes the path, leaving the
/// verdict to the plugin. Skipped where `CAP_DAC_OVERRIDE` bypasses the mode.
#[test]
fn del_passes_cni_netns_when_the_lookup_is_denied() {
    let ws = TempWorkspace::new("eacces-ns");
    let (rt, cfg) = ptp_like_runtime(&ws, &[("ptp-like", false)]);
    let locked = ws.subdir("locked");
    let path = locked.join("net");
    let cid = derive_sandbox_container_id("pod-eacces", 0);
    let att = Attachment::new(&cid, &path);
    rt.add(&cfg, &att).expect("ADD");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let denied = fs::read_dir(&locked).is_err();
    if denied {
        assert_eq!(
            rk_cni::classify_del_netns(&path),
            rk_cni::DelNetns::Unprovable
        );
        rt.del(&cfg, &att).expect("DEL");
        assert_eq!(
            trace_lines(&ws).last().cloned(),
            Some(format!("ptp-like:DEL|{}", path.display())),
            "the denied path is passed, never omitted"
        );
    }
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    if !denied {
        eprintln!(
            "SKIP del_passes_cni_netns_when_the_lookup_is_denied: running with CAP_DAC_OVERRIDE"
        );
    }
}

/// ADD never drops `CNI_NETNS` for a detached pin: the plugin's rejection
/// is the ADD error (only the rollback `DEL` omits it).
#[test]
fn add_against_a_detached_pin_never_drops_cni_netns() {
    let ws = TempWorkspace::new("dead-pin-add");
    let bin_dir = ws.subdir("bin");
    let trace = ws.root.join("trace.log");
    write_executable(
        &bin_dir.join("strict-ns"),
        &format!(
            r#"#!/bin/sh
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}}'
  exit 0
fi
cat >/dev/null
echo "$CNI_COMMAND|${{CNI_NETNS-<unset>}}" >> "{trace}"
if [ "$CNI_COMMAND" = "DEL" ] && [ -z "$CNI_NETNS" ]; then exit 0; fi
magic=$(stat -L -f -c %t "$CNI_NETNS" 2>/dev/null) || magic=missing
case "$magic" in
  6e736673|9fa0) ;;
  *) echo '{{"cniVersion":"1.1.0","code":999,"msg":"unknown FS magic"}}'; exit 1 ;;
esac
echo '{{"cniVersion":"1.1.0","ips":[{{"address":"10.242.0.6/24"}}]}}'
exit 0
"#,
            trace = trace.display()
        ),
    );
    let rt = CniRuntime::new(CniRuntimeConfig {
        conf_dir: ws.subdir("net.d"),
        bin_dirs: vec![bin_dir],
        state_dir: ws.subdir("results"),
        netns_dir: ws.subdir("netns"),
        timeout: Duration::from_secs(10),
        mtu_policy: MtuPolicy::Disabled,
        sysfs_net_dir: ws.subdir("sysfs"),
        flannel_net_conf_path: ws.root.join("flannel-net-conf.json"),
    });
    let cfg = NetworkConfigList::from_json_str(
        r#"{"cniVersion":"1.1.0","name":"strict-net","plugins":[{"type":"strict-ns"}]}"#,
        true,
    )
    .unwrap();
    let pin = detached_pin(&ws);
    let cid = derive_sandbox_container_id("pod-dead-pin-add", 0);
    let err = rt.add(&cfg, &Attachment::new(&cid, &pin)).unwrap_err();
    assert_eq!(err.plugin_error().expect("plugin error").code, 999, "{err}");
    assert_eq!(
        trace_lines(&ws),
        vec![format!("ADD|{}", pin.display()), "DEL|<unset>".to_owned()],
        "exactly one ADD (with CNI_NETNS); only the rollback DEL omits it"
    );
    assert!(rt.journal().list_pending().unwrap().is_empty());
}

/// The exact sonobuoy-quick state with stock plugins: a real `nsfs` pin is
/// ADDed through `ptp` + `host-local`, then its bind mount is detached
/// WITHOUT unlinking the mountpoint file. `DEL` still succeeds and
/// `host-local` releases the IP.
#[test]
fn real_ptp_del_succeeds_after_the_netns_pin_was_unmounted_but_not_unlinked() {
    if !require_privileged_cni(
        "real_ptp_del_succeeds_after_the_netns_pin_was_unmounted_but_not_unlinked",
        &["ptp", "host-local"],
    ) {
        return;
    }
    let ws = TempWorkspace::new("ptp-dead-pin");
    let ipam_dir = ws.subdir("ipam");
    let empty_sysfs = ws.subdir("sysfs");
    let rt = make_runtime(&ws, MtuPolicy::Disabled, empty_sysfs);
    let cfg = NetworkConfigList::from_json_str(
        &format!(
            r#"{{
                "cniVersion": "1.0.0",
                "name": "rk-ptp-dead-pin",
                "plugins": [{{
                    "type": "ptp",
                    "ipam": {{
                        "type": "host-local",
                        "dataDir": "{ipam}",
                        "ranges": [[{{
                            "subnet": "10.243.7.0/24",
                            "rangeStart": "10.243.7.5",
                            "rangeEnd": "10.243.7.10"
                        }}]]
                    }}
                }}]
            }}"#,
            ipam = ipam_dir.display()
        ),
        true,
    )
    .unwrap();
    let ns = rt.netns().create("rk-e2e-ptp-dead-pin").unwrap();
    let cid = derive_sandbox_container_id("pod-uid-ptp-dead-pin", 0);
    let att = Attachment::new(&cid, &ns.path).with_ifname("eth0");
    let res = rt.add(&cfg, &att).expect("ptp ADD");
    assert_eq!(
        res.pod_ips("eth0", false),
        vec!["10.243.7.5".parse::<IpAddr>().unwrap()]
    );
    let ip_file = ipam_dir.join("rk-ptp-dead-pin").join("10.243.7.5");
    assert!(ip_file.exists(), "host-local lease after ADD");
    assert_eq!(
        rk_cni::classify_del_netns(&ns.path),
        rk_cni::DelNetns::Namespace
    );

    // Detach the nsfs bind mount but KEEP the mountpoint file.
    rustix::mount::unmount(&ns.path, rustix::mount::UnmountFlags::DETACH).unwrap();
    assert!(ns.path.exists(), "the detached pin file is still on disk");
    assert_eq!(
        rk_cni::classify_del_netns(&ns.path),
        rk_cni::DelNetns::Detached
    );

    rt.del(&cfg, &att)
        .expect("ptp DEL must succeed against a detached pin");
    assert!(!ip_file.exists(), "host-local released the IP");
    assert!(
        !rt.journal()
            .committed_path("rk-ptp-dead-pin", &cid, "eth0")
            .exists(),
        "committed record retired"
    );
    rt.del(&cfg, &att).expect("repeated DEL stays idempotent");
    rt.netns().delete(&ns.path).unwrap();
}

// ============================================================================
// F-280: CNI 0.1.0 – 0.4.0 configs (stock flannel 0.3.1, bridge 0.3.x / 0.4.0)
// load, are selected and run, and their plugins' results are read
// (unprivileged fake plugins named like the stock ones).
// ============================================================================

const F280_ALL: &str = r#""0.1.0","0.2.0","0.3.0","0.3.1","0.4.0","1.0.0""#;
/// bridge + host-local's result shape at 0.3.x / 0.4.0 (what flannel returns).
const F280_RES_0X: &str = r#"{"cniVersion":"@VER@","interfaces":[{"name":"cni0","mac":"aa:bb:cc:dd:ee:01"},{"name":"veth1","mac":"aa:bb:cc:dd:ee:02"},{"name":"eth0","mac":"aa:bb:cc:dd:ee:03","sandbox":"/run/netns/f280"}],"ips":[{"version":"4","interface":2,"address":"10.244.1.5/24","gateway":"10.244.1.1"}],"routes":[{"dst":"10.244.0.0/16"},{"dst":"0.0.0.0/0","gw":"10.244.1.1"}],"dns":{}}"#;
const F280_RES_020: &str = r#"{"cniVersion":"@VER@","ip4":{"ip":"10.22.0.5/16","gateway":"10.22.0.1","routes":[{"dst":"0.0.0.0/0"}]},"dns":{}}"#;

/// A fake plugin `name` that logs `name:CMD:<stdin>` to `trace` and prints
/// `add_out` (`@VER@` = the stdin's `cniVersion`) on `ADD`. `versions`:
/// its `VERSION` list, or `None` for a plugin older than `VERSION`.
fn f280_plugin(bin: &Path, name: &str, trace: &Path, versions: Option<&str>, add_out: &str) {
    let version = versions.map_or_else(
        || r#"echo '{"code":4,"msg":"unknown CNI_COMMAND: VERSION"}'; exit 1"#.to_owned(),
        |v| format!(r#"echo '{{"cniVersion":"0.4.0","supportedVersions":[{v}]}}'; exit 0"#),
    );
    let script = r#"#!/usr/bin/env bash
if [ "$CNI_COMMAND" = "VERSION" ]; then
  @VERSION@
fi
stdin=$(cat)
echo "@NAME@:$CNI_COMMAND:$stdin" >> "@TRACE@"
VER="$(printf '%s' "$stdin" | sed -n 's/.*"cniVersion":"\([^"]*\)".*/\1/p')"
if [ "$CNI_COMMAND" = "ADD" ]; then
  printf '%s\n' '@OUT@' | sed "s/@VER@/$VER/"
fi
exit 0
"#
    .replace("@VERSION@", &version)
    .replace("@NAME@", name)
    .replace("@TRACE@", &trace.display().to_string())
    .replace("@OUT@", add_out);
    write_executable(&bin.join(name), &script);
}

fn f280_runtime(ws: &TempWorkspace, bin: PathBuf) -> CniRuntime {
    CniRuntime::new(CniRuntimeConfig {
        conf_dir: ws.subdir("net.d"),
        bin_dirs: vec![bin],
        state_dir: ws.subdir("results"),
        netns_dir: ws.subdir("netns"),
        timeout: Duration::from_secs(10),
        mtu_policy: MtuPolicy::Disabled,
        sysfs_net_dir: ws.subdir("sysfs"),
        flannel_net_conf_path: ws.root.join("flannel-net-conf.json"),
    })
}

/// `(plugin, command, stdin)` of every logged invocation.
fn f280_trace(trace: &Path) -> Vec<(String, String, serde_json::Value)> {
    fs::read_to_string(trace)
        .unwrap_or_default()
        .lines()
        .map(|l| {
            let mut it = l.splitn(3, ':');
            let (p, c, j) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
            (p.to_owned(), c.to_owned(), serde_json::from_str(j).unwrap())
        })
        .collect()
}

#[test]
fn f280_stock_flannel_and_bridge_0x_conflists_add_check_del() {
    let flannel = r#"{"name":"cbr0","cniVersion":"0.3.1","plugins":[{"type":"flannel","delegate":{"hairpinMode":true,"isDefaultGateway":true}},{"type":"portmap","capabilities":{"portMappings":true}}]}"#.to_owned();
    let bridge = |v: &str| {
        format!(
            r#"{{"cniVersion":"{v}","name":"containerd-net","plugins":[{{"type":"bridge","bridge":"cni0","isGateway":true,"ipMasq":true,"promiscMode":true,"ipam":{{"type":"host-local","ranges":[[{{"subnet":"10.88.0.0/16"}}]],"routes":[{{"dst":"0.0.0.0/0"}}]}}}},{{"type":"portmap","capabilities":{{"portMappings":true}}}}]}}"#
        )
    };
    let mut ran = Vec::new();
    for (v, conf, first) in [
        ("0.3.1", flannel, "flannel"),
        ("0.3.0", bridge("0.3.0"), "bridge"),
        ("0.3.1", bridge("0.3.1"), "bridge"),
        ("0.4.0", bridge("0.4.0"), "bridge"),
    ] {
        let ws = TempWorkspace::new("f280-0x");
        let bin = ws.subdir("bin");
        let trace = ws.root.join("trace.log");
        for p in ["flannel", "bridge", "portmap"] {
            f280_plugin(&bin, p, &trace, Some(F280_ALL), F280_RES_0X);
        }
        let rt = f280_runtime(&ws, bin);
        fs::write(ws.subdir("net.d").join("10-net.conflist"), &conf).unwrap();
        fs::write(
            ws.subdir("net.d").join("20-later.conflist"),
            r#"{"cniVersion":"1.0.0","name":"later","plugins":[{"type":"portmap"}]}"#,
        )
        .unwrap();
        // Selection: the 0.x file is the default network.
        let cfg = rt.discover_default_network().unwrap();
        assert_eq!(cfg.cni_version, v, "{first} {v}: selected");

        let cid = derive_sandbox_container_id(&format!("pod-f280-{first}-{v}"), 0);
        let att =
            Attachment::new(&cid, "/run/netns/f280").with_runtime_config(RuntimeConfigInput {
                port_mappings: vec![PortMapping {
                    host_port: 8080,
                    container_port: 80,
                    protocol: "tcp".to_owned(),
                    host_ip: String::new(),
                }],
                ..RuntimeConfigInput::default()
            });
        let res = rt.add(&cfg, &att).expect("ADD of a stock 0.x chain");
        assert_eq!(res.cni_version, v);
        assert_eq!(
            res.pod_ips("eth0", false),
            vec!["10.244.1.5".parse::<IpAddr>().unwrap()],
            "{first} {v}: pod IP from the 0.x result"
        );
        assert_eq!(res.ips[0].interface, Some(2));
        let check = rt.check(&cfg, &att);
        if v == "0.4.0" {
            check.expect("CHECK at 0.4.0");
        } else {
            assert!(
                matches!(
                    check.unwrap_err().kind(),
                    CniErrorKind::UnsupportedVersion { .. }
                ),
                "{v}: CHECK needs 0.4.0"
            );
        }
        rt.del(&cfg, &att).unwrap();

        let log = f280_trace(&trace);
        let of = |cmd: &str| {
            log.iter()
                .filter(|(_, c, _)| c == cmd)
                .map(|(p, _, j)| (p.clone(), j.clone()))
                .collect::<Vec<_>>()
        };
        let adds = of("ADD");
        assert_eq!(
            adds.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
            vec![first, "portmap"]
        );
        for (p, j) in log.iter().map(|(p, _, j)| (p, j)) {
            assert_eq!(j["cniVersion"], v, "{p}: runs at the config's version");
        }
        assert!(adds[0].1.get("prevResult").is_none());
        let prev = &adds[1].1["prevResult"];
        assert_eq!(prev["cniVersion"], v);
        assert_eq!(
            prev["ips"][0]["version"], "4",
            "{v}: ips[].version is passed on"
        );
        assert_eq!(prev["ips"][0]["interface"], 2);
        let dels = of("DEL");
        assert_eq!(
            dels.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
            vec!["portmap", first],
            "strict reverse DEL"
        );
        for (p, j) in &dels {
            assert_eq!(
                j.get("prevResult").is_some(),
                v == "0.4.0",
                "{p} DEL at {v}: prevResult only from 0.4.0 (libcni)"
            );
        }
        let checks = of("CHECK");
        assert_eq!(checks.len(), if v == "0.4.0" { 2 } else { 0 });
        assert!(
            checks
                .iter()
                .all(|(_, j)| j["prevResult"]["ips"][0]["address"] == "10.244.1.5/24")
        );
        ran.push(format!("{first}@{v}"));
    }
    assert_eq!(
        ran,
        vec![
            "flannel@0.3.1",
            "bridge@0.3.0",
            "bridge@0.3.1",
            "bridge@0.4.0"
        ]
    );
}

#[test]
fn f280_v020_configs_and_version_less_plugins() {
    let ws = TempWorkspace::new("f280-020");
    let bin = ws.subdir("bin");
    let trace = ws.root.join("trace.log");
    f280_plugin(&bin, "bridge", &trace, Some(F280_ALL), F280_RES_020);
    f280_plugin(&bin, "tuning", &trace, Some(F280_ALL), F280_RES_020);
    f280_plugin(&bin, "oldplug", &trace, None, F280_RES_020);
    let rt = f280_runtime(&ws, bin);
    let pod = vec!["10.22.0.5".parse::<IpAddr>().unwrap()];

    // 0.2.0 single-plugin .conf: ip4 read as the pod IP, DEL without prevResult.
    let conf = NetworkConfigList::from_json_str(
        r#"{"cniVersion":"0.2.0","name":"mynet","type":"bridge","bridge":"cni0","ipam":{"type":"host-local","subnet":"10.22.0.0/16"}}"#,
        false,
    )
    .unwrap();
    let att = Attachment::new(
        derive_sandbox_container_id("pod-f280-020", 0),
        "/run/netns/f280",
    );
    let res = rt.add(&conf, &att).expect("ADD at 0.2.0");
    assert_eq!(
        (res.cni_version.as_str(), res.pod_ips("eth0", false)),
        ("0.2.0", pod.clone())
    );
    rt.del(&conf, &att).unwrap();

    // 0.2.0 two-plugin chain: the second plugin's prevResult is 0.2.0-shaped.
    let chain = NetworkConfigList::from_json_str(
        r#"{"cniVersion":"0.2.0","name":"chain020","plugins":[{"type":"bridge"},{"type":"tuning"}]}"#,
        true,
    )
    .unwrap();
    let att2 = Attachment::new(
        derive_sandbox_container_id("pod-f280-chain", 0),
        "/run/netns/f280",
    );
    assert_eq!(rt.add(&chain, &att2).unwrap().pod_ips("eth0", false), pod);
    rt.del(&chain, &att2).unwrap();

    // A plugin older than VERSION speaks 0.1.0 only.
    let old = NetworkConfigList::from_json_str(
        r#"{"cniVersion":"0.1.0","name":"oldnet","type":"oldplug"}"#,
        false,
    )
    .unwrap();
    let att3 = Attachment::new(
        derive_sandbox_container_id("pod-f280-old", 0),
        "/run/netns/f280",
    );
    assert_eq!(
        rt.add(&old, &att3)
            .expect("ADD at 0.1.0")
            .pod_ips("eth0", false),
        pod
    );
    rt.del(&old, &att3).unwrap();
    let old031 = NetworkConfigList::from_json_str(
        r#"{"cniVersion":"0.3.1","name":"oldnet31","plugins":[{"type":"oldplug"}]}"#,
        true,
    )
    .unwrap();
    let att4 = Attachment::new(
        derive_sandbox_container_id("pod-f280-old31", 0),
        "/run/netns/f280",
    );
    let err = rt.add(&old031, &att4).unwrap_err();
    assert!(
        matches!(err.kind(), CniErrorKind::UnsupportedVersion { .. }),
        "{err}"
    );

    let log = f280_trace(&trace);
    let seen: Vec<String> = log.iter().map(|(p, c, _)| format!("{p}:{c}")).collect();
    assert_eq!(
        seen,
        vec![
            "bridge:ADD",
            "bridge:DEL",
            "bridge:ADD",
            "tuning:ADD",
            "tuning:DEL",
            "bridge:DEL",
            "oldplug:ADD",
            "oldplug:DEL",
        ]
    );
    let tuning_add = &log[3].2;
    assert_eq!(tuning_add["prevResult"]["ip4"]["ip"], "10.22.0.5/16");
    assert_eq!(
        tuning_add["prevResult"]["ip4"]["routes"][0]["dst"],
        "0.0.0.0/0"
    );
    assert!(
        tuning_add["prevResult"].get("ips").is_none(),
        "0.2.0 shape, not 1.0"
    );
    assert!(
        log.iter()
            .filter(|(_, c, _)| c == "DEL")
            .all(|(_, _, j)| j.get("prevResult").is_none())
    );
}
