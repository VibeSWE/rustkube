//! `hostNetwork` (CNI skipped) vs CNI pods, and cleanup on sandbox /
//! network / volume setup failures with back-off retries.

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::adapters::CniAddGate;
use rk_kubelet::node::PodNetworkHold;
use rk_kubelet::runtime::{PodNetwork as _, PodRuntime, SandboxConfig};

use crate::harness::{HOST_IP, Harness, config, container, pod, wait_until};

#[test]
fn dual_stack_status_preserves_primary_and_both_address_lists() {
    use rk_kubelet::status::{PodStatusInput, compute_pod_status};
    use std::time::SystemTime;

    let ips = vec!["192.0.2.1".to_owned(), "fd77:1::1".to_owned()];
    let input = PodStatusInput {
        host_ip: "192.0.2.1".into(),
        secondary_host_ip: Some("fd77:1::1".into()),
        pod_ips: ips.clone(),
        ..Default::default()
    };
    let status = compute_pod_status(&v1::Pod::default(), &input, SystemTime::UNIX_EPOCH);
    assert_eq!(status.host_ip, "192.0.2.1");
    assert_eq!(status.pod_ip, status.host_ip);
    assert_eq!(
        status
            .host_ips
            .into_iter()
            .map(|i| i.ip)
            .collect::<Vec<_>>(),
        ips
    );
    assert_eq!(
        status.pod_ips.into_iter().map(|i| i.ip).collect::<Vec<_>>(),
        ips
    );
}

#[tokio::test(start_paused = true)]
async fn host_network_pods_skip_cni_and_use_the_host_ip() {
    let h = Harness::start().await;
    let mut p = pod("hostnet", vec![container("app")]);
    p.spec.host_network = true;
    let created = h.create_pod(&p);
    wait_until("running", Duration::from_secs(10), || {
        h.pod("hostnet")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let p = h.pod("hostnet").expect("pod");
    assert_eq!(p.status.pod_ip, HOST_IP);
    assert_eq!(p.status.pod_ips.len(), 1);
    assert!(h.net.setups().is_empty(), "no CNI ADD for hostNetwork");

    h.api
        .delete::<v1::Pod>("default", "hostnet", Some(1))
        .expect("delete");
    wait_until("deleted", Duration::from_secs(10), || {
        h.pod("hostnet").is_none()
    })
    .await;
    assert!(
        !h.net.teardowns().contains(&created.metadata.uid),
        "no CNI DEL for hostNetwork"
    );
    h.kubelet.shutdown().await;
}

/// B4 (cutover blocker): the `hostNetwork` flag reaches the runtime's
/// sandbox request (so `rustkube-rt` creates no netns), the pod never touches
/// CNI (`ADD` / `CHECK`-style status / `DEL`), and every node InternalIP is
/// reported as `podIP` / `podIPs` (upstream: dual-stack host IPs, in order)
/// — also after a kubelet restart adopts the running sandbox.
#[tokio::test(start_paused = true)]
async fn host_network_sandbox_request_and_dual_stack_host_ips_survive_restart() {
    const HOST_IP6: &str = "fd00::10";
    let mut cfg = config();
    cfg.internal_ips = vec![HOST_IP.to_owned(), HOST_IP6.to_owned()];
    let mut h = Harness::start_with(cfg).await;
    let mut p = pod("hostnet-ds", vec![container("app")]);
    p.spec.host_network = true;
    p.spec.dns_policy = "ClusterFirstWithHostNet".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    let host_ips =
        |p: &v1::Pod| -> Vec<String> { p.status.pod_ips.iter().map(|ip| ip.ip.clone()).collect() };
    wait_until("running", Duration::from_secs(10), || {
        h.pod("hostnet-ds")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let req = h.rt.sandbox_request(&uid).expect("sandbox requested");
    assert!(req.host_network, "hostNetwork reaches the runtime: {req:?}");
    assert!(h.rt.sandbox_config(&uid).is_some_and(|c| c.host_network));
    let got = h.pod("hostnet-ds").expect("pod");
    assert_eq!(got.status.pod_ip, HOST_IP);
    assert_eq!(host_ips(&got), [HOST_IP, HOST_IP6]);
    assert_eq!(
        got.status
            .host_ips
            .iter()
            .map(|ip| ip.ip.as_str())
            .collect::<Vec<_>>(),
        [HOST_IP, HOST_IP6]
    );
    assert_eq!(got.status.host_ip, HOST_IP);
    assert!(h.net.setups().is_empty(), "no CNI ADD for hostNetwork");
    assert!(!h.net.attached().contains(&uid), "no CNI attachment");

    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let got = h.pod("hostnet-ds").expect("pod");
    assert_eq!(got.status.phase, "Running");
    assert_eq!(got.status.pod_ip, HOST_IP, "adopted: still the node IP");
    assert_eq!(host_ips(&got), [HOST_IP, HOST_IP6]);
    assert_eq!(
        got.status
            .host_ips
            .iter()
            .map(|ip| ip.ip.as_str())
            .collect::<Vec<_>>(),
        [HOST_IP, HOST_IP6]
    );
    assert!(h.net.setups().is_empty(), "no CNI ADD after a restart");
    assert_eq!(h.rt.sandbox_uids(), std::slice::from_ref(&uid));
    assert_eq!(
        h.ops_matching("start app#").len(),
        1,
        "sandbox + container adopted, not recreated"
    );

    h.api
        .delete::<v1::Pod>("default", "hostnet-ds", Some(1))
        .expect("delete");
    wait_until("deleted", Duration::from_secs(10), || {
        h.pod("hostnet-ds").is_none()
    })
    .await;
    assert!(
        !h.net.teardowns().contains(&uid),
        "no CNI DEL for hostNetwork"
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn cni_pods_get_a_pod_ip_and_are_detached_on_deletion() {
    let h = Harness::start().await;
    let created = h.create_pod(&pod("cni", vec![container("app")]));
    let uid = created.metadata.uid.clone();
    wait_until("running", Duration::from_secs(10), || {
        h.pod("cni").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let p = h.pod("cni").expect("pod");
    assert!(p.status.pod_ip.starts_with("10.88."));
    assert_eq!(h.net.setups(), vec![uid.clone()]);
    assert!(h.net.attached().contains(&uid));
    h.api
        .delete::<v1::Pod>("default", "cni", Some(1))
        .expect("delete");
    wait_until("deleted", Duration::from_secs(10), || {
        h.pod("cni").is_none()
    })
    .await;
    assert!(!h.net.attached().contains(&uid));
    assert!(h.net.teardowns().contains(&uid));
    h.kubelet.shutdown().await;
}

/// Conformance `[sig-network] HostPort validates that there is no conflict
/// between pods with same hostPort but different hostIP and protocol`:
/// all three pods are admitted and running, and each one's CNI `ADD`
/// carries exactly its own `(hostIP, hostPort, protocol) → containerPort`
/// forward (what the `portmap` plugin installs), so traffic to
/// `127.0.0.1:54323/tcp`, `<node>:54323/tcp` and `<node>:54323/udp` each
/// reaches its own pod. Deleting the pods detaches every attachment (`DEL`
/// replays the journaled mappings: the forwarding rules go with the pod).
#[tokio::test(start_paused = true)]
async fn host_port_pods_on_distinct_host_ip_or_protocol_each_get_their_forward() {
    use rk_kubelet::runtime::{HostPortMapping, PortProtocol};
    let h = Harness::start().await;
    let mk = |name: &str, ip: &str, proto: &str| {
        let mut c = container("agnhost");
        c.ports = vec![v1::ContainerPort {
            host_ip: ip.to_owned(),
            protocol: proto.to_owned(),
            host_port: 54323,
            container_port: 8080,
            ..v1::ContainerPort::default()
        }];
        pod(name, vec![c])
    };
    let cases = [
        ("pod1", "127.0.0.1", "TCP", PortProtocol::Tcp),
        ("pod2", HOST_IP, "TCP", PortProtocol::Tcp),
        ("pod3", HOST_IP, "UDP", PortProtocol::Udp),
    ];
    let mut uids = Vec::new();
    for (name, ip, proto, _) in cases {
        uids.push(h.create_pod(&mk(name, ip, proto)).metadata.uid);
    }
    for (name, ..) in cases {
        wait_until(name, Duration::from_secs(10), || {
            h.pod(name).is_some_and(|p| p.status.phase == "Running")
        })
        .await;
    }
    for ((_, ip, _, protocol), uid) in cases.iter().zip(&uids) {
        assert_eq!(
            h.net.port_mappings(uid),
            Some(vec![HostPortMapping {
                host_port: 54323,
                container_port: 8080,
                protocol: *protocol,
                host_ip: (*ip).to_owned(),
            }]),
            "{ip}/{protocol:?}"
        );
    }
    for (name, ..) in cases {
        h.api
            .delete::<v1::Pod>("default", name, Some(1))
            .expect("delete");
    }
    wait_until("deleted", Duration::from_secs(10), || {
        cases.iter().all(|(name, ..)| h.pod(name).is_none())
    })
    .await;
    for uid in &uids {
        assert!(!h.net.attached().contains(uid));
        assert!(h.net.teardowns().contains(uid));
    }
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn cni_failure_cleans_up_the_sandbox_and_retries_with_back_off() {
    let h = Harness::start().await;
    h.net.fail_setups(2);
    let created = h.create_pod(&pod("flaky-net", vec![container("app")]));
    let uid = created.metadata.uid.clone();
    wait_until("running", Duration::from_secs(120), || {
        h.pod("flaky-net")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    assert_eq!(h.net.setups().len(), 3);
    assert_eq!(
        h.net.teardowns().iter().filter(|u| **u == uid).count(),
        2,
        "every failed ADD is followed by DEL"
    );
    let removes = h.ops_matching(&format!("remove_sandbox {uid}"));
    assert_eq!(removes.len(), 2, "failed sandboxes are removed");
    let creates = h.ops_matching(&format!("create_sandbox {uid}"));
    assert_eq!(creates.len(), 3);
    let gaps: Vec<u128> = creates
        .windows(2)
        .map(|w| w[1].at.duration_since(w[0].at).as_millis())
        .collect();
    // Short not-ready back-off (100 ms, 200 ms, …): never the 10 s
    // `POD_RESYNC` / CrashLoop back-off.
    assert!(
        (100..1000).contains(&gaps[0]) && (200..1000).contains(&gaps[1]),
        "sandbox retries back off briefly: {gaps:?} ms"
    );
    assert!(h.has_event(
        "FailedCreatePodSandBox",
        "failed to setup network for sandbox"
    ));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn sandbox_and_volume_failures_are_retried() {
    let h = Harness::start().await;
    h.rt.fail_sandbox_creates(1);
    h.vols.fail_setups(1);
    h.create_pod(&pod("retry", vec![container("app")]));
    wait_until("running", Duration::from_secs(120), || {
        h.pod("retry").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    assert!(h.has_event("FailedMount", "injected volume setup failure"));
    assert!(h.has_event(
        "FailedCreatePodSandBox",
        "injected sandbox creation failure"
    ));
    h.kubelet.shutdown().await;
}

/// Astra R1 BLOCKER #2 (a) + (c): the orphan sweep (no Pod object to
/// consult) releases an API-less **hostNetwork** sandbox with ZERO CNI
/// `DEL` calls — a `DEL` without an attachment record would run the node's
/// default plugin chain — while a regular orphan sandbox next to it still
/// gets its `DEL`.
#[tokio::test(start_paused = true)]
async fn orphan_host_network_sandbox_cleanup_never_calls_cni_del() {
    let h = Harness::start().await;
    for (uid, host_network) in [("orphan-hn", true), ("orphan-cni", false)] {
        h.rt.create_sandbox(&SandboxConfig {
            pod_uid: uid.to_owned(),
            name: uid.to_owned(),
            namespace: "default".to_owned(),
            host_network,
            ..SandboxConfig::default()
        })
        .await
        .expect("sandbox");
    }
    assert_eq!(h.kubelet.recover_existing_pods().await.expect("sweep"), 2);
    let dels = h.net.teardowns();
    assert!(
        !dels.iter().any(|u| u == "orphan-hn"),
        "no CNI DEL for a hostNetwork orphan: {dels:?}"
    );
    assert!(
        dels.iter().any(|u| u == "orphan-cni"),
        "a regular orphan still gets its CNI DEL: {dels:?}"
    );
    assert!(h.rt.sandbox_uids().is_empty(), "both sandboxes released");
    h.kubelet.shutdown().await;
}

/// Runs a hostNetwork and a regular pod, stops the kubelet, then runs the
/// owned-runtime shutdown teardown — with the runtime alive or (offline
/// path) dead — and returns `(hostNetwork uid, regular uid, DEL calls)`.
async fn shutdown_teardown_dels(dead_runtime: bool) -> (String, String, Vec<String>) {
    let h = Harness::start().await;
    let mut hn = pod("hostnet", vec![container("app")]);
    hn.spec.host_network = true;
    let hn_uid = h.create_pod(&hn).metadata.uid;
    let cni_uid = h
        .create_pod(&pod("cni", vec![container("app")]))
        .metadata
        .uid;
    let running = |name: &str| h.pod(name).is_some_and(|p| p.status.phase == "Running");
    wait_until("both running", Duration::from_secs(10), || {
        running("hostnet") && running("cni")
    })
    .await;
    h.kubelet.shutdown().await;
    assert!(h.net.attached().contains(&cni_uid));
    if dead_runtime {
        h.rt.set_healthy(false);
    }
    let released = h
        .kubelet
        .teardown_all_pods_for_shutdown()
        .await
        .expect("shutdown teardown");
    assert_eq!(released, 2);
    assert!(h.rt.sandbox_uids().is_empty(), "both sandboxes released");
    if dead_runtime {
        let ops = h.rt.op_names();
        assert!(
            ops.contains(&format!("release_pod_offline {hn_uid}")),
            "offline path: {ops:?}"
        );
    }
    (hn_uid, cni_uid, h.net.teardowns())
}

/// Astra R1 BLOCKER #2 (b) + (c), runtime alive: the owned-runtime shutdown
/// teardown never calls CNI `DEL` for a hostNetwork sandbox, but still does
/// for a regular one.
#[tokio::test(start_paused = true)]
async fn shutdown_teardown_skips_cni_del_for_host_network_pods() {
    let (hn, cni, dels) = shutdown_teardown_dels(false).await;
    assert!(!dels.contains(&hn), "no CNI DEL for hostNetwork: {dels:?}");
    assert!(dels.contains(&cni), "regular pod still DELs: {dels:?}");
}

/// Astra R1 BLOCKER #2 (b) + (c), runtime dead: the OFFLINE shutdown
/// teardown keeps the sandbox's network mode (on-host record, no runtime
/// call) and skips CNI `DEL` for the hostNetwork pod only.
#[tokio::test(start_paused = true)]
async fn offline_shutdown_teardown_skips_cni_del_for_host_network_pods() {
    let (hn, cni, dels) = shutdown_teardown_dels(true).await;
    assert!(!dels.contains(&hn), "no CNI DEL for hostNetwork: {dels:?}");
    assert!(dels.contains(&cni), "regular pod still DELs: {dels:?}");
}

/// Defensive fail-safe (post-merge P0 on `cbc51413`): when an orphan sweep
/// retries a pod whose sandbox and network-mode marker are already gone (for
/// example a legacy checkpoint without an `H` record, or a volume-only
/// leftover), the missing marker is read as `SandboxNetworkMode::Unknown` and
/// skips CNI `DEL` instead of falling through to the default CNI plugin.
#[tokio::test(start_paused = true)]
async fn orphan_with_unknown_network_mode_skips_cni_del_and_records_skip() {
    use rk_kubelet::allocation::ALLOCATED_FILE;
    use rk_kubelet::checkpoint::CheckpointDir;

    let cp = Arc::new(CheckpointDir::in_memory());
    // Legacy v1 allocation checkpoint without any `H` line and with no sandbox
    // present in the runtime.
    let legacy = b"v1\nP\tlegacy-uid\t500\t104857600\nC\tlegacy-uid\tc1\t500m\t-\t100Mi\t-\n";
    cp.store(ALLOCATED_FILE, legacy).expect("store legacy ckpt");

    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&cp));
    let h = Harness::start_with(cfg).await;
    wait_until(
        "legacy checkpoint released",
        Duration::from_secs(30),
        || h.kubelet.allocation().admitted_total() == (0, 0) && !h.kubelet.orphans_pending(),
    )
    .await;
    let dels = h.net.teardowns();
    assert!(
        !dels.iter().any(|u| u == "legacy-uid"),
        "unknown network mode must NEVER invoke CNI DEL: {dels:?}"
    );
    assert!(
        h.kubelet.stats().unknown_network_mode_skips >= 1,
        "unknown network mode skip must be recorded in KubeletStats"
    );
    h.kubelet.shutdown().await;
}

/// Astra R1 P1 BLOCKER (R2): a missing or corrupt `host_network_pods_state`
/// sidecar MUST NEVER fail kubelet startup; the pod's allocation is still
/// recovered and cleaned up, its network mode degrades to `Unknown`, and no
/// CNI `DEL` is invoked.
#[tokio::test(start_paused = true)]
async fn corrupt_or_missing_host_network_sidecar_starts_cleanly_and_skips_cni_del() {
    use rk_kubelet::allocation::{ALLOCATED_FILE, HOST_NETWORK_FILE};
    use rk_kubelet::checkpoint::CheckpointDir;

    for (label, sidecar) in [
        ("missing", None),
        ("corrupt", Some(b"not-v1\tcorrupt-garbage\n".as_slice())),
    ] {
        let cp = Arc::new(CheckpointDir::in_memory());
        let alloc =
            b"v1\nP\torphan-sidecar\t500\t104857600\nC\torphan-sidecar\tc1\t500m\t-\t100Mi\t-\n";
        cp.store(ALLOCATED_FILE, alloc).expect("store alloc ckpt");
        if let Some(raw) = sidecar {
            cp.store(HOST_NETWORK_FILE, raw)
                .expect("store corrupt sidecar");
        }

        let mut cfg = config();
        cfg.checkpoints = Some(Arc::clone(&cp));
        let h = Harness::start_with(cfg).await;
        assert!(
            !h.kubelet.allocation().is_host_network("orphan-sidecar"),
            "{label}: missing/corrupt sidecar must not claim hostNetwork"
        );
        wait_until(
            "orphan allocation released despite missing/corrupt sidecar",
            Duration::from_secs(30),
            || h.kubelet.allocation().admitted_total() == (0, 0) && !h.kubelet.orphans_pending(),
        )
        .await;
        let dels = h.net.teardowns();
        assert!(
            !dels.iter().any(|u| u == "orphan-sidecar"),
            "{label}: unknown mode must NEVER invoke CNI DEL: {dels:?}"
        );
        assert!(
            h.kubelet.stats().unknown_network_mode_skips >= 1,
            "{label}: unknown network mode skip must be recorded"
        );
        h.kubelet.shutdown().await;
    }
}

/// F-208: while native NetworkPolicy enforcement is unverified the node
/// holds new pod networks: no CNI `ADD` (a `NetworkNotReady` event, the pod
/// stays pending), `hostNetwork` pods are unaffected; releasing the hold
/// lets the pod start.
#[tokio::test(start_paused = true)]
async fn a_held_pod_network_runs_no_cni_add_until_released() {
    let h = Harness::start().await;
    h.kubelet
        .health()
        .hold_pod_network(PodNetworkHold::BridgeFilter);
    let mut hostnet = pod("held-hostnet", vec![container("app")]);
    hostnet.spec.host_network = true;
    h.create_pod(&hostnet);
    h.create_pod(&pod("held", vec![container("app")]));
    wait_until("hostNetwork pod running", Duration::from_secs(10), || {
        h.pod("held-hostnet")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    wait_until("NetworkNotReady event", Duration::from_secs(10), || {
        h.has_event(
            "NetworkNotReady",
            "NetworkPolicy enforcement is not verified",
        )
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(h.net.setups().is_empty(), "no CNI ADD while held");
    assert_ne!(
        h.pod("held").map(|p| p.status.phase),
        Some("Running".to_owned())
    );

    h.kubelet
        .health()
        .release_pod_network(PodNetworkHold::BridgeFilter);
    wait_until("released pod running", Duration::from_secs(600), || {
        h.pod("held").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    assert_eq!(h.net.setups().len(), 1);
    h.kubelet.shutdown().await;
}

/// F-208 x F-158: the node's reason-keyed pod-network hold (F-208) and the
/// CNI `ADD` gate of pod-CIDR ownership (F-158) block new pod networks
/// independently: with both active, releasing either one alone still runs
/// no `ADD` (and never reports the network ready); only once both are
/// released does the pod start. `hostNetwork` pods are never blocked.
#[tokio::test(start_paused = true)]
async fn both_pod_network_holds_must_clear_before_a_cni_add() {
    let h = Harness::start().await;
    let gate = CniAddGate::closed();
    h.net.set_add_gate(gate.clone());
    h.kubelet
        .health()
        .hold_pod_network(PodNetworkHold::BridgeFilter);
    let mut hostnet = pod("both-hostnet", vec![container("app")]);
    hostnet.spec.host_network = true;
    h.create_pod(&hostnet);
    h.create_pod(&pod("both", vec![container("app")]));
    wait_until("hostNetwork pod running", Duration::from_secs(10), || {
        h.pod("both-hostnet")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let not_running = || h.pod("both").is_none_or(|p| p.status.phase != "Running");

    // Release the F-208 hold: the F-158 gate still blocks ADD.
    h.kubelet
        .health()
        .release_pod_network(PodNetworkHold::BridgeFilter);
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(
        h.net.setups().is_empty(),
        "the closed gate still blocks ADD"
    );
    assert!(not_running());
    assert!(!h.net.ready().await, "a closed gate is not network-ready");

    // Hold again, then open the gate: the F-208 hold still blocks ADD.
    h.kubelet
        .health()
        .hold_pod_network(PodNetworkHold::BridgeFilter);
    gate.open();
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(h.net.setups().is_empty(), "the F-208 hold still blocks ADD");
    assert!(not_running());
    assert!(h.kubelet.health().snapshot().pod_network_held());

    // Both cleared: the pod starts with exactly one ADD.
    h.kubelet
        .health()
        .release_pod_network(PodNetworkHold::BridgeFilter);
    wait_until("released pod running", Duration::from_secs(600), || {
        h.pod("both").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    assert_eq!(h.net.setups().len(), 1);
    h.kubelet.shutdown().await;
}

/// F-208 r2: a bridge-filter hold cannot filter a pod network attached
/// before it (running, or adopted after a restart): each such pod gets a
/// `NetworkPolicyNotEnforced` warning and the node one naming it; a
/// `hostNetwork` pod (no pod network) is not named.
#[tokio::test(start_paused = true)]
async fn a_bridge_filter_hold_names_the_pods_attached_before_it() {
    let h = Harness::start().await;
    let mut hostnet = pod("early-hostnet", vec![container("app")]);
    hostnet.spec.host_network = true;
    h.create_pod(&hostnet);
    h.create_pod(&pod("early", vec![container("app")]));
    wait_until("both running", Duration::from_secs(30), || {
        ["early", "early-hostnet"]
            .iter()
            .all(|n| h.pod(n).is_some_and(|p| p.status.phase == "Running"))
    })
    .await;
    assert!(
        !h.has_event("NetworkPolicyNotEnforced", ""),
        "nothing held yet"
    );

    h.kubelet
        .health()
        .hold_pod_network(PodNetworkHold::BridgeFilter);
    let named = |kind: &str, name: &str| {
        h.events().into_iter().any(|e| {
            e.reason == "NetworkPolicyNotEnforced"
                && e.involved_object.kind == kind
                && e.involved_object.name == name
        })
    };
    wait_until("affected pod warned", Duration::from_secs(30), || {
        named("Pod", "early")
    })
    .await;
    wait_until("node event names it", Duration::from_secs(30), || {
        h.has_event("NetworkPolicyNotEnforced", "default/early")
    })
    .await;
    assert!(
        !named("Pod", "early-hostnet"),
        "hostNetwork has no pod network"
    );
    assert!(
        !h.has_event("NetworkPolicyNotEnforced", "early-hostnet"),
        "hostNetwork pod not named"
    );
    h.kubelet.shutdown().await;
}

/// Opening, closing, and re-opening [`CniAddGate`] must wake `node_status_loop`
/// immediately rather than waiting for `node_status_update_frequency` (10 s
/// default; set to 300 s here so the periodic poll timer cannot mask a missed
/// wakeup).
#[tokio::test(start_paused = true)]
async fn cni_add_gate_open_and_close_update_node_ready_without_waiting_for_poll_interval() {
    let mut cfg = config();
    cfg.node_status_update_frequency = Duration::from_secs(300);
    let h = Harness::build(cfg);
    let gate = CniAddGate::closed();
    h.net.set_add_gate(gate.clone());
    h.kubelet.start().await.expect("start");

    let ready_cond = || {
        h.api
            .get::<v1::Node>("", crate::harness::NODE)
            .and_then(|n| n.status.conditions.into_iter().find(|c| c.type_ == "Ready"))
    };
    let initial = ready_cond().expect("registered");
    assert_eq!(initial.status, "False");
    assert!(
        initial.message.contains("NetworkReady=false"),
        "expected NetworkReady=false before gate opens: {initial:?}"
    );

    // Let node_status_loop settle into its 300 s select! sleep.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(ready_cond().expect("node").status, "False");

    // 1. Open the gate: Ready=True must publish well below the 300 s poll interval.
    let t_open = tokio::time::Instant::now();
    gate.open();
    wait_until("Ready=True after gate.open", Duration::from_secs(2), || {
        ready_cond().is_some_and(|c| c.status == "True")
    })
    .await;
    assert!(
        t_open.elapsed() < Duration::from_secs(2),
        "Ready=True waited on poll timer: {:?}",
        t_open.elapsed()
    );

    // 2. Close the gate (e.g. CIDR collision / quiesce): Ready=False must publish immediately.
    let t_close = tokio::time::Instant::now();
    gate.close();
    wait_until(
        "Ready=False after gate.close",
        Duration::from_secs(2),
        || {
            ready_cond()
                .is_some_and(|c| c.status == "False" && c.message.contains("NetworkReady=false"))
        },
    )
    .await;
    assert!(
        t_close.elapsed() < Duration::from_secs(2),
        "Ready=False waited on poll timer: {:?}",
        t_close.elapsed()
    );

    // 3. Re-open the gate: Ready=True recovers immediately and admits pods.
    let t_reopen = tokio::time::Instant::now();
    gate.open();
    wait_until("Ready=True after reopen", Duration::from_secs(2), || {
        ready_cond().is_some_and(|c| c.status == "True")
    })
    .await;
    assert!(t_reopen.elapsed() < Duration::from_secs(2));

    h.create_pod(&pod("after-reopen", vec![container("app")]));
    wait_until(
        "pod running after gate reopen",
        Duration::from_secs(30),
        || {
            h.pod("after-reopen")
                .is_some_and(|p| p.status.phase == "Running")
        },
    )
    .await;
    h.kubelet.shutdown().await;
}
