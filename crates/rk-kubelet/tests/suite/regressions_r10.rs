//! Regression tests for the R9 review of `rk-kubelet-core` (module of the
//! single `suite` test binary): a journal record stored under ANOTHER
//! sandbox's file name is never trusted (neither as "no attachment" by
//! `status`, nor replayed by `DEL`), and orphan teardown of a sandbox's
//! wrong-state `.committed` record replays its recorded pod arguments.

use rk_cni::{CniRuntime, derive_sandbox_container_id};
use rk_kubelet::adapters::CniNetwork;
use rk_kubelet::runtime::{NetworkAttachment, PodNetwork as _};

use crate::harness::NS;
use crate::regressions_r6::CniFixture;

fn read(p: &std::path::Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

/// Replaces `net-a`'s plugin with one tracing
/// `COMMAND|CNI_CONTAINERID|CNI_NETNS|CNI_ARGS` per invocation.
fn tracer_network(fx: &CniFixture) -> CniNetwork {
    use std::os::unix::fs::PermissionsExt as _;
    let script = format!(
        r#"#!/bin/sh
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}}'
  exit 0
fi
cat >/dev/null
echo "$CNI_COMMAND|$CNI_CONTAINERID|$CNI_NETNS|$CNI_ARGS" >> "{trace}"
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo '{{"cniVersion":"1.1.0","ips":[{{"address":"10.66.0.9/24"}}]}}'
fi
exit 0
"#,
        trace = fx.dir.join("trace.log").display(),
    );
    let plugin = fx.dir.join("bin").join("plug-a");
    std::fs::write(&plugin, script).expect("plugin");
    std::fs::set_permissions(&plugin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    CniNetwork::new(CniRuntime::new(fx.cni_cfg()))
}

/// A LIVE pinned-netns stand-in: a symlink to `/proc/self/ns/net`, which
/// `statfs` follows to `nsfs`, so `DEL` passes it as `CNI_NETNS` (a plain
/// empty file would be a DETACHED pin, which `DEL` omits).
fn attachment(fx: &CniFixture, uid: &str, name: &str) -> NetworkAttachment {
    let netns_dir = fx.dir.join("pinned");
    std::fs::create_dir_all(&netns_dir).expect("mkdir");
    let netns = netns_dir.join(uid);
    std::os::unix::fs::symlink("/proc/self/ns/net", &netns).expect("netns");
    NetworkAttachment {
        pod_uid: uid.to_owned(),
        name: name.to_owned(),
        namespace: NS.to_owned(),
        netns,
        ..NetworkAttachment::default()
    }
}

fn del_lines(trace: &str) -> Vec<&str> {
    trace.lines().filter(|l| l.starts_with("DEL|")).collect()
}

// ------------------------------------------------------------ P1-1

/// Sandbox `B`'s `.committed` file holds sandbox `A`'s otherwise valid
/// committed record: `status(B)` is inconclusive (never "no attachment"),
/// and `teardown(B)` runs `DEL` with `B`'s own container id and netns —
/// never `A`'s — leaving `A`'s attachment and record intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn record_of_another_sandbox_under_bs_name_is_never_trusted() {
    let fx = CniFixture::new("r10-identity");
    let net = tracer_network(&fx);
    let att_a = attachment(&fx, "pod-a", "web-a");
    let att_b = attachment(&fx, "pod-b", "web-b");
    let ips_a = net.setup(&att_a).await.expect("ADD A");
    net.setup(&att_b).await.expect("ADD B");
    let cid_a = derive_sandbox_container_id("pod-a", 0);
    let cid_b = derive_sandbox_container_id("pod-b", 0);
    let a_path = fx.committed_record("pod-a");
    let b_path = fx.committed_record("pod-b");
    std::fs::copy(&a_path, &b_path).expect("B's file holds A's record");

    let fresh = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    match fresh.status("pod-b").await {
        Err(_) => {}
        Ok(v) => panic!("status(B) trusted A's record under B's name: {v:?}"),
    }
    match net.status("pod-b").await {
        Err(_) => {}
        Ok(v) => panic!("cached status(B) trusted A's record: {v:?}"),
    }
    // `B` has no decodable record, so no digest proves the misfiled file
    // is `B`'s rather than `A`'s record on some network whose sanitized
    // prefix is also `net-a` (prefixes are never injective): `A` is
    // inconclusive too (fail closed, R13) until `DEL(B)` retires it.
    assert!(fresh.status("pod-a").await.is_err(), "unproven owner");

    let trace = fx.dir.join("trace.log");
    std::fs::write(&trace, "").expect("reset trace");
    fresh.teardown(&att_b).await.expect("teardown(B)");
    let log = read(&trace);
    let dels = del_lines(&log);
    assert_eq!(dels.len(), 1, "{log}");
    assert!(
        dels[0].starts_with(&format!("DEL|{cid_b}|{}|", att_b.netns.display())),
        "DEL(B) with B's own identity: {log}"
    );
    assert!(dels[0].contains("K8S_POD_NAME=web-b"), "{log}");
    assert!(
        !log.contains(&cid_a),
        "A's container id never replayed: {log}"
    );
    assert!(
        !log.contains(&att_a.netns.display().to_string()),
        "A's netns never replayed: {log}"
    );
    assert!(!b_path.exists(), "the misfiled record is retired by DEL(B)");
    assert!(a_path.exists(), "A's own record is untouched");
    assert_eq!(fresh.status("pod-b").await.expect("status(B)"), None);
    assert_eq!(fresh.status("pod-a").await.expect("status(A)"), Some(ips_a));
}

// ------------------------------------------------------------ P2-4

/// Orphan teardown (no API object: the sweep's attachment has an empty
/// pod name / namespace) of sandbox `U` whose own `.committed` record only
/// has a wrong `state`: the plugin `DEL` still receives `U`'s ORIGINAL
/// `K8S_POD_NAME` / `K8S_POD_NAMESPACE` and netns from the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn orphan_teardown_of_wrong_state_committed_replays_recorded_pod_args() {
    let fx = CniFixture::new("r10-orphan-args");
    let net = tracer_network(&fx);
    let att = attachment(&fx, "pod-u", "web-u");
    net.setup(&att).await.expect("ADD");
    let committed = fx.committed_record("pod-u");
    let rec = read(&committed);
    assert!(rec.contains(r#""state":"committed""#), "{rec}");
    std::fs::write(
        &committed,
        rec.replace(r#""state":"committed""#, r#""state":"pending""#),
    )
    .expect("wrong state");

    // Exactly the attachment `cleanup_orphan` builds.
    let orphan = NetworkAttachment {
        pod_uid: "pod-u".to_owned(),
        netns: fx.dir.join("netns").join("pod-u"),
        ..NetworkAttachment::default()
    };
    let trace = fx.dir.join("trace.log");
    std::fs::write(&trace, "").expect("reset trace");
    let fresh = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    fresh.teardown(&orphan).await.expect("orphan teardown");
    let log = read(&trace);
    let dels = del_lines(&log);
    assert_eq!(dels.len(), 1, "{log}");
    let cid = derive_sandbox_container_id("pod-u", 0);
    assert!(
        dels[0].starts_with(&format!("DEL|{cid}|{}|", att.netns.display())),
        "recorded netns replayed: {log}"
    );
    assert!(dels[0].contains("K8S_POD_NAME=web-u"), "{log}");
    assert!(
        dels[0].contains(&format!("K8S_POD_NAMESPACE={NS}")),
        "{log}"
    );
    assert!(!committed.exists(), "corrupt record removed after its DEL");
    assert!(!fresh.attached("pod-u").await.expect("attached"));
}
