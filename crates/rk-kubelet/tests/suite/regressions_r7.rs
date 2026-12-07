//! Regression tests for the R6 review of `rk-kubelet-core` (module of the
//! single `suite` test binary): a `.committed` CNI record with the wrong
//! state or no result, or an unreadable journal directory, is inconclusive
//! (never "no attachment"); an unrelated pod's corrupt record never blocks
//! adoption; teardown survives a corrupt committed record, a corrupt
//! current conflist after the recorded attachment was released, and the
//! cancellation of its own future; missing-journal teardown never skips a
//! corrupt first conflist; orphan sweeps are cancellation-safe and stay
//! pending when a marker becomes unreadable mid-cleanup.

use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_cni::{CniRuntime, derive_sandbox_container_id};
use rk_kubelet::adapters::{CniNetwork, sandbox_journal_entries_strict};
use rk_kubelet::runtime::{NetworkAttachment, PodNetwork as _};
use rk_kubelet::volumes::VolumeManager as _;

use crate::harness::{Harness, NS, container, pod, wait_until};
use crate::regressions_r5::{api_ready, pod_ip, write_plugin};
use crate::regressions_r6::CniFixture;

/// Ops that tear a pod down (never expected while it must be kept).
const TEARDOWN_OPS: [&str; 5] = [
    "stop ",
    "sigkill",
    "stop_sandbox",
    "remove_sandbox",
    "create_sandbox",
];

pub fn assert_untouched(fx: &CniFixture, from: usize, why: &str) {
    let ops = fx.ops_since(from);
    for bad in TEARDOWN_OPS {
        assert!(
            !ops.iter().any(|o| o.starts_with(bad)),
            "{why}: the pod is never torn down ({bad}): {ops:?}"
        );
    }
    let trace = std::fs::read_to_string(fx.dir.join("trace.log")).unwrap_or_default();
    assert!(trace.is_empty(), "{why}: no CNI DEL / ADD: {trace:?}");
}

pub fn assert_adopted(fx: &CniFixture, uid: &str, from: usize) {
    let ops = fx.ops_since(from);
    assert!(
        !ops.iter()
            .any(|o| o.starts_with("create_sandbox") || o.starts_with("sigkill")),
        "{ops:?}"
    );
    let app: Vec<_> = fx
        .rt
        .containers()
        .into_iter()
        .filter(|c| c.pod_uid == uid && c.name == "app")
        .collect();
    assert!(
        app.len() == 1 && app.iter().all(|c| c.attempt == 0 && c.is_running()),
        "{app:?}"
    );
}

/// Restarts the kubelet over a Ready pod whose journal was damaged by
/// `damage`: the observation is inconclusive (no kill, no `DEL`, no
/// re-create) until `repair` runs, then the pod is adopted as-is.
async fn kept_while_inconclusive_then_adopted(
    tag: &str,
    damage: impl FnOnce(&CniFixture, &str),
    repair: impl FnOnce(&CniFixture, &str),
) {
    let fx = CniFixture::new(tag);
    let uid = fx.ready_pod().await;
    damage(&fx, &uid);
    std::fs::write(fx.dir.join("trace.log"), "").expect("reset trace");
    let from = fx.rt.op_names().len();

    let k = fx.kubelet();
    k.start().await.expect("restart");
    wait_until("inconclusive sync", Duration::from_secs(30), || {
        fx.has_event("FailedSync", "inconclusive")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_untouched(&fx, from, tag);

    repair(&fx, &uid);
    wait_until("adopted", Duration::from_secs(30), || {
        api_ready(&fx.api) && pod_ip(&fx.api) == "10.66.0.7"
    })
    .await;
    assert_adopted(&fx, &uid, from);
    k.shutdown().await;
}

// ------------------------------------------------------------ P1-2

/// A `.committed` record that decodes but carries `state: "pending"` is a
/// malformed record (`Err`), never "no attachment": the healthy Ready pod
/// is kept and adopted once the record is repaired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn committed_file_with_pending_state_never_kills_a_ready_pod() {
    kept_while_inconclusive_then_adopted(
        "r7-state-pending",
        |fx, uid| {
            let record = fx.committed_record(uid);
            let good = std::fs::read_to_string(&record).expect("record");
            assert_eq!(good.matches(r#""state":"committed""#).count(), 1);
            let bad = good.replace(r#""state":"committed""#, r#""state":"pending""#);
            std::fs::write(fx.dir.join("good.json"), &good).expect("save");
            std::fs::write(&record, bad).expect("damage");
            let cni = CniRuntime::new(fx.cni_cfg());
            let err =
                sandbox_journal_entries_strict(&cni, &derive_sandbox_container_id(uid, 0), "eth0")
                    .expect_err("pending state in a .committed file is malformed");
            assert!(err.to_string().contains("state"), "{err}");
        },
        |fx, uid| {
            let good = std::fs::read(fx.dir.join("good.json")).expect("saved");
            std::fs::write(fx.committed_record(uid), good).expect("repair");
        },
    )
    .await;
}

/// Same for a `.committed` record whose `result` is `null`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn committed_file_with_null_result_never_kills_a_ready_pod() {
    kept_while_inconclusive_then_adopted(
        "r7-null-result",
        |fx, uid| {
            let record = fx.committed_record(uid);
            let good = std::fs::read_to_string(&record).expect("record");
            let at = good
                .find(r#","result":"#)
                .expect("result is the last field");
            let bad = format!("{},\"result\":null}}", &good[..at]);
            std::fs::write(fx.dir.join("good.json"), &good).expect("save");
            std::fs::write(&record, bad).expect("damage");
            let cni = CniRuntime::new(fx.cni_cfg());
            let err =
                sandbox_journal_entries_strict(&cni, &derive_sandbox_container_id(uid, 0), "eth0")
                    .expect_err("a null result is malformed");
            assert!(err.to_string().contains("result"), "{err}");
        },
        |fx, uid| {
            let good = std::fs::read(fx.dir.join("good.json")).expect("saved");
            std::fs::write(fx.committed_record(uid), good).expect("repair");
        },
    )
    .await;
}

// ------------------------------------------------------------ P1-3

/// The journal directory cannot be listed (`ENOTDIR`: a regular file in its
/// place): a metadata error is never an empty scan, so the Ready pod is
/// kept and adopted once the directory is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unlistable_cni_journal_dir_never_kills_a_ready_pod() {
    kept_while_inconclusive_then_adopted(
        "r7-journal-enotdir",
        |fx, uid| {
            let results = fx.dir.join("results");
            std::fs::rename(&results, fx.dir.join("results.bak")).expect("move aside");
            std::fs::write(&results, b"not a directory").expect("file in place");
            let cni = CniRuntime::new(fx.cni_cfg());
            assert!(
                cni.journal().scan_committed().is_err(),
                "ENOTDIR is never an empty scan"
            );
            assert!(
                sandbox_journal_entries_strict(&cni, &derive_sandbox_container_id(uid, 0), "eth0")
                    .is_err()
            );
        },
        |fx, _| {
            let results = fx.dir.join("results");
            std::fs::remove_file(&results).expect("rm file");
            std::fs::rename(fx.dir.join("results.bak"), &results).expect("restore");
        },
    )
    .await;
}

// ------------------------------------------------------------ P1-4

/// Pod A has a valid committed record; an unrelated corrupt file
/// (`00-corrupt…`, sorting first) sits beside it. Pod A is adopted cleanly
/// after a restart. The file is outside the journal-key grammar
/// ([`rk_cni::parse_journal_key_filename`]), so it is never any sandbox's
/// record (R13 P2-2): a pod with no record of its own is detached. (A
/// grammar-valid record of unproven owner still fails closed: R13 P1.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unrelated_corrupt_record_never_blocks_adoption_of_a_valid_pod() {
    let fx = CniFixture::new("r7-isolate");
    let uid = fx.ready_pod().await;
    let corrupt = fx.dir.join("results").join("00-corrupt.rkcni.committed");
    std::fs::write(&corrupt, b"{\"schema_version\":1,\"sta").expect("corrupt");
    let cni = CniRuntime::new(fx.cni_cfg());
    let mine = sandbox_journal_entries_strict(&cni, &derive_sandbox_container_id(&uid, 0), "eth0")
        .expect("pod A has its own valid record");
    assert_eq!(mine.len(), 1);
    let other =
        sandbox_journal_entries_strict(&cni, &derive_sandbox_container_id("pod-b", 0), "eth0");
    assert_eq!(other.expect("a stray is never pod B's record"), Vec::new());
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    assert_eq!(net.status("pod-b").await.expect("status(B)"), None);
    assert_eq!(
        net.status(&uid).await.expect("pod A").map(|ips| ips.ips),
        Some(vec!["10.66.0.7".to_owned()])
    );

    std::fs::write(fx.dir.join("trace.log"), "").expect("reset trace");
    let from = fx.rt.op_names().len();
    let k = fx.kubelet();
    k.start().await.expect("restart");
    wait_until("adopted", Duration::from_secs(30), || {
        api_ready(&fx.api) && pod_ip(&fx.api) == "10.66.0.7"
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_untouched(&fx, from, "valid pod beside a corrupt record");
    assert_adopted(&fx, &uid, from);
    assert!(corrupt.exists(), "the foreign record is never dropped");
    k.shutdown().await;
}

// ------------------------------------------------------------ P2-1

/// A terminating pod whose `.committed` record on the configured network
/// is corrupt JSON: `DEL` still runs (without a cached `prevResult`), the
/// record is removed afterwards, and the pod terminates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_committed_record_never_wedges_a_terminating_pod() {
    let fx = CniFixture::new("r7-corrupt-del");
    let k = fx.kubelet();
    k.start().await.expect("start");
    let uid = fx
        .api
        .create(&pod("web", vec![container("app")]))
        .expect("create")
        .metadata
        .uid;
    wait_until("Ready", Duration::from_secs(30), || {
        api_ready(&fx.api) && pod_ip(&fx.api) == "10.66.0.7"
    })
    .await;
    let record = fx.committed_record(&uid);
    std::fs::write(&record, b"{ corrupt").expect("corrupt");
    fx.api
        .delete::<v1::Pod>(NS, "web", Some(1))
        .expect("delete");
    wait_until("terminated", Duration::from_secs(60), || {
        fx.api.get::<v1::Pod>(NS, "web").is_none()
    })
    .await;
    let trace = std::fs::read_to_string(fx.dir.join("trace.log")).expect("trace");
    assert!(trace.contains("a:DEL"), "{trace}");
    assert!(!record.exists(), "corrupt record removed after DEL");
    assert!(
        fx.rt.op_names().contains(&format!("remove_sandbox {uid}")),
        "the sandbox is released"
    );
    k.shutdown().await;
}

// ------------------------------------------------------------ P2-2

/// A pod network whose plugin `DEL` takes `del_ms` (real time).
fn slow_del_network(dir: &std::path::Path, del_ms: u64) -> CniNetwork {
    use std::os::unix::fs::PermissionsExt as _;
    let _fresh = std::fs::remove_dir_all(dir).is_err();
    std::fs::create_dir_all(dir.join("net.d")).expect("mkdir");
    std::fs::create_dir_all(dir.join("bin")).expect("mkdir");
    let trace = dir.join("trace.log");
    let script = format!(
        r#"#!/bin/sh
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}}'
  exit 0
fi
cat >/dev/null
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo '{{"cniVersion":"1.1.0","ips":[{{"address":"10.66.0.9/24"}}]}}'
fi
if [ "$CNI_COMMAND" = "DEL" ]; then
  echo "DEL-start" >> "{trace}"
  sleep {secs}
  echo "DEL-done" >> "{trace}"
fi
exit 0
"#,
        trace = trace.display(),
        secs = format_args!("{}.{:03}", del_ms / 1000, del_ms % 1000),
    );
    let plugin = dir.join("bin").join("slow");
    std::fs::write(&plugin, script).expect("plugin");
    std::fs::set_permissions(&plugin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::write(
        dir.join("net.d").join("10-slow.conflist"),
        r#"{"cniVersion":"1.1.0","name":"net-slow","plugins":[{"type":"slow"}]}"#,
    )
    .expect("conflist");
    CniNetwork::new(CniRuntime::new(rk_cni::CniRuntimeConfig {
        conf_dir: dir.join("net.d"),
        bin_dirs: vec![dir.join("bin")],
        state_dir: dir.join("results"),
        netns_dir: dir.join("netns"),
        mtu_policy: rk_cni::MtuPolicy::Disabled,
        sysfs_net_dir: dir.join("sysfs"),
        flannel_net_conf_path: dir.join("flannel.json"),
        ..rk_cni::CniRuntimeConfig::default()
    }))
}

/// Dropping an in-flight `teardown()` future never releases the fence
/// while the blocking `DEL` still runs: `status()` stays inconclusive (and
/// never caches or reports the stale IP) until `DEL` actually finished.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_teardown_keeps_the_fence_until_del_finishes() {
    let dir = std::env::temp_dir().join(format!("rk-kubelet-r7-fence-{}", std::process::id()));
    let net = slow_del_network(&dir, 1500);
    let att = NetworkAttachment {
        pod_uid: "pod-fence".to_owned(),
        name: "web".to_owned(),
        namespace: NS.to_owned(),
        netns: dir.join("netns").join("pod-fence"),
        ..NetworkAttachment::default()
    };
    let ips = net.setup(&att).await.expect("ADD");
    assert_eq!(ips.ips, vec!["10.66.0.9".to_owned()]);
    let trace = dir.join("trace.log");
    let read_trace = || std::fs::read_to_string(&trace).unwrap_or_default();

    // Cancel the teardown while the plugin `DEL` is running.
    let mut td = Box::pin(net.teardown(&att));
    tokio::select! {
        r = &mut td => panic!("teardown finished before DEL ran: {r:?}"),
        () = wait_until("DEL started", Duration::from_secs(10), || {
            read_trace().contains("DEL-start")
        }) => {}
    }
    drop(td);
    assert!(
        !read_trace().contains("DEL-done"),
        "the teardown future was dropped mid-DEL"
    );

    // Fenced until the blocking `DEL` finishes.
    let mut saw_fenced = false;
    while !read_trace().contains("DEL-done") {
        match net.status("pod-fence").await {
            Err(_) => saw_fenced = true,
            Ok(Some(stale)) => panic!("stale IP reported mid-DEL: {stale:?}"),
            Ok(None) => panic!("fence released before DEL finished"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(saw_fenced);
    // Once `DEL` returned (fence dropped by the blocking job), the sandbox
    // has no attachment — and never a cached stale IP.
    let mut settled = None;
    for _ in 0..100 {
        match net.status("pod-fence").await {
            Ok(v) => {
                settled = Some(v);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    assert_eq!(settled, Some(None), "no attachment after DEL");
    assert!(!net.attached("pod-fence").await.expect("attached"));
    let _c = std::fs::remove_dir_all(&dir).is_err();
}

// ------------------------------------------------------------ P2-3

/// No journal, `10-a.conflist` corrupt and `20-b.conflist` valid: the
/// missing-journal teardown fails closed (never a `DEL` on `20-b` while
/// `10-a`'s IPAM leaks), so the stale sandbox is never stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_journal_teardown_never_skips_a_corrupt_first_conflist() {
    let fx = CniFixture::new("r7-strict-default");
    let uid = fx.ready_pod().await;
    std::fs::remove_dir_all(fx.dir.join("results")).expect("rm journal");
    std::fs::write(fx.dir.join("net.d").join("10-a.conflist"), b"{ not json")
        .expect("corrupt 10-a");
    write_plugin(
        &fx.dir.join("bin").join("plug-b"),
        "b",
        "10.77.0.7",
        &fx.dir.join("trace.log"),
    );
    std::fs::write(
        fx.dir.join("net.d").join("20-b.conflist"),
        r#"{"cniVersion":"1.1.0","name":"net-b","plugins":[{"type":"plug-b"}]}"#,
    )
    .expect("20-b");
    std::fs::write(fx.dir.join("trace.log"), "").expect("reset trace");

    // Directly: the teardown is `Err`, and no plugin ran.
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    let att = NetworkAttachment {
        pod_uid: uid.clone(),
        netns: fx.dir.join("netns").join(&uid),
        ..NetworkAttachment::default()
    };
    assert!(net.teardown(&att).await.is_err());
    let trace = std::fs::read_to_string(fx.dir.join("trace.log")).expect("trace");
    assert!(trace.is_empty(), "never DEL on 20-b: {trace:?}");

    // Through the restarted kubelet: the stale sandbox is never stopped.
    let from = fx.rt.op_names().len();
    let k = fx.kubelet();
    k.start().await.expect("restart");
    wait_until("failed DEL", Duration::from_secs(30), || {
        fx.has_event("FailedKillPod", "failed to tear down pod network")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let ops = fx.ops_since(from);
    for bad in [
        format!("stop_sandbox {uid}"),
        format!("remove_sandbox {uid}"),
        format!("create_sandbox {uid}"),
    ] {
        assert!(!ops.contains(&bad), "sandbox kept ({bad}): {ops:?}");
    }
    assert_eq!(fx.rt.sandbox_ready(&uid), Some(true), "{ops:?}");
    let trace = std::fs::read_to_string(fx.dir.join("trace.log")).expect("trace");
    assert!(!trace.contains("b:DEL"), "never DEL on 20-b: {trace:?}");
    k.shutdown().await;
}

// ------------------------------------------------------------ P2-4

/// The pod's attachment is recorded on `net-a`; the current conflist
/// directory then holds only a corrupt file. Releasing the recorded
/// attachment completes the teardown (`Ok`), without consulting the
/// current default network, and the pod terminates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn released_recorded_attachment_never_fails_on_a_corrupt_current_conflist() {
    let fx = CniFixture::new("r7-recorded-ok");
    let k = fx.kubelet();
    k.start().await.expect("start");
    let uid = fx
        .api
        .create(&pod("web", vec![container("app")]))
        .expect("create")
        .metadata
        .uid;
    wait_until("Ready", Duration::from_secs(30), || {
        api_ready(&fx.api) && pod_ip(&fx.api) == "10.66.0.7"
    })
    .await;
    assert!(fx.committed_record(&uid).exists());
    std::fs::write(fx.dir.join("net.d").join("10-a.conflist"), b"{ corrupt")
        .expect("corrupt current conflist");
    fx.api
        .delete::<v1::Pod>(NS, "web", Some(1))
        .expect("delete");
    wait_until("terminated", Duration::from_secs(60), || {
        fx.api.get::<v1::Pod>(NS, "web").is_none()
    })
    .await;
    let trace = std::fs::read_to_string(fx.dir.join("trace.log")).expect("trace");
    assert!(
        trace.contains("a:DEL"),
        "recorded attachment released: {trace}"
    );
    assert!(!fx.committed_record(&uid).exists());
    assert!(!fx.has_event("FailedKillPod", "failed to tear down pod network"));
    k.shutdown().await;

    // Directly, on a second recorded attachment: `Ok(())`.
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    std::fs::write(
        fx.dir.join("net.d").join("10-a.conflist"),
        r#"{"cniVersion":"1.1.0","name":"net-a","plugins":[{"type":"plug-a"}]}"#,
    )
    .expect("valid");
    let att = NetworkAttachment {
        pod_uid: "pod-direct".to_owned(),
        name: "direct".to_owned(),
        namespace: NS.to_owned(),
        netns: fx.dir.join("netns").join("pod-direct"),
        ..NetworkAttachment::default()
    };
    net.setup(&att).await.expect("ADD on net-a");
    std::fs::write(fx.dir.join("net.d").join("10-a.conflist"), b"{ corrupt").expect("corrupt");
    net.teardown(&att)
        .await
        .expect("recorded attachment released: Ok without probing the conflist dir");
    assert!(!net.attached("pod-direct").await.expect("attached"));
}

// ------------------------------------------------------------ P2-5

/// An orphan sweep cancelled while `cleanup_orphan` is in flight never
/// strands the UID in `reaping`: the retry is armed and a later sweep
/// claims and releases the orphan.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_orphan_sweep_never_strands_the_reap_claim() {
    let h = Harness::start().await;
    h.vols.setup("orphan-x", &[]).expect("orphan");
    h.vols
        .delay_teardown_of("orphan-x", Duration::from_millis(400));
    h.vols.fail_teardowns_of("orphan-x", true);
    let cancelled = tokio::time::timeout(
        Duration::from_millis(100),
        h.kubelet.recover_existing_pods(),
    )
    .await;
    assert!(cancelled.is_err(), "the sweep was cancelled mid-cleanup");
    assert!(
        h.kubelet.orphans_pending(),
        "a cancelled sweep arms the retry"
    );
    // Let the abandoned blocking teardown finish (it fails).
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(h.vols.list_pods().expect("ls"), vec!["orphan-x".to_owned()]);

    // The claim was released: the next sweep (explicit or the background
    // retry) claims and releases the orphan, and only then clears pending.
    h.vols.fail_teardowns_of("orphan-x", false);
    h.vols.delay_teardown_of("orphan-x", Duration::ZERO);
    h.kubelet.recover_existing_pods().await.expect("sweep");
    wait_until("released", Duration::from_secs(30), || {
        !h.kubelet.orphans_pending() && h.vols.list_pods().is_ok_and(|l| l.is_empty())
    })
    .await;
    assert!(h.vols.teardowns().contains(&"orphan-x".to_owned()));
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P2-6

/// A rootfs-only orphan whose owner marker becomes unreadable between the
/// inventory and the cleanup: `remove_sandbox` succeeds (owner unknown),
/// but the sweep re-checks the inventory and keeps the retry armed; it is
/// settled once the marker is readable / gone.
#[tokio::test(start_paused = true)]
async fn marker_unreadable_during_orphan_cleanup_keeps_the_retry_armed() {
    let h = Harness::start().await;
    assert!(!h.kubelet.orphans_pending());
    h.rt.leak_rootfs("leaked-x");
    h.rt.unreadable_marker_on_remove("leaked-x");
    let cleaned = h.kubelet.recover_existing_pods().await.expect("sweep");
    assert_eq!(cleaned, 1, "remove_sandbox of the orphan itself succeeded");
    assert!(
        h.kubelet.orphans_pending(),
        "the now-unreadable marker keeps the sweep pending"
    );
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(h.kubelet.orphans_pending(), "retried, still pending");
    h.rt.set_unreadable_markers(0);
    wait_until("settled", Duration::from_secs(120), || {
        !h.kubelet.orphans_pending()
    })
    .await;

    // An ordinary orphan cleanup with no unreadable marker settles at once.
    h.rt.leak_rootfs("leaked-y");
    assert_eq!(h.kubelet.recover_existing_pods().await.expect("sweep"), 1);
    assert!(!h.kubelet.orphans_pending());
    h.kubelet.shutdown().await;
}
