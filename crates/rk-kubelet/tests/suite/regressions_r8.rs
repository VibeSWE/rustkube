//! Regression tests for the R7 review of `rk-kubelet-core` (module of the
//! single `suite` test binary): a cancelled orphan sweep keeps the reap
//! claim until its blocking volume teardown finished; a dangling journal
//! symlink or a record whose `state` contradicts its suffix is never a
//! live attachment nor "no attachment"; recorded teardown never skips the
//! current network when a corrupt record exists; strict discovery never
//! skips a dangling first conflist (and a later symlink loop never breaks
//! a healthy first one); an `ADD` racing a teardown never publishes a
//! stale IP; and a surviving readable orphan keeps the sweep pending.

use std::os::unix::fs::symlink;
use std::time::Duration;

use rk_cni::{CniRuntime, derive_sandbox_container_id};
use rk_kubelet::adapters::{CniNetwork, sandbox_journal_entries_strict};
use rk_kubelet::runtime::{NetworkAttachment, PodNetwork as _};
use rk_kubelet::volumes::VolumeManager as _;

use crate::harness::{Harness, NS, container, pod, wait_until};
use crate::regressions_r5::{api_ready, pod_ip, write_plugin};
use crate::regressions_r6::CniFixture;
use crate::regressions_r7::{assert_adopted, assert_untouched};

fn read(p: &std::path::Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

fn attachment(fx: &CniFixture, uid: &str) -> NetworkAttachment {
    NetworkAttachment {
        pod_uid: uid.to_owned(),
        name: "web".to_owned(),
        namespace: NS.to_owned(),
        netns: fx.dir.join("netns").join(uid),
        ..NetworkAttachment::default()
    }
}

/// Restarts the kubelet over the Ready pod `uid` whose journal was damaged:
/// the observation is inconclusive (no kill, no `DEL`, no re-create) until
/// `repair` runs, then the pod is adopted as-is.
async fn kept_then_adopted(fx: &CniFixture, uid: &str, tag: &str, repair: impl FnOnce()) {
    std::fs::write(fx.dir.join("trace.log"), "").expect("reset trace");
    let from = fx.rt.op_names().len();
    let k = fx.kubelet();
    k.start().await.expect("restart");
    wait_until("inconclusive sync", Duration::from_secs(30), || {
        fx.has_event("FailedSync", "inconclusive")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_untouched(fx, from, tag);
    repair();
    wait_until("adopted", Duration::from_secs(30), || {
        api_ready(&fx.api) && pod_ip(&fx.api) == "10.66.0.7"
    })
    .await;
    assert_adopted(fx, uid, from);
    k.shutdown().await;
}

// ------------------------------------------------------------ P1-2

/// An orphan sweep dropped while its `spawn_blocking` volume teardown is
/// still running keeps the UID claimed until that blocking job finished: a
/// pod worker admitted for the same UID right away (without waiting for
/// the abandoned teardown) stays blocked, and only sets up its volumes
/// after the teardown — which therefore never deletes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_sweep_holds_the_reap_claim_until_blocking_teardown_finishes() {
    let h = Harness::start().await;
    let uid = "pod-reaped-then-readmitted".to_owned();

    let teardown = Duration::from_millis(1500);
    h.vols.setup(&uid, &[]).expect("orphan volumes");
    h.vols.delay_teardown_of(&uid, teardown);
    let started = std::time::Instant::now();
    let cancelled = tokio::time::timeout(
        Duration::from_millis(200),
        h.kubelet.recover_existing_pods(),
    )
    .await;
    assert!(
        cancelled.is_err(),
        "the sweep was dropped mid volume teardown"
    );

    // Admit a worker for the UID immediately — never waiting for the
    // abandoned blocking teardown.
    h.api.force_next_uid("pods", &uid);
    let created = h.create_pod(&pod("web", vec![container("app")]));
    assert_eq!(created.metadata.uid, uid);
    while started.elapsed() < teardown - Duration::from_millis(300) {
        assert!(
            h.op_index(&format!("create_sandbox {uid}")).is_none(),
            "worker admitted while the abandoned volume teardown still runs"
        );
        assert!(!h.vols.teardowns().contains(&uid));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Once the blocking teardown finished, the claim is released and the
    // pod starts — its volumes set up AFTER the teardown, so they survive.
    wait_until("running", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    assert!(h.vols.teardowns().contains(&uid), "the teardown completed");
    assert!(
        h.vols.plans(&uid).is_some(),
        "the new pod's volumes were never deleted by the abandoned teardown"
    );
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P1-3

/// A dangling `.committed` symlink in place of a Ready sandbox's record is
/// a corrupt journal (`Err`), never "no attachment": `status()` is
/// inconclusive and the restarted kubelet never kills the pod.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dangling_committed_symlink_never_kills_a_ready_pod() {
    let fx = CniFixture::new("r8-dangling-committed");
    let uid = fx.ready_pod().await;
    let record = fx.committed_record(&uid);
    let saved = fx.dir.join("saved.json");
    std::fs::rename(&record, &saved).expect("save");
    symlink(fx.dir.join("gone.json"), &record).expect("dangling symlink");

    let cni = CniRuntime::new(fx.cni_cfg());
    let scan = cni.journal().scan_committed().expect("scan");
    assert_eq!(scan.malformed.len(), 1, "{:?}", scan.malformed);
    assert!(
        sandbox_journal_entries_strict(&cni, &derive_sandbox_container_id(&uid, 0), "eth0")
            .is_err()
    );
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    let st = net.status(&uid).await;
    assert!(st.is_err(), "dangling record is inconclusive: {st:?}");

    kept_then_adopted(&fx, &uid, "r8-dangling-committed", || {
        std::fs::remove_file(&record).expect("rm symlink");
        std::fs::rename(&saved, &record).expect("restore");
    })
    .await;
}

// ------------------------------------------------------------ P1-4

/// A `.deleting` file holding `state: "committed"` plus a cached result is
/// malformed: `status()` never adopts it as a live attachment (it is
/// inconclusive), and the restarted kubelet keeps the pod untouched until
/// the journal is repaired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deleting_file_with_committed_state_is_never_a_live_attachment() {
    let fx = CniFixture::new("r8-deleting-committed");
    let uid = fx.ready_pod().await;
    let cid = derive_sandbox_container_id(&uid, 0);
    let record = fx.committed_record(&uid);
    let good = read(&record);
    assert!(good.contains(r#""state":"committed""#) && good.contains(r#""result""#));
    let cni = CniRuntime::new(fx.cni_cfg());
    let deleting = cni.journal().deleting_path("net-a", &cid, "eth0");
    std::fs::rename(&record, &deleting).expect("misplace");

    let err = sandbox_journal_entries_strict(&cni, &cid, "eth0")
        .expect_err("a committed-state .deleting record is malformed");
    assert!(err.to_string().contains("malformed"), "{err}");
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    match net.status(&uid).await {
        Err(_) => {}
        Ok(v) => panic!("never adopted as live (nor as absent): {v:?}"),
    }
    assert!(net.attached(&uid).await.expect("attached"));

    kept_then_adopted(&fx, &uid, "r8-deleting-committed", || {
        std::fs::rename(&deleting, &record).expect("repair");
    })
    .await;
}

// ------------------------------------------------------------ P2-6

/// A sandbox with a readable record on network A and a corrupt committed
/// record on the current default network B: releasing A never completes
/// the teardown on its own — B's `DEL` still runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_current_network_record_still_gets_del_after_releasing_another() {
    let fx = CniFixture::new("r8-corrupt-b");
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    let att = attachment(&fx, "pod-ab");
    net.setup(&att).await.expect("ADD on net-a");
    // Network B becomes the default; its record of this sandbox is corrupt.
    write_plugin(
        &fx.dir.join("bin").join("plug-b"),
        "b",
        "10.77.0.7",
        &fx.dir.join("trace.log"),
    );
    std::fs::write(
        fx.dir.join("net.d").join("05-b.conflist"),
        r#"{"cniVersion":"1.1.0","name":"net-b","plugins":[{"type":"plug-b"}]}"#,
    )
    .expect("05-b");
    let cni = CniRuntime::new(fx.cni_cfg());
    let cid = derive_sandbox_container_id("pod-ab", 0);
    let b_record = cni.journal().committed_path("net-b", &cid, "eth0");
    std::fs::write(&b_record, b"{\"schema_version\":1,\"sta").expect("corrupt B");
    std::fs::write(fx.dir.join("trace.log"), "").expect("reset trace");

    net.teardown(&att).await.expect("teardown");
    let trace = read(&fx.dir.join("trace.log"));
    assert!(trace.contains("a:DEL"), "recorded A released: {trace}");
    assert!(trace.contains("b:DEL"), "current B still released: {trace}");
    assert!(!b_record.exists(), "corrupt B record removed after its DEL");
    assert!(!fx.committed_record("pod-ab").exists());
    assert!(!net.attached("pod-ab").await.expect("attached"));
}

// ------------------------------------------------------------ P2-8 / P2-9

/// Strict default-network discovery: a later `90-b.conflist` symlink loop
/// never breaks a healthy `10-a.conflist` (ADD and teardown both work); a
/// dangling `10-a.conflist` symlink next to a valid `20-b.conflist` fails
/// the missing-journal teardown (never a `DEL` on `20-b`, never "no
/// network"); only a missing / empty config directory is a clean no-op.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_discovery_sorts_first_and_never_skips_a_dangling_conflist() {
    let fx = CniFixture::new("r8-discovery");
    let conf = fx.dir.join("net.d");
    symlink("90-b.conflist", conf.join("90-b.conflist")).expect("loop");
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    let att = attachment(&fx, "pod-loop");
    let ips = net.setup(&att).await.expect("ADD despite a later ELOOP");
    assert_eq!(ips.ips, vec!["10.66.0.7".to_owned()]);
    net.teardown(&att).await.expect("teardown");
    assert!(read(&fx.dir.join("trace.log")).contains("a:DEL"));

    // No journal; `10-a` dangles, `20-b` is valid.
    std::fs::remove_dir_all(fx.dir.join("results")).expect("rm journal");
    std::fs::remove_file(conf.join("90-b.conflist")).expect("rm loop");
    std::fs::rename(conf.join("10-a.conflist"), fx.dir.join("10-a.saved")).expect("move");
    symlink(fx.dir.join("gone.conflist"), conf.join("10-a.conflist")).expect("dangling");
    write_plugin(
        &fx.dir.join("bin").join("plug-b"),
        "b",
        "10.77.0.7",
        &fx.dir.join("trace.log"),
    );
    std::fs::write(
        conf.join("20-b.conflist"),
        r#"{"cniVersion":"1.1.0","name":"net-b","plugins":[{"type":"plug-b"}]}"#,
    )
    .expect("20-b");
    std::fs::write(fx.dir.join("trace.log"), "").expect("reset trace");
    let other = attachment(&fx, "pod-dangling");
    assert!(
        net.teardown(&other).await.is_err(),
        "a dangling first conflist is never 'no network configured'"
    );
    assert!(
        read(&fx.dir.join("trace.log")).is_empty(),
        "never DEL on 20-b"
    );

    // Missing / empty config directory: a clean no-op.
    std::fs::remove_dir_all(&conf).expect("rm conf");
    net.teardown(&other).await.expect("missing conf dir");
    std::fs::create_dir_all(&conf).expect("mkdir");
    net.teardown(&other).await.expect("empty conf dir");
}

// ------------------------------------------------------------ P2-10

/// A pod network whose plugin `ADD` and `DEL` each take ~0.8 s.
fn slow_network(fx: &CniFixture) -> CniNetwork {
    use std::os::unix::fs::PermissionsExt as _;
    let trace = fx.dir.join("trace.log");
    let script = format!(
        r#"#!/bin/sh
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}}'
  exit 0
fi
cat >/dev/null
echo "$CNI_COMMAND-start" >> "{trace}"
sleep 0.8
echo "$CNI_COMMAND-done" >> "{trace}"
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo '{{"cniVersion":"1.1.0","ips":[{{"address":"10.66.0.9/24"}}]}}'
fi
exit 0
"#,
        trace = trace.display(),
    );
    let plugin = fx.dir.join("bin").join("plug-a");
    std::fs::write(&plugin, script).expect("plugin");
    std::fs::set_permissions(&plugin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    CniNetwork::new(CniRuntime::new(fx.cni_cfg()))
}

/// `ADD` still running when `teardown()` enters: when `ADD` finishes it
/// never publishes its IP, and `status()` never returns that stale IP —
/// it is inconclusive while the teardown runs and `None` afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn add_finishing_after_teardown_entered_never_reports_a_stale_ip() {
    let fx = CniFixture::new("r8-add-race");
    let net = std::sync::Arc::new(slow_network(&fx));
    let att = attachment(&fx, "pod-race");
    let trace = fx.dir.join("trace.log");

    let setup = {
        let (net, att) = (std::sync::Arc::clone(&net), att.clone());
        tokio::spawn(async move { net.setup(&att).await })
    };
    wait_until("ADD started", Duration::from_secs(10), || {
        read(&trace).contains("ADD-start")
    })
    .await;
    let teardown = {
        let (net, att) = (std::sync::Arc::clone(&net), att.clone());
        tokio::spawn(async move { net.teardown(&att).await })
    };
    // Give the teardown time to enter its fence (it then waits on the
    // sandbox lock held by ADD).
    tokio::time::sleep(Duration::from_millis(100)).await;
    let ips = setup.await.expect("join").expect("ADD");
    assert_eq!(ips.ips, vec!["10.66.0.9".to_owned()]);
    assert!(!read(&trace).contains("DEL-done"), "DEL still pending");
    match net.status("pod-race").await {
        Err(_) => {}
        Ok(v) => panic!("stale IP / premature answer while DEL is pending: {v:?}"),
    }
    teardown.await.expect("join").expect("teardown");
    assert!(read(&trace).contains("DEL-done"));
    assert_eq!(net.status("pod-race").await.expect("status"), None);
}

// ------------------------------------------------------------ P2-11

/// A leaked rootfs whose owner marker is unreadable only while its
/// `remove_sandbox` runs (so it is skipped, not released) and readable
/// again for the final inventory: the surviving readable orphan keeps the
/// sweep pending, and a later sweep releases it.
#[tokio::test(start_paused = true)]
async fn readable_orphan_surviving_the_sweep_keeps_it_pending() {
    let h = Harness::start().await;
    assert!(!h.kubelet.orphans_pending());
    h.rt.leak_rootfs("leaked-z");
    h.rt.transient_unreadable_marker_on_remove("leaked-z");
    let cleaned = h.kubelet.recover_existing_pods().await.expect("sweep");
    assert_eq!(cleaned, 1, "remove_sandbox itself succeeded");
    assert_eq!(h.rt.leaked_rootfs(), vec!["leaked-z".to_owned()]);
    assert!(
        h.kubelet.orphans_pending(),
        "a surviving readable orphan keeps the sweep pending"
    );
    wait_until("released", Duration::from_secs(120), || {
        !h.kubelet.orphans_pending() && h.rt.leaked_rootfs().is_empty()
    })
    .await;

    // A leaked rootfs owned by a live (desired) pod never counts as a
    // surviving orphan: releasing a real orphan beside it settles.
    let uid = h
        .create_pod(&pod("live", vec![container("app")]))
        .metadata
        .uid;
    wait_until("worker", Duration::from_secs(30), || {
        h.op_index(&format!("create_sandbox {uid}")).is_some()
    })
    .await;
    h.rt.leak_rootfs(&uid);
    h.rt.leak_rootfs("leaked-w");
    assert_eq!(h.kubelet.recover_existing_pods().await.expect("sweep"), 1);
    assert_eq!(h.rt.leaked_rootfs(), vec![uid.clone()]);
    assert!(!h.kubelet.orphans_pending());
    h.kubelet.shutdown().await;
}
