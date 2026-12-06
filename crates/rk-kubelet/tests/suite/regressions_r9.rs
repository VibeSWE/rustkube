//! Regression tests for the R8 review of `rk-kubelet-core` (module of the
//! single `suite` test binary): a cancelled orphan sweep keeps the reap
//! claim until EVERY abandoned destructive blocking job (CNI `DEL`, sandbox
//! removal) finished, and `ADD` never races an in-flight teardown; a known
//! sandbox's malformed record is never silently dropped by teardown, never
//! hidden behind a cached IP, and never blocks another sandbox.

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rk_cni::{CniRuntime, derive_sandbox_container_id};
use rk_kubelet::adapters::{CniNetwork, sandbox_journal_entries_strict};
use rk_kubelet::runtime::{
    NetworkAttachment, PodNetwork as _, PodRuntime as _, SandboxConfig, TeardownHold,
};

use crate::harness::{Harness, NS, container, pod, wait_until};
use crate::regressions_r5::write_plugin;
use crate::regressions_r6::CniFixture;

fn read(p: &std::path::Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

fn attachment(fx: &CniFixture, uid: &str) -> NetworkAttachment {
    NetworkAttachment {
        pod_uid: uid.to_owned(),
        name: "web".to_owned(),
        namespace: NS.to_owned(),
        netns: fx.dir.join("netns").join(uid),
    }
}

/// `net-a`'s plugin with a ~1 s `DEL` (traced `DEL-start` / `DEL-done`).
fn slow_del_network(fx: &CniFixture) -> CniNetwork {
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
if [ "$CNI_COMMAND" = "DEL" ]; then sleep 1; fi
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

fn hold() -> (TeardownHold, Arc<dyn Any + Send + Sync>) {
    let h: TeardownHold = Arc::new(());
    let probe = Arc::clone(&h);
    (h, probe)
}

// ------------------------------------------------------------ P1-2 (CNI DEL)

/// Dropping `teardown_held()` while the blocking `DEL` runs never releases
/// the caller's hold (the orphan's reap claim) before `DEL` actually
/// finished, and an `ADD` of the same sandbox is refused (teardown fence)
/// meanwhile — so a re-admitted pod's attachment can never be released by
/// the abandoned `DEL`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_cni_del_keeps_the_hold_and_fences_add_until_it_finished() {
    let fx = CniFixture::new("r9-del-hold");
    let net = slow_del_network(&fx);
    let att = attachment(&fx, "pod-del-hold");
    let trace = fx.dir.join("trace.log");
    net.setup(&att).await.expect("ADD");

    let (h, probe) = hold();
    let mut td = Box::pin(net.teardown_held(&att, h));
    tokio::select! {
        r = &mut td => panic!("teardown finished before DEL ran: {r:?}"),
        () = wait_until("DEL started", Duration::from_secs(10), || {
            read(&trace).contains("DEL-start")
        }) => {}
    }
    drop(td);
    assert!(!read(&trace).contains("DEL-done"), "dropped mid-DEL");

    let mut checks = 0;
    while !read(&trace).contains("DEL-done") {
        assert_eq!(
            Arc::strong_count(&probe),
            2,
            "the abandoned blocking DEL still owns the hold"
        );
        assert!(
            net.setup(&att).await.is_err(),
            "ADD never races the in-flight DEL of the same sandbox"
        );
        checks += 1;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(checks > 0);
    wait_until("hold released", Duration::from_secs(10), || {
        Arc::strong_count(&probe) == 1
    })
    .await;
    // The fence is gone too: the re-admitted ADD succeeds and survives.
    let mut ips = None;
    for _ in 0..100 {
        if let Ok(v) = net.setup(&att).await {
            ips = Some(v);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        ips.expect("ADD after DEL").ips,
        vec!["10.66.0.9".to_owned()]
    );
    assert!(net.status("pod-del-hold").await.expect("status").is_some());
}

// ------------------------------------------------------- P1-2 (remove_sandbox)

/// An orphan sweep dropped while its sandbox removal is still running on
/// the runtime's blocking thread keeps the UID claimed until that removal
/// finished: a pod worker admitted for the same UID right away creates
/// its sandbox only afterwards — the abandoned removal never deletes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_sweep_holds_the_reap_claim_until_sandbox_removal_finishes() {
    let h = Harness::start().await;
    let uid = "pod-sandbox-reaped-then-readmitted".to_owned();
    h.rt.create_sandbox(&SandboxConfig {
        pod_uid: uid.clone(),
        name: "web".to_owned(),
        namespace: NS.to_owned(),
        ..SandboxConfig::default()
    })
    .await
    .expect("orphan sandbox");
    let creates_before = h.ops_matching(&format!("create_sandbox {uid}")).len();
    let removal = Duration::from_millis(1500);
    h.rt.delay_sandbox_removal_of(&uid, removal);

    let started = Instant::now();
    let cancelled = tokio::time::timeout(
        Duration::from_millis(300),
        h.kubelet.recover_existing_pods(),
    )
    .await;
    assert!(
        cancelled.is_err(),
        "the sweep was dropped mid sandbox removal"
    );
    assert!(
        h.rt.sandbox_ready(&uid).is_some(),
        "the removal is still queued on its blocking thread"
    );

    // Admit a worker for the UID immediately.
    h.api.force_next_uid("pods", &uid);
    let created = h.create_pod(&pod("web", vec![container("app")]));
    assert_eq!(created.metadata.uid, uid);
    while started.elapsed() < removal - Duration::from_millis(300) {
        assert_eq!(
            h.ops_matching(&format!("create_sandbox {uid}")).len(),
            creates_before,
            "worker admitted while the abandoned sandbox removal still runs"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    wait_until("running", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let names = h.rt.op_names();
    let removed = names
        .iter()
        .position(|o| o == &format!("remove_sandbox {uid}"))
        .expect("the abandoned removal ran");
    let recreated = names
        .iter()
        .rposition(|o| o == &format!("create_sandbox {uid}"))
        .expect("re-admitted sandbox");
    assert!(
        removed < recreated,
        "the new sandbox is created only after the abandoned removal: {names:?}"
    );
    assert_eq!(
        h.rt.sandbox_ready(&uid),
        Some(true),
        "the re-admitted pod's sandbox was never removed by the abandoned job"
    );
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P2-5

/// Sandbox `U` has a decodable, wrong-state `.deleting` record on network
/// `A`, then the default network switches to `B`: teardown never reports
/// success while `A`'s intent remains — it targets `A` too, and `DEL`
/// refuses the corrupt intent (left untouched for an operator). A corrupt
/// `.committed` record of `U` on `A` is released (never silently left).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_record_on_a_previous_network_never_lets_teardown_succeed() {
    let fx = CniFixture::new("r9-prev-net");
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    let att = attachment(&fx, "pod-u");
    net.setup(&att).await.expect("ADD on net-a");
    let cni = CniRuntime::new(fx.cni_cfg());
    let cid = derive_sandbox_container_id("pod-u", 0);
    let committed = fx.committed_record("pod-u");
    let deleting = cni.journal().deleting_path("net-a", &cid, "eth0");
    std::fs::rename(&committed, &deleting).expect("wrong-state .deleting");
    let before = read(&deleting);

    // Default network switches to B.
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
    std::fs::write(fx.dir.join("trace.log"), "").expect("reset trace");

    assert!(net.attached("pod-u").await.expect("attached"));
    let err = net
        .teardown(&att)
        .await
        .expect_err("never Ok while A's malformed intent remains");
    assert!(err.to_string().contains("DEL"), "{err}");
    assert_eq!(read(&deleting), before, "the corrupt intent is untouched");
    assert!(!read(&fx.dir.join("trace.log")).contains("a:DEL"));
    assert!(net.attached("pod-u").await.expect("attached"));

    // A decodable malformed `.committed` (pending state) of U on A: its
    // recorded network is released and the record removed.
    assert!(before.contains(r#""state":"committed""#), "{before}");
    let rec = before.replace(r#""state":"committed""#, r#""state":"pending""#);
    std::fs::remove_file(&deleting).expect("rm");
    std::fs::write(&committed, rec).expect("write");
    assert_eq!(
        cni.journal()
            .scan_committed()
            .expect("scan")
            .malformed
            .len(),
        1
    );
    net.teardown(&att).await.expect("teardown");
    let trace = read(&fx.dir.join("trace.log"));
    assert!(trace.contains("a:DEL"), "A released: {trace}");
    assert!(!committed.exists(), "corrupt record removed after its DEL");
    assert!(!net.attached("pod-u").await.expect("attached"));
}

// ------------------------------------------------------------ P2-6

/// The IP cache of the SAME `CniNetwork` never hides a record of the
/// sandbox that turned malformed after the IP was cached.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cached_ip_never_hides_a_malformed_record_of_the_same_sandbox() {
    let fx = CniFixture::new("r9-cached-ip");
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    let att = attachment(&fx, "pod-c");
    let ips = net.setup(&att).await.expect("ADD");
    assert_eq!(
        net.status("pod-c").await.expect("status"),
        Some(ips.clone())
    );

    let cni = CniRuntime::new(fx.cni_cfg());
    let cid = derive_sandbox_container_id("pod-c", 0);
    let committed = fx.committed_record("pod-c");
    let deleting = cni.journal().deleting_path("net-a", &cid, "eth0");
    std::fs::rename(&committed, &deleting).expect("misplace");
    match net.status("pod-c").await {
        Err(_) => {}
        Ok(v) => panic!("cached IP returned over a malformed record: {v:?}"),
    }
    assert!(net.attached("pod-c").await.expect("attached"));

    // Removed entirely: the cached IP is not reported either.
    std::fs::remove_file(&deleting).expect("rm");
    assert_eq!(net.status("pod-c").await.expect("status"), None);

    // Re-attached: live again.
    net.setup(&att).await.expect("re-ADD");
    assert_eq!(net.status("pod-c").await.expect("status"), Some(ips));
}

// ------------------------------------------------------------ P2-7

/// A decodable malformed record whose owner is clearly pod `A` never
/// blocks `status(B)` of a sandbox with no journal record (so `B` reaches
/// stale-sandbox recreation); a malformed record of UNKNOWN owner still
/// does — including a decodable one stored under another key's file name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_record_of_another_known_owner_never_blocks_status() {
    let fx = CniFixture::new("r9-other-owner");
    let net = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    let att_a = attachment(&fx, "pod-a");
    net.setup(&att_a).await.expect("ADD A");
    let cni = CniRuntime::new(fx.cni_cfg());
    let cid_a = derive_sandbox_container_id("pod-a", 0);
    let cid_b = derive_sandbox_container_id("pod-b", 0);
    let a_committed = fx.committed_record("pod-a");
    let a_deleting = cni.journal().deleting_path("net-a", &cid_a, "eth0");
    std::fs::rename(&a_committed, &a_deleting).expect("A suffix mismatch");

    // B: no journal record at all.
    let fresh = CniNetwork::new(CniRuntime::new(fx.cni_cfg()));
    assert_eq!(
        sandbox_journal_entries_strict(&cni, &cid_b, "eth0").expect("B unaffected by A"),
        Vec::new()
    );
    assert_eq!(fresh.status("pod-b").await.expect("status(B)"), None);
    assert!(!fresh.attached("pod-b").await.expect("attached(B)"));
    // A itself stays inconclusive.
    assert!(fresh.status("pod-a").await.is_err());

    // A decodable malformed record stored under B's key name (content says
    // A): the owner is ambiguous ⇒ unknown ⇒ inconclusive for B.
    let b_deleting = cni.journal().deleting_path("net-a", &cid_b, "eth0");
    std::fs::copy(&a_deleting, &b_deleting).expect("misfiled");
    assert!(fresh.status("pod-b").await.is_err());
    std::fs::remove_file(&b_deleting).expect("rm");

    // An undecodable record (owner unknown) blocks B.
    let junk = cni.journal().committed_path("net-x", "junk", "eth0");
    std::fs::write(&junk, b"{ not json").expect("junk");
    assert!(fresh.status("pod-b").await.is_err());
    std::fs::remove_file(&junk).expect("rm");
    assert_eq!(fresh.status("pod-b").await.expect("status(B)"), None);
}

// ------------------------------------------------------------ P1-2 (RuntimeClass handler)

/// Kubelet resolves `spec.runtimeClassName` to `RuntimeClass.handler`, passes
/// `runtime_handler` in `SandboxConfig`, fails sandbox creation with a
/// `FailedCreatePodSandBox` event when a non-default handler is unavailable on
/// the runtime, and succeeds when the handler is configured (or default/empty).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_class_handler_passed_to_sandbox_and_enforced() {
    let h = Harness::start().await;

    let mut unsupported_rc = rk_api_node::RuntimeClass::default();
    unsupported_rc.metadata.name = "kata".to_owned();
    unsupported_rc.handler = "kata-isolated".to_owned();
    h.api.create(&unsupported_rc).expect("create kata rc");

    let mut supported_rc = rk_api_node::RuntimeClass::default();
    supported_rc.metadata.name = "gvisor".to_owned();
    supported_rc.handler = "runsc".to_owned();
    h.api.create(&supported_rc).expect("create gvisor rc");
    h.rt.allow_runtime_handler("runsc");

    // 1. Pod requesting unavailable non-default handler fails sandbox creation
    //    with FailedCreatePodSandBox and does NOT silently start on default.
    let mut bad = pod("rc-bad", vec![container("app")]);
    bad.spec.runtime_class_name = Some("kata".to_owned());
    let bad = h.create_pod(&bad);
    wait_until(
        "FailedCreatePodSandBox for unsupported runtime handler",
        Duration::from_secs(5),
        || h.has_event("FailedCreatePodSandBox", "kata-isolated"),
    )
    .await;
    assert!(
        h.rt.sandbox_config(&bad.metadata.uid).is_none(),
        "unavailable non-default handler must not create a sandbox"
    );
    assert!(
        h.containers_named(&bad.metadata.uid, "app").is_empty(),
        "unavailable non-default handler must not start containers"
    );
    assert_ne!(
        h.pod("rc-bad").map(|p| p.status.phase),
        Some("Running".to_owned())
    );

    // 2. Pod requesting a configured non-default handler succeeds and passes
    //    `runtime_handler` through SandboxConfig.
    let mut good = pod("rc-good", vec![container("app")]);
    good.spec.runtime_class_name = Some("gvisor".to_owned());
    let good = h.create_pod(&good);
    wait_until(
        "configured RuntimeClass pod Running",
        Duration::from_secs(5),
        || {
            h.pod("rc-good")
                .is_some_and(|p| p.status.phase == "Running")
        },
    )
    .await;
    assert_eq!(
        h.rt.sandbox_config(&good.metadata.uid)
            .map(|c| c.runtime_handler),
        Some("runsc".to_owned())
    );

    // 3. Default/empty handler still succeeds.
    let plain = h.create_pod(&pod("rc-default", vec![container("app")]));
    wait_until(
        "default handler pod Running",
        Duration::from_secs(5),
        || {
            h.pod("rc-default")
                .is_some_and(|p| p.status.phase == "Running")
        },
    )
    .await;
    assert_eq!(
        h.rt.sandbox_config(&plain.metadata.uid)
            .map(|c| c.runtime_handler),
        Some(String::new())
    );
}
