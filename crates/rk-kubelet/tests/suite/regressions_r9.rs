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

use crate::harness::{Harness, NS, container, pod, status_of, wait_until};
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
        ..NetworkAttachment::default()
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

// ------------------------------------------------------------ R4 P1-4 (Restart sandbox adoption)

/// R4 P1-4: on kubelet restart, an existing Ready sandbox is:
/// (a) adopted when its observed handler provenance matches the Pod's resolved
///     RuntimeClass handler (no sandbox recreation);
/// (b) rejected and recreated when its observed handler does not match;
/// (c) rejected when its observed handler provenance is `None` (legacy R2
///     sandbox) and the Pod requests a named RuntimeClass — torn down and
///     recreated with the required handler (or failing with
///     `FailedCreatePodSandBox` if that handler is unsupported, never surviving
///     on the legacy default sandbox).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_sandbox_adoption_enforces_runtime_handler_provenance() {
    let mut h = Harness::start().await;

    let mut gvisor_rc = rk_api_node::RuntimeClass::default();
    gvisor_rc.metadata.name = "gvisor".to_owned();
    gvisor_rc.handler = "runsc".to_owned();
    h.api.create(&gvisor_rc).expect("create gvisor rc");
    h.rt.allow_runtime_handler("runsc");

    let mut other_rc = rk_api_node::RuntimeClass::default();
    other_rc.metadata.name = "other".to_owned();
    other_rc.handler = "kata-alt".to_owned();
    h.api.create(&other_rc).expect("create other rc");
    h.rt.allow_runtime_handler("kata-alt");

    // Start 3 pods with `gvisor` (`runsc`) so all 3 have Ready sandboxes + IPs.
    let mut p_match = pod("adopt-match", vec![container("app")]);
    p_match.spec.runtime_class_name = Some("gvisor".to_owned());
    let p_match = h.create_pod(&p_match);

    let mut p_mismatch = pod("adopt-mismatch", vec![container("app")]);
    p_mismatch.spec.runtime_class_name = Some("gvisor".to_owned());
    let p_mismatch = h.create_pod(&p_mismatch);

    let mut p_legacy = pod("adopt-legacy", vec![container("app")]);
    p_legacy.spec.runtime_class_name = Some("gvisor".to_owned());
    let p_legacy = h.create_pod(&p_legacy);

    wait_until(
        "all three pods Running before restart",
        Duration::from_secs(10),
        || {
            ["adopt-match", "adopt-mismatch", "adopt-legacy"]
                .iter()
                .all(|n| h.pod(n).is_some_and(|p| p.status.phase == "Running"))
        },
    )
    .await;

    let match_creates_before = h
        .ops_matching(&format!("create_sandbox {}", p_match.metadata.uid))
        .len();
    let mismatch_creates_before = h
        .ops_matching(&format!("create_sandbox {}", p_mismatch.metadata.uid))
        .len();
    let legacy_creates_before = h
        .ops_matching(&format!("create_sandbox {}", p_legacy.metadata.uid))
        .len();

    // Mutate observed handler provenance before restart:
    // (a) `p_match` keeps matching `Some("runsc")`.
    // (b) `p_mismatch` reports a different handler `Some("kata-alt")`.
    // (c) `p_legacy` reports `None` (legacy R2 sandbox with unknown provenance).
    h.rt.set_sandbox_handler_provenance(&p_mismatch.metadata.uid, Some("kata-alt".to_owned()));
    h.rt.set_sandbox_handler_provenance(&p_legacy.metadata.uid, None);

    h.restart_kubelet().await;

    // Wait for mismatched and legacy sandboxes to be removed and recreated with `runsc`.
    wait_until(
        "mismatched and legacy sandboxes recreated with runsc",
        Duration::from_secs(10),
        || {
            h.ops_matching(&format!("create_sandbox {}", p_mismatch.metadata.uid))
                .len()
                > mismatch_creates_before
                && h.ops_matching(&format!("create_sandbox {}", p_legacy.metadata.uid))
                    .len()
                    > legacy_creates_before
                && h.pod("adopt-mismatch")
                    .is_some_and(|p| p.status.phase == "Running")
                && h.pod("adopt-legacy")
                    .is_some_and(|p| p.status.phase == "Running")
        },
    )
    .await;

    // (a) Matching handler sandbox was adopted without recreation!
    assert_eq!(
        h.ops_matching(&format!("create_sandbox {}", p_match.metadata.uid))
            .len(),
        match_creates_before,
        "matching runtime handler sandbox must be adopted without recreation"
    );
    assert!(
        h.ops_matching(&format!("remove_sandbox {}", p_match.metadata.uid))
            .is_empty(),
        "matching runtime handler sandbox must not be removed"
    );

    // (b) Mismatched handler sandbox was removed and recreated with `runsc`.
    assert!(
        !h.ops_matching(&format!("remove_sandbox {}", p_mismatch.metadata.uid))
            .is_empty(),
        "mismatched sandbox must be removed before recreation"
    );
    assert_eq!(
        h.rt.sandbox_config(&p_mismatch.metadata.uid)
            .map(|c| c.runtime_handler),
        Some("runsc".to_owned())
    );

    // (c) Legacy `None`-provenance sandbox was removed and recreated with `runsc`.
    assert!(
        !h.ops_matching(&format!("remove_sandbox {}", p_legacy.metadata.uid))
            .is_empty(),
        "legacy None-provenance sandbox must be removed for named RuntimeClass"
    );
    assert_eq!(
        h.rt.sandbox_config(&p_legacy.metadata.uid)
            .map(|c| c.runtime_handler),
        Some("runsc".to_owned())
    );

    // (c2) Legacy `None`-provenance sandbox for an UNSUPPORTED RuntimeClass
    //      must be torn down and NEVER survive restart as Running.
    let mut unsup_rc = rk_api_node::RuntimeClass::default();
    unsup_rc.metadata.name = "kata-missing".to_owned();
    unsup_rc.handler = "kata-unavail".to_owned();
    h.api.create(&unsup_rc).expect("create kata-missing rc");

    let mut p_unsup = pod("adopt-legacy-unsup", vec![container("app")]);
    p_unsup.spec.runtime_class_name = Some("kata-missing".to_owned());
    let uid_unsup = "uid-legacy-r2-unsup".to_owned();
    // Pre-seed a Ready legacy (None-provenance) sandbox + network attachment
    // (simulating an R2-created default sandbox before upgrade).
    h.rt.create_sandbox(&SandboxConfig {
        pod_uid: uid_unsup.clone(),
        name: "adopt-legacy-unsup".to_owned(),
        namespace: NS.to_owned(),
        runtime_handler: String::new(),
        ..SandboxConfig::default()
    })
    .await
    .expect("seed legacy sandbox");
    h.rt.set_sandbox_handler_provenance(&uid_unsup, None);
    h.net
        .setup(&NetworkAttachment {
            pod_uid: uid_unsup.clone(),
            name: "adopt-legacy-unsup".to_owned(),
            namespace: NS.to_owned(),
            netns: std::path::PathBuf::from("/tmp/fake-netns"),
            ..NetworkAttachment::default()
        })
        .await
        .expect("seed legacy net");

    h.api.force_next_uid("pods", &uid_unsup);
    let _created = h.create_pod(&p_unsup);

    wait_until(
        "legacy sandbox torn down and unsupported handler rejected",
        Duration::from_secs(10),
        || {
            !h.ops_matching(&format!("remove_sandbox {uid_unsup}"))
                .is_empty()
                && h.has_event("FailedCreatePodSandBox", "kata-unavail")
        },
    )
    .await;
    assert!(
        h.rt.sandbox_config(&uid_unsup).is_none(),
        "legacy sandbox must be gone and not recreated on default handler"
    );
    assert_ne!(
        h.pod("adopt-legacy-unsup").map(|p| p.status.phase),
        Some("Running".to_owned())
    );

    h.kubelet.shutdown().await;
}

// ------------------------------------- R5 served P1-2 (post-create handler provenance)

/// R5 served P1-2: `create_sandbox` is idempotent, so it also "succeeds"
/// when a Ready sandbox for the pod UID appeared between the worker's
/// initial observation and the create — here one with a DIFFERENT handler
/// (`kata-alt`) or with unknown `None` provenance, for a Pod requesting the
/// named `gvisor` (`runsc`) RuntimeClass. The post-create observation must
/// re-run the handler provenance check: the wrong-handler sandbox is refused
/// (`FailedCreatePodSandBox`) and torn down BEFORE any CNI `ADD` or container
/// start, and the retry recreates it with `runsc`.
// Paused clock: the refusal arms the regular sandbox back-off (10 s).
#[tokio::test(start_paused = true)]
async fn r5_served_p1_2_idempotent_create_sandbox_enforces_handler_provenance() {
    let h = Harness::start().await;
    h.net.log_ops_to(Arc::clone(&h.rt));

    let mut gvisor_rc = rk_api_node::RuntimeClass::default();
    gvisor_rc.metadata.name = "gvisor".to_owned();
    gvisor_rc.handler = "runsc".to_owned();
    h.api.create(&gvisor_rc).expect("create gvisor rc");
    h.rt.allow_runtime_handler("runsc");
    h.rt.allow_runtime_handler("kata-alt");

    for (name, raced) in [
        ("race-mismatch", Some("kata-alt".to_owned())),
        ("race-legacy", None),
    ] {
        let uid = format!("uid-{name}");
        let app = format!("app-{name}");
        h.rt.race_sandbox_on_next_create(&uid, raced.clone());
        let mut p = pod(name, vec![container(&app)]);
        p.spec.runtime_class_name = Some("gvisor".to_owned());
        h.api.force_next_uid("pods", &uid);
        let _created = h.create_pod(&p);

        wait_until(
            "wrong-handler sandbox refused, recreated with runsc, pod Running",
            Duration::from_secs(120),
            || {
                h.pod(name).is_some_and(|p| p.status.phase == "Running")
                    && h.rt.sandbox_config(&uid).map(|c| c.runtime_handler)
                        == Some("runsc".to_owned())
            },
        )
        .await;

        let ops = h.rt.op_names();
        let first = |prefix: String| ops.iter().position(|o| o.starts_with(&prefix));
        let raced_at = first(format!("race_sandbox {uid}")).expect("race injected");
        let removed_at = first(format!("remove_sandbox {uid}"))
            .expect("wrong-handler sandbox must be torn down");
        let add_at = first(format!("cni_add {uid}")).expect("network attached eventually");
        let start_at = first(format!("start {app}#")).expect("container started eventually");
        assert!(raced_at < removed_at, "{name}: ops {ops:?}");
        assert!(
            removed_at < add_at,
            "{name}: networking attached to the wrong-handler sandbox: {ops:?}"
        );
        assert!(
            removed_at < start_at,
            "{name}: container started on the wrong-handler sandbox: {ops:?}"
        );
        assert!(
            ops.iter()
                .filter(|o| **o == format!("create_sandbox {uid}"))
                .count()
                >= 2,
            "{name}: sandbox recreated after refusal: {ops:?}"
        );
        assert!(
            h.has_event("FailedCreatePodSandBox", "refusing to adopt"),
            "{name}: refusal recorded as FailedCreatePodSandBox"
        );
    }

    h.kubelet.shutdown().await;
}

// ----------------------------- R6 served P1-1 / P1-2 (running + post-create provenance)

/// `gvisor` RuntimeClass (`runsc`) with `runsc` / `kata-alt` supported.
fn gvisor_runtime(h: &Harness) {
    let mut rc = rk_api_node::RuntimeClass::default();
    "gvisor".clone_into(&mut rc.metadata.name);
    "runsc".clone_into(&mut rc.handler);
    h.api.create(&rc).expect("create gvisor rc");
    h.rt.allow_runtime_handler("runsc");
    h.rt.allow_runtime_handler("kata-alt");
}

fn has_pod_event(h: &Harness, pod: &str, reason: &str, needle: &str) -> bool {
    h.events()
        .iter()
        .any(|e| e.involved_object.name == pod && e.reason == reason && e.message.contains(needle))
}

/// R6 served P1-1: once Running, every Ready sandbox observation re-checks
/// handler provenance. A named-RuntimeClass Pod whose still-Ready sandbox
/// is observed with `None` / a wrong (`kata-alt`) handler must NOT get its
/// crashed container restarted in it: `FailedCreatePodSandBox`, teardown in
/// `StopPodSandbox` order (CNI `DEL` before `remove_sandbox`), recreation
/// with `runsc`, and only then a container start — back to Running.
#[tokio::test(start_paused = true)]
async fn r6_served_p1_1_running_worker_revalidates_sandbox_handler() {
    let h = Harness::start().await;
    h.net.log_ops_to(Arc::clone(&h.rt));
    gvisor_runtime(&h);

    for (name, drifted) in [
        ("drift-none", None),
        ("drift-alt", Some("kata-alt".to_owned())),
    ] {
        let uid = format!("uid-{name}");
        let app = format!("app-{name}");
        let mut p = pod(name, vec![container(&app)]);
        p.spec.runtime_class_name = Some("gvisor".to_owned());
        h.api.force_next_uid("pods", &uid);
        let _created = h.create_pod(&p);
        wait_until("pod Running on runsc", Duration::from_secs(60), || {
            h.pod(name).is_some_and(|p| p.status.phase == "Running")
        })
        .await;
        assert_eq!(
            h.rt.sandbox_config(&uid).map(|c| c.runtime_handler),
            Some("runsc".to_owned())
        );

        // The sandbox stays Ready but is now observed with the wrong
        // provenance; the container crash forces a restart decision.
        let base = h.rt.op_names().len();
        h.rt.set_sandbox_handler_provenance(&uid, drifted);
        let id = h.containers_named(&uid, &app).pop().expect("app").id;
        h.rt.crash(&id, 1);

        wait_until(
            "mismatched sandbox refused, recreated with runsc, Running again",
            Duration::from_secs(120),
            || {
                has_pod_event(
                    &h,
                    name,
                    "FailedCreatePodSandBox",
                    "refusing to start containers",
                ) && h.pod(name).is_some_and(|p| p.status.phase == "Running")
                    && h.rt
                        .op_names()
                        .iter()
                        .skip(base)
                        .any(|o| *o == format!("create_sandbox {uid}"))
                    && h.containers_named(&uid, &app)
                        .iter()
                        .any(rk_kubelet::runtime::ContainerInfo::is_running)
            },
        )
        .await;

        let ops: Vec<String> = h.rt.op_names().into_iter().skip(base).collect();
        let first = |prefix: String| ops.iter().position(|o| o.starts_with(&prefix));
        let del_at = first(format!("cni_del {uid} sandbox=live"))
            .expect("CNI DEL while the mismatched sandbox is still pinned");
        let rm_at = first(format!("remove_sandbox {uid}")).expect("mismatched sandbox removed");
        let create_at = first(format!("create_sandbox {uid}")).expect("sandbox recreated");
        let start_at = first(format!("start {app}#")).expect("container restarted");
        assert!(del_at < rm_at, "{name}: DEL before remove_sandbox: {ops:?}");
        assert!(rm_at < create_at, "{name}: {ops:?}");
        assert!(
            create_at < start_at,
            "{name}: container (re)started in the mismatched sandbox: {ops:?}"
        );
        let observed =
            h.rt.list_sandboxes()
                .await
                .expect("list")
                .into_iter()
                .find(|s| s.pod_uid == uid)
                .expect("sandbox");
        assert!(observed.ready, "{name}");
        assert_eq!(
            observed.runtime_handler.as_deref(),
            Some("runsc"),
            "{name}: recreated with the required handler"
        );
    }

    h.kubelet.shutdown().await;
}

/// R6 served P1-2: the post-create handler-mismatch cleanup runs through
/// the `StopPodSandbox`-ordered teardown. The raced `kata-alt` sandbox was
/// network-attached by the other actor and the first CNI `DEL` fails:
/// `remove_sandbox` must NOT run while `DEL` fails (the sandbox and its
/// netns stay pinned); once `DEL` succeeds on retry, `remove_sandbox` runs
/// after it and the Pod is recreated with `runsc`.
#[tokio::test(start_paused = true)]
async fn r6_served_p1_2_post_create_mismatch_cleanup_dels_before_remove() {
    let h = Harness::start().await;
    h.net.log_ops_to(Arc::clone(&h.rt));
    gvisor_runtime(&h);

    let name = "race-attached";
    let uid = format!("uid-{name}");
    let app = format!("app-{name}");
    let net = Arc::clone(&h.net);
    let hook_uid = uid.clone();
    h.rt.race_sandbox_on_next_create_then(&uid, Some("kata-alt".to_owned()), move || {
        net.attach_out_of_band(&hook_uid);
    });
    h.net.fail_teardowns(1);
    let mut p = pod(name, vec![container(&app)]);
    p.spec.runtime_class_name = Some("gvisor".to_owned());
    h.api.force_next_uid("pods", &uid);
    let _created = h.create_pod(&p);

    wait_until(
        "raced sandbox released after DEL retry, recreated with runsc, Running",
        Duration::from_secs(120),
        || {
            h.pod(name).is_some_and(|p| p.status.phase == "Running")
                && h.rt.sandbox_config(&uid).map(|c| c.runtime_handler) == Some("runsc".to_owned())
        },
    )
    .await;

    let ops = h.rt.op_names();
    let all = |prefix: String| -> Vec<usize> {
        ops.iter()
            .enumerate()
            .filter(|(_, o)| o.starts_with(&prefix))
            .map(|(i, _)| i)
            .collect()
    };
    let raced_at = all(format!("race_sandbox {uid}"))[0];
    let dels = all(format!("cni_del {uid}"));
    let removes = all(format!("remove_sandbox {uid}"));
    let adds = all(format!("cni_add {uid}"));
    let starts = all(format!("start {app}#"));
    assert!(dels.len() >= 2, "failed DEL retried: {ops:?}");
    assert!(raced_at < dels[0], "{ops:?}");
    let first_rm = *removes.first().expect("raced sandbox removed");
    assert!(
        dels[1] < first_rm,
        "remove_sandbox ran before the retried DEL succeeded: {ops:?}"
    );
    for d in &dels[..2] {
        assert!(
            ops[*d].ends_with("sandbox=live"),
            "sandbox must stay pinned while DEL is pending: {ops:?}"
        );
    }
    assert!(
        first_rm < adds[0] && first_rm < starts[0],
        "networking / containers touched the raced sandbox: {ops:?}"
    );
    assert!(
        ops.iter()
            .filter(|o| **o == format!("create_sandbox {uid}"))
            .count()
            >= 2,
        "sandbox recreated: {ops:?}"
    );
    assert!(has_pod_event(
        &h,
        name,
        "FailedCreatePodSandBox",
        "refusing to adopt"
    ));
    assert!(has_pod_event(
        &h,
        name,
        "FailedKillPod",
        "failed to tear down pod network"
    ));

    h.kubelet.shutdown().await;
}

// ----------------------------- R7 served P1 (transient post-create observation error)

/// R7 served P1: another actor creates a matching Ready sandbox (`runsc`),
/// attaches its network, and starts a running container after the worker's
/// initial empty observation. Idempotent `create_sandbox` succeeds, then the
/// first post-create `list_sandboxes()` fails transiently:
/// - `fail_count = 1`: the cleanup read returns the healthy matching sandbox
///   (`Ok(Some(sb))`);
/// - `fail_count = 2`: the cleanup read is also inconclusive (`Err(_)`).
///
/// In both cases, post-create cleanup must NOT call `release_stale_sandbox()`
/// (no container stop/remove, no CNI `DEL`, no sandbox stop/remove). The retry
/// adopts the healthy sandbox, original network attachment, and original
/// running container untouched.
#[tokio::test(start_paused = true)]
async fn r7_served_p1_transient_post_create_observation_error_preserves_healthy_pod() {
    let h = Harness::start().await;
    h.net.log_ops_to(Arc::clone(&h.rt));
    gvisor_runtime(&h);

    for (name, fail_count) in [
        ("race-healthy-once", 1_u32),
        ("race-healthy-inconclusive", 2_u32),
    ] {
        let uid = format!("uid-{name}");
        let app = format!("app-{name}");
        let ctr = container(&app);
        let image = ctr.image.clone();

        let orig_id_slot: Arc<std::sync::Mutex<Option<String>>> =
            Arc::new(std::sync::Mutex::new(None));
        let orig_ip_slot: Arc<std::sync::Mutex<Option<String>>> =
            Arc::new(std::sync::Mutex::new(None));

        let base = h.rt.op_names().len();
        let net = Arc::clone(&h.net);
        let rt = Arc::clone(&h.rt);
        let hook_uid = uid.clone();
        let hook_app = app.clone();
        let hook_id = Arc::clone(&orig_id_slot);
        let hook_ip = Arc::clone(&orig_ip_slot);
        h.rt.race_sandbox_on_next_create_then(&uid, Some("runsc".to_owned()), move || {
            net.attach_out_of_band(&hook_uid);
            let ip = net
                .ips(&hook_uid)
                .and_then(|ips| ips.into_iter().next())
                .expect("out-of-band IP allocated");
            *hook_ip.lock().expect("ip slot") = Some(ip);
            let id = rt.start_container_out_of_band(&hook_uid, name, NS, &hook_app, &image);
            *hook_id.lock().expect("id slot") = Some(id);
            rt.fail_list_sandboxes(fail_count);
        });

        let mut p = pod(name, vec![ctr]);
        p.spec.runtime_class_name = Some("gvisor".to_owned());
        h.api.force_next_uid("pods", &uid);
        let _created = h.create_pod(&p);

        wait_until(
            "healthy raced sandbox and container adopted without teardown",
            Duration::from_secs(120),
            || {
                let Some(ip) = orig_ip_slot.lock().expect("ip slot").clone() else {
                    return false;
                };
                has_pod_event(
                    &h,
                    name,
                    "FailedCreatePodSandBox",
                    "injected list_sandboxes failure",
                ) && h
                    .pod(name)
                    .is_some_and(|p| p.status.phase == "Running" && p.status.pod_ip == ip)
            },
        )
        .await;

        let orig_id = orig_id_slot
            .lock()
            .expect("id slot")
            .clone()
            .expect("orig container id");
        let orig_ip = orig_ip_slot
            .lock()
            .expect("ip slot")
            .clone()
            .expect("orig IP");

        let ops: Vec<String> = h.rt.op_names().into_iter().skip(base).collect();
        let race_op = format!("race_sandbox {uid}");
        let create_op = format!("create_sandbox {uid}");
        assert!(ops.contains(&race_op), "{name}: race injected: {ops:?}");
        assert_eq!(
            ops.iter().filter(|o| **o == create_op).count(),
            1,
            "{name}: idempotent create ran once and retry adopted instead of recreating: {ops:?}"
        );
        assert_eq!(
            ops.iter()
                .filter(|o| o.as_str() == "list_sandboxes_failed")
                .count(),
            usize::try_from(fail_count).expect("u32 fits usize"),
            "{name}: transient list_sandboxes failure(s) exercised: {ops:?}"
        );
        for forbidden in [
            format!("stop {app}#"),
            format!("remove {app}#"),
            format!("create {app}#"),
            format!("start {app}#"),
            format!("cni_del {uid}"),
            format!("cni_add {uid}"),
            format!("stop_sandbox {uid}"),
            format!("remove_sandbox {uid}"),
        ] {
            assert!(
                !ops.iter().any(|o| o.starts_with(&forbidden)),
                "{name}: transient post-create observation error triggered forbidden op {forbidden:?}: {ops:?}"
            );
        }

        assert!(
            !h.net.teardowns().contains(&uid),
            "{name}: CNI DEL must not run for healthy sandbox"
        );
        assert!(
            !h.net.setups().contains(&uid),
            "{name}: CNI ADD must not re-run when original attachment survived"
        );
        assert_eq!(
            h.net.ips(&uid),
            Some(vec![orig_ip.clone()]),
            "{name}: original network attachment survived"
        );

        let ctrs = h.containers_named(&uid, &app);
        assert_eq!(ctrs.len(), 1, "{name}: only original container exists");
        let cur = ctrs.first().expect("original container");
        assert_eq!(cur.id, orig_id, "{name}: original container id survived");
        assert_eq!(cur.attempt, 0, "{name}: original attempt survived");
        assert!(
            cur.is_running(),
            "{name}: original container stayed running"
        );

        let final_pod = h.pod(name).expect("pod exists");
        assert_eq!(final_pod.status.pod_ip, orig_ip, "{name}: pod IP preserved");
        let cs = status_of(&final_pod, &app).expect("container status");
        assert_eq!(
            cs.container_id,
            format!("{}{orig_id}", rk_kubelet::status::CONTAINER_ID_PREFIX),
            "{name}: pod status reports original container id"
        );
        assert_eq!(cs.restart_count, 0, "{name}: no container restart");
        assert!(
            cs.state.running.is_some(),
            "{name}: container status is running"
        );

        let observed =
            h.rt.list_sandboxes()
                .await
                .expect("list")
                .into_iter()
                .find(|s| s.pod_uid == uid)
                .expect("sandbox");
        assert!(observed.ready, "{name}: sandbox stayed Ready");
        assert_eq!(
            observed.runtime_handler.as_deref(),
            Some("runsc"),
            "{name}: sandbox kept required handler"
        );
    }

    h.kubelet.shutdown().await;
}
