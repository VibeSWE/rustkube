//! Backend probes: concurrent, deduplicated and bounded.

use super::*;

/// D-4 regression: a slow-but-healthy backend whose first `list_sandboxes`
/// takes 6s (> `DEFAULT_INVENTORY_TIMEOUT` of 5s) must fail closed while
/// the probe is in flight, keep the probe running instead of cancelling it,
/// mark the backend inventoried once it finishes at 6s, and unblock pod
/// creation without a kubelet restart.
#[tokio::test(start_paused = true)]
async fn router_slow_healthy_backend_unblocks_pod_creation() {
    let def = Arc::new(FakeRuntime::default());
    let alt = alt_runtime("kata");
    alt.create_sandbox(&sandbox("existing-on-alt", "kata"))
        .await
        .expect("pre-existing alt sandbox");
    alt.delay_first_list_sandboxes(Duration::from_secs(6));

    let r: RuntimeRouter<FakeRuntime, FakeRuntime> = RuntimeRouter::new(Arc::clone(&def))
        .with_handler("kata", Arc::clone(&alt))
        .expect("kata");

    // At t=5s the 6s probe is still in flight: fail closed, nothing created.
    let first_err = r
        .create_sandbox(&sandbox("p-default", ""))
        .await
        .expect_err("must fail closed before 6s list completes");
    assert!(
        first_err.detail().contains("timed out"),
        "expected timeout error, got: {first_err}"
    );
    assert!(
        def.sandbox_config("p-default").is_none(),
        "fail-closed: no sandbox created while alternate inventory is unknown"
    );
    assert!(!r.is_inventoried());

    // Retry immediately at t=5s: must attach to the still-running probe
    // (not cancel/restart it), finish at t=6s, and unblock pod creation.
    r.create_sandbox(&sandbox("p-default", ""))
        .await
        .expect("slow healthy backend must unblock pod creation once its 6s list finishes");
    assert!(r.is_inventoried());
    assert!(def.sandbox_config("p-default").is_some());
    assert_eq!(
        alt.list_sandboxes_started(),
        1,
        "single-flight: slow probe must run once without cancel-and-restart"
    );
    // The slow backend's pre-existing sandbox was also recorded so a
    // duplicate sandbox on default is still refused.
    let dup_err = r
        .create_sandbox(&sandbox("existing-on-alt", ""))
        .await
        .expect_err("pre-existing alt sandbox must not be duplicated on default");
    assert_eq!(dup_err.kind(), ErrorKind::Config);
    assert!(def.sandbox_config("existing-on-alt").is_none());
}

/// D-4 safety + cleanup: a backend whose `list_sandboxes` never finishes
/// keeps pod creation fail-closed forever, spawns at most one probe task
/// across retries, and aborts that task cleanly when the router is dropped.
#[tokio::test(start_paused = true)]
async fn router_wedged_backend_keeps_pod_creation_blocked_and_cleans_up_on_drop() {
    let def = Arc::new(FakeRuntime::default());
    let alt = alt_runtime("kata");
    alt.set_wedged(true);

    let r: RuntimeRouter<FakeRuntime, FakeRuntime> = RuntimeRouter::new(Arc::clone(&def))
        .with_handler("kata", Arc::clone(&alt))
        .expect("kata");

    for attempt in 0..3 {
        let e = r
            .create_sandbox(&sandbox("p-blocked", ""))
            .await
            .expect_err("wedged backend must keep pod creation blocked");
        assert!(
            e.detail().contains("timed out"),
            "attempt {attempt}: expected timeout, got: {e}"
        );
        assert!(
            def.sandbox_config("p-blocked").is_none(),
            "attempt {attempt}: fail-closed must prevent sandbox creation"
        );
        assert!(!r.is_inventoried());
    }
    assert_eq!(
        alt.list_sandboxes_started(),
        1,
        "retries must reuse the single in-flight probe without leaking tasks"
    );
    assert_eq!(alt.active_list_sandboxes(), 1);

    drop(r);
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        alt.active_list_sandboxes(),
        0,
        "wedged inventory probe must terminate cleanly on router drop"
    );
}

/// Concurrent probing: three backends that each take 3s must finish in ~3s
/// (under the 5s timeout), not 9s sequentially.
#[tokio::test(start_paused = true)]
async fn router_probes_backends_concurrently() {
    let def = Arc::new(FakeRuntime::default());
    let alt_a = alt_runtime("kata");
    let alt_b = alt_runtime("gvisor");
    def.delay_first_list_sandboxes(Duration::from_secs(3));
    alt_a.delay_first_list_sandboxes(Duration::from_secs(3));
    alt_b.delay_first_list_sandboxes(Duration::from_secs(3));

    let r: RuntimeRouter<FakeRuntime, FakeRuntime> = RuntimeRouter::new(Arc::clone(&def))
        .with_handler("kata", Arc::clone(&alt_a))
        .expect("kata")
        .with_handler("gvisor", Arc::clone(&alt_b))
        .expect("gvisor");

    let start = tokio::time::Instant::now();
    r.create_sandbox(&sandbox("p-fast", ""))
        .await
        .expect("concurrent 3s probes must complete within 5s timeout");
    assert!(r.is_inventoried());
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "expected concurrent ~3s completion, elapsed {:?}",
        start.elapsed()
    );
}

/// Background completion & single-flight: after a caller times out at 5s,
/// the background probe finishes on its own at 6s without needing another
/// caller to drive it, and concurrent callers share the single probe task.
#[tokio::test(start_paused = true)]
async fn router_background_probe_completes_and_dedups_concurrent_callers() {
    let def = Arc::new(FakeRuntime::default());
    let alt = alt_runtime("kata");
    alt.delay_first_list_sandboxes(Duration::from_secs(6));

    let r: Arc<RuntimeRouter<FakeRuntime, FakeRuntime>> = Arc::new(
        RuntimeRouter::new(Arc::clone(&def))
            .with_handler("kata", Arc::clone(&alt))
            .expect("kata"),
    );

    // Four concurrent callers all hit the 5s wait bound while sharing one probe.
    let mut tasks = Vec::new();
    for i in 0..4 {
        let r = Arc::clone(&r);
        tasks.push(tokio::spawn(async move {
            r.create_sandbox(&sandbox(&format!("p-{i}"), "")).await
        }));
    }
    for t in tasks {
        let e = t
            .await
            .expect("join")
            .expect_err("must fail closed while 6s probe is still running");
        assert!(e.detail().contains("timed out"), "{e}");
    }
    assert!(!r.is_inventoried());
    assert_eq!(alt.list_sandboxes_started(), 1);

    // Advance past t=6s with no caller driving the router: background probe
    // completes on its own and marks the router inventoried.
    tokio::time::advance(Duration::from_secs(2)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert!(r.is_inventoried());
    assert_eq!(alt.active_list_sandboxes(), 0);

    let before = tokio::time::Instant::now();
    r.create_sandbox(&sandbox("p-after", ""))
        .await
        .expect("inventoried router unblocks pod creation immediately");
    assert_eq!(before.elapsed(), Duration::ZERO);
    assert_eq!(alt.list_sandboxes_started(), 1);
}
