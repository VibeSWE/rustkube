use super::*;
use crate::runtime::ContainerRunState;

#[test]
fn admit_pod_respects_effective_node_os_override() {
    let mut linux_pod = v1::Pod::default();
    linux_pod.spec.os = Some(Box::new(v1::PodOS {
        name: "linux".to_owned(),
    }));
    linux_pod.metadata.labels = Some(BTreeMap::from([(
        crate::node::labels::OS.to_owned(),
        "linux".to_owned(),
    )]));
    assert!(admit_pod(&linux_pod, "linux").is_ok());
    assert!(admit_pod(&linux_pod, "darwin").is_err());

    let mut darwin_pod = v1::Pod::default();
    darwin_pod.spec.os = Some(Box::new(v1::PodOS {
        name: "darwin".to_owned(),
    }));
    assert!(admit_pod(&darwin_pod, "darwin").is_ok());
    assert!(admit_pod(&darwin_pod, "linux").is_err());
}

/// Audit F349-R4-3: each container's hook budget starts when its own
/// kill task runs (upstream `kuberuntime_container.go:946-953`), never
/// at a deadline shared by the parent. A 1 s graceful kill (a hard
/// eviction's grace) of one running app with an immediate `preStop`:
/// the parent spawns the task and waits; the task first runs 2 s later,
/// past the old shared deadline, and still runs the hook before the
/// stop.
#[tokio::test(start_paused = true)]
async fn a_late_first_poll_still_runs_the_hook() {
    use crate::fake::{FakeApiServer, FakeImages, FakeNetwork, FakeRuntime, FakeVolumes};
    let clock: crate::clock::SharedClock = Arc::new(crate::clock::TokioClock::new(
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
    ));
    let rt = Arc::new(FakeRuntime::new(Arc::clone(&clock)));
    let deps = crate::Deps::<crate::fake::FakeEnv> {
        client: Arc::new(FakeApiServer::new(Arc::clone(&clock))),
        runtime: Arc::clone(&rt),
        images: Arc::new(FakeImages::default()),
        volumes: Arc::new(FakeVolumes::default()),
        network: Arc::new(FakeNetwork::default()),
        clock,
    };
    let kubelet = crate::Kubelet::new(deps, crate::KubeletConfig::new("node-1")).expect("kubelet");
    rt.script(
        "app",
        crate::fake::ContainerScript::default().with_exec(|_| (Duration::ZERO, 0, String::new())),
    );
    let _id = rt.start_container_out_of_band("uid-1", "web", "default", "app", "app:1");
    let mut p = v1::Pod::default();
    p.metadata.name = "web".to_owned();
    p.metadata.namespace = "default".to_owned();
    p.metadata.uid = "uid-1".to_owned();
    p.spec.containers = Some(vec![v1::Container {
        name: "app".to_owned(),
        image: "app:1".to_owned(),
        lifecycle: Some(Box::new(v1::Lifecycle {
            pre_stop: Some(Box::new(v1::LifecycleHandler {
                exec: Some(Box::new(v1::ExecAction {
                    command: vec!["/bin/drain".to_owned()],
                })),
                ..v1::LifecycleHandler::default()
            })),
            ..v1::Lifecycle::default()
        })),
        ..v1::Container::default()
    }]);
    let pod = Arc::new(crate::api::Typed(p));
    let sh = kubelet.shared();
    let list = sh
        .deps
        .runtime
        .list_containers(Some("uid-1"))
        .await
        .expect("list");
    let marks = Arc::new(KillMarks::default());
    let mode = KillMode::Graceful {
        grace: Duration::from_secs(1),
        hooks: true,
    };
    let kill = kill_listed(sh, &pod, list, mode, "10.0.0.1", Some(&marks));
    tokio::pin!(kill);
    let first = std::future::poll_fn(|cx| std::task::Poll::Ready(kill.as_mut().poll(cx))).await;
    assert!(first.is_pending(), "the parent waits on its spawned task");
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(kill.await, "stopped");
    let ops = rt.op_names();
    let exec = ops
        .iter()
        .position(|o| o.starts_with("exec app /bin/drain"));
    let stop = ops.iter().position(|o| o.starts_with("stop app#0"));
    assert!(
        exec.is_some_and(|e| stop.is_some_and(|s| e < s)),
        "hook lost to a late first poll of the container task: {ops:?}"
    );
}

/// F-289 r7 / F-303: the `Localhost` create gate refuses on `Missing`,
/// fails (retryably) on `Unknown` instead of creating, and passes on
/// `Applies`.
#[test]
fn localhost_apparmor_gate_by_support() {
    use crate::runtime::LocalhostAppArmorSupport as S;
    assert!(localhost_apparmor_gate("c", "p", &S::Applies).is_none());
    let missing = localhost_apparmor_gate("c", "p", &S::Missing).expect("refused");
    assert_eq!(missing.kind(), ErrorKind::Unsupported);
    assert!(
        missing
            .detail()
            .contains(crate::runtime::APPARMOR_RESTART_HINT)
    );
    let unknown =
        localhost_apparmor_gate("c", "p", &S::Unknown("connect: refused".into())).expect("held");
    assert_eq!(unknown.kind(), ErrorKind::Runtime);
    assert!(
        unknown
            .detail()
            .contains("not known yet (connect: refused)")
    );
}

/// Upstream `VolumeToMount.GenerateError`'s event text: the volume is
/// named ("for volume %q : <cause>"); errors tied to no volume keep
/// "<prefix>: <detail>".
#[test]
fn mount_failed_message_names_the_volume_like_upstream() {
    let p = "MountVolume.SetUp failed";
    for (detail, want) in [
        (
            "volume \"cm\": ConfigMap \"cm-that-unblock-pod-condition\" not found",
            "MountVolume.SetUp failed for volume \"cm\" : ConfigMap \"cm-that-unblock-pod-condition\" not found",
        ),
        (
            "volume \"data\": mkdir x: exists",
            "MountVolume.SetUp failed for volume \"data\" : mkdir x: exists",
        ),
        (
            "pod DNS config: bad",
            "MountVolume.SetUp failed: pod DNS config: bad",
        ),
        ("volume \"\": x", "MountVolume.SetUp failed: volume \"\": x"),
        (
            "volume \"a\\\"b\": x",
            "MountVolume.SetUp failed: volume \"a\\\"b\": x",
        ),
        ("volume \"open", "MountVolume.SetUp failed: volume \"open"),
    ] {
        assert_eq!(mount_failed_message(p, detail), want, "{detail}");
    }
}

/// Upstream `GeneratePodHostNameAndDomain` + `GetNodenameForKernel`.
#[test]
fn kernel_hostname_honours_override_and_set_hostname_as_fqdn() {
    let mut p = v1::Pod::default();
    p.metadata.name = "web".into();
    p.metadata.namespace = "ns".into();
    assert_eq!(
        pod_kernel_hostname(&p, "cluster.local").as_deref(),
        Ok("web")
    );
    p.spec.hostname = "custom-host".into();
    p.spec.subdomain = "t".into();
    assert_eq!(
        pod_kernel_hostname(&p, "cluster.local").as_deref(),
        Ok("custom-host"),
        "a subdomain alone keeps the short name"
    );
    p.spec.set_hostname_as_fqdn = Some(true);
    assert_eq!(
        pod_kernel_hostname(&p, "cluster.local.").as_deref(),
        Ok("custom-host.t.ns.svc.cluster.local")
    );
    p.spec.hostname_override = Some("override.example.host".into());
    assert_eq!(pod_hostname(&p), "override.example.host");
    assert_eq!(
        pod_kernel_hostname(&p, "cluster.local").as_deref(),
        Ok("override.example.host"),
        "an override has no domain, so no FQDN"
    );
    p.spec.hostname_override = None;
    p.spec.hostname = "h".repeat(50);
    let e = pod_kernel_hostname(&p, "cluster.local").expect_err("too long");
    let fqdn = format!("{}.t.ns.svc.cluster.local", "h".repeat(50));
    assert_eq!(
        e,
        format!(
            "failed to construct FQDN from pod hostname and cluster domain, FQDN {fqdn} is \
             too long (64 characters is the max, {} characters requested)",
            fqdn.len()
        )
    );
    p.spec.hostname = "h".repeat(64 - ".t.ns.svc.cluster.local".len());
    assert_eq!(
        pod_kernel_hostname(&p, "cluster.local").map(|h| h.len()),
        Ok(64),
        "exactly 64 bytes fits"
    );
}

/// Probe: [`PodUpdate`] clones made by the `refresh` channel read over
/// 64 loop iterations with an unchanged update (every worker wake-up's
/// steady state), plus the changed / foreign-UID cases it must keep.
#[test]
fn refresh_pull_update_clones_per_iteration() {
    use crate::eviction::PodSource;
    let mut pod = v1::Pod::default();
    pod.metadata.uid = "u1".to_owned();
    let api_pod = Arc::new(crate::api::Typed(pod));
    let (tx, mut rx) = watch::channel(PodUpdate {
        pod: Arc::clone(&api_pod),
        removed: false,
        source: PodSource::Api,
    });
    const ITERS: usize = 64;
    crate::context::POD_UPDATE_CLONES.with(|c| c.set(0));
    for _ in 0..ITERS {
        let u = pull_update(&mut rx, "u1", &api_pod);
        assert!(u.pod.is_none());
        assert!(!u.removed);
        assert_eq!(u.source, PodSource::Api);
    }
    let n = crate::context::POD_UPDATE_CLONES.with(std::cell::Cell::get);

    // A newer object of the same UID is handed over (with the flags).
    let next = Arc::new(crate::api::Typed(api_pod.0.clone()));
    tx.send(PodUpdate {
        pod: Arc::clone(&next),
        removed: true,
        source: PodSource::Static,
    })
    .unwrap();
    assert!(rx.has_changed().unwrap());
    let u = pull_update(&mut rx, "u1", &api_pod);
    assert!(!rx.has_changed().unwrap(), "the update is marked seen");
    assert!(u.pod.is_some_and(|p| Arc::ptr_eq(&p, &next)));
    assert!(u.removed);
    assert_eq!(u.source, PodSource::Static);
    // A same-name object of another UID never replaces the worker's pod.
    let u = pull_update(&mut rx, "u2", &api_pod);
    assert!(u.pod.is_none());
    assert!(u.removed);

    const REFRESH_POD_UPDATE_CLONES_BUDGET: usize = 0;
    assert_eq!(
        n, REFRESH_POD_UPDATE_CLONES_BUDGET,
        "REFRESH_POD_UPDATE_CLONES measured {n}"
    );
}

/// Pod-burst start latency: a "not ready yet" retry is short (well under
/// `POD_RESYNC`), never `0` (no busy-wait) and stops after the fast
/// attempts (the slow back-off takes over).
#[test]
fn not_ready_retry_is_short_bounded_and_finite() {
    let ms = |a| not_ready_retry_delay(a).map(|d| d.as_millis());
    assert_eq!(ms(0), Some(100));
    assert_eq!(ms(1), Some(200));
    assert_eq!(ms(2), Some(400));
    assert_eq!(ms(3), Some(800));
    assert_eq!(ms(4), Some(1000));
    assert_eq!(ms(NOT_READY_FAST_ATTEMPTS - 1), Some(1000));
    assert_eq!(ms(NOT_READY_FAST_ATTEMPTS), None);
    assert_eq!(ms(u32::MAX), None);
    for a in 0..NOT_READY_FAST_ATTEMPTS {
        let d = not_ready_retry_delay(a).expect("fast attempt");
        assert!(d >= NOT_READY_RETRY_INITIAL && d <= NOT_READY_RETRY_MAX);
        assert!(d < defaults::POD_RESYNC);
    }
    let fast: Duration = (0..NOT_READY_FAST_ATTEMPTS)
        .filter_map(not_ready_retry_delay)
        .sum();
    assert!(fast < Duration::from_secs(20), "{fast:?}");
}

/// Astra R2 P1-1: `hostUsers: false` reaches the runtime as a hard
/// user-namespace requirement (unset / `true` never does).
#[test]
fn sandbox_config_carries_user_namespace_requirement() {
    let mut pod = v1::Pod::default();
    pod.metadata.name = "web".to_owned();
    pod.metadata.namespace = "ns".to_owned();
    assert!(!sandbox_config("u", &pod, String::new()).user_namespace_required);
    pod.spec.host_users = Some(true);
    assert!(!sandbox_config("u", &pod, String::new()).user_namespace_required);
    pod.spec.host_users = Some(false);
    let cfg = sandbox_config("u", &pod, String::new());
    assert!(cfg.user_namespace_required);
    assert!(cfg.user_namespace.is_none());
    assert_eq!(cfg.pod_uid, "u");
    assert_eq!(cfg.hostname, "web");
}

/// Astra R4 P1-1: every container carries the Pod's requested namespace
/// modes (the runtime verifies the sandbox against them). Behavioral
/// coverage (container configs, observed-`hostNetwork` stale-sandbox
/// release) lives in `tests/suite/stale_sandbox.rs`.
#[test]
fn pod_namespace_modes_follow_the_pod_spec() {
    let mut pod = v1::Pod::default();
    assert_eq!(pod_namespace_modes(&pod), PodNamespaceModes::default());
    pod.spec.host_network = true;
    pod.spec.host_ipc = true;
    pod.spec.share_process_namespace = Some(true);
    assert_eq!(
        pod_namespace_modes(&pod),
        PodNamespaceModes {
            host_network: true,
            host_pid: false,
            host_ipc: true,
            share_pid: true,
        }
    );
}

/// `kubectl debug node/…` (`hostPID` / `hostIPC` / `hostNetwork`) and
/// `kubectl debug --copy-to` (`shareProcessNamespace`) reach the runtime
/// verbatim — never dropped on the way to the sandbox request.
#[test]
fn sandbox_config_carries_host_pid_ipc_and_shared_pid() {
    let mut pod = v1::Pod::default();
    pod.metadata.name = "node-debugger".to_owned();
    let cfg = sandbox_config("u", &pod, String::new());
    assert!(!cfg.host_pid && !cfg.host_ipc && !cfg.share_pid && !cfg.host_network);
    pod.spec.host_pid = true;
    pod.spec.host_ipc = true;
    pod.spec.host_network = true;
    let cfg = sandbox_config("u", &pod, String::new());
    assert!(cfg.host_pid && cfg.host_ipc && cfg.host_network && !cfg.share_pid);
    let mut copy = v1::Pod::default();
    copy.metadata.name = "app-copy".to_owned();
    copy.spec.share_process_namespace = Some(true);
    let cfg = sandbox_config("u", &copy, String::new());
    assert!(cfg.share_pid && !cfg.host_pid && !cfg.host_ipc);
}

/// Astra R1 P1-5: the observed namespace modes must equal the pod's,
/// field by field; a pre-upgrade sandbox (all `false`) only matches a
/// pod that requests none of them.
#[test]
fn sandbox_namespace_modes_match_field_by_field() {
    let info = |host_pid: bool, host_ipc: bool, share_pid: bool| SandboxInfo {
        pod_uid: "u".to_owned(),
        name: "p".to_owned(),
        namespace: "ns".to_owned(),
        ready: true,
        created_ns: 0,
        runtime_handler: Some(String::new()),
        user_namespace: None,
        user_ns: None,
        host_pid: Some(host_pid),
        host_ipc: Some(host_ipc),
        share_pid: Some(share_pid),
        host_network: Some(false),
    };
    let mut pod = v1::Pod::default();
    assert!(sandbox_namespace_modes_match(
        &pod,
        &info(false, false, false)
    ));
    for m in [
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        assert!(
            !sandbox_namespace_modes_match(&pod, &info(m.0, m.1, m.2)),
            "{m:?}"
        );
    }
    pod.spec.host_pid = true;
    pod.spec.host_ipc = true;
    assert!(!sandbox_namespace_modes_match(
        &pod,
        &info(false, false, false)
    ));
    assert!(!sandbox_namespace_modes_match(
        &pod,
        &info(true, false, false)
    ));
    assert!(sandbox_namespace_modes_match(
        &pod,
        &info(true, true, false)
    ));
    pod.spec.host_pid = false;
    pod.spec.host_ipc = false;
    pod.spec.share_process_namespace = Some(true);
    assert!(sandbox_namespace_modes_match(
        &pod,
        &info(false, false, true)
    ));
    assert!(!sandbox_namespace_modes_match(
        &pod,
        &info(false, false, false)
    ));
    let why = namespace_modes_mismatch(&pod, &info(false, false, false));
    assert!(
        why.contains("shareProcessNamespace=false") && why.contains("shareProcessNamespace=true"),
        "{why}"
    );
    // Astra R2 P1-2: an unknown mode matches neither `false` nor `true`.
    let pod = v1::Pod::default();
    for unknown in 0..4 {
        let mut s = info(false, false, false);
        match unknown {
            0 => s.host_pid = None,
            1 => s.host_ipc = None,
            2 => s.share_pid = None,
            _ => s.host_network = None,
        }
        assert!(!sandbox_namespace_modes_match(&pod, &s), "{unknown}");
        assert!(namespace_modes_mismatch(&pod, &s).contains("=unknown"));
    }
    // ... and a hostNetwork mismatch is a mismatch too.
    let mut hn = info(false, false, false);
    hn.host_network = Some(true);
    assert!(!sandbox_namespace_modes_match(&pod, &hn));
}

fn info(name: &str, attempt: u32) -> ContainerInfo {
    ContainerInfo {
        id: format!("{name}-{attempt}"),
        pod_uid: "u".to_owned(),
        name: name.to_owned(),
        attempt,
        state: ContainerRunState::Exited,
        created_ns: 0,
        started_ns: 0,
        exit: None,
        logs_drained: Some(true),
    }
}

/// R5 served P1-2: the shared provenance predicate used on BOTH sandbox
/// observations (restart adoption and after the idempotent create).
#[test]
fn r5_served_p1_2_sandbox_handler_provenance_predicate() {
    let sb = |h: Option<&str>| SandboxInfo {
        pod_uid: "u".to_owned(),
        name: "p".to_owned(),
        namespace: "ns".to_owned(),
        ready: true,
        created_ns: 0,
        runtime_handler: h.map(str::to_owned),
        user_namespace: None,
        user_ns: None,
        host_pid: Some(false),
        host_ipc: Some(false),
        share_pid: Some(false),
        host_network: Some(false),
    };
    assert!(sandbox_matches_required_handler(&sb(Some("")), ""));
    assert!(sandbox_matches_required_handler(&sb(None), ""));
    assert!(!sandbox_matches_required_handler(&sb(Some("runsc")), ""));
    assert!(sandbox_matches_required_handler(
        &sb(Some("runsc")),
        "runsc"
    ));
    assert!(!sandbox_matches_required_handler(
        &sb(Some("kata")),
        "runsc"
    ));
    assert!(!sandbox_matches_required_handler(&sb(Some("")), "runsc"));
    assert!(!sandbox_matches_required_handler(&sb(None), "runsc"));
}

/// R7 served P1: post-create error cleanup tears down ONLY a positively
/// confirmed stale sandbox (`NotReady` or wrong/unknown handler) — never
/// a healthy matching Ready sandbox, `Ok(None)`, or an inconclusive `Err`.
#[test]
fn r7_served_p1_post_create_stale_predicate() {
    let sb = |ready: bool, h: Option<&str>| SandboxInfo {
        pod_uid: "u".to_owned(),
        name: "p".to_owned(),
        namespace: "ns".to_owned(),
        ready,
        created_ns: 0,
        runtime_handler: h.map(str::to_owned),
        user_namespace: None,
        user_ns: None,
        host_pid: Some(false),
        host_ipc: Some(false),
        share_pid: Some(false),
        host_network: Some(false),
    };
    assert!(!post_create_sandbox_confirmed_stale(&Ok(None), "runsc"));
    assert!(!post_create_sandbox_confirmed_stale(
        &Err(err(ErrorKind::Runtime, "transient")),
        "runsc"
    ));
    assert!(!post_create_sandbox_confirmed_stale(
        &Ok(Some(sb(true, Some("runsc")))),
        "runsc"
    ));
    assert!(!post_create_sandbox_confirmed_stale(
        &Ok(Some(sb(true, Some("")))),
        ""
    ));
    assert!(!post_create_sandbox_confirmed_stale(
        &Ok(Some(sb(true, None))),
        ""
    ));
    assert!(post_create_sandbox_confirmed_stale(
        &Ok(Some(sb(false, Some("runsc")))),
        "runsc"
    ));
    assert!(post_create_sandbox_confirmed_stale(
        &Ok(Some(sb(true, Some("kata")))),
        "runsc"
    ));
    assert!(post_create_sandbox_confirmed_stale(
        &Ok(Some(sb(true, None))),
        "runsc"
    ));
    assert!(post_create_sandbox_confirmed_stale(
        &Ok(Some(sb(true, Some("runsc")))),
        ""
    ));
}

#[test]
fn grouping_keeps_two_newest_and_collects_garbage() {
    let (g, garbage) =
        group_containers(vec![info("a", 0), info("a", 2), info("a", 1), info("b", 0)]);
    let a = g.get("a").expect("a");
    assert_eq!(a.current.as_ref().map(|c| c.attempt), Some(2));
    assert_eq!(a.previous.as_ref().map(|c| c.attempt), Some(1));
    assert_eq!(garbage, vec!["a-0".to_owned()]);
    assert!(g.get("b").is_some_and(|b| b.previous.is_none()));
}

/// R4 P2-8: a failed refresh arms a retry; the wall clock then steps
/// backwards so the token is no longer due. The elapsed retry must not
/// turn into a `0` wake-up (tight spin): the retry is disarmed and the
/// worker sleeps until the (now future) deadline.
#[test]
fn backward_wall_clock_after_failed_token_refresh_never_spins() {
    let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let deadline = base;
    let now = Instant::now();
    // Due, retry armed 1 s out: wake at the retry, keep it.
    let retry_at = now + Duration::from_secs(1);
    assert_eq!(
        token_wake(deadline, base + Duration::from_secs(1), Some(retry_at), now),
        (Duration::from_secs(1), true)
    );
    // Retry elapsed, wall clock stepped back one hour: not due.
    let later = now + Duration::from_secs(5);
    let stepped_back = base - Duration::from_secs(3600);
    let (d, keep) = token_wake(deadline, stepped_back, Some(retry_at), later);
    assert!(!keep, "the stale retry is disarmed");
    assert_eq!(d, Duration::from_secs(3600), "sleeps until the deadline");
    assert!(!d.is_zero(), "never an immediate (spinning) wake-up");
    // Due, retry elapsed: refresh now (the pass then re-arms / clears).
    assert_eq!(
        token_wake(deadline, base, Some(retry_at), later),
        (Duration::ZERO, true)
    );
    // Due with nothing armed: never a 0 wake-up either.
    assert_eq!(
        token_wake(deadline, base, None, later),
        (TOKEN_RETRY_INITIAL, false)
    );
}

#[test]
fn go_durations() {
    assert_eq!(go_duration(Duration::from_secs(10)), "10s");
    assert_eq!(go_duration(Duration::from_secs(80)), "1m20s");
    assert_eq!(go_duration(Duration::from_secs(300)), "5m0s");
}

#[test]
fn pod_hostname_truncates_to_63_bytes_and_trims_trailing_hyphens() {
    // Exactly 63 bytes: preserved verbatim.
    let exact = "a".repeat(63);
    assert_eq!(truncate_pod_hostname(&exact), exact);

    // 69-byte conformance pod name (`pod-update-activedeadlineseconds-<uuid>`).
    let long = "pod-update-activedeadlineseconds-12345678-1234-1234-1234-1234567890ab";
    assert_eq!(long.len(), 69);
    let got = truncate_pod_hostname(long);
    assert_eq!(got.len(), 63);
    assert!(!got.ends_with('-'));

    // 64-char name with `-` at byte 63 (index 62): trimmed to 62 chars.
    let trailing_dash = format!("{}-x", "a".repeat(62));
    assert_eq!(trailing_dash.len(), 64);
    let got_dash = truncate_pod_hostname(&trailing_dash);
    assert_eq!(got_dash, "a".repeat(62));
    assert!(got_dash.len() <= MAX_POD_HOSTNAME_LEN);
    assert!(!got_dash.ends_with('-'));

    // Multiple trailing `-` and `.` across the boundary are all trimmed.
    let trailing_punct = format!("{}--.z", "b".repeat(60));
    assert_eq!(truncate_pod_hostname(&trailing_punct), "b".repeat(60));

    // Explicit `spec.hostname` overrides `metadata.name`.
    let mut p = v1::Pod::default();
    p.metadata.name = trailing_dash;
    assert_eq!(pod_hostname(&p), "a".repeat(62));
    p.spec.hostname = "custom-host".to_owned();
    assert_eq!(pod_hostname(&p), "custom-host");
}

/// Astra R1 P1 (rule 3): a valid 211-byte pod name in `default` yields a
/// 256-byte `<ns>_<name>_<uid>` component (> `NAME_MAX`): removal treats
/// `ENAMETOOLONG` as already absent instead of failing forever, and
/// leaves every other pod's logs alone.
#[test]
fn remove_pod_logs_dir_treats_an_over_long_component_as_absent() {
    let base = std::env::temp_dir().join(format!("rk-kubelet-longlog-{}", std::process::id()));
    std::fs::remove_dir_all(&base).ok();
    let log_root = base.join("logs");
    let keep = log_root.join("default_keep_uid-2").join("app");
    std::fs::create_dir_all(&keep).unwrap();
    let name = "a".repeat(211);
    let uid = "0b7c3a1e-6f2d-4c55-9a43-2d8f1e0c9b11";
    let component = format!("default_{name}_{uid}");
    assert_eq!(component.len(), 256);
    assert!(parse_pod_log_dir_name(&component).is_some(), "valid shape");
    remove_pod_logs_dir(&log_root, "default", &name, uid).unwrap();
    // Idempotent and still clean with a 253-byte (maximum) name.
    remove_pod_logs_dir(&log_root, "default", &"b".repeat(253), uid).unwrap();
    assert!(keep.exists());
    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn pod_log_dir_names_are_parsed_strictly() {
    assert_eq!(
        parse_pod_log_dir_name("default_web-0_0b7c3a1e-6f2d"),
        Some(("default", "web-0", "0b7c3a1e-6f2d"))
    );
    assert_eq!(
        parse_pod_log_dir_name("kube-system_coredns.v1_pod-0000002a"),
        Some(("kube-system", "coredns.v1", "pod-0000002a"))
    );
    for bad in [
        "",
        "default",
        "default_web",
        "default_web_uid_extra",
        "_web_uid",
        "default__uid",
        "default_web_",
        "Default_web_uid",
        "default_-web_uid",
        "default_web_u.id",
        "default_web_u/id",
        "..",
        ".rk-mkdir-1",
    ] {
        assert_eq!(parse_pod_log_dir_name(bad), None, "{bad:?}");
    }
}

/// Astra R1 P1 (rule 6): the orphan inventory lists every validated pod
/// log directory (even with no other pod state left) and nothing else.
#[test]
fn list_pod_log_dirs_inventories_only_validated_pod_dirs() {
    let base = std::env::temp_dir().join(format!("rk-kubelet-loginv-{}", std::process::id()));
    std::fs::remove_dir_all(&base).ok();
    let log_root = base.join("logs");
    assert!(
        list_pod_log_dirs(&log_root).unwrap().is_empty(),
        "missing root"
    );
    for d in ["default_gone_uid-1", "ns2_live_uid-2", "not-a-pod-dir"] {
        std::fs::create_dir_all(log_root.join(d).join("app")).unwrap();
    }
    std::fs::write(log_root.join("default_file_uid-3"), b"x").unwrap();
    std::os::unix::fs::symlink(&base, log_root.join("default_link_uid-4")).unwrap();
    let mut got = list_pod_log_dirs(&log_root).unwrap();
    got.sort();
    assert_eq!(
        got,
        vec![
            ("default".to_owned(), "gone".to_owned(), "uid-1".to_owned()),
            ("ns2".to_owned(), "live".to_owned(), "uid-2".to_owned()),
        ]
    );
    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn remove_pod_logs_dir_removes_only_target_and_refuses_root_symlink() {
    let base = std::env::temp_dir().join(format!("rk-kubelet-logclean-{}", std::process::id()));
    std::fs::remove_dir_all(&base).ok();
    let log_root = base.join("logs");
    let pod_dir = log_root.join("default_job_uid-1").join("app");
    let other_dir = log_root.join("default_keep_uid-2").join("app");
    std::fs::create_dir_all(&pod_dir).unwrap();
    std::fs::create_dir_all(&other_dir).unwrap();
    std::fs::write(pod_dir.join("0.log"), b"done\n").unwrap();
    std::fs::write(other_dir.join("0.log"), b"keep\n").unwrap();

    remove_pod_logs_dir(&log_root, "default", "job", "uid-1").unwrap();
    assert!(!log_root.join("default_job_uid-1").exists());
    assert!(other_dir.join("0.log").exists());

    // Idempotent when already gone.
    remove_pod_logs_dir(&log_root, "default", "job", "uid-1").unwrap();

    // Symlinked `log_root` is refused (never followed).
    let link_root = base.join("logs-link");
    std::os::unix::fs::symlink(&log_root, &link_root).unwrap();
    assert!(remove_pod_logs_dir(&link_root, "default", "keep", "uid-2").is_err());
    assert!(other_dir.join("0.log").exists());

    std::fs::remove_dir_all(&base).ok();
}

/// A completed pod's worker lives until the pod is deleted: once it is
/// finishing, neither the derived status pod nor the pod it was derived from
/// stays pinned, and later status reads do not pin them again.
#[tokio::test(start_paused = true)]
async fn finish_releases_the_derived_status_pod() {
    use crate::fake::{FakeApiServer, FakeImages, FakeNetwork, FakeRuntime, FakeVolumes};
    let clock: crate::clock::SharedClock = Arc::new(crate::clock::TokioClock::new(
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
    ));
    let deps = crate::Deps::<crate::fake::FakeEnv> {
        client: Arc::new(FakeApiServer::new(Arc::clone(&clock))),
        runtime: Arc::new(FakeRuntime::new(Arc::clone(&clock))),
        images: Arc::new(FakeImages::default()),
        volumes: Arc::new(FakeVolumes::default()),
        network: Arc::new(FakeNetwork::default()),
        clock,
    };
    let kubelet = crate::Kubelet::new(deps, crate::KubeletConfig::new("node-1")).expect("kubelet");
    let sh = Arc::clone(kubelet.shared());
    let new_pod = |rv: &str| {
        let mut p = v1::Pod::default();
        p.metadata.name = "job".to_owned();
        p.metadata.namespace = "default".to_owned();
        p.metadata.uid = "uid-1".to_owned();
        p.metadata.resource_version = rv.to_owned();
        Arc::new(crate::api::Typed(p))
    };
    let base = new_pod("1");
    let update = |pod: &Arc<PodObj>| PodUpdate {
        pod: Arc::clone(pod),
        removed: false,
        source: crate::eviction::PodSource::Api,
    };
    let (tx, rx) = watch::channel(update(&base));
    let mut w = Worker {
        shutdown: sh.shutdown.clone(),
        sh,
        uid: "uid-1".to_owned(),
        rx,
        wake: Arc::new(Notify::new()),
        pod: Arc::clone(&base),
        api_pod: Arc::clone(&base),
        removed: false,
        st: PodState::default(),
        source: crate::eviction::PodSource::Api,
    };
    let status = v1::PodStatus {
        phase: "Succeeded".to_owned(),
        ..v1::PodStatus::default()
    };
    w.sh.status.set_pod_status(&base, &status, false);
    // Other owners (the channel, the status manager) keep theirs.
    let set = Arc::strong_count(&base);
    let derived = w.status_pod();
    assert_eq!(derived.status.phase, "Succeeded");
    assert!(Arc::ptr_eq(&derived, &w.status_pod()), "cached while live");
    assert_eq!(Arc::strong_count(&base), set + 1, "the cache pins the base");
    let derived = {
        let weak = Arc::downgrade(&derived);
        drop(derived);
        weak
    };
    assert!(derived.upgrade().is_some());

    // The status is never delivered (no publisher runs), so the worker stays
    // in `finish`, retrying, as a retained completed pod's does.
    let finish = tokio::time::timeout(Duration::from_secs(60), w.finish()).await;
    assert!(finish.is_err(), "still waiting for the delivery");
    assert!(derived.upgrade().is_none(), "derived pod released");
    assert_eq!(Arc::strong_count(&base), set, "base pod released");

    // A status read during a retried cleanup is right but caches nothing.
    let again = w.status_pod();
    assert_eq!(again.status.phase, "Succeeded");
    let again = {
        let weak = Arc::downgrade(&again);
        drop(again);
        weak
    };
    assert!(again.upgrade().is_none(), "not pinned again");
    assert_eq!(Arc::strong_count(&base), set);

    // An update that arrives meanwhile replaces the worker's pod as before.
    let next = new_pod("2");
    tx.send(update(&next)).expect("send");
    let finish = tokio::time::timeout(Duration::from_secs(60), w.finish()).await;
    assert!(finish.is_err());
    assert!(Arc::ptr_eq(&w.pod, &next));
    assert_eq!(w.status_pod().status.phase, "Succeeded");
    assert!(w.st.status_pod.is_none());
    assert!(!w.sh.status.delivered("uid-1"), "delivery still owed");
}
