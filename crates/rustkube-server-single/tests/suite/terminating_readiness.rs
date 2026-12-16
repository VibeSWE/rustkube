//! F-334: a terminating pod keeps its readiness probe, through the shipped
//! server path (real apiserver, scheduler, kubelet status writer and the
//! `EndpointSlice` controller; fake runtime). Upstream v1.37.3 stops only
//! liveness / startup probes before `killPod` and readiness after it
//! (`pkg/kubelet/kubelet.go:2374,2387`); readiness results reach the status
//! manager straight from the sync loop (`kubelet.go:2813-2815`). The slice
//! maps the pod's `Ready` to `serving` and its deletion to `terminating`
//! (`staging/src/k8s.io/endpointslice/utils.go:38-42`).

use super::*;
use rk_api_core::{
    ContainerPort, ExecAction, Lifecycle, LifecycleHandler, PodCondition, PodReadinessGate, Probe,
    ProbeHandler, ServicePort,
};
use rk_api_discovery::{EndpointConditions, EndpointSlice};
use rk_api_meta::IntOrString;
use rk_controller_manager::Kube;
use rk_controller_manager::endpointslice::SERVICE_NAME_LABEL;
use rk_kubelet::fake::ContainerScript;

type SliceObj = Kube<EndpointSlice>;

const NS: &str = "default";
const SVC: &str = "f334-svc";
const POD: &str = "f334-pod";
/// Readiness probe timing: a failure is decided after `PERIOD x FAILURES`.
const PERIOD: i32 = 1;
const FAILURES: i32 = 3;
/// The `preStop` hook sleeps this long: the pod stays terminating (and
/// running) well past the readiness bound below, then exits on `SIGTERM`.
const PRE_STOP: Duration = Duration::from_secs(30);

fn exec(argv: &[&str]) -> ExecAction {
    ExecAction {
        command: argv.iter().map(|a| (*a).to_owned()).collect(),
    }
}

fn probe(argv: &[&str], failures: i32) -> Option<Box<Probe>> {
    Some(Box::new(Probe {
        probe_handler: ProbeHandler {
            exec: Some(Box::new(exec(argv))),
            ..ProbeHandler::default()
        },
        period_seconds: PERIOD,
        failure_threshold: failures,
        ..Probe::default()
    }))
}

fn pre_stop(c: &mut Container) {
    c.lifecycle = Some(Box::new(Lifecycle {
        pre_stop: Some(Box::new(LifecycleHandler {
            exec: Some(Box::new(exec(&["sleep", "30"]))),
            ..LifecycleHandler::default()
        })),
        ..Lifecycle::default()
    }));
}

/// The service's pod: `containers` (the first one serves port 8080), a long
/// grace period.
fn pod_with(containers: Vec<Container>) -> PodObj {
    let mut p = sample_pod(NS, POD);
    p.0.metadata.labels = Some(BTreeMap::from([("app".to_owned(), "f334".to_owned())]));
    p.0.spec.termination_grace_period_seconds = Some(60);
    p.0.spec.containers = Some(containers);
    if let Some(c) = p.0.spec.containers.as_mut().and_then(|cs| cs.first_mut()) {
        c.ports = vec![ContainerPort {
            name: "http".to_owned(),
            container_port: 8080,
            protocol: "TCP".to_owned(),
            ..ContainerPort::default()
        }];
    }
    p
}

fn ctr(name: &str) -> Container {
    Container {
        name: name.to_owned(),
        image: "busybox:1.36".to_owned(),
        ..Container::default()
    }
}

/// Long grace + a `preStop` that sleeps through half of it, as in the
/// finding: the pod stays terminating long after its probe fails.
fn pod() -> PodObj {
    let mut c = ctr("app");
    c.readiness_probe = probe(&["ready"], FAILURES);
    pre_stop(&mut c);
    pod_with(vec![c])
}

/// Every exec of the `name` containers: `ready` follows `healthy`,
/// `startup` fails, anything else (the `preStop` hook) sleeps
/// [`PRE_STOP`].
fn script(handle: &ServerHandle, name: &str, healthy: &Arc<AtomicBool>) {
    let ok = Arc::clone(healthy);
    handle.fake_kubelet().unwrap().runtime.script(
        name,
        ContainerScript::default().with_exec(move |argv| match argv.first().map(String::as_str) {
            Some("ready") => (
                Duration::ZERO,
                i32::from(!ok.load(Ordering::SeqCst)),
                String::new(),
            ),
            Some("startup") => (Duration::ZERO, 1, String::new()),
            _ => (PRE_STOP, 0, String::new()),
        }),
    );
}

async fn boot() -> (TempDir, ServerHandle, RemoteClient, RequestContext) {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    (
        dir,
        handle,
        remote,
        RequestContext::new(Identity::default()),
    )
}

async fn delete_pod(r: &RemoteClient, ctx: &RequestContext) {
    r.delete_typed::<PodObj>(
        ctx,
        NamespaceScope::Namespaced(NS.to_owned()),
        POD,
        &DeleteOptions::default(),
    )
    .await
    .unwrap();
}

/// Waits for the pod's removal: only an explicit `NotFound` counts; any
/// other error is retried, and reported if the pod never goes away.
async fn wait_removed(r: &RemoteClient, ctx: &RequestContext) {
    let deadline = Instant::now() + PRE_STOP * 2;
    loop {
        let last = match r
            .get_typed::<PodObj>(
                ctx,
                NamespaceScope::Namespaced(NS.to_owned()),
                POD,
                &GetOptions::default(),
            )
            .await
        {
            Err(e) if e.is_not_found() => return,
            Err(e) => format!("GET failed: {e:?}"),
            Ok(p) => format!("still present: phase {}", p.0.status.phase),
        };
        assert!(
            Instant::now() < deadline,
            "terminated pod not removed (NotFound) in time: {last}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn stop(handle: ServerHandle) {
    tokio::time::timeout(Duration::from_secs(30), handle.shutdown())
        .await
        .expect("server shutdown")
        .unwrap();
}

fn service() -> SvcObj {
    let mut s = Service {
        type_meta: Service::type_meta(),
        ..Service::default()
    };
    SVC.clone_into(&mut s.metadata.name);
    NS.clone_into(&mut s.metadata.namespace);
    s.spec.selector = Some(BTreeMap::from([("app".to_owned(), "f334".to_owned())]));
    s.spec.ports = vec![ServicePort {
        name: "web".to_owned(),
        port: 80,
        target_port: IntOrString::from_str("http"),
        protocol: "TCP".to_owned(),
        ..ServicePort::default()
    }];
    SvcObj(s)
}

async fn get_pod(r: &RemoteClient, ctx: &RequestContext) -> Option<Pod> {
    r.get_typed::<PodObj>(
        ctx,
        NamespaceScope::Namespaced(NS.to_owned()),
        POD,
        &GetOptions::default(),
    )
    .await
    .ok()
    .map(|p| p.0)
}

/// The pod's endpoint conditions in the service's `EndpointSlice`s.
async fn endpoint(r: &RemoteClient, ctx: &RequestContext) -> Option<EndpointConditions> {
    let list = r
        .list_typed::<SliceObj>(
            ctx,
            NamespaceScope::Namespaced(NS.to_owned()),
            &ListOptions::default(),
        )
        .await
        .ok()?;
    list.items
        .into_iter()
        .filter(|s| s.0.metadata.label(SERVICE_NAME_LABEL) == Some(SVC))
        .flat_map(|s| s.0.endpoints.unwrap_or_default())
        .find(|e| e.target_ref.as_ref().is_some_and(|t| t.name == POD))
        .map(|e| e.conditions)
}

fn conds(ready: bool, serving: bool, terminating: bool) -> EndpointConditions {
    EndpointConditions {
        ready: Some(ready),
        serving: Some(serving),
        terminating: Some(terminating),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_terminating_pod_that_fails_readiness_stops_serving() {
    let (_dir, handle, remote, ctx) = boot().await;
    let healthy = Arc::new(AtomicBool::new(true));
    script(&handle, "app", &healthy);
    remote
        .create_typed(&ctx, &service(), &CreateOptions::default())
        .await
        .unwrap();
    remote
        .create_typed(&ctx, &pod(), &CreateOptions::default())
        .await
        .unwrap();
    wait_for_pod_running(&remote, &ctx, NS, POD, Duration::from_secs(30)).await;
    eventually("endpoint ready", Duration::from_secs(30), || async {
        (endpoint(&remote, &ctx).await? == conds(true, true, false)).then_some(())
    })
    .await;

    delete_pod(&remote, &ctx).await;
    // Terminating, still passing readiness: serving, not ready.
    eventually(
        "endpoint serving + terminating",
        Duration::from_secs(30),
        || async { (endpoint(&remote, &ctx).await? == conds(false, true, true)).then_some(()) },
    )
    .await;
    let p = get_pod(&remote, &ctx).await.expect("pod terminating");
    assert!(p.metadata.deletion_timestamp.is_some());
    assert!(pod_is_ready(&p), "{:?}", p.status.conditions);

    // Readiness fails mid-termination (the `preStop` still sleeps).
    healthy.store(false, Ordering::SeqCst);
    let failed_at = Instant::now();
    let bound = Duration::from_secs(u64::from((PERIOD * FAILURES).unsigned_abs()) + 12);
    let p = loop {
        let p = get_pod(&remote, &ctx).await.expect("pod still terminating");
        if !pod_is_ready(&p) {
            break p;
        }
        assert!(
            failed_at.elapsed() < bound,
            "terminating pod still Ready=True {:?} after its readiness probe failed: {:?}",
            failed_at.elapsed(),
            p.status.conditions
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let ready = p
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready")
        .unwrap();
    assert_eq!(
        (ready.status.as_str(), ready.reason.as_str()),
        ("False", "ContainersNotReady"),
        "{ready:?}"
    );
    assert!(!p.status.container_statuses[0].ready);
    // Still terminating, not terminal: the `preStop` hook is running.
    assert_eq!(p.status.phase, "Running");
    assert!(p.status.container_statuses[0].state.running.is_some());
    loop {
        let ep = endpoint(&remote, &ctx).await;
        if ep == Some(conds(false, false, true)) {
            break;
        }
        assert!(
            failed_at.elapsed() < bound,
            "endpoint still {ep:?} {:?} after the readiness probe failed",
            failed_at.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // The termination still completes: `preStop` ends, the container stops,
    // the pod is removed.
    wait_removed(&remote, &ctx).await;
    Box::pin(stop(handle)).await;
}

/// Terminating readiness recovery through the shipped server: a terminating
/// pod whose readiness fails (`serving=false, terminating=true`) and then
/// recovers while `preStop` still runs returns to `Ready=True` and
/// `EndpointSlice` `ready=false, serving=true, terminating=true` before the
/// container stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_terminating_pod_that_recovers_readiness_resumes_serving() {
    let (_dir, handle, remote, ctx) = boot().await;
    let healthy = Arc::new(AtomicBool::new(true));
    script(&handle, "app", &healthy);
    remote
        .create_typed(&ctx, &service(), &CreateOptions::default())
        .await
        .unwrap();
    remote
        .create_typed(&ctx, &pod(), &CreateOptions::default())
        .await
        .unwrap();
    wait_for_pod_running(&remote, &ctx, NS, POD, Duration::from_secs(30)).await;
    eventually("endpoint ready", Duration::from_secs(30), || async {
        (endpoint(&remote, &ctx).await? == conds(true, true, false)).then_some(())
    })
    .await;

    delete_pod(&remote, &ctx).await;
    let deleted = Instant::now();
    eventually(
        "endpoint serving + terminating",
        Duration::from_secs(30),
        || async { (endpoint(&remote, &ctx).await? == conds(false, true, true)).then_some(()) },
    )
    .await;

    // Fail readiness mid-preStop: pod becomes Ready=False, endpoint serving=false.
    healthy.store(false, Ordering::SeqCst);
    let bound = Duration::from_secs(u64::from((PERIOD * FAILURES).unsigned_abs()) + 12);
    eventually("pod unready during preStop", bound, || async {
        let p = get_pod(&remote, &ctx).await?;
        (!pod_is_ready(&p)).then_some(())
    })
    .await;
    eventually("endpoint not serving", bound, || async {
        (endpoint(&remote, &ctx).await? == conds(false, false, true)).then_some(())
    })
    .await;

    // Recover readiness while preStop still runs: endpoint returns to
    // ready=false, serving=true, terminating=true.
    healthy.store(true, Ordering::SeqCst);
    eventually("pod ready again during preStop", bound, || async {
        let p = get_pod(&remote, &ctx).await?;
        (pod_is_ready(&p) && p.status.container_statuses[0].ready).then_some(())
    })
    .await;
    eventually(
        "endpoint resumes serving while terminating",
        bound,
        || async { (endpoint(&remote, &ctx).await? == conds(false, true, true)).then_some(()) },
    )
    .await;
    let p = get_pod(&remote, &ctx).await.expect("pod still terminating");
    assert_eq!(p.status.phase, "Running");
    assert!(p.status.container_statuses[0].state.running.is_some());
    assert!(deleted.elapsed() < PRE_STOP);
    wait_removed(&remote, &ctx).await;
    Box::pin(stop(handle)).await;
}

/// Audit F334-2: stopping liveness / startup on deletion never promotes a
/// container whose startup probe has not passed. Its readiness stays gated
/// (upstream `worker.go:335-345` checks the reported `Started`) even with a
/// passing readiness handler, so pod and endpoint stay unready throughout
/// `preStop`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_pod_whose_startup_is_pending_never_makes_it_serve() {
    let (_dir, handle, remote, ctx) = boot().await;
    let healthy = Arc::new(AtomicBool::new(true));
    script(&handle, "app", &healthy);
    let mut c = ctr("app");
    c.startup_probe = probe(&["startup"], 1000);
    c.readiness_probe = probe(&["ready"], FAILURES);
    pre_stop(&mut c);
    remote
        .create_typed(&ctx, &service(), &CreateOptions::default())
        .await
        .unwrap();
    remote
        .create_typed(&ctx, &pod_with(vec![c]), &CreateOptions::default())
        .await
        .unwrap();
    eventually("endpoint not serving", Duration::from_secs(30), || async {
        (endpoint(&remote, &ctx).await? == conds(false, false, false)).then_some(())
    })
    .await;
    delete_pod(&remote, &ctx).await;
    let deleted = Instant::now();
    let mut seen_terminating = false;
    // Well inside the 30 s `preStop`.
    while deleted.elapsed() < Duration::from_secs(12) {
        let p = get_pod(&remote, &ctx).await.expect("pod still terminating");
        let st = &p.status.container_statuses[0];
        assert!(
            !pod_is_ready(&p) && !st.ready && st.started != Some(true),
            "startup-pending pod turned ready/started after deletion: {:?} {st:?}",
            p.status.conditions
        );
        let ep = endpoint(&remote, &ctx).await;
        assert_ne!(
            ep.as_ref().and_then(|e| e.serving),
            Some(true),
            "startup-pending pod serving after deletion"
        );
        seen_terminating |= ep == Some(conds(false, false, true));
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(seen_terminating, "endpoint never reported terminating");
    wait_removed(&remote, &ctx).await;
    Box::pin(stop(handle)).await;
}

/// Audit F334-3: on a runtime without an event stream (CRI), a probed
/// container whose stop is confirmed while a sibling still runs its
/// 30 s `preStop` turns unready at once (upstream: a non-running container
/// reads `Failure`, `worker.go:293-299`), so the endpoint stops serving long
/// before the sibling exits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_container_stops_serving_while_its_sibling_drains() {
    let (_dir, handle, remote, ctx) = boot().await;
    let healthy = Arc::new(AtomicBool::new(true));
    script(&handle, "web", &healthy);
    script(&handle, "side", &healthy);
    let mut web = ctr("web");
    web.readiness_probe = probe(&["ready"], FAILURES);
    let mut side = ctr("side");
    pre_stop(&mut side);
    remote
        .create_typed(&ctx, &service(), &CreateOptions::default())
        .await
        .unwrap();
    remote
        .create_typed(&ctx, &pod_with(vec![web, side]), &CreateOptions::default())
        .await
        .unwrap();
    wait_for_pod_running(&remote, &ctx, NS, POD, Duration::from_secs(30)).await;
    eventually("endpoint ready", Duration::from_secs(30), || async {
        (endpoint(&remote, &ctx).await? == conds(true, true, false)).then_some(())
    })
    .await;
    handle.fake_kubelet().unwrap().runtime.mute_events(true);
    delete_pod(&remote, &ctx).await;
    let deleted = Instant::now();
    loop {
        let ep = endpoint(&remote, &ctx).await;
        if ep == Some(conds(false, false, true)) {
            break;
        }
        assert!(
            deleted.elapsed() < Duration::from_secs(10),
            "endpoint still {ep:?} {:?} after deletion, `web` stops at once",
            deleted.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let p = get_pod(&remote, &ctx).await.expect("pod still terminating");
    assert!(!pod_is_ready(&p), "{:?}", p.status.conditions);
    let side = p
        .status
        .container_statuses
        .iter()
        .find(|s| s.name == "side")
        .unwrap();
    // The sibling still drains.
    assert!(side.state.running.is_some(), "{side:?}");
    assert!(deleted.elapsed() < PRE_STOP);
    wait_removed(&remote, &ctx).await;
    Box::pin(stop(handle)).await;
}

const GATE: &str = "example.com/drain-gate";

/// Sets the pod's `GATE` condition to `status`, as its controller would
/// (`pods/status` update, retried on conflicts with the kubelet's writes).
async fn set_gate(r: &RemoteClient, ctx: &RequestContext, status: &str) {
    for attempt in 0..50 {
        let mut p = r
            .get_typed::<PodObj>(
                ctx,
                NamespaceScope::Namespaced(NS.to_owned()),
                POD,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        p.0.status.conditions.retain(|c| c.type_ != GATE);
        p.0.status.conditions.push(PodCondition {
            type_: GATE.to_owned(),
            status: status.to_owned(),
            ..PodCondition::default()
        });
        let out = r.update_status(ctx, &p, &UpdateOptions::default()).await;
        if out.is_ok() {
            return;
        }
        if attempt == 49 {
            out.expect("set the readiness gate");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn condition(p: &Pod, ty: &str) -> Option<String> {
    p.status
        .conditions
        .iter()
        .find(|c| c.type_ == ty)
        .map(|c| c.status.clone())
}

/// Audit F334-R2-4: readiness gates are evaluated from the conditions being
/// published (upstream `status/generate.go:124-160`,
/// `status_manager.go:575-577`). A gate true at deletion turns false during
/// `preStop`, making the endpoint stop serving on its own; after a probe
/// failure and recovery the pod reports `ContainersReady=True` but
/// `Ready=False`, so its endpoint keeps `serving=false`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_false_readiness_gate_keeps_a_recovered_terminating_pod_from_serving() {
    let (_dir, handle, remote, ctx) = boot().await;
    let healthy = Arc::new(AtomicBool::new(true));
    script(&handle, "app", &healthy);
    let mut p = pod();
    p.0.spec.readiness_gates = vec![PodReadinessGate {
        condition_type: GATE.to_owned(),
    }];
    remote
        .create_typed(&ctx, &service(), &CreateOptions::default())
        .await
        .unwrap();
    remote
        .create_typed(&ctx, &p, &CreateOptions::default())
        .await
        .unwrap();
    // `Ready` waits on the gate, so wait for the containers instead.
    eventually("containers ready", Duration::from_secs(30), || async {
        let p = get_pod(&remote, &ctx).await?;
        (condition(&p, "ContainersReady").as_deref() == Some("True")).then_some(())
    })
    .await;
    Box::pin(set_gate(&remote, &ctx, "True")).await;
    eventually("endpoint ready", Duration::from_secs(30), || async {
        (endpoint(&remote, &ctx).await? == conds(true, true, false)).then_some(())
    })
    .await;
    delete_pod(&remote, &ctx).await;
    eventually(
        "endpoint serving + terminating",
        Duration::from_secs(30),
        || async { (endpoint(&remote, &ctx).await? == conds(false, true, true)).then_some(()) },
    )
    .await;

    Box::pin(set_gate(&remote, &ctx, "False")).await;
    eventually("endpoint not serving", Duration::from_secs(15), || async {
        (endpoint(&remote, &ctx).await? == conds(false, false, true)).then_some(())
    })
    .await;
    let p = get_pod(&remote, &ctx).await.expect("pod still terminating");
    assert_eq!(condition(&p, "ContainersReady").as_deref(), Some("True"));
    assert_eq!(condition(&p, "Ready").as_deref(), Some("False"));

    healthy.store(false, Ordering::SeqCst);
    eventually(
        "containers unready during preStop",
        Duration::from_secs(15),
        || async {
            let p = get_pod(&remote, &ctx).await?;
            (condition(&p, "ContainersReady").as_deref() == Some("False")).then_some(())
        },
    )
    .await;
    healthy.store(true, Ordering::SeqCst);
    eventually(
        "containers ready again",
        Duration::from_secs(15),
        || async {
            let p = get_pod(&remote, &ctx).await?;
            (condition(&p, "ContainersReady").as_deref() == Some("True")).then_some(())
        },
    )
    .await;
    let held = Instant::now();
    while held.elapsed() < Duration::from_secs(5) {
        let p = get_pod(&remote, &ctx).await.expect("pod still terminating");
        assert_eq!(
            (
                condition(&p, "Ready").as_deref(),
                condition(&p, GATE).as_deref()
            ),
            (Some("False"), Some("False")),
            "Ready=True alongside a false readiness gate: {:?}",
            p.status.conditions
        );
        let ep = endpoint(&remote, &ctx).await;
        assert_eq!(ep, Some(conds(false, false, true)), "serving again");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    wait_removed(&remote, &ctx).await;
    Box::pin(stop(handle)).await;
}
