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
    ContainerPort, ExecAction, Lifecycle, LifecycleHandler, Probe, ProbeHandler, ServicePort,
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

fn pod() -> PodObj {
    let mut p = sample_pod(NS, POD);
    p.0.metadata.labels = Some(BTreeMap::from([("app".to_owned(), "f334".to_owned())]));
    // Long grace + a `preStop` that sleeps through half of it, as in the
    // finding: the pod stays terminating long after its probe fails.
    p.0.spec.termination_grace_period_seconds = Some(60);
    let c = p.0.spec.containers.as_mut().unwrap().first_mut().unwrap();
    c.ports = vec![ContainerPort {
        name: "http".to_owned(),
        container_port: 8080,
        protocol: "TCP".to_owned(),
        ..ContainerPort::default()
    }];
    c.readiness_probe = Some(Box::new(Probe {
        probe_handler: ProbeHandler {
            exec: Some(Box::new(exec(&["ready"]))),
            ..ProbeHandler::default()
        },
        period_seconds: PERIOD,
        failure_threshold: FAILURES,
        ..Probe::default()
    }));
    c.lifecycle = Some(Box::new(Lifecycle {
        pre_stop: Some(Box::new(LifecycleHandler {
            exec: Some(Box::new(exec(&["sleep", "30"]))),
            ..LifecycleHandler::default()
        })),
        ..Lifecycle::default()
    }));
    p
}

fn service() -> SvcObj {
    let mut s = Service {
        type_meta: Service::type_meta(),
        ..Service::default()
    };
    s.metadata.name = SVC.to_owned();
    s.metadata.namespace = NS.to_owned();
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
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Ephemeral;
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let healthy = Arc::new(AtomicBool::new(true));
    let probe_ok = Arc::clone(&healthy);
    handle.fake_kubelet().unwrap().runtime.script(
        "app",
        ContainerScript::default().with_exec(move |argv| match argv.first().map(String::as_str) {
            Some("ready") => (
                Duration::ZERO,
                i32::from(!probe_ok.load(Ordering::SeqCst)),
                String::new(),
            ),
            // The `preStop` hook.
            _ => (PRE_STOP, 0, String::new()),
        }),
    );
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

    remote
        .delete_typed::<PodObj>(
            &ctx,
            NamespaceScope::Namespaced(NS.to_owned()),
            POD,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    // Terminating, still passing readiness: serving, not ready.
    eventually(
        "endpoint serving + terminating",
        Duration::from_secs(30),
        || async { (endpoint(&remote, &ctx).await? == conds(false, true, true)).then_some(()) },
    )
    .await;
    let p = get_pod(&remote, &ctx).await.expect("pod terminating");
    eprintln!("F-334: pod terminating, endpoint serving + terminating");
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
    eprintln!(
        "F-334: Ready=False {:?} after the probe failed",
        failed_at.elapsed()
    );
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
    eprintln!(
        "F-334: endpoint serving=false {:?} after the probe failed",
        failed_at.elapsed()
    );
    // The termination still completes: `preStop` ends, the container stops,
    // the pod is removed.
    eventually("terminated pod removed", PRE_STOP * 2, || async {
        get_pod(&remote, &ctx).await.is_none().then_some(())
    })
    .await;
    tokio::time::timeout(Duration::from_secs(30), handle.shutdown())
        .await
        .expect("server shutdown")
        .unwrap();
}
