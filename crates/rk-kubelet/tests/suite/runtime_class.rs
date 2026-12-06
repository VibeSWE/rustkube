//! `spec.runtimeClassName` → `RuntimeClass.handler` resolution
//! (`SandboxConfig::runtime_handler`) and runtime-owned pod networking
//! (`PodRuntime::sandbox_ips`, e.g. a CRI runtime running CNI itself).

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_api_node::RuntimeClass;
use rk_kubelet::fake::{FakeApiServer, FakeImages, FakeNetwork, FakeRuntime, FakeVolumes};
use rk_kubelet::router::RuntimeRouter;
use rk_kubelet::runtime::ContainerInfo;
use rk_kubelet::{Deps, Kubelet, KubeletEnv, SharedClock, TokioClock};

use crate::harness::{Harness, NS, base_wall, config, container, pod, wait_until};

fn runtime_class(name: &str, handler: &str) -> RuntimeClass {
    let mut rc = RuntimeClass {
        handler: handler.to_owned(),
        ..RuntimeClass::default()
    };
    rc.metadata.name = name.to_owned();
    rc
}

fn running(h: &Harness, name: &str) -> bool {
    h.pod(name).is_some_and(|p| p.status.phase == "Running")
}

#[tokio::test(start_paused = true)]
async fn runtime_class_handler_reaches_the_sandbox_config() {
    let h = Harness::start().await;
    h.api
        .create(&runtime_class(
            "delegated",
            "cri:/run/containerd/containerd.sock",
        ))
        .expect("runtimeclass");
    let mut p = pod("rc", vec![container("app")]);
    p.spec.runtime_class_name = Some("delegated".to_owned());
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("running", Duration::from_secs(10), || running(&h, "rc")).await;
    let cfg = h.rt.sandbox_config(&uid).expect("sandbox");
    assert_eq!(cfg.runtime_handler, "cri:/run/containerd/containerd.sock");

    // No class: the default (empty) handler.
    let plain = h
        .create_pod(&pod("plain", vec![container("app")]))
        .metadata
        .uid;
    wait_until("running", Duration::from_secs(10), || running(&h, "plain")).await;
    assert_eq!(
        h.rt.sandbox_config(&plain)
            .expect("sandbox")
            .runtime_handler,
        ""
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn missing_runtime_class_fails_closed_then_recovers() {
    let h = Harness::start().await;
    let mut p = pod("norc", vec![container("app")]);
    p.spec.runtime_class_name = Some("missing".to_owned());
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("FailedCreatePodSandBox", Duration::from_secs(10), || {
        h.has_event(
            "FailedCreatePodSandBox",
            "runtimeClass \"missing\" not found",
        )
    })
    .await;
    assert_eq!(
        h.rt.sandbox_ready(&uid),
        None,
        "never falls back to the default runtime"
    );
    assert!(!running(&h, "norc"));

    h.api
        .create(&runtime_class("missing", "runc"))
        .expect("runtimeclass");
    wait_until("running after back-off", Duration::from_secs(120), || {
        running(&h, "norc")
    })
    .await;
    assert_eq!(
        h.rt.sandbox_config(&uid).expect("sandbox").runtime_handler,
        "runc"
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn runtime_owned_network_skips_kubelet_cni() {
    let mut h = Harness::start().await;
    h.rt.manage_network(Some(vec!["10.244.0.7".to_owned()]));
    let created = h.create_pod(&pod("crinet", vec![container("app")]));
    wait_until("running", Duration::from_secs(10), || running(&h, "crinet")).await;
    let p = h.pod("crinet").expect("pod");
    assert_eq!(p.status.pod_ip, "10.244.0.7");
    assert!(h.net.setups().is_empty(), "no kubelet CNI ADD");

    // Kubelet restart: the Ready sandbox is adopted with the runtime's IPs.
    h.restart_kubelet().await;
    wait_until("still running", Duration::from_secs(10), || {
        running(&h, "crinet")
    })
    .await;
    assert_eq!(
        h.ops_matching(&format!("create_sandbox {}", created.metadata.uid))
            .len(),
        1,
        "adopted, not recreated"
    );
    assert!(h.net.setups().is_empty());
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn runtime_owned_network_without_ip_recreates_the_sandbox() {
    let h = Harness::start().await;
    h.rt.manage_network(Some(Vec::new()));
    let created = h.create_pod(&pod("noip", vec![container("app")]));
    wait_until("no IP event", Duration::from_secs(10), || {
        h.has_event("FailedCreatePodSandBox", "runtime reported no pod IP")
    })
    .await;
    assert!(
        h.net.setups().is_empty(),
        "the kubelet never attaches it itself"
    );
    h.rt.manage_network(Some(vec!["10.244.0.9".to_owned()]));
    wait_until("running after back-off", Duration::from_secs(120), || {
        running(&h, "noip")
    })
    .await;
    assert!(
        h.ops_matching(&format!("create_sandbox {}", created.metadata.uid))
            .len()
            >= 2
    );
    assert_eq!(h.pod("noip").expect("pod").status.pod_ip, "10.244.0.9");
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn restart_adoption_rejects_a_sandbox_of_another_handler() {
    let mut h = Harness::start().await;
    h.api
        .create(&runtime_class("rc", "h1"))
        .expect("runtimeclass");
    let mut p = pod("adopt", vec![container("app")]);
    p.spec.runtime_class_name = Some("rc".to_owned());
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("running", Duration::from_secs(10), || running(&h, "adopt")).await;
    assert_eq!(
        h.rt.sandbox_config(&uid).expect("sandbox").runtime_handler,
        "h1"
    );
    // While the kubelet is down the class is re-pointed at another runtime:
    // the Ready, networked sandbox of `h1` must not be adopted for `h2`.
    h.api
        .force_update(&runtime_class("rc", "h2"))
        .expect("re-point class");
    h.restart_kubelet().await;
    wait_until("recreated for h2", Duration::from_secs(120), || {
        h.rt.sandbox_config(&uid)
            .is_some_and(|c| c.runtime_handler == "h2")
            && running(&h, "adopt")
    })
    .await;
    assert!(
        h.ops_matching(&format!("create_sandbox {uid}")).len() >= 2,
        "torn down and re-created, not adopted"
    );
    assert!(h.has_event("SandboxChanged", "does not serve the requested handler"));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn privileged_containers_request_a_privileged_sandbox() {
    let h = Harness::start().await;
    let plain = h
        .create_pod(&pod("plain", vec![container("app")]))
        .metadata
        .uid;
    let mut init = container("init");
    init.security_context = Some(Box::new(v1::SecurityContext {
        privileged: Some(true),
        ..v1::SecurityContext::default()
    }));
    let mut p = pod("priv", vec![container("app")]);
    p.spec.init_containers = vec![init];
    let privileged = h.create_pod(&p).metadata.uid;
    wait_until("sandboxes", Duration::from_secs(10), || {
        h.rt.sandbox_config(&plain).is_some() && h.rt.sandbox_config(&privileged).is_some()
    })
    .await;
    assert!(!h.rt.sandbox_config(&plain).expect("plain").privileged);
    assert!(h.rt.sandbox_config(&privileged).expect("priv").privileged);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn unknown_init_container_state_blocks_app_containers() {
    let h = Harness::start().await;
    let mut p = pod("unk", vec![container("app")]);
    p.spec.init_containers = vec![container("init")];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("init running", Duration::from_secs(10), || {
        h.containers_named(&uid, "init")
            .iter()
            .any(ContainerInfo::is_running)
    })
    .await;
    let init_id = h
        .containers_named(&uid, "init")
        .first()
        .map(|c| c.id.clone())
        .expect("init");
    // CRI `CONTAINER_UNKNOWN` (its protobuf exit code would read 0).
    h.rt.set_unknown(&init_id);
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(
        h.containers_named(&uid, "app").is_empty(),
        "an unknown init container never counts as succeeded"
    );
    assert!(
        !h.ops_matching("stop_unknown init#0").is_empty(),
        "the indeterminate container is stopped"
    );
    assert!(!running(&h, "unk"));
    // A definite exit 0 completes initialisation.
    h.rt.resolve_unknown(&init_id, 0);
    wait_until("app running", Duration::from_secs(30), || {
        running(&h, "unk")
    })
    .await;
    h.kubelet.shutdown().await;
}

/// The kubelet over a [`RuntimeRouter`] whose alternate backend is down.
struct RouterEnv;

impl KubeletEnv for RouterEnv {
    type Client = FakeApiServer;
    type Runtime = RuntimeRouter<FakeRuntime, FakeRuntime>;
    type Images = FakeImages;
    type Volumes = FakeVolumes;
    type Network = FakeNetwork;
}

#[tokio::test(start_paused = true)]
async fn native_pods_run_and_reconcile_while_an_alternate_runtime_is_down() {
    let clock: SharedClock = Arc::new(TokioClock::new(base_wall()));
    let api = FakeApiServer::new(Arc::clone(&clock));
    let native = Arc::new(FakeRuntime::new(Arc::clone(&clock)));
    let alt = Arc::new(FakeRuntime::new(Arc::clone(&clock)));
    // e.g. an optional `kata=cri:<socket>` whose socket is gone.
    alt.set_healthy(false);
    let router = RuntimeRouter::new(Arc::clone(&native))
        .with_handler("kata", Arc::clone(&alt))
        .expect("kata");
    let deps = Deps::<RouterEnv> {
        client: Arc::new(api.clone()),
        runtime: Arc::new(router),
        images: Arc::new(FakeImages::default()),
        volumes: Arc::new(FakeVolumes::default()),
        network: Arc::new(FakeNetwork::default()),
        clock: Arc::clone(&clock),
    };
    let kubelet = Kubelet::new(deps, config()).expect("kubelet");
    kubelet.start().await.expect("start");
    let phase = |name: &str| {
        api.get::<v1::Pod>(NS, name)
            .map_or_else(String::new, |p| p.status.phase)
    };
    let uid = api
        .create(&pod("native", vec![container("app")]))
        .expect("pod")
        .metadata
        .uid;
    wait_until("native pod running", Duration::from_secs(10), || {
        phase("native") == "Running"
    })
    .await;
    // Periodic resyncs keep reconciling it against its own backend only.
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(phase("native"), "Running");
    let creates = native
        .ops()
        .into_iter()
        .filter(|o| o.op == format!("create_sandbox {uid}"))
        .count();
    assert_eq!(creates, 1, "never torn down / re-created");
    assert_eq!(native.sandbox_ready(&uid), Some(true));
    assert!(alt.sandbox_uids().is_empty());
    kubelet.shutdown().await;
}
