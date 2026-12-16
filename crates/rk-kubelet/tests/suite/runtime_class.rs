//! `spec.runtimeClassName` → `RuntimeClass.handler` resolution
//! (`SandboxConfig::runtime_handler`) and runtime-owned pod networking
//! (`PodRuntime::sandbox_ips`, e.g. a CRI runtime running CNI itself).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_api_node::RuntimeClass;
use rk_kubelet::error::ErrorKind;
use rk_kubelet::fake::{
    ContainerScript, FakeApiServer, FakeImages, FakeNetwork, FakeRuntime, FakeVolumes,
};
use rk_kubelet::router::RuntimeRouter;
use rk_kubelet::runtime::{
    ContainerInfo, IdMapping, PodRuntime, SandboxConfig, UserNamespaceMapping,
};
use rk_kubelet::{Deps, Kubelet, KubeletEnv, SharedClock, TokioClock};

use crate::harness::{
    Harness, NS, base_wall, config, container, pod, status_of, wait_until, waiting_reason,
};

fn runtime_class(name: &str, handler: &str) -> RuntimeClass {
    let mut rc = RuntimeClass {
        handler: handler.to_owned(),
        ..RuntimeClass::default()
    };
    name.clone_into(&mut rc.metadata.name);
    rc
}

fn running(h: &Harness, name: &str) -> bool {
    h.pod(name).is_some_and(|p| p.status.phase == "Running")
}

#[tokio::test(start_paused = true)]
async fn runtime_class_handler_reaches_the_sandbox_config() {
    let h = Harness::start().await;
    h.rt.allow_runtime_handler("cri:/run/containerd/containerd.sock");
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

    h.rt.allow_runtime_handler("runc");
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
    h.rt.allow_runtime_handler("h1");
    h.rt.allow_runtime_handler("h2");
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
    // F340-R3-6: upstream selected the restart with the stop: even a
    // definite exit 0 is replaced (`computeInitContainerActions`), and the
    // replacement's completion initialises the pod.
    h.rt.script(
        "init",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    h.rt.resolve_unknown(&init_id, 0);
    wait_until("app running", Duration::from_secs(30), || {
        running(&h, "unk")
    })
    .await;
    assert!(
        !h.ops_matching("start init#1").is_empty(),
        "the unknown init container was not replaced: {:?}",
        h.rt.op_names()
    );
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

/// Native pods keep running and reconciling once an alternate runtime goes
/// down after the router's startup inventory; while an alternate is
/// unreachable during the cold start (Astra R2 P1-3), an uncached pod waits
/// (fail closed: a live sandbox of it there cannot be ruled out) and runs
/// as soon as the alternate answers.
#[tokio::test(start_paused = true)]
async fn native_pods_run_and_reconcile_while_an_alternate_runtime_is_down() {
    let clock: SharedClock = Arc::new(TokioClock::new(base_wall()));
    let api = FakeApiServer::new(Arc::clone(&clock));
    let native = Arc::new(FakeRuntime::new(Arc::clone(&clock)));
    let alt = Arc::new(FakeRuntime::new(Arc::clone(&clock)));
    alt.allow_runtime_handler("kata");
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
    // Cold start with the alternate down: no sandbox anywhere yet.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_ne!(phase("native"), "Running");
    assert_eq!(native.sandbox_ready(&uid), None, "fail closed");
    alt.set_healthy(true);
    wait_until("native pod running", Duration::from_secs(60), || {
        phase("native") == "Running"
    })
    .await;
    // The alternate goes down after the inventory: native pods are created
    // and reconciled against their own backend only.
    alt.set_healthy(false);
    let uid2 = api
        .create(&pod("native-2", vec![container("app")]))
        .expect("pod")
        .metadata
        .uid;
    wait_until("second native pod running", Duration::from_secs(10), || {
        phase("native-2") == "Running"
    })
    .await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(phase("native"), "Running");
    assert_eq!(phase("native-2"), "Running");
    for u in [&uid, &uid2] {
        let creates = native
            .ops()
            .into_iter()
            .filter(|o| o.op == format!("create_sandbox {u}"))
            .count();
        assert_eq!(creates, 1, "never torn down / re-created");
        assert_eq!(native.sandbox_ready(u), Some(true));
    }
    assert!(alt.sandbox_uids().is_empty());
    kubelet.shutdown().await;
}

// ------------------------------------------- CRI backend, Astra R2 (kubelet)

/// P1-2: `hostUsers: false` reaches a userns-capable runtime as a required user
/// namespace with an allocated range (and fails closed if the runtime refuses
/// it, never falling back to the host user namespace).
#[tokio::test(start_paused = true)]
async fn host_users_false_requires_a_user_namespace_in_the_sandbox_config() {
    let h = Harness::start().await;
    h.rt.set_user_namespaces(true);
    let mut p = pod("userns", vec![container("app")]);
    p.spec.host_users = Some(false);
    let uid = h.create_pod(&p).metadata.uid;
    let plain = h
        .create_pod(&pod("hostusers", vec![container("app")]))
        .metadata
        .uid;
    wait_until("sandboxes", Duration::from_secs(10), || {
        h.rt.sandbox_request(&uid).is_some() && h.rt.sandbox_config(&plain).is_some()
    })
    .await;
    let cfg = h.rt.sandbox_request(&uid).expect("userns request");
    assert!(cfg.user_namespace_required);
    assert!(
        cfg.user_namespace
            .as_ref()
            .is_some_and(UserNamespaceMapping::is_valid),
        "allocated valid userns mapping reaches runtime"
    );
    assert!(cfg.user_ns.is_some());
    assert!(
        !h.rt
            .sandbox_config(&plain)
            .expect("plain")
            .user_namespace_required
    );
    h.kubelet.shutdown().await;
}

/// P1-8: the pod's effective pull Secret reaches the container request as
/// the registry credential (a CRI backend pulls with it), redacted in
/// `Debug`; a pod without Secrets carries none.
#[tokio::test(start_paused = true)]
async fn pull_secret_credentials_reach_the_container_request_redacted() {
    let h = Harness::start().await;
    let image = "registry.local/private-cri:1.0";
    h.images.make_private(image, b"s3cret-payload");
    let mut s = v1::Secret::default();
    s.metadata.name = "regcred".to_owned();
    s.metadata.namespace = NS.to_owned();
    s.type_ = "kubernetes.io/dockerconfigjson".to_owned();
    s.data = Some(BTreeMap::from([(
        ".dockerconfigjson".to_owned(),
        Some(b"s3cret-payload".to_vec()),
    )]));
    h.api.create(&s).expect("secret");
    let app = v1::Container {
        image: image.to_owned(),
        image_pull_policy: "Always".to_owned(),
        ..container("app")
    };
    let mut p = pod("authed", vec![app]);
    p.spec.image_pull_secrets = vec![v1::LocalObjectReference {
        name: "regcred".to_owned(),
    }];
    let uid = h.create_pod(&p).metadata.uid;
    let anon = h
        .create_pod(&pod("anon", vec![container("app")]))
        .metadata
        .uid;
    wait_until("both running", Duration::from_secs(30), || {
        running(&h, "authed") && running(&h, "anon")
    })
    .await;
    let id = h
        .containers_named(&uid, "app")
        .first()
        .map(|c| c.id.clone())
        .expect("app");
    let auth =
        h.rt.container_config(&id)
            .and_then(|c| c.pull_auth)
            .expect("pull auth");
    assert_eq!(auth.username, FakeImages::credential_id(b"s3cret-payload"));
    assert_eq!(auth.password, "s3cret-payload");
    let shown = format!("{auth:?}");
    assert!(!shown.contains("s3cret"), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
    let anon_id = h
        .containers_named(&anon, "app")
        .first()
        .map(|c| c.id.clone())
        .expect("anon");
    assert!(
        h.rt.container_config(&anon_id)
            .and_then(|c| c.pull_auth)
            .is_none()
    );
    h.kubelet.shutdown().await;
}

/// P2-1: a backend refusing `imagePullPolicy: Never` at create time (its
/// own image store lacks / mismatches the image) surfaces upstream's
/// `ErrImageNeverPull`, not `CreateContainerError`.
#[tokio::test(start_paused = true)]
async fn backend_never_pull_refusal_is_err_image_never_pull() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript {
            create_error: Some(ErrorKind::ImageNeverPull),
            ..ContainerScript::default()
        },
    );
    let app = v1::Container {
        image_pull_policy: "Never".to_owned(),
        ..container("app")
    };
    h.images.preload(&app.image);
    h.create_pod(&pod("never", vec![app]));
    wait_until("ErrImageNeverPull", Duration::from_secs(10), || {
        h.pod("never")
            .is_some_and(|p| waiting_reason(&p, "app").as_deref() == Some("ErrImageNeverPull"))
    })
    .await;
    assert!(h.has_event("ErrImageNeverPull", "ImageNeverPull"));
    assert!(
        !h.has_event("Failed", "injected"),
        "no CreateContainerError event"
    );
    h.kubelet.shutdown().await;
}

/// P2-2: a graceful delete stops an `Unknown` (CRI `CONTAINER_UNKNOWN`)
/// container in kill order, before the pod network is torn down.
#[tokio::test(start_paused = true)]
async fn graceful_delete_stops_unknown_containers_before_network_teardown() {
    let h = Harness::start().await;
    h.net.log_ops_to(Arc::clone(&h.rt));
    let uid = h
        .create_pod(&pod("unk", vec![container("app")]))
        .metadata
        .uid;
    wait_until("running", Duration::from_secs(10), || running(&h, "unk")).await;
    let id = h
        .containers_named(&uid, "app")
        .first()
        .map(|c| c.id.clone())
        .expect("app");
    // No await in between: the kill path (not a periodic sync) must stop it.
    h.rt.set_unknown(&id);
    h.api.delete::<v1::Pod>(NS, "unk", Some(5)).expect("delete");
    let from = h.rt.op_names().len();
    let del = format!("cni_del {uid}");
    let after = |prefix: &str| {
        h.rt.op_names()
            .iter()
            .skip(from)
            .position(|o| o.starts_with(prefix))
    };
    wait_until("unknown container stopped", Duration::from_secs(30), || {
        after("stop_unknown app#0").is_some()
    })
    .await;
    h.rt.resolve_unknown(&id, 137);
    wait_until("network torn down", Duration::from_secs(60), || {
        after(&del).is_some()
    })
    .await;
    let (stop, cni) = (after("stop_unknown app#0"), after(&del));
    assert!(
        stop.zip(cni).is_some_and(|(s, d)| s < d),
        "Unknown container stopped before CNI DEL: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

// ------------------------------------------- CRI backend, Astra R3 (kubelet)

/// The `SandboxConfig` of a pre-existing sandbox of `uid` (as left by an
/// older kubelet across a restart).
fn leftover_sandbox(uid: &str, name: &str, mapping: Option<UserNamespaceMapping>) -> SandboxConfig {
    SandboxConfig {
        pod_uid: uid.to_owned(),
        name: name.to_owned(),
        namespace: NS.to_owned(),
        hostname: name.to_owned(),
        user_namespace_required: mapping.is_some(),
        user_namespace: mapping,
        ..SandboxConfig::default()
    }
}

/// Astra R3 P1-3: restart adoption verifies the existing sandbox's user
/// namespace. A Ready sandbox with matching handler and IPs that runs in
/// the host user namespace is never adopted for a `hostUsers: false` pod
/// (it is torn down; re-creation then fails closed), while one proving a
/// valid pod user namespace is adopted.
#[tokio::test(start_paused = true)]
async fn host_users_false_never_adopts_a_host_userns_sandbox() {
    let h = Harness::start().await;
    h.rt.manage_network(Some(vec!["10.244.0.7".to_owned()]));
    let mut p = pod("userns-restart", vec![container("app")]);
    p.spec.host_users = Some(false);
    let uid = h.create_pod(&p).metadata.uid;
    // No await before this: the leftover exists before the worker's first
    // sync (a kubelet restart with a live R1/R2 sandbox).
    h.rt.create_sandbox(&leftover_sandbox(&uid, "userns-restart", None))
        .await
        .expect("leftover host-userns sandbox");
    wait_until("not adopted", Duration::from_secs(30), || {
        h.has_event(
            "SandboxChanged",
            "requires a user namespace (hostUsers: false)",
        )
    })
    .await;
    wait_until("leftover removed", Duration::from_secs(30), || {
        !h.ops_matching(&format!("remove_sandbox {uid}")).is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(!running(&h, "userns-restart"));
    assert!(
        h.containers_named(&uid, "app").is_empty(),
        "nothing ran in it"
    );
    assert!(
        h.rt.sandbox_config(&uid).is_none(),
        "never re-created in the host user namespace"
    );

    // A sandbox that proves a valid pod user namespace is adopted.
    let mut q = pod("userns-ok", vec![container("app")]);
    q.spec.host_users = Some(false);
    let ok = h.create_pod(&q).metadata.uid;
    let mapping = UserNamespaceMapping {
        uids: vec![IdMapping {
            host_id: 100_000,
            container_id: 0,
            length: 65_536,
        }],
        gids: vec![IdMapping {
            host_id: 100_000,
            container_id: 0,
            length: 65_536,
        }],
    };
    h.rt.create_sandbox(&leftover_sandbox(&ok, "userns-ok", Some(mapping)))
        .await
        .expect("leftover userns sandbox");
    wait_until("adopted and running", Duration::from_secs(30), || {
        running(&h, "userns-ok")
    })
    .await;
    assert_eq!(
        h.ops_matching(&format!("create_sandbox {ok}")).len(),
        1,
        "adopted, never re-created"
    );
    h.kubelet.shutdown().await;
}

/// Astra R3 P2-3: a runtime pull error echoing the pod's registry
/// credential never reaches a pod Event or the container's `waiting`
/// message.
#[tokio::test(start_paused = true)]
async fn runtime_pull_errors_never_publish_the_pod_credential() {
    let h = Harness::start().await;
    let image = "registry.local/private-echo:1.0";
    h.images.make_private(image, b"s3cret-payload");
    let mut s = v1::Secret::default();
    s.metadata.name = "regcred".to_owned();
    s.metadata.namespace = NS.to_owned();
    s.type_ = "kubernetes.io/dockerconfigjson".to_owned();
    s.data = Some(BTreeMap::from([(
        ".dockerconfigjson".to_owned(),
        Some(b"s3cret-payload".to_vec()),
    )]));
    h.api.create(&s).expect("secret");
    h.rt.script(
        "app",
        ContainerScript {
            create_error_echoes_auth: true,
            ..ContainerScript::default()
        },
    );
    let app = v1::Container {
        image: image.to_owned(),
        image_pull_policy: "Always".to_owned(),
        ..container("app")
    };
    let mut p = pod("echo", vec![app]);
    p.spec.image_pull_secrets = vec![v1::LocalObjectReference {
        name: "regcred".to_owned(),
    }];
    h.create_pod(&p);
    wait_until("create error reported", Duration::from_secs(30), || {
        h.pod("echo")
            .is_some_and(|p| waiting_reason(&p, "app").as_deref() == Some("CreateContainerError"))
    })
    .await;
    let pod = h.pod("echo").expect("pod");
    let waiting = status_of(&pod, "app")
        .and_then(|s| s.state.waiting.as_ref())
        .map(|w| w.message.clone())
        .expect("waiting message");
    assert!(waiting.contains("pull access denied"), "{waiting}");
    assert!(waiting.contains("<redacted>"), "{waiting}");
    let events: Vec<String> = h.events().into_iter().map(|e| e.message).collect();
    assert!(
        events.iter().any(|m| m.contains("pull access denied")),
        "{events:?}"
    );
    for shown in events.iter().chain(core::iter::once(&waiting)) {
        assert!(!shown.contains("s3cret"), "credential leaked: {shown}");
        assert!(!shown.contains("dXNlcjp"), "basic header leaked: {shown}");
    }
    h.kubelet.shutdown().await;
}

/// Astra R1 P1-5: restart adoption (and post-create verification) compares
/// the sandbox's observed PID / IPC namespace modes with the pod. A Ready
/// leftover sandbox with matching handler and IPs but private PID / IPC
/// namespaces (a pre-upgrade sandbox) is never adopted for a `hostPID` +
/// `hostIPC` node-debug pod: it is torn down and re-created with the host
/// modes; a leftover whose modes match is adopted as before.
#[tokio::test(start_paused = true)]
async fn host_pid_ipc_pod_never_adopts_a_mismatched_sandbox() {
    let h = Harness::start().await;
    h.rt.manage_network(Some(vec!["10.244.0.8".to_owned()]));
    let mut p = pod("node-debug", vec![container("app")]);
    p.spec.host_pid = true;
    p.spec.host_ipc = true;
    let uid = h.create_pod(&p).metadata.uid;
    // No await before this: the leftover exists before the first sync.
    h.rt.create_sandbox(&leftover_sandbox(&uid, "node-debug", None))
        .await
        .expect("leftover private-namespace sandbox");
    wait_until("recreated with host modes", Duration::from_secs(60), || {
        h.rt.sandbox_config(&uid)
            .is_some_and(|c| c.host_pid && c.host_ipc && !c.share_pid)
            && running(&h, "node-debug")
    })
    .await;
    assert!(h.has_event("SandboxChanged", "namespace modes"));
    assert!(
        h.ops_matching(&format!("create_sandbox {uid}")).len() >= 2,
        "torn down and re-created, not adopted"
    );

    // Matching modes: adopted, never re-created.
    let mut q = pod("node-debug-ok", vec![container("app")]);
    q.spec.host_pid = true;
    q.spec.host_ipc = true;
    let ok = h.create_pod(&q).metadata.uid;
    h.rt.create_sandbox(&SandboxConfig {
        host_pid: true,
        host_ipc: true,
        ..leftover_sandbox(&ok, "node-debug-ok", None)
    })
    .await
    .expect("leftover host-namespace sandbox");
    wait_until("adopted and running", Duration::from_secs(30), || {
        running(&h, "node-debug-ok")
    })
    .await;
    assert_eq!(
        h.ops_matching(&format!("create_sandbox {ok}")).len(),
        1,
        "adopted, never re-created"
    );
    h.kubelet.shutdown().await;
}
/// Astra R2 P1-1: an idempotent `create_sandbox` that returns a sandbox
/// raced into existence with OTHER namespace modes (private PID / IPC for a
/// `hostPID` + `hostIPC` pod, or no shared PID namespace for a
/// `shareProcessNamespace` pod) is refused by the post-create verification
/// and torn down BEFORE any CNI `ADD` or container start, then re-created.
#[tokio::test(start_paused = true)]
async fn post_create_namespace_mode_mismatch_never_reaches_cni_or_start() {
    post_create_mode_mismatch_cases().await;
}

/// Astra R3 P2-2: a `hostNetwork` pod whose raced sandbox was created in
/// the POD network (observed `host_network = Some(false)`) is torn down
/// with an idempotent CNI `DEL` (the leftover may hold a CNI IP) before
/// `remove_sandbox`, then re-created in the host network (no `ADD`).
#[tokio::test(start_paused = true)]
async fn stale_pod_network_sandbox_of_host_network_pod_gets_cni_del() {
    let h = Harness::start().await;
    h.net.log_ops_to(Arc::clone(&h.rt));
    let name = "race-hostnet";
    let uid = format!("uid-{name}");
    h.rt.race_sandbox_modes_on_next_create(&uid, (false, false, false, false));
    let mut p = pod(name, vec![container("app")]);
    p.spec.host_network = true;
    h.api.force_next_uid("pods", &uid);
    let _created = h.create_pod(&p);
    wait_until(
        "re-created in the host network",
        Duration::from_secs(120),
        || {
            h.pod(name).is_some_and(|p| p.status.phase == "Running")
                && h.rt.sandbox_config(&uid).is_some_and(|c| c.host_network)
        },
    )
    .await;
    let ops = h.rt.op_names();
    let first = |prefix: String| ops.iter().position(|o| o.starts_with(&prefix));
    let del_at = first(format!("cni_del {uid}")).expect("CNI DEL of the pod-network leftover");
    let removed_at = first(format!("remove_sandbox {uid}")).expect("leftover torn down");
    assert!(del_at < removed_at, "{ops:?}");
    assert!(
        first(format!("cni_add {uid}")).is_none(),
        "hostNetwork: no ADD: {ops:?}"
    );
    h.kubelet.shutdown().await;
}

async fn post_create_mode_mismatch_cases() {
    let h = Harness::start().await;
    h.net.log_ops_to(Arc::clone(&h.rt));
    for (name, host, share) in [("race-host", true, false), ("race-share", false, true)] {
        let uid = format!("uid-{name}");
        let app = format!("app-{name}");
        h.rt.race_sandbox_modes_on_next_create(&uid, (false, false, false, false));
        let mut p = pod(name, vec![container(&app)]);
        p.spec.host_pid = host;
        p.spec.host_ipc = host;
        p.spec.share_process_namespace = Some(share);
        h.api.force_next_uid("pods", &uid);
        let _created = h.create_pod(&p);
        wait_until(
            "re-created with the pod's modes",
            Duration::from_secs(120),
            || {
                h.pod(name).is_some_and(|p| p.status.phase == "Running")
                    && h.rt.sandbox_config(&uid).is_some_and(|c| {
                        c.host_pid == host && c.host_ipc == host && c.share_pid == share
                    })
            },
        )
        .await;
        let ops = h.rt.op_names();
        let first = |prefix: String| ops.iter().position(|o| o.starts_with(&prefix));
        let raced_at = first(format!("race_sandbox {uid}")).expect("race injected");
        let removed_at = first(format!("remove_sandbox {uid}")).expect("mismatch torn down");
        let add_at = first(format!("cni_add {uid}")).expect("network attached eventually");
        let start_at = first(format!("start {app}#")).expect("container started eventually");
        assert!(raced_at < removed_at, "{name}: {ops:?}");
        assert!(
            removed_at < add_at,
            "{name}: CNI ADD on a mismatched sandbox: {ops:?}"
        );
        assert!(
            removed_at < start_at,
            "{name}: started in a mismatched sandbox: {ops:?}"
        );
        assert!(h.has_event("FailedCreatePodSandBox", "namespace modes"));
    }
    h.kubelet.shutdown().await;
}
