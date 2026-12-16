//! Full pod lifecycle: init → KEP-753 sidecar → app, status, events,
//! graceful deletion with reverse sidecar shutdown, and the delete + recreate
//! (same name, new UID) race.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::WorkerStage;
use rk_kubelet::fake::ContainerScript;
use rk_kubelet::runtime::ContainerInfo;

use crate::harness::{
    Harness, NS, condition, container, pod, status_of, wait_until, waiting_reason,
};

fn sidecar(name: &str) -> v1::Container {
    v1::Container {
        restart_policy: Some("Always".to_owned()),
        ..container(name)
    }
}

fn full_pod(name: &str) -> v1::Pod {
    let mut p = pod(name, vec![container("app")]);
    p.spec.init_containers = vec![container("init"), sidecar("proxy")];
    p
}

#[tokio::test(start_paused = true)]
async fn init_then_sidecar_then_app_reaches_running_ready() {
    let h = Harness::start().await;
    h.rt.script(
        "init",
        ContainerScript::exits_after(Duration::from_secs(2), 0),
    );
    let created = h.create_pod(&full_pod("web"));
    let uid = created.metadata.uid.clone();

    wait_until("pod Ready", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
    })
    .await;
    let p = h.pod("web").expect("pod");
    assert_eq!(p.status.phase, "Running");
    assert_eq!(condition(&p, "Initialized").as_deref(), Some("True"));
    assert_eq!(condition(&p, "ContainersReady").as_deref(), Some("True"));
    assert_eq!(
        condition(&p, "PodReadyToStartContainers").as_deref(),
        Some("True")
    );
    assert_eq!(condition(&p, "PodScheduled").as_deref(), Some("True"));
    assert_eq!(p.status.host_ip, "192.168.1.10");
    assert!(p.status.pod_ip.starts_with("10.88."));
    assert!(p.status.start_time.is_some());
    assert_eq!(p.status.qos_class, "BestEffort");

    // Strict ordering: init ran to completion before the sidecar, the
    // sidecar started before the app.
    let init_exit = h.op_index("exited init#0").expect("init exited");
    let proxy_start = h.op_index("start proxy#0").expect("proxy started");
    let app_start = h.op_index("start app#0").expect("app started");
    assert!(init_exit < proxy_start && proxy_start < app_start);

    let init = status_of(&p, "init").expect("init status");
    let term = init.state.terminated.as_ref().expect("init terminated");
    assert_eq!((term.exit_code, term.reason.as_str()), (0, "Completed"));
    assert!(term.container_id.starts_with("rustkube://"));
    let proxy = status_of(&p, "proxy").expect("sidecar status");
    assert!(proxy.state.running.is_some());
    assert_eq!(proxy.started, Some(true));
    assert!(proxy.ready);
    let app = status_of(&p, "app").expect("app status");
    assert!(app.ready && app.state.running.is_some());
    assert_eq!(app.restart_count, 0);
    assert_eq!(app.image, "registry.local/app:1.0");
    assert!(app.image_id.starts_with("registry.local/app@sha256:"));
    assert!(app.container_id.starts_with("rustkube://k"));

    for (r, m) in [
        ("Pulling", "Pulling image \"registry.local/app:1.0\""),
        (
            "Pulled",
            "Successfully pulled image \"registry.local/app:1.0\"",
        ),
        ("Created", "Created container app"),
        ("Started", "Started container proxy"),
    ] {
        assert!(h.has_event(r, m), "event {r}: {m}");
    }
    assert_eq!(h.kubelet.stage(&uid), Some(WorkerStage::Syncing));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn graceful_delete_stops_app_before_sidecar_and_removes_pod() {
    let h = Harness::start().await;
    h.rt.script(
        "init",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    let created = h.create_pod(&full_pod("web"));
    let uid = created.metadata.uid.clone();
    wait_until("Ready", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
    })
    .await;

    h.api
        .delete::<v1::Pod>("default", "web", Some(30))
        .expect("delete");
    wait_until("pod removed from API", Duration::from_secs(60), || {
        h.pod("web").is_none()
    })
    .await;
    let names = h.rt.op_names();
    let app_stop = names
        .iter()
        .position(|o| o.starts_with("stop app#0"))
        .expect("app stopped");
    let proxy_stop = names
        .iter()
        .position(|o| o.starts_with("stop proxy#0"))
        .expect("sidecar stopped");
    assert!(
        app_stop < proxy_stop,
        "sidecars stop after app containers: {names:?}"
    );
    assert!(names.iter().any(|o| o == &format!("remove_sandbox {uid}")));
    assert!(h.rt.sandbox_uids().is_empty());
    assert!(h.net.teardowns().contains(&uid));
    assert!(h.vols.teardowns().contains(&uid));
    assert!(h.has_event("Killing", "Stopping container app"));
    assert!(h.has_event("Killing", "Stopping container proxy"));
    wait_until("worker forgotten", Duration::from_secs(5), || {
        h.kubelet.stage(&uid).is_none()
    })
    .await;
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn job_with_sidecar_succeeds_and_sidecar_is_terminated() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(3), 0),
    );
    let mut p = pod("job", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    p.spec.init_containers = vec![sidecar("proxy")];
    let created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    wait_until("Succeeded", Duration::from_secs(30), || {
        h.pod("job").is_some_and(|p| p.status.phase == "Succeeded")
    })
    .await;
    wait_until("Retained", Duration::from_secs(30), || {
        h.kubelet.stage(&uid) == Some(WorkerStage::Retained)
    })
    .await;
    let p = h
        .pod("job")
        .expect("terminal pods are not deleted by the kubelet");
    assert_eq!(condition(&p, "Ready").as_deref(), Some("False"));
    assert!(
        h.op_index("stop proxy#0").is_some(),
        "sidecar killed after the job finished"
    );
    // Completed pod retains its stopped sandbox and exited container records
    // until the pod itself is deleted (so `pods/log` remains readable).
    assert_eq!(h.rt.sandbox_ready(&uid), Some(false));
    assert!(
        h.containers_named(&uid, "app")
            .iter()
            .any(|c| c.state == rk_kubelet::runtime::ContainerRunState::Exited),
        "exited app container record retained for completed pod logs"
    );
    let app = status_of(&p, "app").expect("app");
    assert_eq!(
        app.state.terminated.as_ref().map(|t| t.reason.as_str()),
        Some("Completed")
    );

    // Deleting the completed pod removes the retained sandbox and container records.
    h.api
        .delete::<v1::Pod>("default", "job", None)
        .expect("delete completed job");
    wait_until("deleted and cleaned up", Duration::from_secs(30), || {
        h.pod("job").is_none() && h.kubelet.stage(&uid).is_none()
    })
    .await;
    assert!(h.rt.sandbox_uids().is_empty());
    assert!(h.containers_named(&uid, "app").is_empty());
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn delete_and_recreate_same_name_never_shares_state() {
    let h = Harness::start().await;
    // The old app ignores SIGTERM: its termination takes the full grace.
    h.rt.script("app", ContainerScript::default().ignoring_sigterm());
    let mut p1 = pod("web", vec![container("app")]);
    p1.spec.termination_grace_period_seconds = Some(5);
    let old = h.create_pod(&p1);
    let old_uid = old.metadata.uid.clone();
    wait_until("old running", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
    })
    .await;

    // Graceful delete, then a force delete + immediate recreate: the informer
    // sees DELETED(uid1) and ADDED(uid2) back to back.
    h.api
        .delete::<v1::Pod>("default", "web", Some(5))
        .expect("delete");
    tokio::task::yield_now().await;
    h.api
        .delete::<v1::Pod>("default", "web", Some(0))
        .expect("force delete");
    let new = h.create_pod(&pod("web", vec![container("app")]));
    let new_uid = new.metadata.uid.clone();
    assert_ne!(old_uid, new_uid);

    wait_until("new gated", Duration::from_secs(2), || {
        h.kubelet.stage(&new_uid).is_some()
    })
    .await;
    wait_until("new running", Duration::from_secs(60), || {
        h.pod("web").is_some_and(|p| {
            p.metadata.uid == new_uid && condition(&p, "Ready").as_deref() == Some("True")
        })
    })
    .await;
    let names = h.rt.op_names();
    let old_removed = names
        .iter()
        .position(|o| *o == format!("remove_sandbox {old_uid}"))
        .expect("old sandbox removed");
    let new_created = names
        .iter()
        .position(|o| *o == format!("create_sandbox {new_uid}"))
        .expect("new sandbox created");
    assert!(
        old_removed < new_created,
        "new UID gated behind old termination: {names:?}"
    );
    assert!(
        names.iter().any(|o| o.starts_with("sigkill")),
        "old app escalated to SIGKILL"
    );

    // The surviving object belongs to uid2 and carries only uid2 containers.
    let p = h.pod("web").expect("pod");
    assert_eq!(p.metadata.uid, new_uid);
    let app = status_of(&p, "app").expect("app");
    let cid = app.container_id.trim_start_matches("rustkube://");
    let owner =
        h.rt.containers()
            .into_iter()
            .find(|c| c.id == cid)
            .expect("container");
    assert_eq!(owner.pod_uid, new_uid);
    assert!(h.rt.containers().iter().all(|c| c.pod_uid != old_uid));
    assert!(h.kubelet.stage(&old_uid).is_none());
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn waiting_reasons_while_creating() {
    let h = Harness::start().await;
    h.net.fail_setups(u32::MAX);
    h.create_pod(&pod("web", vec![container("app")]));
    wait_until("ContainerCreating", Duration::from_secs(10), || {
        h.pod("web")
            .is_some_and(|p| waiting_reason(&p, "app").as_deref() == Some("ContainerCreating"))
    })
    .await;
    let p = h.pod("web").expect("pod");
    assert_eq!(p.status.phase, "Pending");
    assert_eq!(
        condition(&p, "PodReadyToStartContainers").as_deref(),
        Some("False")
    );
    h.kubelet.shutdown().await;
}

/// P1-6 (first-pod R1): a process that owns its runtime tears every pod's
/// runtime state down on shutdown — containers stopped, CNI `DEL`, sandbox
/// removed, tmpfs-backed volumes unmounted — while the Pod object stays in
/// the API and volume directories stay in place, so a restarted kubelet
/// recreates the sandbox.
#[tokio::test(start_paused = true)]
async fn shutdown_teardown_releases_every_sandbox_and_keeps_the_pod_object() {
    let mut h = Harness::start().await;
    let created = h.create_pod(&pod("web", vec![container("app")]));
    let uid = created.metadata.uid.clone();
    wait_until("pod Ready", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
    })
    .await;

    // Refused while the kubelet still runs (a live worker could recreate it).
    assert!(h.kubelet.teardown_all_pods_for_shutdown().await.is_err());
    assert_eq!(h.rt.sandbox_uids(), core::slice::from_ref(&uid));

    h.kubelet.shutdown().await;
    // Plain shutdown preserves everything for adoption.
    assert_eq!(h.rt.sandbox_uids(), core::slice::from_ref(&uid));
    assert!(h.rt.containers().iter().any(ContainerInfo::is_running));
    let vol_teardowns = h.vols.teardowns().len();

    assert_eq!(h.kubelet.teardown_all_pods_for_shutdown().await.unwrap(), 1);
    assert!(h.rt.sandbox_uids().is_empty(), "sandbox removed");
    assert!(
        h.rt.containers().iter().all(|c| !c.is_running()),
        "containers stopped"
    );
    assert!(h.net.teardowns().contains(&uid), "CNI DEL ran");
    assert!(!h.net.attached().contains(&uid), "attachment released");
    assert_eq!(h.vols.teardowns().len(), vol_teardowns, "volumes kept");
    // Rule 6: ... but no tmpfs-backed payload volume (projected
    // `kube-api-access-*` token, Secret) stays mounted past the shutdown (a
    // `Memory` emptyDir is kept: `volumes::managed_tests`).
    assert!(
        h.vols.memory_releases().contains(&uid),
        "memory-backed volumes released: {:?}",
        h.vols.memory_releases()
    );
    let p = h.pod("web").expect("Pod object preserved in the API");
    assert_eq!(p.metadata.uid, uid);
    assert!(p.metadata.deletion_timestamp.is_none());
    // Idempotent: nothing left to tear down.
    assert_eq!(h.kubelet.teardown_all_pods_for_shutdown().await.unwrap(), 0);

    // A restarted kubelet recreates the pod's sandbox from the API object.
    h.restart_kubelet().await;
    wait_until("sandbox recreated", Duration::from_secs(30), || {
        h.rt.sandbox_uids() == core::slice::from_ref(&uid)
            && h.rt.containers().iter().any(ContainerInfo::is_running)
    })
    .await;
    h.kubelet.shutdown().await;
}

/// Astra R11 P1 #2: the manager's shutdown release hands each pod's TRUSTED
/// `medium: Memory` `emptyDir` names (from the kubelet's own pod cache) to
/// `release_memory_volumes` — exactly the memory `emptyDir`, never a Secret
/// or a disk `emptyDir` — so a kubelet upgraded across a crash keeps an
/// unmarked memory `emptyDir` mounted (R9).
#[tokio::test(start_paused = true)]
async fn shutdown_release_passes_trusted_memory_empty_dir_names() {
    let h = Harness::start().await;
    let mut secret = v1::Secret::default();
    secret.metadata.name = "app-secret".to_owned();
    secret.metadata.namespace = NS.to_owned();
    secret.data = Some(BTreeMap::from([(
        "password".to_owned(),
        Some(b"hunter2".to_vec()),
    )]));
    h.api.create(&secret).expect("secret");
    let empty_dir = |medium: &str| v1::VolumeSource {
        empty_dir: Some(Box::new(v1::EmptyDirVolumeSource {
            medium: medium.to_owned(),
            ..v1::EmptyDirVolumeSource::default()
        })),
        ..v1::VolumeSource::default()
    };
    let vol = |name: &str, volume_source: v1::VolumeSource| v1::Volume {
        name: name.to_owned(),
        volume_source,
    };
    let mut p = pod("web", vec![container("app")]);
    p.spec.volumes = vec![
        vol("cache", empty_dir("Memory")),
        vol("scratch", empty_dir("")),
        vol(
            "creds",
            v1::VolumeSource {
                secret: Some(Box::new(v1::SecretVolumeSource {
                    secret_name: "app-secret".to_owned(),
                    ..v1::SecretVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        ),
    ];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("pod Ready", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
    })
    .await;
    assert_eq!(
        h.vols.memory_release_trusted(&uid),
        None,
        "not yet released"
    );

    h.kubelet.shutdown().await;
    assert_eq!(h.kubelet.teardown_all_pods_for_shutdown().await.unwrap(), 1);
    assert_eq!(
        h.vols.memory_release_trusted(&uid),
        Some(BTreeSet::from(["cache".to_owned()])),
        "only the memory emptyDir is trusted to stay mounted"
    );
}

/// P1-6 (first-pod R2): the node-owned runtime died WITH a live pod (its
/// supervisor was `kill -9`ed and rt exited with it): `list_sandboxes`
/// fails, yet shutdown never bails out — every pod known in memory or on
/// the host is torn down OFFLINE (processes killed via the pod cgroup, CNI
/// `DEL`, netns unpinned, overlays + pod cgroup released).
#[tokio::test(start_paused = true)]
async fn shutdown_teardown_with_a_dead_runtime_releases_every_pod_offline() {
    let h = Harness::start().await;
    let created = h.create_pod(&pod("web", vec![container("app")]));
    let uid = created.metadata.uid.clone();
    wait_until("pod Ready", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
    })
    .await;
    h.kubelet.shutdown().await;
    assert!(h.rt.containers().iter().any(ContainerInfo::is_running));
    assert!(h.net.attached().contains(&uid));

    // The runtime is gone: its API is unreachable.
    h.rt.set_healthy(false);
    assert_eq!(h.kubelet.teardown_all_pods_for_shutdown().await.unwrap(), 1);
    let ops = h.rt.op_names();
    let kill = ops
        .iter()
        .position(|o| o == &format!("kill_pod_offline {uid}"));
    let release = ops
        .iter()
        .position(|o| o == &format!("release_pod_offline {uid}"));
    assert!(
        kill.is_some() && release.is_some() && kill < release,
        "offline kill before release: {ops:?}"
    );
    assert!(
        h.rt.containers().iter().all(|c| !c.is_running()),
        "pod processes stopped without the runtime"
    );
    assert!(
        h.rt.sandbox_uids().is_empty(),
        "netns pins / sandbox released"
    );
    assert!(h.net.teardowns().contains(&uid), "CNI DEL ran");
    assert!(!h.net.attached().contains(&uid), "attachment released");
    assert!(h.pod("web").is_some(), "Pod object preserved");
    // Idempotent.
    assert_eq!(h.kubelet.teardown_all_pods_for_shutdown().await.unwrap(), 1);

    // P2 (R2): owner-unknown rootfs leftovers are never reported clean.
    h.rt.set_unreadable_markers(1);
    let e = h
        .kubelet
        .teardown_all_pods_for_shutdown()
        .await
        .unwrap_err();
    assert!(e.to_string().contains("unreadable owner marker"), "{e}");
    h.rt.set_healthy(true);
    assert!(h.kubelet.teardown_all_pods_for_shutdown().await.is_err());
    h.rt.set_unreadable_markers(0);
    assert_eq!(h.kubelet.teardown_all_pods_for_shutdown().await.unwrap(), 0);
}

/// R3 P1-5: offline teardown whose CNI `DEL` FAILS retains the netns pin
/// (the sandbox state is not released — the `DEL` must be retried against
/// the same netns) and returns the error; the retry then completes.
#[tokio::test(start_paused = true)]
async fn offline_teardown_retains_the_netns_pin_when_cni_del_fails() {
    let h = Harness::start().await;
    let created = h.create_pod(&pod("web", vec![container("app")]));
    let uid = created.metadata.uid.clone();
    wait_until("pod Ready", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
    })
    .await;
    h.kubelet.shutdown().await;
    h.rt.set_healthy(false);
    h.net.fail_teardowns(1);

    let e = h
        .kubelet
        .teardown_all_pods_for_shutdown()
        .await
        .unwrap_err();
    assert!(e.to_string().contains("injected failure"), "{e}");
    let ops = h.rt.op_names();
    assert!(
        ops.contains(&format!("kill_pod_offline {uid}")),
        "processes still stopped: {ops:?}"
    );
    assert!(
        !ops.contains(&format!("release_pod_offline {uid}")),
        "netns never unpinned after a failed DEL: {ops:?}"
    );
    assert_eq!(
        h.rt.sandbox_uids(),
        core::slice::from_ref(&uid),
        "netns pin / sandbox state retained for the DEL retry"
    );
    assert!(h.net.attached().contains(&uid), "attachment still held");

    // Retry: the DEL succeeds against the retained netns, then release.
    assert_eq!(h.kubelet.teardown_all_pods_for_shutdown().await.unwrap(), 1);
    assert!(h.rt.sandbox_uids().is_empty());
    assert!(!h.net.attached().contains(&uid));
}

/// R3 P1-4: a WEDGED runtime (alive, its API never answers) no longer
/// blocks the shutdown teardown: `list_sandboxes` is bounded, the pod is
/// torn down OFFLINE promptly, and the caller can go on to stop the
/// runtime.
#[tokio::test(start_paused = true)]
async fn shutdown_teardown_with_a_wedged_runtime_goes_offline_promptly() {
    let h = Harness::start().await;
    let created = h.create_pod(&pod("web", vec![container("app")]));
    let uid = created.metadata.uid.clone();
    wait_until("pod Ready", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
    })
    .await;
    h.kubelet.shutdown().await;
    h.rt.set_wedged(true);
    let t0 = tokio::time::Instant::now();
    let done = tokio::time::timeout(
        rk_kubelet::manager::SHUTDOWN_RUNTIME_PROBE_TIMEOUT * 3,
        h.kubelet.teardown_all_pods_for_shutdown(),
    )
    .await
    .expect("teardown never hangs on a wedged runtime");
    assert_eq!(done.unwrap(), 1);
    assert!(t0.elapsed() < rk_kubelet::manager::SHUTDOWN_RUNTIME_PROBE_TIMEOUT * 2);
    let ops = h.rt.op_names();
    assert!(
        ops.contains(&format!("release_pod_offline {uid}")),
        "torn down offline: {ops:?}"
    );
    assert!(h.rt.sandbox_uids().is_empty());
    assert!(h.net.teardowns().contains(&uid), "CNI DEL ran");
}

#[tokio::test(start_paused = true)]
async fn completed_pod_retains_records_and_logs_until_deleted() {
    let base =
        std::env::temp_dir().join(format!("rk-kubelet-completed-logs-{}", std::process::id()));
    std::fs::remove_dir_all(&base).ok();
    let mut cfg = crate::harness::config();
    cfg.log_root = base.join("logs");
    let h = Harness::start_with(cfg).await;
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    let mut p = pod("done", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    let created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    // Written once attempt 0 was created, like the runtime's own log (a
    // log left from before continues the attempts, F-330 R2-7).
    wait_until("app created", Duration::from_secs(30), || {
        !h.containers_named(&uid, "app").is_empty()
    })
    .await;

    let pod_log_dir = base.join("logs").join(format!("default_done_{uid}"));
    let ctr_log_dir = pod_log_dir.join("app");
    std::fs::create_dir_all(&ctr_log_dir).unwrap();
    std::fs::write(
        ctr_log_dir.join("0.log"),
        b"2026-01-01T00:00:00Z stdout F hello completed\n",
    )
    .unwrap();

    wait_until("Succeeded + Retained", Duration::from_secs(30), || {
        h.pod("done").is_some_and(|p| p.status.phase == "Succeeded")
            && h.kubelet.stage(&uid) == Some(WorkerStage::Retained)
    })
    .await;

    // Sandbox stopped, CNI detached, volumes torn down — but sandbox/container
    // records AND on-disk log files are retained while the pod exists in API.
    assert_eq!(h.rt.sandbox_ready(&uid), Some(false));
    assert_eq!(h.containers_named(&uid, "app").len(), 1);
    assert!(ctr_log_dir.join("0.log").exists());
    assert!(h.net.teardowns().contains(&uid));
    assert!(h.vols.teardowns().contains(&uid));
    // Astra R1 P1 (rule 6): the writable container filesystems (overlay
    // rootfs + upper layers) are released at completion — independently of
    // the retained sandbox / records / logs — exactly once, and the sandbox
    // is NOT removed yet.
    assert_eq!(
        h.ops_matching(&format!("release_container_filesystems {uid}"))
            .len(),
        1,
        "{:?}",
        h.rt.op_names()
    );
    assert!(h.op_index(&format!("remove_sandbox {uid}")).is_none());
    // Status and logs stay readable after the release.
    let st = h.pod("done").expect("pod");
    assert!(
        status_of(&st, "app").is_some_and(|c| c.state.terminated.is_some()),
        "terminated container status retained"
    );
    assert_eq!(
        std::fs::read(ctr_log_dir.join("0.log")).expect("log readable"),
        b"2026-01-01T00:00:00Z stdout F hello completed\n"
    );

    // Once deleted, retained sandbox, container records, and log directory are all cleaned up.
    h.api
        .delete::<v1::Pod>("default", "done", None)
        .expect("delete");
    wait_until("deleted and cleaned up", Duration::from_secs(30), || {
        h.pod("done").is_none() && h.kubelet.stage(&uid).is_none()
    })
    .await;
    assert!(h.rt.sandbox_uids().is_empty());
    assert!(h.containers_named(&uid, "app").is_empty());
    assert!(
        !pod_log_dir.exists(),
        "pod log directory must be removed after pod deletion"
    );
    h.kubelet.shutdown().await;
    std::fs::remove_dir_all(&base).ok();
}

/// Astra R1 P1 (rule 6): a pod whose runtime records, rootfs and volumes
/// are already gone but whose log directory survived (a failed log removal)
/// is still discovered by the orphan sweep through its validated
/// `<ns>_<name>_<uid>` log directory and reaped, while an active pod's log
/// directory is never touched.
#[tokio::test(start_paused = true)]
async fn orphan_sweep_reaps_a_pod_whose_logs_are_its_only_state() {
    let base = std::env::temp_dir().join(format!("rk-kubelet-orphan-logs-{}", std::process::id()));
    std::fs::remove_dir_all(&base).ok();
    let mut cfg = crate::harness::config();
    cfg.log_root = base.join("logs");
    let h = Harness::build(cfg);
    let live = h.create_pod(&pod("live", vec![container("app")]));
    let live_dir = base
        .join("logs")
        .join(format!("default_live_{}", live.metadata.uid));
    let orphan_uid = "orphan-logs-uid-1";
    let orphan_dir = base.join("logs").join(format!("default_gone_{orphan_uid}"));
    let unrelated = base.join("logs").join("not-a-pod-dir");
    for d in [&live_dir, &orphan_dir, &unrelated] {
        std::fs::create_dir_all(d.join("app")).expect("mkdir");
        std::fs::write(d.join("app").join("0.log"), b"x\n").expect("log");
    }
    // Nothing but the log directory is left of the orphan.
    assert!(h.rt.sandbox_uids().is_empty());
    assert!(!h.vols.teardowns().contains(&orphan_uid.to_owned()));
    h.kubelet.start().await.expect("start");
    wait_until("orphan log dir reaped", Duration::from_secs(30), || {
        !orphan_dir.exists()
    })
    .await;
    wait_until("live pod Running", Duration::from_secs(30), || {
        h.pod("live").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    assert!(
        live_dir.join("app").join("0.log").exists(),
        "an active pod's logs are never touched"
    );
    assert!(unrelated.join("app").join("0.log").exists());
    assert_eq!(h.kubelet.stats().orphans_cleaned, 1);
    h.kubelet.shutdown().await;
    std::fs::remove_dir_all(&base).ok();
}

/// Astra R1 P1 (rule 3): a valid 211-byte pod name in `default` makes the
/// `<ns>_<name>_<uid>` log directory name 256 bytes (> `NAME_MAX`); its
/// removal (`ENAMETOOLONG`: it can never have existed) must not wedge the
/// deletion.
#[tokio::test(start_paused = true)]
async fn deleting_a_pod_with_a_211_byte_name_finalizes() {
    let base = std::env::temp_dir().join(format!("rk-kubelet-long-name-{}", std::process::id()));
    std::fs::remove_dir_all(&base).ok();
    std::fs::create_dir_all(base.join("logs")).expect("log root");
    let mut cfg = crate::harness::config();
    cfg.log_root = base.join("logs");
    let h = Harness::start_with(cfg).await;
    let name = "a".repeat(211);
    h.api
        .force_next_uid("pods", "0b7c3a1e-6f2d-4c55-9a43-2d8f1e0c9b11");
    let created = h.create_pod(&pod(&name, vec![container("app")]));
    let uid = created.metadata.uid.clone();
    assert_eq!(format!("default_{name}_{uid}").len(), 256);
    wait_until("Running", Duration::from_secs(30), || {
        h.pod(&name).is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    h.api
        .delete::<v1::Pod>("default", &name, None)
        .expect("delete");
    wait_until("deleted and finalized", Duration::from_secs(60), || {
        h.pod(&name).is_none() && h.kubelet.stage(&uid).is_none()
    })
    .await;
    assert!(h.rt.sandbox_uids().is_empty());
    assert!(
        !h.has_event("FailedKillPod", "pod log directory cleanup failed"),
        "log cleanup never failed"
    );
    h.kubelet.shutdown().await;
    std::fs::remove_dir_all(&base).ok();
}

#[tokio::test(start_paused = true)]
async fn long_pod_name_truncates_sandbox_hostname_to_63_chars_without_trailing_dash() {
    let h = Harness::start().await;
    let long_name = format!("{}-x", "a".repeat(62));
    assert_eq!(long_name.len(), 64);
    let created = h.create_pod(&pod(&long_name, vec![container("app")]));
    let uid = created.metadata.uid.clone();
    wait_until("Running", Duration::from_secs(30), || {
        h.pod(&long_name)
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let sb = h.rt.sandbox_config(&uid).expect("sandbox config");
    assert_eq!(sb.hostname, "a".repeat(62));
    assert!(sb.hostname.len() <= 63);
    assert!(!sb.hostname.ends_with('-'));
    h.kubelet.shutdown().await;
}

/// Upstream `generatePodSandboxConfig` (node e2e "Override hostname of Pod"
/// and "Hostname of Pod ... setHostnameAsFQDN", [NodeConformance]): the
/// sandbox hostname is `hostnameOverride`, or the FQDN with
/// `setHostnameAsFQDN: true`; an FQDN over 64 bytes keeps the pod
/// `Pending` with `FailedCreatePodSandBox` and no sandbox.
#[tokio::test(start_paused = true)]
async fn sandbox_hostname_follows_hostname_override_and_set_hostname_as_fqdn() {
    let h = Harness::start().await;
    let mut over = pod("over", vec![container("app")]);
    over.spec.hostname = "custom-host".to_owned();
    over.spec.subdomain = "t".to_owned();
    over.spec.hostname_override = Some("override.example.host".to_owned());
    let mut fqdn = pod("fqdn", vec![container("app")]);
    fqdn.spec.subdomain = "t".to_owned();
    fqdn.spec.set_hostname_as_fqdn = Some(true);
    let long_name = format!("long-{}", "x".repeat(50));
    let mut long = pod(&long_name, vec![container("app")]);
    long.spec.subdomain = "t".to_owned();
    long.spec.set_hostname_as_fqdn = Some(true);
    let over_uid = h.create_pod(&over).metadata.uid;
    let fqdn_uid = h.create_pod(&fqdn).metadata.uid;
    let long_uid = h.create_pod(&long).metadata.uid;
    wait_until("both Running", Duration::from_secs(30), || {
        ["over", "fqdn"]
            .iter()
            .all(|n| h.pod(n).is_some_and(|p| p.status.phase == "Running"))
    })
    .await;
    let sb = |uid: &str| h.rt.sandbox_config(uid).expect("sandbox config").hostname;
    assert_eq!(sb(&over_uid), "override.example.host");
    assert_eq!(sb(&fqdn_uid), "fqdn.t.default.svc.cluster.local");
    let want = format!(
        "Failed to create pod sandbox: failed to construct FQDN from pod hostname and cluster \
         domain, FQDN {long_name}.t.default.svc.cluster.local is too long (64 characters is the \
         max, {} characters requested)",
        long_name.len() + ".t.default.svc.cluster.local".len()
    );
    wait_until("FailedCreatePodSandBox", Duration::from_secs(30), || {
        h.has_event("FailedCreatePodSandBox", &want)
    })
    .await;
    assert!(h.rt.sandbox_config(&long_uid).is_none(), "no sandbox");
    wait_until("Pending", Duration::from_secs(30), || {
        h.pod(&long_name)
            .is_some_and(|p| p.status.phase == "Pending")
    })
    .await;
    assert!(h.rt.sandbox_config(&long_uid).is_none(), "still no sandbox");
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn pod_status_observed_generation_converges_across_updates() {
    let h = Harness::start().await;
    h.create_pod(&pod("genpod", vec![container("app")]));
    wait_until("observedGeneration=1", Duration::from_secs(30), || {
        h.pod("genpod")
            .is_some_and(|p| p.status.phase == "Running" && p.status.observed_generation == 1)
    })
    .await;

    for target_gen in [2_i64, 5, 42] {
        let mut cur = h.pod("genpod").expect("pod");
        cur.metadata.generation = target_gen;
        cur.spec.active_deadline_seconds = Some(3600 + target_gen);
        h.api.force_update(&cur).expect("update generation");
        wait_until(
            "observedGeneration converged",
            Duration::from_secs(30),
            || {
                h.pod("genpod")
                    .is_some_and(|p| p.status.observed_generation == target_gen)
            },
        )
        .await;
    }
    h.kubelet.shutdown().await;
}

/// Conformance "Pods Extended (pod generation) … should start at 1 and
/// increment per update" (`test/e2e/node/pods.go:531`, 20 s budget): an
/// image update must be observed (`observedGeneration`) BEFORE the new
/// image's pull completes — upstream `SyncPod` publishes the status ahead of
/// the runtime's kill / pull / start. The pull is held for 300 s of tokio
/// time, far beyond the 10 s budget, so a status published only after the
/// pull fails deterministically.
#[tokio::test(start_paused = true)]
async fn observed_generation_published_before_slow_image_pull() {
    const NEXT: &str = "registry.local/app:2.0";
    let h = Harness::start().await;
    h.create_pod(&pod("genpull", vec![container("app")]));
    wait_until("Running at generation 1", Duration::from_secs(30), || {
        h.pod("genpull")
            .is_some_and(|p| p.status.phase == "Running" && p.status.observed_generation == 1)
    })
    .await;
    h.images.delay_pulls(NEXT, Duration::from_secs(300));

    let mut cur = h.pod("genpull").expect("pod");
    cur.metadata.generation = 2;
    if let Some(c) = cur.spec.containers.as_mut().and_then(|cs| cs.first_mut()) {
        c.image = NEXT.to_owned();
    }
    h.api.force_update(&cur).expect("image update");
    wait_until(
        "observedGeneration=2 while the new image is still pulling",
        Duration::from_secs(10),
        || {
            h.pod("genpull")
                .is_some_and(|p| p.status.observed_generation == 2)
        },
    )
    .await;
    let p = h.pod("genpull").expect("pod");
    assert!(
        status_of(&p, "app").is_none_or(|s| s.image != NEXT || s.state.running.is_none()),
        "the observed generation must not wait for the new container: {:?}",
        status_of(&p, "app")
    );
    for c in &p.status.conditions {
        if rk_kubelet::status::KUBELET_CONDITIONS.contains(&c.type_.as_str()) {
            assert_eq!(c.observed_generation, 2, "condition {}", c.type_);
        }
    }
    wait_until(
        "the slow pull is in flight",
        Duration::from_secs(10),
        || h.images.pulls().iter().any(|i| i == NEXT),
    )
    .await;

    // The held pull completes and the pod converges on the new image.
    wait_until("running the new image", Duration::from_secs(400), || {
        h.pod("genpull").is_some_and(|p| {
            p.status.observed_generation == 2
                && status_of(&p, "app")
                    .is_some_and(|s| s.image == NEXT && s.state.running.is_some())
        })
    })
    .await;
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn shutdown_teardown_unstages_all_pods_before_stopping_any_sandbox() {
    let h = Harness::start().await;
    let uid_a = h
        .create_pod(&pod("pod-a", vec![container("app")]))
        .metadata
        .uid;
    let uid_b = h
        .create_pod(&pod("pod-b", vec![container("app")]))
        .metadata
        .uid;
    wait_until("both pods Ready", Duration::from_secs(30), || {
        h.pod("pod-a")
            .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
            && h.pod("pod-b")
                .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
    })
    .await;

    h.kubelet.shutdown().await;
    let ops_before = h.rt.op_names().len();
    assert_eq!(h.kubelet.teardown_all_pods_for_shutdown().await.unwrap(), 2);

    let op_names = h.rt.op_names();
    let ops = op_names.get(ops_before..).unwrap_or_default();
    let unstage_all = ops
        .iter()
        .position(|o| o == "unstage_all_staging_mounts")
        .expect("unstage_all_staging_mounts");
    let stop_a = ops
        .iter()
        .position(|o| o == &format!("stop_sandbox {uid_a}"))
        .expect("stop_sandbox pod-a");
    let stop_b = ops
        .iter()
        .position(|o| o == &format!("stop_sandbox {uid_b}"))
        .expect("stop_sandbox pod-b");
    assert!(
        unstage_all < stop_a && unstage_all < stop_b,
        "staging mounts must be unstaged before any sandbox stops: {ops:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn pod_deletion_drops_cached_volume_handles_before_teardown() {
    let h = Harness::start().await;
    h.vols.with_pinned_host_paths();
    let mut p = pod("csi-like", vec![container("app")]);
    p.spec.volumes.push(v1::Volume {
        name: "data".to_owned(),
        volume_source: v1::VolumeSource {
            host_path: Some(Box::new(v1::HostPathVolumeSource {
                path: "/tmp".to_owned(),
                type_: None,
            })),
            ..v1::VolumeSource::default()
        },
    });
    p.spec
        .containers
        .as_mut()
        .and_then(|c| c.first_mut())
        .expect("container")
        .volume_mounts
        .push(v1::VolumeMount {
            name: "data".to_owned(),
            mount_path: "/data".to_owned(),
            ..v1::VolumeMount::default()
        });
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("pod Ready", Duration::from_secs(30), || {
        h.pod("csi-like")
            .is_some_and(|pod| condition(&pod, "Ready").as_deref() == Some("True"))
    })
    .await;

    h.api
        .delete::<v1::Pod>("default", "csi-like", None)
        .expect("delete");
    wait_until("volumes torn down", Duration::from_secs(30), || {
        h.vols.teardowns().contains(&uid)
    })
    .await;
    assert_eq!(
        h.vols.live_handles_at_teardown(&uid),
        Some(0),
        "PodWorker must drop every cached O_PATH VolumeHandle before vols.teardown"
    );
    h.kubelet.shutdown().await;
}

/// F-119: the runtime started the container but the `StartContainer` reply
/// was lost (adapter receive timeout / runtime restart between commit and
/// reply). `ops` must show exactly one create and one start of attempt 0.
fn assert_single_start(h: &Harness, uid: &str, name: &str) {
    assert_eq!(
        h.ops_matching(&format!("start_reply_lost {name}#0")).len(),
        1
    );
    assert_eq!(
        h.ops_matching(&format!("create {name}#")).len(),
        1,
        "{:?}",
        h.rt.op_names()
    );
    assert_eq!(
        h.ops_matching(&format!("start {name}#")).len(),
        1,
        "{:?}",
        h.rt.op_names()
    );
    assert!(
        h.ops_matching(&format!("remove {name}#")).is_empty(),
        "{:?}",
        h.rt.op_names()
    );
    let incs = h.containers_named(uid, name);
    assert_eq!(incs.len(), 1, "{incs:?}");
    assert!(
        incs.iter().all(|c| c.attempt == 0 && c.is_running()),
        "{incs:?}"
    );
}

fn pod_ready(h: &Harness, name: &str) -> bool {
    h.pod(name)
        .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
}

/// Answers every exec (probes and hooks) with success.
fn exec_ok() -> ContainerScript {
    ContainerScript::default().with_exec(|_| (Duration::ZERO, 0, String::new()))
}

fn with_post_start(mut c: v1::Container, cmd: &[&str]) -> v1::Container {
    c.lifecycle = Some(Box::new(v1::Lifecycle {
        post_start: Some(Box::new(v1::LifecycleHandler {
            exec: crate::harness::exec_handler(cmd),
            ..v1::LifecycleHandler::default()
        })),
        ..v1::Lifecycle::default()
    }));
    c
}

#[tokio::test(start_paused = true)]
async fn lost_start_reply_still_probes_and_never_double_starts() {
    let h = Harness::start().await;
    h.rt.refuse_remove_running(true);
    h.rt.lose_start_replies("app", 1);
    h.rt.script("app", exec_ok());
    let mut c = with_post_start(container("app"), &["hook"]);
    c.readiness_probe = Some(crate::harness::exec_probe(&["ready"], 1, 3));
    let uid = h.create_pod(&pod("web", vec![c])).metadata.uid;
    wait_until("pod Ready", Duration::from_secs(60), || {
        pod_ready(&h, "web")
    })
    .await;
    // Stays up: no second instance is ever started.
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_single_start(&h, &uid, "app");
    assert!(
        !h.ops_matching("exec app ready").is_empty(),
        "readiness probe ran"
    );
    assert!(
        h.ops_matching("exec app hook").is_empty(),
        "postStart is not run for a start whose reply was lost: {:?}",
        h.rt.op_names()
    );
    let p = h.pod("web").expect("pod");
    let s = status_of(&p, "app").expect("status");
    assert_eq!(s.started, Some(true));
    assert!(s.ready);
    assert!(s.state.running.is_some(), "{s:?}");
    assert_eq!(waiting_reason(&p, "app"), None);
    assert!(pod_ready(&h, "web"));
    h.kubelet.shutdown().await;
}

/// The runtime is still unreachable right after the lost reply: the start
/// error path cannot see the container at all, so it removes nothing (F-340
/// r3: only a confirmed never-started incarnation is removed) and the next
/// sync confirms the start; liveness probes run.
#[tokio::test(start_paused = true)]
async fn lost_start_reply_during_runtime_outage_is_confirmed_by_the_next_sync() {
    let h = Harness::start().await;
    h.rt.refuse_remove_running(true);
    h.rt.lose_start_replies("app", 1);
    h.rt.list_outage_after_lost_start(1);
    h.rt.script("app", exec_ok());
    let mut c = with_post_start(container("app"), &["hook"]);
    c.liveness_probe = Some(crate::harness::exec_probe(&["live"], 1, 3));
    let uid = h.create_pod(&pod("web", vec![c])).metadata.uid;
    wait_until("pod Ready", Duration::from_secs(60), || {
        pod_ready(&h, "web")
    })
    .await;
    wait_until("liveness probed", Duration::from_secs(10), || {
        !h.ops_matching("exec app live").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_single_start(&h, &uid, "app");
    assert!(
        h.ops_matching("remove").is_empty(),
        "an unobserved start was cleaned up: {:?}",
        h.rt.op_names()
    );
    assert!(
        h.ops_matching("exec app hook").is_empty(),
        "{:?}",
        h.rt.op_names()
    );
    let p = h.pod("web").expect("pod");
    assert_eq!(status_of(&p, "app").and_then(|s| s.started), Some(true));
    assert_eq!(waiting_reason(&p, "app"), None);
    h.kubelet.shutdown().await;
}

/// A KEP-753 sidecar whose start reply was lost no longer blocks init: the
/// app container starts after it.
#[tokio::test(start_paused = true)]
async fn lost_sidecar_start_reply_does_not_block_init() {
    let h = Harness::start().await;
    h.rt.refuse_remove_running(true);
    h.rt.lose_start_replies("proxy", 1);
    h.rt.list_outage_after_lost_start(1);
    let mut p = pod("web", vec![container("app")]);
    p.spec.init_containers = vec![sidecar("proxy")];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("pod Ready", Duration::from_secs(60), || {
        pod_ready(&h, "web")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_single_start(&h, &uid, "proxy");
    assert_eq!(h.ops_matching("start app#").len(), 1);
    h.kubelet.shutdown().await;
}

/// Legacy `/var/log/containers/<pod>_<ns>_<container>-<containerID>.log`
/// symlinks are created once the container ID is known, survive container exit
/// and Pod completion (`Succeeded`), coexist across restarts, and are cleaned
/// up on Pod deletion and orphan sweeps without touching sibling pods.
#[tokio::test(start_paused = true)]
#[allow(clippy::too_many_lines)]
async fn legacy_container_log_symlinks_survive_completion_restarts_and_clean_on_gc() {
    let dir = tempfile::tempdir().expect("tempdir");
    let layout =
        rk_kubelet::LogLayout::from_pod_logs_dir(dir.path().join("pods")).expect("log layout");
    let mut cfg = crate::harness::config();
    cfg.set_log_layout(&layout);

    // Pre-seed a stale orphan symlink whose pod log directory is already gone;
    // the orphan sweep must still discover and clean it up.
    let orphan_uid = "orphan-sym-uid-1";
    rk_kubelet::log_layout::create_legacy_container_log_symlink(
        &layout,
        "default",
        "stale-orphan",
        orphan_uid,
        "app",
        "rustkube://kdeadbeef-0",
        0,
    )
    .expect("seed orphan symlink");
    let orphan_link = layout
        .container_logs_dir
        .join("stale-orphan_default_app-kdeadbeef-0.log");
    assert!(orphan_link.symlink_metadata().is_ok());

    let h = Harness::start_with(cfg).await;

    // 1. Producing pod runs and succeeds (exit 0): legacy symlink must exist
    // and SURVIVE Pod completion (`Succeeded`) so a second pod can mount it.
    let mut done_pod = pod("done", vec![container("app")]);
    done_pod.spec.restart_policy = "Never".to_owned();
    let done_created = h.create_pod(&done_pod);
    let done_uid = done_created.metadata.uid.clone();
    wait_until("done Running", Duration::from_secs(30), || {
        h.pod("done").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let done_cid0 = rk_kubelet::runtime::container_id(&done_uid, "app", 0);
    let done_pod_log_dir = layout.pod_logs_dir.join(format!("default_done_{done_uid}"));
    std::fs::create_dir_all(done_pod_log_dir.join("app")).expect("mkdir pod log");
    std::fs::write(
        done_pod_log_dir.join("app").join("0.log"),
        b"2026-01-01T00:00:00Z stdout F done-output\n",
    )
    .expect("write log");

    let done_link = layout
        .container_logs_dir
        .join(format!("done_default_app-{done_cid0}.log"));
    assert_eq!(
        std::fs::read_link(&done_link).expect("legacy symlink created"),
        std::path::PathBuf::from(format!("../pods/default_done_{done_uid}/app/0.log"))
    );

    // Exit 0 -> Pod Succeeded; symlink MUST survive!
    h.rt.crash(&done_cid0, 0);
    wait_until("done Succeeded", Duration::from_secs(30), || {
        h.pod("done").is_some_and(|p| p.status.phase == "Succeeded")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        std::fs::read_to_string(&done_link).expect("legacy symlink survives pod completion"),
        "2026-01-01T00:00:00Z stdout F done-output\n"
    );

    // Orphan symlink was cleaned up while the completed pod's symlink remained.
    wait_until("orphan symlink reaped", Duration::from_secs(30), || {
        orphan_link.symlink_metadata().is_err()
    })
    .await;
    assert!(done_link.symlink_metadata().is_ok());

    // 2. Restarting pod creates symlinks for both attempt 0 and attempt 1.
    let mut restart_pod = pod("restarter", vec![container("app")]);
    restart_pod.spec.restart_policy = "Always".to_owned();
    let restart_uid = h.create_pod(&restart_pod).metadata.uid;
    wait_until(
        "restarter attempt 0 running",
        Duration::from_secs(30),
        || {
            h.pod("restarter")
                .is_some_and(|p| p.status.phase == "Running")
        },
    )
    .await;
    let r_cid0 = rk_kubelet::runtime::container_id(&restart_uid, "app", 0);
    let r_cid1 = rk_kubelet::runtime::container_id(&restart_uid, "app", 1);
    let r_link0 = layout
        .container_logs_dir
        .join(format!("restarter_default_app-{r_cid0}.log"));
    let r_link1 = layout
        .container_logs_dir
        .join(format!("restarter_default_app-{r_cid1}.log"));
    assert!(r_link0.symlink_metadata().is_ok());

    h.rt.crash(&r_cid0, 1);
    wait_until(
        "restarter attempt 1 running",
        Duration::from_secs(60),
        || {
            h.pod("restarter").is_some_and(|p| {
                status_of(&p, "app")
                    .is_some_and(|s| s.restart_count == 1 && s.state.running.is_some())
            })
        },
    )
    .await;
    assert!(
        r_link0.symlink_metadata().is_ok(),
        "attempt 0 symlink survives restart"
    );
    assert_eq!(
        std::fs::read_link(&r_link1).expect("attempt 1 symlink"),
        std::path::PathBuf::from(format!("../pods/default_restarter_{restart_uid}/app/1.log"))
    );

    // 3. Deleting `done` removes its pod log dir + legacy symlink without
    // touching `restarter`'s symlinks.
    h.api
        .delete::<v1::Pod>("default", "done", None)
        .expect("delete done");
    wait_until("done deleted", Duration::from_secs(60), || {
        h.pod("done").is_none() && h.kubelet.stage(&done_uid).is_none()
    })
    .await;
    assert!(!done_pod_log_dir.exists());
    assert!(done_link.symlink_metadata().is_err());
    assert!(r_link0.symlink_metadata().is_ok());
    assert!(r_link1.symlink_metadata().is_ok());

    // Deleting `restarter` cleans up BOTH attempt 0 and attempt 1 symlinks.
    h.api
        .delete::<v1::Pod>("default", "restarter", None)
        .expect("delete restarter");
    wait_until("restarter deleted", Duration::from_secs(60), || {
        h.pod("restarter").is_none() && h.kubelet.stage(&restart_uid).is_none()
    })
    .await;
    assert!(r_link0.symlink_metadata().is_err());
    assert!(r_link1.symlink_metadata().is_err());

    h.kubelet.shutdown().await;
}
