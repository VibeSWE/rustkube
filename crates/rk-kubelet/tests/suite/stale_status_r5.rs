//! F-330 r5 (module of the single `suite` test binary), restacked on the
//! F-340 r4 container journal: the image an attempt was started from is
//! journaled (a spec change made while the kubelet was down replaces a
//! running container whose status was never delivered), and the two F-340
//! audit points that touched this stack are re-proven here: a present
//! current container keeps its `lastState`, and a completed `OnFailure`
//! container of a running pod lost by the runtime alone (never a full wipe)
//! is not run again. A runtime listing that fails publishes nothing: the
//! previously published status stays byte-identical.

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_client_api::ClientError;
use rk_kubelet::checkpoint::CheckpointDir;
use rk_kubelet::fake::{ContainerScript, FakeVerb};
use rk_kubelet::runtime::{PodRuntime as _, container_id};
use rk_kubelet::{Kubelet, KubeletConfig};

use crate::harness::{Harness, config, container, pod, wait_until};
use crate::regressions_r5::set_image;
use crate::stale_status::{FAILING_SETUPS, app_status, imported_running};

fn phase(h: &Harness) -> Option<String> {
    h.pod("web").map(|p| p.status.phase)
}

fn creates(h: &Harness, name: &str) -> usize {
    h.ops_matching(&format!("create {name}#")).len()
}

/// A kubelet config whose per-pod records (checkpoint directory) outlive a
/// kubelet process, like the on-disk directory does.
fn durable_config() -> (KubeletConfig, Arc<CheckpointDir>) {
    let store = Arc::new(CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&store));
    (cfg, store)
}

async fn stop_kubelet(h: &Harness) {
    h.kubelet.shutdown().await;
}

async fn start_kubelet(h: &mut Harness) {
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("restart");
}

/// Removes container `id` behind the kubelet's back (it is stopped first).
async fn remove(h: &Harness, id: &str) {
    h.rt.stop_container(id, Duration::ZERO).await.expect("stop");
    h.rt.remove_container(id).await.expect("remove");
}

// ------------------------------------------------- residual (4): image

/// `pods/status` fails from before the pod is created, so no API status
/// ever names the running container or its image. The kubelet stops, the
/// spec image changes while it is down, and the kubelet starts again: only
/// the journal knows which image the running attempt was started from
/// (upstream reads the container's hash label from the runtime,
/// `kuberuntime_manager.go` `computePodActions`). The old container is
/// replaced with the new image — never left running the old one.
#[tokio::test(start_paused = true)]
async fn image_changed_during_downtime_replaces_a_running_unreported_container() {
    let (cfg, _store) = durable_config();
    let mut h = Harness::start_with(cfg).await;
    for _ in 0..2_000 {
        let e = ClientError::from_status(rk_api_meta::Status::internal_error("status outage"));
        h.api.inject_fault(FakeVerb::PatchStatus, "pods", e);
    }
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("app running", Duration::from_secs(30), || {
        h.containers_named(&uid, "app")
            .iter()
            .any(rk_kubelet::runtime::ContainerInfo::is_running)
    })
    .await;
    assert!(
        app_status(&h, "app").is_none_or(|s| s.image.is_empty()),
        "a status named the image: {:?}",
        app_status(&h, "app")
    );
    stop_kubelet(&h).await;
    set_image(&h, false, "registry.local/app:2.0");
    start_kubelet(&mut h).await;
    h.api.clear_faults();
    wait_until("replacement running", Duration::from_secs(120), || {
        h.containers_named(&uid, "app")
            .iter()
            .any(|c| c.attempt >= 1 && c.is_running())
    })
    .await;
    let running: Vec<_> = h
        .containers_named(&uid, "app")
        .into_iter()
        .filter(rk_kubelet::runtime::ContainerInfo::is_running)
        .collect();
    assert_eq!(running.len(), 1, "{:?}", h.rt.op_names());
    let cfg = h.rt.container_config(&running[0].id).expect("cfg");
    assert_eq!(cfg.image.image, "registry.local/app:2.0");
    h.kubelet.shutdown().await;
}

// ------------------------------------- F-340 audit point: lastState kept

/// Attempt 0 exits 1 and attempt 1 runs (`lastState` = exit 1). The
/// runtime then loses attempt 0's record and the kubelet restarts, once
/// with its journal kept and once without it (the published status is
/// then the only record): the present current container keeps
/// `restartCount` 1 and `lastState` exit 1 — never defaulted to empty.
#[tokio::test(start_paused = true)]
async fn present_current_container_keeps_its_last_state_after_its_record_is_lost() {
    for durable in [true, false] {
        let cfg = if durable {
            durable_config().0
        } else {
            config()
        };
        let mut h = Harness::start_with(cfg).await;
        let uid = h
            .create_pod(&pod("web", vec![container("app")]))
            .metadata
            .uid;
        wait_until("app running", Duration::from_secs(30), || {
            app_status(&h, "app").is_some_and(|s| s.state.running.is_some())
        })
        .await;
        let first = container_id(&uid, "app", 0);
        h.rt.crash(&first, 1);
        let restarted = |h: &Harness| {
            app_status(h, "app").is_some_and(|s| {
                s.restart_count == 1
                    && s.state.running.is_some()
                    && s.last_state
                        .terminated
                        .as_ref()
                        .is_some_and(|t| t.exit_code == 1)
            })
        };
        wait_until("attempt 1 running", Duration::from_secs(120), || {
            restarted(&h)
        })
        .await;
        stop_kubelet(&h).await;
        h.rt.remove_container(&first)
            .await
            .expect("remove attempt 0");
        start_kubelet(&mut h).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
        let s = app_status(&h, "app").expect("status");
        assert!(restarted(&h), "durable={durable}: {s:?}");
        assert_eq!(
            creates(&h, "app"),
            2,
            "durable={durable}: {:?}",
            h.rt.op_names()
        );
        h.kubelet.shutdown().await;
    }
}

// --------------------------- F-340 audit point: mixed OnFailure, None arm

/// An `OnFailure` pod: `a` completes (exit 0) while `b` keeps running. The
/// runtime alone then loses `a`'s record — the kubelet's container history
/// is intact, so this is never a full wipe (user decision, rc17): `a` is
/// not run again, still reported `Completed`, and the pod stays `Running`.
#[tokio::test(start_paused = true)]
async fn completed_on_failure_container_lost_by_the_runtime_alone_is_not_rerun() {
    let (cfg, _store) = durable_config();
    let mut h = Harness::start_with(cfg).await;
    h.rt.script("a", ContainerScript::exits_after(Duration::from_secs(1), 0));
    let mut p = pod("web", vec![container("a"), container("b")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    let completed = |h: &Harness| {
        app_status(h, "a").is_some_and(|s| {
            s.state
                .terminated
                .as_ref()
                .is_some_and(|t| t.exit_code == 0 && t.reason == "Completed")
        })
    };
    wait_until("a Completed", Duration::from_secs(60), || completed(&h)).await;
    assert_eq!(phase(&h).as_deref(), Some("Running"));
    remove(&h, &container_id(&uid, "a", 0)).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    let check = |h: &Harness, when: &str| {
        assert_eq!(
            creates(h, "a"),
            1,
            "{when}: a ran again: {:?}",
            h.rt.op_names()
        );
        assert!(completed(h), "{when}: {:?}", app_status(h, "a"));
        assert_eq!(phase(h).as_deref(), Some("Running"), "{when}");
    };
    check(&h, "live");
    stop_kubelet(&h).await;
    start_kubelet(&mut h).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    check(&h, "after a kubelet restart");
    let b: Vec<v1::ContainerStatus> = app_status(&h, "b").into_iter().collect();
    assert!(b.iter().all(|s| s.state.running.is_some()), "{b:?}");
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------- failed listing

/// The imported status a K3s kubelet last published: `app` running, every
/// condition `True`.
fn imported_all_true() -> v1::Pod {
    let mut p = pod("web", vec![container("app")]);
    "Running".clone_into(&mut p.status.phase);
    p.status.container_statuses = vec![imported_running("app", 2)];
    p.status.conditions = [
        "PodReadyToStartContainers",
        "Initialized",
        "Ready",
        "ContainersReady",
        "PodScheduled",
    ]
    .into_iter()
    .map(|t| v1::PodCondition {
        type_: t.to_owned(),
        status: "True".to_owned(),
        ..v1::PodCondition::default()
    })
    .collect();
    p
}

/// Fails the pod's runtime listing for a minute: the published pod must
/// stay byte-identical (same status, same `resourceVersion`: never
/// rewritten), then recovers it.
async fn listing_outage_keeps_the_published_status(h: &Harness, uid: &str, when: &str) {
    let before = h.pod("web").expect("web");
    h.rt.fail_container_listing_of(uid, true);
    tokio::time::sleep(Duration::from_secs(60)).await;
    let now = h.pod("web").expect("web");
    assert_eq!(
        format!("{:?}", now.status),
        format!("{:?}", before.status),
        "{when}: status rewritten while the listing failed"
    );
    assert_eq!(
        now.metadata.resource_version, before.metadata.resource_version,
        "{when}: pod written while the listing failed"
    );
    h.rt.fail_container_listing_of(uid, false);
}

/// A runtime listing that fails (timeout, runtime error) generates and
/// publishes no status. Upstream caches the `GetPodStatus` error
/// (`pleg/generic.go:520-543`) and the pod worker returns before `SyncPod`
/// (`pod_workers.go:1288-1295`), so neither `generateAPIPodStatus`
/// (`kubelet.go:2108`) nor `SetPodStatus` (`:2122`, `:2135`) runs: the
/// previously published status stays byte-identical — for a running pod
/// (never reported as vanished), and for an imported pod whose volumes
/// cannot be set up (no sandbox attempted yet) after its corrected status
/// was published.
#[tokio::test(start_paused = true)]
async fn failed_listing_leaves_the_published_status_byte_identical() {
    let h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("running and ready", Duration::from_secs(60), || {
        app_status(&h, "app").is_some_and(|s| s.state.running.is_some() && s.ready)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    listing_outage_keeps_the_published_status(&h, &uid, "running").await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(
        app_status(&h, "app").is_some_and(|s| s.state.running.is_some() && s.ready),
        "{:?}",
        app_status(&h, "app")
    );
    h.kubelet.shutdown().await;

    let h = Harness::build(config());
    let uid = h.create_pod(&imported_all_true()).metadata.uid;
    h.vols.fail_setups(FAILING_SETUPS);
    h.kubelet.start().await.expect("start");
    wait_until(
        "vanished container reported",
        Duration::from_secs(60),
        || app_status(&h, "app").is_some_and(|s| s.state.running.is_none()),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    listing_outage_keeps_the_published_status(&h, &uid, "imported, no sandbox").await;
    h.kubelet.shutdown().await;
}
