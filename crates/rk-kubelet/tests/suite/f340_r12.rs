//! F340-R11-1. A lost Create reply can precede or follow installation.
//! Never simulate a write failure between the lost reply and the cut.
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::checkpoint::CheckpointDir;
use rk_kubelet::container_journal::Phase;
use rk_kubelet::fake::{ContainerScript, FakeRuntime};
use rk_kubelet::prior_checkpoint::{PRIOR_FILE, PriorCheckpoint};
use rk_kubelet::runtime::{ContainerRunState, LocalhostAppArmorSupport, container_id};

use super::apparmor_adopt::localhost_ctx;
use super::f340_r6::{on_store, running, start_kubelet, starts};
use super::f340_r8::{owed_init, read_entry};
use super::f340_r10::{arm_cut, cut};
use super::f340_r11::durable_entry;
use crate::harness::{Harness, NS, config, container, pod, wait_until};

const LIMIT: Duration = Duration::from_secs(120);
const SHORT: Duration = Duration::from_secs(4);
const IMAGE: &str = "registry.local/app:1.0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reply {
    Visible,
    Late,
    Outage,
}

async fn debugger_zero(h: &mut Harness, store: &Arc<CheckpointDir>, uid: &str) {
    wait_until("blocked app", LIMIT, || {
        h.images.pulls().iter().any(|i| i == IMAGE)
    })
    .await;
    arm_cut(h, "debugger", false);
    let mut p = h.pod("job").expect("job");
    p.spec.ephemeral_containers.push(v1::EphemeralContainer {
        ephemeral_container_common: v1::EphemeralContainerCommon {
            name: "debugger".to_owned(),
            image: "registry.local/debug:1.0".to_owned(),
            ..v1::EphemeralContainerCommon::default()
        },
        target_container_name: String::new(),
    });
    p.metadata.generation += 1;
    h.api.force_update(&p).expect("add debugger");
    let first = cut(h, store, uid, "debugger", 0, false).await;
    assert!(first.unstarted && first.last.is_none() && h.rt.start_requests().is_empty());
}

fn nudge(h: &Harness) {
    let mut p = h.pod("job").expect("job");
    p.metadata.generation += 1;
    h.api.force_update(&p).expect("wake worker");
}

fn nonterminal(h: &Harness, pod: &str) {
    assert!(
        h.api
            .history::<v1::Pod>(NS, pod)
            .iter()
            .all(|p| { !matches!(p.status.phase.as_str(), "Failed" | "Succeeded") })
    );
    assert!(!h.has_event("ContainerHistoryLost", ""));
}

async fn relist(h: &Harness, uid: &str, name: &str, attempt: u32, reply: Reply) {
    let lost = format!("create_reply_lost {name}#{attempt}");
    wait_until("lost Create", LIMIT, || h.op_index(&lost).is_some()).await;
    if reply == Reply::Outage {
        h.rt.fail_container_listing_of(uid, true);
        wait_until("failed listing after lost reply", SHORT, || {
            h.rt.list_containers_failures() > 0 && h.has_event("Failed", "lost Create reply")
        })
        .await;
        h.rt.fail_container_listing_of(uid, false);
        nudge(h);
    }
    if reply == Reply::Late {
        wait_until("empty worker listing", SHORT, || {
            h.op_index("relist_pending ").is_some()
        })
        .await;
        assert!(h.containers_named(uid, name).is_empty());
        assert!(h.rt.start_requests().is_empty());
        h.rt.finish_late_create();
        nudge(h);
    }
    let visible = format!("relist_visible {name}#{attempt}");
    wait_until("worker listed Created", SHORT, || {
        h.op_index(&visible).is_some() && h.has_event("Failed", "lost Create reply")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(h.op_index(&lost).expect("lost") < h.op_index(&visible).expect("listed"));
    let created = h.ops_matching(&format!("create {name}#{attempt}"));
    assert_eq!(created.len(), 1);
    assert!(created[0].at.elapsed() < Duration::from_secs(10));
    assert!(h.containers_named(uid, name).iter().any(|x| {
        x.attempt == attempt && x.state == ContainerRunState::Created && x.started_ns == 0
    }));
}

// Proof and behavior have distinct test cases. Always boot the latter
// from a snapshot of the synchronized file taken before shutdown.
async fn first(debug: bool, reply: Reply, proof: bool) {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut h = on_store(&store).await;
    let mut p = pod("job", vec![container("app")]);
    "Never".clone_into(&mut p.spec.restart_policy);
    let (name, attempt) = if debug { ("debugger", 1) } else { ("app", 0) };
    if debug {
        h.images.fail_pulls(IMAGE, u32::MAX);
    } else {
        h.rt.lose_create_reply(name, reply == Reply::Late);
    }
    let uid = h.create_pod(&p).metadata.uid;
    if debug {
        debugger_zero(&mut h, &store, &uid).await;
        h.rt.lose_create_reply(name, reply == Reply::Late);
        if reply == Reply::Outage {
            h.rt.delay_failed_creates(Duration::from_secs(1));
        }
        start_kubelet(&mut h).await;
    }
    relist(&h, &uid, name, attempt, reply).await;
    assert!(h.rt.start_requests().is_empty());
    nonterminal(&h, "job");
    let saved = durable_entry(&store, &uid, name);
    assert_eq!(saved.current.id, container_id(&uid, name, attempt));
    assert_eq!(saved.current.phase, Phase::Intent);
    assert_eq!(
        PriorCheckpoint::new(Arc::clone(&store)).journal(&uid),
        std::slice::from_ref(&saved)
    );
    let body = store.synchronized_body(PRIOR_FILE).expect("synced");
    h.kubelet.shutdown().await;
    assert!(h.rt.start_requests().is_empty());
    if proof {
        assert!(
            saved.unstarted && saved.first_chain == debug,
            "lost Create erased {name}#{attempt} proof u={} c={}",
            saved.unstarted,
            saved.first_chain
        );
        assert!(saved.last.is_none() && !saved.forced && !saved.replace);
        return;
    }
    let recovered = Arc::new(CheckpointDir::in_memory_fresh());
    recovered
        .store_synced(PRIOR_FILE, &body)
        .expect("restore synchronized history");
    assert_eq!(read_entry(&recovered, &uid, name), saved);
    h.config.checkpoints = Some(Arc::clone(&recovered));
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    h.images.fail_pulls(IMAGE, 0);
    start_kubelet(&mut h).await;
    tokio::time::sleep(LIMIT).await;
    let pod = h.pod("job").expect("job");
    assert!(
        running(&h, "job", "app") && h.rt.sandbox_ready(&uid) == Some(true),
        "lost Create withheld {name}#{attempt} {reply:?} phase={} requests={:?}",
        pod.status.phase,
        h.rt.start_requests()
    );
    assert_eq!(starts(&h, "app"), ["start app#0"]);
    if debug {
        assert_eq!(starts(&h, "debugger"), ["start debugger#2"]);
        assert!(pod.status.ephemeral_container_statuses.iter().any(|s| {
            s.name == "debugger" && s.restart_count == 2 && s.state.running.is_some()
        }));
    }
    let spent = durable_entry(&recovered, &uid, name);
    assert!(!spent.unstarted && !spent.first_chain && spent.current.phase == Phase::Running);
    assert_eq!(h.rt.start_requests().len(), 1 + usize::from(debug));
    h.restart_kubelet().await;
    tokio::time::sleep(LIMIT).await;
    assert_eq!(h.rt.start_requests().len(), 1 + usize::from(debug));
    nonterminal(&h, "job");
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r11_1_debugger_proof() {
    first(true, Reply::Visible, true).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r11_1_debugger_reboot() {
    first(true, Reply::Visible, false).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r11_1_app_proof() {
    first(false, Reply::Visible, true).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r11_1_app_reboot() {
    first(false, Reply::Visible, false).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r11_1_late_debugger_reboot() {
    first(true, Reply::Late, false).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r11_1_late_app_reboot() {
    first(false, Reply::Late, false).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r11_1_failed_relist_reboot() {
    first(true, Reply::Outage, false).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r11_1_pre_call_refusal_rolls_back() {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&store));
    cfg.apparmor_enabled = Some(true);
    let h = Harness::start_with(cfg).await;
    h.rt.set_localhost_apparmor(Some(LocalhostAppArmorSupport::Missing));
    let mut c = container("app");
    c.security_context = localhost_ctx();
    let mut p = pod("job", vec![c]);
    p.spec.restart_policy = "Never".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("pre-call refusal", LIMIT, || {
        h.has_event(
            "Failed",
            "AppArmor profile localhost/rk-test cannot be applied",
        )
    })
    .await;
    tokio::time::sleep(SHORT).await;
    assert!(h.ops_matching("create app#").is_empty());
    assert!(h.rt.start_requests().is_empty());
    assert!(PriorCheckpoint::new(store).journal(&uid).is_empty());
    h.rt.set_localhost_apparmor(Some(LocalhostAppArmorSupport::Applies));
    wait_until("first permitted run", LIMIT, || running(&h, "job", "app")).await;
    assert_eq!(h.rt.start_requests(), [container_id(&uid, "app", 0)]);
    nonterminal(&h, "job");
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r11_1_runtime_refusal_delays_retry() {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let h = on_store(&store).await;
    h.rt.script(
        "app",
        ContainerScript {
            fail_create: true,
            ..ContainerScript::default()
        },
    );
    let mut p = pod("job", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("create refused", LIMIT, || {
        h.has_event("Failed", "injected create failure")
    })
    .await;
    h.rt.script("app", ContainerScript::default());
    nudge(&h);
    tokio::time::sleep(SHORT).await;
    assert!(h.rt.start_requests().is_empty() && h.containers_named(&uid, "app").is_empty());
    wait_until("retry", LIMIT, || running(&h, "job", "app")).await;
    let creates = h.ops_matching("create app#");
    assert_eq!(creates.len(), 2);
    assert_eq!(creates[1].at.duration_since(creates[0].at).as_secs(), 10);
    assert_eq!(h.rt.start_requests(), [container_id(&uid, "app", 0)]);
    nonterminal(&h, "job");
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r11_1_forced_init_keeps_prior_exit_and_duty() {
    let (mut h, uid, store, image) = owed_init().await;
    h.images.fail_pulls(image, 0);
    h.rt.lose_create_reply("init", false);
    start_kubelet(&mut h).await;
    relist(&h, &uid, "init", 1, Reply::Visible).await;
    let saved = durable_entry(&store, &uid, "init");
    assert!(saved.forced && saved.replace && !saved.first_chain);
    assert_eq!(saved.current.id, container_id(&uid, "init", 1));
    assert_eq!(saved.current.phase, Phase::Intent);
    assert!(
        saved
            .last
            .is_some_and(|x| x.attempt == 0 && x.exit.is_some_and(|t| t.code == 143))
    );
    assert_eq!(h.rt.start_requests(), [container_id(&uid, "init", 0)]);
    h.rt.script(
        "init",
        ContainerScript::exits_after(Duration::from_secs(2), 0),
    );
    wait_until("replacement then app", LIMIT, || running(&h, "web", "app")).await;
    let creates = h.ops_matching("create init#1");
    assert_eq!(creates.len(), 2);
    assert!(creates[1].at.duration_since(creates[0].at) >= Duration::from_secs(10));
    assert_eq!(starts(&h, "init"), ["start init#0", "start init#1"]);
    assert!(
        h.op_index("exited init#1 code=0").expect("completed")
            < h.op_index("start app#0").expect("app")
    );
    let after = durable_entry(&store, &uid, "init");
    assert!(!after.forced && !after.replace && !after.unstarted);
    nonterminal(&h, "web");
    h.kubelet.shutdown().await;
}
