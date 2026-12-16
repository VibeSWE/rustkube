//! A full wipe selected a replay while another app still needed its
//! first launch. The prior API exit cannot finish the unissued retry.
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::checkpoint::CheckpointDir;
use rk_kubelet::container_journal::Phase;
use rk_kubelet::fake::{ContainerScript, FakeRuntime};
use rk_kubelet::prior_checkpoint::PriorCheckpoint;
use rk_kubelet::runtime::{ContainerRunState, PodRuntime, container_id};
use rk_kubelet::status::phase_over_empty_runtime;

use super::f340_r6::{block_status, on_store, running, start_kubelet, starts};
use super::f340_r11::durable_entry;
use crate::harness::{Harness, NS, container, pod, status_of, wait_until};

const LIMIT: Duration = Duration::from_secs(60);
const SHORT: Duration = Duration::from_secs(4);
const PULL: &str = "registry.local/b:1.0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Missing,
    Late,
    Visible,
    Reopen,
    ReopenRunning,
    ReopenCompleted,
    Outage,
    Ambiguous,
}

impl Mode {
    fn before_fold(self) -> bool {
        matches!(self, Self::ReopenRunning | Self::ReopenCompleted)
    }

    fn reopens(self) -> bool {
        self == Self::Reopen || self.before_fold()
    }
}

struct Replay {
    h: Harness,
    uid: String,
    store: Arc<CheckpointDir>,
    before: usize,
}

fn job() -> v1::Pod {
    let mut p = pod("job", vec![container("a"), container("b")]);
    "Never".clone_into(&mut p.spec.restart_policy);
    p
}

fn refuse(h: &Harness) {
    h.rt.script(
        "a",
        ContainerScript {
            fail_create: true,
            ..ContainerScript::default()
        },
    );
}

fn nudge(h: &Harness) {
    let mut p = h.pod("job").expect("job");
    p.metadata.generation += 1;
    h.api.force_update(&p).expect("wake worker");
}

fn original_run(p: &v1::Pod, mode: Mode) -> bool {
    status_of(p, "a").is_some_and(|s| {
        s.last_state.terminated.is_none()
            && if mode == Mode::ReopenCompleted {
                s.state
                    .terminated
                    .as_ref()
                    .is_some_and(|t| t.exit_code == 0)
            } else {
                s.state.running.is_some()
            }
    })
}

async fn prepare(mode: Mode) -> Replay {
    let old = Arc::new(CheckpointDir::in_memory_fresh());
    let mut h = on_store(&old).await;
    h.images.fail_pulls(PULL, u32::MAX);
    let uid = h.create_pod(&job()).metadata.uid;
    wait_until("a running and b pull blocked", LIMIT, || {
        running(&h, "job", "a")
            && h.images.pulls().iter().any(|i| i == PULL)
            && h.pod("job").is_some_and(|p| {
                status_of(&p, "b")
                    .is_some_and(|s| s.state.waiting.is_some() && s.last_state.terminated.is_none())
            })
    })
    .await;
    assert_eq!(starts(&h, "a"), ["start a#0"]);
    assert!(starts(&h, "b").is_empty());
    if mode == Mode::ReopenCompleted {
        h.rt.crash(&container_id(&uid, "a", 0), 0);
        wait_until("a completed while b still awaits its image", LIMIT, || {
            h.pod("job").is_some_and(|p| original_run(&p, mode))
        })
        .await;
    }
    h.kubelet.shutdown().await;
    let p = h.pod("job").expect("job");
    assert!(p.metadata.deletion_timestamp.is_none());
    assert!(original_run(&p, mode));
    assert!(!matches!(p.status.phase.as_str(), "Succeeded" | "Failed"));
    assert_eq!(phase_over_empty_runtime(&p), "Pending");
    let before = h.api.history::<v1::Pod>(NS, "job").len();
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let recovered = PriorCheckpoint::new(Arc::clone(&store));
    assert!(recovered.fresh_inventory() && !recovered.uncertain(&uid));
    assert!(recovered.journal(&uid).is_empty());
    h.config.checkpoints = Some(Arc::clone(&store));
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    assert!(
        h.rt.list_containers(Some(&uid))
            .await
            .expect("list")
            .is_empty()
    );
    assert!(h.rt.sandbox_ready(&uid).is_none());
    h.images.fail_pulls(PULL, 0);
    // Hold cleanup for a separate proof inspection even on a broken worker.
    h.vols.fail_teardowns_of(&uid, true);
    match mode {
        Mode::Visible | Mode::Late => h.rt.lose_create_reply("a", mode == Mode::Late),
        Mode::Ambiguous => {
            h.rt.exit_before_lost_start_replies("a", 1);
            h.rt.list_outage_after_lost_start(10_000);
        }
        _ => refuse(&h),
    }
    if mode.before_fold() {
        // The intent can reach disk before the API sees the new status.
        block_status(&h);
    }
    if !mode.reopens() {
        h.rt.script("b", ContainerScript::exits_after(Duration::from_secs(1), 0));
    }
    start_kubelet(&mut h).await;
    wait_until("authorized replay", LIMIT, || {
        h.has_event("ContainerHistoryLost", "containers a run again")
            && h.op_index("create a#0").is_some()
    })
    .await;
    Replay {
        h,
        uid,
        store,
        before,
    }
}

async fn inside_gate(mode: Mode) -> Replay {
    let mut r = prepare(mode).await;
    let h = &mut r.h;
    let msg = match mode {
        Mode::Visible | Mode::Late => "lost Create reply",
        _ => "injected create failure",
    };
    wait_until("a Create error and b launched", SHORT, || {
        h.has_event("Failed", msg) && h.op_index("start b#0").is_some()
    })
    .await;
    if mode == Mode::Reopen {
        wait_until("fold published before reopen", SHORT, || {
            h.pod("job").is_some_and(|p| {
                status_of(&p, "a").is_some_and(|s| {
                    s.last_state
                        .terminated
                        .as_ref()
                        .is_some_and(|t| t.exit_code == 137)
                })
            })
        })
        .await;
    }
    if mode.reopens() {
        h.kubelet.shutdown().await;
        assert_eq!(h.rt.sandbox_ready(&r.uid), Some(true));
        let a = durable_entry(&r.store, &r.uid, "a");
        assert!(a.unstarted && a.current.phase == Phase::Intent);
        if mode.before_fold() {
            let p = h.pod("job").expect("job");
            assert!(original_run(&p, mode));
            assert!(status_of(&p, "b").is_some_and(|s| s.state.waiting.is_some()));
            // The first observation on reopen must account for the sibling
            // exit while only the pre-wipe status is published for a.
            h.rt.crash(&container_id(&r.uid, "b", 0), 0);
            h.api.clear_faults();
        }
        // The new worker cannot rely on the old worker's in-memory wipe set.
        start_kubelet(h).await;
        wait_until("reopened worker decides the owed retry", LIMIT, || {
            h.ops_matching("create a#").len() >= 2
                || h.pod("job")
                    .is_some_and(|p| matches!(p.status.phase.as_str(), "Succeeded" | "Failed"))
        })
        .await;
        assert_eq!(
            h.ops_matching("create a#").len(),
            2,
            "unissued retry abandoned on reopen {mode:?}, phase={}",
            h.pod("job").expect("job").status.phase
        );
        assert_eq!(h.ops_matching("create_sandbox ").len(), 1);
        if mode == Mode::Reopen {
            h.rt.crash(&container_id(&r.uid, "b", 0), 0);
        }
    }
    h.rt.script("a", ContainerScript::default());
    if mode == Mode::Outage {
        h.rt.fail_container_listing_of(&r.uid, true);
    }
    wait_until("short sibling exited", SHORT, || {
        h.op_index("exited b#0 code=0").is_some()
    })
    .await;
    if mode == Mode::Outage {
        wait_until("blocked observation", SHORT, || {
            h.rt.list_containers_failures() > 0
        })
        .await;
        assert!(
            h.pod("job")
                .is_some_and(|p| status_of(&p, "b").is_none_or(|s| s.state.terminated.is_none()))
        );
        h.rt.fail_container_listing_of(&r.uid, false);
    }
    nudge(h);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(h.rt.start_requests(), [container_id(&r.uid, "b", 0)]);
    let creates = h.ops_matching("create a#");
    assert_eq!(creates.len(), if mode.reopens() { 2 } else { 1 });
    assert!(creates.last().expect("create").at.elapsed() < Duration::from_secs(10));
    if mode == Mode::Late {
        assert!(h.op_index("relist_pending a#0").is_some());
    }
    r
}

fn assert_open(r: &Replay) {
    let history = r.h.api.history::<v1::Pod>(NS, "job");
    let after = &history[r.before..];
    assert!(
        after
            .iter()
            .all(|p| !matches!(p.status.phase.as_str(), "Succeeded" | "Failed")),
        "terminal during replay gate phases={:?}",
        after.iter().map(|p| &p.status.phase).collect::<Vec<_>>()
    );
    assert!(after.iter().any(|p| status_of(p, "b").is_some_and(|s| {
        s.state
            .terminated
            .as_ref()
            .is_some_and(|t| t.exit_code == 0)
    })));
}

#[tokio::test(start_paused = true)]
async fn f340_r12_1_synchronized_preparation() {
    let r = inside_gate(Mode::Missing).await;
    let a = durable_entry(&r.store, &r.uid, "a");
    assert!(a.unstarted && a.current.phase == Phase::Intent && a.current.attempt == 0);
    assert!(!a.replace && !a.forced && !a.held && !a.hint && a.last.is_none());
    assert!(r.h.containers_named(&r.uid, "a").is_empty());
    let b = durable_entry(&r.store, &r.uid, "b");
    assert!(b.current.exit.is_some_and(|x| x.code == 0));
    r.h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r12_1_gate_history() {
    let r = inside_gate(Mode::Missing).await;
    assert_open(&r);
    let p = r.h.pod("job").expect("job");
    let a = status_of(&p, "a").expect("waiting a");
    assert!(
        a.state.waiting.is_some()
            && a.last_state
                .terminated
                .as_ref()
                .is_some_and(|t| t.exit_code == 137)
    );
    r.h.kubelet.shutdown().await;
}

async fn eventual(mode: Mode) {
    let r = inside_gate(mode).await;
    let h = &r.h;
    if mode == Mode::Late {
        h.rt.finish_late_create();
        nudge(h);
    }
    tokio::time::sleep(Duration::from_secs(20)).await;
    let p = h.pod("job").expect("job");
    let launched = h.ops_matching("start a#");
    assert_eq!(
        launched.len(),
        1,
        "owed replay abandoned {mode:?} phase={} starts={:?}",
        p.status.phase,
        h.rt.start_requests()
    );
    let created = h.ops_matching("create a#");
    assert_eq!(created.len(), if mode.reopens() { 3 } else { 2 });
    let previous = &created[created.len() - 2];
    assert!(launched[0].at.duration_since(previous.at) >= Duration::from_secs(10));
    assert!(
        created
            .last()
            .expect("retry")
            .at
            .duration_since(previous.at)
            >= Duration::from_secs(10)
    );
    assert_eq!(starts(h, "b"), ["start b#0"]);
    assert_eq!(h.rt.start_requests().len(), 2);
    let old_exit = if mode == Mode::ReopenCompleted {
        // A was already terminated in the API. Never cannot publish a
        // nonterminal transition, even during an authorized wipe replay.
        let history = h.api.history::<v1::Pod>(NS, "job");
        let (before, after) = history.split_at(r.before);
        let old = status_of(before.last().expect("pre-wipe pod"), "a")
            .and_then(|s| s.state.terminated.as_ref())
            .expect("original completion");
        assert!(after.iter().all(|p| {
            status_of(p, "a").is_some_and(|s| s.state.terminated.as_ref() == Some(old))
        }));
        Some(old.clone())
    } else {
        assert!(running(h, "job", "a"));
        None
    };
    assert_open(&r);
    if mode == Mode::Late || mode == Mode::Visible {
        assert!(h.op_index("relist_visible a#0").is_some());
        assert!(
            h.op_index("remove a#0").expect("orphan") < h.op_index("start a#").expect("launch")
        );
    }
    let id = h
        .containers_named(&r.uid, "a")
        .into_iter()
        .find(|c| c.state == ContainerRunState::Running)
        .expect("running a")
        .id;
    h.rt.crash(&id, 0);
    wait_until("only a real exit finishes replay", LIMIT, || {
        h.pod("job").is_some_and(|p| p.status.phase == "Succeeded")
    })
    .await;
    if let Some(old) = old_exit {
        let completed = h.pod("job").expect("final pod");
        let a = status_of(&completed, "a").expect("replayed a");
        let exit = a.state.terminated.as_ref().expect("replay completed");
        assert_eq!(exit.reason, "Completed");
        assert_eq!(exit.exit_code, 0);
        assert!(exit.started_at > old.started_at, "{a:?}");
        assert!(exit.container_id.ends_with(&id), "{a:?}");
        // The refused create consumed attempt zero. Only the different
        // container ID makes the original completion a previous state.
        assert_ne!(exit.container_id, old.container_id);
        assert_eq!(a.last_state.terminated.as_ref(), Some(&old));
        assert!(
            h.api
                .history::<v1::Pod>(NS, "job")
                .iter()
                .skip(r.before)
                .all(|p| { status_of(p, "a").is_some_and(|s| s.state.terminated.is_some()) })
        );
    }
    h.vols.fail_teardowns_of(&r.uid, false);
    tokio::time::sleep(LIMIT).await;
    assert_eq!(h.rt.start_requests().len(), 2);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r12_1_no_object_retries() {
    eventual(Mode::Missing).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r12_1_late_visibility() {
    eventual(Mode::Late).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r12_1_visible_created() {
    eventual(Mode::Visible).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r12_1_reopened_ready_sandbox() {
    eventual(Mode::Reopen).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r13_reopen_before_fold_running() {
    eventual(Mode::ReopenRunning).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r13_reopen_before_fold_completed() {
    eventual(Mode::ReopenCompleted).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r12_1_failed_listing() {
    eventual(Mode::Outage).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r12_1_issued_start_stays_spent() {
    let r = prepare(Mode::Ambiguous).await;
    let h = &r.h;
    wait_until("start issued, reply and listing lost", LIMIT, || {
        h.op_index("start_reply_lost a#0").is_some() && h.rt.list_containers_failures() > 0
    })
    .await;
    let a = durable_entry(&r.store, &r.uid, "a");
    assert!(!a.unstarted && a.current.phase == Phase::Intent);
    h.rt.remove_container(&a.current.id).await.expect("lost a");
    h.rt.fail_list_containers(0);
    nudge(h);
    tokio::time::sleep(LIMIT).await;
    assert_eq!(starts(h, "a"), ["start a#0"]);
    assert_eq!(starts(h, "b"), ["start b#0"]);
    assert_eq!(h.rt.start_requests().len(), 2);
    assert_eq!(h.pod("job").expect("job").status.phase, "Failed");
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r12_1_delete_cancels_replay() {
    let r = prepare(Mode::Missing).await;
    let h = &r.h;
    wait_until("gated", SHORT, || {
        h.has_event("Failed", "injected create failure")
    })
    .await;
    h.api.delete::<v1::Pod>(NS, "job", None).expect("delete");
    h.rt.script("a", ContainerScript::default());
    h.vols.fail_teardowns_of(&r.uid, false);
    wait_until("deleted", LIMIT, || h.pod("job").is_none()).await;
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert!(starts(h, "a").is_empty());
    assert_eq!(h.ops_matching("create a#").len(), 1);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r12_1_ordinary_first_stays_pending() {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let h = on_store(&store).await;
    refuse(&h);
    h.rt.script("b", ContainerScript::exits_after(Duration::from_secs(1), 0));
    let uid = h.create_pod(&job()).metadata.uid;
    wait_until("b exited", LIMIT, || {
        h.op_index("exited b#0 code=0").is_some()
    })
    .await;
    h.rt.script("a", ContainerScript::default());
    nudge(&h);
    tokio::time::sleep(Duration::from_secs(2)).await;
    let p = h.pod("job").expect("job");
    assert_eq!(p.status.phase, "Pending");
    let a = status_of(&p, "a").expect("waiting a");
    assert!(a.state.waiting.is_some() && a.last_state.terminated.is_none());
    assert!(durable_entry(&store, &uid, "a").unstarted);
    assert!(!h.has_event("ContainerHistoryLost", ""));
    wait_until("first start", LIMIT, || running(&h, "job", "a")).await;
    assert_eq!(starts(&h, "a"), ["start a#0"]);
    h.kubelet.shutdown().await;
}
