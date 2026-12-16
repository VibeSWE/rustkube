//! F-340 r10. Check each cut against the runtime, the API and a separately
//! opened checkpoint, without disturbing a real filesystem.
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::checkpoint::CheckpointDir;
use rk_kubelet::container_journal::{Entry, Kind, Observed, Phase};
use rk_kubelet::fake::{ContainerScript, FakeRuntime};
use rk_kubelet::prior_checkpoint::{PRIOR_FILE, PriorCheckpoint};
use rk_kubelet::runtime::{ContainerInfo, ContainerRunState, PodRuntime, container_id};

use super::f340_r6::{on_store, running, start_kubelet, starts};
use super::f340_r8::{read_entry, ruled};
use crate::harness::{Harness, NS, container, pod, status_of, wait_until};

const LIMIT: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Evidence {
    Listed,
    Removed,
    Unpublished,
    LiveSibling,
}

async fn sidecar(evidence: Evidence) {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut h = on_store(&store).await;
    let mut side = container("side");
    side.restart_policy = Some("Always".to_owned());
    let mut apps = vec![ruled("app")];
    if evidence == Evidence::LiveSibling {
        let mut sibling = container("other");
        sibling.restart_policy = Some("Never".to_owned());
        apps.push(sibling);
    }
    let mut p = pod("job", apps);
    "OnFailure".clone_into(&mut p.spec.restart_policy);
    p.spec.init_containers = vec![side];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("side and app", LIMIT, || {
        running(&h, "job", "side") && running(&h, "job", "app")
    })
    .await;
    let first = container_id(&uid, "app", 0);
    let unpublished = evidence == Evidence::Unpublished;
    if !unpublished {
        h.rt.crash(&first, 137);
        wait_until("successor published", LIMIT, || {
            h.pod("job").is_some_and(|p| {
                status_of(&p, "app").is_some_and(|s| {
                    s.state.running.is_some()
                        && s.restart_count == 1
                        && s.last_state
                            .terminated
                            .as_ref()
                            .is_some_and(|t| t.reason == "Error" && t.exit_code == 137)
                })
            })
        })
        .await;
    }
    h.kubelet.shutdown().await;
    let lost = u32::from(!unpublished);
    let id = container_id(&uid, "app", lost);
    let saved = read_entry(&store, &uid, "app");
    assert_eq!(saved.current.phase, Phase::Running);
    assert_eq!(saved.current.id, id);
    h.rt.crash(&id, 1);
    h.rt.remove_container(&id).await.expect("lose current");
    if evidence == Evidence::Removed {
        h.rt.remove_container(&first)
            .await
            .expect("lose predecessor");
    }
    if unpublished {
        let mut p = h.pod("job").expect("job");
        p.status.container_statuses.clear();
        let cleared = h
            .api
            .force_update_status(&p)
            .expect("simulate missing publication");
        assert!(status_of(&cleared, "app").is_none());
    }
    let records = h.containers_named(&uid, "app");
    if matches!(evidence, Evidence::Listed | Evidence::LiveSibling) {
        assert_eq!(records.len(), 1);
        assert!(records.iter().any(|c| {
            c.id == first
                && c.exit
                    .as_ref()
                    .is_some_and(|x| x.reason == "Error" && x.code == 137)
        }));
    } else {
        assert!(records.is_empty());
    }
    assert_eq!(h.rt.sandbox_ready(&uid), Some(true));
    assert!(
        h.containers_named(&uid, "side")
            .iter()
            .any(ContainerInfo::is_running)
    );
    let requests = h.rt.start_requests();
    let launched = starts(&h, "app");
    assert_eq!(launched.len(), if unpublished { 1 } else { 2 });
    let before = h.api.history::<v1::Pod>(NS, "job").len();
    h.vols.fail_teardowns_of(&uid, true);
    start_kubelet(&mut h).await;
    tokio::time::sleep(LIMIT).await;
    let recovered = read_entry(&store, &uid, "app");
    assert!(recovered.current.synthetic && recovered.current.attempt == lost);
    assert_eq!(recovered.last, saved.last);
    if evidence == Evidence::LiveSibling {
        assert!(running(&h, "job", "other") && running(&h, "job", "side"));
        assert!(h.op_index("stop side#").is_none());
        h.rt.crash(&container_id(&uid, "other", 0), 0);
        tokio::time::sleep(LIMIT).await;
    }
    let current = h.pod("job").expect("job");
    assert_eq!(starts(&h, "app"), launched);
    assert_eq!(h.rt.start_requests(), requests);
    assert_eq!(
        current.status.phase, "Failed",
        "sidecar outlived final loss {evidence:?}"
    );
    assert!(h.op_index("stop side#0").is_some());
    assert!(
        !h.containers_named(&uid, "side")
            .iter()
            .any(ContainerInfo::is_running)
    );
    let history = h.api.history::<v1::Pod>(NS, "job");
    assert!(history.len() > before);
    for update in history.iter().skip(before) {
        assert_ne!(update.status.phase, "Succeeded");
        let s = status_of(update, "app").expect("rendered app");
        assert!(s.state.running.is_none());
        match evidence {
            Evidence::Listed | Evidence::LiveSibling => assert!(
                s.state
                    .terminated
                    .as_ref()
                    .is_some_and(|t| t.exit_code == 137 && t.reason == "Error")
            ),
            Evidence::Removed => assert!(
                s.last_state
                    .terminated
                    .as_ref()
                    .is_some_and(|t| t.exit_code == 137 && t.reason == "Error")
            ),
            Evidence::Unpublished => assert!(s.last_state.terminated.is_none()),
        }
    }
    h.vols.fail_teardowns_of(&uid, false);
    wait_until("release after stopping sidecar", LIMIT, || {
        PriorCheckpoint::new(Arc::clone(&store))
            .journal(&uid)
            .is_empty()
    })
    .await;
    assert_eq!(h.rt.start_requests(), requests);
    assert_eq!(h.pod("job").expect("job").status.phase, "Failed");
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r9_1_sidecar_listed_predecessor() {
    sidecar(Evidence::Listed).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r9_1_sidecar_removed_predecessor() {
    sidecar(Evidence::Removed).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r9_1_sidecar_missing_publication() {
    sidecar(Evidence::Unpublished).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r9_1_sidecar_waits_for_live_sibling() {
    sidecar(Evidence::LiveSibling).await;
}

pub(super) fn arm_cut(h: &Harness, name: &str, issued: bool) {
    if issued {
        h.rt.exit_before_lost_start_replies(name, 1);
        h.rt.list_outage_after_lost_start(10_000);
    } else {
        h.rt.script(
            name,
            ContainerScript {
                fail_create: true,
                ..ContainerScript::default()
            },
        );
        h.rt.delay_failed_creates(Duration::from_secs(90));
    }
}

pub(super) async fn cut(
    h: &mut Harness,
    store: &Arc<CheckpointDir>,
    uid: &str,
    name: &str,
    attempt: u32,
    issued: bool,
) -> Entry {
    let id = container_id(uid, name, attempt);
    wait_until("delivery boundary", LIMIT, || {
        if issued {
            h.op_index(&format!("start_reply_lost {name}#{attempt}"))
                .is_some()
                && h.rt.list_containers_failures() > 0
        } else {
            h.op_index(&format!("create {name}#{attempt}")).is_some()
        }
    })
    .await;
    let entry = read_entry(store, uid, name);
    assert_eq!(entry.current.id, id);
    assert_eq!(entry.current.phase, Phase::Intent);
    assert_eq!(h.rt.start_requests().contains(&id), issued);
    assert_eq!(
        h.containers_named(uid, name).iter().any(|c| c.id == id),
        issued
    );
    store.set_fail_writes(true);
    h.kubelet.shutdown().await;
    store.set_fail_writes(false);
    if issued {
        assert!(!entry.unstarted);
        h.rt.fail_list_containers(0);
        h.rt.remove_container(&id)
            .await
            .expect("lost after delivery");
    }
    assert_eq!(read_entry(store, uid, name), entry);
    h.rt.script(name, ContainerScript::default());
    h.rt.delay_failed_creates(Duration::ZERO);
    entry
}

async fn rule_successor(init: bool, issued: bool) {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut h = on_store(&store).await;
    let mut p = if init {
        let mut p = pod("job", vec![container("app")]);
        p.spec.init_containers = vec![ruled("setup")];
        p
    } else {
        pod("job", vec![ruled("app")])
    };
    "OnFailure".clone_into(&mut p.spec.restart_policy);
    let name = if init { "setup" } else { "app" };
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("first published", LIMIT, || running(&h, "job", name)).await;
    arm_cut(&h, name, issued);
    h.rt.crash(&container_id(&uid, name, 0), 137);
    let entry = cut(&mut h, &store, &uid, name, 1, issued).await;
    assert!(!entry.replace && !entry.forced);
    assert!(entry.last.as_ref().is_some_and(|a| {
        !a.synthetic
            && a.attempt == 0
            && a.exit
                .as_ref()
                .is_some_and(|x| x.code == 137 && x.reason == "Error")
    }));
    assert_eq!(h.rt.sandbox_ready(&uid), Some(true));
    assert_eq!(h.containers_named(&uid, name).len(), 1);
    if init {
        assert!(starts(&h, "app").is_empty());
    }
    h.vols.fail_teardowns_of(&uid, true);
    start_kubelet(&mut h).await;
    tokio::time::sleep(LIMIT).await;
    let launches = starts(&h, name);
    let api = h.pod("job").expect("job");
    let saved = read_entry(&store, &uid, name);
    assert_eq!(saved.last, entry.last);
    assert_eq!(saved.current.attempt, 1);
    if issued {
        assert!(saved.current.synthetic && !saved.unstarted);
        assert_eq!(api.status.phase, "Failed");
        if init {
            assert!(starts(&h, "app").is_empty());
        }
    } else {
        assert!(
            entry.unstarted && running(&h, "job", name),
            "rule successor {name} spent before Start, unstarted={} phase={} launches={launches:?}",
            entry.unstarted,
            api.status.phase
        );
        assert_eq!(saved.current.phase, Phase::Running);
        assert!(!saved.unstarted);
        let status = status_of(&api, name).expect("published #1");
        assert_eq!(status.restart_count, 1);
        assert!(
            status
                .last_state
                .terminated
                .as_ref()
                .is_some_and(|t| t.exit_code == 137 && t.reason == "Error")
        );
        if init {
            assert!(starts(&h, "app").is_empty());
            h.rt.crash(&container_id(&uid, name, 1), 0);
            wait_until("app after successful retry", LIMIT, || {
                running(&h, "job", "app")
            })
            .await;
            assert!(
                h.op_index("exited setup#1 code=0").expect("exit")
                    < h.op_index("start app#0").expect("app")
            );
        }
        assert!(
            h.api
                .history::<v1::Pod>(NS, "job")
                .iter()
                .all(|p| !matches!(p.status.phase.as_str(), "Succeeded" | "Failed"))
        );
    }
    assert_eq!(
        launches,
        [format!("start {name}#0"), format!("start {name}#1")]
    );
    h.vols.fail_teardowns_of(&uid, false);
    tokio::time::sleep(LIMIT).await;
    assert_eq!(starts(&h, name), launches);
    assert_eq!(
        h.rt.start_requests()
            .iter()
            .filter(|id| **id == entry.current.id)
            .count(),
        1
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r9_2_rule_app_before_create() {
    rule_successor(false, false).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r9_2_rule_init_before_create() {
    rule_successor(true, false).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r9_2_rule_app_lost_reply() {
    rule_successor(false, true).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r9_2_rule_init_lost_reply() {
    rule_successor(true, true).await;
}

async fn never_first(issued: bool) {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut h = on_store(&store).await;
    let mut p = pod("job", vec![container("once")]);
    "Never".clone_into(&mut p.spec.restart_policy);
    arm_cut(&h, "once", issued);
    let uid = h.create_pod(&p).metadata.uid;
    let first = cut(&mut h, &store, &uid, "once", 0, issued).await;
    assert_eq!(first.unstarted, !issued);
    assert!(first.last.is_none() && first.current.attempt == 0);
    assert_eq!(
        PriorCheckpoint::new(Arc::clone(&store)).journal(&uid),
        [first]
    );
    assert_eq!(h.rt.start_requests().len(), usize::from(issued));
    assert!(h.containers_named(&uid, "once").is_empty());
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    h.vols.fail_teardowns_of(&uid, true);
    start_kubelet(&mut h).await;
    tokio::time::sleep(LIMIT).await;
    let saved = read_entry(&store, &uid, "once");
    let api = h.pod("job").expect("job");
    assert!(!h.has_event("ContainerHistoryLost", ""));
    if issued {
        assert!(h.rt.start_requests().is_empty() && h.rt.sandbox_ready(&uid).is_none());
        assert!(saved.current.synthetic && !saved.unstarted);
        assert_eq!(api.status.phase, "Failed");
    } else {
        assert!(
            running(&h, "job", "once"),
            "Never withheld first sandbox, phase={} launches={:?}",
            api.status.phase,
            starts(&h, "once")
        );
        assert_eq!(h.rt.sandbox_ready(&uid), Some(true));
        assert_eq!(starts(&h, "once"), ["start once#0"]);
        assert_eq!(h.rt.start_requests(), [container_id(&uid, "once", 0)]);
        assert_eq!(status_of(&api, "once").expect("once").restart_count, 0);
        assert!(saved.current.phase == Phase::Running && !saved.unstarted && saved.last.is_none());
        assert!(
            h.api
                .history::<v1::Pod>(NS, "job")
                .iter()
                .all(|p| !matches!(p.status.phase.as_str(), "Succeeded" | "Failed"))
        );
    }
    h.vols.fail_teardowns_of(&uid, false);
    tokio::time::sleep(LIMIT).await;
    assert_eq!(h.rt.start_requests().len(), usize::from(!issued));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r9_3_never_first_without_sandbox() {
    never_first(false).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r9_3_never_spent_without_sandbox() {
    never_first(true).await;
}

#[test]
fn f340_r9_4_reopen_after_equal_retry() {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let ckpt = PriorCheckpoint::new(Arc::clone(&store));
    let mut prepared = Entry::first(
        "once",
        Kind::App,
        &Observed {
            id: container_id("job", "once", 0),
            ..Observed::default()
        },
    );
    prepared.unstarted = true;
    let original = std::slice::from_ref(&prepared);
    ckpt.record_journal("job", original).expect("prepare");
    let mut spent = prepared.clone();
    spent.unstarted = false;
    store.fail_after_install(PRIOR_FILE, 0);
    assert!(
        ckpt.record_journal("job", std::slice::from_ref(&spent))
            .is_err()
    );
    assert_eq!(read_entry(&store, "job", "once"), spent);
    assert_eq!(ckpt.journal("job"), original);
    ckpt.record_journal("job", original)
        .expect("repair visible file");
    assert_eq!(
        read_entry(&store, "job", "once"),
        prepared,
        "cached success left spent intent visible"
    );
    // Only a successful rewrite restores the unchanged-write shortcut.
    store.set_fail_writes(true);
    ckpt.record_journal("job", original)
        .expect("synchronized no-op");
}

#[tokio::test(start_paused = true)]
async fn f340_r9_4_remove_only_after_repair() {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut h = on_store(&store).await;
    let mut once = container("once");
    once.restart_policy = Some("Never".to_owned());
    let mut p = pod("job", vec![once]);
    p.spec.restart_policy = "OnFailure".to_owned();
    store.fail_after_install(PRIOR_FILE, 1);
    h.rt.delay_remove_replies(Duration::from_secs(90));
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("late spend failure", LIMIT, || {
        h.has_event("Failed", "injected sync failure after install")
    })
    .await;
    assert!(h.rt.start_requests().is_empty());
    assert!(
        h.containers_named(&uid, "once")
            .iter()
            .any(|x| x.state == ContainerRunState::Created)
    );
    assert!(h.op_index("remove once#0").is_none());
    wait_until("same worker removes Created", LIMIT, || {
        h.op_index("remove once#0").is_some()
    })
    .await;
    assert!(h.containers_named(&uid, "once").is_empty());
    assert_eq!(h.ops_matching("create once#").len(), 1);
    let after_remove = read_entry(&store, &uid, "once");
    assert_eq!(after_remove.current.phase, Phase::Intent);
    assert!(h.rt.start_requests().is_empty());
    // Cut while the remove reply is outstanding. No later write can
    // accidentally repair the installed file on behalf of the first process.
    store.set_fail_writes(true);
    h.kubelet.shutdown().await;
    store.set_fail_writes(false);
    assert_eq!(after_remove, read_entry(&store, &uid, "once"));
    assert!(h.rt.start_requests().is_empty());
    assert!(h.containers_named(&uid, "once").is_empty());
    assert!(
        h.api
            .history::<v1::Pod>(NS, "job")
            .iter()
            .all(|p| status_of(p, "once").is_none_or(|s| s.state.running.is_none()))
    );
    h.rt.delay_remove_replies(Duration::ZERO);
    start_kubelet(&mut h).await;
    tokio::time::sleep(LIMIT).await;
    assert!(
        after_remove.unstarted && running(&h, "job", "once"),
        "cleanup discarded first launch, unstarted={} requests={:?}",
        after_remove.unstarted,
        h.rt.start_requests()
    );
    let active = read_entry(&store, &uid, "once");
    assert!(!active.unstarted && active.current.phase == Phase::Running);
    h.restart_kubelet().await;
    tokio::time::sleep(LIMIT).await;
    assert!(running(&h, "job", "once"));
    assert_eq!(read_entry(&store, &uid, "once"), active);
    assert_eq!(starts(&h, "once"), ["start once#0"]);
    assert_eq!(h.rt.start_requests(), [container_id(&uid, "once", 0)]);
    assert!(
        h.api
            .history::<v1::Pod>(NS, "job")
            .iter()
            .all(|p| !matches!(p.status.phase.as_str(), "Succeeded" | "Failed"))
    );
    h.kubelet.shutdown().await;
}
