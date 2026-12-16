//! F-340 r11. Separate current work from stale evidence across process
//! restarts, failed write acknowledgements and runtime loss.
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::checkpoint::CheckpointDir;
use rk_kubelet::container_journal::{Entry, Kind, Observed, Phase};
use rk_kubelet::fake::{ContainerScript, FakeRuntime};
use rk_kubelet::prior_checkpoint::{PRIOR_FILE, PriorCheckpoint};
use rk_kubelet::runtime::{ContainerInfo, PodRuntime, container_id};

use super::f340_r6::{on_store, running, start_kubelet, starts};
use super::f340_r8::read_entry;
use super::f340_r10::{arm_cut, cut};
use crate::harness::{Harness, NS, container, pod, status_of, wait_until};
use crate::regressions_r5::set_image;

const LIMIT: Duration = Duration::from_secs(120);
const NEW_IMAGE: &str = "registry.local/app:2.0";

fn once(name: &str) -> v1::Container {
    let mut c = container(name);
    c.restart_policy = Some("Never".to_owned());
    c
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Marker {
    SameWorker,
    Adoption,
    Sibling,
    Owed,
}

async fn image_marker(mode: Marker) {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut h = on_store(&store).await;
    let mut side = container("side");
    side.restart_policy = Some("Always".to_owned());
    let mut apps = vec![once("app")];
    if mode == Marker::Sibling {
        apps.push(once("other"));
    }
    let mut p = pod("web", apps);
    "OnFailure".clone_into(&mut p.spec.restart_policy);
    p.spec.init_containers = vec![side];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("first image running", LIMIT, || {
        running(&h, "web", "app")
            && running(&h, "web", "side")
            && (mode != Marker::Sibling || running(&h, "web", "other"))
    })
    .await;
    let original = h.pod("web").expect("first");
    let old = status_of(&original, "app").expect("app");
    assert_eq!(old.image, "registry.local/app:1.0");
    let id = container_id(&uid, "app", 1);
    if mode == Marker::Owed {
        h.images.fail_pulls(NEW_IMAGE, u32::MAX);
    } else {
        arm_cut(&h, "app", true);
    }
    set_image(&h, false, NEW_IMAGE);
    if mode == Marker::Owed {
        wait_until("pull refused", LIMIT, || {
            h.images.pulls().iter().any(|i| i == NEW_IMAGE)
        })
        .await;
        h.restart_kubelet().await;
        tokio::time::sleep(LIMIT).await;
        let owed = read_entry(&store, &uid, "app");
        assert!(owed.forced && owed.replace && owed.current.attempt == 0);
        assert!(running(&h, "web", "side") && h.op_index("stop side#").is_none());
        assert_eq!(starts(&h, "app"), ["start app#0"]);
        h.images.fail_pulls(NEW_IMAGE, 0);
        wait_until("replacement runs", Duration::from_secs(600), || {
            running(&h, "web", "app") && starts(&h, "app").len() == 2
        })
        .await;
        assert_eq!(
            h.rt.container_config(&id).expect("new").image.image,
            NEW_IMAGE
        );
        assert!(
            h.api
                .history::<v1::Pod>(NS, "web")
                .iter()
                .all(|p| !matches!(p.status.phase.as_str(), "Failed" | "Succeeded"))
        );
        h.kubelet.shutdown().await;
        return;
    }
    wait_until("issued replacement and failed listing", LIMIT, || {
        h.op_index("start_reply_lost app#1").is_some() && h.rt.list_containers_failures() > 0
    })
    .await;
    assert_eq!(
        h.rt.container_config(&id).expect("new").image.image,
        NEW_IMAGE
    );
    let spent = read_entry(&store, &uid, "app");
    assert_eq!(spent.current.id, id);
    assert_eq!(spent.current.phase, Phase::Intent);
    assert!(!spent.unstarted && !spent.replace && !spent.forced);
    assert!(
        spent
            .last
            .as_ref()
            .is_some_and(|a| a.attempt == 0 && a.exit.as_ref().is_some_and(|x| x.code == 143))
    );
    if mode == Marker::Adoption {
        h.kubelet.shutdown().await;
        let mut stale = h.pod("web").expect("web");
        stale.status = original.status.clone();
        let retained = h
            .api
            .force_update_status(&stale)
            .expect("retain old publication");
        assert_eq!(status_of(&retained, "app"), Some(old));
    }
    h.rt.remove_container(&id)
        .await
        .expect("lose only successor");
    let records = h.containers_named(&uid, "app");
    assert_eq!(records.len(), 1);
    assert!(
        records
            .iter()
            .any(|x| x.attempt == 0 && x.exit.as_ref().is_some_and(|e| e.code == 143))
    );
    assert_eq!(h.rt.sandbox_ready(&uid), Some(true));
    assert!(
        h.containers_named(&uid, "side")
            .iter()
            .any(ContainerInfo::is_running)
    );
    assert_eq!(starts(&h, "app"), ["start app#0", "start app#1"]);
    let requests = h.rt.start_requests();
    let before = h.api.history::<v1::Pod>(NS, "web").len();
    h.vols.fail_teardowns_of(&uid, true);
    h.rt.fail_list_containers(0);
    if mode == Marker::Adoption {
        start_kubelet(&mut h).await;
    }
    tokio::time::sleep(LIMIT).await;
    let saved = read_entry(&store, &uid, "app");
    assert!(
        saved.current.synthetic
            && saved.current.id == id
            && !saved.forced
            && !saved.replace
            && !saved.unstarted
    );
    assert_eq!(saved.last, spent.last);
    if mode == Marker::Sibling {
        assert!(running(&h, "web", "other") && running(&h, "web", "side"));
        assert!(h.op_index("stop side#").is_none());
        h.rt.crash(&container_id(&uid, "other", 0), 0);
        tokio::time::sleep(LIMIT).await;
    }
    assert_eq!(h.rt.start_requests(), requests);
    assert_eq!(
        h.pod("web").expect("web").status.phase,
        "Failed",
        "stale image marker blocked completion {mode:?}"
    );
    assert!(h.op_index("stop side#0").is_some());
    assert!(
        !h.containers_named(&uid, "side")
            .iter()
            .any(ContainerInfo::is_running)
    );
    let history = h.api.history::<v1::Pod>(NS, "web");
    assert!(history.len() > before);
    for p in history.iter().skip(before) {
        assert_ne!(p.status.phase, "Succeeded");
        let s = status_of(p, "app").expect("real predecessor");
        assert_eq!(s.container_id, old.container_id);
        assert!(
            s.state
                .terminated
                .as_ref()
                .is_some_and(|x| x.exit_code == 143)
        );
    }
    h.vols.fail_teardowns_of(&uid, false);
    wait_until("journal released", LIMIT, || {
        PriorCheckpoint::new(Arc::clone(&store))
            .journal(&uid)
            .is_empty()
    })
    .await;
    assert_eq!(h.rt.start_requests(), requests);
    assert_eq!(h.pod("web").expect("web").status.phase, "Failed");
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r10_1_image_marker_same_worker() {
    image_marker(Marker::SameWorker).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r10_1_image_marker_adoption() {
    image_marker(Marker::Adoption).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r10_1_image_marker_live_sibling() {
    image_marker(Marker::Sibling).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r10_1_current_replacement_owed() {
    image_marker(Marker::Owed).await;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Debugger {
    Local,
    Refused,
    Issued,
    Higher,
}

async fn refused_debugger(h: &mut Harness, store: &Arc<CheckpointDir>, uid: &str) -> Entry {
    let id = container_id(uid, "debugger", 1);
    h.rt.fail_starts("debugger", 1);
    h.rt.fail_removals(&id, 1);
    h.rt.outage_on_failed_removal();
    start_kubelet(h).await;
    wait_until("failed debugger removal", LIMIT, || {
        h.op_index("remove_failed ").is_some()
    })
    .await;
    h.kubelet.shutdown().await;
    assert_eq!(h.rt.start_requests(), [id]);
    assert!(starts(h, "debugger").is_empty());
    let entry = durable_entry(store, uid, "debugger");
    assert_eq!(entry.current.phase, Phase::Intent);
    entry
}

#[tokio::test(start_paused = true)]
async fn f340_r10_2_confirmed_refusal_preserves_chain_before_removal() {
    renumber(Debugger::Refused).await;
}

async fn renumber(mode: Debugger) {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut h = on_store(&store).await;
    let mut p = pod("job", vec![container("app")]);
    "Never".clone_into(&mut p.spec.restart_policy);
    let image = "registry.local/app:1.0";
    h.images.fail_pulls(image, u32::MAX);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("app blocked", LIMIT, || {
        h.images.pulls().iter().any(|i| i == image)
    })
    .await;
    arm_cut(&h, "debugger", false);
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
    h.api.force_update(&p).expect("targetless debugger");
    let first = cut(&mut h, &store, &uid, "debugger", 0, false).await;
    assert!(first.unstarted && first.last.is_none() && h.rt.start_requests().is_empty());
    let issued = mode == Debugger::Issued;
    let second = if mode == Debugger::Refused {
        refused_debugger(&mut h, &store, &uid).await
    } else {
        arm_cut(&h, "debugger", issued);
        start_kubelet(&mut h).await;
        let entry = cut(&mut h, &store, &uid, "debugger", 1, issued).await;
        assert_eq!(h.rt.start_requests().len(), usize::from(issued));
        assert!(h.rt.containers().is_empty());
        entry
    };
    assert!(second.last.is_none() && second.current.attempt == 1);
    assert_eq!(second.unstarted, !issued);
    assert_eq!(second.first_chain, !issued);
    assert_eq!(
        PriorCheckpoint::new(Arc::clone(&store)).journal(&uid),
        [second]
    );
    if mode == Debugger::Higher {
        // Same number and unstarted bit without the local transition.
        let mut external = Entry::first(
            "debugger",
            Kind::Ephemeral,
            &Observed {
                attempt: 1,
                id: container_id(&uid, "debugger", 1),
                ..Observed::default()
            },
        );
        external.unstarted = true;
        PriorCheckpoint::new(Arc::clone(&store))
            .record_journal(&uid, &[external])
            .expect("higher intent");
    }
    h.images.fail_pulls(image, 0);
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    start_kubelet(&mut h).await;
    tokio::time::sleep(LIMIT).await;
    assert!(!h.has_event("ContainerHistoryLost", ""));
    let current = h.pod("job").expect("job");
    if matches!(mode, Debugger::Local | Debugger::Refused) {
        assert_eq!(
            h.rt.sandbox_ready(&uid),
            Some(true),
            "unissued debugger renumbering withheld sandbox, phase={} requests={:?}",
            current.status.phase,
            h.rt.start_requests()
        );
        assert_eq!(starts(&h, "debugger"), ["start debugger#2"]);
        assert_eq!(starts(&h, "app"), ["start app#0"]);
        assert_eq!(h.rt.start_requests().len(), 2);
        assert!(running(&h, "job", "app"));
        assert!(
            current
                .status
                .ephemeral_container_statuses
                .iter()
                .any(|s| s.name == "debugger" && s.restart_count == 2 && s.state.running.is_some())
        );
        let saved = read_entry(&store, &uid, "debugger");
        assert!(!saved.unstarted && saved.current.phase == Phase::Running);
        assert!(
            h.api
                .history::<v1::Pod>(NS, "job")
                .iter()
                .all(|p| !matches!(p.status.phase.as_str(), "Failed" | "Succeeded"))
        );
        h.restart_kubelet().await;
        tokio::time::sleep(LIMIT).await;
        assert_eq!(h.rt.start_requests().len(), 2);
    } else {
        assert!(h.rt.start_requests().is_empty());
        assert_eq!(h.rt.sandbox_ready(&uid), None);
        let saved = read_entry(&store, &uid, "debugger");
        assert_eq!(saved.current.synthetic, issued);
    }
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r10_2_local_debugger_preparations() {
    renumber(Debugger::Local).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r10_2_issued_debugger_stays_spent() {
    renumber(Debugger::Issued).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r10_2_higher_unstarted_is_not_proof() {
    renumber(Debugger::Higher).await;
}

pub(super) fn durable_entry(store: &CheckpointDir, uid: &str, name: &str) -> Entry {
    let snapshot = Arc::new(CheckpointDir::in_memory_fresh());
    let body = store
        .synchronized_body(PRIOR_FILE)
        .expect("synchronized history");
    snapshot
        .store_synced(PRIOR_FILE, &body)
        .expect("independent snapshot");
    read_entry(&snapshot, uid, name)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadPath {
    Open,
    Reread,
    BeforeRepair,
}

fn repair(path: ReadPath) {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let writer = PriorCheckpoint::new(Arc::clone(&store));
    let spent = Entry::first(
        "once",
        Kind::App,
        &Observed {
            id: container_id("job", "once", 0),
            ..Observed::default()
        },
    );
    writer
        .record_journal("job", std::slice::from_ref(&spent))
        .expect("spent");
    let mut prepared = spent.clone();
    prepared.unstarted = true;
    let proof = std::slice::from_ref(&prepared);
    store.fail_after_install(PRIOR_FILE, 0);
    assert!(writer.record_journal("job", proof).is_err());
    drop(writer);
    assert_eq!(read_entry(&store, "job", "once"), prepared);
    assert_eq!(durable_entry(&store, "job", "once"), spent);
    if path == ReadPath::BeforeRepair {
        store.discard_unsynced_memory();
        assert_eq!(read_entry(&store, "job", "once"), spent);
        return;
    }
    store.fail_writes_of(PRIOR_FILE, 0);
    if path == ReadPath::Reread {
        store.fail_reads_of(PRIOR_FILE, 1);
    }
    let reader = PriorCheckpoint::new(Arc::clone(&store));
    assert_eq!(reader.blocked(), path == ReadPath::Reread);
    let result = reader.record_journal("job", proof);
    assert!(!reader.blocked());
    assert_eq!(reader.journal("job"), proof);
    assert_eq!(durable_entry(&store, "job", "once"), spent);
    assert!(
        result.is_err(),
        "equal {path:?} acknowledged unsynchronized repair"
    );
    store.fail_writes_of(PRIOR_FILE, u32::MAX);
    reader
        .record_journal("job", proof)
        .expect("first synchronized acknowledgement");
    assert_eq!(durable_entry(&store, "job", "once"), prepared);
    store.fail_writes_of(PRIOR_FILE, 0);
    reader
        .record_journal("job", proof)
        .expect("steady-state no-op");
    drop(reader);
    store.discard_unsynced_memory();
    assert_eq!(read_entry(&store, "job", "once"), prepared);
}

#[test]
fn f340_r10_3_loaded_repair_needs_sync() {
    repair(ReadPath::Open);
}

#[test]
fn f340_r10_3_reread_repair_needs_sync() {
    repair(ReadPath::Reread);
}

#[test]
fn f340_r10_3_cut_before_repair_restores_spend() {
    repair(ReadPath::BeforeRepair);
}

fn published(h: &Harness) -> bool {
    h.api.history::<v1::Pod>(NS, "job").iter().any(|p| {
        status_of(p, "done").is_some_and(|s| {
            s.state
                .terminated
                .as_ref()
                .is_some_and(|t| t.exit_code == 0)
        })
    })
}

async fn visible_exit(blocked: bool) {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut h = on_store(&store).await;
    let mut p = pod("job", vec![container("done"), container("wait")]);
    "OnFailure".clone_into(&mut p.spec.restart_policy);
    h.images.fail_pulls("registry.local/wait:1.0", u32::MAX);
    h.rt.script(
        "done",
        ContainerScript::exits_after(Duration::from_secs(3600), 0),
    );
    h.rt.exit_after_start_replies("done", 1);
    // Write preparation and spend, install the exit without synchronizing
    // it and prevent any retry until after the first process exits.
    store.fail_after_install(PRIOR_FILE, 2);
    store.fail_writes_of(PRIOR_FILE, 3);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("real exit installed", LIMIT, || {
        h.op_index("exited done#0 code=0").is_some()
            && PriorCheckpoint::new(Arc::clone(&store))
                .journal(&uid)
                .iter()
                .any(|e| e.current.phase == Phase::Exited)
    })
    .await;
    h.kubelet.shutdown().await;
    assert_eq!(starts(&h, "done"), ["start done#0"]);
    assert!(starts(&h, "wait").is_empty());
    assert_eq!(h.rt.sandbox_ready(&uid), Some(true));
    assert!(!published(&h));
    let visible = read_entry(&store, &uid, "done");
    assert!(
        visible.current.exit.as_ref().is_some_and(|x| x.code == 0) && !visible.current.synthetic
    );
    let spent = durable_entry(&store, &uid, "done");
    assert!(
        !spent.unstarted && spent.current.phase == Phase::Intent && spent.current.exit.is_none()
    );
    if !blocked {
        store.fail_writes_of(PRIOR_FILE, u32::MAX);
    }
    start_kubelet(&mut h).await;
    if blocked {
        tokio::time::sleep(LIMIT).await;
        assert_eq!(durable_entry(&store, &uid, "done"), spent);
        assert!(
            h.containers_named(&uid, "done")
                .iter()
                .any(|c| c.exit.as_ref().is_some_and(|x| x.code == 0))
        );
        assert!(!published(&h), "reopened worker published exit before sync");
        store.fail_writes_of(PRIOR_FILE, u32::MAX);
    }
    wait_until("completion acknowledged", Duration::from_secs(300), || {
        published(&h)
    })
    .await;
    assert_eq!(h.rt.start_requests(), [container_id(&uid, "done", 0)]);
    assert!(!matches!(
        h.pod("job").expect("job").status.phase.as_str(),
        "Succeeded" | "Failed"
    ));
    let acknowledged = durable_entry(&store, &uid, "done");
    store.set_fail_writes(true);
    h.kubelet.shutdown().await;
    store.set_fail_writes(false);
    store.discard_unsynced_memory();
    assert_eq!(read_entry(&store, &uid, "done"), acknowledged);
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    h.images.fail_pulls("registry.local/wait:1.0", 0);
    start_kubelet(&mut h).await;
    wait_until("sibling recovered", LIMIT, || running(&h, "job", "wait")).await;
    tokio::time::sleep(LIMIT).await;
    assert!(
        starts(&h, "done").is_empty(),
        "acknowledged completion replayed after modeled cut, durable={:?} starts={:?}",
        acknowledged.current.phase,
        starts(&h, "done")
    );
    assert_eq!(acknowledged, visible);
    assert_eq!(starts(&h, "wait"), ["start wait#0"]);
    assert_eq!(h.rt.start_requests(), [container_id(&uid, "wait", 0)]);
    assert!(!h.has_event("ContainerHistoryLost", ""));
    let current = h.pod("job").expect("job");
    assert!(status_of(&current, "done").is_some_and(|s| {
        s.restart_count == 0
            && s.state
                .terminated
                .as_ref()
                .is_some_and(|t| t.exit_code == 0)
    }));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r10_3_reopened_exit_waits_for_sync() {
    visible_exit(true).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r10_3_acknowledged_exit_survives_cut() {
    visible_exit(false).await;
}
