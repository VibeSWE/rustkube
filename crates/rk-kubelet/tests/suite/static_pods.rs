//! Static Pods & MirrorPod integration tests (Node E2E PR 6 — all 7 acceptance gates).
//!
//! Covers:
//! 1. Mirror pod creation with `config.hash`, `config.mirror`, `config.source=file`,
//!    single controlling `v1/Node` ownerRef with live Node UID, `generation == 1`,
//!    `status.observedGeneration == 0`.
//! 2. Mirror pod recreation on API force-delete (`grace=0`) and graceful-delete
//!    (`grace=30`) without stopping the running static workload.
//! 3. `MirrorPod (Pod Generation)`: updating `activeDeadlineSeconds`, container
//!    `image`, and `initContainer` `image` recreates the mirror pod with a new
//!    UID, `generation == 1`, `status.observedGeneration == 0`.
//! 4. In-place `O_TRUNC|O_CREATE` writes (including transient truncated/invalid
//!    reads preserving the running static pod) and file remove + identical
//!    recreate (no finished-worker collision, container restarts with
//!    `restartCount == 1`).
//! 5. `MirrorPodWithGracePeriod` (paused tokio time): delete & update keep the
//!    old mirror UID `Running` for 19s+ across a 20s grace period; 300 rapid
//!    edits coalesce into one final generation.
//! 6. `MirrorPod with EnvFiles` (`RestartPolicy: Never`): completed static pod
//!    retains sandbox & logs and resolves `mirror_uid -> static_uid` via
//!    `KubeletPodLookup`.
//! 7. Negative security gates: forged API mirror/static annotations are never
//!    exempt from eviction even with `--pod-manifest-path` enabled; stale status
//!    writes and stale mirror deletions never affect a newer mirror UID.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::eviction::{
    EvictionConfig, Observation, PodUsage, Signal, Summary, SummaryProvider, Threshold,
    ThresholdValue,
};
use rk_kubelet::fake::ContainerScript;
use rk_kubelet::mirror_pod::{
    CONFIG_HASH_ANNOTATION_KEY, CONFIG_MIRROR_ANNOTATION_KEY, CONFIG_SOURCE_ANNOTATION_KEY,
    FILE_SOURCE, delete_mirror_pod, has_node_controller_owner_ref,
};
use rk_kubelet::runtime::ContainerRunState;

use super::harness::{Harness, NODE, NS, config, wait_until};

fn manifest_file(dir: &Path, ns: &str, static_name: &str) -> std::path::PathBuf {
    dir.join(format!("{ns}-{static_name}.yaml"))
}

fn write_trunc_manifest(dir: &Path, ns: &str, static_name: &str, yaml: &str) {
    let path = manifest_file(dir, ns, static_name);
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .expect("open static manifest O_TRUNC|O_CREATE");
    f.write_all(yaml.as_bytes()).expect("write static manifest");
    f.flush().expect("flush");
}

fn simple_static_yaml(ns: &str, name: &str, image: &str, restart: &str) -> String {
    format!(
        "apiVersion: v1\n\
         kind: Pod\n\
         metadata:\n  name: {name}\n  namespace: {ns}\n\
         spec:\n  restartPolicy: {restart}\n  containers:\n  - name: test\n    image: {image}\n"
    )
}

fn assert_valid_mirror_pod(h: &Harness, pod: &v1::Pod) {
    let node = h
        .api
        .get::<v1::Node>("", NODE)
        .expect("registered node in API");
    let ann = pod.metadata.annotations.as_ref().expect("annotations");
    let hash = ann.get(CONFIG_HASH_ANNOTATION_KEY).expect("config.hash");
    let mirror = ann
        .get(CONFIG_MIRROR_ANNOTATION_KEY)
        .expect("config.mirror");
    let source = ann
        .get(CONFIG_SOURCE_ANNOTATION_KEY)
        .expect("config.source");
    assert!(!hash.is_empty());
    assert_eq!(hash, mirror, "config.mirror must equal config.hash");
    assert_eq!(source, FILE_SOURCE, "config.source must be non-API 'file'");
    assert_eq!(pod.spec.node_name, NODE);
    assert!(
        has_node_controller_owner_ref(pod, NODE, &node.metadata.uid),
        "mirror pod must have single controlling v1/Node ownerRef matching live Node UID: {:?}",
        pod.metadata.owner_references
    );
}

/// Gates 1 & 2: mirror creation invariants + recreate on force-delete (`0s`)
/// and graceful-delete (`30s`) without killing the running static workload.
#[tokio::test(start_paused = true)]
async fn mirror_pod_creation_and_recreate_on_force_and_graceful_api_delete() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = config();
    cfg.static_pod_path = Some(dir.path().to_path_buf());
    let h = Harness::start_with(cfg).await;

    let static_name = "static-basic";
    let mirror_name = format!("{static_name}-{NODE}");
    write_trunc_manifest(
        dir.path(),
        NS,
        static_name,
        &simple_static_yaml(NS, static_name, "registry.local/nginx:1", "Always"),
    );

    wait_until("mirror pod running", Duration::from_secs(10), || {
        h.pod(&mirror_name)
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;

    let m1 = h.pod(&mirror_name).expect("mirror pod");
    assert_valid_mirror_pod(&h, &m1);
    assert_eq!(m1.metadata.generation, 1);
    assert_eq!(m1.status.observed_generation, 0);
    let uid1 = m1.metadata.uid.clone();
    let cid1 = m1
        .status
        .container_statuses
        .first()
        .expect("cs")
        .container_id
        .clone();
    assert!(!cid1.is_empty());
    // Exactly one worker runs for this static pod (no duplicate API worker for mirror pod).
    assert_eq!(h.kubelet.worker_count(), 1);

    // 1. Force delete mirror pod (`gracePeriodSeconds = 0`).
    h.api
        .delete::<v1::Pod>(NS, &mirror_name, Some(0))
        .expect("force delete mirror");
    wait_until(
        "mirror pod recreated after force delete",
        Duration::from_secs(10),
        || {
            h.pod(&mirror_name)
                .is_some_and(|p| p.metadata.uid != uid1 && p.status.phase == "Running")
        },
    )
    .await;
    let m2 = h.pod(&mirror_name).expect("recreated mirror");
    assert_valid_mirror_pod(&h, &m2);
    let uid2 = m2.metadata.uid.clone();
    assert_eq!(
        m2.status
            .container_statuses
            .first()
            .expect("cs")
            .container_id,
        cid1,
        "force-deleting mirror pod must NOT restart the underlying static container"
    );

    // 2. Graceful delete mirror pod (`gracePeriodSeconds = 30`).
    h.api
        .delete::<v1::Pod>(NS, &mirror_name, Some(30))
        .expect("graceful delete mirror");
    wait_until(
        "mirror pod recreated after graceful delete",
        Duration::from_secs(10),
        || {
            h.pod(&mirror_name).is_some_and(|p| {
                p.metadata.uid != uid2
                    && p.metadata.deletion_timestamp.is_none()
                    && p.status.phase == "Running"
            })
        },
    )
    .await;
    let m3 = h.pod(&mirror_name).expect("recreated mirror 3");
    assert_valid_mirror_pod(&h, &m3);
    assert_eq!(
        m3.status
            .container_statuses
            .first()
            .expect("cs")
            .container_id,
        cid1,
        "gracefully deleting mirror pod must NOT restart the underlying static container"
    );
    assert_eq!(h.kubelet.worker_count(), 1);

    // 3. Removing manifest deletes mirror pod cleanly.
    std::fs::remove_file(manifest_file(dir.path(), NS, static_name)).expect("remove manifest");
    wait_until("mirror pod disappears", Duration::from_secs(15), || {
        h.pod(&mirror_name).is_none()
    })
    .await;
    h.kubelet.shutdown().await;
}

/// Gate 3 (`MirrorPod (Pod Generation)`): updating `activeDeadlineSeconds`,
/// container image, and initContainer image recreates the mirror pod with a
/// new UID, `metadata.generation == 1`, and `status.observedGeneration == 0`.
#[tokio::test(start_paused = true)]
async fn mirror_pod_generation_updates_for_deadline_image_and_init_container() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = config();
    cfg.static_pod_path = Some(dir.path().to_path_buf());
    let h = Harness::start_with(cfg).await;

    let static_name = "static-gen";
    let mirror_name = format!("{static_name}-{NODE}");
    write_trunc_manifest(
        dir.path(),
        NS,
        static_name,
        &simple_static_yaml(NS, static_name, "registry.local/nginx:1", "Always"),
    );
    wait_until("initial mirror running", Duration::from_secs(10), || {
        h.pod(&mirror_name)
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let uid0 = h.pod(&mirror_name).expect("m0").metadata.uid;

    // 1. Update `activeDeadlineSeconds`.
    let yaml_deadline = format!(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {static_name}\n  namespace: {NS}\n\
         spec:\n  activeDeadlineSeconds: 3000\n  restartPolicy: Always\n  containers:\n  - name: test\n    image: registry.local/pause:1\n"
    );
    write_trunc_manifest(dir.path(), NS, static_name, &yaml_deadline);
    wait_until(
        "mirror recreated on activeDeadlineSeconds",
        Duration::from_secs(15),
        || {
            h.pod(&mirror_name)
                .is_some_and(|p| p.metadata.uid != uid0 && p.status.phase == "Running")
        },
    )
    .await;
    let m1 = h.pod(&mirror_name).expect("m1");
    assert_eq!(m1.metadata.generation, 1);
    assert_eq!(m1.status.observed_generation, 0);
    assert_eq!(m1.spec.active_deadline_seconds, Some(3000));
    let uid1 = m1.metadata.uid;

    // 2. Update container image.
    write_trunc_manifest(
        dir.path(),
        NS,
        static_name,
        &simple_static_yaml(NS, static_name, "registry.local/pause:2", "Always"),
    );
    wait_until(
        "mirror recreated on image update",
        Duration::from_secs(15),
        || {
            h.pod(&mirror_name)
                .is_some_and(|p| p.metadata.uid != uid1 && p.status.phase == "Running")
        },
    )
    .await;
    let m2 = h.pod(&mirror_name).expect("m2");
    assert_eq!(m2.metadata.generation, 1);
    assert_eq!(m2.status.observed_generation, 0);
    assert_eq!(
        m2.spec.containers.as_deref().expect("c")[0].image,
        "registry.local/pause:2"
    );
    let uid2 = m2.metadata.uid;

    // 3. Update initContainer image.
    h.rt.script(
        "init-test",
        ContainerScript::exits_after(Duration::from_millis(10), 0),
    );
    let yaml_init = format!(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {static_name}\n  namespace: {NS}\n\
         spec:\n  restartPolicy: Always\n  initContainers:\n  - name: init-test\n    image: registry.local/init:1\n  containers:\n  - name: test\n    image: registry.local/pause:2\n"
    );
    write_trunc_manifest(dir.path(), NS, static_name, &yaml_init);
    wait_until(
        "mirror recreated on initContainer update",
        Duration::from_secs(15),
        || {
            h.pod(&mirror_name)
                .is_some_and(|p| p.metadata.uid != uid2 && p.status.phase == "Running")
        },
    )
    .await;
    let m3 = h.pod(&mirror_name).expect("m3");
    assert_eq!(m3.metadata.generation, 1);
    assert_eq!(m3.status.observed_generation, 0);
    assert_eq!(m3.spec.init_containers[0].image, "registry.local/init:1");
    h.kubelet.shutdown().await;
}

/// Gate 4: `O_TRUNC|O_CREATE` transient partial/invalid writes keep the static
/// pod alive; removing the file and immediately recreating an identical file
/// restarts the container with `restartCount == 1` (no finished-worker cache collision).
#[tokio::test(start_paused = true)]
async fn truncated_write_preserves_pod_and_remove_recreate_identical_restarts_with_count_1() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = config();
    cfg.static_pod_path = Some(dir.path().to_path_buf());
    let h = Harness::start_with(cfg).await;

    let static_name = "static-recreate";
    let mirror_name = format!("{static_name}-{NODE}");
    let yaml = simple_static_yaml(NS, static_name, "registry.local/nginx:1", "Always");
    write_trunc_manifest(dir.path(), NS, static_name, &yaml);

    wait_until("mirror running", Duration::from_secs(10), || {
        h.pod(&mirror_name)
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let orig_cid = h.pod(&mirror_name).expect("m").status.container_statuses[0]
        .container_id
        .clone();

    // Simulate a truncated / empty file mid `O_TRUNC|O_CREATE` write: running pod stays alive!
    write_trunc_manifest(dir.path(), NS, static_name, "");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let during_trunc = h
        .pod(&mirror_name)
        .expect("mirror must stay alive during truncation");
    assert_eq!(during_trunc.status.phase, "Running");
    assert_eq!(
        during_trunc.status.container_statuses[0].container_id,
        orig_cid
    );

    // Complete the write with valid YAML -> still no disruption.
    write_trunc_manifest(dir.path(), NS, static_name, &yaml);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        h.pod(&mirror_name).expect("m").status.container_statuses[0].container_id,
        orig_cid
    );

    // Now remove the file and immediately recreate it with identical content!
    std::fs::remove_file(manifest_file(dir.path(), NS, static_name)).expect("remove");
    write_trunc_manifest(dir.path(), NS, static_name, &yaml);

    wait_until(
        "mirror pod restarted with restartCount == 1",
        Duration::from_secs(15),
        || {
            h.pod(&mirror_name).is_some_and(|p| {
                p.status.phase == "Running"
                    && p.status
                        .container_statuses
                        .first()
                        .is_some_and(|c| c.state.running.is_some() && c.restart_count == 1)
            })
        },
    )
    .await;

    // Remove cleanly and confirm mirror pod disappears.
    std::fs::remove_file(manifest_file(dir.path(), NS, static_name)).expect("remove final");
    wait_until("mirror gone", Duration::from_secs(15), || {
        h.pod(&mirror_name).is_none()
    })
    .await;
    h.kubelet.shutdown().await;
}

/// Gate 5 (`MirrorPodWithGracePeriod`, paused time):
/// * Deleting a static pod with 20s grace keeps the old mirror UID `Running` for 19s+
///   before deleting it once teardown finishes.
/// * Updating a static pod with 20s grace keeps the old mirror UID `Running` for 19s+
///   before replacing it.
/// * 300 rapid edits at 100ms intervals coalesce cleanly and converge to the final image.
#[tokio::test(start_paused = true)]
async fn mirror_pod_grace_period_delete_update_and_300_rapid_edits() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = config();
    cfg.static_pod_path = Some(dir.path().to_path_buf());
    let h = Harness::start_with(cfg).await;

    // Container ignores SIGTERM (exactly like upstream's `trap _term SIGTERM; sleep 100`).
    h.rt.script("m-test", ContainerScript::default().ignoring_sigterm());

    let grace_yaml = |name: &str| {
        format!(
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {name}\n  namespace: {NS}\n\
             spec:\n  terminationGracePeriodSeconds: 20\n  containers:\n  - name: m-test\n    image: registry.local/busybox:1\n"
        )
    };

    // --- Part A: Graceful delete keeps old mirror Running for 19s+ ---
    let del_name = "grace-del";
    let del_mirror = format!("{del_name}-{NODE}");
    write_trunc_manifest(dir.path(), NS, del_name, &grace_yaml(del_name));
    wait_until("grace-del running", Duration::from_secs(10), || {
        h.pod(&del_mirror)
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let del_uid = h.pod(&del_mirror).expect("del mirror").metadata.uid;
    std::fs::remove_file(manifest_file(dir.path(), NS, del_name)).expect("remove grace-del");

    for step in 0..19 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let cur = h
            .pod(&del_mirror)
            .unwrap_or_else(|| panic!("mirror disappeared early at {step}s"));
        assert_eq!(cur.metadata.uid, del_uid, "mirror UID changed at {step}s");
        assert_eq!(
            cur.status.phase, "Running",
            "mirror left Running early at {step}s"
        );
    }
    wait_until(
        "grace-del mirror disappears after 20s grace",
        Duration::from_secs(10),
        || h.pod(&del_mirror).is_none(),
    )
    .await;

    // --- Part B: Graceful update keeps old mirror Running for 19s+, then replaces ---
    let upd_name = "grace-upd";
    let upd_mirror = format!("{upd_name}-{NODE}");
    write_trunc_manifest(dir.path(), NS, upd_name, &grace_yaml(upd_name));
    wait_until("grace-upd running", Duration::from_secs(10), || {
        h.pod(&upd_mirror)
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let upd_uid = h.pod(&upd_mirror).expect("upd mirror").metadata.uid;
    write_trunc_manifest(
        dir.path(),
        NS,
        upd_name,
        &simple_static_yaml(NS, upd_name, "registry.local/pause:final", "Always"),
    );

    for step in 0..19 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let cur = h
            .pod(&upd_mirror)
            .unwrap_or_else(|| panic!("update mirror disappeared early at {step}s"));
        assert_eq!(cur.metadata.uid, upd_uid, "mirror UID changed at {step}s");
        assert_eq!(cur.status.phase, "Running", "mirror not Running at {step}s");
    }
    wait_until(
        "grace-upd replaced after grace",
        Duration::from_secs(15),
        || {
            h.pod(&upd_mirror).is_some_and(|p| {
                p.metadata.uid != upd_uid
                    && p.status.phase == "Running"
                    && p.spec.containers.as_deref().is_some_and(|c| {
                        c.first()
                            .is_some_and(|ct| ct.image == "registry.local/pause:final")
                    })
            })
        },
    )
    .await;
    std::fs::remove_file(manifest_file(dir.path(), NS, upd_name)).expect("cleanup upd");
    wait_until("upd gone", Duration::from_secs(15), || {
        h.pod(&upd_mirror).is_none()
    })
    .await;

    // --- Part C: 300 rapid edits at 100ms intervals coalesce cleanly ---
    let rapid_name = "grace-rapid";
    let rapid_mirror = format!("{rapid_name}-{NODE}");
    write_trunc_manifest(dir.path(), NS, rapid_name, &grace_yaml(rapid_name));
    wait_until("rapid initial running", Duration::from_secs(10), || {
        h.pod(&rapid_mirror)
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let rapid_uid0 = h.pod(&rapid_mirror).expect("rapid0").metadata.uid;

    for i in 0..300 {
        let img = format!("registry.local/image-{i}:v1");
        write_trunc_manifest(
            dir.path(),
            NS,
            rapid_name,
            &simple_static_yaml(NS, rapid_name, &img, "Always"),
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Never allow overlapping workers for the same static pod!
        assert!(
            h.kubelet.worker_count() <= 1,
            "overlapping workers during rapid edit {i}: {}",
            h.kubelet.worker_count()
        );
    }
    write_trunc_manifest(
        dir.path(),
        NS,
        rapid_name,
        &simple_static_yaml(NS, rapid_name, "registry.local/pause:300", "Always"),
    );
    wait_until(
        "rapid edits converge to final pause image",
        Duration::from_secs(30),
        || {
            h.pod(&rapid_mirror).is_some_and(|p| {
                p.metadata.uid != rapid_uid0
                    && p.status.phase == "Running"
                    && p.spec.containers.as_deref().is_some_and(|c| {
                        c.first()
                            .is_some_and(|ct| ct.image == "registry.local/pause:300")
                    })
            })
        },
    )
    .await;
    assert_eq!(h.kubelet.worker_count(), 1);
    h.kubelet.shutdown().await;
}

/// Gate 6: completed `RestartPolicy: Never` static pod retains its stopped
/// sandbox and exposes `mirror_uid -> static_uid` via `KubeletPodLookup` so
/// log streaming reads the static pod's logs by mirror pod UID.
#[tokio::test(start_paused = true)]
async fn completed_static_pod_retains_logs_and_resolves_mirror_uid_to_static_uid() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = config();
    cfg.static_pod_path = Some(dir.path().to_path_buf());
    let h = Harness::start_with(cfg).await;

    h.rt.script(
        "setup-envfile",
        ContainerScript::exits_after(Duration::from_millis(20), 0),
    );
    h.rt.script(
        "use-envfile",
        ContainerScript::exits_after(Duration::from_millis(20), 0),
    );

    let static_name = "static-envfiles";
    let mirror_name = format!("{static_name}-{NODE}");
    let yaml = format!(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {static_name}\n  namespace: {NS}\n\
         spec:\n  restartPolicy: Never\n  initContainers:\n  - name: setup-envfile\n    image: registry.local/busybox:1\n  containers:\n  - name: use-envfile\n    image: registry.local/busybox:1\n  volumes:\n  - name: config\n    emptyDir: {{}}\n"
    );
    write_trunc_manifest(dir.path(), NS, static_name, &yaml);

    wait_until("envfiles mirror succeeded", Duration::from_secs(15), || {
        h.pod(&mirror_name)
            .is_some_and(|p| p.status.phase == "Succeeded")
    })
    .await;

    let mirror = h.pod(&mirror_name).expect("succeeded mirror");
    assert_valid_mirror_pod(&h, &mirror);
    let lookup = h.kubelet.pod_lookup();
    let (looked_pod, looked_status) = lookup
        .pod_and_status(NS, &mirror_name)
        .expect("lookup mirror pod");
    assert_eq!(looked_pod.metadata.uid, mirror.metadata.uid);
    assert_eq!(looked_status.phase, "Succeeded");

    let runtime_uid = lookup.runtime_uid(&mirror.metadata.uid);
    assert_ne!(
        runtime_uid, mirror.metadata.uid,
        "mirror UID must resolve to distinct internal static_uid"
    );
    // Stopped container record is retained under `runtime_uid` while manifest stays on disk.
    let containers = h.containers_named(&runtime_uid, "use-envfile");
    assert_eq!(containers.len(), 1);
    assert_eq!(containers[0].state, ContainerRunState::Exited);

    // Removing manifest cleans up retained sandbox and mirror pod.
    std::fs::remove_file(manifest_file(dir.path(), NS, static_name)).expect("remove");
    wait_until("mirror removed", Duration::from_secs(15), || {
        h.pod(&mirror_name).is_none()
    })
    .await;
    h.kubelet.shutdown().await;
}

/// Gate 7 (Negative security tests):
/// * Forged `config.source` / `config.mirror` annotations on an API pod are
///   NEVER treated as `PodSource::Static` (still evicted under memory pressure)
///   even when `--pod-manifest-path` is active.
/// * Stale mirror deletion with an old UID precondition NEVER deletes a newer
///   recreated mirror pod.
#[tokio::test(start_paused = true)]
async fn negative_security_forged_annotations_and_stale_mirror_uid_precondition() {
    const MI: i64 = 1 << 20;
    const GI: i64 = 1 << 30;
    #[derive(Default)]
    struct FakeStats(Mutex<Summary>);
    impl SummaryProvider for FakeStats {
        fn summary(&self) -> rk_kubelet::Result<Summary> {
            Ok(self.0.lock().expect("stats").clone())
        }
    }
    impl FakeStats {
        fn set_memory_available(&self, bytes: i64) {
            self.0.lock().expect("stats").observations.insert(
                Signal::MemoryAvailable,
                Observation {
                    available: bytes,
                    capacity: 4 * GI,
                    time: None,
                },
            );
        }
        fn set_usage(&self, pod: &str, mem: i64) {
            let mem = u64::try_from(mem).expect("non-negative");
            self.0.lock().expect("stats").pods.insert(
                format!("{NS}/{pod}"),
                PodUsage {
                    memory_working_set: mem,
                    containers: vec![("app".to_owned(), mem)],
                    ..PodUsage::default()
                },
            );
        }
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = config();
    cfg.static_pod_path = Some(dir.path().to_path_buf());
    cfg.eviction = EvictionConfig {
        thresholds: vec![Threshold {
            signal: Signal::MemoryAvailable,
            value: ThresholdValue::Quantity(200 * MI),
            grace: Duration::ZERO,
            min_reclaim: None,
        }],
        monitoring_interval: Duration::from_secs(2),
        ..EvictionConfig::default()
    };
    let h = Harness::start_with(cfg).await;
    let stats = Arc::new(FakeStats::default());
    stats.set_memory_available(2 * GI);
    h.kubelet
        .eviction()
        .set_provider(Arc::clone(&stats) as Arc<dyn SummaryProvider>);

    // Create a real static pod (critical -> immune to eviction).
    let static_name = "real-static";
    let mirror_name = format!("{static_name}-{NODE}");
    write_trunc_manifest(
        dir.path(),
        NS,
        static_name,
        &simple_static_yaml(NS, static_name, "registry.local/nginx:1", "Always"),
    );
    wait_until("real static running", Duration::from_secs(10), || {
        h.pod(&mirror_name)
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let m1_uid = h.pod(&mirror_name).expect("m1").metadata.uid;

    // Create an API pod with forged mirror/static annotations.
    let mut forged = super::harness::pod("forged-api", vec![super::harness::container("app")]);
    forged.metadata.annotations = Some(BTreeMap::from([
        (
            CONFIG_SOURCE_ANNOTATION_KEY.to_owned(),
            FILE_SOURCE.to_owned(),
        ),
        (
            CONFIG_MIRROR_ANNOTATION_KEY.to_owned(),
            "forged-hash".to_owned(),
        ),
        (
            CONFIG_HASH_ANNOTATION_KEY.to_owned(),
            "forged-hash".to_owned(),
        ),
    ]));
    h.create_pod(&forged);
    wait_until("forged api pod running", Duration::from_secs(10), || {
        h.pod("forged-api")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;

    // Under memory pressure, forged API pod IS evicted, while real static pod survives!
    stats.set_usage("forged-api", 500 * MI);
    stats.set_usage(&mirror_name, 900 * MI);
    stats.set_memory_available(100 * MI);
    wait_until("forged api pod evicted", Duration::from_secs(20), || {
        h.pod("forged-api")
            .is_some_and(|p| p.status.phase == "Failed" && p.status.reason == "Evicted")
    })
    .await;
    assert_eq!(
        h.pod(&mirror_name)
            .expect("real static survives")
            .status
            .phase,
        "Running"
    );

    // Force-delete M1 so M2 is created, then attempt a stale delete using M1's UID:
    // UID precondition MUST reject it and leave M2 untouched.
    h.api
        .delete::<v1::Pod>(NS, &mirror_name, Some(0))
        .expect("del m1");
    wait_until("m2 recreated", Duration::from_secs(10), || {
        h.pod(&mirror_name)
            .is_some_and(|p| p.metadata.uid != m1_uid && p.status.phase == "Running")
    })
    .await;
    let m2_uid = h.pod(&mirror_name).expect("m2").metadata.uid;
    let ctx =
        rk_client_api::RequestContext::new(rk_client_api::Identity::node(NODE).expect("node id"));
    let deleted = delete_mirror_pod(&h.api, &ctx, NS, &mirror_name, &m1_uid)
        .await
        .expect("stale delete returns Ok(false) on UID conflict");
    assert!(!deleted, "stale UID precondition must NOT delete M2");
    assert_eq!(
        h.pod(&mirror_name).expect("m2 still exists").metadata.uid,
        m2_uid
    );

    // A stale StatusManager write targeting the old mirror UID (from an old
    // generation) MUST return `Gone` and NEVER overwrite M2's live status!
    let stale_sm = rk_kubelet::status::StatusManager::new(Arc::new(h.api.clone()), ctx);
    let mut stale_pod = h.pod(&mirror_name).expect("m2");
    stale_pod.metadata.uid = m1_uid.clone();
    let mut forged_status = stale_pod.status.clone();
    forged_status.phase = "Failed".to_owned();
    forged_status.reason = "StaleGeneration".to_owned();
    let write = stale_sm
        .sync(&stale_pod, &forged_status)
        .await
        .expect("stale sync");
    assert_eq!(write, rk_kubelet::status::StatusWrite::Gone);
    assert_eq!(
        h.pod(&mirror_name).expect("m2 intact").status.phase,
        "Running",
        "stale status write from old mirror UID must never overwrite M2"
    );
    h.kubelet.shutdown().await;
}

/// Upstream `[sig-node] MirrorPod when kubelet restarts should not change
/// container status [NodeConformance] [Serial]`: restarting the kubelet while
/// the container runtime keeps running MUST adopt the surviving static pod
/// sandbox and live mirror pod without restarting the container or flipping
/// `phase`, `started`, or `ready` on any watch event.
#[tokio::test(start_paused = true)]
async fn mirror_pod_restart_preserves_container_status_with_probes() {
    use rk_client_api::{
        ClientWatchEvent, NamespaceScope, RequestContext, RkClient as _, WatchOptions,
        WatchStream as _,
    };
    use rk_kubelet::api::PodObj;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = config();
    cfg.static_pod_path = Some(dir.path().to_path_buf());
    let mut h = Harness::start_with(cfg).await;

    let static_name = "static-restart-probes";
    let mirror_name = format!("{static_name}-{NODE}");
    let yaml = format!(
        "apiVersion: v1\n\
         kind: Pod\n\
         metadata:\n  name: {static_name}\n  namespace: {NS}\n\
         spec:\n  containers:\n  - name: container\n    image: registry.local/busybox:1\n\
             command: [\"sleep\", \"3600\"]\n\
             startupProbe:\n      exec:\n        command: [\"/bin/true\"]\n      initialDelaySeconds: 1\n      periodSeconds: 1\n\
             readinessProbe:\n      exec:\n        command: [\"/bin/true\"]\n      initialDelaySeconds: 1\n      periodSeconds: 1\n"
    );
    write_trunc_manifest(dir.path(), NS, static_name, &yaml);

    wait_until(
        "mirror pod ready before restart",
        Duration::from_secs(20),
        || {
            h.pod(&mirror_name).is_some_and(|p| {
                p.status.phase == "Running"
                    && p.status.container_statuses.iter().any(|cs| {
                        cs.name == "container"
                            && cs.restart_count == 0
                            && cs.started == Some(true)
                            && cs.ready
                            && !cs.container_id.is_empty()
                    })
            })
        },
    )
    .await;

    let before = h.pod(&mirror_name).expect("mirror pod before restart");
    let before_uid = before.metadata.uid.clone();
    let before_cid = before.status.container_statuses[0].container_id.clone();
    let before_rv = before.metadata.resource_version.clone();

    let api = h.api.clone();
    let watch_name = mirror_name.clone();
    let violations: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let violations_w = Arc::clone(&violations);
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    let watcher = tokio::spawn(async move {
        let ctx = RequestContext::new(rk_client_api::Identity::node(NODE).expect("id"));
        let opts = WatchOptions {
            resource_version: before_rv,
            ..WatchOptions::default()
        };
        let mut stream = api
            .watch_typed::<PodObj>(&ctx, NamespaceScope::namespaced(NS), &opts)
            .await
            .expect("watch pods");
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                ev = stream.next_event() => {
                    let Some(ev) = ev else { break };
                    if let Ok(ClientWatchEvent::Modified(p)) = ev {
                        if p.metadata.name != watch_name {
                            continue;
                        }
                        if p.status.phase != "Running" {
                            violations_w
                                .lock()
                                .expect("v")
                                .push(format!("phase={}", p.status.phase));
                        }
                        for cs in &p.status.container_statuses {
                            if cs.restart_count > 0 {
                                violations_w
                                    .lock()
                                    .expect("v")
                                    .push(format!("restart_count={}", cs.restart_count));
                            }
                            if cs.started != Some(true) {
                                violations_w
                                    .lock()
                                    .expect("v")
                                    .push(format!("started={:?}", cs.started));
                            }
                            if !cs.ready {
                                violations_w.lock().expect("v").push("ready=false".to_owned());
                            }
                        }
                    }
                }
            }
        }
    });

    // Restart kubelet while runtime & API stay up.
    h.restart_kubelet().await;
    tokio::time::advance(Duration::from_secs(10)).await;
    tokio::task::yield_now().await;

    let _sent = stop_tx.send(());
    watcher.await.expect("watcher join");

    let recorded = violations.lock().expect("v").clone();
    assert!(
        recorded.is_empty(),
        "kubelet restart changed mirror pod container status: {recorded:?}"
    );

    let after = h.pod(&mirror_name).expect("mirror pod after restart");
    assert_eq!(
        after.metadata.uid, before_uid,
        "mirror pod UID must survive restart"
    );
    assert_eq!(after.status.phase, "Running");
    assert_eq!(after.status.container_statuses.len(), 1);
    let cs = &after.status.container_statuses[0];
    assert_eq!(
        cs.container_id, before_cid,
        "container must be adopted, not recreated"
    );
    assert_eq!(cs.restart_count, 0);
    assert_eq!(cs.started, Some(true));
    assert!(cs.ready);

    h.kubelet.shutdown().await;
}

/// Upstream `[sig-node] MirrorPod when recreating a static pod it should launch
/// successfully even if it temporarily failed termination due to volume failing
/// to unmount [NodeConformance] [Serial] [Slow]`:
/// * Static pod's runtime/volume UID equals `kubernetes.io/config.hash` (so
///   host volume directories live at `<pods_dir>/<hash>/volumes/`).
/// * While volume teardown fails after manifest deletion, the pod volume stays
///   retained under `hash` and retries until unmount succeeds.
/// * Once unmount succeeds and the volume + mirror pod are cleaned up,
///   recreating the identical manifest (same `config.hash`) launches cleanly
///   and reaches `Running` without colliding with `Shared::finished`.
#[tokio::test(start_paused = true)]
async fn static_pod_uses_config_hash_uid_and_recreates_after_transient_unmount_failure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = config();
    cfg.static_pod_path = Some(dir.path().to_path_buf());
    let h = Harness::start_with(cfg).await;

    let static_name = "static-pod-nfs-test";
    let mirror_name = format!("{static_name}-{NODE}");
    let yaml = format!(
        "apiVersion: v1\n\
         kind: Pod\n\
         metadata:\n  name: {static_name}\n  namespace: {NS}\n\
         spec:\n  restartPolicy: Never\n  containers:\n  - name: pod-nfs-vol\n    image: registry.local/busybox:1\n\
             volumeMounts:\n    - name: nfs-vol\n      mountPath: /mnt\n\
           volumes:\n  - name: nfs-vol\n    nfs:\n      server: 10.244.0.2\n      path: /\n      readOnly: false\n"
    );
    write_trunc_manifest(dir.path(), NS, static_name, &yaml);

    wait_until(
        "initial nfs mirror pod running",
        Duration::from_secs(10),
        || {
            h.pod(&mirror_name)
                .is_some_and(|p| p.status.phase == "Running")
        },
    )
    .await;

    let m1 = h.pod(&mirror_name).expect("initial mirror pod");
    assert_valid_mirror_pod(&h, &m1);
    let hash = m1
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(CONFIG_HASH_ANNOTATION_KEY))
        .expect("config.hash")
        .clone();
    assert_eq!(
        h.kubelet.pod_lookup().runtime_uid(&m1.metadata.uid),
        hash,
        "static pod runtime UID must match kubernetes.io/config.hash"
    );
    assert!(
        h.vols.plans(&hash).is_some(),
        "pod volumes must be keyed under config.hash ({hash})"
    );

    // Block volume teardown (simulating unreachable NFS server), then delete manifest.
    h.vols.fail_teardowns_of(&hash, true);
    std::fs::remove_file(manifest_file(dir.path(), NS, static_name)).expect("delete manifest");

    // For 30s of virtual time while unmount fails, the volume stays active and
    // FailedUnmount events are emitted without losing the static pod's cleanup state.
    for _ in 0..6 {
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(
            h.vols.plans(&hash).is_some(),
            "pod volume must remain while teardown fails"
        );
    }
    assert!(
        h.has_event("FailedUnmount", "volume teardown failed"),
        "expected FailedUnmount event while volume teardown fails"
    );

    // Unblock volume teardown (simulating NFS server restart): volume and mirror pod clean up.
    h.vols.fail_teardowns_of(&hash, false);
    wait_until(
        "volume torn down and mirror pod deleted",
        Duration::from_secs(60),
        || h.vols.plans(&hash).is_none() && h.pod(&mirror_name).is_none(),
    )
    .await;
    assert!(
        h.vols.teardowns().contains(&hash),
        "teardown must have completed for config.hash {hash}"
    );

    // Recreate the exact same manifest (identical config.hash) and verify it runs.
    write_trunc_manifest(dir.path(), NS, static_name, &yaml);
    wait_until(
        "recreated nfs mirror pod running",
        Duration::from_secs(15),
        || {
            h.pod(&mirror_name)
                .is_some_and(|p| p.metadata.uid != m1.metadata.uid && p.status.phase == "Running")
        },
    )
    .await;
    let m2 = h.pod(&mirror_name).expect("recreated mirror pod");
    assert_valid_mirror_pod(&h, &m2);
    assert_eq!(
        h.kubelet.pod_lookup().runtime_uid(&m2.metadata.uid),
        hash,
        "recreated static pod must reuse config.hash as runtime UID"
    );
    assert!(
        h.vols.plans(&hash).is_some(),
        "recreated static pod volumes must be mounted under config.hash"
    );

    // Clean up.
    std::fs::remove_file(manifest_file(dir.path(), NS, static_name)).expect("final delete");
    wait_until("final mirror pod deleted", Duration::from_secs(15), || {
        h.pod(&mirror_name).is_none() && h.vols.plans(&hash).is_none()
    })
    .await;
    h.kubelet.shutdown().await;
}

/// Upstream `mirror_pod_grace_period_test.go:158-300`: a static pod deleted
/// while the runtime cannot stop its containers counts as an orphan that is
/// terminating and keeps its mirror pod, until the runtime is back.
#[tokio::test(start_paused = true)]
async fn a_static_pod_deleted_in_a_runtime_outage_keeps_its_mirror() {
    use rk_metrics::{PodCounts, PodLifecycle};

    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = config();
    cfg.static_pod_path = Some(dir.path().to_path_buf());
    let h = Harness::start_with(cfg).await;
    let mirror_name = format!("outage-{NODE}");
    write_trunc_manifest(
        dir.path(),
        NS,
        "outage",
        &simple_static_yaml(NS, "outage", "registry.local/nginx:1", "Always"),
    );
    wait_until("mirror running", Duration::from_secs(10), || {
        h.pod(&mirror_name)
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let mut running = PodCounts::default();
    running.add(true, false, PodLifecycle::Sync);
    running.mirror = 1;
    assert_eq!(h.kubelet.pod_counts(), running);

    // Every stop fails until the outage is over.
    h.rt.fail_stops("test", u32::MAX);
    std::fs::remove_file(manifest_file(dir.path(), NS, "outage")).expect("remove manifest");
    let mut orphan = PodCounts::default();
    orphan.add(true, true, PodLifecycle::Terminating);
    orphan.mirror = 1;
    wait_until("orphan terminating", Duration::from_secs(30), || {
        h.kubelet.pod_counts() == orphan
    })
    .await;
    for _ in 0..19 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(h.kubelet.pod_counts(), orphan);
        assert_eq!(h.pod(&mirror_name).expect("mirror").status.phase, "Running");
    }

    h.rt.fail_stops("test", 0);
    wait_until("mirror gone", Duration::from_secs(120), || {
        h.pod(&mirror_name).is_none() && h.kubelet.pod_counts() == PodCounts::default()
    })
    .await;
    h.kubelet.shutdown().await;
}

/// Upstream `[sig-node] MirrorPod ... when the static pod has init container
/// should be ready after init container is removed and kubelet restarts
/// [NodeConformance]`: the restarted kubelet cannot see the init container any
/// more, so the mirror says that its completion was inferred, and nothing in
/// the pod runs again. Until the restart the observed exit stands.
#[tokio::test(start_paused = true)]
async fn a_removed_init_container_of_a_static_pod_is_inferred_after_a_restart() {
    const INFERRED: &str = "Unable to get init container status";
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = config();
    cfg.static_pod_path = Some(dir.path().to_path_buf());
    let mut h = Harness::start_with(cfg).await;
    h.rt.script(
        "init",
        ContainerScript::exits_after(Duration::from_millis(10), 0),
    );
    let mirror_name = format!("static-init-{NODE}");
    let manifest = format!(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: static-init\n  namespace: {NS}\n\
         spec:\n  initContainers:\n  - name: init\n    image: registry.local/busybox:1\n\
         \x20 containers:\n  - name: main\n    image: registry.local/pause:1\n"
    );
    write_trunc_manifest(dir.path(), NS, "static-init", &manifest);
    wait_until("mirror running", Duration::from_secs(20), || {
        h.pod(&mirror_name)
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let before = h.pod(&mirror_name).expect("mirror");
    let exit = before.status.init_container_statuses[0]
        .state
        .terminated
        .clone()
        .expect("init exited");
    assert_eq!((exit.exit_code, exit.reason.as_str()), (0, "Completed"));
    assert!(!exit.container_id.is_empty());
    let main_id = before.status.container_statuses[0].container_id.clone();
    let created = h.ops_matching("create_container").len();

    let init_id =
        h.rt.containers()
            .into_iter()
            .find(|c| c.name == "init")
            .expect("init container")
            .id;
    rk_kubelet::runtime::PodRuntime::remove_container(&*h.rt, &init_id)
        .await
        .expect("remove init");
    tokio::time::sleep(Duration::from_secs(30)).await;
    let kept = h.pod(&mirror_name).expect("mirror");
    assert_eq!(
        kept.status.init_container_statuses[0]
            .state
            .terminated
            .as_ref(),
        Some(&exit)
    );

    h.restart_kubelet().await;
    let inferred = || {
        h.pod(&mirror_name).is_some_and(|p| {
            p.status.init_container_statuses[0]
                .state
                .terminated
                .as_ref()
                .is_some_and(|t| {
                    t.exit_code == 0 && t.reason == "Completed" && t.message.contains(INFERRED)
                })
        })
    };
    wait_until("completion inferred", Duration::from_secs(60), inferred).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(inferred(), "the inferred completion stays");
    let after = h.pod(&mirror_name).expect("mirror");
    assert_eq!(after.metadata.uid, before.metadata.uid);
    assert_eq!(after.status.phase, "Running");
    assert_eq!(after.status.container_statuses[0].container_id, main_id);
    assert_eq!(h.ops_matching("create_container").len(), created);
    h.kubelet.shutdown().await;
}
