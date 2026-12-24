//! Upstream v1.38 `InPlacePodVerticalScalingMemoryBackedVolumes` (e2e
//! `test/e2e/common/node/pod_resize.go`, `TestComputePodActionsForPodResize`
//! volume cases): memory-backed `emptyDir`s follow an in-place resize, and
//! the resize conditions tell which generation they are about.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_api_meta::Quantity;
use rk_kubelet::checkpoint::CheckpointDir;

use crate::harness::{Harness, NS, condition, config, container, pod, status_of, wait_until};

const MI: u64 = 1 << 20;

fn q(s: &str) -> Quantity {
    Quantity::parse(s).expect("quantity")
}

fn memory_volume(name: &str, limit: Option<&str>) -> v1::Volume {
    v1::Volume {
        name: name.to_owned(),
        volume_source: v1::VolumeSource {
            empty_dir: Some(Box::new(v1::EmptyDirVolumeSource {
                medium: "Memory".to_owned(),
                size_limit: limit.map(q),
                ..v1::EmptyDirVolumeSource::default()
            })),
            ..v1::VolumeSource::default()
        },
    }
}

fn with_memory(mut c: v1::Container, limit: &str) -> v1::Container {
    let memory = Some(BTreeMap::from([("memory".to_owned(), q(limit))]));
    c.resources.requests.clone_from(&memory);
    c.resources.limits = memory;
    c
}

fn update(h: &Harness, name: &str, f: impl FnOnce(&mut v1::PodSpec)) -> v1::Pod {
    let mut p = h.pod(name).expect("pod");
    f(&mut p.spec);
    p.metadata.generation += 1;
    h.api.force_update(&p).expect("update")
}

fn cond(h: &Harness, ty: &str) -> Option<v1::PodCondition> {
    let p = h.pod("web")?;
    p.status.conditions.into_iter().find(|c| c.type_ == ty)
}

fn sized(h: &Harness, name: &str, mi: u64) -> bool {
    h.vols.resizes().last() == Some(&(name.to_owned(), mi * MI))
}

async fn start(limit: Option<&str>, container_memory: &str) -> Harness {
    let mut cfg = config();
    // A restarted kubelet finds the allocations of the one before it.
    cfg.checkpoints = Some(Arc::new(CheckpointDir::in_memory()));
    let h = Harness::start_with(cfg).await;
    let c = with_memory(container("c1"), container_memory);
    let mut p = pod("web", vec![c]);
    p.spec.volumes = vec![memory_volume("cache", limit)];
    h.create_pod(&p);
    wait_until("ready", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
    })
    .await;
    h
}

/// The volume follows its own `sizeLimit` and the pod's memory limit, the
/// container is never restarted, and a removed limit falls back to the pod's.
#[tokio::test(start_paused = true)]
async fn a_memory_volume_follows_the_resize_in_place() {
    let h = start(Some("10Mi"), "100Mi").await;
    assert!(sized(&h, "cache", 10), "{:?}", h.vols.resizes());
    assert!(!h.has_event("ResizeStarted", ""), "mounting is no resize");

    let set = |limit: Option<&str>| {
        let v = memory_volume("cache", limit);
        update(&h, "web", |s| s.volumes = vec![v])
    };
    for (limit, mi) in [(Some("40Mi"), 40), (Some("20Mi"), 20), (None, 100)] {
        let p = set(limit);
        wait_until("volume resized", Duration::from_secs(30), || {
            sized(&h, "cache", mi)
        })
        .await;
        let done = format!("\"generation\":{}}}", p.metadata.generation);
        wait_until("completed", Duration::from_secs(30), || {
            h.has_event("ResizeCompleted", &done) && cond(&h, "PodResizeInProgress").is_none()
        })
        .await;
        assert!(h.has_event("ResizeStarted", &done));
    }

    // The pod's memory limit caps the volume.
    update(&h, "web", |s| {
        let cs = s.containers.iter_mut().flatten();
        cs.for_each(|c| *c = with_memory(c.clone(), "60Mi"));
    });
    wait_until("capped by the pod", Duration::from_secs(30), || {
        sized(&h, "cache", 60)
    })
    .await;
    let p = h.pod("web").unwrap();
    assert_eq!(status_of(&p, "c1").unwrap().restart_count, 0);
    assert!(h.op_index("stop c1#0").is_none());
    h.kubelet.shutdown().await;
}

/// A volume holding more than the new limit: `PodResizeInProgress` / `Error`
/// for the generation being actuated, nothing else is actuated, and it
/// completes once the volume can shrink.
#[tokio::test(start_paused = true)]
async fn a_volume_that_cannot_shrink_is_an_error_of_that_generation() {
    let h = start(Some("40Mi"), "100Mi").await;
    h.vols.fail_resize_of(Some("cache"));
    let p = update(&h, "web", |s| {
        s.volumes = vec![memory_volume("cache", Some("5Mi"))];
        let cs = s.containers.iter_mut().flatten();
        cs.for_each(|c| *c = with_memory(c.clone(), "80Mi"));
    });
    let generation = p.metadata.generation;
    wait_until("error", Duration::from_secs(30), || {
        cond(&h, "PodResizeInProgress").is_some_and(|c| c.reason == "Error")
    })
    .await;
    let c = cond(&h, "PodResizeInProgress").unwrap();
    assert_eq!(c.observed_generation, generation);
    assert!(
        c.message.starts_with("failed to resize volume cache: "),
        "{}",
        c.message
    );
    assert!(h.ops_matching("update c1#0").is_empty(), "volumes go first");

    // A newer change that the kubelet has nothing to actuate for keeps the
    // condition about the resize it still works on.
    let newer = update(&h, "web", |s| s.active_deadline_seconds = Some(86_400));
    assert!(newer.metadata.generation > generation);
    wait_until("newer spec observed", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| p.status.observed_generation == newer.metadata.generation)
    })
    .await;
    let c = cond(&h, "PodResizeInProgress").unwrap();
    assert_eq!(
        (c.reason.as_str(), c.observed_generation),
        ("Error", generation)
    );

    h.vols.fail_resize_of(None);
    wait_until("completed", Duration::from_secs(120), || {
        cond(&h, "PodResizeInProgress").is_none() && sized(&h, "cache", 5)
    })
    .await;
    assert!(!h.ops_matching("update c1#0").is_empty());
    h.kubelet.shutdown().await;
}

/// A restarted kubelet reports the resize it finds pending without a second
/// event, still knows the allocated volume limit, and drops the pending
/// resize of a pod that is being deleted.
#[tokio::test(start_paused = true)]
async fn a_pending_volume_resize_survives_a_kubelet_restart() {
    let mut h = start(Some("10Mi"), "100Mi").await;
    let p = update(&h, "web", |s| {
        s.volumes = vec![memory_volume("cache", Some("30Mi"))];
        let cs = s.containers.iter_mut().flatten();
        cs.for_each(|c| *c = with_memory(c.clone(), "1Pi"));
    });
    let deferred = |h: &Harness| {
        cond(h, "PodResizePending").is_some_and(|c| {
            c.reason == "Deferred" && c.observed_generation == p.metadata.generation
        })
    };
    wait_until("deferred", Duration::from_secs(30), || deferred(&h)).await;
    let events = |h: &Harness| {
        let mut n = 0;
        for e in h.events().iter().filter(|e| e.reason == "ResizeDeferred") {
            n += e.count.max(1);
        }
        n
    };
    assert_eq!(events(&h), 1);
    assert!(
        sized(&h, "cache", 10),
        "not allocated: {:?}",
        h.vols.resizes()
    );

    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(deferred(&h));
    assert_eq!(events(&h), 1, "reported once");
    assert!(sized(&h, "cache", 10), "{:?}", h.vols.resizes());

    h.api
        .delete::<v1::Pod>(NS, "web", Some(30))
        .expect("delete");
    wait_until("no pending resize", Duration::from_secs(60), || {
        cond(&h, "PodResizePending").is_none()
    })
    .await;
    assert_eq!(h.kubelet.allocation().pending_resize_count(), 0);
    h.kubelet.shutdown().await;
}
