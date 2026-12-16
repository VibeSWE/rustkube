//! Pod-burst start latency: "not ready yet" pods retry on a short bounded
//! back-off (never the 10 s `POD_RESYNC` / sandbox back-off), independent
//! pods start concurrently, and idle or persistently broken pods add no
//! extra wake-ups.

use std::time::Duration;

use rk_api_core::core_v1 as v1;
use tokio::time::Instant;

use crate::harness::{Harness, NS, container, pod, wait_until};

fn config_map(name: &str) -> v1::ConfigMap {
    let mut cm = v1::ConfigMap::default();
    name.clone_into(&mut cm.metadata.name);
    NS.clone_into(&mut cm.metadata.namespace);
    cm.data = Some(std::iter::once(("k".to_owned(), "v".to_owned())).collect());
    cm
}

/// A pod mounting ConfigMap `cm` (as a volume).
fn cm_pod(name: &str, cm: &str) -> v1::Pod {
    let mut c = container("app");
    c.volume_mounts = vec![v1::VolumeMount {
        name: "config".to_owned(),
        mount_path: "/etc/app".to_owned(),
        ..v1::VolumeMount::default()
    }];
    let mut p = pod(name, vec![c]);
    p.spec.volumes = vec![v1::Volume {
        name: "config".to_owned(),
        volume_source: v1::VolumeSource {
            config_map: Some(Box::new(v1::ConfigMapVolumeSource {
                local_object_reference: v1::LocalObjectReference {
                    name: cm.to_owned(),
                },
                ..v1::ConfigMapVolumeSource::default()
            })),
            ..v1::VolumeSource::default()
        },
    }];
    p
}

fn running(h: &Harness, name: &str) -> bool {
    h.pod(name).is_some_and(|p| p.status.phase == "Running")
}

/// Mount attempts reported so far. The kubelet's `EventCorrelator` folds
/// repeats into one Event's `count` (upstream client-go), so attempts are
/// the summed counts, not the number of Event objects.
fn failed_mounts(h: &Harness, needle: &str) -> usize {
    h.events()
        .iter()
        .filter(|e| e.reason == "FailedMount" && e.message.contains(needle))
        .map(|e| usize::try_from(e.count.max(1)).unwrap_or(1))
        .sum()
}

/// A pod whose volume source is not ready yet (its ConfigMap appears late)
/// is retried on the short not-ready back-off and runs well under a second
/// after the dependency appears — not after the 10 s sandbox back-off /
/// `POD_RESYNC` it used to sleep for.
#[tokio::test(start_paused = true)]
async fn not_ready_volume_is_retried_well_under_pod_resync() {
    let h = Harness::start().await;
    h.create_pod(&cm_pod("late", "late-config"));
    wait_until("FailedMount", Duration::from_secs(10), || {
        failed_mounts(&h, "late-config") > 0
    })
    .await;
    assert!(!running(&h, "late"));

    let ready_at = Instant::now();
    h.api.create(&config_map("late-config")).expect("cm");
    wait_until("running", Duration::from_secs(30), || running(&h, "late")).await;
    let took = ready_at.elapsed();
    assert!(
        took < Duration::from_secs(2),
        "a not-ready pod reaches Running promptly once ready, not after the \
         10 s resync ({took:?})"
    );
    h.kubelet.shutdown().await;
}

/// A persistently not-ready pod is retried fast only for a bounded number
/// of attempts and then falls back to the regular (10 s, doubling) back-off:
/// no event / API spam and no busy loop.
#[tokio::test(start_paused = true)]
async fn persistently_not_ready_pod_backs_off_after_the_fast_retries() {
    let h = Harness::start().await;
    h.create_pod(&cm_pod("never", "never-config"));
    tokio::time::sleep(Duration::from_secs(20)).await;
    let fast = failed_mounts(&h, "never-config");
    assert!(
        fast >= 15,
        "fast not-ready retries in the first 20 s ({fast} attempts)"
    );
    tokio::time::sleep(Duration::from_secs(100)).await;
    let total = failed_mounts(&h, "never-config");
    assert!(
        total <= 30,
        "bounded retries once the fast phase is spent ({total} attempts in 120 s)"
    );
    assert!(!running(&h, "never"));
    h.kubelet.shutdown().await;
}

/// Independent pods start concurrently: a burst of `N` pods whose sandbox
/// launch takes `D` each completes in about `D`, never `N × D` (the start
/// path holds no node-wide serialization point), with every sandbox
/// creation in flight at once.
#[tokio::test(start_paused = true)]
async fn independent_pods_start_concurrently() {
    const N: u32 = 16;
    const D: Duration = Duration::from_millis(500);
    let h = Harness::start().await;
    h.rt.delay_sandbox_creates(D);
    let names: Vec<String> = (0..N).map(|i| format!("burst-{i}")).collect();
    let t0 = Instant::now();
    for name in &names {
        h.create_pod(&pod(name, vec![container("app")]));
    }
    wait_until("burst running", Duration::from_secs(60), || {
        names.iter().all(|n| running(&h, n))
    })
    .await;
    let took = t0.elapsed();
    assert!(
        took < D * N / 4,
        "{N} pods with a {D:?} sandbox launch each started in {took:?} (serialized: {:?})",
        D * N
    );
    let overlap = h.rt.max_concurrent_sandbox_creates();
    assert!(
        overlap >= usize::try_from(N / 2).unwrap_or(usize::MAX),
        "sandbox creations overlap ({overlap} of {N} in flight at once)"
    );
    h.kubelet.shutdown().await;
}

/// An idle kubelet (a Running pod, nothing pending) never keeps the fast
/// not-ready retry armed: its worker wakes about once per `POD_RESYNC`
/// (each sync lists the pod's containers), far below ADR-024's `< 6/s`.
#[tokio::test(start_paused = true)]
async fn idle_running_pod_adds_no_extra_wakeups() {
    let h = Harness::start().await;
    h.create_pod(&pod("idle", vec![container("app")]));
    wait_until("running", Duration::from_secs(10), || running(&h, "idle")).await;
    // Let the start-up syncs (status, probes) settle.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let before = h.rt.list_calls();
    tokio::time::sleep(Duration::from_secs(60)).await;
    let wakes = h.rt.list_calls() - before;
    assert!(
        wakes < 60,
        "an idle pod wakes on the resync, not on a 100 ms retry ({wakes} \
         container listings in 60 s)"
    );
    assert!(running(&h, "idle"));
    h.kubelet.shutdown().await;
}
