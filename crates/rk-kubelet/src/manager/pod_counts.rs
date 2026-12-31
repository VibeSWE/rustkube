//! The `kubelet_working_pods` family.

use super::*;

/// Counts the workers for `kubelet_working_pods` and its siblings.
pub(super) fn pod_counts<E: KubeletEnv>(sh: &Shared<E>) -> rk_metrics::PodCounts {
    use rk_metrics::PodLifecycle;
    let mut counts = rk_metrics::PodCounts::default();
    let stages = sh.registry.stages();
    for (uid, tx) in &*lock(&sh.senders) {
        let lifecycle = match stages.get(uid) {
            // A worker is registered right after its sender.
            None | Some(WorkerStage::Gated | WorkerStage::Syncing) => PodLifecycle::Sync,
            Some(WorkerStage::Terminating) => PodLifecycle::Terminating,
            Some(WorkerStage::Stopped | WorkerStage::Retained) => PodLifecycle::Terminated,
            Some(WorkerStage::Terminated) => continue,
        };
        let update = tx.borrow();
        let is_static = update.source != crate::eviction::PodSource::Api;
        counts.add(is_static, update.removed, lifecycle);
    }
    counts.mirror = i64::try_from(sh.mirrors.mirror_count()).unwrap_or(i64::MAX);
    counts
}

/// Publishes [`pod_counts`] after every change of the workers, and at least
/// every ten seconds (a mirror pod can come and go without one).
pub(super) async fn pod_count_loop<E: KubeletEnv>(sh: Arc<Shared<E>>) {
    // Changes come in bursts; one pass answers for all of them.
    pub(super) const SETTLE: std::time::Duration = std::time::Duration::from_millis(200);
    pub(super) const REFRESH: std::time::Duration = std::time::Duration::from_secs(10);
    let mut shutdown = sh.shutdown.clone();
    while !*shutdown.borrow() {
        let publish = || {
            rk_metrics::global()
                .kubelet()
                .set_pod_counts(&pod_counts(&sh));
        };
        tokio::select! {
            () = sh.registry.read_then_wait_change(publish) => {}
            () = tokio::time::sleep(REFRESH) => continue,
            _ = shutdown.changed() => return,
        }
        tokio::time::sleep(SETTLE).await;
    }
}
