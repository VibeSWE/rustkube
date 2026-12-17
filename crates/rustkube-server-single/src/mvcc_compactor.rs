//! Periodic MVCC compactor task for the server's store.

use std::io::{self, Write as _};
use std::sync::Arc;

use rk_apiserver::{CompactionConfig, CompactionEvent, CompactionMetrics, PeriodicCompactor};
use rk_informer::ShutdownSignal;
use tokio::task::JoinHandle;

/// Spawns the periodic time-based MVCC compactor over `store` (generic over any
/// [`rk_store_api::KvStore`]; planning follows its durable/replicated floor),
/// recording latency into `etcd_request_duration_seconds{operation="compact"}`
/// and logging completed/failed runs to stderr. The task stops on `shutdown` and
/// is joined with the other background tasks before the store closes.
pub(crate) fn spawn_compactor<S: rk_store_api::KvStore>(
    store: S,
    config: CompactionConfig,
    metrics: Arc<CompactionMetrics>,
    mut shutdown: ShutdownSignal,
) -> JoinHandle<()> {
    let compactor = PeriodicCompactor::new(store, config)
        .with_metrics(metrics)
        .with_observer(|event| match event {
            CompactionEvent::Compacted {
                target,
                floor,
                duration,
            } => {
                rk_metrics::global().etcd().observe_request(
                    rk_metrics::EtcdOp::Compact,
                    "",
                    "",
                    *duration,
                );
                let mut stderr = io::stderr().lock();
                let _ignored = writeln!(
                    stderr,
                    "info: mvcc compaction completed: target={target} floor={floor} elapsed_ms={}",
                    duration.as_millis()
                );
            }
            CompactionEvent::Failed {
                target,
                error,
                duration,
            } => {
                rk_metrics::global().etcd().observe_request(
                    rk_metrics::EtcdOp::Compact,
                    "",
                    "",
                    *duration,
                );
                let mut stderr = io::stderr().lock();
                let _ignored = writeln!(
                    stderr,
                    "warning: mvcc compaction failed: target={target} err={error} elapsed_ms={}",
                    duration.as_millis()
                );
            }
        });
    tokio::spawn(async move {
        let _stats = Box::pin(compactor.run_until(shutdown.cancelled())).await;
    })
}
