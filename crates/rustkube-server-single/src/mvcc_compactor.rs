//! Periodic MVCC compactor task and WAL startup detail formatting for the server's store.

use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::sync::Arc;

use rk_apiserver::{CompactionConfig, CompactionEvent, CompactionMetrics, PeriodicCompactor};
use rk_informer::ShutdownSignal;
use rk_raft_store::OpenReport;
use rk_wal::{CacheMiss, CacheOutcome, CacheWrite, CheckFailure, ProbeOutcome, SyncMode};
use tokio::task::JoinHandle;

/// Parses `--compaction-interval` and `--compaction-retention`.
pub(crate) fn apply(
    cfg: &mut crate::config::ServerConfig,
    flag: &str,
    value: &str,
) -> Option<Result<(), crate::error::ServerError>> {
    let cfg = &mut cfg.compaction;
    match flag {
        "--compaction-interval" => {
            Some(crate::cli::parse_duration(flag, value).map(|d| cfg.interval = d))
        }
        "--compaction-retention" => {
            Some(crate::cli::parse_duration(flag, value).map(|d| cfg.retention = d))
        }
        _ => None,
    }
}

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

/// `key=value` detail of the `storage wal_opened` log line: the WAL filesystem, the
/// durability mode in force and whether the start-up probe chose it (`source=probe`, with
/// each probed mode's single-writer p50/p99 in microseconds), the pick persisted for this
/// storage identity was reused after this start's coherency check passed (`source=cache`,
/// `cache=hit`), or it was fixed by `--wal-fdatasync` (`source=fixed`); on a probe, why the
/// cache was not used (`cache=miss:<reason>`) and whether the new pick was persisted; plus
/// NOCOW state and what recovery replayed.
pub(crate) fn wal_open_detail(report: &OpenReport) -> String {
    let mut out = String::with_capacity(256);
    if let Some(ws) = &report.wal_store {
        let mode = ws.mode.map_or("none", SyncMode::label);
        let source = match (&ws.probe, ws.cache) {
            (Some(_), _) => "probe",
            (None, CacheOutcome::Hit { .. }) => "cache",
            (None, _) => "fixed",
        };
        let _ignored = write!(
            out,
            "fs={} mode={mode} source={source} nocow={} segments_nocow={} created_slots={} ",
            ws.fs.label(),
            ws.nocow.label(),
            ws.segments_nocow.label(),
            ws.created_slots,
        );
        if let Some(probe) = &ws.probe {
            out.push_str("probe=");
            for (i, (m, outcome)) in probe.results.iter().enumerate() {
                if i > 0 {
                    out.push(';');
                }
                let _ignored = match outcome {
                    ProbeOutcome::Durable(st) => write!(
                        out,
                        "{}:p50_us={},p99_us={}",
                        m.label(),
                        st.p50 / 1_000,
                        st.p99 / 1_000
                    ),
                    ProbeOutcome::OpenRejected(errno) => {
                        write!(out, "{}:open_rejected(errno={errno})", m.label())
                    }
                    ProbeOutcome::WriteRejected(errno) => {
                        write!(out, "{}:write_rejected(errno={errno})", m.label())
                    }
                    ProbeOutcome::VerifyFailed => write!(out, "{}:verify_failed", m.label()),
                };
            }
            out.push(' ');
        }
        wal_cache_detail(&mut out, ws.cache, ws.cache_write);
    }
    let checkpoint = report
        .checkpoint_index
        .map_or_else(|| "none".to_owned(), |i| i.to_string());
    let _ignored = write!(
        out,
        "checkpoint={checkpoint} replayed={} last_index={} term={}",
        report.replayed_entries, report.last_replayed_index, report.term
    );
    out
}

/// `cache=…` fields of [`wal_open_detail`] (nothing when the cache was not consulted).
fn wal_cache_detail(out: &mut String, cache: CacheOutcome, write: CacheWrite) {
    let _ignored = match cache {
        CacheOutcome::NotUsed => return,
        CacheOutcome::Hit {
            cached_p50,
            check_p50,
        } => write!(
            out,
            "cache=hit cached_p50_us={} check_p50_us={} ",
            cached_p50 / 1_000,
            check_p50 / 1_000
        ),
        CacheOutcome::Miss(miss) => {
            let _ignored = write!(out, "cache=miss:{}", miss.label());
            let _ignored = match miss {
                CacheMiss::Stale(field) => write!(out, ":{}", field.label()),
                CacheMiss::Unreadable(errno) => write!(out, "(errno={errno})"),
                CacheMiss::CheckFailed(CheckFailure::OpenRejected(errno)) => {
                    write!(out, ":open_rejected(errno={errno})")
                }
                CacheMiss::CheckFailed(CheckFailure::WriteRejected(errno)) => {
                    write!(out, ":write_rejected(errno={errno})")
                }
                CacheMiss::CheckFailed(CheckFailure::VerifyFailed) => write!(out, ":verify_failed"),
                CacheMiss::Absent | CacheMiss::Corrupt | CacheMiss::Refresh => Ok(()),
            };
            match write {
                CacheWrite::Stored => write!(out, " cache_write=stored "),
                CacheWrite::Failed(errno) => write!(out, " cache_write=failed(errno={errno}) "),
                CacheWrite::NotAttempted => write!(out, " "),
            }
        }
    };
}
