//! Opt-in watch-history sampler (F-066 triage).
//!
//! With `RK_MVCC_STATS_SECS=<n>` (1..=3600) in the server's environment, one
//! `mvcc-stats sample` INFO line is logged every `n` seconds with the local
//! MVCC cacher counters. `compacted` is the watch-history floor (a LIST/WATCH
//! at a `resourceVersion` below it gets `410 Expired`): ring eviction
//! (`ring_max_events` / `ring_max_bytes`) advances it, not only the periodic
//! compactor, so `window_revs = rev - compacted` sampled over time shows how
//! many seconds of history a watcher can resume from. Unset, empty, `0` or
//! unparsable: off (the default; nothing is spawned).

use std::time::Duration;

use rk_informer::ShutdownSignal;
use rk_mvcc_cacher::MvccStats;

use crate::log;
use crate::store::ControlPlaneStore;

/// Environment variable holding the sampling interval in seconds.
pub const ENV: &str = "RK_MVCC_STATS_SECS";

/// Longest accepted interval (larger values are clamped).
const MAX_SECS: u64 = 3600;

/// Sampling interval for the raw [`ENV`] value; `None` = sampler off.
#[must_use]
pub fn interval_from(raw: Option<&str>) -> Option<Duration> {
    let secs: u64 = raw?.trim().parse().ok()?;
    (secs > 0).then(|| Duration::from_secs(secs.min(MAX_SECS)))
}

/// One sample as `key=value` pairs.
#[must_use]
pub fn format_sample(s: &MvccStats) -> String {
    format!(
        "rev={} compacted={} window_revs={} ring_events={} ring_bytes={} watchers={} watch_overflows={}",
        s.rev.get(),
        s.compacted.get(),
        s.rev.get().saturating_sub(s.compacted.get()),
        s.ring_events,
        s.ring_bytes,
        s.watchers,
        s.watch_overflows,
    )
}

/// Logs a sample every `every` until `shutdown` fires.
pub async fn run<S>(store: S, every: Duration, mut shutdown: ShutdownSignal)
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    log::info(
        "mvcc-stats",
        "started",
        format!("every={}s", every.as_secs()),
    );
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            _ = tick.tick() => log::info("mvcc-stats", "sample", format_sample(&store.mvcc_stats())),
        }
    }
    log::info("mvcc-stats", "stopped", "");
}

/// Spawns [`run`] when [`ENV`] enables it.
pub fn spawn_if_enabled<S>(
    store: &S,
    shutdown: ShutdownSignal,
) -> Option<tokio::task::JoinHandle<()>>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    let every = interval_from(std::env::var(ENV).ok().as_deref())?;
    Some(tokio::spawn(run(store.clone(), every, shutdown)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_store_api::Revision;

    #[test]
    fn interval_is_opt_in_and_clamped() {
        assert_eq!(interval_from(None), None);
        assert_eq!(interval_from(Some("")), None);
        assert_eq!(interval_from(Some("0")), None);
        assert_eq!(interval_from(Some("-5")), None);
        assert_eq!(interval_from(Some("ten")), None);
        assert_eq!(interval_from(Some(" 10 ")), Some(Duration::from_secs(10)));
        assert_eq!(
            interval_from(Some("99999")),
            Some(Duration::from_secs(MAX_SECS))
        );
    }

    #[test]
    fn sample_reports_the_history_window() {
        let mut s = rk_mvcc_cacher::MvccCacher::new().stats();
        s.rev = Revision(1_000);
        s.compacted = Revision(400);
        let line = format_sample(&s);
        assert!(
            line.starts_with("rev=1000 compacted=400 window_revs=600 "),
            "{line}"
        );
        s.compacted = Revision(2_000);
        assert!(format_sample(&s).contains("window_revs=0 "));
    }
}
