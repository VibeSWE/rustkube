//! MVCC history budget of every shipped store (F-075): single-node, the HA leader
//! and every HA replica open their `MvccCacher` from one [`HistoryBudget`].
//!
//! The budget bounds the in-memory revision history behind watches from an old
//! `resourceVersion`, historical reads and list `continue` tokens. A revision
//! younger than [`HistoryBudget::min_age`] is evicted only past the hard caps
//! (counted in `rustkube_mvcc_ring_forced_evictions_total`, warned); `continue`
//! leases evicted at their capacity are counted in
//! `rustkube_mvcc_lease_capacity_evictions_total`. Memory is roughly
//! `writes/s × average previous-value bytes × min_age` per node (homelab ≈ 2–7 MiB,
//! a conformance burst ≈ 75 MiB), never above the hard byte cap.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rk_mvcc_cacher::{MvccConfig, Overflow};

use crate::error::{ServerError, err_config};
use crate::log;

/// Largest accepted `--history-*-mib` (1 TiB).
const MAX_MIB: usize = 1 << 20;
/// At most one overflow warning per kind every this many seconds.
const WARN_EVERY_SECS: u64 = 10;

/// Flag-tunable MVCC history budget (`--history-*`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HistoryBudget {
    /// History younger than this is kept past the soft caps (`--history-min-age`,
    /// default `75s`; capped at `--compaction-retention` while compaction runs).
    pub min_age: Duration,
    /// Soft byte cap in MiB (`--history-soft-mib`, default `8`).
    pub soft_mib: usize,
    /// Soft revision cap (`--history-soft-events`, default `65536`).
    pub soft_events: usize,
    /// Hard byte cap in MiB, enforced regardless of age (`--history-hard-mib`, `512`).
    pub hard_mib: usize,
    /// Hard revision cap, enforced regardless of age (`--history-hard-events`, `1Mi`).
    pub hard_events: usize,
}

impl Default for HistoryBudget {
    fn default() -> Self {
        let p = MvccConfig::production();
        HistoryBudget {
            min_age: Duration::from_nanos(p.ring_min_age_ns),
            soft_mib: p.ring_max_bytes >> 20,
            soft_events: p.ring_max_events,
            hard_mib: p.ring_hard_max_bytes >> 20,
            hard_events: p.ring_hard_max_events,
        }
    }
}

impl HistoryBudget {
    /// Compact MVCC history preset applied by `--memory-profile=low` (unless
    /// individual `--history-*` flags override it): 8 MiB / 8,192 events soft,
    /// 64 MiB / 65,536 events hard, keeping the 75s minimum watch age.
    #[must_use]
    pub const fn low_memory() -> Self {
        Self {
            min_age: Duration::from_secs(75),
            soft_mib: 8,
            soft_events: 8_192,
            hard_mib: 64,
            hard_events: 65_536,
        }
    }

    /// Checks the caps (`soft <= hard`, all non-zero).
    ///
    /// # Errors
    /// [`crate::ErrorKind::Config`] naming the offending flag.
    pub fn validate(&self) -> Result<(), ServerError> {
        for (flag, v, max) in [
            ("--history-soft-mib", self.soft_mib, MAX_MIB),
            ("--history-hard-mib", self.hard_mib, MAX_MIB),
            ("--history-soft-events", self.soft_events, usize::MAX),
            ("--history-hard-events", self.hard_events, usize::MAX),
        ] {
            if v == 0 || v > max {
                return Err(err_config(format!("{flag} must be in 1..={max}")));
            }
        }
        if self.soft_mib > self.hard_mib {
            return Err(err_config(
                "--history-soft-mib must not exceed --history-hard-mib",
            ));
        }
        if self.soft_events > self.hard_events {
            return Err(err_config(
                "--history-soft-events must not exceed --history-hard-events",
            ));
        }
        Ok(())
    }

    /// The effective minimum age: never longer than the compaction `retention`
    /// (`None`: periodic compaction disabled), which drops that history anyway.
    #[must_use]
    pub fn effective_min_age(&self, retention: Option<Duration>) -> Duration {
        retention.map_or(self.min_age, |r| self.min_age.min(r))
    }

    /// The store configuration ([`MvccConfig::production`] with these caps).
    #[must_use]
    pub fn mvcc(&self, retention: Option<Duration>) -> MvccConfig {
        self.mvcc_for_profile(retention, false)
    }

    /// Like [`Self::mvcc`], additionally scaling non-ring MVCC caches
    /// (`retained_history_max_bytes`, `watch_buffer_max_bytes`,
    /// `watch_queue_capacity`) when `low_memory` (`--memory-profile=low`) is set.
    #[must_use]
    pub fn mvcc_for_profile(&self, retention: Option<Duration>, low_memory: bool) -> MvccConfig {
        let ns = u64::try_from(self.effective_min_age(retention).as_nanos()).unwrap_or(u64::MAX);
        let mut cfg = MvccConfig {
            ring_max_events: self.soft_events,
            ring_max_bytes: self.soft_mib.saturating_mul(1 << 20),
            ring_hard_max_events: self.hard_events,
            ring_hard_max_bytes: self.hard_mib.saturating_mul(1 << 20),
            ring_min_age_ns: ns,
            ..MvccConfig::production()
        };
        if low_memory {
            cfg.retained_history_max_bytes = 32 * 1024 * 1024;
            cfg.watch_buffer_max_bytes = 32 * 1024 * 1024;
            cfg.watch_queue_capacity = 256;
        }
        cfg
    }

    /// Installs the overflow metrics / warning hook (once per process) and logs the
    /// effective budget.
    pub fn install(&self, role: &'static str, retention: Option<Duration>) {
        let _first = rk_mvcc_cacher::set_overflow_hook(on_overflow);
        crate::scrape::install_watch_metrics();
        let m = self.mvcc(retention);
        log::info(
            "mvcc-history",
            "budget",
            format!(
                "role={role} min_age={:?} soft={}MiB/{} hard={}MiB/{} continue_leases={}",
                self.effective_min_age(retention),
                self.soft_mib,
                self.soft_events,
                self.hard_mib,
                self.hard_events,
                m.pin_capacity
            ),
        );
    }
}

/// Seconds since the process' first overflow (`0` = never warned).
static LAST_RING_WARN: AtomicU64 = AtomicU64::new(0);
static LAST_LEASE_WARN: AtomicU64 = AtomicU64::new(0);
static LAST_RETAINED_WARN: AtomicU64 = AtomicU64::new(0);

fn warn_due(last: &AtomicU64) -> bool {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let now = EPOCH.get_or_init(Instant::now).elapsed().as_secs() + 1;
    let prev = last.load(Ordering::Relaxed);
    (prev == 0 || now >= prev + WARN_EVERY_SECS)
        && last
            .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
}

fn on_overflow(o: Overflow) {
    let m = rk_metrics::global().rustkube();
    match o {
        Overflow::RingForced { revisions, floor } => {
            m.mvcc_ring_forced_evictions.inc_by(revisions);
            if warn_due(&LAST_RING_WARN) {
                log::warn(
                    "mvcc-history",
                    "hard-cap",
                    format!(
                        "evicted {revisions} revision(s) younger than --history-min-age; \
                         watches/continues before {} get 410 (raise --history-hard-mib/-events)",
                        floor.get()
                    ),
                );
            }
        }
        Overflow::LeaseCapacity { rev, capacity } => {
            m.mvcc_lease_capacity_evictions.inc();
            if warn_due(&LAST_LEASE_WARN) {
                log::warn(
                    "mvcc-history",
                    "lease-capacity",
                    format!(
                        "evicted the continue lease at rv {} ({capacity} concurrent paginations); \
                         its next page gets 410",
                        rev.get()
                    ),
                );
            }
        }
        Overflow::RetainedHistory {
            rev,
            retained,
            budget,
        } => {
            if warn_due(&LAST_RETAINED_WARN) {
                log::warn(
                    "mvcc-history",
                    "retained-budget",
                    format!(
                        "released the snapshot pinned at rv {}: {}MiB of history kept past the \
                         ring exceeds {}MiB; its continue gets 410, its WatchList cursors 503",
                        rev.get(),
                        retained >> 20,
                        budget >> 20
                    ),
                );
            }
        }
    }
}

impl crate::config::ServerConfig {
    /// The compaction retention capping [`HistoryBudget::min_age`] (`None`: periodic
    /// compaction disabled).
    #[must_use]
    pub fn history_retention(&self) -> Option<Duration> {
        self.compaction
            .is_enabled()
            .then_some(self.compaction.retention)
    }

    /// The budget handed to this server's HA replica (minimum age already capped).
    #[must_use]
    pub fn voter_history(&self) -> HistoryBudget {
        HistoryBudget {
            min_age: self.history.effective_min_age(self.history_retention()),
            ..self.history
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_budget_is_the_production_store_config() {
        let b = HistoryBudget::default();
        b.validate().unwrap();
        assert_eq!(b.mvcc(None), MvccConfig::production());
        assert_eq!(b.min_age, Duration::from_secs(75));
        assert_eq!((b.soft_mib, b.hard_mib), (8, 512));
        assert_eq!((b.soft_events, b.hard_events), (65_536, 1 << 20));
        // Compaction retention caps the minimum age.
        let short = b.mvcc(Some(Duration::from_millis(400)));
        assert_eq!(short.ring_min_age_ns, 400_000_000);
    }
}
