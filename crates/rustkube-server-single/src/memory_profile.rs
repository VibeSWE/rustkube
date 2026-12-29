//! Memory-footprint tuning preset (`--memory-profile <default|low>`) shared
//! across `rustkube server` (single-node, HA cluster, HA voter) and `rustkube agent`.

use std::time::Duration;

use crate::config::ServerConfig;
use crate::error::{ServerError, err_config};
use crate::history::HistoryBudget;

/// Memory-footprint tuning preset (`--memory-profile <default|low>`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum MemoryProfile {
    /// Standard production sizing (2–4 Tokio workers, 64/512 MiB MVCC ring,
    /// 8 MiB watch-frame cache, 32/64 MiB HA Raft log/checkpoint windows,
    /// 4 concurrent OCI layers).
    #[default]
    Default,
    /// Compact preset for RAM-constrained leader and worker nodes (2 Tokio
    /// workers, 8/64 MiB MVCC ring, 32 MiB MVCC retained/watch caps, 2m
    /// compaction, 15m Event TTL, 2 MiB watch-frame cache, 8/16 MiB HA Raft
    /// log/checkpoint windows, smaller HTTP/2 windows, 2 concurrent OCI layers).
    /// Explicit CLI flags always override preset defaults.
    Low,
}

impl MemoryProfile {
    /// Parses `default` or `low` (case-sensitive, matching other enum flags).
    ///
    /// # Errors
    /// [`crate::ErrorKind::Config`] for any other value.
    pub fn parse(raw: &str) -> Result<Self, ServerError> {
        match raw {
            "default" => Ok(Self::Default),
            "low" => Ok(Self::Low),
            other => Err(err_config(format!(
                "invalid --memory-profile {other:?}: expected default or low"
            ))),
        }
    }

    /// Canonical CLI name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Low => "low",
        }
    }

    /// `true` when [`Self::Low`] is active.
    #[must_use]
    pub const fn is_low(self) -> bool {
        matches!(self, Self::Low)
    }

    /// Watch-frame serialization cache byte budget for `ApiPipeline`.
    #[must_use]
    pub const fn watch_frame_cache_max_bytes(self) -> usize {
        match self {
            Self::Default => rk_apiserver::DEFAULT_WATCH_FRAME_CACHE_MAX_BYTES,
            Self::Low => rk_apiserver::LOW_MEM_WATCH_FRAME_CACHE_MAX_BYTES,
        }
    }

    /// Node-wide concurrent OCI layer fetch/unpack limit.
    #[must_use]
    pub const fn oci_max_concurrent_layers(self) -> usize {
        match self {
            Self::Default => rustkube_oci::DEFAULT_MAX_CONCURRENT_LAYERS,
            Self::Low => 2,
        }
    }

    /// HTTP/2 `(max_concurrent_streams, initial_stream_window, initial_conn_window)`
    /// for HTTPS API and metrics listeners.
    #[must_use]
    pub const fn http2_server_limits(self) -> (u32, u32, u32) {
        match self {
            Self::Default => (1024, 256 * 1024, 1024 * 1024),
            Self::Low => (256, 64 * 1024, 256 * 1024),
        }
    }

    /// Tokio `(worker_threads, max_blocking_threads)` for `rustkube agent`.
    #[must_use]
    pub const fn agent_runtime_threads(self) -> (usize, usize) {
        match self {
            Self::Default => (4, 32),
            Self::Low => (2, 12),
        }
    }

    /// Optional HTTP/2 `(stream_window, conn_window)` override for `rustkube agent`.
    #[must_use]
    pub const fn agent_http2_windows(self) -> Option<(u32, u32)> {
        match self {
            Self::Default => None,
            Self::Low => Some((256 * 1024, 1024 * 1024)),
        }
    }

    /// Connection, stream, and log-tail limits for [`rk_kubelet_streaming::KubeletServer`].
    #[must_use]
    pub fn kubelet_streaming_limits(self) -> rk_kubelet_streaming::ServerLimits {
        let base = rk_kubelet_streaming::ServerLimits::default();
        match self {
            Self::Default => base,
            Self::Low => rk_kubelet_streaming::ServerLimits {
                max_connections: 128,
                max_concurrent_streams: 32,
                max_tail_bytes: 1024 * 1024,
                max_total_tail_bytes: 4 * 1024 * 1024,
                ..base
            },
        }
    }
}

/// Tracks explicit history / compaction / event-ttl overrides so
/// `--memory-profile=low` only tightens unset defaults regardless of order.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct MemoryOverrideFlags {
    history_soft_mib: bool,
    history_soft_events: bool,
    history_hard_mib: bool,
    history_hard_events: bool,
    compaction_interval: bool,
    compaction_retention: bool,
    event_ttl: bool,
}

impl MemoryOverrideFlags {
    pub(crate) fn record(&mut self, flag: &str) {
        match flag {
            "--history-soft-mib" => self.history_soft_mib = true,
            "--history-soft-events" => self.history_soft_events = true,
            "--history-hard-mib" => self.history_hard_mib = true,
            "--history-hard-events" => self.history_hard_events = true,
            "--compaction-interval" => self.compaction_interval = true,
            "--compaction-retention" => self.compaction_retention = true,
            "--event-ttl" => self.event_ttl = true,
            _ => {}
        }
    }

    pub(crate) fn apply_low_memory_history(self, h: &mut HistoryBudget) {
        let low = HistoryBudget::low_memory();
        if !self.history_soft_mib {
            h.soft_mib = low.soft_mib;
        }
        if !self.history_soft_events {
            h.soft_events = low.soft_events;
        }
        if !self.history_hard_mib {
            h.hard_mib = low.hard_mib;
        }
        if !self.history_hard_events {
            h.hard_events = low.hard_events;
        }
    }

    pub(crate) fn apply_low_memory_ha_voter(self, cfg: &mut crate::ha_voter::HaVoterConfig) {
        if cfg.memory_profile.is_low() {
            self.apply_low_memory_history(&mut cfg.history);
        }
    }

    pub(crate) fn apply_low_memory_server(self, cfg: &mut ServerConfig) {
        if !cfg.memory_profile.is_low() {
            return;
        }
        self.apply_low_memory_history(&mut cfg.history);
        if !self.compaction_interval {
            cfg.compaction.interval = Duration::from_secs(120);
        }
        if !self.compaction_retention {
            cfg.compaction.retention = Duration::from_secs(120);
        }
        if !self.event_ttl {
            cfg.event_ttl = Duration::from_secs(15 * 60);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::cli::{Command, is_known_flag, parse_args};

    #[test]
    fn memory_profile_low_tightens_defaults_and_respects_explicit_overrides() {
        assert!(is_known_flag("--memory-profile"));

        let Command::RunSingleNode(low) =
            parse_args(["server", "--memory-profile", "low"]).unwrap()
        else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(low.memory_profile, MemoryProfile::Low);
        assert_eq!(low.history.soft_mib, 8);
        assert_eq!(low.history.hard_mib, 64);
        assert_eq!(low.history.soft_events, 8_192);
        assert_eq!(low.history.hard_events, 65_536);
        assert_eq!(low.compaction.interval, Duration::from_secs(120));
        assert_eq!(low.compaction.retention, Duration::from_secs(120));
        assert_eq!(low.event_ttl, Duration::from_secs(15 * 60));
        let mvcc = low
            .history
            .mvcc_for_profile(None, low.memory_profile.is_low());
        assert_eq!(mvcc.retained_history_max_bytes, 32 * 1024 * 1024);
        assert_eq!(mvcc.watch_buffer_max_bytes, 32 * 1024 * 1024);
        assert_eq!(mvcc.watch_queue_capacity, 256);

        // Explicit flags override the preset regardless of argument order.
        let Command::RunSingleNode(overridden) = parse_args([
            "server",
            "--history-soft-mib",
            "16",
            "--event-ttl",
            "30m",
            "--memory-profile=low",
        ])
        .unwrap() else {
            panic!("expected RunSingleNode");
        };
        assert_eq!(overridden.memory_profile, MemoryProfile::Low);
        assert_eq!(overridden.history.soft_mib, 16);
        assert_eq!(overridden.history.hard_mib, 64);
        assert_eq!(overridden.event_ttl, Duration::from_secs(30 * 60));

        assert!(parse_args(["server", "--memory-profile", "tiny"]).is_err());
    }

    #[test]
    fn kubelet_streaming_limits_scale_with_memory_profile() {
        let def = MemoryProfile::Default.kubelet_streaming_limits();
        let low = MemoryProfile::Low.kubelet_streaming_limits();
        assert_eq!(def, rk_kubelet_streaming::ServerLimits::default());
        assert_eq!(low.max_connections, 128);
        assert_eq!(low.max_concurrent_streams, 32);
        assert_eq!(low.max_tail_bytes, 1024 * 1024);
        assert_eq!(low.max_total_tail_bytes, 4 * 1024 * 1024);
        assert!(low.max_connections < def.max_connections);
        assert!(low.max_concurrent_streams < def.max_concurrent_streams);
        assert!(low.max_tail_bytes < def.max_tail_bytes);
        assert!(low.max_total_tail_bytes < def.max_total_tail_bytes);
    }
}
