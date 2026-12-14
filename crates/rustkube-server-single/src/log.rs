//! Concise, structured operational logging for `rustkube-server-single`
//! components (startup, readiness, exit, and error transitions).
//!
//! Each event is formatted as a single `key=value` line on `stderr` and
//! recorded in a bounded in-memory ring buffer so tests can assert exact
//! component lifecycle and failure logs without competing for global stdio.

use std::collections::VecDeque;
use std::io::{self, Write as _};
use std::sync::{Mutex, OnceLock, PoisonError};

/// Maximum number of recent structured log entries retained in memory.
const MAX_RECENT_ENTRIES: usize = 256;

/// Severity level of a structured operational log entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogLevel {
    /// Component lifecycle milestone (started, ready, recovered, stopped).
    Info,
    /// Recoverable fault or degraded condition (reconcile error, retry).
    Warn,
    /// Fatal startup or component failure.
    Error,
}

impl LogLevel {
    /// Upper-case label emitted as `level=<LABEL>`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

/// One structured operational log entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogEntry {
    /// Monotonic sequence number assigned when emitted.
    pub seq: u64,
    /// Severity level.
    pub level: LogLevel,
    /// Subsystem / controller name (e.g. `rbac-syncer`, `controller-manager`).
    pub component: &'static str,
    /// Lifecycle or failure event name (e.g. `started`, `reconcile_failed`).
    pub event: &'static str,
    /// Optional structured `key=value` detail suffix (empty when omitted).
    pub detail: String,
}

impl LogEntry {
    /// Formats `self` as one single-line structured log record (no trailing newline).
    #[must_use]
    pub fn format_line(&self) -> String {
        if self.detail.is_empty() {
            format!(
                "rustkube level={} component={} event={}",
                self.level.as_str(),
                self.component,
                self.event
            )
        } else {
            format!(
                "rustkube level={} component={} event={} {}",
                self.level.as_str(),
                self.component,
                self.event,
                self.detail
            )
        }
    }
}

#[derive(Default)]
struct LogRing {
    next_seq: u64,
    entries: VecDeque<LogEntry>,
}

fn ring() -> &'static Mutex<LogRing> {
    static RING: OnceLock<Mutex<LogRing>> = OnceLock::new();
    RING.get_or_init(|| Mutex::new(LogRing::default()))
}

/// Sanitizes a dynamic value for single-line `key="value"` emission (escapes
/// backslashes, quotes, and newlines so one event is always one log line).
#[must_use]
pub fn quote_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Emits one structured log entry to `stderr` and records it in the bounded
/// in-memory ring.
pub fn emit(
    level: LogLevel,
    component: &'static str,
    event: &'static str,
    detail: impl Into<String>,
) {
    let detail = detail.into();
    let entry = {
        let mut guard = ring().lock().unwrap_or_else(PoisonError::into_inner);
        guard.next_seq = guard.next_seq.saturating_add(1);
        let entry = LogEntry {
            seq: guard.next_seq,
            level,
            component,
            event,
            detail,
        };
        if guard.entries.len() >= MAX_RECENT_ENTRIES {
            guard.entries.pop_front();
        }
        guard.entries.push_back(entry.clone());
        entry
    };
    let mut line = entry.format_line();
    line.push('\n');
    let mut err = io::stderr().lock();
    let _ignored = err.write_all(line.as_bytes());
}

/// Emits an `INFO` lifecycle log line.
pub fn info(component: &'static str, event: &'static str, detail: impl Into<String>) {
    emit(LogLevel::Info, component, event, detail);
}

/// Emits a `WARN` operational log line.
pub fn warn(component: &'static str, event: &'static str, detail: impl Into<String>) {
    emit(LogLevel::Warn, component, event, detail);
}

/// Emits an `ERROR` operational log line.
pub fn error(component: &'static str, event: &'static str, detail: impl Into<String>) {
    emit(LogLevel::Error, component, event, detail);
}

/// F-336 (F336-5): what a stopped kubelet left behind, logged the same way
/// by the server and the agent. `abandoned` is
/// [`rk_kubelet::KubeletStats::abandoned_kills`]: graceful stop ATTEMPTS a
/// pod worker gave up on because the kubelet stopped — the runtime keeps
/// any stop it was already sent, and an attempt dropped during `preStop`
/// may have sent none. `unsent` is
/// [`rk_kubelet::Kubelet::stop_dispatch_failures`]: each is one warn line
/// with its container id; nothing retries it at shutdown.
pub fn kubelet_stopped(abandoned: u64, unsent: &[(String, String)]) {
    if abandoned > 0 {
        info(
            "kubelet",
            "stop_attempts_abandoned",
            abandoned_attempts_detail(abandoned),
        );
    }
    for (id, reason) in unsent {
        warn("kubelet", "stop_unsent", stop_unsent_detail(id, reason));
    }
}

/// [`kubelet_stopped`] for kubelet `k`, once its `shutdown()` returned.
pub fn kubelet_stopped_report<E: rk_kubelet::KubeletEnv>(k: &rk_kubelet::Kubelet<E>) {
    kubelet_stopped(k.stats().abandoned_kills, &k.stop_dispatch_failures());
}

fn abandoned_attempts_detail(n: u64) -> String {
    format!(
        "abandoned_attempts={n} graceful container stop attempt(s) abandoned at shutdown; the \
         node runtime keeps every stop it was already sent, and the next kubelet kills the \
         still-terminating pods again"
    )
}

fn stop_unsent_detail(id: &str, reason: &str) -> String {
    format!(
        "container={} the stop of a container whose postStart hook failed could not be sent \
         to the node runtime at shutdown: error={}",
        quote_value(id),
        quote_value(reason)
    )
}

/// Current monotonic log sequence cursor (pass to [`entries_since`] to read
/// entries emitted after this point).
#[must_use]
pub fn cursor() -> u64 {
    ring()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .next_seq
}

/// Returns all retained log entries with `seq > since`.
#[must_use]
pub fn entries_since(since: u64) -> Vec<LogEntry> {
    ring()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entries
        .iter()
        .filter(|e| e.seq > since)
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structured_format_quoting_and_cursor_capture() {
        assert_eq!(quote_value("plain"), "\"plain\"");
        assert_eq!(quote_value("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");

        let mark = cursor();
        info("test-ctrl", "started", "workers=2");
        warn(
            "test-ctrl",
            "reconcile_failed",
            format!("error={}", quote_value("boom\nline2")),
        );
        let entries = entries_since(mark);
        assert!(entries.iter().any(|e| {
            e.level == LogLevel::Info
                && e.component == "test-ctrl"
                && e.event == "started"
                && e.format_line()
                    == "rustkube level=INFO component=test-ctrl event=started workers=2"
        }));
        assert!(entries.iter().any(|e| {
            e.level == LogLevel::Warn
                && e.component == "test-ctrl"
                && e.event == "reconcile_failed"
                && e.format_line()
                    == "rustkube level=WARN component=test-ctrl event=reconcile_failed error=\"boom\\nline2\""
        }));
    }

    #[test]
    fn kubelet_stopped_reports_abandoned_attempts_and_unsent_stops() {
        let mark = cursor();
        kubelet_stopped(3, &[("pod-uid-app-0".to_owned(), "broken pipe".to_owned())]);
        let entries = entries_since(mark);
        assert!(entries.iter().any(|e| {
            e.level == LogLevel::Info
                && e.event == "stop_attempts_abandoned"
                && e.detail
                    .starts_with("abandoned_attempts=3 graceful container stop attempt(s)")
        }));
        assert!(entries.iter().any(|e| {
            e.level == LogLevel::Warn
                && e.component == "kubelet"
                && e.event == "stop_unsent"
                && e.detail.starts_with("container=\"pod-uid-app-0\" ")
                && e.detail.ends_with("error=\"broken pipe\"")
        }));
    }
}
