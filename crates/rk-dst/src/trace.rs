//! Bounded operation ledger and event counters.
//!
//! Every simulated store/network/disk operation pushes one line; on failure the
//! runner prints the scenario, seed, replay command and the last
//! [`TRACE_CAPACITY`] operations. Counters feed the `DST_COVERAGE` summary.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, MutexGuard};

/// Number of operations retained for failure dumps.
pub const TRACE_CAPACITY: usize = 60;

#[derive(Debug, Default)]
struct TraceInner {
    ops: VecDeque<(u64, String)>,
    seq: u64,
    tick: u64,
    counts: BTreeMap<String, u64>,
}

/// Shared trace handle (clone freely; all clones append to one ledger).
#[derive(Clone, Debug, Default)]
pub struct Trace {
    inner: Arc<Mutex<TraceInner>>,
}

impl Trace {
    /// Empty trace.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, TraceInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Record the current logical tick (set by the scheduler hook).
    pub fn set_tick(&self, tick: u64) {
        self.lock().tick = tick;
    }

    /// Append an operation line.
    pub fn push(&self, op: impl Into<String>) {
        let mut t = self.lock();
        t.seq += 1;
        let line = format!("#{:<5} t={:<5} {}", t.seq, t.tick, op.into());
        if t.ops.len() == TRACE_CAPACITY {
            t.ops.pop_front();
        }
        let seq = t.seq;
        t.ops.push_back((seq, line));
    }

    /// Increment counter `name` by one.
    pub fn count(&self, name: &str) {
        self.add(name, 1);
    }

    /// Increment counter `name` by `n`.
    pub fn add(&self, name: &str, n: u64) {
        if n == 0 {
            return;
        }
        *self.lock().counts.entry(name.to_owned()).or_default() += n;
    }

    /// Value of counter `name` (absent = 0).
    pub fn get(&self, name: &str) -> u64 {
        self.lock().counts.get(name).copied().unwrap_or(0)
    }

    /// Snapshot of all counters.
    pub fn counts(&self) -> BTreeMap<String, u64> {
        self.lock().counts.clone()
    }

    /// Total operations pushed (including evicted ones).
    pub fn total_ops(&self) -> u64 {
        self.lock().seq
    }

    /// Render the retained tail.
    // `fmt::Write` on `String` is infallible.
    #[allow(clippy::let_underscore_must_use)]
    pub fn render_tail(&self) -> String {
        let t = self.lock();
        let mut out = String::new();
        let _ = writeln!(out, "--- last {} of {} operations ---", t.ops.len(), t.seq);
        for (_, line) in &t.ops {
            let _ = writeln!(out, "  {line}");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_tail() {
        let t = Trace::new();
        for i in 0..100 {
            t.push(format!("op {i}"));
        }
        t.count("x");
        t.add("x", 2);
        let tail = t.render_tail();
        assert!(tail.contains("last 60 of 100"));
        assert!(tail.contains("op 99") && !tail.contains("op 39\n"));
        assert_eq!(t.get("x"), 3);
        assert_eq!(t.get("missing"), 0);
    }
}
