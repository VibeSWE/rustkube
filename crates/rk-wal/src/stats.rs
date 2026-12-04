//! Nearest-rank latency percentiles (integer nanoseconds, no floats) for the start-up probe and
//! the `RK_WAL_BENCH=1` latency gate.

use core::fmt;

/// Summary of a latency sample set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LatencyStats {
    /// Samples.
    pub count: usize,
    /// Median (ns).
    pub p50: u64,
    /// 95th percentile (ns).
    pub p95: u64,
    /// 99th percentile (ns).
    pub p99: u64,
    /// Maximum (ns).
    pub max: u64,
    /// Arithmetic mean (ns).
    pub mean: u64,
}

const _: () = assert!(core::mem::size_of::<LatencyStats>() <= 64);

impl LatencyStats {
    /// Sorts `samples` in place and summarises them (nearest-rank percentiles).
    #[must_use]
    pub fn from_samples(samples: &mut [u64]) -> Self {
        samples.sort_unstable();
        let n = samples.len();
        let Some(&max) = samples.last() else {
            return Self::default();
        };
        let rank = |p: usize| {
            let r = p.saturating_mul(n).div_ceil(100).clamp(1, n) - 1;
            samples.get(r).copied().unwrap_or(max)
        };
        let sum: u128 = samples.iter().map(|&s| u128::from(s)).sum();
        Self {
            count: n,
            p50: rank(50),
            p95: rank(95),
            p99: rank(99),
            max,
            mean: u64::try_from(sum / n as u128).unwrap_or(u64::MAX),
        }
    }
}

/// Formats nanoseconds as milliseconds with three decimals (`1.234`).
#[derive(Clone, Copy, Debug)]
pub struct Ms(pub u64);

const _: () = assert!(core::mem::size_of::<Ms>() == 8);

impl fmt::Display for Ms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:03}", self.0 / 1_000_000, (self.0 / 1_000) % 1_000)
    }
}

impl fmt::Display for LatencyStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "n={} p50_ms={} p95_ms={} p99_ms={} max_ms={} mean_ms={}",
            self.count,
            Ms(self.p50),
            Ms(self.p95),
            Ms(self.p99),
            Ms(self.max),
            Ms(self.mean)
        )
    }
}
