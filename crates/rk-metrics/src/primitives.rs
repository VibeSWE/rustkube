//! Lock-free, packed atomic metric primitives (ADR-018 / ADR-020).
//!
//! * [`Counter`] — packed 8-byte `AtomicU64` (NOT 64-byte `CachePadded`), single
//!   relaxed `fetch_add` per observation.
//! * [`ShardedCounter`] — packed per-worker `[Counter; SHARDS]` array, summed at
//!   scrape time.
//! * [`Gauge`] / [`FloatGauge`] — packed 8-byte signed integer and IEEE-754 float
//!   gauges with an RAII [`InflightGuard`].
//! * [`Histogram`] — non-cumulative `AtomicU32` buckets plus fixed-point `AtomicU64`
//!   sum (exactly 72 bytes for 15 finite buckets + `+Inf`); single atomic bucket
//!   increment + single atomic sum add per observation (zero CAS loop), prefix-summed
//!   at scrape time so cumulative monotonicity and `+Inf == _count` always hold.
//! * [`Histogram64`] — wide 64-bit `AtomicU64` bucket variant for extreme-rate series.
//! * [`SparseHistogram`] — on-first-observation `OnceLock<Box<Histogram<N>>>` that
//!   allocates 0 heap bytes until observed and is omitted from `/metrics` scrapes
//!   while empty.

use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Packed 8-byte monotonically increasing unsigned counter (ADR-018 / ADR-020).
///
/// Intentionally NOT 64-byte `CachePadded` so hundreds of low/medium-rate control-plane
/// counters stay densely packed in L1/L2 cache lines.
#[repr(transparent)]
#[derive(Debug, Default)]
pub struct Counter(AtomicU64);

const _: () = assert!(core::mem::size_of::<Counter>() == 8);
const _: () = assert!(core::mem::align_of::<Counter>() == 8);

impl Counter {
    /// Creates a new counter initialized to zero.
    #[must_use]
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// Creates a new counter initialized to `value`.
    #[must_use]
    pub const fn with_value(value: u64) -> Self {
        Self(AtomicU64::new(value))
    }

    /// Increments the counter by 1 using a single relaxed atomic operation.
    #[inline]
    pub fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the counter by `delta` using a single relaxed atomic operation.
    #[inline]
    pub fn inc_by(&self, delta: u64) {
        self.0.fetch_add(delta, Ordering::Relaxed);
    }

    /// Reads the current counter value.
    #[inline]
    #[must_use]
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    /// Resets the counter to zero (primarily for tests).
    #[inline]
    pub fn reset(&self) {
        self.0.store(0, Ordering::Relaxed);
    }
}

/// Packed per-worker counter array (`SHARDS * 8` bytes, summed at scrape time).
///
/// Each worker updates its own 8-byte slot via a single relaxed `fetch_add`; the
/// scraper sums across shards on read.
#[derive(Debug)]
pub struct ShardedCounter<const SHARDS: usize> {
    shards: [Counter; SHARDS],
}

const _: () = assert!(core::mem::size_of::<ShardedCounter<4>>() == 32);

impl<const SHARDS: usize> Default for ShardedCounter<SHARDS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SHARDS: usize> ShardedCounter<SHARDS> {
    /// Creates a zero-initialized sharded counter.
    ///
    /// # Panics
    /// Panics at compile time if `SHARDS == 0`.
    #[must_use]
    pub const fn new() -> Self {
        assert!(SHARDS > 0, "ShardedCounter requires at least one shard");
        Self {
            shards: [const { Counter::new() }; SHARDS],
        }
    }

    /// Increments `worker_id % SHARDS` by 1 using a single relaxed atomic op.
    #[inline]
    pub fn inc(&self, worker_id: usize) {
        self.shards[worker_id % SHARDS].inc();
    }

    /// Increments `worker_id % SHARDS` by `delta` using a single relaxed atomic op.
    #[inline]
    pub fn inc_by(&self, worker_id: usize, delta: u64) {
        self.shards[worker_id % SHARDS].inc_by(delta);
    }

    /// Sums all shards to produce the aggregate counter value.
    #[inline]
    #[must_use]
    pub fn get(&self) -> u64 {
        let mut total = 0u64;
        let mut i = 0usize;
        while i < SHARDS {
            total = total.wrapping_add(self.shards[i].get());
            i += 1;
        }
        total
    }
}

/// Packed 8-byte signed integer gauge.
#[repr(transparent)]
#[derive(Debug, Default)]
pub struct Gauge(AtomicI64);

const _: () = assert!(core::mem::size_of::<Gauge>() == 8);
const _: () = assert!(core::mem::align_of::<Gauge>() == 8);

impl Gauge {
    /// Creates a new gauge initialized to zero.
    #[must_use]
    pub const fn new() -> Self {
        Self(AtomicI64::new(0))
    }

    /// Creates a new gauge initialized to `value`.
    #[must_use]
    pub const fn with_value(value: i64) -> Self {
        Self(AtomicI64::new(value))
    }

    /// Sets the gauge to `value`.
    #[inline]
    pub fn set(&self, value: i64) {
        self.0.store(value, Ordering::Relaxed);
    }

    /// Increments the gauge by 1.
    #[inline]
    pub fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    /// Decrements the gauge by 1.
    #[inline]
    pub fn dec(&self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }

    /// Adds `delta` to the gauge.
    #[inline]
    pub fn add(&self, delta: i64) {
        self.0.fetch_add(delta, Ordering::Relaxed);
    }

    /// Subtracts `delta` from the gauge.
    #[inline]
    pub fn sub(&self, delta: i64) {
        self.0.fetch_sub(delta, Ordering::Relaxed);
    }

    /// Reads the current gauge value.
    #[inline]
    #[must_use]
    pub fn get(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }

    /// Increments the gauge now and returns an RAII guard that decrements it on drop.
    #[inline]
    #[must_use]
    pub fn track_inflight(&self) -> InflightGuard<'_> {
        self.inc();
        InflightGuard { gauge: self }
    }
}

/// RAII guard returned by [`Gauge::track_inflight`] that decrements the gauge on drop.
#[derive(Debug)]
pub struct InflightGuard<'a> {
    gauge: &'a Gauge,
}

impl Drop for InflightGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.gauge.dec();
    }
}

/// Packed 8-byte floating-point gauge stored as raw IEEE-754 `u64` bits.
#[repr(transparent)]
#[derive(Debug, Default)]
pub struct FloatGauge(AtomicU64);

const _: () = assert!(core::mem::size_of::<FloatGauge>() == 8);

impl FloatGauge {
    /// Creates a new float gauge initialized to `0.0`.
    #[must_use]
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// Stores `value` with a single relaxed atomic store.
    #[inline]
    pub fn set(&self, value: f64) {
        self.0.store(value.to_bits(), Ordering::Relaxed);
    }

    /// Reads the current `f64` value.
    #[inline]
    #[must_use]
    pub fn get(&self) -> f64 {
        f64::from_bits(self.0.load(Ordering::Relaxed))
    }
}

/// Fixed-point unit scaling for [`BucketSpec`] and histogram `_sum` rendering.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum FixedScale {
    /// Values and bounds are stored in integer nanoseconds and emitted in seconds
    /// (exact decimal `sum / 10^9` without floating-point rounding drift).
    Nanoseconds,
    /// Values and bounds are stored in raw integer units (e.g., bytes or items)
    /// and emitted verbatim as integers.
    Units,
}

/// Static compile-time specification of `N` finite histogram upper bounds.
///
/// Bounds are strictly ascending and paired 1-to-1 with pre-formatted Prometheus `le`
/// label strings so scraping never needs to format bucket bounds.
#[derive(Copy, Clone, Debug)]
pub struct BucketSpec<const N: usize> {
    /// Strictly ascending inclusive upper bounds in fixed-point units.
    pub bounds: [u64; N],
    /// Pre-formatted Prometheus `le` label values for each finite bound.
    pub le_labels: [&'static str; N],
    /// Unit scaling used when rendering `_sum`.
    pub scale: FixedScale,
}

impl<const N: usize> BucketSpec<N> {
    /// Constructs a nanosecond-scaled duration [`BucketSpec`].
    ///
    /// # Panics
    /// Panics (at compile time in `const` context) if `bounds_ns` are not strictly
    /// ascending.
    #[must_use]
    pub const fn new_nanos(bounds_ns: [u64; N], le_labels: [&'static str; N]) -> Self {
        Self::assert_strictly_ascending(&bounds_ns);
        Self {
            bounds: bounds_ns,
            le_labels,
            scale: FixedScale::Nanoseconds,
        }
    }

    /// Constructs a raw integer-unit [`BucketSpec`] (e.g., bytes or batch sizes).
    ///
    /// # Panics
    /// Panics (at compile time in `const` context) if `bounds` are not strictly ascending.
    #[must_use]
    pub const fn new_units(bounds: [u64; N], le_labels: [&'static str; N]) -> Self {
        Self::assert_strictly_ascending(&bounds);
        Self {
            bounds,
            le_labels,
            scale: FixedScale::Units,
        }
    }

    const fn assert_strictly_ascending(bounds: &[u64; N]) {
        let mut i = 1usize;
        while i < N {
            assert!(
                bounds[i] > bounds[i - 1],
                "histogram bucket bounds must be strictly ascending"
            );
            i += 1;
        }
    }

    /// Branchless bucket lookup returning `0..N` for finite buckets (`value <= bounds[i]`)
    /// or `N` for the `+Inf` overflow bucket (`value > bounds[N - 1]`).
    #[inline]
    #[must_use]
    pub fn bucket_index(&self, value: u64) -> usize {
        let mut idx = 0usize;
        let mut i = 0usize;
        while i < N {
            idx += usize::from(value > self.bounds[i]);
            i += 1;
        }
        idx
    }
}

/// Consistent prefix-summed snapshot of a histogram taken at `/metrics` scrape time.
///
/// By construction from non-cumulative buckets:
/// * `cumulative_buckets[0] <= ... <= cumulative_buckets[N - 1] <= count`
/// * `+Inf` bucket count is identically equal to `count`
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct HistogramSnapshot<const N: usize> {
    /// Cumulative observation counts for each finite upper bound `0..N`.
    pub cumulative_buckets: [u64; N],
    /// Total observation count (also the exact `+Inf` bucket value).
    pub count: u64,
    /// Fixed-point sum (nanoseconds for [`FixedScale::Nanoseconds`], raw units otherwise).
    pub sum_fixed: u64,
}

impl<const N: usize> HistogramSnapshot<N> {
    /// Returns the total sum as `f64` in the Prometheus unit (seconds for duration specs).
    #[inline]
    #[must_use]
    pub fn sum_as_f64(&self, scale: FixedScale) -> f64 {
        match scale {
            FixedScale::Nanoseconds => (self.sum_fixed as f64) / 1_000_000_000.0,
            FixedScale::Units => self.sum_fixed as f64,
        }
    }
}

/// Compact non-cumulative atomic histogram (`AtomicU32` buckets + fixed-point `AtomicU64` sum).
///
/// For `N = 15` finite buckets (+ 1 `+Inf` bucket), `size_of::<Histogram<15>>() == 72` bytes
/// (vs. 2,048 bytes for `CachePadded` buckets).
///
/// Recording an observation performs:
/// 1. One branchless bucket lookup + **one** `AtomicU32::fetch_add(1, Relaxed)` on the
///    single matching non-cumulative bucket.
/// 2. **One** `AtomicU64::fetch_add(fixed_val, Relaxed)` on `sum` (zero CAS loop).
///
/// Cumulative buckets and `_count` are computed via prefix sum only at scrape time,
/// guaranteeing monotonic bucket counts and `le="+Inf" == _count` even under concurrent
/// writes.
#[derive(Debug)]
pub struct Histogram<const N: usize> {
    sum: AtomicU64,
    finite: [AtomicU32; N],
    inf: AtomicU32,
}

const _: () = assert!(core::mem::size_of::<Histogram<15>>() == 72);

impl<const N: usize> Default for Histogram<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Histogram<N> {
    /// Creates an empty histogram (usable in `static` and `const` items).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sum: AtomicU64::new(0),
            finite: [const { AtomicU32::new(0) }; N],
            inf: AtomicU32::new(0),
        }
    }

    /// Records a raw fixed-point observation (nanoseconds for duration specs, raw units
    /// for integer specs).
    #[inline]
    pub fn observe_raw(&self, spec: &BucketSpec<N>, value: u64) {
        let idx = spec.bucket_index(value);
        if idx < N {
            self.finite[idx].fetch_add(1, Ordering::Relaxed);
        } else {
            self.inf.fetch_add(1, Ordering::Relaxed);
        }
        self.sum.fetch_add(value, Ordering::Relaxed);
    }

    /// Records a [`Duration`] observation (for nanosecond-scaled duration specs) with
    /// zero floating-point arithmetic on the hot path.
    #[inline]
    pub fn observe_duration(&self, spec: &BucketSpec<N>, duration: Duration) {
        let nanos = duration.as_nanos().min(u64::MAX as u128) as u64;
        self.observe_raw(spec, nanos);
    }

    /// Records a floating-point duration in seconds (for nanosecond-scaled specs).
    ///
    /// `NaN` observations are ignored; negative finite values clamp to `0`; `+Inf`
    /// increments only the `+Inf` bucket without wrapping `_sum`.
    #[inline]
    pub fn observe_secs(&self, spec: &BucketSpec<N>, secs: f64) {
        if secs.is_nan() {
            return;
        }
        if secs.is_infinite() {
            if secs.is_sign_positive() {
                self.inf.fetch_add(1, Ordering::Relaxed);
            } else {
                self.observe_raw(spec, 0);
            }
            return;
        }
        let clamped = if secs <= 0.0 { 0.0 } else { secs };
        let nanos = (clamped * 1_000_000_000.0) as u64;
        self.observe_raw(spec, nanos);
    }

    /// Starts an RAII timer that records elapsed [`Duration`] into this histogram on drop.
    #[inline]
    #[must_use]
    pub fn start_timer<'a>(&'a self, spec: &'a BucketSpec<N>) -> HistogramTimer<'a, N> {
        HistogramTimer {
            histogram: self,
            spec,
            start: Instant::now(),
            recorded: false,
        }
    }

    /// Returns `true` if no observations have been recorded yet.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        let mut i = 0usize;
        while i < N {
            if self.finite[i].load(Ordering::Relaxed) != 0 {
                return false;
            }
            i += 1;
        }
        self.inf.load(Ordering::Relaxed) == 0
    }

    /// Takes a prefix-summed scrape snapshot.
    #[must_use]
    pub fn snapshot(&self) -> HistogramSnapshot<N> {
        let mut cumulative_buckets = [0u64; N];
        let mut acc = 0u64;
        let mut i = 0usize;
        while i < N {
            acc += u64::from(self.finite[i].load(Ordering::Relaxed));
            cumulative_buckets[i] = acc;
            i += 1;
        }
        let count = acc + u64::from(self.inf.load(Ordering::Relaxed));
        let sum_fixed = self.sum.load(Ordering::Relaxed);
        HistogramSnapshot {
            cumulative_buckets,
            count,
            sum_fixed,
        }
    }
}

/// RAII timer that observes elapsed duration into a [`Histogram`] when dropped or stopped.
#[derive(Debug)]
pub struct HistogramTimer<'a, const N: usize> {
    histogram: &'a Histogram<N>,
    spec: &'a BucketSpec<N>,
    start: Instant,
    recorded: bool,
}

impl<const N: usize> HistogramTimer<'_, N> {
    /// Stops the timer, records the elapsed duration, and returns it.
    #[inline]
    pub fn stop(mut self) -> Duration {
        let elapsed = self.start.elapsed();
        self.histogram.observe_duration(self.spec, elapsed);
        self.recorded = true;
        elapsed
    }

    /// Discards the timer without recording an observation.
    #[inline]
    pub fn discard(mut self) {
        self.recorded = true;
    }
}

impl<const N: usize> Drop for HistogramTimer<'_, N> {
    #[inline]
    fn drop(&mut self) {
        if !self.recorded {
            self.histogram
                .observe_duration(self.spec, self.start.elapsed());
        }
    }
}

/// Wide non-cumulative atomic histogram (`AtomicU64` buckets + `AtomicU64` sum) for
/// ultra-high-frequency series where a single bucket may exceed `u32::MAX`.
#[derive(Debug)]
pub struct Histogram64<const N: usize> {
    sum: AtomicU64,
    finite: [AtomicU64; N],
    inf: AtomicU64,
}

const _: () = assert!(core::mem::size_of::<Histogram64<15>>() == 136);

impl<const N: usize> Default for Histogram64<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Histogram64<N> {
    /// Creates an empty 64-bit-bucket histogram.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sum: AtomicU64::new(0),
            finite: [const { AtomicU64::new(0) }; N],
            inf: AtomicU64::new(0),
        }
    }

    /// Records a raw fixed-point observation.
    #[inline]
    pub fn observe_raw(&self, spec: &BucketSpec<N>, value: u64) {
        let idx = spec.bucket_index(value);
        if idx < N {
            self.finite[idx].fetch_add(1, Ordering::Relaxed);
        } else {
            self.inf.fetch_add(1, Ordering::Relaxed);
        }
        self.sum.fetch_add(value, Ordering::Relaxed);
    }

    /// Records a [`Duration`] observation.
    #[inline]
    pub fn observe_duration(&self, spec: &BucketSpec<N>, duration: Duration) {
        let nanos = duration.as_nanos().min(u64::MAX as u128) as u64;
        self.observe_raw(spec, nanos);
    }

    /// Returns `true` if no observations have been recorded yet.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        let mut i = 0usize;
        while i < N {
            if self.finite[i].load(Ordering::Relaxed) != 0 {
                return false;
            }
            i += 1;
        }
        self.inf.load(Ordering::Relaxed) == 0
    }

    /// Takes a prefix-summed scrape snapshot.
    #[must_use]
    pub fn snapshot(&self) -> HistogramSnapshot<N> {
        let mut cumulative_buckets = [0u64; N];
        let mut acc = 0u64;
        let mut i = 0usize;
        while i < N {
            acc = acc.wrapping_add(self.finite[i].load(Ordering::Relaxed));
            cumulative_buckets[i] = acc;
            i += 1;
        }
        let count = acc.wrapping_add(self.inf.load(Ordering::Relaxed));
        let sum_fixed = self.sum.load(Ordering::Relaxed);
        HistogramSnapshot {
            cumulative_buckets,
            count,
            sum_fixed,
        }
    }
}

/// On-first-observation sparse wrapper around [`Histogram`] (Track 10 §2.3).
///
/// Before any observation is recorded, a `SparseHistogram` occupies only a single
/// [`OnceLock<Box<Histogram<N>>>`] (16 bytes on 64-bit targets, 0 heap bytes) and is
/// completely skipped during `/metrics` scraping. On first observation it allocates
/// the 72-byte [`Histogram`] once; every subsequent observation performs 0 heap
/// allocations and 0 locks.
#[derive(Debug)]
pub struct SparseHistogram<const N: usize> {
    inner: OnceLock<Box<Histogram<N>>>,
}

impl<const N: usize> Default for SparseHistogram<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> SparseHistogram<N> {
    /// Creates an uninitialized sparse histogram slot.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inner: OnceLock::new(),
        }
    }

    /// Returns the underlying [`Histogram`], allocating it on first call.
    #[inline]
    pub fn get_or_init(&self) -> &Histogram<N> {
        self.inner.get_or_init(|| Box::new(Histogram::new()))
    }

    /// Returns the underlying [`Histogram`] if it has already been observed.
    #[inline]
    #[must_use]
    pub fn get(&self) -> Option<&Histogram<N>> {
        self.inner.get().map(Box::as_ref)
    }

    /// Returns `true` if at least one observation has initialized this slot.
    #[inline]
    #[must_use]
    pub fn is_observed(&self) -> bool {
        self.inner.get().is_some()
    }

    /// Records a raw fixed-point observation, lazily initializing on first use.
    #[inline]
    pub fn observe_raw(&self, spec: &BucketSpec<N>, value: u64) {
        self.get_or_init().observe_raw(spec, value);
    }

    /// Records a [`Duration`] observation, lazily initializing on first use.
    #[inline]
    pub fn observe_duration(&self, spec: &BucketSpec<N>, duration: Duration) {
        self.get_or_init().observe_duration(spec, duration);
    }

    /// Records a floating-point duration in seconds, lazily initializing on first use.
    #[inline]
    pub fn observe_secs(&self, spec: &BucketSpec<N>, secs: f64) {
        if secs.is_nan() {
            return;
        }
        self.get_or_init().observe_secs(spec, secs);
    }

    /// Returns a scrape snapshot if this histogram has been observed.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> Option<HistogramSnapshot<N>> {
        self.get().map(Histogram::snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNIT_SPEC: BucketSpec<3> = BucketSpec::new_units([10, 100, 1000], ["10", "100", "1000"]);
    const NANO_SPEC: BucketSpec<3> = BucketSpec::new_nanos(
        [1_000_000, 10_000_000, 100_000_000],
        ["0.001", "0.01", "0.1"],
    );

    #[test]
    fn counter_gauge_and_sharded_ops() {
        let c = Counter::with_value(5);
        c.inc();
        c.inc_by(4);
        assert_eq!(c.get(), 10);
        c.reset();
        assert_eq!(c.get(), 0);

        let sc = ShardedCounter::<4>::new();
        sc.inc(0);
        sc.inc_by(1, 3);
        sc.inc_by(5, 2); // wraps to shard 1
        sc.inc(3);
        assert_eq!(sc.get(), 7);

        let g = Gauge::with_value(2);
        {
            let _guard = g.track_inflight();
            assert_eq!(g.get(), 3);
        }
        assert_eq!(g.get(), 2);
        g.add(-5);
        assert_eq!(g.get(), -3);
        g.sub(-3);
        assert_eq!(g.get(), 0);

        let fg = FloatGauge::new();
        fg.set(1.5);
        assert!((fg.get() - 1.5).abs() < f64::EPSILON);
    }

    #[test]
    fn histogram_timer_units_and_edge_cases() {
        let h = Histogram::<3>::new();
        assert!(h.is_empty());
        h.observe_raw(&UNIT_SPEC, 10);
        h.observe_raw(&UNIT_SPEC, 11);
        h.observe_raw(&UNIT_SPEC, 5000);
        assert!(!h.is_empty());
        let snap = h.snapshot();
        assert_eq!(snap.cumulative_buckets, [1, 2, 2]);
        assert_eq!(snap.count, 3);
        assert_eq!(snap.sum_fixed, 5021);
        assert!((snap.sum_as_f64(FixedScale::Units) - 5021.0).abs() < f64::EPSILON);

        let dh = Histogram::<3>::new();
        {
            let timer = dh.start_timer(&NANO_SPEC);
            let _elapsed = timer.stop();
        }
        {
            let timer = dh.start_timer(&NANO_SPEC);
            timer.discard();
        }
        {
            let _timer = dh.start_timer(&NANO_SPEC);
        }
        assert_eq!(dh.snapshot().count, 2);

        // Edge cases on observe_secs.
        dh.observe_secs(&NANO_SPEC, f64::NAN);
        assert_eq!(dh.snapshot().count, 2);
        dh.observe_secs(&NANO_SPEC, f64::INFINITY);
        assert_eq!(dh.snapshot().count, 3);
        dh.observe_secs(&NANO_SPEC, -5.0);
        assert_eq!(dh.snapshot().count, 4);
    }
}
