//! Lock-free, packed atomic metric primitives (ADR-018 / ADR-020).
//!
//! * [`Counter`] — packed 8-byte `AtomicU64` (NOT 64-byte `CachePadded`), single
//!   relaxed `fetch_add` per observation.
//! * [`ShardedCounter`] — packed per-worker `[Counter; SHARDS]` array, summed at
//!   scrape time.
//! * [`Gauge`] / [`FloatGauge`] — packed 8-byte signed integer and IEEE-754 float
//!   gauges with an RAII [`InflightGuard`].
//! * [`Histogram`] — compact 32-bit non-cumulative `AtomicU32` buckets (saturating at
//!   `u32::MAX` so buckets never wrap) plus saturating fixed-point `AtomicU64` sum
//!   (exactly 72 bytes for 15 finite buckets + `+Inf`). Prefer [`Histogram64`] for
//!   high-rate or long-lived control-plane series.
//! * [`Histogram64`] — wide 64-bit `AtomicU64` bucket histogram + saturating
//!   fixed-point `AtomicU64` sum used by all built-in Kubernetes control-plane series
//!   so buckets never roll over after 2^32 observations.
//! * [`FastHistogram`] — strictly **single atomic op per observation** (`AtomicU64`
//!   bucket increment only, zero `_sum` atomic on the hot path), prefix-summed at
//!   scrape time with optional midpoint-estimated `_sum`.
//! * [`SparseHistogram`] — on-first-observation `OnceLock<Box<Histogram64<N>>>` that
//!   allocates 0 heap bytes until observed and is omitted from `/metrics` scrapes
//!   while empty.

use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Maximum finite duration in seconds representable as integer nanoseconds without
/// overflowing `u64`. Any finite `secs >= MAX_OBSERVABLE_SECS` is routed to the
/// `+Inf` bucket without corrupting `_sum`.
const MAX_OBSERVABLE_SECS: f64 = (u64::MAX as f64) / 1_000_000_000.0;

#[inline]
fn saturating_inc_u32(atom: &AtomicU32) {
    let mut cur = atom.load(Ordering::Relaxed);
    while let Some(next) = cur.checked_add(1) {
        match atom.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(actual) => cur = actual,
        }
    }
}

#[inline]
fn saturating_add_u64(atom: &AtomicU64, delta: u64) {
    if delta == 0 {
        return;
    }
    let mut cur = atom.load(Ordering::Relaxed);
    while cur != u64::MAX {
        let next = cur.saturating_add(delta);
        match atom.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(actual) => cur = actual,
        }
    }
}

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
        if let Some(shard) = self.shards.get(worker_id % SHARDS) {
            shard.inc();
        }
    }

    /// Increments `worker_id % SHARDS` by `delta` using a single relaxed atomic op.
    #[inline]
    pub fn inc_by(&self, worker_id: usize, delta: u64) {
        if let Some(shard) = self.shards.get(worker_id % SHARDS) {
            shard.inc_by(delta);
        }
    }

    /// Sums all shards to produce the aggregate counter value.
    #[inline]
    #[must_use]
    pub fn get(&self) -> u64 {
        self.shards
            .iter()
            .fold(0u64, |total, shard| total.wrapping_add(shard.get()))
    }

    /// Resets all shards to zero.
    #[inline]
    pub fn reset(&self) {
        for shard in &self.shards {
            shard.reset();
        }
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

    /// Raises the gauge to `value` if `value` is greater than its current value.
    #[inline]
    pub fn set_max(&self, value: i64) {
        self.0.fetch_max(value, Ordering::Relaxed);
    }

    /// Reads the current gauge value.
    #[inline]
    #[must_use]
    pub fn get(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }

    /// Resets the gauge to zero.
    #[inline]
    pub fn reset(&self) {
        self.0.store(0, Ordering::Relaxed);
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

    /// Resets the float gauge to `0.0`.
    #[inline]
    pub fn reset(&self) {
        self.0.store(0, Ordering::Relaxed);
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
/// label strings so scraping never needs to format bucket bounds. Both constructors
/// enforce at compile time (`const fn`) that `bounds` are strictly ascending and that
/// every `le_labels[i]` parses to the exact fixed-point value `bounds[i]`.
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
    /// ascending or if any `le_labels[i]` does not parse to `bounds_ns[i]`.
    #[must_use]
    pub const fn new_nanos(bounds_ns: [u64; N], le_labels: [&'static str; N]) -> Self {
        Self::assert_strictly_ascending(&bounds_ns);
        Self::assert_labels_match_bounds(&bounds_ns, &le_labels, FixedScale::Nanoseconds);
        Self {
            bounds: bounds_ns,
            le_labels,
            scale: FixedScale::Nanoseconds,
        }
    }

    /// Constructs a raw integer-unit [`BucketSpec`] (e.g., bytes or batch sizes).
    ///
    /// # Panics
    /// Panics (at compile time in `const` context) if `bounds` are not strictly
    /// ascending or if any `le_labels[i]` does not parse to `bounds[i]`.
    #[must_use]
    pub const fn new_units(bounds: [u64; N], le_labels: [&'static str; N]) -> Self {
        Self::assert_strictly_ascending(&bounds);
        Self::assert_labels_match_bounds(&bounds, &le_labels, FixedScale::Units);
        Self {
            bounds,
            le_labels,
            scale: FixedScale::Units,
        }
    }

    // BCE: `const fn` compile-time validation loop with `1 <= i < N`.
    #[allow(clippy::indexing_slicing)]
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

    // BCE: `const fn` compile-time validation loop with `0 <= i < N` matching both `[_; N]` arrays.
    #[allow(clippy::indexing_slicing)]
    const fn assert_labels_match_bounds(
        bounds: &[u64; N],
        le_labels: &[&'static str; N],
        scale: FixedScale,
    ) {
        let mut i = 0usize;
        while i < N {
            let parsed = parse_le_label_fixed(le_labels[i], scale);
            assert!(
                parsed == bounds[i],
                "histogram le_labels[i] must parse to exact bounds[i]"
            );
            i += 1;
        }
    }

    /// Branchless bucket lookup returning `0..N` for finite buckets (`value <= bounds[i]`)
    /// or `N` for the `+Inf` overflow bucket (`value > bounds[N - 1]`).
    ///
    /// Equals the number of bounds strictly below `value`: a linear scan for
    /// `N < BINARY_SEARCH_MIN_BOUNDS`, a branchless binary search above. Both agree for
    /// any ascending `bounds`, which both constructors enforce.
    #[inline]
    #[must_use]
    pub fn bucket_index(&self, value: u64) -> usize {
        bucket_index_by(&self.bounds, value, |v, bound| v > bound)
    }
}

/// Smallest bound count looked up by branchless binary search instead of a linear scan.
///
/// Comparisons per lookup: linear is always `N`; the binary search below is
/// `ceil(log2 N) + 1` (`N = 15`: 4 + 1 = 5; `23..=25` built-in ladders: 5 + 1 = 6). The
/// linear fold has no loop-carried load dependency and LLVM can vectorise it, so it wins
/// for small `N` even with more comparisons; the binary search is a chain of dependent
/// load + compare + select steps. 15 is the handoff's crossover estimate and splits the
/// built-in ladders between the 11-bucket `PROMETHEUS_DEF_BUCKETS` (linear) and the
/// 15/23/24/25-bucket ladders (binary). Unmeasured: confirm with a release-mode
/// `instructions:u` / cycles A/B over N in {11, 14, 15, 23, 25} before trusting the cutover.
const BINARY_SEARCH_MIN_BOUNDS: usize = 15;

/// Bucket lookup with an injectable `value > bound` comparison, so unit tests can count
/// comparisons per lookup; [`BucketSpec::bucket_index`] passes the plain comparison,
/// which inlines away.
///
/// Returns the number of `bounds` strictly below `value` (`bounds` ascending). For
/// `N >= BINARY_SEARCH_MIN_BOUNDS` this is the `slice::partition_point` lower bound with
/// the window halved via an arithmetic select (no data-dependent branch): `base` only
/// advances by `half` when `bounds[base + half] < value`, preserving
/// `bounds[..base] < value` and `base + size <= N`, so every probe index is `< N`.
#[inline]
fn bucket_index_by<const N: usize>(
    bounds: &[u64; N],
    value: u64,
    mut above: impl FnMut(u64, u64) -> bool,
) -> usize {
    if N < BINARY_SEARCH_MIN_BOUNDS {
        return bounds
            .iter()
            .fold(0usize, |idx, &bound| idx + usize::from(above(value, bound)));
    }
    let mut base = 0usize;
    let mut size = N;
    while size > 1 {
        let half = size / 2;
        // `base + half < base + size <= N`: the `u64::MAX` fallback is never taken.
        let probe = bounds.get(base + half).copied().unwrap_or(u64::MAX);
        base += half * usize::from(above(value, probe));
        size -= half;
    }
    let last = bounds.get(base).copied().unwrap_or(u64::MAX);
    base + usize::from(above(value, last))
}

// BCE: `const fn` byte loop with `i < bytes.len()` (iterators are not `const` on MSRV 1.85).
#[allow(clippy::indexing_slicing, clippy::expect_used)]
const fn parse_le_label_fixed(label: &str, scale: FixedScale) -> u64 {
    let bytes = label.as_bytes();
    assert!(!bytes.is_empty(), "histogram le label must not be empty");
    match scale {
        FixedScale::Units => {
            let mut val = 0u64;
            let mut i = 0usize;
            while i < bytes.len() {
                let b = bytes[i];
                assert!(
                    b.is_ascii_digit(),
                    "unit histogram le label must contain only ASCII digits"
                );
                val = val
                    .checked_mul(10)
                    .expect("unit histogram le label overflows u64");
                val = val
                    .checked_add((b - b'0') as u64)
                    .expect("unit histogram le label overflows u64");
                i += 1;
            }
            val
        }
        FixedScale::Nanoseconds => {
            let mut secs = 0u64;
            let mut nanos_frac = 0u64;
            let mut frac_digits = 0usize;
            let mut seen_dot = false;
            let mut seen_digit = false;
            let mut i = 0usize;
            while i < bytes.len() {
                let b = bytes[i];
                assert!(
                    b == b'.' || b.is_ascii_digit(),
                    "duration histogram le label contains invalid character"
                );
                if b == b'.' {
                    assert!(!seen_dot, "duration histogram le label has multiple '.'");
                    seen_dot = true;
                } else {
                    seen_digit = true;
                    let d = (b - b'0') as u64;
                    if !seen_dot {
                        secs = secs
                            .checked_mul(10)
                            .expect("duration histogram le label seconds overflow");
                        secs = secs
                            .checked_add(d)
                            .expect("duration histogram le label seconds overflow");
                    } else {
                        assert!(
                            frac_digits < 9,
                            "duration histogram le label has more than 9 fractional digits"
                        );
                        nanos_frac = nanos_frac * 10 + d;
                        frac_digits += 1;
                    }
                }
                i += 1;
            }
            assert!(seen_digit, "duration histogram le label has no digits");
            while frac_digits < 9 {
                nanos_frac *= 10;
                frac_digits += 1;
            }
            let secs_ns = secs
                .checked_mul(1_000_000_000)
                .expect("duration histogram le label overflows u64 nanoseconds");
            secs_ns
                .checked_add(nanos_frac)
                .expect("duration histogram le label overflows u64 nanoseconds")
        }
    }
}

/// Consistent prefix-summed snapshot of a histogram taken at `/metrics` scrape time.
///
/// By construction from non-cumulative buckets:
/// * `cumulative_buckets[0] <= ... <= cumulative_buckets[N - 1] <= count`
/// * `+Inf` bucket count is identically equal to `count`
/// * `count == 0` implies `sum_fixed == 0`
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

/// Compact 32-bit non-cumulative atomic histogram (`AtomicU32` buckets + saturating
/// fixed-point `AtomicU64` sum).
///
/// For `N = 15` finite buckets (+ 1 `+Inf` bucket), `size_of::<Histogram<15>>() == 72` bytes
/// (vs. 2,048 bytes for `CachePadded` buckets).
///
/// ### Overflow & Concurrency Limits
/// * Each individual bucket uses a saturating `AtomicU32` increment capped at `u32::MAX`
///   (`4,294,967,295`) so a high-rate bucket **never wraps back to 0**.
/// * `_sum` uses saturating `AtomicU64` accumulation so it **never wraps**.
/// * For long-lived or high-rate control-plane series where a single bucket may approach
///   `2^32` observations, prefer [`Histogram64`].
/// * For a strictly single-atomic-op hot path without `_sum` tracking, use [`FastHistogram`].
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
    /// Creates an empty compact 32-bit-bucket histogram (usable in `static` and `const`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sum: AtomicU64::new(0),
            finite: [const { AtomicU32::new(0) }; N],
            inf: AtomicU32::new(0),
        }
    }

    #[inline]
    fn inc_inf(&self) {
        saturating_inc_u32(&self.inf);
    }

    /// Records a raw fixed-point observation (nanoseconds for duration specs, raw units
    /// for integer specs).
    ///
    /// Bucket counts saturate at `u32::MAX` and `_sum` saturates at `u64::MAX`.
    #[inline]
    pub fn observe_raw(&self, spec: &BucketSpec<N>, value: u64) {
        let idx = spec.bucket_index(value);
        if let Some(bucket) = self.finite.get(idx) {
            saturating_inc_u32(bucket);
        } else {
            self.inc_inf();
        }
        saturating_add_u64(&self.sum, value);
    }

    /// Records a [`Duration`] observation (for nanosecond-scaled duration specs) with
    /// zero floating-point arithmetic on the hot path.
    ///
    /// Durations exceeding `u64::MAX` nanoseconds (~584 years) increment the `+Inf`
    /// bucket without saturating or corrupting `_sum`.
    #[inline]
    pub fn observe_duration(&self, spec: &BucketSpec<N>, duration: Duration) {
        let nanos = duration.as_nanos();
        if nanos > u128::from(u64::MAX) {
            self.inc_inf();
            return;
        }
        #[allow(clippy::cast_possible_truncation)] // `nanos <= u64::MAX` checked above.
        self.observe_raw(spec, nanos as u64);
    }

    /// Records a floating-point duration in seconds (for nanosecond-scaled specs).
    ///
    /// * `NaN` observations are ignored.
    /// * Negative values (including `-Inf` and `-0.0`) clamp to `0`.
    /// * `+Inf` and finite values exceeding `u64::MAX as f64 / 1e9` increment only
    ///   the `+Inf` bucket without overflowing `_sum`.
    /// * Finite representable values round to the nearest nanosecond (`ns.round() as u64`).
    #[inline]
    pub fn observe_secs(&self, spec: &BucketSpec<N>, secs: f64) {
        if secs.is_nan() {
            return;
        }
        if secs <= 0.0 {
            self.observe_raw(spec, 0);
            return;
        }
        if !secs.is_finite() || secs >= MAX_OBSERVABLE_SECS {
            self.inc_inf();
            return;
        }
        let ns = (secs * 1_000_000_000.0).round();
        if ns >= (u64::MAX as f64) {
            self.inc_inf();
            return;
        }
        #[allow(
            clippy::cast_sign_loss,
            clippy::cast_possible_truncation,
            reason = "secs > 0.0 and finite < MAX_OBSERVABLE_SECS checked above"
        )]
        self.observe_raw(spec, ns as u64);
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
        self.finite.iter().all(|b| b.load(Ordering::Relaxed) == 0)
            && self.inf.load(Ordering::Relaxed) == 0
    }

    /// Resets all bucket counts and `_sum` to zero.
    #[inline]
    pub fn reset(&self) {
        self.sum.store(0, Ordering::Relaxed);
        for bucket in &self.finite {
            bucket.store(0, Ordering::Relaxed);
        }
        self.inf.store(0, Ordering::Relaxed);
    }

    /// Takes a prefix-summed scrape snapshot.
    #[must_use]
    pub fn snapshot(&self) -> HistogramSnapshot<N> {
        let mut cumulative_buckets = [0u64; N];
        let mut acc = 0u64;
        for (src, dst) in self.finite.iter().zip(&mut cumulative_buckets) {
            acc = acc.saturating_add(u64::from(src.load(Ordering::Relaxed)));
            *dst = acc;
        }
        let count = acc.saturating_add(u64::from(self.inf.load(Ordering::Relaxed)));
        let sum_fixed = if count == 0 {
            0
        } else {
            self.sum.load(Ordering::Relaxed)
        };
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

/// Wide non-cumulative atomic histogram (`AtomicU64` buckets + saturating `AtomicU64` sum)
/// for high-rate control-plane series so buckets never roll over after `2^32` observations.
///
/// Recording an observation performs one relaxed `AtomicU64::fetch_add(1)` on the single
/// matching non-cumulative bucket plus a saturating `AtomicU64` sum update. For a strictly
/// single-atomic-op hot path without `_sum` tracking, see [`FastHistogram`].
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
    /// Creates an empty 64-bit-bucket histogram (usable in `static` and `const`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sum: AtomicU64::new(0),
            finite: [const { AtomicU64::new(0) }; N],
            inf: AtomicU64::new(0),
        }
    }

    #[inline]
    fn inc_inf(&self) {
        self.inf.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a raw fixed-point observation.
    #[inline]
    pub fn observe_raw(&self, spec: &BucketSpec<N>, value: u64) {
        let idx = spec.bucket_index(value);
        if let Some(bucket) = self.finite.get(idx) {
            bucket.fetch_add(1, Ordering::Relaxed);
        } else {
            self.inc_inf();
        }
        saturating_add_u64(&self.sum, value);
    }

    /// Records a [`Duration`] observation.
    ///
    /// Durations exceeding `u64::MAX` nanoseconds (~584 years) increment the `+Inf`
    /// bucket without saturating or corrupting `_sum`.
    #[inline]
    pub fn observe_duration(&self, spec: &BucketSpec<N>, duration: Duration) {
        let nanos = duration.as_nanos();
        if nanos > u128::from(u64::MAX) {
            self.inc_inf();
            return;
        }
        #[allow(clippy::cast_possible_truncation)] // `nanos <= u64::MAX` checked above.
        self.observe_raw(spec, nanos as u64);
    }

    /// Records a floating-point duration in seconds (for nanosecond-scaled specs).
    ///
    /// * `NaN` observations are ignored.
    /// * Negative values (including `-Inf` and `-0.0`) clamp to `0`.
    /// * `+Inf` and finite values exceeding `u64::MAX as f64 / 1e9` increment only
    ///   the `+Inf` bucket without overflowing `_sum`.
    /// * Finite representable values round to the nearest nanosecond (`ns.round() as u64`).
    #[inline]
    pub fn observe_secs(&self, spec: &BucketSpec<N>, secs: f64) {
        if secs.is_nan() {
            return;
        }
        if secs <= 0.0 {
            self.observe_raw(spec, 0);
            return;
        }
        if !secs.is_finite() || secs >= MAX_OBSERVABLE_SECS {
            self.inc_inf();
            return;
        }
        let ns = (secs * 1_000_000_000.0).round();
        if ns >= (u64::MAX as f64) {
            self.inc_inf();
            return;
        }
        #[allow(
            clippy::cast_sign_loss,
            clippy::cast_possible_truncation,
            reason = "secs > 0.0 and finite < MAX_OBSERVABLE_SECS checked above"
        )]
        self.observe_raw(spec, ns as u64);
    }

    /// Starts an RAII timer that records elapsed [`Duration`] into this histogram on drop.
    #[inline]
    #[must_use]
    pub fn start_timer<'a>(&'a self, spec: &'a BucketSpec<N>) -> Histogram64Timer<'a, N> {
        Histogram64Timer {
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
        self.finite.iter().all(|b| b.load(Ordering::Relaxed) == 0)
            && self.inf.load(Ordering::Relaxed) == 0
    }

    /// Resets all bucket counts and `_sum` to zero.
    #[inline]
    pub fn reset(&self) {
        self.sum.store(0, Ordering::Relaxed);
        for bucket in &self.finite {
            bucket.store(0, Ordering::Relaxed);
        }
        self.inf.store(0, Ordering::Relaxed);
    }

    /// Takes a prefix-summed scrape snapshot.
    #[must_use]
    pub fn snapshot(&self) -> HistogramSnapshot<N> {
        let mut cumulative_buckets = [0u64; N];
        let mut acc = 0u64;
        for (src, dst) in self.finite.iter().zip(&mut cumulative_buckets) {
            acc = acc.saturating_add(src.load(Ordering::Relaxed));
            *dst = acc;
        }
        let count = acc.saturating_add(self.inf.load(Ordering::Relaxed));
        let sum_fixed = if count == 0 {
            0
        } else {
            self.sum.load(Ordering::Relaxed)
        };
        HistogramSnapshot {
            cumulative_buckets,
            count,
            sum_fixed,
        }
    }
}

/// RAII timer that observes elapsed duration into a [`Histogram64`] when dropped or stopped.
#[derive(Debug)]
pub struct Histogram64Timer<'a, const N: usize> {
    histogram: &'a Histogram64<N>,
    spec: &'a BucketSpec<N>,
    start: Instant,
    recorded: bool,
}

impl<const N: usize> Histogram64Timer<'_, N> {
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

impl<const N: usize> Drop for Histogram64Timer<'_, N> {
    #[inline]
    fn drop(&mut self) {
        if !self.recorded {
            self.histogram
                .observe_duration(self.spec, self.start.elapsed());
        }
    }
}

/// Ultra-fast bucket-only non-cumulative histogram executing **exactly one relaxed atomic
/// operation per observation** (zero `_sum` atomic and zero CAS loops on the hot path).
///
/// Use `FastHistogram` on hot data paths where only quantile/SLO buckets are needed or
/// where midpoint-estimated `_sum` at scrape time is acceptable. When exact `_sum` is
/// required, use [`Histogram64`] (or compact [`Histogram`]).
#[derive(Debug)]
pub struct FastHistogram<const N: usize> {
    finite: [AtomicU64; N],
    inf: AtomicU64,
}

const _: () = assert!(core::mem::size_of::<FastHistogram<15>>() == 128);

impl<const N: usize> Default for FastHistogram<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FastHistogram<N> {
    /// Creates an empty single-atomic-op bucket histogram (usable in `static` and `const`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            finite: [const { AtomicU64::new(0) }; N],
            inf: AtomicU64::new(0),
        }
    }

    /// Records a raw fixed-point observation using **one** relaxed `AtomicU64::fetch_add(1)`.
    #[inline]
    pub fn observe_raw(&self, spec: &BucketSpec<N>, value: u64) {
        let idx = spec.bucket_index(value);
        if let Some(bucket) = self.finite.get(idx) {
            bucket.fetch_add(1, Ordering::Relaxed);
        } else {
            self.inf.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a [`Duration`] observation using **one** relaxed `AtomicU64::fetch_add(1)`.
    #[inline]
    pub fn observe_duration(&self, spec: &BucketSpec<N>, duration: Duration) {
        let nanos = duration.as_nanos();
        if nanos > u128::from(u64::MAX) {
            self.inf.fetch_add(1, Ordering::Relaxed);
            return;
        }
        #[allow(clippy::cast_possible_truncation)] // `nanos <= u64::MAX` checked above.
        self.observe_raw(spec, nanos as u64);
    }

    /// Records a floating-point duration in seconds using **one** relaxed `AtomicU64::fetch_add(1)`.
    #[inline]
    pub fn observe_secs(&self, spec: &BucketSpec<N>, secs: f64) {
        if secs.is_nan() {
            return;
        }
        if secs <= 0.0 {
            self.observe_raw(spec, 0);
            return;
        }
        if !secs.is_finite() || secs >= MAX_OBSERVABLE_SECS {
            self.inf.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let ns = (secs * 1_000_000_000.0).round();
        if ns >= (u64::MAX as f64) {
            self.inf.fetch_add(1, Ordering::Relaxed);
            return;
        }
        #[allow(
            clippy::cast_sign_loss,
            clippy::cast_possible_truncation,
            reason = "secs > 0.0 and finite < MAX_OBSERVABLE_SECS checked above"
        )]
        self.observe_raw(spec, ns as u64);
    }

    /// Returns `true` if no observations have been recorded yet.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.finite.iter().all(|b| b.load(Ordering::Relaxed) == 0)
            && self.inf.load(Ordering::Relaxed) == 0
    }

    /// Resets all bucket counts to zero.
    #[inline]
    pub fn reset(&self) {
        for bucket in &self.finite {
            bucket.store(0, Ordering::Relaxed);
        }
        self.inf.store(0, Ordering::Relaxed);
    }

    /// Takes an exact bucket-only prefix-summed snapshot (`sum_fixed == 0`).
    #[must_use]
    pub fn snapshot_buckets(&self) -> HistogramSnapshot<N> {
        let mut cumulative_buckets = [0u64; N];
        let mut acc = 0u64;
        for (src, dst) in self.finite.iter().zip(&mut cumulative_buckets) {
            acc = acc.saturating_add(src.load(Ordering::Relaxed));
            *dst = acc;
        }
        let count = acc.saturating_add(self.inf.load(Ordering::Relaxed));
        HistogramSnapshot {
            cumulative_buckets,
            count,
            sum_fixed: 0,
        }
    }

    /// Takes a prefix-summed snapshot with `sum_fixed` estimated from bucket midpoints
    /// (and the highest finite bound for `+Inf` samples).
    #[must_use]
    pub fn snapshot_estimated(&self, spec: &BucketSpec<N>) -> HistogramSnapshot<N> {
        let mut cumulative_buckets = [0u64; N];
        let mut acc = 0u64;
        let mut est_sum = 0u64;
        let mut prev_bound = 0u64;
        for ((src, dst), &bound) in self
            .finite
            .iter()
            .zip(&mut cumulative_buckets)
            .zip(&spec.bounds)
        {
            let bucket_count = src.load(Ordering::Relaxed);
            acc = acc.saturating_add(bucket_count);
            *dst = acc;
            let midpoint = prev_bound.saturating_add(bound.saturating_sub(prev_bound) / 2);
            est_sum = est_sum.saturating_add(bucket_count.saturating_mul(midpoint));
            prev_bound = bound;
        }
        let inf_count = self.inf.load(Ordering::Relaxed);
        let count = acc.saturating_add(inf_count);
        if let Some(&last_bound) = spec.bounds.last() {
            est_sum = est_sum.saturating_add(inf_count.saturating_mul(last_bound));
        }
        HistogramSnapshot {
            cumulative_buckets,
            count,
            sum_fixed: est_sum,
        }
    }
}

/// On-first-observation sparse wrapper around [`Histogram64`] (Track 10 §2.3).
///
/// Before any observation is recorded, a `SparseHistogram` occupies only a single
/// [`OnceLock<Box<Histogram64<N>>>`] (16 bytes on 64-bit targets, 0 heap bytes) and is
/// completely skipped during `/metrics` scraping. On first observation it allocates
/// the wide 64-bit [`Histogram64`] once (preventing `2^32` bucket rollover); every
/// subsequent observation performs 0 heap allocations and 0 locks.
#[derive(Debug)]
pub struct SparseHistogram<const N: usize> {
    inner: OnceLock<Box<Histogram64<N>>>,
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

    /// Returns the underlying [`Histogram64`], allocating it on first call.
    #[inline]
    pub fn get_or_init(&self) -> &Histogram64<N> {
        self.inner.get_or_init(|| Box::new(Histogram64::new()))
    }

    /// Returns the underlying [`Histogram64`] if it has already been observed.
    #[inline]
    #[must_use]
    pub fn get(&self) -> Option<&Histogram64<N>> {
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
        self.get().map(Histogram64::snapshot)
    }

    /// Resets the histogram to zero if it has been initialized (allocates 0 bytes).
    #[inline]
    pub fn reset(&self) {
        if let Some(h) = self.get() {
            h.reset();
        }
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
        let sum_before = dh.snapshot().sum_fixed;
        dh.observe_secs(&NANO_SPEC, f64::NAN);
        assert_eq!(dh.snapshot().count, 2);
        dh.observe_secs(&NANO_SPEC, f64::INFINITY);
        assert_eq!(dh.snapshot().count, 3);
        assert_eq!(dh.snapshot().sum_fixed, sum_before);
        // Huge finite secs (> u64::MAX / 1e9) must go to +Inf without overflowing _sum.
        dh.observe_secs(&NANO_SPEC, 1e15);
        assert_eq!(dh.snapshot().count, 4);
        assert_eq!(dh.snapshot().sum_fixed, sum_before);
        dh.observe_secs(&NANO_SPEC, f64::MAX);
        assert_eq!(dh.snapshot().count, 5);
        assert_eq!(dh.snapshot().sum_fixed, sum_before);
        dh.observe_secs(&NANO_SPEC, -5.0);
        assert_eq!(dh.snapshot().count, 6);
        assert_eq!(dh.snapshot().sum_fixed, sum_before);
    }

    #[test]
    fn observe_secs_rounds_instead_of_truncating_and_saturates_sum() {
        let h64 = Histogram64::<3>::new();
        // 0.029 * 1e9 == 28_999_999.999999996 in IEEE-754 f64; must round to 29_000_000 ns.
        h64.observe_secs(&NANO_SPEC, 0.029);
        assert_eq!(h64.snapshot().sum_fixed, 29_000_000);

        // Huge finite secs goes to +Inf without corrupting _sum.
        h64.observe_secs(&NANO_SPEC, 1e12);
        let snap = h64.snapshot();
        assert_eq!(snap.count, 2);
        assert_eq!(snap.cumulative_buckets, [0, 0, 1]);
        assert_eq!(snap.sum_fixed, 29_000_000);

        // Saturating _sum: adding near-u64::MAX never wraps backwards.
        h64.observe_raw(&NANO_SPEC, u64::MAX - 10);
        assert_eq!(h64.snapshot().sum_fixed, u64::MAX);
        h64.observe_raw(&NANO_SPEC, 1_000);
        assert_eq!(h64.snapshot().sum_fixed, u64::MAX);

        // Histogram64 RAII timer parity.
        let timer_h = Histogram64::<3>::new();
        {
            let t = timer_h.start_timer(&NANO_SPEC);
            let _ = t.stop();
        }
        {
            let t = timer_h.start_timer(&NANO_SPEC);
            t.discard();
        }
        {
            let _t = timer_h.start_timer(&NANO_SPEC);
        }
        assert_eq!(timer_h.snapshot().count, 2);
    }

    #[test]
    fn compact_u32_histogram_saturates_instead_of_wrapping() {
        let h = Histogram::<3>::new();
        h.finite[0].store(u32::MAX, Ordering::Relaxed);
        h.observe_raw(&UNIT_SPEC, 5);
        assert_eq!(h.finite[0].load(Ordering::Relaxed), u32::MAX);
        assert_eq!(h.snapshot().cumulative_buckets[0], u64::from(u32::MAX));
    }

    #[test]
    fn fast_histogram_single_atomic_bucket_and_estimated_sum() {
        let fh = FastHistogram::<3>::new();
        assert!(fh.is_empty());
        fh.observe_raw(&UNIT_SPEC, 5); // bucket 0 (0..=10, midpoint 5)
        fh.observe_raw(&UNIT_SPEC, 50); // bucket 1 (10..=100, midpoint 55)
        fh.observe_raw(&UNIT_SPEC, 5000); // +Inf (estimate 1000)
        assert!(!fh.is_empty());

        let exact_buckets = fh.snapshot_buckets();
        assert_eq!(exact_buckets.cumulative_buckets, [1, 2, 2]);
        assert_eq!(exact_buckets.count, 3);
        assert_eq!(exact_buckets.sum_fixed, 0);

        let est = fh.snapshot_estimated(&UNIT_SPEC);
        assert_eq!(est.cumulative_buckets, [1, 2, 2]);
        assert_eq!(est.count, 3);
        assert_eq!(est.sum_fixed, 5 + 55 + 1000);
    }

    #[test]
    #[should_panic(expected = "histogram le_labels[i] must parse to exact bounds[i]")]
    fn mismatched_le_label_panics() {
        let _spec = BucketSpec::new_nanos([1_000_000], ["0.002"]);
    }

    /// Worst-case `value > bound` comparisons one `bucket_index` lookup performs over
    /// `N` ascending bounds, probing every value on, between, below and above the bounds.
    fn max_bucket_index_comparisons<const N: usize>() -> usize {
        let bounds: [u64; N] = core::array::from_fn(|i| (i as u64 + 1) * 10);
        let mut worst = 0usize;
        for value in 0..=(N as u64 + 2) * 10 {
            let mut comparisons = 0usize;
            let _idx = bucket_index_by(&bounds, value, |v, bound| {
                comparisons += 1;
                v > bound
            });
            worst = worst.max(comparisons);
        }
        worst
    }

    /// Measurement probe: worst-case comparisons per `bucket_index` for
    /// `N` in {5, 14, 15, 30, 60}, summed (the per-`N` values are in the message).
    #[test]
    fn bucket_index_comparisons_probe() {
        let per_n = [
            max_bucket_index_comparisons::<5>(),
            max_bucket_index_comparisons::<14>(),
            max_bucket_index_comparisons::<15>(),
            max_bucket_index_comparisons::<30>(),
            max_bucket_index_comparisons::<60>(),
        ];
        let n: usize = per_n.iter().sum();
        const BUCKET_INDEX_CMPS_BUDGET: usize = 37;
        assert!(
            n <= BUCKET_INDEX_CMPS_BUDGET,
            "BUCKET_INDEX_CMPS measured {n} (N=5,14,15,30,60: {per_n:?})"
        );
    }
}
