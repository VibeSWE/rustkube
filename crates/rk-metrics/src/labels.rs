//! Compile-time enum label tables and bounded open-domain labeled series tables.
//!
//! * **Fixed-domain enum tables** ([`EnumCounterTable`], [`EnumGaugeTable`],
//!   [`EnumHistogramTable`]): zero locks, zero hashing, zero heap allocations, immune
//!   to cardinality bombs.
//! * **Bounded open-domain tables** ([`LabeledTable`]): lazy slot table + boxed entries
//!   so unused tables allocate 0 heap bytes upfront, lock-free O(1) [`SeriesId`]-indexed
//!   hot paths, single-pass lock-free full-table drop without triple scanning, and a hard
//!   series cap so arbitrary resource or queue names can never OOM the control plane.

use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::borrow::Cow;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crate::primitives::{BucketSpec, Counter, Gauge, SparseHistogram};

/// A finite, compile-time-bounded Prometheus label domain (e.g., HTTP verb, scheduling
/// result, container state).
pub trait LabelEnum: Copy + Eq + 'static {
    /// Total number of variants in this label domain.
    const COUNT: usize;
    /// All variants in dense index order (`0..COUNT`).
    const ALL: &'static [Self];

    /// Canonical Prometheus label value string for this variant.
    fn as_str(self) -> &'static str;

    /// Dense index in `0..COUNT`.
    fn index(self) -> usize;
}

/// Dense array of packed 8-byte [`Counter`]s keyed by a [`LabelEnum`].
#[derive(Debug)]
pub struct EnumCounterTable<L: LabelEnum, const N: usize> {
    counters: [Counter; N],
    _marker: PhantomData<L>,
}

impl<L: LabelEnum, const N: usize> Default for EnumCounterTable<L, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<L: LabelEnum, const N: usize> EnumCounterTable<L, N> {
    /// Creates a zero-initialized enum counter table.
    ///
    /// # Panics
    /// Panics at compile time if `N != L::COUNT`.
    #[must_use]
    pub const fn new() -> Self {
        assert!(N == L::COUNT, "EnumCounterTable length must match L::COUNT");
        Self {
            counters: [const { Counter::new() }; N],
            _marker: PhantomData,
        }
    }

    /// Returns the counter for `label` via a single array index.
    #[inline]
    #[must_use]
    // BCE: `LabelEnum::index()` is bounded by `L::COUNT == N` (asserted in `const new()`).
    #[allow(clippy::indexing_slicing)]
    pub fn get(&self, label: L) -> &Counter {
        &self.counters[label.index()]
    }

    /// Increments the counter for `label` by 1.
    #[inline]
    pub fn inc(&self, label: L) {
        self.get(label).inc();
    }

    /// Increments the counter for `label` by `delta`.
    #[inline]
    pub fn inc_by(&self, label: L, delta: u64) {
        self.get(label).inc_by(delta);
    }

    /// Iterates over `(variant, &Counter)` pairs in canonical enum order.
    pub fn iter(&self) -> impl Iterator<Item = (L, &Counter)> {
        L::ALL.iter().copied().zip(self.counters.iter())
    }

    /// Resets every counter in this table to zero.
    #[inline]
    pub fn reset(&self) {
        for counter in &self.counters {
            counter.reset();
        }
    }
}

/// Dense array of packed 8-byte [`Gauge`]s keyed by a [`LabelEnum`].
#[derive(Debug)]
pub struct EnumGaugeTable<L: LabelEnum, const N: usize> {
    gauges: [Gauge; N],
    _marker: PhantomData<L>,
}

impl<L: LabelEnum, const N: usize> Default for EnumGaugeTable<L, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<L: LabelEnum, const N: usize> EnumGaugeTable<L, N> {
    /// Creates a zero-initialized enum gauge table.
    ///
    /// # Panics
    /// Panics at compile time if `N != L::COUNT`.
    #[must_use]
    pub const fn new() -> Self {
        assert!(N == L::COUNT, "EnumGaugeTable length must match L::COUNT");
        Self {
            gauges: [const { Gauge::new() }; N],
            _marker: PhantomData,
        }
    }

    /// Returns the gauge for `label`.
    #[inline]
    #[must_use]
    // BCE: `LabelEnum::index()` is bounded by `L::COUNT == N` (asserted in `const new()`).
    #[allow(clippy::indexing_slicing)]
    pub fn get(&self, label: L) -> &Gauge {
        &self.gauges[label.index()]
    }

    /// Sets the gauge for `label` to `value`.
    #[inline]
    pub fn set(&self, label: L, value: i64) {
        self.get(label).set(value);
    }

    /// Iterates over `(variant, &Gauge)` pairs in canonical enum order.
    pub fn iter(&self) -> impl Iterator<Item = (L, &Gauge)> {
        L::ALL.iter().copied().zip(self.gauges.iter())
    }

    /// Resets every gauge in this table to zero.
    #[inline]
    pub fn reset(&self) {
        for gauge in &self.gauges {
            gauge.reset();
        }
    }
}

/// Dense array of on-first-observation [`SparseHistogram`]s keyed by a [`LabelEnum`].
#[derive(Debug)]
pub struct EnumHistogramTable<L: LabelEnum, const N: usize, const B: usize> {
    histograms: [SparseHistogram<B>; N],
    _marker: PhantomData<L>,
}

impl<L: LabelEnum, const N: usize, const B: usize> Default for EnumHistogramTable<L, N, B> {
    fn default() -> Self {
        Self::new()
    }
}

impl<L: LabelEnum, const N: usize, const B: usize> EnumHistogramTable<L, N, B> {
    /// Creates an empty enum histogram table (0 heap bytes until first observation).
    ///
    /// # Panics
    /// Panics at compile time if `N != L::COUNT`.
    #[must_use]
    pub const fn new() -> Self {
        assert!(
            N == L::COUNT,
            "EnumHistogramTable length must match L::COUNT"
        );
        Self {
            histograms: [const { SparseHistogram::new() }; N],
            _marker: PhantomData,
        }
    }

    /// Returns the sparse histogram slot for `label`.
    #[inline]
    #[must_use]
    // BCE: `LabelEnum::index()` is bounded by `L::COUNT == N` (asserted in `const new()`).
    #[allow(clippy::indexing_slicing)]
    pub fn get(&self, label: L) -> &SparseHistogram<B> {
        &self.histograms[label.index()]
    }

    /// Observes a [`Duration`] for `label`.
    #[inline]
    pub fn observe_duration(&self, label: L, spec: &BucketSpec<B>, duration: Duration) {
        self.get(label).observe_duration(spec, duration);
    }

    /// Observes a floating-point duration in seconds for `label`.
    #[inline]
    pub fn observe_secs(&self, label: L, spec: &BucketSpec<B>, secs: f64) {
        self.get(label).observe_secs(spec, secs);
    }

    /// Observes a raw fixed-point value for `label`.
    #[inline]
    pub fn observe_raw(&self, label: L, spec: &BucketSpec<B>, value: u64) {
        self.get(label).observe_raw(spec, value);
    }

    /// Iterates over `(variant, &SparseHistogram)` pairs in canonical enum order.
    pub fn iter(&self) -> impl Iterator<Item = (L, &SparseHistogram<B>)> {
        L::ALL.iter().copied().zip(self.histograms.iter())
    }

    /// Resets every initialized histogram in this table to zero.
    #[inline]
    pub fn reset(&self) {
        for hist in &self.histograms {
            hist.reset();
        }
    }
}

/// Opaque handle identifying a registered series in a [`LabeledTable`].
///
/// Using a [`SeriesId`] makes hot-path metric observation O(1), lock-free, and
/// zero-allocation.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct SeriesId(pub usize);

/// One entry stored inside a [`LabeledTable`]. Immutable once published.
#[derive(Debug)]
struct LabeledEntry<T, const K: usize> {
    values: [Cow<'static, str>; K],
    metric: T,
    /// [`labels_hash`] of `values` (chain walks compare it before the strings).
    hash: u64,
    /// `slot + 1` of the next entry in the same index bucket (`0` = end of chain).
    next: usize,
}

/// Process-wide callback for a [`LabeledTable`] that reaches its series cap.
type SeriesCapHook = fn(label_names: &[&'static str], capacity: usize);

static SERIES_CAP_HOOK: OnceLock<SeriesCapHook> = OnceLock::new();

/// Installs the process-wide hook run ONCE per [`LabeledTable`] the first time it
/// drops a new label tuple because it holds `capacity` series (F-196). This crate
/// has no logger: the binary installs a hook that logs a warning, so a long-running
/// server says when it stops recording new series instead of only counting the
/// drops in `rustkube_metrics_cardinality_dropped_total`. Returns `false` if a hook
/// was already installed (the first one stays).
pub fn set_series_cap_hook(hook: SeriesCapHook) -> bool {
    SERIES_CAP_HOOK.set(hook).is_ok()
}

/// Series slots per lazily allocated chunk: a table holding `n` series has
/// allocated `ceil(n / CHUNK)` chunks of `CHUNK` 16-byte slots, never its whole
/// capacity (F-196: an 8192-series table costs ~1 KiB, not 128 KiB, for its
/// first series).
const CHUNK: usize = 64;

/// Target series per hash bucket at full capacity: label lookups walk an
/// expected chain of at most this many entries however large the cap is.
const SERIES_PER_BUCKET: usize = 4;

type Slot<T, const K: usize> = OnceLock<Box<LabeledEntry<T, K>>>;
type Chunk<T, const K: usize> = [Slot<T, K>; CHUNK];

/// Storage of a [`LabeledTable`], allocated on its first registration.
#[derive(Debug)]
struct Index<T, const K: usize> {
    /// Chunk directory (`ceil(capacity / CHUNK)` entries), chunks filled in order.
    chunks: Box<[OnceLock<Box<Chunk<T, K>>>]>,
    /// Hash buckets: `slot + 1` of the newest entry of each chain (`0` = empty).
    /// Written only under the registration lock, read lock-free.
    buckets: Box<[AtomicUsize]>,
}

impl<T, const K: usize> Index<T, K> {
    fn new(capacity: usize) -> Self {
        let chunks = (0..capacity.div_ceil(CHUNK)).map(|_| OnceLock::new());
        let buckets = (capacity / SERIES_PER_BUCKET).max(1).next_power_of_two();
        Self {
            chunks: chunks.collect(),
            buckets: (0..buckets).map(|_| AtomicUsize::new(0)).collect(),
        }
    }

    #[inline]
    fn slot(&self, idx: usize) -> Option<&Slot<T, K>> {
        self.chunks.get(idx / CHUNK)?.get()?.get(idx % CHUNK)
    }

    #[inline]
    fn bucket(&self, hash: u64) -> Option<&AtomicUsize> {
        // `buckets.len()` is a power of two; truncating the hash keeps its low bits.
        #[allow(clippy::cast_possible_truncation)]
        let at = (hash as usize) & (self.buckets.len() - 1);
        self.buckets.get(at)
    }
}

/// FNV-1a hash of a label tuple.
///
/// A `0xff` separator is mixed in between fields so `["ab", "c"]` and `["a", "bc"]`
/// never collide.
#[inline]
fn labels_hash<const K: usize>(values: &[&str; K]) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = FNV_OFFSET;
    for value in values {
        for &byte in value.as_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Fixed-capacity, append-only open-domain labeled metric table.
///
/// * **Zero upfront heap allocation**: [`Self::new`] is `const fn` and allocates 0 heap
///   bytes until the first series is registered. Storage then grows in chunks of 64
///   slots (16 bytes each) plus one boxed entry per series, so large metric values
///   such as `Histogram64<23>` are only allocated when a series is actually
///   registered, and a large cap costs nothing until it is used.
/// * **Registration** (cold path: first observation of a new label tuple, CRD install,
///   or workqueue creation) takes a short internal `Mutex` to deduplicate labels and
///   append the next slot in `0..capacity`.
/// * **Hot-path lookup by [`SeriesId`]** (`get_by_id`) is two bounds-checked loads
///   (chunk, slot) — **0 locks, 0 hashing, 0 heap allocations**.
/// * **Hot-path lookup by label values** (`get_by_labels`) hashes the tuple and walks
///   one hash-bucket chain (expected ≤ 4 entries at full capacity, whatever the cap):
///   **0 locks and 0 heap allocations**.
/// * **Full-table drop**: once `len == capacity`, unknown label tuples return `None`
///   and increment [`Self::dropped_count`] after that single lock-free probe; the
///   first drop also runs the [`set_series_cap_hook`] hook.
/// * **Scrape** (`iter`) walks `0..len` in registration order with **0 locks and 0
///   heap allocations**.
#[derive(Debug)]
pub struct LabeledTable<T, const K: usize> {
    label_names: [&'static str; K],
    capacity: usize,
    index: OnceLock<Index<T, K>>,
    len: AtomicUsize,
    reg_lock: Mutex<()>,
    dropped: Counter,
    /// Set on the first dropped registration so [`set_series_cap_hook`] runs once.
    cap_reported: AtomicBool,
}

impl<T, const K: usize> LabeledTable<T, K> {
    /// Creates a new bounded labeled table with the given `label_names` and maximum
    /// `capacity` distinct series. Allocates 0 heap bytes until first registration.
    #[must_use]
    pub const fn new(label_names: [&'static str; K], capacity: usize) -> Self {
        Self {
            label_names,
            capacity,
            index: OnceLock::new(),
            len: AtomicUsize::new(0),
            reg_lock: Mutex::new(()),
            dropped: Counter::new(),
            cap_reported: AtomicBool::new(false),
        }
    }

    /// Returns the fixed Prometheus label names for this table.
    #[inline]
    #[must_use]
    pub const fn label_names(&self) -> &[&'static str; K] {
        &self.label_names
    }

    /// Returns the number of currently registered series.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.len.load(Ordering::Acquire)
    }

    /// Returns `true` if no series have been registered yet.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the maximum series capacity of this table.
    #[inline]
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Counts a registration dropped because the table is full; the first one
    /// also runs the [`set_series_cap_hook`] hook.
    #[inline]
    fn note_drop(&self) {
        self.dropped.inc();
        if !self.cap_reported.load(Ordering::Relaxed) {
            self.report_cap();
        }
    }

    #[cold]
    #[inline(never)]
    fn report_cap(&self) {
        let first = !self.cap_reported.swap(true, Ordering::AcqRel);
        if let (true, Some(hook)) = (first, SERIES_CAP_HOOK.get()) {
            hook(&self.label_names, self.capacity);
        }
    }

    /// Returns the number of registration attempts dropped because the table was full.
    #[inline]
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.get()
    }

    /// O(1) lock-free, zero-allocation metric lookup by [`SeriesId`].
    #[inline]
    #[must_use]
    pub fn get_by_id(&self, id: SeriesId) -> Option<&T> {
        self.index.get()?.slot(id.0)?.get().map(|e| &e.metric)
    }

    /// Lock-free, zero-allocation metric lookup by label values.
    #[inline]
    #[must_use]
    pub fn get_by_labels(&self, values: [&str; K]) -> Option<&T> {
        self.lookup(&values).map(|(_, metric)| metric)
    }

    /// Registers a label tuple with owned/borrowed strings, deduplicating against
    /// existing entries. Returns `None` if capacity is exhausted.
    pub fn register(&self, values: [&str; K], init: impl FnOnce() -> T) -> Option<SeriesId> {
        let (found, scanned) = self.scan_lock_free(&values);
        if let Some(id) = found {
            return Some(id);
        }
        if scanned >= self.capacity {
            self.note_drop();
            return None;
        }
        self.register_slow(&values, || {
            (values.map(|s| Cow::Owned(s.to_owned())), init())
        })
    }

    /// Registers a label tuple using `&'static str` values without allocating label strings.
    pub fn register_static(
        &self,
        values: [&'static str; K],
        init: impl FnOnce() -> T,
    ) -> Option<SeriesId> {
        let (found, scanned) = self.scan_lock_free(&values);
        if let Some(id) = found {
            return Some(id);
        }
        if scanned >= self.capacity {
            self.note_drop();
            return None;
        }
        self.register_slow(&values, || (values.map(Cow::Borrowed), init()))
    }

    /// Returns the metric for `values`, registering it on first observation.
    ///
    /// After the first observation of a label tuple, subsequent calls take the
    /// lock-free, zero-allocation fast path. When the table is full, unknown label
    /// tuples are dropped after that single lock-free probe.
    #[inline]
    pub fn get_or_register(&self, values: [&str; K], init: impl FnOnce() -> T) -> Option<&T> {
        let (found, scanned) = self.scan_lock_free(&values);
        if let Some(id) = found {
            return self.get_by_id(id);
        }
        if scanned >= self.capacity {
            self.note_drop();
            return None;
        }
        let id = self.register_slow(&values, || {
            (values.map(|s| Cow::Owned(s.to_owned())), init())
        })?;
        self.get_by_id(id)
    }

    /// Lock-free, zero-allocation iterator over all registered `(label_values, &metric)`
    /// entries (registration order) for `/metrics` scraping.
    pub fn iter(&self) -> impl Iterator<Item = (&[Cow<'static, str>; K], &T)> {
        let n = self.len.load(Ordering::Acquire);
        self.index
            .get()
            .into_iter()
            .flat_map(|ix| ix.chunks.iter())
            .map_while(OnceLock::get)
            .flat_map(|chunk| chunk.iter())
            .take(n)
            .filter_map(OnceLock::get)
            .map(|e| (&e.values, &e.metric))
    }

    /// Resets every currently registered metric in place using `reset_fn`
    /// without allocating, locking, or invalidating existing [`SeriesId`] handles.
    pub fn reset_with(&self, reset_fn: impl Fn(&T)) {
        for (_, metric) in self.iter() {
            reset_fn(metric);
        }
    }

    /// Lock-free label lookup: hash the tuple, walk its bucket chain. Every
    /// entry reachable from a bucket is fully initialized (published with
    /// `Release` after its slot was set). Zero locks and zero allocations.
    #[inline]
    fn lookup(&self, values: &[&str; K]) -> Option<(SeriesId, &T)> {
        let ix = self.index.get()?;
        let hash = labels_hash(values);
        let mut cur = ix.bucket(hash)?.load(Ordering::Acquire);
        while let Some(idx) = cur.checked_sub(1) {
            let entry = ix.slot(idx)?.get()?;
            if entry.hash == hash && labels_eq(&entry.values, values) {
                return Some((SeriesId(idx), &entry.metric));
            }
            cur = entry.next;
        }
        None
    }

    /// `(existing id, series count seen)`: the count is read first, so a miss
    /// with `count >= capacity` means the table was already full.
    #[inline]
    fn scan_lock_free(&self, values: &[&str; K]) -> (Option<SeriesId>, usize) {
        let n = self.len.load(Ordering::Acquire);
        (self.lookup(values).map(|(id, _)| id), n)
    }

    #[cold]
    fn register_slow(
        &self,
        values: &[&str; K],
        make_entry: impl FnOnce() -> ([Cow<'static, str>; K], T),
    ) -> Option<SeriesId> {
        let hash = labels_hash(values);
        let ix = self.index.get_or_init(|| Index::new(self.capacity));
        let (owned_values, metric) = make_entry();
        let mut entry = Box::new(LabeledEntry {
            values: owned_values,
            metric,
            hash,
            next: 0,
        });
        // Ensure the target chunk is allocated OUTSIDE `reg_lock` (`perf-lint`: alloc-under-lock).
        let mut prepared_chunk = self.len.load(Ordering::Acquire) / CHUNK;
        if let Some(chunk_cell) = ix.chunks.get(prepared_chunk) {
            let _ = chunk_cell.get_or_init(|| Box::new(core::array::from_fn(|_| OnceLock::new())));
        }
        loop {
            let guard = self
                .reg_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Under the lock every registered series is reachable from its bucket.
            if let Some((id, _)) = self.lookup(values) {
                return Some(id);
            }
            let cur_n = self.len.load(Ordering::Acquire);
            if cur_n >= self.capacity {
                self.note_drop();
                return None;
            }
            let chunk_idx = cur_n / CHUNK;
            let chunk_cell = ix.chunks.get(chunk_idx)?;
            let Some(chunk) = chunk_cell.get() else {
                drop(guard);
                prepared_chunk = chunk_idx;
                let _ = ix
                    .chunks
                    .get(prepared_chunk)?
                    // PERF-ALLOW(hot-loop-alloc): cold-path one-time chunk initialization outside reg_lock at CHUNK boundary
                    .get_or_init(|| Box::new(core::array::from_fn(|_| OnceLock::new())));
                continue;
            };
            let slot = chunk.get(cur_n % CHUNK)?;
            let bucket = ix.bucket(hash)?;
            entry.next = bucket.load(Ordering::Relaxed);
            // Slots are filled once, in order, under the lock.
            let Ok(()) = slot.set(entry) else {
                return None;
            };
            bucket.store(cur_n + 1, Ordering::Release);
            self.len.store(cur_n + 1, Ordering::Release);
            return Some(SeriesId(cur_n));
        }
    }
}

#[inline]
fn labels_eq<const K: usize>(a: &[Cow<'static, str>; K], b: &[&str; K]) -> bool {
    a.iter().zip(b).all(|(x, y)| x.as_ref() == *y)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_lookup_returns_the_exact_series() {
        let table: LabeledTable<Counter, 2> = LabeledTable::new(["resource", "verb"], 128);
        // 40 series in 32 buckets: some chains hold several entries.
        for i in 0..40usize {
            let resource = format!("resource-{i}");
            let verb = format!("verb-{i}");
            let id = table
                .register([resource.as_str(), verb.as_str()], Counter::new)
                .expect("series fits capacity");
            if let Some(counter) = table.get_by_id(id) {
                counter.inc_by(i as u64 + 1);
            }
        }
        for i in 0..40usize {
            let resource = format!("resource-{i}");
            let verb = format!("verb-{i}");
            // Repeated lookups exercise the scan-fill and the cached-hit paths.
            for _ in 0..3 {
                let counter = table
                    .get_by_labels([resource.as_str(), verb.as_str()])
                    .expect("registered series");
                assert_eq!(counter.get(), i as u64 + 1);
            }
        }
        // A tuple that may share a cache slot with a registered series but never exists.
        assert!(table.get_by_labels(["resource-0", "verb-1"]).is_none());
    }

    #[test]
    fn cached_lookup_still_drops_when_full() {
        let table: LabeledTable<Counter, 1> = LabeledTable::new(["k"], 8);
        for i in 0..8usize {
            let key = format!("k{i}");
            assert!(table.register([key.as_str()], Counter::new).is_some());
        }
        assert_eq!(table.dropped_count(), 0);
        assert!(table.get_or_register(["overflow"], Counter::new).is_none());
        assert_eq!(table.dropped_count(), 1);
        // Lookups keep working after the drop.
        assert!(table.get_by_labels(["k7"]).is_some());
    }

    /// F-196: storage grows chunk by chunk; ids, label lookups and scrape order
    /// stay exact across chunk boundaries and in a single-bucket table.
    #[test]
    fn chunked_slots_keep_ids_lookups_and_order() {
        for cap in [1usize, 3, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 5] {
            let table: LabeledTable<Counter, 1> = LabeledTable::new(["k"], cap);
            let keys: Vec<String> = (0..cap + 2).map(|i| format!("k{i}")).collect();
            for (i, key) in keys.iter().enumerate() {
                let id = table.register([key.as_str()], Counter::new);
                if i < cap {
                    assert_eq!(id, Some(SeriesId(i)), "cap {cap}");
                } else {
                    assert_eq!(id, None, "cap {cap}");
                }
            }
            assert_eq!(table.len(), cap);
            assert_eq!(table.dropped_count(), 2);
            let ix = table.index.get().expect("allocated");
            let used = ix.chunks.iter().filter(|c| c.get().is_some()).count();
            assert_eq!(used, cap.div_ceil(CHUNK), "cap {cap}: chunks allocated");
            for (i, key) in keys.iter().take(cap).enumerate() {
                assert_eq!(
                    table.register([key.as_str()], Counter::new),
                    Some(SeriesId(i))
                );
                table
                    .get_by_labels([key.as_str()])
                    .expect("present")
                    .inc_by(i as u64);
            }
            let scraped: Vec<(String, u64)> = table
                .iter()
                .map(|(v, c)| {
                    (
                        v.first().map(ToString::to_string).unwrap_or_default(),
                        c.get(),
                    )
                })
                .collect();
            let want: Vec<(String, u64)> = keys
                .iter()
                .take(cap)
                .enumerate()
                .map(|(i, k)| (k.clone(), i as u64))
                .collect();
            assert_eq!(scraped, want, "cap {cap}");
        }
    }
}
