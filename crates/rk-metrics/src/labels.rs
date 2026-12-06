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
use core::sync::atomic::{AtomicUsize, Ordering};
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

/// One entry stored inside a [`LabeledTable`].
#[derive(Debug)]
struct LabeledEntry<T, const K: usize> {
    values: [Cow<'static, str>; K],
    metric: T,
}

type SlotSlice<T, const K: usize> = Box<[OnceLock<Box<LabeledEntry<T, K>>>]>;

/// Fixed-capacity, append-only open-domain labeled metric table.
///
/// * **Zero upfront heap allocation**: [`Self::new`] is `const fn` and allocates 0 heap
///   bytes until the first series is registered. Each slot holds only an
///   `OnceLock<Box<LabeledEntry<T, K>>>` (16 bytes on 64-bit targets), so large metric
///   values such as `Histogram64<23>` are only allocated when a series is actually
///   registered.
/// * **Registration** (cold path: first observation of a new label tuple, CRD install,
///   or workqueue creation) takes a short internal `Mutex` to deduplicate labels and
///   assign the next slot in `0..capacity`, scanning only newly added tail slots.
/// * **Hot-path lookup by [`SeriesId`]** (`get_by_id`) is a direct bounds-checked load
///   from an immutable slice — **0 locks, 0 hashing, 0 heap allocations**.
/// * **Hot-path lookup by label values** (`get_by_labels`) scans `0..len` lock-free
///   with **0 locks and 0 heap allocations**.
/// * **Single-pass full-table drop**: once `len == capacity`, unknown label tuples return
///   `None` and increment [`Self::dropped_count`] immediately after the single lock-free
///   scan (0 locks, 0 redundant scans).
/// * **Scrape** (`iter`) scans `0..len` lock-free with **0 locks and 0 heap allocations**.
#[derive(Debug)]
pub struct LabeledTable<T, const K: usize> {
    label_names: [&'static str; K],
    capacity: usize,
    slots: OnceLock<SlotSlice<T, K>>,
    len: AtomicUsize,
    reg_lock: Mutex<()>,
    dropped: Counter,
}

impl<T, const K: usize> LabeledTable<T, K> {
    /// Creates a new bounded labeled table with the given `label_names` and maximum
    /// `capacity` distinct series. Allocates 0 heap bytes until first registration.
    #[must_use]
    pub const fn new(label_names: [&'static str; K], capacity: usize) -> Self {
        Self {
            label_names,
            capacity,
            slots: OnceLock::new(),
            len: AtomicUsize::new(0),
            reg_lock: Mutex::new(()),
            dropped: Counter::new(),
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
        let slots = self.slots.get()?;
        slots.get(id.0).and_then(OnceLock::get).map(|e| &e.metric)
    }

    /// Lock-free, zero-allocation metric lookup by label values.
    #[inline]
    #[must_use]
    pub fn get_by_labels(&self, values: [&str; K]) -> Option<&T> {
        let n = self.len.load(Ordering::Acquire);
        if n == 0 {
            return None;
        }
        let slots = self.slots.get()?;
        for slot in slots.iter().take(n) {
            if let Some(entry) = slot.get() {
                if labels_eq(&entry.values, &values) {
                    return Some(&entry.metric);
                }
            }
        }
        None
    }

    /// Registers a label tuple with owned/borrowed strings, deduplicating against
    /// existing entries. Returns `None` if capacity is exhausted.
    pub fn register(&self, values: [&str; K], init: impl FnOnce() -> T) -> Option<SeriesId> {
        let (found, scanned) = self.scan_lock_free(&values);
        if let Some(id) = found {
            return Some(id);
        }
        if scanned >= self.capacity {
            self.dropped.inc();
            return None;
        }
        self.register_slow(scanned, &values, || {
            let owned_values = values.map(|s| Cow::Owned(s.to_owned()));
            Box::new(LabeledEntry {
                values: owned_values,
                metric: init(),
            })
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
            self.dropped.inc();
            return None;
        }
        self.register_slow(scanned, &values, || {
            let borrowed_values = values.map(Cow::Borrowed);
            Box::new(LabeledEntry {
                values: borrowed_values,
                metric: init(),
            })
        })
    }

    /// Returns the metric for `values`, registering it on first observation.
    ///
    /// After the first observation of a label tuple, subsequent calls take the
    /// lock-free, zero-allocation fast path. When the table is full, unknown label
    /// tuples are dropped after a single lock-free scan (never triple-scanned).
    #[inline]
    pub fn get_or_register(&self, values: [&str; K], init: impl FnOnce() -> T) -> Option<&T> {
        let n = self.len.load(Ordering::Acquire);
        if n > 0 {
            if let Some(slots) = self.slots.get() {
                for slot in slots.iter().take(n) {
                    if let Some(entry) = slot.get() {
                        if labels_eq(&entry.values, &values) {
                            return Some(&entry.metric);
                        }
                    }
                }
            }
        }
        if n >= self.capacity {
            self.dropped.inc();
            return None;
        }
        let id = self.register_slow(n, &values, || {
            let owned_values = values.map(|s| Cow::Owned(s.to_owned()));
            Box::new(LabeledEntry {
                values: owned_values,
                metric: init(),
            })
        })?;
        self.get_by_id(id)
    }

    /// Lock-free, zero-allocation iterator over all registered `(label_values, &metric)`
    /// entries for `/metrics` scraping.
    pub fn iter(&self) -> impl Iterator<Item = (&[Cow<'static, str>; K], &T)> {
        let n = self.len.load(Ordering::Acquire);
        let slice: &[OnceLock<Box<LabeledEntry<T, K>>>] = if n == 0 {
            &[]
        } else {
            self.slots
                .get()
                .and_then(|slots| slots.get(..n))
                .unwrap_or(&[])
        };
        slice
            .iter()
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

    #[inline]
    fn scan_lock_free(&self, values: &[&str; K]) -> (Option<SeriesId>, usize) {
        let n = self.len.load(Ordering::Acquire);
        if n == 0 {
            return (None, 0);
        }
        if let Some(slots) = self.slots.get() {
            for (idx, slot) in slots.iter().take(n).enumerate() {
                if let Some(entry) = slot.get() {
                    if labels_eq(&entry.values, values) {
                        return (Some(SeriesId(idx)), n);
                    }
                }
            }
        }
        (None, n)
    }

    #[cold]
    fn register_slow(
        &self,
        scanned: usize,
        values: &[&str; K],
        make_entry: impl FnOnce() -> Box<LabeledEntry<T, K>>,
    ) -> Option<SeriesId> {
        let _guard = self
            .reg_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cur_n = self.len.load(Ordering::Acquire);
        if cur_n > scanned {
            if let Some(tail) = self.slots.get().and_then(|s| s.get(scanned..cur_n)) {
                for (offset, slot) in tail.iter().enumerate() {
                    if let Some(entry) = slot.get() {
                        if labels_eq(&entry.values, values) {
                            return Some(SeriesId(scanned + offset));
                        }
                    }
                }
            }
        }
        if cur_n >= self.capacity {
            self.dropped.inc();
            return None;
        }
        let slots = self.slots.get_or_init(|| {
            let mut v = Vec::with_capacity(self.capacity);
            v.resize_with(self.capacity, OnceLock::new);
            v.into_boxed_slice()
        });
        if let Some(slot) = slots.get(cur_n) {
            let _entry = slot.get_or_init(make_entry);
        }
        self.len.store(cur_n + 1, Ordering::Release);
        Some(SeriesId(cur_n))
    }
}

#[inline]
fn labels_eq<const K: usize>(a: &[Cow<'static, str>; K], b: &[&str; K]) -> bool {
    a.iter().zip(b).all(|(x, y)| x.as_ref() == *y)
}
