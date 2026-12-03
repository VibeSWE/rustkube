//! Compile-time enum label tables and bounded open-domain labeled series tables.
//!
//! * **Fixed-domain enum tables** ([`EnumCounterTable`], [`EnumGaugeTable`],
//!   [`EnumHistogramTable`]): zero locks, zero hashing, zero heap allocations, immune
//!   to cardinality bombs.
//! * **Bounded open-domain tables** ([`LabeledTable`]): lock-free read/scrape and
//!   O(1) [`SeriesId`]-indexed hot paths with a hard series cap so arbitrary resource
//!   or queue names can never OOM the control plane.

use core::marker::PhantomData;
use core::sync::atomic::{AtomicUsize, Ordering};
use std::borrow::Cow;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crate::primitives::{BucketSpec, Counter, Gauge, SparseHistogram};

/// A finite, compile-time-bounded Prometheus label domain (e.g., HTTP verb, status code,
/// scheduling result).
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
    pub fn get(&self, label: L) -> &Counter {
        &self.counters[label.index()]
    }

    /// Increments the counter for `label` by 1.
    #[inline]
    pub fn inc(&self, label: L) {
        self.counters[label.index()].inc();
    }

    /// Increments the counter for `label` by `delta`.
    #[inline]
    pub fn inc_by(&self, label: L, delta: u64) {
        self.counters[label.index()].inc_by(delta);
    }

    /// Iterates over `(variant, &Counter)` pairs in canonical enum order.
    pub fn iter(&self) -> impl Iterator<Item = (L, &Counter)> {
        L::ALL.iter().copied().zip(self.counters.iter())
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
    pub fn get(&self, label: L) -> &Gauge {
        &self.gauges[label.index()]
    }

    /// Sets the gauge for `label` to `value`.
    #[inline]
    pub fn set(&self, label: L, value: i64) {
        self.gauges[label.index()].set(value);
    }

    /// Iterates over `(variant, &Gauge)` pairs in canonical enum order.
    pub fn iter(&self) -> impl Iterator<Item = (L, &Gauge)> {
        L::ALL.iter().copied().zip(self.gauges.iter())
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
    pub fn get(&self, label: L) -> &SparseHistogram<B> {
        &self.histograms[label.index()]
    }

    /// Observes a [`Duration`] for `label`.
    #[inline]
    pub fn observe_duration(&self, label: L, spec: &BucketSpec<B>, duration: Duration) {
        self.histograms[label.index()].observe_duration(spec, duration);
    }

    /// Observes a floating-point duration in seconds for `label`.
    #[inline]
    pub fn observe_secs(&self, label: L, spec: &BucketSpec<B>, secs: f64) {
        self.histograms[label.index()].observe_secs(spec, secs);
    }

    /// Observes a raw fixed-point value for `label`.
    #[inline]
    pub fn observe_raw(&self, label: L, spec: &BucketSpec<B>, value: u64) {
        self.histograms[label.index()].observe_raw(spec, value);
    }

    /// Iterates over `(variant, &SparseHistogram)` pairs in canonical enum order.
    pub fn iter(&self) -> impl Iterator<Item = (L, &SparseHistogram<B>)> {
        L::ALL.iter().copied().zip(self.histograms.iter())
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

/// Fixed-capacity, append-only open-domain labeled metric table.
///
/// * **Registration** (cold path: first observation of a new label tuple, CRD install,
///   or workqueue creation) takes a short internal `Mutex` to deduplicate labels and
///   assign the next slot in `0..capacity`.
/// * **Hot-path lookup by [`SeriesId`]** (`get_by_id`) is a direct bounds-checked load
///   from an immutable slice — **0 locks, 0 hashing, 0 heap allocations**.
/// * **Hot-path lookup by label values** (`get_by_labels`) scans `0..len` lock-free
///   with **0 locks and 0 heap allocations**.
/// * **Scrape** (`iter`) scans `0..len` lock-free with **0 locks and 0 heap allocations**.
/// * **Cardinality protection**: once `capacity` series are registered, further unknown
///   label sets return `None` and increment [`Self::dropped_count`] instead of growing
///   memory unboundedly.
#[derive(Debug)]
pub struct LabeledTable<T, const K: usize> {
    label_names: [&'static str; K],
    slots: Box<[OnceLock<LabeledEntry<T, K>>]>,
    len: AtomicUsize,
    reg_lock: Mutex<()>,
    dropped: Counter,
}

impl<T, const K: usize> LabeledTable<T, K> {
    /// Creates a new bounded labeled table with the given `label_names` and maximum
    /// `capacity` distinct series.
    #[must_use]
    pub fn new(label_names: [&'static str; K], capacity: usize) -> Self {
        let mut slots = Vec::with_capacity(capacity);
        slots.resize_with(capacity, OnceLock::new);
        Self {
            label_names,
            slots: slots.into_boxed_slice(),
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
    pub fn capacity(&self) -> usize {
        self.slots.len()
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
        self.slots
            .get(id.0)
            .and_then(OnceLock::get)
            .map(|e| &e.metric)
    }

    /// Lock-free, zero-allocation metric lookup by label values.
    #[inline]
    #[must_use]
    pub fn get_by_labels(&self, values: [&str; K]) -> Option<&T> {
        let n = self.len.load(Ordering::Acquire);
        for slot in &self.slots[..n] {
            if let Some(entry) = slot.get()
                && labels_eq(&entry.values, &values)
            {
                return Some(&entry.metric);
            }
        }
        None
    }

    /// Registers a label tuple with owned/borrowed strings, deduplicating against
    /// existing entries. Returns `None` if capacity is exhausted.
    pub fn register(&self, values: [&str; K], init: impl FnOnce() -> T) -> Option<SeriesId> {
        if let Some(id) = self.find_id_lock_free(&values) {
            return Some(id);
        }
        let _guard = self.reg_lock.lock().unwrap_or_else(|e| e.into_inner());
        let n = self.len.load(Ordering::Acquire);
        for (idx, slot) in self.slots[..n].iter().enumerate() {
            if let Some(entry) = slot.get()
                && labels_eq(&entry.values, &values)
            {
                return Some(SeriesId(idx));
            }
        }
        if n >= self.slots.len() {
            self.dropped.inc();
            return None;
        }
        let owned_values = core::array::from_fn(|i| Cow::Owned(values[i].to_owned()));
        let entry = LabeledEntry {
            values: owned_values,
            metric: init(),
        };
        let _ = self.slots[n].set(entry);
        self.len.store(n + 1, Ordering::Release);
        Some(SeriesId(n))
    }

    /// Registers a label tuple using `&'static str` values without allocating label strings.
    pub fn register_static(
        &self,
        values: [&'static str; K],
        init: impl FnOnce() -> T,
    ) -> Option<SeriesId> {
        if let Some(id) = self.find_id_lock_free(&values) {
            return Some(id);
        }
        let _guard = self.reg_lock.lock().unwrap_or_else(|e| e.into_inner());
        let n = self.len.load(Ordering::Acquire);
        for (idx, slot) in self.slots[..n].iter().enumerate() {
            if let Some(entry) = slot.get()
                && labels_eq(&entry.values, &values)
            {
                return Some(SeriesId(idx));
            }
        }
        if n >= self.slots.len() {
            self.dropped.inc();
            return None;
        }
        let borrowed_values = core::array::from_fn(|i| Cow::Borrowed(values[i]));
        let entry = LabeledEntry {
            values: borrowed_values,
            metric: init(),
        };
        let _ = self.slots[n].set(entry);
        self.len.store(n + 1, Ordering::Release);
        Some(SeriesId(n))
    }

    /// Returns the metric for `values`, registering it on first observation.
    ///
    /// After the first observation of a label tuple, subsequent calls take the
    /// lock-free, zero-allocation fast path.
    #[inline]
    pub fn get_or_register(&self, values: [&str; K], init: impl FnOnce() -> T) -> Option<&T> {
        if let Some(metric) = self.get_by_labels(values) {
            return Some(metric);
        }
        let id = self.register(values, init)?;
        self.get_by_id(id)
    }

    /// Lock-free, zero-allocation iterator over all registered `(label_values, &metric)`
    /// entries for `/metrics` scraping.
    pub fn iter(&self) -> impl Iterator<Item = (&[Cow<'static, str>; K], &T)> {
        let n = self.len.load(Ordering::Acquire);
        self.slots[..n]
            .iter()
            .filter_map(OnceLock::get)
            .map(|e| (&e.values, &e.metric))
    }

    #[inline]
    fn find_id_lock_free(&self, values: &[&str; K]) -> Option<SeriesId> {
        let n = self.len.load(Ordering::Acquire);
        for (idx, slot) in self.slots[..n].iter().enumerate() {
            if let Some(entry) = slot.get()
                && labels_eq(&entry.values, values)
            {
                return Some(SeriesId(idx));
            }
        }
        None
    }
}

#[inline]
fn labels_eq<const K: usize>(a: &[Cow<'static, str>; K], b: &[&str; K]) -> bool {
    let mut i = 0usize;
    while i < K {
        if a[i].as_ref() != b[i] {
            return false;
        }
        i += 1;
    }
    true
}
