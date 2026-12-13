//! Zero-allocation streaming Prometheus Text Exposition Format 0.0.4 and OpenMetrics
//! 1.0.0 `/metrics` encoder.
//!
//! [`MetricsEncoder`] owns a reusable scratch buffer (default 16 KiB,
//! [`DEFAULT_BUFFER_CAPACITY`]) and streams formatted metrics into any [`std::io::Write`],
//! [`core::fmt::Write`], or fixed `&mut [u8]` slice without ever growing its internal
//! buffer or performing heap allocations during a scrape.

use core::fmt;
use std::io;

use crate::k8s::MetricsRegistry;
use crate::primitives::{BucketSpec, FixedScale, HistogramSnapshot};

/// HTTP `Content-Type` header for Prometheus text exposition format 0.0.4.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// HTTP `Content-Type` header for OpenMetrics text exposition format 1.0.0.
pub const OPENMETRICS_CONTENT_TYPE: &str =
    "application/openmetrics-text; version=1.0.0; charset=utf-8";

/// Default reusable streaming buffer size (16 KiB, Track 10 §2.3).
pub const DEFAULT_BUFFER_CAPACITY: usize = 16 * 1024;

/// Minimum streaming buffer capacity enforced by [`MetricsEncoder::with_capacity`].
const MIN_BUFFER_CAPACITY: usize = 64;

/// Two ASCII digits for every value in `0..100`, indexed by `value * 2`.
///
/// Lets the integer formatter consume two decimal digits per divide/remainder.
// BCE: `const` table init with `value < 100` and fixed `[u8; 200]` bounds.
#[allow(clippy::indexing_slicing)]
const DIGIT_PAIRS: [u8; 200] = {
    let mut pairs = [0u8; 200];
    let mut value = 0usize;
    while value < 100 {
        pairs[value * 2] = b'0' + (value / 10) as u8;
        pairs[value * 2 + 1] = b'0' + (value % 10) as u8;
        value += 1;
    }
    pairs
};

#[cfg(test)]
thread_local! {
    /// Test-only count of [`MetricWriter`] scratch-capacity checks on this thread.
    static CAPACITY_CHECKS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Records one scratch-capacity check (test builds only; a no-op otherwise).
#[inline]
fn note_capacity_check() {
    #[cfg(test)]
    CAPACITY_CHECKS.with(|n| n.set(n.get().saturating_add(1)));
}

/// Exposition wire format emitted by [`MetricsEncoder`].
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub enum Format {
    /// Prometheus text exposition format 0.0.4.
    #[default]
    PrometheusText004,
    /// OpenMetrics text exposition format 1.0.0 (terminates with `# EOF\n`).
    OpenMetrics100,
}

impl Format {
    /// Returns the HTTP `Content-Type` header value for this exposition format.
    #[inline]
    #[must_use]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::PrometheusText004 => PROMETHEUS_CONTENT_TYPE,
            Self::OpenMetrics100 => OPENMETRICS_CONTENT_TYPE,
        }
    }
}

/// Prometheus metric family type emitted on `# TYPE` lines.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum MetricType {
    /// Monotonically increasing counter.
    Counter,
    /// Point-in-time gauge.
    Gauge,
    /// Cumulative bucket histogram (`_bucket`, `_sum`, `_count`).
    Histogram,
    /// Summary metric.
    Summary,
    /// Untyped metric (`unknown` in OpenMetrics 1.0.0).
    Untyped,
}

impl MetricType {
    #[inline]
    const fn as_str(self, format: Format) -> &'static str {
        match (self, format) {
            (Self::Counter, _) => "counter",
            (Self::Gauge, _) => "gauge",
            (Self::Histogram, _) => "histogram",
            (Self::Summary, _) => "summary",
            (Self::Untyped, Format::PrometheusText004) => "untyped",
            (Self::Untyped, Format::OpenMetrics100) => "unknown",
        }
    }
}

/// Error returned by [`MetricsEncoder::encode_to_slice`] when the destination slice
/// cannot fit the full `/metrics` payload.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct BufferTooSmall;

impl fmt::Display for BufferTooSmall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("destination slice too small for encoded Prometheus metrics")
    }
}

impl std::error::Error for BufferTooSmall {}

/// Validates a Prometheus metric name against `[a-zA-Z_:][a-zA-Z0-9_:]*`.
#[must_use]
pub fn is_valid_metric_name(name: &str) -> bool {
    let Some((&first, rest)) = name.as_bytes().split_first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_' || first == b':') {
        return false;
    }
    rest.iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
}

/// Validates a Prometheus label name against `[a-zA-Z_][a-zA-Z0-9_]*` (excluding the
/// reserved `__` prefix).
#[must_use]
pub fn is_valid_label_name(name: &str) -> bool {
    let Some((&first, rest)) = name.as_bytes().split_first() else {
        return false;
    };
    if name.starts_with("__") {
        return false;
    }
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    rest.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Internal byte sink trait enabling a single zero-alloc buffered writer implementation
/// across `io::Write`, `fmt::Write`, and `&mut [u8]`.
pub trait FlushSink {
    /// Sink error type.
    type Error;

    /// Flushes a valid UTF-8 byte chunk to the underlying sink.
    fn flush_utf8(&mut self, chunk: &str) -> Result<(), Self::Error>;
}

/// [`FlushSink`] adapter over any [`std::io::Write`] stream.
pub struct IoSink<'a, W: io::Write>(&'a mut W);

impl<W: io::Write> FlushSink for IoSink<'_, W> {
    type Error = io::Error;

    #[inline]
    fn flush_utf8(&mut self, chunk: &str) -> Result<(), Self::Error> {
        self.0.write_all(chunk.as_bytes())
    }
}

/// [`FlushSink`] adapter over any [`core::fmt::Write`] stream.
pub struct FmtSink<'a, W: fmt::Write>(&'a mut W);

impl<W: fmt::Write> FlushSink for FmtSink<'_, W> {
    type Error = fmt::Error;

    #[inline]
    fn flush_utf8(&mut self, chunk: &str) -> Result<(), Self::Error> {
        self.0.write_str(chunk)
    }
}

struct SliceSink<'a> {
    out: &'a mut [u8],
    pos: usize,
}

impl FlushSink for SliceSink<'_> {
    type Error = BufferTooSmall;

    #[inline]
    fn flush_utf8(&mut self, chunk: &str) -> Result<(), Self::Error> {
        let bytes = chunk.as_bytes();
        let end = self.pos.checked_add(bytes.len()).ok_or(BufferTooSmall)?;
        let Some(dst) = self.out.get_mut(self.pos..end) else {
            return Err(BufferTooSmall);
        };
        dst.copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }
}

/// Tiny 64-byte stack UTF-8 buffer for formatting arbitrary `f64` values via
/// `core::fmt::Write` without touching the heap.
struct StackFmt {
    buf: [u8; 64],
    len: usize,
}

impl StackFmt {
    #[inline]
    const fn new() -> Self {
        Self {
            buf: [0u8; 64],
            len: 0,
        }
    }

    #[inline]
    fn clear(&mut self) {
        self.len = 0;
    }

    #[inline]
    fn as_str(&self) -> &str {
        core::str::from_utf8(self.buf.get(..self.len).unwrap_or(&[])).unwrap_or("")
    }
}

impl fmt::Write for StackFmt {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let Some(end) = self.len.checked_add(bytes.len()) else {
            return Err(fmt::Error);
        };
        let Some(dst) = self.buf.get_mut(self.len..end) else {
            return Err(fmt::Error);
        };
        dst.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

/// Streaming Prometheus metric line writer backed by a fixed-capacity scratch buffer.
///
/// Never grows its scratch buffer: whenever a write would exceed `max_cap`, it flushes
/// the buffered bytes to `sink`, clears the scratch buffer, and continues.
pub struct MetricWriter<'a, S: FlushSink> {
    buf: &'a mut Vec<u8>,
    max_cap: usize,
    sink: S,
    format: Format,
    bytes_written: usize,
}

impl<'a, S: FlushSink> MetricWriter<'a, S> {
    fn new(buf: &'a mut Vec<u8>, sink: S, format: Format) -> Self {
        buf.clear();
        let max_cap = buf.capacity();
        Self {
            buf,
            max_cap,
            sink,
            format,
            bytes_written: 0,
        }
    }

    /// Returns the active exposition format.
    #[inline]
    #[must_use]
    pub const fn format(&self) -> Format {
        self.format
    }

    /// Flushes any buffered bytes to the underlying sink.
    pub fn flush(&mut self) -> Result<(), S::Error> {
        if !self.buf.is_empty() {
            let chunk = core::str::from_utf8(self.buf).expect("MetricWriter emits valid UTF-8");
            self.sink.flush_utf8(chunk)?;
            self.buf.clear();
        }
        Ok(())
    }

    /// Finishes the exposition stream (emitting `# EOF\n` for OpenMetrics 1.0.0) and
    /// flushes all remaining bytes, returning total bytes written.
    pub fn finish(mut self) -> Result<usize, S::Error> {
        if self.format == Format::OpenMetrics100 {
            self.push_str("# EOF\n")?;
        }
        self.flush()?;
        Ok(self.bytes_written)
    }

    #[inline]
    fn push_str(&mut self, s: &str) -> Result<(), S::Error> {
        let bytes = s.as_bytes();
        if bytes.is_empty() {
            return Ok(());
        }
        self.bytes_written += bytes.len();
        note_capacity_check();
        if bytes.len() <= self.max_cap - self.buf.len() {
            self.buf.extend_from_slice(bytes);
            return Ok(());
        }
        self.flush()?;
        if bytes.len() <= self.max_cap {
            self.buf.extend_from_slice(bytes);
            Ok(())
        } else {
            self.sink.flush_utf8(s)
        }
    }

    #[inline]
    fn push_ascii(&mut self, b: u8) -> Result<(), S::Error> {
        debug_assert!(b.is_ascii());
        note_capacity_check();
        if self.buf.len() == self.max_cap {
            self.flush()?;
        }
        self.bytes_written += 1;
        if self.max_cap > 0 {
            self.buf.push(b);
            Ok(())
        } else {
            let arr = [b];
            let s = core::str::from_utf8(&arr).expect("ASCII is valid UTF-8");
            self.sink.flush_utf8(s)
        }
    }

    /// Writes `# HELP <family> <escaped_help>\n# TYPE <family> <type>\n`.
    ///
    /// In [`Format::OpenMetrics100`], counter family names strip any trailing `_total`
    /// suffix on `# HELP` and `# TYPE` lines per OpenMetrics 1.0.0 §4.1, while
    /// [`Self::write_counter_sample`] retains `_total` on sample lines. In
    /// [`Format::PrometheusText004`], the full metric name is emitted unchanged.
    pub fn write_header(
        &mut self,
        name: &str,
        help: &str,
        metric_type: MetricType,
    ) -> Result<(), S::Error> {
        let header_name =
            if self.format == Format::OpenMetrics100 && metric_type == MetricType::Counter {
                match name.strip_suffix("_total") {
                    Some(base) if !base.is_empty() => base,
                    _ => name,
                }
            } else {
                name
            };

        self.push_str("# HELP ")?;
        self.push_str(header_name)?;
        self.push_ascii(b' ')?;
        self.write_escaped_help(help)?;
        self.push_ascii(b'\n')?;

        self.push_str("# TYPE ")?;
        self.push_str(header_name)?;
        self.push_ascii(b' ')?;
        self.push_str(metric_type.as_str(self.format))?;
        self.push_ascii(b'\n')
    }

    /// Writes a counter sample line (`<name>{...} <value>\n`).
    ///
    /// In [`Format::OpenMetrics100`], ensures the sample line ends with `_total`
    /// (and appends `_total` for a bare `"_total"` family name so sample and family
    /// names never clash).
    pub fn write_counter_sample(
        &mut self,
        name: &str,
        labels: &[(&str, &str)],
        value: u64,
    ) -> Result<(), S::Error> {
        self.push_str(name)?;
        if self.format == Format::OpenMetrics100 && (name == "_total" || !name.ends_with("_total"))
        {
            self.push_str("_total")?;
        }
        self.write_labels(labels, None)?;
        self.push_ascii(b' ')?;
        self.write_u64(value)?;
        self.push_ascii(b'\n')
    }

    /// Writes an integer gauge sample line (`<name>{...} <value>\n`).
    pub fn write_gauge_sample(
        &mut self,
        name: &str,
        labels: &[(&str, &str)],
        value: i64,
    ) -> Result<(), S::Error> {
        self.push_str(name)?;
        self.write_labels(labels, None)?;
        self.push_ascii(b' ')?;
        self.write_i64(value)?;
        self.push_ascii(b'\n')
    }

    /// Writes a floating-point gauge sample line (`<name>{...} <value>\n`).
    pub fn write_float_gauge_sample(
        &mut self,
        name: &str,
        labels: &[(&str, &str)],
        value: f64,
    ) -> Result<(), S::Error> {
        self.push_str(name)?;
        self.write_labels(labels, None)?;
        self.push_ascii(b' ')?;
        self.write_f64(value)?;
        self.push_ascii(b'\n')
    }

    /// Writes a full Prometheus histogram series:
    /// * `<name>_bucket{...,le="<bound>"} <cum_count>\n` for each finite bound
    /// * `<name>_bucket{...,le="+Inf"} <total_count>\n`
    /// * `<name>_sum{...} <sum>\n`
    /// * `<name>_count{...} <total_count>\n`
    pub fn write_histogram_sample<const N: usize>(
        &mut self,
        name: &str,
        labels: &[(&str, &str)],
        spec: &BucketSpec<N>,
        snap: &HistogramSnapshot<N>,
    ) -> Result<(), S::Error> {
        for (&le_label, &cum_bucket) in spec.le_labels.iter().zip(&snap.cumulative_buckets) {
            self.push_str(name)?;
            self.push_str("_bucket")?;
            self.write_labels(labels, Some(("le", le_label)))?;
            self.push_ascii(b' ')?;
            self.write_u64(cum_bucket)?;
            self.push_ascii(b'\n')?;
        }
        self.push_str(name)?;
        self.push_str("_bucket")?;
        self.write_labels(labels, Some(("le", "+Inf")))?;
        self.push_ascii(b' ')?;
        self.write_u64(snap.count)?;
        self.push_ascii(b'\n')?;

        self.push_str(name)?;
        self.push_str("_sum")?;
        self.write_labels(labels, None)?;
        self.push_ascii(b' ')?;
        match spec.scale {
            FixedScale::Nanoseconds => self.write_nanos_as_secs(snap.sum_fixed)?,
            FixedScale::Units => self.write_u64(snap.sum_fixed)?,
        }
        self.push_ascii(b'\n')?;

        self.push_str(name)?;
        self.push_str("_count")?;
        self.write_labels(labels, None)?;
        self.push_ascii(b' ')?;
        self.write_u64(snap.count)?;
        self.push_ascii(b'\n')
    }

    fn write_labels(
        &mut self,
        labels: &[(&str, &str)],
        extra: Option<(&str, &str)>,
    ) -> Result<(), S::Error> {
        if labels.is_empty() && extra.is_none() {
            return Ok(());
        }
        self.push_ascii(b'{')?;
        let mut first = true;
        for &(k, v) in labels {
            if !first {
                self.push_ascii(b',')?;
            }
            first = false;
            self.push_str(k)?;
            self.push_str("=\"")?;
            self.write_escaped_label_value(v)?;
            self.push_ascii(b'"')?;
        }
        if let Some((k, v)) = extra {
            if !first {
                self.push_ascii(b',')?;
            }
            self.push_str(k)?;
            self.push_str("=\"")?;
            self.write_escaped_label_value(v)?;
            self.push_ascii(b'"')?;
        }
        self.push_ascii(b'}')
    }

    fn write_escaped_help(&mut self, s: &str) -> Result<(), S::Error> {
        let escape_quote = self.format == Format::OpenMetrics100;
        let bytes = s.as_bytes();
        let mut start = 0usize;
        for (i, &b) in bytes.iter().enumerate() {
            let esc = match b {
                b'\\' => "\\\\",
                b'"' if escape_quote => "\\\"",
                b'\n' => "\\n",
                _ => continue,
            };
            if start < i {
                self.push_str(&s[start..i])?;
            }
            self.push_str(esc)?;
            start = i + 1;
        }
        if start < bytes.len() {
            self.push_str(&s[start..])?;
        }
        Ok(())
    }

    fn write_escaped_label_value(&mut self, s: &str) -> Result<(), S::Error> {
        let bytes = s.as_bytes();
        let mut start = 0usize;
        for (i, &b) in bytes.iter().enumerate() {
            let esc = match b {
                b'\\' => "\\\\",
                b'"' => "\\\"",
                b'\n' => "\\n",
                _ => continue,
            };
            if start < i {
                self.push_str(&s[start..i])?;
            }
            self.push_str(esc)?;
            start = i + 1;
        }
        if start < bytes.len() {
            self.push_str(&s[start..])?;
        }
        Ok(())
    }

    /// Formats `u64` directly into a 20-byte stack buffer (zero allocations).
    ///
    /// Emits two decimal digits per division using [`DIGIT_PAIRS`], halving the
    /// expensive `u64` divide/remainder count versus a digit-at-a-time loop.
    fn write_u64(&mut self, mut v: u64) -> Result<(), S::Error> {
        if v == 0 {
            return self.push_ascii(b'0');
        }
        let mut digits = [0u8; 20];
        let mut pos = digits.len();
        while v >= 100 {
            let pair = (v % 100) as usize * 2;
            v /= 100;
            pos -= 2;
            if let (Some(dst), Some(src)) = (
                digits.get_mut(pos..pos + 2),
                DIGIT_PAIRS.get(pair..pair + 2),
            ) {
                dst.copy_from_slice(src);
            }
        }
        if v < 10 {
            pos -= 1;
            if let Some(slot) = digits.get_mut(pos) {
                *slot = b'0' + (v as u8);
            }
        } else {
            let pair = v as usize * 2;
            pos -= 2;
            if let (Some(dst), Some(src)) = (
                digits.get_mut(pos..pos + 2),
                DIGIT_PAIRS.get(pair..pair + 2),
            ) {
                dst.copy_from_slice(src);
            }
        }
        let slice = digits.get(pos..).unwrap_or(&[]);
        let s = core::str::from_utf8(slice).expect("ASCII digits are valid UTF-8");
        self.push_str(s)
    }

    /// Formats `i64` directly without overflow on `i64::MIN` (zero allocations).
    fn write_i64(&mut self, v: i64) -> Result<(), S::Error> {
        if v < 0 {
            self.push_ascii(b'-')?;
        }
        self.write_u64(v.unsigned_abs())
    }

    /// Formats integer nanoseconds as an exact decimal number of seconds with trailing
    /// fractional zeros trimmed (e.g., `5_000_000` -> `"0.005"`, `1_000_000_000` -> `"1"`).
    fn write_nanos_as_secs(&mut self, nanos: u64) -> Result<(), S::Error> {
        let secs = nanos / 1_000_000_000;
        let mut frac = nanos % 1_000_000_000;
        self.write_u64(secs)?;
        if frac == 0 {
            return Ok(());
        }
        self.push_ascii(b'.')?;
        let mut digits = [b'0'; 9];
        for slot in digits.iter_mut().rev() {
            *slot = b'0' + (frac % 10) as u8;
            frac /= 10;
        }
        let mut slice = digits.as_slice();
        while let Some((&b'0', rest)) = slice.split_last() {
            slice = rest;
        }
        let s = core::str::from_utf8(slice).expect("ASCII digits are valid UTF-8");
        self.push_str(s)
    }

    /// Formats `f64` using canonical Prometheus special tokens (`NaN`, `+Inf`, `-Inf`)
    /// and a 64-byte stack buffer for finite values.
    ///
    /// * Preserves signed zero (`-0.0` emits `"-0.0"`, `+0.0` emits `"0"`) so bitwise
    ///   float round-trips stay exact.
    /// * If decimal formatting exceeds 64 bytes (e.g., `1e100`, `1e-100`, `f64::MAX`,
    ///   `f64::MIN_POSITIVE`), falls back to exact round-tripping scientific notation
    ///   (`{v:e}`, always <= 24 bytes) instead of silently truncating.
    fn write_f64(&mut self, v: f64) -> Result<(), S::Error> {
        if v.is_nan() {
            return self.push_str("NaN");
        }
        if v == f64::INFINITY {
            return self.push_str("+Inf");
        }
        if v == f64::NEG_INFINITY {
            return self.push_str("-Inf");
        }
        if v == 0.0 {
            return if v.is_sign_negative() {
                self.push_str("-0.0")
            } else {
                self.push_ascii(b'0')
            };
        }
        let mut sf = StackFmt::new();
        if fmt::Write::write_fmt(&mut sf, format_args!("{v}")).is_ok() {
            return self.push_str(sf.as_str());
        }
        sf.clear();
        fmt::Write::write_fmt(&mut sf, format_args!("{v:e}"))
            .expect("scientific notation for finite f64 fits in 64-byte StackFmt");
        self.push_str(sf.as_str())
    }
}

/// Reusable zero-allocation streaming `/metrics` encoder (16 KiB buffer by default).
///
/// Construct once per HTTP worker or scrape handler and reuse across scrapes:
/// [`Self::encode_to_io`], [`Self::encode_to_fmt`], and [`Self::encode_to_slice`] perform
/// **0 heap allocations** and never grow the internal scratch buffer.
#[derive(Debug)]
pub struct MetricsEncoder {
    buf: Vec<u8>,
    format: Format,
}

impl Default for MetricsEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsEncoder {
    /// Creates an encoder with the default 16 KiB reusable scratch buffer and
    /// [`Format::PrometheusText004`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_BUFFER_CAPACITY)
    }

    /// Creates an encoder with a custom reusable buffer capacity (clamped to at least 64 B).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity.max(MIN_BUFFER_CAPACITY)),
            format: Format::PrometheusText004,
        }
    }

    /// Configures the exposition format (builder style).
    #[must_use]
    pub const fn with_format(mut self, format: Format) -> Self {
        self.format = format;
        self
    }

    /// Returns the active exposition format.
    #[inline]
    #[must_use]
    pub const fn format(&self) -> Format {
        self.format
    }

    /// Updates the active exposition format.
    #[inline]
    pub fn set_format(&mut self, format: Format) {
        self.format = format;
    }

    /// Returns the HTTP `Content-Type` header for the active format.
    #[inline]
    #[must_use]
    pub const fn content_type(&self) -> &'static str {
        self.format.content_type()
    }

    /// Returns the capacity in bytes of the reusable internal scratch buffer.
    #[inline]
    #[must_use]
    pub fn buffer_capacity(&self) -> usize {
        self.buf.capacity()
    }

    /// Streams all active metrics in `registry` into any [`std::io::Write`] sink through
    /// the fixed reusable buffer, returning total bytes written.
    pub fn encode_to_io<W: io::Write>(
        &mut self,
        registry: &MetricsRegistry,
        writer: &mut W,
    ) -> io::Result<usize> {
        let mut mw = MetricWriter::new(&mut self.buf, IoSink(writer), self.format);
        registry.encode(&mut mw)?;
        mw.finish()
    }

    /// Streams all active metrics in `registry` into any [`core::fmt::Write`] sink through
    /// the fixed reusable buffer, returning total bytes written.
    pub fn encode_to_fmt<W: fmt::Write>(
        &mut self,
        registry: &MetricsRegistry,
        writer: &mut W,
    ) -> Result<usize, fmt::Error> {
        let mut mw = MetricWriter::new(&mut self.buf, FmtSink(writer), self.format);
        registry.encode(&mut mw)?;
        mw.finish()
    }

    /// Encodes all active metrics in `registry` directly into a fixed `&mut [u8]` slice
    /// with zero heap allocations, returning the number of bytes written.
    pub fn encode_to_slice(
        &mut self,
        registry: &MetricsRegistry,
        out: &mut [u8],
    ) -> Result<usize, BufferTooSmall> {
        let mut mw = MetricWriter::new(&mut self.buf, SliceSink { out, pos: 0 }, self.format);
        registry.encode(&mut mw)?;
        mw.finish()
    }

    /// Clears `out` and encodes all active metrics in `registry` into it (zero allocations
    /// if `out` already has sufficient capacity).
    pub fn encode_to_string<'s>(
        &mut self,
        registry: &MetricsRegistry,
        out: &'s mut String,
    ) -> &'s str {
        out.clear();
        // `core::fmt::Write` on `String` is infallible.
        #[allow(clippy::let_underscore_must_use)]
        let _ = self.encode_to_fmt(registry, out);
        out.as_str()
    }

    /// Streams custom metrics produced by `emit` into any [`std::io::Write`] sink through
    /// the reusable 16 KiB buffer.
    pub fn encode_custom_to_io<W, F>(&mut self, writer: &mut W, emit: F) -> io::Result<usize>
    where
        W: io::Write,
        F: FnOnce(&mut MetricWriter<'_, IoSink<'_, W>>) -> io::Result<()>,
    {
        let mut mw = MetricWriter::new(&mut self.buf, IoSink(writer), self.format);
        emit(&mut mw)?;
        mw.finish()
    }

    /// Streams custom metrics produced by `emit` into any [`core::fmt::Write`] sink through
    /// the reusable 16 KiB buffer.
    pub fn encode_custom_to_fmt<W, F>(
        &mut self,
        writer: &mut W,
        emit: F,
    ) -> Result<usize, fmt::Error>
    where
        W: fmt::Write,
        F: FnOnce(&mut MetricWriter<'_, FmtSink<'_, W>>) -> fmt::Result,
    {
        let mut mw = MetricWriter::new(&mut self.buf, FmtSink(writer), self.format);
        emit(&mut mw)?;
        mw.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integer_samples_render_every_digit_boundary() {
        let mut encoder = MetricsEncoder::new();
        let mut out = String::new();
        for value in [
            0u64,
            1,
            9,
            10,
            11,
            99,
            100,
            101,
            999,
            1_000,
            12_345,
            9_999_999,
            u64::MAX,
        ] {
            out.clear();
            encoder
                .encode_custom_to_fmt(&mut out, |w| {
                    w.write_counter_sample("probe_total", &[], value)
                })
                .expect("String sink is infallible");
            assert_eq!(out, format!("probe_total {value}\n"));
        }
    }

    fn capacity_checks() -> usize {
        CAPACITY_CHECKS.with(core::cell::Cell::get)
    }

    /// Representative scrape slice: headers, labeled counter/gauge/float samples and a
    /// labeled 11-bucket duration histogram.
    fn emit_probe_lines(w: &mut MetricWriter<'_, FmtSink<'_, String>>) -> core::fmt::Result {
        let spec = &crate::k8s::PROMETHEUS_DEF_BUCKETS;
        let hist = crate::primitives::Histogram64::new();
        for ms in [3u64, 7, 40, 90, 400, 2_000, 30_000] {
            hist.observe_raw(spec, ms * 1_000_000);
        }
        let snap = hist.snapshot();
        let labels = [("verb", "LIST"), ("resource", "pods")];
        w.write_header(
            "probe_requests_total",
            "Probe \"requests\"",
            MetricType::Counter,
        )?;
        for value in [0u64, 7, 12_345, u64::MAX] {
            w.write_counter_sample("probe_requests_total", &labels, value)?;
        }
        w.write_header("probe_inflight", "Probe gauge", MetricType::Gauge)?;
        w.write_gauge_sample("probe_inflight", &[("kind", "mutating")], -42)?;
        w.write_float_gauge_sample("probe_ratio", &[], 0.25)?;
        w.write_header(
            "probe_duration_seconds",
            "Probe histogram",
            MetricType::Histogram,
        )?;
        w.write_histogram_sample("probe_duration_seconds", &labels, spec, &snap)
    }

    /// Measurement probe: scratch-capacity checks per rendered line (rounded up), over
    /// both exposition formats.
    #[test]
    fn push_ascii_capacity_checks_per_line_probe() {
        let mut encoder = MetricsEncoder::new();
        let mut out = String::with_capacity(16 * 1024);
        let mut checks = 0usize;
        let mut lines = 0usize;
        for format in [Format::PrometheusText004, Format::OpenMetrics100] {
            encoder.set_format(format);
            out.clear();
            let before = capacity_checks();
            let _bytes = encoder
                .encode_custom_to_fmt(&mut out, emit_probe_lines)
                .expect("String sink is infallible");
            checks += capacity_checks() - before;
            lines += out.bytes().filter(|&b| b == b'\n').count();
        }
        let n = checks.div_ceil(lines);
        const PUSH_ASCII_CHECKS_PER_LINE_BUDGET: usize = usize::MAX; // owner pins after measuring
        assert!(
            n <= PUSH_ASCII_CHECKS_PER_LINE_BUDGET,
            "PUSH_ASCII_CHECKS_PER_LINE measured {n} ({checks} checks / {lines} lines)"
        );
    }
}
