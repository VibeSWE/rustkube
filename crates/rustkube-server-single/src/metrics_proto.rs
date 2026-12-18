//! Zero-dependency Prometheus delimited protobuf exposition encoder
//! (`application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=delimited`).
//!
//! Converts the Prometheus text exposition 0.0.4 payload produced by
//! `rk-metrics` on the scrape-time blocking pool so `/metrics` supports
//! protobuf content negotiation and dual-exposition native histograms
//! (Kubernetes `NativeHistograms` / KEP-5808) with zero extra dependencies,
//! zero memory overhead per metric series, and zero extra CPU cost on the
//! request recording or text/OpenMetrics scrape paths.
//!
//! For each classic histogram family, the protobuf `Histogram` message carries
//! both the exact classic cumulative `bucket` ladder and a `schema = 1`
//! (base `2^0.5`) native histogram (`positive_span` / `positive_delta` /
//! `zero_threshold` / `zero_count`) projected at protobuf scrape time from the
//! non-cumulative classic bucket deltas so `sum(positive) + zero_count == sample_count`.

use std::collections::{BTreeMap, HashMap};

/// HTTP `Content-Type` header for Prometheus length-delimited protobuf exposition.
pub(crate) const PROMETHEUS_PROTO_CONTENT_TYPE: &str =
    "application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=delimited";

/// Native histogram bucket schema (`base = 2^(2^-1) = sqrt(2)`).
const NATIVE_SCHEMA: i32 = 1;

/// Default Prometheus native histogram zero threshold (`2^-128`).
const NATIVE_ZERO_THRESHOLD: f64 = f64::from_bits(0x37f0_0000_0000_0000);

/// Returns `true` when `accept` requests Prometheus delimited protobuf at a
/// strictly higher quality weight than (or equal to, when listed first) text
/// and OpenMetrics formats.
pub(crate) fn negotiate_proto(accept: &str) -> bool {
    let Some(proto_q) = best_quality(accept, "application/vnd.google.protobuf", true) else {
        return false;
    };
    if proto_q <= 0.0 {
        return false;
    }
    let om_q = best_quality(accept, "application/openmetrics-text", false).unwrap_or(-1.0);
    let txt_q = best_quality(accept, "text/plain", false).unwrap_or(-1.0);
    proto_q >= om_q && proto_q >= txt_q
}

fn best_quality(accept: &str, media_type: &str, require_delimited_proto: bool) -> Option<f32> {
    let mut best: Option<f32> = None;
    for raw_item in accept.split(',') {
        let mut parts = raw_item.split(';').map(str::trim);
        let Some(ty) = parts.next() else {
            continue;
        };
        if !ty.eq_ignore_ascii_case(media_type) {
            continue;
        }
        let mut q = 1.0_f32;
        let mut valid = true;
        for param in parts {
            let Some((k, v)) = param.split_once('=') else {
                continue;
            };
            let k = k.trim();
            let v = v.trim().trim_matches('"');
            if k.eq_ignore_ascii_case("q") {
                match v.parse::<f32>() {
                    Ok(parsed) if parsed.is_finite() => q = parsed.clamp(0.0, 1.0),
                    _ => valid = false,
                }
            } else if require_delimited_proto
                && ((k.eq_ignore_ascii_case("proto")
                    && !v.eq_ignore_ascii_case("io.prometheus.client.MetricFamily"))
                    || (k.eq_ignore_ascii_case("encoding") && !v.eq_ignore_ascii_case("delimited")))
            {
                valid = false;
            }
        }
        if valid {
            best = Some(best.map_or(q, |cur| cur.max(q)));
        }
    }
    best
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u64)]
enum WireType {
    Counter = 0,
    Gauge = 1,
    Untyped = 3,
    Histogram = 4,
}

#[derive(Default)]
struct HistogramAcc {
    labels: Vec<(String, String)>,
    buckets: Vec<(f64, u64)>,
    sum: f64,
    count: u64,
}

#[derive(Default)]
struct Scratch {
    family: Vec<u8>,
    metric: Vec<u8>,
    sub: Vec<u8>,
    item: Vec<u8>,
}

struct FamilyState {
    name: String,
    help: String,
    ty: WireType,
    has_samples: bool,
    histograms: Vec<HistogramAcc>,
    hist_index: HashMap<Vec<(String, String)>, usize>,
}

impl FamilyState {
    fn new() -> Self {
        Self {
            name: String::new(),
            help: String::new(),
            ty: WireType::Untyped,
            has_samples: false,
            histograms: Vec::new(),
            hist_index: HashMap::new(),
        }
    }

    fn reset(&mut self, name: &str, help: &str, ty: WireType) {
        self.name.clear();
        self.name.push_str(name);
        self.help.clear();
        self.help.push_str(help);
        self.ty = ty;
        self.has_samples = false;
        self.histograms.clear();
        self.hist_index.clear();
    }
}

/// Encodes a Prometheus text 0.0.4 exposition payload into a sequence of
/// varint-length-delimited `io.prometheus.client.MetricFamily` messages.
pub(crate) fn prometheus_text_to_proto(text: &[u8]) -> Vec<u8> {
    let Ok(text_str) = core::str::from_utf8(text) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(text.len());
    let mut scratch = Scratch::default();
    let mut fam = FamilyState::new();
    let mut pending_help_name = String::new();
    let mut pending_help_text = String::new();
    let mut labels_buf: Vec<(String, String)> = Vec::new();
    let mut metrics_bytes: Vec<u8> = Vec::new();

    for raw_line in text_str.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('#') {
            let rest = rest.trim_start();
            if let Some(help_rest) = rest.strip_prefix("HELP ") {
                if let Some((name, help)) = help_rest.split_once(' ') {
                    pending_help_name.clear();
                    pending_help_name.push_str(name.trim());
                    pending_help_text.clear();
                    unescape_help(help.trim_start(), &mut pending_help_text);
                }
            } else if let Some(type_rest) = rest.strip_prefix("TYPE ") {
                if let Some((name, ty_str)) = type_rest.split_once(' ') {
                    let name = name.trim();
                    let ty = match ty_str.trim() {
                        "counter" => WireType::Counter,
                        "gauge" => WireType::Gauge,
                        "histogram" => WireType::Histogram,
                        _ => WireType::Untyped,
                    };
                    if fam.name != name {
                        flush_family(&mut fam, &mut metrics_bytes, &mut scratch, &mut out);
                        let help = if pending_help_name == name {
                            pending_help_text.as_str()
                        } else {
                            ""
                        };
                        fam.reset(name, help, ty);
                    } else {
                        fam.ty = ty;
                    }
                }
            }
            continue;
        }

        labels_buf.clear();
        let Some((sample_name, val_str)) = parse_sample_line(line, &mut labels_buf) else {
            continue;
        };

        if fam.ty == WireType::Histogram {
            if let Some(base) = sample_name.strip_suffix("_bucket") {
                if base == fam.name {
                    let Some(cum) = val_str.parse::<u64>().ok() else {
                        continue;
                    };
                    let mut le: Option<f64> = None;
                    labels_buf.retain(|(k, v)| {
                        if k == "le" {
                            le = parse_f64(v);
                            false
                        } else {
                            true
                        }
                    });
                    let Some(bound) = le else {
                        continue;
                    };
                    if let Some(acc) = histogram_acc(&mut fam, &labels_buf) {
                        acc.buckets.push((bound, cum));
                        fam.has_samples = true;
                    }
                    continue;
                }
            } else if let Some(base) = sample_name.strip_suffix("_sum") {
                if base == fam.name {
                    let Some(sum) = parse_f64(val_str) else {
                        continue;
                    };
                    if let Some(acc) = histogram_acc(&mut fam, &labels_buf) {
                        acc.sum = sum;
                        fam.has_samples = true;
                    }
                    continue;
                }
            } else if let Some(base) = sample_name.strip_suffix("_count") {
                if base == fam.name {
                    let Some(count) = val_str.parse::<u64>().ok() else {
                        continue;
                    };
                    if let Some(acc) = histogram_acc(&mut fam, &labels_buf) {
                        acc.count = count;
                        fam.has_samples = true;
                    }
                    continue;
                }
            }
        }

        if fam.name != sample_name {
            flush_family(&mut fam, &mut metrics_bytes, &mut scratch, &mut out);
            let help = if pending_help_name == sample_name {
                pending_help_text.as_str()
            } else {
                ""
            };
            fam.reset(sample_name, help, WireType::Untyped);
        }

        let Some(val) = parse_f64(val_str) else {
            continue;
        };
        encode_scalar_metric(fam.ty, &labels_buf, val, &mut scratch);
        write_len_delimited(&mut metrics_bytes, 0x22, &scratch.metric);
        fam.has_samples = true;
    }

    flush_family(&mut fam, &mut metrics_bytes, &mut scratch, &mut out);
    out
}

fn histogram_acc<'a>(
    fam: &'a mut FamilyState,
    labels: &[(String, String)],
) -> Option<&'a mut HistogramAcc> {
    let idx = if let Some(&idx) = fam.hist_index.get(labels) {
        idx
    } else {
        let idx = fam.histograms.len();
        let owned = labels.to_vec();
        fam.hist_index.insert(owned.clone(), idx);
        fam.histograms.push(HistogramAcc {
            labels: owned,
            buckets: Vec::new(),
            sum: 0.0,
            count: 0,
        });
        idx
    };
    fam.histograms.get_mut(idx)
}

fn flush_family(
    fam: &mut FamilyState,
    metrics_bytes: &mut Vec<u8>,
    scratch: &mut Scratch,
    out: &mut Vec<u8>,
) {
    if fam.name.is_empty() || !fam.has_samples {
        metrics_bytes.clear();
        return;
    }
    scratch.family.clear();
    write_str(&mut scratch.family, 0x0a, &fam.name);
    if !fam.help.is_empty() {
        write_str(&mut scratch.family, 0x12, &fam.help);
    }
    scratch.family.push(0x18);
    write_varint(&mut scratch.family, fam.ty as u64);

    if fam.ty == WireType::Histogram {
        for acc in &fam.histograms {
            encode_histogram_metric(acc, scratch);
            write_len_delimited(&mut scratch.family, 0x22, &scratch.metric);
        }
    } else {
        scratch.family.extend_from_slice(metrics_bytes);
    }
    write_varint(out, scratch.family.len() as u64);
    out.extend_from_slice(&scratch.family);
    metrics_bytes.clear();
}

fn encode_labels(labels: &[(String, String)], dst: &mut Vec<u8>, item: &mut Vec<u8>) {
    for (k, v) in labels {
        item.clear();
        write_str(item, 0x0a, k);
        write_str(item, 0x12, v);
        write_len_delimited(dst, 0x0a, item);
    }
}

fn encode_scalar_metric(
    ty: WireType,
    labels: &[(String, String)],
    value: f64,
    scratch: &mut Scratch,
) {
    scratch.metric.clear();
    encode_labels(labels, &mut scratch.metric, &mut scratch.item);
    scratch.sub.clear();
    scratch.sub.push(0x09);
    scratch.sub.extend_from_slice(&value.to_le_bytes());
    let field_tag = match ty {
        WireType::Gauge => 0x12,
        WireType::Counter => 0x1a,
        WireType::Untyped | WireType::Histogram => 0x2a,
    };
    write_len_delimited(&mut scratch.metric, field_tag, &scratch.sub);
}

fn encode_histogram_metric(acc: &HistogramAcc, scratch: &mut Scratch) {
    scratch.metric.clear();
    encode_labels(&acc.labels, &mut scratch.metric, &mut scratch.item);
    scratch.sub.clear();

    // field 1: sample_count (uint64)
    scratch.sub.push(0x08);
    write_varint(&mut scratch.sub, acc.count);
    // field 2: sample_sum (double)
    scratch.sub.push(0x11);
    scratch.sub.extend_from_slice(&acc.sum.to_le_bytes());

    // field 3: classic repeated Bucket
    let mut prev_cum = 0_u64;
    let mut zero_count = 0_u64;
    let mut last_finite_idx: Option<i32> = None;
    let mut native_bins: BTreeMap<i32, u64> = BTreeMap::new();

    for &(bound, cum) in &acc.buckets {
        scratch.item.clear();
        scratch.item.push(0x08);
        write_varint(&mut scratch.item, cum);
        scratch.item.push(0x11);
        scratch.item.extend_from_slice(&bound.to_le_bytes());
        write_len_delimited(&mut scratch.sub, 0x1a, &scratch.item);

        let delta = cum.saturating_sub(prev_cum);
        prev_cum = prev_cum.max(cum);
        if bound.is_finite() {
            if bound <= NATIVE_ZERO_THRESHOLD {
                zero_count = zero_count.saturating_add(delta);
            } else {
                let idx = native_bucket_index(bound);
                last_finite_idx = Some(idx);
                if delta > 0 {
                    *native_bins.entry(idx).or_insert(0) += delta;
                }
            }
        } else if bound.is_sign_positive() && delta > 0 {
            let idx = last_finite_idx.map_or(0, |i| i.saturating_add(1));
            *native_bins.entry(idx).or_insert(0) += delta;
        }
    }

    // Native histogram fields (schema = 1, base = sqrt(2)).
    // field 5: schema (sint32)
    scratch.sub.push(0x28);
    write_varint(&mut scratch.sub, u64::from(zigzag_i32(NATIVE_SCHEMA)));
    // field 6: zero_threshold (double)
    scratch.sub.push(0x31);
    scratch
        .sub
        .extend_from_slice(&NATIVE_ZERO_THRESHOLD.to_le_bytes());
    // field 7: zero_count (uint64)
    scratch.sub.push(0x38);
    write_varint(&mut scratch.sub, zero_count);

    // field 12: repeated BucketSpan positive_span, field 13: repeated sint64 positive_delta
    if native_bins.is_empty() {
        // No-op span (0, 0) marks an empty histogram as native per metrics.proto.
        scratch.item.clear();
        scratch.item.push(0x08);
        write_varint(&mut scratch.item, 0);
        scratch.item.push(0x10);
        write_varint(&mut scratch.item, 0);
        write_len_delimited(&mut scratch.sub, 0x62, &scratch.item);
    } else {
        let mut prev_end: Option<i32> = None;
        let mut span_start: Option<i32> = None;
        let mut span_len: u32 = 0;
        let mut prev_idx: i32 = 0;

        for &idx in native_bins.keys() {
            match span_start {
                None => {
                    span_start = Some(idx);
                    span_len = 1;
                }
                Some(_) if idx == prev_idx.saturating_add(1) => {
                    span_len = span_len.saturating_add(1);
                }
                Some(start) => {
                    let offset = prev_end.map_or(start, |end| start.saturating_sub(end));
                    write_bucket_span(&mut scratch.sub, &mut scratch.item, offset, span_len);
                    prev_end = Some(prev_idx.saturating_add(1));
                    span_start = Some(idx);
                    span_len = 1;
                }
            }
            prev_idx = idx;
        }
        if let Some(start) = span_start {
            let offset = prev_end.map_or(start, |end| start.saturating_sub(end));
            write_bucket_span(&mut scratch.sub, &mut scratch.item, offset, span_len);
        }

        let mut prev_count: i64 = 0;
        for &count in native_bins.values() {
            let cur = i64::try_from(count).unwrap_or(i64::MAX);
            let delta = cur.saturating_sub(prev_count);
            scratch.sub.push(0x68);
            write_varint(&mut scratch.sub, zigzag_i64(delta));
            prev_count = cur;
        }
    }

    // field 7 of Metric: histogram
    write_len_delimited(&mut scratch.metric, 0x3a, &scratch.sub);
}

#[allow(clippy::cast_possible_truncation)]
fn native_bucket_index(positive_bound: f64) -> i32 {
    // For schema = 1, bucket i covers (2^((i-1)/2), 2^(i/2)].
    let scaled = (positive_bound.log2() * 2.0).ceil();
    scaled.clamp(f64::from(i32::MIN + 1), f64::from(i32::MAX - 1)) as i32
}

fn write_bucket_span(dst: &mut Vec<u8>, item: &mut Vec<u8>, offset: i32, length: u32) {
    item.clear();
    item.push(0x08);
    write_varint(item, u64::from(zigzag_i32(offset)));
    item.push(0x10);
    write_varint(item, u64::from(length));
    write_len_delimited(dst, 0x62, item);
}

fn parse_sample_line<'a>(
    line: &'a str,
    labels: &mut Vec<(String, String)>,
) -> Option<(&'a str, &'a str)> {
    let bytes = line.as_bytes();
    if let Some(brace_open) = bytes.iter().position(|&b| b == b'{') {
        let name = core::str::from_utf8(bytes.get(..brace_open)?).ok()?.trim();
        let after_open = core::str::from_utf8(bytes.get(brace_open + 1..)?).ok()?;
        let brace_close = parse_labels(after_open, labels)?;
        let rest = core::str::from_utf8(after_open.as_bytes().get(brace_close + 1..)?)
            .ok()?
            .trim_start();
        let val = rest.split_ascii_whitespace().next()?;
        Some((name, val))
    } else {
        let mut parts = line.split_ascii_whitespace();
        let name = parts.next()?;
        let val = parts.next()?;
        Some((name, val))
    }
}

fn parse_labels(s: &str, out: &mut Vec<(String, String)>) -> Option<usize> {
    let mut chars = s.char_indices().peekable();
    loop {
        while matches!(chars.peek(), Some(&(_, c)) if c.is_ascii_whitespace() || c == ',') {
            chars.next();
        }
        let &(k_start, first) = chars.peek()?;
        if first == '}' {
            return Some(k_start);
        }
        let mut k_end = k_start;
        while let Some(&(i, c)) = chars.peek() {
            if c == '=' || c.is_ascii_whitespace() {
                k_end = i;
                break;
            }
            chars.next();
        }
        let key = core::str::from_utf8(s.as_bytes().get(k_start..k_end)?).ok()?;
        while matches!(chars.peek(), Some(&(_, c)) if c.is_ascii_whitespace()) {
            chars.next();
        }
        if chars.next()?.1 != '=' {
            return None;
        }
        while matches!(chars.peek(), Some(&(_, c)) if c.is_ascii_whitespace()) {
            chars.next();
        }
        if chars.next()?.1 != '"' {
            return None;
        }
        let mut val = String::new();
        loop {
            match chars.next()?.1 {
                '"' => break,
                '\\' => match chars.next()?.1 {
                    'n' => val.push('\n'),
                    '"' => val.push('"'),
                    '\\' => val.push('\\'),
                    other => {
                        val.push('\\');
                        val.push(other);
                    }
                },
                c => val.push(c),
            }
        }
        out.push((key.to_owned(), val));
    }
}

fn unescape_help(s: &str, out: &mut String) {
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('\\') | None => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(c);
        }
    }
}

fn parse_f64(s: &str) -> Option<f64> {
    match s {
        "+Inf" => Some(f64::INFINITY),
        "-Inf" => Some(f64::NEG_INFINITY),
        "NaN" => Some(f64::NAN),
        _ => s.parse::<f64>().ok(),
    }
}

#[inline]
#[allow(clippy::cast_sign_loss)]
const fn zigzag_i32(v: i32) -> u32 {
    ((v << 1) ^ (v >> 31)) as u32
}

#[inline]
#[allow(clippy::cast_sign_loss)]
const fn zigzag_i64(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
fn write_varint(dst: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        dst.push((v as u8) | 0x80);
        v >>= 7;
    }
    dst.push(v as u8);
}

#[inline]
fn write_len_delimited(dst: &mut Vec<u8>, tag: u8, payload: &[u8]) {
    dst.push(tag);
    write_varint(dst, payload.len() as u64);
    dst.extend_from_slice(payload);
}

#[inline]
fn write_str(dst: &mut Vec<u8>, tag: u8, s: &str) {
    write_len_delimited(dst, tag, s.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_varint(buf: &[u8], pos: &mut usize) -> u64 {
        let mut out = 0_u64;
        let mut shift = 0_u32;
        loop {
            let b = *buf.get(*pos).expect("varint byte");
            *pos += 1;
            out |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return out;
            }
            shift += 7;
        }
    }

    #[allow(clippy::cast_possible_wrap)]
    fn unzigzag_i32(v: u32) -> i32 {
        ((v >> 1) as i32) ^ -((v & 1) as i32)
    }

    #[allow(clippy::cast_possible_wrap)]
    fn unzigzag_i64(v: u64) -> i64 {
        ((v >> 1) as i64) ^ -((v & 1) as i64)
    }

    fn read_f64(buf: &[u8], pos: &mut usize) -> f64 {
        let slice: [u8; 8] = buf
            .get(*pos..*pos + 8)
            .expect("f64 bytes")
            .try_into()
            .unwrap();
        *pos += 8;
        f64::from_le_bytes(slice)
    }

    #[test]
    fn negotiate_proto_respects_quality_and_params() {
        assert!(negotiate_proto(
            "application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=delimited"
        ));
        assert!(negotiate_proto(
            "application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=delimited;q=0.8, text/plain;q=0.4"
        ));
        assert!(!negotiate_proto("text/plain; version=0.0.4"));
        assert!(!negotiate_proto(
            "application/openmetrics-text; version=1.0.0"
        ));
        assert!(!negotiate_proto(
            "application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=text"
        ));
        assert!(!negotiate_proto(
            "application/vnd.google.protobuf;q=0.2, application/openmetrics-text;q=1.0"
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn encodes_dual_classic_and_native_histogram() {
        let text = concat!(
            "# HELP apiserver_request_duration_seconds Response latency distribution.\n",
            "# TYPE apiserver_request_duration_seconds histogram\n",
            "apiserver_request_duration_seconds_bucket{verb=\"GET\",le=\"0.005\"} 2\n",
            "apiserver_request_duration_seconds_bucket{verb=\"GET\",le=\"0.025\"} 5\n",
            "apiserver_request_duration_seconds_bucket{verb=\"GET\",le=\"1\"} 6\n",
            "apiserver_request_duration_seconds_bucket{verb=\"GET\",le=\"+Inf\"} 7\n",
            "apiserver_request_duration_seconds_sum{verb=\"GET\"} 2.5\n",
            "apiserver_request_duration_seconds_count{verb=\"GET\"} 7\n",
            "# HELP test_total A counter\\nwith newline.\n",
            "# TYPE test_total counter\n",
            "test_total{k=\"a\\\"b\"} 42\n",
        );
        let wire = prometheus_text_to_proto(text.as_bytes());
        let mut pos = 0;
        let mut families = 0;
        let mut saw_hist = false;

        while pos < wire.len() {
            let len = usize::try_from(read_varint(&wire, &mut pos)).unwrap();
            let msg = wire.get(pos..pos + len).expect("family slice");
            pos += len;
            families += 1;

            let mut mp = 0;
            let mut name = String::new();
            let mut ty = 99;
            while mp < msg.len() {
                let tag = read_varint(msg, &mut mp);
                match tag {
                    0x0a => {
                        let l = usize::try_from(read_varint(msg, &mut mp)).unwrap();
                        name = String::from_utf8(msg.get(mp..mp + l).unwrap().to_vec()).unwrap();
                        mp += l;
                    }
                    0x12 => {
                        let l = usize::try_from(read_varint(msg, &mut mp)).unwrap();
                        mp += l;
                    }
                    0x18 => ty = read_varint(msg, &mut mp),
                    0x22 => {
                        let l = usize::try_from(read_varint(msg, &mut mp)).unwrap();
                        let metric = msg.get(mp..mp + l).unwrap();
                        mp += l;
                        if name == "apiserver_request_duration_seconds" {
                            saw_hist = true;
                            assert_eq!(ty, 4);
                            let mut xp = 0;
                            let mut h_slice: &[u8] = &[];
                            while xp < metric.len() {
                                let t = read_varint(metric, &mut xp);
                                let fl = usize::try_from(read_varint(metric, &mut xp)).unwrap();
                                if t == 0x3a {
                                    h_slice = metric.get(xp..xp + fl).unwrap();
                                }
                                xp += fl;
                            }
                            let mut hp = 0;
                            let mut count = 0;
                            let mut sum = 0.0;
                            let mut classic_buckets = 0;
                            let mut schema = 0;
                            let mut spans = Vec::new();
                            let mut deltas = Vec::new();
                            while hp < h_slice.len() {
                                let t = read_varint(h_slice, &mut hp);
                                match t {
                                    0x08 => count = read_varint(h_slice, &mut hp),
                                    0x11 => sum = read_f64(h_slice, &mut hp),
                                    0x1a => {
                                        let bl =
                                            usize::try_from(read_varint(h_slice, &mut hp)).unwrap();
                                        hp += bl;
                                        classic_buckets += 1;
                                    }
                                    0x28 => {
                                        schema = unzigzag_i32(
                                            u32::try_from(read_varint(h_slice, &mut hp)).unwrap(),
                                        );
                                    }
                                    0x31 => {
                                        let _zt = read_f64(h_slice, &mut hp);
                                    }
                                    0x38 => {
                                        let zc = read_varint(h_slice, &mut hp);
                                        assert_eq!(zc, 0);
                                    }
                                    0x62 => {
                                        let sl =
                                            usize::try_from(read_varint(h_slice, &mut hp)).unwrap();
                                        let sp = h_slice.get(hp..hp + sl).unwrap();
                                        hp += sl;
                                        let mut sp_i = 0;
                                        let mut off = 0;
                                        let mut slen = 0;
                                        while sp_i < sp.len() {
                                            match read_varint(sp, &mut sp_i) {
                                                0x08 => {
                                                    off = unzigzag_i32(
                                                        u32::try_from(read_varint(sp, &mut sp_i))
                                                            .unwrap(),
                                                    );
                                                }
                                                0x10 => slen = read_varint(sp, &mut sp_i),
                                                other => panic!("unexpected span tag {other:#x}"),
                                            }
                                        }
                                        spans.push((off, slen));
                                    }
                                    0x68 => {
                                        deltas.push(unzigzag_i64(read_varint(h_slice, &mut hp)));
                                    }
                                    other => panic!("unexpected histogram tag {other:#x}"),
                                }
                            }
                            assert_eq!(count, 7);
                            assert!((sum - 2.5).abs() < 1e-12);
                            assert_eq!(classic_buckets, 4);
                            assert_eq!(schema, 1);
                            assert!(!spans.is_empty());
                            let span_total: u64 = spans.iter().map(|&(_, l)| l).sum();
                            assert_eq!(usize::try_from(span_total).unwrap(), deltas.len());
                            let mut cur = 0_i64;
                            let mut total_native = 0_i64;
                            for d in deltas {
                                cur += d;
                                assert!(cur >= 0);
                                total_native += cur;
                            }
                            assert_eq!(u64::try_from(total_native).unwrap(), 7);
                        }
                    }
                    other => panic!("unexpected MetricFamily tag {other:#x}"),
                }
            }
        }
        assert_eq!(families, 2);
        assert!(saw_hist);
    }
}
