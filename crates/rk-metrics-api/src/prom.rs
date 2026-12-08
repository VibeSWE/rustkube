//! Bounded parser of the kubelet `/metrics/resource` Prometheus text
//! exposition (format 0.0.4) — the endpoint metrics-server scrapes and
//! `rk-kubelet-streaming::stats::encode` serves.
//!
//! Only the resource series are kept: `node_cpu_usage_seconds_total`,
//! `node_memory_working_set_bytes`, `container_cpu_usage_seconds_total`,
//! `container_memory_working_set_bytes`, `container_start_time_seconds`
//! (keyed by the `namespace` / `pod` / `container` labels) and
//! `scrape_error`. Every other line is skipped without being tokenized past
//! its name. Optional per-sample timestamps (milliseconds, as the upstream
//! kubelet writes them) are kept: rates are computed over them when present.
//!
//! Hostile input is bounded: the whole document ([`ParseLimits::max_bytes`]),
//! the number of distinct container series ([`ParseLimits::max_containers`],
//! extra series are dropped and [`ResourceSample::truncated`] is set), label
//! values (253 bytes, the longest Kubernetes name) and labels per line (64).
//! A malformed resource line fails the whole scrape (fail closed: a
//! half-parsed counter would produce a bogus rate).

use std::collections::BTreeMap;

use crate::error::{ErrorKind, Result, err_cold};

/// Longest accepted label value (a DNS-1123 subdomain).
pub const MAX_LABEL_VALUE: usize = 253;
/// Most labels accepted on one line.
pub const MAX_LABELS: usize = 64;

/// Bounds on one exposition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseLimits {
    /// Largest accepted document (bytes).
    pub max_bytes: usize,
    /// Most distinct `(namespace, pod, container)` series kept.
    pub max_containers: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_bytes: 16 * 1024 * 1024,
            max_containers: 10_000,
        }
    }
}

/// One cumulative CPU counter + working-set gauge reading.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsagePoint {
    /// Cumulative CPU time (nanoseconds).
    pub cpu_ns: Option<u64>,
    /// Sample timestamp of the CPU counter (Unix nanoseconds), if exposed.
    pub cpu_ts_ns: Option<u64>,
    /// Working set (bytes).
    pub memory_bytes: Option<u64>,
}

/// `(namespace, pod, container)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContainerKey {
    /// Pod namespace.
    pub namespace: String,
    /// Pod name.
    pub pod: String,
    /// Container name.
    pub container: String,
}

/// One container's reading.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContainerPoint {
    /// CPU + memory.
    pub usage: UsagePoint,
    /// `container_start_time_seconds` (Unix nanoseconds): a change means the
    /// container restarted and its counter started over.
    pub start_ns: Option<u64>,
}

/// One parsed `/metrics/resource` scrape.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceSample {
    /// `scrape_error` was non-zero (some cgroup read failed; the series
    /// present are still valid).
    pub scrape_error: bool,
    /// Node-level reading.
    pub node: UsagePoint,
    /// Container readings.
    pub containers: BTreeMap<ContainerKey, ContainerPoint>,
    /// Container series beyond [`ParseLimits::max_containers`] were dropped.
    pub truncated: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Series {
    NodeCpu,
    NodeMemory,
    ContainerCpu,
    ContainerMemory,
    ContainerStart,
    ScrapeError,
}

fn series_of(name: &str) -> Option<Series> {
    Some(match name {
        "node_cpu_usage_seconds_total" => Series::NodeCpu,
        "node_memory_working_set_bytes" => Series::NodeMemory,
        "container_cpu_usage_seconds_total" => Series::ContainerCpu,
        "container_memory_working_set_bytes" => Series::ContainerMemory,
        "container_start_time_seconds" => Series::ContainerStart,
        "scrape_error" => Series::ScrapeError,
        _ => return None,
    })
}

/// Parses one exposition.
///
/// # Errors
/// [`ErrorKind::Parse`]: oversized or non-UTF-8 input, or a malformed
/// resource line (label syntax, value, timestamp).
pub fn parse_resource_metrics(text: &[u8], limits: &ParseLimits) -> Result<ResourceSample> {
    if text.len() > limits.max_bytes {
        return Err(err_cold(
            ErrorKind::Parse,
            format!(
                "resource metrics exposition is {} bytes, more than the {} byte limit",
                text.len(),
                limits.max_bytes
            ),
        ));
    }
    let text = core::str::from_utf8(text)
        .map_err(|e| err_cold(ErrorKind::Parse, format!("exposition is not UTF-8: {e}")))?;
    let mut out = ResourceSample::default();
    let mut labels = Labels::new();
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let name_end = line
            .find(|c: char| c == '{' || c.is_ascii_whitespace())
            .unwrap_or(line.len());
        let (name, rest) = line.split_at(name_end);
        let Some(series) = series_of(name) else {
            continue;
        };
        parse_series_line(series, rest, limits, &mut out, &mut labels)
            .map_err(|msg| bad_line(lineno + 1, &msg))?;
    }
    Ok(out)
}

#[cold]
#[inline(never)]
fn bad_line(lineno: usize, msg: &str) -> crate::Error {
    err_cold(
        ErrorKind::Parse,
        format!("malformed resource metrics line {lineno}: {msg}"),
    )
}

/// The label values of one line, in buffers reused by every line of one
/// parse (cleared per line): a series already seen allocates nothing, a
/// new one copies its key once.
struct Labels {
    /// `namespace` / `pod` / `container` (empty when absent).
    key: ContainerKey,
    /// The value of any other label (validated, then discarded).
    other: String,
}

impl Labels {
    const fn new() -> Self {
        Self {
            key: ContainerKey {
                namespace: String::new(),
                pod: String::new(),
                container: String::new(),
            },
            other: String::new(),
        }
    }

    fn clear(&mut self) {
        self.key.namespace.clear();
        self.key.pod.clear();
        self.key.container.clear();
    }
}

fn parse_series_line(
    series: Series,
    rest: &str,
    limits: &ParseLimits,
    out: &mut ResourceSample,
    labels: &mut Labels,
) -> core::result::Result<(), String> {
    labels.clear();
    let rest = match rest.strip_prefix('{') {
        Some(body) => parse_labels(body, labels)?,
        None => rest,
    };
    let mut fields = rest.split_ascii_whitespace();
    let value: f64 = fields
        .next()
        .ok_or("missing value")?
        .parse()
        .map_err(|_e| "invalid value".to_owned())?;
    let ts_ns = match fields.next() {
        None => None,
        Some(t) => {
            let ms: i64 = t.parse().map_err(|_e| "invalid timestamp".to_owned())?;
            u64::try_from(ms)
                .ok()
                .and_then(|ms| ms.checked_mul(1_000_000))
        }
    };
    if fields.next().is_some() {
        return Err("trailing data after the timestamp".to_owned());
    }
    match series {
        Series::ScrapeError => out.scrape_error |= value != 0.0,
        Series::NodeCpu => {
            out.node.cpu_ns = scaled_u64(value, 1e9);
            out.node.cpu_ts_ns = ts_ns;
        }
        Series::NodeMemory => out.node.memory_bytes = scaled_u64(value, 1.0),
        Series::ContainerCpu | Series::ContainerMemory | Series::ContainerStart => {
            let key = &labels.key;
            if key.namespace.is_empty() || key.pod.is_empty() || key.container.is_empty() {
                return Ok(());
            }
            let at_cap = out.containers.len() >= limits.max_containers;
            let point = match out.containers.get_mut(key) {
                Some(p) => p,
                None if at_cap => {
                    out.truncated = true;
                    return Ok(());
                }
                None => out.containers.entry(key.clone()).or_default(),
            };
            match series {
                Series::ContainerCpu => {
                    point.usage.cpu_ns = scaled_u64(value, 1e9);
                    point.usage.cpu_ts_ns = ts_ns;
                }
                Series::ContainerMemory => point.usage.memory_bytes = scaled_u64(value, 1.0),
                _ => point.start_ns = scaled_u64(value, 1e9),
            }
        }
    }
    Ok(())
}

/// Parses `name="value",…}` (after the `{`); returns what follows the `}`.
fn parse_labels<'a>(mut s: &'a str, out: &mut Labels) -> core::result::Result<&'a str, String> {
    let mut count = 0usize;
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix('}') {
            return Ok(rest);
        }
        count += 1;
        if count > MAX_LABELS {
            return Err(format!("more than {MAX_LABELS} labels"));
        }
        let name_len = s
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(s.len());
        let (name, rest) = s.split_at(name_len);
        if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
            return Err("invalid label name".to_owned());
        }
        let rest = rest.trim_start();
        let rest = rest
            .strip_prefix('=')
            .ok_or("expected '=' after a label name")?;
        let rest = rest.trim_start();
        let rest = rest
            .strip_prefix('"')
            .ok_or("expected '\"' to open a label value")?;
        // Unescaped straight into the reused buffer (a repeated label keeps
        // its last value, as before).
        let value = match name {
            "namespace" => &mut out.key.namespace,
            "pod" => &mut out.key.pod,
            "container" => &mut out.key.container,
            _ => &mut out.other,
        };
        value.clear();
        let mut chars = rest.char_indices();
        let after = loop {
            let Some((i, c)) = chars.next() else {
                return Err("unterminated label value".to_owned());
            };
            match c {
                '"' => break rest.get(i + 1..).unwrap_or(""),
                '\\' => match chars.next() {
                    Some((_, '\\')) => value.push('\\'),
                    Some((_, '"')) => value.push('"'),
                    Some((_, 'n')) => value.push('\n'),
                    _ => return Err("invalid escape in a label value".to_owned()),
                },
                c => value.push(c),
            }
            if value.len() > MAX_LABEL_VALUE {
                return Err(format!("label value longer than {MAX_LABEL_VALUE} bytes"));
            }
        };
        s = after.trim_start();
        if let Some(rest) = s.strip_prefix(',') {
            s = rest;
        } else if !s.starts_with('}') {
            return Err("expected ',' or '}' after a label".to_owned());
        }
    }
}

/// `round(v × scale)` as `u64`; `None` for negative, non-finite or
/// out-of-range values.
fn scaled_u64(v: f64, scale: f64) -> Option<u64> {
    // 2^64, exactly representable.
    const LIMIT: f64 = 1.844_674_407_370_955_2e19;
    let x = (v * scale).round();
    if !x.is_finite() || x < 0.0 || x >= LIMIT {
        return None;
    }
    // In range and integral: the conversion is exact up to f64 precision.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Some(x as u64)
}

#[cfg(test)]
mod tests {
    use core::fmt::Write as _;

    use super::*;

    const KUBELET: &str = r#"# HELP container_cpu_usage_seconds_total [STABLE] Cumulative cpu time consumed by the container in core-seconds
# TYPE container_cpu_usage_seconds_total counter
container_cpu_usage_seconds_total{container="coredns",namespace="kube-system",pod="coredns-55cb58b774-5mzgn"} 0.931434219 1633253812125
container_cpu_usage_seconds_total{container="app",namespace="default",pod="web"} 12.5 1633253812125
# HELP container_memory_working_set_bytes [STABLE] Current working set of the container in bytes
# TYPE container_memory_working_set_bytes gauge
container_memory_working_set_bytes{container="coredns",namespace="kube-system",pod="coredns-55cb58b774-5mzgn"} 1.5208448e+07 1633253812125
container_memory_working_set_bytes{container="app",namespace="default",pod="web"} 1048576 1633253812125
# HELP container_start_time_seconds [STABLE] Start time of the container since unix epoch in seconds
# TYPE container_start_time_seconds gauge
container_start_time_seconds{container="coredns",namespace="kube-system",pod="coredns-55cb58b774-5mzgn"} 1.6332523e+09 1633252300000
# HELP node_cpu_usage_seconds_total [STABLE] Cumulative cpu time consumed by the node in core-seconds
# TYPE node_cpu_usage_seconds_total counter
node_cpu_usage_seconds_total 357.35491 1633253809720
# HELP node_memory_working_set_bytes [STABLE] Current working set of the node in bytes
# TYPE node_memory_working_set_bytes gauge
node_memory_working_set_bytes 1.616273408e+09 1633253809720
# HELP pod_cpu_usage_seconds_total [STABLE] Cumulative cpu time consumed by the pod in core-seconds
pod_cpu_usage_seconds_total{namespace="default",pod="web"} 12.5 1633253812125
# HELP scrape_error [ALPHA] 1 if there was an error while getting container metrics, 0 otherwise
# TYPE scrape_error gauge
scrape_error 0
"#;

    fn key(ns: &str, pod: &str, c: &str) -> ContainerKey {
        ContainerKey {
            namespace: ns.into(),
            pod: pod.into(),
            container: c.into(),
        }
    }

    #[test]
    fn upstream_kubelet_exposition() {
        let s = parse_resource_metrics(KUBELET.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(!s.scrape_error);
        assert!(!s.truncated);
        assert_eq!(s.node.cpu_ns, Some(357_354_910_000));
        assert_eq!(s.node.cpu_ts_ns, Some(1_633_253_809_720_000_000));
        assert_eq!(s.node.memory_bytes, Some(1_616_273_408));
        assert_eq!(s.containers.len(), 2);
        let c = s.containers[&key("kube-system", "coredns-55cb58b774-5mzgn", "coredns")];
        assert_eq!(c.usage.cpu_ns, Some(931_434_219));
        assert_eq!(c.usage.memory_bytes, Some(15_208_448));
        assert_eq!(c.start_ns, Some(1_633_252_300_000_000_000));
        let w = s.containers[&key("default", "web", "app")];
        assert_eq!(w.usage.cpu_ns, Some(12_500_000_000));
        assert_eq!(w.start_ns, None);
    }

    /// The per-parse label buffers never carry a value from one line (or
    /// one label) into another.
    #[test]
    fn label_buffers_never_leak_across_lines() {
        let text = "container_cpu_usage_seconds_total{container=\"c\",namespace=\"n\",pod=\"p\"} 1\n\
            container_memory_working_set_bytes{container=\"c\",pod=\"p\"} 5\n\
            node_memory_working_set_bytes 9\n\
            container_memory_working_set_bytes{namespace=\"n\",pod=\"p\",container=\"c\",container=\"d\"} 7\n\
            container_start_time_seconds{id=\"/kubepods/x\",container=\"c\",namespace=\"n\",pod=\"p\",image=\"i\"} 2\n";
        let s = parse_resource_metrics(text.as_bytes(), &ParseLimits::default()).unwrap();
        // The second line lacks `namespace`: skipped, never keyed by the
        // first line's namespace.
        assert_eq!(s.containers.len(), 2);
        let c = s.containers[&key("n", "p", "c")];
        assert_eq!(c.usage.cpu_ns, Some(1_000_000_000));
        assert_eq!(c.usage.memory_bytes, None);
        assert_eq!(c.start_ns, Some(2_000_000_000));
        // A repeated label keeps its last value.
        let d = s.containers[&key("n", "p", "d")];
        assert_eq!(d.usage.memory_bytes, Some(7));
        assert_eq!(d.usage.cpu_ns, None);
        assert_eq!(s.node.memory_bytes, Some(9));
    }

    #[test]
    fn escapes_errors_and_bounds() {
        let ok = "container_cpu_usage_seconds_total{container=\"a\\\"b\",namespace=\"n\",pod=\"p\\\\q\",} 1\n";
        let s = parse_resource_metrics(ok.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(s.containers.contains_key(&key("n", "p\\q", "a\"b")));
        assert!(
            parse_resource_metrics(b"scrape_error 1\n", &ParseLimits::default())
                .unwrap()
                .scrape_error
        );
        for bad in [
            "node_cpu_usage_seconds_total\n",
            "node_cpu_usage_seconds_total abc\n",
            "node_cpu_usage_seconds_total 1 2 3\n",
            "node_cpu_usage_seconds_total 1 1.5\n",
            "container_cpu_usage_seconds_total{pod=\"p\" 1\n",
            "container_cpu_usage_seconds_total{pod=p} 1\n",
            "container_cpu_usage_seconds_total{pod=\"p\\x\"} 1\n",
            "container_cpu_usage_seconds_total{=\"p\"} 1\n",
            "container_cpu_usage_seconds_total{pod=\"p\"",
        ] {
            let e = parse_resource_metrics(bad.as_bytes(), &ParseLimits::default()).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Parse, "{bad}");
        }
        // Unrelated garbage is never tokenized.
        parse_resource_metrics(b"weird{{{ metric\n", &ParseLimits::default()).unwrap();
        // Negative / non-finite values are dropped, not wrapped.
        let s = parse_resource_metrics(
            b"node_cpu_usage_seconds_total -1\nnode_memory_working_set_bytes +Inf\n",
            &ParseLimits::default(),
        )
        .unwrap();
        assert_eq!((s.node.cpu_ns, s.node.memory_bytes), (None, None));
        // Oversized documents and label values are refused.
        let limits = ParseLimits {
            max_bytes: 8,
            max_containers: 2,
        };
        assert!(parse_resource_metrics(b"scrape_error 0\n", &limits).is_err());
        let long = format!(
            "container_cpu_usage_seconds_total{{namespace=\"n\",pod=\"{}\",container=\"c\"}} 1\n",
            "p".repeat(MAX_LABEL_VALUE + 1)
        );
        assert!(parse_resource_metrics(long.as_bytes(), &ParseLimits::default()).is_err());
        // The container cap truncates instead of growing.
        let mut many = String::new();
        for i in 0..5 {
            writeln!(
                many,
                "container_cpu_usage_seconds_total{{namespace=\"n\",pod=\"p{i}\",container=\"c\"}} 1"
            )
            .unwrap();
        }
        let limits = ParseLimits {
            max_bytes: 1 << 20,
            max_containers: 2,
        };
        let s = parse_resource_metrics(many.as_bytes(), &limits).unwrap();
        assert_eq!(s.containers.len(), 2);
        assert!(s.truncated);
    }
}
