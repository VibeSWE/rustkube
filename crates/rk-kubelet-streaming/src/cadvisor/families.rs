//! `/metrics/cadvisor` as data: what a CRI runtime reports through
//! `ListPodSandboxMetrics`, and what the kubelet renders from it.

use core::fmt::Write as _;

use super::{
    CadvisorContainerStats, CadvisorNetInterfaceStats, CadvisorPodNetworkStats, CadvisorSnapshot,
    encode,
};

/// One metric with its samples.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MetricFamily {
    /// Metric name.
    pub name: String,
    /// `# HELP` text.
    pub help: String,
    /// A counter (otherwise a gauge).
    pub counter: bool,
    /// Its samples.
    pub samples: Vec<MetricSample>,
}

/// One labelled value.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MetricSample {
    /// Label names and values, in exposition order.
    pub labels: Vec<(String, String)>,
    /// The value.
    pub value: f64,
}

impl MetricSample {
    /// The value of label `name` (`""` without one).
    #[must_use]
    pub fn label(&self, name: &str) -> &str {
        self.labels
            .iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v.as_str())
    }
}

/// The metrics [`encode`] writes for `snapshot`; families without samples are
/// left out.
#[must_use]
pub fn families(snapshot: &CadvisorSnapshot) -> Vec<MetricFamily> {
    let mut text = String::new();
    encode(snapshot, &mut text);
    parse(&text)
}

/// A family [`encode`] writes, whether or not anything to measure runs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetricDescription {
    /// Metric name.
    pub name: String,
    /// `# HELP` text.
    pub help: String,
    /// The labels of every sample, in the order they are written.
    pub label_keys: Vec<String>,
}

/// Every family with samples of pods or containers. It depends on no snapshot:
/// each one's families and labels are among these.
#[must_use]
pub fn pod_catalog() -> &'static [MetricDescription] {
    static CATALOG: std::sync::OnceLock<Vec<MetricDescription>> = std::sync::OnceLock::new();
    CATALOG.get_or_init(|| {
        // One of everything a family can be left out for lack of.
        let everything = CadvisorSnapshot {
            containers: vec![CadvisorContainerStats {
                cpu_cfs_periods_total: Some(0),
                cpu_cfs_throttled_periods_total: Some(0),
                cpu_cfs_throttled_seconds_total: Some(0.0),
                spec_cpu_quota: Some(0),
                ..CadvisorContainerStats::default()
            }],
            pod_network: vec![CadvisorPodNetworkStats {
                interfaces: vec![CadvisorNetInterfaceStats::default()],
                ..CadvisorPodNetworkStats::default()
            }],
            ..CadvisorSnapshot::default()
        };
        families(&everything)
            .into_iter()
            .filter_map(|f| {
                let labels = &f.samples.first()?.labels;
                // `cadvisor_version_info` is about no pod.
                labels.iter().any(|(k, _)| k == "pod").then(|| {
                    let label_keys = labels.iter().map(|(k, _)| k.clone()).collect();
                    MetricDescription {
                        name: f.name,
                        help: f.help,
                        label_keys,
                    }
                })
            })
            .collect()
    })
}

/// Parses [`encode`]'s exposition text.
fn parse(text: &str) -> Vec<MetricFamily> {
    let mut out: Vec<MetricFamily> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let (name, help) = rest.split_once(' ').unwrap_or((rest, ""));
            out.push(MetricFamily {
                name: name.to_owned(),
                help: unescape(help),
                ..MetricFamily::default()
            });
        } else if let Some(rest) = line.strip_prefix("# TYPE ") {
            if let (Some(f), Some((_, kind))) = (out.last_mut(), rest.split_once(' ')) {
                f.counter = kind == "counter";
            }
        } else if let (Some(f), Some(sample)) = (out.last_mut(), parse_sample(line)) {
            f.samples.push(sample);
        }
    }
    out.retain(|f| !f.samples.is_empty());
    out
}

fn parse_sample(line: &str) -> Option<MetricSample> {
    let Some((_, mut rest)) = line.split_once('{') else {
        let (_, value) = line.rsplit_once(' ')?;
        return Some(MetricSample {
            labels: Vec::new(),
            value: value.parse().ok()?,
        });
    };
    let mut labels = Vec::new();
    while let Some((key, tail)) = rest.split_once("=\"") {
        let mut escaped = false;
        let end = tail.find(|c| {
            let ends = c == '"' && !escaped;
            escaped = c == '\\' && !escaped;
            ends
        })?;
        labels.push((key.to_owned(), unescape(tail.get(..end)?)));
        rest = tail.get(end + 1..)?;
        match rest.strip_prefix(',') {
            Some(next) => rest = next,
            None => break,
        }
    }
    Some(MetricSample {
        labels,
        value: rest.strip_prefix("} ")?.parse().ok()?,
    })
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            },
            c => out.push(c),
        }
    }
    out
}

fn push_escaped(out: &mut String, s: &str, quote: bool) {
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '"' if quote => out.push_str("\\\""),
            c => out.push(c),
        }
    }
}

/// Exposition text of `families`. Those with the same name are written as one.
#[must_use]
pub fn render(families: &[MetricFamily]) -> String {
    let mut by_name = std::collections::BTreeMap::<&str, Vec<&MetricFamily>>::new();
    for f in families {
        by_name.entry(&f.name).or_default().push(f);
    }
    let mut out = String::new();
    for (name, group) in by_name {
        let Some(first) = group.first() else { continue };
        let _ignored = write!(out, "# HELP {name} ");
        push_escaped(&mut out, &first.help, false);
        let kind = if first.counter { "counter" } else { "gauge" };
        let _ignored = writeln!(out, "\n# TYPE {name} {kind}");
        for s in group.iter().flat_map(|f| &f.samples) {
            out.push_str(name);
            for (i, (k, v)) in s.labels.iter().enumerate() {
                out.push(if i == 0 { '{' } else { ',' });
                out.push_str(k);
                out.push_str("=\"");
                push_escaped(&mut out, v, true);
                out.push('"');
            }
            if !s.labels.is_empty() {
                out.push('}');
            }
            let _ignored = writeln!(out, " {}", s.value);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cadvisor::CadvisorContainerStats;

    #[test]
    fn a_snapshot_survives_the_round_trip() {
        let snapshot = CadvisorSnapshot {
            containers: vec![CadvisorContainerStats {
                name: "k1-0".to_owned(),
                namespace: "ns".to_owned(),
                pod: "p".to_owned(),
                container: "we\"ird\\,{}\n".to_owned(),
                memory_usage_bytes: 12_345,
                cpu_usage_seconds_total: 0.25,
                spec_cpu_shares: 2,
                ..CadvisorContainerStats::default()
            }],
            ..CadvisorSnapshot::default()
        };
        let parsed = families(&snapshot);
        let one = |name: &str| {
            let f = parsed.iter().find(|f| f.name == name).expect(name);
            assert_eq!(f.samples.len(), 1, "{name}");
            (f.counter, f.samples[0].clone())
        };
        let (counter, memory) = one("container_memory_usage_bytes");
        assert!(!counter);
        assert!((memory.value - 12_345.0).abs() < f64::EPSILON);
        assert_eq!(memory.label("container"), "we\"ird\\,{}\n");
        assert_eq!((memory.label("name"), memory.label("none")), ("k1-0", ""));
        assert!(!parsed.iter().any(|f| f.samples.is_empty()));
        // Rendering and parsing again loses nothing (the order is by name).
        let mut again = parse(&render(&parsed));
        let mut want = parsed.clone();
        again.sort_by(|a, b| a.name.cmp(&b.name));
        want.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(again, want);
    }

    #[test]
    fn families_of_one_name_share_a_header() {
        let family = |pod: &str| MetricFamily {
            name: "m".to_owned(),
            help: "h".to_owned(),
            counter: true,
            samples: vec![MetricSample {
                labels: vec![("pod".to_owned(), pod.to_owned())],
                value: 3.0,
            }],
        };
        assert_eq!(
            render(&[family("a"), family("b")]),
            "# HELP m h\n# TYPE m counter\nm{pod=\"a\"} 3\nm{pod=\"b\"} 3\n"
        );
    }
}
