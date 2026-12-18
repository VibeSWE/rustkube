//! Linux Pressure Stall Information (`KubeletPSI`) types and parsers for
//! `/stats/summary` (`stats/v1alpha1`).

use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use super::{MAX_SMALL_FILE_BYTES, open_beneath, read_at, read_path_capped};

/// Upstream `PSIData`: stall averages and cumulative stall duration from a
/// Linux cgroup v2 `*.pressure` (or `/proc/pressure/*`) line.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PsiData {
    /// `total`: cumulative stall time reported by the kernel (microseconds,
    /// matching upstream `cadvisorPSIToStatsPSI`).
    pub total: u64,
    /// `avg10`: percentage of time stalled over the last 10 seconds.
    pub avg10: f64,
    /// `avg60`: percentage of time stalled over the last 60 seconds.
    pub avg60: f64,
    /// `avg300`: percentage of time stalled over the last 300 seconds.
    pub avg300: f64,
}

/// Upstream `PSIStats`: `full` and `some` pressure stall statistics for one
/// resource (`cpu`, `memory`, or `io`).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PsiStats {
    /// `full`: all non-idle tasks in the cgroup stalled.
    pub full: PsiData,
    /// `some`: at least one task in the cgroup stalled.
    pub some: PsiData,
}

/// Upstream `IOStats`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct IoStats {
    /// `time`.
    pub time: i64,
    /// `psi`.
    pub psi: Option<PsiStats>,
}

/// Parse one Linux PSI line's key-value fields
/// (`avg10=0.79 avg60=0.61 avg300=0.54 total=143632145911`).
fn parse_psi_line(fields: &str) -> Option<PsiData> {
    let mut avg10: Option<f64> = None;
    let mut avg60: Option<f64> = None;
    let mut avg300: Option<f64> = None;
    let mut total: Option<u64> = None;
    for tok in fields.split_whitespace() {
        let (k, v) = tok.split_once('=')?;
        match k {
            "avg10" => {
                let n: f64 = v.parse().ok()?;
                if !n.is_finite() || n < 0.0 {
                    return None;
                }
                avg10 = Some(n);
            }
            "avg60" => {
                let n: f64 = v.parse().ok()?;
                if !n.is_finite() || n < 0.0 {
                    return None;
                }
                avg60 = Some(n);
            }
            "avg300" => {
                let n: f64 = v.parse().ok()?;
                if !n.is_finite() || n < 0.0 {
                    return None;
                }
                avg300 = Some(n);
            }
            "total" => {
                total = Some(v.parse().ok()?);
            }
            _ => {}
        }
    }
    Some(PsiData {
        total: total?,
        avg10: avg10?,
        avg60: avg60?,
        avg300: avg300?,
    })
}

/// Parse a Linux cgroup v2 `*.pressure` or `/proc/pressure/*` file into
/// [`PsiStats`].
///
/// Kernels older than Linux 5.13 omit the `full` line in `cpu.pressure`; when
/// only `some` is present, `full` defaults to zeros (matching cAdvisor).
/// Returns `None` when neither `some` nor `full` parses cleanly.
#[must_use]
pub fn parse_psi_stats(text: &str) -> Option<PsiStats> {
    let mut some: Option<PsiData> = None;
    let mut full: Option<PsiData> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("some ") {
            some = parse_psi_line(rest);
        } else if let Some(rest) = line.strip_prefix("full ") {
            full = parse_psi_line(rest);
        }
    }
    if some.is_none() && full.is_none() {
        return None;
    }
    Some(PsiStats {
        full: full.unwrap_or_default(),
        some: some.unwrap_or_default(),
    })
}

pub(super) fn read_psi_file(path: &Path) -> Option<PsiStats> {
    read_path_capped(path, MAX_SMALL_FILE_BYTES)
        .ok()
        .as_deref()
        .and_then(parse_psi_stats)
}

pub(super) fn read_root_psi(
    root: &Path,
    proc: Option<BorrowedFd<'_>>,
    resource: &str,
) -> Option<PsiStats> {
    let filename = format!("{resource}.pressure");
    read_psi_file(&root.join(filename)).or_else(|| {
        let proc = proc?;
        let dir = open_beneath(proc, &["pressure"])?;
        read_at(dir.as_fd(), resource, MAX_SMALL_FILE_BYTES)
            .as_deref()
            .and_then(parse_psi_stats)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_psi_stats_handles_full_some_and_malformed() {
        let full = "some avg10=0.79 avg60=0.61 avg300=0.54 total=143632145911\n\
                    full avg10=0.74 avg60=0.49 avg300=0.47 total=116758677169\n";
        let psi = parse_psi_stats(full).expect("valid PSI");
        assert_eq!(
            psi,
            PsiStats {
                some: PsiData {
                    total: 143_632_145_911,
                    avg10: 0.79,
                    avg60: 0.61,
                    avg300: 0.54,
                },
                full: PsiData {
                    total: 116_758_677_169,
                    avg10: 0.74,
                    avg60: 0.49,
                    avg300: 0.47,
                },
            }
        );

        // Linux < 5.13 cpu.pressure only reports `some`.
        let some_only = "some avg10=12.50 avg60=3.25 avg300=0.00 total=98765\n";
        let psi = parse_psi_stats(some_only).expect("some-only PSI");
        assert_eq!(psi.some.total, 98_765);
        assert_eq!(psi.some.avg10, 12.5);
        assert_eq!(psi.full, PsiData::default());

        // Malformed / negative / NaN / empty inputs are rejected cleanly.
        assert_eq!(parse_psi_stats(""), None);
        assert_eq!(
            parse_psi_stats("some avg10=-1.0 avg60=0.0 avg300=0.0 total=1\n"),
            None
        );
        assert_eq!(
            parse_psi_stats("some avg10=NaN avg60=0.0 avg300=0.0 total=1\n"),
            None
        );
        assert_eq!(parse_psi_stats("some avg10=0.1 avg60=0.2 total=1\n"), None);
    }
}
