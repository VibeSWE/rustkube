//! Small allocation-free helpers: atomic event lines, CRI log timestamps, and
//! `/proc/<pid>` memory accounting (ADR-024 `smaps_rollup`).

use std::fmt;
use std::io::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};

/// Writes one `RK ...` event line to stdout with a single `write(2)` from a 1 KiB stack
/// buffer: no heap, and lines from anchor + rt sharing one pipe never interleave.
pub fn emit(args: fmt::Arguments<'_>) {
    let mut buf = [0u8; 1024];
    let cap = buf.len() - 1;
    let mut cur: &mut [u8] = &mut buf[..cap];
    // Truncates intentionally on 1 KiB stack buffer overflow.
    drop(cur.write_fmt(args));
    let n = cap - cur.len();
    buf[n] = b'\n';
    // Best-effort atomic diagnostic line emit to stdout.
    #[allow(clippy::let_underscore_must_use)]
    let _ = rustix::io::write(std::io::stdout(), &buf[..=n]);
}

/// `emit!("fmt", args...)`.
#[macro_export]
macro_rules! emit {
    ($($t:tt)*) => { $crate::util::emit(format_args!($($t)*)) };
}

/// Appends an RFC 3339 nanosecond UTC timestamp (CRI log format) to `out`.
pub fn push_rfc3339_nanos(out: &mut Vec<u8>, t: SystemTime) {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let (y, m, day) = civil_from_days(secs / 86_400);
    let sod = secs % 86_400;
    // `io::Write` on `Vec<u8>` is infallible.
    drop(write!(
        out,
        "{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}.{:09}Z",
        sod / 3600,
        (sod / 60) % 60,
        sod % 60,
        d.subsec_nanos()
    ));
}

/// Howard Hinnant's `civil_from_days` for non-negative day counts.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

/// Appends one CRI log record: `<ts> <stream> <F|P> <content>\n`.
pub fn push_cri_line(out: &mut Vec<u8>, ts: SystemTime, stream: &str, full: bool, content: &[u8]) {
    push_rfc3339_nanos(out, ts);
    out.push(b' ');
    out.extend_from_slice(stream.as_bytes());
    out.extend_from_slice(if full { b" F " } else { b" P " });
    out.extend_from_slice(content);
    out.push(b'\n');
}

/// Per-process memory, KiB (from `/proc/<pid>/status` and `/proc/<pid>/smaps_rollup`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MemStat {
    /// `VmRSS`.
    pub vm_rss: u64,
    /// `VmHWM` (peak RSS).
    pub vm_hwm: u64,
    /// `Rss` (smaps_rollup).
    pub rss: u64,
    /// `Pss`.
    pub pss: u64,
    /// `Pss_Anon`.
    pub pss_anon: u64,
    /// `Pss_File`.
    pub pss_file: u64,
    /// `Private_Dirty`.
    pub private_dirty: u64,
}

impl MemStat {
    /// Reads `/proc/<pid>/{status,smaps_rollup}`.
    ///
    /// # Errors
    /// Process gone or `/proc` unreadable.
    pub fn read(pid: i32) -> io::Result<Self> {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
        let rollup = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup"))?;
        Ok(Self::parse(&status, &rollup))
    }

    /// Parses the two files' contents.
    #[must_use]
    pub fn parse(status: &str, rollup: &str) -> Self {
        let mut m = Self::default();
        for line in status.lines().chain(rollup.lines()) {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let kib = v
                .split_whitespace()
                .next()
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            match k {
                "VmRSS" => m.vm_rss = kib,
                "VmHWM" => m.vm_hwm = kib,
                "Rss" => m.rss = kib,
                "Pss" => m.pss = kib,
                "Pss_Anon" => m.pss_anon = kib,
                "Pss_File" => m.pss_file = kib,
                "Private_Dirty" => m.private_dirty = kib,
                _ => {}
            }
        }
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn rfc3339() {
        let mut v = Vec::new();
        push_rfc3339_nanos(&mut v, UNIX_EPOCH + Duration::new(1_796_299_200, 5));
        assert_eq!(
            std::str::from_utf8(&v).unwrap(),
            "2026-12-03T12:00:00.000000005Z"
        );
        v.clear();
        push_rfc3339_nanos(&mut v, UNIX_EPOCH + Duration::new(951_782_400, 0)); // leap day
        assert_eq!(
            std::str::from_utf8(&v).unwrap(),
            "2000-02-29T00:00:00.000000000Z"
        );
    }

    #[test]
    fn cri_line() {
        let mut v = Vec::new();
        push_cri_line(&mut v, UNIX_EPOCH, "stdout", true, b"c13 tick 7");
        assert_eq!(
            std::str::from_utf8(&v).unwrap(),
            "1970-01-01T00:00:00.000000000Z stdout F c13 tick 7\n"
        );
    }

    #[test]
    fn memstat_parse() {
        let status = "Name:\tx\nVmHWM:\t    900 kB\nVmRSS:\t    812 kB\n";
        let rollup = "55d0-7ffd ---p 00000000 00:00 0 [rollup]\nRss:  812 kB\nPss:  301 kB\nPss_Dirty: 100 kB\nPss_Anon: 120 kB\nPss_File: 181 kB\nPrivate_Dirty: 128 kB\n";
        let m = MemStat::parse(status, rollup);
        assert_eq!(
            m,
            MemStat {
                vm_rss: 812,
                vm_hwm: 900,
                rss: 812,
                pss: 301,
                pss_anon: 120,
                pss_file: 181,
                private_dirty: 128
            }
        );
        let me = MemStat::read(std::process::id().try_into().unwrap()).unwrap();
        assert!(me.vm_rss > 0 && me.pss > 0);
    }
}
