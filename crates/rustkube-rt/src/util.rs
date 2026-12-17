//! Small shared helpers: wall-clock nanos, fd readiness, non-blocking mode, `/proc`
//! memory accounting (used by the E2E RSS/PSS report).

use std::io;
use std::os::fd::AsFd;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Wall clock as nanoseconds since the Unix epoch (0 before 1970).
#[must_use]
pub fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// Sets `O_NONBLOCK`.
///
/// # Errors
/// `fcntl` failure.
pub fn set_nonblocking<Fd: AsFd>(fd: Fd) -> io::Result<()> {
    let fl = rustix::fs::fcntl_getfl(&fd)?;
    rustix::fs::fcntl_setfl(&fd, fl | rustix::fs::OFlags::NONBLOCK)?;
    Ok(())
}

pub(crate) fn timespec(d: Duration) -> rustix::event::Timespec {
    rustix::event::Timespec {
        tv_sec: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(d.subsec_nanos()),
    }
}

/// Waits up to `timeout` for `fd` to become readable (`EINTR` retried with the full
/// timeout, which only ever lengthens the wait). A pidfd is readable once its process
/// exited.
#[must_use]
pub fn wait_readable<Fd: AsFd>(fd: Fd, timeout: Duration) -> bool {
    let ts = timespec(timeout);
    loop {
        let mut p = [rustix::event::PollFd::new(
            &fd,
            rustix::event::PollFlags::IN,
        )];
        match rustix::event::poll(&mut p, Some(&ts)) {
            Ok(n) => return n > 0,
            Err(rustix::io::Errno::INTR) => {}
            Err(_) => return false,
        }
    }
}

/// Waits up to `timeout` for `fd` to become writable (`EINTR` retried).
#[must_use]
pub fn wait_writable<Fd: AsFd>(fd: Fd, timeout: Duration) -> bool {
    let ts = timespec(timeout);
    loop {
        let mut p = [rustix::event::PollFd::new(
            &fd,
            rustix::event::PollFlags::OUT,
        )];
        match rustix::event::poll(&mut p, Some(&ts)) {
            Ok(n) => return n > 0,
            Err(rustix::io::Errno::INTR) => {}
            Err(_) => return false,
        }
    }
}

/// Blocks the (single) thread for `d` via `poll(2)` with no fds.
pub fn pause(d: Duration) {
    let _ignored = rustix::event::poll(&mut [], Some(&timespec(d)));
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

    #[test]
    fn memstat_parse() {
        let status = "Name:\tx\nVmHWM:\t    900 kB\nVmRSS:\t    812 kB\n";
        let rollup = "55d0-7ffd ---p 00000000 00:00 0 [rollup]\nRss:  812 kB\nPss:  301 kB\nPss_Anon: 120 kB\nPss_File: 181 kB\nPrivate_Dirty: 128 kB\n";
        assert_eq!(
            MemStat::parse(status, rollup),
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
        let me = MemStat::read(i32::try_from(std::process::id()).unwrap()).unwrap();
        assert!(me.vm_rss > 0 && me.pss > 0);
    }

    #[test]
    fn readiness_helpers() {
        let (r, w) = rustix::pipe::pipe().unwrap();
        assert!(!wait_readable(&r, Duration::ZERO));
        rustix::io::write(&w, b"x").unwrap();
        assert!(wait_readable(&r, Duration::ZERO));
        set_nonblocking(&r).unwrap();
        assert!(now_ns() > 1_700_000_000_000_000_000);
    }
}
