//! Allocation-free structured event lines (`RK <component> <event> k=v ...`).
//!
//! Diagnostics must never stall the anchor reaper or the rt event loop: when stdout is
//! a pipe or socket, [`nonblocking_stdout`] sets `O_NONBLOCK` on it and [`emit`] drops a
//! line on `EAGAIN` (counted in [`dropped`]) instead of blocking on a stalled reader.

use std::fmt;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};

static DROPPED: AtomicU64 = AtomicU64::new(0);

/// Lines dropped because stdout was full (`EAGAIN`) or broken.
#[must_use]
pub fn dropped() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}

/// Sets `O_NONBLOCK` on stdout iff it is a pipe or socket (a stalled reader would
/// otherwise block every `emit!`). Terminals and regular files are left alone: their
/// description is commonly shared with an interactive shell, and they never block on
/// a reader. Returns whether stdout is now non-blocking.
pub fn nonblocking_stdout() -> bool {
    use rustix::fs::{FileType, OFlags};
    let out = std::io::stdout();
    let Ok(st) = rustix::fs::fstat(&out) else {
        return false;
    };
    if !matches!(
        FileType::from_raw_mode(st.st_mode),
        FileType::Fifo | FileType::Socket
    ) {
        return false;
    }
    rustix::fs::fcntl_getfl(&out)
        .and_then(|fl| rustix::fs::fcntl_setfl(&out, fl | OFlags::NONBLOCK))
        .is_ok()
}

/// Max bytes of one event line (excluding the trailing newline); longer lines are
/// truncated.
pub const MAX_LINE: usize = 1023;

/// Formats one event line plus `\n` into `buf` and returns the used prefix.
pub fn format_line<'a>(buf: &'a mut [u8; MAX_LINE + 1], args: fmt::Arguments<'_>) -> &'a [u8] {
    let n = {
        let mut cur: &mut [u8] = buf.get_mut(..MAX_LINE).unwrap_or_default();
        cur.write_fmt(args).ok(); // truncates silently on overflow
        MAX_LINE - cur.len()
    };
    if let Some(b) = buf.get_mut(n) {
        *b = b'\n';
    }
    buf.get(..=n).unwrap_or_default()
}

/// Writes one event line to stdout with a single `write(2)` from a stack buffer: no
/// heap, and lines from anchor + rt sharing one pipe never interleave.
pub fn emit(args: fmt::Arguments<'_>) {
    let mut buf = [0u8; MAX_LINE + 1];
    let line = format_line(&mut buf, args);
    // Non-blocking (see `nonblocking_stdout`): a full pipe drops the line, never stalls.
    if !matches!(rustix::io::write(std::io::stdout(), line), Ok(n) if n == line.len()) {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}

/// `emit!("fmt", args...)`: one structured event line on stdout.
#[macro_export]
macro_rules! emit {
    ($($t:tt)*) => { $crate::log::emit(format_args!($($t)*)) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_newline_terminated_and_truncated() {
        let mut buf = [0u8; MAX_LINE + 1];
        assert_eq!(
            format_line(&mut buf, format_args!("RK x a={}", 1)),
            b"RK x a=1\n"
        );
        let long = "y".repeat(5000);
        let line = format_line(&mut buf, format_args!("{long}"));
        assert_eq!(line.len(), MAX_LINE + 1);
        assert_eq!(line.last(), Some(&b'\n'));
    }
}
