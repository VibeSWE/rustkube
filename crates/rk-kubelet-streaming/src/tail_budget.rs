//! Node-wide concurrent `tailLines` byte budget and reverse-chunk EOF seeking
//! for large regular CRI log files.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use crate::logs::{CriTag, LogOptions, MAX_LINE_BYTES, parse_cri_line_bytes};

/// Default node-wide byte budget shared across all concurrent `tailLines`
/// collections on a [`crate::KubeletServer`].
pub const DEFAULT_MAX_TOTAL_TAIL_BYTES: usize = 16 * 1024 * 1024;

/// Files at or below this size are scanned forward directly (at most two 64 KiB
/// reads) without extra reverse-seek passes.
const REVERSE_TAIL_MIN_FILE_BYTES: u64 = 128 * 1024;

/// Chunk size for reverse-EOF scanning.
const REVERSE_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum single physical line carried across reverse chunk boundaries before
/// falling back to a forward scan from offset 0.
const MAX_REVERSE_LINE_BYTES: usize = MAX_LINE_BYTES + 256;

/// Bounded node-wide semaphore budgeting concurrent `tailLines` memory in KiB
/// units so a burst of `/containerLogs?tailLines=...` requests cannot multiply
/// per-request `max_tail_bytes` across hundreds of concurrent streams.
#[derive(Clone, Debug)]
pub(crate) struct TailBudget {
    sem: Arc<Semaphore>,
    total_kib: u32,
}

impl TailBudget {
    /// Creates a budget capped to `max_total_tail_bytes` (rounded up to KiB,
    /// minimum 1 KiB).
    #[must_use]
    pub(crate) fn new(max_total_tail_bytes: usize) -> Self {
        let total_kib = u32::try_from(max_total_tail_bytes.max(1024).div_ceil(1024))
            .unwrap_or(u32::MAX)
            .max(1);
        Self {
            sem: Arc::new(Semaphore::new(
                usize::try_from(total_kib).unwrap_or(usize::MAX),
            )),
            total_kib,
        }
    }

    /// Acquires a tail-collection budget permit when `opts.tail_lines` requests
    /// historical lines (`Some(n)` with `n > 0`). Returns `(permit, effective_max_tail_bytes)`
    /// or `None` if `shutdown` fired while waiting.
    pub(crate) async fn acquire_for_opts(
        &self,
        opts: &LogOptions,
        max_tail_bytes: usize,
        shutdown: &watch::Receiver<bool>,
    ) -> Option<(Option<OwnedSemaphorePermit>, usize)> {
        let total_bytes = usize::try_from(self.total_kib)
            .unwrap_or(usize::MAX)
            .saturating_mul(1024);
        let effective = max_tail_bytes.min(total_bytes).max(1);
        if opts.tail_lines.is_none_or(|n| n == 0) {
            return Some((None, effective));
        }
        let need_kib = u32::try_from(effective.div_ceil(1024))
            .unwrap_or(self.total_kib)
            .min(self.total_kib)
            .max(1);
        if *shutdown.borrow() {
            return None;
        }
        let mut shutdown = shutdown.clone();
        let fut = Arc::clone(&self.sem).acquire_many_owned(need_kib);
        tokio::select! {
            res = fut => res.ok().map(|p| (Some(p), effective)),
            _ = shutdown.changed() => None,
        }
    }
}

fn is_cri_full_line(line: &[u8]) -> bool {
    parse_cri_line_bytes(line).is_some_and(|rec| rec.tag == CriTag::Full)
}

/// Finds a safe byte offset near EOF in a regular CRI log file from which a
/// forward `collect_tail_ring` pass yields the exact last `keep` logical lines
/// without reading the entire prefix of multi-megabyte log files.
///
/// The returned offset is always either `0` or the byte immediately following
/// a newline-terminated valid CRI `F` (full) record with at least `keep` valid
/// CRI `F` records strictly after it, guaranteeing a clean CRI parser state and
/// preserving any `P` (partial) continuation records preceding the `keep`-th
/// logical line from EOF. Non-CRI files or oversized physical lines safely fall
/// back to `0`.
pub(crate) fn find_reverse_tail_start(file: &File, file_len: u64, keep: usize) -> io::Result<u64> {
    if keep == 0 || file_len <= REVERSE_TAIL_MIN_FILE_BYTES {
        return Ok(0);
    }
    let mut cursor = file_len;
    let mut buf = vec![0u8; REVERSE_CHUNK_BYTES];
    let mut carry: Vec<u8> = Vec::new();
    let mut carry_end: u64 = file_len;
    let mut carry_has_eol = false;
    let mut scratch: Vec<u8> = Vec::new();
    let mut f_seen: usize = 0;

    while cursor > 0 {
        let to_read =
            usize::try_from(cursor.min(REVERSE_CHUNK_BYTES as u64)).unwrap_or(REVERSE_CHUNK_BYTES);
        let chunk_start = cursor.saturating_sub(to_read as u64);
        let Some(dst) = buf.get_mut(..to_read) else {
            return Ok(0);
        };
        let n = read_exact_at_partial(file, dst, chunk_start)?;
        if n == 0 {
            return Ok(0);
        }
        let Some(chunk) = buf.get(..n) else {
            return Ok(0);
        };
        cursor = chunk_start;

        let Some(last_nl) = chunk.iter().rposition(|&b| b == b'\n') else {
            if chunk.len().saturating_add(carry.len()) > MAX_REVERSE_LINE_BYTES {
                return Ok(0);
            }
            scratch.clear();
            scratch.reserve(chunk.len().saturating_add(carry.len()));
            scratch.extend_from_slice(chunk);
            scratch.extend_from_slice(&carry);
            core::mem::swap(&mut carry, &mut scratch);
            continue;
        };

        // Complete the line split across `chunk[last_nl + 1..]` + `carry`.
        if carry_has_eol {
            let suffix = chunk.get(last_nl.saturating_add(1)..).unwrap_or_default();
            if suffix.len().saturating_add(carry.len()) > MAX_REVERSE_LINE_BYTES {
                return Ok(0);
            }
            scratch.clear();
            scratch.reserve(suffix.len().saturating_add(carry.len()));
            scratch.extend_from_slice(suffix);
            scratch.extend_from_slice(&carry);
            if is_cri_full_line(&scratch) {
                f_seen = f_seen.saturating_add(1);
                if f_seen > keep {
                    return Ok(carry_end);
                }
            }
        }

        // Walk complete lines entirely inside `chunk[..=last_nl]`.
        let mut end = last_nl;
        loop {
            let abs_end = chunk_start.saturating_add(u64::try_from(end).unwrap_or(0) + 1);
            let head = chunk.get(..end).unwrap_or_default();
            if let Some(prev_nl) = head.iter().rposition(|&b| b == b'\n') {
                let line = head.get(prev_nl.saturating_add(1)..).unwrap_or_default();
                if is_cri_full_line(line) {
                    f_seen = f_seen.saturating_add(1);
                    if f_seen > keep {
                        return Ok(abs_end);
                    }
                }
                end = prev_nl;
            } else {
                carry.clear();
                carry.extend_from_slice(head);
                carry_end = abs_end;
                carry_has_eol = true;
                break;
            }
        }
    }

    if carry_has_eol && is_cri_full_line(&carry) {
        f_seen = f_seen.saturating_add(1);
        if f_seen > keep {
            return Ok(carry_end);
        }
    }
    Ok(0)
}

fn read_exact_at_partial(file: &File, mut dst: &mut [u8], mut off: u64) -> io::Result<usize> {
    let mut total = 0usize;
    while !dst.is_empty() {
        match file.read_at(dst, off) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n);
                off = off.saturating_add(u64::try_from(n).unwrap_or(0));
                dst = dst.get_mut(n..).unwrap_or_default();
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::io::Write;
    use std::time::Duration;

    use super::*;
    use crate::backend::ConfinedLogTarget;
    use crate::logs::{LogFollower, Timestamp};

    #[tokio::test]
    async fn tail_budget_caps_concurrent_requests_and_releases_on_drop() {
        let budget = TailBudget::new(2 * 1024 * 1024);
        let (_tx, rx) = watch::channel(false);
        let opts = LogOptions {
            tail_lines: Some(100),
            ..LogOptions::default()
        };

        let (p1, eff1) = budget
            .acquire_for_opts(&opts, 1024 * 1024, &rx)
            .await
            .unwrap();
        let (p2, eff2) = budget
            .acquire_for_opts(&opts, 1024 * 1024, &rx)
            .await
            .unwrap();
        assert_eq!((eff1, eff2), (1024 * 1024, 1024 * 1024));
        assert!(p1.is_some() && p2.is_some());

        // Third concurrent 1 MiB tail blocks until one of the first two drops.
        let blocked = tokio::time::timeout(
            Duration::from_millis(25),
            budget.acquire_for_opts(&opts, 1024 * 1024, &rx),
        )
        .await;
        assert!(
            blocked.is_err(),
            "third concurrent tail must wait on budget"
        );

        drop(p1);
        let (p3, eff3) = budget
            .acquire_for_opts(&opts, 1024 * 1024, &rx)
            .await
            .unwrap();
        assert_eq!(eff3, 1024 * 1024);
        assert!(p3.is_some());
        drop((p2, p3));

        // Requests without tail_lines (or tailLines=0) consume no tail budget.
        let no_tail = LogOptions::default();
        let (p0, _) = budget
            .acquire_for_opts(&no_tail, 1024 * 1024, &rx)
            .await
            .unwrap();
        assert!(p0.is_none());
    }

    #[test]
    fn reverse_tail_start_matches_full_scan_on_large_cri_file_with_partials() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("0.log");
        let mut f = File::create(&log_path).unwrap();
        let pad = "x".repeat(80);
        // Write > 300 KiB of CRI records including multi-chunk P+F lines near EOF.
        for i in 0..2500u32 {
            writeln!(
                f,
                "2026-01-01T00:00:00.000000001Z stdout F line-{i:04}-{pad}"
            )
            .unwrap();
        }
        writeln!(f, "2026-01-01T00:00:00.000000002Z stdout P partial-a-").unwrap();
        writeln!(f, "2026-01-01T00:00:00.000000003Z stdout P partial-b-").unwrap();
        writeln!(f, "2026-01-01T00:00:00.000000004Z stdout F partial-end").unwrap();
        writeln!(f, "2026-01-01T00:00:00.000000005Z stdout F final-line").unwrap();
        f.flush().unwrap();
        let file_len = f.metadata().unwrap().len();
        assert!(file_len > REVERSE_TAIL_MIN_FILE_BYTES);

        let rd = File::open(&log_path).unwrap();
        let start = find_reverse_tail_start(&rd, file_len, 2).unwrap();
        assert!(
            start > REVERSE_TAIL_MIN_FILE_BYTES,
            "reverse seek should skip the >128 KiB prefix (got start={start}, len={file_len})"
        );

        let target =
            ConfinedLogTarget::new(dir.path().to_path_buf(), Vec::new(), "0.log".to_owned())
                .unwrap();
        let opts = LogOptions {
            tail_lines: Some(2),
            ..LogOptions::default()
        };
        let (_follower, chunks) = LogFollower::open_confined(
            target,
            opts,
            Timestamp::parse_rfc3339("2026-01-01T00:01:00Z").unwrap(),
        )
        .unwrap();
        let got: String = chunks
            .iter()
            .map(|b| std::str::from_utf8(b).unwrap())
            .collect();
        assert_eq!(got, "partial-a-partial-b-partial-end\nfinal-line\n");
    }

    #[test]
    fn reverse_tail_falls_back_cleanly_for_non_cri_and_trailing_partial() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain.log");
        let mut f = File::create(&plain).unwrap();
        for i in 0..3000u32 {
            writeln!(
                f,
                "plain non-cri log line number {i:05} padding padding padding"
            )
            .unwrap();
        }
        f.flush().unwrap();
        let rd = File::open(&plain).unwrap();
        let len = rd.metadata().unwrap().len();
        assert!(len > REVERSE_TAIL_MIN_FILE_BYTES);
        assert_eq!(find_reverse_tail_start(&rd, len, 5).unwrap(), 0);
    }
}
