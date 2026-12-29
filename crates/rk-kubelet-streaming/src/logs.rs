//! `/containerLogs/{namespace}/{pod}/{container}`: CRI log parsing (`P`/`F` reassembly
//! over raw bytes so non-UTF-8 payloads never lose CRI headers or bypass `sinceTime`),
//! query filtering (`tailLines`, `sinceSeconds`, `sinceTime`, `timestamps`, `limitBytes`,
//! `previous`, `insecureSkipTLSVerifyBackend`), confined directory-fd `openat(O_NOFOLLOW)`
//! file opens, server-side tail byte budgets, bounded streaming rotation drains, and
//! rotation/copytruncate-safe `follow=true` streaming (including same-length and longer
//! in-place overwrites, rolled-back rotations and several rotations between two polls),
//! and kubelet-parity follow termination: once the followed container instance exits
//! (newer `<attempt>.log`, recreated pod, or runtime state gone; see
//! [`CONTAINER_STATE_CHECK_PERIOD`]) the stream drains a snapshot of what that instance
//! left on disk and ends with EOF. The follower's state machine and its invariants are
//! documented on [`LogFollower`].

use std::collections::VecDeque;
use std::fs::File;
use std::future::Future;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot, watch};

use crate::backend::{
    ConfinedLogDir, ConfinedLogTarget, ContainerLogStatus, ContainerRef, LeafStat,
    StreamingBackend, open_root_dir_fd, restart_index, stat_confined_log_id,
};
use crate::error::BackendError;
use crate::route::{Query, RouteError};

/// Maximum buffered bytes for one logical line chunk before flushing incrementally.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;
/// Default server-side byte budget retained in memory when collecting `tailLines`.
pub const DEFAULT_MAX_TAIL_BYTES: usize = 4 * 1024 * 1024;
/// Maximum raw bytes one [`LogFollower::poll_batch`] call reads from disk, summed over
/// everything it does: stream bytes of every generation it touches (rotation drains
/// included), re-reads of the consumed prefix for the rewrite digest, and fingerprint
/// probes.
pub const BATCH_BYTES: usize = 64 * 1024;
/// Bounded channel capacity between the log reader and the HTTP response body.
/// Keeps per-stream in-flight backlog bounded to `8 * BATCH_BYTES = 512 KiB`
/// instead of `2 MiB` under slow log followers.
const STREAM_CHANNEL_CAP: usize = 8;
const _: () = assert!(STREAM_CHANNEL_CAP * BATCH_BYTES <= 512 * 1024);
/// Length of the head/tail byte fingerprints used to detect same-length/longer in-place
/// copytruncate overwrites on an unchanged inode.
const FINGERPRINT_LEN: usize = 64;
/// Per-chunk metadata and allocator overhead charged against `max_tail_bytes` in
/// [`LogFollower::collect_tail`] so tiny lines (e.g. under `limitBytes=1`) cannot retain
/// unbounded ring entries or backing allocations.
const TAIL_CHUNK_OVERHEAD: usize = core::mem::size_of::<Bytes>() + 32;
/// 128-bit FNV-1a offset basis for incremental prefix digest tracking.
const FNV1A_128_OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
/// 128-bit FNV-1a prime.
const FNV1A_128_PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
/// Default poll cadence while waiting at EOF in `follow=true` mode.
pub const DEFAULT_FOLLOW_POLL: Duration = Duration::from_millis(50);
/// How often a caught-up `follow=true` stream re-resolves the container's *current* log
/// target to notice that the followed container instance has exited.
///
/// Mirrors kubelet's `ReadLogs` follow loop, which re-checks the runtime container state
/// while waiting at EOF and ends the stream once the followed container is no longer
/// running, so `kubectl logs -f` returns and `stern` reports `- pod › container` (then
/// re-tails the restarted container) instead of hanging on a dead attempt forever.
pub const CONTAINER_STATE_CHECK_PERIOD: Duration = Duration::from_secs(1);
/// Consecutive `NotFound` re-resolutions (each a full [`CONTAINER_STATE_CHECK_PERIOD`]
/// apart) after which the followed container counts as gone (pod torn down / runtime
/// state removed). A single miss can be a CRI rotation window (`0.log` renamed before the
/// runtime reopens it), so it is never treated as termination on its own.
const CONTAINER_GONE_AFTER_MISSES: u8 = 2;
/// Final drain (see [`LogFollower::stop_following`]): how many polls may find a file
/// written underneath them before the drain stops insisting on a stable view.
///
/// An ended attempt's files hold still, so this only trips when the container was
/// reported gone while it still writes; the drain then reads on with the checks used
/// while following instead of publishing nothing forever.
pub const FINAL_DRAIN_MAX_UNSTABLE_POLLS: u8 = 4;
/// Final drain: how many in-place rewrites (copytruncate) of the ended attempt's files
/// are rewound and re-read before the stream finishes regardless.
pub const FINAL_DRAIN_MAX_REWINDS: u8 = 4;
/// Final drain: the most generations after the one being read that the snapshot pins
/// (the newest are kept). kubelet retains `containerLogMaxFiles` (default 5) files per
/// container and keeps at most the latest rotated one uncompressed.
pub const MAX_FINAL_GENERATIONS: usize = 16;
/// Rotated generations of the followed log (`<attempt>.log.<stamp>`, plain or `.gz`)
/// one directory listing keeps; when a directory holds more, the newest are kept. Only
/// entries with this log's rotated-name pattern count against it.
const MAX_ROTATED_GENERATIONS: usize = 4096;
/// Directory entries of any name one listing walks before it stops and works with the
/// generations found so far. A container log directory also holds every earlier
/// attempt's log and its rotated files, none of which count against
/// [`MAX_ROTATED_GENERATIONS`]; this bound only keeps a single listing finite.
const MAX_LOG_DIR_SCAN: usize = 1 << 20;
/// How often opening a stream looks again for the current attempt's log file while it
/// is absent (renamed away by a rotation and not reopened yet, or not created yet by a
/// restarted container), [`OPEN_LOG_RETRY_DELAY`] apart, before answering `404`.
const OPEN_LOG_RETRIES: u8 = 20;
/// Pause between two of those looks.
const OPEN_LOG_RETRY_DELAY: Duration = Duration::from_millis(50);
/// Listings tried before a generation lookup gives up on a directory that keeps changing
/// (the next poll tries again).
const GENERATION_RESOLVE_ATTEMPTS: u8 = 3;
/// Raw bytes one head + tail fingerprint probe reads.
const PROBE_BYTES: usize = 2 * FINGERPRINT_LEN;
/// Steps one poll may take (each reads, rewinds or switches generation); a backstop
/// against spinning inside a poll, far above what the read budget allows in practice.
const MAX_POLL_STEPS: u8 = 64;
/// Staging buffer capacity an idle (caught-up) follower keeps between polls.
const IDLE_STAGE_CAPACITY: usize = 8 * 1024;

type FileTimestamps = (i64, i64, i64, i64);

fn file_timestamps(meta: &std::fs::Metadata) -> FileTimestamps {
    (
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}

fn fnv1a_update(mut hash: u128, bytes: &[u8]) -> u128 {
    for &b in bytes {
        hash ^= u128::from(b);
        hash = hash.wrapping_mul(FNV1A_128_PRIME);
    }
    hash
}

/// Nanosecond-precision timestamp (UTC Unix epoch seconds + `[0, 999_999_999]`
/// nanos) together with its parsed source timezone offset in minutes for
/// upstream Kubernetes `RFC3339NanoFixed` (`2006-01-02T15:04:05.000000000Z07:00`)
/// rendering.
///
/// Equality, ordering, and hashing compare only the UTC instant (`secs`, `nanos`)
/// so `--since` / `--since-time` filtering is timezone-agnostic.
#[derive(Debug, Clone, Copy)]
pub struct Timestamp {
    /// Seconds since 1970-01-01T00:00:00Z.
    pub secs: i64,
    /// Sub-second nanoseconds (`0..1_000_000_000`).
    pub nanos: u32,
    /// Source timezone offset east of UTC in minutes (`-1439..=1439`; `0` renders `Z`).
    pub offset_minutes: i16,
}

const _: () = assert!(core::mem::size_of::<Timestamp>() <= 16);

impl PartialEq for Timestamp {
    fn eq(&self, other: &Self) -> bool {
        self.secs == other.secs && self.nanos == other.nanos
    }
}

impl Eq for Timestamp {}

impl PartialOrd for Timestamp {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Timestamp {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        (self.secs, self.nanos).cmp(&(other.secs, other.nanos))
    }
}

impl core::hash::Hash for Timestamp {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.secs.hash(state);
        self.nanos.hash(state);
    }
}

impl Timestamp {
    /// Current wall-clock timestamp (UTC).
    #[must_use]
    pub fn now() -> Self {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => Self {
                secs: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                nanos: d.subsec_nanos(),
                offset_minutes: 0,
            },
            Err(e) => {
                let d = e.duration();
                let secs = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
                let nanos = d.subsec_nanos();
                if nanos == 0 {
                    Self {
                        secs: -secs,
                        nanos: 0,
                        offset_minutes: 0,
                    }
                } else {
                    Self {
                        secs: -secs - 1,
                        nanos: 1_000_000_000 - nanos,
                        offset_minutes: 0,
                    }
                }
            }
        }
    }

    /// Subtract `seconds` (saturating).
    #[must_use]
    pub const fn checked_sub_secs(self, seconds: u64) -> Self {
        let delta = if seconds > i64::MAX as u64 {
            i64::MAX
        } else {
            #[allow(clippy::cast_possible_wrap)]
            {
                seconds as i64
            }
        };
        Self {
            secs: self.secs.saturating_sub(delta),
            nanos: self.nanos,
            offset_minutes: self.offset_minutes,
        }
    }

    /// Parse an RFC 3339 / RFC 3339 Nano timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`).
    #[must_use]
    pub fn parse_rfc3339(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.len() < 20 {
            return None;
        }
        if *b.get(4)? != b'-'
            || *b.get(7)? != b'-'
            || !matches!(*b.get(10)?, b'T' | b't' | b' ')
            || *b.get(13)? != b':'
            || *b.get(16)? != b':'
        {
            return None;
        }
        let year = parse_u32(b.get(0..4)?)?;
        let month = parse_u32(b.get(5..7)?)?;
        let day = parse_u32(b.get(8..10)?)?;
        let hour = parse_u32(b.get(11..13)?)?;
        let minute = parse_u32(b.get(14..16)?)?;
        let second = parse_u32(b.get(17..19)?)?;
        if !(1..=12).contains(&month)
            || day == 0
            || day > days_in_month(year, month)
            || hour > 23
            || minute > 59
            || second > 60
        {
            return None;
        }
        let mut pos = 19usize;
        let nanos = if b.get(pos) == Some(&b'.') {
            pos += 1;
            let start = pos;
            while b.get(pos).is_some_and(u8::is_ascii_digit) {
                pos += 1;
            }
            let len = pos - start;
            if len == 0 {
                return None;
            }
            let mut val: u32 = 0;
            let mut scale: u32 = 100_000_000;
            for &d in b.get(start..pos)?.iter().take(9) {
                val += u32::from(d - b'0') * scale;
                scale /= 10;
            }
            val
        } else {
            0
        };
        let offset_minutes: i16 = match b.get(pos)? {
            b'Z' | b'z' => {
                pos += 1;
                0
            }
            sign @ (b'+' | b'-') => {
                let off_h = parse_u32(b.get(pos + 1..pos + 3)?)?;
                if *b.get(pos + 3)? != b':' {
                    return None;
                }
                let off_m = parse_u32(b.get(pos + 4..pos + 6)?)?;
                if off_h > 23 || off_m > 59 {
                    return None;
                }
                pos += 6;
                let total_min = i16::try_from(off_h * 60 + off_m).ok()?;
                if *sign == b'+' { total_min } else { -total_min }
            }
            _ => return None,
        };
        if pos != b.len() {
            return None;
        }
        let tz_offset_secs = i64::from(offset_minutes) * 60;
        let days = days_from_civil(i64::from(year), month, day);
        let sec_clamped = second.min(59);
        let secs = days
            .checked_mul(86_400)?
            .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(sec_clamped))?
            .checked_sub(tz_offset_secs)?;
        Some(Self {
            secs,
            nanos,
            offset_minutes,
        })
    }

    /// Format as upstream Kubernetes `RFC3339NanoFixed`
    /// (`2006-01-02T15:04:05.000000000Z07:00`): 9 zero-padded fractional digits
    /// in the parsed source timezone (`Z` for UTC offset 0, `±HH:MM` otherwise).
    pub fn write_rfc3339_nano_fixed(self, out: &mut Vec<u8>) {
        use std::io::Write as _;
        let offset_minutes = self.offset_minutes.clamp(-1439, 1439);
        let local_secs = self.secs.saturating_add(i64::from(offset_minutes) * 60);
        let days = local_secs.div_euclid(86_400);
        let sod = u32::try_from(local_secs.rem_euclid(86_400)).unwrap_or(0);
        let (year, month, day) = civil_from_days(days);
        let hour = sod / 3600;
        let minute = (sod % 3600) / 60;
        let second = sod % 60;
        let nanos = self.nanos.min(999_999_999);
        // Fast path for a four-digit year (every timestamp a container logs): the same
        // bytes as the `write!` fallback below, digit by digit, without `fmt` machinery.
        if let Some(year4) = u32::try_from(year).ok().filter(|y| *y <= 9999) {
            push_padded::<4>(out, year4);
            out.push(b'-');
            push_padded::<2>(out, month);
            out.push(b'-');
            push_padded::<2>(out, day);
            out.push(b'T');
            push_padded::<2>(out, hour);
            out.push(b':');
            push_padded::<2>(out, minute);
            out.push(b':');
            push_padded::<2>(out, second);
            out.push(b'.');
            push_padded::<9>(out, nanos);
            if offset_minutes == 0 {
                out.push(b'Z');
            } else {
                let abs_min = u32::from(offset_minutes.unsigned_abs());
                out.push(if offset_minutes > 0 { b'+' } else { b'-' });
                push_padded::<2>(out, abs_min / 60);
                out.push(b':');
                push_padded::<2>(out, abs_min % 60);
            }
            return;
        }
        if offset_minutes == 0 {
            drop(write!(
                out,
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z"
            ));
        } else {
            let sign = if offset_minutes > 0 { '+' } else { '-' };
            let abs_min = offset_minutes.unsigned_abs();
            let off_h = abs_min / 60;
            let off_m = abs_min % 60;
            drop(write!(
                out,
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}{sign}{off_h:02}:{off_m:02}"
            ));
        }
    }
}

/// Appends `v` as exactly `N` zero-padded decimal digits (callers keep `v < 10^N`).
fn push_padded<const N: usize>(out: &mut Vec<u8>, mut v: u32) {
    let mut digits = [b'0'; N];
    for d in digits.iter_mut().rev() {
        *d = b'0' + u8::try_from(v % 10).unwrap_or(0);
        v /= 10;
    }
    out.extend_from_slice(&digits);
}

fn parse_u32(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() {
        return None;
    }
    let mut acc = 0u32;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

const fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's `days_from_civil`: days since 1970-01-01.
const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let d = day as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's `civil_from_days`: inverse of [`days_from_civil`].
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (
        year,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

/// Parsed query options for `/containerLogs/{namespace}/{pod}/{container}`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogOptions {
    /// Follow the log stream past EOF (surviving rotation and truncation).
    pub follow: bool,
    /// Emit only the last `N` historical logical lines before following.
    pub tail_lines: Option<u64>,
    /// Emit entries newer than `now - since_seconds`.
    pub since_seconds: Option<u64>,
    /// Emit entries at or after this RFC 3339 timestamp.
    pub since_time: Option<Timestamp>,
    /// Prefix every emitted line with its CRI timestamp.
    pub timestamps: bool,
    /// Stop once this many bytes have been emitted.
    pub limit_bytes: Option<usize>,
    /// Read the previous terminated container's log file.
    pub previous: bool,
    /// Accepted Kubernetes query flag (validated as boolean).
    pub insecure_skip_tls_verify_backend: bool,
}

impl LogOptions {
    /// Parse and validate `/containerLogs` query parameters.
    ///
    /// # Errors
    /// Invalid integers, non-positive `sinceSeconds`/`limitBytes`, mutually exclusive
    /// `sinceSeconds`+`sinceTime`, or malformed RFC 3339 timestamps.
    pub fn from_query(query: &Query) -> Result<Self, RouteError> {
        let follow = query.bool("follow")?;
        let timestamps = query.bool("timestamps")?;
        let previous = query.bool("previous")?;
        let insecure_skip_tls_verify_backend = query.bool("insecureSkipTLSVerifyBackend")?;

        let tail_lines = match query.get("tailLines") {
            None | Some("") => None,
            Some(v) => {
                let n = v
                    .parse::<u64>()
                    .map_err(|_e| RouteError::Invalid(format!("invalid tailLines value {v:?}")))?;
                Some(n)
            }
        };

        let since_seconds = match query.get("sinceSeconds") {
            None | Some("") => None,
            Some(v) => {
                let n = v.parse::<u64>().ok().filter(|&n| n >= 1).ok_or_else(|| {
                    RouteError::Invalid(format!(
                        "sinceSeconds must be a positive integer, got {v:?}"
                    ))
                })?;
                Some(n)
            }
        };

        let since_time = match query.get("sinceTime") {
            None | Some("") => None,
            Some(v) => {
                let ts = Timestamp::parse_rfc3339(v).ok_or_else(|| {
                    RouteError::Invalid(format!("invalid RFC3339 sinceTime {v:?}"))
                })?;
                Some(ts)
            }
        };

        if since_seconds.is_some() && since_time.is_some() {
            return Err(RouteError::Invalid(
                "at most one of sinceTime or sinceSeconds may be specified".into(),
            ));
        }

        let limit_bytes = match query.get("limitBytes") {
            None | Some("") => None,
            Some(v) => {
                let n = v.parse::<usize>().ok().filter(|&n| n >= 1).ok_or_else(|| {
                    RouteError::Invalid(format!("limitBytes must be a positive integer, got {v:?}"))
                })?;
                Some(n)
            }
        };

        Ok(Self {
            follow,
            tail_lines,
            since_seconds,
            since_time,
            timestamps,
            limit_bytes,
            previous,
            insecure_skip_tls_verify_backend,
        })
    }

    /// Resolve the effective `since` cutoff against `now`.
    #[must_use]
    pub const fn cutoff(&self, now: Timestamp) -> Option<Timestamp> {
        if let Some(t) = self.since_time {
            Some(t)
        } else if let Some(s) = self.since_seconds {
            Some(now.checked_sub_secs(s))
        } else {
            None
        }
    }
}

/// CRI stream tag (`stdout` or `stderr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CriStream {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

/// CRI line completeness flag (`F` full or `P` partial).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CriTag {
    /// Complete line (or final fragment of a partial sequence).
    Full,
    /// Partial fragment; concatenate with subsequent fragments on the same stream.
    Partial,
}

/// One parsed physical CRI log record (`<ts> <stdout|stderr> <F|P> <message>`) over UTF-8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CriRecord<'a> {
    /// Parsed timestamp.
    pub timestamp: Timestamp,
    /// Original timestamp token from the log file.
    pub raw_timestamp: &'a str,
    /// Output stream.
    pub stream: CriStream,
    /// Full or partial flag.
    pub tag: CriTag,
    /// Message payload (without trailing line terminator).
    pub message: &'a str,
}

/// One parsed physical CRI log record whose payload may contain arbitrary non-UTF-8 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CriRecordBytes<'a> {
    /// Parsed timestamp.
    pub timestamp: Timestamp,
    /// Original ASCII timestamp token from the log file.
    pub raw_timestamp: &'a str,
    /// Output stream.
    pub stream: CriStream,
    /// Full or partial flag.
    pub tag: CriTag,
    /// Raw message payload (without trailing line terminator; arbitrary bytes).
    pub message: &'a [u8],
}

/// Index of the first `\n` in `hay`, eight bytes per step (SWAR); the same result as
/// `hay.iter().position(|&b| b == b'\n')`.
fn find_newline(hay: &[u8]) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const NL: u64 = 0x0a0a_0a0a_0a0a_0a0a;
    let mut words = hay.chunks_exact(8);
    let mut base = 0usize;
    for word in words.by_ref() {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(word);
        let x = u64::from_le_bytes(bytes) ^ NL;
        // The lowest flagged byte is exactly the first zero byte of `x` (a borrow can
        // only flag bytes above a real zero), i.e. the first `\n` in memory order.
        let found = x.wrapping_sub(LO) & !x & HI;
        if found != 0 {
            let lane = usize::try_from(found.trailing_zeros() / 8).unwrap_or(0);
            return Some(base + lane);
        }
        base += 8;
    }
    words
        .remainder()
        .iter()
        .position(|&b| b == b'\n')
        .map(|i| base + i)
}

fn split_once_byte(slice: &[u8], delim: u8) -> Option<(&[u8], &[u8])> {
    let idx = slice.iter().position(|&b| b == delim)?;
    let head = slice.get(..idx)?;
    let tail = slice.get(idx + 1..)?;
    Some((head, tail))
}

/// Parse one physical CRI log line on raw bytes (`<ts> <stdout|stderr> <F|P> <bytes>`).
///
/// When `is_eol` is `true`, strips an optional trailing `\n` and preceding `\r`; when
/// `is_eol` is `false` (e.g. an interior `spill_raw_buf` fragment), trailing `\r` bytes
/// are preserved verbatim as part of the payload.
fn parse_cri_line_bytes_inner(raw: &[u8], is_eol: bool) -> Option<CriRecordBytes<'_>> {
    let line = if is_eol {
        let line = raw.strip_suffix(b"\n").unwrap_or(raw);
        line.strip_suffix(b"\r").unwrap_or(line)
    } else {
        raw
    };
    let (ts_bytes, rest) = split_once_byte(line, b' ')?;
    let ts_str = core::str::from_utf8(ts_bytes).ok()?;
    let timestamp = Timestamp::parse_rfc3339(ts_str)?;
    let (stream_bytes, rest) = split_once_byte(rest, b' ')?;
    let stream = match stream_bytes {
        b"stdout" => CriStream::Stdout,
        b"stderr" => CriStream::Stderr,
        _ => return None,
    };
    let (tag_bytes, message) = match split_once_byte(rest, b' ') {
        Some((t, msg)) => (t, msg),
        None => (rest, &[][..]),
    };
    let tag = match tag_bytes {
        b"F" => CriTag::Full,
        b"P" => CriTag::Partial,
        _ => return None,
    };
    Some(CriRecordBytes {
        timestamp,
        raw_timestamp: ts_str,
        stream,
        tag,
        message,
    })
}

/// Parse one physical CRI log line on raw bytes (`<ts> <stdout|stderr> <F|P> <bytes>`).
///
/// The ASCII header is validated independently of the payload so arbitrary non-UTF-8
/// container log bytes never fall back to plain text, never leak CRI headers, and always
/// respect `sinceTime` / `sinceSeconds` filtering.
#[must_use]
pub fn parse_cri_line_bytes(raw: &[u8]) -> Option<CriRecordBytes<'_>> {
    parse_cri_line_bytes_inner(raw, true)
}

/// Parse one physical CRI log line (trailing `\n` / `\r\n` optional). Returns `None` if
/// the line is not valid CRI format (callers fall back to plain-line emission).
#[must_use]
pub fn parse_cri_line(raw: &str) -> Option<CriRecord<'_>> {
    let rec = parse_cri_line_bytes(raw.as_bytes())?;
    let message = core::str::from_utf8(rec.message).ok()?;
    Some(CriRecord {
        timestamp: rec.timestamp,
        raw_timestamp: rec.raw_timestamp,
        stream: rec.stream,
        tag: rec.tag,
        message,
    })
}

/// A reassembled logical log line (or bounded chunk thereof) ready for filtering and formatting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicalLine {
    /// Parsed timestamp and raw string, if the line came from a CRI record.
    pub timestamp: Option<(Timestamp, String)>,
    /// Line content without trailing `\n`.
    pub payload: Vec<u8>,
    /// Whether this chunk starts a new logical line (and should receive the timestamp prefix).
    pub emit_timestamp: bool,
    /// Whether this chunk ends the logical line (and should receive the trailing `\n`).
    pub trailing_newline: bool,
}

impl LogicalLine {
    fn format_bytes(&self, include_timestamps: bool) -> Bytes {
        let ts = if include_timestamps && self.emit_timestamp {
            self.timestamp.as_ref().map(|(t, _)| *t)
        } else {
            None
        };
        let mut out = Self::format_buffer(ts, self.payload.len(), self.trailing_newline);
        out.extend_from_slice(&self.payload);
        if self.trailing_newline {
            out.push(b'\n');
        }
        Bytes::from(out)
    }

    fn format_buffer(ts: Option<Timestamp>, len: usize, newline: bool) -> Vec<u8> {
        let ts_cap = match ts {
            Some(t) if t.offset_minutes == 0 => 31,
            Some(_) => 36,
            None => 0,
        };
        let mut out = Vec::with_capacity(len + usize::from(newline) + ts_cap);
        if let Some(t) = ts {
            t.write_rfc3339_nano_fixed(&mut out);
            out.push(b' ');
        }
        out
    }

    /// [`Self::format_bytes`] by value, byte-identical. When no timestamp prefix is due
    /// and the payload's capacity is exactly the chunk's length (payload plus the `\n`),
    /// the payload allocation itself becomes the chunk; otherwise the tight copy of
    /// [`Self::format_bytes`] is made. Either way the chunk retains no spare capacity.
    fn into_bytes(mut self, include_timestamps: bool) -> Bytes {
        let prefixed = include_timestamps && self.emit_timestamp && self.timestamp.is_some();
        let chunk_len = self
            .payload
            .len()
            .saturating_add(usize::from(self.trailing_newline));
        if prefixed || self.payload.capacity() != chunk_len {
            return self.format_bytes(include_timestamps);
        }
        if self.trailing_newline {
            // Fits: capacity == len + 1, so no reallocation and `len == capacity` after.
            self.payload.push(b'\n');
        }
        Bytes::from(self.payload)
    }
}

/// A payload buffer for a CRI line of `len` bytes that is emitted whole (`1..=cap`):
/// room for exactly the line and its `\n`, so [`LogicalLine::into_bytes`] hands the
/// allocation on instead of copying it. Anything else starts empty, as before.
fn whole_line_buf(len: usize, cap: usize) -> Vec<u8> {
    if (1..=cap).contains(&len) {
        Vec::with_capacity(len.saturating_add(1))
    } else {
        Vec::new()
    }
}

#[derive(Debug)]
struct PartialBuf {
    timestamp: Timestamp,
    raw_timestamp: String,
    emitted_prefix: bool,
    data: Vec<u8>,
}

/// Stateful CRI `P`/`F` reassembler (separate partial buffers for `stdout` and `stderr`
/// so interleaved streams never corrupt each other) with raw-byte payload preservation,
/// bounded incremental chunk flushing (zero silent byte loss), and plain-line fallback.
#[derive(Debug)]
pub struct CriAssembler {
    stdout: Option<PartialBuf>,
    stderr: Option<PartialBuf>,
    max_line_bytes: usize,
    timestamps: TimestampMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimestampMode {
    /// Public assemblers preserve the exact timestamp token.
    Raw,
    /// Followers only need the parsed value for filtering and formatting.
    Parsed,
    /// Timestamped followers can build complete records directly in the output buffer.
    Prefix,
}

impl Default for CriAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl CriAssembler {
    /// Create a new assembler with the default [`MAX_LINE_BYTES`] chunk cap.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stdout: None,
            stderr: None,
            max_line_bytes: MAX_LINE_BYTES,
            timestamps: TimestampMode::Raw,
        }
    }

    fn for_follower(prefix: bool) -> Self {
        Self {
            timestamps: if prefix {
                TimestampMode::Prefix
            } else {
                TimestampMode::Parsed
            },
            ..Self::new()
        }
    }

    /// The owned raw timestamp token stored with a line (empty when not kept).
    fn raw_timestamp_of(keep: bool, raw: &str) -> String {
        if keep { raw.to_owned() } else { String::new() }
    }

    /// Create a new assembler with a custom per-chunk byte cap (minimum 1 byte).
    #[must_use]
    pub fn with_max_line_bytes(max_line_bytes: usize) -> Self {
        Self {
            stdout: None,
            stderr: None,
            max_line_bytes: max_line_bytes.max(1),
            timestamps: TimestampMode::Raw,
        }
    }

    /// Clear any buffered incomplete partial fragments (e.g. after copytruncate rewind).
    pub fn reset(&mut self) {
        self.stdout = None;
        self.stderr = None;
    }

    /// Feed one physical line (without or with trailing `\n`). Emits zero, one, or more
    /// bounded [`LogicalLine`] chunks into `out` without silently dropping payload bytes.
    pub fn push_line(&mut self, raw: &[u8], out: &mut Vec<LogicalLine>) {
        self.push_line_inner(raw, true, out);
    }

    fn push_line_inner(&mut self, raw: &[u8], is_eol: bool, out: &mut Vec<LogicalLine>) {
        if let Some(rec) = parse_cri_line_bytes_inner(raw, is_eol) {
            self.push_cri(rec, out);
            return;
        }
        // Plain-text fallback (chunked cleanly without dropping bytes if oversized).
        let stripped = if is_eol {
            let stripped = raw.strip_suffix(b"\n").unwrap_or(raw);
            stripped.strip_suffix(b"\r").unwrap_or(stripped)
        } else {
            raw
        };
        self.push_plain(stripped, true, true, out);
    }

    fn push_plain(
        &self,
        mut bytes: &[u8],
        mut emit_timestamp: bool,
        finish_line: bool,
        out: &mut Vec<LogicalLine>,
    ) {
        if bytes.is_empty() {
            if finish_line {
                out.push(LogicalLine {
                    timestamp: None,
                    payload: Vec::new(),
                    emit_timestamp,
                    trailing_newline: true,
                });
            }
            return;
        }
        while bytes.len() > self.max_line_bytes {
            let Some((head, tail)) = bytes.split_at_checked(self.max_line_bytes) else {
                break;
            };
            out.push(LogicalLine {
                timestamp: None,
                payload: head.to_vec(),
                emit_timestamp,
                trailing_newline: false,
            });
            emit_timestamp = false;
            bytes = tail;
        }
        out.push(LogicalLine {
            timestamp: None,
            payload: bytes.to_vec(),
            emit_timestamp,
            trailing_newline: finish_line,
        });
    }

    fn push_cri(&mut self, rec: CriRecordBytes<'_>, out: &mut Vec<LogicalLine>) {
        let cap = self.max_line_bytes;
        let keep_raw = self.timestamps == TimestampMode::Raw;
        let slot = match rec.stream {
            CriStream::Stdout => &mut self.stdout,
            CriStream::Stderr => &mut self.stderr,
        };
        match rec.tag {
            CriTag::Partial => {
                let buf = slot.get_or_insert_with(|| PartialBuf {
                    timestamp: rec.timestamp,
                    raw_timestamp: Self::raw_timestamp_of(keep_raw, rec.raw_timestamp),
                    emitted_prefix: false,
                    data: Vec::new(),
                });
                let mut rem = rec.message;
                while !rem.is_empty() {
                    let room = cap.saturating_sub(buf.data.len());
                    if rem.len() < room {
                        buf.data.extend_from_slice(rem);
                        break;
                    }
                    let take = room.min(rem.len());
                    if let Some((head, tail)) = rem.split_at_checked(take) {
                        buf.data.extend_from_slice(head);
                        rem = tail;
                    } else {
                        break;
                    }
                    if buf.data.len() >= cap {
                        let payload = core::mem::take(&mut buf.data);
                        out.push(LogicalLine {
                            timestamp: Some((buf.timestamp, buf.raw_timestamp.clone())),
                            payload,
                            emit_timestamp: !buf.emitted_prefix,
                            trailing_newline: false,
                        });
                        buf.emitted_prefix = true;
                    }
                }
            }
            CriTag::Full => {
                // Only a standalone, unsplit record is guaranteed to own its prefix.
                // Keep the parsed timestamp for cutoff checks and mark the prefix emitted.
                if self.timestamps == TimestampMode::Prefix
                    && slot.is_none()
                    && rec.message.len() <= cap
                {
                    let mut payload =
                        LogicalLine::format_buffer(Some(rec.timestamp), rec.message.len(), true);
                    payload.extend_from_slice(rec.message);
                    out.push(LogicalLine {
                        timestamp: Some((rec.timestamp, String::new())),
                        payload,
                        emit_timestamp: false,
                        trailing_newline: true,
                    });
                    return;
                }
                let (ts, raw_ts, mut emitted_prefix, mut data) = match slot.take() {
                    Some(p) => (p.timestamp, p.raw_timestamp, p.emitted_prefix, p.data),
                    None => (
                        rec.timestamp,
                        Self::raw_timestamp_of(keep_raw, rec.raw_timestamp),
                        false,
                        whole_line_buf(rec.message.len(), cap),
                    ),
                };
                let mut rem = rec.message;
                while data.len().saturating_add(rem.len()) > cap {
                    let room = cap.saturating_sub(data.len());
                    if let Some((head, tail)) = rem.split_at_checked(room) {
                        data.extend_from_slice(head);
                        rem = tail;
                    } else {
                        break;
                    }
                    let payload = core::mem::take(&mut data);
                    out.push(LogicalLine {
                        timestamp: Some((ts, raw_ts.clone())),
                        payload,
                        emit_timestamp: !emitted_prefix,
                        trailing_newline: false,
                    });
                    emitted_prefix = true;
                }
                data.extend_from_slice(rem);
                out.push(LogicalLine {
                    timestamp: Some((ts, raw_ts)),
                    payload: data,
                    emit_timestamp: !emitted_prefix,
                    trailing_newline: true,
                });
            }
        }
    }

    /// Flush any incomplete `P` buffers (used at the final EOF of a stream).
    ///
    /// The payload is emitted exactly as written, **without** a trailing
    /// newline: upstream `parseCRILog` trims the record's own `\n` from a
    /// partial (`P`) record and never adds one, so `pods/log` of a container
    /// that ended with `echo -n DONE` is `DONE`, as with containerd (and the
    /// kubelet's `FallbackToLogsOnError` termination message agrees).
    pub fn flush_partials(&mut self, out: &mut Vec<LogicalLine>) {
        for slot in [&mut self.stdout, &mut self.stderr] {
            if let Some(p) = slot.take() {
                out.push(LogicalLine {
                    timestamp: Some((p.timestamp, p.raw_timestamp)),
                    payload: p.data,
                    emit_timestamp: !p.emitted_prefix,
                    trailing_newline: false,
                });
            }
        }
    }
}

/// Tracks continuation state when a single physical line without `\n` exceeds
/// `max_line_bytes`, ensuring zero bytes are ever dropped.
#[derive(Debug, Clone)]
enum PhysicalOverflow {
    Cri {
        stream: CriStream,
        tag: CriTag,
        timestamp: Timestamp,
        raw_timestamp: String,
    },
    Plain,
}

#[derive(Debug)]
struct TailEntry {
    chunks: Vec<Bytes>,
    charged: usize,
}

/// `(len, mtime, ctime)` of a log file at one `fstat`.
///
/// Two equal views bracket an interval in which the file was not modified: a write
/// updates `mtime` and `ctime`, a rename/link/unlink updates `ctime`. (On kernels without
/// multigrain timestamps, older than Linux 6.13, two writes inside one timestamp tick are
/// indistinguishable here; the head/tail fingerprints are probed regardless.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileView {
    len: u64,
    ts: FileTimestamps,
}

impl FileView {
    fn of(meta: &std::fs::Metadata) -> Self {
        Self {
            len: meta.len(),
            ts: file_timestamps(meta),
        }
    }
}

/// Resumable digest of a generation's consumed prefix `0..upto`, valid only for the
/// [`FileView`] it was started under (see [`LogFollower::verify_prefix`]).
#[derive(Debug, Clone, Copy)]
struct PrefixVerify {
    view: FileView,
    upto: u64,
    off: u64,
    hash: u128,
}

/// One *generation* of the followed attempt's log: an inode that is, or once was, the
/// attempt's `<attempt>.log`, pinned by an open descriptor, with its own read cursor and
/// the state needed to prove that the consumed prefix is still what is on disk.
#[derive(Debug)]
struct Generation {
    file: File,
    /// `(dev, ino)` of `file`. Comparing it with another *open* descriptor's identity is
    /// exact: an inode number cannot be reused while a descriptor pins it.
    id: (u64, u64),
    /// Every byte in `0..pos` was consumed (hashed, parsed, published).
    pos: u64,
    /// FNV-1a 128 over `0..pos`.
    content_hash: u128,
    head_fingerprint: Vec<u8>,
    tail_fingerprint: Vec<u8>,
    /// The view under which `0..pos` was last validated (or, for a pure append while the
    /// attempt is running, trusted).
    prefix_view: Option<FileView>,
    /// A change was seen that a single read could not attribute to appended bytes (a
    /// multi-batch drain, or a verification overtaken by a write): the full prefix digest
    /// is owed at the next quiescent EOF.
    unverified: bool,
    verify: Option<PrefixVerify>,
    /// Final drain only: exclusive end offset recorded by the snapshot.
    end: Option<u64>,
    /// Rotated filename (`<attempt>.log.<stamp>`) observed for this generation inside the
    /// container log directory, if known (used to suppress replaying this exact rotated
    /// file while it remains on disk without caching a stale `(dev, ino)` across pruning).
    rotated_name: Option<String>,
}

impl Generation {
    fn fresh(file: File, id: (u64, u64), rotated_name: Option<String>) -> Self {
        Self {
            file,
            id,
            pos: 0,
            content_hash: FNV1A_128_OFFSET,
            head_fingerprint: Vec::with_capacity(FINGERPRINT_LEN),
            tail_fingerprint: Vec::with_capacity(FINGERPRINT_LEN),
            prefix_view: None,
            unverified: false,
            verify: None,
            end: None,
            rotated_name,
        }
    }

    /// Restart at offset 0 after the inode was truncated or rewritten in place.
    fn rewind(&mut self) {
        self.pos = 0;
        self.content_hash = FNV1A_128_OFFSET;
        self.head_fingerprint.clear();
        self.tail_fingerprint.clear();
        self.prefix_view = None;
        self.unverified = false;
        self.verify = None;
    }

    /// Fold `slice` (read at `offset_before == pos`) into the digest and fingerprints.
    fn record(&mut self, offset_before: u64, slice: &[u8]) {
        self.content_hash = fnv1a_update(self.content_hash, slice);
        if self.head_fingerprint.len() < FINGERPRINT_LEN {
            if let Ok(off) = usize::try_from(offset_before) {
                if off < FINGERPRINT_LEN {
                    let need = FINGERPRINT_LEN - self.head_fingerprint.len();
                    let take = need.min(slice.len());
                    if let Some(head) = slice.get(..take) {
                        self.head_fingerprint.extend_from_slice(head);
                    }
                }
            }
        }
        if slice.len() >= FINGERPRINT_LEN {
            self.tail_fingerprint.clear();
            if let Some(tail) = slice.get(slice.len() - FINGERPRINT_LEN..) {
                self.tail_fingerprint.extend_from_slice(tail);
            }
        } else {
            let total = self.tail_fingerprint.len().saturating_add(slice.len());
            if total > FINGERPRINT_LEN {
                let drop_n = total - FINGERPRINT_LEN;
                self.tail_fingerprint.drain(..drop_n);
            }
            self.tail_fingerprint.extend_from_slice(slice);
        }
    }
}

/// Outcome of one step of [`LogFollower::poll_batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// State advanced; take another step if this poll's read budget allows.
    Again,
    /// Return this poll's batch now and poll again without waiting.
    Yield,
    /// Caught up on a running attempt: wait for more bytes.
    Wait,
    /// The stream is complete: flush buffered partial records and finish.
    Finish,
}

/// Outcome of [`LogFollower::verify_prefix`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrefixCheck {
    Verified,
    /// This poll's read budget ran out; resume on the next poll.
    Pending,
    /// The consumed prefix is no longer what is on disk.
    Diverged,
    /// The file was written while it was being verified.
    Unstable,
}

/// Which pinned generation a successor lookup starts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Anchor {
    Cur,
    Next,
}

/// A successor generation as listed: file name inside the container log directory and
/// the `(dev, ino)` it had when listed.
type ListedGeneration = (String, (u64, u64));

/// A successor generation opened and identity-checked: the descriptor, its `(dev, ino)`,
/// and its rotated filename when opened from a stamped rotated entry (`None` for `<attempt>.log`).
type OpenedGeneration = (File, (u64, u64), Option<String>);

/// One look at the container log directory from a pinned generation's point of view.
/// Two looks describe the same state only if they agree on **every** field.
#[derive(Debug, PartialEq, Eq)]
struct Successors {
    /// The generations after the anchor, in rotation order.
    listed: Vec<ListedGeneration>,
    /// Whether the anchor had no name left, sampled after this look read the directory.
    anchor_unlinked: bool,
    /// Rotated filename under which the anchor itself was seen in this listing, if any.
    anchor_rotated_name: Option<String>,
}

impl Successors {
    /// Keep only the immediate successor (`first_only`), else the newest
    /// [`MAX_FINAL_GENERATIONS`].
    fn bounded(mut self, first_only: bool) -> Self {
        if first_only {
            self.listed.truncate(1);
        } else if self.listed.len() > MAX_FINAL_GENERATIONS {
            self.listed
                .drain(..self.listed.len() - MAX_FINAL_GENERATIONS);
        }
        self
    }
}

/// Why [`LogFollower`] could not open an attempt's log.
#[derive(Debug)]
enum OpenFailure {
    /// The container's log directory exists; the attempt's `<attempt>.log` does not.
    MissingLogFile(io::Error),
    Io(io::Error),
}

impl From<io::Error> for OpenFailure {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Exact identity of a rotated log file recorded in [`SeenGenerations`]:
/// `(dev, ino)` plus size, timestamps, and up to [`FINGERPRINT_LEN`] leading bytes so
/// even a same-stamp + same-inode reuse between scans (e.g. a repeating-stamp rotator
/// combined with OS inode reuse) is distinguished whenever metadata or leading bytes change.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RotatedIdentity {
    id: (u64, u64),
    len: u64,
    ts: FileTimestamps,
    head: Vec<u8>,
}

fn read_head_fingerprint(file: &File) -> io::Result<Vec<u8>> {
    let mut buf = [0u8; FINGERPRINT_LEN];
    let n = pread_exact_up_to(file, &mut buf, 0)?;
    Ok(buf.get(..n).unwrap_or_default().to_vec())
}

/// Bounded map of rotated generation identities (`rotated_filename -> RotatedIdentity`)
/// already known to this follower (rotated files that already existed before `<attempt>.log`
/// was opened, plus rotated generations already read and left) **only while that exact
/// filename still exists in the directory with matching `(dev, ino, len, mtime/ctime, head)`**.
///
/// Entries whose filename vanishes from a directory scan (pruned/compressed) or whose
/// inode/metadata changes are evicted immediately, so OS inode reuse (even under the same
/// rotated filename between two scans) never causes a new rotated file to be skipped.
#[derive(Debug, Default)]
struct SeenGenerations {
    entries: std::collections::BTreeMap<String, RotatedIdentity>,
    order: VecDeque<String>,
}

impl SeenGenerations {
    fn insert(&mut self, name: String, ident: RotatedIdentity) {
        if let Some(slot) = self.entries.get_mut(&name) {
            *slot = ident;
            return;
        }
        self.entries.insert(name.clone(), ident);
        self.order.push_back(name);
        while self.order.len() > MAX_ROTATED_GENERATIONS {
            if let Some(evicted) = self.order.pop_front() {
                self.entries.remove(&evicted);
            }
        }
    }

    fn matches_stat(&self, name: &str, st: &LeafStat) -> bool {
        self.entries
            .get(name)
            .is_some_and(|e| e.id == st.id && e.len == st.len && e.ts == st.ts)
    }

    fn matches_head(&self, name: &str, head: &[u8]) -> bool {
        self.entries.get(name).is_some_and(|e| e.head == head)
    }

    fn retain_present(&mut self, present: &[(String, LeafStat)]) {
        if self.entries.is_empty() {
            return;
        }
        self.entries.retain(|name, ident| {
            present.iter().any(|(n, st)| {
                n == name && st.id == ident.id && st.len == ident.len && st.ts == ident.ts
            })
        });
        self.order.retain(|name| self.entries.contains_key(name));
    }
}

/// Deterministic injection points for the race regressions (unit tests only).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TestPoint {
    /// A successor lookup pinned its anchor; the directory is listed for the first
    /// time next.
    BeforeListing,
    /// The consumed prefix was just checked; the staged read of this step comes next.
    AfterPrefixCheck,
    /// The log directory was just listed and statted; the successor is opened next.
    BeforeOpenNext,
    /// The successors were just opened; the directory is listed a second time next.
    AfterOpenNext,
}

#[cfg(test)]
type TestHookFn = Box<dyn FnMut(TestPoint) + Send + Sync>;

#[cfg(test)]
#[derive(Default)]
struct TestHook(Option<TestHookFn>);

#[cfg(test)]
impl core::fmt::Debug for TestHook {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(if self.0.is_some() {
            "TestHook(set)"
        } else {
            "TestHook(unset)"
        })
    }
}

/// Blocking, confined, rotation- and copytruncate-safe CRI log file reader.
///
/// # Confinement
/// Holds a pinned directory `OwnedFd` for the pod-log root. Every lookup made after the
/// initial open (the attempt's own `<attempt>.log`, its rotated generations) walks from
/// that descriptor with `openat(O_NOFOLLOW | O_DIRECTORY)` per component and
/// `openat(O_NOFOLLOW | O_NONBLOCK)` + `fstat(S_ISREG)` on the leaf.
///
/// # State machine
/// A *generation* is one inode that is, or once was, the followed attempt's
/// `<attempt>.log`. The follower owns a cursor into exactly one generation (`cur`) and
/// only ever moves forward through this attempt's generations.
///
/// | State   | Entered                                                                 | Leaves to |
/// |---------|-------------------------------------------------------------------------|-----------|
/// | `Plain` | opened without `follow`, or target attempt already terminated/drained   | `Done` at EOF |
/// | `Live`  | opened with `follow` on an active or still-draining attempt (incl. `--previous -f`) | `Final`, `Done` (`limitBytes`) |
/// | `Final` | [`Self::stop_following`]: the followed attempt exited and drained       | `Done` |
/// | `Done`  | everything owed was published                                           | - |
///
/// Every [`Self::poll_batch`] call takes steps until its one raw-read budget
/// ([`BATCH_BYTES`]) is spent or a step decides the poll. A step reads its inputs in this
/// order and reacts to the first that applies:
///
/// 1. **`fstat(cur)`** gives the view `v0 = (len, mtime, ctime)`.
///    * `len < pos` is a *truncation*: rewind.
///    * The first/last 64 consumed bytes no longer match is a *rewrite*: rewind.
///    * `v0` differs from the view the consumed prefix `0..pos` was last validated under:
///      in `Final` the whole prefix digest is re-verified before anything else is read;
///      in `Live` only when `len == pos` (a pure append is trusted and the digest is
///      deferred to quiescent EOF, which keeps following O(appended bytes)). The digest
///      is incremental: it spends this poll's budget, is resumed by the next poll, is
///      valid only if `fstat` still returns `v0` when it completes, and restarts when
///      the view moved. A digest mismatch is a rewrite: rewind.
/// 2. **Staged read** of `pos..min(len, end)` (never past `v0.len`, never past the final
///    snapshot's `end`) into a buffer that is not yet parsed.
/// 3. **`fstat(cur)` again** gives `v1`. In `Final` the staged bytes are published only
///    if `v1 == v0` and the fingerprints still match, so the validated prefix and the
///    staged bytes belong to one stable state of the file; otherwise they are discarded
///    and the next poll re-validates. In `Live`, if the view moved, the fingerprints are
///    probed again before publishing (an append moves the view on every write, so
///    insisting on `v1 == v0` would starve a busy container).
/// 4. **End of `cur`** (`pos == min(len, end)`):
///    * `Live`: stat the attempt's own path. Same inode: wait (forgetting any pinned
///      `next` from a rolled-back rotation). Otherwise find the immediate successor, open
///      it, and pin it as `next`. Before switching off `cur`, verify writer completion on
///      `cur` via Linux `fcntl(F_SETSIG=SIGURG)` + `fcntl(F_SETLEASE, F_RDLCK)`: only when
///      the kernel confirms [`crate::sys::WriterProbe::Inactive`] (zero open write fds on
///      `cur`) and a final re-stat shows no trailing bytes does the follower flush the
///      buffered physical line and switch to `next`. If the probe reports `Active`, `next`
///      stays pinned and the follower stays on `cur` so late appends drain in strict order
///      until the writer closes (`Inactive`) or the runtime confirms attempt exit & pipe
///      drain ([`Self::stop_following`]). If the probe reports `Unknown` (leases
///      unsupported) during a live rotation while the container is still running,
///      `poll_batch` returns an explicit [`io::ErrorKind::Unsupported`] error rather than
///      stalling indefinitely across rotations or silently dropping delayed writes.
///      The departed `cur` stays pinned as `prev` solely so a rotation rollback back onto
///      that inode resumes at its saved cursor instead of replaying from offset 0.
///    * `Final`: switch to the next generation of the snapshot, or finish.
///
/// *Rewind* (same inode truncated or rewritten): the buffered physical line is flushed,
/// the cursor returns to offset 0, and the per-stream CRI partial (`P`) buffers are
/// **kept**: under copytruncate the runtime simply continues the logical line in the
/// emptied file. They are flushed when the stream finishes.
///
/// # Generations and rotation order
/// Rotation renames `<attempt>.log` to `<attempt>.log.<stamp>` and the runtime starts a
/// fresh `<attempt>.log`. `<stamp>` is a [`rk_crilog::RotationStamp`], the one definition this
/// follower shares with the writer in `rustkube-rt`:
/// * `YYYYMMDD-HHMMSS.nnnnnnnnn`, written by `rustkube-rt`, which never issues a stamp
///   that is not after the newest one on disk, so stamp order is rotation order even
///   across a backward step of the wall clock;
/// * `YYYYMMDD-HHMMSS`, written by upstream kubelet's container log manager
///   (`rotateLatestLog`), which before each rotation gzips every older rotated file
///   (`.gz`, original removed).
///
/// Retention (pruning in `rustkube-rt`, compression and removal in kubelet) works
/// oldest first. So the retained *plain* generations of an attempt are, in order, its
/// stamped files sorted by stamp, then `<attempt>.log`. The generation after `cur` is:
/// * `cur` is still named `<attempt>.log`: none;
/// * `cur` is one of the stamped files: the next one by stamp, else `<attempt>.log`;
/// * `cur` has no name left (`nlink == 0`: it was pruned or compressed, both of which
///   happen oldest first): the oldest remaining stamped file, else `<attempt>.log`;
/// * otherwise (linked under a name this scheme does not know): `<attempt>.log`.
///
/// Whether the generation still has a name is sampled **for every directory listing,
/// after that listing read the directory**: a generation missing from a listing either
/// lost its name before the sample, and the sample says so, or is named something
/// else. A lookup is accepted only if every opened descriptor is the inode that was
/// listed and a second listing, taken after the files were opened, agrees with the
/// first in both the successors and that link state; otherwise it is retried.
///
/// Duplicate suppression uses verifiable generation identity rather than `.gz`
/// `ctime` heuristics or unbounded `(dev, ino)` caches:
/// * `seen_rotated` records `(rotated_filename -> (dev, ino, len, mtime/ctime, 64B head))`
///   for rotated files that already existed before `<attempt>.log` was opened and for
///   rotated generations this follower has already left, **evicting** any entry whose
///   filename disappears or whose metadata changes in a subsequent directory scan. Thus
///   an interrupted-compression leftover still sitting untouched under its original
///   identity is skipped, while a fresh same-stamp generation (even with same-inode reuse
///   between scans, provided size, timestamps, or the 64-byte head differ) or a newer
///   rotated file reusing a pruned inode is always delivered.
/// * Currently pinned open descriptors (`cur`, `prev`, `next`) cannot have their inodes
///   reused by the OS while held open, so they are also never mistaken for successors.
///
/// Limits. The order of two generations is known only from their stamps: a writer that
/// reuses a stamp or steps it back (upstream kubelet when the wall clock repeats a
/// second or steps back; `rustkube-rt` never does) can leave a newer generation named
/// before an older retained one, and a follower holding the older one then moves
/// straight to `<attempt>.log`. One listing keeps the newest
/// [`MAX_ROTATED_GENERATIONS`] entries with this log's rotated-name pattern and walks at
/// most [`MAX_LOG_DIR_SCAN`] entries of any name; if a directory exceeds
/// [`MAX_LOG_DIR_SCAN`] (`scan_truncated = true`), initial open, live polling, and final
/// drain all fail explicitly with an I/O error rather than silently skipping generations
/// or returning a clean EOF.
///
/// # Leaving a generation
/// Seeing a successor does not prove that the writer is done with `cur` (containerd's
/// `ReopenContainerLog` opens the new file, swaps loggers, and only then closes the old
/// writer after flushing in-flight lines). Therefore `live_eof` NEVER switches off `cur`
/// while any writer may still hold `cur`:
///
/// * On Linux, `probe_no_active_writer` first checks `fcntl(F_SETSIG, SIGURG)` and then
///   probes `fcntl(F_SETLEASE, F_RDLCK)` (immediately releasing `F_UNLCK` on success).
///   Only [`crate::sys::WriterProbe::Inactive`] (zero open write fds) permits switching
///   to `next` while the attempt is still live, after a final re-stat of `cur`.
/// * On `Active`, `next` stays pinned and the follower remains on `cur` draining late
///   appends in strict order until either the probe observes `Inactive` or the runtime
///   confirms the attempt exited and drained ([`Self::stop_following`]).
/// * On `Unknown` (filesystem/permissions without lease support) during a live rotation,
///   `poll_batch` returns an explicit [`io::ErrorKind::Unsupported`] error rather than
///   stalling indefinitely across rotations or silently dropping delayed writes.
/// * After switching, the departed generation is kept as `prev` solely so a rotation
///   rollback onto that inode resumes at its saved cursor rather than replaying from
///   offset 0; no lines are ever published out of order from `prev`.
///
/// # Final drain
/// The first poll after [`Self::stop_following`] takes one snapshot: `cur`, any already
/// pinned `next`, and every later generation discovered from that anchor (each pinned by
/// an open descriptor, at most [`MAX_FINAL_GENERATIONS`]), each with its length at that
/// moment as `end`. Directory scan truncation or listing I/O errors during the snapshot
/// propagate out of [`Self::poll_batch`] and surface as an explicit error on the HTTP
/// stream body rather than silently terminating with a clean EOF (missing directory
/// `NotFound` drains what is already pinned). A generation rewritten in place after the
/// snapshot is rewound and re-read at its new length, at most
/// [`FINAL_DRAIN_MAX_REWINDS`] times. A file that keeps changing while it is drained is
/// given [`FINAL_DRAIN_MAX_UNSTABLE_POLLS`] polls to hold still; after that the drain
/// stops insisting on a stable view and reads on with the `Live` checks.
///
/// # Invariants
/// 1. Every complete line of the followed attempt that is on disk in a plain generation
///    when the attempt exits and drains is delivered exactly once in strict file and
///    rotation order (no out-of-order late-writer interleaving), provided the files hold
///    still for one validation and the directory scan does not truncate.
/// 2. No line of another attempt is delivered: only `<attempt>.log` and its stamped
///    generations inside the followed pod's container directory are ever opened, and
///    a stream is only ever opened on the attempt its backend names (a file of that
///    attempt that is absent is waited for, never substituted; see
///    [`prepare_log_stream`]).
/// 3. Raw reads per poll (stream reads, digest re-reads, and fingerprint probes together)
///    never exceed [`BATCH_BYTES`].
/// 4. After the attempt ends the stream finishes in a bounded number of polls: at most
///    `(bytes owed + digest re-reads) / BATCH_BYTES` plus one per generation, rewind and
///    unstable poll, all of which are capped.
/// 5. No path outside the held directory descriptor is followed.
#[derive(Debug)]
pub struct LogFollower {
    root_fd: OwnedFd,
    rel_dirs: Vec<String>,
    file_name: String,
    /// The generation being read.
    cur: Generation,
    /// The generation read before `cur` (kept pinned solely so a rotation rollback back
    /// onto that inode resumes at its saved cursor rather than replaying from offset 0),
    /// or a withdrawn successor kept for identity recognition.
    prev: Option<Box<Generation>>,
    /// `Live`: the successor of `cur`, opened and identity-checked, waiting for `cur`'s
    /// writer to close and `cur` to reach its final EOF.
    next: Option<Box<Generation>>,
    /// Known rotated generation identities (`rotated_name -> RotatedIdentity`), evicted
    /// when pruned or replaced so same-stamp / same-inode reuse never suppresses a newer
    /// rotated generation.
    seen_rotated: Box<SeenGenerations>,
    /// `Final`: the generations after `cur` recorded by the snapshot, in rotation order.
    final_chain: Option<VecDeque<Generation>>,
    raw_buf: Vec<u8>,
    raw_overflow: Option<PhysicalOverflow>,
    /// Held-back trailing `\r` across an interior `spill_raw_buf` / overflow chunk boundary
    /// so `\r\n` split across the 1 MiB boundary normalizes identically to a single buffer
    /// while interior `\r` before any other byte or EOF is preserved verbatim.
    pending_cr: bool,
    assembler: CriAssembler,
    opts: LogOptions,
    max_tail_bytes: usize,
    cutoff: Option<Timestamp>,
    remaining_bytes: Option<usize>,
    /// Set by [`Self::stop_following`]: the followed container instance has ended.
    finishing: bool,
    /// The followed container exited on a runtime that cannot report pipe-drain completion
    /// (e.g. protocol v1 peer): stay open until caught up on `<attempt>.log` and the
    /// kernel lease probe confirms zero open writers (`WriterProbe::Inactive`).
    exited_drain_unknown: bool,
    /// `Final`: the files did not hold still for [`FINAL_DRAIN_MAX_UNSTABLE_POLLS`] polls.
    degraded: bool,
    final_unstable_polls: u8,
    final_rewinds: u8,
    done: bool,
    /// Raw bytes this poll may still read (reset to [`BATCH_BYTES`] by every poll).
    poll_budget: usize,
    /// The fingerprints were probed in this poll.
    poll_probed: bool,
    /// Staged, not yet published bytes of the current step.
    stage: Vec<u8>,
    /// Every raw byte read from any generation (stream, digest and fingerprint reads).
    total_bytes_read: u64,
    #[cfg(test)]
    test_hook: TestHook,
    #[cfg(test)]
    max_log_dir_scan: usize,
    #[cfg(test)]
    probe_override: Option<crate::sys::WriterProbe>,
}

const _: () = assert!(core::mem::size_of::<LogFollower>() <= 1024);

/// One batch of output from [`LogFollower::poll_batch`].
#[derive(Debug)]
pub struct LogBatch {
    /// Emitted byte chunks (already formatted and bounded by `limitBytes`).
    pub chunks: Vec<Bytes>,
    /// True when the follower is caught up to EOF and should sleep before polling again.
    pub wait_for_more: bool,
    /// True when the log stream is permanently finished (non-follow EOF or `limitBytes`).
    pub done: bool,
}

impl LogFollower {
    /// Open a confined CRI log target with the default [`DEFAULT_MAX_TAIL_BYTES`] budget.
    ///
    /// # Errors
    /// Opening, symlink/non-regular rejection, or reading the log file fails.
    pub fn open_confined(
        target: ConfinedLogTarget,
        opts: LogOptions,
        now: Timestamp,
    ) -> io::Result<(Self, Vec<Bytes>)> {
        Self::open_confined_with_budget(target, opts, now, DEFAULT_MAX_TAIL_BYTES)
    }

    /// Open a confined CRI log target with an explicit `max_tail_bytes` server-side tail
    /// memory budget.
    ///
    /// # Errors
    /// Opening, symlink/non-regular rejection, or reading the log file fails.
    pub fn open_confined_with_budget(
        target: ConfinedLogTarget,
        opts: LogOptions,
        now: Timestamp,
        max_tail_bytes: usize,
    ) -> io::Result<(Self, Vec<Bytes>)> {
        Self::open_attempt_file(target, opts, now, max_tail_bytes).map_err(|e| match e {
            OpenFailure::MissingLogFile(e) | OpenFailure::Io(e) => e,
        })
    }

    /// [`Self::open_confined_with_budget`] for a stream, telling apart the one failure
    /// that is worth waiting out: the container's log directory is there but the
    /// attempt's own `<attempt>.log` is not ([`BackendError::missing_log_file`]: a
    /// rotation renamed it away and the runtime has not reopened it, or a restarted
    /// container has not created it yet). Another attempt's file is never opened in its
    /// place.
    pub(crate) fn open_for_stream(
        target: ConfinedLogTarget,
        opts: LogOptions,
        now: Timestamp,
        max_tail_bytes: usize,
    ) -> Result<(Self, Vec<Bytes>), BackendError> {
        let file_name = target.file_name.clone();
        Self::open_attempt_file(target, opts, now, max_tail_bytes).map_err(|e| match e {
            OpenFailure::MissingLogFile(_) => {
                BackendError::missing_log_file(format!("log file {file_name:?} is not present"))
            }
            OpenFailure::Io(e) => BackendError::from(e),
        })
    }

    fn open_attempt_file(
        target: ConfinedLogTarget,
        opts: LogOptions,
        now: Timestamp,
        max_tail_bytes: usize,
    ) -> Result<(Self, Vec<Bytes>), OpenFailure> {
        Self::open_attempt_file_with_scan_limit(target, opts, now, max_tail_bytes, MAX_LOG_DIR_SCAN)
    }

    fn open_attempt_file_with_scan_limit(
        target: ConfinedLogTarget,
        mut opts: LogOptions,
        now: Timestamp,
        max_tail_bytes: usize,
        max_scan: usize,
    ) -> Result<(Self, Vec<Bytes>), OpenFailure> {
        target
            .validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.message().to_owned()))?;
        // Use `previous` ONLY to select the previous attempt; follow vs plain depends on
        // THAT attempt's actual drain/termination state so `--previous -f` stays open while
        // a previous attempt's output pipes are still draining.
        if target.is_terminated() {
            opts.follow = false;
        }
        let root_fd = open_root_dir_fd(&target.root)?;
        let dir = ConfinedLogDir::open(root_fd.as_fd(), &target.dirs)?;
        // Only Live and Final look up successors. Plain reads (including tail)
        // stay on the selected attempt's file until EOF.
        let rotated = if opts.follow {
            // Snapshot BEFORE opening the log to suppress pre-existing generations
            // while still allowing same-stamp replacements and inode reuse.
            let listing =
                dir.rotated_generations(&target.file_name, MAX_ROTATED_GENERATIONS, max_scan)?;
            if listing.scan_truncated {
                return Err(io::Error::other("log directory scan truncated at entry limit").into());
            }
            listing.rotated
        } else {
            Vec::new()
        };
        let mut pre_existing = Vec::with_capacity(rotated.len());
        for (_, name) in rotated {
            match dir.open_file(&name) {
                Ok(f) => {
                    let meta = f.metadata()?;
                    let head = read_head_fingerprint(&f)?;
                    pre_existing.push((
                        name,
                        RotatedIdentity {
                            id: (meta.dev(), meta.ino()),
                            len: meta.len(),
                            ts: file_timestamps(&meta),
                            head,
                        },
                    ));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::InvalidInput
                    ) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let file = match dir.open_file(&target.file_name) {
            Ok(file) => file,
            // The directory is there, this attempt's file is not.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(OpenFailure::MissingLogFile(e));
            }
            Err(e) => return Err(e.into()),
        };
        drop(dir);
        let cutoff = opts.cutoff(now);
        let mut follower = Self::from_parts(root_fd, target, file, opts, max_tail_bytes, cutoff)?;
        #[cfg(test)]
        {
            follower.max_log_dir_scan = max_scan;
        }
        for (name, ident) in pre_existing {
            follower.seen_rotated.insert(name, ident);
        }

        let mut initial = Vec::new();
        if let Some(tail) = follower.opts.tail_lines {
            if tail == 0 {
                if !follower.opts.follow {
                    // Non-follow `tailLines=0`: return empty immediately without reading or
                    // hashing any bytes of the log file.
                    follower.done = true;
                } else {
                    let meta_before = follower.cur.file.metadata()?;
                    follower.cur.pos = meta_before.len();
                    follower.cur.prefix_view = Some(FileView::of(&meta_before));
                    follower.seed_fingerprints_at_pos()?;
                }
            } else {
                initial = follower.collect_tail(tail)?;
            }
        }
        Ok((follower, initial))
    }

    /// A follower positioned at offset 0 of the already opened `file` of `target`.
    fn from_parts(
        root_fd: OwnedFd,
        target: ConfinedLogTarget,
        file: File,
        opts: LogOptions,
        max_tail_bytes: usize,
        cutoff: Option<Timestamp>,
    ) -> io::Result<Self> {
        let meta = file.metadata()?;
        let cur_id = (meta.dev(), meta.ino());
        let mut cur = Generation::fresh(file, cur_id, None);
        cur.prefix_view = Some(FileView::of(&meta));
        let seen_rotated = Box::new(SeenGenerations::default());
        let remaining_bytes = opts.limit_bytes;
        let exited_drain_unknown = target.is_exited_drain_unknown();
        Ok(Self {
            root_fd,
            rel_dirs: target.dirs,
            file_name: target.file_name,
            cur,
            prev: None,
            next: None,
            seen_rotated,
            final_chain: None,
            raw_buf: Vec::new(),
            raw_overflow: None,
            pending_cr: false,
            assembler: CriAssembler::for_follower(opts.timestamps && cutoff.is_none()),
            opts,
            max_tail_bytes: max_tail_bytes.max(1),
            cutoff,
            remaining_bytes,
            finishing: false,
            exited_drain_unknown,
            degraded: false,
            final_unstable_polls: 0,
            final_rewinds: 0,
            done: false,
            poll_budget: BATCH_BYTES,
            poll_probed: false,
            stage: Vec::new(),
            total_bytes_read: 0,
            #[cfg(test)]
            test_hook: TestHook::default(),
            #[cfg(test)]
            max_log_dir_scan: MAX_LOG_DIR_SCAN,
            #[cfg(test)]
            probe_override: None,
        })
    }

    const fn max_dir_scan(&self) -> usize {
        #[cfg(test)]
        {
            self.max_log_dir_scan
        }
        #[cfg(not(test))]
        {
            MAX_LOG_DIR_SCAN
        }
    }

    fn probe_cur_writer(&self) -> crate::sys::WriterProbe {
        #[cfg(test)]
        if let Some(override_probe) = self.probe_override {
            return override_probe;
        }
        crate::sys::probe_no_active_writer(self.cur.file.as_fd())
    }

    fn is_pinned_other(&self, id: (u64, u64), anchor_id: (u64, u64)) -> bool {
        if id == anchor_id {
            return false;
        }
        self.cur.id == id
            || self.prev.as_ref().is_some_and(|g| g.id == id)
            || self.next.as_ref().is_some_and(|g| g.id == id)
    }

    /// Whether `current` (a fresh non-`previous` resolution of the same container) proves
    /// the followed container instance was superseded: a different pod log directory (the
    /// pod was recreated under a new UID) or a strictly newer `<attempt>.log` (the
    /// container restarted). An *older* attempt is never positive evidence (it can only
    /// appear transiently, e.g. while the active file is mid-rotation).
    #[must_use]
    pub fn superseded_by(&self, current: &ConfinedLogTarget) -> bool {
        if current.dirs != self.rel_dirs {
            return true;
        }
        match (
            restart_index(&self.file_name),
            restart_index(&current.file_name),
        ) {
            (Some(followed), Some(now)) => now > followed,
            _ => current.file_name != self.file_name,
        }
    }

    /// True when `current` reports that this *exact* followed attempt (`rel_dirs` +
    /// `file_name`) transitioned to [`crate::AttemptState::Terminated`].
    #[must_use]
    pub fn same_attempt_terminated(&self, current: &ConfinedLogTarget) -> bool {
        current.is_terminated()
            && current.dirs == self.rel_dirs
            && current.file_name == self.file_name
    }

    /// True when `current` reports that this *exact* followed attempt (`rel_dirs` +
    /// `file_name`) exited on a peer whose pipe-drain state is unknown
    /// ([`crate::AttemptState::ExitedDrainUnknown`]).
    #[must_use]
    pub fn same_attempt_exited_drain_unknown(&self, current: &ConfinedLogTarget) -> bool {
        current.is_exited_drain_unknown()
            && current.dirs == self.rel_dirs
            && current.file_name == self.file_name
    }

    /// Mark the followed attempt as exited with unknown drain state (protocol v1 peer):
    /// once caught up on `<attempt>.log`, [`Self::poll_batch`] will wait for zero open
    /// writers (`WriterProbe::Inactive`) before triggering final drain and EOF.
    pub fn mark_exited_drain_unknown(&mut self) {
        self.exited_drain_unknown = true;
    }

    /// Whether `current` (a fresh non-`previous` resolution of the same container) shows
    /// the followed container attempt has ended: either superseded by a newer attempt or
    /// recreated pod ([`Self::superseded_by`]), or reported
    /// [`crate::AttemptState::Terminated`] while its log file remains readable (e.g. a
    /// completed Job/Pod).
    #[must_use]
    pub fn attempt_ended(&self, current: &ConfinedLogTarget) -> bool {
        self.superseded_by(current) || self.same_attempt_terminated(current)
    }

    /// Stop following because the followed container instance ended (the same attempt
    /// reported [`crate::AttemptState::Terminated`], a newer attempt or recreated pod
    /// superseded it, or the container is gone): subsequent [`Self::poll_batch`] calls
    /// perform the *final drain* and then report `done`.
    ///
    /// The next poll snapshots what the ended attempt left on disk: the generation being
    /// read and every later plain generation of the same attempt, in rotation order, each
    /// pinned by an open descriptor and bounded by its length at that moment. Exactly
    /// those bytes are then delivered, under the stricter `Final` rules of the state
    /// machine on [`LogFollower`]: nothing a poll read is published until the consumed
    /// prefix and the staged bytes were validated against one stable state of the file.
    /// Reads stay bounded by [`BATCH_BYTES`] per poll, a newer attempt's file is never
    /// opened, and the drain ends after a bounded number of polls whatever keeps
    /// happening to the files.
    pub fn stop_following(&mut self) {
        self.finishing = true;
    }

    #[cfg(test)]
    fn total_bytes_read(&self) -> u64 {
        self.total_bytes_read
    }

    #[cfg(test)]
    fn set_test_hook(&mut self, hook: impl FnMut(TestPoint) + Send + Sync + 'static) {
        self.test_hook = TestHook(Some(Box::new(hook)));
    }

    #[cfg(test)]
    fn hook(&mut self, point: TestPoint) {
        if let Some(hook) = self.test_hook.0.as_mut() {
            hook(point);
        }
    }

    /// The only raw read of `cur` made by a poll: positional, counted, and charged to
    /// this poll's budget.
    fn pread_cur(&mut self, dst: &mut [u8], offset: u64) -> io::Result<usize> {
        let n = pread_exact_up_to(&self.cur.file, dst, offset)?;
        self.total_bytes_read = self
            .total_bytes_read
            .saturating_add(u64::try_from(n).unwrap_or(0));
        self.poll_budget = self.poll_budget.saturating_sub(n);
        Ok(n)
    }

    fn seed_fingerprints_at_pos(&mut self) -> io::Result<()> {
        self.cur.head_fingerprint.clear();
        self.cur.tail_fingerprint.clear();
        self.cur.content_hash = FNV1A_128_OFFSET;
        let upto = self.cur.pos;
        let mut off = 0u64;
        let mut buf = [0u8; 8192];
        while off < upto {
            let want = usize::try_from((upto - off).min(buf.len() as u64)).unwrap_or(0);
            let Some(dst) = buf.get_mut(..want) else {
                break;
            };
            let n = self.pread_cur(dst, off)?;
            if n == 0 {
                break;
            }
            if let Some(slice) = buf.get(..n) {
                self.cur.record(off, slice);
            }
            off = off.saturating_add(u64::try_from(n).unwrap_or(0));
        }
        Ok(())
    }

    /// Cheap rewrite probe: re-read the first and last (up to) 64 consumed bytes.
    fn fingerprints_diverged(&mut self) -> io::Result<bool> {
        let mut probe = [0u8; FINGERPRINT_LEN];
        let head_len = self.cur.head_fingerprint.len().min(FINGERPRINT_LEN);
        if head_len > 0 {
            let dst = probe.get_mut(..head_len).unwrap_or_default();
            let n = self.pread_cur(dst, 0)?;
            if probe.get(..n) != Some(self.cur.head_fingerprint.as_slice()) {
                return Ok(true);
            }
        }
        let tail_len = self.cur.tail_fingerprint.len().min(FINGERPRINT_LEN);
        if tail_len > 0 {
            let start = self
                .cur
                .pos
                .saturating_sub(u64::try_from(tail_len).unwrap_or(0));
            let dst = probe.get_mut(..tail_len).unwrap_or_default();
            let n = self.pread_cur(dst, start)?;
            if probe.get(..n) != Some(self.cur.tail_fingerprint.as_slice()) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Re-read the consumed prefix `0..pos` and compare its digest with the one kept
    /// while consuming it: the only check that sees a rewrite which preserves the length
    /// and the first/last 64 bytes.
    ///
    /// Incremental: it reads at most what is left of this poll's budget, parks its state
    /// and is resumed by the next poll. A result is accepted only if `fstat` still
    /// returns `view` after the last byte was hashed; state parked under another view
    /// (the file was written in between) is discarded and the digest restarts.
    fn verify_prefix(&mut self, view: FileView, strict: bool) -> io::Result<PrefixCheck> {
        let upto = self.cur.pos;
        let mut state = match self.cur.verify.take() {
            Some(parked) if parked.view == view && parked.upto == upto => parked,
            parked => {
                if parked.is_some() && strict {
                    self.note_unstable();
                }
                PrefixVerify {
                    view,
                    upto,
                    off: 0,
                    hash: FNV1A_128_OFFSET,
                }
            }
        };
        let mut buf = [0u8; 8192];
        while state.off < upto && self.poll_budget > 0 {
            let want = usize::try_from(upto - state.off)
                .unwrap_or(usize::MAX)
                .min(buf.len())
                .min(self.poll_budget);
            let Some(dst) = buf.get_mut(..want) else {
                break;
            };
            let n = self.pread_cur(dst, state.off)?;
            if n == 0 {
                // The file shrank below the consumed offset while being verified.
                return Ok(PrefixCheck::Diverged);
            }
            state.hash = fnv1a_update(state.hash, buf.get(..n).unwrap_or_default());
            state.off = state.off.saturating_add(u64::try_from(n).unwrap_or(0));
        }
        if state.off < upto {
            self.cur.verify = Some(state);
            return Ok(PrefixCheck::Pending);
        }
        if state.hash != self.cur.content_hash {
            return Ok(PrefixCheck::Diverged);
        }
        if FileView::of(&self.cur.file.metadata()?) != view {
            self.cur.unverified = true;
            if strict {
                self.note_unstable();
            }
            return Ok(PrefixCheck::Unstable);
        }
        self.cur.prefix_view = Some(view);
        self.cur.unverified = false;
        Ok(PrefixCheck::Verified)
    }

    /// `Final` only: a poll found the file changing underneath it.
    fn note_unstable(&mut self) {
        self.final_unstable_polls = self.final_unstable_polls.saturating_add(1);
        if self.final_unstable_polls >= FINAL_DRAIN_MAX_UNSTABLE_POLLS {
            self.degraded = true;
        }
    }

    fn collect_tail(&mut self, tail: u64) -> io::Result<Vec<Bytes>> {
        let (ring, _charged) = self.collect_tail_ring(tail)?;
        let mut out = Vec::new();
        'outer: for entry in ring {
            for chunk in entry.chunks {
                self.push_limited(chunk, &mut out);
                if self.done {
                    break 'outer;
                }
            }
        }
        if !self.opts.follow {
            self.done = true;
        }
        Ok(out)
    }

    fn collect_tail_ring(&mut self, tail: u64) -> io::Result<(VecDeque<TailEntry>, usize)> {
        let keep = usize::try_from(tail).unwrap_or(usize::MAX);
        // Each entry in `ring` represents one logical line (its tightly-copied formatted
        // byte chunks + per-chunk metadata overhead), bounded strictly so
        // `charged_bytes <= self.max_tail_bytes` holds unconditionally for EVERY line size.
        let mut ring: VecDeque<TailEntry> = VecDeque::with_capacity(keep.min(1024));
        let mut ring_bytes: usize = 0;
        let mut cur_line: Vec<Bytes> = Vec::new();
        let mut cur_line_bytes: usize = 0;
        let mut cur_line_charged: usize = 0;
        let max_budget = self.max_tail_bytes;
        let limit_bytes = self.opts.limit_bytes;

        let push_finished_entry = |ring: &mut VecDeque<TailEntry>,
                                   ring_bytes: &mut usize,
                                   chunks: Vec<Bytes>,
                                   charged: usize| {
            if chunks.is_empty() || charged > max_budget {
                return;
            }
            if ring.len() == keep {
                if let Some(evicted) = ring.pop_front() {
                    *ring_bytes = ring_bytes.saturating_sub(evicted.charged);
                }
            }
            while ring_bytes.saturating_add(charged) > max_budget {
                if let Some(evicted) = ring.pop_front() {
                    *ring_bytes = ring_bytes.saturating_sub(evicted.charged);
                } else {
                    break;
                }
            }
            *ring_bytes = ring_bytes.saturating_add(charged);
            ring.push_back(TailEntry { chunks, charged });
        };

        let mut push_chunk = |line: LogicalLine, timestamps: bool| {
            let ends_line = line.trailing_newline;
            // Exact-capacity chunk (the payload's own buffer when it fits), so what the
            // ring retains is as tight as a copy.
            let formatted = line.into_bytes(timestamps);
            // Cap retained chunk payload to the remaining budget AFTER accounting for
            // `TAIL_CHUNK_OVERHEAD` (if `max_budget <= TAIL_CHUNK_OVERHEAD`, retain 0 chunks).
            let budget_allow = max_budget
                .saturating_sub(cur_line_charged)
                .saturating_sub(TAIL_CHUNK_OVERHEAD);
            let limit_allow =
                limit_bytes.map_or(usize::MAX, |lim| lim.saturating_sub(cur_line_bytes));
            let allow = budget_allow.min(limit_allow);
            if allow > 0 && !formatted.is_empty() {
                let kept = if formatted.len() <= allow {
                    formatted
                } else {
                    // Tightly copy truncated prefix so the full backing buffer is freed
                    // immediately rather than retained via `Bytes::slice`.
                    Bytes::copy_from_slice(formatted.get(..allow).unwrap_or_default())
                };
                cur_line_bytes = cur_line_bytes.saturating_add(kept.len());
                cur_line_charged = cur_line_charged
                    .saturating_add(TAIL_CHUNK_OVERHEAD)
                    .saturating_add(kept.len());
                cur_line.push(kept);
            }
            if ends_line {
                let finished = core::mem::take(&mut cur_line);
                let finished_charged = cur_line_charged;
                cur_line_bytes = 0;
                cur_line_charged = 0;
                push_finished_entry(&mut ring, &mut ring_bytes, finished, finished_charged);
            }
        };

        let meta_before = self.cur.file.metadata()?;
        if !self.opts.follow && self.cutoff.is_none() && self.cur.pos == 0 {
            self.cur.pos = crate::tail_budget::find_reverse_tail_start(
                &self.cur.file,
                meta_before.len(),
                keep,
            )?;
        }
        let mut read_buf = [0u8; 8192];
        let mut parsed = Vec::new();
        let timestamps = self.opts.timestamps;
        loop {
            let n = self.pread_cur(&mut read_buf, self.cur.pos)?;
            if n == 0 {
                break;
            }
            let offset_before = self.cur.pos;
            self.cur.pos = self.cur.pos.saturating_add(u64::try_from(n).unwrap_or(0));
            if let Some(slice) = read_buf.get(..n) {
                self.cur.record(offset_before, slice);
                self.consume_bytes(slice, &mut parsed);
            }
            for line in parsed.drain(..) {
                if self.passes_cutoff(&line) {
                    push_chunk(line, timestamps);
                }
            }
        }
        self.cur.prefix_view = Some(FileView::of(&meta_before));
        if !self.opts.follow {
            self.flush_remaining(&mut parsed);
            for line in parsed.drain(..) {
                if self.passes_cutoff(&line) {
                    push_chunk(line, timestamps);
                }
            }
        }
        if !cur_line.is_empty() {
            push_finished_entry(&mut ring, &mut ring_bytes, cur_line, cur_line_charged);
        }

        Ok((ring, ring_bytes))
    }

    /// Read the next bounded batch of lines, handling rotation and truncation seamlessly.
    ///
    /// All raw reads of one call (stream bytes, prefix digest re-reads, fingerprint
    /// probes, across every generation it touches) share one [`BATCH_BYTES`] budget.
    ///
    /// # Errors
    /// Unrecoverable filesystem I/O error or confined symlink/non-regular violation
    /// (transient `NotFound` during atomic rename is absorbed while `follow=true`).
    pub fn poll_batch(&mut self) -> io::Result<LogBatch> {
        let mut chunks = Vec::new();
        if self.done {
            return Ok(LogBatch {
                chunks,
                wait_for_more: false,
                done: true,
            });
        }
        self.poll_budget = BATCH_BYTES;
        self.poll_probed = false;
        if !self.opts.follow {
            // Plain reads end at EOF, including attempts already drained at open.
            return self.poll_plain(chunks);
        }
        if self.finishing && self.final_chain.is_none() {
            self.snapshot_final_generations()?;
        }
        let mut wait = false;
        for _ in 0..MAX_POLL_STEPS {
            match self.step(&mut chunks)? {
                Step::Again => {}
                Step::Yield => break,
                Step::Wait => {
                    wait = true;
                    break;
                }
                Step::Finish => return Ok(self.finish_at_eof(chunks)),
            }
            if self.done {
                break;
            }
        }
        if wait && self.stage.capacity() > IDLE_STAGE_CAPACITY {
            self.stage = Vec::new();
        }
        if wait && self.raw_buf.is_empty() && self.raw_buf.capacity() > IDLE_STAGE_CAPACITY {
            self.raw_buf = Vec::new();
        }
        Ok(LogBatch {
            chunks,
            wait_for_more: wait && !self.done,
            done: self.done,
        })
    }

    /// `Plain` state: sequential read of the opened file up to its EOF.
    fn poll_plain(&mut self, mut chunks: Vec<Bytes>) -> io::Result<LogBatch> {
        let mut buf = [0u8; 8192];
        let mut parsed = Vec::new();
        while self.poll_budget > 0 && !self.done {
            let want = self.poll_budget.min(buf.len());
            let Some(dst) = buf.get_mut(..want) else {
                break;
            };
            let n = self.pread_cur(dst, self.cur.pos)?;
            if n == 0 {
                return Ok(self.finish_at_eof(chunks));
            }
            self.cur.pos = self.cur.pos.saturating_add(u64::try_from(n).unwrap_or(0));
            self.consume_bytes(buf.get(..n).unwrap_or_default(), &mut parsed);
            self.emit_lines(&mut parsed, &mut chunks);
            parsed.clear();
        }
        Ok(LogBatch {
            chunks,
            wait_for_more: false,
            done: self.done,
        })
    }

    /// Flush any buffered partial record and end the stream (`done`).
    fn finish_at_eof(&mut self, mut chunks: Vec<Bytes>) -> LogBatch {
        let mut parsed = Vec::new();
        self.flush_remaining(&mut parsed);
        self.emit_lines(&mut parsed, &mut chunks);
        self.done = true;
        LogBatch {
            chunks,
            wait_for_more: false,
            done: true,
        }
    }

    /// One step of the `Live` / `Final` state machine documented on [`LogFollower`].
    fn step(&mut self, chunks: &mut Vec<Bytes>) -> io::Result<Step> {
        let v0 = FileView::of(&self.cur.file.metadata()?);
        let strict = self.finishing && !self.degraded;
        if let Some(decided) = self.check_prefix(v0, strict, chunks)? {
            return Ok(decided);
        }
        #[cfg(test)]
        self.hook(TestPoint::AfterPrefixCheck);

        let limit = self.cur.end.map_or(v0.len, |end| end.min(v0.len));
        if self.cur.pos < limit {
            return self.read_staged(v0, limit, strict, chunks);
        }
        if !self.finishing {
            return self.live_eof(chunks);
        }
        if strict && FileView::of(&self.cur.file.metadata()?) != v0 {
            // Written since this step looked: do not end the generation on this view.
            self.note_unstable();
            return Ok(Step::Yield);
        }
        let next = self.final_chain.as_mut().and_then(VecDeque::pop_front);
        Ok(match next {
            Some(generation) => {
                self.switch_to(generation, chunks);
                Step::Again
            }
            None => Step::Finish,
        })
    }

    /// Input 1 of a step: is the consumed prefix `0..pos` still what is on disk?
    /// `None` means yes (or nothing was consumed yet); otherwise the step is decided.
    fn check_prefix(
        &mut self,
        v0: FileView,
        strict: bool,
        chunks: &mut Vec<Bytes>,
    ) -> io::Result<Option<Step>> {
        if self.cur.pos == 0 {
            // Nothing consumed yet: there is no prefix to protect.
            self.cur.prefix_view = Some(v0);
            self.cur.unverified = false;
            self.cur.verify = None;
            return Ok(None);
        }
        if v0.len < self.cur.pos {
            return Ok(Some(self.rewind(chunks, v0)));
        }
        let changed = self.cur.unverified || self.cur.prefix_view != Some(v0);
        if changed || !self.poll_probed {
            if self.poll_budget < PROBE_BYTES {
                return Ok(Some(Step::Yield));
            }
            self.poll_probed = true;
            if self.fingerprints_diverged()? {
                return Ok(Some(self.rewind(chunks, v0)));
            }
        }
        if !changed {
            return Ok(None);
        }
        let quiescent = !self.finishing && v0.len == self.cur.pos;
        if !(strict || quiescent) {
            // A running attempt's file grew (or a final drain gave up on a stable view):
            // trust the append now; the digest is owed at the next quiescent EOF.
            if self.cur.verify.take().is_some() {
                self.cur.unverified = true;
            }
            return Ok(None);
        }
        Ok(match self.verify_prefix(v0, strict)? {
            PrefixCheck::Verified => None,
            PrefixCheck::Pending => Some(Step::Yield),
            PrefixCheck::Diverged => Some(self.rewind(chunks, v0)),
            PrefixCheck::Unstable if self.finishing => Some(Step::Yield),
            PrefixCheck::Unstable => Some(Step::Wait),
        })
    }

    /// Inputs 2 and 3 of a step: stage `pos..limit`, look at the file again, and only
    /// then publish (see the state machine on [`LogFollower`]).
    fn read_staged(
        &mut self,
        v0: FileView,
        limit: u64,
        strict: bool,
        chunks: &mut Vec<Bytes>,
    ) -> io::Result<Step> {
        // Keep enough budget for the fingerprint probe that follows the read.
        let reserve = if self.cur.pos > 0 { PROBE_BYTES } else { 0 };
        if self.poll_budget <= reserve {
            return Ok(Step::Yield);
        }
        let want = usize::try_from(limit - self.cur.pos)
            .unwrap_or(usize::MAX)
            .min(self.poll_budget - reserve);
        let mut stage = core::mem::take(&mut self.stage);
        stage.clear();
        stage.resize(want, 0);
        let outcome = self.publish_if_consistent(&mut stage, v0, strict, chunks);
        self.stage = stage;
        outcome
    }

    fn publish_if_consistent(
        &mut self,
        stage: &mut [u8],
        v0: FileView,
        strict: bool,
        chunks: &mut Vec<Bytes>,
    ) -> io::Result<Step> {
        let before = self.cur.pos;
        let n = self.pread_cur(stage, before)?;
        let v1 = FileView::of(&self.cur.file.metadata()?);
        if v1 != v0 && strict {
            // Final drain: the file was written during this step, so the staged bytes
            // and the validated prefix may describe different states. Publish nothing.
            self.note_unstable();
            return Ok(Step::Yield);
        }
        if before > 0 && (v1 != v0 || strict) {
            if v1.len < before {
                return Ok(self.rewind(chunks, v1));
            }
            if self.fingerprints_diverged()? {
                return Ok(self.rewind(chunks, v1));
            }
        }
        let Some(slice) = stage.get(..n).filter(|s| !s.is_empty()) else {
            // The file shrank between the stat and the read; look again.
            return Ok(Step::Again);
        };
        let changed = self.cur.unverified || self.cur.prefix_view != Some(v0);
        self.cur.record(before, slice);
        self.cur.pos = before.saturating_add(u64::try_from(n).unwrap_or(0));
        let mut parsed = Vec::new();
        self.consume_bytes(slice, &mut parsed);
        self.emit_lines(&mut parsed, chunks);
        if changed && !strict {
            if self.cur.pos < v0.len {
                // The change is not explained by the bytes just read alone.
                self.cur.unverified = true;
            } else if !self.cur.unverified {
                self.cur.prefix_view = Some(v0);
            }
        }
        Ok(Step::Again)
    }

    /// Same inode truncated or rewritten in place: restart it at offset 0.
    ///
    /// The buffered physical line is flushed. The assembler's per-stream `P` buffers are
    /// deliberately kept: under copytruncate the runtime continues the same logical line
    /// in the emptied file, and whatever is still pending is flushed at the end of the
    /// stream.
    fn rewind(&mut self, chunks: &mut Vec<Bytes>, view: FileView) -> Step {
        if !self.raw_buf.is_empty() || self.raw_overflow.is_some() {
            let mut parsed = Vec::new();
            self.flush_raw_buf(&mut parsed);
            self.emit_lines(&mut parsed, chunks);
        }
        self.raw_overflow = None;
        self.pending_cr = false;
        self.cur.rewind();
        if self.finishing {
            self.final_rewinds = self.final_rewinds.saturating_add(1);
            if self.final_rewinds > FINAL_DRAIN_MAX_REWINDS {
                return Step::Finish;
            }
            self.cur.end = Some(view.len);
        }
        Step::Again
    }

    /// Leave `cur` (drained to its final EOF after its writer completed) for `generation`.
    fn switch_to(&mut self, generation: Generation, chunks: &mut Vec<Bytes>) {
        if !self.done && (!self.raw_buf.is_empty() || self.raw_overflow.is_some()) {
            let mut parsed = Vec::new();
            self.flush_raw_buf(&mut parsed);
            self.emit_lines(&mut parsed, chunks);
        }
        self.raw_overflow = None;
        self.pending_cr = false;
        let mut left = core::mem::replace(&mut self.cur, generation);
        if let Some(ref rot_name) = left.rotated_name {
            if let Ok(meta) = left.file.metadata() {
                let want_head =
                    FINGERPRINT_LEN.min(usize::try_from(meta.len()).unwrap_or(FINGERPRINT_LEN));
                let head = if left.head_fingerprint.len() >= want_head {
                    left.head_fingerprint.clone()
                } else {
                    read_head_fingerprint(&left.file).unwrap_or_default()
                };
                self.seen_rotated.insert(
                    rot_name.clone(),
                    RotatedIdentity {
                        id: left.id,
                        len: meta.len(),
                        ts: file_timestamps(&meta),
                        head,
                    },
                );
            }
        }
        left.verify = None;
        // Keep `left` only so a rotation rollback back onto it resumes at its cursor
        // instead of replaying from offset 0.
        self.prev = (!self.finishing).then(|| Box::new(left));
    }

    /// Input 4 of a `Live` step: `cur` is at EOF. Wait for writer completion, or move along
    /// the generations in strict rotation order.
    fn live_eof(&mut self, chunks: &mut Vec<Bytes>) -> io::Result<Step> {
        if self
            .prev
            .as_ref()
            .is_some_and(|prev| !prev.file.metadata().is_ok_and(|m| m.nlink() > 0))
        {
            // A prior generation without a name can no longer be renamed back over
            // the path by a rotation rollback.
            self.prev = None;
        }
        let path_id =
            match stat_confined_log_id(self.root_fd.as_fd(), &self.rel_dirs, &self.file_name) {
                Ok(id) => Some(id),
                // Path momentarily absent during a rotation (renamed, not yet reopened).
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            };
        if path_id == Some(self.cur.id) {
            // `cur` is the attempt's current file. A successor pinned earlier means the
            // rotation was rolled back: forget it and keep the cursor.
            if let Some(rolled_back) = self.next.take() {
                if self.prev.is_none() {
                    self.prev = Some(rolled_back);
                }
            }
            if self.exited_drain_unknown {
                match self.probe_cur_writer() {
                    crate::sys::WriterProbe::Inactive => {
                        // Re-stat `cur` and `<attempt>.log` after confirming zero open
                        // writers so any final write or final rotation right before
                        // close is drained before ending the stream.
                        if self.cur.file.metadata()?.len() > self.cur.pos {
                            return Ok(Step::Again);
                        }
                        let post_id = match stat_confined_log_id(
                            self.root_fd.as_fd(),
                            &self.rel_dirs,
                            &self.file_name,
                        ) {
                            Ok(id) => Some(id),
                            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                            Err(e) => return Err(e),
                        };
                        if post_id != Some(self.cur.id) {
                            return Ok(Step::Again);
                        }
                        self.stop_following();
                        return Ok(Step::Again);
                    }
                    crate::sys::WriterProbe::Active => return Ok(Step::Wait),
                    crate::sys::WriterProbe::Unknown => {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "cannot verify exited runtime log drain (lease probe unavailable)",
                        ));
                    }
                }
            }
            return Ok(Step::Wait);
        }
        let Some(next) = self.next.take() else {
            return Ok(if self.pin_next()? {
                // Re-stat `cur` and drain what the runtime wrote before it reopened.
                Step::Again
            } else {
                Step::Wait
            });
        };
        if self.cur.file.metadata()?.len() > self.cur.pos {
            self.next = Some(next);
            return Ok(Step::Again);
        }
        // Establish writer completion for `cur` BEFORE publishing `next`: switch off a
        // rotated file while live ONLY when the kernel lease probe proves `Inactive`
        // (zero open write fds). On `Active`, keep `next` pinned and stay on `cur` so
        // late appends drain in strict order until the writer closes or the runtime
        // confirms attempt drain via `stop_following()`. On `Unknown` (leases unsupported),
        // fail explicitly rather than stalling forever across rotations or silently
        // dropping delayed writes.
        match self.probe_cur_writer() {
            crate::sys::WriterProbe::Inactive => {}
            crate::sys::WriterProbe::Active => {
                self.next = Some(next);
                return Ok(Step::Wait);
            }
            crate::sys::WriterProbe::Unknown => {
                self.next = Some(next);
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "cannot verify rotated log writer completion (lease probe unavailable)",
                ));
            }
        }
        // Re-stat once more after proving no writer holds `cur`: drain any final bytes
        // appended right before the writer closed.
        if self.cur.file.metadata()?.len() > self.cur.pos {
            self.next = Some(next);
            return Ok(Step::Again);
        }
        self.switch_to(*next, chunks);
        Ok(Step::Again)
    }

    /// Find, open and identity-check the generation after `cur` and pin it as `next`.
    /// `false`: there is none yet (rotation gap) or the directory would not hold still.
    fn pin_next(&mut self) -> io::Result<bool> {
        let Some(first) = self
            .resolve_successors(Anchor::Cur, true)?
            .and_then(|opened| opened.into_iter().next())
        else {
            return Ok(false);
        };
        let (file, id, rotated_name) = first;
        self.next = match self.prev.take() {
            // The rotation that led here was rolled back: resume the previous generation
            // at its own cursor instead of replaying it from offset 0.
            Some(mut prev) if prev.id == id => {
                if rotated_name.is_some() {
                    prev.rotated_name = rotated_name;
                }
                Some(prev)
            }
            prev => {
                self.prev = prev;
                Some(Box::new(Generation::fresh(file, id, rotated_name)))
            }
        };
        Ok(true)
    }

    /// The pinned generation a successor lookup starts from.
    fn anchor_generation(&self, anchor: Anchor) -> &Generation {
        match (anchor, self.next.as_deref()) {
            (Anchor::Next, Some(next)) => next,
            _ => &self.cur,
        }
    }

    /// One look at the directory: the generations after the anchor, in rotation order,
    /// whether the anchor still had a name, and all currently present rotated entries (for
    /// evicting pruned entries from `seen_rotated`).
    fn list_successors(
        &self,
        dir: &ConfinedLogDir,
        anchor: Anchor,
    ) -> io::Result<(Successors, Vec<(String, LeafStat)>)> {
        let pinned = self.anchor_generation(anchor);
        let listing = dir.rotated_generations(
            &self.file_name,
            MAX_ROTATED_GENERATIONS,
            self.max_dir_scan(),
        )?;
        if listing.scan_truncated {
            return Err(io::Error::other(
                "log directory scan truncated at entry limit",
            ));
        }
        // Sampled after the directory was read, for this listing alone. A value taken
        // before the read (or reused from an earlier listing) can be stale: the anchor
        // is then neither in the listing nor known to be unlinked, and every retained
        // generation between it and `<attempt>.log` would be skipped.
        let anchor_unlinked = pinned.file.metadata()?.nlink() == 0;
        let anchor_id = pinned.id;
        let mut present_rotated: Vec<(String, LeafStat)> =
            Vec::with_capacity(listing.rotated.len());
        let mut listed: Vec<ListedGeneration> = Vec::with_capacity(listing.rotated.len() + 1);
        let mut anchor_rotated_name: Option<String> = None;
        for (_stamp, name) in &listing.rotated {
            match dir.stat_meta(name) {
                Ok(st) => {
                    present_rotated.push((name.clone(), st));
                    if st.id == anchor_id {
                        anchor_rotated_name = Some(name.clone());
                        listed.push((name.clone(), st.id));
                        continue;
                    }
                    // Suppress duplicates ONLY while full identity is verifiable:
                    // 1) exact `(rotated_filename, dev, ino, len, mtime/ctime, 64B head)`
                    //    matching a pre-existing or departed generation, OR
                    // 2) an inode currently held open by another pinned descriptor
                    //    (`cur`/`prev`/`next`), which the OS cannot reuse while we hold it.
                    let seen_same = self.seen_rotated.matches_stat(name, &st)
                        && match dir.open_file(name) {
                            Ok(f) => {
                                let meta_ok = f.metadata().is_ok_and(|m| {
                                    (m.dev(), m.ino()) == st.id
                                        && m.len() == st.len
                                        && file_timestamps(&m) == st.ts
                                });
                                meta_ok
                                    && read_head_fingerprint(&f)
                                        .is_ok_and(|h| self.seen_rotated.matches_head(name, &h))
                            }
                            Err(_) => false,
                        };
                    if seen_same || self.is_pinned_other(st.id, anchor_id) {
                        continue;
                    }
                    listed.push((name.clone(), st.id));
                }
                // Renamed or compressed since the listing, or not a regular file
                // (never followed): not a generation that can be read.
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::InvalidInput
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        let base = match dir.stat_id(&self.file_name) {
            Ok(id) => Some(id),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        if base == Some(anchor_id) {
            return Ok((
                Successors {
                    listed: Vec::new(),
                    anchor_unlinked,
                    anchor_rotated_name,
                },
                present_rotated,
            ));
        }
        let mut after = match listed.iter().position(|(_, id)| *id == anchor_id) {
            Some(i) => listed.split_off(i + 1),
            // Pruned or compressed, which retention does oldest first: every plain
            // rotated file still present is newer.
            None if anchor_unlinked => listed,
            None => Vec::new(),
        };
        if let Some(id) = base {
            after.push((self.file_name.clone(), id));
        }
        Ok((
            Successors {
                listed: after,
                anchor_unlinked,
                anchor_rotated_name,
            },
            present_rotated,
        ))
    }

    /// List the successors of the anchor generation, open each, and accept the result
    /// only if every opened descriptor is the inode that was listed and a second listing
    /// taken afterwards agrees with the first (successors and the anchor's link state,
    /// each sampled by its own listing). `None`: the directory is gone or kept changing.
    ///
    /// `first_only` keeps just the immediate successor (all a running attempt needs);
    /// otherwise the newest [`MAX_FINAL_GENERATIONS`] are kept.
    fn resolve_successors(
        &mut self,
        anchor: Anchor,
        first_only: bool,
    ) -> io::Result<Option<Vec<OpenedGeneration>>> {
        for _ in 0..GENERATION_RESOLVE_ATTEMPTS {
            let dir = match ConfinedLogDir::open(self.root_fd.as_fd(), &self.rel_dirs) {
                Ok(dir) => dir,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            #[cfg(test)]
            self.hook(TestPoint::BeforeListing);
            let (first_raw, _) = self.list_successors(&dir, anchor)?;
            let first = first_raw.bounded(first_only);
            #[cfg(test)]
            self.hook(TestPoint::BeforeOpenNext);
            let mut opened = Vec::with_capacity(first.listed.len());
            for (name, id) in &first.listed {
                match dir.open_file(name) {
                    Ok(file) => {
                        let meta = file.metadata()?;
                        if (meta.dev(), meta.ino()) != *id {
                            break;
                        }
                        let rotated_name = (name != &self.file_name).then(|| name.clone());
                        opened.push((file, *id, rotated_name));
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                    Err(e) => return Err(e),
                }
            }
            #[cfg(test)]
            self.hook(TestPoint::AfterOpenNext);
            if opened.len() == first.listed.len() {
                let (second_raw, present_rotated) = self.list_successors(&dir, anchor)?;
                if second_raw.bounded(first_only) == first {
                    self.seen_rotated.retain_present(&present_rotated);
                    if let Some(rot_name) = first.anchor_rotated_name {
                        match (anchor, self.next.as_deref_mut()) {
                            (Anchor::Next, Some(next)) => next.rotated_name = Some(rot_name),
                            _ => self.cur.rotated_name = Some(rot_name),
                        }
                    }
                    return Ok(Some(opened));
                }
            }
        }
        Ok(None)
    }

    /// Enter the `Final` state: record, once, the generations the ended attempt left on
    /// disk and how long each is.
    ///
    /// Propagates directory listing errors (including `scan_truncated` and directory read
    /// I/O failures) so truncated scans never masquerade as a clean EOF. When the log
    /// directory was removed or replaced by an unsafe symlink/non-directory during teardown
    /// (`NotFound` / `InvalidInput`), refuses the unsafe path and drains what is already pinned.
    fn snapshot_final_generations(&mut self) -> io::Result<()> {
        if self.next.is_some()
            && stat_confined_log_id(self.root_fd.as_fd(), &self.rel_dirs, &self.file_name)
                .is_ok_and(|id| id == self.cur.id)
        {
            // The rotation that pinned `next` was rolled back.
            self.next = None;
        }
        let anchor = if self.next.is_some() {
            Anchor::Next
        } else {
            Anchor::Cur
        };
        let successors = match self.resolve_successors(anchor, false) {
            Ok(s) => s.unwrap_or_default(),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidInput
                ) =>
            {
                Vec::new()
            }
            Err(e) => return Err(e),
        };
        let mut chain: VecDeque<Generation> = VecDeque::with_capacity(successors.len() + 1);
        if let Some(next) = self.next.take() {
            chain.push_back(*next);
        }
        for (file, id, rotated_name) in successors {
            if id == self.cur.id || chain.iter().any(|g| g.id == id) {
                continue;
            }
            match self.prev.take() {
                // Rolled back onto the generation read before `cur`: resume its cursor.
                Some(mut prev) if prev.id == id => {
                    if rotated_name.is_some() {
                        prev.rotated_name = rotated_name;
                    }
                    chain.push_back(*prev);
                }
                prev => {
                    self.prev = prev;
                    chain.push_back(Generation::fresh(file, id, rotated_name));
                }
            }
        }
        while chain.len() > MAX_FINAL_GENERATIONS {
            // Keep the newest: they hold the attempt's last lines.
            chain.pop_front();
        }
        self.prev = None;
        for generation in chain.iter_mut().chain(core::iter::once(&mut self.cur)) {
            generation.end = Some(
                generation
                    .file
                    .metadata()
                    .map_or(generation.pos, |meta| meta.len()),
            );
        }
        self.final_chain = Some(chain);
        Ok(())
    }

    /// Split `slice` at every `\n` (each part keeps its `\n`) and hand the parts, then
    /// any unterminated tail, to the line state machine in order.
    fn consume_bytes(&mut self, slice: &[u8], out: &mut Vec<LogicalLine>) {
        let mut rest = slice;
        while let Some(nl) = find_newline(rest) {
            let Some((part, after)) = rest.split_at_checked(nl.saturating_add(1)) else {
                break;
            };
            self.consume_line_end(part, out);
            rest = after;
        }
        if !rest.is_empty() {
            self.consume_line_fragment(rest, out);
        }
    }

    fn consume_line_end(&mut self, part: &[u8], out: &mut Vec<LogicalLine>) {
        if let Some(ov) = self.raw_overflow.take() {
            let line_no_nl = part.strip_suffix(b"\n").unwrap_or(part);
            if line_no_nl.is_empty() {
                // Exact CRLF pair split across the spill boundary (`...\r` | `\n`):
                // discard the held-back `\r` so normalization matches a single buffer!
                self.pending_cr = false;
                self.emit_overflow_chunk(&ov, &[], true, out);
            } else {
                if self.pending_cr {
                    // Held-back `\r` was followed by a non-`\n` payload byte: emit it!
                    self.pending_cr = false;
                    self.emit_overflow_chunk(&ov, b"\r", false, out);
                }
                let line = line_no_nl.strip_suffix(b"\r").unwrap_or(line_no_nl);
                self.emit_overflow_chunk(&ov, line, true, out);
            }
            return;
        }
        if self.raw_buf.is_empty() {
            self.assembler.push_line(part, out);
            return;
        }
        let cap = self.assembler.max_line_bytes;
        // Strip the physical `\n` (and optional single preceding `\r` of `\r\n`) BEFORE
        // checking spill boundaries so any interior `\r` at `cap - 1` is preserved verbatim.
        let part_no_nl = part.strip_suffix(b"\n").unwrap_or(part);
        let part_clean = if part_no_nl.is_empty() {
            if self.raw_buf.last() == Some(&b'\r') {
                self.raw_buf.pop();
            }
            part_no_nl
        } else {
            part_no_nl.strip_suffix(b"\r").unwrap_or(part_no_nl)
        };
        if self.raw_buf.len().saturating_add(part_clean.len()) <= cap {
            self.raw_buf.extend_from_slice(part_clean);
            self.assembler.push_line_inner(&self.raw_buf, false, out);
            self.raw_buf.clear();
            return;
        }
        // Oversized physical line finishing with `\n`: spill prefix cleanly without losing
        // interior `\r` or tail bytes.
        let room = cap.saturating_sub(self.raw_buf.len());
        let (head, rest) = part_clean
            .split_at_checked(room)
            .unwrap_or((part_clean, &[]));
        self.raw_buf.extend_from_slice(head);
        let ov = self.spill_raw_buf(out);
        self.emit_overflow_chunk(&ov, rest, true, out);
    }

    fn consume_line_fragment(&mut self, mut frag: &[u8], out: &mut Vec<LogicalLine>) {
        let cap = self.assembler.max_line_bytes;
        while !frag.is_empty() {
            if let Some(ov) = self.raw_overflow.clone() {
                if self.pending_cr {
                    // `frag` is non-empty and contains no `\n`, so the held-back `\r` is
                    // followed by a non-`\n` payload byte and must be preserved verbatim.
                    self.pending_cr = false;
                    self.emit_overflow_chunk(&ov, b"\r", false, out);
                }
                let take = frag.len().min(cap);
                let (head, tail) = frag.split_at_checked(take).unwrap_or((frag, &[]));
                if tail.is_empty() && head.last() == Some(&b'\r') {
                    self.pending_cr = true;
                    let prefix = head.get(..head.len().saturating_sub(1)).unwrap_or_default();
                    if !prefix.is_empty() {
                        self.emit_overflow_chunk(&ov, prefix, false, out);
                    }
                } else {
                    self.emit_overflow_chunk(&ov, head, false, out);
                }
                frag = tail;
                continue;
            }
            let room = cap.saturating_sub(self.raw_buf.len());
            let take = frag.len().min(room);
            let (head, tail) = frag.split_at_checked(take).unwrap_or((frag, &[]));
            self.raw_buf.extend_from_slice(head);
            frag = tail;
            if self.raw_buf.len() >= cap {
                if self.raw_buf.last() == Some(&b'\r') {
                    self.raw_buf.pop();
                    self.pending_cr = true;
                }
                let ov = self.spill_raw_buf(out);
                self.raw_overflow = Some(ov);
            }
        }
    }

    fn spill_raw_buf(&mut self, out: &mut Vec<LogicalLine>) -> PhysicalOverflow {
        let buf = core::mem::take(&mut self.raw_buf);
        // Interior spill fragment (NOT terminated by `\n`): never strip a trailing `\r`!
        if let Some(rec) = parse_cri_line_bytes_inner(&buf, false) {
            let ov = PhysicalOverflow::Cri {
                stream: rec.stream,
                tag: rec.tag,
                timestamp: rec.timestamp,
                raw_timestamp: rec.raw_timestamp.to_owned(),
            };
            // Feed the already-buffered prefix as a Partial so the rest of this physical
            // line seamlessly continues the same logical line.
            self.assembler.push_cri(
                CriRecordBytes {
                    timestamp: rec.timestamp,
                    raw_timestamp: rec.raw_timestamp,
                    stream: rec.stream,
                    tag: CriTag::Partial,
                    message: rec.message,
                },
                out,
            );
            ov
        } else {
            self.assembler.push_plain(&buf, true, false, out);
            PhysicalOverflow::Plain
        }
    }

    fn emit_overflow_chunk(
        &mut self,
        ov: &PhysicalOverflow,
        bytes: &[u8],
        finish_physical: bool,
        out: &mut Vec<LogicalLine>,
    ) {
        match ov {
            PhysicalOverflow::Cri {
                stream,
                tag,
                timestamp,
                raw_timestamp,
            } => {
                let eff_tag = if finish_physical {
                    *tag
                } else {
                    CriTag::Partial
                };
                self.assembler.push_cri(
                    CriRecordBytes {
                        timestamp: *timestamp,
                        raw_timestamp: raw_timestamp.as_str(),
                        stream: *stream,
                        tag: eff_tag,
                        message: bytes,
                    },
                    out,
                );
            }
            PhysicalOverflow::Plain => {
                self.assembler
                    .push_plain(bytes, false, finish_physical, out);
            }
        }
    }

    fn flush_raw_buf(&mut self, out: &mut Vec<LogicalLine>) {
        if let Some(ov) = self.raw_overflow.take() {
            if self.pending_cr {
                self.pending_cr = false;
                self.emit_overflow_chunk(&ov, b"\r", true, out);
            } else {
                self.emit_overflow_chunk(&ov, &[], true, out);
            }
        }
        self.pending_cr = false;
        if !self.raw_buf.is_empty() {
            let buf = core::mem::take(&mut self.raw_buf);
            // EOF without `\n`: preserve any trailing `\r` in payload.
            self.assembler.push_line_inner(&buf, false, out);
        }
    }

    fn flush_remaining(&mut self, out: &mut Vec<LogicalLine>) {
        self.flush_raw_buf(out);
        self.assembler.flush_partials(out);
    }

    fn passes_cutoff(&self, line: &LogicalLine) -> bool {
        match (self.cutoff, &line.timestamp) {
            (Some(cutoff), Some((ts, _))) => *ts >= cutoff,
            _ => true,
        }
    }

    /// Format and publish `lines` (drained, in order), consuming each line so its payload
    /// buffer can become the chunk itself ([`LogicalLine::into_bytes`]).
    fn emit_lines(&mut self, lines: &mut Vec<LogicalLine>, chunks: &mut Vec<Bytes>) {
        for line in lines.drain(..) {
            if self.done {
                break;
            }
            if !self.passes_cutoff(&line) {
                continue;
            }
            let formatted = line.into_bytes(self.opts.timestamps);
            self.push_limited(formatted, chunks);
        }
    }

    fn push_limited(&mut self, chunk: Bytes, out: &mut Vec<Bytes>) {
        match self.remaining_bytes {
            None => out.push(chunk),
            Some(0) => {
                self.done = true;
            }
            Some(rem) => {
                if chunk.len() <= rem {
                    let next = rem - chunk.len();
                    self.remaining_bytes = Some(next);
                    out.push(chunk);
                    if next == 0 {
                        self.done = true;
                    }
                } else {
                    out.push(Bytes::copy_from_slice(chunk.get(..rem).unwrap_or_default()));
                    self.remaining_bytes = Some(0);
                    self.done = true;
                }
            }
        }
    }
}

fn pread_exact_up_to(file: &File, buf: &mut [u8], mut offset: u64) -> io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        let Some(dst) = buf.get_mut(total..) else {
            break;
        };
        match rustix::io::pread(file, dst, offset) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n);
                offset = offset.saturating_add(u64::try_from(n).unwrap_or(0));
            }
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(io::Error::from(e)),
        }
    }
    Ok(total)
}

/// Resolve the container's log target and open it, **bound to the attempt the backend
/// names**.
///
/// The backend says which attempt is current ([`StreamingBackend::log_target`]); the
/// file opened is that attempt's `<attempt>.log` and no other. Two windows exist in
/// which that file is absent although the attempt is the current one: a rotation
/// renamed it away and the runtime has not reopened it yet, and a restarted container
/// has not created it yet. In both, the newest file on disk belongs to an earlier
/// attempt. They are waited out (the target is resolved again every
/// [`OPEN_LOG_RETRY_DELAY`], at most [`OPEN_LOG_RETRIES`] times) and then answered
/// with `404`; another attempt's log is never served instead.
///
/// The opened descriptor is what the stream reads from then on. Right after the open
/// the target is resolved once more: if the backend now names another attempt or pod
/// directory (the container restarted in between), the descriptor is dropped and the
/// open starts over on the new target, so a stream never begins on an attempt that
/// was already replaced when it was opened.
async fn open_bound_to_attempt(
    backend: &Arc<dyn StreamingBackend>,
    target: &ContainerRef,
    opts: &LogOptions,
    now: Timestamp,
    max_tail_bytes: usize,
) -> Result<(LogFollower, Vec<Bytes>), BackendError> {
    let previous = opts.previous;
    let mut retries = 0u8;
    loop {
        // Resolve runtime state asynchronously BEFORE dispatching blocking filesystem
        // work so async runtimes never call `block_on` on Tokio's blocking pool.
        let opened = match Arc::clone(backend)
            .resolve_log_target(target.clone(), previous)
            .await
        {
            Err(e) => Err(e),
            Ok(confined) => {
                let (dirs, file_name) = (confined.dirs.clone(), confined.file_name.clone());
                let opts_clone = opts.clone();
                let res = tokio::task::spawn_blocking(move || {
                    LogFollower::open_for_stream(confined, opts_clone, now, max_tail_bytes)
                })
                .await
                .map_err(|e| BackendError::internal(format!("log open task failed: {e}")))?;
                match res {
                    Ok(opened) if !previous => {
                        match Arc::clone(backend)
                            .resolve_log_target(target.clone(), false)
                            .await
                        {
                            Ok(current)
                                if current.dirs != dirs || current.file_name != file_name =>
                            {
                                Err(BackendError::missing_log_file(format!(
                                    "container {:?} was restarted while its log was opened",
                                    target.container
                                )))
                            }
                            // Same attempt, or no answer right now (e.g. its rotation just began):
                            // the descriptor in hand is the attempt that was named.
                            _ => Ok(opened),
                        }
                    }
                    other => other,
                }
            }
        };
        match opened {
            Err(e) if !previous && e.is_missing_log_file_only() && retries < OPEN_LOG_RETRIES => {
                retries += 1;
                tokio::time::sleep(OPEN_LOG_RETRY_DELAY).await;
            }
            other => return other,
        }
    }
}

/// Only send a complete first batch through the one-shot response path if
/// it is already small. Stop counting as soon as the limit is crossed.
fn small_batch(done: bool, chunks: &[Bytes]) -> bool {
    done && chunks
        .iter()
        .try_fold(8192usize, |left, chunk| left.checked_sub(chunk.len()))
        .is_some()
}

/// Prepare a bounded log stream and its driver future (for tracked server spawning).
///
/// The confined target lookup and initial `openat(O_NOFOLLOW)` happen *before* returning
/// so missing containers, symlink escapes, FIFOs, or missing previous logs produce `404`
/// / `400` instead of a truncated `200`. The open is bound to the container attempt the
/// backend names (see [`open_bound_to_attempt`]).
pub(crate) async fn prepare_log_stream(
    backend: Arc<dyn StreamingBackend>,
    target: ContainerRef,
    opts: LogOptions,
    max_tail_bytes: usize,
    poll_interval: Duration,
    mut shutdown: watch::Receiver<bool>,
    permits: (Option<OwnedSemaphorePermit>, Option<OwnedSemaphorePermit>),
) -> Result<
    (
        mpsc::Receiver<io::Result<Bytes>>,
        oneshot::Receiver<bool>,
        Pin<Box<dyn Future<Output = ()> + Send>>,
    ),
    BackendError,
> {
    let now = Timestamp::now();
    let (follower, initial_chunks) =
        open_bound_to_attempt(&backend, &target, &opts, now, max_tail_bytes).await?;

    // Publish EOF knowledge before sending the first line. The compressor can
    // keep a known-complete batch without waiting for another filesystem poll.
    let (first, complete) = oneshot::channel();
    let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAP);
    let (stream_permit, tail_permit) = permits;
    let driver: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
        let _permit = stream_permit;
        let mut first = if initial_chunks.is_empty() && !follower.done {
            Some(first)
        } else {
            let _sent = first.send(small_batch(follower.done, &initial_chunks));
            None
        };
        if !send_chunks(&tx, initial_chunks).await {
            return;
        }
        drop(tail_permit);
        let mut follower = follower;
        if follower.done {
            return;
        }
        let mut liveness = FollowLiveness::new();
        loop {
            if tx.is_closed() || *shutdown.borrow() {
                break;
            }
            let joined = tokio::task::spawn_blocking(move || {
                let batch = follower.poll_batch();
                (follower, batch)
            })
            .await;
            let batch = match joined {
                Ok((next_follower, Ok(batch))) => {
                    follower = next_follower;
                    batch
                }
                Ok((_, Err(err))) => {
                    drop(tx.send(Err(err)).await);
                    break;
                }
                Err(err) => {
                    drop(
                        tx.send(Err(io::Error::other(format!(
                            "log poll task failed: {err}"
                        ))))
                        .await,
                    );
                    break;
                }
            };
            if let Some(first) = first.take() {
                let _sent = first.send(small_batch(batch.done, &batch.chunks));
            }
            if !send_chunks(&tx, batch.chunks).await || batch.done {
                break;
            }
            if batch.wait_for_more {
                match liveness.probe(&backend, &target, &follower).await {
                    LivenessOutcome::Ended => {
                        // The followed instance ended (same attempt terminated & drained,
                        // superseded by a newer attempt / recreated pod, or gone). Run the
                        // final drain snapshot.
                        follower.stop_following();
                        continue;
                    }
                    LivenessOutcome::ExitedDrainUnknown => {
                        let first_time = !follower.exited_drain_unknown;
                        follower.mark_exited_drain_unknown();
                        if first_time {
                            // Immediately re-poll so `live_eof` checks writer completion
                            // without waiting another poll interval.
                            continue;
                        }
                    }
                    LivenessOutcome::Active => {}
                }
                tokio::select! {
                    () = tx.closed() => break,
                    _ = shutdown.changed() => break,
                    () = tokio::time::sleep(poll_interval) => {}
                }
            }
        }
    });
    Ok((rx, complete, driver))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LivenessOutcome {
    Active,
    ExitedDrainUnknown,
    Ended,
}

/// Tracks whether a caught-up `follow=true` stream still follows an active/draining
/// container attempt (see [`CONTAINER_STATE_CHECK_PERIOD`]).
struct FollowLiveness {
    last_check: tokio::time::Instant,
    misses: u8,
}

impl FollowLiveness {
    fn new() -> Self {
        Self {
            last_check: tokio::time::Instant::now(),
            misses: 0,
        }
    }

    /// Whether the followed attempt is still active, exited with unknown drain state
    /// (protocol v1 peer), or ended & drained (same attempt `Terminated`, newer attempt /
    /// recreated pod, or repeated `Gone`). Rate-limited to one backend probe per
    /// [`CONTAINER_STATE_CHECK_PERIOD`].
    async fn probe(
        &mut self,
        backend: &Arc<dyn StreamingBackend>,
        target: &ContainerRef,
        follower: &LogFollower,
    ) -> LivenessOutcome {
        if self.last_check.elapsed() < CONTAINER_STATE_CHECK_PERIOD {
            return LivenessOutcome::Active;
        }
        self.last_check = tokio::time::Instant::now();
        let resolved = Arc::clone(backend)
            .resolve_followed_status(
                target.clone(),
                follower.rel_dirs.clone(),
                follower.file_name.clone(),
            )
            .await;
        match resolved {
            Ok(ContainerLogStatus::Active(current)) => {
                self.misses = 0;
                if follower.attempt_ended(&current) {
                    LivenessOutcome::Ended
                } else if follower.same_attempt_exited_drain_unknown(&current) {
                    LivenessOutcome::ExitedDrainUnknown
                } else {
                    LivenessOutcome::Active
                }
            }
            Ok(ContainerLogStatus::Rotating) => {
                // Container directory still exists; only the numeric log file is absent
                // during a slow rotation gap. Never treat this as container exit.
                self.misses = 0;
                LivenessOutcome::Active
            }
            Ok(ContainerLogStatus::Gone) => {
                self.misses = self.misses.saturating_add(1);
                if self.misses >= CONTAINER_GONE_AFTER_MISSES {
                    LivenessOutcome::Ended
                } else {
                    LivenessOutcome::Active
                }
            }
            // Transient resolution failures never end a healthy stream.
            Err(_) => LivenessOutcome::Active,
        }
    }
}

/// Open the container's log file and return a bounded byte stream for the HTTP response.
///
/// The path lookup and initial confined `openat(O_NOFOLLOW)` happen *before* returning so
/// missing containers or previous logs produce `404` / `400` instead of a truncated `200`.
///
/// # Errors
/// [`BackendError`] when the log file cannot be located or opened.
pub async fn stream_logs(
    backend: Arc<dyn StreamingBackend>,
    target: ContainerRef,
    opts: LogOptions,
    poll_interval: Duration,
    shutdown: watch::Receiver<bool>,
    permit: Option<OwnedSemaphorePermit>,
) -> Result<mpsc::Receiver<io::Result<Bytes>>, BackendError> {
    let (rx, _complete, driver) = prepare_log_stream(
        backend,
        target,
        opts,
        DEFAULT_MAX_TAIL_BYTES,
        poll_interval,
        shutdown,
        (permit, None),
    )
    .await?;
    tokio::spawn(driver);
    Ok(rx)
}

async fn send_chunks(tx: &mpsc::Sender<io::Result<Bytes>>, chunks: Vec<Bytes>) -> bool {
    for chunk in chunks {
        if tx.send(Ok(chunk)).await.is_err() {
            return false;
        }
    }
    true
}

/// Convenience helper for reading an entire confined log target synchronously under
/// `opts` (useful in tests and diagnostics).
///
/// # Errors
/// Filesystem errors while opening or reading `target`.
pub fn read_log_snapshot(
    target: ConfinedLogTarget,
    mut opts: LogOptions,
    now: Timestamp,
) -> io::Result<Vec<u8>> {
    opts.follow = false;
    let (mut follower, initial) = LogFollower::open_confined(target, opts, now)?;
    let mut out = Vec::new();
    for c in initial {
        out.extend_from_slice(&c);
    }
    loop {
        let batch = follower.poll_batch()?;
        for c in batch.chunks {
            out.extend_from_slice(&c);
        }
        if batch.done {
            break;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::backend::open_confined_log_file;

    #[test]
    fn superseded_only_by_newer_attempt_or_other_pod_dir() {
        let dir = tempfile::tempdir().unwrap();
        let cdir = dir.path().join("ns_web_abc-1").join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        std::fs::write(cdir.join("1.log"), b"").unwrap();
        let cri = |pod_dir: &str, file: &str| {
            ConfinedLogTarget::cri(
                dir.path().to_path_buf(),
                pod_dir.into(),
                "app".into(),
                file.into(),
            )
            .unwrap()
        };
        let opts = LogOptions {
            follow: true,
            ..LogOptions::default()
        };
        let (mut follower, _) =
            LogFollower::open_confined(cri("ns_web_abc-1", "1.log"), opts, Timestamp::now())
                .unwrap();
        assert!(!follower.superseded_by(&cri("ns_web_abc-1", "1.log")));
        // Older attempt (transient mid-rotation discovery) is never positive evidence.
        assert!(!follower.superseded_by(&cri("ns_web_abc-1", "0.log")));
        assert!(!follower.attempt_ended(
            &cri("ns_web_abc-1", "0.log").with_attempt_state(crate::AttemptState::Terminated)
        ));
        assert!(!follower.attempt_ended(&cri("ns_web_abc-1", "1.log")));
        assert!(follower.attempt_ended(
            &cri("ns_web_abc-1", "1.log").with_attempt_state(crate::AttemptState::Terminated)
        ));
        assert!(follower.superseded_by(&cri("ns_web_abc-1", "2.log")));
        assert!(follower.superseded_by(&cri("ns_web_abc-2", "1.log")));

        // After `stop_following` the stream drains to EOF and finishes like non-follow.
        std::fs::write(cdir.join("1.log"), b"2026-01-01T00:00:00Z stdout P tail-\n").unwrap();
        follower.stop_following();
        let batch = follower.poll_batch().unwrap();
        assert!(batch.done && !batch.wait_for_more);
        assert_eq!(batch.chunks.concat(), b"tail-");
    }

    #[test]
    fn previous_follow_tail_lines_includes_trailing_partial_record() {
        let dir = tempfile::tempdir().unwrap();
        let cdir = dir.path().join("ns_job_abc-1").join("app");
        std::fs::create_dir_all(&cdir).unwrap();

        // Plain trailing partial line without trailing `\n` (`first\n` + `last`).
        std::fs::write(cdir.join("0.log"), b"first\nlast").unwrap();
        let target = ConfinedLogTarget::cri(
            dir.path().to_path_buf(),
            "ns_job_abc-1".into(),
            "app".into(),
            "0.log".into(),
        )
        .unwrap()
        .with_attempt_state(crate::backend::AttemptState::Terminated);
        let opts = LogOptions {
            previous: true,
            follow: true,
            tail_lines: Some(1),
            ..LogOptions::default()
        };
        let (mut follower, initial) =
            LogFollower::open_confined(target.clone(), opts.clone(), Timestamp::now()).unwrap();
        let mut out = initial.concat();
        let batch = follower.poll_batch().unwrap();
        assert!(batch.done && !batch.wait_for_more);
        out.extend_from_slice(&batch.chunks.concat());
        assert_eq!(out, b"last\n");

        // CRI partial (`P`) trailing record without closing `F`.
        std::fs::write(
            cdir.join("0.log"),
            concat!(
                "2026-01-01T00:00:01Z stdout F first\n",
                "2026-01-01T00:00:02Z stdout P last\n",
            ),
        )
        .unwrap();
        let (mut follower, initial) =
            LogFollower::open_confined(target, opts, Timestamp::now()).unwrap();
        let mut out = initial.concat();
        let batch = follower.poll_batch().unwrap();
        assert!(batch.done && !batch.wait_for_more);
        out.extend_from_slice(&batch.chunks.concat());
        // The unterminated partial is the last line, payload as written.
        assert_eq!(out, b"last");
    }

    #[test]
    fn rfc3339_parsing() {
        let z = Timestamp::parse_rfc3339("1970-01-01T00:00:00Z").unwrap();
        assert_eq!(
            z,
            Timestamp {
                secs: 0,
                nanos: 0,
                offset_minutes: 0
            }
        );
        assert_eq!(z.offset_minutes, 0);
        let nano = Timestamp::parse_rfc3339("2026-03-01T12:34:56.123456789Z").unwrap();
        let off = Timestamp::parse_rfc3339("2026-03-01T14:34:56.123456789+02:00").unwrap();
        let neg = Timestamp::parse_rfc3339("2026-03-01T07:04:56.123456789-05:30").unwrap();
        assert_eq!(nano, off);
        assert_eq!(nano, neg);
        assert_eq!(off.offset_minutes, 120);
        assert_eq!(neg.offset_minutes, -330);
        assert!(neg >= nano && nano >= neg);
        let leap = Timestamp::parse_rfc3339("2024-02-29T23:59:59.5Z").unwrap();
        assert_eq!(leap.nanos, 500_000_000);
        assert!(Timestamp::parse_rfc3339("2025-02-29T00:00:00Z").is_none());
        assert!(Timestamp::parse_rfc3339("not-a-time").is_none());
    }

    #[test]
    fn cri_partial_reassembly_and_plain_fallback() {
        let mut asm = CriAssembler::default();
        let mut out = Vec::new();
        asm.push_line(b"2026-01-01T00:00:01.000000000Z stdout P hel\n", &mut out);
        assert!(out.is_empty());
        asm.push_line(
            b"2026-01-01T00:00:01.500000000Z stderr F err line\n",
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload, b"err line");
        asm.push_line(
            b"2026-01-01T00:00:02.000000000Z stdout F lo world\n",
            &mut out,
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].payload, b"hello world");
        assert_eq!(
            out[1].timestamp.as_ref().unwrap().1,
            "2026-01-01T00:00:01.000000000Z",
            "partial sequence retains first fragment timestamp"
        );
        asm.push_line(b"plain text without cri header\n", &mut out);
        assert_eq!(out.len(), 3);
        assert!(out[2].timestamp.is_none());
        assert_eq!(out[2].payload, b"plain text without cri header");
    }

    /// The follower's assembler emits exactly the public assembler's lines (parsed
    /// timestamp, payload, prefix and newline flags, order), only without the raw token.
    #[test]
    fn follower_assembler_matches_public_assembler_without_raw_tokens() {
        let mut long = b"2026-01-01T00:00:03+05:30 stdout F ".to_vec();
        long.extend(std::iter::repeat_n(b'z', 40));
        long.push(b'\n');
        let physical: [&[u8]; 9] = [
            b"2026-01-01T00:00:01.000000000Z stdout P hel\n",
            b"2026-01-01T00:00:01.5Z stderr F err line\n",
            b"2026-01-01T00:00:02.000000000Z stdout F lo world\n",
            b"2026-01-01T00:00:02.1Z stderr P 0123456789abcdefghij\n",
            b"2026-01-01T00:00:02.2Z stderr P klmnopqrstuvwxyz\n",
            b"2026-01-01T00:00:02.3Z stderr F !\n",
            b"plain text without cri header\n",
            &long,
            b"2026-01-01T00:00:04Z stdout P dangling\n",
        ];
        let mut public = CriAssembler::with_max_line_bytes(16);
        let mut follower = CriAssembler::for_follower(false);
        follower.max_line_bytes = 16;
        let (mut a, mut b) = (Vec::new(), Vec::new());
        for line in physical {
            public.push_line(line, &mut a);
            follower.push_line(line, &mut b);
        }
        public.flush_partials(&mut a);
        follower.flush_partials(&mut b);
        assert_eq!(a.len(), b.len());
        assert!(a.len() > physical.len(), "the 16-byte cap split some lines");
        for (x, y) in a.iter().zip(&b) {
            assert_eq!(x.payload, y.payload);
            assert_eq!(x.emit_timestamp, y.emit_timestamp);
            assert_eq!(x.trailing_newline, y.trailing_newline);
            assert_eq!(
                x.timestamp.as_ref().map(|(t, _)| *t),
                y.timestamp.as_ref().map(|(t, _)| *t)
            );
            if let Some((_, raw)) = &y.timestamp {
                assert!(raw.is_empty());
            }
            for include in [false, true] {
                assert_eq!(x.format_bytes(include), y.format_bytes(include));
            }
        }
    }

    #[test]
    fn timestamped_follower_reuses_whole_records_and_matches_public_format() {
        let mut public = CriAssembler::with_max_line_bytes(8);
        let mut follower = CriAssembler::for_follower(true);
        follower.max_line_bytes = 8;
        let mut expected = Vec::new();
        let mut actual = Vec::new();
        for raw in [
            &b"2026-01-02T03:04:05Z stdout F abcdefgh\n"[..],
            b"2026-01-02T03:04:06.1+05:30 stderr F \n",
            b"2026-01-02T03:04:07Z stdout P part\n",
            b"2026-01-02T03:04:08Z stderr F \xff\r\n",
            b"2026-01-02T03:04:09Z stdout F end\n",
            b"2026-01-02T03:04:10Z stdout F oversized\n",
            b"plain\n",
        ] {
            public.push_line(raw, &mut expected);
            follower.push_line(raw, &mut actual);
        }
        assert_eq!(actual.len(), expected.len());
        for (i, (line, reference)) in actual.into_iter().zip(expected).enumerate() {
            let ptr = line.payload.as_ptr();
            let bytes = line.into_bytes(true);
            assert_eq!(bytes, reference.format_bytes(true));
            if i < 3 {
                assert_eq!(bytes.as_ptr(), ptr, "whole record {i} was copied");
            }
        }
    }

    /// `into_bytes` is byte-identical to `format_bytes` for every line shape, and hands
    /// the payload allocation on (no copy) exactly when no prefix is due and the
    /// capacity is the chunk length.
    #[test]
    fn into_bytes_matches_format_bytes_and_reuses_exact_payloads() {
        let ts = Timestamp::parse_rfc3339("2026-12-07T15:30:01.123456789+05:30").unwrap();
        let shapes = [
            (false, false, false),
            (false, true, true),
            (true, true, true),
            (true, true, false),
            (true, false, true),
            (true, false, false),
        ];
        for len in [0usize, 1, 7, 8, 9, 200] {
            for cap in [len, len + 1, len + 2, len + 64] {
                for (stamped, emit_timestamp, trailing_newline) in shapes {
                    for include in [false, true] {
                        let mut payload = Vec::with_capacity(cap);
                        payload.extend((0..len).map(|i| u8::try_from(i % 251).unwrap()));
                        let line = LogicalLine {
                            timestamp: stamped.then_some((ts, String::new())),
                            payload,
                            emit_timestamp,
                            trailing_newline,
                        };
                        let want = line.format_bytes(include);
                        let ptr = line.payload.as_ptr();
                        let handed_on = !(include && emit_timestamp && stamped)
                            && line.payload.capacity() > 0
                            && line.payload.capacity() == len + usize::from(trailing_newline);
                        let got = line.into_bytes(include);
                        assert_eq!(got, want, "len {len} cap {cap} include {include}");
                        if handed_on {
                            assert_eq!(got.as_ptr(), ptr, "len {len} cap {cap}: no copy");
                        }
                    }
                }
            }
        }
        // `push_cri` gives a whole CRI line exactly that hand-on shape.
        for len in [1usize, 30, MAX_LINE_BYTES] {
            assert_eq!(whole_line_buf(len, MAX_LINE_BYTES).capacity(), len + 1);
        }
        assert_eq!(whole_line_buf(0, MAX_LINE_BYTES).capacity(), 0);
        assert_eq!(
            whole_line_buf(MAX_LINE_BYTES + 1, MAX_LINE_BYTES).capacity(),
            0
        );
    }

    #[test]
    fn non_utf8_cri_payload_preserves_header_stripping_and_since_time() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("0.log");
        let mut raw = Vec::new();
        raw.extend_from_slice(b"2026-01-01T00:00:01.000000000Z stdout F ");
        raw.extend_from_slice(&[0xff, 0xfe, b'o', b'l', b'd', b'\n']);
        raw.extend_from_slice(b"2026-01-01T00:00:05.000000000Z stdout P ");
        raw.extend_from_slice(&[0x80, 0x81, b'p', b'1', b'\n']);
        raw.extend_from_slice(b"2026-01-01T00:00:05.500000000Z stdout F ");
        raw.extend_from_slice(&[b'p', b'2', 0xfe, 0xff, b'\n']);
        std::fs::write(&log_path, &raw).unwrap();

        let opts = LogOptions {
            since_time: Timestamp::parse_rfc3339("2026-01-01T00:00:03Z"),
            ..LogOptions::default()
        };
        let target =
            ConfinedLogTarget::new(dir.path().to_path_buf(), Vec::new(), "0.log".into()).unwrap();
        let got = read_log_snapshot(target, opts, Timestamp::now()).unwrap();
        assert_eq!(
            got,
            vec![0x80, 0x81, b'p', b'1', b'p', b'2', 0xfe, 0xff, b'\n']
        );
    }

    #[test]
    fn oversized_line_flushes_bounded_chunks_without_dropping_bytes() {
        let mut asm = CriAssembler::with_max_line_bytes(16);
        let mut out = Vec::new();
        asm.push_line(
            b"2026-01-01T00:00:01Z stdout P 0123456789abcdefXYZ\n",
            &mut out,
        );
        asm.push_line(b"2026-01-01T00:00:02Z stdout F !@#$%^&*()_+END\n", &mut out);
        let mut rendered = Vec::new();
        for chunk in &out {
            assert!(chunk.payload.len() <= 16);
            rendered.extend_from_slice(&chunk.format_bytes(true));
        }
        assert_eq!(
            rendered,
            b"2026-01-01T00:00:01.000000000Z 0123456789abcdefXYZ!@#$%^&*()_+END\n"
        );
    }

    #[test]
    fn timestamps_format_matches_upstream_rfc3339_nano_fixed() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("0.log");
        std::fs::write(
            &log_path,
            concat!(
                "2026-01-01T00:00:01Z stdout F zero-frac\n",
                "2026-01-01T00:00:02.5Z stdout F short-frac\n",
                "2024-02-29T23:59:59.000000042Z stdout F leap-day\n",
                "2026-03-01T14:34:56.123456+02:00 stdout F tz-offset-pos\n",
                "2026-03-01T07:04:56.5-05:30 stdout F tz-offset-neg\n",
                "2026-03-01T00:34:56.1+02:00 stdout F tz-date-rollover\n",
                "2026-03-01T12:34:56+00:00 stdout F tz-zero-offset\n",
                "2026-03-01T12:34:56.123456789Z stdout F full-nano\n",
            ),
        )
        .unwrap();
        let target =
            ConfinedLogTarget::new(dir.path().to_path_buf(), Vec::new(), "0.log".into()).unwrap();
        let opts = LogOptions {
            timestamps: true,
            ..LogOptions::default()
        };
        let got = read_log_snapshot(target.clone(), opts, Timestamp::now()).unwrap();
        assert_eq!(
            String::from_utf8(got).unwrap(),
            concat!(
                "2026-01-01T00:00:01.000000000Z zero-frac\n",
                "2026-01-01T00:00:02.500000000Z short-frac\n",
                "2024-02-29T23:59:59.000000042Z leap-day\n",
                "2026-03-01T14:34:56.123456000+02:00 tz-offset-pos\n",
                "2026-03-01T07:04:56.500000000-05:30 tz-offset-neg\n",
                "2026-03-01T00:34:56.100000000+02:00 tz-date-rollover\n",
                "2026-03-01T12:34:56.000000000Z tz-zero-offset\n",
                "2026-03-01T12:34:56.123456789Z full-nano\n",
            )
        );

        // Verify since_time filters by UTC instant even when offsets differ from UTC.
        // Cutoff 2026-03-01T12:34:56.123456Z matches +02:00 (same UTC instant), -05:30
        // (12:34:56.5Z), and full-nano (12:34:56.123456789Z), while excluding earlier
        // lines including tz-date-rollover (UTC 2026-02-28T22:34:56.1Z) and tz-zero-offset
        // (12:34:56.000000000Z).
        let since_opts = LogOptions {
            timestamps: true,
            since_time: Timestamp::parse_rfc3339("2026-03-01T12:34:56.123456Z"),
            ..LogOptions::default()
        };
        let filtered = read_log_snapshot(target, since_opts, Timestamp::now()).unwrap();
        assert_eq!(
            String::from_utf8(filtered).unwrap(),
            concat!(
                "2026-03-01T14:34:56.123456000+02:00 tz-offset-pos\n",
                "2026-03-01T07:04:56.500000000-05:30 tz-offset-neg\n",
                "2026-03-01T12:34:56.123456789Z full-nano\n",
            )
        );
    }

    /// `find_newline` agrees with a byte-by-byte `position` on every length and offset,
    /// over bytes chosen to stress the SWAR borrow logic (`\n` neighbours, `0x00`,
    /// `0x01`, `0x80`, `0x8a`, `0xff`). (`consume_bytes`, its caller, is covered
    /// end to end by the suite's `logs_read_path_output_bytes_golden`.)
    #[test]
    fn find_newline_matches_bytewise_position() {
        let alphabet = [
            b'\n', b'\n', 0x0b, 0x09, 0x00, 0x01, 0x80, 0x8a, 0xff, b'a', b'a', b'a',
        ];
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for len in 0..80usize {
            for _ in 0..200 {
                let density = next() % 6;
                let buf: Vec<u8> = (0..len)
                    .map(|_| {
                        let r = next();
                        if r % 8 < density {
                            alphabet[usize::try_from(r >> 8).unwrap() % alphabet.len()]
                        } else {
                            b'x'
                        }
                    })
                    .collect();
                for start in 0..=len.min(9) {
                    let hay = &buf[start..];
                    assert_eq!(
                        find_newline(hay),
                        hay.iter().position(|&b| b == b'\n'),
                        "{hay:?}"
                    );
                }
            }
        }
        // Every single-`\n` position in a long run, and none at all.
        for at in 0..64usize {
            let mut buf = vec![0x0bu8; 64];
            buf[at] = b'\n';
            assert_eq!(find_newline(&buf), Some(at));
        }
        assert_eq!(find_newline(&[0x0b; 64]), None);
    }

    /// The `write!`-based formatter `write_rfc3339_nano_fixed` used before its
    /// digit-by-digit fast path (kept verbatim as the reference).
    fn reference_rfc3339_nano_fixed(t: Timestamp) -> Vec<u8> {
        use std::io::Write as _;
        let mut out = Vec::new();
        let offset_minutes = t.offset_minutes.clamp(-1439, 1439);
        let local_secs = t.secs.saturating_add(i64::from(offset_minutes) * 60);
        let days = local_secs.div_euclid(86_400);
        let sod = u32::try_from(local_secs.rem_euclid(86_400)).unwrap_or(0);
        let (year, month, day) = civil_from_days(days);
        let hour = sod / 3600;
        let minute = (sod % 3600) / 60;
        let second = sod % 60;
        let nanos = t.nanos.min(999_999_999);
        if offset_minutes == 0 {
            drop(write!(
                out,
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z"
            ));
        } else {
            let sign = if offset_minutes > 0 { '+' } else { '-' };
            let abs_min = offset_minutes.unsigned_abs();
            let off_h = abs_min / 60;
            let off_m = abs_min % 60;
            drop(write!(
                out,
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}{sign}{off_h:02}:{off_m:02}"
            ));
        }
        out
    }

    /// The fast path is byte-identical to the `write!` reference across years 0..=9999
    /// and beyond (fallback), every offset (including out-of-range ones that clamp),
    /// and nanosecond edge values; output also appends to existing bytes.
    #[test]
    fn rfc3339_nano_fixed_fast_path_matches_write_reference() {
        // 0000-01-01T00:00:00Z and the last second of 9999.
        let (min4, max4) = (-62_167_219_200i64, 253_402_300_799i64);
        let mut secs: Vec<i64> = (0..20_000i64)
            .map(|i| min4 + i * ((max4 - min4) / 20_000) + i * 7919)
            .collect();
        secs.extend([
            min4 - 1,
            min4,
            min4 + 86_399,
            -1,
            0,
            1,
            951_782_400,
            1_796_637_600,
            max4,
            max4 + 1,
            i64::MIN,
            i64::MAX,
        ]);
        let offsets: Vec<i16> = (-1439..=1439i16)
            .step_by(37)
            .chain([
                0,
                1,
                -1,
                59,
                -60,
                330,
                -570,
                1439,
                -1439,
                1440,
                -1440,
                i16::MIN,
                i16::MAX,
            ])
            .collect();
        let nanos = [
            0u32,
            1,
            9,
            10,
            123_456_789,
            500_000_000,
            999_999_999,
            1_000_000_000,
            u32::MAX,
        ];
        let mut checked = 0usize;
        for (i, &s) in secs.iter().enumerate() {
            let offset_minutes = offsets[i % offsets.len()];
            let nano = nanos[i % nanos.len()];
            for offset_minutes in [offset_minutes, 0] {
                let t = Timestamp {
                    secs: s,
                    nanos: nano,
                    offset_minutes,
                };
                let mut got = b"prefix ".to_vec();
                t.write_rfc3339_nano_fixed(&mut got);
                let mut want = b"prefix ".to_vec();
                want.extend_from_slice(&reference_rfc3339_nano_fixed(t));
                assert_eq!(
                    String::from_utf8_lossy(&got),
                    String::from_utf8_lossy(&want),
                    "secs {s} nanos {nano} offset {offset_minutes}"
                );
                checked += 1;
            }
        }
        for &offset_minutes in &offsets {
            for &nano in &nanos {
                let t = Timestamp {
                    secs: 1_796_637_600,
                    nanos: nano,
                    offset_minutes,
                };
                let mut got = Vec::new();
                t.write_rfc3339_nano_fixed(&mut got);
                assert_eq!(got, reference_rfc3339_nano_fixed(t));
                checked += 1;
            }
        }
        assert!(checked > 40_000);
    }

    #[test]
    fn confined_open_rejects_symlinks_and_fifos() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret.txt");
        std::fs::write(&secret, b"TOP_SECRET\n").unwrap();

        let root = dir.path().join("pods");
        let cdir = root.join("default_p_1111").join("app");
        std::fs::create_dir_all(&cdir).unwrap();

        // 1. Leaf symlink escape rejected.
        std::os::unix::fs::symlink(&secret, cdir.join("0.log")).unwrap();
        let target = ConfinedLogTarget::cri(
            root.clone(),
            "default_p_1111".into(),
            "app".into(),
            "0.log".into(),
        )
        .unwrap();
        let err = LogFollower::open_confined(target, LogOptions::default(), Timestamp::now())
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // 2. Intermediate directory symlink rejected.
        let escaped_pod = root.join("default_sym_2222");
        std::os::unix::fs::symlink(dir.path(), &escaped_pod).unwrap();
        let target = ConfinedLogTarget::cri(
            root.clone(),
            "default_sym_2222".into(),
            "app".into(),
            "0.log".into(),
        )
        .unwrap();
        let err = LogFollower::open_confined(target, LogOptions::default(), Timestamp::now())
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // 3. FIFO rejected immediately without hanging (O_NONBLOCK + S_ISREG).
        let fifo_path = cdir.join("1.log");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo_path,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        let target =
            ConfinedLogTarget::cri(root, "default_p_1111".into(), "app".into(), "1.log".into())
                .unwrap();
        let err = LogFollower::open_confined(target, LogOptions::default(), Timestamp::now())
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn bounded_tail_budget_and_streaming_chunked_rotation_drain() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("pods");
        let cdir = root.join("default_big_3333").join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log_path = cdir.join("0.log");

        // Write 1000 lines (~40 KiB) and test tailLines=1000 with max_tail_bytes=200.
        let mut f = File::create(&log_path).unwrap();
        for i in 0..1000u32 {
            writeln!(
                f,
                "2026-01-01T00:00:01Z stdout F line-{i:04}-payload-0123456789"
            )
            .unwrap();
        }
        f.flush().unwrap();

        let target = ConfinedLogTarget::cri(
            root,
            "default_big_3333".into(),
            "app".into(),
            "0.log".into(),
        )
        .unwrap();
        let (mut follower, initial) = LogFollower::open_confined_with_budget(
            target,
            LogOptions {
                tail_lines: Some(1000),
                follow: true,
                ..LogOptions::default()
            },
            Timestamp::now(),
            200,
        )
        .unwrap();
        let init_bytes: usize = initial.iter().map(Bytes::len).sum();
        assert!(
            init_bytes <= 200,
            "tail output must obey max_tail_bytes budget (got {init_bytes})"
        );
        let init_text = String::from_utf8(initial.concat()).unwrap();
        assert!(
            init_text.contains("line-0999"),
            "keeps newest lines: {init_text}"
        );

        // Now test streaming chunked rotation drain: write >256 KiB to old inode after rename!
        let old_fd_path = cdir.join("0.log.rotated");
        std::fs::rename(&log_path, &old_fd_path).unwrap();
        let mut old_count = 0usize;
        for i in 0..4000u32 {
            writeln!(
                f,
                "2026-01-01T00:00:02Z stdout F rot-old-{i:04}-0123456789abcdefghijklmnopqrstuvwxyz0123456789"
            )
            .unwrap();
            old_count += 1;
        }
        f.flush().unwrap();
        drop(f);

        std::fs::write(
            &log_path,
            b"2026-01-01T00:00:03Z stdout F after-rotate-line\n",
        )
        .unwrap();

        let mut batches = 0usize;
        let mut max_batch_bytes = 0usize;
        let mut collected = String::new();
        // The poll that switches to the new `0.log` waits once before reading it (the
        // old writer may still be flushing), so "caught up" is two idle polls in a row.
        let mut idle = 0;
        while idle < 2 {
            let batch = follower.poll_batch().unwrap();
            let b_len: usize = batch.chunks.iter().map(Bytes::len).sum();
            if b_len > 0 {
                batches += 1;
                max_batch_bytes = max_batch_bytes.max(b_len);
                for c in batch.chunks {
                    collected.push_str(std::str::from_utf8(&c).unwrap());
                }
            }
            idle = if batch.wait_for_more && b_len == 0 {
                idle + 1
            } else {
                0
            };
        }
        assert!(
            batches >= 4,
            "large rotation drain must stream in multiple bounded batches (got {batches})"
        );
        assert!(
            max_batch_bytes <= BATCH_BYTES + 256,
            "each rotation drain batch must stay bounded near BATCH_BYTES (got {max_batch_bytes})"
        );
        assert_eq!(collected.lines().count(), old_count + 1);
        assert!(collected.ends_with("after-rotate-line\n"));
    }

    #[test]
    fn copytruncate_same_length_and_longer_overwrite_detected() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("pods");
        let cdir = root.join("default_ct_4444").join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log_path = cdir.join("0.log");
        let line1 = "2026-01-01T00:00:01Z stdout F AAAA-1111\n";
        std::fs::write(&log_path, line1).unwrap();

        let target =
            ConfinedLogTarget::cri(root, "default_ct_4444".into(), "app".into(), "0.log".into())
                .unwrap();
        let (mut follower, _) = LogFollower::open_confined(
            target,
            LogOptions {
                follow: true,
                ..LogOptions::default()
            },
            Timestamp::now(),
        )
        .unwrap();

        // Drain initial line.
        let b1 = follower.poll_batch().unwrap();
        assert_eq!(b1.chunks.concat(), b"AAAA-1111\n");

        // 1. Same-inode copytruncate with EXACT SAME byte length!
        let line2 = "2026-01-01T00:00:02Z stdout F BBBB-2222\n";
        assert_eq!(line1.len(), line2.len());
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&log_path)
                .unwrap();
            f.write_all(line2.as_bytes()).unwrap();
            f.flush().unwrap();
        }
        let b2 = follower.poll_batch().unwrap();
        assert_eq!(b2.chunks.concat(), b"BBBB-2222\n");

        // 2. Same-inode copytruncate with STRICTLY LONGER content!
        let line3 = "2026-01-01T00:00:03Z stdout F CCCC-3333-LONGER-CONTENT\n2026-01-01T00:00:04Z stdout F DDDD-4444\n";
        assert!(line3.len() > line2.len());
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&log_path)
                .unwrap();
            f.write_all(line3.as_bytes()).unwrap();
            f.flush().unwrap();
        }
        let b3 = follower.poll_batch().unwrap();
        assert_eq!(b3.chunks.concat(), b"CCCC-3333-LONGER-CONTENT\nDDDD-4444\n");
    }

    #[test]
    fn query_option_validation() {
        let q = Query::parse(
            "follow=true&tailLines=5&sinceSeconds=60&timestamps=1&limitBytes=1024&previous=true&insecureSkipTLSVerifyBackend=true",
        )
        .unwrap();
        let opts = LogOptions::from_query(&q).unwrap();
        assert!(opts.follow && opts.timestamps && opts.previous);
        assert!(opts.insecure_skip_tls_verify_backend);
        assert_eq!(opts.tail_lines, Some(5));
        assert_eq!(opts.since_seconds, Some(60));
        assert_eq!(opts.limit_bytes, Some(1024));

        // Mutually exclusive sinceSeconds + sinceTime rejected.
        let both = Query::parse("sinceSeconds=10&sinceTime=2026-01-01T00:00:00Z").unwrap();
        assert!(LogOptions::from_query(&both).is_err());
        assert!(LogOptions::from_query(&Query::parse("sinceSeconds=0").unwrap()).is_err());
        assert!(LogOptions::from_query(&Query::parse("limitBytes=0").unwrap()).is_err());
        assert!(LogOptions::from_query(&Query::parse("tailLines=-1").unwrap()).is_err());
    }

    #[test]
    fn collect_tail_tight_copy_and_overhead_bounded_under_limit_bytes_1() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("pods");
        let cdir = root.join("default_huge_5555").join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log_path = cdir.join("0.log");

        // 10,000 lines of 8 KiB each (~80 MiB total) with limitBytes=1 and tailLines=10000.
        let payload = "A".repeat(8192);
        {
            let mut f = std::io::BufWriter::new(File::create(&log_path).unwrap());
            for i in 0..10_000u32 {
                writeln!(f, "2026-01-01T00:00:01Z stdout F {i:05}-{payload}").unwrap();
            }
            f.flush().unwrap();
        }

        let max_tail_bytes = 64 * 1024usize;
        let target = ConfinedLogTarget::cri(
            root,
            "default_huge_5555".into(),
            "app".into(),
            "0.log".into(),
        )
        .unwrap();
        let root_fd = open_root_dir_fd(&target.root).unwrap();
        let file =
            open_confined_log_file(root_fd.as_fd(), &target.dirs, &target.file_name).unwrap();
        let mut follower = LogFollower::from_parts(
            root_fd,
            target.clone(),
            file,
            LogOptions {
                tail_lines: Some(10_000),
                limit_bytes: Some(1),
                ..LogOptions::default()
            },
            max_tail_bytes,
            None,
        )
        .unwrap();

        let (ring, charged) = follower.collect_tail_ring(10_000).unwrap();
        assert!(
            charged <= max_tail_bytes,
            "charged ring storage ({charged}) exceeded max_tail_bytes ({max_tail_bytes})"
        );
        assert!(
            ring.len() <= max_tail_bytes / TAIL_CHUNK_OVERHEAD,
            "ring retained too many entries ({}) for max_tail_bytes ({max_tail_bytes})",
            ring.len()
        );
        // Verify every retained Bytes chunk has a tight allocation (capacity == 1, NOT 8192+!).
        let mut total_backing_cap = 0usize;
        for entry in ring {
            for chunk in entry.chunks {
                assert_eq!(chunk.len(), 1);
                let bm = chunk
                    .try_into_mut()
                    .expect("tightly-copied tail chunk must be uniquely owned");
                assert_eq!(
                    bm.capacity(),
                    1,
                    "truncated tail chunk must NOT retain the 8 KiB backing buffer"
                );
                total_backing_cap += bm.capacity();
            }
        }
        assert!(
            total_backing_cap <= max_tail_bytes,
            "total backing capacity ({total_backing_cap}) exceeded max_tail_bytes ({max_tail_bytes})"
        );

        // End-to-end open_confined_with_budget also emits exactly 1 tightly-backed byte.
        let (_f2, initial) = LogFollower::open_confined_with_budget(
            target,
            LogOptions {
                tail_lines: Some(10_000),
                limit_bytes: Some(1),
                ..LogOptions::default()
            },
            Timestamp::now(),
            max_tail_bytes,
        )
        .unwrap();
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].len(), 1);
        let bm = initial
            .into_iter()
            .next()
            .unwrap()
            .try_into_mut()
            .expect("output chunk uniquely owned");
        assert_eq!(bm.capacity(), 1);
    }

    #[test]
    fn copytruncate_middle_of_file_same_length_rewrite_detected() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("pods");
        let cdir = root.join("default_mid_6666").join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log_path = cdir.join("0.log");

        // >512-byte file where the first 64 bytes and last 64 bytes stay byte-for-byte identical!
        let head_line = format!("2026-01-01T00:00:01Z stdout F HEAD-{}\n", "H".repeat(90));
        let mid_v1 = format!("2026-01-01T00:00:02Z stdout F MID1-{}\n", "A".repeat(400));
        let mid_v2 = format!("2026-01-01T00:00:02Z stdout F MID2-{}\n", "B".repeat(400));
        let tail_line = format!("2026-01-01T00:00:03Z stdout F TAIL-{}\n", "T".repeat(90));
        let v1 = format!("{head_line}{mid_v1}{tail_line}");
        let v2 = format!("{head_line}{mid_v2}{tail_line}");
        assert!(v1.len() > 512);
        assert_eq!(v1.len(), v2.len());
        assert_eq!(&v1.as_bytes()[..64], &v2.as_bytes()[..64]);
        assert_eq!(
            &v1.as_bytes()[v1.len() - 64..],
            &v2.as_bytes()[v2.len() - 64..]
        );

        std::fs::write(&log_path, &v1).unwrap();
        let target = ConfinedLogTarget::cri(
            root,
            "default_mid_6666".into(),
            "app".into(),
            "0.log".into(),
        )
        .unwrap();
        let (mut follower, _) = LogFollower::open_confined(
            target,
            LogOptions {
                follow: true,
                ..LogOptions::default()
            },
            Timestamp::now(),
        )
        .unwrap();

        let b1 = follower.poll_batch().unwrap();
        let s1 = String::from_utf8(b1.chunks.concat()).unwrap();
        assert!(s1.contains("MID1-"), "expected MID1, got {s1:?}");

        // Wait >20ms so filesystem mtime/ctime definitely advance, then rewrite ONLY the middle!
        std::thread::sleep(Duration::from_millis(25));
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&log_path)
                .unwrap();
            f.write_all(v2.as_bytes()).unwrap();
            f.flush().unwrap();
        }

        let b2 = follower.poll_batch().unwrap();
        let s2 = String::from_utf8(b2.chunks.concat()).unwrap();
        assert!(
            s2.contains("MID2-"),
            "same-length middle-of-file copytruncate rewrite was not detected: {s2:?}"
        );
        assert!(s2.contains("HEAD-") && s2.contains("TAIL-"));
    }

    #[test]
    fn spill_raw_buf_preserves_interior_cr_at_1mib_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("pods");
        let cdir = root.join("default_cr_7777").join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log_path = cdir.join("0.log");

        // 1. Interior CR at exact `MAX_LINE_BYTES - 1` followed by `Z-AFTER-CR\n`: preserved!
        let prefix = b"2026-01-01T00:00:01Z stdout F ";
        let fill_len = MAX_LINE_BYTES - prefix.len() - 1;
        let mut raw = Vec::with_capacity(MAX_LINE_BYTES + 16);
        raw.extend_from_slice(prefix);
        raw.resize(prefix.len() + fill_len, b'x');
        raw.push(b'\r');
        assert_eq!(raw.len(), MAX_LINE_BYTES);
        raw.extend_from_slice(b"Z-AFTER-CR\n");
        std::fs::write(&log_path, &raw).unwrap();

        let target =
            ConfinedLogTarget::cri(root, "default_cr_7777".into(), "app".into(), "0.log".into())
                .unwrap();
        let got =
            read_log_snapshot(target.clone(), LogOptions::default(), Timestamp::now()).unwrap();
        let mut expected = vec![b'x'; fill_len];
        expected.push(b'\r');
        expected.extend_from_slice(b"Z-AFTER-CR\n");
        assert_eq!(
            got.len(),
            expected.len(),
            "interior CR at 1 MiB spill boundary was lost"
        );
        assert_eq!(got, expected);

        // 2. CRLF split across the exact 1 MiB boundary (`...\r` | `\n`): stripped identically
        //    to a single-buffer `\r\n` line (NO stray `\r` in payload)!
        let mut raw_crlf = Vec::with_capacity(MAX_LINE_BYTES + 2);
        raw_crlf.extend_from_slice(prefix);
        raw_crlf.resize(prefix.len() + fill_len, b'y');
        raw_crlf.push(b'\r');
        assert_eq!(raw_crlf.len(), MAX_LINE_BYTES);
        raw_crlf.push(b'\n');
        std::fs::write(&log_path, &raw_crlf).unwrap();

        let got_crlf =
            read_log_snapshot(target.clone(), LogOptions::default(), Timestamp::now()).unwrap();
        let mut expected_crlf = vec![b'y'; fill_len];
        expected_crlf.push(b'\n');
        assert_eq!(
            got_crlf.len(),
            expected_crlf.len(),
            "CRLF split across 1 MiB spill boundary leaked trailing CR"
        );
        assert_eq!(got_crlf, expected_crlf);

        // 3. Trailing `\r` at exact 1 MiB boundary followed immediately by EOF (no `\n`):
        //    CRI `F` record preserves the `\r` payload byte (matching single-buffer EOF behavior).
        let mut raw_eof = Vec::with_capacity(MAX_LINE_BYTES);
        raw_eof.extend_from_slice(prefix);
        raw_eof.resize(prefix.len() + fill_len, b'w');
        raw_eof.push(b'\r');
        assert_eq!(raw_eof.len(), MAX_LINE_BYTES);
        std::fs::write(&log_path, &raw_eof).unwrap();

        let got_eof = read_log_snapshot(target, LogOptions::default(), Timestamp::now()).unwrap();
        let mut expected_eof = vec![b'w'; fill_len];
        expected_eof.extend_from_slice(b"\r\n");
        assert_eq!(got_eof.len(), expected_eof.len());
        assert_eq!(
            &got_eof[fill_len - 4..],
            &expected_eof[fill_len - 4..],
            "trailing CR at 1 MiB boundary before EOF must be preserved verbatim"
        );
        assert_eq!(got_eof, expected_eof);
    }

    #[test]
    fn collect_tail_strict_charged_bytes_invariant_main_and_eof() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("pods");
        let cdir = root.join("default_budget_8888").join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log_path = cdir.join("0.log");

        let make_follower = |max_tail_bytes: usize| {
            let target = ConfinedLogTarget::cri(
                root.clone(),
                "default_budget_8888".into(),
                "app".into(),
                "0.log".into(),
            )
            .unwrap();
            let root_fd = open_root_dir_fd(&target.root).unwrap();
            let file =
                open_confined_log_file(root_fd.as_fd(), &target.dirs, &target.file_name).unwrap();
            LogFollower::from_parts(
                root_fd,
                target,
                file,
                LogOptions {
                    tail_lines: Some(10),
                    ..LogOptions::default()
                },
                max_tail_bytes,
                None,
            )
            .unwrap()
        };

        for max_tail_bytes in [TAIL_CHUNK_OVERHEAD, TAIL_CHUNK_OVERHEAD + 1, 128, 200] {
            // Test lines of length `max_tail_bytes` AND `2 * max_tail_bytes`, both with
            // trailing `\n` (main loop) and without trailing `\n` (EOF path)!
            for line_len in [max_tail_bytes, max_tail_bytes * 2] {
                for with_newline in [true, false] {
                    let payload = "X".repeat(line_len);
                    let content = if with_newline {
                        format!("2026-01-01T00:00:01Z stdout F {payload}\n")
                    } else {
                        format!("2026-01-01T00:00:01Z stdout F {payload}")
                    };
                    std::fs::write(&log_path, content.as_bytes()).unwrap();
                    let mut follower = make_follower(max_tail_bytes);
                    let (ring, charged) = follower.collect_tail_ring(10).unwrap();
                    assert!(
                        charged <= max_tail_bytes,
                        "charged ({charged}) exceeded max_tail_bytes ({max_tail_bytes}) for line_len={line_len}, with_newline={with_newline}"
                    );
                    if max_tail_bytes <= TAIL_CHUNK_OVERHEAD {
                        assert!(
                            ring.is_empty() && charged == 0,
                            "budget <= TAIL_CHUNK_OVERHEAD must retain 0 chunks"
                        );
                    } else {
                        assert_eq!(ring.len(), 1);
                        let payload_len: usize =
                            ring.iter().flat_map(|e| &e.chunks).map(Bytes::len).sum();
                        assert_eq!(payload_len, max_tail_bytes - TAIL_CHUNK_OVERHEAD);
                    }
                }
            }
        }
    }

    #[test]
    fn non_follow_tail_lines_zero_reads_zero_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("pods");
        let cdir = root.join("default_tz_9999").join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log_path = cdir.join("0.log");
        {
            let mut f = std::io::BufWriter::new(File::create(&log_path).unwrap());
            for i in 0..4000u32 {
                writeln!(
                    f,
                    "2026-01-01T00:00:01Z stdout F line-{i:04}-{}",
                    "A".repeat(64)
                )
                .unwrap();
            }
            f.flush().unwrap();
        }
        let target =
            ConfinedLogTarget::cri(root, "default_tz_9999".into(), "app".into(), "0.log".into())
                .unwrap();
        let (mut follower, initial) = LogFollower::open_confined(
            target,
            LogOptions {
                tail_lines: Some(0),
                follow: false,
                ..LogOptions::default()
            },
            Timestamp::now(),
        )
        .unwrap();
        assert!(initial.is_empty());
        assert_eq!(
            follower.total_bytes_read(),
            0,
            "non-follow tailLines=0 must do zero file reads"
        );
        let batch = follower.poll_batch().unwrap();
        assert!(batch.done && batch.chunks.is_empty());
        assert_eq!(follower.total_bytes_read(), 0);
    }

    #[test]
    fn follow_incremental_appends_are_linear_not_quadratic() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("pods");
        let cdir = root.join("default_lin_1010").join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log_path = cdir.join("0.log");
        std::fs::write(&log_path, b"").unwrap();

        let target = ConfinedLogTarget::cri(
            root,
            "default_lin_1010".into(),
            "app".into(),
            "0.log".into(),
        )
        .unwrap();
        let (mut follower, _) = LogFollower::open_confined(
            target,
            LogOptions {
                follow: true,
                ..LogOptions::default()
            },
            Timestamp::now(),
        )
        .unwrap();

        let mut writer = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        let mut received_lines = 0usize;
        let pad = "P".repeat(200);
        for i in 0..500u32 {
            writeln!(writer, "2026-01-01T00:00:01Z stdout F inc-{i:04}-{pad}").unwrap();
            writer.flush().unwrap();
            let batch = follower.poll_batch().unwrap();
            let text = String::from_utf8(batch.chunks.concat()).unwrap();
            received_lines += text.lines().count();
        }
        assert_eq!(received_lines, 500);
        let final_file_len = std::fs::metadata(&log_path).unwrap().len();
        let bytes_read = follower.total_bytes_read();
        assert!(
            bytes_read < 4 * final_file_len,
            "500 incremental appends read {bytes_read} bytes for a {final_file_len}-byte file (expected O(N) < {})",
            4 * final_file_len
        );
    }

    #[test]
    fn copytruncate_middle_of_file_same_length_rewrite_over_128kib_detected() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("pods");
        let cdir = root.join("default_bigmid_1111").join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log_path = cdir.join("0.log");

        // > 128 KiB file where the first 64 bytes and last 64 bytes stay byte-for-byte identical.
        let head_line = format!("2026-01-01T00:00:01Z stdout F HEAD-{}\n", "H".repeat(90));
        let mid_v1 = format!(
            "2026-01-01T00:00:02Z stdout F MID1-{}\n",
            "A".repeat(140 * 1024)
        );
        let mid_v2 = format!(
            "2026-01-01T00:00:02Z stdout F MID2-{}\n",
            "B".repeat(140 * 1024)
        );
        let tail_line = format!("2026-01-01T00:00:03Z stdout F TAIL-{}\n", "T".repeat(90));
        let v1 = format!("{head_line}{mid_v1}{tail_line}");
        let v2 = format!("{head_line}{mid_v2}{tail_line}");
        assert!(v1.len() > 128 * 1024);
        assert_eq!(v1.len(), v2.len());
        assert_eq!(&v1.as_bytes()[..64], &v2.as_bytes()[..64]);
        assert_eq!(
            &v1.as_bytes()[v1.len() - 64..],
            &v2.as_bytes()[v2.len() - 64..]
        );

        std::fs::write(&log_path, &v1).unwrap();
        let target = ConfinedLogTarget::cri(
            root,
            "default_bigmid_1111".into(),
            "app".into(),
            "0.log".into(),
        )
        .unwrap();
        let (mut follower, _) = LogFollower::open_confined(
            target,
            LogOptions {
                follow: true,
                ..LogOptions::default()
            },
            Timestamp::now(),
        )
        .unwrap();

        let mut s1 = String::new();
        loop {
            let b = follower.poll_batch().unwrap();
            s1.push_str(std::str::from_utf8(&b.chunks.concat()).unwrap());
            if b.wait_for_more {
                break;
            }
        }
        assert!(s1.contains("MID1-"));

        // Advance mtime/ctime and rewrite ONLY the middle of the >128 KiB file!
        std::thread::sleep(Duration::from_millis(25));
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&log_path)
                .unwrap();
            f.write_all(v2.as_bytes()).unwrap();
            f.flush().unwrap();
        }

        let mut s2 = String::new();
        loop {
            let b = follower.poll_batch().unwrap();
            s2.push_str(std::str::from_utf8(&b.chunks.concat()).unwrap());
            if b.wait_for_more {
                break;
            }
        }
        assert!(
            s2.contains("MID2-"),
            "same-length middle-of-file rewrite on >128 KiB file was not detected"
        );
        assert!(s2.contains("HEAD-") && s2.contains("TAIL-"));
    }
    /// P2-4: a middle-of-file rewrite of already-consumed bytes that lands while a
    /// multi-batch drain still has unread appended bytes (`len > pos`) must still be caught
    /// once the drain reaches EOF — the intermediate polls must not advance
    /// `last_timestamps` past the unverified change.
    #[test]
    fn middle_rewrite_during_multi_batch_drain_detected() {
        use std::os::unix::fs::FileExt;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("pods");
        let cdir = root.join("default_mbmid_1212").join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log_path = cdir.join("0.log");

        let head_line = format!("2026-01-01T00:00:01Z stdout F HEAD-{}\n", "H".repeat(90));
        let mid_v1 = format!("2026-01-01T00:00:02Z stdout F MID1-{}\n", "A".repeat(400));
        let mid_v2 = format!("2026-01-01T00:00:02Z stdout F MID2-{}\n", "B".repeat(400));
        let tail_line = format!("2026-01-01T00:00:03Z stdout F TAIL-{}\n", "T".repeat(90));
        assert_eq!(mid_v1.len(), mid_v2.len());
        std::fs::write(&log_path, format!("{head_line}{mid_v1}{tail_line}")).unwrap();

        let target = ConfinedLogTarget::cri(
            root,
            "default_mbmid_1212".into(),
            "app".into(),
            "0.log".into(),
        )
        .unwrap();
        let (mut follower, _) = LogFollower::open_confined(
            target,
            LogOptions {
                follow: true,
                ..LogOptions::default()
            },
            Timestamp::now(),
        )
        .unwrap();
        let mut s0 = String::new();
        loop {
            let b = follower.poll_batch().unwrap();
            s0.push_str(std::str::from_utf8(&b.chunks.concat()).unwrap());
            if b.wait_for_more {
                break;
            }
        }
        assert!(s0.contains("MID1-") && s0.contains("TAIL-"));

        // Append > 3 * BATCH_BYTES so the follow-up drain needs several polls.
        let pad = "P".repeat(200);
        {
            let mut w = std::fs::OpenOptions::new()
                .append(true)
                .open(&log_path)
                .unwrap();
            let mut appended = 0usize;
            let mut i = 0u32;
            while appended < 3 * BATCH_BYTES + 1024 {
                let line = format!("2026-01-01T00:00:04Z stdout F app-{i:05}-{pad}\n");
                w.write_all(line.as_bytes()).unwrap();
                appended += line.len();
                i += 1;
            }
            w.flush().unwrap();
        }
        // One bounded batch: unread appended bytes remain (`len > pos`).
        let b1 = follower.poll_batch().unwrap();
        assert!(
            !b1.wait_for_more && !b1.done,
            "expected a partial multi-batch drain"
        );
        let mut s1 = String::from_utf8(b1.chunks.concat()).unwrap();
        assert!(
            !s1.contains("MID"),
            "no rewind yet: {}",
            &s1[..s1.len().min(80)]
        );

        // Rewrite ONLY the already-consumed middle record in place (same length, head and
        // tail fingerprints untouched) while unread appended bytes remain.
        std::thread::sleep(Duration::from_millis(25));
        {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(&log_path)
                .unwrap();
            f.write_at(mid_v2.as_bytes(), head_line.len() as u64)
                .unwrap();
            f.sync_all().unwrap();
        }

        for _ in 0..64 {
            let b = follower.poll_batch().unwrap();
            s1.push_str(std::str::from_utf8(&b.chunks.concat()).unwrap());
            if b.wait_for_more && s1.contains("MID2-") {
                break;
            }
        }
        assert!(
            s1.contains("MID2-"),
            "middle-of-file rewrite during a multi-batch drain was missed"
        );
        assert!(!s1.contains("MID1-"), "stale MID1 re-emitted after rewind");
    }

    fn final_drain_fixture(pod_dir: &str, initial: &[u8]) -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("pods");
        let cdir = root.join(pod_dir).join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        std::fs::write(cdir.join("0.log"), initial).unwrap();
        (dir, root, cdir)
    }

    fn follow_attempt0(root: &Path, pod_dir: &str) -> (LogFollower, ConfinedLogTarget) {
        let target = ConfinedLogTarget::cri(
            root.to_path_buf(),
            pod_dir.into(),
            "app".into(),
            "0.log".into(),
        )
        .unwrap();
        let (follower, initial) = LogFollower::open_confined(
            target.clone(),
            LogOptions {
                follow: true,
                ..LogOptions::default()
            },
            Timestamp::now(),
        )
        .unwrap();
        assert!(initial.is_empty());
        (follower, target)
    }

    /// One poll, asserting invariant 3: the raw bytes it read from disk (stream reads,
    /// digest re-reads and fingerprint probes of every generation it touched) fit in one
    /// [`BATCH_BYTES`] budget, and so does what it emitted (plus one carried-over line).
    fn poll_counted(follower: &mut LogFollower) -> LogBatch {
        let before = follower.total_bytes_read();
        let batch = follower.poll_batch().unwrap();
        let read = follower.total_bytes_read() - before;
        assert!(
            read <= BATCH_BYTES as u64,
            "one poll read {read} raw bytes, more than BATCH_BYTES"
        );
        assert!(
            batch.chunks.iter().map(Bytes::len).sum::<usize>() <= BATCH_BYTES + 256,
            "one poll emitted more than a bounded batch"
        );
        batch
    }

    /// Poll a follower in its final drain to `done`, returning everything it emitted and
    /// the number of polls it took. Panics if it waits or never finishes.
    fn drain_to_done(follower: &mut LogFollower) -> (String, usize) {
        let mut out = Vec::new();
        for polls in 1..=64 {
            let b = poll_counted(follower);
            assert!(!b.wait_for_more, "a final drain must never wait for more");
            out.extend(b.chunks.concat());
            if b.done {
                return (String::from_utf8(out).unwrap(), polls);
            }
        }
        panic!("final drain never reported done");
    }

    /// Poll a *live* follower until it is caught up (two consecutive waiting polls that
    /// emitted nothing), returning everything it emitted.
    fn drain_live(follower: &mut LogFollower) -> String {
        let mut out = Vec::new();
        let mut idle = 0;
        for _ in 0..512 {
            let b = poll_counted(follower);
            assert!(!b.done, "a live follower must not finish");
            if b.wait_for_more && b.chunks.is_empty() {
                idle += 1;
                if idle == 2 {
                    return String::from_utf8(out).unwrap();
                }
            } else {
                idle = 0;
            }
            out.extend(b.chunks.concat());
        }
        panic!("live follower never caught up");
    }

    fn append(path: &Path, bytes: &[u8]) {
        std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }

    /// Truncate and rewrite `path` in place (same inode), as copytruncate does.
    fn rewrite_in_place(path: &Path, bytes: &[u8]) {
        let ino = std::fs::metadata(path).unwrap().ino();
        std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .unwrap()
            .write_all(bytes)
            .unwrap();
        assert_eq!(
            std::fs::metadata(path).unwrap().ino(),
            ino,
            "must be in place"
        );
    }

    /// `n` CRI records `<tag>-<i>` of at least `bytes` raw bytes in total: the raw file
    /// content and what a follower emits for it.
    fn cri_lines(stamp: &str, tag: &str, bytes: usize) -> (String, String) {
        let (mut raw, mut emitted) = (String::new(), String::new());
        let mut i = 0usize;
        while raw.len() < bytes {
            let line = format!("{tag}-{i:07}\n");
            raw.push_str(stamp);
            raw.push_str(" stdout F ");
            raw.push_str(&line);
            emitted.push_str(&line);
            i += 1;
        }
        (raw, emitted)
    }

    /// When the followed attempt ends right after a final CRI rotation (EOF on the old
    /// `0.log` -> rename -> last records written to a replacement `0.log`), the final
    /// drain delivers the old inode's tail, then the replacement (including a trailing
    /// partial), exactly once. This holds whichever way the attempt ended: the same
    /// attempt reported `Terminated` (R3 P1-2), or (R4 P0-1) a newer attempt superseded
    /// it, in which case not one byte of the newer attempt's `1.log` is read.
    #[test]
    fn final_drain_reads_rotated_replacement_for_terminated_and_superseded_attempts() {
        for superseded in [true, false] {
            let (_dir, root, cdir) = final_drain_fixture(
                "default_rotterm_1313",
                b"2026-01-01T00:00:01Z stdout F before-rot\n",
            );
            let log_path = cdir.join("0.log");
            let (mut follower, target) = follow_attempt0(&root, "default_rotterm_1313");

            // 1. Reach EOF on the initial `0.log` inode.
            let b1 = follower.poll_batch().unwrap();
            assert_eq!(b1.chunks.concat(), b"before-rot\n");
            assert!(b1.wait_for_more && !b1.done);

            // 2. Rotate `0.log` -> `0.log.1`, flush one trailing line to the old inode and
            //    create the replacement `0.log` with a final line + trailing partial.
            let rotated = cdir.join("0.log.1");
            std::fs::rename(&log_path, &rotated).unwrap();
            {
                let mut old = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&rotated)
                    .unwrap();
                writeln!(old, "2026-01-01T00:00:02Z stdout F tail-on-old-inode").unwrap();
                old.flush().unwrap();
            }
            std::fs::write(
                &log_path,
                b"2026-01-01T00:00:03Z stdout F final-after-rotate\n2026-01-01T00:00:04Z stdout P final-partial",
            )
            .unwrap();

            // 3. The attempt ends: same attempt `Terminated`, or a newer attempt appears.
            if superseded {
                std::fs::write(
                    cdir.join("1.log"),
                    b"2026-01-01T00:00:05Z stdout F new-attempt-line\n",
                )
                .unwrap();
                let newer = ConfinedLogTarget::cri(
                    root,
                    "default_rotterm_1313".into(),
                    "app".into(),
                    "1.log".into(),
                )
                .unwrap();
                assert!(follower.superseded_by(&newer) && follower.attempt_ended(&newer));
                assert!(!follower.same_attempt_terminated(&newer));
            } else {
                let term = target.with_attempt_state(crate::AttemptState::Terminated);
                assert!(follower.same_attempt_terminated(&term) && follower.attempt_ended(&term));
                assert!(!follower.superseded_by(&term));
            }
            follower.stop_following();

            let (drained, _) = drain_to_done(&mut follower);
            assert_eq!(
                drained, "tail-on-old-inode\nfinal-after-rotate\nfinal-partial",
                "superseded={superseded}: old-inode tail, then the replacement, exactly once"
            );
            let again = follower.poll_batch().unwrap();
            assert!(again.done && again.chunks.is_empty());
        }
    }

    /// R4 P0-2: the follower consumed record `A`; before the attempt is reported ended the
    /// same inode is truncated and rewritten in place (copytruncate). The final drain keeps
    /// the pre-read divergence check active, so it rewinds *before* reading and the stream
    /// is `A`, then the rewritten file exactly once and in order. (With the check disabled
    /// the drain emitted `C` from the stale offset, then rewound and emitted `B, C`.)
    #[test]
    fn final_drain_detects_copytruncate_before_reading_past_stale_offset() {
        let a = "2026-01-01T00:00:01Z stdout F AAAA-1111\n";
        let b = "2026-01-01T00:00:02Z stdout F BBBB-2222\n";
        let c = "2026-01-01T00:00:03Z stdout F CCCC-3333\n";
        assert_eq!(a.len(), b.len());
        let rewrites: [(&str, String, &str); 5] = [
            // The reviewer's ordering: same-length `B` followed by `C`.
            (
                "same-length B then C",
                format!("{b}{c}"),
                "BBBB-2222\nCCCC-3333\n",
            ),
            // Same-length rewrite only (`len == pos`: caught by the fingerprint/digest).
            ("same-length B only", b.to_owned(), "BBBB-2222\n"),
            // Shorter than the consumed offset (`len < pos`).
            (
                "shorter",
                "2026-01-01T00:00:02Z stdout F S\n".to_owned(),
                "S\n",
            ),
            // Truncated to nothing and never rewritten.
            ("emptied", String::new(), ""),
            // Rewritten with a trailing CRI partial that must be flushed at the end.
            (
                "B then partial",
                format!("{b}2026-01-01T00:00:03Z stdout P tail-partial"),
                "BBBB-2222\ntail-partial",
            ),
        ];
        for (label, rewritten, want) in rewrites {
            let (_dir, root, cdir) = final_drain_fixture("default_ct_final_1515", a.as_bytes());
            let log_path = cdir.join("0.log");
            let (mut follower, _) = follow_attempt0(&root, "default_ct_final_1515");
            let b1 = follower.poll_batch().unwrap();
            assert_eq!(b1.chunks.concat(), b"AAAA-1111\n", "{label}");
            assert!(b1.wait_for_more && !b1.done, "{label}");

            // In-place truncate + rewrite of the SAME inode, then the attempt ends.
            let ino_before = std::fs::metadata(&log_path).unwrap().ino();
            {
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&log_path)
                    .unwrap();
                f.write_all(rewritten.as_bytes()).unwrap();
                f.flush().unwrap();
            }
            assert_eq!(std::fs::metadata(&log_path).unwrap().ino(), ino_before);
            follower.stop_following();

            let (drained, polls) = drain_to_done(&mut follower);
            assert_eq!(
                drained, want,
                "{label}: rewritten file exactly once, in order"
            );
            assert!(polls <= 3, "{label}: final drain took {polls} polls");
        }
    }

    /// A copytruncate that lands *during* a multi-batch final drain (after `stop_following`,
    /// between two polls) is still caught by the pre-read check of the next poll: the
    /// consumed prefix is not continued from a stale offset.
    #[test]
    fn final_drain_detects_copytruncate_between_final_drain_polls() {
        let line = |i: usize| format!("2026-01-01T00:00:01Z stdout F old-{i:06}\n");
        let mut old = String::new();
        let mut n = 0usize;
        while old.len() < 3 * BATCH_BYTES {
            old.push_str(&line(n));
            n += 1;
        }
        let (_dir, root, cdir) = final_drain_fixture("default_ct_mid_1616", b"");
        let log_path = cdir.join("0.log");
        let (mut follower, _) = follow_attempt0(&root, "default_ct_mid_1616");
        let b0 = follower.poll_batch().unwrap();
        assert!(b0.wait_for_more && b0.chunks.is_empty());

        std::fs::write(&log_path, &old).unwrap(); // same inode (was empty)
        follower.stop_following();
        let first = follower.poll_batch().unwrap();
        assert!(!first.done && !first.wait_for_more);
        let first_out = String::from_utf8(first.chunks.concat()).unwrap();
        assert!(first_out.starts_with("old-000000\n") && first_out.len() <= BATCH_BYTES);

        // Rewrite in place while the final drain is mid-file.
        let rewritten =
            "2026-01-01T00:00:09Z stdout F new-0\n2026-01-01T00:00:09Z stdout F new-1\n";
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&log_path)
                .unwrap();
            f.write_all(rewritten.as_bytes()).unwrap();
        }
        let (rest, _) = drain_to_done(&mut follower);
        assert!(
            rest.ends_with("new-0\nnew-1\n"),
            "rewritten content not delivered after mid-drain copytruncate: {rest:?}"
        );
        assert_eq!(rest.matches("new-0\n").count(), 1);
        assert_eq!(rest.matches("new-1\n").count(), 1);
        // Nothing of the old content is emitted after the rewrite except the one physical
        // line that was already buffered when the truncation was detected.
        assert!(
            rest.matches("old-").count() <= 1,
            "stale old-offset bytes emitted after copytruncate: {rest:?}"
        );
    }

    /// Bounded reads: when both the old inode's unread tail and the rotated replacement
    /// are larger than a batch, the final drain walks them in [`BATCH_BYTES`]-bounded
    /// polls and still delivers every line exactly once, in order.
    #[test]
    fn final_drain_large_old_tail_and_replacement_stay_bounded_and_exact() {
        let (_dir, root, cdir) =
            final_drain_fixture("default_big_1717", b"2026-01-01T00:00:00Z stdout F first\n");
        let log_path = cdir.join("0.log");
        let (mut follower, _) = follow_attempt0(&root, "default_big_1717");
        let b1 = follower.poll_batch().unwrap();
        assert_eq!(b1.chunks.concat(), b"first\n");
        assert!(b1.wait_for_more);

        let mut want = String::new();
        let mut fill = |tag: &str, bytes: usize| {
            let mut raw = String::new();
            let mut i = 0usize;
            while raw.len() < bytes {
                let line = format!("{tag}-{i:07}\n");
                raw.push_str("2026-01-01T00:00:01Z stdout F ");
                raw.push_str(&line);
                want.push_str(&line);
                i += 1;
            }
            raw
        };
        let old_tail = fill("old", 2 * BATCH_BYTES + 777);
        let replacement = fill("new", 3 * BATCH_BYTES + 333);
        let rotated = cdir.join("0.log.1");
        std::fs::rename(&log_path, &rotated).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&rotated)
            .unwrap()
            .write_all(old_tail.as_bytes())
            .unwrap();
        std::fs::write(&log_path, &replacement).unwrap();
        std::fs::write(cdir.join("1.log"), b"2026-01-01T00:00:05Z stdout F newer\n").unwrap();

        follower.stop_following();
        let read_before = follower.total_bytes_read();
        let (drained, polls) = drain_to_done(&mut follower);
        // Not `assert_eq!`: a mismatch would dump ~400 KiB of log lines.
        assert!(
            drained == want,
            "every old-tail and replacement line exactly once, in order: got {} bytes / {} lines, \
             want {} bytes / {} lines",
            drained.len(),
            drained.lines().count(),
            want.len(),
            want.lines().count()
        );
        assert!(polls >= 5, "expected several bounded polls, got {polls}");
        let payload = u64::try_from(old_tail.len() + replacement.len()).unwrap();
        assert!(
            follower.total_bytes_read() - read_before <= payload + 64 * 1024,
            "final drain re-read data: {} bytes for a {payload}-byte payload",
            follower.total_bytes_read() - read_before
        );
    }

    /// Orderings where the ended attempt's path is absent or unusable at the final check:
    /// a rotation gap (renamed away, never reopened), a removed container directory, and a
    /// directory swapped for a symlink. The open descriptor's tail (including a trailing
    /// partial) is still delivered and the stream finishes; the symlink is never followed.
    #[test]
    fn final_drain_finishes_on_open_fd_when_path_is_missing_or_unsafe() {
        for case in ["rotation-gap", "dir-removed", "dir-symlinked"] {
            let (dir, root, cdir) =
                final_drain_fixture("default_gone_1818", b"2026-01-01T00:00:01Z stdout F head\n");
            let log_path = cdir.join("0.log");
            let (mut follower, _) = follow_attempt0(&root, "default_gone_1818");
            let b1 = follower.poll_batch().unwrap();
            assert_eq!(b1.chunks.concat(), b"head\n", "{case}");

            {
                let mut w = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&log_path)
                    .unwrap();
                w.write_all(
                    b"2026-01-01T00:00:02Z stdout F last-full\n2026-01-01T00:00:03Z stdout P last-partial",
                )
                .unwrap();
            }
            match case {
                "rotation-gap" => {
                    std::fs::rename(&log_path, cdir.join("0.log.1")).unwrap();
                }
                "dir-removed" => std::fs::remove_dir_all(&cdir).unwrap(),
                _ => {
                    let decoy = dir.path().join("decoy");
                    std::fs::create_dir_all(&decoy).unwrap();
                    std::fs::write(
                        decoy.join("0.log"),
                        b"2026-01-01T00:00:09Z stdout F must-not-read\n",
                    )
                    .unwrap();
                    std::fs::remove_dir_all(&cdir).unwrap();
                    std::os::unix::fs::symlink(&decoy, &cdir).unwrap();
                }
            }
            follower.stop_following();
            let (drained, polls) = drain_to_done(&mut follower);
            assert_eq!(drained, "last-full\nlast-partial", "{case}");
            assert!(polls <= 2, "{case}: {polls} polls");
        }
    }

    /// P2 (termination bound): the final drain owes exactly what its one snapshot
    /// recorded. A path that keeps being replaced with a fresh, non-empty file before every
    /// poll is not chased: the stream ends on the snapshot's generations.
    #[test]
    fn final_drain_is_bounded_when_the_log_file_keeps_being_replaced() {
        let (_dir, root, cdir) =
            final_drain_fixture("default_spin_1919", b"2026-01-01T00:00:01Z stdout F only\n");
        let log_path = cdir.join("0.log");
        let (mut follower, _) = follow_attempt0(&root, "default_spin_1919");
        assert_eq!(follower.poll_batch().unwrap().chunks.concat(), b"only\n");
        follower.stop_following();
        let mut out = String::new();
        let mut polls = 0usize;
        loop {
            std::fs::rename(
                &log_path,
                cdir.join(format!("0.log.20260101-0000{polls:02}")),
            )
            .unwrap();
            std::fs::write(
                &log_path,
                format!("2026-01-01T00:00:02Z stdout F replacement-{polls}\n"),
            )
            .unwrap();
            polls += 1;
            let b = poll_counted(&mut follower);
            assert!(!b.wait_for_more);
            out.push_str(std::str::from_utf8(&b.chunks.concat()).unwrap());
            if b.done {
                break;
            }
            assert!(
                polls < 8,
                "final drain kept chasing a perpetually replaced file"
            );
        }
        assert_eq!(
            out, "replacement-0\n",
            "only the generations present at the snapshot are owed"
        );
        assert_eq!(polls, 1, "the snapshot's generations fit in one poll");

        // One real rotation to an empty replacement finishes in the same poll too.
        let (_dir2, root2, cdir2) = final_drain_fixture(
            "default_empty_2020",
            b"2026-01-01T00:00:01Z stdout F only\n",
        );
        let (mut f2, _) = follow_attempt0(&root2, "default_empty_2020");
        assert_eq!(f2.poll_batch().unwrap().chunks.concat(), b"only\n");
        std::fs::rename(cdir2.join("0.log"), cdir2.join("0.log.20260101-000001")).unwrap();
        std::fs::write(cdir2.join("0.log"), b"").unwrap();
        f2.stop_following();
        let (drained, polls) = drain_to_done(&mut f2);
        assert_eq!((drained.as_str(), polls), ("", 1));
    }

    /// P2 (termination bound): a container reported gone that keeps writing. Every poll of
    /// the final drain finds the file written underneath it (the hook appends between the
    /// prefix check and the read), so no poll can validate a stable view. After
    /// [`FINAL_DRAIN_MAX_UNSTABLE_POLLS`] such polls the drain reads on regardless and ends
    /// at the snapshot's end offset: everything on disk at the snapshot exactly once,
    /// nothing written later, in a bounded number of polls.
    #[test]
    fn final_drain_ends_at_the_snapshot_when_the_container_keeps_writing() {
        let (raw, want) = cri_lines("2026-01-01T00:00:01Z", "kept", BATCH_BYTES / 2);
        let (_dir, root, cdir) = final_drain_fixture("default_busy_2121", b"");
        let log_path = cdir.join("0.log");
        let (mut follower, _) = follow_attempt0(&root, "default_busy_2121");
        assert!(follower.poll_batch().unwrap().wait_for_more);
        append(&log_path, raw.as_bytes());

        let writer_path = log_path;
        let mut late = 0usize;
        follower.set_test_hook(move |point| {
            if point == TestPoint::AfterPrefixCheck {
                append(
                    &writer_path,
                    format!("2026-01-01T00:00:09Z stdout F late-{late}\n").as_bytes(),
                );
                late += 1;
            }
        });
        follower.stop_following();
        let (drained, polls) = drain_to_done(&mut follower);
        assert!(
            drained == want,
            "exactly the snapshot's bytes: got {} lines, want {}; tail {:?}",
            drained.lines().count(),
            want.lines().count(),
            &drained[drained.len().saturating_sub(80)..]
        );
        assert!(
            polls <= usize::from(FINAL_DRAIN_MAX_UNSTABLE_POLLS) + 2,
            "a writer that never stops kept the final drain open for {polls} polls"
        );
    }

    /// P2 (termination bound): something rewrites the ended attempt's file in place during
    /// every single step of the final drain. Rewinds and unstable polls are both capped,
    /// so the stream still ends after a bounded number of bounded polls.
    #[test]
    fn final_drain_terminates_when_the_file_is_rewritten_during_every_step() {
        let (_dir, root, cdir) = final_drain_fixture(
            "default_chaos_2222",
            b"2026-01-01T00:00:01Z stdout F seed\n",
        );
        let log_path = cdir.join("0.log");
        let (mut follower, _) = follow_attempt0(&root, "default_chaos_2222");
        assert_eq!(follower.poll_batch().unwrap().chunks.concat(), b"seed\n");
        let mut round = 0usize;
        follower.set_test_hook(move |point| {
            if point == TestPoint::AfterPrefixCheck {
                let tag = format!("chaos{round}");
                let (raw, _) = cri_lines("2026-01-01T00:00:02Z", &tag, 600 + 97 * (round % 5));
                rewrite_in_place(&log_path, raw.as_bytes());
                round += 1;
            }
        });
        follower.stop_following();
        let (_, polls) = drain_to_done(&mut follower);
        let bound =
            usize::from(FINAL_DRAIN_MAX_UNSTABLE_POLLS) + usize::from(FINAL_DRAIN_MAX_REWINDS) + 2;
        assert!(
            polls <= bound,
            "final drain took {polls} polls (bound {bound})"
        );
    }

    /// R5 finding 1 (P0): a rotation that is rolled back must not replay the old log.
    ///
    /// The follower is caught up on inode `A`. kubelet renames `A` away and a replacement
    /// `B` appears at the path; the follower's path stat sees `B`. Before the follower
    /// opens the path, kubelet restores `A` over it (`rotateLatestLog` renames the file
    /// back when `ReopenContainerLog` fails). The descriptor the follower then opens is
    /// `A` itself: it must keep its cursor, not restart at offset 0. Injected exactly
    /// between the stat and the open, for a running attempt and for the final drain.
    #[test]
    fn rotation_rolled_back_between_stat_and_open_keeps_the_cursor() {
        for finishing in [false, true] {
            let (_dir, root, cdir) = final_drain_fixture(
                "default_rollback_2323",
                b"2026-01-01T00:00:01Z stdout F a-0\n2026-01-01T00:00:01Z stdout F a-1\n",
            );
            let log_path = cdir.join("0.log");
            let rotated = cdir.join("0.log.20260101-000001");
            let (mut follower, _) = follow_attempt0(&root, "default_rollback_2323");
            let b1 = follower.poll_batch().unwrap();
            assert_eq!(b1.chunks.concat(), b"a-0\na-1\n");
            assert!(b1.wait_for_more);

            // Rotation starts: `A` renamed away, replacement `B` at the path.
            std::fs::rename(&log_path, &rotated).unwrap();
            std::fs::write(&log_path, b"").unwrap();

            let fired = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (hook_fired, hook_log, hook_rotated) = (Arc::clone(&fired), log_path, rotated);
            follower.set_test_hook(move |point| {
                if point == TestPoint::BeforeOpenNext
                    && hook_fired.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0
                {
                    // Reopen failed: kubelet renames the rotated log back over the path.
                    std::fs::rename(&hook_rotated, &hook_log).unwrap();
                    append(&hook_log, b"2026-01-01T00:00:02Z stdout F after-rollback\n");
                }
            });
            let out = if finishing {
                follower.stop_following();
                drain_to_done(&mut follower).0
            } else {
                drain_live(&mut follower)
            };
            assert!(
                fired.load(std::sync::atomic::Ordering::SeqCst) >= 1,
                "finishing={finishing}: the rollback was never injected"
            );
            assert_eq!(
                out, "after-rollback\n",
                "finishing={finishing}: a rolled-back rotation replayed the old log"
            );
        }
    }

    /// R5 finding 1, the check the review asked for in isolation: the path names `B` both
    /// times the directory is listed, but in between (exactly while the follower opens
    /// it) the path briefly names `A` again. Only the opened descriptor's own `(dev, ino)`
    /// tells that the file in hand is the one already held; two listings that agree do
    /// not. The follower must not adopt `A` as its successor and replay it.
    #[test]
    fn successor_is_accepted_by_the_opened_descriptor_identity_not_by_the_listing() {
        for finishing in [false, true] {
            let (_dir, root, cdir) = final_drain_fixture(
                "default_rollback_2525",
                b"2026-01-01T00:00:01Z stdout F a-0\n2026-01-01T00:00:01Z stdout F a-1\n",
            );
            let log_path = cdir.join("0.log");
            let rotated = cdir.join("0.log.20260101-000001");
            // Not a generation name: keeps `B` alive while `A` sits at the path.
            let parked = cdir.join("parked-replacement");
            let (mut follower, _) = follow_attempt0(&root, "default_rollback_2525");
            assert_eq!(
                follower.poll_batch().unwrap().chunks.concat(),
                b"a-0\na-1\n"
            );

            std::fs::rename(&log_path, &rotated).unwrap();
            std::fs::write(&log_path, b"2026-01-01T00:00:02Z stdout F b-0\n").unwrap();

            let fired = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (hook_fired, hook_log, hook_rotated) = (Arc::clone(&fired), log_path, rotated);
            follower.set_test_hook(move |point| {
                let step = hook_fired.load(std::sync::atomic::Ordering::SeqCst);
                if point == TestPoint::BeforeOpenNext && step == 0 {
                    // Listed and statted as `B`; now `A` is back at the path.
                    std::fs::rename(&hook_log, &parked).unwrap();
                    std::fs::rename(&hook_rotated, &hook_log).unwrap();
                    hook_fired.store(1, std::sync::atomic::Ordering::SeqCst);
                } else if point == TestPoint::AfterOpenNext && step == 1 {
                    // Opened (`A`); the second listing sees `B` at the path again.
                    std::fs::rename(&hook_log, &hook_rotated).unwrap();
                    std::fs::rename(&parked, &hook_log).unwrap();
                    hook_fired.store(2, std::sync::atomic::Ordering::SeqCst);
                }
            });
            let out = if finishing {
                follower.stop_following();
                drain_to_done(&mut follower).0
            } else {
                drain_live(&mut follower)
            };
            assert_eq!(
                fired.load(std::sync::atomic::Ordering::SeqCst),
                2,
                "finishing={finishing}: the two swaps were never injected"
            );
            assert_eq!(
                out, "b-0\n",
                "finishing={finishing}: a descriptor of the held log was adopted as its successor"
            );
        }
    }

    /// R5 finding 1, second interleaving: the follower already switched to the
    /// replacement `B` when kubelet restores `A` over the path. `A` is the generation it
    /// read before `B` and still holds pinned: it resumes `A` at its cursor.
    #[test]
    fn rotation_rolled_back_after_the_switch_resumes_the_previous_generation() {
        for finishing in [false, true] {
            let (_dir, root, cdir) = final_drain_fixture(
                "default_rollback_2424",
                b"2026-01-01T00:00:01Z stdout F a-0\n",
            );
            let log_path = cdir.join("0.log");
            let rotated = cdir.join("0.log.20260101-000001");
            let (mut follower, _) = follow_attempt0(&root, "default_rollback_2424");
            assert_eq!(follower.poll_batch().unwrap().chunks.concat(), b"a-0\n");

            std::fs::rename(&log_path, &rotated).unwrap();
            std::fs::write(&log_path, b"2026-01-01T00:00:02Z stdout F b-0\n").unwrap();
            assert_eq!(drain_live(&mut follower), "b-0\n");

            // Rollback: `A` renamed back over the path (unlinking `B`), then appended to.
            std::fs::rename(&rotated, &log_path).unwrap();
            append(&log_path, b"2026-01-01T00:00:03Z stdout F a-late\n");
            let out = if finishing {
                follower.stop_following();
                drain_to_done(&mut follower).0
            } else {
                drain_live(&mut follower)
            };
            assert_eq!(
                out, "a-late\n",
                "finishing={finishing}: the restored generation was replayed from offset 0"
            );
        }
    }

    /// How kubelet's second rotation leaves the first rotated generation (`A`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum OldGeneration {
        /// Still present under its timestamp name (not what kubelet does, but legal).
        Retained,
        /// Compressed: `.gz` written, plain file removed (kubelet's `compressLog`).
        Compressed,
        /// Removed as an excess file (kubelet's `removeExcessLogs`).
        Removed,
    }

    /// R5 finding 2 (P0): two completed rotations between two looks at the log.
    ///
    /// The follower is caught up on `A` (and, say, blocked on a slow client). The attempt
    /// rotates twice: `A` -> `B` -> `C`. `B` is still on disk under its timestamp name and
    /// `C` is the current `0.log`. Every complete line of `A`'s tail, `B` and `C` must be
    /// delivered once, in rotation order, whether the attempt is still running or was
    /// then superseded by attempt 1, and however kubelet left `A` behind.
    #[test]
    fn two_rotations_deliver_every_retained_generation_in_order() {
        for finishing in [false, true] {
            for old in [
                OldGeneration::Retained,
                OldGeneration::Compressed,
                OldGeneration::Removed,
            ] {
                let (_dir, root, cdir) =
                    final_drain_fixture("default_abc_2525", b"2026-01-01T00:00:01Z stdout F a-0\n");
                let log_path = cdir.join("0.log");
                let (mut follower, _) = follow_attempt0(&root, "default_abc_2525");
                let b1 = follower.poll_batch().unwrap();
                assert_eq!(b1.chunks.concat(), b"a-0\n");
                assert!(b1.wait_for_more);

                // Rotation 1: A -> 0.log.<t1> (the runtime flushes one more line into it),
                // B becomes 0.log.
                let a_rotated = cdir.join("0.log.20260101-000001");
                std::fs::rename(&log_path, &a_rotated).unwrap();
                append(&a_rotated, b"2026-01-01T00:00:02Z stdout F a-tail\n");
                std::fs::write(
                    &log_path,
                    b"2026-01-01T00:00:03Z stdout F b-0\n2026-01-01T00:00:03Z stdout F b-1\n",
                )
                .unwrap();
                // Rotation 2: kubelet first deals with A, then B -> 0.log.<t2>, C = 0.log.
                match old {
                    OldGeneration::Retained => {}
                    OldGeneration::Compressed => {
                        std::fs::write(cdir.join("0.log.20260101-000001.gz"), b"\x1f\x8b gz")
                            .unwrap();
                        std::fs::remove_file(&a_rotated).unwrap();
                    }
                    OldGeneration::Removed => std::fs::remove_file(&a_rotated).unwrap(),
                }
                std::fs::rename(&log_path, cdir.join("0.log.20260101-000002")).unwrap();
                std::fs::write(&log_path, b"2026-01-01T00:00:04Z stdout F c-0\n").unwrap();

                let out = if finishing {
                    // Attempt 1 starts: the follower of attempt 0 is superseded.
                    std::fs::write(
                        cdir.join("1.log"),
                        b"2026-01-01T00:00:05Z stdout F new-attempt\n",
                    )
                    .unwrap();
                    follower.stop_following();
                    drain_to_done(&mut follower).0
                } else {
                    drain_live(&mut follower)
                };
                assert_eq!(
                    out, "a-tail\nb-0\nb-1\nc-0\n",
                    "finishing={finishing} old={old:?}: every retained generation, in order"
                );
            }
        }
    }

    /// R5 finding 2: generations that can no longer be read are skipped without error,
    /// and only kubelet's own rotated names are ever treated as generations.
    ///
    /// `A` (held) was removed, `B` exists only as `.gz`, `C` is retained and `D` is the
    /// current file. Also present: a compression temp file, a plain file whose `.gz`
    /// already exists (leftover of an interrupted compression), a logrotate-style
    /// `0.log.1`, a symlink with a rotated name, and another attempt's rotated file. The
    /// stream is `A`'s tail, `C`, `D`: `B`'s lines are not recoverable (kubelet's own
    /// follower would not read `C` either, it reopens only `0.log`).
    #[test]
    fn compressed_removed_and_foreign_siblings_are_skipped_without_error() {
        for finishing in [false, true] {
            let (dir, root, cdir) =
                final_drain_fixture("default_skip_2626", b"2026-01-01T00:00:01Z stdout F a-0\n");
            let log_path = cdir.join("0.log");
            let line = |text: &str| format!("2026-01-01T00:00:03Z stdout F {text}\n");
            // Pre-existing leftover of an earlier interrupted compression (already on disk
            // before `0.log` is opened -> suppressed by generation identity, not ctime).
            std::fs::write(cdir.join("0.log.20260101-000000"), line("stale-plain")).unwrap();
            std::fs::write(cdir.join("0.log.20260101-000000.gz"), b"\x1f\x8b").unwrap();
            let (mut follower, _) = follow_attempt0(&root, "default_skip_2626");
            assert_eq!(follower.poll_batch().unwrap().chunks.concat(), b"a-0\n");

            append(&log_path, b"2026-01-01T00:00:02Z stdout F a-tail\n");
            std::fs::remove_file(&log_path).unwrap(); // A: removed, still held open
            std::fs::write(cdir.join("0.log.20260101-000002.gz"), b"\x1f\x8b B").unwrap();
            std::fs::write(cdir.join("0.log.20260101-000003"), line("c-0")).unwrap();
            std::fs::write(&log_path, line("d-0")).unwrap();
            // Never generations:
            std::fs::write(cdir.join("0.log.20260101-000002.tmp"), line("tmp")).unwrap();
            std::fs::write(cdir.join("0.log.1"), line("logrotate-style")).unwrap();
            std::fs::write(cdir.join("1.log.20260101-000009"), line("other-attempt")).unwrap();
            let outside = dir.path().join("outside.log");
            std::fs::write(&outside, line("outside-the-directory")).unwrap();
            std::os::unix::fs::symlink(&outside, cdir.join("0.log.20260101-000004")).unwrap();

            let out = if finishing {
                follower.stop_following();
                drain_to_done(&mut follower).0
            } else {
                drain_live(&mut follower)
            };
            assert_eq!(out, "a-tail\nc-0\nd-0\n", "finishing={finishing}");
        }
    }

    /// R5 finding 3 (P1): copytruncate must not drop a CRI partial that was already
    /// consumed. The follower buffered `stdout P prefix-`; the same inode is truncated;
    /// the runtime continues the logical line with `stdout F suffix`. The client gets
    /// `prefix-suffix`, for a running attempt and in the final drain. If the file stays
    /// empty, the pending partial is flushed when the stream ends.
    #[test]
    fn copytruncate_preserves_an_already_consumed_cri_partial() {
        let partial = "2026-01-01T00:00:01Z stdout P prefix-\n";
        let full = "2026-01-01T00:00:02Z stdout F suffix\n";
        // Unrelated stream: its own partial must survive the rewind too.
        let err_partial = "2026-01-01T00:00:01Z stderr P err-\n";
        let cases: [(&str, bool, String, &str); 4] = [
            (
                "live continuation",
                false,
                full.to_owned(),
                "prefix-suffix\n",
            ),
            (
                "final continuation",
                true,
                full.to_owned(),
                "prefix-suffix\nerr-",
            ),
            // Pending partials are flushed as written (no invented newline).
            ("final, emptied", true, String::new(), "prefix-err-"),
            (
                "final, continuation without newline",
                true,
                full.trim_end().to_owned(),
                "prefix-suffix\nerr-",
            ),
        ];
        for (label, finishing, rewritten, want) in cases {
            let (_dir, root, cdir) = final_drain_fixture(
                "default_ctpartial_2727",
                format!("{partial}{err_partial}").as_bytes(),
            );
            let log_path = cdir.join("0.log");
            let (mut follower, _) = follow_attempt0(&root, "default_ctpartial_2727");
            // The partials are consumed and buffered before the truncation.
            let b1 = follower.poll_batch().unwrap();
            assert!(b1.chunks.is_empty() && b1.wait_for_more, "{label}");

            rewrite_in_place(&log_path, rewritten.as_bytes());
            let out = if finishing {
                follower.stop_following();
                drain_to_done(&mut follower).0
            } else {
                drain_live(&mut follower)
            };
            assert_eq!(out, want, "{label}");
        }
    }

    /// R5 finding 4 (P1), the reviewer's ordering: a rewrite that lands inside the final
    /// poll, between the prefix check and the read.
    ///
    /// The follower consumed `A`. The final poll's check still sees `A`; then the file
    /// becomes `B + C` (same inode, `B` as long as `A`). Reading on from the stale offset
    /// would yield `C`, and the later divergence check would append `B + C` to a batch
    /// that already holds `C` (`A, C, B, C`). Nothing staged by a poll may be published
    /// until that poll's view is known consistent: the stream is `A, B, C`.
    ///
    /// Both shapes: nothing unread at the check, and an unread record `D` at the check
    /// (so a read at the stale offset really happens).
    #[test]
    fn final_drain_rewrite_between_check_and_read_publishes_nothing_stale() {
        let a = "2026-01-01T00:00:01Z stdout F AAAA-1111\n";
        let b = "2026-01-01T00:00:02Z stdout F BBBB-2222\n";
        let c = "2026-01-01T00:00:03Z stdout F CCCC-3333\n";
        let d = "2026-01-01T00:00:01Z stdout F DDDD-4444-unread-when-checked\n";
        assert_eq!(a.len(), b.len());
        for unread_at_check in [false, true] {
            let (_dir, root, cdir) = final_drain_fixture("default_race_2828", a.as_bytes());
            let log_path = cdir.join("0.log");
            let (mut follower, _) = follow_attempt0(&root, "default_race_2828");
            let b1 = follower.poll_batch().unwrap();
            assert_eq!(b1.chunks.concat(), b"AAAA-1111\n");
            assert!(b1.wait_for_more);
            if unread_at_check {
                append(&log_path, d.as_bytes());
            }

            let fired = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (hook_fired, hook_log) = (Arc::clone(&fired), log_path);
            let rewritten = format!("{b}{c}");
            follower.set_test_hook(move |point| {
                if point == TestPoint::AfterPrefixCheck
                    && hook_fired.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0
                {
                    rewrite_in_place(&hook_log, rewritten.as_bytes());
                }
            });
            follower.stop_following();
            let (drained, polls) = drain_to_done(&mut follower);
            assert!(fired.load(std::sync::atomic::Ordering::SeqCst) >= 1);
            assert_eq!(
                drained, "BBBB-2222\nCCCC-3333\n",
                "unread_at_check={unread_at_check}: the rewritten file exactly once, in order"
            );
            assert!(
                polls <= 3,
                "unread_at_check={unread_at_check}: {polls} polls"
            );
        }
    }

    /// R5 finding 4 (P1), related case: the rewrite keeps the first and last 64 consumed
    /// bytes *and* the file grows, so the sampled ends match and the length check sees an
    /// append. The final drain re-verifies the whole consumed prefix whenever the file's
    /// view changed, so the changed record in the middle is not silently omitted.
    #[test]
    fn final_drain_verifies_the_prefix_even_when_the_ends_match_and_the_file_grew() {
        use std::os::unix::fs::FileExt;

        let head = format!("2026-01-01T00:00:01Z stdout F HEAD-{}\n", "H".repeat(90));
        let mid_v1 = format!("2026-01-01T00:00:02Z stdout F MID1-{}\n", "A".repeat(400));
        let mid_v2 = format!("2026-01-01T00:00:02Z stdout F MID2-{}\n", "B".repeat(400));
        let tail = format!("2026-01-01T00:00:03Z stdout F TAIL-{}\n", "T".repeat(90));
        let grown = "2026-01-01T00:00:04Z stdout F GROWN\n";
        assert_eq!(mid_v1.len(), mid_v2.len());
        let (_dir, root, cdir) = final_drain_fixture(
            "default_midgrow_2929",
            format!("{head}{mid_v1}{tail}").as_bytes(),
        );
        let log_path = cdir.join("0.log");
        let (mut follower, _) = follow_attempt0(&root, "default_midgrow_2929");
        let b1 = follower.poll_batch().unwrap();
        assert!(b1.wait_for_more);
        assert!(
            String::from_utf8(b1.chunks.concat())
                .unwrap()
                .contains("MID1-")
        );

        // Rewrite only the middle record in place and append: head and tail fingerprints
        // of the consumed prefix are untouched and the file is longer.
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&log_path)
            .unwrap();
        f.write_at(mid_v2.as_bytes(), head.len() as u64).unwrap();
        drop(f);
        append(&log_path, grown.as_bytes());

        follower.stop_following();
        let (drained, _) = drain_to_done(&mut follower);
        let mut want = String::new();
        for raw_line in format!("{head}{mid_v2}{tail}{grown}").lines() {
            want.push_str(raw_line.splitn(4, ' ').nth(3).unwrap());
            want.push('\n');
        }
        assert_eq!(
            drained, want,
            "the rewritten file exactly once: the changed middle record must not be omitted"
        );
    }

    /// R5 finding 4 (P1), the staged bytes themselves: an unread record `LATE` is on disk
    /// when the final drain validates the consumed prefix, and between that check and the
    /// read the *middle* of the consumed prefix is rewritten in place. The sampled ends
    /// still match after the read, so only comparing the file's view before and after the
    /// read tells that `LATE` was staged against a prefix that is no longer the validated
    /// one. It must not be published on its own ahead of the rewritten file.
    #[test]
    fn final_drain_discards_staged_bytes_when_the_prefix_changed_during_the_read() {
        use std::os::unix::fs::FileExt;

        let head = format!("2026-01-01T00:00:01Z stdout F HEAD-{}\n", "H".repeat(90));
        let mid_v1 = format!("2026-01-01T00:00:02Z stdout F MID1-{}\n", "A".repeat(400));
        let mid_v2 = format!("2026-01-01T00:00:02Z stdout F MID2-{}\n", "B".repeat(400));
        let tail = format!("2026-01-01T00:00:03Z stdout F TAIL-{}\n", "T".repeat(90));
        let late = "2026-01-01T00:00:04Z stdout F LATE\n";
        assert_eq!(mid_v1.len(), mid_v2.len());
        let (_dir, root, cdir) = final_drain_fixture(
            "default_midrace_2930",
            format!("{head}{mid_v1}{tail}").as_bytes(),
        );
        let log_path = cdir.join("0.log");
        let (mut follower, _) = follow_attempt0(&root, "default_midrace_2930");
        let b1 = follower.poll_batch().unwrap();
        assert!(b1.wait_for_more);
        assert!(
            String::from_utf8(b1.chunks.concat())
                .unwrap()
                .contains("MID1-")
        );
        append(&log_path, late.as_bytes());

        let fired = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (hook_fired, hook_log, hook_mid, hook_at) = (
            Arc::clone(&fired),
            log_path,
            mid_v2.clone(),
            head.len() as u64,
        );
        follower.set_test_hook(move |point| {
            if point == TestPoint::AfterPrefixCheck
                && hook_fired.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0
            {
                // Advance past one coarse kernel timestamp tick (Linux < 6.13 without
                // multigrain timestamps) so the same-length in-place middle rewrite
                // produces a distinct `FileView` timestamp from the `late` append above.
                std::thread::sleep(Duration::from_millis(25));
                let f = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&hook_log)
                    .unwrap();
                f.write_at(hook_mid.as_bytes(), hook_at).unwrap();
            }
        });
        follower.stop_following();
        let (drained, _) = drain_to_done(&mut follower);
        assert!(fired.load(std::sync::atomic::Ordering::SeqCst) >= 1);
        let mut want = String::new();
        for raw_line in format!("{head}{mid_v2}{tail}{late}").lines() {
            want.push_str(raw_line.splitn(4, ' ').nth(3).unwrap());
            want.push('\n');
        }
        assert_eq!(
            drained, want,
            "the rewritten file exactly once, in order: nothing staged before the rewrite \
             may be published"
        );
    }

    /// R5 finding 5 (P1): one poll, one raw-read budget, across every generation.
    ///
    /// The old inode holds ~60 KiB of unread records that `sinceTime` excludes (so reading
    /// them emits nothing), and the rotated replacement holds more than a batch. Counting
    /// *output* would let one poll read both; every poll's raw-read delta is asserted
    /// here (`poll_counted`), for a running attempt and in the final drain.
    #[test]
    fn one_poll_reads_at_most_one_batch_across_generations() {
        for finishing in [false, true] {
            let (_dir, root, cdir) = final_drain_fixture(
                "default_budget_3030",
                b"2026-01-01T00:00:01Z stdout F excluded-first\n",
            );
            let log_path = cdir.join("0.log");
            let target = ConfinedLogTarget::cri(
                root,
                "default_budget_3030".into(),
                "app".into(),
                "0.log".into(),
            )
            .unwrap();
            let (mut follower, initial) = LogFollower::open_confined(
                target,
                LogOptions {
                    follow: true,
                    since_time: Timestamp::parse_rfc3339("2026-01-01T00:00:10Z"),
                    ..LogOptions::default()
                },
                Timestamp::now(),
            )
            .unwrap();
            assert!(initial.is_empty());
            let b1 = poll_counted(&mut follower);
            assert!(b1.chunks.is_empty() && b1.wait_for_more);

            let (excluded, _) = cri_lines("2026-01-01T00:00:02Z", "excluded", 60 * 1024);
            let (replacement, want) =
                cri_lines("2026-01-01T00:00:20Z", "kept", 2 * BATCH_BYTES + 4321);
            let rotated = cdir.join("0.log.20260101-000001");
            std::fs::rename(&log_path, &rotated).unwrap();
            append(&rotated, excluded.as_bytes());
            std::fs::write(&log_path, &replacement).unwrap();

            let read_before = follower.total_bytes_read();
            let out = if finishing {
                follower.stop_following();
                drain_to_done(&mut follower).0
            } else {
                drain_live(&mut follower)
            };
            assert!(
                out == want,
                "finishing={finishing}: got {} lines, want {}",
                out.lines().count(),
                want.lines().count()
            );
            // Nothing is read twice either: the old tail, the replacement, one small
            // prefix digest and the fingerprint probes.
            let read = follower.total_bytes_read() - read_before;
            let payload = (excluded.len() + replacement.len()) as u64;
            assert!(
                read <= payload + 8 * 1024,
                "finishing={finishing}: read {read} bytes for a {payload}-byte payload"
            );
        }
    }

    /// R5 finding 5 (P1): the full-prefix digest is incremental.
    ///
    /// A timestamp change at equal-length EOF (a `touch`, or the `ctime` change of the
    /// rename that rotates the file) makes the follower re-verify the whole consumed
    /// prefix. That used to be one unbounded `pread` loop inside a single poll; now every
    /// poll stays within [`BATCH_BYTES`], the digest resumes across polls, and it still
    /// catches a middle-of-file rewrite afterwards.
    #[test]
    fn prefix_digest_is_bounded_per_poll_and_resumable() {
        use std::os::unix::fs::FileExt;

        let (raw, want) = cri_lines("2026-01-01T00:00:01Z", "big", 5 * BATCH_BYTES + 999);
        let (_dir, root, cdir) = final_drain_fixture("default_digest_3131", raw.as_bytes());
        let log_path = cdir.join("0.log");
        let (mut follower, _) = follow_attempt0(&root, "default_digest_3131");
        assert!(drain_live(&mut follower) == want);
        let prefix = raw.len() as u64;

        // 1. Equal length, new mtime: verified over several bounded polls, no output.
        std::fs::File::options()
            .write(true)
            .open(&log_path)
            .unwrap()
            .set_modified(SystemTime::now() + Duration::from_secs(5))
            .unwrap();
        let read_before = follower.total_bytes_read();
        let mut polls = 0usize;
        loop {
            let b = poll_counted(&mut follower);
            assert!(b.chunks.is_empty() && !b.done);
            polls += 1;
            if b.wait_for_more {
                break;
            }
            assert!(polls < 32, "prefix digest never completed");
        }
        let read = follower.total_bytes_read() - read_before;
        assert!(
            polls >= 5,
            "a {prefix}-byte prefix was verified in {polls} poll(s)"
        );
        assert!(
            (prefix..=prefix + 16 * 1024).contains(&read),
            "the digest read {read} bytes for a {prefix}-byte prefix"
        );
        // Verified: an idle poll costs only the fingerprint probe again.
        let idle_before = follower.total_bytes_read();
        assert!(poll_counted(&mut follower).wait_for_more);
        assert!(follower.total_bytes_read() - idle_before <= 2 * FINGERPRINT_LEN as u64);

        // 2. A same-length rewrite in the middle (ends untouched) is still detected by
        //    the incremental digest, and the rewritten file is then re-read in batches.
        let needle = "big-0002000";
        let at = raw.find(needle).unwrap();
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&log_path)
            .unwrap();
        f.write_at(b"BIG", at as u64).unwrap();
        drop(f);
        let reread = drain_live(&mut follower);
        assert!(
            reread == want.replace(needle, "BIG-0002000"),
            "middle rewrite not re-emitted exactly once ({} lines)",
            reread.lines().count()
        );

        // 3. Rotation: the rename only changes the old inode's ctime. Verifying its
        //    prefix and switching to the replacement stays within the budget per poll.
        std::fs::rename(&log_path, cdir.join("0.log.20260101-000001")).unwrap();
        std::fs::write(&log_path, b"2026-01-01T00:00:09Z stdout F after-rotate\n").unwrap();
        assert_eq!(drain_live(&mut follower), "after-rotate\n");
    }

    // ---- R6 ----

    /// `<attempt>.log.<stamp>` as `rustkube-rt` names a generation rotated `n`
    /// nanoseconds into 2026-01-01T00:00:01Z (the shared formatter, not a literal).
    fn rt_stamped(cdir: &Path, n: u32) -> PathBuf {
        cdir.join(format!(
            "0.log.{}",
            rk_crilog::RotationStamp::from_unix(1_767_225_601, n)
        ))
    }

    fn line(text: &str) -> Vec<u8> {
        format!("2026-01-01T00:00:03Z stdout F {text}\n").into_bytes()
    }

    /// R6 finding 1 (P0): the generations `rustkube-rt` itself leaves on disk
    /// (`0.log.YYYYMMDD-HHMMSS.nnnnnnnnn`) are generations. Caught up on `A`, then
    /// `A -> B -> C` with `B` still retained: `B` must not be skipped, running or ended.
    /// (The same walk over files produced by the real writer is
    /// `rustkube-server-single`'s `log_follow` suite.)
    #[test]
    fn rustkube_rt_stamped_generations_are_walked_in_rotation_order() {
        for finishing in [false, true] {
            let (_dir, root, cdir) = final_drain_fixture("default_rt_2828", &line("a-0"));
            let log_path = cdir.join("0.log");
            let (mut follower, _) = follow_attempt0(&root, "default_rt_2828");
            assert_eq!(follower.poll_batch().unwrap().chunks.concat(), b"a-0\n");

            std::fs::rename(&log_path, rt_stamped(&cdir, 5)).unwrap();
            append(&rt_stamped(&cdir, 5), &line("a-tail"));
            std::fs::write(&log_path, [line("b-0"), line("b-1")].concat()).unwrap();
            // Same clock tick: the writer stamps the next generation 1 ns later.
            std::fs::rename(&log_path, rt_stamped(&cdir, 6)).unwrap();
            std::fs::write(&log_path, line("c-0")).unwrap();

            let out = if finishing {
                follower.stop_following();
                drain_to_done(&mut follower).0
            } else {
                drain_live(&mut follower)
            };
            assert_eq!(out, "a-tail\nb-0\nb-1\nc-0\n", "finishing={finishing}");
        }
    }

    /// R6 finding 1: upstream kubelet with a wall clock that repeats a second. `A` was
    /// rotated to `0.log.T`; the next rotation compresses it (`0.log.T.gz`, `A` removed)
    /// and renames `B` to the very same `0.log.T`. `B` is a fresh generation, not the
    /// leftover of an interrupted compression, and must be delivered.
    #[test]
    fn fresh_generation_sharing_its_stamp_with_a_compressed_one_is_delivered() {
        for finishing in [false, true] {
            let (_dir, root, cdir) = final_drain_fixture("default_same_2929", &line("a-0"));
            let log_path = cdir.join("0.log");
            let stamped = cdir.join("0.log.20260101-000001");
            let (mut follower, _) = follow_attempt0(&root, "default_same_2929");
            assert_eq!(follower.poll_batch().unwrap().chunks.concat(), b"a-0\n");

            std::fs::rename(&log_path, &stamped).unwrap();
            std::fs::write(&log_path, line("b-0")).unwrap();
            // Second rotation, same second: compress A, then B takes A's old name.
            std::fs::write(cdir.join("0.log.20260101-000001.gz"), b"\x1f\x8b A").unwrap();
            std::fs::remove_file(&stamped).unwrap();
            std::fs::rename(&log_path, &stamped).unwrap();
            std::fs::write(&log_path, line("c-0")).unwrap();

            let out = if finishing {
                follower.stop_following();
                drain_to_done(&mut follower).0
            } else {
                drain_live(&mut follower)
            };
            assert_eq!(out, "b-0\nc-0\n", "finishing={finishing}");
        }
    }

    /// R6 finding 2 (P0): the anchor loses its name after the follower pinned it and
    /// before the directory is listed. `A` is caught up and already rotated; then, in
    /// exactly that window, kubelet's next rotation compresses and removes `A`, renames
    /// `B` and starts `C`. Both listings then agree (`B`, `C`; no `A`), so only a link
    /// state sampled by the listing itself tells that `A` is gone and `B` is its
    /// successor. With a link state taken before the listing, `B` is skipped.
    #[test]
    fn anchor_unlinked_after_it_was_pinned_and_before_the_listing_does_not_skip_a_generation() {
        for finishing in [false, true] {
            let (_dir, root, cdir) = final_drain_fixture("default_stale_3030", &line("a-0"));
            let log_path = cdir.join("0.log");
            let a_rotated = cdir.join("0.log.20260101-000001");
            let (mut follower, _) = follow_attempt0(&root, "default_stale_3030");
            assert_eq!(follower.poll_batch().unwrap().chunks.concat(), b"a-0\n");

            std::fs::rename(&log_path, &a_rotated).unwrap();
            std::fs::write(&log_path, line("b-0")).unwrap();

            let fired = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (hook_fired, hook_log, hook_a, hook_dir) =
                (Arc::clone(&fired), log_path, a_rotated, cdir);
            follower.set_test_hook(move |point| {
                if point == TestPoint::BeforeListing
                    && hook_fired.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0
                {
                    std::fs::write(hook_dir.join("0.log.20260101-000001.gz"), b"\x1f\x8b A")
                        .unwrap();
                    std::fs::remove_file(&hook_a).unwrap();
                    std::fs::rename(&hook_log, hook_dir.join("0.log.20260101-000002")).unwrap();
                    std::fs::write(&hook_log, line("c-0")).unwrap();
                }
            });
            let out = if finishing {
                follower.stop_following();
                drain_to_done(&mut follower).0
            } else {
                drain_live(&mut follower)
            };
            assert!(
                fired.load(std::sync::atomic::Ordering::SeqCst) >= 1,
                "finishing={finishing}: the second rotation was never injected"
            );
            assert_eq!(
                out, "b-0\nc-0\n",
                "finishing={finishing}: the generation between the anchor and 0.log was skipped"
            );
        }
    }

    /// R7 finding 3 (P0): containerd creates `B` and swaps its loggers before the old
    /// logger closes `A`. The follower establishes writer completion for `A`, drains `A`
    /// to its final EOF, and ONLY THEN publishes `B` — strictly in order (`a-late` before
    /// `b-0`), running or ended.
    #[test]
    fn line_written_to_the_generation_being_left_is_delivered_before_successor() {
        for finishing in [false, true] {
            let (_dir, root, cdir) = final_drain_fixture("default_late_3131", &line("a-0"));
            let log_path = cdir.join("0.log");
            let (mut follower, _) = follow_attempt0(&root, "default_late_3131");
            assert_eq!(follower.poll_batch().unwrap().chunks.concat(), b"a-0\n");

            let mut old_logger = std::fs::OpenOptions::new()
                .append(true)
                .open(&log_path)
                .unwrap();
            std::fs::rename(&log_path, rt_stamped(&cdir, 1)).unwrap();
            std::fs::write(&log_path, line("b-0")).unwrap();
            // While old_logger still holds A open, B must NOT be published yet.
            assert_eq!(
                drain_live(&mut follower),
                "",
                "finishing={finishing}: must wait for A's writer before publishing B"
            );

            old_logger.write_all(&line("a-late")).unwrap();
            drop(old_logger);
            append(&log_path, &line("b-1"));
            let out = if finishing {
                follower.stop_following();
                drain_to_done(&mut follower).0
            } else {
                drain_live(&mut follower)
            };
            assert_eq!(
                out, "a-late\nb-0\nb-1\n",
                "finishing={finishing}: A must drain before B is published"
            );
        }
    }

    /// R7 finding 3: multi-batch late writes and split lines on `A` share the poll budget
    /// (`poll_counted` asserts `BATCH_BYTES` on every poll) and drain completely before
    /// `B` is ever read.
    #[test]
    fn late_lines_on_open_writer_are_budgeted_and_drained_before_successor() {
        let (_dir, root, cdir) = final_drain_fixture("default_big_3333", &line("a-0"));
        let log_path = cdir.join("0.log");
        let (mut follower, _) = follow_attempt0(&root, "default_big_3333");
        assert_eq!(follower.poll_batch().unwrap().chunks.concat(), b"a-0\n");

        let mut old_logger = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        std::fs::rename(&log_path, rt_stamped(&cdir, 1)).unwrap();
        std::fs::write(&log_path, line("b-0")).unwrap();
        assert_eq!(drain_live(&mut follower), "");

        // 2.5 batches of late lines on A, then the first half of one more, while B grows.
        let (raw, emitted) = cri_lines("2026-01-01T00:00:04Z", "late", 5 * BATCH_BYTES / 2);
        old_logger.write_all(raw.as_bytes()).unwrap();
        old_logger
            .write_all(b"2026-01-01T00:00:05Z stdout F torn-")
            .unwrap();
        append(&log_path, &line("b-1"));
        // All complete lines of A are published, and B is STILL held back because A's writer is open!
        assert_eq!(drain_live(&mut follower), emitted);

        old_logger.write_all(b"line\n").unwrap();
        old_logger
            .write_all(b"2026-01-01T00:00:06Z stdout F never-finished")
            .unwrap();
        drop(old_logger);
        // Once A's writer closes, A's remaining bytes (including unterminated last line)
        // flush in order, THEN B's lines follow!
        assert_eq!(
            drain_live(&mut follower),
            "torn-line\nnever-finished\nb-0\nb-1\n"
        );
    }

    /// R6 finding 7 (P1): a long-lived container directory holds every earlier
    /// attempt's log and its rotated generations. None of them is a generation of the
    /// followed log, and no number of them may fail a healthy follow or hide a retained
    /// generation. More than the old 4096-entry cap of unrelated names, two rotations.
    #[test]
    fn unrelated_directory_entries_neither_fail_a_follow_nor_hide_a_generation() {
        for finishing in [false, true] {
            let (_dir, root, cdir) = final_drain_fixture("default_busy_3434", &line("a-0"));
            let log_path = cdir.join("0.log");
            for attempt in 1..=2600u32 {
                std::fs::write(cdir.join(format!("{attempt}.log")), b"").unwrap();
                let stamp = rk_crilog::RotationStamp::from_unix(1_767_225_601, attempt);
                std::fs::write(cdir.join(format!("{attempt}.log.{stamp}")), b"").unwrap();
            }
            let (mut follower, _) = follow_attempt0(&root, "default_busy_3434");
            assert_eq!(follower.poll_batch().unwrap().chunks.concat(), b"a-0\n");

            std::fs::rename(&log_path, rt_stamped(&cdir, 1)).unwrap();
            std::fs::write(&log_path, line("b-0")).unwrap();
            std::fs::rename(&log_path, rt_stamped(&cdir, 2)).unwrap();
            std::fs::write(&log_path, line("c-0")).unwrap();

            let out = if finishing {
                follower.stop_following();
                drain_to_done(&mut follower).0
            } else {
                drain_live(&mut follower)
            };
            assert_eq!(out, "b-0\nc-0\n", "finishing={finishing}");
        }
    }

    /// R6 finding 6: opening a stream tells "this attempt's file is not there right now"
    /// (worth waiting for) apart from "there is no such container directory".
    #[test]
    fn open_for_stream_classifies_a_missing_attempt_file() {
        let (_dir, root, cdir) = final_drain_fixture("default_gap_3535", &line("attempt-0"));
        std::fs::write(
            rt_stamped(&cdir, 1).with_file_name("1.log.20260101-000001"),
            b"",
        )
        .unwrap();
        let target = |pod_dir: &str, file: &str| {
            ConfinedLogTarget::cri(root.clone(), pod_dir.into(), "app".into(), file.into()).unwrap()
        };
        let open = |t: ConfinedLogTarget| {
            LogFollower::open_for_stream(
                t,
                LogOptions::default(),
                Timestamp::now(),
                DEFAULT_MAX_TAIL_BYTES,
            )
        };
        let gap = open(target("default_gap_3535", "1.log")).unwrap_err();
        assert!(gap.is_missing_log_file_only(), "{gap}");
        assert_eq!(gap.kind(), crate::ErrorKind::NotFound);
        let gone = open(target("default_nopod_3535", "1.log")).unwrap_err();
        assert!(!gone.is_missing_log_file_only(), "{gone}");
        assert_eq!(gone.kind(), crate::ErrorKind::NotFound);
        assert!(open(target("default_gap_3535", "0.log")).is_ok());
    }

    /// R7 finding 3 (P0): a delayed writer holding generation A open across one or two
    /// rotations must NEVER allow B (or C) to be published before A's late lines, drop
    /// A's descriptor on a second rotation, or mix a CRI partial (`P`) across generations.
    #[test]
    fn delayed_writer_handoff_preserves_order_across_second_rotation_and_partials() {
        for finishing in [false, true] {
            let (_dir, root, cdir) = final_drain_fixture("default_handoff_3636", &line("a-0"));
            let log_path = cdir.join("0.log");
            let (mut follower, _) = follow_attempt0(&root, "default_handoff_3636");
            assert_eq!(follower.poll_batch().unwrap().chunks.concat(), b"a-0\n");

            let mut old_logger = std::fs::OpenOptions::new()
                .append(true)
                .open(&log_path)
                .unwrap();
            // Write a CRI partial in A before rotation; B is already readable!
            old_logger
                .write_all(b"2026-01-01T00:00:01Z stdout P a-part-\n")
                .unwrap();
            std::fs::rename(&log_path, rt_stamped(&cdir, 1)).unwrap();
            std::fs::write(&log_path, line("b-0")).unwrap();

            // Multiple polls while old_logger still holds A open: B MUST NOT be published!
            assert_eq!(
                drain_live(&mut follower),
                "",
                "finishing={finishing}: B must not be published while A's writer is still open"
            );

            // Second rotation (B -> C) happens while A's writer is STILL open!
            std::fs::rename(&log_path, rt_stamped(&cdir, 2)).unwrap();
            std::fs::write(&log_path, line("c-0")).unwrap();
            assert_eq!(
                drain_live(&mut follower),
                "",
                "finishing={finishing}: second rotation must neither publish B/C nor drop A"
            );

            // Now A's writer finishes the partial, appends a-late, and closes A.
            old_logger
                .write_all(b"2026-01-01T00:00:02Z stdout F end\n")
                .unwrap();
            old_logger.write_all(&line("a-late")).unwrap();
            drop(old_logger);

            let out = if finishing {
                follower.stop_following();
                drain_to_done(&mut follower).0
            } else {
                drain_live(&mut follower)
            };
            assert_eq!(
                out, "a-part-end\na-late\nb-0\nc-0\n",
                "finishing={finishing}: A must drain completely before B and C"
            );
        }
    }

    /// R7 finding 8 (P1): upstream-format reader across a backward clock step where a
    /// fresh plain generation `B` reuses the same second-resolution stamp as compressed
    /// `A.gz`, and `ctime(B) < ctime(A.gz)` (reversed ctime ordering). `B` has a distinct
    /// generation identity and must NOT be discarded.
    #[test]
    fn fresh_generation_with_earlier_ctime_than_same_stamp_gz_is_delivered() {
        for finishing in [false, true] {
            let (_dir, root, cdir) = final_drain_fixture("default_revctime_3737", &line("a-0"));
            let log_path = cdir.join("0.log");
            let stamped = cdir.join("0.log.20260101-000001");
            let gz = cdir.join("0.log.20260101-000001.gz");
            let (mut follower, _) = follow_attempt0(&root, "default_revctime_3737");
            assert_eq!(follower.poll_batch().unwrap().chunks.concat(), b"a-0\n");

            // A rotates to stamped, B is created as 0.log, A is removed, B takes stamped.
            std::fs::rename(&log_path, &stamped).unwrap();
            std::fs::write(&log_path, line("b-0")).unwrap();
            std::fs::remove_file(&stamped).unwrap();
            std::fs::rename(&log_path, &stamped).unwrap();
            std::fs::write(&log_path, line("c-0")).unwrap();
            // Simulate reversed ctime ordering (clock step back before B's rename):
            // create `.gz` strictly AFTER `stamped` so `ctime(plain B) < ctime(.gz)`.
            std::thread::sleep(Duration::from_millis(30));
            std::fs::write(&gz, b"\x1f\x8b A").unwrap();
            let plain_meta = std::fs::metadata(&stamped).unwrap();
            let gz_meta = std::fs::metadata(&gz).unwrap();
            assert!(
                (plain_meta.ctime(), plain_meta.ctime_nsec())
                    < (gz_meta.ctime(), gz_meta.ctime_nsec()),
                "fixture must have reversed ctime: plain < gz"
            );

            let out = if finishing {
                follower.stop_following();
                drain_to_done(&mut follower).0
            } else {
                drain_live(&mut follower)
            };
            assert_eq!(out, "b-0\nc-0\n", "finishing={finishing}");
        }
    }

    /// R7 P2: a directory scan that hits `max_scan` reports `scan_truncated = true`
    /// rather than silently pretending the listing is complete.
    #[test]
    fn truncated_directory_scan_sets_scan_truncated_flag() {
        let (_dir, root, cdir) = final_drain_fixture("default_trunc_3838", &line("a-0"));
        for i in 1..=6u32 {
            std::fs::write(rt_stamped(&cdir, i), line(&format!("g-{i}"))).unwrap();
        }
        let root_fd = open_root_dir_fd(&root).unwrap();
        let dir = ConfinedLogDir::open(
            root_fd.as_fd(),
            &["default_trunc_3838".into(), "app".into()],
        )
        .unwrap();
        let partial = dir.rotated_generations("0.log", 16, 2).unwrap();
        assert!(partial.scan_truncated, "scan at cap 2 must mark truncated");
        let full = dir.rotated_generations("0.log", 16, 100).unwrap();
        assert!(!full.scan_truncated, "full scan must not mark truncated");
        assert_eq!(full.rotated.len(), 6);
    }

    /// R9 P1-4: when `F_SETLEASE` is permanently unavailable (`WriterProbe::Unknown`) and
    /// a container stays running across multiple rotations, `poll_batch` MUST NOT silently
    /// stall on `Wait` forever (which would freeze delivery and allow retention to prune
    /// later generations) and MUST NOT silently drop delayed writes: it surfaces an explicit
    /// `io::ErrorKind::Unsupported` stream error once `cur` reaches EOF needing a live switch.
    /// Conversely, if the runtime confirms completion/drain (`stop_following`) before the
    /// live switch, final drain succeeds without needing `F_SETLEASE`.
    #[test]
    fn unavailable_writer_probe_unknown_errors_on_live_rotation_instead_of_stalling() {
        // 1. Running container across multiple rotations with `WriterProbe::Unknown` fails
        //    explicitly with `Unsupported` rather than stalling indefinitely on `Wait`.
        let (_dir, root, cdir) = final_drain_fixture("default_unknown_probe_4141", &line("a-0"));
        let log_path = cdir.join("0.log");
        let (mut follower, _) = follow_attempt0(&root, "default_unknown_probe_4141");
        follower.probe_override = Some(crate::sys::WriterProbe::Unknown);
        assert_eq!(follower.poll_batch().unwrap().chunks.concat(), b"a-0\n");

        // Multiple rotations occur while the container stays running.
        std::fs::rename(&log_path, rt_stamped(&cdir, 1)).unwrap();
        std::fs::write(&log_path, line("b-0")).unwrap();
        std::fs::rename(&log_path, rt_stamped(&cdir, 2)).unwrap();
        std::fs::write(&log_path, line("c-0")).unwrap();

        let err = follower
            .poll_batch()
            .expect_err("live rotation under WriterProbe::Unknown must fail explicitly, not stall");
        assert_eq!(
            err.kind(),
            io::ErrorKind::Unsupported,
            "expected Unsupported error on live rotation without lease probe, got {err:?}"
        );

        // 2. When the runtime confirms completion/drain (`stop_following`) without needing
        //    a live lease-based switch, final drain still delivers every generation in order.
        let (_dir2, root2, cdir2) = final_drain_fixture("default_unknown_final_4142", &line("a-0"));
        let log_path2 = cdir2.join("0.log");
        let mut old_writer = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path2)
            .unwrap();
        let (mut follower2, _) = follow_attempt0(&root2, "default_unknown_final_4142");
        follower2.probe_override = Some(crate::sys::WriterProbe::Unknown);
        assert_eq!(follower2.poll_batch().unwrap().chunks.concat(), b"a-0\n");

        std::fs::rename(&log_path2, rt_stamped(&cdir2, 1)).unwrap();
        std::fs::write(&log_path2, line("b-0")).unwrap();
        std::fs::rename(&log_path2, rt_stamped(&cdir2, 2)).unwrap();
        std::fs::write(&log_path2, line("c-0")).unwrap();
        old_writer.write_all(&line("a-late")).unwrap();
        old_writer.flush().unwrap();
        drop(old_writer);

        follower2.stop_following();
        let (rest, _) = drain_to_done(&mut follower2);
        assert_eq!(
            rest, "a-late\nb-0\nc-0\n",
            "final drain after stop_following must succeed without needing F_SETLEASE"
        );
    }

    /// R9 P2-3: even when a repeating-stamp rotator reuses BOTH the exact rotated filename
    /// AND the exact `(dev, ino)` between two scans (without an intervening scan observing
    /// the deletion, and even with identical byte length!), `SeenGenerations` distinguishes
    /// the new generation by `(len, timestamps, 64B head)` and delivers it in full.
    #[test]
    fn same_stamp_and_same_inode_reuse_between_scans_never_skips_generation() {
        let (_dir, root, cdir) = final_drain_fixture("default_samestamp_4343", &line("gen-0000"));
        let log_path = cdir.join("0.log");
        let saved_inode = cdir.join(".saved-same-stamp-inode");
        std::fs::hard_link(&log_path, &saved_inode).unwrap();
        let gen0_meta = std::fs::metadata(&log_path).unwrap();
        let reused_id = (gen0_meta.dev(), gen0_meta.ino());

        let (mut follower, _) = follow_attempt0(&root, "default_samestamp_4343");
        assert_eq!(
            follower.poll_batch().unwrap().chunks.concat(),
            b"gen-0000\n"
        );

        // Rotation 1: gen-0000 -> `t1`, gen-0001 -> `0.log`. Follower switches to gen-0001
        // and records `t1` in `seen_rotated` (prev = gen-0000).
        let t1 = rt_stamped(&cdir, 1);
        std::fs::rename(&log_path, &t1).unwrap();
        std::fs::write(&log_path, line("gen-0001")).unwrap();
        assert_eq!(drain_live(&mut follower), "gen-0001\n");

        // Rotation 2: gen-0001 -> `t2`, gen-0002 -> `0.log`. Follower moves to gen-0002
        // (gen-0000's fd is now CLOSED, while `t1` stays in `seen_rotated`!).
        let t2 = rt_stamped(&cdir, 2);
        std::fs::rename(&log_path, &t2).unwrap();
        std::fs::write(&log_path, line("gen-0002")).unwrap();
        assert_eq!(drain_live(&mut follower), "gen-0002\n");

        // Between scans (NO intervening scan sees `t1` absent!):
        // 1. Rotate anchor gen-0002 away and unlink it (retention pruned it).
        let t3 = rt_stamped(&cdir, 3);
        std::fs::rename(&log_path, &t3).unwrap();
        std::fs::remove_file(&t3).unwrap();
        // 2. Prune `t1` AND immediately replace `t1` with a new rotated file that reuses
        //    BOTH the exact filename `t1` AND the exact `(dev, ino)` of gen-0000 AND the
        //    exact same byte length (`gen-0003` vs `gen-0000`)!
        std::fs::remove_file(&t1).unwrap();
        std::fs::write(&saved_inode, line("gen-0003")).unwrap();
        std::fs::rename(&saved_inode, &t1).unwrap();
        let reused_meta = std::fs::metadata(&t1).unwrap();
        assert_eq!(
            (reused_meta.dev(), reused_meta.ino()),
            reused_id,
            "fixture must reuse exact (dev, ino) under exact same rotated stamp"
        );
        assert_eq!(
            reused_meta.len(),
            gen0_meta.len(),
            "fixture must match byte length to exercise timestamp + head fingerprint check"
        );
        std::fs::write(&log_path, line("gen-0004")).unwrap();

        // Follower MUST deliver BOTH `gen-0003` (same stamp + same inode!) AND `gen-0004`,
        // while STILL skipping untouched `t2` (`gen-0001`).
        let delivered = drain_live(&mut follower);
        assert_eq!(
            delivered, "gen-0003\ngen-0004\n",
            "same-stamp + same-inode reused generation must be delivered while untouched t2 stays skipped"
        );
    }

    /// R8 finding 6 (P1): forcing inode reuse on an intermediate rotated generation after
    /// an earlier rotated file was pruned and closed MUST NOT cause `list_successors` to
    /// skip the intermediate generation (tested both with anchor present and anchor unlinked).
    #[test]
    fn inode_reuse_on_intermediate_rotated_generation_never_skips_lines() {
        for unlink_anchor in [false, true] {
            let pod_dir = if unlink_anchor {
                "default_inoreuse_unlinked_4242"
            } else {
                "default_inoreuse_present_4242"
            };
            let (_dir, root, cdir) = final_drain_fixture(pod_dir, &line("gen-0"));
            let log_path = cdir.join("0.log");
            let saved_inode = cdir.join(".saved-inode-outside-pattern");
            // Keep a hardlink to gen-0's inode so we can deterministically force inode reuse
            // after gen-0's rotated file is pruned and closed by the follower.
            std::fs::hard_link(&log_path, &saved_inode).unwrap();
            let gen0_meta = std::fs::metadata(&log_path).unwrap();
            let reused_id = (gen0_meta.dev(), gen0_meta.ino());

            let (mut follower, _) = follow_attempt0(&root, pod_dir);
            assert_eq!(follower.poll_batch().unwrap().chunks.concat(), b"gen-0\n");

            // Rotation 1: gen-0 -> t1, gen-1 -> 0.log. Follower moves to gen-1 (prev = gen-0).
            let t1 = rt_stamped(&cdir, 1);
            std::fs::rename(&log_path, &t1).unwrap();
            std::fs::write(&log_path, line("gen-1")).unwrap();
            assert_eq!(drain_live(&mut follower), "gen-1\n");

            // Rotation 2: gen-1 -> t2, gen-2 -> 0.log. Follower moves to gen-2 (prev = gen-1;
            // gen-0's fd is now CLOSED!).
            let t2 = rt_stamped(&cdir, 2);
            std::fs::rename(&log_path, &t2).unwrap();
            std::fs::write(&log_path, line("gen-2")).unwrap();
            assert_eq!(drain_live(&mut follower), "gen-2\n");

            // Prune t1 (gen-0) and rotate gen-2 -> t3.
            std::fs::remove_file(&t1).unwrap();
            let t3 = rt_stamped(&cdir, 3);
            std::fs::rename(&log_path, &t3).unwrap();
            if unlink_anchor {
                std::fs::remove_file(&t3).unwrap();
            }

            // Force an intermediate rotated generation `t4` to reuse the EXACT `(dev, ino)`
            // of pruned `t1` (gen-0), and create gen-4 at `0.log`!
            std::fs::write(&saved_inode, line("gen-3-reused-inode")).unwrap();
            let t4 = rt_stamped(&cdir, 4);
            std::fs::rename(&saved_inode, &t4).unwrap();
            let t4_meta = std::fs::metadata(&t4).unwrap();
            assert_eq!(
                (t4_meta.dev(), t4_meta.ino()),
                reused_id,
                "fixture must deterministically reuse gen-0's (dev, ino)"
            );
            std::fs::write(&log_path, line("gen-4")).unwrap();

            // Follower MUST deliver BOTH `gen-3-reused-inode` AND `gen-4`, never skipping
            // `t4` (and never replaying `t2` even when `t3` was unlinked!).
            let delivered = drain_live(&mut follower);
            assert_eq!(
                delivered, "gen-3-reused-inode\ngen-4\n",
                "unlink_anchor={unlink_anchor}: reused-inode intermediate generation must not be skipped"
            );
        }
    }

    /// R8 finding 7 (P1): `previous=true` selects the previous attempt, and `follow=true`
    /// honors THAT attempt's actual drain/termination state — staying open for trailing
    /// writes until `AttemptState::Terminated` is reported!
    #[test]
    fn previous_follow_stays_open_for_trailing_writes_while_attempt_draining() {
        let dir = tempfile::tempdir().unwrap();
        let cdir = dir.path().join("ns_prevdrain_abc-1").join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        let log0 = cdir.join("0.log");
        std::fs::write(&log0, line("prev-before-open")).unwrap();

        // Previous attempt 0 is still draining (`AttemptState::Running`).
        let target = ConfinedLogTarget::cri(
            dir.path().to_path_buf(),
            "ns_prevdrain_abc-1".into(),
            "app".into(),
            "0.log".into(),
        )
        .unwrap()
        .with_attempt_state(crate::backend::AttemptState::Running);
        let opts = LogOptions {
            previous: true,
            follow: true,
            ..LogOptions::default()
        };
        let (mut follower, initial) =
            LogFollower::open_confined(target, opts, Timestamp::now()).unwrap();
        assert!(initial.is_empty());

        let b1 = follower.poll_batch().unwrap();
        assert_eq!(b1.chunks.concat(), b"prev-before-open\n");
        assert!(
            !b1.done && b1.wait_for_more,
            "--previous -f on a still-draining attempt must stay open, not hit early EOF"
        );

        // Trailing write arrives AFTER `--previous -f` stream opened!
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&log0)
            .unwrap();
        f.write_all(&line("prev-trailing-after-open")).unwrap();
        f.flush().unwrap();
        drop(f);

        let b2 = follower.poll_batch().unwrap();
        assert_eq!(b2.chunks.concat(), b"prev-trailing-after-open\n");
        assert!(!b2.done && b2.wait_for_more);

        // Once the previous attempt finishes draining, stop_following ends cleanly.
        follower.stop_following();
        let (rest, _) = drain_to_done(&mut follower);
        assert_eq!(rest, "");
    }

    #[test]
    fn plain_reads_skip_rotation_scan_even_for_previous_and_tail() {
        let pod = "default_plain_4344";
        let (_dir, root, cdir) = final_drain_fixture(pod, &line("selected"));
        std::fs::write(rt_stamped(&cdir, 1), line("rotated")).unwrap();
        let target =
            ConfinedLogTarget::cri(root, pod.into(), "app".into(), "0.log".into()).unwrap();
        for (target, opts) in [
            (target.clone(), LogOptions::default()),
            (
                target.with_attempt_state(crate::backend::AttemptState::Terminated),
                LogOptions {
                    previous: true,
                    follow: true,
                    tail_lines: Some(1),
                    since_time: Timestamp::parse_rfc3339("2026-01-01T00:00:02Z"),
                    ..LogOptions::default()
                },
            ),
        ] {
            // A scan of even one entry would fail with this limit.
            let (mut follower, initial) = LogFollower::open_attempt_file_with_scan_limit(
                target,
                opts,
                Timestamp::now(),
                DEFAULT_MAX_TAIL_BYTES,
                0,
            )
            .unwrap();
            let mut bytes = initial.concat();
            bytes.extend_from_slice(drain_to_done(&mut follower).0.as_bytes());
            assert_eq!(bytes, b"selected\n");
        }
    }

    /// R8 finding 9 (P2): `scan_truncated` propagates as an explicit error across initial
    /// open, live polling, final drain, and the async `prepare_log_stream` / `ResBody`
    /// stream (never silently returning clean EOF).
    #[tokio::test(flavor = "current_thread")]
    async fn truncated_directory_scan_propagates_error_across_open_live_final_and_stream_body() {
        let (_dir, root, cdir) = final_drain_fixture("default_trunc_err_4343", &line("a-0"));
        for i in 1..=5u32 {
            std::fs::write(rt_stamped(&cdir, i), line(&format!("old-{i}"))).unwrap();
        }
        let target = ConfinedLogTarget::cri(
            root.clone(),
            "default_trunc_err_4343".into(),
            "app".into(),
            "0.log".into(),
        )
        .unwrap();

        // 1. Initial open fails when directory scan truncates.
        let open_err = LogFollower::open_attempt_file_with_scan_limit(
            target.clone(),
            LogOptions {
                follow: true,
                ..LogOptions::default()
            },
            Timestamp::now(),
            DEFAULT_MAX_TAIL_BYTES,
            2,
        )
        .unwrap_err();
        match open_err {
            OpenFailure::Io(e) => assert!(
                e.to_string().contains("truncated"),
                "unexpected initial open error: {e}"
            ),
            other => panic!("expected OpenFailure::Io(truncated), got {other:?}"),
        }

        // 2. Live polling fails when a rotation triggers a truncated scan.
        let (mut live_f, _) = LogFollower::open_confined(
            target.clone(),
            LogOptions {
                follow: true,
                ..LogOptions::default()
            },
            Timestamp::now(),
        )
        .unwrap();
        assert_eq!(live_f.poll_batch().unwrap().chunks.concat(), b"a-0\n");
        std::fs::rename(cdir.join("0.log"), rt_stamped(&cdir, 6)).unwrap();
        std::fs::write(cdir.join("0.log"), line("b-0")).unwrap();
        live_f.max_log_dir_scan = 2;
        let live_err = live_f
            .poll_batch()
            .expect_err("live poll must fail on truncated scan");
        assert!(live_err.to_string().contains("truncated"), "{live_err}");

        // 3. Final drain fails when `snapshot_final_generations` encounters a truncated scan.
        let (mut final_f, _) = LogFollower::open_confined(
            target,
            LogOptions {
                follow: true,
                ..LogOptions::default()
            },
            Timestamp::now(),
        )
        .unwrap();
        assert_eq!(final_f.poll_batch().unwrap().chunks.concat(), b"b-0\n");
        final_f.max_log_dir_scan = 2;
        final_f.stop_following();
        let final_err = final_f
            .poll_batch()
            .expect_err("final drain must fail on truncated scan");
        assert!(final_err.to_string().contains("truncated"), "{final_err}");

        // 4. `ResBody::Stream` surfaces an `Err` frame when the stream channel delivers an error
        //    rather than silently terminating with `None` (clean EOF).
        use http_body_util::BodyExt;
        let (tx, rx) = mpsc::channel(4);
        tx.send(Ok(Bytes::from_static(b"line-1\n"))).await.unwrap();
        tx.send(Err(io::Error::other(
            "log directory scan truncated at entry limit",
        )))
        .await
        .unwrap();
        drop(tx);
        let mut body = crate::body::ResBody::stream(rx);
        let first = body.frame().await.unwrap().unwrap();
        assert_eq!(first.into_data().unwrap(), Bytes::from_static(b"line-1\n"));
        let second = body
            .frame()
            .await
            .expect("error frame must arrive before EOF")
            .expect_err("truncated scan must surface as body error, not clean EOF");
        assert!(second.to_string().contains("truncated"), "{second}");
    }
}
