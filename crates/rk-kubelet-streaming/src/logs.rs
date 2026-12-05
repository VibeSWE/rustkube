//! `/containerLogs/{namespace}/{pod}/{container}`: CRI log parsing (`P`/`F` reassembly
//! over raw bytes so non-UTF-8 payloads never lose CRI headers or bypass `sinceTime`),
//! query filtering (`tailLines`, `sinceSeconds`, `sinceTime`, `timestamps`, `limitBytes`,
//! `previous`, `insecureSkipTLSVerifyBackend`), confined directory-fd `openat(O_NOFOLLOW)`
//! file opens, server-side tail byte budgets, bounded streaming rotation drains, and
//! rotation/copytruncate-safe `follow=true` streaming (including same-length and longer
//! in-place overwrites), and kubelet-parity follow termination: once the followed
//! container instance exits (newer `<attempt>.log`, recreated pod, or runtime state
//! gone; see [`CONTAINER_STATE_CHECK_PERIOD`]) the stream drains and ends with EOF.

use std::collections::VecDeque;
use std::fs::File;
use std::future::Future;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use tokio::sync::{OwnedSemaphorePermit, mpsc, watch};

use crate::backend::{
    ConfinedLogTarget, ContainerLogStatus, ContainerRef, StreamingBackend, open_confined_log_file,
    open_root_dir_fd, restart_index, stat_confined_log_id,
};
use crate::error::BackendError;
use crate::route::{Query, RouteError};

/// Maximum buffered bytes for one logical line chunk before flushing incrementally.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;
/// Default server-side byte budget retained in memory when collecting `tailLines`.
pub const DEFAULT_MAX_TAIL_BYTES: usize = 4 * 1024 * 1024;
/// Maximum raw bytes drained from a log file in a single `poll_batch` call (including
/// during rotation drains).
pub const BATCH_BYTES: usize = 64 * 1024;
/// Bounded channel capacity between the log reader and the HTTP response body.
const STREAM_CHANNEL_CAP: usize = 32;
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
/// Upper bound on consecutive final-drain polls (see [`LogFollower::stop_following`])
/// that switch to a replacement inode or rewind without reading a single byte.
///
/// A real final rotation needs at most two such polls (switch to an empty replacement,
/// then the stable-EOF check), so this only trips when something keeps replacing an
/// ended attempt's log file; the stream then finishes instead of spinning.
pub const FINAL_DRAIN_MAX_IDLE_POLLS: u8 = 4;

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
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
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
        let ts_cap = match ts {
            Some(t) if t.offset_minutes == 0 => 31,
            Some(_) => 36,
            None => 0,
        };
        let mut out =
            Vec::with_capacity(self.payload.len() + usize::from(self.trailing_newline) + ts_cap);
        if let Some(t) = ts {
            t.write_rfc3339_nano_fixed(&mut out);
            out.push(b' ');
        }
        out.extend_from_slice(&self.payload);
        if self.trailing_newline {
            out.push(b'\n');
        }
        Bytes::from(out)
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
        }
    }

    /// Create a new assembler with a custom per-chunk byte cap (minimum 1 byte).
    #[must_use]
    pub fn with_max_line_bytes(max_line_bytes: usize) -> Self {
        Self {
            stdout: None,
            stderr: None,
            max_line_bytes: max_line_bytes.max(1),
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
        let slot = match rec.stream {
            CriStream::Stdout => &mut self.stdout,
            CriStream::Stderr => &mut self.stderr,
        };
        match rec.tag {
            CriTag::Partial => {
                let buf = slot.get_or_insert_with(|| PartialBuf {
                    timestamp: rec.timestamp,
                    raw_timestamp: rec.raw_timestamp.to_owned(),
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
                let (ts, raw_ts, mut emitted_prefix, mut data) = match slot.take() {
                    Some(p) => (p.timestamp, p.raw_timestamp, p.emitted_prefix, p.data),
                    None => (
                        rec.timestamp,
                        rec.raw_timestamp.to_owned(),
                        false,
                        Vec::new(),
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

    /// Flush any incomplete `P` buffers (used at non-follow EOF).
    pub fn flush_partials(&mut self, out: &mut Vec<LogicalLine>) {
        for slot in [&mut self.stdout, &mut self.stderr] {
            if let Some(p) = slot.take() {
                out.push(LogicalLine {
                    timestamp: Some((p.timestamp, p.raw_timestamp)),
                    payload: p.data,
                    emit_timestamp: !p.emitted_prefix,
                    trailing_newline: true,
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

/// Blocking, confined, rotation- and copytruncate-safe CRI log file reader.
///
/// Holds a pinned directory `OwnedFd` for the pod-log root and opens/stats the log file
/// step-by-step via `openat(O_NOFOLLOW | O_DIRECTORY)` + `openat(O_NOFOLLOW | O_NONBLOCK)`
/// + `fstat(S_ISREG)` on both initial open and rotation reopen.
///
/// Under CRI rotation (rename-after-close), when `(dev, ino)` changes at the target path,
/// the old descriptor is drained incrementally in bounded [`BATCH_BYTES`] batches until
/// EOF before reopening the new inode at offset 0. On an unchanged inode, both size
/// shrinkage (`len < pos`) and same-length/longer in-place copytruncate overwrites
/// (including middle-of-file rewrites, detected via head/tail fingerprints, `mtime`/`ctime`
/// change detection, and an incremental 128-bit FNV-1a digest over `0..pos` via `pread`)
/// rewind cleanly to offset 0.
#[derive(Debug)]
pub struct LogFollower {
    root_fd: OwnedFd,
    rel_dirs: Vec<String>,
    file_name: String,
    file: File,
    file_id: (u64, u64),
    last_timestamps: FileTimestamps,
    /// A `(mtime, ctime)` change was observed while a multi-batch drain left unread bytes
    /// (`pos < len`), so it could not be attributed to the appended bytes alone: hold
    /// `last_timestamps` back and force the full `0..pos` digest once the drain reaches
    /// EOF (`len == pos`). Normal single-batch appends never set it (O(1) per append).
    ts_unverified: bool,
    pos: u64,
    content_hash: u128,
    head_fingerprint: Vec<u8>,
    tail_fingerprint: Vec<u8>,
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
    pending_rotation: bool,
    /// Set by [`Self::stop_following`]: the followed container instance has ended, so the
    /// stream is in its *final drain*. Every follow-mode safeguard stays active (the
    /// pre-read copytruncate check, the bounded old-descriptor drain and the confined
    /// re-check of this attempt's own `<attempt>.log` for a rotated replacement inode);
    /// the only difference is that a verified-stable EOF finishes the stream instead of
    /// waiting for more bytes.
    finishing: bool,
    /// Consecutive final-drain polls that read no log bytes (see
    /// [`FINAL_DRAIN_MAX_IDLE_POLLS`]).
    final_idle_polls: u8,
    done: bool,
    /// Bytes consumed sequentially from the log (excludes fingerprint/digest `pread`s).
    stream_bytes_read: u64,
    total_bytes_read: u64,
}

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
        mut opts: LogOptions,
        now: Timestamp,
        max_tail_bytes: usize,
    ) -> io::Result<(Self, Vec<Bytes>)> {
        target
            .validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.message().to_owned()))?;
        if opts.previous || target.is_terminated() {
            opts.follow = false;
        }
        let root_fd = open_root_dir_fd(&target.root)?;
        let file = open_confined_log_file(root_fd.as_fd(), &target.dirs, &target.file_name)?;
        let meta = file.metadata()?;
        let file_id = (meta.dev(), meta.ino());
        let last_timestamps = file_timestamps(&meta);
        let cutoff = opts.cutoff(now);
        let remaining_bytes = opts.limit_bytes;

        let mut follower = Self {
            root_fd,
            rel_dirs: target.dirs,
            file_name: target.file_name,
            file,
            file_id,
            last_timestamps,
            ts_unverified: false,
            pos: 0,
            content_hash: FNV1A_128_OFFSET,
            head_fingerprint: Vec::with_capacity(FINGERPRINT_LEN),
            tail_fingerprint: Vec::with_capacity(FINGERPRINT_LEN),
            raw_buf: Vec::new(),
            raw_overflow: None,
            pending_cr: false,
            assembler: CriAssembler::new(),
            opts,
            max_tail_bytes: max_tail_bytes.max(1),
            cutoff,
            remaining_bytes,
            pending_rotation: false,
            finishing: false,
            final_idle_polls: 0,
            done: false,
            stream_bytes_read: 0,
            total_bytes_read: 0,
        };

        let mut initial = Vec::new();
        if let Some(tail) = follower.opts.tail_lines {
            if tail == 0 {
                if !follower.opts.follow {
                    // Non-follow `tailLines=0`: return empty immediately without reading or
                    // hashing any bytes of the log file.
                    follower.done = true;
                } else {
                    let meta_before = follower.file.metadata()?;
                    let end = follower.file.seek(SeekFrom::End(0))?;
                    follower.pos = end;
                    follower.last_timestamps = file_timestamps(&meta_before);
                    follower.seed_fingerprints_at_pos()?;
                }
            } else {
                initial = follower.collect_tail(tail)?;
            }
        }
        Ok((follower, initial))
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
    /// The final drain keeps reading exactly like `follow=true` does, so nothing the
    /// ended attempt wrote is lost, duplicated or reordered:
    /// * the pre-read copytruncate check still runs before every read, so an in-place
    ///   rewrite of the open inode rewinds *before* any byte after the stale offset is
    ///   emitted;
    /// * at EOF the attempt's own confined `<attempt>.log` name is re-checked, so a final
    ///   CRI rotation (old inode renamed away, last records in a replacement inode) is
    ///   drained from the old descriptor first and then from the replacement;
    /// * only this attempt's own path inside its own pod log directory is ever reopened,
    ///   never a newer attempt's file.
    ///
    /// It differs from following in one way only: where a follower would wait at a
    /// verified-stable EOF, the final drain flushes any partial `P` record and finishes.
    /// Reads stay bounded by [`BATCH_BYTES`] per poll and the drain ends after at most
    /// [`FINAL_DRAIN_MAX_IDLE_POLLS`] consecutive polls that read no bytes.
    pub fn stop_following(&mut self) {
        self.finishing = true;
    }

    #[cfg(test)]
    fn total_bytes_read(&self) -> u64 {
        self.total_bytes_read
    }

    fn read_file(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(dst)?;
        let n64 = u64::try_from(n).unwrap_or(0);
        self.stream_bytes_read = self.stream_bytes_read.saturating_add(n64);
        self.total_bytes_read = self.total_bytes_read.saturating_add(n64);
        Ok(n)
    }

    fn pread_file(&mut self, dst: &mut [u8], offset: u64) -> io::Result<usize> {
        let n = pread_exact_up_to(&self.file, dst, offset)?;
        self.total_bytes_read = self
            .total_bytes_read
            .saturating_add(u64::try_from(n).unwrap_or(0));
        Ok(n)
    }

    fn record_read_bytes(&mut self, offset_before: u64, slice: &[u8]) {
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

    fn seed_fingerprints_at_pos(&mut self) -> io::Result<()> {
        self.head_fingerprint.clear();
        self.tail_fingerprint.clear();
        self.content_hash = FNV1A_128_OFFSET;
        if self.pos == 0 {
            return Ok(());
        }
        let mut off = 0u64;
        let mut buf = [0u8; 8192];
        while off < self.pos {
            let want = usize::try_from((self.pos - off).min(buf.len() as u64)).unwrap_or(0);
            let Some(dst) = buf.get_mut(..want) else {
                break;
            };
            let n = self.pread_file(dst, off)?;
            if n == 0 {
                break;
            }
            if let Some(slice) = buf.get(..n) {
                self.record_read_bytes(off, slice);
            }
            off = off.saturating_add(u64::try_from(n).unwrap_or(0));
        }
        Ok(())
    }

    fn hash_prefix_on_disk(&mut self) -> io::Result<Option<u128>> {
        let mut hash = FNV1A_128_OFFSET;
        let mut off = 0u64;
        let mut buf = [0u8; 8192];
        while off < self.pos {
            let want = usize::try_from((self.pos - off).min(buf.len() as u64)).unwrap_or(0);
            let Some(dst) = buf.get_mut(..want) else {
                break;
            };
            let n = self.pread_file(dst, off)?;
            if n == 0 {
                // File shrank concurrently before reaching `self.pos`.
                return Ok(None);
            }
            if let Some(slice) = buf.get(..n) {
                hash = fnv1a_update(hash, slice);
            }
            off = off.saturating_add(u64::try_from(n).unwrap_or(0));
        }
        Ok(Some(hash))
    }

    /// Detect same-length or longer in-place copytruncate overwrites (including middle-of-file
    /// rewrites with unchanged head/tail bytes) on the same inode in O(1) on normal appends:
    /// always performs the O(1) 2-pread head(64B)+tail(64B) fingerprint check, and runs the
    /// full `0..pos` digest check ONLY when `len == pos` AND `(mtime, ctime)` changed (or a
    /// multi-batch drain left a timestamp change unverified, see `ts_unverified`).
    fn content_diverged(&mut self, meta: &std::fs::Metadata) -> io::Result<bool> {
        if self.pos == 0 {
            return Ok(false);
        }
        if !self.head_fingerprint.is_empty() {
            let mut probe = vec![0u8; self.head_fingerprint.len()];
            let n = self.pread_file(&mut probe, 0)?;
            if probe.get(..n) != Some(self.head_fingerprint.as_slice()) {
                return Ok(true);
            }
        }
        if !self.tail_fingerprint.is_empty() {
            let tail_len = u64::try_from(self.tail_fingerprint.len()).unwrap_or(0);
            let start = self.pos.saturating_sub(tail_len);
            let mut probe = vec![0u8; self.tail_fingerprint.len()];
            let n = self.pread_file(&mut probe, start)?;
            if probe.get(..n) != Some(self.tail_fingerprint.as_slice()) {
                return Ok(true);
            }
        }
        let cur_ts = file_timestamps(meta);
        if meta.len() == self.pos && (cur_ts != self.last_timestamps || self.ts_unverified) {
            let Some(disk_hash) = self.hash_prefix_on_disk()? else {
                return Ok(true);
            };
            if disk_hash != self.content_hash {
                return Ok(true);
            }
            self.last_timestamps = cur_ts;
            self.ts_unverified = false;
        }
        Ok(false)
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
            let formatted = line.format_bytes(timestamps);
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
            if line.trailing_newline {
                let finished = core::mem::take(&mut cur_line);
                let finished_charged = cur_line_charged;
                cur_line_bytes = 0;
                cur_line_charged = 0;
                push_finished_entry(&mut ring, &mut ring_bytes, finished, finished_charged);
            }
        };

        let meta_before = self.file.metadata()?;
        let mut read_buf = [0u8; 8192];
        let mut parsed = Vec::new();
        let timestamps = self.opts.timestamps;
        loop {
            let n = self.read_file(&mut read_buf)?;
            if n == 0 {
                break;
            }
            let offset_before = self.pos;
            self.pos = self.pos.saturating_add(u64::try_from(n).unwrap_or(0));
            if let Some(slice) = read_buf.get(..n) {
                self.record_read_bytes(offset_before, slice);
                self.consume_bytes(slice, &mut parsed);
            }
            for line in parsed.drain(..) {
                if self.passes_cutoff(&line) {
                    push_chunk(line, timestamps);
                }
            }
        }
        self.last_timestamps = file_timestamps(&meta_before);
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
    /// # Errors
    /// Unrecoverable filesystem I/O error or confined symlink/non-regular violation
    /// (transient `NotFound` during atomic rename is absorbed while `follow=true`).
    pub fn poll_batch(&mut self) -> io::Result<LogBatch> {
        if self.done {
            return Ok(LogBatch {
                chunks: Vec::new(),
                wait_for_more: false,
                done: true,
            });
        }

        let mut chunks = Vec::new();
        let mut emitted = 0usize;
        let read_mark = self.stream_bytes_read;

        // Capture `pre_meta` BEFORE running the prefix check and draining appended bytes so
        // `drain_file` NEVER advances `last_timestamps` to a post-check timestamp that could
        // mask a concurrent middle-of-file rewrite + append racing during `drain_file`.
        //
        // `opts.follow` stays set during the final drain (`finishing`), so this check also
        // guards every read made after the followed instance ended: a copytruncate that
        // landed between the last caught-up poll and the termination report rewinds here,
        // before a single byte past the stale offset is emitted.
        let pre_meta = if self.opts.follow && !self.pending_rotation {
            Some(self.file.metadata()?)
        } else {
            None
        };
        if let Some(ref meta) = pre_meta {
            if self.pos > 0 && (meta.len() < self.pos || self.content_diverged(meta)?) {
                if !self.raw_buf.is_empty() || self.raw_overflow.is_some() {
                    let mut parsed = Vec::new();
                    self.flush_raw_buf(&mut parsed);
                    self.emit_lines(&parsed, &mut chunks, &mut emitted);
                }
                self.assembler.reset();
                self.raw_overflow = None;
                self.pending_cr = false;
                if self.done {
                    return Ok(LogBatch {
                        chunks,
                        wait_for_more: false,
                        done: true,
                    });
                }
                self.file.seek(SeekFrom::Start(0))?;
                self.pos = 0;
                self.content_hash = FNV1A_128_OFFSET;
                self.head_fingerprint.clear();
                self.tail_fingerprint.clear();
                self.last_timestamps = file_timestamps(meta);
                self.ts_unverified = false;
            }
        }

        let (hit_eof, drained_bytes) = self.drain_file(
            &mut chunks,
            &mut emitted,
            BATCH_BYTES,
            pre_meta.as_ref().map(|m| (file_timestamps(m), m.len())),
        )?;
        if self.done {
            return Ok(LogBatch {
                chunks,
                wait_for_more: false,
                done: true,
            });
        }
        if !hit_eof {
            return Ok(LogBatch {
                chunks,
                wait_for_more: false,
                done: false,
            });
        }

        if !self.opts.follow {
            // Opened non-follow (`follow=false`, `previous=true`, or an attempt already
            // terminated at open): a snapshot of the opened file ends at its EOF.
            return Ok(self.finish_at_eof(chunks, emitted));
        }

        // At EOF in follow mode (or its final drain): inspect the confined path for inode
        // rotation or truncation.
        let action =
            match self.check_rotation_or_truncation(&mut chunks, &mut emitted, drained_bytes) {
                Ok(action) => action,
                // Final drain only: the confined re-check of the ended attempt's own path
                // failed (e.g. its pod log directory was replaced by a symlink during
                // teardown). Never follow it; end the stream on what the open descriptor
                // delivered instead of dropping its buffered tail.
                Err(_) if self.finishing => return Ok(self.finish_at_eof(chunks, emitted)),
                Err(e) => return Err(e),
            };
        if self.done {
            return Ok(LogBatch {
                chunks,
                wait_for_more: false,
                done: true,
            });
        }
        match action {
            RotationAction::MoreOldFd => Ok(LogBatch {
                chunks,
                wait_for_more: false,
                done: false,
            }),
            RotationAction::SwitchedOrRewound => {
                // Only drain up to the remaining batch budget so `poll_batch` stays bounded.
                let budget = BATCH_BYTES.saturating_sub(emitted);
                if budget == 0 {
                    return Ok(LogBatch {
                        chunks,
                        wait_for_more: false,
                        done: false,
                    });
                }
                let (new_eof, _) = self.drain_file(&mut chunks, &mut emitted, budget, None)?;
                if self.finishing && !self.done {
                    return Ok(self.final_drain_after_switch(chunks, emitted, read_mark));
                }
                Ok(LogBatch {
                    chunks,
                    wait_for_more: new_eof && !self.done,
                    done: self.done,
                })
            }
            RotationAction::WaitAtEof if self.finishing => {
                // Verified-stable EOF on the ended attempt's own file: nothing more can
                // arrive, so finish instead of waiting.
                Ok(self.finish_at_eof(chunks, emitted))
            }
            RotationAction::WaitAtEof => Ok(LogBatch {
                chunks,
                wait_for_more: true,
                done: false,
            }),
        }
    }

    /// Final drain, after a poll switched to a replacement inode or rewound: never wait.
    ///
    /// The next poll re-runs the divergence and path checks on the (possibly new) inode
    /// and finishes once they hold at EOF. A poll that switched or rewound without reading
    /// a single byte (`stream_bytes_read` still at `read_mark`) can only repeat while
    /// something keeps replacing the file, so it is capped at
    /// [`FINAL_DRAIN_MAX_IDLE_POLLS`].
    fn final_drain_after_switch(
        &mut self,
        chunks: Vec<Bytes>,
        emitted: usize,
        read_mark: u64,
    ) -> LogBatch {
        if self.stream_bytes_read == read_mark {
            self.final_idle_polls = self.final_idle_polls.saturating_add(1);
        } else {
            self.final_idle_polls = 0;
        }
        if self.final_idle_polls >= FINAL_DRAIN_MAX_IDLE_POLLS {
            return self.finish_at_eof(chunks, emitted);
        }
        LogBatch {
            chunks,
            wait_for_more: false,
            done: false,
        }
    }

    /// Flush any buffered partial record and end the stream (`done`).
    fn finish_at_eof(&mut self, mut chunks: Vec<Bytes>, mut emitted: usize) -> LogBatch {
        let mut parsed = Vec::new();
        self.flush_remaining(&mut parsed);
        self.emit_lines(&parsed, &mut chunks, &mut emitted);
        self.done = true;
        LogBatch {
            chunks,
            wait_for_more: false,
            done: true,
        }
    }

    /// Drain bytes from `self.file` up to `max_bytes`. Returns `(hit_eof, bytes_read)`.
    ///
    /// `pre` is the `(timestamps, len)` captured before this poll's prefix check. Only when
    /// the drain consumed every byte that existed at capture (`pos >= len`) — i.e. the
    /// timestamp change is fully explained by bytes just read and hashed — may
    /// `last_timestamps` advance to it. A timestamp change seen by a drain that stops
    /// short (multi-batch) marks `ts_unverified`, deferring to the `len == pos` digest.
    fn drain_file(
        &mut self,
        chunks: &mut Vec<Bytes>,
        emitted: &mut usize,
        max_bytes: usize,
        pre: Option<(FileTimestamps, u64)>,
    ) -> io::Result<(bool, usize)> {
        let mut read_buf = [0u8; 8192];
        let mut parsed = Vec::new();
        let mut bytes_read = 0usize;
        let mut hit_eof = false;
        while bytes_read < max_bytes && !self.done {
            let want = (max_bytes - bytes_read).min(read_buf.len());
            let Some(dst) = read_buf.get_mut(..want) else {
                break;
            };
            let n = self.read_file(dst)?;
            if n == 0 {
                hit_eof = true;
                break;
            }
            let offset_before = self.pos;
            bytes_read = bytes_read.saturating_add(n);
            self.pos = self.pos.saturating_add(u64::try_from(n).unwrap_or(0));
            if let Some(slice) = read_buf.get(..n) {
                self.record_read_bytes(offset_before, slice);
                self.consume_bytes(slice, &mut parsed);
            }
            self.emit_lines(&parsed, chunks, emitted);
            parsed.clear();
        }
        if bytes_read > 0 {
            if let Some((ts, pre_len)) = pre {
                if ts != self.last_timestamps && self.pos < pre_len {
                    self.ts_unverified = true;
                }
                if !self.ts_unverified {
                    self.last_timestamps = ts;
                }
            }
        }
        Ok((hit_eof, bytes_read))
    }

    fn check_rotation_or_truncation(
        &mut self,
        chunks: &mut Vec<Bytes>,
        emitted: &mut usize,
        drained_bytes: usize,
    ) -> io::Result<RotationAction> {
        let path_id =
            match stat_confined_log_id(self.root_fd.as_fd(), &self.rel_dirs, &self.file_name) {
                Ok(id) => id,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    // Path momentarily absent during atomic rotate; drain one bounded batch from old fd.
                    let (eof, _) = self.drain_file(chunks, emitted, BATCH_BYTES, None)?;
                    return Ok(if eof {
                        RotationAction::WaitAtEof
                    } else {
                        RotationAction::MoreOldFd
                    });
                }
                Err(e) => return Err(e),
            };

        if path_id != self.file_id {
            // Drain the old descriptor incrementally in bounded `BATCH_BYTES` chunks so a
            // large rotated file never accumulates unboundedly in memory.
            let budget = BATCH_BYTES.saturating_sub(*emitted).max(1);
            let (eof, _) = self.drain_file(chunks, emitted, budget, None)?;
            if !eof && !self.done {
                self.pending_rotation = true;
                return Ok(RotationAction::MoreOldFd);
            }
            if !self.done && (!self.raw_buf.is_empty() || self.raw_overflow.is_some()) {
                let mut parsed = Vec::new();
                self.flush_raw_buf(&mut parsed);
                self.emit_lines(&parsed, chunks, emitted);
            }
            self.pending_rotation = false;
            if self.done {
                return Ok(RotationAction::WaitAtEof);
            }
            // Reopen the newly rotated regular file via confined `openat(O_NOFOLLOW)`.
            match open_confined_log_file(self.root_fd.as_fd(), &self.rel_dirs, &self.file_name) {
                Ok(new_file) => {
                    let new_meta = new_file.metadata()?;
                    self.file = new_file;
                    self.file_id = (new_meta.dev(), new_meta.ino());
                    self.last_timestamps = file_timestamps(&new_meta);
                    self.ts_unverified = false;
                    self.pos = 0;
                    self.content_hash = FNV1A_128_OFFSET;
                    self.head_fingerprint.clear();
                    self.tail_fingerprint.clear();
                    self.raw_overflow = None;
                    self.pending_cr = false;
                    return Ok(RotationAction::SwitchedOrRewound);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Ok(RotationAction::WaitAtEof);
                }
                Err(e) => return Err(e),
            }
        }

        // Same inode: detect shorter truncation (`len < pos`) OR same-length/longer
        // in-place copytruncate overwrite (fingerprint / mtime+digest divergence).
        let meta = self.file.metadata()?;
        let cur_len = meta.len();
        let cur_ts = file_timestamps(&meta);
        let unchanged_after_drain = drained_bytes > 0
            && cur_len == self.pos
            && cur_ts == self.last_timestamps
            && !self.ts_unverified;
        if cur_len < self.pos
            || (self.pos > 0 && !unchanged_after_drain && self.content_diverged(&meta)?)
        {
            if !self.raw_buf.is_empty() || self.raw_overflow.is_some() {
                let mut parsed = Vec::new();
                self.flush_raw_buf(&mut parsed);
                self.emit_lines(&parsed, chunks, emitted);
            }
            self.assembler.reset();
            self.raw_overflow = None;
            self.pending_cr = false;
            if !self.done {
                self.file.seek(SeekFrom::Start(0))?;
                self.pos = 0;
                self.content_hash = FNV1A_128_OFFSET;
                self.head_fingerprint.clear();
                self.tail_fingerprint.clear();
                self.last_timestamps = cur_ts;
                self.ts_unverified = false;
            }
            return Ok(if self.done {
                RotationAction::WaitAtEof
            } else {
                RotationAction::SwitchedOrRewound
            });
        }
        if cur_len > self.pos {
            Ok(RotationAction::SwitchedOrRewound)
        } else {
            Ok(RotationAction::WaitAtEof)
        }
    }

    fn consume_bytes(&mut self, slice: &[u8], out: &mut Vec<LogicalLine>) {
        let mut start = 0usize;
        for (i, &b) in slice.iter().enumerate() {
            if b == b'\n' {
                let part = slice.get(start..=i).unwrap_or_default();
                self.consume_line_end(part, out);
                start = i + 1;
            }
        }
        if start < slice.len() {
            let tail = slice.get(start..).unwrap_or_default();
            self.consume_line_fragment(tail, out);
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

    fn emit_lines(&mut self, lines: &[LogicalLine], chunks: &mut Vec<Bytes>, emitted: &mut usize) {
        for line in lines {
            if self.done {
                break;
            }
            if !self.passes_cutoff(line) {
                continue;
            }
            let formatted = line.format_bytes(self.opts.timestamps);
            let before = chunks.len();
            self.push_limited(formatted, chunks);
            if let Some(added) = chunks.get(before) {
                *emitted = emitted.saturating_add(added.len());
            }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RotationAction {
    MoreOldFd,
    SwitchedOrRewound,
    WaitAtEof,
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

/// Prepare a bounded log stream and its driver future (for tracked server spawning).
///
/// The confined target lookup and initial `openat(O_NOFOLLOW)` happen *before* returning
/// so missing containers, symlink escapes, FIFOs, or missing previous logs produce `404`
/// / `400` instead of a truncated `200`.
pub(crate) async fn prepare_log_stream(
    backend: Arc<dyn StreamingBackend>,
    target: ContainerRef,
    opts: LogOptions,
    max_tail_bytes: usize,
    poll_interval: Duration,
    mut shutdown: watch::Receiver<bool>,
    permit: Option<OwnedSemaphorePermit>,
) -> Result<
    (
        mpsc::Receiver<Bytes>,
        Pin<Box<dyn Future<Output = ()> + Send>>,
    ),
    BackendError,
> {
    let now = Timestamp::now();
    let previous = opts.previous;
    let init_opts = opts.clone();
    let open_backend = Arc::clone(&backend);
    let open_target = target.clone();
    let (follower, initial_chunks) = tokio::task::spawn_blocking(move || {
        let confined = open_backend.log_target(&open_target, previous)?;
        LogFollower::open_confined_with_budget(confined, init_opts, now, max_tail_bytes)
            .map_err(BackendError::from)
    })
    .await
    .map_err(|e| BackendError::internal(format!("log open task failed: {e}")))??;

    let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAP);
    let driver: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
        let _permit = permit;
        if !send_chunks(&tx, initial_chunks).await {
            return;
        }
        let mut follower = follower;
        if follower.done {
            return;
        }
        let mut liveness = FollowLiveness::new(previous);
        loop {
            if tx.is_closed() || *shutdown.borrow() {
                break;
            }
            let joined = tokio::task::spawn_blocking(move || {
                let batch = follower.poll_batch();
                (follower, batch)
            })
            .await;
            let Ok((next_follower, Ok(batch))) = joined else {
                break;
            };
            follower = next_follower;
            if !send_chunks(&tx, batch.chunks).await || batch.done {
                break;
            }
            if batch.wait_for_more {
                if liveness
                    .container_exited(&backend, &target, &follower)
                    .await
                {
                    // The followed instance ended (same attempt terminated, superseded by
                    // a newer attempt / recreated pod, or gone). Whatever the reason, run
                    // the same final drain: the open fd first, then a rotated replacement
                    // of this attempt's own log file, with the copytruncate check active.
                    follower.stop_following();
                    continue;
                }
                tokio::select! {
                    () = tx.closed() => break,
                    _ = shutdown.changed() => break,
                    () = tokio::time::sleep(poll_interval) => {}
                }
            }
        }
    });
    Ok((rx, driver))
}

/// Tracks whether a caught-up `follow=true` stream still follows the container's live
/// instance (see [`CONTAINER_STATE_CHECK_PERIOD`]).
struct FollowLiveness {
    previous: bool,
    last_check: tokio::time::Instant,
    misses: u8,
}

impl FollowLiveness {
    fn new(previous: bool) -> Self {
        Self {
            previous,
            last_check: tokio::time::Instant::now(),
            misses: 0,
        }
    }

    /// Whether the followed instance has ended: `previous=true`, the exact same attempt
    /// reporting `Terminated`, a newer attempt / different pod directory, or repeated
    /// `Gone`. Rate-limited to one backend probe per [`CONTAINER_STATE_CHECK_PERIOD`].
    async fn container_exited(
        &mut self,
        backend: &Arc<dyn StreamingBackend>,
        target: &ContainerRef,
        follower: &LogFollower,
    ) -> bool {
        if self.previous {
            return true;
        }
        if self.last_check.elapsed() < CONTAINER_STATE_CHECK_PERIOD {
            return false;
        }
        self.last_check = tokio::time::Instant::now();
        let backend = Arc::clone(backend);
        let target = target.clone();
        let resolved = tokio::task::spawn_blocking(move || backend.log_status(&target)).await;
        match resolved {
            Ok(Ok(ContainerLogStatus::Active(current))) => {
                self.misses = 0;
                follower.attempt_ended(&current)
            }
            Ok(Ok(ContainerLogStatus::Rotating)) => {
                // Container directory still exists; only the numeric log file is absent
                // during a slow rotation gap. Never treat this as container exit.
                self.misses = 0;
                false
            }
            Ok(Ok(ContainerLogStatus::Gone)) => {
                self.misses = self.misses.saturating_add(1);
                self.misses >= CONTAINER_GONE_AFTER_MISSES
            }
            // Transient resolution failures never end a healthy stream.
            Ok(Err(_)) | Err(_) => false,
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
) -> Result<mpsc::Receiver<Bytes>, BackendError> {
    let (rx, driver) = prepare_log_stream(
        backend,
        target,
        opts,
        DEFAULT_MAX_TAIL_BYTES,
        poll_interval,
        shutdown,
        permit,
    )
    .await?;
    tokio::spawn(driver);
    Ok(rx)
}

async fn send_chunks(tx: &mpsc::Sender<Bytes>, chunks: Vec<Bytes>) -> bool {
    for chunk in chunks {
        if tx.send(chunk).await.is_err() {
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
        assert_eq!(batch.chunks.concat(), b"tail-\n");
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
        .unwrap();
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
        assert_eq!(out, b"last\n");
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
            root.clone(),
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
        loop {
            let batch = follower.poll_batch().unwrap();
            let b_len: usize = batch.chunks.iter().map(Bytes::len).sum();
            if b_len > 0 {
                batches += 1;
                max_batch_bytes = max_batch_bytes.max(b_len);
                for c in batch.chunks {
                    collected.push_str(std::str::from_utf8(&c).unwrap());
                }
            }
            if batch.wait_for_more {
                break;
            }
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
            root.clone(),
            "default_huge_5555".into(),
            "app".into(),
            "0.log".into(),
        )
        .unwrap();
        let root_fd = open_root_dir_fd(&target.root).unwrap();
        let file =
            open_confined_log_file(root_fd.as_fd(), &target.dirs, &target.file_name).unwrap();
        let meta = file.metadata().unwrap();
        let mut follower = LogFollower {
            root_fd,
            rel_dirs: target.dirs.clone(),
            file_name: target.file_name.clone(),
            file,
            file_id: (meta.dev(), meta.ino()),
            last_timestamps: file_timestamps(&meta),
            ts_unverified: false,
            pos: 0,
            content_hash: FNV1A_128_OFFSET,
            head_fingerprint: Vec::with_capacity(FINGERPRINT_LEN),
            tail_fingerprint: Vec::with_capacity(FINGERPRINT_LEN),
            raw_buf: Vec::new(),
            raw_overflow: None,
            pending_cr: false,
            assembler: CriAssembler::new(),
            opts: LogOptions {
                tail_lines: Some(10_000),
                limit_bytes: Some(1),
                ..LogOptions::default()
            },
            max_tail_bytes,
            cutoff: None,
            remaining_bytes: Some(1),
            pending_rotation: false,
            finishing: false,
            final_idle_polls: 0,
            done: false,
            stream_bytes_read: 0,
            total_bytes_read: 0,
        };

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

        let target = ConfinedLogTarget::cri(
            root.clone(),
            "default_cr_7777".into(),
            "app".into(),
            "0.log".into(),
        )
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
            let meta = file.metadata().unwrap();
            LogFollower {
                root_fd,
                rel_dirs: target.dirs,
                file_name: target.file_name,
                file,
                file_id: (meta.dev(), meta.ino()),
                last_timestamps: file_timestamps(&meta),
                ts_unverified: false,
                pos: 0,
                content_hash: FNV1A_128_OFFSET,
                head_fingerprint: Vec::with_capacity(FINGERPRINT_LEN),
                tail_fingerprint: Vec::with_capacity(FINGERPRINT_LEN),
                raw_buf: Vec::new(),
                raw_overflow: None,
                pending_cr: false,
                assembler: CriAssembler::new(),
                opts: LogOptions {
                    tail_lines: Some(10),
                    ..LogOptions::default()
                },
                max_tail_bytes,
                cutoff: None,
                remaining_bytes: None,
                pending_rotation: false,
                finishing: false,
                final_idle_polls: 0,
                done: false,
                stream_bytes_read: 0,
                total_bytes_read: 0,
            }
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

    /// Poll a follower in its final drain to `done`, returning everything it emitted and
    /// the number of polls it took. Panics if it waits or never finishes.
    fn drain_to_done(follower: &mut LogFollower) -> (String, usize) {
        let mut out = Vec::new();
        for polls in 1..=64 {
            let b = follower.poll_batch().unwrap();
            assert!(!b.wait_for_more, "a final drain must never wait for more");
            assert!(
                b.chunks.iter().map(Bytes::len).sum::<usize>() <= 2 * BATCH_BYTES,
                "one poll emitted more than a bounded batch"
            );
            out.extend(b.chunks.concat());
            if b.done {
                return (String::from_utf8(out).unwrap(), polls);
            }
        }
        panic!("final drain never reported done");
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
                    root.clone(),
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
                drained, "tail-on-old-inode\nfinal-after-rotate\nfinal-partial\n",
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
                "BBBB-2222\ntail-partial\n",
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
            assert_eq!(drained, "last-full\nlast-partial\n", "{case}");
            assert!(polls <= 2, "{case}: {polls} polls");
        }
    }

    /// Termination bound: if something keeps replacing an ended attempt's log file with a
    /// fresh empty inode before every poll, the final drain stops after
    /// [`FINAL_DRAIN_MAX_IDLE_POLLS`] byte-less polls instead of chasing it forever, while
    /// an ordinary switch to an *empty* replacement finishes on the very next poll.
    #[test]
    fn final_drain_is_bounded_when_the_log_file_keeps_being_replaced() {
        let (_dir, root, cdir) =
            final_drain_fixture("default_spin_1919", b"2026-01-01T00:00:01Z stdout F only\n");
        let log_path = cdir.join("0.log");
        let (mut follower, _) = follow_attempt0(&root, "default_spin_1919");
        assert_eq!(follower.poll_batch().unwrap().chunks.concat(), b"only\n");
        follower.stop_following();
        let mut polls = 0usize;
        loop {
            std::fs::rename(&log_path, cdir.join(format!("0.log.{polls}"))).unwrap();
            std::fs::write(&log_path, b"").unwrap();
            polls += 1;
            let b = follower.poll_batch().unwrap();
            assert!(b.chunks.is_empty() && !b.wait_for_more);
            if b.done {
                break;
            }
            assert!(
                polls < 32,
                "final drain never gave up on a perpetually replaced file"
            );
        }
        assert_eq!(polls, usize::from(FINAL_DRAIN_MAX_IDLE_POLLS));

        // One real rotation to an empty replacement: switch, then stable EOF, then done.
        let (_dir2, root2, cdir2) = final_drain_fixture(
            "default_empty_2020",
            b"2026-01-01T00:00:01Z stdout F only\n",
        );
        let (mut f2, _) = follow_attempt0(&root2, "default_empty_2020");
        assert_eq!(f2.poll_batch().unwrap().chunks.concat(), b"only\n");
        std::fs::rename(cdir2.join("0.log"), cdir2.join("0.log.1")).unwrap();
        std::fs::write(cdir2.join("0.log"), b"").unwrap();
        f2.stop_following();
        let (drained, polls) = drain_to_done(&mut f2);
        assert_eq!((drained.as_str(), polls), ("", 2));
    }
}
