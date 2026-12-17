//! CRI container logs: `<RFC3339Nano> <stdout|stderr> <F|P> <content>\n` records,
//! bounded partial-line accumulation, and atomic in-loop size-based rotation.
//!
//! * **Format:** one record per line; `F` = full line, `P` = partial (a line longer
//!   than [`MAX_PARTIAL`] is split into `P` records followed by its final `F`).
//! * **Confinement:** a log path must be *strictly below* rt's `--log-root`
//!   ([`crate::ids::is_strictly_below`]). Below the root every directory component is
//!   created/opened with `mkdirat` + `openat(O_DIRECTORY|O_NOFOLLOW)` relative to its
//!   parent's fd (a planted symlink fails with `ELOOP`/`ENOTDIR`; nothing is ever
//!   resolved through a path that a container could redirect), and `fchmod` only ever
//!   touches those fds. The file itself is opened `O_NOFOLLOW|O_NONBLOCK` and must
//!   `fstat` as a regular file, so a pre-planted FIFO/device can never stall or
//!   redirect the rt event loop. All later rotation I/O is relative to the same
//!   directory fd.
//! * **Permissions:** a directory/file rt *creates* gets exactly `0750`/`0640`
//!   (`fchmod` on the fd, so umask cannot change it). An *existing* one is only ever
//!   **tightened** on (re)open: bits outside `0750`/`0640` are cleared, none is added,
//!   so an operator's stricter `0700` dir or `0600` file survives an rt restart
//!   (`test-crash-powerloss` permission preservation). All via the fd, no path TOCTOU.
//! * **Rotation:** before appending a batch that would push the file over
//!   `max_size`, rt `renameat2(RENAME_NOREPLACE)`s `<log>` →
//!   `<log>.<YYYYMMDD-HHMMSS.nnnnnnnnn>` and opens a fresh `<log>`
//!   (`O_CREAT|O_EXCL|O_NOFOLLOW`, `0640`) on the same loop turn. rt is the only
//!   writer, so there is no reopen race (the old file is closed before anything is
//!   written to the new one); a reader following by name sees the rename.
//!   The suffix is a [`rk_crilog::RotationStamp`], the definition the kubelet's log
//!   follower parses and orders generations by. **Name order is rotation order**: a
//!   new generation is always stamped after the newest one on disk
//!   ([`RotationStamp::after`]), also when the wall clock stepped back or two
//!   rotations fall into one clock tick.
//!   Rotated files beyond `max_files - 1` are deleted oldest-first — **only** siblings
//!   whose suffix is exactly the generated format ([`is_rotation_suffix`]); anything
//!   else next to the log (`<log>.keep`, `<log>.1`, …) is never touched. A failed
//!   `unlink` is counted in [`CriLog::prune_errors`]. Records are never split across
//!   files. No compression happens in the event loop.
//! * **Errors:** a failed append is counted (and persisted in the anchor via
//!   `LogError`), so a container's log is never reported complete after a loss.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub use rk_crilog::civil_from_days;
use rk_crilog::{Resolution, RotationStamp};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags};

/// CRI log files: owner rw, group r.
pub const LOG_FILE_MODE: u32 = 0o640;
/// CRI log directories: owner rwx, group rx.
pub const LOG_DIR_MODE: u32 = 0o750;
/// Bytes after which an unterminated line is flushed as a `P` record.
pub const MAX_PARTIAL: usize = 16 * 1024;

/// Stream of a record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamKind {
    /// stdout.
    Stdout,
    /// stderr.
    Stderr,
}

impl StreamKind {
    /// CRI token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }
}

/// Appends an RFC 3339 UTC timestamp with 9 fractional digits.
///
/// Byte-identical to `write!(out, "{y:04}-{m:02}-{day:02}T{h:02}:{min:02}:{s:02}.{ns:09}Z")`
/// (pinned by the `golden_written_log_bytes` and `fixed_timestamp_matches_*` tests):
/// up to year 9999 the digits are written into a fixed 30-byte array, without the
/// `core::fmt` machinery, once per log record.
pub fn push_rfc3339_nanos(out: &mut Vec<u8>, t: SystemTime) {
    match rfc3339_nanos_fixed(t) {
        Some(ts) => out.extend_from_slice(&ts),
        None => push_rfc3339_nanos_wide(out, t),
    }
}

/// Width of an RFC 3339 timestamp with a 4-digit year and 9 fractional digits.
const TS_LEN: usize = 30;

/// Writes `v` as exactly `dst.len()` zero-padded decimal digits (`v` must fit).
#[inline]
fn put_digits(dst: &mut [u8], mut v: u64) {
    for b in dst.iter_mut().rev() {
        *b = b'0' + u8::try_from(v % 10).unwrap_or(0);
        v /= 10;
    }
}

/// `YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ` of `t` (before the epoch: the epoch), or `None`
/// past year 9999, whose wider year [`push_rfc3339_nanos_wide`] prints.
fn rfc3339_nanos_fixed(t: SystemTime) -> Option<[u8; TS_LEN]> {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let (y, m, day) = civil_from_days(secs / 86_400);
    if y > 9999 {
        return None;
    }
    let sod = secs % 86_400;
    let mut b = *b"0000-00-00T00:00:00.000000000Z";
    for (at, width, v) in [
        (0_usize, 4_usize, y),
        (5, 2, m),
        (8, 2, day),
        (11, 2, sod / 3600),
        (14, 2, (sod / 60) % 60),
        (17, 2, sod % 60),
        (20, 9, u64::from(d.subsec_nanos())),
    ] {
        if let Some(dst) = b.get_mut(at..at + width) {
            put_digits(dst, v);
        }
    }
    Some(b)
}

/// The `core::fmt` formatter, kept for years past 9999 (more than 4 year digits).
#[cold]
#[inline(never)]
fn push_rfc3339_nanos_wide(out: &mut Vec<u8>, t: SystemTime) {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let (y, m, day) = civil_from_days(secs / 86_400);
    let sod = secs % 86_400;
    drop(write!(
        out,
        "{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}.{:09}Z",
        sod / 3600,
        (sod / 60) % 60,
        sod % 60,
        d.subsec_nanos()
    ));
}

/// A record timestamp formatted once and shared by every record of one batch.
struct RecordStamp {
    t: SystemTime,
    fixed: Option<[u8; TS_LEN]>,
}

impl RecordStamp {
    fn new(t: SystemTime) -> Self {
        Self {
            t,
            fixed: rfc3339_nanos_fixed(t),
        }
    }

    /// Appends exactly what [`push_rfc3339_nanos`] appends for `self.t`.
    fn push(&self, out: &mut Vec<u8>) {
        match &self.fixed {
            Some(ts) => out.extend_from_slice(ts),
            None => push_rfc3339_nanos_wide(out, self.t),
        }
    }
}

/// The stamp of `s` iff it is exactly a suffix this writer generates
/// (`YYYYMMDD-HHMMSS.nnnnnnnnn`, a real date and time of day).
fn own_stamp(s: &[u8]) -> Option<RotationStamp> {
    RotationStamp::parse(s).filter(|stamp| stamp.resolution() == Resolution::Nanos)
}

/// `true` iff `s` is exactly a [`rotation_suffix`]: `\d{8}-\d{6}\.\d{9}` naming a
/// real date and time of day.
#[must_use]
pub fn is_rotation_suffix(s: &[u8]) -> bool {
    own_stamp(s).is_some()
}

/// The stamp of `candidate` iff it is `<live>.<rotation suffix>`.
fn rotation_of(live: &OsStr, candidate: &OsStr) -> Option<RotationStamp> {
    let (l, c) = (live.as_bytes(), candidate.as_bytes());
    own_stamp(c.strip_prefix(l)?.strip_prefix(b".")?)
}

/// `true` iff `candidate` is `<live>.<rotation suffix>`.
#[must_use]
pub fn is_rotation_of(live: &OsStr, candidate: &OsStr) -> bool {
    rotation_of(live, candidate).is_some()
}

/// Rotation suffix `YYYYMMDD-HHMMSS.nnnnnnnnn` of `t` (lexicographic = chronological).
#[must_use]
pub fn rotation_suffix(t: SystemTime) -> String {
    RotationStamp::from_system_time(t).to_string()
}

/// Appends one CRI record.
pub fn push_cri_line(
    out: &mut Vec<u8>,
    ts: SystemTime,
    stream: StreamKind,
    full: bool,
    content: &[u8],
) {
    push_record(out, &RecordStamp::new(ts), stream, full, content);
}

/// [`push_cri_line`] with a pre-formatted timestamp.
fn push_record(
    out: &mut Vec<u8>,
    stamp: &RecordStamp,
    stream: StreamKind,
    full: bool,
    content: &[u8],
) {
    stamp.push(out);
    out.push(b' ');
    out.extend_from_slice(stream.as_str().as_bytes());
    out.extend_from_slice(if full { b" F " } else { b" P " });
    out.extend_from_slice(content);
    out.push(b'\n');
}

/// Capacity threshold above which [`LineSplitter::partial`] is dropped and
/// reset to an empty `Vec` after flushing so rare multi-KiB lines do not pin
/// up to [`MAX_PARTIAL`] (16 KiB) per stream indefinitely.
const PARTIAL_RETAIN_CAP: usize = 1024;

/// Per-stream line splitter with a bounded partial-line accumulator.
#[derive(Debug, Default)]
pub struct LineSplitter {
    partial: Vec<u8>,
    /// A `P` record was emitted and its terminating `F` record is still owed.
    open_partial: bool,
}

impl LineSplitter {
    fn reset_partial(&mut self) {
        self.partial.clear();
        if self.partial.capacity() > PARTIAL_RETAIN_CAP {
            self.partial = Vec::new();
        }
    }

    /// Feeds `data` read from the pipe; appends complete records to `out`.
    pub fn feed(&mut self, out: &mut Vec<u8>, ts: SystemTime, stream: StreamKind, data: &[u8]) {
        // Every record of one read carries the same `ts`: format it once, lazily.
        let mut stamp: Option<RecordStamp> = None;
        let mut data = data;
        while let Some(nl) = data.iter().position(|&b| b == b'\n') {
            let (mut line, rest) = data.split_at(nl);
            // A complete line longer than MAX_PARTIAL is emitted as P records + one F.
            while self.partial.len() + line.len() > MAX_PARTIAL {
                let (take, more) = line.split_at(MAX_PARTIAL - self.partial.len());
                self.partial.extend_from_slice(take);
                push_record(
                    out,
                    stamp.get_or_insert_with(|| RecordStamp::new(ts)),
                    stream,
                    false,
                    &self.partial,
                );
                self.reset_partial();
                line = more;
            }
            if self.partial.is_empty() {
                push_record(
                    out,
                    stamp.get_or_insert_with(|| RecordStamp::new(ts)),
                    stream,
                    true,
                    line,
                );
            } else {
                self.partial.extend_from_slice(line);
                push_record(
                    out,
                    stamp.get_or_insert_with(|| RecordStamp::new(ts)),
                    stream,
                    true,
                    &self.partial,
                );
                self.reset_partial();
            }
            self.open_partial = false;
            data = rest.get(1..).unwrap_or_default();
        }
        // Bounded: never hold more than MAX_PARTIAL bytes of an unterminated line.
        while !data.is_empty() {
            let room = MAX_PARTIAL - self.partial.len();
            let (take, rest) = data.split_at(room.min(data.len()));
            self.partial.extend_from_slice(take);
            data = rest;
            if self.partial.len() >= MAX_PARTIAL {
                push_record(
                    out,
                    stamp.get_or_insert_with(|| RecordStamp::new(ts)),
                    stream,
                    false,
                    &self.partial,
                );
                self.reset_partial();
                self.open_partial = true;
            }
        }
    }

    /// EOF: flushes an unterminated tail as a **partial** (`P`) record, like
    /// containerd's CRI logger (`redirectLogs`: "readLine only returns error when
    /// the message doesn't end with a newline, in that case it should be treated
    /// as a partial line"). The output never ended with `\n`, so no `F` record
    /// (which a CRI reader expands to `content + "\n"`) may claim it did: the
    /// kubelet's `FallbackToLogsOnError` termination message of
    /// `echo -n DONE; false` must be `DONE`, not `DONE\n`. A line whose last
    /// bytes were already flushed as `P` likewise stays partial (nothing more is
    /// written).
    pub fn finish(&mut self, out: &mut Vec<u8>, ts: SystemTime, stream: StreamKind) {
        if !self.partial.is_empty() {
            push_cri_line(out, ts, stream, false, &self.partial);
            self.partial.clear();
        }
        self.open_partial = false;
        self.partial.shrink_to(0);
    }

    /// Hand-off (rt `Reexec`): flushes a buffered unterminated tail as a `P` record so
    /// no byte is lost; the next generation's `F` record completes the line.
    pub fn flush_partial(&mut self, out: &mut Vec<u8>, ts: SystemTime, stream: StreamKind) {
        if !self.partial.is_empty() {
            push_cri_line(out, ts, stream, false, &self.partial);
            self.reset_partial();
            self.open_partial = true;
        }
    }

    /// Buffered bytes of the current unterminated line.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.partial.len()
    }
}

#[cold]
#[inline(never)]
fn escape(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, what)
}

/// Tighten-only mode fix-up of an *existing* inode: clears every permission bit of
/// `st_mode` outside `allowed` (incl. setuid/setgid/sticky) and never adds one, so a
/// stricter pre-existing mode (`0700` dir, `0600` file) is preserved and only a wider
/// one (`0777`, `0755`, `0666`) is narrowed. No syscall when nothing changes.
fn tighten_mode(fd: BorrowedFd<'_>, st_mode: u32, allowed: u32) -> io::Result<()> {
    let cur = st_mode & 0o7777;
    let target = cur & allowed;
    if target != cur {
        rustix::fs::fchmod(fd, Mode::from_raw_mode(target))?;
    }
    Ok(())
}

/// Opens one directory component below `parent`, refusing symlinks. A directory this
/// call creates gets exactly `0750` (`fchmod` on the opened fd); an existing one is only
/// tightened ([`tighten_mode`]), never widened.
fn open_subdir(parent: BorrowedFd<'_>, name: &OsStr) -> io::Result<OwnedFd> {
    let created = match rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(LOG_DIR_MODE)) {
        Ok(()) => true,
        Err(rustix::io::Errno::EXIST) => false,
        Err(e) => return Err(e.into()),
    };
    let fd = rustix::fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if created {
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(LOG_DIR_MODE))?;
    } else {
        let st = rustix::fs::fstat(&fd)?;
        tighten_mode(fd.as_fd(), st.st_mode, LOG_DIR_MODE)?;
    }
    Ok(fd)
}

/// Opens the log file `name` in `dir`: `O_NOFOLLOW|O_NONBLOCK` (a FIFO without a reader
/// fails with `ENXIO` instead of blocking), then it must be a regular file. A file this
/// call creates gets exactly `0640`; an existing one is only tightened, never widened.
/// `exclusive` (rotation) always creates (`O_CREAT|O_EXCL`).
fn open_log_at(dir: BorrowedFd<'_>, name: &OsStr, exclusive: bool) -> io::Result<File> {
    let fl =
        OFlags::WRONLY | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let (fd, created) = if exclusive {
        let fd = rustix::fs::openat(
            dir,
            name,
            fl | OFlags::CREATE | OFlags::EXCL,
            Mode::from_raw_mode(LOG_FILE_MODE),
        )?;
        (fd, true)
    } else {
        open_or_create(dir, name, fl)?
    };
    let st = rustix::fs::fstat(&fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(escape("log path is not a regular file"));
    }
    if created {
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(LOG_FILE_MODE))?;
    } else {
        tighten_mode(fd.as_fd(), st.st_mode, LOG_FILE_MODE)?;
    }
    Ok(File::from(fd))
}

/// `O_CREAT` that reports whether the file was created: open the existing file, else
/// create it `O_EXCL` (a dangling symlink fails with `EEXIST` and is never followed).
/// Bounded retry if the name appears/disappears between the two `openat`s.
fn open_or_create(dir: BorrowedFd<'_>, name: &OsStr, fl: OFlags) -> io::Result<(OwnedFd, bool)> {
    for _ in 0..4 {
        match rustix::fs::openat(dir, name, fl, Mode::empty()) {
            Ok(fd) => return Ok((fd, false)),
            Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        match rustix::fs::openat(
            dir,
            name,
            fl | OFlags::CREATE | OFlags::EXCL,
            Mode::from_raw_mode(LOG_FILE_MODE),
        ) {
            Ok(fd) => return Ok((fd, true)),
            Err(rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(rustix::io::Errno::EXIST.into())
}

/// Rotation policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RotationPolicy {
    /// Rotate before the file would exceed this many bytes (0 = never rotate).
    pub max_size: u64,
    /// Files kept including the live one (≥ 1).
    pub max_files: u32,
}

/// An open CRI log with rotation (all I/O relative to its directory fd).
#[derive(Debug)]
pub struct CriLog {
    file: File,
    dir: OwnedFd,
    name: OsString,
    size: u64,
    policy: RotationPolicy,
    /// Failed appends.
    pub write_errors: u32,
    /// Completed rotations.
    pub rotations: u32,
    /// Rotated files that could not be deleted (`unlink` errors while pruning).
    pub prune_errors: u32,
}

impl CriLog {
    /// Opens (creating `0640`, directories below `root` `0750`; existing ones are only
    /// tightened to at most those modes, never widened) `path` for appending.
    /// `path` must be strictly below `root` (rt's `--log-root`, operator-controlled and
    /// created if missing); see the module docs for the symlink/FIFO guarantees.
    ///
    /// # Errors
    /// `PermissionDenied` for a path outside `root` or a non-regular file, `ELOOP`/
    /// `ENOTDIR` for a symlinked component, `ENXIO` for a reader-less FIFO, or any
    /// `mkdirat`/`openat`/`fchmod`/`fstat` error.
    pub fn open(root: &Path, path: &Path, policy: RotationPolicy) -> io::Result<Self> {
        if !crate::ids::is_strictly_below(path, root) {
            return Err(escape("log path must be strictly below --log-root"));
        }
        let rel = path
            .strip_prefix(root)
            .map_err(|_err| escape("log path must be strictly below --log-root"))?;
        let mut comps: Vec<&OsStr> = Vec::new();
        for c in rel.components() {
            match c {
                Component::Normal(n) => comps.push(n),
                _ => return Err(escape("log path must be normalized")),
            }
        }
        let (name, dirs) = comps
            .split_last()
            .ok_or_else(|| escape("log path must name a file"))?;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(LOG_DIR_MODE)
            .create(root)?;
        let mut dir = rustix::fs::open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        for d in dirs {
            dir = open_subdir(dir.as_fd(), d)?;
        }
        let file = open_log_at(dir.as_fd(), name, false)?;
        let size = rustix::fs::fstat(&file).map_or(0, |st| u64::try_from(st.st_size).unwrap_or(0));
        Ok(Self {
            file,
            dir,
            name: name.to_os_string(),
            size,
            policy: RotationPolicy {
                max_size: policy.max_size,
                max_files: policy.max_files.max(1),
            },
            write_errors: 0,
            rotations: 0,
            prune_errors: 0,
        })
    }

    /// Current file size.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Appends a batch of complete records. Rotation happens **between** records,
    /// in-loop, so no file exceeds `max_size` unless a single record does, and no
    /// record is ever split across files.
    ///
    /// # Errors
    /// The failed `write(2)`/rotation (also counted in `write_errors`).
    pub fn append(&mut self, records: &[u8], now: SystemTime) -> io::Result<()> {
        let mut rest = records;
        while !rest.is_empty() {
            let take = self.fit(rest);
            if take == 0 {
                if let Err(e) = self.rotate(now) {
                    self.write_errors = self.write_errors.saturating_add(1);
                    return Err(e);
                }
                continue;
            }
            let (head, tail) = rest.split_at(take);
            if let Err(e) = self.file.write_all(head) {
                self.write_errors = self.write_errors.saturating_add(1);
                return Err(e);
            }
            self.size += u64::try_from(head.len()).unwrap_or(u64::MAX);
            rest = tail;
        }
        Ok(())
    }

    /// Bytes of whole records from the front of `recs` that fit the live file (0 ⇒
    /// rotate first; an empty file always takes at least one record).
    fn fit(&self, recs: &[u8]) -> usize {
        let room = if self.policy.max_size == 0 {
            u64::MAX
        } else {
            self.policy.max_size.saturating_sub(self.size)
        };
        if u64::try_from(recs.len()).unwrap_or(u64::MAX) <= room {
            return recs.len();
        }
        let window = recs
            .get(..usize::try_from(room).unwrap_or(usize::MAX))
            .unwrap_or(recs);
        match window.iter().rposition(|&b| b == b'\n') {
            Some(p) => p + 1,
            None if self.size == 0 => recs
                .iter()
                .position(|&b| b == b'\n')
                .map_or(recs.len(), |p| p + 1),
            None => 0,
        }
    }

    /// `renameat2(NOREPLACE)` live → `<live>.<stamp>`, open a fresh live file (`O_EXCL`),
    /// prune old rotations (unlink failures are counted in [`Self::prune_errors`]).
    ///
    /// The stamp is `now`, or one nanosecond after the newest generation on disk when
    /// `now` is not later than it ([`RotationStamp::after`]): generation names sort in
    /// rotation order whatever the wall clock does, which both the oldest-first prune
    /// below and every reader that walks the generations rely on.
    ///
    /// # Errors
    /// `readdir`/`rename`/`open` failure (the old file stays live on error).
    pub fn rotate(&mut self, now: SystemTime) -> io::Result<()> {
        let mut retained = rotated_names(self.dir.as_fd(), &self.name)?;
        let newest = retained.last().map(|(stamp, _)| *stamp);
        let mut stamp = RotationStamp::after(now, newest);
        let mut tries = 0u32;
        let rotated = loop {
            let Some(candidate) = stamp else {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists));
            };
            let mut r = self.name.clone();
            r.push(".");
            r.push(candidate.to_string());
            match rename_noreplace(self.dir.as_fd(), &self.name, &r) {
                Ok(()) => break (candidate, r),
                // Taken by something that is not one of our generations (they are all
                // older than `candidate`): step over it.
                Err(rustix::io::Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
            tries += 1;
            if tries > MAX_STAMP_COLLISIONS {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists));
            }
            stamp = candidate.checked_next();
        };
        match open_log_at(self.dir.as_fd(), &self.name, true) {
            Ok(f) => {
                self.file = f;
                self.size = 0;
                self.rotations += 1;
            }
            Err(e) => {
                // Keep logging to the old one.
                // PERF-ALLOW(unfsynced-dir-rename): best-effort rollback of non-durable container log rotation.
                let _ignored = rustix::fs::renameat(&self.dir, &rotated.1, &self.dir, &self.name);
                return Err(e);
            }
        }
        retained.push(rotated);
        let keep = self.policy.max_files.saturating_sub(1);
        if prune_oldest(self.dir.as_fd(), &retained, keep).is_err() {
            self.prune_errors = self.prune_errors.saturating_add(1);
        }
        Ok(())
    }
}

/// Foreign files that may sit on consecutive stamps before a rotation gives up.
const MAX_STAMP_COLLISIONS: u32 = 1024;

/// `renameat2(RENAME_NOREPLACE)` within `dir`, falling back to `statat` + `renameat`
/// on filesystems without `NOREPLACE` support (`EINVAL`).
fn rename_noreplace(dir: BorrowedFd<'_>, from: &OsStr, to: &OsStr) -> rustix::io::Result<()> {
    match rustix::fs::renameat_with(dir, from, dir, to, RenameFlags::NOREPLACE) {
        Err(rustix::io::Errno::INVAL) => {
            match rustix::fs::statat(dir, to, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(_) => Err(rustix::io::Errno::EXIST),
                // PERF-ALLOW(unfsynced-dir-rename): container log rotation is intentionally not fsync-durable.
                Err(rustix::io::Errno::NOENT) => rustix::fs::renameat(dir, from, dir, to),
                Err(e) => Err(e),
            }
        }
        r => r,
    }
}

/// Entries of `dir` that are exactly `<live>.<rotation suffix>`, oldest first (by
/// stamp, i.e. in rotation order).
fn rotated_names(dir: BorrowedFd<'_>, live: &OsStr) -> io::Result<Vec<(RotationStamp, OsString)>> {
    let mut v = Vec::new();
    for e in rustix::fs::Dir::read_from(dir)? {
        let e = e?;
        let n = OsStr::from_bytes(e.file_name().to_bytes());
        if let Some(stamp) = rotation_of(live, n) {
            v.push((stamp, n.to_os_string()));
        }
    }
    v.sort();
    Ok(v)
}

/// Deletes the oldest of `files` (sorted oldest first) so at most `keep` remain.
fn prune_oldest(
    dir: BorrowedFd<'_>,
    files: &[(RotationStamp, OsString)],
    keep: u32,
) -> io::Result<usize> {
    let keep = usize::try_from(keep).unwrap_or(usize::MAX);
    let excess = files.len().saturating_sub(keep);
    let (mut removed, mut first_err) = (0, None);
    for (_, f) in files.iter().take(excess) {
        match rustix::fs::unlinkat(dir, f, AtFlags::empty()) {
            Ok(()) => removed += 1,
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    match first_err {
        Some(e) => Err(e.into()),
        None => Ok(removed),
    }
}

/// Deletes the oldest exact-format rotations of `live` in `dir` so at most `keep`
/// remain; every other sibling is left alone. Returns how many were removed.
///
/// # Errors
/// `readdir` failure, or the first `unlinkat` failure (the remaining deletions are
/// still attempted).
pub fn prune_rotated_at(dir: BorrowedFd<'_>, live: &OsStr, keep: u32) -> io::Result<usize> {
    prune_oldest(dir, &rotated_names(dir, live)?, keep)
}

/// Rotated siblings of `live` (exactly `<name>.<rotation suffix>`), oldest first.
///
/// # Errors
/// `open`/`readdir` failure.
pub fn rotated_files(live: &Path) -> io::Result<Vec<PathBuf>> {
    let (Some(dir), Some(name)) = (live.parent(), live.file_name()) else {
        return Ok(Vec::new());
    };
    let fd = rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(rotated_names(fd.as_fd(), name)?
        .into_iter()
        .map(|(_, n)| dir.join(n))
        .collect())
}

/// Parses one CRI record line (without `\n`) into `(stream, full, content)`.
#[must_use]
pub fn parse_cri_line(line: &[u8]) -> Option<(StreamKind, bool, &[u8])> {
    let mut parts = line.splitn(4, |&b| b == b' ');
    let ts = parts.next()?;
    let stream = parts.next()?;
    let tag = parts.next()?;
    let content = parts.next().unwrap_or_default();
    if ts.len() != 30 || ts.last() != Some(&b'Z') {
        return None;
    }
    let stream = match stream {
        b"stdout" => StreamKind::Stdout,
        b"stderr" => StreamKind::Stderr,
        _ => return None,
    };
    let full = match tag {
        b"F" => true,
        b"P" => false,
        _ => return None,
    };
    Some((stream, full, content))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::time::Duration;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rk-crilog-{tag}-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&d));
        d
    }

    #[test]
    fn rfc3339_and_suffix() {
        let mut v = Vec::new();
        push_rfc3339_nanos(&mut v, UNIX_EPOCH + Duration::new(1_796_299_200, 5));
        assert_eq!(v, b"2026-12-03T12:00:00.000000005Z");
        v.clear();
        push_rfc3339_nanos(&mut v, UNIX_EPOCH + Duration::new(951_782_400, 0)); // leap day
        assert_eq!(v, b"2000-02-29T00:00:00.000000000Z");
        assert_eq!(
            rotation_suffix(UNIX_EPOCH + Duration::new(1_796_299_200, 5)),
            "20261203-120000.000000005"
        );
    }

    #[test]
    fn cri_line_and_parse() {
        let mut v = Vec::new();
        push_cri_line(&mut v, UNIX_EPOCH, StreamKind::Stdout, true, b"c13 tick 7");
        assert_eq!(v, b"1970-01-01T00:00:00.000000000Z stdout F c13 tick 7\n");
        let line = &v[..v.len() - 1];
        assert_eq!(
            parse_cri_line(line),
            Some((StreamKind::Stdout, true, &b"c13 tick 7"[..]))
        );
        assert_eq!(parse_cri_line(b"x stdout F y"), None);
    }

    #[test]
    fn partial_lines_are_bounded() {
        let mut s = LineSplitter::default();
        let mut out = Vec::new();
        let big = vec![b'a'; MAX_PARTIAL * 2 + 10];
        s.feed(&mut out, UNIX_EPOCH, StreamKind::Stderr, &big);
        assert_eq!(s.pending(), 10);
        let lines: Vec<_> = out
            .split(|&b| b == b'\n')
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(lines.len(), 2);
        assert!(lines.iter().all(|l| {
            parse_cri_line(l).is_some_and(|(_, full, c)| !full && c.len() == MAX_PARTIAL)
        }));
        out.clear();
        s.feed(&mut out, UNIX_EPOCH, StreamKind::Stderr, b"bb\ncc");
        assert_eq!(
            parse_cri_line(&out[..out.len() - 1]).unwrap().2,
            b"aaaaaaaaaabb"
        );
        out.clear();
        s.finish(&mut out, UNIX_EPOCH, StreamKind::Stderr);
        // An unterminated EOF tail is a `P` record (containerd semantics).
        assert_eq!(
            parse_cri_line(&out[..out.len() - 1]).unwrap(),
            (StreamKind::Stderr, false, &b"cc"[..])
        );
        // A line already flushed as `P` gets no fabricated closing `F`.
        out.clear();
        s.feed(&mut out, UNIX_EPOCH, StreamKind::Stderr, &big);
        out.clear();
        s.feed(&mut out, UNIX_EPOCH, StreamKind::Stderr, b"\n");
        assert_eq!(
            parse_cri_line(&out[..out.len() - 1]).unwrap(),
            (StreamKind::Stderr, true, &b"aaaaaaaaaa"[..])
        );
        out.clear();
        s.feed(
            &mut out,
            UNIX_EPOCH,
            StreamKind::Stderr,
            &big[..MAX_PARTIAL],
        );
        assert_eq!(s.pending(), 0);
        out.clear();
        s.finish(&mut out, UNIX_EPOCH, StreamKind::Stderr);
        assert!(
            out.is_empty(),
            "no closing record for an already-flushed partial"
        );
    }

    /// Rotation keeps every record (none split, none lost), enforces `0640`, and prunes
    /// to `max_files - 1` rotated files.
    #[test]
    fn rotation_preserves_lines_and_modes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir("rot");
        let live = dir.join("ctr").join("0.log");
        let policy = RotationPolicy {
            max_size: 1000,
            max_files: 3,
        };
        let mut log = CriLog::open(&dir, &live, policy).unwrap();
        let mut written = 0usize;
        for k in 0..200u64 {
            let mut rec = Vec::new();
            push_cri_line(
                &mut rec,
                UNIX_EPOCH + Duration::from_nanos(k),
                StreamKind::Stdout,
                true,
                format!("line {k}").as_bytes(),
            );
            log.append(&rec, UNIX_EPOCH + Duration::new(1_000_000 + k, 0))
                .unwrap();
            written += 1;
            assert!(log.size() <= 1000);
        }
        assert!(log.rotations > 3);
        let rotated = rotated_files(&live).unwrap();
        assert_eq!(rotated.len(), 2, "{rotated:?}");
        let mut seen = Vec::new();
        for f in rotated.iter().chain(std::iter::once(&live)) {
            let meta = std::fs::metadata(f).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, LOG_FILE_MODE, "{f:?}");
            for l in std::fs::read(f)
                .unwrap()
                .split(|&b| b == b'\n')
                .filter(|l| !l.is_empty())
            {
                let (_, full, c) = parse_cri_line(l).unwrap();
                assert!(full);
                seen.push(String::from_utf8(c.to_vec()).unwrap());
            }
        }
        // The retained window is a gap-free suffix of what was written.
        let first: usize = seen[0].strip_prefix("line ").unwrap().parse().unwrap();
        let expect: Vec<String> = (first..written).map(|k| format!("line {k}")).collect();
        assert_eq!(seen, expect);
        let dmeta = std::fs::metadata(live.parent().unwrap()).unwrap();
        assert_eq!(dmeta.permissions().mode() & 0o777, LOG_DIR_MODE);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// The wall clock may step back (NTP, a restored VM) or stand still between
    /// rotations. The rotated names must still sort in rotation order: pruning then
    /// drops the oldest generation, and a reader walking the names sees every retained
    /// record once, in the order it was written.
    #[test]
    fn rotation_order_survives_a_clock_stepping_back() {
        let dir = tmpdir("clock");
        let live = dir.join("0.log");
        let policy = RotationPolicy {
            max_size: 60,
            max_files: 4,
        };
        let mut log = CriLog::open(&dir, &live, policy).unwrap();
        // Seconds past an arbitrary instant; every append below rotates first.
        let clock = [50u64, 60, 10, 10, 60, 59, 0, 61, 5, 5, 5, 62];
        for (k, secs) in clock.iter().enumerate() {
            let mut rec = Vec::new();
            push_cri_line(
                &mut rec,
                UNIX_EPOCH,
                StreamKind::Stdout,
                true,
                format!("record-{k:02}").as_bytes(),
            );
            assert!(rec.len() > 30 && rec.len() <= 60);
            log.append(&rec, UNIX_EPOCH + Duration::new(1_000_000 + secs, 0))
                .unwrap();
        }
        assert_eq!(log.rotations as usize, clock.len() - 1);
        assert_eq!(log.prune_errors, 0);
        let rotated = rotated_files(&live).unwrap();
        assert_eq!(rotated.len(), 3, "{rotated:?}");
        let mut seen = Vec::new();
        for f in rotated.iter().chain(std::iter::once(&live)) {
            for l in std::fs::read(f)
                .unwrap()
                .split(|&b| b == b'\n')
                .filter(|l| !l.is_empty())
            {
                let (_, _, c) = parse_cri_line(l).unwrap();
                seen.push(String::from_utf8(c.to_vec()).unwrap());
            }
        }
        assert_eq!(
            seen,
            ["record-08", "record-09", "record-10", "record-11"],
            "retained generations, read in name order: {rotated:?}"
        );
        drop(std::fs::remove_dir_all(&dir));
    }

    /// One oversized batch is split between records across rotations (same `now`).
    #[test]
    fn big_batch_rotates_in_loop_without_splitting_records() {
        let dir = tmpdir("batch");
        let live = dir.join("1.log");
        let mut log = CriLog::open(
            &dir,
            &live,
            RotationPolicy {
                max_size: 300,
                max_files: 10,
            },
        )
        .unwrap();
        let mut batch = Vec::new();
        for k in 0..40u64 {
            push_cri_line(
                &mut batch,
                UNIX_EPOCH,
                StreamKind::Stderr,
                true,
                format!("b{k}").as_bytes(),
            );
        }
        let now = UNIX_EPOCH + Duration::new(1_000_000, 0);
        log.append(&batch, now).unwrap();
        assert!(log.rotations >= 4, "{}", log.rotations);
        let mut all = Vec::new();
        for f in rotated_files(&live)
            .unwrap()
            .iter()
            .chain(std::iter::once(&live))
        {
            let data = std::fs::read(f).unwrap();
            assert!(data.len() <= 300 && data.ends_with(b"\n"));
            all.extend(data);
        }
        assert_eq!(all, batch);
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn open_refuses_symlink_and_tightens_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir("sym");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        std::fs::write(&target, b"").unwrap();
        std::os::unix::fs::symlink(&target, dir.join("link.log")).unwrap();
        let policy = RotationPolicy {
            max_size: 0,
            max_files: 1,
        };
        assert!(CriLog::open(&dir, &dir.join("link.log"), policy).is_err());
        let wide = dir.join("wide.log");
        std::fs::write(&wide, b"x").unwrap();
        std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o666)).unwrap();
        let log = CriLog::open(&dir, &wide, policy).unwrap();
        assert_eq!(log.size(), 1);
        assert_eq!(
            std::fs::metadata(&wide).unwrap().permissions().mode() & 0o777,
            LOG_FILE_MODE
        );
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Restart permission preservation (`test-crash-powerloss`): an existing directory
    /// below the root is only ever tightened to `0750`, never widened — a `0700` dir stays
    /// `0700`, `0777`/`0755` (and setgid) narrow to `0750` — while a dir rt creates is
    /// exactly `0750` whatever the umask.
    #[test]
    fn subdir_mode_is_tighten_only() {
        use std::os::unix::fs::PermissionsExt;
        let root = tmpdir("dirmode");
        std::fs::create_dir_all(&root).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let policy = RotationPolicy {
            max_size: 0,
            max_files: 1,
        };
        for (sub, before, after) in [
            ("strict", 0o700, 0o700),
            ("open", 0o777, 0o750),
            ("std", 0o755, 0o750),
            ("exact", 0o750, 0o750),
            ("grp", 0o2770, 0o750),
            ("none", 0o500, 0o500),
        ] {
            let d = root.join(sub);
            std::fs::create_dir(&d).unwrap();
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(before)).unwrap();
            assert_eq!(mode(&d), before, "{sub}: setup");
            // Re-open twice: a restart must not drift the mode either way.
            for _ in 0..2 {
                let r = CriLog::open(&root, &d.join("c").join("0.log"), policy);
                if before & 0o200 != 0 {
                    r.unwrap();
                }
                assert_eq!(mode(&d), after, "{sub}: {before:o} -> {after:o}");
            }
        }
        // `strict/c` was created by rt below a `0700` parent: exactly `0750` itself.
        assert_eq!(mode(&root.join("strict").join("c")), LOG_DIR_MODE);
        // A freshly created chain is exactly 0750 / 0640 (fchmod, not umask-dependent).
        let fresh = root.join("new").join("deeper");
        CriLog::open(&root, &fresh.join("0.log"), policy).unwrap();
        assert_eq!(mode(&root.join("new")), LOG_DIR_MODE);
        assert_eq!(mode(&fresh), LOG_DIR_MODE);
        assert_eq!(mode(&fresh.join("0.log")), LOG_FILE_MODE);
        drop(std::fs::set_permissions(
            root.join("none"),
            std::fs::Permissions::from_mode(0o700),
        ));
        drop(std::fs::remove_dir_all(&root));
    }

    /// Same tighten-only rule for the log file: an existing `0600` log stays `0600`,
    /// `0666`/`0644`/setuid narrow into `0640`, `0604` loses only other-read; a file rt
    /// creates (open or rotation) is exactly `0640`.
    #[test]
    fn log_file_mode_is_tighten_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir("filemode");
        std::fs::create_dir_all(&dir).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let policy = RotationPolicy {
            max_size: 0,
            max_files: 1,
        };
        for (name, before, after) in [
            ("strict.log", 0o600, 0o600),
            ("wide.log", 0o666, 0o640),
            ("std.log", 0o644, 0o640),
            ("other.log", 0o604, 0o600),
            ("suid.log", 0o4640, 0o640),
            ("exact.log", 0o640, 0o640),
        ] {
            let f = dir.join(name);
            std::fs::write(&f, b"x").unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(before)).unwrap();
            for _ in 0..2 {
                let log = CriLog::open(&dir, &f, policy).unwrap();
                assert_eq!(log.size(), 1, "{name}: existing content kept");
                assert_eq!(mode(&f), after, "{name}: {before:o} -> {after:o}");
            }
        }
        let fresh = dir.join("fresh.log");
        CriLog::open(&dir, &fresh, policy).unwrap();
        assert_eq!(mode(&fresh), LOG_FILE_MODE);
        // Rotation opens `O_CREAT|O_EXCL`: the new live file is exactly 0640 even when
        // the rotated-away one was stricter.
        let rot = dir.join("rot.log");
        std::fs::write(&rot, b"").unwrap();
        std::fs::set_permissions(&rot, std::fs::Permissions::from_mode(0o600)).unwrap();
        let small = RotationPolicy {
            max_size: 64,
            max_files: 2,
        };
        let mut log = CriLog::open(&dir, &rot, small).unwrap();
        assert_eq!(mode(&rot), 0o600);
        let mut rec = Vec::new();
        push_cri_line(&mut rec, UNIX_EPOCH, StreamKind::Stdout, true, &[b'a'; 40]);
        log.append(&rec, UNIX_EPOCH + Duration::new(1, 0)).unwrap();
        log.append(&rec, UNIX_EPOCH + Duration::new(2, 0)).unwrap();
        assert!(log.rotations >= 1);
        assert_eq!(mode(&rot), LOG_FILE_MODE);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// `log_path` must be strictly below `--log-root`; a symlinked directory component
    /// is refused (and its target untouched); a planted FIFO never blocks rt.
    #[test]
    fn confinement_symlink_and_fifo() {
        use std::os::unix::fs::PermissionsExt;
        let base = tmpdir("confine");
        let root = base.join("root");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o777)).unwrap();
        let policy = RotationPolicy {
            max_size: 0,
            max_files: 1,
        };
        for bad in [
            root.clone(),
            base.join("x.log"),
            PathBuf::from("/etc/passwd"),
            root.join("a/../../x.log"),
        ] {
            let e = CriLog::open(&root, &bad, policy).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{bad:?}");
        }
        // Symlinked intermediate directory: ELOOP/ENOTDIR, nothing created outside,
        // and the target directory's mode is not "tightened" through the link.
        std::os::unix::fs::symlink(&outside, root.join("pod")).unwrap();
        assert!(CriLog::open(&root, &root.join("pod/c.log"), policy).is_err());
        assert!(!outside.join("c.log").exists());
        assert_eq!(
            std::fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o777
        );
        // FIFO without a reader: ENXIO immediately (O_NONBLOCK), never a hang.
        let fifo = root.join("f.log");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let t0 = std::time::Instant::now();
        assert!(CriLog::open(&root, &fifo, policy).is_err());
        // FIFO *with* a reader: the open succeeds, then `fstat` rejects it.
        let _reader = rustix::fs::open(
            &fifo,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let e = CriLog::open(&root, &fifo, policy).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(t0.elapsed() < Duration::from_secs(1));
        drop(std::fs::remove_dir_all(&base));
    }

    /// Pruning removes only exact-format rotations; unrelated siblings survive.
    #[test]
    fn rotation_preserves_unrelated_siblings() {
        let dir = tmpdir("siblings");
        let live = dir.join("0.log");
        let policy = RotationPolicy {
            max_size: 200,
            max_files: 2,
        };
        let mut log = CriLog::open(&dir, &live, policy).unwrap();
        let keepers = [
            "0.log.keep",
            "0.log.1",
            "0.log.20260101-000000.000000001x",
            "0.log.2026010-000000.000000001",
            "0.logX.20260101-000000.000000001",
        ];
        for k in keepers {
            std::fs::write(dir.join(k), b"precious").unwrap();
        }
        for k in 0..60u64 {
            let mut rec = Vec::new();
            push_cri_line(
                &mut rec,
                UNIX_EPOCH,
                StreamKind::Stdout,
                true,
                b"0123456789",
            );
            log.append(&rec, UNIX_EPOCH + Duration::new(1_000_000 + k, 0))
                .unwrap();
        }
        assert!(log.rotations > 5);
        assert_eq!(log.prune_errors, 0);
        assert_eq!(rotated_files(&live).unwrap().len(), 1);
        for k in keepers {
            assert_eq!(std::fs::read(dir.join(k)).unwrap(), b"precious", "{k}");
        }
        assert!(is_rotation_suffix(b"20261203-120000.000000005"));
        assert!(!is_rotation_suffix(b"20261203-120000.00000000"));
        assert!(!is_rotation_suffix(b"2026120a-120000.000000005"));
        drop(std::fs::remove_dir_all(&dir));
    }

    fn fnv1a64(h: u64, bytes: &[u8]) -> u64 {
        bytes.iter().fold(h, |h, &b| {
            (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
        })
    }

    /// Timestamps across second/day/month/year boundaries (incl. leap days), nanos
    /// `0` and `999_999_999`, pre-epoch (clamped), and years past 9999.
    fn golden_times() -> Vec<SystemTime> {
        let mut v = vec![UNIX_EPOCH];
        v.extend(UNIX_EPOCH.checked_sub(Duration::from_secs(1)));
        for (secs, nanos) in [
            (0, 999_999_999),
            (59, 999_999_999),
            (86_399, 999_999_999),
            (86_400, 0),
            (946_684_799, 999_999_999), // 1999-12-31T23:59:59.999999999
            (946_684_800, 0),           // 2000-01-01
            (951_782_399, 1),           // 2000-02-28T23:59:59
            (951_782_400, 0),           // 2000-02-29
            (951_868_799, 999_999_999),
            (951_868_800, 5),    // 2000-03-01
            (1_709_164_800, 42), // 2024-02-29
            (1_796_299_200, 5),
            (4_107_542_399, 999_999_999),   // 2100-02-28T23:59:59
            (4_107_542_400, 0),             // 2100-03-01
            (253_402_300_799, 999_999_999), // 9999-12-31T23:59:59
            (253_402_300_800, 0),           // 10000-01-01
            (1 << 40, 123_456_789),
        ] {
            v.extend(UNIX_EPOCH.checked_add(Duration::new(secs, nanos)));
        }
        // A sweep over every month end of several years with varied nanos.
        for k in 0..240u64 {
            let secs = 1_704_067_199 + k * (7 * 86_400 + 3_599);
            let nanos = u32::try_from((k * 7_777_777) % 1_000_000_000).unwrap();
            v.extend(UNIX_EPOCH.checked_add(Duration::new(secs, nanos)));
        }
        v
    }

    /// Golden (captured from the `write!` formatter at 87613e85): FNV-1a 64 over the
    /// bytes `CriLog` writes for a varied fixture (both streams, empty / partial /
    /// over-`MAX_PARTIAL` / unicode / split-UTF-8 lines, `flush_partial`, `finish`)
    /// followed by `push_rfc3339_nanos` of every [`golden_times`] instant.
    #[test]
    #[ignore = "golden pending pin"]
    fn golden_written_log_bytes() {
        const GOLDEN: u64 = 0; // owner pins from 87613e85
        let dir = tmpdir("golden");
        let live = dir.join("ctr").join("0.log");
        let policy = RotationPolicy {
            max_size: 0,
            max_files: 1,
        };
        let mut log = CriLog::open(&dir, &live, policy).unwrap();
        let times = golden_times();
        let long: Vec<u8> = b"abcdefghijklmnopqrstuvwxyz0123456789"
            .iter()
            .copied()
            .cycle()
            .take(MAX_PARTIAL * 2 + 123)
            .collect();
        let unicode = "héllo wörld ✓ 日本語 🚀".as_bytes();
        let (u_head, u_tail) = unicode.split_at(8); // inside a multi-byte char
        let raw: Vec<u8> = (0..=255u8).filter(|&b| b != b'\n').collect();
        let exact = vec![b'x'; MAX_PARTIAL];
        let steps: Vec<&[u8]> = vec![
            &b"hello\n"[..],
            &b""[..],
            &b"\n\n\n"[..],
            &b"partial"[..],
            &b"ly done\n"[..],
            unicode,
            &b"\n"[..],
            u_head,
            u_tail,
            &b"\n"[..],
            long.as_slice(),
            &b"\n"[..],
            long.as_slice(),
            raw.as_slice(),
            &b"\r\n"[..],
            exact.as_slice(),
            &b"\n"[..],
            exact.as_slice(),
            exact.as_slice(),
            &b"tail\nnext\nunterminated"[..],
        ];
        let mut splitters = [LineSplitter::default(), LineSplitter::default()];
        let streams = [StreamKind::Stdout, StreamKind::Stderr];
        let mut buf = Vec::new();
        let mut t = times.iter().copied().cycle();
        for (n, data) in steps.iter().enumerate() {
            for (sp, stream) in splitters.iter_mut().zip(streams) {
                let now = t.next().unwrap();
                buf.clear();
                sp.feed(&mut buf, now, stream, data);
                if n % 5 == 4 {
                    sp.flush_partial(&mut buf, now, stream);
                }
                log.append(&buf, now).unwrap();
            }
        }
        for (sp, stream) in splitters.iter_mut().zip(streams) {
            let now = t.next().unwrap();
            buf.clear();
            sp.finish(&mut buf, now, stream);
            sp.finish(&mut buf, now, stream);
            push_cri_line(&mut buf, now, stream, true, b"direct F");
            push_cri_line(&mut buf, now, stream, false, b"");
            log.append(&buf, now).unwrap();
        }
        let mut written = std::fs::read(&live).unwrap();
        for &ts in &times {
            push_rfc3339_nanos(&mut written, ts);
            written.push(b'|');
        }
        let h = fnv1a64(0xcbf2_9ce4_8422_2325, &written);
        drop(std::fs::remove_dir_all(&dir));
        assert_eq!(
            h,
            GOLDEN,
            "golden_written_log_bytes fnv1a64={h:#018x} len={}",
            written.len()
        );
    }

    /// The pre-digit-writer `core::fmt` formatter (reference for the fast path).
    fn reference_rfc3339(t: SystemTime) -> Vec<u8> {
        let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
        let secs = d.as_secs();
        let (y, m, day) = civil_from_days(secs / 86_400);
        let sod = secs % 86_400;
        let mut out = Vec::new();
        write!(
            out,
            "{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}.{:09}Z",
            sod / 3600,
            (sod / 60) % 60,
            sod % 60,
            d.subsec_nanos()
        )
        .unwrap();
        out
    }

    #[test]
    fn fixed_timestamp_matches_reference_at_boundaries() {
        for t in golden_times() {
            let mut got = Vec::new();
            push_rfc3339_nanos(&mut got, t);
            assert_eq!(got, reference_rfc3339(t), "{t:?}");
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// The digit writer (and the per-batch stamp of `push_cri_line`) is
        /// byte-identical to `write!`, including the wide-year fallback.
        #[test]
        fn fixed_timestamp_matches_write_fmt(
            secs in 0u64..300_000_000_000,
            nanos in 0u32..1_000_000_000,
        ) {
            let t = UNIX_EPOCH + Duration::new(secs, nanos);
            let mut got = Vec::new();
            push_rfc3339_nanos(&mut got, t);
            prop_assert_eq!(&got, &reference_rfc3339(t));
            let mut rec = Vec::new();
            push_cri_line(&mut rec, t, StreamKind::Stderr, true, b"x");
            let mut want = reference_rfc3339(t);
            want.extend_from_slice(b" stderr F x\n");
            prop_assert_eq!(rec, want);
        }

        /// Any chunking of any byte stream round-trips: joining `P` records into their
        /// following `F` record reproduces the input lines exactly.
        #[test]
        fn formatter_roundtrips_any_chunking(
            lens in proptest::collection::vec(0usize..40_000, 0..4),
            noise in proptest::collection::vec(any::<u8>(), 0..64),
            trailing_newline in any::<bool>(),
            cuts in proptest::collection::vec(any::<usize>(), 0..8),
        ) {
            // Long lines (> MAX_PARTIAL, forcing P records) + arbitrary bytes.
            let mut data = Vec::new();
            for (k, n) in lens.iter().enumerate() {
                data.extend(std::iter::repeat_n(b'a' + u8::try_from(k).unwrap(), *n));
                data.push(b'\n');
            }
            data.extend_from_slice(&noise);
            if trailing_newline {
                data.push(b'\n');
            }
            let mut s = LineSplitter::default();
            let mut out = Vec::new();
            let mut cuts: Vec<usize> = cuts.into_iter().map(|c| c % (data.len() + 1)).collect();
            cuts.push(data.len());
            cuts.sort_unstable();
            let mut prev = 0;
            for c in cuts {
                s.feed(&mut out, UNIX_EPOCH, StreamKind::Stdout, &data[prev..c]);
                prev = c;
            }
            s.finish(&mut out, UNIX_EPOCH, StreamKind::Stdout);
            prop_assert_eq!(s.pending(), 0);
            let mut rebuilt: Vec<u8> = Vec::new();
            let mut cur: Vec<u8> = Vec::new();
            for l in out.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
                let (st, full, c) = parse_cri_line(l).unwrap();
                prop_assert_eq!(st, StreamKind::Stdout);
                prop_assert!(c.len() <= MAX_PARTIAL);
                cur.extend_from_slice(c);
                if full {
                    rebuilt.extend_from_slice(&cur);
                    rebuilt.push(b'\n');
                    cur.clear();
                }
            }
            // A trailing unterminated tail stays partial: byte-exact round trip.
            rebuilt.extend_from_slice(&cur);
            prop_assert_eq!(rebuilt, data);
        }
    }

    #[test]
    fn line_splitter_partial_retains_short_and_releases_large_capacity() {
        let mut s = LineSplitter::default();
        let mut out = Vec::new();

        // Short partial line (<= PARTIAL_RETAIN_CAP): capacity is retained for zero-alloc reuse.
        s.feed(&mut out, UNIX_EPOCH, StreamKind::Stdout, b"short-partial");
        s.feed(&mut out, UNIX_EPOCH, StreamKind::Stdout, b"-end\n");
        let short_cap = s.partial.capacity();
        assert_eq!(s.pending(), 0);
        assert!(short_cap > 0 && short_cap <= PARTIAL_RETAIN_CAP);
        s.feed(&mut out, UNIX_EPOCH, StreamKind::Stdout, b"short");
        s.feed(&mut out, UNIX_EPOCH, StreamKind::Stdout, b"\n");
        assert_eq!(s.pending(), 0);
        assert_eq!(s.partial.capacity(), short_cap);

        // Multi-KiB partial line (> PARTIAL_RETAIN_CAP): capacity is released after flush.
        let big = vec![b'x'; 8 * 1024];
        s.feed(&mut out, UNIX_EPOCH, StreamKind::Stdout, &big);
        assert!(s.partial.capacity() > PARTIAL_RETAIN_CAP);
        s.feed(&mut out, UNIX_EPOCH, StreamKind::Stdout, b"\n");
        assert_eq!(s.pending(), 0);
        assert_eq!(s.partial.capacity(), 0);

        // Overflowing MAX_PARTIAL without a newline also releases partial capacity.
        let huge = vec![b'y'; MAX_PARTIAL];
        s.feed(&mut out, UNIX_EPOCH, StreamKind::Stderr, &huge);
        assert_eq!(s.pending(), 0);
        assert_eq!(s.partial.capacity(), 0);
    }
}
