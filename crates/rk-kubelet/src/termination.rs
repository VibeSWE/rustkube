//! Container termination messages (upstream
//! `pkg/kubelet/kuberuntime/kuberuntime_container.go` `makeMounts` /
//! `getTerminationMessage` / `readLastStringFromContainerLogs` and
//! `pkg/kubelet/status/status_manager.go` `normalizeStatus`).
//!
//! * **File:** before a container is created the kubelet creates a fresh,
//!   empty, world-writable (`0666`, so a non-root `runAsUser` can write it)
//!   file per container *incarnation* under its own pod directory
//!   (`<pods>/<uid>/`[`TERMINATION_LOG_DIR`]`/<container>.<attempt>`) and
//!   bind-mounts it read-write at `terminationMessagePath`. Only that bind
//!   is shared with the workload: the host path and every directory above it
//!   stay kubelet-owned, so a container can change the file's *contents*
//!   but never swap it for a symlink, FIFO or device. The kubelet still
//!   reads it fd-relative with `O_NOFOLLOW | O_NONBLOCK` and requires a
//!   regular file ([`read_tail_at`]), reading at most the last
//!   [`MAX_CONTAINER_TERMINATION_MESSAGE_LENGTH`] bytes.
//! * **`FallbackToLogsOnError`:** a container that exited non-zero (and not
//!   `ContainerCannotRun`) with an empty or missing file reports the last
//!   [`MAX_CONTAINER_TERMINATION_MESSAGE_LOG_LINES`] lines of its CRI log,
//!   capped to the last [`MAX_CONTAINER_TERMINATION_MESSAGE_LOG_LENGTH`]
//!   bytes ([`read_log_tail`]).
//! * **Pod budget:** every terminated message of a pod status is truncated
//!   to [`MAX_POD_TERMINATION_MESSAGE_LOG_LENGTH`] / container count
//!   ([`truncate_messages`]).

use std::fs::File;
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, BorrowedFd};
#[cfg(target_os = "linux")]
use std::os::unix::fs::FileExt as _;
use std::path::Path;

use rk_api_core::core_v1 as v1;
#[cfg(target_os = "linux")]
use rk_mount::rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
#[cfg(target_os = "linux")]
use rk_mount::rustix::io::Errno;

/// Upstream `kubecontainer.MaxContainerTerminationMessageLength` (4 KiB).
pub const MAX_CONTAINER_TERMINATION_MESSAGE_LENGTH: usize = 4 * 1024;
/// Upstream `kubecontainer.MaxPodTerminationMessageLogLength` (12 KiB).
pub const MAX_POD_TERMINATION_MESSAGE_LOG_LENGTH: usize = 12 * 1024;
/// Upstream `kubecontainer.MaxContainerTerminationMessageLogLength`.
pub const MAX_CONTAINER_TERMINATION_MESSAGE_LOG_LENGTH: usize = 2 * 1024;
/// Upstream `kubecontainer.MaxContainerTerminationMessageLogLines`.
pub const MAX_CONTAINER_TERMINATION_MESSAGE_LOG_LINES: usize = 80;
/// `terminationMessagePolicy: FallbackToLogsOnError`.
pub const POLICY_FALLBACK_TO_LOGS_ON_ERROR: &str = "FallbackToLogsOnError";
/// Kubelet-owned per-pod directory holding the termination-message files.
pub const TERMINATION_LOG_DIR: &str = "termination-log";
/// Mode of a termination-message file (upstream `Chmod(containerLogPath, 0666)`).
pub const TERMINATION_LOG_MODE: u32 = 0o666;
/// Bytes read from the end of a CRI log for the log fallback: 80 records of
/// at most `16 KiB + 40 B` would exceed it only for pathological logs, whose
/// message is then built from the records that fit (always at least the
/// last [`MAX_CONTAINER_TERMINATION_MESSAGE_LOG_LENGTH`] bytes of payload).
const LOG_TAIL_WINDOW: usize = 64 * 1024;

const _: () = assert!(LOG_TAIL_WINDOW > 4 * MAX_CONTAINER_TERMINATION_MESSAGE_LOG_LENGTH);

/// Suffix of the kubelet-private identity record of a termination-message
/// file (`<container>.<attempt>.ident`, see [`encode_ident`]).
pub const IDENT_SUFFIX: &str = ".ident";

/// Suffix of the kubelet-private record of the volume mount an incarnation
/// writes its termination message to (`<container>.<attempt>.source`, see
/// [`SourceRecord`]).
pub const SOURCE_SUFFIX: &str = ".source";

/// Durable, per-incarnation record of the pod volume mount shadowing
/// `terminationMessagePath` (upstream: the first mount at that path), taken
/// when the container's config is built: the volume, the **resolved**
/// relative `subPath` (a `subPathExpr` already expanded, so it survives a
/// kubelet restart without re-expansion) and the `(st_dev, st_ino)` of the
/// inode that was bind-mounted (`None` when it could not be resolved — such
/// a source is never read). A status read uses exactly that inode, never a
/// replacement planted at the same name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceRecord {
    /// `volumeMounts[].name`.
    pub volume: String,
    /// Resolved `subPath` beneath the volume root (empty = whole volume).
    pub sub_path: String,
    /// Identity of the mounted inode at container creation.
    pub ident: Option<(u64, u64)>,
}

impl SourceRecord {
    /// `"v1\n<hex volume>\n<hex subPath>\n<dev> <ino>|-\n"` (hex: any byte of a
    /// `subPath`, newlines included, round-trips).
    #[must_use]
    pub fn encode(&self) -> String {
        let ident = self
            .ident
            .map_or_else(|| "-".to_owned(), |(dev, ino)| format!("{dev} {ino}"));
        format!(
            "v1\n{}\n{}\n{ident}\n",
            hex(&self.volume),
            hex(&self.sub_path)
        )
    }

    /// Parses an [`Self::encode`] record (`None` if malformed).
    #[must_use]
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let s = std::str::from_utf8(raw).ok()?.strip_suffix('\n')?;
        let mut it = s.split('\n');
        if it.next()? != "v1" {
            return None;
        }
        let volume = unhex(it.next()?)?;
        let sub_path = unhex(it.next()?)?;
        let ident = match it.next()? {
            "-" => None,
            v => {
                let (dev, ino) = v.split_once(' ')?;
                Some((dev.parse().ok()?, ino.parse().ok()?))
            }
        };
        if it.next().is_some() {
            return None;
        }
        Some(Self {
            volume,
            sub_path,
            ident,
        })
    }
}

fn hex(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(b & 0xf), 16).unwrap_or('0'));
    }
    out
}

fn unhex(s: &str) -> Option<String> {
    let pairs = s.as_bytes().chunks_exact(2);
    if !pairs.remainder().is_empty() {
        return None;
    }
    let bytes = pairs
        .map(|p| {
            let hi = char::from(*p.first()?).to_digit(16)?;
            let lo = char::from(*p.get(1)?).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect::<Option<Vec<u8>>>()?;
    String::from_utf8(bytes).ok()
}

/// File name of the termination-message file of incarnation `attempt` of
/// `container` (`None` for a name that is not a single safe path component).
#[must_use]
pub fn file_name(container: &str, attempt: u32) -> Option<String> {
    is_container_part(container).then(|| format!("{container}.{attempt}"))
}

fn is_container_part(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `true` for a name [`file_name`] can produce (`<container>.<attempt>`):
/// a single component that can never collide with an [`IDENT_SUFFIX`]
/// record.
#[must_use]
pub fn is_file_name(name: &str) -> bool {
    name.split_once('.').is_some_and(|(c, a)| {
        is_container_part(c) && !a.is_empty() && a.bytes().all(|b| b.is_ascii_digit())
    })
}

/// `(st_dev, st_ino)` of an open file.
///
/// # Errors
/// `fstat` failure.
#[cfg(target_os = "linux")]
pub fn ident_of(fd: impl AsFd) -> io::Result<(u64, u64)> {
    let st = fstat(fd)?;
    Ok((st.st_dev, st.st_ino))
}

/// Portable file identity on non-Linux hosts (`(0, 0)` when unavailable).
///
/// # Errors
/// Returns an I/O error if the target path cannot be stat'd or is a symlink.
#[cfg(not(target_os = "linux"))]
pub fn ident_of(handle: &crate::runtime::VolumeHandle) -> io::Result<(u64, u64)> {
    let meta = std::fs::symlink_metadata(handle.as_path())?;
    if meta.file_type().is_symlink() {
        return Err(not_regular());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Ok((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        Ok((0, meta.len()))
    }
}

/// Reads the termination-message tail from a volume-backed mount.
#[must_use]
pub(crate) fn read_mount_tail(
    mount: &crate::runtime::Mount,
    expect: Option<(u64, u64)>,
    max: usize,
) -> FileRead {
    #[cfg(target_os = "linux")]
    {
        match mount.open_source() {
            Ok(fd) => match read_tail_recorded(fd.as_fd(), expect, max) {
                Ok(d) => FileRead::Data(d),
                Err(e) => FileRead::Error(e.to_string()),
            },
            Err(e) => FileRead::Error(e.detail().to_owned()),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = expect;
        match mount.open_source() {
            Ok(path) => match read_tail_path(&path, max) {
                Ok(d) => FileRead::Data(d),
                Err(e) => FileRead::Error(e.to_string()),
            },
            Err(e) => FileRead::Error(e.detail().to_owned()),
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn read_tail_path(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(not_regular());
    }
    let mut f = File::open(path)?;
    let size = f.metadata()?.len();
    let want = u64::try_from(max).unwrap_or(u64::MAX).min(size);
    let start = size - want;
    f.seek(SeekFrom::Start(start))?;
    let mut out = Vec::with_capacity(usize::try_from(want).unwrap_or(max));
    f.take(want).read_to_end(&mut out)?;
    Ok(out)
}

/// Identity record of a termination-message file: `"<dev> <ino>\n"`.
#[must_use]
pub fn encode_ident((dev, ino): (u64, u64)) -> String {
    format!("{dev} {ino}\n")
}

/// Parses an [`encode_ident`] record (`None` if malformed).
#[must_use]
pub fn parse_ident(raw: &[u8]) -> Option<(u64, u64)> {
    let s = std::str::from_utf8(raw).ok()?.strip_suffix('\n')?;
    let (dev, ino) = s.split_once(' ')?;
    Some((dev.parse().ok()?, ino.parse().ok()?))
}

/// Reads at most the last `max` bytes of `dir/name` (upstream
/// `tail.ReadAtMost`), descriptor-relative and without following a symlink
/// (`O_NOFOLLOW`; a FIFO never blocks: `O_NONBLOCK`). `Ok(None)` when the
/// file does not exist. With `expect`, the opened inode must be exactly the
/// one recorded when the file was created (never a replacement).
///
/// # Errors
/// Any other open / `fstat` / read failure, an entry that is not a regular
/// file, or one whose identity differs from `expect` (`InvalidData`).
#[cfg(target_os = "linux")]
pub fn read_tail_at(
    dir: impl AsFd,
    name: &str,
    max: usize,
    expect: Option<(u64, u64)>,
) -> io::Result<Option<Vec<u8>>> {
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    let fd = match openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let f = File::from(fd);
    let replaced = match expect {
        Some(want) => ident_of(&f)? != want,
        None => false,
    };
    if replaced {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file was replaced since the kubelet created it",
        ));
    }
    read_tail_fd(&f, max).map(Some)
}

/// Reads at most the last `max` bytes of the regular file pinned by `fd`
/// (any descriptor, typically an `O_PATH` handle resolved beneath a volume
/// root): its type is checked on the pinned inode **before** it is
/// reopened read-only through `/proc/self/fd/<fd>` (which names exactly
/// that inode; `O_NONBLOCK`, so nothing ever blocks), and the reopened
/// inode must still be the pinned one.
///
/// # Errors
/// A pinned inode that is not a regular file, or any reopen / read failure.
#[cfg(target_os = "linux")]
pub fn read_tail_pinned(fd: BorrowedFd<'_>, max: usize) -> io::Result<Vec<u8>> {
    use std::os::fd::AsRawFd as _;
    let st = fstat(fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(not_regular());
    }
    let reopened = File::from(openat(
        CWD,
        format!("/proc/self/fd/{}", fd.as_raw_fd()),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )?);
    if ident_of(&reopened)? != (st.st_dev, st.st_ino) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reopened file is not the pinned inode",
        ));
    }
    read_tail_fd(&reopened, max)
}

/// [`read_tail_pinned`] of a volume-backed termination-message file, only
/// while `fd` (freshly resolved beneath the volume root) is still the inode
/// recorded when the container was created ([`SourceRecord::ident`]).
///
/// # Errors
/// No recorded identity, a different inode (`InvalidData`: the file was
/// replaced), or any [`read_tail_pinned`] failure.
#[cfg(target_os = "linux")]
pub fn read_tail_recorded(
    fd: BorrowedFd<'_>,
    expect: Option<(u64, u64)>,
    max: usize,
) -> io::Result<Vec<u8>> {
    let Some(want) = expect else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no identity was recorded for the mounted file when the container was created",
        ));
    };
    if ident_of(fd)? != want {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file was replaced since the container was created",
        ));
    }
    read_tail_pinned(fd, max)
}

#[cold]
#[inline(never)]
fn not_regular() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "not a regular file")
}

/// [`read_tail_at`] on an opened file: regular files only.
#[cfg(target_os = "linux")]
fn read_tail_fd(f: &File, max: usize) -> io::Result<Vec<u8>> {
    let st = fstat(f)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(not_regular());
    }
    let size = u64::try_from(st.st_size).unwrap_or(0);
    let want = u64::try_from(max).unwrap_or(u64::MAX).min(size);
    let start = size - want;
    let mut buf = vec![0u8; usize::try_from(want).unwrap_or(max)];
    let mut got = 0usize;
    while let Some(rest) = buf.get_mut(got..) {
        if rest.is_empty() {
            break;
        }
        let off = start.saturating_add(u64::try_from(got).unwrap_or(u64::MAX));
        match f.read_at(rest, off) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    buf.truncate(got);
    Ok(buf)
}

/// Upstream `readLastStringFromContainerLogs`: the last
/// [`MAX_CONTAINER_TERMINATION_MESSAGE_LOG_LINES`] CRI records of the log
/// `log_root/rel`, reassembled (`F` = payload + `\n`, `P` = payload),
/// keeping only the last [`MAX_CONTAINER_TERMINATION_MESSAGE_LOG_LENGTH`]
/// bytes. `rel` is resolved beneath the (administrator-configured)
/// `log_root` with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`: no
/// symlink anywhere below the root is followed. A read failure is reported
/// in the message itself, like upstream.
#[must_use]
pub fn read_log_tail(log_root: &Path, rel: &str) -> String {
    match read_log_tail_bytes(log_root, rel) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) => format!(
            "Error on reading termination message from logs: failed to open log file {:?}: {e}",
            log_root.join(rel).display().to_string()
        ),
    }
}

#[cfg(target_os = "linux")]
fn read_log_tail_bytes(log_root: &Path, rel: &str) -> io::Result<Vec<u8>> {
    let root = openat(
        CWD,
        log_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let fd = rk_mount::open_beneath_no_symlinks(
        &root,
        rel,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
    )
    .map_err(|e| io::Error::other(e.to_string()))?;
    let f = File::from(fd);
    let size = f.metadata()?.len();
    let raw = read_tail_fd(&f, LOG_TAIL_WINDOW)?;
    // A window that does not start at offset 0 may begin mid-record.
    let skip_first = size > u64::try_from(LOG_TAIL_WINDOW).unwrap_or(u64::MAX);
    Ok(cri_tail(&raw, skip_first))
}

#[cfg(not(target_os = "linux"))]
fn read_log_tail_bytes(log_root: &Path, rel: &str) -> io::Result<Vec<u8>> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    if rel.starts_with('/')
        || rel.starts_with('\\')
        || rel.contains('\0')
        || rel.split(['/', '\\']).any(|c| c == "..")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid relative log path",
        ));
    }
    let path = log_root.join(rel);
    let meta = std::fs::symlink_metadata(&path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(not_regular());
    }
    let mut f = File::open(&path)?;
    let size = f.metadata()?.len();
    let want = u64::try_from(LOG_TAIL_WINDOW).unwrap_or(u64::MAX).min(size);
    let start = size - want;
    f.seek(SeekFrom::Start(start))?;
    let mut raw = Vec::with_capacity(usize::try_from(want).unwrap_or(LOG_TAIL_WINDOW));
    f.take(want).read_to_end(&mut raw)?;
    let skip_first = size > u64::try_from(LOG_TAIL_WINDOW).unwrap_or(u64::MAX);
    Ok(cri_tail(&raw, skip_first))
}

/// Reassembles the tail of a CRI log buffer (see [`read_log_tail`]).
#[must_use]
pub fn cri_tail(raw: &[u8], skip_first: bool) -> Vec<u8> {
    let mut lines: Vec<&[u8]> = raw.split(|&b| b == b'\n').collect();
    // `split` yields an empty final piece after a trailing `\n`.
    if lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    let slice = if skip_first {
        lines.get(1..).unwrap_or_default()
    } else {
        &lines
    };
    let from = slice
        .len()
        .saturating_sub(MAX_CONTAINER_TERMINATION_MESSAGE_LOG_LINES);
    let mut out: Vec<u8> = Vec::new();
    for line in slice.get(from..).unwrap_or_default() {
        // Unparsable lines are skipped (upstream `ReadLogs` logs and continues).
        if let Some((full, payload)) = parse_cri_record(line) {
            out.extend_from_slice(payload);
            if full {
                out.push(b'\n');
            }
        }
    }
    let keep = out
        .len()
        .saturating_sub(MAX_CONTAINER_TERMINATION_MESSAGE_LOG_LENGTH);
    out.split_off(keep)
}

/// `<ts> <stdout|stderr> <F|P>[ <payload>]` → `(full, payload)`.
fn parse_cri_record(line: &[u8]) -> Option<(bool, &[u8])> {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let mut parts = line.splitn(4, |&b| b == b' ');
    let ts = parts.next()?;
    let stream = parts.next()?;
    let tag = parts.next()?;
    let payload = parts.next().unwrap_or_default();
    if ts.is_empty() || !matches!(stream, b"stdout" | b"stderr") {
        return None;
    }
    match tag {
        b"F" => Some((true, payload)),
        b"P" => Some((false, payload)),
        _ => None,
    }
}

/// What reading a container's termination-message file produced.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileRead {
    /// No file (never created, or the container has no `terminationMessagePath`).
    Missing,
    /// The file's last bytes.
    Data(Vec<u8>),
    /// The file could not be read.
    Error(String),
}

/// `true` when an exit falls back to the logs (upstream
/// `convertToKubeContainerStatus`): `FallbackToLogsOnError`, a non-zero
/// exit, and not `ContainerCannotRun` (a container that never ran has no logs).
#[must_use]
pub fn wants_log_fallback(c: &v1::Container, exit_code: i32, reason: &str) -> bool {
    c.termination_message_policy == POLICY_FALLBACK_TO_LOGS_ON_ERROR
        && exit_code != 0
        && reason != "ContainerCannotRun"
}

/// Upstream `getTerminationMessage` + the log fallback: the message of an
/// exited container whose file read gave `file`; `logs` is only called when
/// the fallback applies.
pub fn select_message(
    c: &v1::Container,
    exit_code: i32,
    reason: &str,
    file: FileRead,
    logs: impl FnOnce() -> String,
) -> String {
    select_message_with_policy(
        &c.termination_message_path,
        &c.termination_message_policy,
        exit_code,
        reason,
        file,
        logs,
    )
}

/// [`select_message`] taking only the container's `terminationMessagePath`
/// and `terminationMessagePolicy` so callers do not need to clone the full
/// `v1::Container` spec across blocking task boundaries.
pub fn select_message_with_policy(
    termination_message_path: &str,
    termination_message_policy: &str,
    exit_code: i32,
    reason: &str,
    file: FileRead,
    logs: impl FnOnce() -> String,
) -> String {
    let fallback = termination_message_policy == POLICY_FALLBACK_TO_LOGS_ON_ERROR
        && exit_code != 0
        && reason != "ContainerCannotRun";
    let (msg, check_logs) = if termination_message_path.is_empty() {
        (String::new(), fallback)
    } else {
        match file {
            FileRead::Missing => (String::new(), fallback),
            FileRead::Data(d) => {
                let empty = d.is_empty();
                (String::from_utf8_lossy(&d).into_owned(), fallback && empty)
            }
            FileRead::Error(e) => (
                format!("Error on reading termination log {termination_message_path}: {e}"),
                false,
            ),
        }
    };
    if check_logs { logs() } else { msg }
}

/// Upstream `normalizeStatus`: every terminated message (`state` and
/// `lastState` of init, app and ephemeral containers) is cut to
/// [`MAX_POD_TERMINATION_MESSAGE_LOG_LENGTH`] / container count bytes (at a
/// UTF-8 boundary).
pub fn truncate_messages(pod: &v1::Pod, status: &mut v1::PodStatus) {
    let n = pod.spec.containers.as_ref().map_or(0, Vec::len)
        + pod.spec.init_containers.len()
        + pod.spec.ephemeral_containers.len();
    let limit = MAX_POD_TERMINATION_MESSAGE_LOG_LENGTH / n.max(1);
    let cut = |s: &mut v1::ContainerState| {
        if let Some(t) = s.terminated.as_mut() {
            truncate_utf8(&mut t.message, limit);
        }
    };
    for cs in status
        .init_container_statuses
        .iter_mut()
        .chain(status.container_statuses.iter_mut())
        .chain(status.ephemeral_container_statuses.iter_mut())
    {
        cut(&mut cs.state);
        cut(&mut cs.last_state);
    }
}

/// Truncates `s` to at most `limit` bytes, backing off to a char boundary.
pub fn truncate_utf8(s: &mut String, limit: usize) {
    if s.len() <= limit {
        return;
    }
    let mut at = limit;
    while at > 0 && !s.is_char_boundary(at) {
        at -= 1;
    }
    s.truncate(at);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "rk-kubelet-termination-{tag}-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&d).ok();
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn ctr(policy: &str) -> v1::Container {
        v1::Container {
            name: "c".to_owned(),
            termination_message_path: "/dev/termination-log".to_owned(),
            termination_message_policy: policy.to_owned(),
            ..v1::Container::default()
        }
    }

    #[test]
    fn file_names_are_single_components() {
        assert_eq!(file_name("app-1", 3).as_deref(), Some("app-1.3"));
        for bad in ["", "..", "a/b", "a.b", "a\0b"] {
            assert_eq!(file_name(bad, 0), None, "{bad:?}");
        }
    }

    #[test]
    fn file_message_wins_and_policy_file_never_reads_logs() {
        let c = ctr("File");
        let m = select_message(&c, 1, "Error", FileRead::Data(b"OK".to_vec()), || {
            panic!("no log read")
        });
        assert_eq!(m, "OK");
        let m = select_message(&c, 1, "Error", FileRead::Data(Vec::new()), || {
            panic!("no log read")
        });
        assert_eq!(m, "");
    }

    #[test]
    fn fallback_to_logs_only_on_error_with_empty_file() {
        let c = ctr(POLICY_FALLBACK_TO_LOGS_ON_ERROR);
        // Succeeded: the file (even empty) is the message, never the logs.
        assert_eq!(
            select_message(&c, 0, "Completed", FileRead::Data(b"OK".to_vec()), || {
                panic!("no log read")
            }),
            "OK"
        );
        assert_eq!(
            select_message(&c, 0, "Completed", FileRead::Data(Vec::new()), || {
                panic!("no log read")
            }),
            ""
        );
        // Failed with an empty / missing file: the log tail.
        for f in [FileRead::Data(Vec::new()), FileRead::Missing] {
            assert_eq!(
                select_message(&c, 1, "Error", f, || "DONE".to_owned()),
                "DONE"
            );
        }
        // Failed with a written file: the file.
        assert_eq!(
            select_message(&c, 1, "Error", FileRead::Data(b"why".to_vec()), || {
                panic!("no log read")
            }),
            "why"
        );
        // A container that never ran has no logs.
        assert_eq!(
            select_message(&c, 128, "ContainerCannotRun", FileRead::Missing, || {
                panic!("no log read")
            }),
            ""
        );
        // A read error is reported and suppresses the fallback.
        let m = select_message(&c, 1, "Error", FileRead::Error("boom".to_owned()), || {
            panic!("no log read")
        });
        assert_eq!(
            m,
            "Error on reading termination log /dev/termination-log: boom"
        );
    }

    #[test]
    fn cri_tail_reassembles_partial_and_full_records() {
        let log = b"2026-01-01T00:00:00.000000000Z stdout F one\n\
                    2026-01-01T00:00:00.000000000Z stderr P tw\n\
                    2026-01-01T00:00:00.000000000Z stderr F o\n\
                    garbage line\n\
                    2026-01-01T00:00:00.000000000Z stdout P DONE\n";
        assert_eq!(cri_tail(log, false), b"one\ntwo\nDONE");
        // A window starting mid-record drops its first (partial) line.
        assert_eq!(cri_tail(&log[10..], true), b"two\nDONE");
    }

    #[test]
    fn cri_tail_keeps_last_80_lines_and_2048_bytes() {
        let mut log = Vec::new();
        for i in 0..200 {
            log.extend_from_slice(
                format!("2026-01-01T00:00:00.000000000Z stdout F l{i}\n").as_bytes(),
            );
        }
        let t = String::from_utf8(cri_tail(&log, false)).unwrap();
        assert!(t.starts_with("l120\n") && t.ends_with("l199\n"), "{t}");
        let big = format!(
            "2026-01-01T00:00:00.000000000Z stdout F {}\n",
            "x".repeat(5000)
        );
        let t = cri_tail(big.as_bytes(), false);
        assert_eq!(t.len(), MAX_CONTAINER_TERMINATION_MESSAGE_LOG_LENGTH);
    }

    #[test]
    fn read_log_tail_reads_file_and_reports_errors() {
        let d = scratch("log");
        let p = d.join("0.log");
        std::fs::write(
            &p,
            b"2026-01-01T00:00:00.000000000Z stdout P DONE\n".as_slice(),
        )
        .unwrap();
        assert_eq!(read_log_tail(&d, "0.log"), "DONE");
        let missing = read_log_tail(&d, "absent.log");
        assert!(
            missing.starts_with("Error on reading termination message from logs:"),
            "{missing}"
        );
        // A symlinked log is never followed ...
        std::os::unix::fs::symlink(&p, d.join("link.log")).unwrap();
        assert!(read_log_tail(&d, "link.log").starts_with("Error on reading"));
        // ... nor a symlinked directory on the way, nor an escape.
        std::fs::create_dir_all(d.join("real")).unwrap();
        std::fs::write(d.join("real").join("1.log"), b"x F secret\n").unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("pod")).unwrap();
        assert!(read_log_tail(&d, "pod/1.log").starts_with("Error on reading"));
        assert!(read_log_tail(&d.join("real"), "../0.log").starts_with("Error on reading"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn read_tail_at_is_confined_and_bounded() {
        let d = scratch("file");
        let dir = File::open(&d).unwrap();
        assert_eq!(read_tail_at(&dir, "absent", 16, None).unwrap(), None);
        std::fs::write(d.join("msg"), b"0123456789").unwrap();
        // The original stays open across unlink + recreate below, so the
        // filesystem cannot hand its freed inode number to the replacement.
        let orig = File::open(d.join("msg")).unwrap();
        let id = ident_of(&orig).unwrap();
        assert_eq!(
            read_tail_at(&dir, "msg", 4, Some(id)).unwrap().as_deref(),
            Some(&b"6789"[..])
        );
        assert_eq!(
            read_tail_at(&dir, "msg", 64, Some(id)).unwrap().as_deref(),
            Some(&b"0123456789"[..])
        );
        // Negative: a replacement inode (same name) is refused.
        std::fs::remove_file(d.join("msg")).unwrap();
        std::fs::write(d.join("msg"), b"planted").unwrap();
        let e = read_tail_at(&dir, "msg", 64, Some(id)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        drop(orig);
        // Negative: a symlink (e.g. to a host secret) is refused, not followed.
        std::fs::write(d.join("secret"), b"host secret").unwrap();
        std::os::unix::fs::symlink(d.join("secret"), d.join("evil")).unwrap();
        assert!(read_tail_at(&dir, "evil", 64, None).is_err());
        // Negative: a FIFO neither blocks nor is read (pinned or by name).
        let fifo = d.join("fifo");
        rk_mount::rustix::fs::mknodat(CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(0o600), 0)
            .unwrap();
        let e = read_tail_at(&dir, "fifo", 64, None).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        let pinned = openat(CWD, &fifo, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let e = read_tail_pinned(pinned.as_fd(), 64).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        // A pinned regular file is read through its handle.
        let pinned = openat(
            CWD,
            d.join("secret"),
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        assert_eq!(read_tail_pinned(pinned.as_fd(), 6).unwrap(), b"secret");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn file_names_and_identity_records_round_trip() {
        assert!(is_file_name("app-1.3") && is_file_name("a_b.0"));
        for bad in [
            "app",
            "app.",
            "app.x",
            ".3",
            "a/b.3",
            "app.3.ident",
            "app.3.4",
        ] {
            assert!(!is_file_name(bad), "{bad:?}");
        }
        assert_eq!(parse_ident(encode_ident((7, 42)).as_bytes()), Some((7, 42)));
        for bad in [&b""[..], b"7 42", b"7\n", b"x 1\n", b"7 42 1\n"] {
            assert_eq!(parse_ident(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn source_records_round_trip_any_sub_path() {
        for rec in [
            SourceRecord {
                volume: "tv".to_owned(),
                sub_path: "dir/msg\nwith newline \u{e9}".to_owned(),
                ident: Some((7, u64::MAX)),
            },
            SourceRecord {
                volume: "tv".to_owned(),
                sub_path: String::new(),
                ident: None,
            },
        ] {
            assert_eq!(SourceRecord::parse(rec.encode().as_bytes()), Some(rec));
        }
        for bad in [
            &b""[..],
            b"v2\n7476\n\n-\n",
            b"v1\n7476\n\n-",
            b"v1\n747\n\n-\n",
            b"v1\n7476\nzz\n-\n",
            b"v1\n7476\n\n1\n",
            b"v1\n7476\n\n-\nextra\n",
            b"v1\nff\n\n-\n",
        ] {
            assert_eq!(SourceRecord::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn recorded_volume_files_are_read_only_while_unreplaced() {
        let d = scratch("recorded");
        let p = d.join("msg");
        std::fs::write(&p, b"volume-msg").unwrap();
        // Held open across the swap: its inode number cannot be reused.
        let orig = File::open(&p).unwrap();
        let id = ident_of(&orig).unwrap();
        let pin = || openat(CWD, &p, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).unwrap();
        assert_eq!(
            read_tail_recorded(pin().as_fd(), Some(id), 64).unwrap(),
            b"volume-msg"
        );
        let e = read_tail_recorded(pin().as_fd(), None, 64).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        std::fs::remove_file(&p).unwrap();
        std::fs::write(&p, b"planted").unwrap();
        let e = read_tail_recorded(pin().as_fd(), Some(id), 64).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        drop(orig);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn pod_budget_truncates_every_terminated_message() {
        let mut pod = v1::Pod::default();
        pod.spec.containers = Some(vec![ctr("File"), ctr("File"), ctr("File")]);
        let term = |m: &str| v1::ContainerState {
            terminated: Some(Box::new(v1::ContainerStateTerminated {
                message: m.to_owned(),
                ..v1::ContainerStateTerminated::default()
            })),
            ..v1::ContainerState::default()
        };
        let long = "é".repeat(3000); // 6000 bytes
        let mut st = v1::PodStatus {
            container_statuses: vec![v1::ContainerStatus {
                state: term(&long),
                last_state: term("short"),
                ..v1::ContainerStatus::default()
            }],
            ..v1::PodStatus::default()
        };
        truncate_messages(&pod, &mut st);
        let cs = st.container_statuses.first().unwrap();
        let m = &cs.state.terminated.as_ref().unwrap().message;
        assert_eq!(m.len(), MAX_POD_TERMINATION_MESSAGE_LOG_LENGTH / 3);
        assert_eq!(cs.last_state.terminated.as_ref().unwrap().message, "short");
        let mut s = "aé".to_owned();
        truncate_utf8(&mut s, 2);
        assert_eq!(s, "a");
    }
}
