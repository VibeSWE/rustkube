//! The runtime seam: everything the streaming server needs from the container runtime.
//!
//! The server owns protocol negotiation, authn/authz, framing and the byte pumps; a
//! [`StreamingBackend`] only resolves targets and hands back **file descriptors**:
//!
//! * exec / attach → [`ProcessIo`]: a PTY master or stdin/stdout/stderr pipes, plus an
//!   [`ExitFuture`] resolving to the Kubernetes exit code;
//! * port-forward → a TCP socket already connected *inside the pod's network
//!   namespace*;
//! * logs → a [`ConfinedLogTarget`] under the kubelet pod-log root
//!   (`/var/log/pods/<ns>_<pod>_<uid>/<c>/<n>.log`), resolved from explicit runtime
//!   metadata ([`ContainerLogResolver`]) and opened via confined `openat(O_NOFOLLOW)`.
//!
//! [`crate::scm::ScmBackend`] implements this over `SCM_RIGHTS` fd passing.

use std::collections::BTreeMap;
use std::fs::File;
use std::future::Future;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::RwLock;

use bytes::Bytes;
use rk_crilog::RotationStamp;
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};

use crate::error::BackendError;

/// Client terminal size (`TIOCSWINSZ` rows = `height`, columns = `width`).
pub use rk_stream::TerminalSize;

/// Boxed `Send` future (object-safe trait methods).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Resolves to the process' Kubernetes exit code (`128 + signal` for signals).
pub type ExitFuture = BoxFuture<'static, Result<i32, BackendError>>;

/// A pod addressed by the kubelet API (`{namespace}/{pod}[/{uid}]`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PodRef {
    /// Namespace (validated DNS-1123 label).
    pub namespace: String,
    /// Pod name (validated DNS-1123 subdomain).
    pub name: String,
    /// Optional pod UID from the path.
    pub uid: Option<String>,
}

/// A resolved `/portForward` target pinned before returning `101 Switching Protocols`
/// (upstream `pkg/kubelet/kuberuntime/kuberuntime_sandbox.go:355` pins the selected
/// `PodSandboxId` at session creation so a replacement sandbox under the same Pod UID
/// cannot receive new streams).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PortForwardTarget {
    /// Pinned pod identity (with resolved Pod UID).
    pub pod: PodRef,
    /// Pinned sandbox identity selected at session creation (`None` for backends that
    /// do not track distinct sandbox generations).
    pub sandbox_id: Option<String>,
}

/// A container addressed by the kubelet API.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ContainerRef {
    /// Owning pod.
    pub pod: PodRef,
    /// Container name (validated DNS-1123 label).
    pub container: String,
}

/// Lifecycle state of a resolved container log attempt.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AttemptState {
    /// The container attempt is still running (or its runtime state is not known to be
    /// terminated, e.g. under filesystem-only discovery); a `follow=true` stream waits
    /// at EOF for new bytes or rotation.
    #[default]
    Running,
    /// The container attempt has exited, but the runtime peer does not report whether
    /// its stdout/stderr pipes have finished draining (e.g. a protocol v1 runtime). A
    /// `follow=true` stream MUST NOT truncate delayed trailing writes: it continues
    /// following until caught up on the latest generation and the kernel lease probe
    /// confirms zero open writers (`WriterProbe::Inactive`), or fails explicitly if the
    /// lease probe is unavailable.
    ExitedDrainUnknown,
    /// The container attempt has terminated **and** its output pipes have finished
    /// draining (while its log file remains readable, e.g. a completed Job/Pod or a
    /// drained `previous=true` attempt); a `follow=true` stream drains every remaining
    /// byte and ends cleanly with EOF.
    Terminated,
}

/// Liveness probe result for a followed container log stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerLogStatus {
    /// The container is present and its current log target was resolved.
    Active(ConfinedLogTarget),
    /// The container (or its log directory) still exists, but no numeric log file is
    /// present right now (e.g. a slow CRI log rotation gap before `0.log` is reopened).
    Rotating,
    /// The container or pod is gone (removed from runtime state or its log directory was
    /// deleted); drain any remaining bytes from the open fd and end the stream with EOF.
    Gone,
}

/// Explicit runtime metadata identifying the active pod UID and container restart
/// attempts for CRI log resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerLogState {
    /// Active pod UID (validated via [`crate::route::is_uid`]).
    pub pod_uid: String,
    /// Current container restart attempt index (e.g. `1` → `1.log`).
    pub current_attempt: u64,
    /// Previous container restart attempt index, if any.
    pub previous_attempt: Option<u64>,
    /// Lifecycle state of `current_attempt` (running, exited with unknown drain, or terminated).
    pub current_state: AttemptState,
    /// Lifecycle state of `previous_attempt` (e.g. `AttemptState::Running` while its
    /// output pipes are still draining, `AttemptState::ExitedDrainUnknown` for a v1 peer,
    /// or `AttemptState::Terminated` once fully drained).
    pub previous_state: AttemptState,
}

/// Deterministic resolver mapping `(namespace, pod, container)` to explicit runtime log
/// metadata so pod UID and previous container instances are never guessed from directory
/// `mtime` or filename gaps.
pub trait ContainerLogResolver: Send + Sync + 'static {
    /// Resolve runtime log metadata for `target`, or `None` if unknown.
    fn resolve(&self, target: &ContainerRef) -> Option<ContainerLogState>;
}

type LogStateKey = (String, String, String);

/// Thread-safe in-memory [`ContainerLogResolver`] keyed by `(namespace, pod, container)`.
#[derive(Debug, Default)]
pub struct InMemoryLogResolver {
    entries: RwLock<BTreeMap<LogStateKey, ContainerLogState>>,
}

impl InMemoryLogResolver {
    /// Create an empty resolver.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register or replace the active runtime log metadata for `(namespace, pod, container)`.
    pub fn set(
        &self,
        namespace: impl Into<String>,
        pod: impl Into<String>,
        container: impl Into<String>,
        state: ContainerLogState,
    ) {
        let key = (namespace.into(), pod.into(), container.into());
        let mut guard = match self.entries.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(key, state);
    }

    /// Remove runtime log metadata for `(namespace, pod, container)`.
    pub fn remove(&self, namespace: &str, pod: &str, container: &str) -> bool {
        let key = (namespace.to_owned(), pod.to_owned(), container.to_owned());
        let mut guard = match self.entries.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.remove(&key).is_some()
    }
}

impl ContainerLogResolver for InMemoryLogResolver {
    fn resolve(&self, target: &ContainerRef) -> Option<ContainerLogState> {
        let key = (
            target.pod.namespace.clone(),
            target.pod.name.clone(),
            target.container.clone(),
        );
        let guard = match self.entries.read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.get(&key).cloned()
    }
}

/// Confined CRI log file location under a pinned pod-log root directory.
///
/// Each relative component (`pod_dir`, `container`, `file_name`) is validated as a single
/// path segment and opened step-by-step via `openat` with `O_NOFOLLOW | O_DIRECTORY` on
/// intermediate directories and `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `fstat(S_ISREG)`
/// on the leaf file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfinedLogTarget {
    /// Pod-log root directory (e.g. `/var/log/pods`).
    pub root: PathBuf,
    /// Relative directory components inside `root` (e.g. `[pod_dir, container]`).
    pub dirs: Vec<String>,
    /// Leaf regular log file name (e.g. `"0.log"`).
    pub file_name: String,
    /// Running vs terminated state of this resolved attempt (defaults safely to
    /// [`AttemptState::Running`] when using filesystem-only discovery).
    pub attempt_state: AttemptState,
}

impl ConfinedLogTarget {
    /// Construct a standard 3-component CRI log target `<root>/<pod_dir>/<container>/<file_name>`.
    ///
    /// # Errors
    /// Invalid or non-single-component segments.
    pub fn cri(
        root: PathBuf,
        pod_dir: String,
        container: String,
        file_name: String,
    ) -> Result<Self, BackendError> {
        let target = Self {
            root,
            dirs: vec![pod_dir, container],
            file_name,
            attempt_state: AttemptState::Running,
        };
        target.validate()?;
        Ok(target)
    }

    /// Construct a confined log target under an explicit trusted `root` directory with
    /// relative `dirs` and leaf `file_name`.
    ///
    /// # Errors
    /// Invalid or non-single-component segments.
    pub fn new(root: PathBuf, dirs: Vec<String>, file_name: String) -> Result<Self, BackendError> {
        let target = Self {
            root,
            dirs,
            file_name,
            attempt_state: AttemptState::Running,
        };
        target.validate()?;
        Ok(target)
    }

    /// Attach an explicit [`AttemptState`] to this resolved log target.
    #[must_use]
    pub const fn with_attempt_state(mut self, attempt_state: AttemptState) -> Self {
        self.attempt_state = attempt_state;
        self
    }

    /// True when the resolved attempt is known to have terminated and drained its logs.
    #[must_use]
    pub const fn is_terminated(&self) -> bool {
        matches!(self.attempt_state, AttemptState::Terminated)
    }

    /// True when the resolved attempt has exited on a runtime that cannot report
    /// log-drain completion (e.g. protocol v1 peer).
    #[must_use]
    pub const fn is_exited_drain_unknown(&self) -> bool {
        matches!(self.attempt_state, AttemptState::ExitedDrainUnknown)
    }

    /// Full filesystem path (for display/testing; never used directly to open files).
    #[must_use]
    pub fn full_path(&self) -> PathBuf {
        let mut p = self.root.clone();
        for d in &self.dirs {
            p.push(d);
        }
        p.push(&self.file_name);
        p
    }

    /// Validate that every relative component is a single safe path segment.
    ///
    /// # Errors
    /// `BadRequest` if any component is empty, `.`, `..`, or contains `/` or `\0`.
    pub fn validate(&self) -> Result<(), BackendError> {
        for d in &self.dirs {
            if !is_single_component(d) {
                return Err(BackendError::bad_request(format!(
                    "invalid log directory component {d:?}"
                )));
            }
        }
        if !is_single_component(&self.file_name) {
            return Err(BackendError::bad_request(format!(
                "invalid log file name {:?}",
                self.file_name
            )));
        }
        Ok(())
    }

    /// Verify that this confined log target exists as a regular file under `self.root`
    /// without following symlinks on `self.root`, any intermediate directory, or the
    /// leaf file.
    ///
    /// # Errors
    /// - [`crate::ErrorKind::NotFound`] if the root, an intermediate directory, or the
    ///   leaf file does not exist.
    /// - [`crate::ErrorKind::BadRequest`] if any component is invalid, is a symlink
    ///   (`ELOOP`), is not a directory where expected, or the leaf is not a regular file.
    /// - [`crate::ErrorKind::Internal`] for other I/O errors.
    pub fn verify_regular_file(&self) -> Result<(), BackendError> {
        self.validate()?;
        let root_fd = open_root_dir_fd(&self.root).map_err(|e| map_verify_io_err(&e))?;
        stat_confined_log_id(root_fd.as_fd(), &self.dirs, &self.file_name)
            .map(|_| ())
            .map_err(|e| map_verify_io_err(&e))
    }
}

fn map_verify_io_err(e: &io::Error) -> BackendError {
    match e.kind() {
        io::ErrorKind::NotFound => BackendError::not_found(format!("log file not found: {e}")),
        io::ErrorKind::InvalidInput => {
            BackendError::bad_request(format!("invalid log target: {e}"))
        }
        _ => BackendError::internal(format!("stat log file: {e}")),
    }
}

fn is_single_component(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.contains('/') && !s.contains('\0')
}

/// Map `rustix::io::Errno` from confined `openat` / `statat` into a descriptive `io::Error`
/// (`ELOOP` → `InvalidInput` so symlink escapes map cleanly to HTTP `400 Bad Request`).
pub(crate) fn map_confined_errno(err: rustix::io::Errno) -> io::Error {
    if err == rustix::io::Errno::LOOP {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to follow symlink in log path",
        )
    } else if err == rustix::io::Errno::NOTDIR {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected directory in log path",
        )
    } else {
        io::Error::from(err)
    }
}

/// Open a trusted root directory as a pinned directory `OwnedFd` without following a
/// trailing symlink.
pub(crate) fn open_root_dir_fd(root: &Path) -> io::Result<OwnedFd> {
    rustix::fs::open(
        root,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(map_confined_errno)
}

/// Walk `dirs` step-by-step from `root_fd` using `openat(O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)`.
fn walk_confined_dirs(root_fd: BorrowedFd<'_>, dirs: &[String]) -> io::Result<Option<OwnedFd>> {
    let mut cur: Option<OwnedFd> = None;
    for seg in dirs {
        if !is_single_component(seg) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid relative directory component",
            ));
        }
        let parent = cur.as_ref().map_or(root_fd, AsFd::as_fd);
        let next = rustix::fs::openat(
            parent,
            seg.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(map_confined_errno)?;
        cur = Some(next);
    }
    Ok(cur)
}

/// Open the leaf regular file `file_name` directly under the already-confined directory
/// `parent` with `O_NOFOLLOW | O_NONBLOCK`, verifying `fstat` is a regular file.
fn open_confined_leaf(parent: BorrowedFd<'_>, file_name: &str) -> io::Result<File> {
    if !is_single_component(file_name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid log file name",
        ));
    }
    let fd = rustix::fs::openat(
        parent,
        file_name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(map_confined_errno)?;
    let st = rustix::fs::fstat(&fd).map_err(io::Error::from)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "log target is not a regular file",
        ));
    }
    Ok(File::from(fd))
}

/// Stat the leaf `file_name` directly under the already-confined directory `parent`
/// without following a symlink, returning `(dev, ino)` only for a regular file.
/// Metadata from a single confined `statat(SYMLINK_NOFOLLOW)` on a regular log leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LeafStat {
    pub(crate) id: (u64, u64),
    pub(crate) len: u64,
    pub(crate) ts: (i64, i64, i64, i64),
}

fn stat_confined_leaf_meta(parent: BorrowedFd<'_>, file_name: &str) -> io::Result<LeafStat> {
    if !is_single_component(file_name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid log file name",
        ));
    }
    let st = rustix::fs::statat(parent, file_name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(map_confined_errno)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "log target is not a regular file",
        ));
    }
    Ok(LeafStat {
        id: (st.st_dev, st.st_ino),
        len: u64::try_from(st.st_size).unwrap_or(0),
        ts: (
            st.st_mtime,
            i64::try_from(st.st_mtime_nsec).unwrap_or(0),
            st.st_ctime,
            i64::try_from(st.st_ctime_nsec).unwrap_or(0),
        ),
    })
}

fn stat_confined_leaf(parent: BorrowedFd<'_>, file_name: &str) -> io::Result<(u64, u64)> {
    stat_confined_leaf_meta(parent, file_name).map(|s| s.id)
}

/// Open the leaf regular file under `root_fd` step-by-step with `O_NOFOLLOW` on every
/// component and `O_NONBLOCK` on the leaf, verifying `fstat` is a regular file (`S_ISREG`).
#[cfg(test)]
pub(crate) fn open_confined_log_file(
    root_fd: BorrowedFd<'_>,
    dirs: &[String],
    file_name: &str,
) -> io::Result<File> {
    if !is_single_component(file_name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid log file name",
        ));
    }
    let dir_guard = walk_confined_dirs(root_fd, dirs)?;
    let parent = dir_guard.as_ref().map_or(root_fd, AsFd::as_fd);
    open_confined_leaf(parent, file_name)
}

/// Stat the leaf file under `root_fd` without following symlinks on any component,
/// returning `(dev, ino)` only if the target is a regular file (`S_ISREG`).
pub(crate) fn stat_confined_log_id(
    root_fd: BorrowedFd<'_>,
    dirs: &[String],
    file_name: &str,
) -> io::Result<(u64, u64)> {
    if !is_single_component(file_name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid log file name",
        ));
    }
    let dir_guard = walk_confined_dirs(root_fd, dirs)?;
    let parent = dir_guard.as_ref().map_or(root_fd, AsFd::as_fd);
    stat_confined_leaf(parent, file_name)
}

/// One container log directory, reached from the pinned pod-log root by walking every
/// component with `openat(O_NOFOLLOW | O_DIRECTORY)`.
///
/// A log follower uses it to look at the *retained generations* of one attempt (the
/// rotated `<attempt>.log.<timestamp>` files next to `<attempt>.log`): every name is
/// listed, statted and opened relative to this one descriptor, so all of them belong to
/// the same directory instance and no path outside it is ever resolved.
#[derive(Debug)]
pub(crate) struct ConfinedLogDir(OwnedFd);

impl ConfinedLogDir {
    /// Walk `dirs` from `root_fd` (never following a symlink) and pin the leaf directory.
    pub(crate) fn open(root_fd: BorrowedFd<'_>, dirs: &[String]) -> io::Result<Self> {
        let fd = match walk_confined_dirs(root_fd, dirs)? {
            Some(fd) => fd,
            None => rustix::fs::openat(
                root_fd,
                ".",
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .map_err(map_confined_errno)?,
        };
        Ok(Self(fd))
    }

    /// Open the regular file `file_name` in this directory (`O_NOFOLLOW | O_NONBLOCK`).
    pub(crate) fn open_file(&self, file_name: &str) -> io::Result<File> {
        open_confined_leaf(self.0.as_fd(), file_name)
    }

    /// `(dev, ino)` of the regular file `file_name` in this directory (no symlinks).
    pub(crate) fn stat_id(&self, file_name: &str) -> io::Result<(u64, u64)> {
        stat_confined_leaf(self.0.as_fd(), file_name)
    }

    /// `(dev, ino, len, mtime, ctime)` of the regular file `file_name` in this directory.
    pub(crate) fn stat_meta(&self, file_name: &str) -> io::Result<LeafStat> {
        stat_confined_leaf_meta(self.0.as_fd(), file_name)
    }

    /// The rotated generations of the log `file_name` in this directory: every entry
    /// named `<file_name>.<stamp>` ([`RotationStamp`], either writer's format), plus
    /// which of them also exist compressed (`<file_name>.<stamp>.gz`).
    ///
    /// Only entries that match this log's rotated-name pattern are kept or counted
    /// against `max_generations`; when there are more, the newest `max_generations`
    /// are kept. Everything else in the directory (other attempts' logs and their
    /// generations, temporary files) is skipped without being stored. The walk itself
    /// stops after `max_scan` entries, setting [`RotatedListing::scan_truncated`] so
    /// callers never silently skip a retained generation past the cutoff.
    ///
    /// # Errors
    /// I/O errors of the directory read.
    pub(crate) fn rotated_generations(
        &self,
        file_name: &str,
        max_generations: usize,
        max_scan: usize,
    ) -> io::Result<RotatedListing> {
        let dir = Dir::read_from(&self.0).map_err(io::Error::from)?;
        let mut listing = RotatedListing {
            rotated: Vec::new(),
            compressed: Vec::new(),
            scan_truncated: false,
        };
        for (scanned, entry) in dir.enumerate() {
            if scanned >= max_scan {
                listing.scan_truncated = true;
                break;
            }
            let entry = entry.map_err(io::Error::from)?;
            let name = entry.file_name().to_bytes();
            let (plain, gz) = match name.strip_suffix(b".gz") {
                Some(plain) => (plain, true),
                None => (name, false),
            };
            let Some(stamp) = RotationStamp::of_rotated(file_name.as_bytes(), plain) else {
                continue;
            };
            // A stamp is ASCII, so `plain` is valid UTF-8 whenever `file_name` is.
            let Ok(plain) = core::str::from_utf8(plain) else {
                continue;
            };
            let bucket = if gz {
                &mut listing.compressed
            } else {
                &mut listing.rotated
            };
            bucket.push((stamp, plain.to_owned()));
            if bucket.len() > max_generations {
                if let Some(oldest) = (0..bucket.len()).min_by_key(|i| bucket.get(*i)) {
                    bucket.swap_remove(oldest);
                }
            }
        }
        listing.rotated.sort_unstable();
        Ok(listing)
    }
}

/// What [`ConfinedLogDir::rotated_generations`] found for one log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RotatedListing {
    /// `(stamp, entry name)` of every plain rotated generation, in rotation order.
    pub(crate) rotated: Vec<(RotationStamp, String)>,
    /// `(stamp, plain entry name)` of every generation that exists as `<name>.gz`.
    pub(crate) compressed: Vec<(RotationStamp, String)>,
    /// `true` when the directory walk stopped at `max_scan` before reaching the end.
    pub(crate) scan_truncated: bool,
}

/// Exec / attach options (`command` is empty for attach).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamRequest {
    /// `argv` for exec.
    pub command: Vec<String>,
    /// Client sends stdin.
    pub stdin: bool,
    /// Client wants stdout.
    pub stdout: bool,
    /// Client wants stderr (never with a TTY).
    pub stderr: bool,
    /// Allocate / use a TTY.
    pub tty: bool,
}

impl StreamRequest {
    /// The [`rk_stream::StreamOptions`] view.
    #[must_use]
    pub const fn options(&self) -> rk_stream::StreamOptions {
        rk_stream::StreamOptions {
            stdin: self.stdin,
            stdout: self.stdout,
            stderr: self.stderr,
            tty: self.tty,
        }
    }
}

/// Process stdio handed over by the runtime.
#[derive(Debug)]
pub enum ProcessStdio {
    /// A pseudo-terminal: one master fd carries input and output; resize events become
    /// `TIOCSWINSZ` on it.
    Pty {
        /// PTY master.
        master: OwnedFd,
    },
    /// Separate pipes (each present only if requested).
    Pipes {
        /// Write end of the process' stdin.
        stdin: Option<OwnedFd>,
        /// Read end of the process' stdout.
        stdout: Option<OwnedFd>,
        /// Read end of the process' stderr.
        stderr: Option<OwnedFd>,
    },
    /// Attach to an already-running `tty: true` container (R3 P1-5).
    ///
    /// The runtime owns the terminal and keeps reading the master itself (it
    /// writes the container log), so output arrives on a dedicated fan-out
    /// pipe, never from the master. The master is only *written* (stdin) and
    /// resized (`TIOCSWINSZ`). Closing the session's stdin never sends `VEOF`:
    /// the terminal belongs to the container, not to this attach (upstream CRI
    /// leaves a TTY container's stdin open on detach).
    AttachTty {
        /// Read end of this attach's copy of the terminal output.
        output: OwnedFd,
        /// The PTY master, used only for `TIOCSWINSZ`.
        master: OwnedFd,
        /// The PTY master again for input; `None` when the container was not
        /// started with `stdin: true` (input is then discarded).
        stdin: Option<OwnedFd>,
    },
}

/// A running exec / attach target.
pub struct ProcessIo {
    /// Its stdio.
    pub stdio: ProcessStdio,
    /// Its exit code.
    pub exit: ExitFuture,
    /// When `true` (attach sessions whose container leaves stdin open, i.e.
    /// `!stdinOnce || tty`, matching upstream `containerd` `ContainerIO.Attach`),
    /// receiving a client stdin EOF (`ChannelMsg::Close(Channel::Stdin)`)
    /// detaches this attach session cleanly instead of waiting for container
    /// exit.
    pub detach_on_stdin_close: bool,
}

impl core::fmt::Debug for ProcessIo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProcessIo")
            .field("stdio", &self.stdio)
            .finish_non_exhaustive()
    }
}

/// What [`StreamingBackend::check_exec`] validated before the upgrade of a
/// deferred TTY exec, handed back to [`StreamingBackend::exec_tty`] once the
/// client's first resize arrived.
///
/// A backend binds the exact container instance it validated (upstream
/// `GetExec` resolves the container ID before the upgrade), so the deferred
/// start runs in THAT container only — never in a replacement a restart
/// created under the same name in between; it fails instead.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[must_use]
pub struct PreparedExec {
    container_id: Option<String>,
}

impl PreparedExec {
    /// Bound to the runtime container `id` that was validated.
    pub fn bound(id: impl Into<String>) -> Self {
        Self {
            container_id: Some(id.into()),
        }
    }

    /// The validated runtime container ID (`None`: the backend binds none).
    #[must_use]
    pub fn container_id(&self) -> Option<&str> {
        self.container_id.as_deref()
    }
}

/// The container-runtime operations behind the kubelet streaming API.
///
/// Implementations must confine every operation to the named pod/container (the
/// server has already authenticated and authorized the caller, and validated every
/// name).
/// Target of an optional CRI streaming reverse-proxy lookup
/// ([`StreamingBackend::stream_proxy_url`]).
#[derive(Debug, Clone, Copy)]
pub enum StreamProxyKind<'a> {
    /// `/exec` into a running container.
    Exec {
        /// Target container.
        target: &'a ContainerRef,
        /// Parsed exec request options.
        req: &'a StreamRequest,
    },
    /// `/attach` to a running container.
    Attach {
        /// Target container.
        target: &'a ContainerRef,
        /// Parsed attach request options.
        req: &'a StreamRequest,
    },
    /// `/portForward` into a pod's sandbox.
    PortForward {
        /// Target pod.
        pod: &'a PodRef,
        /// Optional numeric ports from WebSocket `?port=` queries (empty for SPDY).
        ports: &'a [i32],
    },
}

/// Container runtime seam for the kubelet `:10250` streaming server.
pub trait StreamingBackend: Send + Sync + 'static {
    /// Start `req.command` in the container.
    fn exec<'a>(
        &'a self,
        target: &'a ContainerRef,
        req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>>;

    /// Whether a TTY exec (`req.tty`) is started only after the upgrade, once the
    /// client's initial terminal size is known, via [`Self::exec_tty`].
    ///
    /// Backends whose PTY is created together with the process (so the process would
    /// otherwise start on a 0x0 window that only a later `TIOCSWINSZ` fixes) return
    /// `true`. The server then runs [`Self::check_exec`] before answering the upgrade,
    /// waits a bounded time for the client's first resize after it, and calls
    /// [`Self::exec_tty`] with that size.
    fn defers_tty_exec(&self) -> bool {
        false
    }

    /// Pre-upgrade validation of a deferred TTY exec ([`Self::defers_tty_exec`]): the
    /// same not-found / not-running errors [`Self::exec`] would return, so they are
    /// still answered as HTTP errors rather than after the upgrade. Returns the
    /// validated container instance ([`PreparedExec`]) the deferred start is bound to.
    fn check_exec<'a>(
        &'a self,
        _target: &'a ContainerRef,
        _req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<PreparedExec, BackendError>> {
        Box::pin(core::future::ready(Ok(PreparedExec::default())))
    }

    /// Start a TTY exec whose PTY is sized to `size` (the client's initial terminal
    /// size, `None` if it sent none in time) before the process runs — in exactly the
    /// container instance `prepared` names (from [`Self::check_exec`]); one that died
    /// or was replaced by a restart since is an error, never a fallback.
    fn exec_tty<'a>(
        &'a self,
        target: &'a ContainerRef,
        req: &'a StreamRequest,
        _prepared: PreparedExec,
        _size: Option<TerminalSize>,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        self.exec(target, req)
    }

    /// Attach to the container's main process.
    fn attach<'a>(
        &'a self,
        target: &'a ContainerRef,
        req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>>;

    /// Validate that `pod` exists on this node with a ready sandbox before accepting a
    /// `/portForward` upgrade (upstream `pkg/kubelet/server/server.go:1251-1265`,
    /// `pkg/kubelet/kubelet_pods.go:2890-2905`,
    /// `pkg/kubelet/kuberuntime/kuberuntime_sandbox.go:346-363`), returning a [`PodRef`]
    /// pinned to the resolved Pod UID so the upgraded session can never silently alias a
    /// recreated Pod of the same name.
    fn resolve_port_forward_pod<'a>(
        &'a self,
        pod: &'a PodRef,
    ) -> BoxFuture<'a, Result<PodRef, BackendError>> {
        let pod = pod.clone();
        Box::pin(async move { Ok(pod) })
    }

    /// Resolve and pin both the Pod UID and the active sandbox identity (`PodSandboxId`,
    /// upstream `kuberuntime_sandbox.go:355`) before upgrading a `/portForward` session.
    fn resolve_port_forward_target<'a>(
        &'a self,
        pod: &'a PodRef,
    ) -> BoxFuture<'a, Result<PortForwardTarget, BackendError>> {
        Box::pin(async move {
            let pod = self.resolve_port_forward_pod(pod).await?;
            Ok(PortForwardTarget {
                pod,
                sandbox_id: None,
            })
        })
    }

    /// A TCP socket connected to `port` on the pod's loopback, dialed inside the pod's
    /// network namespace.
    fn dial<'a>(
        &'a self,
        pod: &'a PodRef,
        port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>>;

    /// Dial `127.0.0.1:port` inside the exact sandbox pinned by `target` (never entering
    /// a replacement sandbox even under the same Pod UID).
    fn dial_target<'a>(
        &'a self,
        target: &'a PortForwardTarget,
        port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
        self.dial(&target.pod, port)
    }

    /// Confined root-relative target for opening the container's CRI log file with
    /// directory-fd `openat(O_NOFOLLOW | O_CLOEXEC | O_DIRECTORY)`.
    ///
    /// Implementations must return an explicit trusted CRI log `root` plus every relative
    /// intermediate directory segment in `dirs` so symlinks at any level are rejected.
    /// Called on a blocking thread.
    ///
    /// # Errors
    /// [`crate::ErrorKind::NotFound`] or [`crate::ErrorKind::BadRequest`].
    fn log_target(
        &self,
        target: &ContainerRef,
        previous: bool,
    ) -> Result<ConfinedLogTarget, BackendError>;

    /// Probe whether the container's current log target is still live, mid-rotation, or gone.
    ///
    /// Used by `follow=true` streams to distinguish a slow log rotation (log directory
    /// still exists while `0.log` is temporarily renamed away) from container termination
    /// or removal. Called on a blocking thread.
    ///
    /// # Errors
    /// Transient I/O or backend errors (never treated as container exit by the follower).
    fn log_status(&self, target: &ContainerRef) -> Result<ContainerLogStatus, BackendError> {
        match self.log_target(target, false) {
            Ok(confined) => Ok(ContainerLogStatus::Active(confined)),
            Err(e) if e.is_missing_log_file_only() => Ok(ContainerLogStatus::Rotating),
            Err(e) if e.kind() == crate::ErrorKind::NotFound => Ok(ContainerLogStatus::Gone),
            Err(e) => Err(e),
        }
    }

    /// Full filesystem display path derived from [`Self::log_target`] (never used directly
    /// to open files).
    ///
    /// # Errors
    /// Propagates errors from [`Self::log_target`].
    fn log_path(&self, target: &ContainerRef, previous: bool) -> Result<PathBuf, BackendError> {
        self.log_target(target, previous).map(|t| t.full_path())
    }

    /// Async resolution of a confined log target (called before dispatching blocking
    /// filesystem opens, so async container runtimes never call `block_on` inside Tokio's
    /// blocking pool). Defaults to offloading [`Self::log_target`] to `spawn_blocking`.
    fn resolve_log_target(
        self: std::sync::Arc<Self>,
        target: ContainerRef,
        previous: bool,
    ) -> BoxFuture<'static, Result<ConfinedLogTarget, BackendError>> {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || self.log_target(&target, previous))
                .await
                .map_err(|e| BackendError::internal(format!("log target task failed: {e}")))?
        })
    }

    /// Async liveness probe for a container's current log target. Defaults to offloading
    /// [`Self::log_status`] to `spawn_blocking`.
    fn resolve_log_status(
        self: std::sync::Arc<Self>,
        target: ContainerRef,
    ) -> BoxFuture<'static, Result<ContainerLogStatus, BackendError>> {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || self.log_status(&target))
                .await
                .map_err(|e| BackendError::internal(format!("log status task failed: {e}")))?
        })
    }

    /// JSON `PodList` served on kubelet `/pods`.
    fn kubelet_pods(&self) -> BoxFuture<'static, Result<Bytes, BackendError>> {
        Box::pin(core::future::ready(Ok(empty_pod_list())))
    }

    /// JSON `PodList` served on kubelet `/runningpods/`.
    fn kubelet_running_pods(&self) -> BoxFuture<'static, Result<Bytes, BackendError>> {
        Box::pin(core::future::ready(Ok(empty_pod_list())))
    }

    /// Async liveness probe bound to a specific followed attempt (`followed_dirs` +
    /// `followed_file_name`), allowing runtimes to report log-drain completion for that
    /// exact attempt even after a successor attempt has started. Defaults to
    /// [`Self::resolve_log_status`].
    fn resolve_followed_status(
        self: std::sync::Arc<Self>,
        target: ContainerRef,
        _followed_dirs: Vec<String>,
        _followed_file_name: String,
    ) -> BoxFuture<'static, Result<ContainerLogStatus, BackendError>> {
        self.resolve_log_status(target)
    }

    /// Optional loopback CRI streaming URL (`Exec`, `Attach`, `PortForward`) for
    /// runtimes that host their own Kubernetes streaming server (e.g. `containerd`
    /// or CRI-O via `rustkube-cri-client`).
    ///
    /// Returning `Ok(Some(url))` causes [`crate::KubeletServer`] to validate `url`
    /// strictly as loopback-only HTTP ([`crate::cri_proxy::validate_cri_stream_url`])
    /// and reverse-proxy the upgraded stream directly to it without following
    /// redirects. Returning `Ok(None)` (the default) uses [`Self::exec`],
    /// [`Self::attach`], and [`Self::dial_target`].
    fn stream_proxy_url<'a>(
        &'a self,
        _kind: StreamProxyKind<'a>,
    ) -> BoxFuture<'a, Result<Option<String>, BackendError>> {
        Box::pin(core::future::ready(Ok(None)))
    }
}

/// Empty Kubernetes `v1.PodList` JSON document.
fn empty_pod_list() -> Bytes {
    Bytes::from_static(br#"{"apiVersion":"v1","kind":"PodList","metadata":{},"items":[]}"#)
}

/// Parse a CRI `<attempt>.log` file name into its container restart attempt index.
pub(crate) fn restart_index(name: &str) -> Option<u64> {
    name.strip_suffix(".log")?.parse().ok()
}

fn locate_with_resolver(
    root: &Path,
    target: &ContainerRef,
    previous: bool,
    resolver: &dyn ContainerLogResolver,
) -> Result<ConfinedLogTarget, BackendError> {
    let pod = &target.pod;
    let state = resolver.resolve(target).ok_or_else(|| {
        BackendError::not_found(format!(
            "container {:?} in pod {}/{} not found in runtime state",
            target.container, pod.namespace, pod.name
        ))
    })?;
    if !crate::route::is_uid(&state.pod_uid) {
        return Err(BackendError::bad_request(
            "invalid pod uid in runtime state",
        ));
    }
    if let Some(req_uid) = &pod.uid {
        if req_uid != &state.pod_uid {
            return Err(BackendError::not_found(format!(
                "pod {}/{} uid mismatch",
                pod.namespace, pod.name
            )));
        }
    }
    let (attempt, attempt_state) = if previous {
        let prev = state.previous_attempt.ok_or_else(|| {
            BackendError::bad_request(format!(
                "previous terminated container {:?} in pod {:?} not found",
                target.container, pod.name
            ))
        })?;
        // Use `previous` ONLY to select the previous attempt, then honor THAT attempt's
        // actual drain/termination state (so `--previous -f` waits while pipes drain).
        (prev, state.previous_state)
    } else {
        (state.current_attempt, state.current_state)
    };
    let pod_dir = format!("{}_{}_{}", pod.namespace, pod.name, state.pod_uid);
    Ok(ConfinedLogTarget::cri(
        root.to_path_buf(),
        pod_dir,
        target.container.clone(),
        format!("{attempt}.log"),
    )?
    .with_attempt_state(attempt_state))
}

/// Probe liveness/drain state for a specific followed attempt (`followed_dirs` +
/// `followed_file_name`) via a [`ContainerLogResolver`], so `--previous -f` and live
/// follows across a restart honor the exact followed attempt's drain state even while
/// a successor attempt is already running.
///
/// # Errors
/// [`BackendError`] on invalid runtime metadata or invalid target path components.
pub fn locate_followed_cri_log_confined(
    root: &Path,
    target: &ContainerRef,
    followed_dirs: &[String],
    followed_file_name: &str,
    resolver: &dyn ContainerLogResolver,
) -> Result<ContainerLogStatus, BackendError> {
    let pod = &target.pod;
    let Some(state) = resolver.resolve(target) else {
        return Ok(ContainerLogStatus::Gone);
    };
    if !crate::route::is_uid(&state.pod_uid) {
        return Err(BackendError::bad_request(
            "invalid pod uid in runtime state",
        ));
    }
    if let Some(req_uid) = &pod.uid {
        if req_uid != &state.pod_uid {
            return Ok(ContainerLogStatus::Gone);
        }
    }
    let pod_dir = format!("{}_{}_{}", pod.namespace, pod.name, state.pod_uid);
    let expected_dirs = [pod_dir.as_str(), target.container.as_str()];
    let same_dir = followed_dirs.len() == expected_dirs.len()
        && followed_dirs.iter().zip(expected_dirs).all(|(a, b)| a == b);
    if same_dir {
        if let Some(followed_attempt) = restart_index(followed_file_name) {
            if state.previous_attempt == Some(followed_attempt) {
                return Ok(ContainerLogStatus::Active(
                    ConfinedLogTarget::cri(
                        root.to_path_buf(),
                        pod_dir,
                        target.container.clone(),
                        format!("{followed_attempt}.log"),
                    )?
                    .with_attempt_state(state.previous_state),
                ));
            }
            if state.current_attempt == followed_attempt {
                return Ok(ContainerLogStatus::Active(
                    ConfinedLogTarget::cri(
                        root.to_path_buf(),
                        pod_dir,
                        target.container.clone(),
                        format!("{followed_attempt}.log"),
                    )?
                    .with_attempt_state(state.current_state),
                ));
            }
        }
    }
    Ok(ContainerLogStatus::Active(
        ConfinedLogTarget::cri(
            root.to_path_buf(),
            pod_dir,
            target.container.clone(),
            format!("{}.log", state.current_attempt),
        )?
        .with_attempt_state(state.current_state),
    ))
}

fn discover_pod_dir(root_fd: BorrowedFd<'_>, pod: &PodRef) -> Result<String, BackendError> {
    if let Some(uid) = &pod.uid {
        return Ok(format!("{}_{}_{uid}", pod.namespace, pod.name));
    }
    let prefix = format!("{}_{}_", pod.namespace, pod.name);
    let scan_fd = rustix::fs::openat(
        root_fd,
        ".",
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY,
        Mode::empty(),
    )
    .map_err(map_confined_errno)?;
    let dir = Dir::read_from(&scan_fd).map_err(io::Error::from)?;
    let mut best: Option<((i64, u64), String)> = None;
    for entry in dir {
        let entry = entry.map_err(io::Error::from)?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if !name.strip_prefix(&prefix).is_some_and(crate::route::is_uid) {
            continue;
        }
        let Ok(st) = rustix::fs::statat(root_fd, name, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            continue;
        }
        let mtime = (st.st_mtime, st.st_mtime_nsec);
        if best.as_ref().is_none_or(|(t, _)| mtime > *t) {
            best = Some((mtime, name.to_owned()));
        }
    }
    best.map(|(_, n)| n).ok_or_else(|| {
        BackendError::not_found(format!(
            "pod {}/{} has no log directory",
            pod.namespace, pod.name
        ))
    })
}

/// Resolve a confined CRI log target under `root` using explicit runtime state from
/// `resolver` when available, or confined directory-fd discovery otherwise.
///
/// When `resolver` is `Some`, `(pod_uid, current_attempt, previous_attempt)` come
/// strictly from runtime metadata so an older pod's delayed cleanup or stray log files
/// can never win.
///
/// # Errors
/// `NotFound` when no matching pod/container/log exists, `BadRequest` on missing
/// previous attempt or symlink escape, I/O errors otherwise.
pub fn locate_cri_log_confined(
    root: &Path,
    target: &ContainerRef,
    previous: bool,
    resolver: Option<&dyn ContainerLogResolver>,
) -> Result<ConfinedLogTarget, BackendError> {
    if let Some(resolver) = resolver {
        return locate_with_resolver(root, target, previous, resolver);
    }
    discover_cri_log(root, target, previous, None)
}

/// Like [`locate_cri_log_confined`] without a resolver (directory discovery), for a
/// caller that knows from the container's status which restart attempt is current
/// but not whether a newer one already logs: the current attempt is the newest
/// `<attempt>.log` on disk, and **never one older than `min_current_attempt`**.
///
/// This binds the resolution to the attempt. While the current attempt's file is
/// absent (a rotation renamed it away and the runtime has not reopened it, or a
/// restarted container has not created it yet) the newest file on disk belongs to an
/// earlier attempt; instead of selecting that one, the result names
/// `<min_current_attempt>.log` itself, exactly as a [`ContainerLogResolver`] would.
/// Opening it then reports the transient "no log file" condition
/// ([`BackendError::is_missing_log_file_only`], retried for a bounded time when a
/// stream starts), and a follow probe sees an [`ContainerLogStatus::Active`] target
/// that supersedes a follower of any earlier attempt without ending a follower of
/// this one. With `previous`, the attempt selected is the newest one on disk below
/// the current attempt.
///
/// # Errors
/// As [`locate_cri_log_confined`].
pub fn locate_cri_log_at_least(
    root: &Path,
    target: &ContainerRef,
    previous: bool,
    min_current_attempt: u64,
) -> Result<ConfinedLogTarget, BackendError> {
    discover_cri_log(root, target, previous, Some(min_current_attempt))
}

/// Directory discovery of a container's `<attempt>.log`, confined via
/// `openat(O_NOFOLLOW)`; see [`locate_cri_log_at_least`] for `min_current_attempt`.
fn discover_cri_log(
    root: &Path,
    target: &ContainerRef,
    previous: bool,
    min_current_attempt: Option<u64>,
) -> Result<ConfinedLogTarget, BackendError> {
    let pod = &target.pod;
    let root_fd = open_root_dir_fd(root)?;
    let pod_dir = discover_pod_dir(root_fd.as_fd(), pod)?;

    let pod_fd = rustix::fs::openat(
        &root_fd,
        pod_dir.as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| {
        if e == rustix::io::Errno::NOENT {
            BackendError::not_found(format!(
                "pod {}/{} has no log directory",
                pod.namespace, pod.name
            ))
        } else {
            BackendError::from(map_confined_errno(e))
        }
    })?;

    let ctr_fd = rustix::fs::openat(
        &pod_fd,
        target.container.as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| {
        if e == rustix::io::Errno::NOENT {
            BackendError::not_found(format!("container {:?} has no logs", target.container))
        } else {
            BackendError::from(map_confined_errno(e))
        }
    })?;

    let mut indices: Vec<u64> = Vec::new();
    let dir = Dir::read_from(&ctr_fd).map_err(io::Error::from)?;
    for entry in dir {
        let entry = entry.map_err(io::Error::from)?;
        if let Ok(name) = entry.file_name().to_str() {
            if let Some(i) = restart_index(name) {
                indices.push(i);
            }
        }
    }
    indices.sort_unstable_by(|a, b| b.cmp(a));
    // The current attempt is the newest `<attempt>.log` on disk, but never one older
    // than the attempt the caller knows to be current: while that attempt's file is
    // renamed away by a rotation (or not created yet after a restart) the newest file
    // on disk belongs to an *earlier* attempt, and must not be selected in its place.
    // The known attempt is named instead; opening it reports the missing file.
    let newest = indices.first().copied();
    let current = match (newest, min_current_attempt) {
        (Some(newest), Some(min)) => Some(newest.max(min)),
        (None, min) => min,
        (newest, None) => newest,
    };
    let pick = if previous {
        indices
            .iter()
            .copied()
            .find(|i| current.is_some_and(|c| *i < c))
    } else {
        current
    };
    match pick {
        Some(i) => Ok(ConfinedLogTarget::cri(
            root.to_path_buf(),
            pod_dir,
            target.container.clone(),
            format!("{i}.log"),
        )?
        .with_attempt_state(if previous {
            AttemptState::Terminated
        } else {
            AttemptState::Running
        })),
        None if previous => Err(BackendError::bad_request(format!(
            "previous terminated container {:?} in pod {:?} not found",
            target.container, pod.name
        ))),
        None => Err(BackendError::missing_log_file(format!(
            "container {:?} has no log file",
            target.container
        ))),
    }
}

/// Resolve a CRI log file under the kubelet pod-log root
/// (`<root>/<ns>_<pod>_<uid>/<container>/<restartCount>.log`).
///
/// Prefer [`locate_cri_log_confined`] with a [`ContainerLogResolver`] in production so
/// pod UID and previous container instances come from runtime metadata rather than
/// filesystem heuristics.
///
/// # Errors
/// `NotFound` when no matching directory or log exists, I/O errors otherwise.
pub fn locate_cri_log(
    root: &Path,
    target: &ContainerRef,
    previous: bool,
) -> Result<PathBuf, BackendError> {
    locate_cri_log_confined(root, target, previous, None).map(|t| t.full_path())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(uid: Option<&str>) -> ContainerRef {
        ContainerRef {
            pod: PodRef {
                namespace: "ns".into(),
                name: "web".into(),
                uid: uid.map(Into::into),
            },
            container: "app".into(),
        }
    }

    #[test]
    fn locates_current_and_previous_logs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let cdir = root.join("ns_web_abc-123").join("app");
        std::fs::create_dir_all(&cdir).unwrap();
        std::fs::create_dir_all(root.join("ns_web2_abc").join("app")).unwrap();
        for f in [
            "0.log",
            "1.log",
            "10.log",
            "1.log.20240101-000000.000000000",
            "x.log",
        ] {
            std::fs::write(cdir.join(f), b"").unwrap();
        }
        assert_eq!(
            locate_cri_log(root, &target(None), false).unwrap(),
            cdir.join("10.log")
        );
        assert_eq!(
            locate_cri_log(root, &target(None), true).unwrap(),
            cdir.join("1.log")
        );
        assert_eq!(
            locate_cri_log(root, &target(Some("abc-123")), false).unwrap(),
            cdir.join("10.log")
        );
        assert!(locate_cri_log(root, &target(Some("ffff")), false).is_err());
    }

    #[test]
    fn resolver_overrides_stale_mtime_and_filename_gaps() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let active_dir = root.join("ns_web_aaaa-1111").join("app");
        let old_dir = root.join("ns_web_bbbb-2222").join("app");
        std::fs::create_dir_all(&active_dir).unwrap();
        std::fs::write(active_dir.join("0.log"), b"attempt0\n").unwrap();
        std::fs::write(active_dir.join("1.log"), b"stray1\n").unwrap();
        std::fs::write(active_dir.join("5.log"), b"current5\n").unwrap();

        // Create and touch old_dir AFTER active_dir so old_dir has a newer mtime (delayed cleanup).
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::create_dir_all(&old_dir).unwrap();
        std::fs::write(old_dir.join("99.log"), b"stale-old-pod\n").unwrap();

        let resolver = InMemoryLogResolver::new();
        resolver.set(
            "ns",
            "web",
            "app",
            ContainerLogState {
                pod_uid: "aaaa-1111".into(),
                current_attempt: 5,
                previous_attempt: None,
                current_state: AttemptState::Running,
                previous_state: AttemptState::Terminated,
            },
        );

        let cur = locate_cri_log_confined(root, &target(None), false, Some(&resolver)).unwrap();
        assert_eq!(cur.full_path(), active_dir.join("5.log"));
        // Even though 0.log and 1.log exist on disk, runtime state says no previous attempt!
        let prev_err =
            locate_cri_log_confined(root, &target(None), true, Some(&resolver)).unwrap_err();
        assert_eq!(prev_err.kind(), crate::ErrorKind::BadRequest);

        // Explicit previous_attempt = Some(0) skips stray 1.log and picks 0.log, honoring
        // `previous_state` rather than unconditionally forcing `AttemptState::Terminated`!
        resolver.set(
            "ns",
            "web",
            "app",
            ContainerLogState {
                pod_uid: "aaaa-1111".into(),
                current_attempt: 5,
                previous_attempt: Some(0),
                current_state: AttemptState::Running,
                previous_state: AttemptState::Running,
            },
        );
        let prev = locate_cri_log_confined(root, &target(None), true, Some(&resolver)).unwrap();
        assert_eq!(prev.full_path(), active_dir.join("0.log"));
        assert_eq!(prev.attempt_state, AttemptState::Running);
    }
}
