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

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};

use crate::error::BackendError;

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

/// A container addressed by the kubelet API.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ContainerRef {
    /// Owning pod.
    pub pod: PodRef,
    /// Container name (validated DNS-1123 label).
    pub container: String,
}

/// Explicit runtime metadata identifying the active pod UID and container restart
/// attempts for CRI log resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerLogState {
    /// Active pod UID (validated via [`crate::route::is_uid`]).
    pub pod_uid: String,
    /// Current container restart attempt index (e.g. `1` → `1.log`).
    pub current_attempt: u64,
    /// Previous terminated container restart attempt index, if any.
    pub previous_attempt: Option<u64>,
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
        };
        target.validate()?;
        Ok(target)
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

/// Open the leaf regular file under `root_fd` step-by-step with `O_NOFOLLOW` on every
/// component and `O_NONBLOCK` on the leaf, verifying `fstat` is a regular file (`S_ISREG`).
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
    let st = rustix::fs::statat(parent, file_name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(map_confined_errno)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "log target is not a regular file",
        ));
    }
    Ok((st.st_dev, st.st_ino))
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
}

impl core::fmt::Debug for ProcessIo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProcessIo")
            .field("stdio", &self.stdio)
            .finish_non_exhaustive()
    }
}

/// The container-runtime operations behind the kubelet streaming API.
///
/// Implementations must confine every operation to the named pod/container (the
/// server has already authenticated and authorized the caller, and validated every
/// name).
pub trait StreamingBackend: Send + Sync + 'static {
    /// Start `req.command` in the container.
    fn exec<'a>(
        &'a self,
        target: &'a ContainerRef,
        req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>>;

    /// Attach to the container's main process.
    fn attach<'a>(
        &'a self,
        target: &'a ContainerRef,
        req: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>>;

    /// A TCP socket connected to `port` on the pod's loopback, dialed inside the pod's
    /// network namespace.
    fn dial<'a>(
        &'a self,
        pod: &'a PodRef,
        port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>>;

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

    /// Resolves [`Self::log_target`] from the async runtime; the server calls this
    /// (never `log_target` directly) **before** opening the file on a blocking
    /// thread.
    ///
    /// The default runs [`Self::log_target`] on its own blocking-pool job. A backend
    /// whose lookup is itself asynchronous (a runtime client that queues its own
    /// blocking jobs) must override this instead of driving that lookup with
    /// `block_on` from inside `log_target`: a blocking job that waits for another
    /// blocking job deadlocks once every pool worker is such a waiter.
    ///
    /// # Errors
    /// As [`Self::log_target`].
    fn resolve_log_target(
        self: std::sync::Arc<Self>,
        target: ContainerRef,
        previous: bool,
    ) -> BoxFuture<'static, Result<ConfinedLogTarget, BackendError>> {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || self.log_target(&target, previous))
                .await
                .map_err(|e| BackendError::internal(format!("log lookup task failed: {e}")))?
        })
    }

    /// Full filesystem display path derived from [`Self::log_target`] (never used directly
    /// to open files).
    ///
    /// # Errors
    /// Propagates errors from [`Self::log_target`].
    fn log_path(&self, target: &ContainerRef, previous: bool) -> Result<PathBuf, BackendError> {
        self.log_target(target, previous).map(|t| t.full_path())
    }
}

fn restart_index(name: &str) -> Option<u64> {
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
    let attempt = if previous {
        state.previous_attempt.ok_or_else(|| {
            BackendError::bad_request(format!(
                "previous terminated container {:?} in pod {:?} not found",
                target.container, pod.name
            ))
        })?
    } else {
        state.current_attempt
    };
    let pod_dir = format!("{}_{}_{}", pod.namespace, pod.name, state.pod_uid);
    ConfinedLogTarget::cri(
        root.to_path_buf(),
        pod_dir,
        target.container.clone(),
        format!("{attempt}.log"),
    )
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

    // Fallback discovery without explicit runtime state: confined via `openat(O_NOFOLLOW)`.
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
    let pick = if previous {
        indices.get(1)
    } else {
        indices.first()
    };
    match pick {
        Some(i) => ConfinedLogTarget::cri(
            root.to_path_buf(),
            pod_dir,
            target.container.clone(),
            format!("{i}.log"),
        ),
        None if previous => Err(BackendError::bad_request(format!(
            "previous terminated container {:?} in pod {:?} not found",
            target.container, pod.name
        ))),
        None => Err(BackendError::not_found(format!(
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
            },
        );

        let cur = locate_cri_log_confined(root, &target(None), false, Some(&resolver)).unwrap();
        assert_eq!(cur.full_path(), active_dir.join("5.log"));
        // Even though 0.log and 1.log exist on disk, runtime state says no previous attempt!
        let prev_err =
            locate_cri_log_confined(root, &target(None), true, Some(&resolver)).unwrap_err();
        assert_eq!(prev_err.kind(), crate::ErrorKind::BadRequest);

        // Explicit previous_attempt = Some(0) skips stray 1.log and picks 0.log!
        resolver.set(
            "ns",
            "web",
            "app",
            ContainerLogState {
                pod_uid: "aaaa-1111".into(),
                current_attempt: 5,
                previous_attempt: Some(0),
            },
        );
        let prev = locate_cri_log_confined(root, &target(None), true, Some(&resolver)).unwrap();
        assert_eq!(prev.full_path(), active_dir.join("0.log"));
    }
}
