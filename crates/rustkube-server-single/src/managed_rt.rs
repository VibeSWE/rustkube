//! `--spawn-runtime`: the server supervises its own `rustkube-anchor` →
//! `rustkube-rt` pair (ADR-007 zero-shim runtime) so a single command brings
//! up a complete node with **no** external container runtime.
//!
//! Lifecycle (driven by the binary around [`crate::SingleNodeServer`]):
//!
//! 1. [`ManagedRuntime::spawn`] — before anything is spawned:
//!    * the run dir (`--runtime-socket`'s parent, which `rustkube-rt` owns
//!      and keeps `0700`) is created `0700` when missing; an **existing**
//!      directory is never `chmod`ed: it must already be a private `0700`
//!      directory owned by the server's euid, else startup is refused (so a
//!      `--runtime-socket /run/rt.sock` can never turn `/run` into `0700`);
//!    * an exclusive, non-blocking `flock` on `<run-dir>/`[`RUN_LOCK_FILE`]
//!      is taken and held for the runtime's lifetime (a second managed
//!      runtime on the same run dir is refused immediately);
//!    * `rt.sock` is checked: a non-socket file, or a socket a live listener
//!      still answers (another runtime), refuses startup instead of being
//!      unlinked or displaced; only a stale socket is left for rt to replace;
//!    * an **instance-owned** cgroup subtree
//!      `<--rt-cgroup-parent>/`[`OWNED_CGROUP_PREFIX`]`<pid>-<nonce>` is
//!      created (`mkdir`, never reused) and recorded in
//!      `<run-dir>/`[`OWNED_CGROUP_STATE_FILE`]; THAT subtree is rt's
//!      `--cgroup-parent`. The configured parent is shared and is never
//!      killed or removed. A subtree recorded by a previous (crashed)
//!      instance of this run dir is reaped first, under the lock.
//!
//!    Then `rustkube-anchor --socket <abstract name> -- rustkube-rt --anchor
//!    <name> --run-dir <socket dir> --launch <bin>/rustkube-launch --log-root
//!    <data-dir>/logs --cgroup-parent <owned subtree>` starts in its **own
//!    process group** (a terminal `^C` reaches only the server, which then
//!    shuts down in order), with stdout/stderr appended to
//!    `<data-dir>/rustkube-rt.log`.
//! 2. [`ManagedRuntime::wait_ready`] polls with a **non-blocking**
//!    `SOCK_SEQPACKET` connect (a full listen backlog can never stall it past
//!    the timeout), checks `anchor.try_wait()` on every poll, and accepts
//!    readiness only from a listener whose `SO_PEERCRED` pid is a direct
//!    child of OUR anchor (our `rustkube-rt`) running as our euid.
//! 3. [`ManagedRuntime::exit_watch`] (a `pidfd`) lets the server react to an
//!    unexpected anchor exit at any point of startup or serving.
//! 4. After the kubelet has drained (and torn every pod down through rt and
//!    CNI), [`ManagedRuntime::shutdown`] sends `SIGTERM` to the anchor (rt
//!    exits on anchor EOF by contract), waits for the anchor AND every
//!    `rustkube-rt` it parented within [`STOP_GRACE`], escalates to
//!    `SIGKILL` (anchor and rt) past it and verifies both exited, then
//!    `cgroup.kill`s and removes the owned subtree only.

use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt as _, FileTypeExt as _, MetadataExt as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::process::{Pid, PidfdFlags, Signal};

use crate::config::{ManagedRuntime as ManagedRuntimeConfig, RuntimeMode, ServerConfig};
use crate::error::{ServerError, err_config, err_server};

/// `SIGTERM` → `SIGKILL` escalation delay for the anchor and rt.
pub const STOP_GRACE: Duration = Duration::from_secs(10);
/// How long a `SIGKILL`ed anchor / rt may take to be confirmed dead.
pub const KILL_CONFIRM: Duration = Duration::from_secs(5);
/// Default wait for `rt.sock` to accept connections.
pub const READY_TIMEOUT: Duration = Duration::from_secs(15);
/// Supervisor log file under the data dir.
pub const RT_LOG_FILE: &str = "rustkube-rt.log";
/// Exclusive run-dir lock, held for the managed runtime's lifetime.
pub const RUN_LOCK_FILE: &str = ".rustkube-managed.lock";
/// Records the owned cgroup subtree (crash recovery of the next instance).
pub const OWNED_CGROUP_STATE_FILE: &str = ".rustkube-managed.cgroup";
/// Name prefix of an instance-owned cgroup subtree.
pub const OWNED_CGROUP_PREFIX: &str = "rk-managed-";
/// Process name (`comm`) of the runtime the anchor supervises.
const RT_COMM: &str = "rustkube-rt";

/// Binaries the managed runtime needs next to each other.
pub const RUNTIME_BINARIES: [&str; 3] = ["rustkube-anchor", "rustkube-rt", "rustkube-launch"];

/// A running, server-owned `rustkube-anchor` (+ its `rustkube-rt`).
#[derive(Debug)]
pub struct ManagedRuntime {
    anchor: Child,
    socket: PathBuf,
    cgroup: OwnedCgroup,
    state_file: PathBuf,
    /// `rustkube-rt` verified through `SO_PEERCRED` at readiness, pinned by
    /// a `pidfd` (still trackable after the anchor died and rt was
    /// re-parented).
    rt: Option<PidWatch>,
    /// Exclusive `flock` on `<run-dir>/`[`RUN_LOCK_FILE`] (released on drop).
    _run_lock: File,
}

fn resolve_bin_dir(cfg: &ManagedRuntimeConfig) -> Result<PathBuf, ServerError> {
    if let Some(dir) = &cfg.bin_dir {
        return Ok(dir.clone());
    }
    let exe = std::env::current_exe()
        .map_err(|e| err_config(format!("--spawn-runtime: resolve current executable: {e}")))?;
    exe.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| err_config("--spawn-runtime: executable has no parent directory"))
}

/// The `rustkube-anchor` argv (excluding argv\[0\]) for `cfg`, with
/// `cgroup_parent` (the instance-owned subtree) as rt's `--cgroup-parent`;
/// exposed for tests.
///
/// # Errors
/// [`ServerError`] if the runtime mode is not [`RuntimeMode::Rt`] or the
/// socket path has no parent directory.
pub fn anchor_argv(
    config: &ServerConfig,
    cgroup_parent: &Path,
    bin_dir: &Path,
    anchor_name: &str,
) -> Result<Vec<String>, ServerError> {
    let run_dir = rt_run_dir(config)?;
    let disp = |p: &Path| p.to_string_lossy().into_owned();
    Ok(vec![
        "--socket".into(),
        anchor_name.into(),
        "--".into(),
        disp(&bin_dir.join("rustkube-rt")),
        "--anchor".into(),
        anchor_name.into(),
        "--run-dir".into(),
        disp(run_dir),
        "--launch".into(),
        disp(&bin_dir.join("rustkube-launch")),
        "--log-root".into(),
        disp(&config.data_dir.join("logs")),
        "--cgroup-parent".into(),
        disp(cgroup_parent),
    ])
}

fn rt_run_dir(config: &ServerConfig) -> Result<&Path, ServerError> {
    let RuntimeMode::Rt { socket } = &config.runtime else {
        return Err(err_config(
            "--spawn-runtime requires the rustkube-rt runtime",
        ));
    };
    if socket.file_name().and_then(|n| n.to_str()) != Some("rt.sock") {
        return Err(err_config(
            "--spawn-runtime: rustkube-rt always serves <run-dir>/rt.sock; --runtime-socket must end in /rt.sock",
        ));
    }
    let run_dir = socket
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .ok_or_else(|| err_config("--runtime-socket has no parent directory"))?;
    if !run_dir.is_absolute() {
        return Err(err_config(
            "--spawn-runtime: --runtime-socket must be absolute",
        ));
    }
    Ok(run_dir)
}

/// Makes `dir` usable as rt's private run dir WITHOUT ever changing the
/// permissions of a directory that already exists.
///
/// * Missing components are created `0700` (and only those are `chmod`ed,
///   to undo the umask): they are ours.
/// * An existing `dir` must be a real directory (not a symlink) owned by the
///   effective uid with mode exactly `0700` — `rustkube-rt` keeps its run dir
///   `0700`, so anything else (e.g. a shared `/run`, `0755`) is refused here,
///   before anything was modified.
///
/// Returns whether `dir` itself was created.
///
/// # Errors
/// [`ServerError`] on an insecure / foreign existing directory or an I/O
/// failure.
pub fn prepare_run_dir(dir: &Path) -> Result<bool, ServerError> {
    if !dir.is_absolute() || dir.components().any(|c| c == Component::ParentDir) {
        return Err(err_config(format!(
            "--spawn-runtime: run dir {} must be an absolute path without `..`",
            dir.display()
        )));
    }
    let mut created_self = false;
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match std::fs::DirBuilder::new().mode(0o700).create(&cur) {
                    Ok(()) => {
                        std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(0o700))
                            .map_err(|e| {
                                err_server(format!("chmod 0700 {} (created): {e}", cur.display()))
                            })?;
                        created_self = cur == dir;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => {
                        return Err(err_server(format!("create {}: {e}", cur.display())));
                    }
                }
            }
            Err(e) => return Err(err_server(format!("stat {}: {e}", cur.display()))),
        }
    }
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| err_server(format!("stat run dir {}: {e}", dir.display())))?;
    if !meta.file_type().is_dir() {
        return Err(err_config(format!(
            "--spawn-runtime: run dir {} is not a real directory (symlink or file)",
            dir.display()
        )));
    }
    let euid = rustix::process::geteuid().as_raw();
    if meta.uid() != euid {
        return Err(err_config(format!(
            "--spawn-runtime: run dir {} is owned by uid {} (not this server's euid {euid}); \
             point --runtime-socket into a dedicated directory",
            dir.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if mode != 0o700 {
        return Err(err_config(format!(
            "--spawn-runtime: run dir {} has mode {mode:04o}; rustkube-rt keeps its run dir 0700 \
             and the server never chmods an existing (possibly shared) directory — point \
             --runtime-socket into a dedicated directory (created 0700 when missing) or chmod it yourself",
            dir.display()
        )));
    }
    Ok(created_self)
}

fn nofollow() -> i32 {
    i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits()).unwrap_or(0)
}

/// Takes the exclusive, non-blocking run-dir lock.
fn lock_run_dir(run_dir: &Path) -> Result<File, ServerError> {
    let path = run_dir.join(RUN_LOCK_FILE);
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(nofollow())
        .open(&path)
        .map_err(|e| err_server(format!("open {}: {e}", path.display())))?;
    match rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(f),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(err_server(format!(
            "another managed rustkube runtime owns {} (lock {} is held); refusing to start",
            run_dir.display(),
            path.display()
        ))),
        Err(e) => Err(err_server(format!("flock {}: {e}", path.display()))),
    }
}

/// What a non-blocking connect to the socket path found.
#[derive(Debug, Eq, PartialEq)]
enum SocketProbe {
    /// Connected: a live listener; carries its `SO_PEERCRED` (pid, uid).
    Live { pid: i32, uid: u32 },
    /// A live listener whose backlog is full (`EAGAIN`).
    Busy,
    /// Nothing listening (missing path, stale socket, wrong socket type).
    Down(String),
}

/// One non-blocking `connect(2)` to a `SOCK_SEQPACKET` socket (closed right
/// away). Never blocks, whatever the listener's backlog.
fn probe_rt_socket(path: &Path) -> SocketProbe {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    let fd = match rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    ) {
        Ok(fd) => fd,
        Err(e) => return SocketProbe::Down(format!("socket: {e}")),
    };
    let addr = match SocketAddrUnix::new(path) {
        Ok(a) => a,
        Err(e) => return SocketProbe::Down(format!("address: {e}")),
    };
    match rustix::net::connect(&fd, &addr) {
        Ok(()) => match rustix::net::sockopt::socket_peercred(&fd) {
            Ok(c) => SocketProbe::Live {
                pid: c.pid.as_raw_nonzero().get(),
                uid: c.uid.as_raw(),
            },
            Err(e) => SocketProbe::Down(format!("SO_PEERCRED: {e}")),
        },
        Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INPROGRESS) => SocketProbe::Busy,
        Err(e) => SocketProbe::Down(e.to_string()),
    }
}

/// Refuses to start over an existing runtime's socket (or a non-socket file):
/// only a missing path or a stale (unanswered) socket is acceptable.
fn check_socket_path_free(socket: &Path) -> Result<(), ServerError> {
    match std::fs::symlink_metadata(socket) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(err_server(format!("stat {}: {e}", socket.display()))),
        Ok(m) if !m.file_type().is_socket() => Err(err_config(format!(
            "--spawn-runtime: {} exists and is not a socket; refusing to replace it",
            socket.display()
        ))),
        Ok(_) => match probe_rt_socket(socket) {
            SocketProbe::Down(_) => Ok(()),
            SocketProbe::Live { pid, .. } => Err(err_server(format!(
                "--spawn-runtime: a live runtime (pid {pid}) already serves {}; refusing to displace it",
                socket.display()
            ))),
            SocketProbe::Busy => Err(err_server(format!(
                "--spawn-runtime: a live runtime already serves {} (backlog full); refusing to displace it",
                socket.display()
            ))),
        },
    }
}

/// `(comm, ppid)` from `/proc/<pid>/stat`.
fn proc_comm_ppid(pid: i32) -> Option<(String, i32)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let comm = stat.get(open + 1..close)?.to_owned();
    let mut rest = stat.get(close + 1..)?.split_ascii_whitespace();
    let _state = rest.next()?;
    let ppid = rest.next()?.parse().ok()?;
    Some((comm, ppid))
}

/// Every live `rustkube-rt` whose parent is `anchor` (normally exactly one;
/// the anchor respawns it after a crash).
fn rt_children_of(anchor: i32) -> Vec<i32> {
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    rd.flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
        .filter(|&pid| {
            proc_comm_ppid(pid).is_some_and(|(comm, ppid)| ppid == anchor && comm == RT_COMM)
        })
        .collect()
}

/// Poll period of a [`PidWatch`] wait (non-blocking `poll(2)` checks; the
/// crate forbids `unsafe`, so the `pidfd` is not registered with the reactor).
const PIDFD_POLL: Duration = Duration::from_millis(50);

/// A process watched through a `pidfd` (immune to pid reuse).
struct PidWatch {
    pid: i32,
    fd: OwnedFd,
}

impl core::fmt::Debug for PidWatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PidWatch").field("pid", &self.pid).finish()
    }
}

impl PidWatch {
    fn open(pid: i32) -> io::Result<Self> {
        let p = Pid::from_raw(pid).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let fd = rustix::process::pidfd_open(p, PidfdFlags::NONBLOCK)?;
        Ok(Self { pid, fd })
    }

    /// `true` once the process has exited (its pidfd is readable); never blocks.
    fn has_exited(&self) -> bool {
        use rustix::event::{PollFd, PollFlags, Timespec};
        let mut fds = [PollFd::new(&self.fd, PollFlags::IN)];
        let zero = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        match rustix::event::poll(&mut fds, Some(&zero)) {
            Ok(n) => n > 0,
            Err(_) => false,
        }
    }

    /// Resolves once the process has exited.
    async fn exited(&self) {
        while !self.has_exited() {
            // PERF-ALLOW(fast-polling-timer): one non-blocking poll(2) per tick
            tokio::time::sleep(PIDFD_POLL).await;
        }
    }

    /// `true` if it exited within `within`.
    async fn wait(&self, within: Duration) -> bool {
        tokio::time::timeout(within, self.exited()).await.is_ok()
    }

    fn signal(&self, sig: Signal) -> io::Result<()> {
        match rustix::process::pidfd_send_signal(&self.fd, sig) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

/// Resolves when the managed `rustkube-anchor` exits (see
/// [`ManagedRuntime::exit_watch`]).
pub struct AnchorExitWatch(PidWatch);

impl core::fmt::Debug for AnchorExitWatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("AnchorExitWatch").field(&self.0.pid).finish()
    }
}

impl AnchorExitWatch {
    /// Resolves once the anchor has exited (for whatever reason).
    pub async fn exited(&self) {
        self.0.exited().await;
    }
}

/// An instance-owned cgroup v2 subtree
/// (`<parent>/`[`OWNED_CGROUP_PREFIX`]`<pid>-<nonce>`), the ONLY cgroup a
/// managed runtime ever kills or removes.
#[derive(Debug)]
pub struct OwnedCgroup {
    path: PathBuf,
}

impl OwnedCgroup {
    /// Creates a fresh subtree under `parent` (created if missing, with the
    /// `memory` + `pids` controllers — and `cpu` when delegated — enabled for
    /// its children). `mkdir` is exclusive: an existing name is never reused.
    ///
    /// # Errors
    /// [`ServerError`] when `parent` cannot be prepared or no unique child
    /// can be created.
    pub fn create(parent: &Path) -> Result<Self, ServerError> {
        if !parent.is_absolute() || parent.components().any(|c| c == Component::ParentDir) {
            return Err(err_config(format!(
                "--rt-cgroup-parent {} must be an absolute path without `..`",
                parent.display()
            )));
        }
        std::fs::create_dir_all(parent)
            .map_err(|e| err_server(format!("create cgroup parent {}: {e}", parent.display())))?;
        let ctl = parent.join("cgroup.subtree_control");
        if ctl.exists() {
            std::fs::write(&ctl, "+memory +pids").map_err(|e| {
                err_server(format!(
                    "enable memory+pids controllers in {}: {e}",
                    ctl.display()
                ))
            })?;
            let _cpu = std::fs::write(&ctl, "+cpu"); // best effort: host may not delegate cpu
        }
        let pid = std::process::id();
        let mut last = None;
        for _ in 0..16 {
            let mut nonce = [0_u8; 8];
            rustix::rand::getrandom(&mut nonce, rustix::rand::GetRandomFlags::empty())
                .map_err(|e| err_server(format!("getrandom: {e}")))?;
            let name = format!(
                "{OWNED_CGROUP_PREFIX}{pid}-{:016x}",
                u64::from_le_bytes(nonce)
            );
            let path = parent.join(name);
            match std::fs::create_dir(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = Some(e),
                Err(e) => {
                    return Err(err_server(format!(
                        "create owned cgroup {}: {e}",
                        path.display()
                    )));
                }
            }
        }
        Err(err_server(format!(
            "no unique owned cgroup under {}: {}",
            parent.display(),
            last.map_or_else(String::new, |e| e.to_string())
        )))
    }

    /// The subtree root (rt's `--cgroup-parent`).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `cgroup.kill` on the owned subtree, then removes it bottom-up
    /// (including its root). Never touches the parent or any sibling.
    ///
    /// # Errors
    /// [`ServerError`] when `cgroup.kill` fails or the subtree is still not
    /// removable after `within`.
    pub fn reap(&self, within: Duration) -> Result<(), ServerError> {
        reap_owned_cgroup(&self.path, within)
    }
}

/// See [`OwnedCgroup::reap`]. Errors are propagated, never swallowed.
fn reap_owned_cgroup(root: &Path, within: Duration) -> Result<(), ServerError> {
    match std::fs::symlink_metadata(root) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(err_server(format!("stat {}: {e}", root.display()))),
        Ok(m) if !m.file_type().is_dir() => {
            return Err(err_server(format!(
                "owned cgroup {} is not a directory",
                root.display()
            )));
        }
        Ok(_) => {}
    }
    let kill = root.join("cgroup.kill");
    if kill.exists() {
        match std::fs::write(&kill, "1") {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(err_server(format!("write {}: {e}", kill.display())));
            }
        }
    }
    let deadline = Instant::now() + within;
    loop {
        let mut dirs = Vec::new();
        collect_dirs(root, &mut dirs);
        // Deepest first, the owned root last.
        dirs.sort_by_key(|d| core::cmp::Reverse(d.components().count()));
        dirs.push(root.to_path_buf());
        let mut last_err = None;
        for d in &dirs {
            match std::fs::remove_dir(d) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => last_err = Some((d.clone(), e)),
            }
        }
        let Some((d, e)) = last_err else {
            return Ok(());
        };
        if Instant::now() >= deadline {
            return Err(err_server(format!(
                "owned cgroup {} not removable after {}ms: rmdir {}: {e}",
                root.display(),
                within.as_millis(),
                d.display()
            )));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn collect_dirs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            let p = e.path();
            collect_dirs(&p, out);
            out.push(p);
        }
    }
}

/// Reaps the owned subtree a previous (crashed) instance of this run dir
/// recorded. Only a path whose last component carries
/// [`OWNED_CGROUP_PREFIX`] is ever touched.
fn reap_recorded_cgroup(state_file: &Path) -> Result<(), ServerError> {
    let recorded = match std::fs::read_to_string(state_file) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(err_server(format!("read {}: {e}", state_file.display()))),
    };
    let path = PathBuf::from(recorded.trim_end_matches('\n'));
    let owned = path.is_absolute()
        && !path.components().any(|c| c == Component::ParentDir)
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(OWNED_CGROUP_PREFIX));
    if !owned {
        return Err(err_server(format!(
            "{} records {:?}, which is not a managed-runtime cgroup; remove the file after checking it",
            state_file.display(),
            path
        )));
    }
    reap_owned_cgroup(&path, Duration::from_secs(5))?;
    remove_file_if_exists(state_file)
}

fn remove_file_if_exists(p: &Path) -> Result<(), ServerError> {
    match std::fs::remove_file(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(err_server(format!("remove {}: {e}", p.display()))),
    }
}

fn write_state_file(state_file: &Path, cgroup: &Path) -> Result<(), ServerError> {
    let tmp = state_file.with_extension("tmp");
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(nofollow())
        .open(&tmp)
        .map_err(|e| err_server(format!("open {}: {e}", tmp.display())))?;
    f.write_all(cgroup.as_os_str().as_encoded_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| err_server(format!("write {}: {e}", tmp.display())))?;
    std::fs::rename(&tmp, state_file)
        .map_err(|e| err_server(format!("rename {}: {e}", state_file.display())))
}

impl ManagedRuntime {
    /// Takes the run-dir lock, verifies the socket path is free, creates the
    /// owned cgroup subtree, then spawns the anchor (which spawns
    /// `rustkube-rt`). Nothing is spawned if any check fails; a failed spawn
    /// removes the just-created owned subtree.
    ///
    /// # Errors
    /// [`ServerError`] when a runtime binary is missing, the run dir is
    /// insecure or owned by another runtime, the socket is live, or the
    /// cgroup / spawn setup fails.
    pub fn spawn(
        config: &ServerConfig,
        managed: &ManagedRuntimeConfig,
    ) -> Result<Self, ServerError> {
        let bin_dir = resolve_bin_dir(managed)?;
        for b in RUNTIME_BINARIES {
            let p = bin_dir.join(b);
            if !p.is_file() {
                return Err(err_config(format!(
                    "--spawn-runtime: {} not found (build it next to rustkube-server-single or pass --runtime-bin-dir)",
                    p.display()
                )));
            }
        }
        let run_dir = rt_run_dir(config)?.to_path_buf();
        let RuntimeMode::Rt { socket } = &config.runtime else {
            return Err(err_config(
                "--spawn-runtime requires the rustkube-rt runtime",
            ));
        };
        prepare_run_dir(&run_dir)?;
        let run_lock = lock_run_dir(&run_dir)?;
        check_socket_path_free(socket)?;
        let state_file = run_dir.join(OWNED_CGROUP_STATE_FILE);
        reap_recorded_cgroup(&state_file)?;
        crate::pki::ensure_private_dir(&config.data_dir)?;
        let log_path = config.data_dir.join(RT_LOG_FILE);
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| err_server(format!("open {}: {e}", log_path.display())))?;
        let log_err = log
            .try_clone()
            .map_err(|e| err_server(format!("dup {}: {e}", log_path.display())))?;

        let cgroup = OwnedCgroup::create(&managed.cgroup_parent)?;
        let cleanup = |e: ServerError| {
            let _reaped = cgroup.reap(Duration::from_secs(1));
            let _rm = remove_file_if_exists(&state_file);
            e
        };
        write_state_file(&state_file, cgroup.path()).map_err(cleanup)?;
        let anchor_name = format!("rustkube-anchor-{}", std::process::id());
        let argv = anchor_argv(config, cgroup.path(), &bin_dir, &anchor_name).map_err(cleanup)?;
        let anchor = Command::new(bin_dir.join("rustkube-anchor"))
            .args(&argv)
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(log_err)
            .process_group(0)
            .spawn()
            .map_err(|e| cleanup(err_server(format!("spawn rustkube-anchor: {e}"))))?;
        Ok(Self {
            anchor,
            socket: socket.clone(),
            cgroup,
            state_file,
            rt: None,
            _run_lock: run_lock,
        })
    }

    /// The anchor's pid.
    #[must_use]
    pub fn anchor_pid(&self) -> u32 {
        self.anchor.id()
    }

    /// `rustkube-rt`'s pid as verified by [`Self::wait_ready`].
    #[must_use]
    pub fn rt_pid(&self) -> Option<i32> {
        self.rt.as_ref().map(|w| w.pid)
    }

    /// The instance-owned cgroup subtree (rt's `--cgroup-parent`).
    #[must_use]
    pub fn owned_cgroup(&self) -> &Path {
        self.cgroup.path()
    }

    fn anchor_pid_i32(&self) -> i32 {
        i32::try_from(self.anchor.id()).unwrap_or(i32::MAX)
    }

    /// Waits until OUR `rustkube-rt` serves `rt.sock`: non-blocking connects
    /// every 20 ms, `anchor.try_wait()` on every poll, and the listener's
    /// `SO_PEERCRED` must name a direct child of our anchor running as our
    /// euid (a foreign listener fails readiness immediately).
    ///
    /// # Errors
    /// [`ServerError`] when the anchor exits, a foreign process answers, or
    /// `timeout` elapses.
    pub async fn wait_ready(&mut self, timeout: Duration) -> Result<(), ServerError> {
        let deadline = Instant::now() + timeout;
        let anchor = self.anchor_pid_i32();
        let euid = rustix::process::geteuid().as_raw();
        loop {
            match self.anchor.try_wait() {
                Ok(Some(status)) => {
                    return Err(err_server(format!(
                        "rustkube-anchor exited during startup ({status}); see <data-dir>/{RT_LOG_FILE}"
                    )));
                }
                Ok(None) => {}
                Err(e) => return Err(err_server(format!("wait rustkube-anchor: {e}"))),
            }
            let last = match probe_rt_socket(&self.socket) {
                SocketProbe::Live { pid, uid } => {
                    let parent = proc_comm_ppid(pid);
                    if uid == euid && parent.as_ref().is_some_and(|(_, ppid)| *ppid == anchor) {
                        let watch = PidWatch::open(pid).map_err(|e| {
                            err_server(format!("pidfd_open rustkube-rt {pid}: {e}"))
                        })?;
                        // Re-check once the pid is pinned (no pid-reuse race).
                        if proc_comm_ppid(pid).is_some_and(|(_, ppid)| ppid == anchor) {
                            self.rt = Some(watch);
                            return Ok(());
                        }
                    }
                    return Err(err_server(format!(
                        "{} is served by pid {pid} (uid {uid}, parent {:?}), not by our rustkube-rt \
                         (a child of rustkube-anchor pid {anchor}); refusing a foreign runtime",
                        self.socket.display(),
                        parent.map(|(_, p)| p)
                    )));
                }
                SocketProbe::Busy => "listen backlog full".to_owned(),
                SocketProbe::Down(e) => e,
            };
            if Instant::now() >= deadline {
                return Err(err_server(format!(
                    "timed out after {}ms waiting for rustkube-rt at {} (last connect: {last})",
                    timeout.as_millis(),
                    self.socket.display(),
                )));
            }
            // PERF-ALLOW(fast-polling-timer): bounded startup readiness wait
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// A `pidfd` watch resolving when the anchor exits — at ANY point of
    /// startup or serving (the server then shuts down with a failure).
    ///
    /// # Errors
    /// [`ServerError`] when `pidfd_open` fails.
    pub fn exit_watch(&self) -> Result<AnchorExitWatch, ServerError> {
        PidWatch::open(self.anchor_pid_i32())
            .map(AnchorExitWatch)
            .map_err(|e| err_server(format!("pidfd_open rustkube-anchor: {e}")))
    }

    /// [`Self::shutdown_with_grace`] with [`STOP_GRACE`].
    ///
    /// # Errors
    /// See [`Self::shutdown_with_grace`].
    pub async fn shutdown(self) -> Result<String, ServerError> {
        self.shutdown_with_grace(STOP_GRACE).await
    }

    /// Stops the anchor (`SIGTERM`) and waits — within `grace` — for it AND
    /// every `rustkube-rt` it parented; stragglers get `SIGKILL` and must
    /// exit within [`KILL_CONFIRM`]. Then `cgroup.kill`s and removes the owned
    /// subtree. Returns the anchor's exit status description.
    ///
    /// # Errors
    /// [`ServerError`] when the anchor or rt cannot be confirmed dead or the
    /// owned subtree cannot be reaped (every step is still attempted).
    pub async fn shutdown_with_grace(mut self, grace: Duration) -> Result<String, ServerError> {
        let anchor = self.anchor_pid_i32();
        let mut errors: Vec<String> = Vec::new();
        // Every rt we know: the one pinned at readiness (tracked even if the
        // anchor already died and it was re-parented) plus any respawned
        // generation, discovered BEFORE the anchor goes away (afterwards it
        // is re-parented and no longer identifiable as ours).
        let mut rts: Vec<PidWatch> = self.rt.take().into_iter().collect();
        for p in rt_children_of(anchor) {
            if rts.iter().any(|w| w.pid == p) {
                continue;
            }
            if let Ok(w) = PidWatch::open(p) {
                // Re-check after pinning the pid: still our anchor's child.
                if proc_comm_ppid(p).is_some_and(|(_, ppid)| ppid == anchor) {
                    rts.push(w);
                }
            }
        }
        let deadline = tokio::time::Instant::now() + grace;

        let status = match self.anchor.try_wait() {
            Ok(Some(s)) => format!("already exited ({s})"),
            _ => {
                let watch = PidWatch::open(anchor).ok();
                if let Some(w) = &watch {
                    if let Err(e) = w.signal(Signal::TERM) {
                        errors.push(format!("SIGTERM rustkube-anchor: {e}"));
                    }
                }
                let exited = match &watch {
                    Some(w) => tokio::time::timeout_at(deadline, w.exited()).await.is_ok(),
                    None => false,
                };
                if exited {
                    self.anchor
                        .wait()
                        .map_or_else(|e| format!("wait: {e}"), |s| format!("{s}"))
                } else {
                    let _killed = self.anchor.kill();
                    let confirmed = match &watch {
                        Some(w) => w.wait(KILL_CONFIRM).await,
                        None => true,
                    };
                    if confirmed {
                        self.anchor
                            .wait()
                            .map_or_else(|e| format!("wait: {e}"), |s| format!("{s} (SIGKILL)"))
                    } else {
                        errors.push(format!(
                            "rustkube-anchor pid {anchor} still alive after SIGKILL"
                        ));
                        "unconfirmed (SIGKILL)".to_owned()
                    }
                }
            }
        };

        for rt in &rts {
            if tokio::time::timeout_at(deadline, rt.exited()).await.is_ok() {
                continue;
            }
            if let Err(e) = rt.signal(Signal::KILL) {
                errors.push(format!("SIGKILL rustkube-rt pid {}: {e}", rt.pid));
            }
            if !rt.wait(KILL_CONFIRM).await {
                errors.push(format!(
                    "rustkube-rt pid {} still alive after SIGKILL",
                    rt.pid
                ));
            }
        }

        let cgroup = self.cgroup;
        let state_file = self.state_file;
        let reaped = tokio::task::spawn_blocking(move || {
            cgroup.reap(Duration::from_secs(5))?;
            remove_file_if_exists(&state_file)
        })
        .await
        .map_err(|e| err_server(format!("cgroup reap task: {e}")))
        .and_then(|r| r);
        if let Err(e) = reaped {
            errors.push(e.to_string());
        }
        if errors.is_empty() {
            Ok(status)
        } else {
            Err(err_server(format!(
                "managed runtime shutdown (anchor {status}): {}",
                errors.join("; ")
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt_cfg(socket: &Path) -> ServerConfig {
        let mut cfg = ServerConfig::new("/var/lib/rk");
        cfg.runtime = RuntimeMode::Rt {
            socket: socket.to_path_buf(),
        };
        cfg
    }

    #[test]
    fn anchor_argv_wires_rt_flags_with_the_owned_subtree() {
        let mut cfg = rt_cfg(Path::new("/run/rk/rt.sock"));
        let owned = Path::new("/sys/fs/cgroup/rk/rk-managed-1-00");
        let argv = anchor_argv(&cfg, owned, Path::new("/opt/rk/bin"), "a1").unwrap();
        assert_eq!(
            argv,
            [
                "--socket",
                "a1",
                "--",
                "/opt/rk/bin/rustkube-rt",
                "--anchor",
                "a1",
                "--run-dir",
                "/run/rk",
                "--launch",
                "/opt/rk/bin/rustkube-launch",
                "--log-root",
                "/var/lib/rk/logs",
                "--cgroup-parent",
                "/sys/fs/cgroup/rk/rk-managed-1-00",
            ]
        );
        cfg.runtime = RuntimeMode::Rt {
            socket: PathBuf::from("/run/rk/other.sock"),
        };
        assert!(anchor_argv(&cfg, owned, Path::new("/b"), "a1").is_err());
        cfg.runtime = RuntimeMode::Rt {
            socket: PathBuf::from("rt.sock"),
        };
        assert!(anchor_argv(&cfg, owned, Path::new("/b"), "a1").is_err());
        cfg.runtime = RuntimeMode::Fake;
        assert!(anchor_argv(&cfg, owned, Path::new("/b"), "a1").is_err());
    }

    fn seqpacket_listener(path: &Path, backlog: i32) -> OwnedFd {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
        let l = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        rustix::net::bind(&l, &SocketAddrUnix::new(path).unwrap()).unwrap();
        rustix::net::listen(&l, backlog).unwrap();
        l
    }

    #[test]
    fn probe_rt_socket_requires_a_seqpacket_listener_and_reports_its_peer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rt.sock");
        assert!(matches!(probe_rt_socket(&path), SocketProbe::Down(_)));
        // A stream listener (wrong socket type) is not rt.
        let stream = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert!(matches!(probe_rt_socket(&path), SocketProbe::Down(_)));
        drop(stream);
        std::fs::remove_file(&path).unwrap();
        let _l = seqpacket_listener(&path, 4);
        let me = i32::try_from(std::process::id()).unwrap();
        assert_eq!(
            probe_rt_socket(&path),
            SocketProbe::Live {
                pid: me,
                uid: rustix::process::geteuid().as_raw()
            }
        );
    }

    /// A listener that never `accept`s, with a full backlog: the probe must
    /// return at once (never block on `connect`).
    #[test]
    fn probe_never_blocks_on_a_full_backlog() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rt.sock");
        let _l = seqpacket_listener(&path, 0);
        let mut held = Vec::new();
        let started = Instant::now();
        let mut busy = false;
        for _ in 0..64 {
            use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
            let fd = rustix::net::socket_with(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                None,
            )
            .unwrap();
            if rustix::net::connect(&fd, &SocketAddrUnix::new(&path).unwrap()).is_err() {
                busy = true;
                break;
            }
            held.push(fd);
        }
        assert!(busy, "backlog never filled");
        assert_eq!(probe_rt_socket(&path), SocketProbe::Busy);
        assert!(started.elapsed() < Duration::from_secs(2));
        // ... and the pre-spawn check treats it as a live runtime.
        assert!(check_socket_path_free(&path).is_err());
    }

    #[test]
    fn socket_path_check_refuses_live_listeners_and_non_sockets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rt.sock");
        check_socket_path_free(&path).unwrap(); // missing: fine
        std::fs::write(&path, b"not a socket").unwrap();
        let err = check_socket_path_free(&path).unwrap_err();
        assert!(err.message().contains("not a socket"), "{err}");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"not a socket",
            "never unlinked"
        );
        std::fs::remove_file(&path).unwrap();
        let l = seqpacket_listener(&path, 4);
        let err = check_socket_path_free(&path).unwrap_err();
        assert!(err.message().contains("live runtime"), "{err}");
        drop(l);
        // A stale socket (listener gone) is fine: rt replaces it.
        assert!(path.exists());
        check_socket_path_free(&path).unwrap();
    }

    #[test]
    fn prepare_run_dir_never_chmods_an_existing_directory() {
        let dir = tempfile::tempdir().unwrap();
        // An existing shared-style 0755 directory (like /run): refused, untouched.
        let shared = dir.path().join("run");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = prepare_run_dir(&shared).unwrap_err();
        assert!(err.message().contains("0755"), "{err}");
        let mode = std::fs::metadata(&shared).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o755, "existing directory must never be chmod-ed");
        // A fresh dedicated subdirectory is created 0700 (ancestors too).
        let fresh = shared.join("a/rustkube");
        assert!(prepare_run_dir(&fresh).unwrap());
        for p in [&fresh, &shared.join("a")] {
            assert_eq!(
                std::fs::metadata(p).unwrap().permissions().mode() & 0o7777,
                0o700
            );
        }
        assert_eq!(
            std::fs::metadata(&shared).unwrap().permissions().mode() & 0o7777,
            0o755,
            "parent untouched"
        );
        // Re-use of our own 0700 dir is fine.
        assert!(!prepare_run_dir(&fresh).unwrap());
        // A symlink is refused.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&fresh, &link).unwrap();
        assert!(prepare_run_dir(&link).is_err());
        assert!(prepare_run_dir(Path::new("relative/dir")).is_err());
    }

    /// The full spawn path refuses `--runtime-socket <existing 0755 dir>/rt.sock`
    /// before modifying anything.
    #[test]
    fn spawn_refuses_a_shared_socket_dir_without_chmod() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        for b in RUNTIME_BINARIES {
            std::fs::write(bin.join(b), b"").unwrap();
        }
        let shared = dir.path().join("run");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut cfg = rt_cfg(&shared.join("rt.sock"));
        cfg.data_dir = dir.path().join("data");
        let cg_parent = dir.path().join("cg");
        let managed = ManagedRuntimeConfig {
            bin_dir: Some(bin),
            cgroup_parent: cg_parent.clone(),
        };
        assert!(ManagedRuntime::spawn(&cfg, &managed).is_err());
        assert_eq!(
            std::fs::metadata(&shared).unwrap().permissions().mode() & 0o7777,
            0o755
        );
        assert!(!shared.join(RUN_LOCK_FILE).exists());
        assert!(
            !cg_parent.exists(),
            "no cgroup created before the checks pass"
        );
    }

    #[test]
    fn run_dir_lock_is_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let first = lock_run_dir(dir.path()).unwrap();
        let err = lock_run_dir(dir.path()).unwrap_err();
        assert!(
            err.message().contains("another managed rustkube runtime"),
            "{err}"
        );
        drop(first);
        lock_run_dir(dir.path()).unwrap();
    }

    /// P0: two managed runtimes under the same configured parent (plus a
    /// pre-existing sibling cgroup) each own a distinct subtree; reaping one
    /// never touches the parent, the sibling or the other instance.
    #[test]
    fn owned_cgroups_are_exclusive_and_reaping_never_touches_siblings_or_parent() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("rustkube");
        std::fs::create_dir(&parent).unwrap();
        // Stand-ins for cgroupfs interface files on the shared parent and a
        // foreign sibling (e.g. another tool's or an unmanaged rt's leaves).
        std::fs::write(parent.join("cgroup.kill"), b"").unwrap();
        let sibling = parent.join("pod-foreign/ctr-x");
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(parent.join("pod-foreign/cgroup.kill"), b"").unwrap();

        let a = OwnedCgroup::create(&parent).unwrap();
        let b = OwnedCgroup::create(&parent).unwrap();
        assert_ne!(a.path(), b.path());
        for o in [&a, &b] {
            assert_eq!(o.path().parent(), Some(parent.as_path()));
            let name = o.path().file_name().unwrap().to_str().unwrap();
            assert!(name.starts_with(&format!("{OWNED_CGROUP_PREFIX}{}-", std::process::id())));
        }
        std::fs::create_dir_all(a.path().join("pod-1/ctr-1")).unwrap();
        std::fs::create_dir_all(b.path().join("pod-2/ctr-2")).unwrap();

        a.reap(Duration::from_secs(1)).unwrap();
        assert!(!a.path().exists(), "owned subtree removed, root included");
        assert!(
            b.path().join("pod-2/ctr-2").is_dir(),
            "other instance untouched"
        );
        assert!(sibling.is_dir(), "foreign sibling untouched");
        assert!(parent.is_dir(), "shared parent kept");
        assert_eq!(
            std::fs::read(parent.join("cgroup.kill")).unwrap(),
            b"",
            "parent never killed"
        );
        assert_eq!(
            std::fs::read(parent.join("pod-foreign/cgroup.kill")).unwrap(),
            b"",
            "sibling never killed"
        );
        // Idempotent.
        a.reap(Duration::from_secs(1)).unwrap();
        b.reap(Duration::from_secs(1)).unwrap();
        assert!(sibling.is_dir());
    }

    #[test]
    fn reap_failure_is_propagated() {
        let dir = tempfile::tempdir().unwrap();
        let owned = OwnedCgroup::create(dir.path()).unwrap();
        // A regular file keeps the (plain-fs) directory non-empty.
        std::fs::write(owned.path().join("busy"), b"x").unwrap();
        let err = owned.reap(Duration::from_millis(50)).unwrap_err();
        assert!(err.message().contains("not removable"), "{err}");
        assert!(dir.path().is_dir());
    }

    #[test]
    fn recorded_cgroup_of_a_crashed_instance_is_reaped_and_foreign_paths_refused() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("cg");
        let stale = OwnedCgroup::create(&parent).unwrap();
        std::fs::create_dir_all(stale.path().join("pod-1")).unwrap();
        let state = dir.path().join(OWNED_CGROUP_STATE_FILE);
        write_state_file(&state, stale.path()).unwrap();
        reap_recorded_cgroup(&state).unwrap();
        assert!(!stale.path().exists());
        assert!(!state.exists());
        assert!(parent.is_dir());
        reap_recorded_cgroup(&state).unwrap(); // nothing recorded: no-op

        std::fs::write(&state, parent.as_os_str().as_encoded_bytes()).unwrap();
        assert!(
            reap_recorded_cgroup(&state).is_err(),
            "the shared parent is never reaped"
        );
        assert!(parent.is_dir());
    }

    #[test]
    fn proc_stat_parsing_handles_parens_in_comm() {
        let me = i32::try_from(std::process::id()).unwrap();
        let (_comm, ppid) = proc_comm_ppid(me).unwrap();
        assert_eq!(
            ppid,
            i32::try_from(std::os::unix::process::parent_id()).unwrap()
        );
        assert!(proc_comm_ppid(-1).is_none());
    }

    /// Writes fake `rustkube-anchor` / `rustkube-rt` (Python, run through an
    /// absolute-path shebang so `comm` is the script name) and an empty
    /// `rustkube-launch`. The fake rt binds `<run-dir>/rt.sock`, ignores
    /// `SIGTERM` and never exits on anchor EOF (a stalled rt). `None` when no
    /// `python3` is installed.
    pub(crate) fn fake_runtime_bins(dir: &Path) -> Option<PathBuf> {
        let py = ["/usr/bin/python3", "/usr/local/bin/python3", "/bin/python3"]
            .into_iter()
            .map(Path::new)
            .find(|p| p.is_file())?;
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let anchor = format!(
            "#!{}\nimport subprocess, sys, time\n\
             argv = sys.argv[sys.argv.index('--') + 1:]\n\
             subprocess.Popen(argv)\n\
             while True:\n    time.sleep(3600)\n",
            py.display()
        );
        let rt = format!(
            "#!{}\nimport os, signal, socket, sys\n\
             signal.signal(signal.SIGTERM, signal.SIG_IGN)\n\
             run = sys.argv[sys.argv.index('--run-dir') + 1]\n\
             path = os.path.join(run, 'rt.sock')\n\
             try:\n    os.unlink(path)\nexcept FileNotFoundError:\n    pass\n\
             s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)\n\
             s.bind(path)\ns.listen(16)\n\
             while True:\n    c, _ = s.accept()\n    c.close()\n",
            py.display()
        );
        for (name, body) in [
            ("rustkube-anchor", anchor.as_str()),
            ("rustkube-rt", rt.as_str()),
            ("rustkube-launch", ""),
        ] {
            let p = bin.join(name);
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Some(bin)
    }

    fn alive(pid: i32) -> bool {
        // A zombie (exited, not yet reaped by its new parent) counts as dead.
        std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
            s.rfind(')')
                .and_then(|i| s.get(i + 2..i + 3))
                .is_some_and(|st| st != "Z" && st != "X")
        })
    }

    /// P1-1 + P1-5: readiness is accepted only from OUR rt (a pidfd-pinned
    /// child of our anchor); a second instance on the same run dir is
    /// refused; an anchor killed mid-run fires the exit watch; shutdown then
    /// SIGKILLs the stalled (re-parented) rt within the grace and reaps ONLY
    /// the owned cgroup subtree.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn anchor_death_is_detected_and_shutdown_kills_the_stalled_rt() {
        let dir = tempfile::tempdir().unwrap();
        let Some(bin) = fake_runtime_bins(dir.path()) else {
            return;
        };
        let run = dir.path().join("run/rustkube");
        let mut cfg = rt_cfg(&run.join("rt.sock"));
        cfg.data_dir = dir.path().join("data");
        let parent = dir.path().join("cg");
        std::fs::create_dir_all(parent.join("pod-foreign")).unwrap();
        let managed = ManagedRuntimeConfig {
            bin_dir: Some(bin),
            cgroup_parent: parent.clone(),
        };
        let mut rt = ManagedRuntime::spawn(&cfg, &managed).unwrap();
        let owned = rt.owned_cgroup().to_path_buf();
        assert_eq!(owned.parent(), Some(parent.as_path()));
        assert_eq!(
            std::fs::read_to_string(run.join(OWNED_CGROUP_STATE_FILE)).unwrap(),
            owned.to_str().unwrap()
        );
        rt.wait_ready(Duration::from_secs(10)).await.unwrap();
        let rt_pid = rt.rt_pid().expect("rt verified via SO_PEERCRED");
        let anchor = i32::try_from(rt.anchor_pid()).unwrap();
        assert_eq!(
            proc_comm_ppid(rt_pid).unwrap(),
            (RT_COMM.to_owned(), anchor)
        );

        // A second managed runtime on the same run dir is refused at once.
        let err = ManagedRuntime::spawn(&cfg, &managed).unwrap_err();
        assert!(
            err.message().contains("another managed rustkube runtime"),
            "{err}"
        );

        // Kill the anchor mid-run: the watch fires.
        let watch = rt.exit_watch().unwrap();
        rustix::process::kill_process(Pid::from_raw(anchor).unwrap(), Signal::KILL).unwrap();
        tokio::time::timeout(Duration::from_secs(5), watch.exited())
            .await
            .expect("anchor exit detected");
        assert!(
            alive(rt_pid),
            "the fake rt is stalled (ignores EOF + SIGTERM)"
        );

        let started = Instant::now();
        let status = rt
            .shutdown_with_grace(Duration::from_millis(300))
            .await
            .unwrap();
        assert!(
            status.contains("already exited") || status.contains("signal"),
            "{status}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(!alive(rt_pid), "stalled rt SIGKILLed past the grace");
        assert!(!owned.exists(), "owned subtree reaped");
        assert!(parent.join("pod-foreign").is_dir(), "sibling untouched");
        assert!(!run.join(OWNED_CGROUP_STATE_FILE).exists());
        // The run dir is free again.
        drop(lock_run_dir(&run).unwrap());
    }

    /// P1-1: a listener that is NOT our anchor's child (here: this test
    /// process) fails readiness instead of being trusted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn readiness_rejects_a_foreign_listener() {
        let dir = tempfile::tempdir().unwrap();
        let Some(bin) = fake_runtime_bins(dir.path()) else {
            return;
        };
        // An anchor that never starts rt.
        std::fs::write(bin.join("rustkube-anchor"), "#!/bin/sh\nexec sleep 60\n").unwrap();
        let run = dir.path().join("run");
        let mut cfg = rt_cfg(&run.join("rt.sock"));
        cfg.data_dir = dir.path().join("data");
        let managed = ManagedRuntimeConfig {
            bin_dir: Some(bin),
            cgroup_parent: dir.path().join("cg"),
        };
        let mut rt = ManagedRuntime::spawn(&cfg, &managed).unwrap();
        // A foreign listener appears after the pre-spawn check.
        let _l = seqpacket_listener(&run.join("rt.sock"), 4);
        let err = rt.wait_ready(Duration::from_secs(5)).await.unwrap_err();
        assert!(err.message().contains("not by our rustkube-rt"), "{err}");
        rt.shutdown_with_grace(Duration::from_millis(500))
            .await
            .unwrap();
    }
}
