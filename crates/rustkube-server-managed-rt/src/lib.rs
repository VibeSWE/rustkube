//! `--spawn-runtime`: the server supervises its own `rustkube-anchor` →
//! `rustkube-rt` pair (ADR-007 zero-shim runtime) so a single command brings
//! up a complete node with **no** external container runtime.
//!
//! Lifecycle (driven by the binary around `rustkube_server_single::SingleNodeServer`):
//!
//! 1. [`ManagedRuntime::spawn`] — before anything is spawned:
//!    * the run dir (`--runtime-socket`'s parent, which `rustkube-rt` owns
//!      and keeps `0700`) is walked component by component with
//!      `openat(O_DIRECTORY | O_NOFOLLOW)` ([`prepare_run_dir`]): a missing
//!      component is created `0700` (`mkdirat`) and only THAT freshly
//!      created directory is `fchmod`ed — through its own verified fd, never
//!      a pathname. An **existing** directory is never modified: it must
//!      already be a private `0700` directory owned by the server's euid
//!      (checked with `fstat` on the pinned fd), else startup is refused (so a
//!      `--runtime-socket /run/rt.sock` can never turn `/run` into `0700`).
//!      Every later run-dir file operation goes through that pinned fd;
//!    * an exclusive, non-blocking `flock` on `<run-dir>/`[`RUN_LOCK_FILE`]
//!      is taken and held for the runtime's lifetime (a second managed
//!      runtime on the same run dir is refused immediately);
//!    * `rt.sock` is checked: ONLY a stale socket (`connect` refused with
//!      `ECONNREFUSED`) or a missing path is acceptable. A non-socket file, a
//!      live listener (any socket type: a `SOCK_STREAM` server answers a
//!      seqpacket probe with `EPROTOTYPE`), a full backlog, or any other
//!      connect failure (`EACCES`, ...) refuses startup and is never unlinked;
//!    * a recovery record of a previous (crashed) instance
//!      (`<run-dir>/`[`OWNED_CGROUP_STATE_FILE`]) is honoured ONLY when it is
//!      bound to THIS run dir — its recorded `(st_dev, st_ino)` must equal the
//!      pinned run dir's — and its cgroup is a direct
//!      [`OWNED_CGROUP_PREFIX`]`*` child of the configured `--rt-cgroup-parent`
//!      whose `(st_dev, st_ino)` still match the record. A copied run dir
//!      (own inode, same record bytes) therefore never kills the original
//!      live instance's pods: its foreign record is dropped untouched;
//!    * an **instance-owned** cgroup subtree
//!      `<--rt-cgroup-parent>/`[`OWNED_CGROUP_PREFIX`]`<pid>-<nonce>` is
//!      created (`mkdir`, never reused) and recorded (with both identities);
//!      THAT subtree is rt's `--cgroup-parent`. The configured parent is
//!      shared and is never killed or removed.
//!
//!    Then `rustkube-anchor --socket <abstract name> -- rustkube-rt --anchor
//!    <name> --run-dir <socket dir> --launch <bin>/rustkube-launch --log-root
//!    <data-dir>/logs --cgroup-parent <owned subtree>` starts as the leader
//!    of its **own process group** (`pgid == anchor pid`; a terminal `^C`
//!    reaches only the server, which then shuts down in order). Every
//!    `rustkube-rt` generation the anchor ever (re)spawns inherits that
//!    group, so it stays identifiable even after the anchor died and it was
//!    re-parented — to THIS server, which makes itself the runtime's child
//!    subreaper (`PR_SET_CHILD_SUBREAPER`) before the spawn, so an rt the
//!    anchor never reaped (the anchor dies on `SIGTERM` at once) is never left
//!    as a zombie of an unrelated PID 1 / harness subreaper that may itself be
//!    blocked waiting for this server. A supervision `pidfd` on the anchor is
//!    opened right after `spawn` and retained for the anchor's whole lifetime;
//!    the anchor is
//!    only ever *observed* through it (never reaped early), so its pid — and
//!    thus the process-group id — cannot be recycled before shutdown is done.
//! 2. [`ManagedRuntime::wait_ready`] polls with a **non-blocking**
//!    `SOCK_SEQPACKET` connect (a full listen backlog can never stall it past
//!    the timeout), checks the anchor's pidfd on every poll, and accepts
//!    readiness only from a listener whose `SO_PEERCRED` pid is a direct
//!    child of OUR anchor (our `rustkube-rt`) running as our euid.
//! 3. [`ManagedRuntime::exit_watch`] (a duplicate of the retained `pidfd`)
//!    lets the server react to an unexpected anchor exit at any point of
//!    startup or serving.
//! 4. After the kubelet has drained (and torn every pod down through rt and
//!    CNI — or offline, when rt is already gone), [`ManagedRuntime::shutdown`]
//!    pins every live member of the anchor's process group (all rt
//!    generations) plus the `SO_PEERCRED` owner of `rt.sock`, sends `SIGTERM`
//!    to the anchor, waits — re-scanning the group, never blocking — for the
//!    anchor and every member within [`STOP_GRACE`], escalates to `SIGKILL`
//!    (every pinned pidfd) past it, then — with the anchor still UNREAPED,
//!    so its pid (the pgid) cannot be recycled — repeats `kill(-pgid,
//!    SIGKILL)` — reaping every exited rt generation re-parented to us
//!    (pinned while it was the anchor's child) — until no other member, alive
//!    OR zombie, is left (bounded by
//!    [`KILL_CONFIRM`]), reaps the anchor only then, and requires ONE
//!    read-only `kill(-pgid, 0)` to report `ESRCH` (never a signal after
//!    the reap), then `cgroup.kill`s and removes the owned subtree —
//!    every destructive step relative to the subtree's pinned, `(st_dev,
//!    st_ino)`-verified fd (see [`OwnedCgroup`]), never by pathname. The
//!    recovery record is deleted ONLY when both the process exits were
//!    confirmed and the subtree was removed.
//! 5. R3 P1-3: `hybrid` socket LB pins its reverse translation under
//!    `<`[`RuntimeHost::socket_lb_pin_dir`]`>/cg-<owned subtree inode>`.
//!    Every run gets a fresh subtree, so once a subtree is confirmed retired
//!    — removed by [`ManagedRuntime::shutdown`], or reaped (or found gone)
//!    by crash recovery of the next instance — its pins are released
//!    ([`release_socket_lb_pins`]); the live subtree's pins are never
//!    touched. Repeated restarts therefore never accumulate pinned kernel
//!    objects.
//! 6. R4 P1-1: the recovery record carries the writer's OWN node pin
//!    directory ([`RecordedPinDir`]), so a restart under another
//!    `--node-name` (or pin root) still releases the crashed predecessor's
//!    `cg-<id>` pins where they really are (and checks the newly configured
//!    directory too). A recorded directory that cannot be looked up or
//!    cleaned (`EACCES`, `EPERM`, any I/O error other than "nothing there")
//!    is a failed release: the record is KEPT and the error surfaced, so a
//!    later start with the right privileges finishes the cleanup.
//! 7. R5 P1: the same strictness applies to the CONFIGURED pin directory
//!    recovery also checks (legacy v2 records, a changed node name), and
//!    the record always names the directory the `rk-proxy` loader is
//!    handed ([`RuntimeHost::socket_lb_loader_pin_dir`]) — a spawn-time
//!    `EACCES` never turns it into "unreachable", so pins created after
//!    access is restored are still released by shutdown or recovery.

#![cfg(unix)]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, Signal};

use rustkube_server_base::error::{ErrorCode, ErrorKind, ServerError, err_config, err_server};
use rustkube_server_base::runtime::{ManagedRuntime as ManagedRuntimeConfig, RuntimeMode};

/// What the managed runtime needs from the server's configuration
/// (`rustkube_server_single::ServerConfig` implements it). A trait object
/// rather than the config type itself keeps this crate independent of
/// `rk-apiserver`, so it compiles in parallel with it.
pub trait RuntimeHost {
    /// `--data-dir`.
    fn data_dir(&self) -> &Path;
    /// Effective CRI pod-log root (`--log-root`, defaulting to
    /// `<data-dir>/logs`), propagated to `rustkube-rt --log-root` so runtime
    /// confinement stays aligned with the kubelet.
    fn log_root(&self) -> PathBuf;
    /// The configured container runtime.
    fn runtime(&self) -> &RuntimeMode;
    /// The node's socket-LB pin directory under the proxy's BPF pin root
    /// (`None` when the node name does not map to one).
    fn socket_lb_pin_dir(&self) -> Option<PathBuf>;
    /// [`Self::socket_lb_pin_dir`] when the proxy's socket-LB loader actually
    /// pins there (hybrid proxy mode with the `rustkube-rt` runtime), else `None`.
    fn socket_lb_loader_pin_dir(&self) -> Option<PathBuf>;
}

/// `SIGTERM` → `SIGKILL` escalation delay for the anchor and rt.
pub const STOP_GRACE: Duration = Duration::from_secs(10);
/// How long a `SIGKILL`ed anchor / rt may take to be confirmed dead.
pub const KILL_CONFIRM: Duration = Duration::from_secs(5);
// F-181: STOP_GRACE + KILL_CONFIRM (plus the HA step-down) must fit
// rk_kubelet::logind::RUNTIME_STOP_ALLOWANCE; the const assert lives next to
// HA_STEP_DOWN_TIMEOUT in rustkube_server_single::server.
/// Default wait for `rt.sock` to accept connections.
pub const READY_TIMEOUT: Duration = Duration::from_secs(15);
/// Supervisor log file under the data dir.
pub const RT_LOG_FILE: &str = "rustkube-rt.log";
/// Exclusive run-dir lock, held for the managed runtime's lifetime.
pub const RUN_LOCK_FILE: &str = ".rustkube-managed.lock";
/// Recovery record of the owned cgroup subtree (crash recovery of the next
/// instance of the SAME run dir; see [`RecoveryRecord`]).
pub const OWNED_CGROUP_STATE_FILE: &str = ".rustkube-managed.cgroup";
/// Temporary name of a recovery record being written (renamed into place).
const OWNED_CGROUP_STATE_TMP: &str = ".rustkube-managed.cgroup.tmp";
/// Name prefix of an instance-owned cgroup subtree.
pub const OWNED_CGROUP_PREFIX: &str = "rk-managed-";
/// Process name (`comm`) of the runtime the anchor supervises.
const RT_COMM: &str = "rustkube-rt";
/// Process name (`comm`) of the anchor.
const ANCHOR_COMM: &str = "rustkube-anchor";
/// Identity of the RUNNING anchor of this run dir's managed runtime
/// ([`AnchorRecord`]), written beside the recovery record once the anchor
/// is pidfd-pinned: what lets the next server instance ADOPT the runtime
/// (and its pods) after a stop, a crash or a binary upgrade. A separate
/// file, so the v3 recovery record an older server reads is unchanged.
pub const ANCHOR_STATE_FILE: &str = ".rustkube-managed.anchor";
/// Temporary name of an anchor record being written (renamed into place).
const ANCHOR_STATE_TMP: &str = ".rustkube-managed.anchor.tmp";
/// Header line of an [`AnchorRecord`].
const ANCHOR_MAGIC: &str = "rk-managed-anchor v1";
/// The kernel's per-boot id (a recorded `starttime` is only meaningful
/// within one boot).
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
/// First line of a [`RecoveryRecord`] (R4 P1-1: v3 adds the writer's
/// socket-LB pin directory).
const RECORD_MAGIC: &str = "rk-managed-cgroup v3";
/// First line of a legacy record written before the pin directory was
/// recorded ([`RecordedPinDir::Legacy`]).
const RECORD_MAGIC_V2: &str = "rk-managed-cgroup v2";
/// R6 P1: the v3 `socket_lb_pin_dir=` value of a
/// [`RecordedPinDir::Unreachable`] record. Never a real pin directory (those
/// are absolute paths, which [`RecoveryRecord::encode`] enforces), and
/// distinct from the EMPTY value R5 wrote for a spawn-time lookup error,
/// which therefore decodes as [`RecordedPinDir::Legacy`].
const RECORD_NO_PIN_DIR: &str = "none";
/// Upper bound on a recovery record's size.
const RECORD_MAX: u64 = 8 * 1024;

/// Binaries the managed runtime needs next to each other.
pub const RUNTIME_BINARIES: [&str; 3] = ["rustkube-anchor", "rustkube-rt", "rustkube-launch"];

/// Hidden multicall subcommand that runs `rustkube-rt` (`rustkube __rt …`).
pub const RT_SUBCOMMAND: &str = "__rt";

/// What every multicall role boundary executes (F-109): the CALLER's own
/// executable inode. The server spawns the anchor through it, the anchor
/// respawns rt through it, and rt starts `rustkube-launch` through it, so a
/// package replacement at the installed path between generations can never
/// start a different build under a running server or anchor. The recorded
/// [`RuntimeExe::SelfExe`] path is only for the existence check and messages.
pub const SELF_EXE_PROC: &str = "/proc/self/exe";

/// Set by the multicall `rustkube` binary ([`use_self_exe_runtime`]).
static SELF_EXE_RUNTIME: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Called by the multicall `rustkube` binary before it runs the server:
/// unless `--runtime-bin-dir` is given, `--spawn-runtime` then runs the
/// anchor, rt and launch roles from this same executable (argv\[0\]
/// `rustkube-anchor`, `rustkube __rt …`, argv\[0\] `rustkube-launch`), each
/// started through [`SELF_EXE_PROC`] so it is the very inode already running,
/// instead of sibling binaries, so one file is the whole node. `exe` (the
/// installed path) is checked to exist and named in messages.
pub fn use_self_exe_runtime(exe: PathBuf) {
    let _first = SELF_EXE_RUNTIME.set(exe);
}

/// Where the managed runtime's executables come from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimeExe {
    /// Separate `rustkube-anchor` / `rustkube-rt` / `rustkube-launch` files in a directory.
    Siblings(PathBuf),
    /// The multicall `rustkube` executable plays every role.
    SelfExe(PathBuf),
}

impl RuntimeExe {
    /// The rt program and its leading arguments (anchor execs these, then rt's flags).
    fn rt_argv_prefix(&self) -> Vec<String> {
        let disp = |p: &Path| p.to_string_lossy().into_owned();
        match self {
            Self::Siblings(dir) => vec![disp(&dir.join("rustkube-rt"))],
            // The anchor execs this: its own (= the server's) inode.
            Self::SelfExe(_) => vec![SELF_EXE_PROC.to_owned(), RT_SUBCOMMAND.to_owned()],
        }
    }

    /// What rt passes as `--launch` (rt runs it with argv\[0\] `rustkube-launch`).
    ///
    /// Under [`Self::SelfExe`], prefers a sibling regular executable named
    /// `rustkube-launch` alongside the multicall executable (provided it is
    /// not a symlink or hardlink to the multicall binary / `/proc/self/exe`)
    /// so `shareProcessNamespace: true` pods' resident `pidns-init` uses the
    /// tiny standalone launcher instead of mapping the full server binary;
    /// falls back seamlessly to [`SELF_EXE_PROC`] when only the single
    /// multicall binary is installed.
    fn launch_bin(&self) -> PathBuf {
        match self {
            Self::Siblings(dir) => dir.join("rustkube-launch"),
            // Prefer standalone sibling `rustkube-launch` when installed; else
            // fall back to rt's own (= the anchor's = the server's) inode.
            Self::SelfExe(exe) => {
                standalone_sibling_launch(exe).unwrap_or_else(|| PathBuf::from(SELF_EXE_PROC))
            }
        }
    }

    /// A [`Command`] that starts `rustkube-anchor`.
    fn anchor_command(&self) -> Command {
        match self {
            Self::Siblings(dir) => Command::new(dir.join("rustkube-anchor")),
            Self::SelfExe(_) => {
                // The server's own inode, never a fresh lookup of the installed path.
                let mut cmd = Command::new(SELF_EXE_PROC);
                cmd.arg0("rustkube-anchor");
                cmd
            }
        }
    }

    /// Fails when an executable this mode needs is missing.
    fn check(&self) -> Result<(), ServerError> {
        let missing: Vec<PathBuf> = match self {
            Self::Siblings(dir) => RUNTIME_BINARIES
                .iter()
                .map(|b| dir.join(b))
                .filter(|p| !p.is_file())
                .collect(),
            Self::SelfExe(exe) => Some(exe.clone())
                .filter(|p| !p.is_file())
                .into_iter()
                .collect(),
        };
        match missing.first() {
            None => Ok(()),
            Some(p) => Err(err_config(format!(
                "--spawn-runtime: {} not found (run `rustkube server`, which includes the runtime, keep rustkube-anchor/-rt/-launch next to rustkube-server-single, or pass --runtime-bin-dir)",
                p.display()
            ))),
        }
    }
}

/// Returns `<dir>/rustkube-launch` alongside `exe` when it is a standalone
/// regular executable file (never a symlink and never a hardlink to `exe` or
/// [`SELF_EXE_PROC`]).
fn standalone_sibling_launch(exe: &Path) -> Option<PathBuf> {
    let candidate = exe.parent()?.join("rustkube-launch");
    let lmeta = std::fs::symlink_metadata(&candidate).ok()?;
    if !lmeta.file_type().is_file() {
        return None;
    }
    if (lmeta.permissions().mode() & 0o111) == 0 {
        return None;
    }
    let cand_id = (lmeta.dev(), lmeta.ino());
    if let Ok(exe_meta) = std::fs::metadata(exe) {
        if (exe_meta.dev(), exe_meta.ino()) == cand_id {
            return None;
        }
    }
    if let Ok(self_meta) = std::fs::metadata(SELF_EXE_PROC) {
        if (self_meta.dev(), self_meta.ino()) == cand_id {
            return None;
        }
    }
    Some(candidate)
}

/// A running, server-owned `rustkube-anchor` (+ its `rustkube-rt`), either
/// spawned by this server or adopted from a previous instance of the same
/// run dir. It outlives the server: [`Self::detach`] lets it (and every
/// pod) keep running for the next start to adopt; [`Self::shutdown`] stops
/// it for good.
#[derive(Debug)]
pub struct ManagedRuntime {
    /// [`AnchorProc::Spawned`]: reaped ONLY once its process group was
    /// drained (see [`stop_group_then_reap`]): until then the exited anchor
    /// stays a zombie, which keeps its pid — the process-group id of every
    /// rt generation — from being recycled, so `kill(-pgid, SIGKILL)` can
    /// never hit a foreign group. [`AnchorProc::Adopted`]: never reaped,
    /// never `kill(-pgid)`; stopped through pidfds only
    /// ([`kill_adopted_group`]).
    anchor: AnchorProc,
    /// Supervision `pidfd` of the anchor, opened right after `spawn` (or
    /// before its identity was verified, for an adopted one) and retained
    /// for its whole lifetime (never re-opened).
    anchor_fd: PidWatch,
    socket: PathBuf,
    cgroup: OwnedCgroup,
    /// The pinned run dir (every record operation goes through its fd).
    run_dir: RunDir,
    /// `rustkube-rt` verified through `SO_PEERCRED` at readiness, pinned by
    /// a `pidfd` (still trackable after the anchor died and rt was
    /// re-parented).
    rt: Option<PidWatch>,
    /// Exclusive `flock` on `<run-dir>/`[`RUN_LOCK_FILE`] (released on drop).
    _run_lock: File,
    /// The procfs the shutdown's process-group scan reads (`/proc`; tests
    /// substitute one that hides a member to exercise the final
    /// `kill(-pgid, 0)` probe).
    proc_root: PathBuf,
    /// R3 P1-3 / R4 P1-1: the node's socket-LB pin directory as recorded
    /// ([`RecordedPinDir::Dir`] of [`RuntimeHost::socket_lb_pin_dir`]); the
    /// owned subtree's `cg-<ino>` pins are released once shutdown removed
    /// the subtree. `None` when this instance can never pin anything.
    socket_lb_pin_dir: Option<PathBuf>,
    /// What crash recovery of a predecessor did at spawn (`None`: no
    /// record was found).
    recovery: Option<String>,
    /// [`CpuController::WarnIfUnavailable`]: why `cpu` is unavailable.
    cpu_warning: Option<ServerError>,
}

/// What [`ManagedRuntime::spawn_with`] does when the cgroup v2 `cpu`
/// controller cannot be handed down to the runtime
/// ([`delegate_cpu_controller`]).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CpuController {
    /// Refuse to start ([`ErrorCode::CgroupCpuUnavailable`]): every pod with
    /// a CPU request or limit would fail while the node looks healthy.
    #[default]
    Require,
    /// Start anyway and report it once ([`ManagedRuntime::cpu_warning`]);
    /// `--no-preflight`.
    WarnIfUnavailable,
}

/// Hands the `cpu` controller down to `--rt-cgroup-parent`'s children —
/// enabling it in that directory's parent first when the parent does not
/// offer it (see [`rustkube_rt::cgroup::delegate_cpu`]) — and verifies it
/// is in `<parent>/cgroup.subtree_control`. `cpuset` and `io` follow when the
/// kernel offers them ([`rustkube_rt::cgroup::delegate_optional`]). A `parent`
/// outside cgroupfs (tests) is left alone.
///
/// # Errors
/// [`ErrorCode::CgroupCpuUnavailable`] naming the blocking file and errno.
pub fn delegate_cpu_controller(parent: &Path) -> Result<(), ServerError> {
    delegate_cpu_controller_with(&rustkube_rt::cgroup::CgroupFs, parent)
}

#[doc(hidden)]
pub fn delegate_cpu_controller_with(
    fs: &impl rustkube_rt::cgroup::ControlFiles,
    parent: &Path,
) -> Result<(), ServerError> {
    rustkube_rt::cgroup::delegate_optional(fs, parent);
    rustkube_rt::cgroup::delegate_cpu(fs, parent)
        .map(drop)
        .map_err(|b| {
            ServerError::new(
                ErrorKind::Server,
                format!(
                    "cannot enable the cgroup v2 cpu controller for --rt-cgroup-parent {}: {b}",
                    parent.display()
                ),
            )
            .with_code(ErrorCode::CgroupCpuUnavailable)
        })
}

/// An ADOPTED runtime (started by a previous instance, possibly one without
/// [`delegate_cpu_controller`]) whose owned subtree does not hand `cpu` to
/// its pods: CPU-limited pods fail until the runtime is restarted. Never
/// fatal — adoption must not disturb the running pods.
#[doc(hidden)]
pub fn adopted_cpu_warning(
    fs: &impl rustkube_rt::cgroup::ControlFiles,
    owned: &Path,
) -> Option<ServerError> {
    let enabled = fs.read(owned, rustkube_rt::cgroup::SUBTREE_CONTROL).ok()?;
    if rustkube_rt::cgroup::has_controller(&enabled, "cpu") {
        return None;
    }
    Some(
        ServerError::new(
            ErrorKind::Server,
            format!(
                "the adopted runtime's cgroup {} does not hand the cpu controller to its pods \
                 (cgroup.subtree_control \"{}\"); pods with a CPU request or limit fail until \
                 the runtime restarts: stop the server with --stop-runtime-on-exit, then start it \
                 again",
                owned.display(),
                enabled.trim()
            ),
        )
        .with_code(ErrorCode::CgroupCpuUnavailable),
    )
}

/// R3 P1-3 / R4 P1-1: releases the socket-LB bpffs pins (`rk_sk_revnat`
/// and the reverse `getpeername{4,6}` links) of the owned cgroup subtree
/// with inode `cgroup_ino`, which the caller **confirmed retired**
/// (removed), from the RECORDED node pin directory `pin_dir`. Returns
/// whether anything was pinned for it.
///
/// Only a genuine "nothing there" — `pin_dir` (or a component of it) does
/// not exist (`ENOENT`), is not a directory (`ENOTDIR`), or has no
/// `cg-<ino>` entry — counts as nothing to release.
///
/// # Errors
/// [`ServerError`] (the caller then KEEPS the recovery record) when
/// `pin_dir` cannot be looked up (`EACCES`, `EPERM`, any other I/O error),
/// or a pin or the `cg-<ino>` directory cannot be read or removed.
pub fn release_socket_lb_pins(pin_dir: &Path, cgroup_ino: u64) -> Result<bool, ServerError> {
    match std::fs::symlink_metadata(pin_dir) {
        Ok(meta) if meta.is_file() => return Ok(false),
        Ok(_) => {}
        Err(e) if nothing_there(&e) => return Ok(false),
        Err(e) => {
            return Err(err_server(format!(
                "release socket-LB pins {} of retired cgroup: look up {}: {e}",
                rk_proxy::rk_proxy_ebpf::cgroup_pin_dir(pin_dir, cgroup_ino).display(),
                pin_dir.display()
            )));
        }
    }
    rk_proxy::rk_proxy_ebpf::cleanup_retired_cgroup_pins(pin_dir, cgroup_ino).map_err(|e| {
        err_server(format!(
            "release socket-LB pins {} of retired cgroup: {e}",
            rk_proxy::rk_proxy_ebpf::cgroup_pin_dir(pin_dir, cgroup_ino).display()
        ))
    })
}

/// `true` for a lookup error that proves nothing exists at the path
/// (`ENOENT` / `ENOTDIR`); permission and every other I/O error is NOT.
fn nothing_there(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

/// Where a recovery record's writer could have pinned its socket-LB state
/// (R4 P1-1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecordedPinDir {
    /// A legacy `rk-managed-cgroup v2` record, or an R5 v3 record with an
    /// EMPTY `socket_lb_pin_dir=` (R5 wrote that for a spawn-time lookup
    /// error, so its loader may still have pinned in the configured
    /// directory — R6 P1): the writer's pin directory is unknown (recovery
    /// falls back to the configured one).
    Legacy,
    /// The writer's `rk-proxy` loader was never handed a pin directory
    /// ([`RuntimeHost::socket_lb_loader_pin_dir`] is `None`: proxy
    /// disabled, nftables-only mode, or a node name without bpffs-safe
    /// encoding), so nothing it ran can have pinned anywhere. Never
    /// recorded because of a lookup error (R5 P1). Encoded as
    /// `socket_lb_pin_dir=`[`RECORD_NO_PIN_DIR`] (R6 P1).
    Unreachable,
    /// The writer's node pin directory
    /// ([`RuntimeHost::socket_lb_pin_dir`]: `<pin root>/<encoded node>`).
    Dir(PathBuf),
}

impl RecordedPinDir {
    /// What an instance whose loader is handed `loader_pin_dir`
    /// ([`RuntimeHost::socket_lb_loader_pin_dir`]) records: that exact
    /// [`Self::Dir`] whenever there is one — R5 P1: NEVER downgraded to
    /// [`Self::Unreachable`] by a spawn-time lookup (`EACCES`, `ENOTDIR`,
    /// ...), because access may be restored before the loader runs, and
    /// shutdown / the next start's recovery must then find its pins.
    #[must_use]
    pub fn for_loader(loader_pin_dir: Option<PathBuf>) -> Self {
        loader_pin_dir.map_or(Self::Unreachable, Self::Dir)
    }

    /// The recorded directory, if any.
    #[must_use]
    pub fn dir(&self) -> Option<&Path> {
        match self {
            Self::Dir(d) => Some(d),
            Self::Legacy | Self::Unreachable => None,
        }
    }
}

/// R4 P1-1: releases the pins of the retired recorded cgroup `cgroup_ino`
/// wherever its writer could have put them: the RECORDED node pin directory
/// and — when it differs (a changed `--node-name` or pin root, or a legacy
/// v2 record that names none) — the CONFIGURED one. Both are released
/// strictly ([`release_socket_lb_pins`]): R5 P1, a configured directory
/// whose lookup fails with anything but "nothing there" (`EACCES`, `EPERM`,
/// `ELOOP`, ...) is a failed release too, never skipped. A v3
/// [`RecordedPinDir::Unreachable`] record proves its writer's loader was
/// never handed any pin directory, so there is nothing to look up for it.
/// Returns every released `cg-<ino>` directory.
///
/// # Errors
/// Every failed release (the caller keeps the recovery record).
fn release_retired_pins(
    recorded: &RecordedPinDir,
    configured: Option<&Path>,
    cgroup_ino: u64,
) -> Result<Vec<PathBuf>, ServerError> {
    let mut released = Vec::new();
    let mut errors = Vec::new();
    let recorded_dir = recorded.dir();
    if let Some(dir) = recorded_dir {
        match release_socket_lb_pins(dir, cgroup_ino) {
            Ok(true) => released.push(rk_proxy::rk_proxy_ebpf::cgroup_pin_dir(dir, cgroup_ino)),
            Ok(false) => {}
            Err(e) => errors.push(e.to_string()),
        }
    }
    let configured = match recorded {
        RecordedPinDir::Unreachable => None,
        RecordedPinDir::Legacy | RecordedPinDir::Dir(_) => {
            configured.filter(|c| Some(*c) != recorded_dir)
        }
    };
    if let Some(dir) = configured {
        match release_socket_lb_pins(dir, cgroup_ino) {
            Ok(true) => released.push(rk_proxy::rk_proxy_ebpf::cgroup_pin_dir(dir, cgroup_ino)),
            Ok(false) => {}
            Err(e) => errors.push(e.to_string()),
        }
    }
    if errors.is_empty() {
        Ok(released)
    } else {
        Err(err_server(format!(
            "{}; recovery record kept so a later start (with the required privileges) \
             finishes the cleanup",
            errors.join("; ")
        )))
    }
}

/// `--runtime-bin-dir` when given, else the multicall executable when set
/// ([`use_self_exe_runtime`]), else this executable's directory.
fn resolve_runtime_exe(cfg: &ManagedRuntimeConfig) -> Result<RuntimeExe, ServerError> {
    if cfg.bin_dir.is_none() {
        if let Some(exe) = SELF_EXE_RUNTIME.get() {
            return Ok(RuntimeExe::SelfExe(exe.clone()));
        }
    }
    resolve_bin_dir(cfg).map(RuntimeExe::Siblings)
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
    config: &dyn RuntimeHost,
    cgroup_parent: &Path,
    bin_dir: &Path,
    anchor_name: &str,
) -> Result<Vec<String>, ServerError> {
    anchor_argv_for(
        config,
        cgroup_parent,
        &RuntimeExe::Siblings(bin_dir.to_path_buf()),
        anchor_name,
    )
}

/// [`anchor_argv`] for any [`RuntimeExe`].
///
/// # Errors
/// As [`anchor_argv`].
pub fn anchor_argv_for(
    config: &dyn RuntimeHost,
    cgroup_parent: &Path,
    exe: &RuntimeExe,
    anchor_name: &str,
) -> Result<Vec<String>, ServerError> {
    let run_dir = rt_run_dir(config)?;
    let disp = |p: &Path| p.to_string_lossy().into_owned();
    let mut argv: Vec<String> = vec!["--socket".into(), anchor_name.into(), "--".into()];
    argv.extend(exe.rt_argv_prefix());
    argv.extend([
        "--anchor".into(),
        anchor_name.into(),
        "--run-dir".into(),
        disp(run_dir),
        "--launch".into(),
        disp(&exe.launch_bin()),
        "--log-root".into(),
        disp(&config.log_root()),
        // The kubelet's pod-volumes directory (`<data-dir>/kubelet/pods`, see
        // `kubelet_config`): the only tree `rustkube-rt` opens path-based bind
        // mounts from. Kubelet-authorized `hostPath` volumes arrive as pinned
        // `SCM_RIGHTS` fds (`MountSpec::source_fd = true`), never by pathname.
        "--volume-root".into(),
        disp(&config.data_dir().join("kubelet").join("pods")),
        "--cgroup-parent".into(),
        disp(cgroup_parent),
    ]);
    Ok(argv)
}

fn rt_run_dir(config: &dyn RuntimeHost) -> Result<&Path, ServerError> {
    let RuntimeMode::Rt { socket } = config.runtime() else {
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

/// A verified private run dir, pinned by an `O_DIRECTORY | O_NOFOLLOW` fd
/// (see [`prepare_run_dir`]).
#[derive(Debug)]
pub struct RunDir {
    fd: OwnedFd,
    path: PathBuf,
    created: bool,
    dev: u64,
    ino: u64,
}

impl RunDir {
    /// Whether the final component was created by [`prepare_run_dir`].
    #[must_use]
    pub fn created(&self) -> bool {
        self.created
    }

    /// `(st_dev, st_ino)` of the pinned directory.
    #[must_use]
    pub fn identity(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }

    /// The path the directory was opened at.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn open_file(&self, name: &str, flags: OFlags, mode: u32) -> Result<File, Errno> {
        rustix::fs::openat(
            &self.fd,
            name,
            flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(mode),
        )
        .map(File::from)
    }

    fn unlink(&self, name: &str) -> Result<(), ServerError> {
        match rustix::fs::unlinkat(&self.fd, name, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(err_server(format!(
                "remove {}: {e}",
                self.path.join(name).display()
            ))),
        }
    }
}

fn dir_open_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// Makes `dir` usable as rt's private run dir WITHOUT ever changing the
/// permissions of a directory that already exists, and pins it.
///
/// The path is walked from `/` one component at a time with
/// `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` relative to the previous
/// component's fd (no pathname is ever re-resolved, so replacing a writable
/// ancestor or entry mid-walk cannot redirect it):
///
/// * a missing component is created with `mkdirat(0700)`, re-opened
///   `O_NOFOLLOW`, verified with `fstat` (a directory owned by our euid) and
///   only then `fchmod(fd, 0700)`ed to undo the umask — THAT fd, never a
///   pathname, and never a directory that already existed;
/// * a pre-existing *ancestor* that is a symlink (e.g. `/var/run -> /run`)
///   is followed once; the final component must be a real directory;
/// * the final directory must be owned by the effective uid with mode
///   exactly `0700` (`fstat` on the pinned fd) — `rustkube-rt` keeps its run
///   dir `0700`, so anything else (e.g. a shared `/run`, `0755`) is refused
///   here, before anything was modified.
///
/// # Errors
/// [`ServerError`] on an insecure / foreign existing directory or an I/O
/// failure.
pub fn prepare_run_dir(dir: &Path) -> Result<RunDir, ServerError> {
    if !dir.is_absolute() || dir.components().any(|c| c == Component::ParentDir) {
        return Err(err_config(format!(
            "--spawn-runtime: run dir {} must be an absolute path without `..`",
            dir.display()
        )));
    }
    let names: Vec<&OsStr> = dir
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n),
            _ => None,
        })
        .collect();
    if names.is_empty() {
        return Err(err_config("--spawn-runtime: the run dir cannot be `/`"));
    }
    let euid = rustix::process::geteuid().as_raw();
    let io_err =
        |what: &str, p: &Path, e: Errno| err_server(format!("{what} {}: {e}", p.display()));
    let mut cur = rustix::fs::open(
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| io_err("open", Path::new("/"), e))?;
    let mut cur_path = PathBuf::from("/");
    let mut created = false;
    let last = names.len() - 1;
    for (i, name) in names.iter().enumerate() {
        cur_path.push(name);
        let is_last = i == last;
        let mut made = false;
        let next = match rustix::fs::openat(&cur, *name, dir_open_flags(), Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => {
                match rustix::fs::mkdirat(&cur, *name, Mode::from_raw_mode(0o700)) {
                    Ok(()) => made = true,
                    Err(Errno::EXIST) => {} // raced: someone else's, never chmod-ed
                    Err(e) => return Err(io_err("create", &cur_path, e)),
                }
                rustix::fs::openat(&cur, *name, dir_open_flags(), Mode::empty())
                    .map_err(|e| io_err("open", &cur_path, e))?
            }
            Err(Errno::LOOP | Errno::NOTDIR) if !is_last => {
                // A pre-existing symlinked ancestor: followed once, then pinned.
                rustix::fs::openat(
                    &cur,
                    *name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| io_err("open", &cur_path, e))?
            }
            Err(Errno::LOOP | Errno::NOTDIR) => {
                return Err(err_config(format!(
                    "--spawn-runtime: run dir {} is not a real directory (symlink or file)",
                    dir.display()
                )));
            }
            Err(e) => return Err(io_err("open", &cur_path, e)),
        };
        if made {
            let st = rustix::fs::fstat(&next).map_err(|e| io_err("fstat", &cur_path, e))?;
            // `mkdirat(0700)` never grants group/other bits whatever the
            // umask: a directory showing ANY of them is not the one we just
            // created (swapped in between `mkdirat` and `openat`) — refused
            // without ever being `fchmod`ed.
            if FileType::from_raw_mode(st.st_mode) != FileType::Directory
                || st.st_uid != euid
                || st.st_mode & 0o077 != 0
            {
                return Err(err_server(format!(
                    "{} changed under us right after mkdir (not our directory); refusing",
                    cur_path.display()
                )));
            }
            // Freshly created by THIS call and verified through its own fd;
            // only restores owner bits an unusual umask stripped.
            if st.st_mode & 0o700 != 0o700 {
                rustix::fs::fchmod(&next, Mode::from_raw_mode(0o700))
                    .map_err(|e| io_err("fchmod 0700 (created)", &cur_path, e))?;
            }
            created = is_last;
        }
        cur = next;
    }
    let st = rustix::fs::fstat(&cur).map_err(|e| io_err("fstat run dir", dir, e))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(err_config(format!(
            "--spawn-runtime: run dir {} is not a real directory",
            dir.display()
        )));
    }
    if st.st_uid != euid {
        return Err(err_config(format!(
            "--spawn-runtime: run dir {} is owned by uid {} (not this server's euid {euid}); \
             point --runtime-socket into a dedicated directory",
            dir.display(),
            st.st_uid
        )));
    }
    let mode = st.st_mode & 0o7777;
    if mode != 0o700 {
        return Err(err_config(format!(
            "--spawn-runtime: run dir {} has mode {mode:04o}; rustkube-rt keeps its run dir 0700 \
             and the server never chmods an existing (possibly shared) directory — point \
             --runtime-socket into a dedicated directory (created 0700 when missing) or chmod it yourself",
            dir.display()
        )));
    }
    Ok(RunDir {
        fd: cur,
        path: dir.to_path_buf(),
        created,
        dev: st.st_dev,
        ino: st.st_ino,
    })
}

/// Takes the exclusive, non-blocking run-dir lock (opened through the
/// pinned run-dir fd).
fn lock_run_dir(run: &RunDir) -> Result<File, ServerError> {
    let path = run.path.join(RUN_LOCK_FILE);
    let f = run
        .open_file(RUN_LOCK_FILE, OFlags::RDWR | OFlags::CREATE, 0o600)
        .map_err(|e| err_server(format!("open {}: {e}", path.display())))?;
    match rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(f),
        Err(Errno::WOULDBLOCK) => Err(err_server(format!(
            "another managed rustkube runtime owns {} (lock {} is held); refusing to start",
            run.path.display(),
            path.display()
        ))),
        Err(e) => Err(err_server(format!("flock {}: {e}", path.display()))),
    }
}

/// What a non-blocking `SOCK_SEQPACKET` connect to the socket path found.
#[derive(Debug, Eq, PartialEq)]
enum SocketProbe {
    /// Connected: a live listener; carries its `SO_PEERCRED` (pid, uid).
    Live { pid: i32, uid: u32 },
    /// A live listener whose backlog is full (`EAGAIN` / `EINPROGRESS`).
    Busy,
    /// `ECONNREFUSED`: a socket inode nobody listens on — the ONLY state
    /// that may be replaced.
    Stale,
    /// `ENOENT`: nothing at the path.
    Missing,
    /// `EPROTOTYPE`: a LIVE listener of another socket type (e.g. a
    /// `SOCK_STREAM` server). Never replaced.
    WrongType,
    /// Any other failure (`EACCES`, ...): unusable / foreign. Never replaced.
    Unusable(String),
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
        Err(e) => return SocketProbe::Unusable(format!("socket: {e}")),
    };
    let addr = match SocketAddrUnix::new(path) {
        Ok(a) => a,
        Err(e) => return SocketProbe::Unusable(format!("address: {e}")),
    };
    match rustix::net::connect(&fd, &addr) {
        Ok(()) => match rustix::net::sockopt::socket_peercred(&fd) {
            Ok(c) => SocketProbe::Live {
                pid: c.pid.as_raw_nonzero().get(),
                uid: c.uid.as_raw(),
            },
            Err(e) => SocketProbe::Unusable(format!("SO_PEERCRED: {e}")),
        },
        Err(Errno::AGAIN | Errno::INPROGRESS) => SocketProbe::Busy,
        Err(Errno::CONNREFUSED) => SocketProbe::Stale,
        Err(Errno::NOENT) => SocketProbe::Missing,
        Err(Errno::PROTOTYPE) => SocketProbe::WrongType,
        Err(e) => SocketProbe::Unusable(e.to_string()),
    }
}

/// Refuses to start over anything but a missing path or a stale socket
/// (`ECONNREFUSED`): never unlinks or displaces a live listener of ANY
/// socket type, a socket it cannot probe, or a non-socket file.
fn check_socket_path_free(socket: &Path) -> Result<(), ServerError> {
    use std::os::unix::fs::FileTypeExt as _;
    match std::fs::symlink_metadata(socket) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(err_server(format!("stat {}: {e}", socket.display()))),
        Ok(m) if !m.file_type().is_socket() => Err(err_config(format!(
            "--spawn-runtime: {} exists and is not a socket; refusing to replace it",
            socket.display()
        ))),
        Ok(_) => match probe_rt_socket(socket) {
            SocketProbe::Stale | SocketProbe::Missing => Ok(()),
            SocketProbe::Live { pid, .. } => Err(err_server(format!(
                "--spawn-runtime: a live runtime (pid {pid}) already serves {}; refusing to displace it",
                socket.display()
            ))),
            SocketProbe::Busy => Err(err_server(format!(
                "--spawn-runtime: a live runtime already serves {} (backlog full); refusing to displace it",
                socket.display()
            ))),
            SocketProbe::WrongType => Err(err_server(format!(
                "--spawn-runtime: {} is served by a live listener of another socket type; \
                 refusing to displace it",
                socket.display()
            ))),
            SocketProbe::Unusable(e) => Err(err_server(format!(
                "--spawn-runtime: {} is not a stale socket ({e}); refusing to replace it",
                socket.display()
            ))),
        },
    }
}

/// The fields of `/proc/<pid>/stat` the supervisor needs.
#[derive(Clone, Debug, Eq, PartialEq)]
struct ProcStat {
    /// `comm` (lossily decoded; diagnostics and tests only — the kernel
    /// allows ANY bytes but `/` and NUL in it).
    comm: String,
    /// The single-byte state field (`R`, `S`, `Z`, ...).
    state: u8,
    ppid: i32,
    pgrp: i32,
    /// `starttime` (field 22, clock ticks since boot): with the boot id it
    /// identifies ONE process across pid reuse. `None` on a truncated line.
    start: Option<u64>,
}

impl ProcStat {
    /// Exited (zombie / dead): no longer a live process.
    fn is_dead(&self) -> bool {
        matches!(self.state, b'Z' | b'X' | b'x')
    }
}

/// Parses `/proc/<pid>/stat` (`comm` may contain spaces, parens and
/// non-UTF-8 bytes: the file is read as raw bytes).
fn proc_stat(pid: i32) -> Option<ProcStat> {
    parse_proc_stat(&std::fs::read(format!("/proc/{pid}/stat")).ok()?)
}

/// Byte-level `/proc/<pid>/stat` parser: `comm` ends at the LAST `)` (it
/// may itself contain `)` and arbitrary non-UTF-8 bytes), and the ASCII
/// `state`, `ppid` and `pgrp` fields are parsed strictly from the bytes
/// after it — an unrelated process with a non-UTF-8 name can never make a
/// group scan fail.
fn parse_proc_stat(stat: &[u8]) -> Option<ProcStat> {
    let open = stat.iter().position(|&b| b == b'(')?;
    let close = stat.iter().rposition(|&b| b == b')')?;
    let comm = String::from_utf8_lossy(stat.get(open + 1..close)?).into_owned();
    let mut rest = stat
        .get(close + 1..)?
        .split(u8::is_ascii_whitespace)
        .filter(|f| !f.is_empty());
    let state = match rest.next()? {
        [b] => *b,
        _ => return None,
    };
    let ascii_i32 = |f: &[u8]| std::str::from_utf8(f).ok()?.parse::<i32>().ok();
    let ppid = ascii_i32(rest.next()?)?;
    let pgrp = ascii_i32(rest.next()?)?;
    // Fields 6..=21 (session .. itrealvalue), then 22 = starttime.
    let start = rest
        .nth(16)
        .and_then(|f| std::str::from_utf8(f).ok()?.parse::<u64>().ok());
    Some(ProcStat {
        comm,
        state,
        ppid,
        pgrp,
        start,
    })
}

/// Every LIVE (non-zombie) process whose process group is `pgid`: the
/// anchor (while alive) and every `rustkube-rt` generation it ever spawned —
/// re-parented or not.
///
/// # Errors
/// `/proc` cannot be listed, or a process's `stat` cannot be read for any
/// reason other than its exit mid-scan (`ENOENT` / `ESRCH`) — an
/// incomplete scan is NEVER reported as "no member left".
fn live_group_members(pgid: i32) -> io::Result<Vec<i32>> {
    live_group_members_in(Path::new("/proc"), pgid)
}

/// [`live_group_members`] over the procfs mounted at `proc`.
fn live_group_members_in(proc: &Path, pgid: i32) -> io::Result<Vec<i32>> {
    Ok(group_members_in(proc, pgid)?
        .into_iter()
        .filter(|(_, st)| !st.is_dead())
        .map(|(pid, _)| pid)
        .collect())
}

/// EVERY process — alive OR zombie — whose process group is `pgid`, as
/// listed by the procfs mounted at `proc` (each `stat` read as raw bytes).
///
/// # Errors
/// As [`live_group_members`]; an unparsable `stat` is `InvalidData`.
fn group_members_in(proc: &Path, pgid: i32) -> io::Result<Vec<(i32, ProcStat)>> {
    let rd = std::fs::read_dir(proc)
        .map_err(|e| io::Error::new(e.kind(), format!("list {}: {e}", proc.display())))?;
    let mut out = Vec::new();
    for ent in rd {
        let ent =
            ent.map_err(|e| io::Error::new(e.kind(), format!("list {}: {e}", proc.display())))?;
        let Some(pid) = ent.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else {
            continue;
        };
        let path = ent.path().join("stat");
        let raw = match std::fs::read(&path) {
            Ok(raw) => raw,
            // Exited mid-scan.
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    || e.raw_os_error() == Some(Errno::SRCH.raw_os_error()) =>
            {
                continue;
            }
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("read {}: {e}", path.display()),
                ));
            }
        };
        let st = parse_proc_stat(&raw).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unparsable {}", path.display()),
            )
        })?;
        if st.pgrp == pgid {
            out.push((pid, st));
        }
    }
    Ok(out)
}

/// `true` once our UNREAPED child `pid` has exited, WITHOUT reaping it:
/// `waitid(P_PID, pid, WEXITED | WNOHANG | WNOWAIT)` only peeks, so the
/// zombie keeps pinning its pid (and thus the process-group id) until
/// [`stop_group_then_reap`] reaps it on purpose.
fn child_exited_unreaped(pid: i32) -> io::Result<bool> {
    use rustix::process::{WaitId, WaitIdOptions, waitid};
    let p = Pid::from_raw(pid).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let opts = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    loop {
        match waitid(WaitId::Pid(p), opts) {
            Ok(st) => return Ok(st.is_some()),
            Err(Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// One externally visible step of [`stop_group_then_reap`] (the order is
/// the contract; tests observe it).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GroupStep {
    /// `kill(-pgid, SIGKILL)`: only ever while the anchor is UNREAPED.
    KillGroup,
    /// The anchor is reaped (`waitpid`): its pid — the pgid — is released.
    ReapAnchor,
    /// The one read-only `kill(-pgid, 0)` probe after the reap.
    ProbeGroup,
}

/// The authoritative stop of the anchor's process group, shared by the
/// failed-spawn rollback and the ordinary shutdown. Free of any pid-reuse
/// hazard by construction:
///
/// 1. While the anchor (`pgid == anchor pid`) is UNREAPED — alive or a
///    zombie — the kernel cannot hand its pid to anyone else, so `pgid`
///    still names OUR group: `kill(-pgid, SIGKILL)` is sent on every tick
///    until the anchor has exited (peeked with `WNOWAIT`, never reaped) AND
///    a `/proc` scan of `proc` finds ZERO other processes — alive OR zombie
///    — in `pgid`.
/// 2. Only then is the anchor reaped.
/// 3. Then ONE read-only `kill(-pgid, 0)`: `ESRCH` is the kernel's atomic
///    confirmation that the group is empty. `Ok` / `EPERM` mean a member
///    still exists (one the scan could not see): reported as an error and
///    NEVER signalled again — the reaped anchor no longer pins the id.
///
/// The FIRST `kill(-pgid, SIGKILL)` is sent before any `/proc` scan or
/// deadline check (right after a `WNOWAIT` peek proved the anchor still
/// unreaped), so even a zero / already-exhausted `within` or a slow first
/// scan never leaves a live member — possibly outside the owned cgroup —
/// unsignalled.
///
/// Every tick first reaps the exited `adopted` members ([`reap_adopted`]):
/// rt generations / launchers the anchor spawned that were re-parented to
/// this process (the runtime's child subreaper, see
/// [`ManagedRuntime::spawn`]) because the anchor died — `SIGTERM` has the
/// default disposition there — before reaping them. Without that, their
/// zombies would hold the group until the deadline whenever the anchor
/// exits first (the `SIGTERM` teardown under PID 1 / a blocked subreaper).
/// It then reaps every adopted runtime ZOMBIE of `pgid` never pinned at all
/// ([`reap_adopted_zombies`]): a generation the anchor respawned after the
/// last pin that exited before any scan saw it alive (scans of live members
/// skip zombies, and the saved pidfds name older generations). No other
/// zombie is ever reaped here.
///
/// Not drained within `within`: an error, and the anchor is NEVER reaped
/// (even when it has itself exited): it stays a zombie that keeps `pgid`
/// pinned, and the caller keeps the recovery record. Returns the anchor's
/// exit status when it was reaped (only after a drained group), and `Ok`
/// ONLY for a confirmed-empty group.
fn stop_group_then_reap(
    anchor: &mut Child,
    pgid: i32,
    within: Duration,
    proc: &Path,
    adopted: &[PidWatch],
    on_step: &mut dyn FnMut(GroupStep),
) -> (Option<ExitStatus>, Result<(), String>) {
    let Some(group) =
        Pid::from_raw(pgid).filter(|_| pgid > 1 && i32::try_from(anchor.id()).ok() == Some(pgid))
    else {
        return (
            None,
            Err(format!(
                "invalid process group {pgid} for anchor pid {}",
                anchor.id()
            )),
        );
    };
    // The anchor must still be unreaped (else its pid — the pgid — may have
    // been recycled): a `WNOWAIT` peek, never a reap and never a `/proc` scan.
    if let Err(e) = child_exited_unreaped(pgid) {
        return (
            None,
            Err(format!(
                "waitid(anchor {pgid}, WNOWAIT): {e}; process group never signalled"
            )),
        );
    }
    let me = rustix::process::getpid().as_raw_nonzero().get();
    let deadline = Instant::now() + within;
    let mut last = String::new();
    // Safe: the anchor is unreaped, so `pgid` still names OUR group.
    let kill_group = |last: &mut String, on_step: &mut dyn FnMut(GroupStep)| {
        on_step(GroupStep::KillGroup);
        match rustix::process::kill_process_group(group, Signal::KILL) {
            Ok(()) | Err(Errno::SRCH) => {}
            Err(e) => *last = format!("{last}; SIGKILL process group {pgid}: {e}"),
        }
    };
    // P1-7b: unconditionally BEFORE the first scan / deadline check.
    kill_group(&mut last, &mut *on_step);
    let drained = loop {
        // An exited rt generation the dead anchor never reaped was re-parented
        // to THIS process (its child subreaper): reap it here, or its zombie
        // would keep the group non-empty until the deadline (Rule 6).
        reap_adopted(adopted);
        reap_adopted_zombies(proc, pgid, me);
        let exited = match child_exited_unreaped(pgid) {
            Ok(x) => x,
            Err(e) => {
                last = format!("waitid(anchor {pgid}, WNOWAIT): {e}");
                break false;
            }
        };
        let others = group_members_in(proc, pgid).map(|m| {
            m.into_iter()
                .filter(|(pid, _)| *pid != pgid)
                .map(|(pid, st)| (pid, char::from(st.state)))
                .collect::<Vec<_>>()
        });
        match &others {
            Ok(o) if exited && o.is_empty() => break true,
            Ok(o) => last = format!("anchor exited: {exited}; other members: {o:?}"),
            Err(e) => last = format!("anchor exited: {exited}; scan: {e}"),
        }
        if Instant::now() >= deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(10));
        // Still safe: only a drained group (above) ever leads to the reap.
        kill_group(&mut last, &mut *on_step);
    };
    if !drained {
        // P1-7a: NEVER reap here — the unreaped (possibly exited) anchor keeps
        // `pgid` pinned while a member may still exist.
        return (
            None,
            Err(format!(
                "process group {pgid} not drained within {}ms ({last}); exits unconfirmed \
                 (kill(-{pgid}, 0) never reached ESRCH); anchor left unreaped",
                within.as_millis()
            )),
        );
    }
    on_step(GroupStep::ReapAnchor);
    let reaped = match anchor.try_wait() {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err(format!(
            "rustkube-anchor pid {pgid} exited but was not reapable"
        )),
        Err(e) => Err(format!("reap rustkube-anchor: {e}")),
    };
    let status = match reaped {
        Ok(s) => s,
        Err(e) => return (None, Err(e)),
    };
    on_step(GroupStep::ProbeGroup);
    let probed = match rustix::process::test_kill_process_group(group) {
        Err(Errno::SRCH) => Ok(()),
        Ok(()) | Err(Errno::PERM) => Err(format!(
            "process group {pgid} still has a member after the anchor was reaped (kill(-{pgid}, \
             0) did not report ESRCH); never signalled again (the reaped anchor no longer pins \
             the id)"
        )),
        Err(e) => Err(format!("kill(-{pgid}, 0): {e}")),
    };
    (Some(status), probed)
}

/// `comm`s of the processes the anchor spawns into its process group. The
/// server never spawns them itself (only the anchor), so such a process
/// whose parent is THIS server was adopted (re-parented to the runtime's
/// child subreaper after the anchor died).
const ADOPTABLE_COMMS: [&str; 2] = ["rustkube-rt", "rustkube-launch"];

/// `true` when the pinned group member `st` is the anchor's own child, or a
/// runtime process already re-parented to `me` (see [`ADOPTABLE_COMMS`]):
/// only such a member's zombie is ever reaped by [`reap_adopted`] — never a
/// process this server spawned into the group itself.
fn is_adoptable(st: &ProcStat, pgid: i32, me: i32) -> bool {
    st.ppid == pgid || (st.ppid == me && ADOPTABLE_COMMS.contains(&st.comm.as_str()))
}

/// `true` for a ZOMBIE of `pgid` (never its leader, the anchor) that is
/// OUR child and a runtime process the anchor spawned ([`ADOPTABLE_COMMS`]):
/// re-parented here because the anchor died before reaping it.
fn is_adopted_zombie(pid: i32, st: &ProcStat, pgid: i32, me: i32) -> bool {
    pid != pgid
        && st.state == b'Z'
        && st.pgrp == pgid
        && st.ppid == me
        && ADOPTABLE_COMMS.contains(&st.comm.as_str())
}

/// Reaps every [`is_adopted_zombie`] member of `pgid` listed by the procfs
/// at `proc`, pinned first (pidfd) and re-checked through the real `/proc`
/// once pinned, then reaped through that pidfd ([`reap_adopted`]: only ever
/// our own child). A zombie of another parent, of another group, or with a
/// foreign `comm` is never touched. Returns how many were reaped.
fn reap_adopted_zombies(proc: &Path, pgid: i32, me: i32) -> usize {
    let Ok(members) = group_members_in(proc, pgid) else {
        return 0;
    };
    let mut reaped = 0usize;
    for (pid, st) in members {
        if !is_adopted_zombie(pid, &st, pgid, me) {
            continue;
        }
        let Ok(w) = PidWatch::open(pid) else {
            continue;
        };
        if proc_stat(pid).is_some_and(|s| is_adopted_zombie(pid, &s, pgid, me)) {
            reaped = reaped.saturating_add(reap_adopted(core::slice::from_ref(&w)));
        }
    }
    reaped
}

/// Reaps every exited process of `adopted` that is now OUR child (re-parented
/// here when the anchor died before reaping it): `waitid(P_PIDFD, WEXITED |
/// WNOHANG)` names exactly the pinned process — never a recycled pid — and only
/// ever succeeds for our own child; one still owned by the anchor (or anybody
/// else: `ECHILD`) or still running is left alone. Returns how many were reaped.
fn reap_adopted(adopted: &[PidWatch]) -> usize {
    use std::os::fd::AsFd as _;

    use rustix::process::{WaitId, WaitIdOptions, waitid};
    let mut reaped = 0usize;
    for w in adopted {
        loop {
            match waitid(
                WaitId::PidFd(w.fd.as_fd()),
                WaitIdOptions::EXITED | WaitIdOptions::NOHANG,
            ) {
                Ok(Some(_)) => {
                    reaped = reaped.saturating_add(1);
                    break;
                }
                Err(Errno::INTR) => {}
                Ok(None) | Err(_) => break,
            }
        }
    }
    reaped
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

    /// A second handle on the SAME pidfd (`dup`), not a re-open.
    fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            pid: self.pid,
            fd: self.fd.try_clone()?,
        })
    }

    /// `true` once the process has exited (its pidfd is readable); never
    /// blocks and never reaps.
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

    fn signal(&self, sig: Signal) -> io::Result<()> {
        match rustix::process::pidfd_send_signal(&self.fd, sig) {
            Ok(()) | Err(Errno::SRCH) => Ok(()),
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

/// `(st_dev, st_ino)` of an open fd.
fn fd_identity(fd: &OwnedFd) -> Result<(u64, u64), Errno> {
    let st = rustix::fs::fstat(fd)?;
    Ok((st.st_dev, st.st_ino))
}

/// Proves that `fd` — opened right after `mkdirat(0700)` — is the fresh,
/// private, EMPTY directory that call created, before it is adopted as
/// owned (it may have been replaced between `mkdirat` and `openat`):
///
/// * a directory owned by the effective uid;
/// * no group/other permission bits (`mkdirat(0700)` never grants them
///   whatever the umask, so a `0755` entry cannot be ours);
/// * no subdirectory (`st_nlink == 2`, or `1` on filesystems that do not
///   count subdirectories) — a populated subtree can never be adopted;
/// * on cgroupfs (`cgroup.procs` exists): `cgroup.procs` empty and
///   `cgroup.events` reporting `populated 0`; elsewhere (`cgroup.procs`
///   is `ENOENT`): `readdir` finds no entry at all.
///
/// Returns the verified `(st_dev, st_ino)`.
fn validate_fresh_dir(fd: &OwnedFd) -> Result<(u64, u64), String> {
    let st = rustix::fs::fstat(fd).map_err(|e| format!("fstat: {e}"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err("not a directory".to_owned());
    }
    let euid = rustix::process::geteuid().as_raw();
    if st.st_uid != euid {
        return Err(format!("owned by uid {}, not euid {euid}", st.st_uid));
    }
    if st.st_mode & 0o077 != 0 {
        return Err(format!(
            "mode {:04o} has group/other bits (mkdirat 0700 never creates that)",
            st.st_mode & 0o7777
        ));
    }
    if st.st_nlink > 2 {
        return Err(format!("has subdirectories (st_nlink {})", st.st_nlink));
    }
    let ro = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match rustix::fs::openat(fd, "cgroup.procs", ro, Mode::empty()) {
        Ok(procs) => {
            if st.st_nlink != 2 {
                return Err(format!("cgroup st_nlink {} != 2", st.st_nlink));
            }
            let mut members = String::new();
            File::from(procs)
                .take(RECORD_MAX)
                .read_to_string(&mut members)
                .map_err(|e| format!("read cgroup.procs: {e}"))?;
            if !members.trim().is_empty() {
                return Err("cgroup.procs is not empty".to_owned());
            }
            let events = rustix::fs::openat(fd, "cgroup.events", ro, Mode::empty())
                .map_err(|e| format!("open cgroup.events: {e}"))?;
            let mut ev = String::new();
            File::from(events)
                .take(RECORD_MAX)
                .read_to_string(&mut ev)
                .map_err(|e| format!("read cgroup.events: {e}"))?;
            if !ev.lines().any(|l| l.trim() == "populated 0") {
                return Err("cgroup.events does not report `populated 0`".to_owned());
            }
        }
        Err(Errno::NOENT) => {
            rustix::fs::seek(fd, rustix::fs::SeekFrom::Start(0))
                .map_err(|e| format!("lseek dir: {e}"))?;
            let dir = rustix::fs::Dir::read_from(fd).map_err(|e| format!("readdir: {e}"))?;
            for ent in dir {
                let ent = ent.map_err(|e| format!("readdir: {e}"))?;
                let n = ent.file_name().to_bytes();
                if n != b"." && n != b".." {
                    return Err(format!(
                        "not empty (contains {:?})",
                        String::from_utf8_lossy(n)
                    ));
                }
            }
        }
        Err(e) => return Err(format!("open cgroup.procs: {e}")),
    }
    Ok((st.st_dev, st.st_ino))
}

/// `true` once the directory behind the pinned `fd` has been removed
/// (`rmdir`ed), wherever its name went: `st_nlink == 0` (tmpfs, ext4, ...)
/// or `getdents` from offset 0 returns `ENOENT` / zero entries — the VFS
/// marks an `rmdir`ed inode dead (`S_DEAD`) on every filesystem, including
/// cgroupfs / kernfs, which keeps reporting `st_nlink == 2` for a removed
/// directory.
fn dir_is_removed(fd: &OwnedFd) -> Result<bool, Errno> {
    if rustix::fs::fstat(fd)?.st_nlink == 0 {
        return Ok(true);
    }
    // Rewind the open-file-description offset to 0 before reading: an earlier
    // `remove_descendants` (or prior check) advances `fd`'s cursor to EOF,
    // where kernfs/cgroupfs returns 0 bytes instead of `ENOENT` even on an
    // `S_DEAD` directory. At offset 0, every live directory has at least `.`
    // and `..`, so `None` (0 entries) also proves removal.
    match rustix::fs::seek(fd, rustix::fs::SeekFrom::Start(0)) {
        Ok(_) => {}
        Err(Errno::NOENT) => return Ok(true),
        Err(e) => return Err(e),
    }
    let mut dir = match rustix::fs::Dir::read_from(fd) {
        Ok(d) => d,
        Err(Errno::NOENT) => return Ok(true),
        Err(e) => return Err(e),
    };
    match dir.read() {
        Some(Err(Errno::NOENT)) | None => Ok(true),
        Some(Err(e)) => Err(e),
        Some(Ok(_)) => Ok(false),
    }
}

/// Maximum nesting below an owned subtree root that [`OwnedCgroup::reap`]
/// descends into (pod → container cgroups are 2 levels deep).
const CGROUP_MAX_DEPTH: usize = 16;

/// An instance-owned cgroup v2 subtree
/// (`<parent>/`[`OWNED_CGROUP_PREFIX`]`<pid>-<nonce>`), the ONLY cgroup a
/// managed runtime ever kills or removes.
///
/// It is **fd-pinned**: the parent dirfd and the subtree root's own
/// `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` fd (whose `fstat` matched the
/// recorded `(st_dev, st_ino)`) are kept open for its whole lifetime, and
/// every destructive operation — the `cgroup.kill` write, the bottom-up
/// descendant `rmdir`s and the final removal of the root — is performed
/// RELATIVE to those verified fds (`openat` / `unlinkat`), never by
/// re-resolving a pathname. The final `unlinkat(parent, name, REMOVEDIR)`
/// happens only after re-verifying that `name` still resolves to the
/// pinned inode: a directory that replaced it at the same path is never
/// touched.
///
/// # Linux kernel boundary
///
/// Linux has no atomic "`mkdirat` + `openat`" (create-and-open a
/// directory) and no `funlinkat(dirfd)` (remove THIS inode, not whatever the
/// name resolves to). A peer running as the SAME uid with write access to
/// the shared parent cgroup can therefore still rename / replace an entry
/// in the nanoseconds between two syscalls; closing that window is outside
/// what user space can express. `OwnedCgroup` enforces the full syscall
/// floor short of that:
///
/// * a 128-bit random name, created exclusively with `mkdirat(0700)`;
/// * `fstat` freshness / emptiness verification of the opened fd before
///   ownership is accepted (see `validate_fresh_dir`);
/// * the pinned root `OwnedFd` for the `cgroup.kill` write and every
///   descendant removal (`openat` / `unlinkat` relative to it);
/// * a pre-`unlinkat` `(st_dev, st_ino)` re-check of the name and a
///   post-`unlinkat` confirmation that the PINNED inode is removed
///   (`st_nlink == 0`, or `getdents` `ENOENT` on cgroupfs).
#[derive(Debug)]
pub struct OwnedCgroup {
    path: PathBuf,
    parent_fd: OwnedFd,
    name: String,
    fd: OwnedFd,
    dev: u64,
    ino: u64,
}

/// Outcome of [`OwnedCgroup::open_verified`].
#[derive(Debug)]
enum PinOutcome {
    /// Opened and `(st_dev, st_ino)` matched.
    Pinned(OwnedCgroup),
    /// Nothing at the path (or the parent is gone).
    Gone,
    /// The name now belongs to a different directory.
    Replaced,
}

impl OwnedCgroup {
    /// Creates a fresh subtree under `parent` (created if missing, with the
    /// `memory` + `pids` controllers enabled for its children; `cpu` is
    /// [`delegate_cpu_controller`]'s job). `mkdirat` is exclusive: an existing name is never
    /// reused. The parent dirfd and the new root's fd are pinned — and only
    /// after [`validate_fresh_dir`] proved the pinned directory is the
    /// private, empty one this call just created.
    ///
    /// # Errors
    /// [`ServerError`] when `parent` cannot be prepared, no unique child
    /// can be created, or the created entry fails verification.
    pub fn create(parent: &Path) -> Result<Self, ServerError> {
        Self::create_with(parent, &mut |_, _| {})
    }

    #[cold]
    #[inline(never)]
    fn delegate_missing_mem_pids(parent: &Path, parent_fd: &OwnedFd) -> bool {
        let Some(grandparent) = parent.parent() else {
            return false;
        };
        let mut offered = String::new();
        if let Ok(c_fd) = rustix::fs::openat(
            parent_fd,
            "cgroup.controllers",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            use std::io::Read as _;
            drop(File::from(c_fd).read_to_string(&mut offered));
        }
        let need_mem = !rustkube_rt::cgroup::has_controller(&offered, "memory");
        let need_pids = !rustkube_rt::cgroup::has_controller(&offered, "pids");
        if !need_mem && !need_pids {
            return false;
        }
        let Ok(gp_ctl) = rustix::fs::open(
            grandparent.join("cgroup.subtree_control"),
            OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return false;
        };
        let mut gp_ctl = File::from(gp_ctl);
        let req = match (need_mem, need_pids) {
            (true, true) => "+memory +pids",
            (true, false) => "+memory",
            (false, true) => "+pids",
            (false, false) => "",
        };
        gp_ctl.write_all(req.as_bytes()).is_ok()
    }

    /// [`Self::create`] with a hook run between `mkdirat` and `openat`
    /// (tests use it to swap the entry in that window).
    fn create_with(
        parent: &Path,
        after_mkdir: &mut dyn FnMut(&OwnedFd, &str),
    ) -> Result<Self, ServerError> {
        if !parent.is_absolute() || parent.components().any(|c| c == Component::ParentDir) {
            return Err(err_config(format!(
                "--rt-cgroup-parent {} must be an absolute path without `..`",
                parent.display()
            )));
        }
        std::fs::create_dir_all(parent)
            .map_err(|e| err_server(format!("create cgroup parent {}: {e}", parent.display())))?;
        let parent_fd = rustix::fs::open(parent, dir_open_flags(), Mode::empty())
            .map_err(|e| err_server(format!("open cgroup parent {}: {e}", parent.display())))?;
        match rustix::fs::openat(
            &parent_fd,
            "cgroup.subtree_control",
            OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(ctl) => {
                let mut ctl = File::from(ctl);
                if let Err(e) = ctl.write_all(b"+memory +pids") {
                    // Fast path above avoids extra syscalls on systemd hosts where
                    // `memory` and `pids` are already delegated. On non-systemd hosts
                    // (e.g. minimal Alpine / unkernel), `ENOENT` means `parent.parent()`
                    // hasn't delegated them yet: delegate missing controllers and retry once.
                    if e.kind() == std::io::ErrorKind::NotFound
                        && Self::delegate_missing_mem_pids(parent, &parent_fd)
                    {
                        ctl.write_all(b"+memory +pids").map_err(|e2| {
                            err_server(format!(
                                "enable memory+pids controllers in {}: {e2}",
                                parent.join("cgroup.subtree_control").display()
                            ))
                        })?;
                    } else {
                        return Err(err_server(format!(
                            "enable memory+pids controllers in {}: {e}",
                            parent.join("cgroup.subtree_control").display()
                        )));
                    }
                }
                // `cpu` is NOT best effort: [`delegate_cpu_controller`]
                // enables and verifies it right after this subtree exists.
            }
            Err(Errno::NOENT) => {} // not a cgroupfs directory (tests)
            Err(e) => {
                return Err(err_server(format!(
                    "open {}: {e}",
                    parent.join("cgroup.subtree_control").display()
                )));
            }
        }
        let pid = std::process::id();
        let mut last = None;
        for _ in 0..16 {
            // 128-bit nonce: the name cannot be predicted (and pre-planted).
            let mut nonce = [0_u8; 16];
            rustix::rand::getrandom(&mut nonce, rustix::rand::GetRandomFlags::empty())
                .map_err(|e| err_server(format!("getrandom: {e}")))?;
            let name = format!(
                "{OWNED_CGROUP_PREFIX}{pid}-{:032x}",
                u128::from_le_bytes(nonce)
            );
            let path = parent.join(&name);
            // Private `0700`: whatever the umask, never group/other bits.
            match rustix::fs::mkdirat(&parent_fd, name.as_str(), Mode::from_raw_mode(0o700)) {
                Ok(()) => {
                    after_mkdir(&parent_fd, name.as_str());
                    // `mkdirat` and `openat` are separate syscalls: the
                    // entry may have been replaced in between. Ownership is
                    // accepted ONLY after `validate_fresh_dir` proved it is
                    // a fresh, private, empty directory of ours. On ANY
                    // failure the name is left alone (an unverified entry
                    // may be someone else's): never `unlinkat`ed here.
                    let fd = rustix::fs::openat(
                        &parent_fd,
                        name.as_str(),
                        dir_open_flags(),
                        Mode::empty(),
                    )
                    .map_err(|e| {
                        err_server(format!(
                            "open freshly created owned cgroup {}: {e} (left in place, never \
                             removed unverified)",
                            path.display()
                        ))
                    })?;
                    let (dev, ino) = validate_fresh_dir(&fd).map_err(|why| {
                        err_server(format!(
                            "freshly created owned cgroup {} failed verification ({why}); \
                             refusing to adopt it (left in place, never removed unverified)",
                            path.display()
                        ))
                    })?;
                    // After `validate_fresh_dir` proved the pinned inode is our
                    // fresh, empty, private directory (catching any 0755 swap in
                    // the `mkdirat`..`openat` window), grant read+traverse (`0755`,
                    // never group/other write) to match `kubepods.slice` and
                    // `pod-<uid>` so non-root restricted pods mounting
                    // `/sys/fs/cgroup` can traverse to their own pod cgroup.
                    rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o755)).map_err(|e| {
                        err_server(format!(
                            "chmod verified owned cgroup {} to 0755: {e}",
                            path.display()
                        ))
                    })?;
                    return Ok(Self {
                        path,
                        parent_fd,
                        name,
                        fd,
                        dev,
                        ino,
                    });
                }
                Err(Errno::EXIST) => last = Some(Errno::EXIST),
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

    /// Opens `<parent>/<name>` through a parent dirfd with
    /// `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` and pins it ONLY when
    /// its `fstat` matches `(dev, ino)`.
    fn open_verified(path: &Path, dev: u64, ino: u64) -> Result<PinOutcome, ServerError> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(OsStr::to_str))
        else {
            return Err(err_server(format!(
                "owned cgroup path {} has no parent or a non-UTF-8 name",
                path.display()
            )));
        };
        let parent_fd = match rustix::fs::open(parent, dir_open_flags(), Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(PinOutcome::Gone),
            Err(e) => {
                return Err(err_server(format!(
                    "open cgroup parent {}: {e}",
                    parent.display()
                )));
            }
        };
        let fd = match rustix::fs::openat(&parent_fd, name, dir_open_flags(), Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(PinOutcome::Gone),
            // A symlink / file now sits at the name: not our directory.
            Err(Errno::LOOP | Errno::NOTDIR) => return Ok(PinOutcome::Replaced),
            Err(e) => {
                return Err(err_server(format!(
                    "open owned cgroup {}: {e}",
                    path.display()
                )));
            }
        };
        let id = fd_identity(&fd)
            .map_err(|e| err_server(format!("fstat owned cgroup {}: {e}", path.display())))?;
        if id != (dev, ino) {
            return Ok(PinOutcome::Replaced);
        }
        Ok(PinOutcome::Pinned(Self {
            path: path.to_path_buf(),
            parent_fd,
            name: name.to_owned(),
            fd,
            dev,
            ino,
        }))
    }

    /// The subtree root (rt's `--cgroup-parent`).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `(st_dev, st_ino)` of the subtree root at creation.
    #[must_use]
    pub fn identity(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }

    /// What `name` in the pinned parent resolves to NOW.
    fn name_state(&self) -> Result<NameState, Errno> {
        match rustix::fs::openat(
            &self.parent_fd,
            self.name.as_str(),
            dir_open_flags(),
            Mode::empty(),
        ) {
            Ok(fd) if fd_identity(&fd)? == (self.dev, self.ino) => Ok(NameState::Ours),
            Ok(_) | Err(Errno::LOOP | Errno::NOTDIR) => Ok(NameState::Replaced),
            Err(Errno::NOENT) => Ok(NameState::Gone),
            Err(e) => Err(e),
        }
    }

    /// `cgroup.kill` on the owned subtree (through the pinned root fd), then
    /// removes it bottom-up — descendants via `openat` + `unlinkat(REMOVEDIR)`
    /// relative to the pinned fd, the root itself via
    /// `unlinkat(parent_fd, name, REMOVEDIR)` only after re-verifying that
    /// `name` still names the pinned inode. Never touches the parent, any
    /// sibling, or a directory that replaced the subtree at its path (the
    /// pinned — possibly renamed — subtree itself is still killed and
    /// emptied through its fd, but its name is never removed then).
    ///
    /// # Errors
    /// [`ServerError`] when the subtree's path now names a DIFFERENT
    /// directory (nothing at that path is touched), `cgroup.kill` fails, or
    /// the subtree is still not removable after `within`.
    pub fn reap(&self, within: Duration) -> Result<(), ServerError> {
        self.reap_with(within, &mut || {})
    }

    /// [`Self::reap`] with a hook run between the final `name_state() ==
    /// Ours` check and `unlinkat` (tests use it to swap the name).
    fn reap_with(
        &self,
        within: Duration,
        before_unlink: &mut dyn FnMut(),
    ) -> Result<(), ServerError> {
        let refuse_replaced = || {
            err_server(format!(
                "owned cgroup {} was replaced by a different directory or moved away from its \
                 path (expected st_dev={} st_ino={}); refusing to touch it or report it removed",
                self.path.display(),
                self.dev,
                self.ino
            ))
        };
        // `cgroup.kill` of OUR (pinned) subtree, wherever its name now is —
        // never of whatever directory a pathname resolves to now.
        match rustix::fs::openat(
            &self.fd,
            "cgroup.kill",
            OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(kill) => File::from(kill).write_all(b"1").map_err(|e| {
                err_server(format!(
                    "write {}: {e}",
                    self.path.join("cgroup.kill").display()
                ))
            })?,
            // Not a cgroupfs directory, or the subtree is already removed.
            Err(Errno::NOENT) => {}
            Err(e) => {
                return Err(err_server(format!(
                    "open {}: {e}",
                    self.path.join("cgroup.kill").display()
                )));
            }
        }
        let deadline = Instant::now() + within;
        loop {
            let res = self.remove_pass(before_unlink);
            let (d, e) = match res {
                Ok(()) => return Ok(()),
                Err(RemoveErr::Replaced) => return Err(refuse_replaced()),
                Err(RemoveErr::Io(d, e)) => (d, e),
            };
            if Instant::now() >= deadline {
                return Err(err_server(format!(
                    "owned cgroup {} not removable after {}ms: rmdir {}: {e}",
                    self.path.display(),
                    within.as_millis(),
                    d.display()
                )));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// One removal pass. Success is reported ONLY when the PINNED inode is
    /// proven removed ([`dir_is_removed`]) — never because some `unlinkat`
    /// of the name succeeded:
    ///
    /// 1. pinned inode already removed (by someone else) → never
    ///    `unlinkat` the name: `Gone` name = cleanly gone, else `Replaced`;
    /// 2. descendants removed through the pinned fd;
    /// 3. `name_state() == Ours` immediately before
    ///    `unlinkat(parent_fd, name, REMOVEDIR)`;
    /// 4. right after `unlinkat` (the fd still open) the pinned inode must
    ///    be removed — otherwise the name was swapped between 3 and 4 and
    ///    the `rmdir` hit a replacement: `Replaced`, never success.
    fn remove_pass(&self, before_unlink: &mut dyn FnMut()) -> Result<(), RemoveErr> {
        let io = |e: Errno| RemoveErr::Io(self.path.clone(), e);
        if dir_is_removed(&self.fd).map_err(io)? {
            return match self.name_state().map_err(io)? {
                NameState::Gone => Ok(()),
                NameState::Ours | NameState::Replaced => Err(RemoveErr::Replaced),
            };
        }
        remove_descendants(&self.fd, &self.path, 0)?;
        match self.name_state().map_err(io)? {
            NameState::Ours => {}
            // The name is gone / someone else's while our inode is alive:
            // it was moved away — never reported removed.
            NameState::Gone | NameState::Replaced => return Err(RemoveErr::Replaced),
        }
        before_unlink();
        match rustix::fs::unlinkat(
            &self.parent_fd,
            self.name.as_str(),
            rustix::fs::AtFlags::REMOVEDIR,
        ) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => return Err(io(e)),
        }
        if dir_is_removed(&self.fd).map_err(io)? {
            Ok(())
        } else {
            Err(RemoveErr::Replaced)
        }
    }

    /// A `dup` of the pinned, identity-verified subtree root fd (offline pod
    /// teardown opens `pod-<uid>` relative to it, never by pathname).
    ///
    /// # Errors
    /// The `dup` failure.
    pub fn try_clone_fd(&self) -> io::Result<OwnedFd> {
        self.fd.try_clone()
    }
}

/// What an owned subtree's name in its pinned parent resolves to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NameState {
    /// The pinned inode.
    Ours,
    /// Nothing.
    Gone,
    /// A different directory (or a symlink / file).
    Replaced,
}

/// Why one removal pass of an owned subtree did not finish.
#[derive(Debug)]
enum RemoveErr {
    /// The subtree's name now belongs to a different directory.
    Replaced,
    /// A descendant (or the root) could not be opened / removed yet.
    Io(PathBuf, Errno),
}

/// Removes every descendant directory of the pinned `dir` bottom-up, each
/// one opened with `openat(O_DIRECTORY | O_NOFOLLOW)` relative to its
/// (pinned) parent and removed with `unlinkat(parent, name, REMOVEDIR)`.
/// Non-directory entries (cgroupfs interface files) are left alone;
/// symlinks are never followed. `shown` is only used in error messages.
fn remove_descendants(dir: &OwnedFd, shown: &Path, depth: usize) -> Result<(), RemoveErr> {
    if depth > CGROUP_MAX_DEPTH {
        return Err(RemoveErr::Io(shown.to_path_buf(), Errno::LOOP));
    }
    // Always rewind the directory cursor to offset 0 so a prior `dir_is_removed`
    // probe or an earlier retry pass never leaves this scan starting at EOF.
    rustix::fs::seek(dir, rustix::fs::SeekFrom::Start(0))
        .map_err(|e| RemoveErr::Io(shown.to_path_buf(), e))?;
    let entries =
        rustix::fs::Dir::read_from(dir).map_err(|e| RemoveErr::Io(shown.to_path_buf(), e))?;
    let mut subdirs: Vec<std::ffi::CString> = Vec::new();
    for ent in entries {
        let ent = ent.map_err(|e| RemoveErr::Io(shown.to_path_buf(), e))?;
        let name = ent.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        let is_dir = match ent.file_type() {
            FileType::Directory => true,
            FileType::Unknown => {
                rustix::fs::statat(dir, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
                    .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::Directory)
            }
            _ => false,
        };
        if is_dir {
            subdirs.push(name.to_owned());
        }
    }
    let mut first: Option<RemoveErr> = None;
    for name in &subdirs {
        let child_shown = shown.join(OsStr::new(&*name.to_string_lossy()));
        match rustix::fs::openat(dir, name.as_c_str(), dir_open_flags(), Mode::empty()) {
            Ok(child) => {
                if let Err(e) = remove_descendants(&child, &child_shown, depth + 1) {
                    first.get_or_insert(e);
                    continue;
                }
            }
            Err(Errno::NOENT) => continue,
            Err(e) => {
                first.get_or_insert(RemoveErr::Io(child_shown, e));
                continue;
            }
        }
        match rustix::fs::unlinkat(dir, name.as_c_str(), rustix::fs::AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => {
                first.get_or_insert(RemoveErr::Io(child_shown, e));
            }
        }
    }
    first.map_or(Ok(()), Err)
}

/// The crash-recovery record (`<run-dir>/`[`OWNED_CGROUP_STATE_FILE`]),
/// bound to BOTH the run dir it was written in and the cgroup it names.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryRecord {
    /// `st_dev` of the run dir that wrote the record.
    pub run_dir_dev: u64,
    /// `st_ino` of the run dir that wrote the record.
    pub run_dir_ino: u64,
    /// Absolute path of the owned cgroup subtree.
    pub cgroup_path: PathBuf,
    /// `st_dev` of the owned cgroup subtree at creation.
    pub cgroup_dev: u64,
    /// `st_ino` of the owned cgroup subtree at creation.
    pub cgroup_ino: u64,
    /// R4 P1-1: the writer's own socket-LB node pin directory, so crash
    /// recovery releases the crashed run's `cg-<cgroup_ino>` pins where
    /// they are even after `--node-name` changed.
    pub socket_lb_pin_dir: RecordedPinDir,
}

impl RecoveryRecord {
    fn new(run: &RunDir, cgroup: &OwnedCgroup) -> Self {
        Self {
            run_dir_dev: run.dev,
            run_dir_ino: run.ino,
            cgroup_path: cgroup.path.clone(),
            cgroup_dev: cgroup.dev,
            cgroup_ino: cgroup.ino,
            socket_lb_pin_dir: RecordedPinDir::Unreachable,
        }
    }

    /// The record with the writer's pin directory.
    fn with_pin_dir(mut self, pin_dir: RecordedPinDir) -> Self {
        self.socket_lb_pin_dir = pin_dir;
        self
    }

    /// `key=value` lines (paths must be UTF-8 without `\n`); a legacy
    /// record is written in the v2 format (tests only).
    fn encode(&self) -> Result<String, ServerError> {
        let repr = |p: &Path, what: &str| {
            p.to_str()
                .filter(|s| !s.contains('\n'))
                .map(str::to_owned)
                .ok_or_else(|| {
                    err_config(format!(
                        "{what} {p:?} is not representable in the recovery record"
                    ))
                })
        };
        let path = repr(&self.cgroup_path, "owned cgroup path")?;
        let head = format!(
            "run_dir_dev={}\nrun_dir_ino={}\ncgroup_dev={}\ncgroup_ino={}\n",
            self.run_dir_dev, self.run_dir_ino, self.cgroup_dev, self.cgroup_ino
        );
        let pins = match &self.socket_lb_pin_dir {
            RecordedPinDir::Legacy => {
                return Ok(format!("{RECORD_MAGIC_V2}\n{head}cgroup_path={path}\n"));
            }
            RecordedPinDir::Unreachable => RECORD_NO_PIN_DIR.to_owned(),
            RecordedPinDir::Dir(d) if d.is_absolute() => repr(d, "socket-LB pin directory")?,
            RecordedPinDir::Dir(d) => {
                return Err(err_config(format!(
                    "socket-LB pin directory {d:?} is not absolute; it cannot be recorded"
                )));
            }
        };
        Ok(format!(
            "{RECORD_MAGIC}\n{head}socket_lb_pin_dir={pins}\ncgroup_path={path}\n"
        ))
    }

    fn decode(s: &str) -> Option<Self> {
        let mut lines = s.lines();
        let v3 = match lines.next()? {
            RECORD_MAGIC => true,
            RECORD_MAGIC_V2 => false,
            _ => return None,
        };
        let (mut rd, mut ri, mut cd, mut ci, mut cp) = (None, None, None, None, None);
        let mut pins = None;
        for l in lines {
            let (k, v) = l.split_once('=')?;
            match k {
                "run_dir_dev" => rd = Some(v.parse().ok()?),
                "run_dir_ino" => ri = Some(v.parse().ok()?),
                "cgroup_dev" => cd = Some(v.parse().ok()?),
                "cgroup_ino" => ci = Some(v.parse().ok()?),
                "cgroup_path" => cp = Some(PathBuf::from(v)),
                // R6 P1: R5 wrote an EMPTY value when the spawn-time lookup
                // failed (`EACCES`, ...), although its loader was handed the
                // configured directory: that is NOT proof of "no pin dir", so
                // recovery must still check (strictly) the configured one.
                "socket_lb_pin_dir" if v3 && v.is_empty() => pins = Some(RecordedPinDir::Legacy),
                "socket_lb_pin_dir" if v3 && v == RECORD_NO_PIN_DIR => {
                    pins = Some(RecordedPinDir::Unreachable);
                }
                "socket_lb_pin_dir" if v3 && Path::new(v).is_absolute() => {
                    pins = Some(RecordedPinDir::Dir(PathBuf::from(v)));
                }
                _ => return None,
            }
        }
        let socket_lb_pin_dir = if v3 { pins? } else { RecordedPinDir::Legacy };
        Some(Self {
            run_dir_dev: rd?,
            run_dir_ino: ri?,
            cgroup_path: cp?,
            cgroup_dev: cd?,
            cgroup_ino: ci?,
            socket_lb_pin_dir,
        })
    }
}

/// Atomically writes the record (tmp + `fsync` + `renameat`), all through
/// the pinned run-dir fd.
fn write_record(run: &RunDir, rec: &RecoveryRecord) -> Result<(), ServerError> {
    write_state(
        run,
        OWNED_CGROUP_STATE_TMP,
        OWNED_CGROUP_STATE_FILE,
        &rec.encode()?,
    )
}

/// Atomically AND durably writes `body` as `<run-dir>/<name>` (`<tmp>` +
/// `fsync` + `renameat` + `fsync` of the run dir), all through the pinned
/// run-dir fd. F-127: every step must succeed, the directory sync included
/// — a record that might not survive a crash is reported as an error, never
/// treated as written.
fn write_state(run: &RunDir, tmp: &str, name: &str, body: &str) -> Result<(), ServerError> {
    let tmp_path = run.path.join(tmp);
    #[cfg(test)]
    {
        if tests::state_fault(name, tests::StateFault::Write) {
            return Err(err_server(format!(
                "write {}: injected I/O error",
                tmp_path.display()
            )));
        }
    }
    let mut f = run
        .open_file(tmp, OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC, 0o600)
        .map_err(|e| err_server(format!("open {}: {e}", tmp_path.display())))?;
    f.write_all(body.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| err_server(format!("write {}: {e}", tmp_path.display())))?;
    rustix::fs::renameat(&run.fd, tmp, &run.fd, name)
        .map_err(|e| err_server(format!("rename {}: {e}", run.path.join(name).display())))?;
    let synced = rustix::fs::fsync(&run.fd);
    #[cfg(test)]
    let synced = if tests::state_fault(name, tests::StateFault::DirSync) {
        Err(Errno::IO)
    } else {
        synced
    };
    synced.map_err(|e| {
        err_server(format!(
            "fsync {} (making {name} durable): {e}",
            run.path.display()
        ))
    })
}

/// `<run-dir>/<name>` (at most [`RECORD_MAX`] bytes), `None` when missing.
fn read_state(run: &RunDir, name: &str) -> Result<Option<String>, ServerError> {
    let path = run.path.join(name);
    read_state_bytes(run, name)?
        .map(|raw| {
            String::from_utf8(raw).map_err(|e| err_server(format!("read {}: {e}", path.display())))
        })
        .transpose()
}

/// [`read_state`]'s raw bytes, before any UTF-8 check: an undecodable
/// record READ fine ([`read_receipt`] calls it malformed, F-159).
fn read_state_bytes(run: &RunDir, name: &str) -> Result<Option<Vec<u8>>, ServerError> {
    let path = run.path.join(name);
    match run.open_file(name, OFlags::RDONLY, 0) {
        Ok(f) => {
            let mut raw = Vec::new();
            f.take(RECORD_MAX)
                .read_to_end(&mut raw)
                .map_err(|e| err_server(format!("read {}: {e}", path.display())))?;
            Ok(Some(raw))
        }
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(err_server(format!("open {}: {e}", path.display()))),
    }
}

/// What [`recover_recorded_cgroup`] did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Recovery {
    /// No record.
    Nothing,
    /// The recorded subtree of a crashed previous instance of THIS run dir
    /// was killed and removed; the record was deleted.
    Reaped(PathBuf),
    /// The record was written in ANOTHER run dir (a copied run dir: own
    /// inode, same bytes) and names another — possibly live — instance's
    /// cgroup: dropped WITHOUT touching that cgroup.
    DroppedForeign,
    /// The recorded cgroup is gone, or its name now belongs to a different
    /// cgroup (inode mismatch): dropped without touching anything.
    DroppedStale,
}

/// Recovers the owned subtree a previous (crashed) instance of THIS run dir
/// recorded, under the run-dir lock. The recorded cgroup is reaped ONLY
/// when (a) the record's run-dir `(st_dev, st_ino)` equals `run`'s, (b) the
/// cgroup is a direct [`OWNED_CGROUP_PREFIX`]`*` child of `cgroup_parent`,
/// and (c) its current `(st_dev, st_ino)` equals the recorded ones. The
/// record is deleted only after a successful reap (or when (a)/(c) prove it
/// names nothing of ours).
///
/// # Errors
/// [`ServerError`] for an unreadable / unrecognised record, a cgroup path
/// outside the configured parent (never touched; the operator must check
/// it), or a failed reap (the record is kept for the next attempt).
pub fn recover_recorded_cgroup(
    run: &RunDir,
    cgroup_parent: &Path,
) -> Result<Recovery, ServerError> {
    recover_recorded_cgroup_and_pins(run, cgroup_parent, None)
}

/// [`recover_recorded_cgroup`] that also releases (R3 P1-3) the socket-LB
/// pins `cg-<recorded inode>` of the crashed instance's subtree once it is
/// confirmed retired: reaped here, or gone from its (non-renamable cgroup
/// v2) name. R4 P1-1: they are released from the pin directory the RECORD
/// names (the crashed writer's own node pin directory, whatever
/// `--node-name` is configured now) and also from `socket_lb_pin_dir` (the
/// configured one) when it differs or the record is legacy. The pins are
/// released BEFORE the record is deleted, so a failed release — including
/// a recorded pin directory this process may not look up or clean
/// (`EACCES` / `EPERM`) — keeps the record and is retried by the next
/// start. The pins of a dropped foreign record, or of a name now held by
/// another cgroup, are never touched.
///
/// # Errors
/// See [`recover_recorded_cgroup`]; additionally a failed pin release (the
/// record is then kept).
pub fn recover_recorded_cgroup_and_pins(
    run: &RunDir,
    cgroup_parent: &Path,
    socket_lb_pin_dir: Option<&Path>,
) -> Result<Recovery, ServerError> {
    recover_recorded_cgroup_releasing_pins(run, cgroup_parent, socket_lb_pin_dir)
        .map(|(recovery, _released)| recovery)
}

/// [`recover_recorded_cgroup_and_pins`], also returning every released
/// `cg-<ino>` pin directory.
///
/// # Errors
/// See [`recover_recorded_cgroup_and_pins`].
pub fn recover_recorded_cgroup_releasing_pins(
    run: &RunDir,
    cgroup_parent: &Path,
    socket_lb_pin_dir: Option<&Path>,
) -> Result<(Recovery, Vec<PathBuf>), ServerError> {
    let state_path = run.path.join(OWNED_CGROUP_STATE_FILE);
    let Some(raw) = read_state(run, OWNED_CGROUP_STATE_FILE)? else {
        return Ok((Recovery::Nothing, Vec::new()));
    };
    let Some(rec) = RecoveryRecord::decode(&raw) else {
        return Err(err_server(format!(
            "{} is not a recognised managed-runtime recovery record (it cannot be bound to this \
             run dir and its cgroup); nothing was touched — check it and remove the file",
            state_path.display()
        )));
    };
    if (rec.run_dir_dev, rec.run_dir_ino) != (run.dev, run.ino) {
        // Copied (or recreated) run dir: the record belongs to another
        // instance. Its cgroup is NEVER touched.
        run.unlink(OWNED_CGROUP_STATE_FILE)?;
        return Ok((Recovery::DroppedForeign, Vec::new()));
    }
    let path = &rec.cgroup_path;
    if !is_owned_subtree_path(path, cgroup_parent) {
        if path.is_absolute()
            && matches!(std::fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            // A cgroup outside --rt-cgroup-parent that no longer exists (an
            // earlier tool or flag set, gone since): nothing can still run
            // there. Only the record is dropped; that path and the record's
            // pins are never touched.
            run.unlink(OWNED_CGROUP_STATE_FILE)?;
            return Ok((Recovery::DroppedStale, Vec::new()));
        }
        return Err(err_server(format!(
            "{} records {:?}, which is not a managed-runtime cgroup directly under --rt-cgroup-parent \
             {}; nothing was touched — check it and remove the file",
            state_path.display(),
            path,
            cgroup_parent.display()
        )));
    }
    // Pin the recorded cgroup (parent dirfd + `openat(O_NOFOLLOW)` child
    // fd, `fstat` == recorded identity) and reap it THROUGH those fds: no
    // pathname is ever re-resolved for `cgroup.kill` or the removals.
    // R4 P1-1: the recorded (writer's own) pin directory, plus the
    // configured one when it differs or the record is legacy.
    let release_pins =
        || release_retired_pins(&rec.socket_lb_pin_dir, socket_lb_pin_dir, rec.cgroup_ino);
    let pinned = match OwnedCgroup::open_verified(path, rec.cgroup_dev, rec.cgroup_ino)? {
        PinOutcome::Pinned(c) => c,
        PinOutcome::Gone => {
            // Our recorded cgroup was removed: retired, so its pins go too.
            let released = release_pins()?;
            run.unlink(OWNED_CGROUP_STATE_FILE)?;
            return Ok((Recovery::DroppedStale, released));
        }
        PinOutcome::Replaced => {
            // The name now belongs to a different cgroup: not ours.
            run.unlink(OWNED_CGROUP_STATE_FILE)?;
            return Ok((Recovery::DroppedStale, Vec::new()));
        }
    };
    pinned.reap(Duration::from_secs(5))?;
    // R3 P1-3: confirmed retired — release its socket-LB pins.
    let released = release_pins()?;
    run.unlink(OWNED_CGROUP_STATE_FILE)?;
    Ok((Recovery::Reaped(path.clone()), released))
}

/// `true` when `path` is a direct [`OWNED_CGROUP_PREFIX`]`*` child of
/// `cgroup_parent` (the only cgroups a record may name for recovery or
/// adoption).
fn is_owned_subtree_path(path: &Path, cgroup_parent: &Path) -> bool {
    path.is_absolute()
        && !path.components().any(|c| c == Component::ParentDir)
        && path.parent() == Some(cgroup_parent)
        && path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            n.starts_with(OWNED_CGROUP_PREFIX) && n.len() > OWNED_CGROUP_PREFIX.len()
        })
}

/// One-line description of what crash recovery did (`None`: no record).
fn describe_recovery(recovery: &Recovery, released: &[PathBuf]) -> Option<String> {
    let out = match recovery {
        Recovery::Nothing => return None,
        Recovery::Reaped(p) => format!("reaped crashed instance's cgroup {}", p.display()),
        Recovery::DroppedForeign => "dropped a foreign recovery record".to_owned(),
        Recovery::DroppedStale => "dropped a stale recovery record".to_owned(),
    };
    if released.is_empty() {
        return Some(out);
    }
    let dirs: Vec<String> = released.iter().map(|d| d.display().to_string()).collect();
    Some(format!(
        "{out}; released socket-LB pins {}",
        dirs.join(", ")
    ))
}

/// The RUNNING anchor of a run dir's managed runtime
/// (`<run-dir>/`[`ANCHOR_STATE_FILE`]), bound to the run dir AND the owned
/// subtree of the recovery record it sits beside. It names one process
/// across pid reuse: `(boot_id, pid, starttime)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnchorRecord {
    /// `st_dev` of the run dir that wrote the record.
    pub run_dir_dev: u64,
    /// `st_ino` of the run dir that wrote the record.
    pub run_dir_ino: u64,
    /// `st_dev` of the owned cgroup subtree the anchor's rt uses.
    pub cgroup_dev: u64,
    /// `st_ino` of the owned cgroup subtree the anchor's rt uses.
    pub cgroup_ino: u64,
    /// The anchor's pid.
    pub pid: i32,
    /// Its process group (always `pid`: the anchor leads its own group).
    pub pgid: i32,
    /// Its `/proc/<pid>/stat` `starttime` (clock ticks since boot).
    pub start: u64,
    /// The boot it was started in ([`BOOT_ID_PATH`]).
    pub boot_id: String,
}

impl AnchorRecord {
    fn encode(&self) -> String {
        format!(
            "{ANCHOR_MAGIC}\nrun_dir_dev={}\nrun_dir_ino={}\ncgroup_dev={}\ncgroup_ino={}\n\
             pid={}\npgid={}\nstart={}\nboot_id={}\n",
            self.run_dir_dev,
            self.run_dir_ino,
            self.cgroup_dev,
            self.cgroup_ino,
            self.pid,
            self.pgid,
            self.start,
            self.boot_id
        )
    }

    /// Strict: every key exactly once, nothing else (`None` otherwise).
    fn decode(s: &str) -> Option<Self> {
        const KEYS: [&str; 8] = [
            "run_dir_dev",
            "run_dir_ino",
            "cgroup_dev",
            "cgroup_ino",
            "pid",
            "pgid",
            "start",
            "boot_id",
        ];
        let mut lines = s.lines();
        if lines.next()? != ANCHOR_MAGIC {
            return None;
        }
        let mut v: [Option<&str>; 8] = [None; 8];
        for l in lines {
            let (k, val) = l.split_once('=')?;
            let i = KEYS.iter().position(|&x| x == k)?;
            let slot = v.get_mut(i)?;
            if slot.replace(val).is_some() {
                return None;
            }
        }
        let [rd, ri, cd, ci, pid, pgid, start, boot] = v;
        let boot_id = boot?;
        if boot_id.is_empty() || boot_id.contains(char::is_whitespace) {
            return None;
        }
        let pid: i32 = pid?.parse().ok()?;
        let pgid: i32 = pgid?.parse().ok()?;
        if pid <= 1 || pgid <= 1 {
            return None;
        }
        Some(Self {
            run_dir_dev: rd?.parse().ok()?,
            run_dir_ino: ri?.parse().ok()?,
            cgroup_dev: cd?.parse().ok()?,
            cgroup_ino: ci?.parse().ok()?,
            pid,
            pgid,
            start: start?.parse().ok()?,
            boot_id: boot_id.to_owned(),
        })
    }
}

/// This boot's id (`None` when unreadable: nothing is then ever adopted).
fn boot_id() -> Option<String> {
    std::fs::read_to_string(BOOT_ID_PATH)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && !s.contains(char::is_whitespace))
}

/// Records the freshly spawned (pidfd-pinned, unreaped) anchor beside the
/// recovery record, so the next instance can adopt it.
fn write_anchor_record(
    run: &RunDir,
    cgroup: &OwnedCgroup,
    anchor: &PidWatch,
) -> Result<(), ServerError> {
    let start = proc_stat(anchor.pid)
        .and_then(|s| s.start)
        .ok_or_else(|| err_server(format!("read /proc/{}/stat starttime", anchor.pid)))?;
    let boot_id = boot_id().ok_or_else(|| err_server(format!("read {BOOT_ID_PATH}")))?;
    let rec = AnchorRecord {
        run_dir_dev: run.dev,
        run_dir_ino: run.ino,
        cgroup_dev: cgroup.dev,
        cgroup_ino: cgroup.ino,
        pid: anchor.pid,
        pgid: anchor.pid,
        start,
        boot_id,
    };
    write_state(run, ANCHOR_STATE_TMP, ANCHOR_STATE_FILE, &rec.encode())
}

/// What [`decide_adoption`] concluded about a recorded runtime.
#[derive(Debug, Eq, PartialEq)]
enum AdoptDecision {
    /// The recorded anchor and its `rustkube-rt` are verified: adopt them
    /// (and their pods) with the SAME owned subtree.
    Adopt,
    /// The recorded anchor is verified OURS (pidfd-pinned; same boot,
    /// `starttime`, run dir and subtree) but cannot be adopted, and nothing
    /// foreign serves `rt.sock`: it is stopped through pidfds only
    /// ([`kill_adopted_group`]) before today's recovery runs, so it never
    /// keeps running — and respawning an rt against `rt.sock` — beside the
    /// new runtime.
    StopStale(String),
    /// Not adoptable and not provably ours: today's path runs unchanged
    /// (nothing is signalled here).
    Fallback(String),
    /// F-128: the recorded anchor is verified OURS, but its runtime cannot
    /// be verified RIGHT NOW: `rt.sock` is missing, stale or busy, rt's
    /// identity or command line cannot be read, or the subtree cannot be
    /// opened — e.g. while the anchor respawns a crashed `rustkube-rt`. This
    /// is no evidence against the runtime: the assessment is retried
    /// against the pinned anchor ([`adopt_or_stop_recorded`]), and startup
    /// is refused WITHOUT touching anything when it stays unresolved.
    Unavailable(String),
    /// F-142: whether the recorded predecessor still runs is NOT established:
    /// its anchor's `/proc` identity or `starttime`, this boot's id, or a
    /// record could not be read. Never taken for an exit: retried like
    /// [`Self::Unavailable`], and startup is refused with the records and the
    /// owned subtree preserved when it stays unresolved.
    Unresolved(String),
    /// F-159: one of this run dir's records exists and READS fine but is not
    /// a recognised managed-runtime record (empty, truncated, not UTF-8,
    /// garbage). Exactly as [`Self::Unresolved`] — retried, then refused with
    /// both records and the owned subtree untouched — only the operator's
    /// hint differs: the file is readable, it is the record that is bad.
    Malformed(String),
}

impl AdoptDecision {
    /// Why it was decided (empty for [`Self::Adopt`]).
    fn reason(&self) -> &str {
        match self {
            Self::Adopt => "",
            Self::StopStale(why)
            | Self::Fallback(why)
            | Self::Unavailable(why)
            | Self::Unresolved(why)
            | Self::Malformed(why) => why,
        }
    }
}

/// One adoption fact: verified, positively disproved, or not readable now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Evidence {
    /// Read and verified.
    Yes,
    /// Read and found different: positive evidence of incompatibility.
    No,
    /// Could not be read (a race with an rt respawn, an I/O error): never a
    /// reason to stop anything.
    Unknown,
}

/// One process's identity as read from `/proc` AFTER its pidfd was opened
/// (and re-checked alive afterwards, so it describes the pinned process).
#[derive(Clone, Debug, Eq, PartialEq)]
struct ProcFacts {
    stat: ProcStat,
    /// Effective uid (`/proc/<pid>/status`).
    euid: u32,
}

/// Everything [`decide_adoption`] decides on, gathered by
/// [`assess_adoption`] (pure input: the negatives are unit-tested).
#[derive(Debug)]
struct AdoptFacts<'a> {
    /// `(st_dev, st_ino)` of the pinned run dir.
    run: (u64, u64),
    /// The decoded recovery record (`None`: missing or unrecognised).
    record: Option<&'a RecoveryRecord>,
    /// The decoded anchor record (`None`: missing or unrecognised).
    anchor_rec: Option<&'a AnchorRecord>,
    /// The configured `--rt-cgroup-parent`.
    cgroup_parent: &'a Path,
    /// The recorded subtree is still there with its recorded identity
    /// (`No`: gone or replaced; `Unknown`: it could not be opened).
    subtree: Evidence,
    /// This boot's id (`None`: unreadable, never "another boot").
    boot_id: Option<&'a str>,
    /// The pin directory THIS instance's `rk-proxy` loader is handed.
    pin_dir: &'a RecordedPinDir,
    /// This server's euid.
    euid: u32,
    /// The recorded anchor pid's identity: confirmed exited, alive, or
    /// unreadable (F-142: never an exit).
    anchor: Identity<ProcFacts>,
    /// What a connect to `rt.sock` found.
    socket: &'a SocketProbe,
    /// The identity of `rt.sock`'s `SO_PEERCRED` pid (`None`: not live,
    /// gone or exited).
    rt: Option<ProcFacts>,
    /// rt's command line names exactly the run dir, launch binary, log
    /// root, volume root and owned subtree THIS configuration would start
    /// it with ([`rt_paths_match`]). `Unknown`: unreadable (or rt exited
    /// while it was read), never a mismatch.
    rt_args: Evidence,
}

/// Decides whether the runtime a previous instance of this run dir left
/// running may be adopted. Adoption needs ALL of: both records bound to this
/// run dir and to the same owned subtree (still present under
/// `--rt-cgroup-parent`), the same boot, the recorded pid alive as
/// `rustkube-anchor` leading its own group with the recorded `starttime`
/// and our euid, `rt.sock` served (`SO_PEERCRED`, our uid) by a live
/// `rustkube-rt` that is that anchor's child in its group, the same
/// socket-LB pin directory and the same runtime paths.
///
/// F-128: once the anchor is verified ours, ONLY positive evidence of
/// incompatibility (the recorded subtree gone or replaced, another pin
/// directory, rt started with other paths) stops it
/// ([`AdoptDecision::StopStale`]); evidence that is merely unavailable —
/// `rt.sock` missing / stale / busy, rt or its command line unreadable —
/// is [`AdoptDecision::Unavailable`].
///
/// F-142: before that, an anchor identity, `starttime` or boot id that
/// cannot be READ is [`AdoptDecision::Unresolved`], never an exit or another
/// boot.
fn decide_adoption(f: &AdoptFacts<'_>) -> AdoptDecision {
    use AdoptDecision::{Adopt, Fallback, StopStale, Unavailable, Unresolved};
    let Some(a) = f.anchor_rec else {
        return Fallback("no recorded anchor".to_owned());
    };
    let Some(r) = f.record else {
        return Fallback("no recovery record".to_owned());
    };
    if (a.run_dir_dev, a.run_dir_ino) != f.run || (r.run_dir_dev, r.run_dir_ino) != f.run {
        return Fallback("recorded by another run dir".to_owned());
    }
    if (a.cgroup_dev, a.cgroup_ino) != (r.cgroup_dev, r.cgroup_ino)
        || !is_owned_subtree_path(&r.cgroup_path, f.cgroup_parent)
    {
        return Fallback(
            "the anchor record does not name the recovery record's owned subtree under \
             --rt-cgroup-parent"
                .to_owned(),
        );
    }
    // F-142: only POSITIVE evidence (another boot, a confirmed exit, a
    // readable identity that differs) is a fallback; an unreadable fact is
    // Unresolved and never lets the recorded subtree be retired.
    let Some(boot) = f.boot_id else {
        return Unresolved(format!(
            "this boot's id ({BOOT_ID_PATH}) is unreadable, so whether recorded \
             rustkube-anchor pid {} still runs is unknown",
            a.pid
        ));
    };
    if boot != a.boot_id {
        return Fallback("recorded in another boot".to_owned());
    }
    let an = match &f.anchor {
        Identity::Alive(an) => an,
        Identity::Exited => {
            return Fallback(format!("recorded rustkube-anchor pid {} is gone", a.pid));
        }
        Identity::Unknown(why) => {
            return Unresolved(format!("recorded rustkube-anchor pid {}: {why}", a.pid));
        }
    };
    let st = &an.stat;
    if st.comm != ANCHOR_COMM
        || a.pgid != a.pid
        || st.pgrp != a.pid
        || st.start.is_some_and(|s| s != a.start)
        || an.euid != f.euid
        || st.is_dead()
    {
        return Fallback(format!(
            "pid {} is not the recorded rustkube-anchor (comm {:?}, pgrp {}, starttime {:?} vs \
             {}, euid {})",
            a.pid, st.comm, st.pgrp, st.start, a.start, an.euid
        ));
    }
    if st.start.is_none() {
        return Unresolved(format!(
            "recorded rustkube-anchor pid {}: its starttime is unreadable",
            a.pid
        ));
    }
    // From here on the anchor is verified to be OURS.
    let our_rt = matches!(f.socket, SocketProbe::Live { uid, .. } if *uid == f.euid)
        && f.rt.as_ref().is_some_and(|rt| {
            rt.stat.comm == RT_COMM
                && rt.stat.ppid == a.pid
                && rt.stat.pgrp == a.pid
                && rt.euid == f.euid
                && !rt.stat.is_dead()
        });
    match f.socket {
        SocketProbe::Live { .. } if our_rt => {}
        // The peer exited (or could not be read) between the connect and the
        // pidfd: rt is restarting under the anchor.
        SocketProbe::Live { uid, .. } if *uid == f.euid && f.rt.is_none() => {
            return Unavailable("rt.sock's peer exited before it could be verified".to_owned());
        }
        SocketProbe::Live { .. } => {
            return Fallback(
                "rt.sock is served by a process that is not the recorded anchor's rustkube-rt"
                    .to_owned(),
            );
        }
        SocketProbe::Missing => {
            return Unavailable("rt.sock is missing (rustkube-rt not serving yet)".to_owned());
        }
        SocketProbe::Stale => {
            return Unavailable(
                "rt.sock is stale (rustkube-rt exited; the anchor respawns it)".to_owned(),
            );
        }
        SocketProbe::Busy => {
            return Unavailable("rt.sock's backlog is full".to_owned());
        }
        other => return Fallback(format!("rt.sock is not usable ({other:?})")),
    }
    match f.subtree {
        Evidence::Yes => {}
        Evidence::No => {
            return StopStale("the recorded owned subtree is gone or replaced".to_owned());
        }
        Evidence::Unknown => {
            return Unavailable("the recorded owned subtree could not be opened".to_owned());
        }
    }
    if r.socket_lb_pin_dir != *f.pin_dir {
        return StopStale("the node's socket-LB pin directory changed".to_owned());
    }
    match f.rt_args {
        Evidence::Yes => Adopt,
        Evidence::No => StopStale(
            "the runtime was started with other paths (data dir, cgroup parent, run dir or \
             binary)"
                .to_owned(),
        ),
        Evidence::Unknown => Unavailable("rustkube-rt's command line could not be read".to_owned()),
    }
}

/// The flags whose values must be identical for an adoption: where rt
/// keeps state, logs and volumes, which binary it launches containers
/// with, and the owned subtree its pods live in.
const ADOPT_PATH_FLAGS: [&str; 5] = [
    "--run-dir",
    "--launch",
    "--log-root",
    "--volume-root",
    "--cgroup-parent",
];

/// `true` when every [`ADOPT_PATH_FLAGS`] value of `actual` (rt's command
/// line) equals that of `expected` (what this configuration starts rt
/// with), and each is present exactly once in both.
fn rt_paths_match(actual: &[String], expected: &[String]) -> bool {
    let value = |argv: &[String], flag: &str| -> Option<String> {
        let mut found = argv.windows(2).filter_map(|w| match w {
            [k, v] if k == flag => Some(v.clone()),
            _ => None,
        });
        let first = found.next()?;
        found.next().is_none().then_some(first)
    };
    ADOPT_PATH_FLAGS.iter().all(|flag| {
        let a = value(actual, flag);
        a.is_some() && a == value(expected, flag)
    })
}

/// `/proc/<pid>/cmdline` split at NULs (`None`: unreadable / not UTF-8).
fn proc_cmdline(pid: i32) -> Option<Vec<String>> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    raw.split(|&b| b == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8(a.to_vec()).ok())
        .collect()
}

/// The effective uid from `/proc/<pid>/status` (`Uid:` real, EFFECTIVE, ...).
fn proc_euid(pid: i32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// What reading a recorded process's identity established (F-142).
#[derive(Clone, Debug)]
enum Identity<T> {
    /// CONFIRMED gone: no such pid (`ESRCH`), or its pidfd reports the exit
    /// (or `/proc` shows a zombie).
    Exited,
    /// Pinned and read while alive.
    Alive(T),
    /// NOT established: a pidfd or `/proc` read error while the process was
    /// not confirmed exited. Never the same as [`Self::Exited`].
    Unknown(String),
}

impl Identity<(PidWatch, ProcFacts)> {
    /// The facts alone (for [`AdoptFacts`]).
    fn facts(&self) -> Identity<ProcFacts> {
        match self {
            Self::Exited => Identity::Exited,
            Self::Alive((_, f)) => Identity::Alive(f.clone()),
            Self::Unknown(why) => Identity::Unknown(why.clone()),
        }
    }

    /// The pinned process when it was read alive.
    fn alive(self) -> Option<(PidWatch, ProcFacts)> {
        match self {
            Self::Alive(p) => Some(p),
            Self::Exited | Self::Unknown(_) => None,
        }
    }
}

/// Opens a pidfd on `pid`, then reads its identity, then confirms the pidfd
/// still names a LIVE process: the facts then describe the pinned process
/// (a recycled pid would fail the re-check or show another `starttime`).
/// F-142: only `ESRCH` or the pidfd's own exit report are an exit; a read
/// error is [`Identity::Unknown`].
fn pin_and_identify(pid: i32) -> Identity<(PidWatch, ProcFacts)> {
    let w = match PidWatch::open(pid) {
        Ok(w) => w,
        Err(e) if e.raw_os_error() == Some(Errno::SRCH.raw_os_error()) => return Identity::Exited,
        Err(e) => return Identity::Unknown(format!("pidfd_open: {e}")),
    };
    if w.has_exited() {
        return Identity::Exited;
    }
    let (stat, euid) = (proc_stat(pid), proc_euid(pid));
    #[cfg(test)]
    let (stat, euid) = if tests::identity_unreadable(pid) {
        (None, None)
    } else {
        (stat, euid)
    };
    if w.has_exited() || stat.as_ref().is_some_and(ProcStat::is_dead) {
        return Identity::Exited;
    }
    match (stat, euid) {
        (Some(stat), Some(euid)) => Identity::Alive((w, ProcFacts { stat, euid })),
        (None, _) => Identity::Unknown(format!("/proc/{pid}/stat is unreadable")),
        (Some(_), None) => Identity::Unknown(format!("/proc/{pid}/status is unreadable")),
    }
}

/// A recorded runtime that [`decide_adoption`] accepted (or found provably
/// ours but stale): the pinned anchor (and the verified subtree when it was
/// still there).
struct Recorded {
    record: RecoveryRecord,
    anchor: PidWatch,
    cgroup: Option<OwnedCgroup>,
}

/// F-159: one of this run dir's records for [`assess_adoption`]. `Ok(None)`
/// ONLY when the file does not exist. A record that exists but cannot be
/// read, or reads fine but does not decode (empty, truncated, garbage, an
/// unknown format), is `Err`: the predecessor's ownership is unresolved, so
/// the caller must keep that file and the subtree it protects untouched —
/// never treat it as absent, delete or overwrite it.
///
/// An EMPTY record is malformed, not a torn create: [`write_state`] writes
/// and `fsync`s the temporary file BEFORE renaming it into place (then
/// syncs the directory), so the record's name is only ever bound to a
/// complete, durable body; zero bytes under that name are damage or
/// tampering, never an interrupted write of ours.
fn read_receipt<T>(
    run: &RunDir,
    name: &str,
    decode: fn(&str) -> Option<T>,
) -> Result<Option<T>, AdoptDecision> {
    let path = run.path.join(name);
    let raw = match read_state_bytes(run, name) {
        Ok(None) => return Ok(None),
        Ok(Some(raw)) => raw,
        Err(e) => {
            return Err(AdoptDecision::Unresolved(format!(
                "{}: {e}",
                path.display()
            )));
        }
    };
    let len = raw.len();
    match std::str::from_utf8(&raw).map(decode) {
        Ok(Some(rec)) => Ok(Some(rec)),
        bad => Err(AdoptDecision::Malformed(format!(
            "{} exists but is not a recognised managed-runtime record ({len} bytes{}); it was \
             left untouched. If no rustkube-anchor of this run dir is running (pgrep -a \
             rustkube-anchor), move it aside and start the server again",
            path.display(),
            match bad {
                _ if len == 0 => ", empty",
                Err(_) => ", not UTF-8",
                Ok(_) => "",
            }
        ))),
    }
}

/// Gathers the [`AdoptFacts`] of whatever this run dir recorded (under the
/// run-dir lock) and decides. Never signals anything. F-142 / F-159: a record
/// that exists but cannot be read OR decoded is [`AdoptDecision::Unresolved`]
/// ([`read_receipt`]): only a MISSING anchor record is "no recorded anchor".
fn assess_adoption(
    run: &RunDir,
    config: &dyn RuntimeHost,
    managed: &ManagedRuntimeConfig,
    exe: &RuntimeExe,
    socket: &Path,
    pin_dir: &RecordedPinDir,
) -> (AdoptDecision, Option<Recorded>) {
    let anchor_rec = match read_receipt(run, ANCHOR_STATE_FILE, AnchorRecord::decode) {
        Ok(Some(a)) => Some(a),
        Ok(None) => {
            return (
                AdoptDecision::Fallback("no recorded anchor".to_owned()),
                None,
            );
        }
        Err(d) => return (d, None),
    };
    let record = match read_receipt(run, OWNED_CGROUP_STATE_FILE, RecoveryRecord::decode) {
        Ok(r) => r,
        Err(d) => return (d, None),
    };
    let boot = boot_id();
    #[cfg(test)]
    let boot = if tests::boot_id_unreadable() {
        None
    } else {
        boot
    };
    let euid = rustix::process::geteuid().as_raw();
    let anchor = anchor_rec.as_ref().map(|a| pin_and_identify(a.pid));
    let probe = probe_rt_socket(socket);
    let rt = match &probe {
        SocketProbe::Live { pid, .. } => pin_and_identify(*pid).alive(),
        _ => None,
    };
    let (cgroup, subtree) = match record
        .as_ref()
        .map(|r| OwnedCgroup::open_verified(&r.cgroup_path, r.cgroup_dev, r.cgroup_ino))
    {
        Some(Ok(PinOutcome::Pinned(c))) => (Some(c), Evidence::Yes),
        Some(Ok(PinOutcome::Gone | PinOutcome::Replaced)) => (None, Evidence::No),
        Some(Err(_)) | None => (None, Evidence::Unknown),
    };
    let rt_args = match (&rt, &record) {
        (Some((w, _)), Some(r)) => {
            let expected = anchor_argv_for(config, &r.cgroup_path, exe, "adopt-check");
            // An exited rt (a zombie) has an EMPTY command line: that is
            // "unreadable", never "other paths".
            let actual = proc_cmdline(w.pid).filter(|a| !a.is_empty());
            match (actual, expected) {
                _ if w.has_exited() => Evidence::Unknown,
                (Some(a), Ok(e)) if rt_paths_match(&a, &e) => Evidence::Yes,
                (Some(_), Ok(_)) => Evidence::No,
                _ => Evidence::Unknown,
            }
        }
        _ => Evidence::Unknown,
    };
    let facts = AdoptFacts {
        run: (run.dev, run.ino),
        record: record.as_ref(),
        anchor_rec: anchor_rec.as_ref(),
        cgroup_parent: &managed.cgroup_parent,
        subtree,
        boot_id: boot.as_deref(),
        pin_dir,
        euid,
        anchor: anchor.as_ref().map_or(Identity::Exited, Identity::facts),
        socket: &probe,
        rt: rt.as_ref().map(|(_, f)| f.clone()),
        rt_args,
    };
    let decision = decide_adoption(&facts);
    let recorded = match (&decision, anchor.and_then(Identity::alive), record) {
        (
            AdoptDecision::Adopt | AdoptDecision::StopStale(_) | AdoptDecision::Unavailable(_),
            Some((anchor, _)),
            Some(record),
        ) => Some(Recorded {
            record,
            anchor,
            cgroup,
        }),
        _ => None,
    };
    (decision, recorded)
}

/// How long a start waits for a verified anchor's runtime to become
/// verifiable again ([`AdoptDecision::Unavailable`]): the anchor's longest
/// respawn backoff (10 s) plus a slow `rustkube-rt` start, with margin.
pub const ADOPT_WAIT: Duration = Duration::from_secs(45);

/// First re-assessment delay of the [`ADOPT_WAIT`] loop (doubling, capped
/// at [`ADOPT_RETRY_MAX`]).
const ADOPT_RETRY_FIRST: Duration = Duration::from_millis(100);

/// Longest delay between two assessments of the [`ADOPT_WAIT`] loop.
const ADOPT_RETRY_MAX: Duration = Duration::from_secs(1);

/// [`ADOPT_WAIT`], shortened by tests.
fn adopt_wait() -> Duration {
    #[cfg(test)]
    {
        if let Some(d) = tests::adopt_wait_override() {
            return d;
        }
    }
    ADOPT_WAIT
}

/// The startup refusal once [`ADOPT_WAIT`] passed with the recorded runtime
/// still [`AdoptDecision::Unavailable`], [`AdoptDecision::Unresolved`] or
/// [`AdoptDecision::Malformed`]:
/// nothing was signalled, unlinked or retired.
#[cold]
#[inline(never)]
fn refuse_unresolved(
    d: &AdoptDecision,
    recorded: Option<&Recorded>,
    wait: Duration,
    run: &Path,
    data_dir: &Path,
    socket: &Path,
) -> ServerError {
    if let (AdoptDecision::Unavailable(why), Some(r)) = (d, recorded) {
        let pid = r.anchor.pid;
        return err_server(format!(
            "the recorded managed runtime (rustkube-anchor pid {pid}) is alive and verified ours, \
             but its rustkube-rt could not be verified within {}s: {why}. Refusing to start \
             WITHOUT touching it: the runtime and its pods keep running. Check {} and the \
             anchor's state; once rustkube-rt serves {} again, start the server again. To \
             replace the runtime instead, stop it first (kill -TERM -- -{pid}) and then start \
             the server",
            wait.as_secs(),
            data_dir.join(RT_LOG_FILE).display(),
            socket.display()
        ));
    }
    if let AdoptDecision::Malformed(why) = d {
        return err_server(format!(
            "the previous managed runtime's records in {} cannot be trusted: {why}. Refusing to \
             start WITHOUT touching it: its records ({ANCHOR_STATE_FILE}, \
             {OWNED_CGROUP_STATE_FILE}) and its owned cgroup subtree, with any pods in it, are \
             preserved",
            run.display()
        ));
    }
    let why = d.reason();
    err_server(format!(
        "could not establish within {}s whether the previous managed runtime recorded in {} is \
         still running: {why}. Refusing to start WITHOUT touching it: its records \
         ({ANCHOR_STATE_FILE}, {OWNED_CGROUP_STATE_FILE}) and its owned cgroup subtree, with any \
         pods in it, are preserved. Make {BOOT_ID_PATH}, /proc/<anchor pid> and those records \
         readable to this server (check /proc's hidepid= mount option and the server's \
         privileges), then start the server again. To replace that runtime instead, stop its \
         process group first (kill -TERM -- -<anchor pid>, the pid named above or found with \
         pgrep -a rustkube-anchor) and then start \
         the server",
        wait.as_secs(),
        run.display()
    ))
}

/// [`assess_adoption`] acted on: `Some` (with the verified subtree) to
/// ADOPT; a provably-ours anchor with POSITIVE evidence against adopting it
/// is stopped here through pidfds ([`AdoptDecision::StopStale`]); every
/// other outcome only adds a note and leaves today's path to run.
///
/// F-128: while the verified anchor's runtime is merely unverifiable
/// ([`AdoptDecision::Unavailable`], e.g. rt is being respawned), the
/// assessment is repeated with a bounded backoff for up to [`ADOPT_WAIT`],
/// holding the anchor's pidfd (its exit ends the wait at once). If it stays
/// unresolved, startup is REFUSED without signalling anything: the anchor,
/// rt and every pod keep running. F-142: the same holds when whether the
/// predecessor still runs cannot be established at all
/// ([`AdoptDecision::Unresolved`]): its records and subtree are preserved.
///
/// # Errors
/// [`ServerError`] when a stale anchor of ours cannot be confirmed stopped
/// (a second runtime is then never started beside it), or when a verified
/// anchor's runtime stayed unverifiable for [`ADOPT_WAIT`].
fn adopt_or_stop_recorded(
    run: &RunDir,
    config: &dyn RuntimeHost,
    managed: &ManagedRuntimeConfig,
    exe: &RuntimeExe,
    socket: &Path,
    pin_dir: &RecordedPinDir,
    notes: &mut Vec<String>,
) -> Result<Option<Recorded>, ServerError> {
    let wait = adopt_wait();
    let deadline = Instant::now() + wait;
    let mut delay = ADOPT_RETRY_FIRST;
    let mut waited_for: Option<String> = None;
    loop {
        match assess_adoption(run, config, managed, exe, socket, pin_dir) {
            (AdoptDecision::Adopt, Some(rec)) if rec.cgroup.is_some() => {
                if let Some(why) = waited_for {
                    notes.push(format!(
                        "waited for the recorded runtime (rustkube-anchor pid {}) to serve \
                         rt.sock again ({why})",
                        rec.anchor.pid
                    ));
                }
                return Ok(Some(rec));
            }
            (
                d @ (AdoptDecision::Unavailable(_)
                | AdoptDecision::Unresolved(_)
                | AdoptDecision::Malformed(_)),
                recorded,
            ) => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(refuse_unresolved(
                        &d,
                        recorded.as_ref(),
                        wait,
                        &run.path,
                        config.data_dir(),
                        socket,
                    ));
                }
                waited_for = Some(d.reason().to_owned());
                let step = delay.min(deadline.saturating_duration_since(now));
                match &recorded {
                    // Held across the sleep: an anchor exit is seen at once
                    // (the next assessment then falls back).
                    Some(r) if r.anchor.has_exited() => {}
                    // PERF-ALLOW(fast-polling-timer): bounded (ADOPT_WAIT) startup re-assessment
                    _ => std::thread::sleep(step),
                }
                delay = (delay * 2).min(ADOPT_RETRY_MAX);
            }
            (AdoptDecision::StopStale(why), Some(Recorded { anchor, .. })) => {
                // Provably ours and positively not adoptable: never left
                // running beside the new runtime.
                let mut members = Vec::new();
                kill_adopted_group(&anchor, &mut members, KILL_CONFIRM, Path::new("/proc"))
                    .map_err(|e| {
                        err_server(format!(
                            "stop the recorded managed runtime (rustkube-anchor pid {}, not \
                             adoptable: {why}): {e}; refusing to start a second runtime",
                            anchor.pid
                        ))
                    })?;
                notes.push(format!(
                    "stopped the recorded runtime (rustkube-anchor pid {}): {why}",
                    anchor.pid
                ));
                return Ok(None);
            }
            (AdoptDecision::Fallback(why), _) if why != "no recorded anchor" => {
                notes.push(format!("recorded runtime not adopted: {why}"));
                return Ok(None);
            }
            _ => return Ok(None),
        }
    }
}

/// Pins (pidfd; `pgrp` AND `comm` re-checked once pinned) every live
/// runtime process ([`ADOPTABLE_COMMS`]) of the ADOPTED anchor's group
/// `pgid` not pinned yet. Only runtime processes are ever pinned: once an
/// adopted anchor is gone its group id is held by members we do not parent,
/// so a process is never signalled on its group id alone.
fn pin_runtime_members(proc: &Path, pgid: i32, members: &mut Vec<PidWatch>) {
    let runtime = |st: &ProcStat| {
        st.pgrp == pgid && !st.is_dead() && ADOPTABLE_COMMS.contains(&st.comm.as_str())
    };
    let Ok(cands) = group_members_in(proc, pgid) else {
        return;
    };
    for (pid, st) in cands {
        if pid == pgid || !runtime(&st) || members.iter().any(|w| w.pid == pid) {
            continue;
        }
        if let Ok(w) = PidWatch::open(pid) {
            if proc_stat(pid).is_some_and(|s| runtime(&s)) {
                members.push(w);
            }
        }
    }
}

/// Live runtime processes ([`ADOPTABLE_COMMS`]) of group `pgid`.
fn live_runtime_members(proc: &Path, pgid: i32) -> io::Result<Vec<i32>> {
    Ok(group_members_in(proc, pgid)?
        .into_iter()
        .filter(|(pid, st)| {
            *pid != pgid && !st.is_dead() && ADOPTABLE_COMMS.contains(&st.comm.as_str())
        })
        .map(|(pid, _)| pid)
        .collect())
}

/// `true` once the adopted anchor, every pinned member and every live
/// runtime process of its group have exited.
fn adopted_group_gone(anchor: &PidWatch, members: &[PidWatch], proc: &Path) -> bool {
    anchor.has_exited()
        && members.iter().all(PidWatch::has_exited)
        && live_runtime_members(proc, anchor.pid).is_ok_and(|m| m.is_empty())
}

/// The authoritative stop of an ADOPTED anchor's process group (an anchor
/// another server instance spawned: NOT our child, so it is never reaped
/// here and its pid never pins the group id for us). Only pidfds are ever
/// signalled — `kill(-pgid)` is never used: every tick re-pins the group's
/// runtime processes ([`pin_runtime_members`]) and `SIGKILL`s the anchor and
/// every pinned member through their pidfds, until all of them exited
/// (their zombies are reaped by their own parents). Container processes are
/// not group members; the caller `cgroup.kill`s the owned subtree. Blocking
/// (bounded by `within`).
fn kill_adopted_group(
    anchor: &PidWatch,
    members: &mut Vec<PidWatch>,
    within: Duration,
    proc: &Path,
) -> Result<(), String> {
    let deadline = Instant::now() + within;
    loop {
        pin_runtime_members(proc, anchor.pid, members);
        let mut last = Vec::new();
        if let Err(e) = anchor.signal(Signal::KILL) {
            last.push(format!("SIGKILL rustkube-anchor pid {}: {e}", anchor.pid));
        }
        for m in &*members {
            if let Err(e) = m.signal(Signal::KILL) {
                last.push(format!("SIGKILL pid {}: {e}", m.pid));
            }
        }
        if adopted_group_gone(anchor, members, proc) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let left = live_runtime_members(proc, anchor.pid)
                .map_or_else(|e| format!("scan: {e}"), |m| format!("{m:?}"));
            return Err(format!(
                "adopted rustkube-anchor pid {} group not stopped within {}ms (anchor exited: \
                 {}, runtime members left: {left}{})",
                anchor.pid,
                within.as_millis(),
                anchor.has_exited(),
                if last.is_empty() {
                    String::new()
                } else {
                    format!("; {}", last.join("; "))
                }
            ));
        }
        // PERF-ALLOW(fast-polling-timer): bounded (KILL_CONFIRM) stop of an adopted group
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The handle on the anchor process.
#[derive(Debug)]
enum AnchorProc {
    /// Spawned by THIS server: our unreaped child, reaped only once its
    /// process group was drained ([`stop_group_then_reap`]), so its pid
    /// keeps naming our group until then.
    Spawned(Child),
    /// Adopted from a previous server instance of this run dir: not our
    /// child. Only ever signalled through its retained pidfd
    /// ([`ManagedRuntime::anchor_fd`]); never `kill(-pgid)`, never reaped.
    Adopted,
}

/// Stops an anchor that could not be pinned by a pidfd (a failed spawn)
/// with its whole process group through [`stop_group_then_reap`]: the
/// anchor stays UNREAPED while `kill(-pgid, SIGKILL)` is repeated until it
/// and every other member (alive or zombie) are gone, is reaped only then,
/// and the group is confirmed empty by ONE read-only `kill(-pgid, 0)`
/// reporting `ESRCH`. No signal is ever sent to `pgid` after the reap. `Ok`
/// ONLY when every exit was confirmed that way; otherwise (members left,
/// timeout) an error — the caller then keeps the recovery record.
fn stop_unpinned_anchor(anchor: &mut Child, pgid: i32, within: Duration) -> Result<(), String> {
    stop_unpinned_anchor_with(anchor, pgid, within, Path::new("/proc"), &mut |_| {})
}

/// [`stop_unpinned_anchor`] over the procfs at `proc`, reporting every
/// [`GroupStep`] to `on_step` (tests observe the order).
fn stop_unpinned_anchor_with(
    anchor: &mut Child,
    pgid: i32,
    within: Duration,
    proc: &Path,
    on_step: &mut dyn FnMut(GroupStep),
) -> Result<(), String> {
    let mut errors: Vec<String> = Vec::new();
    // Safe: the anchor is unreaped, so its pid cannot have been recycled.
    if let Err(e) = anchor.kill() {
        if e.kind() != io::ErrorKind::InvalidInput {
            errors.push(format!("SIGKILL rustkube-anchor: {e}"));
        }
    }
    if let (_, Err(e)) = stop_group_then_reap(anchor, pgid, within, proc, &[], on_step) {
        errors.push(e);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Rollback of a failed [`ManagedRuntime::spawn`]: the owned subtree is
/// always reaped; the recovery record is deleted ONLY when BOTH the exits of
/// every process the spawn may have started were confirmed (`stopped`) AND
/// the subtree was removed — otherwise it is kept, so the next instance of
/// this run dir recovers the subtree. Returns `e` annotated with whatever
/// the rollback could not finish.
fn rollback_spawn(
    cgroup: &OwnedCgroup,
    run: &RunDir,
    stopped: Result<(), String>,
    e: ServerError,
) -> ServerError {
    let reaped = cgroup.reap(Duration::from_secs(1));
    match (stopped, reaped) {
        (Ok(()), Ok(())) => match run.unlink(OWNED_CGROUP_STATE_FILE) {
            Ok(()) => e,
            Err(r) => err_server(format!("{e}; rollback: {r}")),
        },
        (Ok(()), Err(r)) => err_server(format!(
            "{e}; rollback failed, owned cgroup {} and its recovery record kept: {r}",
            cgroup.path().display()
        )),
        (Err(p), Ok(())) => err_server(format!(
            "{e}; rollback: process exits unconfirmed ({p}), recovery record kept"
        )),
        (Err(p), Err(r)) => err_server(format!(
            "{e}; rollback failed: process exits unconfirmed ({p}) and owned cgroup {} not              removed ({r}); recovery record kept",
            cgroup.path().display()
        )),
    }
}

/// F-127: the just-spawned anchor could not be recorded durably. It is
/// stopped again with its whole group (confirmed), its anchor record is
/// removed, and [`rollback_spawn`] releases the subtree and recovery record.
/// Returns the actionable startup error.
fn rollback_unrecorded(
    anchor: &mut Child,
    anchor_pid: i32,
    cgroup: &OwnedCgroup,
    run: &RunDir,
    why: &ServerError,
) -> ServerError {
    let stopped = stop_unpinned_anchor(anchor, anchor_pid, KILL_CONFIRM);
    let unrecorded = run.unlink(ANCHOR_STATE_FILE);
    let e = err_server(format!(
        "record the managed runtime for adoption: {why}; without a durable record a later \
         restart could not adopt it and would refuse its live rt.sock, so the runtime just \
         started was stopped again. Check that {} is writable and its filesystem healthy \
         (dmesg), then start the server again",
        run.path.display()
    ));
    let e = match unrecorded {
        Ok(()) => e,
        Err(u) => err_server(format!("{e}; {u}")),
    };
    rollback_spawn(cgroup, run, stopped, e)
}

impl ManagedRuntime {
    /// Pins the run dir and takes the run-dir lock. When a previous instance
    /// of this run dir left its runtime running (it detached, crashed, or
    /// was upgraded) and [`decide_adoption`] verifies it, that runtime is
    /// ADOPTED as is — same anchor, rt, owned subtree and pods; nothing is
    /// spawned. A recorded anchor that is provably ours but POSITIVELY not
    /// adoptable is stopped through pidfds first
    /// ([`AdoptDecision::StopStale`]); one whose runtime is merely not
    /// verifiable yet (rt respawning) is waited for, and startup is refused
    /// without touching it when that does not resolve (F-128). The new
    /// runtime is accepted only once both records are durable (F-127).
    /// May block for up to [`ADOPT_WAIT`].
    /// Otherwise: verifies the socket path is
    /// free, recovers a crashed previous instance's subtree (only when the
    /// record is bound to this run dir), creates the owned cgroup subtree,
    /// then spawns the anchor (which spawns `rustkube-rt`) and pins it with a
    /// supervision pidfd. Nothing is spawned if any check fails; a failed
    /// spawn removes the just-created owned subtree and deletes its recovery
    /// record ONLY when every started process was confirmed dead AND the
    /// subtree was removed (see [`rollback_spawn`]).
    ///
    /// # Errors
    /// [`ServerError`] when a runtime binary is missing, the run dir is
    /// insecure or owned by another runtime, the socket is live / foreign,
    /// or the cgroup / spawn setup fails.
    pub fn spawn(
        config: &dyn RuntimeHost,
        managed: &ManagedRuntimeConfig,
    ) -> Result<Self, ServerError> {
        Self::spawn_with(config, managed, CpuController::Require)
    }

    /// [`Self::spawn`] with an explicit policy for a `cpu` controller that
    /// cannot be handed down to the runtime ([`delegate_cpu_controller`],
    /// run right after the owned subtree exists, before anything starts).
    ///
    /// # Errors
    /// As [`Self::spawn`], plus [`ErrorCode::CgroupCpuUnavailable`] under
    /// [`CpuController::Require`].
    pub fn spawn_with(
        config: &dyn RuntimeHost,
        managed: &ManagedRuntimeConfig,
        cpu: CpuController,
    ) -> Result<Self, ServerError> {
        let runtime_exe = resolve_runtime_exe(managed)?;
        runtime_exe.check()?;
        let run_dir = rt_run_dir(config)?.to_path_buf();
        let RuntimeMode::Rt { socket } = config.runtime() else {
            return Err(err_config(
                "--spawn-runtime requires the rustkube-rt runtime",
            ));
        };
        let run = prepare_run_dir(&run_dir)?;
        let run_lock = lock_run_dir(&run)?;
        // R4 P1-1: recorded with the subtree, so the next start finds this
        // instance's pins whatever `--node-name` it is given. R5 P1: the
        // exact directory the loader is handed, never probed away.
        let recorded_pin_dir = RecordedPinDir::for_loader(config.socket_lb_loader_pin_dir());
        let mut notes: Vec<String> = Vec::new();
        if let Some(Recorded {
            record,
            anchor,
            cgroup: Some(cgroup),
        }) = adopt_or_stop_recorded(
            &run,
            config,
            managed,
            &runtime_exe,
            socket,
            &recorded_pin_dir,
            &mut notes,
        )? {
            return Ok(Self::adopted(
                anchor,
                socket.clone(),
                cgroup,
                (run, run_lock),
                &record,
                &notes,
            ));
        }
        check_socket_path_free(socket)?;
        // Not adopted: the anchor record (if any) names nothing to keep.
        run.unlink(ANCHOR_STATE_FILE)?;
        let configured_pin_dir = config.socket_lb_pin_dir();
        // R3 P1-3 / R4 P1-1: a crashed predecessor's subtree is retired
        // here, and so are its socket-LB pins — from the pin directory its
        // record names (and the configured one).
        let (recovered, released) = recover_recorded_cgroup_releasing_pins(
            &run,
            &managed.cgroup_parent,
            configured_pin_dir.as_deref(),
        )?;
        notes.extend(describe_recovery(&recovered, &released));
        let socket_lb_pin_dir = recorded_pin_dir.dir().map(Path::to_path_buf);
        rustkube_server_base::fs::ensure_private_dir(config.data_dir())?;
        let log_path = config.data_dir().join(RT_LOG_FILE);
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| err_server(format!("open {}: {e}", log_path.display())))?;
        let log_err = log
            .try_clone()
            .map_err(|e| err_server(format!("dup {}: {e}", log_path.display())))?;

        let cgroup = OwnedCgroup::create(&managed.cgroup_parent)?;
        // Rollback of a failed spawn BEFORE anything was started: no process
        // can be in flight, so only the subtree's removal gates the record.
        let rollback = |e: ServerError| rollback_spawn(&cgroup, &run, Ok(()), e);
        let cpu_warning = match delegate_cpu_controller(&managed.cgroup_parent) {
            Ok(()) => None,
            Err(e) if cpu == CpuController::WarnIfUnavailable => Some(e),
            Err(e) => return Err(rollback(e)),
        };
        write_record(
            &run,
            &RecoveryRecord::new(&run, &cgroup).with_pin_dir(recorded_pin_dir),
        )
        .map_err(rollback)?;
        // This server is the CHILD SUBREAPER of its own runtime: when the
        // anchor dies (its `SIGTERM` disposition is the default) before it
        // reaped an rt generation, the orphan is re-parented HERE — never to
        // an unrelated PID 1 / harness subreaper that may itself be blocked
        // waiting for this very process — so the shutdown can reap its zombie
        // ([`reap_adopted`]) and confirm the process group empty (Rule 6:
        // `SIGTERM` teardown must exit 0, not time out on a foreign zombie).
        rustix::process::set_child_subreaper(Some(rustix::process::getpid())).map_err(|e| {
            rollback(err_server(format!(
                "prctl(PR_SET_CHILD_SUBREAPER) for the managed runtime: {e}"
            )))
        })?;
        let anchor_name = format!("rustkube-anchor-{}", std::process::id());
        let argv =
            anchor_argv_for(config, cgroup.path(), &runtime_exe, &anchor_name).map_err(rollback)?;
        let mut anchor = runtime_exe
            .anchor_command()
            .args(&argv)
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(log_err)
            // pgid == anchor pid: every rt generation inherits it.
            .process_group(0)
            .spawn()
            .map_err(|e| rollback(err_server(format!("spawn rustkube-anchor: {e}"))))?;
        // The child is unreaped, so its pid cannot have been recycled yet.
        let anchor_pid = i32::try_from(anchor.id()).unwrap_or(i32::MAX);
        let anchor_fd = match PidWatch::open(anchor_pid) {
            Ok(w) => w,
            Err(e) => {
                // The anchor (and possibly rt) is running OUTSIDE the owned
                // cgroup: the record may only go once their exits are
                // confirmed AND the subtree is removed.
                let stopped = stop_unpinned_anchor(&mut anchor, anchor_pid, KILL_CONFIRM);
                return Err(rollback_spawn(
                    &cgroup,
                    &run,
                    stopped,
                    err_server(format!("pidfd_open rustkube-anchor: {e}")),
                ));
            }
        };
        // F-127: what lets the next start ADOPT this runtime. It must be
        // durable BEFORE the runtime is accepted: after a detach, a start
        // without it would find a live rt.sock it cannot prove is ours and
        // refuse to start until someone intervenes by hand. On failure the
        // fresh runtime (nothing runs in it yet) is stopped again, and
        // startup fails.
        if let Err(e) = write_anchor_record(&run, &cgroup, &anchor_fd) {
            drop(anchor_fd);
            return Err(rollback_unrecorded(
                &mut anchor,
                anchor_pid,
                &cgroup,
                &run,
                &e,
            ));
        }
        let recovery = (!notes.is_empty()).then(|| notes.join("; "));
        Ok(Self {
            anchor: AnchorProc::Spawned(anchor),
            anchor_fd,
            socket: socket.clone(),
            cgroup,
            run_dir: run,
            rt: None,
            _run_lock: run_lock,
            proc_root: PathBuf::from("/proc"),
            socket_lb_pin_dir,
            recovery,
            cpu_warning,
        })
    }

    /// The adopted runtime of a previous instance (see [`Self::spawn`]).
    /// `notes`: what the adoption did first (e.g. it waited for the
    /// anchor's rt respawn, F-128), reported after the adoption line.
    fn adopted(
        anchor_fd: PidWatch,
        socket: PathBuf,
        cgroup: OwnedCgroup,
        (run_dir, run_lock): (RunDir, File),
        record: &RecoveryRecord,
        notes: &[String],
    ) -> Self {
        // Read-only: the adopted runtime's pods keep running either way.
        let cpu_warning = adopted_cpu_warning(&rustkube_rt::cgroup::CgroupFs, cgroup.path());
        let mut recovery = format!(
            "adopted the running runtime of a previous instance: rustkube-anchor pid {} keeps \
             its pods in {}",
            anchor_fd.pid,
            cgroup.path().display()
        );
        for n in notes {
            recovery.push_str("; ");
            recovery.push_str(n);
        }
        Self {
            anchor: AnchorProc::Adopted,
            anchor_fd,
            socket,
            cgroup,
            run_dir,
            rt: None,
            _run_lock: run_lock,
            proc_root: PathBuf::from("/proc"),
            socket_lb_pin_dir: record.socket_lb_pin_dir.dir().map(Path::to_path_buf),
            recovery: Some(recovery),
            cpu_warning,
        }
    }

    /// Why the `cpu` controller could not be handed down to the runtime
    /// (only with [`CpuController::WarnIfUnavailable`]; CPU-limited pods
    /// then fail). Report it once at startup.
    #[must_use]
    pub fn cpu_warning(&self) -> Option<&ServerError> {
        self.cpu_warning.as_ref()
    }

    /// What starting did about a previous instance's runtime (adopted it,
    /// stopped it, or recovered its subtree and socket-LB `cg-<id>` pin
    /// directories), or `None` when there was nothing to do.
    #[must_use]
    pub fn recovery(&self) -> Option<&str> {
        self.recovery.as_deref()
    }

    /// `true` when this runtime was adopted from a previous instance
    /// rather than spawned by this server.
    #[must_use]
    pub fn is_adopted(&self) -> bool {
        matches!(self.anchor, AnchorProc::Adopted)
    }

    /// The anchor's pid (also the process-group id of every rt generation).
    #[must_use]
    pub fn anchor_pid(&self) -> u32 {
        u32::try_from(self.anchor_fd.pid).unwrap_or(0)
    }

    /// Lets the runtime — anchor, rt and every pod — keep running without
    /// this server: the pidfds, the pinned subtree fd and the run-dir lock
    /// are released, the anchor is neither signalled nor waited for, and the
    /// recovery and anchor records stay, so the next start ADOPTS it
    /// ([`Self::spawn`]). Returns a status line.
    #[must_use]
    pub fn detach(self) -> String {
        let pid = self.anchor_fd.pid;
        if self.anchor_fd.has_exited() {
            format!("pid={pid} already exited; recovery record kept for the next start")
        } else {
            format!(
                "pid={pid} detached: the runtime keeps running with its pods (the next start \
                 adopts it; --stop-runtime-on-exit stops it instead)"
            )
        }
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

    /// A `dup` of the owned subtree's pinned, identity-verified root fd
    /// (offline pod teardown works relative to it, never by pathname).
    ///
    /// # Errors
    /// [`ServerError`] when the fd cannot be duplicated.
    pub fn owned_cgroup_fd(&self) -> Result<OwnedFd, ServerError> {
        self.cgroup.try_clone_fd().map_err(|e| {
            err_server(format!(
                "dup owned cgroup fd {}: {e}",
                self.cgroup.path().display()
            ))
        })
    }

    fn anchor_pid_i32(&self) -> i32 {
        self.anchor_fd.pid
    }

    /// Waits until OUR `rustkube-rt` serves `rt.sock`: non-blocking connects
    /// every 20 ms, the anchor's pidfd checked on every poll (it is never
    /// reaped here), and the listener's `SO_PEERCRED` must name a direct
    /// child of our anchor running as our euid (a foreign listener — or a
    /// live listener of another socket type — fails readiness immediately).
    ///
    /// # Errors
    /// [`ServerError`] when the anchor exits, a foreign process answers, or
    /// `timeout` elapses.
    pub async fn wait_ready(&mut self, timeout: Duration) -> Result<(), ServerError> {
        let deadline = Instant::now() + timeout;
        let anchor = self.anchor_pid_i32();
        let euid = rustix::process::geteuid().as_raw();
        loop {
            if self.anchor_fd.has_exited() {
                return Err(err_server(format!(
                    "rustkube-anchor (pid {anchor}) exited during startup; see <data-dir>/{RT_LOG_FILE}"
                )));
            }
            let last = match probe_rt_socket(&self.socket) {
                SocketProbe::Live { pid, uid } => {
                    let parent = proc_stat(pid);
                    if uid == euid && parent.as_ref().is_some_and(|s| s.ppid == anchor) {
                        let watch = PidWatch::open(pid).map_err(|e| {
                            err_server(format!("pidfd_open rustkube-rt {pid}: {e}"))
                        })?;
                        // Re-check once the pid is pinned (no pid-reuse race).
                        if proc_stat(pid).is_some_and(|s| s.ppid == anchor) {
                            self.rt = Some(watch);
                            return Ok(());
                        }
                    }
                    return Err(err_server(format!(
                        "{} is served by pid {pid} (uid {uid}, parent {:?}), not by our rustkube-rt \
                         (a child of rustkube-anchor pid {anchor}); refusing a foreign runtime",
                        self.socket.display(),
                        parent.map(|s| s.ppid)
                    )));
                }
                SocketProbe::WrongType => {
                    return Err(err_server(format!(
                        "{} is served by a live listener of another socket type, not by our \
                         rustkube-rt; refusing a foreign runtime",
                        self.socket.display()
                    )));
                }
                SocketProbe::Busy => "listen backlog full".to_owned(),
                SocketProbe::Stale => "connection refused (stale socket)".to_owned(),
                SocketProbe::Missing => "no socket yet".to_owned(),
                SocketProbe::Unusable(e) => e,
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

    /// A watch resolving when the anchor exits — at ANY point of startup or
    /// serving (the server then shuts down with a failure). It is a `dup` of
    /// the supervision pidfd retained since `spawn` (never a re-open).
    ///
    /// # Errors
    /// [`ServerError`] when the pidfd cannot be duplicated.
    pub fn exit_watch(&self) -> Result<AnchorExitWatch, ServerError> {
        self.anchor_fd
            .try_clone()
            .map(AnchorExitWatch)
            .map_err(|e| err_server(format!("dup rustkube-anchor pidfd: {e}")))
    }

    /// [`Self::shutdown_with_grace`] with [`STOP_GRACE`].
    ///
    /// # Errors
    /// See [`Self::shutdown_with_grace`].
    pub async fn shutdown(self) -> Result<String, ServerError> {
        self.shutdown_with_grace(STOP_GRACE).await
    }

    /// Pins (pidfd, `pgrp` re-checked) every live member of the anchor's
    /// process group not pinned yet, plus the `SO_PEERCRED` owner of
    /// `rt.sock` when it is a member.
    ///
    /// Each newly pinned member that [`is_adoptable`] (the anchor's child, or a
    /// runtime process already re-parented to this server) is also recorded
    /// (a `dup` of its pidfd) in `adopted`, the only processes the final stop
    /// ever reaps besides the anchor ([`reap_adopted`]).
    fn pin_group(
        &self,
        pgid: i32,
        members: &mut Vec<PidWatch>,
        adopted: &mut Vec<PidWatch>,
        probe_socket: bool,
    ) {
        let me = rustix::process::getpid().as_raw_nonzero().get();
        // Best effort: an incomplete scan only pins fewer members here; the
        // exit confirmation below never treats it as "none left".
        let mut cands = live_group_members(pgid).unwrap_or_default();
        if probe_socket {
            if let SocketProbe::Live { pid, .. } = probe_rt_socket(&self.socket) {
                cands.push(pid);
            }
        }
        for pid in cands {
            if pid == pgid || members.iter().any(|w| w.pid == pid) {
                continue;
            }
            if let Ok(w) = PidWatch::open(pid) {
                // Re-checked once the pid is pinned (no pid-reuse race).
                if let Some(st) = proc_stat(pid).filter(|s| s.pgrp == pgid) {
                    if is_adoptable(&st, pgid, me) {
                        if let Ok(dup) = w.try_clone() {
                            adopted.push(dup);
                        }
                    }
                    members.push(w);
                }
            }
        }
    }

    /// Waits (never blocking, re-scanning the process group every tick)
    /// until the anchor, every pinned member and every live group member
    /// exited, or `deadline` passed. Returns whether all exited.
    async fn wait_all_exited(
        &self,
        pgid: i32,
        members: &mut Vec<PidWatch>,
        adopted: &mut Vec<PidWatch>,
        deadline: tokio::time::Instant,
    ) -> bool {
        loop {
            self.pin_group(pgid, members, adopted, false);
            let done = self.anchor_fd.has_exited()
                && members.iter().all(PidWatch::has_exited)
                && live_group_members(pgid).is_ok_and(|m| m.is_empty());
            if done {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            // PERF-ALLOW(fast-polling-timer): bounded shutdown wait, one /proc scan per tick
            tokio::time::sleep(PIDFD_POLL).await;
        }
    }

    /// Stops the anchor and EVERY `rustkube-rt` generation it ever spawned
    /// (all share its process group, even re-parented after the anchor's
    /// death): `SIGTERM` to the anchor, then — within `grace`, re-scanning
    /// the group — waits for all of them; past it `SIGKILL`s the anchor and
    /// every pinned pidfd. The exits are then confirmed by
    /// [`stop_group_then_reap`] (bounded by [`KILL_CONFIRM`]): group
    /// `SIGKILL`s only while the anchor is unreaped, the reap only once no
    /// other member (alive or zombie) is left, then a single read-only
    /// `kill(-pgid, 0)` that must report `ESRCH` — an unreaped member left
    /// in the group is NEVER reported as a confirmed exit. Then `cgroup.kill`s
    /// and removes the owned subtree; the recovery record is deleted ONLY
    /// when the process exits were confirmed AND the subtree was removed.
    /// Returns the anchor's exit status description.
    ///
    /// # Errors
    /// [`ServerError`] when a process cannot be confirmed dead, a signal
    /// fails, the anchor cannot be reaped in time, or the owned subtree
    /// cannot be reaped (every step is still attempted).
    pub async fn shutdown_with_grace(mut self, grace: Duration) -> Result<String, ServerError> {
        let spawned = match core::mem::replace(&mut self.anchor, AnchorProc::Adopted) {
            AnchorProc::Spawned(child) => child,
            AnchorProc::Adopted => return Box::pin(self.shutdown_adopted(grace)).await,
        };
        let pgid = self.anchor_pid_i32();
        let mut errors: Vec<String> = Vec::new();
        let already = self.anchor_fd.has_exited();
        // Every rt we know: the one pinned at readiness plus every live
        // member of the anchor's process group — found even after the
        // anchor died (the group id is held by the unreaped anchor).
        let mut members: Vec<PidWatch> = self.rt.take().into_iter().collect();
        // The rt verified at readiness was the anchor's child: adoptable.
        let mut adopted: Vec<PidWatch> =
            members.iter().filter_map(|w| w.try_clone().ok()).collect();
        self.pin_group(pgid, &mut members, &mut adopted, true);
        let deadline = tokio::time::Instant::now() + grace;
        if !already {
            if let Err(e) = self.anchor_fd.signal(Signal::TERM) {
                errors.push(format!("SIGTERM rustkube-anchor: {e}"));
            }
        }
        let mut killed = false;
        if !self
            .wait_all_exited(pgid, &mut members, &mut adopted, deadline)
            .await
        {
            killed = true;
            if let Err(e) = self.anchor_fd.signal(Signal::KILL) {
                errors.push(format!("SIGKILL rustkube-anchor: {e}"));
            }
            for m in &members {
                if let Err(e) = m.signal(Signal::KILL) {
                    errors.push(format!("SIGKILL rustkube-rt pid {}: {e}", m.pid));
                }
            }
        }
        let stopped: Vec<i32> = members.iter().map(|m| m.pid).collect();
        drop(members);
        // The authoritative stop (see `stop_group_then_reap`): `SIGKILL`s to
        // `-pgid` ONLY while the anchor is unreaped, until no other member —
        // alive OR zombie — is left; then the reap; then ONE read-only
        // `kill(-pgid, 0)` that must report `ESRCH`. Bounded, blocking ticks.
        let mut anchor = spawned;
        let proc_root = self.proc_root;
        let stop = tokio::task::spawn_blocking(move || {
            stop_group_then_reap(
                &mut anchor,
                pgid,
                KILL_CONFIRM,
                &proc_root,
                &adopted,
                &mut |_| {},
            )
        })
        .await;
        let status = match stop {
            Ok((reaped, confirmed)) => {
                if let Err(e) = confirmed {
                    errors.push(format!(
                        "rustkube-anchor / rustkube-rt process group not confirmed empty: {e}"
                    ));
                }
                match reaped {
                    Some(s) if already => format!("already exited ({s})"),
                    Some(s) if killed => format!("{s} (SIGKILL)"),
                    Some(s) => format!("{s}"),
                    None => "unreaped".to_owned(),
                }
            }
            Err(e) => {
                errors.push(format!("process-group stop task: {e}"));
                "unconfirmed".to_owned()
            }
        };

        retire_owned_subtree(
            self.cgroup,
            self.run_dir,
            self.socket_lb_pin_dir,
            errors,
            &status,
            &stopped,
        )
        .await
    }

    /// [`Self::shutdown_with_grace`] of an ADOPTED runtime: `SIGTERM` to the
    /// anchor through its pidfd, then — within `grace`, re-pinning the
    /// group's runtime processes every tick — waits for it and every rt
    /// generation; past it [`kill_adopted_group`] `SIGKILL`s them through
    /// their pidfds (never `kill(-pgid)`: the anchor is not our child, so its
    /// pid does not pin the group id for us). Then the owned subtree is
    /// `cgroup.kill`ed and removed as for a spawned runtime.
    async fn shutdown_adopted(mut self, grace: Duration) -> Result<String, ServerError> {
        let pgid = self.anchor_fd.pid;
        let mut errors: Vec<String> = Vec::new();
        let already = self.anchor_fd.has_exited();
        let mut members: Vec<PidWatch> = self.rt.take().into_iter().collect();
        pin_runtime_members(&self.proc_root, pgid, &mut members);
        if !already {
            if let Err(e) = self.anchor_fd.signal(Signal::TERM) {
                errors.push(format!("SIGTERM rustkube-anchor: {e}"));
            }
        }
        let deadline = tokio::time::Instant::now() + grace;
        let mut killed = false;
        loop {
            pin_runtime_members(&self.proc_root, pgid, &mut members);
            if adopted_group_gone(&self.anchor_fd, &members, &self.proc_root) {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                killed = true;
                break;
            }
            // PERF-ALLOW(fast-polling-timer): bounded shutdown wait, one /proc scan per tick
            tokio::time::sleep(PIDFD_POLL).await;
        }
        if killed {
            let anchor = self
                .anchor_fd
                .try_clone()
                .map_err(|e| err_server(format!("dup rustkube-anchor pidfd: {e}")))?;
            let proc_root = self.proc_root.clone();
            let mut pinned = core::mem::take(&mut members);
            let stop = tokio::task::spawn_blocking(move || {
                let r = kill_adopted_group(&anchor, &mut pinned, KILL_CONFIRM, &proc_root);
                (r, pinned)
            })
            .await;
            match stop {
                Ok((r, pinned)) => {
                    members = pinned;
                    if let Err(e) = r {
                        errors.push(e);
                    }
                }
                Err(e) => errors.push(format!("adopted process-group stop task: {e}")),
            }
        }
        let stopped: Vec<i32> = members.iter().map(|m| m.pid).collect();
        let status = match (already, killed) {
            (true, _) => "already exited (adopted)".to_owned(),
            (false, true) => "stopped (adopted, SIGKILL)".to_owned(),
            (false, false) => "stopped (adopted)".to_owned(),
        };
        retire_owned_subtree(
            self.cgroup,
            self.run_dir,
            self.socket_lb_pin_dir,
            errors,
            &status,
            &stopped,
        )
        .await
    }
}

/// The common end of both shutdowns: `cgroup.kill` + removal of the owned
/// subtree is attempted in any case (it also stops container processes);
/// its socket-LB pins are released once it is confirmed removed; the
/// recovery and anchor records are deleted only if `errors` is empty (the
/// process exits were confirmed) AND the reap succeeded.
async fn retire_owned_subtree(
    cgroup: OwnedCgroup,
    run_dir: RunDir,
    pin_dir: Option<PathBuf>,
    mut errors: Vec<String>,
    status: &str,
    stopped: &[i32],
) -> Result<String, ServerError> {
    let processes_confirmed = errors.is_empty();
    let reaped = tokio::task::spawn_blocking(move || {
        cgroup.reap(Duration::from_secs(5))?;
        // R3 P1-3: the subtree is confirmed removed (retired): release
        // its socket-LB pins before the record goes, so a failure (R4
        // P1-1: including `EACCES` / `EPERM`) is retried by the next
        // instance's crash recovery.
        let ino = cgroup.identity().1;
        let mut released = None;
        if let Some(dir) = pin_dir.as_deref() {
            if release_socket_lb_pins(dir, ino)? {
                released = Some(rk_proxy::rk_proxy_ebpf::cgroup_pin_dir(dir, ino));
            }
        }
        if processes_confirmed {
            run_dir.unlink(ANCHOR_STATE_FILE)?;
            run_dir.unlink(OWNED_CGROUP_STATE_FILE)?;
        }
        Ok::<Option<PathBuf>, ServerError>(released)
    })
    .await
    .map_err(|e| err_server(format!("cgroup reap task: {e}")))
    .and_then(|r| r);
    let mut released = None;
    match reaped {
        Err(e) => errors.push(format!("{e} (recovery record kept)")),
        Ok(r) => {
            released = r;
            if !processes_confirmed {
                errors.push("recovery record kept (process exits unconfirmed)".to_owned());
            }
        }
    }
    if errors.is_empty() {
        let status = if stopped.is_empty() {
            status.to_owned()
        } else {
            format!("{status}; process-group members {stopped:?} stopped")
        };
        Ok(match released {
            Some(dir) => format!("{status}; socket-LB pins {} released", dir.display()),
            None => status,
        })
    } else {
        Err(err_server(format!(
            "managed runtime shutdown (anchor {status}): {}",
            errors.join("; ")
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// Test stand-in for `rustkube_server_single::ServerConfig`: the fields
    /// these tests set, with `ServerConfig::new`'s defaults, and the same
    /// [`RuntimeHost`] rules. The production rules themselves are tested in
    /// `rustkube_server_single::config` (`socket_lb_loader_pin_dir_rules`).
    #[derive(Clone, Debug)]
    pub(super) struct ServerConfig {
        pub(super) data_dir: PathBuf,
        pub(super) log_root: Option<PathBuf>,
        pub(super) runtime: RuntimeMode,
        pub(super) node_name: String,
        pub(super) proxy_bpf_pin_root: PathBuf,
        pub(super) proxy_mode: rk_proxy::ProxyMode,
        pub(super) enable_proxy: bool,
        pub(super) disable_agent: bool,
    }

    impl ServerConfig {
        pub(super) fn new(data_dir: impl Into<PathBuf>) -> Self {
            Self {
                data_dir: data_dir.into(),
                log_root: None,
                runtime: RuntimeMode::Rt {
                    socket: PathBuf::from("/run/rustkube/rt.sock"),
                },
                node_name: "rustkube-node".to_owned(),
                proxy_bpf_pin_root: PathBuf::from(rk_proxy::rk_proxy_ebpf::DEFAULT_PIN_ROOT),
                proxy_mode: rk_proxy::ProxyMode::Nftables,
                enable_proxy: true,
                disable_agent: false,
            }
        }
    }

    impl RuntimeHost for ServerConfig {
        fn data_dir(&self) -> &Path {
            &self.data_dir
        }

        fn log_root(&self) -> PathBuf {
            self.log_root
                .clone()
                .unwrap_or_else(|| self.data_dir.join("logs"))
        }

        fn runtime(&self) -> &RuntimeMode {
            &self.runtime
        }

        fn socket_lb_pin_dir(&self) -> Option<PathBuf> {
            rk_proxy::rk_proxy_ebpf::EbpfConfig::node_pin_dir_in(
                &self.proxy_bpf_pin_root,
                &self.node_name,
            )
        }

        fn socket_lb_loader_pin_dir(&self) -> Option<PathBuf> {
            let hybrid = !self.disable_agent
                && self.enable_proxy
                && matches!(self.runtime, RuntimeMode::Rt { .. })
                && self.proxy_mode == rk_proxy::ProxyMode::Hybrid;
            if hybrid {
                self.socket_lb_pin_dir()
            } else {
                None
            }
        }
    }

    /// Where [`write_state`] fails on purpose ([`with_state_fault`]).
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum StateFault {
        /// Writing the temporary file fails.
        Write,
        /// The run-dir `fsync` after the rename fails.
        DirSync,
    }

    thread_local! {
        static STATE_FAULT: Cell<Option<(&'static str, StateFault)>> = const { Cell::new(None) };
        static ADOPT_WAIT_OVERRIDE: Cell<Option<Duration>> = const { Cell::new(None) };
        static PROC_FAULT: Cell<Option<ProcFault>> = const { Cell::new(None) };
    }

    /// What the adoption check cannot read ([`with_proc_fault`]).
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum ProcFault {
        /// `/proc/<pid>/stat` and `status` of this pid.
        Identity(i32),
        /// This boot's id.
        BootId,
    }

    /// `true` when this thread makes `pid`'s `/proc` identity unreadable.
    pub(super) fn identity_unreadable(pid: i32) -> bool {
        PROC_FAULT.with(|f| f.get() == Some(ProcFault::Identity(pid)))
    }

    /// `true` when this thread makes the adoption check's boot id unreadable.
    pub(super) fn boot_id_unreadable() -> bool {
        PROC_FAULT.with(|f| f.get() == Some(ProcFault::BootId))
    }

    /// Runs `f` with `fault` injected into the adoption check (this thread
    /// only).
    fn with_proc_fault<T>(fault: ProcFault, f: impl FnOnce() -> T) -> T {
        PROC_FAULT.with(|c| c.set(Some(fault)));
        let r = f();
        PROC_FAULT.with(|c| c.set(None));
        r
    }

    /// `true` when this thread injects `at` into writes of `name`.
    pub(super) fn state_fault(name: &str, at: StateFault) -> bool {
        STATE_FAULT.with(|f| f.get().is_some_and(|(n, s)| n == name && s == at))
    }

    /// [`ADOPT_WAIT`] as set by [`with_adopt_wait`] on this thread.
    pub(super) fn adopt_wait_override() -> Option<Duration> {
        ADOPT_WAIT_OVERRIDE.with(Cell::get)
    }

    /// Runs `f` with writes of `name` failing at `at` (this thread only).
    fn with_state_fault<T>(name: &'static str, at: StateFault, f: impl FnOnce() -> T) -> T {
        STATE_FAULT.with(|c| c.set(Some((name, at))));
        let r = f();
        STATE_FAULT.with(|c| c.set(None));
        r
    }

    /// Runs `f` with [`ADOPT_WAIT`] set to `d` (this thread only).
    fn with_adopt_wait<T>(d: Duration, f: impl FnOnce() -> T) -> T {
        ADOPT_WAIT_OVERRIDE.with(|c| c.set(Some(d)));
        let r = f();
        ADOPT_WAIT_OVERRIDE.with(|c| c.set(None));
        r
    }

    fn rt_cfg(socket: &Path) -> ServerConfig {
        let mut cfg = ServerConfig::new("/var/lib/rk");
        cfg.runtime = RuntimeMode::Rt {
            socket: socket.to_path_buf(),
        };
        cfg
    }

    /// F-109 negative test: a package replacement swaps the installed path for
    /// a different program between generations, yet the anchor the server
    /// spawns is still the very executable that is running. `/bin/true`
    /// stands in for the new file; the child must instead be this test binary,
    /// proven by libtest listing this test's own name.
    #[test]
    fn self_exe_anchor_runs_the_running_inode_not_the_installed_path() {
        let replaced = RuntimeExe::SelfExe(PathBuf::from("/bin/true"));
        let out = replaced
            .anchor_command()
            .args(["--list", "--format", "terse"])
            .output()
            .unwrap();
        let listed = String::from_utf8_lossy(&out.stdout);
        assert!(
            listed.contains("self_exe_anchor_runs_the_running_inode_not_the_installed_path"),
            "child did not run this executable: {listed:.200}"
        );
    }

    #[test]
    fn self_exe_runtime_runs_rt_and_launch_from_the_multicall_binary() {
        let cfg = rt_cfg(Path::new("/run/rk/rt.sock"));
        let owned = Path::new("/sys/fs/cgroup/rk/rk-managed-1-00");
        let exe = RuntimeExe::SelfExe(PathBuf::from("/usr/local/bin/rustkube"));
        let argv = anchor_argv_for(&cfg, owned, &exe, "a1").unwrap();
        // F-109: every boundary runs the caller's own inode, never the path.
        assert_eq!(
            argv.get(..10).unwrap(),
            [
                "--socket",
                "a1",
                "--",
                SELF_EXE_PROC,
                RT_SUBCOMMAND,
                "--anchor",
                "a1",
                "--run-dir",
                "/run/rk",
                "--launch",
            ]
        );
        assert_eq!(argv.get(10).map(String::as_str), Some(SELF_EXE_PROC));
        assert!(!argv.iter().any(|a| a.contains("/usr/local/bin/rustkube")));
        let cmd = exe.anchor_command();
        assert_eq!(cmd.get_program(), SELF_EXE_PROC);
        assert_eq!(
            cmd.get_args().next(),
            None,
            "the role comes from argv[0], set by arg0"
        );
        // Missing multicall executable is reported with the fix.
        let err = RuntimeExe::SelfExe(PathBuf::from("/nonexistent/rustkube"))
            .check()
            .unwrap_err();
        assert!(
            err.message().contains("rustkube server"),
            "{}",
            err.message()
        );
    }

    #[test]
    fn self_exe_prefers_standalone_sibling_rustkube_launch_only() {
        let dir = tempfile::tempdir().unwrap();
        let mc = dir.path().join("rustkube");
        std::fs::write(&mc, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&mc, std::fs::Permissions::from_mode(0o755)).unwrap();
        let exe = RuntimeExe::SelfExe(mc.clone());

        // 1. Absent sibling -> falls back to /proc/self/exe.
        assert_eq!(exe.launch_bin(), PathBuf::from(SELF_EXE_PROC));

        // 2. Non-executable regular file -> falls back to /proc/self/exe.
        let launch = dir.path().join("rustkube-launch");
        std::fs::write(&launch, b"not executable").unwrap();
        std::fs::set_permissions(&launch, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(exe.launch_bin(), PathBuf::from(SELF_EXE_PROC));

        // 3. Regular executable standalone sibling -> preferred.
        std::fs::set_permissions(&launch, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(exe.launch_bin(), launch);

        // 4. Symlink back to multicall binary -> ignored, falls back.
        std::fs::remove_file(&launch).unwrap();
        std::os::unix::fs::symlink(&mc, &launch).unwrap();
        assert_eq!(exe.launch_bin(), PathBuf::from(SELF_EXE_PROC));

        // 5. Symlink to /proc/self/exe -> ignored, falls back.
        std::fs::remove_file(&launch).unwrap();
        std::os::unix::fs::symlink(SELF_EXE_PROC, &launch).unwrap();
        assert_eq!(exe.launch_bin(), PathBuf::from(SELF_EXE_PROC));

        // 6. Hardlink to multicall binary -> ignored, falls back.
        std::fs::remove_file(&launch).unwrap();
        std::fs::hard_link(&mc, &launch).unwrap();
        assert_eq!(exe.launch_bin(), PathBuf::from(SELF_EXE_PROC));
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
                "--volume-root",
                "/var/lib/rk/kubelet/pods",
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

    #[test]
    fn anchor_argv_and_adoption_propagate_custom_log_root() {
        let mut cfg = rt_cfg(Path::new("/run/rk/rt.sock"));
        cfg.log_root = Some(PathBuf::from("/var/log/pods"));
        let owned = Path::new("/sys/fs/cgroup/rk/rk-managed-1-00");
        let argv = anchor_argv(&cfg, owned, Path::new("/opt/rk/bin"), "a1").unwrap();
        let expected_rt = &argv[3..];
        let log_root_pos = expected_rt
            .iter()
            .position(|a| a == "--log-root")
            .expect("--log-root flag present");
        assert_eq!(
            expected_rt.get(log_root_pos + 1).map(String::as_str),
            Some("/var/log/pods")
        );
        assert!(
            rt_paths_match(expected_rt, expected_rt),
            "identical custom --log-root adopts cleanly"
        );
        let mut default_cfg = rt_cfg(Path::new("/run/rk/rt.sock"));
        default_cfg.log_root = None;
        let default_argv =
            anchor_argv(&default_cfg, owned, Path::new("/opt/rk/bin"), "a1").unwrap();
        assert!(
            !rt_paths_match(&default_argv[3..], expected_rt),
            "adoption must detect --log-root mismatch between /var/lib/rk/logs and /var/log/pods"
        );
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
        assert_eq!(probe_rt_socket(&path), SocketProbe::Missing);
        // A LIVE stream listener (wrong socket type) is not rt — and not stale.
        let stream = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert_eq!(probe_rt_socket(&path), SocketProbe::WrongType);
        drop(stream);
        assert_eq!(probe_rt_socket(&path), SocketProbe::Stale);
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

    /// R2 P1-1: a LIVE `SOCK_STREAM` listener at `rt.sock` (a seqpacket
    /// probe gets `EPROTOTYPE`) refuses startup and is never unlinked — nor
    /// is a socket the probe cannot reach (`EACCES`).
    #[test]
    fn a_live_stream_listener_at_rt_sock_refuses_startup_and_is_never_unlinked() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        for b in RUNTIME_BINARIES {
            std::fs::write(bin.join(b), b"").unwrap();
        }
        let run = dir.path().join("run");
        let run_dir = prepare_run_dir(&run).unwrap();
        drop(run_dir);
        let sock = run.join("rt.sock");
        let stream = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let err = check_socket_path_free(&sock).unwrap_err();
        assert!(err.message().contains("another socket type"), "{err}");
        let mut cfg = rt_cfg(&sock);
        cfg.data_dir = dir.path().join("data");
        let cg_parent = dir.path().join("cg");
        let managed = ManagedRuntimeConfig {
            bin_dir: Some(bin),
            cgroup_parent: cg_parent.clone(),
            stop_on_exit: false,
        };
        let err = ManagedRuntime::spawn(&cfg, &managed).unwrap_err();
        assert!(err.message().contains("another socket type"), "{err}");
        assert!(sock.exists(), "never unlinked");
        std::os::unix::net::UnixStream::connect(&sock).expect("the stream listener still serves");
        assert!(
            !cg_parent.exists(),
            "nothing created before the checks pass"
        );
        drop(stream);
        if !rustix::process::geteuid().is_root() {
            // EACCES (no write permission on the socket inode): unusable,
            // never replaced.
            let l = std::os::unix::net::UnixListener::bind(dir.path().join("x.sock")).unwrap();
            let x = dir.path().join("x.sock");
            std::fs::set_permissions(&x, std::fs::Permissions::from_mode(0o000)).unwrap();
            assert!(matches!(probe_rt_socket(&x), SocketProbe::Unusable(_)));
            assert!(check_socket_path_free(&x).is_err());
            assert!(x.exists());
            drop(l);
        }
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
        assert!(prepare_run_dir(&fresh).unwrap().created());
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
        // Re-use of our own 0700 dir is fine (same identity, never re-created).
        let a = prepare_run_dir(&fresh).unwrap();
        assert!(!a.created());
        let meta = std::fs::metadata(&fresh).unwrap();
        assert_eq!(a.identity(), (meta.dev(), meta.ino()));
        // An existing private dir with the wrong mode is refused, untouched.
        let other = dir.path().join("priv");
        std::fs::create_dir(&other).unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(prepare_run_dir(&other).is_err());
        assert_eq!(
            std::fs::metadata(&other).unwrap().permissions().mode() & 0o7777,
            0o750
        );
        // A symlinked ANCESTOR (pre-existing) is followed; the final
        // component never is.
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(&shared, &alias).unwrap();
        let via = prepare_run_dir(&alias.join("a/rustkube")).unwrap();
        assert_eq!(via.identity(), a.identity());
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
            stop_on_exit: false,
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
        let run = prepare_run_dir(&dir.path().join("run")).unwrap();
        let first = lock_run_dir(&run).unwrap();
        let err = lock_run_dir(&run).unwrap_err();
        assert!(
            err.message().contains("another managed rustkube runtime"),
            "{err}"
        );
        drop(first);
        lock_run_dir(&run).unwrap();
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
        let run = prepare_run_dir(&dir.path().join("run")).unwrap();
        let stale = OwnedCgroup::create(&parent).unwrap();
        std::fs::create_dir_all(stale.path().join("pod-1")).unwrap();
        write_record(&run, &RecoveryRecord::new(&run, &stale)).unwrap();
        let state = run.path().join(OWNED_CGROUP_STATE_FILE);
        assert_eq!(
            recover_recorded_cgroup(&run, &parent).unwrap(),
            Recovery::Reaped(stale.path().to_path_buf())
        );
        assert!(!stale.path().exists());
        assert!(!state.exists());
        assert!(parent.is_dir());
        // Nothing recorded: no-op.
        assert_eq!(
            recover_recorded_cgroup(&run, &parent).unwrap(),
            Recovery::Nothing
        );

        // The shared parent itself, an existing sibling outside the parent,
        // or a legacy / unrecognised record: refused, never touched.
        let (dev, ino) = run.identity();
        let pmeta = std::fs::metadata(&parent).unwrap();
        let (pdev, pino) = (pmeta.dev(), pmeta.ino());
        let elsewhere = dir.path().join("rk-managed-elsewhere");
        std::fs::create_dir_all(elsewhere.join("pod-y")).unwrap();
        for bogus in [parent.clone(), elsewhere.clone()] {
            let rec = RecoveryRecord {
                run_dir_dev: dev,
                run_dir_ino: ino,
                cgroup_path: bogus,
                cgroup_dev: pdev,
                cgroup_ino: pino,
                socket_lb_pin_dir: RecordedPinDir::Legacy,
            };
            write_record(&run, &rec).unwrap();
            assert!(recover_recorded_cgroup(&run, &parent).is_err());
            assert!(state.exists(), "record kept for the operator");
        }
        assert!(elsewhere.join("pod-y").is_dir(), "never touched");
        // A foreign path that no longer exists: nothing can run there, so
        // only the record is dropped.
        let rec = RecoveryRecord {
            run_dir_dev: dev,
            run_dir_ino: ino,
            cgroup_path: dir.path().join("rk-ebpf-verify-1/rk-managed-2-gone"),
            cgroup_dev: pdev,
            cgroup_ino: pino,
            socket_lb_pin_dir: RecordedPinDir::Legacy,
        };
        write_record(&run, &rec).unwrap();
        assert_eq!(
            recover_recorded_cgroup(&run, &parent).unwrap(),
            Recovery::DroppedStale
        );
        assert!(!state.exists());
        std::fs::write(&state, parent.as_os_str().as_encoded_bytes()).unwrap();
        let err = recover_recorded_cgroup(&run, &parent).unwrap_err();
        assert!(err.message().contains("not a recognised"), "{err}");
        assert!(parent.is_dir());

        // A recorded name that now belongs to a DIFFERENT cgroup (inode
        // mismatch) is dropped without touching it.
        let other = OwnedCgroup::create(&parent).unwrap();
        std::fs::create_dir_all(other.path().join("pod-x")).unwrap();
        let rec = RecoveryRecord {
            cgroup_ino: other.identity().1.wrapping_add(1),
            ..RecoveryRecord::new(&run, &other)
        };
        write_record(&run, &rec).unwrap();
        assert_eq!(
            recover_recorded_cgroup(&run, &parent).unwrap(),
            Recovery::DroppedStale
        );
        assert!(other.path().join("pod-x").is_dir(), "never touched");
        assert!(!state.exists());
    }

    /// R2 P0: a COPIED run dir (its own inode and flock, the same record
    /// bytes) must never kill the original live instance's pods: the
    /// record's run-dir `(st_dev, st_ino)` does not match, so the recorded
    /// cgroup is never touched and the foreign record is dropped.
    #[test]
    fn a_copied_run_dir_never_reaps_the_original_instances_cgroup() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("cg");
        let original = prepare_run_dir(&dir.path().join("run-a")).unwrap();
        let _original_lock = lock_run_dir(&original).unwrap();
        let live = OwnedCgroup::create(&parent).unwrap();
        std::fs::create_dir_all(live.path().join("pod-1/ctr-1")).unwrap();
        // Stand-in for the live subtree's `cgroup.kill`.
        std::fs::write(live.path().join("cgroup.kill"), b"").unwrap();
        write_record(&original, &RecoveryRecord::new(&original, &live)).unwrap();

        // `cp -a run-a run-b`: a new directory carrying the same record.
        let copy = prepare_run_dir(&dir.path().join("run-b")).unwrap();
        std::fs::copy(
            original.path().join(OWNED_CGROUP_STATE_FILE),
            copy.path().join(OWNED_CGROUP_STATE_FILE),
        )
        .unwrap();
        let _copy_lock = lock_run_dir(&copy).expect("the copy has its own flock");
        assert_eq!(
            recover_recorded_cgroup(&copy, &parent).unwrap(),
            Recovery::DroppedForeign
        );
        assert!(
            live.path().join("pod-1/ctr-1").is_dir(),
            "the original instance's pods are untouched"
        );
        assert_eq!(
            std::fs::read(live.path().join("cgroup.kill")).unwrap(),
            b"",
            "the original instance's cgroup was never killed"
        );
        assert!(!copy.path().join(OWNED_CGROUP_STATE_FILE).exists());
        assert!(original.path().join(OWNED_CGROUP_STATE_FILE).exists());

        // The full spawn path from the copy also leaves the original alone.
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        for b in RUNTIME_BINARIES {
            std::fs::write(bin.join(b), b"").unwrap();
        }
        std::fs::copy(
            original.path().join(OWNED_CGROUP_STATE_FILE),
            copy.path().join(OWNED_CGROUP_STATE_FILE),
        )
        .unwrap();
        drop(_copy_lock);
        let mut cfg = rt_cfg(&copy.path().join("rt.sock"));
        cfg.data_dir = dir.path().join("data");
        let managed = ManagedRuntimeConfig {
            bin_dir: Some(bin),
            cgroup_parent: parent.clone(),
            stop_on_exit: false,
        };
        // The empty fake binaries fail to exec: the spawn rolls back ONLY
        // its own new subtree.
        assert!(ManagedRuntime::spawn(&cfg, &managed).is_err());
        assert!(live.path().join("pod-1/ctr-1").is_dir());
        assert_eq!(std::fs::read(live.path().join("cgroup.kill")).unwrap(), b"");

        // The original run dir's own record still recovers its subtree.
        std::fs::remove_file(live.path().join("cgroup.kill")).unwrap();
        assert_eq!(
            recover_recorded_cgroup(&original, &parent).unwrap(),
            Recovery::Reaped(live.path().to_path_buf())
        );
        assert!(!live.path().exists());
    }

    #[test]
    fn proc_stat_parsing_handles_parens_in_comm() {
        let me = i32::try_from(std::process::id()).unwrap();
        let st = proc_stat(me).unwrap();
        assert_eq!(
            st.ppid,
            i32::try_from(std::os::unix::process::parent_id()).unwrap()
        );
        assert_eq!(st.pgrp, rustix::process::getpgrp().as_raw_nonzero().get());
        assert!(!st.is_dead());
        assert!(proc_stat(-1).is_none());
    }

    /// Writes fake `rustkube-anchor` / `rustkube-rt` (Python, run through an
    /// absolute-path shebang so `comm` is the script name) and an empty
    /// `rustkube-launch`. The fake anchor respawns rt whenever it exits (like
    /// the real one), after 50 ms or the seconds in `<bin>/respawn-delay`. The fake rt binds `<run-dir>/rt.sock`, ignores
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
            "#!{}\nimport os, subprocess, sys, time\n\
             argv = sys.argv[sys.argv.index('--') + 1:]\n\
             delay = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), 'respawn-delay')\n\
             while True:\n    subprocess.Popen(argv).wait()\n\
             \x20   try:\n        time.sleep(float(open(delay).read()))\n\
             \x20   except (OSError, ValueError):\n        time.sleep(0.05)\n",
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
            stop_on_exit: false,
        };
        let mut rt = ManagedRuntime::spawn(&cfg, &managed).unwrap();
        let owned = rt.owned_cgroup().to_path_buf();
        assert_eq!(owned.parent(), Some(parent.as_path()));
        let rec = RecoveryRecord::decode(
            &std::fs::read_to_string(run.join(OWNED_CGROUP_STATE_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(rec.cgroup_path, owned);
        let rmeta = std::fs::metadata(&run).unwrap();
        assert_eq!(
            (rec.run_dir_dev, rec.run_dir_ino),
            (rmeta.dev(), rmeta.ino())
        );
        let cmeta = std::fs::metadata(&owned).unwrap();
        assert_eq!((rec.cgroup_dev, rec.cgroup_ino), (cmeta.dev(), cmeta.ino()));
        rt.wait_ready(Duration::from_secs(10)).await.unwrap();
        let rt_pid = rt.rt_pid().expect("rt verified via SO_PEERCRED");
        let anchor = i32::try_from(rt.anchor_pid()).unwrap();
        let st = proc_stat(rt_pid).unwrap();
        assert_eq!(
            (st.comm.as_str(), st.ppid, st.pgrp),
            (RT_COMM, anchor, anchor)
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
        drop(lock_run_dir(&prepare_run_dir(&run).unwrap()).unwrap());
    }

    /// R2 P1-4: rt crashes and the anchor RESPAWNS it (a generation never
    /// seen at readiness), then the anchor itself is `kill -9`ed: the
    /// respawned, stalled rt is re-parented away from the anchor, yet it is
    /// still found through the anchor's process group and killed by
    /// shutdown — nothing escapes, the subtree and record are released.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_respawned_rt_generation_is_killed_after_anchor_death() {
        let dir = tempfile::tempdir().unwrap();
        let Some(bin) = fake_runtime_bins(dir.path()) else {
            return;
        };
        let run = dir.path().join("run/rustkube");
        let mut cfg = rt_cfg(&run.join("rt.sock"));
        cfg.data_dir = dir.path().join("data");
        let parent = dir.path().join("cg");
        let managed = ManagedRuntimeConfig {
            bin_dir: Some(bin),
            cgroup_parent: parent.clone(),
            stop_on_exit: false,
        };
        let mut rt = ManagedRuntime::spawn(&cfg, &managed).unwrap();
        let owned = rt.owned_cgroup().to_path_buf();
        rt.wait_ready(Duration::from_secs(10)).await.unwrap();
        let gen1 = rt.rt_pid().unwrap();
        let anchor = i32::try_from(rt.anchor_pid()).unwrap();
        // rt crashes; the anchor respawns a second generation.
        rustix::process::kill_process(Pid::from_raw(gen1).unwrap(), Signal::KILL).unwrap();
        let t0 = Instant::now();
        let gen2 = loop {
            let kids: Vec<i32> = live_group_members(anchor)
                .unwrap()
                .into_iter()
                .filter(|&p| p != anchor && p != gen1)
                .filter(|&p| proc_stat(p).is_some_and(|s| s.comm == RT_COMM && s.ppid == anchor))
                .collect();
            if let Some(&p) = kids.first() {
                break p;
            }
            assert!(t0.elapsed() < Duration::from_secs(10), "rt never respawned");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        // Then the anchor dies: gen2 is re-parented (no longer its child).
        let watch = rt.exit_watch().unwrap();
        rustix::process::kill_process(Pid::from_raw(anchor).unwrap(), Signal::KILL).unwrap();
        tokio::time::timeout(Duration::from_secs(5), watch.exited())
            .await
            .expect("anchor exit detected");
        let t0 = Instant::now();
        while proc_stat(gen2).is_some_and(|s| s.ppid == anchor) {
            assert!(t0.elapsed() < Duration::from_secs(5));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(alive(gen2), "respawned rt survives its anchor (stalled)");
        assert_eq!(proc_stat(gen2).unwrap().pgrp, anchor);

        rt.shutdown_with_grace(Duration::from_millis(300))
            .await
            .unwrap();
        assert!(
            !alive(gen2),
            "the respawned generation never escapes shutdown"
        );
        assert!(live_group_members(anchor).unwrap().is_empty());
        assert!(!owned.exists());
        assert!(!run.join(OWNED_CGROUP_STATE_FILE).exists());
    }

    /// Rule 6 (`rt-sigterm-exit-0`): `SIGTERM` kills the anchor (default
    /// disposition) BEFORE it reaps its rt. The orphan is re-parented to THIS
    /// process — the managed runtime's child subreaper, never a foreign PID 1 /
    /// harness subreaper blocked waiting for us — and once it exited its zombie
    /// is reaped by the shutdown itself: the stop is confirmed promptly instead
    /// of timing out after [`KILL_CONFIRM`] on a zombie nobody reaps.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sigterm_teardown_reaps_the_rt_orphaned_to_this_child_subreaper() {
        let dir = tempfile::tempdir().unwrap();
        let Some(bin) = fake_runtime_bins(dir.path()) else {
            return;
        };
        let run = dir.path().join("run/rustkube");
        let mut cfg = rt_cfg(&run.join("rt.sock"));
        cfg.data_dir = dir.path().join("data");
        let managed = ManagedRuntimeConfig {
            bin_dir: Some(bin),
            cgroup_parent: dir.path().join("cg"),
            stop_on_exit: false,
        };
        let mut rt = ManagedRuntime::spawn(&cfg, &managed).unwrap();
        let owned = rt.owned_cgroup().to_path_buf();
        rt.wait_ready(Duration::from_secs(10)).await.unwrap();
        let rt_pid = rt.rt_pid().unwrap();
        let anchor = i32::try_from(rt.anchor_pid()).unwrap();
        let me = rustix::process::getpid().as_raw_nonzero().get();

        // `SIGTERM` the anchor: it dies at once, without reaping rt.
        let watch = rt.exit_watch().unwrap();
        rustix::process::kill_process(Pid::from_raw(anchor).unwrap(), Signal::TERM).unwrap();
        tokio::time::timeout(Duration::from_secs(5), watch.exited())
            .await
            .expect("anchor exit detected");
        let t0 = Instant::now();
        while proc_stat(rt_pid).is_some_and(|s| s.ppid == anchor) {
            assert!(
                t0.elapsed() < Duration::from_secs(5),
                "rt never re-parented"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let st = proc_stat(rt_pid).unwrap();
        assert_eq!(
            (st.ppid, st.pgrp),
            (me, anchor),
            "the orphaned rt is re-parented to the server (its child subreaper)"
        );
        // rt exits on its own (anchor EOF in the real runtime): OUR zombie now.
        rustix::process::kill_process(Pid::from_raw(rt_pid).unwrap(), Signal::KILL).unwrap();
        let t0 = Instant::now();
        while alive(rt_pid) {
            assert!(t0.elapsed() < Duration::from_secs(5));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(proc_stat(rt_pid).map(|s| s.state), Some(b'Z'));

        let started = Instant::now();
        let status = rt
            .shutdown_with_grace(Duration::from_millis(300))
            .await
            .unwrap();
        assert!(status.contains("already exited"), "{status}");
        assert!(
            started.elapsed() < KILL_CONFIRM,
            "no KILL_CONFIRM timeout on the orphan's zombie: {:?}",
            started.elapsed()
        );
        assert!(
            proc_stat(rt_pid).is_none(),
            "the adopted rt zombie was reaped by the shutdown"
        );
        assert_eq!(
            rustix::process::test_kill_process_group(Pid::from_raw(anchor).unwrap()),
            Err(Errno::SRCH)
        );
        assert!(!owned.exists());
        assert!(!run.join(OWNED_CGROUP_STATE_FILE).exists());
    }

    /// Rule 6: the anchor respawns rt (a generation never pinned: the
    /// readiness pin names the first), then dies; the replacement is
    /// re-parented to this child subreaper and exits into a zombie BEFORE
    /// shutdown scans the group. Shutdown still reaps exactly that adopted
    /// zombie (verified by `comm` / parent / group), confirms the group empty
    /// promptly — no [`KILL_CONFIRM`] timeout — and releases the record.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_respawned_rt_zombie_never_pinned_is_reaped_by_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let Some(bin) = fake_runtime_bins(dir.path()) else {
            return;
        };
        let run = dir.path().join("run/rustkube");
        let mut cfg = rt_cfg(&run.join("rt.sock"));
        cfg.data_dir = dir.path().join("data");
        let managed = ManagedRuntimeConfig {
            bin_dir: Some(bin),
            cgroup_parent: dir.path().join("cg"),
            stop_on_exit: false,
        };
        let mut rt = ManagedRuntime::spawn(&cfg, &managed).unwrap();
        let owned = rt.owned_cgroup().to_path_buf();
        rt.wait_ready(Duration::from_secs(10)).await.unwrap();
        let gen1 = rt.rt_pid().unwrap();
        let anchor = i32::try_from(rt.anchor_pid()).unwrap();
        let me = rustix::process::getpid().as_raw_nonzero().get();
        rustix::process::kill_process(Pid::from_raw(gen1).unwrap(), Signal::KILL).unwrap();
        let t0 = Instant::now();
        let gen2 = loop {
            let kids: Vec<i32> = live_group_members(anchor)
                .unwrap()
                .into_iter()
                .filter(|&p| p != anchor && p != gen1)
                .filter(|&p| proc_stat(p).is_some_and(|s| s.comm == RT_COMM && s.ppid == anchor))
                .collect();
            if let Some(&p) = kids.first() {
                break p;
            }
            assert!(t0.elapsed() < Duration::from_secs(10), "rt never respawned");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let watch = rt.exit_watch().unwrap();
        rustix::process::kill_process(Pid::from_raw(anchor).unwrap(), Signal::KILL).unwrap();
        tokio::time::timeout(Duration::from_secs(5), watch.exited())
            .await
            .expect("anchor exit detected");
        let t0 = Instant::now();
        while proc_stat(gen2).is_some_and(|s| s.ppid != me) {
            assert!(
                t0.elapsed() < Duration::from_secs(5),
                "gen2 never re-parented"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // The replacement exits on its own: OUR zombie, never pinned.
        rustix::process::kill_process(Pid::from_raw(gen2).unwrap(), Signal::KILL).unwrap();
        let t0 = Instant::now();
        while alive(gen2) {
            assert!(t0.elapsed() < Duration::from_secs(5));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let st = proc_stat(gen2).unwrap();
        assert_eq!((st.state, st.ppid, st.pgrp), (b'Z', me, anchor));
        assert!(is_adopted_zombie(gen2, &st, anchor, me));
        // Never adopted when any field differs (another parent / group /
        // comm, or the anchor itself).
        let variants = [
            ProcStat {
                ppid: 1,
                ..st.clone()
            },
            ProcStat {
                pgrp: anchor + 1,
                ..st.clone()
            },
            ProcStat {
                comm: "sh".to_owned(),
                ..st.clone()
            },
            ProcStat {
                state: b'S',
                ..st.clone()
            },
        ];
        for x in &variants {
            assert!(!is_adopted_zombie(gen2, x, anchor, me), "{x:?}");
        }
        assert!(!is_adopted_zombie(anchor, &st, anchor, me));

        let started = Instant::now();
        let status = rt
            .shutdown_with_grace(Duration::from_millis(300))
            .await
            .unwrap();
        assert!(status.contains("already exited"), "{status}");
        assert!(
            started.elapsed() < KILL_CONFIRM,
            "no KILL_CONFIRM timeout on the unpinned replacement's zombie: {:?}",
            started.elapsed()
        );
        assert!(proc_stat(gen2).is_none(), "the adopted zombie was reaped");
        assert_eq!(
            rustix::process::test_kill_process_group(Pid::from_raw(anchor).unwrap()),
            Err(Errno::SRCH)
        );
        assert!(!owned.exists());
        assert!(!run.join(OWNED_CGROUP_STATE_FILE).exists());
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
            stop_on_exit: false,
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

    /// R3 P0: ordinary shutdown's reap goes through the subtree's pinned,
    /// identity-verified fd. A DIFFERENT directory that replaced the owned
    /// subtree at the same path (new `(st_dev, st_ino)`) is never touched —
    /// neither its `cgroup.kill` nor its descendants nor itself.
    #[test]
    fn reap_refuses_to_touch_a_replaced_directory_at_the_same_path() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("cg");
        let owned = OwnedCgroup::create(&parent).unwrap();
        std::fs::create_dir_all(owned.path().join("pod-1/ctr-1")).unwrap();
        let moved = parent.join("moved-away");
        std::fs::rename(owned.path(), &moved).unwrap();
        // A foreign directory now sits at the owned path.
        std::fs::create_dir_all(owned.path().join("pod-x/ctr-x")).unwrap();
        std::fs::write(owned.path().join("cgroup.kill"), b"").unwrap();
        let meta = std::fs::metadata(owned.path()).unwrap();
        assert_ne!((meta.dev(), meta.ino()), owned.identity());

        let err = owned.reap(Duration::from_millis(100)).unwrap_err();
        assert!(err.message().contains("replaced"), "{err}");
        assert!(
            owned.path().join("pod-x/ctr-x").is_dir(),
            "the replacement's descendants are untouched"
        );
        assert_eq!(
            std::fs::read(owned.path().join("cgroup.kill")).unwrap(),
            b"",
            "the replacement was never killed"
        );
        // Our own (renamed) subtree was emptied through its pinned fd, but
        // nothing was removed by name.
        assert!(moved.is_dir());
        assert!(!moved.join("pod-1").exists());

        // Recovery pins the same way: the recorded identity no longer
        // matches the path, so it is dropped without touching anything.
        let run = prepare_run_dir(&dir.path().join("run")).unwrap();
        write_record(&run, &RecoveryRecord::new(&run, &owned)).unwrap();
        assert_eq!(
            recover_recorded_cgroup(&run, &parent).unwrap(),
            Recovery::DroppedStale
        );
        assert!(owned.path().join("pod-x/ctr-x").is_dir());
        assert_eq!(
            std::fs::read(owned.path().join("cgroup.kill")).unwrap(),
            b""
        );
    }

    /// R3 P0 via the full ordinary-shutdown path: the owned subtree is
    /// replaced at its path while the runtime runs; shutdown refuses to
    /// touch the replacement and keeps the recovery record.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_refuses_to_touch_a_replaced_owned_cgroup() {
        let dir = tempfile::tempdir().unwrap();
        let Some(bin) = fake_runtime_bins(dir.path()) else {
            return;
        };
        let run = dir.path().join("run");
        let mut cfg = rt_cfg(&run.join("rt.sock"));
        cfg.data_dir = dir.path().join("data");
        let parent = dir.path().join("cg");
        let managed = ManagedRuntimeConfig {
            bin_dir: Some(bin),
            cgroup_parent: parent.clone(),
            stop_on_exit: false,
        };
        let mut rt = ManagedRuntime::spawn(&cfg, &managed).unwrap();
        rt.wait_ready(Duration::from_secs(10)).await.unwrap();
        let rt_pid = rt.rt_pid().unwrap();
        let owned = rt.owned_cgroup().to_path_buf();
        std::fs::rename(&owned, parent.join("moved-away")).unwrap();
        std::fs::create_dir_all(owned.join("pod-x")).unwrap();
        std::fs::write(owned.join("cgroup.kill"), b"").unwrap();

        let err = rt
            .shutdown_with_grace(Duration::from_millis(300))
            .await
            .unwrap_err();
        assert!(err.message().contains("replaced"), "{err}");
        assert!(!alive(rt_pid), "processes are still stopped");
        assert!(owned.join("pod-x").is_dir(), "replacement untouched");
        assert_eq!(std::fs::read(owned.join("cgroup.kill")).unwrap(), b"");
        assert!(
            run.join(OWNED_CGROUP_STATE_FILE).exists(),
            "recovery record kept"
        );
    }

    /// Lays out the socket-LB pins the loader creates for `cgroup`
    /// (`<pins>/cg-<inode>/{rk_sk_revnat,rk_peername4,rk_peername6}`).
    fn pin_socket_lb(pins: &Path, cgroup: &OwnedCgroup) -> PathBuf {
        let d = rk_proxy::rk_proxy_ebpf::cgroup_pin_dir(pins, cgroup.identity().1);
        std::fs::create_dir_all(&d).unwrap();
        for name in rk_proxy::rk_proxy_ebpf::PINNED_OBJECTS {
            std::fs::write(d.join(name), b"pinned").unwrap();
        }
        d
    }

    fn fully_pinned(d: &Path) -> bool {
        rk_proxy::rk_proxy_ebpf::PINNED_OBJECTS
            .iter()
            .all(|n| d.join(n).is_file())
    }

    /// R3 P1-3: crash recovery releases the socket-LB pins of the crashed
    /// instance's subtree once it is retired (reaped, or gone), never those
    /// of a live subtree or of a name now held by another directory; a
    /// failed release keeps the record and is retried.
    #[test]
    fn r3_p1_3_crash_recovery_releases_only_retired_cgroup_pins() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("cg");
        let pins = dir.path().join("bpf").join("worker_dexample_dorg");
        let run = prepare_run_dir(&dir.path().join("run")).unwrap();
        let state = run.path().join(OWNED_CGROUP_STATE_FILE);
        let live = OwnedCgroup::create(&parent).unwrap();
        let live_pins = pin_socket_lb(&pins, &live);
        // Written by a `hybrid` writer whose loader pinned under `pins`.
        let with_pins = |cg: &OwnedCgroup| {
            RecoveryRecord::new(&run, cg).with_pin_dir(RecordedPinDir::Dir(pins.clone()))
        };

        // Reaped by recovery: its pins go, the live subtree's stay.
        let stale = OwnedCgroup::create(&parent).unwrap();
        let stale_pins = pin_socket_lb(&pins, &stale);
        write_record(&run, &with_pins(&stale)).unwrap();
        assert_eq!(
            recover_recorded_cgroup_and_pins(&run, &parent, Some(&pins)).unwrap(),
            Recovery::Reaped(stale.path().to_path_buf())
        );
        assert!(!stale.path().exists() && !state.exists());
        assert!(!stale_pins.exists(), "retired cgroup pins released");
        assert!(fully_pinned(&live_pins), "live cgroup pins untouched");

        // Already gone (removed before the restart): retired, pins go.
        let gone = OwnedCgroup::create(&parent).unwrap();
        let gone_pins = pin_socket_lb(&pins, &gone);
        write_record(&run, &with_pins(&gone)).unwrap();
        gone.reap(Duration::from_secs(1)).unwrap();
        assert_eq!(
            recover_recorded_cgroup_and_pins(&run, &parent, Some(&pins)).unwrap(),
            Recovery::DroppedStale
        );
        assert!(!gone_pins.exists());

        // The recorded name now belongs to another directory: untouched.
        let moved = OwnedCgroup::create(&parent).unwrap();
        let moved_pins = pin_socket_lb(&pins, &moved);
        write_record(&run, &with_pins(&moved)).unwrap();
        std::fs::rename(moved.path(), parent.join("moved-away")).unwrap();
        std::fs::create_dir(moved.path()).unwrap();
        assert_eq!(
            recover_recorded_cgroup_and_pins(&run, &parent, Some(&pins)).unwrap(),
            Recovery::DroppedStale
        );
        assert!(fully_pinned(&moved_pins), "not proven retired: kept");

        // A failed release keeps the record; the next start retries it.
        let busy = OwnedCgroup::create(&parent).unwrap();
        let busy_pins = pin_socket_lb(&pins, &busy);
        std::fs::create_dir(busy_pins.join("unexpected-subdir")).unwrap();
        write_record(&run, &with_pins(&busy)).unwrap();
        let err = recover_recorded_cgroup_and_pins(&run, &parent, Some(&pins)).unwrap_err();
        assert!(err.message().contains("socket-LB pins"), "{err}");
        assert!(state.exists(), "record kept for the retry");
        std::fs::remove_dir(busy_pins.join("unexpected-subdir")).unwrap();
        assert_eq!(
            recover_recorded_cgroup_and_pins(&run, &parent, Some(&pins)).unwrap(),
            Recovery::DroppedStale
        );
        assert!(!busy_pins.exists() && !state.exists());
        assert!(live.path().is_dir() && fully_pinned(&live_pins));

        // An absent pin dir (or a regular file there): nothing to release.
        assert!(!release_socket_lb_pins(&dir.path().join("absent"), 7).unwrap());
        std::fs::write(dir.path().join("a-file"), b"x").unwrap();
        assert!(!release_socket_lb_pins(&dir.path().join("a-file"), 7).unwrap());
        assert!(!release_socket_lb_pins(&dir.path().join("a-file").join("sub"), 7).unwrap());
    }

    /// R3 P1-3: a clean shutdown removes the owned subtree and then
    /// releases ITS socket-LB pins (under the configured pin root and the
    /// bpffs-encoded node name), leaving every other cgroup's pins alone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r3_p1_3_shutdown_releases_the_retired_subtrees_socket_lb_pins() {
        let dir = tempfile::tempdir().unwrap();
        let Some(bin) = fake_runtime_bins(dir.path()) else {
            return;
        };
        let run = dir.path().join("run");
        let mut cfg = rt_cfg(&run.join("rt.sock"));
        cfg.data_dir = dir.path().join("data");
        cfg.node_name = "worker.example.org".to_owned();
        cfg.proxy_bpf_pin_root = dir.path().join("bpf");
        cfg.proxy_mode = rk_proxy::ProxyMode::Hybrid;
        let pins = cfg.socket_lb_pin_dir().unwrap();
        assert_eq!(pins, dir.path().join("bpf").join("worker_dexample_dorg"));
        let parent = dir.path().join("cg");
        let managed = ManagedRuntimeConfig {
            bin_dir: Some(bin),
            cgroup_parent: parent.clone(),
            stop_on_exit: false,
        };
        let other = OwnedCgroup::create(&parent).unwrap();
        let other_pins = pin_socket_lb(&pins, &other);
        let mut rt = ManagedRuntime::spawn(&cfg, &managed).unwrap();
        rt.wait_ready(Duration::from_secs(10)).await.unwrap();
        let own_pins = pin_socket_lb(&pins, &rt.cgroup);
        let owned = rt.owned_cgroup().to_path_buf();
        rt.shutdown_with_grace(Duration::from_millis(300))
            .await
            .unwrap();
        assert!(!owned.exists(), "subtree retired");
        assert!(!own_pins.exists(), "its pins released");
        assert!(fully_pinned(&other_pins), "other cgroup's pins kept");
        assert!(!run.join(OWNED_CGROUP_STATE_FILE).exists());
    }

    /// Simulates a crash of the managed runtime's server: the anchor's
    /// process group is killed and the handle dropped WITHOUT shutdown (the
    /// owned subtree, its pins and the recovery record stay behind).
    async fn crash(rt: ManagedRuntime) {
        let pgid = i32::try_from(rt.anchor_pid()).unwrap();
        let rt_pid = rt.rt_pid().unwrap();
        rustix::process::kill_process_group(Pid::from_raw(pgid).unwrap(), Signal::KILL).unwrap();
        drop(rt);
        let deadline = Instant::now() + Duration::from_secs(10);
        while alive(rt_pid) {
            assert!(Instant::now() < deadline, "crashed rt never exited");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// R4 P1-1: the recovery record carries the writer's own pin directory
    /// (v3), still reads legacy v2 records, and (R5 P1) records exactly the
    /// loader's directory — "unreachable" only when the loader is never
    /// handed one, never because of a spawn-time lookup error.
    #[test]
    fn r4_p1_1_record_carries_the_writers_pin_dir_and_reads_legacy_records() {
        let dir = tempfile::tempdir().unwrap();
        let run = prepare_run_dir(&dir.path().join("run")).unwrap();
        let cg = OwnedCgroup::create(&dir.path().join("cg")).unwrap();
        let pins = dir.path().join("bpf").join("worker_dexample_dorg");
        for recorded in [
            RecordedPinDir::Legacy,
            RecordedPinDir::Unreachable,
            RecordedPinDir::Dir(pins.clone()),
        ] {
            let rec = RecoveryRecord::new(&run, &cg).with_pin_dir(recorded.clone());
            let enc = rec.encode().unwrap();
            let magic = if recorded == RecordedPinDir::Legacy {
                RECORD_MAGIC_V2
            } else {
                RECORD_MAGIC
            };
            assert!(enc.starts_with(magic), "{enc}");
            assert_eq!(RecoveryRecord::decode(&enc), Some(rec), "{enc}");
        }
        let v3 = RecoveryRecord::new(&run, &cg)
            .with_pin_dir(RecordedPinDir::Dir(pins.clone()))
            .encode()
            .unwrap();
        assert!(v3.contains(&format!("socket_lb_pin_dir={}\n", pins.display())));
        // v3 requires the field; v2 never carries it.
        let without: String = v3
            .lines()
            .filter(|l| !l.starts_with("socket_lb_pin_dir="))
            .flat_map(|l| [l, "\n"])
            .collect();
        assert_eq!(RecoveryRecord::decode(&without), None);
        let v2_with = v3.replacen(RECORD_MAGIC, RECORD_MAGIC_V2, 1);
        assert_eq!(RecoveryRecord::decode(&v2_with), None);
        // R6 P1: "unreachable" is the explicit `none` sentinel; the EMPTY
        // value R5 wrote on a spawn-time lookup error decodes as `Legacy`
        // (recovery still checks the configured directory).
        let none = RecoveryRecord::new(&run, &cg)
            .with_pin_dir(RecordedPinDir::Unreachable)
            .encode()
            .unwrap();
        assert!(none.contains("\nsocket_lb_pin_dir=none\n"), "{none}");
        let r5_empty = none.replacen("\nsocket_lb_pin_dir=none\n", "\nsocket_lb_pin_dir=\n", 1);
        assert_eq!(
            RecoveryRecord::decode(&r5_empty).map(|r| r.socket_lb_pin_dir),
            Some(RecordedPinDir::Legacy)
        );
        // A real pin directory is always absolute.
        let relative = none.replacen("=none\n", "=bpf/worker\n", 1);
        assert_eq!(RecoveryRecord::decode(&relative), None);
        assert!(
            RecoveryRecord::new(&run, &cg)
                .with_pin_dir(RecordedPinDir::Dir(PathBuf::from("bpf/worker")))
                .encode()
                .is_err()
        );

        // What spawn records.
        assert_eq!(
            RecordedPinDir::for_loader(None),
            RecordedPinDir::Unreachable
        );
        assert_eq!(
            RecordedPinDir::for_loader(Some(pins.clone())),
            RecordedPinDir::Dir(pins),
            "not created YET: the loader may still create and pin it"
        );
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(
            RecordedPinDir::for_loader(Some(file.join("node"))),
            RecordedPinDir::Dir(file.join("node")),
            "R5 P1: no lookup ever downgrades the loader's directory"
        );
    }

    /// R4 P1-1 (a): crash recovery releases the predecessor's pins from the
    /// pin directory its RECORD names — the OLD node's — although the
    /// restarting server runs under a NEW `--node-name`; the newly
    /// configured directory is checked too, and a legacy record falls
    /// back to the configured directory.
    #[test]
    fn r4_p1_1_recovery_releases_pins_under_the_recorded_old_node_dir() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("cg");
        let root = dir.path().join("bpf");
        let old_pins =
            rk_proxy::rk_proxy_ebpf::node_pin_dir_in(&root, "worker.example.org").unwrap();
        let new_pins = rk_proxy::rk_proxy_ebpf::node_pin_dir_in(&root, "worker-2").unwrap();
        let run = prepare_run_dir(&dir.path().join("run")).unwrap();
        let state = run.path().join(OWNED_CGROUP_STATE_FILE);
        let live = OwnedCgroup::create(&parent).unwrap();
        let live_old = pin_socket_lb(&old_pins, &live);
        let live_new = pin_socket_lb(&new_pins, &live);

        // Reaped: the crashed run's pins under the OLD node dir go.
        let crashed = OwnedCgroup::create(&parent).unwrap();
        let crashed_pins = pin_socket_lb(&old_pins, &crashed);
        write_record(
            &run,
            &RecoveryRecord::new(&run, &crashed)
                .with_pin_dir(RecordedPinDir::Dir(old_pins.clone())),
        )
        .unwrap();
        let (rec, released) =
            recover_recorded_cgroup_releasing_pins(&run, &parent, Some(&new_pins)).unwrap();
        assert_eq!(rec, Recovery::Reaped(crashed.path().to_path_buf()));
        assert_eq!(released.as_slice(), core::slice::from_ref(&crashed_pins));
        assert!(!crashed_pins.exists(), "old node dir's pins released");
        assert!(!state.exists(), "record deleted only after the release");

        // Already gone, pins in BOTH dirs (belt and braces): both released.
        let gone = OwnedCgroup::create(&parent).unwrap();
        let gone_old = pin_socket_lb(&old_pins, &gone);
        let gone_new = pin_socket_lb(&new_pins, &gone);
        write_record(
            &run,
            &RecoveryRecord::new(&run, &gone).with_pin_dir(RecordedPinDir::Dir(old_pins.clone())),
        )
        .unwrap();
        gone.reap(Duration::from_secs(1)).unwrap();
        let (rec, released) =
            recover_recorded_cgroup_releasing_pins(&run, &parent, Some(&new_pins)).unwrap();
        assert_eq!(rec, Recovery::DroppedStale);
        assert_eq!(released, [gone_old.clone(), gone_new.clone()]);
        assert!(!gone_old.exists() && !gone_new.exists() && !state.exists());

        // Legacy record (no recorded dir): the configured dir is used.
        let legacy = OwnedCgroup::create(&parent).unwrap();
        let legacy_pins = pin_socket_lb(&old_pins, &legacy);
        write_record(
            &run,
            &RecoveryRecord::new(&run, &legacy).with_pin_dir(RecordedPinDir::Legacy),
        )
        .unwrap();
        assert!(
            std::fs::read_to_string(&state)
                .unwrap()
                .starts_with(RECORD_MAGIC_V2)
        );
        let (_, released) =
            recover_recorded_cgroup_releasing_pins(&run, &parent, Some(&old_pins)).unwrap();
        assert_eq!(released.as_slice(), core::slice::from_ref(&legacy_pins));
        assert!(!legacy_pins.exists() && !state.exists());

        assert!(live.path().is_dir() && fully_pinned(&live_old) && fully_pinned(&live_new));
    }

    /// R4 P1-1 (b): a recorded pin directory that cannot be looked up or
    /// cleaned (`0o000` pin dir: `EACCES` on cleanup; `0o000` pin root:
    /// `EACCES` on lookup; a symlink loop: `ELOOP`, also as root) is a
    /// FAILED release — the error is surfaced and the recovery record
    /// retained — and the next recovery, once the directory is usable
    /// again, finishes the cleanup and only then deletes the record.
    #[test]
    fn r4_p1_1_unusable_recorded_pin_dir_keeps_the_record_until_cleanup_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("cg");
        let root = dir.path().join("bpf");
        let pins = rk_proxy::rk_proxy_ebpf::node_pin_dir_in(&root, "worker.example.org").unwrap();
        let run = prepare_run_dir(&dir.path().join("run")).unwrap();
        let state = run.path().join(OWNED_CGROUP_STATE_FILE);
        let set_mode = |p: &Path, mode: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        // DAC does not apply to root: the EACCES legs need a non-root euid.
        let can_deny = !rustix::process::geteuid().is_root();
        for locked in [pins.clone(), root] {
            let cg = OwnedCgroup::create(&parent).unwrap();
            let cg_pins = pin_socket_lb(&pins, &cg);
            write_record(
                &run,
                &RecoveryRecord::new(&run, &cg).with_pin_dir(RecordedPinDir::Dir(pins.clone())),
            )
            .unwrap();
            if can_deny {
                set_mode(&locked, 0o000);
                let res = recover_recorded_cgroup_and_pins(&run, &parent, Some(&pins));
                set_mode(&locked, 0o755);
                let err = res.unwrap_err();
                let msg = err.message();
                assert!(
                    msg.contains("socket-LB pins") && msg.contains("recovery record kept"),
                    "{msg}"
                );
                assert!(state.exists(), "record retained after EACCES");
                assert!(fully_pinned(&cg_pins), "nothing was released");
                assert!(!cg.path().exists(), "the subtree itself was reaped");
            }
            // Permissions restored: the next start finishes the cleanup.
            let expect = if can_deny {
                Recovery::DroppedStale
            } else {
                Recovery::Reaped(cg.path().to_path_buf())
            };
            assert_eq!(
                recover_recorded_cgroup_and_pins(&run, &parent, Some(&pins)).unwrap(),
                expect
            );
            assert!(!cg_pins.exists() && !state.exists());
        }

        // ELOOP (any euid): the recorded pin dir is a symlink loop.
        let looped = dir.path().join("bpf-loop");
        std::os::unix::fs::symlink(&looped, &looped).unwrap();
        let cg = OwnedCgroup::create(&parent).unwrap();
        write_record(
            &run,
            &RecoveryRecord::new(&run, &cg).with_pin_dir(RecordedPinDir::Dir(looped.clone())),
        )
        .unwrap();
        let err = recover_recorded_cgroup_and_pins(&run, &parent, None).unwrap_err();
        assert!(err.message().contains("recovery record kept"), "{err}");
        assert!(state.exists(), "record retained after ELOOP");
        assert!(release_socket_lb_pins(&looped, 7).is_err());
        std::fs::remove_file(&looped).unwrap();
        assert_eq!(
            recover_recorded_cgroup_and_pins(&run, &parent, None).unwrap(),
            Recovery::DroppedStale
        );
        assert!(!state.exists());
    }

    /// R4 P1-1 (a), managed-runtime level: a server restarted under a NEW
    /// `--node-name` after a crash releases the crashed run's `cg-<id>`
    /// pins under the OLD node's pin directory (named by the record it
    /// wrote at spawn) before deleting the record, and reports it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r4_p1_1_restart_under_a_new_node_name_releases_the_crashed_runs_pins() {
        let dir = tempfile::tempdir().unwrap();
        let Some(bin) = fake_runtime_bins(dir.path()) else {
            return;
        };
        let run = dir.path().join("run");
        let state = run.join(OWNED_CGROUP_STATE_FILE);
        let mut cfg = rt_cfg(&run.join("rt.sock"));
        cfg.data_dir = dir.path().join("data");
        cfg.node_name = "worker.example.org".to_owned();
        cfg.proxy_bpf_pin_root = dir.path().join("bpf");
        cfg.proxy_mode = rk_proxy::ProxyMode::Hybrid;
        let old_pins = cfg.socket_lb_pin_dir().unwrap();
        let managed = ManagedRuntimeConfig {
            bin_dir: Some(bin),
            cgroup_parent: dir.path().join("cg"),
            stop_on_exit: false,
        };
        let mut rt = ManagedRuntime::spawn(&cfg, &managed).unwrap();
        assert_eq!(rt.recovery(), None, "nothing to recover");
        let rec = RecoveryRecord::decode(&std::fs::read_to_string(&state).unwrap()).unwrap();
        assert_eq!(
            rec.socket_lb_pin_dir,
            RecordedPinDir::Dir(old_pins.clone()),
            "spawn records its own node pin directory"
        );
        rt.wait_ready(Duration::from_secs(10)).await.unwrap();
        let crashed_pins = pin_socket_lb(&old_pins, &rt.cgroup);
        let crashed_cg = rt.owned_cgroup().to_path_buf();
        crash(rt).await;
        assert!(state.exists() && fully_pinned(&crashed_pins));

        cfg.node_name = "worker-2".to_owned();
        let new_pins = cfg.socket_lb_pin_dir().unwrap();
        assert_ne!(new_pins, old_pins);
        let mut rt2 = ManagedRuntime::spawn(&cfg, &managed).unwrap();
        assert!(!crashed_cg.exists(), "crashed subtree reaped");
        assert!(
            !crashed_pins.exists(),
            "the predecessor's pins under the OLD node dir are released"
        );
        let summary = rt2.recovery().unwrap();
        assert!(
            summary.contains("reaped") && summary.contains(&crashed_pins.display().to_string()),
            "{summary}"
        );
        let rec = RecoveryRecord::decode(&std::fs::read_to_string(&state).unwrap()).unwrap();
        assert_eq!(rec.socket_lb_pin_dir, RecordedPinDir::Dir(new_pins.clone()));
        rt2.wait_ready(Duration::from_secs(10)).await.unwrap();
        let own = pin_socket_lb(&new_pins, &rt2.cgroup);
        let status = rt2
            .shutdown_with_grace(Duration::from_millis(300))
            .await
            .unwrap();
        assert!(
            status.contains(&format!("socket-LB pins {} released", own.display())),
            "{status}"
        );
        assert!(!own.exists() && !state.exists());
    }

    /// R5 P1 (configured dir): a legacy v2 record (no recorded directory)
    /// and a v3 record naming ANOTHER node's directory both make recovery
    /// release the CONFIGURED pin directory too — and a configured
    /// directory that cannot be looked up or cleaned (`0o000` pin root:
    /// `EACCES` on lookup; `0o000` pin dir: `EACCES` on cleanup) is a FAILED
    /// release that retains the record, never a silent skip. Once access is
    /// restored the next recovery finishes the cleanup and only then
    /// deletes the record. A v3 "unreachable" record (its writer's loader
    /// never had a pin directory) consults nothing.
    #[test]
    fn r5_denied_configured_pin_dir_keeps_the_record_until_cleanup_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("cg");
        let root = dir.path().join("bpf");
        let pins = rk_proxy::rk_proxy_ebpf::node_pin_dir_in(&root, "worker.example.org").unwrap();
        let elsewhere = dir.path().join("bpf-old").join("worker-1");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let run = prepare_run_dir(&dir.path().join("run")).unwrap();
        let state = run.path().join(OWNED_CGROUP_STATE_FILE);
        let set_mode = |p: &Path, mode: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        // DAC does not apply to root: the EACCES legs need a non-root euid.
        let can_deny = !rustix::process::geteuid().is_root();
        // `r5_empty`: an R5-format v3 record with an EMPTY
        // `socket_lb_pin_dir=` (R5 wrote it on a spawn-time `EACCES`): R6 P1,
        // it is `Legacy`, so the configured directory is still checked.
        for (recorded, r5_empty) in [
            (RecordedPinDir::Legacy, false),
            (RecordedPinDir::Dir(elsewhere), false),
            (RecordedPinDir::Legacy, true),
        ] {
            for locked in [root.clone(), pins.clone()] {
                let cg = OwnedCgroup::create(&parent).unwrap();
                let cg_pins = pin_socket_lb(&pins, &cg);
                if r5_empty {
                    let body = RecoveryRecord::new(&run, &cg)
                        .with_pin_dir(RecordedPinDir::Unreachable)
                        .encode()
                        .unwrap()
                        .replacen("\nsocket_lb_pin_dir=none\n", "\nsocket_lb_pin_dir=\n", 1);
                    assert!(body.starts_with(RECORD_MAGIC), "{body}");
                    assert!(body.contains("\nsocket_lb_pin_dir=\n"), "{body}");
                    std::fs::write(&state, body).unwrap();
                } else {
                    write_record(
                        &run,
                        &RecoveryRecord::new(&run, &cg).with_pin_dir(recorded.clone()),
                    )
                    .unwrap();
                }
                if can_deny {
                    set_mode(&locked, 0o000);
                    let res = recover_recorded_cgroup_and_pins(&run, &parent, Some(&pins));
                    set_mode(&locked, 0o755);
                    let err = res.unwrap_err();
                    let msg = err.message();
                    assert!(
                        msg.contains("socket-LB pins") && msg.contains("recovery record kept"),
                        "{recorded:?} (r5_empty={r5_empty}) {}: {msg}",
                        locked.display()
                    );
                    assert!(state.exists(), "record retained after EACCES");
                    assert!(fully_pinned(&cg_pins), "nothing was released");
                    assert!(!cg.path().exists(), "the subtree itself was reaped");
                }
                // Access restored: the next start finishes the cleanup.
                let (rec, released) =
                    recover_recorded_cgroup_releasing_pins(&run, &parent, Some(&pins)).unwrap();
                let expect = if can_deny {
                    Recovery::DroppedStale
                } else {
                    Recovery::Reaped(cg.path().to_path_buf())
                };
                assert_eq!(rec, expect);
                assert_eq!(released.as_slice(), core::slice::from_ref(&cg_pins));
                assert!(!cg_pins.exists() && !state.exists());
            }
        }

        // v3 "unreachable" (`socket_lb_pin_dir=none`): nothing could ever
        // have been pinned for it, so the denied configured dir is skipped.
        let cg = OwnedCgroup::create(&parent).unwrap();
        write_record(
            &run,
            &RecoveryRecord::new(&run, &cg).with_pin_dir(RecordedPinDir::Unreachable),
        )
        .unwrap();
        assert!(
            std::fs::read_to_string(&state)
                .unwrap()
                .contains("\nsocket_lb_pin_dir=none\n")
        );
        if can_deny {
            set_mode(&root, 0o000);
        }
        let res = recover_recorded_cgroup_releasing_pins(&run, &parent, Some(&pins));
        set_mode(&root, 0o755);
        let (rec, released) = res.unwrap();
        assert_eq!(rec, Recovery::Reaped(cg.path().to_path_buf()));
        assert!(released.is_empty() && !state.exists());
    }

    /// R5 P1 (spawn): a `hybrid` instance whose node pin directory is NOT
    /// looked up-able at spawn (`EACCES` on the `0o000` pin root) still
    /// records — and keeps for shutdown — the exact directory its loader is
    /// handed. When access is restored before the loader pins:
    ///
    /// 1. a clean shutdown releases those pins and deletes the record;
    /// 2. a shutdown that is itself denied FAILS and keeps the record, and
    ///    the next start (access restored again) releases the pins from the
    ///    recorded directory — even under another `--node-name`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r5_spawn_time_eacces_still_records_the_loaders_pin_dir() {
        let dir = tempfile::tempdir().unwrap();
        let Some(bin) = fake_runtime_bins(dir.path()) else {
            return;
        };
        let run = dir.path().join("run");
        let state = run.join(OWNED_CGROUP_STATE_FILE);
        let root = dir.path().join("bpf");
        std::fs::create_dir(&root).unwrap();
        let mut cfg = rt_cfg(&run.join("rt.sock"));
        cfg.data_dir = dir.path().join("data");
        cfg.node_name = "worker.example.org".to_owned();
        cfg.proxy_bpf_pin_root = root.clone();
        cfg.proxy_mode = rk_proxy::ProxyMode::Hybrid;
        let pins = cfg.socket_lb_loader_pin_dir().unwrap();
        let managed = ManagedRuntimeConfig {
            bin_dir: Some(bin),
            cgroup_parent: dir.path().join("cg"),
            stop_on_exit: false,
        };
        let set_mode = |p: &Path, mode: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let can_deny = !rustix::process::geteuid().is_root();
        let spawn_denied = |cfg: &ServerConfig| {
            set_mode(&root, 0o000);
            if can_deny {
                assert_eq!(
                    std::fs::symlink_metadata(&pins).unwrap_err().kind(),
                    io::ErrorKind::PermissionDenied
                );
            }
            let rt = ManagedRuntime::spawn(cfg, &managed);
            set_mode(&root, 0o755);
            let rt = rt.unwrap();
            let rec = RecoveryRecord::decode(&std::fs::read_to_string(&state).unwrap()).unwrap();
            assert_eq!(
                rec.socket_lb_pin_dir,
                RecordedPinDir::Dir(pins.clone()),
                "a denied spawn-time lookup never records \"unreachable\""
            );
            assert_eq!(rt.socket_lb_pin_dir.as_deref(), Some(pins.as_path()));
            rt
        };

        // 1. Access restored before the loader pins: shutdown releases.
        let mut rt = spawn_denied(&cfg);
        rt.wait_ready(Duration::from_secs(10)).await.unwrap();
        let own = pin_socket_lb(&pins, &rt.cgroup);
        let status = rt
            .shutdown_with_grace(Duration::from_millis(300))
            .await
            .unwrap();
        assert!(
            status.contains(&format!("socket-LB pins {} released", own.display())),
            "{status}"
        );
        assert!(!own.exists() && !state.exists());

        // 2. Denied again at shutdown: failed, record kept; the next start
        // (another node name, access restored) releases them.
        let mut rt = spawn_denied(&cfg);
        rt.wait_ready(Duration::from_secs(10)).await.unwrap();
        let own = pin_socket_lb(&pins, &rt.cgroup);
        if can_deny {
            set_mode(&root, 0o000);
            let res = rt.shutdown_with_grace(Duration::from_millis(300)).await;
            set_mode(&root, 0o755);
            let err = res.unwrap_err();
            assert!(err.message().contains("recovery record kept"), "{err}");
            assert!(state.exists() && fully_pinned(&own));
            cfg.node_name = "worker-2".to_owned();
            let mut rt2 = ManagedRuntime::spawn(&cfg, &managed).unwrap();
            let summary = rt2.recovery().unwrap().to_owned();
            assert!(summary.contains(&own.display().to_string()), "{summary}");
            assert!(!own.exists(), "released from the recorded directory");
            rt2.wait_ready(Duration::from_secs(10)).await.unwrap();
            rt2.shutdown_with_grace(Duration::from_millis(300))
                .await
                .unwrap();
        } else {
            rt.shutdown_with_grace(Duration::from_millis(300))
                .await
                .unwrap();
            assert!(!own.exists());
        }
        assert!(!state.exists());
    }

    /// R3 P1-3: a failed spawn whose processes' exits were NOT confirmed
    /// keeps the recovery record even though the (empty) owned subtree was
    /// removed; only confirmed exits + removal delete it.
    #[test]
    fn spawn_rollback_keeps_the_record_while_process_exits_are_unconfirmed() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("cg");
        let run = prepare_run_dir(&dir.path().join("run")).unwrap();
        let state = run.path().join(OWNED_CGROUP_STATE_FILE);

        let cg = OwnedCgroup::create(&parent).unwrap();
        write_record(&run, &RecoveryRecord::new(&run, &cg)).unwrap();
        let e = rollback_spawn(
            &cg,
            &run,
            Err("pid 4242 still alive after SIGKILL".to_owned()),
            err_server("pidfd_open rustkube-anchor: injected"),
        );
        assert!(e.message().contains("recovery record kept"), "{e}");
        assert!(e.message().contains("injected"), "{e}");
        assert!(!cg.path().exists(), "the subtree is still reaped");
        assert!(state.exists(), "record kept: exits unconfirmed");

        let cg = OwnedCgroup::create(&parent).unwrap();
        write_record(&run, &RecoveryRecord::new(&run, &cg)).unwrap();
        let e = rollback_spawn(&cg, &run, Ok(()), err_server("spawn failed"));
        assert_eq!(e.message(), "spawn failed");
        assert!(!cg.path().exists());
        assert!(!state.exists(), "confirmed + removed: record deleted");
    }

    /// R3 P1-3: an anchor that could not be pidfd-pinned is stopped with
    /// its whole process group, and only CONFIRMED exits report success.
    #[test]
    fn stop_unpinned_anchor_confirms_the_whole_group_dead() {
        // Sibling tests calling `ManagedRuntime::spawn` set
        // `PR_SET_CHILD_SUBREAPER` process-wide; if the anchor exits before its
        // children, they are re-parented here and `reap_adopted_zombies` only
        // reaps `ADOPTABLE_COMMS` (`rustkube-rt` / `rustkube-launch`). Launch
        // the simulated children under `RT_COMM` so the test is order-independent.
        //
        // F-177: each child is a `/bin/sh` SCRIPT named `RT_COMM` (a script's
        // comm is its file name), never a renamed `sleep`: a multi-call
        // coreutils (uutils, Ubuntu 26.04) dispatches on argv[0] and refuses
        // to run as `rustkube-rt`. The script blocks in the shell's own
        // `open()` of a FIFO that nothing ever opens for writing — no child
        // process, no early return — until the group is killed.
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("never-written");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let rt_bin = dir.path().join(RT_COMM);
        std::fs::write(&rt_bin, "#!/bin/sh\nread _ < \"$1\"\n").unwrap();
        std::fs::set_permissions(&rt_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut child = Command::new("/bin/sh")
            .args(["-c", r#""$1" "$2" & "$1" "$2" & wait"#, "--"])
            .arg(&rt_bin)
            .arg(&fifo)
            .process_group(0)
            .spawn()
            .unwrap();
        let pgid = i32::try_from(child.id()).unwrap();
        let t0 = Instant::now();
        let members = loop {
            let members: Vec<i32> = live_group_members(pgid)
                .unwrap()
                .into_iter()
                .filter(|&p| p != pgid && proc_stat(p).is_some_and(|s| s.comm == RT_COMM))
                .collect();
            if members.len() >= 2 {
                break members;
            }
            assert!(
                t0.elapsed() < Duration::from_secs(5),
                "group never formed: {:?}",
                live_group_members(pgid)
                    .unwrap()
                    .into_iter()
                    .map(|p| (p, proc_stat(p).map(|s| s.comm)))
                    .collect::<Vec<_>>()
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        // The setup is real, never vacuous: both members ARE `RT_COMM`
        // (`/proc/<pid>/comm`), and still blocked (alive) before the stop.
        for p in &members {
            let comm = std::fs::read_to_string(format!("/proc/{p}/comm")).unwrap();
            assert_eq!(comm.trim_end(), RT_COMM, "member {p}");
        }
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            members
                .iter()
                .all(|&p| live_group_members(pgid).unwrap().contains(&p)),
            "a member returned before the kill"
        );
        stop_unpinned_anchor(&mut child, pgid, Duration::from_secs(5)).unwrap();
        assert!(live_group_members(pgid).unwrap().is_empty());
        assert!(child.try_wait().unwrap().is_some(), "anchor reaped");
    }

    /// R4 P0-2: an entry swapped in between `mkdirat` and `openat` is
    /// refused by creation validation — a `0755` directory, a private one
    /// holding a subdirectory, a private one holding a file — and is NEVER
    /// adopted as owned nor removed (neither is the original, renamed away).
    #[test]
    fn create_refuses_a_swapped_in_entry_and_never_adopts_or_removes_it() {
        enum Swap {
            Mode0755,
            Subdir,
            File,
        }
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("cg");
        // A normal create is verified private (0700) during creation, then
        // widened to non-writable 0755 so non-root pods can traverse cgroupfs.
        let ok = OwnedCgroup::create(&parent).unwrap();
        let mode = std::fs::metadata(ok.path()).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o755,
            "created 0755 after verification: {mode:o}"
        );
        let name = ok.path().file_name().unwrap().to_str().unwrap();
        assert_eq!(
            name.len(),
            OWNED_CGROUP_PREFIX.len() + std::process::id().to_string().len() + 1 + 32,
            "128-bit nonce: {name}"
        );
        for swap in [Swap::Mode0755, Swap::Subdir, Swap::File] {
            let mut seen: Option<PathBuf> = None;
            let res = OwnedCgroup::create_with(&parent, &mut |_, name| {
                let at = parent.join(name);
                std::fs::rename(&at, parent.join(format!("{name}.aside"))).unwrap();
                std::fs::create_dir(&at).unwrap();
                match swap {
                    Swap::Mode0755 => {
                        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755))
                            .unwrap();
                    }
                    Swap::Subdir => {
                        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o700))
                            .unwrap();
                        std::fs::create_dir(at.join("pod-foreign")).unwrap();
                    }
                    Swap::File => {
                        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o700))
                            .unwrap();
                        std::fs::write(at.join("foreign"), b"x").unwrap();
                    }
                }
                seen = Some(at);
            });
            let err = res.expect_err("a swapped-in entry is never adopted");
            assert!(err.message().contains("failed verification"), "{err}");
            let at = seen.unwrap();
            let aside = PathBuf::from(format!("{}.aside", at.display()));
            assert!(at.is_dir(), "the replacement is never removed: {err}");
            assert!(aside.is_dir(), "the original is never removed either");
            match swap {
                Swap::Mode0755 => assert_eq!(
                    std::fs::metadata(&at).unwrap().permissions().mode() & 0o777,
                    0o755,
                    "mode untouched"
                ),
                Swap::Subdir => assert!(at.join("pod-foreign").is_dir()),
                Swap::File => assert!(at.join("foreign").is_file()),
            }
        }
        // Validation in isolation.
        let plain = dir.path().join("plain");
        std::fs::create_dir(&plain).unwrap();
        std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o700)).unwrap();
        let fd = rustix::fs::open(&plain, dir_open_flags(), Mode::empty()).unwrap();
        assert!(validate_fresh_dir(&fd).is_ok());
        std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(validate_fresh_dir(&fd).unwrap_err().contains("group/other"));
    }

    /// R4 P1-3 (a): our pinned root was removed by someone else and an
    /// (empty) replacement created at its name BEFORE `reap`: the name is
    /// never `unlinkat`ed (the replacement survives) and `Replaced` is
    /// reported. With the name simply gone, our cgroup is cleanly gone.
    #[test]
    fn reap_never_unlinks_a_name_once_the_pinned_root_is_already_removed() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("cg");
        let owned = OwnedCgroup::create(&parent).unwrap();
        std::fs::remove_dir(owned.path()).unwrap();
        assert!(dir_is_removed(&owned.fd).unwrap(), "st_nlink 0 / S_DEAD");
        std::fs::create_dir(owned.path()).unwrap();
        std::fs::set_permissions(owned.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let err = owned.reap(Duration::from_millis(200)).unwrap_err();
        assert!(err.message().contains("replaced"), "{err}");
        assert!(owned.path().is_dir(), "the replacement was never removed");

        let gone = OwnedCgroup::create(&parent).unwrap();
        std::fs::remove_dir(gone.path()).unwrap();
        gone.reap(Duration::from_millis(200)).unwrap();
    }

    /// R4 P1-3 (b): the root is renamed aside and an EMPTY replacement is
    /// placed at its name right after `name_state() == Ours` and before
    /// `unlinkat`. The `unlinkat` then removes the replacement, but the
    /// pinned inode is still alive (`st_nlink >= 2`, readable): reported
    /// `Replaced` — never success, so the recovery record is retained.
    #[test]
    fn reap_reports_replaced_when_the_name_is_swapped_right_before_unlinkat() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("cg");
        let run = prepare_run_dir(&dir.path().join("run")).unwrap();
        let owned = OwnedCgroup::create(&parent).unwrap();
        write_record(&run, &RecoveryRecord::new(&run, &owned)).unwrap();
        let moved = parent.join("moved-away");
        let mut swapped = false;
        let res = owned.reap_with(Duration::from_millis(200), &mut || {
            if !swapped {
                swapped = true;
                std::fs::rename(owned.path(), &moved).unwrap();
                std::fs::create_dir(owned.path()).unwrap();
            }
        });
        assert!(swapped, "the race window was exercised");
        let err = res.unwrap_err();
        assert!(err.message().contains("replaced"), "{err}");
        assert!(moved.is_dir(), "our (renamed) cgroup was never removed");
        assert!(!dir_is_removed(&owned.fd).unwrap());
        assert!(rustix::fs::fstat(&owned.fd).unwrap().st_nlink >= 2);
        // Callers delete the record only on `Ok`: it is still there.
        assert!(run.path().join(OWNED_CGROUP_STATE_FILE).exists());
    }

    /// Regression: reading a pinned directory fd all the way to EOF (as
    /// `remove_descendants` / earlier passes do) must not break subsequent
    /// `dir_is_removed` checks or `remove_descendants` retries.
    #[test]
    fn dir_is_removed_and_remove_descendants_rewind_after_eof() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("cg");
        let owned = OwnedCgroup::create(&parent).unwrap();
        let nested = owned.path().join("pod-1").join("ctr-1");
        std::fs::create_dir_all(&nested).unwrap();

        // Drain the pinned fd all the way to EOF before probing or removing.
        let count = rustix::fs::Dir::read_from(&owned.fd)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .len();
        assert!(count >= 3, "saw ., .., and pod-1 (got {count})");
        assert!(
            !dir_is_removed(&owned.fd).unwrap(),
            "live dir still reports not-removed after EOF rewind"
        );

        // Drain to EOF again, then verify `remove_descendants` rewinds and
        // still removes the nested subtree.
        let _ = rustix::fs::Dir::read_from(&owned.fd)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        remove_descendants(&owned.fd, owned.path(), 0).unwrap();
        assert!(!owned.path().join("pod-1").exists(), "descendants removed");

        // Drain to EOF right before removing the directory itself, then verify
        // `dir_is_removed` still detects removal.
        let _ = rustix::fs::Dir::read_from(&owned.fd)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        std::fs::remove_dir(owned.path()).unwrap();
        assert!(
            dir_is_removed(&owned.fd).unwrap(),
            "removed dir detected even when fd was previously read to EOF"
        );

        // Full `reap` with nested children also succeeds end-to-end.
        let owned2 = OwnedCgroup::create(&parent).unwrap();
        std::fs::create_dir_all(owned2.path().join("pod-2/ctr-2")).unwrap();
        owned2.reap(Duration::from_millis(200)).unwrap();
        assert!(!owned2.path().exists());
    }

    /// `dir_is_removed` on cgroupfs too (kernfs keeps `st_nlink == 2` for a
    /// removed directory; the `S_DEAD` `getdents` check catches it even when
    /// the fd was previously read all the way to EOF). Runs only where this
    /// process may create a child of its own cgroup.
    #[test]
    fn dir_is_removed_detects_an_rmdired_cgroupfs_directory() {
        let Some(own) = std::fs::read_to_string("/proc/self/cgroup")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("0::").map(str::to_owned))
            })
        else {
            return;
        };
        let base = Path::new("/sys/fs/cgroup").join(own.trim_start_matches('/'));
        let probe = base.join(format!("rk-rm-probe-{}", std::process::id()));
        if rustix::fs::mkdir(&probe, Mode::from_raw_mode(0o700)).is_err() {
            return; // not delegated to us
        }
        let fd = rustix::fs::open(&probe, dir_open_flags(), Mode::empty()).unwrap();
        assert!(!dir_is_removed(&fd).unwrap());
        assert!(validate_fresh_dir(&fd).is_ok(), "a fresh cgroup validates");
        // Simulate `remove_descendants` advancing `fd`'s open-file-description
        // offset all the way to EOF before `rmdir` + `dir_is_removed`.
        let entries = rustix::fs::Dir::read_from(&fd)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(!entries.is_empty(), "cgroupfs dir has entries");
        assert!(!dir_is_removed(&fd).unwrap(), "still live after EOF drain");
        let _ = rustix::fs::Dir::read_from(&fd)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        std::fs::remove_dir(&probe).unwrap();
        assert!(
            dir_is_removed(&fd).unwrap(),
            "removed cgroup detected after EOF drain"
        );
    }

    /// R4 P1-7 (a): an unreadable / missing procfs is an ERROR, never
    /// "no member left"; a pid that exited mid-scan (no `stat`) is skipped.
    #[test]
    fn live_group_members_propagates_proc_failures() {
        let dir = tempfile::tempdir().unwrap();
        assert!(live_group_members_in(&dir.path().join("absent"), 4242).is_err());
        let proc = dir.path().join("proc");
        std::fs::create_dir_all(proc.join("100")).unwrap();
        std::fs::write(proc.join("100/stat"), "100 (sleep) S 1 4242 4242 0").unwrap();
        std::fs::create_dir_all(proc.join("101")).unwrap(); // exited mid-scan: no stat
        std::fs::create_dir_all(proc.join("102")).unwrap();
        std::fs::write(proc.join("102/stat"), "102 (z) Z 1 4242 4242 0").unwrap();
        assert_eq!(live_group_members_in(&proc, 4242).unwrap(), vec![100]);
        // An unreadable stat (EISDIR stands in for EACCES / EIO).
        std::fs::create_dir_all(proc.join("103/stat")).unwrap();
        assert!(live_group_members_in(&proc, 4242).is_err());
        assert!(live_group_members(i32::MAX).unwrap().is_empty());
    }

    /// R4 P1-7 (b): a process-group member that still exists (here an
    /// unreaped member — invisible to a `/proc` live-member scan) keeps
    /// `kill(-pgid, 0)` from reporting `ESRCH`: the stop is NOT confirmed
    /// and the rollback keeps the recovery record.
    #[test]
    fn stop_unpinned_anchor_needs_esrch_and_the_record_is_kept_otherwise() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("cg");
        let run = prepare_run_dir(&dir.path().join("run")).unwrap();
        let state = run.path().join(OWNED_CGROUP_STATE_FILE);
        let cg = OwnedCgroup::create(&parent).unwrap();
        write_record(&run, &RecoveryRecord::new(&run, &cg)).unwrap();

        let mut anchor = Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let pgid = i32::try_from(anchor.id()).unwrap();
        let mut member = Command::new("sleep")
            .arg("30")
            .process_group(pgid)
            .spawn()
            .unwrap();
        let stopped = stop_unpinned_anchor(&mut anchor, pgid, Duration::from_millis(300));
        let why = stopped.clone().unwrap_err();
        assert!(why.contains("ESRCH"), "{why}");
        // R6 P1-7a: the timed-out stop leaves the (exited) anchor UNREAPED.
        assert!(
            child_exited_unreaped(pgid).unwrap(),
            "anchor exited but left unreaped"
        );
        let e = rollback_spawn(&cg, &run, stopped, err_server("pidfd_open: injected"));
        assert!(e.message().contains("recovery record kept"), "{e}");
        assert!(state.exists(), "exits unconfirmed: record kept");

        member.wait().unwrap();
        assert!(anchor.try_wait().unwrap().is_some(), "reaped by the test");
        assert_eq!(
            rustix::process::test_kill_process_group(Pid::from_raw(pgid).unwrap()),
            Err(Errno::SRCH),
            "group empty once every member is gone"
        );
    }

    /// R5 P1-7c: `/proc/<pid>/stat` is parsed as raw bytes — an unrelated
    /// process whose `comm` holds non-UTF-8 bytes (and `)`) never fails the
    /// group scan; `state` / `ppid` / `pgrp` come from the bytes after the
    /// LAST `)`. Genuine `/proc` failures are still errors.
    #[test]
    fn group_scan_parses_non_utf8_comm_bytes() {
        let st = parse_proc_stat(b"12345 (bad\xffname) S 1 9999 9999 0 -1 4194560\n").unwrap();
        assert_eq!((st.state, st.ppid, st.pgrp), (b'S', 1, 9999));
        assert_eq!(st.comm, "bad\u{fffd}name");
        let st = parse_proc_stat(b"7 (a) b)\xfe\xff) Z 3 9999 0\n").unwrap();
        assert_eq!((st.state, st.ppid, st.pgrp), (b'Z', 3, 9999));
        assert!(parse_proc_stat(b"7 (a) SS 3 9999 0\n").is_none());
        assert!(parse_proc_stat(b"7 (a) S 3 9\xff99 0\n").is_none());

        let dir = tempfile::tempdir().unwrap();
        let proc = dir.path().join("proc");
        for (pid, stat) in [
            ("12345", &b"12345 (bad\xffname) S 1 9999 9999 0\n"[..]),
            ("12346", &b"12346 (\xc3(z\xff)) Z 1 9999 9999 0\n"[..]),
            ("12347", &b"12347 (\xfe) S 1 4242 4242 0\n"[..]),
        ] {
            std::fs::create_dir_all(proc.join(pid)).unwrap();
            std::fs::write(proc.join(pid).join("stat"), stat).unwrap();
        }
        assert_eq!(live_group_members_in(&proc, 9999).unwrap(), vec![12345]);
        let mut all: Vec<(i32, u8)> = group_members_in(&proc, 9999)
            .unwrap()
            .into_iter()
            .map(|(pid, st)| (pid, st.state))
            .collect();
        all.sort_unstable();
        assert_eq!(all, vec![(12345, b'S'), (12346, b'Z')]);
        // Unreadable `/proc` and an unreadable `stat` are still errors.
        assert!(live_group_members_in(&dir.path().join("absent"), 9999).is_err());
        std::fs::create_dir_all(proc.join("12348/stat")).unwrap();
        assert!(group_members_in(&proc, 9999).is_err());
    }

    /// R5 P1-7b: the failed-spawn rollback keeps the anchor UNREAPED (its
    /// pid pins the pgid) for every `kill(-pgid, SIGKILL)` — including the
    /// ticks after the anchor itself exited while another member (here our
    /// own zombie, reaped by the test after a few ticks) is still in the
    /// group — reaps it only once the group is drained, and after the reap
    /// issues exactly ONE read-only probe — never another signal to `pgid`.
    #[test]
    fn rollback_signals_the_group_only_while_the_anchor_is_unreaped() {
        let mut anchor = Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let pgid = i32::try_from(anchor.id()).unwrap();
        let mut member = Some(
            Command::new("sleep")
                .arg("30")
                .process_group(pgid)
                .spawn()
                .unwrap(),
        );
        let mut steps = Vec::new();
        let mut kills_after_anchor_exit = 0;
        stop_unpinned_anchor_with(
            &mut anchor,
            pgid,
            Duration::from_secs(5),
            Path::new("/proc"),
            &mut |s| {
                if s == GroupStep::KillGroup {
                    // `waitid` on a reaped child fails with ECHILD.
                    let exited = child_exited_unreaped(pgid).unwrap_or_else(|e| {
                        panic!("kill(-{pgid}, SIGKILL) after the anchor was reaped: {e}")
                    });
                    if exited {
                        kills_after_anchor_exit += 1;
                        if kills_after_anchor_exit == 3 {
                            // The lingering member finally goes away.
                            member.take().unwrap().wait().unwrap();
                        }
                    }
                }
                steps.push(s);
            },
        )
        .unwrap();
        assert!(
            kills_after_anchor_exit >= 3,
            "the exited-but-unreaped anchor window was exercised: {steps:?}"
        );
        let reap_at = steps
            .iter()
            .position(|&s| s == GroupStep::ReapAnchor)
            .expect("anchor reaped");
        assert!(
            steps
                .iter()
                .take(reap_at)
                .all(|&s| s == GroupStep::KillGroup),
            "{steps:?}"
        );
        assert_eq!(
            steps.iter().skip(reap_at).copied().collect::<Vec<_>>(),
            vec![GroupStep::ReapAnchor, GroupStep::ProbeGroup],
            "nothing but the read-only probe after the reap"
        );
        assert!(anchor.try_wait().unwrap().is_some(), "anchor reaped");
        assert_eq!(
            rustix::process::test_kill_process_group(Pid::from_raw(pgid).unwrap()),
            Err(Errno::SRCH)
        );
    }

    /// R6 P1-7b: even with an already-exhausted deadline (`Duration::ZERO`)
    /// the stop sends `kill(-pgid, SIGKILL)` BEFORE its first `/proc` scan /
    /// deadline check: a live member is never left unsignalled.
    #[test]
    fn a_zero_deadline_still_signals_the_group_before_timing_out() {
        use std::os::unix::process::ExitStatusExt as _;
        let mut anchor = Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let pgid = i32::try_from(anchor.id()).unwrap();
        let mut member = Command::new("sleep")
            .arg("30")
            .process_group(pgid)
            .spawn()
            .unwrap();
        let mut steps = Vec::new();
        let (status, r) = stop_group_then_reap(
            &mut anchor,
            pgid,
            Duration::ZERO,
            Path::new("/proc"),
            &[],
            &mut |s| steps.push(s),
        );
        let why = r.unwrap_err();
        assert!(why.contains("not drained"), "{why}");
        assert!(status.is_none(), "never reaped on timeout");
        assert_eq!(steps.first(), Some(&GroupStep::KillGroup), "{steps:?}");
        assert!(!steps.contains(&GroupStep::ReapAnchor), "{steps:?}");
        assert_eq!(
            member.wait().unwrap().signal(),
            Some(9),
            "the live member was SIGKILLed"
        );
        assert_eq!(anchor.wait().unwrap().signal(), Some(9));
    }

    /// R6 P1-7a: a stop that times out with the anchor already EXITED while
    /// another member (our unreaped zombie) is still in the group returns an
    /// error and leaves the anchor UNREAPED — a `WNOWAIT` peek still sees it
    /// and the test can still reap it — so `pgid` stays kernel-pinned.
    #[test]
    fn a_timed_out_stop_never_reaps_the_exited_anchor() {
        let mut anchor = Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let pgid = i32::try_from(anchor.id()).unwrap();
        let mut member = Command::new("sleep")
            .arg("30")
            .process_group(pgid)
            .spawn()
            .unwrap();
        let mut steps = Vec::new();
        let (status, r) = stop_group_then_reap(
            &mut anchor,
            pgid,
            Duration::from_millis(300),
            Path::new("/proc"),
            &[],
            &mut |s| steps.push(s),
        );
        let why = r.unwrap_err();
        assert!(why.contains("not drained"), "{why}");
        assert!(why.contains("anchor exited: true"), "{why}");
        assert!(status.is_none(), "no exit status: never reaped");
        assert!(
            steps.iter().all(|&s| s == GroupStep::KillGroup),
            "neither reap nor probe on timeout: {steps:?}"
        );
        assert!(
            child_exited_unreaped(pgid).unwrap(),
            "the exited anchor is still unreaped (pgid pinned)"
        );
        assert_eq!(
            rustix::process::test_kill_process_group(Pid::from_raw(pgid).unwrap()),
            Ok(()),
            "the group id is still held"
        );
        member.wait().unwrap();
        assert!(
            anchor.try_wait().unwrap().is_some(),
            "the anchor is reapable after the stop returned"
        );
        assert_eq!(
            rustix::process::test_kill_process_group(Pid::from_raw(pgid).unwrap()),
            Err(Errno::SRCH)
        );
    }

    /// R5 P1-7a (probe): a group member the `/proc` scan cannot see (here a
    /// substituted, empty procfs hides our unreaped member) still makes the
    /// post-reap `kill(-pgid, 0)` succeed: the stop is NOT confirmed, and
    /// the member is never signalled after the reap.
    #[test]
    fn a_member_hidden_from_the_scan_fails_the_post_reap_esrch_probe() {
        let fake = tempfile::tempdir().unwrap();
        let mut anchor = Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let pgid = i32::try_from(anchor.id()).unwrap();
        let mut member = Command::new("sleep")
            .arg("30")
            .process_group(pgid)
            .spawn()
            .unwrap();
        let mut steps = Vec::new();
        let (status, r) = stop_group_then_reap(
            &mut anchor,
            pgid,
            Duration::from_secs(5),
            fake.path(),
            &[],
            &mut |s| steps.push(s),
        );
        let why = r.unwrap_err();
        assert!(why.contains("did not report ESRCH"), "{why}");
        assert!(status.is_some(), "the anchor itself was reaped");
        assert_eq!(
            steps.iter().rev().take(2).copied().collect::<Vec<_>>(),
            vec![GroupStep::ProbeGroup, GroupStep::ReapAnchor],
            "{steps:?}"
        );
        assert_eq!(
            steps.iter().filter(|&&s| s != GroupStep::KillGroup).count(),
            2,
            "{steps:?}"
        );
        member.wait().unwrap();
        assert_eq!(
            rustix::process::test_kill_process_group(Pid::from_raw(pgid).unwrap()),
            Err(Errno::SRCH)
        );
    }

    /// R5 P1-7a (shutdown): an unreaped member of the anchor's process group
    /// (a zombie — invisible to a live-member scan, yet `kill(-pgid, 0)`
    /// still succeeds) keeps the ordinary shutdown from reporting confirmed
    /// exits: it fails and RETAINS the recovery record.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_with_an_unreaped_group_member_keeps_the_recovery_record() {
        let dir = tempfile::tempdir().unwrap();
        let Some(bin) = fake_runtime_bins(dir.path()) else {
            return;
        };
        let run = dir.path().join("run");
        let mut cfg = rt_cfg(&run.join("rt.sock"));
        cfg.data_dir = dir.path().join("data");
        let managed = ManagedRuntimeConfig {
            bin_dir: Some(bin),
            cgroup_parent: dir.path().join("cg"),
            stop_on_exit: false,
        };
        let mut rt = ManagedRuntime::spawn(&cfg, &managed).unwrap();
        rt.wait_ready(Duration::from_secs(10)).await.unwrap();
        let pgid = i32::try_from(rt.anchor_pid()).unwrap();
        let mut member = Command::new("sleep")
            .arg("30")
            .process_group(pgid)
            .spawn()
            .unwrap();
        let err = rt
            .shutdown_with_grace(Duration::from_millis(300))
            .await
            .unwrap_err();
        assert!(err.message().contains("not confirmed empty"), "{err}");
        assert!(err.message().contains("not drained"), "{err}");
        assert!(
            run.join(OWNED_CGROUP_STATE_FILE).exists(),
            "recovery record kept"
        );
        assert_eq!(
            rustix::process::test_kill_process_group(Pid::from_raw(pgid).unwrap()),
            Ok(()),
            "the unreaped member is still in the group"
        );
        member.wait().unwrap();
        // R6 P1-7a: the timed-out shutdown never reaped the anchor — it is
        // still OUR zombie (pinning the pgid) until the test reaps it.
        assert!(child_exited_unreaped(pgid).unwrap(), "anchor left unreaped");
        rustix::process::waitpid(Pid::from_raw(pgid), rustix::process::WaitOptions::empty())
            .unwrap();
        assert_eq!(
            rustix::process::test_kill_process_group(Pid::from_raw(pgid).unwrap()),
            Err(Errno::SRCH)
        );
    }

    // ---- Item 1: detach on stop, verified adopt on start ----

    /// Facts of a recorded runtime that [`decide_adoption`] ADOPTS; each
    /// negative test breaks exactly one of them.
    struct AdoptCase {
        run: (u64, u64),
        rec: RecoveryRecord,
        anchor_rec: AnchorRecord,
        boot: Option<String>,
        pin: RecordedPinDir,
        euid: u32,
        anchor: Identity<ProcFacts>,
        socket: SocketProbe,
        rt: Option<ProcFacts>,
        subtree: Evidence,
        rt_args: Evidence,
    }

    const CASE_PARENT: &str = "/sys/fs/cgroup/rk";

    fn facts(comm: &str, ppid: i32, pgrp: i32, start: u64) -> ProcFacts {
        ProcFacts {
            stat: ProcStat {
                comm: comm.to_owned(),
                state: b'S',
                ppid,
                pgrp,
                start: Some(start),
            },
            euid: 0,
        }
    }

    fn adopt_case() -> AdoptCase {
        AdoptCase {
            run: (1, 2),
            rec: RecoveryRecord {
                run_dir_dev: 1,
                run_dir_ino: 2,
                cgroup_path: PathBuf::from(format!("{CASE_PARENT}/rk-managed-10-ab")),
                cgroup_dev: 3,
                cgroup_ino: 4,
                socket_lb_pin_dir: RecordedPinDir::Unreachable,
            },
            anchor_rec: AnchorRecord {
                run_dir_dev: 1,
                run_dir_ino: 2,
                cgroup_dev: 3,
                cgroup_ino: 4,
                pid: 100,
                pgid: 100,
                start: 5000,
                boot_id: "boot-1".to_owned(),
            },
            boot: Some("boot-1".to_owned()),
            pin: RecordedPinDir::Unreachable,
            euid: 0,
            anchor: Identity::Alive(facts(ANCHOR_COMM, 1, 100, 5000)),
            socket: SocketProbe::Live { pid: 101, uid: 0 },
            rt: Some(facts(RT_COMM, 100, 100, 5001)),
            subtree: Evidence::Yes,
            rt_args: Evidence::Yes,
        }
    }

    fn decide(c: &AdoptCase) -> AdoptDecision {
        decide_adoption(&AdoptFacts {
            run: c.run,
            record: Some(&c.rec),
            anchor_rec: Some(&c.anchor_rec),
            cgroup_parent: Path::new(CASE_PARENT),
            subtree: c.subtree,
            boot_id: c.boot.as_deref(),
            pin_dir: &c.pin,
            euid: c.euid,
            anchor: c.anchor.clone(),
            socket: &c.socket,
            rt: c.rt.clone(),
            rt_args: c.rt_args,
        })
    }

    fn is_fallback(d: &AdoptDecision) -> bool {
        matches!(d, AdoptDecision::Fallback(_))
    }

    #[test]
    fn adoption_needs_every_verified_fact() {
        assert_eq!(decide(&adopt_case()), AdoptDecision::Adopt);
        // Records missing: today's path.
        let c = adopt_case();
        let mut f = AdoptFacts {
            run: c.run,
            record: Some(&c.rec),
            anchor_rec: None,
            cgroup_parent: Path::new(CASE_PARENT),
            subtree: Evidence::Yes,
            boot_id: c.boot.as_deref(),
            pin_dir: &c.pin,
            euid: 0,
            anchor: c.anchor.clone(),
            socket: &c.socket,
            rt: c.rt.clone(),
            rt_args: Evidence::Yes,
        };
        assert!(is_fallback(&decide_adoption(&f)));
        f.anchor_rec = Some(&c.anchor_rec);
        f.record = None;
        assert!(is_fallback(&decide_adoption(&f)));
    }

    /// Every negative about WHICH process the record names falls back to
    /// today's path: nothing is adopted and nothing is signalled.
    #[test]
    fn adoption_never_takes_a_process_it_cannot_prove_is_the_recorded_anchor() {
        type Break = fn(&mut AdoptCase);
        let cases: [(&str, Break); 14] = [
            ("stale record / pid reuse: another starttime", |c| {
                c.anchor = Identity::Alive(facts(ANCHOR_COMM, 1, 100, 5999));
            }),
            ("wrong comm", |c| {
                c.anchor = Identity::Alive(facts("bash", 1, 100, 5000));
            }),
            ("wrong pgrp", |c| {
                c.anchor = Identity::Alive(facts(ANCHOR_COMM, 1, 42, 5000));
            }),
            ("record says pgid != pid", |c| c.anchor_rec.pgid = 42),
            ("anchor runs as another euid", |c| {
                if let Identity::Alive(a) = &mut c.anchor {
                    a.euid = 1000;
                }
            }),
            ("anchor is a zombie", |c| {
                if let Identity::Alive(a) = &mut c.anchor {
                    a.stat.state = b'Z';
                }
            }),
            ("anchor dead but rt alive", |c| c.anchor = Identity::Exited),
            ("record for another run dir", |c| c.run = (1, 9)),
            ("anchor record for another run dir", |c| {
                c.anchor_rec.run_dir_ino = 9;
            }),
            ("anchor record names another subtree", |c| {
                c.anchor_rec.cgroup_ino = 5;
            }),
            ("recorded subtree outside --rt-cgroup-parent", |c| {
                c.rec.cgroup_path = PathBuf::from("/sys/fs/cgroup/other/rk-managed-10-ab");
            }),
            ("another boot", |c| c.boot = Some("boot-2".to_owned())),
            (
                "foreign peer cred on rt.sock: not the anchor's child",
                |c| {
                    c.socket = SocketProbe::Live { pid: 555, uid: 0 };
                    c.rt = Some(facts("nginx", 1, 555, 77));
                },
            ),
            ("foreign peer cred on rt.sock: another uid", |c| {
                c.socket = SocketProbe::Live {
                    pid: 101,
                    uid: 1000,
                };
            }),
        ];
        for (what, brk) in cases {
            let mut c = adopt_case();
            brk(&mut c);
            let d = decide(&c);
            assert!(is_fallback(&d), "{what}: {d:?}");
        }
        // rt.sock answered by our anchor's group but not as rustkube-rt, or
        // not a usable SEQPACKET listener: never adopted either.
        for (what, socket, rt) in [
            (
                "peer in the anchor's group but not rustkube-rt",
                SocketProbe::Live { pid: 101, uid: 0 },
                Some(facts("rustkube-launch", 100, 100, 5001)),
            ),
            (
                "peer is a grandchild",
                SocketProbe::Live { pid: 101, uid: 0 },
                Some(facts(RT_COMM, 4242, 100, 5001)),
            ),
            ("stream listener", SocketProbe::WrongType, None),
            ("unusable", SocketProbe::Unusable("EACCES".to_owned()), None),
        ] {
            let mut c = adopt_case();
            c.socket = socket;
            c.rt = rt;
            let d = decide(&c);
            assert!(is_fallback(&d), "{what}: {d:?}");
        }
    }

    /// A VERIFIED anchor of ours with POSITIVE evidence against adopting
    /// it is stopped (never left running beside a second runtime).
    #[test]
    fn a_verified_but_unadoptable_anchor_is_stopped_not_left_running() {
        type Break = fn(&mut AdoptCase);
        let cases: [(&str, Break); 4] = [
            ("owned subtree gone or replaced", |c| {
                c.subtree = Evidence::No;
            }),
            ("socket-LB pin dir changed", |c| {
                c.pin = RecordedPinDir::Dir(PathBuf::from("/sys/fs/bpf/rk/node-b"));
            }),
            ("legacy pin dir", |c| {
                c.rec.socket_lb_pin_dir = RecordedPinDir::Legacy;
            }),
            ("rt started with other paths", |c| c.rt_args = Evidence::No),
        ];
        for (what, brk) in cases {
            let mut c = adopt_case();
            brk(&mut c);
            let d = decide(&c);
            assert!(matches!(d, AdoptDecision::StopStale(_)), "{what}: {d:?}");
        }
    }

    /// F-128: a VERIFIED anchor whose runtime is merely not verifiable right
    /// now (the anchor is respawning rt, or a fact is unreadable) is never
    /// stopped: it is waited for ([`adopt_or_stop_recorded`]).
    #[test]
    fn unverifiable_runtime_evidence_is_waited_for_never_stopped() {
        type Break = fn(&mut AdoptCase);
        let cases: [(&str, Break); 7] = [
            ("rt.sock missing (respawn window)", |c| {
                c.socket = SocketProbe::Missing;
                c.rt = None;
            }),
            ("rt.sock stale (rt exited, respawn pending)", |c| {
                c.socket = SocketProbe::Stale;
                c.rt = None;
            }),
            ("backlog full", |c| {
                c.socket = SocketProbe::Busy;
                c.rt = None;
            }),
            ("peer exited between connect and pidfd", |c| c.rt = None),
            ("rt command line unreadable", |c| {
                c.rt_args = Evidence::Unknown;
            }),
            ("owned subtree could not be opened", |c| {
                c.subtree = Evidence::Unknown;
            }),
            ("stale rt.sock and an unreadable command line", |c| {
                c.rt_args = Evidence::Unknown;
                c.socket = SocketProbe::Stale;
                c.rt = None;
            }),
        ];
        for (what, brk) in cases {
            let mut c = adopt_case();
            brk(&mut c);
            let d = decide(&c);
            assert!(matches!(d, AdoptDecision::Unavailable(_)), "{what}: {d:?}");
        }
        // A peer of another uid is positive evidence: never waited for.
        let mut c = adopt_case();
        c.socket = SocketProbe::Live {
            pid: 101,
            uid: 1000,
        };
        c.rt = None;
        assert!(is_fallback(&decide(&c)), "another uid serves rt.sock");
    }

    /// F-142: a predecessor whose status cannot be READ (its anchor's
    /// identity or `starttime`, or this boot's id) is never taken for an
    /// exit or another boot, whatever `rt.sock` shows: it is Unresolved
    /// (waited for, then refused with records and subtree preserved).
    #[test]
    fn an_unreadable_predecessor_status_is_never_an_exit() {
        type Break = fn(&mut AdoptCase);
        let unreadable: [(&str, Break); 3] = [
            ("anchor identity unreadable", |c| {
                c.anchor = Identity::Unknown("/proc/100/stat is unreadable".to_owned());
            }),
            ("anchor starttime unreadable", |c| {
                if let Identity::Alive(a) = &mut c.anchor {
                    a.stat.start = None;
                }
            }),
            ("boot id unreadable", |c| c.boot = None),
        ];
        type Probe = fn() -> SocketProbe;
        let sockets: [(&str, Probe); 3] = [
            ("live", || SocketProbe::Live { pid: 101, uid: 0 }),
            ("missing", || SocketProbe::Missing),
            ("stale", || SocketProbe::Stale),
        ];
        for (what, brk) in unreadable {
            for (sock, probe) in sockets {
                let mut c = adopt_case();
                brk(&mut c);
                c.socket = probe();
                if !matches!(c.socket, SocketProbe::Live { .. }) {
                    c.rt = None;
                }
                let d = decide(&c);
                assert!(
                    matches!(d, AdoptDecision::Unresolved(_)),
                    "{what}, socket {sock}: {d:?}"
                );
            }
        }
        // A CONFIRMED exit or another boot is positive evidence: fallback.
        let mut c = adopt_case();
        c.anchor = Identity::Exited;
        c.socket = SocketProbe::Missing;
        c.rt = None;
        assert!(is_fallback(&decide(&c)), "confirmed exit");
        let mut c = adopt_case();
        c.boot = Some("boot-2".to_owned());
        c.socket = SocketProbe::Stale;
        c.rt = None;
        assert!(is_fallback(&decide(&c)), "another boot");
        // A readable identity that differs stays positive evidence even
        // with an unreadable starttime.
        let mut c = adopt_case();
        c.anchor = Identity::Alive(facts("bash", 1, 100, 5000));
        if let Identity::Alive(a) = &mut c.anchor {
            a.stat.start = None;
        }
        assert!(is_fallback(&decide(&c)), "another comm");
    }

    #[test]
    fn identity_is_exited_only_when_confirmed() {
        // A pid that cannot exist: ESRCH, a confirmed exit.
        assert!(matches!(pin_and_identify(i32::MAX), Identity::Exited));
        let me = i32::try_from(std::process::id()).unwrap();
        assert!(matches!(pin_and_identify(me), Identity::Alive(_)));
        let unknown = with_proc_fault(ProcFault::Identity(me), || pin_and_identify(me));
        assert!(
            matches!(&unknown, Identity::Unknown(why) if why.contains("unreadable")),
            "{unknown:?}"
        );
    }

    #[test]
    fn anchor_record_round_trips_and_is_strict() {
        let rec = adopt_case().anchor_rec;
        let body = rec.encode();
        assert_eq!(AnchorRecord::decode(&body), Some(rec));
        let without = |key: &str| -> String {
            let kept: Vec<&str> = body
                .lines()
                .filter(|l| !l.starts_with(&format!("{key}=")))
                .collect();
            format!("{}\n", kept.join("\n"))
        };
        for key in [
            "run_dir_dev",
            "run_dir_ino",
            "cgroup_dev",
            "cgroup_ino",
            "pid",
            "pgid",
            "start",
            "boot_id",
        ] {
            assert_eq!(AnchorRecord::decode(&without(key)), None, "missing {key}");
            assert_eq!(
                AnchorRecord::decode(&format!("{body}{key}=1\n")),
                None,
                "duplicate {key}"
            );
        }
        for bad in [
            String::new(),
            body.replacen(ANCHOR_MAGIC, "rk-managed-anchor v0", 1),
            format!("{body}extra=1\n"),
            format!("{body}garbage\n"),
            body.replacen("pid=100", "pid=1", 1),
            body.replacen("pgid=100", "pgid=-3", 1),
            body.replacen("start=5000", "start=-1", 1),
            body.replacen("boot_id=boot-1", "boot_id=", 1),
            body.replacen("boot_id=boot-1", "boot_id=a b", 1),
        ] {
            assert_eq!(AnchorRecord::decode(&bad), None, "{bad:?}");
        }
    }

    /// F-159: only a MISSING record reads as absent. One that exists but
    /// does not decode (empty, truncated, garbage, not UTF-8, magic only) is
    /// an error naming the file, and reading it never changes its bytes.
    #[test]
    fn a_malformed_receipt_is_not_an_absent_one() {
        let dir = tempfile::tempdir().unwrap();
        // A fresh run dir (created 0700): an existing 0755 one is refused.
        let run_path = dir.path().join("run");
        let run = prepare_run_dir(&run_path).unwrap();
        let path = run_path.join(ANCHOR_STATE_FILE);
        assert!(matches!(
            read_receipt(&run, ANCHOR_STATE_FILE, AnchorRecord::decode),
            Ok(None)
        ));
        let body = adopt_case().anchor_rec.encode();
        std::fs::write(&path, &body).unwrap();
        assert!(matches!(
            read_receipt(&run, ANCHOR_STATE_FILE, AnchorRecord::decode),
            Ok(Some(_))
        ));
        let half = body.len() / 2;
        // F-159 follow-up: a readable record is MALFORMED (never "unreadable")
        // whatever is wrong with its bytes, invalid UTF-8 included.
        for (what, bytes, tag) in [
            ("empty", Vec::new(), "(0 bytes, empty)"),
            (
                "truncated",
                body.as_bytes().get(..half).unwrap().to_vec(),
                "bytes)",
            ),
            ("garbage", b"garbage\n".to_vec(), "(8 bytes)"),
            (
                "not UTF-8",
                vec![0xff, 0xfe, 0x00, 0x80],
                "(4 bytes, not UTF-8)",
            ),
            (
                "magic only",
                format!("{ANCHOR_MAGIC}\n").into_bytes(),
                "bytes)",
            ),
        ] {
            std::fs::write(&path, &bytes).unwrap();
            let got = read_receipt(&run, ANCHOR_STATE_FILE, AnchorRecord::decode);
            assert!(
                matches!(&got, Err(AdoptDecision::Malformed(why))
                    if why.contains(ANCHOR_STATE_FILE)
                        && why.contains("is not a recognised managed-runtime record")
                        && why.contains(tag)),
                "{what}: {got:?}"
            );
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "{what}: untouched");
        }
    }

    #[test]
    fn rt_paths_must_match_exactly_once() {
        let cfg = rt_cfg(Path::new("/run/rk/rt.sock"));
        let owned = Path::new("/sys/fs/cgroup/rk/rk-managed-1-00");
        let exe = RuntimeExe::SelfExe(PathBuf::from("/usr/local/bin/rustkube"));
        let expected = anchor_argv_for(&cfg, owned, &exe, "adopt-check").unwrap();
        // rt's own command line: the anchor name differs, the paths do not.
        let mut actual = anchor_argv_for(&cfg, owned, &exe, "rustkube-anchor-77").unwrap();
        actual.insert(0, "/usr/local/bin/rustkube".to_owned());
        assert!(rt_paths_match(&actual, &expected));
        // A changed data dir, cgroup subtree or binary is not adoptable.
        let mut other = cfg.clone();
        other.data_dir = PathBuf::from("/var/lib/other");
        for changed in [
            anchor_argv_for(&other, owned, &exe, "a").unwrap(),
            anchor_argv_for(
                &cfg,
                Path::new("/sys/fs/cgroup/rk/rk-managed-2-00"),
                &exe,
                "a",
            )
            .unwrap(),
            anchor_argv_for(
                &cfg,
                owned,
                &RuntimeExe::Siblings(PathBuf::from("/opt/rk/bin")),
                "a",
            )
            .unwrap(),
        ] {
            assert!(!rt_paths_match(&changed, &expected), "{changed:?}");
        }
        // A missing or repeated flag is never a match.
        let missing: Vec<String> = actual
            .iter()
            .filter(|a| a.as_str() != "--log-root")
            .cloned()
            .collect();
        assert!(!rt_paths_match(&missing, &expected));
        let mut twice = actual.clone();
        twice.extend(["--run-dir".to_owned(), "/run/rk".to_owned()]);
        assert!(!rt_paths_match(&twice, &expected));
    }

    #[test]
    fn proc_stat_reads_the_start_time() {
        let st = parse_proc_stat(
            b"42 (rustkube-anchor) S 1 42 42 0 -1 4194560 10 0 0 0 1 2 0 0 20 0 1 0 987654 \
              1000 200 18446744073709551615\n",
        )
        .unwrap();
        assert_eq!(
            (st.comm.as_str(), st.ppid, st.pgrp, st.start),
            ("rustkube-anchor", 1, 42, Some(987_654))
        );
        // Truncated before field 22: no identity.
        let st = parse_proc_stat(b"42 (x) S 1 42 42 0 -1\n").unwrap();
        assert_eq!(st.start, None);
        // Our own start time is stable and readable.
        let me = i32::try_from(std::process::id()).unwrap();
        let a = proc_stat(me).and_then(|s| s.start);
        assert!(a.is_some());
        assert_eq!(a, proc_stat(me).and_then(|s| s.start));
    }

    /// Spawns the fake runtime on `dir` and waits until it is ready. `None`
    /// without `python3` or a readable boot id.
    async fn ready_runtime(
        dir: &Path,
    ) -> Option<(ServerConfig, ManagedRuntimeConfig, ManagedRuntime, PathBuf)> {
        let bin = fake_runtime_bins(dir)?;
        boot_id()?;
        let run = dir.join("run/rustkube");
        let mut cfg = rt_cfg(&run.join("rt.sock"));
        cfg.data_dir = dir.join("data");
        let managed = ManagedRuntimeConfig {
            bin_dir: Some(bin),
            cgroup_parent: dir.join("cg"),
            stop_on_exit: false,
        };
        let mut rt = ManagedRuntime::spawn(&cfg, &managed).unwrap();
        assert!(!rt.is_adopted());
        rt.wait_ready(Duration::from_secs(10)).await.unwrap();
        Some((cfg, managed, rt, run))
    }

    /// Kills whatever is left of a detached test runtime.
    fn kill_group(anchor: i32) {
        let _gone =
            rustix::process::kill_process_group(Pid::from_raw(anchor).unwrap(), Signal::KILL);
    }

    /// Detach keeps everything running; the next spawn ADOPTS the same
    /// anchor, rt and subtree; the adopted runtime's shutdown (SIGTERM via
    /// pidfd, the stalled rt SIGKILLed via pidfd) retires it completely.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn detach_then_spawn_adopts_the_same_runtime_and_its_shutdown_retires_it() {
        let dir = tempfile::tempdir().unwrap();
        let Some((cfg, managed, rt, run)) = Box::pin(ready_runtime(dir.path())).await else {
            return;
        };
        let anchor = i32::try_from(rt.anchor_pid()).unwrap();
        let rt_pid = rt.rt_pid().unwrap();
        let owned = rt.owned_cgroup().to_path_buf();
        assert!(run.join(ANCHOR_STATE_FILE).exists(), "anchor recorded");
        let status = rt.detach();
        assert!(status.contains("detached"), "{status}");
        assert!(alive(anchor) && alive(rt_pid), "detach signals nothing");
        assert!(owned.is_dir());
        assert!(run.join(OWNED_CGROUP_STATE_FILE).exists());
        assert!(run.join(ANCHOR_STATE_FILE).exists());

        let mut adopted = ManagedRuntime::spawn(&cfg, &managed).unwrap();
        assert!(adopted.is_adopted());
        assert_eq!(i32::try_from(adopted.anchor_pid()).unwrap(), anchor);
        assert_eq!(adopted.owned_cgroup(), owned.as_path());
        assert!(
            adopted
                .recovery()
                .unwrap()
                .contains("adopted the running runtime"),
            "{:?}",
            adopted.recovery()
        );
        adopted.wait_ready(Duration::from_secs(10)).await.unwrap();
        assert_eq!(adopted.rt_pid(), Some(rt_pid), "the same rt serves rt.sock");
        // While adopted the run dir is locked again.
        assert!(
            ManagedRuntime::spawn(&cfg, &managed)
                .unwrap_err()
                .message()
                .contains("another managed rustkube runtime")
        );

        let status = adopted
            .shutdown_with_grace(Duration::from_millis(300))
            .await
            .unwrap();
        assert!(status.contains("adopted"), "{status}");
        assert!(!alive(anchor), "adopted anchor stopped");
        assert!(!alive(rt_pid), "stalled rt SIGKILLed through its pidfd");
        assert!(!owned.exists(), "owned subtree retired");
        assert!(!run.join(OWNED_CGROUP_STATE_FILE).exists());
        assert!(!run.join(ANCHOR_STATE_FILE).exists());
    }

    /// A record whose starttime does not match (pid reuse) falls back to
    /// today's path: the live process is NOT signalled and the live rt.sock
    /// is never displaced (the start is refused, nothing is stranded).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tampered_start_time_falls_back_and_signals_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let Some((cfg, managed, rt, run)) = Box::pin(ready_runtime(dir.path())).await else {
            return;
        };
        let anchor = i32::try_from(rt.anchor_pid()).unwrap();
        let rt_pid = rt.rt_pid().unwrap();
        let _status = rt.detach();
        let path = run.join(ANCHOR_STATE_FILE);
        let mut rec = AnchorRecord::decode(&std::fs::read_to_string(&path).unwrap()).unwrap();
        rec.start += 1;
        std::fs::write(&path, rec.encode()).unwrap();

        let err = ManagedRuntime::spawn(&cfg, &managed).unwrap_err();
        assert!(err.message().contains("refusing to displace"), "{err}");
        assert!(alive(anchor) && alive(rt_pid), "nothing was signalled");
        assert!(path.exists(), "a refused start removes nothing");
        kill_group(anchor);
    }

    /// The anchor died but its rt still serves rt.sock: not adoptable, and
    /// today's refusal stands (the orphaned rt is never displaced).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dead_anchor_with_a_live_rt_is_not_adopted() {
        let dir = tempfile::tempdir().unwrap();
        let Some((cfg, managed, rt, _run)) = Box::pin(ready_runtime(dir.path())).await else {
            return;
        };
        let anchor = i32::try_from(rt.anchor_pid()).unwrap();
        let rt_pid = rt.rt_pid().unwrap();
        let watch = rt.exit_watch().unwrap();
        let _status = rt.detach();
        rustix::process::kill_process(Pid::from_raw(anchor).unwrap(), Signal::KILL).unwrap();
        tokio::time::timeout(Duration::from_secs(5), watch.exited())
            .await
            .expect("anchor exited");

        let err = ManagedRuntime::spawn(&cfg, &managed).unwrap_err();
        assert!(err.message().contains("refusing to displace"), "{err}");
        assert!(alive(rt_pid), "the orphaned rt was not signalled");
        rustix::process::kill_process(Pid::from_raw(rt_pid).unwrap(), Signal::KILL).unwrap();
    }

    /// Live (non-zombie) fake runtime processes started from `dir`.
    fn runtime_procs_under(dir: &Path) -> Vec<i32> {
        let needle = dir.as_os_str().as_encoded_bytes();
        std::fs::read_dir("/proc")
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<i32>().ok())
            .filter(|&pid| {
                let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
                let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
                [ANCHOR_COMM, RT_COMM].contains(&comm.trim())
                    && cmd.windows(needle.len()).any(|w| w == needle)
                    && alive(pid)
            })
            .collect()
    }

    /// Waits (bounded) until `pid` is dead (gone or a zombie).
    async fn until_dead(pid: i32) {
        for _ in 0..500 {
            if !alive(pid) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("pid {pid} still alive");
    }

    /// F-128: the recorded anchor is verified ours but its rt NEVER serves
    /// rt.sock again (here: the socket was unlinked under a live rt). The
    /// start waits, then is REFUSED without signalling anything: anchor, rt,
    /// subtree and both records are left exactly as they were.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_verified_anchor_whose_rt_never_serves_again_is_refused_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let Some((cfg, managed, rt, run)) = Box::pin(ready_runtime(dir.path())).await else {
            return;
        };
        let anchor = i32::try_from(rt.anchor_pid()).unwrap();
        let rt_pid = rt.rt_pid().unwrap();
        let owned = rt.owned_cgroup().to_path_buf();
        let _status = rt.detach();
        std::fs::remove_file(run.join("rt.sock")).unwrap();

        let started = Instant::now();
        let err = with_adopt_wait(Duration::from_millis(1500), || {
            ManagedRuntime::spawn(&cfg, &managed)
        })
        .unwrap_err();
        assert!(
            started.elapsed() >= Duration::from_millis(1500),
            "it waited"
        );
        assert!(
            err.message()
                .contains("Refusing to start WITHOUT touching it")
                && err.message().contains(&format!("kill -TERM -- -{anchor}")),
            "{err}"
        );
        assert!(alive(anchor) && alive(rt_pid), "nothing was signalled");
        assert!(owned.is_dir(), "the subtree is kept");
        assert!(run.join(OWNED_CGROUP_STATE_FILE).exists());
        assert!(run.join(ANCHOR_STATE_FILE).exists());
        kill_group(anchor);
    }

    /// F-142: the recorded anchor is alive, but whether it still runs cannot
    /// be READ (its `/proc` identity, or this boot's id) while `rt.sock` is
    /// stale or missing (rt crashed; the respawn is pending). Without the fix
    /// this was taken for an exit: the anchor receipt was unlinked and the
    /// owned subtree, with its pods, retired. Now the start waits, then is
    /// REFUSED with both records and the subtree kept and nothing signalled.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unreadable_predecessor_is_refused_with_its_records_and_subtree_kept() {
        let dir = tempfile::tempdir().unwrap();
        let Some((cfg, managed, rt, run)) = Box::pin(ready_runtime(dir.path())).await else {
            return;
        };
        let bin = managed.bin_dir.clone().unwrap();
        // Once killed, rt stays down for the whole test (respawn in 30 s).
        std::fs::write(bin.join("respawn-delay"), "30").unwrap();
        let anchor = i32::try_from(rt.anchor_pid()).unwrap();
        let rt_pid = rt.rt_pid().unwrap();
        let owned = rt.owned_cgroup().to_path_buf();
        let _status = rt.detach();
        rustix::process::kill_process(Pid::from_raw(rt_pid).unwrap(), Signal::KILL).unwrap();
        until_dead(rt_pid).await;
        let identity = ProcFault::Identity(anchor);
        for (what, fault, socket_gone) in [
            ("unreadable /proc identity, stale rt.sock", identity, false),
            (
                "unreadable boot id, stale rt.sock",
                ProcFault::BootId,
                false,
            ),
            ("unreadable /proc identity, rt.sock missing", identity, true),
            (
                "unreadable boot id, rt.sock missing",
                ProcFault::BootId,
                true,
            ),
        ] {
            if socket_gone {
                let _gone = std::fs::remove_file(run.join("rt.sock"));
            }
            let err = with_proc_fault(fault, || {
                with_adopt_wait(Duration::from_millis(600), || {
                    ManagedRuntime::spawn(&cfg, &managed)
                })
            })
            .unwrap_err();
            assert!(
                err.message().contains("could not establish")
                    && err
                        .message()
                        .contains("Refusing to start WITHOUT touching it"),
                "{what}: {err}"
            );
            assert!(alive(anchor), "{what}: nothing was signalled");
            assert!(owned.is_dir(), "{what}: the subtree was not retired");
            assert!(run.join(ANCHOR_STATE_FILE).exists(), "{what}: receipt kept");
            assert!(
                run.join(OWNED_CGROUP_STATE_FILE).exists(),
                "{what}: record kept"
            );
        }
        std::fs::remove_file(bin.join("respawn-delay")).unwrap();
        kill_group(anchor);
    }

    /// F-159: an anchor receipt (or recovery record) that exists but does
    /// not decode, while the other record is valid and `rt.sock` is stale or
    /// missing (rt crashed; the respawn is pending). Without the fix the
    /// receipt was taken for ABSENT: the start fell back, unlinked it and
    /// retired the live owned subtree. Now every assessment of the wait is
    /// Unresolved and the start is REFUSED with the bytes and subtree kept.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_malformed_receipt_is_refused_with_its_bytes_and_subtree_kept() {
        let dir = tempfile::tempdir().unwrap();
        let Some((cfg, managed, rt, run)) = Box::pin(ready_runtime(dir.path())).await else {
            return;
        };
        let bin = managed.bin_dir.clone().unwrap();
        // Once killed, rt stays down for the whole test (respawn in 30 s).
        std::fs::write(bin.join("respawn-delay"), "30").unwrap();
        let anchor = i32::try_from(rt.anchor_pid()).unwrap();
        let rt_pid = rt.rt_pid().unwrap();
        let owned = rt.owned_cgroup().to_path_buf();
        let _status = rt.detach();
        rustix::process::kill_process(Pid::from_raw(rt_pid).unwrap(), Signal::KILL).unwrap();
        until_dead(rt_pid).await;
        let mut cases = Vec::new();
        for name in [ANCHOR_STATE_FILE, OWNED_CGROUP_STATE_FILE] {
            let good = std::fs::read(run.join(name)).unwrap();
            let half = good.get(..good.len() / 2).unwrap().to_vec();
            let magic = good.split(|&b| b == b'\n').next().unwrap().to_vec();
            for (what, bytes) in [
                ("empty", Vec::new()),
                ("truncated", half),
                ("garbage", b"garbage\n".to_vec()),
                ("not UTF-8", vec![0xff, 0xfe, 0x00, 0x80]),
                ("magic only", magic),
            ] {
                cases.push((name, what, good.clone(), bytes));
            }
        }
        for socket_gone in [false, true] {
            if socket_gone {
                let _gone = std::fs::remove_file(run.join("rt.sock"));
            }
            for (name, what, good, bytes) in &cases {
                let what = format!("{name} {what}, rt.sock missing: {socket_gone}");
                std::fs::write(run.join(name), bytes).unwrap();
                let err = with_adopt_wait(Duration::from_millis(600), || {
                    ManagedRuntime::spawn(&cfg, &managed)
                })
                .unwrap_err();
                // F-159 follow-up: every malformation (invalid UTF-8 too) is
                // reported as a bad RECORD, never with the "make … readable
                // (hidepid=)" hint of an unreadable fact.
                let msg = err.message();
                assert!(
                    msg.contains("is not a recognised managed-runtime record")
                        && msg.contains("Refusing to start WITHOUT touching it")
                        && !msg.contains("readable")
                        && !msg.contains("hidepid"),
                    "{what}: {err}"
                );
                if bytes.first() == Some(&0xff) {
                    assert!(msg.contains("not UTF-8"), "{what}: {err}");
                }
                assert_eq!(
                    &std::fs::read(run.join(name)).unwrap(),
                    bytes,
                    "{what}: the malformed record is kept byte for byte"
                );
                assert!(alive(anchor), "{what}: nothing was signalled");
                assert!(owned.is_dir(), "{what}: the subtree was not retired");
                for other in [ANCHOR_STATE_FILE, OWNED_CGROUP_STATE_FILE] {
                    assert!(run.join(other).exists(), "{what}: {other} kept");
                }
                std::fs::write(run.join(name), good).unwrap();
            }
        }
        std::fs::remove_file(bin.join("respawn-delay")).unwrap();
        kill_group(anchor);
    }

    /// F-128: a restart DURING the anchor's rt respawn (rt crashed; its
    /// socket is stale, then missing, until the next generation binds it)
    /// waits for the respawn and ADOPTS the same anchor with its new rt —
    /// nothing is stopped, the subtree is kept.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_restart_during_an_rt_respawn_waits_and_adopts_the_new_generation() {
        let dir = tempfile::tempdir().unwrap();
        let Some((cfg, managed, rt, run)) = Box::pin(ready_runtime(dir.path())).await else {
            return;
        };
        let bin = managed.bin_dir.clone().unwrap();
        std::fs::write(bin.join("respawn-delay"), "1.5").unwrap();
        let anchor = i32::try_from(rt.anchor_pid()).unwrap();
        let owned = rt.owned_cgroup().to_path_buf();
        let mut rt_pid = rt.rt_pid().unwrap();
        let _status = rt.detach();
        for socket_gone in [false, true] {
            // rt crashes: the anchor respawns it 1.5 s later. The stale
            // socket inode stays (or is removed too).
            rustix::process::kill_process(Pid::from_raw(rt_pid).unwrap(), Signal::KILL).unwrap();
            until_dead(rt_pid).await;
            if socket_gone {
                std::fs::remove_file(run.join("rt.sock")).unwrap();
            }
            let mut adopted = with_adopt_wait(Duration::from_secs(20), || {
                ManagedRuntime::spawn(&cfg, &managed)
            })
            .unwrap();
            assert!(adopted.is_adopted(), "socket gone: {socket_gone}");
            assert_eq!(i32::try_from(adopted.anchor_pid()).unwrap(), anchor);
            assert_eq!(adopted.owned_cgroup(), owned.as_path());
            let note = adopted.recovery().unwrap_or_default().to_owned();
            assert!(note.contains("waited for the recorded runtime"), "{note}");
            adopted.wait_ready(Duration::from_secs(10)).await.unwrap();
            let next = adopted.rt_pid().unwrap();
            assert_ne!(next, rt_pid, "the respawned generation serves rt.sock");
            assert!(alive(anchor), "the anchor was never signalled");
            rt_pid = next;
            let _status = adopted.detach();
        }
        std::fs::remove_file(bin.join("respawn-delay")).unwrap();
        let last = with_adopt_wait(Duration::from_secs(20), || {
            ManagedRuntime::spawn(&cfg, &managed)
        })
        .unwrap();
        assert!(last.is_adopted());
        last.shutdown_with_grace(Duration::from_millis(300))
            .await
            .unwrap();
        assert!(!alive(anchor) && !alive(rt_pid));
        assert!(!owned.exists());
    }

    /// F-127: a runtime is accepted only once BOTH records are durable. An
    /// anchor record that cannot be written or whose directory sync fails
    /// fails startup; the runtime just spawned is stopped again (no live
    /// anchor or rt is left), and its subtree and records are removed, so a
    /// later start begins from a clean slate.
    #[test]
    fn a_runtime_whose_records_cannot_be_made_durable_is_rolled_back() {
        let dir = tempfile::tempdir().unwrap();
        let Some(bin) = fake_runtime_bins(dir.path()) else {
            return;
        };
        if boot_id().is_none() {
            return;
        }
        let run = dir.path().join("run/rustkube");
        let mut cfg = rt_cfg(&run.join("rt.sock"));
        cfg.data_dir = dir.path().join("data");
        let parent = dir.path().join("cg");
        let managed = ManagedRuntimeConfig {
            bin_dir: Some(bin),
            cgroup_parent: parent.clone(),
            stop_on_exit: false,
        };
        let owned_left = || {
            std::fs::read_dir(&parent).map_or(0, |d| {
                d.filter(|e| {
                    e.as_ref()
                        .is_ok_and(|e| e.file_name().to_string_lossy().starts_with("rk-managed-"))
                })
                .count()
            })
        };
        for (file, fault) in [
            (ANCHOR_STATE_FILE, StateFault::Write),
            (ANCHOR_STATE_FILE, StateFault::DirSync),
            (OWNED_CGROUP_STATE_FILE, StateFault::Write),
            (OWNED_CGROUP_STATE_FILE, StateFault::DirSync),
        ] {
            let what = format!("{file} {fault:?}");
            let err = with_state_fault(file, fault, || ManagedRuntime::spawn(&cfg, &managed))
                .unwrap_err();
            if file == ANCHOR_STATE_FILE {
                assert!(
                    err.message()
                        .contains("record the managed runtime for adoption"),
                    "{what}: {err}"
                );
            }
            assert_eq!(
                runtime_procs_under(dir.path()),
                Vec::<i32>::new(),
                "{what}: no live runtime left"
            );
            assert_eq!(owned_left(), 0, "{what}: subtree removed");
            assert!(!run.join(OWNED_CGROUP_STATE_FILE).exists(), "{what}");
            assert!(!run.join(ANCHOR_STATE_FILE).exists(), "{what}");
        }
        // Without a fault the same run dir starts (and records) normally.
        let rt = ManagedRuntime::spawn(&cfg, &managed).unwrap();
        assert!(run.join(ANCHOR_STATE_FILE).exists());
        let anchor = i32::try_from(rt.anchor_pid()).unwrap();
        let _status = rt.detach();
        kill_group(anchor);
    }

    /// A spawned runtime's shutdown (the full stop) also deletes the anchor
    /// record, so nothing is left to adopt.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_spawned_runtime_shutdown_deletes_both_records() {
        let dir = tempfile::tempdir().unwrap();
        let Some((_cfg, _managed, rt, run)) = Box::pin(ready_runtime(dir.path())).await else {
            return;
        };
        let anchor = i32::try_from(rt.anchor_pid()).unwrap();
        let rec =
            AnchorRecord::decode(&std::fs::read_to_string(run.join(ANCHOR_STATE_FILE)).unwrap())
                .unwrap();
        assert_eq!((rec.pid, rec.pgid), (anchor, anchor));
        assert_eq!(rec.start, proc_stat(anchor).and_then(|s| s.start).unwrap());
        assert_eq!(Some(rec.boot_id), boot_id());
        let status = rt
            .shutdown_with_grace(Duration::from_millis(300))
            .await
            .unwrap();
        assert!(!status.contains("adopted"), "{status}");
        assert!(!alive(anchor));
        assert!(!run.join(OWNED_CGROUP_STATE_FILE).exists());
        assert!(!run.join(ANCHOR_STATE_FILE).exists());
    }
}
