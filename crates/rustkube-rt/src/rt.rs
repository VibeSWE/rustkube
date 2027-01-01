//! `rustkube-rt`: the single-threaded `epoll` supervisor (no Tokio, no threads).
//!
//! ## Startup (also after `kill -9` + anchor respawn, or a `Reexec` upgrade)
//!
//! 1. Probe `PIDFD_INFO_EXIT` ([`exitinfo::probe`]); `< 6.15` selects the anchor-waitid
//!    fallback.
//! 2. Open `<run_dir>/journal/events.journal` to resume the previous generation's
//!    sandbox and container state and event sequence (`seq`).
//! 3. Connect to the anchor, `Hello`, adopt every replayed `Entry` (pidfd + stdout/stderr
//!    read ends) and reconcile against the journal. `Reaped` notes that the anchor
//!    interleaves with the replay (an exit while replay was paused on `EAGAIN`) are
//!    buffered and applied once the entries are adopted:
//!
//!    | journal | anchor | action |
//!    |---|---|---|
//!    | `Running` | entry, alive | adopt (pidfd + pipes back in epoll) |
//!    | `Running` | entry, exited in the crash window | adopt + resolve the exit (`PIDFD_INFO_EXIT` / anchor status) |
//!    | `Created` | entry | uncommitted launch (rt died before journaling `ContainerStarted`, so its launcher never got the commit ACK and kills the payload): `SIGKILL`, journal `Exited{128}`, drain, `Remove` |
//!    | `Exited` | entry | exit already journaled: adopt to drain pipes, then `Remove` |
//!    | `Running` | none | state lost (anchor restarted): `cgroup.kill` the orphaned leaf, `ContainerExited{137, ContainerStatusUnknown}` |
//!    | none / removed | entry | untracked: `SIGKILL`, drain, `Remove` |
//!    | `Running`, unreadable (F-293) | entry | `SIGKILL` + `cgroup.kill`, journal `ContainerExited{137, ContainerStatusUnknown}`, drain, `Remove` |
//!    | `Created`, unreadable (F-293) | none | never started: journal `ContainerExited{137, ContainerStatusUnknown}` |
//!
//!    "Unreadable" = a container whose journal record this rt could not fully
//!    read (e.g. written by a newer rt before a rollback; see
//!    [`crate::journal::State::unreadable_containers`]): its settings are
//!    unknown, so it is never adopted, started or exec'd. The other rows
//!    apply to it unchanged (`Running` without an entry is killed as lost).
//!
//!    `sandboxes/*` directories without a journal record (a crash inside
//!    `CreateSandbox`) are unpinned and removed, with their pod cgroup; then every
//!    `pod-<uid>` cgroup directly under `--cgroup-parent` without a journal sandbox
//!    (e.g. a crash in `RemoveSandbox` after the sandbox dir was removed but before the
//!    pod cgroup was) is `cgroup.kill`ed and removed (`Busy` ones retried). Adopted
//!    containers resolve their leaf as `ctr-<id>`, falling back to an existing pre-R2
//!    `<id>` leaf ([`crate::ids::resolve_existing_leaf`]).
//! 4. Bind the API socket (`<run_dir>/rt.sock`, dir `0700`, socket `0600`).
//!
//! ## Outbound anchor records
//!
//! `Remove`, `LogError` and `Watch` go through a bounded queue ([`ANCHOR_QUEUE_MAX`]):
//! `EAGAIN` queues and arms `EPOLLOUT` (drained in order, before any later `Store`).
//! Nothing is ever dropped; if the queue overflows or a send fails hard, rt exits so the
//! anchor respawns it and recovery re-derives every pending `Remove` from the replay.
//!
//! ## Steady state
//!
//! One `epoll_wait` over: anchor socket, API listener + connections, the single
//! inotify fd ([`crate::pleg`]), every container pidfd and stdout/stderr pipe. The wait
//! has a timeout only while something is time-bound (an exit awaiting publication, a
//! stop grace deadline).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustix::event::epoll;
use rustix::net::{SocketAddrUnix, SocketFlags};

use crate::api::{EventKind, ExitVia, Frame, SandboxSpec};
use crate::crilog::RotationPolicy;
use crate::exitinfo::{self, ExitInfoSupport, KernelVersion};
use crate::ids::{ContainerId, PodUid};
use crate::journal::{Journal, JournalLimits};
use crate::launch::Isolation;
use crate::pleg::{self, CgroupWatcher};
use crate::server::{Conn, Conns, Flow};
use crate::supervise::{Live, Waiter};
use crate::util::{now_ns, set_nonblocking};
use crate::wire::{self, Msg, Op};
use crate::{emit, transport};

/// cgroup v2 mount point.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// Default cgroup parent for pods (`<parent>/pod-<uid>/<id>`).
pub const DEFAULT_CGROUP_PARENT: &str = "/sys/fs/cgroup/rustkube";
/// Re-check period while an exit awaits publication / the anchor's `Reaped` note.
pub const PENDING_TICK: Duration = Duration::from_millis(10);
/// How long a synchronous anchor exchange (`Store`, `Hello` replay) may take.
pub const ANCHOR_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a launcher may take to hand back a container.
pub const LAUNCH_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a launcher may take to exit (status 0) after rt's commit ACK; it only
/// drops its handles and returns, so anything slower is a rollback or a hang.
pub const LAUNCHER_EXIT_TIMEOUT: Duration = Duration::from_secs(5);
/// Max queued outbound anchor records before rt gives up and exits (respawn + replay).
pub const ANCHOR_QUEUE_MAX: usize = 4096;
/// Period of the safety-net retry for `Busy` container leaves and pod cgroups.
pub const BUSY_RETRY: Duration = Duration::from_secs(1);

// epoll tag layout: kind (4 bits) | index (28 bits) | generation (32 bits).
pub(crate) const K_ANCHOR: u64 = 0;
pub(crate) const K_LISTENER: u64 = 1;
pub(crate) const K_PLEG: u64 = 2;
pub(crate) const K_CONN: u64 = 3;
pub(crate) const K_PIDFD: u64 = 4;
pub(crate) const K_STDOUT: u64 = 5;
pub(crate) const K_STDERR: u64 = 6;

/// Builds an epoll tag.
#[must_use]
pub fn tag(kind: u64, index: usize, generation: u32) -> u64 {
    let i = u64::try_from(index).unwrap_or(0) & 0x0fff_ffff;
    (u64::from(generation) << 32) | (i << 4) | (kind & 0xf)
}

/// Splits an epoll tag into `(kind, index, generation)`.
#[must_use]
pub fn untag(t: u64) -> (u64, usize, u32) {
    let idx = usize::try_from((t >> 4) & 0x0fff_ffff).unwrap_or(usize::MAX);
    (t & 0xf, idx, u32::try_from(t >> 32).unwrap_or(0))
}

/// rt configuration (CLI flags; see [`RtConfig::parse`]).
#[derive(Clone, Debug)]
pub struct RtConfig {
    /// Anchor abstract socket name (`--anchor`).
    pub anchor: String,
    /// Run dir: `rt.sock`, `journal/`, `sandboxes/` (`--run-dir`).
    pub run_dir: PathBuf,
    /// `rustkube-launch` binary (`--launch`).
    pub launch_bin: PathBuf,
    /// Isolation (`--isolation full|none`).
    pub isolation: Isolation,
    /// cgroup parent (`--cgroup-parent`, `Full` only).
    pub cgroup_parent: PathBuf,
    /// Base for default log paths (`--log-root`).
    pub log_root: PathBuf,
    /// Authorized pod-volumes root (`--volume-root`): every non-`source_fd`
    /// bind-mount `source_root` must lie strictly below it. `None` disables
    /// path-based mounts (passed-fd mounts via `SCM_RIGHTS` still work).
    pub volume_root: Option<PathBuf>,
    /// API uid allow-list (`--allow-uid`, repeatable; default: own uid).
    pub allow_uids: Vec<u32>,
    /// CRI log rotation (`--max-log-size`, `--max-log-files`).
    pub rotation: RotationPolicy,
    /// Journal limits (`--journal-max-bytes`, `--ring-events`, `--ring-bytes`).
    pub journal: JournalLimits,
    /// Force the `< 6.15` path (`--exit-info fallback`).
    pub force_fallback: bool,
    /// Generation (`RK_RT_GENERATION`, set by the anchor).
    pub generation: u32,
    /// Original argv (for `Reexec`).
    pub argv: Vec<OsString>,
}

fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, m.to_owned())
}

impl RtConfig {
    /// Parses rt flags.
    ///
    /// # Errors
    /// Usage errors.
    pub fn parse(args: Vec<OsString>, generation: u32) -> io::Result<Self> {
        let mut c = Self {
            anchor: String::new(),
            run_dir: PathBuf::new(),
            launch_bin: sibling_launch_bin(),
            isolation: Isolation::Full,
            cgroup_parent: PathBuf::from(DEFAULT_CGROUP_PARENT),
            log_root: PathBuf::from("/var/log/pods"),
            volume_root: None,
            allow_uids: Vec::new(),
            rotation: RotationPolicy {
                max_size: 10 * 1024 * 1024,
                max_files: 5,
            },
            journal: JournalLimits::default(),
            force_fallback: false,
            generation,
            argv: args.clone(),
        };
        let mut it = args.into_iter();
        while let Some(k) = it.next() {
            let v = it.next().ok_or_else(|| bad("flag needs a value"))?;
            c.flag(k.to_str().unwrap_or(""), v)?;
        }
        if c.anchor.is_empty() || !c.run_dir.is_absolute() {
            return Err(bad("--anchor and an absolute --run-dir are required"));
        }
        if c.allow_uids.is_empty() {
            c.allow_uids.push(rustix::process::geteuid().as_raw());
        }
        Ok(c)
    }

    fn flag(&mut self, k: &str, v: OsString) -> io::Result<()> {
        let s = v.to_str().unwrap_or("").to_owned();
        let n = |what: &str| s.parse::<u64>().map_err(|_err| bad(what));
        match k {
            "--anchor" => self.anchor = s,
            "--run-dir" => self.run_dir = PathBuf::from(v),
            "--launch" => self.launch_bin = PathBuf::from(v),
            "--isolation" => {
                self.isolation = Isolation::parse(&s).ok_or_else(|| bad("bad --isolation"))?;
            }
            "--cgroup-parent" => {
                // Astra R3 P2-4: every leaf / pod cgroup path is built
                // beneath it (`ids::child_path`), which requires a
                // normalized absolute parent — refused at startup, never
                // discovered as an "absent" leaf at teardown.
                let p = PathBuf::from(v);
                if !crate::ids::is_normalized_absolute(&p) || p == Path::new("/") {
                    return Err(bad(
                        "--cgroup-parent must be a normalized absolute non-root path",
                    ));
                }
                self.cgroup_parent = p;
            }
            "--log-root" => self.log_root = PathBuf::from(v),
            "--volume-root" => {
                let p = PathBuf::from(v);
                if !crate::ids::is_normalized_absolute(&p) || p == Path::new("/") {
                    return Err(bad(
                        "--volume-root must be a normalized absolute non-root path",
                    ));
                }
                self.volume_root = Some(p);
            }
            // B3 (rolling-upgrade compatibility): pre-P0#7 `managed_rt`
            // passes `--allow-host-path <kubelet-dir>` and surviving
            // `rustkube-anchor` processes reuse that argv on every respawn.
            // Accept and ignore it as a deprecated no-op (still validating the
            // argument shape so malformed argv cannot misalign flags), never
            // re-enabling path-only `hostPath` grants.
            "--allow-host-path" => {
                let p = PathBuf::from(v);
                if !crate::ids::is_normalized_absolute(&p) {
                    return Err(bad("--allow-host-path must be a normalized absolute path"));
                }
                emit!(
                    "RK rt deprecated_flag flag=--allow-host-path value={} action=ignored",
                    p.display()
                );
            }
            "--allow-uid" => self
                .allow_uids
                .push(u32::try_from(n("bad --allow-uid")?).map_err(|_err| bad("uid"))?),
            "--max-log-size" => self.rotation.max_size = n("bad --max-log-size")?,
            "--max-log-files" => {
                self.rotation.max_files =
                    u32::try_from(n("bad --max-log-files")?).map_err(|_err| bad("files"))?;
            }
            "--journal-max-bytes" => self.journal.max_bytes = n("bad --journal-max-bytes")?,
            "--ring-events" => {
                self.journal.ring_events =
                    usize::try_from(n("bad --ring-events")?).map_err(|_err| bad("ring"))?;
            }
            "--ring-bytes" => {
                self.journal.ring_bytes =
                    usize::try_from(n("bad --ring-bytes")?).map_err(|_err| bad("ring-bytes"))?;
            }
            "--exit-info" => {
                self.force_fallback = match s.as_str() {
                    "auto" => false,
                    "fallback" => true,
                    _ => return Err(bad("bad --exit-info (auto|fallback)")),
                };
            }
            _ => return Err(bad("unknown rt argument")),
        }
        Ok(())
    }

    /// API socket path (always `<run_dir>/`[`SOCKET_NAME`]: it is bound
    /// through the pinned run-dir fd, see [`run`]).
    #[must_use]
    pub fn socket_path(&self) -> PathBuf {
        self.run_dir.join(SOCKET_NAME)
    }
}

fn noop_trim_heap() {}

/// The `rustkube-rt` command line, shared by the `rustkube-rt` binary and the
/// multicall `rustkube __rt` / argv\[0\] `rustkube-rt`: runs rt with `args`
/// (without the program name; `RK_RT_GENERATION` from the anchor) and returns
/// the exit code. `--probe-exit N` just exits with `N` (the self-spawned
/// `PIDFD_INFO_EXIT` probe child).
#[must_use]
pub fn main_with_args(args: Vec<OsString>) -> u8 {
    main_with_args_trimming(args, noop_trim_heap)
}

/// Like [`main_with_args`], invoking `trim_heap` alongside F-096 periodic
/// clean-executable-page trimming so multicall `rustkube __rt` also returns
/// freed `mimalloc` pages after journal compaction or connection bursts.
#[must_use]
pub fn main_with_args_trimming(args: Vec<OsString>, trim_heap: fn()) -> u8 {
    if args.first().and_then(|a| a.to_str()) == Some("--probe-exit") {
        return args
            .get(1)
            .and_then(|v| v.to_str().and_then(|s| s.parse::<u8>().ok()))
            .unwrap_or(1);
    }
    let generation = std::env::var("RK_RT_GENERATION")
        .ok()
        .and_then(|g| g.parse().ok())
        .unwrap_or(1);
    match RtConfig::parse(args, generation).and_then(|cfg| run_trimming(cfg, trim_heap)) {
        Ok(()) => 0,
        Err(e) => {
            drop(std::io::Write::write_fmt(
                &mut std::io::stderr(),
                format_args!("rustkube-rt: {e}\n"),
            ));
            1
        }
    }
}

/// `rustkube-launch` next to the running binary.
#[must_use]
pub fn sibling_launch_bin() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("rustkube-launch")))
        .unwrap_or_else(|| PathBuf::from("rustkube-launch"))
}

/// Capacity ceiling (64 KiB) above which reusable scratch/log buffers are
/// dropped and reset to `Vec::new()` after a burst.
pub(crate) const SCRATCH_CAP_LIMIT: usize = 64 * 1024;

/// Clears `buf` and releases its backing allocation if capacity exceeded
/// [`SCRATCH_CAP_LIMIT`].
pub(crate) fn reset_scratch(buf: &mut Vec<u8>) {
    buf.clear();
    if buf.capacity() > SCRATCH_CAP_LIMIT {
        *buf = Vec::new();
    }
}

/// The supervisor.
pub struct Rt {
    pub(crate) cfg: RtConfig,
    pub(crate) epoll: OwnedFd,
    pub(crate) anchor: OwnedFd,
    pub(crate) listener: Option<OwnedFd>,
    pub(crate) pleg: CgroupWatcher,
    pub(crate) journal: Journal,
    pub(crate) support: ExitInfoSupport,
    pub(crate) slots: Vec<Option<Live>>,
    pub(crate) slot_gen: Vec<u32>,
    /// Monotonic generation counter so popped/reused slot indices never collide
    /// with stale epoll tags from the same wakeup batch.
    pub(crate) next_slot_gen: u32,
    pub(crate) by_id: BTreeMap<ContainerId, usize>,
    pub(crate) conns: Conns,
    pub(crate) conn_serial: Vec<u64>,
    pub(crate) next_serial: u64,
    pub(crate) waiters: Vec<Waiter>,
    /// Leaves whose `rmdir` hit `EBUSY`: retried on `populated 0` and every
    /// [`BUSY_RETRY`].
    pub(crate) busy_leaves: BTreeMap<ContainerId, PathBuf>,
    /// Astra R5 P1-2: the OTHER candidate leaf (`ctr-<id>` vs pre-R2 `<id>`)
    /// of a recovered container whose presence could not be ruled out
    /// (exists, or its inspection failed with other than `ENOENT`): parked
    /// and gated exactly like [`Self::busy_leaves`], so the cleanup is done
    /// only once BOTH candidates are provably gone.
    pub(crate) busy_leaf_alts: BTreeMap<ContainerId, PathBuf>,
    /// Pod cgroups whose `rmdir` hit `EBUSY` (`RemoveSandbox`): retried every
    /// [`BUSY_RETRY`].
    pub(crate) busy_pods: BTreeMap<PodUid, PathBuf>,
    /// Astra R2 P2-2: stopped sandboxes whose teardown (pod PID-namespace
    /// reaper + namespace / procfs pins) did not complete at recovery:
    /// retried every [`BUSY_RETRY`] until it does (or the sandbox is gone).
    pub(crate) stop_retry_pods: BTreeSet<PodUid>,
    /// Astra R3 P1-5: the PINNED run dir ([`open_run_dir`]); sandbox pins are
    /// released strictly beneath it ([`Rt::unpin_sandbox_pinned`]), never by
    /// walking `cfg.run_dir` again. `None` only before [`run`] sets it.
    pub(crate) run_dir_fd: Option<OwnedFd>,
    /// Astra R4 P1-5: the sandbox directory each `CreateSandbox` of this
    /// process created beneath [`Self::run_dir_fd`] — the very descriptor
    /// the launcher pinned the namespaces into — reused by its rollback and
    /// by the stopped-sandbox teardown ([`Rt::unpin_sandbox_pinned`]).
    /// Dropped once the directory is removed.
    pub(crate) sandbox_dirs: BTreeMap<PodUid, OwnedFd>,
    /// F-340: journaled sandboxes whose directory could not be opened at
    /// recovery for a reason other than its absence (`EMFILE`, `EACCES`,
    /// …), with that reason: their state is unknown (never `NotReady`), no
    /// container is launched into them, and the open is retried
    /// ([`Rt::retry_sandbox_dirs`]).
    pub(crate) sandbox_dirs_pending: BTreeMap<PodUid, String>,
    pub(crate) last_busy_retry: Instant,
    /// Outbound anchor records waiting for `EPOLLOUT` (see module docs).
    pub(crate) anchor_out: VecDeque<(Msg, Option<OwnedFd>)>,
    pub(crate) anchor_want_out: bool,
    /// The anchor link is unusable (hard send error / queue overflow): exit.
    pub(crate) anchor_broken: bool,
    /// Containers whose CRI log is known incomplete (outlives the live slot).
    pub(crate) log_incomplete: BTreeSet<ContainerId>,
    pub(crate) buf: Vec<u8>,
    pub(crate) scratch: Vec<u8>,
    pub(crate) logbuf: Vec<u8>,
    pub(crate) reexec: bool,
    /// `--volume-root` pinned once by a symlink-refusing walk from `/` (at
    /// startup, or at first use when the kubelet creates it lazily) and
    /// retained for the life of this rt (P1-1).
    pub(crate) volume_root_pin: Option<crate::launch::PinnedVolumeRoot>,
    /// Pinned bind-mount source fds received over `SCM_RIGHTS` in
    /// `CreateContainer`, keyed by `ContainerId` (parallel to `spec.mounts`,
    /// `Some(fd)` iff `spec.mounts[idx].source_fd`). Dropped when the
    /// container starts, rolls back, or is removed; never persists across an
    /// rt restart/reexec (fail closed at `StartContainer`).
    pub(crate) pending_mount_fds: BTreeMap<ContainerId, Vec<Option<OwnedFd>>>,
    /// F-300: the device-node `O_PATH` fds passed in `CreateContainer`, one
    /// per `spec.devices` entry, in order. Same lifetime as
    /// [`Self::pending_mount_fds`] ([`Self::drop_pending_fds`]): an rt
    /// restart loses them and `StartContainer` then fails loud (recreate).
    pub(crate) pending_device_fds: BTreeMap<ContainerId, Vec<OwnedFd>>,
    /// R4 P1-1: the `--isolation` mode each container was created under
    /// (durable, next to the journal); start / exec refuse a weaker mode.
    pub(crate) iso_ledger: crate::isoledger::IsolationLedger,
    /// F-301: whether device programs attach on this host
    /// ([`crate::api::CAP_DEVICE_CGROUP`]): probed once at start
    /// (`--isolation full` only), then the outcome of each non-privileged
    /// launch.
    pub(crate) devcg: crate::devcg::AttachState,
    /// F-096: when [`crate::sys::release_clean_exe_pages`] runs next.
    pub(crate) exe_trim: rustkube_anchor::trim::TrimSchedule,
    /// Optional allocator heap-trim hook run alongside `exe_trim`.
    pub(crate) trim_heap: fn(),
}

/// Name of the API socket inside the run dir.
pub const SOCKET_NAME: &str = "rt.sock";
/// Name of the journal directory inside the run dir.
pub const JOURNAL_DIR: &str = "journal";
/// Sandbox ns-pin parent directory inside the run dir (see [`crate::ids::sandbox_dir`]).
pub const SANDBOXES_DIR: &str = "sandboxes";

/// Pins the run dir ([`crate::journal::prepare_private_dir`]: created `0700`
/// when missing, else it must already be OUR private `0700` directory — an
/// existing one is never chmod-ed) and opens the journal STRICTLY through
/// that pinned fd: `journal/` is created / validated with
/// [`crate::journal::prepare_private_dir_at`] relative to it and opened,
/// repaired and compacted with [`Journal::open_at`] — the run dir's pathname
/// is never walked again. The returned run-dir fd is kept for the socket
/// bind ([`Rt::bind_api`]).
///
/// # Errors
/// A refused run dir / journal dir, or the journal open failure.
fn open_run_dir(
    run_dir: &Path,
    limits: JournalLimits,
) -> io::Result<(OwnedFd, Journal, crate::journal::LoadReport)> {
    open_run_dir_with(run_dir, limits, &mut || {})
}

/// [`open_run_dir`] with a hook run right after the run dir was pinned
/// (tests replace the directory at its path there).
fn open_run_dir_with(
    run_dir: &Path,
    limits: JournalLimits,
    after_pin: &mut dyn FnMut(),
) -> io::Result<(OwnedFd, Journal, crate::journal::LoadReport)> {
    let run_dir_fd = crate::journal::prepare_private_dir(run_dir)?;
    after_pin();
    let journal_dir_fd = crate::journal::prepare_private_dir_at(&run_dir_fd, JOURNAL_DIR)?;
    let (journal, report) = Journal::open_at(journal_dir_fd, limits)?;
    Ok((run_dir_fd, journal, report))
}

/// Runs rt until the anchor connection closes.
///
/// # Errors
/// Fatal setup failures (probe, journal, anchor connect/replay, API bind).
pub fn run(cfg: RtConfig) -> io::Result<()> {
    run_trimming(cfg, noop_trim_heap)
}

/// Like [`run`], invoking `trim_heap` alongside periodic F-096 clean-exe trim.
///
/// # Errors
/// Fatal setup failures (probe, journal, anchor connect/replay, API bind).
pub fn run_trimming(cfg: RtConfig, trim_heap: fn()) -> io::Result<()> {
    let t0 = Instant::now();
    let pid = rustix::process::getpid().as_raw_nonzero().get();
    rustkube_anchor::log::nonblocking_stdout();
    emit!(
        "RK rt start gen={} pid={pid} isolation={}",
        cfg.generation,
        cfg.isolation.as_arg()
    );
    // The run dir first: created 0700 when missing, else it must already be
    // OUR private 0700 directory — an existing one is never chmod-ed (and
    // nothing, not even `journal/`, is created inside a refused one). Its
    // pinned fd lives until `run` returns: the journal and the API socket
    // are reached through it only.
    let (run_dir_fd, journal, report) = open_run_dir(&cfg.run_dir, cfg.journal)?;
    let support = probe_support(cfg.force_fallback)?;
    emit!(
        "RK rt journal_loaded records={} events={} truncated_bytes={} unreadable={} head_seq={} sandboxes={} containers={}",
        report.records,
        report.events,
        report.truncated_bytes,
        report.unreadable,
        journal.head_seq(),
        journal.state().sandboxes.len(),
        journal.state().containers.len()
    );
    let anchor = connect_anchor(&cfg.anchor)?;
    let mut rt = Rt::assemble(cfg, support, journal, anchor)?;
    rt.trim_heap = trim_heap;
    if rt.cfg.isolation == Isolation::Full {
        crate::cgroup::prepare_delegating(&rt.cfg.cgroup_parent)?;
        // A worker's runtime is its own service: no server did it before.
        crate::cgroup::delegate_optional(&crate::cgroup::CgroupFs, &rt.cfg.cgroup_parent);
        let ctl = crate::cgroup::subtree_controllers(&rt.cfg.cgroup_parent)?;
        emit!(
            "RK rt cgroup_parent path={} controllers=\"{ctl}\"",
            rt.cfg.cgroup_parent.display()
        );
        // Reported ONCE here; pods never retry `+cpu` (a CPU-limited pod
        // then fails with `cgroup::no_cpu_controller`).
        if !crate::cgroup::has_controller(&ctl, "cpu") {
            use crate::cgroup::ControlFiles as _;
            let offered = crate::cgroup::CgroupFs
                .read(&rt.cfg.cgroup_parent, crate::cgroup::CONTROLLERS)
                .unwrap_or_default();
            emit!(
                "RK rt cgroup_cpu_unavailable path={} offered=\"{}\" effect=\"pods with a CPU request or limit fail\" fix=\"enable cpu in the parent cgroup's cgroup.subtree_control (systemd: Delegate=yes or CPUWeight= on the enclosing unit)\"",
                rt.cfg.cgroup_parent.display(),
                offered.trim()
            );
        }
        rt.set_devcg(
            crate::devcg::probe_attach(&rt.cfg.cgroup_parent).map_err(|e| e.to_string()),
            "probe",
        );
    }
    rt.run_dir_fd = Some(run_dir_fd.try_clone()?);
    rt.recover(run_dir_fd.as_fd())?;
    rt.bind_api(&run_dir_fd)?;
    drop(run_dir_fd);
    emit!(
        "RK rt ready gen={} pid={pid} containers={} head_seq={} socket={} took_ms={}",
        rt.cfg.generation,
        rt.by_id.len(),
        rt.journal.head_seq(),
        rt.cfg.socket_path().display(),
        t0.elapsed().as_millis()
    );
    rt.event_loop()?;
    if rt.reexec { rt.do_reexec() } else { Ok(()) }
}

fn probe_support(force_fallback: bool) -> io::Result<ExitInfoSupport> {
    let (kernel, release) = KernelVersion::running();
    let mut cmd = Command::new("/proc/self/exe");
    // argv[0] picks the rt role in the multicall `rustkube` binary.
    std::os::unix::process::CommandExt::arg0(&mut cmd, crate::RT_ARGV0);
    cmd.args(["--probe-exit", "42"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let probe = exitinfo::probe(&mut cmd, 42)?;
    let support = if force_fallback {
        ExitInfoSupport::IoctlWithoutExit
    } else {
        probe.support
    };
    emit!(
        "RK rt kernel uname={release} expected={} probe={} ioctl={:?} effective={}",
        kernel.map_or("unparsed", |k| ExitInfoSupport::expected_for(k).as_str()),
        probe.support.as_str(),
        probe.outcome,
        if force_fallback {
            "forced-fallback"
        } else {
            support.as_str()
        }
    );
    Ok(support)
}

fn connect_anchor(name: &str) -> io::Result<OwnedFd> {
    let addr = SocketAddrUnix::new_abstract_name(name.as_bytes())?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let s = transport::seqpacket(false)?;
        match rustix::net::connect(&s, &addr) {
            Ok(()) => {
                set_nonblocking(&s)?;
                return Ok(s);
            }
            Err(e) if Instant::now() < deadline => {
                emit!("RK rt anchor_connect_retry err={e}");
                crate::util::pause(Duration::from_millis(50));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// F-340: what a check of a sandbox's namespace pins established
/// ([`Rt::sandbox_pin_check`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PinCheck {
    /// Every pin is a live nsfs pin of its type.
    Live,
    /// A pin is missing, not nsfs, or of another namespace type: the
    /// sandbox is `NotReady` (the kubelet re-creates it) and takes no start.
    Dead(String),
    /// The check itself failed (`EMFILE`, `ENOMEM`, `EACCES`, …): nothing
    /// is known about the pins. A start fails closed; a sandbox list or
    /// snapshot is a retryable error, never a `NotReady` that would get a
    /// possibly healthy sandbox torn down.
    Inconclusive(String),
}

/// Adoption decision for one replayed anchor entry (pure; see the module table).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reconcile {
    /// Supervise it (journal state stays).
    Adopt,
    /// Journal-`Created` but parked: an uncommitted launch (`ContainerStarted` is
    /// journaled *before* the launcher's commit ACK). Kill, journal `Exited{128}`,
    /// drain, `Remove`.
    RollbackUncommitted,
    /// Exit already journaled: drain the pipes, then `Remove`.
    Drain,
    /// Not in the journal: kill, drain, `Remove`.
    KillUntracked,
    /// F-293: journal-`Running` but its record is unreadable (settings
    /// unknown): kill, journal `Exited{137, ContainerStatusUnknown}`, drain,
    /// `Remove` — never adopted.
    KillUnreadable,
}

/// F-293: [`reconcile_entry`] for a container whose journal record is
/// unreadable: what would be adopted is killed instead.
#[must_use]
pub fn reconcile_unreadable(decision: Reconcile, unreadable: bool) -> Reconcile {
    match decision {
        Reconcile::Adopt if unreadable => Reconcile::KillUnreadable,
        d => d,
    }
}

/// The synthesized exit of a container whose real status is unrecoverable
/// (`137`, `ContainerStatusUnknown`).
fn unknown_exit() -> crate::api::ExitInfo {
    pleg::classify_exit(
        exitinfo::WaitStatus::Other(exitinfo::UNKNOWN_EXIT_CODE << 8),
        ExitVia::Unknown,
        0,
        now_ns(),
    )
}

/// Decides how to treat an anchor entry given the journal state for its id.
#[must_use]
pub fn reconcile_entry(
    journal_state: Option<(crate::api::ContainerState, i32)>,
    pid: i32,
) -> Reconcile {
    use crate::api::ContainerState as S;
    match journal_state {
        Some((S::Running, p)) if p == pid => Reconcile::Adopt,
        Some((S::Created, _)) => Reconcile::RollbackUncommitted,
        Some((S::Exited, p)) if p == pid => Reconcile::Drain,
        _ => Reconcile::KillUntracked,
    }
}

impl Rt {
    /// Builds an idle supervisor around an opened journal and a connected anchor
    /// socket: fresh `epoll` (anchor + PLEG registered), empty tables. No recovery, no
    /// API socket (see [`run`]).
    ///
    /// # Errors
    /// `epoll_create` / `inotify_init` / `epoll_ctl` failure.
    pub(crate) fn assemble(
        cfg: RtConfig,
        support: ExitInfoSupport,
        journal: Journal,
        anchor: OwnedFd,
    ) -> io::Result<Self> {
        let iso_ledger =
            crate::isoledger::IsolationLedger::load_at(journal.dir_fd(), journal.state())?;
        let rt = Rt {
            iso_ledger,
            devcg: crate::devcg::AttachState::Unknown,
            epoll: epoll::create(epoll::CreateFlags::CLOEXEC)?,
            anchor,
            listener: None,
            pleg: CgroupWatcher::new()?,
            journal,
            support,
            slots: Vec::new(),
            slot_gen: Vec::new(),
            next_slot_gen: 0,
            by_id: BTreeMap::new(),
            conns: Conns::default(),
            conn_serial: Vec::new(),
            next_serial: 1,
            waiters: Vec::new(),
            busy_leaves: BTreeMap::new(),
            busy_leaf_alts: BTreeMap::new(),
            busy_pods: BTreeMap::new(),
            stop_retry_pods: BTreeSet::new(),
            run_dir_fd: None,
            sandbox_dirs: BTreeMap::new(),
            sandbox_dirs_pending: BTreeMap::new(),
            last_busy_retry: Instant::now(),
            anchor_out: VecDeque::new(),
            anchor_want_out: false,
            anchor_broken: false,
            log_incomplete: BTreeSet::new(),
            buf: Vec::new(),
            scratch: Vec::new(),
            logbuf: Vec::new(),
            reexec: false,
            volume_root_pin: cfg
                .volume_root
                .as_deref()
                .and_then(|p| crate::launch::PinnedVolumeRoot::pin(p).ok()),
            pending_mount_fds: BTreeMap::new(),
            pending_device_fds: BTreeMap::new(),
            exe_trim: rustkube_anchor::trim::TrimSchedule::new(Instant::now()),
            trim_heap: noop_trim_heap,
            cfg,
        };
        epoll::add(
            &rt.epoll,
            &rt.anchor,
            epoll::EventData::new_u64(tag(K_ANCHOR, 0, 0)),
            epoll::EventFlags::IN | epoll::EventFlags::RDHUP,
        )?;
        epoll::add(
            &rt.epoll,
            rt.pleg.fd(),
            epoll::EventData::new_u64(tag(K_PLEG, 0, 0)),
            epoll::EventFlags::IN,
        )?;
        Ok(rt)
    }
}

impl Rt {
    /// Closes every fd still pinned for container `id` (mount sources and,
    /// F-300, device nodes): on start, rollback, stop, remove and pod teardown.
    pub(crate) fn drop_pending_fds(&mut self, id: &ContainerId) {
        self.pending_mount_fds.remove(id);
        self.pending_device_fds.remove(id);
    }

    /// F-301: records whether a device program attached (`source`: `probe`
    /// at start, `launch` for a non-privileged container), logging each
    /// change once: an `Err` is the host's refusal, so the node's containers
    /// run with `nodev` on every mount and no device program.
    pub(crate) fn set_devcg(&mut self, outcome: Result<(), String>, source: &str) {
        use crate::devcg::AttachState;
        let next = if outcome.is_ok() {
            AttachState::Attaches
        } else {
            AttachState::Refused
        };
        if next == self.devcg {
            return;
        }
        self.devcg = next;
        match outcome {
            Ok(()) => emit!("RK rt device_cgroup state=attaches source={source}"),
            Err(e) => emit!(
                "RK rt device_cgroup state=refused source={source} error=\"{e}\" effect=\"containers run with nodev on every mount and no device program; hostPath device binds are refused\" fix=\"allow bpf(2) BPF_PROG_LOAD + BPF_PROG_ATTACH for the runtime (CAP_BPF or CAP_SYS_ADMIN, no seccomp filter on bpf, CONFIG_CGROUP_BPF)\""
            ),
        }
    }

    /// Anchor `recv` with a deadline (the socket is non-blocking).
    pub(crate) fn anchor_recv(&self, timeout: Duration) -> io::Result<(Msg, wire::Fds)> {
        let deadline = Instant::now() + timeout;
        loop {
            match wire::recv(&self.anchor) {
                Ok(Some(x)) => return Ok(x),
                Ok(None) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "anchor closed",
                    ));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "anchor timeout"));
                    }
                    let _ignored = crate::util::wait_readable(&self.anchor, left);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Records a `Reaped` note (`< 6.15` fallback status).
    pub(crate) fn note_reaped(&mut self, msg: &Msg) {
        if let Some(l) = self.live_mut(&msg.id) {
            if l.pid == msg.pid {
                l.anchor_status = msg.status;
            }
        }
    }

    /// Startup recovery. Every run-dir entry it touches (`sandboxes/`) is
    /// reached through the PINNED `run_dir_fd` (see [`open_run_dir`]), never
    /// by re-walking `cfg.run_dir`: a replacement put at that path after the
    /// pin is never swept.
    fn recover(&mut self, run_dir_fd: BorrowedFd<'_>) -> io::Result<()> {
        let boot = crate::bootmark::current_boot_id().map_err(|e| e.to_string());
        self.recover_in_boot(run_dir_fd, boot.as_deref().map_err(String::as_str))
    }

    /// [`Self::recover`] in the boot `boot` (this boot's id, or why it is
    /// unreadable). F-340: the journal's boot mark ([`crate::bootmark`]) is
    /// checked against it; once recovery is done the mark names this boot,
    /// durably, before the API is served (a failed record fails startup).
    #[allow(clippy::too_many_lines)]
    pub(crate) fn recover_in_boot(
        &mut self,
        run_dir_fd: BorrowedFd<'_>,
        boot: Result<&str, &str>,
    ) -> io::Result<()> {
        let t0 = Instant::now();
        self.anchor_send_sync(&Msg::bare(Op::Hello), &[], ANCHOR_TIMEOUT)?;
        let mut entries = Vec::new();
        // Exits the anchor reaped while the replay was in flight: applied after
        // adoption (an `Entry` sent before the reap carries no status).
        let mut reaped_notes = Vec::new();
        let capacity = loop {
            let (msg, mut fds) = self.anchor_recv(ANCHOR_TIMEOUT)?;
            match msg.op {
                Op::Entry => {
                    // R3 P1-4: a 4th fd is the container's still-open stdin
                    // writer the anchor parked for exactly this recovery.
                    let parked = if fds.count() == 4 {
                        fds.take4().map(|[p, o, e, i]| ([p, o, e], Some(i)))
                    } else {
                        fds.take3().map(|f| (f, None))
                    };
                    let (fds3, stdin) = parked
                        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "entry fds"))?;
                    entries.push((msg, fds3, stdin));
                }
                Op::Reaped => reaped_notes.push(msg),
                Op::End => break msg.aux2,
                _ => {}
            }
        };
        // F-340: the boot rule applies only when the anchor replayed no
        // container: a live entry contradicts "recorded in another boot"
        // (a mark left stale by an older binary), so then only the per-pin
        // rule decides.
        let boot_check = crate::bootmark::check(self.journal.dir_fd(), boot);
        let other_boot = match &boot_check {
            crate::bootmark::BootCheck::Other { recorded } if entries.is_empty() => {
                Some(recorded.clone())
            }
            crate::bootmark::BootCheck::Other { recorded } => {
                emit!(
                    "RK rt boot_mark_contradicted recorded={recorded} entries={} action=per_pin_rule_only",
                    entries.len()
                );
                None
            }
            _ => None,
        };
        let mut seen = BTreeSet::new();
        let (mut adopted, mut drained, mut killed, mut uncommitted) = (0u32, 0u32, 0u32, 0u32);
        let mut unreadable_killed = 0u32;
        for (msg, fds3, parked_stdin) in entries {
            let rec = self
                .journal
                .state()
                .containers
                .get(&msg.id)
                .map(|c| (c.state, c.pid));
            let decision = reconcile_unreadable(
                reconcile_entry(rec, msg.pid),
                self.journal.state().container_unreadable(&msg.id).is_some(),
            );
            if decision != Reconcile::KillUntracked {
                seen.insert(msg.id);
            }
            match decision {
                Reconcile::Adopt => adopted += 1,
                Reconcile::Drain => drained += 1,
                Reconcile::RollbackUncommitted
                | Reconcile::KillUntracked
                | Reconcile::KillUnreadable => {
                    let _ignored =
                        rustix::process::pidfd_send_signal(&fds3[0], rustix::process::Signal::KILL);
                }
            }
            let anchor_stdin = parked_stdin.is_some();
            let i = self.adopt(
                msg.id,
                msg.pid,
                fds3,
                parked_stdin,
                msg.status,
                msg.flags & wire::flags::LOG_ERROR != 0,
                true,
            )?;
            if let Some(l) = self.slots.get_mut(i).and_then(Option::as_mut) {
                // The anchor still holds its dup: `stdinOnce` must close it.
                l.anchor_stdin = anchor_stdin;
            }
            match decision {
                Reconcile::Adopt => {}
                Reconcile::Drain => self.mark_exit_done(i),
                Reconcile::KillUntracked => {
                    killed += 1;
                    self.mark_exit_done(i);
                }
                Reconcile::KillUnreadable => {
                    unreadable_killed += 1;
                    self.retire_unreadable_live(i, msg.id)?;
                }
                Reconcile::RollbackUncommitted => {
                    uncommitted += 1;
                    if let Some(leaf) = self.live(&msg.id).and_then(|l| l.leaf.clone()) {
                        drop(crate::cgroup::kill_all(&leaf));
                    }
                    let exit = pleg::classify_exit(
                        exitinfo::WaitStatus::Exited(crate::supervise::START_FAILED_EXIT),
                        ExitVia::Synthesized,
                        0,
                        now_ns(),
                    );
                    self.append(EventKind::ContainerExited { id: msg.id, exit })?;
                    self.mark_exit_done(i);
                }
            }
        }
        for note in &reaped_notes {
            self.note_reaped(note);
        }
        let lost: Vec<ContainerId> = self
            .journal
            .state()
            .containers
            .iter()
            .filter(|(id, c)| c.state == crate::api::ContainerState::Running && !seen.contains(*id))
            .map(|(id, _)| *id)
            .collect();
        for id in &lost {
            // Whatever is left of it is untracked: kill the leaf (and any
            // unresolved other candidate), park it for removal.
            let pod = self
                .journal
                .state()
                .containers
                .get(id)
                .and_then(|c| c.spec.pod_uid.clone());
            if let Some(pod) = pod {
                let _ = self.reclaim_existing_leaf(&pod, id);
            }
            self.append(EventKind::ContainerExited {
                id: *id,
                exit: unknown_exit(),
            })?;
            if self.journal.state().container_unreadable(id).is_some() {
                self.report_unreadable(id, "killed_lost");
            }
        }
        let unreadable_retired = self.retire_unreadable_created(&seen)?;
        let slotless_leaves = self.reclaim_slotless_leaves(&seen);
        let orphan_sandboxes = self.sweep_orphan_sandboxes(run_dir_fd);
        let unretained_sandboxes = self.retain_sandbox_dirs(run_dir_fd);
        let boot_retired = match &other_boot {
            Some(recorded) => self.retire_other_boot_sandboxes(recorded)?,
            None => 0,
        };
        let dead_pins = self.report_dead_pin_sandboxes();
        let orphan_pod_cgroups = self.sweep_orphan_pod_cgroups();
        // Astra R1 P1-3 / R2 P2-2: a `StopPodSandbox` that crashed after
        // journaling `SandboxStopped` may have left its pod PID-namespace
        // reaper alive and its namespace / procfs pins mounted: run the full
        // stopped-sandbox teardown now (reaper + every pin), and keep each
        // failure for the background retry instead of only logging it.
        let stopped: Vec<PodUid> = self
            .journal
            .state()
            .sandboxes
            .iter()
            .filter(|(_, s)| s.stopped)
            .map(|(p, _)| p.clone())
            .collect();
        for pod in stopped {
            if let Err((_, why)) = self.finish_stop_sandbox(&pod) {
                emit!("RK rt recovery_stopped_sandbox_teardown pod={pod} error=\"{why}\" retry=1");
                self.stop_retry_pods.insert(pod);
            }
        }
        // Crash-window exits resolve now (bounded by the pending deadline).
        let pending: Vec<usize> = (0..self.slots.len()).collect();
        let mut crash_window_exits = 0u32;
        for i in pending {
            self.check_exit(i);
            if self
                .slots
                .get(i)
                .and_then(Option::as_ref)
                .is_some_and(|l| l.exit_pending().is_some())
            {
                crash_window_exits += 1;
            }
            self.resolve_blocking(i);
        }
        emit!(
            "RK rt recovery_done gen={} entries={} adopted={adopted} uncommitted_rolled_back={uncommitted} drained={drained} killed_untracked={killed} lost={} slotless_leaves_parked={slotless_leaves} crash_window_exits={crash_window_exits} reaped_during_replay={} orphan_sandboxes={orphan_sandboxes} unretained_sandboxes={unretained_sandboxes} orphan_pod_cgroups={orphan_pod_cgroups} unreadable_killed={unreadable_killed} unreadable_retired={unreadable_retired} anchor_capacity={capacity} head_seq={} took_us={}",
            self.cfg.generation,
            seen.len(),
            lost.len(),
            reaped_notes.len(),
            self.journal.head_seq(),
            t0.elapsed().as_micros()
        );
        let verdict = match &boot_check {
            crate::bootmark::BootCheck::Same => "same".to_owned(),
            crate::bootmark::BootCheck::Other { recorded } => format!("other({recorded})"),
            crate::bootmark::BootCheck::Unrecorded => "unrecorded".to_owned(),
            crate::bootmark::BootCheck::Unknown(why) => format!("unknown({why})"),
        };
        emit!(
            "RK rt boot_check verdict={verdict} retired_sandboxes={boot_retired} dead_pin_sandboxes={dead_pins}"
        );
        if let (Ok(now), false) = (boot, boot_check == crate::bootmark::BootCheck::Same) {
            crate::bootmark::record(self.journal.dir_fd(), now)
                .map_err(|e| io::Error::new(e.kind(), format!("record boot mark {now}: {e}")))?;
        }
        Ok(())
    }

    /// F-293 ([`Reconcile::KillUnreadable`]): an adopted slot whose journal
    /// record is unreadable, already `SIGKILL`ed: `cgroup.kill` its leaf,
    /// journal `Exited{137, ContainerStatusUnknown}`, then drain and
    /// `Remove` like any journaled exit.
    fn retire_unreadable_live(&mut self, i: usize, id: ContainerId) -> io::Result<()> {
        // The payload was already `SIGKILL`ed through its verified pidfd;
        // the leaf kill reaches anything it forked. A failed leaf kill is
        // reported: the leaf stays for the usual leftovers cleanup.
        let leaf_kill = match self.live(&id).and_then(|l| l.leaf.clone()) {
            Some(leaf) => match crate::cgroup::kill_all(&leaf) {
                Ok(()) => "ok".to_owned(),
                Err(e) => format!("failed:{:?}", e.kind()),
            },
            None => "no_leaf".to_owned(),
        };
        self.append(EventKind::ContainerExited {
            id,
            exit: unknown_exit(),
        })?;
        self.mark_exit_done(i);
        self.report_unreadable(&id, &format!("killed leaf_kill={leaf_kill}"));
        Ok(())
    }

    /// F-293: every unreadable container still `Created` and without an
    /// anchor entry is journaled `Exited{137, ContainerStatusUnknown}` so it
    /// can never be started (the kubelet re-creates it from its pod spec);
    /// the other unreadable containers and sandboxes are reported. Returns
    /// how many were retired.
    fn retire_unreadable_created(&mut self, seen: &BTreeSet<ContainerId>) -> io::Result<u32> {
        let st = self.journal.state();
        let created: Vec<ContainerId> = st
            .unreadable_containers
            .keys()
            .filter(|id| {
                !seen.contains(*id)
                    && st
                        .containers
                        .get(*id)
                        .is_some_and(|c| c.state == crate::api::ContainerState::Created)
            })
            .copied()
            .collect();
        for id in &created {
            self.append(EventKind::ContainerExited {
                id: *id,
                exit: unknown_exit(),
            })?;
            self.report_unreadable(id, "never_started");
        }
        let st = self.journal.state();
        for (pod, why) in &st.unreadable_sandboxes {
            emit!("RK rt recovery_unreadable_sandbox pod={pod} why=\"{why}\" action=not_ready");
        }
        Ok(u32::try_from(created.len()).unwrap_or(u32::MAX))
    }

    /// F-293: one report line per unreadable container acted on.
    fn report_unreadable(&self, id: &ContainerId, action: &str) {
        let st = self.journal.state();
        let why = st.container_unreadable(id).unwrap_or_default();
        let pod = st
            .containers
            .get(id)
            .and_then(|c| c.spec.pod_uid.as_ref())
            .map(ToString::to_string)
            .unwrap_or_default();
        emit!(
            "RK rt recovery_unreadable_container id={id} pod={pod} why=\"{why}\" action={action}"
        );
    }

    /// Astra R4 P1-2: the in-memory [`Self::busy_leaves`] are lost on restart.
    /// Every journaled container WITHOUT a live anchor entry (`seen`) that is
    /// not `Running` (those are handled as lost) — e.g. one already recovered
    /// as lost by an earlier restart whose leaf had not drained yet — gets its
    /// existing leaf (or one that cannot be inspected) `cgroup.kill`ed and
    /// removed, or parked again in `busy_leaves`, so `StopContainer`,
    /// `RemoveContainer` and `pod_has_running` keep waiting for it. Returns how
    /// many were parked.
    pub(crate) fn reclaim_slotless_leaves(&mut self, seen: &BTreeSet<ContainerId>) -> u32 {
        let slotless: Vec<(ContainerId, PodUid)> = self
            .journal
            .state()
            .containers
            .iter()
            .filter(|(id, c)| c.state != crate::api::ContainerState::Running && !seen.contains(*id))
            .filter_map(|(id, c)| c.spec.pod_uid.clone().map(|p| (*id, p)))
            .collect();
        let mut parked = 0u32;
        for (id, pod) in slotless {
            let r = self.reclaim_existing_leaf(&pod, &id);
            if self.leaf_cleanup_parked(&id) {
                parked += 1;
            }
            if r != "none" && r != "absent" {
                emit!("RK rt recovery_slotless_leaf id={id} result={r}");
            }
        }
        parked
    }

    /// Astra R5 P1-2: the candidate leaf of `(pod, id)` OTHER than `chosen`
    /// (`ctr-<id>` vs the pre-R2 `<id>`) that is not provably absent: an
    /// existing directory, or one whose inspection failed with other than
    /// `ENOENT` (`EACCES`, I/O) — never collapsed into `chosen` alone.
    pub(crate) fn other_leaf_candidate(
        &self,
        pod: &PodUid,
        id: &ContainerId,
        chosen: Option<&Path>,
    ) -> Option<PathBuf> {
        let cur = crate::ids::container_leaf(&self.cfg.cgroup_parent, pod, id).ok();
        let legacy = crate::ids::legacy_container_leaf(&self.cfg.cgroup_parent, pod, id);
        [cur, legacy]
            .into_iter()
            .flatten()
            .filter(|p| Some(p.as_path()) != chosen)
            .find(|p| match std::fs::symlink_metadata(p) {
                Ok(m) => m.file_type().is_dir(),
                Err(e) => e.kind() != io::ErrorKind::NotFound,
            })
    }

    /// Kills and removes (or parks) the existing leaf of a container WITHOUT a
    /// live slot ([`Self::existing_leaf_for`]) and — Astra R5 P1-2 — any
    /// unresolved other candidate ([`Self::other_leaf_candidate`], parked in
    /// [`Self::busy_leaf_alts`]). Returns the primary leaf's result (`"none"`
    /// without one).
    pub(crate) fn reclaim_existing_leaf(&mut self, pod: &PodUid, id: &ContainerId) -> &'static str {
        let leaf = self.existing_leaf_for(pod, id);
        let alt = self.other_leaf_candidate(pod, id, leaf.as_deref());
        let r = match leaf {
            Some(leaf) => {
                drop(crate::cgroup::kill_all(&leaf));
                self.remove_leaf(*id, leaf)
            }
            None => "none",
        };
        if let Some(alt) = alt {
            let a = self.park_alt_leaf(*id, alt);
            emit!("RK rt leaf_alt_candidate id={id} result={a}");
        }
        r
    }

    /// Removes `<run_dir>/sandboxes/<pod>` directories (unpinning their namespaces)
    /// and pod cgroups that the journal does not know: leftovers of a crash inside
    /// `CreateSandbox` between pinning and journaling. Returns how many were swept.
    ///
    /// Strictly fd-relative to the PINNED run dir: `sandboxes/` is opened with
    /// `openat(run_dir_fd, O_DIRECTORY | O_NOFOLLOW)` (`ENOENT`: nothing to
    /// sweep), each orphan with `openat(sandboxes_fd, <pod>, ..)`, its pins are
    /// detached through that pod fd ([`crate::launch::unpin_sandbox_at`]) and
    /// it is removed with `unlinkat(sandboxes_fd, <pod>, AT_REMOVEDIR)` —
    /// `cfg.run_dir` is never walked again.
    fn sweep_orphan_sandboxes(&mut self, run_dir_fd: BorrowedFd<'_>) -> u32 {
        use rustix::fs::{AtFlags, Mode, OFlags};
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let sandboxes = match rustix::fs::openat(run_dir_fd, SANDBOXES_DIR, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return 0,
            Err(e) => {
                emit!("RK rt orphan_sandbox_sweep_skipped error=\"{e}\"");
                return 0;
            }
        };
        let Ok(rd) = rustix::fs::Dir::read_from(&sandboxes) else {
            return 0;
        };
        let orphans: Vec<PodUid> = rd
            .flatten()
            .filter_map(|e| e.file_name().to_str().ok().and_then(PodUid::new))
            .filter(|pod| !self.journal.state().sandboxes.contains_key(pod))
            .collect();
        let mut n = 0;
        for pod in orphans {
            let unpinned = match rustix::fs::openat(&sandboxes, pod.as_str(), flags, Mode::empty())
            {
                Ok(pod_fd) => crate::launch::unpin_sandbox_at(pod_fd.as_fd()),
                Err(_) => continue,
            };
            let _ignored = rustix::fs::unlinkat(&sandboxes, pod.as_str(), AtFlags::REMOVEDIR);
            // An orphaned shared-PID reaper keeps its leaf (and the pod
            // cgroup) populated: kill it (verified) so the pod cgroup can go.
            let reaper = self.teardown_pidns_init(&pod);
            if reaper != Ok("absent") {
                emit!("RK rt orphan_sandbox_reaper pod={pod} result={reaper:?}");
            }
            if self.cfg.isolation == Isolation::Full {
                if let Ok(cg) = crate::ids::pod_cgroup(&self.cfg.cgroup_parent, &pod) {
                    self.remove_pod_cgroup(pod.clone(), cg);
                }
            }
            emit!("RK rt orphan_sandbox_swept pod={pod} ns_unpinned={unpinned}");
            n += 1;
        }
        n
    }

    /// Removes pod cgroups directly under `--cgroup-parent` that the journal has no
    /// sandbox for (whatever runs in them is untracked: `cgroup.kill`): a crash after
    /// removing a sandbox dir never leaks its pod cgroup. Returns how many were found.
    fn sweep_orphan_pod_cgroups(&mut self) -> u32 {
        if self.cfg.isolation != Isolation::Full {
            return 0;
        }
        let Ok(rd) = std::fs::read_dir(&self.cfg.cgroup_parent) else {
            return 0;
        };
        let prefix = crate::ids::pod_prefix(&self.cfg.cgroup_parent);
        let orphans: Vec<(PodUid, PathBuf)> = rd
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .filter_map(|e| {
                let name = e.file_name();
                let pod = PodUid::new(name.to_str()?.strip_prefix(prefix)?)?;
                let path = crate::ids::pod_cgroup(&self.cfg.cgroup_parent, &pod).ok()?;
                (path == e.path()).then_some((pod, path))
            })
            .filter(|(pod, _)| {
                !self.journal.state().sandboxes.contains_key(pod)
                    && !self.busy_pods.contains_key(pod)
            })
            .collect();
        let n = u32::try_from(orphans.len()).unwrap_or(u32::MAX);
        for (pod, path) in orphans {
            let killed = crate::cgroup::kill_all(&path).is_ok();
            let r = self.remove_pod_cgroup(pod.clone(), path);
            emit!(
                "RK rt orphan_pod_cgroup_swept pod={pod} killed={} result={r}",
                u8::from(killed)
            );
        }
        n
    }

    /// One pod-cgroup removal attempt; `Busy` ones are retried every [`BUSY_RETRY`].
    /// Empty child cgroups (leftover leaves nothing tracks any more) are `rmdir`ed
    /// first; populated ones just keep the pod `Busy`.
    pub(crate) fn remove_pod_cgroup(&mut self, pod: PodUid, path: PathBuf) -> &'static str {
        // Astra R1 P1-3: a shared-PID reaper still alive in its leaf is
        // `cgroup.kill`ed first on every attempt (also every busy retry).
        drop(crate::cgroup::kill_all(
            &path.join(crate::ids::PIDNS_INIT_LEAF),
        ));
        crate::cgroup::remove_children(&path);
        match crate::cgroup::try_remove(&path) {
            Ok(crate::cgroup::Removal::Removed) => {
                self.busy_pods.remove(&pod);
                "removed"
            }
            Ok(crate::cgroup::Removal::Absent) => {
                self.busy_pods.remove(&pod);
                "absent"
            }
            Ok(crate::cgroup::Removal::Busy) | Err(_) => {
                self.busy_pods.insert(pod, path);
                "busy(retry)"
            }
        }
    }

    /// One queued pod-cgroup retry. Re-checks first that the pod is **not** a live
    /// journal sandbox: if it is (a recreated sandbox reusing the UID), the entry is
    /// dropped without touching the directory, so a stale retry can never remove the
    /// leaves of — or kill — a live sandbox's containers.
    pub(crate) fn retry_busy_pod(&mut self, pod: PodUid, dir: PathBuf) -> &'static str {
        if self.journal.state().sandboxes.contains_key(&pod) {
            self.busy_pods.remove(&pod);
            return "dropped(live_sandbox)";
        }
        self.remove_pod_cgroup(pod, dir)
    }

    /// Astra R2 P2-2: one pass over [`Self::stop_retry_pods`]. An entry
    /// whose sandbox is gone or no longer stopped is dropped untouched; a
    /// completed teardown drops it; a failure stays queued.
    pub(crate) fn retry_stopped_sandboxes(&mut self) {
        let pods: Vec<PodUid> = self.stop_retry_pods.iter().cloned().collect();
        for pod in pods {
            let stopped = self.journal.state().sandboxes.get(&pod).map(|s| s.stopped);
            if stopped != Some(true) {
                self.stop_retry_pods.remove(&pod);
                continue;
            }
            if self.finish_stop_sandbox(&pod).is_ok() {
                self.stop_retry_pods.remove(&pod);
                emit!("RK rt stopped_sandbox_teardown_retry pod={pod} result=done");
            }
        }
    }

    /// `true` while anything waits for the [`BUSY_RETRY`] safety net.
    fn retry_pending(&self) -> bool {
        !self.busy_leaves.is_empty()
            || !self.busy_leaf_alts.is_empty()
            || !self.busy_pods.is_empty()
            || !self.stop_retry_pods.is_empty()
    }

    /// Safety net for a missed `populated 0` wakeup: retries every parked leaf and pod
    /// cgroup (and every incomplete stopped-sandbox teardown) at most once per
    /// [`BUSY_RETRY`].
    fn retry_busy(&mut self) {
        if !self.retry_pending() || self.last_busy_retry.elapsed() < BUSY_RETRY {
            return;
        }
        self.retry_stopped_sandboxes();
        self.last_busy_retry = Instant::now();
        let leaves: BTreeSet<ContainerId> = self
            .busy_leaves
            .keys()
            .chain(self.busy_leaf_alts.keys())
            .copied()
            .collect();
        for id in leaves {
            self.retry_busy_leaf(&id);
        }
        let pods: Vec<(PodUid, PathBuf)> = self
            .busy_pods
            .iter()
            .map(|(p, d)| (p.clone(), d.clone()))
            .collect();
        for (pod, dir) in pods {
            let r = self.retry_busy_pod(pod.clone(), dir);
            if r != "busy(retry)" {
                emit!("RK rt pod_cgroup_retry pod={pod} result={r}");
            }
        }
    }

    /// Sends (or queues) an outbound anchor control record; never drops it.
    pub(crate) fn anchor_send(&mut self, msg: Msg, fd: Option<OwnedFd>) {
        if self.anchor_broken {
            return;
        }
        if self.anchor_out.is_empty() {
            let borrowed = fd.as_ref().map(AsFd::as_fd);
            match wire::send(&self.anchor, &msg, borrowed.as_slice()) {
                Ok(()) => return,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return self.anchor_failed("send_failed", &e),
            }
        }
        if self.anchor_out.len() >= ANCHOR_QUEUE_MAX {
            let e = io::Error::other(format!("{ANCHOR_QUEUE_MAX} records pending"));
            return self.anchor_failed("queue_overflow", &e);
        }
        self.anchor_out.push_back((msg, fd));
        self.arm_anchor_out(true);
    }

    /// Drains the outbound queue until empty or `EAGAIN`.
    fn flush_anchor(&mut self) {
        while let Some((msg, fd)) = self.anchor_out.front() {
            let sent = {
                let borrowed = fd.as_ref().map(AsFd::as_fd);
                wire::send(&self.anchor, msg, borrowed.as_slice())
            };
            match sent {
                Ok(()) => {
                    self.anchor_out.pop_front();
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return self.anchor_failed("send_failed", &e),
            }
        }
        let want = !self.anchor_out.is_empty();
        self.arm_anchor_out(want);
    }

    #[cold]
    #[inline(never)]
    fn anchor_failed(&mut self, why: &str, e: &io::Error) {
        emit!(
            "RK rt anchor_link_failed reason={why} err={e} queued={} exiting=1",
            self.anchor_out.len()
        );
        self.anchor_broken = true;
    }

    fn arm_anchor_out(&mut self, want: bool) {
        if self.anchor_want_out == want {
            return;
        }
        let mut f = epoll::EventFlags::IN | epoll::EventFlags::RDHUP;
        if want {
            f |= epoll::EventFlags::OUT;
        }
        if epoll::modify(
            &self.epoll,
            &self.anchor,
            epoll::EventData::new_u64(tag(K_ANCHOR, 0, 0)),
            f,
        )
        .is_ok()
        {
            self.anchor_want_out = want;
        }
    }

    /// Synchronous send for the commit path (`Hello`, `Store`): drains the queue first
    /// (ordering: a queued `Remove` precedes a later `Store`), then sends `msg`,
    /// waiting for writability up to `timeout`.
    ///
    /// # Errors
    /// Broken link, hard send error, or timeout.
    pub(crate) fn anchor_send_sync(
        &mut self,
        msg: &Msg,
        fds: &[BorrowedFd<'_>],
        timeout: Duration,
    ) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            self.flush_anchor();
            if self.anchor_broken {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "anchor link broken",
                ));
            }
            if self.anchor_out.is_empty() {
                match wire::send(&self.anchor, msg, fds) {
                    Ok(()) => return Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "anchor send timeout",
                ));
            }
            let _ignored = crate::util::wait_writable(&self.anchor, left);
        }
    }

    /// Binds the API socket `<run_dir>/`[`SOCKET_NAME`] through the run
    /// dir's PINNED, validated fd (see [`open_run_dir`]): lock, stale probe,
    /// unlink, bind and chmod all happen relative to `run_dir_fd`
    /// ([`transport::listen_at`]) — a directory renamed / replaced at the
    /// run dir's path is never touched.
    fn bind_api(&mut self, run_dir_fd: &OwnedFd) -> io::Result<()> {
        let l = transport::listen_at(
            run_dir_fd,
            std::ffi::OsStr::new(SOCKET_NAME),
            &self.cfg.socket_path(),
        )?;
        epoll::add(
            &self.epoll,
            &l,
            epoll::EventData::new_u64(tag(K_LISTENER, 0, 0)),
            epoll::EventFlags::IN,
        )?;
        self.listener = Some(l);
        Ok(())
    }

    /// Appends to the journal (events stream to subscribers at the end of the loop
    /// turn). Atomic: on error nothing changed (see [`Journal::append`]).
    ///
    /// # Errors
    /// The journal's validation or write error.
    pub(crate) fn append(&mut self, kind: EventKind) -> io::Result<crate::api::Event> {
        self.append_at(kind, now_ns())
    }

    /// [`Self::append`] with an explicit event timestamp (R5 P1-5: a
    /// `ContainerCreated` journaled at the `created_ns` its isolation ledger
    /// entry was bound to beforehand).
    pub(crate) fn append_at(
        &mut self,
        kind: EventKind,
        ts_ns: u64,
    ) -> io::Result<crate::api::Event> {
        self.journal.append(kind, ts_ns).inspect_err(|e| {
            emit!(
                "RK rt journal_append_failed err={e} head_seq={} write_errors={}",
                self.journal.head_seq(),
                self.journal.write_errors()
            );
        })
    }

    pub(crate) fn timeout(&self) -> Option<Duration> {
        let now = Instant::now();
        let mut t: Option<Duration> = self
            .retry_pending()
            .then(|| BUSY_RETRY.saturating_sub(self.last_busy_retry.elapsed()));
        for l in self.slots.iter().flatten() {
            let d = if l.exit_pending().is_some() || l.leaf_cleanup_pending {
                Some(PENDING_TICK)
            } else {
                let persist = l.needs_log_persist().then(|| {
                    l.log_persist_retry_at
                        .map_or(Duration::ZERO, |t| t.saturating_duration_since(now))
                });
                let stop = l.stop_deadline.map(|d| d.saturating_duration_since(now));
                match (persist, stop) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                }
            };
            t = match (t, d) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
        if let Some(d) = self
            .conns
            .next_exec_ack_deadline()
            .map(|d| d.saturating_duration_since(now))
        {
            t = Some(t.map_or(d, |a| a.min(d)));
        }
        t
    }

    fn event_loop(&mut self) -> io::Result<()> {
        let mut events = [MaybeUninit::<epoll::Event>::uninit(); 64];
        let mut hits = Vec::new();
        while !self.reexec {
            // The F-096 release deadline bounds the wait, so that an idle rt
            // also releases (one extra wakeup per `trim::EVERY`). It stays
            // out of `timeout()`, which holds only container work.
            let trim_in = self.exe_trim.until(Instant::now());
            let wait = self.timeout().map_or(trim_in, |d| d.min(trim_in));
            let ts = rustix::event::Timespec {
                tv_sec: i64::try_from(wait.as_secs()).unwrap_or(i64::MAX),
                tv_nsec: i64::from(wait.subsec_nanos()),
            };
            let ready = match epoll::wait(&self.epoll, &mut events, Some(&ts)) {
                Ok((ready, _)) => &*ready,
                Err(rustix::io::Errno::INTR) => &[],
                Err(e) => return Err(e.into()),
            };
            for ev in ready {
                let (kind, idx, generation) = untag(ev.data.u64());
                match kind {
                    K_ANCHOR => {
                        let flags = ev.flags;
                        if flags.contains(epoll::EventFlags::OUT) {
                            self.flush_anchor();
                        }
                        if !self.anchor_ready() {
                            emit!("RK rt anchor_closed gen={} exiting", self.cfg.generation);
                            return Ok(());
                        }
                    }
                    K_LISTENER => self.accept(),
                    K_PLEG => self.pleg.drain(&mut hits),
                    K_CONN => self.conn_ready(idx, ev.flags),
                    K_PIDFD | K_STDOUT | K_STDERR => self.container_ready(kind, idx, generation),
                    _ => {}
                }
            }
            if !hits.is_empty() {
                self.pleg_hits(&hits);
                hits.clear();
            }
            self.tick();
            if self.exe_trim.due(Instant::now()) {
                crate::sys::release_clean_exe_pages();
                (self.trim_heap)();
            }
            if self.anchor_broken {
                emit!(
                    "RK rt anchor_link_broken gen={} exiting (anchor respawns + replays)",
                    self.cfg.generation
                );
                return Ok(());
            }
        }
        Ok(())
    }

    /// Time-driven work after every wakeup: pending exits, stop deadlines,
    /// `log_incomplete` journal retries (running or done, rate-limited), finalizing
    /// drained containers, answering waiters, streaming events.
    pub(crate) fn tick(&mut self) {
        let expired = self.conns.expire_exec_acks(Instant::now());
        if expired > 0 {
            emit!("RK rt exec_ack_expired count={expired}");
        }
        for i in 0..self.slots.len() {
            if let Some(l) = self.slots.get_mut(i).and_then(Option::as_mut) {
                l.prune_dead_attach();
            }
            self.stop_deadline(i);
            self.try_resolve(i);
            self.retry_leaf_cleanup(i);
            self.retry_log_persist(i);
            self.maybe_finalize(i);
        }
        self.retry_busy();
        self.wake_waiters();
        // Runs after every epoll wakeup (each container log read): walk the slot
        // range in place instead of collecting `Conns::indices` into a `Vec`.
        // `after_flow` only ever closes a slot, so the range cannot grow under us
        // and closed slots are skipped exactly as before.
        for i in 0..self.conns.slot_count() {
            let flow = match self.conns.get_mut(i) {
                Some(c) if c.next_seq.is_some() => c.pump_events(&self.journal, &mut self.scratch),
                _ => continue,
            };
            self.after_flow(i, flow);
        }
        reset_scratch(&mut self.scratch);
    }

    /// Returns `false` when the anchor connection is gone.
    pub(crate) fn anchor_ready(&mut self) -> bool {
        loop {
            match wire::recv(&self.anchor) {
                Ok(Some((m, _))) => {
                    if m.op == Op::Reaped {
                        self.note_reaped(&m);
                    }
                }
                Ok(None) => return false,
                Err(e) => return e.kind() == io::ErrorKind::WouldBlock,
            }
        }
    }

    fn accept(&mut self) {
        loop {
            let Some(l) = &self.listener else { return };
            let fd = match rustix::net::accept_with(l, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK)
            {
                Ok(fd) => fd,
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => return,
            };
            let Ok(cred) = rustix::net::sockopt::socket_peercred(&fd) else {
                continue;
            };
            let (uid, pid) = (cred.uid.as_raw(), cred.pid.as_raw_nonzero().get());
            if !crate::server::uid_allowed(uid, &self.cfg.allow_uids) {
                emit!("RK rt api_peer_rejected uid={uid} pid={pid}");
                continue;
            }
            let Some(i) = self.conns.insert(Conn::new(fd, (uid, pid))) else {
                emit!("RK rt api_conn_limit uid={uid} pid={pid}");
                continue;
            };
            if self.conn_serial.len() <= i {
                self.conn_serial.resize(i + 1, 0);
            }
            if let Some(s) = self.conn_serial.get_mut(i) {
                *s = self.next_serial;
            }
            self.next_serial += 1;
            let ok = self.conns.get_mut(i).is_some_and(|c| {
                epoll::add(
                    &self.epoll,
                    &c.fd,
                    epoll::EventData::new_u64(tag(K_CONN, i, 0)),
                    epoll::EventFlags::IN | epoll::EventFlags::RDHUP,
                )
                .is_ok()
            });
            if !ok {
                self.conns.take(i);
            }
        }
    }

    pub(crate) fn drop_conn(&mut self, i: usize) {
        if let Some(c) = self.conns.take(i) {
            let _ignored = epoll::delete(&self.epoll, &c.fd);
        }
        if let Some(s) = self.conn_serial.get_mut(i) {
            *s = 0;
        }
        self.conn_serial.truncate(self.conns.slot_count());
        if self.conn_serial.is_empty() {
            self.conn_serial = Vec::new();
        }
    }

    /// Applies the flow result of a send/flush (`EPOLLOUT` interest or drop).
    pub(crate) fn after_flow(&mut self, i: usize, flow: Flow) {
        if flow == Flow::Drop {
            return self.drop_conn(i);
        }
        let want = flow == Flow::Blocked;
        if let Some(c) = self.conns.get_mut(i) {
            if c.want_out != want {
                let mut f = epoll::EventFlags::IN | epoll::EventFlags::RDHUP;
                if want {
                    f |= epoll::EventFlags::OUT;
                }
                let _ignored = epoll::modify(
                    &self.epoll,
                    &c.fd,
                    epoll::EventData::new_u64(tag(K_CONN, i, 0)),
                    f,
                );
                c.want_out = want;
            }
        }
    }

    fn conn_ready(&mut self, i: usize, flags: epoll::EventFlags) {
        if flags.contains(epoll::EventFlags::OUT) {
            let flow = match self.conns.get_mut(i) {
                Some(c) => match c.flush() {
                    Flow::Drained if c.next_seq.is_some() => {
                        c.pump_events(&self.journal, &mut self.scratch)
                    }
                    f => f,
                },
                None => return,
            };
            self.after_flow(i, flow);
        }
        for _ in 0..32 {
            let Some(c) = self.conns.get_mut(i) else {
                break;
            };
            match transport::recv_frame(&c.fd, &mut self.buf) {
                Ok(Some((n, fds))) => {
                    let frame = self.buf.get(..n).map(crate::api::decode_frame_version);
                    match frame {
                        Some(Ok((ver, Frame::Request { req_id, req }))) => {
                            if let Some(c) = self.conns.get_mut(i) {
                                c.proto = ver;
                            }
                            self.handle(i, req_id, req, fds);
                        }
                        _ => {
                            drop(fds);
                            emit!("RK rt api_protocol_error conn={i}");
                            self.drop_conn(i);
                            break;
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Ok(None) | Err(_) => {
                    self.drop_conn(i);
                    break;
                }
            }
        }
        // Release oversized (>64 KiB) frame receive buffers after the burst while
        // preserving active pipe-read (<=64 KiB) or small API buffers in place.
        if self.buf.capacity() > SCRATCH_CAP_LIMIT {
            self.buf = Vec::new();
        }
    }

    /// Current serial of connection slot `i` (0 = closed).
    pub(crate) fn serial(&self, i: usize) -> u64 {
        self.conn_serial.get(i).copied().unwrap_or(0)
    }

    fn pleg_hits(&mut self, hits: &[pleg::PlegHit]) {
        let targets = pleg::rescan_targets(
            hits,
            self.pleg.watched().chain(self.busy_leaves.keys().copied()),
        );
        for (id, kind) in targets {
            match kind {
                pleg::WatchKind::MemoryEvents => self.refresh_oom(&id),
                pleg::WatchKind::CgroupEvents => self.retry_busy_leaf(&id),
            }
        }
    }

    /// `Reexec`: flush partial log lines as `P` records, then `execve` ourselves (same
    /// pid, so the anchor accepts the reconnect and replays every slot).
    fn do_reexec(&mut self) -> io::Result<()> {
        for i in 0..self.slots.len() {
            self.flush_partials(i);
        }
        // R3 P1-2: `execve` closes every `O_CLOEXEC` pidfd and connection
        // without running `Drop`, so no `ExecGuard` could fire afterwards and
        // no `ExecAck` could ever arrive: kill every exec still awaiting its
        // ack (or whose reply is still queued) now, never orphan it. A client
        // that already holds the reply sees its `ExecAck` fail on the closed
        // connection and kills its own copy too (`Client::exec`).
        let aborted_execs = self.conns.abort_exec_handoffs();
        emit!(
            "RK rt reexec gen={} pid={} aborted_unacked_execs={aborted_execs}",
            self.cfg.generation,
            rustix::process::getpid().as_raw_nonzero()
        );
        let mut cmd = Command::new("/proc/self/exe");
        // argv[0] picks the rt role in the multicall `rustkube` binary.
        std::os::unix::process::CommandExt::arg0(&mut cmd, crate::RT_ARGV0);
        let err = std::os::unix::process::CommandExt::exec(
            cmd.args(&self.cfg.argv)
                .env("RK_RT_GENERATION", self.cfg.generation.to_string()),
        );
        Err(err)
    }

    /// Path of the leaf for `(pod, id)` when running with cgroups (new launches).
    pub(crate) fn leaf_for(&self, pod: &PodUid, id: &ContainerId) -> Option<PathBuf> {
        if self.cfg.isolation != Isolation::Full {
            return None;
        }
        crate::ids::container_leaf(&self.cfg.cgroup_parent, pod, id).ok()
    }

    /// Leaf of an existing (adopted / recovered / removed) container: `ctr-<id>`, or
    /// an existing pre-R2 `<id>` leaf ([`crate::ids::resolve_existing_leaf`]).
    ///
    /// Astra R3 P1-3: the CURRENT `--isolation` does not decide it — a container
    /// launched under `full` keeps its leaf (and maybe workers) when rt restarts
    /// under a weaker mode. Under `full` the path is returned as before; otherwise
    /// only a leaf that actually exists on disk (a weaker mode never creates one),
    /// so `StopContainer` / recovery still kill its workers and wait for it to
    /// empty.
    ///
    /// Astra R4 P1-4: only a leaf that is provably absent (`ENOENT`) — or not a
    /// directory — is `None` there; an `EACCES` / I/O error keeps the path, so
    /// the cleanup obligation of an adopted `full`-isolation container is
    /// tracked (fail closed) instead of silently dropped.
    pub(crate) fn existing_leaf_for(&self, pod: &PodUid, id: &ContainerId) -> Option<PathBuf> {
        let leaf = crate::ids::resolve_existing_leaf(&self.cfg.cgroup_parent, pod, id).ok()?;
        if self.cfg.isolation != Isolation::Full {
            match std::fs::symlink_metadata(&leaf) {
                Ok(m) if m.file_type().is_dir() => {}
                Ok(_) => return None,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
                Err(e) => emit!(
                    "RK rt leaf_unverifiable id={id} path={} error=\"{e}\" tracked=1",
                    leaf.display()
                ),
            }
        }
        if leaf.file_name().and_then(|n| n.to_str()) == Some(id.as_str()) {
            emit!("RK rt legacy_leaf id={id} path={}", leaf.display());
        }
        Some(leaf)
    }

    /// Astra R3 P1-5 / P2-1: releases every namespace / procfs pin of `pod`'s
    /// sandbox strictly through the pinned run dir and, with `remove_dir`,
    /// removes the then-empty directory (`unlinkat(.., AT_REMOVEDIR)`, best
    /// effort). `Ok(0)` when there is no sandbox directory.
    ///
    /// Astra R4 P1-5: the directory is the very descriptor `CreateSandbox`
    /// created and handed the launcher ([`Self::sandbox_dirs`]) whenever this
    /// process created it; otherwise (after a restart) it is opened
    /// `openat(run_dir_fd, "sandboxes/<pod>", O_DIRECTORY | O_NOFOLLOW)`. The
    /// pins go through [`crate::launch::unpin_sandbox_at_checked`] on that
    /// descriptor; the directory entry is only removed while it still IS
    /// that directory (same `(st_dev, st_ino)`).
    ///
    /// # Errors
    /// The run dir is not pinned, an open failure, or a pin that is still mounted
    /// / present.
    pub(crate) fn unpin_sandbox_pinned(
        &mut self,
        pod: &PodUid,
        remove_dir: bool,
    ) -> Result<usize, String> {
        use rustix::fs::{AtFlags, Mode, OFlags};
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let open_sandboxes = |run: Option<&OwnedFd>| -> Result<Option<OwnedFd>, String> {
            let run = run.ok_or_else(|| "run dir is not pinned".to_owned())?;
            match rustix::fs::openat(run, SANDBOXES_DIR, flags, Mode::empty()) {
                Ok(fd) => Ok(Some(fd)),
                Err(rustix::io::Errno::NOENT) => Ok(None),
                Err(e) => Err(format!("open <run_dir>/{SANDBOXES_DIR}: {e}")),
            }
        };
        // Astra R5 P2-2: the retained descriptor first — detaching its pins
        // never depends on the `sandboxes/` parent being reachable.
        let dir = match self.sandbox_dirs.get(pod) {
            Some(fd) => fd
                .try_clone()
                .map_err(|e| format!("dup pinned sandbox dir of {pod}: {e}"))?,
            None => {
                let Some(sb) = open_sandboxes(self.run_dir_fd.as_ref())? else {
                    return Ok(0);
                };
                match rustix::fs::openat(&sb, pod.as_str(), flags, Mode::empty()) {
                    Ok(fd) => fd,
                    Err(rustix::io::Errno::NOENT) => return Ok(0),
                    Err(e) => return Err(format!("open <run_dir>/{SANDBOXES_DIR}/{pod}: {e}")),
                }
            }
        };
        let n = crate::launch::unpin_sandbox_at_checked(dir.as_fd()).map_err(|(_, why)| why)?;
        if remove_dir {
            // Best effort, and only while the entry still IS that directory.
            if let Ok(Some(sb)) = open_sandboxes(self.run_dir_fd.as_ref()) {
                let same = match (
                    rustix::fs::fstat(&dir),
                    rustix::fs::statat(&sb, pod.as_str(), AtFlags::SYMLINK_NOFOLLOW),
                ) {
                    (Ok(a), Ok(b)) => (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino),
                    _ => false,
                };
                if same {
                    let _ignored = rustix::fs::unlinkat(&sb, pod.as_str(), AtFlags::REMOVEDIR);
                }
            }
            self.sandbox_dirs.remove(pod);
            self.sandbox_dirs_pending.remove(pod);
        }
        Ok(n)
    }

    /// Astra R5 P1-3: a path to `pod`'s sandbox directory that resolves
    /// through the RETAINED descriptor itself ([`Self::sandbox_dirs`]):
    /// `/proc/<rt pid>/fd/<n>/.` — valid for rt and for the launcher / `init`
    /// it spawns (root, host procfs) for as long as rt keeps the descriptor,
    /// so neither the container launch (`--sandbox`) nor a readiness check
    /// ever walks `cfg.run_dir` by pathname. `None` without a retained
    /// directory (rt reopens every journaled sandbox beneath its pinned run
    /// dir at recovery: [`Self::retain_sandbox_dirs`]).
    pub(crate) fn retained_sandbox_path(&self, pod: &PodUid) -> Option<PathBuf> {
        use std::os::fd::AsRawFd as _;
        let fd = self.sandbox_dirs.get(pod)?;
        Some(PathBuf::from(format!(
            "/proc/{}/fd/{}/.",
            std::process::id(),
            fd.as_raw_fd()
        )))
    }

    /// F340-R3-9: the RETAINED directory of `pod` for a check made through
    /// it, or that check's result when there is none: [`PinCheck::Inconclusive`]
    /// while opening it is still pending ([`Self::sandbox_dirs_pending`],
    /// retried), [`PinCheck::Dead`] once it is proven not retained.
    pub(crate) fn retained_dir_for_check(&self, pod: &PodUid) -> Result<PathBuf, PinCheck> {
        if let Some(dir) = self.retained_sandbox_path(pod) {
            return Ok(dir);
        }
        Err(match self.sandbox_dirs_pending.get(pod) {
            Some(why) => PinCheck::Inconclusive(format!("sandbox directory not opened yet: {why}")),
            None => PinCheck::Dead("sandbox directory not retained".to_owned()),
        })
    }

    /// F-340: the namespace pins of the `full`-isolation sandbox `spec`
    /// ([`crate::launch::verify_sandbox_pins_at`] through its RETAINED
    /// directory). [`PinCheck::Live`] when isolation is not `full` (nothing
    /// is pinned).
    pub(crate) fn sandbox_pin_check(&self, spec: &SandboxSpec) -> PinCheck {
        if self.cfg.isolation != Isolation::Full {
            return PinCheck::Live;
        }
        let Some(dir) = self.sandbox_dirs.get(&spec.pod_uid) else {
            if let Some(why) = self.sandbox_dirs_pending.get(&spec.pod_uid) {
                return PinCheck::Inconclusive(format!("sandbox directory not opened yet: {why}"));
            }
            return PinCheck::Dead("sandbox directory not retained".to_owned());
        };
        match crate::launch::verify_sandbox_pins_at(dir.as_fd(), spec.host_network, spec.host_ipc) {
            Ok(()) => PinCheck::Live,
            Err(e) if crate::launch::pin_error_is_dead(&e) => PinCheck::Dead(e.to_string()),
            Err(e) => PinCheck::Inconclusive(e.to_string()),
        }
    }

    /// F-340 boot rule: the journal was recorded in another boot
    /// ([`crate::bootmark::BootCheck::Other`]) and the anchor replayed no
    /// live container, so every journaled sandbox is dead: each one not yet
    /// stopped is journaled `SandboxStopped` (its containers were already
    /// journaled lost), and the stopped-sandbox teardown that follows in
    /// [`Self::recover`] releases its stale pins best-effort. Returns how
    /// many were retired.
    fn retire_other_boot_sandboxes(&mut self, recorded: &str) -> io::Result<u32> {
        let live: Vec<PodUid> = self
            .journal
            .state()
            .sandboxes
            .iter()
            .filter(|(_, s)| !s.stopped)
            .map(|(p, _)| p.clone())
            .collect();
        for pod in &live {
            self.append(EventKind::SandboxStopped(pod.clone()))?;
            emit!(
                "RK rt sandbox_lost pod={pod} why=\"recorded in another boot ({recorded})\" action=stopped"
            );
        }
        Ok(u32::try_from(live.len()).unwrap_or(u32::MAX))
    }

    /// F-340 per-pin rule at recovery: reports every not-stopped sandbox
    /// whose namespace pins are dead ([`Self::sandbox_pin_check`]); it stays
    /// journaled as is and is reported `NotReady`, so the kubelet stops
    /// (its containers, if any still run, are killed by that stop) and
    /// re-creates it. Returns how many.
    fn report_dead_pin_sandboxes(&self) -> u32 {
        let mut n = 0u32;
        for s in self
            .journal
            .state()
            .sandboxes
            .values()
            .filter(|s| !s.stopped)
        {
            match self.sandbox_pin_check(&s.spec) {
                PinCheck::Live => {}
                PinCheck::Dead(why) => {
                    n = n.saturating_add(1);
                    emit!(
                        "RK rt sandbox_pins_dead pod={} why=\"{why}\" action=not_ready",
                        s.spec.pod_uid
                    );
                }
                PinCheck::Inconclusive(why) => emit!(
                    "RK rt sandbox_pins_unverified pod={} why=\"{why}\" action=retry",
                    s.spec.pod_uid
                ),
            }
        }
        n
    }

    /// Astra R5 P1-3: after a restart, every journaled sandbox's directory is
    /// opened beneath the pinned run dir (`openat(.., O_DIRECTORY |
    /// O_NOFOLLOW)`) and retained in [`Self::sandbox_dirs`]. Returns how many
    /// could not be opened (those report not-ready / refuse launches).
    ///
    /// F-340: only a directory proven absent (`ENOENT` / `ENOTDIR`) is
    /// lost; any other failure leaves the sandbox pending
    /// ([`Self::sandbox_dirs_pending`]: unknown, retried), never `NotReady`.
    fn retain_sandbox_dirs(&mut self, run_dir_fd: BorrowedFd<'_>) -> u32 {
        let pods: Vec<PodUid> = self.journal.state().sandboxes.keys().cloned().collect();
        self.open_sandbox_dirs(run_dir_fd, pods)
    }

    /// F-340: retries opening the directory of every pending sandbox
    /// ([`Self::sandbox_dirs_pending`]) still journaled.
    pub(crate) fn retry_sandbox_dirs(&mut self) {
        if self.sandbox_dirs_pending.is_empty() {
            return;
        }
        let Some(run_dir_fd) = self.run_dir_fd.as_ref().and_then(|fd| fd.try_clone().ok()) else {
            return;
        };
        let sandboxes = &self.journal.state().sandboxes;
        self.sandbox_dirs_pending
            .retain(|pod, _| sandboxes.contains_key(pod));
        let pods: Vec<PodUid> = self.sandbox_dirs_pending.keys().cloned().collect();
        let _missing = self.open_sandbox_dirs(run_dir_fd.as_fd(), pods);
    }

    fn open_sandbox_dirs(&mut self, run_dir_fd: BorrowedFd<'_>, pods: Vec<PodUid>) -> u32 {
        use rustix::fs::{Mode, OFlags};
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let sandboxes = rustix::fs::openat(run_dir_fd, SANDBOXES_DIR, flags, Mode::empty());
        let mut missing = 0u32;
        for pod in pods {
            let fd = match &sandboxes {
                Ok(sb) => rustix::fs::openat(sb, pod.as_str(), flags, Mode::empty()),
                Err(e) => Err(*e),
            };
            match fd {
                Ok(fd) => {
                    self.sandbox_dirs_pending.remove(&pod);
                    self.sandbox_dirs.insert(pod, fd);
                }
                Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => {
                    missing += 1;
                    self.sandbox_dirs_pending.remove(&pod);
                    emit!("RK rt sandbox_dir_unretained pod={pod}");
                }
                Err(e) => {
                    emit!("RK rt sandbox_dir_unverified pod={pod} why=\"{e}\" action=retry");
                    self.sandbox_dirs_pending.insert(pod, e.to_string());
                }
            }
        }
        missing
    }

    /// Sandbox ns-pin directory.
    pub(crate) fn sandbox_path(&self, pod: &PodUid) -> Option<PathBuf> {
        crate::ids::sandbox_dir(&self.cfg.run_dir, pod).ok()
    }

    /// Default CRI log path: `<log_root>/<pod_uid>/<id>.log`.
    pub(crate) fn default_log_path(&self, pod: &PodUid, id: &ContainerId) -> Option<PathBuf> {
        let dir = crate::ids::child_path(&self.cfg.log_root, pod.as_str()).ok()?;
        crate::ids::child_path(&dir, &format!("{id}.log")).ok()
    }

    /// Registers `fd` in epoll.
    pub(crate) fn epoll_add<Fd: AsFd>(&self, fd: Fd, t: u64) -> io::Result<()> {
        Ok(epoll::add(
            &self.epoll,
            fd,
            epoll::EventData::new_u64(t),
            epoll::EventFlags::IN,
        )?)
    }
}

/// Test-only: an idle [`Rt`] (`--isolation none`) over a fresh run dir, with a
/// socketpair standing in for the anchor (the peer end is returned for inspection).
#[cfg(test)]
pub(crate) mod testkit {
    use super::*;

    /// `(rt, anchor_peer, dir)`; `dir` holds `journal/`, `logs/` (the `--log-root`)
    /// and `cg/` (the `--cgroup-parent`).
    pub(crate) fn rt(tag: &str) -> (Rt, OwnedFd, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("rk-rt-{tag}-{}-{}", std::process::id(), now_ns()));
        std::fs::create_dir_all(dir.join("logs")).unwrap();
        let arg = |p: &Path| OsString::from(p.as_os_str());
        let cfg = RtConfig::parse(
            vec![
                "--anchor".into(),
                "test".into(),
                "--run-dir".into(),
                arg(&dir),
                "--isolation".into(),
                "none".into(),
                "--log-root".into(),
                arg(&dir.join("logs")),
                "--cgroup-parent".into(),
                arg(&dir.join("cg")),
            ],
            1,
        )
        .unwrap();
        let (journal, _) = Journal::open(&dir.join("journal"), JournalLimits::default()).unwrap();
        let (ours, peer) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        let mut rt = Rt::assemble(cfg, ExitInfoSupport::Supported, journal, ours).unwrap();
        rt.run_dir_fd = Some(
            rustix::fs::open(
                &dir,
                rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
                rustix::fs::Mode::empty(),
            )
            .unwrap(),
        );
        (rt, peer, dir)
    }
}

#[cfg(test)]
#[path = "rt_idle_tests.rs"]
mod idle_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ContainerState as S;

    /// Astra R2 P2-2 (source guard): restart recovery runs the FULL
    /// stopped-sandbox teardown (`finish_stop_sandbox`: reaper + pins) and
    /// queues each failure for the background retry, which `retry_busy`
    /// (every tick) drives.
    #[test]
    fn recovery_runs_full_stopped_sandbox_teardown_with_retry() {
        let src = include_str!("rt.rs");
        let src = src.split("#[cfg(test)]").next().unwrap_or_default();
        let recovery = src
            .split("R2 P2-2: a `StopPodSandbox` that crashed")
            .nth(1)
            .and_then(|s| s.split("Crash-window exits").next())
            .unwrap_or_default();
        assert!(recovery.contains("self.finish_stop_sandbox(&pod)"));
        assert!(recovery.contains("self.stop_retry_pods.insert(pod)"));
        assert!(!recovery.contains("teardown_pidns_init"));
        let retry = src
            .split("fn retry_busy(&mut self)")
            .nth(1)
            .unwrap_or_default();
        assert!(retry.contains("self.retry_stopped_sandboxes();"));
    }

    #[test]
    fn tags_roundtrip() {
        for (k, i, g) in [
            (K_PIDFD, 0usize, 0u32),
            (K_STDERR, 12_345, u32::MAX),
            (K_CONN, 63, 7),
        ] {
            assert_eq!(untag(tag(k, i, g)), (k, i, g));
        }
    }

    #[test]
    fn reconcile_matrix() {
        assert_eq!(
            reconcile_entry(Some((S::Running, 10)), 10),
            Reconcile::Adopt
        );
        assert_eq!(
            reconcile_entry(Some((S::Running, 11)), 10),
            Reconcile::KillUntracked
        );
        assert_eq!(
            reconcile_entry(Some((S::Created, 0)), 10),
            Reconcile::RollbackUncommitted
        );
        assert_eq!(reconcile_entry(Some((S::Exited, 10)), 10), Reconcile::Drain);
        assert_eq!(reconcile_entry(None, 10), Reconcile::KillUntracked);
    }

    #[test]
    fn config_parse() {
        let a: Vec<OsString> = [
            "--anchor",
            "a",
            "--run-dir",
            "/run/rk",
            "--isolation",
            "none",
            "--allow-uid",
            "7",
            "--max-log-size",
            "4096",
            "--max-log-files",
            "2",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        let c = RtConfig::parse(a, 3).unwrap();
        assert_eq!(
            (
                c.isolation,
                c.allow_uids.as_slice(),
                c.rotation.max_size,
                c.rotation.max_files
            ),
            (Isolation::None, &[7][..], 4096, 2)
        );
        assert_eq!(c.socket_path(), PathBuf::from("/run/rk/rt.sock"));
        assert!(RtConfig::parse(vec!["--anchor".into(), "a".into()], 1).is_err());
        assert!(RtConfig::parse(vec!["--bogus".into(), "x".into()], 1).is_err());
        // Astra R3 P2-4: `--cgroup-parent` must be normalized + absolute.
        for bad_parent in ["rel/cg", "/sys/fs/cgroup/../x", "/sys/fs/cgroup/./x", "/"] {
            let a: Vec<OsString> = [
                "--anchor",
                "a",
                "--run-dir",
                "/run/rk",
                "--cgroup-parent",
                bad_parent,
            ]
            .iter()
            .map(OsString::from)
            .collect();
            assert!(RtConfig::parse(a, 1).is_err(), "{bad_parent}");
        }
        // B3: legacy `--allow-host-path` is accepted as a deprecated no-op so
        // a surviving pre-upgrade anchor can respawn the upgraded rt without
        // crash-looping, while malformed/relative values are still rejected so
        // argv cannot misalign.
        for ok_path in ["/var/lib/kubelet", "/"] {
            let cfg = RtConfig::parse(
                [
                    "--anchor",
                    "a",
                    "--run-dir",
                    "/run/rk",
                    "--volume-root",
                    "/var/lib/kubelet/pods",
                    "--allow-host-path",
                    ok_path,
                ]
                .into_iter()
                .map(OsString::from)
                .collect(),
                1,
            )
            .unwrap();
            assert_eq!(
                cfg.volume_root.as_deref(),
                Some(Path::new("/var/lib/kubelet/pods"))
            );
        }
        for bad_path in ["relative/path", "/a/../b", "--isolation"] {
            assert!(
                RtConfig::parse(
                    [
                        "--anchor",
                        "a",
                        "--run-dir",
                        "/run/rk",
                        "--allow-host-path",
                        bad_path,
                    ]
                    .into_iter()
                    .map(OsString::from)
                    .collect(),
                    1,
                )
                .is_err(),
                "malformed --allow-host-path {bad_path:?} must be rejected"
            );
        }
    }

    /// R3 P1-1: an EXISTING `--run-dir` that is not a private `0700`
    /// directory (here `0755`) is refused at startup without changing its
    /// mode, and nothing is created inside it.
    #[test]
    fn run_refuses_an_existing_0755_run_dir_without_chmod() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("rk-rt-run-0755-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = RtConfig::parse(
            ["--anchor", "rk-test-none", "--run-dir"]
                .into_iter()
                .map(OsString::from)
                .chain([dir.clone().into_os_string()])
                .collect(),
            1,
        )
        .unwrap();
        let e = run(cfg).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        assert!(e.to_string().contains("0755"), "{e}");
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o7777,
            0o755,
            "an existing run dir is never chmod-ed"
        );
        assert!(!dir.join("journal").exists(), "nothing created inside");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// R5 P1-5 / P1-6: startup reaches `journal/` (created, opened and
    /// repaired) AND binds the API socket strictly through the PINNED run-dir
    /// fd. The run dir is renamed away right after it was pinned and a
    /// private replacement — holding a stale socket at `rt.sock` — is put
    /// at its path: the journal and the live socket land inside the ORIGINAL
    /// (pinned) directory, and the replacement is never touched.
    #[test]
    fn startup_journal_and_socket_stay_inside_the_pinned_run_dir() {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
        let base = std::env::temp_dir().join(format!(
            "rk-rt-pinned-run-{}-{}",
            std::process::id(),
            now_ns()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let run = base.join("run");
        let original = base.join("run-original");
        let mut stale_ino = None;
        let (run_fd, journal, _) = open_run_dir_with(&run, JournalLimits::default(), &mut || {
            std::fs::rename(&run, &original).unwrap();
            std::fs::create_dir(&run).unwrap();
            std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
            let stale = transport::seqpacket(false).unwrap();
            let sock = run.join(SOCKET_NAME);
            rustix::net::bind(&stale, &SocketAddrUnix::new(sock.as_path()).unwrap()).unwrap();
            drop(stale);
            stale_ino = Some(std::fs::symlink_metadata(&sock).unwrap().ino());
        })
        .unwrap();
        let stale_ino = stale_ino.expect("the run dir was replaced right after pinning");
        assert!(
            original
                .join(JOURNAL_DIR)
                .join(crate::journal::JOURNAL_FILE)
                .is_file(),
            "the journal lives in the pinned run dir"
        );
        assert!(
            !run.join(JOURNAL_DIR).exists(),
            "nothing is created in the replacement"
        );
        drop(journal);

        let (mut rt, _peer, tdir) = testkit::rt("pinned-bind");
        rt.cfg.run_dir = run.clone();
        rt.bind_api(&run_fd).unwrap();
        let ours = original.join(SOCKET_NAME);
        assert!(
            std::fs::symlink_metadata(&ours)
                .unwrap()
                .file_type()
                .is_socket(),
            "the API socket is bound inside the pinned run dir"
        );
        drop(transport::connect_timeout(&ours, Duration::from_secs(1)).unwrap());
        assert_eq!(
            std::fs::symlink_metadata(run.join(SOCKET_NAME))
                .unwrap()
                .ino(),
            stale_ino,
            "the replacement's stale socket is never unlinked or rebound"
        );
        assert!(
            transport::connect_timeout(&run.join(SOCKET_NAME), Duration::from_secs(1)).is_err()
        );
        for bad in ["../x", "a/b", "", "."] {
            assert_eq!(
                crate::journal::prepare_private_dir_at(&run_fd, bad)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput,
                "{bad:?}"
            );
        }
        drop(rt);
        drop(std::fs::remove_dir_all(&base));
        drop(std::fs::remove_dir_all(&tdir));
    }

    /// R6 P1-5/P1-6: startup `recover()` sweeps orphan sandboxes strictly
    /// through the PINNED run-dir fd. The run dir is pinned, then renamed
    /// aside and a replacement — holding a live-looking sandbox pin entry
    /// under the SAME pod name as the original's orphan, plus another one —
    /// is put at `cfg.run_dir`: recovery removes ONLY the original's orphan
    /// and never touches (or deletes) anything in the replacement.
    #[test]
    fn recover_sweeps_orphan_sandboxes_only_inside_the_pinned_run_dir() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = std::env::temp_dir().join(format!(
            "rk-rt-pinned-recover-{}-{}",
            std::process::id(),
            now_ns()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let run = base.join("run");
        let original = base.join("run-original");
        let pin_entry = |root: &Path, pod: &str| {
            let d = root.join(SANDBOXES_DIR).join(pod);
            std::fs::create_dir_all(&d).unwrap();
            for (ns, _) in crate::launch::SANDBOX_NAMESPACES {
                std::fs::write(d.join(ns), b"").unwrap();
            }
            d
        };
        std::fs::create_dir(&run).unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
        pin_entry(&run, "orphan-pod");
        let run_fd = crate::journal::prepare_private_dir(&run).unwrap();
        // Replaced after the pin.
        std::fs::rename(&run, &original).unwrap();
        std::fs::create_dir(&run).unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
        let decoy_same = pin_entry(&run, "orphan-pod");
        let decoy_live = pin_entry(&run, "live-pod");

        let (mut rt, peer, tdir) = testkit::rt("pinned-recover");
        rt.cfg.run_dir = run;
        // The anchor replays nothing: just `End`.
        wire::send(&peer, &Msg::bare(Op::End), &[]).unwrap();
        rt.recover(run_fd.as_fd()).unwrap();

        let orphan_in_original = original.join(SANDBOXES_DIR).join("orphan-pod");
        assert!(
            !orphan_in_original.exists(),
            "the pinned run dir's orphan was swept"
        );
        assert!(
            original.join(SANDBOXES_DIR).is_dir(),
            "only the orphan goes"
        );
        for d in [&decoy_same, &decoy_live] {
            assert!(d.is_dir(), "replacement entry {} kept", d.display());
            for (ns, _) in crate::launch::SANDBOX_NAMESPACES {
                assert!(d.join(ns).is_file(), "replacement pin {ns} untouched");
            }
        }

        // No `sandboxes/` at all in the pinned dir: nothing to sweep.
        std::fs::remove_dir(original.join(SANDBOXES_DIR)).unwrap();
        assert_eq!(rt.sweep_orphan_sandboxes(run_fd.as_fd()), 0);
        assert!(decoy_same.is_dir() && decoy_live.is_dir());
        drop(rt);
        drop(std::fs::remove_dir_all(&base));
        drop(std::fs::remove_dir_all(&tdir));
    }

    /// F-293: what would be adopted is killed when the record is unreadable.
    #[test]
    fn reconcile_unreadable_matrix() {
        use Reconcile as R;
        for d in [R::Adopt, R::RollbackUncommitted, R::Drain, R::KillUntracked] {
            assert_eq!(reconcile_unreadable(d, false), d);
        }
        assert_eq!(reconcile_unreadable(R::Adopt, true), R::KillUnreadable);
        for d in [R::RollbackUncommitted, R::Drain, R::KillUntracked] {
            assert_eq!(reconcile_unreadable(d, true), d);
        }
    }

    /// F-293: recovery retires every unreadable container (a `Created` one
    /// is never started, a `Running` one without an anchor entry is killed
    /// as lost), both journaled `Exited{137, ContainerStatusUnknown}`; a
    /// readable neighbour is untouched and compaction resumes.
    #[test]
    fn recovery_retires_unreadable_containers() {
        use crate::api::{ContainerSpec, ContainerState as S, ExitReason};
        let (mut rt, peer, dir) = testkit::rt("f293-recover");
        let pod = PodUid::new("p").unwrap();
        let ids = ["created", "running", "ok"].map(|n| ContainerId::new(n).unwrap());
        for id in ids {
            rt.append(EventKind::ContainerCreated(Box::new(ContainerSpec {
                id: Some(id),
                pod_uid: Some(pod.clone()),
                argv: vec!["/bin/true".into()],
                ..ContainerSpec::default()
            })))
            .unwrap();
        }
        let [created, running, ok] = ids;
        rt.append(EventKind::ContainerStarted {
            id: running,
            pid: 999_999,
        })
        .unwrap();
        let st = rt.journal.state_mut_for_test();
        st.unreadable_containers
            .insert(created, "container ext tag");
        st.unreadable_containers
            .insert(running, "container ext tag");
        assert!(rt.journal.compact().is_err());

        // The anchor replays nothing: just `End`.
        wire::send(&peer, &Msg::bare(Op::End), &[]).unwrap();
        let run_fd = rustix::fs::open(
            &dir,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        rt.recover(run_fd.as_fd()).unwrap();
        let st = rt.journal.state();
        for id in [created, running] {
            let c = &st.containers[&id];
            assert_eq!(c.state, S::Exited, "{id}");
            let exit = c.exit.unwrap();
            assert_eq!((exit.code, exit.reason), (137, ExitReason::Unknown), "{id}");
        }
        assert_eq!(st.containers[&ok].state, S::Created);
        let (code, msg) = rt.start_container(created).unwrap_err();
        assert_eq!(code, crate::api::ErrorCode::FailedPrecondition, "{msg}");
        rt.journal.compact().unwrap();
        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }
}
