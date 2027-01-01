//! Per-container supervision inside [`Rt`]: launch commit protocol, adoption, exit
//! resolution, CRI log pumping, stop deadlines, exec/attach, and teardown.
//!
//! Launch commit protocol (rt ↔ `rustkube-launch` ↔ anchor):
//!
//! 1. the launcher hands back `Launched` + fds and **keeps holding** the payload
//!    (leaf rollback armed);
//! 2. rt `Store`s the fds and waits for the anchor's `StoreAck`;
//! 3. rt adopts the fds into its epoll set;
//! 4. rt journals `ContainerStarted`;
//! 5. only then rt sends the launcher its 1-record commit ACK ([`launch::COMMIT`]),
//!    and the launcher exits (the payload reparents to the anchor). The start counts
//!    as committed only once the launcher **exited with status 0** — a launcher whose
//!    own commit timeout already fired accepts the ACK into its socket buffer but has
//!    rolled the payload back and exits non-zero ([`Rt::commit_launcher`]).
//!
//! A failure in 1–4 rolls back: rt closes the launcher socket (EOF ⇒ the launcher
//! `SIGKILL`s + reaps the payload and `cgroup.kill`s + removes the leaf), releases any
//! anchor slot, and journals `Exited{128, Error, via=synthesized}`. If rt *dies*
//! anywhere before 5, the launcher sees EOF and does the same, and the next rt
//! generation treats a journal-`Created` container that the anchor still holds as an
//! uncommitted launch ([`crate::rt::Reconcile::RollbackUncommitted`]).
//!
//! Exit ordering: `ContainerExited` is journaled as soon as the status is resolved;
//! the anchor slot is released (`Remove`) only after **both** pipes reached EOF, so a
//! crash in between re-adopts the pipes and no log byte is dropped.

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Instant, SystemTime};

use rustix::event::epoll;
use rustix::net::{AddressFamily, SocketFlags, SocketType};
use rustix::process::Signal;

use crate::api::{ContainerSpec, ContainerState, ErrorCode, EventKind, ExitVia};
use crate::cgroup::{self, LeafLimits, Removal};
use crate::crilog::{CriLog, LineSplitter, StreamKind};
use crate::emit;
use crate::exitinfo::{self, ExitResolution, WaitStatus};
use crate::ids::{ContainerId, PodUid};
use crate::launch::{self, Isolation, LaunchSpec};
use crate::pleg;
use crate::rt::{self, K_PIDFD, K_STDERR, K_STDOUT, Rt, tag};
use crate::util::{now_ns, set_nonblocking, wait_readable};
use crate::wire::{self, Msg, Op};

/// Max concurrent attach readers per container.
pub const MAX_ATTACH: usize = 8;
/// Exit code journaled for a container whose start failed (CRI `StartError`).
pub const START_FAILED_EXIT: i32 = 128;
/// Pipe read buffer size for active container log pumping (matches Linux's
/// default 64 KiB pipe capacity; allocated lazily on first container output).
const PIPE_READ_LEN: usize = 64 * 1024;
/// Capacity ceiling (4 KiB) above which `Rt::buf` is released when the last
/// live container exits so an idle supervisor returns its pipe read buffer.
const IDLE_BUF_RETAIN_LIMIT: usize = 4 * 1024;

/// Whether a rolled-back launch may have run its payload (F340-R3-4).
///
/// F340-R4-7 / R4-9 (coordinator ruling r5, upstream parity): a container
/// left `Created` is retried by the kubelet whatever its restart policy
/// (upstream `ShouldContainerBeRestarted`, container/helpers.go:106-109;
/// containerd has the same window between create and exec); a definite
/// pre-exec setup failure after the launcher ran is a consumed attempt,
/// reported as containerd's `StartError` / exit 128 ([`START_FAILED_EXIT`]),
/// which upstream does not restart under `Never` either.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Launched {
    /// The launcher process was never spawned: no payload exists.
    Never,
    /// A launcher ran: a payload may have run (ambiguous, kept as a run).
    Maybe,
}

/// API error with a message.
pub type ApiErr = (ErrorCode, String);

#[cold]
#[inline(never)]
/// F-293: a container whose journal record this rt could not fully read
/// ([`crate::journal::State::unreadable_containers`]) is never started or
/// exec'd: its spec holds only what decoded, so its security settings
/// (privileged, procMount, AppArmor, ...) are unknown.
pub(crate) fn refuse_unreadable(
    st: &crate::journal::State,
    id: &ContainerId,
) -> Result<(), ApiErr> {
    match st.container_unreadable(id) {
        None => Ok(()),
        Some(why) => Err(api_err(
            ErrorCode::FailedPrecondition,
            format!(
                "container journal record is unreadable by this rt ({why}): refusing to run it"
            ),
        )),
    }
}

pub(crate) fn api_err(code: ErrorCode, msg: impl Into<String>) -> ApiErr {
    (code, msg.into())
}

/// Exit phase of a live container.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// pidfd not readable yet.
    Running,
    /// pidfd fired at the instant; status not resolved yet.
    Pending(Instant),
    /// Exit journaled.
    Done,
}

/// One attach output reader: either separate `[stdout, stderr]` pipes
/// (`Request::AttachStreams`) or a single merged pipe carrying both streams
/// (legacy `Request::Attach`, preserving upgrade compatibility for older
/// single-FD clients).
#[derive(Debug)]
pub(crate) enum AttachTarget {
    /// Separate `[stdout, stderr]` write ends (`None` once that stream's reader
    /// closed its end).
    Split([Option<OwnedFd>; 2]),
    /// Single merged write end receiving both stdout and stderr.
    Merged(OwnedFd),
}

/// Runtime handles of a started container.
#[derive(Debug)]
pub struct Live {
    pub(crate) id: ContainerId,
    pub(crate) pod: Option<PodUid>,
    pub(crate) pid: i32,
    pub(crate) pidfd: OwnedFd,
    pub(crate) streams: [Option<OwnedFd>; 2],
    pub(crate) splitters: [LineSplitter; 2],
    /// Write end of the container's stdin pipe (`Some` for `stdin: true`
    /// containers while still open; taken by the first stdin attach when
    /// `stdin_once` is set, else cloned per attach and held open until exit).
    pub(crate) stdin: Option<OwnedFd>,
    pub(crate) stdin_once: bool,
    /// The container's spec says `stdin: true` (for a `tty` container the
    /// input path is the pty master, so this gates attach input there).
    pub(crate) stdin_allowed: bool,
    /// R3 P1-4: the anchor parks a dup of [`Self::stdin`] (4-fd `Store`), so
    /// an rt restart re-adopts the open stdin instead of delivering EOF; it
    /// must be told (`CloseStdin`) when `stdinOnce` hands the last rt-side
    /// writer to an attach session.
    pub(crate) anchor_stdin: bool,
    /// R3 P1-5: the payload runs on a pty; `streams[0]` is its master
    /// (`stdout` + `stderr`, logged as `stdout`), `streams[1]` is at EOF.
    pub(crate) tty: bool,
    pub(crate) log: Option<CriLog>,
    pub(crate) log_errors: u32,
    pub(crate) prior_log_error: bool,
    pub(crate) log_error_reported: bool,
    /// Attach readers (split or legacy merged pipe write ends).
    pub(crate) attach: Vec<AttachTarget>,
    pub(crate) phase: Phase,
    pub(crate) anchor_status: Option<i32>,
    pub(crate) oom_kills: u64,
    /// `oom_kill` count when rt began stopping the container: only OOM kills *after*
    /// that point may turn the stop's `SIGKILL` into `OOMKilled`.
    pub(crate) stop_oom_base: Option<u64>,
    /// Optional non-default graceful stop signal (`1..=64`, `None` = `SIGTERM`).
    pub(crate) stop_signal: Option<i32>,
    /// `ContainerLogIncomplete` is durably in the journal (or the record already had
    /// it, or there is no record to mark). While the log is incomplete and this is
    /// `false` — whether the container is still running or already done —
    /// [`Rt::retry_log_persist`] retries the append at most once per
    /// [`rt::BUSY_RETRY`], and [`Rt::maybe_finalize`] keeps the anchor slot (and its
    /// sticky `LogError`).
    pub(crate) log_incomplete_persisted: bool,
    /// Earliest next `ContainerLogIncomplete` retry after a failed append (rate limit:
    /// a broken journal is never hammered from the event loop).
    pub(crate) log_persist_retry_at: Option<Instant>,
    /// A failed `ContainerExited` append was already reported (no log spam on retry).
    pub(crate) exit_append_failed: bool,
    pub(crate) leaf: Option<PathBuf>,
    /// Astra R6 P1-2: the OTHER candidate leaf of the container (`ctr-<id>`
    /// vs pre-R2 `<id>`, [`Rt::other_leaf_candidate`]) when it exists or
    /// cannot be inspected: drained together with [`Self::leaf`] on exit (it
    /// keeps [`Self::leaf_cleanup_pending`] set while populated) and removed
    /// (or parked in [`Rt::busy_leaf_alts`]) at finalization.
    pub(crate) alt_leaf: Option<PathBuf>,
    /// Astra R2 P1-7: the exit is journaled (`Phase::Done`) but this
    /// container's own leaf is not provably empty yet (`cgroup.kill`
    /// failed, or killed workers are still exiting). Retried every tick
    /// ([`Rt::retry_leaf_cleanup`]) independently of pipe EOF; while set,
    /// `StopContainer` (`WaitFor::Exit`) is not satisfied, the pod counts
    /// as running and the slot is not finalized.
    pub(crate) leaf_cleanup_pending: bool,
    pub(crate) stop_deadline: Option<Instant>,
    pub(crate) recovered: bool,
}

impl Live {
    /// `Some(since)` while the exit awaits resolution.
    #[must_use]
    pub fn exit_pending(&self) -> Option<Instant> {
        match self.phase {
            Phase::Pending(t) => Some(t),
            Phase::Running | Phase::Done => None,
        }
    }

    /// Log known incomplete (this or an earlier generation failed an append).
    #[must_use]
    pub fn log_incomplete(&self) -> bool {
        self.log_errors > 0 || self.prior_log_error
    }

    /// The log is incomplete but the journal does not durably say so yet (running or
    /// done): the append is retried and the anchor slot is held until it does.
    #[must_use]
    pub fn needs_log_persist(&self) -> bool {
        self.log_incomplete() && !self.log_incomplete_persisted
    }

    /// `true` once the container exit has been journaled (`Phase::Done`) AND both
    /// stdout/stderr pipes have reached EOF (so every trailing log byte has been
    /// written to the CRI log file).
    #[must_use]
    pub fn logs_drained(&self) -> bool {
        self.phase == Phase::Done && self.streams.iter().all(Option::is_none)
    }

    /// Reclaims any attach pipe write end whose reader has already closed
    /// (`POLLERR`/`POLLHUP`/`POLLNVAL`) via a single zero-timeout `poll(2)`,
    /// independently of whether the container is producing output. Sessions
    /// with no remaining open output pipe are removed.
    pub(crate) fn prune_dead_attach(&mut self) {
        if self.attach.is_empty() {
            return;
        }
        use rustix::event::{PollFd, PollFlags};
        const MAX_ATTACH_FDS: usize = MAX_ATTACH * 2;
        let closed = PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL;
        let zero = rustix::event::Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let mut dead = [false; MAX_ATTACH_FDS];
        {
            let mut pfds = core::array::from_fn::<PollFd<'_>, MAX_ATTACH_FDS, _>(|_| {
                PollFd::new(&self.pidfd, PollFlags::empty())
            });
            let mut count = 0usize;
            for target in &self.attach {
                match target {
                    AttachTarget::Split(pair) => {
                        for fd in pair.iter().flatten() {
                            if let Some(slot) = pfds.get_mut(count) {
                                *slot = PollFd::new(fd, PollFlags::empty());
                                count += 1;
                            }
                        }
                    }
                    AttachTarget::Merged(fd) => {
                        if let Some(slot) = pfds.get_mut(count) {
                            *slot = PollFd::new(fd, PollFlags::empty());
                            count += 1;
                        }
                    }
                }
            }
            if count == 0 {
                self.attach.clear();
                return;
            }
            let Some(active) = pfds.get_mut(..count) else {
                return;
            };
            loop {
                match rustix::event::poll(active, Some(&zero)) {
                    Ok(_) => break,
                    Err(rustix::io::Errno::INTR) => {}
                    Err(_) => return,
                }
            }
            for (d, p) in dead.iter_mut().zip(active.iter()) {
                *d = p.revents().intersects(closed);
            }
        }
        let mut idx = 0usize;
        self.attach.retain_mut(|target| match target {
            AttachTarget::Split(pair) => {
                for slot in pair.iter_mut() {
                    if slot.is_some() {
                        let is_dead = dead.get(idx).copied().unwrap_or(false);
                        idx += 1;
                        if is_dead {
                            *slot = None;
                        }
                    }
                }
                pair.iter().any(Option::is_some)
            }
            AttachTarget::Merged(_) => {
                let is_dead = dead.get(idx).copied().unwrap_or(false);
                idx += 1;
                !is_dead
            }
        });
    }
}

/// What a deferred response waits for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WaitFor {
    /// The container's exit is journaled.
    Exit(ContainerId),
    /// Every container of the pod exited (then the sandbox is stopped).
    PodStopped(PodUid),
}

/// A deferred API response.
#[derive(Clone, Debug)]
pub struct Waiter {
    pub(crate) conn: usize,
    pub(crate) serial: u64,
    pub(crate) req_id: u32,
    pub(crate) what: WaitFor,
}

fn stream_kind(k: usize) -> StreamKind {
    if k == 0 {
        StreamKind::Stdout
    } else {
        StreamKind::Stderr
    }
}

/// Maps a launcher record to the `Launched` handoff for `id` (P1-7): a
/// structured setup-error report becomes the error itself.
///
/// # Errors
/// The launcher's reported error, EOF / a foreign record ("exited without
/// handoff"), or the receive error.
pub fn launched_or_error(
    got: io::Result<Option<launch::LauncherRecord>>,
    id: ContainerId,
) -> io::Result<(Msg, wire::Fds)> {
    match got {
        Ok(Some(launch::LauncherRecord::Msg(m, fds))) if m.op == Op::Launched && m.id == id => {
            Ok((m, fds))
        }
        Ok(Some(launch::LauncherRecord::Error(e))) => {
            Err(io::Error::other(format!("launcher setup failed: {e}")))
        }
        Ok(_) => Err(io::Error::other("launcher exited without handoff")),
        Err(e) => Err(e),
    }
}

/// P1-2: re-validates a **persisted** spec against the active `--isolation`
/// mode before any launcher argument is built (start and exec, including
/// containers recovered from a journal written under a stricter mode):
/// [`launch_spec`] silently drops every field the active mode cannot apply,
/// so a spec that needs any of them is refused instead.
///
/// # Errors
/// `FailedPrecondition` naming the field and both modes.
pub fn refuse_weaker_isolation(
    spec: &ContainerSpec,
    iso: Isolation,
    what: &str,
) -> Result<(), ApiErr> {
    match crate::handlers::isolation_violation(spec, iso) {
        None => Ok(()),
        Some(field) => Err(api_err(
            ErrorCode::FailedPrecondition,
            format!(
                "refusing to {what} container: its persisted {field} requires \
                 --isolation full, but this runtime runs --isolation {}",
                iso.as_arg()
            ),
        )),
    }
}

/// Launcher flags for a container spec.
#[must_use]
pub fn launch_spec(
    spec: &ContainerSpec,
    id: ContainerId,
    iso: Isolation,
    leaf: Option<PathBuf>,
    sandbox: Option<PathBuf>,
) -> LaunchSpec {
    let full = iso == Isolation::Full;
    let opt_path = |s: &str| (!s.is_empty()).then(|| PathBuf::from(s));
    LaunchSpec {
        id: Some(id),
        isolation: Some(iso),
        sandbox: sandbox.filter(|_| full),
        cgroup: leaf.filter(|_| full),
        limits: LeafLimits {
            single_process_oom_kill: spec.single_process_oom_kill,
            cpuset_cpus: (!spec.cpuset_cpus.is_empty()).then(|| spec.cpuset_cpus.clone()),
            memory_max: spec.memory_max,
            pids_max: spec.pids_max,
            cpu_quota_us: spec.cpu_quota_us,
            cpu_period_us: spec.cpu_period_us,
            cpu_shares: spec.cpu_shares,
        },
        rootfs: opt_path(&spec.rootfs).filter(|_| full),
        readonly_rootfs: spec.readonly_rootfs && full,
        workdir: opt_path(&spec.working_dir),
        uid: full.then_some(spec.uid),
        gid: full.then_some(spec.gid),
        groups: if full {
            spec.groups.clone()
        } else {
            Vec::new()
        },
        no_new_privs: spec.no_new_privs,
        caps: full.then_some(spec.capabilities),
        privileged: spec.privileged && full,
        unmasked_proc_mount: spec.unmasked_proc_mount && full,
        // F-286: never filtered by `full` — the launcher refuses a profile
        // outside `--isolation full` instead of dropping it (fail-closed).
        apparmor_profile: spec.apparmor_profile.clone(),
        env: spec.env.iter().map(OsString::from).collect(),
        volume_root: None,
        volume_root_ident: None,
        mounts: if full {
            spec.mounts
                .iter()
                .map(|m| crate::launch::LaunchMount {
                    source_root: PathBuf::from(&m.source_root),
                    sub_path: m.sub_path.clone(),
                    container_path: PathBuf::from(&m.container_path),
                    read_only: m.read_only,
                    non_recursive_read_only: m.non_recursive_read_only,
                    subpath_symlinks_beneath: m.subpath_symlinks_beneath,
                    root_identity: m.root_identity,
                    host_path: m.host_path,
                    propagation: m.propagation,
                    devices: m.devices,
                    source_fd: m.source_fd,
                })
                .collect()
        } else {
            Vec::new()
        },
        stdin: spec.stdin,
        tty: spec.tty,
        tty_size: None,
        host_network: false,
        host_ipc: false,
        host_pid: false,
        share_pid: false,
        hostname: None,
        argv: spec.argv.iter().map(OsString::from).collect(),
        userns: None,
        pid_target: spec.pid_target.is_some() && full,
        seccomp_runtime_default: full
            && matches!(
                spec.seccomp_profile,
                crate::api::SeccompProfile::RuntimeDefault
            ),
        seccomp_localhost: if full {
            match &spec.seccomp_profile {
                crate::api::SeccompProfile::Localhost(p) => Some(p.clone()),
                _ => None,
            }
        } else {
            None
        },
        // Only the launcher sets it, for `init` (F-298(a)).
        devcg_attached: false,
        oom_score_adj: full
            .then_some(crate::api::canonical_oom_score_adj(spec.oom_score_adj))
            .flatten(),
        devices: if full {
            spec.devices
                .iter()
                .map(|d| crate::launch::LaunchDevice {
                    container_path: PathBuf::from(&d.container_path),
                    access: d.access,
                    block: d.kind == crate::api::DeviceKind::Block,
                    major: d.major,
                    minor: d.minor,
                })
                .collect()
        } else {
            Vec::new()
        },
    }
}

fn raw_stop_signal(sig: i32) -> Option<Signal> {
    Signal::from_named_raw(sig)
}

impl Rt {
    /// F-300: dups of the device fds passed at create, each still the node
    /// rt journaled for it. Fails loud, never re-opens a path: the fds are
    /// gone after an rt restart between create and start, and a node whose
    /// type or numbers changed is not the granted one.
    fn device_fds_for_start(
        &self,
        id: &ContainerId,
        spec: &ContainerSpec,
    ) -> Result<Vec<OwnedFd>, ApiErr> {
        if spec.devices.is_empty() || self.cfg.isolation != Isolation::Full {
            return Ok(Vec::new());
        }
        let stored = self
            .pending_device_fds
            .get(id)
            .filter(|v| v.len() == spec.devices.len())
            .ok_or_else(|| {
                api_err(
                    ErrorCode::FailedPrecondition,
                    "passed device fd unavailable (container created before runtime restart): recreate container",
                )
            })?;
        let mut out = Vec::with_capacity(stored.len());
        for (d, fd) in spec.devices.iter().zip(stored) {
            let want = (d.kind == crate::api::DeviceKind::Block, d.major, d.minor);
            let got = launch::stat_device_fd(fd.as_fd())
                .map_err(|e| api_err(ErrorCode::FailedPrecondition, e.to_string()))?;
            if d.kind == crate::api::DeviceKind::Unresolved || got != want {
                return Err(api_err(
                    ErrorCode::FailedPrecondition,
                    format!(
                        "device {}: the passed node is not the one granted at create: recreate container",
                        d.container_path
                    ),
                ));
            }
            out.push(
                fd.try_clone().map_err(|e| {
                    api_err(ErrorCode::Internal, format!("dup passed device fd: {e}"))
                })?,
            );
        }
        Ok(out)
    }

    pub(crate) fn live_index(&self, id: &ContainerId) -> Option<usize> {
        self.by_id.get(id).copied()
    }

    pub(crate) fn live(&self, id: &ContainerId) -> Option<&Live> {
        self.live_index(id)
            .and_then(|i| self.slots.get(i))
            .and_then(Option::as_ref)
    }

    pub(crate) fn live_mut(&mut self, id: &ContainerId) -> Option<&mut Live> {
        let i = self.live_index(id)?;
        self.slots.get_mut(i).and_then(Option::as_mut)
    }

    fn slot_mut(&mut self, i: usize) -> Option<&mut Live> {
        self.slots.get_mut(i).and_then(Option::as_mut)
    }

    fn gen_of(&self, i: usize) -> u32 {
        self.slot_gen.get(i).copied().unwrap_or(0)
    }

    /// Takes ownership of a container's anchor fds and puts it under supervision.
    ///
    /// # Errors
    /// `fcntl`/`epoll_ctl` failure.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn adopt(
        &mut self,
        id: ContainerId,
        pid: i32,
        fds: [OwnedFd; 3],
        stdin: Option<OwnedFd>,
        anchor_status: Option<i32>,
        prior_log_error: bool,
        recovered: bool,
    ) -> io::Result<usize> {
        let [pidfd, out, err] = fds;
        set_nonblocking(&out)?;
        set_nonblocking(&err)?;
        let rec = self.journal.state().containers.get(&id);
        let pod = rec.and_then(|r| r.spec.pod_uid.clone());
        let stdin_once = rec.is_some_and(|r| r.spec.stdin_once);
        let stdin_allowed = rec.is_some_and(|r| r.spec.stdin);
        let tty = rec.is_some_and(|r| r.spec.tty);
        let log_path = rec.and_then(|r| {
            if r.spec.log_path.is_empty() {
                pod.as_ref().and_then(|p| self.default_log_path(p, &id))
            } else {
                Some(PathBuf::from(&r.spec.log_path))
            }
        });
        let log_root = self.cfg.log_root.clone();
        let opened = log_path.map(|p| CriLog::open(&log_root, &p, self.cfg.rotation));
        let (log, log_errors) = match opened {
            Some(Ok(l)) => (Some(l), 0),
            Some(Err(e)) => {
                emit!(
                    "RK rt log_open_failed id={id} err={e} recovered={}",
                    u8::from(recovered)
                );
                (None, 1)
            }
            None => (None, 0),
        };
        let leaf = pod.as_ref().and_then(|p| self.existing_leaf_for(p, &id));
        let alt_leaf = pod
            .as_ref()
            .and_then(|p| self.other_leaf_candidate(p, &id, leaf.as_deref()));
        if let Some(a) = &alt_leaf {
            emit!("RK rt adopt_alt_leaf id={id} path={}", a.display());
        }
        let i = match self.slots.iter().position(Option::is_none) {
            Some(i) => i,
            None => {
                self.slots.push(None);
                self.slot_gen.push(0);
                self.slots.len() - 1
            }
        };
        self.next_slot_gen = self.next_slot_gen.wrapping_add(1);
        if self.next_slot_gen == 0 {
            self.next_slot_gen = 1;
        }
        let generation = self.next_slot_gen;
        if let Some(g) = self.slot_gen.get_mut(i) {
            *g = generation;
        }
        self.epoll_add(&pidfd, tag(K_PIDFD, i, generation))?;
        self.epoll_add(&out, tag(K_STDOUT, i, generation))?;
        self.epoll_add(&err, tag(K_STDERR, i, generation))?;
        if let Some(l) = &leaf {
            self.pleg.watch(id, l);
        }
        let (log_incomplete_persisted, stop_signal) = self
            .journal
            .state()
            .containers
            .get(&id)
            .map_or((true, None), |c| (c.log_incomplete, c.spec.stop_signal));
        if let Some(s) = self.slots.get_mut(i) {
            *s = Some(Live {
                id,
                pod,
                pid,
                pidfd,
                streams: [Some(out), Some(err)],
                splitters: [LineSplitter::default(), LineSplitter::default()],
                stdin,
                stdin_once,
                stdin_allowed,
                anchor_stdin: false,
                tty,
                log,
                log_errors,
                prior_log_error,
                log_error_reported: prior_log_error || log_errors > 0,
                attach: Vec::new(),
                phase: Phase::Running,
                anchor_status,
                oom_kills: 0,
                stop_oom_base: None,
                stop_signal,
                log_incomplete_persisted,
                log_persist_retry_at: None,
                exit_append_failed: false,
                leaf,
                alt_leaf,
                leaf_cleanup_pending: false,
                stop_deadline: None,
                recovered,
            });
        }
        self.by_id.insert(id, i);
        if log_errors > 0 && !prior_log_error {
            // A log-open failure at adoption is a log error like any live append
            // failure: sticky in the anchor (queued, never lost to EAGAIN) so the slot
            // — and the flag — survive an rt restart even if the journal append below
            // fails; `retry_log_persist` then keeps retrying while it runs.
            self.anchor_send(Msg::for_id(Op::LogError, id, pid), None);
        }
        if log_errors > 0 || prior_log_error {
            self.persist_log_incomplete(i);
        }
        Ok(i)
    }

    /// Journals `ContainerLogIncomplete` once per container. A failed append (e.g. a
    /// transient `ENOSPC`) leaves `log_incomplete_persisted == false` and arms the
    /// [`rt::BUSY_RETRY`] rate limit; the anchor's sticky `LogError` covers the gap,
    /// [`Self::retry_log_persist`] retries (running or done), and
    /// [`Self::maybe_finalize`] never releases that slot meanwhile. Returns the
    /// persisted flag.
    pub(crate) fn persist_log_incomplete(&mut self, i: usize) -> bool {
        let Some(l) = self.slots.get(i).and_then(Option::as_ref) else {
            return true;
        };
        let id = l.id;
        let tracked = self
            .journal
            .state()
            .containers
            .get(&id)
            .map(|c| c.log_incomplete);
        let persisted = persist_log_incomplete_step(tracked, || {
            self.append(EventKind::ContainerLogIncomplete(id)).map(drop)
        });
        if let Some(l) = self.slot_mut(i) {
            l.log_incomplete_persisted = persisted;
            l.log_persist_retry_at = (!persisted).then(|| Instant::now() + rt::BUSY_RETRY);
            if persisted && tracked == Some(false) {
                emit!("RK rt log_incomplete_persisted id={id} phase={:?}", l.phase);
            }
        }
        persisted
    }

    /// Periodic `ContainerLogIncomplete` retry for **every** live container whose
    /// incomplete log is not journaled yet — a quiet running container included, not
    /// only drained exits — at most once per [`rt::BUSY_RETRY`] (no spinning).
    pub(crate) fn retry_log_persist(&mut self, i: usize) {
        let due = self.slots.get(i).and_then(Option::as_ref).is_some_and(|l| {
            l.needs_log_persist() && l.log_persist_retry_at.is_none_or(|t| Instant::now() >= t)
        });
        if due {
            self.persist_log_incomplete(i);
        }
    }

    /// Marks a slot's exit as already journaled (drain-only).
    pub(crate) fn mark_exit_done(&mut self, i: usize) {
        let ep = &self.epoll;
        if let Some(l) = self.slots.get_mut(i).and_then(Option::as_mut) {
            let _ignored = epoll::delete(ep, &l.pidfd);
            l.phase = Phase::Done;
            l.stdin = None;
            let (leftovers, pending) = kill_leaf_leftovers(l.leaf.as_deref());
            let (_, alt_pending) = kill_leaf_leftovers(l.alt_leaf.as_deref());
            let pending = pending || alt_pending;
            l.leaf_cleanup_pending = pending;
            if leftovers != "none" {
                emit!(
                    "RK rt exit_leftovers id={} pid={} leaf={leftovers}",
                    l.id,
                    l.pid
                );
            }
        }
    }

    /// Running + pidfd readable ⇒ `Pending`.
    pub(crate) fn check_exit(&mut self, i: usize) {
        let ep = &self.epoll;
        if let Some(l) = self.slots.get_mut(i).and_then(Option::as_mut) {
            if l.phase == Phase::Running && wait_readable(&l.pidfd, std::time::Duration::ZERO) {
                let _ignored = epoll::delete(ep, &l.pidfd);
                l.phase = Phase::Pending(Instant::now());
            }
        }
    }

    pub(crate) fn container_ready(&mut self, kind: u64, i: usize, generation: u32) {
        if self.gen_of(i) != generation || self.slots.get(i).is_none_or(Option::is_none) {
            return; // stale event for a reused slot
        }
        match kind {
            K_PIDFD => {
                self.check_exit(i);
                self.try_resolve(i);
            }
            K_STDOUT => self.pipe_ready(i, 0),
            _ => self.pipe_ready(i, 1),
        }
    }

    /// Resolves (or keeps pending) one exit and journals it. `true` unless pending.
    pub(crate) fn try_resolve(&mut self, i: usize) -> bool {
        let support = self.support;
        let Some(l) = self.slot_mut(i) else {
            return true;
        };
        let Phase::Pending(since) = l.phase else {
            return true;
        };
        let outcome = exitinfo::query_exit(&l.pidfd);
        let waited = since.elapsed();
        let mut resolution = exitinfo::resolve_exit(support, outcome, l.anchor_status, waited);
        if resolution == ExitResolution::Unknown {
            // `waited` includes time this loop was stalled (a slow launch, blocked I/O):
            // the `Reaped` note may be queued unread. A closed link settles nothing: the
            // event loop exits on it and the anchor replays the status to the next rt.
            if !self.anchor_ready() {
                return false;
            }
            let Some(l) = self.slot_mut(i) else {
                return true;
            };
            resolution = exitinfo::resolve_exit(support, outcome, l.anchor_status, waited);
        }
        let Some(l) = self.slot_mut(i) else {
            return true;
        };
        let (status, via) = match resolution {
            ExitResolution::Retry => return false,
            ExitResolution::Resolved { status, source } => (status, pleg::via_of(source)),
            ExitResolution::Unknown => (
                WaitStatus::Other(exitinfo::UNKNOWN_EXIT_CODE << 8),
                ExitVia::Unknown,
            ),
        };
        if let Some(m) = l
            .leaf
            .as_deref()
            .and_then(|p| cgroup::read_memory_events(p).ok())
        {
            l.oom_kills = l.oom_kills.max(m.oom_kill);
        }
        // An OOM kill that happened before rt started stopping the container (e.g. a
        // child the kernel killed earlier) never relabels the stop's SIGKILL.
        let oom = l
            .stop_oom_base
            .map_or(l.oom_kills, |base| l.oom_kills.saturating_sub(base));
        let mut exit = pleg::classify_exit(status, via, oom, now_ns());
        exit.oom_kills = l.oom_kills;
        let (id, pid, anchor_status) = (l.id, l.pid, l.anchor_status);
        let journaled_exit = self
            .journal
            .state()
            .containers
            .get(&id)
            .is_some_and(|c| c.state == ContainerState::Exited);
        if !journaled_exit {
            if let Err(e) = self.append(EventKind::ContainerExited { id, exit }) {
                // Stay Pending: memory never runs ahead of the journal; retried on the
                // next tick (the pending tick keeps the loop awake).
                if let Some(l) = self.slot_mut(i) {
                    if !l.exit_append_failed {
                        l.exit_append_failed = true;
                        emit!("RK rt exit_journal_failed id={id} pid={pid} err={e} retrying=1");
                    }
                }
                return false;
            }
        }
        let mut leftovers = "none";
        if let Some(l) = self.slot_mut(i) {
            l.phase = Phase::Done;
            l.stop_deadline = None;
            l.stdin = None;
            let (r, pending) = kill_leaf_leftovers(l.leaf.as_deref());
            let (_, alt_pending) = kill_leaf_leftovers(l.alt_leaf.as_deref());
            let pending = pending || alt_pending;
            l.leaf_cleanup_pending = pending;
            leftovers = r;
        }
        emit!(
            "RK rt exited id={id} pid={pid} {status} code={} reason={} via={} oom_kills={} ioctl={outcome:?} anchor_status={anchor_status:?} leaf_leftovers={leftovers} waited_us={}",
            exit.code,
            exit.reason.as_str(),
            via.as_str(),
            exit.oom_kills,
            since.elapsed().as_micros()
        );
        true
    }

    /// Blocks (bounded: the `Reaped` deadline plus one anchor timeout) until slot `i`'s
    /// exit resolves, picking up `Reaped` notes from the anchor meanwhile. An exit that
    /// still cannot be journaled, or whose anchor link broke, stays `Pending` for the
    /// event loop.
    pub(crate) fn resolve_blocking(&mut self, i: usize) {
        let deadline = Instant::now() + exitinfo::REAPED_NOTE_DEADLINE + rt::ANCHOR_TIMEOUT;
        while !self.try_resolve(i) && Instant::now() < deadline {
            match self.anchor_recv(rt::PENDING_TICK) {
                Ok((m, _)) if m.op == Op::Reaped => self.note_reaped(&m),
                Err(e) if e.kind() != io::ErrorKind::TimedOut => return,
                _ => {}
            }
        }
    }

    fn pipe_ready(&mut self, i: usize, k: usize) {
        let now = SystemTime::now();
        rt::reset_scratch(&mut self.logbuf);
        let Some(l) = self.slots.get_mut(i).and_then(Option::as_mut) else {
            return;
        };
        let (Some(Some(fd)), Some(sp)) = (l.streams.get(k), l.splitters.get_mut(k)) else {
            return;
        };
        if self.buf.len() < PIPE_READ_LEN {
            self.buf.resize(PIPE_READ_LEN, 0);
        }
        let n = match rustix::io::read(fd, &mut self.buf[..]) {
            Ok(n) => n,
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => return,
            Err(_) => 0,
        };
        if n == 0 {
            sp.finish(&mut self.logbuf, now, stream_kind(k));
            if let Some(fd) = l.streams.get_mut(k).and_then(Option::take) {
                let _ignored = epoll::delete(&self.epoll, &fd);
            }
        } else {
            let data = self.buf.get(..n).unwrap_or_default();
            sp.feed(&mut self.logbuf, now, stream_kind(k), data);
            // Reclaim any disconnected readers (including on the opposite,
            // silent stream) before forwarding raw bytes.
            l.prune_dead_attach();
            // Attach readers get the raw bytes on the pipe of the same stream
            // (split) or on their single merged pipe (legacy). A reader that
            // fell behind (full pipe) is detached; a split reader that closed
            // only this stream's end keeps receiving the other stream.
            l.attach.retain_mut(|target| match target {
                AttachTarget::Split(pair) => {
                    let Some(slot) = pair.get_mut(k) else {
                        return false;
                    };
                    if let Some(w) = slot.as_ref() {
                        match rustix::io::write(w, data) {
                            Ok(m) if m == data.len() => {}
                            Err(rustix::io::Errno::PIPE) => *slot = None,
                            _ => return false,
                        }
                    }
                    pair.iter().any(Option::is_some)
                }
                AttachTarget::Merged(w) => {
                    matches!(rustix::io::write(w, data), Ok(m) if m == data.len())
                }
            });
        }
        self.write_log(i, now);
        rt::reset_scratch(&mut self.logbuf);
    }

    fn write_log(&mut self, i: usize, now: SystemTime) {
        if self.logbuf.is_empty() {
            return;
        }
        let Some(l) = self.slots.get_mut(i).and_then(Option::as_mut) else {
            return;
        };
        let res = match &mut l.log {
            Some(log) => log.append(&self.logbuf, now),
            None => Err(io::Error::from(io::ErrorKind::NotFound)),
        };
        let prune_errors = l.log.as_ref().map_or(0, |g| g.prune_errors);
        let Err(e) = res else {
            if prune_errors > 0 {
                emit!(
                    "RK rt log_prune_failed id={} prune_errors={prune_errors}",
                    l.id
                );
                if let Some(g) = l.log.as_mut() {
                    g.prune_errors = 0;
                }
            }
            return;
        };
        l.log_errors = l.log_errors.saturating_add(1);
        let first = !l.log_error_reported;
        l.log_error_reported = true;
        let (id, pid) = (l.id, l.pid);
        emit!(
            "RK rt log_write_failed id={id} bytes={} err={e} first={}",
            self.logbuf.len(),
            u8::from(first)
        );
        if first {
            // Sticky in the anchor (queued: never lost to EAGAIN) and in the journal,
            // so no later rt generation reports a complete log.
            self.anchor_send(Msg::for_id(Op::LogError, id, pid), None);
            self.persist_log_incomplete(i);
        }
    }

    /// Flushes buffered partial lines as `P` records (before `Reexec`).
    pub(crate) fn flush_partials(&mut self, i: usize) {
        let now = SystemTime::now();
        rt::reset_scratch(&mut self.logbuf);
        if let Some(l) = self.slots.get_mut(i).and_then(Option::as_mut) {
            for (k, sp) in l.splitters.iter_mut().enumerate() {
                sp.flush_partial(&mut self.logbuf, now, stream_kind(k));
            }
        }
        self.write_log(i, now);
        rt::reset_scratch(&mut self.logbuf);
    }

    /// Grace deadline passed ⇒ `cgroup.kill` (every process of the container) + pidfd
    /// `SIGKILL`.
    pub(crate) fn stop_deadline(&mut self, i: usize) {
        let Some(l) = self.slot_mut(i) else { return };
        let Some(d) = l.stop_deadline else { return };
        if Instant::now() < d || l.phase != Phase::Running {
            return;
        }
        l.stop_deadline = None;
        let cg = l.leaf.as_deref().map(cgroup::kill_all);
        let _ignored = rustix::process::pidfd_send_signal(&l.pidfd, Signal::KILL);
        emit!(
            "RK rt stop_escalated id={} pid={} cgroup_kill={}",
            l.id,
            l.pid,
            cg.is_some_and(|r| r.is_ok())
        );
    }

    /// Starts a graceful stop (`SIGTERM`, then `cgroup.kill` after `grace_ms`).
    /// `false` if the container is not running.
    ///
    /// `grace_ms == 0` is a **forced** stop: no `SIGTERM` (no handler of the
    /// workload runs) — `cgroup.kill` + pidfd `SIGKILL` are sent right away,
    /// before this returns, never deferred to the next loop tick. The kubelet
    /// relies on this when it tears down a sandbox that cannot honour the
    /// Pod's isolation (e.g. a host-user-namespace sandbox of a
    /// `hostUsers: false` Pod): nothing may keep running there for the Pod's
    /// `terminationGracePeriodSeconds`.
    pub(crate) fn begin_stop(&mut self, id: &ContainerId, grace_ms: u32) -> bool {
        let Some(l) = self.live_mut(id) else {
            return false;
        };
        if l.phase != Phase::Running {
            return false;
        }
        if l.stop_oom_base.is_none() {
            let now = l
                .leaf
                .as_deref()
                .and_then(|p| cgroup::read_memory_events(p).ok())
                .map_or(l.oom_kills, |m| m.oom_kill.max(l.oom_kills));
            l.stop_oom_base = Some(now);
        }
        if grace_ms > 0 {
            let sig = l
                .stop_signal
                .and_then(raw_stop_signal)
                .unwrap_or(Signal::TERM);
            let _ignored = rustix::process::pidfd_send_signal(&l.pidfd, sig);
        }
        let d = Instant::now() + std::time::Duration::from_millis(u64::from(grace_ms));
        l.stop_deadline = Some(l.stop_deadline.map_or(d, |old| old.min(d)));
        if grace_ms == 0 {
            // Forced: escalate now (the deadline is already due).
            if let Some(i) = self.live_index(id) {
                self.stop_deadline(i);
            }
        }
        true
    }

    /// Astra R2 P1-7: retries an incomplete container-leaf cleanup (see
    /// [`Live::leaf_cleanup_pending`]) — every tick, whatever the pipes do —
    /// until the leaf is provably empty (or gone).
    pub(crate) fn retry_leaf_cleanup(&mut self, i: usize) {
        let Some(l) = self.slots.get_mut(i).and_then(Option::as_mut) else {
            return;
        };
        if !l.leaf_cleanup_pending {
            return;
        }
        let (r, pending) = kill_leaf_leftovers(l.leaf.as_deref());
        let (_, alt_pending) = kill_leaf_leftovers(l.alt_leaf.as_deref());
        let pending = pending || alt_pending;
        l.leaf_cleanup_pending = pending;
        if !pending {
            emit!(
                "RK rt exit_leftovers_cleared id={} pid={} leaf={r}",
                l.id,
                l.pid
            );
        }
    }

    /// Exited + leaf provably empty + both pipes at EOF ⇒ release the anchor slot,
    /// drop every fd, remove the leaf (or park it until `populated 0`).
    pub(crate) fn maybe_finalize(&mut self, i: usize) {
        let done = self.slots.get(i).and_then(Option::as_ref).is_some_and(|l| {
            l.phase == Phase::Done
                && !l.leaf_cleanup_pending
                && l.streams.iter().all(Option::is_none)
        });
        if !done {
            return;
        }
        self.retry_log_persist(i);
        let (incomplete, persisted) = self
            .slots
            .get(i)
            .and_then(Option::as_ref)
            .map_or((false, true), |l| {
                (l.log_incomplete(), l.log_incomplete_persisted)
            });
        // Never release the anchor's sticky `LogError` slot while the journal does not
        // durably say `log_incomplete` yet: retried (rate-limited) until it does.
        if !may_release_slot(incomplete, persisted) {
            return;
        }
        let Some(l) = self.slots.get_mut(i).and_then(Option::take) else {
            return;
        };
        while self.slots.last().is_some_and(Option::is_none) {
            self.slots.pop();
            self.slot_gen.pop();
        }
        if self.slots.is_empty() {
            self.slots = Vec::new();
            self.slot_gen = Vec::new();
            self.logbuf = Vec::new();
            if self.buf.capacity() > IDLE_BUF_RETAIN_LIMIT {
                self.buf = Vec::new();
            }
        } else {
            let cap = self.slots.capacity();
            if cap > 64 && self.slots.len().saturating_mul(4) < cap {
                self.slots.shrink_to_fit();
                self.slot_gen.shrink_to_fit();
            }
        }
        // Only our own mapping: never a newer slot for a reused id.
        if self.by_id.get(&l.id) == Some(&i) {
            self.by_id.remove(&l.id);
        }
        // `(id, pid)` = this incarnation only; queued, never dropped on EAGAIN.
        self.anchor_send(Msg::for_id(Op::Remove, l.id, l.pid), None);
        if l.log_incomplete() {
            self.log_incomplete.insert(l.id);
        }
        let leaf = match &l.leaf {
            Some(p) => self.remove_leaf(l.id, p.clone()),
            None => "none",
        };
        // Astra R6 P1-2: the drained other candidate goes too (or stays
        // parked, gating the id, until it is provably gone).
        if let Some(alt) = &l.alt_leaf {
            let r = self.park_alt_leaf(l.id, alt.clone());
            emit!("RK rt finished_alt_leaf id={} result={r}", l.id);
        }
        let rotations = l.log.as_ref().map_or(0, |g| g.rotations);
        emit!(
            "RK rt finished id={} pid={} logs={} rotations={rotations} recovered={} anchor_slot=released fds=closed cgroup_leaf={leaf}",
            l.id,
            l.pid,
            if l.log_incomplete() {
                "incomplete"
            } else {
                "complete"
            },
            u8::from(l.recovered)
        );
        drop(l); // closes pidfd, pipe read ends, log file, attach writers
    }

    /// `RemoveContainer` on an exited container whose output is still draining (a
    /// leftover process still holds stdout/stderr): pump its pipes in-line, bounded by
    /// `budget`, and finalize. Returns `true` once the slot is gone.
    pub(crate) fn drain_blocking(&mut self, i: usize, budget: std::time::Duration) -> bool {
        let deadline = Instant::now() + budget;
        loop {
            self.maybe_finalize(i);
            let Some(l) = self.slots.get(i).and_then(Option::as_ref) else {
                return true;
            };
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || l.phase != Phase::Done {
                return false;
            }
            let ready: Vec<usize> = {
                let (ks, mut pfds): (Vec<usize>, Vec<rustix::event::PollFd<'_>>) = l
                    .streams
                    .iter()
                    .enumerate()
                    .filter_map(|(k, s)| {
                        s.as_ref().map(|fd| {
                            (
                                k,
                                rustix::event::PollFd::new(fd, rustix::event::PollFlags::IN),
                            )
                        })
                    })
                    .unzip();
                let ts = crate::util::timespec(left.min(rt::PENDING_TICK));
                match rustix::event::poll(&mut pfds, Some(&ts)) {
                    Ok(_) | Err(rustix::io::Errno::INTR) => {}
                    Err(_) => return false,
                }
                ks.into_iter()
                    .zip(&pfds)
                    .filter(|(_, p)| !p.revents().is_empty())
                    .map(|(k, _)| k)
                    .collect()
            };
            for k in ready {
                self.pipe_ready(i, k);
            }
        }
    }

    /// One removal attempt; `Busy` leaves are retried on `populated 0` and by the
    /// periodic sweep in `tick` (a missed inotify wakeup can never leak a leaf).
    pub(crate) fn remove_leaf(&mut self, id: ContainerId, leaf: PathBuf) -> &'static str {
        let first = cgroup::try_remove(&leaf);
        // `populated 0` may have fired between the failed rmdir and now (or before the
        // watch existed): re-read `cgroup.events` once and retry immediately.
        let res = match first {
            Ok(Removal::Busy) if cgroup::read_cgroup_events(&leaf).is_ok_and(|e| !e.populated) => {
                cgroup::try_remove(&leaf)
            }
            r => r,
        };
        match res {
            Ok(Removal::Removed) => {
                self.pleg.unwatch(&id);
                self.busy_leaves.remove(&id);
                "removed"
            }
            Ok(Removal::Absent) => {
                self.pleg.unwatch(&id);
                self.busy_leaves.remove(&id);
                "absent"
            }
            Ok(Removal::Busy) | Err(_) => {
                self.busy_leaves.insert(id, leaf);
                "busy(retry_on_populated_0)"
            }
        }
    }

    /// One retry of a parked leaf: `cgroup.kill` whatever is still in it (a
    /// parked leaf only ever belongs to a finished / lost container, and its id
    /// stays reserved while it is parked — `RemoveContainer` refuses — so no
    /// replacement can have joined it), then `rmdir`.
    pub(crate) fn retry_busy_leaf(&mut self, id: &ContainerId) {
        if let Some(leaf) = self.busy_leaves.get(id).cloned() {
            drop(cgroup::kill_all(&leaf));
            let r = self.remove_leaf(*id, leaf);
            emit!("RK rt leaf_retry id={id} result={r}");
        }
        if let Some(alt) = self.busy_leaf_alts.get(id).cloned() {
            let r = self.park_alt_leaf(*id, alt);
            emit!("RK rt leaf_alt_retry id={id} result={r}");
        }
    }

    /// Astra R5 P1-2: one kill + removal attempt of an unresolved OTHER
    /// candidate leaf ([`Rt::busy_leaf_alts`]); it stays parked until it is
    /// provably gone (`rmdir` succeeded, or `ENOENT`).
    pub(crate) fn park_alt_leaf(&mut self, id: ContainerId, alt: PathBuf) -> &'static str {
        drop(cgroup::kill_all(&alt));
        match cgroup::try_remove(&alt) {
            Ok(Removal::Removed) => {
                self.busy_leaf_alts.remove(&id);
                "removed"
            }
            Ok(Removal::Absent) => {
                self.busy_leaf_alts.remove(&id);
                "absent"
            }
            Ok(Removal::Busy) | Err(_) => {
                self.busy_leaf_alts.insert(id, alt);
                "busy(retry)"
            }
        }
    }

    /// Astra R4 P1-3 / R5 P1-1 / P1-2: a leaf cleanup of `id` is still
    /// parked (its leaf, or an unresolved other candidate): the id stays
    /// reserved — `StartContainer` and `RemoveContainer` refuse.
    pub(crate) fn leaf_cleanup_parked(&self, id: &ContainerId) -> bool {
        self.busy_leaves.contains_key(id) || self.busy_leaf_alts.contains_key(id)
    }

    pub(crate) fn refresh_oom(&mut self, id: &ContainerId) {
        let Some(l) = self.live_mut(id) else { return };
        let Some(m) = l
            .leaf
            .as_deref()
            .and_then(|p| cgroup::read_memory_events(p).ok())
        else {
            return;
        };
        if m.oom_kill > l.oom_kills {
            l.oom_kills = m.oom_kill;
            emit!(
                "RK rt oom_kill id={} pid={} oom_kill={} oom={} max={}",
                l.id,
                l.pid,
                m.oom_kill,
                m.oom,
                m.max
            );
        }
    }

    fn spawn_launcher(
        &self,
        mode: &str,
        spec: &LaunchSpec,
    ) -> io::Result<(OwnedFd, std::process::Child)> {
        let (ours, theirs) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        let mut cmd = Command::new(&self.cfg.launch_bin);
        // argv[0] picks the launch role when `--launch` is the multicall `rustkube`.
        std::os::unix::process::CommandExt::arg0(&mut cmd, crate::LAUNCH_ARGV0);
        cmd.arg(mode)
            .args(spec.to_args())
            .env_clear()
            .stdin(Stdio::from(theirs))
            .stdout(Stdio::null());
        let child = cmd.spawn()?;
        Ok((ours, child))
    }

    /// Receives the launcher's `Launched` record. The launcher keeps running (it holds
    /// the payload uncommitted until [`Self::commit_launcher`] / [`Self::abort_launcher`]).
    fn await_launched(
        ours: &OwnedFd,
        child: &mut std::process::Child,
        id: ContainerId,
    ) -> io::Result<(Msg, wire::Fds)> {
        let got = if wait_readable(ours, rt::LAUNCH_TIMEOUT) {
            launch::recv_launcher_record(ours.as_fd())
        } else {
            drop(child.kill());
            Err(io::Error::new(io::ErrorKind::TimedOut, "launcher timeout"))
        };
        launched_or_error(got, id)
    }

    /// The pinned `--volume-root` (P1-1): established once — at startup or,
    /// when the kubelet creates the directory lazily, at first use — and
    /// retained; never re-opened by pathname afterwards.
    ///
    /// # Errors
    /// No `--volume-root` configured, or the symlink-refusing pin failed.
    fn pinned_volume_root(&mut self) -> Result<&launch::PinnedVolumeRoot, ApiErr> {
        if self.volume_root_pin.is_none() {
            let path = self.cfg.volume_root.as_deref().ok_or_else(|| {
                api_err(
                    ErrorCode::InvalidArgument,
                    "mounts require rt --volume-root (none configured: bind mounts disabled)",
                )
            })?;
            let pin = launch::PinnedVolumeRoot::pin(path).map_err(|e| {
                api_err(
                    ErrorCode::FailedPrecondition,
                    format!("pin --volume-root: {e}"),
                )
            })?;
            emit!(
                "RK rt volume_root_pinned path={} dev={} ino={}",
                path.display(),
                pin.ident().0,
                pin.ident().1
            );
            self.volume_root_pin = Some(pin);
        }
        self.volume_root_pin
            .as_ref()
            .ok_or_else(|| api_err(ErrorCode::Internal, "volume root pin"))
    }

    /// Commit: the 1-record ACK lets the launcher exit (the payload is ours now).
    ///
    /// A successful `send` alone proves nothing: a launcher whose own commit timeout
    /// fired is already rolling back (killing the payload) while its socket is still
    /// open, so the ACK enqueues fine. The commit therefore also requires the launcher
    /// to **exit with status 0** (it does so only after it received the matching ACK)
    /// within [`rt::LAUNCHER_EXIT_TIMEOUT`]; otherwise it is `SIGKILL`ed + reaped.
    ///
    /// # Errors
    /// The ACK could not be sent, or the launcher exited non-zero / by a signal / not
    /// in time: the caller must treat the launch as failed and kill the payload — the
    /// launcher either already killed it (EOF/timeout path) or died without ever
    /// seeing the commit.
    pub(crate) fn commit_launcher(
        ours: OwnedFd,
        child: std::process::Child,
        id: ContainerId,
        pid: i32,
    ) -> io::Result<()> {
        Self::commit_launcher_with(ours, child, id, pid, &[])
    }

    /// [`Self::commit_launcher`] with `fds` attached to the ACK (an exec
    /// relay's status socket).
    ///
    /// # Errors
    /// As [`Self::commit_launcher`].
    fn commit_launcher_with(
        ours: OwnedFd,
        child: std::process::Child,
        id: ContainerId,
        pid: i32,
        fds: &[BorrowedFd<'_>],
    ) -> io::Result<()> {
        let sent = wire::send(&ours, &Msg::for_id(launch::COMMIT, id, pid), fds);
        drop(ours);
        let status = reap_launcher(child, rt::LAUNCHER_EXIT_TIMEOUT);
        launcher_committed(sent, status)
            .inspect_err(|e| emit!("RK rt launcher_commit_failed id={id} pid={pid} err={e}"))
    }

    /// Abort: EOF on the launcher socket ⇒ the launcher `SIGKILL`s + reaps the payload
    /// and rolls its leaf back; wait for it so the leaf is empty afterwards.
    #[cold]
    #[inline(never)]
    fn abort_launcher(ours: OwnedFd, child: std::process::Child) {
        drop(ours);
        let _ = reap_launcher(child, rt::LAUNCH_TIMEOUT);
    }

    /// `Store` + wait for the anchor's explicit `StoreAck` (returns its early status).
    ///
    /// Answers are matched on the `(id, pid)` incarnation: a late `StoreAck` /
    /// `StoreRejected` for an earlier incarnation of a reused id (whose `Store` timed
    /// out) can never be taken for this one.
    ///
    /// R3 P1-4: with `stdin` (the container's open stdin writer) the anchor
    /// is asked to park it as a 4th fd so an rt restart can re-adopt it;
    /// an older anchor refuses 4 fds (`BAD_FDS`, fds closed, nothing
    /// parked) and the `Store` is retried with the 3 classic fds. Returns
    /// `(early_status, anchor_parked_stdin)`.
    fn store(
        &mut self,
        id: ContainerId,
        pid: i32,
        fds3: &[OwnedFd; 3],
        stdin: Option<&OwnedFd>,
    ) -> io::Result<(Option<i32>, bool)> {
        let b = [fds3[0].as_fd(), fds3[1].as_fd(), fds3[2].as_fd()];
        if let Some(w) = stdin {
            let b4 = [b[0], b[1], b[2], w.as_fd()];
            match self.store_fds(id, pid, &b4)? {
                Ok(status) => return Ok((status, true)),
                Err((wire::reject::BAD_FDS, _)) => {
                    emit!(
                        "RK rt anchor_stdin_unparked id={id} pid={pid} reason=anchor_predates_4fd_store"
                    );
                }
                Err((why, cap)) => return Err(store_rejected(why, cap)),
            }
        }
        match self.store_fds(id, pid, &b)? {
            Ok(status) => Ok((status, false)),
            Err((why, cap)) => Err(store_rejected(why, cap)),
        }
    }

    /// One `Store` round trip: `Ok(Ok(early_status))` on `StoreAck`,
    /// `Ok(Err((reason, capacity)))` on `StoreRejected`.
    fn store_fds(
        &mut self,
        id: ContainerId,
        pid: i32,
        fds: &[BorrowedFd<'_>],
    ) -> io::Result<Result<Option<i32>, (u32, u32)>> {
        self.anchor_send_sync(&Msg::for_id(Op::Store, id, pid), fds, rt::ANCHOR_TIMEOUT)?;
        loop {
            let (m, _) = self.anchor_recv(rt::ANCHOR_TIMEOUT)?;
            let ours = store_answer_matches(&m, id, pid);
            match m.op {
                Op::StoreAck if ours => return Ok(Ok(m.status)),
                Op::StoreRejected if ours => return Ok(Err((m.aux, m.aux2))),
                Op::Reaped => self.note_reaped(&m),
                _ => {}
            }
        }
    }

    /// Kills and cleans up an uncommitted payload so nothing escapes anchor tracking.
    ///
    /// F340-R3-4: when no payload can have run ([`Launched::Never`]) the
    /// container stays `Created` (never started): the definite
    /// never-launched result a client retries as a start failure, never a
    /// consumed attempt. Otherwise ([`Launched::Maybe`]) its exit is
    /// synthesized ([`START_FAILED_EXIT`]) and kept as a run.
    #[cold]
    #[inline(never)]
    fn rollback(
        &mut self,
        id: ContainerId,
        leaf: Option<&PathBuf>,
        pidfd: Option<&OwnedFd>,
        why: &str,
        launched: Launched,
    ) {
        let mut exited = None;
        if let Some(fd) = pidfd {
            let _ignored = rustix::process::pidfd_send_signal(fd, Signal::KILL);
            exited = Some(wait_readable(fd, std::time::Duration::from_secs(2)));
        }
        let leaf = leaf.map_or("none", |p| {
            drop(cgroup::kill_all(p));
            self.remove_leaf(id, p.clone())
        });
        emit!(
            "RK rt launch_rolled_back id={id} reason={why} payload_exited={exited:?} cgroup_leaf={leaf} launched={launched:?}"
        );
        self.drop_pending_fds(&id);
        if launched == Launched::Never {
            return;
        }
        let exit = pleg::classify_exit(
            WaitStatus::Exited(START_FAILED_EXIT),
            ExitVia::Synthesized,
            0,
            now_ns(),
        );
        if let Err(e) = self.append(EventKind::ContainerExited { id, exit }) {
            emit!("RK rt start_failure_unjournaled id={id} err={e}");
        }
    }

    /// R4 P1-1: refuses to `what` container `id` when the active
    /// `--isolation` mode is weaker than the one it was created under (or,
    /// under `none`, when that mode is unknown) — see
    /// [`crate::isoledger::refuse_isolation_downgrade`]. Checked before any
    /// launcher argument is built, for start **and** exec.
    ///
    /// # Errors
    /// `FailedPrecondition`.
    pub(crate) fn refuse_isolation_downgrade(
        &self,
        id: &ContainerId,
        what: &str,
    ) -> Result<(), ApiErr> {
        crate::isoledger::refuse_isolation_downgrade(self.ledger_mode(id), self.cfg.isolation, what)
    }

    /// R5 P1-5: the ledger mode of the journaled instance of `id` (its
    /// entry must carry that record's exact `created_ns`); `None` =
    /// unknown.
    pub(crate) fn ledger_mode(&self, id: &ContainerId) -> Option<Isolation> {
        let created_ns = self.journal.state().containers.get(id)?.created_ns;
        self.iso_ledger.mode_of(id, created_ns)
    }

    /// R5 P1-4: before launching `id` under an active `--isolation` mode
    /// stronger than its ledger mode (e.g. created under `none`, started
    /// under `full`), durably raises the ledger entry to the active mode, so
    /// a later `--isolation none` runtime that adopts the RUNNING container
    /// refuses to exec into it.
    ///
    /// # Errors
    /// `Internal` when the ledger cannot be rewritten (nothing launched).
    pub(crate) fn persist_active_isolation(&mut self, id: &ContainerId) -> Result<(), ApiErr> {
        if self.cfg.isolation != Isolation::Full || self.ledger_mode(id) == Some(Isolation::Full) {
            return Ok(());
        }
        let created_ns = self
            .journal
            .state()
            .containers
            .get(id)
            .map(|c| c.created_ns)
            .ok_or_else(|| api_err(ErrorCode::NotFound, "no such container"))?;
        self.iso_ledger
            .record(*id, created_ns, Isolation::Full)
            .map_err(|e| {
                api_err(
                    ErrorCode::Internal,
                    format!("persist isolation ledger before launch: {e}"),
                )
            })
    }

    /// `StartContainer`: launch → `Store`/`StoreAck` → epoll adoption → journal
    /// `ContainerStarted` → commit ACK to the launcher (see the module docs).
    ///
    /// # Errors
    /// API error (the container is journaled `Exited{128}` on launch failure).
    #[allow(clippy::too_many_lines)]
    pub(crate) fn start_container(&mut self, id: ContainerId) -> Result<i32, ApiErr> {
        let rec = self
            .journal
            .state()
            .containers
            .get(&id)
            .ok_or_else(|| api_err(ErrorCode::NotFound, "no such container"))?;
        if rec.state != ContainerState::Created || self.live(&id).is_some() {
            return Err(api_err(
                ErrorCode::FailedPrecondition,
                "container is not in state Created",
            ));
        }
        refuse_unreadable(self.journal.state(), &id)?;
        let spec = rec.spec.clone();
        // Astra R5 P1-1: never start into a leaf whose cleanup is still
        // parked (a background retry is about to `cgroup.kill` it): one
        // synchronous retry, then a retryable refusal.
        if self.leaf_cleanup_parked(&id) {
            self.retry_busy_leaf(&id);
            if self.leaf_cleanup_parked(&id) {
                return Err(api_err(
                    ErrorCode::Unavailable,
                    "container cgroup cleanup still in progress; retry",
                ));
            }
        }
        refuse_weaker_isolation(&spec, self.cfg.isolation, "launch")?;
        self.refuse_isolation_downgrade(&id, "launch")?;
        let pod = spec
            .pod_uid
            .clone()
            .ok_or_else(|| api_err(ErrorCode::InvalidArgument, "no pod"))?;
        let (sb_user_ns, sb_spec) = match self
            .journal
            .state()
            .sandboxes
            .get(&pod)
            .filter(|s| !s.stopped)
        {
            Some(s) => (s.spec.user_ns, s.spec.clone()),
            None => {
                return Err(api_err(
                    ErrorCode::FailedPrecondition,
                    "sandbox missing or stopped",
                ));
            }
        };
        // Astra R6 P1-1: a `full` launch always joins the sandbox through its
        // RETAINED directory; without one it fails closed — never a launch
        // without `--sandbox` (the host network / IPC namespaces).
        if self.cfg.isolation == Isolation::Full && self.retained_sandbox_path(&pod).is_none() {
            return Err(api_err(
                ErrorCode::FailedPrecondition,
                "sandbox directory is not retained (could not be reopened beneath the pinned \
                 run dir); recreate the sandbox",
            ));
        }
        if let Some(m) = sb_user_ns {
            if self.cfg.isolation != Isolation::Full {
                return Err(api_err(
                    ErrorCode::FailedPrecondition,
                    "refusing to launch container in user-namespaced sandbox without --isolation full",
                ));
            }
            crate::userns::validate_container_ids(m, spec.uid, spec.gid, &spec.groups)
                .map_err(|why| api_err(ErrorCode::InvalidArgument, why))?;
        }
        // Re-authorized at every start (also for a spec recovered from the
        // journal): any propagating mode (`HostToContainer` or `Bidirectional`,
        // across every volume type) requires an explicitly privileged container
        // holding all caps (`PRIVILEGED_CAPS`) and a writable bind outside a
        // user-namespaced sandbox. The launcher checks it again.
        for m in &spec.mounts {
            crate::launch::check_mount_propagation(
                m.propagation,
                spec.privileged,
                Some(spec.capabilities),
                m.read_only,
                sb_user_ns.is_some(),
            )
            .map_err(|e| api_err(ErrorCode::FailedPrecondition, e.to_string()))?;
            // Device nodes (no `nodev`): explicitly privileged, every
            // capability, no user namespace — or non-privileged with the
            // device program attached, which only `init` can confirm
            // (F-298(a)) — re-authorized at every start (also for a
            // journal-recovered spec); the launcher checks again.
            crate::launch::check_mount_devices(
                m.devices,
                spec.privileged,
                Some(spec.capabilities),
                sb_user_ns.is_some(),
            )
            .map_err(|e| {
                api_err(
                    ErrorCode::FailedPrecondition,
                    format!("mount {}: {e}", m.container_path),
                )
            })?;
        }
        // Astra R1 P1-6 / P2-8: one effective PID mode, decided up front from
        // the journaled sandbox record (`POD` / `NODE` win over `--target`).
        let pid_mode = effective_pid_mode(
            self.cfg.isolation == Isolation::Full,
            self.retained_sandbox_path(&pod).is_some(),
            &sb_spec,
            spec.pid_target.is_some(),
        )
        .map_err(|why| api_err(ErrorCode::FailedPrecondition, why))?;
        let target_pid_handoff = match spec.pid_target.filter(|_| pid_mode == PidMode::Target) {
            Some(target_id) => {
                let target = self
                    .live(&target_id)
                    .filter(|l| l.phase == Phase::Running && l.pod.as_ref() == Some(&pod))
                    .ok_or_else(|| {
                        api_err(
                            ErrorCode::FailedPrecondition,
                            format!("target container {target_id} is not running"),
                        )
                    })?;
                let pidfd = target.pidfd.try_clone().map_err(|e| {
                    api_err(
                        ErrorCode::Internal,
                        format!("dup target container {target_id} pidfd: {e}"),
                    )
                })?;
                Some((target.pid, pidfd))
            }
            None => None,
        };
        // R5 P1-4: the ledger records the (stronger) mode this container is
        // about to RUN under before any launcher exists.
        self.persist_active_isolation(&id)?;
        // P1-1/P1-4: legacy path-only grants never launch; path-based mounts
        // get a dup of the retained `--volume-root` pin, and `source_fd`
        // mounts get their kubelet-passed `SCM_RIGHTS` fds (fail closed after
        // an rt restart when those fds are gone).
        let (vroot, mount_fds) = if spec.mounts.is_empty() || self.cfg.isolation != Isolation::Full
        {
            (None, Vec::new())
        } else {
            if spec
                .mounts
                .iter()
                .any(crate::api::MountSpec::is_legacy_unpinned)
            {
                return Err(api_err(
                    ErrorCode::FailedPrecondition,
                    crate::handlers::LEGACY_MOUNT_NEEDS_AUTHORIZATION,
                ));
            }
            let expected_fds = spec.mounts.iter().filter(|m| m.source_fd).count();
            let live_fds = self
                .pending_mount_fds
                .get(&id)
                .map_or(0, |v| v.iter().filter(|f| f.is_some()).count());
            if expected_fds > 0 && live_fds != expected_fds {
                return Err(api_err(
                    ErrorCode::FailedPrecondition,
                    "passed mount source fd unavailable (container created before runtime restart): recreate container",
                ));
            }
            // Strict `--volume-root` confinement at every start (also for a
            // spec recovered from the journal), with NO `host_path` exemption.
            crate::handlers::validate_mount_roots(&spec, self.cfg.volume_root.as_deref(), live_fds)
                .map_err(|(_, why)| api_err(ErrorCode::FailedPrecondition, why))?;
            let mut dups: Vec<(usize, OwnedFd)> = Vec::with_capacity(expected_fds);
            if expected_fds > 0 {
                let stored = self.pending_mount_fds.get(&id).ok_or_else(|| {
                    api_err(
                        ErrorCode::FailedPrecondition,
                        "passed mount source fd unavailable: recreate container",
                    )
                })?;
                for (idx, m) in spec.mounts.iter().enumerate() {
                    if !m.source_fd {
                        continue;
                    }
                    let fd = stored.get(idx).and_then(Option::as_ref).ok_or_else(|| {
                        api_err(
                            ErrorCode::FailedPrecondition,
                            "passed mount source fd missing: recreate container",
                        )
                    })?;
                    crate::launch::validate_passed_mount_fd(fd.as_fd(), m.root_identity)
                        .map_err(|e| api_err(ErrorCode::FailedPrecondition, e.to_string()))?;
                    let dup = fd.try_clone().map_err(|e| {
                        api_err(
                            ErrorCode::Internal,
                            format!("dup passed mount source fd: {e}"),
                        )
                    })?;
                    dups.push((idx, dup));
                }
            }
            let vr = if spec.mounts.iter().any(|m| !m.source_fd) {
                let pin = self.pinned_volume_root()?;
                let fd = pin.fd().try_clone_to_owned().map_err(|e| {
                    api_err(ErrorCode::Internal, format!("dup --volume-root pin: {e}"))
                })?;
                Some((fd, pin.ident()))
            } else {
                None
            };
            (vr, dups)
        };
        let device_fds = self.device_fds_for_start(&id, &spec)?;
        let leaf = self.leaf_for(&pod, &id);
        if let Some(l) = &leaf {
            let pod_dir = l.parent().map(PathBuf::from).unwrap_or_default();
            let ctl = cgroup::prepare_delegating(&pod_dir)
                .map_err(|e| api_err(ErrorCode::Internal, format!("pod cgroup: {e}")))?;
            // Any explicit CPU request (`cpu_shares > 0`, including `2` from
            // `1m`/`2m`) or quota needs `+cpu`; only "no CPU request"
            // (`cpu_shares == 0`) gets the best-effort floor
            // (`cgroup::UnsetShares::BestEffortFloor`).
            if (spec.cpu_quota_us > 0 || spec.cpu_shares > 0)
                && !cgroup::has_controller(&ctl, "cpu")
            {
                return Err(api_err(
                    ErrorCode::Unsupported,
                    cgroup::no_cpu_controller().to_string(),
                ));
            }
        }
        // F-340: a sandbox whose namespace pins are dead (the node rebooted
        // with a persistent run dir, or a pin was unmounted) takes no start,
        // nor one whose pins could not be checked (retryable); the launcher
        // verifies each pin again before `setns`.
        match self.sandbox_pin_check(&sb_spec) {
            crate::rt::PinCheck::Live => {}
            crate::rt::PinCheck::Dead(why) => {
                return Err(api_err(
                    ErrorCode::FailedPrecondition,
                    format!("sandbox namespaces lost: {why}; recreate the sandbox"),
                ));
            }
            crate::rt::PinCheck::Inconclusive(why) => {
                return Err(api_err(
                    ErrorCode::Unavailable,
                    format!("sandbox namespace pins could not be verified: {why}; retry"),
                ));
            }
        }
        // Astra R5 P1-3: `--sandbox` resolves through rt's RETAINED sandbox
        // directory descriptor (`/proc/<rt>/fd/<n>/.`), never `cfg.run_dir`.
        let sandbox = self.retained_sandbox_path(&pod);
        if let Some(m) = sb_user_ns {
            if !sandbox
                .as_deref()
                .is_some_and(|d| crate::userns::verify_sandbox_userns_pin(d, m))
            {
                return Err(api_err(
                    ErrorCode::FailedPrecondition,
                    "sandbox user namespace pin is missing or does not match the allocated mapping",
                ));
            }
        }
        let mut ls = launch_spec(&spec, id, self.cfg.isolation, leaf.clone(), sandbox);
        ls.userns = sb_user_ns.filter(|_| self.cfg.isolation == Isolation::Full);
        // `hostNetwork` / `hostIPC` / `hostPID` / `shareProcessNamespace`
        // come from the journaled sandbox record (also for launches pending
        // across an rt restart): a host-network / host-IPC sandbox has no
        // `net` / `ipc` pin, so the container stays in the host's namespace.
        // The PID mode is `pid_mode` exactly (upstream precedence: the
        // sandbox's `POD` / `NODE` over an ephemeral `--target`), so the
        // launcher gets exactly one mode.
        let in_sandbox = ls.sandbox.is_some();
        ls.host_network = in_sandbox && sb_spec.host_network;
        ls.host_ipc = in_sandbox && sb_spec.host_ipc;
        ls.pid_target = pid_mode == PidMode::Target;
        ls.share_pid = pid_mode == PidMode::Pod;
        ls.host_pid = pid_mode == PidMode::Node;
        ls.check_pid_mode()
            .map_err(|e| api_err(ErrorCode::FailedPrecondition, e.to_string()))?;
        // The launcher re-opens every non-`source_fd` mount source beneath
        // this root (pinned fd, `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`) at
        // every launch, including launches still pending after an rt restart.
        ls.volume_root.clone_from(&self.cfg.volume_root);
        ls.volume_root_ident = vroot.as_ref().map(|(_, ident)| *ident);
        let t0 = Instant::now();
        let (ours, mut child) = match self.spawn_launcher("container", &ls) {
            Ok(x) => x,
            Err(e) => {
                // The launcher never existed: nothing can have run.
                self.rollback(id, leaf.as_ref(), None, "spawn_failed", Launched::Never);
                return Err(api_err(ErrorCode::Internal, format!("launch failed: {e}")));
            }
        };
        if let Some((fd, _)) = &vroot {
            let handoff = Msg::for_id(launch::VOLUME_ROOT_HANDOFF, id, 0);
            if let Err(e) = wire::send(&ours, &handoff, &[fd.as_fd()]) {
                Self::abort_launcher(ours, child);
                self.rollback(
                    id,
                    leaf.as_ref(),
                    None,
                    "volume_root_handoff",
                    Launched::Maybe,
                );
                return Err(api_err(ErrorCode::Internal, format!("launch failed: {e}")));
            }
        }
        drop(vroot);
        for (idx, fd) in &mount_fds {
            let Ok(aux) = u32::try_from(*idx) else {
                Self::abort_launcher(ours, child);
                self.rollback(
                    id,
                    leaf.as_ref(),
                    None,
                    "mount_source_index",
                    Launched::Maybe,
                );
                return Err(api_err(ErrorCode::Internal, "mount index overflow"));
            };
            let handoff = Msg {
                aux,
                ..Msg::for_id(launch::MOUNT_SOURCE_HANDOFF, id, 0)
            };
            if let Err(e) = wire::send(&ours, &handoff, &[fd.as_fd()]) {
                Self::abort_launcher(ours, child);
                self.rollback(
                    id,
                    leaf.as_ref(),
                    None,
                    "mount_source_handoff",
                    Launched::Maybe,
                );
                return Err(api_err(ErrorCode::Internal, format!("launch failed: {e}")));
            }
        }
        drop(mount_fds);
        if let Err(e) = launch::send_device_fds(ours.as_fd(), id, &device_fds) {
            Self::abort_launcher(ours, child);
            self.rollback(id, leaf.as_ref(), None, "device_handoff", Launched::Maybe);
            return Err(api_err(ErrorCode::Internal, format!("launch failed: {e}")));
        }
        drop(device_fds);
        if let Some((tpid, tpidfd)) = &target_pid_handoff {
            let handoff = Msg::for_id(launch::PID_TARGET_HANDOFF, id, *tpid);
            if let Err(e) = wire::send(&ours, &handoff, &[tpidfd.as_fd()]) {
                Self::abort_launcher(ours, child);
                self.rollback(
                    id,
                    leaf.as_ref(),
                    None,
                    "pid_target_handoff",
                    Launched::Maybe,
                );
                return Err(api_err(ErrorCode::Internal, format!("launch failed: {e}")));
            }
        }
        drop(target_pid_handoff);
        let (msg, mut fds) = match Self::await_launched(&ours, &mut child, id) {
            Ok(x) => x,
            Err(e) => {
                Self::abort_launcher(ours, child);
                self.rollback(id, leaf.as_ref(), None, "no_launched", Launched::Maybe);
                return Err(api_err(ErrorCode::Internal, format!("launch failed: {e}")));
            }
        };
        // A `tty` payload's stdin is its pty slave: the launcher hands back
        // `[pidfd, master, stderr_r(EOF)]` and attach input goes to the master.
        let (fds3, stdin_w) = if spec.stdin && !spec.tty {
            let Some([p, o, e, i]) = fds.take4() else {
                Self::abort_launcher(ours, child);
                self.rollback(
                    id,
                    leaf.as_ref(),
                    None,
                    "launched_without_stdin_fds",
                    Launched::Maybe,
                );
                return Err(api_err(ErrorCode::Internal, "launcher sent incomplete fds"));
            };
            ([p, o, e], Some(i))
        } else {
            let Some(fds3) = fds.take3() else {
                Self::abort_launcher(ours, child);
                self.rollback(
                    id,
                    leaf.as_ref(),
                    None,
                    "launched_without_fds",
                    Launched::Maybe,
                );
                return Err(api_err(ErrorCode::Internal, "launcher sent no fds"));
            };
            (fds3, None)
        };
        let (early, anchor_stdin) = match self.store(id, msg.pid, &fds3, stdin_w.as_ref()) {
            Ok(st) => st,
            Err(e) => {
                Self::abort_launcher(ours, child);
                // Harmless if the anchor never parked it (it ignores unknown `Remove`s);
                // releases the slot if a late `StoreAck` was lost to the timeout.
                self.anchor_send(Msg::for_id(Op::Remove, id, msg.pid), None);
                self.rollback(
                    id,
                    leaf.as_ref(),
                    Some(&fds3[0]),
                    "store_failed",
                    Launched::Maybe,
                );
                return Err(api_err(
                    ErrorCode::ResourceExhausted,
                    format!("anchor store: {e}"),
                ));
            }
        };
        let i = match self.adopt(id, msg.pid, fds3, stdin_w, early, false, false) {
            Ok(i) => i,
            Err(e) => {
                Self::abort_launcher(ours, child);
                self.anchor_send(Msg::for_id(Op::Remove, id, msg.pid), None);
                self.rollback(id, leaf.as_ref(), None, "adopt_failed", Launched::Maybe);
                return Err(api_err(ErrorCode::Internal, format!("adopt: {e}")));
            }
        };
        if let Some(l) = self.slots.get_mut(i).and_then(Option::as_mut) {
            l.anchor_stdin = anchor_stdin;
        }
        self.drop_pending_fds(&id);
        if let Err(e) = self.append(EventKind::ContainerStarted { id, pid: msg.pid }) {
            // Never committed: the launcher kills the payload; the adopted slot observes
            // that exit (journaled once the journal accepts writes) and drains.
            Self::abort_launcher(ours, child);
            self.check_exit(i);
            return Err(api_err(
                ErrorCode::Internal,
                format!("journal ContainerStarted: {e}"),
            ));
        }
        if let Err(e) = Self::commit_launcher(ours, child, id, msg.pid) {
            // No commit ⇒ no start: kill whatever is left of the payload (the slot is
            // adopted and `ContainerStarted` journaled, so its exit is observed,
            // journaled and the slot drained + released like any other exit).
            if let Some(l) = self.slots.get(i).and_then(Option::as_ref) {
                let _ignored = rustix::process::pidfd_send_signal(&l.pidfd, Signal::KILL);
                if let Some(leaf) = &l.leaf {
                    drop(cgroup::kill_all(leaf));
                }
            }
            self.check_exit(i);
            return Err(api_err(
                ErrorCode::Internal,
                format!("launcher commit failed: {e}"),
            ));
        }
        self.check_exit(i);
        // F-301: a non-privileged leaf either got the device program or the
        // host refused it (the launcher's WARN names why).
        if self.cfg.isolation == Isolation::Full
            && !spec.privileged
            && msg.aux & crate::cgroup::applied::LEAF != 0
        {
            let attached = msg.aux & crate::cgroup::applied::DEVICES != 0;
            self.set_devcg(
                if attached {
                    Ok(())
                } else {
                    Err(format!(
                        "not attached to container {id} (see its launcher WARN)"
                    ))
                },
                "launch",
            );
        }
        emit!(
            "RK rt started id={id} pid={} applied={} launch_us={} early_status={early:?}",
            msg.pid,
            crate::launch::applied::describe(msg.aux),
            t0.elapsed().as_micros()
        );
        Ok(msg.pid)
    }

    /// `Exec`: `rustkube-launch exec` joins the container (host-loaded helper, see
    /// [`crate::launch`]) and hands back `[pidfd, stdin_w, stdout_r, stderr_r]` (or
    /// `[pidfd, pty_master]`). The anchor is asked to `Watch` the pidfd so the session
    /// is reaped promptly, then the launcher gets its commit ACK.
    ///
    /// # Errors
    /// API error.
    pub(crate) fn exec(
        &mut self,
        id: ContainerId,
        argv: Vec<String>,
        tty: bool,
    ) -> Result<(i32, Vec<OwnedFd>), ApiErr> {
        self.exec_sized(id, argv, tty, None)
    }

    /// [`Self::exec`] whose pty (`tty` only) starts at `tty_size` `(rows,
    /// cols)` — set on the master before the session is forked
    /// ([`LaunchSpec::tty_size`]).
    ///
    /// # Errors
    /// API error.
    pub(crate) fn exec_sized(
        &mut self,
        id: ContainerId,
        argv: Vec<String>,
        tty: bool,
        tty_size: Option<(u16, u16)>,
    ) -> Result<(i32, Vec<OwnedFd>), ApiErr> {
        self.exec_launch(id, argv, tty, tty_size, false)
            .map(|(pid, fds, _)| (pid, fds))
    }

    /// [`Request::ExecWithStatus`](crate::api::Request::ExecWithStatus): as
    /// [`Self::exec_sized`], plus — only when this rt has no trusted
    /// `PIDFD_INFO_EXIT` ([`exec_wants_relay`]: `< 6.15`, or `--exit-info
    /// fallback`) and the launcher supports it — the read end of the session's
    /// exit-status socket appended as the last fd (`true` in the result).
    ///
    /// # Errors
    /// API error.
    pub(crate) fn exec_with_status(
        &mut self,
        id: ContainerId,
        argv: Vec<String>,
        tty: bool,
        tty_size: Option<(u16, u16)>,
    ) -> Result<(i32, Vec<OwnedFd>, bool), ApiErr> {
        let relay = exec_wants_relay(self.support);
        self.exec_launch(id, argv, tty, tty_size, relay)
    }

    #[allow(clippy::too_many_lines)]
    fn exec_launch(
        &mut self,
        id: ContainerId,
        argv: Vec<String>,
        tty: bool,
        tty_size: Option<(u16, u16)>,
        want_relay: bool,
    ) -> Result<(i32, Vec<OwnedFd>, bool), ApiErr> {
        if argv.is_empty() {
            return Err(api_err(ErrorCode::InvalidArgument, "empty argv"));
        }
        refuse_unreadable(self.journal.state(), &id)?;
        let l = self
            .live(&id)
            .filter(|l| l.phase == Phase::Running)
            .ok_or_else(|| api_err(ErrorCode::FailedPrecondition, "container not running"))?;
        let target = l
            .pidfd
            .try_clone()
            .map_err(|e| api_err(ErrorCode::Internal, e.to_string()))?;
        let (pid, leaf) = (l.pid, l.leaf.clone());
        let spec = self
            .journal
            .state()
            .containers
            .get(&id)
            .map(|r| r.spec.clone())
            .unwrap_or_default();
        refuse_weaker_isolation(&spec, self.cfg.isolation, "exec into")?;
        self.refuse_isolation_downgrade(&id, "exec into")?;
        let sb_user_ns = spec
            .pod_uid
            .as_ref()
            .and_then(|pod| self.journal.state().sandboxes.get(pod))
            .and_then(|s| s.spec.user_ns);
        let mut ls = launch_spec(&spec, id, self.cfg.isolation, leaf, None);
        ls.userns = sb_user_ns.filter(|_| self.cfg.isolation == Isolation::Full);
        ls.argv = argv.into_iter().map(OsString::from).collect();
        ls.tty = tty;
        ls.tty_size = tty_size.filter(|&(r, c)| tty && r > 0 && c > 0);
        ls.rootfs = None;
        ls.readonly_rootfs = false;
        ls.mounts.clear();
        ls.limits = LeafLimits::default();
        let internal = |e: io::Error| api_err(ErrorCode::Internal, format!("exec launch: {e}"));
        let (ours, mut child) = self.spawn_launcher("exec", &ls).map_err(internal)?;
        let entry = Msg {
            aux: if want_relay {
                launch::EXEC_RELAY_REQUEST
            } else {
                0
            },
            ..Msg::for_id(Op::Entry, id, pid)
        };
        let launched = wire::send(&ours, &entry, &[target.as_fd()])
            .and_then(|()| Self::await_launched(&ours, &mut child, id));
        let (msg, fds) = match launched {
            Ok(x) => x,
            Err(e) => {
                Self::abort_launcher(ours, child);
                return Err(internal(e));
            }
        };
        let mut fds: Vec<OwnedFd> = fds.0.into_iter().flatten().collect();
        // The relay launcher answered (an older one never sets the bit): its
        // status socket. rt keeps no copy — the client's read end is the only
        // reader, so a client that is gone makes the relay's one send fail
        // (`EPIPE`, `MSG_NOSIGNAL`) instead of blocking or signalling it.
        let status = if want_relay && msg.aux & launch::EXEC_STATUS_RELAY != 0 {
            match exec_status_socket() {
                Ok(pair) => Some(pair),
                Err(e) => {
                    if let Some(pidfd) = fds.first() {
                        let _ignored = rustix::process::pidfd_send_signal(pidfd, Signal::KILL);
                    }
                    Self::abort_launcher(ours, child);
                    return Err(internal(e));
                }
            }
        } else {
            None
        };
        let commit_fds: Vec<BorrowedFd<'_>> = status.iter().map(|(_, w)| w.as_fd()).collect();
        let committed = Self::commit_launcher_with(ours, child, id, msg.pid, &commit_fds);
        drop(commit_fds);
        if let Err(e) = committed {
            // Uncommitted session: kill it (never handed to the client).
            if let Some(pidfd) = fds.first() {
                let _ignored = rustix::process::pidfd_send_signal(pidfd, Signal::KILL);
            }
            return Err(internal(e));
        }
        if let Some(Ok(dup)) = fds.first().map(OwnedFd::try_clone) {
            self.anchor_send(Msg::bare(Op::Watch), Some(dup));
        }
        let relayed = match status {
            Some((r, w)) => {
                drop(w); // the relay holds the only write end
                fds.push(r);
                true
            }
            None => false,
        };
        emit!(
            "RK rt exec id={id} pid={} tty={tty} fds={} nondumpable_verified={} exit_relay={}",
            msg.pid,
            fds.len(),
            u8::from(msg.aux & launch::EXEC_NONDUMPABLE_VERIFIED != 0),
            u8::from(relayed)
        );
        Ok((msg.pid, fds, relayed))
    }

    /// Legacy `Attach`: one merged pipe read end receiving both stdout and
    /// stderr bytes from now on (for older single-FD clients).
    ///
    /// # Errors
    /// API error.
    pub(crate) fn attach_legacy(&mut self, id: &ContainerId) -> Result<OwnedFd, ApiErr> {
        let l = self
            .live_mut(id)
            .filter(|l| l.phase == Phase::Running)
            .ok_or_else(|| api_err(ErrorCode::FailedPrecondition, "container not running"))?;
        l.prune_dead_attach();
        if l.attach.len() >= MAX_ATTACH {
            return Err(api_err(
                ErrorCode::ResourceExhausted,
                "too many attach sessions",
            ));
        }
        let (r, w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)
            .map_err(|e| api_err(ErrorCode::Internal, e.to_string()))?;
        set_nonblocking(&w).map_err(|e| api_err(ErrorCode::Internal, e.to_string()))?;
        l.attach.push(AttachTarget::Merged(w));
        Ok(r)
    }

    /// `AttachStreams`: `[stdout_r, stderr_r]` (plus `stdin_w` as FD 2 when
    /// `want_stdin` is set and the container has an open stdin pipe), and
    /// `(fds, has_stdin, tty)`.
    ///
    /// R3 P1-5: for a `tty` container FD 2 is always a dup of the pty master
    /// (`TIOCSWINSZ` resize; input only when `has_stdin` = the spec's
    /// `stdin`), `stdout_r` carries the terminal output and `stderr_r` is at
    /// EOF. A terminal is never "consumed": like containerd, `stdinOnce` does
    /// not close a tty's input.
    ///
    /// R3 P1-4: when `stdinOnce` hands the last rt-side stdin writer to this
    /// session, the anchor's parked dup is closed too (`CloseStdin`), so the
    /// payload still sees EOF once the session ends.
    ///
    /// # Errors
    /// API error.
    pub(crate) fn attach_streams(
        &mut self,
        id: &ContainerId,
        want_stdin: bool,
    ) -> Result<(Vec<OwnedFd>, bool, bool), ApiErr> {
        let internal = |e: io::Error| api_err(ErrorCode::Internal, e.to_string());
        let pipe = || -> Result<(OwnedFd, OwnedFd), ApiErr> {
            let (r, w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)
                .map_err(|e| api_err(ErrorCode::Internal, e.to_string()))?;
            set_nonblocking(&w).map_err(internal)?;
            Ok((r, w))
        };
        let l = self
            .live_mut(id)
            .filter(|l| l.phase == Phase::Running)
            .ok_or_else(|| api_err(ErrorCode::FailedPrecondition, "container not running"))?;
        l.prune_dead_attach();
        if l.attach.len() >= MAX_ATTACH {
            return Err(api_err(
                ErrorCode::ResourceExhausted,
                "too many attach sessions",
            ));
        }
        if l.tty {
            let master = l
                .streams
                .first()
                .and_then(Option::as_ref)
                .ok_or_else(|| {
                    api_err(
                        ErrorCode::FailedPrecondition,
                        "container terminal already closed",
                    )
                })?
                .try_clone()
                .map_err(internal)?;
            let (out_r, out_w) = pipe()?;
            let (err_r, err_w) = pipe()?;
            drop(err_w); // the payload's stderr is the terminal: EOF at once
            l.attach.push(AttachTarget::Split([Some(out_w), None]));
            return Ok((vec![out_r, err_r, master], l.stdin_allowed, true));
        }
        let (out_r, out_w) = pipe()?;
        let (err_r, err_w) = pipe()?;
        let mut close_parked = None;
        let stdin_fd = if want_stdin {
            if l.stdin_once {
                let taken = l.stdin.take();
                if taken.is_some() && l.anchor_stdin {
                    l.anchor_stdin = false;
                    close_parked = Some((l.id, l.pid));
                }
                taken
            } else {
                l.stdin
                    .as_ref()
                    .map(OwnedFd::try_clone)
                    .transpose()
                    .map_err(internal)?
            }
        } else {
            None
        };
        l.attach
            .push(AttachTarget::Split([Some(out_w), Some(err_w)]));
        if let Some((cid, pid)) = close_parked {
            // Queued, never dropped on EAGAIN: the parked writer must go.
            self.anchor_send(Msg::for_id(Op::CloseStdin, cid, pid), None);
        }
        let has_stdin = stdin_fd.is_some();
        let fds = match stdin_fd {
            Some(fd) => vec![out_r, err_r, fd],
            None => vec![out_r, err_r],
        };
        Ok((fds, has_stdin, false))
    }

    /// Satisfied waiters get their (deferred) responses.
    pub(crate) fn wake_waiters(&mut self) {
        if self.waiters.is_empty() {
            return;
        }
        let waiters = std::mem::take(&mut self.waiters);
        for w in waiters {
            let ready = match &w.what {
                // Astra R2 P1-7: not before the container's own leaf is
                // provably empty.
                // R3 P1-4: nor while a recovered (slot-less) container's
                // parked leaf is still populated.
                WaitFor::Exit(id) => {
                    self.live(id)
                        .is_none_or(|l| l.phase == Phase::Done && !l.leaf_cleanup_pending)
                        && !self.leaf_still_populated(id)
                }
                WaitFor::PodStopped(pod) => !self.pod_has_running(pod),
            };
            if !ready {
                self.waiters.push(w);
                continue;
            }
            let resp = match &w.what {
                WaitFor::PodStopped(pod) => match self.finish_stop_sandbox(pod) {
                    Ok(()) => crate::api::Response::Ok,
                    Err((code, message)) => crate::api::Response::Error { code, message },
                },
                WaitFor::Exit(_) => crate::api::Response::Ok,
            };
            if self.serial(w.conn) == w.serial {
                self.reply(w.conn, w.req_id, resp, Vec::new());
            }
        }
    }

    pub(crate) fn pod_has_running(&self, pod: &PodUid) -> bool {
        let pod_cg = crate::ids::pod_cgroup(&self.cfg.cgroup_parent, pod).ok();
        self.slots.iter().flatten().any(|l| {
            l.pod.as_ref() == Some(pod) && (l.phase != Phase::Done || l.leaf_cleanup_pending)
        }) || self
            .busy_leaves
            .values()
            .chain(self.busy_leaf_alts.values())
            .any(|leaf| {
                // Astra R3 P1-4: a parked leaf of this pod (e.g. a container
                // recovered without a live slot) that still holds workers.
                pod_cg
                    .as_deref()
                    .is_some_and(|pc| leaf.parent() == Some(pc))
                    && leaf_populated(leaf)
            })
    }

    /// Astra R3 P1-4: container `id`'s leaf is parked in `busy_leaves` (a
    /// recovered container without a live slot, or a finalized one whose
    /// `rmdir` hit `EBUSY`) and still populated — it is not stopped yet.
    pub(crate) fn leaf_still_populated(&self, id: &ContainerId) -> bool {
        self.busy_leaves
            .get(id)
            .is_some_and(|leaf| leaf_populated(leaf))
            || self
                .busy_leaf_alts
                .get(id)
                .is_some_and(|leaf| leaf_populated(leaf))
    }
}

/// Astra R1 P1-1: once a container's entrypoint exit is resolved (natural
/// exit, or `StopContainer`'s `SIGTERM` honoured by the entrypoint alone),
/// every process still in **that container's own leaf** is `cgroup.kill`ed.
/// With a private PID namespace the kernel already did so (the entrypoint
/// was its PID 1); in a shared-PID (`shareProcessNamespace`), host-PID or
/// `--target` container the entrypoint is NOT PID 1 of its namespace, so
/// workers it forked would otherwise outlive it — keeping the old leaf
/// populated (and running beside a replacement container). Upstream runc
/// does the same for containers without their own PID namespace. Sibling
/// containers and the pod reaper live in other leaves and are untouched;
/// the leaf itself is removed (or parked until `populated 0`) when the
/// slot is finalized. Returns a log token and — Astra R2 P1-7 — whether the
/// cleanup is still incomplete (`cgroup.kill` failed, or the leaf is still
/// populated by killed workers that have not exited yet): the caller keeps
/// retrying until it is not.
fn kill_leaf_leftovers(leaf: Option<&std::path::Path>) -> (&'static str, bool) {
    let Some(leaf) = leaf else {
        return ("none", false);
    };
    // The proof is an EMPTY leaf (`populated 0`) or a gone one — never
    // merely a successful `cgroup.kill` write.
    let killed = cgroup::kill_all(leaf).is_ok();
    match cgroup::read_cgroup_events(leaf) {
        Ok(ev) if !ev.populated => (if killed { "killed" } else { "empty" }, false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => ("gone", false),
        _ => (if killed { "killing" } else { "error" }, true),
    }
}

/// `true` unless `leaf` provably holds no process: `populated 0`, or gone.
/// An unreadable `cgroup.events` of an existing leaf counts as populated
/// (fail closed).
fn leaf_populated(leaf: &std::path::Path) -> bool {
    match cgroup::read_cgroup_events(leaf) {
        Ok(ev) => ev.populated,
        Err(e) => e.kind() != io::ErrorKind::NotFound,
    }
}

/// Effective PID-namespace mode of one container launch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PidMode {
    /// A private PID namespace (`CLONE_NEWPID`), the entrypoint is its PID 1.
    Container,
    /// `--target` (ephemeral `targetContainerName`): the target container's.
    Target,
    /// `shareProcessNamespace`: the sandbox's pod PID namespace.
    Pod,
    /// `hostPID`: the host's.
    Node,
}

/// Astra R1 P1-6 / P2-8: the container's effective PID mode, as upstream
/// kubelet computes it — the sandbox's `POD` (`share_pid`) or `NODE`
/// (`host_pid`) mode always wins; only a `CONTAINER`-mode sandbox lets an
/// ephemeral container's `target` select `TARGET` (which then needs a live
/// target; `POD` / `NODE` never do). `share_pid` without `--isolation full`
/// (or without a sandbox dir) is refused — never a silent fallback to the
/// host PID namespace, also for a record recovered from the journal by an rt
/// now running with weaker isolation.
///
/// # Errors
/// The refusal reason.
pub(crate) fn effective_pid_mode(
    full: bool,
    in_sandbox: bool,
    sb: &crate::api::SandboxSpec,
    has_target: bool,
) -> Result<PidMode, &'static str> {
    if sb.share_pid && sb.host_pid {
        return Err("shareProcessNamespace and hostPID cannot both be enabled");
    }
    if sb.share_pid {
        if !full {
            return Err(crate::handlers::SHARE_PID_NEEDS_FULL_ISOLATION);
        }
        if !in_sandbox {
            return Err("shareProcessNamespace requires the sandbox's pinned pod PID namespace");
        }
        return Ok(PidMode::Pod);
    }
    if sb.host_pid {
        return Ok(PidMode::Node);
    }
    Ok(if has_target && full {
        PidMode::Target
    } else {
        PidMode::Container
    })
}

/// The error for a `StoreRejected{aux: why, aux2: capacity}` answer.
#[cold]
#[inline(never)]
fn store_rejected(why: u32, capacity: u32) -> io::Error {
    let why = match why {
        wire::reject::TABLE_FULL => "table_full",
        wire::reject::BAD_FDS => "bad_fds",
        _ => "unknown",
    };
    io::Error::other(format!(
        "anchor rejected store: {why} (capacity {capacity})"
    ))
}

/// `true` iff an anchor `StoreAck`/`StoreRejected` answers *this* `(id, pid)`
/// incarnation's `Store`.
#[must_use]
pub fn store_answer_matches(m: &Msg, id: ContainerId, pid: i32) -> bool {
    m.id == id && m.pid == pid
}

/// One persistence attempt for a container's `log_incomplete` flag: `tracked` is the
/// journal record's flag (`None` = no record, nothing to persist). Calls `append` only
/// when the journal does not have it yet; returns whether the flag is now durable
/// (`false` after a failed append: retry later).
pub fn persist_log_incomplete_step(
    tracked: Option<bool>,
    append: impl FnOnce() -> io::Result<()>,
) -> bool {
    match tracked {
        None | Some(true) => true,
        Some(false) => append().is_ok(),
    }
}

/// A finalized container may release its anchor slot (and with it the anchor's sticky
/// `LogError` flag) only once an incomplete log is durably journaled.
#[must_use]
pub fn may_release_slot(log_incomplete: bool, persisted: bool) -> bool {
    !log_incomplete || persisted
}

/// The launch is committed iff the ACK was sent **and** the launcher then exited with
/// status 0 (`status` is `None` when it had to be killed or could not be waited for).
///
/// # Errors
/// The send error, or a launcher that did not confirm the commit by exiting 0.
pub fn launcher_committed(
    sent: io::Result<()>,
    status: Option<std::process::ExitStatus>,
) -> io::Result<()> {
    sent?;
    match status {
        Some(st) if st.success() => Ok(()),
        Some(st) => Err(io::Error::other(format!(
            "launcher did not confirm the commit ({st}): it rolled the launch back"
        ))),
        None => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "launcher did not exit after the commit ack (killed)",
        )),
    }
}

/// Whether an exec session needs the launcher's exit-status relay: exactly when
/// this rt does not trust `PIDFD_INFO_EXIT` (the probe saw no 6.15+ support, or
/// `--exit-info fallback` forced the `< 6.15` path). On a probe-validated
/// kernel the relay is never requested, so the classic launcher and the
/// client's `PIDFD_INFO_EXIT` read stay exactly as they were.
#[must_use]
pub fn exec_wants_relay(support: crate::exitinfo::ExitInfoSupport) -> bool {
    support != crate::exitinfo::ExitInfoSupport::Supported
}

/// `(read, write)` ends of an exec session's exit-status socket:
/// `SOCK_SEQPACKET` (one atomic record; `MSG_NOSIGNAL` sends, so a closed
/// reader is `EPIPE`, never `SIGPIPE`), both `CLOEXEC`.
fn exec_status_socket() -> io::Result<(OwnedFd, OwnedFd)> {
    Ok(rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

/// Waits (bounded by `limit`) for a launcher to exit; a hung one is `SIGKILL`ed and
/// reaped (`None`). It is our own unwaited child, so its pid cannot be recycled
/// meanwhile.
fn reap_launcher(
    mut child: std::process::Child,
    limit: std::time::Duration,
) -> Option<std::process::ExitStatus> {
    let pid = rustix::process::Pid::from_child(&child);
    let exited = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())
        .map_or(true, |fd| wait_readable(&fd, limit));
    if !exited {
        drop(child.kill());
        drop(child.wait());
        return None;
    }
    child.wait().ok()
}

#[cfg(test)]
#[path = "supervise_exit_tests.rs"]
mod exit_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// F-300: the device fds passed at create are the only source of a
    /// device at start. Lost (rt restarted between create and start), or no
    /// longer the node journaled at create: start fails loud with "recreate
    /// container", never re-opening a path. `drop_pending_fds` (stop,
    /// remove, rollback, pod teardown) closes them.
    #[test]
    fn device_fds_fail_loud_after_restart_or_a_changed_node() {
        use crate::api::{DEVICE_ACCESS_READ, DeviceKind, DeviceSpec};
        fn open(p: &str) -> OwnedFd {
            rustix::fs::open(
                p,
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .unwrap()
        }
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("devfds");
        rt.cfg.isolation = Isolation::Full;
        let id = ContainerId::new("c-dev").unwrap();
        let spec = ContainerSpec {
            id: Some(id),
            devices: vec![DeviceSpec {
                container_path: "/dev/fake0".into(),
                access: DEVICE_ACCESS_READ,
                kind: DeviceKind::Char,
                major: 1,
                minor: 3,
            }],
            ..ContainerSpec::default()
        };
        // An rt restart between create and start: nothing pending.
        let (code, msg) = rt.device_fds_for_start(&id, &spec).unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition);
        assert!(
            msg.contains("device fd unavailable") && msg.contains("recreate container"),
            "{msg}"
        );
        // A node other than the journaled one (1:5, not 1:3).
        rt.pending_device_fds.insert(id, vec![open("/dev/zero")]);
        let (code, msg) = rt.device_fds_for_start(&id, &spec).unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition);
        assert!(
            msg.contains("not the one granted") && msg.contains("recreate container"),
            "{msg}"
        );
        // The granted node: one dup, the pending fd stays until start ends.
        rt.pending_device_fds.insert(id, vec![open("/dev/null")]);
        assert_eq!(rt.device_fds_for_start(&id, &spec).unwrap().len(), 1);
        assert!(rt.pending_device_fds.contains_key(&id));
        rt.drop_pending_fds(&id);
        assert!(!rt.pending_device_fds.contains_key(&id));
        // `--isolation none` never launches devices (validation refuses them).
        rt.cfg.isolation = Isolation::None;
        assert!(rt.device_fds_for_start(&id, &spec).unwrap().is_empty());
        drop(std::fs::remove_dir_all(&dir));
    }

    /// The exec exit-status relay is selected by the same probe /
    /// `--exit-info fallback` result as the container path: never on a
    /// probe-validated 6.15+ kernel (the classic launcher and the client's
    /// `PIDFD_INFO_EXIT` read stay unchanged), always otherwise.
    #[test]
    fn exec_relay_only_without_trusted_pidfd_info_exit() {
        use crate::exitinfo::ExitInfoSupport as S;
        assert!(!exec_wants_relay(S::Supported));
        for s in [S::IoctlWithoutExit, S::NoIoctl, S::ProbeError] {
            assert!(exec_wants_relay(s), "{s:?}");
        }
    }
    fn tmpdir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "rk-supervise-{tag}-{}-{}",
            std::process::id(),
            now_ns()
        ))
    }

    /// A transient journal failure on the first `ContainerLogIncomplete` append keeps
    /// the anchor slot (gate closed); once the journal recovers the retry persists the
    /// flag, the gate opens, and the flag survives a reopen.
    #[test]
    fn log_incomplete_retried_before_slot_release() {
        use crate::journal::{Journal, JournalLimits};
        let dir = tmpdir("logpersist");
        let (mut j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        let id = ContainerId::new("c1").unwrap();
        let spec = ContainerSpec {
            id: Some(id),
            pod_uid: PodUid::new("p1"),
            argv: vec!["/bin/true".into()],
            ..ContainerSpec::default()
        };
        j.append(EventKind::ContainerCreated(Box::new(spec)), 1)
            .unwrap();
        let tracked = |j: &Journal| j.state().containers.get(&id).map(|c| c.log_incomplete);
        let attempt = |j: &mut Journal| {
            persist_log_incomplete_step(tracked(j), || {
                j.append(EventKind::ContainerLogIncomplete(id), 2).map(drop)
            })
        };
        // Transient ENOSPC: not persisted, slot must not be released.
        let good = j.replace_file_for_test(
            std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        );
        assert!(!attempt(&mut j));
        assert!(!may_release_slot(true, false));
        assert_eq!(tracked(&j), Some(false));
        assert_eq!(j.write_errors(), 1);
        // The journal recovers: the retry persists it and the gate opens.
        drop(j.replace_file_for_test(good));
        assert!(attempt(&mut j));
        assert!(may_release_slot(true, true));
        assert_eq!(tracked(&j), Some(true));
        // Idempotent: nothing more is appended once durable.
        let head = j.head_seq();
        assert!(attempt(&mut j));
        assert_eq!(j.head_seq(), head);
        drop(j);
        let (j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!(tracked(&j), Some(true), "durable across reopen");
        assert!(persist_log_incomplete_step(None, || Err(io::Error::other(
            "no record"
        ))));
        assert!(may_release_slot(false, false));
        drop(std::fs::remove_dir_all(&dir));
    }

    /// R4: an *adopted, still running* container whose log cannot be opened is
    /// `log_incomplete` at once (anchor told via a sticky `LogError`); when the
    /// immediate journal append fails, the periodic retry persists the flag while the
    /// container keeps running — rate-limited (no spin), not waiting for exit/EOF.
    #[test]
    fn adopted_running_log_incomplete_retried_while_running() {
        use std::os::unix::process::ExitStatusExt;
        let (mut rt, peer, dir) = crate::rt::testkit::rt("adoptlog");
        let pod = PodUid::new("p1").unwrap();
        let id = ContainerId::new("c1").unwrap();
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = i32::try_from(child.id()).unwrap();
        let spec = ContainerSpec {
            id: Some(id),
            pod_uid: Some(pod.clone()),
            argv: vec!["/bin/sleep".into()],
            // Outside `--log-root`: `CriLog::open` refuses it at adoption.
            log_path: dir.join("elsewhere").join("c1.log").display().to_string(),
            ..ContainerSpec::default()
        };
        for ev in [
            EventKind::SandboxCreated(Box::new(crate::api::SandboxSpec {
                pod_uid: pod,
                name: "n".into(),
                namespace: "ns".into(),
                hostname: "h".into(),
                share_pid: false,
                host_network: false,
                host_pid: false,
                host_ipc: false,
                user_ns: None,
            })),
            EventKind::ContainerCreated(Box::new(spec)),
            EventKind::ContainerStarted { id, pid },
        ] {
            rt.append(ev).unwrap();
        }
        let pidfd = rustix::process::pidfd_open(
            rustix::process::Pid::from_child(&child),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        let out = OwnedFd::from(child.stdout.take().unwrap());
        let err = OwnedFd::from(child.stderr.take().unwrap());
        let tracked = |rt: &Rt| {
            rt.journal
                .state()
                .containers
                .get(&id)
                .map(|c| c.log_incomplete)
        };
        // Transient journal failure (`ENOSPC`) during adoption.
        let good = rt.journal.replace_file_for_test(
            std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        );
        let i = rt
            .adopt(id, pid, [pidfd, out, err], None, None, false, true)
            .unwrap();
        let l = rt.live(&id).unwrap();
        assert!(l.log_incomplete() && l.needs_log_persist());
        assert_eq!(l.phase, Phase::Running);
        assert_eq!(tracked(&rt), Some(false));
        // The anchor got the sticky `LogError` for exactly this incarnation.
        let (m, _) = wire::recv(&peer).unwrap().unwrap();
        assert_eq!((m.op, m.id, m.pid), (Op::LogError, id, pid));
        // Journal healthy again, but the retry is rate-limited: no immediate re-append,
        // and the event loop's timeout wakes it within `BUSY_RETRY` (never zero-spin).
        drop(rt.journal.replace_file_for_test(good));
        rt.tick();
        assert_eq!(tracked(&rt), Some(false), "retry must be rate-limited");
        let t = rt.timeout().unwrap();
        assert!(!t.is_zero() && t <= rt::BUSY_RETRY, "{t:?}");
        // Retry due: persisted while the container is still running.
        rt.slots[i].as_mut().unwrap().log_persist_retry_at = Some(Instant::now());
        rt.tick();
        assert_eq!(tracked(&rt), Some(true));
        let l = rt.live(&id).unwrap();
        assert!(l.log_incomplete_persisted && !l.needs_log_persist());
        assert_eq!(
            l.phase,
            Phase::Running,
            "persisted without waiting for exit/EOF"
        );
        assert_eq!(rt.timeout(), None, "nothing time-bound left");
        // No second `LogError` (already sticky in the anchor).
        assert!(wire::recv(&peer).is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock));
        drop(child.kill());
        let st = child.wait().unwrap();
        assert_eq!(st.signal(), Some(9));
        drop(std::fs::remove_dir_all(&dir));
    }

    /// R4: the commit needs the ACK *and* a clean launcher exit; a launcher that
    /// already rolled back (exit != 0 although the ACK enqueued) or hangs fails it.
    #[test]
    fn commit_requires_clean_launcher_exit() {
        use std::os::unix::process::ExitStatusExt;
        let id = ContainerId::new("c1").unwrap();
        for (script, ok) in [("sleep 0.2; exit 0", true), ("sleep 0.2; exit 1", false)] {
            let (ours, theirs) = rustix::net::socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .unwrap();
            let child = Command::new("/bin/sh")
                .args(["-c", script])
                .stdin(Stdio::from(theirs))
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let r = Rt::commit_launcher(ours, child, id, 7);
            assert_eq!(r.is_ok(), ok, "{script}: {r:?}");
        }
        let ok = std::process::ExitStatus::from_raw(0);
        let failed = std::process::ExitStatus::from_raw(1 << 8);
        assert!(launcher_committed(Ok(()), Some(ok)).is_ok());
        assert!(launcher_committed(Ok(()), Some(failed)).is_err());
        let hung = launcher_committed(Ok(()), None).unwrap_err();
        assert_eq!(hung.kind(), io::ErrorKind::TimedOut);
        assert!(launcher_committed(Err(io::Error::other("epipe")), Some(ok)).is_err());
    }

    #[test]
    fn store_answers_match_the_incarnation() {
        let id = ContainerId::new("c1").unwrap();
        let ack = Msg::for_id(Op::StoreAck, id, 42);
        assert!(store_answer_matches(&ack, id, 42));
        assert!(
            !store_answer_matches(&ack, id, 43),
            "late ack of a reused id"
        );
        let other = ContainerId::new("c2").unwrap();
        assert!(!store_answer_matches(&ack, other, 42));
    }

    #[test]
    fn launch_spec_respects_isolation() {
        let spec = ContainerSpec {
            argv: vec!["/bin/sh".into()],
            env: vec!["A=1".into()],
            rootfs: "/r".into(),
            uid: 1000,
            gid: 1000,
            capabilities: 1 << 10,
            memory_max: 8 << 20,
            readonly_rootfs: true,
            ..ContainerSpec::default()
        };
        let id = ContainerId::new("c1").unwrap();
        let full = launch_spec(
            &spec,
            id,
            Isolation::Full,
            Some("/sys/fs/cgroup/x".into()),
            Some("/run/s".into()),
        );
        assert_eq!(
            (
                full.uid,
                full.caps,
                full.rootfs.is_some(),
                full.readonly_rootfs
            ),
            (Some(1000), Some(1 << 10), true, true)
        );
        assert_eq!(full.limits.memory_max, 8 << 20);
        let none = launch_spec(
            &spec,
            id,
            Isolation::None,
            Some("/x".into()),
            Some("/s".into()),
        );
        assert_eq!(
            (none.uid, none.caps, none.rootfs, none.cgroup, none.sandbox),
            (None, None, None, None, None)
        );
        assert!(!none.readonly_rootfs);
        assert_eq!(LaunchSpec::parse(full.to_args()).unwrap(), full);

        // The mount contract survives the argv round trip exactly (and is
        // dropped entirely without full isolation).
        let mut with_mounts = spec;
        with_mounts.mounts = vec![
            crate::api::MountSpec {
                source_root: "/v/pods/u/volumes/kubernetes.io~configmap/cfg".into(),
                sub_path: "Corefile".into(),
                container_path: "/etc/coredns/Corefile".into(),
                read_only: true,
                subpath_symlinks_beneath: true,
                root_identity: Some((2049, 77)),
                host_path: false,
                propagation: Default::default(),
                devices: false,
                source_fd: false,
                non_recursive_read_only: false,
            },
            crate::api::MountSpec {
                source_root: "/v/pods/u/volumes/kubernetes.io~empty-dir/d".into(),
                sub_path: String::new(),
                container_path: "/data".into(),
                read_only: false,
                subpath_symlinks_beneath: false,
                root_identity: None,
                host_path: false,
                propagation: Default::default(),
                devices: false,
                source_fd: false,
                non_recursive_read_only: false,
            },
        ];
        let mut ls = launch_spec(&with_mounts, id, Isolation::Full, None, None);
        ls.volume_root = Some("/v/pods".into());
        assert_eq!(ls.mounts.len(), 2);
        assert_eq!(LaunchSpec::parse(ls.to_args()).unwrap(), ls);
        assert!(
            launch_spec(&with_mounts, id, Isolation::None, None, None)
                .mounts
                .is_empty()
        );
    }

    /// P1-2: a container persisted with full-isolation fields (rootfs,
    /// read-only root, mounts, uid/gid/groups, capability set) is refused —
    /// never silently launched as a host process — when its journal is
    /// reopened under `--isolation none`; it stays `Created`.
    #[test]
    fn full_isolation_container_refused_after_reopen_under_none() {
        use crate::journal::{Journal, JournalLimits};
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("isofull");
        let pod = PodUid::new("p1").unwrap();
        let id = ContainerId::new("c1").unwrap();
        let full = ContainerSpec {
            id: Some(id),
            pod_uid: Some(pod.clone()),
            argv: vec!["/bin/true".into()],
            rootfs: "/run/rk/rootfs/c1/merged".into(),
            readonly_rootfs: true,
            uid: 65534,
            gid: 65534,
            groups: vec![5],
            capabilities: 1 << 10,
            mounts: vec![crate::api::MountSpec {
                source_root: "/v/pods/u/volumes/kubernetes.io~empty-dir/d".into(),
                sub_path: String::new(),
                container_path: "/data".into(),
                read_only: false,
                subpath_symlinks_beneath: false,
                root_identity: Some((1, 2)),
                host_path: false,
                propagation: Default::default(),
                devices: false,
                source_fd: false,
                non_recursive_read_only: false,
            }],
            ..ContainerSpec::default()
        };
        // Written as a `--isolation full` rt would have journaled it.
        for ev in [
            EventKind::SandboxCreated(Box::new(crate::api::SandboxSpec {
                pod_uid: pod,
                name: "n".into(),
                namespace: "ns".into(),
                hostname: "h".into(),
                share_pid: false,
                host_network: false,
                host_pid: false,
                host_ipc: false,
                user_ns: None,
            })),
            EventKind::ContainerCreated(Box::new(full.clone())),
        ] {
            rt.append(ev).unwrap();
        }
        drop(rt);
        // A new rt generation reopens that journal under `--isolation none`.
        let (mut rt, _peer2, dir2) = crate::rt::testkit::rt("isofull-none");
        assert_eq!(rt.cfg.isolation, Isolation::None);
        rt.journal = Journal::open(&dir.join("journal"), JournalLimits::default())
            .unwrap()
            .0;
        let (code, msg) = rt.start_container(id).unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition, "{msg}");
        assert!(
            msg.contains("rootfs") && msg.contains("--isolation full") && msg.contains("none"),
            "{msg}"
        );
        assert!(rt.live(&id).is_none(), "nothing launched");
        assert_eq!(
            rt.journal.state().containers.get(&id).unwrap().state,
            ContainerState::Created
        );
        // Every isolation field on its own is enough to refuse.
        let base = ContainerSpec {
            argv: vec!["/bin/true".into()],
            ..ContainerSpec::default()
        };
        assert!(refuse_weaker_isolation(&base, Isolation::None, "launch").is_ok());
        let one: [fn(&mut ContainerSpec); 7] = [
            |s| s.rootfs = "/r".into(),
            |s| s.readonly_rootfs = true,
            |s| s.mounts.push(crate::api::MountSpec::default()),
            |s| s.uid = 1,
            |s| s.gid = 1,
            |s| s.groups.push(1),
            |s| s.capabilities = 1,
        ];
        for f in one {
            let mut s = base.clone();
            f(&mut s);
            assert!(
                refuse_weaker_isolation(&s, Isolation::None, "launch").is_err(),
                "{s:?}"
            );
            assert!(refuse_weaker_isolation(&s, Isolation::Full, "launch").is_ok());
        }
        assert!(refuse_weaker_isolation(&full, Isolation::Full, "launch").is_ok());
        drop(std::fs::remove_dir_all(&dir));
        drop(std::fs::remove_dir_all(&dir2));
    }

    /// R4 P1-1: journals `spec` in pod `p1` on a fresh `--isolation none` rt,
    /// with `created` written to the isolation ledger first (as the creating
    /// rt's `CreateContainer` does; `None` = a pre-ledger, legacy record), then
    /// reopens that journal + ledger in a NEW rt generation under
    /// `--isolation none`.
    fn reopen_under_none(
        tag: &str,
        spec: &ContainerSpec,
        created: Option<Isolation>,
    ) -> (crate::rt::Rt, Vec<PathBuf>) {
        use crate::journal::{Journal, JournalLimits};
        let (mut rt, _peer, dir) = crate::rt::testkit::rt(tag);
        rt.append(EventKind::SandboxCreated(Box::new(
            crate::api::SandboxSpec {
                pod_uid: spec.pod_uid.clone().unwrap(),
                name: "n".into(),
                namespace: "ns".into(),
                hostname: "h".into(),
                share_pid: false,
                host_network: false,
                host_pid: false,
                host_ipc: false,
                user_ns: None,
            },
        )))
        .unwrap();
        let created_ns = crate::util::now_ns();
        if let Some(iso) = created {
            rt.iso_ledger
                .record(spec.id.unwrap(), created_ns, iso)
                .unwrap();
        }
        rt.append_at(
            EventKind::ContainerCreated(Box::new(spec.clone())),
            created_ns,
        )
        .unwrap();
        drop(rt);
        let (mut rt, _peer2, dir2) = crate::rt::testkit::rt(&format!("{tag}-none"));
        assert_eq!(rt.cfg.isolation, Isolation::None);
        rt.journal = Journal::open(&dir.join("journal"), JournalLimits::default())
            .unwrap()
            .0;
        rt.iso_ledger =
            crate::isoledger::IsolationLedger::load_at(rt.journal.dir_fd(), rt.journal.state())
                .unwrap();
        (rt, vec![dir, dir2])
    }

    /// A spec with no isolation field at all: empty rootfs, uid/gid 0, no
    /// groups, `capabilities = 0` (under `full`: drop EVERY capability).
    fn plain_spec() -> ContainerSpec {
        ContainerSpec {
            id: Some(ContainerId::new("c1").unwrap()),
            pod_uid: Some(PodUid::new("p1").unwrap()),
            argv: vec!["/bin/true".into()],
            ..ContainerSpec::default()
        }
    }

    /// F340-R3-4: a launcher that cannot even be spawned ran nothing: the
    /// container stays `Created` with no exit (the definite never-launched
    /// result), so a later start is accepted (a retryable start failure,
    /// never a consumed attempt).
    #[test]
    fn f340_r3_4_a_launcher_never_spawned_leaves_the_container_created() {
        let spec = plain_spec();
        let id = spec.id.unwrap();
        let (mut rt, dirs) = reopen_under_none("never-spawned", &spec, Some(Isolation::None));
        rt.cfg.launch_bin = dirs[0].join("no-such-launcher");
        for round in 0..2 {
            let (code, msg) = rt.start_container(id).unwrap_err();
            assert_eq!(code, ErrorCode::Internal, "round {round}: {msg}");
            assert!(msg.contains("launch failed"), "round {round}: {msg}");
            let rec = rt.journal.state().containers.get(&id).unwrap();
            assert_eq!(rec.state, ContainerState::Created, "round {round}");
            assert!(rec.exit.is_none(), "round {round}: an exit was synthesized");
            assert!(rt.live(&id).is_none(), "nothing launched");
        }
        drop(rt);
        for d in dirs {
            drop(std::fs::remove_dir_all(d));
        }
    }

    /// R4 P1-1 (a): a plain container (empty rootfs, uid/gid 0, no groups,
    /// `capabilities = 0`) created under `--isolation full` passes every
    /// spec-field check, yet start AND exec are refused once the runtime is
    /// reopened under `--isolation none` (which would run it with full
    /// capabilities and no namespaces); it stays `Created`.
    #[test]
    fn plain_container_created_under_full_refused_under_none() {
        let spec = plain_spec();
        let id = spec.id.unwrap();
        // The spec alone cannot tell: the field check passes under `none`.
        assert!(refuse_weaker_isolation(&spec, Isolation::None, "launch").is_ok());
        let (mut rt, dirs) = reopen_under_none("isoledger-full", &spec, Some(Isolation::Full));
        assert_eq!(rt.ledger_mode(&id), Some(Isolation::Full), "durable");
        let (code, msg) = rt.start_container(id).unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition, "{msg}");
        assert!(
            msg.contains("launch") && msg.contains("created under --isolation full"),
            "{msg}"
        );
        assert!(rt.live(&id).is_none(), "nothing launched");
        assert_eq!(
            rt.journal.state().containers.get(&id).unwrap().state,
            ContainerState::Created
        );
        // The exec path's gate (checked before any launcher argument is built).
        let (code, msg) = rt.refuse_isolation_downgrade(&id, "exec into").unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition);
        assert!(
            msg.contains("exec into") && msg.contains("--isolation full"),
            "{msg}"
        );
        // The same runtime state under `full` is fine.
        rt.cfg.isolation = Isolation::Full;
        rt.refuse_isolation_downgrade(&id, "launch").unwrap();
        rt.refuse_isolation_downgrade(&id, "exec into").unwrap();
        drop(rt);
        for d in dirs {
            drop(std::fs::remove_dir_all(d));
        }
    }

    /// R4 P1-1 (b): a legacy record (journaled before the isolation ledger:
    /// its creating mode is unknown) is refused on start and exec under
    /// `--isolation none` — it must be recreated — while one created under
    /// `none` itself still starts there.
    #[test]
    fn legacy_unknown_isolation_refused_under_none() {
        let spec = plain_spec();
        let id = spec.id.unwrap();
        let (mut rt, dirs) = reopen_under_none("isoledger-legacy", &spec, None);
        assert_eq!(rt.ledger_mode(&id), None, "unknown");
        let (code, msg) = rt.start_container(id).unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition, "{msg}");
        assert!(msg.contains("unknown") && msg.contains("recreate"), "{msg}");
        assert!(rt.live(&id).is_none(), "nothing launched");
        assert!(rt.refuse_isolation_downgrade(&id, "exec into").is_err());
        rt.cfg.isolation = Isolation::Full;
        rt.refuse_isolation_downgrade(&id, "launch").unwrap();
        drop(rt);
        // Created under `none`: the ledger gate passes under `none`.
        let (rt, more) = reopen_under_none("isoledger-none", &spec, Some(Isolation::None));
        rt.refuse_isolation_downgrade(&id, "launch").unwrap();
        rt.refuse_isolation_downgrade(&id, "exec into").unwrap();
        drop(rt);
        for d in dirs.into_iter().chain(more) {
            drop(std::fs::remove_dir_all(d));
        }
    }

    /// R5 P1-4: a container created under `--isolation none` and started
    /// under `--isolation full` has its ledger entry raised to `full`
    /// BEFORE anything is launched, so a later `--isolation none` runtime
    /// (which would adopt the running container) refuses to exec into it.
    #[test]
    fn start_under_full_raises_ledger_before_launch() {
        let spec = plain_spec();
        let id = spec.id.unwrap();
        let (mut rt, dirs) = reopen_under_none("isoledger-raise", &spec, Some(Isolation::None));
        assert_eq!(rt.ledger_mode(&id), Some(Isolation::None));
        rt.refuse_isolation_downgrade(&id, "exec into").unwrap();
        // Start under `full`. Retain the pod's sandbox directory so the
        // full-isolation sandbox-handle gate passes and make every launch
        // step after the ledger write fail (`--cgroup-parent` is a regular
        // file), so nothing runs.
        rt.cfg.isolation = Isolation::Full;
        let pod = spec.pod_uid.as_ref().unwrap();
        let sb_dir = rt.sandbox_path(pod).unwrap();
        std::fs::create_dir_all(&sb_dir).unwrap();
        let sb_fd = rustix::fs::open(
            &sb_dir,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        rt.sandbox_dirs.insert(pod.clone(), sb_fd);
        std::fs::write(&rt.cfg.cgroup_parent, b"not a directory").unwrap();
        let res = rt.start_container(id);
        assert!(res.is_err(), "launch must fail in this fixture: {res:?}");
        assert!(rt.live(&id).is_none(), "nothing launched");
        assert_eq!(rt.ledger_mode(&id), Some(Isolation::Full), "raised first");
        // Reopen the same journal + ledger under `--isolation none`.
        let jdir = dirs.first().unwrap().join("journal");
        drop(rt);
        let (mut rt, _peer, more) = crate::rt::testkit::rt("isoledger-raise-none");
        assert_eq!(rt.cfg.isolation, Isolation::None);
        rt.journal = crate::journal::Journal::open(&jdir, crate::journal::JournalLimits::default())
            .unwrap()
            .0;
        rt.iso_ledger =
            crate::isoledger::IsolationLedger::load_at(rt.journal.dir_fd(), rt.journal.state())
                .unwrap();
        assert_eq!(rt.ledger_mode(&id), Some(Isolation::Full), "durable");
        let (code, msg) = rt.refuse_isolation_downgrade(&id, "exec into").unwrap_err();
        assert_eq!(code, ErrorCode::FailedPrecondition);
        assert!(
            msg.contains("exec into") && msg.contains("--isolation full"),
            "{msg}"
        );
        // `none` start never raises (or lowers) the entry.
        rt.persist_active_isolation(&id).unwrap();
        assert_eq!(rt.ledger_mode(&id), Some(Isolation::Full));
        drop(rt);
        for d in dirs.into_iter().chain([more]) {
            drop(std::fs::remove_dir_all(d));
        }
    }

    /// P1-7: a launcher's structured setup error is surfaced verbatim; only
    /// a bare EOF / foreign record is "exited without handoff".
    #[test]
    fn launcher_setup_errors_are_surfaced() {
        let id = ContainerId::new("c1").unwrap();
        let rep = launch::LauncherRecord::Error(
            "container setup failed: open mount source: ELOOP (RESOLVE_NO_SYMLINKS)".into(),
        );
        let e = launched_or_error(Ok(Some(rep)), id)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("launcher setup failed") && e.contains("RESOLVE_NO_SYMLINKS"),
            "{e}"
        );
        let e = launched_or_error(Ok(None), id).unwrap_err().to_string();
        assert!(e.contains("without handoff"), "{e}");
        let other = ContainerId::new("c2").unwrap();
        let rec =
            launch::LauncherRecord::Msg(Msg::for_id(Op::Launched, other, 1), wire::Fds::default());
        assert!(launched_or_error(Ok(Some(rec)), id).is_err());
        let rec =
            launch::LauncherRecord::Msg(Msg::for_id(Op::Launched, id, 1), wire::Fds::default());
        assert_eq!(launched_or_error(Ok(Some(rec)), id).unwrap().0.pid, 1);
    }

    /// R7 finding 4 (P1): `Live::logs_drained()` stays `false` after `Phase::Done`
    /// (`ContainerExited` journaled) while either stdout/stderr pipe is still open, and
    /// becomes `true` only once both pipes reach EOF.
    #[test]
    fn logs_drained_requires_phase_done_and_both_pipes_at_eof() {
        let (r0, _w0) = rustix::pipe::pipe().unwrap();
        let (r1, _w1) = rustix::pipe::pipe().unwrap();
        let (pid_r, _pid_w) = rustix::pipe::pipe().unwrap();
        let mut live = Live {
            id: ContainerId::new("c1").unwrap(),
            pod: Some(PodUid::new("p1").unwrap()),
            pid: 1,
            pidfd: pid_r,
            streams: [Some(r0), Some(r1)],
            splitters: [LineSplitter::default(), LineSplitter::default()],
            stdin: None,
            stdin_once: false,
            stdin_allowed: false,
            anchor_stdin: false,
            tty: false,
            log: None,
            attach: Vec::new(),
            leaf: None,
            alt_leaf: None,
            leaf_cleanup_pending: false,
            phase: Phase::Running,
            anchor_status: None,
            stop_deadline: None,
            oom_kills: 0,
            stop_oom_base: None,
            stop_signal: None,
            log_errors: 0,
            log_error_reported: false,
            prior_log_error: false,
            log_incomplete_persisted: false,
            log_persist_retry_at: None,
            exit_append_failed: false,
            recovered: false,
        };
        assert!(!live.logs_drained(), "running container is not drained");
        live.phase = Phase::Done;
        assert!(
            !live.logs_drained(),
            "exited container with open stdout/stderr is NOT drained yet"
        );
        live.streams[0] = None;
        assert!(
            !live.logs_drained(),
            "exited container with open stderr is NOT drained yet"
        );
        live.streams[1] = None;
        assert!(
            live.logs_drained(),
            "exited container with both pipes at EOF IS drained"
        );
    }

    /// Astra R1 P1-6 / P2-8: upstream PID-mode precedence — the sandbox's
    /// `POD` (`share_pid`) / `NODE` (`host_pid`) always win over an ephemeral
    /// `--target`, `TARGET` only from a `CONTAINER`-mode sandbox under full
    /// isolation, and `share_pid` never degrades to the host PID namespace.
    #[test]
    fn effective_pid_mode_precedence_and_fail_closed() {
        let sb = |share_pid: bool, host_pid: bool| crate::api::SandboxSpec {
            pod_uid: PodUid::new("p").unwrap(),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid,
            host_network: false,
            host_pid,
            host_ipc: false,
            user_ns: None,
        };
        for target in [false, true] {
            assert_eq!(
                effective_pid_mode(true, true, &sb(true, false), target),
                Ok(PidMode::Pod),
                "POD wins over --target={target}"
            );
            assert_eq!(
                effective_pid_mode(true, true, &sb(false, true), target),
                Ok(PidMode::Node),
                "NODE wins over --target={target}"
            );
            assert_eq!(
                effective_pid_mode(false, false, &sb(false, true), target),
                Ok(PidMode::Node)
            );
            // `--isolation none` (or no sandbox dir): refused, never host.
            let e = effective_pid_mode(false, true, &sb(true, false), target).unwrap_err();
            assert!(e.contains("--isolation full"), "{e}");
            assert!(effective_pid_mode(true, false, &sb(true, false), target).is_err());
            assert!(effective_pid_mode(true, true, &sb(true, true), target).is_err());
        }
        assert_eq!(
            effective_pid_mode(true, true, &sb(false, false), true),
            Ok(PidMode::Target)
        );
        assert_eq!(
            effective_pid_mode(true, true, &sb(false, false), false),
            Ok(PidMode::Container)
        );
        assert_eq!(
            effective_pid_mode(false, true, &sb(false, false), true),
            Ok(PidMode::Container),
            "no --target handoff without full isolation (unchanged)"
        );
        // The start path launches with exactly that mode (searched in the
        // non-test source only).
        let src = include_str!("supervise.rs");
        let src = src.split("#[cfg(test)]").next().unwrap();
        for needle in [
            "ls.pid_target = pid_mode == PidMode::Target;",
            "ls.share_pid = pid_mode == PidMode::Pod;",
            "ls.host_pid = pid_mode == PidMode::Node;",
            "spec.pid_target.filter(|_| pid_mode == PidMode::Target)",
        ] {
            assert!(src.contains(needle), "{needle}");
        }
    }

    /// Astra R3 P1-3 / P1-4: under `--isolation none` an existing leaf of
    /// a container launched under `full` is still resolved; a parked
    /// populated leaf (recovered container, no live slot) keeps that
    /// container stopping and its pod running until it is empty.
    #[test]
    fn recovered_leaf_resolved_under_none_and_gates_stop() {
        let (mut rt, _peer, dir) = crate::rt::testkit::rt("recleaf");
        let pod = PodUid::new("rp").unwrap();
        let id = ContainerId::new("rc").unwrap();
        assert_eq!(rt.cfg.isolation, Isolation::None);
        assert_eq!(rt.existing_leaf_for(&pod, &id), None, "no leaf on disk");
        let leaf = crate::ids::container_leaf(&rt.cfg.cgroup_parent, &pod, &id).unwrap();
        std::fs::create_dir_all(&leaf).unwrap();
        assert_eq!(
            rt.existing_leaf_for(&pod, &id).as_deref(),
            Some(leaf.as_path())
        );

        std::fs::write(leaf.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        rt.busy_leaves.insert(id, leaf.clone());
        assert!(rt.leaf_still_populated(&id));
        assert!(rt.pod_has_running(&pod));
        assert!(!rt.pod_has_running(&PodUid::new("other").unwrap()));
        std::fs::write(leaf.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        assert!(!rt.leaf_still_populated(&id));
        assert!(!rt.pod_has_running(&pod));
        // Astra R4 P1-4: a leaf that cannot be inspected (`EACCES`) is still
        // tracked under `none` — only `ENOENT` means absent. (Root bypasses
        // the permission bits: that case is skipped there.)
        if !rustix::process::geteuid().is_root() {
            use std::os::unix::fs::PermissionsExt as _;
            let pod_dir = leaf.parent().unwrap().to_path_buf();
            std::fs::set_permissions(&pod_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
            assert_eq!(
                rt.existing_leaf_for(&pod, &id).as_deref(),
                Some(leaf.as_path()),
                "unverifiable leaf stays tracked"
            );
            std::fs::set_permissions(&pod_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::remove_dir_all(&leaf).unwrap();
        assert_eq!(rt.existing_leaf_for(&pod, &id), None, "ENOENT: absent");
        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Astra R1 P1-1: every path that marks an entrypoint exit `Done`
    /// (`try_resolve`, and `mark_exit_done` for exits journaled before an rt
    /// restart) `cgroup.kill`s that container's own leaf; a leaf that is
    /// gone / absent is a no-op.
    #[test]
    fn entrypoint_exit_kills_its_leaf_leftovers() {
        assert_eq!(kill_leaf_leftovers(None), ("none", false));
        let dir = tmpdir("leftovers");
        let gone = dir.join("ctr-x");
        assert_eq!(kill_leaf_leftovers(Some(&gone)), ("gone", false));
        // Astra R2 P1-7: a leaf that is still populated after `cgroup.kill`
        // (a plain directory with regular files stands in for one) stays
        // pending — retried, never treated as done — until it is empty.
        let stuck = dir.join("ctr-stuck");
        std::fs::create_dir_all(&stuck).unwrap();
        std::fs::write(stuck.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        assert_eq!(
            kill_leaf_leftovers(Some(&stuck)),
            ("error", true),
            "no cgroup.kill"
        );
        std::fs::write(stuck.join("cgroup.kill"), "").unwrap();
        assert_eq!(kill_leaf_leftovers(Some(&stuck)), ("killing", true));
        std::fs::write(stuck.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        assert_eq!(kill_leaf_leftovers(Some(&stuck)), ("killed", false));
        let src = include_str!("supervise.rs");
        for f in [
            "pub(crate) fn try_resolve(",
            "pub(crate) fn mark_exit_done(",
        ] {
            let start = src.find(f).unwrap();
            let body = src.get(start..).unwrap();
            let body = body.get(..body.find("\n    }\n").unwrap()).unwrap();
            let done = body.find("l.phase = Phase::Done;").expect(f);
            let kill = body
                .find("kill_leaf_leftovers(l.leaf.as_deref())")
                .expect("kills leftovers");
            assert!(done < kill, "{f}: leftovers killed once Done");
            assert!(body.contains("l.leaf_cleanup_pending = pending;"), "{f}");
            // Astra R6 P1-2: the other candidate leaf is drained too.
            assert!(
                body.contains("let pending = pending || alt_pending;"),
                "{f}"
            );
        }
        // Astra R2 P1-7: the pending cleanup gates StopContainer, the pod's
        // "running" view and finalization, and is retried every tick.
        let src = src.split("#[cfg(test)]").next().unwrap();
        for needle in [
            ".is_none_or(|l| l.phase == Phase::Done && !l.leaf_cleanup_pending)",
            "(l.phase != Phase::Done || l.leaf_cleanup_pending)",
            "&& !l.leaf_cleanup_pending\n                && l.streams.iter().all(Option::is_none)",
        ] {
            assert!(src.contains(needle), "{needle}");
        }
        let rt_src = include_str!("rt.rs");
        assert!(rt_src.contains("self.retry_leaf_cleanup(i);"));
    }

    #[test]
    fn pipe_ready_grows_buf_lazily_and_finalize_releases_when_empty() {
        let (mut rt, _anchor_peer, dir) = rt::testkit::rt("pipe-lazy");
        assert_eq!(rt.buf.capacity(), 0);
        assert_eq!(rt.logbuf.capacity(), 0);

        let pod = PodUid::new("pod-lazy").unwrap();
        let id = ContainerId::new("c-lazy").unwrap();
        let log_path = dir.join("logs").join("pod-lazy").join("c-lazy.log");
        let spec = ContainerSpec {
            id: Some(id),
            pod_uid: Some(pod),
            name: "app".into(),
            argv: vec!["/bin/true".into()],
            log_path: log_path.to_string_lossy().into_owned(),
            ..ContainerSpec::default()
        };
        rt.append(EventKind::ContainerCreated(Box::new(spec)))
            .unwrap();
        rt.append(EventKind::ContainerStarted { id, pid: 100 })
            .unwrap();

        let (out_r, out_w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let (err_r, err_w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let pidfd = rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        let slot_idx = rt
            .adopt(id, 100, [pidfd, out_r, err_r], None, None, false, false)
            .unwrap();
        // Adoption alone does not allocate `buf` or `logbuf`.
        assert_eq!(rt.buf.capacity(), 0);
        assert_eq!(rt.logbuf.capacity(), 0);

        // First pipe read grows `buf` lazily to PIPE_READ_LEN and writes the CRI log line.
        assert_eq!(rustix::io::write(&out_w, b"hello lazy\n").unwrap(), 11);
        rt.pipe_ready(slot_idx, 0);
        assert!(rt.buf.len() >= PIPE_READ_LEN);
        assert!(rt.logbuf.capacity() > 0);
        let written = std::fs::read_to_string(&log_path).unwrap();
        assert!(written.contains("stdout F hello lazy\n"), "{written:?}");

        // Close both pipes and finalize the sole container -> buffers & slot vecs are released.
        drop((out_w, err_w));
        rt.pipe_ready(slot_idx, 0);
        rt.pipe_ready(slot_idx, 1);
        rt.mark_exit_done(slot_idx);
        rt.maybe_finalize(slot_idx);
        assert!(rt.slots.is_empty());
        assert_eq!(rt.slots.capacity(), 0);
        assert_eq!(rt.slot_gen.capacity(), 0);
        assert_eq!(rt.logbuf.capacity(), 0);
        assert_eq!(rt.buf.capacity(), 0);
        drop(rt);
        drop(std::fs::remove_dir_all(&dir));
    }
}
