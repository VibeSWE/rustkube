//! The anchor event loop: subreaper, fd store, rt supervisor.
//!
//! Single thread, zero async, zero steady-state heap allocation (the slot and watch
//! tables grow lazily up to their configured bounds and reuse indices in place; the
//! epoll event array lives on the stack).
//!
//! ## Control-socket contract (never blocks the loop)
//!
//! * **Authentication:** every accepted peer is checked with `SO_PEERCRED`
//!   ([`crate::table::authorize`]): uid == anchor uid **and** pid == the rt this anchor
//!   spawned. Anything else is closed; the live rt connection is untouched.
//! * **Non-blocking I/O:** a full send buffer on an unsolicited/ack record (`Reaped`,
//!   `StoreAck`, `StoreRejected`, `SyncAck`) drops the stalled client (rt sees EOF,
//!   exits, is respawned; `Hello` re-drives replay). Replay is resumable: `Entry`/`End`
//!   stop at `EAGAIN` and continue on `EPOLLOUT`.
//! * **Reaping never waits on rt:** [`Anchor::sweep`] runs first on every wakeup.
//! * **`Store` is transactional:** a slot exists only once its `StoreAck` was sent. On
//!   a failed ack send the new slot is evicted (fds closed) and a replaced same-id slot
//!   restored *before* the client is dropped.
//! * **Early-reaped payloads:** a payload reaped before its `Store` gets its raw status
//!   in `StoreAck.status`, but only after [`verify_early_reaped`] proves its pidfd is
//!   exited **and** `waitid(P_PIDFD, WNOWAIT)` says `ECHILD` (never a recycled pid).
//!   The early-ring entry is consumed only once the slot is inserted **and** its
//!   `StoreAck` was sent; a `TableFull` or failed ack leaves it for the retry.
//! * **Incarnations:** `Remove`/`LogError` must match `(id, pid)`, and reaping only
//!   matches unreaped slots ([`FdTable::find_pid`]), so a draining slot can never be
//!   confused with a newer container reusing its id or its recycled pid.
//! * **rt lifecycle:** client EOF is *not* rt death (an `execve` upgrade of rt keeps its
//!   pid and simply reconnects + `Hello`s); only rt's pidfd firing is. Respawn uses
//!   [`crate::table::Backoff`].

use std::ffi::OsString;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::event::epoll;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use rustix::process::{Pid, PidfdFlags, WaitId, WaitIdOptions, WaitOptions};

use crate::emit;
use crate::table::{Backoff, FdTable, Slot, TableFull, authorize, decode_slot_tag, slot_tag};
use crate::trim::TrimSchedule;
use crate::wire::{self, Msg, Op};

/// Anchor configuration (parsed once at startup).
#[derive(Clone, Debug)]
pub struct AnchorConfig {
    /// Abstract `AF_UNIX` name rt connects to.
    pub socket_name: String,
    /// rt program + args (respawned verbatim).
    pub rt_argv: Vec<OsString>,
    /// First respawn delay (doubles per consecutive crash).
    pub respawn_base: Duration,
    /// Respawn delay cap.
    pub respawn_max: Duration,
    /// Fixed slot-table capacity.
    pub max_slots: usize,
    /// Test knob: `SO_SNDBUF` for accepted rt connections (tiny values force the
    /// drop-stalled-client and resumable-replay paths).
    pub client_sndbuf: Option<usize>,
    /// Releases this process's clean executable pages on the
    /// [`crate::trim::TrimSchedule`] cadence (F-096); `None` never releases.
    pub idle_trim: Option<crate::trim::ReleaseFn>,
}

impl AnchorConfig {
    /// Up-front validation.
    ///
    /// # Errors
    /// Human-readable reason.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_slots == 0 || self.max_slots > MAX_SLOTS_LIMIT {
            return Err(format!("--max-slots must be in 1..={MAX_SLOTS_LIMIT}"));
        }
        if self.socket_name.is_empty() || self.rt_argv.is_empty() {
            return Err("socket name and rt argv are required".into());
        }
        Ok(())
    }
}

/// Hard cap on `--max-slots` (up to 4 fds per slot must fit the raised `RLIMIT_NOFILE`).
pub const MAX_SLOTS_LIMIT: usize = 16_384;
/// Capacity of the `Watch` table (exec sessions awaiting prompt reaping).
pub const MAX_WATCHES: usize = 64;
/// An rt generation that ran this long resets the respawn backoff.
pub const RT_STABLE_AFTER: Duration = Duration::from_secs(30);

const TAG_LISTENER: u64 = 0;
const TAG_CLIENT: u64 = 1;
const TAG_RT: u64 = 2;
/// Watch tags: `TAG_WATCH_BIT | index` (bit 63 clear, so never a slot tag).
const TAG_WATCH_BIT: u64 = 1 << 62;
/// Safety-net sweep for orphans that are not pidfd-tracked (e.g. a container's
/// grandchildren reparented after its pid-namespace init died). 0.2 wakeups/s idle.
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);
/// Re-sweep cadence while a parked payload has exited but is not yet ours to reap: its
/// launcher keeps it as a zombie child until rt's commit ACK, so the slot pidfd fires
/// *before* the payload is reparented here, and the reparent itself raises no pidfd
/// event. Without this the `Reaped` would wait for [`SWEEP_INTERVAL`].
const REPARENT_POLL: Duration = Duration::from_millis(5);
/// Fast re-sweeps for one slot stop after this (longer than the launcher's 60 s commit
/// timeout, after which it reaps an uncommitted payload itself); [`SWEEP_INTERVAL`]
/// still covers anything left.
const REPARENT_WINDOW: Duration = Duration::from_secs(90);
/// Statuses of children reaped before rt `Store`d them (tiny ring, by pid).
const EARLY_RING: usize = 16;
/// Max records read from the client per wakeup (fairness vs. reaping).
const CLIENT_BURST: usize = 64;

struct RtProc {
    pid: i32,
    pidfd: OwnedFd,
    started: Instant,
}

#[derive(Clone, Copy, Debug)]
struct Replay {
    next: usize,
    sent: u32,
}

struct Client {
    fd: OwnedFd,
    replay: Option<Replay>,
    want_out: bool,
}

/// Anchor state (exposed to the crate's unit tests through [`Anchor::for_tests`]).
pub struct Anchor {
    cfg: AnchorConfig,
    epoll: OwnedFd,
    listener: OwnedFd,
    client: Option<Client>,
    rt: Option<RtProc>,
    generation: u32,
    respawn_at: Option<Instant>,
    backoff: Backoff,
    table: FdTable,
    watches: Vec<Option<OwnedFd>>,
    early: [Option<(i32, i32)>; EARLY_RING],
    early_next: usize,
    orphans_reaped: u64,
    my_uid: u32,
    /// `(index, epoch, since)` of slots whose pidfd fired before the payload was
    /// reparented to us (see [`REPARENT_POLL`]). At most one entry per slot.
    reparent: Vec<(usize, u32, Instant)>,
    /// When [`AnchorConfig::idle_trim`] runs next.
    trim: TrimSchedule,
}

/// Raises `RLIMIT_NOFILE` soft to hard (up to 4 fds per container slot). Best effort.
pub fn raise_nofile_limit() -> Option<u64> {
    use rustix::process::{Resource, getrlimit, setrlimit};
    let lim = getrlimit(Resource::Nofile);
    let new = rustix::process::Rlimit {
        current: lim.maximum,
        maximum: lim.maximum,
    };
    setrlimit(Resource::Nofile, new).ok()?;
    lim.maximum
}

/// Runs the anchor until a fatal error.
///
/// # Errors
/// Setup failures (subreaper, socket bind, epoll) or fatal epoll errors.
pub fn run(cfg: AnchorConfig) -> io::Result<()> {
    cfg.validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    crate::log::nonblocking_stdout();
    let me = rustix::process::getpid();
    rustix::process::set_child_subreaper(Some(me))?;
    let nofile = raise_nofile_limit();
    let listener = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    rustix::net::bind(
        &listener,
        &SocketAddrUnix::new_abstract_name(cfg.socket_name.as_bytes())?,
    )?;
    rustix::net::listen(&listener, 8)?;
    emit!(
        "RK anchor start pid={} subreaper=1 socket=@{} max_slots={} nofile={} proto=v{}",
        me.as_raw_nonzero(),
        cfg.socket_name,
        cfg.max_slots,
        nofile.unwrap_or(0),
        wire::VERSION
    );
    let mut a = Anchor::new(cfg, listener)?;
    if let Err(e) = a.spawn_rt() {
        emit!("RK anchor rt_spawn_failed err={e}");
        a.schedule_respawn(None);
    }
    a.event_loop()
}

impl Anchor {
    fn new(cfg: AnchorConfig, listener: OwnedFd) -> io::Result<Self> {
        let ep = epoll::create(epoll::CreateFlags::CLOEXEC)?;
        epoll::add(
            &ep,
            &listener,
            epoll::EventData::new_u64(TAG_LISTENER),
            epoll::EventFlags::IN,
        )?;
        let table = FdTable::with_capacity(cfg.max_slots);
        let backoff = Backoff::new(cfg.respawn_base, cfg.respawn_max, RT_STABLE_AFTER);
        Ok(Self {
            cfg,
            epoll: ep,
            listener,
            client: None,
            rt: None,
            generation: 0,
            respawn_at: None,
            backoff,
            table,
            watches: Vec::new(),
            early: [None; EARLY_RING],
            early_next: 0,
            orphans_reaped: 0,
            my_uid: rustix::process::getuid().as_raw(),
            reparent: Vec::new(),
            trim: TrimSchedule::new(Instant::now()),
        })
    }

    fn event_loop(&mut self) -> io::Result<()> {
        let mut events = [MaybeUninit::<epoll::Event>::uninit(); 64];
        loop {
            let base = if self.reparent.is_empty() {
                SWEEP_INTERVAL
            } else {
                REPARENT_POLL
            };
            let timeout = self.respawn_at.map_or(base, |t| {
                t.saturating_duration_since(Instant::now()).min(base)
            });
            let ts =
                rustix::event::Timespec::try_from(timeout).unwrap_or(rustix::event::Timespec {
                    tv_sec: 5,
                    tv_nsec: 0,
                });
            let ready = match epoll::wait(&self.epoll, &mut events, Some(&ts)) {
                Ok((ready, _)) => &*ready,
                Err(rustix::io::Errno::INTR) => &[],
                Err(e) => return Err(e.into()),
            };
            // Reap first: every wakeup (pidfd readiness or timeout) sweeps zombies.
            self.sweep();
            for ev in ready {
                self.dispatch(ev.data.u64(), ev.flags);
            }
            self.prune_reparent();
            if self.respawn_at.is_some_and(|t| Instant::now() >= t) {
                self.respawn_at = None;
                if let Err(e) = self.spawn_rt() {
                    emit!("RK anchor rt_spawn_failed err={e}");
                    self.schedule_respawn(None);
                }
            }
            // No extra wakeup: the loop wakes at least every `SWEEP_INTERVAL`.
            if let Some(release) = self.cfg.idle_trim {
                if self.trim.due(Instant::now()) {
                    release();
                }
            }
        }
    }

    fn dispatch(&mut self, tag: u64, flags: epoll::EventFlags) {
        match tag {
            TAG_LISTENER => self.accept(),
            TAG_CLIENT => self.client_ready(flags),
            TAG_RT => {} // reaped by sweep()
            t if t & (1 << 63) != 0 => {
                // Slot pidfd fired: sweep() reaped it (or, if its launcher still holds
                // the zombie, re-sweeps shortly); stop polling either way (level-
                // triggered: it would spin). The epoch guards against a same-batch
                // `Remove` + `Store` reusing index i.
                if let Some((i, epoch)) = decode_slot_tag(t) {
                    if self.table.epoch(i) == Some(epoch) {
                        self.unpoll(i);
                        self.await_reparent(i, epoch);
                    }
                }
            }
            t if t & TAG_WATCH_BIT != 0 => {
                let i = usize::try_from(t & !TAG_WATCH_BIT).unwrap_or(usize::MAX);
                if let Some(fd) = self.watches.get_mut(i).and_then(Option::take) {
                    epoll::delete(&self.epoll, &fd).ok();
                }
            }
            _ => {}
        }
    }

    /// Spawns rt and registers its pidfd. Atomic: if `pidfd_open` or `epoll::add`
    /// fails, the just-spawned rt is `SIGKILL`ed and reaped before returning.
    fn spawn_rt(&mut self) -> io::Result<()> {
        self.generation += 1;
        let (prog, args) = self
            .cfg
            .rt_argv
            .split_first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty rt argv"))?;
        let mut child = Command::new(prog)
            .args(args)
            .env("RK_RT_GENERATION", self.generation.to_string())
            .stdin(Stdio::null())
            .spawn()?;
        let pid = Pid::from_child(&child);
        let pidfd = match rustix::process::pidfd_open(pid, PidfdFlags::empty()) {
            Ok(fd) => fd,
            Err(e) => return Err(kill_and_reap(&mut child, e.into())),
        };
        if let Err(e) = epoll::add(
            &self.epoll,
            &pidfd,
            epoll::EventData::new_u64(TAG_RT),
            epoll::EventFlags::IN,
        ) {
            return Err(kill_and_reap(&mut child, e.into()));
        }
        drop(child); // never wait() through std: sweep() reaps via waitpid(-1)
        emit!(
            "RK anchor rt_spawn gen={} pid={}",
            self.generation,
            pid.as_raw_nonzero()
        );
        self.rt = Some(RtProc {
            pid: pid.as_raw_nonzero().get(),
            pidfd,
            started: Instant::now(),
        });
        Ok(())
    }

    fn schedule_respawn(&mut self, uptime: Option<Duration>) -> Duration {
        let delay = match uptime {
            Some(u) => self.backoff.on_exit(u),
            None => self.backoff.on_spawn_failure(),
        };
        self.respawn_at = Some(Instant::now() + delay);
        delay
    }

    /// `waitpid(-1, WNOHANG)` until no zombie is left.
    fn sweep(&mut self) {
        loop {
            match rustix::process::wait(WaitOptions::NOHANG) {
                Ok(Some((pid, st))) => self.reaped(pid.as_raw_nonzero().get(), st.as_raw()),
                Err(rustix::io::Errno::INTR) => {}
                Ok(None) | Err(_) => return,
            }
        }
    }

    fn reaped(&mut self, pid: i32, raw: i32) {
        if self.rt.as_ref().is_some_and(|rt| rt.pid == pid) {
            let uptime = self.rt.take().map(|rt| {
                epoll::delete(&self.epoll, &rt.pidfd).ok();
                rt.started.elapsed()
            });
            self.drop_client("rt_exited");
            let delay = self.schedule_respawn(uptime);
            emit!(
                "RK anchor rt_exit gen={} pid={pid} status={raw:#x} uptime_ms={} respawn_in_ms={}",
                self.generation,
                uptime.unwrap_or_default().as_millis(),
                delay.as_millis()
            );
            return;
        }
        if let Some(i) = self.table.find_pid(pid) {
            self.unpoll(i);
            if let Some(slot) = self.table.get_mut(i) {
                slot.status = Some(raw);
                let note = Msg {
                    status: Some(raw),
                    ..Msg::for_id(Op::Reaped, slot.id, pid)
                };
                emit!("RK anchor reaped id={} pid={pid} status={raw:#x}", slot.id);
                self.send_or_drop(&note);
            }
            return;
        }
        // Reaped before rt parked it, an exec session, or an orphaned grandchild.
        if let Some(e) = self.early.get_mut(self.early_next) {
            *e = Some((pid, raw));
        }
        self.early_next = (self.early_next + 1) % EARLY_RING;
        self.orphans_reaped += 1;
    }

    /// Finds (without consuming) the newest early-ring status for `pid`, but only if
    /// `pidfd` provably refers to a process this anchor already reaped. Returns
    /// `(ring index, raw status)`; a provably stale entry is discarded.
    fn peek_early(&mut self, pid: i32, pidfd: BorrowedFd<'_>) -> Option<(usize, i32)> {
        if pid == 0 {
            return None;
        }
        let newest_first =
            (0..EARLY_RING).map(|k| (self.early_next + EARLY_RING - 1 - k) % EARLY_RING);
        let (k, raw) = newest_first
            .filter_map(|k| match self.early.get(k).copied().flatten() {
                Some((p, raw)) if p == pid => Some((k, raw)),
                _ => None,
            })
            .next()?;
        match verify_early_reaped(pidfd) {
            Ok(()) => Some((k, raw)),
            Err(reason) => {
                // Stale for good (the pid now names another process): drop it.
                if let Some(e) = self.early.get_mut(k) {
                    *e = None;
                }
                emit!("RK anchor early_stale pid={pid} reason={reason}");
                None
            }
        }
    }

    /// Consumes early-ring entry `k` (after its status was committed in a `StoreAck`).
    fn consume_early(&mut self, k: usize) {
        if let Some(e) = self.early.get_mut(k) {
            *e = None;
        }
    }

    #[cfg(test)]
    fn take_early(&mut self, pid: i32, pidfd: BorrowedFd<'_>) -> Option<i32> {
        let (k, raw) = self.peek_early(pid, pidfd)?;
        self.consume_early(k);
        Some(raw)
    }

    /// Slot `i` exited but `sweep()` could not reap it yet: re-sweep every
    /// [`REPARENT_POLL`] until it is reaped, removed, or [`REPARENT_WINDOW`] passes.
    fn await_reparent(&mut self, i: usize, epoch: u32) {
        let unreaped = self.table.get(i).is_some_and(|s| s.status.is_none());
        if unreaped && !self.reparent.iter().any(|&(j, _, _)| j == i) {
            self.reparent.push((i, epoch, Instant::now()));
        }
    }

    /// Drops [`Self::reparent`] entries that were reaped, removed/reused, or expired.
    fn prune_reparent(&mut self) {
        if self.reparent.is_empty() {
            return;
        }
        let table = &self.table;
        self.reparent.retain(|&(i, epoch, since)| {
            table.epoch(i) == Some(epoch)
                && table.get(i).is_some_and(|s| s.status.is_none())
                && since.elapsed() < REPARENT_WINDOW
        });
    }

    fn unpoll(&mut self, i: usize) {
        if let Some(slot) = self.table.get_mut(i) {
            if slot.polled {
                epoll::delete(&self.epoll, &slot.fds[0]).ok();
                slot.polled = false;
            }
        }
    }

    fn accept(&mut self) {
        loop {
            let fd = match rustix::net::accept_with(
                &self.listener,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            ) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => return, // EAGAIN (drained) or transient error
            };
            let cred = match rustix::net::sockopt::socket_peercred(&fd) {
                Ok(c) => c,
                Err(e) => {
                    emit!("RK anchor peer_rejected reason=peercred_failed err={e}");
                    continue;
                }
            };
            let peer_pid = cred.pid.as_raw_nonzero().get();
            let rt_pid = self.rt.as_ref().map(|r| r.pid);
            if let Err(why) = authorize(peer_pid, cred.uid.as_raw(), self.my_uid, rt_pid) {
                emit!(
                    "RK anchor peer_rejected pid={peer_pid} uid={} reason={why:?} rt_pid={} client_kept={}",
                    cred.uid.as_raw(),
                    rt_pid.unwrap_or(0),
                    self.client.is_some()
                );
                continue; // closed; the live rt connection is untouched
            }
            // The current rt (re)connected (e.g. after an execve upgrade).
            self.drop_client("rt_reconnected");
            if let Some(sz) = self.cfg.client_sndbuf {
                rustix::net::sockopt::set_socket_send_buffer_size(&fd, sz).ok();
            }
            if epoll::add(
                &self.epoll,
                &fd,
                epoll::EventData::new_u64(TAG_CLIENT),
                epoll::EventFlags::IN | epoll::EventFlags::RDHUP,
            )
            .is_ok()
            {
                self.client = Some(Client {
                    fd,
                    replay: None,
                    want_out: false,
                });
            }
        }
    }

    fn drop_client(&mut self, reason: &str) {
        if let Some(c) = self.client.take() {
            epoll::delete(&self.epoll, &c.fd).ok();
            emit!("RK anchor client_dropped reason={reason}");
        }
    }

    /// One non-blocking fd-less send to the client; the `Err` is the drop reason.
    fn try_send(&self, msg: &Msg) -> Result<(), &'static str> {
        let c = self.client.as_ref().ok_or("no_client")?;
        match wire::send(&c.fd, msg, &[]) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err("stalled_eagain"),
            Err(_) => Err("send_failed"),
        }
    }

    /// Sends an unsolicited/ack record; a stalled or broken client is dropped instead
    /// of blocking the loop.
    fn send_or_drop(&mut self, msg: &Msg) {
        if self.client.is_none() {
            return;
        }
        if let Err(reason) = self.try_send(msg) {
            self.drop_client(reason);
        }
    }

    fn client_ready(&mut self, flags: epoll::EventFlags) {
        if flags.contains(epoll::EventFlags::OUT) {
            self.pump_replay();
        }
        if !flags.intersects(
            epoll::EventFlags::IN
                | epoll::EventFlags::RDHUP
                | epoll::EventFlags::HUP
                | epoll::EventFlags::ERR,
        ) {
            return;
        }
        for _ in 0..CLIENT_BURST {
            let Some(client) = self.client.as_ref() else {
                return;
            };
            match wire::recv(&client.fd) {
                Ok(Some((msg, fds))) => self.handle(msg, fds),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Ok(None) => return self.drop_client("eof"),
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    emit!("RK anchor protocol_error err={e}");
                    return self.drop_client("protocol_error");
                }
                Err(_) => return self.drop_client("recv_failed"),
            }
        }
    }

    fn handle(&mut self, msg: Msg, mut fds: wire::Fds) {
        match msg.op {
            Op::Store => self.store(msg, &mut fds),
            Op::Remove => {
                // Exactly this incarnation: never a newer container reusing the id.
                match self.table.find_incarnation(&msg.id, msg.pid) {
                    Some(i) => {
                        self.unpoll(i);
                        self.table.take(i);
                    }
                    None => emit!(
                        "RK anchor remove_ignored id={} pid={} reason=no_such_incarnation",
                        msg.id,
                        msg.pid
                    ),
                }
            }
            Op::LogError => self.log_error(&msg),
            Op::CloseStdin => self.close_stdin(&msg),
            Op::Watch => self.watch(&mut fds),
            Op::Hello => {
                if let Some(c) = self.client.as_mut() {
                    c.replay = Some(Replay { next: 0, sent: 0 });
                }
                self.pump_replay();
            }
            Op::Sync => {
                let ack = self.summary(Op::SyncAck, self.table.len());
                self.send_or_drop(&ack);
            }
            _ => emit!("RK anchor unexpected_op op={:?}", msg.op),
        }
    }

    fn log_error(&mut self, msg: &Msg) {
        let slot = self
            .table
            .find_incarnation(&msg.id, msg.pid)
            .and_then(|i| self.table.get_mut(i));
        let persisted = match slot {
            Some(s) if s.pid == msg.pid => {
                s.log_error = true;
                true
            }
            _ => false,
        };
        emit!(
            "RK anchor log_error id={} pid={} persisted={}",
            msg.id,
            msg.pid,
            u8::from(persisted)
        );
    }

    /// Closes the parked stdin writer of exactly incarnation `(id, pid)`
    /// (`stdinOnce`: the first attach took the only other writer, so the
    /// payload must see EOF once that session ends — never kept open here).
    fn close_stdin(&mut self, msg: &Msg) {
        let closed = self
            .table
            .find_incarnation(&msg.id, msg.pid)
            .and_then(|i| self.table.get_mut(i))
            .and_then(|s| s.stdin.take())
            .is_some();
        emit!(
            "RK anchor close_stdin id={} pid={} closed={}",
            msg.id,
            msg.pid,
            u8::from(closed)
        );
    }

    /// Registers a reap-promptly watch; a full table just closes the fd (the 5 s sweep
    /// still reaps the process).
    fn watch(&mut self, fds: &mut wire::Fds) {
        let Some(fd) = fds.take1() else {
            return;
        };
        let i = match self.watches.iter().position(Option::is_none) {
            Some(i) => i,
            None if self.watches.len() < MAX_WATCHES => {
                if self.watches.try_reserve(1).is_err() {
                    emit!("RK anchor watch_table_full cap={MAX_WATCHES}");
                    return;
                }
                self.watches.push(None);
                self.watches.len() - 1
            }
            None => {
                emit!("RK anchor watch_table_full cap={MAX_WATCHES}");
                return;
            }
        };
        let tag = TAG_WATCH_BIT | u64::try_from(i).unwrap_or(0);
        if epoll::add(
            &self.epoll,
            &fd,
            epoll::EventData::new_u64(tag),
            epoll::EventFlags::IN,
        )
        .is_ok()
        {
            if let Some(w) = self.watches.get_mut(i) {
                *w = Some(fd);
            }
        }
    }

    /// `End`/`SyncAck`: `aux` = count, `aux2` = capacity.
    fn summary(&self, op: Op, count: usize) -> Msg {
        Msg {
            aux: u32::try_from(count).unwrap_or(u32::MAX),
            aux2: u32::try_from(self.table.capacity()).unwrap_or(u32::MAX),
            ..Msg::bare(op)
        }
    }

    /// Parks a container and always answers with `StoreAck` or `StoreRejected`
    /// (transactional, see the module docs).
    fn store(&mut self, msg: Msg, fds: &mut wire::Fds) {
        // `[pidfd, stdout_r, stderr_r]`, optionally followed by the container's
        // stdin writer (parked so an rt restart can re-adopt it).
        let parked = if fds.count() == 4 {
            fds.take4().map(|[p, o, e, i]| ([p, o, e], Some(i)))
        } else {
            fds.take3().map(|f| (f, None))
        };
        let Some((fds3, stdin)) = parked else {
            emit!(
                "RK anchor store_rejected id={} reason=bad_fds fds={}",
                msg.id,
                fds.count()
            );
            let rej = Msg {
                aux: wire::reject::BAD_FDS,
                ..Msg::for_id(Op::StoreRejected, msg.id, msg.pid)
            };
            return self.send_or_drop(&rej);
        };
        let old = self.table.find(&msg.id).and_then(|i| {
            self.unpoll(i);
            self.table.take(i).map(|s| (i, s))
        });
        let early = self.peek_early(msg.pid, fds3[0].as_fd());
        let status = early.map(|(_, raw)| raw);
        if let Some(raw) = status {
            emit!(
                "RK anchor store_early_reaped id={} pid={} status={raw:#x}",
                msg.id,
                msg.pid
            );
        }
        let slot = Slot {
            id: msg.id,
            pid: msg.pid,
            fds: fds3,
            stdin,
            status,
            polled: false,
            log_error: false,
        };
        let i = match self.table.insert(slot) {
            Ok(i) => i,
            Err(TableFull) => {
                self.restore(old);
                emit!(
                    "RK anchor store_rejected id={} reason=table_full cap={}",
                    msg.id,
                    self.table.capacity()
                );
                let rej = Msg {
                    aux: wire::reject::TABLE_FULL,
                    aux2: u32::try_from(self.table.capacity()).unwrap_or(u32::MAX),
                    ..Msg::for_id(Op::StoreRejected, msg.id, msg.pid)
                };
                return self.send_or_drop(&rej);
            }
        };
        self.poll_slot(i);
        let ack = Msg {
            status,
            aux: u32::try_from(i).unwrap_or(u32::MAX),
            ..Msg::for_id(Op::StoreAck, msg.id, msg.pid)
        };
        if let Err(reason) = self.try_send(&ack) {
            // Roll back first, then drop: rt sees EOF and rolls its launch back.
            self.unpoll(i);
            drop(self.table.take(i)); // closes the parked pidfd + pipe read ends
            self.restore(old);
            emit!(
                "RK anchor store_rolled_back id={} pid={} slot={i} reason={reason} slots={}",
                msg.id,
                msg.pid,
                self.table.len()
            );
            self.drop_client(reason);
            return;
        }
        // Committed (slot inserted + ack sent): only now is the early status consumed.
        if let Some((k, _)) = early {
            self.consume_early(k);
        }
    }

    /// Puts a slot removed by a failed `store` back at its old index.
    fn restore(&mut self, old: Option<(usize, Slot)>) {
        if let Some((i, slot)) = old {
            if self.table.put(i, slot).is_ok() {
                self.poll_slot(i);
            }
        }
    }

    fn poll_slot(&mut self, i: usize) {
        let Some(epoch) = self.table.epoch(i) else {
            return;
        };
        let Some(slot) = self.table.get_mut(i) else {
            return;
        };
        if slot.status.is_some() {
            return; // already reaped
        }
        if epoll::add(
            &self.epoll,
            &slot.fds[0],
            epoll::EventData::new_u64(slot_tag(i, epoch)),
            epoll::EventFlags::IN,
        )
        .is_ok()
        {
            slot.polled = true;
        }
    }

    /// Sends `Entry`s from the replay cursor until done (`End`) or `EAGAIN` (resume on
    /// `EPOLLOUT`). Any other send error drops the client.
    fn pump_replay(&mut self) {
        let Some(mut r) = self.client.as_ref().and_then(|c| c.replay) else {
            return;
        };
        let outcome = self.replay_from(&mut r);
        if outcome == ReplayOutcome::Failed {
            return self.drop_client("replay_send_failed");
        }
        let blocked = outcome == ReplayOutcome::Blocked;
        if let Some(c) = self.client.as_mut() {
            c.replay = if blocked { Some(r) } else { None };
            if c.want_out != blocked {
                let mut interest = epoll::EventFlags::IN | epoll::EventFlags::RDHUP;
                if blocked {
                    interest |= epoll::EventFlags::OUT;
                }
                epoll::modify(
                    &self.epoll,
                    &c.fd,
                    epoll::EventData::new_u64(TAG_CLIENT),
                    interest,
                )
                .ok();
                c.want_out = blocked;
            }
        }
        if !blocked {
            emit!(
                "RK anchor replayed gen={} entries={} orphans_reaped={}",
                self.generation,
                r.sent,
                self.orphans_reaped
            );
        }
    }

    fn replay_from(&self, r: &mut Replay) -> ReplayOutcome {
        let Some(c) = self.client.as_ref() else {
            return ReplayOutcome::Failed;
        };
        while r.next < self.table.allocated_len() {
            if let Some(slot) = self.table.get(r.next) {
                let msg = Msg {
                    status: slot.status,
                    flags: if slot.log_error {
                        wire::flags::LOG_ERROR
                    } else {
                        0
                    },
                    ..Msg::for_id(Op::Entry, slot.id, slot.pid)
                };
                let [a, b, d] = &slot.fds;
                let sent = match &slot.stdin {
                    Some(i) => {
                        wire::send(&c.fd, &msg, &[a.as_fd(), b.as_fd(), d.as_fd(), i.as_fd()])
                    }
                    None => wire::send(&c.fd, &msg, &[a.as_fd(), b.as_fd(), d.as_fd()]),
                };
                match sent {
                    Ok(()) => r.sent += 1,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        return ReplayOutcome::Blocked;
                    }
                    Err(_) => return ReplayOutcome::Failed,
                }
            }
            r.next += 1;
        }
        let end = self.summary(Op::End, usize::try_from(r.sent).unwrap_or(0));
        match wire::send(&c.fd, &end, &[]) {
            Ok(()) => ReplayOutcome::Done,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => ReplayOutcome::Blocked,
            Err(_) => ReplayOutcome::Failed,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReplayOutcome {
    Done,
    Blocked,
    Failed,
}

/// Proves that the process behind `pidfd` has exited **and** was already reaped (by
/// this anchor, the only reaper of re-parented payloads), so an early-ring status for
/// its pid is really its own and not a recycled pid's.
///
/// 1. `poll(pidfd)` readable ⇔ exited (zombie or reaped); `EINTR` is retried.
/// 2. `waitid(P_PIDFD, WEXITED | WNOHANG | WNOWAIT)` must fail with `ECHILD`; `EINTR`
///    is retried. Anything else rejects the status (fail closed: 137 beats a lie).
///
/// # Errors
/// The rejection reason (logged as `early_stale reason=`).
pub fn verify_early_reaped(pidfd: BorrowedFd<'_>) -> Result<(), &'static str> {
    let zero = rustix::event::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    loop {
        let mut pfd = [rustix::event::PollFd::new(
            &pidfd,
            rustix::event::PollFlags::IN,
        )];
        match rustix::event::poll(&mut pfd, Some(&zero)) {
            Ok(0) => return Err("live_process"),
            Ok(_) => break,
            Err(rustix::io::Errno::INTR) => {}
            Err(_) => return Err("poll_failed"),
        }
    }
    loop {
        match rustix::process::waitid(
            WaitId::PidFd(pidfd),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        ) {
            Err(rustix::io::Errno::CHILD) => return Ok(()),
            Err(rustix::io::Errno::INTR) => {}
            Ok(Some(_)) => return Err("unreaped_zombie"),
            Ok(None) => return Err("waitid_no_state"),
            Err(_) => return Err("waitid_failed"),
        }
    }
}

/// Rollback for a half-registered rt: `SIGKILL` + reap (still our unreaped child, so
/// the pid cannot have been recycled).
#[cold]
#[inline(never)]
fn kill_and_reap(child: &mut Child, err: io::Error) -> io::Error {
    drop(child.kill());
    drop(child.wait());
    err
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::ContainerId;
    use std::io::Write;

    fn id(s: &str) -> ContainerId {
        ContainerId::new(s).unwrap()
    }

    /// `O_CLOEXEC` pipe: a child spawned concurrently by another test must never keep a
    /// read end alive past its `exec`.
    fn pipe_cloexec() -> (OwnedFd, OwnedFd) {
        rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap()
    }

    fn slot(name: &str, pid: i32) -> Slot {
        Slot {
            id: id(name),
            pid,
            fds: [pipe_cloexec().0, pipe_cloexec().0, pipe_cloexec().0],
            stdin: None,
            status: None,
            polled: false,
            log_error: false,
        }
    }

    fn cfg(max_slots: usize) -> AnchorConfig {
        AnchorConfig {
            socket_name: "t".into(),
            rt_argv: vec![OsString::from("rt")],
            respawn_base: Duration::from_millis(1),
            respawn_max: Duration::from_millis(8),
            max_slots,
            client_sndbuf: None,
            idle_trim: None,
        }
    }

    /// An anchor (never spawns rt, never sweeps) whose client is one end of a
    /// non-blocking socketpair; returns the peer end.
    fn anchor_with_client(max_slots: usize, sndbuf: Option<usize>) -> (Anchor, OwnedFd) {
        let listener = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        let mut a = Anchor::new(cfg(max_slots), listener).unwrap();
        let (ours, peer) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        if let Some(sz) = sndbuf {
            rustix::net::sockopt::set_socket_send_buffer_size(&ours, sz).unwrap();
        }
        epoll::add(
            &a.epoll,
            &ours,
            epoll::EventData::new_u64(TAG_CLIENT),
            epoll::EventFlags::IN | epoll::EventFlags::RDHUP,
        )
        .unwrap();
        a.client = Some(Client {
            fd: ours,
            replay: None,
            want_out: false,
        });
        (a, peer)
    }

    /// Asserts every read end of `w`'s pipe is closed (`EPIPE`). Retries briefly: a
    /// sibling test's `fork` can hold a dup until its `exec` closes the `CLOEXEC` fd.
    fn assert_reader_closed(w: OwnedFd) {
        let mut f = std::fs::File::from(w);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match f.write_all(b"x") {
                Err(e) => {
                    assert_eq!(
                        e.raw_os_error(),
                        Some(rustix::io::Errno::PIPE.raw_os_error())
                    );
                    return;
                }
                Ok(()) => assert!(Instant::now() < deadline, "read end still open"),
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn fds3() -> (wire::Fds, [OwnedFd; 2]) {
        let (r1, w1) = pipe_cloexec();
        let (r2, w2) = pipe_cloexec();
        let pidfd =
            rustix::process::pidfd_open(rustix::process::getpid(), PidfdFlags::empty()).unwrap();
        (wire::Fds([Some(pidfd), Some(r1), Some(r2), None]), [w1, w2])
    }

    fn recv1(peer: &OwnedFd) -> Msg {
        wire::recv(peer).unwrap().unwrap().0
    }

    #[test]
    fn config_validation() {
        assert!(cfg(26).validate().is_ok());
        assert!(cfg(0).validate().is_err());
        assert!(cfg(MAX_SLOTS_LIMIT + 1).validate().is_err());
        let mut c = cfg(4);
        c.rt_argv.clear();
        assert!(c.validate().is_err());
    }

    /// `Store` is always answered; a full table is an explicit `StoreRejected` and the
    /// refused fds are closed (the writer sees `EPIPE`), never silently parked.
    #[test]
    fn store_ack_and_table_full_rejection() {
        let (mut a, peer) = anchor_with_client(1, None);
        let (fds, _w) = fds3();
        a.handle(Msg::for_id(Op::Store, id("c00"), 0), fds);
        let ack = recv1(&peer);
        assert_eq!((ack.op, ack.id, ack.aux), (Op::StoreAck, id("c00"), 0));

        let (fds, w) = fds3();
        a.handle(Msg::for_id(Op::Store, id("c01"), 0), fds);
        let rej = recv1(&peer);
        assert_eq!((rej.op, rej.id), (Op::StoreRejected, id("c01")));
        assert_eq!((rej.aux, rej.aux2), (wire::reject::TABLE_FULL, 1));
        assert_eq!(a.table.len(), 1);
        let [w1, _] = w;
        assert_reader_closed(w1);

        let mut short = wire::Fds::default();
        short.0[0] = Some(pipe_cloexec().0);
        a.handle(Msg::for_id(Op::Store, id("c02"), 0), short);
        let rej = recv1(&peer);
        assert_eq!(
            (rej.op, rej.aux),
            (Op::StoreRejected, wire::reject::BAD_FDS)
        );
    }

    /// A stalled rt (nobody reads, send buffer full) is dropped instead of blocking, and
    /// reaping continues.
    #[test]
    fn stalled_client_is_dropped_not_blocked() {
        let (mut a, _peer) = anchor_with_client(4, Some(4096));
        a.table.insert(slot("c00", 4242)).unwrap();
        let mut notes = 0;
        while a.client.is_some() {
            a.table.get_mut(0).unwrap().status = None; // re-arm: only unreaped slots match
            a.reaped(4242, 9); // pushes an unsolicited `Reaped`
            notes += 1;
            assert!(notes < 100_000, "client never dropped");
        }
        assert!(notes > 1);
        assert_eq!(a.table.get(0).unwrap().status, Some(9), "reaping continued");
    }

    /// Replay larger than the socket buffer pauses at `EAGAIN`, resumes on `EPOLLOUT`
    /// and completes exactly once per slot.
    #[test]
    fn replay_resumes_after_eagain() {
        let n = 48;
        let (mut a, peer) = anchor_with_client(64, Some(4096));
        for k in 0..n {
            a.table.insert(slot(&format!("c{k:02}"), 1000 + k)).unwrap();
        }
        a.handle(Msg::bare(Op::Hello), wire::Fds::default());
        assert!(
            a.client.as_ref().unwrap().want_out,
            "EPOLLOUT armed while paused"
        );
        let (mut entries, mut end, mut rounds) = (0, None, 0);
        while end.is_none() {
            match wire::recv(&peer) {
                Ok(Some((m, fds))) if m.op == Op::Entry => {
                    assert_eq!(fds.count(), 3);
                    entries += 1;
                }
                Ok(Some((m, _))) => end = Some(m),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    rounds += 1;
                    assert!(rounds < 10_000);
                    a.pump_replay(); // what EPOLLOUT drives in the event loop
                }
                other => panic!("{other:?}"),
            }
        }
        let end = end.unwrap();
        assert_eq!((end.op, entries), (Op::End, n));
        assert_eq!((end.aux, end.aux2), (u32::try_from(n).unwrap(), 64));
        assert!(rounds > 0, "4 KiB buffer must force at least one EAGAIN");
        let c = a.client.as_ref().unwrap();
        assert!(
            c.replay.is_none() && !c.want_out,
            "EPOLLOUT disarmed when done"
        );
    }

    /// The early ring is consumed on match and never hands a stale status to a live or
    /// not-yet-reaped process that reuses the pid.
    #[test]
    fn early_ring_take_and_pid_reuse_guard() {
        let (mut a, _peer) = anchor_with_client(4, None);
        let mut live = Command::new("/bin/sh")
            .args(["-c", "sleep 5"])
            .spawn()
            .unwrap();
        let live_pid = i32::try_from(live.id()).unwrap();
        let live_fd =
            rustix::process::pidfd_open(Pid::from_child(&live), PidfdFlags::empty()).unwrap();
        a.reaped(live_pid, 42 << 8);
        assert_eq!(a.take_early(live_pid, live_fd.as_fd()), None);
        assert!(a.early.iter().all(Option::is_none), "stale entry consumed");
        live.kill().unwrap();
        live.wait().unwrap();

        let mut dead = Command::new("/bin/sh")
            .args(["-c", "exit 42"])
            .spawn()
            .unwrap();
        let dead_pid = i32::try_from(dead.id()).unwrap();
        let dead_fd =
            rustix::process::pidfd_open(Pid::from_child(&dead), PidfdFlags::empty()).unwrap();
        dead.wait().unwrap();
        a.reaped(dead_pid, 42 << 8);
        assert_eq!(a.take_early(dead_pid, dead_fd.as_fd()), Some(42 << 8));
        assert_eq!(
            a.take_early(dead_pid, dead_fd.as_fd()),
            None,
            "consumed once"
        );

        let mut zombie = Command::new("/bin/sh")
            .args(["-c", "exit 3"])
            .spawn()
            .unwrap();
        let zpid = i32::try_from(zombie.id()).unwrap();
        let zfd =
            rustix::process::pidfd_open(Pid::from_child(&zombie), PidfdFlags::empty()).unwrap();
        let mut p = [rustix::event::PollFd::new(
            &zfd,
            rustix::event::PollFlags::IN,
        )];
        let ts = rustix::event::Timespec {
            tv_sec: 5,
            tv_nsec: 0,
        };
        assert_eq!(rustix::event::poll(&mut p, Some(&ts)).unwrap(), 1);
        assert_eq!(verify_early_reaped(zfd.as_fd()), Err("unreaped_zombie"));
        a.reaped(zpid, 3 << 8);
        assert_eq!(a.take_early(zpid, zfd.as_fd()), None);
        zombie.wait().unwrap();
        assert_eq!(
            verify_early_reaped(zfd.as_fd()),
            Ok(()),
            "ECHILD once reaped"
        );
    }

    /// A payload that exits with 7 and is reaped *before* rt's `Store` gets its raw
    /// status back in `StoreAck` (no `Reaped` note can follow such an exit).
    #[test]
    fn store_ack_carries_status_reaped_before_store() {
        let (mut a, peer) = anchor_with_client(4, None);
        let mut payload = Command::new("/bin/sh")
            .args(["-c", "exit 7"])
            .spawn()
            .unwrap();
        let pid = i32::try_from(payload.id()).unwrap();
        let pidfd =
            rustix::process::pidfd_open(Pid::from_child(&payload), PidfdFlags::empty()).unwrap();
        assert_eq!(payload.wait().unwrap().code(), Some(7));
        a.reaped(pid, 7 << 8); // what sweep() records for a not-yet-parked child
        let (r1, _w1) = pipe_cloexec();
        let (r2, _w2) = pipe_cloexec();
        let fds = wire::Fds([Some(pidfd), Some(r1), Some(r2), None]);
        a.handle(Msg::for_id(Op::Store, id("c07"), pid), fds);
        let ack = recv1(&peer);
        assert_eq!((ack.op, ack.id, ack.pid), (Op::StoreAck, id("c07"), pid));
        assert_eq!(ack.status, Some(7 << 8), "early status rides in StoreAck");
        let slot = a.table.get(usize::try_from(ack.aux).unwrap()).unwrap();
        assert_eq!(slot.status, Some(7 << 8));
        assert!(!slot.polled, "already reaped: never polled");
    }

    /// The early-ring status survives a `TableFull` rejection and a failed `StoreAck`:
    /// it is consumed only by the `Store` that is actually committed.
    #[test]
    fn early_status_not_consumed_until_store_commits() {
        let mut payload = Command::new("/bin/sh")
            .args(["-c", "exit 5"])
            .spawn()
            .unwrap();
        let pid = i32::try_from(payload.id()).unwrap();
        let pidfd =
            rustix::process::pidfd_open(Pid::from_child(&payload), PidfdFlags::empty()).unwrap();
        payload.wait().unwrap();
        let store = |a: &mut Anchor| {
            let (r1, _w1) = pipe_cloexec();
            let (r2, _w2) = pipe_cloexec();
            let fds = wire::Fds([Some(pidfd.try_clone().unwrap()), Some(r1), Some(r2), None]);
            a.handle(Msg::for_id(Op::Store, id("c05"), pid), fds);
        };
        // 1. Table full: rejected, early entry kept.
        let (mut a, peer) = anchor_with_client(1, None);
        a.table.insert(slot("full", 1)).unwrap();
        a.reaped(pid, 5 << 8);
        store(&mut a);
        assert_eq!(recv1(&peer).op, Op::StoreRejected);
        assert!(
            a.early.iter().flatten().any(|&(p, _)| p == pid),
            "kept on TableFull"
        );
        // 2. StoreAck send fails: rolled back, early entry kept.
        a.table.take(0);
        rustix::net::shutdown(&peer, rustix::net::Shutdown::Both).unwrap();
        store(&mut a);
        assert!(a.client.is_none() && a.table.is_empty());
        assert!(
            a.early.iter().flatten().any(|&(p, _)| p == pid),
            "kept on ack failure"
        );
        // 3. A committed retry gets the status and consumes it.
        let (ours, peer) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        a.client = Some(Client {
            fd: ours,
            replay: None,
            want_out: false,
        });
        store(&mut a);
        let ack = recv1(&peer);
        assert_eq!((ack.op, ack.status), (Op::StoreAck, Some(5 << 8)));
        assert!(
            a.early.iter().flatten().all(|&(p, _)| p != pid),
            "consumed on commit"
        );
    }

    /// `Remove` releases exactly the `(id, pid)` incarnation: a stale `Remove` from a
    /// draining predecessor never frees a newer container that reuses the id.
    #[test]
    fn remove_matches_incarnation_only() {
        let (mut a, _peer) = anchor_with_client(4, None);
        a.table.insert(slot("c00", 200)).unwrap();
        a.handle(
            Msg::for_id(Op::Remove, id("c00"), 100),
            wire::Fds::default(),
        );
        assert_eq!(
            a.table.find(&id("c00")),
            Some(0),
            "stale incarnation ignored"
        );
        a.handle(
            Msg::for_id(Op::Remove, id("c00"), 200),
            wire::Fds::default(),
        );
        assert!(a.table.is_empty());
    }

    /// A pid recycled after its slot was reaped is not misattributed to the draining
    /// slot (`find_pid` skips reaped slots).
    #[test]
    fn reaped_slot_ignores_recycled_pid() {
        let (mut a, peer) = anchor_with_client(4, None);
        a.table.insert(slot("old", 300)).unwrap();
        a.reaped(300, 1 << 8);
        assert_eq!(recv1(&peer).op, Op::Reaped);
        a.reaped(300, 9); // a different process that recycled pid 300
        assert_eq!(
            a.table.get(0).unwrap().status,
            Some(1 << 8),
            "old status kept"
        );
        assert!(
            wire::recv(&peer).is_err(),
            "no second Reaped for the old slot"
        );
        assert!(
            a.early
                .iter()
                .flatten()
                .any(|&(p, raw)| p == 300 && raw == 9)
        );
    }

    /// If `StoreAck` cannot be sent (`EAGAIN` on a full buffer, or a dead peer), the
    /// just-inserted slot is evicted (fds closed) and a replaced same-id slot restored
    /// *before* the client is dropped: the table is unchanged.
    #[test]
    fn store_ack_send_failure_evicts_new_slot() {
        for dead_peer in [false, true] {
            let (mut a, peer) = anchor_with_client(4, Some(4096));
            a.table.insert(slot("c00", 4242)).unwrap();
            let epoch0 = a.table.epoch(0);
            if dead_peer {
                rustix::net::shutdown(&peer, rustix::net::Shutdown::Both).unwrap();
            } else {
                let fd = &a.client.as_ref().unwrap().fd;
                let mut n = 0;
                while wire::send(fd, &Msg::bare(Op::Reaped), &[]).is_ok() {
                    n += 1;
                    assert!(n < 1_000_000, "send buffer never filled");
                }
            }
            let (fds, w) = fds3();
            a.handle(Msg::for_id(Op::Store, id("c01"), 0), fds);
            assert!(a.client.is_none(), "client dropped after rollback");
            assert_eq!(a.table.len(), 1, "table unchanged");
            assert_eq!(a.table.find(&id("c01")), None);
            assert_eq!(a.table.epoch(0), epoch0, "untouched slot not re-inserted");
            let [w1, _] = w;
            assert_reader_closed(w1);

            let (mut a, peer) = anchor_with_client(4, Some(4096));
            a.table.insert(slot("c00", 4242)).unwrap();
            rustix::net::shutdown(&peer, rustix::net::Shutdown::Both).unwrap();
            let (fds, _w) = fds3();
            a.handle(Msg::for_id(Op::Store, id("c00"), 0), fds);
            assert_eq!(a.table.find(&id("c00")), Some(0));
            assert_eq!(a.table.get(0).unwrap().pid, 4242, "predecessor restored");
        }
    }

    /// A `LogError` from one rt generation is persisted in the slot and replayed to the
    /// next as `Entry.flags & LOG_ERROR` (pid must match).
    #[test]
    fn log_error_is_sticky_across_replay() {
        let (mut a, peer) = anchor_with_client(4, None);
        a.table.insert(slot("c00", 4242)).unwrap();
        a.table.insert(slot("c01", 4343)).unwrap();
        a.handle(
            Msg::for_id(Op::LogError, id("c00"), 4242),
            wire::Fds::default(),
        );
        a.handle(
            Msg::for_id(Op::LogError, id("c01"), 9999),
            wire::Fds::default(),
        );
        a.handle(Msg::bare(Op::Hello), wire::Fds::default());
        let e0 = recv1(&peer);
        let e1 = recv1(&peer);
        assert_eq!(
            (e0.op, e0.id, e0.flags),
            (Op::Entry, id("c00"), wire::flags::LOG_ERROR)
        );
        assert_eq!(
            (e1.op, e1.id, e1.flags),
            (Op::Entry, id("c01"), 0),
            "stale pid ignored"
        );
        assert_eq!(recv1(&peer).op, Op::End);
    }

    /// R3 P1-4: the optional 4th `Store` fd (the container's stdin writer) is
    /// parked, replayed as the 4th `Entry` fd, and closed by `CloseStdin` for
    /// exactly that incarnation (the payload's reader then sees EOF).
    #[test]
    fn stdin_writer_is_parked_replayed_and_closed() {
        let (mut a, peer) = anchor_with_client(4, None);
        let (mut fds, _w) = fds3();
        let (in_r, in_w) = pipe_cloexec();
        fds.0[3] = Some(in_w);
        a.handle(Msg::for_id(Op::Store, id("c00"), 0), fds);
        let ack = recv1(&peer);
        assert_eq!(ack.op, Op::StoreAck);
        let slot = usize::try_from(ack.aux).unwrap();
        assert!(a.table.get(slot).unwrap().stdin.is_some());
        a.handle(Msg::bare(Op::Hello), wire::Fds::default());
        let (entry, mut efds) = wire::recv(&peer).unwrap().unwrap();
        assert_eq!((entry.op, efds.count()), (Op::Entry, 4));
        let replayed = efds.take4().unwrap();
        assert_eq!(recv1(&peer).op, Op::End);
        // A stale incarnation's `CloseStdin` is ignored.
        a.handle(
            Msg::for_id(Op::CloseStdin, id("c00"), 1),
            wire::Fds::default(),
        );
        assert!(a.table.get(slot).unwrap().stdin.is_some());
        a.handle(
            Msg::for_id(Op::CloseStdin, id("c00"), 0),
            wire::Fds::default(),
        );
        assert!(a.table.get(slot).unwrap().stdin.is_none());
        // Once the replayed copy is closed too, the reader sees EOF: the anchor
        // no longer holds a writer.
        drop(replayed);
        rustix::io::ioctl_fionbio(&in_r, true).unwrap();
        let mut b = [0u8; 1];
        assert_eq!(rustix::io::read(&in_r, &mut b).unwrap(), 0);
        // A plain 3-fd `Store` still parks no stdin and replays 3 fds.
        let (fds, _w) = fds3();
        a.handle(Msg::for_id(Op::Store, id("c01"), 0), fds);
        assert_eq!(recv1(&peer).op, Op::StoreAck);
        a.handle(Msg::bare(Op::Hello), wire::Fds::default());
        let mut counts = Vec::new();
        loop {
            let (m, f) = wire::recv(&peer).unwrap().unwrap();
            if m.op == Op::End {
                break;
            }
            counts.push((m.id, f.count()));
        }
        counts.sort_by(|x, y| x.0.as_str().cmp(y.0.as_str()));
        assert_eq!(counts, [(id("c00"), 3), (id("c01"), 3)]);
    }

    /// `Remove` frees the slot (fds closed) and `Sync` reports the live count.
    #[test]
    fn remove_and_sync_barrier() {
        let (mut a, peer) = anchor_with_client(4, None);
        let (fds, w) = fds3();
        a.handle(Msg::for_id(Op::Store, id("c00"), 0), fds);
        assert_eq!(recv1(&peer).op, Op::StoreAck);
        a.handle(Msg::bare(Op::Sync), wire::Fds::default());
        let ack = recv1(&peer);
        assert_eq!((ack.op, ack.aux, ack.aux2), (Op::SyncAck, 1, 4));
        a.handle(Msg::for_id(Op::Remove, id("c00"), 0), wire::Fds::default());
        assert!(a.table.is_empty());
        let [w1, _] = w;
        assert_reader_closed(w1);
    }

    /// A slot pidfd that fires while the payload is still its launcher's zombie (not yet
    /// reapable here) arms the fast re-sweep; reaping or removing the slot disarms it.
    #[test]
    fn unreapable_exit_arms_fast_resweep() {
        let (mut a, peer) = anchor_with_client(2, None);
        let (fds, _w) = fds3();
        a.handle(Msg::for_id(Op::Store, id("c00"), 0), fds);
        assert_eq!(recv1(&peer).op, Op::StoreAck);
        let epoch = a.table.epoch(0).unwrap();
        a.dispatch(slot_tag(0, epoch), epoll::EventFlags::IN);
        a.dispatch(slot_tag(0, epoch), epoll::EventFlags::IN);
        assert_eq!(a.reparent.len(), 1, "armed once");
        a.prune_reparent();
        assert_eq!(a.reparent.len(), 1, "still unreaped");
        a.table.get_mut(0).unwrap().status = Some(0);
        a.prune_reparent();
        assert!(a.reparent.is_empty(), "reaped: disarmed");

        let (fds, _w) = fds3();
        a.handle(Msg::for_id(Op::Store, id("c01"), 0), fds);
        assert_eq!(recv1(&peer).op, Op::StoreAck);
        let i = a.table.find(&id("c01")).unwrap();
        let epoch = a.table.epoch(i).unwrap();
        a.dispatch(slot_tag(i, epoch), epoll::EventFlags::IN);
        assert_eq!(a.reparent.len(), 1);
        a.handle(Msg::for_id(Op::Remove, id("c01"), 0), wire::Fds::default());
        a.prune_reparent();
        assert!(a.reparent.is_empty(), "removed: disarmed");
    }

    /// An idle anchor keeps slot and watch backing storage empty while still reporting
    /// its configured `--max-slots` capacity over `Hello` and `Sync`.
    #[test]
    fn idle_anchor_defers_slot_and_watch_allocations() {
        let (mut a, peer) = anchor_with_client(1024, None);
        assert_eq!(a.table.capacity(), 1024);
        assert_eq!(a.table.allocated_len(), 0);
        assert_eq!(a.watches.capacity(), 0);

        a.handle(Msg::bare(Op::Hello), wire::Fds::default());
        let end = recv1(&peer);
        assert_eq!((end.op, end.aux, end.aux2), (Op::End, 0, 1024));

        a.handle(Msg::bare(Op::Sync), wire::Fds::default());
        let ack = recv1(&peer);
        assert_eq!((ack.op, ack.aux, ack.aux2), (Op::SyncAck, 0, 1024));
        assert_eq!(a.table.allocated_len(), 0);
        assert_eq!(a.watches.capacity(), 0);
    }

    /// `Watch` parks one pidfd per entry in a fixed table; firing releases the entry, a
    /// full table closes the fd instead of growing.
    #[test]
    fn watch_table_is_bounded_and_released_on_fire() {
        let (mut a, _peer) = anchor_with_client(1, None);
        for _ in 0..MAX_WATCHES + 3 {
            let fd = rustix::process::pidfd_open(rustix::process::getpid(), PidfdFlags::empty())
                .unwrap();
            let mut fds = wire::Fds([Some(fd), None, None, None]);
            a.watch(&mut fds);
        }
        assert_eq!(
            a.watches.iter().filter(|w| w.is_some()).count(),
            MAX_WATCHES
        );
        a.dispatch(TAG_WATCH_BIT | 5, epoll::EventFlags::IN);
        assert!(a.watches[5].is_none());
        assert_eq!(
            a.watches.iter().filter(|w| w.is_some()).count(),
            MAX_WATCHES - 1
        );
    }
}
