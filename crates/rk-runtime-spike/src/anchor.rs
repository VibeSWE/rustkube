//! `rustkube-anchor`: `PR_SET_CHILD_SUBREAPER` + bounded FD store + `rustkube-rt`
//! respawner. Zero async, zero threads, zero steady-state heap allocation (the slot
//! table, epoll event buffer and rt argv are allocated once at startup).
//!
//! The anchor never parses container state; it only:
//! 1. parks `(id, pid, pidfd, stdout, stderr)` handed over by rt (`Store` → `StoreAck`
//!    / `StoreRejected`, `Remove`, sticky `LogError`),
//! 2. reaps every child that reparents to it (`waitpid(-1, WNOHANG)` on pidfd
//!    readiness + a slow safety sweep), remembering the raw status per slot,
//! 3. replays all slots to whichever rt connects (`Hello` → `Entry`* → `End`),
//! 4. respawns rt after it dies (fixed backoff).
//!
//! ## Control-socket contract (never blocks the single-threaded loop)
//!
//! * **Authentication:** every `accept(2)`ed peer is checked with `SO_PEERCRED`: its uid
//!   must equal the anchor's uid **and** its pid must be the exact rt process this anchor
//!   spawned ([`authorize`]). Anything else is closed immediately; the live rt
//!   connection is untouched.
//! * **Non-blocking I/O:** connections are accepted `SOCK_NONBLOCK`. A full send buffer
//!   on an unsolicited/ack record (`Reaped`, `StoreAck`, `StoreRejected`, `SyncAck`)
//!   drops the stalled client (rt sees EOF, exits and is respawned; the next `Hello`
//!   re-drives replay). Replay itself is resumable: `Entry`/`End` stop at `EAGAIN` and
//!   continue on `EPOLLOUT`, so arbitrarily large tables never livelock.
//! * Reaping never waits on rt: `sweep()` runs first on every wakeup.
//! * **`Store` is transactional:** a slot exists only once its `StoreAck` was sent. If
//!   that send fails (`EAGAIN` or any socket error), the just-inserted slot is evicted
//!   (its parked fds closed, a replaced same-id slot restored) *before* the client is
//!   dropped, so rt's launch rollback and this table always agree and the next rt's
//!   replay + initial launch re-creates the container instead of skipping it.
//! * **Early-reaped payloads:** a payload reaped before its `Store` (sweep runs first on
//!   the wakeup that delivers `Store`) has its raw status returned in `StoreAck.status`,
//!   but only after [`verify_early_reaped`] proves its pidfd is exited **and** `ECHILD`.

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::event::epoll;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use rustix::process::{Pid, PidfdFlags, WaitId, WaitIdOptions, WaitOptions};

use crate::emit;
use crate::wire::{self, ContainerId, Msg, Op};

/// Anchor configuration (parsed once at startup).
#[derive(Clone, Debug)]
pub struct AnchorConfig {
    /// Abstract `AF_UNIX` name rt connects to.
    pub socket_name: String,
    /// rt program + args (respawned verbatim).
    pub rt_argv: Vec<OsString>,
    /// Delay between rt death and respawn.
    pub respawn_delay: Duration,
    /// Fixed slot-table capacity.
    pub max_slots: usize,
    /// Test knob: `SO_SNDBUF` for accepted rt connections (tiny values force the
    /// drop-stalled-client and resumable-replay paths in E2E).
    pub client_sndbuf: Option<usize>,
}

impl AnchorConfig {
    /// Up-front validation: `max_slots >= 1`, and an rt `--count N` must fit the table.
    ///
    /// # Errors
    /// Human-readable reason.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_slots == 0 {
            return Err("--max-slots must be >= 1".into());
        }
        let mut it = self.rt_argv.iter();
        while let Some(a) = it.next() {
            if a.to_str() == Some("--count") {
                let n: usize = it
                    .next()
                    .and_then(|v| v.to_str())
                    .and_then(|v| v.parse().ok())
                    .ok_or("rt --count needs a number")?;
                if n > self.max_slots {
                    return Err(format!(
                        "rt --count {n} exceeds anchor --max-slots {}",
                        self.max_slots
                    ));
                }
            }
        }
        Ok(())
    }
}

/// One parked container.
#[derive(Debug)]
pub struct Slot {
    /// Container id.
    pub id: ContainerId,
    /// Container pid (anchor's pid namespace).
    pub pid: i32,
    /// `[pidfd, stdout_r, stderr_r]`.
    pub fds: [OwnedFd; 3],
    /// Raw wait status once the anchor reaped it.
    pub status: Option<i32>,
    /// pidfd currently registered in epoll.
    pub polled: bool,
    /// Some rt generation reported a failed CRI log append (`LogError`); replayed as
    /// `Entry.flags` [`wire::flags::LOG_ERROR`] so completeness survives rt crashes.
    pub log_error: bool,
}

/// Fixed-capacity slot table (no growth after construction).
#[derive(Debug)]
pub struct FdTable {
    slots: Box<[Option<Slot>]>,
    /// Bumped on every insert so a stale epoll event for a reused index is ignored.
    epochs: Box<[u32]>,
}

/// Error: table full.
#[derive(Debug, Eq, PartialEq)]
pub struct TableFull;

impl FdTable {
    /// Allocates `cap` empty slots once.
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            slots: (0..cap).map(|_| None).collect(),
            epochs: vec![0; cap].into_boxed_slice(),
        }
    }

    /// Capacity.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Occupied slots.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// `len() == 0`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Index of `id`.
    #[must_use]
    pub fn find(&self, id: &ContainerId) -> Option<usize> {
        self.slots
            .iter()
            .position(|s| s.as_ref().is_some_and(|s| s.id == *id))
    }

    /// Index of `pid`.
    #[must_use]
    pub fn find_pid(&self, pid: i32) -> Option<usize> {
        self.slots
            .iter()
            .position(|s| s.as_ref().is_some_and(|s| s.pid == pid))
    }

    /// Inserts into the first free slot; the caller must have removed any slot with
    /// the same id first. Returns the slot index.
    ///
    /// # Errors
    /// [`TableFull`] (the passed fds are dropped/closed).
    pub fn insert(&mut self, slot: Slot) -> Result<usize, TableFull> {
        let i = self
            .slots
            .iter()
            .position(Option::is_none)
            .ok_or(TableFull)?;
        let (Some(dst), Some(epoch)) = (self.slots.get_mut(i), self.epochs.get_mut(i)) else {
            return Err(TableFull);
        };
        *dst = Some(slot);
        *epoch = epoch.wrapping_add(1) & EPOCH_MASK;
        Ok(i)
    }

    /// Puts `slot` back into the **empty** index `i` (transactional rollback of a
    /// replaced slot), bumping its epoch.
    ///
    /// # Errors
    /// Gives `slot` back if `i` is out of range or occupied.
    pub fn put(&mut self, i: usize, slot: Slot) -> Result<(), Slot> {
        match (self.slots.get_mut(i), self.epochs.get_mut(i)) {
            (Some(dst @ None), Some(epoch)) => {
                *dst = Some(slot);
                *epoch = epoch.wrapping_add(1) & EPOCH_MASK;
                Ok(())
            }
            _ => Err(slot),
        }
    }

    /// Removes slot `i`.
    pub fn take(&mut self, i: usize) -> Option<Slot> {
        self.slots.get_mut(i).and_then(Option::take)
    }

    /// Slot `i`.
    #[must_use]
    pub fn get(&self, i: usize) -> Option<&Slot> {
        self.slots.get(i).and_then(Option::as_ref)
    }

    /// Slot `i`, mutably.
    pub fn get_mut(&mut self, i: usize) -> Option<&mut Slot> {
        self.slots.get_mut(i).and_then(Option::as_mut)
    }

    /// Current insert epoch of slot `i`.
    #[must_use]
    pub fn epoch(&self, i: usize) -> Option<u32> {
        self.epochs.get(i).copied()
    }

    /// Occupied slots in index order.
    pub fn iter(&self) -> impl Iterator<Item = &Slot> {
        self.slots.iter().flatten()
    }
}

const TAG_LISTENER: u64 = 0;
const TAG_CLIENT: u64 = 1;
const TAG_RT: u64 = 2;
/// Slot tags: `TAG_SLOT_BIT | epoch << 32 | index`.
const TAG_SLOT_BIT: u64 = 1 << 63;
const EPOCH_MASK: u32 = 0x7FFF_FFFF;
/// Safety-net sweep for orphans that are not pidfd-tracked (e.g. a container's
/// grandchildren reparented after its pid-namespace init died).
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);
/// Statuses of children reaped before rt `Store`d them (tiny ring, by pid).
const EARLY_RING: usize = 16;
/// Max records read from the client per wakeup (fairness vs. reaping).
const CLIENT_BURST: usize = 64;

/// epoll tag for slot `i` at insert `epoch`.
#[must_use]
pub fn slot_tag(i: usize, epoch: u32) -> u64 {
    #[allow(clippy::cast_possible_truncation)]
    let idx = u64::from(i as u32);
    TAG_SLOT_BIT | (u64::from(epoch & EPOCH_MASK) << 32) | idx
}

/// Inverse of [`slot_tag`]: `(index, epoch)`.
#[must_use]
pub fn decode_slot_tag(tag: u64) -> Option<(usize, u32)> {
    if tag & TAG_SLOT_BIT == 0 {
        return None;
    }
    #[allow(clippy::cast_possible_truncation)]
    let (idx, epoch) = (tag as u32, ((tag >> 32) as u32) & EPOCH_MASK);
    Some((usize::try_from(idx).ok()?, epoch))
}

/// Why a connecting peer was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerReject {
    /// Different uid than the anchor.
    Uid,
    /// Not the rt process this anchor spawned (or no rt is alive).
    Pid,
}

/// `SO_PEERCRED` policy: the peer must run as our uid **and** be exactly `rt_pid`.
///
/// # Errors
/// The reason the peer is refused.
pub fn authorize(
    peer_pid: i32,
    peer_uid: u32,
    my_uid: u32,
    rt_pid: Option<i32>,
) -> Result<(), PeerReject> {
    if peer_uid != my_uid {
        return Err(PeerReject::Uid);
    }
    if rt_pid != Some(peer_pid) {
        return Err(PeerReject::Pid);
    }
    Ok(())
}

struct RtProc {
    pid: i32,
    pidfd: OwnedFd,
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

struct Anchor {
    cfg: AnchorConfig,
    epoll: OwnedFd,
    listener: OwnedFd,
    client: Option<Client>,
    rt: Option<RtProc>,
    generation: u32,
    respawn_at: Option<Instant>,
    table: FdTable,
    early: [Option<(i32, i32)>; EARLY_RING],
    early_next: usize,
    orphans_reaped: u64,
    bootstrapped: bool,
    my_uid: u32,
}

/// Runs the anchor until a fatal error.
///
/// # Errors
/// Setup failures (subreaper, socket bind, epoll) or fatal epoll errors.
pub fn run(cfg: AnchorConfig) -> io::Result<()> {
    cfg.validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let me = rustix::process::getpid();
    rustix::process::set_child_subreaper(Some(me))?;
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
        "RK anchor start pid={} subreaper=1 socket=@{} max_slots={}",
        me.as_raw_nonzero(),
        cfg.socket_name,
        cfg.max_slots
    );
    let mut a = Anchor::new(cfg, listener)?;
    a.spawn_rt()?;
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
        Ok(Self {
            cfg,
            epoll: ep,
            listener,
            client: None,
            rt: None,
            generation: 0,
            respawn_at: None,
            table,
            early: [None; EARLY_RING],
            early_next: 0,
            orphans_reaped: 0,
            bootstrapped: false,
            my_uid: rustix::process::getuid().as_raw(),
        })
    }

    fn event_loop(&mut self) -> io::Result<()> {
        let mut events: Vec<epoll::Event> = Vec::with_capacity(64);
        loop {
            let timeout = self.respawn_at.map_or(SWEEP_INTERVAL, |t| {
                t.saturating_duration_since(Instant::now())
            });
            let ts =
                rustix::event::Timespec::try_from(timeout).unwrap_or(rustix::event::Timespec {
                    tv_sec: 5,
                    tv_nsec: 0,
                });
            events.clear();
            match epoll::wait(
                &self.epoll,
                rustix::buffer::spare_capacity(&mut events),
                Some(&ts),
            ) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
            // Reap first: every wakeup (pidfd readiness or timeout) sweeps zombies.
            self.sweep();
            for ev in &events {
                let tag = ev.data.u64();
                match tag {
                    TAG_LISTENER => self.accept(),
                    TAG_CLIENT => self.client_ready(ev.flags),
                    TAG_RT => {} // reaped by sweep() above
                    t => {
                        // Slot pidfd fired: the sweep reaped it; stop polling. The epoch
                        // guards against a same-batch `Remove` + `Store` reusing index i.
                        if let Some((i, epoch)) = decode_slot_tag(t) {
                            if self.table.epoch(i) == Some(epoch) {
                                self.unpoll(i);
                            }
                        }
                    }
                }
            }
            if self.respawn_at.is_some_and(|t| Instant::now() >= t) {
                self.respawn_at = None;
                if let Err(e) = self.spawn_rt() {
                    emit!("RK anchor rt_spawn_failed err={e}");
                    self.respawn_at = Some(Instant::now() + self.cfg.respawn_delay);
                }
            }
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
        });
        Ok(())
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
            if let Some(rt) = self.rt.take() {
                // Best-effort epoll deregistration; fd is about to be closed on drop.
                #[allow(clippy::let_underscore_must_use)]
                let _ = epoll::delete(&self.epoll, &rt.pidfd);
            }
            self.drop_client("rt_exited");
            emit!(
                "RK anchor rt_exit gen={} pid={pid} status={raw:#x} respawn_in_ms={}",
                self.generation,
                self.cfg.respawn_delay.as_millis()
            );
            self.respawn_at = Some(Instant::now() + self.cfg.respawn_delay);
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
        // Reaped before rt parked it (or an orphaned grandchild): remember briefly.
        if let Some(e) = self.early.get_mut(self.early_next) {
            *e = Some((pid, raw));
        }
        self.early_next = (self.early_next + 1) % EARLY_RING;
        self.orphans_reaped += 1;
    }

    /// Consumes the newest early-ring status for `pid`, but only if `pidfd` provably
    /// refers to a process this anchor already reaped. A still-running process or a
    /// not-yet-reaped zombie with the same (recycled) pid never inherits it.
    fn take_early(&mut self, pid: i32, pidfd: BorrowedFd<'_>) -> Option<i32> {
        if pid == 0 {
            return None;
        }
        let newest_first =
            (0..EARLY_RING).map(|k| (self.early_next + EARLY_RING - 1 - k) % EARLY_RING);
        let mut found = None;
        for k in newest_first {
            if let Some(e) = self.early.get_mut(k) {
                if e.is_some_and(|(p, _)| p == pid) {
                    found = e.take().map(|(_, raw)| raw);
                    break;
                }
            }
        }
        let raw = found?;
        match verify_early_reaped(pidfd) {
            Ok(()) => Some(raw),
            Err(reason) => {
                emit!("RK anchor early_stale pid={pid} reason={reason}");
                None
            }
        }
    }

    fn unpoll(&mut self, i: usize) {
        if let Some(slot) = self.table.get_mut(i) {
            if slot.polled {
                // Best-effort epoll deregistration before dropping/reaping slot.
                #[allow(clippy::let_underscore_must_use)]
                let _ = epoll::delete(&self.epoll, &slot.fds[0]);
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
                    continue; // `fd` dropped (closed)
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
                continue; // `fd` dropped (closed); the live rt connection is untouched
            }
            // The current rt (re)connected: it replaces its own previous connection.
            self.drop_client("rt_reconnected");
            if let Some(sz) = self.cfg.client_sndbuf {
                // Best-effort SO_SNDBUF tuning; kernel clamps or rejects on restricted envs.
                #[allow(clippy::let_underscore_must_use)]
                let _ = rustix::net::sockopt::set_socket_send_buffer_size(&fd, sz);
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
            // Best-effort epoll deregistration; client fd is closed immediately on drop.
            #[allow(clippy::let_underscore_must_use)]
            let _ = epoll::delete(&self.epoll, &c.fd);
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

    /// Sends an unsolicited/ack record; a stalled (full) or broken client is dropped
    /// instead of blocking the loop.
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
                Err(_) => return self.drop_client("recv_failed"),
            }
        }
    }

    fn handle(&mut self, msg: Msg, mut fds: wire::Fds) {
        match msg.op {
            Op::Store => self.store(msg, &mut fds),
            Op::Remove => {
                if let Some(i) = self.table.find(&msg.id) {
                    self.unpoll(i);
                    self.table.take(i);
                }
            }
            Op::LogError => {
                let i = self.table.find(&msg.id);
                let slot = i.and_then(|i| self.table.get_mut(i));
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
            Op::Hello => {
                if let Some(c) = self.client.as_mut() {
                    c.replay = Some(Replay { next: 0, sent: 0 });
                }
                self.pump_replay();
            }
            Op::Sync => {
                if msg.flags & wire::flags::BOOTSTRAPPED != 0 {
                    self.bootstrapped = true;
                }
                let ack = self.summary(Op::SyncAck, self.table.len());
                self.send_or_drop(&ack);
            }
            _ => emit!("RK anchor unexpected_op op={:?}", msg.op),
        }
    }

    /// `End`/`SyncAck`: `aux` = count, `aux2` = capacity, `flags` = bootstrapped.
    fn summary(&self, op: Op, count: usize) -> Msg {
        Msg {
            aux: u32::try_from(count).unwrap_or(u32::MAX),
            aux2: u32::try_from(self.table.capacity()).unwrap_or(u32::MAX),
            flags: if self.bootstrapped {
                wire::flags::BOOTSTRAPPED
            } else {
                0
            },
            ..Msg::bare(op)
        }
    }

    /// Parks a container and always answers with `StoreAck` or `StoreRejected`.
    ///
    /// Transactional: the slot (and the removal of a same-id predecessor) only stands
    /// once `StoreAck` was actually sent. On a failed ack send the new slot is evicted
    /// (fds closed), the predecessor restored, and only then is the client dropped.
    fn store(&mut self, msg: Msg, fds: &mut wire::Fds) {
        let Some(fds3) = fds.take3() else {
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
        let status = self.take_early(msg.pid, fds3[0].as_fd());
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
            // Roll back first, then drop: rt sees EOF, rolls its launch back, and the
            // table no longer claims a container rt never committed.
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
        let mut blocked = false;
        let mut failed = false;
        if let Some(c) = self.client.as_ref() {
            while r.next < self.table.capacity() {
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
                    let fds: [BorrowedFd<'_>; 3] = [
                        slot.fds[0].as_fd(),
                        slot.fds[1].as_fd(),
                        slot.fds[2].as_fd(),
                    ];
                    match wire::send(&c.fd, &msg, &fds) {
                        Ok(()) => r.sent += 1,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            blocked = true;
                            break;
                        }
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }
                r.next += 1;
            }
            if !blocked && !failed {
                let end = self.summary(Op::End, usize::try_from(r.sent).unwrap_or(0));
                match wire::send(&c.fd, &end, &[]) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => blocked = true,
                    Err(_) => failed = true,
                }
            }
        }
        if failed {
            return self.drop_client("replay_send_failed");
        }
        let done = !blocked;
        if let Some(c) = self.client.as_mut() {
            c.replay = if done { None } else { Some(r) };
            if c.want_out != blocked {
                let mut interest = epoll::EventFlags::IN | epoll::EventFlags::RDHUP;
                if blocked {
                    interest |= epoll::EventFlags::OUT;
                }
                if epoll::modify(
                    &self.epoll,
                    &c.fd,
                    epoll::EventData::new_u64(TAG_CLIENT),
                    interest,
                )
                .is_ok()
                {
                    c.want_out = blocked;
                }
            }
        }
        if done {
            emit!(
                "RK anchor replayed gen={} entries={} orphans_reaped={} bootstrapped={}",
                self.generation,
                r.sent,
                self.orphans_reaped,
                u8::from(self.bootstrapped)
            );
        }
    }
}

/// Proves that the process behind `pidfd` has exited **and** was already reaped (by
/// this anchor, the only reaper of re-parented payloads), so an early-ring status for
/// its pid is really its own and not a recycled pid's.
///
/// 1. `poll(pidfd)` readable ⇔ exited (zombie or reaped); `EINTR` is retried.
/// 2. `waitid(P_PIDFD, WEXITED | WNOHANG | WNOWAIT)` must fail with `ECHILD` (no longer
///    waitable ⇒ already reaped); `EINTR` is retried. A waitable zombie, "no state
///    change", or any other error rejects the status (fail closed: 137 beats a lie).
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
    // Best-effort rollback kill + reap while returning original setup error.
    drop(child.kill());
    drop(child.wait());
    err
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn slot(id: &str, pid: i32) -> Slot {
        let (r1, _) = pipe_cloexec();
        let (r2, _) = pipe_cloexec();
        let (r3, _) = pipe_cloexec();
        Slot {
            id: ContainerId::new(id).unwrap(),
            pid,
            fds: [r1, r2, r3],
            status: None,
            polled: false,
            log_error: false,
        }
    }

    fn cfg(max_slots: usize, rt: &[&str]) -> AnchorConfig {
        AnchorConfig {
            socket_name: String::new(),
            rt_argv: rt.iter().map(OsString::from).collect(),
            respawn_delay: Duration::from_millis(1),
            max_slots,
            client_sndbuf: None,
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
        let mut a = Anchor::new(cfg(max_slots, &["rt"]), listener).unwrap();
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

    /// `O_CLOEXEC` pipe: a child spawned concurrently by another test must never keep
    /// a read end alive past its `exec`.
    fn pipe_cloexec() -> (OwnedFd, OwnedFd) {
        rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap()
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
                        Some(rustix::io::Errno::PIPE.raw_os_error()),
                        "{e}"
                    );
                    return;
                }
                Ok(()) => assert!(Instant::now() < deadline, "read end still open"),
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn fds3() -> (wire::Fds, [OwnedFd; 3]) {
        let (r1, w1) = pipe_cloexec();
        let (r2, w2) = pipe_cloexec();
        let pidfd =
            rustix::process::pidfd_open(rustix::process::getpid(), PidfdFlags::empty()).unwrap();
        let (r3, w3) = pipe_cloexec();
        drop(r3);
        (wire::Fds([Some(pidfd), Some(r1), Some(r2)]), [w1, w2, w3])
    }

    fn recv1(peer: &OwnedFd) -> Msg {
        wire::recv(peer).unwrap().unwrap().0
    }

    #[test]
    fn table_is_bounded_and_reuses_slots() {
        let mut t = FdTable::with_capacity(2);
        assert!(t.is_empty());
        assert_eq!(t.insert(slot("a", 10)), Ok(0));
        assert_eq!(t.insert(slot("b", 11)), Ok(1));
        assert_eq!(t.insert(slot("c", 12)), Err(TableFull));
        assert_eq!(t.len(), 2);
        assert_eq!(t.find(&ContainerId::new("b").unwrap()), Some(1));
        assert_eq!(t.find_pid(10), Some(0));
        let e0 = t.epoch(0).unwrap();
        assert!(t.take(0).is_some());
        assert_eq!(t.insert(slot("c", 12)), Ok(0));
        assert_ne!(t.epoch(0), Some(e0), "reuse bumps the epoch");
        let ids: Vec<_> = t.iter().map(|s| s.id.as_str().to_owned()).collect();
        assert_eq!(ids, ["c", "b"]);
        t.get_mut(1).unwrap().status = Some(42 << 8);
        assert_eq!(t.get(1).unwrap().status, Some(42 << 8));
    }

    #[test]
    fn slot_tags_carry_epoch_and_never_collide_with_fixed_tags() {
        for (i, e) in [(0, 1), (255, 7), (4096, EPOCH_MASK)] {
            let t = slot_tag(i, e);
            assert!(![TAG_LISTENER, TAG_CLIENT, TAG_RT].contains(&t));
            assert_eq!(decode_slot_tag(t), Some((i, e)));
        }
        assert_eq!(decode_slot_tag(TAG_CLIENT), None);
        assert_ne!(
            slot_tag(3, 1),
            slot_tag(3, 2),
            "stale event for reused slot"
        );
    }

    #[test]
    fn peer_authorization() {
        assert_eq!(authorize(100, 0, 0, Some(100)), Ok(()));
        assert_eq!(authorize(101, 0, 0, Some(100)), Err(PeerReject::Pid));
        assert_eq!(authorize(100, 1000, 0, Some(100)), Err(PeerReject::Uid));
        assert_eq!(authorize(100, 0, 0, None), Err(PeerReject::Pid));
    }

    #[test]
    fn config_rejects_count_over_max_slots() {
        assert!(cfg(26, &["rt", "--count", "26"]).validate().is_ok());
        let e = cfg(2, &["rt", "--count", "3"]).validate().unwrap_err();
        assert!(e.contains("exceeds"), "{e}");
        assert!(cfg(0, &["rt"]).validate().is_err());
        assert!(cfg(4, &["rt", "--count", "x"]).validate().is_err());
    }

    /// `Store` is always answered; a full table is an explicit `StoreRejected` and the
    /// refused fds are closed (the writer sees `EPIPE`), never silently parked.
    #[test]
    fn store_ack_and_table_full_rejection() {
        let (mut a, peer) = anchor_with_client(1, None);
        let id = |s| ContainerId::new(s).unwrap();
        let (fds, _w) = fds3();
        a.handle(Msg::for_id(Op::Store, id("c00"), 0), fds);
        let ack = recv1(&peer);
        assert_eq!((ack.op, ack.id, ack.aux), (Op::StoreAck, id("c00"), 0));

        let (fds, w) = fds3();
        a.handle(Msg::for_id(Op::Store, id("c01"), 0), fds);
        let rej = recv1(&peer);
        assert_eq!(rej.op, Op::StoreRejected);
        assert_eq!(rej.id, id("c01"));
        assert_eq!(rej.aux, wire::reject::TABLE_FULL);
        assert_eq!(rej.aux2, 1);
        assert_eq!(a.table.len(), 1);
        let [w1, _, _] = w;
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

    /// A stalled rt (nobody reads, send buffer full) is dropped instead of blocking.
    #[test]
    fn stalled_client_is_dropped_not_blocked() {
        let (mut a, _peer) = anchor_with_client(4, Some(4096));
        a.table.insert(slot("c00", 4242)).unwrap();
        let mut notes = 0;
        while a.client.is_some() {
            a.reaped(4242, 9); // pushes an unsolicited `Reaped`
            notes += 1;
            assert!(notes < 100_000, "client never dropped");
        }
        assert!(notes > 1);
        assert_eq!(a.table.get(0).unwrap().status, Some(9), "reaping continued");
    }

    /// Replay larger than the socket buffer resumes on `EPOLLOUT` and completes.
    #[test]
    fn replay_resumes_after_eagain() {
        let n = 48;
        let (mut a, peer) = anchor_with_client(64, Some(4096));
        for k in 0..n {
            a.table.insert(slot(&format!("c{k:02}"), 1000 + k)).unwrap();
        }
        a.bootstrapped = true;
        a.handle(Msg::bare(Op::Hello), wire::Fds::default());
        let (mut entries, mut end) = (0, None);
        let mut rounds = 0;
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
        assert_eq!(end.op, Op::End);
        assert_eq!(entries, n);
        assert_eq!(end.aux, u32::try_from(n).unwrap());
        assert_eq!(end.aux2, 64);
        assert_eq!(end.flags, wire::flags::BOOTSTRAPPED);
        assert!(
            rounds > 0,
            "4 KiB buffer must have forced at least one EAGAIN"
        );
        assert!(a.client.as_ref().unwrap().replay.is_none());
    }

    /// The early ring is consumed on match and never hands a stale status to a
    /// still-running process that reuses the pid.
    #[test]
    fn early_ring_take_and_pid_reuse_guard() {
        let (mut a, _peer) = anchor_with_client(4, None);
        // Live process: a recorded status for its pid is stale (pid reuse).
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

        // Dead + already reaped (ECHILD for waitid): the recorded status is valid.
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
            "entry is consumed exactly once"
        );

        // Exited but NOT yet reaped (still waitable): only ECHILD proves the ring entry
        // belongs to this process, so a waitable zombie is refused.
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

    /// Regression (R3 #1): a payload that exits with 7 and is reaped by the anchor
    /// *before* rt's `Store` gets its raw status back in `StoreAck`, so rt resolves
    /// `code=7` through the `< 6.15` path immediately — never the 137 it degraded to
    /// after the 500 ms `Reaped`-note deadline (no `Reaped` note ever follows).
    #[test]
    fn store_ack_carries_status_reaped_before_store() {
        use crate::exitinfo::{
            ExitInfoSupport, ExitResolution, ExitSource, IoctlOutcome, WaitStatus,
        };
        let (mut a, peer) = anchor_with_client(4, None);
        let id = ContainerId::new("c07").unwrap();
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
        let fds = wire::Fds([Some(pidfd), Some(r1), Some(r2)]);
        a.handle(Msg::for_id(Op::Store, id, pid), fds);

        let ack = recv1(&peer);
        assert_eq!((ack.op, ack.id, ack.pid), (Op::StoreAck, id, pid));
        assert_eq!(ack.status, Some(7 << 8), "early status rides in StoreAck");
        let slot = a.table.get(usize::try_from(ack.aux).unwrap()).unwrap();
        assert_eq!(slot.status, Some(7 << 8));
        assert!(!slot.polled, "already reaped: never polled");
        // rt side (`--exit-info fallback`): resolves on the first try, deadline not hit.
        let res = crate::exitinfo::resolve_exit(
            ExitInfoSupport::IoctlWithoutExit,
            IoctlOutcome::NoExitBit,
            ack.status,
            false,
        );
        assert_eq!(
            res,
            ExitResolution::Resolved {
                status: WaitStatus::Exited(7),
                source: ExitSource::AnchorWaitid,
            }
        );
        // Without the StoreAck status the same exit used to degrade to 137.
        let old = crate::exitinfo::resolve_exit(
            ExitInfoSupport::IoctlWithoutExit,
            IoctlOutcome::NoExitBit,
            None,
            true,
        );
        assert_eq!(old, ExitResolution::Unknown);
    }

    /// Regression (R3 #2): if `StoreAck` cannot be sent (`EAGAIN` on a full buffer, or
    /// a dead peer), the just-inserted slot is evicted (fds closed) and a replaced
    /// same-id slot restored *before* the client is dropped: the table is unchanged.
    #[test]
    fn store_ack_send_failure_evicts_new_slot() {
        let id = |s| ContainerId::new(s).unwrap();
        for dead_peer in [false, true] {
            let (mut a, peer) = anchor_with_client(4, Some(4096));
            a.table.insert(slot("c00", 4242)).unwrap();
            let epoch0 = a.table.epoch(0);
            if dead_peer {
                // shutdown(2), not close: a sibling test's fork may still hold a dup of
                // `peer`, but the socket itself now refuses data (EPIPE).
                rustix::net::shutdown(&peer, rustix::net::Shutdown::Both).unwrap();
            } else {
                // Fill the anchor→rt buffer (rt not reading) until the next send blocks.
                let fd = &a.client.as_ref().unwrap().fd;
                let mut n = 0;
                while wire::send(fd, &Msg::bare(Op::Reaped), &[]).is_ok() {
                    n += 1;
                    assert!(n < 1_000_000, "send buffer never filled");
                }
            }

            // New id: evicted, its parked fds closed (the writer sees EPIPE).
            let (fds, w) = fds3();
            a.handle(Msg::for_id(Op::Store, id("c01"), 0), fds);
            assert!(a.client.is_none(), "client dropped after rollback");
            assert_eq!(a.table.len(), 1, "table unchanged");
            assert_eq!(a.table.find(&id("c01")), None);
            assert_eq!(a.table.find(&id("c00")), Some(0));
            assert_eq!(a.table.epoch(0), epoch0, "untouched slot not re-inserted");
            let [w1, _, _] = w;
            assert_reader_closed(w1); // the evicted slot's pipe read end was closed

            // Same id replacing c00: c00 (pid 4242) is restored at its index.
            let (mut a, peer) = anchor_with_client(4, Some(4096));
            a.table.insert(slot("c00", 4242)).unwrap();
            rustix::net::shutdown(&peer, rustix::net::Shutdown::Both).unwrap();
            let (fds, _w) = fds3();
            a.handle(Msg::for_id(Op::Store, id("c00"), 0), fds);
            assert_eq!(a.table.len(), 1);
            assert_eq!(a.table.find(&id("c00")), Some(0));
            assert_eq!(a.table.get(0).unwrap().pid, 4242, "predecessor restored");
        }
    }

    /// Regression (R3 #4): a `LogError` from one rt generation is persisted in the slot
    /// and replayed to the next as `Entry.flags & LOG_ERROR` (pid must match).
    #[test]
    fn log_error_is_sticky_across_replay() {
        let (mut a, peer) = anchor_with_client(4, None);
        let id = |s| ContainerId::new(s).unwrap();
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
        assert_eq!((e0.op, e0.id), (Op::Entry, id("c00")));
        assert_eq!(e0.flags & wire::flags::LOG_ERROR, wire::flags::LOG_ERROR);
        assert_eq!((e1.op, e1.id), (Op::Entry, id("c01")));
        assert_eq!(e1.flags & wire::flags::LOG_ERROR, 0, "stale pid ignored");
        assert_eq!(recv1(&peer).op, Op::End);
    }
}
