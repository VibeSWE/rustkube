//! `rustkube-rt`: single-threaded `epoll` supervisor (no Tokio, no threads).
//!
//! Startup: probe `PIDFD_INFO_EXIT`, connect to the anchor, `Hello` → adopt every
//! replayed `Entry` (pidfd + stdio pipes), resolve exits that happened while no rt was
//! alive, then — unless the anchor reports the initial launch already completed
//! (`End.flags & BOOTSTRAPPED`) — launch every missing container of the initial set via
//! `rustkube-launch`. Steady state: one `epoll_wait` over every pidfd and pipe; pipe
//! bytes become CRI log lines (`<ts> <stream> <F|P> <msg>`), pidfd readiness becomes an
//! exit resolved through `PIDFD_INFO_EXIT` (with the anchor's `waitid` status as the
//! `< 6.15` fallback).
//!
//! Launch commit protocol: a container counts as launched only after the anchor
//! answered `StoreAck`. Any failure before that (`Launched` missing, `Store` send
//! error, `StoreRejected`) rolls the payload back: `SIGKILL` via its pidfd, wait for it
//! to exit (the anchor reaps it), `cgroup.kill` + `rmdir` of its leaf. The anchor
//! mirrors this: a `StoreAck` it cannot send evicts the slot it just inserted, so a
//! rolled-back launch never lingers in the table and the next rt re-launches it.
//!
//! A payload the anchor reaped *before* `Store` arrives (it exits right after launch)
//! has its raw status returned in `StoreAck.status`; rt adopts it with that status, so
//! the `< 6.15` path resolves the true code instead of 137 (no `Reaped` note follows).
//!
//! Log completeness (`finished logs=`): `complete` only for containers this rt
//! generation supervised from launch with no failed append. A container adopted from
//! replay is at best `complete(gen_observed)`: the previous rt was killed, and bytes it
//! had already `read(2)` (incl. a partial line) may be gone. Any failed append (this or
//! a previous generation, persisted in the anchor via `LogError`) is `incomplete(..)`.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use rustix::event::epoll;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};

use crate::emit;
use crate::exitinfo::{
    self, ExitInfoSupport, ExitResolution, ExitSource, IoctlOutcome, KernelVersion, WaitStatus,
};
use crate::launch::{self, DEFAULT_PATH, NsMode, flags};
use crate::util::push_cri_line;
use crate::wire::{self, ContainerId, Msg, Op};

/// rt configuration.
#[derive(Clone, Debug)]
pub struct RtConfig {
    /// Abstract socket name of the anchor.
    pub anchor: String,
    /// Path of `rustkube-launch`.
    pub launch_bin: PathBuf,
    /// Size of the initial container set (`c00`..), launched until the anchor reports
    /// `BOOTSTRAPPED`.
    pub count: usize,
    /// CRI log directory (`<id>.log`).
    pub log_dir: PathBuf,
    /// Directory the payload polls for `<id>.exit` (test control).
    pub ctl_dir: PathBuf,
    /// Payload tick interval (`sleep` argument).
    pub interval: String,
    /// Isolation mode.
    pub ns: NsMode,
    /// cgroup v2 parent for container leaves.
    pub cgroup_parent: Option<PathBuf>,
    /// Generation (1 = first start, >1 = respawned by the anchor).
    pub generation: u32,
    /// Test knob (`--exit-info fallback`): ignore `PIDFD_INFO_EXIT` and run the `< 6.15`
    /// anchor-status path on any kernel.
    pub force_fallback: bool,
    /// Test knob (`--exit-before-store ID`): before `Store`ing `ID`, wait (≤ 5 s) for
    /// its payload to exit, so the anchor reaps it *before* the `Store` (early ring →
    /// `StoreAck.status`). Pair with a pre-written `$RK_CTL/ID.exit`.
    pub exit_before_store: Option<ContainerId>,
}

/// Payload run as pid 1 of each container: ticks on stdout + stderr, exits 42 on
/// `SIGTERM` (trap ⇒ handler installed, so the pid-ns init accepts the signal), and
/// exits with the code in `$RK_CTL/$RK_ID.exit` when that file appears.
pub const PAYLOAD: &str = r#"trap 'echo "$RK_ID SIGTERM -> exit 42" >&2; exit 42' TERM
i=0
while :; do
  echo "$RK_ID tick $i"
  echo "$RK_ID err $i" >&2
  if [ -e "$RK_CTL/$RK_ID.exit" ]; then exit "$(cat "$RK_CTL/$RK_ID.exit")"; fi
  i=$((i+1))
  sleep "$RK_INTERVAL"
done"#;

/// Re-check period for exits awaiting publication / the anchor's `Reaped` note.
const PENDING_TICK: Duration = Duration::from_millis(10);
/// Bytes after which an unterminated line is flushed as a CRI partial (`P`) record.
const MAX_PARTIAL: usize = 16 * 1024;
/// Container tags always carry kind 1..=3 in the low bits, so 0 is free.
const TAG_ANCHOR: u64 = 0;
/// CRI log files: owner rw, group r (never world-readable: logs may carry secrets).
pub const LOG_FILE_MODE: u32 = 0o640;
/// CRI log directory: owner rwx, group rx.
pub const LOG_DIR_MODE: u32 = 0o750;
/// `--exit-before-store`: how long to wait for the payload to exit.
const EXIT_BEFORE_STORE_WAIT: Duration = Duration::from_secs(5);
/// Rollback: how long to wait for a `SIGKILL`ed, uncommitted payload to exit.
const ROLLBACK_WAIT: Duration = Duration::from_secs(2);

#[derive(Debug)]
struct Stream {
    fd: Option<OwnedFd>,
    partial: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Running,
    ExitPending(Instant),
    Exited,
}

#[derive(Debug)]
struct Container {
    id: ContainerId,
    pid: i32,
    pidfd: OwnedFd,
    streams: [Stream; 2],
    log: File,
    log_write_errors: u32,
    /// Adopted from replay (a previous rt generation was killed while supervising it).
    recovered: bool,
    /// The anchor replayed `LOG_ERROR`: a previous generation failed an append.
    prior_log_error: bool,
    /// `LogError` already persisted in the anchor (sent at most once per container).
    log_error_reported: bool,
    state: State,
    anchor_status: Option<i32>,
    /// Kubernetes exit code once resolved.
    exit_code: Option<i32>,
}

/// How a container entered this rt generation.
#[derive(Clone, Copy, Debug)]
struct Origin {
    /// Raw status the anchor already holds (`Entry.status` / `StoreAck.status`).
    anchor_status: Option<i32>,
    /// From replay (vs. launched by this generation).
    recovered: bool,
    /// `Entry.flags & LOG_ERROR`.
    prior_log_error: bool,
}

/// What the anchor told us in `End`.
#[derive(Clone, Copy, Debug)]
struct ReplaySummary {
    capacity: usize,
    bootstrapped: bool,
}

struct Rt {
    cfg: RtConfig,
    epoll: OwnedFd,
    anchor: OwnedFd,
    support: ExitInfoSupport,
    /// Indices are epoll tags and are never reused; a finished container's slot
    /// becomes `None`, which drops its pidfd, pipes and log file.
    containers: Vec<Option<Container>>,
    buf: Vec<u8>,
    out: Vec<u8>,
}

/// Runs rt until the anchor connection closes.
///
/// # Errors
/// Setup failures (probe, connect, replay), an uncommitted launch (rolled back), or
/// fatal epoll errors.
pub fn run(cfg: RtConfig) -> io::Result<()> {
    let pid = rustix::process::getpid().as_raw_nonzero().get();
    emit!("RK rt start gen={} pid={pid}", cfg.generation);
    let (kernel, release) = KernelVersion::running();
    let mut probe_cmd = Command::new(std::env::current_exe()?);
    probe_cmd
        .args(["--probe-exit", "42"])
        .env_clear()
        .stdin(Stdio::null());
    let probe = exitinfo::probe(&mut probe_cmd, 42)?;
    let support = if cfg.force_fallback {
        ExitInfoSupport::IoctlWithoutExit
    } else {
        probe.support
    };
    emit!(
        "RK rt kernel uname={release} expected={} probe={} ioctl={:?} effective={}",
        kernel.map_or("unparsed", |k| ExitInfoSupport::expected_for(k).as_str()),
        probe.support.as_str(),
        probe.outcome,
        if cfg.force_fallback {
            "forced-fallback"
        } else {
            support.as_str()
        }
    );
    prepare_log_dir(&cfg.log_dir)?;
    let anchor = connect(&cfg.anchor)?;
    let ep = epoll::create(epoll::CreateFlags::CLOEXEC)?;
    let mut rt = Rt {
        cfg,
        epoll: ep,
        anchor,
        support,
        containers: Vec::new(),
        buf: vec![0; 64 * 1024],
        out: Vec::with_capacity(64 * 1024),
    };
    let summary = rt.recover()?;
    if summary.bootstrapped {
        emit!(
            "RK rt bootstrap=skipped gen={} reason=anchor_bootstrapped",
            rt.cfg.generation
        );
    } else {
        rt.launch_initial(summary)?;
    }
    epoll::add(
        &rt.epoll,
        &rt.anchor,
        epoll::EventData::new_u64(TAG_ANCHOR),
        epoll::EventFlags::IN | epoll::EventFlags::RDHUP,
    )?;
    rt.event_loop()
}

fn connect(name: &str) -> io::Result<OwnedFd> {
    let addr = SocketAddrUnix::new_abstract_name(name.as_bytes())?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let s = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        match rustix::net::connect(&s, &addr) {
            Ok(()) => return Ok(s),
            Err(e) if Instant::now() < deadline => {
                emit!("RK rt connect_retry err={e}");
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn set_nonblocking(fd: &OwnedFd) -> io::Result<()> {
    let fl = rustix::fs::fcntl_getfl(fd)?;
    rustix::fs::fcntl_setfl(fd, fl | rustix::fs::OFlags::NONBLOCK)?;
    Ok(())
}

fn tag(idx: usize, kind: u64) -> u64 {
    #[allow(clippy::cast_possible_truncation)]
    let i = idx as u64;
    (i << 2) | kind
}

/// Creates the CRI log directory (`0750`) and tightens a pre-existing one to exactly
/// `0750` via `fchmod` on the opened directory fd (no path-based `chmod` TOCTOU).
///
/// # Errors
/// `mkdir`/`open`/`fchmod` failure.
pub fn prepare_log_dir(dir: &Path) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(LOG_DIR_MODE)
        .create(dir)?;
    let fd = rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(LOG_DIR_MODE))?;
    Ok(())
}

/// Opens (creating `0640`) a CRI log for appending; refuses to follow a symlink. A
/// pre-existing file (e.g. an old `0644` log) is tightened to exactly `0640` with
/// `fchmod` on the opened fd, so umask and earlier modes never widen it.
///
/// # Errors
/// `ELOOP` if `path` is a symlink, or any `open(2)`/`fchmod(2)` error.
pub fn open_log(path: &Path) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags};
    let fd = rustix::fs::open(
        path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(LOG_FILE_MODE),
    )?;
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(LOG_FILE_MODE))?;
    Ok(File::from(fd))
}

/// Initial-set ids still to launch, or an error if the set cannot fit the anchor's
/// fixed table (checked before anything is spawned).
///
/// # Errors
/// `count > capacity`.
pub fn plan_initial_launch(
    count: usize,
    capacity: usize,
    present: impl Fn(&ContainerId) -> bool,
) -> Result<Vec<ContainerId>, String> {
    if count > capacity {
        return Err(format!("count={count} exceeds anchor max_slots={capacity}"));
    }
    let mut ids = Vec::with_capacity(count);
    for n in 0..count {
        let id = ContainerId::new(&format!("c{n:02}")).ok_or("bad generated id")?;
        if !present(&id) {
            ids.push(id);
        }
    }
    Ok(ids)
}

impl Rt {
    fn live(&self) -> impl Iterator<Item = &Container> {
        self.containers.iter().flatten()
    }

    /// `Hello` → adopt every `Entry` until `End`.
    fn recover(&mut self) -> io::Result<ReplaySummary> {
        let t0 = Instant::now();
        wire::send(&self.anchor, &Msg::bare(Op::Hello), &[])?;
        let mut entries = 0u32;
        let summary = loop {
            let Some((msg, mut fds)) = wire::recv(&self.anchor)? else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "anchor closed",
                ));
            };
            match msg.op {
                Op::Entry => {
                    let fds3 = fds
                        .take3()
                        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "entry fds"))?;
                    entries += 1;
                    let origin = Origin {
                        anchor_status: msg.status,
                        recovered: true,
                        prior_log_error: msg.flags & wire::flags::LOG_ERROR != 0,
                    };
                    self.adopt(msg.id, msg.pid, fds3, origin)?;
                }
                Op::End => {
                    break ReplaySummary {
                        capacity: usize::try_from(msg.aux2).unwrap_or(0),
                        bootstrapped: msg.flags & wire::flags::BOOTSTRAPPED != 0,
                    };
                }
                Op::Reaped => self.note_reaped(&msg),
                _ => {}
            }
        };
        // Report each adopted container, resolving crash-window exits right away.
        let (mut live, mut exited) = (0u32, 0u32);
        for i in 0..self.containers.len() {
            let Some(c) = self.containers.get_mut(i).and_then(Option::as_mut) else {
                continue;
            };
            if is_exited(&c.pidfd) {
                exited += 1;
                c.state = State::ExitPending(Instant::now());
                self.resolve_blocking(i, "recovered");
            } else {
                live += 1;
                emit!(
                    "RK rt recovered id={} pid={} state=running pidfd=ok stdout=ok stderr=ok",
                    c.id,
                    c.pid
                );
            }
        }
        for i in 0..self.containers.len() {
            self.register(i)?;
        }
        emit!(
            "RK rt recovery_done gen={} entries={entries} live={live} exited={exited} anchor_capacity={} bootstrapped={} took_us={}",
            self.cfg.generation,
            summary.capacity,
            u8::from(summary.bootstrapped),
            t0.elapsed().as_micros()
        );
        Ok(summary)
    }

    fn note_reaped(&mut self, msg: &Msg) {
        if let Some(c) = self
            .containers
            .iter_mut()
            .flatten()
            .find(|c| c.id == msg.id && c.pid == msg.pid)
        {
            c.anchor_status = msg.status;
        }
    }

    fn adopt(
        &mut self,
        id: ContainerId,
        pid: i32,
        fds: [OwnedFd; 3],
        origin: Origin,
    ) -> io::Result<usize> {
        let [pidfd, out, err] = fds;
        set_nonblocking(&out)?;
        set_nonblocking(&err)?;
        let log = open_log(&self.cfg.log_dir.join(format!("{id}.log")))?;
        self.containers.push(Some(Container {
            id,
            pid,
            pidfd,
            streams: [
                Stream {
                    fd: Some(out),
                    partial: Vec::new(),
                },
                Stream {
                    fd: Some(err),
                    partial: Vec::new(),
                },
            ],
            log,
            log_write_errors: 0,
            recovered: origin.recovered,
            prior_log_error: origin.prior_log_error,
            log_error_reported: origin.prior_log_error,
            state: State::Running,
            anchor_status: origin.anchor_status,
            exit_code: None,
        }));
        Ok(self.containers.len() - 1)
    }

    /// Registers pidfd (if still running) and both pipes in epoll.
    fn register(&mut self, i: usize) -> io::Result<()> {
        let Some(c) = self.containers.get(i).and_then(Option::as_ref) else {
            return Ok(());
        };
        if c.state == State::Running {
            epoll::add(
                &self.epoll,
                &c.pidfd,
                epoll::EventData::new_u64(tag(i, 1)),
                epoll::EventFlags::IN,
            )?;
        }
        for (k, s) in c.streams.iter().enumerate() {
            if let Some(fd) = &s.fd {
                epoll::add(
                    &self.epoll,
                    fd,
                    epoll::EventData::new_u64(tag(i, 2 + k as u64)),
                    epoll::EventFlags::IN,
                )?;
            }
        }
        Ok(())
    }

    fn prepare_cgroup_parent(&self) {
        if let Some(p) = &self.cfg.cgroup_parent {
            if std::fs::create_dir_all(p).is_ok() {
                // Best-effort controller delegation; unprivileged cgroups may already delegate or disallow it.
                drop(std::fs::write(
                    p.join("cgroup.subtree_control"),
                    "+memory +pids",
                ));
            }
        }
    }

    /// Launches every initial-set container not already adopted, then tells the anchor
    /// the initial launch is complete (`Sync{BOOTSTRAPPED}`), so a later generation never
    /// re-runs it — while a generation that crashed before that point leaves the flag
    /// clear and the next rt finishes the job (no gen-2 rt idling with 0 containers).
    fn launch_initial(&mut self, summary: ReplaySummary) -> io::Result<()> {
        let plan = match plan_initial_launch(self.cfg.count, summary.capacity, |id| {
            self.live().any(|c| c.id == *id)
        }) {
            Ok(p) => p,
            Err(e) => {
                emit!(
                    "RK rt not_ready gen={} reason=table_full {e}",
                    self.cfg.generation
                );
                return Ok(()); // supervise what exists; never report ready
            }
        };
        self.prepare_cgroup_parent();
        std::fs::create_dir_all(&self.cfg.ctl_dir)?;
        let t0 = Instant::now();
        let launched = plan.len();
        for id in plan {
            self.launch_one(id)?;
        }
        // Barrier: the anchor has parked every slot before we report ready.
        let sync = Msg {
            flags: wire::flags::BOOTSTRAPPED,
            ..Msg::bare(Op::Sync)
        };
        wire::send(&self.anchor, &sync, &[])?;
        let ack = loop {
            match wire::recv(&self.anchor)? {
                Some((m, _)) if m.op == Op::SyncAck => break m,
                Some((m, _)) if m.op == Op::Reaped => self.note_reaped(&m),
                Some(_) => {}
                None => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            }
        };
        let tracked = self.live().count();
        if usize::try_from(ack.aux).ok() != Some(tracked)
            || ack.flags & wire::flags::BOOTSTRAPPED == 0
        {
            return Err(io::Error::other(format!(
                "anchor tracks {} slots (bootstrapped={}) but rt holds {tracked}",
                ack.aux, ack.flags
            )));
        }
        emit!(
            "RK rt ready gen={} launched={launched} tracked={tracked} anchor_slots={} anchor_capacity={} took_ms={}",
            self.cfg.generation,
            ack.aux,
            ack.aux2,
            t0.elapsed().as_millis()
        );
        Ok(())
    }

    fn launch_one(&mut self, id: ContainerId) -> io::Result<()> {
        let (ours, theirs) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        let mut cmd = Command::new(&self.cfg.launch_bin);
        cmd.arg("--id").arg(id.as_str());
        cmd.arg("--ns").arg(self.cfg.ns.as_arg());
        if let Some(p) = &self.cfg.cgroup_parent {
            cmd.arg("--cgroup-parent").arg(p);
        }
        // Explicit environment: rt-internal variables (RK_RT_GENERATION, ...) never
        // reach launch or the payload (launch re-filters with its allowlist).
        cmd.args(["--", "/bin/sh", "-c", PAYLOAD])
            .env_clear()
            .env(
                "PATH",
                std::env::var_os("PATH").unwrap_or_else(|| DEFAULT_PATH.into()),
            )
            .env("RK_ID", id.as_str())
            .env("RK_CTL", &self.cfg.ctl_dir)
            .env("RK_INTERVAL", &self.cfg.interval)
            .stdin(Stdio::from(theirs))
            .stdout(Stdio::null());
        let t0 = Instant::now();
        let mut child = cmd.spawn()?;
        drop(cmd);
        let got = wire::recv(&ours);
        let launcher = child.wait()?; // the launcher exits right after sending
        let (msg, mut fds) = match got {
            Ok(Some(x)) if x.0.op == Op::Launched && x.0.id == id => x,
            other => {
                // launch rolled its payload back itself; a SIGKILLed launcher may not
                // have, so cgroup.kill the leaf as well.
                self.rollback(id, None, "no_launched");
                return Err(io::Error::other(format!(
                    "launch {id} failed: {other:?} launcher={launcher}"
                )));
            }
        };
        let Some(fds3) = fds.take3() else {
            self.rollback(id, None, "launched_without_fds");
            return Err(io::Error::new(io::ErrorKind::InvalidData, "launched fds"));
        };
        if self.cfg.exit_before_store == Some(id) {
            let exited = wait_exited(&fds3[0], EXIT_BEFORE_STORE_WAIT);
            emit!("RK rt exit_before_store id={id} payload_exited={exited}");
        }
        let store_status = match self.store(id, msg.pid, &fds3) {
            Ok(st) => st,
            Err(e) => {
                self.rollback(id, Some(&fds3[0]), "store_failed");
                return Err(e);
            }
        };
        let origin = Origin {
            anchor_status: store_status,
            recovered: false,
            prior_log_error: false,
        };
        let i = self.adopt(id, msg.pid, fds3, origin)?;
        self.register(i)?;
        emit!(
            "RK rt launched id={id} pid={} isolation={} launcher_exit={} launch_us={} store_status={}",
            msg.pid,
            flags::describe(msg.aux),
            launcher.code().unwrap_or(-1),
            t0.elapsed().as_micros(),
            store_status.map_or_else(|| "none".to_owned(), |s| format!("{s:#x}"))
        );
        Ok(())
    }

    /// `Store` + wait for the anchor's explicit `StoreAck` / `StoreRejected`. `Ok` carries
    /// `StoreAck.status`: the raw status if the anchor reaped the payload before `Store`.
    fn store(&mut self, id: ContainerId, pid: i32, fds3: &[OwnedFd; 3]) -> io::Result<Option<i32>> {
        let borrowed = [fds3[0].as_fd(), fds3[1].as_fd(), fds3[2].as_fd()];
        wire::send(&self.anchor, &Msg::for_id(Op::Store, id, pid), &borrowed)?;
        loop {
            match wire::recv(&self.anchor)? {
                Some((m, _)) if m.op == Op::StoreAck && m.id == id => return Ok(m.status),
                Some((m, _)) if m.op == Op::StoreRejected && m.id == id => {
                    let why = match m.aux {
                        wire::reject::TABLE_FULL => "table_full",
                        wire::reject::BAD_FDS => "bad_fds",
                        _ => "unknown",
                    };
                    emit!(
                        "RK rt store_rejected id={id} reason={why} anchor_capacity={}",
                        m.aux2
                    );
                    return Err(io::Error::other(format!("anchor rejected {id}: {why}")));
                }
                Some((m, _)) if m.op == Op::Reaped => self.note_reaped(&m),
                Some(_) => {}
                None => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            }
        }
    }

    /// Kills and cleans up an uncommitted payload so nothing escapes anchor tracking.
    #[cold]
    #[inline(never)]
    fn rollback(&self, id: ContainerId, pidfd: Option<&OwnedFd>, why: &str) {
        let mut exited = None;
        if let Some(fd) = pidfd {
            // Best-effort SIGKILL on uncommitted payload (ESRCH expected if already exited).
            #[allow(clippy::let_underscore_must_use)]
            let _ = rustix::process::pidfd_send_signal(fd, rustix::process::Signal::KILL);
            exited = Some(wait_exited(fd, ROLLBACK_WAIT));
        }
        let leaf = match &self.cfg.cgroup_parent {
            Some(p) => match launch::teardown_leaf(p, &id) {
                Ok(true) => "removed",
                Ok(false) => "absent",
                Err(_) => "busy",
            },
            None => "none",
        };
        emit!(
            "RK rt launch_rolled_back id={id} reason={why} payload_exited={} cgroup_leaf={leaf}",
            exited.map_or("n/a", |e| if e { "yes" } else { "timeout" })
        );
    }

    fn event_loop(&mut self) -> io::Result<()> {
        let mut events: Vec<epoll::Event> = Vec::with_capacity(128);
        loop {
            let pending = self
                .live()
                .any(|c| matches!(c.state, State::ExitPending(_)));
            let ts = rustix::event::Timespec {
                tv_sec: 0,
                tv_nsec: i64::from(PENDING_TICK.subsec_nanos()),
            };
            events.clear();
            let timeout = if pending { Some(&ts) } else { None };
            match epoll::wait(
                &self.epoll,
                rustix::buffer::spare_capacity(&mut events),
                timeout,
            ) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
            for ev in &events {
                let t = ev.data.u64();
                if t == TAG_ANCHOR {
                    if !self.anchor_ready() {
                        emit!("RK rt anchor_closed gen={} exiting", self.cfg.generation);
                        return Ok(());
                    }
                    continue;
                }
                let i = usize::try_from(t >> 2).unwrap_or(usize::MAX);
                match t & 3 {
                    1 => self.pidfd_ready(i),
                    k @ (2 | 3) => self.pipe_ready(i, usize::try_from(k - 2).unwrap_or(0)),
                    _ => {}
                }
            }
            for i in 0..self.containers.len() {
                self.try_resolve(i, "live");
                self.maybe_remove(i);
            }
        }
    }

    /// Returns `false` when the anchor connection is gone.
    fn anchor_ready(&mut self) -> bool {
        match wire::recv(&self.anchor) {
            Ok(Some((m, _))) => {
                if m.op == Op::Reaped {
                    self.note_reaped(&m);
                }
                true
            }
            Ok(None) => false,
            Err(e) => e.kind() == io::ErrorKind::WouldBlock,
        }
    }

    fn pidfd_ready(&mut self, i: usize) {
        let Some(c) = self.containers.get_mut(i).and_then(Option::as_mut) else {
            return;
        };
        if c.state != State::Running {
            return;
        }
        // Best-effort epoll deregistration once pidfd signals exit.
        #[allow(clippy::let_underscore_must_use)]
        let _ = epoll::delete(&self.epoll, &c.pidfd);
        c.state = State::ExitPending(Instant::now());
        self.try_resolve(i, "live");
    }

    /// Resolves (or keeps pending) one exit; emits the `exited` event once. Returns
    /// `true` unless the exit is still pending.
    fn try_resolve(&mut self, i: usize, how: &str) -> bool {
        let support = self.support;
        let Some(c) = self.containers.get_mut(i).and_then(Option::as_mut) else {
            return true;
        };
        let State::ExitPending(since) = c.state else {
            return true;
        };
        let outcome = exitinfo::query_exit(&c.pidfd);
        let res = exitinfo::resolve_exit(
            support,
            outcome,
            c.anchor_status,
            since.elapsed() >= support.pending_deadline(),
        );
        let (status, source) = match res {
            ExitResolution::Retry => return false,
            ExitResolution::Resolved { status, source } => (status, source),
            ExitResolution::Unknown => (
                WaitStatus::Other(exitinfo::UNKNOWN_EXIT_CODE << 8),
                ExitSource::Unknown,
            ),
        };
        c.state = State::Exited;
        c.exit_code = Some(status.k8s_exit_code());
        let ioctl_raw = match outcome {
            IoctlOutcome::Exit(raw) => format!("{raw:#x}"),
            other => format!("{other:?}"),
        };
        let anchor = c
            .anchor_status
            .map_or_else(|| "none".to_owned(), |s| format!("{s:#x}"));
        emit!(
            "RK rt exited id={} pid={} how={how} {status} k8s_exit_code={} via={} ioctl_raw={ioctl_raw} anchor_status={anchor} waited_us={}",
            c.id,
            c.pid,
            status.k8s_exit_code(),
            source.as_str(),
            since.elapsed().as_micros()
        );
        true
    }

    fn resolve_blocking(&mut self, i: usize, how: &str) {
        while !self.try_resolve(i, how) {
            std::thread::sleep(PENDING_TICK);
            // Pick up a late `Reaped` note (fallback path) without the event loop.
            if let Ok(Some((m, _))) = recv_nonblocking(&self.anchor) {
                if m.op == Op::Reaped {
                    self.note_reaped(&m);
                }
            }
        }
    }

    fn pipe_ready(&mut self, i: usize, k: usize) {
        let Some(c) = self.containers.get_mut(i).and_then(Option::as_mut) else {
            return;
        };
        let Some(s) = c.streams.get_mut(k) else {
            return;
        };
        let Some(fd) = s.fd.as_ref() else {
            return;
        };
        let n = match rustix::io::read(fd, &mut self.buf[..]) {
            Ok(n) => n,
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => return,
            Err(_) => 0,
        };
        let stream = if k == 0 { "stdout" } else { "stderr" };
        let now = SystemTime::now();
        self.out.clear();
        if n == 0 {
            // EOF: every writer (the container and its descendants) is gone.
            if !s.partial.is_empty() {
                push_cri_line(&mut self.out, now, stream, true, &s.partial);
                s.partial.clear();
            }
            if let Some(fd) = s.fd.take() {
                // Best-effort epoll deregistration before closing EOF pipe fd.
                #[allow(clippy::let_underscore_must_use)]
                let _ = epoll::delete(&self.epoll, &fd);
            }
        } else {
            let mut data = self.buf.get(..n).unwrap_or_default();
            while let Some(nl) = data.iter().position(|&b| b == b'\n') {
                let (line, rest) = data.split_at(nl);
                if s.partial.is_empty() {
                    push_cri_line(&mut self.out, now, stream, true, line);
                } else {
                    s.partial.extend_from_slice(line);
                    push_cri_line(&mut self.out, now, stream, true, &s.partial);
                    s.partial.clear();
                }
                data = rest.get(1..).unwrap_or_default();
            }
            s.partial.extend_from_slice(data);
            if s.partial.len() >= MAX_PARTIAL {
                push_cri_line(&mut self.out, now, stream, false, &s.partial);
                s.partial.clear();
            }
        }
        if !self.out.is_empty() {
            if let Err(e) = append_log(&mut c.log, &self.out, &mut c.log_write_errors) {
                // Persist the error bit in the anchor once, so a later rt generation
                // never reports this container's log as complete.
                let persisted = !c.log_error_reported
                    && wire::send(&self.anchor, &Msg::for_id(Op::LogError, c.id, c.pid), &[])
                        .is_ok();
                c.log_error_reported |= persisted;
                emit!(
                    "RK rt log_write_failed id={} stream={stream} bytes={} err={e} anchor_log_error={}",
                    c.id,
                    self.out.len(),
                    u8::from(c.log_error_reported)
                );
            }
        }
    }

    /// Exited + both pipes at EOF ⇒ logs drained ⇒ drop every per-container fd (pidfd,
    /// pipes, log file), release the anchor slot and remove the empty cgroup leaf.
    fn maybe_remove(&mut self, i: usize) {
        let Some(slot) = self.containers.get_mut(i) else {
            return;
        };
        let done = slot
            .as_ref()
            .is_some_and(|c| c.state == State::Exited && c.streams.iter().all(|s| s.fd.is_none()));
        if !done {
            return;
        }
        let Some(c) = slot.take() else {
            return;
        };
        let msg = Msg::for_id(Op::Remove, c.id, c.pid);
        // Best-effort slot release; if anchor connection closed, event loop exits.
        drop(wire::send(&self.anchor, &msg, &[]));
        let logs = log_verdict(c.log_write_errors, c.prior_log_error, c.recovered);
        let (id, pid, code) = (c.id, c.pid, c.exit_code.unwrap_or(-1));
        drop(c); // closes pidfd + pipe read ends + log file
        let leaf = match &self.cfg.cgroup_parent {
            Some(p) => match launch::teardown_leaf(p, &id) {
                Ok(true) => "removed",
                Ok(false) => "absent",
                Err(_) => "busy",
            },
            None => "none",
        };
        emit!(
            "RK rt finished id={id} pid={pid} k8s_exit_code={code} logs={logs} anchor_slot=released fds=closed cgroup_leaf={leaf}"
        );
    }
}

/// Appends CRI records; a failed `write(2)` is counted (so the container can never be
/// reported `logs=complete`) and surfaced.
///
/// # Errors
/// The `write_all` error.
pub fn append_log(log: &mut File, records: &[u8], errors: &mut u32) -> io::Result<()> {
    log.write_all(records).inspect_err(|_| {
        *errors = errors.saturating_add(1);
    })
}

/// `logs=` token for the `finished` event. Never overstates completeness:
///
/// * `complete`: launched and fully supervised by this rt generation, no failed append.
/// * `complete(gen_observed)`: adopted from replay, no failed append in this or any
///   earlier generation (anchor `LOG_ERROR` clear) — but the killed previous rt may
///   have lost bytes it had already `read(2)`, incl. a partial line (`lib.rs` finding 4).
/// * `incomplete(write_errors=N[,prior_gen_error=1])`: an append failed here and/or in
///   an earlier generation.
#[must_use]
pub fn log_verdict(write_errors: u32, prior_gen_error: bool, recovered: bool) -> String {
    match (write_errors, prior_gen_error, recovered) {
        (0, false, false) => "complete".to_owned(),
        (0, false, true) => "complete(gen_observed)".to_owned(),
        (n, false, _) => format!("incomplete(write_errors={n})"),
        (n, true, _) => format!("incomplete(write_errors={n},prior_gen_error=1)"),
    }
}

fn recv_nonblocking(sock: &OwnedFd) -> io::Result<Option<(Msg, wire::Fds)>> {
    let mut pfd = [rustix::event::PollFd::new(
        sock,
        rustix::event::PollFlags::IN,
    )];
    let zero = rustix::event::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if rustix::event::poll(&mut pfd, Some(&zero))? == 0 {
        return Ok(None);
    }
    wire::recv(sock)
}

/// pidfd readable ⇔ the process exited.
fn is_exited(pidfd: &OwnedFd) -> bool {
    wait_exited(pidfd, Duration::ZERO)
}

/// Waits up to `timeout` for `pidfd` to become readable (process exited).
fn wait_exited(pidfd: &OwnedFd, timeout: Duration) -> bool {
    let mut pfd = [rustix::event::PollFd::new(
        pidfd,
        rustix::event::PollFlags::IN,
    )];
    let ts = rustix::event::Timespec::try_from(timeout).unwrap_or(rustix::event::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    });
    rustix::event::poll(&mut pfd, Some(&ts)).is_ok_and(|n| n > 0)
}

/// Parses rt CLI arguments.
///
/// # Errors
/// Usage errors.
pub fn parse_args(
    args: impl IntoIterator<Item = OsString>,
    generation: u32,
) -> io::Result<RtConfig> {
    let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_owned());
    let mut it = args.into_iter();
    let mut cfg = RtConfig {
        anchor: String::new(),
        launch_bin: PathBuf::new(),
        count: 0,
        log_dir: PathBuf::new(),
        ctl_dir: PathBuf::new(),
        interval: "0.5".to_owned(),
        ns: NsMode::None,
        cgroup_parent: None,
        generation,
        force_fallback: false,
        exit_before_store: None,
    };
    while let Some(a) = it.next() {
        let key = a.to_str().unwrap_or("").to_owned();
        let val = it.next().ok_or_else(|| bad("flag needs a value"))?;
        let s = val.to_str().unwrap_or("").to_owned();
        match key.as_str() {
            "--anchor" => cfg.anchor = s,
            "--launch" => cfg.launch_bin = PathBuf::from(val),
            "--count" => {
                cfg.count = s
                    .parse()
                    .map_err(|e| bad(&format!("bad --count `{s}`: {e}")))?;
            }
            "--log-dir" => cfg.log_dir = PathBuf::from(val),
            "--ctl-dir" => cfg.ctl_dir = PathBuf::from(val),
            "--interval" => cfg.interval = s,
            "--ns" => cfg.ns = NsMode::parse(&s).ok_or_else(|| bad("bad --ns"))?,
            "--cgroup-parent" => cfg.cgroup_parent = Some(PathBuf::from(val)),
            "--exit-before-store" => {
                cfg.exit_before_store =
                    Some(ContainerId::new(&s).ok_or_else(|| bad("bad --exit-before-store"))?);
            }
            "--exit-info" => {
                cfg.force_fallback = match s.as_str() {
                    "auto" => false,
                    "fallback" => true,
                    _ => return Err(bad("bad --exit-info (auto|fallback)")),
                };
            }
            _ => return Err(bad("unknown rt argument")),
        }
    }
    if cfg.anchor.is_empty() || cfg.launch_bin == Path::new("") || cfg.log_dir == Path::new("") {
        return Err(bad("--anchor, --launch and --log-dir are required"));
    }
    if cfg.ctl_dir == Path::new("") {
        cfg.ctl_dir = cfg.log_dir.join("ctl");
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn parse() {
        let args = [
            "--anchor",
            "a",
            "--launch",
            "/l",
            "--count",
            "26",
            "--log-dir",
            "/d",
            "--ns",
            "root",
            "--cgroup-parent",
            "/sys/fs/cgroup/rk",
            "--exit-info",
            "fallback",
            "--exit-before-store",
            "c01",
        ]
        .map(OsString::from);
        let c = parse_args(args, 2).unwrap();
        assert_eq!(c.exit_before_store, ContainerId::new("c01"));
        assert_eq!(c.count, 26);
        assert_eq!(c.ns, NsMode::Root);
        assert_eq!(c.generation, 2);
        assert!(c.force_fallback);
        assert_eq!(c.ctl_dir, Path::new("/d/ctl"));
        assert!(parse_args(["--count", "x"].map(OsString::from), 1).is_err());
        assert!(parse_args(["--count"].map(OsString::from), 1).is_err());
        assert!(parse_args(["--exit-info", "maybe"].map(OsString::from), 1).is_err());
    }

    #[test]
    fn tags_roundtrip() {
        let t = tag(25, 3);
        assert_eq!(t >> 2, 25);
        assert_eq!(t & 3, 3);
        assert_ne!(tag(0, 1), TAG_ANCHOR);
    }

    #[test]
    fn initial_launch_plan() {
        let none = |_: &ContainerId| false;
        let ids = plan_initial_launch(3, 3, none).unwrap();
        let names: Vec<_> = ids.iter().map(ContainerId::as_str).collect();
        assert_eq!(names, ["c00", "c01", "c02"]);
        // gen-1 crashed after parking c00/c01: gen-2 launches only the remainder.
        let have = |id: &ContainerId| matches!(id.as_str(), "c00" | "c01");
        let rest = plan_initial_launch(3, 3, have).unwrap();
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].as_str(), "c02");
        // count > max_slots is refused before anything is spawned.
        let e = plan_initial_launch(27, 26, none).unwrap_err();
        assert!(e.contains("exceeds"), "{e}");
        assert!(plan_initial_launch(0, 0, none).unwrap().is_empty());
    }

    /// Logs are created `0640` and a planted symlink is never followed.
    #[test]
    fn log_open_mode_and_nofollow() {
        let dir = std::env::temp_dir().join(format!("rk-log-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("c00.log");
        let mut f = open_log(&p).unwrap();
        f.write_all(b"x\n").unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & !LOG_FILE_MODE, 0, "mode {mode:o} wider than 0640");
        assert_eq!(mode & 0o007, 0, "never world-accessible");
        let target = dir.join("secret");
        std::fs::write(&target, b"s").unwrap();
        let link = dir.join("c01.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = open_log(&link).unwrap_err();
        assert_eq!(
            err.raw_os_error(),
            Some(rustix::io::Errno::LOOP.raw_os_error())
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"s");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A failing append is surfaced and counted, so `logs=complete` is never reported
    /// for it: `/dev/full` → `ENOSPC`.
    #[test]
    fn log_write_errors_are_detected() {
        let mut errors = 0;
        let dir = std::env::temp_dir().join(format!("rk-logok-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut ok = open_log(&dir.join("ok.log")).unwrap();
        append_log(&mut ok, b"line\n", &mut errors).unwrap();
        assert_eq!(log_verdict(errors, false, false), "complete");
        std::fs::remove_dir_all(&dir).unwrap();
        let Ok(mut full) = File::options().append(true).open("/dev/full") else {
            return; // no /dev/full in this sandbox
        };
        let e = append_log(&mut full, b"line\n", &mut errors).unwrap_err();
        assert_eq!(
            e.raw_os_error(),
            Some(rustix::io::Errno::NOSPC.raw_os_error())
        );
        assert_eq!(errors, 1);
        assert_eq!(
            log_verdict(errors, false, false),
            "incomplete(write_errors=1)"
        );
    }

    /// Regression (R3 #3): reopening a pre-existing `0644` log inside a `0755` log dir
    /// tightens them to exactly `0640` / `0750` (fd-based `fchmod`), keeping contents.
    #[test]
    fn reopen_tightens_existing_log_dir_and_file_modes() {
        let dir = std::env::temp_dir().join(format!("rk-logperm-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let p = dir.join("c00.log");
        std::fs::write(&p, b"old\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();

        prepare_log_dir(&dir).unwrap();
        let mut f = open_log(&p).unwrap();
        f.write_all(b"new\n").unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&dir), LOG_DIR_MODE, "log dir {:o}", mode(&dir));
        assert_eq!(mode(&p), LOG_FILE_MODE, "log file {:o}", mode(&p));
        assert_eq!(
            std::fs::read(&p).unwrap(),
            b"old\nnew\n",
            "append, not truncate"
        );
        // Fresh paths (incl. missing parents) get the same exact modes.
        let nested = dir.join("a").join("b");
        prepare_log_dir(&nested).unwrap();
        assert_eq!(mode(&nested), LOG_DIR_MODE);
        drop(open_log(&nested.join("c01.log")).unwrap());
        assert_eq!(mode(&nested.join("c01.log")), LOG_FILE_MODE);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Regression (R3 #4): recovered containers never claim plain `complete`, and an
    /// append error from an earlier generation is remembered.
    #[test]
    fn log_verdict_is_honest_across_generations() {
        assert_eq!(log_verdict(0, false, false), "complete");
        assert_eq!(log_verdict(0, false, true), "complete(gen_observed)");
        assert_eq!(
            log_verdict(0, true, true),
            "incomplete(write_errors=0,prior_gen_error=1)"
        );
        assert_eq!(
            log_verdict(2, true, true),
            "incomplete(write_errors=2,prior_gen_error=1)"
        );
        assert_eq!(log_verdict(1, false, true), "incomplete(write_errors=1)");
    }

    /// An rt whose anchor connection is `anchor` (one end of a socketpair).
    fn test_rt(dir: &Path, anchor: OwnedFd, support: ExitInfoSupport) -> Rt {
        Rt {
            cfg: RtConfig {
                anchor: String::new(),
                launch_bin: PathBuf::new(),
                count: 0,
                log_dir: dir.to_path_buf(),
                ctl_dir: dir.to_path_buf(),
                interval: "0.5".to_owned(),
                ns: NsMode::None,
                cgroup_parent: None,
                generation: 1,
                force_fallback: true,
                exit_before_store: None,
            },
            epoll: epoll::create(epoll::CreateFlags::CLOEXEC).unwrap(),
            anchor,
            support,
            containers: Vec::new(),
            buf: vec![0; 4096],
            out: Vec::new(),
        }
    }

    fn seqpacket_pair() -> (OwnedFd, OwnedFd) {
        rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap()
    }

    /// Regression (R3 #1, rt side): a payload that exited 7 and was reaped before
    /// `Store` is adopted with `StoreAck.status`, so the forced `< 6.15` path resolves
    /// `code=7` on the first pidfd event — never 137 after the 500 ms deadline.
    #[test]
    fn store_ack_status_resolves_true_code_not_137() {
        let dir = std::env::temp_dir().join(format!("rk-early-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (ours, anchor_end) = seqpacket_pair();
        let mut rt = test_rt(&dir, ours, ExitInfoSupport::IoctlWithoutExit);
        let id = ContainerId::new("c07").unwrap();
        let mut payload = Command::new("/bin/sh")
            .args(["-c", "exit 7"])
            .spawn()
            .unwrap();
        let pid = i32::try_from(payload.id()).unwrap();
        let pidfd = rustix::process::pidfd_open(
            rustix::process::Pid::from_child(&payload),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        // Stands in for the anchor's sweep reaping it before `Store`.
        assert_eq!(payload.wait().unwrap().code(), Some(7));
        let (r1, w1) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let (r2, w2) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        drop((w1, w2));
        let ack = Msg {
            status: Some(7 << 8),
            ..Msg::for_id(Op::StoreAck, id, pid)
        };
        wire::send(&anchor_end, &ack, &[]).unwrap();

        let fds3 = [pidfd, r1, r2];
        let st = rt.store(id, pid, &fds3).unwrap();
        assert_eq!(st, Some(7 << 8));
        let (sent, fds) = wire::recv(&anchor_end).unwrap().unwrap();
        assert_eq!((sent.op, sent.id, fds.count()), (Op::Store, id, 3));
        let origin = Origin {
            anchor_status: st,
            recovered: false,
            prior_log_error: false,
        };
        let i = rt.adopt(id, pid, fds3, origin).unwrap();
        rt.register(i).unwrap();
        rt.pidfd_ready(i); // the pidfd is readable: the payload is gone
        let c = rt.containers.get(i).and_then(Option::as_ref).unwrap();
        assert_eq!(c.state, State::Exited, "resolved immediately, not pending");
        assert_eq!(c.exit_code, Some(7), "never the 137 fallback");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Regression (R3 #4, rt side): the first failed append persists `LogError` in the
    /// anchor (once), so the next generation adopts the container as incomplete.
    #[test]
    fn failed_append_reports_log_error_to_anchor_once() {
        let Ok(full) = File::options().append(true).open("/dev/full") else {
            return; // no /dev/full in this sandbox
        };
        let dir = std::env::temp_dir().join(format!("rk-logerr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (ours, anchor_end) = seqpacket_pair();
        set_nonblocking(&anchor_end).unwrap();
        let mut rt = test_rt(&dir, ours, ExitInfoSupport::IoctlWithoutExit);
        let id = ContainerId::new("c08").unwrap();
        let pidfd = rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        let (r1, w1) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let (r2, _w2) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let origin = Origin {
            anchor_status: None,
            recovered: false,
            prior_log_error: false,
        };
        let i = rt.adopt(id, 4242, [pidfd, r1, r2], origin).unwrap();
        rt.containers
            .get_mut(i)
            .and_then(Option::as_mut)
            .unwrap()
            .log = full;
        let mut w1 = File::from(w1);
        for _ in 0..2 {
            w1.write_all(b"line\n").unwrap();
            rt.pipe_ready(i, 0);
        }
        let (m, _) = wire::recv(&anchor_end).unwrap().unwrap();
        assert_eq!((m.op, m.id, m.pid), (Op::LogError, id, 4242));
        let again = wire::recv(&anchor_end).unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::WouldBlock, "sent once");
        let c = rt.containers.get(i).and_then(Option::as_ref).unwrap();
        assert_eq!(c.log_write_errors, 2);
        assert!(c.log_error_reported);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
