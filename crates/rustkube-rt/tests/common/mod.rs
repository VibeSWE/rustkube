//! Shared harness for the `harness = false` integration tests.
//!
//! * The test binary doubles as `rustkube-anchor` (`RK_TEST_ROLE=anchor`) when the real
//!   anchor binary was not built next to `rustkube-rt` (e.g. `cargo test -p
//!   rustkube-rt`); the E2E reports which one it measured.
//! * anchor + rt stdout (`RK ...` event lines) is forwarded by a reader thread over a
//!   bounded channel.
//! * Teardown never signals a numeric pid: every process is killed through a pidfd
//!   opened while it was known alive, plus `cgroup.kill` on the private test cgroup.

#![allow(
    dead_code,
    unreachable_pub,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::exit,
    clippy::missing_panics_doc,
    clippy::needless_pass_by_value
)]

use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::time::{Duration, Instant};

use rustix::process::{Pid, PidfdFlags, Signal};
use rustkube_anchor::anchor::{AnchorConfig, run as run_anchor};
use rustkube_rt::api::{ContainerSpec, Event, EventKind, SandboxSpec};
use rustkube_rt::client::Client;
use rustkube_rt::ids::{ContainerId, PodUid};

/// If this process was spawned as the anchor, runs it and returns the exit code.
#[must_use]
pub fn maybe_run_anchor() -> Option<ExitCode> {
    if std::env::var_os("RK_TEST_ROLE").as_deref() != Some("anchor".as_ref()) {
        return None;
    }
    let mut it = std::env::args_os().skip(1);
    let mut cfg = AnchorConfig {
        socket_name: String::new(),
        rt_argv: Vec::new(),
        respawn_base: Duration::from_millis(100),
        respawn_max: Duration::from_millis(400),
        max_slots: 256,
        client_sndbuf: None,
        idle_trim: None,
    };
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("--socket") => cfg.socket_name = it.next().unwrap().into_string().unwrap(),
            Some("--") => break,
            _ => {}
        }
    }
    cfg.rt_argv = it.collect();
    // SAFETY-free: the env var must not leak into rt / containers.
    Some(match run_anchor(cfg) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("test-anchor: {e}");
            ExitCode::FAILURE
        }
    })
}

/// Event-line collector.
pub struct Lines {
    rx: Receiver<String>,
    pub all: Vec<String>,
}

impl Lines {
    /// Waits for a line (seen at index `>= from`) matching `pred`.
    pub fn wait_from(
        &mut self,
        from: usize,
        what: &str,
        timeout: Duration,
        pred: impl Fn(&str) -> bool,
    ) -> String {
        let deadline = Instant::now() + timeout;
        loop {
            while let Ok(l) = self.rx.try_recv() {
                self.all.push(l);
            }
            if let Some(l) = self.all.iter().skip(from).find(|l| pred(l)) {
                return l.clone();
            }
            let left = deadline.saturating_duration_since(Instant::now());
            match self.rx.recv_timeout(left) {
                Ok(l) => self.all.push(l),
                Err(RecvTimeoutError::Timeout) => panic!(
                    "timed out waiting for {what}; last lines:\n{}",
                    self.all[self.all.len().saturating_sub(60)..].join("\n")
                ),
                Err(RecvTimeoutError::Disconnected) => panic!(
                    "anchor stdout closed waiting for {what}:\n{}",
                    self.all.join("\n")
                ),
            }
        }
    }

    /// Lines seen so far (drains the channel).
    pub fn mark(&mut self) -> usize {
        while let Ok(l) = self.rx.try_recv() {
            self.all.push(l);
        }
        self.all.len()
    }
}

/// `key=value` lookup in an event line.
#[must_use]
pub fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
}

/// Opens a pidfd (panics if the process is gone).
#[must_use]
pub fn pidfd(pid: i32) -> OwnedFd {
    rustix::process::pidfd_open(Pid::from_raw(pid).unwrap(), PidfdFlags::empty()).unwrap()
}

/// Polls `cond` every 20 ms until `timeout`.
pub fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    cond()
}

/// Live processes whose `comm` is `name`.
#[must_use]
pub fn count_comm(name: &str) -> usize {
    fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
        })
        .filter(|e| fs::read_to_string(e.path().join("comm")).is_ok_and(|c| c.trim() == name))
        .count()
}

/// Open fds of `pid`.
#[must_use]
pub fn fd_count(pid: i32) -> usize {
    fs::read_dir(format!("/proc/{pid}/fd")).map_or(0, Iterator::count)
}

/// Stack options.
pub struct Opts {
    pub isolation: &'static str,
    pub extra_rt: Vec<String>,
    pub cgroup: bool,
    /// Always run the anchor compiled into this test binary (the current
    /// `rustkube-anchor` source), never a `rustkube-anchor` binary that happens
    /// to sit next to `rustkube-rt`: `cargo test -p rustkube-rt` does not
    /// rebuild that sibling, so it can predate the anchor protocol a test
    /// exercises (e.g. the 4-fd `Store` parking a container's stdin writer).
    pub in_tree_anchor: bool,
}

/// anchor + rt under test.
pub struct Stack {
    anchor: Child,
    pub anchor_pid: i32,
    pub anchor_bin: String,
    pub dir: PathBuf,
    pub run_dir: PathBuf,
    pub log_root: PathBuf,
    pub cgroup: Option<PathBuf>,
    pub lines: Lines,
    /// pidfds of every rt generation / container, opened while alive.
    pub kill_list: Vec<OwnedFd>,
}

fn bin_override(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn rt_bin() -> PathBuf {
    if let Some(p) = bin_override("RUSTKUBE_RT_BIN") {
        return p;
    }
    let compiled = PathBuf::from(env!("CARGO_BIN_EXE_rustkube-rt"));
    if compiled.exists() {
        return compiled;
    }
    if let Ok(exe) = std::env::current_exe() {
        let sibling = exe.with_file_name("rustkube-rt");
        if sibling.exists() {
            return sibling;
        }
    }
    compiled
}

impl Stack {
    pub fn start(tag: &str, o: Opts) -> Self {
        // P0 (R4): exclusive `0700` dir; never `remove_dir_all` at startup.
        let dir = private_tempdir(tag);
        let run_dir = dir.join("run");
        let log_root = dir.join("logs");
        let cgroup = o.cgroup.then(|| {
            PathBuf::from(format!(
                "/sys/fs/cgroup/rk-e2e-{tag}-{}",
                std::process::id()
            ))
        });
        let name = format!("rk-test-anchor-{tag}-{}", std::process::id());
        let rt = rt_bin();
        let launch = bin_override("RUSTKUBE_LAUNCH_BIN")
            .unwrap_or_else(|| rt.with_file_name("rustkube-launch"));
        let explicit_anchor = bin_override("RUSTKUBE_ANCHOR_BIN");
        let real_anchor = explicit_anchor
            .clone()
            .unwrap_or_else(|| rt.with_file_name("rustkube-anchor"));
        let use_real_anchor =
            !o.in_tree_anchor && (explicit_anchor.is_some() || real_anchor.exists());
        let (mut cmd, anchor_bin) = if use_real_anchor {
            (
                Command::new(&real_anchor),
                "rustkube-anchor(release bin)".to_owned(),
            )
        } else {
            let mut c = Command::new(std::env::current_exe().unwrap());
            c.env("RK_TEST_ROLE", "anchor");
            (c, "test-binary(role=anchor)".to_owned())
        };
        let mut rt_args: Vec<OsString> = vec![
            rt.into(),
            "--anchor".into(),
            name.clone().into(),
            "--run-dir".into(),
            run_dir.clone().into(),
            "--launch".into(),
            launch.into(),
            "--isolation".into(),
            o.isolation.into(),
            "--log-root".into(),
            log_root.clone().into(),
        ];
        if let Some(cg) = &cgroup {
            rt_args.extend(["--cgroup-parent".into(), cg.clone().into()]);
        }
        rt_args.extend(o.extra_rt.iter().map(OsString::from));
        cmd.args([
            "--socket",
            &name,
            "--respawn-base-ms",
            "100",
            "--respawn-max-ms",
            "400",
            "--",
        ])
        .args(&rt_args)
        .env_remove("RK_TEST_ROLE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped());
        if use_real_anchor {
            cmd.env_remove("RK_TEST_ROLE");
        } else {
            cmd.env("RK_TEST_ROLE", "anchor");
        }
        let mut anchor = cmd.spawn().unwrap();
        let stdout = anchor.stdout.take().unwrap();
        let (tx, rx) = sync_channel(1 << 16);
        std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(move || {
                for l in BufReader::new(stdout).lines().map_while(Result::ok) {
                    if std::env::var_os("RK_TEST_ECHO").is_some() {
                        println!("{l}");
                    }
                    if tx.send(l).is_err() {
                        break;
                    }
                }
            })
            .unwrap();
        let anchor_pid = i32::try_from(anchor.id()).unwrap();
        let mut s = Self {
            anchor,
            anchor_pid,
            anchor_bin,
            dir,
            run_dir,
            log_root,
            cgroup,
            lines: Lines {
                rx,
                all: Vec::new(),
            },
            kill_list: Vec::new(),
        };
        let ready = s
            .lines
            .wait_from(0, "rt ready", Duration::from_secs(20), |l| {
                l.starts_with("RK rt ready")
            });
        s.track(field(&ready, "pid").unwrap().parse().unwrap());
        s
    }

    /// Remembers a process for teardown.
    pub fn track(&mut self, pid: i32) {
        if let Ok(fd) =
            rustix::process::pidfd_open(Pid::from_raw(pid).unwrap(), PidfdFlags::empty())
        {
            self.kill_list.push(fd);
        }
    }

    pub fn socket(&self) -> PathBuf {
        self.run_dir.join("rt.sock")
    }

    pub fn client(&self) -> Client {
        let mut last = None;
        for _ in 0..200 {
            match Client::connect(&self.socket()) {
                Ok(c) => return c,
                Err(e) => last = Some(e),
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("connect: {last:?}");
    }

    /// `kill -9` the current rt, run `in_window` while no rt is alive, and wait for
    /// the respawned generation to be ready. Returns `(old_pid, new_ready_line)`.
    pub fn kill_rt_with(&mut self, c: &mut Client, in_window: impl FnOnce()) -> (i32, String) {
        let v = c.version().unwrap();
        let fd = pidfd(v.pid);
        let mark = self.lines.mark();
        rustix::process::pidfd_send_signal(&fd, Signal::KILL).unwrap();
        let mut p = [rustix::event::PollFd::new(
            &fd,
            rustix::event::PollFlags::IN,
        )];
        let ts = rustix::event::Timespec {
            tv_sec: 5,
            tv_nsec: 0,
        };
        assert_eq!(
            rustix::event::poll(&mut p, Some(&ts)).unwrap(),
            1,
            "rt died"
        );
        in_window();
        let next = v.generation + 1;
        let ready =
            self.lines
                .wait_from(mark, "respawned rt ready", Duration::from_secs(20), |l| {
                    l.starts_with("RK rt ready")
                        && field(l, "gen") == Some(next.to_string().as_str())
                });
        self.track(field(&ready, "pid").unwrap().parse().unwrap());
        (v.pid, ready)
    }

    /// `kill -9` the current rt and wait for the respawned generation.
    pub fn kill_rt(&mut self, c: &mut Client) -> (i32, String) {
        self.kill_rt_with(c, || {})
    }

    /// Waits until the container's CRI log contains `needle`.
    pub fn wait_log(c: &mut Client, id: ContainerId, needle: &str) {
        let path = c.container_status(id).unwrap().log_path;
        assert!(
            wait_until(Duration::from_secs(10), || std::fs::read_to_string(&path)
                .is_ok_and(|l| l.contains(needle))),
            "{needle:?} never logged by {id}"
        );
    }

    pub fn sandbox(c: &mut Client, pod: &str, host: &str) -> PodUid {
        let p = PodUid::new(pod).unwrap();
        c.create_sandbox(SandboxSpec {
            pod_uid: p.clone(),
            name: pod.into(),
            namespace: "default".into(),
            hostname: host.into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        })
        .unwrap();
        p
    }

    /// Creates + starts a host-binary container running `sh -c script`.
    pub fn run_sh(
        &mut self,
        c: &mut Client,
        pod: &PodUid,
        id: &str,
        script: &str,
        tweak: impl FnOnce(&mut ContainerSpec),
    ) -> ContainerId {
        self.run_sh_with_fds(c, pod, id, script, &[], tweak)
    }

    /// Like [`Self::run_sh`], attaching `SCM_RIGHTS` mount source fds to
    /// `CreateContainer`.
    pub fn run_sh_with_fds(
        &mut self,
        c: &mut Client,
        pod: &PodUid,
        id: &str,
        script: &str,
        fds: &[std::os::fd::BorrowedFd<'_>],
        tweak: impl FnOnce(&mut ContainerSpec),
    ) -> ContainerId {
        let cid = ContainerId::new(id).unwrap();
        let mut spec = ContainerSpec {
            id: Some(cid),
            pod_uid: Some(pod.clone()),
            name: id.into(),
            argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
            env: vec![
                format!("RK_DIR={}", self.dir.display()),
                format!("RK_ID={id}"),
            ],
            ..ContainerSpec::default()
        };
        tweak(&mut spec);
        c.create_container_with_fds(spec, fds).unwrap();
        c.start_container(cid).unwrap();
        let st = c.container_status(cid).unwrap();
        self.track(st.pid);
        cid
    }

    /// The anchor's live rt pid (via the API).
    pub fn rt_pid(c: &mut Client) -> i32 {
        c.version().unwrap().pid
    }
}

/// Waits (via the client's event stream) for `ContainerExited{id}`. Other events —
/// including other containers' exits that arrive first — stay buffered in the client
/// (in order), so waiting for several exits in any order never loses one.
pub fn wait_exit(c: &mut Client, id: ContainerId, timeout: Duration) -> Event {
    let is_exit =
        |e: &Event| matches!(&e.kind, EventKind::ContainerExited { id: x, .. } if *x == id);
    match c.take_event(timeout, is_exit).unwrap() {
        Some(e) => e,
        None => panic!("no ContainerExited for {id}"),
    }
}

fn umount_tree(dir: &Path) {
    if let Ok(rd) = fs::read_dir(dir) {
        for pod in rd.flatten() {
            for ns in [
                rustkube_rt::launch::PROC_PIN_NAME,
                rustkube_rt::launch::PID_PIN_NAME,
                "net",
                "ipc",
                "uts",
                rustkube_rt::userns::USERNS_PIN_NAME,
            ] {
                let _ignored = rustix::mount::unmount(
                    pod.path().join(ns),
                    rustix::mount::UnmountFlags::DETACH,
                );
            }
        }
    }
}

/// P0-1: RAII owner of every mount a test case makes on the **host** mount
/// namespace (rootfs binds of host `/usr`, `/etc`, ...). Each mount is
/// pushed the moment it succeeds, so `Drop` — on every exit, including an
/// assertion panic unwinding through the case — lazily detaches all of
/// them in reverse order. Declare it **after** the [`Stack`] it lives
/// under: locals drop in reverse order, so the guard always runs before
/// [`Stack`]'s `Drop` (which in turn refuses to delete a tree that still
/// has a mount beneath it, see [`remove_tree_unless_mounted`]).
#[derive(Debug, Default)]
pub struct MountGuard {
    mounts: Vec<PathBuf>,
}

impl MountGuard {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind-mounts `src` on `dst` **read-only**: `MS_BIND`, tracked at once,
    /// then `MS_REMOUNT | MS_BIND | MS_RDONLY` (inherited per-mount flags
    /// kept), verified with `fstatvfs` `ST_RDONLY`. A test can never write
    /// through to the host tree, and a missed unmount cannot let a
    /// recursive delete reach host files.
    ///
    /// # Errors
    /// Any mount step; the bind (if made) stays tracked and is detached by
    /// `Drop`.
    pub fn bind_ro(&mut self, src: &Path, dst: &Path) -> std::io::Result<()> {
        rustix::mount::mount_bind(src, dst)?;
        self.mounts.push(dst.to_owned());
        let pinned = rustix::fs::open(
            dst,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        let flags = rk_mount::inherited_mount_flags(&pinned).map_err(std::io::Error::other)?
            | rustix::mount::MountFlags::BIND
            | rustix::mount::MountFlags::RDONLY;
        rustix::mount::mount_remount(
            format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&pinned)),
            flags,
            "",
        )?;
        let vfs = rustix::fs::fstatvfs(&pinned)?;
        if !vfs.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY) {
            return Err(std::io::Error::other(format!(
                "{} is still writable after the read-only remount",
                dst.display()
            )));
        }
        Ok(())
    }

    /// Mounts a fresh `tmpfs` (no `nodev`) on `dst` and tracks it.
    ///
    /// # Errors
    /// `mount(2)`.
    pub fn tmpfs(&mut self, dst: &Path) -> std::io::Result<()> {
        rustix::mount::mount(
            "tmpfs",
            dst,
            "tmpfs",
            rustix::mount::MountFlags::NOSUID,
            c"mode=755,size=4m",
        )?;
        self.mounts.push(dst.to_owned());
        Ok(())
    }

    /// Mount points still tracked (most recent last).
    #[must_use]
    pub fn tracked(&self) -> &[PathBuf] {
        &self.mounts
    }

    /// Detaches every tracked mount, most recent first.
    pub fn release(&mut self) {
        while let Some(m) = self.mounts.pop() {
            if let Err(e) = rustix::mount::unmount(&m, rustix::mount::UnmountFlags::DETACH) {
                eprintln!("RK e2e MountGuard: umount {} failed: {e}", m.display());
            }
        }
    }
}

impl Drop for MountGuard {
    fn drop(&mut self) {
        self.release();
    }
}

/// Creates a fresh private scratch directory exclusively (`mkdir` with mode
/// `0700` fails on any pre-existing path, like `mkdtemp`), then checks it is
/// a real directory owned by us with exactly `0700`.
///
/// P0 (R4): every test scratch tree comes from here. A predictable name plus a
/// startup `remove_dir_all` would recurse through a stale mount left by an
/// interrupted run; an exclusive fresh name never meets one, so test startup
/// never deletes anything.
pub fn private_tempdir(tag: &str) -> PathBuf {
    use std::io::Read;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let mut seed = [0u8; 8];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    let seed = u64::from_le_bytes(seed);
    for attempt in 0u64..64 {
        let p = std::env::temp_dir().join(format!(
            "rk-rt-{tag}-{:016x}",
            seed.wrapping_add(attempt.wrapping_mul(0x9e37_79b9_7f4a_7c15))
        ));
        match fs::DirBuilder::new().mode(0o700).create(&p) {
            Ok(()) => {
                let m = fs::symlink_metadata(&p).unwrap();
                assert!(m.is_dir(), "{p:?} is not a directory");
                assert_eq!(m.uid(), rustix::process::geteuid().as_raw());
                assert_eq!(m.mode() & 0o7777, 0o700, "{p:?}");
                return p;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => panic!("mkdir {p:?}: {e}"),
        }
    }
    panic!("no unique private tempdir for {tag}");
}

/// Mount points (field 5 of `/proc/self/mountinfo`, unescaped) at or
/// beneath `dir` (component-wise: `/a/bc` is not beneath `/a/b`).
#[must_use]
pub fn mounts_beneath(mountinfo: &str, dir: &Path) -> Vec<PathBuf> {
    mountinfo
        .lines()
        .filter_map(|l| l.split(' ').nth(4))
        .map(rustkube_rt::launch::unescape_mountinfo)
        .filter(|p| p.starts_with(dir))
        .collect()
}

/// P0-1: `remove_dir_all(dir)` only when **no** mount point exists at or
/// beneath it (`std::fs::remove_dir_all` descends into mounted
/// directories, so a leftover bind of a host tree would be wiped through
/// it). An unreadable `mountinfo` refuses too. Returns the blocking mount
/// points instead of deleting anything.
///
/// # Errors
/// The live mount points beneath `dir` (nothing was removed).
pub fn remove_tree_unless_mounted(dir: &Path) -> Result<(), Vec<PathBuf>> {
    remove_tree_unless_mounted_with(dir, || fs::read_to_string("/proc/self/mountinfo"))
}

/// [`remove_tree_unless_mounted`] with an injectable `mountinfo` source.
///
/// # Errors
/// As [`remove_tree_unless_mounted`].
pub fn remove_tree_unless_mounted_with(
    dir: &Path,
    mountinfo: impl FnOnce() -> std::io::Result<String>,
) -> Result<(), Vec<PathBuf>> {
    let Ok(canon) = fs::canonicalize(dir) else {
        return Ok(()); // already gone
    };
    let live = match mountinfo() {
        Ok(mi) => mounts_beneath(&mi, &canon),
        Err(_) => vec![PathBuf::from("<unreadable /proc/self/mountinfo>")],
    };
    if !live.is_empty() {
        return Err(live);
    }
    drop(fs::remove_dir_all(&canon));
    Ok(())
}

fn rm_cgroup_tree(p: &Path) {
    if let Ok(rd) = fs::read_dir(p) {
        for e in rd.flatten() {
            if e.path().is_dir() {
                rm_cgroup_tree(&e.path());
            }
        }
    }
    for _ in 0..50 {
        if fs::remove_dir(p).is_ok() || !p.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        for fd in &self.kill_list {
            let _ignored = rustix::process::pidfd_send_signal(fd, Signal::KILL);
        }
        if let Some(cg) = &self.cgroup {
            drop(fs::write(cg.join("cgroup.kill"), "1"));
        }
        drop(self.anchor.kill());
        drop(self.anchor.wait());
        umount_tree(&self.run_dir.join("sandboxes"));
        if let Some(cg) = &self.cgroup {
            rm_cgroup_tree(cg);
        }
        if std::env::var_os("RK_TEST_KEEP").is_none() {
            // P0-1: never recurse through a mount (e.g. a rootfs bind of a
            // host tree whose guard did not run): refuse and say so.
            if let Err(live) = remove_tree_unless_mounted(&self.dir) {
                eprintln!(
                    "RK e2e teardown REFUSED remove_dir_all({}): mounts remain beneath it: {live:?}",
                    self.dir.display()
                );
                if !std::thread::panicking() {
                    panic!("mounts remain beneath {}: {live:?}", self.dir.display());
                }
            }
        }
    }
}

/// Runs named cases sequentially; prints a summary; returns the exit code.
/// `true` when invoked as `--list` (test discovery, e.g. by `cargo nextest`).
pub fn listing() -> bool {
    std::env::args().skip(1).any(|a| a == "--list")
}

/// Runs the selected cases (libtest-like filters; see body).
pub fn run_cases(cases: &[(&str, fn())]) -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |flag: &str| args.iter().any(|a| a == flag);
    // libtest CLI subset used by `cargo nextest`: `--list --format terse [--ignored]`
    // lists `<name>: test` lines (no ignored cases); `--exact NAME` runs exactly NAME.
    if listing() {
        if !has("--ignored") {
            for (name, _) in cases {
                println!("{name}: test");
            }
        }
        return ExitCode::SUCCESS;
    }
    let exact = has("--exact");
    let mut skip_value = false;
    let filter: Vec<String> = args
        .iter()
        .filter(|a| {
            // Skip flags and the value of `--format`/`--test-threads`-style pairs.
            let skip = std::mem::take(&mut skip_value);
            if matches!(a.as_str(), "--format" | "--test-threads" | "--logfile") {
                skip_value = true;
            }
            !skip && !a.starts_with('-')
        })
        .cloned()
        .collect();
    let mut failed = Vec::new();
    let t0 = Instant::now();
    for (name, f) in cases {
        let selected = filter.is_empty()
            || filter.iter().any(|x| {
                if exact {
                    name == x
                } else {
                    name.contains(x.as_str())
                }
            });
        if !selected {
            continue;
        }
        let t = Instant::now();
        let ok = std::panic::catch_unwind(f).is_ok();
        println!(
            "test {name} ... {} ({} ms)",
            if ok { "ok" } else { "FAILED" },
            t.elapsed().as_millis()
        );
        if !ok {
            failed.push(*name);
        }
    }
    println!(
        "\nresult: {} failed ({failed:?}); total {} ms",
        failed.len(),
        t0.elapsed().as_millis()
    );
    if failed.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
