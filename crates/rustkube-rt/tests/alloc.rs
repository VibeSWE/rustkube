//! Zero heap allocation after `fork` in `rustkube-launch exec`.
//!
//! The forked exec child (`launch::ExecChild`) must be async-signal-safe: every
//! `CString`, group slice and value is built before `fork`, and the child only issues
//! raw syscalls. This binary installs a *fork-guard* global allocator: once armed in
//! the (single-threaded) launcher role, **any** Rust heap allocation or free from a
//! process whose pid differs from the armed one — i.e. from a forked child before its
//! `execve` — `abort`s that child, so its payload never runs.
//!
//! * `exec_child_is_allocation_free` — this binary re-runs itself as
//!   `rustkube-launch exec` (`--isolation none`), plays rt (target pidfd, `Launched`,
//!   commit ACK) and requires the payload's output: it only appears if the forked
//!   child reached `execve` without touching the heap.
//! * `fork_guard_detects_child_allocation` — control: a `spawn_forked` hook that
//!   allocates is killed by `SIGABRT` before its payload runs.
//! * `crilog_write_path_allocs` — probe: heap allocations (counted by the same
//!   guard allocator) of the steady-state CRI log write path, i.e. what rt's
//!   `pipe_ready` does per pipe read: `LineSplitter::feed` into a reused buffer,
//!   then `CriLog::append`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    unreachable_pub
)]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Read;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use rustkube_rt::crilog::{CriLog, LineSplitter, RotationPolicy, StreamKind};
use rustkube_rt::ids::ContainerId;
use rustkube_rt::launch;
use rustkube_rt::wire::{self, Msg, Op};

/// Pid of the armed single-threaded launcher process (0 = guard off).
static ARMED: AtomicU32 = AtomicU32::new(0);
const ROLE: &str = "RK_ALLOC_TEST_ROLE";
/// Heap allocations (incl. reallocations) of this process; read by the probes.
static ALLOCS: AtomicUsize = AtomicUsize::new(0);

struct ForkGuard;

impl ForkGuard {
    /// `abort`s a forked, not-yet-`execve`d child of the armed process (`getpid` is
    /// a raw syscall: the check itself never allocates).
    fn check() {
        let armed = ARMED.load(Ordering::Relaxed);
        if armed != 0 && std::process::id() != armed {
            std::process::abort();
        }
    }
}

#[allow(unsafe_code)]
// SAFETY: forwards every call unchanged to `System` (same layout contract); the
// added `check` only reads an atomic and calls `getpid`.
unsafe impl GlobalAlloc for ForkGuard {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        Self::check();
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract for `l`.
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        Self::check();
        // SAFETY: `p` was allocated by `System` (via `alloc` above) with layout `l`.
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static GUARD: ForkGuard = ForkGuard;

fn read_all(fd: OwnedFd) -> String {
    let mut s = String::new();
    std::fs::File::from(fd).read_to_string(&mut s).unwrap();
    s
}

/// Plays rt against `rustkube-launch exec` (this binary in the launcher role).
fn exec_child_is_allocation_free() {
    let id = ContainerId::new("alloc1").unwrap();
    let (ours, theirs) = rustix::net::socketpair(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let mut launcher = Command::new(std::env::current_exe().unwrap())
        .args([
            "exec",
            "--id",
            id.as_str(),
            "--isolation",
            "none",
            "--workdir",
            "/",
            "--no-new-privs",
            "--env",
            "user_a=b",
            "--env",
            "KUBERNETES_SERVICE_HOST=10.0.0.1",
            "--",
            "/bin/sh",
            "-c",
            "env; grep ^SigIgn: /proc/self/status; echo reached-execve",
        ])
        .env_clear()
        .env(ROLE, "launcher")
        .stdin(Stdio::from(theirs))
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    // Any live process serves as the (unused, `--isolation none`) target pidfd.
    let me = rustix::process::getpid();
    let target = rustix::process::pidfd_open(me, rustix::process::PidfdFlags::empty()).unwrap();
    let raw_me = me.as_raw_nonzero().get();
    wire::send(
        &ours,
        &Msg::for_id(Op::Entry, id, raw_me),
        &[target.as_fd()],
    )
    .unwrap();
    let (msg, fds) = wire::recv(&ours).unwrap().expect("Launched");
    assert_eq!((msg.op, msg.id), (Op::Launched, id));
    assert_ne!(msg.aux & launch::EXEC_NONDUMPABLE_VERIFIED, 0);
    let mut fds: Vec<OwnedFd> = fds.0.into_iter().flatten().collect();
    assert_eq!(fds.len(), 4, "[pidfd, stdin_w, stdout_r, stderr_r]");
    wire::send(&ours, &Msg::for_id(launch::COMMIT, id, msg.pid), &[]).unwrap();
    let st = launcher.wait().unwrap();
    assert!(
        st.success(),
        "launcher must exit 0 after the commit ACK: {st}"
    );
    let err = read_all(fds.remove(3));
    let out = read_all(fds.remove(2));
    println!("RK alloc exec_child out={out:?} err={err:?}");
    assert!(
        out.ends_with("reached-execve\n"),
        "the forked exec child allocated after fork (aborted before execve): {err:?}"
    );
    let user_pos = out.find("user_a=b\n").expect("user_a=b in env");
    let k8s_pos = out
        .find("KUBERNETES_SERVICE_HOST=10.0.0.1\n")
        .expect("KUBERNETES_SERVICE_HOST in env");
    assert!(
        user_pos < k8s_pos,
        "exec must preserve env insertion order (user_a=b before KUBERNETES_*): {out:?}"
    );
    let sigign_hex = out
        .lines()
        .find_map(|l| l.strip_prefix("SigIgn:"))
        .expect("SigIgn line in exec output");
    let sigign = u64::from_str_radix(sigign_hex.trim(), 16).unwrap();
    assert_eq!(
        sigign & (1u64 << (13 - 1)),
        0,
        "exec child must inherit SIGPIPE=SIG_DFL, SigIgn={sigign_hex}"
    );
}

/// Control: the guard does catch an allocating `pre_exec` hook.
fn fork_guard_detects_child_allocation() {
    let out = Command::new(std::env::current_exe().unwrap())
        .env_clear()
        .env(ROLE, "control")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    println!("RK alloc control status={} out={stdout:?}", out.status);
    assert!(out.status.success(), "{stdout}");
    assert!(
        stdout.contains("control payload_ran=0 signal=6"),
        "{stdout}"
    );
}

/// One rt `pipe_ready` turn per stream: feed a pipe read into the reused record
/// buffer, then append the batch to the log.
fn pump_log(
    log: &mut CriLog,
    splitters: &mut [LineSplitter; 2],
    logbuf: &mut Vec<u8>,
    chunk: &[u8],
    round: u64,
) {
    let now = UNIX_EPOCH + Duration::new(1_796_299_200 + round, 123_456_789);
    for (sp, stream) in splitters
        .iter_mut()
        .zip([StreamKind::Stdout, StreamKind::Stderr])
    {
        logbuf.clear();
        sp.feed(logbuf, now, stream, chunk);
        log.append(logbuf, now).unwrap();
    }
}

/// Probe: allocations of the steady-state CRI log write path (64 lines plus an
/// unterminated tail per read, both streams, no rotation).
fn crilog_write_path_allocs() {
    const ROUNDS: u64 = 128;
    let dir = std::env::temp_dir().join(format!("rk-alloc-crilog-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    let live = dir.join("pod").join("0.log");
    let policy = RotationPolicy {
        max_size: 0,
        max_files: 1,
    };
    let mut log = CriLog::open(&dir, &live, policy).unwrap();
    let mut splitters = [LineSplitter::default(), LineSplitter::default()];
    let mut logbuf: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut chunk = Vec::new();
    for k in 0..64u32 {
        chunk.extend_from_slice(format!("line {k} of a steady container log stream\n").as_bytes());
    }
    chunk.extend_from_slice(b"an unterminated tail");
    // Warm-up: the partial-line accumulators reach their steady capacity.
    for round in 0..4 {
        pump_log(&mut log, &mut splitters, &mut logbuf, &chunk, round);
    }
    let before = ALLOCS.load(Ordering::SeqCst);
    for round in 0..ROUNDS {
        pump_log(&mut log, &mut splitters, &mut logbuf, &chunk, 4 + round);
    }
    let n = ALLOCS.load(Ordering::SeqCst) - before;
    println!("RK alloc crilog_write_path allocs={n} rounds={ROUNDS} records_per_round=128");
    drop(log);
    drop(std::fs::remove_dir_all(&dir));
    const CRILOG_WRITE_ALLOCS_BUDGET: usize = 0;
    assert_eq!(
        n, CRILOG_WRITE_ALLOCS_BUDGET,
        "CRILOG_WRITE_ALLOCS measured {n}"
    );
}

/// Control role: an allocating hook in a single-threaded, armed process.
fn control_role() -> ExitCode {
    ARMED.store(std::process::id(), Ordering::SeqCst);
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "echo payload"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped());
    #[allow(unsafe_code)]
    // SAFETY: Single-threaded control subprocess deliberately testing the
    // child-allocation abort guard in `spawn_forked`.
    let mut child = unsafe {
        rustkube_rt::sys::spawn_forked(&mut cmd, || {
            drop(std::hint::black_box(vec![1u8; 64]));
            Ok(())
        })
    }
    .unwrap();
    let mut s = String::new();
    child.stdout.take().unwrap().read_to_string(&mut s).unwrap();
    let st = child.wait().unwrap();
    println!(
        "control payload_ran={} signal={}",
        u8::from(!s.is_empty()),
        st.signal().unwrap_or(0)
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    match std::env::var(ROLE).as_deref() {
        Ok("launcher") => {
            ARMED.store(std::process::id(), Ordering::SeqCst);
            return ExitCode::from(launch::main_with_args(std::env::args_os().skip(1)));
        }
        Ok("control") => return control_role(),
        _ => {}
    }
    common::run_cases(&[
        // First: no child processes or reader threads exist yet, so the global
        // counter sees only the probed path.
        ("crilog_write_path_allocs", crilog_write_path_allocs),
        (
            "exec_child_is_allocation_free",
            exec_child_is_allocation_free,
        ),
        (
            "fork_guard_detects_child_allocation",
            fork_guard_detects_child_allocation,
        ),
    ])
}
