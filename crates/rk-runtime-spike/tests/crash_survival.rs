//! `spike-runtime-3proc` exit-criteria E2E: 26 isolated containers survive `kill -9` of
//! `rustkube-rt`; pidfds + stdio pipes are restored from `rustkube-anchor`; exits that
//! happen strictly inside the crash window are recovered via `PIDFD_INFO_EXIT`; RSS/PSS
//! of anchor + rt (+ 0 resident shims) is compared against the 467 MiB
//! `containerd-shim` baseline (RSS-to-RSS, with PSS reported separately).
//!
//! Also covers the audit regressions end to end:
//! * an unauthorized `SO_PEERCRED` peer is refused without disturbing the live rt,
//! * containers see only the allowlisted environment, logs are `0640`,
//! * finished containers' pidfd/pipes/log fds are closed and their cgroup leaves removed,
//! * `SIGSTOP`ped rt: the anchor keeps reaping, drops the stalled client (tiny
//!   `--client-sndbuf`), and the respawned rt recovers every exit,
//! * `--exit-info fallback` (`< 6.15` path forced on any kernel): live exits whose pidfd
//!   fires before the anchor's `Reaped` note resolve to the true code, never 137,
//! * a payload that exits 7 and is reaped by the anchor **before** rt's `Store`
//!   (`--exit-before-store`) gets its status via `StoreAck` and reports `code=7`,
//! * recovered containers report `logs=complete(gen_observed)`, never plain `complete`.
//!
//! Gated: runs only with `RK_RUNTIME_SPIKE_E2E=1` or `RK_REQUIRE_PRIVILEGED=1`.
//! * root → real mnt/uts/ipc/pid/net/cgroup namespaces + cgroup v2 leaves.
//! * non-root → the same namespaces inside a user namespace (no cgroup leaves).
//! * `RK_REQUIRE_PRIVILEGED=1` fails (instead of degrading) unless running as root with
//!   cgroup v2 delegation working.
//!
//! Teardown never signals a numeric pid: every process is killed through a pidfd opened
//! while it was known alive, plus `cgroup.kill` on the private test cgroup.
//!
//! Knobs: `RK_SPIKE_CONTAINERS` (default 26), `RK_SPIKE_NS` (`none|userns|root`).

// Test harness: the report is printed (`--nocapture`), anchor stdout is forwarded from
// a reader thread over an mpsc channel, and failures panic.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::disallowed_methods
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use rk_runtime_spike::launch::CONTAINER_ENV_ALLOWLIST;
use rk_runtime_spike::util::MemStat;
use rk_runtime_spike::wire::{self, Msg, Op};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use rustix::process::{Pid, PidfdFlags, Signal};

const BASELINE_MIB: f64 = 467.0;
const RESPAWN_DELAY_MS: u64 = 4000;
/// Tiny anchor→rt send buffer: a handful of unread `Reaped` notes fill it.
const CLIENT_SNDBUF: usize = 4096;
/// One E2E at a time: they scan global `/proc` state (resident launchers, memory).
static E2E_LOCK: Mutex<()> = Mutex::new(());

struct Events {
    rx: Receiver<String>,
    all: Vec<String>,
}

impl Events {
    /// Waits for the first new line matching `pred`.
    fn wait(&mut self, what: &str, timeout: Duration, pred: impl Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.rx.recv_timeout(left) {
                Ok(l) => {
                    self.all.push(l.clone());
                    if pred(&l) {
                        return l;
                    }
                }
                Err(RecvTimeoutError::Timeout) => panic!(
                    "timed out waiting for {what}; last lines:\n{}",
                    self.all[self.all.len().saturating_sub(40)..].join("\n")
                ),
                Err(RecvTimeoutError::Disconnected) => panic!(
                    "anchor stdout closed waiting for {what}; lines:\n{}",
                    self.all.join("\n")
                ),
            }
        }
    }

    /// Waits until a line matching `pred` exists (already seen or new).
    fn wait_any(&mut self, what: &str, timeout: Duration, pred: impl Fn(&str) -> bool) -> String {
        self.wait_from(0, what, timeout, pred)
    }

    /// Like [`Self::wait_any`], but only considers lines at index `>= start`.
    fn wait_from(
        &mut self,
        start: usize,
        what: &str,
        timeout: Duration,
        pred: impl Fn(&str) -> bool,
    ) -> String {
        self.drain();
        if let Some(l) = self.all.iter().skip(start).find(|l| pred(l)) {
            return l.clone();
        }
        self.wait(what, timeout, pred)
    }

    /// Drains everything currently queued.
    fn drain(&mut self) {
        while let Ok(l) = self.rx.try_recv() {
            self.all.push(l);
        }
    }
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
}

struct Harness {
    anchor: Child,
    dir: PathBuf,
    cgroup: Option<PathBuf>,
    /// pidfds of every container and rt generation, opened while each was alive.
    pidfds: BTreeMap<String, OwnedFd>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        // rt first (stops it from launching/relaunching), then every container.
        for fd in self.pidfds.values() {
            #[allow(clippy::let_underscore_must_use)]
            let _ = rustix::process::pidfd_send_signal(fd, Signal::CONT);
            #[allow(clippy::let_underscore_must_use)]
            let _ = rustix::process::pidfd_send_signal(fd, Signal::KILL);
        }
        if let Some(cg) = &self.cgroup {
            drop(fs::write(cg.join("cgroup.kill"), "1"));
        }
        // Our own unreaped child: its pid cannot be recycled before wait().
        drop(self.anchor.kill());
        drop(self.anchor.wait());
        if let Some(cg) = &self.cgroup {
            for _ in 0..50 {
                if let Ok(rd) = fs::read_dir(cg) {
                    for e in rd.flatten() {
                        if e.path().is_dir() {
                            drop(fs::remove_dir(e.path()));
                        }
                    }
                }
                if fs::remove_dir(cg).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        drop(fs::remove_dir_all(&self.dir));
    }
}

fn pidfd(pid: i32) -> OwnedFd {
    rustix::process::pidfd_open(Pid::from_raw(pid).unwrap(), PidfdFlags::empty()).unwrap()
}

fn signal(fd: &OwnedFd, sig: Signal) {
    rustix::process::pidfd_send_signal(fd, sig).unwrap();
}

fn wait_exited(fd: &OwnedFd, timeout: Duration) -> bool {
    let mut p = [rustix::event::PollFd::new(fd, rustix::event::PollFlags::IN)];
    let ts = rustix::event::Timespec::try_from(timeout).unwrap();
    rustix::event::poll(&mut p, Some(&ts)).unwrap() > 0
}

fn stat_field(pid: i32, n: usize) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = &stat[stat.rfind(')')? + 2..];
    after.split(' ').nth(n).map(str::to_owned)
}

fn ppid(pid: i32) -> i32 {
    stat_field(pid, 1).unwrap().parse().unwrap()
}

/// `/proc/<pid>` gone ⇒ the exited process was reaped (by the anchor).
fn wait_reaped(pid: i32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !Path::new(&format!("/proc/{pid}")).exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

/// Live processes whose `comm` is `rustkube-launch` (resident shims).
fn resident_launchers() -> usize {
    fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
                && fs::read_to_string(e.path().join("comm"))
                    .is_ok_and(|c| c.trim() == "rk-spike-launch")
        })
        .count()
}

/// `readlink` of every fd of `pid`.
fn fd_links(pid: i32) -> Vec<String> {
    fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .flatten()
        .filter_map(|e| fs::read_link(e.path()).ok())
        .map(|p| p.to_string_lossy().into_owned())
        .collect()
}

fn count_pidfds(links: &[String]) -> usize {
    links.iter().filter(|l| l.contains("pidfd")).count()
}

/// Tick numbers per stream from a CRI log: (`stdout` ticks, `stderr` ticks).
fn ticks(log: &Path, id: &str) -> (Vec<u64>, Vec<u64>) {
    let text = fs::read_to_string(log).unwrap_or_default();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    for l in text.lines() {
        let mut it = l.splitn(4, ' ');
        let (_ts, stream, tag, msg) = (it.next(), it.next(), it.next(), it.next().unwrap_or(""));
        assert_eq!(tag, Some("F"), "CRI tag in {l:?}");
        let n = |p: &str| msg.strip_prefix(p).and_then(|r| r.parse::<u64>().ok());
        match stream {
            Some("stdout") => out.extend(n(&format!("{id} tick "))),
            Some("stderr") => err.extend(n(&format!("{id} err "))),
            _ => panic!("bad CRI line {l:?}"),
        }
    }
    (out, err)
}

fn gaps(v: &[u64]) -> usize {
    v.windows(2).filter(|w| w[1] != w[0] + 1).count()
        + usize::from(v.first().is_some_and(|&f| f != 0))
}

fn mem_row(name: &str, m: &MemStat) -> String {
    format!(
        "| {name:<22} | {:>7} | {:>7} | {:>7} | {:>8} | {:>8} | {:>13} |",
        m.vm_rss, m.rss, m.pss, m.pss_anon, m.pss_file, m.private_dirty
    )
}

/// Connects to the anchor as an impostor (not the rt it spawned): it must be closed
/// without receiving a single record.
fn impostor_is_refused(socket: &str) -> String {
    let s = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    rustix::net::connect(
        &s,
        &SocketAddrUnix::new_abstract_name(socket.as_bytes()).unwrap(),
    )
    .unwrap();
    drop(wire::send(&s, &Msg::bare(Op::Hello), &[]));
    let mut p = [rustix::event::PollFd::new(&s, rustix::event::PollFlags::IN)];
    let ts = rustix::event::Timespec {
        tv_sec: 5,
        tv_nsec: 0,
    };
    assert!(
        rustix::event::poll(&mut p, Some(&ts)).unwrap() > 0,
        "anchor never closed impostor"
    );
    match wire::recv(&s) {
        Ok(None) => "eof".to_owned(),
        Ok(Some((m, _))) => panic!("impostor received {m:?}"),
        Err(e) => format!("err:{e}"),
    }
}

#[test]
fn twenty_six_containers_survive_rt_sigkill() {
    run_e2e(false);
}

/// Same scenario with the `< 6.15` exit path forced (`--exit-info fallback`).
#[test]
fn twenty_six_containers_survive_rt_sigkill_forced_fallback() {
    run_e2e(true);
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn run_e2e(force_fallback: bool) {
    let e2e = std::env::var("RK_RUNTIME_SPIKE_E2E").is_ok_and(|v| v == "1");
    let require_priv = std::env::var("RK_REQUIRE_PRIVILEGED").is_ok_and(|v| v == "1");
    if !e2e && !require_priv {
        println!("skipped: set RK_RUNTIME_SPIKE_E2E=1 (or RK_REQUIRE_PRIVILEGED=1) to run");
        return;
    }
    let _serial = E2E_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mode = if force_fallback {
        "forced-fallback"
    } else {
        "auto"
    };
    println!("\n===== E2E mode={mode} =====");
    let root = rustix::process::getuid().is_root();
    assert!(
        !require_priv || root,
        "RK_REQUIRE_PRIVILEGED=1 but not root"
    );
    let ns = std::env::var("RK_SPIKE_NS")
        .unwrap_or_else(|_| if root { "root" } else { "userns" }.into());
    let count: usize = std::env::var("RK_SPIKE_CONTAINERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(26);
    assert!(count >= 26, "need >= 26 containers (fixed victim ids)");
    // c01: live exit on gen 1 (after the impostor); c05/c13/c21: crash window;
    // STOP_VICTIMS: exit while rt gen 2 is SIGSTOPped.
    const STOP_VICTIMS: [&str; 16] = [
        "c02", "c03", "c04", "c06", "c07", "c08", "c09", "c10", "c11", "c12", "c14", "c15", "c16",
        "c17", "c18", "c19",
    ];

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let tag = format!("rk-spike-{}-{nanos}", std::process::id());
    let dir = std::env::temp_dir().join(&tag);
    let (log_dir, ctl_dir) = (dir.join("logs"), dir.join("ctl"));
    fs::create_dir_all(&ctl_dir).unwrap();
    let cgroup = (root && ns == "root" && Path::new("/sys/fs/cgroup/cgroup.controllers").exists())
        .then(|| PathBuf::from("/sys/fs/cgroup").join(&tag));

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rk-spike-anchor"));
    cmd.args([
        "--socket",
        &tag,
        "--respawn-delay-ms",
        &RESPAWN_DELAY_MS.to_string(),
        "--max-slots",
        &count.to_string(),
        "--client-sndbuf",
        &CLIENT_SNDBUF.to_string(),
        "--",
    ])
    .arg(env!("CARGO_BIN_EXE_rk-spike-rt"))
    .args([
        "--anchor",
        &tag,
        "--launch",
        env!("CARGO_BIN_EXE_rk-spike-launch"),
    ])
    .args([
        "--count",
        &count.to_string(),
        "--interval",
        "0.5",
        "--ns",
        &ns,
        "--exit-info",
        if force_fallback { "fallback" } else { "auto" },
    ])
    .arg("--log-dir")
    .arg(&log_dir)
    .arg("--ctl-dir")
    .arg(&ctl_dir);
    if let Some(cg) = &cgroup {
        cmd.arg("--cgroup-parent").arg(cg);
    }
    let mut anchor = cmd
        .stdout(Stdio::piped())
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = anchor.stdout.take().unwrap();
    let anchor_pid = i32::try_from(anchor.id()).unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for l in BufReader::new(stdout).lines().map_while(Result::ok) {
            println!("{l}");
            if tx.send(l).is_err() {
                break;
            }
        }
    });
    let mut h = Harness {
        anchor,
        dir: dir.clone(),
        cgroup: cgroup.clone(),
        pidfds: BTreeMap::new(),
    };
    let mut ev = Events {
        rx,
        all: Vec::new(),
    };

    // ---- Phase 1: launch -------------------------------------------------------
    let kernel = ev.wait("rt kernel probe", Duration::from_secs(20), |l| {
        l.starts_with("RK rt kernel")
    });
    let via_pidfd = field(&kernel, "effective") == Some("supported");
    if force_fallback {
        assert_eq!(field(&kernel, "effective"), Some("forced-fallback"));
    }
    let via = if via_pidfd {
        "PIDFD_INFO_EXIT"
    } else {
        "anchor-waitid"
    };
    let ready = ev.wait("rt ready", Duration::from_secs(120), |l| {
        l.starts_with("RK rt ready")
    });
    assert_eq!(field(&ready, "launched"), Some(count.to_string().as_str()));
    assert_eq!(
        field(&ready, "anchor_slots"),
        Some(count.to_string().as_str()),
        "anchor parked (and acked) every slot"
    );
    let rt1 = ev
        .all
        .iter()
        .find(|l| l.starts_with("RK anchor rt_spawn gen=1"))
        .cloned()
        .unwrap();
    let rt1_pid: i32 = field(&rt1, "pid").unwrap().parse().unwrap();
    h.pidfds.insert("rt1".into(), pidfd(rt1_pid));
    let mut pids = BTreeMap::new();
    let mut isolation = String::new();
    for l in ev.all.iter().filter(|l| l.starts_with("RK rt launched")) {
        let id = field(l, "id").unwrap().to_owned();
        let pid: i32 = field(l, "pid").unwrap().parse().unwrap();
        isolation = field(l, "isolation").unwrap().to_owned();
        if ns != "none" {
            assert!(
                isolation.contains("pid") && isolation.contains("mnt") && isolation.contains("net"),
                "{l}"
            );
        }
        if cgroup.is_some() {
            assert!(isolation.contains("cgroup-leaf"), "{l}");
        }
        pids.insert(id, pid);
    }
    assert_eq!(pids.len(), count);
    for (id, &pid) in &pids {
        h.pidfds.insert(id.clone(), pidfd(pid));
    }
    if require_priv {
        assert!(
            cgroup.is_some() && isolation.contains("cgroup-leaf"),
            "privileged run must use cgroup v2 leaves"
        );
    }

    // Isolation + reparenting + env hygiene evidence.
    let self_ns = |n: &str| fs::read_link(format!("/proc/self/ns/{n}")).unwrap();
    let mut ns_checked = 0;
    let allowed: BTreeSet<&str> = CONTAINER_ENV_ALLOWLIST.into_iter().collect();
    for (id, &pid) in &pids {
        assert_eq!(
            ppid(pid),
            anchor_pid,
            "{id} must be reparented to the subreaper anchor"
        );
        if ns != "none" {
            for n in ["pid", "mnt", "net", "uts", "ipc"] {
                let theirs = fs::read_link(format!("/proc/{pid}/ns/{n}")).unwrap();
                assert_ne!(theirs, self_ns(n), "{id} {n} namespace");
                ns_checked += 1;
            }
        }
        let environ = fs::read(format!("/proc/{pid}/environ")).unwrap();
        let keys: BTreeSet<String> = environ
            .split(|&b| b == 0)
            .filter(|kv| !kv.is_empty())
            .map(|kv| {
                String::from_utf8_lossy(kv.split(|&b| b == b'=').next().unwrap()).into_owned()
            })
            .collect();
        assert!(
            keys.iter().all(|k| allowed.contains(k.as_str())),
            "{id} env leaks non-allowlisted vars: {keys:?}"
        );
        assert!(!keys.contains("RK_RT_GENERATION"), "{id}: {keys:?}");
        if let Some(cg) = &cgroup {
            let procs = fs::read_to_string(cg.join(id).join("cgroup.procs")).unwrap();
            assert!(
                procs.lines().any(|p| p == pid.to_string()),
                "{id} not in its cgroup leaf"
            );
        }
        let mode = fs::metadata(log_dir.join(format!("{id}.log")))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o007, 0, "{id}.log is world-accessible: {mode:o}");
        assert_eq!(
            mode & 0o777 & !0o640,
            0,
            "{id}.log wider than 0640: {mode:o}"
        );
    }
    let shims_before = resident_launchers();
    assert_eq!(shims_before, 0, "rustkube-launch must not stay resident");

    // ---- Phase 1b: impostor peer refused; the live rt is untouched ------------
    let impostor = impostor_is_refused(&tag);
    let rejected = ev.wait_any("peer_rejected", Duration::from_secs(5), |l| {
        l.starts_with("RK anchor peer_rejected")
    });
    assert_eq!(
        field(&rejected, "pid"),
        Some(std::process::id().to_string().as_str()),
        "{rejected}"
    );
    assert_eq!(field(&rejected, "reason"), Some("Pid"), "{rejected}");
    assert_eq!(field(&rejected, "client_kept"), Some("true"), "{rejected}");
    // rt gen 1 still works over its connection: a live exit resolves to its true code
    // (in fallback mode that *requires* the anchor's `Reaped` note on that connection).
    fs::write(ctl_dir.join("c01.exit"), "3").unwrap();
    let c01 = ev.wait("c01 live exit", Duration::from_secs(10), |l| {
        l.starts_with("RK rt exited") && field(l, "id") == Some("c01")
    });
    assert_eq!(field(&c01, "how"), Some("live"), "{c01}");
    assert!(c01.contains("exited code=3"), "{c01}");
    assert_eq!(
        field(&c01, "k8s_exit_code"),
        Some("3"),
        "never a false 137: {c01}"
    );
    assert_eq!(field(&c01, "via"), Some(via), "{c01}");
    let c01_fin = ev.wait_any("c01 finished", Duration::from_secs(10), |l| {
        l.starts_with("RK rt finished") && field(l, "id") == Some("c01")
    });
    assert_eq!(field(&c01_fin, "logs"), Some("complete"), "{c01_fin}");
    if let Some(cg) = &cgroup {
        assert_eq!(field(&c01_fin, "cgroup_leaf"), Some("removed"), "{c01_fin}");
        assert!(!cg.join("c01").exists(), "empty c01 leaf must be removed");
    }
    ev.drain();
    assert!(
        !ev.all.iter().any(
            |l| l.starts_with("RK anchor client_dropped") || l.starts_with("RK anchor rt_exit")
        ),
        "impostor must not disturb the live rt"
    );

    std::thread::sleep(Duration::from_millis(1500));
    let mem_anchor_1 = MemStat::read(anchor_pid).unwrap();
    let mem_rt_1 = MemStat::read(rt1_pid).unwrap();

    // ---- Phase 2: kill -9 rt, exits inside the crash window --------------------
    let victims = [
        ("c05", "SIGKILL"),
        ("c13", "SIGTERM"),
        ("c21", "ctl-exit-7"),
    ];
    let pre_kill_ticks: BTreeMap<_, _> = pids
        .keys()
        .filter(|id| *id != "c01")
        .map(|id| {
            (
                id.clone(),
                ticks(&log_dir.join(format!("{id}.log")), id)
                    .0
                    .last()
                    .copied()
                    .unwrap_or(0),
            )
        })
        .collect();
    let t_kill = Instant::now();
    signal(&h.pidfds["rt1"], Signal::KILL);
    assert!(
        wait_exited(&h.pidfds["rt1"], Duration::from_secs(5)),
        "rt did not die"
    );
    let t_rt_dead = t_kill.elapsed();

    signal(&h.pidfds["c05"], Signal::KILL);
    signal(&h.pidfds["c13"], Signal::TERM);
    fs::write(ctl_dir.join("c21.exit"), "7").unwrap();
    for (id, how) in victims {
        assert!(
            wait_exited(&h.pidfds[id], Duration::from_secs(5)),
            "{id} ({how}) did not exit"
        );
    }
    let t_exits_done = t_kill.elapsed();
    ev.drain();
    assert!(
        !ev.all
            .iter()
            .any(|l| l.starts_with("RK anchor rt_spawn gen=2")),
        "exits must land strictly inside the crash window (rt respawned too early)"
    );

    // ---- Phase 3: anchor respawns rt; rt restores everything -----------------
    let spawn2 = ev.wait("rt respawn", Duration::from_secs(30), |l| {
        l.starts_with("RK anchor rt_spawn gen=2")
    });
    let t_respawn = t_kill.elapsed();
    let rt2_pid: i32 = field(&spawn2, "pid").unwrap().parse().unwrap();
    h.pidfds.insert("rt2".into(), pidfd(rt2_pid));
    let done = ev.wait("recovery_done", Duration::from_secs(30), |l| {
        l.starts_with("RK rt recovery_done gen=2")
    });
    let t_recovered = t_kill.elapsed();
    let start = ev.all.iter().position(|l| l == &spawn2).unwrap();
    let gen2: Vec<String> = ev.all[start..].to_vec();
    let entries = count - 1; // c01 was finished and released by gen 1
    assert_eq!(
        field(&done, "entries"),
        Some(entries.to_string().as_str()),
        "all pidfds+pipes replayed"
    );
    assert_eq!(
        field(&done, "live"),
        Some((entries - 3).to_string().as_str())
    );
    assert_eq!(field(&done, "exited"), Some("3"));
    assert_eq!(field(&done, "bootstrapped"), Some("1"), "{done}");
    assert!(
        ev.wait_any("bootstrap skipped", Duration::from_secs(5), |l| {
            l.starts_with("RK rt bootstrap=skipped gen=2")
        })
        .contains("anchor_bootstrapped")
    );
    let recovered_running = gen2
        .iter()
        .filter(|l| l.starts_with("RK rt recovered") && l.contains("state=running"))
        .count();
    assert_eq!(recovered_running, entries - 3);

    let exited = |gen_lines: &[String], id: &str| -> String {
        gen_lines
            .iter()
            .find(|l| {
                l.starts_with("RK rt exited")
                    && field(l, "id") == Some(id)
                    && l.contains("how=recovered")
            })
            .cloned()
            .unwrap_or_else(|| panic!("no recovered exit for {id}:\n{}", gen_lines.join("\n")))
    };
    let c13 = exited(&gen2, "c13");
    assert!(c13.contains("exited code=42"), "{c13}");
    assert_eq!(field(&c13, "k8s_exit_code"), Some("42"));
    assert_eq!(field(&c13, "via"), Some(via), "{c13}");
    let c05 = exited(&gen2, "c05");
    assert!(c05.contains("signaled signal=9"), "{c05}");
    assert_eq!(field(&c05, "k8s_exit_code"), Some("137"));
    let c21 = exited(&gen2, "c21");
    assert!(c21.contains("exited code=7"), "{c21}");
    for l in [&c13, &c05, &c21] {
        assert_eq!(field(l, "via"), Some(via), "{l}");
        if via_pidfd {
            // PIDFD_INFO_EXIT status must equal what the anchor's waitpid saw.
            assert_eq!(field(l, "ioctl_raw"), field(l, "anchor_status"), "{l}");
        }
    }
    if via_pidfd {
        assert_eq!(field(&c13, "ioctl_raw"), Some("0x2a00"));
    } else {
        assert_eq!(field(&c13, "anchor_status"), Some("0x2a00"));
    }

    // ---- Phase 4: restored pipes keep streaming; finished containers cleaned --
    std::thread::sleep(Duration::from_millis(2500));
    ev.drain();
    let mut total_gaps = 0;
    let mut min_new_ticks = u64::MAX;
    for (id, before) in &pre_kill_ticks {
        let (out, err) = ticks(&log_dir.join(format!("{id}.log")), id);
        total_gaps += gaps(&out) + gaps(&err);
        if ["c05", "c13", "c21"].contains(&id.as_str()) {
            continue;
        }
        let last = *out.last().unwrap();
        assert!(
            last > before + 4,
            "{id}: stdout not flowing after restore ({before} -> {last})"
        );
        assert!(
            err.last().copied().unwrap_or(0) > before + 4,
            "{id}: stderr not flowing after restore"
        );
        min_new_ticks = min_new_ticks.min(last - before);
    }
    assert_eq!(total_gaps, 0, "log lines lost across the crash");
    let c13_log = fs::read_to_string(log_dir.join("c13.log")).unwrap();
    assert!(
        c13_log.contains("stderr F c13 SIGTERM -> exit 42"),
        "crash-window stderr must be read from the restored pipe"
    );
    for id in ["c05", "c13", "c21"] {
        let fin = ev.wait_any("finished", Duration::from_secs(5), |l| {
            l.starts_with("RK rt finished") && field(l, "id") == Some(id)
        });
        assert_eq!(
            field(&fin, "logs"),
            Some("complete(gen_observed)"),
            "recovered after an rt SIGKILL: never plain `complete`: {fin}"
        );
        assert_eq!(field(&fin, "fds"), Some("closed"), "{fin}");
        if let Some(cg) = &cgroup {
            assert_eq!(field(&fin, "cgroup_leaf"), Some("removed"), "{fin}");
            assert!(!cg.join(id).exists(), "{id}: empty cgroup leaf not removed");
        }
    }
    // FD hygiene: exactly one pidfd per live container in rt (+ rt's own in anchor),
    // and no fd of a finished container's log survives. (Let the anchor process the
    // `Remove`s that follow the `finished` lines.)
    std::thread::sleep(Duration::from_millis(200));
    let live_now = entries - 3;
    let rt_links = fd_links(rt2_pid);
    let anchor_links = fd_links(anchor_pid);
    let rt_pidfds = count_pidfds(&rt_links);
    let anchor_pidfds = count_pidfds(&anchor_links);
    let log_prefix = log_dir.to_string_lossy().into_owned();
    let rt_logs = rt_links
        .iter()
        .filter(|l| l.starts_with(&log_prefix) && l.ends_with(".log"))
        .count();
    for id in ["c01", "c05", "c13", "c21"] {
        let suffix = format!("/{id}.log");
        assert!(
            !rt_links.iter().any(|l| l.ends_with(&suffix)),
            "rt still holds {id}.log: {rt_links:?}"
        );
    }
    assert_eq!(rt_pidfds, live_now, "rt pidfds: {rt_links:?}");
    assert_eq!(rt_logs, live_now, "rt log fds: {rt_links:?}");
    assert_eq!(
        anchor_pidfds,
        live_now + 1,
        "anchor pidfds: {anchor_links:?}"
    );
    assert_eq!(ppid(rt2_pid), anchor_pid);
    let shims_after = resident_launchers();
    assert_eq!(shims_after, 0);
    let mem_anchor_2 = MemStat::read(anchor_pid).unwrap();
    let mem_rt_2 = MemStat::read(rt2_pid).unwrap();

    // ---- Phase 5: SIGSTOP rt; the anchor keeps reaping and drops the stalled rt --
    ev.drain();
    let stop_idx = ev.all.len();
    signal(&h.pidfds["rt2"], Signal::STOP);
    let t_stop = Instant::now();
    while stat_field(rt2_pid, 0).as_deref() != Some("T") {
        assert!(t_stop.elapsed() < Duration::from_secs(5), "rt2 not stopped");
        std::thread::sleep(Duration::from_millis(10));
    }
    for id in STOP_VICTIMS {
        fs::write(ctl_dir.join(format!("{id}.exit")), "5").unwrap();
    }
    for id in STOP_VICTIMS {
        assert!(
            wait_exited(&h.pidfds[id], Duration::from_secs(5)),
            "{id} did not exit"
        );
        assert!(
            wait_reaped(pids[id], Duration::from_secs(3)),
            "{id}: anchor stopped reaping while rt is SIGSTOPped"
        );
    }
    let t_all_reaped = t_stop.elapsed();
    assert_eq!(
        stat_field(rt2_pid, 0).as_deref(),
        Some("T"),
        "rt2 must still be stopped while the anchor reaps"
    );
    for id in STOP_VICTIMS {
        ev.wait_from(stop_idx, "anchor reaped", Duration::from_secs(5), |l| {
            l.starts_with("RK anchor reaped") && field(l, "id") == Some(id)
        });
    }
    let dropped = ev.wait_from(
        stop_idx,
        "stalled client dropped",
        Duration::from_secs(5),
        |l| l.starts_with("RK anchor client_dropped"),
    );
    assert_eq!(
        field(&dropped, "reason"),
        Some("stalled_eagain"),
        "{dropped}"
    );
    signal(&h.pidfds["rt2"], Signal::CONT);
    let spawn3 = ev.wait("rt respawn gen3", Duration::from_secs(30), |l| {
        l.starts_with("RK anchor rt_spawn gen=3")
    });
    let rt3_pid: i32 = field(&spawn3, "pid").unwrap().parse().unwrap();
    h.pidfds.insert("rt3".into(), pidfd(rt3_pid));
    let done3 = ev.wait("recovery_done gen3", Duration::from_secs(30), |l| {
        l.starts_with("RK rt recovery_done gen=3")
    });
    let start3 = ev.all.iter().position(|l| l == &spawn3).unwrap();
    let entries3 = live_now;
    assert_eq!(
        field(&done3, "entries"),
        Some(entries3.to_string().as_str()),
        "{done3}"
    );
    assert_eq!(
        field(&done3, "exited"),
        Some(STOP_VICTIMS.len().to_string().as_str())
    );
    assert_eq!(
        field(&done3, "live"),
        Some((entries3 - STOP_VICTIMS.len()).to_string().as_str())
    );
    ev.wait_any("gen3 victims finished", Duration::from_secs(10), |l| {
        l.starts_with("RK rt finished") && field(l, "id") == Some(STOP_VICTIMS[15])
    });
    let gen3: Vec<String> = ev.all[start3..].to_vec();
    for id in STOP_VICTIMS {
        let l = exited(&gen3, id);
        assert!(l.contains("exited code=5"), "{l}");
        assert_eq!(field(&l, "via"), Some(via), "{l}");
    }

    // ---- Report -----------------------------------------------------------------
    let (_, release) = rk_runtime_spike::exitinfo::KernelVersion::running();
    let total_pss_1 = mem_anchor_1.pss + mem_rt_1.pss;
    let total_pss_2 = mem_anchor_2.pss + mem_rt_2.pss;
    let total_rss_1 = mem_anchor_1.vm_rss + mem_rt_1.vm_rss;
    let total_rss_2 = mem_anchor_2.vm_rss + mem_rt_2.vm_rss;
    #[allow(clippy::cast_precision_loss)]
    let mib = |kib: u64| kib as f64 / 1024.0;
    println!("\n===== spike-runtime-3proc report (mode={mode}) =====");
    println!(
        "uname -r: {release}  (uid={}, ns={ns}, isolation={isolation})",
        rustix::process::getuid().as_raw()
    );
    println!("{kernel}");
    println!(
        "containers={count} ns_links_checked={ns_checked} cgroup={:?}",
        cgroup
    );
    println!("impostor: {rejected} (impostor saw {impostor})");
    println!("{c01}");
    println!(
        "timeline: rt dead +{t_rt_dead:?}; crash-window exits done +{t_exits_done:?}; respawn +{t_respawn:?}; recovery_done +{t_recovered:?}"
    );
    println!("{done}");
    for l in [&c13, &c05, &c21] {
        println!("{l}");
    }
    println!(
        "post-restore: min new stdout ticks per live container = {min_new_ticks}, log gaps = {total_gaps}"
    );
    println!(
        "fd hygiene (gen2, {live_now} live): rt pidfds={rt_pidfds} rt log fds={rt_logs} anchor pidfds={anchor_pidfds} (= live + rt)"
    );
    println!(
        "SIGSTOP rt2: {} exits reaped by anchor in {t_all_reaped:?} while rt stopped; {dropped}",
        STOP_VICTIMS.len()
    );
    println!("{done3}");
    println!(
        "| process (KiB)          |   VmRSS |     Rss |     Pss | Pss_Anon | Pss_File | Private_Dirty |"
    );
    println!(
        "|------------------------|---------|---------|---------|----------|----------|---------------|"
    );
    let live1 = count - 1;
    println!(
        "{}",
        mem_row(&format!("anchor ({live1} live)"), &mem_anchor_1)
    );
    println!("{}", mem_row(&format!("rt gen1 ({live1} live)"), &mem_rt_1));
    println!(
        "{}",
        mem_row(&format!("anchor ({live_now} live)"), &mem_anchor_2)
    );
    println!(
        "{}",
        mem_row(&format!("rt gen2 ({live_now} live)"), &mem_rt_2)
    );
    println!("| resident shims         | {shims_before} before / {shims_after} after |");
    println!(
        "anchor+rt+0 shims: VmRSS {:.2} MiB (pre-crash), {:.2} MiB (post-recovery) vs {BASELINE_MIB} MiB containerd-shim RSS baseline => {:.0}x smaller (RSS-to-RSS); PSS {:.2} MiB / {:.2} MiB",
        mib(total_rss_1),
        mib(total_rss_2),
        BASELINE_MIB / mib(total_rss_1),
        mib(total_pss_1),
        mib(total_pss_2),
    );
    assert!(mib(total_rss_1) < 32.0, "anchor+rt RSS should be tiny");
    drop(h);
    assert!(!dir.exists());
    if let Some(cg) = &cgroup {
        assert!(!cg.exists(), "private test cgroup removed");
    }
}

/// Regression (R3 #1): `c01`'s payload exits 7 and is reaped by the anchor *before* rt
/// sends `Store` (`--exit-before-store c01` + a pre-written `c01.exit`). With the `< 6.15`
/// path forced, no `Reaped` note can ever follow, so the only source of the true code
/// is `StoreAck.status`: rt must report `code=7` right away, never 137 after 505 ms.
#[test]
#[allow(clippy::too_many_lines)]
fn early_reaped_exit_status_via_store_ack_forced_fallback() {
    let e2e = std::env::var("RK_RUNTIME_SPIKE_E2E").is_ok_and(|v| v == "1");
    let require_priv = std::env::var("RK_REQUIRE_PRIVILEGED").is_ok_and(|v| v == "1");
    if !e2e && !require_priv {
        println!("skipped: set RK_RUNTIME_SPIKE_E2E=1 (or RK_REQUIRE_PRIVILEGED=1) to run");
        return;
    }
    let _serial = E2E_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    println!("\n===== E2E early-reaped StoreAck status (forced-fallback) =====");
    let root = rustix::process::getuid().is_root();
    assert!(
        !require_priv || root,
        "RK_REQUIRE_PRIVILEGED=1 but not root"
    );
    let ns = std::env::var("RK_SPIKE_NS")
        .unwrap_or_else(|_| if root { "root" } else { "userns" }.into());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let tag = format!("rk-spike-early-{}-{nanos}", std::process::id());
    let dir = std::env::temp_dir().join(&tag);
    let (log_dir, ctl_dir) = (dir.join("logs"), dir.join("ctl"));
    fs::create_dir_all(&ctl_dir).unwrap();
    fs::write(ctl_dir.join("c01.exit"), "7").unwrap(); // c01 exits on its first tick
    let cgroup = (root && ns == "root" && Path::new("/sys/fs/cgroup/cgroup.controllers").exists())
        .then(|| PathBuf::from("/sys/fs/cgroup").join(&tag));

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rk-spike-anchor"));
    cmd.args([
        "--socket",
        &tag,
        "--respawn-delay-ms",
        &RESPAWN_DELAY_MS.to_string(),
        "--max-slots",
        "3",
        "--",
    ])
    .arg(env!("CARGO_BIN_EXE_rk-spike-rt"))
    .args([
        "--anchor",
        &tag,
        "--launch",
        env!("CARGO_BIN_EXE_rk-spike-launch"),
    ])
    .args([
        "--count",
        "3",
        "--interval",
        "0.5",
        "--ns",
        &ns,
        "--exit-info",
        "fallback",
        "--exit-before-store",
        "c01",
    ])
    .arg("--log-dir")
    .arg(&log_dir)
    .arg("--ctl-dir")
    .arg(&ctl_dir);
    if let Some(cg) = &cgroup {
        cmd.arg("--cgroup-parent").arg(cg);
    }
    let mut anchor = cmd
        .stdout(Stdio::piped())
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = anchor.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for l in BufReader::new(stdout).lines().map_while(Result::ok) {
            println!("{l}");
            if tx.send(l).is_err() {
                break;
            }
        }
    });
    let mut h = Harness {
        anchor,
        dir: dir.clone(),
        cgroup: cgroup.clone(),
        pidfds: BTreeMap::new(),
    };
    let mut ev = Events {
        rx,
        all: Vec::new(),
    };
    let kernel = ev.wait("rt kernel probe", Duration::from_secs(20), |l| {
        l.starts_with("RK rt kernel")
    });
    assert_eq!(
        field(&kernel, "effective"),
        Some("forced-fallback"),
        "{kernel}"
    );
    let ready = ev.wait("rt ready", Duration::from_secs(60), |l| {
        l.starts_with("RK rt ready")
    });
    let rt1 = ev
        .all
        .iter()
        .find(|l| l.starts_with("RK anchor rt_spawn gen=1"))
        .cloned()
        .unwrap();
    h.pidfds.insert(
        "rt1".into(),
        pidfd(field(&rt1, "pid").unwrap().parse().unwrap()),
    );
    for l in ev.all.iter().filter(|l| l.starts_with("RK rt launched")) {
        let id = field(l, "id").unwrap().to_owned();
        if id != "c01" {
            h.pidfds
                .insert(id, pidfd(field(l, "pid").unwrap().parse().unwrap()));
        }
    }
    assert_eq!(field(&ready, "launched"), Some("3"), "{ready}");
    assert_eq!(field(&ready, "anchor_slots"), Some("3"), "{ready}");

    let pre = ev.wait_any("exit_before_store", Duration::from_secs(5), |l| {
        l.starts_with("RK rt exit_before_store") && field(l, "id") == Some("c01")
    });
    assert_eq!(field(&pre, "payload_exited"), Some("true"), "{pre}");
    let early = ev.wait_any("anchor early reap", Duration::from_secs(5), |l| {
        l.starts_with("RK anchor store_early_reaped") && field(l, "id") == Some("c01")
    });
    assert_eq!(field(&early, "status"), Some("0x700"), "{early}");
    let launched = ev.wait_any("c01 launched", Duration::from_secs(5), |l| {
        l.starts_with("RK rt launched") && field(l, "id") == Some("c01")
    });
    assert_eq!(
        field(&launched, "store_status"),
        Some("0x700"),
        "StoreAck must carry the early-reaped status: {launched}"
    );
    let exited = ev.wait_any("c01 exited", Duration::from_secs(10), |l| {
        l.starts_with("RK rt exited") && field(l, "id") == Some("c01")
    });
    assert!(exited.contains("exited code=7"), "{exited}");
    assert_eq!(
        field(&exited, "k8s_exit_code"),
        Some("7"),
        "never a false 137: {exited}"
    );
    assert_eq!(field(&exited, "via"), Some("anchor-waitid"), "{exited}");
    assert_eq!(field(&exited, "anchor_status"), Some("0x700"), "{exited}");
    let waited_us: u64 = field(&exited, "waited_us").unwrap().parse().unwrap();
    assert!(
        waited_us < 500_000,
        "resolved from StoreAck, not after the Reaped-note deadline: {exited}"
    );
    let fin = ev.wait_any("c01 finished", Duration::from_secs(10), |l| {
        l.starts_with("RK rt finished") && field(l, "id") == Some("c01")
    });
    assert_eq!(field(&fin, "logs"), Some("complete"), "{fin}");
    ev.drain();
    assert!(
        !ev.all
            .iter()
            .any(|l| l.contains("early_stale") || l.contains("k8s_exit_code=137")),
        "no stale/unknown exit anywhere"
    );
    println!("\n===== early-reaped report =====\n{pre}\n{early}\n{launched}\n{exited}\n{fin}");
    drop(h);
    assert!(!dir.exists());
    if let Some(cg) = &cgroup {
        assert!(!cg.exists(), "private test cgroup removed");
    }
}
