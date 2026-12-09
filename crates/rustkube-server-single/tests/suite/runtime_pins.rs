//! Hybrid/managed runtime (R3/R4): verified cgroup fds, encoded pin dirs and
//! socket-LB pin retirement across restart, shutdown and crash.

use super::*;

/// Fake `rustkube-anchor` (respawns rt) / `rustkube-rt` (binds
/// `<run-dir>/rt.sock`, ignores `SIGTERM`) / empty `rustkube-launch` as
/// Python scripts; `None` when no `python3` is installed.
#[cfg(target_os = "linux")]
fn r3_fake_runtime_bins(dir: &std::path::Path) -> Option<PathBuf> {
    let py = ["/usr/bin/python3", "/usr/local/bin/python3", "/bin/python3"]
        .into_iter()
        .map(std::path::Path::new)
        .find(|p| p.is_file())?;
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let anchor = format!(
        "#!{}\nimport subprocess, sys, time\n\
         argv = sys.argv[sys.argv.index('--') + 1:]\n\
         while True:\n    subprocess.Popen(argv).wait()\n    time.sleep(0.05)\n",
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

/// `st_ino` of a directory fd (`dup` + `fstat`, never a path lookup) — the
/// cgroup id the socket-LB loader names its `cg-<id>` pin directory after.
#[cfg(target_os = "linux")]
fn r3_fd_ino(fd: std::os::fd::BorrowedFd<'_>) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::File::from(fd.try_clone_to_owned().unwrap())
        .metadata()
        .unwrap()
        .ino()
}

/// Exactly what the server binary does once `--spawn-runtime` is ready:
/// hand the owned subtree (path + PINNED fd) to the add-ons, then build the
/// `rk-proxy` configuration the server runs with.
#[cfg(target_os = "linux")]
fn r3_server_proxy_config(
    cfg: &mut ServerConfig,
    rt: &rustkube_server_single::managed_rt::ManagedRuntime,
) -> rk_proxy::ProxyControllerConfig {
    cfg.rt_pod_cgroup_parent = Some(rt.owned_cgroup().to_path_buf());
    cfg.rt_pod_cgroup_root = Some(rustkube_kubelet_rt::PinnedDir::new(
        rt.owned_cgroup_fd().unwrap(),
    ));
    rustkube_server_single::proxy_controller_config(cfg)
}

/// Lays out the socket-LB pins the loader creates for cgroup `id`.
#[cfg(target_os = "linux")]
fn r3_pin(pin_dir: &std::path::Path, id: u64) -> PathBuf {
    let d = rk_proxy::rk_proxy_ebpf::cgroup_pin_dir(pin_dir, id);
    std::fs::create_dir_all(&d).unwrap();
    for name in rk_proxy::rk_proxy_ebpf::PINNED_OBJECTS {
        std::fs::write(d.join(name), b"pinned").unwrap();
    }
    d
}

#[cfg(target_os = "linux")]
fn r3_fully_pinned(d: &std::path::Path) -> bool {
    rk_proxy::rk_proxy_ebpf::PINNED_OBJECTS
        .iter()
        .all(|n| d.join(n).is_file())
}

/// R3 P1-4 / P1-2: the shipped server's `hybrid` socket-LB wiring. The
/// configuration `rustkube-server-single` builds from a ready managed
/// runtime must hand the loader the verified owned-subtree fd, `PodNetns`
/// scoping, and a REQUIRED `pin_dir` under the configured bpffs pin root
/// whose node component is bpffs-safe (`worker.example.org` has a `.`,
/// which bpffs refuses). Fails if the server stops supplying `pin_dir`.
#[cfg(target_os = "linux")]
#[test]
fn r3_p1_4_hybrid_server_supplies_verified_cgroup_fd_and_encoded_pin_dir() {
    use std::os::unix::fs::MetadataExt as _;

    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::new(dir.path().join("data"));
    assert_eq!(
        cfg.proxy_bpf_pin_root,
        PathBuf::from("/sys/fs/bpf/rustkube-proxy"),
        "default bpffs pin root"
    );
    cfg.proxy_mode = rk_proxy::ProxyMode::Hybrid;
    cfg.node_name = "worker.example.org".to_owned();
    let pin_root = dir.path().join("bpffs");
    cfg.proxy_bpf_pin_root = pin_root.clone();

    // No owned subtree yet: hybrid degrades to nftables-only.
    let pc = rustkube_server_single::proxy_controller_config(&cfg);
    assert_eq!(pc.mode, rk_proxy::ProxyMode::Hybrid);
    assert!(pc.ebpf.cgroup_path.is_none() && pc.ebpf.cgroup_fd.is_none());

    let owned = dir.path().join("cg").join("rk-managed-1-00");
    std::fs::create_dir_all(&owned).unwrap();
    let owned_ino = std::fs::metadata(&owned).unwrap().ino();
    cfg.rt_pod_cgroup_parent = Some(owned.clone());
    cfg.rt_pod_cgroup_root = Some(rustkube_kubelet_rt::PinnedDir::new(
        std::os::fd::OwnedFd::from(std::fs::File::open(&owned).unwrap()),
    ));
    let pc = rustkube_server_single::proxy_controller_config(&cfg);
    assert_eq!(pc.ebpf.cgroup_path.as_deref(), Some(owned.as_path()));
    let fd = pc.ebpf.cgroup_fd.as_ref().expect("verified cgroup fd");
    assert_eq!(
        r3_fd_ino(fd.fd()),
        owned_ino,
        "attach target = owned subtree"
    );
    assert!(matches!(
        pc.ebpf.netns_scope,
        rk_proxy::rk_proxy_ebpf::NetnsScope::PodNetns { .. }
    ));
    let pin_dir = pc.ebpf.pin_dir.clone().expect("server must supply pin_dir");
    assert_eq!(pin_dir, pin_root.join("worker_dexample_dorg"));
    assert_eq!(Some(pin_dir.clone()), cfg.socket_lb_pin_dir());
    let id_dir = rk_proxy::rk_proxy_ebpf::cgroup_pin_dir(&pin_dir, owned_ino);
    for c in id_dir.strip_prefix(&pin_root).unwrap().components() {
        let c = c.as_os_str().to_str().unwrap();
        assert!(!c.contains('.') && !c.contains('/'), "bpffs-safe: {c:?}");
    }
    let mut other = ServerConfig::new(dir.path().join("data2"));
    other.node_name = "worker-example-org".to_owned();
    other.proxy_bpf_pin_root = pin_root.clone();
    assert_ne!(
        other.socket_lb_pin_dir(),
        Some(pin_dir),
        "distinct node names never share a pin directory"
    );

    // A node name without a bpffs encoding: no pins, so no forward rewrites.
    cfg.node_name = ["a"; 127].join(".");
    let pc = rustkube_server_single::proxy_controller_config(&cfg);
    assert!(pc.ebpf.pin_dir.is_none() && pc.ebpf.cgroup_path.is_none());
}

/// R3 P1-4 / P1-3: the managed-runtime lifecycle of the shipped server's
/// socket-LB pins across a clean restart AND a crash. Each run gets a fresh
/// owned subtree (a new `cg-<id>` pin directory under the server's
/// configured pin root); a clean shutdown releases the retired subtree's
/// pins, and the next start's crash recovery releases a crashed run's
/// pins, while unrelated (live) cgroups' pins are never touched.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_p1_4_managed_runtime_releases_retired_socket_lb_pins_across_restart_and_crash() {
    use rustkube_server_single::managed_rt::{
        ManagedRuntime as ManagedRt, OWNED_CGROUP_STATE_FILE,
    };

    let dir = TempDir::new().unwrap();
    let Some(bin) = r3_fake_runtime_bins(dir.path()) else {
        return;
    };
    let run = dir.path().join("run");
    let mut cfg = ServerConfig::new(dir.path().join("data"));
    cfg.runtime = RuntimeMode::Rt {
        socket: run.join("rt.sock"),
    };
    cfg.proxy_mode = rk_proxy::ProxyMode::Hybrid;
    cfg.node_name = "worker.example.org".to_owned();
    cfg.proxy_bpf_pin_root = dir.path().join("bpffs");
    let parent = dir.path().join("cg");
    let managed = rustkube_server_single::ManagedRuntime {
        bin_dir: Some(bin),
        cgroup_parent: parent.clone(),
        stop_on_exit: false,
    };
    let foreign_cg = parent.join("pod-foreign");
    std::fs::create_dir_all(&foreign_cg).unwrap();
    let foreign_ino = {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(&foreign_cg).unwrap().ino()
    };

    // Run 1: clean start + shutdown.
    let mut rt1 = ManagedRt::spawn(&cfg, &managed).unwrap();
    rt1.wait_ready(Duration::from_secs(10)).await.unwrap();
    let pc1 = r3_server_proxy_config(&mut cfg, &rt1);
    let pin_dir = pc1.ebpf.pin_dir.clone().expect("server supplies pin_dir");
    let foreign_pins = r3_pin(&pin_dir, foreign_ino);
    let id1 = r3_fd_ino(pc1.ebpf.cgroup_fd.as_ref().unwrap().fd());
    let pins1 = r3_pin(&pin_dir, id1);
    drop(pc1);
    let cg1 = rt1.owned_cgroup().to_path_buf();
    rt1.shutdown_with_grace(Duration::from_millis(300))
        .await
        .unwrap();
    assert!(!cg1.exists(), "run 1 subtree retired");
    assert!(!pins1.exists(), "run 1 pins released on clean shutdown");
    assert!(r3_fully_pinned(&foreign_pins), "unrelated cgroup pins kept");

    // Run 2: a fresh subtree (new pin directory), then a crash.
    let mut rt2 = ManagedRt::spawn(&cfg, &managed).unwrap();
    rt2.wait_ready(Duration::from_secs(10)).await.unwrap();
    let pc2 = r3_server_proxy_config(&mut cfg, &rt2);
    assert_eq!(
        pc2.ebpf.pin_dir.as_ref(),
        Some(&pin_dir),
        "same node pin dir"
    );
    let id2 = r3_fd_ino(pc2.ebpf.cgroup_fd.as_ref().unwrap().fd());
    assert_ne!(id2, id1, "every run attaches to a fresh cgroup");
    let pins2 = r3_pin(&pin_dir, id2);
    drop(pc2);
    let cg2 = rt2.owned_cgroup().to_path_buf();
    let pgid = i32::try_from(rt2.anchor_pid()).unwrap();
    let rt_pid = rt2.rt_pid().unwrap();
    rustix::process::kill_process_group(
        rustix::process::Pid::from_raw(pgid).unwrap(),
        rustix::process::Signal::KILL,
    )
    .unwrap();
    drop(rt2); // crash: no shutdown, the recovery record stays
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::fs::read_to_string(format!("/proc/{rt_pid}/stat")).is_ok_and(|s| {
        s.rfind(')')
            .and_then(|i| s.get(i + 2..i + 3))
            .is_some_and(|st| st != "Z" && st != "X")
    }) {
        assert!(Instant::now() < deadline, "crashed rt never exited");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(cg2.is_dir() && run.join(OWNED_CGROUP_STATE_FILE).exists());
    assert!(r3_fully_pinned(&pins2), "pins outlive the crashed process");

    // Run 3: crash recovery retires run 2's subtree AND releases its pins.
    let mut rt3 = ManagedRt::spawn(&cfg, &managed).unwrap();
    assert!(!cg2.exists(), "crashed subtree reaped");
    assert!(!pins2.exists(), "crashed run's pins released by recovery");
    assert!(r3_fully_pinned(&foreign_pins));
    rt3.wait_ready(Duration::from_secs(10)).await.unwrap();
    let pc3 = r3_server_proxy_config(&mut cfg, &rt3);
    let id3 = r3_fd_ino(pc3.ebpf.cgroup_fd.as_ref().unwrap().fd());
    let pins3 = r3_pin(&pin_dir, id3);
    drop(pc3);
    rt3.shutdown_with_grace(Duration::from_millis(300))
        .await
        .unwrap();
    assert!(!pins3.exists());
    assert!(r3_fully_pinned(&foreign_pins), "never touched");
    let left: Vec<_> = std::fs::read_dir(&pin_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        left,
        [foreign_pins.file_name().unwrap().to_owned()],
        "no retired cgroup's pins accumulate across restarts"
    );
}

/// R4 P1-2: one live `rustkube-server-single --spawn-runtime --proxy-mode
/// hybrid` process (the REAL binary) whose stdout lines are streamed
/// through a reader thread while the test polls the filesystem.
#[cfg(target_os = "linux")]
struct R4Server {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
    stdout: Vec<String>,
    stderr: Option<std::thread::JoinHandle<String>>,
}

/// The paths a hybrid lifecycle scenario runs with.
#[cfg(target_os = "linux")]
struct R4Paths {
    base: PathBuf,
    bin: PathBuf,
    cg_parent: PathBuf,
    pin_root: PathBuf,
}

#[cfg(target_os = "linux")]
impl R4Server {
    fn start(p: &R4Paths, node: &str) -> Self {
        Self::launch(
            p,
            &[
                // A clean stop here must retire the subtree and its pins
                // (the default detaches and keeps them for the next start).
                "--stop-runtime-on-exit",
                "--ephemeral",
                "--proxy-mode",
                "hybrid",
                "--node-name",
                node,
            ],
        )
    }

    /// The shipped binary with `--spawn-runtime` on `p`'s paths, plus `extra`.
    fn launch(p: &R4Paths, extra: &[&str]) -> Self {
        use std::io::{BufRead as _, BufReader, Read as _};
        use std::process::{Command, Stdio};

        let mut child = Command::new(env!("CARGO_BIN_EXE_rustkube-server-single"))
            .args([
                "server",
                "--single-node",
                "--spawn-runtime",
                "--no-metrics",
                // Host checks are not what this test is about.
                "--no-preflight",
            ])
            .args(extra)
            .arg("--bind-addr=127.0.0.1:0")
            .arg(format!("--proxy-bpf-pin-root={}", p.pin_root.display()))
            .arg(format!("--data-dir={}", p.base.join("data").display()))
            .arg(format!(
                "--runtime-socket={}",
                p.base.join("run/rt.sock").display()
            ))
            .arg(format!("--runtime-bin-dir={}", p.bin.display()))
            .arg(format!("--rt-cgroup-parent={}", p.cg_parent.display()))
            .arg(format!("--cni-conf-dir={}", p.base.join("cni").display()))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let out = child.stdout.take().unwrap();
        let mut err = child.stderr.take().unwrap();
        let (tx, lines) = std::sync::mpsc::sync_channel(256);
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let stderr = std::thread::spawn(move || {
            let mut s = String::new();
            let _ignored = err.read_to_string(&mut s);
            s
        });
        Self {
            child,
            lines,
            stdout: Vec::new(),
            stderr: Some(stderr),
        }
    }

    /// The next stdout line containing `pat` (`None` once the process
    /// closed its stdout without printing one).
    fn line(&mut self, pat: &str) -> Option<String> {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(
                !left.is_zero(),
                "no {pat:?} line within 120s: {:?}",
                self.stdout
            );
            match self.lines.recv_timeout(left) {
                Ok(l) => {
                    self.stdout.push(l.clone());
                    if l.contains(pat) {
                        return Some(l);
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return None,
            }
        }
    }

    fn expect_line(&mut self, pat: &str) -> String {
        match self.line(pat) {
            Some(l) => l,
            None => {
                let (status, out, err) = self.finish(None);
                panic!("server exited ({status:?}) without a {pat:?} line\n{out:#?}\n{err}");
            }
        }
    }

    fn exited(&mut self) -> bool {
        self.child.try_wait().unwrap().is_some()
    }

    /// Non-blocking: drains every stdout line printed so far and reports
    /// whether any line of the run contains `pat`.
    fn saw(&mut self, pat: &str) -> bool {
        while let Ok(l) = self.lines.try_recv() {
            self.stdout.push(l);
        }
        self.stdout.iter().any(|l| l.contains(pat))
    }

    /// Optionally signals the server, then waits for its exit and returns
    /// its status, every stdout line and its stderr.
    fn finish(
        &mut self,
        sig: Option<rustix::process::Signal>,
    ) -> (std::process::ExitStatus, Vec<String>, String) {
        if let Some(sig) = sig {
            let pid = i32::try_from(self.child.id()).unwrap();
            let _gone =
                rustix::process::kill_process(rustix::process::Pid::from_raw(pid).unwrap(), sig);
        }
        let deadline = Instant::now() + Duration::from_secs(120);
        let status = loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                break s;
            }
            assert!(Instant::now() < deadline, "server did not exit");
            std::thread::sleep(Duration::from_millis(20));
        };
        while let Ok(l) = self.lines.recv_timeout(Duration::from_secs(10)) {
            self.stdout.push(l);
        }
        let err = self
            .stderr
            .take()
            .map_or_else(String::new, |h| h.join().unwrap());
        (status, self.stdout.clone(), err)
    }
}

/// A failed assertion never leaves the server running.
#[cfg(target_os = "linux")]
impl Drop for R4Server {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _killed = self.child.kill();
            let _reaped = self.child.wait();
        }
    }
}

/// [`fake_runtime_bin_dir`] whose fake anchor forwards `SIGTERM` to its rt
/// (like the real anchor), so every orderly stop is quick instead of
/// waiting out `STOP_GRACE`. `None` without `python3`.
#[cfg(target_os = "linux")]
fn r4_fake_runtime_bins(dir: &std::path::Path) -> Option<PathBuf> {
    let bin = fake_runtime_bin_dir(dir)?;
    let py = ["/usr/bin/python3", "/usr/local/bin/python3", "/bin/python3"]
        .into_iter()
        .map(std::path::Path::new)
        .find(|p| p.is_file())?;
    let anchor = format!(
        "#!{}\nimport signal, subprocess, sys, time\n\
         rt = subprocess.Popen(sys.argv[sys.argv.index('--') + 1:])\n\
         def term(*_):\n    rt.terminate()\n    rt.wait()\n    sys.exit(0)\n\
         signal.signal(signal.SIGTERM, term)\n\
         while True:\n    time.sleep(3600)\n",
        py.display()
    );
    std::fs::write(bin.join("rustkube-anchor"), anchor).unwrap();
    Some(bin)
}

/// `true` while `pid` is a live (non-zombie) process.
#[cfg(target_os = "linux")]
fn r4_alive(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
        s.rfind(')')
            .and_then(|i| s.get(i + 2..i + 3))
            .is_some_and(|st| st != "Z" && st != "X")
    })
}

/// `key=value` field of a whitespace-separated stdout line.
#[cfg(target_os = "linux")]
fn r4_field(line: &str, key: &str) -> String {
    line.split_whitespace()
        .find_map(|w| w.strip_prefix(key))
        .unwrap_or_else(|| panic!("{key} missing in {line:?}"))
        .to_owned()
}

/// What one hybrid server run left behind.
#[cfg(target_os = "linux")]
struct R4Run {
    /// Every stdout line of the run.
    stdout: Vec<String>,
    /// The run's owned pod cgroup subtree.
    owned: PathBuf,
    /// The run's `<pin-dir>/cg-<id>` socket-LB pin directory.
    pins: PathBuf,
}

/// The socket-LB objects the loader pins on a privileged bpffs host.
#[cfg(target_os = "linux")]
const R4_REAL_PINS: [&str; 2] = ["rk_sk_revnat", "rk_peername4"];

/// One attempt of a hybrid server run under `node`: the REAL binary must
/// report the managed runtime's owned subtree as its socket-LB attach
/// cgroup (by path AND the verified fd's id) with the bpffs-encoded node
/// pin directory; the live process must then create `<pin-dir>/cg-<id>`
/// (unprivileged: the loader's pin directory, made before any BPF syscall;
/// `real_pins`: the pinned kernel objects themselves).
///
/// `crash = false` — the run ends through exactly one of two explicit
/// shutdown paths, each verified (exit status, report, retired pins,
/// subtree and record), never one mistaken for the other:
///
/// * clean stop: the server prints its `rustkube-server-single ready`
///   line, the live `cg-<id>` pins are observed, then `SIGTERM` — exit
///   status 0, `rustkube-server-single stopped`, pins released. R5 P1:
///   this is the ONLY path accepted when `real_pins` (privileged): a run
///   that never reaches readiness fails the test (except a lost
///   `rk-proxy` table-ownership race, which is retried);
/// * unprivileged failed startup (`real_pins = false` only): without
///   `CAP_NET_ADMIN` the nftables dataplane cannot start, so the server
///   exits by itself BEFORE readiness — non-zero exit status, the
///   documented `error: start server:` cause, and the managed
///   runtime's shutdown still reports and removes the pins it created.
///   Any other early exit (panic, managed-runtime death, a zero status
///   without readiness) fails the test.
///
/// `crash = true`: SIGKILL of the server and its runtime's process group
/// once the pins exist — they and the recovery record must survive.
/// `None`: the attempt must be retried (the process exited before the
/// crash could be observed, or lost the netns-wide `rk-proxy` table
/// ownership to a concurrent test). The attempt's stdout is returned in
/// every case.
#[cfg(target_os = "linux")]
fn r4_attempt(
    p: &R4Paths,
    node: &str,
    real_pins: bool,
    crash: bool,
) -> (Vec<String>, Option<R4Run>) {
    use std::os::unix::fs::MetadataExt as _;

    let record = p
        .base
        .join("run")
        .join(rustkube_server_single::managed_rt::OWNED_CGROUP_STATE_FILE);
    let mut s = R4Server::start(p, node);
    let ready = s.expect_line("runtime ready");
    let anchor: i32 = r4_field(&ready, "pid=").parse().unwrap();
    let rt_pid: i32 = ready
        .split("rustkube-rt pid=")
        .nth(1)
        .and_then(|r| r.split_whitespace().next())
        .unwrap()
        .parse()
        .unwrap();
    let owned = PathBuf::from(r4_field(&ready, "cgroup="));
    assert_eq!(owned.parent(), Some(p.cg_parent.as_path()));
    let owned_ino = std::fs::metadata(&owned).unwrap().ino();

    // The binary's own report of the proxy wiring it starts with.
    let wiring = s.expect_line("rustkube-server-single proxy:");
    assert!(
        wiring.contains("proxy-mode=hybrid socket-lb=on"),
        "the shipped binary must hand the managed cgroup to hybrid socket LB: {wiring}"
    );
    assert_eq!(PathBuf::from(r4_field(&wiring, "cgroup=")), owned);
    let id: u64 = r4_field(&wiring, "cgroup-id=").parse().unwrap();
    assert_eq!(id, owned_ino, "attach fd = the owned subtree");
    let pin_dir = rk_proxy::rk_proxy_ebpf::node_pin_dir_in(&p.pin_root, node).unwrap();
    assert_eq!(PathBuf::from(r4_field(&wiring, "pin-dir=")), pin_dir);
    let pins = rk_proxy::rk_proxy_ebpf::cgroup_pin_dir(&pin_dir, id);
    let released = format!("socket-LB pins {} released", pins.display());

    // The live process creates the pins of ITS cgroup.
    let created = |d: &std::path::Path| {
        d.is_dir() && (!real_pins || R4_REAL_PINS.iter().all(|n| d.join(n).exists()))
    };
    let ready_pat = "rustkube-server-single ready in";
    // Every exit path must have retired the run's state the same way.
    let assert_retired = |status: std::process::ExitStatus, stdout: &[String], stderr: &str| {
        assert!(
            stdout.iter().any(|l| l.contains(&released)),
            "shutdown must release {released} ({status:?})\n{stdout:#?}\n{stderr}"
        );
        assert!(!pins.exists(), "pins retired on shutdown");
        assert!(!owned.exists(), "owned subtree retired");
        assert!(!record.exists(), "recovery record deleted");
    };
    let deadline = Instant::now() + Duration::from_secs(120);
    let (observed, ready) = loop {
        let ready = s.saw(ready_pat);
        let observed = created(&pins);
        // A crash is injected as soon as the pins exist; a clean stop
        // additionally waits for readiness.
        if observed && (crash || ready) {
            break (true, ready);
        }
        if s.exited() {
            break (observed, ready);
        }
        assert!(
            Instant::now() < deadline,
            "no pins at {} (ready={ready})",
            pins.display()
        );
        std::thread::sleep(Duration::from_millis(2));
    };

    if crash && observed {
        let (_, stdout, _) = s.finish(Some(rustix::process::Signal::KILL));
        // The crash takes the runtime's process group down with it.
        let _gone = rustix::process::kill_process_group(
            rustix::process::Pid::from_raw(anchor).unwrap(),
            rustix::process::Signal::KILL,
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while r4_alive(rt_pid) || r4_alive(anchor) {
            assert!(Instant::now() < deadline, "crashed runtime never exited");
            std::thread::sleep(Duration::from_millis(20));
        }
        if created(&pins) && record.exists() && owned.is_dir() {
            let run = R4Run {
                stdout: stdout.clone(),
                owned,
                pins,
            };
            return (stdout, Some(run));
        }
        // The server had already begun its own (failed-startup) shutdown.
        return (stdout, None);
    }

    if observed && ready {
        // Clean stop: ready, live pins observed, then SIGTERM.
        let (status, stdout, stderr) = s.finish(Some(rustix::process::Signal::TERM));
        assert!(
            status.success(),
            "SIGTERM after readiness must exit 0 ({status:?})\n{stdout:#?}\n{stderr}"
        );
        assert!(
            stdout.iter().any(|l| l == "rustkube-server-single stopped"),
            "no clean-stop report ({status:?})\n{stdout:#?}\n{stderr}"
        );
        assert_retired(status, &stdout, &stderr);
        // (`crash` runs never get here: they are killed once pinned.)
        let run = R4Run {
            stdout: stdout.clone(),
            owned,
            pins,
        };
        return (stdout, Some(run));
    }

    // The server exited by itself before a clean stop could be requested.
    let (status, stdout, stderr) = s.finish(None);
    let reported = stdout.iter().any(|l| l.contains(&released));
    if !observed && !reported {
        // Table ownership is acquired before the loader runs: losing the
        // netns-wide table to a concurrent test pins nothing. Retried.
        assert!(
            stderr.contains("table ownership"),
            "the server never created {} ({status:?})\n{stdout:#?}\n{stderr}",
            pins.display()
        );
        return (stdout, None);
    }
    assert!(
        !real_pins,
        "privileged run must reach readiness and stop cleanly on SIGTERM, never via a \
         failed startup (ready={ready}, {status:?})\n{stdout:#?}\n{stderr}"
    );
    // Unprivileged failed startup — the only other accepted path.
    assert!(
        !ready && !status.success(),
        "only a non-zero exit BEFORE readiness is a failed startup (ready={ready}, \
         {status:?})\n{stdout:#?}\n{stderr}"
    );
    assert!(
        stderr.contains("error: start server:")
            && !stderr.contains("managed runtime died")
            && !stderr.contains("panicked"),
        "unexpected early exit ({status:?})\n{stdout:#?}\n{stderr}"
    );
    assert_retired(status, &stdout, &stderr);
    if crash {
        // Exited before the crash could be injected: try again.
        return (stdout, None);
    }
    let run = R4Run {
        stdout: stdout.clone(),
        owned,
        pins,
    };
    (stdout, Some(run))
}

/// [`r4_attempt`] retried while it reports `None`.
#[cfg(target_os = "linux")]
fn r4_run(p: &R4Paths, node: &str, real_pins: bool, crash: bool) -> (R4Run, Vec<String>) {
    // The first attempt's stdout (crash recovery runs only there).
    let mut first: Option<Vec<String>> = None;
    for _ in 0..6 {
        let (stdout, attempt) = r4_attempt(p, node, real_pins, crash);
        let first = first.get_or_insert(stdout);
        if let Some(run) = attempt {
            return (run, first.clone());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    panic!("hybrid server run under {node:?} (crash={crash}) never completed");
}

/// R4 P1-2 scenario on the REAL `rustkube-server-single` binary:
///
/// 1. `--spawn-runtime --proxy-mode hybrid` wires its owned subtree into
///    socket LB; the live process creates `cg-<id>` under the encoded node
///    pin dir; a clean shutdown releases them (and reports it);
/// 2. a second run is SIGKILLed (with its runtime) while its pins exist:
///    they and the recovery record survive the crash;
/// 3. a third run, restarted under ANOTHER `--node-name` (R4 P1-1), reaps
///    the crashed subtree and releases the crashed run's pins from the OLD
///    node's pin dir before it is ready, then pins under the new node's
///    dir and releases them on shutdown.
#[cfg(target_os = "linux")]
fn r4_hybrid_lifecycle(p: &R4Paths, real_pins: bool) {
    let old_node = "worker.example.org";
    let (run1, _) = r4_run(p, old_node, real_pins, false);
    assert!(
        !run1.stdout.iter().any(|l| l.contains("runtime recovery:")),
        "nothing to recover on a first start: {:?}",
        run1.stdout
    );

    let (crashed, _) = r4_run(p, old_node, real_pins, true);
    assert_ne!(
        crashed.owned, run1.owned,
        "every run attaches a fresh cgroup"
    );
    assert!(crashed.pins.is_dir() && crashed.owned.is_dir());

    let (run3, first_stdout) = r4_run(p, "worker-2", real_pins, false);
    let recovery = first_stdout
        .iter()
        .find(|l| l.contains("runtime recovery:"))
        .unwrap_or_else(|| panic!("no crash recovery reported: {first_stdout:#?}"));
    assert!(
        recovery.contains(&format!(
            "reaped crashed instance's cgroup {}",
            crashed.owned.display()
        )) && recovery.contains(&format!(
            "released socket-LB pins {}",
            crashed.pins.display()
        )),
        "{recovery}"
    );
    assert!(!crashed.pins.exists(), "crashed run's pins released");
    assert!(!crashed.owned.exists(), "crashed subtree reaped");
    assert_eq!(
        run3.pins.parent(),
        rk_proxy::rk_proxy_ebpf::node_pin_dir_in(&p.pin_root, "worker-2").as_deref(),
        "the new node name pins under its own encoded dir"
    );
    for node in [old_node, "worker-2"] {
        let dir = rk_proxy::rk_proxy_ebpf::node_pin_dir_in(&p.pin_root, node).unwrap();
        let left: Vec<_> = std::fs::read_dir(&dir)
            .map(|rd| rd.map(|e| e.unwrap().file_name()).collect())
            .unwrap_or_default();
        assert!(
            left.is_empty(),
            "no pins accumulate in {}: {left:?}",
            dir.display()
        );
    }
}

/// R4 P1-2 (runs everywhere, unprivileged included): the shipped binary
/// parses `--proxy-mode hybrid --proxy-bpf-pin-root`, hands the managed
/// runtime's owned cgroup (verified fd) and the encoded node pin dir to
/// `rk-proxy`, whose loader creates the run's `cg-<id>` pin directory in
/// the live process before any BPF syscall; those pins are retired by a
/// clean shutdown and by crash recovery after a SIGKILL (also across a
/// `--node-name` change). Without the `main.rs` cgroup handoff, the
/// binary reports `socket-lb=off` and creates no pins: this test fails.
#[cfg(target_os = "linux")]
#[test]
fn r4_p1_2_shipped_binary_hybrid_lifecycle_retires_pins_across_shutdown_and_crash() {
    let dir = TempDir::new().unwrap();
    let Some(bin) = r4_fake_runtime_bins(dir.path()) else {
        return;
    };
    let p = R4Paths {
        base: dir.path().to_path_buf(),
        bin,
        cg_parent: dir.path().join("cg"),
        pin_root: dir.path().join("bpffs"),
    };
    std::fs::create_dir_all(&p.cg_parent).unwrap();
    r4_hybrid_lifecycle(&p, false);
}

/// R4 P1-2 privileged variant (root + cgroup v2 + bpffs + nftables,
/// `RK_REQUIRE_BPF_ATTACH=1`, like the other privileged socket-LB tests):
/// the same lifecycle with the managed subtree under `/sys/fs/cgroup` and
/// the pin root on `/sys/fs/bpf`, observing the REAL pinned kernel objects
/// (`rk_sk_revnat`, `rk_peername4`) created by the live server process,
/// their survival across a SIGKILL, and their release by clean shutdown
/// and by the next start's crash recovery.
#[cfg(target_os = "linux")]
#[test]
fn privileged_shipped_binary_hybrid_lifecycle_pins_real_bpffs_objects() {
    if std::env::var_os("RK_REQUIRE_BPF_ATTACH").is_none() {
        return;
    }
    let dir = TempDir::new().unwrap();
    let bin = r4_fake_runtime_bins(dir.path()).expect("python3 for the fake runtime");
    let pid = std::process::id();
    let p = R4Paths {
        base: dir.path().to_path_buf(),
        bin,
        cg_parent: PathBuf::from(format!("/sys/fs/cgroup/rk-srv-hybrid-{pid}")),
        pin_root: PathBuf::from(format!("/sys/fs/bpf/rk-srv-hybrid-{pid}")),
    };
    std::fs::create_dir(&p.cg_parent).unwrap();
    let result = std::panic::catch_unwind(|| r4_hybrid_lifecycle(&p, true));
    for node in ["worker.example.org", "worker-2"] {
        if let Some(d) = rk_proxy::rk_proxy_ebpf::node_pin_dir_in(&p.pin_root, node) {
            let _absent = std::fs::remove_dir(d);
        }
    }
    let _absent = std::fs::remove_dir(&p.pin_root);
    let _absent = std::fs::remove_dir(&p.cg_parent);
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}

/// Pod survival (item 1) on the SHIPPED binary: by default a stop DETACHES
/// from the server-owned runtime — the anchor, its rt, the owned subtree
/// and both records stay — and the next start ADOPTS that very runtime
/// (same anchor pid, rt pid and subtree; nothing respawned). A start with
/// `--stop-runtime-on-exit` then stops the ADOPTED runtime for good
/// (pidfds only, never `kill(-pgid)`) and retires the subtree and records.
#[cfg(target_os = "linux")]
#[test]
fn shipped_binary_detaches_on_stop_and_the_next_start_adopts_the_runtime() {
    use rustkube_server_single::managed_rt::{ANCHOR_STATE_FILE, OWNED_CGROUP_STATE_FILE};

    let dir = TempDir::new().unwrap();
    let Some(bin) = r4_fake_runtime_bins(dir.path()) else {
        return;
    };
    if std::fs::read_to_string("/proc/sys/kernel/random/boot_id").is_err() {
        return;
    }
    let p = R4Paths {
        base: dir.path().to_path_buf(),
        bin,
        cg_parent: dir.path().join("cg"),
        pin_root: dir.path().join("bpffs"),
    };
    std::fs::create_dir_all(&p.cg_parent).unwrap();
    let run = p.base.join("run");
    let pids = |ready: &str| -> (i32, i32, PathBuf) {
        let anchor: i32 = r4_field(ready, "pid=").parse().unwrap();
        let rt: i32 = ready
            .split("rustkube-rt pid=")
            .nth(1)
            .and_then(|r| r.split_whitespace().next())
            .unwrap()
            .parse()
            .unwrap();
        (anchor, rt, PathBuf::from(r4_field(ready, "cgroup=")))
    };
    // Stops a run once it is serving (or has given up starting by itself).
    let stop = |s: &mut R4Server| {
        let deadline = Instant::now() + Duration::from_secs(120);
        while !s.saw("rustkube-server-single ready in") && !s.exited() {
            assert!(Instant::now() < deadline, "neither ready nor exited");
            std::thread::sleep(Duration::from_millis(20));
        }
        s.finish(Some(rustix::process::Signal::TERM))
    };

    // Run 1: spawn, then stop (default: detach).
    let mut s1 = R4Server::launch(&p, &["--no-proxy"]);
    let (anchor, rt, owned) = pids(&s1.expect_line("runtime ready"));
    let (status, stdout, stderr) = stop(&mut s1);
    assert!(
        stdout
            .iter()
            .any(|l| l.contains("runtime detached: rustkube-anchor") && l.contains("detached")),
        "a default stop detaches ({status:?})\n{stdout:#?}\n{stderr}"
    );
    assert!(
        !stdout.iter().any(|l| l.contains("runtime stopped")),
        "{stdout:#?}"
    );
    assert!(
        r4_alive(anchor) && r4_alive(rt),
        "the runtime outlives the server"
    );
    assert!(owned.is_dir(), "the owned subtree (and its pods) stay");
    assert!(run.join(OWNED_CGROUP_STATE_FILE).exists());
    assert!(run.join(ANCHOR_STATE_FILE).exists());

    // Run 2: adopts the very same runtime, then (--stop-runtime-on-exit)
    // stops it for good.
    let mut s2 = R4Server::launch(&p, &["--no-proxy", "--stop-runtime-on-exit"]);
    let adopted = s2.expect_line("runtime recovery:");
    assert!(
        adopted.contains(&format!(
            "adopted the running runtime of a previous instance: rustkube-anchor pid {anchor}"
        )),
        "{adopted}"
    );
    assert_eq!(
        pids(&s2.expect_line("runtime ready")),
        (anchor, rt, owned.clone()),
        "same anchor, rt and owned subtree: nothing respawned"
    );
    let (status, stdout, stderr) = stop(&mut s2);
    assert!(
        stdout
            .iter()
            .any(|l| l.contains("runtime stopped: rustkube-anchor stopped (adopted")),
        "the adopted runtime is stopped for good ({status:?})\n{stdout:#?}\n{stderr}"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while r4_alive(anchor) || r4_alive(rt) {
        assert!(Instant::now() < deadline, "adopted runtime still running");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!owned.exists(), "owned subtree retired");
    assert!(
        !run.join(OWNED_CGROUP_STATE_FILE).exists(),
        "recovery record deleted"
    );
    assert!(
        !run.join(ANCHOR_STATE_FILE).exists(),
        "anchor record deleted"
    );
}
