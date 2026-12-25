//! Privileged ADR-007 exit-criteria E2E (`--isolation full`: real cgroup v2 leaves,
//! zero-pause sandboxes, pid/mnt/cgroup namespaces, rootfs + `pivot_root`).
//!
//! Gated: runs only with `RK_RT_REQUIRE_E2E=1` or `RK_REQUIRE_PRIVILEGED=1`, and then
//! **fails** (never degrades) unless running as root on cgroup v2.
//!
//! * **EC1** `kill -9` rt with N live containers + 3 exits inside the crash window: the
//!   respawned rt recovers every pidfd/pipe, resolves the crash-window exits with their
//!   true codes, leaves 0 resident launchers, and the combined anchor + rt `VmRSS`/`Pss`
//!   is reported.
//! * **EC2** exit 0 / 42 / `SIGKILL` (grace-0 stop → `cgroup.kill`) / real kernel OOM
//!   (`memory.max` 8 MiB → `OOMKilled`, `oom_kill > 0`), each with leaf removal and fd
//!   cleanup; plus rootfs/`pivot_root`/read-only/uid/hostname and exec (pipes + pty).
//! * **EC3** journal replay across a kubelet disconnect/reconnect **and** an rt crash:
//!   exact, monotonic, no drops, no duplicates.
//! * CRI log rotation under load (`0640`, contiguous retained window).
//! * Exec confinement: the launcher forks the session itself (no helper `execve`), so
//!   it stays non-dumpable continuously and enters the container's mount namespace
//!   only right before the user command's `execve` (a poisoned container
//!   `/etc/ld.so.preload` fires exactly once — for the exec'd binary, never for host
//!   code); the session joins every container namespace with its identity.
//! * A sticky `log_incomplete` survives rt restarts (running and exited).
//! * Recovery sweeps orphan pod cgroups and adopts pre-R2 `<pod>/<id>` leaves.
//! * B4 `hostNetwork` sandboxes: no `net` pin is created, containers run in the
//!   host network namespace (private ipc, node hostname) before and after an rt
//!   restart, and stop / remove never touch a netns.
//! * `mountPropagation`: a privileged `Bidirectional` bind returns a mount made
//!   in the container to the host, `HostToContainer` only receives host mounts,
//!   `None` neither; unauthorized / private-source `Bidirectional` fails closed.
//! * Device access (SeaweedFS CSI `hostPath: /dev` → `/dev`): an explicitly
//!   privileged, fully capable bind with `devices` keeps device nodes usable
//!   (`nosuid`, no `nodev`); without it start fails on `/dev/null` (`EACCES`),
//!   and an unauthorized request is refused at create. F-298(a): a
//!   non-privileged `devices` bind skips `nodev` only under its attached
//!   device program, else the start is refused.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    unreachable_pub
)]

mod common;

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use common::{MountGuard, Opts, Stack, count_comm, fd_count, wait_exit, wait_until};
use rustkube_rt::api::{ContainerState, Event, EventKind, ExitReason, ExitVia, SandboxSpec};
use rustkube_rt::client::Client;
use rustkube_rt::crilog::parse_cri_line;
use rustkube_rt::ids::{ContainerId, PodUid};
use rustkube_rt::util::MemStat;

fn stack(tag: &str, extra: &[&str]) -> Stack {
    Stack::start(
        tag,
        Opts {
            isolation: "full",
            extra_rt: extra.iter().map(|s| (*s).to_owned()).collect(),
            cgroup: true,
            in_tree_anchor: false,
        },
    )
}

fn exit_of(e: &Event) -> rustkube_rt::api::ExitInfo {
    match &e.kind {
        EventKind::ContainerExited { exit, .. } => *exit,
        other => panic!("{other:?}"),
    }
}

fn leaf(s: &Stack, pod: &str, id: &str) -> PathBuf {
    s.cgroup
        .as_ref()
        .unwrap()
        .join(format!("pod-{pod}"))
        .join(format!("ctr-{id}"))
}

fn report_mem(tag: &str, s: &Stack, rt_pid: i32) -> (f64, f64) {
    let a = MemStat::read(s.anchor_pid).unwrap();
    let r = MemStat::read(rt_pid).unwrap();
    let rss = (a.vm_rss + r.vm_rss) as f64 / 1024.0;
    let pss = (a.pss + r.pss) as f64 / 1024.0;
    println!(
        "RK e2e mem phase={tag} anchor_bin={} anchor_rss_kib={} anchor_pss_kib={} rt_rss_kib={} rt_pss_kib={} rt_hwm_kib={} combined_rss_mib={rss:.2} combined_pss_mib={pss:.2} resident_launchers={}",
        s.anchor_bin,
        a.vm_rss,
        a.pss,
        r.vm_rss,
        r.pss,
        r.vm_hwm,
        count_comm("rustkube-launch")
    );
    (rss, pss)
}

/// EC2: exit codes, SIGKILL via cgroup.kill, real OOM, cleanup.
fn ec2_exit_codes_oom_cleanup() {
    let mut s = stack("ec2", &[]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let pod = Stack::sandbox(&mut c, "p2", "ec2-host");
    let rt_pid = Stack::rt_pid(&mut c);
    let fds0 = fd_count(rt_pid);

    let z = s.run_sh(&mut c, &pod, "zero", "exit 0", |_| {});
    let e = exit_of(&wait_exit(&mut ev, z, Duration::from_secs(10)));
    assert_eq!(
        (e.code, e.reason, e.via),
        (0, ExitReason::Completed, ExitVia::PidfdInfoExit)
    );

    // An id that names a cgroup control file lands in its own `ctr-` leaf.
    let cp = s.run_sh(&mut c, &pod, "cgroup.procs", "exit 0", |_| {});
    assert_eq!(
        exit_of(&wait_exit(&mut ev, cp, Duration::from_secs(10))).code,
        0
    );
    assert!(
        s.cgroup
            .as_ref()
            .unwrap()
            .join("pod-p2")
            .join("cgroup.procs")
            .is_file()
    );

    let f = s.run_sh(&mut c, &pod, "ft2", "exit 42", |_| {});
    let e = exit_of(&wait_exit(&mut ev, f, Duration::from_secs(10)));
    assert_eq!((e.code, e.reason), (42, ExitReason::Error));

    let t = s.run_sh(
        &mut c,
        &pod,
        "term",
        "trap 'exit 42' TERM; echo trap-ready; while :; do sleep 0.1; done",
        |_| {},
    );
    Stack::wait_log(&mut c, t, "trap-ready");
    c.stop_container(t, 10_000).unwrap();
    assert_eq!(
        c.container_status(t).unwrap().exit.unwrap().code,
        42,
        "pid-1 TERM handler"
    );

    let k = s.run_sh(&mut c, &pod, "kill", "sleep 600", |_| {});
    let t0 = Instant::now();
    c.stop_container(k, 0).unwrap();
    let e = c.container_status(k).unwrap().exit.unwrap();
    assert_eq!((e.code, e.signal, e.reason), (137, 9, ExitReason::Error));
    println!("RK e2e sigkill_stop_ms={}", t0.elapsed().as_millis());

    let oom = s.run_sh(
        &mut c,
        &pod,
        "oom",
        "dd if=/dev/zero of=/dev/null bs=64M count=4; echo survived",
        |sp| {
            sp.memory_max = 8 << 20;
            sp.pids_max = 64;
        },
    );
    let ev_oom = wait_exit(&mut ev, oom, Duration::from_secs(20));
    let e = exit_of(&ev_oom);
    println!(
        "RK e2e oom code={} signal={} reason={} oom_kills={} via={}",
        e.code,
        e.signal,
        e.reason.as_str(),
        e.oom_kills,
        e.via.as_str()
    );
    assert_eq!(e.reason, ExitReason::OomKilled);
    assert!(e.oom_kills > 0);
    assert_eq!(e.code, 137);

    // Cleanup: leaves removed, fds back to baseline, no resident launchers.
    for id in ["zero", "cgroup.procs", "ft2", "term", "kill", "oom"] {
        let l = leaf(&s, "p2", id);
        assert!(
            wait_until(Duration::from_secs(5), || !l.exists()),
            "leaf {l:?} still present"
        );
    }
    assert!(
        wait_until(Duration::from_secs(5), || fd_count(rt_pid) <= fds0),
        "rt fds {} > {fds0}",
        fd_count(rt_pid)
    );
    assert_eq!(count_comm("rustkube-launch"), 0);
    for id in [z, cp, f, t, k, oom] {
        c.remove_container(id).unwrap();
    }
    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    let sb = s.run_dir.join("sandboxes").join("p2");
    assert!(!sb.exists(), "sandbox dir removed (ns pins unmounted)");
    assert!(!s.cgroup.as_ref().unwrap().join("pod-p2").exists());
    println!(
        "RK e2e ec2 ok rt_fds_baseline={fds0} rt_fds_after={}",
        fd_count(rt_pid)
    );
}

/// A test rootfs whose host binds are owned by a [`MountGuard`] (P0-1):
/// every bind of a host tree is **read-only** and is detached when this value
/// drops — on success *and* on an assertion panic — before the enclosing
/// [`Stack`] (declared earlier, dropped later) tries to delete its `dir`.
struct Rootfs {
    path: PathBuf,
    mounts: MountGuard,
}

impl std::ops::Deref for Rootfs {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.path
    }
}

/// Minimal rootfs: host `/usr` (+ merged-usr symlinks or binds) for `pivot_root`,
/// plus a writable, dev-capable `tmpfs` at `/rwsub` (a submount the read-only
/// root and the launcher's `nodev` pass must both cover).
fn make_rootfs(dir: &Path) -> Rootfs {
    make_rootfs_with(dir, "rootfs", None)
}

/// As [`make_rootfs`]; with `preload`, `/etc` is a private directory whose
/// `ld.so.preload` names that (nonexistent) object, so every dynamically linked program
/// started *inside the container's mount namespace* prints one `ld.so` error.
fn make_rootfs_with(dir: &Path, name: &str, preload: Option<&str>) -> Rootfs {
    let path = dir.join(name);
    std::fs::create_dir_all(&path).unwrap();
    // The guard exists before the first mount: a failure part-way through
    // still detaches every bind already made.
    let mut root = Rootfs {
        path,
        mounts: MountGuard::new(),
    };
    for d in ["usr", "bin", "sbin", "lib", "lib64", "etc"] {
        let host = Path::new("/").join(d);
        let target = root.path.join(d);
        if d == "etc" {
            if let Some(obj) = preload {
                std::fs::create_dir_all(&target).unwrap();
                std::fs::write(target.join("ld.so.preload"), format!("{obj}\n")).unwrap();
                continue;
            }
        }
        if let Ok(link) = std::fs::read_link(&host) {
            std::os::unix::fs::symlink(link, &target).unwrap();
        } else if host.is_dir() {
            std::fs::create_dir_all(&target).unwrap();
            root.mounts.bind_ro(&host, &target).unwrap();
        }
    }
    let rw = root.path.join("rwsub");
    std::fs::create_dir_all(&rw).unwrap();
    root.mounts.tmpfs(&rw).unwrap();
    root
}

fn read_all(fd: std::os::fd::OwnedFd) -> String {
    let mut s = String::new();
    drop(std::fs::File::from(fd).read_to_string(&mut s));
    s
}

/// rootfs + pivot_root + read-only root + uid/caps/no_new_privs + sandbox hostname
/// and loopback (`lo` UP: `127.0.0.1` is in the netns' local FIB; the rootfs has no `/sys`),
/// exec over pipes and a pty; the container root (and every submount) is
/// `nodev` (P0-2).
fn ec2_rootfs_identity_exec() {
    let mut s = stack("rootfs", &[]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let root = make_rootfs(&s.dir);
    let pod = Stack::sandbox(&mut c, "p3", "rootfs-host");
    let id = s.run_sh(
        &mut c,
        &pod,
        "ro",
        "echo pid=$$ uid=$(id -u) host=$(cat /proc/sys/kernel/hostname) lo_up=$(grep -q -- '-- 127\\.0\\.0\\.1$' /proc/net/fib_trie && echo 1 || echo 0); test -e /proc/1/status && echo proc-ok; touch /x 2>/dev/null && echo rw || echo ro; \
         grep CapEff /proc/self/status; grep NoNewPrivs /proc/self/status; exit 0",
        |sp| {
            sp.rootfs = root.to_string_lossy().into_owned();
            sp.readonly_rootfs = true;
            sp.uid = 65534;
            sp.gid = 65534;
            sp.no_new_privs = true;
            sp.capabilities = 0;
            sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
        },
    );
    let e = exit_of(&wait_exit(&mut ev, id, Duration::from_secs(10)));
    let log = c.container_status(id).unwrap().log_path;
    assert!(wait_until(Duration::from_secs(3), || {
        std::fs::read_to_string(&log).is_ok_and(|l| l.contains("NoNewPrivs"))
    }));
    let text = std::fs::read_to_string(&log).unwrap();
    println!("RK e2e rootfs exit={} log:\n{text}", e.code);
    assert_eq!(e.code, 0);
    for want in [
        "pid=1 uid=65534 host=rootfs-host lo_up=1",
        "proc-ok",
        " ro\n",
        "CapEff:\t0000000000000000",
        "NoNewPrivs:\t1",
    ] {
        assert!(text.contains(want), "missing {want:?}");
    }

    // Read-only covers submounts: uid 0 with full caps still cannot write the
    // writable `/rwsub` tmpfs (only the recursive read-only remount stops it); the
    // host `/usr` bind is read-only on the host side already (P0-1).
    let rw = s.run_sh(
        &mut c,
        &pod,
        "subro",
        "touch /usr/.rk-ro-probe 2>/dev/null && echo usr-rw || echo usr-ro; \
         touch /rwsub/.rk-ro-probe 2>/dev/null && echo sub-rw || echo sub-ro; \
         touch /tmp-not-there 2>/dev/null && echo root-rw || echo root-ro",
        |sp| {
            sp.rootfs = root.to_string_lossy().into_owned();
            sp.readonly_rootfs = true;
            sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
        },
    );
    exit_of(&wait_exit(&mut ev, rw, Duration::from_secs(10)));
    // P1-4 (R4): never unlink anything on the host; the read-only bind must
    // have refused the probe in the first place.
    assert!(
        !Path::new("/usr/.rk-ro-probe").exists(),
        "host /usr written"
    );
    Stack::wait_log(&mut c, rw, "root-");
    let text = std::fs::read_to_string(c.container_status(rw).unwrap().log_path).unwrap();
    assert!(
        text.contains(" usr-ro\n") && text.contains(" sub-ro\n") && text.contains(" root-ro\n"),
        "{text}"
    );

    check_rootfs_nodev(&mut s, &mut c, &mut ev, &pod, &root);
    check_symlinked_proc_refused(&s, &mut c, &pod);

    let long = s.run_sh(&mut c, &pod, "long", "while :; do sleep 0.2; done", |_| {});
    let mut x = c
        .exec(
            long,
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo $(cat /proc/sys/kernel/hostname) $(cat /proc/1/comm); exit 9".into(),
            ],
            false,
        )
        .unwrap();
    let out = read_all(x.stdio.remove(1));
    assert_eq!(out.trim(), "rootfs-host sh");
    assert_eq!(x.wait(Duration::from_secs(5)), Some(9));
    let mut p = c
        .exec(
            long,
            vec!["/bin/sh".into(), "-c".into(), "tty; exit 3".into()],
            true,
        )
        .unwrap();
    assert_eq!(p.stdio.len(), 1);
    let mut buf = [0u8; 256];
    let n = rustix::io::read(&p.stdio[0], &mut buf).unwrap_or(0);
    let tty = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(tty.starts_with("/dev/pts/"), "{tty:?}");
    assert_eq!(p.wait(Duration::from_secs(5)), Some(3));
    p.stdio.clear();
    assert_eq!(count_comm("rustkube-launch"), 0);
    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    drop(root);
    println!("RK e2e rootfs_exec ok");
}

/// The host pid behind `pidfd` (`Pid:` of its fdinfo).
fn pidfd_pid(pidfd: &std::os::fd::OwnedFd) -> i32 {
    use std::os::fd::AsRawFd;
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd())).unwrap();
    info.lines()
        .find_map(|l| l.strip_prefix("Pid:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap()
}

/// F-271: with the exit-status relay (`--exit-info fallback`, so on every
/// kernel) the relay launcher stays the session's parent until it exits. It
/// must not keep a `pids.max` slot of the container cgroup for that time: as
/// with containerd's shim, the session is the ONLY process an exec adds to
/// the container's leaf, and the relay (the session's parent) lives outside
/// it. Before the fix the leaf held `session + relay` for the whole exec.
fn exec_relay_outside_container_cgroup() {
    let mut s = stack("exec-relay", &["--exit-info", "fallback"]);
    let mut c = s.client();
    assert_ne!(
        c.version().unwrap().exit_info,
        "supported",
        "--exit-info fallback"
    );
    let pod = Stack::sandbox(&mut c, "p9", "relay-host");
    let long = s.run_sh(&mut c, &pod, "long", "echo up; exec sleep 1000", |_| {});
    Stack::wait_log(&mut c, long, "up");
    let leaf = leaf(&s, "p9", "long");
    let read = |f: &str| std::fs::read_to_string(leaf.join(f)).unwrap();
    let pids = || read("pids.current").trim().parse::<u64>().unwrap();
    let baseline = pids();

    let mut x = c
        .exec(
            long,
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo ready; read line; exit 6".into(),
            ],
            false,
        )
        .unwrap();
    assert_eq!(x.stdio.len(), 3);
    let stdin = x.stdio.remove(0);
    let out = read_until(x.stdio.remove(0), "ready", Duration::from_secs(10));
    assert!(out.contains("ready"), "{out:?}");
    let session = pidfd_pid(&x.pidfd);
    let relay: i32 = status_field(session, "PPid:").parse().unwrap();
    assert_ne!(
        relay,
        Stack::rt_pid(&mut c),
        "the session's parent is the relay"
    );
    let procs = || -> Vec<i32> {
        read("cgroup.procs")
            .split_whitespace()
            .filter_map(|p| p.parse().ok())
            .collect()
    };
    let settled = wait_until(Duration::from_secs(5), || {
        pids() == baseline + 1 && !procs().contains(&relay)
    });
    assert!(
        settled,
        "the exec relay must not hold a pid of the container cgroup: pids.current {} \
         (baseline {baseline}, session {session}, relay {relay}), cgroup.procs {:?}",
        pids(),
        procs()
    );
    assert!(
        procs().contains(&session),
        "the session runs in the container leaf"
    );
    let relay_cg = std::fs::read_to_string(format!("/proc/{relay}/cgroup")).unwrap();
    assert!(!relay_cg.contains("ctr-long"), "relay cgroup {relay_cg:?}");

    // The relay still relays the session's status.
    drop(stdin); // `read` sees EOF
    assert!(rustkube_rt::util::wait_readable(
        &x.pidfd,
        Duration::from_secs(10)
    ));
    assert_eq!(x.wait(Duration::from_secs(5)), Some(6));
    assert!(wait_until(Duration::from_secs(5), || pids() == baseline));
    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    println!("RK e2e exec_relay_outside_container_cgroup ok");
}

/// F-298(b): a privileged container sees the host's devices in `/dev`
/// (containerd `WithHostDevices`): here `/dev/net/tun`, `/dev/fuse` and a
/// loop block device the test attaches to a marker file, each with the host's
/// type and major:minor, and each opens (the loop device reads the marker).
/// The `/dev` tmpfs itself stays `nodev`. A non-privileged container of the
/// same pod sees none of them (only the six standard nodes), and neither does
/// a privileged container in a user-namespaced pod (`hostUsers: false`).
/// The device binds exist only in the container's mount namespace (never the
/// host's) and are gone from every mount namespace once the pod is removed.
fn privileged_host_devices() {
    let scratch = common::private_tempdir("hostdevs");
    let lo = LoopDetach::attach_marker(&scratch.join("loop.img"));
    let loopdev = lo.0.clone();
    let want = host_dev_types(&[loopdev.as_str(), "/dev/net/tun", "/dev/fuse"]);

    let s = stack("hostdevs", &[]);
    let mut c = s.client();
    let root = make_rootfs(&s.dir);
    let pod = Stack::sandbox(&mut c, "phostdevs", "hostdevs-host");
    let script = format!(
        "for p in {l} /dev/net/tun /dev/fuse; do echo \"T $p $(stat -c '%F|%t:%T' $p 2>&1)\"; done; \
         if [ -c /dev/net/tun ] && (: <>/dev/net/tun) 2>/dev/null; then echo 'O tun ok'; else echo 'O tun fail'; fi; \
         if [ -c /dev/fuse ] && (: <>/dev/fuse) 2>/dev/null; then echo 'O fuse ok'; else echo 'O fuse fail'; fi; \
         echo \"D $(head -c 17 {l} 2>&1)\"; \
         awk '$5==\"/dev\" {{l=$0}} END {{print \"MI:\" l}}' /proc/self/mountinfo; \
         echo \"C $(ls /dev | wc -l)\"; echo done; exec sleep 1000",
        l = loopdev
    );
    let spec = |id: &str, privileged: bool, caps: u64| rustkube_rt::api::ContainerSpec {
        id: Some(ContainerId::new(id).unwrap()),
        pod_uid: Some(pod.clone()),
        name: id.into(),
        argv: vec!["/bin/sh".into(), "-c".into(), script.clone()],
        rootfs: root.to_string_lossy().into_owned(),
        env: vec!["PATH=/usr/sbin:/usr/bin:/sbin:/bin".into()],
        capabilities: caps,
        privileged,
        ..rustkube_rt::api::ContainerSpec::default()
    };
    let mut logs = Vec::new();
    for (id, privileged, caps) in [
        ("hdpriv", true, rustkube_rt::launch::PRIVILEGED_CAPS),
        ("hdplain", false, DEFAULT_CAPS),
    ] {
        let cid = ContainerId::new(id).unwrap();
        c.create_container(spec(id, privileged, caps)).unwrap();
        c.start_container(cid).unwrap();
        Stack::wait_log(&mut c, cid, "done");
        let log = std::fs::read_to_string(c.container_status(cid).unwrap().log_path).unwrap();
        println!("RK e2e privileged_host_devices {id}:\n{log}");
        logs.push(log);
    }
    let (priv_log, plain_log) = (&logs[0], &logs[1]);
    for (p, t) in &want {
        assert!(
            priv_log.contains(&format!("T {p} {t}")),
            "privileged: {p} must be the host node {t}:\n{priv_log}"
        );
        assert!(
            !plain_log.contains(&format!("T {p} {t}")),
            "non-privileged: {p} must be absent:\n{plain_log}"
        );
    }
    assert!(
        priv_log.contains("O tun ok"),
        "privileged opens /dev/net/tun:\n{priv_log}"
    );
    assert!(
        priv_log.contains("O fuse ok"),
        "privileged opens /dev/fuse:\n{priv_log}"
    );
    assert!(
        priv_log.contains("D F298B-LOOP-MARKER"),
        "privileged reads {loopdev}:\n{priv_log}"
    );
    for log in [priv_log, plain_log] {
        // `<id> <parent> <dev> <root> /dev <opts> ... - tmpfs ...`
        let m = log
            .lines()
            .find_map(|l| l.split_once("MI:").map(|(_, m)| m.trim()))
            .unwrap_or_default();
        let opts = m.split(' ').nth(5).unwrap_or_default();
        assert!(
            m.contains(" - tmpfs ") && opts.split(',').any(|o| o == "nodev"),
            "/dev tmpfs stays nodev: {m}"
        );
    }
    let priv_pid = c
        .container_status(ContainerId::new("hdpriv").unwrap())
        .unwrap()
        .pid;
    assert_dev_bind_confined(priv_pid, &loopdev);
    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    let loop_root = loopdev.trim_start_matches("/dev");
    assert!(
        wait_until(Duration::from_secs(15), || dev_bind_holders(
            loop_root, &loopdev
        )
        .is_empty()),
        "{loopdev} bind outlived the pod in: {:?}",
        dev_bind_holders(loop_root, &loopdev)
    );

    privileged_userns_gets_no_host_devices(&mut c, &spec, &want);
    drop(root);
    println!("RK e2e privileged_host_devices ok");
}

/// A loop device attached to a 1 MiB file starting with `F298B-LOOP-MARKER`;
/// detached on drop.
struct LoopDetach(String);

impl LoopDetach {
    fn attach_marker(img: &Path) -> Self {
        let mut data = b"F298B-LOOP-MARKER".to_vec();
        data.resize(1 << 20, 0);
        std::fs::write(img, &data).unwrap();
        let out = std::process::Command::new("losetup")
            .args(["--find", "--show"])
            .arg(img)
            .output()
            .unwrap();
        assert!(out.status.success(), "losetup: {out:?}");
        Self(String::from_utf8(out.stdout).unwrap().trim().to_owned())
    }
}

impl Drop for LoopDetach {
    fn drop(&mut self) {
        drop(
            std::process::Command::new("losetup")
                .args(["-d", &self.0])
                .status(),
        );
    }
}

/// `(path, "<type>|<major hex>:<minor hex>")` of each host device node.
fn host_dev_types(paths: &[&str]) -> Vec<(String, String)> {
    paths
        .iter()
        .map(|p| {
            let o = std::process::Command::new("stat")
                .args(["-c", "%F|%t:%T", p])
                .output()
                .unwrap();
            assert!(o.status.success(), "host has no {p}: {o:?}");
            (
                (*p).to_owned(),
                String::from_utf8(o.stdout).unwrap().trim().to_owned(),
            )
        })
        .collect()
}

/// The loop node's bind is held by the privileged container's mount
/// namespace (`priv_pid`) and never by the host's.
fn assert_dev_bind_confined(priv_pid: i32, loopdev: &str) {
    let loop_root = loopdev.trim_start_matches("/dev");
    let holders = dev_bind_holders(loop_root, loopdev);
    assert!(
        holders.contains(&priv_pid),
        "the privileged container ({priv_pid}) holds the {loopdev} bind: {holders:?}"
    );
    let own = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert!(
        !own.lines().any(|l| is_dev_bind(l, loop_root, loopdev)),
        "{loopdev} bind leaked into the host mount namespace:\n{own}"
    );
}

/// `hostUsers: false`: a privileged container gets no host devices.
fn privileged_userns_gets_no_host_devices(
    c: &mut Client,
    spec: &impl Fn(&str, bool, u64) -> rustkube_rt::api::ContainerSpec,
    want: &[(String, String)],
) {
    let upod = PodUid::new("phostdevsu").unwrap();
    c.create_sandbox(rustkube_rt::api::SandboxSpec {
        pod_uid: upod.clone(),
        name: "phostdevsu".into(),
        namespace: "default".into(),
        hostname: "hostdevs-userns".into(),
        share_pid: false,
        host_network: false,
        host_pid: false,
        host_ipc: false,
        user_ns: Some(rustkube_rt::api::UserNsMapping {
            host_start: 65_536,
            length: 65_536,
        }),
    })
    .unwrap();
    let ucid = ContainerId::new("hdprivu").unwrap();
    c.create_container(rustkube_rt::api::ContainerSpec {
        pod_uid: Some(upod.clone()),
        ..spec("hdprivu", true, rustkube_rt::launch::PRIVILEGED_CAPS)
    })
    .unwrap();
    c.start_container(ucid).unwrap();
    Stack::wait_log(c, ucid, "done");
    let ulog = std::fs::read_to_string(c.container_status(ucid).unwrap().log_path).unwrap();
    println!("RK e2e privileged_host_devices hdprivu:\n{ulog}");
    for (p, t) in want {
        assert!(
            !ulog.contains(&format!("T {p} {t}")),
            "privileged + user namespace: {p} must be absent:\n{ulog}"
        );
    }
    c.stop_sandbox(&upod, 0).unwrap();
    c.remove_sandbox(&upod).unwrap();
}

/// Whether a `mountinfo` line is the bind of the host device node `/dev<root>`
/// onto `mount_point` (root field = the node's path inside devtmpfs).
fn is_dev_bind(line: &str, root: &str, mount_point: &str) -> bool {
    let mut f = line.split(' ').skip(3);
    f.next() == Some(root) && f.next() == Some(mount_point)
}

/// Pids whose mount namespace has the bind of `/dev<root>` on `mount_point`.
fn dev_bind_holders(root: &str, mount_point: &str) -> Vec<i32> {
    let mut out = Vec::new();
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|p| p.parse::<i32>().ok()) else {
            continue;
        };
        let Ok(mi) = std::fs::read_to_string(e.path().join("mountinfo")) else {
            continue;
        };
        if mi.lines().any(|l| is_dev_bind(l, root, mount_point)) {
            out.push(pid);
        }
    }
    out
}

/// containerd's default capability set (CRI non-privileged), incl. `CAP_MKNOD`.
const DEFAULT_CAPS: u64 = (1 << 0)
    | (1 << 1)
    | (1 << 3)
    | (1 << 4)
    | (1 << 5)
    | (1 << 6)
    | (1 << 7)
    | (1 << 8)
    | (1 << 10)
    | (1 << 13)
    | (1 << 18)
    | (1 << 27)
    | (1 << 29)
    | (1 << 31);

/// Device nodes the device-cgroup probe creates: `(name, type, major, minor)`.
/// The first group is runc's default allow list, the second is not on it.
const DEVCG_ALLOWED: [(&str, &str, u32, u32); 9] = [
    ("null", "c", 1, 3),
    ("zero", "c", 1, 5),
    ("full", "c", 1, 7),
    ("random", "c", 1, 8),
    ("urandom", "c", 1, 9),
    ("tty", "c", 5, 0),
    ("ptmx", "c", 5, 2),
    ("pts0", "c", 136, 0),
    ("tun", "c", 10, 200),
];
const DEVCG_DENIED: [(&str, &str, u32, u32); 6] = [
    ("kmsg", "c", 1, 11),
    ("mem", "c", 1, 1),
    ("console", "c", 5, 1),
    ("fuse", "c", 10, 229),
    ("loop0", "b", 7, 0),
    ("sda", "b", 8, 0),
];

/// Runs a host helper, **inside** `leaf` when given (it writes its own pid to
/// `cgroup.procs`) that `mknod`s every [`DEVCG_ALLOWED`] / [`DEVCG_DENIED`]
/// node in a fresh host directory and opens each one. Returns, per node,
/// `(mknod ok, open denied by the device cgroup)`; the device cgroup answers
/// `EPERM`, while a node whose driver refuses the open (`ENXIO`, `ENODEV`, …)
/// counts as not denied.
fn devcg_probe(leaf: Option<&Path>, phase: &str) -> Vec<(String, bool, bool)> {
    use std::fmt::Write as _;
    let dir = common::private_tempdir(&format!("devcg-{phase}"));
    let mut script = String::new();
    if let Some(leaf) = leaf {
        writeln!(
            script,
            "echo $$ > '{}/cgroup.procs' || exit 9",
            leaf.display()
        )
        .unwrap();
    }
    for (n, t, ma, mi) in DEVCG_ALLOWED.iter().chain(DEVCG_DENIED.iter()) {
        let p = dir.join(n);
        let p = p.display();
        writeln!(
            script,
            "if mknod '{p}' {t} {ma} {mi} 2>/dev/null; then m=1; else m=0; fi\n\
             e=$(dd if='{p}' of=/dev/null bs=1 count=0 2>&1) && e=OPENED\n\
             echo \"N {n} $m $e\""
        )
        .unwrap();
    }
    let out = std::process::Command::new("/bin/sh")
        .args(["-c", &script])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    println!(
        "RK e2e device_cgroup {phase}: {}",
        text.replace('\n', " ; ")
    );
    assert!(out.status.success(), "{phase}: helper failed: {out:?}");
    drop(std::fs::remove_dir_all(&dir));
    let rows: Vec<(String, bool, bool)> = text
        .lines()
        .filter_map(|l| l.strip_prefix("N "))
        .map(|l| {
            let mut it = l.splitn(3, ' ');
            let n = it.next().unwrap().to_owned();
            let m = it.next() == Some("1");
            let e = it.next().unwrap_or("");
            (n, m, e.contains("Operation not permitted"))
        })
        .collect();
    assert_eq!(
        rows.len(),
        DEVCG_ALLOWED.len() + DEVCG_DENIED.len(),
        "{text}"
    );
    rows
}

/// F-300: the capability probe passes the open cgroup by value. Require
/// an independently successful borrowed query first, so a host refusing
/// both queries cannot hide a descriptor closed before the syscall.
fn device_cgroup_owned_query() {
    use rustkube_rt::sys::bpf_query_cgroup_device;

    let dir = std::fs::File::open("/sys/fs/cgroup").unwrap();
    let borrowed = bpf_query_cgroup_device(&dir).expect("borrowed cgroup query");
    println!("RK e2e device_cgroup_owned_query borrowed={borrowed}");
    let owned = bpf_query_cgroup_device(dir).expect("owned cgroup query");
    println!("RK e2e device_cgroup_owned_query owned={owned}");
    assert_eq!(owned, borrowed);
}

fn devcg_programs(leaf: &Path) -> u32 {
    let d = std::fs::File::open(leaf).unwrap();
    rustkube_rt::sys::bpf_query_cgroup_device(&d).unwrap()
}

/// F-301: a non-privileged container's leaf carries a default-deny device
/// cgroup that matches runc's default exactly: any char/block node may be
/// `mknod`ed, only runc's allow list may be opened (`/dev/kmsg`, `/dev/mem`, a
/// loop or disk node are `EPERM` even on a filesystem without `nodev`), and
/// the container's own `/dev/null` / `/dev/zero` keep working. The program
/// belongs to the cgroup, so it survives an rt respawn. A privileged
/// container's leaf has no program (every device allowed).
fn device_cgroup_default_deny() {
    let mut s = stack("devcg", &[]);
    let mut c = s.client();
    // F-301 s1b: the start-up probe already says so, before any container.
    assert!(
        c.device_cgroup_support().unwrap(),
        "CAP_DEVICE_CGROUP before any launch (start-up probe)"
    );
    let pod = Stack::sandbox(&mut c, "pdevcg", "devcg-host");
    // The venue: outside any leaf, every node opens (no `nodev` on the scratch fs).
    let host = devcg_probe(None, "host");
    for (n, m, denied) in &host {
        assert!(
            *m && !*denied,
            "venue: {n} must mknod + open outside a leaf: {host:?}"
        );
    }
    let script = "head -c 8 /dev/zero > /dev/null && echo x > /dev/null && \
                  head -c 8 /dev/urandom > /dev/null && echo up; exec sleep 1000";
    let plain = s.run_sh(&mut c, &pod, "devplain", script, |_| {});
    Stack::wait_log(&mut c, plain, "up");
    let all = rustkube_rt::launch::PRIVILEGED_CAPS;
    let privd = s.run_sh(&mut c, &pod, "devpriv", script, |sp| {
        sp.privileged = true;
        sp.capabilities = all;
    });
    Stack::wait_log(&mut c, privd, "up");
    let (lp, lv) = (
        leaf(&s, "pdevcg", "devplain"),
        leaf(&s, "pdevcg", "devpriv"),
    );

    let check_plain = |phase: &str| {
        let rows = devcg_probe(Some(lp.as_path()), phase);
        for (n, m, denied) in &rows {
            assert!(
                *m,
                "{phase}: mknod of {n} is allowed (runc `c *:* m`, `b *:* m`)"
            );
            let want = DEVCG_DENIED.iter().any(|d| d.0 == n);
            assert_eq!(
                *denied, want,
                "{phase}: open of {n}: denied={denied}, runc's default says {want}: {rows:?}"
            );
        }
        assert_eq!(
            devcg_programs(&lp),
            1,
            "{phase}: one device program on the leaf"
        );
    };
    check_plain("plain");
    let applied = applied_of(&mut s, "devplain");
    assert!(
        applied.split(',').any(|b| b == "devices"),
        "applied={applied}"
    );
    let applied = applied_of(&mut s, "devpriv");
    assert!(
        !applied.split(',').any(|b| b == "devices"),
        "privileged: applied={applied}"
    );
    assert_eq!(
        devcg_programs(&lv),
        0,
        "a privileged leaf has no device program"
    );
    for (n, m, denied) in devcg_probe(Some(lv.as_path()), "privileged") {
        assert!(m && !denied, "privileged: {n} must mknod + open");
    }

    // The attachment is the cgroup's: a respawned rt changes nothing.
    s.kill_rt(&mut c);
    let mut c = s.client();
    assert_eq!(
        c.container_status(plain).unwrap().state,
        ContainerState::Running
    );
    check_plain("after-rt-respawn");
    assert_eq!(devcg_programs(&lv), 0);
    assert!(
        c.device_cgroup_support().unwrap(),
        "CAP_DEVICE_CGROUP after the launches"
    );

    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    println!("RK e2e device_cgroup_default_deny ok");
}

/// The `applied=` list rt logged for container `id`.
fn applied_of(s: &mut Stack, id: &str) -> String {
    let want = format!("RK rt started id={id} ");
    let l = s
        .lines
        .wait_from(0, "rt started", Duration::from_secs(10), |l| {
            l.starts_with(&want)
        });
    common::field(&l, "applied").unwrap_or_default().to_owned()
}

/// F-301 fallback (the attach-denied path). Runs only when `bpf(2)` is refused
/// to this process (CI runs it under `systemd-run -p SystemCallFilter=~bpf`);
/// otherwise it returns at once. A non-privileged container still RUNS, with no
/// device program (`applied` lacks `devices`) and `nodev` as the barrier: with
/// containerd's default capabilities (`CAP_MKNOD`) it can `mknod` a `/dev/kmsg`
/// node on `/dev` and `/dev/shm`, but every open FAILS with `EACCES`.
fn device_cgroup_fallback() {
    let probe = std::fs::File::open("/sys/fs/cgroup").unwrap();
    match rustkube_rt::sys::bpf_query_cgroup_device(&probe) {
        Ok(_) => {
            println!("RK e2e device_cgroup_fallback skipped: bpf(2) is available here");
            return;
        }
        Err(e) => println!("RK e2e device_cgroup_fallback: bpf(2) refused here: {e}"),
    }
    let mut s = stack("devcg-fb", &[]);
    let mut c = s.client();
    // F-301 s1b: the start-up probe was refused too.
    assert!(
        !c.device_cgroup_support().unwrap(),
        "no CAP_DEVICE_CGROUP where bpf(2) is refused"
    );
    let root = make_rootfs(&s.dir);
    let pod = Stack::sandbox(&mut c, "pdevfb", "devfb-host");
    let script = "for d in /dev /dev/shm; do \
                    if mknod $d/f301-kmsg c 1 11 2>/dev/null; then m=1; else m=0; fi; \
                    e=$(dd if=$d/f301-kmsg of=/dev/null bs=1 count=0 2>&1) && e=OPENED; \
                    echo \"R $d $m $e\"; \
                  done; echo done; exec sleep 1000";
    let cid = ContainerId::new("devfb").unwrap();
    c.create_container(rustkube_rt::api::ContainerSpec {
        id: Some(cid),
        pod_uid: Some(pod.clone()),
        name: "devfb".into(),
        argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
        rootfs: root.path.to_string_lossy().into_owned(),
        env: vec!["PATH=/usr/sbin:/usr/bin:/sbin:/bin".into()],
        capabilities: DEFAULT_CAPS,
        ..rustkube_rt::api::ContainerSpec::default()
    })
    .unwrap();
    c.start_container(cid).unwrap();
    Stack::wait_log(&mut c, cid, "done");
    let applied = applied_of(&mut s, "devfb");
    assert!(
        !applied.split(',').any(|b| b == "devices"),
        "no device program can be attached here: applied={applied}"
    );
    assert!(
        !c.device_cgroup_support().unwrap(),
        "still no CAP_DEVICE_CGROUP after a refused launch"
    );
    let log = std::fs::read_to_string(c.container_status(cid).unwrap().log_path).unwrap();
    let rows: Vec<&str> = log
        .lines()
        .filter_map(|l| l.split_once("R /").map(|(_, r)| r))
        .collect();
    println!("RK e2e device_cgroup_fallback rows: {rows:?}");
    assert_eq!(rows.len(), 2, "{log}");
    for r in &rows {
        assert!(r.contains(" 1 "), "mknod must succeed (CAP_MKNOD): {r}");
        assert!(!r.contains("OPENED"), "the open must FAIL: {r}");
        assert!(
            r.contains("Permission denied"),
            "nodev must refuse it with EACCES: {r}"
        );
    }
    assert_eq!(
        c.container_status(cid).unwrap().state,
        ContainerState::Running
    );
    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    drop(root);
    println!("RK e2e device_cgroup_fallback ok");
}

/// `L` (listing), `O` (open results) and `MI:` (`<point> <options>`) rows
/// of a [`hostpath_device_nodes_devcg`] container's log, once it printed `done`.
fn hpdev_rows(c: &mut Client, cid: ContainerId) -> [Vec<String>; 3] {
    Stack::wait_log(c, cid, "done");
    let log = std::fs::read_to_string(c.container_status(cid).unwrap().log_path).unwrap();
    println!("RK e2e hostpath_device_nodes_devcg {cid:?}:\n{log}");
    ["L ", "O ", "MI:"].map(|p| {
        log.lines()
            .filter_map(|l| l.splitn(4, ' ').nth(3))
            .filter_map(|l| l.strip_prefix(p))
            .map(|l| l.trim().to_owned())
            .collect()
    })
}

/// Per-mount options of the `MI:` row for `point` ([`hpdev_rows`]).
fn hpdev_opts(mi: &[String], point: &str) -> Vec<String> {
    let l = mi
        .iter()
        .find(|l| l.split(' ').next() == Some(point))
        .unwrap_or_else(|| panic!("no {point} mount: {mi:?}"));
    l.split(' ')
        .nth(1)
        .unwrap_or_default()
        .split(',')
        .map(str::to_owned)
        .collect()
}

/// The `O` row of node `n` ([`hpdev_rows`]).
fn hpdev_open<'a>(opens: &'a [String], n: &str) -> &'a str {
    opens
        .iter()
        .find(|o| o.starts_with(&format!("{n} ")))
        .unwrap_or_else(|| panic!("{n}: {opens:?}"))
}

/// The staged `hostPath` of [`hostpath_device_nodes_devcg`]: `card0` =
/// char 1:3 (runc's default allow list) and `kmsg` = char 1:11 (outside it).
fn hpdev_nodes(dri: &Path) {
    std::fs::create_dir_all(dri).unwrap();
    for (n, minor) in [("card0", "3"), ("kmsg", "11")] {
        let node = dri.join(n);
        let st = std::process::Command::new("mknod")
            .args(["-m", "0666"])
            .arg(&node)
            .args(["c", "1", minor])
            .status()
            .unwrap();
        assert!(st.success(), "mknod {}", node.display());
    }
}

const HPDEV_SCRIPT: &str = "echo \"L $(ls /hd | tr '\\n' ' ')\"; \
    for n in card0 kmsg; do \
      e=$(dd if=/hd/$n of=/dev/null bs=1 count=0 2>&1) && e=OPENED; \
      echo \"O $n $e\"; \
    done; \
    awk '$5==\"/hd\" || $5==\"/pl\" {print \"MI:\" $5 \" \" $6}' /proc/self/mountinfo; \
    echo done; exec sleep 1000";

/// F-298(a) (non-privileged, real launches): a `hostPath` of device nodes
/// (the GPU device-plugin `hostPath: /dev/dri` shape, [`hpdev_nodes`]) bound
/// with `devices` into a non-privileged container with containerd's default
/// capabilities, next to a plain bind:
/// * device program attached (`applied` has `devices`): both nodes are
///   listed, the device bind has no `nodev` (the plain one keeps it),
///   `card0` opens and `kmsg` fails with `EPERM` from the program;
/// * `bpf(2)` refused (the `SystemCallFilter=~bpf` venue of
///   [`device_cgroup_fallback`]): the start is refused with
///   `devcg::DEVCG_REFUSED` and the payload never runs;
/// * without `devices` (rc12, the F-298 bug) the bind is `nodev` and both
///   opens fail with `EACCES`.
fn hostpath_device_nodes_devcg() {
    let probe = std::fs::File::open("/sys/fs/cgroup").unwrap();
    let bpf = rustkube_rt::sys::bpf_query_cgroup_device(&probe).is_ok();
    println!("RK e2e hostpath_device_nodes_devcg: bpf(2) available={bpf}");
    let scratch = std::fs::canonicalize(common::private_tempdir("hpdev")).unwrap();
    let vroot = scratch.join("pods");
    let (dri, plain) = (vroot.join("u1/volumes/dri"), vroot.join("u1/volumes/plain"));
    hpdev_nodes(&dri);
    std::fs::create_dir_all(&plain).unwrap();
    let vr = vroot.to_string_lossy().into_owned();
    let mut s = stack("hpdev", &["--volume-root", &vr]);
    let mut c = s.client();
    let root = make_rootfs(&s.dir);
    std::fs::create_dir_all(root.join("hd")).unwrap();
    std::fs::create_dir_all(root.join("pl")).unwrap();
    let pod = Stack::sandbox(&mut c, "phpdev", "hpdev-host");
    let create = |c: &mut Client, id: &str, devices: bool| {
        let cid = ContainerId::new(id).unwrap();
        c.create_container(rustkube_rt::api::ContainerSpec {
            id: Some(cid),
            pod_uid: Some(pod.clone()),
            name: id.into(),
            argv: vec!["/bin/sh".into(), "-c".into(), HPDEV_SCRIPT.into()],
            rootfs: root.to_string_lossy().into_owned(),
            env: vec!["PATH=/usr/sbin:/usr/bin:/sbin:/bin".into()],
            capabilities: DEFAULT_CAPS,
            mounts: vec![
                rustkube_rt::api::MountSpec {
                    devices,
                    ..vol_mount(&dri, "", "/hd", false)
                },
                vol_mount(&plain, "", "/pl", false),
            ],
            ..rustkube_rt::api::ContainerSpec::default()
        })
        .unwrap();
        cid
    };

    // rc12 shape: no `devices`, so `nodev` refuses every open with EACCES.
    let nd = create(&mut c, "hpnodev", false);
    c.start_container(nd).unwrap();
    let [ls, opens, mi] = hpdev_rows(&mut c, nd);
    assert_eq!(ls, ["card0 kmsg"], "{ls:?}");
    assert!(
        hpdev_opts(&mi, "/hd").iter().any(|o| o == "nodev"),
        "{mi:?}"
    );
    assert_eq!(opens.len(), 2, "{opens:?}");
    for o in &opens {
        assert!(
            !o.contains("OPENED") && o.contains("Permission denied"),
            "nodev: {o}"
        );
    }

    let dv = create(&mut c, "hpdev", true);
    if bpf {
        c.start_container(dv).unwrap();
        let applied = applied_of(&mut s, "hpdev");
        assert!(
            applied.split(',').any(|b| b == "devices"),
            "device program attached: applied={applied}"
        );
        let [ls, opens, mi] = hpdev_rows(&mut c, dv);
        assert_eq!(ls, ["card0 kmsg"], "{ls:?}");
        let hd = hpdev_opts(&mi, "/hd");
        assert!(
            hd.iter().any(|o| o == "nosuid") && !hd.iter().any(|o| o == "nodev"),
            "{mi:?}"
        );
        assert!(
            hpdev_opts(&mi, "/pl").iter().any(|o| o == "nodev"),
            "{mi:?}"
        );
        assert_eq!(opens.len(), 2, "{opens:?}");
        assert!(hpdev_open(&opens, "card0").contains("OPENED"), "{opens:?}");
        let k = hpdev_open(&opens, "kmsg");
        assert!(
            !k.contains("OPENED") && k.contains("Operation not permitted"),
            "the device program must refuse kmsg with EPERM: {k}"
        );
        assert_eq!(
            c.container_status(dv).unwrap().state,
            ContainerState::Running
        );
    } else {
        let e = c.start_container(dv).unwrap_err().to_string();
        println!("RK e2e hostpath_device_nodes_devcg refused: {e}");
        assert!(rustkube_rt::devcg::is_devcg_refusal(&e), "{e}");
        assert!(e.contains("mount /hd: "), "{e}");
        assert_ne!(
            c.container_status(dv).unwrap().state,
            ContainerState::Running
        );
    }
    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    drop(root);
    common::remove_tree_unless_mounted(&scratch).unwrap();
    let how = if bpf { "attached" } else { "refused" };
    println!("RK e2e hostpath_device_nodes_devcg {how} ok");
}

/// F-300 (S5, real launches): a device-plugin allocation. The host node is a
/// `fuse`-numbered char node (10:229, outside runc's default allow list) in a
/// scratch directory, passed as an `O_PATH` fd with a `devices` entry for
/// `/dev/gpu0`; rt resolves the numbers from the fd (the client sends none):
/// * device program attached: `/dev/gpu0` opens inside the container, and the
///   leaf's program now allows exactly 10:229 on top of runc's default list —
///   every other [`DEVCG_DENIED`] sibling (`kmsg`, `mem`, `loop0`, …) is still
///   `EPERM`;
/// * `bpf(2)` refused: the start is refused with `devcg::DEVCG_REFUSED` naming
///   the device path, and the payload never runs.
fn allocated_devices_devcg() {
    use rustkube_rt::api::{DEVICE_ACCESS_READ, DEVICE_ACCESS_WRITE, DeviceKind, DeviceSpec};
    use std::os::fd::AsFd as _;
    let probe = std::fs::File::open("/sys/fs/cgroup").unwrap();
    let bpf = rustkube_rt::sys::bpf_query_cgroup_device(&probe).is_ok();
    println!("RK e2e allocated_devices_devcg: bpf(2) available={bpf}");
    let scratch = std::fs::canonicalize(common::private_tempdir("allocdev")).unwrap();
    let node = scratch.join("gpu0");
    let st = std::process::Command::new("mknod")
        .args(["-m", "0666"])
        .arg(&node)
        .args(["c", "10", "229"])
        .status()
        .unwrap();
    assert!(st.success(), "mknod {}", node.display());
    let host = rustix::fs::open(
        &node,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    // The scratch node above is on a data filesystem. A real plugin also
    // needs to work on devtmpfs, outside the six canonical /dev paths.
    let dev_node = rustix::fs::open(
        "/dev/null",
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    let mut s = stack("allocdev", &[]);
    let mut c = s.client();
    let root = make_rootfs(&s.dir);
    let pod = Stack::sandbox(&mut c, "pallocdev", "allocdev-host");
    let script = "awk '$5==\"/dev/plugin-null\" {print \"PLUGIN_MOUNT \" $6}' /proc/self/mountinfo; \
                  printf test >/dev/plugin-null && echo PLUGIN_WRITE_OK; \
                  e=$(dd if=/dev/gpu0 of=/dev/null bs=1 count=0 2>&1) && e=OPENED; \
                  echo \"G $e\"; echo done; exec sleep 1000";
    let mapping = |path: &str| DeviceSpec {
        container_path: path.into(),
        access: DEVICE_ACCESS_READ | DEVICE_ACCESS_WRITE,
        kind: DeviceKind::Unresolved,
        major: 0,
        minor: 0,
    };
    let cid = ContainerId::new("allocdev").unwrap();
    c.create_container_with_fds(
        rustkube_rt::api::ContainerSpec {
            id: Some(cid),
            pod_uid: Some(pod.clone()),
            name: "allocdev".into(),
            argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
            rootfs: root.path.to_string_lossy().into_owned(),
            env: vec!["PATH=/usr/sbin:/usr/bin:/sbin:/bin".into()],
            capabilities: DEFAULT_CAPS,
            devices: vec![mapping("/dev/gpu0"), mapping("/dev/plugin-null")],
            ..rustkube_rt::api::ContainerSpec::default()
        },
        &[host.as_fd(), dev_node.as_fd()],
    )
    .unwrap();
    drop(host);
    drop(dev_node);
    if bpf {
        c.start_container(cid).unwrap();
        Stack::wait_log(&mut c, cid, "done");
        let applied = applied_of(&mut s, "allocdev");
        assert!(
            applied.split(',').any(|b| b == "devices"),
            "device program attached: applied={applied}"
        );
        let log = std::fs::read_to_string(c.container_status(cid).unwrap().log_path).unwrap();
        println!("RK e2e allocated_devices_devcg log:\n{log}");
        let g: Vec<&str> = log.lines().filter(|l| l.contains(" G ")).collect();
        assert_eq!(g.len(), 1, "{log}");
        assert!(g[0].contains("OPENED"), "the allocated device opens: {log}");
        let opts = log
            .lines()
            .find_map(|line| line.split_once("PLUGIN_MOUNT ").map(|(_, flags)| flags))
            .expect("missing plugin node in mountinfo");
        assert!(opts.split(',').any(|f| f == "ro"), "{log}");
        assert!(log.contains("PLUGIN_WRITE_OK"), "{log}");
        let lp = leaf(&s, "pallocdev", "allocdev");
        let rows = devcg_probe(Some(lp.as_path()), "allocated");
        for (n, m, denied) in &rows {
            assert!(*m, "allocated: mknod of {n} is allowed");
            let want = n != "fuse" && DEVCG_DENIED.iter().any(|d| d.0 == n);
            assert_eq!(
                *denied, want,
                "allocated: open of {n}: denied={denied}, want {want}: {rows:?}"
            );
        }
        assert_eq!(devcg_programs(&lp), 1, "one device program on the leaf");
        assert_eq!(
            c.container_status(cid).unwrap().state,
            ContainerState::Running
        );
    } else {
        let e = c.start_container(cid).unwrap_err().to_string();
        println!("RK e2e allocated_devices_devcg refused: {e}");
        assert!(rustkube_rt::devcg::is_devcg_refusal(&e), "{e}");
        assert!(e.contains("/dev/gpu0"), "{e}");
        assert_ne!(
            c.container_status(cid).unwrap().state,
            ContainerState::Running
        );
    }
    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    drop(root);
    common::remove_tree_unless_mounted(&scratch).unwrap();
    let how = if bpf { "attached" } else { "refused" };
    println!("RK e2e allocated_devices_devcg {how} ok");
}

/// Loads (`-r`) or removes (`-R`) an `AppArmor` profile with `apparmor_parser`.
fn apparmor_parser(op: &str, profile: &str) {
    use std::io::Write as _;
    let mut p = std::process::Command::new("apparmor_parser")
        .arg(op)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("apparmor_parser (apt install apparmor)");
    p.stdin
        .take()
        .unwrap()
        .write_all(profile.as_bytes())
        .unwrap();
    assert!(p.wait().unwrap().success(), "apparmor_parser {op}");
}

/// F-286: a container with an `AppArmor` profile (upstream `localhost/<name>`)
/// runs in it from its first instruction — a write the profile denies fails,
/// and `attr/apparmor/current` names the profile — and so does an exec
/// session into it; a container without one stays unconfined; an unloaded
/// profile is refused at create with containerd's message. On a host without
/// `AppArmor` every profile is refused (`apparmor is not supported`), unless
/// `RK_REQUIRE_APPARMOR=1` demands an `AppArmor` host.
fn apparmor_profile_enforced() {
    let mut s = stack("apparmor", &[]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let pod = Stack::sandbox(&mut c, "p-aa", "aa-host");
    let named = |id: &str, profile: &str| rustkube_rt::api::ContainerSpec {
        id: Some(ContainerId::new(id).unwrap()),
        pod_uid: Some(pod.clone()),
        name: id.into(),
        argv: vec!["/bin/true".into()],
        apparmor_profile: Some(profile.into()),
        ..rustkube_rt::api::ContainerSpec::default()
    };
    if !rustkube_rt::apparmor::host_enabled() {
        assert_ne!(
            std::env::var("RK_REQUIRE_APPARMOR").as_deref(),
            Ok("1"),
            "RK_REQUIRE_APPARMOR=1 on a host without AppArmor"
        );
        let e = c.create_container(named("aa-off", "p")).unwrap_err();
        assert!(e.to_string().contains("apparmor is not supported"), "{e}");
        println!("RK e2e apparmor_profile_enforced ok (host without AppArmor)");
        return;
    }
    let name = format!("rk-e2e-deny-write-{}", std::process::id());
    let profile = format!(
        "#include <tunables/global>\nprofile {name} flags=(attach_disconnected) {{\n  \
         #include <abstractions/base>\n  file,\n  deny /** w,\n}}\n"
    );
    apparmor_parser("-r", &profile);

    // Unloaded: refused at create, nothing runs.
    let e = c
        .create_container(named("aa-missing", "rk-e2e-not-loaded"))
        .unwrap_err();
    assert!(
        e.to_string()
            .contains("apparmor profile not found rk-e2e-not-loaded"),
        "{e}"
    );

    let probe = "read -r cur < /proc/self/attr/apparmor/current; echo \"label=$cur\"; \
                 if echo x > \"$RK_DIR/aa-$RK_ID\"; then exit 0; else exit 13; fi";
    let confined = s.run_sh(&mut c, &pod, "aa-deny", probe, |sp| {
        sp.apparmor_profile = Some(name.clone());
    });
    let e = exit_of(&wait_exit(&mut ev, confined, Duration::from_secs(10)));
    assert_eq!(e.code, 13, "the profile denies the write");
    Stack::wait_log(&mut c, confined, &format!("label={name} (enforce)"));
    assert!(!s.dir.join("aa-aa-deny").exists());
    // Control: the same probe without a profile writes.
    let free = s.run_sh(&mut c, &pod, "aa-free", probe, |_| {});
    let e = exit_of(&wait_exit(&mut ev, free, Duration::from_secs(10)));
    Stack::wait_log(&mut c, free, "label=unconfined");
    assert_eq!(e.code, 0);
    assert!(s.dir.join("aa-aa-free").exists());

    // An exec session enters the container's profile too.
    let long = s.run_sh(&mut c, &pod, "aa-long", "echo up; exec sleep 1000", |sp| {
        sp.apparmor_profile = Some(name.clone());
    });
    Stack::wait_log(&mut c, long, "up");
    let mut x = c
        .exec(
            long,
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "read -r cur < /proc/self/attr/apparmor/current; echo \"label=$cur\"; \
                 echo x > /tmp/rk-aa-exec-probe || echo denied"
                    .into(),
            ],
            false,
        )
        .unwrap();
    drop(x.stdio.remove(0));
    let out = read_until(x.stdio.remove(0), "denied", Duration::from_secs(10));
    assert!(out.contains(&format!("label={name} (enforce)")), "{out:?}");
    assert!(out.contains("denied"), "{out:?}");
    assert!(!Path::new("/tmp/rk-aa-exec-probe").exists());
    assert_eq!(x.wait(Duration::from_secs(10)), Some(0));

    default_profile_applied(&mut s, &mut c, &mut ev, &pod);

    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    apparmor_parser("-R", &profile);
    println!("RK e2e apparmor_profile_enforced ok");
}

/// F-293: appends an extension tag no released rt writes (`0xC7`, as a
/// newer rt would journal a new setting) to every journal record that
/// carries the spec of one of `ids` (`ContainerCreated` events and compacted
/// container records), re-framing each. Returns how many records changed.
fn tag_journal_records_as_future(journal: &Path, ids: &[ContainerId]) -> usize {
    use rustkube_rt::journal::{Record, decode_record, scan_records};
    let data = std::fs::read(journal).unwrap();
    let (bodies, _) = scan_records(&data);
    let mut out = Vec::with_capacity(data.len() + 64);
    let mut tagged = 0;
    for body in bodies {
        let id = match decode_record(body) {
            Ok(Record::Event(Event {
                kind: EventKind::ContainerCreated(spec),
                ..
            })) => spec.id,
            Ok(Record::Container(c)) => c.spec.id,
            _ => None,
        };
        let mut b = body.to_vec();
        if id.is_some_and(|i| ids.contains(&i)) {
            b.push(0xC7);
            tagged += 1;
        }
        out.extend_from_slice(&u32::try_from(b.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&rustkube_rt::codec::crc32(&b).to_le_bytes());
        out.extend_from_slice(&b);
    }
    // Atomically (the anchor respawns rt ~100 ms after the kill): a
    // private temp file renamed over the journal.
    let tmp = journal.with_extension("f293");
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .unwrap();
        f.write_all(&out).unwrap();
        f.sync_all().unwrap();
    }
    std::fs::rename(&tmp, journal).unwrap();
    tagged
}

/// F-293: the respawned rt reported every tagged record unreadable and
/// every running tagged container killed, and retired the created one.
fn assert_rollback_reports(s: &mut Stack, mark: usize, tagged: usize, gone: &[ContainerId]) {
    let loaded = s
        .lines
        .wait_from(mark, "journal_loaded", Duration::from_secs(5), |l| {
            l.starts_with("RK rt journal_loaded")
        });
    assert_eq!(
        common::field(&loaded, "unreadable"),
        Some(tagged.to_string().as_str()),
        "{loaded}"
    );
    let recovery = s
        .lines
        .wait_from(mark, "recovery_done", Duration::from_secs(5), |l| {
            l.starts_with("RK rt recovery_done")
        });
    println!("RK e2e f293 tagged={tagged} {recovery}");
    assert_eq!(
        common::field(&recovery, "unreadable_killed"),
        Some(gone.len().to_string().as_str()),
        "{recovery}"
    );
    assert_eq!(
        common::field(&recovery, "unreadable_retired"),
        Some("1"),
        "{recovery}"
    );
    for id in gone {
        s.lines
            .wait_from(mark, "unreadable report", Duration::from_secs(5), |l| {
                l.starts_with("RK rt recovery_unreadable_container")
                    && common::field(l, "id") == Some(id.to_string().as_str())
                    && common::field(l, "action") == Some("killed")
            });
    }
}

/// F-293: each retired container is `Exited{137, ContainerStatusUnknown}`,
/// can be neither started nor exec'd, and its process (`pids`) is no
/// longer running.
fn assert_never_run_again(c: &mut Client, ids: &[ContainerId], pids: &[i32]) {
    for id in ids.iter().copied() {
        let st = c.container_status(id).unwrap();
        assert_eq!(st.state, ContainerState::Exited, "{id}");
        let exit = st.exit.unwrap();
        assert_eq!((exit.code, exit.reason), (137, ExitReason::Unknown), "{id}");
        let e = c.start_container(id).unwrap_err().to_string();
        assert!(e.contains("not in state Created"), "{id}: {e}");
        assert!(
            c.exec(id, vec!["/bin/true".into()], false).is_err(),
            "{id} exec"
        );
    }
    // Gone or a zombie (reaped once the anchor removes it): never running.
    let running = |pid: i32| {
        std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|st| {
            st.rsplit_once(") ")
                .is_some_and(|(_, r)| !r.starts_with('Z'))
        })
    };
    for &pid in pids {
        assert!(
            wait_until(Duration::from_secs(5), || !running(pid)),
            "pid {pid} still running"
        );
    }
}

/// F-293: a rollback onto this rt from a newer one. While no rt is alive,
/// the journal records of a privileged, an unmasked-procMount and (on an
/// AppArmor host) an AppArmor-profiled running container, plus a created
/// privileged one, gain an extension tag this rt does not know. The
/// respawned rt must open the journal, keep the plain container running and
/// logging, and kill + report the unreadable ones as `Exited{137,
/// ContainerStatusUnknown}`; none is ever started or exec'd again.
fn journal_rollback_quarantine() {
    let mut s = stack("f293", &[]);
    let mut c = s.client();
    let pod = Stack::sandbox(&mut c, "p1", "f293");
    let aa = rustkube_rt::apparmor::host_enabled();
    let name = format!("rk-e2e-f293-{}", std::process::id());
    let profile = format!(
        "#include <tunables/global>\nprofile {name} flags=(attach_disconnected) {{\n  \
         #include <abstractions/base>\n  file,\n}}\n"
    );
    if aa {
        apparmor_parser("-r", &profile);
    }
    let plain = s.run_sh(
        &mut c,
        &pod,
        "plain",
        "i=0; while :; do echo \"tick $i\"; i=$((i+1)); sleep 0.2; done",
        |_| {},
    );
    let sleeper = "echo up; exec sleep 1000";
    let mut gone = vec![
        s.run_sh(&mut c, &pod, "priv", sleeper, |sp| sp.privileged = true),
        s.run_sh(&mut c, &pod, "procmount", sleeper, |sp| {
            sp.unmasked_proc_mount = true;
        }),
    ];
    if aa {
        let n = name;
        gone.push(s.run_sh(&mut c, &pod, "aa", sleeper, move |sp| {
            sp.apparmor_profile = Some(n);
        }));
    }
    let pending = ContainerId::new("pending").unwrap();
    c.create_container(rustkube_rt::api::ContainerSpec {
        id: Some(pending),
        pod_uid: Some(pod.clone()),
        name: "pending".into(),
        argv: vec![
            "/bin/sh".into(),
            "-c".into(),
            "touch \"$RK_DIR/pending-ran\"".into(),
        ],
        env: vec![format!("RK_DIR={}", s.dir.display())],
        privileged: true,
        ..rustkube_rt::api::ContainerSpec::default()
    })
    .unwrap();
    let mut pids = Vec::new();
    for id in &gone {
        Stack::wait_log(&mut c, *id, "up");
        pids.push(c.container_status(*id).unwrap().pid);
    }
    Stack::wait_log(&mut c, plain, "tick 2");

    let journal = s.run_dir.join("journal").join("events.journal");
    let mut ids = gone.clone();
    ids.push(pending);
    let mut tagged = 0;
    let mark = s.lines.mark();
    s.kill_rt_with(&mut c, || {
        tagged = tag_journal_records_as_future(&journal, &ids);
    });
    assert!(tagged >= ids.len(), "tagged {tagged} records for {ids:?}");
    assert_rollback_reports(&mut s, mark, tagged, &gone);

    let mut c = s.client();
    assert_never_run_again(&mut c, &ids, &pids);
    assert!(
        !s.dir.join("pending-ran").exists(),
        "the created container never ran"
    );
    let st = c.container_status(plain).unwrap();
    assert_eq!(
        st.state,
        ContainerState::Running,
        "the readable container survives"
    );
    let before = std::fs::read_to_string(&st.log_path)
        .unwrap()
        .lines()
        .count();
    assert!(
        wait_until(Duration::from_secs(5), || {
            std::fs::read_to_string(&st.log_path)
                .unwrap()
                .lines()
                .count()
                > before + 2
        }),
        "plain keeps logging"
    );
    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    if aa {
        apparmor_parser("-R", &profile);
    }
    println!("RK e2e journal_rollback_quarantine ok");
}

/// F-289: the runtime's default profile (what the kubelet sends for
/// `RuntimeDefault` and an unset profile) is generated and loaded at create
/// on first use, and the payload runs in it from its first instruction while
/// still writing its own files.
fn default_profile_applied(s: &mut Stack, c: &mut Client, ev: &mut Client, pod: &PodUid) {
    let d = rustkube_rt::apparmor::DEFAULT_PROFILE;
    if !rustkube_rt::apparmor::host_supports() {
        assert_ne!(
            std::env::var("RK_REQUIRE_APPARMOR").as_deref(),
            Ok("1"),
            "RK_REQUIRE_APPARMOR=1 without containerd's hostSupports (apparmor_parser)"
        );
        println!("RK e2e default_profile skipped (no AppArmor support)");
        return;
    }
    let probe = "read -r cur < /proc/self/attr/apparmor/current; echo \"label=$cur\"; \
                 echo x > \"$RK_DIR/aa-$RK_ID\" && echo wrote";
    let id = s.run_sh(c, pod, "aa-default", probe, |sp| {
        sp.apparmor_profile = Some(d.into());
    });
    let e = exit_of(&wait_exit(ev, id, Duration::from_secs(10)));
    assert_eq!(
        e.code, 0,
        "the default profile allows the container's own writes"
    );
    Stack::wait_log(c, id, &format!("label={d} (enforce)"));
    assert!(s.dir.join("aa-aa-default").exists());
    let list = std::fs::read_to_string(rustkube_rt::apparmor::PROFILES_LIST).unwrap();
    assert!(
        rustkube_rt::apparmor::profile_listed(&list, d),
        "{d} loaded on first use"
    );
    println!("RK e2e default_profile ok: {d} (enforce)");
}

/// P0-2: a writable root (and its writable submount) is `nodev` on every
/// launch: uid 0 holding `CAP_MKNOD` creates a node but can never open it,
/// and `/` reports `nodev` in the container's own mountinfo.
fn check_rootfs_nodev(s: &mut Stack, c: &mut Client, ev: &mut Client, pod: &PodUid, root: &Path) {
    let nd = s.run_sh(
        c,
        pod,
        "nodev",
        "for d in / /rwsub/; do n=${d}rk-nulldev; \
           mknod $n c 1 3 2>/dev/null || echo MKNOD_FAILED:$d; \
           (echo probe > $n) 2>/dev/null && echo DEV_OPENED:$d || echo dev-blocked:$d; rm -f $n; done; \
         for m in / /rwsub; do echo \"MI:$m:$(awk -v m=$m '$5==m {print $6}' /proc/self/mountinfo)\"; done; \
         echo nodev-done",
        |sp| {
            sp.rootfs = root.to_string_lossy().into_owned();
            // CAP_DAC_OVERRIDE | CAP_MKNOD (containerd keeps CAP_MKNOD by default).
            sp.capabilities = (1 << 1) | (1 << 27);
            sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
        },
    );
    exit_of(&wait_exit(ev, nd, Duration::from_secs(10)));
    Stack::wait_log(c, nd, "nodev-done");
    let text = std::fs::read_to_string(c.container_status(nd).unwrap().log_path).unwrap();
    println!("RK e2e rootfs nodev log:\n{text}");
    assert!(!text.contains("DEV_OPENED"), "{text}");
    assert!(
        !text.contains("MKNOD_FAILED"),
        "CAP_MKNOD must create the node: {text}"
    );
    for (m, d) in [("/", "/"), ("/rwsub", "/rwsub/")] {
        assert!(text.contains(&format!("dev-blocked:{d}\n")), "{d}: {text}");
        let line = text
            .lines()
            .find(|l| l.contains(&format!("MI:{m}:")))
            .unwrap_or_else(|| panic!("{m}: {text}"));
        let nodev = line
            .rsplit(':')
            .next()
            .unwrap()
            .split(',')
            .any(|o| o == "nodev");
        assert!(nodev, "{m} lacks nodev: {line}");
    }
    assert!(!root.join("rk-nulldev").exists());
}

/// P1-1: an image whose `/proc` is a symlink is refused before anything is
/// mounted through it (nothing lands on the link's target).
fn check_symlinked_proc_refused(s: &Stack, c: &mut Client, pod: &PodUid) {
    let evil = make_rootfs_with(&s.dir, "evilproc", None);
    std::fs::create_dir_all(evil.join("fakeproc")).unwrap();
    std::os::unix::fs::symlink("/fakeproc", evil.join("proc")).unwrap();
    let ep = ContainerId::new("evilproc").unwrap();
    c.create_container(rustkube_rt::api::ContainerSpec {
        id: Some(ep),
        pod_uid: Some(pod.clone()),
        name: "evilproc".into(),
        argv: vec!["/bin/true".into()],
        rootfs: evil.to_string_lossy().into_owned(),
        env: vec!["PATH=/usr/sbin:/usr/bin:/sbin:/bin".into()],
        ..rustkube_rt::api::ContainerSpec::default()
    })
    .unwrap();
    let err = c.start_container(ep).unwrap_err().to_string();
    println!("RK e2e rootfs symlinked /proc refused: {err}");
    assert!(
        err.contains("rootfs /proc") && err.contains("RESOLVE_NO_SYMLINKS"),
        "{err}"
    );
    assert_eq!(
        std::fs::read_dir(evil.join("fakeproc")).unwrap().count(),
        0,
        "nothing mounted or created through the symlink"
    );
    drop(evil);
}

/// A pinned `MountSpec` for `src` (identity taken from the live directory).
fn vol_mount(src: &Path, sub: &str, dst: &str, ro: bool) -> rustkube_rt::api::MountSpec {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(src).unwrap();
    rustkube_rt::api::MountSpec {
        source_root: src.to_string_lossy().into_owned(),
        sub_path: sub.into(),
        container_path: dst.into(),
        read_only: ro,
        subpath_symlinks_beneath: false,
        root_identity: Some((m.dev(), m.ino())),
        host_path: false,
        propagation: Default::default(),
        devices: false,
        source_fd: false,
        non_recursive_read_only: false,
    }
}

/// Assertions over the `volume_bind_mounts` probe script output.
fn check_volume_log(text: &str, readonly: bool) {
    assert!(
        !text.contains("WRITABLE:"),
        "readonly_rootfs={readonly}: {text}"
    );
    for p in [
        "/dev/shm/ro-vol/Corefile",
        "/dev/ro-cfg/Corefile",
        "/opt/cfg/Corefile",
    ] {
        assert!(text.contains(&format!("read-ok:{p}")), "{p}: {text}");
        assert!(text.contains(&format!("ro:{p}")), "{p}: {text}");
    }
    assert!(text.contains("rw-data-ok"), "{text}");
    // P0: effective per-mount flags of every pod-volume bind.
    for m in ["/data", "/opt/cfg", "/a", "/a/b"] {
        let line = text
            .lines()
            .find(|l| l.contains(&format!("MI:{m}:")))
            .unwrap_or_else(|| panic!("{m}: {text}"));
        let opts: Vec<&str> = line.rsplit(':').next().unwrap().split(',').collect();
        assert!(
            opts.contains(&"nodev") && opts.contains(&"nosuid"),
            "{m} lacks nodev/nosuid: {line}"
        );
    }
    assert!(!text.contains("DEV_OPENED"), "{text}");
    // P1-3: the nested bind landed inside `/a`, never on the old target.
    assert!(text.contains("nested-ok"), "{text}");
    assert!(!text.contains("NESTED_ON_X"), "{text}");
    // P1-2: a read-only root is really read-only.
    if readonly {
        assert!(text.contains("root-ro"), "{text}");
    }
}

/// Launch-time and create-time refusals of `volume_bind_mounts`.
fn check_volume_rejections(
    c: &mut Client,
    pod: &PodUid,
    root: &Path,
    rw_vol: &Path,
    host_secret: &Path,
) {
    // A sub_path through a symlink planted in the shared writable volume:
    // creation succeeds (it is only a contract), the launch fails closed and
    // rt surfaces the launcher's own error (P1-7), not a bare EOF.
    let esc = ContainerId::new("vesc").unwrap();
    c.create_container(rustkube_rt::api::ContainerSpec {
        id: Some(esc),
        pod_uid: Some(pod.clone()),
        name: "vesc".into(),
        argv: vec!["/bin/sh".into(), "-c".into(), "cat /leak/token".into()],
        rootfs: root.to_string_lossy().into_owned(),
        env: vec!["PATH=/usr/sbin:/usr/bin:/sbin:/bin".into()],
        mounts: vec![vol_mount(rw_vol, "escape", "/leak", true)],
        ..rustkube_rt::api::ContainerSpec::default()
    })
    .unwrap();
    let err = c.start_container(esc).unwrap_err().to_string();
    println!("RK e2e volume_bind_mounts escape refused: {err}");
    assert!(
        err.contains("RESOLVE_NO_SYMLINKS") && err.contains("mount source"),
        "{err}"
    );
    assert!(!err.contains("without handoff"), "{err}");
    // A symlink alias into procfs is refused at launch (P1-2).
    let alias = ContainerId::new("vproc").unwrap();
    c.create_container(rustkube_rt::api::ContainerSpec {
        id: Some(alias),
        pod_uid: Some(pod.clone()),
        name: "vproc".into(),
        argv: vec!["/bin/true".into()],
        rootfs: root.to_string_lossy().into_owned(),
        mounts: vec![vol_mount(rw_vol, "", "/lnk/sys", false)],
        ..rustkube_rt::api::ContainerSpec::default()
    })
    .unwrap();
    let err = c.start_container(alias).unwrap_err().to_string();
    println!("RK e2e volume_bind_mounts procfs alias refused: {err}");
    assert!(err.contains("/proc"), "{err}");
    // Astra R1 #3: a symlink alias onto the read-only `cgroup2` view
    // (`/cglnk -> /sys/fs`) is refused at launch after in-root resolution.
    for (n, dst) in [("vcg1", "/cglnk/cgroup"), ("vcg2", "/cglnk")] {
        let alias = ContainerId::new(n).unwrap();
        c.create_container(rustkube_rt::api::ContainerSpec {
            id: Some(alias),
            pod_uid: Some(pod.clone()),
            name: n.into(),
            argv: vec!["/bin/true".into()],
            rootfs: root.to_string_lossy().into_owned(),
            mounts: vec![vol_mount(rw_vol, "", dst, false)],
            ..rustkube_rt::api::ContainerSpec::default()
        })
        .unwrap();
        let err = c.start_container(alias).unwrap_err().to_string();
        println!("RK e2e volume_bind_mounts cgroup alias {dst} refused: {err}");
        assert!(err.contains("/sys/fs/cgroup"), "{err}");
    }
    // Astra R2 #3: a destination on sysfs that is neither `/sys/fs/cgroup`
    // lexically nor after resolution is still refused on the pinned target's
    // `f_type` right before the attach.
    let onsys = ContainerId::new("vsys").unwrap();
    c.create_container(rustkube_rt::api::ContainerSpec {
        id: Some(onsys),
        pod_uid: Some(pod.clone()),
        name: "vsys".into(),
        argv: vec!["/bin/true".into()],
        rootfs: root.to_string_lossy().into_owned(),
        mounts: vec![vol_mount(rw_vol, "", "/sys/kernel", false)],
        ..rustkube_rt::api::ContainerSpec::default()
    })
    .unwrap();
    let err = c.start_container(onsys).unwrap_err().to_string();
    println!("RK e2e volume_bind_mounts sysfs target refused: {err}");
    assert!(err.contains("sysfs"), "{err}");
    // `/proc` / cgroup-view destinations and sources outside --volume-root:
    // refused at create.
    for (src, dst) in [
        (rw_vol, "/sys/fs/cgroup"),
        (rw_vol, "/sys"),
        (rw_vol, "/proc/self/mountinfo"),
        (rw_vol, "/proc"),
        (host_secret, "/leak"),
    ] {
        let bad = c.create_container(rustkube_rt::api::ContainerSpec {
            id: ContainerId::new("vout"),
            pod_uid: Some(pod.clone()),
            name: "vout".into(),
            argv: vec!["/bin/true".into()],
            rootfs: root.to_string_lossy().into_owned(),
            mounts: vec![vol_mount(src, "", dst, true)],
            ..rustkube_rt::api::ContainerSpec::default()
        });
        assert!(bad.is_err(), "{src:?} -> {dst} accepted");
    }
}

/// A privileged container may replace its `/sys` (what node agents and
/// upstream's `AppArmor` profile loader do: `hostPath: /sys` at `/sys`) or its
/// `/sys/fs/cgroup`. With the host's `/sys` it sees the host's cgroup tree;
/// every other container is refused ([`check_volume_rejections`]).
fn check_privileged_sys_volumes(c: &mut Client, pod: &PodUid, root: &Path, vol: &Path) {
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::MetadataExt as _;
    let mut run = |name: &str, mount: rustkube_rt::api::MountSpec, script: &str| {
        let id = ContainerId::new(name).unwrap();
        let fd = rustix::fs::open(
            mount.source_root.as_str(),
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let fds: &[_] = if mount.source_fd { &[fd.as_fd()] } else { &[] };
        c.create_container_with_fds(
            rustkube_rt::api::ContainerSpec {
                id: Some(id),
                pod_uid: Some(pod.clone()),
                name: name.into(),
                argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
                rootfs: root.to_string_lossy().into_owned(),
                env: vec!["PATH=/usr/sbin:/usr/bin:/sbin:/bin".into()],
                privileged: true,
                capabilities: rustkube_rt::launch::PRIVILEGED_CAPS,
                mounts: vec![mount],
                ..rustkube_rt::api::ContainerSpec::default()
            },
            fds,
        )
        .unwrap();
        c.start_container(id).unwrap();
        Stack::wait_log(c, id, "probe-end");
        std::fs::read_to_string(c.container_status(id).unwrap().log_path).unwrap()
    };
    let host_sys = rustkube_rt::api::MountSpec {
        host_path: true,
        source_fd: true,
        ..vol_mount(Path::new("/sys"), "", "/sys", true)
    };
    let probe = "test -d /sys/kernel && echo has-kernel; \
        echo ino=$(ls -di /sys/fs/cgroup | tr -s ' ' | sed 's/^ //' | cut -d' ' -f1)=; echo probe-end";
    let text = run("vsyshost", host_sys, probe);
    println!("RK e2e volume_bind_mounts privileged host /sys: {text}");
    let ino = std::fs::metadata("/sys/fs/cgroup").unwrap().ino();
    assert!(text.contains("has-kernel"), "{text}");
    assert!(text.contains(&format!("ino={ino}=")), "host {ino}: {text}");
    for (name, dst) in [("vsysvol", "/sys"), ("vcgvol", "/sys/fs/cgroup")] {
        let script = format!("test -f {dst}/rw-probe && echo volume-seen; echo probe-end");
        let text = run(name, vol_mount(vol, "", dst, false), &script);
        assert!(text.contains("volume-seen"), "{dst}: {text}");
    }
}

/// P0 / P1-1 / P1-2 / P1-3 / P1-7: real bind mounts through the `MountSpec`
/// confinement contract.
///
/// * Every pod-volume bind is `nodev,nosuid` (checked in the container's own
///   mountinfo; a device node created on a volume cannot be opened).
/// * Read-only binds under `/dev` (`/dev/shm/ro-vol`, `/dev/ro-cfg`) stay
///   read-only with **and** without `readOnlyRootFilesystem`; a read-write
///   volume stays writable under a read-only root, and the root itself is
///   really read-only.
/// * `/a/b` (a symlink to `/x` in the image) and `/a`, requested in reverse
///   order: `/a` is attached first and `/a/b` lands inside it, never on `/x`.
/// * A `sub_path` symlink planted in a shared writable volume is rejected at
///   launch time, and rt reports the launcher's actual setup error.
/// * `/proc` destinations are refused at create, and a symlink alias into
///   procfs is refused at launch.
fn volume_bind_mounts() {
    let scratch = common::private_tempdir("vols");
    let vroot = scratch.join("pods");
    let vr = vroot.to_string_lossy().into_owned();
    let mut s = stack("vols", &["--volume-root", &vr]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let root = make_rootfs(&s.dir);
    std::fs::create_dir_all(root.join("a")).unwrap();
    std::fs::create_dir_all(root.join("x")).unwrap();
    std::os::unix::fs::symlink("/x", root.join("a/b")).unwrap();
    std::os::unix::fs::symlink("/proc", root.join("lnk")).unwrap();
    std::os::unix::fs::symlink("/sys/fs", root.join("cglnk")).unwrap();
    let ro_vol = vroot.join("u1/volumes/kubernetes.io~configmap/cfg");
    let rw_vol = vroot.join("u1/volumes/kubernetes.io~empty-dir/data");
    let a_vol = vroot.join("u1/volumes/kubernetes.io~empty-dir/a");
    let b_vol = vroot.join("u1/volumes/kubernetes.io~empty-dir/b");
    // P1-3: the host-only secret lives inside the exclusively created `0700`
    // scratch dir (outside `vroot`, so confinement must reject it), private
    // `0700`/`0600`, created without following any pre-existing entry.
    let host_secret = scratch.join("host-secret");
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        // `create_new` is `O_CREAT | O_EXCL`: never follows a planted link.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&host_secret)
            .unwrap();
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(host_secret.join("token"))
            .unwrap();
        std::io::Write::write_all(&mut f, b"host-only\n").unwrap();
    }
    for d in [&ro_vol, &rw_vol, &a_vol, &b_vol] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o777)).unwrap();
    }
    std::fs::create_dir_all(a_vol.join("b")).unwrap();
    std::fs::write(b_vol.join("marker-b"), b"b\n").unwrap();
    std::fs::write(ro_vol.join("Corefile"), b".:53 {}\n").unwrap();
    std::os::unix::fs::symlink(&host_secret, rw_vol.join("escape")).unwrap();
    let mount = vol_mount;
    let pod = Stack::sandbox(&mut c, "pv", "vols-host");
    let script = "for p in /dev/shm/ro-vol/Corefile /dev/ro-cfg/Corefile /opt/cfg/Corefile; do \
        test -r $p && echo read-ok:$p; echo x >> $p 2>/dev/null && echo WRITABLE:$p || echo ro:$p; done; \
        echo hi > /data/rw-probe && echo rw-data-ok; \
        for m in /data /opt/cfg /a /a/b; do echo \"MI:$m:$(grep \" $m \" /proc/self/mountinfo | cut -d' ' -f6)\"; done; \
        mknod /data/nulldev c 1 3 2>/dev/null; \
        if [ -c /data/nulldev ]; then (echo probe > /data/nulldev) 2>/dev/null && echo DEV_OPENED || echo dev-blocked; \
        else echo mknod-denied; fi; rm -f /data/nulldev; \
        test -f /a/b/marker-b && echo nested-ok || echo NESTED_MISSING; \
        test -f /x/marker-b && echo NESTED_ON_X; \
        (echo x > /rootprobe) 2>/dev/null && echo ROOT_WRITABLE || echo root-ro; \
        echo script-done; exit 0";
    for (tag, readonly) in [("vro", true), ("vrw", false)] {
        let id = s.run_sh(&mut c, &pod, tag, script, |sp| {
            sp.rootfs = root.to_string_lossy().into_owned();
            sp.readonly_rootfs = readonly;
            sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
            sp.mounts = vec![
                mount(&ro_vol, "", "/dev/shm/ro-vol", true),
                mount(&ro_vol, "", "/dev/ro-cfg", true),
                mount(&ro_vol, "", "/opt/cfg", true),
                mount(&rw_vol, "", "/data", false),
                // Reverse order on purpose: the child first.
                mount(&b_vol, "", "/a/b", false),
                mount(&a_vol, "", "/a", false),
            ];
        });
        let e = exit_of(&wait_exit(&mut ev, id, Duration::from_secs(10)));
        Stack::wait_log(&mut c, id, "script-done");
        let text = std::fs::read_to_string(c.container_status(id).unwrap().log_path).unwrap();
        println!(
            "RK e2e volume_bind_mounts readonly_rootfs={readonly} exit={} log:\n{text}",
            e.code
        );
        assert_eq!(e.code, 0);
        check_volume_log(&text, readonly);
        assert!(!root.join("x/marker-b").exists());
        drop(std::fs::remove_file(root.join("rootprobe")));
        assert_eq!(
            std::fs::read_to_string(ro_vol.join("Corefile")).unwrap(),
            ".:53 {}\n"
        );
        assert_eq!(
            std::fs::read_to_string(rw_vol.join("rw-probe")).unwrap(),
            "hi\n"
        );
    }

    check_volume_rejections(&mut c, &pod, &root, &rw_vol, &host_secret);
    check_privileged_sys_volumes(&mut c, &pod, &root, &rw_vol);
    assert_eq!(count_comm("rustkube-launch"), 0);
    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    drop(root);
    common::remove_tree_unless_mounted(&scratch).unwrap();
    println!("RK e2e volume_bind_mounts ok");
}

/// Lazily detaches host mounts made by a test case (reverse order) on every
/// exit, including an assertion panic.
struct Detach(Vec<PathBuf>);

impl Drop for Detach {
    fn drop(&mut self) {
        while let Some(m) = self.0.pop() {
            if let Err(e) = rustix::mount::unmount(&m, rustix::mount::UnmountFlags::DETACH) {
                println!("RK e2e Detach: umount {} failed: {e}", m.display());
            }
        }
    }
}

/// `mountPropagation` end to end, on real launches (privileged, fails
/// closed): the `--volume-root` is its own **shared** peer group (inside a
/// private self-bind of the scratch dir, so nothing leaks into the host's
/// real peer groups). Per mode, a container mounts a `tmpfs` beneath its
/// volume, then the host mounts one beneath the source and only **then**
/// publishes a `go-<id>` file (a plain file in the volume directory, seen
/// in every mode): the container's probe for the host mount runs strictly
/// after the host mount completed, so a negative result is meaningful.
///
/// * `Bidirectional` (explicitly privileged): the container's mount **is**
///   visible on the host, the host's is visible in the container, `/vol` is
///   `shared:N`;
/// * `HostToContainer`: the host's mount propagates in, the container's
///   never reaches the host, `/vol` is `master:N` (never `shared:`);
/// * `None`: neither direction, `/vol` is listed without `shared:` /
///   `master:`.
///
/// rt refuses at create: **any** propagating mode (`Bidirectional` or
/// `HostToContainer`, for any volume type including shared CSI publishes,
/// `emptyDir`, `hostPath`, or passed-fd) without the explicit `privileged`
/// flag **and** every capability or on a read-only bind, path-only `hostPath`
/// without a passed fd, and `source_fd: true` without an attached fd. The
/// launcher refuses a private source mount (nothing could propagate) and any
/// bind beneath a `Bidirectional` one (it would land on the host). For
/// non-privileged `None`, the bind is `rprivate` with runtime-enforced
/// `nodev,nosuid` so no late host mount can arrive.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn volume_mount_propagation() {
    use rk_mount::MountPropagation as P;
    use rustix::mount::{MountFlags, MountPropagationFlags};
    // Canonical so `vroot` matches `/proc/self/mountinfo` mountpoint entries.
    let scratch = std::fs::canonicalize(common::private_tempdir("prop")).unwrap();
    let mut mounts = Detach(Vec::new());
    rustix::mount::mount_bind(&scratch, &scratch).unwrap();
    mounts.0.push(scratch.clone());
    rustix::mount::mount_change(
        &scratch,
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .unwrap();
    let vroot = scratch.join("pods");
    std::fs::create_dir_all(&vroot).unwrap();
    // Dedicated tmpfs mounted WITHOUT `nodev`/`nosuid` so `pnone`'s flag
    // assertion proves the runtime itself hardened `/vol` rather than
    // inheriting flags from the host's temporary filesystem.
    rustix::mount::mount("tmpfs", &vroot, "tmpfs", MountFlags::empty(), c"size=16m").unwrap();
    mounts.0.push(vroot.clone());
    rustix::mount::mount_change(&vroot, MountPropagationFlags::SHARED).unwrap();
    let vol = vroot.join("u1/volumes/kubernetes.io~host-path/plugins");
    std::fs::create_dir_all(&vol).unwrap();
    std::fs::set_permissions(&vol, std::fs::Permissions::from_mode(0o777)).unwrap();
    // Prove both `nodev` and `nosuid` are ABSENT on the dedicated shared
    // source before container launch (both `statvfs` and `/proc/self/mountinfo`).
    let src_vfs = rustix::fs::statvfs(&vol).unwrap().f_flag;
    assert!(
        !src_vfs.contains(rustix::fs::StatVfsMountFlags::NODEV)
            && !src_vfs.contains(rustix::fs::StatVfsMountFlags::NOSUID),
        "dedicated source tmpfs must not carry nodev/nosuid before launch: {src_vfs:?}"
    );
    let host_mi = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let vroot_str = vroot.to_string_lossy();
    let src_mi = host_mi
        .lines()
        .find(|l| l.split(' ').nth(4) == Some(vroot_str.as_ref()))
        .unwrap_or_else(|| panic!("no mountinfo line for dedicated tmpfs source {vroot_str}"));
    let src_opts: Vec<&str> = src_mi.split(' ').nth(5).unwrap_or("").split(',').collect();
    assert!(
        !src_opts.contains(&"nodev") && !src_opts.contains(&"nosuid"),
        "dedicated source tmpfs mountinfo must not carry nodev/nosuid before launch: {src_mi}"
    );
    let vol2 = vroot.join("u1/volumes/kubernetes.io~empty-dir/scratch");
    std::fs::create_dir_all(&vol2).unwrap();
    // A private submount of the shared root: never a valid
    // `Bidirectional` source.
    let private_vol = vroot.join("u1/volumes/kubernetes.io~host-path/private");
    std::fs::create_dir_all(&private_vol).unwrap();
    rustix::mount::mount_bind(&private_vol, &private_vol).unwrap();
    mounts.0.push(private_vol.clone());
    rustix::mount::mount_change(&private_vol, MountPropagationFlags::PRIVATE).unwrap();
    // A `hostPath` outside `--volume-root` on its own shared mount: how
    // `rustkube-kubelet-rt` forwards a propagating `hostPath` (never staged,
    // passed as a pinned `O_PATH` fd over `SCM_RIGHTS` with `source_fd: true`).
    let host_root = scratch.join("host");
    std::fs::create_dir_all(&host_root).unwrap();
    rustix::mount::mount_bind(&host_root, &host_root).unwrap();
    mounts.0.push(host_root.clone());
    rustix::mount::mount_change(&host_root, MountPropagationFlags::SHARED).unwrap();
    let host_vol = host_root.join("var/lib/kubelet/plugins");
    std::fs::create_dir_all(&host_vol).unwrap();
    std::fs::set_permissions(&host_vol, std::fs::Permissions::from_mode(0o777)).unwrap();

    let vr = vroot.to_string_lossy().into_owned();
    let mut s = stack("prop", &["--volume-root", &vr]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let root = make_rootfs(&s.dir);
    std::fs::create_dir_all(root.join("vol")).unwrap();
    let pod = Stack::sandbox(&mut c, "pprop", "prop-host");
    let with = |p: P, ro: bool| rustkube_rt::api::MountSpec {
        propagation: p,
        ..vol_mount(&vol, "", "/vol", ro)
    };
    let spec_for = |id: &str, privileged: bool, caps: u64, ms: Vec<rustkube_rt::api::MountSpec>| {
        rustkube_rt::api::ContainerSpec {
            id: Some(ContainerId::new(id).unwrap()),
            pod_uid: Some(pod.clone()),
            name: id.into(),
            argv: vec!["/bin/true".into()],
            rootfs: root.to_string_lossy().into_owned(),
            env: vec!["PATH=/usr/sbin:/usr/bin:/sbin:/bin".into()],
            capabilities: caps,
            privileged,
            mounts: ms,
            ..rustkube_rt::api::ContainerSpec::default()
        }
    };
    const CAP_SYS_ADMIN: u64 = 1 << 21;
    let all = rustkube_rt::launch::PRIVILEGED_CAPS;

    // Create-time authorization (before anything is journaled).
    let path_only_hp = rustkube_rt::api::MountSpec {
        host_path: true,
        source_fd: false,
        ..vol_mount(&host_vol, "", "/vol", false)
    };
    let missing_fd_hp = rustkube_rt::api::MountSpec {
        host_path: true,
        source_fd: true,
        ..vol_mount(&host_vol, "", "/vol", false)
    };
    for (id, privileged, caps, m, why) in [
        (
            "bidi-unpriv",
            false,
            CAP_SYS_ADMIN,
            with(P::Bidirectional, false),
            "privileged",
        ),
        // Every capability is not the explicit `privileged` authorization.
        (
            "bidi-caps-only",
            false,
            all,
            with(P::Bidirectional, false),
            "privileged",
        ),
        (
            "bidi-ro",
            true,
            all,
            with(P::Bidirectional, true),
            "read-only",
        ),
        // Path-based hostPath (no passed fd) is rejected, never exempted.
        ("hp-path-only", true, all, path_only_hp, "passed source fd"),
        // source_fd: true without an attached fd is rejected.
        (
            "hp-missing-fd",
            true,
            all,
            missing_fd_hp,
            "source_fd count mismatch",
        ),
    ] {
        let e = c
            .create_container_with_fds(spec_for(id, privileged, caps, vec![m]), &[])
            .unwrap_err()
            .to_string();
        println!("RK e2e propagation refused {id}: {e}");
        assert!(e.contains(why), "{id}: {e}");
    }
    // Launch-time: a private source can never propagate back.
    let bp = ContainerId::new("bidi-private").unwrap();
    c.create_container(spec_for(
        "bidi-private",
        true,
        all,
        vec![rustkube_rt::api::MountSpec {
            propagation: P::Bidirectional,
            ..vol_mount(&private_vol, "", "/vol", false)
        }],
    ))
    .unwrap();
    let e = c.start_container(bp).unwrap_err().to_string();
    println!("RK e2e propagation private source refused: {e}");
    assert!(e.contains("source mount to be shared"), "{e}");
    // Launch-time: no bind beneath a `Bidirectional` one (it would be
    // published into the host source tree).
    let bn = ContainerId::new("bidi-nested").unwrap();
    c.create_container(spec_for(
        "bidi-nested",
        true,
        all,
        vec![
            with(P::Bidirectional, false),
            vol_mount(&vol2, "", "/vol/nested", false),
        ],
    ))
    .unwrap();
    let e = c.start_container(bn).unwrap_err().to_string();
    println!("RK e2e propagation nested bind refused: {e}");
    assert!(e.contains("shared mount"), "{e}");
    let nested = vol.join("nested");
    assert!(
        !(nested.exists() && is_mount_point(&nested)),
        "nothing reached the host"
    );

    // `go-$T` is published by the host only after its mount completed.
    let script = "T=$RK_ID; \
        mount -t tmpfs -o size=1m tmpfs /vol/from-ctr-$T && echo x > /vol/from-ctr-$T/marker \
          && echo ctr-mounted || echo CTR_MOUNT_FAILED; \
        echo \"MI:$(awk '$5==\"/vol\" {print}' /proc/self/mountinfo)\"; \
        echo ready; \
        i=0; while [ ! -f /vol/go-$T ] && [ $i -lt 30 ]; do sleep 1; i=$((i+1)); done; \
        [ -f /vol/go-$T ] && echo go-seen || echo GO_MISSING; \
        [ -f /vol/from-host-$T/marker ] && echo host-seen || echo host-not-seen; \
        echo \"SUBMI:$(awk -v p=\"/vol/from-host-$T\" '$5==p {print}' /proc/self/mountinfo)\"; \
        echo done; sleep 30";
    for (id, p, privileged, caps, host_path) in [
        ("pbidi", P::Bidirectional, true, all, false),
        ("phpbidi", P::Bidirectional, true, all, true),
        ("ph2c", P::HostToContainer, true, all, false),
        ("phph2c", P::HostToContainer, true, all, true),
        ("pnone", P::None, false, CAP_SYS_ADMIN, false),
    ] {
        let src = if host_path { &host_vol } else { &vol };
        let ctr_dir = src.join(format!("from-ctr-{id}"));
        let host_dir = src.join(format!("from-host-{id}"));
        for d in [&ctr_dir, &host_dir] {
            std::fs::create_dir_all(d).unwrap();
        }
        let pinned = if host_path {
            Some(
                rustix::fs::openat2(
                    rustix::fs::CWD,
                    src,
                    rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                    rustix::fs::ResolveFlags::NO_MAGICLINKS,
                )
                .unwrap(),
            )
        } else {
            None
        };
        let borrowed: Vec<std::os::fd::BorrowedFd<'_>> =
            pinned.iter().map(std::os::fd::AsFd::as_fd).collect();
        let cid = s.run_sh_with_fds(&mut c, &pod, id, script, &borrowed, |sp| {
            sp.rootfs = root.to_string_lossy().into_owned();
            sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
            sp.capabilities = caps;
            sp.privileged = privileged;
            sp.mounts = vec![rustkube_rt::api::MountSpec {
                propagation: p,
                host_path,
                source_fd: host_path,
                ..vol_mount(src, "", "/vol", false)
            }];
        });
        drop(pinned);
        Stack::wait_log(&mut c, cid, "ready");
        // Container -> host: only `Bidirectional`. The container mounted
        // before printing `ready`, so the host view is settled here.
        let ctr_on_host = ctr_dir.join("marker").is_file();
        if ctr_on_host {
            mounts.0.push(ctr_dir);
        }
        // Host -> container: `Bidirectional` and `HostToContainer` (both
        // privileged-only in RustKube; upstream permits raw host late mounts
        // for privileged pods, while non-privileged pods are either rejected
        // above or isolated `rprivate` under `None`).
        rustix::mount::mount("tmpfs", &host_dir, "tmpfs", MountFlags::empty(), c"size=1m").unwrap();
        mounts.0.push(host_dir.clone());
        std::fs::write(host_dir.join("marker"), b"host\n").unwrap();
        std::fs::write(src.join(format!("go-{id}")), b"go\n").unwrap();
        Stack::wait_log(&mut c, cid, "done");
        let text = std::fs::read_to_string(c.container_status(cid).unwrap().log_path).unwrap();
        println!("RK e2e propagation {id} ({}) log:\n{text}", p.as_str());
        assert!(text.contains("ctr-mounted"), "{id}: {text}");
        assert!(text.contains("go-seen"), "{id}: barrier: {text}");
        // The container's own `/vol` mountinfo line must really be there
        // (an empty `MI:` would make every absence check vacuous). Each CRI
        // log line is `<timestamp> <stream> <F|P> <payload>`: match the
        // payload only.
        let mi = text
            .lines()
            .filter_map(|l| l.splitn(4, ' ').nth(3))
            .find_map(|l| l.strip_prefix("MI:"))
            .map(str::trim)
            .filter(|l| l.split(' ').nth(4) == Some("/vol"))
            .unwrap_or_else(|| panic!("{id}: no /vol mountinfo line: {text}"));
        let sub_target = format!("/vol/from-host-{id}");
        let sub_mi = text
            .lines()
            .filter_map(|l| l.splitn(4, ' ').nth(3))
            .find_map(|l| l.strip_prefix("SUBMI:"))
            .map(str::trim)
            .filter(|l| l.split(' ').nth(4) == Some(sub_target.as_str()));
        let (shared, master) = (mi.contains(" shared:"), mi.contains(" master:"));
        match p {
            P::Bidirectional => {
                assert!(ctr_on_host, "{id}: container mount must reach the host");
                assert!(text.contains("host-seen"), "{id}: {text}");
                assert!(shared, "{id}: {mi}");
                assert!(
                    sub_mi.is_some(),
                    "{id}: late submount missing in mountinfo: {text}"
                );
            }
            P::HostToContainer => {
                assert!(!ctr_on_host, "{id}: container mount leaked to the host");
                assert!(text.contains("host-seen"), "{id}: {text}");
                assert!(master && !shared, "{id}: {mi}");
                assert!(
                    sub_mi.is_some(),
                    "{id}: late submount missing in mountinfo: {text}"
                );
            }
            P::None => {
                assert!(!ctr_on_host, "{id}: container mount leaked to the host");
                assert!(text.contains("host-not-seen"), "{id}: {text}");
                assert!(!master && !shared, "{id}: {mi}");
                assert!(
                    sub_mi.is_none(),
                    "{id}: unexpected submount under None: {sub_mi:?}"
                );
                let opts: Vec<&str> = mi.split(' ').nth(5).unwrap_or("").split(',').collect();
                assert!(
                    opts.contains(&"nodev") && opts.contains(&"nosuid"),
                    "{id}: runtime must enforce nodev,nosuid on private bind: {mi}"
                );
            }
        }
        c.stop_container(cid, 0).unwrap();
        exit_of(&wait_exit(&mut ev, cid, Duration::from_secs(10)));
    }
    // The propagated container mount outlives its container (namespace
    // teardown never propagates an unmount), like a CSI publish.
    assert!(vol.join("from-ctr-pbidi/marker").is_file());
    assert!(host_vol.join("from-ctr-phpbidi/marker").is_file());
    assert_eq!(count_comm("rustkube-launch"), 0);
    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    drop(root);
    drop(mounts);
    common::remove_tree_unless_mounted(&scratch).unwrap();
    println!("RK e2e volume_mount_propagation ok");
}

/// The `/dev` mount a process in the container sees, from the `MI:<line>`
/// rows of a CRI log (every `/proc/self/mountinfo` line whose mount point is
/// `/dev`): the one no other `/dev` mount is stacked on, i.e. whose mount id is
/// nobody's parent id. Never the last line: a bind attached with `move_mount`
/// onto the runtime's `/dev` tmpfs can be listed before that tmpfs.
fn top_dev_mount(log: &str) -> String {
    let rows: Vec<&str> = log
        .lines()
        .filter_map(|l| l.splitn(4, ' ').nth(3))
        .filter_map(|l| l.strip_prefix("MI:"))
        .map(str::trim)
        .filter(|l| l.split(' ').nth(4) == Some("/dev"))
        .collect();
    println!("RK e2e /dev mountinfo rows: {rows:#?}");
    let field = |l: &str, i: usize| l.split(' ').nth(i).unwrap_or_default().to_owned();
    let top: Vec<&str> = rows
        .iter()
        .copied()
        .filter(|l| !rows.iter().any(|o| field(o, 1) == field(l, 0)))
        .collect();
    assert_eq!(top.len(), 1, "exactly one top /dev mount: {rows:#?}\n{log}");
    top.first().map(|l| (*l).to_owned()).unwrap_or_default()
}

/// SeaweedFS CSI regression end to end (privileged, real launches): the
/// host's `/dev`, staged beneath `--volume-root` the way
/// `rustkube-kubelet-rt` forwards a non-propagating `hostPath: /dev`
/// (`host_path: false`), bound over the container's `/dev`:
/// * rt refuses `devices` at create for a privileged container missing
///   `CAP_MKNOD` (`privileged: false` is `hostpath_device_nodes_devcg`);
/// * without `devices` (the verifier failure) start fails on the launcher's
///   own `open /dev/null` with `EACCES`: the bind is `nodev`;
/// * with `devices` (explicitly privileged, every capability, no user
///   namespace) the container starts, writes `/dev/null`, and its `/dev`
///   bind is `nosuid` but not `nodev`.
fn privileged_host_dev_volume() {
    use rustix::mount::MountPropagationFlags as Mp;
    let scratch = std::fs::canonicalize(common::private_tempdir("hostdev")).unwrap();
    let mut mounts = Detach(Vec::new());
    rustix::mount::mount_bind(&scratch, &scratch).unwrap();
    mounts.0.push(scratch.clone());
    rustix::mount::mount_change(&scratch, Mp::PRIVATE | Mp::REC).unwrap();
    let vroot = scratch.join("pods");
    let vol = vroot.join("u1/rustkube-rt-staging/c1/0");
    std::fs::create_dir_all(&vol).unwrap();
    rustix::mount::mount_bind_recursive("/dev", &vol).unwrap();
    mounts.0.push(vol.clone());
    rustix::mount::mount_change(&vol, Mp::PRIVATE | Mp::REC).unwrap();

    let vr = vroot.to_string_lossy().into_owned();
    let mut s = stack("hostdev", &["--volume-root", &vr]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let root = make_rootfs(&s.dir);
    let pod = Stack::sandbox(&mut c, "phostdev", "hostdev-host");
    let all = rustkube_rt::launch::PRIVILEGED_CAPS;
    let dev = |devices: bool| rustkube_rt::api::MountSpec {
        devices,
        ..vol_mount(&vol, "", "/dev", false)
    };
    let spec_for =
        |id: &str, privileged: bool, caps: u64, devices: bool| rustkube_rt::api::ContainerSpec {
            id: Some(ContainerId::new(id).unwrap()),
            pod_uid: Some(pod.clone()),
            name: id.into(),
            argv: vec!["/bin/true".into()],
            rootfs: root.to_string_lossy().into_owned(),
            env: vec!["PATH=/usr/sbin:/usr/bin:/sbin:/bin".into()],
            capabilities: caps,
            privileged,
            mounts: vec![dev(devices)],
            ..rustkube_rt::api::ContainerSpec::default()
        };
    // A `privileged: false` request is deferred to the launcher's
    // device-program gate (F-298(a), `hostpath_device_nodes_devcg`).
    let e = c
        .create_container(spec_for("dev-nomknod", true, all & !(1 << 27), true))
        .unwrap_err()
        .to_string();
    println!("RK e2e hostdev refused dev-nomknod: {e}");
    assert!(e.contains("privileged"), "dev-nomknod: {e}");
    let nd = ContainerId::new("dev-nodev").unwrap();
    c.create_container(spec_for("dev-nodev", true, all, false))
        .unwrap();
    let e = c.start_container(nd).unwrap_err().to_string();
    println!("RK e2e hostdev without devices: {e}");
    assert!(
        e.contains("/dev/null") && e.contains("Permission denied"),
        "{e}"
    );

    let script = "echo x > /dev/null && echo null-ok || echo NULL_FAILED; \
        awk '$5==\"/dev\" {print \"MI:\" $0}' /proc/self/mountinfo; echo done";
    let cid = s.run_sh(&mut c, &pod, "dev-priv", script, |sp| {
        sp.rootfs = root.to_string_lossy().into_owned();
        sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
        sp.capabilities = all;
        sp.privileged = true;
        sp.mounts = vec![dev(true)];
    });
    let exit = exit_of(&wait_exit(&mut ev, cid, Duration::from_secs(10)));
    // `ContainerExited` may precede the final CRI log flush: read only once
    // rt reports the log drained.
    assert!(
        wait_until(Duration::from_secs(10), || {
            c.container_status(cid).unwrap().logs_drained == Some(true)
        }),
        "dev-priv log never drained"
    );
    let text = std::fs::read_to_string(c.container_status(cid).unwrap().log_path).unwrap();
    println!("RK e2e hostdev dev-priv log:\n{text}");
    assert_eq!(exit.code, 0, "{text}");
    assert!(text.contains("null-ok"), "{text}");
    // Each CRI log line is `<timestamp> <stream> <F|P> <payload>`.
    let mi = top_dev_mount(&text);
    let opts: Vec<&str> = mi
        .split(' ')
        .nth(5)
        .unwrap_or_default()
        .split(',')
        .collect();
    assert!(opts.contains(&"nosuid"), "{mi}");
    assert!(!opts.contains(&"nodev"), "{mi}");
    assert_eq!(count_comm("rustkube-launch"), 0);
    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    drop(root);
    drop(mounts);
    common::remove_tree_unless_mounted(&scratch).unwrap();
    println!("RK e2e privileged_host_dev_volume ok");
}

/// P0 #7 (privileged, real kernel): upstream runc fd-passing model for
/// `hostPath` volumes outside `--volume-root`:
/// * RT rejects path-based out-of-root mounts, path-based `host_path: true`
///   mounts (no exemption), and `source_fd: true` mounts without an attached fd;
/// * a `hostPath` outside `--volume-root` and a `hostPath` traversed through a
///   symlink mount cleanly ONLY through passed `SCM_RIGHTS` fds;
/// * host `/proc/self/mountinfo` is identical before pod start and after pod
///   stop/removal (zero host mount-table mutation, zero hostPath teardown).
#[allow(clippy::too_many_lines)]
fn host_path_passed_fd_confinement_symlink_and_mountinfo() {
    use std::os::fd::AsFd as _;
    let scratch = std::fs::canonicalize(common::private_tempdir("hp-runc")).unwrap();
    let vroot = scratch.join("pods");
    let outside = scratch.join("outside-host");
    let real_target = scratch.join("real-target");
    let sym_link = scratch.join("sym-host");
    for d in [&vroot, &outside, &real_target] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(outside.join("outside.txt"), b"from-outside\n").unwrap();
    std::fs::write(real_target.join("sym.txt"), b"from-symlink\n").unwrap();
    std::os::unix::fs::symlink(&real_target, &sym_link).unwrap();

    let vr = vroot.to_string_lossy().into_owned();
    let mut s = stack("hp-runc", &["--volume-root", &vr]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    // Snapshot host mountinfo BEFORE `make_rootfs` (matched after `drop(root)`),
    // and again AFTER `make_rootfs` (matched before `drop(root)`) so every
    // comparison uses identical fixture lifetimes.
    let mountinfo_before_root = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let root = make_rootfs(&s.dir);
    for d in ["mnt-rw", "mnt-ro", "mnt-sym"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }

    // Snapshot host mountinfo with rootfs fixture present, before pod start.
    let mountinfo_with_root = std::fs::read_to_string("/proc/self/mountinfo").unwrap();

    let pod = Stack::sandbox(&mut c, "php-runc", "hp-runc-host");
    let mountinfo_after_sandbox = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let mk_spec = |id: &str, m: rustkube_rt::api::MountSpec| rustkube_rt::api::ContainerSpec {
        id: Some(ContainerId::new(id).unwrap()),
        pod_uid: Some(pod.clone()),
        name: id.into(),
        argv: vec!["/bin/true".into()],
        rootfs: root.to_string_lossy().into_owned(),
        mounts: vec![m],
        ..rustkube_rt::api::ContainerSpec::default()
    };

    // Reject path-based out-of-root, path-based hostPath, and fd-less source_fd.
    assert!(
        c.create_container(mk_spec("r-out", vol_mount(&outside, "", "/mnt-rw", false)))
            .is_err()
    );
    assert!(
        c.create_container(mk_spec(
            "r-hp",
            rustkube_rt::api::MountSpec {
                host_path: true,
                source_fd: false,
                ..vol_mount(&outside, "", "/mnt-rw", false)
            }
        ))
        .is_err()
    );
    let e = c
        .create_container_with_fds(
            mk_spec(
                "r-nofd",
                rustkube_rt::api::MountSpec {
                    host_path: true,
                    source_fd: true,
                    ..vol_mount(&outside, "", "/mnt-rw", false)
                },
            ),
            &[],
        )
        .unwrap_err()
        .to_string();
    assert!(e.contains("source_fd count mismatch"), "{e}");

    let open_hp = |p: &Path| {
        rustix::fs::openat2(
            rustix::fs::CWD,
            p,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
            rustix::fs::ResolveFlags::NO_MAGICLINKS,
        )
        .unwrap()
    };
    let fd_rw = open_hp(&outside);
    let fd_ro = open_hp(&outside);
    let fd_sym = open_hp(&sym_link);
    let script = "\
        cat /mnt-rw/outside.txt; \
        echo ctr-wrote > /mnt-rw/ctr.txt; \
        cat /mnt-ro/outside.txt; \
        (echo bad > /mnt-ro/nope 2>/dev/null && echo RO_WRITABLE || echo ro-enforced); \
        cat /mnt-sym/sym.txt; \
        echo done";
    let cid = s.run_sh_with_fds(
        &mut c,
        &pod,
        "hp-ok",
        script,
        &[fd_rw.as_fd(), fd_ro.as_fd(), fd_sym.as_fd()],
        |sp| {
            sp.rootfs = root.to_string_lossy().into_owned();
            sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
            sp.mounts = vec![
                rustkube_rt::api::MountSpec {
                    host_path: true,
                    source_fd: true,
                    ..vol_mount(&outside, "", "/mnt-rw", false)
                },
                rustkube_rt::api::MountSpec {
                    host_path: true,
                    source_fd: true,
                    ..vol_mount(&outside, "", "/mnt-ro", true)
                },
                rustkube_rt::api::MountSpec {
                    host_path: true,
                    source_fd: true,
                    ..vol_mount(&real_target, "", "/mnt-sym", true)
                },
            ];
        },
    );
    drop((fd_rw, fd_ro, fd_sym));
    let exit = exit_of(&wait_exit(&mut ev, cid, Duration::from_secs(10)));
    let text = std::fs::read_to_string(c.container_status(cid).unwrap().log_path).unwrap();
    assert_eq!(exit.code, 0, "log:\n{text}");
    assert!(text.contains("from-outside"), "{text}");
    assert!(
        text.contains("ro-enforced") && !text.contains("RO_WRITABLE"),
        "{text}"
    );
    assert!(text.contains("from-symlink"), "{text}");
    assert_eq!(
        std::fs::read_to_string(outside.join("ctr.txt")).unwrap(),
        "ctr-wrote\n"
    );
    assert_eq!(
        std::fs::read_to_string("/proc/self/mountinfo").unwrap(),
        mountinfo_after_sandbox,
        "host mountinfo must be unchanged during/after hostPath container run"
    );

    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    assert_eq!(
        std::fs::read_to_string("/proc/self/mountinfo").unwrap(),
        mountinfo_with_root,
        "host mountinfo must match pre-sandbox snapshot before dropping rootfs fixture"
    );
    drop(root);

    // Host mountinfo must be unchanged across pod start and stop (identical fixture lifetime)!
    let mountinfo_after = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert_eq!(
        mountinfo_after, mountinfo_before_root,
        "host mountinfo must be unchanged across hostPath pod start and stop"
    );
    common::remove_tree_unless_mounted(&scratch).unwrap();
    println!("RK e2e host_path_passed_fd_confinement_symlink_and_mountinfo ok");
}

/// B3-coverage (privileged, real container launch): reproduces the Sonobuoy
/// `systemd-logs` mount layout (passed-fd `hostPath` at `/node` outside
/// `--volume-root` alongside an in-root `emptyDir` at `/tmp/sonobuoy/results`)
/// with an injected bind/attach failure (`/node` is a regular file in rootfs):
/// * `start_container` fails closed during launcher mount attach before the
///   payload can execute (launcher rollback journals `Exited` with
///   `START_FAILED_EXIT`, the sentinel file `PAYLOAD_RAN` is never created in
///   the writable results volume, zero `rustkube-launch` processes remain, and
///   host `/proc/self/mountinfo` is untouched);
/// * control: once `/node` is a directory, the exact same `systemd-logs`
///   passed-fd + in-root launch succeeds and exits 0 with host `mountinfo`
///   identical after sandbox teardown.
#[allow(clippy::too_many_lines)]
fn systemd_logs_passed_fd_attach_failure_aborts_before_payload() {
    use std::os::fd::AsFd as _;

    let scratch = std::fs::canonicalize(common::private_tempdir("syslog-attach")).unwrap();
    let vroot = scratch.join("pods");
    let results = vroot.join("p-syslog/volumes/kubernetes.io~empty-dir/results");
    let host_root = scratch.join("host-root");
    for d in [&results, &host_root.join("var/log/journal")] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(host_root.join("var/log/journal/host.log"), b"syslog-ok\n").unwrap();

    let vr = vroot.to_string_lossy().into_owned();
    let mut s = stack("syslog-attach", &["--volume-root", &vr]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let mountinfo_before_root = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let root = make_rootfs(&s.dir);
    std::fs::create_dir_all(root.join("tmp/sonobuoy/results")).unwrap();
    // Inject attach failure: `/node` is a regular file while the passed-fd
    // `hostPath` source is a directory.
    std::fs::write(root.join("node"), b"file-not-dir").unwrap();

    let mountinfo_with_root = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let pod = Stack::sandbox(&mut c, "p-syslog", "syslog-host");
    let mountinfo_after_sandbox = std::fs::read_to_string("/proc/self/mountinfo").unwrap();

    let open_hp = |p: &Path| {
        rustix::fs::openat2(
            rustix::fs::CWD,
            p,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
            rustix::fs::ResolveFlags::NO_MAGICLINKS,
        )
        .unwrap()
    };
    let all = rustkube_rt::launch::PRIVILEGED_CAPS;
    let mounts = vec![
        rustkube_rt::api::MountSpec {
            host_path: true,
            source_fd: true,
            ..vol_mount(&host_root, "", "/node", false)
        },
        vol_mount(&results, "", "/tmp/sonobuoy/results", false),
    ];

    // 1. Injected attach failure: create succeeds, start MUST fail closed
    //    before the payload executes.
    let fail_id = ContainerId::new("syslog-fail").unwrap();
    let fd_fail = open_hp(&host_root);
    c.create_container_with_fds(
        rustkube_rt::api::ContainerSpec {
            id: Some(fail_id),
            pod_uid: Some(pod.clone()),
            name: "syslog-fail".into(),
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo RAN > /tmp/sonobuoy/results/PAYLOAD_RAN; exit 0".into(),
            ],
            rootfs: root.to_string_lossy().into_owned(),
            env: vec!["PATH=/usr/sbin:/usr/bin:/sbin:/bin".into()],
            privileged: true,
            capabilities: all,
            mounts: mounts.clone(),
            ..rustkube_rt::api::ContainerSpec::default()
        },
        &[fd_fail.as_fd()],
    )
    .unwrap();
    drop(fd_fail);
    let err = c.start_container(fail_id).unwrap_err();
    println!("RK e2e systemd-logs attach failure aborted cleanly: {err}");
    // Launcher rollback journals `ContainerExited` with `START_FAILED_EXIT` (128).
    let st = c.container_status(fail_id).unwrap();
    assert_eq!(st.state, ContainerState::Exited);
    assert_eq!(
        st.exit.map(|e| (e.code, e.reason, e.via)),
        Some((
            rustkube_rt::supervise::START_FAILED_EXIT,
            ExitReason::Error,
            ExitVia::Synthesized,
        ))
    );
    assert!(
        !results.join("PAYLOAD_RAN").exists(),
        "payload must NEVER run when bind/attach fails"
    );
    assert_eq!(count_comm("rustkube-launch"), 0);
    assert_eq!(
        std::fs::read_to_string("/proc/self/mountinfo").unwrap(),
        mountinfo_after_sandbox,
        "host mountinfo must be unchanged after failed attach"
    );
    c.remove_container(fail_id).unwrap();

    // 2. Control: replace `/node` with a directory and verify the same
    //    `systemd-logs` passed-fd + in-root launch runs to exit 0.
    std::fs::remove_file(root.join("node")).unwrap();
    std::fs::create_dir(root.join("node")).unwrap();
    let fd_ok = open_hp(&host_root);
    let ok_id = s.run_sh_with_fds(
        &mut c,
        &pod,
        "syslog-ok",
        "cat /node/var/log/journal/host.log > /tmp/sonobuoy/results/ok.txt && echo done",
        &[fd_ok.as_fd()],
        |sp| {
            sp.rootfs = root.to_string_lossy().into_owned();
            sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
            sp.privileged = true;
            sp.capabilities = all;
            sp.mounts = mounts;
        },
    );
    drop(fd_ok);
    let exit = exit_of(&wait_exit(&mut ev, ok_id, Duration::from_secs(10)));
    assert_eq!(exit.code, 0);
    assert_eq!(
        std::fs::read_to_string(results.join("ok.txt")).unwrap(),
        "syslog-ok\n"
    );

    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    assert_eq!(
        std::fs::read_to_string("/proc/self/mountinfo").unwrap(),
        mountinfo_with_root,
        "host mountinfo must match pre-sandbox snapshot before dropping rootfs fixture"
    );
    drop(root);
    assert_eq!(
        std::fs::read_to_string("/proc/self/mountinfo").unwrap(),
        mountinfo_before_root,
        "host mountinfo must be unchanged across systemd-logs pod lifecycle"
    );
    common::remove_tree_unless_mounted(&scratch).unwrap();
    println!("RK e2e systemd_logs_passed_fd_attach_failure_aborts_before_payload ok");
}

fn is_mount_point(p: &Path) -> bool {
    let canon = std::fs::canonicalize(p).unwrap();
    let mi = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    common::mounts_beneath(&mi, &canon).contains(&canon)
}

/// P0-1 (privileged, real mounts): the [`MountGuard`] binds host trees
/// read-only and detaches them when a test case panics; teardown refuses to
/// `remove_dir_all` a tree that still has a mount beneath it — both the
/// helper and a real [`Stack`]'s `Drop` — and the data under the mount
/// survives.
fn teardown_mount_guards() {
    let dir = common::private_tempdir("guard");
    // (a) Read-only bind, detached by the guard while unwinding. P1-4 (R4):
    // the bind source is a private fixture inside the `0700` scratch dir (no
    // host tree is ever touched), and the bind + tracking + `EROFS` checks run
    // OUTSIDE `catch_unwind`, so a failure there is a real failure; only the
    // already-verified guard moves into the intentional panic.
    let fixture = dir.join("fixture");
    std::fs::create_dir(&fixture).unwrap();
    std::fs::write(fixture.join("keep"), b"keep").unwrap();
    let target = dir.join("ro-bind");
    std::fs::create_dir(&target).unwrap();
    let mut g = MountGuard::new();
    g.bind_ro(&fixture, &target).unwrap();
    assert_eq!(g.tracked(), std::slice::from_ref(&target));
    assert!(is_mount_point(&target));
    assert_eq!(std::fs::read(target.join("keep")).unwrap(), b"keep");
    let e = std::fs::write(target.join(".rk-guard-probe"), b"x").unwrap_err();
    assert_eq!(e.raw_os_error(), Some(30), "EROFS through the bind: {e}");
    let unwound = std::panic::catch_unwind(move || {
        let _g = g;
        panic!("simulated assertion failure inside a test case");
    });
    assert!(unwound.is_err());
    assert!(
        !is_mount_point(&target),
        "guard detached the bind on unwind"
    );
    assert!(!fixture.join(".rk-guard-probe").exists());
    assert_eq!(std::fs::read(fixture.join("keep")).unwrap(), b"keep");

    // (b) The helper refuses while a mount remains beneath the tree.
    let tree = dir.join("stack");
    let sub = tree.join("rootfs/rwsub");
    std::fs::create_dir_all(&sub).unwrap();
    rustix::mount::mount(
        "tmpfs",
        &sub,
        "tmpfs",
        rustix::mount::MountFlags::empty(),
        c"size=1m",
    )
    .unwrap();
    std::fs::write(sub.join("sentinel"), b"keep").unwrap();
    let live = common::remove_tree_unless_mounted(&tree).unwrap_err();
    assert_eq!(live, [std::fs::canonicalize(&sub).unwrap()]);
    assert_eq!(std::fs::read(sub.join("sentinel")).unwrap(), b"keep");
    rustix::mount::unmount(&sub, rustix::mount::UnmountFlags::DETACH).unwrap();
    common::remove_tree_unless_mounted(&tree).unwrap();
    assert!(!tree.exists());

    // (c) A real `Stack`'s `Drop` refuses too (and fails the case loudly).
    let s = stack("guard", &[]);
    let sdir = s.dir.clone();
    let pinned = sdir.join("pinned");
    std::fs::create_dir(&pinned).unwrap();
    rustix::mount::mount(
        "tmpfs",
        &pinned,
        "tmpfs",
        rustix::mount::MountFlags::empty(),
        c"size=1m",
    )
    .unwrap();
    std::fs::write(pinned.join("sentinel"), b"keep").unwrap();
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(s)));
    assert!(refused.is_err(), "Stack::drop must refuse remove_dir_all");
    assert_eq!(std::fs::read(pinned.join("sentinel")).unwrap(), b"keep");
    rustix::mount::unmount(&pinned, rustix::mount::UnmountFlags::DETACH).unwrap();
    common::remove_tree_unless_mounted(&sdir).unwrap();
    common::remove_tree_unless_mounted(&dir).unwrap();
    println!("RK e2e teardown_mount_guards ok");
}

/// Sets a sysctl for the scope of a test case; restores the old value on drop.
struct Sysctl {
    path: &'static str,
    old: String,
}

impl Sysctl {
    fn set(path: &'static str, v: &str) -> Self {
        let old = std::fs::read_to_string(path).unwrap();
        std::fs::write(path, v).unwrap();
        Self { path, old }
    }
}

impl Drop for Sysctl {
    fn drop(&mut self) {
        drop(std::fs::write(self.path, self.old.trim()));
    }
}

/// P0 regression: `exec` must never run host code inside the container's mount
/// namespace. The container's `/etc/ld.so.preload` names a missing object, so each
/// program the dynamic loader starts *in that namespace* prints one error. Exec'ing
/// `/bin/true` must print it exactly once (for `/bin/true`); a helper that entered the
/// mount namespace before its own `execve` would add a second one. The session also
/// shares every namespace of the container and runs with its identity.
fn exec_mount_ns_confinement() {
    const POISON: &str = "/rk-poison-preload.so";
    let mut s = stack("execns", &[]);
    let mut c = s.client();
    let root = make_rootfs_with(&s.dir, "poisoned", Some(POISON));
    let pod = Stack::sandbox(&mut c, "p6", "execns");
    let id = s.run_sh(&mut c, &pod, "tgt", "while :; do sleep 0.2; done", |sp| {
        sp.rootfs = root.to_string_lossy().into_owned();
        sp.readonly_rootfs = true;
        sp.uid = 65534;
        sp.gid = 65534;
        sp.no_new_privs = true;
        sp.capabilities = 0;
        sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
    });
    let pid = c.container_status(id).unwrap().pid;
    // `fs.suid_dumpable = 1`: the kernel now resets the exec child's dumpable flag to 1
    // on its `setgid(65534)`/`setuid(65534)`; only the post-identity re-assert keeps it
    // at 0, and the exec fails if any checkpoint (incl. after `setuid`) sees `!= 0`.
    let _suid = Sysctl::set("/proc/sys/fs/suid_dumpable", "1");

    let mark = s.lines.mark();
    let mut x = c.exec(id, vec!["/bin/true".into()], false).unwrap();
    let err = read_all(x.stdio.remove(2));
    let out = read_all(x.stdio.remove(1));
    assert_eq!(x.wait(Duration::from_secs(5)), Some(0));
    let hits = err.matches(POISON).count();
    // The launcher forks the session itself (no helper `execve`): `PR_GET_DUMPABLE`
    // was 0 before `setns(pid)`, before `fork`, in the child after `fork`, after
    // `setns(mnt)`, after `setgid`, after `setuid` and right before `execve`; any other
    // value fails the exec instead of being reported.
    let line = s
        .lines
        .wait_from(mark, "rt exec line", Duration::from_secs(5), |l| {
            l.starts_with("RK rt exec ") && common::field(l, "id") == Some(id.as_str())
        });
    let verified = common::field(&line, "nondumpable_verified").unwrap_or("?");
    println!(
        "RK e2e exec_ns preload_hits={hits} nondumpable_verified={verified} stderr={err:?} stdout={out:?}"
    );
    assert_eq!(
        hits, 1,
        "exactly one loader run inside the container: {err:?}"
    );
    assert_eq!(verified, "1", "{line}");
    // A missing command fails the exec cleanly (error reported through the forked
    // child's `CLOEXEC` error pipe), leaving no session or launcher behind.
    let Err(e) = c.exec(id, vec!["/no/such/binary".into()], false) else {
        panic!("exec of a missing binary must fail");
    };
    println!("RK e2e exec_ns missing_binary err={e}");

    let script = "echo uid=$(id -u); grep -E '^(CapEff|NoNewPrivs)' /proc/self/status; \
                  for n in mnt net pid ipc uts cgroup; do echo ns $n $(readlink /proc/self/ns/$n); done; \
                  echo x > /dev/null && echo devnull-ok; \
                  touch /usr/.rk-exec-probe 2>/dev/null && echo usr-rw || echo usr-ro";
    let mut x = c
        .exec(
            id,
            vec!["/bin/sh".into(), "-c".into(), script.into()],
            false,
        )
        .unwrap();
    let out = read_all(x.stdio.remove(1));
    assert_eq!(x.wait(Duration::from_secs(5)), Some(0));
    drop(std::fs::remove_file("/usr/.rk-exec-probe"));
    println!("RK e2e exec_ns out:\n{out}");
    for want in [
        "uid=65534\n",
        "CapEff:\t0000000000000000\n",
        "NoNewPrivs:\t1\n",
        "devnull-ok\n",
        "usr-ro\n",
    ] {
        assert!(out.contains(want), "missing {want:?}");
    }
    for n in ["mnt", "net", "pid", "ipc", "uts", "cgroup"] {
        let host = std::fs::read_link(format!("/proc/{pid}/ns/{n}")).unwrap();
        let want = format!("ns {n} {}\n", host.display());
        assert!(
            out.contains(&want),
            "exec not in the container's {n} ns: {want:?}"
        );
    }
    assert_eq!(count_comm("rustkube-launch"), 0);
    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    drop(root);
    println!("RK e2e exec_ns ok");
}

/// A CRI log append failure (`ENOSPC` on a 16 KiB tmpfs) is persisted: the container
/// reports `log_incomplete` while running, after an rt restart, and after it exited
/// and rt restarted again.
fn log_incomplete_survives_restart() {
    let mut s = stack("logfail", &[]);
    let mut c = s.client();
    let pod = Stack::sandbox(&mut c, "p7", "logfail");
    let tiny = s.log_root.join("tiny");
    std::fs::create_dir_all(&tiny).unwrap();
    rustix::mount::mount(
        "tmpfs",
        &tiny,
        "tmpfs",
        rustix::mount::MountFlags::empty(),
        c"size=16k,mode=0750",
    )
    .unwrap();
    let log_path = tiny.join("flood.log").to_string_lossy().into_owned();
    let id = s.run_sh(
        &mut c,
        &pod,
        "flood",
        "i=0; while [ $i -lt 3000 ]; do echo flood-line-$i-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; i=$((i+1)); done; sleep 600",
        |sp| sp.log_path = log_path,
    );
    assert!(
        wait_until(Duration::from_secs(10), || {
            c.container_status(id).unwrap().log_incomplete
        }),
        "ENOSPC never surfaced"
    );
    s.kill_rt(&mut c);
    let mut c = s.client();
    let st = c.container_status(id).unwrap();
    assert_eq!(st.state, ContainerState::Running);
    assert!(st.log_incomplete, "running, after an rt restart");
    c.stop_container(id, 0).unwrap();
    s.kill_rt(&mut c);
    let mut c = s.client();
    let st = c.container_status(id).unwrap();
    assert_eq!(st.state, ContainerState::Exited);
    assert!(st.log_incomplete, "exited, after a second rt restart");
    c.remove_container(id).unwrap();
    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    let _ignored = rustix::mount::unmount(&tiny, rustix::mount::UnmountFlags::DETACH);
    println!("RK e2e log_incomplete ok");
}

/// EC1: kill -9 rt with live containers + crash-window exits.
fn ec1_crash_recovery() {
    let n: usize = std::env::var("RK_RT_E2E_CONTAINERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(24);
    let mut s = stack("ec1", &[]);
    let mut c = s.client();
    let pod = Stack::sandbox(&mut c, "p1", "ec1");
    let mut live = Vec::new();
    for k in 0..n {
        let id = format!("c{k:02}");
        live.push(s.run_sh(&mut c, &pod, &id, "i=0; while :; do echo \"$RK_ID tick $i\"; echo \"$RK_ID err $i\" >&2; i=$((i+1)); sleep 0.2; done", |sp| {
            sp.memory_max = 64 << 20;
            sp.pids_max = 32;
        }));
    }
    let mut window = Vec::new();
    for (k, code) in [11, 12, 13].into_iter().enumerate() {
        let id = format!("w{k}");
        let script = format!("while [ ! -e \"$RK_DIR/go\" ]; do sleep 0.02; done; exit {code}");
        window.push((s.run_sh(&mut c, &pod, &id, &script, |_| {}), code));
    }
    std::thread::sleep(Duration::from_millis(500));
    let rt_pid = Stack::rt_pid(&mut c);
    assert_eq!(count_comm("rustkube-launch"), 0, "no resident launchers");
    let (rss, pss) = report_mem("steady", &s, rt_pid);
    let head = c.snapshot().unwrap().2;
    let fds_before = fd_count(rt_pid);

    let t0 = Instant::now();
    let go = s.dir.join("go");
    // The trigger is created while no rt is alive: the exits land in the crash window.
    let (old, ready) = s.kill_rt_with(&mut c, || {
        std::fs::write(&go, "").unwrap();
        std::thread::sleep(Duration::from_millis(60));
    });
    let new_pid: i32 = common::field(&ready, "pid").unwrap().parse().unwrap();
    let recovery = s
        .lines
        .wait_from(0, "recovery_done gen=2", Duration::from_secs(5), |l| {
            l.starts_with("RK rt recovery_done gen=2")
        });
    println!(
        "RK e2e ec1 killed_rt={old} new_rt={new_pid} respawn_to_ready_ms={} {recovery}",
        t0.elapsed().as_millis()
    );
    let in_window: usize = common::field(&recovery, "crash_window_exits")
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        in_window >= 1,
        "at least one exit resolved by the recovering rt"
    );
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(head).unwrap();
    for (id, code) in &window {
        let e = exit_of(&wait_exit(&mut ev, *id, Duration::from_secs(10)));
        assert_eq!(e.code, *code, "{id}");
        assert_eq!(e.via, ExitVia::PidfdInfoExit, "{id} via");
    }
    let list = c.list_containers(None).unwrap();
    let running = list
        .iter()
        .filter(|s| s.state == ContainerState::Running)
        .count();
    assert_eq!(running, n, "all live containers recovered");
    assert_eq!(count_comm("rustkube-launch"), 0);
    // Pipes recovered: every live container keeps logging after the crash.
    let probe = c.container_status(live[0]).unwrap().log_path;
    let n0 = std::fs::read_to_string(&probe).unwrap().lines().count();
    assert!(wait_until(
        Duration::from_secs(5),
        || std::fs::read_to_string(&probe).unwrap().lines().count() > n0 + 4
    ));
    assert!(
        wait_until(Duration::from_secs(5), || fd_count(new_pid) <= fds_before),
        "rt fds {} > {fds_before}",
        fd_count(new_pid)
    );
    let (rss2, pss2) = report_mem("recovered", &s, new_pid);
    println!(
        "RK e2e ec1 ok containers={n} crash_window_exits={} combined_rss_mib={rss:.2}->{rss2:.2} combined_pss_mib={pss:.2}->{pss2:.2} rt_fds={} resident_launchers=0",
        window.len(),
        fd_count(new_pid)
    );
    c.stop_sandbox(&pod, 2000).unwrap();
    assert!(
        c.list_containers(None)
            .unwrap()
            .iter()
            .all(|s| s.state == ContainerState::Exited)
    );
}

fn collect(c: &mut Client, from: u64, to: u64) -> Vec<Event> {
    let mut v = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while v.last().is_none_or(|e: &Event| e.seq < to) && Instant::now() < deadline {
        if let Some(e) = c.next_event().unwrap() {
            v.push(e);
        }
    }
    assert!(v.first().is_none_or(|e| e.seq == from + 1));
    v
}

/// EC3: kubelet disconnect/reconnect + rt crash: exact journal replay.
fn ec3_journal_replay() {
    let mut s = stack("ec3", &[]);
    let mut c = s.client();
    let pod = Stack::sandbox(&mut c, "p4", "ec3");
    let mut kube = s.client();
    kube.subscribe(0).unwrap();
    for k in 0..5 {
        let id = s.run_sh(&mut c, &pod, &format!("a{k}"), &format!("exit {k}"), |_| {});
        let _ = id;
    }
    let seen = collect(&mut kube, 0, c.snapshot().unwrap().2);
    let last = seen.last().unwrap().seq;
    drop(kube); // kubelet disconnects
    for k in 0..5 {
        s.run_sh(
            &mut c,
            &pod,
            &format!("b{k}"),
            &format!("exit {}", 10 + k),
            |_| {},
        );
    }
    let a0 = ContainerId::new("a0").unwrap();
    c.remove_container(a0).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let head1 = c.snapshot().unwrap().2;
    // Reconnect: exactly (last, head1], in order.
    let mut kube = s.client();
    kube.subscribe(last).unwrap();
    let missed = collect(&mut kube, last, head1);
    let seqs: Vec<u64> = missed.iter().map(|e| e.seq).collect();
    assert_eq!(
        seqs,
        (last + 1..=head1).collect::<Vec<_>>(),
        "no drops, no dups, monotonic"
    );
    // rt crash: the journal (and seq) survive; the same window replays identically.
    s.kill_rt(&mut c);
    let mut again = s.client();
    again.subscribe(last).unwrap();
    let replayed = collect(&mut again, last, head1);
    assert_eq!(
        replayed.get(..missed.len()),
        Some(missed.as_slice()),
        "identical replay after rt crash"
    );
    // A full from-0 replay equals what the live subscriber + reconnect saw.
    let mut full = s.client();
    full.subscribe(0).unwrap();
    let all = collect(&mut full, 0, head1);
    let mut stitched = seen.clone();
    stitched.extend(missed.iter().cloned());
    assert_eq!(all.get(..stitched.len()), Some(stitched.as_slice()));
    println!(
        "RK e2e ec3 ok live_seen={} missed_while_disconnected={} replayed_after_rt_crash={} head={head1}",
        seen.len(),
        missed.len(),
        replayed.len()
    );
}

/// CRI rotation under load with real isolation.
fn cri_rotation() {
    let mut s = stack("rot", &["--max-log-size", "65536", "--max-log-files", "3"]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let pod = Stack::sandbox(&mut c, "p5", "rot");
    let id = s.run_sh(
        &mut c,
        &pod,
        "spam",
        "i=0; while [ $i -lt 20000 ]; do echo spam-$i; i=$((i+1)); done",
        |_| {},
    );
    wait_exit(&mut ev, id, Duration::from_secs(30));
    let live = PathBuf::from(c.container_status(id).unwrap().log_path);
    assert!(wait_until(Duration::from_secs(5), || {
        std::fs::read_to_string(&live).is_ok_and(|l| l.contains("spam-19999"))
    }));
    let mut files = rustkube_rt::crilog::rotated_files(&live).unwrap();
    assert_eq!(files.len(), 2, "{files:?}");
    files.push(live.clone());
    let mut nums = Vec::new();
    for f in &files {
        let m = std::fs::metadata(f).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o640);
        assert!(m.len() <= 65536);
        for l in std::fs::read(f)
            .unwrap()
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
        {
            let (_, full, msg) = parse_cri_line(l).unwrap();
            assert!(full);
            nums.push(
                std::str::from_utf8(msg)
                    .unwrap()
                    .trim_start_matches("spam-")
                    .parse::<u32>()
                    .unwrap(),
            );
        }
    }
    let first = nums[0];
    assert_eq!(nums, (first..20000).collect::<Vec<_>>());
    let dmode = std::fs::metadata(live.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dmode, 0o750);
    println!(
        "RK e2e rotation ok files={} retained_lines={} first_retained={first}",
        files.len(),
        nums.len()
    );
}

/// Recovery hygiene (R3): a `pod-<uid>` cgroup without a journal sandbox (a crash in
/// `RemoveSandbox` after the sandbox dir went, before the pod cgroup did) is
/// `cgroup.kill`ed and removed by the next rt generation, and an adopted container
/// whose leaf is a pre-R2 `<pod>/<id>` directory is supervised, stopped and cleaned
/// up through that legacy leaf.
fn orphan_pod_cgroup_and_legacy_leaf() {
    let mut s = stack("orphan", &[]);
    let mut c = s.client();
    let pod = Stack::sandbox(&mut c, "p7", "orphan");
    let id = s.run_sh(
        &mut c,
        &pod,
        "legacy",
        "while :; do sleep 0.2; done",
        |_| {},
    );
    let cg = s.cgroup.clone().unwrap();
    let cur = leaf(&s, "p7", "legacy");
    let old = cg.join("pod-p7").join("legacy");
    let ghost = cg.join("pod-ghost");
    let mut stray = std::process::Command::new("/bin/sleep")
        .arg("60")
        .spawn()
        .unwrap();
    let stray_pid = stray.id();
    let (_, ready) = s.kill_rt_with(&mut c, || {
        // Orphan pod cgroup with a populated leaf; the live container's leaf renamed
        // to its pre-R2 name.
        std::fs::create_dir_all(ghost.join("ctr-x")).unwrap();
        std::fs::write(ghost.join("ctr-x/cgroup.procs"), stray_pid.to_string()).unwrap();
        // cgroup v2 refuses `rename`: build the pre-R2 leaf by migrating every
        // process into `<pod>/<id>` and removing `ctr-<id>`.
        std::fs::create_dir(&old).unwrap();
        let moved = wait_until(Duration::from_secs(5), || {
            let procs = std::fs::read_to_string(cur.join("cgroup.procs")).unwrap_or_default();
            for p in procs.split_whitespace() {
                drop(std::fs::write(old.join("cgroup.procs"), p));
            }
            std::fs::remove_dir(&cur).is_ok()
        });
        assert!(moved, "container migrated to its pre-R2 leaf");
    });
    let next_gen = common::field(&ready, "gen").unwrap().to_owned();
    let recovery = s
        .lines
        .wait_from(0, "recovery_done", Duration::from_secs(5), |l| {
            l.starts_with("RK rt recovery_done")
                && common::field(l, "gen") == Some(next_gen.as_str())
        });
    println!("RK e2e orphan {recovery}");
    assert_eq!(common::field(&recovery, "orphan_pod_cgroups"), Some("1"));
    assert_eq!(common::field(&recovery, "adopted"), Some("1"));
    s.lines
        .wait_from(0, "legacy_leaf", Duration::from_secs(5), |l| {
            l.starts_with("RK rt legacy_leaf") && common::field(l, "id") == Some("legacy")
        });
    // The stray process was killed with its orphan pod cgroup, which is then removed
    // (directly or by the `Busy` retry).
    let status = stray.wait().unwrap();
    assert!(!status.success(), "stray killed: {status:?}");
    assert!(
        wait_until(Duration::from_secs(5), || !ghost.exists()),
        "orphan pod cgroup removed"
    );
    assert!(
        cg.join("pod-p7").exists(),
        "a journaled pod's cgroup is kept"
    );
    // The adopted container runs in (and is torn down through) its legacy leaf.
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    c.stop_container(id, 0).unwrap();
    let e = exit_of(&wait_exit(&mut ev, id, Duration::from_secs(10)));
    assert_eq!(e.code, 137, "grace-0 stop kills via the legacy leaf");
    c.remove_container(id).unwrap();
    assert!(
        wait_until(Duration::from_secs(5), || !old.exists() && !cur.exists()),
        "legacy leaf removed"
    );
    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    println!("RK e2e orphan ok ghost_removed=1 legacy_leaf_removed=1");
}

/// In-place resize against a real cgroup v2 leaf: `memory.max` / `cpu.max` of the
/// running container are rewritten, the process is the same one afterwards, a limit
/// below the current usage is refused without touching anything, and sibling leaves
/// are never written.
fn resize_in_place() {
    let mut s = stack("resize", &[]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let pod = Stack::sandbox(&mut c, "p9", "resize-host");
    let script = "trap 'exit 0' TERM; sleep 60 & wait";
    let a = s.run_sh(&mut c, &pod, "a", script, |sp| sp.memory_max = 64 << 20);
    let b = s.run_sh(&mut c, &pod, "b", script, |sp| sp.memory_max = 32 << 20);
    let read = |id: &str, f: &str| {
        std::fs::read_to_string(leaf(&s, "p9", id).join(f))
            .unwrap()
            .trim()
            .to_owned()
    };
    assert_eq!(read("a", "memory.max"), (64u64 << 20).to_string());
    let pid = c.container_status(a).unwrap().pid;
    let pids_max = read("a", "pids.max");
    let has_cpu = leaf(&s, "p9", "a").join("cpu.max").exists();

    let quota = if has_cpu { 20_000 } else { 0 };
    c.update_container_resources(a, 128 << 20, quota, 100_000, 0)
        .unwrap();
    assert_eq!(read("a", "memory.max"), (128u64 << 20).to_string());
    if has_cpu {
        assert_eq!(read("a", "cpu.max"), "20000 100000");
    } else {
        println!("RK e2e resize_in_place cpu=skipped (cpu controller not delegated)");
        let e = c
            .update_container_resources(a, 128 << 20, 20_000, 100_000, 0)
            .unwrap_err();
        assert!(e.to_string().contains("cpu controller"), "{e}");
    }
    // Same process, still running, nothing else in the leaf or its sibling changed.
    let st = c.container_status(a).unwrap();
    assert_eq!((st.state, st.pid), (ContainerState::Running, pid));
    assert_eq!(read("a", "pids.max"), pids_max);
    assert_eq!(read("b", "memory.max"), (32u64 << 20).to_string());

    // Below current usage: refused, nothing written, container untouched.
    let e = c.update_container_resources(a, 4096, 0, 0, 0).unwrap_err();
    assert!(e.to_string().contains("below current usage"), "{e}");
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{e}");
    assert_eq!(read("a", "memory.max"), (128u64 << 20).to_string());
    assert_eq!(c.container_status(a).unwrap().pid, pid);

    // Unlimited again.
    c.update_container_resources(a, 0, 0, 0, 0).unwrap();
    assert_eq!(read("a", "memory.max"), "max");
    if has_cpu {
        assert_eq!(read("a", "cpu.max"), "max 100000");
    }
    for id in [a, b] {
        c.stop_container(id, 2000).unwrap();
        wait_exit(&mut ev, id, Duration::from_secs(10));
    }
    // An exited container is never resized.
    let e = c
        .update_container_resources(a, 1 << 30, 0, 0, 0)
        .unwrap_err();
    assert!(e.to_string().contains("container is not running"), "{e}");
    println!("RK e2e resize_in_place ok");
}

/// Runs `script` via `exec` in container `id` and returns its trimmed stdout
/// (exit code must be 0).
fn exec_out(c: &mut Client, id: ContainerId, script: &str) -> String {
    let mut x = c
        .exec(
            id,
            vec!["/bin/sh".into(), "-c".into(), script.into()],
            false,
        )
        .unwrap();
    let err = read_all(x.stdio.remove(2));
    let out = read_all(x.stdio.remove(1));
    assert_eq!(x.wait(Duration::from_secs(5)), Some(0), "{script}: {err}");
    out.trim().to_owned()
}

/// Conformance `Pod InPlace Resize Container` (upstream e2e reads
/// `mount -t cgroup2`, then `head -n 1 /sys/fs/cgroup/{cpu.max,cpu.weight,memory.max}`
/// from **inside** the container): a rootfs container sees exactly its own
/// leaf, read-only, at `/sys/fs/cgroup` (cgroup namespace root `0::/`), and an
/// in-place resize — adding, changing and removing CPU / memory limits and
/// raising the BestEffort `cpu.weight` floor — is visible there live, through
/// `exec`, with the same process. The payload can never write its own limits.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn cgroup2_view_and_live_resize() {
    let mut s = stack("cgview", &[]);
    let mut c = s.client();
    let root = make_rootfs(&s.dir);
    let pod = Stack::sandbox(&mut c, "p10", "cgview-host");
    let id = s.run_sh(&mut c, &pod, "a", "while :; do sleep 0.2; done", |sp| {
        sp.rootfs = root.to_string_lossy().into_owned();
        sp.memory_max = 64 << 20;
        // No CPU request (`cpu_shares == 0`): best-effort `MinShares` floor,
        // never requires `+cpu`.
        sp.cpu_shares = 0;
        sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
    });
    let a = leaf(&s, "p10", "a");
    let has_cpu = a.join("cpu.max").exists();
    let pid = c.container_status(id).unwrap().pid;

    let mi = exec_out(&mut c, id, "grep ' /sys/fs/cgroup ' /proc/self/mountinfo");
    println!("RK e2e cgview mountinfo={mi:?}");
    assert!(mi.contains(" - cgroup2 "), "{mi}");
    let opts = mi.split_whitespace().nth(5).unwrap_or_default();
    for want in ["ro", "nosuid", "nodev", "noexec"] {
        assert!(opts.split(',').any(|o| o == want), "{want} missing: {mi}");
    }
    assert_eq!(exec_out(&mut c, id, "cat /proc/self/cgroup"), "0::/");
    assert_eq!(
        exec_out(&mut c, id, "head -n 1 /sys/fs/cgroup/memory.max"),
        (64u64 << 20).to_string()
    );
    // The view is the leaf itself: our pid is listed, no sibling or parent leaks.
    let procs = exec_out(&mut c, id, "cat /sys/fs/cgroup/cgroup.procs");
    assert!(procs.lines().any(|l| l == "1"), "{procs}");
    let escape = exec_out(
        &mut c,
        id,
        "echo max > /sys/fs/cgroup/memory.max 2>/dev/null && echo rw || echo ro; \
         mkdir /sys/fs/cgroup/x 2>/dev/null && echo mk || echo nomk",
    );
    assert_eq!(escape, "ro\nnomk");
    assert_eq!(
        std::fs::read_to_string(a.join("memory.max"))
            .unwrap()
            .trim(),
        (64u64 << 20).to_string()
    );

    if has_cpu {
        assert_eq!(
            exec_out(&mut c, id, "head -n 1 /sys/fs/cgroup/cpu.max"),
            "max 100000"
        );
        assert_eq!(
            exec_out(&mut c, id, "head -n 1 /sys/fs/cgroup/cpu.weight"),
            "1"
        );
        let weight = |c: &mut Client| exec_out(c, id, "head -n 1 /sys/fs/cgroup/cpu.weight");
        // Add a CPU request + limit (c1 of the 6-container case: 25m / 35m):
        // 25 shares -> cpu.weight 6 exactly (upstream conversion).
        c.update_container_resources(id, 64 << 20, 3500, 100_000, 25)
            .unwrap();
        assert_eq!(
            exec_out(&mut c, id, "head -n 1 /sys/fs/cgroup/cpu.max"),
            "3500 100000"
        );
        assert_eq!(weight(&mut c), "6");
        // Equivalent resize (5m -> quota floor 1000; explicit 1m/2m -> 2
        // shares -> weight 1), then remove the limit.
        c.update_container_resources(id, 64 << 20, 1000, 100_000, 2)
            .unwrap();
        assert_eq!(
            exec_out(&mut c, id, "head -n 1 /sys/fs/cgroup/cpu.max"),
            "1000 100000"
        );
        assert_eq!(weight(&mut c), "1");
        c.update_container_resources(id, 64 << 20, 0, 0, 25)
            .unwrap();
        assert_eq!(
            exec_out(&mut c, id, "head -n 1 /sys/fs/cgroup/cpu.max"),
            "max 100000"
        );
        assert_eq!(weight(&mut c), "6");
        // Request removed again: back to the floor.
        c.update_container_resources(id, 64 << 20, 0, 0, 0).unwrap();
        assert_eq!(weight(&mut c), "1");
    } else {
        println!("RK e2e cgview cpu=skipped (cpu controller not delegated)");
        // No CPU request is a no-op without `+cpu`; ANY explicit request —
        // including `2` from `1m`/`2m` — fails closed, nothing written.
        c.update_container_resources(id, 64 << 20, 0, 0, 0).unwrap();
        for explicit in [2, 1024] {
            let e = c
                .update_container_resources(id, 96 << 20, 0, 0, explicit)
                .unwrap_err();
            assert!(e.to_string().contains("cpu controller"), "{e}");
            assert_eq!(
                exec_out(&mut c, id, "head -n 1 /sys/fs/cgroup/memory.max"),
                (64u64 << 20).to_string()
            );
        }
        // ... and at launch.
        let cid = ContainerId::new("a2").unwrap();
        c.create_container(rustkube_rt::api::ContainerSpec {
            id: Some(cid),
            pod_uid: Some(pod.clone()),
            name: "a2".into(),
            argv: vec!["/bin/true".into()],
            rootfs: root.to_string_lossy().into_owned(),
            cpu_shares: 2,
            ..rustkube_rt::api::ContainerSpec::default()
        })
        .map_or_else(
            |e| assert!(e.to_string().contains("cpu controller"), "{e}"),
            |()| {
                let e = c.start_container(cid).unwrap_err();
                assert!(e.to_string().contains("cpu controller"), "{e}");
            },
        );
    }
    // Add / remove a memory limit.
    c.update_container_resources(id, 128 << 20, 0, 0, 0)
        .unwrap();
    assert_eq!(
        exec_out(&mut c, id, "head -n 1 /sys/fs/cgroup/memory.max"),
        (128u64 << 20).to_string()
    );
    c.update_container_resources(id, 0, 0, 0, 0).unwrap();
    assert_eq!(
        exec_out(&mut c, id, "head -n 1 /sys/fs/cgroup/memory.max"),
        "max"
    );
    assert_eq!(c.container_status(id).unwrap().pid, pid);

    // Read-only rootfs: the cgroup2 view stays read-only and present.
    let ro = s.run_sh(&mut c, &pod, "b", "while :; do sleep 0.2; done", |sp| {
        sp.rootfs = root.to_string_lossy().into_owned();
        sp.readonly_rootfs = true;
        sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
    });
    assert_eq!(
        exec_out(&mut c, ro, "head -n 1 /sys/fs/cgroup/memory.max"),
        "max"
    );
    assert_eq!(exec_out(&mut c, ro, "cat /proc/self/cgroup"), "0::/");

    assert_eq!(count_comm("rustkube-launch"), 0);
    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    drop(root);
    println!("RK e2e cgroup2_view_and_live_resize ok");
}

/// What a container engine or a kubelet in a privileged container does (as the
/// `docker:dind` entrypoint): `/sys` and its cgroup are writable, it moves
/// itself into a sub-cgroup and hands controllers down, `cpuset` and `io`
/// included, and pins the CPUs of what it runs. `exec` still works
/// (the kernel refuses new processes in the divided leaf itself), the view
/// still begins at the container's own leaf, and removing the pod leaves none
/// of the cgroups behind.
fn privileged_divides_its_cgroup() {
    let mut s = stack("cgdiv", &[]);
    let mut c = s.client();
    let root = make_rootfs(&s.dir);
    // As the server does for `--rt-cgroup-parent` before it starts the runtime.
    rustkube_rt::cgroup::delegate_optional(
        &rustkube_rt::cgroup::CgroupFs,
        s.cgroup.as_ref().unwrap(),
    );
    let pod = Stack::sandbox(&mut c, "p10d", "cgdiv-host");
    let script = "cd /sys/fs/cgroup; mkdir init; mkdir -p work/deep/deeper; \
         sleep 1000 & echo $! > work/deep/cgroup.procs; \
         for p in $(cat cgroup.procs); do echo $p > init/cgroup.procs; done 2>/dev/null; \
         echo '+memory +cpuset +io' > cgroup.subtree_control && test -e work/io.max && \
         echo 0 > work/cpuset.cpus && echo divided; \
         while :; do sleep 0.2; done";
    let id = s.run_sh(&mut c, &pod, "a", script, |sp| {
        sp.rootfs = root.to_string_lossy().into_owned();
        sp.memory_max = 64 << 20;
        sp.privileged = true;
        sp.capabilities = rustkube_rt::launch::PRIVILEGED_CAPS;
        sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
    });
    Stack::wait_log(&mut c, id, "divided");

    assert_eq!(exec_out(&mut c, id, "cat /proc/self/cgroup"), "0::/init");
    for at in ["/sys", "/sys/fs/cgroup"] {
        let mi = exec_out(&mut c, id, &format!("grep ' {at} ' /proc/self/mountinfo"));
        let opts = mi.split_whitespace().nth(5).unwrap_or_default();
        for want in ["rw", "nosuid", "nodev", "noexec"] {
            assert!(opts.split(',').any(|o| o == want), "{want} missing: {mi}");
        }
    }
    let a = leaf(&s, "p10d", "a");
    assert!(a.join("work/deep/deeper").is_dir(), "made in its own leaf");
    let cpus = std::fs::read_to_string(a.join("work/cpuset.cpus.effective")).unwrap();
    assert_eq!(cpus.trim(), "0", "pinned to CPU 0");
    assert_eq!(
        exec_out(&mut c, id, "head -n 1 /sys/fs/cgroup/memory.max"),
        (64u64 << 20).to_string()
    );

    c.stop_sandbox(&pod, 0).unwrap();
    c.remove_sandbox(&pod).unwrap();
    let pod_dir = a.parent().unwrap();
    assert!(
        wait_until(Duration::from_secs(15), || !pod_dir.exists()),
        "{} is left behind",
        pod_dir.display()
    );
    drop(root);
    println!("RK e2e privileged_divides_its_cgroup ok");
}

/// Finding 20: ephemeral-container `pid_target` joins the target container's
/// live PID namespace, and fails clearly when the target is exited or stops
/// between create and start.
fn ephemeral_target_pid_namespace() {
    let mut s = stack("pidtarget", &[]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let root = make_rootfs(&s.dir);
    let pod = Stack::sandbox(&mut c, "pt1", "pidtarget-host");

    let target = s.run_sh(
        &mut c,
        &pod,
        "target",
        "trap 'exit 0' TERM; sleep 91827 & wait",
        |sp| {
            sp.rootfs = root.to_string_lossy().into_owned();
            sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
        },
    );

    let probe = "echo SELF_PID=$$; \
        for p in /proc/[0-9]*/cmdline; do tr '\\0' ' ' < \"$p\" 2>/dev/null; echo; done | \
        grep -q 91827 && echo TARGET_SEEN || echo TARGET_MISSING; exit 0";
    let dbg_id = s.run_sh(&mut c, &pod, "debugger", probe, |sp| {
        sp.rootfs = root.to_string_lossy().into_owned();
        sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
        sp.pid_target = Some(target);
    });
    let ex = wait_exit(&mut ev, dbg_id, Duration::from_secs(15));
    assert_eq!(exit_of(&ex).code, 0, "debugger exited {ex:?}");
    let dbg_log = c.container_status(dbg_id).unwrap().log_path;
    assert!(
        wait_until(Duration::from_secs(5), || {
            std::fs::read_to_string(&dbg_log)
                .is_ok_and(|t| t.contains("TARGET_SEEN") || t.contains("TARGET_MISSING"))
        }),
        "timed out waiting for debugger log at {dbg_log:?}"
    );
    let log = std::fs::read_to_string(&dbg_log).unwrap();
    assert!(
        log.contains("TARGET_SEEN"),
        "debugger did not join target PID namespace: {log}"
    );
    assert!(
        log.contains("SELF_PID=") && !log.contains("SELF_PID=1\n") && !log.contains("SELF_PID=1 "),
        "debugger ran as PID 1 in its own PID namespace instead of target's: {log}"
    );

    // Target exits between create_container and start_container -> start must fail clearly.
    let race = ContainerId::new("race").unwrap();
    c.create_container(rustkube_rt::api::ContainerSpec {
        id: Some(race),
        pod_uid: Some(pod.clone()),
        name: "race".into(),
        argv: vec!["/bin/sh".into(), "-c".into(), "true".into()],
        rootfs: root.to_string_lossy().into_owned(),
        env: vec!["PATH=/usr/sbin:/usr/bin:/sbin:/bin".into()],
        pid_target: Some(target),
        ..rustkube_rt::api::ContainerSpec::default()
    })
    .unwrap();
    c.stop_container(target, 2000).unwrap();
    wait_exit(&mut ev, target, Duration::from_secs(10));
    let start_err = c.start_container(race).unwrap_err().to_string();
    assert!(
        start_err.contains("not running") || start_err.contains("pid_target"),
        "unexpected start_container error for exited pid_target: {start_err}"
    );

    // Creating a container targeting an already-exited container fails clearly.
    let dead = ContainerId::new("dead").unwrap();
    let create_err = c
        .create_container(rustkube_rt::api::ContainerSpec {
            id: Some(dead),
            pod_uid: Some(pod),
            name: "dead".into(),
            argv: vec!["/bin/sh".into(), "-c".into(), "true".into()],
            rootfs: root.to_string_lossy().into_owned(),
            env: vec!["PATH=/usr/sbin:/usr/bin:/sbin:/bin".into()],
            pid_target: Some(target),
            ..rustkube_rt::api::ContainerSpec::default()
        })
        .unwrap_err()
        .to_string();
    assert!(
        create_err.contains("not running") || create_err.contains("pid_target"),
        "unexpected create_container error for exited pid_target: {create_err}"
    );
    println!("RK e2e ephemeral_target_pid_namespace ok");
}

/// Highest `<tag><n>` counter in `log` (CRI-prefixed lines).
fn max_count(log: &str, tag: &str) -> u64 {
    log.lines()
        .filter_map(|l| l.rsplit_once(tag).and_then(|(_, n)| n.trim().parse().ok()))
        .max()
        .unwrap_or(0)
}

/// Highest `SCAN <n>` heartbeat the target watcher wrote to `log`: the
/// number of VALID scans (every visible `/proc` entry actually read).
fn max_scan(log: &str) -> u64 {
    max_count(log, "SCAN ")
}

/// Exact `<tag>` result (`ok` / `errno:N`) of a seccomp probe line in `log`.
fn probe_value<'a>(log: &'a str, tag: &str) -> Option<&'a str> {
    log.lines()
        .find_map(|l| l.rsplit_once(tag).map(|(_, v)| v.trim()))
}

/// Valid watcher scans that must observe the live debugger BEFORE it may
/// exit (the debugger blocks on `/rwsub/watch-seen` until then).
const REQUIRED_PRE_EXIT_SCANS: u64 = 3;

/// Shell probe proving which seccomp decision the kernel applied to the
/// container itself: `unshare(0)` (always permitted to an unprivileged task,
/// denied by `RuntimeDefault`), `clone3(NULL, 0)` (`EINVAL` unconfined vs
/// `ENOSYS` under `RuntimeDefault` without `CAP_SYS_ADMIN`), `clone(CLONE_NEWUSER|CLONE_THREAD)`
/// (`EINVAL` unconfined — never forks — vs `EPERM` under `RuntimeDefault`),
/// and on `x86_64` the `unshare(0)` call through the x32 ABI
/// (`__X32_SYSCALL_BIT | nr`), all as RAW `syscall(2)`s (perl, else python3
/// `ctypes`) reporting the kernel's ACTUAL errno.
fn seccomp_probe_script() -> String {
    #[cfg(target_arch = "x86_64")]
    let (unshare_nr, clone_nr, clone3_nr, x32) =
        (272u64, 56u64, 435u64, Some(0x4000_0000u64 | 272));
    #[cfg(target_arch = "aarch64")]
    let (unshare_nr, clone_nr, clone3_nr, x32) = (97u64, 220u64, 435u64, None::<u64>);
    // CLONE_NEWUSER (0x1000_0000) | CLONE_THREAD (0x0001_0000): kernel always
    // rejects with EINVAL unconfined (never forks), while RuntimeDefault
    // seccomp rejects immediately with EPERM.
    const CLONE_NS_PROBE_FLAGS: u64 = 0x1001_0000;
    let x32 = x32.map_or_else(|| "none".to_owned(), |v| v.to_string());
    format!(
        "if command -v perl >/dev/null 2>&1; then \
           perl -e 'for my $c (\
             [\"UNSHARE0\", $ARGV[0], 0, 0], \
             [\"X32\", $ARGV[1], 0, 0], \
             [\"CLONE3\", $ARGV[2], 0, 0], \
             [\"CLONE_NS\", $ARGV[3], {CLONE_NS_PROBE_FLAGS}, 0]) {{ \
             next if $c->[1] eq \"none\"; my $r = syscall($c->[1] + 0, $c->[2] + 0, $c->[3] + 0, 0, 0, 0); \
             print $c->[0], \"=\", ($r == 0 ? \"ok\" : \"errno:\" . ($! + 0)), \"\\n\"; }}' \
             {unshare_nr} {x32} {clone3_nr} {clone_nr}; \
         elif command -v python3 >/dev/null 2>&1; then \
           python3 -c 'import ctypes, sys; \
             f = ctypes.CDLL(None, use_errno=True).syscall; f.restype = ctypes.c_long; \
             cases = [(\"UNSHARE0\", sys.argv[1], 0), (\"X32\", sys.argv[2], 0), \
                      (\"CLONE3\", sys.argv[3], 0), (\"CLONE_NS\", sys.argv[4], {CLONE_NS_PROBE_FLAGS})]; \
             [print(n + \"=\" + (\"ok\" if f(ctypes.c_long(int(v)), ctypes.c_long(a0), ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0)) == 0 \
               else \"errno:%d\" % ctypes.get_errno())) \
              for n, v, a0 in cases if v != \"none\"]' \
             {unshare_nr} {x32} {clone3_nr} {clone_nr}; \
         else echo NO_PROBE_TOOL; fi; echo PROBE_DONE"
    )
}

/// Blockers 1 & 4 E2E regression (positive evidence, R3 blocker 9):
/// 1. Targeted ephemeral container startup never exposes a privileged host-view
///    `rustkube-launch` / UID-0 setup process inside the target PID namespace —
///    proven by a watcher whose log MUST be readable and show it started before
///    the launch and kept completing full scans after the payload exited.
/// 2. `SeccompProfile::RuntimeDefault` is enforced by the runtime's OWN filter:
///    an unconfined baseline container in the same pod can `unshare(0)` (so no
///    inherited host filter denies it), while the `RuntimeDefault` targeted
///    ephemeral container gets `EPERM` for it (and for its x32-ABI variant), on
///    top of `Seccomp: 2`; unsupported `Localhost` fails closed explicitly.
#[allow(clippy::too_many_lines)]
fn ephemeral_target_confinement_and_seccomp() {
    let mut s = stack("ephem-confine", &[]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let root = make_rootfs(&s.dir);
    let pod = Stack::sandbox(&mut c, "ec1", "ec-host");

    // Baseline: same pod, Unconfined, unprivileged. Its verdicts show what the
    // host (any inherited filter included) allows without the runtime filter.
    let baseline_script = format!("{}; exit 0", seccomp_probe_script());
    let baseline = s.run_sh(&mut c, &pod, "baseline", &baseline_script, |sp| {
        sp.rootfs = root.to_string_lossy().into_owned();
        sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
        sp.uid = 1000;
        sp.gid = 1000;
        sp.capabilities = 0;
        sp.no_new_privs = true;
    });
    let ex = wait_exit(&mut ev, baseline, Duration::from_secs(15));
    assert_eq!(exit_of(&ex).code, 0, "baseline exited {ex:?}");
    let baseline_log_path = c.container_status(baseline).unwrap().log_path;
    assert!(
        wait_until(Duration::from_secs(5), || {
            std::fs::read_to_string(&baseline_log_path).is_ok_and(|t| t.contains("PROBE_DONE"))
        }),
        "timed out waiting for baseline seccomp probe"
    );
    let baseline_log = std::fs::read_to_string(&baseline_log_path).unwrap();
    assert!(
        !baseline_log.contains("NO_PROBE_TOOL"),
        "rootfs has neither perl nor unshare to probe seccomp: {baseline_log}"
    );
    assert!(
        baseline_log.contains("UNSHARE0=ok"),
        "unconfined baseline must be allowed unshare(0) (an inherited host filter \
         would make the RuntimeDefault check meaningless): {baseline_log}"
    );
    // The baseline x32 verdict must be distinguishable from the confined
    // `errno:1` (`ok` with x32 enabled, `errno:38` ENOSYS without it): an
    // inherited filter already returning EPERM for x32 would let the
    // RuntimeDefault x32 assertion pass without the runtime's own guard.
    #[cfg(target_arch = "x86_64")]
    assert!(
        probe_value(&baseline_log, "X32=").is_some_and(|v| v != "errno:1"),
        "x86_64 unconfined baseline must exercise the x32 ABI without EPERM \
         (an inherited filter denying x32 makes the x32 check meaningless): {baseline_log}"
    );
    assert!(
        probe_value(&baseline_log, "CLONE3=").is_some_and(|v| v != "errno:38"),
        "unconfined baseline must not get ENOSYS for clone3 (an inherited filter \
         would make the RuntimeDefault clone3 check meaningless): {baseline_log}"
    );
    assert!(
        probe_value(&baseline_log, "CLONE_NS=").is_some_and(|v| v != "errno:1"),
        "unconfined baseline must not get EPERM for clone(CLONE_NEWUSER|CLONE_THREAD) \
         (expected EINVAL from kernel, not seccomp EPERM): {baseline_log}"
    );

    // Target continuously samples every visible process in its PID namespace
    // (cmdline + Uid line), checking whether any `rustkube-launch` or UID-0
    // foreign process ever appears during ephemeral container startup. It
    // writes WATCH_START once and `SCAN <n>` only after a VALID scan — its
    // own `/proc/$$/status` and every listed, still-existing `/proc/<pid>`
    // status AND cmdline were actually read; any failed read of a live entry
    // (only a vanished PID is a benign race) makes the scan `BLIND <n>`
    // instead, which neither counts as a scan nor advances the handshake.
    // Each valid scan that saw the live debugger (marker in its cmdline)
    // bumps `SAW_DEBUGGER <n>` and publishes the count to the shared `/rwsub`
    // tmpfs, which the debugger waits on before it may exit.
    let watcher_script = concat!(
        "trap 'echo WATCH_STOPPED; exit 0' TERM; ",
        "echo WATCH_START; v=0; b=0; seen=0; ",
        "while :; do ",
        "  ok=1; dbg=0; ",
        "  me=$(awk '/^Uid:/{print $2}' /proc/$$/status 2>/dev/null || true); ",
        "  [ -n \"$me\" ] || ok=0; ",
        "  for p in /proc/[0-9]*; do ",
        // Listed by the glob but gone now: a PID that exited in between
        // (the debugger forks `cat`/`sleep` every 20 ms) is the benign race,
        // not a blind read.
        "    [ -d \"$p\" ] || continue; ",
        "    pid=${p#/proc/}; ",
        "    [ \"$pid\" = \"1\" ] || [ \"$pid\" = \"$$\" ] && continue; ",
        "    st=$(cat \"$p/status\" 2>/dev/null || true); ",
        "    if [ -z \"$st\" ]; then [ -d \"$p\" ] && ok=0; continue; fi; ",
        "    ppid=$(printf '%s\\n' \"$st\" | awk '/^PPid:/{print $2}'); ",
        "    [ \"$ppid\" = \"1\" ] || [ \"$ppid\" = \"$$\" ] && continue; ",
        "    uid=$(printf '%s\\n' \"$st\" | awk '/^Uid:/{print $2}'); ",
        "    cmd=$(tr '\\0' ' ' < \"$p/cmdline\" 2>/dev/null) || { [ -d \"$p\" ] && ok=0; continue; }; ",
        "    case \"$cmd\" in *rustkube-launch*) echo \"LEAK_LAUNCHER pid=$pid uid=$uid cmd=$cmd\" ;; esac; ",
        "    if [ \"$uid\" = \"0\" ]; then echo \"LEAK_ROOT pid=$pid cmd=$cmd\"; fi; ",
        "    case \"$cmd\" in *RK_DEBUGGER_MARK*) dbg=1 ;; esac; ",
        "  done; ",
        "  if [ \"$ok\" = 1 ]; then ",
        "    v=$((v+1)); echo \"SCAN $v\"; ",
        "    if [ \"$dbg\" = 1 ]; then ",
        "      seen=$((seen+1)); echo \"SAW_DEBUGGER $seen\"; ",
        "      echo \"$seen\" > /rwsub/.watch-seen.tmp && mv -f /rwsub/.watch-seen.tmp /rwsub/watch-seen; ",
        "    fi; ",
        "  else b=$((b+1)); echo \"BLIND $b\"; fi; ",
        "  sleep 0.01; ",
        "done"
    );
    let target = s.run_sh(&mut c, &pod, "target", watcher_script, |sp| {
        sp.rootfs = root.to_string_lossy().into_owned();
        sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
    });
    let target_log = c.container_status(target).unwrap().log_path;
    // The watcher must be observably running BEFORE the launch window opens.
    assert!(
        wait_until(Duration::from_secs(15), || {
            std::fs::read_to_string(&target_log)
                .is_ok_and(|t| t.contains("WATCH_START") && max_scan(&t) >= 2)
        }),
        "target watcher never started scanning: {:?}",
        std::fs::read_to_string(&target_log)
    );
    let scans_before_launch = max_scan(&std::fs::read_to_string(&target_log).unwrap());

    // Launch a non-root targeted ephemeral container with dropped caps and
    // RuntimeDefault seccomp; verify it runs confined with Seccomp: 2 AND that
    // the runtime's own filter actually denies what the baseline was allowed.
    // It stays alive (marker in its cmdline) until the watcher published
    // REQUIRED_PRE_EXIT_SCANS valid scans that observed it, so the required
    // scans provably happened BEFORE the debugger exits.
    let probe = format!(
        "awk '/^(Uid|Seccomp|CapEff):/{{print}}' /proc/self/status; {probe}; \
         : RK_DEBUGGER_MARK; n=0; \
         while [ $n -lt 750 ]; do \
           w=$(cat /rwsub/watch-seen 2>/dev/null || true); \
           [ \"${{w:-0}}\" -ge {need} ] && break; n=$((n+1)); sleep 0.02; \
         done; \
         echo \"WATCHER_SAW=$(cat /rwsub/watch-seen 2>/dev/null || echo 0)\"; exit 0",
        probe = seccomp_probe_script(),
        need = REQUIRED_PRE_EXIT_SCANS,
    );
    let dbg_id = s.run_sh(&mut c, &pod, "debugger", &probe, |sp| {
        sp.rootfs = root.to_string_lossy().into_owned();
        sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
        sp.uid = 1000;
        sp.gid = 1000;
        sp.capabilities = 0;
        sp.no_new_privs = true;
        sp.pid_target = Some(target);
        sp.seccomp_profile = rustkube_rt::api::SeccompProfile::RuntimeDefault;
    });
    let ex = wait_exit(&mut ev, dbg_id, Duration::from_secs(30));
    assert_eq!(exit_of(&ex).code, 0, "debugger exited {ex:?}");
    let dbg_log = c.container_status(dbg_id).unwrap().log_path;
    assert!(
        wait_until(Duration::from_secs(5), || {
            std::fs::read_to_string(&dbg_log)
                .is_ok_and(|t| t.contains("PROBE_DONE") && t.contains("WATCHER_SAW="))
        }),
        "timed out waiting for debugger seccomp probe"
    );
    let log = std::fs::read_to_string(&dbg_log).unwrap();
    assert!(
        log.contains("Seccomp:\t2"),
        "expected Seccomp: 2 (filter mode) in ephemeral container: {log}"
    );
    assert!(
        log.contains("Uid:\t1000\t"),
        "expected non-root uid 1000 in ephemeral container: {log}"
    );
    assert_eq!(
        probe_value(&log, "UNSHARE0="),
        Some("errno:1"),
        "RuntimeDefault must deny unshare(0) with EPERM (baseline allowed it): {log}"
    );
    assert_eq!(
        probe_value(&log, "CLONE3="),
        Some("errno:38"),
        "RuntimeDefault without CAP_SYS_ADMIN must return ENOSYS for clone3: {log}"
    );
    assert_eq!(
        probe_value(&log, "CLONE_NS="),
        Some("errno:1"),
        "RuntimeDefault without CAP_SYS_ADMIN must deny clone(CLONE_NEWUSER|...) with EPERM: {log}"
    );
    // Never optional on x86_64: an omitted X32 line fails here.
    #[cfg(target_arch = "x86_64")]
    assert_eq!(
        probe_value(&log, "X32="),
        Some("errno:1"),
        "RuntimeDefault must deny the x32-ABI unshare with EPERM: {log}"
    );
    let saw_before_exit = max_count(&log, "WATCHER_SAW=");
    assert!(
        saw_before_exit >= REQUIRED_PRE_EXIT_SCANS,
        "debugger exited before the watcher completed {REQUIRED_PRE_EXIT_SCANS} valid \
         scans observing it (saw {saw_before_exit}): {log}"
    );

    // The watcher must have kept completing full scans after the payload
    // exited, i.e. it observed the whole launch window.
    assert!(
        wait_until(Duration::from_secs(15), || {
            std::fs::read_to_string(&target_log)
                .is_ok_and(|t| max_scan(&t) >= scans_before_launch + 3)
        }),
        "target watcher stopped scanning during the launch window"
    );
    c.stop_container(target, 2000).unwrap();
    wait_exit(&mut ev, target, Duration::from_secs(10));
    let tlog = std::fs::read_to_string(&target_log)
        .unwrap_or_else(|e| panic!("target watcher log {target_log:?} must be readable: {e}"));
    assert!(
        tlog.contains("WATCH_START") && max_scan(&tlog) > scans_before_launch,
        "target watcher log lacks positive heartbeat evidence: {tlog}"
    );
    assert!(
        max_count(&tlog, "SAW_DEBUGGER ") >= REQUIRED_PRE_EXIT_SCANS,
        "watcher never validly observed the live debugger: {tlog}"
    );
    assert!(
        !tlog.contains("BLIND "),
        "watcher had scans whose /proc reads failed (blind during launch): {tlog}"
    );
    assert!(
        !tlog.contains("LEAK_LAUNCHER") && !tlog.contains("LEAK_ROOT"),
        "target observed privileged setup process in its PID namespace: {tlog}"
    );

    // Missing Localhost seccomp profile must fail container creation explicitly.
    let bad = ContainerId::new("bad-seccomp").unwrap();
    let err = c
        .create_container(rustkube_rt::api::ContainerSpec {
            id: Some(bad),
            pod_uid: Some(pod),
            name: "bad-seccomp".into(),
            argv: vec!["/bin/sh".into(), "-c".into(), "true".into()],
            rootfs: root.to_string_lossy().into_owned(),
            seccomp_profile: rustkube_rt::api::SeccompProfile::Localhost("custom.json".into()),
            ..rustkube_rt::api::ContainerSpec::default()
        })
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
    println!("RK e2e ephemeral_target_confinement_and_seccomp ok");
}

/// Findings 24 & 25: `hostUsers: false` sandbox runs containers and `exec`
/// sessions inside the pod's 65536-ID user namespace with idmapped rootfs and
/// volumes, reports real nsfs pin status, and cleans up userns pins on removal.
fn userns_idmapped_rootfs_and_volume() {
    use std::os::unix::fs::MetadataExt;
    let scratch = common::private_tempdir("userns");
    let vroot = scratch.join("pods");
    let vr = vroot.to_string_lossy().into_owned();
    let mut s = stack("userns", &["--volume-root", &vr]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let root = make_rootfs(&s.dir);

    let vol = vroot.join("u1/volumes/kubernetes.io~empty-dir/work");
    std::fs::create_dir_all(&vol).unwrap();
    std::fs::write(vol.join("seed.txt"), b"from-host\n").unwrap();

    let pod = PodUid::new("pu1").unwrap();
    let mapping = rustkube_rt::api::UserNsMapping {
        host_start: 65_536,
        length: 65_536,
    };
    c.create_sandbox(rustkube_rt::api::SandboxSpec {
        pod_uid: pod.clone(),
        name: "userns-pod".into(),
        namespace: "default".into(),
        hostname: "userns-host".into(),
        share_pid: false,
        host_network: false,
        host_pid: false,
        host_ipc: false,
        user_ns: Some(mapping),
    })
    .unwrap();

    let listed = c.list_sandboxes().unwrap();
    let sb = listed.iter().find(|x| x.spec.pod_uid == pod).unwrap();
    assert_eq!(sb.spec.user_ns, Some(mapping));
    let sb_dir = s.dir.join("run/sandboxes/pu1");
    assert!(sb_dir.join("user").exists(), "user nsfs pin missing");
    assert!(sb_dir.join("userns.map").exists(), "userns.map missing");

    let script = "echo UIDMAP=$(tr -s ' ' < /proc/self/uid_map); \
        echo GIDMAP=$(tr -s ' ' < /proc/self/gid_map); \
        echo SEED=$(stat -c '%u:%g' /work/seed.txt); \
        echo ok > /work/written.txt && chown 1000:1000 /work/written.txt && \
        echo WRITTEN=$(stat -c '%u:%g' /work/written.txt); \
        echo READY; trap 'exit 0' TERM; sleep 60 & wait";
    let app = s.run_sh(&mut c, &pod, "app", script, |sp| {
        sp.rootfs = root.to_string_lossy().into_owned();
        sp.capabilities = 1; // CAP_CHOWN inside the pod userns
        sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
        sp.mounts = vec![vol_mount(&vol, "", "/work", false)];
    });
    let app_log = c.container_status(app).unwrap().log_path;
    assert!(
        wait_until(Duration::from_secs(15), || {
            std::fs::read_to_string(&app_log).is_ok_and(|t| t.contains("READY"))
        }),
        "timed out waiting for userns probe ready at {app_log:?}"
    );
    let log = std::fs::read_to_string(&app_log).unwrap();
    assert!(log.contains("0 65536 65536"), "uid/gid map mismatch: {log}");
    assert!(
        log.contains("SEED=0:0"),
        "seed file not idmapped to 0:0: {log}"
    );
    assert!(
        log.contains("WRITTEN=1000:1000"),
        "written file not 1000:1000 inside container: {log}"
    );

    // Host-side check: container PID runs at host UID 65536, and the file
    // chowned to 1000:1000 inside the idmapped mount stores 1000:1000 on disk
    // (`mapped_fsuid` translates kuid 66536 back to fs_id 1000).
    let st = c.container_status(app).unwrap();
    assert_eq!(st.state, ContainerState::Running);
    let proc_status = std::fs::read_to_string(format!("/proc/{}/status", st.pid)).unwrap();
    let uid_line = proc_status.lines().find(|l| l.starts_with("Uid:")).unwrap();
    assert!(
        uid_line.contains("65536"),
        "host process not running under mapped host_start 65536: {uid_line}"
    );
    let written_meta = std::fs::metadata(vol.join("written.txt")).unwrap();
    assert_eq!(
        (written_meta.uid(), written_meta.gid()),
        (1000, 1000),
        "host-side on-disk ownership mismatch for idmapped volume write"
    );

    // `exec` into the userns container also joins the user namespace.
    let mut sess = c
        .exec(
            app,
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "cat /proc/self/uid_map".into(),
            ],
            false,
        )
        .unwrap();
    let mut out = String::new();
    std::fs::File::from(sess.stdio.remove(1))
        .read_to_string(&mut out)
        .unwrap();
    assert_eq!(sess.wait(Duration::from_secs(5)), Some(0));
    assert!(
        out.split_whitespace().collect::<Vec<_>>() == ["0", "65536", "65536"],
        "exec session uid_map mismatch: {out:?}"
    );

    c.stop_container(app, 2000).unwrap();
    wait_exit(&mut ev, app, Duration::from_secs(10));
    c.remove_container(app).unwrap();
    c.remove_sandbox(&pod).unwrap();
    assert!(
        !sb_dir.exists(),
        "sandbox directory with userns pin was not removed: {}",
        sb_dir.display()
    );
    drop(std::fs::remove_dir_all(&scratch));
    println!("RK e2e userns_idmapped_rootfs_and_volume ok");
}

/// Prints the payload's `net` / `ipc` namespaces and UTS hostname, then idles.
const NS_PROBE: &str = "echo \"probe net=$(readlink /proc/self/ns/net) \
     ipc=$(readlink /proc/self/ns/ipc) uts=$(cat /proc/sys/kernel/hostname) end\"; \
     while :; do sleep 0.2; done";

/// The `probe ...` line a [`NS_PROBE`] container logged.
fn probe_line(c: &mut Client, id: ContainerId) -> String {
    Stack::wait_log(c, id, " end");
    let path = c.container_status(id).unwrap().log_path;
    let log = std::fs::read_to_string(path).unwrap();
    let line = log.lines().find(|l| l.contains("probe net=")).unwrap();
    line.split_once("probe ").unwrap().1.to_owned()
}

/// Astra R1 BLOCKER #1: rewrites the node's `net.ipv4.ip_forward` with its
/// **current** value (a no-op on the host) and reports whether it could.
const SYSCTL_PROBE: &str = "k=/proc/sys/net/ipv4/ip_forward; v=$(cat $k); \
     if (echo \"$v\" > $k) 2>/dev/null; then r=rw; else r=ro; fi; \
     echo \"sysctl=$r end\"; while :; do sleep 0.2; done";

/// The `sysctl=rw|ro` verdict a [`SYSCTL_PROBE`] container logged.
fn sysctl_verdict(c: &mut Client, id: ContainerId) -> String {
    Stack::wait_log(c, id, " end");
    let path = c.container_status(id).unwrap().log_path;
    let log = std::fs::read_to_string(path).unwrap();
    let line = log.lines().find(|l| l.contains("sysctl=")).unwrap();
    line.split_once("sysctl=").unwrap().1.to_owned()
}

/// B4: a `hostNetwork` sandbox never creates, joins or unpins a network
/// namespace (its containers share the host's, also after an rt restart),
/// while ipc stays private and a regular sandbox still gets its own netns.
fn host_network_sandbox() {
    let mut s = stack("hostnet", &[]);
    let mut c = s.client();
    let host_net = std::fs::read_link("/proc/self/ns/net").unwrap();
    let host_ipc = std::fs::read_link("/proc/self/ns/ipc").unwrap();
    let node = rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned();
    let want = format!(
        "net={} ipc={} uts={node} end",
        host_net.display(),
        host_ipc.display()
    );

    let pod = PodUid::new("hn").unwrap();
    c.create_sandbox(SandboxSpec {
        pod_uid: pod.clone(),
        name: "hn".into(),
        namespace: "default".into(),
        hostname: "hn-pod".into(),
        share_pid: false,
        host_network: true,
        host_pid: false,
        host_ipc: false,
        user_ns: None,
    })
    .unwrap();
    let dir = s.run_dir.join("sandboxes").join("hn");
    assert!(
        !dir.join("net").exists(),
        "hostNetwork sandbox pins no netns"
    );
    assert!(dir.join("ipc").exists() && dir.join("uts").exists());
    let sb = c.list_sandboxes().unwrap();
    assert!(
        sb.iter()
            .any(|x| x.spec.pod_uid == pod && x.spec.host_network),
        "host_network is journaled: {sb:?}"
    );

    let a = s.run_sh(&mut c, &pod, "hn-a", NS_PROBE, |_| {});
    let got = probe_line(&mut c, a);
    assert!(
        got.starts_with(&format!("net={} ", host_net.display())),
        "{got}"
    );
    assert!(got.ends_with(&format!(" uts={node} end")), "{got}");
    assert_ne!(got, want, "ipc stays private: {got}");

    // Astra R1 BLOCKER #1 + R2 Blocker #3: a default (euid 0, non-privileged)
    // hostNetwork container — even with `capabilities.add: [ALL]` — sees the
    // node's `/proc/sys/net` read-only; only `privileged: true` keeps it
    // writable like upstream (kube-proxy, CNI).
    let ro = s.run_sh(&mut c, &pod, "hn-sysctl", SYSCTL_PROBE, |_| {});
    assert_eq!(sysctl_verdict(&mut c, ro), "ro end");
    let ro_all = s.run_sh(&mut c, &pod, "hn-sysctl-allcaps", SYSCTL_PROBE, |sp| {
        sp.capabilities = rustkube_rt::launch::PRIVILEGED_CAPS;
    });
    assert_eq!(sysctl_verdict(&mut c, ro_all), "ro end");
    let rw = s.run_sh(&mut c, &pod, "hn-sysctl-priv", SYSCTL_PROBE, |sp| {
        sp.privileged = true;
        sp.capabilities = rustkube_rt::launch::PRIVILEGED_CAPS;
    });
    assert_eq!(sysctl_verdict(&mut c, rw), "rw end");

    // Control: a regular sandbox still owns a fresh network namespace.
    let reg = Stack::sandbox(&mut c, "hn-reg", "hn-reg");
    let r = s.run_sh(&mut c, &reg, "hn-r", NS_PROBE, |_| {});
    let got = probe_line(&mut c, r);
    assert!(
        !got.starts_with(&format!("net={} ", host_net.display())),
        "{got}"
    );
    assert!(got.ends_with(" uts=hn-reg end"), "{got}");
    assert!(s.run_dir.join("sandboxes/hn-reg/net").exists());

    // Restart: `host_network` comes back from the journal.
    s.kill_rt(&mut c);
    let mut c = s.client();
    let b = s.run_sh(&mut c, &pod, "hn-b", NS_PROBE, |_| {});
    let got = probe_line(&mut c, b);
    assert!(
        got.starts_with(&format!("net={} ", host_net.display())),
        "{got}"
    );

    for p in [&pod, &reg] {
        c.stop_sandbox(p, 0).unwrap();
        c.remove_sandbox(p).unwrap();
    }
    assert!(!dir.exists(), "hostNetwork sandbox dir removed");
    assert!(!s.run_dir.join("sandboxes/hn-reg").exists());
    assert_eq!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        host_net,
        "host netns untouched"
    );
}

/// Reads `fd` until `needle` shows up, EOF, or `timeout`.
fn read_until(fd: std::os::fd::OwnedFd, needle: &str, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    let mut f = std::fs::File::from(fd);
    let mut got = Vec::new();
    let mut buf = [0_u8; 512];
    while Instant::now() < deadline && !String::from_utf8_lossy(&got).contains(needle) {
        let ready = {
            let mut p = [rustix::event::PollFd::new(&f, rustix::event::PollFlags::IN)];
            let ts = rustix::event::Timespec {
                tv_sec: 0,
                tv_nsec: 200_000_000,
            };
            rustix::event::poll(&mut p, Some(&ts)).unwrap_or(0)
        };
        if ready == 0 {
            continue;
        }
        match f.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(buf.get(..n).unwrap_or_default()),
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

/// `field:` of `/proc/<pid>/status`, whitespace-normalized.
/// The reaper's mount namespace is its own and holds exactly one mount
/// (its empty tmpfs root): nothing of the host is reachable through
/// `/proc/1/ns/mnt`.
fn assert_reaper_mount_ns_is_empty(rp: i32) {
    assert_ne!(
        std::fs::read_link(format!("/proc/{rp}/ns/mnt")).unwrap(),
        std::fs::read_link("/proc/self/ns/mnt").unwrap(),
        "reaper shares the host mount namespace"
    );
    let mi = std::fs::read_to_string(format!("/proc/{rp}/mountinfo")).unwrap();
    assert_eq!(mi.lines().count(), 1, "reaper mount namespace: {mi}");
    assert!(mi.contains(" - tmpfs "), "{mi}");
}

fn status_field(pid: i32, key: &str) -> String {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    status
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "))
        .unwrap_or_default()
}

/// Probe of the shared-PID / hostPID cases: who the container sees.
const PID_PROBE: &str = "echo \"SELF_PID=$$\"; \
    echo \"PIDNS=$(readlink /proc/self/ns/pid) IPCNS=$(readlink /proc/self/ns/ipc)\"; \
    for p in /proc/[0-9]*/cmdline; do tr '\\0' ' ' < \"$p\" 2>/dev/null; echo; done > /rwsub/cmdlines; \
    grep -q \"sleep $PEER_MARK\" /rwsub/cmdlines && echo PEER_SEEN || echo PEER_MISSING; \
    tr '\\0' ' ' < /proc/1/cmdline | grep -q pidns-init && echo PID1_REAPER || echo PID1_OTHER; \
    ls /proc/1/root/ >/dev/null 2>&1 && echo PID1_ROOT_OPEN || echo PID1_ROOT_DENIED; \
    [ -d \"/proc/$HOST_MARK\" ] && echo HOST_PIDS_VISIBLE || echo HOST_PIDS_HIDDEN; \
    [ -s /proc/kcore ] && echo KCORE_VISIBLE || echo KCORE_MASKED; \
    [ -w /proc/sys/kernel/sysrq ] && echo PROC_SYS_RW || echo PROC_SYS_RO; \
    [ -e \"/dev/shm/$SHM_MARK\" ] && echo HOST_SHM_SEEN || echo HOST_SHM_PRIVATE; \
    grep ' /dev/shm ' /proc/self/mountinfo | grep -q 'nosuid,nodev,noexec' && echo SHM_HARDENED; \
    sh -c 'sleep 0.2 & exit 0'; sleep 1; z=0; \
    for st in /proc/[0-9]*/stat; do set -- $(cat \"$st\" 2>/dev/null); [ \"$3\" = Z ] && z=$((z+1)); done; \
    echo \"ZOMBIES=$z\"; echo probe-end";

/// `/dev/shm` entry the host-IPC case plants on the node.
fn shm_mark() -> String {
    format!("rk-e2e-shm-{}", std::process::id())
}

/// Host processes whose argv is EXACTLY `cmd` split on spaces (`argv[0]`
/// compared by basename): `"sleep 91829"` counts the `sleep 91829` worker
/// itself, never the `sh -c '... sleep 91829 & wait'` that forked it (Astra
/// R2 P2-3: a whole-cmdline substring match double-counted it).
fn host_procs_with(cmd: &str) -> usize {
    let want: Vec<&str> = cmd.split(' ').collect();
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .bytes()
                .all(|b| b.is_ascii_digit())
        })
        .filter(|e| std::fs::read(e.path().join("cmdline")).is_ok_and(|c| argv_is(&c, &want)))
        .count()
}

/// `true` when the NUL-separated `cmdline` is exactly `want` (`argv[0]` by
/// basename).
fn argv_is(cmdline: &[u8], want: &[&str]) -> bool {
    let argv: Vec<String> = cmdline
        .split(|&b| b == 0)
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    // A trailing NUL terminates the last argument.
    let argv = argv.strip_suffix(&[String::new()]).unwrap_or(&argv);
    argv.len() == want.len()
        && argv.iter().zip(want).enumerate().all(|(k, (a, w))| {
            if k == 0 {
                a.rsplit('/').next() == Some(*w)
            } else {
                a == w
            }
        })
}

/// [`argv_is`] self-check (this binary runs without the libtest harness:
/// called from `shared_pid_namespace_sandbox`).
fn argv_is_matches_exact_argv_only() {
    let w = ["sleep", "91829"];
    assert!(argv_is(b"sleep\091829\0", &w));
    assert!(argv_is(b"/bin/sleep\091829\0", &w));
    assert!(!argv_is(b"sh\0-c\0sleep 91829 & wait\0", &w));
    assert!(!argv_is(b"sleep\0918290\0", &w));
    assert!(!argv_is(b"sleep\091829\0x\0", &w));
}

/// Runs [`PID_PROBE`] in `pod` (rootfs, non-privileged, no capabilities;
/// `target`: as an ephemeral `--target` container) and returns its log
/// once complete.
#[allow(clippy::too_many_arguments)]
fn run_pid_probe(
    s: &mut Stack,
    c: &mut Client,
    ev: &mut Client,
    pod: &PodUid,
    id: &str,
    root: &Path,
    peer_mark: &str,
    target: Option<ContainerId>,
) -> String {
    let rootfs = root.to_string_lossy().into_owned();
    let cid = s.run_sh(c, pod, id, PID_PROBE, |sp| {
        sp.rootfs = rootfs;
        sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
        sp.env.push(format!("PEER_MARK={peer_mark}"));
        sp.env.push(format!("HOST_MARK={}", std::process::id()));
        sp.env.push(format!("SHM_MARK={}", shm_mark()));
        sp.pid_target = target;
    });
    let ex = wait_exit(ev, cid, Duration::from_secs(20));
    assert_eq!(exit_of(&ex).code, 0, "{id} exited {ex:?}");
    let path = c.container_status(cid).unwrap().log_path;
    assert!(
        wait_until(Duration::from_secs(5), || std::fs::read_to_string(&path)
            .is_ok_and(|t| t.contains("probe-end"))),
        "no probe-end in {path:?}"
    );
    std::fs::read_to_string(&path).unwrap()
}

/// `kubectl debug --copy-to` (`--share-processes` defaults to true, i.e.
/// `shareProcessNamespace: true`): ONE pod PID namespace whose PID 1 is the
/// confined `pidns-init` reaper — uid/gid 65535, every capability set
/// (bounding included) empty, `no_new_privs`, its `/proc/1/root` closed to a
/// non-privileged container, alone in a `pids.max = 1` leaf. Two containers
/// see each other's processes, neither is PID 1, orphans are reaped (no
/// zombie), the mode survives an rt restart, and `StopPodSandbox` tears the
/// reaper, the namespace and both pins down. `hostPID` with it is refused.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn shared_pid_namespace_sandbox() {
    argv_is_matches_exact_argv_only();
    let mut s = stack("sharepid", &[]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let root = make_rootfs(&s.dir);
    let host_pid = std::fs::read_link("/proc/self/ns/pid").unwrap();
    let spec = |pod: &str| SandboxSpec {
        pod_uid: PodUid::new(pod).unwrap(),
        name: pod.into(),
        namespace: "default".into(),
        hostname: format!("{pod}-host"),
        share_pid: true,
        host_network: false,
        host_pid: false,
        host_ipc: false,
        user_ns: None,
    };
    // `hostPID` + `shareProcessNamespace`: refused, nothing created.
    let e = c
        .create_sandbox(SandboxSpec {
            host_pid: true,
            ..spec("sp-bad")
        })
        .unwrap_err();
    assert!(e.to_string().contains("hostPID"), "{e}");
    assert!(!s.run_dir.join("sandboxes/sp-bad").exists());

    let pod = PodUid::new("sp").unwrap();
    c.create_sandbox(spec("sp")).unwrap();
    let dir = s.run_dir.join("sandboxes").join("sp");
    assert!(dir.join("pid").exists(), "pod pid namespace pinned");
    assert!(dir.join("proc/1").exists(), "pod procfs pinned");
    let reaper_leaf = s
        .cgroup
        .as_ref()
        .unwrap()
        .join("pod-sp")
        .join(rustkube_rt::ids::PIDNS_INIT_LEAF);
    assert_eq!(
        std::fs::read_to_string(reaper_leaf.join("pids.max"))
            .unwrap()
            .trim(),
        "1"
    );
    let procs = std::fs::read_to_string(reaper_leaf.join("cgroup.procs")).unwrap();
    let reaper: Vec<i32> = procs.lines().map(|l| l.trim().parse().unwrap()).collect();
    assert_eq!(reaper.len(), 1, "exactly the reaper: {procs}");
    let rp = reaper.first().copied().unwrap();
    assert_eq!(status_field(rp, "Uid:"), "65535 65535 65535 65535");
    assert_eq!(status_field(rp, "Gid:"), "65535 65535 65535 65535");
    assert_eq!(status_field(rp, "Groups:"), "");
    for cap in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        assert_eq!(status_field(rp, cap), "0000000000000000", "{cap}");
    }
    assert_eq!(status_field(rp, "NoNewPrivs:"), "1");
    assert!(
        status_field(rp, "NSpid:").ends_with(" 1"),
        "reaper is PID 1 of the pod namespace"
    );
    assert_reaper_mount_ns_is_empty(rp);
    let pod_pid_ns = std::fs::read_link(format!("/proc/{rp}/ns/pid")).unwrap();
    assert_ne!(pod_pid_ns, host_pid, "never the host PID namespace");

    let rootfs = root.to_string_lossy().into_owned();
    let a = s.run_sh(
        &mut c,
        &pod,
        "sp-a",
        "trap 'exit 0' TERM; sleep 91829 & wait",
        |sp| {
            sp.rootfs.clone_from(&rootfs);
            sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
        },
    );
    let a_pid = c.container_status(a).unwrap().pid;
    assert_eq!(
        std::fs::read_link(format!("/proc/{a_pid}/ns/pid")).unwrap(),
        pod_pid_ns,
        "container A joined the pod PID namespace"
    );
    let log = run_pid_probe(&mut s, &mut c, &mut ev, &pod, "sp-b", &root, "91829", None);
    let pidns_want = format!("PIDNS={}", pod_pid_ns.display());
    for want in [
        "PEER_SEEN",
        "PID1_REAPER",
        "PID1_ROOT_DENIED",
        "HOST_PIDS_HIDDEN",
        "KCORE_MASKED",
        "PROC_SYS_RO",
        "ZOMBIES=0",
        pidns_want.as_str(),
    ] {
        assert!(log.contains(want), "missing {want}: {log}");
    }
    assert!(
        !log.contains("SELF_PID=1\n"),
        "no container is PID 1: {log}"
    );

    // Astra R1 P1-1: the entrypoint is not PID 1 here, so workers it forks
    // (detached from the log pipes) must die with it — on a natural exit
    // and on `StopContainer` alike — while sibling container A runs on.
    let sh_spec = |sp: &mut rustkube_rt::api::ContainerSpec| {
        sp.rootfs.clone_from(&rootfs);
        sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
    };
    let w = s.run_sh(
        &mut c,
        &pod,
        "sp-w",
        "sleep 91833 >/dev/null 2>&1 & exit 0",
        sh_spec,
    );
    let ex = wait_exit(&mut ev, w, Duration::from_secs(10));
    assert_eq!(exit_of(&ex).code, 0, "{ex:?}");
    assert!(
        wait_until(Duration::from_secs(5), || host_procs_with("sleep 91833")
            == 0),
        "a worker outlived its (non-PID-1) entrypoint's exit"
    );
    let t = s.run_sh(
        &mut c,
        &pod,
        "sp-t",
        "trap 'exit 0' TERM; sleep 91834 >/dev/null 2>&1 & sleep 91835 & wait",
        sh_spec,
    );
    assert!(
        wait_until(Duration::from_secs(5), || host_procs_with("sleep 91834")
            == 1),
        "worker started"
    );
    c.stop_container(t, 30_000).unwrap();
    // Astra R2 P1-7: `StopContainer` answers only once the container's own
    // leaf is provably empty — no worker may be left at that point.
    assert_eq!(
        (
            host_procs_with("sleep 91834"),
            host_procs_with("sleep 91835")
        ),
        (0, 0),
        "workers outlived StopContainer of their (non-PID-1) entrypoint"
    );
    let ex = wait_exit(&mut ev, t, Duration::from_secs(10));
    assert_eq!(exit_of(&ex).code, 0, "entrypoint honoured SIGTERM: {ex:?}");
    assert!(
        wait_until(Duration::from_secs(10), || !leaf(&s, "sp", "sp-t").exists()),
        "stopped container's leaf emptied and removed"
    );
    assert_eq!(
        c.container_status(a).unwrap().state,
        ContainerState::Running
    );
    assert_eq!(host_procs_with("sleep 91829"), 1, "sibling untouched");

    // Astra R1 P2-8: the sandbox's POD mode wins over `--target` — an
    // ephemeral container targeting an EXITED container still starts, in
    // the pod PID namespace (no live target needed, no target procfs).
    let log = run_pid_probe(
        &mut s,
        &mut c,
        &mut ev,
        &pod,
        "sp-e",
        &root,
        "91829",
        Some(w),
    );
    assert!(
        log.contains(&pidns_want) && log.contains("PID1_REAPER"),
        "{log}"
    );

    // Astra R1 P1-2: a shared-PID sandbox whose reaper died is NotReady.
    let dead = PodUid::new("sp-dead").unwrap();
    c.create_sandbox(spec("sp-dead")).unwrap();
    let dead_leaf = s
        .cgroup
        .as_ref()
        .unwrap()
        .join("pod-sp-dead")
        .join(rustkube_rt::ids::PIDNS_INIT_LEAF);
    let dead_rp: i32 = std::fs::read_to_string(dead_leaf.join("cgroup.procs"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let ready = |c: &mut Client| {
        c.list_sandboxes()
            .unwrap()
            .iter()
            .find(|x| x.spec.pod_uid == dead)
            .map(|x| x.state)
    };
    assert_eq!(ready(&mut c), Some(rustkube_rt::api::SandboxState::Ready));
    rustix::process::kill_process(
        rustix::process::Pid::from_raw(dead_rp).unwrap(),
        rustix::process::Signal::KILL,
    )
    .unwrap();
    assert!(
        wait_until(Duration::from_secs(10), || ready(&mut c)
            == Some(rustkube_rt::api::SandboxState::NotReady)),
        "dead shared-PID sandbox still reported Ready"
    );
    c.stop_sandbox(&dead, 0).unwrap();
    c.remove_sandbox(&dead).unwrap();
    assert!(!dead_leaf.exists());

    // Restart: `share_pid` comes back from the journal.
    s.kill_rt(&mut c);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let log = run_pid_probe(&mut s, &mut c, &mut ev, &pod, "sp-c", &root, "91829", None);
    assert!(
        log.contains("PEER_SEEN") && log.contains("PID1_REAPER"),
        "{log}"
    );

    c.stop_sandbox(&pod, 0).unwrap();
    // Astra R1 P1-3: the stop answered only once the reaper leaf is gone;
    // a retried stop re-verifies it (idempotent, still success).
    assert!(
        !reaper_leaf.exists(),
        "reaper leaf removed by StopPodSandbox"
    );
    c.stop_sandbox(&pod, 0).unwrap();
    assert!(
        wait_until(Duration::from_secs(10), || !Path::new(&format!(
            "/proc/{rp}"
        ))
        .exists()),
        "reaper {rp} survived StopPodSandbox"
    );
    assert!(!dir.join("pid").exists() && !dir.join("proc").exists());
    c.remove_sandbox(&pod).unwrap();
    assert!(!dir.exists(), "shared-pid sandbox dir removed");
    assert!(
        wait_until(Duration::from_secs(10), || !reaper_leaf.exists()),
        "reaper leaf removed"
    );
    println!("RK e2e shared_pid_namespace_sandbox ok");
}

/// `kubectl debug node/<name>` (`hostPID` + `hostIPC` + `hostNetwork`): the
/// containers stay in the host PID / IPC / network namespaces (no `pid` /
/// `ipc` / `net` pin), see host PIDs, yet a non-privileged one keeps the
/// default `/proc` masks (`kcore`) and a read-only `/proc/sys`; a regular
/// sandbox keeps isolated namespaces; the mode survives an rt restart; and
/// `hostPID` / `hostIPC` with a pod user namespace are refused.
#[allow(clippy::too_many_lines)]
fn host_pid_and_ipc_sandbox() {
    let mut s = stack("hostpid", &[]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let root = make_rootfs(&s.dir);
    let host_pid = std::fs::read_link("/proc/self/ns/pid").unwrap();
    let host_ipc = std::fs::read_link("/proc/self/ns/ipc").unwrap();
    let spec = |pod: &str, host: bool| SandboxSpec {
        pod_uid: PodUid::new(pod).unwrap(),
        name: pod.into(),
        namespace: "default".into(),
        hostname: format!("{pod}-host"),
        share_pid: false,
        host_network: host,
        host_pid: host,
        host_ipc: host,
        user_ns: None,
    };
    for (hp, hi) in [(true, false), (false, true)] {
        let e = c
            .create_sandbox(SandboxSpec {
                host_network: false,
                host_pid: hp,
                host_ipc: hi,
                user_ns: Some(rustkube_rt::api::UserNsMapping {
                    host_start: 65_536,
                    length: 65_536,
                }),
                ..spec("hp-bad", false)
            })
            .unwrap_err();
        assert!(e.to_string().contains("user namespace"), "{e}");
    }

    let pod = PodUid::new("hp").unwrap();
    c.create_sandbox(spec("hp", true)).unwrap();
    let dir = s.run_dir.join("sandboxes").join("hp");
    for pin in ["net", "ipc", "pid", "proc"] {
        assert!(
            !dir.join(pin).exists(),
            "host-namespace sandbox pinned {pin}"
        );
    }
    assert!(dir.join("uts").exists());
    let sb = c.list_sandboxes().unwrap();
    assert!(
        sb.iter()
            .any(|x| x.spec.pod_uid == pod && x.spec.host_pid && x.spec.host_ipc),
        "host_pid / host_ipc journaled: {sb:?}"
    );
    let want_ns = format!("PIDNS={} IPCNS={}", host_pid.display(), host_ipc.display());
    // Astra R1 P2-7: under hostIPC `/dev/shm` is the node's (POSIX shm is
    // shared like SysV IPC), still `nosuid,nodev,noexec`.
    let host_shm = Path::new("/dev/shm").join(shm_mark());
    std::fs::write(&host_shm, b"node").unwrap();
    let log = run_pid_probe(&mut s, &mut c, &mut ev, &pod, "hp-a", &root, "none", None);
    for want in [
        want_ns.as_str(),
        "HOST_PIDS_VISIBLE",
        "PID1_OTHER",
        "KCORE_MASKED",
        "PROC_SYS_RO",
        "HOST_SHM_SEEN",
        "SHM_HARDENED",
    ] {
        assert!(log.contains(want), "missing {want}: {log}");
    }
    assert!(!log.contains("SELF_PID=1\n"), "{log}");

    // Astra R1 P1-1: a hostPID entrypoint is not PID 1 either — its
    // detached worker dies with it.
    let rootfs = root.to_string_lossy().into_owned();
    let w = s.run_sh(
        &mut c,
        &pod,
        "hp-w",
        "sleep 91837 >/dev/null 2>&1 & exit 0",
        |sp| {
            sp.rootfs.clone_from(&rootfs);
            sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
        },
    );
    let ex = wait_exit(&mut ev, w, Duration::from_secs(10));
    assert_eq!(exit_of(&ex).code, 0, "{ex:?}");
    assert!(
        wait_until(Duration::from_secs(5), || host_procs_with("sleep 91837")
            == 0),
        "a hostPID worker outlived its entrypoint's exit"
    );
    // Astra R1 P2-8: NODE mode wins over `--target` (an exited target).
    let log = run_pid_probe(
        &mut s,
        &mut c,
        &mut ev,
        &pod,
        "hp-e",
        &root,
        "none",
        Some(w),
    );
    assert!(
        log.contains(&want_ns) && log.contains("HOST_PIDS_VISIBLE"),
        "{log}"
    );

    // Control: a regular sandbox keeps its own pid / ipc namespaces.
    let reg = PodUid::new("hp-reg").unwrap();
    c.create_sandbox(spec("hp-reg", false)).unwrap();
    let log = run_pid_probe(&mut s, &mut c, &mut ev, &reg, "hp-r", &root, "none", None);
    assert!(
        !log.contains(&format!("PIDNS={} ", host_pid.display())),
        "{log}"
    );
    assert!(
        !log.contains(&format!("IPCNS={}", host_ipc.display())),
        "{log}"
    );
    assert!(log.contains("HOST_PIDS_HIDDEN"), "{log}");
    assert!(
        log.contains("HOST_SHM_PRIVATE") && log.contains("SHM_HARDENED"),
        "{log}"
    );

    // Restart: `host_pid` / `host_ipc` come back from the journal.
    s.kill_rt(&mut c);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let log = run_pid_probe(&mut s, &mut c, &mut ev, &pod, "hp-b", &root, "none", None);
    assert!(log.contains(&want_ns), "{log}");

    for p in [&pod, &reg] {
        c.stop_sandbox(p, 0).unwrap();
        c.remove_sandbox(p).unwrap();
    }
    assert!(!dir.exists());
    assert_eq!(std::fs::read_link("/proc/self/ns/ipc").unwrap(), host_ipc);
    assert!(host_shm.exists(), "the node's /dev/shm entry survives");
    std::fs::remove_file(&host_shm).unwrap();
    println!("RK e2e host_pid_and_ipc_sandbox ok");
}

/// Astra R1 P1-4 (`hostUsers: false` + `shareProcessNamespace`): the pod
/// PID namespace is created inside — and owned by (`NS_GET_USERNS`) — the
/// pod's user namespace pinned at `<sandbox>/user`, never the host's; its
/// reaper runs as the pod's mapped 65535 (host `host_start + 65535`) with no
/// capabilities, and user-namespaced containers share it with each other.
fn userns_shared_pid_namespace() {
    use std::os::unix::fs::MetadataExt;
    let mut s = stack("usernspid", &[]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let root = make_rootfs(&s.dir);
    let mapping = rustkube_rt::api::UserNsMapping {
        host_start: 131_072,
        length: 65_536,
    };
    let pod = PodUid::new("usp").unwrap();
    c.create_sandbox(SandboxSpec {
        pod_uid: pod.clone(),
        name: "usp".into(),
        namespace: "default".into(),
        hostname: "usp-host".into(),
        share_pid: true,
        host_network: false,
        host_pid: false,
        host_ipc: false,
        user_ns: Some(mapping),
    })
    .unwrap();
    let dir = s.run_dir.join("sandboxes").join("usp");
    let reaper_leaf = s
        .cgroup
        .as_ref()
        .unwrap()
        .join("pod-usp")
        .join(rustkube_rt::ids::PIDNS_INIT_LEAF);
    let rp: i32 = std::fs::read_to_string(reaper_leaf.join("cgroup.procs"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let id = format!("{0} {0} {0} {0}", 131_072 + 65_535);
    assert_eq!(status_field(rp, "Uid:"), id);
    assert_eq!(status_field(rp, "Gid:"), id);
    for cap in ["CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        assert_eq!(status_field(rp, cap), "0000000000000000", "{cap}");
    }
    assert!(status_field(rp, "NSpid:").ends_with(" 1"));
    assert_reaper_mount_ns_is_empty(rp);
    let pid_ns = std::fs::File::open(format!("/proc/{rp}/ns/pid")).unwrap();
    let owner = rustkube_rt::sys::ns_get_userns(&pid_ns).unwrap();
    let owner = rustix::fs::fstat(&owner).unwrap();
    let pin = std::fs::metadata(dir.join("user")).unwrap();
    assert_eq!(
        (owner.st_dev, owner.st_ino),
        (pin.dev(), pin.ino()),
        "the pod PID namespace is owned by the pod user namespace"
    );
    let host_user = std::fs::metadata("/proc/self/ns/user").unwrap();
    assert_ne!(
        owner.st_ino,
        host_user.ino(),
        "never the host user namespace"
    );

    let rootfs = root.to_string_lossy().into_owned();
    let a = s.run_sh(
        &mut c,
        &pod,
        "usp-a",
        "trap 'exit 0' TERM; sleep 91836 & wait",
        |sp| {
            sp.rootfs.clone_from(&rootfs);
            sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
        },
    );
    let a_pid = c.container_status(a).unwrap().pid;
    assert_eq!(
        std::fs::read_link(format!("/proc/{a_pid}/ns/pid")).unwrap(),
        std::fs::read_link(format!("/proc/{rp}/ns/pid")).unwrap(),
        "user-namespaced container joined the pod PID namespace"
    );
    let log = run_pid_probe(&mut s, &mut c, &mut ev, &pod, "usp-b", &root, "91836", None);
    for want in ["PEER_SEEN", "PID1_REAPER", "PID1_ROOT_DENIED", "ZOMBIES=0"] {
        assert!(log.contains(want), "missing {want}: {log}");
    }
    c.stop_sandbox(&pod, 0).unwrap();
    assert!(!reaper_leaf.exists());
    c.remove_sandbox(&pod).unwrap();
    assert!(!dir.exists());
    println!("RK e2e userns_shared_pid_namespace ok");
}

/// Bug 3 (`kubectl debug -it --target=app`: exit 129 with empty attach
/// output AND empty logs): a `tty` + `stdin` ephemeral container joining a
/// target's PID namespace owns its terminal session — interactive input
/// reaches it through attach, its output reaches both the attach stream and
/// the CRI log, and it exits with its own code (never `SIGHUP`ed when the
/// host-PID-namespace `init` exits after the commit).
fn ephemeral_target_tty_attach_and_logs() {
    let mut s = stack("pidtty", &[]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let root = make_rootfs(&s.dir);
    let rootfs = root.to_string_lossy().into_owned();
    let pod = Stack::sandbox(&mut c, "ptt", "ptt-host");
    let target = s.run_sh(
        &mut c,
        &pod,
        "app",
        "trap 'exit 0' TERM; sleep 91830 & wait",
        |sp| {
            sp.rootfs.clone_from(&rootfs);
            sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
        },
    );
    let script = "[ -t 0 ] && [ -t 1 ] && echo IS_TTY; \
        echo \"SID_OK=$( [ \"$(cut -d' ' -f6 /proc/$$/stat)\" = \"$$\" ] && echo 1 || echo 0)\"; \
        read line; echo \"GOT=$line\"; \
        for p in /proc/[0-9]*/cmdline; do tr '\\0' ' ' < \"$p\" 2>/dev/null; echo; done | \
        grep -q 91830 && echo TARGET_PIDNS_OK; exit 7";
    let dbg = s.run_sh(&mut c, &pod, "dbg1", script, |sp| {
        sp.rootfs.clone_from(&rootfs);
        sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
        sp.tty = true;
        sp.stdin = true;
        sp.pid_target = Some(target);
    });
    // Pre-fix the payload was SIGHUPed (exit 129) before printing anything.
    Stack::wait_log(&mut c, dbg, "SID_OK=");
    let at = c.attach_streams(dbg, true).unwrap();
    let stdin = at
        .stdin
        .expect("tty + stdin: attach stdin is the pty master");
    rustix::io::write(&stdin, b"hello-from-attach\n").unwrap();
    let out = read_until(at.stdout, "TARGET_PIDNS_OK", Duration::from_secs(15));
    let ex = wait_exit(&mut ev, dbg, Duration::from_secs(15));
    assert_eq!(
        (exit_of(&ex).code, exit_of(&ex).signal),
        (7, 0),
        "ephemeral tty payload was signalled (SIGHUP = 129): {ex:?}\nattach: {out:?}"
    );
    for want in ["GOT=hello-from-attach", "TARGET_PIDNS_OK"] {
        assert!(out.contains(want), "attach output missing {want}: {out:?}");
    }
    let path = c.container_status(dbg).unwrap().log_path;
    assert!(
        wait_until(Duration::from_secs(5), || std::fs::read_to_string(&path)
            .is_ok_and(|t| t.contains("TARGET_PIDNS_OK"))),
        "CRI log of the ephemeral container is empty/incomplete: {:?}",
        std::fs::read_to_string(&path)
    );
    let log = std::fs::read_to_string(&path).unwrap();
    for want in ["IS_TTY", "SID_OK=1", "GOT=hello-from-attach"] {
        assert!(log.contains(want), "CRI log missing {want}: {log}");
    }
    println!("RK e2e ephemeral_target_tty_attach_and_logs ok");
}

fn main() -> ExitCode {
    if let Some(code) = common::maybe_run_anchor() {
        return code;
    }
    let required = ["RK_RT_REQUIRE_E2E", "RK_REQUIRE_PRIVILEGED"]
        .iter()
        .any(|k| std::env::var(k).as_deref() == Ok("1"));
    if !required && !common::listing() {
        println!("e2e: skipped (set RK_RT_REQUIRE_E2E=1 on a privileged cgroup v2 host)");
        return ExitCode::SUCCESS;
    }
    if !common::listing()
        && (!rustix::process::geteuid().is_root()
            || !Path::new("/sys/fs/cgroup/cgroup.controllers").exists())
    {
        println!("e2e: REQUIRED but not root on cgroup v2");
        return ExitCode::FAILURE;
    }
    common::run_cases(&[
        ("teardown_mount_guards", teardown_mount_guards),
        ("ec2_exit_codes_oom_cleanup", ec2_exit_codes_oom_cleanup),
        ("ec2_rootfs_identity_exec", ec2_rootfs_identity_exec),
        (
            "exec_relay_outside_container_cgroup",
            exec_relay_outside_container_cgroup,
        ),
        ("apparmor_profile_enforced", apparmor_profile_enforced),
        ("volume_bind_mounts", volume_bind_mounts),
        ("volume_mount_propagation", volume_mount_propagation),
        ("privileged_host_dev_volume", privileged_host_dev_volume),
        ("privileged_host_devices", privileged_host_devices),
        ("device_cgroup_owned_query", device_cgroup_owned_query),
        ("device_cgroup_default_deny", device_cgroup_default_deny),
        ("device_cgroup_fallback", device_cgroup_fallback),
        ("hostpath_device_nodes_devcg", hostpath_device_nodes_devcg),
        ("allocated_devices_devcg", allocated_devices_devcg),
        (
            "host_path_passed_fd_confinement_symlink_and_mountinfo",
            host_path_passed_fd_confinement_symlink_and_mountinfo,
        ),
        (
            "systemd_logs_passed_fd_attach_failure_aborts_before_payload",
            systemd_logs_passed_fd_attach_failure_aborts_before_payload,
        ),
        ("ec1_crash_recovery", ec1_crash_recovery),
        ("journal_rollback_quarantine", journal_rollback_quarantine),
        ("ec3_journal_replay", ec3_journal_replay),
        ("cri_rotation", cri_rotation),
        ("exec_mount_ns_confinement", exec_mount_ns_confinement),
        (
            "log_incomplete_survives_restart",
            log_incomplete_survives_restart,
        ),
        (
            "orphan_pod_cgroup_and_legacy_leaf",
            orphan_pod_cgroup_and_legacy_leaf,
        ),
        ("resize_in_place", resize_in_place),
        ("cgroup2_view_and_live_resize", cgroup2_view_and_live_resize),
        (
            "privileged_divides_its_cgroup",
            privileged_divides_its_cgroup,
        ),
        (
            "ephemeral_target_pid_namespace",
            ephemeral_target_pid_namespace,
        ),
        (
            "ephemeral_target_confinement_and_seccomp",
            ephemeral_target_confinement_and_seccomp,
        ),
        (
            "userns_idmapped_rootfs_and_volume",
            userns_idmapped_rootfs_and_volume,
        ),
        ("host_network_sandbox", host_network_sandbox),
        ("shared_pid_namespace_sandbox", shared_pid_namespace_sandbox),
        ("host_pid_and_ipc_sandbox", host_pid_and_ipc_sandbox),
        ("userns_shared_pid_namespace", userns_shared_pid_namespace),
        (
            "ephemeral_target_tty_attach_and_logs",
            ephemeral_target_tty_attach_and_logs,
        ),
        (
            "nonroot_reopen_dev_stdout_stderr",
            nonroot_reopen_dev_stdout_stderr,
        ),
    ])
}

/// Wave 5 Issue 2: non-root container (UID/GID 101, `readOnlyRootFilesystem`,
/// `noNewPrivs`, `drop ALL`, `RuntimeDefault` seccomp) explicitly reopening
/// `/dev/stdout` and `/dev/stderr` (`open(..., O_WRONLY|O_APPEND|O_CREAT)`) as
/// Alpine Nginx does must succeed without `EACCES`, deliver both streams into
/// the CRI log, work under `exec` as well, and clean up cleanly.
fn nonroot_reopen_dev_stdout_stderr() {
    let mut s = stack("nonroot-stdio", &[]);
    let mut c = s.client();
    let mut ev = s.client();
    ev.subscribe(0).unwrap();
    let root = make_rootfs(&s.dir);
    let pod = Stack::sandbox(&mut c, "p-nonroot-stdio", "nonroot-stdio");
    let id = s.run_sh(
        &mut c,
        &pod,
        "nginx-like",
        "echo reopen-stdout-ok >> /dev/stdout && echo reopen-stderr-ok >> /dev/stderr && exit 0",
        |sp| {
            sp.rootfs = root.to_string_lossy().into_owned();
            sp.readonly_rootfs = true;
            sp.uid = 101;
            sp.gid = 101;
            sp.no_new_privs = true;
            sp.capabilities = 0;
            sp.seccomp_profile = rustkube_rt::api::SeccompProfile::RuntimeDefault;
            sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
        },
    );
    let e = exit_of(&wait_exit(&mut ev, id, Duration::from_secs(10)));
    let log = c.container_status(id).unwrap().log_path;
    assert!(wait_until(Duration::from_secs(3), || {
        std::fs::read_to_string(&log)
            .is_ok_and(|l| l.contains("reopen-stdout-ok") && l.contains("reopen-stderr-ok"))
    }));
    let text = std::fs::read_to_string(&log).unwrap();
    assert_eq!(e.code, 0, "expected exit 0, log:\n{text}");
    assert!(
        text.contains(" stdout F reopen-stdout-ok\n"),
        "missing stdout line in CRI log:\n{text}"
    );
    assert!(
        text.contains(" stderr F reopen-stderr-ok\n"),
        "missing stderr line in CRI log:\n{text}"
    );
    c.remove_container(id).unwrap();

    // Also verify `exec` into a running non-root container can reopen /dev/stdout & /dev/stderr.
    let sleeper = s.run_sh(
        &mut c,
        &pod,
        "sleeper",
        "trap 'exit 0' TERM; while :; do sleep 1; done",
        |sp| {
            sp.rootfs = root.to_string_lossy().into_owned();
            sp.readonly_rootfs = true;
            sp.uid = 101;
            sp.gid = 101;
            sp.no_new_privs = true;
            sp.capabilities = 0;
            sp.seccomp_profile = rustkube_rt::api::SeccompProfile::RuntimeDefault;
            sp.env.push("PATH=/usr/sbin:/usr/bin:/sbin:/bin".into());
        },
    );
    let mut ex = c
        .exec(
            sleeper,
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo exec-stdout-ok >> /dev/stdout && echo exec-stderr-ok >> /dev/stderr".into(),
            ],
            false,
        )
        .unwrap();
    let err = read_all(ex.stdio.remove(2));
    let out = read_all(ex.stdio.remove(1));
    assert_eq!(ex.wait(Duration::from_secs(5)), Some(0));
    assert_eq!(
        out.trim(),
        "exec-stdout-ok",
        "exec stdout={out:?} stderr={err:?}"
    );
    assert_eq!(
        err.trim(),
        "exec-stderr-ok",
        "exec stdout={out:?} stderr={err:?}"
    );

    c.stop_container(sleeper, 2000).unwrap();
    wait_exit(&mut ev, sleeper, Duration::from_secs(10));
    c.remove_container(sleeper).unwrap();
    c.stop_sandbox(&pod, 2000).unwrap();
    c.remove_sandbox(&pod).unwrap();
    println!("RK e2e nonroot_reopen_dev_stdout_stderr ok");
}
