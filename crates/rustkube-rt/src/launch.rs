//! `rustkube-launch`: transient, single-threaded launcher (zero resident shims).
//!
//! Modes (`argv[1]`):
//!
//! * `container` — rt passes a `SOCK_SEQPACKET` socket as **stdin**. The launcher
//!   joins the container's cgroup v2 leaf (limits written first; it remembers its
//!   original cgroup for rollback), `setns`es into the pod sandbox's pinned
//!   `net`/`ipc`/`uts` namespaces, `unshare(CLONE_NEWPID)`, creates the stdout/stderr
//!   pipes plus a `CLOEXEC` status pipe, and spawns `/proc/self/exe init …` as pid 1
//!   of the new pid namespace. `init` builds the container (below) and `execve`s the
//!   payload; the status pipe reads EOF exactly when that `execve` succeeded (the
//!   `CLOEXEC` write end vanishes), or carries the setup error text. The launcher
//!   then sends `Launched{pid, applied}` + `SCM_RIGHTS[pidfd, stdout_r, stderr_r]`
//!   and **holds the payload uncommitted** (its leaf rollback armed) until rt answers
//!   with the 1-record commit ACK ([`COMMIT`]) — which rt sends only after the anchor's
//!   `StoreAck`, local epoll adoption and the `ContainerStarted` journal append all
//!   succeeded. EOF, an error or a timeout instead of the ACK (rt died or failed)
//!   ⇒ `SIGKILL` + reap the payload, `cgroup.kill` + `rmdir` its leaf. After the ACK the
//!   launcher **exits**; the container reparents to the anchor.
//! * `init` (internal) — `unshare(CLONE_NEWNS [| CLONE_NEWCGROUP])`, `/` → `MS_PRIVATE`;
//!   with a rootfs: recursive self-bind, fresh `proc`, `tmpfs` `/dev`
//!   (`nosuid,nodev,noexec`) with bind-mounted `null zero full random urandom tty`
//!   (separate bind mounts of the host nodes, so they keep working under the tmpfs's
//!   `MS_NODEV`, while any node `mknod`ed onto `/dev` is unusable), `/dev/shm`,
//!   read-only `sysfs`, then `pivot_root(".", ".")` + lazy unmount of the old root;
//!   without one (host-binary mode) a fresh `/proc` over the host's in the private
//!   mount namespace. Then the optional read-only root: `/` **and every submount**
//!   listed in `/proc/self/mountinfo` (except the `/proc` and `/dev` trees) is
//!   `MS_REMOUNT|MS_BIND|MS_RDONLY`ed with its existing `nosuid/nodev/noexec/atime`
//!   flags preserved (`readonly_rootfs` without a rootfs is refused, never reported as
//!   applied). Then `chdir`, capability bounding/permitted/effective/inheritable
//!   (+ ambient for non-root) sets, `setgroups`/`setgid`/`setuid`,
//!   `PR_SET_NO_NEW_PRIVS`, and `execve` with exactly the spec's environment.
//! * `exec` — rt sends the target container's pidfd (+ pid) over the stdin socket. The
//!   launcher opens `/proc/<pid>` (then proves via the pidfd that the pid was not
//!   recycled) and its `ns/{net,ipc,uts,pid,mnt[,cgroup]}` fds — this works on every
//!   kernel with `setns(2)`, no `setns(pidfd)`/6.13+ needed — joins the container's
//!   leaf, turns itself **non-dumpable** (`PR_SET_DUMPABLE = 0`), and only then
//!   `setns`es into every namespace except `mnt`. It then `fork`s **itself**
//!   ([`crate::sys::spawn_forked`]; the launcher is single-threaded) — no helper is
//!   `execve`d, so dumpability is never reset and the child enters the container's pid
//!   namespace already non-dumpable, with zero container-supplied libraries mapped
//!   (`ld.so`/`libc` were loaded from the *host* when the launcher itself started).
//!   Everything the forked child needs (`CString`s, argv/envp, the supplementary group
//!   slice, `cap_last_cap`, a `CLOEXEC` report pipe) is built **before** `fork`; the
//!   child then issues raw syscalls only (zero heap allocation, async-signal-safe) and
//!   reports a failure as a fixed 8-byte [`ChildErr`] (`stage`, `errno`). The child
//!   checks `PR_GET_DUMPABLE == 0`, `setns(mnt_fd, CLONE_NEWNS)` (root + cwd become the
//!   container's), checks again, closes the fd, `setsid`, takes the controlling tty,
//!   `chdir(working_dir)`, and applies the identity (bounding set, groups/gid/uid,
//!   capabilities, `PR_SET_NO_NEW_PRIVS`). The kernel resets the dumpable flag to
//!   `fs.suid_dumpable` on every euid/egid change, so the child re-sets
//!   `PR_SET_DUMPABLE = 0` and re-verifies it right after `setgid`, right after
//!   `setuid`, and once more immediately before std's `execve` of the user command —
//!   the first container-supplied code, loaded by the container's own `ld.so` under
//!   the container's uid/caps. A setup error or a failed `execve` comes back through
//!   std's `CLOEXEC` error pipe and fails the launch. Only then does the launcher hand
//!   back `SCM_RIGHTS[pidfd, stdin_w, stdout_r, stderr_r]` (or `[pidfd, pty_master]`)
//!   with [`EXEC_NONDUMPABLE_VERIFIED`] in `aux`, and wait for the same commit ACK (EOF
//!   ⇒ `SIGKILL` + reap the session).
//! * `sandbox` — `unshare(NET|IPC|UTS)`, `sethostname`, and bind-mounts
//!   `/proc/self/ns/{net,ipc,uts}` onto `<dir>/{net,ipc,uts}` (`nsfs` pins: zero pause
//!   processes), then exits.
//!
//! Rollback: any failure after the payload exists (`init` error, `pidfd_open`, the
//! `Launched` send) `SIGKILL`s and reaps it, moves the launcher back to its original
//! cgroup, writes `cgroup.kill` and removes the leaf — nothing untracked survives.

use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use rustix::mount::{MountFlags, MountPropagationFlags, UnmountFlags};
use rustix::process::{Pid, PidfdFlags};
use rustix::thread::{CapabilitySet, CapabilitySets, LinkNameSpaceType, UnshareFlags};

use crate::cgroup::{self, LeafLimits};
use crate::ids::ContainerId;
use crate::sys;
use crate::wire::{self, Msg, Op};

/// Isolation level.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Isolation {
    /// Real namespaces + cgroup leaves (requires root).
    Full,
    /// Plain host processes (unprivileged test mode): no namespaces, no cgroups, no
    /// rootfs. Still pidfd + pipes + anchor + journal.
    None,
}

impl Isolation {
    /// CLI token.
    #[must_use]
    pub fn as_arg(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::None => "none",
        }
    }

    /// Parses a CLI token.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "full" => Some(Self::Full),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// `Launched.aux` bits for namespaces / rootfs (cgroup bits live in
/// [`cgroup::applied`]).
pub mod applied {
    /// Joined the sandbox network namespace.
    pub const NET: u32 = 1;
    /// Joined the sandbox UTS namespace.
    pub const UTS: u32 = 1 << 1;
    /// Joined the sandbox IPC namespace.
    pub const IPC: u32 = 1 << 2;
    /// New pid namespace (container is its pid 1).
    pub const PID: u32 = 1 << 3;
    /// New mount namespace (done by `init`).
    pub const MNT: u32 = 1 << 4;
    /// New cgroup namespace (done by `init`, only with a cgroup leaf).
    pub const CGROUPNS: u32 = 1 << 5;
    /// `pivot_root` into a rootfs.
    pub const ROOTFS: u32 = 1 << 11;
    /// Read-only root.
    pub const READONLY: u32 = 1 << 12;

    /// Human-readable list of all applied bits.
    #[must_use]
    pub fn describe(f: u32) -> String {
        const NAMES: [(u32, &str); 12] = [
            (NET, "net"),
            (UTS, "uts"),
            (IPC, "ipc"),
            (PID, "pid"),
            (MNT, "mnt"),
            (CGROUPNS, "cgroupns"),
            (crate::cgroup::applied::LEAF, "cgroup-leaf"),
            (crate::cgroup::applied::MEMORY_MAX, "memory.max"),
            (crate::cgroup::applied::PIDS_MAX, "pids.max"),
            (crate::cgroup::applied::CPU_MAX, "cpu.max"),
            (ROOTFS, "rootfs"),
            (READONLY, "readonly"),
        ];
        let v: Vec<&str> = NAMES
            .iter()
            .filter(|(b, _)| f & b != 0)
            .map(|&(_, n)| n)
            .collect();
        if v.is_empty() {
            "none".to_owned()
        } else {
            v.join(",")
        }
    }
}

/// `PATH` used when the spec's environment has none.
pub const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Exit code of `init` when container setup fails.
pub const SETUP_FAILED_EXIT: u8 = 126;
/// Exit code of `init` when `execve` fails (`ENOENT`).
pub const EXEC_NOT_FOUND_EXIT: u8 = 127;
/// Namespaces pinned per sandbox.
pub const SANDBOX_NAMESPACES: [(&str, LinkNameSpaceType); 3] = [
    ("net", LinkNameSpaceType::Network),
    ("ipc", LinkNameSpaceType::InterProcessCommunication),
    ("uts", LinkNameSpaceType::HostNameAndNISDomainName),
];
/// `Launched.aux` bit of an `exec` session (bit 0 is `tty`): every
/// `PR_GET_DUMPABLE == 0` checkpoint passed — before `setns(pid)`, before `fork`, in
/// the child after `fork`, after `setns(mnt)`, after `setgid`, after `setuid` and
/// right before the user command's `execve` (set only once std reported that `execve`
/// succeeded, which implies the final post-identity check passed).
pub const EXEC_NONDUMPABLE_VERIFIED: u32 = 1 << 1;
/// How long the launcher waits for `init` to report setup success.
const INIT_STATUS_TIMEOUT_SECS: i64 = 15;
/// How long a launcher holds an uncommitted payload waiting for rt's commit ACK.
pub const COMMIT_TIMEOUT_MS: i64 = 60_000;
/// The commit ACK rt sends the launcher (`Op::StoreAck` for the launched id + pid).
pub const COMMIT: wire::Op = wire::Op::StoreAck;

/// Everything a launcher mode needs; serialized as CLI flags by rt.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LaunchSpec {
    /// Container id.
    pub id: Option<ContainerId>,
    /// Isolation (`None` ⇒ default `Full`).
    pub isolation: Option<Isolation>,
    /// Sandbox dir holding pinned `net`/`ipc`/`uts` ns files.
    pub sandbox: Option<PathBuf>,
    /// cgroup leaf path.
    pub cgroup: Option<PathBuf>,
    /// Leaf limits.
    pub limits: LeafLimits,
    /// Rootfs (`None` = host-binary mode).
    pub rootfs: Option<PathBuf>,
    /// Read-only root.
    pub readonly_rootfs: bool,
    /// Working directory.
    pub workdir: Option<PathBuf>,
    /// uid.
    pub uid: Option<u32>,
    /// gid.
    pub gid: Option<u32>,
    /// Supplementary groups.
    pub groups: Vec<u32>,
    /// `PR_SET_NO_NEW_PRIVS`.
    pub no_new_privs: bool,
    /// Capability bitmask to keep (`None` = leave capabilities untouched).
    pub caps: Option<u64>,
    /// `KEY=VALUE` environment.
    pub env: Vec<OsString>,
    /// Bind mounts `(host_path, container_path, read_only)`.
    pub mounts: Vec<(PathBuf, PathBuf, bool)>,
    /// Allocate a pty (`exec` only).
    pub tty: bool,
    /// Sandbox hostname (`sandbox` only).
    pub hostname: Option<String>,
    /// Payload argv.
    pub argv: Vec<OsString>,
}

fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, m.to_owned())
}

fn num<T: std::str::FromStr>(v: Option<OsString>, what: &str) -> io::Result<T> {
    v.and_then(|v| v.to_str().and_then(|s| s.parse().ok()))
        .ok_or_else(|| bad(what))
}

impl LaunchSpec {
    /// Effective isolation.
    #[must_use]
    pub fn iso(&self) -> Isolation {
        self.isolation.unwrap_or(Isolation::Full)
    }

    /// Parses launcher flags (everything after the mode word).
    ///
    /// # Errors
    /// Usage errors.
    pub fn parse(args: impl IntoIterator<Item = OsString>) -> io::Result<Self> {
        let mut s = Self::default();
        let mut it = args.into_iter();
        while let Some(a) = it.next() {
            let flag = a.to_str().unwrap_or("");
            if flag == "--" {
                break;
            }
            s.parse_flag(flag, &mut it)?;
        }
        s.argv = it.collect();
        Ok(s)
    }

    fn parse_flag(&mut self, flag: &str, it: &mut dyn Iterator<Item = OsString>) -> io::Result<()> {
        let path = |v: Option<OsString>| v.map(PathBuf::from).ok_or_else(|| bad("missing path"));
        match flag {
            "--id" => {
                let v = it.next().ok_or_else(|| bad("--id"))?;
                self.id = Some(
                    ContainerId::new(v.to_str().unwrap_or("")).ok_or_else(|| bad("bad --id"))?,
                );
            }
            "--isolation" => {
                let v = it.next().ok_or_else(|| bad("--isolation"))?;
                self.isolation = Some(
                    Isolation::parse(v.to_str().unwrap_or(""))
                        .ok_or_else(|| bad("bad --isolation"))?,
                );
            }
            "--sandbox" => self.sandbox = Some(path(it.next())?),
            "--cgroup" => self.cgroup = Some(path(it.next())?),
            "--rootfs" => self.rootfs = Some(path(it.next())?),
            "--workdir" => self.workdir = Some(path(it.next())?),
            "--memory-max" => self.limits.memory_max = num(it.next(), "--memory-max")?,
            "--pids-max" => self.limits.pids_max = num(it.next(), "--pids-max")?,
            "--cpu-quota-us" => self.limits.cpu_quota_us = num(it.next(), "--cpu-quota-us")?,
            "--cpu-period-us" => self.limits.cpu_period_us = num(it.next(), "--cpu-period-us")?,
            "--uid" => self.uid = Some(num(it.next(), "--uid")?),
            "--gid" => self.gid = Some(num(it.next(), "--gid")?),
            "--group" => self.groups.push(num(it.next(), "--group")?),
            "--caps" => {
                let v = it.next().ok_or_else(|| bad("--caps"))?;
                let hex = v.to_str().unwrap_or("").trim_start_matches("0x");
                self.caps = Some(u64::from_str_radix(hex, 16).map_err(|_| bad("bad --caps"))?);
            }
            "--env" => self.env.push(it.next().ok_or_else(|| bad("--env"))?),
            "--mount-ro" => {
                let src = path(it.next())?;
                let dst = path(it.next())?;
                self.mounts.push((src, dst, true));
            }
            "--mount-rw" => {
                let src = path(it.next())?;
                let dst = path(it.next())?;
                self.mounts.push((src, dst, false));
            }
            "--hostname" => {
                let v = it.next().ok_or_else(|| bad("--hostname"))?;
                self.hostname = Some(v.into_string().map_err(|_| bad("bad --hostname"))?);
            }
            "--readonly-rootfs" => self.readonly_rootfs = true,
            "--no-new-privs" => self.no_new_privs = true,
            "--tty" => self.tty = true,
            _ => return Err(bad("unknown launcher argument")),
        }
        Ok(())
    }

    /// Serializes back to flags (inverse of [`Self::parse`]).
    #[must_use]
    pub fn to_args(&self) -> Vec<OsString> {
        let mut a: Vec<OsString> = Vec::new();
        let mut kv = |k: &str, v: &OsStr| {
            a.push(k.into());
            a.push(v.to_owned());
        };
        if let Some(id) = &self.id {
            kv("--id", id.as_str().as_ref());
        }
        if let Some(i) = self.isolation {
            kv("--isolation", i.as_arg().as_ref());
        }
        for (k, p) in [
            ("--sandbox", &self.sandbox),
            ("--cgroup", &self.cgroup),
            ("--rootfs", &self.rootfs),
            ("--workdir", &self.workdir),
        ] {
            if let Some(p) = p {
                kv(k, p.as_os_str());
            }
        }
        let l = &self.limits;
        for (k, v, on) in [
            ("--memory-max", l.memory_max.to_string(), l.memory_max > 0),
            ("--pids-max", l.pids_max.to_string(), l.pids_max > 0),
            (
                "--cpu-quota-us",
                l.cpu_quota_us.to_string(),
                l.cpu_quota_us > 0,
            ),
            (
                "--cpu-period-us",
                l.cpu_period_us.to_string(),
                l.cpu_period_us > 0,
            ),
        ] {
            if on {
                kv(k, v.as_ref());
            }
        }
        if let Some(u) = self.uid {
            kv("--uid", u.to_string().as_ref());
        }
        if let Some(g) = self.gid {
            kv("--gid", g.to_string().as_ref());
        }
        for g in &self.groups {
            kv("--group", g.to_string().as_ref());
        }
        if let Some(c) = self.caps {
            kv("--caps", format!("{c:x}").as_ref());
        }
        for e in &self.env {
            kv("--env", e);
        }
        if let Some(h) = &self.hostname {
            kv("--hostname", h.as_ref());
        }
        for (src, dst, ro) in &self.mounts {
            a.push(if *ro { "--mount-ro" } else { "--mount-rw" }.into());
            a.push(src.as_os_str().to_owned());
            a.push(dst.as_os_str().to_owned());
        }
        for (k, on) in [
            ("--readonly-rootfs", self.readonly_rootfs),
            ("--no-new-privs", self.no_new_privs),
            ("--tty", self.tty),
        ] {
            if on {
                a.push(k.into());
            }
        }
        a.push("--".into());
        a.extend(self.argv.iter().cloned());
        a
    }
}

// ---------------------------------------------------------------------------
// container mode
// ---------------------------------------------------------------------------

struct LeafGuard {
    leaf: PathBuf,
    original: Option<PathBuf>,
}

impl LeafGuard {
    /// Creates + limits + joins the leaf; remembers the original cgroup for rollback.
    /// Any failure after `mkdir` (e.g. a limit the host cannot apply) rolls the leaf
    /// back before returning, so a refused launch never leaks an empty leaf.
    fn join(leaf: &Path, limits: &LeafLimits) -> io::Result<(Self, u32)> {
        let original = cgroup::self_cgroup()
            .map(|rel| Path::new(crate::rt::CGROUP_ROOT).join(rel.trim_start_matches('/')));
        match std::fs::create_dir(leaf) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        let guard = Self {
            leaf: leaf.to_path_buf(),
            original,
        };
        let joined = cgroup::apply_limits(leaf, limits).and_then(|f| {
            std::fs::write(leaf.join("cgroup.procs"), "0")?;
            Ok(f)
        });
        match joined {
            Ok(f) => Ok((guard, f | cgroup::applied::LEAF)),
            Err(e) => {
                guard.rollback();
                Err(e)
            }
        }
    }

    /// Rollback: leave the leaf, kill whatever is in it, remove it.
    #[cold]
    #[inline(never)]
    fn rollback(&self) {
        if let Some(orig) = &self.original {
            let _ = std::fs::write(orig.join("cgroup.procs"), "0");
        }
        let _ = cgroup::kill_all(&self.leaf);
        for _ in 0..200 {
            if cgroup::try_remove(&self.leaf).is_ok_and(|r| r != cgroup::Removal::Busy) {
                return;
            }
            wait_readable(None, 5);
        }
    }
}

fn join_sandbox(dir: &Path) -> io::Result<u32> {
    let mut f = 0;
    for (k, (name, ty)) in SANDBOX_NAMESPACES.iter().enumerate() {
        let fd = rustix::fs::open(
            dir.join(name),
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        rustix::thread::move_into_link_name_space(fd.as_fd(), Some(*ty))?;
        f |= 1 << k;
    }
    Ok(f)
}

/// Waits up to `ms` for `fd` to become readable (`None`: plain sleep via `poll`).
fn wait_readable(fd: Option<BorrowedFd<'_>>, ms: i64) -> bool {
    let ts = rustix::event::Timespec {
        tv_sec: ms / 1000,
        tv_nsec: (ms % 1000) * 1_000_000,
    };
    match fd {
        Some(fd) => {
            let mut p = [rustix::event::PollFd::new(
                &fd,
                rustix::event::PollFlags::IN,
            )];
            rustix::event::poll(&mut p, Some(&ts)).is_ok_and(|n| n > 0)
        }
        None => {
            let _ = rustix::event::poll(&mut [], Some(&ts));
            false
        }
    }
}

/// Reads the `init` status pipe: `Ok(())` on EOF without data (execve succeeded).
fn read_init_status(st_r: &OwnedFd) -> io::Result<()> {
    if !wait_readable(Some(st_r.as_fd()), INIT_STATUS_TIMEOUT_SECS * 1000) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "init setup timed out",
        ));
    }
    let mut msg = Vec::new();
    let mut f = std::fs::File::from(st_r.try_clone()?);
    let _ = Read::take(&mut f, 4096).read_to_end(&mut msg);
    if msg.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(String::from_utf8_lossy(&msg).into_owned()))
    }
}

/// Waits for rt's commit ACK for `(id, pid)` on `sock`.
///
/// # Errors
/// EOF (rt died or rolled back), a foreign record, or [`COMMIT_TIMEOUT_MS`].
fn await_commit(sock: BorrowedFd<'_>, id: ContainerId, pid: i32) -> io::Result<()> {
    if !wait_readable(Some(sock), COMMIT_TIMEOUT_MS) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "no commit ack from rt",
        ));
    }
    match wire::recv(sock)? {
        Some((m, _)) if m.op == COMMIT && m.id == id && m.pid == pid => Ok(()),
        Some(_) => Err(bad("unexpected record instead of commit ack")),
        None => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "rt closed the launcher socket before committing",
        )),
    }
}

/// `container` mode.
///
/// # Errors
/// Any setup failure, or no commit ACK (after rollback: payload killed + reaped, leaf
/// `cgroup.kill`ed and removed); rt sees EOF without `Launched` or keeps its own
/// rollback.
pub fn run_container(sock: BorrowedFd<'_>, spec: &LaunchSpec) -> io::Result<()> {
    let id = spec.id.ok_or_else(|| bad("missing --id"))?;
    let full = spec.iso() == Isolation::Full;
    if !full && (spec.rootfs.is_some() || spec.cgroup.is_some() || spec.sandbox.is_some()) {
        return Err(bad("--isolation none cannot use rootfs/cgroup/sandbox"));
    }
    let mut f = 0;
    let leaf = match &spec.cgroup {
        Some(p) => {
            let (g, bits) = LeafGuard::join(p, &spec.limits)?;
            f |= bits;
            Some(g)
        }
        None => None,
    };
    let res = launch_payload(sock, spec, id, full, f);
    if res.is_err() {
        if let Some(g) = &leaf {
            g.rollback();
        }
    }
    res
}

fn launch_payload(
    sock: BorrowedFd<'_>,
    spec: &LaunchSpec,
    id: ContainerId,
    full: bool,
    mut f: u32,
) -> io::Result<()> {
    if spec.readonly_rootfs && spec.rootfs.is_none() {
        return Err(bad("readonly_rootfs requires a rootfs"));
    }
    if full {
        if let Some(dir) = &spec.sandbox {
            f |= join_sandbox(dir)?;
        }
        sys::unshare_namespaces(UnshareFlags::NEWPID)?;
        // Reported only because `init` succeeding (status EOF) proves it ran exactly
        // these steps: `build_mounts` fails the launch otherwise.
        f |= applied::PID | applied::MNT;
        if spec.cgroup.is_some() {
            f |= applied::CGROUPNS;
        }
        if spec.rootfs.is_some() {
            f |= applied::ROOTFS;
        }
        if spec.readonly_rootfs {
            f |= applied::READONLY;
        }
    }
    let cloexec = rustix::pipe::PipeFlags::CLOEXEC;
    let (out_r, out_w) = rustix::pipe::pipe_with(cloexec)?;
    let (err_r, err_w) = rustix::pipe::pipe_with(cloexec)?;
    let (st_r, st_w) = rustix::pipe::pipe_with(cloexec)?;
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg("init")
        .args(spec.to_args())
        .env_clear()
        .stdin(Stdio::from(st_w))
        .stdout(Stdio::from(out_w))
        .stderr(Stdio::from(err_w));
    let mut child = cmd.spawn()?;
    drop(cmd); // closes our copies of every write end
    let pid = Pid::from_child(&child);
    let pidfd = match rustix::process::pidfd_open(pid, PidfdFlags::empty()) {
        Ok(fd) => fd,
        Err(e) => return Err(kill_child(&mut child, e.into())),
    };
    if let Err(e) = read_init_status(&st_r) {
        return Err(kill_child(&mut child, e));
    }
    let raw_pid = pid.as_raw_nonzero().get();
    let msg = Msg {
        aux: f,
        ..Msg::for_id(Op::Launched, id, raw_pid)
    };
    if let Err(e) = wire::send(sock, &msg, &[pidfd.as_fd(), out_r.as_fd(), err_r.as_fd()]) {
        return Err(kill_child(&mut child, e));
    }
    drop((out_r, err_r)); // rt owns the read ends now
    // Uncommitted until rt's ACK: rt dying here must not leave an untracked payload.
    if let Err(e) = await_commit(sock, id, raw_pid) {
        return Err(kill_child(&mut child, e));
    }
    drop(child); // never waited: the subreaper anchor inherits it when we exit
    Ok(())
}

/// Uncommitted launch: `SIGKILL` + reap the payload (still our child, so the pid cannot
/// have been recycled), then surface `err`.
#[cold]
#[inline(never)]
fn kill_child(child: &mut Child, err: io::Error) -> io::Error {
    let _ = child.kill();
    let _ = child.wait();
    err
}

// ---------------------------------------------------------------------------
// init (pid 1 inside the container, then execve)
// ---------------------------------------------------------------------------

fn ensure_dir(p: &Path) -> io::Result<()> {
    match std::fs::create_dir(p) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e),
        _ => Ok(()),
    }
}

fn ensure_file(p: &Path) -> io::Result<()> {
    match std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(p)
    {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

fn step<T, E: Into<io::Error>>(what: &'static str, r: Result<T, E>) -> io::Result<T> {
    r.map_err(|e| {
        let e: io::Error = e.into();
        io::Error::new(e.kind(), format!("{what}: {e}"))
    })
}

fn setup_dev(root: &Path) -> io::Result<()> {
    let dev = root.join("dev");
    step("mkdir /dev", ensure_dir(&dev))?;
    // `nodev`: a node `mknod`ed onto this tmpfs cannot be opened. The six standard
    // nodes below are *separate bind mounts* of the host's devtmpfs nodes, whose own
    // vfsmounts (not this tmpfs's flags) govern opening them, so they keep working.
    step(
        "mount /dev tmpfs",
        rustix::mount::mount(
            "tmpfs",
            &dev,
            "tmpfs",
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC | MountFlags::STRICTATIME,
            c"mode=755,size=65536k",
        ),
    )?;
    for n in ["null", "zero", "full", "random", "urandom", "tty"] {
        let target = dev.join(n);
        step("create dev node", ensure_file(&target))?;
        step(
            "bind dev node",
            rustix::mount::mount_bind(Path::new("/dev").join(n), &target),
        )?;
    }
    let shm = dev.join("shm");
    step("mkdir /dev/shm", ensure_dir(&shm))?;
    step(
        "mount /dev/shm",
        rustix::mount::mount(
            "shm",
            &shm,
            "tmpfs",
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            c"mode=1777,size=65536k",
        ),
    )?;
    for (name, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        let _ = std::os::unix::fs::symlink(target, dev.join(name));
    }
    Ok(())
}

/// Resolves `container_path` inside `root` without escaping `root` through
/// symlinks (clamping absolute symlink targets like `/var/run -> /run` to
/// `root`). Returns `(host_side_target, in_container_resolved_path)`.
fn resolve_mount_target_in_rootfs(
    root: &Path,
    container_path: &Path,
) -> io::Result<(PathBuf, PathBuf)> {
    use std::collections::VecDeque;
    use std::path::Component;

    let mut pending: VecDeque<OsString> = VecDeque::new();
    for c in container_path.components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(p) => pending.push_back(p.to_os_string()),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(bad("mount destination must be normalized absolute"));
            }
        }
    }
    let mut resolved_parts: Vec<OsString> = Vec::new();
    let mut symlinks_followed = 0u32;
    while let Some(comp) = pending.pop_front() {
        let mut cur = root.to_path_buf();
        for p in &resolved_parts {
            cur.push(p);
        }
        cur.push(&comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                symlinks_followed += 1;
                if symlinks_followed > 40 {
                    return Err(bad("too many levels of symbolic links in mount target"));
                }
                let link = std::fs::read_link(&cur)?;
                let mut extra: Vec<OsString> = Vec::new();
                if link.is_absolute() {
                    resolved_parts.clear();
                }
                for lc in link.components() {
                    match lc {
                        Component::RootDir | Component::CurDir => {}
                        Component::Normal(p) => extra.push(p.to_os_string()),
                        Component::ParentDir => {
                            if extra.pop().is_none() {
                                resolved_parts.pop();
                            }
                        }
                        Component::Prefix(_) => {
                            return Err(bad("invalid symlink target in rootfs"));
                        }
                    }
                }
                for item in extra.into_iter().rev() {
                    pending.push_front(item);
                }
            }
            Ok(_) | Err(_) => {
                resolved_parts.push(comp);
            }
        }
    }
    let mut host_target = root.to_path_buf();
    let mut in_container = PathBuf::from("/");
    for p in &resolved_parts {
        host_target.push(p);
        in_container.push(p);
    }
    Ok((host_target, in_container))
}

fn setup_rootfs(
    root: &Path,
    mounts: &[(PathBuf, PathBuf, bool)],
) -> io::Result<Vec<(PathBuf, bool)>> {
    step(
        "bind rootfs",
        rustix::mount::mount_bind_recursive(root, root),
    )?;
    let proc_dir = root.join("proc");
    step("mkdir /proc", ensure_dir(&proc_dir))?;
    step(
        "mount /proc",
        rustix::mount::mount(
            "proc",
            &proc_dir,
            "proc",
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            None,
        ),
    )?;
    setup_dev(root)?;
    let sys_dir = root.join("sys");
    if ensure_dir(&sys_dir).is_ok() {
        let _ = rustix::mount::mount(
            "sysfs",
            &sys_dir,
            "sysfs",
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC | MountFlags::RDONLY,
            None,
        );
    }
    // Apply container bind mounts in increasing container-path depth order so
    // parent mounts precede nested sub-mounts.
    let mut ordered: Vec<&(PathBuf, PathBuf, bool)> = mounts.iter().collect();
    ordered.sort_by_key(|(_, dst, _)| dst.components().count());
    let mut applied_mounts: Vec<(PathBuf, bool)> = Vec::with_capacity(ordered.len());
    for (src, dst, read_only) in ordered {
        let src_meta = step("stat mount source", std::fs::metadata(src))?;
        let (target, in_container) = step(
            "resolve mount target",
            resolve_mount_target_in_rootfs(root, dst),
        )?;
        if src_meta.is_dir() {
            step("mkdir mount target", std::fs::create_dir_all(&target))?;
        } else {
            if let Some(parent) = target.parent() {
                step("mkdir mount parent", std::fs::create_dir_all(parent))?;
            }
            step("touch mount target", ensure_file(&target))?;
        }
        step("bind mount", rustix::mount::mount_bind(src, &target))?;
        applied_mounts.push((in_container, *read_only));
    }
    step("chdir rootfs", rustix::process::chdir(root))?;
    step("pivot_root", rustix::process::pivot_root(".", "."))?;
    step(
        "umount old root",
        rustix::mount::unmount(".", UnmountFlags::DETACH),
    )?;
    step("chdir /", rustix::process::chdir("/"))?;
    Ok(applied_mounts)
}

fn build_mounts(spec: &LaunchSpec) -> io::Result<()> {
    let mut uf = UnshareFlags::NEWNS;
    if spec.cgroup.is_some() {
        uf |= UnshareFlags::NEWCGROUP;
    }
    step("unshare mnt/cgroup", sys::unshare_namespaces(uf))?;
    step(
        "make / private",
        rustix::mount::mount_change(
            "/",
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        ),
    )?;
    let applied_mounts = match &spec.rootfs {
        Some(root) => setup_rootfs(root, &spec.mounts)?,
        None => {
            if !spec.mounts.is_empty() {
                return Err(bad("mounts require a rootfs"));
            }
            step(
                "mount /proc",
                rustix::mount::mount(
                    "proc",
                    "/proc",
                    "proc",
                    MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
                    None,
                ),
            )?;
            Vec::new()
        }
    };
    let has_ro_mounts = applied_mounts.iter().any(|(_, ro)| *ro);
    if spec.readonly_rootfs || has_ro_mounts {
        if spec.readonly_rootfs && spec.rootfs.is_none() {
            return Err(bad("readonly_rootfs requires a rootfs"));
        }
        let info = step(
            "read mountinfo",
            std::fs::read_to_string("/proc/self/mountinfo"),
        )?;
        let targets = readonly_targets(&info);
        if spec.readonly_rootfs {
            for (point, flags) in &targets {
                let is_rw_mount = applied_mounts.iter().any(|(dst, ro)| !ro && dst == point);
                if is_rw_mount {
                    continue;
                }
                step(
                    "remount read-only",
                    rustix::mount::mount_remount(point, *flags, ""),
                )?;
            }
        } else {
            for (dst, ro) in &applied_mounts {
                if !ro {
                    continue;
                }
                let flags = targets
                    .iter()
                    .find(|(point, _)| point == dst)
                    .map_or(MountFlags::BIND | MountFlags::RDONLY, |(_, f)| *f);
                step(
                    "remount bind read-only",
                    rustix::mount::mount_remount(dst, flags, ""),
                )?;
            }
        }
    }
    Ok(())
}

/// Decodes the octal escapes (`\040` etc.) of a `mountinfo` path field.
#[must_use]
pub fn unescape_mountinfo(field: &str) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let b = field.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let oct = b
            .get(i + 1..i + 4)
            .filter(|d| c == b'\\' && d.iter().all(|x| (b'0'..=b'7').contains(x)))
            .and_then(|d| std::str::from_utf8(d).ok())
            .and_then(|d| u8::from_str_radix(d, 8).ok());
        match oct {
            Some(v) => {
                out.push(v);
                i += 4;
            }
            None => {
                out.push(c);
                i += 1;
            }
        }
    }
    PathBuf::from(OsString::from_vec(out))
}

/// Every mount the read-only root must cover, in `mountinfo` order (parents first):
/// `/` and all submounts except the `/proc` and `/dev` trees (kernel interfaces with
/// their own flags). Each comes with `MS_BIND | MS_RDONLY` plus its current
/// `nosuid`/`nodev`/`noexec`/atime flags, so a remount never *widens* a mount.
#[must_use]
pub fn readonly_targets(mountinfo: &str) -> Vec<(PathBuf, MountFlags)> {
    let mut v = Vec::new();
    for line in mountinfo.lines() {
        let mut it = line.split(' ');
        let (Some(point), Some(opts)) = (it.nth(4), it.next()) else {
            continue;
        };
        let point = unescape_mountinfo(point);
        if ["/proc", "/dev"].iter().any(|skip| point.starts_with(skip)) {
            continue;
        }
        let mut flags = MountFlags::BIND | MountFlags::RDONLY;
        for o in opts.split(',') {
            flags |= match o {
                "nosuid" => MountFlags::NOSUID,
                "nodev" => MountFlags::NODEV,
                "noexec" => MountFlags::NOEXEC,
                "noatime" => MountFlags::NOATIME,
                "nodiratime" => MountFlags::NODIRATIME,
                "relatime" => MountFlags::RELATIME,
                "strictatime" => MountFlags::STRICTATIME,
                _ => MountFlags::empty(),
            };
        }
        v.push((point, flags));
    }
    v
}

fn last_cap() -> u32 {
    std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(40)
        .min(63)
}

/// Post-`fork` / identity checkpoint of the exec child (and of `init`'s identity
/// step). A failure is a fixed-size [`ChildErr`] (`stage` + raw `errno`): building it,
/// and writing its 8-byte record to the report pipe, never touches the heap.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ChildStage {
    /// `PR_GET_DUMPABLE` right after `fork`.
    AfterFork = 1,
    /// `setns(mnt_fd, CLONE_NEWNS)`.
    SetnsMnt = 2,
    /// `PR_GET_DUMPABLE` after `setns(mnt)`.
    AfterSetnsMnt = 3,
    /// `chdir("/")` in the container mount namespace.
    ChdirRoot = 4,
    /// `setsid`.
    Setsid = 5,
    /// `TIOCSCTTY` on the pty slave.
    Tiocsctty = 6,
    /// `chdir(working_dir)`.
    ChdirWorkdir = 7,
    /// `PR_CAPBSET_DROP`.
    DropBounding = 8,
    /// `PR_SET_KEEPCAPS = 1`.
    KeepCaps = 9,
    /// `setgroups`.
    Setgroups = 10,
    /// `setgid`.
    Setgid = 11,
    /// `PR_SET_DUMPABLE = 0` + `PR_GET_DUMPABLE == 0` after `setgid`.
    AfterSetgid = 12,
    /// `setuid`.
    Setuid = 13,
    /// `PR_SET_DUMPABLE = 0` + `PR_GET_DUMPABLE == 0` after `setuid`.
    AfterSetuid = 14,
    /// `capset`.
    Capset = 15,
    /// `PR_SET_KEEPCAPS = 0`.
    KeepCapsOff = 16,
    /// `PR_SET_NO_NEW_PRIVS`.
    NoNewPrivs = 17,
    /// Final `PR_SET_DUMPABLE = 0` + `PR_GET_DUMPABLE == 0` right before `execve`.
    BeforeExec = 18,
}

impl ChildStage {
    const ALL: [Self; 18] = [
        Self::AfterFork,
        Self::SetnsMnt,
        Self::AfterSetnsMnt,
        Self::ChdirRoot,
        Self::Setsid,
        Self::Tiocsctty,
        Self::ChdirWorkdir,
        Self::DropBounding,
        Self::KeepCaps,
        Self::Setgroups,
        Self::Setgid,
        Self::AfterSetgid,
        Self::Setuid,
        Self::AfterSetuid,
        Self::Capset,
        Self::KeepCapsOff,
        Self::NoNewPrivs,
        Self::BeforeExec,
    ];

    /// Stable name (used in error text).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AfterFork => "dumpable check after fork",
            Self::SetnsMnt => "setns mnt",
            Self::AfterSetnsMnt => "dumpable check after setns(mnt)",
            Self::ChdirRoot => "chdir /",
            Self::Setsid => "setsid",
            Self::Tiocsctty => "TIOCSCTTY",
            Self::ChdirWorkdir => "chdir workdir",
            Self::DropBounding => "drop bounding cap",
            Self::KeepCaps => "keepcaps",
            Self::Setgroups => "setgroups",
            Self::Setgid => "setgid",
            Self::AfterSetgid => "non-dumpable after setgid",
            Self::Setuid => "setuid",
            Self::AfterSetuid => "non-dumpable after setuid",
            Self::Capset => "capset",
            Self::KeepCapsOff => "keepcaps off",
            Self::NoNewPrivs => "no_new_privs",
            Self::BeforeExec => "non-dumpable before execve",
        }
    }

    /// Inverse of `self as u32`.
    #[must_use]
    pub fn from_u32(v: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|s| *s as u32 == v)
    }
}

/// A failed post-`fork` step: `Copy`, 8 bytes, never allocates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChildErr {
    /// Where it failed.
    pub stage: ChildStage,
    /// Raw `errno` (`EPERM` for a dumpability check that saw `!= 0`).
    pub errno: i32,
}

const _: () = assert!(std::mem::size_of::<ChildErr>() == 8);

impl ChildErr {
    fn new(stage: ChildStage, e: rustix::io::Errno) -> Self {
        Self {
            stage,
            errno: e.raw_os_error(),
        }
    }

    /// The report-pipe record (`stage`, `errno`; native endian, same host).
    #[must_use]
    pub fn to_bytes(self) -> [u8; 8] {
        let mut b = [0u8; 8];
        let (s, e) = b.split_at_mut(4);
        s.copy_from_slice(&(self.stage as u32).to_ne_bytes());
        e.copy_from_slice(&self.errno.to_ne_bytes());
        b
    }

    /// Decodes a [`Self::to_bytes`] record.
    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let (s, e) = (b.get(..4)?, b.get(4..8)?);
        Some(Self {
            stage: ChildStage::from_u32(u32::from_ne_bytes(s.try_into().ok()?))?,
            errno: i32::from_ne_bytes(e.try_into().ok()?),
        })
    }

    /// `io::Error` with the stage in its text (allocates: parent / `init` only).
    #[cold]
    #[inline(never)]
    fn into_io(self) -> io::Error {
        let e = io::Error::from_raw_os_error(self.errno);
        io::Error::new(e.kind(), format!("{}: {e}", self.stage.as_str()))
    }
}

/// `r` or a [`ChildErr`] at `stage` (no allocation either way).
fn ck<T>(stage: ChildStage, r: rustix::io::Result<T>) -> Result<T, ChildErr> {
    r.map_err(|e| ChildErr::new(stage, e))
}

/// `PR_GET_DUMPABLE` must be `0` at `stage` (heap-free).
fn check_nondumpable(stage: ChildStage) -> Result<(), ChildErr> {
    match ck(stage, rustix::process::dumpable_behavior())? {
        rustix::process::DumpableBehavior::NotDumpable => Ok(()),
        _ => Err(ChildErr::new(stage, rustix::io::Errno::PERM)),
    }
}

/// `PR_SET_DUMPABLE = 0`, then verifies `PR_GET_DUMPABLE == 0` (heap-free). Needed
/// after every effective uid/gid change: the kernel's `commit_creds` resets the
/// dumpable flag to `fs.suid_dumpable` whenever euid/egid/fsuid/fsgid change.
fn reassert_nondumpable(stage: ChildStage) -> Result<(), ChildErr> {
    ck(
        stage,
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable),
    )?;
    check_nondumpable(stage)
}

/// Groups/gid/uid + capability sets of a [`LaunchSpec`], resolved **before** `fork`
/// (reads `cap_last_cap`, builds the supplementary group slice, rejects an
/// unprivileged uid/gid change), so [`Self::apply`] is raw syscalls only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityPlan {
    privileged: bool,
    switching: bool,
    uid: rustix::process::Uid,
    gid: rustix::process::Gid,
    groups: Vec<rustix::process::Gid>,
    /// `setgroups(2)` cannot be issued: root of a user namespace whose
    /// `/proc/self/setgroups` is `deny` (rootless, single-id mapping; it always
    /// fails with `EPERM`) or a non-root launcher. It is skipped ONLY after
    /// [`check_inherited_groups`] proved the inherited supplementary groups are
    /// already exactly the requested ones.
    skip_setgroups: bool,
    keep: Option<CapabilitySet>,
    last_cap: u32,
    no_new_privs: bool,
}

/// `true` when `/proc/self/setgroups` says `deny` (unprivileged user namespace).
#[must_use]
pub fn setgroups_denied() -> bool {
    std::fs::read_to_string("/proc/self/setgroups").is_ok_and(|s| s.trim() == "deny")
}

/// The kernel's overflow gid (`/proc/sys/kernel/overflowgid`, normally `65534`):
/// what `getgroups(2)` reports for a supplementary group that is NOT mapped into
/// the caller's user namespace (i.e. a host group the process still holds).
#[must_use]
pub fn overflow_gid() -> u32 {
    std::fs::read_to_string("/proc/sys/kernel/overflowgid")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(65_534)
}

/// Validates the supplementary groups a launcher keeps when `setgroups(2)`
/// cannot be called (user namespace with `setgroups=deny`, or a non-root
/// launcher): the process silently keeps `inherited` (`getgroups(2)`), so the
/// **raw** inherited list is checked BEFORE any normalization — nothing is
/// ever stripped from it (not even `target_gid`, whose supplementary copy
/// would otherwise stay in the container's list unrequested):
///
/// * any inherited entry equal to the kernel `overflow` gid (a host group
///   NOT mapped into this user namespace, e.g. `docker` / `wheel` of a
///   rootless `unshare --map-root-user` launcher) is refused at once — even
///   when `target_gid == overflow`;
/// * the sorted, de-duplicated inherited set must EQUAL the sorted,
///   de-duplicated `requested` set (nothing requested ⇒ the inherited
///   supplementary list must be empty).
///
/// `strict == false` ([`Isolation::None`], plain host test processes with no
/// isolation at all) with nothing requested keeps the host identity as is;
/// a non-empty request is still held to the exact-set rule.
///
/// `target_gid` only appears in diagnostics.
///
/// # Errors
/// `InvalidInput` naming the offending groups.
pub fn check_inherited_groups(
    requested: &[u32],
    inherited: &[u32],
    target_gid: u32,
    overflow: u32,
    strict: bool,
) -> io::Result<()> {
    use std::collections::BTreeSet;
    let req: BTreeSet<u32> = requested.iter().copied().collect();
    let inh: BTreeSet<u32> = inherited.iter().copied().collect();
    if !strict && req.is_empty() {
        return Ok(());
    }
    if inh.contains(&overflow) {
        return Err(bad(&format!(
            "the launcher holds supplementary groups {inh:?} including {overflow} (host groups \
             unmapped in this user namespace) that setgroups(2) cannot drop here (user namespace \
             setgroups=deny or non-root launcher); the container would inherit them — run \
             rustkube-rt where setgroups is allowed (e.g. a newuidmap/newgidmap user namespace: \
             `unshare --map-auto --map-root-user`) or without extra groups"
        )));
    }
    if req == inh {
        return Ok(());
    }
    if req.is_empty() {
        return Err(bad(&format!(
            "the launcher holds supplementary groups {inh:?} (primary gid {target_gid}) that \
             setgroups(2) cannot drop here (user namespace setgroups=deny or non-root launcher); \
             the container would inherit them — run rustkube-rt where setgroups is allowed (e.g. \
             a newuidmap/newgidmap user namespace: `unshare --map-auto --map-root-user`) or \
             without extra groups"
        )));
    }
    Err(bad(&format!(
        "supplementary groups {req:?} need setgroups(2), which is not permitted here \
         (user namespace setgroups=deny or non-root launcher); inherited groups are {inh:?}"
    )))
}

impl IdentityPlan {
    /// Resolves the identity of `spec` (allocates; call before `fork`).
    ///
    /// # Errors
    /// A uid/gid change requested by an unprivileged launcher.
    pub fn new(spec: &LaunchSpec) -> io::Result<Self> {
        let euid = rustix::process::geteuid().as_raw();
        let egid = rustix::process::getegid().as_raw();
        let uid = spec.uid.unwrap_or(euid);
        let gid = spec.gid.unwrap_or(egid);
        let privileged = euid == 0;
        if !privileged && (uid != euid || gid != egid) {
            return Err(bad("uid/gid change requires root"));
        }
        // Host root (setgroups allowed) always calls setgroups(2) and propagates
        // its error unchanged; everywhere else the inherited groups must already
        // be exactly right.
        let skip_setgroups = !privileged || setgroups_denied();
        if skip_setgroups {
            let inherited: Vec<u32> = rustix::process::getgroups()
                .map_err(|e| {
                    let e = io::Error::from(e);
                    io::Error::new(e.kind(), format!("getgroups: {e}"))
                })?
                .iter()
                .map(|g| g.as_raw())
                .collect();
            check_inherited_groups(
                &spec.groups,
                &inherited,
                gid,
                overflow_gid(),
                spec.iso() == Isolation::Full,
            )?;
        }
        Ok(Self {
            privileged,
            switching: privileged && uid != 0,
            uid: rustix::process::Uid::from_raw(uid),
            gid: rustix::process::Gid::from_raw(gid),
            groups: spec
                .groups
                .iter()
                .map(|&g| rustix::process::Gid::from_raw(g))
                .collect(),
            skip_setgroups,
            keep: spec.caps.map(CapabilitySet::from_bits_retain),
            last_cap: if privileged && spec.caps.is_some() {
                last_cap()
            } else {
                0
            },
            no_new_privs: spec.no_new_privs,
        })
    }

    /// Applies bounding set, groups/gid/uid, capability sets (+ ambient for non-root)
    /// and `no_new_privs`, issuing raw syscalls only (zero heap allocation: safe in a
    /// forked child). With `nondumpable`, `PR_SET_DUMPABLE = 0` is re-asserted and
    /// verified after `setgid`, after `setuid` and once more as the very last step.
    ///
    /// # Errors
    /// The failing [`ChildStage`] and its `errno`.
    pub fn apply(&self, nondumpable: bool) -> Result<(), ChildErr> {
        if let (Some(keep), true) = (self.keep, self.privileged) {
            for bit in 0..=self.last_cap {
                let cap = CapabilitySet::from_bits_retain(1u64 << bit);
                if !keep.contains(cap) {
                    ck(
                        ChildStage::DropBounding,
                        rustix::thread::remove_capability_from_bounding_set(cap),
                    )?;
                }
            }
        }
        if self.privileged {
            if self.switching {
                ck(
                    ChildStage::KeepCaps,
                    rustix::thread::set_keep_capabilities(true),
                )?;
            }
            if !self.skip_setgroups {
                ck(
                    ChildStage::Setgroups,
                    rustix::thread::set_thread_groups(&self.groups),
                )?;
            }
            ck(ChildStage::Setgid, rustix::thread::set_thread_gid(self.gid))?;
            if nondumpable {
                reassert_nondumpable(ChildStage::AfterSetgid)?;
            }
            ck(ChildStage::Setuid, rustix::thread::set_thread_uid(self.uid))?;
            if nondumpable {
                reassert_nondumpable(ChildStage::AfterSetuid)?;
            }
            if let Some(keep) = self.keep {
                let sets = CapabilitySets {
                    effective: keep,
                    permitted: keep,
                    inheritable: keep,
                };
                ck(
                    ChildStage::Capset,
                    rustix::thread::set_capabilities(None, sets),
                )?;
                if self.switching {
                    for bit in 0..=self.last_cap {
                        let cap = CapabilitySet::from_bits_retain(1u64 << bit);
                        if keep.contains(cap) {
                            let _ = rustix::thread::configure_capability_in_ambient_set(cap, true);
                        }
                    }
                }
            }
            if self.switching {
                ck(
                    ChildStage::KeepCapsOff,
                    rustix::thread::set_keep_capabilities(false),
                )?;
            }
        }
        if self.no_new_privs {
            ck(
                ChildStage::NoNewPrivs,
                rustix::thread::set_no_new_privs(true),
            )?;
        }
        if nondumpable {
            reassert_nondumpable(ChildStage::BeforeExec)?;
        }
        Ok(())
    }
}

fn payload_command(spec: &LaunchSpec) -> io::Result<Command> {
    let (prog, rest) = spec.argv.split_first().ok_or_else(|| bad("empty argv"))?;
    let mut cmd = Command::new(prog);
    cmd.args(rest).env_clear();
    let mut has_path = false;
    for e in &spec.env {
        let b = e.as_encoded_bytes();
        let Some(eq) = b.iter().position(|&c| c == b'=') else {
            return Err(bad("env entry without '='"));
        };
        let (k, v) = e
            .to_str()
            .map_or((None, None), |s| (s.get(..eq), s.get(eq + 1..)));
        let (Some(k), Some(v)) = (k, v) else {
            return Err(bad("env entry not UTF-8"));
        };
        has_path |= k == "PATH";
        cmd.env(k, v);
    }
    if !has_path {
        cmd.env("PATH", DEFAULT_PATH);
    }
    Ok(cmd)
}

/// Writes `msg` to the status fd (if any) and returns the setup-failure exit code.
fn report(status: Option<&OwnedFd>, msg: &str) {
    if let Some(fd) = status {
        let _ = rustix::io::write(fd, msg.as_bytes());
    } else {
        let _ = writeln!(io::stderr(), "rustkube-launch: {msg}");
    }
}

/// `init` mode (pid 1 of the container). Only returns on failure.
#[must_use]
pub fn run_init(spec: &LaunchSpec) -> u8 {
    // fd 0 is the status pipe: keep a CLOEXEC dup (vanishes on successful execve).
    let status = rustix::io::fcntl_dupfd_cloexec(io::stdin(), 3).ok();
    let res = (|| -> io::Result<Command> {
        let identity = IdentityPlan::new(spec)?;
        if spec.iso() == Isolation::Full {
            build_mounts(spec)?;
        }
        let devnull = step(
            "open /dev/null",
            rustix::fs::open(
                "/dev/null",
                rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            ),
        )?;
        step("stdin=/dev/null", rustix::stdio::dup2_stdin(&devnull))?;
        if let Some(w) = &spec.workdir {
            step("chdir workdir", rustix::process::chdir(w))?;
        }
        identity.apply(false).map_err(ChildErr::into_io)?;
        payload_command(spec)
    })();
    match res {
        Ok(mut cmd) => {
            let e = cmd.exec();
            report(
                status.as_ref(),
                &format!("exec {:?}: {e}", spec.argv.first()),
            );
            if e.kind() == io::ErrorKind::NotFound {
                EXEC_NOT_FOUND_EXIT
            } else {
                SETUP_FAILED_EXIT
            }
        }
        Err(e) => {
            report(status.as_ref(), &format!("container setup failed: {e}"));
            SETUP_FAILED_EXIT
        }
    }
}

// ---------------------------------------------------------------------------
// exec mode
// ---------------------------------------------------------------------------

/// Namespaces `exec` joins in the launcher (everything but `mnt`), in `setns` order:
/// `cgroup` right after the leaf join, `pid` last (it only affects children).
const EXEC_NAMESPACES: [(&str, LinkNameSpaceType); 5] = [
    ("cgroup", LinkNameSpaceType::ControlGroup),
    ("net", LinkNameSpaceType::Network),
    ("ipc", LinkNameSpaceType::InterProcessCommunication),
    ("uts", LinkNameSpaceType::HostNameAndNISDomainName),
    ("pid", LinkNameSpaceType::ProcessID),
];

/// The target's namespace fds, opened through `/proc/<pid>/ns/*` (works on every
/// kernel with `setns(2)`; no 6.13+ `setns(pidfd)` / `PIDFD_GET_*_NAMESPACE` needed).
struct TargetNs {
    /// `(fd, type)` for [`EXEC_NAMESPACES`] (cgroup only when the target has a leaf).
    join: Vec<(OwnedFd, LinkNameSpaceType)>,
    /// The mount namespace: joined only by the forked exec child, never the launcher.
    mnt: OwnedFd,
}

/// Opens the target's namespaces race-free: `/proc/<pid>` is opened first, **then**
/// the pidfd must still be alive (so `pid` was not recycled before the open), and the
/// `ns/*` links are resolved relative to that pinned directory (`ESRCH` if it died).
fn open_target_ns(pidfd: BorrowedFd<'_>, pid: i32, cgroup: bool) -> io::Result<TargetNs> {
    use rustix::fs::{Mode, OFlags};
    let dir = rustix::fs::open(
        format!("/proc/{pid}"),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if wait_readable(Some(pidfd), 0) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "target container exited",
        ));
    }
    let open_ns = |name: &str| -> io::Result<OwnedFd> {
        let fd = rustix::fs::openat(
            &dir,
            format!("ns/{name}"),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(fd)
    };
    let mut join = Vec::with_capacity(EXEC_NAMESPACES.len());
    for (name, ty) in EXEC_NAMESPACES {
        if name == "cgroup" && !cgroup {
            continue;
        }
        join.push((step("open target ns", open_ns(name))?, ty));
    }
    let mnt = step("open target mnt ns", open_ns("mnt"))?;
    Ok(TargetNs { join, mnt })
}

/// `PR_GET_DUMPABLE` must still be `0` at checkpoint `at`.
fn expect_nondumpable(at: &'static str) -> io::Result<()> {
    match rustix::process::dumpable_behavior()? {
        rustix::process::DumpableBehavior::NotDumpable => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("exec helper became dumpable {at}"),
        )),
    }
}

/// Everything the forked exec child needs, built **before** `fork`: the mount-ns fd,
/// the `working_dir` `CString`, the resolved [`IdentityPlan`] (groups slice,
/// `cap_last_cap`) and the `CLOEXEC` report pipe. [`Self::run`] then issues raw
/// syscalls only — no `String`, `Vec`, `format!` or file read after `fork`
/// (async-signal-safe; pinned by `tests/alloc.rs`).
struct ExecChild {
    mnt: Option<OwnedFd>,
    full: bool,
    tty: bool,
    workdir: Option<std::ffi::CString>,
    identity: IdentityPlan,
    /// Write end of the `CLOEXEC` report pipe: a failure writes one 8-byte
    /// [`ChildErr`] record; a successful `execve` closes it.
    report: OwnedFd,
}

impl ExecChild {
    /// Child side (still our binary, never `execve`d; already in the target's
    /// cgroup/net/ipc/uts/pid namespaces, non-dumpable): joins the mount namespace,
    /// `setsid`, tty, `chdir`, identity — re-asserting and verifying
    /// `PR_GET_DUMPABLE == 0` after `fork`, after `setns(mnt)`, after `setgid`, after
    /// `setuid` and right before std's `execve`.
    fn run(&mut self) -> Result<(), ChildErr> {
        check_nondumpable(ChildStage::AfterFork)?;
        match self.mnt.take() {
            Some(mnt) => {
                // `setns(CLONE_NEWNS)` also moves root + cwd to the container's root.
                ck(
                    ChildStage::SetnsMnt,
                    rustix::thread::move_into_link_name_space(
                        mnt.as_fd(),
                        Some(LinkNameSpaceType::Mount),
                    ),
                )?;
                check_nondumpable(ChildStage::AfterSetnsMnt)?;
                drop(mnt); // close(2) only
                ck(ChildStage::ChdirRoot, rustix::process::chdir(c"/"))?;
            }
            None if self.full => {
                return Err(ChildErr::new(
                    ChildStage::SetnsMnt,
                    rustix::io::Errno::INVAL,
                ));
            }
            None => {}
        }
        ck(ChildStage::Setsid, rustix::process::setsid())?;
        if self.tty {
            ck(
                ChildStage::Tiocsctty,
                rustix::process::ioctl_tiocsctty(rustix::stdio::stdin()),
            )?;
        }
        if let Some(w) = &self.workdir {
            ck(
                ChildStage::ChdirWorkdir,
                rustix::process::chdir(w.as_c_str()),
            )?;
        }
        self.identity.apply(true)
    }

    /// The `pre_exec` hook: on failure writes the fixed-size record to the report pipe
    /// and hands std the raw `errno` (`io::Error::from_raw_os_error`: no allocation).
    fn hook(&mut self) -> io::Result<()> {
        self.run().map_err(|e| {
            let _ = rustix::io::write(&self.report, &e.to_bytes());
            let errno = if e.errno == 0 {
                rustix::io::Errno::IO.raw_os_error()
            } else {
                e.errno
            };
            io::Error::from_raw_os_error(errno)
        })
    }
}

/// Turns a failed exec spawn into an error naming the child's failing stage (read from
/// the report pipe; the child has exited and the hook — the last write end — is gone).
#[cold]
#[inline(never)]
fn exec_spawn_error(report_r: &OwnedFd, e: io::Error) -> io::Error {
    let mut rec = [0u8; 8];
    let n = rustix::io::read(report_r, &mut rec).unwrap_or(0);
    match rec.get(..n).and_then(ChildErr::from_bytes) {
        Some(ce) => {
            let io = ce.into_io();
            io::Error::new(io.kind(), format!("exec child: {io}"))
        }
        None => e,
    }
}

/// `exec` mode: receives the target pidfd over `sock`, turns non-dumpable, joins every
/// namespace but `mnt`, `fork`s the session (the child joins `mnt` itself, then
/// `execve`s the user command — see module docs), hands `[pidfd, stdin_w, stdout_r,
/// stderr_r]` (or `[pidfd, master]`) back and waits for rt's commit ACK.
///
/// # Errors
/// Setup failure (rt sees EOF without `Launched`), or no commit ACK (the session is
/// `SIGKILL`ed and reaped).
pub fn run_exec(sock: BorrowedFd<'_>, spec: &LaunchSpec) -> io::Result<()> {
    let id = spec.id.ok_or_else(|| bad("missing --id"))?;
    let (target_msg, mut fds) = wire::recv(sock)?.ok_or_else(|| bad("no target pidfd"))?;
    let target = fds.take1().ok_or_else(|| bad("target pidfd"))?;
    let full = spec.iso() == Isolation::Full;
    let ns = if full {
        Some(open_target_ns(
            target.as_fd(),
            target_msg.pid,
            spec.cgroup.is_some(),
        )?)
    } else {
        None
    };
    let cloexec = rustix::pipe::PipeFlags::CLOEXEC;
    let mut keep: Vec<OwnedFd> = Vec::with_capacity(3);
    // Built (argv, env, `PATH`) in the parent; the program is resolved by `execvp` in
    // the child, i.e. inside the container's mount namespace.
    let mut cmd = payload_command(spec)?;
    let identity = IdentityPlan::new(spec)?;
    let workdir = match &spec.workdir {
        Some(w) => Some(
            std::ffi::CString::new(w.as_os_str().as_encoded_bytes())
                .map_err(|_| bad("working dir contains NUL"))?,
        ),
        None => None,
    };
    if spec.tty {
        use rustix::pty::OpenptFlags;
        let master =
            rustix::pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
        rustix::pty::grantpt(&master)?;
        rustix::pty::unlockpt(&master)?;
        let slave = rustix::pty::ioctl_tiocgptpeer(
            &master,
            OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC,
        )?;
        cmd.stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave));
        keep.push(master);
    } else {
        let (in_r, in_w) = rustix::pipe::pipe_with(cloexec)?;
        let (out_r, out_w) = rustix::pipe::pipe_with(cloexec)?;
        let (err_r, err_w) = rustix::pipe::pipe_with(cloexec)?;
        cmd.stdin(Stdio::from(in_r))
            .stdout(Stdio::from(out_w))
            .stderr(Stdio::from(err_w));
        keep.extend([in_w, out_r, err_r]);
    }
    if let Some(leaf) = &spec.cgroup {
        std::fs::write(leaf.join("cgroup.procs"), "0")?;
    }
    // P0: non-dumpable *before* joining the pid namespace. The session is forked from
    // this very process (no `execve` until the user command's), so it inherits `0`
    // continuously: no container process can ever open `/proc/<session>/{root,cwd,fd}`
    // (host paths until `setns(mnt)`) or `ptrace` it.
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    expect_nondumpable("before setns(pid)")?;
    let mnt = match ns {
        Some(ns) => {
            for (fd, ty) in &ns.join {
                step(
                    "setns",
                    rustix::thread::move_into_link_name_space(fd.as_fd(), Some(*ty)),
                )?;
            }
            Some(ns.mnt)
        }
        None => None,
    };
    expect_nondumpable("before fork")?;
    // Everything the child touches is built now: after `fork` it only issues syscalls.
    let (report_r, report_w) = rustix::pipe::pipe_with(cloexec)?;
    let mut child_plan = ExecChild {
        mnt,
        full,
        tty: spec.tty,
        workdir,
        identity,
        report: report_w,
    };
    let spawned = crate::sys::spawn_forked(&mut cmd, move || child_plan.hook());
    drop(cmd); // closes the child's stdio ends, the report write end and the mnt-ns fd
    let mut child = spawned.map_err(|e| exec_spawn_error(&report_r, e))?;
    drop(report_r);
    let pid = Pid::from_child(&child);
    let raw_pid = pid.as_raw_nonzero().get();
    let pidfd = match rustix::process::pidfd_open(pid, PidfdFlags::empty()) {
        Ok(fd) => fd,
        Err(e) => return Err(kill_child(&mut child, e.into())),
    };
    let msg = Msg {
        aux: u32::from(spec.tty) | EXEC_NONDUMPABLE_VERIFIED,
        ..Msg::for_id(Op::Launched, id, raw_pid)
    };
    let mut out: Vec<BorrowedFd<'_>> = vec![pidfd.as_fd()];
    out.extend(keep.iter().map(AsFd::as_fd));
    if let Err(e) = wire::send(sock, &msg, &out) {
        return Err(kill_child(&mut child, e));
    }
    drop(out);
    drop(keep);
    if let Err(e) = await_commit(sock, id, raw_pid) {
        return Err(kill_child(&mut child, e));
    }
    drop(child);
    Ok(())
}

// ---------------------------------------------------------------------------
// sandbox mode
// ---------------------------------------------------------------------------

/// `sandbox` mode: pins fresh `net`/`ipc`/`uts` namespaces under `dir`.
///
/// # Errors
/// Any failure (partial pins are undone).
pub fn run_sandbox(dir: &Path, hostname: &str, iso: Isolation) -> io::Result<()> {
    if iso == Isolation::None {
        return Ok(());
    }
    sys::unshare_namespaces(UnshareFlags::NEWNET | UnshareFlags::NEWIPC | UnshareFlags::NEWUTS)?;
    rustix::system::sethostname(hostname.as_bytes())?;
    for (name, _) in SANDBOX_NAMESPACES {
        let target = dir.join(name);
        let res = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&target)
            .and_then(|_| {
                rustix::mount::mount_bind(Path::new("/proc/self/ns").join(name), &target)
                    .map_err(io::Error::from)
            });
        if let Err(e) = res {
            unpin_sandbox(dir);
            return Err(io::Error::new(e.kind(), format!("pin {name}: {e}")));
        }
    }
    Ok(())
}

/// Unmounts and removes the sandbox's ns pins (idempotent); returns pins removed.
pub fn unpin_sandbox(dir: &Path) -> usize {
    let mut n = 0;
    for (name, _) in SANDBOX_NAMESPACES {
        let p = dir.join(name);
        if rustix::mount::unmount(&p, UnmountFlags::DETACH | UnmountFlags::NOFOLLOW).is_ok() {
            n += 1;
        }
        let _ = std::fs::remove_file(&p);
    }
    n
}

/// [`unpin_sandbox`] strictly through the PINNED sandbox directory `dir`
/// (never a pathname walk from the run dir): each nsfs bind mount is
/// detached through `/proc/self/fd/<dir>/<ns>` — the magic link resolves to
/// the pinned directory itself — and its pin file removed with
/// `unlinkat(dir, <ns>)`. Returns how many namespaces were unmounted.
pub fn unpin_sandbox_at(dir: BorrowedFd<'_>) -> usize {
    use std::os::fd::AsRawFd as _;
    let mut n = 0;
    for (name, _) in SANDBOX_NAMESPACES {
        let p = format!("/proc/self/fd/{}/{name}", dir.as_raw_fd());
        if rustix::mount::unmount(p.as_str(), UnmountFlags::DETACH | UnmountFlags::NOFOLLOW).is_ok()
        {
            n += 1;
        }
        let _ = rustix::fs::unlinkat(dir, name, rustix::fs::AtFlags::empty());
    }
    n
}

/// Binary entry point: dispatches on the mode word; returns the process exit code.
#[must_use]
pub fn main_with_args(mut args: impl Iterator<Item = OsString>) -> u8 {
    let mode = args.next().unwrap_or_default();
    let spec = match LaunchSpec::parse(args) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(io::stderr(), "rustkube-launch: {e}");
            return 2;
        }
    };
    let res = match mode.to_str() {
        Some("container") => run_container(io::stdin().as_fd(), &spec),
        Some("exec") => run_exec(io::stdin().as_fd(), &spec),
        Some("init") => return run_init(&spec),
        Some("sandbox") => match &spec.sandbox {
            Some(d) => run_sandbox(d, spec.hostname.as_deref().unwrap_or("pod"), spec.iso()),
            None => Err(bad("sandbox needs --sandbox DIR")),
        },
        _ => Err(bad(
            "usage: rustkube-launch container|exec|sandbox [FLAGS] [-- ARGV]",
        )),
    };
    match res {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(io::stderr(), "rustkube-launch: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    /// P1-4 (first-pod R1): when setgroups(2) cannot be called, the inherited
    /// supplementary groups must already be exactly right.
    #[test]
    fn inherited_supplementary_groups_are_verified_when_setgroups_is_unavailable() {
        const OVF: u32 = 65_534;
        // setgroups=deny, nothing inherited: OK.
        check_inherited_groups(&[], &[], 0, OVF, true).unwrap();
        // R2 P1-3: the raw list is never normalized — an inherited copy of
        // the primary gid is an unrequested supplementary group: rejected.
        assert!(check_inherited_groups(&[], &[0, 0], 0, OVF, true).is_err());
        let e = check_inherited_groups(&[], &[1000], 1000, OVF, true).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        // R2 P1-3: target_gid == overflow gid must not hide an unmapped
        // host group (it used to be stripped as "the primary gid").
        let e = check_inherited_groups(&[], &[OVF], OVF, OVF, true).unwrap_err();
        assert!(e.to_string().contains("unmapped"), "{e}");
        assert!(check_inherited_groups(&[OVF], &[OVF], OVF, OVF, true).is_err());
        assert!(check_inherited_groups(&[OVF], &[OVF], OVF, OVF, false).is_err());
        // setgroups=deny with extra inherited supplementary groups: rejected,
        // never silently retained (rootless `--map-root-user` keeps host groups).
        let e = check_inherited_groups(&[], &[OVF, OVF, 0], 0, OVF, true).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        assert!(e.to_string().contains("unmapped"), "{e}");
        assert!(check_inherited_groups(&[], &[998], 0, OVF, true).is_err());
        // setgroups=deny with requested supplementary groups it cannot apply: rejected.
        let e = check_inherited_groups(&[10], &[], 0, OVF, true).unwrap_err();
        assert!(e.to_string().contains("need setgroups(2)"), "{e}");
        assert!(check_inherited_groups(&[10, 20], &[10], 0, OVF, true).is_err());
        assert!(check_inherited_groups(&[10], &[10, 20], 0, OVF, true).is_err());
        // Exactly the requested set (order / duplicates irrelevant): OK ...
        check_inherited_groups(&[20, 10, 10], &[10, 20, 20], 1000, OVF, true).unwrap();
        // ... but an extra inherited copy of the primary gid is not.
        assert!(check_inherited_groups(&[20, 10], &[10, 1000, 20], 1000, OVF, true).is_err());
        // ... and an unmapped host group is never "exactly" anything.
        assert!(check_inherited_groups(&[OVF], &[OVF], 0, OVF, true).is_err());
        // Non-root EUID (plain test processes, Isolation::None) requesting
        // unapplicable supplementary groups: rejected.
        assert!(check_inherited_groups(&[10], &[1000], 1000, OVF, false).is_err());
        assert!(check_inherited_groups(&[10], &[], 1000, OVF, false).is_err());
        // Isolation::None with nothing requested keeps the host identity as is.
        check_inherited_groups(&[], &[998, 1000], 1000, OVF, false).unwrap();
    }

    /// The real `IdentityPlan` of a non-root launcher refuses a supplementary
    /// group it does not already hold (the EUID != 0 bypass is gone).
    #[test]
    fn non_root_identity_plan_rejects_unapplicable_supplementary_groups() {
        if rustix::process::geteuid().is_root() {
            return;
        }
        let held: Vec<u32> = rustix::process::getgroups()
            .unwrap()
            .iter()
            .map(|g| g.as_raw())
            .collect();
        let foreign = (40_000..u32::MAX).find(|g| !held.contains(g)).unwrap();
        for iso in [Isolation::None, Isolation::Full] {
            let spec = LaunchSpec {
                isolation: Some(iso),
                groups: vec![foreign],
                ..LaunchSpec::default()
            };
            let e = IdentityPlan::new(&spec).unwrap_err();
            assert!(e.to_string().contains("need setgroups(2)"), "{iso:?}: {e}");
        }
        // Nothing requested, plain host process: unchanged behaviour.
        let spec = LaunchSpec {
            isolation: Some(Isolation::None),
            ..LaunchSpec::default()
        };
        IdentityPlan::new(&spec).unwrap();
    }

    #[test]
    fn parse_and_serialize() {
        let a = LaunchSpec::parse(os(&[
            "--id",
            "c13",
            "--isolation",
            "full",
            "--cgroup",
            "/sys/fs/cgroup/x/pod-p/c13",
            "--memory-max",
            "8388608",
            "--pids-max",
            "64",
            "--uid",
            "1000",
            "--gid",
            "1000",
            "--group",
            "5",
            "--caps",
            "0x20",
            "--env",
            "A=b",
            "--readonly-rootfs",
            "--",
            "/bin/sh",
            "-c",
            "exit 0",
        ]))
        .unwrap();
        assert_eq!(a.id.unwrap().as_str(), "c13");
        assert_eq!(a.limits.memory_max, 8 << 20);
        assert_eq!((a.uid, a.gid, a.caps), (Some(1000), Some(1000), Some(0x20)));
        assert_eq!(a.argv, os(&["/bin/sh", "-c", "exit 0"]));
        assert_eq!(LaunchSpec::parse(a.to_args()).unwrap(), a);
        assert!(LaunchSpec::parse(os(&["--id", "a/b"])).is_err());
        assert!(LaunchSpec::parse(os(&["--bogus"])).is_err());
        assert!(LaunchSpec::parse(os(&["--caps", "zz"])).is_err());
    }

    #[test]
    fn payload_env_is_exact() {
        let spec = LaunchSpec {
            env: os(&["A=1", "B==2"]),
            argv: os(&["/bin/true"]),
            ..LaunchSpec::default()
        };
        let cmd = payload_command(&spec).unwrap();
        let envs: Vec<_> = cmd
            .get_envs()
            .map(|(k, v)| (k.to_owned(), v.map(OsStr::to_owned)))
            .collect();
        assert!(envs.contains(&("A".into(), Some("1".into()))));
        assert!(envs.contains(&("B".into(), Some("=2".into()))));
        assert!(envs.contains(&("PATH".into(), Some(DEFAULT_PATH.into()))));
        let bad_env = LaunchSpec {
            env: os(&["NOEQ"]),
            ..spec
        };
        assert!(payload_command(&bad_env).is_err());
    }

    /// The read-only walk covers `/` and every submount (escaped paths decoded),
    /// skips `/proc` + `/dev`, and preserves `nosuid/nodev/noexec` (never widens).
    #[test]
    fn readonly_targets_cover_submounts() {
        let mi = "\
22 1 0:20 / / rw,relatime - overlay o rw
23 22 0:21 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
24 22 0:22 / /dev rw,nosuid,nodev,noexec - tmpfs tmpfs rw
25 24 0:5 /null /dev/null rw,nosuid - devtmpfs udev rw
26 22 259:1 /usr /usr rw,nosuid,nodev,relatime - ext4 /dev/x rw
27 22 259:1 /data /my\\040vol rw,noexec - ext4 /dev/x rw
28 22 0:23 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro
";
        let t = readonly_targets(mi);
        let points: Vec<_> = t.iter().map(|(p, _)| p.clone()).collect();
        assert_eq!(
            points,
            ["/", "/usr", "/my vol", "/sys"].map(PathBuf::from).to_vec()
        );
        let ro = MountFlags::BIND | MountFlags::RDONLY;
        assert_eq!(t[0].1, ro | MountFlags::RELATIME);
        assert_eq!(
            t[1].1,
            ro | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::RELATIME
        );
        assert_eq!(t[2].1, ro | MountFlags::NOEXEC);
        assert_eq!(
            unescape_mountinfo("/a\\011b\\134c"),
            PathBuf::from("/a\tb\\c")
        );
    }

    #[test]
    fn readonly_without_rootfs_is_refused() {
        let (ours, _peer) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let spec = LaunchSpec {
            id: ContainerId::new("ro"),
            isolation: Some(Isolation::None),
            readonly_rootfs: true,
            argv: os(&["/bin/true"]),
            ..LaunchSpec::default()
        };
        let e = run_container(ours.as_fd(), &spec).unwrap_err();
        assert!(e.to_string().contains("requires a rootfs"), "{e}");
    }

    #[test]
    fn describe_bits() {
        assert_eq!(applied::describe(0), "none");
        assert_eq!(
            applied::describe(applied::PID | crate::cgroup::applied::LEAF),
            "pid,cgroup-leaf"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// `to_args` / `parse` round-trip for arbitrary specs.
        #[test]
        fn args_roundtrip(
            mem in any::<u64>(), pids in any::<u32>(), uid in proptest::option::of(any::<u32>()),
            caps in proptest::option::of(any::<u64>()), env in proptest::collection::vec("[A-Z]{1,3}=[ -~]{0,6}", 0..3),
            argv in proptest::collection::vec("[ -~]{0,6}", 1..3), ro in any::<bool>(), tty in any::<bool>(),
        ) {
            let s = LaunchSpec {
                id: ContainerId::new("c1"),
                isolation: Some(Isolation::Full),
                cgroup: Some(PathBuf::from("/sys/fs/cgroup/a/b")),
                limits: LeafLimits { memory_max: mem, pids_max: pids, cpu_quota_us: 0, cpu_period_us: 0 },
                uid,
                caps,
                env: env.into_iter().map(OsString::from).collect(),
                argv: argv.into_iter().map(OsString::from).collect(),
                readonly_rootfs: ro,
                tty,
                ..LaunchSpec::default()
            };
            prop_assert_eq!(LaunchSpec::parse(s.to_args()).unwrap(), s);
        }
    }
}
