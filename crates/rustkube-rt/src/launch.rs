//! `rustkube-launch`: transient, single-threaded launcher (zero resident shims).
//!
//! Modes (`argv[1]`):
//!
//! * `container` — rt passes a `SOCK_SEQPACKET` socket as **stdin**. The launcher
//!   joins the container's cgroup v2 leaf (limits written first; it remembers its
//!   original cgroup for rollback), `setns`es into the pod sandbox's pinned
//!   `net`/`ipc`/`uts` namespaces, `unshare(CLONE_NEWPID)`, creates the stdout/stderr
//!   pipes plus a `CLOEXEC` status pipe, and spawns `/proc/self/exe init …` as pid 1
//!   of the new pid namespace. The launcher leaves the limited leaf before
//!   releasing `init` to build the container (below) and `execve` the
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
//!   with a rootfs: recursive self-bind, pinned by an `O_PATH` fd that every later
//!   rootfs step is relative to; `MS_NODEV` added to the self-bind and every copied
//!   submount on **every** launch (verified via `mountinfo` and `ST_NODEV`);
//!   `proc`/`dev`/`sys` created and opened beneath that fd with
//!   `RESOLVE_NO_SYMLINKS` (an image symlink is refused) and mounted on the pinned
//!   fds; fresh `proc` (`PROC_SUPER_MAGIC` + mount id re-checked after pivot), `tmpfs` `/dev`
//!   (`nosuid,nodev,noexec`) with bind-mounted `null zero full random urandom tty`
//!   (separate bind mounts of the host nodes, so they keep working under the tmpfs's
//!   `MS_NODEV`, while any node `mknod`ed onto `/dev` is unusable), `/dev/shm`,
//!   read-only `sysfs` and — only with a cgroup namespace rooted at the container's
//!   own leaf — a read-only `cgroup2` on `/sys/fs/cgroup` (`mount_container_cgroup2`),
//!   then `pivot_root(".", ".")` + lazy unmount of the old root;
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
//!
//!   **Exit-status relay** (rt sets [`EXEC_RELAY_REQUEST`] in `Entry.aux` only
//!   without a trusted `PIDFD_INFO_EXIT`: `< 6.15`, or `--exit-info fallback`).
//!   The launcher rt spawned then becomes a trampoline ([`run_exec_trampoline`]):
//!   before joining anything it spawns `/proc/self/exe exec-relay` (same image)
//!   with rt's socket as stdin and a private control socket as stdout, hands it
//!   the `Entry` + target pidfd, and exits `0` only once the relay reports that
//!   rt's commit ACK reached it (so rt's bounded wait for the launcher's exit
//!   keeps its meaning). The relay ([`run_exec_relay`]) runs everything above
//!   and sets [`EXEC_STATUS_RELAY`] in `Launched.aux`; rt then attaches the
//!   write end of a fresh `SOCK_SEQPACKET` exit-status socket to the commit ACK
//!   and hands the read end to the client. The relay, reparented to the anchor
//!   (subreaper) when the trampoline exits, stays the session's parent,
//!   `waitpid`s it (its own unwaited child: no pid lookup, no reuse window) and
//!   sends the raw status as one non-blocking `MSG_NOSIGNAL` record
//!   ([`relay_exit_status`]) before exiting.
//! * `sandbox` — `unshare(NET|IPC|UTS)`, brings loopback `lo` UP via `NETLINK_ROUTE`,
//!   `sethostname`, and bind-mounts `/proc/self/ns/{net,ipc,uts}` onto
//!   `<dir>/{net,ipc,uts}` (`nsfs` pins: zero pause processes), then exits.
//!   With `--host-network` (`spec.hostNetwork`) it never passes `CLONE_NEWNET`:
//!   only `ipc`/`uts` are created and pinned (the UTS hostname is the node's),
//!   and `container` mode with `--host-network` joins only those two pins, so
//!   the payload stays in the host network namespace ([`pinned_namespaces`]).
//!   `--host-ipc` (`spec.hostIPC`) likewise never creates, pins or joins an
//!   `ipc` namespace. With `--share-pid` (`spec.shareProcessNamespace`) it
//!   additionally creates ONE pod PID namespace ([`pin_pod_pid_ns`]): its PID 1
//!   is a resident `pidns-init` reaper (below), the namespace is pinned at
//!   `<dir>/pid` (nsfs) and a procfs of it at `<dir>/proc`.
//! * `pidns-init` (internal) — PID 1 of a `--share-pid` sandbox's PID namespace
//!   ([`run_pidns_init`]): creates the namespace's procfs (`fsopen("proc")`,
//!   detached) and hands it to the sandbox launcher, then confines itself
//!   for good — a private mount namespace holding only an empty read-only
//!   tmpfs (`pivot_root`, old root detached), every capability set
//!   (bounding included) emptied, uid/gid [`PIDNS_INIT_ID`], `no_new_privs`,
//!   non-dumpable, `SIGCHLD` ignored (orphans reparented to it are
//!   auto-reaped by the kernel) — and sleeps until `cgroup.kill`ed.
//! * `pidns-stage` (internal, `hostUsers: false` + `--share-pid`) — runs as
//!   root of the pod user namespace that unshared the PID namespace and
//!   spawns `pidns-init` there ([`run_pidns_stage`]), so the pod user
//!   namespace owns the pod PID namespace ([`check_pid_ns_owner`]).
//!
//! PID namespace of a `container` payload (`init` mode), exactly one of:
//! `--pid-target` (the target's, joined by the fork below), `--share-pid` (the
//! pod's pinned one: same confined fork-into-namespace path, the procfs is a
//! private clone of `<dir>/proc`), `--host-pid` (none: the payload stays in the
//! host PID namespace and gets a fresh host-PID `/proc`, still hardened unless
//! privileged / `procMount: Unmasked`), or a fresh `unshare(CLONE_NEWPID)`.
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
pub use crate::home_env::{
    DEFAULT_HOME, default_home_beneath, default_home_for_rootfs, has_home_env,
};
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
    /// Joined the pod's user namespace (`hostUsers: false`) with idmapped mounts.
    pub const USER: u32 = 1 << 13;
    /// Joined a target container's PID namespace (ephemeral `targetContainerName`).
    pub const PID_TARGET: u32 = 1 << 14;
    /// Installed `RuntimeDefault` seccomp BPF filter.
    pub const SECCOMP: u32 = 1 << 15;
    /// Joined the pod's shared PID namespace (`shareProcessNamespace`).
    pub const PID_SHARED: u32 = 1 << 16;
    /// Stayed in the host PID namespace (`hostPID`): no `CLONE_NEWPID`.
    pub const HOST_PID: u32 = 1 << 17;
    /// The payload `execve`d into its `AppArmor` profile (F-286).
    pub const APPARMOR: u32 = 1 << 18;

    /// Human-readable list of all applied bits.
    #[must_use]
    pub fn describe(f: u32) -> String {
        const NAMES: [(u32, &str); 19] = [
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
            (crate::cgroup::applied::DEVICES, "devices"),
            (ROOTFS, "rootfs"),
            (READONLY, "readonly"),
            (USER, "user"),
            (PID_TARGET, "pid-target"),
            (SECCOMP, "seccomp"),
            (PID_SHARED, "pid-shared"),
            (HOST_PID, "host-pid"),
            (APPARMOR, "apparmor"),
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

/// The namespaces a sandbox actually pins (and its containers join):
/// [`SANDBOX_NAMESPACES`], minus `net` for a `hostNetwork` sandbox and `ipc`
/// for a `hostIPC` one, which stay in the host's namespace. `uts` is always
/// private.
pub fn pinned_namespaces(
    host_network: bool,
    host_ipc: bool,
) -> impl Iterator<Item = (&'static str, LinkNameSpaceType)> {
    SANDBOX_NAMESPACES
        .into_iter()
        .filter(move |&(name, _)| !(host_network && name == "net" || host_ipc && name == "ipc"))
}

/// Name of a `--share-pid` sandbox's pinned PID namespace (nsfs bind mount)
/// inside `<sandbox_dir>`.
pub const PID_PIN_NAME: &str = "pid";
/// Name of a `--share-pid` sandbox's procfs mount point (a procfs of the
/// pinned PID namespace) inside `<sandbox_dir>`.
pub const PROC_PIN_NAME: &str = "proc";
/// uid / gid the pod PID-namespace reaper drops to (the upstream `pause`
/// image's `65535`): never root, never a mapped pod user.
pub const PIDNS_INIT_ID: u32 = 65_535;
/// `statfs(2)` `f_type` of nsfs (namespace pins, `/proc/<pid>/ns/*`).
pub const NSFS_MAGIC: i64 = 0x6e73_6673;
/// `Launched.aux` bit of an `exec` session (bit 0 is `tty`): every
/// `PR_GET_DUMPABLE == 0` checkpoint passed — before `setns(pid)`, before `fork`, in
/// the child after `fork`, after `setns(mnt)`, after `setgid`, after `setuid` and
/// right before the user command's `execve` (set only once std reported that `execve`
/// succeeded, which implies the final post-identity check passed).
pub const EXEC_NONDUMPABLE_VERIFIED: u32 = 1 << 1;
/// `Entry.aux` bit rt sets on an `exec` launch to ask for the exit-status
/// relay: this host has no trusted `PIDFD_INFO_EXIT` (`< 6.15`, or
/// `--exit-info fallback`), so the session's `waitpid` status must come from
/// its parent. A launcher that predates the relay ignores `Entry.aux` and never
/// sets [`EXEC_STATUS_RELAY`]: rt then commits it the classic way (no status fd).
pub const EXEC_RELAY_REQUEST: u32 = 1 << 0;
/// `Launched.aux` bit (bit 0 is `tty`, bit 1 [`EXEC_NONDUMPABLE_VERIFIED`]):
/// the session's parent is a relay launcher ([`run_exec_relay`]) that stays
/// alive after the commit, reaps the session and sends its raw `wait(2)` status
/// as one [`EXEC_STATUS_RECORD`] on the status socket that rt attaches
/// (`SCM_RIGHTS`, exactly one fd) to the commit ACK.
pub const EXEC_STATUS_RELAY: u32 = 1 << 2;
/// Op of the single record a relay launcher writes on the status socket
/// (`id`, session `pid`, `status: Some(raw wait status)`).
pub const EXEC_STATUS_RECORD: wire::Op = wire::Op::Reaped;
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
    /// `hostNetwork` sandbox (`sandbox` / `container` modes): no `net`
    /// namespace is created, pinned or joined ([`pinned_namespaces`]).
    pub host_network: bool,
    /// `hostIPC` sandbox (`sandbox` / `container` modes): no `ipc`
    /// namespace is created, pinned or joined ([`pinned_namespaces`]).
    pub host_ipc: bool,
    /// `hostPID` (`container` mode): no `CLONE_NEWPID`; the payload stays in
    /// the host PID namespace. Exclusive with [`Self::share_pid`] /
    /// [`Self::pid_target`].
    pub host_pid: bool,
    /// `shareProcessNamespace` (`sandbox` mode: create + pin the pod PID
    /// namespace and its reaper, [`pin_pod_pid_ns`]; `container` / `init`
    /// modes: join the pinned one through the confined fork path).
    /// Exclusive with [`Self::host_pid`] / [`Self::pid_target`].
    pub share_pid: bool,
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
    /// Explicit `privileged: true` authorization (`--privileged`,
    /// [`crate::api::ContainerSpec::privileged`]): required, with every
    /// capability, for a `Bidirectional` bind ([`check_mount_propagation`]),
    /// and the sole opt-out for `/proc` and volume kernel pseudo-fs hardening.
    pub privileged: bool,
    /// `securityContext.procMount: Unmasked` (`--unmasked-proc-mount`,
    /// [`crate::api::ContainerSpec::unmasked_proc_mount`]): skips default
    /// masked/read-only `/proc` and `/sys` paths for a non-privileged
    /// container (still hardens volume kernel pseudo-fs).
    pub unmasked_proc_mount: bool,
    /// `KEY=VALUE` environment.
    pub env: Vec<OsString>,
    /// Authorized pod-volumes root (`--volume-root`): every mount
    /// `source_root` must lie strictly below it. Lexical only: the launcher
    /// never re-opens it by pathname (see [`PinnedVolumeRoot`]).
    pub volume_root: Option<PathBuf>,
    /// `(st_dev, st_ino)` of the `--volume-root` directory rt pinned
    /// (`--volume-root-ident`); the fd rt hands over must match it.
    pub volume_root_ident: Option<(u64, u64)>,
    /// Bind mounts (the [`crate::api::MountSpec`] confinement contract).
    pub mounts: Vec<LaunchMount>,
    /// Attach container fd 0 to a stdin pipe handed back to rt (`container`/`init` only).
    pub stdin: bool,
    /// Allocate a pty: `exec` sessions, and (R3 P1-5) `container`/`init`
    /// payloads of a `tty: true` container — the slave becomes the payload's
    /// stdin/stdout/stderr and controlling terminal; rt gets the master.
    pub tty: bool,
    /// Initial terminal size `(rows, cols)` of an `exec` pty (`--tty-size
    /// ROWSxCOLS`): applied to the master (`TIOCSWINSZ`) BEFORE the session is
    /// forked, so the user command never starts on a `0x0` terminal (upstream
    /// applies the client's first channel-4 resize before the exec'd process
    /// runs; `stty size` would otherwise fail with `stty: standard input`).
    pub tty_size: Option<(u16, u16)>,
    /// Sandbox hostname (`sandbox` only; `None` preserves host hostname for
    /// `hostNetwork` pods).
    pub hostname: Option<String>,
    /// Payload argv.
    pub argv: Vec<OsString>,
    /// Per-pod user namespace ID range (`hostUsers: false`, KEP-127).
    pub userns: Option<crate::api::UserNsMapping>,
    /// Container joins a target container's PID namespace (target `pidfd` handed
    /// over via [`PID_TARGET_HANDOFF`]).
    pub pid_target: bool,
    /// Install the built-in `RuntimeDefault` seccomp BPF filter.
    pub seccomp_runtime_default: bool,
    /// `--seccomp-localhost <rel-path>`: compile and install an OCI JSON
    /// seccomp profile relative to [`crate::seccomp::seccomp_root`].
    pub seccomp_localhost: Option<String>,
    /// `--apparmor-profile <name>` ([`crate::api::ContainerSpec::apparmor_profile`]):
    /// `init` and every exec session write `exec <name>` to their own
    /// `attr/apparmor/exec` before anything else ([`crate::apparmor::set_onexec`]),
    /// so the payload's `execve` enters the profile or the launch fails.
    /// Refused outside `--isolation full`.
    pub apparmor_profile: Option<String>,
    /// `--devcg-attached`, `init` only (F-298(a)): the launcher attached the
    /// container's default-deny device program
    /// ([`crate::cgroup::applied::DEVICES`]) before `init` joined the leaf.
    /// Set by the launcher from its own applied bits when it spawns `init`
    /// ([`launch_payload`]); refused in every other mode, so rt can never
    /// assert it. Gates a non-privileged [`LaunchMount::devices`] bind
    /// ([`check_launch_devcg`]).
    pub devcg_attached: bool,
    /// `--oom-score-adj <score>` (`-1000..=1000`, `container` mode).
    pub oom_score_adj: Option<i32>,
    /// `--device`, F-300: device-plugin devices ([`crate::api::ContainerSpec::devices`]),
    /// each allowed by the leaf's device program and bind-mounted from its
    /// passed fd ([`bind_allocated_devices`]); `--isolation full`, a rootfs
    /// and no user namespace only.
    pub devices: Vec<LaunchDevice>,
}

/// F-300: one device-plugin device as the launcher receives it: its node
/// arrives as a passed `O_PATH` fd that must still be this exact node
/// ([`check_device_fd`]).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LaunchDevice {
    /// Absolute destination inside the rootfs.
    pub container_path: PathBuf,
    /// `BPF_DEVCG_ACC_*` bits (`rwm` subset, non-empty).
    pub access: u8,
    /// Block (else character) device.
    pub block: bool,
    /// Device major number.
    pub major: u32,
    /// Device minor number.
    pub minor: u32,
}

impl LaunchDevice {
    /// The `--device` node argument `<access>:<c|b>:<major>:<minor>`.
    fn node_arg(&self) -> String {
        let ty = if self.block { 'b' } else { 'c' };
        format!("{}:{ty}:{}:{}", self.access, self.major, self.minor)
    }

    fn parse_args(it: &mut dyn Iterator<Item = OsString>) -> io::Result<Self> {
        let node = it.next().ok_or_else(|| bad("--device node"))?;
        let path = PathBuf::from(it.next().ok_or_else(|| bad("--device container_path"))?);
        let parsed = node.to_str().and_then(|n| {
            let mut f = n.split(':');
            let access: u8 = f.next()?.parse().ok()?;
            let block = match f.next()? {
                "b" => true,
                "c" => false,
                _ => return None,
            };
            let d = Self {
                container_path: path,
                access,
                block,
                major: f.next()?.parse().ok()?,
                minor: f.next()?.parse().ok()?,
            };
            (f.next().is_none() && d.node_arg() == n).then_some(d)
        });
        match parsed {
            Some(d)
                if d.access != 0
                    && d.access & !crate::devcg::ACC_RWM == 0
                    && d.container_path.is_absolute() =>
            {
                Ok(d)
            }
            _ => Err(bad("bad --device")),
        }
    }

    /// The device-cgroup allow rule for exactly this node.
    #[must_use]
    pub const fn rule(&self) -> crate::devcg::DeviceRule {
        crate::devcg::DeviceRule {
            ty: if self.block {
                crate::devcg::DevType::Block
            } else {
                crate::devcg::DevType::Char
            },
            major: Some(self.major),
            minor: Some(self.minor),
            access: self.access,
        }
    }
}

/// F-300: `(block, major, minor)` of a passed device fd, which must name a
/// character or block device node (a regular file, directory or socket is
/// refused).
///
/// # Errors
/// `fstat` failure or not a device node.
pub fn stat_device_fd(fd: BorrowedFd<'_>) -> io::Result<(bool, u32, u32)> {
    use rustix::fs::FileType;
    let st = rustix::fs::fstat(fd)?;
    let block = match FileType::from_raw_mode(st.st_mode) {
        FileType::BlockDevice => true,
        FileType::CharacterDevice => false,
        _ => return Err(bad("passed device fd is not a character or block device")),
    };
    #[allow(clippy::useless_conversion)]
    let rdev = u64::from(st.st_rdev);
    Ok((block, rustix::fs::major(rdev), rustix::fs::minor(rdev)))
}

/// F-300: the passed fd still names `d`'s node (type and numbers); a node
/// replaced since it was granted is refused, never followed.
///
/// # Errors
/// Not a device node, or another one.
pub fn check_device_fd(fd: BorrowedFd<'_>, d: &LaunchDevice) -> io::Result<()> {
    if stat_device_fd(fd)? == (d.block, d.major, d.minor) {
        Ok(())
    } else {
        Err(bad(&format!(
            "device {}: the passed node is not the granted {} {}:{}",
            d.container_path.display(),
            if d.block {
                "block device"
            } else {
                "character device"
            },
            d.major,
            d.minor
        )))
    }
}

/// One bind mount as the launcher receives it: the confinement contract of
/// [`crate::api::MountSpec`], re-validated descriptor-relative at every launch.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LaunchMount {
    /// Volume root, strictly below `--volume-root`.
    pub source_root: PathBuf,
    /// Strictly relative path beneath `source_root` (empty = the root).
    pub sub_path: String,
    /// Absolute destination inside the rootfs (resolved `RESOLVE_IN_ROOT`).
    pub container_path: PathBuf,
    /// Read-only bind (enforced on the pinned mount itself).
    pub read_only: bool,
    /// `sub_path` may follow symlinks that stay beneath `source_root`.
    pub subpath_symlinks_beneath: bool,
    /// Expected `(st_dev, st_ino)` of `source_root`.
    pub root_identity: Option<(u64, u64)>,
    /// Kubelet-validated `hostPath` volume (never opened by pathname in the
    /// launcher; MUST arrive via [`Self::source_fd`] over `SCM_RIGHTS`).
    pub host_path: bool,
    /// `mountPropagation` ([`crate::api::MountSpec::propagation`]):
    /// re-authorized by [`check_launch_propagation`] and proven on the
    /// attached mount by [`check_propagation_tags`].
    pub propagation: rk_mount::MountPropagation,
    /// Device nodes stay usable on this bind (no `nodev`;
    /// [`crate::api::MountSpec::devices`]); `nosuid` is kept. The launcher
    /// re-authorizes explicit `privileged`, full [`PRIVILEGED_CAPS`] and no
    /// user namespace ([`check_launch_devices`]), or for a non-privileged
    /// container the attached device program ([`check_launch_devcg`],
    /// F-298(a)), and confines the source
    /// (`--volume-root` for path-based mounts, passed `SCM_RIGHTS` fds for
    /// `hostPath`), while trusting rt's privileged CRI client
    /// (`rustkube-kubelet-rt`) to restrict this bit to kubelet-authorized
    /// `hostPath` volumes.
    pub devices: bool,
    /// Bind source supplied as a pinned file descriptor over
    /// [`MOUNT_SOURCE_HANDOFF`] (`SCM_RIGHTS`); the launcher never opens
    /// `source_root` by pathname.
    pub source_fd: bool,
    /// Opt into non-recursive read-only enforcement (default `false` =
    /// recursive read-only across the cloned subtree, F-287). Only valid when
    /// [`Self::read_only`] is `true`.
    pub non_recursive_read_only: bool,
}

/// `--mount` option token of a non-default [`LaunchMount::propagation`].
const fn propagation_opt(p: rk_mount::MountPropagation) -> Option<&'static str> {
    match p {
        rk_mount::MountPropagation::None => None,
        rk_mount::MountPropagation::HostToContainer => Some("host-to-container"),
        rk_mount::MountPropagation::Bidirectional => Some("bidirectional"),
    }
}

impl LaunchMount {
    /// `ro`/`rw`, then (in this fixed order) `non-recursive-ro`,
    /// `symlinks-beneath`, `host-path`, `source-fd`, the propagation token and
    /// `devices`; `None` / `false` add nothing, so every released spelling is
    /// unchanged.
    fn opts_arg(&self) -> String {
        let mut o = String::from(if self.read_only { "ro" } else { "rw" });
        if self.non_recursive_read_only {
            o.push_str(",non-recursive-ro");
        }
        if self.subpath_symlinks_beneath {
            o.push_str(",symlinks-beneath");
        }
        if self.host_path {
            o.push_str(",host-path");
        }
        if self.source_fd {
            o.push_str(",source-fd");
        }
        if let Some(p) = propagation_opt(self.propagation) {
            o.push(',');
            o.push_str(p);
        }
        if self.devices {
            o.push_str(",devices");
        }
        o
    }

    /// Strict inverse of [`Self::opts_arg`]: only its exact canonical
    /// spellings parse (no reordering, duplicates or unknown tokens).
    fn parse_opts(opts: &str) -> Option<Self> {
        use rk_mount::MountPropagation as P;
        let mut it = opts.split(',');
        let read_only = match it.next()? {
            "ro" => true,
            "rw" => false,
            _ => return None,
        };
        let (mut non_recursive_ro, mut symlinks, mut host, mut source_fd, mut prop, mut devices) =
            (false, false, false, false, P::None, false);
        for tok in it {
            match tok {
                "non-recursive-ro" => non_recursive_ro = true,
                "symlinks-beneath" => symlinks = true,
                "host-path" => host = true,
                "source-fd" => source_fd = true,
                "host-to-container" => prop = P::HostToContainer,
                "bidirectional" => prop = P::Bidirectional,
                "devices" => devices = true,
                _ => return None,
            }
        }
        if non_recursive_ro && !read_only {
            return None;
        }
        let parsed = Self {
            read_only,
            non_recursive_read_only: non_recursive_ro,
            subpath_symlinks_beneath: symlinks,
            host_path: host,
            propagation: prop,
            devices,
            source_fd,
            ..Self::default()
        };
        (parsed.opts_arg() == opts).then_some(parsed)
    }

    fn parse_args(it: &mut dyn Iterator<Item = OsString>) -> io::Result<Self> {
        let mut next = |what: &str| it.next().ok_or_else(|| bad(what));
        let opts = next("--mount opts")?;
        let opts = opts
            .to_str()
            .and_then(Self::parse_opts)
            .ok_or_else(|| bad("bad --mount opts"))?;
        let source_root = PathBuf::from(next("--mount source_root")?);
        let sub_path = next("--mount sub_path")?
            .into_string()
            .map_err(|_err| bad("bad --mount sub_path"))?;
        let container_path = PathBuf::from(next("--mount container_path")?);
        let ident = next("--mount identity")?;
        let root_identity = match ident.to_str() {
            Some("-") => None,
            Some(_) => Some(parse_ident(&ident).ok_or_else(|| bad("bad --mount identity"))?),
            None => return Err(bad("bad --mount identity")),
        };
        Ok(Self {
            source_root,
            sub_path,
            container_path,
            root_identity,
            ..opts
        })
    }
}

pub(crate) fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, m.to_owned())
}

/// Parses a `ROWSxCOLS` terminal size argument (both non-zero).
fn parse_tty_size(v: &OsStr) -> Option<(u16, u16)> {
    let (r, c) = v.to_str()?.split_once('x')?;
    let size: (u16, u16) = (r.parse().ok()?, c.parse().ok()?);
    (size.0 > 0 && size.1 > 0).then_some(size)
}

/// Parses a `dev:ino` identity argument.
fn parse_ident(v: &OsStr) -> Option<(u64, u64)> {
    let (d, i) = v.to_str()?.split_once(':')?;
    Some((d.parse().ok()?, i.parse().ok()?))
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

    /// The payload joins an **existing, populated** PID namespace (a
    /// `--pid-target` container's or the pod's `--share-pid` one): `init`
    /// then stays in the host PID namespace for every privileged setup step
    /// and forks the already-confined payload into it
    /// ([`spawn_confined_pid_target_payload`]).
    #[must_use]
    pub fn joins_existing_pid_ns(&self) -> bool {
        self.pid_target || self.share_pid
    }

    /// At most one PID-namespace mode (`--pid-target`, `--share-pid`,
    /// `--host-pid`) is requested.
    ///
    /// # Errors
    /// Two or more modes (`InvalidInput`).
    pub fn check_pid_mode(&self) -> io::Result<()> {
        let n = u8::from(self.pid_target) + u8::from(self.share_pid) + u8::from(self.host_pid);
        if n > 1 {
            return Err(bad(
                "--pid-target, --share-pid and --host-pid are mutually exclusive",
            ));
        }
        Ok(())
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
            "--cpu-shares" => self.limits.cpu_shares = num(it.next(), "--cpu-shares")?,
            "--oom-score-adj" => {
                self.oom_score_adj = Some(crate::oom::parse(num(it.next(), "--oom-score-adj")?)?);
            }
            "--uid" => self.uid = Some(num(it.next(), "--uid")?),
            "--gid" => self.gid = Some(num(it.next(), "--gid")?),
            "--group" => self.groups.push(num(it.next(), "--group")?),
            "--caps" => {
                let v = it.next().ok_or_else(|| bad("--caps"))?;
                let hex = v.to_str().unwrap_or("").trim_start_matches("0x");
                self.caps = Some(u64::from_str_radix(hex, 16).map_err(|_err| bad("bad --caps"))?);
            }
            "--env" => self.env.push(it.next().ok_or_else(|| bad("--env"))?),
            "--volume-root" => self.volume_root = Some(path(it.next())?),
            "--privileged" => self.privileged = true,
            "--devcg-attached" => self.devcg_attached = true,
            "--unmasked-proc-mount" => self.unmasked_proc_mount = true,
            "--volume-root-ident" => {
                let v = it.next().ok_or_else(|| bad("--volume-root-ident"))?;
                self.volume_root_ident =
                    Some(parse_ident(&v).ok_or_else(|| bad("bad --volume-root-ident"))?);
            }
            "--mount" => self.mounts.push(LaunchMount::parse_args(it)?),
            "--device" => self.devices.push(LaunchDevice::parse_args(it)?),
            "--hostname" => {
                let v = it.next().ok_or_else(|| bad("--hostname"))?;
                self.hostname = Some(v.into_string().map_err(|_err| bad("bad --hostname"))?);
            }
            "--readonly-rootfs" => self.readonly_rootfs = true,
            "--no-new-privs" => self.no_new_privs = true,
            "--stdin" => self.stdin = true,
            "--tty" => self.tty = true,
            "--userns-host-start" => {
                let start: u32 = num(it.next(), "--userns-host-start")?;
                let u = self
                    .userns
                    .get_or_insert(crate::api::UserNsMapping::default());
                u.host_start = start;
            }
            "--userns-length" => {
                let len: u32 = num(it.next(), "--userns-length")?;
                let u = self
                    .userns
                    .get_or_insert(crate::api::UserNsMapping::default());
                u.length = len;
            }
            "--pid-target" => self.pid_target = true,
            "--seccomp-runtime-default" => self.seccomp_runtime_default = true,
            "--seccomp-localhost" => {
                let v = it.next().ok_or_else(|| bad("--seccomp-localhost"))?;
                let rel = v
                    .into_string()
                    .map_err(|v| bad(&format!("bad --seccomp-localhost {v:?}")))?;
                crate::seccomp::validate_localhost_path(&rel)
                    .map_err(|_err| bad("bad --seccomp-localhost"))?;
                self.seccomp_localhost = Some(rel);
            }
            "--apparmor-profile" => {
                let v = it.next().ok_or_else(|| bad("--apparmor-profile"))?;
                let name = v
                    .into_string()
                    .map_err(|v| bad(&format!("bad --apparmor-profile {v:?}")))?;
                if !crate::api::apparmor_profile_name_ok(&name) {
                    return Err(bad("bad --apparmor-profile"));
                }
                self.apparmor_profile = Some(name);
            }
            "--host-network" => self.host_network = true,
            "--host-ipc" => self.host_ipc = true,
            "--host-pid" => self.host_pid = true,
            "--share-pid" => self.share_pid = true,
            "--tty-size" => {
                let v = it.next().ok_or_else(|| bad("--tty-size"))?;
                self.tty_size = Some(parse_tty_size(&v).ok_or_else(|| bad("bad --tty-size"))?);
            }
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
            ("--cpu-shares", l.cpu_shares.to_string(), l.cpu_shares > 0),
        ] {
            if on {
                kv(k, v.as_ref());
            }
        }
        for (flag, val) in [
            ("--uid", self.uid.map(|u| u.to_string())),
            ("--gid", self.gid.map(|g| g.to_string())),
            ("--caps", self.caps.map(|c| format!("{c:x}"))),
            ("--oom-score-adj", self.oom_score_adj.map(|s| s.to_string())),
            ("--tty-size", self.tty_size.map(|(r, c)| format!("{r}x{c}"))),
            (
                "--volume-root-ident",
                self.volume_root_ident.map(|(d, i)| format!("{d}:{i}")),
            ),
        ] {
            if let Some(v) = val {
                kv(flag, v.as_ref());
            }
        }
        for g in &self.groups {
            kv("--group", g.to_string().as_ref());
        }
        for e in &self.env {
            kv("--env", e);
        }
        for (flag, val) in [
            ("--hostname", &self.hostname),
            ("--apparmor-profile", &self.apparmor_profile),
            ("--seccomp-localhost", &self.seccomp_localhost),
        ] {
            if let Some(v) = val {
                kv(flag, v.as_ref());
            }
        }
        if let Some(v) = &self.volume_root {
            kv("--volume-root", v.as_os_str());
        }
        if let Some(u) = self.userns {
            kv("--userns-host-start", u.host_start.to_string().as_ref());
            kv("--userns-length", u.length.to_string().as_ref());
        }
        for m in &self.mounts {
            a.push("--mount".into());
            a.push(m.opts_arg().into());
            a.push(m.source_root.as_os_str().to_owned());
            a.push(m.sub_path.clone().into());
            a.push(m.container_path.as_os_str().to_owned());
            a.push(
                m.root_identity
                    .map_or_else(|| "-".to_owned(), |(d, i)| format!("{d}:{i}"))
                    .into(),
            );
        }
        for d in &self.devices {
            a.push("--device".into());
            a.push(d.node_arg().into());
            a.push(d.container_path.as_os_str().to_owned());
        }
        for (k, on) in [
            ("--readonly-rootfs", self.readonly_rootfs),
            ("--no-new-privs", self.no_new_privs),
            ("--stdin", self.stdin),
            ("--tty", self.tty),
            ("--pid-target", self.pid_target),
            ("--seccomp-runtime-default", self.seccomp_runtime_default),
            ("--host-network", self.host_network),
            ("--host-ipc", self.host_ipc),
            ("--host-pid", self.host_pid),
            ("--share-pid", self.share_pid),
            ("--privileged", self.privileged),
            ("--unmasked-proc-mount", self.unmasked_proc_mount),
            ("--devcg-attached", self.devcg_attached),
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

/// The device cgroup of a container leaf (F-301), as containerd's CRI + runc
/// set it: a privileged container gets every device (`WithAllDevicesAllowed`),
/// any other one runc's default allow list plus the given extra rules.
#[derive(Clone, Copy, Debug)]
enum DevicePolicy<'a> {
    /// No device program (privileged).
    AllowAll,
    /// [`crate::devcg::RUNC_DEFAULT_ALLOW`] followed by these rules.
    DefaultDeny(&'a [crate::devcg::DeviceRule]),
}

impl DevicePolicy<'_> {
    /// The policy of `spec`; `extra` are its device-plugin devices' rules
    /// ([`LaunchDevice::rule`], F-300).
    fn of<'a>(spec: &LaunchSpec, extra: &'a [crate::devcg::DeviceRule]) -> DevicePolicy<'a> {
        if spec.privileged {
            DevicePolicy::AllowAll
        } else {
            DevicePolicy::DefaultDeny(extra)
        }
    }
}

/// F-340: a named launcher-side cgroup leaf error (kind kept).
#[cold]
#[inline(never)]
fn leaf_err(what: &str, leaf: &Path, e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{what} {}: {e}", leaf.display()))
}

struct LeafGuard {
    leaf: PathBuf,
    /// The leaf directory, pinned once right after `mkdir`
    /// ([`cgroup::open_cgroup_dir`]) and before any write; `None` only if
    /// that open failed (rollback then falls back to the path).
    dir: Option<std::fs::File>,
    original: Option<PathBuf>,
}

impl LeafGuard {
    /// Creates + limits + joins the leaf; remembers the original cgroup for rollback.
    /// The leaf directory is opened **once** (`O_DIRECTORY | O_NOFOLLOW`) and every
    /// limit write and the `cgroup.procs` join are descriptor-relative to that pin —
    /// the leaf path is never re-resolved between them.
    /// Any failure after `mkdir` (e.g. a limit the host cannot apply) rolls the leaf
    /// back before returning, so a refused launch never leaks an empty leaf.
    ///
    /// F-301: the device policy is attached after the limits and **before**
    /// the `cgroup.procs` join, so every process of a non-privileged leaf
    /// runs under it. When the host refuses it (`bpf(2)` blocked by seccomp,
    /// no `CAP_BPF`, no `CONFIG_CGROUP_BPF`) the container still runs, as before
    /// F-301: `nodev` on every mount is the device barrier, the applied bits
    /// lack [`cgroup::applied::DEVICES`] (anything that would drop `nodev`
    /// must check that bit), and a WARN names the error.
    fn join(
        leaf: &Path,
        limits: &LeafLimits,
        devices: DevicePolicy<'_>,
    ) -> io::Result<(Self, u32)> {
        let original = cgroup::self_cgroup()
            .map(|rel| Path::new(crate::rt::CGROUP_ROOT).join(rel.trim_start_matches('/')));
        match std::fs::create_dir(leaf) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
                return Err(leaf_err("create cgroup leaf", leaf, &e));
            }
            _ => {}
        }
        let mut guard = Self {
            leaf: leaf.to_path_buf(),
            dir: None,
            original,
        };
        let joined = step("open cgroup leaf", cgroup::open_cgroup_dir(leaf)).and_then(|dir| {
            // Pinned before the first write, so a rollback also goes through it.
            let dir = guard.dir.insert(dir);
            let mut f = step("apply cgroup limits", cgroup::apply_limits_at(dir, limits))?;
            if let DevicePolicy::DefaultDeny(extra) = devices {
                match crate::devcg::attach_default_deny(dir, extra) {
                    Ok(()) => f |= cgroup::applied::DEVICES,
                    Err(e) => Self::warn_device_cgroup(&e),
                }
            }
            step("join cgroup leaf (cgroup.procs)", cgroup::join_procs(dir))?;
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

    /// F-301 fallback: the device program could not be attached; the container
    /// runs with `nodev` on every mount (the pre-F-301 barrier). A refusal by
    /// the host's policy is a WARN; the kernel rejecting the program or the
    /// attachment ([`crate::devcg::is_kernel_rejection`]) is an ERROR, since
    /// no host setting fixes it.
    #[cold]
    #[inline(never)]
    fn warn_device_cgroup(e: &io::Error) {
        drop(writeln!(io::stderr(), "{}", Self::device_cgroup_warning(e)));
    }

    /// The log line of [`Self::warn_device_cgroup`].
    fn device_cgroup_warning(e: &io::Error) -> String {
        if crate::devcg::is_kernel_rejection(e) {
            format!(
                "rustkube-launch: ERROR device cgroup program rejected by the kernel ({e}): the \
                 container runs with nodev on every mount and no device program; a RustKube bug, an \
                 unsupported kernel or 64 programs already on the cgroup, not a host setting"
            )
        } else {
            format!(
                "rustkube-launch: WARN device cgroup unavailable ({e}): the container runs with \
                 nodev on every mount and no device program (allow bpf(2) and BPF_PROG_ATTACH \
                 for the runtime; before Linux 5.11 also raise its RLIMIT_MEMLOCK)"
            )
        }
    }

    /// Rollback: leave the leaf, kill whatever is in it, remove it.
    #[cold]
    #[inline(never)]
    fn rollback(&self) {
        // Astra R3 #4: back to the original cgroup through a pinned dirfd
        // (`O_DIRECTORY | O_NOFOLLOW`) and a non-creating `O_NOFOLLOW` write.
        if let Some(orig) = &self.original {
            drop(cgroup::open_cgroup_dir(orig).and_then(|d| cgroup::join_procs(&d)));
        }
        // Astra R2 #4: never a path-based `cgroup.kill`. Without a pin the
        // launcher never joined the leaf, so it holds no process of ours:
        // one plain `rmdir` (refused by the kernel unless empty) is all.
        let Some(dir) = &self.dir else {
            drop(std::fs::remove_dir(&self.leaf));
            return;
        };
        drop(cgroup::kill_all_at(dir));
        for _ in 0..200 {
            match cgroup::try_remove_pinned(&self.leaf, dir) {
                Ok(cgroup::Removal::Busy) => {}
                Ok(_) => return,
                // The path no longer names our leaf: never remove anything else.
                Err(e) if e.kind() == io::ErrorKind::InvalidData => return,
                Err(_) => {}
            }
            wait_readable(None, 5);
        }
    }
}

/// Joins the sandbox's pinned namespaces ([`pinned_namespaces`]): a missing
/// pin fails the launch (a non-`hostNetwork` / non-`hostIPC` container never
/// silently runs in the host network / IPC namespace); a `hostNetwork`
/// container skips `net`, a `hostIPC` one skips `ipc`.
///
/// F-340: every pin is opened `O_NOFOLLOW` and verified a live nsfs pin of
/// the expected type ([`verify_ns_pin`]) before `setns`: a pin whose bind
/// mount is gone (the node rebooted with a persistent run dir) fails closed
/// with a named step instead of a bare `EINVAL` from `setns`.
fn join_sandbox(dir: &Path, host_network: bool, host_ipc: bool) -> io::Result<u32> {
    let mut f = 0;
    for (name, ty) in pinned_namespaces(host_network, host_ipc) {
        let fd = rustix::fs::open(
            dir.join(name),
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|e| ns_pin_err(name, &format!("open: {e}"), io::Error::from(e).kind()))?;
        verify_ns_pin(fd.as_fd(), name, ty)?;
        rustix::thread::move_into_link_name_space(fd.as_fd(), Some(ty)).map_err(|e| {
            io::Error::new(
                io::Error::from(e).kind(),
                format!("join sandbox {name} namespace: setns: {e}"),
            )
        })?;
        f |= match name {
            "net" => applied::NET,
            "ipc" => applied::IPC,
            "uts" => applied::UTS,
            _ => 0,
        };
    }
    Ok(f)
}

/// F-340: the error of a sandbox namespace pin that cannot be joined.
#[cold]
#[inline(never)]
fn ns_pin_err(name: &str, why: &str, kind: io::ErrorKind) -> io::Error {
    io::Error::new(
        kind,
        format!("join sandbox {name} namespace: <sandbox>/{name} {why}"),
    )
}

/// F-340: `fd` (opened from `<sandbox>/<name>`) is a live namespace pin of
/// type `ty`: nsfs (`NSFS_MAGIC`; a pin file whose bind mount is gone, e.g.
/// after a reboot with a persistent run dir, is a plain file) and
/// `NS_GET_NSTYPE` equal to `ty`.
///
/// # Errors
/// `InvalidData` naming the pin and what it is instead.
pub fn verify_ns_pin(fd: BorrowedFd<'_>, name: &str, ty: LinkNameSpaceType) -> io::Result<()> {
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let f_type = rustix::fs::fstatfs(fd)
        .map_err(|e| ns_pin_err(name, &format!("statfs: {e}"), io::Error::from(e).kind()))?
        .f_type as i64;
    if f_type != NSFS_MAGIC {
        return Err(ns_pin_err(
            name,
            &format!(
                "is not a live namespace pin (filesystem type {f_type:#x}, not nsfs): its bind \
                 mount is gone (node rebooted or pin unmounted); the pod sandbox must be re-created"
            ),
            io::ErrorKind::InvalidData,
        ));
    }
    let got = crate::sys::ns_get_nstype(fd)
        .map_err(|e| ns_pin_err(name, &format!("NS_GET_NSTYPE: {e}"), e.kind()))?;
    if got != ty as u32 {
        return Err(ns_pin_err(
            name,
            &format!("is a namespace of type {got:#x}, not {:#x}", ty as u32),
            io::ErrorKind::InvalidData,
        ));
    }
    Ok(())
}

/// F-340: every namespace pin a sandbox joins ([`pinned_namespaces`]) is
/// present beneath the sandbox directory `dir` (opened `O_NOFOLLOW`) and live
/// ([`verify_ns_pin`]). rt reports a sandbox failing this `NotReady` and
/// refuses to start containers in it.
///
/// # Errors
/// The first missing or dead pin.
pub fn verify_sandbox_pins_at(
    dir: BorrowedFd<'_>,
    host_network: bool,
    host_ipc: bool,
) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    for (name, ty) in pinned_namespaces(host_network, host_ipc) {
        let fd = rustix::fs::openat(
            dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| ns_pin_err(name, &format!("open: {e}"), io::Error::from(e).kind()))?;
        verify_ns_pin(fd.as_fd(), name, ty)?;
    }
    Ok(())
}

/// F-340: whether a [`verify_sandbox_pins_at`] / [`verify_ns_pin`] error
/// proves the pin dead — missing (`ENOENT`), not nsfs, or a namespace of
/// another type (`InvalidData`) — rather than an inconclusive observation
/// (`EMFILE`, `ENOMEM`, `EACCES`, … any other error), after which the
/// sandbox may well be healthy. Both fail a launch closed; only a dead pin
/// may make rt report the sandbox `NotReady` (and so get it torn down).
#[must_use]
pub fn pin_error_is_dead(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::InvalidData
    )
}

/// F-340: whether a failed [`verify_pod_pid_ns`] proves the shared PID
/// namespace broken (a missing pin or reaper, a proven mismatch) rather
/// than having failed to look (`EMFILE`, `EACCES`, `ELOOP`, …: retried,
/// never a `NotReady`).
#[must_use]
pub fn pid_ns_error_is_dead(e: &io::Error) -> bool {
    pin_error_is_dead(e) || e.kind() == io::ErrorKind::InvalidInput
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
            let _ignored = rustix::event::poll(&mut [], Some(&ts));
            false
        }
    }
}

/// Reads the `init` status socket: `Ok(())` on EOF without data (execve
/// succeeded), else the one datagram `init` reported (its own step-named
/// setup error). F-340: the launcher's own failures here name the step.
fn read_init_status(st_r: &OwnedFd) -> io::Result<()> {
    if !wait_readable(Some(st_r.as_fd()), INIT_STATUS_TIMEOUT_SECS * 1000) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "read init status: init setup timed out",
        ));
    }
    let mut buf = vec![0u8; 4096];
    let n = loop {
        match rustix::io::read(st_r, &mut buf[..]) {
            Err(rustix::io::Errno::INTR) => {}
            r => break step("read init status", r)?,
        }
    };
    match buf.get(..n) {
        None | Some([]) => Ok(()),
        Some(msg) => Err(io::Error::other(String::from_utf8_lossy(msg).into_owned())),
    }
}

/// Waits for rt's commit ACK for `(id, pid)` on `sock`.
///
/// # Errors
/// EOF (rt died or rolled back), a foreign record, or [`COMMIT_TIMEOUT_MS`].
fn await_commit(sock: BorrowedFd<'_>, id: ContainerId, pid: i32) -> io::Result<()> {
    await_commit_fds(sock, id, pid).map(drop)
}

/// [`await_commit`] that returns the fds attached to the ACK (the exec status
/// socket of a relayed session; none otherwise).
///
/// # Errors
/// As [`await_commit`].
fn await_commit_fds(sock: BorrowedFd<'_>, id: ContainerId, pid: i32) -> io::Result<wire::Fds> {
    if !wait_readable(Some(sock), COMMIT_TIMEOUT_MS) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "no commit ack from rt",
        ));
    }
    match wire::recv(sock)? {
        Some((m, fds)) if m.op == COMMIT && m.id == id && m.pid == pid => Ok(fds),
        Some(_) => Err(bad("unexpected record instead of commit ack")),
        None => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "rt closed the launcher socket before committing",
        )),
    }
}

/// Record rt (to the launcher) and the launcher (to `init`) use to hand over
/// the pinned `--volume-root` fd (`SCM_RIGHTS`, exactly one fd, matching id).
pub const VOLUME_ROOT_HANDOFF: wire::Op = wire::Op::Entry;
/// Record rt (to the launcher) and the launcher (to `init`) use to hand over
/// one kubelet-passed mount source fd (`SCM_RIGHTS`, exactly one fd, matching
/// id, `aux = mount index`).
pub const MOUNT_SOURCE_HANDOFF: wire::Op = wire::Op::Sync;
/// Record rt uses to hand over the target container's live `(pid, pidfd)` for
/// `targetContainerName` (`SCM_RIGHTS`, one pidfd, matching id).
pub const PID_TARGET_HANDOFF: wire::Op = wire::Op::Watch;

/// Record the launcher uses to hand the container's stdin pipe read end to
/// `init` over the status socket (`SCM_RIGHTS`, exactly one fd, matching id).
pub const STDIN_HANDOFF: wire::Op = wire::Op::Store;

/// Prefix of a launcher setup-error report: a raw `SOCK_SEQPACKET` datagram
/// (never a [`wire::Msg`], whose `RKA` magic it cannot match) sent on the
/// control socket right before a failing `container`/`exec` launcher exits,
/// so rt surfaces the real cause instead of "exited without handoff".
pub const LAUNCH_ERROR_MAGIC: [u8; 4] = *b"RKLE";
/// Longest error text a [`LAUNCH_ERROR_MAGIC`] report carries (UTF-8, cut on
/// a char boundary).
pub const MAX_LAUNCH_ERROR: usize = 2048;

/// `--volume-root`, opened **once** and pinned (P1-1).
///
/// rt walks the configured path from `/` with `openat2(RESOLVE_BENEATH |
/// RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` and `O_DIRECTORY |
/// O_NOFOLLOW` — no component may be a symlink — records the directory's
/// `(st_dev, st_ino)` and retains the `O_PATH` fd for its whole life (the
/// kubelet may create the directory lazily: rt then pins it at first use and
/// keeps that pin). Every launch with mounts receives a dup of **that** fd
/// over the control socket ([`VOLUME_ROOT_HANDOFF`]); the launcher verifies
/// its identity against `--volume-root-ident` and passes it on to `init`
/// the same way. Mount sources are resolved beneath this fd only — the
/// pathname is never re-opened, so swapping a component of it for a symlink
/// after the pin redirects nothing.
#[derive(Debug)]
pub struct PinnedVolumeRoot {
    path: PathBuf,
    fd: OwnedFd,
    ident: (u64, u64),
}

fn fd_ident(fd: BorrowedFd<'_>) -> io::Result<(u64, u64)> {
    let st = rustix::fs::fstat(fd)?;
    Ok((st.st_dev, st.st_ino))
}

impl PinnedVolumeRoot {
    /// Pins `path` with a symlink-refusing walk from `/`.
    ///
    /// # Errors
    /// A non-normalized or root path, a symlink in any component, or a
    /// missing / non-directory target.
    pub fn pin(path: &Path) -> io::Result<Self> {
        use rustix::fs::{Mode, OFlags};
        if !crate::ids::is_normalized_absolute(path) {
            return Err(bad("--volume-root must be a normalized absolute path"));
        }
        let rel = path_str(path, "--volume-root")?.trim_start_matches('/');
        if rel.is_empty() {
            return Err(bad("--volume-root must not be /"));
        }
        let slash = rustix::fs::open(
            "/",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let fd = rk_mount::open_beneath_no_symlinks(
            &slash,
            rel,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        )
        .map_err(rk_err(
            "pin --volume-root (walk from / with RESOLVE_NO_SYMLINKS)",
        ))?;
        let ident = fd_ident(fd.as_fd())?;
        Ok(Self {
            path: path.to_path_buf(),
            fd,
            ident,
        })
    }

    /// Adopts a pinned fd received over a control socket: it must be a
    /// directory with exactly the `expected` identity.
    ///
    /// # Errors
    /// Wrong type or identity, or a non-normalized `path`.
    pub fn adopt(path: &Path, fd: OwnedFd, expected: (u64, u64)) -> io::Result<Self> {
        use rustix::fs::FileType;
        if !crate::ids::is_normalized_absolute(path) {
            return Err(bad("--volume-root must be a normalized absolute path"));
        }
        let st = rustix::fs::fstat(&fd)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(bad("pinned --volume-root fd is not a directory"));
        }
        if (st.st_dev, st.st_ino) != expected {
            return Err(bad(
                "pinned --volume-root fd does not match --volume-root-ident",
            ));
        }
        Ok(Self {
            path: path.to_path_buf(),
            fd,
            ident: expected,
        })
    }

    /// The configured path (lexical prefix of every `source_root`).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `(st_dev, st_ino)` recorded at pin time.
    #[must_use]
    pub fn ident(&self) -> (u64, u64) {
        self.ident
    }

    /// The pinned directory fd.
    #[must_use]
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// Receives the pinned `--volume-root` fd ([`VOLUME_ROOT_HANDOFF`]) on `sock`
/// and adopts it against `spec`'s `--volume-root` / `--volume-root-ident`.
///
/// # Errors
/// Missing flags, timeout, EOF, a foreign record or an identity mismatch.
pub fn receive_volume_root(
    sock: BorrowedFd<'_>,
    spec: &LaunchSpec,
    id: ContainerId,
) -> io::Result<PinnedVolumeRoot> {
    let path = spec
        .volume_root
        .as_deref()
        .ok_or_else(|| bad("bind mounts require --volume-root"))?;
    let ident = spec
        .volume_root_ident
        .ok_or_else(|| bad("bind mounts require --volume-root-ident"))?;
    if !wait_readable(Some(sock), INIT_STATUS_TIMEOUT_SECS * 1000) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "no pinned --volume-root fd handed over",
        ));
    }
    match wire::recv(sock)? {
        Some((m, mut fds)) if m.op == VOLUME_ROOT_HANDOFF && m.id == id && fds.count() == 1 => {
            let fd = fds
                .take1()
                .ok_or_else(|| bad("pinned --volume-root fd missing"))?;
            PinnedVolumeRoot::adopt(path, fd, ident)
        }
        Some(_) => Err(bad(
            "unexpected record instead of the pinned --volume-root fd",
        )),
        None => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "control socket closed before the pinned --volume-root fd",
        )),
    }
}

/// Receives every kubelet-passed mount source fd ([`MOUNT_SOURCE_HANDOFF`]) on
/// `sock` in mount order, validating each fd's identity, file type, filesystem
/// magic and access mode against `spec.mounts[idx]`.
///
/// # Errors
/// Timeout, EOF, unexpected record / index, or fd contract violation.
pub fn receive_mount_source_fds(
    sock: BorrowedFd<'_>,
    spec: &LaunchSpec,
    id: ContainerId,
) -> io::Result<Vec<Option<OwnedFd>>> {
    let mut out = Vec::with_capacity(spec.mounts.len());
    for (idx, m) in spec.mounts.iter().enumerate() {
        if !m.source_fd {
            out.push(None);
            continue;
        }
        if !wait_readable(Some(sock), INIT_STATUS_TIMEOUT_SECS * 1000) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("no passed mount source fd handed over for mount {idx}"),
            ));
        }
        let expected_aux = u32::try_from(idx).map_err(|_err| bad("mount index overflow"))?;
        let fd = match wire::recv(sock)? {
            Some((msg, mut fds))
                if msg.op == MOUNT_SOURCE_HANDOFF
                    && msg.id == id
                    && msg.aux == expected_aux
                    && fds.count() == 1 =>
            {
                fds.take1()
                    .ok_or_else(|| bad("passed mount source fd missing"))?
            }
            Some(_) => {
                return Err(bad(
                    "unexpected record instead of passed mount source fd handoff",
                ));
            }
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "control socket closed before passed mount source fd handoff",
                ));
            }
        };
        validate_passed_mount_fd(fd.as_fd(), m.root_identity)?;
        out.push(Some(fd));
    }
    Ok(out)
}

/// Receives the container's stdin pipe read end ([`STDIN_HANDOFF`]) on `sock`.
///
/// # Errors
/// Timeout, EOF, or a foreign / fd-less record.
fn receive_stdin(sock: BorrowedFd<'_>, id: ContainerId) -> io::Result<OwnedFd> {
    if !wait_readable(Some(sock), INIT_STATUS_TIMEOUT_SECS * 1000) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "no container stdin pipe handed over",
        ));
    }
    match wire::recv(sock)? {
        Some((m, mut fds)) if m.op == STDIN_HANDOFF && m.id == id && fds.count() == 1 => fds
            .take1()
            .ok_or_else(|| bad("container stdin pipe fd missing")),
        Some(_) => Err(bad("unexpected record instead of container stdin pipe")),
        None => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "control socket closed before container stdin pipe",
        )),
    }
}

/// Encodes a [`LAUNCH_ERROR_MAGIC`] report for `err` (bounded, valid UTF-8).
#[must_use]
pub fn encode_launch_error(err: &str) -> Vec<u8> {
    let mut end = err.len().min(MAX_LAUNCH_ERROR);
    while !err.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = Vec::with_capacity(LAUNCH_ERROR_MAGIC.len() + end);
    out.extend_from_slice(&LAUNCH_ERROR_MAGIC);
    out.extend_from_slice(err.get(..end).unwrap_or_default().as_bytes());
    out
}

/// Best-effort: sends `err` as a [`LAUNCH_ERROR_MAGIC`] datagram on `sock`.
fn report_launch_error(sock: BorrowedFd<'_>, err: &io::Error) {
    let _ignored = rustix::net::send(
        sock,
        &encode_launch_error(&err.to_string()),
        rustix::net::SendFlags::NOSIGNAL | rustix::net::SendFlags::DONTWAIT,
    );
}

/// One record from a launcher's control socket.
#[derive(Debug)]
pub enum LauncherRecord {
    /// A protocol record (`Launched`, ...).
    Msg(wire::Msg, wire::Fds),
    /// A structured setup error the launcher reported before exiting.
    Error(String),
}

/// Receives the next launcher record: a [`LAUNCH_ERROR_MAGIC`] report is
/// recognised by peeking (without consuming any `SCM_RIGHTS`), everything
/// else goes through [`wire::recv`]. `Ok(None)` is EOF.
///
/// # Errors
/// Socket errors or a malformed protocol record.
pub fn recv_launcher_record(sock: BorrowedFd<'_>) -> io::Result<Option<LauncherRecord>> {
    use rustix::net::RecvFlags;
    let mut head = [0u8; LAUNCH_ERROR_MAGIC.len()];
    let (n, _) = loop {
        match rustix::net::recv(sock, &mut head, RecvFlags::PEEK) {
            Err(rustix::io::Errno::INTR) => {}
            r => break r?,
        }
    };
    if n == head.len() && head == LAUNCH_ERROR_MAGIC {
        let mut buf = vec![0u8; LAUNCH_ERROR_MAGIC.len() + MAX_LAUNCH_ERROR];
        let (n, _) = loop {
            match rustix::net::recv(sock, &mut buf[..], RecvFlags::empty()) {
                Err(rustix::io::Errno::INTR) => {}
                r => break r?,
            }
        };
        let text = buf.get(LAUNCH_ERROR_MAGIC.len()..n).unwrap_or_default();
        return Ok(Some(LauncherRecord::Error(
            String::from_utf8_lossy(text).into_owned(),
        )));
    }
    Ok(wire::recv(sock)?.map(|(m, f)| LauncherRecord::Msg(m, f)))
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
    spec.check_pid_mode()?;
    // Astra R1 P1-6: `shareProcessNamespace` never silently degrades to the
    // host PID namespace.
    if spec.share_pid && !full {
        return Err(bad("--share-pid requires --isolation full"));
    }
    if full && spec.share_pid && spec.sandbox.is_none() {
        return Err(bad("--share-pid requires --sandbox"));
    }
    // P1-1: the pinned `--volume-root` fd and any kubelet-passed mount source
    // fds come from rt over `SCM_RIGHTS`, never from an unconfined path walk.
    let needs_vroot = full && spec.mounts.iter().any(|m| !m.source_fd);
    let vroot = if !needs_vroot {
        None
    } else {
        Some(step(
            "receive --volume-root",
            receive_volume_root(sock, spec, id),
        )?)
    };
    let mount_fds = if full && spec.mounts.iter().any(|m| m.source_fd) {
        step(
            "receive mount source fds",
            receive_mount_source_fds(sock, spec, id),
        )?
    } else {
        Vec::new()
    };
    check_launch_device_spec(spec)?;
    let device_fds = step("receive device fds", receive_device_fds(sock, spec, id))?;
    let pid_target = if spec.pid_target {
        Some(step(
            "receive target container pidfd",
            receive_pid_target(sock, id),
        )?)
    } else {
        None
    };
    let mut f = 0;
    let leaf = match &spec.cgroup {
        Some(p) => {
            let rules: Vec<crate::devcg::DeviceRule> =
                spec.devices.iter().map(LaunchDevice::rule).collect();
            let (g, bits) = LeafGuard::join(p, &spec.limits, DevicePolicy::of(spec, &rules))?;
            f |= bits;
            Some(g)
        }
        None => None,
    };
    let res = match spec.oom_score_adj {
        Some(score) => step("set oom_score_adj", crate::oom::apply(score)),
        None => Ok(()),
    }
    .and_then(|()| {
        launch_payload(
            sock,
            spec,
            id,
            full,
            f,
            vroot.as_ref(),
            (mount_fds, device_fds),
            pid_target.as_ref(),
            leaf.as_ref(),
        )
    });
    if res.is_err() {
        if let Some(g) = &leaf {
            g.rollback();
        }
    }
    res
}

/// The payload's stdio ends (launcher side).
struct PayloadStdio {
    /// rt's stdout read end (the pty master for a `tty` payload).
    out_r: OwnedFd,
    /// rt's stderr read end (already at EOF for a `tty` payload).
    err_r: OwnedFd,
    /// `init`'s stdout (pipe write end, or the pty slave).
    out_w: Stdio,
    /// `init`'s stderr (pipe write end, or the pty slave).
    err_w: Stdio,
    /// `init`'s stdin pipe read end (`stdin: true`, non-tty only).
    in_r: Option<OwnedFd>,
    /// rt's stdin pipe write end (`stdin: true`, non-tty only).
    in_w: Option<OwnedFd>,
}

/// Resolves the host `(uid, gid)` that should own the payload's stdio inodes
/// (`pipefs` pipes or `devpts` slave) so a non-root or user-namespaced
/// container process without `CAP_DAC_OVERRIDE` can reopen `/dev/stdout`,
/// `/dev/stderr`, and `/dev/stdin` (`/proc/self/fd/{0,1,2}`), matching
/// `runc`'s `fixStdioPermissions`.
///
/// Returns `Ok(None)` when the launcher is unprivileged or the target host
/// `(uid, gid)` already matches `(euid, egid)`.
fn resolve_stdio_owner(
    uid: Option<u32>,
    gid: Option<u32>,
    userns: Option<crate::api::UserNsMapping>,
    euid: u32,
    egid: u32,
) -> io::Result<Option<(rustix::process::Uid, rustix::process::Gid)>> {
    if euid != 0 {
        return Ok(None);
    }
    let c_uid = uid.unwrap_or(0);
    let c_gid = gid.unwrap_or(0);
    let (host_uid, host_gid) = match userns {
        Some(m) => {
            if c_uid >= m.length || c_gid >= m.length {
                return Err(bad("stdio owner uid/gid outside userns mapping"));
            }
            let hu = m
                .host_start
                .checked_add(c_uid)
                .ok_or_else(|| bad("stdio owner uid overflow"))?;
            let hg = m
                .host_start
                .checked_add(c_gid)
                .ok_or_else(|| bad("stdio owner gid overflow"))?;
            (hu, hg)
        }
        None => (c_uid, c_gid),
    };
    if host_uid == euid && host_gid == egid {
        return Ok(None);
    }
    Ok(Some((
        rustix::process::Uid::from_raw(host_uid),
        rustix::process::Gid::from_raw(host_gid),
    )))
}

/// Computes the host `(uid, gid)` for `spec`'s stdio descriptors using the
/// current process's effective IDs.
fn stdio_owner(
    spec: &LaunchSpec,
) -> io::Result<Option<(rustix::process::Uid, rustix::process::Gid)>> {
    resolve_stdio_owner(
        spec.uid,
        spec.gid,
        spec.userns,
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    )
}

/// Transfers ownership of a newly created stdio pipe or pty slave inode to
/// `owner`. For a pty slave (`keep_gid == true`), only UID is changed so
/// `grantpt`'s `tty` group stays intact (matching `runc`).
fn chown_stdio_fd(
    fd: BorrowedFd<'_>,
    owner: Option<(rustix::process::Uid, rustix::process::Gid)>,
    keep_gid: bool,
) -> io::Result<()> {
    let Some((uid, gid)) = owner else {
        return Ok(());
    };
    let gid = (!keep_gid).then_some(gid);
    rustix::fs::fchown(fd, Some(uid), gid).map_err(|e| {
        let io = io::Error::from(e);
        io::Error::new(io.kind(), format!("fchown container stdio: {io}"))
    })
}

/// R3 P1-5: a `tty` payload runs on a fresh pty. Its stdout AND stderr are
/// the slave (`init` also makes it stdin + the controlling terminal); rt
/// reads the master as `stdout` (one terminal stream, logged as stdout like
/// upstream) and gets an `stderr` pipe already at EOF. Otherwise: pipes, plus
/// a stdin pipe for `stdin: true`.
fn payload_stdio(spec: &LaunchSpec) -> io::Result<PayloadStdio> {
    let cloexec = rustix::pipe::PipeFlags::CLOEXEC;
    let owner = stdio_owner(spec)?;
    let (out_r, err_r, out_w, err_w) = if spec.tty {
        use rustix::pty::OpenptFlags;
        let master =
            rustix::pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
        rustix::pty::grantpt(&master)?;
        rustix::pty::unlockpt(&master)?;
        let slave = rustix::pty::ioctl_tiocgptpeer(
            &master,
            OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC,
        )?;
        chown_stdio_fd(slave.as_fd(), owner, true)?;
        let (dead_r, dead_w) = rustix::pipe::pipe_with(cloexec)?;
        drop(dead_w); // the payload's stderr is the terminal
        let out_w = Stdio::from(slave.try_clone()?);
        (master, dead_r, out_w, Stdio::from(slave))
    } else {
        let (r, w) = rustix::pipe::pipe_with(cloexec)?;
        let (er, ew) = rustix::pipe::pipe_with(cloexec)?;
        chown_stdio_fd(w.as_fd(), owner, false)?;
        chown_stdio_fd(ew.as_fd(), owner, false)?;
        (r, er, Stdio::from(w), Stdio::from(ew))
    };
    let (in_r, in_w) = if spec.stdin && !spec.tty {
        let (r, w) = rustix::pipe::pipe_with(cloexec)?;
        chown_stdio_fd(r.as_fd(), owner, false)?;
        (Some(r), Some(w))
    } else {
        (None, None)
    };
    Ok(PayloadStdio {
        out_r,
        err_r,
        out_w,
        err_w,
        in_r,
        in_w,
    })
}

/// Receives the target container's `(pid, pidfd)` for `targetContainerName`.
fn receive_pid_target(sock: BorrowedFd<'_>, id: ContainerId) -> io::Result<(i32, OwnedFd)> {
    if !wait_readable(Some(sock), INIT_STATUS_TIMEOUT_SECS * 1000) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "no target container pidfd handed over",
        ));
    }
    match wire::recv(sock)? {
        Some((m, mut fds)) if m.op == PID_TARGET_HANDOFF && m.id == id && fds.count() == 1 => {
            let fd = fds
                .take1()
                .ok_or_else(|| bad("target container pidfd missing"))?;
            Ok((m.pid, fd))
        }
        Some(_) => Err(bad("unexpected record instead of target container pidfd")),
        None => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "control socket closed before target container pidfd",
        )),
    }
}

fn take2(fds: &mut wire::Fds) -> Option<[OwnedFd; 2]> {
    match &mut fds.0 {
        [a @ Some(_), b @ Some(_), None, None] => Some([a.take()?, b.take()?]),
        _ => None,
    }
}

/// Opens the live target container's `(pid_ns, mnt_ns)` fds race-free: proves
/// via `target_pidfd` both before and after opening `/proc/<target_pid>/ns/*`
/// that `target_pid` was not recycled. Never joins `target_pid_ns` in the
/// caller — all privileged setup runs outside the target PID namespace.
fn open_target_pid_and_mnt_ns(
    target_pid: i32,
    target_pidfd: BorrowedFd<'_>,
) -> io::Result<(OwnedFd, OwnedFd)> {
    use rustix::fs::{Mode, OFlags};
    if target_pid <= 0 {
        return Err(bad("invalid target container pid"));
    }
    let dir = rustix::fs::open(
        format!("/proc/{target_pid}"),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("join target pid ns: open /proc/{target_pid}: {e}"),
        )
    })?;
    if wait_readable(Some(target_pidfd), 0) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("join target pid ns: target container pid {target_pid} exited before attach"),
        ));
    }
    let pid_ns = rustix::fs::openat(
        &dir,
        "ns/pid",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("join target pid ns: open /proc/{target_pid}/ns/pid: {e}"),
        )
    })?;
    let mnt_ns = rustix::fs::openat(
        &dir,
        "ns/mnt",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("join target pid ns: open /proc/{target_pid}/ns/mnt: {e}"),
        )
    })?;
    if wait_readable(Some(target_pidfd), 0) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("join target pid ns: target container pid {target_pid} exited during attach"),
        ));
    }
    Ok((pid_ns, mnt_ns))
}

/// Opens `<sandbox>/pid` beneath the pinned sandbox directory `sb`
/// (`O_NOFOLLOW`: a planted symlink is never followed) and verifies it is an
/// nsfs pin (`NSFS_MAGIC`, a planted regular file is refused) of a namespace
/// distinct from the caller's own PID namespace (never the host's). Its
/// type (PID) is enforced by the eventual `setns(.., CLONE_NEWPID)` and by
/// [`validate_cloned_proc`].
///
/// # Errors
/// Missing, non-nsfs or host pin.
pub fn open_pid_ns_pin(sb: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    let pin = rustix::fs::openat(
        sb,
        PID_PIN_NAME,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("shared pid: open <sandbox>/{PID_PIN_NAME}: {e}"),
        )
    })?;
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let f_type = rustix::fs::fstatfs(&pin)?.f_type as i64;
    if f_type != NSFS_MAGIC {
        return Err(bad(
            "shared pid: <sandbox>/pid is not an nsfs namespace pin",
        ));
    }
    let own = rustix::fs::open(
        "/proc/self/ns/pid",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if fd_ident(pin.as_fd())? == fd_ident(own.as_fd())? {
        return Err(bad(
            "shared pid: <sandbox>/pid is the caller's own (host) PID namespace",
        ));
    }
    Ok(pin)
}

/// `shareProcessNamespace`: opens the sandbox's pinned pod PID namespace
/// (`<dir>/pid`, [`open_pid_ns_pin`]) and a private, non-recursive detached
/// clone (`open_tree(OPEN_TREE_CLONE)`) of its procfs (`<dir>/proc`), both
/// strictly beneath the sandbox directory pinned once (`O_DIRECTORY |
/// O_NOFOLLOW`). The clone must be a procfs root whose PID 1 lives in exactly
/// that namespace ([`validate_cloned_proc`]) — which also proves the pod
/// reaper is alive (a dead PID 1 leaves no `1/ns/pid`). Never joins the
/// namespace in the caller: `init` forks the confined payload into it.
///
/// # Errors
/// Missing / planted / foreign pins, a dead reaper, or any open failure.
pub fn open_pod_pid_ns_and_proc(dir: &Path) -> io::Result<(OwnedFd, OwnedFd)> {
    use rustix::fs::{Mode, OFlags};
    use rustix::mount::OpenTreeFlags;
    let sb = rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("shared pid: open sandbox dir {}: {e}", dir.display()),
        )
    })?;
    let pid_ns = open_pid_ns_pin(sb.as_fd())?;
    check_pid_ns_owner(sb.as_fd(), pid_ns.as_fd())?;
    let proc_dir = rustix::fs::openat(
        &sb,
        PROC_PIN_NAME,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("shared pid: open <sandbox>/{PROC_PIN_NAME}: {e}"),
        )
    })?;
    let tree = step(
        "shared pid: open_tree(<sandbox>/proc)",
        rustix::mount::open_tree(
            &proc_dir,
            "",
            OpenTreeFlags::AT_EMPTY_PATH
                | OpenTreeFlags::OPEN_TREE_CLONE
                | OpenTreeFlags::OPEN_TREE_CLOEXEC,
        ),
    )?;
    drop(proc_dir);
    validate_cloned_proc(tree.as_fd(), pid_ns.as_fd()).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "shared pid: <sandbox>/proc is not the live pod PID namespace's procfs \
                 (pod reaper gone?): {e}"
            ),
        )
    })?;
    // Astra R2 P1-4: never join a pod PID namespace whose PID 1 is not
    // mount-confined (a pre-upgrade reaper in the host mount namespace).
    check_reaper_mount_ns(tree.as_fd())?;
    step(
        "shared pid: make detached /proc private",
        sys::mount_setattr_attrs(tree.as_fd(), 0, sys::MS_PRIVATE, true),
    )?;
    Ok((pid_ns, tree))
}

/// Astra R2 P1-4: the pod reaper (`<proc>/1`, `proc_root` a procfs root of
/// the pod PID namespace) must run in its own private mount namespace
/// ([`confine_pidns_init`]), never the caller's: a reaper still sharing the
/// rt / launcher mount namespace (one spawned before the confinement
/// existed) would hand a container with `CAP_SYS_ADMIN` + `CAP_SYS_PTRACE`
/// the host mounts through `/proc/1/ns/mnt` / `/proc/1/root`. Returns the
/// reaper's mount-namespace identity.
///
/// # Errors
/// The reaper shares the caller's mount namespace, or an open failure.
fn check_reaper_mount_ns(proc_root: BorrowedFd<'_>) -> io::Result<(u64, u64)> {
    use rustix::fs::{Mode, OFlags};
    let mnt = step(
        "shared pid: <sandbox>/proc/1/ns/mnt",
        rustix::fs::openat(
            proc_root,
            "1/ns/mnt",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        ),
    )?;
    let own = rustix::fs::open(
        "/proc/self/ns/mnt",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let ident = fd_ident(mnt.as_fd())?;
    if ident == fd_ident(own.as_fd())? {
        return Err(bad(
            "shared pid: the pod reaper shares the caller's mount namespace \
             (unconfined / pre-upgrade reaper)",
        ));
    }
    Ok(ident)
}

/// Astra R2 P1-3: the `NSpid:` line of a `/proc/<pid>/status` names the
/// task's pid in each nested PID namespace, outermost first; `true` when the
/// innermost one is `1` (the task is PID 1 of its own PID namespace).
fn nspid_innermost_is_init(status: &str) -> bool {
    status
        .lines()
        .find_map(|l| l.strip_prefix("NSpid:"))
        .and_then(|v| v.split_whitespace().last())
        == Some("1")
}

/// Opens the sandbox's user-namespace pin (`<sandbox>/user`) beneath the
/// pinned sandbox directory `sb`, if the sandbox has one: `O_NOFOLLOW`, must
/// be an nsfs pin (`NSFS_MAGIC`) of a user namespace other than the caller's
/// own. `Ok(None)`: no pin (a host-user-namespace sandbox).
///
/// # Errors
/// A planted / non-nsfs / host pin, or any other open failure.
fn open_sandbox_user_pin(sb: BorrowedFd<'_>) -> io::Result<Option<OwnedFd>> {
    use rustix::fs::{Mode, OFlags};
    let pin = match rustix::fs::openat(
        sb,
        crate::userns::USERNS_PIN_NAME,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => {
            return Err(io::Error::new(
                io::Error::from(e).kind(),
                format!("open <sandbox>/{}: {e}", crate::userns::USERNS_PIN_NAME),
            ));
        }
    };
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let f_type = rustix::fs::fstatfs(&pin)?.f_type as i64;
    if f_type != NSFS_MAGIC {
        return Err(bad("<sandbox>/user is not an nsfs namespace pin"));
    }
    let own = rustix::fs::open(
        "/proc/self/ns/user",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if fd_ident(pin.as_fd())? == fd_ident(own.as_fd())? {
        return Err(bad(
            "<sandbox>/user is the caller's own (host) user namespace",
        ));
    }
    Ok(Some(pin))
}

/// Astra R1 P1-4: the pod PID namespace `pid_ns` must be **owned**
/// (`NS_GET_USERNS`) by the sandbox's pinned user namespace when it has one
/// (`hostUsers: false` — the pod's root then has `CAP_SYS_ADMIN` over its own
/// PID namespace and procfs, the host's never leaks into it), else by the
/// caller's own (host) user namespace. Any other owner fails closed.
///
/// # Errors
/// Owner mismatch, a bad user pin ([`open_sandbox_user_pin`]), or `ioctl`
/// failure.
pub fn check_pid_ns_owner(sb: BorrowedFd<'_>, pid_ns: BorrowedFd<'_>) -> io::Result<()> {
    let owner = step(
        "shared pid: NS_GET_USERNS(<sandbox>/pid)",
        sys::ns_get_userns(pid_ns),
    )?;
    let expected = match open_sandbox_user_pin(sb)? {
        Some(pin) => pin,
        None => rustix::fs::open(
            "/proc/self/ns/user",
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?,
    };
    if fd_ident(owner.as_fd())? != fd_ident(expected.as_fd())? {
        return Err(bad(
            "shared pid: the pod PID namespace is not owned by the sandbox's user namespace",
        ));
    }
    Ok(())
}

/// Astra R1 P1-2: liveness + integrity proof of a `shareProcessNamespace`
/// sandbox for `PodSandboxStatus` / `ListPodSandbox` readiness (read-only,
/// no mount operation, cheap enough for every listing):
///
/// * `<dir>/pid` is a genuine pin of a non-host PID namespace
///   ([`open_pid_ns_pin`]) owned as [`check_pid_ns_owner`] requires;
/// * `<dir>/proc` is a procfs root (`PROC_SUPER_MAGIC`) whose `1/ns/pid` is
///   **that** namespace — i.e. its PID 1 (the reaper) is alive (a dead
///   reaper leaves no `1`);
/// * that PID 1 runs in its own mount namespace, not the caller's
///   ([`check_reaper_mount_ns`], Astra R2 P1-4 — a pre-upgrade unconfined
///   reaper reports NotReady and is recreated);
/// * with `leaf`: the reaper leaf holds exactly one process, and that
///   process IS `<dir>/proc/1` (Astra R2 P1-3): its host
///   `/proc/<pid>/ns/pid` is the pinned namespace, its innermost `NSpid` is
///   `1` (PID 1 of that namespace is unique) and its mount namespace is
///   `<dir>/proc/1`'s — all read through one `/proc/<pid>` directory fd, so
///   a reused pid can never be mistaken for it.
///
/// # Errors
/// The first failed check.
pub fn verify_pod_pid_ns(dir: &Path, leaf: Option<&Path>) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    let sb = rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let pid_ns = open_pid_ns_pin(sb.as_fd())?;
    check_pid_ns_owner(sb.as_fd(), pid_ns.as_fd())?;
    let ns = fd_ident(pid_ns.as_fd())?;
    let proc_dir = rustix::fs::openat(
        &sb,
        PROC_PIN_NAME,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let f_type = rustix::fs::fstatfs(&proc_dir)?.f_type as i64;
    if f_type != PROC_SUPER_MAGIC {
        return Err(bad("shared pid: <sandbox>/proc is not a procfs"));
    }
    let pid1 = step(
        "shared pid: <sandbox>/proc/1/ns/pid (pod reaper alive?)",
        rustix::fs::openat(
            &proc_dir,
            "1/ns/pid",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        ),
    )?;
    if fd_ident(pid1.as_fd())? != ns {
        return Err(bad(
            "shared pid: <sandbox>/proc is not the pinned namespace's procfs",
        ));
    }
    let reaper_mnt = check_reaper_mount_ns(proc_dir.as_fd())?;
    if let Some(leaf) = leaf {
        let procs = std::fs::read_to_string(leaf.join("cgroup.procs"))?;
        let mut pids = procs.split_whitespace();
        let (Some(pid), None) = (pids.next(), pids.next()) else {
            return Err(bad(
                "shared pid: the reaper leaf does not hold exactly one process",
            ));
        };
        let pid: u32 = pid
            .parse()
            .map_err(|_err| bad("shared pid: malformed reaper leaf cgroup.procs"))?;
        let pdir = rustix::fs::open(
            format!("/proc/{pid}"),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let at = |name: &str| {
            rustix::fs::openat(&pdir, name, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())
        };
        if fd_ident(at("ns/pid")?.as_fd())? != ns {
            return Err(bad(
                "shared pid: the reaper leaf's process is not in the pod namespace",
            ));
        }
        let mut status = String::new();
        std::io::Read::read_to_string(&mut std::fs::File::from(at("status")?), &mut status)?;
        if !nspid_innermost_is_init(&status) {
            return Err(bad(
                "shared pid: the reaper leaf's process is not PID 1 of the pod namespace",
            ));
        }
        if fd_ident(at("ns/mnt")?.as_fd())? != reaper_mnt {
            return Err(bad(
                "shared pid: the reaper leaf's process is not <sandbox>/proc/1",
            ));
        }
    }
    Ok(())
}

/// Root inode number of Linux procfs (`PROC_ROOT_INO`).
pub const PROC_ROOT_INO: u64 = 1;

/// Verifies that `proc_fd` is the root of a genuine `procfs` superblock
/// belonging to `target_pid_ns` (never a bind-mounted procfs subdirectory,
/// foreign PID namespace, or non-proc filesystem).
///
/// # Errors
/// Any filesystem type, root-inode, or PID-namespace mismatch.
pub fn validate_cloned_proc(
    proc_fd: BorrowedFd<'_>,
    target_pid_ns: BorrowedFd<'_>,
) -> io::Result<()> {
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let f_type = rustix::fs::fstatfs(proc_fd)?.f_type as i64;
    if f_type != PROC_SUPER_MAGIC {
        return Err(bad("target /proc is not PROC_SUPER_MAGIC"));
    }
    let st = rustix::fs::fstat(proc_fd)?;
    if st.st_ino != PROC_ROOT_INO {
        return Err(bad("target /proc is not a procfs root inode"));
    }
    let p1_pid_ns = rustix::fs::openat(
        proc_fd,
        "1/ns/pid",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("target /proc/1/ns/pid: {e}"),
        )
    })?;
    if fd_ident(p1_pid_ns.as_fd())? != fd_ident(target_pid_ns)? {
        return Err(bad(
            "target /proc does not match target container PID namespace",
        ));
    }
    Ok(())
}

/// Runs in the **host** PID namespace (invisible to the target container) to
/// clone the target container's `proc` superblock as a private, non-recursive
/// detached mount tree (`open_tree(OPEN_TREE_CLONE)`). That lets `init`
/// mount a genuine `target_pid_ns` `/proc` while staying outside
/// `target_pid_ns` until every mount, credential, capability, dumpable, and
/// seccomp confinement step is complete.
fn clone_target_proc_mount(
    target_mnt_ns: BorrowedFd<'_>,
    target_pid_ns: BorrowedFd<'_>,
    id: ContainerId,
) -> io::Result<OwnedFd> {
    let (ours, theirs) = rustix::net::socketpair(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )?;
    let mut cmd = Command::new("/proc/self/exe");
    // argv[0] picks the launch role in the multicall `rustkube` binary.
    cmd.arg0(crate::LAUNCH_ARGV0);
    cmd.arg("clone-proc")
        .env_clear()
        .stdin(Stdio::from(theirs))
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    drop(cmd);
    let res = (|| -> io::Result<OwnedFd> {
        let req = Msg::for_id(PID_TARGET_HANDOFF, id, 0);
        wire::send(&ours, &req, &[target_mnt_ns, target_pid_ns])?;
        if !wait_readable(Some(ours.as_fd()), INIT_STATUS_TIMEOUT_SECS * 1000) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "clone-proc helper timed out",
            ));
        }
        let tree = match recv_launcher_record(ours.as_fd())? {
            Some(LauncherRecord::Msg(m, mut fds))
                if m.op == Op::Launched && m.id == id && fds.count() == 1 =>
            {
                fds.take1()
                    .ok_or_else(|| bad("cloned /proc fd missing from helper"))?
            }
            Some(LauncherRecord::Error(msg)) => return Err(io::Error::other(msg)),
            Some(_) => return Err(bad("unexpected record from clone-proc helper")),
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "clone-proc helper exited without returning /proc mount",
                ));
            }
        };
        let st = child.wait()?;
        if !st.success() {
            return Err(io::Error::other(format!("clone-proc exited with {st}")));
        }
        Ok(tree)
    })();
    if let Err(e) = res {
        return Err(kill_child(&mut child, e));
    }
    res
}

/// Child half of [`clone_target_proc_mount`] (`clone-proc` mode): joins the
/// target mount namespace while remaining in the **host** PID namespace,
/// validates `/proc`, clones a single non-recursive private detached mount,
/// and hands it back over `sock`.
fn run_clone_proc(sock: BorrowedFd<'_>) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    use rustix::mount::OpenTreeFlags;
    if !wait_readable(Some(sock), INIT_STATUS_TIMEOUT_SECS * 1000) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "clone-proc timed out waiting for target namespace fds",
        ));
    }
    let (id, target_mnt_ns, target_pid_ns) = match wire::recv(sock)? {
        Some((m, mut fds)) if m.op == PID_TARGET_HANDOFF && fds.count() == 2 => {
            let [mnt, pid] =
                take2(&mut fds).ok_or_else(|| bad("clone-proc missing namespace fds"))?;
            (m.id, mnt, pid)
        }
        Some(_) => return Err(bad("unexpected record in clone-proc")),
        None => {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "clone-proc control socket closed",
            ));
        }
    };
    step(
        "clone-proc setns(mnt)",
        rustix::thread::move_into_link_name_space(
            target_mnt_ns.as_fd(),
            Some(LinkNameSpaceType::Mount),
        ),
    )?;
    drop(target_mnt_ns);
    let proc_fd = step(
        "clone-proc open /proc",
        rustix::fs::open(
            "/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ),
    )?;
    validate_cloned_proc(proc_fd.as_fd(), target_pid_ns.as_fd())?;
    let tree = step(
        "clone-proc open_tree(/proc)",
        rustix::mount::open_tree(
            &proc_fd,
            "",
            OpenTreeFlags::AT_EMPTY_PATH
                | OpenTreeFlags::OPEN_TREE_CLONE
                | OpenTreeFlags::OPEN_TREE_CLOEXEC,
        ),
    )?;
    // Purely fd-based (`mount_setattr(AT_EMPTY_PATH)`): after `setns(mnt)`
    // this helper's `/proc` is the TARGET's procfs, in which the helper (still
    // in the host PID namespace) has no PID — any `/proc/self/fd/N` path
    // would fail with `ENOENT` on an ordinary `kubectl debug --target`.
    step(
        "clone-proc make detached /proc private",
        sys::mount_setattr_attrs(tree.as_fd(), 0, sys::MS_PRIVATE, true),
    )?;
    wire::send(sock, &Msg::for_id(Op::Launched, id, 0), &[tree.as_fd()])
}

/// Receives the confined payload `(raw_pid, pidfd)` handed back by `init` in
/// `pid_target` mode after `init` completed all privileged setup outside the
/// target PID namespace and forked the already-confined payload into it.
fn recv_pid_target_payload_handoff(
    st_r: BorrowedFd<'_>,
    id: ContainerId,
) -> io::Result<(i32, OwnedFd)> {
    if !wait_readable(Some(st_r), INIT_STATUS_TIMEOUT_SECS * 1000) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "init setup timed out",
        ));
    }
    match recv_launcher_record(st_r)? {
        Some(LauncherRecord::Msg(m, mut fds))
            if m.op == Op::Launched && m.id == id && fds.count() == 1 =>
        {
            let pidfd = fds
                .take1()
                .ok_or_else(|| bad("confined payload pidfd missing"))?;
            Ok((m.pid, pidfd))
        }
        Some(LauncherRecord::Error(msg)) => Err(io::Error::other(msg)),
        Some(_) => Err(bad("unexpected record from pid-target init")),
        None => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "init exited before handing off confined payload",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn handoff_pid_target_payload(
    sock: BorrowedFd<'_>,
    st_r: OwnedFd,
    child: &mut Child,
    id: ContainerId,
    f: u32,
    stdio_r: (OwnedFd, OwnedFd, Option<OwnedFd>, Option<OwnedFd>),
    target_fds: (OwnedFd, OwnedFd),
) -> io::Result<()> {
    let (out_r, err_r, in_r, in_w) = stdio_r;
    let (target_pid_ns, proc_tree) = target_fds;
    // Order matches `prepare_init`: PID_TARGET_HANDOFF before STDIN_HANDOFF.
    let handoff = Msg::for_id(PID_TARGET_HANDOFF, id, 0);
    if let Err(e) = step(
        "hand target pid namespace to init",
        wire::send(&st_r, &handoff, &[target_pid_ns.as_fd(), proc_tree.as_fd()]),
    ) {
        return Err(kill_child(child, e));
    }
    drop((target_pid_ns, proc_tree));
    if let Some(in_r) = in_r {
        let handoff = Msg::for_id(STDIN_HANDOFF, id, 0);
        if let Err(e) = step(
            "hand stdin to init",
            wire::send(&st_r, &handoff, &[in_r.as_fd()]),
        ) {
            return Err(kill_child(child, e));
        }
    }
    let (raw_pid, pidfd) = match step(
        "receive payload pidfd from init",
        recv_pid_target_payload_handoff(st_r.as_fd(), id),
    ) {
        Ok(p) => p,
        Err(e) => return Err(kill_child(child, e)),
    };
    let msg = Msg {
        aux: f,
        ..Msg::for_id(Op::Launched, id, raw_pid)
    };
    let sent = if let Some(in_w) = in_w.as_ref() {
        wire::send(
            sock,
            &msg,
            &[pidfd.as_fd(), out_r.as_fd(), err_r.as_fd(), in_w.as_fd()],
        )
    } else {
        wire::send(sock, &msg, &[pidfd.as_fd(), out_r.as_fd(), err_r.as_fd()])
    };
    if let Err(e) = step("send Launched to rt", sent) {
        rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL).ok();
        drop(st_r);
        return Err(kill_child(child, e));
    }
    drop((out_r, err_r, in_w)); // rt owns the pipe ends now
    if let Err(e) = step("await rt commit", await_commit(sock, id, raw_pid)) {
        rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL).ok();
        drop(st_r);
        return Err(kill_child(child, e));
    }
    // Tell host-PID-ns `init` to detach the committed payload (reparenting
    // it to the subreaper anchor) and exit cleanly.
    wire::send(&st_r, &Msg::for_id(COMMIT, id, raw_pid), &[]).ok();
    drop(st_r);
    child.wait().ok();
    Ok(())
}

/// Receives `(target_pid_ns, proc_tree)` from the launcher inside `run_init`
/// for a targeted ephemeral container.
fn receive_pid_target_init_handoff(
    st: BorrowedFd<'_>,
    id: ContainerId,
) -> io::Result<(OwnedFd, OwnedFd)> {
    if !wait_readable(Some(st), INIT_STATUS_TIMEOUT_SECS * 1000) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "init timed out waiting for target pid namespace handoff",
        ));
    }
    match wire::recv(st)? {
        Some((m, mut fds)) if m.op == PID_TARGET_HANDOFF && m.id == id && fds.count() == 2 => {
            let [pid_ns, proc_tree] =
                take2(&mut fds).ok_or_else(|| bad("pid-target handoff missing fds"))?;
            Ok((pid_ns, proc_tree))
        }
        Some(_) => Err(bad("unexpected record instead of pid-target init handoff")),
        None => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "launcher closed status channel before pid-target handoff",
        )),
    }
}

/// Sends every passed mount source fd in `mount_fds` over `st_r` in mount order
/// (`MOUNT_SOURCE_HANDOFF`, `aux = mount index`).
fn send_mount_source_fds(
    st_r: BorrowedFd<'_>,
    id: ContainerId,
    mount_fds: &[Option<OwnedFd>],
) -> io::Result<()> {
    for (idx, fd_opt) in mount_fds.iter().enumerate() {
        let Some(fd) = fd_opt else {
            continue;
        };
        let aux = u32::try_from(idx).map_err(|_err| bad("mount index overflow"))?;
        let handoff = Msg {
            aux,
            ..Msg::for_id(MOUNT_SOURCE_HANDOFF, id, 0)
        };
        wire::send(st_r, &handoff, &[fd.as_fd()])?;
    }
    Ok(())
}

/// F-300: `aux` of a device fd handoff ([`MOUNT_SOURCE_HANDOFF`] record,
/// `aux = DEVICE_AUX_BASE + device index`), disjoint from every mount index
/// so a mount fd can never be taken for a device or the other way round.
pub const DEVICE_AUX_BASE: u32 = 1 << 31;

/// F-300: sends every device fd of `fds` over `sock` in device order, after
/// the mount source fds (rt to the launcher, the launcher to `init`).
///
/// # Errors
/// Index overflow or a failed send.
pub fn send_device_fds(sock: BorrowedFd<'_>, id: ContainerId, fds: &[OwnedFd]) -> io::Result<()> {
    for (idx, fd) in fds.iter().enumerate() {
        let aux = u32::try_from(idx)
            .ok()
            .and_then(|i| DEVICE_AUX_BASE.checked_add(i))
            .ok_or_else(|| bad("device index overflow"))?;
        let handoff = Msg {
            aux,
            ..Msg::for_id(MOUNT_SOURCE_HANDOFF, id, 0)
        };
        wire::send(sock, &handoff, &[fd.as_fd()])?;
    }
    Ok(())
}

/// F-300: receives one fd per `spec.devices` entry on `sock`, in order, each
/// still the granted node ([`check_device_fd`]).
///
/// # Errors
/// Timeout, EOF, an unexpected record / index, or another node.
fn receive_device_fds(
    sock: BorrowedFd<'_>,
    spec: &LaunchSpec,
    id: ContainerId,
) -> io::Result<Vec<OwnedFd>> {
    let mut out = Vec::with_capacity(spec.devices.len());
    for (idx, d) in spec.devices.iter().enumerate() {
        if !wait_readable(Some(sock), INIT_STATUS_TIMEOUT_SECS * 1000) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("no device fd handed over for device {idx}"),
            ));
        }
        let expected_aux = u32::try_from(idx)
            .ok()
            .and_then(|i| DEVICE_AUX_BASE.checked_add(i))
            .ok_or_else(|| bad("device index overflow"))?;
        let fd = match wire::recv(sock)? {
            Some((msg, mut fds))
                if msg.op == MOUNT_SOURCE_HANDOFF
                    && msg.id == id
                    && msg.aux == expected_aux
                    && fds.count() == 1 =>
            {
                fds.take1().ok_or_else(|| bad("device fd missing"))?
            }
            Some(_) => return Err(bad("unexpected record instead of a device fd handoff")),
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "control socket closed before a device fd handoff",
                ));
            }
        };
        check_device_fd(fd.as_fd(), d)?;
        out.push(fd);
    }
    Ok(out)
}

/// F-300: devices need `--isolation full`, a rootfs, no user namespace
/// (`hostUsers: false` is refused, as rt does) and at most
/// [`crate::api::MAX_DEVICES`] entries.
///
/// # Errors
/// `InvalidInput` naming the reason.
fn check_launch_device_spec(spec: &LaunchSpec) -> io::Result<()> {
    if spec.devices.is_empty() {
        return Ok(());
    }
    if spec.iso() != Isolation::Full || spec.rootfs.is_none() {
        return Err(bad("--device requires --isolation full and a rootfs"));
    }
    if spec.userns.is_some() {
        return Err(bad(
            "device plugins are not supported with hostUsers: false",
        ));
    }
    if spec.devices.len() > crate::api::MAX_DEVICES {
        return Err(bad("too many --device"));
    }
    Ok(())
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn launch_payload(
    sock: BorrowedFd<'_>,
    spec: &LaunchSpec,
    id: ContainerId,
    full: bool,
    mut f: u32,
    vroot: Option<&PinnedVolumeRoot>,
    (mount_fds, device_fds): (Vec<Option<OwnedFd>>, Vec<OwnedFd>),
    pid_target: Option<&(i32, OwnedFd)>,
    leaf: Option<&LeafGuard>,
) -> io::Result<()> {
    if spec.readonly_rootfs && spec.rootfs.is_none() {
        return Err(bad("readonly_rootfs requires a rootfs"));
    }
    let mut pid_target_handoff: Option<(OwnedFd, OwnedFd)> = None;
    if full {
        if let Some(dir) = &spec.sandbox {
            f |= join_sandbox(dir, spec.host_network, spec.host_ipc)?;
        }
        if let (true, Some(dir)) = (spec.share_pid, &spec.sandbox) {
            // `shareProcessNamespace`: the pod's pinned PID namespace and a
            // private clone of its procfs, both verified against each other
            // (and the namespace against the host's) while still in the host
            // PID namespace. `init` forks the confined payload into it exactly
            // like a `--pid-target` ephemeral container.
            pid_target_handoff = Some(step(
                "open pod pid namespace",
                open_pod_pid_ns_and_proc(dir),
            )?);
            f |= applied::PID | applied::PID_SHARED;
        } else if spec.host_pid {
            // `hostPID`: no `CLONE_NEWPID` — `init`'s fresh `/proc` (below)
            // is a host-PID procfs, still hardened for a non-privileged
            // container (`should_harden_proc`).
            f |= applied::HOST_PID;
        } else if let Some((tpid, tpidfd)) = pid_target {
            // P0: NEVER enter the populated target PID namespace before spawning
            // `init`! Open the target's PID + mount namespace fds and clone a
            // verified detached `/proc` while staying in the host PID namespace.
            // `init` runs all privileged setup outside `target_pid_ns` and forks
            // the payload into `target_pid_ns` ONLY after full confinement.
            let (target_pid_ns, target_mnt_ns) = open_target_pid_and_mnt_ns(*tpid, tpidfd.as_fd())?;
            let proc_tree = step(
                "clone target container procfs",
                clone_target_proc_mount(target_mnt_ns.as_fd(), target_pid_ns.as_fd(), id),
            )?;
            drop(target_mnt_ns);
            pid_target_handoff = Some((target_pid_ns, proc_tree));
            f |= applied::PID | applied::PID_TARGET;
        } else {
            step(
                "unshare pid namespace",
                sys::unshare_namespaces(UnshareFlags::NEWPID),
            )?;
            f |= applied::PID;
        }
        // Reported only because `init` succeeding proves it ran exactly
        // these steps: `build_mounts` / `IdentityPlan::apply` fails otherwise.
        f |= applied::MNT;
        if spec.cgroup.is_some() {
            f |= applied::CGROUPNS;
        }
        if spec.rootfs.is_some() {
            f |= applied::ROOTFS;
        }
        if spec.readonly_rootfs {
            f |= applied::READONLY;
        }
        if spec.userns.is_some() {
            f |= applied::USER;
        }
        if spec.seccomp_runtime_default || spec.seccomp_localhost.is_some() {
            f |= applied::SECCOMP;
        }
        if spec.apparmor_profile.is_some() {
            f |= applied::APPARMOR;
        }
    }
    let PayloadStdio {
        out_r,
        err_r,
        out_w,
        err_w,
        in_r,
        in_w,
    } = step("payload stdio", payload_stdio(spec))?;
    // `init`'s status channel: a `SOCK_SEQPACKET` pair carrying `--volume-root`,
    // optional `pid_target` fds, and optional stdin read end (`SCM_RIGHTS`).
    let (st_r, st_w) = step(
        "init status socketpair",
        rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        ),
    )?;
    let mut cmd = Command::new("/proc/self/exe");
    // argv[0] picks the launch role in the multicall `rustkube` binary.
    cmd.arg0(crate::LAUNCH_ARGV0);
    // F-298(a): `init` learns whether the device program is attached only
    // from the launcher's own applied bits, never from rt's argv.
    let init_spec = LaunchSpec {
        devcg_attached: f & cgroup::applied::DEVICES != 0,
        oom_score_adj: None,
        ..spec.clone()
    };
    cmd.arg("init")
        .args(init_spec.to_args())
        .env_clear()
        .stdin(Stdio::from(st_w))
        .stdout(out_w)
        .stderr(err_w);
    let mut child = step("spawn init", cmd.spawn())?;
    drop(cmd); // closes our copies of every write end (and of a pty slave)
    // init inherited the limited leaf. Move only the launcher back before
    // releasing init, otherwise an early group OOM kills the launcher too
    // and the runtime loses the commit ACK instead of reporting OOMKilled.
    if let Some(guard) = leaf {
        let release = || -> io::Result<()> {
            let orig = guard
                .original
                .as_deref()
                .ok_or_else(|| bad("missing original cgroup"))?;
            let home = cgroup::open_cgroup_dir(orig)?;
            cgroup::join_procs(&home)?;
            rustix::io::write(&st_r, b"C")?;
            Ok(())
        };
        if let Err(e) = step("leave container cgroup before init", release()) {
            return Err(kill_child(&mut child, e));
        }
    }
    if let Some(v) = vroot {
        let handoff = Msg::for_id(VOLUME_ROOT_HANDOFF, id, 0);
        if let Err(e) = step(
            "hand --volume-root to init",
            wire::send(&st_r, &handoff, &[v.fd()]),
        ) {
            return Err(kill_child(&mut child, e));
        }
    }
    if let Err(e) = step(
        "hand mount source fds to init",
        send_mount_source_fds(st_r.as_fd(), id, &mount_fds),
    ) {
        drop(mount_fds);
        return Err(kill_child(&mut child, e));
    }
    // Close launcher copies immediately after SCM_RIGHTS handoff to `init`.
    drop(mount_fds);
    if let Err(e) = step(
        "hand device fds to init",
        send_device_fds(st_r.as_fd(), id, &device_fds),
    ) {
        return Err(kill_child(&mut child, e));
    }
    drop(device_fds);
    if let Some(target_fds) = pid_target_handoff {
        return handoff_pid_target_payload(
            sock,
            st_r,
            &mut child,
            id,
            f,
            (out_r, err_r, in_r, in_w),
            target_fds,
        );
    }
    if let Some(in_r) = in_r {
        let handoff = Msg::for_id(STDIN_HANDOFF, id, 0);
        if let Err(e) = step(
            "hand stdin to init",
            wire::send(&st_r, &handoff, &[in_r.as_fd()]),
        ) {
            return Err(kill_child(&mut child, e));
        }
    }
    let pid = Pid::from_child(&child);
    let pidfd = match step(
        "pidfd_open init",
        rustix::process::pidfd_open(pid, PidfdFlags::empty()),
    ) {
        Ok(fd) => fd,
        Err(e) => return Err(kill_child(&mut child, e)),
    };
    if let Err(e) = read_init_status(&st_r) {
        return Err(kill_child(&mut child, e));
    }
    let raw_pid = pid.as_raw_nonzero().get();
    let msg = Msg {
        aux: f,
        ..Msg::for_id(Op::Launched, id, raw_pid)
    };
    let sent = if let Some(in_w) = in_w.as_ref() {
        wire::send(
            sock,
            &msg,
            &[pidfd.as_fd(), out_r.as_fd(), err_r.as_fd(), in_w.as_fd()],
        )
    } else {
        wire::send(sock, &msg, &[pidfd.as_fd(), out_r.as_fd(), err_r.as_fd()])
    };
    if let Err(e) = step("send Launched to rt", sent) {
        return Err(kill_child(&mut child, e));
    }
    drop((out_r, err_r, in_w)); // rt owns the pipe ends now
    // Uncommitted until rt's ACK: rt dying here must not leave an untracked payload.
    if let Err(e) = step("await rt commit", await_commit(sock, id, raw_pid)) {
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
    drop(child.kill());
    drop(child.wait());
    err
}

// ---------------------------------------------------------------------------
// init (pid 1 inside the container, then execve)
// ---------------------------------------------------------------------------

fn step<T, E: Into<io::Error>>(what: &'static str, r: Result<T, E>) -> io::Result<T> {
    r.map_err(|e| {
        let e: io::Error = e.into();
        io::Error::new(e.kind(), format!("{what}: {e}"))
    })
}

pub(crate) use crate::launch_cgroup_view::check_bind_target_fs_for_mode;
pub use crate::launch_cgroup_view::{
    cgroup2_mount_flags, check_bind_target_fs, check_cgroup2_mount_flags, check_container_cgroup2,
    is_cgroup_view_destination, is_cgroup_view_path, kernel_view_writable,
    refuses_cgroup_view_mount, refuses_cgroup_view_path,
};

/// `statfs(2)` `f_type` of sysfs.
pub const SYSFS_MAGIC: i64 = 0x6265_6572;
/// `statfs(2)` `f_type` of cgroup v2 (`CGROUP2_SUPER_MAGIC`).
pub const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;

const PIN_DIR: rustix::fs::OFlags = rustix::fs::OFlags::PATH
    .union(rustix::fs::OFlags::DIRECTORY)
    .union(rustix::fs::OFlags::CLOEXEC);

/// Scoped `setfsuid`/`setfsgid` guard for creating mountpoints inside an
/// idmapped rootfs or volume before `setns(CLONE_NEWUSER)`.
///
/// On an idmapped mount mapping container `0 -> host_start` (e.g. `65536`),
/// host UID `0` is unmapped in the target user namespace, so `mkdirat`/`openat(O_CREAT)`
/// with `fsuid=0` fails with `EOVERFLOW`. Switching `fsuid`/`fsgid` to
/// `host_start` maps cleanly to on-disk `0:0` through `mnt_idmap`, and
/// re-raising the saved effective capabilities (which Linux's `LSM_SETID_FS`
/// clears on the `0 -> non-zero` fsuid transition while keeping them in
/// `cap_permitted`) preserves `CAP_DAC_OVERRIDE` for read-only parent dirs.
struct MappedFsIdGuard {
    prev_uid: u32,
    prev_gid: u32,
    saved_caps: Option<CapabilitySets>,
}

impl MappedFsIdGuard {
    fn enter(userns: Option<crate::api::UserNsMapping>) -> Option<Self> {
        let m = userns?;
        let saved_caps = rustix::thread::capabilities(None).ok();
        let prev_uid = sys::set_fsuid(m.host_start);
        let prev_gid = sys::set_fsgid(m.host_start);
        if let Some(caps) = saved_caps {
            let _ignored = rustix::thread::set_capabilities(None, caps);
        }
        Some(Self {
            prev_uid,
            prev_gid,
            saved_caps,
        })
    }
}

impl Drop for MappedFsIdGuard {
    fn drop(&mut self) {
        let _ignored = sys::set_fsgid(self.prev_gid);
        let _ignored = sys::set_fsuid(self.prev_uid);
        if let Some(caps) = self.saved_caps {
            let _ignored = rustix::thread::set_capabilities(None, caps);
        }
    }
}

/// P1-1: creates (if missing) and pins the directory `name` **directly
/// beneath the pinned rootfs fd**, refusing symlinks: `mkdirat` never
/// follows an existing entry, and the pin is an `openat2(RESOLVE_BENEATH |
/// RESOLVE_NO_SYMLINKS)` `O_PATH | O_DIRECTORY` fd, so an image whose
/// `/proc`, `/dev` or `/sys` is a symlink (absolute, relative or chained)
/// fails with `ELOOP` instead of steering the mount out of the rootfs. The
/// kernel interfaces are then mounted **on that fd** (`/proc/self/fd/N` of
/// the trusted, pre-pivot host procfs), never on a re-walked path string.
///
/// # Errors
/// `name` is not one plain component, is a symlink or not a directory,
/// resolves to the rootfs root itself, or creation fails.
pub fn pin_rootfs_dir(rootfs: BorrowedFd<'_>, name: &str) -> io::Result<OwnedFd> {
    pin_rootfs_dir_for(rootfs, name, None)
}

fn pin_rootfs_dir_for(
    rootfs: BorrowedFd<'_>,
    name: &str,
    userns: Option<crate::api::UserNsMapping>,
) -> io::Result<OwnedFd> {
    match pin_rootfs_dir_inner(rootfs, name, userns, false)? {
        Some(fd) => Ok(fd),
        None => Err(bad(&format!("rootfs /{name}: cannot be created"))),
    }
}

/// [`pin_rootfs_dir`] for an optional mountpoint: `Ok(None)` when `name` is
/// absent **and** cannot be created (e.g. a read-only image root); an
/// existing entry is pinned exactly as by [`pin_rootfs_dir`] (a symlink
/// is always refused).
///
/// # Errors
/// As [`pin_rootfs_dir`], except for a failed `mkdirat` of a missing entry.
pub fn pin_rootfs_dir_opt(rootfs: BorrowedFd<'_>, name: &str) -> io::Result<Option<OwnedFd>> {
    pin_rootfs_dir_inner(rootfs, name, None, true)
}

fn pin_rootfs_dir_inner(
    rootfs: BorrowedFd<'_>,
    name: &str,
    userns: Option<crate::api::UserNsMapping>,
    optional: bool,
) -> io::Result<Option<OwnedFd>> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(bad("rootfs mountpoint must be one plain component"));
    }
    let mk_res = {
        let _guard = MappedFsIdGuard::enter(userns);
        rustix::fs::mkdirat(rootfs, name, rustix::fs::Mode::from_raw_mode(0o755))
    };
    match mk_res {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(e) => {
            // Nothing there and nothing creatable: only an optional
            // mountpoint may be skipped (a dangling symlink is EEXIST).
            return match rustix::fs::statat(rootfs, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
                Err(rustix::io::Errno::NOENT) if optional => Ok(None),
                Err(rustix::io::Errno::NOENT) => Err(io::Error::new(
                    io::Error::from(e).kind(),
                    format!("rootfs /{name}: cannot be created: {e}"),
                )),
                _ => Err(io::Error::new(
                    io::Error::from(e).kind(),
                    format!("rootfs /{name}: mkdirat: {e}"),
                )),
            };
        }
    }
    let fd = rk_mount::open_beneath_no_symlinks(rootfs, name, PIN_DIR).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "rootfs /{name} must be a real directory, never a symlink \
                 (RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS): {e}"
            ),
        )
    })?;
    let st = rustix::fs::fstat(&fd)?;
    let root_st = rustix::fs::fstat(rootfs)?;
    if (st.st_dev, st.st_ino) == (root_st.st_dev, root_st.st_ino) {
        return Err(bad(&format!("rootfs /{name} resolves to the rootfs root")));
    }
    Ok(Some(fd))
}

/// Re-opens the freshly mounted `name` beneath `parent` (no symlinks) and
/// checks it is a mount of the expected filesystem `magic`; returns the fd
/// and its mount id.
fn reopen_mounted(parent: BorrowedFd<'_>, name: &str, magic: i64) -> io::Result<(OwnedFd, u64)> {
    let fd = rk_mount::open_beneath_no_symlinks(parent, name, PIN_DIR)
        .map_err(rk_err("re-open mounted kernel interface"))?;
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let f_type = rustix::fs::fstatfs(&fd)?.f_type as i64;
    if f_type != magic {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("/{name}: mounted filesystem has f_type {f_type:#x}, want {magic:#x}"),
        ));
    }
    let id = rk_mount::mount_id(&fd).map_err(rk_err("mount id"))?;
    Ok((fd, id))
}

/// `mount(2)` onto the exact directory pinned by `target`.
fn mount_on(
    target: &OwnedFd,
    source: &str,
    fstype: &str,
    flags: MountFlags,
    data: Option<&std::ffi::CStr>,
) -> rustix::io::Result<()> {
    rustix::mount::mount(source, proc_fd_path(target.as_fd()), fstype, flags, data)
}

/// The container's `/sys`: a `sysfs` (read-only unless `writable`,
/// [`kernel_view_writable`]) and, when `cgroupns` is set,
/// [`mount_container_cgroup2`]; returns the `cgroup2` mount id (re-verified
/// after pivot by [`check_container_cgroup2`]).
///
/// `cgroupns` is `true` exactly when `init` already `unshare(CLONE_NEWCGROUP)`ed
/// while inside the container's leaf ([`build_mounts`]); without it a
/// `cgroup2` mount would expose the host hierarchy root, so none is made and
/// `sysfs` stays best effort (an uncreatable `/sys` or a refused mount leaves
/// it empty). **With** a cgroup namespace everything is fail-closed: `/sys`
/// must be creatable and pinnable and `sysfs` must mount — a launch never
/// proceeds with the image's own `/sys` (or anything copied beneath it)
/// standing in for the kernel interface.
fn setup_sys(
    rootfs: BorrowedFd<'_>,
    userns: Option<crate::api::UserNsMapping>,
    cgroupns: bool,
    writable: bool,
) -> io::Result<Option<u64>> {
    let Some(sys) = step(
        "pin /sys",
        pin_rootfs_dir_inner(rootfs, "sys", userns, !cgroupns),
    )?
    else {
        return Ok(None);
    };
    let flags = cgroup2_mount_flags(writable);
    let mounted = mount_on(&sys, "sysfs", "sysfs", flags, None);
    drop(sys);
    if !cgroupns {
        return Ok(None);
    }
    step("mount /sys", mounted)?;
    mount_container_cgroup2(rootfs, writable).map(Some)
}

/// Mounts `cgroup2` on the container's `/sys/fs/cgroup`, read-only unless
/// `writable` ([`kernel_view_writable`]); returns its mount id.
///
/// Called only from inside the container's own cgroup namespace (rooted at
/// its leaf), so the mount's root **is** the leaf: the container reads its own
/// `cpu.max` / `cpu.weight` / `memory.max` at `/sys/fs/cgroup/<file>` (what
/// upstream conformance — `mount -t cgroup2`, then `head -n 1
/// /sys/fs/cgroup/cpu.max` — and in-container runtimes such as the JVM or Go
/// `GOMAXPROCS` expect) and can neither see nor reach any ancestor or
/// sibling cgroup. In-place resizes rewrite those same leaf files, so the
/// container observes them live.
///
/// Confinement: the target is the freshly mounted sysfs (re-opened beneath the
/// pinned rootfs and verified by `f_type`), then `fs/cgroup` beneath **that**
/// fd with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` — no image-controlled path
/// is walked. The result is re-opened and must be `CGROUP2_SUPER_MAGIC` and
/// carry [`cgroup2_mount_flags`] ([`check_cgroup2_mount_flags`]);
/// any failure fails the launch. No volume may cover it
/// ([`is_cgroup_view_destination`]) and it is re-verified by mount id after
/// the binds, the read-only remounts and `pivot_root` ([`check_container_cgroup2`]).
///
/// # Errors
/// sysfs is not the mounted kernel sysfs, `fs/cgroup` is missing, the mount
/// fails, or the result is not a `cgroup2` mount with those flags.
fn mount_container_cgroup2(rootfs: BorrowedFd<'_>, writable: bool) -> io::Result<u64> {
    let (sysfs, _) = step("verify /sys", reopen_mounted(rootfs, "sys", SYSFS_MAGIC))?;
    let target = rk_mount::open_beneath_no_symlinks(&sysfs, "fs/cgroup", PIN_DIR)
        .map_err(rk_err("pin /sys/fs/cgroup"))?;
    step(
        "mount /sys/fs/cgroup",
        mount_on(
            &target,
            "cgroup2",
            "cgroup2",
            cgroup2_mount_flags(writable),
            None,
        ),
    )?;
    drop(target);
    let (cg, id) = step(
        "verify /sys/fs/cgroup",
        reopen_mounted(sysfs.as_fd(), "fs/cgroup", CGROUP2_SUPER_MAGIC),
    )?;
    let flags = step("fstatvfs /sys/fs/cgroup", rustix::fs::fstatvfs(&cg))?.f_flag;
    check_cgroup2_mount_flags(flags, writable)?;
    Ok(id)
}

/// The container's `/dev`, built entirely through fds (P1-1): the tmpfs
/// lands on the pinned `dev` directory and every node, `shm` and symlink is
/// created relative to the fd of **that fresh tmpfs** (verified by
/// `f_type`), so no image-controlled path is ever walked.
///
/// `host_ipc` (Astra R1 P2-7, upstream containerd CRI `NODE` IPC): `/dev/shm`
/// is the node's own (POSIX shared memory is shared with the host like the
/// SysV IPC namespace) — see [`bind_host_dev_shm`]; never with a user
/// namespace (refused at sandbox creation). Otherwise a private tmpfs.
fn setup_dev(
    rootfs: BorrowedFd<'_>,
    userns: Option<crate::api::UserNsMapping>,
    host_ipc: bool,
    privileged: bool,
) -> io::Result<()> {
    if host_ipc && userns.is_some() {
        return Err(bad("hostIPC cannot be combined with a user namespace"));
    }
    use rustix::fs::{Mode, OFlags};
    let target = step("pin /dev", pin_rootfs_dir_for(rootfs, "dev", userns))?;
    let dev_opts = match userns {
        Some(u) => std::ffi::CString::new(format!(
            "mode=755,size=65536k,uid={},gid={}",
            u.host_start, u.host_start
        ))
        .map_err(|_err| bad("dev tmpfs opts"))?,
        None => std::ffi::CString::from(c"mode=755,size=65536k"),
    };
    let shm_opts = match userns {
        Some(u) => std::ffi::CString::new(format!(
            "mode=1777,size=65536k,uid={},gid={}",
            u.host_start, u.host_start
        ))
        .map_err(|_err| bad("shm tmpfs opts"))?,
        None => std::ffi::CString::from(c"mode=1777,size=65536k"),
    };
    // `nodev`: a node `mknod`ed onto this tmpfs cannot be opened. The six standard
    // nodes below are *separate bind mounts* of the host's devtmpfs nodes, whose own
    // vfsmounts (not this tmpfs's flags) govern opening them, so they keep working.
    step(
        "mount /dev tmpfs",
        mount_on(
            &target,
            "tmpfs",
            "tmpfs",
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC | MountFlags::STRICTATIME,
            Some(dev_opts.as_c_str()),
        ),
    )?;
    let (dev, _) = step(
        "verify /dev tmpfs",
        reopen_mounted(rootfs, "dev", rk_mount::TMPFS_MAGIC),
    )?;
    for n in ["null", "zero", "full", "random", "urandom", "tty"] {
        let created = rustix::fs::openat(
            &dev,
            n,
            OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::WRONLY | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
        );
        step("create dev node", created)?;
        let node = rk_mount::open_beneath_no_symlinks(&dev, n, OFlags::PATH | OFlags::CLOEXEC)
            .map_err(rk_err("pin dev node"))?;
        step(
            "bind dev node",
            rustix::mount::mount_bind(Path::new("/dev").join(n), proc_fd_path(node.as_fd())),
        )?;
    }
    if privileged && userns.is_none() {
        step("privileged: host devices", bind_host_devices(dev.as_fd()))?;
    }
    let shm = step("pin /dev/shm", pin_rootfs_dir(dev.as_fd(), "shm"))?;
    if host_ipc {
        bind_host_dev_shm(shm.as_fd())?;
    } else {
        step(
            "mount /dev/shm",
            mount_on(
                &shm,
                "shm",
                "tmpfs",
                MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
                Some(shm_opts.as_c_str()),
            ),
        )?;
    }
    for (name, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        let _ignored = rustix::fs::symlinkat(target, &dev, name);
    }
    Ok(())
}

/// Top-level `/dev` entries never passed through to a privileged container:
/// containerd's `HostDevices` skips these directories and `/dev/console`;
/// `ptmx` stays out too (a host `ptmx` would allocate ptys in the host's
/// devpts instance), and `/dev/hugepages` is a mount, not a device.
const HOST_DEV_SKIP: [&str; 10] = [
    "pts",
    "shm",
    "fd",
    "mqueue",
    ".lxc",
    ".lxd-mounts",
    ".udev",
    "console",
    "ptmx",
    "hugepages",
];
/// Bound on the host device nodes passed through (each is one bind mount).
const MAX_HOST_DEVICES: usize = 4096;
/// Bound on the `/dev` directory depth walked (`/dev/dri/by-path` is depth 2).
const MAX_HOST_DEV_DEPTH: usize = 4;

/// The host's char/block device nodes under `root` (`/dev`), as paths
/// relative to it (symlinks, sockets, FIFOs and regular files are skipped, as
/// are [`HOST_DEV_SKIP`]), sorted, at most `max`; the second value counts the
/// nodes found past `max` (never silently dropped: the caller warns).
fn host_device_nodes(root: &Path, max: usize) -> (Vec<PathBuf>, usize) {
    use std::os::unix::fs::FileTypeExt as _;
    let mut out = Vec::new();
    let mut over = 0usize;
    let mut stack = vec![(PathBuf::new(), 0usize)];
    while let Some((rel, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(root.join(&rel)) else {
            continue;
        };
        for e in rd.flatten() {
            let name = e.file_name();
            if depth == 0 && name.to_str().is_some_and(|n| HOST_DEV_SKIP.contains(&n)) {
                continue;
            }
            // `DirEntry::file_type` does not follow symlinks.
            let Ok(ft) = e.file_type() else { continue };
            let r = rel.join(&name);
            if ft.is_dir() && depth + 1 < MAX_HOST_DEV_DEPTH {
                stack.push((r, depth + 1));
            } else if ft.is_char_device() || ft.is_block_device() {
                if out.len() < max {
                    out.push(r);
                } else {
                    over += 1;
                }
            }
        }
    }
    out.sort();
    (out, over)
}

/// The launcher's stderr (the rt log) says when the host has more device
/// nodes than [`MAX_HOST_DEVICES`]: the rest are not passed through.
#[cold]
fn warn_host_devices_capped(over: usize) {
    drop(writeln!(
        io::stderr(),
        "rustkube-launch: WARN privileged container: host /dev has {over} device \
         node(s) past the {MAX_HOST_DEVICES} passed through; they are not in the container"
    ));
}

/// F-298(b): a privileged container sees the host's devices in its `/dev`, as
/// containerd's CRI gives it (`WithHostDevices` + `WithAllDevicesAllowed`).
/// Each host char/block node is **bind-mounted** onto a placeholder in the
/// container's `/dev` tmpfs, which keeps its `nodev` (a node `mknod`ed there
/// still cannot be opened); the bind's own mount (the host's devtmpfs) governs
/// opening the device. Parent directories are created fd-relative inside the
/// fresh tmpfs, never following a symlink. A name already present (the six
/// standard nodes) is kept. Only for a privileged container without a user
/// namespace; returns the number of nodes passed through.
///
/// The set is a **snapshot at container start**: a device hot-plugged later
/// does not appear (and one unplugged stays as a dead node) until the
/// container restarts, as with containerd's privileged containers. The binds
/// live only in the container's private mount namespace (the launcher made
/// `/` recursively `MS_PRIVATE` before building the rootfs), so nothing propagates to the
/// host and they go away with the namespace.
fn bind_host_devices(dev: BorrowedFd<'_>) -> io::Result<usize> {
    use rustix::fs::{Mode, OFlags};
    let host = Path::new("/dev");
    let mut n = 0usize;
    let (nodes, over) = host_device_nodes(host, MAX_HOST_DEVICES);
    if over > 0 {
        warn_host_devices_capped(over);
    }
    for rel in nodes {
        let mut dir: Option<OwnedFd> = None;
        let comps: Vec<&std::ffi::OsStr> = rel.iter().collect();
        let Some((leaf, parents)) = comps.split_last() else {
            continue;
        };
        let Some(leaf) = leaf.to_str() else { continue };
        let mut ok = true;
        for c in parents {
            let at = dir.as_ref().map_or(dev, OwnedFd::as_fd);
            match rustix::fs::mkdirat(at, *c, Mode::from_raw_mode(0o755)) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
            match rustix::fs::openat(
                at,
                *c,
                OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(d) => dir = Some(d),
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        let at = dir.as_ref().map_or(dev, OwnedFd::as_fd);
        match rustix::fs::openat(
            at,
            leaf,
            OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::WRONLY | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(f) => drop(f),
            // Already there (one of the six standard nodes): keep it.
            Err(rustix::io::Errno::EXIST) => continue,
            Err(e) => return Err(e.into()),
        }
        let node = rk_mount::open_beneath_no_symlinks(at, leaf, OFlags::PATH | OFlags::CLOEXEC)
            .map_err(rk_err("pin host device placeholder"))?;
        match rustix::mount::mount_bind(host.join(&rel), proc_fd_path(node.as_fd())) {
            Ok(()) => n += 1,
            // The node vanished (hot-unplug) between the walk and the bind.
            Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(n)
}

/// F-300: a detached clone of each device node (`open_tree(OPEN_TREE_CLONE)`
/// of its passed fd, re-checked against the grant first), made `nosuid` and
/// `MS_PRIVATE`, taken while still in the node's mount namespace (a clone
/// from another namespace is refused with `EINVAL`).
///
/// # Errors
/// Another node, or a failed clone.
fn clone_device_trees(spec: &LaunchSpec, fds: Vec<OwnedFd>) -> io::Result<Vec<OwnedFd>> {
    use rustix::mount::OpenTreeFlags;
    if fds.len() != spec.devices.len() {
        return Err(bad("device fds do not match --device"));
    }
    let mut trees = Vec::with_capacity(fds.len());
    for (d, fd) in spec.devices.iter().zip(fds) {
        check_device_fd(fd.as_fd(), d)?;
        let tree = step(
            "device: clone node",
            rustix::mount::open_tree(
                &fd,
                "",
                OpenTreeFlags::AT_EMPTY_PATH
                    | OpenTreeFlags::OPEN_TREE_CLONE
                    | OpenTreeFlags::OPEN_TREE_CLOEXEC,
            ),
        )?;
        // A plugin usually passes nodes on devtmpfs. Keep their metadata
        // read-only for verify_kernel_fs_mounts_under. This does not make
        // device I/O read-only: the leaf's device rules govern that access.
        let mut attrs = sys::MOUNT_ATTR_NOSUID;
        if !spec.privileged {
            attrs |= sys::MOUNT_ATTR_RDONLY;
        }
        step(
            "device: harden clone",
            sys::mount_setattr_attrs(tree.as_fd(), attrs, sys::MS_PRIVATE, false),
        )?;
        trees.push(tree);
    }
    Ok(trees)
}

/// F-300: attaches each cloned device node ([`clone_device_trees`]) at its
/// `container_path` inside the rootfs (upstream: the device plugin's
/// `DeviceSpec` becomes an OCI device). The placeholder is created
/// `O_EXCL` (an existing non-directory is reused) under parents made
/// fd-relative, never following a symlink; the node's own mount governs
/// opening it, and the leaf's device program allows exactly the granted
/// access (an unallocated sibling stays `EPERM`). Two mappings of one path
/// are identical (rt refuses otherwise), so the first one wins.
///
/// # Errors
/// A path component that is not a directory, or a failed attach.
fn bind_allocated_devices(
    root: BorrowedFd<'_>,
    devices: &[LaunchDevice],
    trees: Vec<OwnedFd>,
) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    use rustix::mount::MoveMountFlags;
    let mut done: Vec<&Path> = Vec::with_capacity(devices.len());
    for (d, tree) in devices.iter().zip(trees) {
        if done.contains(&d.container_path.as_path()) {
            continue;
        }
        let rel = d
            .container_path
            .strip_prefix("/")
            .map_err(|_err| bad("device container_path is not absolute"))?;
        let comps: Vec<&std::ffi::OsStr> = rel.iter().collect();
        let Some((leaf, parents)) = comps.split_last() else {
            return Err(bad("device container_path is the root"));
        };
        let leaf = leaf
            .to_str()
            .ok_or_else(|| bad("device container_path is not UTF-8"))?;
        let mut dir: Option<OwnedFd> = None;
        for c in parents {
            let at = dir.as_ref().map_or(root, OwnedFd::as_fd);
            match rustix::fs::mkdirat(at, *c, Mode::from_raw_mode(0o755)) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
            dir = Some(step(
                "device: open parent",
                rustix::fs::openat(
                    at,
                    *c,
                    OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::RDONLY | OFlags::CLOEXEC,
                    Mode::empty(),
                ),
            )?);
        }
        let at = dir.as_ref().map_or(root, OwnedFd::as_fd);
        match rustix::fs::openat(
            at,
            leaf,
            OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::WRONLY | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(f) => drop(f),
            Err(rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(e.into()),
        }
        let target = rk_mount::open_beneath_no_symlinks(at, leaf, OFlags::PATH | OFlags::CLOEXEC)
            .map_err(rk_err("device: pin placeholder"))?;
        let st = rustix::fs::fstat(&target)?;
        if rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Directory {
            return Err(bad(&format!(
                "device {}: a directory is in the way",
                d.container_path.display()
            )));
        }
        step(
            "device: attach node",
            rustix::mount::move_mount(
                tree.as_fd(),
                "",
                target.as_fd(),
                "",
                MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
            ),
        )?;
        done.push(&d.container_path);
    }
    Ok(())
}

/// `hostIPC`: attaches the node's `/dev/shm` onto the pinned `target`
/// (`<rootfs>/dev/shm` inside the fresh `/dev` tmpfs). Fd-only: the node's
/// `/dev/shm` is opened `O_DIRECTORY | O_NOFOLLOW` in the launcher's (still
/// host-rooted) mount namespace and must be a `tmpfs` root (`TMPFS_MAGIC`, a
/// planted symlink or non-tmpfs directory is refused); a **non-recursive**
/// detached clone of it (`open_tree(OPEN_TREE_CLONE)`, nothing mounted
/// beneath the node's `/dev/shm` follows) is made `nosuid,nodev,noexec` and
/// `MS_PRIVATE` (no propagation in either direction) before `move_mount`
/// attaches it — the same hardening as the private tmpfs it replaces.
fn bind_host_dev_shm(target: BorrowedFd<'_>) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    use rustix::mount::{MoveMountFlags, OpenTreeFlags};
    let host = step(
        "hostIPC: open node /dev/shm",
        rustix::fs::open(
            "/dev/shm",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ),
    )?;
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let f_type = rustix::fs::fstatfs(&host)?.f_type as i64;
    if f_type != rk_mount::TMPFS_MAGIC {
        return Err(bad("hostIPC: the node's /dev/shm is not a tmpfs"));
    }
    let tree = step(
        "hostIPC: clone node /dev/shm",
        rustix::mount::open_tree(
            &host,
            "",
            OpenTreeFlags::AT_EMPTY_PATH
                | OpenTreeFlags::OPEN_TREE_CLONE
                | OpenTreeFlags::OPEN_TREE_CLOEXEC,
        ),
    )?;
    drop(host);
    step(
        "hostIPC: harden /dev/shm clone",
        sys::mount_setattr_attrs(
            tree.as_fd(),
            sys::MOUNT_ATTR_NOSUID | sys::MOUNT_ATTR_NODEV | sys::MOUNT_ATTR_NOEXEC,
            sys::MS_PRIVATE,
            false,
        ),
    )?;
    step(
        "hostIPC: attach node /dev/shm",
        rustix::mount::move_mount(
            tree.as_fd(),
            "",
            target,
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        ),
    )?;
    Ok(())
}

fn rk_err(what: &'static str) -> impl FnOnce(rk_mount::Error) -> io::Error {
    move |e| {
        let kind = match e.errno() {
            Some(rk_mount::Errno::NOENT) => io::ErrorKind::NotFound,
            Some(rk_mount::Errno::PERM | rk_mount::Errno::ACCESS) => {
                io::ErrorKind::PermissionDenied
            }
            _ => io::ErrorKind::InvalidInput,
        };
        io::Error::new(kind, format!("{what}: {e}"))
    }
}

fn path_str<'a>(p: &'a Path, what: &str) -> io::Result<&'a str> {
    p.to_str()
        .ok_or_else(|| bad(&format!("{what} is not UTF-8")))
}

/// Linux filesystem magics for non-filesystem pseudo-descriptors (never valid
/// bind-mount sources).
const ANON_INODE_FS_MAGIC: i64 = 0x0904_1934;
const SOCKFS_MAGIC: i64 = 0x534f_434b;
const PIPEFS_MAGIC: i64 = 0x5049_5045;

/// Validates a pinned mount source fd received over `SCM_RIGHTS`:
/// * `ident` (`root_identity`) is mandatory and must match `fstat(fd)`;
/// * the fd must not be a symlink inode (`FileType::Symlink`);
/// * the fd must not be an anonymous kernel object (`anon_inodefs`,
///   `sockfs`, `pipefs`);
/// * the open access mode must be `O_PATH` or `O_RDONLY` (never writable).
///
/// # Errors
/// Any contract violation or syscall failure.
pub fn validate_passed_mount_fd(fd: BorrowedFd<'_>, ident: Option<(u64, u64)>) -> io::Result<()> {
    use rustix::fs::{FileType, OFlags};
    let (dev, ino) = ident.ok_or_else(|| bad(crate::handlers::LEGACY_MOUNT_NEEDS_AUTHORIZATION))?;
    let st = rustix::fs::fstat(fd)?;
    if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
        return Err(bad("passed mount source fd must not be a symlink"));
    }
    if (st.st_dev, st.st_ino) != (dev, ino) {
        return Err(bad(
            "passed mount source fd identity does not match root_identity",
        ));
    }
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let fs_type = rustix::fs::fstatfs(fd)?.f_type as i64;
    if matches!(fs_type, ANON_INODE_FS_MAGIC | SOCKFS_MAGIC | PIPEFS_MAGIC) {
        return Err(bad(
            "passed mount source fd is not a mountable filesystem inode",
        ));
    }
    let fl = rustix::fs::fcntl_getfl(fd)?;
    if fl.intersects(OFlags::WRONLY | OFlags::RDWR) {
        return Err(bad(
            "passed mount source fd must be opened O_PATH or O_RDONLY",
        ));
    }
    Ok(())
}

/// Adopts a kubelet-passed mount source fd (`m.source_fd == true`) without
/// ever opening any host path by pathname: validates `fd` against
/// `m.root_identity` ([`validate_passed_mount_fd`]), and if `m.sub_path` is
/// non-empty, resolves it strictly beneath `fd`
/// (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`).
///
/// # Errors
/// Missing fd, contract violation, or syscall failure; nothing is mounted.
pub fn adopt_passed_mount_source(m: &LaunchMount, fd: Option<OwnedFd>) -> io::Result<OwnedFd> {
    use rustix::fs::FileType;
    if !m.source_fd {
        return Err(bad("mount is not marked source_fd"));
    }
    let root = fd.ok_or_else(|| bad("source_fd mount requires a passed source fd"))?;
    validate_passed_mount_fd(root.as_fd(), m.root_identity)?;
    if m.sub_path.is_empty() {
        return Ok(root);
    }
    if !crate::handlers::is_strict_relative(&m.sub_path) {
        return Err(bad("mount sub_path must be strictly relative without '..'"));
    }
    let src = rk_mount::resolve_subpath_beneath_strict(&root, &m.sub_path)
        .map(rk_mount::Resolved::into_fd)
        .map_err(rk_err(
            "open passed-fd sub_path (RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)",
        ))?;
    let st = rustix::fs::fstat(&src)?;
    if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
        return Err(bad("mount source must not be a symlink"));
    }
    Ok(src)
}

/// Opens the bind source of `m` strictly descriptor-relative (P0 host
/// isolation; see [`crate::api::MountSpec`]):
///
/// 1. `source_root` must be strictly below the pinned `--volume-root`
///    (lexically); it is opened from the **pinned fd** ([`PinnedVolumeRoot`],
///    never the pathname) with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`.
/// 2. Its `(st_dev, st_ino)` must equal `root_identity`, which is
///    **mandatory**: a mount without one is a legacy path-only grant that
///    needs fresh kubelet authorization.
/// 3. `sub_path` (strictly relative, no `..`) is opened beneath that root fd
///    with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` (or `RESOLVE_BENEATH` only
///    for kubelet-owned atomic-writer volumes): an escaping symlink that a
///    sibling container planted in a shared volume fails with `EXDEV`/`ELOOP`.
///
/// The returned `O_PATH` fd pins the verified inode: the bind is cloned from
/// it (`open_tree`), never from a re-resolved pathname.
///
/// # Errors
/// Any violation of the contract; nothing is mounted.
pub fn open_mount_source(vroot: &PinnedVolumeRoot, m: &LaunchMount) -> io::Result<OwnedFd> {
    use rustix::fs::{FileType, OFlags};
    if m.source_fd || m.host_path {
        // Never opened by pathname: `hostPath` volumes arrive as pinned fds
        // over `SCM_RIGHTS` ([`adopt_passed_mount_source`]).
        return Err(bad(
            "hostPath/source_fd mounts must use a passed source fd, never open_mount_source",
        ));
    }
    let (dev, ino) = m
        .root_identity
        .ok_or_else(|| bad(crate::handlers::LEGACY_MOUNT_NEEDS_AUTHORIZATION))?;
    let volume_root = vroot.path();
    if !crate::ids::is_normalized_absolute(volume_root)
        || !crate::ids::is_strictly_below(&m.source_root, volume_root)
    {
        return Err(bad("mount source_root is not strictly below --volume-root"));
    }
    let rel = m
        .source_root
        .strip_prefix(volume_root)
        .map_err(|_err| bad("mount source_root is not strictly below --volume-root"))?;
    let rel = path_str(rel, "mount source_root")?;
    if !crate::handlers::is_strict_relative(rel) || rel.is_empty() {
        return Err(bad(
            "mount source_root must be a normalized child of --volume-root",
        ));
    }
    let root = rk_mount::open_beneath_no_symlinks(vroot.fd(), rel, OFlags::PATH).map_err(
        rk_err("open mount source_root (RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)"),
    )?;
    if fd_ident(root.as_fd())? != (dev, ino) {
        return Err(bad(
            "mount source_root identity changed since the kubelet pinned it",
        ));
    }
    if m.sub_path.is_empty() {
        return Ok(root);
    }
    if !crate::handlers::is_strict_relative(&m.sub_path) {
        return Err(bad("mount sub_path must be strictly relative without '..'"));
    }
    let src = if m.subpath_symlinks_beneath {
        rk_mount::resolve_subpath_beneath(&root, &m.sub_path)
            .map(rk_mount::Resolved::into_fd)
            .map_err(rk_err("open mount sub_path (RESOLVE_BENEATH)"))?
    } else {
        rk_mount::resolve_subpath_beneath_strict(&root, &m.sub_path)
            .map(rk_mount::Resolved::into_fd)
            .map_err(rk_err(
                "open mount sub_path (RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)",
            ))?
    };
    let st = rustix::fs::fstat(&src)?;
    if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
        return Err(bad("mount source must not be a symlink"));
    }
    Ok(src)
}

/// `true` if `dst` is `/proc` or lies below it (lexically): no volume may
/// shadow any part of the kernel interface (P1-2).
#[must_use]
pub fn is_proc_destination(dst: &Path) -> bool {
    dst.starts_with("/proc")
}

/// `statfs(2)` `f_type` of procfs.
pub const PROC_SUPER_MAGIC: i64 = 0x9fa0;

/// `true` when a `mountinfo` filesystem type name (the field after `-`) is an
/// allowlisted regular data filesystem (local disk, tmpfs/ramfs, overlay, or
/// network/FUSE data mount) that may remain writable inside a non-privileged
/// container's writable volume tree.
///
/// Deny-by-default: anything not in this allowlist (including `proc`, `sysfs`,
/// `resctrl`, `debugfs`, `tracefs`, `securityfs`, `selinuxfs`, `smackfs`,
/// `configfs`, `efivarfs`, `pstore`, `bpf`, `fusectl`, `binfmt_misc`,
/// `cgroup`/`cgroup2`, `devtmpfs`, `devpts`, `hugetlbfs`, `mqueue`, `autofs`,
/// or any unknown/future kernel pseudo-filesystem) is classified as
/// kernel-backed by [`is_kernel_pseudo_fstype`] and hardened
/// `ro,nodev,nosuid,noexec`.
#[must_use]
pub fn is_writable_data_fstype(fstype: &str) -> bool {
    matches!(
        fstype,
        "ext2"
            | "ext3"
            | "ext4"
            | "xfs"
            | "btrfs"
            | "overlay"
            | "tmpfs"
            | "ramfs"
            | "erofs"
            | "squashfs"
            | "f2fs"
            | "vfat"
            | "msdos"
            | "exfat"
            | "ntfs"
            | "ntfs3"
            | "iso9660"
            | "zfs"
            | "bcachefs"
            | "jfs"
            | "reiserfs"
            | "udf"
            | "nfs"
            | "nfs4"
            | "cifs"
            | "smb3"
            | "ceph"
            | "glusterfs"
            | "fuse"
            | "fuseblk"
            | "9p"
            | "virtiofs"
            | "lustre"
            | "ocfs2"
    ) || fstype.starts_with("fuse.")
}

/// Deny-by-default complement of [`is_writable_data_fstype`]: `true` for any
/// `mountinfo` filesystem type that is not an allowlisted regular data
/// filesystem and therefore must never stay writable inside a non-privileged
/// container's volume tree.
///
/// Both the volume hardening pass ([`harden_volume_tree`]) and the pre-/post-
/// pivot verifiers ([`volume_mount_hardened_for`],
/// [`writable_kernel_fs_mounts`]) classify mounts from this same trusted
/// `mountinfo` `fstype` source so `statfs(2)` magic collisions (such as
/// `devtmpfs` sharing `TMPFS_MAGIC` with `tmpfs`) can never cause the passes
/// to disagree.
#[must_use]
pub fn is_kernel_pseudo_fstype(fstype: &str) -> bool {
    !is_writable_data_fstype(fstype)
}

/// Normal components of an absolute container destination (UTF-8).
fn dest_components(dst: &Path) -> io::Result<Vec<&str>> {
    let s = path_str(dst, "mount destination")?;
    if !crate::ids::is_normalized_absolute(dst) {
        return Err(bad("mount destination must be normalized absolute"));
    }
    let comps: Vec<&str> = s.split('/').filter(|c| !c.is_empty()).collect();
    if comps.is_empty() {
        return Err(bad("mount destination must not be the container root /"));
    }
    Ok(comps)
}

fn fd_link(fd: BorrowedFd<'_>) -> io::Result<PathBuf> {
    std::fs::read_link(format!(
        "/proc/self/fd/{}",
        std::os::fd::AsRawFd::as_raw_fd(&fd)
    ))
}

/// Components of `dst` **after** kernel resolution inside the rootfs, in
/// the mount tree as it is *now*: the longest existing prefix is opened with
/// `RESOLVE_IN_ROOT` (symlinks clamped to the rootfs, already-attached
/// mounts traversed) and its real in-root path is extended by the not yet
/// existing trailing components.
///
/// # Errors
/// Resolution failures other than `ENOENT`/`ENOTDIR`.
pub fn resolved_dest_components(rootfs: BorrowedFd<'_>, dst: &Path) -> io::Result<Vec<String>> {
    use rustix::fs::OFlags;
    let comps = dest_components(dst)?;
    let root_link = fd_link(rootfs)?;
    for k in (1..=comps.len()).rev() {
        let prefix = comps.get(..k).unwrap_or_default().join("/");
        match rk_mount::open_in_root(rootfs, &prefix, OFlags::PATH) {
            Ok(fd) => {
                let link = fd_link(fd.as_fd())?;
                let inner = link
                    .strip_prefix(&root_link)
                    .map_err(|_err| bad("mount destination resolved outside the rootfs"))?;
                let mut out: Vec<String> = inner
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect();
                out.extend(
                    comps
                        .get(k..)
                        .unwrap_or_default()
                        .iter()
                        .map(|c| (*c).to_owned()),
                );
                return Ok(out);
            }
            Err(e)
                if matches!(
                    e.errno(),
                    Some(rk_mount::Errno::NOENT | rk_mount::Errno::NOTDIR)
                ) => {}
            Err(e) => return Err(rk_err("resolve mount destination")(e)),
        }
    }
    Ok(comps.iter().map(|c| (*c).to_owned()).collect())
}

/// Depth of [`resolved_dest_components`].
///
/// # Errors
/// As [`resolved_dest_components`].
pub fn resolved_dest_depth(rootfs: BorrowedFd<'_>, dst: &Path) -> io::Result<usize> {
    resolved_dest_components(rootfs, dst).map(|c| c.len())
}

/// A pending bind destination: its clean lexical components and its
/// current resolution ([`resolved_dest_components`]).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DestKey {
    /// Lexical components of the requested `container_path`.
    pub lexical: Vec<String>,
    /// Components after in-root resolution against the current mount tree.
    pub resolved: Vec<String>,
}

fn is_strict_ancestor(a: &[String], b: &[String]) -> bool {
    a.len() < b.len() && b.starts_with(a)
}

/// Index into `keys` of the bind to attach next (P1-3): one that no other
/// pending bind must precede — no other key is a strict ancestor of it
/// **lexically** (`/a` before `/a/b`, even if `/a/b` currently resolves
/// elsewhere through a symlink the `/a` volume will replace) **or after
/// resolution** (a destination reached through a symlinked parent after the
/// real parent). Ties: shallowest resolved, then shallowest lexical, then
/// request order. If every key has an ancestor (cyclic aliases), the
/// shallowest resolved one wins; the final mount-id check then fails closed
/// if anything ended up shadowed.
#[must_use]
pub fn next_mount(keys: &[DestKey]) -> usize {
    let rank = |k: usize| {
        keys.get(k).map_or((usize::MAX, usize::MAX, k), |d| {
            (d.resolved.len(), d.lexical.len(), k)
        })
    };
    let blocked = |k: usize| {
        let Some(me) = keys.get(k) else {
            return true;
        };
        keys.iter().enumerate().any(|(j, o)| {
            j != k
                && (is_strict_ancestor(&o.lexical, &me.lexical)
                    || is_strict_ancestor(&o.resolved, &me.resolved))
        })
    };
    (0..keys.len())
        .filter(|&k| !blocked(k))
        .min_by_key(|&k| rank(k))
        .or_else(|| (0..keys.len()).min_by_key(|&k| rank(k)))
        .unwrap_or(0)
}

fn dest_key(rootfs: BorrowedFd<'_>, dst: &Path) -> io::Result<DestKey> {
    Ok(DestKey {
        lexical: dest_components(dst)?
            .into_iter()
            .map(str::to_owned)
            .collect(),
        resolved: resolved_dest_components(rootfs, dst)?,
    })
}

/// Indices of `dsts` in application order against a **static** tree
/// (repeated [`next_mount`]); [`apply_bind_mounts`] re-resolves after every
/// attach instead.
///
/// # Errors
/// As [`resolved_dest_components`].
pub fn mount_order(rootfs: BorrowedFd<'_>, dsts: &[&Path]) -> io::Result<Vec<usize>> {
    let mut pending: Vec<(usize, DestKey)> = Vec::with_capacity(dsts.len());
    for (i, d) in dsts.iter().enumerate() {
        pending.push((i, dest_key(rootfs, d)?));
    }
    let mut order = Vec::with_capacity(dsts.len());
    while !pending.is_empty() {
        let keys: Vec<DestKey> = pending.iter().map(|(_, k)| k.clone()).collect();
        let (i, _) = pending.remove(next_mount(&keys).min(pending.len() - 1));
        order.push(i);
    }
    Ok(order)
}

/// Opens (creating if missing) the bind destination `dst` strictly
/// descriptor-relative under the pinned `rootfs` fd: every lookup is
/// `openat2(RESOLVE_IN_ROOT)` from `rootfs` (symlinks — including ones a
/// sibling planted in an already-mounted writable volume — are clamped to the
/// rootfs, never followed onto the host), missing directories are created
/// with `mkdirat` on the pinned parent fd, a missing file with
/// `openat(O_CREAT | O_EXCL | O_NOFOLLOW)`. The returned `O_PATH` fd is the
/// exact mountpoint `move_mount` attaches to (no later pathname walk).
///
/// # Errors
/// A destination that resolves to the rootfs root itself or into procfs, a
/// file/directory type mismatch with the source, or any
/// resolution/creation failure.
pub fn open_mount_target(
    rootfs: BorrowedFd<'_>,
    dst: &Path,
    want_dir: bool,
) -> io::Result<OwnedFd> {
    open_mount_target_for(rootfs, dst, want_dir, None)
}

fn open_mount_target_for(
    rootfs: BorrowedFd<'_>,
    dst: &Path,
    want_dir: bool,
    userns: Option<crate::api::UserNsMapping>,
) -> io::Result<OwnedFd> {
    use rustix::fs::{FileType, Mode, OFlags};
    let comps = dest_components(dst)?;
    let rel = comps.join("/");
    let fd = match rk_mount::open_in_root(rootfs, &rel, OFlags::PATH) {
        Ok(fd) => fd,
        Err(e) if e.errno() == Some(rk_mount::Errno::NOENT) => {
            let dir_flags = OFlags::PATH | OFlags::DIRECTORY;
            let mut parent =
                rk_mount::open_in_root(rootfs, ".", dir_flags).map_err(rk_err("open rootfs"))?;
            let (last, parents) = comps.split_last().ok_or_else(|| bad("empty destination"))?;
            for (i, c) in parents.iter().enumerate() {
                let prefix = comps.get(..=i).unwrap_or_default().join("/");
                parent = match rk_mount::open_in_root(rootfs, &prefix, dir_flags) {
                    Ok(fd) => fd,
                    Err(e) if e.errno() == Some(rk_mount::Errno::NOENT) => {
                        let mk_res = {
                            let _guard = MappedFsIdGuard::enter(userns);
                            rustix::fs::mkdirat(&parent, *c, Mode::from_raw_mode(0o755))
                        };
                        match mk_res {
                            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                            Err(e) => return Err(step_err("mkdirat mount parent", &e.into())),
                        }
                        rk_mount::open_in_root(rootfs, &prefix, dir_flags)
                            .map_err(rk_err("open created mount parent"))?
                    }
                    Err(e) => return Err(rk_err("resolve mount parent")(e)),
                };
            }
            if want_dir {
                let mk_res = {
                    let _guard = MappedFsIdGuard::enter(userns);
                    rustix::fs::mkdirat(&parent, *last, Mode::from_raw_mode(0o755))
                };
                match mk_res {
                    Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                    Err(e) => return Err(step_err("mkdirat mount target", &e.into())),
                }
            } else {
                let create_res = {
                    let _guard = MappedFsIdGuard::enter(userns);
                    rustix::fs::openat(
                        &parent,
                        *last,
                        OFlags::CREATE
                            | OFlags::EXCL
                            | OFlags::NOFOLLOW
                            | OFlags::WRONLY
                            | OFlags::CLOEXEC,
                        Mode::from_raw_mode(0o644),
                    )
                };
                match create_res {
                    Ok(_) | Err(rustix::io::Errno::EXIST) => {}
                    Err(e) => return Err(step_err("create mount target file", &e.into())),
                }
            }
            rk_mount::open_in_root(rootfs, &rel, OFlags::PATH)
                .map_err(rk_err("open created mount target"))?
        }
        Err(e) => return Err(rk_err("resolve mount destination")(e)),
    };
    let st = rustix::fs::fstat(&fd)?;
    let root_st = rustix::fs::fstat(rootfs)?;
    if (st.st_dev, st.st_ino) == (root_st.st_dev, root_st.st_ino) {
        return Err(bad("mount destination resolves to the container root /"));
    }
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let f_type = rustix::fs::fstatfs(&fd)?.f_type as i64;
    if f_type == PROC_SUPER_MAGIC {
        return Err(bad("mount destination resolves into /proc"));
    }
    let is_dir = FileType::from_raw_mode(st.st_mode) == FileType::Directory;
    if is_dir != want_dir {
        return Err(bad(if want_dir {
            "mount destination is not a directory but the source is"
        } else {
            "mount destination is a directory but the source is not"
        }));
    }
    Ok(fd)
}

fn step_err(what: &'static str, e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// A bind mount attached pre-`pivot_root`: its pinned root fd and mount id
/// (the read-only-root pass skips user mounts by id; every bind's
/// `nodev`/`nosuid`/`ro` flags are re-verified on the fd after it).
#[derive(Debug)]
struct AppliedMount {
    index: usize,
    fd: OwnedFd,
    mount_id: u64,
    read_only: bool,
    non_recursive_read_only: bool,
    /// [`LaunchMount::devices`], authorized by [`check_launch_devices`]: the
    /// post-pivot re-verification then requires `nosuid` only (never
    /// `nodev`).
    devices: bool,
    /// Replaces the container's `cgroup2` view (privileged only,
    /// [`refuses_cgroup_view_mount`]).
    covers_cgroup_view: bool,
    /// Every mount id of the attached tree (its root and each nested
    /// submount the recursive clone carried, [`harden_volume_tree`]): the
    /// read-only root pass leaves all of them at the volume's own mode.
    tree_ids: Vec<u64>,
}

/// P0: every ordinary pod-volume bind is `nodev,nosuid` (plus `ro` when
/// requested), `rprivate` unless its `mountPropagation` asks otherwise
/// ([`check_mount_propagation`]). A non-privileged container keeps the default
/// `CAP_MKNOD`; on a `nodev` volume a node it creates can never be opened,
/// so no host device is reachable through a disk-backed `emptyDir` or any
/// other pod volume, and set-id binaries planted in a shared volume never
/// gain privileges. The one exception is a bind with
/// [`LaunchMount::devices`] (a `hostPath` such as `/dev` of a fully
/// privileged, non-user-namespaced container, [`check_launch_devices`]),
/// which stays `nosuid` but not `nodev` ([`volume_remount_flags_devices`]).
#[must_use]
pub const fn pod_volume_attrs(read_only: bool) -> rk_mount::MountAttrs {
    rk_mount::MountAttrs::hardened().read_only(read_only)
}

/// Authorization of one bind's `mountPropagation`, shared by rt's create
/// and start validation and the launcher itself (defense-in-depth; fail
/// closed), with the one policy every layer applies
/// ([`rk_mount::MountPropagation::authorize`]):
/// * `None` (`rprivate`) is always allowed and isolates the bind from
///   incoming or outgoing mounts;
/// * Linux allows `HostToContainer` on read-only and writable mounts
///   regardless of the container's privileges. Late submounts carry host flags.
/// * `Bidirectional` requires a writable mount, explicit `privileged`
///   authorization and all of [`PRIVILEGED_CAPS`].
/// * Both modes require Linux and a sandbox outside a user namespace.
///
///
/// # Errors
/// [`io::ErrorKind::PermissionDenied`] naming the violated rule.
pub fn check_mount_propagation(
    propagation: rk_mount::MountPropagation,
    privileged: bool,
    caps: Option<u64>,
    read_only: bool,
    userns: bool,
) -> io::Result<()> {
    let all_caps = caps.is_some_and(|c| c & PRIVILEGED_CAPS == PRIVILEGED_CAPS);
    propagation
        .authorize(privileged && all_caps, read_only, userns)
        .map_err(|why| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("mountPropagation {} {why}", propagation.as_str()),
            )
        })
}

/// [`check_mount_propagation`] for every bind of `spec` (its explicit
/// `privileged` flag, `caps`, `userns` and each mount's `read_only`).
///
/// # Errors
/// The first unauthorized bind.
pub fn check_launch_propagation(spec: &LaunchSpec) -> io::Result<()> {
    for m in &spec.mounts {
        check_mount_propagation(
            m.propagation,
            spec.privileged,
            spec.caps,
            m.read_only,
            spec.userns.is_some(),
        )
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("mount {}: {e}", m.container_path.display()),
            )
        })?;
    }
    Ok(())
}

/// `true` when a pod-volume bind may keep device nodes usable (no
/// `nodev`): only an **explicitly** `privileged` container (the
/// [`crate::api::ContainerSpec::privileged`] bit) that also holds every
/// capability (`caps` ⊇ [`PRIVILEGED_CAPS`]; `None` = capabilities left
/// untouched is refused) **and** runs without a user namespace. Neither the
/// bit nor the capability mask alone suffices, exactly like `Bidirectional`
/// ([`check_mount_propagation`]). Upstream containerd grants a privileged
/// container default device access by other means (`WithHostDevices` /
/// `WithAllDevicesAllowed` in its CRI `container_create_linux.go`, subject
/// to the runtime's configuration); this authorization is narrower: it only
/// keeps device nodes usable (omits `MS_NODEV`) on an explicitly supplied
/// bind mount, which is what a CSI node plugin's `hostPath: /dev` → `/dev`
/// needs to open `/dev/null` and `/dev/fuse`.
#[must_use]
pub fn mount_devices_authorized(privileged: bool, caps: Option<u64>, userns: bool) -> bool {
    privileged && caps.is_some_and(|c| c & PRIVILEGED_CAPS == PRIVILEGED_CAPS) && !userns
}

/// Authorization of one bind's [`LaunchMount::devices`] /
/// [`crate::api::MountSpec::devices`] request ([`mount_devices_authorized`]),
/// shared by rt's create and start validation and the launcher itself
/// (defense-in-depth; fail closed: an unauthorized request is refused, never
/// silently downgraded). `devices == false` is always allowed (`nodev`).
///
/// # Errors
/// [`io::ErrorKind::PermissionDenied`] naming the violated rule.
pub fn check_mount_devices(
    devices: bool,
    privileged: bool,
    caps: Option<u64>,
    userns: bool,
) -> io::Result<()> {
    if !devices || mount_devices_authorized(privileged, caps, userns) {
        return Ok(());
    }
    if !privileged && !userns {
        // F-298(a): a non-privileged container's device bind (upstream: a
        // `hostPath` such as `/dev/dri`, with opens decided by the device
        // cgroup) is deferred to `init`, which attaches it without `nodev`
        // only once the launcher confirmed the default-deny device program
        // ([`check_launch_devcg`]).
        return Ok(());
    }
    let why = if userns {
        "is not allowed in a pod with hostUsers: false"
    } else {
        "is available only to privileged containers holding every capability"
    };
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("device access (a volume without nodev) {why}"),
    ))
}

/// [`check_mount_devices`] for every bind of `spec` (its explicit
/// `privileged` flag, `caps` and `userns`).
///
/// # Errors
/// The first unauthorized bind.
pub fn check_launch_devices(spec: &LaunchSpec) -> io::Result<()> {
    for m in &spec.mounts {
        check_mount_devices(m.devices, spec.privileged, spec.caps, spec.userns.is_some()).map_err(
            |e| {
                io::Error::new(
                    e.kind(),
                    format!("mount {}: {e}", m.container_path.display()),
                )
            },
        )?;
    }
    Ok(())
}

/// F-298(a): `init`'s gate for a non-privileged [`LaunchMount::devices`]
/// bind (one [`mount_devices_authorized`] does not cover): it keeps device
/// nodes usable only when the launcher attached the container's default-deny
/// device program ([`LaunchSpec::devcg_attached`], from
/// [`crate::cgroup::applied::DEVICES`]), so opens stay decided by that
/// program. Without it — the host refused `bpf(2)`, or no cgroup leaf
/// (`isolation` other than `full`) — the launch is refused before anything
/// is attached ([`crate::devcg::DEVCG_REFUSED`]), never run `nodev`-less
/// without the program.
///
/// # Errors
/// [`io::ErrorKind::PermissionDenied`] with [`crate::devcg::DEVCG_REFUSED`].
pub fn check_launch_devcg(spec: &LaunchSpec) -> io::Result<()> {
    if spec.devcg_attached {
        return Ok(());
    }
    let userns = spec.userns.is_some();
    match spec
        .mounts
        .iter()
        .find(|m| m.devices && !mount_devices_authorized(spec.privileged, spec.caps, userns))
    {
        Some(m) => Err(devcg_refused(&m.container_path)),
        // F-300: a device-plugin device is allowed only by the leaf's
        // program (a privileged container has none and needs none).
        None => match spec.devices.first().filter(|_| !spec.privileged) {
            Some(d) => Err(devcg_refused(&d.container_path)),
            None => Ok(()),
        },
    }
}

#[cold]
#[inline(never)]
fn devcg_refused(container_path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "mount {}: {}; refusing",
            container_path.display(),
            crate::devcg::DEVCG_REFUSED
        ),
    )
}

/// The launcher's own re-authorization of every bind of `spec` before
/// anything is opened or cloned: [`check_launch_propagation`] and
/// [`check_launch_devices`].
///
/// # Errors
/// The first unauthorized bind.
pub fn check_launch_binds(spec: &LaunchSpec) -> io::Result<()> {
    for m in &spec.mounts {
        if m.non_recursive_read_only && !m.read_only {
            return Err(bad(&format!(
                "mount {}: non-recursive read-only requires read_only",
                m.container_path.display()
            )));
        }
    }
    check_launch_propagation(spec)?;
    check_launch_devices(spec)
}

/// Shared-subtree state of one mount (`mountinfo` optional fields
/// `shared:N` / `master:N`; peer-group ids are global across mount
/// namespaces).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PeerTags {
    /// `shared:N`: member of peer group `N`.
    pub shared: Option<u64>,
    /// `master:N`: slave of peer group `N`.
    pub master: Option<u64>,
}

/// The [`PeerTags`] of mount `id` in a `mountinfo` table (`None` when it is
/// not listed or the line is malformed).
#[must_use]
pub fn mount_peer_tags(mountinfo: &str, id: u64) -> Option<PeerTags> {
    for line in mountinfo.lines() {
        let mut f = line.split(' ');
        if f.next().and_then(|v| v.parse::<u64>().ok()) != Some(id) {
            continue;
        }
        // parent, major:minor, root, mount point, per-mount options.
        let mut f = f.skip(5);
        let mut tags = PeerTags::default();
        loop {
            let field = f.next()?;
            if field == "-" {
                return Some(tags);
            }
            if let Some(n) = field.strip_prefix("shared:") {
                tags.shared = Some(n.parse().ok()?);
            } else if let Some(n) = field.strip_prefix("master:") {
                tags.master = Some(n.parse().ok()?);
            }
        }
    }
    None
}

/// Precondition on the **source** mount (where the kubelet pinned the
/// volume, read before `unshare(CLONE_NEWNS)`): both propagating modes need
/// a **shared** source (`shared:N`). `Bidirectional` needs a peer for a
/// container mount to propagate to; `HostToContainer` needs a peer group
/// whose every member's new mounts reach the container's slave — a
/// slave-only source (`master:N` without `shared:`) would not forward mounts
/// made on the source mount itself, so it is refused (stricter than
/// containerd's `ensureSharedOrSlave`). Fail closed instead of silently
/// running private.
///
/// # Errors
/// [`io::ErrorKind::InvalidInput`] naming the missing source propagation.
pub fn check_propagation_source(
    propagation: rk_mount::MountPropagation,
    source: PeerTags,
) -> io::Result<()> {
    let (ok, need) = match propagation {
        rk_mount::MountPropagation::None => (true, ""),
        rk_mount::MountPropagation::HostToContainer | rk_mount::MountPropagation::Bidirectional => {
            (source.shared.is_some(), "shared")
        }
    };
    if ok {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "mountPropagation {} requires the volume source mount to be {need} \
             (it is private: make the host mount rshared, e.g. `mount --make-rshared`)",
            propagation.as_str()
        ),
    ))
}

/// Proof, from the trusted `mountinfo` of the container's mount namespace,
/// that the attached bind root has exactly the requested relation to the
/// source's peer group (`source`, [`check_propagation_source`]):
/// * `None`: neither `shared:` nor `master:` — nothing propagates either way;
/// * `HostToContainer`: no `shared:` (container mounts never leave) and
///   `master:` equal to the source's peer group (`shared:N`) — host mounts
///   flow in;
/// * `Bidirectional`: `shared:N` equal to the source's peer group — mounts
///   flow both ways.
///
/// # Errors
/// [`io::ErrorKind::InvalidInput`] describing the mismatch.
pub fn check_propagation_tags(
    propagation: rk_mount::MountPropagation,
    source: PeerTags,
    attached: PeerTags,
) -> io::Result<()> {
    let ok = match propagation {
        rk_mount::MountPropagation::None => attached == PeerTags::default(),
        rk_mount::MountPropagation::HostToContainer => {
            source.shared.is_some() && attached.shared.is_none() && attached.master == source.shared
        }
        rk_mount::MountPropagation::Bidirectional => {
            source.shared.is_some() && attached.shared == source.shared
        }
    };
    if ok {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "mountPropagation {} not in effect on the attached bind \
             (source {source:?}, attached {attached:?})",
            propagation.as_str()
        ),
    ))
}

/// Checks the **effective** `fstatvfs(2)` flags of an attached pod-volume
/// bind: `ST_NODEV` and `ST_NOSUID` always, `ST_RDONLY` when requested.
///
/// # Errors
/// A missing flag.
pub fn check_volume_flags(f: rustix::fs::StatVfsMountFlags, read_only: bool) -> io::Result<()> {
    check_volume_flags_devices(f, read_only, false)
}

/// [`check_volume_flags`] for a bind whose [`LaunchMount::devices`] is
/// `devices`: `ST_NOSUID` always, `ST_RDONLY` when requested, and
/// `ST_NODEV` unless `devices` (authorized by [`check_launch_devices`]).
///
/// # Errors
/// A missing flag.
pub fn check_volume_flags_devices(
    f: rustix::fs::StatVfsMountFlags,
    read_only: bool,
    devices: bool,
) -> io::Result<()> {
    use rustix::fs::StatVfsMountFlags as F;
    if !devices && !f.contains(F::NODEV) {
        return Err(bad("pod volume bind mount is missing ST_NODEV"));
    }
    if !f.contains(F::NOSUID) {
        return Err(bad("pod volume bind mount is missing ST_NOSUID"));
    }
    if read_only && !f.contains(F::RDONLY) {
        return Err(bad("read-only bind mount is writable"));
    }
    Ok(())
}

fn verify_volume_flags(fd: &OwnedFd, read_only: bool, devices: bool) -> io::Result<()> {
    check_volume_flags_devices(rustix::fs::fstatvfs(fd)?.f_flag, read_only, devices)
}

/// Detached `open_tree(OPEN_TREE_CLONE)` mount tree waiting to be attached
/// inside the container's mount namespace.
///
/// Propagation is never changed while detached (Linux >= 6.16 rejects
/// `mount(MS_PRIVATE|MS_SLAVE|MS_SHARED)` on an unattached tree with
/// `EINVAL`); instead [`Self::attach`] `move_mount`s beneath an already
/// private container target (checked by [`check_attach_parent`]) and applies
/// recursive propagation immediately after attaching.
#[derive(Debug)]
struct DetachedTreeFd(OwnedFd);

impl DetachedTreeFd {
    fn clone_recursive(source: BorrowedFd<'_>) -> io::Result<Self> {
        use rustix::mount::OpenTreeFlags;
        let fd = rustix::mount::open_tree(
            source,
            "",
            OpenTreeFlags::AT_EMPTY_PATH
                | OpenTreeFlags::OPEN_TREE_CLONE
                | OpenTreeFlags::OPEN_TREE_CLOEXEC
                | OpenTreeFlags::AT_RECURSIVE,
        )
        .map_err(|e| {
            io::Error::new(
                io::Error::from(e).kind(),
                format!("bind mount (open_tree): {e}"),
            )
        })?;
        Ok(Self(fd))
    }

    fn attach(
        self,
        target: &OwnedFd,
        propagation: rk_mount::Propagation,
    ) -> io::Result<(OwnedFd, u64)> {
        use rustix::mount::MoveMountFlags;
        step(
            "move_mount volume",
            rustix::mount::move_mount(
                self.0.as_fd(),
                "",
                target.as_fd(),
                "",
                MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
            ),
        )?;
        if let Err(e) = rustix::mount::mount_change(
            proc_fd_path(self.0.as_fd()),
            propagation_flags(propagation),
        ) {
            let _ignored =
                rustix::mount::unmount(proc_fd_path(self.0.as_fd()), UnmountFlags::DETACH);
            return Err(io::Error::new(
                io::Error::from(e).kind(),
                format!("set attached bind propagation ({propagation:?}): {e}"),
            ));
        }
        let mount_id = rk_mount::mount_id(&self.0).map_err(rk_err("mount id"))?;
        Ok((self.0, mount_id))
    }
}

/// Either a plain detached tree or an idmapped detached tree
/// (`open_tree(OPEN_TREE_CLONE | AT_RECURSIVE)` +
/// `mount_setattr(MOUNT_ATTR_IDMAP)`).
#[derive(Debug)]
enum StagedTree {
    Plain(DetachedTreeFd),
    Idmapped(DetachedTreeFd),
}

/// A bind mount source opened beneath [`PinnedVolumeRoot`] and cloned
/// **recursively** into a detached mount tree (`open_tree(OPEN_TREE_CLONE |
/// AT_RECURSIVE | OPEN_TREE_CLOEXEC)`, i.e. `rbind`) **before**
/// `unshare(CLONE_NEWNS)`. Recursive, because a volume whose source has a
/// separate filesystem mounted beneath it (a staged `hostPath: /` with
/// `/var/log` on its own disk) must show that filesystem inside the
/// container: a plain clone would instead expose — writable — the directory
/// the submount covers on the host. Also: Linux's `open_tree` returns `EINVAL`
/// when given an fd from another mount namespace, whereas a detached tree has
/// no mount namespace and can be `move_mount`ed after `unshare(CLONE_NEWNS)`.
#[derive(Debug)]
struct StagedMount {
    tree: StagedTree,
    is_dir: bool,
    /// Peer-group state of the source mount, read from the host
    /// `mountinfo` before `unshare(CLONE_NEWNS)` (default when the bind's
    /// propagation is `None`): what [`check_propagation_tags`] proves the
    /// attached bind against.
    source: PeerTags,
}

/// Clones `source` into a detached mount and installs `MOUNT_ATTR_IDMAP`
/// (+ `extra_attr_set`) targeting `userns_fd` before it is ever attached.
/// When `recursive` is true (container rootfs and volume binds), submounts are
/// cloned and idmapped recursively (`AT_RECURSIVE`), matching
/// `mount_bind_recursive`. Propagation is set immediately *after* `move_mount`
/// inside the container's already-`rprivate` mount namespace so Linux >= 6.16
/// never sees a detached propagation change (`EINVAL`).
fn clone_idmapped_tree(
    source: BorrowedFd<'_>,
    userns_fd: BorrowedFd<'_>,
    extra_attr_set: u64,
    recursive: bool,
    what: &str,
) -> io::Result<OwnedFd> {
    use rustix::mount::OpenTreeFlags;
    let mut flags = OpenTreeFlags::AT_EMPTY_PATH
        | OpenTreeFlags::OPEN_TREE_CLONE
        | OpenTreeFlags::OPEN_TREE_CLOEXEC;
    if recursive {
        flags |= OpenTreeFlags::AT_RECURSIVE;
    }
    let tree = rustix::mount::open_tree(source, "", flags).map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("{what}: open_tree(OPEN_TREE_CLONE): {e}"),
        )
    })?;
    let idmap_res = if recursive {
        sys::mount_setattr_idmap_recursive(tree.as_fd(), userns_fd, extra_attr_set)
    } else {
        sys::mount_setattr_idmap(tree.as_fd(), userns_fd, extra_attr_set)
    };
    idmap_res.map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "{what}: mount_setattr(MOUNT_ATTR_IDMAP) failed (filesystem may not support idmapped mounts): {e}"
            ),
        )
    })?;
    Ok(tree)
}

/// `MS_REC` | `MS_PRIVATE` / `MS_SLAVE` / `MS_SHARED` of `p`.
fn propagation_flags(p: rk_mount::Propagation) -> MountPropagationFlags {
    let base = match p {
        rk_mount::Propagation::RPrivate => MountPropagationFlags::PRIVATE,
        rk_mount::Propagation::RSlave => MountPropagationFlags::DOWNSTREAM,
        rk_mount::Propagation::RShared => MountPropagationFlags::SHARED,
    };
    base | MountPropagationFlags::REC
}

/// The [`PeerTags`] of the mount `fd` lives on, from `mountinfo` (the
/// launcher's own, pre-`unshare` view: where the kubelet pinned the
/// volume). A mount missing from the table fails closed.
fn source_peer_tags(fd: BorrowedFd<'_>, mountinfo: &str) -> io::Result<PeerTags> {
    let id = rk_mount::mount_id(fd).map_err(rk_err("source mount id"))?;
    mount_peer_tags(mountinfo, id)
        .ok_or_else(|| bad("volume source mount is missing from mountinfo"))
}

/// The source [`PeerTags`] of bind `m` (opened as `fd`), checked against its
/// `mountPropagation` ([`check_propagation_source`]); the default for `None`.
fn bind_source_tags(
    m: &LaunchMount,
    fd: BorrowedFd<'_>,
    mountinfo: Option<&str>,
) -> io::Result<PeerTags> {
    if m.propagation == rk_mount::MountPropagation::None {
        return Ok(PeerTags::default());
    }
    let info = mountinfo.ok_or_else(|| bad("source mountinfo was not read"))?;
    let tags = source_peer_tags(fd, info)?;
    check_propagation_source(m.propagation, tags).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "bind {} -> {}: {e}",
                m.source_root.display(),
                m.container_path.display()
            ),
        )
    })?;
    Ok(tags)
}

/// Opens every bind source beneath the pinned `--volume-root` and clones each
/// into a detached mount tree while still in `vroot`'s mount namespace.
/// When `userns_fd` is `Some`, each volume clone is atomically idmapped with
/// `mount_setattr(MOUNT_ATTR_IDMAP | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOSUID)`;
/// `ro` comes last, in [`apply_bind_mounts`] (F-265).
///
/// `mountPropagation` ([`LaunchMount::propagation`]) is NOT mutated on the
/// detached clone (Linux >= 6.16 rejects propagation changes on detached
/// `open_tree(OPEN_TREE_CLONE)` fds with `EINVAL`): `open_tree` in the host
/// namespace preserves peer-group membership across `unshare(CLONE_NEWNS)`,
/// and [`DetachedTreeFd::attach`] sets `rprivate` / `rslave` / `rshared`
/// immediately AFTER `move_mount` inside the container's already-`rprivate`
/// mount namespace (detaching and failing closed on error). The source's
/// peer-group state is recorded ([`check_propagation_source`]) for the
/// post-attach proof in [`apply_bind_mounts`]. A `source_fd` mount uses its
/// kubelet-passed `SCM_RIGHTS` fd ([`adopt_passed_mount_source`]) and never
/// opens any host path by pathname; every other mount is opened strictly
/// beneath the pinned `--volume-root` fd ([`open_mount_source`]).
fn prepare_bind_mounts(
    vroot: Option<&PinnedVolumeRoot>,
    mounts: &[LaunchMount],
    mount_fds: &mut [Option<OwnedFd>],
    userns_fd: Option<BorrowedFd<'_>>,
) -> io::Result<Vec<Option<StagedMount>>> {
    use rustix::fs::FileType;
    if mounts.is_empty() {
        return Ok(Vec::new());
    }
    let needs_vroot = mounts.iter().any(|m| !m.source_fd);
    if needs_vroot && vroot.is_none() {
        return Err(bad("bind mounts require the pinned --volume-root fd"));
    }
    // Only read when some bind propagates (the `None`-only fast path is
    // unchanged).
    let host_mountinfo = if mounts
        .iter()
        .any(|m| m.propagation != rk_mount::MountPropagation::None)
    {
        let fd = open_trusted_mountinfo()?;
        Some(step("read source mountinfo", read_trusted_mountinfo(&fd))?)
    } else {
        None
    };
    let mut staged = Vec::with_capacity(mounts.len());
    for (idx, m) in mounts.iter().enumerate() {
        let fd = if m.source_fd {
            let passed = mount_fds.get_mut(idx).and_then(Option::take);
            step(
                "adopt passed mount source fd",
                adopt_passed_mount_source(m, passed),
            )?
        } else {
            let vr = vroot.ok_or_else(|| bad("bind mounts require the pinned --volume-root fd"))?;
            step("open mount source", open_mount_source(vr, m))?
        };
        let is_dir =
            FileType::from_raw_mode(rustix::fs::fstat(&fd)?.st_mode) == FileType::Directory;
        let source = bind_source_tags(m, fd.as_fd(), host_mountinfo.as_deref())?;
        let tree = match userns_fd {
            Some(ufd) => {
                // F-265: never `ro` here: mount points of volumes nested
                // inside this one are created after it is attached, and
                // `apply_bind_mounts` makes it read-only last.
                let attrs = sys::MOUNT_ATTR_NODEV | sys::MOUNT_ATTR_NOSUID;
                let what = format!(
                    "idmapped volume bind {} -> {}",
                    m.source_root.display(),
                    m.container_path.display()
                );
                StagedTree::Idmapped(DetachedTreeFd(clone_idmapped_tree(
                    fd.as_fd(),
                    ufd,
                    attrs,
                    true,
                    &what,
                )?))
            }
            None => StagedTree::Plain(DetachedTreeFd::clone_recursive(fd.as_fd())?),
        };
        staged.push(Some(StagedMount {
            tree,
            is_dir,
            source,
        }));
    }
    Ok(staged)
}

/// Refuses to attach bind `m` onto `target` when the mount `target` lives
/// on is a member of a peer group (`shared:N` in the trusted,
/// container-namespace `mountinfo`) — in practice a `Bidirectional` bind
/// attached earlier at an ancestor (lexically or through a symlink: `target`
/// is the already-resolved destination fd). `move_mount` beneath a shared
/// parent would publish the new bind to every peer, i.e. into the **host**
/// source tree, where it would outlive the container whatever propagation
/// the bind itself has. The container rootfs is `rprivate`, so ordinary
/// destinations always pass.
///
/// # Errors
/// [`io::ErrorKind::PermissionDenied`] for a shared parent;
/// [`io::ErrorKind::InvalidInput`] when the parent mount is not listed.
fn check_attach_parent(m: &LaunchMount, target: BorrowedFd<'_>, mi: &OwnedFd) -> io::Result<()> {
    let parent = rk_mount::mount_id(target).map_err(rk_err("mount target mount id"))?;
    let info = step("read trusted mountinfo", read_trusted_mountinfo(mi))?;
    let tags = mount_peer_tags(&info, parent)
        .ok_or_else(|| bad("bind destination's mount is missing from the trusted mountinfo"))?;
    check_parent_tags(tags).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("bind {}: {e}", m.container_path.display()),
        )
    })
}

/// The [`check_attach_parent`] rule on the destination mount's
/// [`PeerTags`]: no `shared:` peer group (a `master:` slave parent is fine:
/// nothing attached beneath it propagates back to its master).
///
/// # Errors
/// [`io::ErrorKind::PermissionDenied`] for a shared parent.
pub fn check_parent_tags(parent: PeerTags) -> io::Result<()> {
    match parent.shared {
        None => Ok(()),
        Some(group) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "destination lies on a shared mount (peer group {group}, e.g. inside a \
                 Bidirectional volume): attaching it would propagate the bind into the host"
            ),
        )),
    }
}

/// [`check_propagation_tags`] of the attached bind root `mount_id` from the
/// trusted (container-namespace, pre-pivot) `mountinfo`.
fn verify_bind_propagation(
    m: &LaunchMount,
    source: PeerTags,
    mount_id: u64,
    mi: &OwnedFd,
) -> io::Result<()> {
    let info = step("read trusted mountinfo", read_trusted_mountinfo(mi))?;
    let attached = mount_peer_tags(&info, mount_id)
        .ok_or_else(|| bad("attached pod volume is missing from the trusted mountinfo"))?;
    check_propagation_tags(m.propagation, source, attached).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("bind {}: {e}", m.container_path.display()),
        )
    })
}

/// Attaches the pre-cloned detached bind trees one at a time in [`next_mount`]
/// order, **re-resolving** every pending destination after each attach (a child
/// is resolved only once its lexical and resolved parents are mounted). No
/// bind is ever attached beneath a shared mount ([`check_attach_parent`]: a
/// child of a `Bidirectional` volume would otherwise land on the host). Each
/// detached (recursive) tree is attached onto the pinned destination (its
/// `mountPropagation` — `MS_PRIVATE` / `MS_SLAVE` / `MS_SHARED`, `MS_REC` —
/// once more on the detached tree, then `move_mount` below the private
/// rootfs bind, which keeps the tree's own peer-group relation) and then
/// [`harden_volume_tree`]ed: its root **and every nested submount** gets
/// [`pod_volume_attrs`] (`nodev,nosuid`); the
/// root's effective flags are verified on the attached fd and its
/// peer-group relation to the source is proven from the trusted
/// `mountinfo` ([`check_propagation_tags`]). Once every bind is attached
/// (so mount points of volumes nested inside a read-only volume could be
/// created, F-265), each read-only volume's own mounts are remounted `ro`
/// and verified through its pinned fd. Finally every
/// destination must still resolve to exactly its own attached mount
/// (mount-id equality): nothing shadowed, nothing redirected.
fn apply_bind_mounts(
    rootfs: BorrowedFd<'_>,
    mounts: &[LaunchMount],
    staged: &mut [Option<StagedMount>],
    userns: Option<crate::api::UserNsMapping>,
    mi: &OwnedFd,
    harden_kernel_fs: bool,
    devcg: bool,
) -> io::Result<Vec<AppliedMount>> {
    use rustix::fs::OFlags;
    if mounts.is_empty() {
        return Ok(Vec::new());
    }
    // Defense-in-depth (before anything is attached): a non-privileged
    // container never gets a bind without `nodev` unless its device program
    // is attached (`devcg`, F-298(a); [`check_launch_devcg`] already
    // refused it).
    if let Some(m) = mounts
        .iter()
        .find(|m| harden_kernel_fs && m.devices && !devcg)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "mount {}: device access (a volume without nodev) requested for a \
                 non-privileged container",
                m.container_path.display()
            ),
        ));
    }
    let mut pending: Vec<usize> = (0..mounts.len()).collect();
    let mut applied: Vec<AppliedMount> = Vec::with_capacity(mounts.len());
    while !pending.is_empty() {
        let mut keys = Vec::with_capacity(pending.len());
        for &i in &pending {
            let m = mounts.get(i).ok_or_else(|| bad("mount index"))?;
            let key = step("order mounts", dest_key(rootfs, &m.container_path))?;
            // Astra R1 #3: no volume of a non-privileged container may cover
            // the `/sys/fs/cgroup` view, lexically or through an image
            // symlink (re-resolved each round).
            if refuses_cgroup_view_mount(&key.lexical, !harden_kernel_fs)
                || refuses_cgroup_view_mount(&key.resolved, !harden_kernel_fs)
            {
                return Err(bad(&format!(
                    "mount destination {} covers the container's /sys/fs/cgroup",
                    m.container_path.display()
                )));
            }
            keys.push(key);
        }
        let next = next_mount(&keys).min(pending.len() - 1);
        let covers_cgroup_view = keys
            .get(next)
            .is_some_and(|k| is_cgroup_view_destination(&k.resolved));
        let i = pending.remove(next);
        let (Some(m), Some(src)) = (mounts.get(i), staged.get_mut(i).and_then(Option::take)) else {
            return Err(bad("mount index"));
        };
        let target = step(
            "open mount target",
            open_mount_target_for(rootfs, &m.container_path, src.is_dir, userns),
        )?;
        // Astra R2 #3: pinned target never lies on cgroup2, or on sysfs when hardened.
        #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
        let target_fs = rustix::fs::fstatfs(&target)?.f_type as i64;
        check_bind_target_fs_for_mode(target_fs, &m.container_path, harden_kernel_fs)?;
        check_attach_parent(m, target.as_fd(), mi)?;
        let propagation = m.propagation.propagation();
        let (fd, mount_id) = match src.tree {
            StagedTree::Plain(tree) | StagedTree::Idmapped(tree) => {
                // Attach inside the container's already-`rprivate` mount
                // namespace first, then apply recursive propagation (Linux >=
                // 6.16 rejects propagation changes on detached fds with
                // `EINVAL`); `ro`/`nodev`/`nosuid` are applied per mount by
                // `harden_volume_tree`.
                tree.attach(&target, propagation)?
            }
        };
        // F-265: `nodev,nosuid` (and the forced kernel pseudo-fs `ro`) now,
        // the requested `ro` only once every bind is attached: a volume
        // nested inside this one needs its mount point created first.
        let mode = VolumeMode {
            read_only: false,
            non_recursive_read_only: false,
            harden_kernel_fs,
            devices: m.devices,
            devcg,
        };
        let tree_ids = harden_volume_tree(fd.as_fd(), mount_id, mi, mode, None)?;
        verify_volume_flags(&fd, false, m.devices)?;
        verify_bind_propagation(m, src.source, mount_id, mi)?;
        applied.push(AppliedMount {
            index: i,
            fd,
            mount_id,
            read_only: m.read_only,
            non_recursive_read_only: m.non_recursive_read_only,
            devices: m.devices,
            covers_cgroup_view,
            tree_ids,
        });
    }
    // F-265 (runc `finalizeRootfs` ordering): read-only last. Every mount
    // point, including those of volumes nested inside a read-only volume
    // (K3s CoreDNS `/etc/coredns/custom` inside `/etc/coredns`), now exists;
    // each read-only volume's own mounts (`tree_ids`: its root and the
    // submounts its recursive clone carried, never a later bind attached
    // beneath it) are remounted `ro` and verified through the pinned fd.
    // Plain and idmapped (`hostUsers: false`) trees alike: neither is cloned
    // read-only any more (F-267 covers the idmapped path). runc parity: a
    // `readOnly` hostPath parent therefore gets the mount points of volumes
    // nested inside it created **on the host**, in its source directory,
    // while it is still writable (before anything in the container runs).
    for a in applied.iter().filter(|a| a.read_only) {
        let mode = VolumeMode {
            read_only: true,
            non_recursive_read_only: a.non_recursive_read_only,
            harden_kernel_fs,
            devices: a.devices,
            devcg,
        };
        harden_volume_tree(a.fd.as_fd(), a.mount_id, mi, mode, Some(&a.tree_ids))?;
        verify_volume_flags(&a.fd, true, a.devices)?;
    }
    for a in &applied {
        let m = mounts.get(a.index).ok_or_else(|| bad("mount index"))?;
        let rel = dest_components(&m.container_path)?.join("/");
        let fd = rk_mount::open_in_root(rootfs, &rel, OFlags::PATH)
            .map_err(rk_err("re-resolve final mount destination"))?;
        if rk_mount::mount_id(&fd).map_err(rk_err("mount id"))? != a.mount_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "mount destination {} does not resolve to its attached mount \
                     (shadowed or redirected by another bind)",
                    m.container_path.display()
                ),
            ));
        }
    }
    Ok(applied)
}

/// Opens the **host** `/proc/thread-self/mountinfo` right after `unshare(NEWNS)`,
/// before any container mount exists (P1-2). Using `thread-self` ensures the
/// calling thread's own mount namespace is read (identical to `self` in
/// single-threaded `init`, and still accurate when a test thread unshares
/// `CLONE_NEWNS` inside a multi-threaded test runner). The seq file is bound
/// to this task and generated at read time, so reading it later (still
/// pre-pivot) lists every mount of the new namespace with full host paths —
/// and no container volume, which only ever lands below the rootfs, can
/// shadow it.
fn open_trusted_mountinfo() -> io::Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    let fd = step(
        "open trusted mountinfo",
        rustix::fs::open(
            "/proc/thread-self/mountinfo",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        ),
    )?;
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let f_type = rustix::fs::fstatfs(&fd)?.f_type as i64;
    if f_type != PROC_SUPER_MAGIC {
        return Err(bad("trusted mountinfo is not on procfs"));
    }
    Ok(fd)
}

/// `true` when one mount of a pod-volume tree must be read-only: either the
/// volume itself was requested `read_only`, or the container is
/// non-privileged (`harden_kernel_fs`, i.e. [`should_harden_volume_kernel_fs`])
/// and the mount's trusted `mountinfo` `fstype` is a kernel pseudo-filesystem
/// ([`is_kernel_pseudo_fstype`]).
///
/// Mirrors containerd/runc's recursive bind behaviour: submounts keep their
/// inherited flags, and non-privileged containers never receive a writable
/// alias of host `procfs`, `sysfs`, `devtmpfs`, or other kernel sysctl/control
/// trees through a writable recursive `hostPath`. Privileged containers
/// (`!harden_kernel_fs`) keep their existing writable behaviour.
#[must_use]
pub fn volume_mount_must_be_readonly(
    read_only: bool,
    harden_kernel_fs: bool,
    fstype: &str,
) -> bool {
    read_only || (harden_kernel_fs && is_kernel_pseudo_fstype(fstype))
}

/// How one attached pod-volume tree is hardened ([`harden_volume_tree`]).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VolumeMode {
    /// The volume was requested read-only (every mount of the tree `ro`, unless
    /// [`Self::non_recursive_read_only`] limits added `MS_RDONLY` to the root).
    pub read_only: bool,
    /// Opt-in non-recursive read-only: only the mount root receives added
    /// `MS_RDONLY`; child mounts keep their inherited `ro`/`rw` mode while
    /// retaining full tree-wide `nosuid`, applicable `nodev`, and kernel
    /// pseudo-fs `ro,noexec` hardening.
    pub non_recursive_read_only: bool,
    /// Non-privileged container ([`should_harden_volume_kernel_fs`]): every
    /// kernel pseudo-fs of the tree is forced `ro,noexec`.
    pub harden_kernel_fs: bool,
    /// [`LaunchMount::devices`] (authorized by [`check_launch_devices`],
    /// hence never together with `harden_kernel_fs` unless [`Self::devcg`]):
    /// `nodev` is **not** added; `nosuid` still is, and an inherited `nodev`
    /// is never cleared.
    pub devices: bool,
    /// F-298(a): the container's default-deny device program is attached
    /// ([`LaunchSpec::devcg_attached`]), so a non-privileged
    /// (`harden_kernel_fs`) bind may honor [`Self::devices`]; kernel
    /// pseudo-filesystems stay forced `ro,noexec`.
    pub devcg: bool,
}

impl VolumeMode {
    /// `nodev` is left off: [`Self::devices`] of a privileged container, or
    /// of a non-privileged one whose device program is attached.
    const fn keeps_devices(self) -> bool {
        self.devices && (!self.harden_kernel_fs || self.devcg)
    }

    /// Effective per-mount mode for one mount in the subtree: non-recursive RO
    /// only requires added `MS_RDONLY` on the root (`is_root`), leaving child
    /// mounts' inherited `ro`/`rw` mode untouched while keeping `harden_kernel_fs`,
    /// `nosuid`, and applicable `nodev` across the entire tree.
    #[must_use]
    pub const fn for_mount(self, is_root: bool) -> Self {
        Self {
            read_only: self.read_only && (!self.non_recursive_read_only || is_root),
            non_recursive_read_only: false,
            ..self
        }
    }
}

/// `MS_REMOUNT | MS_BIND` flags of one mount of a pod-volume tree: the
/// `inherited` per-mount flags plus `nodev,nosuid` (P0) and `ro` when the
/// volume is read-only — never clearing a restriction already in effect.
#[must_use]
pub fn volume_remount_flags(inherited: MountFlags, read_only: bool) -> MountFlags {
    volume_remount_flags_devices(inherited, read_only, false)
}

/// [`volume_remount_flags`] for a bind whose [`LaunchMount::devices`] is
/// `devices`: `nosuid` (and `ro` when requested) always, `nodev` only when
/// `!devices`. Only ever **adds** to `inherited` (an inherited `nodev`,
/// e.g. of a host `/dev/shm` submount, stays).
#[must_use]
pub fn volume_remount_flags_devices(
    inherited: MountFlags,
    read_only: bool,
    devices: bool,
) -> MountFlags {
    let mut f = inherited | MountFlags::BIND | MountFlags::NOSUID;
    if !devices {
        f |= MountFlags::NODEV;
    }
    if read_only {
        f |= MountFlags::RDONLY;
    }
    f
}

/// Like [`volume_remount_flags`], also forcing `ro,noexec` onto any kernel
/// pseudo-filesystem ([`is_kernel_pseudo_fstype`]) when `harden_kernel_fs` is
/// `true` (non-privileged container), while preserving every `inherited`
/// submount flag.
#[must_use]
pub fn volume_remount_flags_for(
    inherited: MountFlags,
    read_only: bool,
    harden_kernel_fs: bool,
    fstype: &str,
) -> MountFlags {
    volume_remount_flags_mode(
        inherited,
        VolumeMode {
            read_only,
            non_recursive_read_only: false,
            harden_kernel_fs,
            devices: false,
            devcg: false,
        },
        fstype,
    )
}

/// [`volume_remount_flags_for`] under a full [`VolumeMode`] (also honoring
/// [`VolumeMode::devices`], [`volume_remount_flags_devices`]).
#[must_use]
pub fn volume_remount_flags_mode(
    inherited: MountFlags,
    mode: VolumeMode,
    fstype: &str,
) -> MountFlags {
    let force_pseudo_ro = mode.harden_kernel_fs && is_kernel_pseudo_fstype(fstype);
    let mut f = volume_remount_flags_devices(
        inherited,
        mode.read_only || force_pseudo_ro,
        mode.keeps_devices(),
    );
    if force_pseudo_ro {
        f |= MountFlags::NOEXEC;
    }
    f
}

/// `true` when a `mountinfo` entry already carries every flag
/// [`volume_remount_flags`] requires.
#[must_use]
pub fn volume_mount_hardened(t: &RoTarget, read_only: bool) -> bool {
    volume_mount_hardened_devices(t, read_only, false)
}

/// `true` when a `mountinfo` entry already carries every flag
/// [`volume_remount_flags_devices`] requires (`nodev` only when
/// `!devices`).
#[must_use]
pub fn volume_mount_hardened_devices(t: &RoTarget, read_only: bool, devices: bool) -> bool {
    t.flags.contains(MountFlags::NOSUID)
        && (devices || t.flags.contains(MountFlags::NODEV))
        && (!read_only || t.ro)
}

/// Like [`volume_mount_hardened`], also requiring `ro,noexec` on any kernel
/// pseudo-filesystem ([`is_kernel_pseudo_fstype`]) when `harden_kernel_fs`
/// is `true` (non-privileged container).
#[must_use]
pub fn volume_mount_hardened_for(t: &RoTarget, read_only: bool, harden_kernel_fs: bool) -> bool {
    volume_mount_hardened_for_devices(t, read_only, harden_kernel_fs, false)
}

/// [`volume_mount_hardened_for`] for a bind whose [`LaunchMount::devices`]
/// is `devices` (ignored, i.e. `nodev` required, whenever
/// `harden_kernel_fs`).
#[must_use]
pub fn volume_mount_hardened_for_devices(
    t: &RoTarget,
    read_only: bool,
    harden_kernel_fs: bool,
    devices: bool,
) -> bool {
    volume_mount_hardened_mode(
        t,
        VolumeMode {
            read_only,
            non_recursive_read_only: false,
            harden_kernel_fs,
            devices,
            devcg: false,
        },
    )
}

/// [`volume_mount_hardened_for_devices`] under a full [`VolumeMode`]
/// ([`VolumeMode::devcg`] lets a non-privileged device bind skip `nodev`).
fn volume_mount_hardened_mode(t: &RoTarget, mode: VolumeMode) -> bool {
    let force_pseudo_ro = mode.harden_kernel_fs && is_kernel_pseudo_fstype(&t.fstype);
    volume_mount_hardened_devices(t, mode.read_only || force_pseudo_ro, mode.keeps_devices())
        && (!force_pseudo_ro || t.flags.contains(MountFlags::NOEXEC))
}

/// P0 for a recursively attached pod-volume tree (`root`, mount id
/// `root_id`): from the trusted host-path `mountinfo`, its root and **every**
/// nested submount (e.g. the separately mounted `/var/log`, `/dev`, `/proc`,
/// or `/sys` of a staged `hostPath: /`) is reached from `/` with
/// `RESOLVE_NO_SYMLINKS`, checked to be exactly the listed mount (mount id),
/// classified by the same trusted `mountinfo` `fstype`
/// ([`is_kernel_pseudo_fstype`]) that the pre- and post-pivot verifiers use,
/// and `MS_REMOUNT | MS_BIND`ed with [`volume_remount_flags_for`] (keeping all
/// inherited submount flags and forcing `ro,noexec` on every kernel pseudo-fs
/// in non-privileged containers); a second trusted read then requires them on
/// every visible mount. A submount that no longer resolves (stacked under
/// another mount, or its mount point gone) is invisible to the container and
/// skipped. Returns the ids of every mount of the tree.
///
/// With [`VolumeMode::devices`] (an authorized privileged `hostPath` such as
/// `/dev`, [`check_launch_devices`]) `nodev` is not added — `nosuid` (and
/// `ro`) still are on every mount of the tree; `devices` together with
/// `harden_kernel_fs` (a non-privileged container) is refused outright
/// unless [`VolumeMode::devcg`] (its device program is attached, F-298(a)).
///
/// `only` restricts the pass to those mount ids (the read-only-last pass of
/// [`apply_bind_mounts`], F-265: binds attached beneath the volume later are
/// not part of it and keep their own mode).
fn harden_volume_tree(
    root: BorrowedFd<'_>,
    root_id: u64,
    mi: &OwnedFd,
    mode: VolumeMode,
    only: Option<&[u64]>,
) -> io::Result<Vec<u64>> {
    use rk_mount::Errno;
    use rustix::fs::{Mode, OFlags, StatVfsMountFlags};
    let VolumeMode {
        read_only,
        non_recursive_read_only,
        harden_kernel_fs,
        devices,
        devcg,
    } = mode;
    if non_recursive_read_only && !read_only {
        return Err(bad("non-recursive read-only requires read_only"));
    }
    if devices && harden_kernel_fs && !devcg {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "device access (a volume without nodev) requested for a non-privileged container",
        ));
    }
    let canon = fd_link(root)?;
    let slash = rustix::fs::open("/", PIN_DIR, Mode::empty())?;
    let gone = |e: &rk_mount::Error| matches!(e.errno(), Some(Errno::NOENT | Errno::NOTDIR));
    let mut covered = Vec::new();
    let mut ids = Vec::new();
    let mut forced_ro_ids = Vec::new();
    let mut inherited_ro_ids = Vec::new();
    let info = step("read trusted mountinfo", read_trusted_mountinfo(mi))?;
    let mut tree = mounts_under(&info, &canon);
    if let Some(only) = only {
        tree.retain(|t| only.contains(&t.id));
    }
    if !tree.iter().any(|t| t.id == root_id) {
        return Err(bad(
            "attached pod volume is missing from the trusted mountinfo",
        ));
    }
    for t in tree {
        ids.push(t.id);
        let rel = path_str(&t.abs, "volume mount point")?.trim_start_matches('/');
        let fd = match rk_mount::open_beneath_no_symlinks(&slash, rel, OFlags::PATH) {
            Ok(fd) => fd,
            Err(e) if t.id != root_id && gone(&e) => {
                covered.push(t.id);
                continue;
            }
            Err(e) => return Err(rk_err("open volume mount (RESOLVE_NO_SYMLINKS)")(e)),
        };
        if rk_mount::mount_id(&fd).map_err(rk_err("mount id"))? != t.id {
            // Stacked under another mount at the same point: invisible to
            // the container.
            covered.push(t.id);
            continue;
        }
        let is_forced_ro = harden_kernel_fs && is_kernel_pseudo_fstype(&t.fstype);
        if is_forced_ro {
            forced_ro_ids.push(t.id);
        }
        let inherited = rk_mount::inherited_mount_flags(&fd).map_err(rk_err("fstatvfs"))?;
        if inherited.contains(MountFlags::RDONLY) {
            inherited_ro_ids.push(t.id);
        }
        let mount_mode = mode.for_mount(t.id == root_id);
        let flags = volume_remount_flags_mode(inherited, mount_mode, &t.fstype);
        step(
            "remount pod volume nodev,nosuid",
            rustix::mount::mount_remount(proc_fd_path(fd.as_fd()), flags, ""),
        )?;
        if is_forced_ro {
            let eff = step(
                "fstatvfs hardened kernel pseudo-fs",
                rustix::fs::fstatvfs(&fd),
            )?
            .f_flag;
            if !eff.contains(StatVfsMountFlags::RDONLY) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "pod volume kernel pseudo-fs mount {} is not ST_RDONLY",
                        t.abs.display()
                    ),
                ));
            }
        }
    }
    let info = step("re-read trusted mountinfo", read_trusted_mountinfo(mi))?;
    for t in mounts_under(&info, &canon) {
        if !ids.contains(&t.id) || covered.contains(&t.id) {
            continue;
        }
        let mount_mode = mode.for_mount(t.id == root_id);
        let must_ro = mount_mode.read_only
            || forced_ro_ids.contains(&t.id)
            || inherited_ro_ids.contains(&t.id);
        let want = VolumeMode {
            read_only: must_ro,
            ..mount_mode
        };
        if !volume_mount_hardened_mode(&t, want) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "pod volume mount {} ({}) is not {}nosuid{}",
                    t.abs.display(),
                    t.fstype,
                    if want.keeps_devices() { "" } else { "nodev," },
                    if must_ro || (harden_kernel_fs && is_kernel_pseudo_fstype(&t.fstype)) {
                        ",ro"
                    } else {
                        ""
                    }
                ),
            ));
        }
    }
    Ok(ids)
}

fn read_trusted_mountinfo(fd: &OwnedFd) -> io::Result<String> {
    use std::io::Seek;
    let mut f = std::fs::File::from(fd.try_clone()?);
    f.seek(io::SeekFrom::Start(0))?;
    let mut s = String::new();
    f.read_to_string(&mut s)?;
    Ok(s)
}

fn proc_fd_path(fd: BorrowedFd<'_>) -> String {
    format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&fd))
}

/// `readOnlyRootFilesystem`, applied **pre-`pivot_root`** from the trusted
/// mountinfo fd (P1-2): every mount at or below the rootfs (except the
/// `/proc` and `/dev` trees and the user binds, which carry their own
/// requested mode) is opened from `/` with `RESOLVE_NO_SYMLINKS`, checked to
/// be exactly that mount (mount id) and `MS_REMOUNT | MS_BIND | MS_RDONLY`ed
/// through its fd; a second trusted read then requires every one of them to
/// be `ro`.
fn make_rootfs_readonly(
    rootfd: BorrowedFd<'_>,
    mi: &OwnedFd,
    applied: &[AppliedMount],
) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    let canon = fd_link(rootfd)?;
    let slash = rustix::fs::open("/", PIN_DIR, Mode::empty())?;
    let user: Vec<u64> = applied
        .iter()
        .flat_map(|a| a.tree_ids.iter().copied())
        .collect();
    let mut covered = Vec::new();
    let info = step("read trusted mountinfo", read_trusted_mountinfo(mi))?;
    for t in readonly_targets_under(&info, &canon) {
        if user.contains(&t.id) {
            continue;
        }
        let rel = path_str(&t.abs, "read-only mount point")?.trim_start_matches('/');
        let fd = rk_mount::open_beneath_no_symlinks(&slash, rel, OFlags::PATH)
            .map_err(rk_err("open read-only target (RESOLVE_NO_SYMLINKS)"))?;
        if rk_mount::mount_id(&fd).map_err(rk_err("mount id"))? != t.id {
            // Stacked under another mount at the same point (listed on its
            // own): invisible to the container.
            covered.push(t.id);
            continue;
        }
        // R4 P1-2: the remount flags come from the pinned fd's live
        // per-mount flags (keeping `MS_NOSYMFOLLOW`), not the mountinfo text.
        let flags = readonly_remount_flags(
            rk_mount::inherited_mount_flags(&fd).map_err(rk_err("fstatvfs"))?,
        );
        step(
            "remount read-only",
            rustix::mount::mount_remount(proc_fd_path(fd.as_fd()), flags, ""),
        )?;
    }
    let info = step("re-read trusted mountinfo", read_trusted_mountinfo(mi))?;
    for t in readonly_targets_under(&info, &canon) {
        if !t.ro && !user.contains(&t.id) && !covered.contains(&t.id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "readOnlyRootFilesystem: {} is still writable",
                    t.inner.display()
                ),
            ));
        }
    }
    Ok(())
}

/// `MS_REMOUNT | MS_BIND` flags for `readOnlyRootFilesystem`: the mount's
/// `inherited` per-mount flags ([`rk_mount::inherited_mount_flags`] of the
/// pinned fd) plus `MS_RDONLY`, never clearing a restriction such as
/// `MS_NOSYMFOLLOW` (R4 P1-2).
#[must_use]
pub fn readonly_remount_flags(inherited: MountFlags) -> MountFlags {
    inherited | MountFlags::BIND | MountFlags::RDONLY
}

/// `MS_REMOUNT | MS_BIND` flags adding `MS_NODEV` to the `inherited`
/// per-mount flags (P0-2), never clearing a restriction such as
/// `MS_NOSYMFOLLOW` (R4 P1-2).
#[must_use]
pub fn nodev_remount_flags(inherited: MountFlags) -> MountFlags {
    inherited | MountFlags::BIND | MountFlags::NODEV
}

/// `ST_RDONLY` check of the container's actual root mount.
///
/// # Errors
/// `/` is writable.
pub fn check_root_readonly(f: rustix::fs::StatVfsMountFlags) -> io::Result<()> {
    if f.contains(rustix::fs::StatVfsMountFlags::RDONLY) {
        Ok(())
    } else {
        Err(bad(
            "readOnlyRootFilesystem requested but the root mount / is not ST_RDONLY",
        ))
    }
}

/// `ST_NODEV` check of the container's actual root mount (P0-2).
///
/// # Errors
/// `/` permits device nodes.
pub fn check_root_nodev(f: rustix::fs::StatVfsMountFlags) -> io::Result<()> {
    if f.contains(rustix::fs::StatVfsMountFlags::NODEV) {
        Ok(())
    } else {
        Err(bad(
            "container root mount / is not ST_NODEV (a writable image root would \
             let CAP_MKNOD reach host devices)",
        ))
    }
}

/// Every capability up to `CAP_CHECKPOINT_RESTORE` (40): the full set
/// `rustkube-kubelet-rt` grants a `privileged: true` container (its
/// `CAP_ALL`). Note that `/proc` and volume kernel-fs hardening keys strictly
/// on the explicit `privileged` bit ([`should_harden_proc`],
/// [`should_harden_volume_kernel_fs`]), never on the capability mask.
pub const PRIVILEGED_CAPS: u64 = (1 << 41) - 1;

/// `true` when canonical `/proc` and `/sys` default read-only and masked paths
/// ([`DEFAULT_PROC_READONLY_PATHS`], [`DEFAULT_PROC_MASKED_PATHS`],
/// [`DEFAULT_SYS_MASKED_PATHS`]) must be applied: every non-privileged
/// container (`!privileged`), unless `procMount: Unmasked`
/// (`unmasked_proc_mount`, gated by Pod Security Admission) is requested.
///
/// Keyed strictly on the explicit `privileged` bit — **never** on the
/// capability bitmask — so `privileged: false` with `capabilities.add: [ALL]`
/// still receives full `/proc` and `/sys` hardening (matching upstream
/// Kubernetes `pkg/kubelet/kuberuntime/security_context.go` and containerd
/// `pkg/cri/server/container_create_linux.go`). Under `RuntimeDefault` seccomp
/// (`sys::build_runtime_default_seccomp_bpf`), both legacy `mount`/`umount2`
/// and the new mount API (`mount_setattr`/`open_tree`/`move_mount`) return
/// `EPERM` even when `CAP_SYS_ADMIN` is present; under `Unconfined` seccomp
/// with `CAP_SYS_ADMIN` in the initial userns, Linux permits `CAP_SYS_ADMIN`
/// to remount (matching upstream runc/containerd, where `RuntimeDefault`
/// seccomp or `hostUsers: false` `MNT_LOCK_READONLY` prevents remount).
#[must_use]
pub const fn should_harden_proc(privileged: bool, unmasked_proc_mount: bool) -> bool {
    !privileged && !unmasked_proc_mount
}

/// `true` when non-data/kernel-backed volume mounts (including recursive
/// `hostPath` submounts such as `proc`, `sysfs`, `resctrl`, etc.) must be
/// hardened `ro,nodev,nosuid,noexec`: every non-privileged container
/// (`!privileged`), regardless of its capability bitmask or `procMount`.
#[must_use]
pub const fn should_harden_volume_kernel_fs(privileged: bool) -> bool {
    !privileged
}

/// Upstream default read-only `/proc` paths (`k8s.io/kubernetes@v1.37.3`
/// `pkg/securitycontext/util.go:221-227` plus containerd's `/proc/asound`).
/// `sys` is mandatory on every Linux kernel; the others are hardened when
/// present (skipping only `ENOENT`).
pub const DEFAULT_PROC_READONLY_PATHS: [&str; 6] =
    ["asound", "bus", "fs", "irq", "sys", "sysrq-trigger"];

/// Upstream default masked `/proc` paths (`k8s.io/kubernetes@v1.37.3`
/// `pkg/securitycontext/util.go:196-210`): directories are covered with an
/// empty read-only `tmpfs`, regular files with a read-only bind of `/dev/null`
/// (skipping only `ENOENT`).
pub const DEFAULT_PROC_MASKED_PATHS: [&str; 10] = [
    "acpi",
    "asound",
    "interrupts",
    "kcore",
    "keys",
    "latency_stats",
    "timer_list",
    "timer_stats",
    "sched_debug",
    "scsi",
];

/// Upstream default masked `/sys` paths (`k8s.io/kubernetes@v1.37.3`
/// `pkg/securitycontext/util.go:208-217`), plus per-CPU
/// `devices/system/cpu/cpuN/thermal_throttle` when present.
pub const DEFAULT_SYS_MASKED_PATHS: [&str; 2] = ["firmware", "devices/virtual/powercap"];

/// `ST_RDONLY` check of a hardened `/proc` path.
///
/// # Errors
/// The mount is still writable.
pub fn check_proc_sys_readonly(f: rustix::fs::StatVfsMountFlags) -> io::Result<()> {
    if f.contains(rustix::fs::StatVfsMountFlags::RDONLY) {
        Ok(())
    } else {
        Err(bad(
            "container /proc readonly path is not ST_RDONLY (a non-privileged payload could \
             mutate host kernel or network sysctls)",
        ))
    }
}

/// Bind-mounts one relative path `rel` beneath `proc` onto itself with
/// `MOUNT_ATTR_RDONLY` (purely fd-based: `open_tree` + `mount_setattr` +
/// `move_mount`, works for both directories and files like `sysrq-trigger`).
fn make_proc_subpath_readonly(proc: BorrowedFd<'_>, rel: &str, mandatory: bool) -> io::Result<()> {
    use rk_mount::Errno;
    use rustix::fs::OFlags;
    use rustix::mount::{MoveMountFlags, OpenTreeFlags};
    let flags = OFlags::PATH | OFlags::CLOEXEC;
    let target = match rk_mount::open_beneath_no_symlinks(proc, rel, flags) {
        Ok(fd) => fd,
        Err(e) if !mandatory && matches!(e.errno(), Some(Errno::NOENT | Errno::NOTDIR)) => {
            return Ok(());
        }
        Err(e) => return Err(rk_err("open /proc readonly target")(e)),
    };
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let f_type = rustix::fs::fstatfs(&target)?.f_type as i64;
    if f_type != PROC_SUPER_MAGIC {
        return Err(bad(&format!("/proc/{rel} is not PROC_SUPER_MAGIC")));
    }
    let old_id = rk_mount::mount_id(&target).map_err(rk_err("mount id"))?;
    let tree = step(
        "clone /proc readonly path",
        rustix::mount::open_tree(
            target.as_fd(),
            "",
            OpenTreeFlags::AT_EMPTY_PATH
                | OpenTreeFlags::OPEN_TREE_CLONE
                | OpenTreeFlags::OPEN_TREE_CLOEXEC,
        ),
    )?;
    step(
        "remount /proc path read-only",
        sys::mount_setattr_attrs(tree.as_fd(), sys::MOUNT_ATTR_RDONLY, 0, false),
    )?;
    step(
        "bind /proc readonly path",
        rustix::mount::move_mount(
            tree.as_fd(),
            "",
            target.as_fd(),
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        ),
    )?;
    drop((tree, target));
    let after = rk_mount::open_beneath_no_symlinks(proc, rel, flags)
        .map_err(rk_err("re-open /proc readonly path"))?;
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let after_type = rustix::fs::fstatfs(&after)?.f_type as i64;
    if after_type != PROC_SUPER_MAGIC {
        return Err(bad(&format!(
            "/proc/{rel} after bind is not PROC_SUPER_MAGIC"
        )));
    }
    if rk_mount::mount_id(&after).map_err(rk_err("mount id"))? == old_id {
        return Err(bad(&format!("/proc/{rel} bind mount did not take effect")));
    }
    check_proc_sys_readonly(rustix::fs::fstatvfs(&after)?.f_flag)
}

/// Masks one relative path `rel` beneath `parent`: directories get an empty
/// read-only `tmpfs` (`fsopen`/`fsmount`/`move_mount`, purely fd-based), files
/// get a read-only bind of `dev_null` (`open_tree`/`mount_setattr`/`move_mount`).
/// Missing paths (`ENOENT`/`ENOTDIR`) are skipped.
fn mask_path_beneath(
    parent: BorrowedFd<'_>,
    rel: &str,
    dev_null: BorrowedFd<'_>,
) -> io::Result<()> {
    use rk_mount::Errno;
    use rustix::fs::{FileType, OFlags};
    use rustix::mount::{FsMountFlags, FsOpenFlags, MountAttrFlags, MoveMountFlags, OpenTreeFlags};
    let flags = OFlags::PATH | OFlags::CLOEXEC;
    let target = match rk_mount::open_beneath_no_symlinks(parent, rel, flags) {
        Ok(fd) => fd,
        Err(e) if matches!(e.errno(), Some(Errno::NOENT | Errno::NOTDIR)) => return Ok(()),
        Err(e) => return Err(rk_err("open masked path target")(e)),
    };
    let old_id = rk_mount::mount_id(&target).map_err(rk_err("mount id"))?;
    let st = rustix::fs::fstat(&target)?;
    let is_dir = FileType::from_raw_mode(st.st_mode) == FileType::Directory;
    let tree = if is_dir {
        let fs = step(
            "fsopen masked tmpfs",
            rustix::mount::fsopen("tmpfs", FsOpenFlags::FSOPEN_CLOEXEC),
        )?;
        let _ignored = rustix::mount::fsconfig_set_string(&fs, "mode", "0555");
        step(
            "fsconfig create masked tmpfs",
            rustix::mount::fsconfig_create(&fs),
        )?;
        step(
            "fsmount masked tmpfs",
            rustix::mount::fsmount(
                &fs,
                FsMountFlags::FSMOUNT_CLOEXEC,
                MountAttrFlags::MOUNT_ATTR_RDONLY
                    | MountAttrFlags::MOUNT_ATTR_NOSUID
                    | MountAttrFlags::MOUNT_ATTR_NODEV
                    | MountAttrFlags::MOUNT_ATTR_NOEXEC,
            ),
        )?
    } else {
        let clone = step(
            "clone /dev/null for mask",
            rustix::mount::open_tree(
                dev_null,
                "",
                OpenTreeFlags::AT_EMPTY_PATH
                    | OpenTreeFlags::OPEN_TREE_CLONE
                    | OpenTreeFlags::OPEN_TREE_CLOEXEC,
            ),
        )?;
        step(
            "make /dev/null mask read-only",
            sys::mount_setattr_attrs(clone.as_fd(), sys::MOUNT_ATTR_RDONLY, 0, false),
        )?;
        clone
    };
    step(
        "attach masked path",
        rustix::mount::move_mount(
            tree.as_fd(),
            "",
            target.as_fd(),
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        ),
    )?;
    drop((tree, target));
    let after = rk_mount::open_beneath_no_symlinks(parent, rel, flags)
        .map_err(rk_err("re-open masked path"))?;
    if rk_mount::mount_id(&after).map_err(rk_err("mount id"))? == old_id {
        return Err(bad(&format!("mask mount on {rel} did not take effect")));
    }
    check_proc_sys_readonly(rustix::fs::fstatvfs(&after)?.f_flag)
}

/// Applies upstream Kubernetes + containerd default `/proc` hardening to
/// `proc`: read-only bind mounts on [`DEFAULT_PROC_READONLY_PATHS`] (`bus`,
/// `fs`, `irq`, `sys`, `sysrq-trigger`; `asound` is covered by the empty
/// read-only mask below) and masks on [`DEFAULT_PROC_MASKED_PATHS`] (`acpi`,
/// `asound`, `interrupts`, `kcore`, `keys`, `latency_stats`, `timer_list`,
/// `timer_stats`, `sched_debug`, `scsi`). Purely fd-based so it works in both
/// rootfs and no-rootfs `pid_target` modes.
///
/// # Errors
/// Any open/mount step or missing/writable `/proc/sys`.
pub fn make_proc_sys_readonly(proc: BorrowedFd<'_>) -> io::Result<()> {
    harden_proc_and_sys_mounts(proc, None)
}

/// Applies upstream default read-only and masked paths to canonical `proc`
/// (and, when mounted, canonical `sys`, including per-CPU `thermal_throttle`).
///
/// # Errors
/// Any open/mount step or verification failure.
pub fn harden_proc_and_sys_mounts(
    proc: BorrowedFd<'_>,
    sys: Option<BorrowedFd<'_>>,
) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    for rel in DEFAULT_PROC_READONLY_PATHS {
        // `asound` is also in `DEFAULT_PROC_MASKED_PATHS` (upstream k8s masks
        // it with an empty ro tmpfs, which satisfies both masked and ST_RDONLY).
        if rel == "asound" {
            continue;
        }
        make_proc_subpath_readonly(proc, rel, rel == "sys")?;
    }
    let dev_null = step(
        "open /dev/null for masked paths",
        rustix::fs::open("/dev/null", OFlags::PATH | OFlags::CLOEXEC, Mode::empty()),
    )?;
    for rel in DEFAULT_PROC_MASKED_PATHS {
        mask_path_beneath(proc, rel, dev_null.as_fd())?;
    }
    if let Some(sys_fd) = sys {
        for rel in DEFAULT_SYS_MASKED_PATHS {
            mask_path_beneath(sys_fd, rel, dev_null.as_fd())?;
        }
        // Per-CPU `/sys/devices/system/cpu/cpuN/thermal_throttle`
        // (`pkg/securitycontext/util.go:212-217`).
        if let Ok(cpu_dir) = rk_mount::open_beneath_no_symlinks(
            sys_fd,
            "devices/system/cpu",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        ) {
            if let Ok(mut dir) = rustix::fs::Dir::read_from(&cpu_dir) {
                while let Some(Ok(entry)) = dir.next() {
                    if let Ok(name) = entry.file_name().to_str() {
                        if name
                            .strip_prefix("cpu")
                            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                        {
                            let rel = format!("devices/system/cpu/{name}/thermal_throttle");
                            mask_path_beneath(sys_fd, &rel, dev_null.as_fd())?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// `statfs(2)` + mount-id check of the container's `/proc` (P1-1).
///
/// # Errors
/// `f_type` is not procfs, or the mount is not the one the launcher mounted.
pub fn check_container_proc(f_type: i64, mount_id: u64, want_id: Option<u64>) -> io::Result<()> {
    if f_type != PROC_SUPER_MAGIC {
        return Err(bad("container /proc is not PROC_SUPER_MAGIC"));
    }
    if want_id.is_some_and(|w| w != mount_id) {
        return Err(bad(
            "container /proc is not the procfs the launcher mounted",
        ));
    }
    Ok(())
}

/// P0-2: every mount of the container rootfs (the recursive self-bind and
/// each submount it copied) is `MS_REMOUNT | MS_BIND`ed with `MS_NODEV`
/// added to its **inherited** flags (never widened), on **every** launch —
/// including a reused overlay that was mounted without `nodev`. A
/// non-privileged container keeps containerd's default `CAP_MKNOD`; on a
/// `nodev` root a node it creates can never be opened. Submounts are
/// reached from `/` with `RESOLVE_NO_SYMLINKS` and must be exactly the
/// listed mount (mount id); a second trusted `mountinfo` read then requires
/// `nodev` on every visible one and `fstatvfs` `ST_NODEV` on the pinned
/// rootfs fd.
fn harden_rootfs_nodev(rootfd: &OwnedFd, mi: &OwnedFd) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    let canon = fd_link(rootfd.as_fd())?;
    let slash = rustix::fs::open("/", PIN_DIR, Mode::empty())?;
    let root_id = rk_mount::mount_id(rootfd).map_err(rk_err("mount id"))?;
    let mut covered = Vec::new();
    let info = step("read trusted mountinfo", read_trusted_mountinfo(mi))?;
    for t in mounts_under(&info, &canon) {
        let fd = if t.id == root_id {
            rootfd.try_clone()?
        } else {
            let rel = path_str(&t.abs, "rootfs mount point")?.trim_start_matches('/');
            let fd = rk_mount::open_beneath_no_symlinks(&slash, rel, OFlags::PATH)
                .map_err(rk_err("open rootfs mount (RESOLVE_NO_SYMLINKS)"))?;
            if rk_mount::mount_id(&fd).map_err(rk_err("mount id"))? != t.id {
                // Stacked under another mount at the same point: invisible
                // to the container.
                covered.push(t.id);
                continue;
            }
            fd
        };
        let flags =
            nodev_remount_flags(rk_mount::inherited_mount_flags(&fd).map_err(rk_err("fstatvfs"))?);
        step(
            "remount rootfs nodev",
            rustix::mount::mount_remount(proc_fd_path(fd.as_fd()), flags, ""),
        )?;
    }
    let info = step("re-read trusted mountinfo", read_trusted_mountinfo(mi))?;
    for t in mounts_under(&info, &canon) {
        if !t.flags.contains(MountFlags::NODEV) && !covered.contains(&t.id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("container rootfs mount {} is not nodev", t.inner.display()),
            ));
        }
    }
    check_root_nodev(rustix::fs::fstatvfs(rootfd)?.f_flag)
}

/// What the pre-pivot rootfs setup leaves for the post-pivot checks.
struct RootfsSetup {
    applied: Vec<AppliedMount>,
    proc_mount_id: u64,
    /// The container's `/sys/fs/cgroup` `cgroup2` mount (cgroup namespace only).
    cgroup_mount_id: Option<u64>,
}

/// Tightens a pre-cloned private detached `proc` mount to
/// `nosuid,nodev,noexec` **while still detached** and attaches it onto
/// `target`. Both steps are fd-based (`mount_setattr` / `move_mount` with
/// empty paths): once the target's procfs is attached at the caller's `/proc`
/// (no-rootfs case) the host-PID-namespace caller has no `/proc/self`, so a
/// `/proc/self/fd/N` remount would fail with `ENOENT`.
fn attach_proc_mount(proc_tree: &OwnedFd, target: BorrowedFd<'_>) -> io::Result<()> {
    use rustix::mount::MoveMountFlags;
    step(
        "harden cloned /proc flags",
        sys::mount_setattr_attrs(
            proc_tree.as_fd(),
            sys::MOUNT_ATTR_NOSUID | sys::MOUNT_ATTR_NODEV | sys::MOUNT_ATTR_NOEXEC,
            0,
            false,
        ),
    )?;
    step(
        "move_mount cloned /proc",
        rustix::mount::move_mount(
            proc_tree.as_fd(),
            "",
            target,
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        ),
    )?;
    Ok(())
}

fn setup_rootfs(
    spec: &LaunchSpec,
    root: &Path,
    (staged, device_trees): (&mut [Option<StagedMount>], Vec<OwnedFd>),
    idmapped_rootfs: Option<OwnedFd>,
    mountinfo: &OwnedFd,
    proc_tree: Option<OwnedFd>,
) -> io::Result<RootfsSetup> {
    use rustix::fs::Mode;
    use rustix::mount::MoveMountFlags;
    if let Some(tree) = idmapped_rootfs {
        let dst = step(
            "open idmapped rootfs target",
            rustix::fs::open(root, PIN_DIR, Mode::empty()),
        )?;
        step(
            "attach idmapped rootfs",
            rustix::mount::move_mount(
                tree.as_fd(),
                "",
                dst.as_fd(),
                "",
                MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
            ),
        )?;
        step(
            "make idmapped rootfs private",
            rustix::mount::mount_change(
                proc_fd_path(tree.as_fd()),
                MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
            ),
        )?;
    } else {
        step(
            "bind rootfs",
            rustix::mount::mount_bind_recursive(root, root),
        )?;
    }
    // P1-1: every later rootfs operation is relative to this pinned fd of
    // the self-bind / idmapped rootfs (the host-chosen `root` path is walked once).
    let rootfd = step(
        "open rootfs",
        rustix::fs::open(root, PIN_DIR, Mode::empty()),
    )?;
    harden_rootfs_nodev(&rootfd, mountinfo)?;
    let proc_target = step(
        "pin /proc",
        pin_rootfs_dir_for(rootfd.as_fd(), "proc", spec.userns),
    )?;
    if let Some(proc_tree) = proc_tree {
        attach_proc_mount(&proc_tree, proc_target.as_fd())?;
    } else {
        step(
            "mount /proc",
            mount_on(
                &proc_target,
                "proc",
                "proc",
                MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
                None,
            ),
        )?;
    }
    let (proc_fd, proc_mount_id) = step(
        "verify /proc",
        reopen_mounted(rootfd.as_fd(), "proc", PROC_SUPER_MAGIC),
    )?;
    setup_dev(rootfd.as_fd(), spec.userns, spec.host_ipc, spec.privileged)?;
    let writable = kernel_view_writable(spec.privileged, spec.userns.is_some());
    let cgroup_mount_id = setup_sys(rootfd.as_fd(), spec.userns, spec.cgroup.is_some(), writable)?;
    let sys_fd = reopen_mounted(rootfd.as_fd(), "sys", SYSFS_MAGIC)
        .ok()
        .map(|(fd, _)| fd);
    if should_harden_proc(spec.privileged, spec.unmasked_proc_mount) {
        harden_proc_and_sys_mounts(proc_fd.as_fd(), sys_fd.as_ref().map(OwnedFd::as_fd))?;
    }
    drop((sys_fd, proc_fd));
    let harden_kernel_fs = should_harden_volume_kernel_fs(spec.privileged);
    let applied = apply_bind_mounts(
        rootfd.as_fd(),
        &spec.mounts,
        staged,
        spec.userns,
        mountinfo,
        harden_kernel_fs,
        spec.devcg_attached,
    )?;
    bind_allocated_devices(rootfd.as_fd(), &spec.devices, device_trees)?;
    if spec.readonly_rootfs {
        make_rootfs_readonly(rootfd.as_fd(), mountinfo, &applied)?;
    }
    if harden_kernel_fs {
        let canon = fd_link(rootfd.as_fd())?;
        let pre_mi = step("read trusted mountinfo", read_trusted_mountinfo(mountinfo))?;
        verify_kernel_fs_mounts_under(rootfd.as_fd(), &canon, &pre_mi, proc_mount_id)?;
    }
    step("chdir rootfs", rustix::process::fchdir(&rootfd))?;
    step("pivot_root", rustix::process::pivot_root(".", "."))?;
    step(
        "umount old root",
        rustix::mount::unmount(".", UnmountFlags::DETACH),
    )?;
    step("chdir /", rustix::process::chdir("/"))?;
    Ok(RootfsSetup {
        // A view that a privileged container's own volume replaced is not
        // re-verified after the pivot.
        cgroup_mount_id: cgroup_mount_id.filter(|_| !applied.iter().any(|a| a.covers_cgroup_view)),
        applied,
        proc_mount_id,
    })
}

/// Verifies that an overlayfs rootfs prepared for a user-namespaced pod
/// (`hostUsers: false`) reflects `expected.host_start` on its root inode
/// `(uid, gid)` and is writable when `readonly_rootfs` is `false`.
///
/// Linux `ovl_fs_type` does not set `FS_ALLOW_IDMAP`; the caller mounts
/// overlayfs over idmapped read-only lower layers and a non-idmapped writable
/// upperdir chowned to `host_start:host_start` (idmapping upperdir/workdir
/// causes `ovl_make_workdir` under host root `creator_cred` to fail with
/// `EOVERFLOW` and silently downgrade the overlay superblock to `SB_RDONLY`).
///
/// # Errors
/// Ownership mismatch against `expected.host_start`, or unexpected `ST_RDONLY`
/// when `readonly_rootfs` is `false`.
pub fn check_userns_overlay_rootfs(
    root: &Path,
    expected: crate::api::UserNsMapping,
    uid: u32,
    gid: u32,
    flags: rustix::fs::StatVfsMountFlags,
    readonly_rootfs: bool,
) -> io::Result<()> {
    if uid != expected.host_start || gid != expected.host_start {
        return Err(bad(&format!(
            "overlayfs rootfs {} is not mapped to userns host_start {}:{} (observed {uid}:{gid})",
            root.display(),
            expected.host_start,
            expected.host_start
        )));
    }
    if !readonly_rootfs && flags.contains(rustix::fs::StatVfsMountFlags::RDONLY) {
        return Err(bad(&format!(
            "overlayfs rootfs {} is unexpectedly read-only (ST_RDONLY) while readonly_rootfs is false \
             (kernel overlayfs may have downgraded to SB_RDONLY during workdir setup)",
            root.display()
        )));
    }
    Ok(())
}

fn mount_host_proc(proc_tree: Option<OwnedFd>) -> io::Result<()> {
    if let Some(proc_tree) = proc_tree {
        let proc_target = step(
            "open /proc target",
            rustix::fs::open("/proc", PIN_DIR, rustix::fs::Mode::empty()),
        )?;
        attach_proc_mount(&proc_tree, proc_target.as_fd())
    } else {
        step(
            "mount /proc",
            rustix::mount::mount(
                "proc",
                "/proc",
                "proc",
                MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
                None,
            ),
        )
    }
}

fn build_mounts(
    spec: &LaunchSpec,
    vroot: Option<&PinnedVolumeRoot>,
    (mount_fds, device_fds): (&mut [Option<OwnedFd>], Vec<OwnedFd>),
    userns_fd: Option<BorrowedFd<'_>>,
    proc_tree: Option<OwnedFd>,
) -> io::Result<()> {
    use rustix::fs::Mode;
    if spec.readonly_rootfs && spec.rootfs.is_none() {
        return Err(bad("readonly_rootfs requires a rootfs"));
    }
    if !spec.mounts.is_empty() && spec.rootfs.is_none() {
        return Err(bad("mounts require a rootfs"));
    }
    // Clone every bind source (and the rootfs when userns idmapping is active)
    // into detached mount trees while still in `vroot`/source's mount
    // namespace: Linux `open_tree(OPEN_TREE_CLONE)` rejects fds belonging to
    // another mount namespace with `EINVAL`, whereas detached trees attach
    // cleanly after `unshare(CLONE_NEWNS)` with zero host mount-table changes.
    // Defense-in-depth: first, the launcher re-authorizes every bind's
    // `mountPropagation` (privileged, writable, no user namespace) and device
    // access itself.
    check_launch_binds(spec)?;
    check_launch_devcg(spec)?;
    let mut staged = prepare_bind_mounts(vroot, &spec.mounts, mount_fds, userns_fd)?;
    let device_trees = clone_device_trees(spec, device_fds)?;
    const OVERLAYFS_SUPER_MAGIC: u64 = 0x794C_7630;
    let idmapped_rootfs = match (&spec.rootfs, spec.userns, userns_fd) {
        (Some(root), Some(m), Some(ufd)) => {
            let src = step(
                "open rootfs for idmap",
                rustix::fs::open(root, PIN_DIR | rustix::fs::OFlags::NOFOLLOW, Mode::empty()),
            )?;
            let sfs = step("fstatfs rootfs", rustix::fs::fstatfs(&src))?;
            if u64::try_from(sfs.f_type).unwrap_or(0) == OVERLAYFS_SUPER_MAGIC {
                let st = step("fstat overlay rootfs", rustix::fs::fstat(&src))?;
                let svfs = step("fstatvfs overlay rootfs", rustix::fs::fstatvfs(&src))?;
                check_userns_overlay_rootfs(
                    root,
                    m,
                    st.st_uid,
                    st.st_gid,
                    svfs.f_flag,
                    spec.readonly_rootfs,
                )?;
                None
            } else {
                let what = format!("idmapped rootfs {}", root.display());
                Some(clone_idmapped_tree(
                    src.as_fd(),
                    ufd,
                    sys::MOUNT_ATTR_NODEV,
                    true,
                    &what,
                )?)
            }
        }
        _ => None,
    };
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
    let setup = match &spec.rootfs {
        Some(root) => {
            // P1-2 / P0-2: captured before any container mount exists (see
            // `open_trusted_mountinfo`); never the container's own `/proc`.
            let mountinfo = open_trusted_mountinfo()?;
            Some(setup_rootfs(
                spec,
                root,
                (&mut staged, device_trees),
                idmapped_rootfs,
                &mountinfo,
                proc_tree,
            )?)
        }
        None => {
            mount_host_proc(proc_tree)?;
            if should_harden_proc(spec.privileged, spec.unmasked_proc_mount) {
                let proc = step(
                    "open /proc",
                    rustix::fs::open("/proc", PIN_DIR, Mode::empty()),
                )?;
                make_proc_sys_readonly(proc.as_fd())?;
            }
            None
        }
    };
    // Post-pivot, right before identity + `execve`: the actual root mount
    // and `/proc`, on their own fds.
    let slash = step("open /", rustix::fs::open("/", PIN_DIR, Mode::empty()))?;
    let proc = rk_mount::open_beneath_no_symlinks(&slash, "proc", PIN_DIR)
        .map_err(rk_err("open container /proc"))?;
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let proc_type = rustix::fs::fstatfs(&proc)?.f_type as i64;
    let proc_id = rk_mount::mount_id(&proc).map_err(rk_err("mount id"))?;
    check_container_proc(proc_type, proc_id, setup.as_ref().map(|s| s.proc_mount_id))?;
    let check_proc = should_harden_proc(spec.privileged, spec.unmasked_proc_mount);
    let check_mounts = should_harden_volume_kernel_fs(spec.privileged)
        && setup.is_some()
        && !spec.joins_existing_pid_ns();
    if check_proc || check_mounts {
        verify_post_pivot_proc_mounts(
            slash.as_fd(),
            proc.as_fd(),
            proc_id,
            check_proc,
            check_mounts,
        )?;
    }
    let Some(setup) = setup else {
        return Ok(());
    };
    let root_flags = rustix::fs::fstatvfs(&slash)?.f_flag;
    check_root_nodev(root_flags)?;
    if spec.readonly_rootfs {
        check_root_readonly(root_flags)?;
    }
    // Re-verify every bind's effective flags on its pinned fd after pivot.
    for a in &setup.applied {
        verify_volume_flags(&a.fd, a.read_only, a.devices)?;
    }
    // Astra R1 #3: `/sys/fs/cgroup` re-verified AFTER the binds, the
    // read-only remounts and `pivot_root`, on the container's own root.
    if let Some(want) = setup.cgroup_mount_id {
        let writable = kernel_view_writable(spec.privileged, spec.userns.is_some());
        verify_cgroup_view(&slash, want, writable)?;
    }
    Ok(())
}

/// [`check_container_cgroup2`] of `sys/fs/cgroup` beneath the container's root.
fn verify_cgroup_view(slash: &OwnedFd, want: u64, writable: bool) -> io::Result<()> {
    let cg = rk_mount::open_beneath_no_symlinks(slash, "sys/fs/cgroup", PIN_DIR)
        .map_err(rk_err("open container /sys/fs/cgroup"))?;
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let cg_type = rustix::fs::fstatfs(&cg)?.f_type as i64;
    let cg_id = rk_mount::mount_id(&cg).map_err(rk_err("mount id"))?;
    let flags = rustix::fs::fstatvfs(&cg)?.f_flag;
    check_container_cgroup2(cg_type, cg_id, want, flags, writable)
}

/// Post-pivot non-privileged check of canonical `/proc` readonly + masked
/// paths (when `check_proc`) plus, for pivoted containers (`check_mountinfo`),
/// **every** non-data / kernel-backed mount in the container's post-pivot
/// `/proc/<pid>/mountinfo`.
fn verify_post_pivot_proc_mounts(
    slash: BorrowedFd<'_>,
    proc: BorrowedFd<'_>,
    proc_id: u64,
    check_proc: bool,
    check_mountinfo: bool,
) -> io::Result<()> {
    use rustix::fs::OFlags;
    if check_proc {
        let flags = OFlags::PATH | OFlags::CLOEXEC;
        for rel in DEFAULT_PROC_READONLY_PATHS {
            match rk_mount::open_beneath_no_symlinks(proc, rel, flags) {
                Ok(fd) => check_proc_sys_readonly(rustix::fs::fstatvfs(&fd)?.f_flag)?,
                Err(_) if rel != "sys" => {}
                Err(e) => return Err(rk_err("open container /proc/sys")(e)),
            }
        }
        if let Ok(sys_net) = rk_mount::open_beneath_no_symlinks(proc, "sys/net", PIN_DIR) {
            check_proc_sys_readonly(rustix::fs::fstatvfs(&sys_net)?.f_flag)?;
        }
        for rel in DEFAULT_PROC_MASKED_PATHS {
            if let Ok(fd) = rk_mount::open_beneath_no_symlinks(proc, rel, flags) {
                if rk_mount::mount_id(&fd).map_err(rk_err("mount id"))? == proc_id {
                    return Err(bad(&format!(
                        "container /proc/{rel} is not masked by an overlay mount"
                    )));
                }
                check_proc_sys_readonly(rustix::fs::fstatvfs(&fd)?.f_flag)?;
            }
        }
    }
    if check_mountinfo {
        // Use `<pid>/mountinfo` rather than `self/mountinfo` so
        // `RESOLVE_NO_SYMLINKS` traverses zero symlinks, and confirm the
        // opened file sits on the verified canonical procfs mount.
        let mi_rel = format!("{}/mountinfo", rustix::process::getpid().as_raw_nonzero());
        let mi_fd =
            rk_mount::open_beneath_no_symlinks(proc, &mi_rel, OFlags::RDONLY | OFlags::CLOEXEC)
                .map_err(rk_err("open container /proc/<pid>/mountinfo"))?;
        #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
        let mi_type = rustix::fs::fstatfs(&mi_fd)?.f_type as i64;
        let mi_id = rk_mount::mount_id(&mi_fd).map_err(rk_err("mount id"))?;
        check_container_proc(mi_type, mi_id, Some(proc_id))?;
        let post_mi = step("read post-pivot mountinfo", read_trusted_mountinfo(&mi_fd))?;
        verify_kernel_fs_mounts_under(slash, Path::new("/"), &post_mi, proc_id)?;
    }
    Ok(())
}

/// Returns every non-data / kernel-backed mount ([`is_kernel_pseudo_fstype`])
/// in a container `mountinfo` (relative to `root_prefix`) that is **not**
/// read-only, excluding only:
/// - the launcher's canonical `/proc` root (`id == canonical_proc_id`,
///   `fstype == "proc"`, `inner == "/proc"`, `fs_root == "/"`), whose
///   read-only and masked subpaths are verified separately; and
/// - the six standard `/dev/{null,zero,full,random,urandom,tty}` character
///   device nodes bind-mounted by `setup_dev`.
///
/// Deny-by-default: any other non-data mount (a cloned `/node/proc`,
/// `/node/sys`, `/node/sys/fs/resctrl`, `/node/dev`, direct `/proc/sys/net`
/// bind, stacked writable mount over `/proc/sys`, or any unknown kernel
/// pseudo-fs) is returned so the caller rejects it.
#[must_use]
pub fn writable_kernel_fs_mounts(
    mountinfo: &str,
    root_prefix: &Path,
    canonical_proc_id: u64,
) -> Vec<RoTarget> {
    mounts_under(mountinfo, root_prefix)
        .into_iter()
        .filter(|t| is_kernel_pseudo_fstype(&t.fstype))
        .filter(|t| !is_canonical_proc_mount(t, canonical_proc_id))
        .filter(|t| !is_canonical_dev_node_mount(t))
        .filter(|t| !t.ro)
        .collect()
}

fn is_canonical_proc_mount(t: &RoTarget, canonical_proc_id: u64) -> bool {
    t.id == canonical_proc_id
        && t.fstype == "proc"
        && t.inner == Path::new("/proc")
        && t.fs_root == Path::new("/")
}

/// `true` for the six standard character device bind mounts `setup_dev`
/// creates under `/dev` (`/dev/{null,zero,full,random,urandom,tty}` from host
/// `devtmpfs`). Never matches a volume submount such as `/node/dev`.
fn is_canonical_dev_node_mount(t: &RoTarget) -> bool {
    if t.fstype != "devtmpfs" {
        return false;
    }
    const NODES: [(&str, &str); 6] = [
        ("/dev/null", "/null"),
        ("/dev/zero", "/zero"),
        ("/dev/full", "/full"),
        ("/dev/random", "/random"),
        ("/dev/urandom", "/urandom"),
        ("/dev/tty", "/tty"),
    ];
    NODES
        .iter()
        .any(|(inner, fs_root)| t.inner == Path::new(inner) && t.fs_root == Path::new(fs_root))
}

/// Verifies every visible non-data / kernel-backed mount beneath `root_fd`
/// (matching `root_prefix` in `mountinfo`) for a non-privileged container.
fn verify_kernel_fs_mounts_under(
    root_fd: BorrowedFd<'_>,
    root_prefix: &Path,
    mountinfo: &str,
    canonical_proc_id: u64,
) -> io::Result<()> {
    use rk_mount::Errno;
    use rustix::fs::{OFlags, StatVfsMountFlags};
    let gone = |e: &rk_mount::Error| matches!(e.errno(), Some(Errno::NOENT | Errno::NOTDIR));
    let mut saw_canonical_proc = false;
    for t in mounts_under(mountinfo, root_prefix) {
        if !is_kernel_pseudo_fstype(&t.fstype) {
            continue;
        }
        if is_canonical_proc_mount(&t, canonical_proc_id) {
            saw_canonical_proc = true;
            continue;
        }
        if is_canonical_dev_node_mount(&t) {
            continue;
        }
        let rel = path_str(&t.inner, "container mount point")?.trim_start_matches('/');
        let fd = if rel.is_empty() {
            root_fd.try_clone_to_owned()?
        } else {
            match rk_mount::open_beneath_no_symlinks(root_fd, rel, OFlags::PATH) {
                Ok(fd) => fd,
                Err(e) if gone(&e) => continue,
                Err(e) => return Err(rk_err("open container kernel pseudo-fs mount")(e)),
            }
        };
        if rk_mount::mount_id(&fd).map_err(rk_err("mount id"))? != t.id {
            // Covered/shadowed by another mount at the same point (which has
            // its own mountinfo entry checked by this loop if pseudo-fs).
            continue;
        }
        let f_flag = step(
            "fstatvfs container kernel pseudo-fs",
            rustix::fs::fstatvfs(&fd),
        )?
        .f_flag;
        if !t.ro || !f_flag.contains(StatVfsMountFlags::RDONLY) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "non-privileged container has writable {} mount at {} (must be ST_RDONLY)",
                    t.fstype,
                    t.inner.display()
                ),
            ));
        }
        if t.fstype == "proc" {
            for sub in ["sys", "sys/net"] {
                if let Ok(sub_fd) = rk_mount::open_beneath_no_symlinks(&fd, sub, PIN_DIR) {
                    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
                    let sub_type = rustix::fs::fstatfs(&sub_fd)?.f_type as i64;
                    if sub_type == PROC_SUPER_MAGIC {
                        check_proc_sys_readonly(rustix::fs::fstatvfs(&sub_fd)?.f_flag)?;
                    }
                }
            }
        }
    }
    if !saw_canonical_proc {
        return Err(bad(
            "canonical container /proc is missing from container mountinfo",
        ));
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

struct MountInfoLine {
    id: u64,
    fs_root: PathBuf,
    point: PathBuf,
    flags: MountFlags,
    ro: bool,
    fstype: String,
}

/// One parsed `mountinfo` line: mount id, unescaped filesystem root (field 4),
/// unescaped mount point (field 5), the `MS_BIND | MS_RDONLY` remount flags
/// preserving its current `nosuid`/`nodev`/`noexec`/atime flags (a remount
/// never *widens* a mount), whether it is already `ro`, and the filesystem
/// type (the field immediately after `-`).
fn parse_mountinfo_line(line: &str) -> Option<MountInfoLine> {
    let mut it = line.split(' ');
    let id = it.next()?.parse::<u64>().ok()?;
    let _parent = it.next()?;
    let _dev = it.next()?;
    let fs_root = it.next()?;
    let point = it.next()?;
    let opts = it.next()?;
    let _sep = it.find(|&tok| tok == "-")?;
    let fstype = it.next()?;
    let mut flags = MountFlags::BIND | MountFlags::RDONLY;
    let mut ro = false;
    for o in opts.split(',') {
        flags |= match o {
            "ro" => {
                ro = true;
                MountFlags::empty()
            }
            "nosuid" => MountFlags::NOSUID,
            "nodev" => MountFlags::NODEV,
            "noexec" => MountFlags::NOEXEC,
            "noatime" => MountFlags::NOATIME,
            "nodiratime" => MountFlags::NODIRATIME,
            "relatime" => MountFlags::RELATIME,
            "strictatime" => MountFlags::STRICTATIME,
            "nosymfollow" => MountFlags::NOSYMFOLLOW,
            _ => MountFlags::empty(),
        };
    }
    Some(MountInfoLine {
        id,
        fs_root: unescape_mountinfo(fs_root),
        point: unescape_mountinfo(point),
        flags,
        ro,
        fstype: fstype.to_owned(),
    })
}

/// Container-relative paths whose trees the read-only root never touches
/// (kernel interfaces with their own flags).
const READONLY_SKIP: [&str; 2] = ["/proc", "/dev"];

/// Every mount the read-only root must cover, in `mountinfo` order (parents first):
/// `/` and all submounts except the `/proc` and `/dev` trees, with the remount flags
/// of [`parse_mountinfo_line`]. `mountinfo` is read from inside the container root.
#[must_use]
pub fn readonly_targets(mountinfo: &str) -> Vec<(PathBuf, MountFlags)> {
    readonly_targets_with_ids(mountinfo)
        .into_iter()
        .map(|(_, p, f)| (p, f))
        .collect()
}

/// [`readonly_targets`] with each mount's `mountinfo` id (field 1).
#[must_use]
pub fn readonly_targets_with_ids(mountinfo: &str) -> Vec<(u64, PathBuf, MountFlags)> {
    readonly_targets_under(mountinfo, Path::new("/"))
        .into_iter()
        .map(|t| (t.id, t.inner, t.flags))
        .collect()
}

/// A mount entry parsed from `mountinfo` ([`mounts_under`], [`readonly_targets_under`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoTarget {
    /// `mountinfo` mount id.
    pub id: u64,
    /// Root of the mount within its filesystem (`mountinfo` field 4, unescaped).
    pub fs_root: PathBuf,
    /// Mount point as listed (host path, pre-`pivot_root`).
    pub abs: PathBuf,
    /// The same point as the container will see it (`/` = the rootfs).
    pub inner: PathBuf,
    /// Remount flags.
    pub flags: MountFlags,
    /// Already read-only.
    pub ro: bool,
    /// Filesystem type (`mountinfo` field after `-`, e.g. `"proc"`, `"sysfs"`).
    pub fstype: String,
}

/// Every mount at or below `root` (component-wise) in a **host-path**
/// `mountinfo` (the trusted pre-pivot view), minus the container's `/proc`
/// and `/dev` trees, in `mountinfo` order (parents first).
#[must_use]
pub fn readonly_targets_under(mountinfo: &str, root: &Path) -> Vec<RoTarget> {
    let mut v = mounts_under(mountinfo, root);
    v.retain(|t| !READONLY_SKIP.iter().any(|skip| t.inner.starts_with(skip)));
    v
}

/// Every mount at or below `root` (component-wise) in a **host-path**
/// `mountinfo`, in `mountinfo` order (parents first); `flags` carries the
/// mount's current `nosuid`/`nodev`/`noexec`/atime flags (P0-2 checks
/// `MountFlags::NODEV` on each).
#[must_use]
pub fn mounts_under(mountinfo: &str, root: &Path) -> Vec<RoTarget> {
    let mut v = Vec::new();
    for line in mountinfo.lines() {
        let Some(m) = parse_mountinfo_line(line) else {
            continue;
        };
        let Ok(rest) = m.point.strip_prefix(root) else {
            continue;
        };
        let inner = Path::new("/").join(rest);
        v.push(RoTarget {
            id: m.id,
            fs_root: m.fs_root,
            abs: m.point,
            inner,
            flags: m.flags,
            ro: m.ro,
            fstype: m.fstype,
        });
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
    /// `setns(user_fd, CLONE_NEWUSER)` for a `hostUsers: false` target container.
    SetnsUser = 19,
    /// `PR_SET_DUMPABLE = 0` + `PR_GET_DUMPABLE == 0` after `setns(user)`.
    AfterSetnsUser = 20,
    /// `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER)` (`RuntimeDefault`).
    Seccomp = 21,
    /// `exec <name>` to `/proc/thread-self/attr/apparmor/exec` (F-286).
    AppArmor = 22,
}

impl ChildStage {
    const ALL: [Self; 22] = [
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
        Self::SetnsUser,
        Self::AfterSetnsUser,
        Self::Seccomp,
        Self::AppArmor,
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
            Self::SetnsUser => "setns user",
            Self::AfterSetnsUser => "non-dumpable after setns(user)",
            Self::Seccomp => "seccomp",
            Self::AppArmor => "apparmor onexec",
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
    seccomp_runtime_default: bool,
    /// Pre-compiled OCI `Localhost` seccomp BPF filter (loaded & compiled in
    /// the parent before `fork()` so [`Self::apply`] performs zero allocation).
    seccomp_localhost_bpf: Vec<sys::SockFilter>,
}

/// `true` when `/proc/self/setgroups` says `deny` (unprivileged user namespace).
#[must_use]
pub fn setgroups_denied() -> bool {
    std::fs::read_to_string("/proc/self/setgroups").is_ok_and(|s| s.trim() == "deny")
}

/// Like [`setgroups_denied`], read relative to a trusted procfs task handle
/// ([`crate::userns::open_trusted_proc_task`], opened before any foreign
/// procfs became the caller's `/proc`).
#[must_use]
pub fn setgroups_denied_at(proc_task: BorrowedFd<'_>) -> bool {
    crate::userns::read_task_file(proc_task, "setgroups").is_ok_and(|s| s.trim() == "deny")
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
        Self::build(spec, setgroups_denied)
    }

    /// Like [`Self::new`], reading `setgroups` through the trusted procfs
    /// task handle `proc_task` instead of `/proc/self` (which does not
    /// resolve for a host-PID-namespace setup stage under a target
    /// container's procfs).
    ///
    /// # Errors
    /// As [`Self::new`].
    pub fn new_at(spec: &LaunchSpec, proc_task: BorrowedFd<'_>) -> io::Result<Self> {
        Self::build(spec, || setgroups_denied_at(proc_task))
    }

    fn build(spec: &LaunchSpec, setgroups_denied: impl FnOnce() -> bool) -> io::Result<Self> {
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
            seccomp_runtime_default: spec.seccomp_runtime_default,
            seccomp_localhost_bpf: match spec.seccomp_localhost.as_deref() {
                Some(rel) => {
                    let root = crate::seccomp::seccomp_root();
                    crate::seccomp::load_localhost_profile(&root, rel)?
                }
                None => Vec::new(),
            },
        })
    }

    /// `true` when `CAP_SYS_ADMIN` (bit 21) is kept in the bounding set.
    #[must_use]
    pub fn runtime_default_has_cap_sys_admin(&self) -> bool {
        let cap = CapabilitySet::SYS_ADMIN;
        self.keep.is_some_and(|k| k.contains(cap))
    }

    fn install_seccomp(&self) -> Result<(), ChildErr> {
        let cap = self.runtime_default_has_cap_sys_admin();
        let (bpf, def) = (&self.seccomp_localhost_bpf, self.seccomp_runtime_default);
        let res = sys::install_configured_seccomp(bpf, def, cap);
        ck(ChildStage::Seccomp, res)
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
        if !self.no_new_privs {
            self.install_seccomp()?;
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
                            let _ignored =
                                rustix::thread::configure_capability_in_ambient_set(cap, true);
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
            self.install_seccomp()?;
        }
        if nondumpable {
            reassert_nondumpable(ChildStage::BeforeExec)?;
        }
        Ok(())
    }
}

fn payload_command(spec: &LaunchSpec) -> io::Result<Command> {
    payload_command_with_home(spec, DEFAULT_HOME)
}

pub(crate) fn payload_command_with_home(
    spec: &LaunchSpec,
    default_home: &str,
) -> io::Result<Command> {
    let (prog, rest) = spec.argv.split_first().ok_or_else(|| bad("empty argv"))?;
    let mut cmd = Command::new(prog);
    cmd.args(rest).env_clear();
    let (mut has_path, mut has_home) = (false, false);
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
        has_home |= k == "HOME";
        cmd.env(k, v);
    }
    if !has_path {
        cmd.env("PATH", DEFAULT_PATH);
    }
    if !has_home {
        cmd.env("HOME", default_home);
    }
    Ok(cmd)
}

/// Writes `msg` to the status fd (if any) and returns the setup-failure exit code.
fn report(status: Option<&OwnedFd>, msg: &str) {
    if let Some(fd) = status {
        let _ignored = rustix::io::write(fd, msg.as_bytes());
    } else {
        drop(writeln!(io::stderr(), "rustkube-launch: {msg}"));
    }
}

/// Opens the pinned sandbox user namespace (`<sandbox>/user`), verifying it is
/// an nsfs pin distinct from the host's user namespace and matches `expected`.
fn open_sandbox_userns(
    sandbox: Option<&Path>,
    expected: crate::api::UserNsMapping,
) -> io::Result<OwnedFd> {
    let dir = sandbox.ok_or_else(|| bad("userns requires --sandbox"))?;
    crate::userns::validate_mapping(expected).map_err(bad)?;
    if !crate::userns::verify_sandbox_userns_pin(dir, expected) {
        return Err(bad(&format!(
            "sandbox {} does not have a verified user namespace pin matching 0 {} {}",
            dir.display(),
            expected.host_start,
            expected.length
        )));
    }
    let pin = dir.join(crate::userns::USERNS_PIN_NAME);
    rustix::fs::open(
        &pin,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("open sandbox userns {}: {e}", pin.display()),
        )
    })
}

/// Forks the already-confined payload into the joined PID namespace (a
/// `--pid-target` container's or the pod's `--share-pid` one, which `init` set
/// as `pid_ns_for_children` while staying in the host PID namespace), hands
/// `(raw_pid, pidfd)` back to the launcher, and waits for commit ACK.
///
/// A `tty` payload becomes the leader of its **own** session with the pty
/// slave (its fd 0) as controlling terminal, in the forked child: `init`
/// exits right after the commit, and had `init` itself been the session
/// leader owning the terminal, its exit would `SIGHUP` the payload's
/// (foreground) process group — `kubectl debug -it --target` exiting 129
/// with empty attach output and empty logs.
fn spawn_confined_pid_target_payload(
    st: BorrowedFd<'_>,
    id: ContainerId,
    mut cmd: (Command, sys::OrderedExec),
    proc_task: BorrowedFd<'_>,
    tty: bool,
) -> io::Result<()> {
    // `init` stays in the host PID namespace under the target's procfs: the
    // single-thread check reads the trusted task handle, never `/proc/self`.
    let mut child = sys::spawn_confined_payload(&mut cmd.0, cmd.1, proc_task, st, tty)?;
    let pid = Pid::from_child(&child);
    let raw_pid = pid.as_raw_nonzero().get();
    let pidfd = match rustix::process::pidfd_open(pid, PidfdFlags::empty()) {
        Ok(fd) => fd,
        Err(e) => return Err(kill_child(&mut child, e.into())),
    };
    if let Err(e) = wire::send(
        st,
        &Msg::for_id(Op::Launched, id, raw_pid),
        &[pidfd.as_fd()],
    ) {
        return Err(kill_child(&mut child, e));
    }
    if let Err(e) = await_commit(st, id, raw_pid) {
        return Err(kill_child(&mut child, e));
    }
    drop(child); // committed: reparents to the subreaper anchor when init exits
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn prepare_init(
    spec: &LaunchSpec,
    status: Option<&OwnedFd>,
) -> io::Result<(IdentityPlan, (Command, sys::OrderedExec), Option<OwnedFd>)> {
    // F-286: first, while this thread still sees the host procfs. The
    // transition happens at the payload's `execve` (no other `execve`
    // follows in `init`) and is inherited by the `pid_target` payload fork.
    if let Some(name) = spec.apparmor_profile.as_deref() {
        apply_apparmor_onexec(spec, name)?;
    }
    if spec.cgroup.is_some() {
        let sock = status.ok_or_else(|| bad("missing init status socket"))?;
        recv_sync_byte(sock.as_fd(), b'C', "launcher cgroup departure")?;
    }
    // Trusted host procfs handle of THIS thread, opened before `build_mounts`
    // unshares / pivots: in `pid_target` mode the container's `/proc` is the
    // TARGET's procfs and `init` stays in the host PID namespace, so every
    // later `/proc/self/...` (uid_map, gid_map, setgroups) would be `ENOENT`.
    let proc_task = if spec.userns.is_some() || spec.joins_existing_pid_ns() {
        Some(crate::userns::open_trusted_proc_task()?)
    } else {
        None
    };
    let userns_fd = match spec.userns {
        Some(m) => {
            if spec.iso() != Isolation::Full {
                return Err(bad("user namespaces require --isolation full"));
            }
            Some((m, open_sandbox_userns(spec.sandbox.as_deref(), m)?))
        }
        None => None,
    };
    let mut target_pid_ns: Option<OwnedFd> = None;
    if spec.iso() == Isolation::Full {
        // P1-1: the launcher hands over rt's pinned `--volume-root` fd and any
        // kubelet-passed mount source fds (`SCM_RIGHTS`, `CLOEXEC`: none ever
        // reaches the payload).
        let vroot = if !spec.mounts.iter().any(|m| !m.source_fd) {
            None
        } else {
            let id = spec.id.ok_or_else(|| bad("missing --id"))?;
            let st = status.ok_or_else(|| bad("no launcher status channel"))?;
            Some(receive_volume_root(st.as_fd(), spec, id)?)
        };
        let mut mount_fds = if spec.mounts.iter().any(|m| m.source_fd) {
            let id = spec.id.ok_or_else(|| bad("missing --id"))?;
            let st = status.ok_or_else(|| bad("no launcher status channel"))?;
            receive_mount_source_fds(st.as_fd(), spec, id)?
        } else {
            Vec::new()
        };
        check_launch_device_spec(spec)?;
        let device_fds = if spec.devices.is_empty() {
            Vec::new()
        } else {
            let id = spec.id.ok_or_else(|| bad("missing --id"))?;
            let st = status.ok_or_else(|| bad("no launcher status channel"))?;
            receive_device_fds(st.as_fd(), spec, id)?
        };
        let proc_tree = if spec.joins_existing_pid_ns() {
            let id = spec.id.ok_or_else(|| bad("missing --id"))?;
            let st = status.ok_or_else(|| bad("no launcher status channel"))?;
            let (pid_ns, ptree) = receive_pid_target_init_handoff(st.as_fd(), id)?;
            target_pid_ns = Some(pid_ns);
            Some(ptree)
        } else {
            None
        };
        build_mounts(
            spec,
            vroot.as_ref(),
            (&mut mount_fds, device_fds),
            userns_fd.as_ref().map(|(_, fd)| fd.as_fd()),
            proc_tree,
        )?;
        drop(mount_fds);
    }
    if let Some(pid_ns) = target_pid_ns {
        // Affects future children only: `init` remains in the host PID
        // namespace (invisible to the target container) while finishing
        // userns, workdir, non-dumpable, credentials, caps, and seccomp.
        step(
            "setns(CLONE_NEWPID) target",
            rustix::thread::move_into_link_name_space(
                pid_ns.as_fd(),
                Some(LinkNameSpaceType::ProcessID),
            ),
        )?;
        drop(pid_ns);
    }
    if let Some((m, ufd)) = userns_fd {
        step(
            "setns(CLONE_NEWUSER)",
            rustix::thread::move_into_link_name_space(ufd.as_fd(), Some(LinkNameSpaceType::User)),
        )?;
        drop(ufd);
        match proc_task.as_ref() {
            Some(task) => crate::userns::verify_task_maps(task.as_fd(), m)?,
            None => crate::userns::verify_self_maps(m)?,
        }
        // Transition from unmapped host UID 0 to mapped container 0:0
        // (`kuid = m.host_start`) so IdentityPlan sees euid=0 and applies
        // requested in-namespace uid/gid/groups/caps.
        step(
            "userns setgroups([])",
            rustix::thread::set_thread_groups(&[]),
        )?;
        step(
            "userns setgid(0)",
            rustix::thread::set_thread_gid(rustix::process::Gid::ROOT),
        )?;
        step(
            "userns setuid(0)",
            rustix::thread::set_thread_uid(rustix::process::Uid::ROOT),
        )?;
    }
    let identity = match proc_task.as_ref() {
        Some(task) => IdentityPlan::new_at(spec, task.as_fd())?,
        None => IdentityPlan::new(spec)?,
    };
    if spec.tty {
        // R3 P1-5: fd 1 is the pty slave the launcher allocated: make it
        // stdin too, start a new session and take it as the controlling
        // terminal (line discipline, job control, `SIGWINCH` on resize).
        let slave = step(
            "dup tty slave",
            rustix::io::fcntl_dupfd_cloexec(io::stdout(), 3),
        )?;
        step("stdin=tty", rustix::stdio::dup2_stdin(&slave))?;
        drop(slave);
        // An `init` that forks the payload into an existing PID namespace
        // (`--pid-target` / `--share-pid`) exits after the commit: it must
        // never own the terminal (its exit would `SIGHUP` the payload), so
        // the forked payload takes the session + terminal itself
        // (`spawn_confined_pid_target_payload`).
        if !(spec.joins_existing_pid_ns() && spec.iso() == Isolation::Full) {
            step("setsid", rustix::process::setsid())?;
            step(
                "TIOCSCTTY",
                rustix::process::ioctl_tiocsctty(rustix::stdio::stdin()),
            )?;
        }
    } else if spec.stdin {
        let id = spec.id.ok_or_else(|| bad("missing --id"))?;
        let st = status
            .as_ref()
            .ok_or_else(|| bad("no launcher status channel"))?;
        let in_r = receive_stdin(st.as_fd(), id)?;
        step("stdin=pipe", rustix::stdio::dup2_stdin(&in_r))?;
    } else {
        let devnull = step(
            "open /dev/null",
            rustix::fs::open(
                "/dev/null",
                rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            ),
        )?;
        step("stdin=/dev/null", rustix::stdio::dup2_stdin(&devnull))?;
    }
    if let Some(w) = &spec.workdir {
        step("chdir workdir", rustix::process::chdir(w))?;
    }
    let home = crate::home_env::init_default_home(spec);
    let dh = home.as_deref().unwrap_or(DEFAULT_HOME);
    let cmd = (
        payload_command_with_home(spec, dh)?,
        sys::OrderedExec::from_parts(&spec.argv, &spec.env, DEFAULT_PATH, dh)?,
    );
    Ok((identity, cmd, proc_task))
}

/// F-286: `init`'s `aa_change_onexec` (see [`crate::apparmor::set_onexec`]).
fn apply_apparmor_onexec(spec: &LaunchSpec, name: &str) -> io::Result<()> {
    if spec.iso() != Isolation::Full {
        return Err(bad("apparmor profiles require --isolation full"));
    }
    let cmd = crate::apparmor::onexec_command(name)?;
    crate::apparmor::set_onexec(&cmd).map_err(|e| {
        io::Error::new(
            io::Error::from(e).kind(),
            format!("apply apparmor profile {name:?}: {e}"),
        )
    })
}

// Called only in the isolated launch process or fork child, never in the
// multithreaded runtime. A service umask of 077 would otherwise turn new
// mount parents such as /var/run/secrets into 0700, blocking non-root pods.
// Use the OCI default for both the filesystem setup and the payload.
fn set_container_umask() {
    let _previous = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
}

/// `init` mode (pid 1 of the container, or host-PID-ns confined setup stage
/// for `pid_target` ephemeral containers). Only returns on failure (or on
/// clean exit after `pid_target` commit).
#[must_use]
pub fn run_init(spec: &LaunchSpec) -> u8 {
    if spec.iso() == Isolation::Full {
        set_container_umask();
    }
    // fd 0 is the status socket: keep a CLOEXEC dup (vanishes on successful execve).
    let status = rustix::io::fcntl_dupfd_cloexec(io::stdin(), 3).ok();
    let confined_pid_target = spec.joins_existing_pid_ns() && spec.iso() == Isolation::Full;
    match prepare_init(spec, status.as_ref()) {
        Ok((identity, cmd, proc_task)) if confined_pid_target => {
            let spawn_res = (|| -> io::Result<()> {
                let id = spec.id.ok_or_else(|| bad("missing --id"))?;
                let st = status
                    .as_ref()
                    .ok_or_else(|| bad("no launcher status channel"))?;
                step(
                    "set non-dumpable",
                    rustix::process::set_dumpable_behavior(
                        rustix::process::DumpableBehavior::NotDumpable,
                    ),
                )?;
                expect_nondumpable("before pid-target identity drop")?;
                identity.apply(true).map_err(ChildErr::into_io)?;
                let task = proc_task
                    .as_ref()
                    .ok_or_else(|| bad("missing trusted proc handle"))?;
                spawn_confined_pid_target_payload(st.as_fd(), id, cmd, task.as_fd(), spec.tty)
            })();
            match spawn_res {
                Ok(()) => 0,
                Err(e) => {
                    if let Some(st) = status.as_ref() {
                        report_launch_error(st.as_fd(), &e);
                    }
                    if e.kind() == io::ErrorKind::NotFound {
                        EXEC_NOT_FOUND_EXIT
                    } else {
                        SETUP_FAILED_EXIT
                    }
                }
            }
        }
        Ok((identity, cmd, proc_task)) => {
            // CLOEXEC anyway; close it before handing control to the payload.
            drop(proc_task);
            if let Err(e) = identity.apply(false).map_err(ChildErr::into_io) {
                report(status.as_ref(), &format!("container setup failed: {e}"));
                return SETUP_FAILED_EXIT;
            }
            let e = cmd.1.exec_in_place();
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
            if confined_pid_target {
                if let Some(st) = status.as_ref() {
                    report_launch_error(st.as_fd(), &e);
                }
            } else {
                report(status.as_ref(), &format!("container setup failed: {e}"));
            }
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
    /// Optional user namespace (when the target runs in a non-host user namespace):
    /// joined by the forked exec child immediately after `setns(mnt)` + `chdir("/")`.
    user: Option<OwnedFd>,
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
    let target_user = step("open target user ns", open_ns("user"))?;
    let self_user = rustix::fs::open(
        "/proc/self/ns/user",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let user = if fd_ident(target_user.as_fd())? != fd_ident(self_user.as_fd())? {
        Some(target_user)
    } else {
        None
    };
    Ok(TargetNs { join, mnt, user })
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
pub(crate) struct ExecChild {
    /// F-286: `exec <name>` for [`crate::apparmor::set_onexec`], built before `fork`.
    apparmor: Option<std::ffi::CString>,
    mnt: Option<OwnedFd>,
    user: Option<OwnedFd>,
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
    /// optional user namespace, `setsid`, tty, `chdir`, identity — re-asserting
    /// and verifying `PR_GET_DUMPABLE == 0` after `fork`, after `setns(mnt)`,
    /// after `setns(user)`, after `setgid`, after `setuid` and right before std's `execve`.
    fn run(&mut self) -> Result<(), ChildErr> {
        check_nondumpable(ChildStage::AfterFork)?;
        if self.full {
            set_container_umask();
        }
        if let Some(cmd) = &self.apparmor {
            // F-286: in the host mount namespace (its procfs shows this
            // thread), before `setns(mnt)` and any identity change.
            ck(ChildStage::AppArmor, crate::apparmor::set_onexec(cmd))?;
        }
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
        if let Some(user) = self.user.take() {
            ck(
                ChildStage::SetnsUser,
                rustix::thread::move_into_link_name_space(
                    user.as_fd(),
                    Some(LinkNameSpaceType::User),
                ),
            )?;
            reassert_nondumpable(ChildStage::AfterSetnsUser)?;
            drop(user); // close(2) only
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
    pub(crate) fn hook(&mut self) -> io::Result<()> {
        self.run().map_err(|e| {
            let _ignored = rustix::io::write(&self.report, &e.to_bytes());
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
    let (target_msg, mut fds) = wire::recv(sock)?.ok_or_else(|| bad("no target pidfd"))?;
    let target = fds.take1().ok_or_else(|| bad("target pidfd"))?;
    if target_msg.aux & EXEC_RELAY_REQUEST != 0 {
        return run_exec_trampoline(sock, spec, &target_msg, target);
    }
    exec_session(sock, spec, &target_msg, target, None)
}

/// `exec` with [`EXEC_RELAY_REQUEST`]: this launcher (rt's child, whose exit
/// status rt reads within [`crate::rt::LAUNCHER_EXIT_TIMEOUT`] of the commit)
/// becomes a trampoline. Before joining anything it `execve`s
/// `/proc/self/exe exec-relay` (its own image, so the relay can never be a
/// different launcher version) with rt's socket as stdin and a private
/// `SOCK_SEQPACKET` control socket as stdout, forwards the `Entry` record +
/// target pidfd over that control socket, and then only waits:
///
/// * the relay ([`run_exec_relay`]) does the whole classic exec handshake with
///   rt itself (`Launched` on rt's socket, commit ACK back), forks the session
///   as **its own** child, and reports the commit on the control socket;
/// * on that report the trampoline exits `0` (rt's commit check is unchanged:
///   exit `0` still proves the matching ACK reached the session's owner). The
///   relay is reparented to the nearest subreaper (the anchor, whose sweep
///   reaps it), stays the session's parent and relays its `waitpid` status;
/// * on EOF (the relay failed or died, and rolled the session back) the
///   trampoline fails, so rt treats the commit as failed.
///
/// No timeout of its own: rt bounds this process (`LAUNCH_TIMEOUT` before
/// `Launched`, `LAUNCHER_EXIT_TIMEOUT` after the commit), and the relay always
/// ends (or rolls back) on rt's socket EOF, which closes the control socket.
///
/// # Errors
/// Spawn / handoff failure, or the relay ended without committing.
fn run_exec_trampoline(
    sock: BorrowedFd<'_>,
    spec: &LaunchSpec,
    entry: &Msg,
    target: OwnedFd,
) -> io::Result<()> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType};
    let id = spec.id.ok_or_else(|| bad("missing --id"))?;
    let (ctl, ctl_relay) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg0(crate::LAUNCH_ARGV0)
        .arg("exec-relay")
        .args(spec.to_args())
        .env_clear()
        .stdin(Stdio::from(sock.try_clone_to_owned()?))
        .stdout(Stdio::from(ctl_relay));
    let relay = step("spawn exec relay", cmd.spawn())?;
    drop(cmd); // our copies of the relay's stdin/stdout
    // Never `wait`ed: the relay outlives us and is reaped by the subreaper.
    drop(relay);
    wire::send(&ctl, entry, &[target.as_fd()])?;
    drop(target);
    match wire::recv(&ctl)? {
        Some((m, _)) if m.op == COMMIT && m.id == id => Ok(()),
        Some(_) => Err(bad("exec relay: unexpected control record")),
        None => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "exec relay ended without committing the session",
        )),
    }
}

/// `exec-relay` (internal; spawned by [`run_exec_trampoline`]): stdin is rt's
/// launcher socket, stdout the trampoline's control socket carrying the
/// `Entry` record + target pidfd. Runs the classic exec handshake, then stays
/// the session's parent and relays its exit status (see [`exec_session`]).
///
/// # Errors
/// As [`run_exec`].
pub fn run_exec_relay(
    sock: BorrowedFd<'_>,
    ctl: BorrowedFd<'_>,
    spec: &LaunchSpec,
) -> io::Result<()> {
    let (target_msg, mut fds) = wire::recv(ctl)?.ok_or_else(|| bad("no target pidfd"))?;
    let target = fds.take1().ok_or_else(|| bad("target pidfd"))?;
    exec_session(sock, spec, &target_msg, target, Some(ctl))
}

/// Where an exec relay launcher came from (F-271): its cgroup v2 directory and
/// cgroup namespace, opened before it joins the container's leaf and
/// `setns`es into the container's cgroup namespace. Once the session is
/// forked (inside the leaf), [`Self::rejoin`] moves the relay back, so the
/// long-lived relay never counts against the container's `pids.max` — the
/// session is the only process the exec adds to the container cgroup, as
/// with runc + containerd (whose shim, the exec process's parent, stays
/// outside the container cgroup).
struct CgroupHome {
    ns: OwnedFd,
    dir: std::fs::File,
}

impl CgroupHome {
    /// # Errors
    /// No cgroup v2 entry in `/proc/self/cgroup`, or an open failure.
    fn open() -> io::Result<Self> {
        use rustix::fs::{Mode, OFlags};
        let rel = cgroup::self_cgroup().ok_or_else(|| bad("no cgroup v2 entry for self"))?;
        let dir = cgroup::open_cgroup_dir(
            &Path::new(crate::rt::CGROUP_ROOT).join(rel.trim_start_matches('/')),
        )?;
        let ns = rustix::fs::open(
            "/proc/self/ns/cgroup",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self { ns, dir })
    }

    /// Back to the original cgroup namespace (the container's one does not
    /// even show the original cgroup), then into the original cgroup.
    ///
    /// # Errors
    /// `setns` or the `cgroup.procs` write failed.
    fn rejoin(self) -> io::Result<()> {
        step(
            "setns(cgroup) back",
            rustix::thread::move_into_link_name_space(
                self.ns.as_fd(),
                Some(LinkNameSpaceType::ControlGroup),
            ),
        )?;
        cgroup::join_procs(&self.dir)
    }
}

/// Best effort: a relay that cannot stay outside the container cgroup still
/// relays (the pre-F-271 behavior, one extra pid in the leaf), and says so on
/// the launcher's stderr.
#[cold]
fn warn_relay_cgroup(e: &io::Error) {
    drop(writeln!(
        io::stderr(),
        "rustkube-launch: exec relay stays in the container cgroup: {e}"
    ));
}

/// Sends the relayed session's raw `wait(2)` status as one
/// [`EXEC_STATUS_RECORD`]. Never blocks and never raises `SIGPIPE`: the socket
/// is made non-blocking and `sendmsg` uses `MSG_NOSIGNAL`, so a reader that is
/// gone (`EPIPE`/`ECONNRESET`) or — impossible for one record on a fresh
/// `SOCK_SEQPACKET` socket — a full buffer (`EAGAIN`) just drops the status.
/// Returns whether the record was queued.
pub fn relay_exit_status(status: BorrowedFd<'_>, id: ContainerId, pid: i32, raw: i32) -> bool {
    if crate::util::set_nonblocking(status).is_err() {
        return false;
    }
    let msg = Msg {
        status: Some(raw),
        ..Msg::for_id(EXEC_STATUS_RECORD, id, pid)
    };
    wire::send(status, &msg, &[]).is_ok()
}

/// The exec session proper (classic `exec`, or the relay launcher when `relay`
/// holds the trampoline's control socket).
///
/// # Errors
/// As [`run_exec`].
#[allow(clippy::too_many_lines)]
fn exec_session(
    sock: BorrowedFd<'_>,
    spec: &LaunchSpec,
    target_msg: &Msg,
    target: OwnedFd,
    relay: Option<BorrowedFd<'_>>,
) -> io::Result<()> {
    let id = spec.id.ok_or_else(|| bad("missing --id"))?;
    let full = spec.iso() == Isolation::Full;
    // F-286: an exec session enters the container's AppArmor profile too.
    let apparmor = match spec.apparmor_profile.as_deref() {
        Some(name) => {
            if !full {
                return Err(bad("apparmor profiles require --isolation full"));
            }
            Some(crate::apparmor::onexec_command(name)?)
        }
        None => None,
    };
    let ns = if full {
        Some(open_target_ns(
            target.as_fd(),
            target_msg.pid,
            spec.cgroup.is_some(),
        )?)
    } else {
        None
    };
    drop(target); // the namespaces are pinned by their own fds now
    let cloexec = rustix::pipe::PipeFlags::CLOEXEC;
    let mut keep: Vec<OwnedFd> = Vec::with_capacity(3);
    // Built (argv, env, `PATH`) in the parent; the program is resolved by `execvp` in
    // the child, i.e. inside the container's mount namespace.
    let mut cmd = payload_command(spec)?;
    let exec = sys::OrderedExec::from_parts(&spec.argv, &spec.env, DEFAULT_PATH, DEFAULT_HOME)?;
    let identity = IdentityPlan::new(spec)?;
    let workdir = match &spec.workdir {
        Some(w) => Some(
            std::ffi::CString::new(w.as_os_str().as_encoded_bytes())
                .map_err(|_err| bad("working dir contains NUL"))?,
        ),
        None => None,
    };
    let owner = stdio_owner(spec)?;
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
        chown_stdio_fd(slave.as_fd(), owner, true)?;
        // The client's first size, BEFORE the session is forked: the user
        // command never observes a `0x0` terminal.
        if let Some((rows, cols)) = spec.tty_size {
            rustix::termios::tcsetwinsize(
                &master,
                rustix::termios::Winsize {
                    ws_row: rows,
                    ws_col: cols,
                    ws_xpixel: 0,
                    ws_ypixel: 0,
                },
            )?;
        }
        cmd.stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave));
        keep.push(master);
    } else {
        let (in_r, in_w) = rustix::pipe::pipe_with(cloexec)?;
        let (out_r, out_w) = rustix::pipe::pipe_with(cloexec)?;
        let (err_r, err_w) = rustix::pipe::pipe_with(cloexec)?;
        chown_stdio_fd(in_r.as_fd(), owner, false)?;
        chown_stdio_fd(out_w.as_fd(), owner, false)?;
        chown_stdio_fd(err_w.as_fd(), owner, false)?;
        cmd.stdin(Stdio::from(in_r))
            .stdout(Stdio::from(out_w))
            .stderr(Stdio::from(err_w));
        keep.extend([in_w, out_r, err_r]);
    }
    // F-271: a relay launcher outlives the commit as the session's parent, so
    // it must not keep one of the container's `pids.max` slots (and its own
    // memory) for the whole session. Like containerd's shim, it lives outside
    // the container cgroup: it remembers where it came from, joins the leaf
    // only so the session is forked into it, and returns right after the fork.
    let home = match (relay, &spec.cgroup) {
        (Some(_), Some(_)) => match CgroupHome::open() {
            Ok(h) => Some(h),
            Err(e) => {
                warn_relay_cgroup(&e);
                None
            }
        },
        _ => None,
    };
    if let Some(leaf) = &spec.cgroup {
        cgroup::join_leaf_or_child(leaf, target_msg.pid)?;
    }
    // P0: non-dumpable *before* joining the pid namespace. The session is forked from
    // this very process (no `execve` until the user command's), so it inherits `0`
    // continuously: no container process can ever open `/proc/<session>/{root,cwd,fd}`
    // (host paths until `setns(mnt)`) or `ptrace` it.
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    expect_nondumpable("before setns(pid)")?;
    let (mnt, user) = match ns {
        Some(ns) => {
            for (fd, ty) in &ns.join {
                step(
                    "setns",
                    rustix::thread::move_into_link_name_space(fd.as_fd(), Some(*ty)),
                )?;
            }
            (Some(ns.mnt), ns.user)
        }
        None => (None, None),
    };
    expect_nondumpable("before fork")?;
    // Everything the child touches is built now: after `fork` it only issues syscalls.
    let (report_r, report_w) = rustix::pipe::pipe_with(cloexec)?;
    let child_plan = ExecChild {
        apparmor,
        mnt,
        user,
        full,
        tty: spec.tty,
        workdir,
        identity,
        report: report_w,
    };
    let spawned = crate::sys::spawn_exec_child(&mut cmd, exec, child_plan);
    drop(cmd); // closes the child's stdio ends, the report write end and the mnt-ns fd
    let mut child = spawned.map_err(|e| exec_spawn_error(&report_r, e))?;
    drop(report_r);
    // The session was forked inside the leaf and stays there; the relay leaves.
    if let Some(home) = home {
        if let Err(e) = home.rejoin() {
            warn_relay_cgroup(&e);
        }
    }
    let pid = Pid::from_child(&child);
    let raw_pid = pid.as_raw_nonzero().get();
    let pidfd = match rustix::process::pidfd_open(pid, PidfdFlags::empty()) {
        Ok(fd) => fd,
        Err(e) => return Err(kill_child(&mut child, e.into())),
    };
    let relay_bit = if relay.is_some() {
        EXEC_STATUS_RELAY
    } else {
        0
    };
    let msg = Msg {
        aux: u32::from(spec.tty) | EXEC_NONDUMPABLE_VERIFIED | relay_bit,
        ..Msg::for_id(Op::Launched, id, raw_pid)
    };
    let mut out: Vec<BorrowedFd<'_>> = vec![pidfd.as_fd()];
    out.extend(keep.iter().map(AsFd::as_fd));
    if let Err(e) = wire::send(sock, &msg, &out) {
        return Err(kill_child(&mut child, e));
    }
    drop(out);
    // Our copies of the client's ends: the session's stdio must reach EOF
    // exactly when the session (and the client) close theirs, never be held
    // open by a relay that lives as long as the session.
    drop(keep);
    drop(pidfd);
    let mut acked = match await_commit_fds(sock, id, raw_pid) {
        Ok(fds) => fds,
        Err(e) => return Err(kill_child(&mut child, e)),
    };
    let Some(ctl) = relay else {
        drop(child);
        return Ok(());
    };
    // rt attaches the status socket only when it asked for the relay; an ACK
    // without one still commits (the status is then simply not relayed).
    let status = acked.take1();
    // Report the commit to the trampoline, whose exit 0 is what rt checks.
    // If it is gone, rt never saw the commit succeed and kills the session.
    if let Err(e) = wire::send(ctl, &Msg::for_id(COMMIT, id, raw_pid), &[]) {
        return Err(kill_child(&mut child, e));
    }
    // The session is our own unwaited child: its pid cannot be recycled before
    // this `waitpid` returns, and nothing else can reap it.
    let raw = child
        .wait()
        .map(std::os::unix::process::ExitStatusExt::into_raw)?;
    if let Some(st) = status {
        relay_exit_status(st.as_fd(), id, raw_pid, raw);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// sandbox mode
// ---------------------------------------------------------------------------

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const RTM_NEWLINK: u16 = 16;
const IFF_UP: u32 = 1;
const IFLA_IFNAME: u16 = 3;
/// `nlmsghdr` (16 B) + `ifinfomsg` (16 B) + `nlattr` `IFLA_IFNAME` `"lo\0"` (8 B padded).
const LOOPBACK_UP_MSG_LEN: u32 = 40;
/// Sequence number of the single request sent on the one-shot socket.
const LOOPBACK_UP_SEQ: u32 = 1;

/// Encodes the `NETLINK_ROUTE` `RTM_NEWLINK` (`NLM_F_REQUEST | NLM_F_ACK`)
/// request that sets `IFF_UP` (`ifi_flags` = `ifi_change` = `IFF_UP`) on the
/// interface named `"lo"` (`IFLA_IFNAME`, `ifi_index` 0).
const fn encode_set_loopback_up_msg(seq: u32) -> [u8; LOOPBACK_UP_MSG_LEN as usize] {
    let [l0, l1, l2, l3] = LOOPBACK_UP_MSG_LEN.to_ne_bytes();
    let [t0, t1] = RTM_NEWLINK.to_ne_bytes();
    let [f0, f1] = (NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes();
    let [s0, s1, s2, s3] = seq.to_ne_bytes();
    let [u0, u1, u2, u3] = IFF_UP.to_ne_bytes();
    let [al0, al1] = 7_u16.to_ne_bytes(); // 4-byte nlattr header + "lo\0"
    let [at0, at1] = IFLA_IFNAME.to_ne_bytes();
    [
        // struct nlmsghdr: len, type, flags, seq, pid = 0
        l0, l1, l2, l3, t0, t1, f0, f1, s0, s1, s2, s3, 0, 0, 0, 0,
        // struct ifinfomsg: family = AF_UNSPEC, pad, type = 0, index = 0, flags, change
        0, 0, 0, 0, 0, 0, 0, 0, u0, u1, u2, u3, u0, u1, u2, u3,
        // struct nlattr: len = 7, type = IFLA_IFNAME, "lo\0", 1 B padding
        al0, al1, at0, at1, b'l', b'o', 0, 0,
    ]
}

/// `struct nlmsgerr` ACK: `nlmsghdr` (16 B) + `i32` errno (4 B) + the echoed
/// request `nlmsghdr` (16 B).
const NLMSG_ACK_LEN: usize = 36;

/// Scans one `NETLINK_ROUTE` datagram for the `NLMSG_ERROR` acknowledging
/// `seq`: `Ok(true)` for a zero errno (ACK), `Ok(false)` if the datagram holds
/// no answer to `seq`.
///
/// Framing is validated as the scan advances, and the scan stops at the
/// first `NLMSG_ERROR` for `seq`: bytes after that reply are not inspected,
/// and an `NLMSG_ERROR` for another sequence number is skipped like any
/// other unrelated message.
///
/// # Errors
/// The kernel's (negated) errno, or `InvalidData` when the scan meets a
/// partial message header, a length below the header size or beyond the
/// datagram, or a matching `NLMSG_ERROR` shorter than the full
/// [`NLMSG_ACK_LEN`] (errno + echoed request header).
fn parse_netlink_ack(mut buf: &[u8], seq: u32) -> io::Result<bool> {
    while !buf.is_empty() {
        let Some(&[l0, l1, l2, l3, t0, t1, _, _, s0, s1, s2, s3, _, _, _, _]) =
            buf.first_chunk::<NLMSG_HDRLEN>()
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated netlink message header",
            ));
        };
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        let Some(msg) = buf.get(..nl_len).filter(|_| nl_len >= NLMSG_HDRLEN) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed netlink message length",
            ));
        };
        if u16::from_ne_bytes([t0, t1]) == NLMSG_ERROR
            && u32::from_ne_bytes([s0, s1, s2, s3]) == seq
        {
            let Some(errno) = msg
                .get(NLMSG_HDRLEN..NLMSG_ACK_LEN)
                .and_then(|p| p.first_chunk::<4>())
            else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated NLMSG_ERROR",
                ));
            };
            return match i32::from_ne_bytes(*errno) {
                0 => Ok(true),
                e => Err(io::Error::from_raw_os_error(e.saturating_neg())),
            };
        }
        // NLMSG_ALIGN(nl_len); alignment padding cut off at the end of the
        // datagram ends the scan.
        buf = buf.get((nl_len + 3) & !3..).unwrap_or(&[]);
    }
    Ok(false)
}

/// Brings the loopback interface `lo` `IFF_UP` in the caller's current network
/// namespace with one `NETLINK_ROUTE` `RTM_NEWLINK` request (zero `ip`
/// subprocesses), waiting for the kernel's ACK.
///
/// # Errors
/// Socket errors, or the kernel's errno from the `NLMSG_ERROR` reply (`EPERM`
/// without `CAP_NET_ADMIN` in the namespace).
fn set_loopback_up() -> io::Result<()> {
    use rustix::io::Errno;
    use rustix::net::netlink::SocketAddrNetlink;
    use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

    // Protocol `None` (0) is `NETLINK_ROUTE`.
    let sock = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None,
    )?;
    rustix::net::bind(&sock, &SocketAddrNetlink::new(0, 0))?;

    let msg = encode_set_loopback_up_msg(LOOPBACK_UP_SEQ);
    loop {
        match rustix::net::send(&sock, &msg, SendFlags::empty()) {
            Ok(n) if n == msg.len() => break,
            Ok(_) => return Err(bad("short netlink send")),
            Err(Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }

    let mut recv_buf = [0_u8; 512];
    loop {
        let n = match rustix::net::recv(&sock, recv_buf.as_mut_slice(), RecvFlags::empty()) {
            Ok((n, _)) => n,
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        };
        let Some(datagram) = recv_buf.get(..n).filter(|d| !d.is_empty()) else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF on netlink socket",
            ));
        };
        if parse_netlink_ack(datagram, LOOPBACK_UP_SEQ)? {
            return Ok(());
        }
    }
}

/// `sandbox` mode: pins fresh `net`/`ipc`/`uts` (and `user` when `userns` is
/// `Some`) namespaces under `dir`.
///
/// `unshare(CLONE_NEWNET)` leaves the new namespace's `lo` DOWN, where every
/// loopback connection fails with `ENETUNREACH` (e.g. CoreDNS `plugin/health`
/// dialing its own `:8080`); it is brought UP here, before the namespace is
/// pinned, so no container ever joins a sandbox without a working loopback.
///
/// `host_network` (`spec.hostNetwork`): no `CLONE_NEWNET` and no `net` pin —
/// the pod uses the host network namespace (and its already-UP `lo`). `ipc`
/// and `uts` stay private; the UTS hostname is the node's own (upstream
/// hostNetwork pods see the node hostname), set inside the private UTS
/// namespace so no container can rename the host.
///
/// `host_ipc` (`spec.hostIPC`): no `CLONE_NEWIPC` and no `ipc` pin. Both are
/// refused with a user namespace (upstream `hostUsers: false` validation).
///
/// # Errors
/// Any failure (partial pins are undone).
pub fn run_sandbox(
    dir: &Path,
    hostname: &str,
    iso: Isolation,
    userns: Option<crate::api::UserNsMapping>,
    host_network: bool,
    host_ipc: bool,
) -> io::Result<()> {
    if host_network && userns.is_some() {
        return Err(bad("hostNetwork cannot be combined with a user namespace"));
    }
    if host_ipc && userns.is_some() {
        return Err(bad("hostIPC cannot be combined with a user namespace"));
    }
    if iso == Isolation::None {
        if userns.is_some() {
            return Err(bad("user namespaces require --isolation full"));
        }
        return Ok(());
    }
    // Astra R4 P1-5: a failure undoes the pins through the directory
    // pinned here, never by re-walking `dir`.
    let sb = rustix::fs::open(
        dir,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    if let Some(m) = userns {
        return run_sandbox_with_userns(dir, sb.as_fd(), hostname, m);
    }
    let mut uf = UnshareFlags::NEWUTS;
    if !host_ipc {
        uf |= UnshareFlags::NEWIPC;
    }
    if host_network {
        let node = rustix::system::uname().nodename().to_bytes().to_vec();
        sys::unshare_namespaces(uf)?;
        rustix::system::sethostname(&node)?;
    } else {
        sys::unshare_namespaces(uf | UnshareFlags::NEWNET)?;
        step("bring loopback lo UP", set_loopback_up())?;
        rustix::system::sethostname(hostname.as_bytes())?;
    }
    for (name, _) in pinned_namespaces(host_network, host_ipc) {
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
            unpin_sandbox_at(sb.as_fd());
            return Err(io::Error::new(e.kind(), format!("pin {name}: {e}")));
        }
    }
    Ok(())
}

/// Reads one 1-byte handshake token on `sock` (bounded by `INIT_STATUS_TIMEOUT_SECS`).
fn recv_sync_byte(sock: BorrowedFd<'_>, expected: u8, what: &str) -> io::Result<()> {
    if !wait_readable(Some(sock), INIT_STATUS_TIMEOUT_SECS * 1000) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("launcher handshake timed out waiting for {what}"),
        ));
    }
    let mut buf = [0u8; 512];
    let n = loop {
        match rustix::io::read(sock, &mut buf) {
            Err(rustix::io::Errno::INTR) => {}
            r => break r?,
        }
    };
    if n == 1 && buf.first() == Some(&expected) {
        return Ok(());
    }
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("peer exited while waiting for {what}"),
        ));
    }
    Err(io::Error::other(format!(
        "peer failed during {what}: {}",
        String::from_utf8_lossy(buf.get(..n).unwrap_or_default()).trim()
    )))
}

/// Parent half of user-namespaced sandbox creation (runs as host root):
/// spawns `/proc/self/exe sandbox-userns`, writes `/proc/<child>/uid_map` and
/// `gid_map` with `0 <host_start> <length>`, waits for the child to create its
/// userns-owned `net`/`ipc`/`uts` namespaces, then bind-mounts all four pins
/// (`user`, `net`, `ipc`, `uts`) and writes `userns.map` atomically.
fn run_sandbox_with_userns(
    dir: &Path,
    sb: BorrowedFd<'_>,
    hostname: &str,
    m: crate::api::UserNsMapping,
) -> io::Result<()> {
    crate::userns::validate_mapping(m).map_err(bad)?;
    let (ours, theirs) = rustix::net::socketpair(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )?;
    let mut cmd = Command::new("/proc/self/exe");
    // argv[0] picks the launch role in the multicall `rustkube` binary.
    cmd.arg0(crate::LAUNCH_ARGV0);
    cmd.arg("sandbox-userns")
        .arg("--hostname")
        .arg(hostname)
        .env_clear()
        .stdin(Stdio::from(theirs))
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    drop(cmd);
    let pid = Pid::from_child(&child);
    let raw_pid = pid.as_raw_nonzero().get();
    let res = (|| -> io::Result<()> {
        let pidfd = rustix::process::pidfd_open(pid, PidfdFlags::empty())?;
        recv_sync_byte(ours.as_fd(), b'U', "CLONE_NEWUSER")?;
        if wait_readable(Some(pidfd.as_fd()), 0) {
            return Err(io::Error::other("sandbox-userns exited before map write"));
        }
        let map_text = crate::userns::format_id_map(m);
        for file in ["uid_map", "gid_map"] {
            let p = format!("/proc/{raw_pid}/{file}");
            std::fs::write(&p, &map_text)
                .map_err(|e| io::Error::new(e.kind(), format!("write {p}: {e}")))?;
        }
        let _ = rustix::io::write(&ours, b"M")?;
        recv_sync_byte(ours.as_fd(), b'R', "net/ipc/uts setup")?;
        if wait_readable(Some(pidfd.as_fd()), 0) {
            return Err(io::Error::other("sandbox-userns exited before pinning"));
        }
        for name in ["user", "net", "ipc", "uts"] {
            let target = dir.join(name);
            let src = format!("/proc/{raw_pid}/ns/{name}");
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&target)
                .and_then(|_| rustix::mount::mount_bind(&src, &target).map_err(io::Error::from))
                .map_err(|e| {
                    io::Error::new(e.kind(), format!("pin {src} -> {}: {e}", target.display()))
                })?;
        }
        crate::userns::write_sandbox_map_file(dir, m)?;
        let _ = rustix::io::write(&ours, b"D")?;
        let st = child.wait()?;
        if !st.success() {
            return Err(io::Error::other(format!("sandbox-userns exited with {st}")));
        }
        Ok(())
    })();
    if let Err(e) = res {
        drop(child.kill());
        drop(child.wait());
        unpin_sandbox_at(sb);
        return Err(e);
    }
    Ok(())
}

/// Child half of user-namespaced sandbox creation (`sandbox-userns` mode).
fn run_sandbox_userns_child(sock: BorrowedFd<'_>, hostname: &str) -> io::Result<()> {
    let inner = (|| -> io::Result<()> {
        step(
            "unshare CLONE_NEWUSER",
            sys::unshare_namespaces(UnshareFlags::NEWUSER),
        )?;
        let _ = rustix::io::write(sock, b"U")?;
        recv_sync_byte(sock, b'M', "uid_map/gid_map")?;
        step(
            "userns setgroups([])",
            rustix::thread::set_thread_groups(&[]),
        )?;
        step(
            "userns setgid(0)",
            rustix::thread::set_thread_gid(rustix::process::Gid::ROOT),
        )?;
        step(
            "userns setuid(0)",
            rustix::thread::set_thread_uid(rustix::process::Uid::ROOT),
        )?;
        step(
            "unshare net/ipc/uts in userns",
            sys::unshare_namespaces(
                UnshareFlags::NEWNET | UnshareFlags::NEWIPC | UnshareFlags::NEWUTS,
            ),
        )?;
        step("bring loopback lo UP", set_loopback_up())?;
        step(
            "sethostname",
            rustix::system::sethostname(hostname.as_bytes()),
        )?;
        let _ = rustix::io::write(sock, b"R")?;
        recv_sync_byte(sock, b'D', "parent pin ack")?;
        Ok(())
    })();
    if let Err(e) = &inner {
        let msg = e.to_string();
        let _ignored = rustix::io::write(
            sock,
            msg.as_bytes().get(..msg.len().min(500)).unwrap_or_default(),
        );
    }
    inner
}

/// `shareProcessNamespace` (`sandbox --share-pid`, run **last**, after every
/// other pin): creates the pod PID namespace and its resident reaper.
///
/// `unshare(CLONE_NEWPID)` (affects children only) and spawns
/// `/proc/self/exe pidns-init` ([`run_pidns_init`]) as PID 1 of the new
/// namespace with `stdin` = a `SOCK_SEQPACKET` control socket and null
/// `stdout`/`stderr` (rt's `output()` never waits on the reaper). While the
/// namespace holds **nothing but** the still-privileged reaper:
///
/// 1. with `leaf` (`--cgroup`, rt passes [`crate::ids::pidns_init_leaf`]):
///    creates that leaf fresh (an existing one is refused: a stale reaper is
///    never adopted), pins it and writes `pids.max = 1`, then moves the reaper
///    into it by pid (`cgroup.procs`, through the pin) — `StopPodSandbox`
///    `cgroup.kill`s exactly that leaf;
/// 2. receives the reaper's detached procfs (`SCM_RIGHTS`), opens the
///    namespace through `/proc/<pid>/ns/pid` proved live by the reaper's
///    pidfd before and after, refuses the caller's own (host) namespace and
///    requires the procfs to be that namespace's ([`validate_cloned_proc`]);
/// 3. bind-pins the verified namespace fd at `<dir>/pid` and re-verifies the
///    pin (`NSFS_MAGIC` + identity), attaches the procfs at `<dir>/proc`
///    (`move_mount`, fd-to-fd, onto a fresh directory created beneath the
///    pinned sandbox directory) and re-verifies it the same way;
/// 4. releases the reaper to confine itself and returns only once it
///    confirmed (`R`) — so no container can join the namespace before its
///    PID 1 is unprivileged — and is still alive.
///
/// Any failure `SIGKILL`s + reaps the reaper (the namespace dies with it),
/// unmounts both pins and removes the leaf. On success the launcher exits
/// without waiting: the reaper reparents to the anchor (subreaper).
///
/// # Errors
/// Any step above.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub fn pin_pod_pid_ns(dir: &Path, leaf: Option<&Path>, userns: bool) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    use rustix::mount::MoveMountFlags;
    let sb = rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let host_pid_ns = rustix::fs::open(
        "/proc/self/ns/pid",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    // `hostUsers: false`: the namespace is created by a stage that joined
    // the pod's pinned user namespace (Astra R1 P1-4), never by this
    // host-user-namespace launcher.
    let user_pin =
        if userns {
            Some(open_sandbox_user_pin(sb.as_fd())?.ok_or_else(|| {
                bad("shared pid: user-namespaced sandbox has no <sandbox>/user pin")
            })?)
        } else {
            None
        };
    let leaf = match leaf {
        Some(p) => Some(create_pidns_init_leaf(p)?),
        None => None,
    };
    let res = (|| -> io::Result<Reaper> {
        let (ours, theirs) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )?;
        let mut reaper = match user_pin {
            None => spawn_reaper_direct(theirs)?,
            Some(user) => spawn_reaper_in_userns(user, theirs)?,
        };
        let r = (|| -> io::Result<()> {
            let raw_pid = reaper.pid;
            let pidfd = &reaper.pidfd;
            if let Some(l) = &leaf {
                if let Some(d) = &l.dir {
                    step(
                        "move pod pid-namespace reaper into its leaf",
                        cgroup::join_pid_at(d, raw_pid),
                    )?;
                }
            }
            // Astra R2 P1-5: `raw_pid` was still the reaper while placed
            // (its parent — this launcher or the waiting `pidns-stage` —
            // has not reaped it); prove it is still alive, and only then
            // let the stage go.
            if wait_readable(Some(pidfd.as_fd()), 0) {
                return Err(io::Error::other(
                    "pidns-init exited before its cgroup placement was verified",
                ));
            }
            ReaperStage::release(&mut reaper.stage)?;
            if !wait_readable(Some(ours.as_fd()), INIT_STATUS_TIMEOUT_SECS * 1000) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "pidns-init did not hand over its procfs",
                ));
            }
            let proc_tree = match recv_launcher_record(ours.as_fd())? {
                Some(LauncherRecord::Msg(m, mut fds))
                    if m.op == Op::Launched && fds.count() == 1 =>
                {
                    fds.take1()
                        .ok_or_else(|| bad("pidns-init procfs fd missing"))?
                }
                Some(LauncherRecord::Error(msg)) => {
                    return Err(io::Error::other(format!("pidns-init: {msg}")));
                }
                Some(_) => return Err(bad("unexpected record from pidns-init")),
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "pidns-init exited before handing over its procfs",
                    ));
                }
            };
            let pdir = rustix::fs::open(
                format!("/proc/{raw_pid}"),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            if wait_readable(Some(pidfd.as_fd()), 0) {
                return Err(io::Error::other("pidns-init exited before pinning"));
            }
            let pid_ns = rustix::fs::openat(
                &pdir,
                "ns/pid",
                OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            if wait_readable(Some(pidfd.as_fd()), 0) {
                return Err(io::Error::other("pidns-init exited while pinning"));
            }
            drop(pdir);
            let ns_ident = fd_ident(pid_ns.as_fd())?;
            if ns_ident == fd_ident(host_pid_ns.as_fd())? {
                return Err(bad("pidns-init is not in a new PID namespace"));
            }
            check_pid_ns_owner(sb.as_fd(), pid_ns.as_fd())?;
            validate_cloned_proc(proc_tree.as_fd(), pid_ns.as_fd())?;
            // `<dir>/pid`: bind of the verified namespace fd itself.
            let pin = dir.join(PID_PIN_NAME);
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&pin)?;
            step(
                "pin pod pid namespace",
                rustix::mount::mount_bind(
                    format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&pid_ns)),
                    &pin,
                ),
            )?;
            let pinned = open_pid_ns_pin(sb.as_fd())?;
            if fd_ident(pinned.as_fd())? != ns_ident {
                return Err(bad("<sandbox>/pid does not pin the reaper's PID namespace"));
            }
            // `<dir>/proc`: the reaper's procfs, attached fd-to-fd.
            step(
                "mkdir <sandbox>/proc",
                rustix::fs::mkdirat(&sb, PROC_PIN_NAME, Mode::from_raw_mode(0o555)),
            )?;
            let target = rustix::fs::openat(
                &sb,
                PROC_PIN_NAME,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            step(
                "attach pod procfs",
                rustix::mount::move_mount(
                    proc_tree.as_fd(),
                    "",
                    target.as_fd(),
                    "",
                    MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH
                        | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
                ),
            )?;
            drop((target, proc_tree));
            let _ = rustix::io::write(&ours, b"D")?;
            recv_sync_byte(ours.as_fd(), b'R', "pidns-init confinement")?;
            if wait_readable(Some(pidfd.as_fd()), 0) {
                return Err(io::Error::other("pidns-init exited after confinement"));
            }
            // Re-verified through the pinned sandbox dir, as every container
            // launcher will open it — after the confinement, since the join
            // check requires the reaper's private mount namespace (Astra R2
            // P1-4) — and, with a leaf, exactly as readiness will (P1-3).
            drop(open_pod_pid_ns_and_proc(dir)?);
            verify_pod_pid_ns(dir, leaf.as_ref().map(|l| l.leaf.as_path()))?;
            Ok(())
        })();
        match r {
            Ok(()) => Ok(reaper),
            Err(e) => Err(reaper.kill(e)),
        }
    })();
    match res {
        // Never waited: the anchor (subreaper) inherits the reaper.
        Ok(reaper) => {
            drop(reaper);
            Ok(())
        }
        Err(e) => {
            unpin_pod_pid_ns_at(sb.as_fd());
            if let Some(l) = &leaf {
                l.rollback();
            }
            Err(e)
        }
    }
}

/// The pod PID-namespace reaper while [`pin_pod_pid_ns`] sets it up.
struct Reaper {
    /// Raw pid in the launcher's (host) PID namespace.
    pid: i32,
    /// pidfd of the reaper (never a reused pid).
    pidfd: OwnedFd,
    /// Our own child (host-user-namespace sandbox); `None` when the
    /// `pidns-stage` spawned it.
    child: Option<Child>,
    /// Astra R2 P1-5: the `pidns-stage` that spawned the reaper (userns
    /// path), still alive as the reaper's parent — so the reaper's pid can
    /// never be reaped and reused — until [`ReaperStage::release`] acks
    /// that the launcher placed it in its cgroup leaf and found its pidfd
    /// still alive. Only then does the stage exit (the reaper reparents to
    /// the anchor, which reaps it).
    stage: Option<ReaperStage>,
}

/// A live `pidns-stage` waiting for the launcher's placement ack.
struct ReaperStage {
    child: Child,
    /// The stage's `report` socket (its stdout): the ack (`A`) goes here;
    /// EOF tells the stage to kill + reap the reaper and exit.
    report: OwnedFd,
}

impl ReaperStage {
    /// Releases a waiting `pidns-stage` (`None`: the direct path, no-op):
    /// sends the placement ack and reaps the stage, which must exit
    /// cleanly. Call only once the reaper's `cgroup.procs` placement is
    /// written and its pidfd re-checked alive (Astra R2 P1-5).
    ///
    /// # Errors
    /// Ack write failure or a stage that failed.
    fn release(slot: &mut Option<Self>) -> io::Result<()> {
        let Some(mut st) = slot.take() else {
            return Ok(());
        };
        let sent = rustix::io::write(&st.report, b"A");
        drop(st.report);
        let status = st.child.wait()?;
        sent?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "pidns-stage exited with {status} after the placement ack"
            )));
        }
        Ok(())
    }
}

impl Reaper {
    /// `SIGKILL`s the reaper (its whole namespace dies with it) and, when it
    /// is our child, reaps it (a still-waiting stage reaps it instead: EOF
    /// on its `report` socket); returns `err`.
    fn kill(mut self, err: io::Error) -> io::Error {
        let _ignored =
            rustix::process::pidfd_send_signal(&self.pidfd, rustix::process::Signal::KILL);
        if let Some(c) = self.child.as_mut() {
            drop(c.wait());
        }
        if let Some(mut st) = self.stage.take() {
            drop(st.report);
            drop(st.child.wait());
        }
        err
    }
}

/// Host-user-namespace sandbox: `unshare(CLONE_NEWPID)` here (children
/// only) and spawn `pidns-init` as PID 1 of the new namespace, owned by the
/// host user namespace.
fn spawn_reaper_direct(control: OwnedFd) -> io::Result<Reaper> {
    sys::unshare_namespaces(UnshareFlags::NEWPID)?;
    let mut cmd = Command::new("/proc/self/exe");
    // argv[0] picks the launch role in the multicall `rustkube` binary.
    cmd.arg0(crate::LAUNCH_ARGV0);
    cmd.arg("pidns-init")
        .env_clear()
        .stdin(Stdio::from(control))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd.spawn()?;
    drop(cmd);
    let pid = Pid::from_child(&child);
    match rustix::process::pidfd_open(pid, PidfdFlags::empty()) {
        Ok(pidfd) => Ok(Reaper {
            pid: pid.as_raw_nonzero().get(),
            pidfd,
            child: Some(child),
            stage: None,
        }),
        Err(e) => Err(kill_child(&mut child, e.into())),
    }
}

/// Astra R1 P1-4, `hostUsers: false` + `shareProcessNamespace`: the pod PID
/// namespace must be owned by the pod's user namespace (so the pod's root
/// governs its own PID namespace / procfs and the host user namespace owns
/// nothing inside the pod). A forked stage — before `execve` — joins the
/// pinned `user` namespace (`setns`), becomes its root (`setgroups([])`,
/// `gid`/`uid` 0 of the pod = the mapped `host_start`), and unshares a mount
/// namespace (owned by the pod userns: the reaper's `fsopen("proc")` needs
/// `CAP_SYS_ADMIN` there; it is a slave copy, nothing propagates back) and
/// the PID namespace; it then execs `/proc/self/exe pidns-stage`
/// ([`run_pidns_stage`]), which spawns `pidns-init` as PID 1 and reports its
/// pidfd on a separate `report` socket. The launcher keeps doing every
/// host-privileged step itself (leaf, pins), and [`check_pid_ns_owner`]
/// later proves the ownership.
fn spawn_reaper_in_userns(user: OwnedFd, control: OwnedFd) -> io::Result<Reaper> {
    let (report, report_theirs) = rustix::net::socketpair(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )?;
    let mut cmd = Command::new("/proc/self/exe");
    // argv[0] picks the launch role in the multicall `rustkube` binary.
    cmd.arg0(crate::LAUNCH_ARGV0);
    cmd.arg("pidns-stage")
        .env_clear()
        .stdin(Stdio::from(control))
        .stdout(Stdio::from(report_theirs))
        .stderr(Stdio::null());
    let mut stage = sys::spawn_in_userns_new_pid_mnt(&mut cmd, user)?;
    drop(cmd);
    if !wait_readable(Some(report.as_fd()), INIT_STATUS_TIMEOUT_SECS * 1000) {
        return Err(kill_child(
            &mut stage,
            io::Error::new(
                io::ErrorKind::TimedOut,
                "pidns-stage did not report the pod pid-namespace reaper",
            ),
        ));
    }
    // Astra R2 P1-5: the stage is NOT reaped here — it stays the reaper's
    // parent (so the reaper's pid stays pinned even if it dies) until
    // `pin_pod_pid_ns` placed it in its leaf and acks.
    let pidfd = match recv_launcher_record(report.as_fd()) {
        Ok(Some(LauncherRecord::Msg(m, mut fds))) if m.op == Op::Launched && fds.count() == 1 => {
            fds.take1()
        }
        Ok(Some(LauncherRecord::Error(msg))) => {
            return Err(kill_child(
                &mut stage,
                io::Error::other(format!("pidns-stage: {msg}")),
            ));
        }
        Ok(_) => None,
        Err(e) => return Err(kill_child(&mut stage, e)),
    };
    let Some(pidfd) = pidfd else {
        return Err(kill_child(
            &mut stage,
            bad("pidns-stage did not report the reaper pidfd"),
        ));
    };
    let reaper = Reaper {
        pid: 0,
        pidfd,
        child: None,
        stage: Some(ReaperStage {
            child: stage,
            report,
        }),
    };
    match pidfd_pid(reaper.pidfd.as_fd()) {
        Ok(pid) => Ok(Reaper { pid, ..reaper }),
        Err(e) => Err(reaper.kill(e)),
    }
}

/// The pid of `pidfd`'s process in the caller's PID namespace (the `Pid:`
/// line of its `fdinfo`).
///
/// # Errors
/// Unreadable `fdinfo`, or the process already exited (`Pid: -1`).
fn pidfd_pid(pidfd: BorrowedFd<'_>) -> io::Result<i32> {
    let raw = std::os::fd::AsRawFd::as_raw_fd(&pidfd);
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{raw}"))?;
    let pid = info
        .lines()
        .find_map(|l| l.strip_prefix("Pid:"))
        .and_then(|v| v.trim().parse::<i32>().ok())
        .ok_or_else(|| bad("pidfd fdinfo has no Pid"))?;
    if pid <= 0 {
        return Err(io::Error::other(
            "pod pid-namespace reaper exited before pinning",
        ));
    }
    Ok(pid)
}

/// `pidns-stage` mode ([`spawn_reaper_in_userns`]): runs as root of the
/// pod user namespace whose `CLONE_NEWPID` was already unshared (children
/// only), so the `pidns-init` it spawns is PID 1 of a PID namespace the pod
/// user namespace owns. stdin is the reaper's control socket (inherited by
/// the reaper); stdout (`report`) carries one `Launched` record with the
/// reaper's pidfd (taken while it is still our child: never a reused pid).
/// Astra R2 P1-5: it then stays alive — the reaper's parent, never reaping
/// it, so its pid cannot be reused — until the launcher acks (`A` on
/// `report`) that the reaper is in its cgroup leaf and still alive, and
/// exits without waiting (the reaper reparents to the anchor). EOF or
/// anything else instead of the ack kills and reaps the reaper.
///
/// # Errors
/// Spawn / report failure (reported on `report`), or no ack.
pub fn run_pidns_stage(report: BorrowedFd<'_>) -> io::Result<()> {
    if rustix::process::getpid().as_raw_nonzero().get() == 1 {
        return Err(bad("pidns-stage must not be PID 1"));
    }
    let mut cmd = Command::new("/proc/self/exe");
    // argv[0] picks the launch role in the multicall `rustkube` binary.
    cmd.arg0(crate::LAUNCH_ARGV0);
    cmd.arg("pidns-init")
        .env_clear()
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd.spawn()?;
    let pidfd = match rustix::process::pidfd_open(Pid::from_child(&child), PidfdFlags::empty()) {
        Ok(fd) => fd,
        Err(e) => return Err(kill_child(&mut child, e.into())),
    };
    if let Err(e) = wire::send(report, &Msg::bare(Op::Launched), &[pidfd.as_fd()]) {
        return Err(kill_child(&mut child, e));
    }
    if let Err(e) = wait_placement_ack(report) {
        return Err(kill_child(&mut child, e));
    }
    drop(child);
    Ok(())
}

/// Astra R3 P1-1: blocks — with NO timeout — on `report` until the
/// launcher acks the reaper's cgroup placement (`A`), or disconnects (EOF:
/// it failed or crashed) / sends anything else / the read fails. The stage
/// therefore never kills (and reaps) the reaper while the launcher still
/// holds the socket and may yet place it; the launcher's own deadlines
/// bound the wait (it kills the stage or closes the socket).
///
/// # Errors
/// Anything but the ack.
fn wait_placement_ack(report: BorrowedFd<'_>) -> io::Result<()> {
    let mut buf = [0u8; 16];
    let n = loop {
        match rustix::io::read(report, &mut buf) {
            Err(rustix::io::Errno::INTR) => {}
            r => break r?,
        }
    };
    match buf.get(..n) {
        Some([b'A']) => Ok(()),
        Some([]) => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "launcher disconnected before acking the reaper placement",
        )),
        _ => Err(bad("unexpected record instead of the reaper placement ack")),
    }
}

/// Creates the reaper's cgroup leaf **fresh** (`EEXIST` is refused: a stale
/// reaper is never adopted), pins it and caps it at `pids.max = 1` (the
/// reaper never forks). The returned guard's rollback `cgroup.kill`s and
/// removes the leaf through the pin.
fn create_pidns_init_leaf(path: &Path) -> io::Result<LeafGuard> {
    std::fs::create_dir(path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "create pod pid-namespace reaper leaf {}: {e}",
                path.display()
            ),
        )
    })?;
    let mut guard = LeafGuard {
        leaf: path.to_path_buf(),
        dir: None,
        original: None,
    };
    let limited = cgroup::open_cgroup_dir(path).and_then(|d| {
        let d = guard.dir.insert(d);
        cgroup::apply_limits_at(
            d,
            &LeafLimits {
                pids_max: 1,
                ..LeafLimits::default()
            },
        )
    });
    if let Err(e) = limited {
        guard.rollback();
        return Err(e);
    }
    Ok(guard)
}

/// Detaches and removes `<dir>/proc` and `<dir>/pid` through the pinned
/// sandbox directory (idempotent); returns how many were unmounted.
fn unpin_pod_pid_ns_at(dir: BorrowedFd<'_>) -> usize {
    let mut errs = Vec::new();
    unpin_pod_pid_ns_checked(dir, &mut errs)
}

/// [`unpin_pod_pid_ns_at`], recording every failure in `errs`.
fn unpin_pod_pid_ns_checked(dir: BorrowedFd<'_>, errs: &mut Vec<String>) -> usize {
    [
        (PROC_PIN_NAME, rustix::fs::AtFlags::REMOVEDIR),
        (PID_PIN_NAME, rustix::fs::AtFlags::empty()),
    ]
    .into_iter()
    .filter(|(name, flags)| unpin_one_at(dir, name, *flags, errs))
    .count()
}

/// Astra R3 P2-1: releases the pin `name` beneath the pinned directory
/// `dir`: absent (`ENOENT`) is done; a pin on another device than `dir`
/// (an nsfs / procfs mount) is detached through
/// `/proc/self/fd/<dir>/<name>` (lazy; `EINVAL` = no longer a mount point);
/// then it is removed (`unlinkat(dir, name, flags)`, `ENOENT` fine). Every
/// other failure is recorded in `errs` — a pin that is still mounted or
/// still present is never reported released (a same-device bind mount
/// still fails the unlink with `EBUSY`). Returns whether a mount was
/// detached.
fn unpin_one_at(
    dir: BorrowedFd<'_>,
    name: &str,
    flags: rustix::fs::AtFlags,
    errs: &mut Vec<String>,
) -> bool {
    use std::os::fd::AsRawFd as _;
    let st = match rustix::fs::statat(dir, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(rustix::io::Errno::NOENT) => return false,
        Err(e) => {
            errs.push(format!("stat <sandbox>/{name}: {e}"));
            return false;
        }
    };
    let mounted = !rustix::fs::fstat(dir).is_ok_and(|d| d.st_dev == st.st_dev);
    let p = format!("/proc/self/fd/{}/{name}", dir.as_raw_fd());
    let unmounted = mounted
        && match rustix::mount::unmount(p.as_str(), UnmountFlags::DETACH | UnmountFlags::NOFOLLOW) {
            Ok(()) => true,
            Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOENT) => false,
            Err(e) => {
                errs.push(format!("unmount <sandbox>/{name}: {e}"));
                false
            }
        };
    match rustix::fs::unlinkat(dir, name, flags) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(e) => errs.push(format!("remove <sandbox>/{name}: {e}")),
    }
    unmounted
}

/// `pidns-init` mode ([`pin_pod_pid_ns`]'s child): PID 1 of a fresh pod PID
/// namespace. Creates that namespace's procfs (`fsopen("proc")` binds the
/// caller's **active** PID namespace) as a detached `nosuid,nodev,noexec`
/// mount and hands it over `sock`; after the parent pinned everything (`D`)
/// it confines itself for good ([`confine_pidns_init`]), confirms (`R`),
/// drops the control socket and sleeps forever — killed only by
/// `cgroup.kill` / `SIGKILL` from the host, which tears the whole pod PID
/// namespace down with it.
///
/// # Errors
/// Not PID 1, or any setup step; reported on `sock` before exiting.
pub fn run_pidns_init(sock: BorrowedFd<'_>) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    use rustix::mount::{FsMountFlags, FsOpenFlags, MountAttrFlags};
    if rustix::process::getpid().as_raw_nonzero().get() != 1 {
        return Err(bad("pidns-init must be PID 1 of a fresh PID namespace"));
    }
    let _ignored = rustix::process::setsid();
    let fs = step(
        "fsopen(proc)",
        rustix::mount::fsopen("proc", FsOpenFlags::FSOPEN_CLOEXEC),
    )?;
    step(
        "fsconfig(proc, create)",
        rustix::mount::fsconfig_create(&fs),
    )?;
    let mnt = step(
        "fsmount(proc)",
        rustix::mount::fsmount(
            &fs,
            FsMountFlags::FSMOUNT_CLOEXEC,
            MountAttrFlags::MOUNT_ATTR_NOSUID
                | MountAttrFlags::MOUNT_ATTR_NODEV
                | MountAttrFlags::MOUNT_ATTR_NOEXEC,
        ),
    )?;
    drop(fs);
    wire::send(sock, &Msg::bare(Op::Launched), &[mnt.as_fd()])?;
    drop(mnt);
    recv_sync_byte(sock, b'D', "pod pid namespace pins")?;
    let devnull = rustix::fs::open("/dev/null", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())?;
    let _ = crate::sys::release_clean_exe_pages(); // F-096: release while /proc is mounted.
    confine_pidns_init()?;
    let _ = rustix::io::write(sock, b"R")?;
    // The control socket (fd 0) is the last fd to the parent: drop it.
    let _ignored = rustix::stdio::dup2_stdin(&devnull);
    let _ignored = rustix::stdio::dup2_stdout(&devnull);
    let _ignored = rustix::stdio::dup2_stderr(&devnull);
    drop(devnull);
    loop {
        // No fds, no timeout: only `SIGKILL` ends this. `SIGCHLD` is
        // ignored (auto-reap), so nothing else ever interrupts it.
        let _ignored = rustix::event::poll(&mut [], None);
    }
}

/// Confines the pod PID-namespace reaper for good (all as PID 1, while
/// still root, in this order): a private mount namespace whose only mount
/// is an empty, read-only, `nosuid,nodev,noexec` tmpfs (`pivot_root` + lazy
/// unmount of the old root: `/proc/1/root|cwd|ns/mnt` show nothing of the
/// host), every capability dropped from the bounding set, groups /
/// gid / uid [`PIDNS_INIT_ID`], every remaining capability set emptied,
/// `no_new_privs`, non-dumpable (after the uid change, which resets it) and
/// `SIGCHLD` ignored ([`sys::ignore_sigchld`]); then verifies uid, gid,
/// capabilities and dumpability.
///
/// # Errors
/// Any step or verification.
fn confine_pidns_init() -> io::Result<()> {
    use rustix::mount::{FsMountFlags, FsOpenFlags, MountAttrFlags};
    // Read while `/proc` is still reachable (before the pivot).
    let last = last_cap();
    let fs = step(
        "fsopen(tmpfs)",
        rustix::mount::fsopen("tmpfs", FsOpenFlags::FSOPEN_CLOEXEC),
    )?;
    step(
        "fsconfig(tmpfs, size)",
        rustix::mount::fsconfig_set_string(&fs, "size", "4k"),
    )?;
    step(
        "fsconfig(tmpfs, mode)",
        rustix::mount::fsconfig_set_string(&fs, "mode", "0555"),
    )?;
    step(
        "fsconfig(tmpfs, create)",
        rustix::mount::fsconfig_create(&fs),
    )?;
    let root = step(
        "fsmount(tmpfs)",
        rustix::mount::fsmount(
            &fs,
            FsMountFlags::FSMOUNT_CLOEXEC,
            MountAttrFlags::MOUNT_ATTR_RDONLY
                | MountAttrFlags::MOUNT_ATTR_NOSUID
                | MountAttrFlags::MOUNT_ATTR_NODEV
                | MountAttrFlags::MOUNT_ATTR_NOEXEC,
        ),
    )?;
    drop(fs);
    // A private mount namespace whose ONLY mount is that empty tmpfs (never
    // a chroot inside the host's mount tree): every container of the pod can
    // name `/proc/1/ns/mnt`, and one holding `CAP_SYS_ADMIN` +
    // `CAP_SYS_PTRACE` could `setns` into the reaper's mount namespace — it
    // must not contain the host's (or a copy of the host's) mounts.
    // `MS_REC | MS_PRIVATE` first: nothing below propagates to the host.
    step(
        "unshare(CLONE_NEWNS)",
        sys::unshare_namespaces(UnshareFlags::NEWNS),
    )?;
    step(
        "make / rprivate",
        rustix::mount::mount_change(
            "/",
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        ),
    )?;
    step(
        "attach empty root",
        rustix::mount::move_mount(
            &root,
            "",
            rustix::fs::CWD,
            "/proc",
            rustix::mount::MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
        ),
    )?;
    drop(root);
    step("chdir(empty root)", rustix::process::chdir("/proc"))?;
    step(
        "pivot_root(empty root)",
        rustix::process::pivot_root(".", "."),
    )?;
    step(
        "detach the old root",
        rustix::mount::unmount(".", UnmountFlags::DETACH),
    )?;
    step("chdir(/)", rustix::process::chdir("/"))?;
    for bit in 0..=last {
        let cap = CapabilitySet::from_bits_retain(1u64 << bit);
        step(
            "drop bounding capability",
            rustix::thread::remove_capability_from_bounding_set(cap),
        )?;
    }
    let id_gid = rustix::process::Gid::from_raw(PIDNS_INIT_ID);
    let id_uid = rustix::process::Uid::from_raw(PIDNS_INIT_ID);
    step("setgroups([])", rustix::thread::set_thread_groups(&[]))?;
    step("setgid", rustix::thread::set_thread_gid(id_gid))?;
    step("setuid", rustix::thread::set_thread_uid(id_uid))?;
    step(
        "capset(empty)",
        rustix::thread::set_capabilities(
            None,
            CapabilitySets {
                effective: CapabilitySet::empty(),
                permitted: CapabilitySet::empty(),
                inheritable: CapabilitySet::empty(),
            },
        ),
    )?;
    step("no_new_privs", rustix::thread::set_no_new_privs(true))?;
    step(
        "set non-dumpable",
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable),
    )?;
    step("ignore SIGCHLD", sys::ignore_sigchld())?;
    let caps = step("capget", rustix::thread::capabilities(None))?;
    if rustix::process::getuid() != id_uid
        || rustix::process::geteuid() != id_uid
        || rustix::process::getgid() != id_gid
        || rustix::process::getegid() != id_gid
        || !caps.effective.is_empty()
        || !caps.permitted.is_empty()
        || !caps.inheritable.is_empty()
        || !rustix::thread::no_new_privs().unwrap_or(false)
    {
        return Err(bad("pidns-init kept privileges after confinement"));
    }
    expect_nondumpable("after pidns-init confinement")
}

/// Astra R4 P1-5: the `--sandbox` value rt passes to `rustkube-launch
/// sandbox` together with the sandbox directory it created beneath its
/// pinned run dir as the launcher's **stdin**: every pin path
/// (`<dir>/<ns>`) then resolves through that very descriptor (the
/// `/proc/self/fd/0` magic link), never through a pathname walk of the run
/// dir. The trailing `.` keeps `O_NOFOLLOW` opens of the directory itself
/// working.
pub const SANDBOX_STDIN_DIR: &str = "/proc/self/fd/0/.";

/// `sandbox` mode: [`run_sandbox`], then (`--share-pid`) [`pin_pod_pid_ns`].
/// The sandbox directory is pinned first (for [`SANDBOX_STDIN_DIR`]: stdin
/// must BE a directory) and any failure undoes every pin through that
/// pinned descriptor ([`unpin_sandbox_at`]); rt rolls back too.
fn run_sandbox_mode(d: &Path, spec: &LaunchSpec) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    if d == Path::new(SANDBOX_STDIN_DIR) {
        let st = rustix::fs::fstat(io::stdin())?;
        if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::Directory {
            return Err(bad(
                "--sandbox /proc/self/fd/0/.: stdin is not the pinned sandbox directory",
            ));
        }
    }
    let sb = rustix::fs::open(
        d,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let res = run_sandbox(
        d,
        spec.hostname.as_deref().unwrap_or("pod"),
        spec.iso(),
        spec.userns,
        spec.host_network,
        spec.host_ipc,
    )
    .and_then(|()| {
        if !spec.share_pid {
            return Ok(());
        }
        // Astra R1 P1-6: never a silent fallback to the host PID namespace.
        if spec.iso() != Isolation::Full {
            return Err(bad("shareProcessNamespace requires --isolation full"));
        }
        // Last: the pod PID namespace + its reaper.
        pin_pod_pid_ns(d, spec.cgroup.as_deref(), spec.userns.is_some())
    });
    if res.is_err() {
        unpin_sandbox_at(sb.as_fd());
    }
    res
}

/// Unmounts and removes the sandbox's ns pins (idempotent); returns pins removed.
/// A `hostNetwork` (`hostIPC`) sandbox has no `net` (`ipc`) pin: that entry is
/// an `ENOENT` no-op (never the host's namespace — only `<dir>/<ns>` is ever
/// touched). A `shareProcessNamespace` sandbox's `<dir>/proc` procfs and
/// `<dir>/pid` pin go first (the reaper itself is `cgroup.kill`ed by rt).
pub fn unpin_sandbox(dir: &Path) -> usize {
    let mut n = 0;
    let proc_dir = dir.join(PROC_PIN_NAME);
    if rustix::mount::unmount(&proc_dir, UnmountFlags::DETACH | UnmountFlags::NOFOLLOW).is_ok() {
        n += 1;
    }
    drop(std::fs::remove_dir(&proc_dir));
    for name in [
        PID_PIN_NAME,
        "net",
        "ipc",
        "uts",
        crate::userns::USERNS_PIN_NAME,
    ] {
        let p = dir.join(name);
        if rustix::mount::unmount(&p, UnmountFlags::DETACH | UnmountFlags::NOFOLLOW).is_ok() {
            n += 1;
        }
        drop(std::fs::remove_file(&p));
    }
    drop(std::fs::remove_file(
        dir.join(crate::userns::USERNS_MAP_FILE),
    ));
    drop(std::fs::remove_file(dir.join(".userns.map.tmp")));
    n
}

/// [`unpin_sandbox`] strictly through the PINNED sandbox directory `dir`
/// (never a pathname walk from the run dir): each nsfs bind mount is
/// detached through `/proc/self/fd/<dir>/<ns>` — the magic link resolves to
/// the pinned directory itself — and its pin file removed with
/// `unlinkat(dir, <ns>)`. Returns how many namespaces were unmounted.
pub fn unpin_sandbox_at(dir: BorrowedFd<'_>) -> usize {
    match unpin_sandbox_at_checked(dir) {
        Ok(n) | Err((n, _)) => n,
    }
}

/// Astra R3 P2-1: [`unpin_sandbox_at`] that reports failures: `Ok(n)` only
/// once every pin (and the userns map files) is provably gone; otherwise
/// `Err((n, why))` listing each pin that failed to unmount or unlink, so
/// the caller keeps the sandbox queued for a retry.
///
/// # Errors
/// `(unmounted, description)` of the failed pins.
pub fn unpin_sandbox_at_checked(dir: BorrowedFd<'_>) -> Result<usize, (usize, String)> {
    let mut errs = Vec::new();
    let mut n = unpin_pod_pid_ns_checked(dir, &mut errs);
    for name in ["net", "ipc", "uts", crate::userns::USERNS_PIN_NAME] {
        n += usize::from(unpin_one_at(
            dir,
            name,
            rustix::fs::AtFlags::empty(),
            &mut errs,
        ));
    }
    for name in [crate::userns::USERNS_MAP_FILE, ".userns.map.tmp"] {
        match rustix::fs::unlinkat(dir, name, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(e) => errs.push(format!("remove <sandbox>/{name}: {e}")),
        }
    }
    if errs.is_empty() {
        Ok(n)
    } else {
        Err((n, errs.join("; ")))
    }
}

/// Binary entry point: dispatches on the mode word; returns the process exit code.
#[must_use]
pub fn main_with_args(mut args: impl Iterator<Item = OsString>) -> u8 {
    let mode = args.next().unwrap_or_default();
    let spec = match LaunchSpec::parse(args) {
        Ok(s) if s.devcg_attached && mode.to_str() != Some("init") => {
            drop(writeln!(
                io::stderr(),
                "rustkube-launch: --devcg-attached is set by the launcher for init only"
            ));
            return 2;
        }
        Ok(s) => s,
        Err(e) => {
            drop(writeln!(io::stderr(), "rustkube-launch: {e}"));
            return 2;
        }
    };
    let res = match mode.to_str() {
        Some("container") => run_container(io::stdin().as_fd(), &spec),
        Some("exec") => run_exec(io::stdin().as_fd(), &spec),
        Some("exec-relay") => run_exec_relay(io::stdin().as_fd(), io::stdout().as_fd(), &spec),
        Some("init") => return run_init(&spec),
        Some("sandbox") => match &spec.sandbox {
            Some(d) => run_sandbox_mode(d, &spec),
            None => Err(bad("sandbox needs --sandbox DIR")),
        },
        Some("pidns-init") => run_pidns_init(io::stdin().as_fd()),
        Some("pidns-stage") => run_pidns_stage(io::stdout().as_fd()),
        Some("sandbox-userns") => run_sandbox_userns_child(
            io::stdin().as_fd(),
            spec.hostname.as_deref().unwrap_or("pod"),
        ),
        Some("clone-proc") => run_clone_proc(io::stdin().as_fd()),
        _ => Err(bad(
            "usage: rustkube-launch container|exec|sandbox [FLAGS] [-- ARGV]",
        )),
    };
    match res {
        Ok(()) => 0,
        Err(e) => {
            if mode.to_str() == Some("pidns-stage") {
                // Its launcher reads the report socket (stdout); stdin is
                // the reaper's control socket.
                report_launch_error(io::stdout().as_fd(), &e);
            }
            // P1-7: rt reads this structured report instead of a bare EOF.
            if matches!(
                mode.to_str(),
                Some("container" | "exec" | "exec-relay" | "clone-proc" | "pidns-init")
            ) {
                report_launch_error(io::stdin().as_fd(), &e);
            }
            drop(writeln!(io::stderr(), "rustkube-launch: {e}"));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn status_pair() -> (OwnedFd, OwnedFd) {
        rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap()
    }

    /// F-301 s1b: the kernel rejecting the program is an ERROR that says no
    /// host setting fixes it; the host refusing `bpf(2)` is a WARN with the fix.
    #[test]
    fn device_cgroup_warning_is_louder_on_kernel_rejection() {
        let e = |n| io::Error::new(io::Error::from_raw_os_error(n).kind(), "attach");
        for n in [libc::EINVAL, libc::E2BIG] {
            let w = LeafGuard::device_cgroup_warning(&e(n));
            assert!(w.starts_with("rustkube-launch: ERROR "), "{w}");
            assert!(w.contains("not a host setting"), "{w}");
        }
        for n in [libc::EPERM, libc::ENOSYS, libc::EACCES] {
            let w = LeafGuard::device_cgroup_warning(&e(n));
            assert!(w.starts_with("rustkube-launch: WARN "), "{w}");
            assert!(w.contains("allow bpf(2)"), "{w}");
        }
    }

    /// F-340 regression (the reboot case): a sandbox directory that survived
    /// a reboot on a persistent run dir keeps its pin FILES, but their nsfs
    /// bind mounts are gone. Joining it must fail closed with the step and
    /// the pin named, never a bare `EINVAL` from `setns` (rc16/rc17:
    /// "launcher setup failed: Invalid argument (os error 22)"), and never
    /// fall back to the caller's (host) namespaces.
    #[test]
    fn f340_join_sandbox_with_dead_pins_names_the_step() {
        let dir = std::env::temp_dir().join(format!(
            "rk-f340-join-{}-{}",
            std::process::id(),
            crate::util::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        for (ns, _) in SANDBOX_NAMESPACES {
            std::fs::write(dir.join(ns), b"").unwrap();
        }
        let net_before = std::fs::read_link("/proc/self/ns/net").unwrap();
        let e = join_sandbox(&dir, false, false).unwrap_err();
        let msg = e.to_string();
        assert_ne!(
            e.raw_os_error(),
            Some(libc::EINVAL),
            "bare setns EINVAL: {msg}"
        );
        assert!(
            msg.contains("join sandbox net namespace")
                && msg.contains("<sandbox>/net")
                && msg.contains("not a live namespace pin"),
            "{msg}"
        );
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{msg}");
        assert_eq!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            net_before,
            "never joined anything"
        );
        // `hostNetwork` + `hostIPC`: `uts` is still pinned, still checked.
        let msg = join_sandbox(&dir, true, true).unwrap_err().to_string();
        assert!(msg.contains("<sandbox>/uts"), "{msg}");
        // A missing pin names the step too.
        std::fs::remove_file(dir.join("net")).unwrap();
        let msg = join_sandbox(&dir, false, false).unwrap_err().to_string();
        assert!(
            msg.contains("join sandbox net namespace: <sandbox>/net open"),
            "{msg}"
        );
        // A symlinked pin is never followed.
        std::os::unix::fs::symlink("/proc/self/ns/net", dir.join("net")).unwrap();
        let msg = join_sandbox(&dir, false, false).unwrap_err().to_string();
        assert!(msg.contains("<sandbox>/net open"), "{msg}");
        let sb = rustix::fs::open(
            &dir,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        assert!(verify_sandbox_pins_at(sb.as_fd(), true, true).is_err());
        drop(std::fs::remove_dir_all(&dir));
    }

    /// F-340: [`verify_ns_pin`] accepts a live nsfs fd of the right type only.
    #[test]
    fn f340_verify_ns_pin_checks_nsfs_and_type() {
        let open = |p: &str| {
            rustix::fs::open(
                p,
                rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .unwrap()
        };
        let net = open("/proc/self/ns/net");
        verify_ns_pin(net.as_fd(), "net", LinkNameSpaceType::Network).unwrap();
        let msg = verify_ns_pin(
            net.as_fd(),
            "ipc",
            LinkNameSpaceType::InterProcessCommunication,
        )
        .unwrap_err()
        .to_string();
        assert!(msg.contains("is a namespace of type"), "{msg}");
        let uts = open("/proc/self/ns/uts");
        verify_ns_pin(
            uts.as_fd(),
            "uts",
            LinkNameSpaceType::HostNameAndNISDomainName,
        )
        .unwrap();
        let plain = open("/proc/self/status");
        let msg = verify_ns_pin(plain.as_fd(), "net", LinkNameSpaceType::Network)
            .unwrap_err()
            .to_string();
        assert!(msg.contains("not a live namespace pin"), "{msg}");
    }

    /// The relay's one status send never blocks and never raises `SIGPIPE`:
    /// a reader that is gone (`EPIPE`) or a full socket (`EAGAIN`) only
    /// drops the status (this test process would die of `SIGPIPE`, or hang,
    /// otherwise); a live reader gets exactly one record.
    #[test]
    fn exit_status_relay_never_blocks_or_raises_sigpipe() {
        let id = ContainerId::new("c-relay").unwrap();
        let (r, w) = status_pair();
        assert!(relay_exit_status(w.as_fd(), id, 42, 7 << 8));
        let (m, fds) = wire::recv(&r).unwrap().unwrap();
        assert_eq!(fds.count(), 0);
        assert_eq!(
            (m.op, m.id, m.pid, m.status),
            (EXEC_STATUS_RECORD, id, 42, Some(7 << 8))
        );

        // Reader gone: EPIPE, MSG_NOSIGNAL.
        let (r, w) = status_pair();
        drop(r);
        assert!(!relay_exit_status(w.as_fd(), id, 42, 0));

        // Reader alive but never reading, socket full: EAGAIN, not a hang.
        let (r, w) = status_pair();
        crate::util::set_nonblocking(&w).unwrap();
        let filler = Msg::for_id(EXEC_STATUS_RECORD, id, 1);
        while wire::send(&w, &filler, &[]).is_ok() {}
        assert!(!relay_exit_status(w.as_fd(), id, 42, 0));
        drop(r);
    }

    /// The relay bits never collide with the existing `Launched.aux` /
    /// `Entry.aux` meanings (bit 0 `tty`, bit 1 nondumpable-verified).
    #[test]
    fn exit_relay_bits_are_distinct() {
        assert_eq!(EXEC_STATUS_RELAY & (1 | EXEC_NONDUMPABLE_VERIFIED), 0);
        assert_eq!(EXEC_RELAY_REQUEST, 1);
        assert_ne!(EXEC_STATUS_RECORD, COMMIT);
    }
    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    /// F-298(b): the host `/dev` walk keeps char/block nodes (never the
    /// skipped `pts`/`ptmx`/`console`, never a symlink) and **counts** what a
    /// cap leaves out instead of dropping it silently; no root needed.
    #[test]
    fn host_device_nodes_skip_and_count_past_the_cap() {
        use std::os::unix::fs::FileTypeExt as _;
        let dev = Path::new("/dev");
        let (all, over) = host_device_nodes(dev, usize::MAX);
        assert_eq!(over, 0);
        assert!(all.iter().any(|p| p == Path::new("null")), "{all:?}");
        for p in &all {
            let top = p.iter().next().and_then(|c| c.to_str()).unwrap_or_default();
            assert!(!HOST_DEV_SKIP.contains(&top), "skipped entry walked: {p:?}");
            let ft = std::fs::symlink_metadata(dev.join(p)).unwrap().file_type();
            assert!(ft.is_char_device() || ft.is_block_device(), "{p:?}");
        }
        let mut sorted = all.clone();
        sorted.sort();
        assert_eq!(all, sorted);
        let (one, over) = host_device_nodes(dev, 1);
        assert_eq!(one.len(), 1);
        assert_eq!(over, all.len() - 1, "every node past the cap is counted");
        let (none, over) = host_device_nodes(dev, 0);
        assert!(none.is_empty());
        assert_eq!(over, all.len());
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "rk-launch-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn lm(source_root: &Path, sub_path: &str) -> LaunchMount {
        use std::os::unix::fs::MetadataExt;
        LaunchMount {
            source_root: source_root.to_path_buf(),
            sub_path: sub_path.to_owned(),
            container_path: PathBuf::from("/mnt/x"),
            read_only: true,
            subpath_symlinks_beneath: false,
            root_identity: Some(
                std::fs::symlink_metadata(source_root).map_or((0, 0), |m| (m.dev(), m.ino())),
            ),
            host_path: false,
            propagation: Default::default(),
            devices: false,
            source_fd: false,
            non_recursive_read_only: false,
        }
    }

    fn ident(p: &Path) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(p).unwrap();
        (m.dev(), m.ino())
    }

    /// P0-1: the launcher re-opens every source strictly descriptor-relative
    /// under `--volume-root`; symlink escapes planted inside a (shared,
    /// writable) volume are rejected at launch time, never followed.
    #[test]
    fn mount_source_symlink_escapes_are_rejected_at_launch() {
        use std::os::unix::fs::symlink;
        let base = scratch("src");
        let vroot = base.join("pods");
        let vol = vroot.join("uid-1/volumes/kubernetes.io~empty-dir/shared");
        std::fs::create_dir_all(vol.join("dir")).unwrap();
        std::fs::write(vol.join("dir/file"), b"ok").unwrap();
        let host_secret = base.join("host-secret");
        std::fs::create_dir_all(&host_secret).unwrap();
        symlink(&host_secret, vol.join("abs-escape")).unwrap();
        symlink("../../../../../host-secret", vol.join("rel-escape")).unwrap();
        symlink("dir", vol.join("in-tree")).unwrap();
        symlink("/etc", vol.join("dir/etc")).unwrap();

        // Plain sub_path and the whole root open fine.
        let pin = PinnedVolumeRoot::pin(&vroot).unwrap();
        let vr = &pin;
        open_mount_source(vr, &lm(&vol, "dir/file")).unwrap();
        open_mount_source(vr, &lm(&vol, "")).unwrap();
        // Identity pinning: matching passes, any other inode fails.
        let mut m = lm(&vol, "dir");
        m.root_identity = Some(ident(&vol));
        open_mount_source(vr, &m).unwrap();
        m.root_identity = Some(ident(&host_secret));
        let e = open_mount_source(vr, &m).unwrap_err();
        assert!(e.to_string().contains("identity"), "{e}");

        // Escapes and any symlink on a writable volume: rejected.
        for sub in [
            "abs-escape",
            "rel-escape",
            "in-tree/file",
            "dir/etc",
            "dir/etc/passwd",
        ] {
            let e = open_mount_source(vr, &lm(&vol, sub)).unwrap_err();
            assert!(
                e.to_string().contains("RESOLVE_NO_SYMLINKS") || e.to_string().contains("escape"),
                "{sub}: {e}"
            );
        }
        // Atomic-writer policy: in-tree symlinks resolve, escapes still fail.
        let mut beneath = lm(&vol, "in-tree/file");
        beneath.subpath_symlinks_beneath = true;
        open_mount_source(vr, &beneath).unwrap();
        for sub in ["abs-escape", "rel-escape", "dir/etc/passwd"] {
            beneath.sub_path = sub.to_owned();
            let e = open_mount_source(vr, &beneath).unwrap_err();
            assert!(e.to_string().contains("escapes"), "{sub}: {e}");
        }
        // Lexical `..` never reaches the kernel.
        for sub in ["../x", "dir/../../x", "/etc", "a//b", "./dir"] {
            assert!(open_mount_source(vr, &lm(&vol, sub)).is_err(), "{sub}");
        }
        // source_root outside --volume-root, equal to it, or through a
        // symlinked component: rejected.
        assert!(open_mount_source(vr, &lm(&host_secret, "")).is_err());
        assert!(open_mount_source(vr, &lm(&vroot, "")).is_err());
        // P1-1/P1-4: identity is mandatory (a legacy path-only grant).
        let mut legacy = lm(&vol, "");
        legacy.root_identity = None;
        let e = open_mount_source(vr, &legacy).unwrap_err();
        assert!(e.to_string().contains("fresh kubelet authorization"), "{e}");
        symlink(&host_secret, vroot.join("uid-2")).unwrap();
        let e = open_mount_source(vr, &lm(&vroot.join("uid-2"), "")).unwrap_err();
        assert!(e.to_string().contains("RESOLVE_NO_SYMLINKS"), "{e}");
        std::fs::remove_dir_all(&base).unwrap();
    }

    fn open_dir(p: &Path) -> OwnedFd {
        rustix::fs::open(
            p,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap()
    }

    #[test]
    fn nonroot_mount_parents_ignore_service_umask() {
        use std::os::unix::fs::PermissionsExt;
        const CHILD: &str = "RK_LAUNCH_UMASK_CHILD";
        if std::env::var_os(CHILD).is_none() {
            // The test runner has other threads sharing the process umask.
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "launch::tests::nonroot_mount_parents_ignore_service_umask",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("mount parent modes checked"));
            return;
        }
        let _old = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
        let base = scratch("umask");
        let root = open_dir(&base);
        std::fs::create_dir(base.join("private")).unwrap();
        set_container_umask();
        let path = Path::new("/var/run/secrets/kubernetes.io/serviceaccount");
        open_mount_target(root.as_fd(), path, true).unwrap();
        for part in path
            .strip_prefix("/")
            .unwrap()
            .ancestors()
            .filter(|p| !p.as_os_str().is_empty())
        {
            let mode = base.join(part).metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755, "{part:?}");
        }
        open_mount_target(root.as_fd(), Path::new("/private/new"), true).unwrap();
        let private = base
            .join("private")
            .metadata()
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(private & 0o777, 0o700);
        std::fs::remove_dir_all(base).unwrap();
        println!("mount parent modes checked");
    }

    /// P1-1: destinations resolving to `/` are rejected; creation never walks
    /// a symlink onto the host (absolute and `..` targets are clamped to the
    /// rootfs).
    #[test]
    fn mount_target_rejects_root_and_clamps_symlink_escapes() {
        use std::os::unix::fs::symlink;
        let base = scratch("dst");
        let root = base.join("rootfs");
        let host = base.join("host");
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(&host).unwrap();
        symlink("/", root.join("to-root")).unwrap();
        symlink("../../..", root.join("dotdot")).unwrap();
        symlink(&host, root.join("abs-host")).unwrap();
        symlink("../../host", root.join("etc/rel-host")).unwrap();
        let rootfs = open_dir(&root);

        for d in ["/to-root", "/dotdot", "/etc/.."] {
            let e = open_mount_target(rootfs.as_fd(), Path::new(d), true).unwrap_err();
            assert!(
                e.to_string().contains("container root") || e.to_string().contains("normalized"),
                "{d}: {e}"
            );
        }
        // An escaping parent whose clamped in-root target does not exist is a
        // dangling link: fail closed, nothing created anywhere.
        assert!(open_mount_target(rootfs.as_fd(), Path::new("/abs-host/new/dir"), true).is_err());
        assert!(open_mount_target(rootfs.as_fd(), Path::new("/etc/rel-host/f"), false).is_err());
        assert_eq!(
            std::fs::read_dir(&host).unwrap().count(),
            0,
            "host was written"
        );
        // Escaping parents are clamped into the rootfs: the host dir stays empty.
        let clamped = root.join(host.strip_prefix("/").unwrap());
        std::fs::create_dir_all(&clamped).unwrap();
        std::fs::create_dir_all(root.join("host")).unwrap();
        open_mount_target(rootfs.as_fd(), Path::new("/abs-host/new/dir"), true).unwrap();
        open_mount_target(rootfs.as_fd(), Path::new("/etc/rel-host/f"), false).unwrap();
        assert_eq!(
            std::fs::read_dir(&host).unwrap().count(),
            0,
            "host was written"
        );
        assert!(clamped.join("new/dir").is_dir());
        assert!(root.join("host/f").is_file());
        // A dangling escaping final symlink is never created through.
        symlink(host.join("planted"), root.join("etc/resolv.conf")).unwrap();
        let fd = open_mount_target(rootfs.as_fd(), Path::new("/etc/resolv.conf"), false);
        assert!(!host.join("planted").exists());
        drop(fd);
        // Type mismatches fail closed.
        std::fs::write(root.join("etc/hosts"), b"").unwrap();
        assert!(open_mount_target(rootfs.as_fd(), Path::new("/etc/hosts"), true).is_err());
        assert!(open_mount_target(rootfs.as_fd(), Path::new("/etc"), false).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// P1-1: `--volume-root` is pinned by a symlink-refusing walk from `/`:
    /// a symlink in **any** component is rejected, the pinned fd keeps naming
    /// the original directory after the path is swapped for a symlink, and a
    /// handed-over fd must match the recorded identity.
    #[test]
    fn volume_root_pin_refuses_symlinked_components() {
        use std::os::unix::fs::symlink;
        let base = scratch("pin");
        let real = base.join("real");
        let vroot = real.join("pods");
        let vol = vroot.join("u1/volumes/kubernetes.io~empty-dir/v");
        std::fs::create_dir_all(&vol).unwrap();
        symlink(&real, base.join("link")).unwrap();
        // A symlinked intermediate component and a symlinked final one.
        let e = PinnedVolumeRoot::pin(&base.join("link/pods")).unwrap_err();
        assert!(e.to_string().contains("RESOLVE_NO_SYMLINKS"), "{e}");
        symlink(&vroot, base.join("pods-link")).unwrap();
        assert!(PinnedVolumeRoot::pin(&base.join("pods-link")).is_err());
        assert!(PinnedVolumeRoot::pin(Path::new("/")).is_err());
        assert!(PinnedVolumeRoot::pin(Path::new("rel/pods")).is_err());
        assert!(PinnedVolumeRoot::pin(&base.join("missing")).is_err());

        let pin = PinnedVolumeRoot::pin(&vroot).unwrap();
        assert_eq!(pin.ident(), ident(&vroot));
        // Replace a component of the configured path by a symlink to an
        // attacker tree with the same layout: a fresh pin is refused, and
        // the retained pin still resolves only the original volume.
        let evil = base.join("evil");
        std::fs::create_dir_all(evil.join("pods/u1/volumes/kubernetes.io~empty-dir/v")).unwrap();
        std::fs::rename(&real, base.join("real.moved")).unwrap();
        symlink(&evil, &real).unwrap();
        let e = PinnedVolumeRoot::pin(&vroot).unwrap_err();
        assert!(e.to_string().contains("RESOLVE_NO_SYMLINKS"), "{e}");
        let moved_vol = base.join("real.moved/pods/u1/volumes/kubernetes.io~empty-dir/v");
        let mut m = lm(&vol, "");
        m.root_identity = Some(ident(&moved_vol));
        let fd = open_mount_source(&pin, &m).unwrap();
        assert_eq!(
            {
                let st = rustix::fs::fstat(&fd).unwrap();
                (st.st_dev, st.st_ino)
            },
            ident(&moved_vol)
        );
        // Adopting a handed-over fd: type and identity are verified.
        let dup = pin.fd().try_clone_to_owned().unwrap();
        PinnedVolumeRoot::adopt(&vroot, dup, pin.ident()).unwrap();
        let dup = pin.fd().try_clone_to_owned().unwrap();
        assert!(PinnedVolumeRoot::adopt(&vroot, dup, (1, 2)).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// P1-1: the pinned fd travels rt -> launcher -> init over `SCM_RIGHTS`
    /// with the matching id; anything else is refused.
    #[test]
    fn volume_root_handoff_over_control_socket() {
        let base = scratch("handoff");
        let vroot = base.join("pods");
        std::fs::create_dir_all(&vroot).unwrap();
        let pin = PinnedVolumeRoot::pin(&vroot).unwrap();
        let id = ContainerId::new("c1").unwrap();
        let spec = LaunchSpec {
            id: Some(id),
            volume_root: Some(vroot),
            volume_root_ident: Some(pin.ident()),
            ..LaunchSpec::default()
        };
        let pair = || {
            rustix::net::socketpair(
                rustix::net::AddressFamily::UNIX,
                rustix::net::SocketType::SEQPACKET,
                rustix::net::SocketFlags::CLOEXEC,
                None,
            )
            .unwrap()
        };
        let (a, b) = pair();
        wire::send(&a, &Msg::for_id(VOLUME_ROOT_HANDOFF, id, 0), &[pin.fd()]).unwrap();
        let got = receive_volume_root(b.as_fd(), &spec, id).unwrap();
        assert_eq!(got.ident(), pin.ident());
        // Wrong id, no fd, wrong identity, EOF: refused.
        let other = ContainerId::new("c2").unwrap();
        let (a, b) = pair();
        wire::send(&a, &Msg::for_id(VOLUME_ROOT_HANDOFF, other, 0), &[pin.fd()]).unwrap();
        assert!(receive_volume_root(b.as_fd(), &spec, id).is_err());
        let (a, b) = pair();
        wire::send(&a, &Msg::for_id(VOLUME_ROOT_HANDOFF, id, 0), &[]).unwrap();
        assert!(receive_volume_root(b.as_fd(), &spec, id).is_err());
        let (a, b) = pair();
        let foreign = rustix::fs::open(
            &base,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        wire::send(
            &a,
            &Msg::for_id(VOLUME_ROOT_HANDOFF, id, 0),
            &[foreign.as_fd()],
        )
        .unwrap();
        let e = receive_volume_root(b.as_fd(), &spec, id).unwrap_err();
        assert!(e.to_string().contains("--volume-root-ident"), "{e}");
        let (a, b) = pair();
        drop(a);
        assert!(receive_volume_root(b.as_fd(), &spec, id).is_err());
        let mut no_ident = spec;
        no_ident.volume_root_ident = None;
        assert!(receive_volume_root(b.as_fd(), &no_ident, id).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// P1-7: a failing launcher's structured setup error reaches rt verbatim
    /// (bounded, UTF-8 safe) and is told apart from protocol records.
    #[test]
    fn launch_error_reports_round_trip() {
        let (a, b) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let cause = io::Error::new(
            io::ErrorKind::InvalidInput,
            "container setup failed: open mount source: open mount sub_path \
             (RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS): ELOOP",
        );
        report_launch_error(a.as_fd(), &cause);
        let id = ContainerId::new("c1").unwrap();
        wire::send(&a, &Msg::for_id(Op::Launched, id, 7), &[]).unwrap();
        match recv_launcher_record(b.as_fd()).unwrap() {
            Some(LauncherRecord::Error(e)) => assert_eq!(e, cause.to_string()),
            other => panic!("{other:?}"),
        }
        match recv_launcher_record(b.as_fd()).unwrap() {
            Some(LauncherRecord::Msg(m, _)) => assert_eq!((m.op, m.pid), (Op::Launched, 7)),
            other => panic!("{other:?}"),
        }
        drop(a);
        assert!(recv_launcher_record(b.as_fd()).unwrap().is_none());
        // Oversized text is cut on a char boundary.
        let long = "é".repeat(MAX_LAUNCH_ERROR);
        let enc = encode_launch_error(&long);
        assert!(enc.len() <= LAUNCH_ERROR_MAGIC.len() + MAX_LAUNCH_ERROR);
        assert!(std::str::from_utf8(enc.get(4..).unwrap()).is_ok());
    }

    /// P0: ordinary pod-volume binds always request and verify `nodev` +
    /// `nosuid` (plus `ro` when asked) on the attached mount.
    #[test]
    fn pod_volume_binds_are_nodev_nosuid() {
        use rustix::fs::StatVfsMountFlags as F;
        for ro in [false, true] {
            let a = pod_volume_attrs(ro);
            assert!(a.nodev && a.nosuid, "{a:?}");
            assert_eq!(a.read_only, ro);
            assert!(!a.noexec);
            assert_eq!(a.propagation, rk_mount::Propagation::RPrivate);
        }
        check_volume_flags(F::NODEV | F::NOSUID, false).unwrap();
        check_volume_flags(F::NODEV | F::NOSUID | F::RDONLY, true).unwrap();
        let e = check_volume_flags(F::NOSUID, false).unwrap_err();
        assert!(e.to_string().contains("ST_NODEV"), "{e}");
        let e = check_volume_flags(F::NODEV, false).unwrap_err();
        assert!(e.to_string().contains("ST_NOSUID"), "{e}");
        assert!(check_volume_flags(F::NODEV | F::NOSUID, true).is_err());
        assert!(check_volume_flags(F::RDONLY, true).is_err());
    }

    /// Device access (a bind without `nodev`, [`LaunchMount::devices`]) is
    /// authorized outright only for an explicitly `privileged` container
    /// holding every capability outside a user namespace — never for a
    /// privileged container missing one (e.g. `CAP_MKNOD`), uncapped `None`,
    /// or `hostUsers: false`, which the launcher refuses outright (never
    /// silently downgraded). A `privileged: false` request outside a user
    /// namespace is deferred to `init` (F-298(a), [`check_launch_devcg`]).
    /// Such a bind still gets `nosuid` (and `ro`), is verified without
    /// `ST_NODEV`, keeps an inherited `nodev`, and `harden_kernel_fs` (a
    /// non-privileged container) wins unless its device program is attached.
    #[test]
    #[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
    fn privileged_host_path_devices_policy() {
        use rustix::fs::StatVfsMountFlags as F;
        let all = Some(PRIVILEGED_CAPS);
        assert!(mount_devices_authorized(true, all, false));
        assert!(mount_devices_authorized(true, Some(u64::MAX), false));
        check_mount_devices(true, true, all, false).unwrap();
        // F-298(a): deferred to `init`'s device-program gate.
        for caps in [all, Some(u64::MAX), Some(0), None] {
            assert!(!mount_devices_authorized(false, caps, false));
            check_mount_devices(true, false, caps, false).unwrap();
        }
        for (privileged, caps, userns, why) in [
            (
                true,
                Some(PRIVILEGED_CAPS & !(1 << 27)),
                false,
                "privileged",
            ),
            (
                true,
                Some(PRIVILEGED_CAPS & !(1 << 21)),
                false,
                "privileged",
            ),
            (true, Some(0), false, "privileged"),
            (true, None, false, "privileged"),
            (true, all, true, "hostUsers: false"),
            (false, None, true, "hostUsers: false"),
        ] {
            assert!(!mount_devices_authorized(privileged, caps, userns));
            check_mount_devices(false, privileged, caps, userns).unwrap();
            let e = check_mount_devices(true, privileged, caps, userns).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
            assert!(e.to_string().contains(why), "{e}");
        }
        let dev = LaunchMount {
            container_path: PathBuf::from("/dev"),
            read_only: false,
            devices: true,
            ..LaunchMount::default()
        };
        let mut spec = LaunchSpec {
            privileged: true,
            caps: all,
            mounts: vec![dev],
            ..LaunchSpec::default()
        };
        check_launch_devices(&spec).unwrap();
        check_launch_devcg(&spec).unwrap();
        spec.privileged = false;
        check_launch_devices(&spec).unwrap();
        let e = check_launch_devcg(&spec).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        assert!(e.to_string().contains("mount /dev: "), "{e}");
        assert!(crate::devcg::is_devcg_refusal(&e.to_string()), "{e}");
        spec.devcg_attached = true;
        check_launch_devcg(&spec).unwrap();
        spec.devcg_attached = false;
        spec.privileged = true;
        spec.caps = Some(PRIVILEGED_CAPS & !(1 << 27));
        assert!(check_launch_devices(&spec).is_err());
        spec.caps = all;
        spec.userns = Some(crate::api::UserNsMapping {
            host_start: 1 << 16,
            length: 1 << 16,
        });
        let e = check_launch_devices(&spec).unwrap_err();
        assert!(e.to_string().contains("hostUsers: false"), "{e}");
        // `build_mounts` re-authorizes before anything is opened, cloned or
        // unshared (the rootfs path is never reached).
        spec.rootfs = Some(PathBuf::from("/nonexistent-rk-devices-rootfs"));
        let e = build_mounts(&spec, None, (&mut [], Vec::new()), None, None).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        // F-298(a): a non-privileged device bind without the device program
        // is refused by `build_mounts` too, before anything is opened.
        spec.userns = None;
        spec.privileged = false;
        spec.caps = Some(0);
        let e = build_mounts(&spec, None, (&mut [], Vec::new()), None, None).unwrap_err();
        assert!(crate::devcg::is_devcg_refusal(&e.to_string()), "{e}");

        // Effective (`fstatvfs`) flags of the attached bind.
        check_volume_flags_devices(F::NOSUID, false, true).unwrap();
        check_volume_flags_devices(F::NOSUID | F::NODEV, false, true).unwrap();
        check_volume_flags_devices(F::NOSUID | F::RDONLY, true, true).unwrap();
        let e = check_volume_flags_devices(F::empty(), false, true).unwrap_err();
        assert!(e.to_string().contains("ST_NOSUID"), "{e}");
        assert!(check_volume_flags_devices(F::NOSUID, true, true).is_err());
        let e = check_volume_flags_devices(F::NOSUID, false, false).unwrap_err();
        assert!(e.to_string().contains("ST_NODEV"), "{e}");
        assert!(check_volume_flags(F::NOSUID, false).is_err());

        // Remount flags: `nosuid` always, `nodev` only without `devices`,
        // never clearing an inherited restriction.
        let inherited = MountFlags::NOEXEC | MountFlags::NOSYMFOLLOW;
        let d = volume_remount_flags_devices(inherited, false, true);
        assert!(
            d.contains(inherited | MountFlags::BIND | MountFlags::NOSUID),
            "{d:?}"
        );
        assert!(
            !d.intersects(MountFlags::NODEV | MountFlags::RDONLY),
            "{d:?}"
        );
        assert!(volume_remount_flags_devices(inherited, true, true).contains(MountFlags::RDONLY));
        assert!(
            volume_remount_flags_devices(MountFlags::NODEV, false, true)
                .contains(MountFlags::NODEV)
        );
        assert_eq!(
            volume_remount_flags_devices(inherited, false, false),
            volume_remount_flags(inherited, false)
        );
        let non_priv = VolumeMode {
            read_only: false,
            non_recursive_read_only: false,
            harden_kernel_fs: true,
            devices: true,
            devcg: false,
        };
        assert!(
            volume_remount_flags_mode(inherited, non_priv, "tmpfs").contains(MountFlags::NODEV)
        );
        assert!(
            volume_remount_flags_mode(inherited, non_priv, "devtmpfs")
                .contains(MountFlags::NODEV | MountFlags::RDONLY | MountFlags::NOEXEC)
        );
        // F-298(a): with the device program attached a non-privileged
        // device bind skips `nodev`; kernel pseudo-fs stay `ro,noexec`.
        let attached = VolumeMode {
            devcg: true,
            ..non_priv
        };
        let f = volume_remount_flags_mode(inherited, attached, "devtmpfs");
        assert!(
            f.contains(MountFlags::NOSUID | MountFlags::RDONLY | MountFlags::NOEXEC)
                && !f.contains(MountFlags::NODEV),
            "{f:?}"
        );
        let f = volume_remount_flags_mode(inherited, attached, "ext4");
        assert!(
            f.contains(MountFlags::NOSUID) && !f.intersects(MountFlags::NODEV | MountFlags::RDONLY),
            "{f:?}"
        );
        // `devcg` alone never drops `nodev` (no `devices` request).
        let plain = VolumeMode {
            devices: false,
            ..attached
        };
        assert!(volume_remount_flags_mode(inherited, plain, "ext4").contains(MountFlags::NODEV));
        let privileged = VolumeMode {
            harden_kernel_fs: false,
            ..non_priv
        };
        let f = volume_remount_flags_mode(inherited, privileged, "devtmpfs");
        assert!(
            f.contains(MountFlags::NOSUID) && !f.contains(MountFlags::NODEV),
            "{f:?}"
        );
        for fstype in ["devtmpfs", "tmpfs", "proc"] {
            assert_eq!(
                volume_remount_flags_mode(inherited, VolumeMode::default(), fstype),
                volume_remount_flags_for(inherited, false, false, fstype)
            );
        }

        // Trusted `mountinfo` re-verification of a host `/dev` tree.
        let mi = "60 1 0:50 / /r/dev rw,nosuid - devtmpfs udev rw\n\
                  61 60 0:51 / /r/dev/shm rw,nosuid,nodev - tmpfs shm rw\n\
                  62 60 0:52 / /r/dev/pts rw,nosuid,noexec - devpts devpts rw\n\
                  63 60 0:53 / /r/dev/x rw - tmpfs x rw\n";
        let t = mounts_under(mi, Path::new("/r/dev"));
        assert_eq!(t.iter().map(|x| x.id).collect::<Vec<_>>(), [60, 61, 62, 63]);
        for x in &t[..3] {
            assert!(
                volume_mount_hardened_for_devices(x, false, false, true),
                "{x:?}"
            );
        }
        assert!(!volume_mount_hardened_for_devices(
            &t[3], false, false, true
        ));
        assert!(!volume_mount_hardened_for_devices(
            &t[0], false, false, false
        ));
        assert!(!volume_mount_hardened_for(&t[0], false, false));
        assert!(!volume_mount_hardened_for_devices(&t[0], true, false, true));
        assert!(!volume_mount_hardened_for_devices(&t[0], false, true, true));
        // F-298(a): non-privileged + device program: no `nodev` needed, but
        // devtmpfs must be `ro,noexec`; without `devcg` `nodev` is required.
        let np = |devcg| VolumeMode {
            read_only: false,
            non_recursive_read_only: false,
            harden_kernel_fs: true,
            devices: true,
            devcg,
        };
        let dri = "70 1 0:50 /dri /r/dri ro,nosuid,noexec - devtmpfs udev rw\n\
                   71 1 0:50 /dri /r/rw rw,nosuid - devtmpfs udev rw\n";
        let d = mounts_under(dri, Path::new("/r/dri"));
        assert!(volume_mount_hardened_mode(&d[0], np(true)), "{d:?}");
        assert!(!volume_mount_hardened_mode(&d[0], np(false)), "{d:?}");
        let w = mounts_under(dri, Path::new("/r/rw"));
        assert!(!volume_mount_hardened_mode(&w[0], np(true)), "{w:?}");
    }

    /// Pod-volume tree remount flags add `nodev,nosuid` (and `ro` for a
    /// read-only volume) to the inherited flags, never clearing any.
    #[test]
    fn volume_tree_remount_flags_only_add_restrictions() {
        let inherited = MountFlags::NOEXEC | MountFlags::NOSYMFOLLOW;
        let rw = volume_remount_flags(inherited, false);
        assert!(rw.contains(inherited | MountFlags::BIND | MountFlags::NODEV | MountFlags::NOSUID));
        assert!(!rw.contains(MountFlags::RDONLY));
        assert!(volume_remount_flags(inherited, true).contains(MountFlags::RDONLY));
        let mi = "50 1 0:40 / /r/node rw,nosuid,nodev - tmpfs t rw\n\
                  51 50 0:41 / /r/node/var/log rw,nosuid - tmpfs t rw\n\
                  52 50 0:42 / /r/node/ro ro,nosuid,nodev - tmpfs t rw\n";
        let t = mounts_under(mi, Path::new("/r/node"));
        assert_eq!(t.iter().map(|x| x.id).collect::<Vec<_>>(), [50, 51, 52]);
        assert!(volume_mount_hardened(&t[0], false));
        assert!(!volume_mount_hardened(&t[0], true));
        assert!(
            !volume_mount_hardened(&t[1], false),
            "nested submount lacks nodev"
        );
        assert!(volume_mount_hardened(&t[2], true));
    }

    /// Astra R1 BLOCKER (B3): a staged `hostPath: /` whose `/var/log` is a
    /// **separate** filesystem must show that filesystem at
    /// `/node/var/log` in the container — never the host directory it
    /// covers (writable through the volume). The launcher therefore clones
    /// bind sources recursively, and every nested submount gets the pod
    /// volume's `nodev,nosuid` (plus `ro` for a read-only volume) on the
    /// container's clone only, leaving the host's mount untouched.
    ///
    /// Privileged (real mounts); runs as root (skipped otherwise unless
    /// `RK_REQUIRE_PRIVILEGED=1`). Everything happens beneath a private
    /// self-bind of the scratch directory, lazily detached at the end.
    #[test]
    fn recursive_volume_bind_keeps_nested_mounts_and_hides_covered_dirs() {
        use rustix::fs::StatVfsMountFlags as F;
        struct Detach(PathBuf, bool);
        impl Drop for Detach {
            fn drop(&mut self) {
                if self.1 && rustix::mount::unmount(&self.0, UnmountFlags::DETACH).is_err() {
                    return; // never recurse into a still-mounted tree
                }
                drop(std::fs::remove_dir_all(&self.0));
            }
        }
        if !rustix::process::geteuid().is_root() {
            assert_ne!(
                std::env::var("RK_REQUIRE_PRIVILEGED").as_deref(),
                Ok("1"),
                "requires root (mounts)"
            );
            println!("skipped: requires root (real mounts)");
            return;
        }
        let mut base = Detach(scratch("nested"), false);
        rustix::mount::mount_bind(&base.0, &base.0).unwrap();
        base.1 = true;
        rustix::mount::mount_change(
            &base.0,
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )
        .unwrap();
        let vroot = base.0.join("pods");
        // Stands in for the staged `hostPath: /` (a clone of the host root).
        let vol = vroot.join("u1/rustkube-rt-staging/c1/0");
        let log = vol.join("var/log");
        std::fs::create_dir_all(&log).unwrap();
        std::fs::write(log.join("covered-marker"), b"hidden host data\n").unwrap();
        // The separately mounted `/var/log` (a plain tmpfs: dev + suid).
        rustix::mount::mount("tmpfs", &log, "tmpfs", MountFlags::empty(), None).unwrap();
        std::fs::write(log.join("child-marker"), b"journal\n").unwrap();
        let rootfs = base.0.join("rootfs");
        std::fs::create_dir_all(rootfs.join("node")).unwrap();
        std::fs::create_dir_all(rootfs.join("node-ro")).unwrap();

        let pin = PinnedVolumeRoot::pin(&vroot).unwrap();
        let mount = |dst: &str, ro: bool| LaunchMount {
            container_path: PathBuf::from(dst),
            read_only: ro,
            ..lm(&vol, "")
        };
        let mounts = [mount("/node", false), mount("/node-ro", true)];
        let mi = open_trusted_mountinfo().unwrap();
        let mut staged = prepare_bind_mounts(Some(&pin), &mounts, &mut [], None).unwrap();
        let rootfd = rustix::fs::open(&rootfs, PIN_DIR, rustix::fs::Mode::empty()).unwrap();
        let applied =
            apply_bind_mounts(rootfd.as_fd(), &mounts, &mut staged, None, &mi, true, false)
                .unwrap();
        assert_eq!(applied.len(), 2);
        for a in &applied {
            assert!(
                a.tree_ids.len() >= 2,
                "root + nested submount: {:?}",
                a.tree_ids
            );
            assert!(a.tree_ids.contains(&a.mount_id));
        }

        for (dst, ro) in [("node", false), ("node-ro", true)] {
            let inner = rootfs.join(dst).join("var/log");
            assert!(
                inner.join("child-marker").is_file(),
                "{dst}: nested /var/log mount missing (non-recursive clone)"
            );
            assert!(
                !inner.join("covered-marker").exists(),
                "{dst}: the directory covered by the host's /var/log mount is exposed"
            );
            let f = rustix::fs::statvfs(&inner).unwrap().f_flag;
            assert!(f.contains(F::NODEV | F::NOSUID), "{dst}: {f:?}");
            assert_eq!(f.contains(F::RDONLY), ro, "{dst}: {f:?}");
            let w = std::fs::write(inner.join("probe"), b"x");
            assert_eq!(w.is_ok(), !ro, "{dst}: {w:?}");
        }
        // Same filesystem as the host's `/var/log`; its own flags unchanged.
        assert_eq!(std::fs::read(log.join("probe")).unwrap(), b"x");
        let host = rustix::fs::statvfs(&log).unwrap().f_flag;
        assert!(
            !host.intersects(F::NODEV | F::NOSUID | F::RDONLY),
            "{host:?}"
        );
    }

    /// F-265: volumes mounted **inside** a read-only volume (stock K3s
    /// CoreDNS mounts the optional `coredns-custom` ConfigMap at
    /// `/etc/coredns/custom`, inside the read-only `/etc/coredns` ConfigMap)
    /// must attach: a nested read-only ConfigMap, a writable emptyDir, a
    /// read-only Secret and a file target (`subPath`), requested before their
    /// parent. Every mount point is created while the parent is still
    /// writable and `ro` is applied last (runc's `finalizeRootfs` ordering),
    /// so the parent ends up read-only to the container all the same, and
    /// the writable child stays writable.
    ///
    /// Privileged (real mounts); runs as root (skipped otherwise unless
    /// `RK_REQUIRE_PRIVILEGED=1`), beneath a private self-bind of the
    /// scratch directory, lazily detached at the end.
    #[test]
    fn volumes_nested_in_a_read_only_volume_attach_and_the_parent_stays_read_only() {
        use rustix::fs::StatVfsMountFlags as F;
        struct Detach(PathBuf, bool);
        impl Drop for Detach {
            fn drop(&mut self) {
                if self.1 && rustix::mount::unmount(&self.0, UnmountFlags::DETACH).is_err() {
                    return; // never recurse into a still-mounted tree
                }
                drop(std::fs::remove_dir_all(&self.0));
            }
        }
        if !rustix::process::geteuid().is_root() {
            assert_ne!(
                std::env::var("RK_REQUIRE_PRIVILEGED").as_deref(),
                Ok("1"),
                "requires root (mounts)"
            );
            println!("skipped: requires root (real mounts)");
            return;
        }
        let mut base = Detach(scratch("nested-ro"), false);
        rustix::mount::mount_bind(&base.0, &base.0).unwrap();
        base.1 = true;
        rustix::mount::mount_change(
            &base.0,
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )
        .unwrap();
        let vroot = base.0.join("pods");
        let vol = |name: &str, file: &str, body: &[u8]| {
            let d = vroot.join("u1/volumes").join(name);
            std::fs::create_dir_all(&d).unwrap();
            if !file.is_empty() {
                std::fs::write(d.join(file), body).unwrap();
            }
            d
        };
        let coredns = vol(
            "coredns",
            "Corefile",
            b".:53 { forward . /etc/resolv.conf }\n",
        );
        let custom = vol("coredns-custom", "a.server", b"example.org:53 {}\n");
        let scratch_dir = vol("scratch", "", b"");
        let secret = vol("secret", "token", b"s3cret\n");
        let single = vol("single", "single.conf", b"one file\n");
        let rootfs = base.0.join("rootfs");
        std::fs::create_dir_all(rootfs.join("etc")).unwrap();

        let pin = PinnedVolumeRoot::pin(&vroot).unwrap();
        let mount = |src: &Path, sub: &str, dst: &str, ro: bool| LaunchMount {
            container_path: PathBuf::from(dst),
            read_only: ro,
            ..lm(src, sub)
        };
        // Children first: the ordering must still attach the parent first.
        let mounts = [
            mount(&custom, "", "/etc/coredns/custom", true),
            mount(&scratch_dir, "", "/etc/coredns/scratch", false),
            mount(&secret, "", "/etc/coredns/secret", true),
            mount(&single, "single.conf", "/etc/coredns/single.conf", true),
            mount(&coredns, "", "/etc/coredns", true),
        ];
        let mi = open_trusted_mountinfo().unwrap();
        let mut staged = prepare_bind_mounts(Some(&pin), &mounts, &mut [], None).unwrap();
        let rootfd = rustix::fs::open(&rootfs, PIN_DIR, rustix::fs::Mode::empty()).unwrap();
        let applied =
            apply_bind_mounts(rootfd.as_fd(), &mounts, &mut staged, None, &mi, true, false)
                .expect("F-265: volumes nested inside a read-only volume must attach");
        assert_eq!(applied.len(), mounts.len());

        let etc = rootfs.join("etc/coredns");
        assert_eq!(
            std::fs::read(etc.join("Corefile")).unwrap(),
            b".:53 { forward . /etc/resolv.conf }\n"
        );
        assert_eq!(
            std::fs::read(etc.join("custom/a.server")).unwrap(),
            b"example.org:53 {}\n"
        );
        assert_eq!(
            std::fs::read(etc.join("secret/token")).unwrap(),
            b"s3cret\n"
        );
        assert_eq!(
            std::fs::read(etc.join("single.conf")).unwrap(),
            b"one file\n"
        );
        // The container can never write into the read-only parent, nor into
        // any read-only child; the writable emptyDir stays writable.
        for (rel, ro) in [
            ("", true),
            ("custom", true),
            ("secret", true),
            ("single.conf", true),
            ("scratch", false),
        ] {
            let p = etc.join(rel);
            let f = rustix::fs::statvfs(&p).unwrap().f_flag;
            assert!(
                f.contains(F::NODEV | F::NOSUID),
                "/etc/coredns/{rel}: {f:?}"
            );
            assert_eq!(f.contains(F::RDONLY), ro, "/etc/coredns/{rel}: {f:?}");
            let w = if rel == "single.conf" {
                std::fs::OpenOptions::new().append(true).open(&p).map(drop)
            } else {
                std::fs::write(p.join("probe"), b"x")
            };
            if ro {
                let e = w.expect_err(&format!("/etc/coredns/{rel} must be read-only"));
                assert_eq!(e.raw_os_error(), Some(30), "/etc/coredns/{rel}: {e}");
            } else {
                w.unwrap();
            }
        }
        let e = std::fs::create_dir(etc.join("new-dir")).unwrap_err();
        assert_eq!(
            e.raw_os_error(),
            Some(30),
            "mkdir in the read-only parent: {e}"
        );
        assert_eq!(std::fs::read(scratch_dir.join("probe")).unwrap(), b"x");
    }

    /// F-287: a read-only volume is **recursively** read-only. Every
    /// submount its recursive clone carries (here a tmpfs mounted inside
    /// the volume source before the container starts, as upstream node e2e
    /// `mount_rro_linux_test.go` does) is remounted `ro` and verified
    /// ([`harden_volume_tree`] over the volume's mount tree), and no
    /// submount can arrive later on this private mount. A writable bind of
    /// the same volume keeps the submount writable. This is what lets the
    /// kubelet treat the native runtime as supporting
    /// `recursiveReadOnly: Enabled`.
    ///
    /// Privileged (real mounts); runs as root (skipped otherwise unless
    /// `RK_REQUIRE_PRIVILEGED=1`), beneath a private self-bind of the
    /// scratch directory, lazily detached at the end.
    #[test]
    fn read_only_volume_makes_the_submounts_it_carries_read_only() {
        use rustix::fs::StatVfsMountFlags as F;
        struct Detach(PathBuf, bool);
        impl Drop for Detach {
            fn drop(&mut self) {
                if self.1 && rustix::mount::unmount(&self.0, UnmountFlags::DETACH).is_err() {
                    return; // never recurse into a still-mounted tree
                }
                drop(std::fs::remove_dir_all(&self.0));
            }
        }
        if !rustix::process::geteuid().is_root() {
            assert_ne!(
                std::env::var("RK_REQUIRE_PRIVILEGED").as_deref(),
                Ok("1"),
                "requires root (mounts)"
            );
            println!("skipped: requires root (real mounts)");
            return;
        }
        let mut base = Detach(scratch("rro"), false);
        rustix::mount::mount_bind(&base.0, &base.0).unwrap();
        base.1 = true;
        rustix::mount::mount_change(
            &base.0,
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )
        .unwrap();
        let vroot = base.0.join("pods");
        let vol = vroot.join("u1/volumes/mnt");
        std::fs::create_dir_all(vol.join("tmpfs")).unwrap();
        rustix::mount::mount(
            "none",
            vol.join("tmpfs"),
            "tmpfs",
            rustix::mount::MountFlags::empty(),
            None,
        )
        .unwrap();
        std::fs::write(vol.join("tmpfs/seed"), b"seed\n").unwrap();
        let rootfs = base.0.join("rootfs");
        std::fs::create_dir_all(&rootfs).unwrap();

        let pin = PinnedVolumeRoot::pin(&vroot).unwrap();
        let mount = |dst: &str, ro: bool| LaunchMount {
            container_path: PathBuf::from(dst),
            read_only: ro,
            ..lm(&vol, "")
        };
        let mounts = [mount("/mnt-ro", true), mount("/mnt-rw", false)];
        let mi = open_trusted_mountinfo().unwrap();
        let mut staged = prepare_bind_mounts(Some(&pin), &mounts, &mut [], None).unwrap();
        let rootfd = rustix::fs::open(&rootfs, PIN_DIR, rustix::fs::Mode::empty()).unwrap();
        let applied =
            apply_bind_mounts(rootfd.as_fd(), &mounts, &mut staged, None, &mi, true, false)
                .expect("both binds attach");
        assert_eq!(applied.len(), mounts.len());

        for (dir, ro) in [
            ("mnt-ro", true),
            ("mnt-ro/tmpfs", true),
            ("mnt-rw", false),
            ("mnt-rw/tmpfs", false),
        ] {
            let p = rootfs.join(dir);
            let f = rustix::fs::statvfs(&p).unwrap().f_flag;
            assert_eq!(f.contains(F::RDONLY), ro, "/{dir}: {f:?}");
            let w = std::fs::write(p.join("probe"), b"x");
            if ro {
                let e = w.expect_err(&format!("/{dir} must be read-only"));
                assert_eq!(e.raw_os_error(), Some(30), "/{dir}: {e}");
            } else {
                w.unwrap_or_else(|e| panic!("/{dir} must stay writable: {e}"));
            }
        }
        assert_eq!(
            std::fs::read(rootfs.join("mnt-ro/tmpfs/seed")).unwrap(),
            b"seed\n",
            "the submount is carried, not hidden"
        );
    }

    /// Kills and reaps the process holding a test user namespace.
    pub(super) struct Reap(std::process::Child);
    impl Drop for Reap {
        fn drop(&mut self) {
            drop(self.0.kill());
            drop(self.0.wait());
        }
    }

    /// A real user namespace mapping `0 -> host_start` (65536 ids) for
    /// idmapped mounts: `unshare -U` (no maps of its own), mapped by us
    /// (root) once it has unshared. Keep the [`Reap`] alive while the fd is
    /// used.
    pub(super) fn mapped_userns(host_start: u32) -> (Reap, std::fs::File) {
        use std::os::unix::fs::MetadataExt;
        let holder = Reap(
            std::process::Command::new("unshare")
                .args(["-U", "--", "sleep", "120"])
                .stdin(std::process::Stdio::null())
                .spawn()
                .expect("spawn unshare -U"),
        );
        let ns_ident = |p: &Path| {
            let m = std::fs::metadata(p).unwrap();
            (m.dev(), m.ino())
        };
        let ours = ns_ident(Path::new("/proc/self/ns/user"));
        let proc_dir = PathBuf::from(format!("/proc/{}", holder.0.id()));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while ns_ident(&proc_dir.join("ns/user")) == ours {
            assert!(
                std::time::Instant::now() < deadline,
                "unshare -U never left our user namespace"
            );
            std::thread::yield_now();
        }
        let map = format!("0 {host_start} 65536\n");
        std::fs::write(proc_dir.join("uid_map"), &map).unwrap();
        std::fs::write(proc_dir.join("gid_map"), &map).unwrap();
        let userns = std::fs::File::open(proc_dir.join("ns/user")).unwrap();
        (holder, userns)
    }

    /// F-267 (audit2 on F-265): the read-only-last pass also covers
    /// **idmapped** volume binds (`hostUsers: false`), which are no longer
    /// cloned read-only: a read-only ConfigMap with a nested read-only
    /// ConfigMap and a nested writable emptyDir, all idmapped `0 -> 100000`
    /// through a real user namespace, attach; the parent and the read-only
    /// child end up `ro` to the container, the emptyDir stays writable.
    ///
    /// Privileged (real mounts and a user namespace); runs as root (skipped
    /// otherwise unless `RK_REQUIRE_PRIVILEGED=1`), beneath a private
    /// self-bind of the scratch directory, lazily detached at the end.
    #[test]
    fn idmapped_volumes_nested_in_a_read_only_volume_end_up_read_only() {
        use rustix::fs::StatVfsMountFlags as F;
        use std::os::unix::fs::MetadataExt;
        struct Detach(PathBuf, bool);
        impl Drop for Detach {
            fn drop(&mut self) {
                if self.1 && rustix::mount::unmount(&self.0, UnmountFlags::DETACH).is_err() {
                    return; // never recurse into a still-mounted tree
                }
                drop(std::fs::remove_dir_all(&self.0));
            }
        }
        if !rustix::process::geteuid().is_root() {
            assert_ne!(
                std::env::var("RK_REQUIRE_PRIVILEGED").as_deref(),
                Ok("1"),
                "requires root (mounts)"
            );
            println!("skipped: requires root (real mounts)");
            return;
        }
        const HOST_START: u32 = 100_000;
        let mapping = crate::api::UserNsMapping {
            host_start: HOST_START,
            length: 65_536,
        };
        let (_holder, userns) = mapped_userns(HOST_START);
        let mut base = Detach(scratch("idmap-ro-last"), false);
        rustix::mount::mount_bind(&base.0, &base.0).unwrap();
        base.1 = true;
        rustix::mount::mount_change(
            &base.0,
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )
        .unwrap();
        let vroot = base.0.join("pods");
        let vol = |name: &str, file: &str| {
            let d = vroot.join("u1/volumes").join(name);
            std::fs::create_dir_all(&d).unwrap();
            if !file.is_empty() {
                std::fs::write(d.join(file), name.as_bytes()).unwrap();
            }
            d
        };
        let coredns = vol("coredns", "Corefile");
        let custom = vol("coredns-custom", "a.server");
        let scratch_dir = vol("scratch", "");
        let rootfs = base.0.join("rootfs");
        std::fs::create_dir_all(rootfs.join("etc")).unwrap();

        let pin = PinnedVolumeRoot::pin(&vroot).unwrap();
        let mount = |src: &Path, dst: &str, ro: bool| LaunchMount {
            container_path: PathBuf::from(dst),
            read_only: ro,
            ..lm(src, "")
        };
        let mounts = [
            mount(&custom, "/etc/coredns/custom", true),
            mount(&scratch_dir, "/etc/coredns/scratch", false),
            mount(&coredns, "/etc/coredns", true),
        ];
        let mi = open_trusted_mountinfo().unwrap();
        let mut staged =
            prepare_bind_mounts(Some(&pin), &mounts, &mut [], Some(userns.as_fd())).unwrap();
        assert!(
            staged
                .iter()
                .all(|s| matches!(s.as_ref().map(|s| &s.tree), Some(StagedTree::Idmapped(_))))
        );
        let rootfd = rustix::fs::open(&rootfs, PIN_DIR, rustix::fs::Mode::empty()).unwrap();
        let applied = apply_bind_mounts(
            rootfd.as_fd(),
            &mounts,
            &mut staged,
            Some(mapping),
            &mi,
            true,
            false,
        )
        .expect("idmapped volumes nested inside a read-only volume must attach");
        assert_eq!(applied.len(), mounts.len());

        let etc = rootfs.join("etc/coredns");
        // Idmapped: on-disk root shows as HOST_START through the binds.
        let corefile = std::fs::metadata(etc.join("Corefile")).unwrap();
        assert_eq!(corefile.uid(), HOST_START, "Corefile is not idmapped");
        assert_eq!(
            std::fs::read(etc.join("custom/a.server")).unwrap(),
            b"coredns-custom"
        );
        // Writes go through the mapped fsuid, as the container's root would.
        let ids = MappedFsIdGuard::enter(Some(mapping));
        for (rel, ro) in [("", true), ("custom", true), ("scratch", false)] {
            let p = etc.join(rel);
            let f = rustix::fs::statvfs(&p).unwrap().f_flag;
            assert!(
                f.contains(F::NODEV | F::NOSUID),
                "/etc/coredns/{rel}: {f:?}"
            );
            assert_eq!(
                f.contains(F::RDONLY),
                ro,
                "F-267: idmapped /etc/coredns/{rel} read-only must be {ro}: {f:?}"
            );
            let w = std::fs::write(p.join("probe"), b"x");
            if ro {
                let e = w.expect_err(&format!("idmapped /etc/coredns/{rel} must be read-only"));
                assert_eq!(e.raw_os_error(), Some(30), "/etc/coredns/{rel}: {e}");
            } else {
                w.unwrap();
            }
        }
        drop(ids);
        assert_eq!(std::fs::read(scratch_dir.join("probe")).unwrap(), b"x");
    }

    /// `--mount` opts carry `mountPropagation` (canonical order; `None`
    /// keeps every released spelling) and only exact canonical spellings
    /// parse.
    #[test]
    fn mount_opts_round_trip_propagation_and_reject_non_canonical() {
        use rk_mount::MountPropagation as P;
        let dir = scratch("opts");
        for p in [P::None, P::HostToContainer, P::Bidirectional] {
            for (ro, sym, host) in [
                (false, false, false),
                (true, false, false),
                (false, true, false),
                (true, true, true),
                (false, false, true),
            ] {
                let spec = LaunchSpec {
                    mounts: vec![LaunchMount {
                        read_only: ro,
                        subpath_symlinks_beneath: sym,
                        host_path: host,
                        propagation: p,
                        ..lm(&dir, "")
                    }],
                    ..LaunchSpec::default()
                };
                assert_eq!(LaunchSpec::parse(spec.to_args()).unwrap(), spec);
            }
        }
        let opts = |o: &LaunchMount| o.opts_arg();
        assert_eq!(opts(&lm(&dir, "")), "ro");
        assert_eq!(
            opts(&LaunchMount {
                read_only: false,
                host_path: true,
                propagation: P::Bidirectional,
                ..lm(&dir, "")
            }),
            "rw,host-path,bidirectional"
        );
        assert_eq!(
            opts(&LaunchMount {
                read_only: false,
                host_path: true,
                propagation: P::HostToContainer,
                devices: true,
                ..lm(&dir, "")
            }),
            "rw,host-path,host-to-container,devices"
        );
        let dev = LaunchMount {
            read_only: false,
            devices: true,
            ..lm(&dir, "")
        };
        assert_eq!(opts(&dev), "rw,devices");
        let spec = LaunchSpec {
            mounts: vec![dev, lm(&dir, "")],
            ..LaunchSpec::default()
        };
        assert_eq!(LaunchSpec::parse(spec.to_args()).unwrap(), spec);
        for bad in [
            "rw,devices,devices",
            "rw,devices,host-path",
            "ro,devices,bidirectional",
            "devices",
        ] {
            assert!(LaunchMount::parse_opts(bad).is_none(), "{bad}");
        }
        for bad in [
            "rw,bidirectional,host-path",
            "rw,host-path,host-path",
            "rw,bidirectional,bidirectional",
            "rw,host-to-container,bidirectional",
            "rw,shared",
            "rw,rshared",
            "bidirectional",
            "rw,",
            "",
        ] {
            let args = os(&["--mount", bad, "/v/pods/x", "", "/data", "1:2"]);
            assert!(LaunchSpec::parse(args).is_err(), "{bad:?}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Only bidirectional propagation requires explicit privilege, all
    /// capabilities and a writable bind. Neither mode permits a user namespace.
    #[test]
    fn launcher_authorizes_bidirectional_only_for_privileged_writable_host_userns() {
        use rk_mount::MountPropagation as P;
        let all = Some(PRIVILEGED_CAPS);
        let some = Some(PRIVILEGED_CAPS & !(1 << 21)); // no CAP_SYS_ADMIN
        for privileged in [false, true] {
            for caps in [None, Some(0), some, all] {
                for ro in [false, true] {
                    for userns in [false, true] {
                        check_mount_propagation(P::None, privileged, caps, ro, userns).unwrap();
                    }
                }
            }
        }
        // HostToContainer: permitted non-privileged and read-only, refused in userns.
        for privileged in [false, true] {
            for caps in [None, Some(0), some, all] {
                for ro in [false, true] {
                    check_mount_propagation(P::HostToContainer, privileged, caps, ro, false)
                        .unwrap();
                }
            }
        }
        let e = check_mount_propagation(P::HostToContainer, true, all, false, true).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(e.to_string().contains("hostUsers: false"), "{e}");

        // Bidirectional: requires privileged + all caps + writable + host userns.
        check_mount_propagation(P::Bidirectional, true, all, false, false).unwrap();
        check_mount_propagation(P::Bidirectional, true, Some(u64::MAX), false, false).unwrap();
        for (privileged, caps, ro, userns, why) in [
            // Every capability without the explicit flag is not privileged.
            (false, all, false, false, "privileged"),
            (false, Some(u64::MAX), false, false, "privileged"),
            (true, None, false, false, "privileged"),
            (true, Some(0), false, false, "privileged"),
            (true, some, false, false, "privileged"),
            (true, all, true, false, "read-only"),
            (true, all, false, true, "hostUsers: false"),
        ] {
            let e = check_mount_propagation(P::Bidirectional, privileged, caps, ro, userns)
                .unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
            assert!(e.to_string().contains(why), "Bidirectional: {e}");
        }
        let dir = scratch("authz");
        let mut spec = LaunchSpec {
            caps: all,
            privileged: false,
            mounts: vec![LaunchMount {
                read_only: false,
                propagation: P::Bidirectional,
                ..lm(&dir, "")
            }],
            ..LaunchSpec::default()
        };
        let e = check_launch_propagation(&spec).unwrap_err();
        assert!(e.to_string().contains("/mnt/x"), "{e}");
        spec.privileged = true;
        spec.caps = some;
        assert!(check_launch_propagation(&spec).is_err());
        spec.caps = all;
        check_launch_propagation(&spec).unwrap();
        // The explicit flag survives the rt -> launcher CLI.
        assert_eq!(LaunchSpec::parse(spec.to_args()).unwrap(), spec);
        spec.userns = Some(crate::api::UserNsMapping {
            host_start: 1 << 16,
            length: 1 << 16,
        });
        assert!(check_launch_propagation(&spec).is_err());
        // `build_mounts` refuses before anything is cloned or unshared.
        spec.rootfs = Some(dir.clone());
        let e = build_mounts(&spec, None, (&mut [], Vec::new()), None, None).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// One-way propagation uses the same authorization for every volume
    /// source, including host paths and mounts passed by file descriptor.
    #[test]
    fn launcher_allows_non_privileged_host_to_container_for_any_volume_type_outside_userns() {
        use rk_mount::MountPropagation as P;
        let all = Some(PRIVILEGED_CAPS);
        let dir = scratch("any-vol-h2c-authz");
        // Covers: CSI/emptyDir (!host_path && !source_fd), hostPath, passed-fd.
        for (host_path, source_fd) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut spec = LaunchSpec {
                caps: Some(0),
                privileged: false,
                mounts: vec![LaunchMount {
                    read_only: true,
                    host_path,
                    source_fd,
                    propagation: P::HostToContainer,
                    ..lm(&dir, "")
                }],
                ..LaunchSpec::default()
            };
            check_launch_propagation(&spec).unwrap();

            // `hostUsers: false` still refuses `HostToContainer`.
            spec.userns = Some(crate::api::UserNsMapping {
                host_start: 1 << 16,
                length: 1 << 16,
            });
            let e = check_launch_propagation(&spec).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
            assert!(e.to_string().contains("hostUsers: false"), "{e}");

            spec.userns = None;
            spec.privileged = true;
            spec.caps = all;
            check_launch_propagation(&spec).unwrap();

            // `None` (`rprivate`) is allowed for non-privileged containers on any volume.
            spec.privileged = false;
            spec.caps = Some(0);
            if let Some(m) = spec.mounts.first_mut() {
                m.propagation = P::None;
            }
            check_launch_propagation(&spec).unwrap();
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `mountinfo` optional fields and the per-mode peer-group proofs.
    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn peer_tags_are_parsed_and_proven_per_propagation_mode() {
        use rk_mount::MountPropagation as P;
        let info = "21 1 0:20 / / rw,relatime shared:1 - ext4 /dev/vda rw\n\
                    30 21 0:20 /var/lib/k /x/a rw,nosuid,nodev shared:7 master:1 - ext4 /dev/vda rw\n\
                    31 21 0:20 /var/lib/k /x/b rw,nosuid,nodev master:7 - ext4 /dev/vda rw\n\
                    32 21 0:20 /var/lib/k /x/c rw,nosuid,nodev - ext4 /dev/vda rw\n\
                    33 21 0:20 /var/lib/k /x/d rw master:3 propagate_from:1 - ext4 /dev/vda rw\n\
                    34 21 0:20 / /x/e rw shared:x - ext4 /dev/vda rw\n";
        let t = |shared, master| PeerTags { shared, master };
        assert_eq!(mount_peer_tags(info, 21), Some(t(Some(1), None)));
        assert_eq!(mount_peer_tags(info, 30), Some(t(Some(7), Some(1))));
        assert_eq!(mount_peer_tags(info, 31), Some(t(None, Some(7))));
        assert_eq!(mount_peer_tags(info, 32), Some(PeerTags::default()));
        assert_eq!(mount_peer_tags(info, 33), Some(t(None, Some(3))));
        assert_eq!(mount_peer_tags(info, 34), None, "malformed group id");
        assert_eq!(mount_peer_tags(info, 99), None, "not listed");
        assert_eq!(mount_peer_tags("40 1 0:1 / /y rw shared:2", 40), None);

        let private = PeerTags::default();
        let shared = t(Some(7), None);
        let shared_slave = t(Some(7), Some(1));
        let slave = t(None, Some(3));
        // Source preconditions: both propagating modes need a `shared:`
        // source (a slave-only source would not forward mounts made on the
        // source mount itself).
        for src in [private, shared, slave, shared_slave] {
            check_propagation_source(P::None, src).unwrap();
        }
        for p in [P::HostToContainer, P::Bidirectional] {
            for src in [shared, shared_slave] {
                check_propagation_source(p, src).unwrap();
            }
            for src in [private, slave] {
                let e = check_propagation_source(p, src).unwrap_err();
                assert!(e.to_string().contains("to be shared"), "{p:?}: {e}");
            }
        }
        // `None`: never shared, never a slave.
        check_propagation_tags(P::None, shared, private).unwrap();
        for bad in [t(Some(7), None), t(None, Some(7)), t(Some(9), None)] {
            assert!(check_propagation_tags(P::None, shared, bad).is_err());
        }
        // `HostToContainer`: a slave of the source's group, never shared.
        check_propagation_tags(P::HostToContainer, shared, t(None, Some(7))).unwrap();
        check_propagation_tags(P::HostToContainer, shared_slave, t(None, Some(7))).unwrap();
        assert!(check_propagation_tags(P::HostToContainer, slave, t(None, Some(3))).is_err());
        for bad in [
            private,
            t(Some(7), None),
            t(Some(7), Some(7)),
            t(None, Some(8)),
            t(Some(9), Some(7)),
        ] {
            assert!(check_propagation_tags(P::HostToContainer, shared, bad).is_err());
        }
        // `Bidirectional`: a peer of the source's group.
        check_propagation_tags(P::Bidirectional, shared, t(Some(7), None)).unwrap();
        check_propagation_tags(P::Bidirectional, shared_slave, t(Some(7), Some(1))).unwrap();
        for bad in [private, t(None, Some(7)), t(Some(8), None)] {
            assert!(check_propagation_tags(P::Bidirectional, shared, bad).is_err());
        }
        assert!(check_propagation_tags(P::Bidirectional, private, private).is_err());
        // Attach parents: never a shared mount (a `Bidirectional` volume);
        // a private or slave parent is fine.
        for ok in [private, slave, t(None, Some(7))] {
            check_parent_tags(ok).unwrap();
        }
        for bad in [shared, shared_slave] {
            let e = check_parent_tags(bad).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
            assert!(e.to_string().contains("shared mount"), "{e}");
        }
    }

    /// Privileged: the detached-clone sequence (`open_tree` in the source's
    /// namespace → propagation on the detached tree → `move_mount` below a
    /// **private** parent) yields exactly the requested relation to a
    /// shared source mount, proven from `mountinfo` and by real mount
    /// events: `Bidirectional` stays a peer (both directions), `HostToContainer`
    /// becomes a slave (host → bind only), `None` is private (neither). A
    /// private source is refused for `Bidirectional` / `HostToContainer`, and
    /// no bind is ever attached beneath the `Bidirectional` one (directly or
    /// through a symlink): it would land in the host source tree.
    #[test]
    #[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
    fn volume_bind_propagation_modes_follow_the_source_peer_group() {
        use rk_mount::MountPropagation as P;
        struct Detach(PathBuf, bool);
        impl Drop for Detach {
            fn drop(&mut self) {
                if self.1 && rustix::mount::unmount(&self.0, UnmountFlags::DETACH).is_err() {
                    return; // never recurse into a still-mounted tree
                }
                drop(std::fs::remove_dir_all(&self.0));
            }
        }
        if !rustix::process::geteuid().is_root() {
            assert_ne!(
                std::env::var("RK_REQUIRE_PRIVILEGED").as_deref(),
                Ok("1"),
                "requires root (mounts)"
            );
            println!("skipped: requires root (real mounts)");
            return;
        }
        let tmpfs = |p: &Path| {
            std::fs::create_dir_all(p).unwrap();
            rustix::mount::mount("tmpfs", p, "tmpfs", MountFlags::empty(), None).unwrap();
            std::fs::write(p.join("marker"), b"m").unwrap();
        };
        let mut base = Detach(scratch("propagation"), false);
        rustix::mount::mount_bind(&base.0, &base.0).unwrap();
        base.1 = true;
        // Private: nothing below leaks to (or from) the test's namespace.
        rustix::mount::mount_change(
            &base.0,
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )
        .unwrap();
        // The "host" source: its own shared peer group.
        let vroot = base.0.join("pods");
        std::fs::create_dir_all(&vroot).unwrap();
        rustix::mount::mount_bind(&vroot, &vroot).unwrap();
        rustix::mount::mount_change(&vroot, MountPropagationFlags::SHARED).unwrap();
        let vol = vroot.join("u1/volumes/plugins");
        std::fs::create_dir_all(&vol).unwrap();
        let rootfs = base.0.join("rootfs");
        for d in ["bidi", "h2c", "none"] {
            std::fs::create_dir_all(rootfs.join(d)).unwrap();
        }
        let pin = PinnedVolumeRoot::pin(&vroot).unwrap();
        let mount = |dst: &str, p: P| LaunchMount {
            container_path: PathBuf::from(dst),
            read_only: false,
            propagation: p,
            ..lm(&vol, "")
        };
        let mounts = [
            mount("/bidi", P::Bidirectional),
            mount("/h2c", P::HostToContainer),
            mount("/none", P::None),
        ];
        // Writable binds: the container side mounts tmpfs below them.
        assert!(mounts.iter().all(|m| !m.read_only));
        let mi = open_trusted_mountinfo().unwrap();
        let info = read_trusted_mountinfo(&mi).unwrap();
        let src_fd = rustix::fs::open(&vol, PIN_DIR, rustix::fs::Mode::empty()).unwrap();
        let src = source_peer_tags(src_fd.as_fd(), &info).unwrap();
        let group = src.shared.expect("source is shared");
        let mut staged = prepare_bind_mounts(Some(&pin), &mounts, &mut [], None).unwrap();
        for s in staged.iter().flatten().take(2) {
            assert_eq!(s.source, src);
        }
        let rootfd = rustix::fs::open(&rootfs, PIN_DIR, rustix::fs::Mode::empty()).unwrap();
        let applied = apply_bind_mounts(
            rootfd.as_fd(),
            &mounts,
            &mut staged,
            None,
            &mi,
            false,
            false,
        )
        .unwrap();
        assert_eq!(applied.len(), 3);
        assert!(applied.iter().all(|a| !a.read_only));
        let info = read_trusted_mountinfo(&mi).unwrap();
        let tags_of = |dst: &str| {
            let i = mounts
                .iter()
                .position(|m| m.container_path == Path::new(dst))
                .unwrap();
            let a = applied.iter().find(|a| a.index == i).unwrap();
            mount_peer_tags(&info, a.mount_id).unwrap()
        };
        assert_eq!(tags_of("/bidi").shared, Some(group));
        assert_eq!(
            tags_of("/h2c"),
            PeerTags {
                shared: None,
                master: Some(group)
            }
        );
        assert_eq!(tags_of("/none"), PeerTags::default());

        // Host → container: seen by `Bidirectional` and `HostToContainer`.
        tmpfs(&vol.join("from-host"));
        assert!(rootfs.join("bidi/from-host/marker").is_file());
        assert!(rootfs.join("h2c/from-host/marker").is_file());
        assert!(!rootfs.join("none/from-host/marker").exists());
        // Container → host: only `Bidirectional`.
        tmpfs(&rootfs.join("bidi/from-bidi"));
        tmpfs(&rootfs.join("h2c/from-h2c"));
        tmpfs(&rootfs.join("none/from-none"));
        assert!(vol.join("from-bidi/marker").is_file(), "Bidirectional");
        assert!(!vol.join("from-h2c/marker").exists(), "HostToContainer");
        assert!(!vol.join("from-none/marker").exists(), "None");
        // ... and never sideways into a `None` bind.
        assert!(!rootfs.join("none/from-bidi/marker").exists());
        assert!(rootfs.join("h2c/from-bidi/marker").is_file());

        // A later bind beneath the `Bidirectional` one — lexically or via an
        // in-root symlink — is refused before `move_mount`: it would be
        // published into the host source (`vol`).
        std::os::unix::fs::symlink("/bidi", rootfs.join("link")).unwrap();
        for (dst, p) in [
            ("/bidi/nested", P::None),
            ("/bidi/nested-h2c", P::HostToContainer),
            ("/link/via-symlink", P::None),
        ] {
            let child = [mount(dst, p)];
            let mut st = prepare_bind_mounts(Some(&pin), &child, &mut [], None).unwrap();
            let e = apply_bind_mounts(rootfd.as_fd(), &child, &mut st, None, &mi, false, false)
                .unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{dst}: {e}");
            assert!(e.to_string().contains("shared mount"), "{dst}: {e}");
        }
        let info = read_trusted_mountinfo(&mi).unwrap();
        let vol_s = vol.to_string_lossy().into_owned();
        assert!(
            !info.lines().any(|l| l.contains(&format!("{vol_s}/nested"))
                || l.contains(&format!("{vol_s}/via-symlink"))),
            "nothing reached the host source"
        );

        // A private source fails closed for both propagating modes.
        let private_vol = base.0.join("private/vol");
        std::fs::create_dir_all(&private_vol).unwrap();
        let ppin = PinnedVolumeRoot::pin(&base.0.join("private")).unwrap();
        for p in [P::Bidirectional, P::HostToContainer] {
            let m = [LaunchMount {
                container_path: PathBuf::from("/x"),
                read_only: false,
                propagation: p,
                ..lm(&private_vol, "")
            }];
            let e = prepare_bind_mounts(Some(&ppin), &m, &mut [], None).unwrap_err();
            assert!(e.to_string().contains("source mount to be"), "{p:?}: {e}");
        }
    }

    /// R4 P1-2: the read-only and `nodev` rootfs remounts build on the pinned
    /// fd's inherited flags ([`rk_mount::inherited_mount_flags`] /
    /// [`rk_mount::mount_flags_from_statvfs`]), so `MS_NOSYMFOLLOW` is never
    /// cleared; `mountinfo`'s `nosymfollow` option is recognised too.
    #[test]
    fn rootfs_remounts_preserve_nosymfollow() {
        use rustix::fs::StatVfsMountFlags as S;
        let inherited = rk_mount::mount_flags_from_statvfs(
            rk_mount::ST_NOSYMFOLLOW | S::NOSUID | S::NODEV | S::RELATIME,
        );
        let ro = readonly_remount_flags(inherited);
        assert!(
            ro.contains(
                MountFlags::NOSYMFOLLOW
                    | MountFlags::RDONLY
                    | MountFlags::BIND
                    | MountFlags::NOSUID
            ),
            "{ro:?}"
        );
        let nd = nodev_remount_flags(rk_mount::mount_flags_from_statvfs(rk_mount::ST_NOSYMFOLLOW));
        assert!(nd.contains(MountFlags::NOSYMFOLLOW | MountFlags::NODEV | MountFlags::BIND));
        assert!(!nd.contains(MountFlags::RDONLY));
        let mi = "40 1 0:20 / /r rw,nosuid,nosymfollow - overlay o rw\n";
        let t = mounts_under(mi, Path::new("/r"));
        assert!(
            t[0].flags
                .contains(MountFlags::NOSYMFOLLOW | MountFlags::NOSUID)
        );
    }

    /// P1-2: the read-only root is computed from the **host-path** trusted
    /// mountinfo (a volume can never stand in for it), limited to the rootfs
    /// subtree, and the root mount itself must report `ST_RDONLY`.
    #[test]
    fn readonly_root_uses_trusted_host_mountinfo() {
        let mi = "\
1 0 8:1 / / rw,relatime - ext4 /dev/sda1 rw
40 1 0:20 / /run/rk/rootfs/c1 rw,relatime - overlay o rw
41 40 259:1 /usr /run/rk/rootfs/c1/usr rw,nosuid,relatime - ext4 /dev/x rw
42 40 0:21 / /run/rk/rootfs/c1/proc rw,nosuid,nodev,noexec - proc proc rw
43 42 0:30 / /run/rk/rootfs/c1/proc/self/mountinfo rw,nodev,nosuid - ext4 /dev/v rw
44 40 0:22 / /run/rk/rootfs/c1/dev rw,nosuid - tmpfs tmpfs rw
45 40 0:31 / /run/rk/rootfs/c1/data rw,nosuid,nodev - ext4 /dev/v rw
46 1 0:32 / /run/rk/rootfs/c10 rw - overlay o rw
47 40 0:23 / /run/rk/rootfs/c1/sys ro,nosuid,nodev,noexec - sysfs sysfs ro
";
        let t = readonly_targets_under(mi, Path::new("/run/rk/rootfs/c1"));
        let ids: Vec<u64> = t.iter().map(|x| x.id).collect();
        // Host `/`, the sibling `c10`, `/proc` (incl. any shadowing volume)
        // and `/dev` are never targets; the user volume `/data` is listed
        // (it is skipped by mount id at apply time).
        assert_eq!(ids, [40, 41, 45, 47]);
        assert_eq!(t[0].inner, PathBuf::from("/"));
        assert_eq!(t[1].inner, PathBuf::from("/usr"));
        assert_eq!(t[1].abs, PathBuf::from("/run/rk/rootfs/c1/usr"));
        assert!(t[1].flags.contains(MountFlags::NOSUID | MountFlags::RDONLY));
        assert!(!t[0].ro && t[3].ro);
        use rustix::fs::StatVfsMountFlags as F;
        check_root_readonly(F::RDONLY | F::NOSUID).unwrap();
        let e = check_root_readonly(F::NOSUID).unwrap_err();
        assert!(e.to_string().contains("ST_RDONLY"), "{e}");
        assert!(is_proc_destination(Path::new("/proc")));
        assert!(is_proc_destination(Path::new("/proc/self/mountinfo")));
        assert!(!is_proc_destination(Path::new("/procfs")));
    }

    /// P0-2: the nodev pass sees the rootfs and **every** submount (the
    /// `/proc`/`/dev` skip of the read-only pass does not apply), reads each
    /// mount's current `nodev`, and `/` must report `ST_NODEV` before exec.
    #[test]
    fn rootfs_nodev_covers_every_submount() {
        let mi = "\
1 0 8:1 / / rw,relatime - ext4 /dev/sda1 rw
40 1 0:20 / /run/rk/rootfs/c1 rw,relatime - overlay o rw
48 40 0:20 / /run/rk/rootfs/c1 rw,nodev,relatime - overlay o rw
41 48 259:1 /usr /run/rk/rootfs/c1/usr rw,nosuid,relatime - ext4 /dev/x rw
44 48 0:22 / /run/rk/rootfs/c1/dev rw,nosuid,nodev - tmpfs tmpfs rw
46 1 0:32 / /run/rk/rootfs/c10 rw - overlay o rw
";
        let t = mounts_under(mi, Path::new("/run/rk/rootfs/c1"));
        let ids: Vec<u64> = t.iter().map(|x| x.id).collect();
        assert_eq!(ids, [40, 48, 41, 44]);
        let nodev: Vec<bool> = t
            .iter()
            .map(|x| x.flags.contains(MountFlags::NODEV))
            .collect();
        assert_eq!(nodev, [false, true, false, true]);
        // The read-only pass still skips `/dev`.
        let ro: Vec<u64> = readonly_targets_under(mi, Path::new("/run/rk/rootfs/c1"))
            .iter()
            .map(|x| x.id)
            .collect();
        assert_eq!(ro, [40, 48, 41]);
        use rustix::fs::StatVfsMountFlags as F;
        check_root_nodev(F::NODEV | F::NOSUID).unwrap();
        let e = check_root_nodev(F::NOSUID | F::RDONLY).unwrap_err();
        assert!(e.to_string().contains("ST_NODEV"), "{e}");
    }

    #[test]
    fn userns_overlay_rootfs_check_enforces_owner_and_writability() {
        use rustix::fs::StatVfsMountFlags as F;
        let m = crate::api::UserNsMapping {
            host_start: 65_536,
            length: 65_536,
        };
        let root = Path::new("/var/lib/rustkube/kubelet-rt/containers/c1/merged");
        check_userns_overlay_rootfs(root, m, 65_536, 65_536, F::NODEV, false).unwrap();
        check_userns_overlay_rootfs(root, m, 65_536, 65_536, F::NODEV, true).unwrap();
        check_userns_overlay_rootfs(root, m, 65_536, 65_536, F::NODEV | F::RDONLY, true).unwrap();
        // Owner mismatch must fail closed.
        for (uid, gid) in [(0, 0), (65_536, 0), (0, 65_536), (131_072, 131_072)] {
            let e = check_userns_overlay_rootfs(root, m, uid, gid, F::NODEV, false).unwrap_err();
            assert!(e.to_string().contains("host_start"), "{e}");
        }
        // Unexpected ST_RDONLY when readonly_rootfs is false must fail closed.
        let e = check_userns_overlay_rootfs(root, m, 65_536, 65_536, F::NODEV | F::RDONLY, false)
            .unwrap_err();
        assert!(e.to_string().contains("ST_RDONLY"), "{e}");
    }

    /// P1-1: `proc`, `dev` and `sys` are created/pinned strictly beneath the
    /// pinned rootfs fd; an image symlink (absolute, relative, dangling or
    /// to a directory inside the rootfs) or a non-directory is refused, and
    /// the container's `/proc` must be procfs and the launcher's own mount.
    #[test]
    fn rootfs_kernel_mountpoints_refuse_symlinks() {
        use std::os::unix::fs::symlink;
        let base = scratch("pinproc");
        let root = base.join("rootfs");
        std::fs::create_dir_all(root.join("x")).unwrap();
        std::fs::create_dir_all(root.join("dev")).unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        let rootfd = rustix::fs::open(&root, PIN_DIR, rustix::fs::Mode::empty()).unwrap();
        // Missing: created, then pinned (a real directory inside the rootfs).
        let p = pin_rootfs_dir(rootfd.as_fd(), "proc").unwrap();
        assert_eq!(fd_link(p.as_fd()).unwrap(), root.join("proc"));
        // Existing real directory: pinned.
        let d = pin_rootfs_dir(rootfd.as_fd(), "dev").unwrap();
        assert_eq!(fd_link(d.as_fd()).unwrap(), root.join("dev"));
        std::fs::remove_dir(root.join("proc")).unwrap();
        for (name, target) in [
            ("proc", base.join("outside")),
            ("proc", PathBuf::from("/x")),
            ("proc", PathBuf::from("x")),
            ("proc", PathBuf::from("/nonexistent-dangling")),
            ("sys", PathBuf::from("/proc")),
        ] {
            drop(std::fs::remove_file(root.join(name)));
            symlink(&target, root.join(name)).unwrap();
            let e = pin_rootfs_dir(rootfd.as_fd(), name).unwrap_err();
            assert!(
                e.to_string().contains(&format!("rootfs /{name}"))
                    && e.to_string().contains("RESOLVE_NO_SYMLINKS"),
                "{name} -> {target:?}: {e}"
            );
            // An optional mountpoint is refused just the same.
            assert!(pin_rootfs_dir_opt(rootfd.as_fd(), name).is_err());
            // Nothing was created through the link.
            assert!(!base.join("outside").join(name).exists());
            std::fs::remove_file(root.join(name)).unwrap();
        }
        std::fs::write(root.join("sys"), b"file").unwrap();
        assert!(pin_rootfs_dir(rootfd.as_fd(), "sys").is_err());
        for bad_name in ["", ".", "..", "a/b"] {
            assert!(pin_rootfs_dir(rootfd.as_fd(), bad_name).is_err());
        }
        // `/proc` must be procfs and exactly the launcher's mount.
        check_container_proc(PROC_SUPER_MAGIC, 7, Some(7)).unwrap();
        check_container_proc(PROC_SUPER_MAGIC, 7, None).unwrap();
        assert!(check_container_proc(PROC_SUPER_MAGIC, 8, Some(7)).is_err());
        let e = check_container_proc(0xEF53, 7, Some(7)).unwrap_err();
        assert!(e.to_string().contains("PROC_SUPER_MAGIC"), "{e}");
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// P1-3: `/a/b` (initially a symlink to `/x`) and `/a`, requested in
    /// reverse order: the lexical parent `/a` is attached first, the child is
    /// resolved only afterwards.
    #[test]
    fn nested_binds_honor_lexical_parents() {
        use std::os::unix::fs::symlink;
        let base = scratch("lex");
        let root = base.join("rootfs");
        std::fs::create_dir_all(root.join("a")).unwrap();
        std::fs::create_dir_all(root.join("x")).unwrap();
        symlink("/x", root.join("a/b")).unwrap();
        let rootfs = open_dir(&root);
        let f = rootfs.as_fd();
        let k_ab = dest_key(f, Path::new("/a/b")).unwrap();
        assert_eq!(k_ab.resolved, ["x"]);
        assert_eq!(k_ab.lexical, ["a", "b"]);
        // Resolved depth alone ties (1 vs 1) and would keep `/a/b` first.
        assert_eq!(resolved_dest_depth(f, Path::new("/a")).unwrap(), 1);
        let order = mount_order(f, &[Path::new("/a/b"), Path::new("/a")]).unwrap();
        assert_eq!(order, vec![1, 0]);
        // Pure selection: lexical and resolved ancestry both block.
        let key = |l: &[&str], r: &[&str]| DestKey {
            lexical: l.iter().map(|s| (*s).to_owned()).collect(),
            resolved: r.iter().map(|s| (*s).to_owned()).collect(),
        };
        assert_eq!(
            next_mount(&[key(&["a", "b"], &["x"]), key(&["a"], &["a"])]),
            1
        );
        assert_eq!(
            next_mount(&[
                key(&["l", "sub"], &["deep", "er", "dir", "sub"]),
                key(&["deep", "er", "dir"], &["deep", "er", "dir"]),
            ]),
            1
        );
        assert_eq!(next_mount(&[key(&["b"], &["b"]), key(&["a"], &["a"])]), 0);
        // Cyclic aliases: never panics, shallowest resolved wins.
        assert_eq!(
            next_mount(&[key(&["p"], &["q", "r"]), key(&["q"], &["p", "s", "t"])]),
            0
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// P1-1: nested binds are ordered by their *resolved* depth, so a
    /// destination reached through a symlinked parent is mounted after the
    /// shallower real path it lives under.
    #[test]
    fn mount_order_uses_resolved_destination_depth() {
        use std::os::unix::fs::symlink;
        let base = scratch("order");
        let root = base.join("rootfs");
        std::fs::create_dir_all(root.join("deep/er/dir")).unwrap();
        std::fs::create_dir_all(root.join("var")).unwrap();
        std::fs::create_dir_all(root.join("run")).unwrap();
        symlink("/deep/er/dir", root.join("l")).unwrap();
        symlink("../run", root.join("var/run")).unwrap();
        let rootfs = open_dir(&root);
        let f = rootfs.as_fd();
        assert_eq!(resolved_dest_depth(f, Path::new("/l/sub")).unwrap(), 4);
        assert_eq!(
            resolved_dest_depth(f, Path::new("/deep/er/dir")).unwrap(),
            3
        );
        assert_eq!(
            resolved_dest_depth(f, Path::new("/var/run/x/y")).unwrap(),
            3
        );
        assert_eq!(resolved_dest_depth(f, Path::new("/new/a")).unwrap(), 2);
        // Raw depth would mount `/l/sub` (2) before `/deep/er/dir` (3) and
        // shadow it; resolved depth applies the parent first.
        let order = mount_order(f, &[Path::new("/l/sub"), Path::new("/deep/er/dir")]).unwrap();
        assert_eq!(order, vec![1, 0]);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn readonly_targets_carry_mount_ids() {
        let mi = "\
22 1 0:20 / / rw,relatime - overlay o rw
31 22 0:40 / /dev/shm/ro-vol ro,relatime - ext4 /dev/x rw
32 22 0:41 / /data rw,relatime - ext4 /dev/x rw
";
        let t = readonly_targets_with_ids(mi);
        let ids: Vec<u64> = t.iter().map(|(id, _, _)| *id).collect();
        assert_eq!(ids, [22, 32]);
        assert_eq!(t[1].1, PathBuf::from("/data"));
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

    /// F-300: `--device` round-trips exactly (a non-canonical, empty-access
    /// or relative one is refused), becomes one exact allow rule, needs a
    /// full-isolation rootfs without a user namespace, and a non-privileged
    /// container's device is refused ([`crate::devcg::DEVCG_REFUSED`])
    /// unless the leaf's device program is attached.
    #[test]
    fn device_flags_rules_and_devcg_gate() {
        let d = LaunchDevice {
            container_path: PathBuf::from("/dev/fake0"),
            access: crate::devcg::ACC_READ | crate::devcg::ACC_WRITE,
            block: false,
            major: 10,
            minor: 200,
        };
        let blk = LaunchDevice {
            container_path: PathBuf::from("/dev/disk/x"),
            access: crate::devcg::ACC_RWM,
            block: true,
            major: 7,
            minor: 3,
        };
        let spec = LaunchSpec {
            isolation: Some(Isolation::Full),
            rootfs: Some(PathBuf::from("/r")),
            devices: vec![d.clone(), blk.clone()],
            ..LaunchSpec::default()
        };
        let args = spec.to_args();
        assert_eq!(LaunchSpec::parse(args).unwrap(), spec);
        for bad in [
            ["--device", "0:c:1:3", "/dev/x"],
            ["--device", "8:c:1:3", "/dev/x"],
            ["--device", "6:x:1:3", "/dev/x"],
            ["--device", "6:c:1", "/dev/x"],
            ["--device", "6:c:1:3:4", "/dev/x"],
            ["--device", "06:c:1:3", "/dev/x"],
            ["--device", "6:c:1:3", "dev/x"],
        ] {
            assert!(LaunchSpec::parse(os(&bad)).is_err(), "{bad:?}");
        }
        assert_eq!(
            d.rule(),
            crate::devcg::DeviceRule {
                ty: crate::devcg::DevType::Char,
                major: Some(10),
                minor: Some(200),
                access: crate::devcg::ACC_READ | crate::devcg::ACC_WRITE,
            }
        );
        assert_eq!(blk.rule().ty, crate::devcg::DevType::Block);
        let rules = [d.rule()];
        assert!(matches!(
            DevicePolicy::of(&spec, &rules),
            DevicePolicy::DefaultDeny(r) if r == rules.as_slice()
        ));
        let privileged = LaunchSpec {
            privileged: true,
            ..spec.clone()
        };
        assert!(matches!(
            DevicePolicy::of(&privileged, &rules),
            DevicePolicy::AllowAll
        ));

        check_launch_device_spec(&spec).unwrap();
        for f in [
            (|s: &mut LaunchSpec| s.isolation = Some(Isolation::None)) as fn(&mut LaunchSpec),
            |s| s.rootfs = None,
            |s| {
                s.userns = Some(crate::api::UserNsMapping {
                    host_start: 1 << 16,
                    length: 1 << 16,
                });
            },
            |s| s.devices = vec![LaunchDevice::default(); crate::api::MAX_DEVICES + 1],
        ] {
            let mut s = spec.clone();
            f(&mut s);
            assert!(check_launch_device_spec(&s).is_err(), "{s:?}");
        }

        let e = check_launch_devcg(&spec).unwrap_err();
        assert!(crate::devcg::is_devcg_refusal(&e.to_string()), "{e}");
        assert!(e.to_string().contains("/dev/fake0"), "{e}");
        check_launch_devcg(&LaunchSpec {
            devcg_attached: true,
            ..spec
        })
        .unwrap();
        check_launch_devcg(&privileged).unwrap();
    }

    /// F-300: a passed device fd must still be the granted node.
    #[test]
    fn device_fd_must_be_the_granted_node() {
        let open = |p: &str| {
            rustix::fs::open(
                p,
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .unwrap()
        };
        let null = LaunchDevice {
            container_path: PathBuf::from("/dev/n"),
            access: crate::devcg::ACC_READ,
            block: false,
            major: 1,
            minor: 3,
        };
        assert_eq!(
            stat_device_fd(open("/dev/null").as_fd()).unwrap(),
            (false, 1, 3)
        );
        check_device_fd(open("/dev/null").as_fd(), &null).unwrap();
        assert!(check_device_fd(open("/dev/zero").as_fd(), &null).is_err());
        let as_block = LaunchDevice {
            block: true,
            ..null
        };
        assert!(check_device_fd(open("/dev/null").as_fd(), &as_block).is_err());
        assert!(stat_device_fd(open("/proc/self/stat").as_fd()).is_err());
        assert!(stat_device_fd(open("/dev").as_fd()).is_err());
    }

    /// F-298(a): `--devcg-attached` round-trips for `init`, and every other
    /// mode refuses it before doing anything (rt never asserts it).
    #[test]
    fn devcg_attached_is_init_only() {
        let dc = LaunchSpec::parse(os(&["--devcg-attached", "--", "x"])).unwrap();
        assert!(dc.devcg_attached);
        assert_eq!(LaunchSpec::parse(dc.to_args()).unwrap(), dc);
        assert!(!LaunchSpec::parse(os(&["--", "x"])).unwrap().devcg_attached);
        for mode in ["container", "exec", "exec-relay", "sandbox", "clone-proc"] {
            assert_eq!(
                main_with_args(os(&[mode, "--devcg-attached", "--", "x"]).into_iter()),
                2,
                "{mode}"
            );
        }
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
            "--volume-root",
            "/v/pods",
            "--volume-root-ident",
            "2049:77",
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
        assert_eq!(a.volume_root_ident, Some((2049, 77)));
        assert_eq!(LaunchSpec::parse(a.to_args()).unwrap(), a);
        assert!(LaunchSpec::parse(os(&["--id", "a/b"])).is_err());
        assert!(LaunchSpec::parse(os(&["--bogus"])).is_err());
        assert!(LaunchSpec::parse(os(&["--caps", "zz"])).is_err());
        assert!(LaunchSpec::parse(os(&["--volume-root-ident", "1"])).is_err());
        // B4: `--host-network` round-trips and drops only the `net` pin.
        let hn = LaunchSpec::parse(os(&["--sandbox", "/run/sb/p", "--host-network", "--", "x"]))
            .unwrap();
        assert!(hn.host_network);
        assert_eq!(LaunchSpec::parse(hn.to_args()).unwrap(), hn);
        let names = |h, i| pinned_namespaces(h, i).map(|(n, _)| n).collect::<Vec<_>>();
        assert_eq!(names(false, false), ["net", "ipc", "uts"]);
        assert_eq!(names(true, false), ["ipc", "uts"]);
        // `hostIPC` drops only the `ipc` pin; `uts` is always private.
        assert_eq!(names(false, true), ["net", "uts"]);
        assert_eq!(names(true, true), ["uts"]);
        // `--host-ipc` / `--host-pid` / `--share-pid` round-trip.
        for flag in ["--host-ipc", "--host-pid", "--share-pid"] {
            let p = LaunchSpec::parse(os(&["--sandbox", "/run/sb/p", flag, "--", "x"])).unwrap();
            assert_eq!(
                (p.host_ipc, p.host_pid, p.share_pid),
                (
                    flag == "--host-ipc",
                    flag == "--host-pid",
                    flag == "--share-pid"
                )
            );
            assert_eq!(LaunchSpec::parse(p.to_args()).unwrap(), p);
            p.check_pid_mode().unwrap();
        }
        assert!(LaunchSpec::parse(os(&["--volume-root-ident", "a:b"])).is_err());
        // The initial exec pty size round-trips; zero / malformed sizes are refused.
        let t =
            LaunchSpec::parse(os(&["--tty", "--tty-size", "31x97", "--", "stty", "size"])).unwrap();
        assert_eq!((t.tty, t.tty_size), (true, Some((31, 97))));
        assert_eq!(LaunchSpec::parse(t.to_args()).unwrap(), t);
        for bad in ["0x80", "24x0", "24", "x", "24x80x1", "-1x80"] {
            assert!(
                LaunchSpec::parse(os(&["--tty-size", bad])).is_err(),
                "{bad}"
            );
        }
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
        assert!(envs.contains(&("HOME".into(), Some(DEFAULT_HOME.into()))));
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
    fn prepare_bind_mounts_checks_vroot_and_build_mounts_checks_rootfs() {
        assert!(
            prepare_bind_mounts(None, &[], &mut [], None)
                .unwrap()
                .is_empty()
        );
        let m = LaunchMount {
            source_root: PathBuf::from("/v/pods/u1/volumes/v"),
            sub_path: String::new(),
            container_path: PathBuf::from("/data"),
            read_only: true,
            root_identity: Some((1, 2)),
            subpath_symlinks_beneath: false,
            host_path: false,
            propagation: Default::default(),
            devices: false,
            source_fd: false,
            non_recursive_read_only: false,
        };
        let e = prepare_bind_mounts(None, std::slice::from_ref(&m), &mut [], None).unwrap_err();
        assert!(e.to_string().contains("--volume-root"), "{e}");
        let spec = LaunchSpec {
            mounts: vec![m],
            ..LaunchSpec::default()
        };
        let e = build_mounts(&spec, None, (&mut [], Vec::new()), None, None).unwrap_err();
        assert!(e.to_string().contains("mounts require a rootfs"), "{e}");

        // hostPath mount works ONLY through a passed source fd (`source_fd: true`),
        // never by pathname in `open_mount_source`; rejects missing fd, mismatched
        // identity, symlink fd, writable fd, anonymous pipe fd, and symlink escape
        // in `sub_path`.
        let base = std::fs::canonicalize(scratch("hostpath-open")).unwrap();
        let dir = base.join("hp");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ok.txt"), b"hi").unwrap();
        std::os::unix::fs::symlink("/etc", dir.join("escape")).unwrap();
        std::os::unix::fs::symlink(&dir, base.join("sym-hp")).unwrap();
        let open_dir_path = |p: &Path| {
            rustix::fs::openat2(
                rustix::fs::CWD,
                p,
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
                rustix::fs::ResolveFlags::NO_MAGICLINKS,
            )
            .unwrap()
        };
        let mut hm = LaunchMount {
            source_root: dir.clone(),
            sub_path: "ok.txt".to_owned(),
            container_path: PathBuf::from("/mnt/ok.txt"),
            read_only: true,
            subpath_symlinks_beneath: false,
            root_identity: Some(ident(&dir)),
            host_path: true,
            propagation: Default::default(),
            devices: false,
            source_fd: true,
            non_recursive_read_only: false,
        };
        // Valid passed fd + sub_path succeeds.
        adopt_passed_mount_source(&hm, Some(open_dir_path(&dir)))
            .expect("valid passed fd sub_path");
        // Through a symlink resolved by kubelet (openat2 RESOLVE_NO_MAGICLINKS) succeeds.
        adopt_passed_mount_source(&hm, Some(open_dir_path(&base.join("sym-hp"))))
            .expect("passed fd resolved through symlink");
        // Missing fd fails closed.
        let e = adopt_passed_mount_source(&hm, None).unwrap_err();
        assert!(e.to_string().contains("passed source fd"), "{e}");
        // Never through `open_mount_source` (the `--volume-root` path), even with `source_fd: false`.
        let vpin = PinnedVolumeRoot::pin(&base).unwrap();
        assert!(open_mount_source(&vpin, &hm).is_err());
        let path_only_hp = LaunchMount {
            source_fd: false,
            ..hm.clone()
        };
        assert!(open_mount_source(&vpin, &path_only_hp).is_err());
        // Symlink fd itself (O_PATH|O_NOFOLLOW on a symlink) is rejected.
        let sym_fd = rustix::fs::openat2(
            rustix::fs::CWD,
            base.join("sym-hp"),
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
            rustix::fs::ResolveFlags::NO_MAGICLINKS,
        )
        .unwrap();
        assert!(adopt_passed_mount_source(&hm, Some(sym_fd)).is_err());
        // Writable fd is rejected.
        let rw_fd = rustix::fs::open(
            dir.join("ok.txt"),
            rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let rw_m = LaunchMount {
            sub_path: String::new(),
            root_identity: Some(ident(&dir.join("ok.txt"))),
            ..hm.clone()
        };
        assert!(adopt_passed_mount_source(&rw_m, Some(rw_fd)).is_err());
        // Pipe fd (non-filesystem) is rejected.
        let (pr, _pw) = rustix::pipe::pipe().unwrap();
        let pst = rustix::fs::fstat(&pr).unwrap();
        let pipe_m = LaunchMount {
            sub_path: String::new(),
            root_identity: Some((pst.st_dev, pst.st_ino)),
            ..hm.clone()
        };
        assert!(adopt_passed_mount_source(&pipe_m, Some(pr)).is_err());
        // Escaping sub_path symlink is rejected.
        hm.sub_path = "escape/hosts".to_owned();
        assert!(adopt_passed_mount_source(&hm, Some(open_dir_path(&dir))).is_err());
        // Mismatched root_identity is rejected.
        hm.sub_path.clear();
        hm.root_identity = Some((0, 0));
        assert!(adopt_passed_mount_source(&hm, Some(open_dir_path(&dir))).is_err());
        // LaunchSpec CLI roundtrip preserves --host-network, host-path and source-fd.
        let round = LaunchSpec {
            host_network: true,
            mounts: vec![hm],
            ..LaunchSpec::default()
        };
        assert_eq!(LaunchSpec::parse(round.to_args()).unwrap(), round);
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn describe_bits() {
        assert_eq!(applied::describe(0), "none");
        assert_eq!(
            applied::describe(applied::PID | crate::cgroup::applied::LEAF),
            "pid,cgroup-leaf"
        );
    }

    /// The exact wire bytes of the `RTM_NEWLINK` "`lo` up" request, and the
    /// `NLMSG_ERROR` (ACK / errno) decoder.
    #[test]
    fn loopback_up_netlink_msg_and_ack_codec() {
        let msg = encode_set_loopback_up_msg(42);
        let mut want = Vec::new();
        // struct nlmsghdr { u32 len; u16 type; u16 flags; u32 seq; u32 pid; }
        want.extend_from_slice(&40_u32.to_ne_bytes());
        want.extend_from_slice(&16_u16.to_ne_bytes()); // RTM_NEWLINK
        want.extend_from_slice(&5_u16.to_ne_bytes()); // NLM_F_REQUEST | NLM_F_ACK
        want.extend_from_slice(&42_u32.to_ne_bytes());
        want.extend_from_slice(&0_u32.to_ne_bytes());
        // struct ifinfomsg { u8 family; u8 pad; u16 type; i32 index; u32 flags; u32 change; }
        want.extend_from_slice(&[0, 0]);
        want.extend_from_slice(&0_u16.to_ne_bytes());
        want.extend_from_slice(&0_i32.to_ne_bytes());
        want.extend_from_slice(&1_u32.to_ne_bytes()); // IFF_UP
        want.extend_from_slice(&1_u32.to_ne_bytes()); // change mask: IFF_UP only
        // struct nlattr { u16 len; u16 type; } + "lo\0", padded to 4 bytes
        want.extend_from_slice(&7_u16.to_ne_bytes());
        want.extend_from_slice(&3_u16.to_ne_bytes()); // IFLA_IFNAME
        want.extend_from_slice(b"lo\0\0");
        assert_eq!(msg.as_slice(), want.as_slice());
        assert_eq!(msg.len() % 4, 0, "netlink messages are 4-byte aligned");

        // `NLMSG_ERROR`: header + i32 errno + the echoed request header.
        let reply = |msg_type: u16, seq: u32, errno: i32| {
            let mut b = Vec::new();
            b.extend_from_slice(&36_u32.to_ne_bytes());
            b.extend_from_slice(&msg_type.to_ne_bytes());
            b.extend_from_slice(&0_u16.to_ne_bytes());
            b.extend_from_slice(&seq.to_ne_bytes());
            b.extend_from_slice(&0_u32.to_ne_bytes());
            b.extend_from_slice(&errno.to_ne_bytes());
            b.extend_from_slice(&[0; 16]);
            b
        };
        assert!(parse_netlink_ack(&reply(NLMSG_ERROR, 42, 0), 42).unwrap());
        // Another sequence number, another message type, an empty datagram: no answer yet.
        assert!(!parse_netlink_ack(&reply(NLMSG_ERROR, 99, 0), 42).unwrap());
        assert!(!parse_netlink_ack(&reply(RTM_NEWLINK, 42, 0), 42).unwrap());
        assert!(!parse_netlink_ack(&[], 42).unwrap());
        // The ACK is found behind an unrelated message in the same datagram.
        let mut two = reply(RTM_NEWLINK, 7, 0);
        two.extend_from_slice(&reply(NLMSG_ERROR, 42, 0));
        assert!(parse_netlink_ack(&two, 42).unwrap());
        // Kernel errors surface as their errno (`-ENODEV`, `-EPERM`).
        for errno in [19, 1] {
            let e = parse_netlink_ack(&reply(NLMSG_ERROR, 42, -errno), 42).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(errno));
        }
        // Malformed datagrams fail closed: an `NLMSG_ERROR` without its errno,
        // a length below the header size, a length beyond the datagram.
        let header = |len: u32| {
            let mut b = Vec::new();
            b.extend_from_slice(&len.to_ne_bytes());
            b.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
            b.extend_from_slice(&0_u16.to_ne_bytes());
            b.extend_from_slice(&42_u32.to_ne_bytes());
            b.extend_from_slice(&0_u32.to_ne_bytes());
            b
        };
        for len in [16, 8, 64] {
            let e = parse_netlink_ack(&header(len), 42).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "len={len}");
        }
        // R11: a zero errno WITHOUT the echoed request header (20 B) is not
        // an ACK, and a partial message header is never "no answer yet".
        let mut short_ack = header(20);
        short_ack.extend_from_slice(&0_i32.to_ne_bytes());
        let e = parse_netlink_ack(&short_ack, 42).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "20-byte ACK");
        let full = reply(NLMSG_ERROR, 42, 0);
        for cut in [1, 15] {
            let e = parse_netlink_ack(full.get(..cut).unwrap(), 42).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "cut={cut}");
        }
        // ... also behind a complete unrelated message.
        let mut tail = reply(RTM_NEWLINK, 7, 0);
        tail.extend_from_slice(full.get(..15).unwrap());
        let e = parse_netlink_ack(&tail, 42).unwrap_err();
        assert_eq!(
            e.kind(),
            io::ErrorKind::InvalidData,
            "partial trailing header"
        );
    }

    /// One TCP connection to this network namespace's own `127.0.0.1` (what
    /// CoreDNS `plugin/health` does): `ENETUNREACH` while `lo` is DOWN.
    fn loopback_roundtrip() -> io::Result<()> {
        let listener = std::net::TcpListener::bind("0.0.0.0:0")?;
        let port = listener.local_addr()?.port();
        std::net::TcpStream::connect(("127.0.0.1", port)).map(drop)
    }

    /// Body of [`run_sandbox_brings_loopback_up`], run as uid 0 of a fresh
    /// user + mount namespace.
    fn sandbox_loopback_inner() {
        let dir = scratch("sandbox-lo");
        run_sandbox(&dir, "lo-host", Isolation::Full, None, false, false).unwrap();
        // This thread now lives in the sandbox's net/ipc/uts namespaces.
        assert_eq!(rustix::system::uname().nodename().to_bytes(), b"lo-host");
        loopback_roundtrip().expect("loopback must work in the sandbox netns");
        assert_eq!(unpin_sandbox(&dir), SANDBOX_NAMESPACES.len());

        // B4 `hostNetwork`: no new netns (the caller's stays, `lo` already
        // UP), no `net` pin; ipc/uts are fresh and keep the caller's hostname.
        let hn = scratch("sandbox-hostnet");
        let net_before = std::fs::read_link("/proc/thread-self/ns/net").unwrap();
        let ipc_before = std::fs::read_link("/proc/thread-self/ns/ipc").unwrap();
        run_sandbox(&hn, "ignored-pod-name", Isolation::Full, None, true, false).unwrap();
        assert_eq!(
            std::fs::read_link("/proc/thread-self/ns/net").unwrap(),
            net_before
        );
        assert_ne!(
            std::fs::read_link("/proc/thread-self/ns/ipc").unwrap(),
            ipc_before
        );
        assert_eq!(rustix::system::uname().nodename().to_bytes(), b"lo-host");
        assert!(!hn.join("net").exists(), "hostNetwork pins no netns");
        assert!(hn.join("ipc").exists() && hn.join("uts").exists());
        loopback_roundtrip().expect("host-network sandbox keeps a working lo");
        assert_eq!(unpin_sandbox(&hn), 2, "only ipc/uts were pinned");
        drop(std::fs::remove_dir_all(&hn));

        // `hostIPC` (+ `hostNetwork`): neither net nor ipc is created or
        // pinned; only `uts` is fresh.
        let hi = scratch("sandbox-hostipc");
        let net_before = std::fs::read_link("/proc/thread-self/ns/net").unwrap();
        let ipc_before = std::fs::read_link("/proc/thread-self/ns/ipc").unwrap();
        let uts_before = std::fs::read_link("/proc/thread-self/ns/uts").unwrap();
        run_sandbox(&hi, "ignored-pod-name", Isolation::Full, None, true, true).unwrap();
        assert_eq!(
            std::fs::read_link("/proc/thread-self/ns/net").unwrap(),
            net_before
        );
        assert_eq!(
            std::fs::read_link("/proc/thread-self/ns/ipc").unwrap(),
            ipc_before,
            "hostIPC creates no ipc namespace"
        );
        assert_ne!(
            std::fs::read_link("/proc/thread-self/ns/uts").unwrap(),
            uts_before
        );
        assert!(!hi.join("net").exists() && !hi.join("ipc").exists());
        assert!(hi.join("uts").exists());
        assert_eq!(unpin_sandbox(&hi), 1, "only uts was pinned");
        drop(std::fs::remove_dir_all(&hi));
        // `hostIPC` with a user namespace is refused before anything happens.
        let m = crate::api::UserNsMapping {
            host_start: 65_536,
            length: 65_536,
        };
        let e = run_sandbox(&hi, "x", Isolation::Full, Some(m), false, true).unwrap_err();
        assert!(e.to_string().contains("hostIPC"), "{e}");

        // Control: a bare `unshare(CLONE_NEWNET)` leaves `lo` DOWN, which the
        // probe detects, and `set_loopback_up` alone repairs it.
        sys::unshare_namespaces(UnshareFlags::NEWNET).unwrap();
        let e = loopback_roundtrip().expect_err("lo is DOWN in a fresh netns");
        assert_eq!(e.raw_os_error(), Some(101), "ENETUNREACH expected: {e}");
        set_loopback_up().unwrap();
        loopback_roundtrip().unwrap();
        drop(std::fs::remove_dir_all(&dir));
    }

    /// `run_sandbox` leaves `lo` UP in the network namespace it creates (real
    /// kernel, real netlink). Needs `CAP_SYS_ADMIN`/`CAP_NET_ADMIN`, so the test
    /// re-executes itself under `unshare -Urm` and self-skips where
    /// unprivileged user namespaces are unavailable.
    #[test]
    fn run_sandbox_brings_loopback_up() {
        use std::process::{Command, Stdio};
        const INNER: &str = "RK_RT_TEST_SANDBOX_LO_INNER";
        const NAME: &str = "launch::tests::run_sandbox_brings_loopback_up";
        if std::env::var_os(INNER).is_some() {
            sandbox_loopback_inner();
            return;
        }
        let userns = Command::new("unshare")
            .args(["-Urm", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !userns.is_ok_and(|s| s.success()) {
            assert!(
                std::env::var_os("RK_REQUIRE_USERNS").is_none(),
                "RK_REQUIRE_USERNS is set but `unshare -Urm` is not permitted"
            );
            eprintln!("SKIP run_sandbox_brings_loopback_up: `unshare -Urm` is not permitted here");
            return;
        }
        let out = Command::new("unshare")
            .args(["-Urm", "--"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(INNER, "1")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success() && text.contains("1 passed"),
            "inner run failed ({}):\n{text}",
            out.status
        );
        eprintln!("run_sandbox_brings_loopback_up: verified in a fresh user+net namespace");
    }

    /// Astra R1 BLOCKER #1 + R2 Blocker #3 policy: `/proc` and volume kernel
    /// pseudo-fs hardening key strictly on explicit `privileged` (never on
    /// `capabilities`), while `procMount: Unmasked` (`unmasked_proc_mount`)
    /// skips only canonical `/proc` & `/sys` hardening.
    #[test]
    fn proc_sys_read_only_unless_privileged() {
        use rustix::fs::StatVfsMountFlags as F;
        // `privileged: false` with `ALL` capabilities still gets hardening.
        let non_priv_all_caps = LaunchSpec {
            host_network: true,
            caps: Some(PRIVILEGED_CAPS),
            privileged: false,
            unmasked_proc_mount: false,
            ..LaunchSpec::default()
        };
        assert!(should_harden_proc(
            non_priv_all_caps.privileged,
            non_priv_all_caps.unmasked_proc_mount
        ));
        assert!(should_harden_volume_kernel_fs(non_priv_all_caps.privileged));
        assert_eq!(
            LaunchSpec::parse(non_priv_all_caps.to_args()).unwrap(),
            non_priv_all_caps
        );

        // `procMount: Unmasked` on a non-privileged container skips canonical
        // `/proc` masking/readonly but STILL hardens volume kernel pseudo-fs.
        let unmasked = LaunchSpec {
            privileged: false,
            unmasked_proc_mount: true,
            ..LaunchSpec::default()
        };
        assert!(!should_harden_proc(
            unmasked.privileged,
            unmasked.unmasked_proc_mount
        ));
        assert!(should_harden_volume_kernel_fs(unmasked.privileged));
        assert_eq!(LaunchSpec::parse(unmasked.to_args()).unwrap(), unmasked);

        // Only explicit `privileged: true` disables both.
        let priv_spec = LaunchSpec {
            privileged: true,
            caps: Some(PRIVILEGED_CAPS),
            ..LaunchSpec::default()
        };
        assert!(!should_harden_proc(
            priv_spec.privileged,
            priv_spec.unmasked_proc_mount
        ));
        assert!(!should_harden_volume_kernel_fs(priv_spec.privileged));
        assert_eq!(LaunchSpec::parse(priv_spec.to_args()).unwrap(), priv_spec);

        assert!(check_proc_sys_readonly(F::NOSUID | F::NODEV).is_err());
        assert!(check_proc_sys_readonly(F::RDONLY | F::NOSUID).is_ok());
    }

    /// Audit2 P0 + R2 Blocker #1 + R3 Blocker #2 pure unit test: deny-by-default
    /// data-fs allowlist driven from a single `mountinfo` `fstype` classifier —
    /// `devtmpfs`, `resctrl`, unknown/future kernel pseudo-fs, `proc`, `sysfs`,
    /// `cgroup2`, etc. are all hardened by default while `tmpfs` and disk/network
    /// data filesystems remain writable.
    #[test]
    fn kernel_pseudo_fs_volume_hardening_policy() {
        for fs in [
            "proc",
            "sysfs",
            "resctrl",
            "future_kernfs",
            "debugfs",
            "tracefs",
            "securityfs",
            "selinuxfs",
            "smackfs",
            "configfs",
            "efivarfs",
            "pstore",
            "bpf",
            "fusectl",
            "binfmt_misc",
            "cgroup",
            "cgroup2",
            "devtmpfs",
            "devpts",
            "hugetlbfs",
            "mqueue",
            "autofs",
        ] {
            assert!(is_kernel_pseudo_fstype(fs), "fstype {fs}");
            assert!(volume_mount_must_be_readonly(false, true, fs));
            assert!(!volume_mount_must_be_readonly(false, false, fs));
            assert!(volume_mount_must_be_readonly(true, false, fs));
        }
        for regular in [
            "ext2",
            "ext3",
            "ext4",
            "tmpfs",
            "ramfs",
            "overlay",
            "xfs",
            "btrfs",
            "erofs",
            "squashfs",
            "f2fs",
            "vfat",
            "exfat",
            "ntfs3",
            "zfs",
            "nfs4",
            "cifs",
            "smb3",
            "ceph",
            "fuse",
            "fuse.sshfs",
            "9p",
            "virtiofs",
            "ocfs2",
        ] {
            assert!(!is_kernel_pseudo_fstype(regular), "regular {regular}");
            assert!(!volume_mount_must_be_readonly(false, true, regular));
            assert!(volume_mount_must_be_readonly(true, true, regular));
        }

        // Remount flags preserve inherited submount flags while forcing
        // `ro,noexec` onto non-data/kernel mounts in non-privileged containers.
        let inherited = MountFlags::NOSYMFOLLOW | MountFlags::NOATIME;
        let non_priv_devtmpfs = volume_remount_flags_for(inherited, false, true, "devtmpfs");
        assert!(non_priv_devtmpfs.contains(
            inherited
                | MountFlags::BIND
                | MountFlags::NODEV
                | MountFlags::NOSUID
                | MountFlags::NOEXEC
                | MountFlags::RDONLY
        ));
        let non_priv_resctrl = volume_remount_flags_for(inherited, false, true, "resctrl");
        assert!(non_priv_resctrl.contains(
            inherited
                | MountFlags::BIND
                | MountFlags::NODEV
                | MountFlags::NOSUID
                | MountFlags::NOEXEC
                | MountFlags::RDONLY
        ));
        let non_priv_tmpfs = volume_remount_flags_for(inherited, false, true, "tmpfs");
        assert!(
            non_priv_tmpfs
                .contains(inherited | MountFlags::BIND | MountFlags::NODEV | MountFlags::NOSUID)
        );
        assert!(!non_priv_tmpfs.contains(MountFlags::RDONLY));
        assert!(!non_priv_tmpfs.contains(MountFlags::NOEXEC));
        let priv_proc = volume_remount_flags_for(inherited, false, false, "proc");
        assert!(!priv_proc.contains(MountFlags::RDONLY));
        assert!(!priv_proc.contains(MountFlags::NOEXEC));
    }

    fn assert_fstype_hardening_matches_verifiers(fstype: &str, expect_ro: bool) {
        let hardened_ro = volume_mount_must_be_readonly(false, true, fstype);
        assert_eq!(
            hardened_ro, expect_ro,
            "volume_mount_must_be_readonly mismatch for {fstype}"
        );
        let flags = volume_remount_flags_for(MountFlags::empty(), false, true, fstype);
        assert_eq!(
            flags.contains(MountFlags::RDONLY),
            expect_ro,
            "RDONLY flag mismatch for {fstype}"
        );
        assert_eq!(
            flags.contains(MountFlags::NOEXEC),
            expect_ro,
            "NOEXEC flag mismatch for {fstype}"
        );

        let mut opts = vec![if flags.contains(MountFlags::RDONLY) {
            "ro"
        } else {
            "rw"
        }];
        if flags.contains(MountFlags::NOSUID) {
            opts.push("nosuid");
        }
        if flags.contains(MountFlags::NODEV) {
            opts.push("nodev");
        }
        if flags.contains(MountFlags::NOEXEC) {
            opts.push("noexec");
        }
        let opts_str = opts.join(",");
        let pre_mi = format!("50 1 0:40 / /r/node/sub {opts_str} - {fstype} none rw\n");
        let parsed = mounts_under(&pre_mi, Path::new("/r/node"));
        let entry = parsed.first().expect("single volume entry");
        assert!(
            volume_mount_hardened_for(entry, hardened_ro, true),
            "pre-pivot verifier rejected hardened mount for {fstype} ({opts_str})"
        );

        let post_mi = format!(
            "\
40 1 0:20 / / rw,nodev,relatime - overlay o rw
42 40 0:21 / /proc rw,nosuid,nodev,noexec - proc proc rw
43 42 0:21 /sys /proc/sys ro,nosuid,nodev,noexec - proc proc rw
50 40 8:1 / /node rw,nosuid,nodev - ext4 /dev/sda1 rw
51 50 0:40 / /node/sub {opts_str} - {fstype} none rw
"
        );
        let leaks = writable_kernel_fs_mounts(&post_mi, Path::new("/"), 42);
        assert!(
            leaks.is_empty(),
            "post-pivot verifier rejected hardened mount for {fstype} ({opts_str}): {leaks:?}"
        );

        if expect_ro {
            let unhardened_mi =
                format!("50 1 0:40 / /r/node/sub rw,nosuid,nodev - {fstype} none rw\n");
            let unhardened = mounts_under(&unhardened_mi, Path::new("/r/node"));
            let bad_entry = unhardened.first().expect("single unhardened entry");
            assert!(
                !volume_mount_hardened_for(bad_entry, false, true),
                "pre-pivot verifier must reject rw {fstype}"
            );
            let bad_post = format!(
                "\
40 1 0:20 / / rw,nodev,relatime - overlay o rw
42 40 0:21 / /proc rw,nosuid,nodev,noexec - proc proc rw
50 40 8:1 / /node rw,nosuid,nodev - ext4 /dev/sda1 rw
51 50 0:40 / /node/sub rw,nosuid,nodev - {fstype} none rw
"
            );
            assert_eq!(
                writable_kernel_fs_mounts(&bad_post, Path::new("/"), 42)
                    .iter()
                    .map(|t| t.id)
                    .collect::<Vec<_>>(),
                vec![51],
                "post-pivot verifier must flag rw {fstype}"
            );
        }
    }

    /// Astra R3 Blocker #2 pure unit test: the hardening pass
    /// (`volume_mount_must_be_readonly` + `volume_remount_flags_for`) and BOTH
    /// verifiers (`volume_mount_hardened_for`, `writable_kernel_fs_mounts`)
    /// agree for every fstype in the table — specifically including `devtmpfs`
    /// (which shares `TMPFS_MAGIC` in `statfs(2)`) vs `tmpfs`.
    #[test]
    fn volume_hardening_and_verifier_agree_for_all_fstypes() {
        let table: &[(&str, bool)] = &[
            ("devtmpfs", true),
            ("tmpfs", false),
            ("ramfs", false),
            ("sysfs", true),
            ("proc", true),
            ("cgroup", true),
            ("cgroup2", true),
            ("resctrl", true),
            ("debugfs", true),
            ("tracefs", true),
            ("securityfs", true),
            ("selinuxfs", true),
            ("configfs", true),
            ("efivarfs", true),
            ("pstore", true),
            ("bpf", true),
            ("fusectl", true),
            ("binfmt_misc", true),
            ("devpts", true),
            ("hugetlbfs", true),
            ("mqueue", true),
            ("autofs", true),
            ("future_kernfs", true),
            ("ext2", false),
            ("ext3", false),
            ("ext4", false),
            ("xfs", false),
            ("btrfs", false),
            ("overlay", false),
            ("erofs", false),
            ("squashfs", false),
            ("f2fs", false),
            ("vfat", false),
            ("exfat", false),
            ("ntfs3", false),
            ("zfs", false),
            ("nfs4", false),
            ("cifs", false),
            ("smb3", false),
            ("ceph", false),
            ("fuse", false),
            ("fuseblk", false),
            ("fuse.sshfs", false),
            ("9p", false),
            ("virtiofs", false),
            ("ocfs2", false),
        ];
        for &(fstype, expect_ro) in table {
            assert_fstype_hardening_matches_verifiers(fstype, expect_ro);
        }
    }

    /// Astra R2 #1 regression guard: no bind-mount or idmapped-rootfs helper in
    /// `launch.rs` changes propagation on a detached `open_tree(OPEN_TREE_CLONE)`
    /// fd (Linux >= 6.16 rejects that with `EINVAL`). Propagation is applied
    /// only AFTER `move_mount` attaches the tree inside the already-private
    /// container mount namespace.
    #[test]
    fn detached_bind_clones_never_change_propagation_before_attach() {
        let src = include_str!("launch.rs");
        for sig in ["fn clone_idmapped_tree(", "fn prepare_bind_mounts("] {
            let body = fn_body(src, sig);
            assert!(
                !body.contains("set_propagation(") && !body.contains("mount_change("),
                "{sig} must not change propagation on a detached open_tree clone:\n{body}"
            );
        }
        let apply = fn_body(src, "fn apply_bind_mounts(");
        assert!(
            !apply.contains("pod_volume_attrs("),
            "apply_bind_mounts must not delegate to rk_mount::DetachedTree::attach (sets propagation on detached fd)"
        );
        assert!(
            !apply.contains("set_propagation("),
            "apply_bind_mounts must not call set_propagation on a detached fd"
        );
        let detached_impl = fn_body(src, "impl DetachedTreeFd {");
        let mv = detached_impl
            .find("rustix::mount::move_mount(")
            .expect("DetachedTreeFd::attach must call move_mount");
        let prop = detached_impl
            .find("rustix::mount::mount_change(")
            .expect("DetachedTreeFd::attach must set propagation after attach");
        assert!(
            mv < prop,
            "DetachedTreeFd::attach must call move_mount before mount_change"
        );
        let rootfs = fn_body(src, "fn setup_rootfs(");
        let rootfs_mv = rootfs
            .find("attach idmapped rootfs")
            .expect("setup_rootfs attaches idmapped rootfs");
        let rootfs_prop = rootfs
            .find("make idmapped rootfs private")
            .expect("setup_rootfs privatizes idmapped rootfs after move_mount");
        assert!(
            rootfs_mv < rootfs_prop,
            "setup_rootfs must call move_mount before mount_change on idmapped rootfs"
        );
    }

    fn memory_emptydir_propagation_inner() {
        use rk_mount::MountPropagation as P;
        struct Detach(PathBuf, bool);
        impl Drop for Detach {
            fn drop(&mut self) {
                if self.1 && rustix::mount::unmount(&self.0, UnmountFlags::DETACH).is_err() {
                    return;
                }
                drop(std::fs::remove_dir_all(&self.0));
            }
        }
        let mut base = Detach(scratch("mem-emptydir-prop"), false);
        rustix::mount::mount("tmpfs", &base.0, "tmpfs", MountFlags::empty(), None).unwrap();
        base.1 = true;
        rustix::mount::mount_change(
            &base.0,
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )
        .unwrap();

        // Shared host-side volume root containing a memory-backed emptyDir (`tmpfs`).
        let vroot = base.0.join("pods");
        std::fs::create_dir_all(&vroot).unwrap();
        rustix::mount::mount_bind(&vroot, &vroot).unwrap();
        rustix::mount::mount_change(&vroot, MountPropagationFlags::SHARED).unwrap();
        let mem_vol = vroot.join("u1/volumes/empty-dir/mem");
        std::fs::create_dir_all(&mem_vol).unwrap();
        rustix::mount::mount("tmpfs", &mem_vol, "tmpfs", MountFlags::empty(), None).unwrap();
        rustix::mount::mount_change(&mem_vol, MountPropagationFlags::SHARED).unwrap();

        let rootfs = base.0.join("rootfs");
        std::fs::create_dir_all(rootfs.join("mem-none")).unwrap();
        std::fs::create_dir_all(rootfs.join("mem-h2c")).unwrap();

        let pin = PinnedVolumeRoot::pin(&vroot).unwrap();
        let mounts = [
            LaunchMount {
                container_path: PathBuf::from("/mem-none"),
                read_only: false,
                propagation: P::None,
                ..lm(&mem_vol, "")
            },
            LaunchMount {
                container_path: PathBuf::from("/mem-h2c"),
                read_only: false,
                propagation: P::HostToContainer,
                ..lm(&mem_vol, "")
            },
        ];
        let mi = open_trusted_mountinfo().unwrap();
        let info = read_trusted_mountinfo(&mi).unwrap();
        let src_fd = rustix::fs::open(&mem_vol, PIN_DIR, rustix::fs::Mode::empty()).unwrap();
        let src = source_peer_tags(src_fd.as_fd(), &info).unwrap();
        let group = src.shared.expect("memory emptyDir source is shared");

        let mut staged = prepare_bind_mounts(Some(&pin), &mounts, &mut [], None).unwrap();
        let rootfd = rustix::fs::open(&rootfs, PIN_DIR, rustix::fs::Mode::empty()).unwrap();
        let applied = apply_bind_mounts(
            rootfd.as_fd(),
            &mounts,
            &mut staged,
            None,
            &mi,
            should_harden_volume_kernel_fs(false),
            false,
        )
        .expect("memory emptyDir binds must attach cleanly on Linux >= 6.16");
        assert_eq!(applied.len(), 2);

        // Both binds are writable and backed by the memory emptyDir.
        std::fs::write(rootfs.join("mem-none/from-none"), b"ok-none")
            .expect("mem-none must be writable");
        std::fs::write(rootfs.join("mem-h2c/from-h2c"), b"ok-h2c")
            .expect("mem-h2c must be writable");
        assert_eq!(
            std::fs::read(mem_vol.join("from-none")).unwrap(),
            b"ok-none"
        );
        assert_eq!(std::fs::read(mem_vol.join("from-h2c")).unwrap(), b"ok-h2c");

        // Requested propagation is enforced on the attached mounts.
        let info = read_trusted_mountinfo(&mi).unwrap();
        let tags_of = |dst: &str| {
            let i = mounts
                .iter()
                .position(|m| m.container_path == Path::new(dst))
                .unwrap();
            let a = applied.iter().find(|a| a.index == i).unwrap();
            mount_peer_tags(&info, a.mount_id).unwrap()
        };
        assert_eq!(tags_of("/mem-none"), PeerTags::default());
        assert_eq!(
            tags_of("/mem-h2c"),
            PeerTags {
                shared: None,
                master: Some(group),
            }
        );

        // Host -> container propagation reaches `/mem-h2c` only, never `/mem-none`.
        let sub = mem_vol.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        rustix::mount::mount("tmpfs", &sub, "tmpfs", MountFlags::empty(), None).unwrap();
        std::fs::write(sub.join("m"), b"1").unwrap();
        assert!(rootfs.join("mem-h2c/sub/m").is_file());
        assert!(!rootfs.join("mem-none/sub/m").exists());
    }

    /// Astra R2 #1 (real kernel): a memory-backed `emptyDir` (`tmpfs`) volume
    /// mounts writable with the requested propagation (`None` and
    /// `HostToContainer`) without changing propagation on a detached clone
    /// (which Linux >= 6.16 rejects with `EINVAL`). Fails (never skips) under
    /// `RK_REQUIRE_USERNS=1`.
    #[test]
    fn memory_emptydir_volume_mounts_writable_with_requested_propagation() {
        use std::process::{Command, Stdio};
        const INNER: &str = "RK_RT_TEST_MEM_EMPTYDIR_PROP_INNER";
        const NAME: &str =
            "launch::tests::memory_emptydir_volume_mounts_writable_with_requested_propagation";
        if std::env::var_os(INNER).is_some() {
            memory_emptydir_propagation_inner();
            return;
        }
        let unshare_flag = if rustix::process::geteuid().is_root()
            && Command::new("unshare")
                .args(["-mnpf", "--mount-proc", "true"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        {
            Some("-mnpf")
        } else if Command::new("unshare")
            .args(["-Urmnpf", "--mount-proc", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            Some("-Urmnpf")
        } else {
            None
        };
        let Some(unshare_flag) = unshare_flag else {
            assert!(
                std::env::var_os("RK_REQUIRE_USERNS").is_none(),
                "RK_REQUIRE_USERNS is set but `unshare -Urmnpf --mount-proc` is not permitted"
            );
            eprintln!(
                "SKIP memory_emptydir_volume_mounts_writable_with_requested_propagation: \
                 `unshare -Urmnpf --mount-proc` is not permitted here"
            );
            return;
        };
        let out = Command::new("unshare")
            .args([unshare_flag, "--"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(INNER, "1")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success() && text.contains("1 passed"),
            "inner run failed ({}):\n{text}",
            out.status
        );
    }

    /// Audit2 P0 + R2 Blocker #1 pure unit test: `volume_mount_hardened_for`
    /// and post-pivot `writable_kernel_fs_mounts` reject `rw resctrl` at depth,
    /// unknown kernel fs, `/node/dev`, and every procfs/sysfs alias while
    /// allowing canonical `/dev/{null,...}` and allowlisted data filesystems.
    #[test]
    fn post_pivot_writable_kernel_fs_mounts_catches_aliases() {
        let vol_mi = "\
50 1 0:40 / /r/node rw,nosuid,nodev - ext4 /dev/vda1 rw
51 50 0:41 / /r/node/var/log rw,nosuid,nodev - tmpfs tmpfs rw
52 50 0:42 / /r/node/proc rw,nosuid,nodev,noexec - proc proc rw
53 50 0:43 / /r/node/proc-ro ro,nosuid,nodev,noexec - proc proc rw
54 50 0:44 / /r/node/proc-exec ro,nosuid,nodev - proc proc rw
55 50 0:45 / /r/node/sys/fs/resctrl rw,nosuid,nodev,noexec - resctrl resctrl rw
56 50 0:46 / /r/node/sys/fs/resctrl-ro ro,nosuid,nodev,noexec - resctrl resctrl rw
";
        let vt = mounts_under(vol_mi, Path::new("/r/node"));
        assert!(volume_mount_hardened_for(&vt[0], false, true));
        assert!(volume_mount_hardened_for(&vt[1], false, true));
        assert!(!volume_mount_hardened_for(&vt[2], false, true));
        assert!(volume_mount_hardened_for(&vt[2], false, false));
        assert!(volume_mount_hardened_for(&vt[3], false, true));
        assert!(!volume_mount_hardened_for(&vt[4], false, true));
        assert!(
            !volume_mount_hardened_for(&vt[5], false, true),
            "rw resctrl submount at depth must be rejected"
        );
        assert!(volume_mount_hardened_for(&vt[6], false, true));

        let clean_mi = "\
40 1 0:20 / / rw,nodev,relatime - overlay o rw
42 40 0:21 / /proc rw,nosuid,nodev,noexec - proc proc rw
43 42 0:21 /sys /proc/sys ro,nosuid,nodev,noexec - proc proc rw
44 40 0:22 / /sys ro,nosuid,nodev,noexec - sysfs sysfs ro
45 40 0:6 /null /dev/null rw,nosuid - devtmpfs devtmpfs rw
46 42 0:6 /null /proc/kcore ro,nosuid - devtmpfs devtmpfs rw
50 40 8:1 / /node rw,nosuid,nodev - ext4 /dev/sda1 rw
51 50 0:23 / /node/proc ro,nosuid,nodev,noexec - proc proc rw
52 50 0:24 / /node/sys ro,nosuid,nodev,noexec - sysfs sysfs rw
53 52 0:25 / /node/sys/fs/cgroup ro,nosuid,nodev,noexec - cgroup2 cgroup2 rw
54 50 0:26 / /node/var/log rw,nosuid,nodev - tmpfs tmpfs rw
";
        assert!(writable_kernel_fs_mounts(clean_mi, Path::new("/"), 42).is_empty());

        let leaky_mi = "\
40 1 0:20 / / rw,nodev,relatime - overlay o rw
42 40 0:21 / /proc rw,nosuid,nodev,noexec - proc proc rw
43 42 0:21 /sys /proc/sys ro,nosuid,nodev,noexec - proc proc rw
44 43 0:21 /sys/net /proc/sys/net rw,nosuid,nodev,noexec - proc proc rw
50 40 8:1 / /node rw,nosuid,nodev - ext4 /dev/sda1 rw
51 50 0:23 / /node/proc rw,nosuid,nodev,noexec - proc proc rw
52 50 0:24 / /node/sys rw,nosuid,nodev,noexec - sysfs sysfs rw
53 52 0:25 / /node/sys/fs/resctrl rw,nosuid,nodev,noexec - resctrl resctrl rw
54 51 0:26 / /node/proc/sys/fs/binfmt_misc rw,nosuid,nodev,noexec - binfmt_misc binfmt_misc rw
55 40 0:21 /sys/net /netctl rw,nosuid,nodev,noexec - proc proc rw
56 50 0:27 / /node/deep/sub/unknown rw,nosuid,nodev,noexec - future_kernfs none rw
57 50 0:6 / /node/dev rw,nosuid,nodev - devtmpfs devtmpfs rw
";
        let bad_ids: Vec<u64> = writable_kernel_fs_mounts(leaky_mi, Path::new("/"), 42)
            .into_iter()
            .map(|t| t.id)
            .collect();
        assert_eq!(bad_ids, [44, 51, 52, 53, 54, 55, 56, 57]);
        let wrong_id: Vec<u64> = writable_kernel_fs_mounts(clean_mi, Path::new("/"), 999)
            .into_iter()
            .map(|t| t.id)
            .collect();
        assert_eq!(wrong_id, [42]);
    }

    /// Inner body of [`host_network_proc_sys_net_is_read_only`]: runs as
    /// root of fresh user + mount + pid + **net** namespaces, i.e. exactly a
    /// euid-0 payload whose `/proc/sys/net` is its (here: throwaway)
    /// network namespace — what a `hostNetwork` container sees of the node.
    fn proc_sys_readonly_inner() {
        struct Detach(PathBuf, bool);
        impl Drop for Detach {
            fn drop(&mut self) {
                if self.1 && rustix::mount::unmount(&self.0, UnmountFlags::DETACH).is_err() {
                    return;
                }
                drop(std::fs::remove_dir_all(&self.0));
            }
        }
        let mut base = Detach(scratch("proc-sys-ro"), false);
        rustix::mount::mount("tmpfs", &base.0, "tmpfs", MountFlags::empty(), None).unwrap();
        base.1 = true;
        rustix::mount::mount_change(
            &base.0,
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )
        .unwrap();

        let rootfs = base.0.join("rootfs");
        let dir = rootfs.join("proc");
        std::fs::create_dir_all(&dir).unwrap();
        rustix::mount::mount(
            "proc",
            &dir,
            "proc",
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            None,
        )
        .unwrap();
        let knob = dir.join("sys/net/ipv4/ip_forward");
        let v = std::fs::read(&knob).unwrap();
        // Control: without the hardening euid 0 rewrites the net sysctl.
        std::fs::write(&knob, &v).expect("default procfs /proc/sys/net is writable");
        let proc = rustix::fs::open(&dir, PIN_DIR, rustix::fs::Mode::empty()).unwrap();
        make_proc_sys_readonly(proc.as_fd()).unwrap();
        let e = std::fs::write(&knob, &v).expect_err("/proc/sys/net must be read-only");
        assert_eq!(
            e.raw_os_error(),
            Some(rustix::io::Errno::ROFS.raw_os_error()),
            "{e}"
        );
        let sys = rk_mount::open_beneath_no_symlinks(&proc, "sys", PIN_DIR).unwrap();
        check_proc_sys_readonly(rustix::fs::fstatvfs(&sys).unwrap().f_flag).unwrap();
        let sys_net = rk_mount::open_beneath_no_symlinks(&proc, "sys/net", PIN_DIR).unwrap();
        check_proc_sys_readonly(rustix::fs::fstatvfs(&sys_net).unwrap().f_flag).unwrap();
        verify_default_proc_hardening(proc.as_fd());
        assert_eq!(std::fs::read(&knob).unwrap(), v, "still readable");
        assert!(dir.join("self/status").exists(), "rest of /proc unaffected");

        // Writable recursive hostPath volume (like `hostPath: /` mounted at `/node`)
        // containing a procfs submount and an ordinary writable tmpfs submount.
        proc_sys_readonly_volume_check(&base.0, &rootfs, &proc, &v);
        verify_seccomp_blocks_remount(sys.as_fd());
        // Seccomp denies `umount2`, so the dying throwaway mount namespace cleans up.
        base.1 = false;
        drop((sys_net, sys, proc));
    }

    fn verify_default_proc_hardening(proc: BorrowedFd<'_>) {
        // Blocker #2: verify ST_RDONLY on `/proc/irq`, `/proc/sysrq-trigger`,
        // `/proc/bus`, `/proc/fs` and masking on `/proc/kcore` / `/proc/keys`
        // (and any other present default masked/readonly path).
        let canonical_proc_id = rk_mount::mount_id(proc).unwrap();
        let path_ro_flags = rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC;
        for rel in ["irq", "sysrq-trigger", "bus", "fs"] {
            if let Ok(fd) = rk_mount::open_beneath_no_symlinks(proc, rel, path_ro_flags) {
                check_proc_sys_readonly(rustix::fs::fstatvfs(&fd).unwrap().f_flag)
                    .unwrap_or_else(|e| panic!("/proc/{rel} must be ST_RDONLY: {e}"));
            }
        }
        assert!(
            rk_mount::open_beneath_no_symlinks(proc, "irq", path_ro_flags).is_ok(),
            "/proc/irq expected on Linux"
        );
        for rel in DEFAULT_PROC_MASKED_PATHS {
            if let Ok(fd) = rk_mount::open_beneath_no_symlinks(proc, rel, path_ro_flags) {
                assert_ne!(
                    rk_mount::mount_id(&fd).unwrap(),
                    canonical_proc_id,
                    "/proc/{rel} must be masked"
                );
                check_proc_sys_readonly(rustix::fs::fstatvfs(&fd).unwrap().f_flag).unwrap();
            }
        }
    }

    fn verify_seccomp_blocks_remount(sys: BorrowedFd<'_>) {
        // Blocker #3: under RuntimeDefault seccomp (even if the process still
        // holds CAP_SYS_ADMIN / ALL caps!), attempting to remount `/proc/sys`
        // rw via BOTH legacy `mount(2)` and `mount_setattr(2)` fails with
        // EPERM and the mount stays ST_RDONLY.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            rustix::thread::set_no_new_privs(true).unwrap();
            sys::install_runtime_default_seccomp().unwrap();
            let remount_err = rustix::mount::mount_remount(
                proc_fd_path(sys),
                MountFlags::BIND | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
                "",
            )
            .expect_err("RuntimeDefault seccomp must block mount(MS_REMOUNT)");
            assert_eq!(remount_err, rustix::io::Errno::PERM);
            let setattr_err = sys::mount_setattr_try_clear_rdonly(sys)
                .expect_err("RuntimeDefault seccomp must block mount_setattr");
            assert_eq!(
                setattr_err.raw_os_error(),
                Some(rustix::io::Errno::PERM.raw_os_error())
            );
            check_proc_sys_readonly(rustix::fs::fstatvfs(sys).unwrap().f_flag).unwrap();
        }
    }

    fn proc_sys_readonly_volume_check(base: &Path, rootfs: &Path, proc: &OwnedFd, v: &[u8]) {
        let vroot = base.join("pods");
        let vol = vroot.join("u1/rustkube-rt-staging/c1/0");
        let vol_proc = vol.join("proc");
        let vol_log = vol.join("var/log");
        std::fs::create_dir_all(&vol_proc).unwrap();
        std::fs::create_dir_all(&vol_log).unwrap();
        rustix::mount::mount(
            "proc",
            &vol_proc,
            "proc",
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            None,
        )
        .unwrap();
        rustix::mount::mount("tmpfs", &vol_log, "tmpfs", MountFlags::empty(), None).unwrap();
        let host_vol_knob = vol_proc.join("sys/net/ipv4/ip_forward");
        std::fs::write(&host_vol_knob, v).expect("host-side vol/proc/sys/net starts writable");

        std::fs::create_dir_all(rootfs.join("node")).unwrap();
        let pin = PinnedVolumeRoot::pin(&vroot).unwrap();
        let mounts = [LaunchMount {
            container_path: PathBuf::from("/node"),
            read_only: false,
            ..lm(&vol, "")
        }];
        let mi = open_trusted_mountinfo().unwrap();
        let mut staged = prepare_bind_mounts(Some(&pin), &mounts, &mut [], None).unwrap();
        let rootfd = rustix::fs::open(rootfs, PIN_DIR, rustix::fs::Mode::empty()).unwrap();
        let _applied = apply_bind_mounts(
            rootfd.as_fd(),
            &mounts,
            &mut staged,
            None,
            &mi,
            should_harden_volume_kernel_fs(false),
            false,
        )
        .unwrap();

        // Both views of sys/net must be ST_RDONLY and refuse writes with EROFS.
        let vol_net_dir = rootfs.join("node/proc/sys/net");
        let vol_net_fd =
            rustix::fs::open(&vol_net_dir, PIN_DIR, rustix::fs::Mode::empty()).unwrap();
        check_proc_sys_readonly(rustix::fs::fstatvfs(&vol_net_fd).unwrap().f_flag).unwrap();
        let vol_knob = vol_net_dir.join("ipv4/ip_forward");
        let ve = std::fs::write(&vol_knob, v)
            .expect_err("volume <vol>/proc/sys/net must be read-only in non-privileged container");
        assert_eq!(
            ve.raw_os_error(),
            Some(rustix::io::Errno::ROFS.raw_os_error()),
            "{ve}"
        );
        assert_eq!(
            std::fs::read(&vol_knob).unwrap(),
            v,
            "volume proc still readable"
        );
        std::fs::write(rootfs.join("node/var/log/ok"), b"ok").expect("ordinary submount stays rw");
        std::fs::write(&host_vol_knob, v).expect("host-side procfs mount unaffected");

        let canonical_proc_id = rk_mount::mount_id(proc).unwrap();
        let post_mi = read_trusted_mountinfo(&mi).unwrap();
        verify_kernel_fs_mounts_under(rootfd.as_fd(), rootfs, &post_mi, canonical_proc_id).unwrap();

        // Privileged containers keep writable volume procfs submounts, and the
        // non-privileged verifier rejects a tree containing one.
        std::fs::create_dir_all(rootfs.join("node-priv")).unwrap();
        let priv_mounts = [LaunchMount {
            container_path: PathBuf::from("/node-priv"),
            read_only: false,
            ..lm(&vol, "")
        }];
        let mut priv_staged = prepare_bind_mounts(Some(&pin), &priv_mounts, &mut [], None).unwrap();
        let _priv_applied = apply_bind_mounts(
            rootfd.as_fd(),
            &priv_mounts,
            &mut priv_staged,
            None,
            &mi,
            should_harden_volume_kernel_fs(true),
            false,
        )
        .unwrap();
        std::fs::write(rootfs.join("node-priv/proc/sys/net/ipv4/ip_forward"), v)
            .expect("privileged container keeps writable volume procfs submount");
        let leaky_mi = read_trusted_mountinfo(&mi).unwrap();
        let err =
            verify_kernel_fs_mounts_under(rootfd.as_fd(), rootfs, &leaky_mi, canonical_proc_id)
                .expect_err("non-privileged verifier must reject writable /node-priv/proc");
        assert!(err.to_string().contains("/node-priv/proc"), "{err}");
        drop((vol_net_fd, rootfd));
    }

    /// Astra R1 BLOCKER #1 (real kernel): [`make_proc_sys_readonly`] — what
    /// the launcher applies to every non-privileged container's fresh
    /// procfs — turns a writable `/proc/sys/net` knob into `EROFS`. Needs
    /// `CAP_SYS_ADMIN`, so the test re-executes itself under `unshare
    /// -Urmnpf` and self-skips where that (or a fresh procfs) is not
    /// permitted (failing instead when `RK_REQUIRE_USERNS` is set).
    #[test]
    fn host_network_proc_sys_net_is_read_only() {
        use std::process::{Command, Stdio};
        const INNER: &str = "RK_RT_TEST_PROC_SYS_RO_INNER";
        const NAME: &str = "launch::tests::host_network_proc_sys_net_is_read_only";
        if std::env::var_os(INNER).is_some() {
            proc_sys_readonly_inner();
            return;
        }
        let unshare_flag = if Command::new("unshare")
            .args(["-Urmnpf", "--mount-proc", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            Some("-Urmnpf")
        } else if rustix::process::geteuid().is_root()
            && Command::new("unshare")
                .args(["-mnpf", "--mount-proc", "true"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        {
            Some("-mnpf")
        } else {
            None
        };
        let Some(unshare_flag) = unshare_flag else {
            assert!(
                std::env::var_os("RK_REQUIRE_USERNS").is_none(),
                "RK_REQUIRE_USERNS is set but `unshare -Urmnpf --mount-proc` is not permitted"
            );
            eprintln!(
                "SKIP host_network_proc_sys_net_is_read_only: \
                 `unshare -Urmnpf --mount-proc` is not permitted here"
            );
            return;
        };
        let out = Command::new("unshare")
            .args([unshare_flag, "--"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(INNER, "1")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success() && text.contains("1 passed"),
            "inner run failed ({}):\n{text}",
            out.status
        );
    }

    fn mount_devtmpfs_fixture(vol_dev: &Path, mi: &OwnedFd) {
        use rustix::fs::Mode;
        use rustix::mount::{MoveMountFlags, OpenTreeFlags};
        match rustix::mount::mount("devtmpfs", vol_dev, "devtmpfs", MountFlags::empty(), None) {
            Ok(()) => {}
            Err(rustix::io::Errno::PERM) => {
                // Inside an unprivileged user namespace, `mount("devtmpfs")`
                // returns EPERM; recursively bind the host's `/dev` (which is
                // `devtmpfs` on real Linux hosts).
                let host_dev = rustix::fs::open("/dev", PIN_DIR, Mode::empty()).unwrap();
                let tree = rustix::mount::open_tree(
                    &host_dev,
                    "",
                    OpenTreeFlags::AT_EMPTY_PATH
                        | OpenTreeFlags::OPEN_TREE_CLONE
                        | OpenTreeFlags::OPEN_TREE_CLOEXEC
                        | OpenTreeFlags::AT_RECURSIVE,
                )
                .unwrap();
                let dst = rustix::fs::open(vol_dev, PIN_DIR, Mode::empty()).unwrap();
                rustix::mount::move_mount(
                    &tree,
                    "",
                    &dst,
                    "",
                    MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH
                        | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
                )
                .unwrap();
            }
            Err(e) => panic!("mount devtmpfs failed: {e}"),
        }
        let vol_dev_fd = rustix::fs::open(vol_dev, PIN_DIR, Mode::empty()).unwrap();
        #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
        let dev_magic = rustix::fs::fstatfs(&vol_dev_fd).unwrap().f_type as i64;
        assert_eq!(
            dev_magic,
            rk_mount::TMPFS_MAGIC,
            "devtmpfs shares TMPFS_MAGIC in statfs(2)"
        );
        let pre_mi = read_trusted_mountinfo(mi).unwrap();
        let dev_canon = fd_link(vol_dev_fd.as_fd()).unwrap();
        let dev_entry = mounts_under(&pre_mi, &dev_canon);
        assert!(
            dev_entry.iter().any(|t| t.fstype == "devtmpfs"),
            "fixture <vol>/dev must be devtmpfs in mountinfo: {dev_entry:?}"
        );
    }

    fn host_root_volume_devtmpfs_inner() {
        use rustix::fs::{Mode, OFlags, StatVfsMountFlags};
        struct Detach(PathBuf, bool);
        impl Drop for Detach {
            fn drop(&mut self) {
                if self.1 && rustix::mount::unmount(&self.0, UnmountFlags::DETACH).is_err() {
                    return;
                }
                drop(std::fs::remove_dir_all(&self.0));
            }
        }
        let mut base = Detach(scratch("host-root-devtmpfs"), false);
        rustix::mount::mount("tmpfs", &base.0, "tmpfs", MountFlags::empty(), None).unwrap();
        base.1 = true;
        rustix::mount::mount_change(
            &base.0,
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )
        .unwrap();

        let rootfs = base.0.join("rootfs");
        let proc_dir = rootfs.join("proc");
        std::fs::create_dir_all(&proc_dir).unwrap();
        rustix::mount::mount(
            "proc",
            &proc_dir,
            "proc",
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            None,
        )
        .unwrap();
        let proc = rustix::fs::open(&proc_dir, PIN_DIR, Mode::empty()).unwrap();
        make_proc_sys_readonly(proc.as_fd()).unwrap();

        let vroot = base.0.join("pods");
        let vol = vroot.join("u1/rustkube-rt-staging/c1/0");
        let vol_dev = vol.join("dev");
        let vol_proc = vol.join("proc");
        let vol_log = vol.join("var/log");
        std::fs::create_dir_all(&vol_dev).unwrap();
        std::fs::create_dir_all(&vol_proc).unwrap();
        std::fs::create_dir_all(&vol_log).unwrap();

        let mi = open_trusted_mountinfo().unwrap();
        mount_devtmpfs_fixture(&vol_dev, &mi);
        rustix::mount::mount(
            "proc",
            &vol_proc,
            "proc",
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            None,
        )
        .unwrap();
        rustix::mount::mount("tmpfs", &vol_log, "tmpfs", MountFlags::empty(), None).unwrap();

        std::fs::create_dir_all(rootfs.join("node")).unwrap();
        let pin = PinnedVolumeRoot::pin(&vroot).unwrap();
        let mounts = [LaunchMount {
            container_path: PathBuf::from("/node"),
            read_only: false,
            ..lm(&vol, "")
        }];
        let mut staged = prepare_bind_mounts(Some(&pin), &mounts, &mut [], None).unwrap();
        let rootfd = rustix::fs::open(&rootfs, PIN_DIR, Mode::empty()).unwrap();
        let _applied = apply_bind_mounts(
            rootfd.as_fd(),
            &mounts,
            &mut staged,
            None,
            &mi,
            should_harden_volume_kernel_fs(false),
            false,
        )
        .expect("non-privileged writable hostPath: / with devtmpfs /node/dev must succeed");

        let node_dev_fd = rustix::fs::open(
            rootfs.join("node/dev"),
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let dev_flags = rustix::fs::fstatvfs(&node_dev_fd).unwrap().f_flag;
        for want in [
            StatVfsMountFlags::RDONLY,
            StatVfsMountFlags::NODEV,
            StatVfsMountFlags::NOSUID,
            StatVfsMountFlags::NOEXEC,
        ] {
            assert!(
                dev_flags.contains(want),
                "/node/dev missing {want:?}: {dev_flags:?}"
            );
        }
        let write_err = std::fs::write(rootfs.join("node/dev/.rk-ro-probe"), b"x")
            .expect_err("/node/dev must reject writes with EROFS");
        assert_eq!(
            write_err.raw_os_error(),
            Some(rustix::io::Errno::ROFS.raw_os_error()),
            "{write_err}"
        );
        std::fs::write(rootfs.join("node/var/log/ok"), b"ok")
            .expect("ordinary tmpfs submount at /node/var/log stays writable");

        let canonical_proc_id = rk_mount::mount_id(proc.as_fd()).unwrap();
        let post_mi = read_trusted_mountinfo(&mi).unwrap();
        verify_kernel_fs_mounts_under(rootfd.as_fd(), &rootfs, &post_mi, canonical_proc_id)
            .expect("post-pivot verifier accepts hardened /node/dev (devtmpfs)");
        drop((node_dev_fd, rootfd, proc));
    }

    /// Astra R3 Blocker #2 (real kernel): a non-privileged pod with a writable
    /// recursive `hostPath: /` mounted at `/node` hardens `/node/dev`
    /// (`devtmpfs`, which shares `TMPFS_MAGIC` with `tmpfs`) to `ro,nodev,nosuid,noexec`
    /// and passes both pre- and post-pivot verification, while keeping ordinary
    /// `tmpfs` submounts writable. Fails (never skips) under `RK_REQUIRE_USERNS=1`.
    #[test]
    fn host_root_volume_devtmpfs_is_hardened_read_only() {
        use std::process::{Command, Stdio};
        const INNER: &str = "RK_RT_TEST_DEVTMPFS_RO_INNER";
        const NAME: &str = "launch::tests::host_root_volume_devtmpfs_is_hardened_read_only";
        if std::env::var_os(INNER).is_some() {
            host_root_volume_devtmpfs_inner();
            return;
        }
        let unshare_flag = if rustix::process::geteuid().is_root()
            && Command::new("unshare")
                .args(["-mnpf", "--mount-proc", "true"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        {
            Some("-mnpf")
        } else if Command::new("unshare")
            .args(["-Urmnpf", "--mount-proc", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            Some("-Urmnpf")
        } else {
            None
        };
        let Some(unshare_flag) = unshare_flag else {
            assert!(
                std::env::var_os("RK_REQUIRE_USERNS").is_none(),
                "RK_REQUIRE_USERNS is set but `unshare -Urmnpf --mount-proc` is not permitted"
            );
            eprintln!(
                "SKIP host_root_volume_devtmpfs_is_hardened_read_only: \
                 `unshare -Urmnpf --mount-proc` is not permitted here"
            );
            return;
        };
        let out = Command::new("unshare")
            .args([unshare_flag, "--"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(INNER, "1")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success() && text.contains("1 passed"),
            "inner run failed ({}):\n{text}",
            out.status
        );
    }

    #[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
    fn privileged_host_dev_volume_inner() {
        use rustix::fs::{Mode, OFlags, StatVfsMountFlags as F};
        struct Detach(PathBuf, bool);
        impl Drop for Detach {
            fn drop(&mut self) {
                if self.1 && rustix::mount::unmount(&self.0, UnmountFlags::DETACH).is_err() {
                    return;
                }
                drop(std::fs::remove_dir_all(&self.0));
            }
        }
        let mut base = Detach(scratch("priv-host-dev"), false);
        rustix::mount::mount("tmpfs", &base.0, "tmpfs", MountFlags::empty(), None).unwrap();
        base.1 = true;
        rustix::mount::mount_change(
            &base.0,
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )
        .unwrap();
        let rootfs = base.0.join("rootfs");
        for d in ["dev", "dev-nodev", "dev-denied"] {
            std::fs::create_dir_all(rootfs.join(d)).unwrap();
        }
        // Two staged `hostPath: /dev` roots, as `rustkube-kubelet-rt`
        // `stage_mounts` forwards them (beneath `--volume-root`,
        // `host_path: false`).
        let vroot = base.0.join("pods");
        let vol = vroot.join("u1/rustkube-rt-staging/c1/0");
        let vol2 = vroot.join("u1/rustkube-rt-staging/c1/1");
        std::fs::create_dir_all(&vol).unwrap();
        std::fs::create_dir_all(&vol2).unwrap();
        let mi = open_trusted_mountinfo().unwrap();
        mount_devtmpfs_fixture(&vol, &mi);
        mount_devtmpfs_fixture(&vol2, &mi);
        let pin = PinnedVolumeRoot::pin(&vroot).unwrap();
        let rootfd = rustix::fs::open(&rootfs, PIN_DIR, Mode::empty()).unwrap();
        let rdwr = |p: &str| {
            rustix::fs::open(
                rootfs.join(p),
                OFlags::RDWR | OFlags::CLOEXEC,
                Mode::empty(),
            )
        };
        let flags_at = |p: &str| {
            let fd = rustix::fs::open(
                rootfs.join(p),
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
            rustix::fs::fstatvfs(&fd).unwrap().f_flag
        };

        // Privileged (authorized `devices`) `hostPath: /dev` over `/dev`:
        // `nosuid` on every mount of the tree, no `nodev` added, and the
        // launcher's own `open("/dev/null", O_RDWR)` succeeds.
        let dev = [LaunchMount {
            container_path: PathBuf::from("/dev"),
            read_only: false,
            devices: true,
            ..lm(&vol, "")
        }];
        let mut staged = prepare_bind_mounts(Some(&pin), &dev, &mut [], None).unwrap();
        let applied = apply_bind_mounts(
            rootfd.as_fd(),
            &dev,
            &mut staged,
            None,
            &mi,
            should_harden_volume_kernel_fs(true),
            false,
        )
        .expect("privileged hostPath /dev with devices");
        let a = applied.first().unwrap();
        assert!(a.devices && !a.read_only);
        verify_volume_flags(&a.fd, a.read_only, a.devices).unwrap();
        let f = flags_at("dev");
        assert!(f.contains(F::NOSUID) && !f.contains(F::NODEV), "{f:?}");
        // (`harden_volume_tree` already proved `nosuid` on every visible
        // submount from the trusted `mountinfo`; the root, once more:)
        let info = read_trusted_mountinfo(&mi).unwrap();
        let tree = mounts_under(&info, &fd_link(a.fd.as_fd()).unwrap());
        let root = tree.iter().find(|t| t.id == a.mount_id).unwrap();
        assert!(root.flags.contains(MountFlags::NOSUID), "{root:?}");
        assert!(!root.flags.contains(MountFlags::NODEV), "{root:?}");
        drop(rdwr("dev/null").expect("privileged /dev/null opens O_RDWR"));

        // The same host `/dev` bound without `devices` (any other bind of a
        // privileged container) stays `nodev,nosuid`: EACCES.
        let plain = [LaunchMount {
            container_path: PathBuf::from("/dev-nodev"),
            read_only: false,
            ..lm(&vol2, "")
        }];
        let mut staged = prepare_bind_mounts(Some(&pin), &plain, &mut [], None).unwrap();
        let applied2 = apply_bind_mounts(
            rootfd.as_fd(),
            &plain,
            &mut staged,
            None,
            &mi,
            should_harden_volume_kernel_fs(true),
            false,
        )
        .unwrap();
        assert!(applied2.iter().all(|a| !a.devices));
        assert!(flags_at("dev-nodev").contains(F::NODEV | F::NOSUID));
        assert_eq!(
            rdwr("dev-nodev/null").unwrap_err(),
            rustix::io::Errno::ACCESS,
            "nodev /dev/null must be unopenable"
        );

        // A non-privileged container never attaches a `devices` bind.
        let denied = [LaunchMount {
            container_path: PathBuf::from("/dev-denied"),
            read_only: false,
            devices: true,
            ..lm(&vol2, "")
        }];
        let mut staged = prepare_bind_mounts(Some(&pin), &denied, &mut [], None).unwrap();
        let e = apply_bind_mounts(
            rootfd.as_fd(),
            &denied,
            &mut staged,
            None,
            &mi,
            should_harden_volume_kernel_fs(false),
            false,
        )
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        let denied_fd = rustix::fs::open(
            rootfs.join("dev-denied"),
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        assert_eq!(
            rk_mount::mount_id(&denied_fd).unwrap(),
            rk_mount::mount_id(&rootfd).unwrap(),
            "nothing may be attached at /dev-denied"
        );
        drop((applied, applied2, denied_fd, rootfd));
    }

    /// SeaweedFS CSI regression (real kernel): a privileged container's
    /// staged `hostPath: /dev` bound over `/dev` with authorized
    /// [`LaunchMount::devices`] stays `nosuid` (every submount too) but not
    /// `nodev`, so `/dev/null` (and `/dev/fuse`) open; the same host `/dev`
    /// without `devices` stays `nodev,nosuid` (`EACCES`), and a
    /// non-privileged container's `devices` bind is refused before attach.
    /// Fails (never skips) under `RK_REQUIRE_USERNS=1`.
    #[test]
    fn privileged_host_dev_volume_keeps_devices_only_when_authorized() {
        use std::process::{Command, Stdio};
        const INNER: &str = "RK_RT_TEST_PRIV_HOST_DEV_INNER";
        const NAME: &str =
            "launch::tests::privileged_host_dev_volume_keeps_devices_only_when_authorized";
        if std::env::var_os(INNER).is_some() {
            privileged_host_dev_volume_inner();
            return;
        }
        let quiet = |args: &[&str]| {
            Command::new("unshare")
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };
        let unshare_flag =
            if rustix::process::geteuid().is_root() && quiet(&["-mnpf", "--mount-proc", "true"]) {
                Some("-mnpf")
            } else if quiet(&["-Urmnpf", "--mount-proc", "true"]) {
                Some("-Urmnpf")
            } else {
                None
            };
        let Some(unshare_flag) = unshare_flag else {
            assert!(
                std::env::var_os("RK_REQUIRE_USERNS").is_none(),
                "RK_REQUIRE_USERNS is set but `unshare -Urmnpf --mount-proc` is not permitted"
            );
            eprintln!(
                "SKIP privileged_host_dev_volume_keeps_devices_only_when_authorized: \
                 `unshare -Urmnpf --mount-proc` is not permitted here"
            );
            return;
        };
        let out = Command::new("unshare")
            .args([unshare_flag, "--"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(INNER, "1")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success() && text.contains("1 passed"),
            "inner run failed ({}):\n{text}",
            out.status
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
            host_network in any::<bool>(), privileged in any::<bool>(), unmasked_proc_mount in any::<bool>(),
        ) {
            let s = LaunchSpec {
                id: ContainerId::new("c1"),
                isolation: Some(Isolation::Full),
                cgroup: Some(PathBuf::from("/sys/fs/cgroup/a/b")),
                limits: LeafLimits { memory_max: mem, pids_max: pids, cpu_quota_us: 0, cpu_period_us: 0, cpu_shares: 0 },
                uid,
                caps,
                env: env.into_iter().map(OsString::from).collect(),
                argv: argv.into_iter().map(OsString::from).collect(),
                readonly_rootfs: ro,
                tty,
                host_network,
                privileged,
                unmasked_proc_mount,
                ..LaunchSpec::default()
            };
            prop_assert_eq!(LaunchSpec::parse(s.to_args()).unwrap(), s);
        }
    }

    #[test]
    fn validate_cloned_proc_rejects_non_proc_and_proc_subdir() {
        use rustix::fs::{Mode, OFlags};
        let self_pid_ns = rustix::fs::open(
            "/proc/self/ns/pid",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let proc_root = rustix::fs::open(
            "/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        // Genuine /proc root matches /proc/self/ns/pid (when PID 1 is readable).
        if rustix::fs::openat(
            &proc_root,
            "1/ns/pid",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .is_ok()
        {
            validate_cloned_proc(proc_root.as_fd(), self_pid_ns.as_fd()).unwrap();
        }
        // Non-procfs directory must fail closed.
        let tmp = rustix::fs::open(
            "/tmp",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let err = validate_cloned_proc(tmp.as_fd(), self_pid_ns.as_fd()).unwrap_err();
        assert!(err.to_string().contains("PROC_SUPER_MAGIC"), "{err}");
        // Procfs subdirectory (/proc/self) has st_ino != PROC_ROOT_INO and must fail closed.
        let proc_self = rustix::fs::open(
            "/proc/self",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let err = validate_cloned_proc(proc_self.as_fd(), self_pid_ns.as_fd()).unwrap_err();
        assert!(err.to_string().contains("procfs root inode"), "{err}");
    }

    /// F-286: `--apparmor-profile` round-trips; an invalid name is refused.
    #[test]
    fn apparmor_profile_flag_roundtrip() {
        let aa = LaunchSpec::parse(os(&[
            "--apparmor-profile",
            "e2e-node-apparmor-test-deny-write",
            "--",
            "touch",
            "foo",
        ]))
        .unwrap();
        assert_eq!(
            aa.apparmor_profile.as_deref(),
            Some("e2e-node-apparmor-test-deny-write")
        );
        assert_eq!(LaunchSpec::parse(aa.to_args()).unwrap(), aa);
        for bad in ["", " p", "p\n"] {
            assert!(
                LaunchSpec::parse(os(&["--apparmor-profile", bad, "--", "x"])).is_err(),
                "{bad:?}"
            );
        }
        assert!(LaunchSpec::parse(os(&["--apparmor-profile"])).is_err());
        assert!(applied::describe(applied::APPARMOR).contains("apparmor"));
    }

    #[test]
    fn seccomp_flag_and_child_stage_roundtrip() {
        let s = LaunchSpec {
            id: ContainerId::new("sec1"),
            seccomp_runtime_default: true,
            pid_target: true,
            argv: vec![OsString::from("/bin/true")],
            ..LaunchSpec::default()
        };
        let parsed = LaunchSpec::parse(s.to_args()).unwrap();
        assert_eq!(parsed, s);
        assert!(applied::describe(applied::SECCOMP).contains("seccomp"));
        assert_eq!(
            ChildStage::from_u32(ChildStage::Seccomp as u32),
            Some(ChildStage::Seccomp)
        );
        assert_eq!(ChildStage::Seccomp.as_str(), "seccomp");
        assert_eq!(
            ChildStage::from_u32(ChildStage::AppArmor as u32),
            Some(ChildStage::AppArmor)
        );
        assert_eq!(ChildStage::AppArmor.as_str(), "apparmor onexec");
    }

    /// Body of the top-level `fn` starting with `sig` in this file.
    fn fn_body<'a>(src: &'a str, sig: &str) -> &'a str {
        let start = src
            .find(sig)
            .unwrap_or_else(|| panic!("{sig} not found in launch.rs"));
        let rest = src.get(start..).unwrap_or_default();
        let end = rest.find("\n}\n").map_or(rest.len(), |e| e + 3);
        rest.get(..end).unwrap_or_default()
    }

    /// RESIZE conformance (`mount -t cgroup2` + `head -n 1
    /// /sys/fs/cgroup/cpu.max` inside the container): `/sys/fs/cgroup` is a
    /// read-only `cgroup2` mount made ONLY inside the container's own cgroup
    /// namespace (unshared before the rootfs is built), resolved fd-relative
    /// beneath the verified sysfs, and re-verified (`f_type` + `ST_*` flags)
    /// before `pivot_root`; any missing flag fails the launch.
    #[test]
    #[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
    fn container_cgroup2_mount_is_read_only_namespaced_and_fd_confined() {
        use rustix::fs::StatVfsMountFlags as F;
        assert_eq!(CGROUP2_SUPER_MAGIC, 0x6367_7270);
        for f in [
            MountFlags::RDONLY,
            MountFlags::NOSUID,
            MountFlags::NODEV,
            MountFlags::NOEXEC,
        ] {
            assert!(cgroup2_mount_flags(false).contains(f), "{f:?}");
            let kept = f != MountFlags::RDONLY;
            assert_eq!(cgroup2_mount_flags(true).contains(f), kept, "{f:?}");
        }
        assert!(!cgroup2_mount_flags(false).intersects(MountFlags::BIND | MountFlags::REC));
        // Only a privileged container of the node's own user namespace.
        assert!(kernel_view_writable(true, false));
        assert!(!kernel_view_writable(false, false) && !kernel_view_writable(true, true));
        let all = F::RDONLY | F::NOSUID | F::NODEV | F::NOEXEC;
        check_cgroup2_mount_flags(all, false).unwrap();
        check_cgroup2_mount_flags(all - F::RDONLY, true).unwrap();
        check_cgroup2_mount_flags(all | F::NOATIME, false).unwrap();
        for missing in [F::RDONLY, F::NOSUID, F::NODEV, F::NOEXEC] {
            let e = check_cgroup2_mount_flags(all - missing, false).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{missing:?}");
        }
        assert!(check_cgroup2_mount_flags(F::empty(), false).is_err());
        for missing in [F::NOSUID, F::NODEV, F::NOEXEC] {
            assert!(check_cgroup2_mount_flags(all - missing, true).is_err());
        }

        let src = include_str!("launch.rs");
        let rootfs = fn_body(src, "fn setup_rootfs(");
        assert!(
            rootfs.contains("kernel_view_writable(spec.privileged, spec.userns.is_some())"),
            "{rootfs}"
        );
        let sys = fn_body(src, "fn setup_sys(");
        let gate = sys.find("if !cgroupns").expect("cgroupns gate");
        let mount = sys.find("mount_container_cgroup2(").expect("cgroup2 mount");
        assert!(
            gate < mount,
            "cgroup2 must never be mounted without a cgroupns"
        );
        let build = fn_body(src, "fn build_mounts(");
        let unshare = build
            .find("UnshareFlags::NEWCGROUP")
            .expect("cgroupns unshare");
        let setup = build.find("setup_rootfs(").expect("setup_rootfs");
        assert!(unshare < setup, "cgroupns must exist before /sys/fs/cgroup");
        let cg = fn_body(src, "fn mount_container_cgroup2(");
        for want in [
            "reopen_mounted(rootfs, \"sys\", SYSFS_MAGIC)",
            "open_beneath_no_symlinks(&sysfs, \"fs/cgroup\", PIN_DIR)",
            "cgroup2_mount_flags(writable)",
            "CGROUP2_SUPER_MAGIC",
            "check_cgroup2_mount_flags(",
        ] {
            assert!(cg.contains(want), "missing {want}:\n{cg}");
        }
        assert!(!cg.contains("\"/sys"), "no absolute path walk:\n{cg}");

        // Astra R1 #2: with a cgroupns, `/sys` is mandatory and a refused
        // sysfs mount fails the launch (checked after the gate).
        assert!(sys.contains("pin_rootfs_dir_inner(rootfs, \"sys\", userns, !cgroupns)"));
        let sysfs_err = sys
            .find("step(\"mount /sys\", mounted)?")
            .expect("sysfs fail-closed");
        assert!(gate < sysfs_err && sysfs_err < mount);
        // Astra R1 #3: no volume may cover the view (resolved too), and the
        // final mount is re-verified after binds / read-only / pivot.
        let binds = fn_body(src, "fn apply_bind_mounts(");
        assert!(binds.contains("refuses_cgroup_view_mount(&key.resolved, !harden_kernel_fs)"));
        assert!(binds.contains("refuses_cgroup_view_mount(&key.lexical, !harden_kernel_fs)"));
        let flags_at = build.find("verify_volume_flags(").expect("bind flag check");
        let verify_at = build
            .find("verify_cgroup_view(")
            .expect("post-pivot cgroup2 check");
        assert!(flags_at < verify_at);
        let verify = fn_body(src, "fn verify_cgroup_view(");
        assert!(verify.contains("open_beneath_no_symlinks(slash, \"sys/fs/cgroup\", PIN_DIR)"));
        assert!(verify.contains("check_container_cgroup2("));
        // Astra R1 #4: the leaf is pinned once; limits and the join go through it.
        let join = fn_body(
            src,
            "    fn join(\n        leaf: &Path,\n        limits: &LeafLimits,",
        );
        for want in [
            "cgroup::open_cgroup_dir(leaf)",
            "guard.dir.insert(dir)",
            "cgroup::apply_limits_at(dir, limits)",
            "crate::devcg::attach_default_deny(dir, extra)",
            "cgroup::join_procs(dir)",
        ] {
            assert!(join.contains(want), "missing {want}:\n{join}");
        }
        // F-301: the device program is attached before any process joins.
        assert!(
            join.find("attach_default_deny").unwrap()
                < join.find("cgroup::join_procs(dir)").unwrap()
        );
        assert!(
            !join.contains("leaf.join("),
            "no path re-resolution:\n{join}"
        );
        // Astra R2 #3: the pinned target is inspected between open and attach.
        let open_at = binds.find("open_mount_target_for(").expect("open target");
        let check_at = binds.find("check_bind_target_fs_for_mode(").expect("fd fs");
        let attach_at = binds.find(".attach(").expect("attach");
        assert!(open_at < check_at && check_at < attach_at);
        assert!(
            binds
                .get(attach_at..)
                .is_some_and(|s| s.contains("&target"))
        );
        assert!(binds.contains("fstatfs(&target)"));
        // Astra R2 #4: rollback never kills through the path.
        let rollback = fn_body(src, "    fn rollback(&self)");
        let end = rollback.find("\n    }\n").unwrap_or(rollback.len());
        let rollback = rollback.get(..end).unwrap_or_default();
        assert!(!rollback.contains("kill_all(&"), "{rollback}");
        assert!(rollback.contains("cgroup::kill_all_at(dir)"));
        assert!(rollback.contains("cgroup::try_remove_pinned(&self.leaf, dir)"));
        assert!(!rollback.contains("cgroup::try_remove(&"), "{rollback}");
        // Astra R3 #4: no creating write anywhere in the rollback.
        assert!(!rollback.contains("std::fs::write("), "{rollback}");
        assert!(rollback.contains("cgroup::open_cgroup_dir(orig)"));
        assert!(rollback.contains("cgroup::join_procs(&d)"));
    }

    /// Astra R1 #3: which destinations cover the container's `cgroup2` view,
    /// and the post-pivot identity / flag re-verification.
    #[test]
    fn cgroup_view_destinations_and_post_pivot_identity() {
        use rustix::fs::StatVfsMountFlags as F;
        for covers in [
            &["sys"][..],
            &["sys", "fs"],
            &["sys", "fs", "cgroup"],
            &["sys", "fs", "cgroup", "cpu.max"],
        ] {
            assert!(is_cgroup_view_destination(covers), "{covers:?}");
        }
        for ok in [
            &["sysfs"][..],
            &["sys", "kernel"],
            &["sys", "fs", "cgroupx"],
            &["data", "sys", "fs", "cgroup"],
            &["proc"],
        ] {
            assert!(!is_cgroup_view_destination(ok), "{ok:?}");
        }
        assert!(is_cgroup_view_path(Path::new("/sys/fs/cgroup")));
        assert!(is_cgroup_view_path(Path::new("/sys")));
        assert!(!is_cgroup_view_path(Path::new("/sys/kernel/x")));
        assert!(!is_cgroup_view_path(Path::new("/sysfscgroup")));
        // Only a privileged container may replace the view, and only whole.
        for whole in ["/sys", "/sys/fs", "/sys/fs/cgroup"] {
            assert!(refuses_cgroup_view_path(Path::new(whole), false), "{whole}");
            assert!(!refuses_cgroup_view_path(Path::new(whole), true), "{whole}");
        }
        for privileged in [false, true] {
            assert!(refuses_cgroup_view_path(
                Path::new("/sys/fs/cgroup/cpu.max"),
                privileged
            ));
            assert!(!refuses_cgroup_view_path(Path::new("/data"), privileged));
        }

        let ro = F::RDONLY | F::NOSUID | F::NODEV | F::NOEXEC;
        check_container_cgroup2(CGROUP2_SUPER_MAGIC, 7, 7, ro, false).unwrap();
        // Not cgroup2 (e.g. a volume or tmpfs stacked on top).
        assert!(check_container_cgroup2(rk_mount::TMPFS_MAGIC, 7, 7, ro, false).is_err());
        assert!(check_container_cgroup2(SYSFS_MAGIC, 7, 7, ro, false).is_err());
        // Another cgroup2 mount (redirected / shadowed): wrong mount id.
        let e = check_container_cgroup2(CGROUP2_SUPER_MAGIC, 8, 7, ro, false).unwrap_err();
        assert!(e.to_string().contains("shadowed"), "{e}");
        // Writable after the read-only remount pass: refused.
        assert!(check_container_cgroup2(CGROUP2_SUPER_MAGIC, 7, 7, ro - F::RDONLY, false).is_err());
    }

    /// PID-namespace modes are mutually exclusive at the launcher too
    /// (defense in depth behind rt's sandbox validation), and only
    /// `--pid-target` / `--share-pid` take the confined fork-into-namespace
    /// path.
    #[test]
    fn pid_namespace_modes_are_exclusive() {
        let base = LaunchSpec {
            id: ContainerId::new("pm1"),
            sandbox: Some(PathBuf::from("/run/sb/p")),
            argv: vec![OsString::from("/bin/true")],
            ..LaunchSpec::default()
        };
        assert!(!base.joins_existing_pid_ns());
        base.check_pid_mode().unwrap();
        for (t, s, h) in [
            (true, true, false),
            (true, false, true),
            (false, true, true),
            (true, true, true),
        ] {
            let spec = LaunchSpec {
                pid_target: t,
                share_pid: s,
                host_pid: h,
                ..base.clone()
            };
            let e = spec.check_pid_mode().unwrap_err();
            assert!(e.to_string().contains("mutually exclusive"), "{e}");
            // `container` mode refuses before touching anything.
            let (a, _b) = rustix::net::socketpair(
                rustix::net::AddressFamily::UNIX,
                rustix::net::SocketType::SEQPACKET,
                rustix::net::SocketFlags::CLOEXEC,
                None,
            )
            .unwrap();
            let e = run_container(a.as_fd(), &spec).unwrap_err();
            assert!(e.to_string().contains("mutually exclusive"), "{e}");
        }
        for (t, s, h, joins) in [
            (true, false, false, true),
            (false, true, false, true),
            (false, false, true, false),
        ] {
            let spec = LaunchSpec {
                pid_target: t,
                share_pid: s,
                host_pid: h,
                ..base.clone()
            };
            spec.check_pid_mode().unwrap();
            assert_eq!(spec.joins_existing_pid_ns(), joins);
        }
        assert!(applied::describe(applied::PID_SHARED | applied::HOST_PID).contains("pid-shared"));
        assert!(applied::describe(applied::HOST_PID).contains("host-pid"));
    }

    /// The shared-PID pins are opened strictly beneath the sandbox dir and
    /// verified: missing, planted (regular file / directory) and symlinked
    /// pins all fail closed — never the caller's own PID namespace.
    #[test]
    fn pod_pid_ns_pins_fail_closed() {
        use rustix::fs::{Mode, OFlags};
        let dir = scratch("pidpin");
        let e = open_pod_pid_ns_and_proc(&dir).unwrap_err();
        assert!(e.to_string().contains("<sandbox>/pid"), "{e}");
        let sb = rustix::fs::open(
            &dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        // Planted regular file: not nsfs.
        std::fs::write(dir.join(PID_PIN_NAME), b"").unwrap();
        let e = open_pid_ns_pin(sb.as_fd()).unwrap_err();
        assert!(e.to_string().contains("not an nsfs"), "{e}");
        // Symlink to the host's own PID namespace: never followed.
        std::fs::remove_file(dir.join(PID_PIN_NAME)).unwrap();
        std::os::unix::fs::symlink("/proc/self/ns/pid", dir.join(PID_PIN_NAME)).unwrap();
        assert!(
            open_pid_ns_pin(sb.as_fd()).is_err(),
            "symlinked pin followed"
        );
        // A planted `proc` that is no procfs never yields a /proc.
        std::fs::create_dir(dir.join(PROC_PIN_NAME)).unwrap();
        assert!(open_pod_pid_ns_and_proc(&dir).is_err());
        // Teardown removes the planted entries (nothing mounted: 0 unmounts).
        assert_eq!(unpin_sandbox(&dir), 0);
        assert!(!dir.join(PID_PIN_NAME).exists() && !dir.join(PROC_PIN_NAME).exists());
        // `pidns-init` refuses to run as anything but PID 1.
        let (a, _b) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let e = run_pidns_init(a.as_fd()).unwrap_err();
        assert!(e.to_string().contains("PID 1"), "{e}");
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Astra R1 P1-2 / P1-4: the PID-namespace owner check accepts only the
    /// sandbox's genuine user-namespace pin (or, without one, the caller's
    /// own user namespace) and the readiness proof fails closed on a
    /// sandbox whose pins / procfs / reaper are missing or planted.
    #[test]
    fn pod_pid_ns_owner_and_liveness_fail_closed() {
        use rustix::fs::{Mode, OFlags};
        let dir = scratch("pidowner");
        let sb = rustix::fs::open(
            &dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let own_pid_ns = rustix::fs::open(
            "/proc/self/ns/pid",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        // No user pin: the owner must be the caller's own user namespace.
        check_pid_ns_owner(sb.as_fd(), own_pid_ns.as_fd()).unwrap();
        // A planted (non-nsfs) user pin is refused, never ignored.
        std::fs::write(dir.join(crate::userns::USERNS_PIN_NAME), b"").unwrap();
        let e = check_pid_ns_owner(sb.as_fd(), own_pid_ns.as_fd()).unwrap_err();
        assert!(e.to_string().contains("not an nsfs"), "{e}");
        // A symlinked user pin is never followed.
        std::fs::remove_file(dir.join(crate::userns::USERNS_PIN_NAME)).unwrap();
        std::os::unix::fs::symlink(
            "/proc/self/ns/user",
            dir.join(crate::userns::USERNS_PIN_NAME),
        )
        .unwrap();
        assert!(check_pid_ns_owner(sb.as_fd(), own_pid_ns.as_fd()).is_err());
        assert!(open_sandbox_user_pin(sb.as_fd()).is_err());
        std::fs::remove_file(dir.join(crate::userns::USERNS_PIN_NAME)).unwrap();
        // Readiness: no pins at all, a planted pid pin, a planted proc dir.
        assert!(verify_pod_pid_ns(&dir, None).is_err());
        std::fs::write(dir.join(PID_PIN_NAME), b"").unwrap();
        std::fs::create_dir(dir.join(PROC_PIN_NAME)).unwrap();
        let e = verify_pod_pid_ns(&dir, None).unwrap_err();
        assert!(e.to_string().contains("not an nsfs"), "{e}");
        assert!(verify_pod_pid_ns(&dir, Some(&dir.join("no-leaf"))).is_err());
        assert_eq!(unpin_sandbox(&dir), 0);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Astra R2 P1-3 / P1-4 / P1-5: the reaper identity (`NSpid` innermost
    /// `1`), the reaper mount-namespace confinement gate and the userns
    /// stage's placement ack.
    #[test]
    fn reaper_identity_mount_confinement_and_stage_ack() {
        use rustix::fs::{Mode, OFlags};
        // P1-3: `NSpid` innermost pid.
        assert!(nspid_innermost_is_init(
            "Name:\tx\nNSpid:\t4242\t1\nNSgid:\t1\n"
        ));
        assert!(!nspid_innermost_is_init("NSpid:\t4242\t7\n"));
        assert!(!nspid_innermost_is_init("NSpid:\t1 \t17\n"));
        assert!(nspid_innermost_is_init("NSpid:\t1\n"));
        assert!(!nspid_innermost_is_init("Pid:\t1\n"));
        // P1-4: a "procfs" whose PID 1 shares the caller's mount namespace
        // (a symlink stands in for an unconfined reaper's `1/ns/mnt`).
        let dir = scratch("reapermnt");
        std::fs::create_dir_all(dir.join("1/ns")).unwrap();
        std::os::unix::fs::symlink("/proc/self/ns/mnt", dir.join("1/ns/mnt")).unwrap();
        let root = rustix::fs::open(
            &dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let e = check_reaper_mount_ns(root.as_fd()).unwrap_err();
        assert!(
            e.to_string()
                .contains("shares the caller's mount namespace"),
            "{e}"
        );
        std::fs::remove_file(dir.join("1/ns/mnt")).unwrap();
        assert!(
            check_reaper_mount_ns(root.as_fd()).is_err(),
            "missing: fail closed"
        );
        drop(std::fs::remove_dir_all(&dir));

        let src = include_str!("launch.rs");
        let src = src.split("#[cfg(test)]").next().unwrap();
        // P1-4: joins and readiness both gate on it.
        assert!(
            fn_body(src, "pub fn open_pod_pid_ns_and_proc(")
                .contains("check_reaper_mount_ns(tree.as_fd())?;")
        );
        let verify = fn_body(src, "pub fn verify_pod_pid_ns(");
        for needle in [
            "check_reaper_mount_ns(proc_dir.as_fd())?",
            "nspid_innermost_is_init(&status)",
            "fd_ident(at(\"ns/mnt\")?.as_fd())? != reaper_mnt",
        ] {
            assert!(verify.contains(needle), "{needle}");
        }
        // P1-5: the stage is released only after placement + liveness, and
        // never reaped before; the stage waits for that ack.
        let pin = fn_body(src, "pub fn pin_pod_pid_ns(");
        let join = pin.find("cgroup::join_pid_at(d, raw_pid)").unwrap();
        let alive = pin
            .find("exited before its cgroup placement was verified")
            .unwrap();
        let release = pin
            .find("ReaperStage::release(&mut reaper.stage)?;")
            .unwrap();
        assert!(join < alive && alive < release);
        let confined = pin.find("recv_sync_byte(ours.as_fd(), b'R'").unwrap();
        let rejoin = pin.find("drop(open_pod_pid_ns_and_proc(dir)?);").unwrap();
        assert!(confined < rejoin, "join check only after confinement");
        assert!(!fn_body(src, "fn spawn_reaper_in_userns(").contains("stage.wait()"));
        let stage = fn_body(src, "pub fn run_pidns_stage(");
        let ack = stage.find("wait_placement_ack(report)").unwrap();
        assert!(ack < stage.find("drop(child);").unwrap());
        // Astra R3 P1-1: no timeout on the ack wait.
        let wait = fn_body(src, "fn wait_placement_ack(");
        assert!(!wait.contains("wait_readable") && !wait.contains("TIMEOUT"));
    }

    /// Astra R3 P2-1: a pin that cannot be released is reported, never
    /// discarded; absent pins and plain files are fine.
    #[test]
    fn unpin_sandbox_at_checked_reports_failures() {
        use rustix::fs::{Mode, OFlags};
        let dir = scratch("unpinchk");
        std::fs::write(dir.join("ipc"), b"").unwrap();
        std::fs::create_dir_all(dir.join("net").join("x")).unwrap();
        let fd = rustix::fs::open(
            &dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let (n, why) = unpin_sandbox_at_checked(fd.as_fd()).unwrap_err();
        assert_eq!(n, 0);
        assert!(why.contains("<sandbox>/net"), "{why}");
        assert!(!dir.join("ipc").exists());
        std::fs::remove_dir(dir.join("net").join("x")).unwrap();
        std::fs::remove_dir(dir.join("net")).unwrap();
        assert_eq!(unpin_sandbox_at_checked(fd.as_fd()), Ok(0));
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Astra R1 P1-6: `--share-pid` without `--isolation full` is refused
    /// before anything is set up (never the host PID namespace).
    #[test]
    fn share_pid_requires_full_isolation() {
        let (a, _b) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let spec = LaunchSpec {
            id: ContainerId::new("sp"),
            isolation: Some(Isolation::None),
            share_pid: true,
            argv: vec!["/bin/true".into()],
            ..LaunchSpec::default()
        };
        let e = run_container(a.as_fd(), &spec).unwrap_err();
        assert!(e.to_string().contains("--isolation full"), "{e}");
        // Astra R5 P2-4: the `sandbox` mode (`run_sandbox_mode`) refuses it
        // too — exercised directly, on a scratch sandbox directory.
        let dir = scratch("sharepidnone");
        let e = run_sandbox_mode(&dir, &spec).unwrap_err();
        assert!(
            e.to_string()
                .contains("shareProcessNamespace requires --isolation full"),
            "{e}"
        );
        let src = include_str!("launch.rs");
        let main = fn_body(src, "pub fn main_with_args(");
        assert!(main.contains("Some(d) => run_sandbox_mode(d, &spec),"));
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Bug 3 (`kubectl debug -it --target`: exit 129, empty attach + logs):
    /// an `init` that forks the payload into an existing PID namespace and
    /// then exits must never own the pty — the forked payload takes the
    /// session and controlling terminal itself, in the child hook.
    #[test]
    fn confined_fork_payload_owns_its_tty_session() {
        let src = include_str!("launch.rs");
        let init = fn_body(src, "fn prepare_init(");
        let gate = init
            .find("if !(spec.joins_existing_pid_ns() && spec.iso() == Isolation::Full)")
            .expect("init skips setsid/TIOCSCTTY for the confined fork path");
        let setsid = init.find("step(\"setsid\"").expect("init setsid");
        assert!(gate < setsid, "setsid must sit behind the gate:\n{init}");
        let spawn = fn_body(src, "fn spawn_confined_pid_target_payload(");
        assert!(
            spawn.contains("sys::spawn_confined_payload("),
            "spawn_confined_pid_target_payload must delegate to sys::spawn_confined_payload:\n{spawn}"
        );
        let sys_src = include_str!("sys.rs");
        let sys_spawn = fn_body(sys_src, "fn spawn_confined_payload(");
        let hook = sys_spawn.find("spawn_forked_at(").expect("fork");
        let s = sys_spawn
            .find("rustix::process::setsid()")
            .expect("child setsid");
        let t = sys_spawn
            .find("rustix::process::ioctl_tiocsctty(rustix::stdio::stdin())")
            .expect("child TIOCSCTTY");
        assert!(hook < s && s < t, "{sys_spawn}");
        let run = fn_body(src, "pub fn run_init(");
        assert!(run.contains(
            "spawn_confined_pid_target_payload(st.as_fd(), id, cmd, task.as_fd(), spec.tty)"
        ));
    }

    /// R3 blocker 1 regression guard: the `clone-proc` helper (runs after
    /// `setns(target mnt)` while staying in the host PID namespace, so it has
    /// no `/proc/self` in the target's procfs) and the cloned-`/proc` attach
    /// path are fd-only; the `pid_target` init stage reads its identity
    /// (`uid_map`/`gid_map`/`setgroups`) and thread count through a trusted
    /// host-proc handle opened BEFORE any mount-namespace change.
    #[test]
    fn target_procfs_setup_never_resolves_proc_self_paths() {
        let src = include_str!("launch.rs");
        for sig in ["fn run_clone_proc(", "fn attach_proc_mount("] {
            let body = fn_body(src, sig);
            assert!(
                !body.contains("proc_fd_path(") && !body.contains("\"/proc/self"),
                "{sig} must not resolve /proc/self paths:\n{body}"
            );
            assert!(
                body.contains("sys::mount_setattr_attrs("),
                "{sig} is fd-based"
            );
        }
        let init = fn_body(src, "fn prepare_init(");
        // F-286: the AppArmor on-exec write is init's first step (host
        // procfs, before any unshare/pivot/userns), and the exec child's
        // first step after the fork's dumpable check (before `setns(mnt)`).
        let aa_at = init
            .find("apply_apparmor_onexec(spec, name)")
            .expect("prepare_init applies the AppArmor profile");
        assert!(
            aa_at < init.find("open_trusted_proc_task()").unwrap()
                && aa_at < init.find("build_mounts(").unwrap()
                && aa_at < init.find("LinkNameSpaceType::User").unwrap(),
            "apparmor onexec must precede every namespace step"
        );
        let child = fn_body(src, "fn run(&mut self) -> Result<(), ChildErr>");
        let ca = child
            .find("crate::apparmor::set_onexec(cmd)")
            .expect("exec child applies the AppArmor profile");
        assert!(ca < child.find("LinkNameSpaceType::Mount").unwrap());
        assert!(ca < child.find("self.identity.apply(true)").unwrap());
        let open_at = init
            .find("open_trusted_proc_task()")
            .expect("prepare_init opens the trusted handle");
        let mounts_at = init.find("build_mounts(").expect("build_mounts call");
        assert!(
            open_at < mounts_at,
            "trusted handle must be opened before build_mounts unshares/pivots"
        );
        assert!(init.contains("verify_task_maps(task.as_fd(), m)"));
        assert!(init.contains("IdentityPlan::new_at(spec, task.as_fd())"));
        let spawn = fn_body(src, "fn spawn_confined_pid_target_payload(");
        assert!(spawn.contains("sys::spawn_confined_payload("));
        assert!(!spawn.contains("sys::spawn_forked("));
        let sys_spawn = fn_body(include_str!("sys.rs"), "fn spawn_confined_payload(");
        assert!(sys_spawn.contains("spawn_forked_at("));
        assert!(!sys_spawn.contains("spawn_forked("));
    }

    /// The fd-only `mount_setattr` path privatizes and hardens a detached
    /// `proc` clone without any `/proc/self/fd/N` lookup (needs
    /// `CAP_SYS_ADMIN`; skipped otherwise).
    #[test]
    fn detached_proc_clone_is_privatized_and_hardened_by_fd_only() {
        use rustix::fs::{Mode, OFlags, StatVfsMountFlags};
        use rustix::mount::OpenTreeFlags;
        let Ok(proc_fd) = rustix::fs::open(
            "/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return;
        };
        let Ok(tree) = rustix::mount::open_tree(
            &proc_fd,
            "",
            OpenTreeFlags::AT_EMPTY_PATH
                | OpenTreeFlags::OPEN_TREE_CLONE
                | OpenTreeFlags::OPEN_TREE_CLOEXEC,
        ) else {
            return; // no CAP_SYS_ADMIN here
        };
        sys::mount_setattr_attrs(tree.as_fd(), 0, sys::MS_PRIVATE, true)
            .expect("privatize detached /proc by fd");
        sys::mount_setattr_attrs(
            tree.as_fd(),
            sys::MOUNT_ATTR_NOSUID | sys::MOUNT_ATTR_NODEV | sys::MOUNT_ATTR_NOEXEC,
            0,
            false,
        )
        .expect("harden detached /proc by fd");
        let flags = rustix::fs::fstatvfs(&tree).expect("fstatvfs").f_flag;
        for want in [
            StatVfsMountFlags::NOSUID,
            StatVfsMountFlags::NODEV,
            StatVfsMountFlags::NOEXEC,
        ] {
            assert!(flags.contains(want), "{want:?} missing from {flags:?}");
        }
    }

    /// Kernel test for P0 #7 (upstream runc model; FAILS rather than skips
    /// under `RK_REQUIRE_USERNS=1`):
    /// * hostPath outside `--volume-root` mounts ONLY via the passed `O_PATH`
    ///   fd (`MOUNT_SOURCE_HANDOFF` -> `receive_mount_source_fds` ->
    ///   `prepare_bind_mounts` (`open_tree(OPEN_TREE_CLONE)`) ->
    ///   `unshare(CLONE_NEWNS)` -> `mount_change("/", PRIVATE|REC)` ->
    ///   `apply_bind_mounts` (`move_mount` + `harden_volume_tree` +
    ///   `verify_volume_flags`));
    /// * path-based out-of-root mounts and fd-less `host_path` mounts are
    ///   rejected;
    /// * hostPath traversed through both a final symlink and an intermediate
    ///   symlink works with upstream semantics;
    /// * host `/proc/self/mountinfo` is byte-for-byte identical before start
    ///   and after the container mount namespace exits.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn passed_fd_host_path_mounts_in_new_ns_with_unchanged_host_mountinfo_and_symlink_semantics() {
        use std::process::{Command, Stdio};

        const STAGE: &str = "RK_RT_TEST_PASSED_FD_HOSTPATH_STAGE";
        const BASE_ENV: &str = "RK_RT_TEST_PASSED_FD_HOSTPATH_BASE";
        const NAME: &str = "launch::tests::passed_fd_host_path_mounts_in_new_ns_with_unchanged_host_mountinfo_and_symlink_semantics";

        match std::env::var(STAGE).as_deref() {
            Ok("stage1") => {
                let base = std::fs::canonicalize(scratch("hp-fd-kernel")).unwrap();
                let vroot = base.join("pods");
                let outside = base.join("outside-host");
                let real_sym = base.join("real-sym-target");
                let sym_final = base.join("sym-final");
                let sym_mid = base.join("sym-mid");
                let rootfs = base.join("rootfs");
                for d in [
                    &vroot,
                    &outside,
                    &real_sym,
                    &rootfs.join("mnt-rw"),
                    &rootfs.join("mnt-ro"),
                    &rootfs.join("mnt-sym"),
                    &rootfs.join("mnt-mid"),
                ] {
                    std::fs::create_dir_all(d).unwrap();
                }
                std::fs::write(outside.join("data.txt"), b"outside-ok").unwrap();
                std::fs::write(real_sym.join("sym.txt"), b"symlink-ok").unwrap();
                std::os::unix::fs::symlink(&real_sym, &sym_final).unwrap();
                std::os::unix::fs::symlink(&base, &sym_mid).unwrap();
                let mid_path = sym_mid.join("real-sym-target");

                // Prove path-based out-of-root and path-based hostPath are rejected.
                let vpin = PinnedVolumeRoot::pin(&vroot).unwrap();
                let path_outside = LaunchMount {
                    source_root: outside.clone(),
                    container_path: PathBuf::from("/mnt-rw"),
                    root_identity: Some(ident(&outside)),
                    host_path: false,
                    source_fd: false,
                    ..LaunchMount::default()
                };
                assert!(open_mount_source(&vpin, &path_outside).is_err());
                let path_hp = LaunchMount {
                    host_path: true,
                    ..path_outside
                };
                assert!(open_mount_source(&vpin, &path_hp).is_err());

                // Snapshot outer ("host") mountinfo before anything starts.
                let mountinfo_before = std::fs::read_to_string("/proc/self/mountinfo").unwrap();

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
                let fd_sym = open_hp(&sym_final);
                let fd_mid = open_hp(&mid_path);
                let id = ContainerId::new("hp-ktest").unwrap();

                // Hand off fds to stage2 (runs in its own child mount namespace).
                let (p_sock, c_sock) = rustix::net::socketpair(
                    rustix::net::AddressFamily::UNIX,
                    rustix::net::SocketType::SEQPACKET,
                    rustix::net::SocketFlags::CLOEXEC,
                    None,
                )
                .unwrap();
                let child = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                    .env(STAGE, "stage2")
                    .env(BASE_ENV, &base)
                    .stdin(Stdio::from(c_sock))
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                for (idx, fd) in [fd_rw, fd_ro, fd_sym, fd_mid].into_iter().enumerate() {
                    let msg = Msg {
                        aux: u32::try_from(idx).unwrap(),
                        ..Msg::for_id(MOUNT_SOURCE_HANDOFF, id, 0)
                    };
                    wire::send(&p_sock, &msg, &[fd.as_fd()]).unwrap();
                }
                drop(p_sock);

                let out = child.wait_with_output().unwrap();
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                assert!(
                    out.status.success() && text.contains("1 passed"),
                    "stage2 failed ({}):\n{text}",
                    out.status
                );

                // Host mountinfo must be byte-for-byte identical after start + stop!
                let mountinfo_after = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
                assert_eq!(
                    mountinfo_after, mountinfo_before,
                    "host mountinfo changed across passed-fd hostPath start/stop"
                );
                // Write made through the rw bind landed on the host directory.
                assert_eq!(
                    std::fs::read(outside.join("written.txt")).unwrap(),
                    b"from-ctr"
                );
                std::fs::remove_dir_all(&base).ok();
                return;
            }
            Ok("stage2") => {
                let base = PathBuf::from(std::env::var_os(BASE_ENV).unwrap());
                let outside = base.join("outside-host");
                let real_sym = base.join("real-sym-target");
                let sym_final = base.join("sym-final");
                let mid_path = base.join("sym-mid/real-sym-target");
                let rootfs = base.join("rootfs");
                let id = ContainerId::new("hp-ktest").unwrap();

                let spec = LaunchSpec {
                    id: Some(id),
                    rootfs: Some(rootfs.clone()),
                    mounts: vec![
                        LaunchMount {
                            source_root: outside.clone(),
                            sub_path: String::new(),
                            container_path: PathBuf::from("/mnt-rw"),
                            read_only: false,
                            root_identity: Some(ident(&outside)),
                            host_path: true,
                            source_fd: true,
                            ..LaunchMount::default()
                        },
                        LaunchMount {
                            source_root: outside.clone(),
                            sub_path: String::new(),
                            container_path: PathBuf::from("/mnt-ro"),
                            read_only: true,
                            root_identity: Some(ident(&outside)),
                            host_path: true,
                            source_fd: true,
                            ..LaunchMount::default()
                        },
                        LaunchMount {
                            source_root: sym_final,
                            sub_path: String::new(),
                            container_path: PathBuf::from("/mnt-sym"),
                            read_only: true,
                            root_identity: Some(ident(&real_sym)),
                            host_path: true,
                            source_fd: true,
                            ..LaunchMount::default()
                        },
                        LaunchMount {
                            source_root: mid_path,
                            sub_path: String::new(),
                            container_path: PathBuf::from("/mnt-mid"),
                            read_only: true,
                            root_identity: Some(ident(&real_sym)),
                            host_path: true,
                            source_fd: true,
                            ..LaunchMount::default()
                        },
                    ],
                    ..LaunchSpec::default()
                };
                // Receive the passed fds over stdin (SOCK_SEQPACKET).
                let st = rustix::stdio::stdin();
                let mut mount_fds = receive_mount_source_fds(st, &spec, id).unwrap();
                assert_eq!(mount_fds.len(), 4);

                // Clone detached trees in the outer mount namespace (zero host mountinfo change).
                let mut staged =
                    prepare_bind_mounts(None, &spec.mounts, &mut mount_fds, None).unwrap();

                // Enter new container mount namespace, privatize /, and bind the detached trees.
                sys::unshare_namespaces(UnshareFlags::NEWNS).unwrap();
                rustix::mount::mount_change(
                    "/",
                    MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
                )
                .unwrap();
                rustix::mount::mount_bind(&rootfs, &rootfs).unwrap();
                let mi = open_trusted_mountinfo().unwrap();
                let rootfd = rustix::fs::open(&rootfs, PIN_DIR, rustix::fs::Mode::empty()).unwrap();
                let applied = apply_bind_mounts(
                    rootfd.as_fd(),
                    &spec.mounts,
                    &mut staged,
                    None,
                    &mi,
                    should_harden_volume_kernel_fs(false),
                    false,
                )
                .unwrap();
                assert_eq!(applied.len(), 4);

                // Verify rw, ro, and both symlink mounts inside the container rootfs.
                assert_eq!(
                    std::fs::read(rootfs.join("mnt-rw/data.txt")).unwrap(),
                    b"outside-ok"
                );
                std::fs::write(rootfs.join("mnt-rw/written.txt"), b"from-ctr").unwrap();
                assert_eq!(
                    std::fs::read(rootfs.join("mnt-ro/data.txt")).unwrap(),
                    b"outside-ok"
                );
                let ro_err = std::fs::write(rootfs.join("mnt-ro/nope"), b"x").unwrap_err();
                assert_eq!(
                    ro_err.raw_os_error(),
                    Some(rustix::io::Errno::ROFS.raw_os_error()),
                    "ro hostPath must be read-only: {ro_err}"
                );
                assert_eq!(
                    std::fs::read(rootfs.join("mnt-sym/sym.txt")).unwrap(),
                    b"symlink-ok"
                );
                assert_eq!(
                    std::fs::read(rootfs.join("mnt-mid/sym.txt")).unwrap(),
                    b"symlink-ok"
                );
                for a in &applied {
                    verify_volume_flags(&a.fd, a.read_only, a.devices).unwrap();
                }
                return;
            }
            _ => {}
        }

        let userns = Command::new("unshare")
            .args(["-Urm", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !userns.is_ok_and(|s| s.success()) {
            assert!(
                std::env::var_os("RK_REQUIRE_USERNS").is_none(),
                "RK_REQUIRE_USERNS is set but `unshare -Urm` is not permitted"
            );
            eprintln!("SKIP {NAME}: `unshare -Urm` is not permitted here");
            return;
        }
        let out = Command::new("unshare")
            .args(["-Urm", "--"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(STAGE, "stage1")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success() && text.contains("1 passed"),
            "stage1 failed ({}):\n{text}",
            out.status
        );
    }

    /// Kernel test (FAILS rather than skips under `RK_REQUIRE_USERNS=1`):
    /// passed-fd (`source_fd: true`) `hostPath` volumes outside `--volume-root`
    /// follow the exact post-attach propagation path (`DetachedTreeFd::attach`,
    /// never mutating propagation on a detached `open_tree` fd for Linux >= 6.16):
    /// * `Bidirectional` propagates mounts both host -> container and container -> host
    ///   and carries `shared:<group>` in trusted `mountinfo`;
    /// * `HostToContainer` propagates host -> container only (never container -> host)
    ///   and carries `master:<group>` without `shared:`;
    /// * `None` isolates both directions (`rprivate`);
    /// * attaching a child bind beneath a passed-fd `Bidirectional` mount is refused
    ///   before `move_mount` (`check_attach_parent`, `"shared mount"`).
    #[test]
    #[allow(clippy::too_many_lines)]
    fn passed_fd_host_path_supports_post_attach_bidirectional_and_host_to_container_propagation() {
        use rk_mount::MountPropagation as P;
        use std::process::{Command, Stdio};

        const INNER: &str = "RK_RT_TEST_PASSED_FD_PROP_INNER";
        const NAME: &str = "launch::tests::passed_fd_host_path_supports_post_attach_bidirectional_and_host_to_container_propagation";

        if std::env::var_os(INNER).is_some() {
            let base = std::fs::canonicalize(scratch("hp-fd-prop")).unwrap();
            rustix::mount::mount("tmpfs", &base, "tmpfs", MountFlags::empty(), None).unwrap();
            rustix::mount::mount_change(
                &base,
                MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
            )
            .unwrap();
            let shared_hp = base.join("outside-shared-hp");
            let rootfs = base.join("rootfs");
            for d in [
                shared_hp.join("from-host"),
                shared_hp.join("from-bidi"),
                shared_hp.join("from-h2c"),
                shared_hp.join("from-none"),
                rootfs.join("bidi"),
                rootfs.join("h2c"),
                rootfs.join("none"),
            ] {
                std::fs::create_dir_all(&d).unwrap();
            }
            rustix::mount::mount_bind(&shared_hp, &shared_hp).unwrap();
            rustix::mount::mount_change(&shared_hp, MountPropagationFlags::SHARED).unwrap();
            rustix::mount::mount_bind(&rootfs, &rootfs).unwrap();

            let open_hp = || {
                rustix::fs::openat2(
                    rustix::fs::CWD,
                    &shared_hp,
                    rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                    rustix::fs::ResolveFlags::NO_MAGICLINKS,
                )
                .unwrap()
            };
            let hp_id = ident(&shared_hp);
            let mk = |dst: &str, p: P| LaunchMount {
                source_root: shared_hp.clone(),
                sub_path: String::new(),
                container_path: PathBuf::from(dst),
                read_only: false,
                root_identity: Some(hp_id),
                host_path: true,
                propagation: p,
                source_fd: true,
                ..LaunchMount::default()
            };
            let mounts = [
                mk("/bidi", P::Bidirectional),
                mk("/h2c", P::HostToContainer),
                mk("/none", P::None),
            ];
            let mut fds = vec![Some(open_hp()), Some(open_hp()), Some(open_hp())];
            let mi = open_trusted_mountinfo().unwrap();
            let src_fd = open_hp();
            let src_info = read_trusted_mountinfo(&mi).unwrap();
            let src_tags = source_peer_tags(src_fd.as_fd(), &src_info).unwrap();
            let group = src_tags.shared.expect("shared hostPath peer group");

            let mut staged = prepare_bind_mounts(None, &mounts, &mut fds, None).unwrap();
            let rootfd = rustix::fs::open(&rootfs, PIN_DIR, rustix::fs::Mode::empty()).unwrap();
            let applied = apply_bind_mounts(
                rootfd.as_fd(),
                &mounts,
                &mut staged,
                None,
                &mi,
                should_harden_volume_kernel_fs(true),
                false,
            )
            .expect("passed-fd Bidirectional/HostToContainer/None must attach cleanly");
            assert_eq!(applied.len(), 3);

            let info = read_trusted_mountinfo(&mi).unwrap();
            let tags_of = |dst: &str| {
                let i = mounts
                    .iter()
                    .position(|m| m.container_path == Path::new(dst))
                    .unwrap();
                let a = applied.iter().find(|a| a.index == i).unwrap();
                mount_peer_tags(&info, a.mount_id).unwrap()
            };
            assert_eq!(tags_of("/bidi").shared, Some(group));
            assert_eq!(
                tags_of("/h2c"),
                PeerTags {
                    shared: None,
                    master: Some(group),
                }
            );
            assert_eq!(tags_of("/none"), PeerTags::default());

            let tmpfs = |p: &Path| {
                rustix::mount::mount("tmpfs", p, "tmpfs", MountFlags::empty(), None).unwrap();
                std::fs::write(p.join("marker"), b"ok").unwrap();
            };
            // Host -> container: Bidirectional and HostToContainer only.
            tmpfs(&shared_hp.join("from-host"));
            assert!(rootfs.join("bidi/from-host/marker").is_file());
            assert!(rootfs.join("h2c/from-host/marker").is_file());
            assert!(!rootfs.join("none/from-host/marker").exists());

            // Container -> host: Bidirectional only.
            tmpfs(&rootfs.join("bidi/from-bidi"));
            tmpfs(&rootfs.join("h2c/from-h2c"));
            tmpfs(&rootfs.join("none/from-none"));
            assert!(shared_hp.join("from-bidi/marker").is_file());
            assert!(!shared_hp.join("from-h2c/marker").exists());
            assert!(!shared_hp.join("from-none/marker").exists());
            assert!(rootfs.join("h2c/from-bidi/marker").is_file());
            assert!(!rootfs.join("none/from-bidi/marker").exists());

            // Destination-parent-not-shared guard applies to passed-fd Bidirectional too.
            let nested = [mk("/bidi/nested", P::None)];
            let mut n_fds = vec![Some(open_hp())];
            let mut n_staged = prepare_bind_mounts(None, &nested, &mut n_fds, None).unwrap();
            let e = apply_bind_mounts(
                rootfd.as_fd(),
                &nested,
                &mut n_staged,
                None,
                &mi,
                false,
                false,
            )
            .unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
            assert!(e.to_string().contains("shared mount"), "{e}");

            drop((rootfd, applied, mi, src_fd));
            let _ignored = rustix::mount::unmount(&base, UnmountFlags::DETACH);
            drop(std::fs::remove_dir_all(&base));
            return;
        }

        let userns = Command::new("unshare")
            .args(["-Urm", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !userns.is_ok_and(|s| s.success()) {
            assert!(
                std::env::var_os("RK_REQUIRE_USERNS").is_none(),
                "RK_REQUIRE_USERNS is set but `unshare -Urm` is not permitted"
            );
            eprintln!("SKIP {NAME}: `unshare -Urm` is not permitted here");
            return;
        }
        let out = Command::new("unshare")
            .args(["-Urm", "--"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(INNER, "1")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success() && text.contains("1 passed"),
            "inner run failed ({}):\n{text}",
            out.status
        );
    }

    /// B3-coverage kernel test (FAILS rather than skips under
    /// `RK_REQUIRE_USERNS=1`): injected bind/attach failures through the
    /// `systemd-logs` passed-fd `hostPath` (`/node`) + in-root `emptyDir`
    /// (`/tmp/sonobuoy/results`) launch path fail closed before payload
    /// execution and leave host `/proc/self/mountinfo` byte-for-byte identical:
    /// * a mismatched inode on the passed `/node` fd fails closed in
    ///   `prepare_bind_mounts` before `unshare`;
    /// * a target type mismatch (`/node` is a regular file in `rootfs`) fails
    ///   closed in `apply_bind_mounts` and directly in `DetachedTreeFd::attach`;
    /// * control: replacing `/node` with a directory lets the exact same
    ///   `systemd-logs` passed-fd + in-root mount set attach cleanly.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn systemd_logs_passed_fd_bind_attach_failure_fails_closed_before_payload() {
        use std::process::{Command, Stdio};

        const STAGE: &str = "RK_RT_TEST_SYSLOG_ATTACH_FAIL_STAGE";
        const BASE_ENV: &str = "RK_RT_TEST_SYSLOG_ATTACH_FAIL_BASE";
        const NAME: &str =
            "launch::tests::systemd_logs_passed_fd_bind_attach_failure_fails_closed_before_payload";

        match std::env::var(STAGE).as_deref() {
            Ok("stage1") => {
                let base = std::fs::canonicalize(scratch("syslog-attach-fail")).unwrap();
                let vroot = base.join("pods");
                let results = vroot.join("pod-syslog/volumes/kubernetes.io~empty-dir/results");
                let outside = base.join("host-root");
                let decoy = base.join("decoy");
                let rootfs = base.join("rootfs");
                for d in [
                    &results,
                    &outside.join("var/log/journal"),
                    &decoy,
                    &rootfs.join("tmp/sonobuoy/results"),
                ] {
                    std::fs::create_dir_all(d).unwrap();
                }
                std::fs::write(outside.join("var/log/journal/host.log"), b"journal-entry\n")
                    .unwrap();
                // Inject bind/attach failure: `/node` in rootfs is a regular file,
                // not a directory.
                std::fs::write(rootfs.join("node"), b"not-a-dir").unwrap();

                let mountinfo_before = std::fs::read_to_string("/proc/self/mountinfo").unwrap();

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
                let id = ContainerId::new("syslog-fail").unwrap();
                let (p_sock, c_sock) = rustix::net::socketpair(
                    rustix::net::AddressFamily::UNIX,
                    rustix::net::SocketType::SEQPACKET,
                    rustix::net::SocketFlags::CLOEXEC,
                    None,
                )
                .unwrap();
                let child = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                    .env(STAGE, "stage2")
                    .env(BASE_ENV, &base)
                    .stdin(Stdio::from(c_sock))
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                let fd_node = open_hp(&outside);
                let msg = Msg {
                    aux: 0,
                    ..Msg::for_id(MOUNT_SOURCE_HANDOFF, id, 0)
                };
                wire::send(&p_sock, &msg, &[fd_node.as_fd()]).unwrap();
                drop((fd_node, p_sock));

                let out = child.wait_with_output().unwrap();
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                assert!(
                    out.status.success() && text.contains("1 passed"),
                    "stage2 failed ({}):\n{text}",
                    out.status
                );
                assert_eq!(
                    std::fs::read_to_string("/proc/self/mountinfo").unwrap(),
                    mountinfo_before,
                    "host mountinfo must remain byte-for-byte identical after attach failure"
                );
                std::fs::remove_dir_all(&base).ok();
                return;
            }
            Ok("stage2") => {
                let base = PathBuf::from(std::env::var_os(BASE_ENV).unwrap());
                let vroot = base.join("pods");
                let results = vroot.join("pod-syslog/volumes/kubernetes.io~empty-dir/results");
                let outside = base.join("host-root");
                let decoy = base.join("decoy");
                let rootfs = base.join("rootfs");
                let id = ContainerId::new("syslog-fail").unwrap();
                let vpin = PinnedVolumeRoot::pin(&vroot).unwrap();

                let spec = LaunchSpec {
                    id: Some(id),
                    rootfs: Some(rootfs.clone()),
                    privileged: true,
                    caps: Some(PRIVILEGED_CAPS),
                    mounts: vec![
                        LaunchMount {
                            source_root: outside.clone(),
                            sub_path: String::new(),
                            container_path: PathBuf::from("/node"),
                            read_only: false,
                            root_identity: Some(ident(&outside)),
                            host_path: true,
                            source_fd: true,
                            ..LaunchMount::default()
                        },
                        LaunchMount {
                            source_root: results.clone(),
                            sub_path: String::new(),
                            container_path: PathBuf::from("/tmp/sonobuoy/results"),
                            read_only: false,
                            root_identity: Some(ident(&results)),
                            host_path: false,
                            source_fd: false,
                            ..LaunchMount::default()
                        },
                    ],
                    ..LaunchSpec::default()
                };

                // 1. Mismatched passed fd fails closed in `prepare_bind_mounts`
                //    before any clone or unshare.
                let decoy_fd = rustix::fs::openat2(
                    rustix::fs::CWD,
                    &decoy,
                    rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                    rustix::fs::ResolveFlags::NO_MAGICLINKS,
                )
                .unwrap();
                let mut bad_fds = vec![Some(decoy_fd), None];
                assert!(
                    prepare_bind_mounts(Some(&vpin), &spec.mounts, &mut bad_fds, None).is_err(),
                    "tampered/wrong-inode passed fd must fail closed"
                );

                // 2. Receive genuine passed fd over stdin (SOCK_SEQPACKET) and
                //    clone both systemd-logs mounts in outer ns.
                let st = rustix::stdio::stdin();
                let mut mount_fds = receive_mount_source_fds(st, &spec, id).unwrap();
                let mut staged =
                    prepare_bind_mounts(Some(&vpin), &spec.mounts, &mut mount_fds, None).unwrap();

                // Also clone an extra detached tree before unshare to test
                // `DetachedTreeFd::attach` failing directly against a regular file.
                let extra_src = rustix::fs::openat2(
                    rustix::fs::CWD,
                    &outside,
                    rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                    rustix::fs::ResolveFlags::NO_MAGICLINKS,
                )
                .unwrap();
                let extra_tree = DetachedTreeFd::clone_recursive(extra_src.as_fd()).unwrap();
                let ctl_fd = rustix::fs::openat2(
                    rustix::fs::CWD,
                    &outside,
                    rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                    rustix::fs::ResolveFlags::NO_MAGICLINKS,
                )
                .unwrap();
                let mut ctl_fds = vec![Some(ctl_fd), None];
                let mut ctl_staged =
                    prepare_bind_mounts(Some(&vpin), &spec.mounts, &mut ctl_fds, None).unwrap();

                // Enter new container mount namespace.
                sys::unshare_namespaces(UnshareFlags::NEWNS).unwrap();
                rustix::mount::mount_change(
                    "/",
                    MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
                )
                .unwrap();
                rustix::mount::mount_bind(&rootfs, &rootfs).unwrap();
                let mi = open_trusted_mountinfo().unwrap();
                let rootfd = rustix::fs::open(&rootfs, PIN_DIR, rustix::fs::Mode::empty()).unwrap();

                // 3. Injected bind/attach failure: `/node` is a regular file ->
                //    `apply_bind_mounts` MUST fail closed!
                let err = apply_bind_mounts(
                    rootfd.as_fd(),
                    &spec.mounts,
                    &mut staged,
                    None,
                    &mi,
                    should_harden_volume_kernel_fs(true),
                    false,
                )
                .unwrap_err();
                assert!(
                    !err.to_string().is_empty(),
                    "expected bind/attach failure on file target /node"
                );
                assert!(
                    !rootfs.join("node/var/log/journal/host.log").exists(),
                    "failed attach must never expose host files"
                );

                // 4. Direct `DetachedTreeFd::attach` against the regular file
                //    target also fails closed without attaching.
                let file_target = rustix::fs::open(
                    rootfs.join("node"),
                    rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .unwrap();
                assert!(
                    extra_tree
                        .attach(&file_target, rk_mount::Propagation::RPrivate)
                        .is_err(),
                    "DetachedTreeFd::attach of dir onto regular file must fail"
                );
                drop(file_target);

                // 5. Control: fix `/node` to a directory and verify the same
                //    `systemd-logs` passed-fd + in-root mount set attaches cleanly.
                std::fs::remove_file(rootfs.join("node")).unwrap();
                std::fs::create_dir(rootfs.join("node")).unwrap();
                let applied = apply_bind_mounts(
                    rootfd.as_fd(),
                    &spec.mounts,
                    &mut ctl_staged,
                    None,
                    &mi,
                    should_harden_volume_kernel_fs(true),
                    false,
                )
                .unwrap();
                assert_eq!(applied.len(), 2);
                assert_eq!(
                    std::fs::read(rootfs.join("node/var/log/journal/host.log")).unwrap(),
                    b"journal-entry\n"
                );
                return;
            }
            _ => {}
        }

        let userns = Command::new("unshare")
            .args(["-Urm", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !userns.is_ok_and(|s| s.success()) {
            assert!(
                std::env::var_os("RK_REQUIRE_USERNS").is_none(),
                "RK_REQUIRE_USERNS is set but `unshare -Urm` is not permitted"
            );
            eprintln!("SKIP {NAME}: `unshare -Urm` is not permitted here");
            return;
        }
        let out = Command::new("unshare")
            .args(["-Urm", "--"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(STAGE, "stage1")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success() && text.contains("1 passed"),
            "stage1 failed ({}):\n{text}",
            out.status
        );
    }

    #[test]
    fn resolve_stdio_owner_handles_nonroot_root_and_userns() {
        use std::os::fd::AsRawFd as _;

        use crate::api::UserNsMapping;

        // Unprivileged launcher never attempts chown.
        assert_eq!(
            resolve_stdio_owner(Some(101), Some(101), None, 1000, 1000).unwrap(),
            None
        );
        // Root launcher, root container, no userns -> already 0:0.
        assert_eq!(resolve_stdio_owner(None, None, None, 0, 0).unwrap(), None);
        assert_eq!(
            resolve_stdio_owner(Some(0), Some(0), None, 0, 0).unwrap(),
            None
        );
        let ug = |u, g| {
            Some((
                rustix::process::Uid::from_raw(u),
                rustix::process::Gid::from_raw(g),
            ))
        };
        assert_eq!(
            resolve_stdio_owner(Some(101), Some(101), None, 0, 0).unwrap(),
            ug(101, 101)
        );
        let m = UserNsMapping {
            host_start: 100_000,
            length: 65_536,
        };
        assert_eq!(
            resolve_stdio_owner(None, None, Some(m), 0, 0).unwrap(),
            ug(100_000, 100_000)
        );
        assert_eq!(
            resolve_stdio_owner(Some(101), Some(101), Some(m), 0, 0).unwrap(),
            ug(100_101, 100_101)
        );
        // Out-of-range uid/gid rejected.
        assert!(resolve_stdio_owner(Some(65_536), Some(0), Some(m), 0, 0).is_err());

        // Pipe fchown to current effective uid:gid succeeds on Linux pipefs and
        // reopening /proc/self/fd/<w> works.
        let (r, w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let cur = Some((rustix::process::geteuid(), rustix::process::getegid()));
        chown_stdio_fd(w.as_fd(), cur, false).unwrap();
        let reopened = rustix::fs::open(
            format!("/proc/self/fd/{}", w.as_raw_fd()),
            rustix::fs::OFlags::WRONLY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        assert_eq!(rustix::io::write(&reopened, b"ok").unwrap(), 2);
        let mut buf = [0u8; 4];
        assert_eq!(rustix::io::read(&r, &mut buf).unwrap(), 2);
        assert_eq!(&buf[..2], b"ok");
    }
}

#[cfg(test)]
#[path = "launch_rro_tests.rs"]
mod rro_tests;
