//! `rustkube-launch`: short-lived, single-threaded container launcher.
//!
//! Invoked by rt with a `SOCK_SEQPACKET` socket as **stdin** (fd 0, so no fd-number
//! plumbing and no `pre_exec`). It:
//! 1. optionally joins a cgroup v2 leaf (writes `0` to `cgroup.procs`, so the
//!    container inherits it; sets `memory.max`/`pids.max` when delegated),
//! 2. `unshare`s mnt/uts/ipc/net/cgroup (+ user when unprivileged) namespaces for
//!    itself and a pid namespace for its next child, makes `/` `MS_PRIVATE|MS_REC`
//!    and sets the hostname to the container id,
//! 3. creates stdout/stderr pipes, spawns the payload (pid 1 of the new pid ns) with a
//!    cleared environment plus [`CONTAINER_ENV_ALLOWLIST`], `pidfd_open`s it,
//! 4. sends `Launched{id, pid, flags}` + `SCM_RIGHTS[pidfd, stdout_r, stderr_r]` on
//!    fd 0 and **exits**: the container reparents to the subreaper anchor. Zero
//!    resident per-container shim.
//!
//! Rollback: if anything fails after the payload was spawned (`pidfd_open`, the
//! `Launched` send), launch `SIGKILL`s and reaps the payload itself before exiting
//! non-zero, so no untracked container survives. launch is a member of its own leaf and
//! cannot `rmdir` it; rt tears the leaf down ([`teardown_leaf`]) once launch exits.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use rustix::process::{Pid, PidfdFlags};
use rustix::thread::UnshareFlags;

use crate::sys;
use crate::wire::{self, ContainerId, Msg, Op};

/// Isolation mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NsMode {
    /// No namespaces (fallback for hosts without userns; still pidfd + pipes).
    None,
    /// Real namespaces as root (mnt, uts, ipc, pid, net, cgroup).
    Root,
    /// Same, inside a fresh user namespace mapping the caller's uid/gid to 0
    /// (unprivileged hosts).
    UserNs,
}

impl NsMode {
    /// CLI token.
    #[must_use]
    pub fn as_arg(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Root => "root",
            Self::UserNs => "userns",
        }
    }

    /// Parses a CLI token.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "none" => Self::None,
            "root" => Self::Root,
            "userns" => Self::UserNs,
            _ => return None,
        })
    }
}

/// `Launched.aux` feature bits actually applied.
pub mod flags {
    /// Mount namespace.
    pub const MNT: u32 = 1;
    /// UTS namespace (+ hostname).
    pub const UTS: u32 = 1 << 1;
    /// IPC namespace.
    pub const IPC: u32 = 1 << 2;
    /// PID namespace (container is its pid 1).
    pub const PID: u32 = 1 << 3;
    /// Network namespace.
    pub const NET: u32 = 1 << 4;
    /// cgroup namespace.
    pub const CGROUPNS: u32 = 1 << 5;
    /// User namespace.
    pub const USER: u32 = 1 << 6;
    /// Joined a cgroup v2 leaf.
    pub const CGROUP_LEAF: u32 = 1 << 7;
    /// `memory.max` written.
    pub const MEMORY_MAX: u32 = 1 << 8;
    /// `pids.max` written.
    pub const PIDS_MAX: u32 = 1 << 9;

    /// Human-readable list.
    #[must_use]
    pub fn describe(f: u32) -> String {
        const NAMES: [(u32, &str); 10] = [
            (MNT, "mnt"),
            (UTS, "uts"),
            (IPC, "ipc"),
            (PID, "pid"),
            (NET, "net"),
            (CGROUPNS, "cgroupns"),
            (USER, "user"),
            (CGROUP_LEAF, "cgroup-leaf"),
            (MEMORY_MAX, "memory.max"),
            (PIDS_MAX, "pids.max"),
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

/// Parsed launcher arguments.
#[derive(Clone, Debug)]
pub struct LaunchArgs {
    /// Container id.
    pub id: ContainerId,
    /// Isolation mode.
    pub ns: NsMode,
    /// cgroup v2 parent directory (leaf = `<parent>/<id>`).
    pub cgroup_parent: Option<PathBuf>,
    /// Payload argv.
    pub argv: Vec<OsString>,
}

impl LaunchArgs {
    /// Parses `--id ID [--ns none|root|userns] [--cgroup-parent DIR] -- argv...`.
    ///
    /// # Errors
    /// Usage errors.
    pub fn parse(args: impl IntoIterator<Item = OsString>) -> io::Result<Self> {
        let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_owned());
        let mut it = args.into_iter();
        let (mut id, mut ns, mut cg) = (None, NsMode::None, None);
        while let Some(a) = it.next() {
            match a.to_str() {
                Some("--id") => {
                    let v = it.next().ok_or_else(|| bad("--id needs a value"))?;
                    id = ContainerId::new(v.to_str().unwrap_or(""));
                }
                Some("--ns") => {
                    let v = it.next().ok_or_else(|| bad("--ns needs a value"))?;
                    ns = NsMode::parse(v.to_str().unwrap_or("")).ok_or_else(|| bad("bad --ns"))?;
                }
                Some("--cgroup-parent") => cg = it.next().map(PathBuf::from),
                Some("--") => break,
                _ => return Err(bad("unknown launcher argument")),
            }
        }
        let argv: Vec<OsString> = it.collect();
        if argv.is_empty() {
            return Err(bad("missing payload argv after --"));
        }
        Ok(Self {
            id: id.ok_or_else(|| bad("missing/invalid --id"))?,
            ns,
            cgroup_parent: cg,
            argv,
        })
    }
}

/// Leaf limits applied when the controllers are delegated.
const MEMORY_MAX: &str = "67108864"; // 64 MiB
const PIDS_MAX: &str = "64";

/// The only environment variables a container payload ever sees (values come from the
/// launcher's own environment, which rt builds explicitly). rt-internal variables such
/// as `RK_RT_GENERATION` therefore never leak into payloads. `RK_*` entries are the
/// spike's test-harness payload contract ([`crate::rt::PAYLOAD`]).
pub const CONTAINER_ENV_ALLOWLIST: [&str; 4] = ["PATH", "RK_ID", "RK_CTL", "RK_INTERVAL"];
/// `PATH` used when the launcher's environment has none.
pub const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// The cgroup v2 mount every leaf must stay strictly below.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// `rmdir` attempts (5 ms apart) for a leaf whose last task is still exiting.
const LEAF_RMDIR_ATTEMPTS: u32 = 40;

/// `<parent>/<id>`, verified to be exactly one normal child component of an absolute,
/// `.`/`..`-free `parent`: the leaf can never alias `parent` or the cgroup root.
///
/// # Errors
/// `InvalidInput` if `parent` is relative or not normalized, or if the join escapes.
pub fn cgroup_leaf(parent: &Path, id: &ContainerId) -> io::Result<PathBuf> {
    let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_owned());
    if !parent.is_absolute()
        || !parent
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(bad("cgroup parent must be absolute and normalized"));
    }
    let leaf = parent.join(id.as_str());
    let single_child = leaf.parent() == Some(parent)
        && leaf.file_name() == Some(OsStr::new(id.as_str()))
        && leaf.components().count() == parent.components().count() + 1;
    if !single_child || leaf == parent || leaf == Path::new(CGROUP_ROOT) {
        return Err(bad("cgroup leaf escapes its parent"));
    }
    Ok(leaf)
}

/// Removes `<parent>/<id>`: `rmdir`, and on `EBUSY` writes `1` to `cgroup.kill` (kills
/// any task still in the leaf; the subreaper anchor reaps them) and retries for up to
/// ~200 ms. Returns `Ok(false)` if the leaf did not exist.
///
/// # Errors
/// Invalid leaf path, or the leaf stayed busy / could not be removed.
pub fn teardown_leaf(parent: &Path, id: &ContainerId) -> io::Result<bool> {
    let leaf = cgroup_leaf(parent, id)?;
    let mut killed = false;
    for _ in 0..LEAF_RMDIR_ATTEMPTS {
        match std::fs::remove_dir(&leaf) {
            Ok(()) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::ResourceBusy => {
                if !killed {
                    killed = true;
                    // Best-effort cgroup.kill; rmdir retry loop observes whether leaf empties.
                    drop(std::fs::write(leaf.join("cgroup.kill"), "1"));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::from(io::ErrorKind::ResourceBusy))
}

fn join_cgroup(parent: &Path, id: &ContainerId) -> io::Result<u32> {
    let leaf = cgroup_leaf(parent, id)?;
    match std::fs::create_dir(&leaf) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let mut f = flags::CGROUP_LEAF;
    if std::fs::write(leaf.join("memory.max"), MEMORY_MAX).is_ok() {
        f |= flags::MEMORY_MAX;
    }
    if std::fs::write(leaf.join("pids.max"), PIDS_MAX).is_ok() {
        f |= flags::PIDS_MAX;
    }
    std::fs::write(leaf.join("cgroup.procs"), "0")?;
    Ok(f)
}

fn enter_namespaces(mode: NsMode, id: &ContainerId, in_cgroup: bool) -> io::Result<u32> {
    let mut uf = UnshareFlags::NEWNS
        | UnshareFlags::NEWUTS
        | UnshareFlags::NEWIPC
        | UnshareFlags::NEWPID
        | UnshareFlags::NEWNET
        | UnshareFlags::NEWCGROUP;
    let mut f = flags::MNT | flags::UTS | flags::IPC | flags::PID | flags::NET | flags::CGROUPNS;
    let (uid, gid) = (
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
    );
    match mode {
        NsMode::None => return Ok(0),
        NsMode::Root => {}
        NsMode::UserNs => {
            uf |= UnshareFlags::NEWUSER;
            f |= flags::USER;
        }
    }
    if !in_cgroup {
        uf -= UnshareFlags::NEWCGROUP;
        f &= !flags::CGROUPNS;
    }
    sys::unshare_namespaces(uf)?;
    if mode == NsMode::UserNs {
        std::fs::write("/proc/self/setgroups", "deny")?;
        std::fs::write("/proc/self/uid_map", format!("0 {uid} 1"))?;
        std::fs::write("/proc/self/gid_map", format!("0 {gid} 1"))?;
    }
    // Keep container mounts from propagating back to the host.
    rustix::mount::mount_change(
        "/",
        rustix::mount::MountPropagationFlags::PRIVATE | rustix::mount::MountPropagationFlags::REC,
    )?;
    rustix::system::sethostname(id.as_str().as_bytes())?;
    Ok(f)
}

/// Runs the launcher; `sock` is the rt-provided SEQPACKET socket (fd 0).
///
/// # Errors
/// Any setup failure (rt sees EOF without `Launched` and reports it).
pub fn run<S: AsFd>(sock: S, args: &LaunchArgs) -> io::Result<()> {
    let mut f = 0;
    if let Some(parent) = &args.cgroup_parent {
        f |= join_cgroup(parent, &args.id)?;
    }
    f |= enter_namespaces(args.ns, &args.id, f & flags::CGROUP_LEAF != 0)?;

    let (out_r, out_w): (OwnedFd, OwnedFd) =
        rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
    let (err_r, err_w): (OwnedFd, OwnedFd) =
        rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
    let (prog, rest) = args
        .argv
        .split_first()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut cmd = Command::new(prog);
    cmd.args(rest)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_w))
        .stderr(Stdio::from(err_w));
    for key in CONTAINER_ENV_ALLOWLIST {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        } else if key == "PATH" {
            cmd.env(key, DEFAULT_PATH);
        }
    }
    let mut child = cmd.spawn()?;
    drop(cmd); // closes our copies of the write ends
    let pid = Pid::from_child(&child);
    let pidfd = match rustix::process::pidfd_open(pid, PidfdFlags::empty()) {
        Ok(fd) => fd,
        Err(e) => return Err(rollback(&mut child, e.into())),
    };
    let msg = Msg {
        aux: f,
        ..Msg::for_id(Op::Launched, args.id, pid.as_raw_nonzero().get())
    };
    if let Err(e) = wire::send(&sock, &msg, &[pidfd.as_fd(), out_r.as_fd(), err_r.as_fd()]) {
        // rt never learned about this payload: it must not outlive us untracked.
        return Err(rollback(&mut child, e));
    }
    drop(child); // never waited: the subreaper anchor inherits it when we exit
    Ok(())
}

/// Uncommitted launch: `SIGKILL` + reap the payload (we are still its parent, so the
/// pid cannot have been recycled), then surface `err`.
#[cold]
#[inline(never)]
fn rollback(child: &mut Child, err: io::Error) -> io::Error {
    // Best-effort rollback kill + reap while returning original launch error.
    drop(child.kill());
    drop(child.wait());
    err
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn parse_args() {
        let a = LaunchArgs::parse(os(&[
            "--id",
            "c13",
            "--ns",
            "userns",
            "--cgroup-parent",
            "/sys/fs/cgroup/x",
            "--",
            "/bin/sh",
            "-c",
            "exit 0",
        ]))
        .unwrap();
        assert_eq!(a.id.as_str(), "c13");
        assert_eq!(a.ns, NsMode::UserNs);
        assert_eq!(
            a.cgroup_parent.as_deref(),
            Some(Path::new("/sys/fs/cgroup/x"))
        );
        assert_eq!(a.argv, os(&["/bin/sh", "-c", "exit 0"]));
        assert!(LaunchArgs::parse(os(&["--id", "c1"])).is_err());
        assert!(LaunchArgs::parse(os(&["--id", "a/b", "--", "x"])).is_err());
        assert!(LaunchArgs::parse(os(&["--bogus"])).is_err());
    }

    #[test]
    fn cgroup_leaf_is_single_child() {
        let id = |s| ContainerId::new(s).unwrap();
        let parent = Path::new("/sys/fs/cgroup/rk-spike");
        assert_eq!(
            cgroup_leaf(parent, &id("c13")).unwrap(),
            Path::new("/sys/fs/cgroup/rk-spike/c13")
        );
        assert_eq!(
            cgroup_leaf(Path::new("/sys/fs/cgroup/rk/"), &id("c1")).unwrap(),
            Path::new("/sys/fs/cgroup/rk/c1")
        );
        for bad_parent in ["rel/cg", "/sys/fs/cgroup/../etc", "/sys/fs/cgroup/x/..", ""] {
            assert!(
                cgroup_leaf(Path::new(bad_parent), &id("c1")).is_err(),
                "{bad_parent:?}"
            );
        }
        // `.`, `..`, separators and leading `-` cannot even be constructed.
        for bad in [".", "..", "../x", "a/b", "-x", ".x"] {
            assert!(ContainerId::new(bad).is_none(), "{bad:?}");
        }
        // A missing leaf tears down as "nothing to do".
        let tmp = std::env::temp_dir().join(format!("rk-leaf-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        assert!(!teardown_leaf(&tmp, &id("gone")).unwrap());
        std::fs::create_dir(tmp.join("c1")).unwrap();
        assert!(teardown_leaf(&tmp, &id("c1")).unwrap());
        assert!(!tmp.join("c1").exists());
        std::fs::remove_dir(&tmp).unwrap();
    }

    #[test]
    fn env_allowlist_excludes_rt_internals() {
        assert!(CONTAINER_ENV_ALLOWLIST.contains(&"PATH"));
        assert!(!CONTAINER_ENV_ALLOWLIST.contains(&"RK_RT_GENERATION"));
        assert!(
            !CONTAINER_ENV_ALLOWLIST
                .iter()
                .any(|k| k.starts_with("RK_RT"))
        );
    }

    #[test]
    fn describe_flags() {
        assert_eq!(flags::describe(0), "none");
        assert_eq!(
            flags::describe(flags::PID | flags::CGROUP_LEAF),
            "pid,cgroup-leaf"
        );
    }
}
