//! Pod-deletion unmount of in-tree `nfs` volumes (upstream
//! `pkg/volume/nfs/nfs.go` `nfsUnmounter.TearDownAt`).
//!
//! Upstream first `stat`s the mount, which blocks while a hard-mounted server
//! is down, and then runs a non-lazy `umount`: the volume directory outlives
//! the outage and is removed once the server answers again. A lazy
//! `MNT_DETACH` succeeds at once whatever the server does, so the kubelet
//! would report a volume as gone whose last writes are still queued.
//!
//! The same contract here, without a kubelet worker that hangs:
//! - the server is probed before the pod's lock stripe is taken, so an outage
//!   never stalls other pods sharing that stripe;
//! - every call that can block in the kernel runs on its own thread and is
//!   waited for up to [`CALL_TIMEOUT`]. A retry joins a call that is still
//!   blocked, so a mount never has more than one blocked probe;
//! - an unanswered probe, a busy mount or a failed unmount leaves the mount
//!   and its directory in place and fails the teardown, which the pod worker
//!   retries with back-off.
//!
//! Unlike upstream there is no `umount -f` after a timeout: it aborts the
//! writes in flight. An administrator who gives up on a dead server unmounts
//! the volume by hand (`umount -f` or `umount -l`); the next retry then finds
//! no mount and removes the directory.

use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rk_mount::rustix::fs::{AtFlags, StatxFlags, statx};
use rk_mount::rustix::io::Errno;
use rk_mount::rustix::mount::{UnmountFlags, unmount};

use crate::error::{Error, ErrorKind, Result, err};
use crate::volumes_local::proc_fd_path;

/// How long one teardown attempt waits for the server, and then for the
/// unmount. The retries, not this bound, ride out an outage.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);

type SysResult = core::result::Result<(), Errno>;

fn nfs_err(name: &str, what: impl core::fmt::Display) -> Error {
    err(ErrorKind::Volume, format!("umount NFS {name}: {what}"))
}

/// The host side of an NFS teardown. `name` is one component of the pinned
/// `volumes` directory `parent`.
pub(crate) trait NfsHost: Send + Sync {
    /// ID of the topmost mount at `target`. Never contacts the NFS server.
    fn mount_id(&self, target: &Path) -> std::io::Result<Option<u64>>;
    /// Asks the server for the export root's attributes. May block.
    fn probe(&self, parent: &File, name: &str) -> SysResult;
    /// Unmounts `parent/name`, not lazily. May block.
    fn unmount(&self, parent: &File, name: &str) -> SysResult;
}

struct KernelNfsHost;

impl NfsHost for KernelNfsHost {
    fn mount_id(&self, target: &Path) -> std::io::Result<Option<u64>> {
        // Not `statx` on the mount: its attributes may have to be refetched.
        let info = std::fs::read("/proc/self/mountinfo")?;
        Ok(mount_id_at(&String::from_utf8_lossy(&info), target))
    }

    fn probe(&self, parent: &File, name: &str) -> SysResult {
        // Cached attributes would answer for a server that is down.
        let flags = AtFlags::SYMLINK_NOFOLLOW | AtFlags::NO_AUTOMOUNT | AtFlags::STATX_FORCE_SYNC;
        statx(parent, name, flags, StatxFlags::BASIC_STATS).map(|_| ())
    }

    fn unmount(&self, parent: &File, name: &str) -> SysResult {
        // Through the parent: a descriptor on the mount itself would keep it
        // busy, and the kernel does not revalidate the last path component.
        let path = format!("{}/{name}", proc_fd_path(parent.as_fd()));
        unmount(path, UnmountFlags::NOFOLLOW)
    }
}

/// ID of the topmost (last listed) mount at `target` in `mountinfo` text.
fn mount_id_at(mountinfo: &str, target: &Path) -> Option<u64> {
    let want = target.to_str()?;
    mountinfo.lines().rev().find_map(|line| {
        let mut fields = line.split(' ');
        let id = fields.next()?.parse().ok()?;
        let at = crate::local_volume_resize::unescape_mount_field(fields.nth(3)?);
        (at == want).then_some(id)
    })
}

/// Whether a failed probe still allows the unmount: the errors upstream treats
/// as a corrupted mount (`mount.IsCorruptedMnt`), plus a missing root, which
/// upstream maps to `ESTALE`. Any other error keeps the volume.
fn is_corrupted_mount(e: Errno) -> bool {
    matches!(
        e,
        Errno::NOTCONN
            | Errno::STALE
            | Errno::IO
            | Errno::ACCESS
            | Errno::HOSTDOWN
            | Errno::AGAIN
            | Errno::NODEV
            | Errno::NOENT
    )
}

/// One system call running on its own thread.
#[derive(Default)]
struct Call {
    result: Mutex<Option<SysResult>>,
    done: Condvar,
}

impl Call {
    fn finish(&self, res: SysResult) {
        *self.result.lock().unwrap_or_else(PoisonError::into_inner) = Some(res);
        self.done.notify_all();
    }

    fn is_done(&self) -> bool {
        self.result
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// The result, or `None` when the call is still blocked at `deadline`.
    fn wait_until(&self, deadline: Instant) -> Option<SysResult> {
        let guard = self.result.lock().unwrap_or_else(PoisonError::into_inner);
        let left = deadline.saturating_duration_since(Instant::now());
        let (guard, _timeout) = self
            .done
            .wait_timeout_while(guard, left, |r| r.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        *guard
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Op {
    Probe,
    Unmount,
}

/// The mount ID keeps a call blocked on an earlier mount from standing in for
/// a new mount at the same path.
type CallKey = (Op, PathBuf, u64);

/// Mounts probed for one teardown attempt: volume name to mount ID and either
/// permission to unmount or the reason to keep the volume.
#[derive(Debug, Default)]
pub(crate) struct Probed(BTreeMap<String, (u64, core::result::Result<(), String>)>);

/// NFS unmounts of one volume manager.
pub(crate) struct NfsTeardown {
    host: Arc<dyn NfsHost>,
    timeout: Duration,
    calls: Mutex<BTreeMap<CallKey, Arc<Call>>>,
}

impl core::fmt::Debug for NfsTeardown {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NfsTeardown")
    }
}

impl Default for NfsTeardown {
    fn default() -> Self {
        Self::with_host(Arc::new(KernelNfsHost), CALL_TIMEOUT)
    }
}

/// Host path of `parent/name`, as `mountinfo` prints it.
fn target_path(parent: &File, name: &str) -> std::io::Result<PathBuf> {
    std::fs::read_link(proc_fd_path(parent.as_fd())).map(|dir| dir.join(name))
}

impl NfsTeardown {
    pub(crate) fn with_host(host: Arc<dyn NfsHost>, timeout: Duration) -> Self {
        Self {
            host,
            timeout,
            calls: Mutex::new(BTreeMap::new()),
        }
    }

    /// Starts `op` on its own thread, or joins the one still blocked.
    fn start(
        &self,
        op: Op,
        target: PathBuf,
        id: u64,
        parent: &File,
        name: &str,
    ) -> std::io::Result<Arc<Call>> {
        let key = (op, target, id);
        let call = Arc::new(Call::default());
        let (host, parent, name) = (Arc::clone(&self.host), parent.try_clone()?, name.to_owned());
        let running = Arc::clone(&call);
        let mut calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
        // A finished call says nothing about the server now.
        calls.retain(|_, c| !c.is_done());
        if let Some(blocked) = calls.get(&key) {
            return Ok(Arc::clone(blocked));
        }
        drop(
            std::thread::Builder::new()
                .name("nfs-teardown".to_owned())
                .stack_size(256 * 1024)
                .spawn(move || {
                    running.finish(match op {
                        Op::Probe => host.probe(&parent, &name),
                        Op::Unmount => host.unmount(&parent, &name),
                    });
                })?,
        );
        calls.insert(key, Arc::clone(&call));
        drop(calls);
        Ok(call)
    }

    /// Probes the server of every mounted NFS volume of a pod, all within one
    /// timeout. Call it WITHOUT the pod's lock stripe. A volume it could not
    /// look at is left out, and [`Self::unmount`] then refuses it.
    pub(crate) fn probe(&self, volumes: Option<&File>, markers: Option<&File>) -> Probed {
        let mut probed = Probed::default();
        let (Some(volumes), Some(markers)) = (volumes, markers) else {
            return probed;
        };
        let Ok(entries) = std::fs::read_dir(proc_fd_path(markers.as_fd())) else {
            return probed;
        };
        let mut started = Vec::new();
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let Ok(target) = target_path(volumes, &name) else {
                continue;
            };
            let Ok(Some(id)) = self.host.mount_id(&target) else {
                continue;
            };
            let call = self.start(Op::Probe, target, id, volumes, &name);
            started.push((name, id, call));
        }
        let deadline = Instant::now() + self.timeout;
        for (name, id, call) in started {
            let verdict = match call.map(|c| c.wait_until(deadline)) {
                Ok(Some(Ok(()))) => Ok(()),
                Ok(Some(Err(e))) if is_corrupted_mount(e) => Ok(()),
                Ok(Some(Err(e))) => Err(format!("server check failed: {e}")),
                Ok(None) => Err("server does not respond".to_owned()),
                Err(e) => Err(format!("start server check: {e}")),
            };
            probed.0.insert(name, (id, verdict));
        }
        probed
    }

    /// Unmounts the NFS volume `name` of a pod (under its lock stripe).
    /// Returns whether there was a mount.
    ///
    /// # Errors
    /// The server did not answer `probed`, or the unmount failed or did not
    /// finish in time. The volume directory must then be kept.
    pub(crate) fn unmount(&self, parent: &File, name: &str, probed: &Probed) -> Result<bool> {
        let target = target_path(parent, name).map_err(|e| nfs_err(name, e))?;
        let mounted = || {
            self.host
                .mount_id(&target)
                .map_err(|e| nfs_err(name, format_args!("read mountinfo: {e}")))
        };
        let Some(id) = mounted()? else {
            return Ok(false);
        };
        match probed.0.get(name) {
            Some((at, Ok(()))) if *at == id => {}
            Some((at, Err(why))) if *at == id => return Err(nfs_err(name, why)),
            _ => return Err(nfs_err(name, "mounted after the server check")),
        }
        self.start(Op::Unmount, target.clone(), id, parent, name)
            .map_err(|e| nfs_err(name, format_args!("start unmount: {e}")))?
            .wait_until(Instant::now() + self.timeout)
            .ok_or_else(|| nfs_err(name, "unmount timed out"))?
            .map_err(|e| nfs_err(name, e))?;
        if mounted()?.is_some() {
            return Err(nfs_err(name, "still mounted"));
        }
        Ok(true)
    }
}

/// In-memory [`NfsHost`] with one mount per volume name.
#[cfg(test)]
pub(crate) mod fake {
    use super::*;

    #[derive(Default)]
    struct State {
        mounts: BTreeMap<String, u64>,
        down: bool,
        probe_error: Option<Errno>,
        unmount_error: Option<Errno>,
        probes: usize,
        unmounts: usize,
    }

    #[derive(Default)]
    pub(crate) struct FakeNfs {
        state: Mutex<State>,
        changed: Condvar,
    }

    impl FakeNfs {
        fn update(&self, f: impl FnOnce(&mut State)) {
            f(&mut self.state.lock().unwrap());
            self.changed.notify_all();
        }
        pub(crate) fn mount(&self, name: &str, id: u64) {
            self.update(|s| {
                s.mounts.insert(name.to_owned(), id);
            });
        }
        /// While down, probes block like on a hard mount.
        pub(crate) fn set_down(&self, down: bool) {
            self.update(|s| s.down = down);
        }
        pub(crate) fn fail_probe(&self, e: Option<Errno>) {
            self.update(|s| s.probe_error = e);
        }
        pub(crate) fn fail_unmount(&self, e: Option<Errno>) {
            self.update(|s| s.unmount_error = e);
        }
        /// Probes and unmounts issued so far.
        pub(crate) fn calls(&self) -> (usize, usize) {
            let s = self.state.lock().unwrap();
            (s.probes, s.unmounts)
        }
    }

    impl NfsHost for FakeNfs {
        fn mount_id(&self, target: &Path) -> std::io::Result<Option<u64>> {
            let name = target.file_name().unwrap().to_str().unwrap();
            Ok(self.state.lock().unwrap().mounts.get(name).copied())
        }
        fn probe(&self, _parent: &File, _name: &str) -> SysResult {
            let mut s = self.state.lock().unwrap();
            s.probes += 1;
            let s = self.changed.wait_while(s, |s| s.down).unwrap();
            s.probe_error.map_or(Ok(()), Err)
        }
        fn unmount(&self, _parent: &File, name: &str) -> SysResult {
            let mut s = self.state.lock().unwrap();
            s.unmounts += 1;
            if let Some(e) = s.unmount_error {
                return Err(e);
            }
            s.mounts.remove(name).map(|_| ()).ok_or(Errno::INVAL)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeNfs;
    use super::*;

    const SHORT: Duration = Duration::from_millis(50);
    const LONG: Duration = Duration::from_secs(30);

    struct Dirs {
        root: PathBuf,
        volumes: File,
        markers: File,
    }

    impl Dirs {
        fn new(label: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "rk-kubelet-nfs-teardown-{label}-{}",
                std::process::id()
            ));
            let _fresh = std::fs::remove_dir_all(&root).is_err();
            std::fs::create_dir_all(root.join("volumes/data")).unwrap();
            std::fs::create_dir_all(root.join("markers")).unwrap();
            std::fs::write(root.join("markers/data"), b"").unwrap();
            Self {
                volumes: File::open(root.join("volumes")).unwrap(),
                markers: File::open(root.join("markers")).unwrap(),
                root,
            }
        }

        /// One teardown attempt of the volume `data`.
        fn attempt(&self, nfs: &NfsTeardown) -> Result<bool> {
            let probed = nfs.probe(Some(&self.volumes), Some(&self.markers));
            nfs.unmount(&self.volumes, "data", &probed)
        }
    }

    impl Drop for Dirs {
        fn drop(&mut self) {
            let _gone = std::fs::remove_dir_all(&self.root).is_err();
        }
    }

    #[test]
    fn outage_keeps_the_mount_with_one_blocked_probe_until_the_server_returns() {
        let dirs = Dirs::new("outage");
        let host = Arc::new(FakeNfs::default());
        host.mount("data", 7);
        host.set_down(true);
        let mut nfs = NfsTeardown::with_host(host.clone(), SHORT);
        for _ in 0..3 {
            let e = dirs.attempt(&nfs).expect_err("server is down");
            assert!(e.to_string().contains("does not respond"), "{e}");
        }
        assert_eq!(host.calls().1, 0, "never unmounted during the outage");

        // A new mount at the same path does not wait for the old probe: it
        // gets its own.
        host.mount("data", 8);
        dirs.attempt(&nfs).expect_err("server is still down");
        host.set_down(false);
        nfs.timeout = LONG;
        assert!(dirs.attempt(&nfs).expect("server is back"));
        let (probes, unmounts) = host.calls();
        assert!(
            (2..=3).contains(&probes),
            "blocked probes are joined: {probes}"
        );
        assert_eq!(unmounts, 1);
        assert!(!dirs.attempt(&nfs).expect("nothing mounted"));
    }

    #[test]
    fn probe_errors_follow_the_upstream_corrupted_mount_rule() {
        let dirs = Dirs::new("errno");
        let host = Arc::new(FakeNfs::default());
        let nfs = NfsTeardown::with_host(host.clone(), LONG);
        for e in [Errno::STALE, Errno::IO, Errno::ACCESS, Errno::NOENT] {
            host.mount("data", 7);
            host.fail_probe(Some(e));
            assert!(dirs.attempt(&nfs).expect("corrupted mounts are unmounted"));
        }
        host.mount("data", 7);
        for e in [Errno::TIMEDOUT, Errno::CONNREFUSED] {
            host.fail_probe(Some(e));
            dirs.attempt(&nfs).expect_err("the server did not answer");
        }
        assert_eq!(host.calls().1, 4);
    }

    #[test]
    fn busy_or_unprobed_mounts_are_kept_and_retried() {
        let dirs = Dirs::new("busy");
        let host = Arc::new(FakeNfs::default());
        host.mount("data", 7);
        let nfs = NfsTeardown::with_host(host.clone(), LONG);
        nfs.unmount(&dirs.volumes, "data", &Probed::default())
            .expect_err("not probed");
        assert_eq!(host.calls(), (0, 0));
        host.fail_unmount(Some(Errno::BUSY));
        dirs.attempt(&nfs).expect_err("busy");
        host.fail_unmount(None);
        assert!(dirs.attempt(&nfs).expect("no longer busy"));
    }

    #[test]
    fn mount_id_is_the_topmost_exact_mount_point() {
        let info = "21 1 0:5 / / rw - ext4 /dev/a rw\n\
                    40 21 0:6 / /k\\040l/volumes/data rw shared:1 - nfs4 s:/ rw\n\
                    41 40 0:7 / /k\\040l/volumes/data rw - nfs s:/ rw\n\
                    42 21 0:8 / /k\\040l/volumes/data-2 rw - nfs s:/ rw\n";
        assert_eq!(mount_id_at(info, Path::new("/k l/volumes/data")), Some(41));
        assert_eq!(mount_id_at(info, Path::new("/k l/volumes")), None);
    }

    /// The kernel side on a real mount (tmpfs stands in for NFS): run it as
    /// root, or inside `unshare -Urm`.
    #[test]
    #[allow(clippy::print_stderr)]
    fn kernel_unmount_is_not_lazy() {
        use rk_mount::rustix::mount::{MountFlags, mount};
        let dirs = Dirs::new("kernel");
        let target = dirs.root.join("volumes/data");
        if let Err(e) = mount("tmpfs", &target, "tmpfs", MountFlags::empty(), None) {
            eprintln!("SKIP kernel_unmount_is_not_lazy: mount tmpfs: {e}");
            return;
        }
        let nfs = NfsTeardown::default();
        let open = File::create(target.join("open")).unwrap();
        let e = dirs.attempt(&nfs).expect_err("an open file keeps it busy");
        assert!(e.to_string().contains(&Errno::BUSY.to_string()), "{e}");
        assert!(target.join("open").exists(), "still mounted");
        drop(open);
        assert!(dirs.attempt(&nfs).expect("unmounted"));
        assert!(!target.join("open").exists());
    }
}
