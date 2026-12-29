//! Event-driven PLEG: pidfd exits + a **single** inotify fd over every container leaf's
//! `memory.events.local` (`oom_kill`) and `cgroup.events` (`populated 0`). No polling
//! timers: the kernel's `kernfs` notifications wake the rt epoll loop.
//!
//! * `IN_MODIFY` on `memory.events.local` → re-read the counters; a rising `oom_kill`
//!   is remembered so the exit (resolved through `PIDFD_INFO_EXIT`, see
//!   [`crate::exitinfo`]) is classified [`ExitReason::OomKilled`]. The counters are
//!   read once more at exit time, so an exit racing the notification is never
//!   misclassified.
//! * `IN_MODIFY` on `cgroup.events` → `populated 0` lets rt retry a `Busy` leaf removal
//!   (leaf teardown is notification-driven, never polled).
//! * `IN_Q_OVERFLOW` → events were dropped: [`rescan_targets`] returns **every**
//!   watched leaf so nothing is missed.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::inotify;

use crate::api::{ExitInfo, ExitReason, ExitVia};
use crate::exitinfo::{ExitSource, WaitStatus};
use crate::ids::ContainerId;

/// Which cgroup file changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum WatchKind {
    /// `memory.events.local`.
    MemoryEvents,
    /// `cgroup.events`.
    CgroupEvents,
}

impl WatchKind {
    /// File name inside the leaf.
    #[must_use]
    pub fn file(self) -> &'static str {
        match self {
            Self::MemoryEvents => "memory.events.local",
            Self::CgroupEvents => "cgroup.events",
        }
    }
}

/// One decoded notification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlegHit {
    /// A watched file changed.
    Changed(ContainerId, WatchKind),
    /// The inotify queue overflowed: rescan everything.
    Overflow,
}

/// Turns a batch of hits into the deduplicated set of `(container, file)` to re-read.
/// An [`PlegHit::Overflow`] anywhere in the batch expands to every watched pair.
#[must_use]
pub fn rescan_targets(
    hits: &[PlegHit],
    watched: impl Iterator<Item = ContainerId>,
) -> BTreeSet<(ContainerId, WatchKind)> {
    if hits.contains(&PlegHit::Overflow) {
        return watched
            .flat_map(|id| [(id, WatchKind::MemoryEvents), (id, WatchKind::CgroupEvents)])
            .collect();
    }
    hits.iter()
        .filter_map(|h| match h {
            PlegHit::Changed(id, k) => Some((*id, *k)),
            PlegHit::Overflow => None,
        })
        .collect()
}

/// Single inotify fd over all container leaves.
#[derive(Debug)]
pub struct CgroupWatcher {
    fd: OwnedFd,
    by_wd: BTreeMap<i32, (ContainerId, WatchKind)>,
    by_id: BTreeMap<ContainerId, [Option<i32>; 2]>,
    /// `IN_Q_OVERFLOW` events seen.
    pub overflows: u64,
}

impl CgroupWatcher {
    /// Creates the non-blocking inotify fd.
    ///
    /// # Errors
    /// `inotify_init1` failure.
    pub fn new() -> io::Result<Self> {
        let fd = inotify::init(inotify::CreateFlags::CLOEXEC | inotify::CreateFlags::NONBLOCK)?;
        Ok(Self {
            fd,
            by_wd: BTreeMap::new(),
            by_id: BTreeMap::new(),
            overflows: 0,
        })
    }

    /// The fd to register in epoll.
    #[must_use]
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Watches `<leaf>/memory.events.local` and `<leaf>/cgroup.events` for `id`
    /// (missing files are skipped: e.g. no memory controller). Returns files watched.
    pub fn watch(&mut self, id: ContainerId, leaf: &Path) -> usize {
        self.unwatch(&id);
        let mut wds = [None, None];
        for (slot, kind) in wds
            .iter_mut()
            .zip([WatchKind::MemoryEvents, WatchKind::CgroupEvents])
        {
            if let Ok(wd) = inotify::add_watch(
                &self.fd,
                leaf.join(kind.file()),
                inotify::WatchFlags::MODIFY,
            ) {
                self.by_wd.insert(wd, (id, kind));
                *slot = Some(wd);
            }
        }
        let n = wds.iter().flatten().count();
        if n > 0 {
            self.by_id.insert(id, wds);
        }
        n
    }

    /// Drops `id`'s watches (idempotent).
    pub fn unwatch(&mut self, id: &ContainerId) {
        if let Some(wds) = self.by_id.remove(id) {
            for wd in wds.into_iter().flatten() {
                self.by_wd.remove(&wd);
                let _ignored = inotify::remove_watch(&self.fd, wd);
            }
        }
    }

    /// Watched container ids.
    pub fn watched(&self) -> impl Iterator<Item = ContainerId> + '_ {
        self.by_id.keys().copied()
    }

    /// Whether `id` is watched.
    #[must_use]
    pub fn is_watched(&self, id: &ContainerId) -> bool {
        self.by_id.contains_key(id)
    }

    /// Drains every queued notification into `out`.
    pub fn drain(&mut self, out: &mut Vec<PlegHit>) {
        // File-level inotify watches carry no filename (`sizeof(inotify_event)` = 16 B),
        // so a 4 KiB uninitialized stack buffer holds up to 256 events per `read(2)`
        // without pinning a heap buffer while idle.
        let mut buf = [MaybeUninit::<u8>::uninit(); 4096];
        let mut reader = inotify::Reader::new(&self.fd, &mut buf);
        loop {
            let ev = match reader.next() {
                Ok(ev) => ev,
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => break, // EAGAIN: drained
            };
            let flags = ev.events();
            if flags.contains(inotify::ReadFlags::QUEUE_OVERFLOW) {
                self.overflows += 1;
                out.push(PlegHit::Overflow);
                continue;
            }
            if flags.contains(inotify::ReadFlags::IGNORED) {
                // The kernel dropped this watch (file/leaf gone, or our own `unwatch`):
                // forget the wd so a recycled wd can never be misattributed.
                forget_wd_in(&mut self.by_wd, &mut self.by_id, ev.wd());
                continue;
            }
            if let Some(&(id, kind)) = self.by_wd.get(&ev.wd()) {
                out.push(PlegHit::Changed(id, kind));
            }
        }
    }
}

/// Drops a kernel-removed watch descriptor from both maps (idempotent). A free function
/// over the two maps so `drain` can call it while the inotify reader borrows `fd`/`buf`.
fn forget_wd_in(
    by_wd: &mut BTreeMap<i32, (ContainerId, WatchKind)>,
    by_id: &mut BTreeMap<ContainerId, [Option<i32>; 2]>,
    wd: i32,
) {
    let Some((id, _)) = by_wd.remove(&wd) else {
        return;
    };
    if let Some(wds) = by_id.get_mut(&id) {
        for w in wds.iter_mut() {
            if *w == Some(wd) {
                *w = None;
            }
        }
        if wds.iter().all(Option::is_none) {
            by_id.remove(&id);
        }
    }
}

/// Maps an exit source to the API provenance.
#[must_use]
pub fn via_of(source: ExitSource) -> ExitVia {
    match source {
        ExitSource::PidfdInfoExit => ExitVia::PidfdInfoExit,
        ExitSource::AnchorWaitid => ExitVia::AnchorWaitid,
        ExitSource::Unknown => ExitVia::Unknown,
    }
}

/// Kubelet-facing exit classification:
///
/// * provenance unknown → [`ExitReason::Unknown`] (code 137, `ContainerStatusUnknown`);
/// * `oom_kills > 0` and a non-zero code → [`ExitReason::OomKilled`];
/// * exit 0 → [`ExitReason::Completed`];
/// * anything else → [`ExitReason::Error`].
#[must_use]
pub fn classify_exit(
    status: WaitStatus,
    via: ExitVia,
    oom_kills: u64,
    finished_ns: u64,
) -> ExitInfo {
    let code = status.k8s_exit_code();
    let signal = match status {
        WaitStatus::Signaled { signal, .. } => signal,
        WaitStatus::Exited(_) | WaitStatus::Other(_) => 0,
    };
    let reason = if via == ExitVia::Unknown {
        ExitReason::Unknown
    } else if oom_kills > 0 && code != 0 {
        ExitReason::OomKilled
    } else if code == 0 {
        ExitReason::Completed
    } else {
        ExitReason::Error
    };
    ExitInfo {
        code,
        signal,
        reason,
        via,
        oom_kills,
        finished_ns,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(s: &str) -> ContainerId {
        ContainerId::new(s).unwrap()
    }

    #[test]
    fn exit_classification() {
        let p = ExitVia::PidfdInfoExit;
        let oom = classify_exit(
            WaitStatus::Signaled {
                signal: 9,
                core: false,
            },
            p,
            1,
            5,
        );
        assert_eq!(
            (oom.code, oom.signal, oom.reason),
            (137, 9, ExitReason::OomKilled)
        );
        assert_eq!(
            classify_exit(WaitStatus::Exited(0), p, 0, 0).reason,
            ExitReason::Completed
        );
        assert_eq!(
            classify_exit(WaitStatus::Exited(0), p, 3, 0).reason,
            ExitReason::Completed
        );
        assert_eq!(
            classify_exit(WaitStatus::Exited(42), p, 0, 0).reason,
            ExitReason::Error
        );
        let k = classify_exit(
            WaitStatus::Signaled {
                signal: 9,
                core: false,
            },
            p,
            0,
            0,
        );
        assert_eq!((k.code, k.reason), (137, ExitReason::Error));
        let u = classify_exit(WaitStatus::Other(137 << 8), ExitVia::Unknown, 0, 0);
        assert_eq!((u.code, u.reason), (137, ExitReason::Unknown));
        assert_eq!(via_of(ExitSource::AnchorWaitid), ExitVia::AnchorWaitid);
    }

    #[test]
    fn overflow_rescans_everything() {
        let all = [id("a"), id("b"), id("c")];
        let some = rescan_targets(
            &[
                PlegHit::Changed(id("b"), WatchKind::MemoryEvents),
                PlegHit::Changed(id("b"), WatchKind::MemoryEvents),
            ],
            all.iter().copied(),
        );
        assert_eq!(some.len(), 1, "deduplicated");
        let full = rescan_targets(
            &[
                PlegHit::Changed(id("b"), WatchKind::MemoryEvents),
                PlegHit::Overflow,
            ],
            all.iter().copied(),
        );
        assert_eq!(full.len(), 6, "overflow ⇒ every leaf, both files");
    }

    /// inotify on plain files behaves like on cgroupfs: one fd, wd → (id, kind).
    #[test]
    fn single_fd_maps_watches() {
        let d = std::env::temp_dir().join(format!("rk-pleg-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&d));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("memory.events.local"), "oom_kill 0\n").unwrap();
        std::fs::write(d.join("cgroup.events"), "populated 1\n").unwrap();
        let mut w = CgroupWatcher::new().unwrap();
        assert_eq!(w.watch(id("c1"), &d), 2);
        std::fs::write(d.join("memory.events.local"), "oom_kill 1\n").unwrap();
        let mut hits = Vec::new();
        w.drain(&mut hits);
        assert!(hits.contains(&PlegHit::Changed(id("c1"), WatchKind::MemoryEvents)));
        hits.clear();
        w.unwatch(&id("c1"));
        std::fs::write(d.join("cgroup.events"), "populated 0\n").unwrap();
        w.drain(&mut hits);
        assert!(
            hits.iter().all(|h| matches!(h, PlegHit::Overflow)),
            "{hits:?}"
        );
        assert!(!w.is_watched(&id("c1")));
        drop(std::fs::remove_dir_all(&d));
    }

    /// `IN_IGNORED` (the kernel dropped a watch: leaf removed) clears both maps, so a
    /// recycled wd is never attributed to the old container.
    #[test]
    fn in_ignored_forgets_the_watch() {
        let d = std::env::temp_dir().join(format!("rk-pleg-ign-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&d));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("memory.events.local"), "oom_kill 0\n").unwrap();
        std::fs::write(d.join("cgroup.events"), "populated 1\n").unwrap();
        let mut w = CgroupWatcher::new().unwrap();
        assert_eq!(w.watch(id("c2"), &d), 2);
        std::fs::remove_file(d.join("memory.events.local")).unwrap();
        let mut hits = Vec::new();
        w.drain(&mut hits);
        assert!(w.is_watched(&id("c2")), "one watch left");
        assert_eq!(w.by_wd.len(), 1);
        std::fs::remove_file(d.join("cgroup.events")).unwrap();
        w.drain(&mut hits);
        assert!(!w.is_watched(&id("c2")) && w.by_wd.is_empty());
        drop(std::fs::remove_dir_all(&d));
    }
}
