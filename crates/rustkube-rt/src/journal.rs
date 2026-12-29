//! Durable, sequence-numbered, event-sourced lifecycle journal (`EventPleg` backlog).
//!
//! Every lifecycle change is one [`Event`] with a gap-free `seq`. The journal is the
//! **only** durable rt state: sandbox/container specs and states are rebuilt by
//! replaying it ([`State::apply`]), so a respawned or `execve`-upgraded rt continues
//! the exact same `seq` stream and a reconnecting kubelet's `from_seq` stays valid.
//!
//! ## On-disk format (`<state_dir>/events.journal`, `0600`, `O_APPEND`)
//!
//! Records: `[u32 len][u32 crc32(body)][body]`, `body = [u8 type][payload]`, every
//! body `<= MAX_RECORD`:
//! * type 1 — event (payload = [`crate::api::enc_event`] body),
//! * type 2 — sandbox state snapshot (`as_of` seq + flags + spec),
//! * type 3 — container state snapshot (`as_of` seq + times + state + pid + exit +
//!   spec, then an **optional** trailing `log_incomplete` byte: R1 records end right
//!   after the spec and decode as `false`; current records always carry it),
//! * type 4 — snapshot header ([`SnapshotHeader`]: format version, `head_seq` at
//!   compaction, and how many sandbox / container records follow).
//!
//! Load stops at the first truncated / CRC-mismatched record and truncates the file
//! there (a torn tail from a crash mid-`write(2)`). Snapshot records carry `as_of`:
//! events with `seq <= as_of` for that object are replay-only (not re-applied), so
//! compaction can keep the replay window without double-applying state.
//!
//! ## Compaction (atomic)
//!
//! When the file exceeds `max_bytes`, rt writes `events.journal.tmp` = one
//! [`SnapshotHeader`], then **one record per sandbox and one per container** (so the
//! snapshot scales to any number of objects: only a single object must fit
//! [`MAX_RECORD`], which [`container_fits`] guarantees at `CreateContainer`), then the
//! in-memory replay ring; `fsync`s it, `rename`s it over the journal and `fsync`s the
//! directory. Any record that does not encode exactly within [`MAX_RECORD`] aborts the
//! compaction with an error and leaves the existing journal untouched (never a
//! silently dropped or clamped object). On load, a header announcing more snapshot
//! records than follow is refused as corruption. A crash at any point leaves either
//! the old or the new complete journal. The tmp file is opened `O_APPEND` up front and
//! that **same descriptor** becomes the live journal after the `rename`, so there is no
//! post-rename reopen that could fail and leave appends going to an unlinked inode.
//!
//! ## Atomic appends (`ENOSPC`-safe)
//!
//! [`Journal::append`] is all-or-nothing: the record is validated (exact encoding, body
//! `<= MAX_RECORD`, event frame `<= MAX_FRAME`) and written **before** anything else
//! changes. On a failed `write(2)` the partial bytes are truncated away and `seq`,
//! the rebuilt state and the replay ring are left untouched, so memory never runs
//! ahead of disk and subscribers never see an event a restart would forget. If even
//! the truncation fails, the journal is *poisoned*: every later append first rewrites
//! the file from memory by compaction (or fails), never appending after a torn record.
//!
//! ## Durability scope
//!
//! Appends are plain `write(2)`s (no per-event `fsync`): they survive any rt or anchor
//! crash (page cache), not a host crash — which also kills every container, so there
//! is nothing left to reconcile.

use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;

use crate::api::{self, ContainerSpec, ContainerState, Event, EventKind, ExitInfo, SandboxSpec};
use crate::codec::{DecodeError, Reader, Writer, crc32};
use crate::ids::{ContainerId, PodUid};

/// Journal file name.
pub const JOURNAL_FILE: &str = "events.journal";
/// Default compaction threshold.
pub const DEFAULT_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// Default replay-ring capacity (events).
pub const DEFAULT_RING_EVENTS: usize = 4096;
/// Default replay-ring byte budget (encoded frames).
pub const DEFAULT_RING_BYTES: usize = 4 * 1024 * 1024;
/// Max size of one record body.
pub const MAX_RECORD: usize = api::MAX_FRAME;

const REC_EVENT: u8 = 1;
const REC_SANDBOX: u8 = 2;
const REC_CONTAINER: u8 = 3;
const REC_SNAPSHOT_HEADER: u8 = 4;
/// Current [`SnapshotHeader::version`].
pub const SNAPSHOT_VERSION: u8 = 1;

/// First record of a compacted journal.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SnapshotHeader {
    /// Snapshot format version ([`SNAPSHOT_VERSION`]).
    pub version: u8,
    /// Last assigned seq when the snapshot was taken (the seq stream continues from
    /// here even if no object or ring event carries it).
    pub head_seq: u64,
    /// Sandbox snapshot records that follow.
    pub sandboxes: u32,
    /// Container snapshot records that follow.
    pub containers: u32,
}

/// Durable sandbox state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SandboxRec {
    /// Spec.
    pub spec: SandboxSpec,
    /// `SandboxStopped` seen.
    pub stopped: bool,
    /// Creation time.
    pub created_ns: u64,
    /// Seq of the last event applied to this object.
    pub as_of: u64,
}

/// Durable container state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContainerRec {
    /// Spec (id and pod always set).
    pub spec: ContainerSpec,
    /// State.
    pub state: ContainerState,
    /// pid once started.
    pub pid: i32,
    /// Creation time.
    pub created_ns: u64,
    /// Start time.
    pub started_ns: u64,
    /// Exit info once exited.
    pub exit: Option<ExitInfo>,
    /// CRI log lost data (`ContainerLogIncomplete` applied); sticky.
    pub log_incomplete: bool,
    /// Seq of the last event applied to this object.
    pub as_of: u64,
}

impl ContainerRec {
    /// Releases heap-allocated fields of `spec` that are only consulted while a
    /// container is `Created` (launch) or `Running` (exec). Once a container is
    /// terminal [`ContainerState::Exited`], it can never be started or exec'd
    /// again; status reporting, recovery drain (`adopt`), isolation-ledger
    /// lookup, and cleanup only need `id`, `pod_uid`, `name`, `log_path`,
    /// inline scalar flags, and the lifecycle metadata.
    fn release_launch_only_fields(&mut self) {
        self.spec.argv = Vec::new();
        self.spec.env = Vec::new();
        self.spec.working_dir = String::new();
        self.spec.rootfs = String::new();
        self.spec.groups = Vec::new();
        self.spec.mounts = Vec::new();
        self.spec.devices = Vec::new();
        self.spec.seccomp_profile = api::SeccompProfile::Unconfined;
        self.spec.apparmor_profile = None;
    }
}

/// Durable state rebuilt from the journal.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct State {
    /// Sandboxes by pod UID.
    pub sandboxes: BTreeMap<PodUid, SandboxRec>,
    /// Containers by id.
    pub containers: BTreeMap<ContainerId, ContainerRec>,
    /// F-293: containers whose journal record or event this rt could not
    /// fully read (e.g. an extension tag written by a newer rt before a
    /// rollback), with why. Their spec holds only what decoded: they are
    /// never started, restarted or exec'd; recovery kills any process and
    /// journals them `Exited` (`ContainerStatusUnknown`). Cleared when the id
    /// is removed or re-created.
    pub unreadable_containers: BTreeMap<ContainerId, &'static str>,
    /// F-293: sandboxes whose journal record or event this rt could not
    /// fully read, with why: reported `NotReady` (the kubelet stops and
    /// re-creates the pod) and refuse new containers. Cleared when the pod is
    /// removed or re-created.
    pub unreadable_sandboxes: BTreeMap<PodUid, &'static str>,
}

impl State {
    /// Applies one event (idempotent: an event with `seq <= as_of` of its object is
    /// ignored).
    pub fn apply(&mut self, ev: &Event) {
        match &ev.kind {
            EventKind::SandboxCreated(spec) => {
                let fresh = self
                    .sandboxes
                    .get(&spec.pod_uid)
                    .is_none_or(|s| ev.seq > s.as_of);
                if fresh {
                    self.unreadable_sandboxes.remove(&spec.pod_uid);
                    self.sandboxes.insert(
                        spec.pod_uid.clone(),
                        SandboxRec {
                            spec: (**spec).clone(),
                            stopped: false,
                            created_ns: ev.ts_ns,
                            as_of: ev.seq,
                        },
                    );
                }
            }
            EventKind::SandboxStopped(p) => {
                if let Some(s) = self.sandboxes.get_mut(p).filter(|s| ev.seq > s.as_of) {
                    s.stopped = true;
                    s.as_of = ev.seq;
                }
            }
            EventKind::SandboxRemoved(p) => {
                if self.sandboxes.get(p).is_some_and(|s| ev.seq > s.as_of) {
                    self.sandboxes.remove(p);
                    self.unreadable_sandboxes.remove(p);
                }
            }
            EventKind::ContainerCreated(spec) => self.apply_created(ev, spec),
            EventKind::ContainerStarted { id, pid } => {
                if let Some(c) = self.live_container(id, ev.seq) {
                    c.state = ContainerState::Running;
                    c.pid = *pid;
                    c.started_ns = ev.ts_ns;
                    c.as_of = ev.seq;
                }
            }
            EventKind::ContainerExited { id, exit } => {
                if let Some(c) = self.live_container(id, ev.seq) {
                    c.state = ContainerState::Exited;
                    c.exit = Some(*exit);
                    c.as_of = ev.seq;
                    c.release_launch_only_fields();
                }
            }
            EventKind::ContainerRemoved(id) => {
                if self.containers.get(id).is_some_and(|c| ev.seq > c.as_of) {
                    self.containers.remove(id);
                    self.unreadable_containers.remove(id);
                }
            }
            EventKind::ContainerLogIncomplete(id) => {
                if let Some(c) = self.live_container(id, ev.seq) {
                    c.log_incomplete = true;
                    c.as_of = ev.seq;
                }
            }
        }
    }

    fn apply_created(&mut self, ev: &Event, spec: &ContainerSpec) {
        let Some(id) = spec.id else {
            return;
        };
        if self.containers.get(&id).is_some_and(|c| ev.seq <= c.as_of) {
            return;
        }
        self.unreadable_containers.remove(&id);
        self.containers.insert(
            id,
            ContainerRec {
                spec: spec.clone(),
                state: ContainerState::Created,
                pid: 0,
                created_ns: ev.ts_ns,
                started_ns: 0,
                exit: None,
                log_incomplete: false,
                as_of: ev.seq,
            },
        );
    }

    fn live_container(&mut self, id: &ContainerId, seq: u64) -> Option<&mut ContainerRec> {
        self.containers.get_mut(id).filter(|c| seq > c.as_of)
    }

    /// F-293: why `id`'s journal record could not be fully read, if so.
    #[must_use]
    pub fn container_unreadable(&self, id: &ContainerId) -> Option<&'static str> {
        self.unreadable_containers.get(id).copied()
    }

    /// F-293: why `pod`'s sandbox journal record could not be fully read, if so.
    #[must_use]
    pub fn sandbox_unreadable(&self, pod: &PodUid) -> Option<&'static str> {
        self.unreadable_sandboxes.get(pod).copied()
    }

    /// F-293: the first quarantined object whose partial record must not be
    /// compacted yet: a container not `Exited` or a sandbox not stopped. A
    /// snapshot would re-encode its partial spec as a READABLE record and
    /// lose the quarantine on the next open; once it is `Exited` / stopped
    /// it is inert (never started again, no new containers).
    fn quarantine_pending(&self) -> Option<String> {
        let ctr = self.unreadable_containers.keys().find(|id| {
            self.containers
                .get(*id)
                .is_some_and(|c| c.state != ContainerState::Exited)
        });
        if let Some(id) = ctr {
            return Some(format!("unreadable container {id} is not exited yet"));
        }
        self.unreadable_sandboxes
            .keys()
            .find(|p| self.sandboxes.get(*p).is_some_and(|s| !s.stopped))
            .map(|p| format!("unreadable sandbox {p} is not stopped yet"))
    }
}

/// One replayable event, pre-encoded as an API event frame.
#[derive(Debug)]
pub struct RingEntry {
    /// Event seq.
    pub seq: u64,
    /// Encoded [`crate::api::Frame::Event`], shared O(1) across subscribers.
    pub frame: Arc<[u8]>,
}

/// Load summary.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LoadReport {
    /// Records read.
    pub records: u64,
    /// Events read.
    pub events: u64,
    /// Bytes of torn/corrupt tail truncated away.
    pub truncated_bytes: u64,
    /// F-293: CRC-valid records this rt could not fully read (quarantined
    /// or skipped, see [`Unreadable`]); never an open failure.
    pub unreadable: u64,
}

/// The journal (file + replay ring + rebuilt state).
#[derive(Debug)]
pub struct Journal {
    /// The pinned, validated private journal directory (see
    /// [`prepare_private_dir`]): the journal, its compaction temp file and
    /// the rename all happen RELATIVE to it, never through `dir`.
    dir_fd: OwnedFd,
    file: File,
    size: u64,
    max_bytes: u64,
    ring: VecDeque<RingEntry>,
    ring_bytes: usize,
    ring_events: usize,
    ring_max_bytes: usize,
    next_seq: u64,
    state: State,
    write_errors: u64,
    compactions: u64,
    /// A failed append could not be truncated away: rewrite before appending again.
    poisoned: bool,
    scratch: Vec<u8>,
}

/// Journal tuning.
#[derive(Clone, Copy, Debug)]
pub struct JournalLimits {
    /// Compaction threshold (bytes).
    pub max_bytes: u64,
    /// Replay ring capacity (events).
    pub ring_events: usize,
    /// Replay ring byte budget.
    pub ring_bytes: usize,
}

impl Default for JournalLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            ring_events: DEFAULT_RING_EVENTS,
            ring_bytes: DEFAULT_RING_BYTES,
        }
    }
}

/// Opens (creating `0600`) `name` RELATIVE to the pinned journal dir with
/// `openat(O_RDWR | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC)` and
/// verifies it through its own fd BEFORE anything mutates it: a regular file
/// owned by the effective uid without group/other bits. An existing file
/// that fails this is refused — never `fchmod`ed or truncated. Only owner
/// bits an unusual umask stripped from a file of ours are restored.
fn open_journal_file(dir: &OwnedFd, name: &str) -> io::Result<File> {
    use rustix::fs::{FileType, Mode, OFlags};
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?;
    let st = rustix::fs::fstat(&fd)?;
    let euid = rustix::process::geteuid().as_raw();
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != euid
        || st.st_mode & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "journal file {name}: not a private regular file of euid {euid} (uid {}, mode \
                 {:o}); refusing to modify it",
                st.st_uid,
                st.st_mode & 0o7777
            ),
        ));
    }
    if st.st_mode & 0o600 != 0o600 {
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o600))?;
    }
    Ok(File::from(fd))
}

/// Makes `dir` a private (`0700`, owned by the effective uid) directory
/// WITHOUT ever changing the permissions of a directory that already
/// exists, and returns its pinned, validated fd (every later file operation
/// on the directory goes through it — see [`Journal::open`]).
///
/// The path is walked one component at a time with
/// `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` relative to the previous
/// component's fd (a pathname is never re-resolved, so swapping an ancestor
/// mid-walk cannot redirect a mutation):
///
/// * a MISSING component is created with `mkdirat(0700)`, re-opened
///   `O_NOFOLLOW` and verified with `fstat` FIRST: a directory owned by the
///   effective uid with NO group/other bits. `mkdirat(0700)` never grants
///   group/other bits whatever the umask, so a directory showing any was
///   swapped in between `mkdirat` and `openat`: refused, never `fchmod`ed.
///   Only then — and only when an unusually restrictive umask stripped
///   owner bits — is it `fchmod(fd, 0700)`ed through THAT fd;
/// * a pre-existing *ancestor* symlink (e.g. `/var/run -> /run`) is followed
///   once; the final component must be a real directory;
/// * an EXISTING final directory is never modified: `fstat` on its pinned fd
///   must show it owned by the effective uid with permission bits exactly
///   `0700`, else it is refused (`PermissionDenied`) — so a `--run-dir` that
///   names, or was swapped to, a shared / foreign directory is never
///   `chmod`ed.
///
/// # Errors
/// `InvalidInput` for a path with `..`; `PermissionDenied` for a directory
/// that is foreign or not private; `AlreadyExists` when the final component
/// is a symlink or not a directory; else the `openat` / `mkdirat` / `fstat`
/// / `fchmod` failure.
pub fn prepare_private_dir(dir: &Path) -> io::Result<OwnedFd> {
    prepare_private_dir_with(dir, &mut |_, _| {})
}

/// [`prepare_private_dir`] for the single component `name` RELATIVE to the
/// already pinned, validated directory `parent` (e.g. `journal/` inside the
/// pinned `--run-dir`): the parent's pathname is never re-resolved, so a
/// parent renamed / replaced at its path after it was pinned cannot
/// redirect the child. Same creation / validation rules; `name` must be one
/// normal path component.
///
/// # Errors
/// `InvalidInput` for a `name` that is not one normal component, else as
/// [`prepare_private_dir`].
pub fn prepare_private_dir_at(parent: &OwnedFd, name: &str) -> io::Result<OwnedFd> {
    use std::path::Component;
    let shown = Path::new("<pinned dir>").join(name);
    let mut comps = Path::new(name).components();
    let (Some(Component::Normal(n)), None) = (comps.next(), comps.next()) else {
        return Err(private_dir_err(
            io::ErrorKind::InvalidInput,
            &shown,
            "must be a single path component",
        ));
    };
    walk_private_dir(parent.try_clone()?, &[n], &shown, &mut |_, _| {})
}

#[cold]
#[inline(never)]
fn private_dir_err(kind: io::ErrorKind, dir: &Path, what: &str) -> io::Error {
    io::Error::new(kind, format!("private dir {}: {what}", dir.display()))
}

fn dir_flags() -> rustix::fs::OFlags {
    rustix::fs::OFlags::RDONLY
        | rustix::fs::OFlags::DIRECTORY
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::CLOEXEC
}

/// [`prepare_private_dir`] with a hook run right after each successful
/// `mkdirat` (tests use it to swap the entry before it is re-opened).
fn prepare_private_dir_with(
    dir: &Path,
    after_mkdir: &mut dyn FnMut(&OwnedFd, &std::ffi::OsStr),
) -> io::Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    use std::path::Component;
    let mut names = Vec::new();
    for c in dir.components() {
        match c {
            Component::Normal(n) => names.push(n),
            Component::ParentDir => {
                return Err(private_dir_err(
                    io::ErrorKind::InvalidInput,
                    dir,
                    "`..` is not allowed",
                ));
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    let start = if dir.is_absolute() { "/" } else { "." };
    let start = rustix::fs::open(
        start,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    walk_private_dir(start, &names, dir, after_mkdir)
}

/// The component walk of [`prepare_private_dir`] from the pinned `start`
/// directory (`dir` is for diagnostics only).
fn walk_private_dir(
    start: OwnedFd,
    names: &[&std::ffi::OsStr],
    dir: &Path,
    after_mkdir: &mut dyn FnMut(&OwnedFd, &std::ffi::OsStr),
) -> io::Result<OwnedFd> {
    use rustix::fs::{FileType, Mode, OFlags};
    use rustix::io::Errno;
    let euid = rustix::process::geteuid().as_raw();
    let mut cur = start;
    let mut created_last = false;
    let last = names.len().saturating_sub(1);
    for (i, name) in names.iter().enumerate() {
        let is_last = i == last;
        let mut made = false;
        let next = match rustix::fs::openat(&cur, *name, dir_flags(), Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => {
                match rustix::fs::mkdirat(&cur, *name, Mode::from_raw_mode(0o700)) {
                    Ok(()) => {
                        made = true;
                        after_mkdir(&cur, name);
                    }
                    Err(Errno::EXIST) => {} // raced: someone else's, never chmod-ed
                    Err(e) => return Err(e.into()),
                }
                rustix::fs::openat(&cur, *name, dir_flags(), Mode::empty())?
            }
            Err(Errno::LOOP | Errno::NOTDIR) if !is_last => {
                // A pre-existing symlinked ancestor: followed once, then pinned.
                rustix::fs::openat(
                    &cur,
                    *name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )?
            }
            Err(Errno::LOOP | Errno::NOTDIR) => {
                return Err(private_dir_err(
                    io::ErrorKind::AlreadyExists,
                    dir,
                    "is a symlink or not a directory",
                ));
            }
            Err(e) => return Err(e.into()),
        };
        if made {
            // Checked FIRST, unconditionally: `mkdirat(0700)` never grants
            // group/other bits, so any directory showing them is not the one
            // this call created — refused WITHOUT `fchmod`.
            let st = rustix::fs::fstat(&next)?;
            if FileType::from_raw_mode(st.st_mode) != FileType::Directory
                || st.st_uid != euid
                || st.st_mode & 0o077 != 0
            {
                return Err(private_dir_err(
                    io::ErrorKind::PermissionDenied,
                    dir,
                    &format!(
                        "a component changed under us right after mkdir (uid {}, mode {:04o}: \
                         not our directory); refusing it unchanged",
                        st.st_uid,
                        st.st_mode & 0o7777
                    ),
                ));
            }
            // Freshly created by THIS call: only restore owner bits an
            // unusually restrictive umask (e.g. 0277) stripped.
            if st.st_mode & 0o700 != 0o700 {
                rustix::fs::fchmod(&next, Mode::from_raw_mode(0o700))?;
            }
            created_last = is_last;
        }
        cur = next;
    }
    if !created_last {
        let st = rustix::fs::fstat(&cur)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(private_dir_err(
                io::ErrorKind::AlreadyExists,
                dir,
                "not a directory",
            ));
        }
        if st.st_uid != euid {
            return Err(private_dir_err(
                io::ErrorKind::PermissionDenied,
                dir,
                &format!(
                    "owned by uid {} (not the effective uid {euid}); refusing to use it",
                    st.st_uid
                ),
            ));
        }
        let mode = st.st_mode & 0o777;
        if mode != 0o700 {
            return Err(private_dir_err(
                io::ErrorKind::PermissionDenied,
                dir,
                &format!(
                    "has mode {mode:04o}, not 0700; an existing directory is never chmod-ed \
                     (use a dedicated directory, created 0700 when missing)"
                ),
            ));
        }
    }
    Ok(cur)
}

/// Frames one journal record (`len`, `crc`, `body`) into `out`.
#[cfg(test)]
fn frame_record(out: &mut Vec<u8>, body: &[u8]) {
    out.clear();
    out.extend_from_slice(&u32::try_from(body.len()).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&crc32(body).to_le_bytes());
    out.extend_from_slice(body);
}

/// Streams one framed journal record (`len`, `crc`, `body`) directly to `w`.
fn write_framed_record(w: &mut impl Write, body: &[u8]) -> io::Result<u64> {
    let mut hdr = [0u8; 8];
    let (len_dst, crc_dst) = hdr.split_at_mut(4);
    len_dst.copy_from_slice(&u32::try_from(body.len()).unwrap_or(0).to_le_bytes());
    crc_dst.copy_from_slice(&crc32(body).to_le_bytes());
    w.write_all(&hdr)?;
    w.write_all(body)?;
    Ok(8 + u64::try_from(body.len()).unwrap_or(0))
}

enum ReadExact {
    Full,
    Eof,
    Short,
}

fn read_exact_or_eof(r: &mut impl Read, mut buf: &mut [u8]) -> io::Result<ReadExact> {
    let mut read_any = false;
    while !buf.is_empty() {
        match r.read(buf) {
            Ok(0) => {
                return Ok(if read_any {
                    ReadExact::Short
                } else {
                    ReadExact::Eof
                });
            }
            Ok(n) => {
                read_any = true;
                let Some(rest) = buf.get_mut(n..) else {
                    return Ok(ReadExact::Full);
                };
                buf = rest;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(ReadExact::Full)
}

/// Validates a pre-encoded `Frame::Event` ring entry and returns its raw
/// [`api::enc_event`] payload slice (without decoding/re-encoding).
fn ring_event_payload(frame: &[u8]) -> Option<&[u8]> {
    let hdr = frame.get(..api::HEADER_LEN)?;
    if hdr.get(..3) != Some(&api::FRAME_MAGIC[..])
        || hdr.get(3).copied() != Some(api::API_VERSION_V1)
        || hdr.get(4).copied() != Some(api::FrameKind::Event as u8)
        || hdr.get(5..9) != Some(&[0u8; 4][..])
    {
        return None;
    }
    let payload = frame.get(api::HEADER_LEN..)?;
    (!payload.is_empty()).then_some(payload)
}

/// Splits `data` into valid record bodies; returns them and the valid prefix length.
#[must_use]
pub fn scan_records(data: &[u8]) -> (Vec<&[u8]>, usize) {
    let mut out = Vec::new();
    let mut off = 0usize;
    while let Some(rest) = data.get(off..) {
        let Some((hdr, tail)) = rest.split_at_checked(8) else {
            break;
        };
        let (len_b, crc_b) = hdr.split_at(4);
        let len = u32::from_le_bytes(len_b.try_into().unwrap_or([0xFF; 4]));
        let crc = u32::from_le_bytes(crc_b.try_into().unwrap_or([0; 4]));
        let Ok(len) = usize::try_from(len) else { break };
        if len == 0 || len > MAX_RECORD {
            break;
        }
        let Some(body) = tail.get(..len) else { break };
        if crc32(body) != crc {
            break;
        }
        out.push(body);
        off += 8 + len;
    }
    (out, off)
}

fn enc_sandbox_rec(w: &mut Writer<'_>, s: &SandboxRec) {
    w.u8(REC_SANDBOX);
    w.u64(s.as_of);
    w.u64(s.created_ns);
    w.bool(s.stopped);
    // Matches `api::enc_event` for `Event { seq: 0, ts_ns: 0, kind: SandboxCreated(s.spec) }`
    // without cloning `s.spec`.
    w.u64(0);
    w.u64(0);
    w.u8(1);
    api::enc_sandbox_spec_tail(w, &s.spec);
}

fn enc_container_rec(w: &mut Writer<'_>, c: &ContainerRec) {
    w.u8(REC_CONTAINER);
    w.u64(c.as_of);
    w.u64(c.created_ns);
    w.u64(c.started_ns);
    w.u8(c.state as u8);
    w.i32(c.pid);
    w.opt(c.exit.as_ref(), api::enc_exit);
    // Base spec fields only: the mount table trails `log_incomplete`, so
    // records written before either existed still decode (EOF ⇒ default).
    api::enc_container_spec_base(w, &c.spec);
    // P1-5: the most compact layout a released rt wrote for this record
    // (see `dec_container_snapshot_tail`), so compacting a recovered record
    // never grows it past what it was on disk.
    if c.spec.pid_target.is_some() {
        w.bool(c.log_incomplete);
        api::enc_container_ext_spec(w, &c.spec);
    } else if api::needs_spec_tail_v2(&c.spec) {
        // v2 tail: `log_incomplete`, then tagged stdio flags + mounts (+ optional ext tags).
        w.bool(c.log_incomplete);
        api::enc_spec_tail_v2(w, &c.spec);
        api::enc_container_spec_ext_tags(w, &c.spec);
    } else if api::has_container_ext_tags(&c.spec) {
        // Tagged mounts + trailing cpu_shares / seccomp / privileged extensions.
        w.bool(c.log_incomplete);
        api::enc_mounts(w, &c.spec.mounts);
        api::enc_container_spec_ext_tags(w, &c.spec);
    } else if api::is_legacy_mount_table(&c.spec.mounts) {
        // `127db85`: the untagged legacy table *before* `log_incomplete`.
        api::enc_mounts_legacy(w, &c.spec.mounts);
        w.bool(c.log_incomplete);
    } else if !c.spec.mounts.is_empty() {
        // `12500f7`+: `log_incomplete`, then the tagged table.
        w.bool(c.log_incomplete);
        api::enc_mounts(w, &c.spec.mounts);
    } else if c.log_incomplete {
        // `722d2ae`: the flag only.
        w.bool(true);
    }
    // R1: nothing after the base fields (`log_incomplete = false`).
}

fn enc_snapshot_header(w: &mut Writer<'_>, h: &SnapshotHeader) {
    w.u8(REC_SNAPSHOT_HEADER);
    w.u8(h.version);
    w.u64(h.head_seq);
    w.u32(h.sandboxes);
    w.u32(h.containers);
}

/// `true` iff a container with `spec` can be journaled and compacted losslessly for
/// its whole life: its `ContainerCreated` event fits one API frame and one journal
/// record, **and** its largest possible snapshot record (exited, with exit info and
/// `log_incomplete`) fits [`MAX_RECORD`]. All other fields are fixed-width, so this
/// bound holds for every state the container can reach.
#[must_use]
pub fn container_fits(spec: &ContainerSpec) -> bool {
    let ev = Event {
        seq: u64::MAX,
        ts_ns: u64::MAX,
        kind: EventKind::ContainerCreated(Box::new(spec.clone())),
    };
    let mut buf = Vec::new();
    if !api::encode_event_frame(&mut buf, api::API_VERSION_V1, &ev) {
        return false;
    }
    if !encode_record_ref(&mut buf, RecordRef::Event(&ev)) {
        return false;
    }
    let worst = ContainerRec {
        spec: spec.clone(),
        state: ContainerState::Exited,
        pid: i32::MAX,
        created_ns: u64::MAX,
        started_ns: u64::MAX,
        exit: Some(ExitInfo {
            code: i32::MAX,
            signal: i32::MAX,
            reason: api::ExitReason::Unknown,
            via: api::ExitVia::Synthesized,
            oom_kills: u64::MAX,
            finished_ns: u64::MAX,
        }),
        log_incomplete: true,
        as_of: u64::MAX,
    };
    encode_record_ref(&mut buf, RecordRef::Container(&worst))
}

/// A decoded journal record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Record {
    /// Event.
    Event(Event),
    /// Sandbox snapshot.
    Sandbox(Box<SandboxRec>),
    /// Container snapshot.
    Container(Box<ContainerRec>),
    /// Snapshot header (first record of a compacted journal).
    SnapshotHeader(SnapshotHeader),
}

#[derive(Clone, Copy)]
enum RecordRef<'a> {
    Event(&'a Event),
    Sandbox(&'a SandboxRec),
    Container(&'a ContainerRec),
    SnapshotHeader(&'a SnapshotHeader),
}

fn encode_record_ref(out: &mut Vec<u8>, rec: RecordRef<'_>) -> bool {
    out.clear();
    let mut w = Writer::new(out);
    match rec {
        RecordRef::Event(ev) => {
            w.u8(REC_EVENT);
            api::enc_event(&mut w, ev);
        }
        RecordRef::Sandbox(s) => enc_sandbox_rec(&mut w, s),
        RecordRef::Container(c) => enc_container_rec(&mut w, c),
        RecordRef::SnapshotHeader(h) => enc_snapshot_header(&mut w, h),
    }
    let exact = !w.overflowed();
    exact && !out.is_empty() && out.len() <= MAX_RECORD
}

/// Encodes a record body. Returns `true` iff the encoding is exact (nothing clamped)
/// and the body fits [`MAX_RECORD`], i.e. [`scan_records`] + [`decode_record`] will
/// return precisely `rec`.
pub fn encode_record(out: &mut Vec<u8>, rec: &Record) -> bool {
    let r = match rec {
        Record::Event(ev) => RecordRef::Event(ev),
        Record::Sandbox(s) => RecordRef::Sandbox(s),
        Record::Container(c) => RecordRef::Container(c),
        Record::SnapshotHeader(h) => RecordRef::SnapshotHeader(h),
    };
    encode_record_ref(out, r)
}

/// Rejects an event that cannot be journaled **and** replayed losslessly.
#[cold]
#[inline(never)]
fn too_large(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, what)
}

#[cold]
#[inline(never)]
fn replay_err(seq: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("replayed event {seq} does not re-encode exactly into one API frame"),
    )
}

#[cold]
#[inline(never)]
fn snapshot_err(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("compaction aborted: {what}"),
    )
}

fn fmt_opt(id: Option<&ContainerId>) -> String {
    id.map(ToString::to_string).unwrap_or_default()
}

/// A snapshot header announced more sandbox/container records than followed it.
fn check_snapshot_complete(snap: Option<(u64, u64)>) -> io::Result<()> {
    match snap {
        Some((announced, seen)) if seen < announced => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("compacted snapshot incomplete: {seen}/{announced} object records"),
        )),
        _ => Ok(()),
    }
}

fn push_ring_frame(
    ring: &mut VecDeque<RingEntry>,
    ring_bytes: &mut usize,
    ring_events: usize,
    ring_max_bytes: usize,
    seq: u64,
    buf: Vec<u8>,
) {
    *ring_bytes += buf.len();
    ring.push_back(RingEntry {
        seq,
        frame: Arc::from(buf),
    });
    while ring.len() > ring_events || (*ring_bytes > ring_max_bytes && ring.len() > 1) {
        if let Some(old) = ring.pop_front() {
            *ring_bytes -= old.frame.len();
        }
    }
}

fn load_record_into(
    rec: Record,
    next_seq: &mut u64,
    state: &mut State,
    ring: &mut VecDeque<RingEntry>,
    ring_bytes: &mut usize,
    ring_events: usize,
    ring_max_bytes: usize,
) {
    match rec {
        Record::Event(ev) => {
            *next_seq = (*next_seq).max(ev.seq.saturating_add(1));
            state.apply(&ev);
            let mut buf = Vec::new();
            if api::encode_event_frame(&mut buf, api::API_VERSION_V1, &ev) {
                push_ring_frame(ring, ring_bytes, ring_events, ring_max_bytes, ev.seq, buf);
            } else {
                // F-293: the state keeps the event; subscribers resync.
                let e = replay_err(ev.seq);
                ring.clear();
                *ring_bytes = 0;
                rustkube_anchor::emit!(
                    "RK rt journal_replay_ring_reset seq={} err=\"{e}\"",
                    ev.seq
                );
            }
        }
        Record::Sandbox(s) => {
            *next_seq = (*next_seq).max(s.as_of.saturating_add(1));
            state.sandboxes.insert(s.spec.pod_uid.clone(), *s);
        }
        Record::Container(mut c) => {
            *next_seq = (*next_seq).max(c.as_of.saturating_add(1));
            if let Some(id) = c.spec.id {
                if c.state == ContainerState::Exited {
                    c.release_launch_only_fields();
                }
                state.containers.insert(id, *c);
            }
        }
        Record::SnapshotHeader(h) => {
            *next_seq = (*next_seq).max(h.head_seq.saturating_add(1));
        }
    }
}

/// F-293: loads what [`decode_record_lenient`] salvaged from a record
/// this rt could not fully read, quarantining the object it names.
fn load_unreadable_into(
    u: Unreadable,
    next_seq: &mut u64,
    state: &mut State,
    ring: &mut VecDeque<RingEntry>,
    ring_bytes: &mut usize,
) {
    let why = u.why.0;
    let (seq, object) = match u.what {
        Partial::Container(mut c) => {
            let seq = c.as_of;
            let id = c.spec.id;
            let pod = c.spec.pod_uid.clone();
            let fresh = u.record_type != REC_EVENT
                || id
                    .as_ref()
                    .and_then(|i| state.containers.get(i))
                    .is_none_or(|old| seq > old.as_of);
            if let (Some(i), true) = (id, fresh) {
                if c.state == ContainerState::Exited {
                    c.release_launch_only_fields();
                }
                state.containers.insert(i, *c);
                state.unreadable_containers.insert(i, why);
            }
            let pod = pod.map(|p| p.to_string()).unwrap_or_default();
            (
                Some(seq),
                format!("container={} pod={pod}", fmt_opt(id.as_ref())),
            )
        }
        Partial::Sandbox(sb) => {
            let seq = sb.as_of;
            let pod = sb.spec.pod_uid.clone();
            let fresh = u.record_type != REC_EVENT
                || state.sandboxes.get(&pod).is_none_or(|old| seq > old.as_of);
            if fresh {
                state.sandboxes.insert(pod.clone(), *sb);
                state.unreadable_sandboxes.insert(pod.clone(), why);
            }
            (Some(seq), format!("pod={pod}"))
        }
        Partial::ContainerEvent { seq, id } => {
            if let Some(c) = state.live_container(&id, seq) {
                c.as_of = seq;
                state.unreadable_containers.insert(id, why);
            }
            (Some(seq), format!("container={id}"))
        }
        Partial::SandboxEvent { seq, pod } => {
            if let Some(sb) = state.sandboxes.get_mut(&pod).filter(|s| seq > s.as_of) {
                sb.as_of = seq;
                state.unreadable_sandboxes.insert(pod.clone(), why);
            }
            (Some(seq), format!("pod={pod}"))
        }
        Partial::Opaque { seq } => (seq, "object=unknown".to_owned()),
    };
    if let Some(seq) = seq {
        *next_seq = (*next_seq).max(seq.saturating_add(1));
    }
    if u.record_type == REC_EVENT {
        ring.clear();
        *ring_bytes = 0;
    }
    rustkube_anchor::emit!(
        "RK rt journal_unreadable_record type={} seq={} {object} why=\"{why}\"",
        u.record_type,
        seq.unwrap_or(0)
    );
}

/// Decodes what follows the base spec fields of a container snapshot record,
/// in every layout a released rt wrote (P1-4 upgrade compatibility):
///
/// * R1: nothing (`log_incomplete = false`, no mounts);
/// * `722d2ae`: the `log_incomplete` byte only;
/// * `12500f7`+ (current): `log_incomplete`, then the tagged mount table;
/// * `127db85`: the **untagged** `u32` mount count + legacy entries
///   ([`api::dec_mounts_legacy`]) **before** `log_incomplete`.
///
/// Each candidate must consume the whole tail exactly; the current layout is
/// tried first. A current tail read as `127db85` would need a mount count of
/// `flag + 256 + ...` entries the record cannot hold, so the two never both
/// match.
///
/// # Errors
/// No layout matches exactly.
pub fn dec_container_snapshot_tail(tail: &[u8]) -> Result<(bool, api::SpecTail), DecodeError> {
    let current = |tail: &[u8]| -> Result<(bool, api::SpecTail), DecodeError> {
        let Some((&flag, table)) = tail.split_first() else {
            return Ok((false, api::SpecTail::default()));
        };
        let flag = Reader::new(&[flag]).bool()?;
        let mut r = Reader::new(table);
        let st = if table.is_empty() {
            api::SpecTail::default()
        } else if table.first() == Some(&api::CONTAINER_EXT_WIRE_V2) {
            api::dec_container_ext_spec(&mut r)?
        } else if table.first() == Some(&api::SPEC_TAIL_WIRE_V2) {
            api::dec_spec_tail_v2(&mut r)?
        } else {
            let mounts = api::dec_mounts(&mut r)?;
            let t = api::dec_container_spec_ext_tags(&mut r)?;
            api::SpecTail {
                mounts,
                cpu_shares: t.cpu_shares,
                seccomp_profile: t.seccomp,
                privileged: t.privileged,
                unmasked_proc_mount: t.unmasked_proc_mount,
                apparmor_profile: t.apparmor_profile,
                devices: t.devices,
                stop_signal: t.stop_signal,
                oom_score_adj: t.oom_score_adj,
                ..api::SpecTail::default()
            }
        };
        r.finish()?;
        Ok((flag, st))
    };
    let legacy = |tail: &[u8]| -> Result<(bool, api::SpecTail), DecodeError> {
        let (&flag, table) = tail.split_last().ok_or(DecodeError("truncated"))?;
        let flag = Reader::new(&[flag]).bool()?;
        let mut r = Reader::new(table);
        let mounts = api::dec_mounts_legacy(&mut r)?;
        r.finish()?;
        Ok((
            flag,
            api::SpecTail {
                mounts,
                ..api::SpecTail::default()
            },
        ))
    };
    match current(tail) {
        Ok(v) => Ok(v),
        Err(e) => legacy(tail).map_err(|_err| e),
    }
}

/// Like [`dec_container_snapshot_tail`], returning `(log_incomplete, mounts,
/// pid_target, cpu_shares)` for callers expecting the unpacked tuple.
///
/// # Errors
/// No layout matches exactly.
pub fn dec_container_snapshot_tail_ext(
    tail: &[u8],
) -> Result<(bool, Vec<api::MountSpec>, Option<ContainerId>, u64), DecodeError> {
    dec_container_snapshot_tail(tail).map(|(f, t)| (f, t.mounts, t.pid_target, t.cpu_shares))
}

/// Decoded extended container snapshot tail fields.
pub type ContainerSnapshotTailExt = (
    bool,
    Vec<api::MountSpec>,
    Option<ContainerId>,
    u64,
    api::SeccompProfile,
);

/// Like [`dec_container_snapshot_tail_ext`], also returning any trailing
/// [`api::SeccompProfile`].
///
/// # Errors
/// No layout matches exactly.
pub fn dec_container_snapshot_tail_ext_full(
    tail: &[u8],
) -> Result<ContainerSnapshotTailExt, DecodeError> {
    dec_container_snapshot_tail(tail)
        .map(|(f, t)| (f, t.mounts, t.pid_target, t.cpu_shares, t.seccomp_profile))
}

/// Decodes a record body.
///
/// # Errors
/// Malformed body.
pub fn decode_record(body: &[u8]) -> Result<Record, DecodeError> {
    let mut r = Reader::new(body);
    let rec = match r.u8()? {
        REC_EVENT => Record::Event(api::dec_event(&mut r)?),
        REC_SANDBOX => {
            let as_of = r.u64()?;
            let created_ns = r.u64()?;
            let stopped = r.bool()?;
            let ev = api::dec_event(&mut r)?;
            let EventKind::SandboxCreated(spec) = ev.kind else {
                return Err(DecodeError("sandbox record"));
            };
            Record::Sandbox(Box::new(SandboxRec {
                spec: *spec,
                stopped,
                created_ns,
                as_of,
            }))
        }
        REC_CONTAINER => {
            let as_of = r.u64()?;
            let created_ns = r.u64()?;
            let started_ns = r.u64()?;
            let state = match r.u8()? {
                1 => ContainerState::Created,
                2 => ContainerState::Running,
                3 => ContainerState::Exited,
                _ => return Err(DecodeError("container state")),
            };
            let pid = r.i32()?;
            let exit = r.opt(api::dec_exit)?;
            let mut spec = api::dec_container_spec_base(&mut r)?;
            if spec.id.is_none() || spec.pod_uid.is_none() {
                return Err(DecodeError("container record ids"));
            }
            let (log_incomplete, tail) = dec_container_snapshot_tail(r.take_rest())?;
            spec.mounts = tail.mounts;
            spec.stdin = tail.stdin;
            spec.stdin_once = tail.stdin_once;
            spec.tty = tail.tty;
            spec.pid_target = tail.pid_target;
            spec.cpu_shares = tail.cpu_shares;
            spec.seccomp_profile = tail.seccomp_profile;
            spec.privileged = tail.privileged;
            spec.unmasked_proc_mount = tail.unmasked_proc_mount;
            spec.apparmor_profile = tail.apparmor_profile;
            spec.devices = tail.devices;
            spec.stop_signal = tail.stop_signal;
            spec.oom_score_adj = tail.oom_score_adj;
            Record::Container(Box::new(ContainerRec {
                spec,
                state,
                pid,
                created_ns,
                started_ns,
                exit,
                log_incomplete,
                as_of,
            }))
        }
        REC_SNAPSHOT_HEADER => {
            let version = r.u8()?;
            if version != SNAPSHOT_VERSION {
                return Err(DecodeError("snapshot header version"));
            }
            Record::SnapshotHeader(SnapshotHeader {
                version,
                head_seq: r.u64()?,
                sandboxes: r.u32()?,
                containers: r.u32()?,
            })
        }
        _ => return Err(DecodeError("record type")),
    };
    r.finish()?;
    Ok(rec)
}

/// What [`salvage`] could still learn from a CRC-valid record that
/// [`decode_record`] refused (F-293).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Partial {
    /// A container snapshot record or `ContainerCreated` event: the spec
    /// holds only what decoded (at least the id and pod); quarantined.
    Container(Box<ContainerRec>),
    /// A sandbox snapshot record or `SandboxCreated` event: quarantined.
    Sandbox(Box<SandboxRec>),
    /// An id-first container event whose rest did not decode: that
    /// container's state is unknown, so it is quarantined.
    ContainerEvent {
        /// Event seq.
        seq: u64,
        /// The container.
        id: ContainerId,
    },
    /// A pod-first sandbox event whose rest did not decode: quarantined.
    SandboxEvent {
        /// Event seq.
        seq: u64,
        /// The pod.
        pod: PodUid,
    },
    /// Nothing identifies an object (an unknown GLOBAL event kind `128..`,
    /// an unknown record type, or a header of another snapshot version):
    /// skipped, its seq (if known) still consumed.
    Opaque {
        /// The seq it carries, if that decoded.
        seq: Option<u64>,
    },
}

/// A CRC-valid journal record this rt could not fully read (F-293): never
/// an open failure. Every journal record keeps its leading fields (record
/// type; an event's `seq`, `ts`, kind and object id; a snapshot record's
/// counters, state and spec base fields) in the layout every rt reads, and
/// new data only as trailing extensions, so a rollback can always salvage
/// the object's identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Unreadable {
    /// The record type byte.
    pub record_type: u8,
    /// What could be salvaged.
    pub what: Partial,
    /// Why the record did not fully decode.
    pub why: DecodeError,
}

/// [`decode_record`], or what could be salvaged from a record it refused.
///
/// # Errors
/// The record did not fully decode: see [`Unreadable`].
pub fn decode_record_lenient(body: &[u8]) -> Result<Record, Unreadable> {
    decode_record(body).map_err(|why| Unreadable {
        record_type: body.first().copied().unwrap_or(0),
        what: salvage(body),
        why,
    })
}

fn salvage(body: &[u8]) -> Partial {
    let mut r = Reader::new(body);
    match r.u8() {
        Ok(REC_EVENT) => salvage_event(&mut r),
        Ok(REC_SANDBOX) => salvage_sandbox_rec(&mut r),
        Ok(REC_CONTAINER) => salvage_container_rec(&mut r),
        Ok(REC_SNAPSHOT_HEADER) => {
            let seq = r.u8().and_then(|_| r.u64()).ok();
            Partial::Opaque { seq }
        }
        _ => Partial::Opaque { seq: None },
    }
}

fn salvage_event(r: &mut Reader<'_>) -> Partial {
    let Ok(seq) = r.u64() else {
        return Partial::Opaque { seq: None };
    };
    let opaque = Partial::Opaque { seq: Some(seq) };
    let (Ok(ts_ns), Ok(kind)) = (r.u64(), r.u8()) else {
        return opaque;
    };
    match kind {
        api::EV_SANDBOX_CREATED => api::salvage_sandbox_spec(r).map_or(opaque, |spec| {
            Partial::Sandbox(Box::new(SandboxRec {
                spec,
                stopped: false,
                created_ns: ts_ns,
                as_of: seq,
            }))
        }),
        api::EV_SANDBOX_STOPPED | api::EV_SANDBOX_REMOVED => {
            api::salvage_pod_uid(r).map_or(opaque, |pod| Partial::SandboxEvent { seq, pod })
        }
        api::EV_CONTAINER_CREATED => {
            api::salvage_container_spec(r.take_rest()).map_or(opaque, |spec| {
                Partial::Container(Box::new(ContainerRec {
                    spec,
                    state: ContainerState::Created,
                    pid: 0,
                    created_ns: ts_ns,
                    started_ns: 0,
                    exit: None,
                    log_incomplete: false,
                    as_of: seq,
                }))
            })
        }
        // A newer rt's container- or sandbox-scoped kind (the F-293 forward
        // contract on `api::EV_SANDBOX_CREATED`) quarantines its object.
        k if matches!(
            k,
            api::EV_CONTAINER_STARTED
                | api::EV_CONTAINER_EXITED
                | api::EV_CONTAINER_REMOVED
                | api::EV_CONTAINER_LOG_INCOMPLETE
        ) || api::EV_CONTAINER_SCOPED.contains(&k) =>
        {
            api::salvage_container_id(r).map_or(opaque, |id| Partial::ContainerEvent { seq, id })
        }
        k if api::EV_SANDBOX_SCOPED.contains(&k) => {
            api::salvage_pod_uid(r).map_or(opaque, |pod| Partial::SandboxEvent { seq, pod })
        }
        _ => opaque,
    }
}

fn salvage_sandbox_rec(r: &mut Reader<'_>) -> Partial {
    let Ok(as_of) = r.u64() else {
        return Partial::Opaque { seq: None };
    };
    let opaque = Partial::Opaque { seq: Some(as_of) };
    // The spec rides in an embedded `SandboxCreated` event (seq/ts zero).
    let (Ok(created_ns), Ok(stopped), Ok(_), Ok(_), Ok(api::EV_SANDBOX_CREATED)) =
        (r.u64(), r.bool(), r.u64(), r.u64(), r.u8())
    else {
        return opaque;
    };
    api::salvage_sandbox_spec(r).map_or(opaque, |spec| {
        Partial::Sandbox(Box::new(SandboxRec {
            spec,
            stopped,
            created_ns,
            as_of,
        }))
    })
}

fn salvage_container_rec(r: &mut Reader<'_>) -> Partial {
    let Ok(as_of) = r.u64() else {
        return Partial::Opaque { seq: None };
    };
    let opaque = Partial::Opaque { seq: Some(as_of) };
    let (Ok(created_ns), Ok(started_ns), Ok(state), Ok(pid)) = (r.u64(), r.u64(), r.u8(), r.i32())
    else {
        return opaque;
    };
    let state = match state {
        1 => ContainerState::Created,
        3 => ContainerState::Exited,
        // `Running`, or a state a newer rt added: treat it as possibly
        // running, so recovery kills whatever is left of it.
        _ => ContainerState::Running,
    };
    let Ok(exit) = r.opt(api::dec_exit) else {
        return opaque;
    };
    api::salvage_container_spec(r.take_rest()).map_or(opaque, |spec| {
        Partial::Container(Box::new(ContainerRec {
            spec,
            state,
            pid,
            created_ns,
            started_ns,
            exit,
            log_incomplete: false,
            as_of,
        }))
    })
}

impl Journal {
    /// Opens (creating) `<dir>/events.journal`, repairs a torn tail, rebuilds the state
    /// and the replay ring.
    ///
    /// F-293: a CRC-valid record this rt cannot fully read (written by a
    /// newer rt before a rollback, or otherwise undecodable) never fails the
    /// open: [`decode_record_lenient`] salvages the object it names, which
    /// is quarantined ([`State::unreadable_containers`] /
    /// [`State::unreadable_sandboxes`]) or, if nothing identifies one,
    /// skipped; either way it is reported (`RK rt journal_unreadable_record`)
    /// and counted in [`LoadReport::unreadable`], and the replay ring is
    /// reset past it (subscribers resync from a full list).
    ///
    /// # Errors
    /// I/O failure, or a compacted snapshot that announced more object
    /// records than follow it (a lost record, not an unreadable one).
    pub fn open(dir: &Path, limits: JournalLimits) -> io::Result<(Self, LoadReport)> {
        Self::open_with(dir, limits, &mut || {})
    }

    /// [`Self::open`] with a hook run right after the directory was pinned
    /// (tests use it to replace the directory at its path). The journal file
    /// is opened — and repaired — through the pinned `dir_fd` only.
    fn open_with(
        dir: &Path,
        limits: JournalLimits,
        after_pin: &mut dyn FnMut(),
    ) -> io::Result<(Self, LoadReport)> {
        let dir_fd = prepare_private_dir(dir)?;
        after_pin();
        Self::open_at(dir_fd, limits)
    }

    /// [`Self::open`] on an ALREADY pinned, validated journal directory
    /// (see [`prepare_private_dir`] / [`prepare_private_dir_at`]): the
    /// journal is opened, its torn tail repaired and later compactions done
    /// strictly relative to `dir_fd` — no pathname is ever walked.
    ///
    /// # Errors
    /// As [`Self::open`].
    pub fn open_at(dir_fd: OwnedFd, limits: JournalLimits) -> io::Result<(Self, LoadReport)> {
        let file = open_journal_file(&dir_fd, JOURNAL_FILE)?;
        let total = file.metadata()?.len();
        let ring_events = limits.ring_events.max(1);
        let ring_max_bytes = limits.ring_bytes.max(4096);
        let mut ring = VecDeque::new();
        let mut ring_bytes = 0usize;
        let mut next_seq = 1u64;
        let mut state = State::default();
        let mut report = LoadReport::default();
        // (announced, seen) snapshot records of the current snapshot header.
        let mut snap: Option<(u64, u64)> = None;
        let mut valid = 0u64;
        let mut hdr = [0u8; 8];
        let mut body = Vec::new();
        let mut reader = BufReader::with_capacity(128 * 1024, file);
        while let ReadExact::Full = read_exact_or_eof(&mut reader, &mut hdr)? {
            let (len_b, crc_b) = hdr.split_at(4);
            let len = u32::from_le_bytes(len_b.try_into().unwrap_or([0xFF; 4]));
            let crc = u32::from_le_bytes(crc_b.try_into().unwrap_or([0; 4]));
            let Ok(len) = usize::try_from(len) else {
                break;
            };
            if len == 0 || len > MAX_RECORD {
                break;
            }
            body.resize(len, 0);
            match read_exact_or_eof(&mut reader, &mut body)? {
                ReadExact::Full => {}
                ReadExact::Eof | ReadExact::Short => break,
            }
            if crc32(&body) != crc {
                break;
            }
            report.records += 1;
            let rec = match decode_record_lenient(&body) {
                Ok(rec) => rec,
                Err(u) => {
                    report.unreadable += 1;
                    match u.record_type {
                        REC_SANDBOX | REC_CONTAINER => {
                            if let Some((_, seen)) = snap.as_mut() {
                                *seen += 1;
                            }
                        }
                        // Its object counts cannot be trusted: stop checking them.
                        REC_SNAPSHOT_HEADER => {
                            check_snapshot_complete(snap)?;
                            snap = None;
                        }
                        _ => {}
                    }
                    load_unreadable_into(u, &mut next_seq, &mut state, &mut ring, &mut ring_bytes);
                    valid = valid.saturating_add(8 + u64::try_from(len).unwrap_or(0));
                    continue;
                }
            };
            match &rec {
                Record::Event(_) => report.events += 1,
                Record::SnapshotHeader(h) => {
                    check_snapshot_complete(snap)?;
                    snap = Some((u64::from(h.sandboxes) + u64::from(h.containers), 0));
                }
                Record::Sandbox(_) | Record::Container(_) => {
                    if let Some((_, seen)) = snap.as_mut() {
                        *seen += 1;
                    }
                }
            }
            load_record_into(
                rec,
                &mut next_seq,
                &mut state,
                &mut ring,
                &mut ring_bytes,
                ring_events,
                ring_max_bytes,
            );
            valid = valid.saturating_add(8 + u64::try_from(len).unwrap_or(0));
        }
        check_snapshot_complete(snap)?;
        let file = reader.into_inner();
        if valid < total {
            file.set_len(valid)?;
            report.truncated_bytes = total - valid;
        }
        let j = Self {
            dir_fd,
            file,
            size: valid,
            max_bytes: limits.max_bytes.max(64 * 1024),
            ring,
            ring_bytes,
            ring_events,
            ring_max_bytes,
            next_seq,
            state,
            write_errors: 0,
            compactions: 0,
            poisoned: false,
            scratch: Vec::with_capacity(4096),
        };
        Ok((j, report))
    }

    fn push_frame(&mut self, seq: u64, buf: Vec<u8>) {
        push_ring_frame(
            &mut self.ring,
            &mut self.ring_bytes,
            self.ring_events,
            self.ring_max_bytes,
            seq,
            buf,
        );
    }

    /// Appends one event atomically: validates and writes the record for the next
    /// `seq` first; only after the bytes are in the file does it advance `seq`, apply
    /// the event to the state and publish it to the replay ring. Compacts when over
    /// budget. Returns the event.
    ///
    /// # Errors
    /// * `InvalidInput` — the event does not encode exactly within [`MAX_RECORD`] /
    ///   [`api::MAX_FRAME`] (nothing was written).
    /// * the `write(2)` error (e.g. `ENOSPC`) — the partial record was truncated away
    ///   and **nothing** changed (`seq`, state and ring are as before the call).
    pub fn append(&mut self, kind: EventKind, ts_ns: u64) -> io::Result<Event> {
        let ev = Event {
            seq: self.next_seq,
            ts_ns,
            kind,
        };
        let mut frame = Vec::new();
        if !api::encode_event_frame(&mut frame, api::API_VERSION_V1, &ev) {
            return Err(too_large("event does not fit one API frame"));
        }
        let payload = frame.get(api::HEADER_LEN..).unwrap_or_default();
        let body_len = 1 + payload.len();
        if body_len > MAX_RECORD {
            return Err(too_large("event does not fit one journal record"));
        }
        if self.poisoned {
            // F-293: retry the truncation first. Compaction (the fallback)
            // is refused while a quarantine is pending, so it alone would
            // fail every append until a restart.
            if self.file.set_len(self.size).is_ok() {
                self.poisoned = false;
            } else {
                self.compact()?;
            }
        }
        let mut rec = std::mem::take(&mut self.scratch);
        rec.clear();
        rec.reserve(8 + body_len);
        rec.extend_from_slice(&[0u8; 8]);
        rec.push(REC_EVENT);
        rec.extend_from_slice(payload);
        let crc = crc32(rec.get(8..).unwrap_or_default());
        if let Some(hdr) = rec.get_mut(..8) {
            let (len_dst, crc_dst) = hdr.split_at_mut(4);
            len_dst.copy_from_slice(&u32::try_from(body_len).unwrap_or(0).to_le_bytes());
            crc_dst.copy_from_slice(&crc.to_le_bytes());
        }
        let write_res = self.write_record(&rec);
        rec.clear();
        if rec.capacity() > 64 * 1024 {
            rec = Vec::new();
        }
        self.scratch = rec;
        write_res?;
        self.next_seq += 1;
        self.state.apply(&ev);
        self.push_frame(ev.seq, frame);
        if self.size > self.max_bytes {
            if let Err(e) = self.compact() {
                rustkube_anchor::emit!("RK rt journal_compaction_failed err={e}");
            }
        }
        Ok(ev)
    }

    /// `write_all` of one framed record; on failure truncates back to the last good
    /// size (or poisons the journal if that fails too).
    fn write_record(&mut self, rec: &[u8]) -> io::Result<()> {
        match self.file.write_all(rec) {
            Ok(()) => {
                self.size += u64::try_from(rec.len()).unwrap_or(0);
                Ok(())
            }
            Err(e) => {
                self.write_errors += 1;
                if self.file.set_len(self.size).is_err() {
                    self.poisoned = true;
                }
                Err(e)
            }
        }
    }

    /// Rewrites the journal as `header + one snapshot record per object + replay ring`
    /// via tmp + `fsync` + `rename` + directory `fsync`.
    ///
    /// # Errors
    /// * `InvalidData` — an object or ring event does not encode exactly within
    ///   [`MAX_RECORD`] (or a ring frame does not decode): nothing is replaced.
    /// * I/O failure — a failure before `renameat` leaves the old journal and live
    ///   descriptor/size intact. Once `renameat` succeeds, the journal immediately
    ///   adopts the renamed descriptor and size (and clears any poisoned state) so
    ///   later appends target the visible file rather than the unlinked old inode;
    ///   if the subsequent directory `fsync` fails, that error is returned and
    ///   [`Self::compactions`] is not incremented.
    pub fn compact(&mut self) -> io::Result<()> {
        self.compact_with_dir_sync(|dir| rustix::fs::fsync(dir).map_err(io::Error::from))
    }

    fn compact_with_dir_sync(
        &mut self,
        dir_sync: impl FnOnce(std::os::fd::BorrowedFd<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        use std::os::fd::AsFd as _;
        if let Some(why) = self.state.quarantine_pending() {
            return Err(snapshot_err(&why));
        }
        let count = |n: usize| u32::try_from(n).map_err(|_err| snapshot_err("too many objects"));
        let header = SnapshotHeader {
            version: SNAPSHOT_VERSION,
            head_seq: self.head_seq(),
            sandboxes: count(self.state.sandboxes.len())?,
            containers: count(self.state.containers.len())?,
        };
        const TMP: &str = "events.journal.tmp";
        let _ignored = rustix::fs::unlinkat(&self.dir_fd, TMP, rustix::fs::AtFlags::empty());
        // Opened `O_APPEND` now: this exact fd becomes the live journal after
        // `renameat` — all relative to the pinned directory fd.
        let fd = rustix::fs::openat(
            &self.dir_fd,
            TMP,
            rustix::fs::OFlags::RDWR
                | rustix::fs::OFlags::CREATE
                | rustix::fs::OFlags::EXCL
                | rustix::fs::OFlags::APPEND
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::from_raw_mode(0o600),
        )?;
        let f = File::from(fd);
        let res = (|| -> io::Result<(File, u64)> {
            let mut w = BufWriter::with_capacity(64 * 1024, f);
            let written = self.write_snapshot_to(&mut w, &header)?;
            let f = w.into_inner().map_err(io::IntoInnerError::into_error)?;
            f.sync_all()?;
            rustix::fs::renameat(&self.dir_fd, TMP, &self.dir_fd, JOURNAL_FILE)
                .map_err(io::Error::from)?;
            Ok((f, written))
        })();
        let (f, written) = match res {
            Ok(v) => v,
            Err(e) => {
                let _ignored =
                    rustix::fs::unlinkat(&self.dir_fd, TMP, rustix::fs::AtFlags::empty());
                return Err(e);
            }
        };
        // `renameat` already replaced `JOURNAL_FILE` with `f`'s inode, so adopt
        // it before syncing the directory: if `dir_sync` fails, later appends
        // (and any rollback `set_len`) must target the visible journal rather
        // than the now-unlinked old file. `compactions` still counts only
        // compactions whose directory sync completed.
        self.file = f; // already open on the renamed inode: no reopen can fail
        self.size = written;
        self.poisoned = false;
        dir_sync(self.dir_fd.as_fd())?;
        self.compactions += 1;
        Ok(())
    }

    /// Streams the compacted journal image directly to `w` without cloning
    /// state records or decoding/re-encoding replay-ring frames. Every record
    /// is validated: an inexact or oversized one is an error.
    fn write_snapshot_to(&self, w: &mut impl Write, header: &SnapshotHeader) -> io::Result<u64> {
        if let Some(why) = self.state.quarantine_pending() {
            return Err(snapshot_err(&why));
        }
        let mut body = Vec::new();
        let mut written = 0u64;
        let mut write_rec = |r: RecordRef<'_>, what: &dyn std::fmt::Display| -> io::Result<()> {
            if !encode_record_ref(&mut body, r) {
                return Err(snapshot_err(&format!(
                    "{what} does not fit one journal record"
                )));
            }
            written = written.saturating_add(write_framed_record(w, &body)?);
            Ok(())
        };
        write_rec(RecordRef::SnapshotHeader(header), &"snapshot header")?;
        for (pod, s) in &self.state.sandboxes {
            write_rec(RecordRef::Sandbox(s), &format_args!("sandbox {pod}"))?;
        }
        for (id, c) in &self.state.containers {
            write_rec(RecordRef::Container(c), &format_args!("container {id}"))?;
        }
        for e in &self.ring {
            let Some(payload) = ring_event_payload(&e.frame) else {
                return Err(snapshot_err(&format!(
                    "ring event {} does not decode",
                    e.seq
                )));
            };
            let body_len = 1 + payload.len();
            if body_len > MAX_RECORD {
                return Err(snapshot_err(&format!(
                    "ring event {} does not fit one journal record",
                    e.seq
                )));
            }
            body.clear();
            body.reserve(body_len);
            body.push(REC_EVENT);
            body.extend_from_slice(payload);
            written = written.saturating_add(write_framed_record(w, &body)?);
        }
        w.flush()?;
        Ok(written)
    }

    /// The pinned journal directory (R4 P1-1: the isolation ledger lives
    /// next to the journal, reached through this fd only).
    #[must_use]
    pub fn dir_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.dir_fd)
    }

    /// Rebuilt durable state.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Last assigned seq (0 if none).
    #[must_use]
    pub fn head_seq(&self) -> u64 {
        self.next_seq - 1
    }

    /// Oldest seq still replayable (`head + 1` when the ring is empty).
    #[must_use]
    pub fn oldest_seq(&self) -> u64 {
        self.ring.front().map_or(self.next_seq, |e| e.seq)
    }

    /// `true` if every event with `seq > from_seq` is still in the replay ring.
    #[must_use]
    pub fn can_replay_from(&self, from_seq: u64) -> bool {
        from_seq >= self.head_seq() || from_seq.saturating_add(1) >= self.oldest_seq()
    }

    /// The ring entry with exactly `seq`, if retained.
    #[must_use]
    pub fn entry(&self, seq: u64) -> Option<&RingEntry> {
        let first = self.ring.front()?.seq;
        let idx = usize::try_from(seq.checked_sub(first)?).ok()?;
        self.ring.get(idx).filter(|e| e.seq == seq)
    }

    /// Failed appends (each one left the journal unchanged).
    #[must_use]
    pub fn write_errors(&self) -> u64 {
        self.write_errors
    }

    /// Completed compactions.
    #[must_use]
    pub fn compactions(&self) -> u64 {
        self.compactions
    }

    /// Current file size.
    #[must_use]
    pub fn file_size(&self) -> u64 {
        self.size
    }

    /// Swaps the backing file (fault injection: `/dev/full` ⇒ `ENOSPC`).
    /// F-293 tests: the rebuilt state, mutable (to quarantine an object).
    #[cfg(test)]
    pub(crate) fn state_mut_for_test(&mut self) -> &mut State {
        &mut self.state
    }

    #[cfg(test)]
    pub(crate) fn replace_file_for_test(&mut self, f: File) -> File {
        std::mem::replace(&mut self.file, f)
    }
}

#[cfg(test)]
#[path = "journal_f293_tests.rs"]
mod f293_tests;

#[cfg(test)]
#[path = "journal_compact_tests.rs"]
mod compact_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::strategies;
    use crate::api::{ExitReason, ExitVia, Frame};
    use proptest::prelude::*;
    use std::path::PathBuf;

    /// F-300: two resolved device mappings (as rt journals them).
    fn test_devices() -> Vec<api::DeviceSpec> {
        vec![
            api::DeviceSpec {
                container_path: "/dev/fake0".into(),
                access: api::DEVICE_ACCESS_READ | api::DEVICE_ACCESS_WRITE,
                kind: api::DeviceKind::Char,
                major: 10,
                minor: 200,
            },
            api::DeviceSpec {
                container_path: "/dev/fakeblk".into(),
                access: api::DEVICE_ACCESS_READ,
                kind: api::DeviceKind::Block,
                major: 7,
                minor: 0,
            },
        ]
    }

    pub(super) fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "rk-journal-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        drop(std::fs::remove_dir_all(&d));
        d
    }

    fn pod(s: &str) -> PodUid {
        PodUid::new(s).unwrap()
    }

    #[test]
    fn pre_mount_event_and_snapshot_records_decode() {
        use crate::api::pre_mount_fixtures as fx;
        let rec = decode_record(&fx::unhex(fx::EVENT_CREATED)).unwrap();
        let Record::Event(ev) = rec else {
            panic!("not an event");
        };
        assert_eq!(ev.seq, 7);
        assert_eq!(ev.kind, EventKind::ContainerCreated(Box::new(fx::spec())));

        let rec = decode_record(&fx::unhex(fx::SNAPSHOT_CONTAINER)).unwrap();
        let Record::Container(c) = rec else {
            panic!("not a container snapshot");
        };
        assert_eq!(c.spec, fx::spec());
        assert!(c.log_incomplete);
        assert_eq!(c.state, ContainerState::Exited);
        assert_eq!(c.pid, 4242);
        assert_eq!(c.as_of, 9);
        assert_eq!(c.exit.map(|e| e.signal), Some(15));

        // R1 snapshot (no `log_incomplete`, no mounts): the same record minus
        // its final byte.
        let mut r1 = fx::unhex(fx::SNAPSHOT_CONTAINER);
        r1.pop();
        let Record::Container(c) = decode_record(&r1).unwrap() else {
            panic!("not a container snapshot");
        };
        assert!(!c.log_incomplete);
        assert!(c.spec.mounts.is_empty());

        // A current record with mounts round-trips through the new layout.
        let mut cur = *c;
        cur.log_incomplete = true;
        cur.spec.mounts = vec![crate::api::MountSpec {
            source_root: "/v/pods/p/volumes/x".into(),
            sub_path: "a/b".into(),
            container_path: "/mnt".into(),
            read_only: true,
            subpath_symlinks_beneath: false,
            root_identity: Some((1, 2)),
            host_path: false,
            propagation: Default::default(),
            devices: false,
            source_fd: false,
            non_recursive_read_only: false,
        }];
        let mut buf = Vec::new();
        assert!(encode_record(
            &mut buf,
            &Record::Container(Box::new(cur.clone()))
        ));
        assert_eq!(
            decode_record(&buf).unwrap(),
            Record::Container(Box::new(cur))
        );
    }

    /// P1-4: exact `127db85` event and snapshot records (untagged `u32` mount
    /// count — also for zero mounts — and, in snapshots, *before*
    /// `log_incomplete`) decode with the container inventory intact.
    #[test]
    fn v127_event_and_snapshot_records_decode() {
        use crate::api::pre_mount_fixtures as fx;
        for (ev_hex, snap_hex, mounts) in [
            (fx::V127_EVENT_EMPTY, fx::V127_SNAPSHOT_EMPTY, Vec::new()),
            (
                fx::V127_EVENT_ONE,
                fx::V127_SNAPSHOT_ONE,
                vec![fx::v127_mount()],
            ),
        ] {
            let mut want = fx::spec();
            want.mounts = mounts;
            let Record::Event(ev) = decode_record(&fx::unhex(ev_hex)).unwrap() else {
                panic!("not an event");
            };
            assert_eq!(ev.seq, 7);
            assert_eq!(ev.kind, EventKind::ContainerCreated(Box::new(want.clone())));
            let Record::Container(c) = decode_record(&fx::unhex(snap_hex)).unwrap() else {
                panic!("not a container snapshot");
            };
            assert_eq!(c.spec, want);
            assert!(c.log_incomplete, "flag after the legacy table");
            assert_eq!(c.state, ContainerState::Exited);
            assert_eq!(
                (c.pid, c.as_of, c.created_ns, c.started_ns),
                (4242, 9, 11, 22)
            );
            assert_eq!(c.exit.map(|e| (e.code, e.signal)), Some((143, 15)));
            assert!(
                c.spec
                    .mounts
                    .iter()
                    .all(crate::api::MountSpec::is_legacy_unpinned)
            );
            // Re-encoded in the current layout, the record round-trips.
            let mut buf = Vec::new();
            assert!(encode_record(&mut buf, &Record::Container(c.clone())));
            assert_eq!(decode_record(&buf).unwrap(), Record::Container(c));
        }
        // `log_incomplete = false` in the legacy position.
        let mut off = fx::unhex(fx::V127_SNAPSHOT_EMPTY);
        *off.last_mut().unwrap() = 0;
        let Record::Container(c) = decode_record(&off).unwrap() else {
            panic!("not a container snapshot");
        };
        assert!(!c.log_incomplete);
        // A non-canonical flag or a torn legacy table is refused.
        *off.last_mut().unwrap() = 2;
        assert!(decode_record(&off).is_err());
        let one = fx::unhex(fx::V127_SNAPSHOT_ONE);
        assert!(decode_record(&one[..one.len() - 3]).is_err());
    }

    /// Hand-built `127db85` event record body (`REC_EVENT`, seq, ts,
    /// `ContainerCreated`, base fields, **untagged** count + legacy entries),
    /// independent of the encoders under test; proven exact against the
    /// generated fixtures in [`v127_max_size_records_replay_and_compact`].
    fn v127_event_body(seq: u64, ts: u64, spec: &ContainerSpec) -> Vec<u8> {
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out);
        w.u8(REC_EVENT);
        w.u64(seq);
        w.u64(ts);
        w.u8(4);
        api::enc_container_spec_base(&mut w, spec);
        w.u32(u32::try_from(spec.mounts.len()).unwrap());
        for m in &spec.mounts {
            w.str(&m.source_root);
            w.str(&m.container_path);
            w.bool(m.read_only);
        }
        out
    }

    /// Hand-built `127db85` container snapshot body (legacy table **before**
    /// `log_incomplete`).
    fn v127_snapshot_body(c: &ContainerRec) -> Vec<u8> {
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out);
        w.u8(REC_CONTAINER);
        w.u64(c.as_of);
        w.u64(c.created_ns);
        w.u64(c.started_ns);
        w.u8(c.state as u8);
        w.i32(c.pid);
        w.opt(c.exit.as_ref(), api::enc_exit);
        api::enc_container_spec_base(&mut w, &c.spec);
        w.u32(u32::try_from(c.spec.mounts.len()).unwrap());
        for m in &c.spec.mounts {
            w.str(&m.source_root);
            w.str(&m.container_path);
            w.bool(m.read_only);
        }
        w.bool(c.log_incomplete);
        out
    }

    /// Pads `s` by exactly `pad` encoded bytes, spread over eight `PADn=`
    /// env entries (each string is capped at `codec::MAX_STR`).
    fn pad_env(s: &mut ContainerSpec, pad: usize) {
        const K: usize = 8;
        for i in 0..K {
            let n = pad / K + usize::from(i < pad % K);
            s.env.push(format!("PAD{i}={}", "x".repeat(n)));
        }
    }

    /// Writes a compacted journal: snapshot header (1 sandbox, 1 container),
    /// sandbox `p1`, then the given raw record bodies.
    fn write_v127_compacted(dir: &Path, bodies: &[Vec<u8>]) {
        drop(Journal::open(dir, JournalLimits::default()).unwrap());
        let sandbox = SandboxRec {
            spec: crate::api::SandboxSpec {
                pod_uid: pod("p1"),
                name: "p1".into(),
                namespace: "ns".into(),
                hostname: "h".into(),
                share_pid: false,
                host_network: false,
                host_pid: false,
                host_ipc: false,
                user_ns: None,
            },
            stopped: false,
            created_ns: 5,
            as_of: 8,
        };
        let mut all = Vec::new();
        for r in [
            Record::SnapshotHeader(SnapshotHeader {
                version: SNAPSHOT_VERSION,
                head_seq: 9,
                sandboxes: 1,
                containers: 1,
            }),
            Record::Sandbox(Box::new(sandbox)),
        ] {
            let mut body = Vec::new();
            assert!(encode_record(&mut body, &r));
            all.push(body);
        }
        all.extend(bodies.iter().cloned());
        let (mut file, mut rec) = (Vec::new(), Vec::new());
        for b in &all {
            frame_record(&mut rec, b);
            file.extend_from_slice(&rec);
        }
        std::fs::write(dir.join(JOURNAL_FILE), &file).unwrap();
    }

    /// `n` path-only `127db85` grants.
    fn v127_mounts(n: usize) -> Vec<crate::api::MountSpec> {
        (0..n)
            .map(|i| crate::api::MountSpec {
                source_root: format!(
                    "/var/lib/rk/kubelet/pods/p/volumes/kubernetes.io~configmap/v{i}"
                ),
                container_path: format!("/etc/v{i}"),
                read_only: i % 2 == 0,
                ..crate::api::MountSpec::default()
            })
            .collect()
    }

    /// P1-5: the hand builders reproduce the generated `127db85` fixtures,
    /// and the current encoders re-emit those exact bytes (zero-mount legacy
    /// records never grow).
    #[test]
    fn v127_records_reencode_byte_identically() {
        use crate::api::pre_mount_fixtures as fx;
        // The hand builders reproduce the generated `127db85` fixtures.
        let Record::Event(ev) = decode_record(&fx::unhex(fx::V127_EVENT_ONE)).unwrap() else {
            panic!("not an event");
        };
        let EventKind::ContainerCreated(spec) = &ev.kind else {
            panic!("not ContainerCreated");
        };
        assert_eq!(
            v127_event_body(ev.seq, ev.ts_ns, spec),
            fx::unhex(fx::V127_EVENT_ONE)
        );
        let Record::Container(snap) = decode_record(&fx::unhex(fx::V127_SNAPSHOT_ONE)).unwrap()
        else {
            panic!("not a snapshot");
        };
        assert_eq!(v127_snapshot_body(&snap), fx::unhex(fx::V127_SNAPSHOT_ONE));
        // ... and the current encoders re-emit those exact bytes (P1-5).
        for (hex, rec) in [
            (fx::V127_EVENT_ONE, Record::Event(ev.clone())),
            (fx::V127_SNAPSHOT_ONE, Record::Container(snap)),
        ] {
            let mut buf = Vec::new();
            assert!(encode_record(&mut buf, &rec));
            assert_eq!(buf, fx::unhex(hex));
        }
        // Zero-mount legacy records never grow either.
        for hex in [fx::V127_EVENT_EMPTY, fx::V127_SNAPSHOT_EMPTY] {
            let rec = decode_record(&fx::unhex(hex)).unwrap();
            let mut buf = Vec::new();
            assert!(encode_record(&mut buf, &rec));
            assert!(buf.len() <= fx::unhex(hex).len());
            assert_eq!(decode_record(&buf).unwrap(), rec);
        }
    }

    /// P1-5: maximum-size `127db85` records — a container whose snapshot is
    /// exactly [`MAX_RECORD`] (the bound `127db85`'s own `container_fits`
    /// enforced) with 40 path-only mounts (a tagged re-encode would add
    /// `1 + 6 * 40` bytes and overflow), plus the `ContainerCreated` ring
    /// event of an equally large container — replay into the ring, compact
    /// and re-open; both are re-encoded **byte-identically**.
    #[test]
    fn v127_max_size_records_replay_and_compact() {
        use crate::api::pre_mount_fixtures as fx;
        const N: usize = 40;
        let pad_spec = |id: &str, pad: usize| {
            let mut s = fx::spec();
            s.id = Some(cid(id));
            s.pod_uid = Some(pod("p1"));
            pad_env(&mut s, pad);
            s.mounts = v127_mounts(N);
            s
        };
        // `127db85`'s own create-time bound (`container_fits`): a `Running`
        // snapshot with 40 path-only mounts fills one record exactly; a tagged
        // re-encode would add `1 + 6 * 40` bytes and overflow `MAX_RECORD`.
        let mk_snap = |pad: usize| ContainerRec {
            spec: pad_spec("c1", pad),
            state: ContainerState::Running,
            pid: 4242,
            created_ns: 11,
            started_ns: 22,
            exit: None,
            log_incomplete: true,
            as_of: 9,
        };
        let snap_pad = MAX_RECORD - v127_snapshot_body(&mk_snap(0)).len();
        let snap = mk_snap(snap_pad);
        let snap_body = v127_snapshot_body(&snap);
        assert_eq!(snap_body.len(), MAX_RECORD, "record exactly full");
        assert!(
            snap_body.len() + 1 + 6 * N > MAX_RECORD,
            "a tagged re-encode would overflow"
        );
        // Its `ContainerCreated` event (same size class, other id).
        let ev_spec = pad_spec("c2", snap_pad);
        let ev_body = v127_event_body(10, 77, &ev_spec);
        let ev = Event {
            seq: 10,
            ts_ns: 77,
            kind: EventKind::ContainerCreated(Box::new(ev_spec.clone())),
        };
        let mut frame = Vec::new();
        assert!(api::encode_frame_version(
            &mut frame,
            api::API_VERSION_V1,
            &Frame::Event(ev)
        ));
        // The API frame carries exactly the legacy event bytes (P1-5).
        assert!(frame.ends_with(ev_body.get(1..).unwrap()));

        // A compacted `127db85` journal: header, sandbox, the max snapshot,
        // then the max ring event.
        let dir = tmpdir("v127max");
        write_v127_compacted(&dir, &[snap_body.clone(), ev_body.clone()]);
        let (mut j, report) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!((report.records, report.events), (4, 1));
        let want_c1 = snap;
        assert_eq!(j.state().containers.get(&cid("c1")), Some(&want_c1));
        assert_eq!(
            j.state().containers.get(&cid("c2")).map(|c| &c.spec),
            Some(&ev_spec)
        );
        assert_eq!(j.ring.len(), 1, "the max event reached the replay ring");
        assert_eq!(&*j.ring.front().unwrap().frame, frame.as_slice());
        j.compact().unwrap();
        let state = j.state().clone();
        drop(j);
        let data = std::fs::read(dir.join(JOURNAL_FILE)).unwrap();
        let (bodies, valid) = scan_records(&data);
        assert_eq!(valid, data.len());
        assert!(
            bodies.contains(&snap_body.as_slice()),
            "snapshot byte-identical"
        );
        assert!(
            bodies.contains(&ev_body.as_slice()),
            "ring event byte-identical"
        );
        let (j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!(j.state(), &state);
        assert!(j.state().containers.values().all(|c| {
            c.spec
                .mounts
                .iter()
                .all(crate::api::MountSpec::is_legacy_unpinned)
        }));
        drop(j);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// P1-5: a replayed event that cannot re-encode exactly into one API
    /// frame (record fits [`MAX_RECORD`], frame would not) is never a
    /// clamped or silently dropped ring entry. F-293: nor does it fail the
    /// open — the state keeps it and the ring resets (subscribers resync).
    #[test]
    fn unframeable_replayed_event_resets_the_ring() {
        let dir = tmpdir("unframeable");
        drop(Journal::open(&dir, JournalLimits::default()).unwrap());
        let mk = |pad: usize| {
            let mut s = cspec("big");
            pad_env(&mut s, pad);
            Event {
                seq: 1,
                ts_ns: 2,
                kind: EventKind::ContainerCreated(Box::new(s)),
            }
        };
        let mut body = Vec::new();
        assert!(encode_record(&mut body, &Record::Event(mk(0))));
        let pad = MAX_RECORD - body.len();
        assert!(encode_record(&mut body, &Record::Event(mk(pad))));
        assert_eq!(body.len(), MAX_RECORD);
        assert!(!api::encode_frame(&mut Vec::new(), &Frame::Event(mk(pad))));
        let mut rec = Vec::new();
        frame_record(&mut rec, &body);
        std::fs::write(dir.join(JOURNAL_FILE), &rec).unwrap();
        let (j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!((r.records, r.unreadable, j.head_seq()), (1, 0, 1));
        assert!(j.state().containers.contains_key(&cid("big")));
        assert!(j.entry(1).is_none() && !j.can_replay_from(0));
        drop(std::fs::remove_dir_all(&dir));
    }

    /// P1-4: a journal holding exact `127db85` records replays (inventory
    /// preserved, the legacy mount kept unpinned).
    #[test]
    fn v127_journal_file_opens_and_replays() {
        use crate::api::pre_mount_fixtures as fx;
        let dir = tmpdir("v127");
        drop(Journal::open(&dir, JournalLimits::default()).unwrap());
        let mut file = Vec::new();
        frame_record(&mut file, &fx::unhex(fx::V127_EVENT_ONE));
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join(JOURNAL_FILE))
            .unwrap();
        f.write_all(&file).unwrap();
        drop(f);
        let (j, report) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!(report.events, 1);
        let ctr = j
            .state()
            .containers
            .values()
            .next()
            .expect("inventory kept");
        assert_eq!(ctr.spec.mounts, vec![fx::v127_mount()]);
        drop(j);
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn pre_mount_journal_file_opens_and_replays() {
        use crate::api::pre_mount_fixtures as fx;
        // A journal written by the pre-upgrade rt: one framed ContainerCreated
        // event, re-framed exactly as `append` frames records.
        let dir = tmpdir("premount");
        let body = fx::unhex(fx::EVENT_CREATED);
        let mut file = Vec::new();
        frame_record(&mut file, &body);
        drop(Journal::open(&dir, JournalLimits::default()).unwrap());
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join(JOURNAL_FILE))
            .unwrap();
        f.write_all(&file).unwrap();
        drop(f);
        let (j, report) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!(report.events, 1);
        let ctr = j
            .state()
            .containers
            .values()
            .next()
            .expect("container rebuilt from a pre-upgrade journal");
        assert_eq!(ctr.spec, fx::spec());
        drop(j);
        drop(std::fs::remove_dir_all(&dir));
    }

    pub(super) fn cid(s: &str) -> ContainerId {
        ContainerId::new(s).unwrap()
    }

    fn cspec(id: &str) -> ContainerSpec {
        ContainerSpec {
            id: Some(cid(id)),
            pod_uid: Some(pod("p1")),
            name: id.into(),
            argv: vec!["/bin/true".into()],
            log_path: "/var/log/pods/p1/0.log".into(),
            ..ContainerSpec::default()
        }
    }

    fn exit(code: i32) -> ExitInfo {
        ExitInfo {
            code,
            signal: 0,
            reason: if code == 0 {
                ExitReason::Completed
            } else {
                ExitReason::Error
            },
            via: ExitVia::PidfdInfoExit,
            oom_kills: 0,
            finished_ns: 9,
        }
    }

    pub(super) fn lifecycle(j: &mut Journal, id: &str) {
        j.append(EventKind::ContainerCreated(Box::new(cspec(id))), 1)
            .unwrap();
        j.append(
            EventKind::ContainerStarted {
                id: cid(id),
                pid: 42,
            },
            2,
        )
        .unwrap();
        j.append(
            EventKind::ContainerExited {
                id: cid(id),
                exit: exit(3),
            },
            3,
        )
        .unwrap();
    }

    #[test]
    fn append_reopen_continues_seq_and_state() {
        let dir = tmpdir("reopen");
        let (mut j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!((r.records, j.head_seq(), j.oldest_seq()), (0, 0, 1));
        let sb = SandboxSpec {
            pod_uid: pod("p1"),
            name: "n".into(),
            namespace: "ns".into(),
            hostname: "h".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        };
        j.append(EventKind::SandboxCreated(Box::new(sb)), 0)
            .unwrap();
        lifecycle(&mut j, "c1");
        lifecycle(&mut j, "c2");
        j.append(EventKind::ContainerRemoved(cid("c2")), 4).unwrap();
        let state = j.state().clone();
        assert_eq!(j.head_seq(), 8);
        drop(j);

        let (mut j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!((r.events, r.truncated_bytes), (8, 0));
        assert_eq!(j.state(), &state);
        assert_eq!(j.state().containers.len(), 1);
        let c1 = &j.state().containers[&cid("c1")];
        assert_eq!(
            (c1.state, c1.pid, c1.exit),
            (ContainerState::Exited, 42, Some(exit(3)))
        );
        let ev = j.append(EventKind::ContainerRemoved(cid("c1")), 5).unwrap();
        assert_eq!(ev.seq, 9, "seq continues across reopen");
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn torn_tail_is_truncated_and_seq_resumes() {
        let dir = tmpdir("torn");
        let (mut j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        lifecycle(&mut j, "c1");
        let good = j.file_size();
        drop(j);
        let path = dir.join(JOURNAL_FILE);
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        f.write_all(&[40, 0, 0, 0, 1, 2, 3, 4, 9, 9]).unwrap(); // torn record
        drop(f);
        let (mut j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!((r.events, r.truncated_bytes), (3, 10));
        assert_eq!(std::fs::metadata(&path).unwrap().len(), good);
        assert_eq!(
            j.append(EventKind::ContainerRemoved(cid("c1")), 1)
                .unwrap()
                .seq,
            4
        );
        drop(j);
        // Corrupted CRC in the middle: everything from there on is dropped.
        let mut data = std::fs::read(&path).unwrap();
        data[8] ^= 0xFF;
        std::fs::write(&path, &data).unwrap();
        let (j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!(r.events, 0);
        assert_eq!(j.head_seq(), 0);
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn ring_window_and_resync_boundary() {
        let dir = tmpdir("ring");
        let limits = JournalLimits {
            ring_events: 5,
            ..JournalLimits::default()
        };
        let (mut j, _) = Journal::open(&dir, limits).unwrap();
        for k in 0..4 {
            lifecycle(&mut j, &format!("c{k}"));
        }
        assert_eq!((j.head_seq(), j.oldest_seq()), (12, 8));
        assert!(j.can_replay_from(7) && j.can_replay_from(12) && j.can_replay_from(20));
        assert!(!j.can_replay_from(6), "seq 7 evicted: resync required");
        assert_eq!(j.entry(8).unwrap().seq, 8);
        assert!(j.entry(7).is_none() && j.entry(13).is_none());
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Compaction keeps state + the replay window, never re-applies old events, and a
    /// reopen after compaction continues the same seq stream.
    #[test]
    fn compaction_is_atomic_and_idempotent() {
        let dir = tmpdir("compact");
        let limits = JournalLimits {
            max_bytes: 64 * 1024,
            ring_events: 16,
            ring_bytes: 1 << 20,
        };
        let (mut j, _) = Journal::open(&dir, limits).unwrap();
        for k in 0..400 {
            let id = format!("c{k}");
            lifecycle(&mut j, &id);
            if k % 3 != 0 {
                j.append(EventKind::ContainerRemoved(cid(&id)), 4).unwrap();
            }
        }
        assert!(j.compactions() > 0);
        assert!(j.file_size() < 2 * 64 * 1024);
        let state = j.state().clone();
        let head = j.head_seq();
        let oldest = j.oldest_seq();
        drop(j);
        let (mut j, _) = Journal::open(&dir, limits).unwrap();
        assert_eq!(j.state(), &state);
        assert_eq!((j.head_seq(), j.oldest_seq()), (head, oldest));
        assert!(!dir.join("events.journal.tmp").exists());
        assert_eq!(
            j.append(EventKind::ContainerRemoved(cid("c0")), 9)
                .unwrap()
                .seq,
            head + 1
        );
        drop(std::fs::remove_dir_all(&dir));
    }

    /// ENOSPC / EBADF on append: `seq`, state, ring and the file are untouched; the next
    /// append (after the disk recovers) continues the exact same seq stream, and a
    /// torn-and-untruncatable tail is repaired by compaction before appending again.
    #[test]
    fn write_failure_never_advances_seq_or_state() {
        let dir = tmpdir("enospc");
        let (mut j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        lifecycle(&mut j, "c1");
        let (head, state, size, ring) = (
            j.head_seq(),
            j.state().clone(),
            j.file_size(),
            j.oldest_seq(),
        );
        let good = std::mem::replace(
            &mut j.file,
            std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        );
        let err = j
            .append(EventKind::ContainerRemoved(cid("c1")), 9)
            .unwrap_err();
        assert_eq!(
            err.raw_os_error(),
            Some(rustix::io::Errno::NOSPC.raw_os_error())
        );
        assert_eq!(j.head_seq(), head, "seq not advanced");
        assert_eq!(j.state(), &state, "state not mutated");
        assert_eq!((j.file_size(), j.oldest_seq()), (size, ring));
        assert!(j.entry(head + 1).is_none(), "nothing published to the ring");
        assert_eq!(j.write_errors(), 1);
        // `/dev/full` cannot be truncated either: poisoned ⇒ the next append rewrites
        // the journal from memory first (compaction swaps in a fresh fd).
        assert!(j.poisoned);
        drop(good);
        let ev = j.append(EventKind::ContainerRemoved(cid("c1")), 9).unwrap();
        assert_eq!(ev.seq, head + 1, "same seq reused: no gap, no duplicate");
        assert!(!j.poisoned && j.compactions() == 1);
        drop(j);
        let (j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!((j.head_seq(), r.truncated_bytes), (head + 1, 0));
        assert!(j.state().containers.is_empty());
        drop(std::fs::remove_dir_all(&dir));
    }

    /// An event whose encoding would be clamped or exceed `MAX_RECORD`/`MAX_FRAME` is
    /// rejected up front (never silently truncated into the journal).
    #[test]
    fn oversized_event_is_rejected_without_side_effects() {
        let dir = tmpdir("oversize");
        let (mut j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        let mut big = cspec("big");
        big.env = (0..8)
            .map(|k| format!("K{k}={}", "v".repeat(20_000)))
            .collect();
        let err = j
            .append(EventKind::ContainerCreated(Box::new(big)), 1)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let mut long = cspec("long");
        long.log_path = "x".repeat(crate::codec::MAX_STR + 1);
        assert!(
            j.append(EventKind::ContainerCreated(Box::new(long)), 1)
                .is_err()
        );
        assert_eq!((j.head_seq(), j.file_size(), j.write_errors()), (0, 0, 0));
        assert!(j.state().containers.is_empty());
        drop(std::fs::remove_dir_all(&dir));
    }

    /// `ContainerLogIncomplete` is durable: it survives reopen and compaction.
    #[test]
    fn log_incomplete_survives_reopen_and_compaction() {
        let dir = tmpdir("logincomplete");
        let (mut j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        lifecycle(&mut j, "c1");
        j.append(EventKind::ContainerLogIncomplete(cid("c1")), 4)
            .unwrap();
        assert!(j.state().containers[&cid("c1")].log_incomplete);
        drop(j);
        let (mut j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert!(j.state().containers[&cid("c1")].log_incomplete);
        j.compact().unwrap();
        drop(j);
        let (j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert!(j.state().containers[&cid("c1")].log_incomplete);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// `cspec(id)` padded with 1 KiB env entries plus a `pad % 1024` tail.
    fn padded(id: &str, pad: usize) -> ContainerSpec {
        let mut s = cspec(id);
        s.env = (0..pad / 1024)
            .map(|k| format!("P{k:03}={}", "x".repeat(1018)))
            .chain(std::iter::once(format!("TAIL={}", "x".repeat(pad % 1024))))
            .collect();
        s
    }

    /// Largest `pad` for which `ok(padded(pad))` holds (binary search; monotone).
    fn largest(ok: impl Fn(&ContainerSpec) -> bool) -> usize {
        let (mut lo, mut hi) = (0usize, MAX_RECORD);
        assert!(ok(&padded("big", lo)) && !ok(&padded("big", hi)));
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if ok(&padded("big", mid)) {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// A container whose `ContainerCreated` event fits but whose snapshot record would
    /// not is refused by `container_fits`; the largest accepted one survives its whole
    /// life (start, exit, `log_incomplete`) plus a forced compaction and a reopen 100%
    /// intact, with the seq stream continuing exactly.
    #[test]
    fn near_max_container_survives_compaction() {
        let event_fits = |s: &ContainerSpec| {
            let ev = Event {
                seq: u64::MAX,
                ts_ns: u64::MAX,
                kind: EventKind::ContainerCreated(Box::new(s.clone())),
            };
            let mut b = Vec::new();
            api::encode_frame(&mut b, &Frame::Event(ev.clone()))
                && encode_record(&mut b, &Record::Event(ev))
        };
        let ev_max = largest(event_fits);
        let fit_max = largest(container_fits);
        assert!(fit_max < ev_max, "the snapshot record is the binding limit");
        assert!(
            !container_fits(&padded("big", ev_max)),
            "event-only check is not enough"
        );

        let dir = tmpdir("nearmax");
        let (mut j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        let big = padded("big", fit_max);
        j.append(EventKind::ContainerCreated(Box::new(big.clone())), 1)
            .unwrap();
        j.append(
            EventKind::ContainerStarted {
                id: cid("big"),
                pid: i32::MAX,
            },
            2,
        )
        .unwrap();
        j.append(EventKind::ContainerLogIncomplete(cid("big")), 4)
            .unwrap();
        // While Running, the near-max spec survives compaction and reopen byte-exact.
        j.compact().unwrap();
        let (running_state, running_head) = (j.state().clone(), j.head_seq());
        assert_eq!(running_state.containers[&cid("big")].spec, big);
        drop(j);
        let (mut j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!(r.truncated_bytes, 0);
        assert_eq!(
            j.state(),
            &running_state,
            "running container survives byte-exact"
        );
        assert_eq!(j.head_seq(), running_head);

        j.append(
            EventKind::ContainerExited {
                id: cid("big"),
                exit: ExitInfo {
                    code: i32::MAX,
                    signal: i32::MAX,
                    reason: ExitReason::Unknown,
                    via: ExitVia::Synthesized,
                    oom_kills: u64::MAX,
                    finished_ns: u64::MAX,
                },
            },
            5,
        )
        .unwrap();
        lifecycle(&mut j, "small");
        j.compact().unwrap();
        let (state, head) = (j.state().clone(), j.head_seq());
        assert!(state.containers[&cid("big")].spec.env.is_empty());
        assert!(state.containers[&cid("big")].spec.argv.is_empty());
        drop(j);
        let (mut j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!(r.truncated_bytes, 0);
        assert_eq!(j.state(), &state, "exited container survives compaction");
        assert_eq!(j.head_seq(), head);
        let c = &j.state().containers[&cid("big")];
        assert!(c.log_incomplete && c.state == ContainerState::Exited);
        assert_eq!(c.spec.name, big.name);
        assert_eq!(c.spec.log_path, big.log_path);
        let ev = j
            .append(EventKind::ContainerRemoved(cid("big")), 6)
            .unwrap();
        assert_eq!(ev.seq, head + 1, "seq continues exactly after compaction");
        drop(std::fs::remove_dir_all(&dir));
    }

    /// An object that cannot be snapshotted aborts compaction with an error and leaves
    /// the existing journal (and its contents) untouched — never silently dropped.
    #[test]
    fn compaction_encoder_failure_aborts_without_replacing() {
        let dir = tmpdir("compactfail");
        let (mut j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        lifecycle(&mut j, "c1");
        let path = dir.join(JOURNAL_FILE);
        let before = std::fs::read(&path).unwrap();
        // Bypass `append` validation (as a pre-fix journal could hold such a record).
        let mut rec = j.state.containers[&cid("c1")].clone();
        rec.spec = padded("huge", MAX_RECORD);
        j.state.containers.insert(cid("huge"), rec);
        let err = j.compact().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        assert!(err.to_string().contains("container huge"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), before, "journal untouched");
        assert!(!dir.join("events.journal.tmp").exists());
        assert_eq!(j.compactions(), 0);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Hundreds of containers compact into per-object records (no single blob), and a
    /// compacted journal cut inside its snapshot is refused instead of silently
    /// forgetting containers.
    #[test]
    fn snapshot_scales_per_object_and_detects_truncation() {
        let dir = tmpdir("snapscale");
        let (mut j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        for k in 0..300 {
            let id = format!("c{k}");
            j.append(EventKind::ContainerCreated(Box::new(padded(&id, 2048))), 1)
                .unwrap();
        }
        j.compact().unwrap();
        let state = j.state().clone();
        drop(j);
        let path = dir.join(JOURNAL_FILE);
        let data = std::fs::read(&path).unwrap();
        assert!(data.len() > MAX_RECORD, "whole state exceeds one record");
        let (bodies, _) = scan_records(&data);
        assert_eq!(
            decode_record(bodies[0]).unwrap(),
            Record::SnapshotHeader(SnapshotHeader {
                version: SNAPSHOT_VERSION,
                head_seq: 300,
                sandboxes: 0,
                containers: 300,
            })
        );
        let (j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!(j.state(), &state);
        drop(j);
        // Keep the header + 10 container records only.
        let cut: usize = bodies.iter().take(11).map(|b| b.len() + 8).sum();
        std::fs::write(&path, &data[..cut]).unwrap();
        let err = Journal::open(&dir, JournalLimits::default()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("10/300"), "{err}");
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Spec tweaks covering every snapshot tail layout, for
    /// [`r1_container_record_decodes`].
    fn compaction_tweaks() -> Vec<fn(&mut ContainerSpec)> {
        vec![
            (|_: &mut ContainerSpec| {}) as fn(&mut ContainerSpec),
            |s| s.cpu_shares = 512,
            |s| s.tty = true,
            |s| s.pid_target = Some(ContainerId::new("t").unwrap()),
            |s| s.apparmor_profile = Some("deny-write".into()),
            |s| {
                s.apparmor_profile = Some("deny-write".into());
                s.tty = true;
                s.cpu_shares = 512;
            },
            |s| {
                s.apparmor_profile = Some("deny-write".into());
                s.pid_target = Some(ContainerId::new("t").unwrap());
            },
            // F-300: resolved device mappings, alone and with every layout.
            |s| s.devices = test_devices(),
            |s| {
                s.devices = test_devices();
                s.apparmor_profile = Some("deny-write".into());
                s.tty = true;
            },
            |s| {
                s.devices = test_devices();
                s.pid_target = Some(ContainerId::new("t").unwrap());
                s.cpu_shares = 512;
            },
        ]
    }

    /// The R1 container snapshot layout (no `log_incomplete` byte: the record ends
    /// right after the spec) still decodes, as `log_incomplete = false`, and an
    /// R1-compacted journal opens with its state and seq intact.
    #[test]
    fn r1_container_record_decodes() {
        fn enc_r1(c: &ContainerRec) -> Vec<u8> {
            let mut out = Vec::new();
            let mut w = Writer::new(&mut out);
            w.u8(REC_CONTAINER);
            w.u64(c.as_of);
            w.u64(c.created_ns);
            w.u64(c.started_ns);
            w.u8(c.state as u8);
            w.i32(c.pid);
            w.opt(c.exit.as_ref(), api::enc_exit);
            // R1 predates both the trailing flag and the mount table.
            api::enc_container_spec_base(&mut w, &c.spec);
            out
        }
        let rec = ContainerRec {
            spec: cspec("old"),
            state: ContainerState::Exited,
            pid: 42,
            created_ns: 1,
            started_ns: 2,
            exit: Some(exit(3)),
            log_incomplete: false,
            as_of: 7,
        };
        let body = enc_r1(&rec);
        assert_eq!(
            decode_record(&body).unwrap(),
            Record::Container(Box::new(rec.clone()))
        );
        // Current records carry the flag (trailing) and round-trip both ways.
        let mut cur = Vec::new();
        for flag in [false, true] {
            let c = ContainerRec {
                log_incomplete: flag,
                ..rec.clone()
            };
            assert!(encode_record(
                &mut cur,
                &Record::Container(Box::new(c.clone()))
            ));
            // P1-5: the most compact released layout — R1 (nothing) for
            // `false`, `722d2ae` (the flag only) for `true`; never larger.
            assert_eq!(cur.len(), body.len() + usize::from(flag));
            assert!(cur.starts_with(&body));
            assert_eq!(decode_record(&cur).unwrap(), Record::Container(Box::new(c)));
        }
        // The explicit `privileged` and `unmasked_proc_mount` flags and the
        // F-286 `apparmor_profile` survive compaction in every snapshot tail
        // layout (and are absent when `false` / `None`).
        for tweak in compaction_tweaks() {
            for privileged in [false, true] {
                for unmasked_proc_mount in [false, true] {
                    let mut c = rec.clone();
                    tweak(&mut c.spec);
                    c.spec.privileged = privileged;
                    c.spec.unmasked_proc_mount = unmasked_proc_mount;
                    let mut b = Vec::new();
                    assert!(encode_record(
                        &mut b,
                        &Record::Container(Box::new(c.clone()))
                    ));
                    assert_eq!(decode_record(&b).unwrap(), Record::Container(Box::new(c)));
                }
            }
        }
        // Trailing garbage after the flag is still rejected.
        cur.push(0);
        assert!(decode_record(&cur).is_err());
        // An R1-compacted journal: container snapshot + its replay-window event.
        let dir = tmpdir("r1");
        prepare_private_dir(&dir).unwrap();
        let mut file = Vec::new();
        let mut framed = Vec::new();
        frame_record(&mut framed, &body);
        file.extend_from_slice(&framed);
        let mut ev = Vec::new();
        assert!(encode_record(
            &mut ev,
            &Record::Event(Event {
                seq: 7,
                ts_ns: 3,
                kind: EventKind::ContainerExited {
                    id: cid("old"),
                    exit: exit(3)
                },
            })
        ));
        frame_record(&mut framed, &ev);
        file.extend_from_slice(&framed);
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dir.join(JOURNAL_FILE))
                .unwrap()
                .write_all(&file)
                .unwrap();
        }
        let mut want = rec;
        want.release_launch_only_fields();
        let (mut j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!((r.records, r.events, r.truncated_bytes), (2, 1, 0));
        assert_eq!(j.state().containers[&cid("old")], want);
        assert_eq!(j.head_seq(), 7);
        // Re-compacting upgrades it to the current layout cleanly.
        j.compact().unwrap();
        drop(j);
        let (j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!(j.state().containers[&cid("old")], want);
        assert_eq!(j.head_seq(), 7);
        drop(std::fs::remove_dir_all(&dir));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// Every record round-trips through encode/decode.
        #[test]
        fn record_roundtrip(ev in strategies::event()) {
            let mut b = Vec::new();
            prop_assert!(encode_record(&mut b, &Record::Event(ev.clone())));
            prop_assert_eq!(decode_record(&b), Ok(Record::Event(ev)));
        }

        /// Arbitrary bytes never panic the scanner / decoder.
        #[test]
        fn scan_arbitrary_never_panics(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let (bodies, valid) = scan_records(&data);
            prop_assert!(valid <= data.len());
            for b in bodies {
                drop(decode_record(b));
            }
        }

        /// Replaying any event sequence through `State::apply` twice (as a compacted
        /// journal does for the replay window) yields the same state as once.
        #[test]
        fn apply_is_idempotent(evs in proptest::collection::vec(strategies::event_kind(), 0..24)) {
            let events: Vec<Event> = evs.into_iter().enumerate().map(|(i, kind)| Event {
                seq: u64::try_from(i).unwrap() + 1, ts_ns: 0, kind,
            }).collect();
            let mut once = State::default();
            for e in &events { once.apply(e); }
            let mut twice = once.clone();
            for e in &events { twice.apply(e); }
            prop_assert_eq!(once, twice);
        }

        /// Truncating a valid journal at any byte keeps exactly the complete prefix.
        #[test]
        fn any_truncation_keeps_complete_prefix(evs in proptest::collection::vec(strategies::event(), 1..6), cut in any::<usize>()) {
            let mut data = Vec::new();
            let mut ends = Vec::new();
            let (mut body, mut rec) = (Vec::new(), Vec::new());
            for e in &evs {
                prop_assert!(encode_record(&mut body, &Record::Event(e.clone())));
                frame_record(&mut rec, &body);
                data.extend_from_slice(&rec);
                ends.push(data.len());
            }
            let cut = cut % (data.len() + 1);
            let (bodies, valid) = scan_records(&data[..cut]);
            let expect = ends.iter().filter(|&&e| e <= cut).count();
            prop_assert_eq!(bodies.len(), expect);
            prop_assert_eq!(valid, ends.iter().copied().filter(|&e| e <= cut).max().unwrap_or(0));
        }
    }

    /// R3 P1-1: `Journal::open` (and every private-dir user) creates a
    /// MISSING directory `0700`, but refuses an EXISTING `0755` or foreign
    /// directory WITHOUT changing its mode; an existing private `0700`
    /// directory of ours is accepted unchanged.
    #[test]
    fn private_dir_refuses_an_existing_0755_directory_without_chmod() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let base = tmpdir("private-0755");
        // Missing (ancestors too): created 0700.
        let fresh = base.join("a/journal");
        let (j, _) = Journal::open(&fresh, JournalLimits::default()).unwrap();
        drop(j);
        assert_eq!(mode(&fresh), 0o700);
        assert_eq!(mode(&base.join("a")), 0o700);
        // Existing private 0700: accepted, unchanged.
        let (j, _) = Journal::open(&fresh, JournalLimits::default()).unwrap();
        drop(j);
        assert_eq!(mode(&fresh), 0o700);
        // Existing 0755: refused, never chmod-ed, nothing created inside.
        let shared = base.join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = Journal::open(&shared, JournalLimits::default()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        assert_eq!(mode(&shared), 0o755, "existing directory never chmod-ed");
        assert!(!shared.join(JOURNAL_FILE).exists());
        assert!(prepare_private_dir(&shared).is_err());
        assert_eq!(mode(&shared), 0o755);
        // A symlinked final component is refused; `..` too.
        let link = base.join("link");
        std::os::unix::fs::symlink(&fresh, &link).unwrap();
        assert!(prepare_private_dir(&link).is_err());
        assert_eq!(
            prepare_private_dir(&base.join("a/../a"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        // A foreign-owned existing directory (root's `/`, when unprivileged).
        if !rustix::process::geteuid().is_root() {
            assert_eq!(
                prepare_private_dir(Path::new("/usr")).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// R4 P1-4: a `0755` directory swapped in between `mkdirat(0700)` and
    /// `openat` (so `made == true`) is refused and NEVER `fchmod`ed — its
    /// mode stays `0755`. A fresh directory is still created `0700`.
    #[test]
    fn private_dir_never_chmods_a_directory_swapped_in_after_mkdir() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let base = tmpdir("private-swap");
        let target = base.join("journal");
        let mut swapped = false;
        let e = prepare_private_dir_with(&target, &mut |_, name| {
            if name == "journal" {
                swapped = true;
                std::fs::rename(&target, base.join("ours-aside")).unwrap();
                std::fs::create_dir(&target).unwrap();
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        })
        .unwrap_err();
        assert!(swapped, "the mkdir -> openat window was exercised");
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        assert_eq!(mode(&target), 0o755, "the swapped-in dir is never chmod-ed");
        // Without a swap the directory is created private.
        let fresh = base.join("fresh");
        let fd = prepare_private_dir(&fresh).unwrap();
        assert_eq!(rustix::fs::fstat(&fd).unwrap().st_mode & 0o7777, 0o700);
        drop(std::fs::remove_dir_all(&base));
    }

    /// R4 P1-5: the journal is opened — and its torn tail repaired, and it
    /// is compacted — through the PINNED directory fd. When the directory
    /// is replaced at its path right after it was pinned, the replacement's
    /// `events.journal` is never opened, truncated, chmod-ed or replaced.
    #[test]
    fn journal_repair_and_compaction_use_the_pinned_dir_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = tmpdir("pinned");
        let dir = base.join("journal");
        let (mut j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        lifecycle(&mut j, "c1");
        let good = j.file_size();
        drop(j);
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(dir.join(JOURNAL_FILE))
                .unwrap();
            f.write_all(&[40, 0, 0, 0, 1, 2, 3, 4, 9, 9]).unwrap(); // torn
        }
        let moved = base.join("journal-moved");
        let foreign = b"foreign journal bytes, never to be touched".to_vec();
        let (mut j, r) = Journal::open_with(&dir, JournalLimits::default(), &mut || {
            std::fs::rename(&dir, &moved).unwrap();
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(dir.join(JOURNAL_FILE), &foreign).unwrap();
            std::fs::set_permissions(
                dir.join(JOURNAL_FILE),
                std::fs::Permissions::from_mode(0o644),
            )
            .unwrap();
        })
        .unwrap();
        assert_eq!(r.truncated_bytes, 10, "the PINNED journal was repaired");
        assert_eq!(
            std::fs::metadata(moved.join(JOURNAL_FILE)).unwrap().len(),
            good
        );
        let untouched = |why: &str| {
            assert_eq!(
                std::fs::read(dir.join(JOURNAL_FILE)).unwrap(),
                foreign,
                "{why}"
            );
            assert_eq!(
                std::fs::metadata(dir.join(JOURNAL_FILE))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o644,
                "{why}"
            );
        };
        untouched("open/repair never touches the replacement");
        j.append(EventKind::ContainerRemoved(cid("c1")), 9).unwrap();
        j.compact().unwrap();
        untouched("compaction never touches the replacement");
        assert!(!dir.join("events.journal.tmp").exists());
        drop(j);
        let (j, _) = Journal::open(&moved, JournalLimits::default()).unwrap();
        assert!(
            j.state().containers.is_empty(),
            "compacted in the pinned dir"
        );
        drop(j);
        // An existing journal file with group/other bits is refused unchanged.
        let e = Journal::open(&dir, JournalLimits::default()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        untouched("a non-private journal file is refused, never chmod-ed or truncated");
        drop(std::fs::remove_dir_all(&base));
    }

    #[test]
    fn stdin_flags_survive_compaction() {
        let dir = tmpdir("stdin-compact");
        let (mut j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        let mut sp = cspec("c-stdin");
        sp.stdin = true;
        sp.stdin_once = true;
        j.append(EventKind::ContainerCreated(Box::new(sp.clone())), 1)
            .unwrap();
        j.compact().unwrap();
        drop(j);
        let (j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        let got = &j.state().containers.get(&cid("c-stdin")).unwrap().spec;
        assert!(got.stdin);
        assert!(got.stdin_once);
        assert_eq!(*got, sp);
        drop(j);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// R3 P1-5: `tty` (alone, or with `stdin`) survives replay and compaction
    /// through the v2 spec tail, so a recovered tty container is re-adopted
    /// as one.
    #[test]
    fn tty_flag_survives_replay_and_compaction() {
        let dir = tmpdir("tty-compact");
        let (mut j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        let mut only_tty = cspec("c-tty");
        only_tty.tty = true;
        let mut tty_in = cspec("c-tty-in");
        tty_in.tty = true;
        tty_in.stdin = true;
        for sp in [&only_tty, &tty_in] {
            j.append(EventKind::ContainerCreated(Box::new(sp.clone())), 1)
                .unwrap();
        }
        drop(j);
        let (mut j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!(
            j.state().containers.get(&cid("c-tty")).unwrap().spec,
            only_tty
        );
        j.compact().unwrap();
        drop(j);
        let (j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        let got = &j.state().containers.get(&cid("c-tty")).unwrap().spec;
        assert!(got.tty && !got.stdin && !got.stdin_once);
        assert_eq!(*got, only_tty);
        assert_eq!(
            j.state().containers.get(&cid("c-tty-in")).unwrap().spec,
            tty_in
        );
        drop(j);
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn journal_compaction_preserves_pid_target_and_cpu_shares_together() {
        let base = tmpdir("pid-target-shares");
        let dir = base.join("journal");
        let target = cid("app-0");
        let mut spec = api::pre_mount_fixtures::spec();
        spec.id = Some(cid("dbg-0"));
        spec.pod_uid = Some(PodUid::new("pod-1").unwrap());
        spec.pid_target = Some(target);
        spec.cpu_shares = 256;

        let (mut j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        j.append(EventKind::ContainerCreated(Box::new(spec)), 1)
            .unwrap();
        j.compact().unwrap();
        drop(j);

        let (reopened, _) = Journal::open(&dir, JournalLimits::default()).unwrap();
        let rec = reopened.state().containers.get(&cid("dbg-0")).unwrap();
        assert_eq!(rec.spec.pid_target, Some(target));
        assert_eq!(rec.spec.cpu_shares, 256);
        drop(std::fs::remove_dir_all(&base));
    }

    #[test]
    fn streaming_open_compact_roundtrip_and_torn_tail() {
        let dir = tmpdir("stream-rt");
        let limits = JournalLimits {
            ring_events: 8,
            ..JournalLimits::default()
        };
        let (mut j, rep) = Journal::open(&dir, limits).unwrap();
        assert_eq!(rep.records, 0);

        // Append sandbox + multiple containers + events exceeding a single 128 KiB buffer
        // when combined, plus enough events to test ring retention and eviction.
        let pod = PodUid::new("pod-stream").unwrap();
        let sb = SandboxSpec {
            pod_uid: pod.clone(),
            name: "stream".into(),
            namespace: "default".into(),
            hostname: "stream".into(),
            share_pid: false,
            host_network: false,
            host_pid: false,
            host_ipc: false,
            user_ns: None,
        };
        j.append(EventKind::SandboxCreated(Box::new(sb)), 10)
            .unwrap();
        for idx in 0..16u32 {
            let mut spec = cspec(&format!("c-{idx:02}"));
            spec.pod_uid = Some(pod.clone());
            spec.argv = vec!["a".repeat(2048)];
            j.append(
                EventKind::ContainerCreated(Box::new(spec)),
                100 + u64::from(idx),
            )
            .unwrap();
        }
        let head_before = j.head_seq();
        let oldest_before = j.oldest_seq();
        let ring_frames_before: Vec<(u64, Vec<u8>)> = (oldest_before..=head_before)
            .map(|seq| (seq, j.entry(seq).unwrap().frame.to_vec()))
            .collect();

        // Compact via streaming writer, then append a torn tail to verify streaming open_at truncation.
        j.compact().unwrap();
        let compacted_size = j.size;
        drop(j);
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(dir.join(JOURNAL_FILE))
                .unwrap();
            f.write_all(b"\x10\x00\x00\x00\xde\xad\xbe\xefpartial")
                .unwrap();
        }

        let (reopened, rep) = Journal::open(&dir, limits).unwrap();
        assert_eq!(rep.truncated_bytes, 15);
        assert_eq!(reopened.size, compacted_size);
        assert_eq!(reopened.head_seq(), head_before);
        assert_eq!(reopened.oldest_seq(), oldest_before);
        assert!(reopened.state().sandboxes.contains_key(&pod));
        assert_eq!(reopened.state().containers.len(), 16);
        for (seq, want) in ring_frames_before {
            assert_eq!(&*reopened.entry(seq).unwrap().frame, want.as_slice());
        }
        drop(reopened);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Retained heap capacity (in bytes) held by launch-only fields of `spec`.
    fn launch_only_heap_bytes(spec: &ContainerSpec) -> usize {
        let vec_str = |v: &[String], cap: usize| {
            cap * std::mem::size_of::<String>() + v.iter().map(String::capacity).sum::<usize>()
        };
        let mounts_bytes = spec.mounts.capacity() * std::mem::size_of::<api::MountSpec>()
            + spec
                .mounts
                .iter()
                .map(|m| {
                    m.source_root.capacity() + m.sub_path.capacity() + m.container_path.capacity()
                })
                .sum::<usize>();
        let devices_bytes = spec.devices.capacity() * std::mem::size_of::<api::DeviceSpec>()
            + spec
                .devices
                .iter()
                .map(|d| d.container_path.capacity())
                .sum::<usize>();
        let seccomp_bytes = match &spec.seccomp_profile {
            api::SeccompProfile::Localhost(p) => p.capacity(),
            api::SeccompProfile::Unconfined | api::SeccompProfile::RuntimeDefault => 0,
        };
        let apparmor_bytes = spec.apparmor_profile.as_ref().map_or(0, String::capacity);
        vec_str(&spec.argv, spec.argv.capacity())
            + vec_str(&spec.env, spec.env.capacity())
            + spec.working_dir.capacity()
            + spec.rootfs.capacity()
            + spec.groups.capacity() * std::mem::size_of::<u32>()
            + mounts_bytes
            + devices_bytes
            + seccomp_bytes
            + apparmor_bytes
    }

    fn rich_spec(id: &str) -> ContainerSpec {
        let mut s = padded(id, 16 * 1024);
        s.argv = vec![
            "/usr/bin/app".into(),
            "--flag".into(),
            "arg-payload".repeat(32),
        ];
        s.working_dir = "/srv/work/subdir".into();
        s.rootfs = "/var/lib/rk/rootfs/layer".into();
        s.readonly_rootfs = true;
        s.uid = 1000;
        s.gid = 1000;
        s.groups = vec![1001, 1002, 1003, 1004];
        s.no_new_privs = true;
        s.capabilities = 1 << 10;
        s.mounts = vec![api::MountSpec {
            source_root: "/var/lib/rk/kubelet/pods/p1/volumes/cfg".into(),
            sub_path: "nested/file".into(),
            container_path: "/etc/cfg".into(),
            read_only: true,
            subpath_symlinks_beneath: false,
            root_identity: Some((7, 42)),
            host_path: false,
            propagation: Default::default(),
            devices: false,
            source_fd: false,
            non_recursive_read_only: false,
        }];
        s.devices = test_devices();
        s.seccomp_profile = api::SeccompProfile::Localhost("profiles/audit.json".into());
        s.apparmor_profile = Some("rk-app-profile".into());
        s.stdin = true;
        s.stdin_once = true;
        s.tty = true;
        s.cpu_shares = 512;
        s.stop_signal = Some(10);
        s.oom_score_adj = Some(-500);
        s
    }

    fn assert_launch_fields_released(c: &ContainerRec, orig: &ContainerSpec) {
        assert_eq!(c.state, ContainerState::Exited);
        assert_eq!(launch_only_heap_bytes(&c.spec), 0);
        assert_eq!(c.spec.argv.capacity(), 0);
        assert_eq!(c.spec.env.capacity(), 0);
        assert_eq!(c.spec.working_dir.capacity(), 0);
        assert_eq!(c.spec.rootfs.capacity(), 0);
        assert_eq!(c.spec.groups.capacity(), 0);
        assert_eq!(c.spec.mounts.capacity(), 0);
        assert_eq!(c.spec.devices.capacity(), 0);
        assert_eq!(c.spec.seccomp_profile, api::SeccompProfile::Unconfined);
        assert_eq!(c.spec.apparmor_profile, None);
        // Status, recovery-drain, and scalar metadata stay intact.
        assert_eq!(c.spec.id, orig.id);
        assert_eq!(c.spec.pod_uid, orig.pod_uid);
        assert_eq!(c.spec.name, orig.name);
        assert_eq!(c.spec.log_path, orig.log_path);
        assert_eq!(c.spec.stdin, orig.stdin);
        assert_eq!(c.spec.stdin_once, orig.stdin_once);
        assert_eq!(c.spec.tty, orig.tty);
        assert_eq!(c.spec.stop_signal, orig.stop_signal);
        assert_eq!(c.spec.cpu_shares, orig.cpu_shares);
        assert_eq!(c.spec.oom_score_adj, orig.oom_score_adj);
    }

    /// Terminal `Exited` containers release their launch-only heap fields on
    /// live apply, replay, and snapshot reload, while `Created` and `Running`
    /// specs, replay-ring event payloads, isolation ledger matching, and
    /// status/drain metadata stay completely intact.
    #[test]
    fn exited_container_releases_launch_only_heap_fields_across_replay_and_compact() {
        let dir = tmpdir("exited-trim");
        let (mut j, _) = Journal::open(&dir, JournalLimits::default()).unwrap();

        let created_spec = rich_spec("c-created");
        let running_spec = rich_spec("c-running");
        let exited_spec = rich_spec("c-exited");
        assert!(launch_only_heap_bytes(&exited_spec) > 16 * 1024);

        j.append(
            EventKind::ContainerCreated(Box::new(created_spec.clone())),
            10,
        )
        .unwrap();
        j.append(
            EventKind::ContainerCreated(Box::new(running_spec.clone())),
            20,
        )
        .unwrap();
        j.append(
            EventKind::ContainerStarted {
                id: cid("c-running"),
                pid: 101,
            },
            21,
        )
        .unwrap();
        let exited_created = j
            .append(
                EventKind::ContainerCreated(Box::new(exited_spec.clone())),
                30,
            )
            .unwrap();
        assert_eq!(j.state().containers[&cid("c-exited")].spec, exited_spec);
        j.append(
            EventKind::ContainerStarted {
                id: cid("c-exited"),
                pid: 202,
            },
            31,
        )
        .unwrap();
        assert_eq!(j.state().containers[&cid("c-exited")].spec, exited_spec);

        let mut ledger = crate::isoledger::IsolationLedger::load_at(j.dir_fd(), j.state()).unwrap();
        ledger
            .record(cid("c-exited"), 30, crate::launch::Isolation::Full)
            .unwrap();

        j.append(
            EventKind::ContainerExited {
                id: cid("c-exited"),
                exit: exit(0),
            },
            32,
        )
        .unwrap();
        j.append(EventKind::ContainerLogIncomplete(cid("c-exited")), 33)
            .unwrap();

        let check_all = |j: &Journal, phase: &str| {
            assert_eq!(
                j.state().containers[&cid("c-created")].spec,
                created_spec,
                "{phase}: Created spec preserved"
            );
            assert_eq!(
                j.state().containers[&cid("c-running")].spec,
                running_spec,
                "{phase}: Running spec preserved"
            );
            let ex = &j.state().containers[&cid("c-exited")];
            assert_launch_fields_released(ex, &exited_spec);
            assert_eq!((ex.pid, ex.created_ns, ex.started_ns), (202, 30, 31));
            assert_eq!(ex.exit, Some(exit(0)));
            assert!(ex.log_incomplete);

            // Replay ring still carries the full original ContainerCreated event payload.
            let ring_ev = j.entry(exited_created.seq).expect("created event in ring");
            let Frame::Event(decoded) = api::decode_frame(&ring_ev.frame).unwrap() else {
                panic!("expected event frame");
            };
            assert_eq!(
                decoded.kind,
                EventKind::ContainerCreated(Box::new(exited_spec.clone())),
                "{phase}: replay ring preserves full ContainerCreated payload"
            );

            // Isolation ledger lookup by created_ns still matches the Exited container.
            let reloaded_ledger =
                crate::isoledger::IsolationLedger::load_at(j.dir_fd(), j.state()).unwrap();
            assert_eq!(
                reloaded_ledger.mode_of(&cid("c-exited"), ex.created_ns),
                Some(crate::launch::Isolation::Full),
                "{phase}: isolation ledger entry preserved"
            );
        };

        check_all(&j, "live");
        let uncompacted_size = j.file_size();
        drop(j);

        // Uncompacted reopen (event replay).
        let (mut j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!(r.truncated_bytes, 0);
        check_all(&j, "replay");

        // Compacted snapshot reload.
        j.compact().unwrap();
        // Verify the compacted container snapshot record for `c-exited` is tiny
        // compared to its original >16 KiB spec.
        let mut encoded_exited = Vec::new();
        assert!(encode_record(
            &mut encoded_exited,
            &Record::Container(Box::new(j.state().containers[&cid("c-exited")].clone()))
        ));
        assert!(
            encoded_exited.len() < 512,
            "compacted exited snapshot record should be compact, got {} B",
            encoded_exited.len()
        );
        assert!(uncompacted_size > 16 * 1024);
        drop(j);

        let (j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!(r.truncated_bytes, 0);
        check_all(&j, "compacted");
        drop(j);
        drop(std::fs::remove_dir_all(&dir));
    }

    /// Pre-existing compacted snapshots (legacy `127db85` and full current
    /// layout) that stored full specs on `Exited` containers still decode
    /// losslessly via [`decode_record`], release launch-only heap fields on
    /// [`Journal::open`], and re-compact cleanly to a smaller file.
    #[test]
    fn legacy_exited_snapshots_release_launch_only_fields_on_reload() {
        use crate::api::pre_mount_fixtures as fx;

        let dir = tmpdir("legacy-exited-reload");
        drop(Journal::open(&dir, JournalLimits::default()).unwrap());

        let v127_body = fx::unhex(fx::V127_SNAPSHOT_ONE);
        let Record::Container(v127_rec) = decode_record(&v127_body).unwrap() else {
            panic!("expected container snapshot");
        };
        assert_eq!(v127_rec.state, ContainerState::Exited);
        assert!(launch_only_heap_bytes(&v127_rec.spec) > 0);

        let full_spec = rich_spec("c-old-full");
        let full_rec = ContainerRec {
            spec: full_spec.clone(),
            state: ContainerState::Exited,
            pid: 999,
            created_ns: 100,
            started_ns: 101,
            exit: Some(exit(1)),
            log_incomplete: true,
            as_of: 12,
        };
        let mut full_body = Vec::new();
        assert!(encode_record(
            &mut full_body,
            &Record::Container(Box::new(full_rec))
        ));
        assert!(full_body.len() > 16 * 1024);

        let mut hdr_body = Vec::new();
        assert!(encode_record(
            &mut hdr_body,
            &Record::SnapshotHeader(SnapshotHeader {
                version: SNAPSHOT_VERSION,
                head_seq: 12,
                sandboxes: 0,
                containers: 2,
            })
        ));

        let mut data = Vec::new();
        let mut framed = Vec::new();
        for b in [&hdr_body, &v127_body, &full_body] {
            frame_record(&mut framed, b);
            data.extend_from_slice(&framed);
        }
        let before_len = u64::try_from(data.len()).unwrap();
        std::fs::write(dir.join(JOURNAL_FILE), &data).unwrap();

        let (mut j, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!((r.records, r.unreadable, r.truncated_bytes), (3, 0, 0));

        let v127_id = v127_rec.spec.id.unwrap();
        assert_launch_fields_released(&j.state().containers[&v127_id], &v127_rec.spec);
        assert!(j.state().containers[&v127_id].log_incomplete);

        assert_launch_fields_released(&j.state().containers[&cid("c-old-full")], &full_spec);
        assert_eq!(j.state().containers[&cid("c-old-full")].exit, Some(exit(1)));

        j.compact().unwrap();
        let after_len = j.file_size();
        assert!(
            after_len + 16 * 1024 < before_len,
            "compacted journal should shrink after dropping exited launch fields: {before_len} -> {after_len}"
        );
        let state_before = j.state().clone();
        drop(j);

        let (reopened, r) = Journal::open(&dir, JournalLimits::default()).unwrap();
        assert_eq!((r.unreadable, r.truncated_bytes), (0, 0));
        assert_eq!(reopened.state(), &state_before);
        drop(reopened);
        drop(std::fs::remove_dir_all(&dir));
    }
}
