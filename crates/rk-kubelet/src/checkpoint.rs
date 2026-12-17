//! Small crash-safe kubelet checkpoints (resource allocations, user
//! namespace mappings) under the kubelet root directory.
//!
//! State invariants:
//!
//! * the directory is opened **once**; every later operation is relative to
//!   that descriptor (`openat` with `O_NOFOLLOW`, `renameat`), so a path
//!   swapped under the kubelet can never redirect a read or a write;
//! * a checkpoint is replaced atomically (`<name>.tmp` → `fsync` →
//!   `renameat`): a crash leaves either the old or the new content;
//! * every file carries an FNV-1a checksum; a torn / foreign file is
//!   reported as corrupt instead of being half-applied.
//!
//! With no directory (tests, `--fake-runtime`) the store is in-memory only.

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, PoisonError};

use rk_mount::rustix::fs::{self, Mode, OFlags};

use crate::error::{ErrorKind, Result, err};

/// Model the permitted old-body outcome of an interrupted directory sync.
/// Keep a separate copy only for names whose installation failed late.
#[derive(Debug, Default)]
struct MemoryStore {
    visible: BTreeMap<String, Vec<u8>>,
    before_sync: BTreeMap<String, Option<Vec<u8>>>,
}

/// A checkpoint directory (or an in-memory stand-in).
#[derive(Debug)]
pub struct CheckpointDir {
    dir: Option<OwnedFd>,
    memory: Mutex<MemoryStore>,
    /// Fault-injection switch (tests): fail every [`Self::store`] call without
    /// modifying the underlying store.
    fail_writes: AtomicBool,
    /// Fault injection (tests): this many next reads fail as unreadable.
    fail_reads: AtomicU32,
    /// Fault injection (tests): this many more writes succeed, every later
    /// one fails (`u32::MAX`: no limit).
    write_budget: AtomicU32,
    /// Fault injection (tests): this many next reads of the named
    /// checkpoint fail as unreadable.
    fail_named_reads: Mutex<BTreeMap<String, u32>>,
    /// Fault injection (tests): this many more writes of the named
    /// checkpoint succeed, every later one fails.
    fail_named_writes: Mutex<BTreeMap<String, u32>>,
    /// In-memory double only. Fail one synchronized write after installation.
    late_failure: Mutex<Option<(String, u32)>>,
    /// How [`Self::open`] found the directory ([`Origin`]).
    origin: Origin,
}

/// Name of the F-340 inventory marker ([`CheckpointDir::open`]).
pub const INVENTORY_FILE: &str = "container_history_inventory";

/// How [`CheckpointDir::open`] found the checkpoint directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    /// It was absent on persistent storage: this open created it atomically
    /// with the inventory marker `origin=fresh` ([`INVENTORY_FILE`]).
    Fresh,
    /// It already existed (its content is whatever an earlier process left).
    Present,
    /// It was absent on a `tmpfs` / `ramfs` file system: created plainly,
    /// with no marker. An absent directory there is an ordinary reboot,
    /// never evidence that the node's history was wiped.
    Volatile,
    /// It was absent and the file-system probe (`statfs(2)` of its parent)
    /// failed: the storage is unknown. Created plainly, with no marker
    /// (F340-R5-8): an inconclusive probe is never evidence of a wipe, so a
    /// later open reads the unmarked directory conservatively (an earlier
    /// installation), never as fresh.
    Unverified,
    /// The in-memory store (tests, `--fake-runtime`).
    Memory,
}

/// `statfs(2)` `f_type` of `tmpfs`.
const TMPFS_MAGIC: i64 = 0x0102_1994;
/// `statfs(2)` `f_type` of `ramfs`.
const RAMFS_MAGIC: i64 = 0x8584_58f6;

/// The body of a fresh inventory marker: format, a generation unique to
/// this creation, and its origin.
#[must_use]
pub fn inventory_marker(origin: &str) -> String {
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("v1 {ns:x}-{:x} origin={origin}\n", std::process::id())
}

/// How a checkpoint read ([`CheckpointDir::load_classified`]).
#[derive(Debug)]
pub enum Loaded {
    /// No such checkpoint.
    Missing,
    /// Its verified body.
    Body(Vec<u8>),
    /// Present but torn or foreign (bad or missing checksum trailer).
    Corrupt,
    /// It could not be read (I/O error, possibly transient): its content is
    /// unknown — never to be taken as empty.
    Unreadable(crate::error::Error),
}

fn fnv1a(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in data {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

impl CheckpointDir {
    /// In-memory store (nothing survives a process restart; a kubelet that is
    /// rebuilt over the same `Arc` keeps its state).
    #[must_use]
    pub fn in_memory() -> Self {
        Self::memory_store(false)
    }

    /// An in-memory store standing for a checkpoint directory this process
    /// created fresh ([`Origin::Fresh`], its inventory marker written; tests
    /// of the F-340 full-wipe determination).
    #[must_use]
    pub fn in_memory_fresh() -> Self {
        let s = Self::memory_store(true);
        s.memory
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .visible
            .insert(
                INVENTORY_FILE.to_owned(),
                inventory_marker("fresh").into_bytes(),
            );
        s
    }

    fn memory_store(fresh: bool) -> Self {
        Self {
            dir: None,
            memory: Mutex::default(),
            fail_writes: AtomicBool::new(false),
            fail_reads: AtomicU32::new(0),
            write_budget: AtomicU32::new(u32::MAX),
            fail_named_reads: Mutex::new(BTreeMap::new()),
            fail_named_writes: Mutex::new(BTreeMap::new()),
            late_failure: Mutex::new(None),
            origin: if fresh { Origin::Fresh } else { Origin::Memory },
        }
    }

    /// How [`Self::open`] found the directory. Informational: the F-340
    /// classification reads the durable marker ([`INVENTORY_FILE`]), never
    /// this.
    #[must_use]
    pub fn origin(&self) -> Origin {
        self.origin
    }

    /// Fault injection (tests): the next `n` reads of checkpoint `name` are
    /// [`Loaded::Unreadable`].
    pub fn fail_reads_of(&self, name: &str, n: u32) {
        self.fail_named_reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned(), n);
    }

    /// Fault injection (tests): the next `n` writes of checkpoint `name`
    /// succeed, every later one fails; `u32::MAX` lifts the limit.
    pub fn fail_writes_of(&self, name: &str, n: u32) {
        let mut g = self
            .fail_named_writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if n == u32::MAX {
            g.remove(name);
        } else {
            g.insert(name.to_owned(), n);
        }
    }

    /// On the in-memory double, allow `n` synchronized writes of `name`,
    /// then install the next body but return a directory sync error once.
    pub fn fail_after_install(&self, name: &str, n: u32) {
        *self
            .late_failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((name.to_owned(), n));
    }

    /// In-memory tests only. Read the body guaranteed to survive a cut
    /// that discards installations with a failed directory sync.
    #[must_use]
    pub fn synchronized_body(&self, name: &str) -> Option<Vec<u8>> {
        let m = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
        match m.before_sync.get(name) {
            Some(body) => body.clone(),
            None => m.visible.get(name).cloned(),
        }
    }

    /// Restore the last synchronized bodies in the memory double only.
    pub fn discard_unsynced_memory(&self) {
        let mut m = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
        for (name, before) in core::mem::take(&mut m.before_sync) {
            if let Some(body) = before {
                m.visible.insert(name, body);
            } else {
                m.visible.remove(&name);
            }
        }
    }

    /// Fault injection (tests): the next `n` reads are [`Loaded::Unreadable`].
    pub fn fail_next_reads(&self, n: u32) {
        self.fail_reads.store(n, Ordering::Release);
    }

    /// Configures fault injection for [`Self::store`] calls (deterministic
    /// durability testing regardless of host permissions / root UID).
    pub fn set_fail_writes(&self, fail: bool) {
        self.fail_writes.store(fail, Ordering::Release);
    }

    /// Fault injection (tests): the next `n` writes succeed, every later
    /// one fails (a crash between two writes); `u32::MAX` lifts the limit.
    pub fn fail_writes_after(&self, n: u32) {
        self.write_budget.store(n, Ordering::Release);
    }

    /// Whether this write fails by injection ([`Self::set_fail_writes`],
    /// [`Self::fail_writes_after`]).
    fn write_injected(&self, name: &str) -> bool {
        if self.fail_writes.load(Ordering::Acquire) {
            return true;
        }
        if let Some(left) = self
            .fail_named_writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(name)
        {
            match left.checked_sub(1) {
                Some(n) => *left = n,
                None => return true,
            }
        }
        let mut n = self.write_budget.load(Ordering::Acquire);
        loop {
            match n {
                u32::MAX => return false,
                0 => return true,
                _ => {}
            }
            match self.write_budget.compare_exchange_weak(
                n,
                n - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return false,
                Err(now) => n = now,
            }
        }
    }

    /// Opens (creating it if needed, mode `0700`) the checkpoint directory.
    ///
    /// F-340 (user decision, rc17): a directory absent on persistent
    /// storage is a node whose history is gone. It is created **atomically
    /// with its inventory marker** ([`INVENTORY_FILE`], `origin=fresh`): the
    /// marker is written and `fsync`ed in a temporary sibling, the sibling
    /// renamed into place and the parent `fsync`ed, all before this returns
    /// (so before any pod work). A crash at any point leaves either no
    /// directory (absent again: fresh again) or the directory with its
    /// marker — never a directory without one, which reads as an earlier
    /// installation (`origin=upgrade`, conservative). On `tmpfs` / `ramfs`
    /// an absent directory is an ordinary reboot: it is created plainly,
    /// without a marker ([`Origin::Volatile`], warned once).
    ///
    /// # Errors
    /// The directory cannot be created or opened, or the fresh creation
    /// (marker write, rename, parent `fsync`) failed.
    pub fn open(dir: &Path) -> Result<Self> {
        Self::open_with_statfs(dir, &|p| {
            let s = fs::statfs(p)?;
            #[allow(clippy::unnecessary_cast)]
            let t = s.f_type as i64;
            Ok(t)
        })
    }

    /// [`Self::open`] with the parent's file-system probe supplied: it
    /// returns the `statfs(2)` `f_type` of the given path. Tests inject a
    /// failing probe (F340-R5-8); everything else is the real file system.
    ///
    /// # Errors
    /// As [`Self::open`].
    pub fn open_with_statfs(
        dir: &Path,
        statfs: &dyn Fn(&Path) -> std::io::Result<i64>,
    ) -> Result<Self> {
        let io = |e: std::io::Error| err(ErrorKind::Volume, format!("checkpoint dir: {e}"));
        let origin = match std::fs::symlink_metadata(dir) {
            Ok(_) => Origin::Present,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::create(dir, statfs)?,
            Err(e) => return Err(io(e)),
        };
        let fd = fs::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| err(ErrorKind::Volume, format!("checkpoint dir: {e}")))?;
        Ok(Self {
            dir: Some(fd),
            memory: Mutex::default(),
            fail_writes: AtomicBool::new(false),
            fail_reads: AtomicU32::new(0),
            write_budget: AtomicU32::new(u32::MAX),
            fail_named_reads: Mutex::new(BTreeMap::new()),
            fail_named_writes: Mutex::new(BTreeMap::new()),
            late_failure: Mutex::new(None),
            origin,
        })
    }

    /// Creates the absent directory `dir` ([`Self::open`]).
    fn create(dir: &Path, statfs: &dyn Fn(&Path) -> std::io::Result<i64>) -> Result<Origin> {
        use std::os::unix::fs::DirBuilderExt as _;
        let io = |e: std::io::Error| err(ErrorKind::Volume, format!("checkpoint dir: {e}"));
        let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
            return Err(err(ErrorKind::Volume, "checkpoint dir: no parent"));
        };
        std::fs::create_dir_all(parent).map_err(io)?;
        let mut mk = std::fs::DirBuilder::new();
        mk.mode(0o700);
        // F340-R5-8: only a probe that answers decides; an error (EINTR,
        // EIO, ...) is inconclusive and never yields a fresh marker.
        let plain = match statfs(parent) {
            Ok(t) if t == TMPFS_MAGIC || t == RAMFS_MAGIC => Some((
                Origin::Volatile,
                "is on tmpfs/ramfs: container history does not survive a reboot".to_owned(),
            )),
            Ok(_) => None,
            Err(e) => Some((
                Origin::Unverified,
                format!("has a file system that could not be probed ({e})"),
            )),
        };
        if let Some((origin, why)) = plain {
            // Once per process: the directory is opened once, at startup.
            let _ignored = std::io::Write::write_fmt(
                &mut std::io::stderr().lock(),
                format_args!(
                    "warning: kubelet: checkpoint directory {} {why}, and an absent directory \
                     is never taken as a wiped node\n",
                    dir.display()
                ),
            );
            match mk.create(dir) {
                Ok(()) => return Ok(origin),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Ok(Origin::Present);
                }
                Err(e) => return Err(io(e)),
            }
        }
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(name);
        tmp_name.push(".rk-new");
        let tmp = parent.join(tmp_name);
        // A sibling left by a crash before its rename is incomplete: ours.
        match std::fs::remove_dir_all(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(e)),
        }
        mk.create(&tmp).map_err(io)?;
        let staged = Self::open_plain(&tmp)?;
        staged.store_synced(INVENTORY_FILE, inventory_marker("fresh").as_bytes())?;
        drop(staged);
        match std::fs::rename(&tmp, dir) {
            Ok(()) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::DirectoryNotEmpty
                ) =>
            {
                // Created concurrently: someone else's directory.
                let _gone = std::fs::remove_dir_all(&tmp);
                return Ok(Origin::Present);
            }
            Err(e) => return Err(io(e)),
        }
        let pfd = fs::open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| io(e.into()))?;
        fs::fsync(&pfd).map_err(|e| io(e.into()))?;
        Ok(Origin::Fresh)
    }

    /// A store over an existing directory, nothing classified.
    fn open_plain(dir: &Path) -> Result<Self> {
        let fd = fs::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| err(ErrorKind::Volume, format!("checkpoint dir: {e}")))?;
        Ok(Self {
            dir: Some(fd),
            memory: Mutex::default(),
            fail_writes: AtomicBool::new(false),
            fail_reads: AtomicU32::new(0),
            write_budget: AtomicU32::new(u32::MAX),
            fail_named_reads: Mutex::new(BTreeMap::new()),
            fail_named_writes: Mutex::new(BTreeMap::new()),
            late_failure: Mutex::new(None),
            origin: Origin::Present,
        })
    }

    /// Reads checkpoint `name` (`None` if it does not exist).
    ///
    /// # Errors
    /// I/O failures and corrupt (bad checksum) files.
    pub fn load(&self, name: &str) -> Result<Option<Vec<u8>>> {
        match self.load_classified(name) {
            Loaded::Missing => Ok(None),
            Loaded::Body(b) => Ok(Some(b)),
            Loaded::Corrupt => Err(err(
                ErrorKind::Volume,
                format!("checkpoint {name} is corrupt"),
            )),
            Loaded::Unreadable(e) => Err(e),
        }
    }

    /// Reads checkpoint `name`, telling a missing, a corrupt and an
    /// unreadable one apart ([`Loaded`]).
    #[must_use]
    pub fn load_classified(&self, name: &str) -> Loaded {
        let mut n = self.fail_reads.load(Ordering::Acquire);
        let injected = loop {
            let Some(left) = n.checked_sub(1) else {
                break false;
            };
            match self.fail_reads.compare_exchange_weak(
                n,
                left,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break true,
                Err(now) => n = now,
            }
        };
        let named = {
            let mut g = self
                .fail_named_reads
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match g.get_mut(name).filter(|n| **n > 0) {
                Some(n) => {
                    *n -= 1;
                    true
                }
                None => false,
            }
        };
        if injected || named {
            return Loaded::Unreadable(err(
                ErrorKind::Volume,
                format!("checkpoint {name}: injected read failure"),
            ));
        }
        let Some(dir) = &self.dir else {
            return self
                .memory
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .visible
                .get(name)
                .cloned()
                .map_or(Loaded::Missing, Loaded::Body);
        };
        let fd = match fs::openat(
            dir,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(e) if e == rk_mount::rustix::io::Errno::NOENT => return Loaded::Missing,
            Err(e) => {
                return Loaded::Unreadable(err(
                    ErrorKind::Volume,
                    format!("checkpoint {name}: {e}"),
                ));
            }
        };
        let mut raw = Vec::new();
        if let Err(e) = std::io::Read::read_to_end(&mut std::fs::File::from(fd), &mut raw) {
            return Loaded::Unreadable(err(ErrorKind::Volume, format!("checkpoint {name}: {e}")));
        }
        let Some(split) = raw.len().checked_sub(17) else {
            return Loaded::Corrupt;
        };
        let (body, sum) = raw.split_at(split);
        let want = core::str::from_utf8(sum)
            .ok()
            .and_then(|s| s.strip_suffix('\n'))
            .and_then(|s| u64::from_str_radix(s, 16).ok());
        if want != Some(fnv1a(body)) {
            return Loaded::Corrupt;
        }
        Loaded::Body(body.to_vec())
    }

    /// Durably renames checkpoint `name` to `aside` (kept, never read again
    /// by the kubelet): `renameat` then a directory `fsync`, which must
    /// succeed. A missing `name` is not an error.
    ///
    /// # Errors
    /// The rename or the directory `fsync` failed (`name` may then still be
    /// in place).
    pub fn set_aside(&self, name: &str, aside: &str) -> Result<()> {
        if self.write_injected(name) {
            return Err(err(
                ErrorKind::Volume,
                format!("checkpoint {name}: injected write failure"),
            ));
        }
        let Some(dir) = &self.dir else {
            let mut m = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(body) = m.visible.remove(name) {
                m.visible.insert(aside.to_owned(), body);
                m.before_sync.remove(name);
                m.before_sync.remove(aside);
            }
            return Ok(());
        };
        let io = |e: rk_mount::rustix::io::Errno| {
            err(
                ErrorKind::Volume,
                format!("checkpoint {name} -> {aside}: {e}"),
            )
        };
        match fs::renameat(dir, name, dir, aside) {
            Ok(()) => {}
            Err(e) if e == rk_mount::rustix::io::Errno::NOENT => return Ok(()),
            Err(e) => return Err(io(e)),
        }
        fs::fsync(dir).map_err(io)
    }

    /// Atomically replaces checkpoint `name` with `body` and durably `fsync`s
    /// the parent directory (propagating any `fsync` error).
    ///
    /// # Errors
    /// I/O failures (the previous content is then still in place, or on
    /// directory `fsync` failure the rename is not known durable).
    pub fn store(&self, name: &str, body: &[u8]) -> Result<()> {
        self.store_inner(name, body, true)
    }

    /// [`Self::store`], and the directory `fsync` that makes the rename
    /// durable must succeed too (state that must survive a power loss once
    /// the caller acts on it, e.g. device allocations before a container
    /// starts).
    ///
    /// # Errors
    /// As [`Self::store`], plus a failed directory `fsync` (the new content
    /// may then already be in place, but is not known durable).
    pub fn store_synced(&self, name: &str, body: &[u8]) -> Result<()> {
        self.store_inner(name, body, true)
    }

    /// `true` when backed by a real directory descriptor on disk (`false` for
    /// in-memory test doubles that perform no blocking syscalls).
    #[must_use]
    pub const fn is_disk_backed(&self) -> bool {
        self.dir.is_some()
    }

    /// [`Self::store_synced`] offloaded onto Tokio's blocking thread pool so
    /// async callers never run `fsync` on Tokio worker threads.
    ///
    /// # Errors
    /// As [`Self::store_synced`], or if the blocking task panics.
    pub async fn store_synced_async(
        self: &std::sync::Arc<Self>,
        name: &'static str,
        body: Vec<u8>,
    ) -> Result<()> {
        if !self.is_disk_backed() {
            return self.store_synced(name, &body);
        }
        let store = std::sync::Arc::clone(self);
        tokio::task::spawn_blocking(move || store.store_synced(name, &body))
            .await
            .map_err(|e| err(ErrorKind::Volume, format!("checkpoint {name} task: {e}")))?
    }

    fn store_inner(&self, name: &str, body: &[u8], strict: bool) -> Result<()> {
        if self.write_injected(name) {
            return Err(err(
                ErrorKind::Volume,
                format!("checkpoint {name}: injected write failure"),
            ));
        }
        let Some(dir) = &self.dir else {
            let mut m = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
            let before = m.visible.insert(name.to_owned(), body.to_vec());
            if strict {
                let mut fault = self
                    .late_failure
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some((_, left)) = fault.as_mut().filter(|(target, _)| target == name) {
                    if *left == 0 {
                        *fault = None;
                        m.before_sync.entry(name.to_owned()).or_insert(before);
                        return Err(err(
                            ErrorKind::Volume,
                            format!("checkpoint {name}: injected sync failure after install"),
                        ));
                    }
                    *left -= 1;
                }
            }
            m.before_sync.remove(name);
            return Ok(());
        };
        let io = |e: std::io::Error| err(ErrorKind::Volume, format!("checkpoint {name}: {e}"));
        let tmp = format!("{name}.tmp");
        let fd = fs::openat(
            dir,
            tmp.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| io(e.into()))?;
        let mut f = std::fs::File::from(fd);
        std::io::Write::write_all(&mut f, body).map_err(io)?;
        std::io::Write::write_all(&mut f, format!("{:016x}\n", fnv1a(body)).as_bytes())
            .map_err(io)?;
        f.sync_all().map_err(io)?;
        fs::renameat(dir, tmp.as_str(), dir, name).map_err(|e| io(e.into()))?;
        // Make the rename itself durable and propagate directory `fsync` errors.
        fs::fsync(dir).map_err(|e| io(e.into()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    /// Exclusively created temporary directory; removes only what this
    /// invocation created on drop and never deletes pre-existing paths.
    struct ScratchDir(std::path::PathBuf);

    impl ScratchDir {
        fn new(tag: &str) -> std::io::Result<Self> {
            Self::create_in(&std::env::temp_dir(), tag)
        }

        fn create_in(base: &std::path::Path, tag: &str) -> std::io::Result<Self> {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let pid = std::process::id();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            for attempt in 0..1024u64 {
                let n = SEQ.fetch_add(1, Ordering::Relaxed);
                let path = base.join(format!("rk-kubelet-ckpt-{tag}-{pid}-{nanos}-{n}-{attempt}"));
                match std::fs::create_dir(&path) {
                    Ok(()) => return Ok(Self(path)),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(e),
                }
            }
            Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "exhausted unique scratch directory names",
            ))
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _gone = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn round_trips_and_replaces_atomically() {
        let root = ScratchDir::new("rt").unwrap();
        let d = root.path().join("ckpt");
        let c = CheckpointDir::open(&d).unwrap();
        assert_eq!(c.load("state").unwrap(), None);
        c.store("state", b"one\n").unwrap();
        c.store("state", b"two\n").unwrap();
        // A second handle (a restarted kubelet) reads the last write.
        let c2 = CheckpointDir::open(&d).unwrap();
        assert_eq!(c2.load("state").unwrap().as_deref(), Some(&b"two\n"[..]));
        assert!(!d.join("state.tmp").exists(), "no temp file is left behind");
    }

    #[test]
    fn corrupt_or_truncated_checkpoints_are_rejected() {
        let root = ScratchDir::new("bad").unwrap();
        let d = root.path().join("ckpt");
        let c = CheckpointDir::open(&d).unwrap();
        c.store("state", b"payload\n").unwrap();
        let mut raw = std::fs::read(d.join("state")).unwrap();
        if let Some(b) = raw.first_mut() {
            *b ^= 0xff;
        }
        std::fs::write(d.join("state"), &raw).unwrap();
        assert!(c.load("state").is_err(), "flipped byte");
        std::fs::write(d.join("state"), b"x").unwrap();
        assert!(c.load("state").is_err(), "truncated");
    }

    #[test]
    fn a_symlinked_checkpoint_is_never_followed() {
        let root = ScratchDir::new("link").unwrap();
        let d = root.path().join("ckpt");
        let c = CheckpointDir::open(&d).unwrap();
        let outside = ScratchDir::new("link-target").unwrap();
        std::fs::write(outside.path().join("secret"), b"outside").unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret"), d.join("state")).unwrap();
        assert!(c.load("state").is_err(), "O_NOFOLLOW refuses the symlink");
        // A store replaces the link itself, never the file it points to.
        c.store("state", b"mine\n").unwrap();
        assert_eq!(
            std::fs::read(outside.path().join("secret")).unwrap(),
            b"outside"
        );
    }

    #[test]
    fn scratch_dir_creates_exclusively_and_only_cleans_its_own_dir() {
        let parent = ScratchDir::new("parent").unwrap();
        let sentinel_dir = parent.path().join("preexisting");
        std::fs::create_dir(&sentinel_dir).unwrap();
        std::fs::write(sentinel_dir.join("keep"), b"keep").unwrap();
        let a = ScratchDir::create_in(parent.path(), "same").unwrap();
        let b = ScratchDir::create_in(parent.path(), "same").unwrap();
        assert_ne!(a.path(), b.path());
        let a_path = a.path().to_path_buf();
        drop(a);
        assert!(!a_path.exists());
        assert!(b.path().exists());
        assert_eq!(std::fs::read(sentinel_dir.join("keep")).unwrap(), b"keep");
    }

    #[test]
    fn in_memory_store_round_trips() {
        let c = CheckpointDir::in_memory();
        assert_eq!(c.load("a").unwrap(), None);
        c.store("a", b"1").unwrap();
        assert_eq!(c.load("a").unwrap().as_deref(), Some(&b"1"[..]));
    }

    #[test]
    fn store_propagates_strict_dir_sync_failure() {
        let c = CheckpointDir::in_memory();
        c.fail_after_install("state", 0);
        let err = c
            .store("state", b"payload")
            .expect_err("store() must enforce strict dir fsync error propagation");
        assert!(err.to_string().contains("sync failure"), "{err}");
    }
}
