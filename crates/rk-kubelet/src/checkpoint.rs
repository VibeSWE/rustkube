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

/// A checkpoint directory (or an in-memory stand-in).
#[derive(Debug)]
pub struct CheckpointDir {
    dir: Option<OwnedFd>,
    memory: Mutex<BTreeMap<String, Vec<u8>>>,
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
    /// NC shim (tests): this many next writes of the named checkpoint fail.
    fail_named_writes: Mutex<BTreeMap<String, u32>>,
    /// The directory existed before this process opened it
    /// ([`Self::existed`]).
    existed: bool,
}

/// NC shim: the r5 store origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Created by this process.
    Fresh,
    /// Present at open.
    Present,
    /// On tmpfs/ramfs.
    Volatile,
    /// In memory.
    Memory,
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

    /// An in-memory store standing for a checkpoint directory that already
    /// existed when it was opened ([`Self::existed`]; tests of the F-340
    /// full-wipe determination).
    #[must_use]
    pub fn in_memory_present() -> Self {
        Self::memory_store(true)
    }

    /// NC shim: r4 has no inventory marker; a present in-memory store is
    /// the closest stand-in for a fresh one.
    #[must_use]
    pub fn in_memory_fresh() -> Self {
        Self::memory_store(true)
    }

    fn memory_store(existed: bool) -> Self {
        Self {
            dir: None,
            memory: Mutex::new(BTreeMap::new()),
            fail_writes: AtomicBool::new(false),
            fail_reads: AtomicU32::new(0),
            write_budget: AtomicU32::new(u32::MAX),
            fail_named_reads: Mutex::new(BTreeMap::new()),
            fail_named_writes: Mutex::new(BTreeMap::new()),
            existed,
        }
    }

    /// The directory was present before this process opened it: its
    /// content (possibly nothing) is an inventory of the node's state. A
    /// directory this process had to create, and [`Self::in_memory`] (the
    /// non-durable default), are no inventory at all: an empty read from
    /// them proves nothing was lost.
    #[must_use]
    pub fn existed(&self) -> bool {
        self.existed
    }

    /// Fault injection (tests): the next `n` reads of checkpoint `name` are
    /// [`Loaded::Unreadable`].
    pub fn fail_reads_of(&self, name: &str, n: u32) {
        self.fail_named_reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned(), n);
    }

    /// NC shim (tests): the next `n` writes of checkpoint `name` fail.
    pub fn fail_writes_of(&self, name: &str, n: u32) {
        self.fail_named_writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned(), n);
    }

    fn named_write_injected(&self, name: &str) -> bool {
        let mut m = self
            .fail_named_writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match m.get_mut(name) {
            Some(n) if *n > 0 => {
                *n -= 1;
                true
            }
            _ => false,
        }
    }

    /// NC shim: where the store lives (r4 records only `existed`).
    #[must_use]
    pub fn origin(&self) -> Origin {
        let Some(fd) = self.dir.as_ref() else {
            return Origin::Memory;
        };
        let volatile = fs::fstatfs(fd).is_ok_and(|s| {
            #[allow(clippy::unnecessary_cast)]
            let t = s.f_type as i64;
            t == 0x0102_1994 || t == 0x8584_58f6
        });
        if volatile {
            Origin::Volatile
        } else if self.existed {
            Origin::Present
        } else {
            Origin::Fresh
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
    fn write_injected(&self) -> bool {
        if self.fail_writes.load(Ordering::Acquire) {
            return true;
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
    /// # Errors
    /// The directory cannot be created or opened.
    pub fn open(dir: &Path) -> Result<Self> {
        let existed = std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir());
        std::fs::create_dir_all(dir)
            .map_err(|e| err(ErrorKind::Volume, format!("checkpoint dir: {e}")))?;
        let fd = fs::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| err(ErrorKind::Volume, format!("checkpoint dir: {e}")))?;
        Ok(Self {
            dir: Some(fd),
            memory: Mutex::new(BTreeMap::new()),
            fail_writes: AtomicBool::new(false),
            fail_reads: AtomicU32::new(0),
            write_budget: AtomicU32::new(u32::MAX),
            fail_named_reads: Mutex::new(BTreeMap::new()),
            fail_named_writes: Mutex::new(BTreeMap::new()),
            existed,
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
        if self.named_write_injected(name) || self.write_injected() {
            return Err(err(
                ErrorKind::Volume,
                format!("checkpoint {name}: injected write failure"),
            ));
        }
        let Some(dir) = &self.dir else {
            let mut m = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(body) = m.remove(name) {
                m.insert(aside.to_owned(), body);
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

    /// Atomically replaces checkpoint `name` with `body`.
    ///
    /// # Errors
    /// I/O failures (the previous content is then still in place).
    pub fn store(&self, name: &str, body: &[u8]) -> Result<()> {
        self.store_inner(name, body, false)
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

    fn store_inner(&self, name: &str, body: &[u8], strict: bool) -> Result<()> {
        if self.named_write_injected(name) || self.write_injected() {
            return Err(err(
                ErrorKind::Volume,
                format!("checkpoint {name}: injected write failure"),
            ));
        }
        let Some(dir) = &self.dir else {
            self.memory
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(name.to_owned(), body.to_vec());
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
        // Make the rename itself durable (best effort unless `strict`).
        match fs::fsync(dir) {
            Err(e) if strict => Err(io(e.into())),
            _ => Ok(()),
        }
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
}
