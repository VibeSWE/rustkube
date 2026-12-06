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
use std::sync::atomic::{AtomicBool, Ordering};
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
        Self {
            dir: None,
            memory: Mutex::new(BTreeMap::new()),
            fail_writes: AtomicBool::new(false),
        }
    }

    /// Configures fault injection for [`Self::store`] calls (deterministic
    /// durability testing regardless of host permissions / root UID).
    pub fn set_fail_writes(&self, fail: bool) {
        self.fail_writes.store(fail, Ordering::Release);
    }

    /// Opens (creating it if needed, mode `0700`) the checkpoint directory.
    ///
    /// # Errors
    /// The directory cannot be created or opened.
    pub fn open(dir: &Path) -> Result<Self> {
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
        })
    }

    /// Reads checkpoint `name` (`None` if it does not exist).
    ///
    /// # Errors
    /// I/O failures and corrupt (bad checksum) files.
    pub fn load(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let Some(dir) = &self.dir else {
            return Ok(self
                .memory
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(name)
                .cloned());
        };
        let fd = match fs::openat(
            dir,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(e) if e == rk_mount::rustix::io::Errno::NOENT => return Ok(None),
            Err(e) => return Err(err(ErrorKind::Volume, format!("checkpoint {name}: {e}"))),
        };
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut std::fs::File::from(fd), &mut raw)
            .map_err(|e| err(ErrorKind::Volume, format!("checkpoint {name}: {e}")))?;
        let corrupt = || err(ErrorKind::Volume, format!("checkpoint {name} is corrupt"));
        let split = raw.len().checked_sub(17).ok_or_else(corrupt)?;
        let (body, sum) = raw.split_at(split);
        let want = core::str::from_utf8(sum)
            .ok()
            .and_then(|s| s.strip_suffix('\n'))
            .and_then(|s| u64::from_str_radix(s, 16).ok())
            .ok_or_else(corrupt)?;
        if want != fnv1a(body) {
            return Err(corrupt());
        }
        Ok(Some(body.to_vec()))
    }

    /// Atomically replaces checkpoint `name` with `body`.
    ///
    /// # Errors
    /// I/O failures (the previous content is then still in place).
    pub fn store(&self, name: &str, body: &[u8]) -> Result<()> {
        if self.fail_writes.load(Ordering::Acquire) {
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
        // Best effort: make the rename itself durable.
        let _synced = fs::fsync(dir).is_err();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("rk-kubelet-ckpt-{tag}-{}", std::process::id()));
        let _gone = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn round_trips_and_replaces_atomically() {
        let d = scratch("rt");
        let c = CheckpointDir::open(&d).unwrap();
        assert_eq!(c.load("state").unwrap(), None);
        c.store("state", b"one\n").unwrap();
        c.store("state", b"two\n").unwrap();
        // A second handle (a restarted kubelet) reads the last write.
        let c2 = CheckpointDir::open(&d).unwrap();
        assert_eq!(c2.load("state").unwrap().as_deref(), Some(&b"two\n"[..]));
        assert!(!d.join("state.tmp").exists(), "no temp file is left behind");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn corrupt_or_truncated_checkpoints_are_rejected() {
        let d = scratch("bad");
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
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_symlinked_checkpoint_is_never_followed() {
        let d = scratch("link");
        let c = CheckpointDir::open(&d).unwrap();
        let outside = scratch("link-target");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"outside").unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), d.join("state")).unwrap();
        assert!(c.load("state").is_err(), "O_NOFOLLOW refuses the symlink");
        // A store replaces the link itself, never the file it points to.
        c.store("state", b"mine\n").unwrap();
        assert_eq!(std::fs::read(outside.join("secret")).unwrap(), b"outside");
        std::fs::remove_dir_all(&d).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
    }

    #[test]
    fn in_memory_store_round_trips() {
        let c = CheckpointDir::in_memory();
        assert_eq!(c.load("a").unwrap(), None);
        c.store("a", b"1").unwrap();
        assert_eq!(c.load("a").unwrap().as_deref(), Some(&b"1"[..]));
    }
}
