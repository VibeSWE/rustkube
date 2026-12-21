//! Portable crash-safe kubelet checkpoints on non-Linux targets.
//!
//! Uses atomic temp-file write + `sync_all` + `rename` with the exact same
//! FNV-1a checksum framing as the Linux fd-pinned [`CheckpointDir`].

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, PoisonError};

use crate::error::{ErrorKind, Result, err};

/// Name of the F-340 inventory marker ([`CheckpointDir::open`]).
pub const INVENTORY_FILE: &str = "container_history_inventory";

/// How [`CheckpointDir::open`] found the checkpoint directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    /// Created fresh on persistent storage.
    Fresh,
    /// Already existed.
    Present,
    /// Volatile/tmpfs storage.
    Volatile,
    /// Filesystem type could not be verified.
    Unverified,
    /// In-memory stand-in.
    Memory,
}

/// Result of [`CheckpointDir::load_strict`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Loaded {
    /// File does not exist.
    Missing,
    /// Checksum verified.
    Body(Vec<u8>),
    /// Checksum invalid or truncated.
    Corrupt,
    /// I/O error reading the file.
    Unreadable(String),
}

/// Encodes the inventory marker payload.
#[must_use]
pub fn inventory_marker(origin: &str) -> String {
    format!("v1\norigin={origin}\n")
}

fn fnv1a(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn encode_framed(body: &[u8]) -> Vec<u8> {
    let sum = fnv1a(body);
    let mut out = Vec::with_capacity(body.len().saturating_add(17));
    out.extend_from_slice(body);
    let _ignored = write!(out, "{sum:016x}\n");
    out
}

fn decode_framed(raw: &[u8]) -> Option<Vec<u8>> {
    let without_nl = raw.strip_suffix(b"\n")?;
    if without_nl.len() < 16 {
        return None;
    }
    let split = without_nl.len() - 16;
    let (body, hex_sum) = without_nl.split_at(split);
    let hex_str = std::str::from_utf8(hex_sum).ok()?;
    let want = u64::from_str_radix(hex_str, 16).ok()?;
    (fnv1a(body) == want).then(|| body.to_vec())
}

fn valid_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(err(
            ErrorKind::Volume,
            format!("invalid checkpoint name {name:?}"),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn sync_parent_dir(dir: &Path) {
    if let Ok(d) = std::fs::File::open(dir) {
        let _ignored = d.sync_all().is_ok();
    }
}

#[cfg(not(unix))]
fn sync_parent_dir(_dir: &Path) {}

#[derive(Debug, Default)]
struct MemoryStore {
    visible: BTreeMap<String, Vec<u8>>,
}

/// A portable checkpoint directory (or an in-memory stand-in).
#[derive(Debug)]
pub struct CheckpointDir {
    dir: Option<PathBuf>,
    memory: Mutex<MemoryStore>,
    fail_writes: AtomicBool,
    fail_reads: AtomicU32,
    write_budget: AtomicU32,
    origin: Origin,
}

impl CheckpointDir {
    /// Opens or creates a checkpoint directory at `dir`.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] on I/O failure or if `dir` is a symlink.
    pub fn open(dir: &Path) -> Result<Self> {
        let io = |e: std::io::Error| err(ErrorKind::Volume, format!("checkpoint dir: {e}"));
        let existed = match std::fs::symlink_metadata(dir) {
            Ok(m) => {
                if m.file_type().is_symlink() || !m.file_type().is_dir() {
                    return Err(err(
                        ErrorKind::Volume,
                        format!("checkpoint dir {} is not a real directory", dir.display()),
                    ));
                }
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(dir).map_err(io)?;
                false
            }
            Err(e) => return Err(io(e)),
        };
        let store = Self {
            dir: Some(dir.to_path_buf()),
            memory: Mutex::default(),
            fail_writes: AtomicBool::new(false),
            fail_reads: AtomicU32::new(0),
            write_budget: AtomicU32::new(u32::MAX),
            origin: if existed {
                Origin::Present
            } else {
                Origin::Unverified
            },
        };
        if !existed {
            let _ignored = store.store_synced(INVENTORY_FILE, inventory_marker("fresh").as_bytes());
        }
        Ok(store)
    }

    /// Creates an in-memory checkpoint store.
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            dir: None,
            memory: Mutex::default(),
            fail_writes: AtomicBool::new(false),
            fail_reads: AtomicU32::new(0),
            write_budget: AtomicU32::new(u32::MAX),
            origin: Origin::Memory,
        }
    }

    /// Whether this store is backed by a filesystem directory.
    #[must_use]
    pub const fn is_disk_backed(&self) -> bool {
        self.dir.is_some()
    }

    /// How the directory was opened.
    #[must_use]
    pub const fn origin(&self) -> Origin {
        self.origin
    }

    /// Alias of [`Self::load_strict`] matching the Linux checkpoint API.
    #[must_use]
    pub fn load_classified(&self, name: &str) -> Loaded {
        self.load_strict(name)
    }

    /// Moves `name` aside to `aside` (used during corrupt-checkpoint recovery).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] on invalid names or rename failure.
    pub fn set_aside(&self, name: &str, aside: &str) -> Result<()> {
        valid_name(name)?;
        valid_name(aside)?;
        match &self.dir {
            None => {
                let aside_key = aside.to_owned();
                let mut guard = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(v) = guard.visible.remove(name) {
                    guard.visible.insert(aside_key, v);
                }
                Ok(())
            }
            Some(dir) => {
                let src = dir.join(name);
                let dst = dir.join(aside);
                // PERF-ALLOW(unfsynced-dir-rename): portable non-Linux recovery path; Linux uses fd-pinned `CheckpointDir` with parent dir fsync, and parent dir is synced below on Unix.
                match std::fs::rename(&src, &dst) {
                    Ok(()) => {
                        sync_parent_dir(dir);
                        Ok(())
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(err(
                        ErrorKind::Volume,
                        format!("set aside checkpoint {name:?} -> {aside:?}: {e}"),
                    )),
                }
            }
        }
    }

    /// Loads and verifies `name`, returning `Ok(None)` when absent or corrupt.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] on read error.
    pub fn load(&self, name: &str) -> Result<Option<Vec<u8>>> {
        match self.load_strict(name) {
            Loaded::Missing | Loaded::Corrupt => Ok(None),
            Loaded::Body(b) => Ok(Some(b)),
            Loaded::Unreadable(msg) => Err(err(ErrorKind::Volume, msg)),
        }
    }

    /// Loads and strictly classifies `name`.
    #[must_use]
    pub fn load_strict(&self, name: &str) -> Loaded {
        if valid_name(name).is_err() {
            return Loaded::Unreadable(format!("invalid checkpoint name {name:?}"));
        }
        let reads = self.fail_reads.load(Ordering::Relaxed);
        if reads > 0 {
            let _ = self.fail_reads.compare_exchange(
                reads,
                reads - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
            return Loaded::Unreadable("injected read failure".to_owned());
        }
        let raw = match &self.dir {
            None => {
                let guard = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
                match guard.visible.get(name) {
                    Some(v) => v.clone(),
                    None => return Loaded::Missing,
                }
            }
            Some(dir) => {
                let path = dir.join(name);
                match std::fs::symlink_metadata(&path) {
                    Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
                        return Loaded::Unreadable(format!(
                            "checkpoint {name:?} is not a regular file"
                        ));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Loaded::Missing,
                    Err(e) => return Loaded::Unreadable(format!("stat checkpoint {name:?}: {e}")),
                }
                match std::fs::read(&path) {
                    Ok(b) => b,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Loaded::Missing,
                    Err(e) => return Loaded::Unreadable(format!("read checkpoint {name:?}: {e}")),
                }
            }
        };
        match decode_framed(&raw) {
            Some(body) => Loaded::Body(body),
            None => Loaded::Corrupt,
        }
    }

    /// Stores `body` atomically under `name`.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] on I/O failure or injected failure.
    pub fn store(&self, name: &str, body: &[u8]) -> Result<()> {
        self.store_synced(name, body)
    }

    /// Stores and `fsync`s `body` atomically under `name`.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] on I/O failure or injected failure.
    pub fn store_synced(&self, name: &str, body: &[u8]) -> Result<()> {
        valid_name(name)?;
        if self.fail_writes.load(Ordering::Relaxed) {
            return Err(err(ErrorKind::Volume, "injected write failure"));
        }
        let budget = self.write_budget.load(Ordering::Relaxed);
        if budget == 0 {
            return Err(err(ErrorKind::Volume, "write budget exhausted"));
        }
        if budget != u32::MAX {
            let _ = self.write_budget.compare_exchange(
                budget,
                budget - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
        let framed = encode_framed(body);
        match &self.dir {
            None => {
                let key = name.to_owned();
                let mut guard = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
                guard.visible.insert(key, framed);
                Ok(())
            }
            Some(dir) => {
                let tmp = dir.join(format!("{name}.tmp"));
                let dst = dir.join(name);
                let io = |e: std::io::Error| {
                    err(ErrorKind::Volume, format!("write checkpoint {name:?}: {e}"))
                };
                let mut file = std::fs::File::create(&tmp).map_err(io)?;
                file.write_all(&framed).map_err(io)?;
                file.sync_all().map_err(io)?;
                drop(file);
                // PERF-ALLOW(unfsynced-dir-rename): portable non-Linux store; Linux uses fd-pinned `CheckpointDir`, and parent dir is synced below on Unix.
                std::fs::rename(&tmp, &dst).map_err(io)?;
                sync_parent_dir(dir);
                Ok(())
            }
        }
    }

    /// Removes `name` if present.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] on I/O failure.
    pub fn remove(&self, name: &str) -> Result<()> {
        valid_name(name)?;
        match &self.dir {
            None => {
                let mut guard = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
                guard.visible.remove(name);
                Ok(())
            }
            Some(dir) => {
                let dst = dir.join(name);
                match std::fs::remove_file(&dst) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(err(
                        ErrorKind::Volume,
                        format!("remove checkpoint {name:?}: {e}"),
                    )),
                }
            }
        }
    }
}
