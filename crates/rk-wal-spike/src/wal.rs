//! Timer-free adaptive group commit over a ring of recycled, preallocated segments.
//!
//! **Batching rule (zero sleeps, zero timers):** an appender enqueues its record under the
//! state lock. If no durable write is in flight it becomes the *leader*: it takes everything
//! queued so far as one frame, releases the lock, performs one durable write, then publishes the
//! new durable index and wakes everyone. Records that arrive while that write is in flight
//! accumulate and are taken — all at once — by the next leader. The batch window is therefore
//! exactly the duration of the in-flight sync: a sparse writer pays one sync with no added delay,
//! and under a burst the batch size grows with disk latency (self-clocking, like Linux jbd2 /
//! PostgreSQL commit grouping without `commit_delay`).
//!
//! **Bounded frames:** the leader splits its queue into consecutive frames of at most
//! [`frame_payload_cap`] payload bytes (frames `<= min(1 MiB, segment_len - 4 KiB)`), so a
//! burst of large records never produces a frame that cannot fit a segment or exceeds the
//! [`MAX_FRAME_BYTES`](crate::frame::MAX_FRAME_BYTES) cap. A record larger than
//! [`max_single_record_len`] (which honours both caps, frame header and length prefix
//! included) is refused up front with a **non-sticky** `InvalidInput` (no index is consumed
//! and the WAL stays usable).
//!
//! **Open order (recover before mutate):** create the directory durably → take a
//! non-blocking exclusive `flock` on it (held for the writer's lifetime) → validate every
//! existing `seg-*.wal` (canonical name, regular file, not a symlink, exact `segment_len`, slot
//! inside the configured ring) → recover → refuse on [`Recovered::chain_break`] → only then
//! set NOCOW, create *missing* slots and write the next segment header.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read as _};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use crate::frame::{
    BLOCK, HeaderState, MAX_SEGMENT_LEN, SegmentHeader, classify_segment_header, encode_frame,
    encode_segment_header, frame_len_for, frame_payload_cap, max_frame_len, max_single_record_len,
    push_record, split_frame_payload,
};
use crate::io::{
    AlignedBuf, DirInfo, DurableFile, EffectiveNocow, SEGMENT_PREFIX, SEGMENT_SUFFIX, SegmentName,
    SyncMode, create_dir_durable, create_segment_file, dir_info_for, has_nocow, lock_exclusive,
    open_dir, open_regular_nofollow, parse_segment_name, reset_scratch, segment_path,
};
use crate::recovery::{Recovered, Recoverer, scan_segment};

/// The ADR-023 segment size.
pub const DEFAULT_SEGMENT_LEN: u64 = 64 << 20;

/// WAL configuration.
#[derive(Clone, Debug)]
pub struct WalConfig {
    /// WAL directory (created durably; marked `FS_NOCOW_FL` when `nocow`).
    pub dir: PathBuf,
    /// Bytes per segment (multiple of [`BLOCK`], `2 × BLOCK ..= MAX_SEGMENT_LEN`); ADR-023:
    /// 64 MiB. Must match the existing segments on reopen.
    pub segment_len: u64,
    /// Ring size (segments are recycled round-robin; `rk-wal` gates reuse on checkpoints).
    /// May grow on reopen (missing slots are created) but never shrink below an existing slot.
    pub segments: u32,
    /// Durable-write strategy (normally the probe's pick).
    pub mode: SyncMode,
    /// Request `FS_NOCOW_FL` on the directory (and set/clear it on newly created segments).
    pub nocow: bool,
}

impl WalConfig {
    /// ADR-023 defaults: 4 × 64 MiB NOCOW segments.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>, mode: SyncMode) -> Self {
        Self {
            dir: dir.into(),
            segment_len: DEFAULT_SEGMENT_LEN,
            segments: 4,
            mode,
            nocow: true,
        }
    }
}

/// Group-commit counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CommitStats {
    /// Leader rounds (one group-commit batch each; a batch is one or more frames).
    pub batches: u64,
    /// Durable frame writes (`>= batches`; a batch larger than the frame cap is split).
    pub frames: u64,
    /// Records committed.
    pub records: u64,
    /// Segment activations (initial + rolls); each costs one extra durable header write.
    pub activations: u64,
    /// Largest batch (records).
    pub max_batch: u32,
}

#[derive(Debug)]
struct State {
    pending: Vec<u8>,
    spare: Vec<u8>,
    pending_records: u32,
    pending_first: u64,
    next_index: u64,
    durable_index: u64,
    in_flight: bool,
    failed: Option<io::ErrorKind>,
    stats: CommitStats,
}

#[derive(Debug)]
struct Writer {
    files: Vec<DurableFile>,
    slot: u32,
    write_off: u64,
    epoch: u64,
    next_seq: u64,
    segment_len: u64,
    frame_payload_cap: usize,
    buf: AlignedBuf,
    activations: u64,
}

/// A group-committing WAL. `Sync`: share by reference (scoped threads) or `Arc`.
///
/// Holds an exclusive `flock` on the WAL directory for its whole lifetime: a second
/// [`Wal::open`] of the same directory (same or other process) fails with `WouldBlock`.
#[derive(Debug)]
pub struct Wal {
    state: Mutex<State>,
    cv: Condvar,
    writer: Mutex<Writer>,
    dir_info: DirInfo,
    recovered: Recovered,
    max_record: u64,
    _dir_lock: OwnedFd,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cold]
#[inline(never)]
fn invalid(kind: io::ErrorKind, msg: &'static str) -> io::Error {
    io::Error::new(kind, msg)
}

impl Wal {
    /// Opens (creating/preallocating as needed) and recovers the WAL, then **seals** the
    /// recovered tail and activates the next ring slot with a fresh epoch.
    ///
    /// Recovered record payloads are **not** retained (only [`Recovered::summary`]); use
    /// [`Self::open_with_records`] to receive them.
    ///
    /// Errors (nothing on disk is modified in any of these cases):
    /// * `InvalidInput` — bad config, an existing segment of the wrong length, a non-regular /
    ///   symlinked / non-canonical (including non-UTF-8) `seg-*.wal`, or a slot `>= segments`
    ///   (shrinking the ring);
    /// * `WouldBlock` — another writer holds the directory lock;
    /// * `InvalidData` — two slots are the same inode (hard links), or recovery found a chain
    ///   break or a corrupt segment header.
    pub fn open(cfg: &WalConfig) -> io::Result<Self> {
        Self::open_inner(cfg, false).map(|(w, _)| w)
    }

    /// [`Self::open`], also handing the recovered records to the caller (once; the WAL itself
    /// keeps only the summary, so the ring is never pinned twice in memory).
    pub fn open_with_records(cfg: &WalConfig) -> io::Result<(Self, Recovered)> {
        Self::open_inner(cfg, true)
    }

    fn open_inner(cfg: &WalConfig, keep_records: bool) -> io::Result<(Self, Recovered)> {
        if cfg.segments < 2
            || cfg.segment_len % BLOCK as u64 != 0
            || cfg.segment_len < 2 * BLOCK as u64
            || cfg.segment_len > MAX_SEGMENT_LEN
        {
            return Err(invalid(io::ErrorKind::InvalidInput, "invalid WAL config"));
        }
        create_dir_durable(&cfg.dir)?;
        let dir_fd = open_dir(&cfg.dir)?;
        lock_exclusive(&dir_fd)?;

        // Read-only phase: validate and recover before touching anything.
        let present = existing_slots(&cfg.dir, cfg)?;
        let recovered = recover_slots(&cfg.dir, cfg.segments, keep_records)?;
        if recovered.chain_break {
            return Err(invalid(
                io::ErrorKind::InvalidData,
                "WAL chain break or corrupt segment header; refusing to start (nothing modified)",
            ));
        }
        if recovered.next_index == 0 || recovered.next_seq == 0 {
            return Err(invalid(io::ErrorKind::InvalidData, "recovered index 0"));
        }

        // Mutation phase.
        let mut dir_info = dir_info_for(&dir_fd, cfg.nocow)?;
        let mut created = false;
        for (slot, &exists) in (0..cfg.segments).zip(&present) {
            if !exists {
                create_segment_atomically(&cfg.dir, slot, cfg.segment_len, cfg.nocow)?;
                created = true;
            }
        }
        if created {
            rustix::fs::fsync(&dir_fd)?;
        }
        let files = (0..cfg.segments)
            .map(|slot| DurableFile::open(&segment_path(&cfg.dir, slot), cfg.mode))
            .collect::<io::Result<Vec<_>>>()?;
        dir_info.segments_nocow = files
            .iter()
            .enumerate()
            .fold(EffectiveNocow::Unknown, |acc, (i, f)| {
                acc.merge(has_nocow(f.fd()), i == 0)
            });

        let start_slot = recovered.newest_slot.map_or(0, |s| (s + 1) % cfg.segments);
        let mut writer = Writer {
            files,
            slot: start_slot,
            write_off: 0,
            epoch: recovered.max_epoch,
            next_seq: recovered.next_seq,
            segment_len: cfg.segment_len,
            frame_payload_cap: frame_payload_cap(cfg.segment_len),
            buf: AlignedBuf::zeroed(crate::io::SCRATCH_KEEP),
            activations: 0,
        };
        writer.activate(start_slot, recovered.next_index)?;
        let state = State {
            pending: Vec::new(),
            spare: Vec::new(),
            pending_records: 0,
            pending_first: recovered.next_index,
            next_index: recovered.next_index,
            durable_index: recovered.next_index.saturating_sub(1),
            in_flight: false,
            failed: None,
            stats: CommitStats::default(),
        };
        let wal = Self {
            state: Mutex::new(state),
            cv: Condvar::new(),
            writer: Mutex::new(writer),
            dir_info,
            recovered: recovered.summary(),
            max_record: max_single_record_len(cfg.segment_len),
            _dir_lock: dir_fd,
        };
        Ok((wal, recovered))
    }

    /// Filesystem / NOCOW outcome of [`Self::open`] (with the effective per-inode NOCOW state).
    #[must_use]
    pub fn dir_info(&self) -> DirInfo {
        self.dir_info
    }

    /// What recovery found at open (summary: `records` is always empty).
    #[must_use]
    pub fn recovered(&self) -> &Recovered {
        &self.recovered
    }

    /// Largest record [`Self::append`] accepts ([`max_single_record_len`]).
    #[must_use]
    pub fn max_record_len(&self) -> u64 {
        self.max_record
    }

    /// `(pending capacity, spare capacity, writer buffer length)` — scratch-retention probe
    /// for the template-4 regression test.
    #[cfg(test)]
    pub(crate) fn scratch_sizes(&self) -> (usize, usize, usize) {
        let (p, s) = {
            let st = lock(&self.state);
            (st.pending.capacity(), st.spare.capacity())
        };
        (p, s, lock(&self.writer).buf.len())
    }

    /// Counters so far.
    #[must_use]
    pub fn stats(&self) -> CommitStats {
        let mut s = lock(&self.state).stats;
        s.activations = lock(&self.writer).activations;
        s
    }

    /// Appends one record and blocks until it is durable. Returns its log index.
    ///
    /// A record longer than [`Self::max_record_len`] fails with `InvalidInput` **without**
    /// consuming an index or poisoning the WAL. I/O failures are sticky.
    pub fn append(&self, record: &[u8]) -> io::Result<u64> {
        if record.len() as u64 > self.max_record {
            return Err(invalid(
                io::ErrorKind::InvalidInput,
                "record exceeds max_single_record_len",
            ));
        }
        let mut st = lock(&self.state);
        if let Some(kind) = st.failed {
            return Err(io::Error::from(kind));
        }
        let idx = st.next_index;
        let (Some(next), Some(count)) = (idx.checked_add(1), st.pending_records.checked_add(1))
        else {
            return Err(invalid(io::ErrorKind::InvalidInput, "log index exhausted"));
        };
        if push_record(&mut st.pending, record).is_none() {
            return Err(invalid(io::ErrorKind::InvalidInput, "record too long"));
        }
        if st.pending_records == 0 {
            st.pending_first = idx;
        }
        st.next_index = next;
        st.pending_records = count;
        loop {
            if st.durable_index >= idx {
                return Ok(idx);
            }
            if let Some(kind) = st.failed {
                return Err(io::Error::from(kind));
            }
            if st.in_flight {
                st = self.cv.wait(st).unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            st = self.lead(st);
        }
    }

    /// Leader path: take the whole queue, write it durably as one or more bounded frames with
    /// the state lock released, publish, wake all waiters. When the queue is drained, grown
    /// scratch buffers are released (`AGENTS.md` template 4).
    fn lead<'a>(&'a self, mut st: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        st.in_flight = true;
        let spare = std::mem::take(&mut st.spare);
        let mut payload = std::mem::replace(&mut st.pending, spare);
        let first = st.pending_first;
        let count = st.pending_records;
        st.pending_records = 0;
        drop(st);
        let mut w = lock(&self.writer);
        let res = w.commit_batch(&payload, first, count);
        reset_scratch(&mut payload);
        let mut st = lock(&self.state);
        st.in_flight = false;
        match res {
            Ok(frames) => {
                st.durable_index = first.saturating_add(u64::from(count)).saturating_sub(1);
                st.stats.batches += 1;
                st.stats.frames += frames;
                st.stats.records += u64::from(count);
                st.stats.max_batch = st.stats.max_batch.max(count);
            }
            Err(e) => st.failed = Some(e.kind()),
        }
        st.spare = payload;
        let drained = st.pending_records == 0;
        self.cv.notify_all();
        drop(st);
        if drained {
            w.buf.shrink_idle();
        }
        drop(w);
        lock(&self.state)
    }
}

impl Writer {
    /// Activates (recycles) `slot`: new epoch, durable segment header, frames start at block 1.
    fn activate(&mut self, slot: u32, base_index: u64) -> io::Result<()> {
        let epoch = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| invalid(io::ErrorKind::InvalidData, "epoch exhausted"))?;
        let header = SegmentHeader {
            epoch,
            slot,
            base_seq: self.next_seq,
            base_index,
            segment_len: self.segment_len,
        };
        let block = self
            .buf
            .as_mut_slice()
            .get_mut(..BLOCK)
            .ok_or(io::ErrorKind::InvalidInput)?;
        encode_segment_header(block, &header);
        let file = usize::try_from(slot)
            .ok()
            .and_then(|s| self.files.get(s))
            .ok_or(io::ErrorKind::InvalidInput)?;
        file.write_durable(self.buf.as_slice().get(..BLOCK).unwrap_or_default(), 0)?;
        self.epoch = epoch;
        self.slot = slot;
        self.write_off = BLOCK as u64;
        self.activations += 1;
        Ok(())
    }

    /// Writes a queued payload of `count` records as consecutive bounded frames. Returns the
    /// number of frames written.
    fn commit_batch(&mut self, payload: &[u8], first_index: u64, count: u32) -> io::Result<u64> {
        let mut rest = payload;
        let mut index = first_index;
        let mut left = count;
        let mut frames = 0u64;
        while !rest.is_empty() {
            let (bytes, n) = split_frame_payload(rest, self.frame_payload_cap)
                .filter(|&(_, n)| n <= left)
                .ok_or_else(|| invalid(io::ErrorKind::InvalidData, "malformed commit queue"))?;
            let (chunk, tail) = rest.split_at(bytes);
            self.commit_frame(chunk, index, n)?;
            index = index
                .checked_add(u64::from(n))
                .ok_or(io::ErrorKind::InvalidInput)?;
            left -= n;
            rest = tail;
            frames += 1;
        }
        if left != 0 {
            return Err(invalid(
                io::ErrorKind::InvalidData,
                "commit queue count mismatch",
            ));
        }
        Ok(frames)
    }

    fn commit_frame(&mut self, payload: &[u8], first_index: u64, count: u32) -> io::Result<()> {
        let flen = frame_len_for(payload.len())
            .filter(|&l| (l as u64) <= max_frame_len(self.segment_len))
            .ok_or_else(|| invalid(io::ErrorKind::InvalidInput, "frame exceeds frame cap"))?;
        if self.write_off + flen as u64 > self.segment_len {
            let next = (self.slot + 1) % u32::try_from(self.files.len()).unwrap_or(u32::MAX);
            self.activate(next, first_index)?;
        }
        self.buf.ensure(flen)?;
        let n = encode_frame(
            self.buf.as_mut_slice(),
            self.epoch,
            self.next_seq,
            first_index,
            count,
            payload,
        )
        .ok_or(io::ErrorKind::InvalidInput)?;
        let file = usize::try_from(self.slot)
            .ok()
            .and_then(|s| self.files.get(s))
            .ok_or(io::ErrorKind::InvalidInput)?;
        file.write_durable(
            self.buf.as_slice().get(..n).unwrap_or_default(),
            self.write_off,
        )?;
        self.write_off += n as u64;
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok(())
    }
}

/// Creates slot `slot` as `seg-NNNN.wal.tmp` (zero-filled, `fsync`ed) and renames it into
/// place with `RENAME_NOREPLACE`, so a crash mid-preallocation never leaves a short
/// `seg-NNNN.wal` that would fail validation on the next open. A leftover `.tmp` (ours, never
/// a recognised segment) is removed first.
fn create_segment_atomically(dir: &Path, slot: u32, len: u64, nocow: bool) -> io::Result<()> {
    let path = segment_path(dir, slot);
    let mut tmp = path.clone().into_os_string();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    create_segment_file(&tmp, len, nocow)?;
    let res = match rustix::fs::renameat_with(
        rustix::fs::CWD,
        &tmp,
        rustix::fs::CWD,
        &path,
        rustix::fs::RenameFlags::NOREPLACE,
    ) {
        Ok(()) => Ok(()),
        // Filesystems without RENAME_NOREPLACE: we hold the directory lock and validated the
        // slot as missing, so a plain rename after a final existence check is equivalent.
        Err(rustix::io::Errno::INVAL) if fs::symlink_metadata(&path).is_err() => {
            fs::rename(&tmp, &path)
        }
        Err(e) => Err(io::Error::from(e)),
    };
    if res.is_err() {
        // Best-effort cleanup of staged segment while propagating rename error.
        drop(fs::remove_file(&tmp));
    }
    res
}

/// Validates every existing `seg-*.wal` entry of `dir` against `cfg` (read-only) and returns
/// which slots exist.
///
/// Names are matched on raw bytes (`seg-` prefix, `.wal` suffix) **before** UTF-8 decoding, so
/// a non-UTF-8 entry such as `seg-\xFF.wal` is refused as non-canonical instead of silently
/// ignored. Every slot must be a distinct inode: two slots sharing `(st_dev, st_ino)` (hard
/// links) would make one activation overwrite another slot's log, so they are refused.
fn existing_slots(dir: &Path, cfg: &WalConfig) -> io::Result<Vec<bool>> {
    let mut present = vec![false; usize::try_from(cfg.segments).unwrap_or(0)];
    let mut inodes: BTreeSet<(u64, u64)> = BTreeSet::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let raw = name.as_bytes();
        if !(raw.starts_with(SEGMENT_PREFIX.as_bytes()) && raw.ends_with(SEGMENT_SUFFIX.as_bytes()))
        {
            continue;
        }
        let parsed = name
            .to_str()
            .and_then(parse_segment_name)
            .unwrap_or(SegmentName::NonCanonical);
        let SegmentName::Slot(slot) = parsed else {
            return Err(invalid(
                io::ErrorKind::InvalidInput,
                "non-canonical seg-*.wal name in WAL directory",
            ));
        };
        let Some(seen) = usize::try_from(slot).ok().and_then(|s| present.get_mut(s)) else {
            return Err(invalid(
                io::ErrorKind::InvalidInput,
                "existing segment beyond configured ring (shrinking `segments` is refused)",
            ));
        };
        let md = fs::symlink_metadata(entry.path())?;
        if !md.is_file() {
            return Err(invalid(
                io::ErrorKind::InvalidInput,
                "segment path is not a regular file (symlink/dir/device refused)",
            ));
        }
        if md.len() != cfg.segment_len {
            return Err(invalid(
                io::ErrorKind::InvalidInput,
                "existing segment length differs from segment_len",
            ));
        }
        if !inodes.insert((md.dev(), md.ino())) {
            return Err(invalid(
                io::ErrorKind::InvalidData,
                "two ring slots share one inode (hard-linked segments refused)",
            ));
        }
        *seen = true;
    }
    Ok(present)
}

/// Reads every slot file of `dir` and recovers the log, keeping record payloads.
///
/// Streaming: block 0 of each slot is classified first, then valid segments are read one at a
/// time in epoch order into a single reused buffer.
pub fn recover_dir(dir: &Path, segments: u32) -> io::Result<Recovered> {
    recover_slots(dir, segments, true)
}

fn recover_slots(dir: &Path, segments: u32, keep_records: bool) -> io::Result<Recovered> {
    let mut valid: Vec<(u64, u32)> = Vec::new();
    let mut corrupt = 0u32;
    let mut head = Vec::with_capacity(BLOCK);
    for slot in 0..segments {
        let f = match open_regular_nofollow(&segment_path(dir, slot)) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let len = f.metadata()?.len();
        head.clear();
        (&f).take(BLOCK as u64).read_to_end(&mut head)?;
        match classify_segment_header(&head) {
            HeaderState::Unused => {}
            HeaderState::Valid(h) if h.slot == slot && h.segment_len == len => {
                valid.push((h.epoch, slot));
            }
            HeaderState::Valid(_) | HeaderState::Corrupt => corrupt = corrupt.saturating_add(1),
        }
    }
    valid.sort_unstable();
    let max_epoch = valid.last().map_or(0, |v| v.0);
    let mut rec = Recoverer::new(max_epoch, corrupt, keep_records);
    let mut img = Vec::new();
    for &(_, slot) in &valid {
        img.clear();
        open_regular_nofollow(&segment_path(dir, slot))?.read_to_end(&mut img)?;
        let Some(scan) = scan_segment(&img) else {
            rec.mark_chain_break();
            break;
        };
        if !rec.feed(&scan) {
            break;
        }
    }
    Ok(rec.finish())
}
