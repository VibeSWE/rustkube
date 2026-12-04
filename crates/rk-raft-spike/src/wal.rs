//! Shared real-disk `fdatasync` WAL with adaptive group-commit batching, CRC32C framing,
//! crash recovery with torn-tail truncation, partial-write rollback, and injectable faults.
//!
//! Both `openraft` and `raft-rs` benchmarks write through this identical [`AsyncDiskWal`] so
//! latency differences come solely from consensus pipelining rather than storage code.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// WAL frame header size in bytes: `[len: u32 LE][crc32c: u32 LE]`.
pub const WAL_HEADER_LEN: usize = 8;

/// Maximum single WAL record payload size accepted during framing and recovery (64 MiB).
pub const MAX_WAL_RECORD_LEN: usize = 64 * 1024 * 1024;

const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0x82f6_3b78
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// Continues a Castagnoli CRC32C computation. Start with `0`.
#[must_use]
pub fn crc32c_append(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in data {
        c = CRC32C_TABLE[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

/// Computes Castagnoli CRC32C of `data`.
#[must_use]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_append(0, data)
}

#[inline]
fn record_crc32c(len: u32, payload: &[u8]) -> u32 {
    crc32c_append(crc32c(&len.to_le_bytes()), payload)
}

/// One framed WAL batch submitted to the background flusher thread.
struct WalJob {
    /// Pre-framed bytes (`[len: u32 LE][crc32c: u32 LE][payload]` per record).
    bytes: Vec<u8>,
    /// Completion notifier fired only after `File::sync_data()` (`fdatasync`) finishes.
    done: tokio::sync::oneshot::Sender<Result<u64, String>>,
}

/// Result of recovering an existing WAL file via [`AsyncDiskWal::open_or_recover`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WalRecovery {
    /// All CRC32C-verified payload records recovered in order.
    pub records: Vec<Vec<u8>>,
    /// Byte offset of the end of the last valid record (new append position).
    pub valid_bytes: u64,
    /// Number of torn or corrupted trailing bytes truncated from the file.
    pub truncated_tail_bytes: u64,
}

/// Shared fault-injection and telemetry handle for a single node's WAL.
#[derive(Debug)]
pub struct WalControl {
    /// Injected per-`fdatasync` stall in milliseconds (`0` = healthy disk, `200` = NVMe stall).
    stall_ms: AtomicU64,
    /// When `true`, every WAL write fails with simulated `EIO` (`errno 5`) and rolls back.
    inject_eio: AtomicBool,
    /// Total `fdatasync` calls completed.
    sync_count: AtomicU64,
    /// Total WAL bytes durably written.
    bytes_written: AtomicU64,
    /// Number of flushes where a non-zero disk stall was injected.
    stalls_injected: AtomicU64,
    /// Number of flushes rejected due to injected `EIO`.
    eio_injected: AtomicU64,
    /// Permanently set to `true` if a WAL rollback (`set_len` or `seek`) fails.
    poisoned: AtomicBool,
    /// Monotonic flush sequence number.
    flush_seq: AtomicU64,
}

impl WalControl {
    /// Creates a healthy (zero-stall, zero-fault) control handle.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Sets the per-`fdatasync` artificial stall duration in milliseconds.
    pub fn set_stall_ms(&self, ms: u64) {
        self.stall_ms.store(ms, Ordering::Release);
    }

    /// Returns the currently configured stall in milliseconds.
    #[must_use]
    pub fn stall_ms(&self) -> u64 {
        self.stall_ms.load(Ordering::Acquire)
    }

    /// Enables or disables simulated `EIO` write/sync failures for durability testing.
    pub fn set_inject_eio(&self, enabled: bool) {
        self.inject_eio.store(enabled, Ordering::Release);
    }

    /// Returns whether simulated `EIO` injection is currently enabled.
    #[must_use]
    pub fn inject_eio(&self) -> bool {
        self.inject_eio.load(Ordering::Acquire)
    }

    /// Total `fdatasync` syscalls completed.
    #[must_use]
    pub fn sync_count(&self) -> u64 {
        self.sync_count.load(Ordering::Acquire)
    }

    /// Total bytes durably written to the WAL file.
    #[must_use]
    pub fn bytes_written(&self) -> u64 {
        self.bytes_written.load(Ordering::Acquire)
    }

    /// Number of flushes that experienced an injected stall.
    #[must_use]
    pub fn stalls_injected(&self) -> u64 {
        self.stalls_injected.load(Ordering::Acquire)
    }

    /// Number of flushes that failed due to injected `EIO`.
    #[must_use]
    pub fn eio_injected(&self) -> u64 {
        self.eio_injected.load(Ordering::Acquire)
    }

    /// Returns `true` if the WAL worker permanently poisoned itself after a rollback failure.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::Acquire)
    }
}

impl Default for WalControl {
    fn default() -> Self {
        Self {
            stall_ms: AtomicU64::new(0),
            inject_eio: AtomicBool::new(false),
            sync_count: AtomicU64::new(0),
            bytes_written: AtomicU64::new(0),
            stalls_injected: AtomicU64::new(0),
            eio_injected: AtomicU64::new(0),
            poisoned: AtomicBool::new(false),
            flush_seq: AtomicU64::new(0),
        }
    }
}

struct WalRuntime {
    tx: Option<SyncSender<WalJob>>,
    worker: Option<JoinHandle<()>>,
}

/// Dedicated-thread real-disk WAL with adaptive group commit (`File::sync_data` = `fdatasync`).
///
/// Sparse single writes flush immediately with zero artificial batch timer; concurrent bursts
/// arriving while a `fdatasync` is already in flight coalesce automatically into the next single
/// `write_all` + `fdatasync`.
pub struct AsyncDiskWal {
    runtime: Mutex<WalRuntime>,
    control: Arc<WalControl>,
    path: PathBuf,
}

impl std::fmt::Debug for AsyncDiskWal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsyncDiskWal")
            .field("path", &self.path)
            .field("control", &self.control)
            .finish()
    }
}

impl AsyncDiskWal {
    /// Opens (creating and truncating) `path` for a fresh WAL and spawns the dedicated flusher.
    pub fn open(path: impl AsRef<Path>, control: Arc<WalControl>) -> io::Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&path_buf)?;
        Self::spawn_from_file(path_buf, file, 0, control)
    }

    /// Opens an existing WAL without truncating valid records, verifies every frame's CRC32C,
    /// truncates any torn or corrupted tail via `set_len(last_good_offset)` + `sync_data()`,
    /// and spawns the dedicated flusher positioned at `last_good_offset`.
    pub fn open_or_recover(
        path: impl AsRef<Path>,
        control: Arc<WalControl>,
    ) -> io::Result<(Self, WalRecovery)> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path_buf)?;

        let recovery = recover_and_truncate_file(&mut file)?;
        control
            .bytes_written
            .fetch_add(recovery.valid_bytes, Ordering::Relaxed);
        let wal = Self::spawn_from_file(path_buf, file, recovery.valid_bytes, control)?;
        Ok((wal, recovery))
    }

    fn spawn_from_file(
        path: PathBuf,
        file: File,
        initial_offset: u64,
        control: Arc<WalControl>,
    ) -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel::<WalJob>(1024);
        let worker_ctl = Arc::clone(&control);
        let worker = thread::Builder::new()
            .name("rk-raft-wal".to_owned())
            .stack_size(256 * 1024)
            .spawn(move || wal_worker_loop(file, initial_offset, &rx, &worker_ctl))?;

        Ok(Self {
            runtime: Mutex::new(WalRuntime {
                tx: Some(tx),
                worker: Some(worker),
            }),
            control,
            path,
        })
    }

    fn lock_runtime(&self) -> std::sync::MutexGuard<'_, WalRuntime> {
        self.runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Returns the shared fault/telemetry control handle.
    #[must_use]
    pub fn control(&self) -> Arc<WalControl> {
        Arc::clone(&self.control)
    }

    /// Returns the WAL file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Enqueues `payload` for durable write + `fdatasync` and returns a oneshot receiver that
    /// resolves once the bytes are durably synced on disk.
    pub fn submit(&self, payload: &[u8]) -> tokio::sync::oneshot::Receiver<Result<u64, String>> {
        match frame_record(payload) {
            Ok(framed) => self.submit_framed(framed),
            Err(err) => {
                let (done_tx, done_rx) = tokio::sync::oneshot::channel();
                let _ = done_tx.send(Err(err));
                done_rx
            }
        }
    }

    /// Enqueues pre-framed bytes for durable write + `fdatasync`.
    pub fn submit_framed(
        &self,
        bytes: Vec<u8>,
    ) -> tokio::sync::oneshot::Receiver<Result<u64, String>> {
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let tx = self.lock_runtime().tx.clone();
        if let Some(tx) = tx {
            let job = WalJob {
                bytes,
                done: done_tx,
            };
            match tx.try_send(job) {
                Ok(()) => {}
                Err(TrySendError::Full(job)) => {
                    let _ = job.done.send(Err("wal queue full".to_owned()));
                }
                Err(TrySendError::Disconnected(job)) => {
                    let _ = job.done.send(Err("wal worker stopped".to_owned()));
                }
            }
        } else {
            let _ = done_tx.send(Err("wal closed".to_owned()));
        }
        done_rx
    }

    /// Submits `payload` and awaits durable `fdatasync` completion.
    pub async fn append_and_sync(&self, payload: &[u8]) -> Result<u64, String> {
        let rx = self.submit(payload);
        rx.await
            .map_err(|_| "wal completion channel dropped".to_owned())?
    }

    /// Cleanly stops the background WAL flusher thread without blocking a Tokio worker thread.
    pub async fn shutdown(&self) {
        let handle = {
            let mut g = self.lock_runtime();
            g.tx.take();
            g.worker.take()
        };
        if let Some(handle) = handle {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = handle.join();
            })
            .await;
        }
    }
}

impl Drop for AsyncDiskWal {
    fn drop(&mut self) {
        let handle = {
            let mut g = self.lock_runtime();
            g.tx.take();
            g.worker.take()
        };
        // Avoid blocking a Tokio runtime worker inside `Drop::join` if the caller forgot
        // `wal.shutdown().await`; outside a Tokio runtime, join synchronously.
        if let Some(handle) = handle {
            if tokio::runtime::Handle::try_current().is_err() {
                let _ = handle.join();
            }
        }
    }
}

/// Frames a single payload with `[len: u32 LE][crc32c: u32 LE][payload]`.
///
/// Fails cleanly if `payload.len()` exceeds `MAX_WAL_RECORD_LEN` or `u32::MAX`.
pub fn frame_record(payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(WAL_HEADER_LEN.saturating_add(payload.len()));
    append_framed_record(&mut out, payload)?;
    Ok(out)
}

/// Appends a framed record (`[len: u32 LE][crc32c: u32 LE][payload]`) into `out`.
///
/// Fails cleanly on `u32` length overflow or if `payload.len() > MAX_WAL_RECORD_LEN`.
pub fn append_framed_record(out: &mut Vec<u8>, payload: &[u8]) -> Result<(), String> {
    let len = checked_record_len(payload.len())?;
    let csum = record_crc32c(len, payload);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&csum.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

fn checked_record_len(byte_len: usize) -> Result<u32, String> {
    if byte_len > MAX_WAL_RECORD_LEN {
        return Err(format!(
            "wal record length {byte_len} exceeds MAX_WAL_RECORD_LEN ({MAX_WAL_RECORD_LEN})"
        ));
    }
    u32::try_from(byte_len).map_err(|_| format!("wal record length {byte_len} overflows u32"))
}

fn recover_and_truncate_file(file: &mut File) -> io::Result<WalRecovery> {
    let file_len = file.metadata()?.len();
    file.seek(SeekFrom::Start(0))?;

    let mut records = Vec::new();
    let mut offset: u64 = 0;

    while offset < file_len {
        let remaining = file_len - offset;
        if remaining < WAL_HEADER_LEN as u64 {
            break;
        }
        let mut hdr = [0u8; WAL_HEADER_LEN];
        file.read_exact(&mut hdr)?;
        let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let expected_crc = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);

        let len_usize = len as usize;
        if len_usize > MAX_WAL_RECORD_LEN {
            break;
        }
        let total_frame = (WAL_HEADER_LEN as u64).saturating_add(u64::from(len));
        if remaining < total_frame {
            break;
        }

        let mut payload = vec![0u8; len_usize];
        file.read_exact(&mut payload)?;
        if record_crc32c(len, &payload) != expected_crc {
            break;
        }
        records.push(payload);
        offset = offset.saturating_add(total_frame);
    }

    let truncated_tail_bytes = file_len.saturating_sub(offset);
    if truncated_tail_bytes > 0 {
        file.set_len(offset)?;
        file.sync_data()?;
    }
    file.seek(SeekFrom::Start(offset))?;

    Ok(WalRecovery {
        records,
        valid_bytes: offset,
        truncated_tail_bytes,
    })
}

trait WalBackend: Send + 'static {
    fn wal_write_all(&mut self, data: &[u8]) -> io::Result<()>;
    fn wal_sync_data(&mut self) -> io::Result<()>;
    fn wal_set_len(&mut self, size: u64) -> io::Result<()>;
    fn wal_seek_start(&mut self, pos: u64) -> io::Result<u64>;
}

impl WalBackend for File {
    fn wal_write_all(&mut self, data: &[u8]) -> io::Result<()> {
        Write::write_all(self, data)
    }

    fn wal_sync_data(&mut self) -> io::Result<()> {
        File::sync_data(self)
    }

    fn wal_set_len(&mut self, size: u64) -> io::Result<()> {
        File::set_len(self, size)
    }

    fn wal_seek_start(&mut self, pos: u64) -> io::Result<u64> {
        Seek::seek(self, SeekFrom::Start(pos))
    }
}

fn wal_worker_loop<B: WalBackend>(
    mut file: B,
    mut last_good_offset: u64,
    rx: &Receiver<WalJob>,
    ctl: &WalControl,
) {
    let mut batch_buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut waiters: Vec<tokio::sync::oneshot::Sender<Result<u64, String>>> =
        Vec::with_capacity(64);
    let mut poisoned = false;

    while let Ok(first) = rx.recv() {
        batch_buf.clear();
        waiters.clear();
        batch_buf.extend_from_slice(&first.bytes);
        waiters.push(first.done);

        // Adaptive group-commit: drain everything already queued while previous sync ran.
        while let Ok(next) = rx.try_recv() {
            batch_buf.extend_from_slice(&next.bytes);
            waiters.push(next.done);
            if batch_buf.len() >= 1024 * 1024 {
                break;
            }
        }

        let res = if poisoned {
            Err("wal permanently poisoned after rollback failure".to_owned())
        } else {
            write_and_fdatasync(
                &mut file,
                &mut last_good_offset,
                &mut poisoned,
                &batch_buf,
                ctl,
            )
        };
        for tx in waiters.drain(..) {
            let _ = tx.send(res.clone());
        }
    }
}

fn rollback_file<B: WalBackend>(file: &mut B, last_good_offset: u64) -> io::Result<()> {
    file.wal_set_len(last_good_offset)?;
    file.wal_seek_start(last_good_offset)?;
    Ok(())
}

fn rollback_or_poison<B: WalBackend>(
    file: &mut B,
    last_good_offset: u64,
    poisoned: &mut bool,
    ctl: &WalControl,
    primary_err: String,
) -> String {
    if let Err(rb_err) = rollback_file(file, last_good_offset) {
        *poisoned = true;
        ctl.poisoned.store(true, Ordering::Release);
        format!("{primary_err}; wal rollback failed (WAL permanently poisoned): {rb_err}")
    } else {
        primary_err
    }
}

fn write_and_fdatasync<B: WalBackend>(
    file: &mut B,
    last_good_offset: &mut u64,
    poisoned: &mut bool,
    data: &[u8],
    ctl: &WalControl,
) -> Result<u64, String> {
    if *poisoned {
        return Err("wal permanently poisoned after rollback failure".to_owned());
    }

    if ctl.inject_eio.load(Ordering::Acquire) {
        ctl.eio_injected.fetch_add(1, Ordering::Relaxed);
        let err = io::Error::from_raw_os_error(5);
        return Err(rollback_or_poison(
            file,
            *last_good_offset,
            poisoned,
            ctl,
            format!("wal EIO injected: {err}"),
        ));
    }

    if let Err(err) = file.wal_write_all(data) {
        return Err(rollback_or_poison(
            file,
            *last_good_offset,
            poisoned,
            ctl,
            format!("wal write_all failed: {err}"),
        ));
    }

    let stall_ms = ctl.stall_ms.load(Ordering::Acquire);
    if stall_ms > 0 {
        ctl.stalls_injected.fetch_add(1, Ordering::Relaxed);
        thread::sleep(Duration::from_millis(stall_ms));
    }

    if ctl.inject_eio.load(Ordering::Acquire) {
        ctl.eio_injected.fetch_add(1, Ordering::Relaxed);
        let err = io::Error::from_raw_os_error(5);
        return Err(rollback_or_poison(
            file,
            *last_good_offset,
            poisoned,
            ctl,
            format!("wal EIO injected during fdatasync: {err}"),
        ));
    }

    if let Err(err) = file.wal_sync_data() {
        return Err(rollback_or_poison(
            file,
            *last_good_offset,
            poisoned,
            ctl,
            format!("wal fdatasync failed: {err}"),
        ));
    }

    *last_good_offset = last_good_offset.saturating_add(data.len() as u64);
    ctl.bytes_written
        .fetch_add(data.len() as u64, Ordering::Relaxed);
    ctl.sync_count.fetch_add(1, Ordering::Relaxed);
    let seq = ctl.flush_seq.fetch_add(1, Ordering::AcqRel) + 1;
    Ok(seq)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;
    use proptest::prelude::*;
    use std::sync::atomic::AtomicU64;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    fn unique_wal_path(tag: &str) -> PathBuf {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("rk-wal-unit-{tag}-{}-{id}.wal", std::process::id()))
    }

    #[test]
    fn crc32c_standard_check_vector() {
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        assert_eq!(crc32c(b""), 0);
    }

    #[test]
    fn checked_record_len_rejects_overflow() {
        assert!(checked_record_len(MAX_WAL_RECORD_LEN).is_ok());
        assert!(checked_record_len(MAX_WAL_RECORD_LEN + 1).is_err());
        assert!(checked_record_len(usize::MAX).is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn wal_open_or_recover_truncates_torn_and_corrupted_tails() {
        let path = unique_wal_path("recover");
        let ctl = WalControl::new();
        let wal = AsyncDiskWal::open(&path, Arc::clone(&ctl)).expect("open wal");
        wal.append_and_sync(b"rec-1").await.expect("rec-1");
        wal.append_and_sync(b"rec-2-payload").await.expect("rec-2");
        let durable_bytes = ctl.bytes_written();
        wal.shutdown().await;

        // Append a torn trailing frame (half of a valid record).
        let mut torn = frame_record(b"rec-3-will-be-torn").expect("frame");
        torn.truncate(torn.len() / 2);
        {
            let mut f = OpenOptions::new().append(true).open(&path).expect("reopen");
            f.write_all(&torn).expect("write torn");
            f.sync_data().expect("sync torn");
        }

        let ctl2 = WalControl::new();
        let (wal2, rec) = AsyncDiskWal::open_or_recover(&path, Arc::clone(&ctl2)).expect("recover");
        assert_eq!(
            rec.records,
            vec![b"rec-1".to_vec(), b"rec-2-payload".to_vec()]
        );
        assert_eq!(rec.valid_bytes, durable_bytes);
        assert_eq!(rec.truncated_tail_bytes, torn.len() as u64);

        // Append after recovery must succeed and persist cleanly across another reopen.
        wal2.append_and_sync(b"rec-after-recover")
            .await
            .expect("rec-3");
        wal2.shutdown().await;

        // Flip a bit in the 3rd record's payload and verify CRC32C detects and truncates it.
        {
            let mut raw = std::fs::read(&path).expect("read wal");
            let last_idx = raw.len() - 1;
            raw[last_idx] ^= 0x01;
            std::fs::write(&path, &raw).expect("corrupt wal");
        }

        let ctl3 = WalControl::new();
        let (wal3, rec3) =
            AsyncDiskWal::open_or_recover(&path, Arc::clone(&ctl3)).expect("recover corrupt");
        assert_eq!(
            rec3.records,
            vec![b"rec-1".to_vec(), b"rec-2-payload".to_vec()]
        );
        assert!(rec3.truncated_tail_bytes > 0);
        wal3.shutdown().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn wal_eio_rolls_back_and_preserves_prior_records() {
        let path = unique_wal_path("eio");
        let ctl = WalControl::new();
        let wal = AsyncDiskWal::open(&path, Arc::clone(&ctl)).expect("open");
        wal.append_and_sync(b"good-1").await.expect("good-1");

        ctl.set_inject_eio(true);
        let err = wal.append_and_sync(b"must-fail").await;
        assert!(err.is_err(), "EIO write must fail");
        assert_eq!(ctl.eio_injected(), 1);
        ctl.set_inject_eio(false);

        wal.append_and_sync(b"good-2").await.expect("good-2");
        wal.shutdown().await;

        let ctl2 = WalControl::new();
        let (wal2, rec) = AsyncDiskWal::open_or_recover(&path, ctl2).expect("recover");
        assert_eq!(rec.records, vec![b"good-1".to_vec(), b"good-2".to_vec()]);
        assert_eq!(rec.truncated_tail_bytes, 0);
        wal2.shutdown().await;
        let _ = std::fs::remove_file(&path);
    }

    struct MockRollbackFailBackend {
        fail_write: Arc<AtomicBool>,
        fail_set_len: Arc<AtomicBool>,
        fail_seek: Arc<AtomicBool>,
        write_calls: Arc<AtomicU64>,
    }

    impl WalBackend for MockRollbackFailBackend {
        fn wal_write_all(&mut self, _data: &[u8]) -> io::Result<()> {
            self.write_calls.fetch_add(1, Ordering::Relaxed);
            if self.fail_write.load(Ordering::Acquire) {
                return Err(io::Error::from_raw_os_error(5));
            }
            Ok(())
        }

        fn wal_sync_data(&mut self) -> io::Result<()> {
            Ok(())
        }

        fn wal_set_len(&mut self, _size: u64) -> io::Result<()> {
            if self.fail_set_len.load(Ordering::Acquire) {
                return Err(io::Error::from_raw_os_error(5));
            }
            Ok(())
        }

        fn wal_seek_start(&mut self, pos: u64) -> io::Result<u64> {
            if self.fail_seek.load(Ordering::Acquire) {
                return Err(io::Error::from_raw_os_error(5));
            }
            Ok(pos)
        }
    }

    async fn run_rollback_poison_case(fail_set_len: bool, fail_seek: bool) {
        let ctl = WalControl::new();
        let fail_write = Arc::new(AtomicBool::new(false));
        let fail_set_len_flag = Arc::new(AtomicBool::new(fail_set_len));
        let fail_seek_flag = Arc::new(AtomicBool::new(fail_seek));
        let write_calls = Arc::new(AtomicU64::new(0));

        let backend = MockRollbackFailBackend {
            fail_write: Arc::clone(&fail_write),
            fail_set_len: Arc::clone(&fail_set_len_flag),
            fail_seek: Arc::clone(&fail_seek_flag),
            write_calls: Arc::clone(&write_calls),
        };

        let (tx, rx) = mpsc::sync_channel::<WalJob>(16);
        let worker_ctl = Arc::clone(&ctl);
        let worker = thread::spawn(move || wal_worker_loop(backend, 0, &rx, &worker_ctl));

        let submit = |tx: &SyncSender<WalJob>, payload: &[u8]| {
            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            let framed = frame_record(payload).expect("frame");
            tx.send(WalJob {
                bytes: framed,
                done: done_tx,
            })
            .expect("send job");
            done_rx
        };

        // 1. Healthy write succeeds.
        assert_eq!(submit(&tx, b"ok-1").await.expect("rx").expect("ok-1"), 1);
        assert!(!ctl.is_poisoned());
        assert_eq!(write_calls.load(Ordering::Relaxed), 1);

        // 2. Write fails AND rollback fails -> worker permanently poisons itself.
        fail_write.store(true, Ordering::Release);
        let err = submit(&tx, b"fail-rollback")
            .await
            .expect("rx")
            .expect_err("must fail on write + rollback error");
        assert!(
            err.contains("poisoned"),
            "expected rollback poison error, got: {err}"
        );
        assert!(ctl.is_poisoned(), "WalControl must report poisoned");
        let calls_after_poison = write_calls.load(Ordering::Relaxed);
        assert_eq!(calls_after_poison, 2);

        // 3. Even after clearing all backend faults, every subsequent write MUST be rejected
        //    immediately without touching the corrupted backend offset.
        fail_write.store(false, Ordering::Release);
        fail_set_len_flag.store(false, Ordering::Release);
        fail_seek_flag.store(false, Ordering::Release);
        let err2 = submit(&tx, b"after-poison")
            .await
            .expect("rx")
            .expect_err("poisoned WAL must reject all subsequent writes");
        assert!(
            err2.contains("poisoned"),
            "expected poisoned rejection error, got: {err2}"
        );
        assert_eq!(
            write_calls.load(Ordering::Relaxed),
            calls_after_poison,
            "poisoned WAL must NEVER issue further writes to a corrupted offset"
        );

        drop(tx);
        worker.join().expect("join wal worker");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn wal_worker_poisons_permanently_on_set_len_rollback_failure() {
        run_rollback_poison_case(true, false).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn wal_worker_poisons_permanently_on_seek_rollback_failure() {
        run_rollback_poison_case(false, true).await;
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn prop_wal_recovery_handles_arbitrary_records_torn_tails_and_bitflips(
            records in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..128), 1..8),
            extra_tail in prop::collection::vec(any::<u8>(), 1..64),
            flip_byte in any::<usize>(),
        ) {
            let path = unique_wal_path("prop");
            let mut raw = Vec::new();
            let mut boundaries = Vec::with_capacity(records.len());
            for rec in &records {
                append_framed_record(&mut raw, rec).expect("frame");
                boundaries.push(raw.len());
            }
            let valid_len = raw.len();

            // 1. Torn tail appended after valid records: all original records must recover.
            let mut with_tail = raw.clone();
            with_tail.extend_from_slice(&extra_tail);
            // Make sure the random tail can't accidentally form a valid 0-len CRC frame by
            // keeping it non-valid if it happened to match (only assert prefix >= records.len()).
            std::fs::write(&path, &with_tail).expect("write");
            let mut f = OpenOptions::new().read(true).write(true).open(&path).expect("open");
            let rep = recover_and_truncate_file(&mut f).expect("recover");
            prop_assert!(rep.records.len() >= records.len());
            prop_assert_eq!(&rep.records[..records.len()], records.as_slice());

            // 2. Single-bit corruption anywhere in `raw`: recovery returns exact prefix before corrupted record.
            let mut corrupted = raw.clone();
            let pos = flip_byte % valid_len;
            corrupted[pos] ^= 0x80;
            std::fs::write(&path, &corrupted).expect("write corrupt");
            let mut f2 = OpenOptions::new().read(true).write(true).open(&path).expect("open corrupt");
            let rep2 = recover_and_truncate_file(&mut f2).expect("recover corrupt");
            let expected_prefix = boundaries.iter().take_while(|&&b| b <= pos).count();
            prop_assert_eq!(rep2.records.len(), expected_prefix);
            prop_assert_eq!(&rep2.records[..], &records[..expected_prefix]);
            prop_assert_eq!(
                f2.metadata().expect("meta").len(),
                rep2.valid_bytes
            );

            let _ = std::fs::remove_file(&path);
        }
    }
}
