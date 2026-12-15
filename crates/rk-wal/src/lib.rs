//! # `rk-wal` — group-commit NOCOW WAL (Phase 1, Track 01; ADR-001 / ADR-020 / ADR-023)
//!
//! Hot `opt-level = 3` Tier-1 storage kernel under `rk-raft-store-single` and
//! `rk-raft-store-ha`. Zero async runtime; `rustix` is the only syscall dependency; zero
//! `unsafe`; zero indexing panics (`deny(clippy::indexing_slicing)`). It productises the
//! engine measured by `rk-wal-spike` (`spike-nvme-wal`), whose handoff contract it implements
//! clause by clause:
//!
//! | spike contract | here |
//! |---|---|
//! | 1 directory `+C` before any segment, effective per-inode NOCOW read back | [`device`]: [`NocowStatus`], [`EffectiveNocow`] |
//! | 2 ring of preallocated (zero-reading, no data written at start-up) segments, reuse **gated by checkpoints** | [`device::create_segments_atomically`]; [`WalEngine::advance_compacted_index`] + [`WalErrorKind::RingFull`] |
//! | 3 activation = new directory-global epoch + durable 4 KiB header | [`frame::SegmentHeader`], [`engine`] |
//! | 4 4 KiB-aligned CRC32C frames, one frame = one durable write | [`frame`] (format v2: typed records), pinned by `golden_bytes_v2` |
//! | (format versioning) version in every segment header, refuse other majors, accept any minor | [`frame`] version contract, [`WalErrorKind::UnsupportedFormat`], `format_contract_*` tests |
//! | 5 timer-free group commit, batch window = in-flight sync, 1 MiB packing cap (one oversized record: up to a 4 MiB frame in a v3 segment) | [`Wal`], [`frame::LEGACY_MAX_FRAME_BYTES`] |
//! | 6 recovery stops at the first bad frame; chain break refuses (single) / truncates (HA) | [`recovery`], [`ChainBreakPolicy`] |
//! | 7 seal on open: never append into a recovered segment | [`WalEngine::open`] (first commit activates a fresh slot) |
//! | 8 start-up probe, refuse volatile fs / zero iterations / no durable mode | [`probe`], [`SyncChoice::Probe`] |
//! | (start-up cost) the probe's *timing* pick is persisted per storage identity; its *coherency* check (durable write + independent read-back) still runs on every start before a cached mode is used | [`probe_cache`], [`ProbeCache`] |
//! | 10 exclusive `flock` before recovery; every segment syscall relative to the locked dir fd with a pinned `(dev, ino)` | [`LinuxDirectStore::open`], [`device::open_segment_at`] |
//! | 11 recover before mutate; canonical raw-byte names, distinct inodes, exact length, no shrink | [`LinuxDirectStore::open`] / [`BlockStore::prepare_for_writes`] |
//! | 12 durable directory creation | [`device::create_dir_durable`] |
//! | 13 non-sticky oversize rejection, split at `min(1 MiB, segment_len - 4 KiB)`, 64 KiB scratch | [`Wal::append`], [`frame::split_frame_payload`], [`frame::BatchBuf`], [`AlignedBuf`] |
//!
//! ## Architecture
//!
//! ```text
//!   rk-raft-store-{single,ha}
//!            │ append / append_many / replay / advance_compacted_index
//!   Wal<S>   │ group commit (Mutex + Condvar, zero timers), RingFull / poison bookkeeping
//!   WalEngine<S>  recovery · seal-on-open · gated recycling · bounded frames · range replay
//!            │ static dispatch (no dyn on the hot path)
//!   S: BlockStore ── LinuxDirectStore (O_DIRECT, RWF_DSYNC | O_DSYNC | fdatasync, +C, flock)
//!                 ├─ MemStore (volatile; unit / alloc / property tests)
//!                 └─ SimWalStore (tests/dst_wal_crash.rs over rk_dst::SimBlockDevice)
//! ```
//!
//! ## Guarantees (each proven by a test named in brackets)
//!
//! * **Acknowledged ⇒ durable:** an `Ok` from [`Wal::append`] / [`WalEngine::commit`] means the
//!   record survives any later power loss bit-for-bit (`dst_wal_crash`: 128 seeds of torn,
//!   reordered and garbled sectors across rotations, recycling and reopen).
//! * **Prefix recovery:** recovery yields exactly a gap-free prefix of what was written; a torn
//!   or corrupt frame ends the log at its offset and is never skipped
//!   (`proptest_wal::torn_or_flipped_ring_recovers_a_prefix`).
//! * **Epoch fence:** frames left in a recycled segment are never resurrected
//!   (`recycled_segment_fences_stale_frames`, `dst_wal_crash`).
//! * **Monotonic indexes:** after recovery the next record gets exactly
//!   `RecoveryReport::next_index`; indexes are never reused once durable.
//! * **Safe recycling:** a slot is only overwritten when every record in it is
//!   `<= compacted_index`; otherwise [`WalErrorKind::RingFull`] with nothing written
//!   (`two_compacted_one_frame_slots_accept_a_two_frame_batch`).
//! * **No silent history loss:** a log starting above `compacted_index + 1` is refused with
//!   [`WalErrorKind::MissingPrefix`] under every policy
//!   (`damaged_oldest_header_is_missing_prefix_not_a_shorter_log`); a checkpoint above an
//!   intact log's durable index with [`WalErrorKind::IndexRegression`]; a truncated HA tail
//!   that was already checkpointed restarts at `compacted_index + 1`
//!   (`truncated_checkpointed_tail_restarts_at_the_compaction_floor`).
//! * **Crash-safe scrubbing:** chain-break scrubbing is two-phase across all slots (orphan /
//!   corrupt data before live data, all data before any header; every data region head-first,
//!   block 1 alone), so no crash point — dropped or torn write, single- or multi-chunk
//!   segment, single- or multi-segment chain — resurrects an orphan record or leaves an intact
//!   non-empty chain under the floor, and every cut mid-reset converges
//!   (`two_phase_scrub_never_resurrects_an_orphan`,
//!   `reset_scrub_zeroes_orphan_data_before_live_data_at_every_cut`,
//!   `reset_scrub_is_crash_safe_at_every_cut`,
//!   `scrub_cut_at_every_write_never_regresses_or_resurrects`,
//!   `multi_segment_multi_chunk_scrub_cut_at_every_write_never_regresses_or_resurrects`,
//!   `empty_head_multi_chunk_scrub_cut_safe_orphan_base_{1,2,3}`,
//!   `dst_wal_crash` cuts inside scrubbing).
//! * **Durable WAL directory:** the parent `fsync` of a created or pre-existing WAL directory
//!   is mandatory (`EACCES` / `EPERM` included) and a failed first open removes what it created,
//!   so no retry ever proceeds on an unsynced entry
//!   (`create_dir_durable_fails_first_and_retry_under_a_write_only_parent`).
//! * **Group-commit safety:** an unpoisoned commit error wrote nothing (indexes released);
//!   anything after the first durable byte is sticky (`PartialWrite` / `Io`), never released;
//!   `append_many` rolls back a half-queued group; a leader unwinding out of the engine wakes
//!   every waiter (`dst_wal_wrapper_crash`, `wal_*` unit tests).
//! * **Zero allocation steady state:** CRC32C, frame encode / decode, record iteration,
//!   [`WalEngine::commit`] (including rotation and recycling), [`WalEngine::replay`] and the
//!   public [`Wal::append`] / [`Wal::append_many`] path (rotation, recycling, sparse frames
//!   `> 64 KiB`) allocate nothing; a `RingFull` round trip allocates exactly its boxed 8-byte
//!   error per rejected caller (`tests/alloc.rs`, `CountingAlloc`).
//! * **Bounded memory:** recovery and replay read through one ≤ 1 MiB window; the WAL never
//!   holds record payloads.
//!
//! ## Verification
//!
//! Tier-1 CI runs the unit tests, `tests/alloc.rs`, `tests/proptest_wal.rs`,
//! `tests/linux_store.rs` and `tests/dst_wal_crash.rs` unprivileged in seconds. The latency
//! gate (`RK_WAL_BENCH=1 cargo test --release -p rk-wal -- --nocapture`, optionally
//! `RK_WAL_DIR=<dir on the volume under test>`) runs the start-up probe on a real, non-volatile
//! filesystem and asserts sparse and burst32 p95 within the spike budget (`<= 50 ms`).
//! Reference run (gboat `large`, ext4, 4 × 64 MiB): probe picked `direct+rwf_dsync`;
//! sparse p95 1.6 ms, burst32 p95 6.1 ms (14.4 records per group commit).

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::redundant_clone)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]
#![warn(missing_docs)]

pub mod crc32c;
pub mod device;
pub mod engine;
pub mod error;
pub mod frame;
pub mod io;
pub mod probe;
pub mod probe_cache;
pub mod recovery;
pub mod stats;
pub mod wal;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_cut;
#[cfg(test)]
mod tests_tail;

pub use crc32c::{crc32c, crc32c_append, crc32c_append_soft};
pub use device::{
    DEFAULT_SEGMENT_LEN, EffectiveNocow, FsKind, LinuxDirectStore, LinuxStoreConfig, NocowStatus,
    O_DSYNC_ONLY, StoreReport, SyncChoice, SyncMode,
};
pub use engine::{CommitInfo, EngineOptions, EngineStats, ReplayStats, WalEngine};
pub use error::{Result, WalError, WalErrorKind};
pub use frame::{
    BLOCK, BatchBuf, FORMAT_MINOR, FORMAT_VERSION, FORMAT_VERSION_LARGE, FrameError,
    LEGACY_MAX_FRAME_BYTES, MAX_FRAME_BYTES, MAX_SEGMENT_LEN, MINOR_ZEROED, RecordRef,
    WalRecordKind, max_frame_len, max_single_record_len,
};
pub use io::{AlignedBuf, BlockStore, Geometry, MemStore};
pub use probe::{
    ProbeConfig, ProbeOutcome, ProbeReport, check_mode, probe_sync_modes, select_mode,
};
pub use probe_cache::{
    CacheMiss, CacheOutcome, CacheWrite, CheckFailure, IdentityField, ProbeCache,
};
pub use recovery::{
    ChainBreakPolicy, InteriorDamage, RecoveryReport, SegmentInfo, SlotState, StopReason,
};
pub use stats::LatencyStats;
pub use wal::{CommitStats, SCRATCH_IDLE_ROUNDS, Wal};

/// The production WAL type.
pub type LinuxWal = Wal<LinuxDirectStore>;

impl Wal<LinuxDirectStore> {
    /// Opens (probe, create, recover, seal) a WAL in `cfg.dir`.
    pub fn open_linux(cfg: LinuxStoreConfig, opts: EngineOptions) -> Result<Self> {
        Self::open(LinuxDirectStore::open(cfg)?, opts)
    }
}
