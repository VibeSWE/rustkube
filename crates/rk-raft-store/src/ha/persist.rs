//! [`WalWriter`]: the HA log over `rk-wal`, and its recovery.
//!
//! `rk-wal` is append-only with monotonic record indexes, while a Raft follower must be
//! able to replace an uncommitted suffix. The HA log therefore decouples the two index
//! spaces (exactly like etcd's WAL): every [`PersistJob`] is **one** group commit of
//!
//! ```text
//!  [Checkpoint "HM" (index, term)]   snapshot reset marker (log restarts after it)
//!  [Entry raw]*                      HaEntry bytes; on replay an entry at index i
//!                                    drops every entry >= i first (overwrite)
//!  HardState "HS" (term, vote, commit)   always last, so the latest one wins
//! ```
//!
//! Replay rebuilds the log window above the restored snapshot `S`: an entry at or below
//! `S` (or a reset marker at or below `S`) means everything held so far was superseded,
//! so the window restarts at `S`; a gap or a marker above `S` is a hard error (the
//! snapshot it needs is gone). Jobs complete strictly in order on one writer.
//!
//! **Installed snapshots** are published *before* their reset marker is written, so a
//! crash in between leaves the pre-install suffix `S+1..` (possibly of another history)
//! in the WAL. A snapshot installed from a leader is therefore flagged
//! ([`crate::ha::snapshot::HaSnapMeta::requires_reset`]) and replay above it ignores every
//! entry until the marker `(S, T)` of exactly that snapshot; when the marker is missing,
//! [`Recovered::pending_reset`] makes the replica write it before anything else.
//!
//! **Hard-state sidecar:** `(term, vote)` is also published atomically into the snapshot
//! store at [`HARD_STATE_INDEX`] — *before* the WAL job carrying it is written — whenever
//! it changes ([`WalWriter::persist_hard_state`]; [`WalWriter::write`] refuses a job whose
//! `(term, vote)` the sidecar does not hold yet). A `TruncateToPrefix` chain-break
//! recovery or WAL compaction can drop the WAL record holding the newest hard state; the
//! sidecar never regresses, so a recovered replica never forgets a vote it granted.
//!
//! **Durable log watermark:** the job's [`PersistJob::watermark`] — the log end
//! `(term, index)` the replica made durable — is made durable *after* the job is durable
//! and *before* the job is reported ([`WalWriter::persist`],
//! [`WalWriter::sync_watermark`]), so before any `AppendResp` or leader commit counts it.
//! When `TruncateToPrefix` later drops an acknowledged suffix, recovery still knows it
//! ([`Recovered::watermark`]): the replica then neither votes for a candidate behind it
//! nor campaigns until the suffix is re-replicated.
//!
//! **Mark slots (design C, `crate::ha::durability`):** when the snapshot store holds
//! them ([`CheckpointStore::supports_mark_slots`]), the per-batch watermark goes to a
//! two-slot mark file instead of a sidecar republish: generation `g` is written **in
//! place** into slot `g % 2` (`"WM" | version | g | mark | lineage | crc32c`), never into
//! the slot holding the newest valid generation, so a torn write leaves the previous
//! one intact. The first mark write precedes the first `"HK"` sidecar (the `"HL"` fields
//! under a magic that makes the mark file **required**); from then on a deleted mark
//! file, two corrupt slots, a slot of another format version, a slot of the other
//! slot's generation parity or of a foreign lineage fail [`load_hard_state`] closed. The
//! recovered watermark is `max(sidecar mark, newest valid slot)`, then raised to the
//! recovered log end ([`WalWriter::adopt_recovered_tip`]). A store without mark slots
//! keeps the sidecar republish (`"HL"` only, never `"HK"`).
//!
//! **Recovered tip:** a crash between a job's WAL commit and its watermark publish
//! leaves the sidecar below the log replay recovers. Before
//! [`crate::ha::Replica::open`] returns, [`WalWriter::adopt_recovered_tip`] raises the
//! watermark to `max(sidecar, recovered log end)` and publishes it durably, so no RPC is
//! ever answered (a duplicate `Append` acknowledged) on the strength of a log end the
//! sidecar does not hold.
//!
//! **Replay floor of a local snapshot:** a local snapshot at `S` records
//! [`ReplayBase::min_replay_lsn`], the WAL record index where the log run holding its
//! own entry `S` starts: every earlier record above `S` belongs to a history that was
//! overwritten at or below `S` (otherwise `S` itself would not be the current entry), so
//! replay skips entries and markers below it. A `TruncateToPrefix` that drops a leader
//! overwrite can therefore never re-attach the pre-overwrite suffix to the snapshot.
//!
//! **Durable HA origin:** the sidecar (`"HL"`) also holds the replica's cluster lineage
//! ([`HardState::lineage_id`], [`crate::ha::lineage`]). It changes only from `0` to its
//! final value and, like `(term, vote)`, is published *before* the first WAL job carrying
//! it ([`WalWriter::needs_hard_state`]). Every HA replica with an assigned lineage
//! therefore has `Sidecar::lineage_id != 0` on disk before its first HA log entry frame:
//! a crash that tears its first group commit after an entry frame (before the trailing
//! `"HS"` record) is never mistaken for an un-upgraded pre-HA WAL, while a pre-HA
//! store never has a sidecar at all.
//!
//! **Sidecar formats:** `"HL"` and `"HK"` (the same fields; `"HK"` requires the mark
//! file) are the only sidecars this (first-ever) HA release writes or reads. No released
//! binary ever wrote another one — the shipped single-node `rk-raft-store-single` stores
//! never have a sidecar — so any other magic (including the unreleased pre-lineage
//! `"HV"` / `"HW"` drafts) is [`ErrorKind::CheckpointCorrupt`] at [`load_hard_state`],
//! before the WAL is opened: a sidecar never decodes into lineage `0` by accident, and a
//! binary that does not know `"HK"` refuses it instead of ignoring the mark file.
//!
//! **Format transition (F-050, Astra rc1 #10):** the first `"HK"` publish is the first
//! on-disk state a pre-design-C binary refuses, so it never precedes the first WAL
//! frame such a binary refuses (gated cluster-wide on every voter advertising v3). That
//! frame is the first holding a record over
//! [`LEGACY_WAL_ENTRY_BYTES`](crate::ha::replica::LEGACY_WAL_ENTRY_BYTES): group commit
//! packs records into frames of at most [`rk_wal::LEGACY_MAX_FRAME_BYTES`], so only such
//! a record travels alone in a frame over that cap, which only a format-v3 segment
//! holds (F-074: the threshold is the record payload, `FRAME_HEADER_LEN +
//! RECORD_PREFIX_LEN` below the frame cap, not the cap itself).
//! A writer uses mark slots only once [`WalWriter::mark_slots_enabled`]: when its
//! sidecar is already `"HK"` or a valid mark slot exists, after it committed a job
//! holding such a record, or after an explicit [`WalWriter::enable_mark_slots`]
//! (`HaConfig::mark_slots_from_start`). Until then it keeps the pre-design-C `"HL"`
//! protocol exactly (sidecar republish per watermark, no mark file), so a stopped voter
//! can return in place to the pre-design-C release during the whole reversible phase.

use std::collections::VecDeque;
use std::ops::ControlFlow;

use bytes::Bytes;
use rk_wal::{
    BatchBuf, BlockStore, ChainBreakPolicy, EngineOptions, Geometry, RecordRef, RecoveryReport,
    WalEngine, WalErrorKind, WalRecordKind,
};

use crate::checkpoint::{CheckpointStore, MARK_FILE_LEN, MARK_SLOT_LEN};
use crate::codec::CodecError;
use crate::error::{Error, ErrorKind, Result, codec_err, err, io_err, wal_err};
use crate::ha::lineage;
use crate::ha::log::{HaEntry, RaftLog};
use crate::ha::node::{HardState, LogMark, PersistJob};
use crate::ha::replica::LEGACY_WAL_ENTRY_BYTES;

// F-074: a record of `LEGACY_WAL_ENTRY_BYTES` still fits a format-v2 frame alone; one
// byte more needs a format-v3 segment. The `"HK"` transition keys on exactly this.
const _: () = assert!(
    !rk_wal::frame::needs_large_segment(
        LEGACY_WAL_ENTRY_BYTES + rk_wal::frame::FRAME_HEADER_LEN + rk_wal::frame::RECORD_PREFIX_LEN
    ) && rk_wal::frame::needs_large_segment(
        LEGACY_WAL_ENTRY_BYTES
            + 1
            + rk_wal::frame::FRAME_HEADER_LEN
            + rk_wal::frame::RECORD_PREFIX_LEN
    )
);
use crate::ha::wire::{Rd, check_crc, put_u64, seal_crc};

const HS_MAGIC: [u8; 2] = *b"HS";
const MARK_MAGIC: [u8; 2] = *b"HM";
/// Sidecar format `(term, vote, mark_term, mark_index, lineage)` (module docs).
const SIDE_MAGIC: [u8; 2] = *b"HL";
/// The same fields, and the two-slot mark file is **required** ([`Sidecar::marks_required`]).
const SIDE_MAGIC_MARKS: [u8; 2] = *b"HK";
/// Magic of one mark slot record.
const MARK_SLOT_MAGIC: [u8; 2] = *b"WM";
/// The only mark-slot format version this build reads or writes (module docs).
pub const MARK_SLOT_VERSION: u16 = 1;
/// One mark slot record: magic, version, generation, mark term, mark index, lineage, CRC32C.
const MARK_REC_LEN: usize = 2 + 2 + 4 * 8 + 4;

/// Reserved snapshot-store index of the hard-state sidecar (never a snapshot index:
/// snapshot listing and pruning skip it).
pub const HARD_STATE_INDEX: u64 = u64::MAX;

/// One WAL span mapping a WAL record index to the highest Raft log index covered up to
/// that point. Used to compute the WAL compaction floor permitted by a snapshot at a
/// given applied Raft index without collapsing the entire recovered WAL into one coarse
/// span.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalSpan {
    /// Last durable WAL record index covered by this span.
    pub wal_last: u64,
    /// Highest Raft log index written in (or referenced by) this span.
    pub max_raft: u64,
}

/// WAL floor permitted by a snapshot at `index`: the last `wal_last` of the longest
/// prefix of `spans` whose `max_raft <= index`.
#[must_use]
pub fn wal_spans_floor(spans: &VecDeque<WalSpan>, index: u64) -> u64 {
    let mut floor = 0;
    for s in spans {
        if s.max_raft > index {
            break;
        }
        floor = s.wal_last;
    }
    floor
}

/// Result of one written job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PersistDone {
    /// Job sequence number.
    pub seq: u64,
    /// `(index, term)` of the last entry / marker written.
    pub last: Option<(u64, u64)>,
    /// First WAL record index of the job (its reset marker, else its first entry).
    pub wal_first: u64,
    /// Last WAL record index of the job.
    pub wal_last: u64,
    /// Largest Raft index the job wrote (`0` for a hard-state-only job).
    pub max_raft: u64,
    /// Index of the job's snapshot reset marker (the WAL log restarts after it).
    pub reset: Option<u64>,
    /// Index of the job's first entry.
    pub first: Option<u64>,
}

/// Where the log runs of the durable WAL start: `(first_index, wal_lsn)` pairs, strictly
/// increasing in both, each the record (entry, reset marker or replay reset) that
/// started an uninterrupted run of appends. A local snapshot at `S` may skip every WAL
/// record before the start of the run holding `S` ([`ReplayBase::min_replay_lsn`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogRuns {
    runs: std::collections::VecDeque<(u64, u64)>,
    /// Last Raft index the durable WAL log holds.
    last: u64,
}

impl LogRuns {
    /// An empty run list over a log ending at `last`.
    #[must_use]
    pub fn new(last: u64) -> Self {
        LogRuns {
            runs: std::collections::VecDeque::new(),
            last,
        }
    }

    /// The log restarts at `index` (a reset marker or a replayed entry at or below the
    /// snapshot) written at record `lsn`.
    pub fn reset(&mut self, index: u64, lsn: u64) {
        self.runs.clear();
        self.runs.push_back((index, lsn));
        self.last = index;
    }

    /// An entry `index` written at record `lsn` (overwrite semantics).
    pub fn entry(&mut self, index: u64, lsn: u64) {
        if index <= self.last {
            while self.runs.back().is_some_and(|&(f, _)| f >= index) {
                self.runs.pop_back();
            }
            self.runs.push_back((index, lsn));
        } else if self.runs.is_empty() {
            self.runs.push_back((index, lsn));
        }
        self.last = index;
    }

    /// Follows one completed job.
    pub fn job(&mut self, done: &PersistDone) {
        let mut lsn = done.wal_first;
        if let Some(r) = done.reset {
            self.reset(r, lsn);
            lsn += 1;
        }
        if let Some(f) = done.first {
            self.entry(f, lsn);
            self.last = done.max_raft.max(f);
        }
    }

    /// Replay floor of a snapshot at `index`: the start of the run holding `index`
    /// (`0`: unknown, replay everything above the WAL floor).
    #[must_use]
    pub fn min_replay_lsn(&self, index: u64) -> u64 {
        self.runs
            .iter()
            .rev()
            .find(|&&(f, _)| f <= index)
            .map_or(0, |&(_, lsn)| lsn)
    }

    /// Forgets runs no snapshot at or above `index` can need.
    pub fn prune(&mut self, index: u64) {
        while self.runs.get(1).is_some_and(|&(f, _)| f <= index) {
            self.runs.pop_front();
        }
    }
}

/// Why a job was not written.
#[derive(Debug)]
pub enum PersistFailure {
    /// The ring is full: nothing written; retry after the floor advanced.
    RingFull,
    /// Anything else: the replica must stop (bytes may be on media).
    Fatal(Error),
}

/// What [`WalWriter::open`] recovered.
#[derive(Debug)]
pub struct Recovered {
    /// Latest durable hard state (the WAL's, raised to the sidecar's `(term, vote)`).
    pub hard_state: HardState,
    /// Log window above the snapshot.
    pub log: RaftLog,
    /// Last durable WAL record index.
    pub wal_last: u64,
    /// The restored snapshot needs a reset marker the WAL does not hold yet.
    pub pending_reset: Option<(u64, u64)>,
    /// Durable log watermark from the sidecar (survives a `TruncateToPrefix` that dropped
    /// acknowledged entries), raised to the recovered log end by
    /// [`WalWriter::adopt_recovered_tip`].
    pub watermark: LogMark,
    /// Log runs of the replayed WAL ([`LogRuns`]).
    pub runs: LogRuns,
    /// Per-record / coalesced WAL spans collected during replay so snapshots at an
    /// earlier committed prefix release WAL segments `<= applied` immediately.
    pub wal_spans: VecDeque<WalSpan>,
    /// `true` when replay encountered at least one HA `HardState` record in the WAL.
    pub saw_hard_state: bool,
    /// `true` when replay encountered at least one HA-only record (a snapshot reset
    /// marker or an `"RC"` membership entry) in the WAL.
    pub saw_ha_only: bool,
    /// Raw WAL recovery report (`segments`, `corrupt_headers`, `orphan_segments`,
    /// `tail_stop`, etc.) so callers can distinguish a fresh empty WAL from a damaged
    /// ring whose surviving prefix is empty.
    pub recovery: RecoveryReport,
}

/// Contents of the hard-state sidecar ([`load_hard_state`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sidecar {
    /// Durable term.
    pub term: u64,
    /// Vote granted in [`Self::term`] (`0`: none).
    pub vote: u64,
    /// Durable log watermark (see the module docs).
    pub watermark: LogMark,
    /// Durable cluster lineage ([`crate::ha::lineage`]; `0`: none — a joining learner
    /// that has not adopted its leader's yet). Proof of HA origin (module docs).
    pub lineage_id: u64,
    /// `true` when a sidecar file was present on disk (as opposed to `NotFound`).
    pub present: bool,
    /// The sidecar is an `"HK"` one: the two-slot mark file exists and is required, so a
    /// missing or unreadable mark file fails the open (module docs).
    pub marks_required: bool,
    /// Newest valid mark-slot generation (`0`: no valid slot).
    pub mark_generation: u64,
}

/// How [`WalWriter::open`] replays above the restored snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplayBase {
    /// The restored snapshot `(index, term)` (`(0, 0)`: genesis).
    pub at: (u64, u64),
    /// The snapshot was installed from a leader: entries only count after its marker.
    pub requires_reset: bool,
    /// The hard-state sidecar ([`load_hard_state`]; all zero: none).
    pub sidecar: Sidecar,
    /// Entries and reset markers in WAL records below this index belong to a history
    /// the snapshot superseded and are skipped (`0`: none; see the module docs).
    pub min_replay_lsn: u64,
}

/// The single HA WAL writer (owned by one thread / one simulated disk).
#[derive(Debug)]
pub struct WalWriter<S: BlockStore> {
    wal: WalEngine<S>,
    batch: BatchBuf,
    scratch: Vec<u8>,
    /// Consecutive small (`<= 64 KiB`) commits since the last large commit.
    idle_rounds: u32,
    /// What the sidecar durably holds.
    sidecar: Sidecar,
    /// Watermark of the last job written (published by [`Self::sync_watermark`]).
    written_mark: LogMark,
    /// Design-C mark slots are in use (module docs, "Format transition").
    marks_on: bool,
}

const SIDE_REC_LEN: usize = 2 + 5 * 8 + 4;
const _: () = assert!(SIDE_REC_LEN == 46);
const _: () = assert!(MARK_REC_LEN == 40);

fn encode_side(side: Sidecar) -> [u8; SIDE_REC_LEN] {
    let mut out = [0u8; SIDE_REC_LEN];
    let magic = if side.marks_required {
        &SIDE_MAGIC_MARKS
    } else {
        &SIDE_MAGIC
    };
    if let Some(s) = out.get_mut(0..2) {
        s.copy_from_slice(magic);
    }
    if let Some(s) = out.get_mut(2..10) {
        s.copy_from_slice(&side.term.to_le_bytes());
    }
    if let Some(s) = out.get_mut(10..18) {
        s.copy_from_slice(&side.vote.to_le_bytes());
    }
    if let Some(s) = out.get_mut(18..26) {
        s.copy_from_slice(&side.watermark.term.to_le_bytes());
    }
    if let Some(s) = out.get_mut(26..34) {
        s.copy_from_slice(&side.watermark.index.to_le_bytes());
    }
    if let Some(s) = out.get_mut(34..42) {
        s.copy_from_slice(&side.lineage_id.to_le_bytes());
    }
    let crc = rk_wal::crc32c(out.get(..42).unwrap_or_default());
    if let Some(s) = out.get_mut(42..46) {
        s.copy_from_slice(&crc.to_le_bytes());
    }
    out
}

fn decode_side(buf: &[u8]) -> core::result::Result<Sidecar, CodecError> {
    let mut r = Rd::new(check_crc(buf)?);
    // `"HL"` / `"HK"` only: no released binary wrote any other sidecar (module docs).
    let magic = r.take(2)?;
    let marks_required = if magic == SIDE_MAGIC_MARKS {
        true
    } else if magic == SIDE_MAGIC {
        false
    } else {
        return Err(CodecError::BadMagic);
    };
    let term = r.u64()?;
    let vote = r.u64()?;
    let mark_term = r.u64()?;
    let mark_index = r.u64()?;
    let lineage_id = r.u64()?;
    r.finish()?;
    Ok(Sidecar {
        term,
        vote,
        watermark: LogMark::at(mark_index, mark_term),
        lineage_id,
        present: true,
        marks_required,
        mark_generation: 0,
    })
}

/// One decoded mark slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MarkSlot {
    /// Never written (all zero).
    Empty,
    /// Not a valid record: a torn in-flight write (or damage).
    Torn,
    /// A complete record of this build's version.
    Valid {
        generation: u64,
        mark: LogMark,
        lineage_id: u64,
    },
}

fn encode_mark_slot(generation: u64, mark: LogMark, lineage_id: u64) -> [u8; MARK_REC_LEN] {
    let mut out = [0u8; MARK_REC_LEN];
    if let Some(s) = out.get_mut(0..2) {
        s.copy_from_slice(&MARK_SLOT_MAGIC);
    }
    if let Some(s) = out.get_mut(2..4) {
        s.copy_from_slice(&MARK_SLOT_VERSION.to_le_bytes());
    }
    if let Some(s) = out.get_mut(4..12) {
        s.copy_from_slice(&generation.to_le_bytes());
    }
    if let Some(s) = out.get_mut(12..20) {
        s.copy_from_slice(&mark.term.to_le_bytes());
    }
    if let Some(s) = out.get_mut(20..28) {
        s.copy_from_slice(&mark.index.to_le_bytes());
    }
    if let Some(s) = out.get_mut(28..36) {
        s.copy_from_slice(&lineage_id.to_le_bytes());
    }
    let crc = rk_wal::crc32c(out.get(..36).unwrap_or_default());
    if let Some(s) = out.get_mut(36..40) {
        s.copy_from_slice(&crc.to_le_bytes());
    }
    out
}

fn decode_mark_rec(body: &[u8]) -> core::result::Result<MarkSlot, CodecError> {
    let mut r = Rd::new(body);
    if r.take(2)? != MARK_SLOT_MAGIC || r.u16()? != MARK_SLOT_VERSION {
        return Err(CodecError::BadMagic);
    }
    let generation = r.u64()?;
    let term = r.u64()?;
    let index = r.u64()?;
    let lineage_id = r.u64()?;
    r.finish()?;
    if generation == 0 {
        return Err(CodecError::BadMagic);
    }
    Ok(MarkSlot::Valid {
        generation,
        mark: LogMark::at(index, term),
        lineage_id,
    })
}

/// Decodes one slot. A slot carrying the mark magic with another nonzero version is
/// [`ErrorKind::UnsupportedFormat`] before its checksum is looked at: a torn write of
/// this build's record only ever mixes it with zeros or an older record of the same
/// version, so another version was written by another binary — never guess.
fn decode_mark_slot(slot: &[u8]) -> Result<MarkSlot> {
    if slot.iter().all(|&b| b == 0) {
        return Ok(MarkSlot::Empty);
    }
    let mut probe = Rd::new(slot);
    if let (Ok(magic), Ok(version)) = (probe.take(2), probe.u16()) {
        if magic == MARK_SLOT_MAGIC && version != 0 && version != MARK_SLOT_VERSION {
            return Err(err(
                ErrorKind::UnsupportedFormat,
                "hard-state mark slot was written in another format version (a newer \
                 RustKube); refusing to start (nothing modified)",
            ));
        }
    }
    let Some(rec) = slot.get(..MARK_REC_LEN) else {
        return Ok(MarkSlot::Torn);
    };
    Ok(check_crc(rec)
        .and_then(decode_mark_rec)
        .unwrap_or(MarkSlot::Torn))
}

/// Resolves the two mark slots against the sidecar `side` (module docs): the newest
/// valid generation and its mark. Fails closed on a mark file the sidecar requires but
/// that is missing or holds no valid slot, on two corrupt slots, on a wrong length, on a
/// slot holding the other slot's generation parity and on a foreign lineage.
fn load_marks(ckpts: &mut dyn CheckpointStore, side: &Sidecar) -> Result<(u64, Option<LogMark>)> {
    let corrupt = |detail: &'static str| err(ErrorKind::CheckpointCorrupt, detail);
    if !ckpts.supports_mark_slots() {
        if side.marks_required {
            return Err(corrupt(
                "hard-state sidecar requires mark slots this snapshot store cannot hold",
            ));
        }
        return Ok((0, None));
    }
    let file = ckpts
        .read_mark_slots()
        .map_err(|e| io_err("read hard-state mark slots", e))?;
    let Some(file) = file else {
        if side.marks_required {
            return Err(corrupt(
                "hard-state mark file is missing (deleted?) but the sidecar requires it",
            ));
        }
        return Ok((0, None));
    };
    if file.len() != MARK_FILE_LEN {
        return Err(corrupt("hard-state mark file has the wrong length"));
    }
    let (first, second) = file.split_at(MARK_SLOT_LEN);
    let slots = [decode_mark_slot(first)?, decode_mark_slot(second)?];
    let mut best: Option<(u64, LogMark)> = None;
    let mut torn = 0u8;
    for (at, slot) in (0u64..).zip(slots) {
        match slot {
            MarkSlot::Empty => {}
            MarkSlot::Torn => torn += 1,
            MarkSlot::Valid {
                generation,
                mark,
                lineage_id,
            } => {
                if generation % 2 != at {
                    return Err(corrupt(
                        "hard-state mark slot holds a generation of the other slot",
                    ));
                }
                if lineage::conflicts(lineage_id, side.lineage_id) {
                    return Err(corrupt(
                        "hard-state mark slot and sidecar disagree on the cluster lineage",
                    ));
                }
                if best.is_none_or(|(g, _)| generation > g) {
                    best = Some((generation, mark));
                }
            }
        }
    }
    match best {
        Some((generation, mark)) => Ok((generation, Some(mark))),
        None if torn == 2 => Err(corrupt("both hard-state mark slots are corrupt")),
        None if side.marks_required => Err(corrupt(
            "hard-state mark file holds no valid slot but the sidecar requires one",
        )),
        None => Ok((0, None)),
    }
}

/// How many leading jobs of a writer queue a later queued snapshot reset marker
/// supersedes: a job cut before [`crate::ha::node::RaftNode::rebase_on_snapshot`] never
/// counts on replay, so the writer drops it instead of letting it sit (e.g. blocked on a
/// full ring) ahead of the marker. Its deferred replies already wait for the marker job.
pub fn superseded_jobs<'a>(queue: impl IntoIterator<Item = &'a PersistJob>) -> usize {
    queue
        .into_iter()
        .enumerate()
        .filter(|(_, j)| j.reset.is_some())
        .last()
        .map_or(0, |(at, _)| at)
}

/// Reads the hard-state sidecar (all zero when none was ever written). Any read or
/// decode failure is fatal: a replica that cannot prove which vote it granted (or which
/// log it acknowledged) must not start.
pub fn load_hard_state(ckpts: &mut dyn CheckpointStore) -> Result<Sidecar> {
    let mut side = match ckpts.read(HARD_STATE_INDEX, 64) {
        Ok(buf) => decode_side(&buf)
            .map_err(|e| codec_err(ErrorKind::CheckpointCorrupt, "decode hard-state sidecar", e))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Sidecar::default(),
        Err(e) => return Err(io_err("read hard-state sidecar", e)),
    };
    let (generation, mark) = load_marks(ckpts, &side)?;
    side.mark_generation = generation;
    if let Some(mark) = mark {
        side.watermark = side.watermark.max(mark);
    }
    Ok(side)
}

/// Raises the WAL's hard state to the sidecar's `(term, vote)` (never lowers anything)
/// and takes the sidecar's lineage (WAL `"HS"` records never carry one).
fn merge_sidecar(hs: HardState, side: Sidecar) -> Result<HardState> {
    let hs = HardState {
        lineage_id: if side.lineage_id != 0 {
            side.lineage_id
        } else {
            hs.lineage_id
        },
        ..hs
    };
    let (term, vote) = (side.term, side.vote);
    if term > hs.term {
        return Ok(HardState { term, vote, ..hs });
    }
    if term < hs.term || vote == 0 || vote == hs.vote {
        return Ok(hs);
    }
    if hs.vote == 0 {
        return Ok(HardState { vote, ..hs });
    }
    Err(err(
        ErrorKind::Replay,
        "hard-state sidecar and WAL disagree on the vote of one term",
    ))
}

fn encode_hs(hs: HardState, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(&HS_MAGIC);
    put_u64(out, hs.term);
    put_u64(out, hs.vote);
    put_u64(out, hs.commit);
    seal_crc(out, 0);
}

fn decode_hs(buf: &[u8]) -> core::result::Result<HardState, CodecError> {
    let mut r = Rd::new(check_crc(buf)?);
    if r.take(2)? != HS_MAGIC {
        return Err(CodecError::BadMagic);
    }
    let hs = HardState {
        term: r.u64()?,
        vote: r.u64()?,
        commit: r.u64()?,
        lineage_id: 0,
    };
    r.finish()?;
    Ok(hs)
}

fn encode_mark(index: u64, term: u64, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(&MARK_MAGIC);
    put_u64(out, index);
    put_u64(out, term);
    seal_crc(out, 0);
}

fn decode_mark(buf: &[u8]) -> core::result::Result<(u64, u64), CodecError> {
    let mut r = Rd::new(check_crc(buf)?);
    if r.take(2)? != MARK_MAGIC {
        return Err(CodecError::BadMagic);
    }
    let v = (r.u64()?, r.u64()?);
    r.finish()?;
    Ok(v)
}

fn is_unsupported_ha_entry(raw: &[u8], e: CodecError) -> bool {
    if raw.starts_with(b"RC") {
        matches!(e, CodecError::BadVersion(v) if v > 2) || matches!(e, CodecError::BadTag(_))
    } else {
        e.is_unsupported_format()
    }
}

/// Maps an HA WAL entry decode error: CRC-valid future format versions / unknown tags
/// refuse with [`ErrorKind::UnsupportedFormat`], while genuinely corrupt bytes and legacy
/// pre-release `"RC"` versions (`< 2`) stay [`ErrorKind::EntryCorrupt`].
#[cold]
#[inline(never)]
fn decode_ha_entry_err(raw: &[u8], e: CodecError) -> Error {
    if is_unsupported_ha_entry(raw, e) {
        codec_err(
            ErrorKind::UnsupportedFormat,
            "HA log entry was written in another on-disk format (a newer RustKube); \
             refusing to start (nothing modified): run the newer binary again",
            e,
        )
    } else {
        codec_err(ErrorKind::EntryCorrupt, "decode HA WAL record", e)
    }
}

/// Pre-scrub format check run under the store lock before `rk-wal` prepares or scrubs
/// any slot: surfaces CRC-valid future `RE`/`RC` entries as
/// [`ErrorKind::UnsupportedFormat`] with zero writes.
fn check_ha_entry_format(rec: RecordRef<'_>) -> Result<()> {
    if rec.kind != WalRecordKind::Entry {
        return Ok(());
    }
    match HaEntry::check_format(rec.data) {
        Err(e) if is_unsupported_ha_entry(rec.data, e) => Err(decode_ha_entry_err(rec.data, e)),
        Ok(()) | Err(_) => Ok(()),
    }
}

struct ReplayState {
    log: RaftLog,
    hs: HardState,
    base: (u64, u64),
    /// Entries are ignored until the reset marker of `base` (installed snapshot).
    await_marker: bool,
    /// Entries / markers in records below it are skipped ([`ReplayBase::min_replay_lsn`]).
    min_replay_lsn: u64,
    runs: LogRuns,
    wal_spans: VecDeque<WalSpan>,
    failure: Option<Error>,
    last_wal: u64,
    saw_hard_state: bool,
    saw_ha_only: bool,
}

impl ReplayState {
    /// Appends or coalesces a span whose `max_raft` does not overwrite earlier entries.
    fn record_span(&mut self, wal_lsn: u64, max_raft: u64) {
        if let Some(last) = self.wal_spans.back_mut() {
            if max_raft <= last.max_raft {
                last.wal_last = wal_lsn;
                return;
            }
        }
        self.wal_spans.push_back(WalSpan {
            wal_last: wal_lsn,
            max_raft,
        });
    }

    /// Records a span for an entry (or reset) at `index` with WAL overwrite semantics:
    /// every earlier span with `max_raft >= index` was superseded by this record, so a
    /// snapshot covering `index` can release everything up to `wal_lsn`.
    fn overwrite_span(&mut self, wal_lsn: u64, index: u64) {
        while self.wal_spans.back().is_some_and(|s| s.max_raft >= index) {
            self.wal_spans.pop_back();
        }
        self.wal_spans.push_back(WalSpan {
            wal_last: wal_lsn,
            max_raft: index,
        });
    }

    fn record(&mut self, rec: RecordRef<'_>) -> Result<()> {
        self.last_wal = rec.index;
        let corrupt = |e| codec_err(ErrorKind::EntryCorrupt, "decode HA WAL record", e);
        let superseded = rec.index < self.min_replay_lsn;
        match rec.kind {
            WalRecordKind::HardState => {
                self.hs = decode_hs(rec.data).map_err(corrupt)?;
                self.saw_hard_state = true;
                self.record_span(rec.index, self.hs.commit);
            }
            WalRecordKind::Checkpoint => {
                let mark = decode_mark(rec.data).map_err(corrupt)?;
                self.saw_ha_only = true;
                if superseded {
                    self.record_span(rec.index, self.base.0);
                    return Ok(());
                }
                if self.await_marker {
                    // Everything before the marker of the installed snapshot is the
                    // superseded pre-install log (another history above `base`).
                    if mark == self.base {
                        self.await_marker = false;
                        self.runs.reset(self.base.0, rec.index);
                    }
                    self.overwrite_span(rec.index, self.base.0);
                    return Ok(());
                }
                if mark.0 > self.base.0 {
                    return Err(err(
                        ErrorKind::Replay,
                        "snapshot reset marker above the restored snapshot",
                    ));
                }
                self.log.reset(self.base.0, self.base.1);
                self.runs.reset(self.base.0, rec.index);
                self.overwrite_span(rec.index, self.base.0);
            }
            WalRecordKind::Entry => {
                let (term, e_index) = HaEntry::header_from_slice(rec.data)
                    .map_err(|err| decode_ha_entry_err(rec.data, err))?;
                if rec.data.get(..2) == Some(b"RC".as_slice()) {
                    self.saw_ha_only = true;
                }
                if self.await_marker || superseded {
                    self.record_span(rec.index, self.base.0);
                    return Ok(());
                }
                if e_index <= self.base.0 {
                    self.log.reset(self.base.0, self.base.1);
                    self.runs.reset(self.base.0, rec.index);
                    self.overwrite_span(rec.index, self.base.0);
                } else if e_index <= self.log.last_index() + 1 {
                    let e = HaEntry {
                        term,
                        index: e_index,
                        raw: Bytes::copy_from_slice(rec.data),
                    };
                    self.runs.entry(e_index, rec.index);
                    self.log.truncate_from(e_index);
                    self.log.push(e);
                    self.overwrite_span(rec.index, e_index);
                } else {
                    return Err(err(ErrorKind::Replay, "gap in the HA log"));
                }
            }
        }
        Ok(())
    }
}

/// Read-only `BlockStore` adapter used to inspect a WAL before committing to a mutating
/// open (`prepare_for_writes` and `write_durable` are no-ops, leaving media untouched).
struct ReadOnlyProbe<'a, S>(&'a mut S);

impl<S: BlockStore> BlockStore for ReadOnlyProbe<'_, S> {
    fn geometry(&self) -> Geometry {
        self.0.geometry()
    }

    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> rk_wal::Result<()> {
        self.0.read_at(slot, offset, buf)
    }

    fn write_durable(&mut self, _slot: u32, _offset: u64, _data: &[u8]) -> rk_wal::Result<()> {
        Ok(())
    }

    fn prepare_for_writes(&mut self) -> rk_wal::Result<()> {
        Ok(())
    }
}

/// What [`WalWriter::scan_entries_read_only`] recovered from one member's WAL.
#[derive(Clone, Debug, Default)]
pub struct ScannedWal {
    /// Highest persisted commit index (hard states and snapshot reset markers).
    pub commit: u64,
    /// Highest term persisted anywhere (hard states, markers, entries).
    pub term: u64,
    /// Highest durable Raft hard-state term (`HardState` records only). It can exceed
    /// every surviving entry and marker term (a vote in a newer term with no entry of
    /// it yet), and a WAL oracle must still treat it as the current term.
    pub hard_state_term: u64,
    /// Latest snapshot reset marker `(index, term)`, if any: entries at or below its
    /// index are held only when they provably match it (see the scan's docs).
    pub snapshot: Option<(u64, u64)>,
    /// Oldest surviving WAL record index (`> 1` once the ring recycled its prefix).
    pub first_wal_index: u64,
    /// Held log entries, ascending by index.
    pub entries: Vec<HaEntry>,
}

impl<S: BlockStore> WalWriter<S> {
    /// Validates `geo` and returns `(max_record_len, ring_bytes)` without touching media,
    /// so [`crate::ha::Replica::open`] can reject out-of-range WAL limits before any
    /// destructive recovery or scrubbing.
    pub fn limits_for_geometry(geo: Geometry) -> Result<(u64, u64)> {
        let g = geo.validate().map_err(|e| wal_err("open HA WAL", e))?;
        let max_record = rk_wal::frame::max_single_record_len(g.segment_len);
        let ring = u64::from(g.slots)
            .saturating_mul(g.segment_len.saturating_sub(rk_wal::frame::BLOCK_U64));
        Ok((max_record, ring))
    }

    /// Inspects `store` read-only (never invoking `prepare_for_writes` or writing/scrubbing
    /// any block) and replays the HA log above `base`. Used to reject invalid upgrades
    /// before mutating any WAL segment on disk.
    pub fn probe_read_only(
        store: &mut S,
        floor: u64,
        chain_break: ChainBreakPolicy,
        base: ReplayBase,
    ) -> Result<Recovered> {
        let (_, rec) = WalWriter::open(ReadOnlyProbe(store), floor, chain_break, base)?;
        Ok(rec)
    }

    /// Scans `store` read-only (no byte written, no floor check) across every surviving
    /// WAL record, applying the replay's Raft semantics, so offline tools (e.g. the
    /// etcd-shim quorum WAL oracle) can inspect a member's persisted log:
    ///
    /// * an entry at `i` drops every held entry `>= i` first (leader overwrite);
    /// * a snapshot reset marker `(S, T)` keeps the held prefix `<= S` **only** when the
    ///   held entry at `S` has term `T` (Log Matching then proves the whole prefix is the
    ///   snapshot's committed history); otherwise every held entry is dropped — a stale
    ///   pre-install suffix of another term must never be presented as history. The log
    ///   then restarts after `S`, and entries at or below `S` replayed later are
    ///   superseded and ignored;
    /// * a ring whose prefix was already recycled is scanned from its oldest surviving
    ///   record ([`ScannedWal::first_wal_index`] `> 1`): the missing prefix is reported,
    ///   never an error, so callers can rely on other members' evidence.
    pub fn scan_entries_read_only(
        store: &mut S,
        chain_break: ChainBreakPolicy,
    ) -> Result<ScannedWal> {
        let mut wal = WalEngine::open_read_only(ReadOnlyProbe(store), chain_break)
            .map_err(|e| wal_err("scan HA WAL", e))?;
        let mut out = ScannedWal {
            first_wal_index: wal.first_index(),
            ..ScannedWal::default()
        };
        let mut entries: std::collections::BTreeMap<u64, HaEntry> =
            std::collections::BTreeMap::new();
        let mut failure: Option<Error> = None;
        let from = wal.first_index().max(1);
        if from <= wal.durable_index() {
            wal.replay(from, u64::MAX, |rec| {
                let corrupt = |e| codec_err(ErrorKind::EntryCorrupt, "decode HA WAL record", e);
                match rec.kind {
                    WalRecordKind::HardState => match decode_hs(rec.data).map_err(corrupt) {
                        Ok(hs) => {
                            out.commit = out.commit.max(hs.commit);
                            out.term = out.term.max(hs.term);
                            out.hard_state_term = out.hard_state_term.max(hs.term);
                        }
                        Err(e) => {
                            failure = Some(e);
                            return ControlFlow::Break(());
                        }
                    },
                    WalRecordKind::Checkpoint => match decode_mark(rec.data).map_err(corrupt) {
                        Ok((index, term)) => {
                            let consistent = entries.get(&index).is_some_and(|e| e.term == term);
                            if consistent {
                                drop(entries.split_off(&index.saturating_add(1)));
                            } else {
                                entries.clear();
                            }
                            out.snapshot = Some((index, term));
                            out.commit = out.commit.max(index);
                            out.term = out.term.max(term);
                        }
                        Err(e) => {
                            failure = Some(e);
                            return ControlFlow::Break(());
                        }
                    },
                    WalRecordKind::Entry => {
                        match HaEntry::header_from_slice(rec.data)
                            .map_err(|err| decode_ha_entry_err(rec.data, err))
                        {
                            Ok((term, idx)) => {
                                if out.snapshot.is_some_and(|(s, _)| idx <= s) {
                                    // Superseded by the snapshot it restarted from.
                                    return ControlFlow::Continue(());
                                }
                                let e = HaEntry {
                                    term,
                                    index: idx,
                                    raw: Bytes::copy_from_slice(rec.data),
                                };
                                drop(entries.split_off(&idx));
                                out.term = out.term.max(e.term);
                                entries.insert(idx, e);
                            }
                            Err(e) => {
                                failure = Some(e);
                                return ControlFlow::Break(());
                            }
                        }
                    }
                }
                ControlFlow::Continue(())
            })
            .map_err(|e| wal_err("scan HA WAL", e))?;
        }
        if let Some(e) = failure {
            return Err(e);
        }
        out.entries = entries.into_values().collect();
        Ok(out)
    }

    /// Opens `rk-wal` at `floor` (the restored snapshot's WAL floor) and replays the HA
    /// log above the snapshot `base.at = (index, term)` in a single WAL scan pass.
    pub fn open(
        store: S,
        floor: u64,
        chain_break: ChainBreakPolicy,
        base: ReplayBase,
    ) -> Result<(Self, Recovered)> {
        let ReplayBase {
            at: base,
            requires_reset,
            sidecar,
            min_replay_lsn,
        } = base;
        let opts = EngineOptions {
            chain_break,
            compacted_index: floor,
        };
        let mut st = ReplayState {
            log: RaftLog::new(base.0, base.1),
            hs: HardState::default(),
            base,
            await_marker: requires_reset,
            min_replay_lsn,
            runs: LogRuns::new(base.0),
            wal_spans: VecDeque::new(),
            failure: None,
            last_wal: 0,
            saw_hard_state: false,
            saw_ha_only: false,
        };
        let mut format_err: Option<Error> = None;
        let wal = WalEngine::open_checked_and_replay(store, opts, |rec, live| {
            if !live || rec.index <= floor || st.failure.is_some() {
                return match check_ha_entry_format(rec) {
                    Ok(()) => ControlFlow::Continue(()),
                    Err(e) => {
                        format_err = Some(e);
                        ControlFlow::Break(())
                    }
                };
            }
            match st.record(rec) {
                Ok(()) => ControlFlow::Continue(()),
                Err(e) if e.kind() == ErrorKind::UnsupportedFormat => {
                    format_err = Some(e);
                    ControlFlow::Break(())
                }
                Err(e) => {
                    st.failure = Some(e);
                    ControlFlow::Continue(())
                }
            }
        })
        .map_err(|e| wal_err("open HA WAL", e))?;
        let Some(wal) = wal else {
            return Err(format_err.unwrap_or_else(|| {
                err(
                    ErrorKind::UnsupportedFormat,
                    "unsupported HA WAL entry format",
                )
            }));
        };
        if let Some(e) = st.failure {
            return Err(e);
        }
        let rec = Recovered {
            hard_state: merge_sidecar(st.hs, sidecar)?,
            log: st.log,
            wal_last: wal.durable_index(),
            pending_reset: st.await_marker.then_some(base),
            watermark: sidecar.watermark,
            runs: st.runs,
            wal_spans: st.wal_spans,
            saw_hard_state: st.saw_hard_state,
            saw_ha_only: st.saw_ha_only,
            recovery: *wal.recovery(),
        };
        let w = WalWriter {
            wal,
            batch: BatchBuf::new(),
            scratch: Vec::new(),
            idle_rounds: 0,
            sidecar,
            written_mark: sidecar.watermark,
            marks_on: sidecar.marks_required || sidecar.mark_generation > 0,
        };
        Ok((w, rec))
    }

    /// Raises the durable watermark to the recovered log end (`rec.log`) and publishes it
    /// before the replica answers anything
    /// (see the module docs). A failure is fatal: the replica must not start.
    pub fn adopt_recovered_tip(
        &mut self,
        rec: &mut Recovered,
        ckpts: &mut dyn CheckpointStore,
    ) -> Result<()> {
        let tip = LogMark::at(rec.log.last_index(), rec.log.last_term());
        let mark = self.sidecar.watermark.max(tip);
        rec.watermark = mark;
        if mark == self.sidecar.watermark {
            return Ok(());
        }
        self.written_mark = mark;
        match self.publish_mark(mark, ckpts) {
            Ok(()) => Ok(()),
            Err(PersistFailure::Fatal(e)) => Err(e),
            Err(PersistFailure::RingFull) => Err(err(ErrorKind::Replay, "sidecar ring full")),
        }
    }

    /// Largest record `rk-wal` accepts.
    #[must_use]
    pub fn max_record_len(&self) -> u64 {
        self.wal.max_record_len()
    }

    /// The engine (inspection / tests).
    #[must_use]
    pub fn wal(&self) -> &WalEngine<S> {
        &self.wal
    }

    /// Payload bytes of the WAL ring (`slots * (segment_len - header)`).
    #[must_use]
    pub fn ring_bytes(&self) -> u64 {
        let g = self.wal.geometry();
        u64::from(g.slots).saturating_mul(g.segment_len.saturating_sub(4096))
    }

    /// `true` when `job` changes `(term, vote)` or assigns a lineage the sidecar does not
    /// hold yet: [`Self::persist_hard_state`] must run (against the replica's snapshot
    /// store) before [`Self::write`]. A job without a lineage never clears one.
    #[must_use]
    pub fn needs_hard_state(&self, job: &PersistJob) -> bool {
        let hs = job.hard_state;
        (hs.term, hs.vote) != (self.sidecar.term, self.sidecar.vote)
            || (hs.lineage_id != 0 && hs.lineage_id != self.sidecar.lineage_id)
    }

    /// The sidecar as this writer last published it.
    #[must_use]
    pub fn sidecar(&self) -> Sidecar {
        self.sidecar
    }

    /// Explicit format transition (module docs): from now on a snapshot store with mark
    /// slots receives the watermark there, and the next publish makes the sidecar
    /// `"HK"`, which pre-design-C binaries refuse. Irreversible once that publish ran.
    pub fn enable_mark_slots(&mut self) {
        self.marks_on = true;
    }

    /// `true` once this writer uses mark slots (module docs, "Format transition").
    #[must_use]
    pub fn mark_slots_enabled(&self) -> bool {
        self.marks_on
    }

    fn use_marks(&self, ckpts: &dyn CheckpointStore) -> bool {
        self.marks_on && ckpts.supports_mark_slots()
    }

    fn publish_side(
        &mut self,
        side: Sidecar,
        ckpts: &mut dyn CheckpointStore,
    ) -> core::result::Result<(), PersistFailure> {
        ckpts
            .publish(HARD_STATE_INDEX, &encode_side(side))
            .map_err(|e| PersistFailure::Fatal(io_err("publish hard-state sidecar", e)))?;
        self.sidecar = side;
        Ok(())
    }

    /// Durably writes `mark` as generation `g + 1` into slot `(g + 1) % 2` — never the
    /// slot holding the newest valid generation `g` — with one in-place write.
    fn write_mark(
        &mut self,
        mark: LogMark,
        ckpts: &mut dyn CheckpointStore,
    ) -> core::result::Result<(), PersistFailure> {
        let generation = self.sidecar.mark_generation.checked_add(1).ok_or_else(|| {
            PersistFailure::Fatal(err(
                ErrorKind::Replay,
                "hard-state mark generation exhausted",
            ))
        })?;
        let slot = u8::from(generation % 2 == 1);
        let rec = encode_mark_slot(generation, mark, self.sidecar.lineage_id);
        ckpts
            .write_mark_slot(slot, &rec)
            .map_err(|e| PersistFailure::Fatal(io_err("write hard-state mark slot", e)))?;
        self.sidecar.mark_generation = generation;
        self.sidecar.watermark = self.sidecar.watermark.max(mark);
        Ok(())
    }

    /// Makes `mark` the durable watermark: one in-place mark-slot write when the
    /// snapshot store holds mark slots — plus, once, the `"HK"` sidecar that makes them
    /// required — else a sidecar publish (module docs).
    fn publish_mark(
        &mut self,
        mark: LogMark,
        ckpts: &mut dyn CheckpointStore,
    ) -> core::result::Result<(), PersistFailure> {
        if !self.use_marks(ckpts) {
            let side = Sidecar {
                watermark: mark,
                present: true,
                ..self.sidecar
            };
            return self.publish_side(side, ckpts);
        }
        self.write_mark(mark, ckpts)?;
        if !self.sidecar.marks_required {
            let side = Sidecar {
                present: true,
                marks_required: true,
                ..self.sidecar
            };
            self.publish_side(side, ckpts)?;
        }
        Ok(())
    }

    /// Durably publishes `job`'s `(term, vote)` into the sidecar of `ckpts` (a no-op when
    /// it already holds them). A failure is fatal: the vote may not leave.
    pub fn persist_hard_state(
        &mut self,
        job: &PersistJob,
        ckpts: &mut dyn CheckpointStore,
    ) -> core::result::Result<(), PersistFailure> {
        if !self.needs_hard_state(job) {
            return Ok(());
        }
        let marks = self.use_marks(ckpts);
        if marks && self.sidecar.mark_generation == 0 {
            // The mark file exists durably before any `"HK"` sidecar requires it.
            self.write_mark(self.written_mark, ckpts)?;
        }
        // Only a watermark of jobs already durable is ever published.
        let lineage_id = match job.hard_state.lineage_id {
            0 => self.sidecar.lineage_id,
            l => l,
        };
        let side = Sidecar {
            term: job.hard_state.term,
            vote: job.hard_state.vote,
            // Only a mark-slot store keeps the sidecar mark monotone (see `sync_watermark`).
            watermark: if marks {
                self.written_mark.max(self.sidecar.watermark)
            } else {
                self.written_mark
            },
            lineage_id,
            present: true,
            marks_required: self.sidecar.marks_required || marks,
            mark_generation: self.sidecar.mark_generation,
        };
        self.publish_side(side, ckpts)
    }

    /// `true` when [`Self::sync_watermark`] needs to publish an updated watermark.
    #[must_use]
    pub fn needs_watermark_sync(&self, supports_mark_slots: bool) -> bool {
        let published = self.sidecar.watermark;
        if self.written_mark == published {
            return false;
        }
        if self.marks_on && supports_mark_slots && self.written_mark < published {
            return false;
        }
        true
    }

    /// Publishes the watermark of the last written job into the sidecar (a no-op when it
    /// already holds it). Must run after [`Self::write`] and before the job is reported
    /// to the replica; one call may cover several consecutive jobs. A failure is fatal.
    pub fn sync_watermark(
        &mut self,
        ckpts: &mut dyn CheckpointStore,
    ) -> core::result::Result<(), PersistFailure> {
        // Mark slots: the published mark only ever rises (recovery takes the max of the
        // sidecar and the newest slot). Sidecar-only stores keep their exact pre-mark
        // behavior: republish whenever the written mark differs (regress_r2 p1_4).
        if !self.needs_watermark_sync(ckpts.supports_mark_slots()) {
            return Ok(());
        }
        self.publish_mark(self.written_mark, ckpts)
    }

    /// The whole durable protocol of one job: hard-state sidecar (if `(term, vote)`
    /// changed) → WAL group commit → watermark sidecar. Report the result to the replica
    /// only after this returns.
    pub fn persist(
        &mut self,
        job: &PersistJob,
        ckpts: &mut dyn CheckpointStore,
    ) -> core::result::Result<PersistDone, PersistFailure> {
        self.persist_hard_state(job, ckpts)?;
        let done = self.write(job)?;
        self.sync_watermark(ckpts)?;
        Ok(done)
    }

    /// Writes one or more consecutive compatible jobs in **one** WAL group commit.
    ///
    /// All jobs must already satisfy `!self.needs_hard_state(job)` (same `(term, vote,
    /// lineage_id)` as the persisted sidecar) and every job after the first must have
    /// `reset.is_none()`. Emits all entries in order followed by one trailing `HardState`
    /// record carrying the last job's `hard_state` (with max `commit`), returning one
    /// [`PersistDone`] per input job with exact per-job WAL LSN spans.
    pub fn write_batch(
        &mut self,
        jobs: &[PersistJob],
    ) -> core::result::Result<Vec<PersistDone>, PersistFailure> {
        let Some(first_job) = jobs.first() else {
            return Ok(Vec::new());
        };
        if jobs.len() == 1 {
            return self.write(first_job).map(|d| vec![d]);
        }
        let hs0 = first_job.hard_state;
        for (idx, job) in jobs.iter().enumerate() {
            if self.needs_hard_state(job)
                || (job.entries.is_empty() && job.reset.is_none())
                || (idx > 0
                    && (job.reset.is_some()
                        || job.hard_state.term != hs0.term
                        || job.hard_state.vote != hs0.vote
                        || job.hard_state.lineage_id != hs0.lineage_id))
            {
                return Err(PersistFailure::Fatal(err(
                    ErrorKind::InvalidConfig,
                    "incompatible jobs passed to WalWriter::write_batch",
                )));
            }
        }
        self.batch.clear();
        let too_large =
            || PersistFailure::Fatal(err(ErrorKind::EntryCorrupt, "HA record over the WAL limit"));
        let mut offsets: Vec<(u64, u64, u64)> = Vec::with_capacity(jobs.len());
        let mut rec_offset = 0u64;
        let mut max_commit = hs0.commit;
        let mut any_v3 = false;
        for job in jobs {
            let start_off = rec_offset;
            if let Some((i, t)) = job.reset {
                encode_mark(i, t, &mut self.scratch);
                if !self.batch.push(WalRecordKind::Checkpoint, &self.scratch) {
                    return Err(too_large());
                }
                rec_offset += 1;
            }
            let mut max_raft = job.reset.map_or(0, |r| r.0);
            for e in &job.entries {
                max_raft = max_raft.max(e.index);
                if !self.marks_on && e.raw.len() > LEGACY_WAL_ENTRY_BYTES {
                    any_v3 = true;
                }
                if !self.batch.push(WalRecordKind::Entry, &e.raw) {
                    return Err(too_large());
                }
                rec_offset += 1;
            }
            max_commit = max_commit.max(job.hard_state.commit);
            offsets.push((start_off, rec_offset, max_raft));
        }
        let final_hs = HardState {
            term: hs0.term,
            vote: hs0.vote,
            commit: max_commit,
            lineage_id: hs0.lineage_id,
        };
        encode_hs(final_hs, &mut self.scratch);
        if !self.batch.push(WalRecordKind::HardState, &self.scratch) {
            return Err(too_large());
        }
        let batch_len = self.batch.as_bytes().len();
        let res = match self.wal.commit(&self.batch) {
            Ok(info) => {
                if let Some(last_job) = jobs.last() {
                    self.written_mark = last_job.watermark;
                }
                if any_v3 {
                    self.marks_on = true;
                }
                let mut dones = Vec::with_capacity(jobs.len());
                for (i, (job, &(start_off, end_off, max_raft))) in
                    jobs.iter().zip(offsets.iter()).enumerate()
                {
                    let wal_first = info.first_index.saturating_add(start_off);
                    let wal_last = if i + 1 == jobs.len() {
                        info.last_index
                    } else if end_off > start_off {
                        info.first_index.saturating_add(end_off - 1)
                    } else {
                        wal_first
                    };
                    dones.push(PersistDone {
                        seq: job.seq,
                        last: job.last(),
                        wal_first,
                        wal_last,
                        reset: job.reset.map(|r| r.0),
                        first: job.entries.first().map(|e| e.index),
                        max_raft,
                    });
                }
                Ok(dones)
            }
            Err(e) if e.kind() == WalErrorKind::RingFull && !self.wal.is_poisoned() => {
                Err(PersistFailure::RingFull)
            }
            Err(e) => Err(PersistFailure::Fatal(wal_err("write HA job batch", e))),
        };
        if batch_len <= 64 * 1024 {
            self.idle_rounds = self.idle_rounds.saturating_add(1);
            if self.idle_rounds >= 64 {
                self.batch.reset();
                self.wal.release_scratch();
                self.idle_rounds = 0;
            }
        } else {
            self.idle_rounds = 0;
        }
        res
    }

    /// Writes one job in one group commit. Refuses (fatally) a job whose `(term, vote)`
    /// the sidecar does not hold yet ([`Self::persist_hard_state`] first). Its watermark
    /// is published by the next [`Self::sync_watermark`].
    pub fn write(&mut self, job: &PersistJob) -> core::result::Result<PersistDone, PersistFailure> {
        if self.needs_hard_state(job) {
            return Err(PersistFailure::Fatal(err(
                ErrorKind::InvalidConfig,
                "hard-state sidecar not persisted before its WAL job",
            )));
        }
        self.batch.clear();
        let too_large =
            || PersistFailure::Fatal(err(ErrorKind::EntryCorrupt, "HA record over the WAL limit"));
        if let Some((i, t)) = job.reset {
            encode_mark(i, t, &mut self.scratch);
            if !self.batch.push(WalRecordKind::Checkpoint, &self.scratch) {
                return Err(too_large());
            }
        }
        let mut max_raft = job.reset.map_or(0, |r| r.0);
        for e in &job.entries {
            max_raft = max_raft.max(e.index);
            if !self.batch.push(WalRecordKind::Entry, &e.raw) {
                return Err(too_large());
            }
        }
        encode_hs(job.hard_state, &mut self.scratch);
        if !self.batch.push(WalRecordKind::HardState, &self.scratch) {
            return Err(too_large());
        }
        let batch_len = self.batch.as_bytes().len();
        let res = match self.wal.commit(&self.batch) {
            Ok(info) => {
                self.written_mark = job.watermark;
                // F-050: the first record over every pre-v3 reader's frame cap went to a
                // v3 segment, so `"HK"` no longer moves the downgrade boundary (F-074:
                // exactly the records whose own frame needs a v3 segment).
                if !self.marks_on
                    && job
                        .entries
                        .iter()
                        .any(|e| e.raw.len() > LEGACY_WAL_ENTRY_BYTES)
                {
                    self.marks_on = true;
                }
                Ok(PersistDone {
                    seq: job.seq,
                    last: job.last(),
                    wal_first: info.first_index,
                    wal_last: info.last_index,
                    reset: job.reset.map(|r| r.0),
                    first: job.entries.first().map(|e| e.index),
                    max_raft,
                })
            }
            Err(e) if e.kind() == WalErrorKind::RingFull && !self.wal.is_poisoned() => {
                Err(PersistFailure::RingFull)
            }
            Err(e) => Err(PersistFailure::Fatal(wal_err("write HA job", e))),
        };
        if batch_len <= 64 * 1024 {
            self.idle_rounds = self.idle_rounds.saturating_add(1);
            if self.idle_rounds >= 64 {
                self.batch.reset();
                self.wal.release_scratch();
                self.idle_rounds = 0;
            }
        } else {
            self.idle_rounds = 0;
        }
        res
    }

    /// One bounded step of WAL next-slot preparation (`rk_wal::WalEngine::prepare_step`: at
    /// most one durable 1 MiB clearing write); `Ok(false)` once nothing is left. Call only
    /// when no job is waiting, so a commit never queues behind more than one step.
    pub fn prepare_step(&mut self) -> Result<bool> {
        self.wal
            .prepare_step()
            .map_err(|e| wal_err("prepare the next HA WAL segment", e))
    }

    /// `true` while [`Self::prepare_step`] has work to do.
    #[must_use]
    pub fn needs_prepare(&self) -> bool {
        self.wal.needs_prepare()
    }

    /// Lets `rk-wal` recycle records up to `floor` (clamped to the durable index).
    pub fn advance_floor(&mut self, floor: u64) -> Result<()> {
        let floor = floor.min(self.wal.durable_index());
        if floor <= self.wal.compacted_index() {
            return Ok(());
        }
        self.wal
            .advance_compacted_index(floor)
            .map_err(|e| wal_err("advance HA WAL floor", e))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use rk_wal::{Geometry, MemStore};

    use super::*;
    use crate::checkpoint::MemCheckpointStore;
    use crate::codec::EntryKind;

    fn noop(term: u64, index: u64) -> HaEntry {
        HaEntry::store(term, index, EntryKind::Noop).unwrap()
    }

    fn job(seq: u64, reset: Option<(u64, u64)>, entries: Vec<HaEntry>, term: u64) -> PersistJob {
        PersistJob {
            seq,
            reset,
            entries,
            hard_state: HardState {
                term,
                vote: 1,
                commit: 0,
                lineage_id: 0,
            },
            watermark: LogMark::default(),
        }
    }

    #[test]
    fn replay_applies_overwrite_semantics_and_reset_markers() {
        let mut mem = MemStore::new(Geometry {
            segment_len: 64 * 1024,
            slots: 4,
        })
        .unwrap();
        let mut side = MemCheckpointStore::default();
        {
            let (mut w, rec) =
                WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, at(0, 0)).unwrap();
            assert_eq!(rec.log.last_index(), 0);
            write(
                &mut w,
                &mut side,
                &job(1, None, (1..=5).map(|i| noop(1, i)).collect(), 1),
            );
            // A new leader overwrote 4..: entries 4, 5 of term 1 are superseded.
            write(&mut w, &mut side, &job(2, None, vec![noop(2, 4)], 2));
        }
        let (_, rec) = WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, at(0, 0)).unwrap();
        assert_eq!(rec.log.last_index(), 4);
        assert_eq!(rec.log.term(4), Some(2));
        assert_eq!(rec.hard_state.term, 2);
        {
            let (mut w, _) =
                WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, at(0, 0)).unwrap();
            // Snapshot at 10 installed: the old window is stale.
            write(
                &mut w,
                &mut side,
                &job(1, Some((10, 3)), vec![noop(3, 11)], 3),
            );
        }
        let (_, rec) = WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, at(10, 3)).unwrap();
        assert_eq!((rec.log.first_index(), rec.log.last_index()), (11, 11));
        // Without the snapshot the marker is unrecoverable.
        assert!(WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, at(0, 0)).is_err());
    }

    /// P2-3 (etcd-shim R2): a snapshot reset marker whose term conflicts with the held
    /// entry at its index drops the whole stale prefix; a matching one keeps it.
    #[test]
    fn scan_drops_a_stale_prefix_on_a_snapshot_term_conflict() {
        let geo = Geometry {
            segment_len: 64 * 1024,
            slots: 4,
        };
        for (marker_term, expect) in [
            (2u64, vec![(5u64, 2u64)]),
            (1, vec![(1, 1), (2, 1), (3, 1), (4, 1), (5, 2)]),
        ] {
            let mut mem = MemStore::new(geo).unwrap();
            let mut side = MemCheckpointStore::default();
            {
                let (mut w, _) =
                    WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, at(0, 0)).unwrap();
                write(
                    &mut w,
                    &mut side,
                    &job(1, None, (1..=5).map(|i| noop(1, i)).collect(), 1),
                );
                write(
                    &mut w,
                    &mut side,
                    &job(2, Some((4, marker_term)), vec![noop(2, 5)], 2),
                );
                // A replayed entry at or below the snapshot is superseded.
                write(&mut w, &mut side, &job(3, None, vec![noop(2, 3)], 2));
            }
            let scan =
                WalWriter::scan_entries_read_only(&mut mem, ChainBreakPolicy::Refuse).unwrap();
            assert_eq!(scan.snapshot, Some((4, marker_term)));
            assert_eq!(scan.term, 2);
            assert!(scan.commit >= 4);
            let got: Vec<_> = scan.entries.iter().map(|e| (e.index, e.term)).collect();
            assert_eq!(got, expect, "marker term {marker_term}");
        }
    }

    /// P1-3 (etcd-shim R3): the durable hard-state term is reported on its own, even
    /// when it exceeds every surviving entry term (a vote in a newer, entry-less term).
    #[test]
    fn scan_reports_a_hard_state_term_above_every_entry_term() {
        let mut mem = MemStore::new(Geometry {
            segment_len: 64 * 1024,
            slots: 4,
        })
        .unwrap();
        let mut side = MemCheckpointStore::default();
        {
            let (mut w, _) =
                WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, at(0, 0)).unwrap();
            write(
                &mut w,
                &mut side,
                &job(1, None, (1..=3).map(|i| noop(1, i)).collect(), 1),
            );
            write(&mut w, &mut side, &job(2, None, Vec::new(), 5));
        }
        let scan = WalWriter::scan_entries_read_only(&mut mem, ChainBreakPolicy::Refuse).unwrap();
        assert_eq!(scan.hard_state_term, 5);
        assert_eq!(scan.entries.iter().map(|e| e.term).max(), Some(1));
    }

    /// P2-3 (etcd-shim R2): a ring that already recycled its prefix is scanned from
    /// its oldest surviving record instead of failing with `MissingPrefix`.
    #[test]
    fn scan_survives_a_recycled_prefix() {
        let mut mem = MemStore::new(Geometry {
            segment_len: 64 * 1024,
            slots: 4,
        })
        .unwrap();
        let mut side = MemCheckpointStore::default();
        let big = |term: u64, index: u64| {
            HaEntry::store(
                term,
                index,
                EntryKind::Put(crate::PutEntry {
                    key: Bytes::from(format!("/k/{index:08}")),
                    value: Bytes::from(vec![b'a'; 8 << 10]),
                    create_rev: rk_store_api::Revision(index + 1),
                    mod_rev: rk_store_api::Revision(index + 1),
                    version: 1,
                    lease_ttl_secs: None,
                }),
            )
            .unwrap()
        };
        let mut last = 0u64;
        {
            let (mut w, _) =
                WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, at(0, 0)).unwrap();
            for seq in 1..=60u64 {
                let j = job(seq, None, vec![big(1, last + 1), big(1, last + 2)], 1);
                match w.persist(&j, &mut side) {
                    Ok(_) => {}
                    Err(PersistFailure::RingFull) => {
                        // A snapshot covers everything so far: recycle the ring.
                        let floor = w.wal().durable_index();
                        w.advance_floor(floor).unwrap();
                        w.persist(&j, &mut side).unwrap();
                    }
                    Err(PersistFailure::Fatal(e)) => panic!("{e}"),
                }
                last += 2;
            }
        }
        // The pre-R2 scan opened at floor 0 and failed here.
        assert!(WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, at(0, 0)).is_err());
        let scan = WalWriter::scan_entries_read_only(&mut mem, ChainBreakPolicy::Refuse).unwrap();
        assert!(scan.first_wal_index > 1, "{}", scan.first_wal_index);
        let first = scan.entries.first().map(|e| e.index).unwrap();
        assert!(first > 1);
        assert_eq!(scan.entries.last().map(|e| e.index), Some(last));
        assert!(
            scan.entries.iter().zip(first..).all(|(e, i)| e.index == i),
            "surviving entries are contiguous"
        );
    }

    fn at(index: u64, term: u64) -> ReplayBase {
        ReplayBase {
            at: (index, term),
            ..ReplayBase::default()
        }
    }

    fn write(w: &mut WalWriter<&mut MemStore>, side: &mut MemCheckpointStore, j: &PersistJob) {
        assert!(matches!(w.write(j), Err(PersistFailure::Fatal(_))) == w.needs_hard_state(j));
        w.persist(j, side).unwrap();
    }

    /// A well-formed, CRC-sealed sidecar with `magic` and `fields` (test fixture for the
    /// unreleased pre-lineage drafts).
    fn sealed_sidecar(magic: [u8; 2], fields: &[u64]) -> Vec<u8> {
        let mut out = magic.to_vec();
        for v in fields {
            out.extend_from_slice(&v.to_le_bytes());
        }
        let crc = rk_wal::crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    /// R16: only `"HL"` decodes. The unreleased pre-lineage `"HV"` / `"HW"` drafts — and
    /// an `"HL"` frame of the wrong length — are `CheckpointCorrupt`, never lineage `0`.
    #[test]
    fn only_hl_sidecars_decode() {
        let mut side = MemCheckpointStore::default();
        for bad in [
            sealed_sidecar(*b"HV", &[4, 2]),
            sealed_sidecar(*b"HW", &[4, 2, 1, 3]),
            sealed_sidecar(*b"HL", &[4, 2, 1, 3]),
            sealed_sidecar(*b"HL", &[4, 2, 1, 3, 9, 9]),
        ] {
            side.publish(HARD_STATE_INDEX, &bad).unwrap();
            let e = load_hard_state(&mut side).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::CheckpointCorrupt);
        }
        side.publish(HARD_STATE_INDEX, &sealed_sidecar(*b"HL", &[4, 2, 1, 3, 9]))
            .unwrap();
        let sc = load_hard_state(&mut side).unwrap();
        assert_eq!(
            (sc.term, sc.vote, sc.watermark, sc.lineage_id, sc.present),
            (4, 2, LogMark::at(3, 1), 9, true)
        );
    }

    fn big_put(term: u64, index: u64) -> HaEntry {
        HaEntry::store(
            term,
            index,
            EntryKind::Put(crate::codec::PutEntry {
                key: Bytes::from_static(b"/registry/configmaps/default/big"),
                value: Bytes::from(vec![7u8; rk_wal::LEGACY_MAX_FRAME_BYTES + 1]),
                create_rev: rk_store_api::Revision(1_000_000_000_001),
                mod_rev: rk_store_api::Revision(1_000_000_000_001),
                version: 1,
                lease_ttl_secs: None,
            }),
        )
        .unwrap()
    }

    /// F-050 (Astra rc1 #10): on a mark-capable snapshot store the writer keeps the
    /// pre-design-C `"HL"` protocol — sidecar republish, no mark file — until it commits
    /// a record over every pre-v3 reader's frame cap; only then the mark slot and the
    /// `"HK"` sidecar appear, and a reopen keeps design C.
    #[test]
    fn hl_sidecar_until_the_first_v3_record() {
        let mut mem = MemStore::new(Geometry {
            segment_len: 16 << 20,
            slots: 4,
        })
        .unwrap();
        let mut side = MemCheckpointStore::default();
        assert!(side.supports_mark_slots());
        let (mut w, _) =
            WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, ReplayBase::default()).unwrap();
        assert!(!w.mark_slots_enabled());
        for i in 1..=3 {
            let mut j = job(i, None, vec![noop(1, i)], 1);
            j.watermark = LogMark::at(i, 1);
            w.persist(&j, &mut side).unwrap();
            assert_eq!(&side.read(HARD_STATE_INDEX, 64).unwrap()[..2], b"HL");
            assert!(side.read_mark_slots().unwrap().is_none(), "job {i}");
            let sc = load_hard_state(&mut side).unwrap();
            assert_eq!(
                (sc.watermark, sc.marks_required),
                (LogMark::at(i, 1), false)
            );
        }
        drop(w);
        // A restart before any v3 record stays on `"HL"`.
        let base = ReplayBase {
            sidecar: load_hard_state(&mut side).unwrap(),
            ..ReplayBase::default()
        };
        let (mut w, _) = WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, base).unwrap();
        assert!(!w.mark_slots_enabled());

        let mut j = job(4, None, vec![big_put(1, 4)], 1);
        j.watermark = LogMark::at(4, 1);
        w.persist(&j, &mut side).unwrap();
        assert!(w.mark_slots_enabled());
        assert_eq!(&side.read(HARD_STATE_INDEX, 64).unwrap()[..2], b"HK");
        assert!(side.read_mark_slots().unwrap().is_some());
        let sc = load_hard_state(&mut side).unwrap();
        assert_eq!(
            (sc.watermark, sc.marks_required, sc.mark_generation),
            (LogMark::at(4, 1), true, 1)
        );
        drop(w);
        let base = ReplayBase {
            sidecar: sc,
            ..ReplayBase::default()
        };
        let (w, rec) = WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, base).unwrap();
        assert!(w.mark_slots_enabled());
        assert_eq!(rec.watermark, LogMark::at(4, 1));
    }

    /// A `Put` at `index` whose encoded entry (`raw`) is exactly `raw_len` bytes.
    fn sized_put(index: u64, raw_len: usize) -> HaEntry {
        let mk = |value_len: usize| {
            HaEntry::store(
                1,
                index,
                EntryKind::Put(crate::codec::PutEntry {
                    key: Bytes::from_static(b"/registry/configmaps/default/band"),
                    value: Bytes::from(vec![7u8; value_len]),
                    create_rev: rk_store_api::Revision(1_000_000_000_000 + index),
                    mod_rev: rk_store_api::Revision(1_000_000_000_000 + index),
                    version: 1,
                    lease_ttl_secs: None,
                }),
            )
            .unwrap()
        };
        let overhead = mk(raw_len).raw.len() - raw_len;
        let e = mk(raw_len - overhead);
        assert_eq!(e.raw.len(), raw_len);
        e
    }

    /// F-074: the transition is exact. A record of [`LEGACY_WAL_ENTRY_BYTES`] still fits
    /// a format-v2 frame and keeps `"HL"`; one byte more is the first v3 frame and flips
    /// to `"HK"` (the band between it and the frame cap no longer stays `"HL"`).
    #[test]
    fn hk_transition_is_the_exact_v3_record_boundary() {
        let mut mem = MemStore::new(Geometry {
            segment_len: 16 << 20,
            slots: 4,
        })
        .unwrap();
        let mut side = MemCheckpointStore::default();
        let (mut w, _) =
            WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, ReplayBase::default()).unwrap();
        let mut j = job(1, None, vec![sized_put(1, LEGACY_WAL_ENTRY_BYTES)], 1);
        j.watermark = LogMark::at(1, 1);
        w.persist(&j, &mut side).unwrap();
        assert!(!w.mark_slots_enabled());
        assert_eq!(&side.read(HARD_STATE_INDEX, 64).unwrap()[..2], b"HL");
        assert!(side.read_mark_slots().unwrap().is_none());

        let mut j = job(2, None, vec![sized_put(2, LEGACY_WAL_ENTRY_BYTES + 1)], 1);
        j.watermark = LogMark::at(2, 1);
        w.persist(&j, &mut side).unwrap();
        assert!(w.mark_slots_enabled());
        assert_eq!(&side.read(HARD_STATE_INDEX, 64).unwrap()[..2], b"HK");
        assert!(side.read_mark_slots().unwrap().is_some());
    }

    /// The explicit transition ([`WalWriter::enable_mark_slots`]) switches at once.
    #[test]
    fn explicit_transition_switches_at_once() {
        let mut mem = MemStore::new(Geometry {
            segment_len: 64 * 1024,
            slots: 4,
        })
        .unwrap();
        let mut side = MemCheckpointStore::default();
        let (mut w, _) =
            WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, ReplayBase::default()).unwrap();
        w.enable_mark_slots();
        let mut j = job(1, None, vec![noop(1, 1)], 1);
        j.watermark = LogMark::at(1, 1);
        w.persist(&j, &mut side).unwrap();
        assert_eq!(&side.read(HARD_STATE_INDEX, 64).unwrap()[..2], b"HK");
        assert!(side.read_mark_slots().unwrap().is_some());
    }

    #[test]
    fn sidecar_watermark_follows_durable_jobs() {
        let mut mem = MemStore::new(Geometry {
            segment_len: 64 * 1024,
            slots: 4,
        })
        .unwrap();
        let mut side = MemCheckpointStore::default();
        // A lineage-free `"HL"` sidecar (joining learner) holding only `(term, vote)`.
        side.publish(HARD_STATE_INDEX, &sealed_sidecar(*b"HL", &[4, 2, 0, 0, 0]))
            .unwrap();
        let sc = load_hard_state(&mut side).unwrap();
        assert_eq!((sc.term, sc.vote, sc.watermark), (4, 2, LogMark::default()));

        let base = ReplayBase {
            sidecar: sc,
            ..ReplayBase::default()
        };
        let (mut w, _) = WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, base).unwrap();
        let mut j = job(1, None, (1..=3).map(|i| noop(4, i)).collect(), 4);
        j.hard_state.vote = 2;
        j.watermark = LogMark::at(3, 4);
        // The watermark is never published ahead of the WAL write.
        w.persist_hard_state(&j, &mut side).unwrap();
        assert_eq!(
            load_hard_state(&mut side).unwrap().watermark,
            LogMark::default()
        );
        w.persist(&j, &mut side).unwrap();
        let sc = load_hard_state(&mut side).unwrap();
        assert_eq!((sc.term, sc.vote, sc.watermark), (4, 2, LogMark::at(3, 4)));
        drop(w);
        let base = ReplayBase {
            sidecar: sc,
            ..ReplayBase::default()
        };
        let (_, rec) = WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, base).unwrap();
        assert_eq!(rec.watermark, LogMark::at(3, 4));
    }

    #[test]
    fn installed_snapshot_replays_only_entries_after_its_own_marker() {
        let mut mem = MemStore::new(Geometry {
            segment_len: 64 * 1024,
            slots: 4,
        })
        .unwrap();
        let mut side = MemCheckpointStore::default();
        {
            let (mut w, _) =
                WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, at(0, 0)).unwrap();
            // A divergent (term 1) suffix 1..=12 before a snapshot (10, 3) was installed...
            write(
                &mut w,
                &mut side,
                &job(1, None, (1..=12).map(|i| noop(1, i)).collect(), 1),
            );
        }
        // ...and the replica crashed after publishing it, before its marker was written.
        let installed = ReplayBase {
            at: (10, 3),
            requires_reset: true,
            sidecar: load_hard_state(&mut side).unwrap(),
            min_replay_lsn: 0,
        };
        let (mut w, rec) =
            WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, installed).unwrap();
        assert_eq!(
            (rec.log.last_index(), rec.log.len()),
            (10, 0),
            "pre-install 11, 12 ignored"
        );
        assert_eq!(rec.pending_reset, Some((10, 3)));
        // The marker is written first on the next job; entries after it replay.
        write(
            &mut w,
            &mut side,
            &job(1, Some((10, 3)), vec![noop(3, 11)], 3),
        );
        drop(w);
        let (_, rec) = WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, installed).unwrap();
        assert_eq!((rec.log.last_index(), rec.log.term(11)), (11, Some(3)));
        assert_eq!(rec.pending_reset, None);
        let sc = load_hard_state(&mut side).unwrap();
        assert_eq!((rec.hard_state.term, sc.term, sc.vote), (3, 3, 1));
    }

    /// F-121 (pin): a stale `"RC"` entry in the durable pre-install suffix never takes
    /// effect across a crash after a snapshot install. Replay skips everything before the
    /// installed snapshot's own marker, so [`RaftNode::new`] keeps the snapshot's
    /// membership both while the marker is still pending and after it is written.
    #[test]
    fn installed_snapshot_membership_beats_durable_rc_suffix_across_crash() {
        use crate::ha::conf::{ConfChange, Membership};
        use crate::ha::node::{NodeConfig, NodeState, RaftNode};

        let snap_membership = Membership::with_voters(&[1, 2, 3]);
        let stale = Membership::with_voters(&[1, 2, 3, 4]);
        let stale_rc = HaEntry::conf(1, 11, ConfChange::PromoteLearner(4), &stale);
        let restore = |rec: Recovered| {
            RaftNode::new(
                NodeConfig::new(7, 1),
                NodeState {
                    hard_state: rec.hard_state,
                    log: rec.log,
                    membership: snap_membership.clone(),
                    pending_reset: rec.pending_reset,
                    watermark: rec.watermark,
                },
            )
        };

        let mut mem = MemStore::new(Geometry {
            segment_len: 64 * 1024,
            slots: 4,
        })
        .unwrap();
        let mut side = MemCheckpointStore::default();
        {
            let (mut w, _) =
                WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, at(0, 0)).unwrap();
            // A divergent (term 1) suffix 1..=12 whose entry 11 reconfigures to {1,2,3,4},
            // durable before a snapshot (10, 3) with voters {1,2,3} was installed...
            let mut suffix: Vec<HaEntry> = (1..=10).map(|i| noop(1, i)).collect();
            suffix.push(stale_rc.clone());
            suffix.push(noop(1, 12));
            write(&mut w, &mut side, &job(1, None, suffix, 1));
        }
        // Without the install the RC entry is live: the fixture really carries it.
        let (_, rec) = WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, at(0, 0)).unwrap();
        assert_eq!(rec.log.entry(11).map(|e| e.raw.clone()), Some(stale_rc.raw));
        assert_eq!(restore(rec).membership(), &stale);

        // ...and the replica crashed after publishing it, before its marker was written.
        let installed = ReplayBase {
            at: (10, 3),
            requires_reset: true,
            sidecar: load_hard_state(&mut side).unwrap(),
            min_replay_lsn: 0,
        };
        let (mut w, rec) =
            WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, installed).unwrap();
        assert_eq!(rec.pending_reset, Some((10, 3)));
        let node = restore(rec);
        assert_eq!(node.membership(), &snap_membership, "marker pending");
        assert_eq!(node.membership_at(10), snap_membership);
        assert_eq!(
            (node.log().last_index(), node.log().len()),
            (10, 0),
            "pre-install suffix (incl. the RC at 11) ignored"
        );

        // The marker is written first on the next job; a post-marker entry overwrites 11.
        write(
            &mut w,
            &mut side,
            &job(1, Some((10, 3)), vec![noop(3, 11)], 3),
        );
        drop(w);
        let (_, rec) = WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, installed).unwrap();
        assert_eq!((rec.log.last_index(), rec.log.term(11)), (11, Some(3)));
        assert_eq!(rec.pending_reset, None);
        let node = restore(rec);
        assert_eq!(node.membership(), &snap_membership, "marker durable");
        assert_eq!(node.membership_at(11), snap_membership);
    }

    /// P1-3 (R3): records below a local snapshot's replay floor never replay above it,
    /// even when a `TruncateToPrefix` dropped the overwrite that superseded them.
    #[test]
    fn min_replay_lsn_skips_a_superseded_run_whose_overwrite_was_lost() {
        let mut mem = MemStore::new(Geometry {
            segment_len: 64 * 1024,
            slots: 4,
        })
        .unwrap();
        let mut side = MemCheckpointStore::default();
        let mut runs = LogRuns::new(0);
        let d1 = {
            let (mut w, _) =
                WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, at(0, 0)).unwrap();
            w.persist(
                &job(1, None, (1..=12).map(|i| noop(1, i)).collect(), 1),
                &mut side,
            )
            .unwrap()
        };
        runs.job(&d1);
        assert_eq!((d1.wal_first, d1.first, d1.reset), (1, Some(1), None));
        assert_eq!(runs.min_replay_lsn(10), 1);
        // The device as it is before the overwrite: what a `TruncateToPrefix` that drops
        // the overwrite job recovers.
        let mut lost = mem.clone();
        // Term 2 overwrites 6..: a new run starts at the overwrite record.
        let d2 = {
            let (mut w, _) =
                WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, at(0, 0)).unwrap();
            w.persist(
                &job(2, None, (6..=11).map(|i| noop(2, i)).collect(), 2),
                &mut side,
            )
            .unwrap()
        };
        runs.job(&d2);
        assert_eq!(d2.wal_first, d1.wal_last + 1);
        assert_eq!(runs.min_replay_lsn(5), 1, "5 is still in the term-1 run");
        assert_eq!(runs.min_replay_lsn(10), d2.wal_first);
        // A local snapshot (10, 2) records the start of the run holding 10.
        let snap = ReplayBase {
            at: (10, 2),
            min_replay_lsn: runs.min_replay_lsn(10),
            ..ReplayBase::default()
        };
        let (_, rec) = WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, snap).unwrap();
        assert_eq!((rec.log.last_index(), rec.log.term(11)), (11, Some(2)));
        let (_, rec) = WalWriter::open(&mut lost, 0, ChainBreakPolicy::Refuse, snap).unwrap();
        assert_eq!(
            (rec.log.last_index(), rec.log.last_term()),
            (10, 2),
            "the term-1 suffix 11..=12 was re-attached to the term-2 snapshot"
        );
        // Without the replay floor it would be.
        let (_, rec) = WalWriter::open(&mut lost, 0, ChainBreakPolicy::Refuse, at(10, 2)).unwrap();
        assert_eq!((rec.log.last_index(), rec.log.term(12)), (12, Some(1)));
    }

    /// P1-2 (R3): a WAL commit whose watermark publish was lost is raised to the
    /// recovered log end, durably, by `adopt_recovered_tip`.
    #[test]
    fn recovered_tip_is_published_before_open_returns() {
        let mut mem = MemStore::new(Geometry {
            segment_len: 64 * 1024,
            slots: 4,
        })
        .unwrap();
        let mut side = MemCheckpointStore::default();
        {
            let (mut w, _) =
                WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, at(0, 0)).unwrap();
            let mut j = job(1, None, (1..=10).map(|i| noop(1, i)).collect(), 1);
            j.watermark = LogMark::at(10, 1);
            w.persist(&j, &mut side).unwrap();
            let mut j = job(2, None, vec![noop(1, 11)], 1);
            j.watermark = LogMark::at(11, 1);
            // WAL commit only: the crash hits before the watermark publish.
            w.write(&j).unwrap();
        }
        let sc = load_hard_state(&mut side).unwrap();
        assert_eq!(sc.watermark, LogMark::at(10, 1));
        let base = ReplayBase {
            sidecar: sc,
            ..ReplayBase::default()
        };
        let (mut w, mut rec) =
            WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, base).unwrap();
        w.adopt_recovered_tip(&mut rec, &mut side).unwrap();
        assert_eq!(rec.watermark, LogMark::at(11, 1));
        assert_eq!(
            load_hard_state(&mut side).unwrap().watermark,
            LogMark::at(11, 1)
        );
        assert_eq!(w.sidecar().watermark, LogMark::at(11, 1));
    }

    /// R14 P1-2: a lineage-carrying job publishes the lineage in the sidecar before its
    /// WAL frames, and a later lineage-free job never clears it.
    #[test]
    fn lineage_reaches_the_sidecar_before_the_wal_and_never_regresses() {
        let mut mem = MemStore::new(Geometry {
            segment_len: 64 * 1024,
            slots: 4,
        })
        .unwrap();
        let mut side = MemCheckpointStore::default();
        let (mut w, _) = WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, at(0, 0)).unwrap();
        let mut j = job(1, None, vec![noop(1, 1)], 1);
        j.hard_state.lineage_id = 0xAB;
        assert!(w.needs_hard_state(&j));
        assert!(matches!(w.write(&j), Err(PersistFailure::Fatal(_))));
        w.persist_hard_state(&j, &mut side).unwrap();
        assert_eq!(load_hard_state(&mut side).unwrap().lineage_id, 0xAB);
        w.write(&j).unwrap();
        let j2 = job(2, None, vec![noop(1, 2)], 1);
        assert!(
            !w.needs_hard_state(&j2),
            "a lineage-free job rewrites the sidecar"
        );
        w.persist(&j2, &mut side).unwrap();
        assert_eq!(load_hard_state(&mut side).unwrap().lineage_id, 0xAB);
        drop(w);
        let base = ReplayBase {
            sidecar: load_hard_state(&mut side).unwrap(),
            ..ReplayBase::default()
        };
        let (_, rec) = WalWriter::open(&mut mem, 0, ChainBreakPolicy::Refuse, base).unwrap();
        assert_eq!(rec.hard_state.lineage_id, 0xAB);
    }

    // ------------------------------------------------------------ durable-ops probe

    /// Durable steps of one rename-published sidecar (`DirCheckpointStore::publish`):
    /// tmp write, `fsync`, `rename`, `fsync(dir)`.
    const SIDECAR_PUBLISH_OPS: usize = 4;

    /// A `BlockStore` counting its durable writes (WAL frames and segment headers).
    struct CountingWal<S> {
        inner: S,
        writes: std::rc::Rc<std::cell::Cell<usize>>,
    }

    impl<S: BlockStore> BlockStore for CountingWal<S> {
        fn geometry(&self) -> Geometry {
            self.inner.geometry()
        }

        fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> rk_wal::Result<()> {
            self.inner.read_at(slot, offset, buf)
        }

        fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> rk_wal::Result<()> {
            self.writes.set(self.writes.get() + 1);
            self.inner.write_durable(slot, offset, data)
        }

        fn prepare_for_writes(&mut self) -> rk_wal::Result<()> {
            self.inner.prepare_for_writes()
        }
    }

    /// A snapshot store counting sidecar publishes and mark-slot writes; `marks: false`
    /// hides the mark slots (the sidecar-republish path every store took before them).
    #[derive(Debug, Default)]
    struct CountingCkpts {
        inner: MemCheckpointStore,
        marks: bool,
        publishes: usize,
        mark_writes: usize,
    }

    impl CheckpointStore for CountingCkpts {
        fn bind(&mut self, owner: u64) {
            self.inner.bind(owner);
        }
        fn bound_owner(&self) -> u64 {
            self.inner.bound_owner()
        }
        fn list(&mut self) -> std::io::Result<Vec<u64>> {
            self.inner.list()
        }
        fn read(&mut self, index: u64, max_len: u64) -> std::io::Result<Vec<u8>> {
            self.inner.read(index, max_len)
        }
        fn publish(&mut self, index: u64, bytes: &[u8]) -> std::io::Result<()> {
            self.publishes += 1;
            self.inner.publish(index, bytes)
        }
        fn remove(&mut self, index: u64) -> std::io::Result<()> {
            self.inner.remove(index)
        }
        fn supports_mark_slots(&self) -> bool {
            self.marks
        }
        fn read_mark_slots(&mut self) -> std::io::Result<Option<Vec<u8>>> {
            if self.marks {
                self.inner.read_mark_slots()
            } else {
                Ok(None)
            }
        }
        fn write_mark_slot(&mut self, slot: u8, bytes: &[u8]) -> std::io::Result<()> {
            self.mark_writes += 1;
            self.inner.write_mark_slot(slot, bytes)
        }
    }

    /// Average durable ops of one steady-state batch (one job, no `(term, vote)` change,
    /// the watermark advancing), exactly as the production writer runs it
    /// (`WalWriter::persist` = sidecar if changed → WAL commit → watermark publish).
    fn durable_ops_per_batch(ck: &mut CountingCkpts) -> usize {
        const BATCHES: usize = 8;
        let writes = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let wal = CountingWal {
            inner: MemStore::new(Geometry {
                segment_len: 64 * 1024,
                slots: 4,
            })
            .unwrap(),
            writes: std::rc::Rc::clone(&writes),
        };
        let (mut w, _) = WalWriter::open(wal, 0, ChainBreakPolicy::Refuse, at(0, 0)).unwrap();
        // Design C after its format transition (F-050); a slotless store ignores it.
        w.enable_mark_slots();
        // Warm-up: the term / vote change and the first segment activation.
        let mut first = job(1, None, vec![noop(1, 1)], 1);
        first.watermark = LogMark::at(1, 1);
        w.persist(&first, &mut *ck).unwrap();
        writes.set(0);
        ck.publishes = 0;
        ck.mark_writes = 0;
        for i in (2u64..).take(BATCHES) {
            let mut j = job(i, None, vec![noop(1, i)], 1);
            j.watermark = LogMark::at(i, 1);
            w.persist(&j, &mut *ck).unwrap();
        }
        let ops = writes.get() + SIDECAR_PUBLISH_OPS * ck.publishes + ck.mark_writes;
        // A single extra operation across the run must trip the budget.
        ops.div_ceil(BATCHES)
    }

    /// Probe (crate-perf HANDOFF §2 item 2): durable ops per watermark-advancing batch,
    /// with mark slots (design C, measured) and without them (the sidecar republish every
    /// batch paid before: 1 WAL frame + a 4-step publish).
    #[test]
    fn durable_ops_per_batch_probe() {
        const DURABLE_OPS_PER_BATCH_BUDGET: usize = 2; // one WAL frame and one mark slot
        let mut ck = CountingCkpts {
            marks: true,
            ..CountingCkpts::default()
        };
        let n = durable_ops_per_batch(&mut ck);
        assert_eq!(
            ck.publishes, 0,
            "steady batches never republish the sidecar"
        );
        let mut legacy = CountingCkpts::default();
        let before = durable_ops_per_batch(&mut legacy);
        assert!(n < before, "mark slots {n} >= sidecar republish {before}");
        assert!(
            n <= DURABLE_OPS_PER_BATCH_BUDGET,
            "DURABLE_OPS_PER_BATCH measured {n} (sidecar republish: {before})"
        );
    }

    /// P1-7 (R3): jobs queued ahead of a snapshot reset marker are dropped, never written.
    #[test]
    fn a_queued_reset_marker_supersedes_the_jobs_ahead_of_it() {
        let q = [
            job(1, None, vec![noop(1, 1)], 1),
            job(2, None, vec![noop(1, 2)], 1),
            job(3, Some((50, 1)), vec![], 1),
            job(4, None, vec![noop(1, 51)], 1),
        ];
        assert_eq!(superseded_jobs(q.iter()), 2);
        assert_eq!(superseded_jobs(q[..2].iter()), 0);
        assert_eq!(superseded_jobs(q[2..].iter()), 0);
        let two = [q[2].clone(), q[3].clone(), job(5, Some((60, 1)), vec![], 1)];
        assert_eq!(superseded_jobs(two.iter()), 2, "the newest marker wins");
    }
}
