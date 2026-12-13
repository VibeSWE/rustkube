//! Offline, read-only recovery of an HA cluster's **committed** state from the stores of
//! stopped voters (the HA cold save at a rollback fence, F-046).
//!
//! A running voter's state is its newest snapshot plus the WAL tail above it, but only
//! the part of that tail a quorum committed is cluster state. With every voter stopped
//! this module rebuilds exactly that, never writing a byte to any voter store:
//!
//! 1. **Load** each voter read-only ([`OfflineVoter::load`]): the hard-state sidecar
//!    ([`load_hard_state`]), the newest verifying `RKHS` snapshot (genuinely corrupt
//!    files are skipped like recovery skips them; an unsupported format or a
//!    lineage-free snapshot fails closed) and the persisted Raft log
//!    ([`WalWriter::scan_entries_read_only`], which tolerates a recycled WAL prefix).
//! 2. **Identity** ([`recover_committed`]): every voter must carry the same nonzero
//!    cluster lineage and its snapshots the same cluster ID; the voter count comes from
//!    the newest snapshot's authoritative membership (or the caller when no voter holds
//!    a snapshot), and at least a majority of it must be present.
//! 3. **Base:** the newest snapshot `(S, T)` any voter holds (snapshots only ever cover
//!    committed state).
//! 4. **Merge** `(S, bound]` with [`merge_committed`]: the evidence rules of the
//!    etcd-shim WAL oracle (persisted commit, current-term quorum, snapshot markers,
//!    Log Matching), failing closed when any committed index cannot be proven.
//! 5. **Apply** the merged entries to the base state exactly like the replica's apply
//!    path (`apply_entry`, TTL index, replicated compaction floor), verifying every
//!    entry's revision, `create_rev` and `version` (a divergence fails closed).

use core::borrow::Borrow;
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read as _};

use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{KvStore, TxnReturnFlags};
use rk_wal::{BlockStore, ChainBreakPolicy};

use crate::StoreCapture;
use crate::checkpoint::{CHECKPOINT_MAGIC, Checkpoint, CheckpointStore};
use crate::codec::{CodecError, EntryKind};
use crate::ha::conf::Membership;
use crate::ha::lineage;
use crate::ha::log::{HaEntry, HaPayload};
use crate::ha::persist::{HARD_STATE_INDEX, ScannedWal, Sidecar, WalWriter, load_hard_state};
use crate::ha::snapshot::{
    HaSnapMeta, SNAPSHOT_MAGIC, decode_rkhs_reader, decode_snapshot, scan_rkhs_reader,
};
use crate::raft::{Applied, apply_entry};
use crate::ttl::TtlIndex;

/// Why an offline recovery failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfflineFailure {
    /// Refused for safety: too few voters for a majority, unknown voter count, mixed
    /// lineages or cluster IDs, a store that is not an established HA voter.
    Refused,
    /// The committed state cannot be proven: conflicting payloads, missing committed
    /// history, a log the state machine diverges from.
    Unprovable,
    /// A voter store could not be read (I/O, corrupt sidecar, unsupported format).
    Store,
}

#[derive(Debug)]
struct OfflineErrorInner {
    kind: OfflineFailure,
    detail: String,
}

/// Offline recovery error (one boxed pointer).
#[derive(Debug)]
pub struct OfflineError(Box<OfflineErrorInner>);

const _: () = assert!(core::mem::size_of::<OfflineError>() <= 24);

impl OfflineError {
    /// Constructs an offline recovery error (cold path).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn new(kind: OfflineFailure, detail: impl Into<String>) -> Self {
        fail(kind, detail)
    }

    /// The category.
    #[must_use]
    pub fn kind(&self) -> OfflineFailure {
        self.0.kind
    }

    /// Human-readable detail.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }
}

impl fmt::Display for OfflineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.detail)
    }
}

impl std::error::Error for OfflineError {}

#[cold]
#[inline(never)]
fn fail(kind: OfflineFailure, detail: impl Into<String>) -> OfflineError {
    OfflineError(Box::new(OfflineErrorInner {
        kind,
        detail: detail.into(),
    }))
}

/// One member's persisted Raft log, as recovered read-only from its WAL
/// ([`WalWriter::scan_entries_read_only`]).
#[derive(Clone, Debug, Default)]
pub struct MemberLog {
    /// Highest commit index the member persisted (hard states, snapshot markers).
    pub commit: u64,
    /// Highest durable Raft hard-state term the member persisted (may exceed every
    /// surviving entry term: the merge treats it as evidence of the current term).
    pub hard_state_term: u64,
    /// Latest snapshot reset marker `(index, term)`: entries at or below it are held
    /// only when they provably match it.
    pub snapshot: Option<(u64, u64)>,
    /// Held entries by index.
    pub entries: BTreeMap<u64, HaEntry>,
}

impl MemberLog {
    /// The log [`WalWriter::scan_entries_read_only`] recovered.
    #[must_use]
    pub fn from_scan(scanned: ScannedWal) -> Self {
        MemberLog {
            commit: scanned.commit,
            hard_state_term: scanned.hard_state_term,
            snapshot: scanned.snapshot,
            entries: scanned.entries.into_iter().map(|e| (e.index, e)).collect(),
        }
    }

    fn holds(&self, idx: u64, entry: &HaEntry) -> bool {
        self.entries
            .get(&idx)
            .is_some_and(|e| e.term == entry.term && e.raw == entry.raw)
    }
}

/// Reconstructs the committed Raft log `(base.0, bound]` above the committed snapshot
/// `base = (S, T)` (`(0, 0)`: from genesis) from every member's persisted log, emitting
/// an entry only with evidence that it is committed, and failing closed (`Err`)
/// whenever committed history cannot be proven. `quorum` is the cluster's majority
/// (never derived from how many logs were supplied).
///
/// * **Bound.** `bound = max(max_commit, established)`. `max_commit` is the highest
///   commit index any member persisted. `established` is the highest index whose entry
///   a quorum holds identically **with the current term** `max(durable hard-state term,
///   highest entry term, highest snapshot term)` across members (a current-term entry
///   on a majority is committed — Raft §5.4.2 — and so is its whole prefix). A
///   majority-held entry of an older term above `max_commit` is never emitted: it can
///   still be overwritten (Raft Figure 8), even when no entry of the newer term
///   survived (only a hard state, i.e. a vote, records it).
/// * **Snapshot authority.** A snapshot marker `(s, t)` on any member — and the base
///   snapshot itself — proves raft index `s` committed with term `t`, even when its
///   holder no longer has the entry: an entry at `s` of any other term is contradicted
///   and never emitted (nor does it certify its prefix), the matching entry is
///   certified by the marker itself, and when no member retains it the merge fails
///   closed.
/// * **Evidence per index** `S < i <= bound`, member `m` holding entry `e`:
///   (a) `i <= m.commit` (a member's log up to its own commit index is committed);
///   (b) a quorum holds `e` identically (at a committed index two quorums intersect);
///   (c) `m`'s certified entry at `i + 1` (Log Matching: an identical entry at `i + 1`
///   proves an identical prefix). Every certified copy must be identical.
/// * **Fail closed** when `max_commit` lies above every persisted entry and snapshot
///   (a committed suffix is missing), when two members hold conflicting payloads for
///   one `(index, term)`, when certified copies disagree, or when no member holds a
///   certified copy of some committed index above `S` — e.g. history only covered by
///   snapshots (recycled WAL prefixes) newer than the base on every member. A single
///   member's recycled prefix is fine as long as other members still prove that
///   history.
pub fn merge_committed<M: Borrow<MemberLog>>(
    members: &[M],
    base: (u64, u64),
    quorum: usize,
) -> Result<Vec<HaEntry>, String> {
    let base_index = base.0;
    let quorum = quorum.max(1);
    let (max_commit, max_index, snapshot_terms) = evidence_bounds(members, base)?;
    let max_term = current_term(members, &snapshot_terms);

    // The entry a quorum holds identically at `idx`, if any.
    let quorum_entry = |idx: u64| -> Option<&HaEntry> {
        let mut candidates: Vec<(&HaEntry, usize)> = Vec::new();
        for m in members {
            let m = m.borrow();
            if let Some(e) = m.entries.get(&idx) {
                match candidates
                    .iter_mut()
                    .find(|(c, _)| c.term == e.term && c.raw == e.raw)
                {
                    Some((_, n)) => *n += 1,
                    None => candidates.push((e, 1)),
                }
            }
        }
        candidates
            .into_iter()
            .find(|(_, n)| *n >= quorum)
            .map(|(e, _)| e)
    };
    let established = (1..=max_index)
        .rev()
        .find(|&idx| quorum_entry(idx).is_some_and(|e| e.term == max_term))
        .unwrap_or(0);
    let bound = max_commit.max(established);

    // Downward sweep: `certified[m]` = member `m`'s entry at `idx + 1` was certified.
    let mut certified = vec![false; members.len()];
    let mut out: Vec<HaEntry> =
        Vec::with_capacity(usize::try_from(bound.saturating_sub(base_index)).unwrap_or(0));
    for idx in (base_index.saturating_add(1)..=bound).rev() {
        let quorum_copy = quorum_entry(idx);
        let snapshot_term = snapshot_terms.get(&idx).copied();
        let mut chosen: Option<&HaEntry> = None;
        let mut contradicted: Option<u64> = None;
        let mut next_certified = vec![false; members.len()];
        for (k, m) in members.iter().enumerate() {
            let m = m.borrow();
            let Some(e) = m.entries.get(&idx) else {
                continue;
            };
            if let Some(t) = snapshot_term {
                if e.term != t {
                    // Contradicted by a committed snapshot: never emitted, and it
                    // certifies nothing below it either.
                    contradicted = Some(e.term);
                    continue;
                }
            }
            let by_snapshot = snapshot_term == Some(e.term);
            let by_chain = certified.get(k).copied().unwrap_or(false);
            let by_quorum = quorum_copy.is_some_and(|q| m.holds(idx, q));
            if !(idx <= m.commit || by_quorum || by_chain || by_snapshot) {
                continue;
            }
            if let Some(c) = chosen {
                if c.term != e.term || c.raw != e.raw {
                    return Err(format!(
                        "conflicting committed entries at raft index {idx} (terms {} and {})",
                        c.term, e.term
                    ));
                }
            }
            chosen = Some(e);
            if let Some(slot) = next_certified.get_mut(k) {
                *slot = true;
            }
        }
        check_log_matching(members, idx)?;
        let Some(chosen) = chosen else {
            if let (Some(t), Some(bad)) = (snapshot_term, contradicted) {
                return Err(format!(
                    "snapshot marker ({idx}, term {t}) contradicts held entries of term {bad} \
                     and no member retains the committed entry at raft index {idx}"
                ));
            }
            let snapshot_only = members
                .iter()
                .any(|m| m.borrow().snapshot.is_some_and(|(s, _)| idx <= s));
            return Err(format!(
                "no member holds a certified copy of committed raft index {idx} \
                 (bound={bound}, max_commit={max_commit}, established={established}{})",
                if snapshot_only {
                    ", history only covered by snapshots"
                } else {
                    ""
                }
            ));
        };
        out.push(chosen.clone());
        certified = next_certified;
    }
    out.reverse();
    Ok(out)
}

/// `(max_commit, max_index, committed snapshot terms)` of `members` above the committed
/// snapshot `base`, failing closed when a committed suffix is missing or a snapshot
/// marker contradicts another one or the base.
fn evidence_bounds<M: Borrow<MemberLog>>(
    members: &[M],
    (base_index, base_term): (u64, u64),
) -> Result<(u64, u64, BTreeMap<u64, u64>), String> {
    let max_commit = members.iter().map(|m| m.borrow().commit).max().unwrap_or(0);
    let max_index = members
        .iter()
        .filter_map(|m| m.borrow().entries.last_key_value().map(|(i, _)| *i))
        .max()
        .unwrap_or(0);
    let max_snapshot = members
        .iter()
        .filter_map(|m| m.borrow().snapshot.map(|(i, _)| i))
        .max()
        .unwrap_or(0)
        .max(base_index);
    if max_commit > max_index.max(max_snapshot) {
        return Err(format!(
            "persisted commit index {max_commit} lies above every persisted entry ({max_index}) \
             and snapshot ({max_snapshot}): committed history is missing"
        ));
    }
    let mut snapshot_terms = snapshot_marker_terms(members)?;
    if base_index > 0 {
        if let Some(prev) = snapshot_terms.insert(base_index, base_term) {
            if prev != base_term {
                return Err(format!(
                    "base snapshot ({base_index}, term {base_term}) conflicts with a snapshot \
                     marker of term {prev}"
                ));
            }
        }
    }
    Ok((max_commit, max_index, snapshot_terms))
}

/// Snapshot markers are committed evidence: `index -> term`, which every member's
/// marker at that index must agree on.
fn snapshot_marker_terms<M: Borrow<MemberLog>>(
    members: &[M],
) -> Result<BTreeMap<u64, u64>, String> {
    let mut terms: BTreeMap<u64, u64> = BTreeMap::new();
    for (s_idx, s_term) in members.iter().filter_map(|m| m.borrow().snapshot) {
        if let Some(prev) = terms.insert(s_idx, s_term) {
            if prev != s_term {
                return Err(format!(
                    "conflicting snapshot markers at raft index {s_idx} (terms {prev} and {s_term})"
                ));
            }
        }
    }
    Ok(terms)
}

/// The cluster's current term as far as any durable evidence shows:
/// `max(durable hard-state term, highest entry term, highest snapshot term)`.
fn current_term<M: Borrow<MemberLog>>(members: &[M], snapshot_terms: &BTreeMap<u64, u64>) -> u64 {
    let max_entry_term = members
        .iter()
        .flat_map(|m| m.borrow().entries.values().map(|e| e.term))
        .max()
        .unwrap_or(0);
    let max_hard_state_term = members
        .iter()
        .map(|m| m.borrow().hard_state_term)
        .max()
        .unwrap_or(0);
    let max_snapshot_term = snapshot_terms.values().copied().max().unwrap_or(0);
    max_hard_state_term
        .max(max_entry_term)
        .max(max_snapshot_term)
}

/// Raft Log Matching: two members' entries at `idx` with the same term must be
/// identical.
fn check_log_matching<M: Borrow<MemberLog>>(members: &[M], idx: u64) -> Result<(), String> {
    for (a, ea) in members
        .iter()
        .filter_map(|m| m.borrow().entries.get(&idx))
        .enumerate()
    {
        for eb in members
            .iter()
            .filter_map(|m| m.borrow().entries.get(&idx))
            .skip(a + 1)
        {
            if ea.term == eb.term && ea.raw != eb.raw {
                return Err(format!(
                    "Raft Log Matching violation at index {idx}, term {}: conflicting payloads across members",
                    ea.term
                ));
            }
        }
    }
    Ok(())
}

/// Lightweight read-only metadata of one stopped voter: stream-verifies snapshots
/// without decoding `Vec<KvEntry>` into memory so only the single winning voter's base
/// snapshot is ever materialized ([`recover_committed_with`]).
#[derive(Debug)]
pub struct OfflineVoterMeta {
    /// The hard-state sidecar (lineage, term, vote, watermark).
    pub sidecar: Sidecar,
    /// Metadata of the newest snapshot that stream-verified completely (`None`: none).
    pub snapshot: Option<HaSnapMeta>,
    /// The persisted Raft log; its `hard_state_term` is raised to the sidecar's term.
    pub log: MemberLog,
}

impl OfflineVoterMeta {
    /// Loads a stopped voter read-only, stream-verifying its newest snapshot without
    /// buffering the full file or decoding `Vec<KvEntry>`.
    pub fn load<S: BlockStore>(
        wal: &mut S,
        ckpts: &mut dyn CheckpointStore,
        max_snapshot_bytes: u64,
    ) -> Result<Self, OfflineError> {
        let scanned =
            WalWriter::<S>::scan_entries_read_only(wal, ChainBreakPolicy::TruncateToPrefix)
                .map_err(|e| fail(OfflineFailure::Store, format!("scan HA WAL: {e}")))?;
        let sidecar = load_hard_state(ckpts).map_err(|e| {
            fail(
                OfflineFailure::Store,
                format!("load hard-state sidecar: {e}"),
            )
        })?;
        let snapshot = newest_snapshot_meta(ckpts, max_snapshot_bytes)?;
        let mut log = MemberLog::from_scan(scanned);
        log.hard_state_term = log.hard_state_term.max(sidecar.term);
        Ok(OfflineVoterMeta {
            sidecar,
            snapshot,
            log,
        })
    }

    fn lineage(&self) -> Result<u64, OfflineError> {
        let snap = self.snapshot.as_ref().map_or(0, |m| m.lineage_id);
        if lineage::conflicts(snap, self.sidecar.lineage_id) {
            return Err(fail(
                OfflineFailure::Refused,
                "snapshot and hard-state sidecar disagree on the cluster lineage",
            ));
        }
        Ok(snap.max(self.sidecar.lineage_id))
    }
}

/// One stopped voter's durable state, loaded without writing a byte.
#[derive(Debug)]
pub struct OfflineVoter {
    /// The hard-state sidecar (lineage, term, vote, watermark).
    pub sidecar: Sidecar,
    /// The newest snapshot that verifies completely (`None`: no snapshot).
    pub snapshot: Option<(HaSnapMeta, Checkpoint)>,
    /// The persisted Raft log; its `hard_state_term` is raised to the sidecar's term.
    pub log: MemberLog,
}

impl OfflineVoter {
    /// Loads a stopped voter from its WAL device `wal` (scanned through a read-only
    /// adapter: never `prepare_for_writes`, never a write) and its snapshot store
    /// `ckpts` (only `list`, `read` and `read_mark_slots`), reading snapshot files of at
    /// most `max_snapshot_bytes` (also the decompressed bound).
    ///
    /// # Errors
    ///
    /// [`OfflineFailure::Store`] when the WAL, the sidecar or a snapshot cannot be read
    /// or uses an unsupported format; [`OfflineFailure::Refused`] for a raw
    /// single-node checkpoint (an un-upgraded store).
    pub fn load<S: BlockStore>(
        wal: &mut S,
        ckpts: &mut dyn CheckpointStore,
        max_snapshot_bytes: u64,
    ) -> Result<Self, OfflineError> {
        let scanned =
            WalWriter::<S>::scan_entries_read_only(wal, ChainBreakPolicy::TruncateToPrefix)
                .map_err(|e| fail(OfflineFailure::Store, format!("scan HA WAL: {e}")))?;
        Self::from_scan(scanned, ckpts, max_snapshot_bytes)
    }

    /// Non-generic half of [`Self::load`].
    fn from_scan(
        scanned: ScannedWal,
        ckpts: &mut dyn CheckpointStore,
        max_snapshot_bytes: u64,
    ) -> Result<Self, OfflineError> {
        let sidecar = load_hard_state(ckpts).map_err(|e| {
            fail(
                OfflineFailure::Store,
                format!("load hard-state sidecar: {e}"),
            )
        })?;
        let snapshot = newest_snapshot(ckpts, max_snapshot_bytes)?;
        let mut log = MemberLog::from_scan(scanned);
        log.hard_state_term = log.hard_state_term.max(sidecar.term);
        Ok(OfflineVoter {
            sidecar,
            snapshot,
            log,
        })
    }

    /// The voter's persisted lineage: its snapshot's and its sidecar's (which must not
    /// conflict).
    fn lineage(&self) -> Result<u64, OfflineError> {
        let snap = self.snapshot.as_ref().map_or(0, |(m, _)| m.lineage_id);
        if lineage::conflicts(snap, self.sidecar.lineage_id) {
            return Err(fail(
                OfflineFailure::Refused,
                "snapshot and hard-state sidecar disagree on the cluster lineage",
            ));
        }
        Ok(snap.max(self.sidecar.lineage_id))
    }
}

/// Stream-verifies and returns metadata of the newest valid snapshot in `ckpts` without
/// decoding `Vec<KvEntry>` or buffering the full file in RAM.
fn newest_snapshot_meta(
    ckpts: &mut dyn CheckpointStore,
    max: u64,
) -> Result<Option<HaSnapMeta>, OfflineError> {
    let mut all = ckpts
        .list()
        .map_err(|e| fail(OfflineFailure::Store, format!("list HA snapshots: {e}")))?;
    all.retain(|&i| i != HARD_STATE_INDEX);
    all.sort_unstable_by(|a, b| b.cmp(a));
    all.dedup();
    for index in all {
        let (mut reader, _) = match ckpts.open_read(index, max) {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(fail(
                    OfflineFailure::Store,
                    format!("read HA snapshot {index}: {e}"),
                ));
            }
        };
        let mut magic = [0u8; 4];
        let mut got = 0usize;
        while got < 4 {
            let Some(dst) = magic.get_mut(got..) else {
                break;
            };
            match reader.read(dst) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    return Err(fail(
                        OfflineFailure::Store,
                        format!("read HA snapshot {index}: {e}"),
                    ));
                }
            }
        }
        if got < 4 {
            continue;
        }
        if magic == CHECKPOINT_MAGIC {
            return Err(fail(
                OfflineFailure::Refused,
                format!("raw single-node checkpoint {index} in an HA snapshot store (un-upgraded)"),
            ));
        }
        if magic != SNAPSHOT_MAGIC {
            continue;
        }
        let mut chained = io::Cursor::new(magic).chain(reader);
        let meta = match scan_rkhs_reader(&mut chained, max, max, false, |_, _, _, _, _| Ok(()))
            .map_err(|e| {
                fail(
                    OfflineFailure::Store,
                    format!("read HA snapshot {index}: {e}"),
                )
            })? {
            Ok((m, _, _)) => m,
            Err(CodecError::TooLarge) => {
                return Err(fail(
                    OfflineFailure::Store,
                    format!("HA snapshot {index}: {}", CodecError::TooLarge),
                ));
            }
            Err(e) if e.is_unsupported_format() => {
                // Distinguish version/flag bit rot from a genuine future envelope.
                drop(chained);
                let bytes = match ckpts.read(index, max) {
                    Ok(b) => b,
                    Err(re) if re.kind() == io::ErrorKind::NotFound => continue,
                    Err(re) => {
                        return Err(fail(
                            OfflineFailure::Store,
                            format!("read HA snapshot {index}: {re}"),
                        ));
                    }
                };
                match decode_snapshot(&bytes, max) {
                    Ok((m, _)) => m,
                    Err(fe) if fe.is_unsupported_format() || matches!(fe, CodecError::TooLarge) => {
                        return Err(fail(
                            OfflineFailure::Store,
                            format!("HA snapshot {index}: {fe}"),
                        ));
                    }
                    Err(_corrupt) => continue,
                }
            }
            Err(_corrupt) => continue,
        };
        if meta.index != index || !meta.authoritative_membership || meta.lineage_id == 0 {
            return Err(fail(
                OfflineFailure::Store,
                format!(
                    "HA snapshot {index} is misnamed or lacks authoritative membership / lineage"
                ),
            ));
        }
        return Ok(Some(meta));
    }
    Ok(None)
}

/// Decodes the winning base snapshot at `index` directly from `ckpts` using streaming
/// decompression (no full-file `Vec<u8>` or uncompressed `raw` buffer).
pub fn decode_snapshot_from_store(
    ckpts: &mut dyn CheckpointStore,
    index: u64,
    max: u64,
) -> Result<Checkpoint, OfflineError> {
    let (mut reader, _) = ckpts.open_read(index, max).map_err(|e| {
        fail(
            OfflineFailure::Store,
            format!("read HA snapshot {index}: {e}"),
        )
    })?;
    let (meta, ck, _) = decode_rkhs_reader(&mut reader, max, max)
        .map_err(|e| {
            fail(
                OfflineFailure::Store,
                format!("read HA snapshot {index}: {e}"),
            )
        })?
        .map_err(|e| {
            fail(
                OfflineFailure::Store,
                format!("decode HA snapshot {index}: {e}"),
            )
        })?;
    if meta.index != index || !meta.authoritative_membership || meta.lineage_id == 0 {
        return Err(fail(
            OfflineFailure::Store,
            format!("HA snapshot {index} is misnamed or lacks authoritative membership / lineage"),
        ));
    }
    Ok(ck)
}

/// The newest snapshot of `ckpts` that verifies completely (read-only).
fn newest_snapshot(
    ckpts: &mut dyn CheckpointStore,
    max: u64,
) -> Result<Option<(HaSnapMeta, Checkpoint)>, OfflineError> {
    let Some(meta) = newest_snapshot_meta(ckpts, max)? else {
        return Ok(None);
    };
    let ck = decode_snapshot_from_store(ckpts, meta.index, max)?;
    Ok(Some((meta, ck)))
}

/// The committed cluster state [`recover_committed`] rebuilt.
#[derive(Debug)]
pub struct CommittedState {
    /// The applied keyspace, replicated compaction floor and TTL table.
    pub capture: StoreCapture,
    /// Raft index of the last committed entry (the base snapshot's when none above it).
    pub index: u64,
    /// Its term.
    pub term: u64,
    /// Index of the base snapshot (`0`: rebuilt from genesis).
    pub base_index: u64,
    /// Voters of the cluster (the quorum was derived from them).
    pub voters: usize,
    /// The common cluster lineage.
    pub lineage_id: u64,
}

/// The voter count: the base snapshot's authoritative membership, else the caller's.
fn cluster_voters(
    base: Option<&Membership>,
    voter_count: Option<usize>,
) -> Result<usize, OfflineError> {
    let n = match (base.map(|m| m.voters().len()), voter_count) {
        (Some(n), Some(c)) if n != c => {
            return Err(fail(
                OfflineFailure::Refused,
                format!("the newest HA snapshot records {n} voters, not the {c} given"),
            ));
        }
        (Some(n), _) | (None, Some(n)) => n,
        (None, None) => {
            return Err(fail(
                OfflineFailure::Refused,
                "no voter holds an HA snapshot recording the membership: the voter count \
                 must be given",
            ));
        }
    };
    if n == 0 {
        return Err(fail(OfflineFailure::Refused, "the cluster has no voters"));
    }
    Ok(n)
}

/// A voter's base snapshot: its metadata and decoded checkpoint.
type BaseSnapshot = (HaSnapMeta, Checkpoint);

/// Checks that every voter belongs to one history and returns its lineage and the base
/// snapshot (the newest any voter holds).
fn common_identity(voters: &[OfflineVoter]) -> Result<(u64, Option<&BaseSnapshot>), OfflineError> {
    let mut found = lineage::UNASSIGNED;
    let mut cluster_id: Option<u64> = None;
    let mut base: Option<&BaseSnapshot> = None;
    for (i, v) in voters.iter().enumerate() {
        let l = v.lineage()?;
        if l == lineage::UNASSIGNED {
            return Err(fail(
                OfflineFailure::Refused,
                format!("voter #{i} has no cluster lineage: not an established HA voter"),
            ));
        }
        if found != lineage::UNASSIGNED && found != l {
            return Err(fail(
                OfflineFailure::Refused,
                format!(
                    "voter #{i} belongs to another cluster history (lineage {l:#x}, not {found:#x})"
                ),
            ));
        }
        found = l;
        if let Some(snap) = v.snapshot.as_ref() {
            let meta = &snap.0;
            if cluster_id.is_some_and(|c| c != meta.cluster_id) {
                return Err(fail(
                    OfflineFailure::Refused,
                    format!("voter #{i}'s snapshot belongs to another cluster ID"),
                ));
            }
            cluster_id = Some(meta.cluster_id);
            if base.is_none_or(|(b, _)| meta.index > b.index) {
                base = Some(snap);
            }
        }
    }
    Ok((found, base))
}

type IdentityMeta<'a> = (u64, Option<(usize, &'a HaSnapMeta)>);

/// Checks common lineage/cluster identity across metadata-only voters and returns
/// `(lineage_id, Some((winner_voter_index, &HaSnapMeta)))`.
fn common_identity_meta(voters: &[OfflineVoterMeta]) -> Result<IdentityMeta<'_>, OfflineError> {
    let mut found = lineage::UNASSIGNED;
    let mut cluster_id: Option<u64> = None;
    let mut base: Option<(usize, &HaSnapMeta)> = None;
    for (i, v) in voters.iter().enumerate() {
        let l = v.lineage()?;
        if l == lineage::UNASSIGNED {
            return Err(fail(
                OfflineFailure::Refused,
                format!("voter #{i} has no cluster lineage: not an established HA voter"),
            ));
        }
        if found != lineage::UNASSIGNED && found != l {
            return Err(fail(
                OfflineFailure::Refused,
                format!(
                    "voter #{i} belongs to another cluster history (lineage {l:#x}, not {found:#x})"
                ),
            ));
        }
        found = l;
        if let Some(meta) = v.snapshot.as_ref() {
            if cluster_id.is_some_and(|c| c != meta.cluster_id) {
                return Err(fail(
                    OfflineFailure::Refused,
                    format!("voter #{i}'s snapshot belongs to another cluster ID"),
                ));
            }
            cluster_id = Some(meta.cluster_id);
            if base.is_none_or(|(_, b)| meta.index > b.index) {
                base = Some((i, meta));
            }
        }
    }
    Ok((found, base))
}

/// [`check_distinct_members`] over lightweight [`OfflineVoterMeta`] (no decoded
/// checkpoints required).
pub fn check_distinct_members_meta(
    voters: &[OfflineVoterMeta],
    members: &[u64],
    cluster_id: Option<u64>,
) -> Result<(), OfflineError> {
    if voters.len() != members.len() {
        return Err(fail(
            OfflineFailure::Refused,
            "one member ID per voter store is required",
        ));
    }
    let (_, base) = common_identity_meta(voters)?;
    let base_meta = base.map(|(_, m)| m);
    check_distinct_members_inner(
        base_meta,
        voters.iter().map(|v| &v.log),
        members,
        cluster_id,
    )
}

fn check_distinct_members_inner<'a>(
    base: Option<&HaSnapMeta>,
    logs: impl Iterator<Item = &'a MemberLog>,
    members: &[u64],
    cluster_id: Option<u64>,
) -> Result<(), OfflineError> {
    if let (Some(meta), Some(c)) = (base, cluster_id) {
        if meta.cluster_id != c {
            return Err(fail(
                OfflineFailure::Refused,
                format!(
                    "the voter identities name cluster {c:#x}, the snapshots cluster {:#x}",
                    meta.cluster_id
                ),
            ));
        }
    }
    let base_at = base.map_or(0, |m| m.index);
    let mut eligible: Vec<u64> = base.map_or_else(Vec::new, |m| m.membership.voters().to_vec());
    for log in logs {
        for (_, e) in log.entries.range(base_at.saturating_add(1)..) {
            if let Ok(HaPayload::Conf { membership, .. }) = e.payload() {
                eligible.extend_from_slice(membership.voters());
            }
        }
    }
    let mut seen: Vec<u64> = Vec::with_capacity(members.len());
    for &id in members {
        if id == 0 || seen.contains(&id) {
            return Err(fail(
                OfflineFailure::Refused,
                format!(
                    "member {id} is given more than once: copies of one voter's store are \
                     never independent votes"
                ),
            ));
        }
        if !eligible.is_empty() && !eligible.contains(&id) {
            return Err(fail(
                OfflineFailure::Refused,
                format!("member {id} is not a voter of the cluster's membership {eligible:?}"),
            ));
        }
        seen.push(id);
    }
    Ok(())
}

/// F-100 (Astra rc2 #3): checks that `voters[k]` is member `members[k]` and that no
/// member is given twice. Two copies of one voter's store (a copied or moved
/// directory, a bind mount) would otherwise count as two votes in
/// [`recover_committed`]'s quorum evidence. Every ID must be nonzero, distinct and
/// eligible: a voter of the newest snapshot's membership or of any membership change
/// logged above it. `cluster_id` is the cluster the identities were recorded for, and
/// must match the snapshots'.
///
/// # Errors
///
/// [`OfflineFailure::Refused`] naming the duplicate, ineligible or foreign member (or a
/// length mismatch).
pub fn check_distinct_members(
    voters: &[OfflineVoter],
    members: &[u64],
    cluster_id: Option<u64>,
) -> Result<(), OfflineError> {
    if voters.len() != members.len() {
        return Err(fail(
            OfflineFailure::Refused,
            "one member ID per voter store is required",
        ));
    }
    let (_, base) = common_identity(voters)?;
    check_distinct_members_inner(
        base.map(|(m, _)| m),
        voters.iter().map(|v| &v.log),
        members,
        cluster_id,
    )
}

/// [`recover_committed`] over lightweight [`OfflineVoterMeta`], invoking `load_base`
/// ONLY for the single winning voter `(winner_idx, snapshot_index)` so non-winning
/// voters' snapshots are never decoded into RAM.
pub fn recover_committed_with<F>(
    voters: &[OfflineVoterMeta],
    voter_count: Option<usize>,
    load_base: F,
) -> Result<CommittedState, OfflineError>
where
    F: FnOnce(usize, u64) -> Result<Checkpoint, OfflineError>,
{
    let (lineage_id, base) = common_identity_meta(voters)?;
    let base_at = base.map_or((0, 0), |(_, m)| (m.index, m.term));
    let cluster = cluster_voters(base.map(|(_, m)| &m.membership), voter_count)?;
    let mut quorum = cluster / 2 + 1;
    let mut widest = cluster;
    for v in voters {
        for e in v
            .log
            .entries
            .range(base_at.0.saturating_add(1)..)
            .map(|(_, e)| e)
        {
            if let Ok(HaPayload::Conf { membership, .. }) = e.payload() {
                quorum = quorum.max(membership.quorum());
                widest = widest.max(membership.voters().len());
            }
        }
    }
    if voters.len() < quorum || voters.len() > widest {
        return Err(fail(
            OfflineFailure::Refused,
            format!(
                "{} voter stores given: a majority ({quorum}) of the cluster's {cluster} voters is \
                 required, and no more than its voters",
                voters.len()
            ),
        ));
    }
    let logs: Vec<&MemberLog> = voters.iter().map(|v| &v.log).collect();
    let merged = merge_committed(&logs, base_at, quorum)
        .map_err(|why| fail(OfflineFailure::Unprovable, why))?;
    let base_ck = match base {
        Some((winner_idx, meta)) => Some(load_base(winner_idx, meta.index)?),
        None => None,
    };
    let capture = apply_committed_owned(base_ck, &merged)?;
    let (index, term) = merged.last().map_or(base_at, |e| (e.index, e.term));
    Ok(CommittedState {
        capture,
        index,
        term,
        base_index: base_at.0,
        voters: cluster,
        lineage_id,
    })
}

/// Rebuilds the committed state of the cluster the stopped `voters` belong to (module
/// docs). `voter_count` is the cluster's voter count; it is required when no voter holds
/// a snapshot (the membership is then recorded nowhere) and must match the newest
/// snapshot's membership otherwise.
///
/// # Errors
///
/// [`OfflineFailure::Refused`] for mixed lineages / cluster IDs, an unknown or
/// mismatching voter count, fewer voters than a majority or more than the cluster has;
/// [`OfflineFailure::Unprovable`] when the committed log cannot be proven
/// ([`merge_committed`]) or does not apply.
pub fn recover_committed(
    voters: &[OfflineVoter],
    voter_count: Option<usize>,
) -> Result<CommittedState, OfflineError> {
    let (lineage_id, base) = common_identity(voters)?;
    let base_at = base.map_or((0, 0), |(m, _)| (m.index, m.term));
    let cluster = cluster_voters(base.map(|(m, _)| &m.membership), voter_count)?;
    // A membership change proposed above the base (committed or not) can only raise the
    // majority this merge demands.
    let mut quorum = cluster / 2 + 1;
    let mut widest = cluster;
    for v in voters {
        for e in v
            .log
            .entries
            .range(base_at.0.saturating_add(1)..)
            .map(|(_, e)| e)
        {
            if let Ok(HaPayload::Conf { membership, .. }) = e.payload() {
                quorum = quorum.max(membership.quorum());
                widest = widest.max(membership.voters().len());
            }
        }
    }
    if voters.len() < quorum || voters.len() > widest {
        return Err(fail(
            OfflineFailure::Refused,
            format!(
                "{} voter stores given: a majority ({quorum}) of the cluster's {cluster} voters is \
                 required, and no more than its voters",
                voters.len()
            ),
        ));
    }
    let logs: Vec<&MemberLog> = voters.iter().map(|v| &v.log).collect();
    let merged = merge_committed(&logs, base_at, quorum)
        .map_err(|why| fail(OfflineFailure::Unprovable, why))?;
    let capture = apply_committed(base.map(|(_, ck)| ck), &merged)?;
    let (index, term) = merged.last().map_or(base_at, |e| (e.index, e.term));
    Ok(CommittedState {
        capture,
        index,
        term,
        base_index: base_at.0,
        voters: cluster,
        lineage_id,
    })
}

/// Applies `merged` on top of an owned `base` checkpoint (moving `ck.entries` directly
/// into `MvccCacher::restore` without cloning).
fn apply_committed_owned(
    base: Option<Checkpoint>,
    merged: &[HaEntry],
) -> Result<StoreCapture, OfflineError> {
    let mut ttls = TtlIndex::new();
    let (mvcc, compacted) = match base {
        Some(ck) => {
            ttls.restore_from_checkpoint(&ck, 0);
            let compacted = ck.meta.compacted_rev;
            let mvcc = MvccCacher::builder()
                .restore(ck.meta.current_rev, ck.entries)
                .map_err(|e| {
                    fail(
                        OfflineFailure::Unprovable,
                        format!("base snapshot refused by restore: {e}"),
                    )
                })?;
            (mvcc, compacted)
        }
        None => {
            let mvcc = MvccCacher::new();
            let floor = KvStore::compacted_revision(&mvcc);
            (mvcc, floor)
        }
    };
    apply_entries_into(&mvcc, ttls, compacted, merged)
}

/// Applies `merged` on top of `base` exactly like the replica's apply path.
fn apply_committed(
    base: Option<&Checkpoint>,
    merged: &[HaEntry],
) -> Result<StoreCapture, OfflineError> {
    let mut ttls = TtlIndex::new();
    let (mvcc, compacted) = match base {
        Some(ck) => {
            ttls.restore_from_checkpoint(ck, 0);
            let mvcc = MvccCacher::builder()
                .restore(ck.meta.current_rev, ck.entries.clone())
                .map_err(|e| {
                    fail(
                        OfflineFailure::Unprovable,
                        format!("base snapshot refused by restore: {e}"),
                    )
                })?;
            (mvcc, ck.meta.compacted_rev)
        }
        None => {
            let mvcc = MvccCacher::new();
            let floor = KvStore::compacted_revision(&mvcc);
            (mvcc, floor)
        }
    };
    apply_entries_into(&mvcc, ttls, compacted, merged)
}

fn apply_entries_into(
    mvcc: &MvccCacher,
    mut ttls: TtlIndex,
    mut compacted: rk_store_api::Revision,
    merged: &[HaEntry],
) -> Result<StoreCapture, OfflineError> {
    let flags = TxnReturnFlags {
        return_prev: false,
        return_current: false,
    };
    for e in merged {
        match e.payload() {
            Ok(HaPayload::Store(kind)) => match apply_entry(mvcc, &kind, flags) {
                Ok(Applied::Result(_)) => {
                    ttls.apply_kind(&kind, 0);
                    if let EntryKind::Compact { compacted_rev } = kind {
                        compacted = compacted.max(compacted_rev);
                    }
                }
                Ok(Applied::Noop) => {}
                Err(_diverged) => {
                    return Err(fail(
                        OfflineFailure::Unprovable,
                        format!(
                            "the state machine diverges from committed entry {}",
                            e.index
                        ),
                    ));
                }
            },
            Ok(HaPayload::Conf { .. }) => {}
            Err(ce) => {
                return Err(fail(
                    OfflineFailure::Unprovable,
                    format!("decode committed entry {}: {ce}", e.index),
                ));
            }
        }
    }
    Ok(StoreCapture {
        snapshot: mvcc.snapshot(),
        compacted_rev: compacted,
        ttls: ttls.snapshot_ttls(),
    })
}
