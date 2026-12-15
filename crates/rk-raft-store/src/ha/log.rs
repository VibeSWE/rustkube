//! HA log entries and the in-memory Raft log window.
//!
//! An [`HaEntry`] keeps its **encoded, CRC-sealed bytes** (`raw`): the very bytes the
//! leader writes into its own `rk-wal`, ships in `Append` messages and every follower
//! writes into its WAL — encoded once, never re-encoded. Two payload codecs share the
//! log, told apart by their magic:
//!
//! * `"RE"` — a state-machine entry: exactly the single-voter [`LogEntry`] format
//!   (`Noop` / `Put` / `Delete` / `Compact` / `Batch`), so both stores share one codec.
//! * `"RC"` — a membership change carrying the complete membership it produces:
//!   `"RC" | v2 | tag | term u64 | index u64 | node u64 | membership | crc32c`
//!   (see [`crate::ha::conf`]: every replica adopts it verbatim). Unknown or older
//!   versions are refused on decode ([`CodecError::BadVersion`]).
//!
//! [`RaftLog`] is the window `(snapshot_index, last_index]` kept in memory; everything at
//! or below `snapshot_index` lives only in the newest snapshot.

use std::collections::VecDeque;

use bytes::Bytes;

use crate::codec::{CodecError, EntryKind, LogEntry};
use crate::ha::conf::{ConfChange, Membership};
use crate::ha::wire::{Rd, check_crc, put_u8, put_u64, seal_crc};

const CONF_MAGIC: [u8; 2] = *b"RC";
/// Full-membership conf-entry format version (only supported version).
const CONF_VERSION: u8 = 2;

/// Decoded payload of an [`HaEntry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HaPayload {
    /// A state-machine mutation (or the term-start `Noop`).
    Store(EntryKind),
    /// A single-step membership change and the complete membership it produces.
    Conf {
        /// The change.
        change: ConfChange,
        /// The whole membership once the change is applied ([`Membership::reflects`]).
        membership: Membership,
    },
}

/// One replicated log entry with its sealed encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HaEntry {
    /// Term the leader created the entry in.
    pub term: u64,
    /// Log index.
    pub index: u64,
    /// Encoded entry (CRC32C-sealed; WAL record and wire payload).
    pub raw: Bytes,
}

const _: () = assert!(core::mem::size_of::<HaEntry>() <= 64);

impl HaEntry {
    /// Encodes a state-machine entry.
    #[allow(clippy::needless_pass_by_value)]
    pub fn store(term: u64, index: u64, kind: EntryKind) -> Result<Self, CodecError> {
        Self::store_ref(term, index, &kind)
    }

    /// Encodes a state-machine entry by reference without consuming `kind`.
    pub(crate) fn store_ref(term: u64, index: u64, kind: &EntryKind) -> Result<Self, CodecError> {
        let raw = LogEntry::encode_parts_to_vec(term, index, kind)?;
        Ok(HaEntry {
            term,
            index,
            raw: Bytes::from(raw),
        })
    }

    /// Encodes a membership change together with the complete membership it produces.
    #[must_use]
    pub fn conf(term: u64, index: u64, change: ConfChange, membership: &Membership) -> Self {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&CONF_MAGIC);
        put_u8(&mut out, CONF_VERSION);
        put_u8(&mut out, change.tag());
        put_u64(&mut out, term);
        put_u64(&mut out, index);
        put_u64(&mut out, change.node());
        membership.encode(&mut out);
        seal_crc(&mut out, 0);
        HaEntry {
            term,
            index,
            raw: Bytes::from(out),
        }
    }

    /// Verifies `raw` and returns `(term, index)` without copying into a [`Bytes`] buffer.
    pub(crate) fn header_from_slice(raw: &[u8]) -> Result<(u64, u64), CodecError> {
        match raw.get(..2) {
            Some(m) if m == CONF_MAGIC => {
                let c = decode_conf(raw)?;
                Ok((c.term, c.index))
            }
            Some(_) => LogEntry::header(raw),
            None => Err(CodecError::Truncated),
        }
    }

    /// Verifies `raw` and reads its `(term, index)` header (the payload stays encoded).
    pub fn from_raw(raw: Bytes) -> Result<Self, CodecError> {
        let (term, index) = Self::header_from_slice(&raw)?;
        Ok(HaEntry { term, index, raw })
    }

    /// Validates `raw` without copying into a [`Bytes`] buffer (used for pre-scrub format
    /// validation before WAL open prepares or scrubs any slot).
    pub(crate) fn check_format(raw: &[u8]) -> Result<(), CodecError> {
        let _ = Self::header_from_slice(raw)?;
        Ok(())
    }

    /// Decodes the payload (verifying the CRC again).
    pub fn payload(&self) -> Result<HaPayload, CodecError> {
        if self.raw.get(..2) == Some(CONF_MAGIC.as_slice()) {
            let c = decode_conf(&self.raw)?;
            if c.term != self.term || c.index != self.index {
                return Err(CodecError::Invalid("entry header differs from its slot"));
            }
            return Ok(HaPayload::Conf {
                change: c.change,
                membership: c.membership,
            });
        }
        let e = LogEntry::decode(&self.raw)?;
        if e.term != self.term || e.index != self.index {
            return Err(CodecError::Invalid("entry header differs from its slot"));
        }
        Ok(HaPayload::Store(e.kind))
    }

    /// Encoded size.
    #[must_use]
    pub fn len(&self) -> usize {
        self.raw.len()
    }

    /// Never empty (kept for clippy's `len_without_is_empty`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }
}

/// A decoded `"RC"` entry.
struct DecodedConf {
    term: u64,
    index: u64,
    change: ConfChange,
    membership: Membership,
}

fn decode_conf(raw: &[u8]) -> Result<DecodedConf, CodecError> {
    let body = check_crc(raw)?;
    let mut r = Rd::new(body);
    if r.take(2)? != CONF_MAGIC {
        return Err(CodecError::BadMagic);
    }
    let v = r.u8()?;
    if v != CONF_VERSION {
        return Err(CodecError::BadVersion(u16::from(v)));
    }
    let tag = r.u8()?;
    let term = r.u64()?;
    let index = r.u64()?;
    let change = ConfChange::from_tag(tag, r.u64()?)?;
    let membership = Membership::decode(&mut r)?;
    if !membership.reflects(change) {
        return Err(CodecError::Invalid(
            "membership does not reflect its change",
        ));
    }
    r.finish()?;
    Ok(DecodedConf {
        term,
        index,
        change,
        membership,
    })
}

/// In-memory log window `(snapshot_index, last_index]`.
#[derive(Clone, Debug, Default)]
pub struct RaftLog {
    snap_index: u64,
    snap_term: u64,
    entries: VecDeque<HaEntry>,
    /// Total encoded payload bytes currently held in [`Self::entries`].
    total_bytes: u64,
}

impl RaftLog {
    /// An empty log based on the snapshot `(index, term)`.
    #[must_use]
    pub fn new(snap_index: u64, snap_term: u64) -> Self {
        RaftLog {
            snap_index,
            snap_term,
            entries: VecDeque::new(),
            total_bytes: 0,
        }
    }

    /// Index covered by the base snapshot.
    #[must_use]
    pub fn snapshot_index(&self) -> u64 {
        self.snap_index
    }

    /// Term of [`Self::snapshot_index`].
    #[must_use]
    pub fn snapshot_term(&self) -> u64 {
        self.snap_term
    }

    /// First index held in memory.
    #[must_use]
    pub fn first_index(&self) -> u64 {
        self.snap_index + 1
    }

    /// Last index (the snapshot index when empty).
    #[must_use]
    pub fn last_index(&self) -> u64 {
        self.snap_index + u64::try_from(self.entries.len()).unwrap_or(u64::MAX)
    }

    /// Term of the last entry.
    #[must_use]
    pub fn last_term(&self) -> u64 {
        self.entries.back().map_or(self.snap_term, |e| e.term)
    }

    /// Entries held in memory.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` when no entry is held in memory.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Total encoded payload bytes currently held in memory.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Computes the highest index `<= up_to` to compact away so that retained entries in
    /// `(compact_index, up_to]` fit within `max_bytes` while keeping at least `min_entries`
    /// entries below `up_to`. Returns `self.snap_index` when everything already fits.
    #[must_use]
    pub(crate) fn compact_index_for_bytes(
        &self,
        up_to: u64,
        max_bytes: u64,
        min_entries: u64,
    ) -> u64 {
        let hi = up_to.min(self.last_index());
        let Some(end_slot) = self.slot(hi) else {
            return self.snap_index;
        };
        let mut kept_entries = 0u64;
        let mut kept_bytes = 0u64;
        for e in self.entries.range(..=end_slot).rev() {
            let elen = u64::try_from(e.len()).unwrap_or(u64::MAX);
            if kept_entries >= min_entries && kept_bytes.saturating_add(elen) > max_bytes {
                return e.index;
            }
            kept_entries = kept_entries.saturating_add(1);
            kept_bytes = kept_bytes.saturating_add(elen);
        }
        self.snap_index
    }

    fn maybe_shrink(&mut self) {
        let cap = self.entries.capacity();
        let len = self.entries.len();
        if cap > 256 && cap > len.saturating_mul(4) {
            self.entries.shrink_to(len.saturating_mul(2).max(64));
        }
    }

    fn slot(&self, index: u64) -> Option<usize> {
        let off = index.checked_sub(self.first_index())?;
        usize::try_from(off).ok()
    }

    /// Term at `index` (`Some(snap_term)` at the snapshot index, `None` when compacted
    /// away or beyond the end).
    #[must_use]
    pub fn term(&self, index: u64) -> Option<u64> {
        if index == self.snap_index {
            return Some(self.snap_term);
        }
        if index < self.snap_index {
            return None;
        }
        self.entry(index).map(|e| e.term)
    }

    /// The entry at `index`, if held in memory.
    #[must_use]
    pub fn entry(&self, index: u64) -> Option<&HaEntry> {
        self.entries.get(self.slot(index)?)
    }

    /// Clones of `[lo, ..]` up to `max_entries` / roughly `max_bytes` (at least one entry).
    #[must_use]
    pub fn entries_from(&self, lo: u64, max_entries: usize, max_bytes: usize) -> Vec<HaEntry> {
        let Some(start) = self.slot(lo) else {
            return Vec::new();
        };
        let start = start.min(self.entries.len());
        let mut out = Vec::with_capacity(max_entries.min(self.entries.len() - start));
        let mut bytes = 0usize;
        for e in self.entries.range(start..) {
            if !out.is_empty() && (out.len() >= max_entries || bytes + e.len() > max_bytes) {
                break;
            }
            bytes += e.len();
            out.push(e.clone());
        }
        out
    }

    /// Appends `e` at `last_index + 1` (callers guarantee contiguity).
    pub fn push(&mut self, e: HaEntry) {
        debug_assert_eq!(e.index, self.last_index() + 1, "contiguous append");
        self.total_bytes = self
            .total_bytes
            .saturating_add(u64::try_from(e.len()).unwrap_or(u64::MAX));
        self.entries.push_back(e);
    }

    /// Drops every entry at or above `index`.
    pub fn truncate_from(&mut self, index: u64) {
        let keep = index.saturating_sub(self.first_index());
        let keep = usize::try_from(keep).unwrap_or(usize::MAX);
        while self.entries.len() > keep {
            if let Some(e) = self.entries.pop_back() {
                self.total_bytes = self
                    .total_bytes
                    .saturating_sub(u64::try_from(e.len()).unwrap_or(u64::MAX));
            }
        }
        self.maybe_shrink();
    }

    /// Forgets entries up to `index` (now covered by a snapshot of term `term`).
    pub fn compact_to(&mut self, index: u64, term: u64) {
        if index <= self.snap_index {
            return;
        }
        while self.entries.front().is_some_and(|e| e.index <= index) {
            if let Some(e) = self.entries.pop_front() {
                self.total_bytes = self
                    .total_bytes
                    .saturating_sub(u64::try_from(e.len()).unwrap_or(u64::MAX));
            }
        }
        self.snap_index = index;
        self.snap_term = term;
        self.maybe_shrink();
    }

    /// Discards everything: the log now starts right after the snapshot `(index, term)`.
    pub fn reset(&mut self, index: u64, term: u64) {
        self.entries.clear();
        self.total_bytes = 0;
        self.snap_index = index;
        self.snap_term = term;
        self.maybe_shrink();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;
    use crate::codec::PutEntry;
    use rk_store_api::Revision;

    fn put(term: u64, index: u64) -> HaEntry {
        HaEntry::store(
            term,
            index,
            EntryKind::Put(PutEntry {
                key: Bytes::from_static(b"/k"),
                value: Bytes::from_static(b"v"),
                create_rev: Revision(1_000_000_000_001),
                mod_rev: Revision(1_000_000_000_001),
                version: 1,
                lease_ttl_secs: None,
            }),
        )
        .unwrap()
    }

    #[test]
    fn entry_codecs_roundtrip_and_reject_corruption() {
        let e = put(3, 9);
        let back = HaEntry::from_raw(e.raw.clone()).unwrap();
        assert_eq!((back.term, back.index), (3, 9));
        assert!(matches!(back.payload().unwrap(), HaPayload::Store(_)));
        let m = Membership::with_voters(&[1, 2, 5]);
        let c = HaEntry::conf(4, 10, ConfChange::PromoteLearner(5), &m);
        let back = HaEntry::from_raw(c.raw.clone()).unwrap();
        assert_eq!(
            back.payload().unwrap(),
            HaPayload::Conf {
                change: ConfChange::PromoteLearner(5),
                membership: m.clone(),
            }
        );
        // A membership that does not reflect its change never decodes.
        let lie = HaEntry::conf(4, 10, ConfChange::PromoteLearner(9), &m);
        assert!(HaEntry::from_raw(lie.raw).is_err());
        for i in 0..c.raw.len() {
            let mut bad = c.raw.to_vec();
            bad[i] ^= 0x40;
            assert!(HaEntry::from_raw(Bytes::from(bad)).is_err());
        }
    }

    #[test]
    fn unsupported_conf_versions_are_rejected() {
        for bad_ver in [0u8, 1, 3, u8::MAX] {
            let mut raw = b"RC".to_vec();
            raw.extend_from_slice(&[bad_ver, 1]); // bad_ver, AddLearner
            raw.extend_from_slice(&7u64.to_le_bytes());
            raw.extend_from_slice(&12u64.to_le_bytes());
            raw.extend_from_slice(&4u64.to_le_bytes());
            let crc = rk_wal::crc32c(&raw);
            raw.extend_from_slice(&crc.to_le_bytes());
            assert_eq!(
                HaEntry::from_raw(Bytes::from(raw)).unwrap_err(),
                CodecError::BadVersion(u16::from(bad_ver))
            );
        }
    }

    #[test]
    fn window_truncate_compact_reset() {
        let mut log = RaftLog::new(0, 0);
        for i in 1..=5 {
            log.push(put(1, i));
        }
        assert_eq!((log.last_index(), log.last_term()), (5, 1));
        assert_eq!(log.entries_from(2, 2, usize::MAX).len(), 2);
        log.truncate_from(4);
        assert_eq!(log.last_index(), 3);
        log.push(put(2, 4));
        log.compact_to(2, 1);
        assert_eq!(
            (log.first_index(), log.term(2), log.term(1)),
            (3, Some(1), None)
        );
        assert_eq!(log.term(4), Some(2));
        log.reset(10, 3);
        assert_eq!((log.last_index(), log.last_term(), log.len()), (10, 3, 0));
        assert_eq!(log.total_bytes(), 0);
    }

    #[test]
    fn total_bytes_and_vecdeque_shrink_and_byte_trim() {
        let mut log = RaftLog::new(0, 0);
        let one_len = u64::try_from(put(1, 1).len()).unwrap();
        for i in 1..=600u64 {
            log.push(put(1, i));
        }
        assert_eq!(log.total_bytes(), 600 * one_len);
        assert!(log.entries.capacity() >= 600);
        // Byte cap allowing 10 entries with min_entries = 4 trims 1..=590.
        assert_eq!(log.compact_index_for_bytes(600, 10 * one_len, 4), 590);
        // Tight byte cap still respects min_entries = 4.
        assert_eq!(log.compact_index_for_bytes(600, 1, 4), 596);
        log.compact_to(590, 1);
        assert_eq!(log.len(), 10);
        assert_eq!(log.total_bytes(), 10 * one_len);
        assert!(
            log.entries.capacity() <= 256,
            "capacity shrunk after compact_to: {}",
            log.entries.capacity()
        );
        log.truncate_from(595);
        assert_eq!(log.len(), 4);
        assert_eq!(log.total_bytes(), 4 * one_len);
        log.reset(700, 2);
        assert_eq!(log.total_bytes(), 0);
    }
}
