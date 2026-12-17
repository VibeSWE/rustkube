//! Tail-damage rule and next-slot preparation (RC16FA-01, rounds 3 to 5): the audit's exact
//! R2-1, R2-2, R3-1, R3-2, R3-3 and R4-A2 images, torn writes into fresh and recycled
//! slots, the legacy minor-0 rule, and [`WalEngine::prepare_step`].

#![allow(clippy::cast_possible_truncation)]
use core::ops::Range;

use crate::engine::WalEngine;
use crate::error::WalErrorKind;
use crate::frame::{
    BLOCK, BatchBuf, FRAME_HEADER_LEN, LEGACY_MAX_FRAME_BYTES, MINOR_ZEROED, SECTOR, SegmentHeader,
    WalRecordKind, encode_frame, encode_segment_header_minor, peek_frame_header,
};
use crate::io::{BlockStore, Geometry, MemStore};
use crate::recovery::{ChainBreakPolicy, SlotState};
use crate::tests::{
    assert_refused_interior, collect, commit_n, legacy_recycled_ring, mem, rec, reopen, reopen_at,
    reseal_header_byte,
};

const REFUSE: ChainBreakPolicy = ChainBreakPolicy::Refuse;

/// Remembers what the last durable write overwrote, so a test can undo part of it: a power
/// cut that landed only some of that write's sectors, leaving the rest as they were on media.
pub(crate) struct TearStore {
    inner: MemStore,
    last: Option<(u32, u64, Vec<u8>)>,
}

impl TearStore {
    fn new(inner: MemStore) -> Self {
        Self { inner, last: None }
    }

    /// Restores every byte of the last write outside `landed` (offsets relative to the start
    /// of that write) and returns the inner store.
    pub(crate) fn tear_last(mut self, landed: Range<usize>) -> MemStore {
        let (slot, off, old) = self.last.take().expect("a write to tear");
        let img = self.inner.image_mut(slot).unwrap();
        let off = usize::try_from(off).unwrap();
        for (i, &b) in old.iter().enumerate() {
            if !landed.contains(&i) {
                img[off + i] = b;
            }
        }
        self.inner
    }
}

impl BlockStore for TearStore {
    fn geometry(&self) -> Geometry {
        self.inner.geometry()
    }
    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> crate::Result<()> {
        self.inner.read_at(slot, offset, buf)
    }
    fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> crate::Result<()> {
        let mut old = vec![0u8; data.len()];
        self.inner.read_at(slot, offset, &mut old)?;
        self.last = Some((slot, offset, old));
        self.inner.write_durable(slot, offset, data)
    }
}

pub(crate) fn open_tear(store: MemStore) -> WalEngine<TearStore> {
    reopen_at(TearStore::new(store), REFUSE, 0).unwrap()
}

/// Commits one record of `data` as a single frame.
pub(crate) fn commit_one<S: BlockStore>(eng: &mut WalEngine<S>, data: &[u8]) -> u64 {
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, data));
    let info = eng.commit(&b).unwrap();
    assert_eq!(info.frames, 1);
    info.first_index
}

/// Frame 4 of a different, fresh WAL that took four small writes. Both rings start at epoch
/// 1, and an object may legitimately carry these bytes (e.g. a padded ConfigMap
/// `binaryData` value).
pub(crate) fn foreign_frame_4() -> Vec<u8> {
    let mut other = reopen(mem(64 << 10, 3), REFUSE).unwrap();
    commit_n(&mut other, 1, 4, 16);
    let slot = other.segments().last().unwrap().slot as usize;
    let f = other.store().images()[slot][4 * BLOCK..5 * BLOCK].to_vec();
    let h = peek_frame_header(&f).unwrap();
    assert_eq!((h.epoch, h.seq, h.first_index), (1, 4, 4));
    f
}

/// The audit's R2-1 layout: two acknowledged one-block frames, then an **unacknowledged**
/// three-block frame 3 (blocks 3..=5) whose record data at offset 4044 (block 4) holds
/// `nested`. The store still knows what that last write overwrote.
pub(crate) fn torn_final_write_carrying(nested: &[u8], store: MemStore) -> (TearStore, u32) {
    let mut eng = open_tear(store);
    commit_n(&mut eng, 1, 2, 500);
    let slot = eng.segments().last().unwrap().slot;
    // Frame 3 starts at block 3; its record data starts 48 + 4 bytes in, so data offset
    // 4044 lands on block 4.
    let mut data = vec![0x11u8; BLOCK - FRAME_HEADER_LEN - 4];
    data.extend_from_slice(nested);
    data.extend_from_slice(&[0x22; 100]);
    assert_eq!(commit_one(&mut eng, &data), 3);
    let store = eng.into_store();
    assert_eq!(
        &store.inner.images()[slot as usize][4 * BLOCK..5 * BLOCK],
        nested
    );
    (store, slot)
}

/// Opens a torn image: the log must end at `durable` with no damage reported, accept the
/// next append, and replay `1..=durable + 1` after another open.
pub(crate) fn assert_truncates_and_continues(mut store: MemStore, durable: u64, what: &str) {
    let mut eng =
        reopen_at(&mut store, REFUSE, 0).unwrap_or_else(|e| panic!("{what}: refused: {e}"));
    assert_eq!(eng.durable_index(), durable, "{what}");
    assert_eq!(eng.recovery().interior_damage, None, "{what}");
    commit_n(&mut eng, durable + 1, 1, 500);
    drop(eng);
    let mut eng = reopen(store, REFUSE).unwrap();
    let idx: Vec<u64> = collect(&mut eng, 1).iter().map(|r| r.0).collect();
    assert_eq!(idx, (1..=durable + 1).collect::<Vec<_>>(), "{what}");
}

/// Audit RC16FA-01-R2-1: a torn final append carrying another WAL's frame is a torn tail, not
/// damage, whichever of its sectors landed: the nested frame lies inside the cut write's own
/// extent (or inside one frame cap of a clean end), so it never counts as a later write.
#[test]
fn r2_1_torn_final_write_carrying_another_wals_frame_truncates() {
    let nested = foreign_frame_4();
    for (what, landed) in [
        ("blocks 3 and 4 landed, block 5 did not", 0..2 * BLOCK),
        ("block 3 and one sector of block 4", 0..BLOCK + 512),
        ("outer header block absent", BLOCK..3 * BLOCK),
        ("only the nested copy landed", BLOCK..2 * BLOCK),
        ("only the nested copy's first sector", BLOCK..BLOCK + 512),
    ] {
        let (store, _) = torn_final_write_carrying(&nested, mem(64 << 10, 3));
        assert_truncates_and_continues(store.tear_last(landed), 2, what);
    }
}

/// The same R2-1 image under a **legacy** (rc16, minor 0) header: the successor probe starts
/// after the stop frame's announced extent, so the nested copy is not a successor either.
#[test]
fn r2_1_legacy_segment_skips_the_announced_extent() {
    let nested = foreign_frame_4();
    let (store, slot) = torn_final_write_carrying(&nested, mem(64 << 10, 3));
    let mut store = store.tear_last(0..2 * BLOCK);
    reseal_header_byte(&mut store, slot, 5, 0);
    assert_truncates_and_continues(store, 2, "legacy");
}

/// Audit RC16FA-01-R2-2: three separately acknowledged one-block frames, no checkpoint;
/// frame 2's CRC field damaged and bit 0 of frame 3's `seq` flipped (3 becomes 2), so no
/// later frame is CRC-valid at its expected `seq`. Frame 2 was fully written and frame 3
/// was written after it: every open path refuses and the store is untouched.
#[test]
fn r2_2_damaged_crc_then_a_seq_bit_flip_in_the_next_frame_refuses() {
    let mut eng = reopen(mem(64 << 10, 3), REFUSE).unwrap();
    commit_n(&mut eng, 1, 3, 500);
    let slot = eng.segments().last().unwrap().slot;
    let mut store = eng.into_store();
    let img = store.image_mut(slot).unwrap();
    img[2 * BLOCK + 44] ^= 0x01;
    img[3 * BLOCK + 16] ^= 0x01;
    assert_eq!(peek_frame_header(&img[3 * BLOCK..]).unwrap().seq, 2);
    assert_refused_interior(&mut store, slot, 2 * BLOCK, u64::MAX);
}

/// A torn write into a **recycled** slot truncates: preparation cleared the slot's previous
/// life before the new header, so the sectors the cut never wrote read as zero. Without the
/// clearing they would hold the old life's bytes (here whole-block records), the frame
/// would look fully written and later bytes would look like later writes: a false refusal.
#[test]
fn torn_write_into_a_recycled_slot_truncates() {
    let mut eng = open_tear(mem(16 << 10, 3));
    commit_n(&mut eng, 1, 9, 4040); // slots 0, 1, 2: three full one-block frames each
    eng.advance_compacted_index(3).unwrap();
    assert_eq!(commit_one(&mut eng, &rec(10, 5000)), 10); // 2-block frame, recycled slot 0
    assert_eq!(eng.segments().last().unwrap().slot, 0);
    assert_eq!(eng.stats().recycled, 1);
    let mut store = eng.into_store().tear_last(0..BLOCK);
    let mut eng = reopen_at(&mut store, REFUSE, 6)
        .unwrap_or_else(|e| panic!("torn write into a recycled slot refused: {e}"));
    assert!(
        eng.store().images()[0][2 * BLOCK..].iter().all(|&b| b == 0),
        "the unwritten block reads as zero, not as the old life"
    );
    assert_eq!(eng.durable_index(), 9);
    assert_eq!(eng.recovery().interior_damage, None);
    commit_n(&mut eng, 10, 1, 4040);
    drop(eng);
    let mut eng = reopen_at(store, REFUSE, 6).unwrap();
    let all = collect(&mut eng, 7);
    assert_eq!(
        all.iter().map(|r| r.0).collect::<Vec<_>>(),
        vec![7, 8, 9, 10]
    );
    assert!(all.iter().all(|r| r.2 == rec(r.0, 4040)));
}

/// Legacy (minor 0) rule with its floor exception: a CRC-valid later frame of the same epoch
/// proves the hidden index, so damage whose every hidden record is covered by the checkpoint
/// is not refused (what a cut mid-reset leaves behind); above the floor it is.
#[test]
fn legacy_damage_is_refused_above_the_floor_only() {
    let mut eng = reopen(mem(64 << 10, 3), REFUSE).unwrap();
    commit_n(&mut eng, 1, 3, 500);
    let slot = eng.segments().last().unwrap().slot;
    let mut store = eng.into_store();
    store.image_mut(slot).unwrap()[2 * BLOCK + FRAME_HEADER_LEN + 10] ^= 0x10;
    reseal_header_byte(&mut store, slot, 5, 0);
    assert_refused_interior(&mut store, slot, 2 * BLOCK, 3);
    let snapshot = store.images().to_vec();
    let e = reopen_at(&mut store, REFUSE, 2).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::Corrupt, "{e}");
    let e = reopen_at(&mut store, REFUSE, 3).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::IndexRegression, "{e}");
    assert_eq!(store.images(), &snapshot[..], "nothing modified");
}

/// The legacy rule only sees CRC-valid successors: a later write it cannot verify (here
/// frame 3 with a damaged CRC as well) stays hidden there. Pinned as the documented legacy
/// gap; the same image under a zero-initialised header is refused.
#[test]
fn legacy_segment_keeps_the_weaker_rule() {
    let mut eng = reopen(mem(64 << 10, 3), REFUSE).unwrap();
    commit_n(&mut eng, 1, 3, 500);
    let slot = eng.segments().last().unwrap().slot;
    let mut store = eng.into_store();
    let img = store.image_mut(slot).unwrap();
    img[2 * BLOCK + 44] ^= 0x01;
    img[3 * BLOCK + 44] ^= 0x01;
    let mut zeroed = store.clone();
    assert_refused_interior(&mut zeroed, slot, 2 * BLOCK, u64::MAX);
    reseal_header_byte(&mut store, slot, 5, 0);
    let eng = reopen(store, REFUSE).unwrap();
    assert_eq!(eng.durable_index(), 1);
}

/// The stale old life left after a torn tail in a legacy recycled segment is ignored, but the
/// same bytes after a zero-initialised header are writes this epoch cannot account for.
#[test]
fn leftover_bytes_after_a_zero_initialised_tail_are_refused() {
    let mut store = legacy_recycled_ring();
    reseal_header_byte(&mut store, 0, 5, MINOR_ZEROED);
    let snapshot = store.images().to_vec();
    let e = reopen_at(&mut store, REFUSE, 3).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::Corrupt, "{e}");
    assert_eq!(e.damaged_frame_location(), Some((0, 2 * BLOCK as u64)));
    assert_eq!(store.images(), &snapshot[..], "nothing modified");
}

/// Preparation runs ahead of need: once [`WalEngine::prepare_step`] reports no more work,
/// an activation costs exactly its header write, for a fresh and for a recycled slot.
#[test]
fn prepared_slot_makes_activation_a_single_header_write() {
    let mut eng = reopen(mem(16 << 10, 3), REFUSE).unwrap();
    assert!(
        !eng.needs_prepare(),
        "open prepares the first activation's slot"
    );
    assert_eq!(
        eng.store().writes(),
        0,
        "a fresh slot is verified zero, not rewritten"
    );
    let w = eng.store().writes();
    commit_n(&mut eng, 1, 1, 100);
    assert_eq!(eng.store().writes() - w, 2, "header + frame");
    commit_n(&mut eng, 2, 2, 100); // slot 0 full
    assert!(eng.needs_prepare());
    while eng.prepare_step().unwrap() {}
    assert!(!eng.needs_prepare());
    let w = eng.store().writes();
    commit_n(&mut eng, 4, 1, 100);
    assert_eq!(eng.store().writes() - w, 2, "fresh slot: header + frame");
    commit_n(&mut eng, 5, 5, 100); // slots 1 and 2 full; slot 0 not compacted yet
    while eng.prepare_step().unwrap() {}
    assert!(!eng.needs_prepare(), "nothing reclaimable");
    eng.advance_compacted_index(3).unwrap();
    assert!(eng.needs_prepare());
    while eng.prepare_step().unwrap() {}
    assert_eq!(eng.stats().recycled, 1);
    assert_eq!(eng.first_index(), 4, "retired one activation early");
    assert!(matches!(eng.slots()[0], SlotState::Unused));
    assert!(eng.store().images()[0].iter().all(|&b| b == 0));
    let w = eng.store().writes();
    commit_n(&mut eng, 10, 1, 100);
    assert_eq!(eng.store().writes() - w, 2, "recycled slot: header + frame");
    let mut eng = reopen_at(eng.into_store(), REFUSE, 3).unwrap();
    let idx: Vec<u64> = collect(&mut eng, 4).iter().map(|r| r.0).collect();
    assert_eq!(idx, (4..=10).collect::<Vec<_>>());
}

/// A cut in the middle of preparing a recycled slot leaves it unused with part of its old
/// life on media. Recovery ignores an unused slot, and the next open verifies it (reads,
/// then clears only what is not zero) before any header can go over it.
#[test]
fn cut_mid_preparation_leaves_an_unused_slot_that_open_clears() {
    let seg = 2u64 << 20; // several preparation chunks
    let mut eng = reopen(mem(seg, 2), REFUSE).unwrap();
    commit_n(&mut eng, 1, 6, 600_000); // slot 0: 1..=3, slot 1: 4..=6
    eng.advance_compacted_index(3).unwrap();
    assert!(
        eng.prepare_step().unwrap(),
        "header retired, first chunk cleared, more to do"
    );
    let mut store = eng.into_store(); // power cut
    let img = &store.images()[0];
    assert!(img[..2 * BLOCK].iter().all(|&b| b == 0));
    assert!(img[2 * BLOCK..].iter().any(|&b| b != 0), "old life left");
    let w = store.writes();
    let mut eng = reopen_at(&mut store, REFUSE, 3).unwrap();
    assert_eq!((eng.first_index(), eng.durable_index()), (4, 6));
    assert!(!eng.needs_prepare());
    assert!(eng.store().writes() > w, "the dirty chunks are rewritten");
    assert!(eng.store().images()[0].iter().all(|&b| b == 0));
    commit_n(&mut eng, 7, 1, 500);
    drop(eng);
    let mut eng = reopen_at(store, REFUSE, 3).unwrap();
    let idx: Vec<u64> = collect(&mut eng, 4).iter().map(|r| r.0).collect();
    assert_eq!(idx, vec![4, 5, 6, 7]);
}

/// Preparation never touches anything under a refused open, and a read-only engine never
/// prepares.
#[test]
fn read_only_engine_never_prepares() {
    let mut eng = reopen(mem(16 << 10, 3), REFUSE).unwrap();
    commit_n(&mut eng, 1, 3, 100);
    let mut store = eng.into_store();
    let w = store.writes();
    let mut ro = WalEngine::open_read_only(&mut store, REFUSE).unwrap();
    assert!(!ro.needs_prepare());
    assert!(!ro.prepare_step().unwrap());
    assert_eq!(collect(&mut ro, 1).len(), 3);
    drop(ro);
    assert_eq!(store.writes(), w);
}

/// Adds `by` to the little-endian `u32` at `at`.
fn bump_u32(img: &mut [u8], at: usize, by: u32) {
    let v = u32::from_le_bytes(img[at..at + 4].try_into().unwrap());
    img[at..at + 4].copy_from_slice(&(v + by).to_le_bytes());
}

/// Audit RC16FA-01-R3-1: four separately acknowledged one-block frames, no checkpoint; media
/// damage clears frame 2's 48 header bytes only (or its whole first sector but byte 511), so
/// its record prefix and data still stand in that sector and frames 3 and 4 still validate.
/// No torn write leaves that: an unwritten first sector of a zeroed slot is zero throughout
/// and a written one carries the frame magic. Every open path refuses. Clearing the whole
/// first sector is the documented known limit and truncates.
#[test]
fn r3_1_zero_frame_header_over_a_written_sector_refuses() {
    let image = || {
        let mut eng = reopen(mem(64 << 10, 3), REFUSE).unwrap();
        commit_n(&mut eng, 1, 4, 500);
        let slot = eng.segments().last().unwrap().slot;
        (eng.into_store(), slot)
    };
    let f = 2 * BLOCK;
    let (mut store, slot) = image();
    store.image_mut(slot).unwrap()[f..f + FRAME_HEADER_LEN].fill(0);
    assert_refused_interior(&mut store, slot, f, u64::MAX);

    let (mut store, slot) = image();
    let img = store.image_mut(slot).unwrap();
    img[f..f + SECTOR].fill(0);
    img[f + SECTOR - 1] = 0xA5;
    assert_refused_interior(&mut store, slot, f, u64::MAX);

    let (mut store, slot) = image();
    store.image_mut(slot).unwrap()[f..f + SECTOR].fill(0);
    let eng = reopen(store, REFUSE).unwrap();
    assert_eq!(eng.durable_index(), 1, "whole-sector erasure: known limit");
    assert_eq!(eng.recovery().interior_damage, None);
}

/// Audit RC16FA-01-R3-2: three separately acknowledged 500-byte records, one frame each, no
/// checkpoint; bit 13 of both little-endian length fields of frame 2 set, so `payload_len`
/// 504 becomes 8696 and `frame_len` 4096 becomes 12288 (still consistent, still aligned)
/// and the enlarged body covers frame 3 and zero padding. Its only record prefix, in the
/// intact first sector, declares 500 bytes: a writer emitting one 500-byte record announces
/// 504, so the frame is no torn append. Every open path refuses.
#[test]
fn r3_2_inflated_length_fields_over_an_intact_record_refuse() {
    let mut eng = reopen(mem(64 << 10, 3), REFUSE).unwrap();
    commit_n(&mut eng, 1, 3, 500);
    let slot = eng.segments().last().unwrap().slot;
    let mut store = eng.into_store();
    let img = store.image_mut(slot).unwrap();
    img[2 * BLOCK + 33] ^= 0x20;
    img[2 * BLOCK + 41] ^= 0x20;
    let h = peek_frame_header(&img[2 * BLOCK..]).unwrap();
    assert_eq!((h.payload_len, h.frame_len), (8696, 12288));
    assert_refused_interior(&mut store, slot, 2 * BLOCK, u64::MAX);
}

/// The R3-2 damage on a group-commit frame: frame 2 carries three records, both lengths
/// grow by one block. All three record prefixes lie in written sectors and add up to the
/// original payload, contradicting the inflated one: refused.
#[test]
fn r3_2_inflated_lengths_over_a_group_commit_frame_refuse() {
    let mut eng = reopen(mem(64 << 10, 3), REFUSE).unwrap();
    commit_n(&mut eng, 1, 1, 500);
    let mut b = BatchBuf::new();
    for i in 2..=4 {
        assert!(b.push(WalRecordKind::Entry, &rec(i, 300)));
    }
    assert_eq!(eng.commit(&b).unwrap().frames, 1);
    commit_n(&mut eng, 5, 1, 500);
    let slot = eng.segments().last().unwrap().slot;
    let mut store = eng.into_store();
    let img = store.image_mut(slot).unwrap();
    bump_u32(img, 2 * BLOCK + 32, BLOCK as u32);
    bump_u32(img, 2 * BLOCK + 40, BLOCK as u32);
    assert!(
        peek_frame_header(&img[2 * BLOCK..]).is_some(),
        "still consistent"
    );
    assert_refused_interior(&mut store, slot, 2 * BLOCK, u64::MAX);
}

/// A genuine torn group-commit frame still truncates: three 3000-byte records over three
/// blocks, only the first block landed. The first two prefixes are readable and consistent;
/// the third lies in a sector that never landed, which ends the check.
#[test]
fn r3_2_torn_group_commit_frame_still_truncates() {
    let mut eng = open_tear(mem(64 << 10, 3));
    commit_n(&mut eng, 1, 2, 500);
    let mut b = BatchBuf::new();
    for i in 3..=5 {
        assert!(b.push(WalRecordKind::Entry, &rec(i, 3000)));
    }
    assert_eq!(eng.commit(&b).unwrap().frames, 1);
    assert_truncates_and_continues(eng.into_store().tear_last(0..BLOCK), 2, "group commit");
}

/// Audit RC16FA-01-R3-3: the R2-1 image on a **legacy** (rc16, minor 0) segment where only
/// the nested copy's block landed: the stop has no frame header at all, so the in-flight
/// write may reach one frame cap and the copy inside it proves nothing. It truncates, the
/// first append after the upgrade activates a zero-initialised segment, and a restart
/// replays everything.
#[test]
fn r3_3_legacy_torn_write_with_only_the_nested_copy_truncates() {
    let nested = foreign_frame_4();
    for (what, landed) in [
        ("only the nested copy landed", BLOCK..2 * BLOCK),
        ("only the nested copy's first sector", BLOCK..BLOCK + SECTOR),
        ("outer header block absent", BLOCK..3 * BLOCK),
    ] {
        let (store, slot) = torn_final_write_carrying(&nested, mem(64 << 10, 3));
        let mut store = store.tear_last(landed);
        reseal_header_byte(&mut store, slot, 5, 0);
        let mut upgraded = store.clone();
        assert_truncates_and_continues(store, 2, what);
        let mut eng = reopen_at(&mut upgraded, REFUSE, 0).unwrap();
        commit_n(&mut eng, 3, 1, 500);
        let newest = eng.segments().last().unwrap().slot;
        assert_ne!(newest, slot, "{what}: sealed on open");
        let hdr = &eng.store().images()[newest as usize][..BLOCK];
        assert_eq!(
            crate::frame::segment_header_minor(hdr),
            MINOR_ZEROED,
            "{what}"
        );
    }
}

/// R3-3 with a **stale** outer header: in an rc16 recycled slot the in-flight frame's first
/// block never landed and still holds a one-block frame of the slot's previous life, while
/// the next block landed carrying a frame of the current epoch (inside the cut write's
/// payload). The stale header does not bound the in-flight write: truncated, not refused.
#[test]
fn r3_3_legacy_stale_header_does_not_bound_the_in_flight_write() {
    let mut store = legacy_recycled_ring();
    let img = store.image_mut(0).unwrap();
    let cur = peek_frame_header(&img[BLOCK..]).unwrap();
    let stale = peek_frame_header(&img[2 * BLOCK..]).unwrap();
    assert_ne!(stale.epoch, cur.epoch);
    assert_eq!(stale.frame_len as usize, BLOCK, "short stale header");
    // Frame 8 would span blocks 2..=3; only block 3 landed, holding a current-epoch frame.
    let mut payload = vec![0u8; 4];
    payload[..4].copy_from_slice(&((1u32 << 24) | 64).to_le_bytes());
    payload.extend_from_slice(&rec(9, 64));
    let n = encode_frame(
        &mut img[3 * BLOCK..4 * BLOCK],
        cur.epoch,
        cur.seq + 2,
        9,
        1,
        &payload,
    )
    .unwrap();
    assert_eq!(n, BLOCK);
    let mut eng = reopen_at(&mut store, REFUSE, 3)
        .unwrap_or_else(|e| panic!("stale header bounded the in-flight write: {e}"));
    assert_eq!(eng.recovery().interior_damage, None);
    assert_eq!(eng.durable_index(), 7);
    eng.advance_compacted_index(6).unwrap(); // two slots: free slot 1 for the next append
    commit_n(&mut eng, 8, 1, 64);
    drop(eng);
    let mut eng = reopen_at(store, REFUSE, 6).unwrap();
    let idx: Vec<u64> = collect(&mut eng, 7).iter().map(|r| r.0).collect();
    assert_eq!(idx, vec![7, 8]);
}

/// One record of `data`, as a frame payload.
fn one_record(data: &[u8]) -> Vec<u8> {
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, data));
    b.as_bytes().to_vec()
}

/// The audit's R4-A2 image, as rc16 leaves it in a recycled 2 MiB slot: its previous life
/// (epoch 1) still holds one-block frames from block 2 on, and the new life (epoch 5,
/// legacy minor 0, base 1) acknowledged frame 1 at block 1 before a power cut, so the scan
/// stops on the stale frame at block 2 and probes from block 2 + one frame cap (258). Old
/// frame 257 (blocks 257..=259) carries in its record a byte-exact epoch-5 frame (seq and
/// index 3) at block 258, exactly at the probe boundary. With `enclosed` false, frame 257 is
/// a one-block frame and that epoch-5 frame at block 258 is a real successor.
fn legacy_copy_at_the_probe_boundary(enclosed: bool) -> MemStore {
    let seg = 2u64 << 20;
    let probe = 2 + LEGACY_MAX_FRAME_BYTES / BLOCK;
    let old = probe - 1;
    let mut store = mem(seg, 2);
    let img = store.image_mut(0).unwrap();
    let mut put = |b: usize, epoch: u64, k: u64, data: &[u8]| {
        let n = encode_frame(&mut img[b * BLOCK..], epoch, k, k, 1, &one_record(data));
        n.unwrap()
    };
    for b in 2..old {
        put(b, 1, b as u64, &rec(b as u64, 64));
    }
    let mut copy = vec![0u8; BLOCK];
    encode_frame(&mut copy, 5, 3, 3, 1, &one_record(&rec(3, 64))).unwrap();
    if enclosed {
        let mut data = vec![0x11u8; BLOCK - FRAME_HEADER_LEN - 4];
        data.extend_from_slice(&copy);
        data.extend_from_slice(&[0x22; 100]);
        assert_eq!(put(old, 1, old as u64, &data), 3 * BLOCK);
    } else {
        assert_eq!(put(old, 1, old as u64, &rec(old as u64, 64)), BLOCK);
        assert_eq!(put(probe, 5, 3, &rec(3, 64)), BLOCK);
    }
    put(1, 5, 1, &rec(1, 64));
    let img = store.image_mut(0).unwrap();
    assert_eq!(&img[probe * BLOCK..(probe + 1) * BLOCK], &copy[..]);
    let h = SegmentHeader {
        epoch: 5,
        slot: 0,
        base_seq: 1,
        base_index: 1,
        segment_len: seg,
    };
    encode_segment_header_minor(&mut img[..BLOCK], &h, false, 0);
    store
}

/// Audit RC16FA-01-R4-A2: on the first open after an rc16 recycle, a CRC-valid current-epoch
/// frame beyond the probe that an intact older-epoch frame encloses is old user data, not a
/// later write: the acknowledged prefix opens, the upgrade appends into a zero-initialised
/// segment, and a restart replays it. The same frame at the same offset with nothing
/// enclosing it is a real successor and still refuses.
#[test]
fn r4_a2_legacy_copy_at_the_probe_boundary_is_not_a_successor() {
    let mut store = legacy_copy_at_the_probe_boundary(true);
    let mut eng = reopen_at(&mut store, REFUSE, 0)
        .unwrap_or_else(|e| panic!("old payload taken as a successor: {e}"));
    assert_eq!(eng.recovery().interior_damage, None);
    assert_eq!(eng.durable_index(), 1);
    commit_n(&mut eng, 2, 1, 64);
    assert_eq!(eng.segments().last().unwrap().slot, 1);
    assert_eq!(eng.store().images()[1][5], MINOR_ZEROED);
    drop(eng);
    let mut eng = reopen_at(store, REFUSE, 0).unwrap();
    let idx: Vec<u64> = collect(&mut eng, 1).iter().map(|r| r.0).collect();
    assert_eq!(idx, vec![1, 2]);

    let mut store = legacy_copy_at_the_probe_boundary(false);
    assert_refused_interior(&mut store, 0, 2 * BLOCK, 3);
}
