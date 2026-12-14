//! Byte-granular power cuts (RC16FA-01, rounds 5 and 6): a cut leaves each sector of a
//! write whole, a byte prefix of it or untouched, in any order. The verifier's three torn
//! release-binary fixtures, every prefix and sector shape of an interrupted final frame on
//! fresh and recycled slots (audits R4-A1, R5-A1), damage to the final frame alone (now
//! truncated), and interrupted slot transitions (audits R4-A3, R5-A3).

use core::ops::ControlFlow;

use crate::engine::{EngineOptions, WalEngine};
use crate::error::{WalErrorKind, err};
use crate::frame::{
    BLOCK, BatchBuf, FRAME_HEADER_LEN, HeaderState, SECTOR, WalRecordKind, classify_segment_header,
};
use crate::io::{BlockStore, Geometry, MemStore};
use crate::recovery::ChainBreakPolicy;
use crate::tests::{assert_refused_interior, collect, commit_n, mem, rec, reopen, reopen_at};
use crate::tests_tail::{
    TearStore, assert_truncates_and_continues, commit_one, foreign_frame_4, open_tear,
    torn_final_write_carrying,
};

const REFUSE: ChainBreakPolicy = ChainBreakPolicy::Refuse;

/// Header + payload bytes of a one-record frame carrying `len` data bytes.
fn content(len: usize) -> usize {
    FRAME_HEADER_LEN + 4 + len
}

/// `true` when no 512-byte sector of the frame's header + payload is all zero: the round-4
/// rule (an unwritten whole sector) cannot explain the cut.
fn every_sector_written(frame: &[u8], content: usize) -> bool {
    frame[..content.div_ceil(SECTOR) * SECTOR]
        .chunks(SECTOR)
        .all(|s| s.iter().any(|&b| b != 0))
}

/// Two acknowledged 500-byte frames, then frame 3 (one record of `len` bytes, or the group
/// commit `group`) cut after `cut` bytes on a fresh slot.
fn fresh_cut(len: usize, group: Option<&[Vec<u8>]>, cut: usize) -> (MemStore, u32) {
    let mut eng = open_tear(mem(64 << 10, 3));
    commit_n(&mut eng, 1, 2, 500);
    match group {
        None => assert_eq!(commit_one(&mut eng, &rec(3, len)), 3),
        Some(recs) => {
            let mut b = BatchBuf::new();
            for r in recs {
                assert!(b.push(WalRecordKind::Entry, r));
            }
            assert_eq!(eng.commit(&b).unwrap().frames, 1);
        }
    }
    let slot = eng.segments().last().unwrap().slot;
    (eng.into_store().tear_last(0..cut), slot)
}

/// The verifier's release-binary torn fixtures (`store_recovery.rs` on the proof branch),
/// rebuilt at the WAL: each cuts the final frame mid-sector, so no whole sector of it is
/// zero, and each must truncate, accept the next append and replay after another open.
/// * `rc16fa_01_residual_torn_last_frame_truncates`: a small final frame cut inside its value;
/// * `rc16fa_01_r2_torn_partial_sector_truncates`: 326 bytes of a one-block frame landed;
/// * `rc16fa_01_r3_torn_write_into_recycled_slot_truncates`: a recycled (prepared) slot, the
///   new prefix ending inside the value's sector.
#[test]
fn r5_verifier_torn_fixtures_truncate() {
    let (store, slot) = fresh_cut(300, None, content(0) + 100);
    assert!(every_sector_written(
        &store.images()[slot as usize][3 * BLOCK..],
        content(300)
    ));
    assert_truncates_and_continues(store, 2, "residual_torn_last_frame");

    let (store, slot) = fresh_cut(400, None, 326);
    assert!(every_sector_written(
        &store.images()[slot as usize][3 * BLOCK..],
        content(400)
    ));
    assert_truncates_and_continues(store, 2, "r2_torn_partial_sector");

    recycled_cut(&rec(10, 700), 600, "r3_torn_write_into_recycled_slot");
}

/// Every prefix shape of an interrupted one-sector final frame truncates: a partial magic,
/// partial header fields (version, epoch, index, `payload_len`, `record_count`, `frame_len`,
/// CRC), a partial and a whole record prefix, and every byte but the last.
#[test]
fn r5_every_prefix_cut_of_a_final_frame_truncates() {
    let len = 400;
    for cut in [
        2,
        6,
        12,
        30,
        34,
        38,
        42,
        46,
        50,
        52,
        200,
        326,
        content(len) - 1,
    ] {
        let (store, _) = fresh_cut(len, None, cut);
        assert_truncates_and_continues(store, 2, &format!("cut at byte {cut}"));
    }
}

/// A short group commit (three 300-byte records) cut inside record 2's data and across
/// record 3's prefix truncates, on a fresh and on a recycled slot.
#[test]
fn r5_group_commit_cut_mid_record_truncates() {
    let recs: Vec<Vec<u8>> = (3..=5).map(|i| rec(i, 300)).collect();
    // Record 2's prefix starts at 48 + 304, record 3's at 48 + 608.
    for cut in [600, 658] {
        let (store, slot) = fresh_cut(0, Some(&recs), cut);
        assert!(every_sector_written(
            &store.images()[slot as usize][3 * BLOCK..],
            FRAME_HEADER_LEN + 3 * 304
        ));
        assert_truncates_and_continues(store, 2, &format!("group commit cut at {cut}"));
    }
    let mut b = BatchBuf::new();
    for i in 10..=12 {
        assert!(b.push(WalRecordKind::Entry, &rec(i, 300)));
    }
    recycled_cut_batch(&b, 658, "recycled group commit");
}

/// Ring of three 16 KiB slots full of one-block frames `1..=9`, compacted at 3: the next
/// frame activates recycled slot 0 (prepared, so its old life is cleared).
fn recycled_ring() -> WalEngine<TearStore> {
    let mut eng = open_tear(mem(16 << 10, 3));
    commit_n(&mut eng, 1, 9, 4040);
    eng.advance_compacted_index(3).unwrap();
    eng
}

fn recycled_cut(data: &[u8], cut: usize, what: &str) {
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, data));
    recycled_cut_batch(&b, cut, what);
}

/// Commits `b` as frame 10 into recycled slot 0, cuts it after `cut` bytes, then checks it
/// truncates to 9, accepts the next append and replays `7..=10` after another open (floor 6
/// frees slot 1 for that append: the recovered tail is sealed).
fn recycled_cut_batch(b: &BatchBuf, cut: usize, what: &str) {
    let mut eng = recycled_ring();
    assert_eq!(eng.commit(b).unwrap().first_index, 10);
    assert_eq!(eng.segments().last().unwrap().slot, 0, "{what}");
    assert_eq!(eng.stats().recycled, 1, "{what}");
    let mut store = eng.into_store().tear_last(0..cut);
    assert!(
        every_sector_written(
            &store.images()[0][BLOCK..],
            FRAME_HEADER_LEN + b.as_bytes().len()
        ),
        "{what}"
    );
    let mut eng = reopen_at(&mut store, REFUSE, 6).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!(eng.durable_index(), 9, "{what}");
    assert_eq!(eng.recovery().interior_damage, None, "{what}");
    commit_n(&mut eng, 10, 1, 4040);
    drop(eng);
    let mut eng = reopen_at(store, REFUSE, 6).unwrap();
    let idx: Vec<u64> = collect(&mut eng, 7).iter().map(|r| r.0).collect();
    assert_eq!(idx, (7..=10).collect::<Vec<_>>(), "{what}");
}

/// What no interrupted write leaves still refuses (single voter): a zeroed tail of an
/// interior frame (a later frame proves index 3); a cut final frame with a written byte
/// after it; and written bytes that contradict the expected frame (a wrong epoch byte, a
/// `payload_len` the only record prefix does not add up to, an unknown record kind).
#[test]
fn r5_shapes_no_interrupted_write_leaves_refuse() {
    let mut eng = reopen(mem(64 << 10, 3), REFUSE).unwrap();
    commit_n(&mut eng, 1, 3, 500);
    let slot = eng.segments().last().unwrap().slot;
    let pristine = eng.into_store();
    let at = 3 * BLOCK;

    let mut store = pristine.clone();
    let end = 2 * BLOCK + content(500);
    store.image_mut(slot).unwrap()[end - 100..end].fill(0);
    assert_refused_interior(&mut store, slot, 2 * BLOCK, 3);

    for (what, poke) in [
        ("stray byte after the cut", at + 2 * BLOCK + 7),
        ("wrong epoch byte", at + 8),
        ("unknown record kind", at + FRAME_HEADER_LEN + 3),
    ] {
        let mut store = pristine.clone();
        let img = store.image_mut(slot).unwrap();
        img[at + 326..at + BLOCK].fill(0);
        img[poke] ^= 0x40;
        let e = reopen_at(&mut store, REFUSE, 0).expect_err(what);
        assert_eq!(e.kind(), WalErrorKind::Corrupt, "{what}: {e}");
        assert_eq!(
            e.damaged_frame_location(),
            Some((slot, at as u64)),
            "{what}"
        );
    }

    let mut store = pristine;
    let img = store.image_mut(slot).unwrap();
    img[at + 326..at + BLOCK].fill(0);
    // payload_len 504 -> 512 (frame_len unchanged); the only record prefix says 4 + 500.
    img[at + 32..at + 36].copy_from_slice(&512u32.to_le_bytes());
    assert_refused_interior(&mut store, slot, at, u64::MAX);
}

/// Lands only the first `landed` bytes of one durable write, then fails it like a power cut:
/// `arm` picks the write `skip` writes after it is armed; `target` picks the next write to
/// block 0 of a slot that is all zeros (a retirement or a header clearing, `zeros`) or not
/// (a header write).
struct CutStore {
    inner: MemStore,
    arm: Option<(u32, usize)>,
    target: Option<Target>,
}

#[derive(Clone, Copy)]
struct Target {
    slot: u32,
    zeros: bool,
    landed: usize,
}

impl CutStore {
    fn new(inner: MemStore) -> Self {
        Self {
            inner,
            arm: None,
            target: None,
        }
    }
}

impl BlockStore for CutStore {
    fn geometry(&self) -> Geometry {
        self.inner.geometry()
    }
    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> crate::Result<()> {
        self.inner.read_at(slot, offset, buf)
    }
    fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> crate::Result<()> {
        if let Some(t) = self.target {
            if t.slot == slot && offset == 0 && data.iter().all(|&b| b == 0) == t.zeros {
                self.target = None;
                let n = t.landed.min(data.len());
                self.inner.write_durable(slot, offset, &data[..n])?;
                return Err(err(WalErrorKind::Io, "power cut"));
            }
        }
        match self.arm {
            Some((0, landed)) => {
                self.arm = None;
                let n = landed.min(data.len());
                self.inner.write_durable(slot, offset, &data[..n])?;
                Err(err(WalErrorKind::Io, "power cut"))
            }
            Some((skip, landed)) => {
                self.arm = Some((skip - 1, landed));
                self.inner.write_durable(slot, offset, data)
            }
            None => self.inner.write_durable(slot, offset, data),
        }
    }
}

/// Two 16 KiB slots: slot 0 holds `1..=3`, slot 1 `4..=6`, compacted at 3.
fn compacted_pair() -> WalEngine<CutStore> {
    let mut eng = reopen_at(CutStore::new(mem(16 << 10, 2)), REFUSE, 0).unwrap();
    commit_n(&mut eng, 1, 6, 100);
    eng.advance_compacted_index(3).unwrap();
    eng
}

/// After a cut slot transition: the open at `floor` keeps `first..=durable`, accepts the next
/// append and replays it after another open.
fn assert_opens_and_continues(
    mut store: MemStore,
    floor: u64,
    first: u64,
    durable: u64,
    what: &str,
) {
    let mut eng = reopen_at(&mut store, REFUSE, floor).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!(eng.recovery().corrupt_headers, 0, "{what}");
    assert_eq!(
        (eng.first_index(), eng.durable_index()),
        (first, durable),
        "{what}"
    );
    commit_n(&mut eng, durable + 1, 1, 100);
    drop(eng);
    let mut eng = reopen_at(store, REFUSE, floor).unwrap();
    let idx: Vec<u64> = collect(&mut eng, first).iter().map(|r| r.0).collect();
    assert_eq!(idx, (first..=durable + 1).collect::<Vec<_>>(), "{what}");
}

/// Audit RC16FA-01-R4-A3: a cut while retiring compacted slot 0 (zeroing its header) lands a
/// byte prefix of the zeros, so block 0 is corrupt over the old life's frames `1..=3`. Under
/// the verified floor 3 the chain `4..=6` needs nothing from the slot: it is retired, through
/// idle preparation and through the synchronous fallback of an activation. Below the floor
/// that covers it (2, or read-only with no floor) the same image still refuses.
#[test]
fn r5_retirement_cut_mid_header_is_a_retired_slot() {
    for landed in [4, 20, 40] {
        for idle in [true, false] {
            let what = format!("retirement cut after {landed} bytes, idle {idle}");
            let mut eng = compacted_pair();
            eng.store_mut().arm = Some((0, landed));
            if idle {
                assert!(eng.prepare_step().is_err(), "{what}");
            } else {
                let mut b = BatchBuf::new();
                assert!(b.push(WalRecordKind::Entry, &rec(7, 100)));
                assert!(eng.commit(&b).is_err(), "{what}");
            }
            let mut store = eng.into_store().inner;
            let img = &store.images()[0];
            assert_eq!(
                classify_segment_header(&img[..BLOCK]),
                HeaderState::Corrupt,
                "{what}"
            );
            assert!(
                img[BLOCK..].iter().any(|&b| b != 0),
                "{what}: old life left"
            );
            let e = reopen_at(&mut store, REFUSE, 2).expect_err(&what);
            assert_eq!(e.kind(), WalErrorKind::Corrupt, "{what}: {e}");
            let e = WalEngine::open_read_only(&mut store, REFUSE).expect_err(&what);
            assert_eq!(e.kind(), WalErrorKind::Corrupt, "{what}: {e}");
            assert_opens_and_continues(store, 3, 4, 6, &what);
        }
    }
}

/// Audit RC16FA-01-R4-A3: a cut while writing the header of the next activation (before its
/// first frame) lands a byte prefix of it over a zero data region: the slot is unactivated,
/// whatever the floor (read-only too). Fresh slot after idle preparation, fresh slot with the
/// synchronous fallback, recycled slot after idle preparation, recycled slot with the
/// synchronous fallback (retire, clear, then the cut header write).
#[test]
fn r5_activation_cut_mid_header_is_an_unactivated_slot() {
    for landed in [4, 20, 40] {
        for idle in [true, false] {
            let what = format!("fresh activation cut after {landed} bytes, idle {idle}");
            let mut eng = reopen_at(CutStore::new(mem(16 << 10, 2)), REFUSE, 0).unwrap();
            commit_n(&mut eng, 1, 3, 100);
            if idle {
                while eng.prepare_step().unwrap() {}
            }
            eng.store_mut().arm = Some((0, landed));
            let mut b = BatchBuf::new();
            assert!(b.push(WalRecordKind::Entry, &rec(4, 100)));
            assert!(eng.commit(&b).is_err(), "{what}");
            let mut store = eng.into_store().inner;
            assert_eq!(
                classify_segment_header(&store.images()[1][..BLOCK]),
                HeaderState::Corrupt,
                "{what}"
            );
            let ro = WalEngine::open_read_only(&mut store, REFUSE).unwrap();
            assert_eq!(ro.durable_index(), 3, "{what}");
            drop(ro);
            assert_opens_and_continues(store, 0, 1, 3, &what);

            let what = format!("recycled activation cut after {landed} bytes, idle {idle}");
            let mut eng = compacted_pair();
            let skip = if idle {
                while eng.prepare_step().unwrap() {}
                0
            } else {
                2 // header zeroing, then the one 12 KiB clearing chunk
            };
            eng.store_mut().arm = Some((skip, landed));
            let mut b = BatchBuf::new();
            assert!(b.push(WalRecordKind::Entry, &rec(7, 100)));
            assert!(eng.commit(&b).is_err(), "{what}");
            let store = eng.into_store().inner;
            let img = &store.images()[0];
            assert_eq!(
                classify_segment_header(&img[..BLOCK]),
                HeaderState::Corrupt,
                "{what}"
            );
            assert!(img[BLOCK..].iter().all(|&b| b == 0), "{what}: cleared");
            assert_opens_and_continues(store, 3, 4, 6, &what);
        }
    }
}

/// Sectors of one write may land out of order: a later sector of the final frame landed and
/// an earlier one did not (still zero), on a fresh and on a recycled slot. The round-4 rule
/// (an all-zero sector inside a credible frame) truncates it; the zero-suffix rule alone
/// would not, since written bytes follow the zero sector.
#[test]
fn r5_out_of_order_sectors_of_a_final_frame_truncate() {
    for missing in [1, 2] {
        let (mut store, slot) = fresh_cut(1500, None, BLOCK);
        let frame = 3 * BLOCK;
        let img = store.image_mut(slot).unwrap();
        img[frame + missing * SECTOR..frame + (missing + 1) * SECTOR].fill(0);
        assert!(
            img[frame + 3 * SECTOR..frame + content(1500)]
                .iter()
                .any(|&b| b != 0)
        );
        assert_truncates_and_continues(store, 2, &format!("sector {missing} missing"));
    }
    let mut eng = recycled_ring();
    assert_eq!(commit_one(&mut eng, &rec(10, 1500)), 10);
    let mut store = eng.into_store().tear_last(0..BLOCK);
    store.image_mut(0).unwrap()[BLOCK + SECTOR..BLOCK + 2 * SECTOR].fill(0);
    let mut eng = reopen_at(&mut store, REFUSE, 6).unwrap_or_else(|e| panic!("recycled: {e}"));
    assert_eq!(eng.durable_index(), 9);
    assert_eq!(eng.recovery().interior_damage, None);
    commit_n(&mut eng, 10, 1, 4040);
    drop(eng);
    let mut eng = reopen_at(store, REFUSE, 6).unwrap();
    let idx: Vec<u64> = collect(&mut eng, 7).iter().map(|r| r.0).collect();
    assert_eq!(idx, (7..=10).collect::<Vec<_>>());
}

/// Applies a per-sector landing to the final frame at `frame` of `img`, written whole:
/// `landed[s]` bytes of sector `s` persisted (`0` absent, `SECTOR` whole, else a byte prefix
/// followed by the zeros the cut never overwrote).
fn land_sectors(img: &mut [u8], frame: usize, landed: &[usize]) {
    for (s, &n) in landed.iter().enumerate() {
        let start = frame + s * SECTOR;
        img[start + n..start + SECTOR].fill(0);
    }
}

/// Sector shapes no single cut point explains: a sector lands as a byte prefix while a
/// **later** sector of the same final frame lands whole. `(record length, per-sector
/// landing)`: the header sector cut inside the header with sector 2 landed; a two-sector
/// frame whose first sector is a prefix and whose last landed whole (no sector absent); a
/// three-sector frame with its middle sector a prefix.
const PREFIX_THEN_LATER: [(usize, [usize; 4]); 3] = [
    (1500, [20, 0, SECTOR, 0]),
    (900, [300, SECTOR, 0, 0]),
    (1300, [SECTOR, 100, SECTOR, 0]),
];

/// Audit RC16FA-01 r5 follow-up: a power cut that persists a byte prefix of one sector and
/// a later sector whole is an interrupted final append: it truncates, on a fresh and on a
/// recycled slot, accepts the next append and replays after another open.
#[test]
fn r6_prefix_sector_then_a_later_whole_sector_truncates() {
    for (len, landed) in PREFIX_THEN_LATER {
        let what = format!("record {len}, sectors {landed:?}");
        let (mut store, slot) = fresh_cut(len, None, BLOCK);
        let sectors = content(len).div_ceil(SECTOR);
        land_sectors(
            store.image_mut(slot).unwrap(),
            3 * BLOCK,
            &landed[..sectors],
        );
        assert_truncates_and_continues(store, 2, &format!("fresh {what}"));

        let mut eng = recycled_ring();
        assert_eq!(commit_one(&mut eng, &rec(10, len)), 10);
        let mut store = eng.into_store().tear_last(0..BLOCK);
        land_sectors(store.image_mut(0).unwrap(), BLOCK, &landed[..sectors]);
        let mut eng = reopen_at(&mut store, REFUSE, 6)
            .unwrap_or_else(|e| panic!("recycled {what}: refused: {e}"));
        assert_eq!(eng.durable_index(), 9, "recycled {what}");
        assert_eq!(eng.recovery().interior_damage, None, "recycled {what}");
        commit_n(&mut eng, 10, 1, 4040);
        drop(eng);
        let mut eng = reopen_at(store, REFUSE, 6).unwrap();
        let idx: Vec<u64> = collect(&mut eng, 7).iter().map(|r| r.0).collect();
        assert_eq!(idx, (7..=10).collect::<Vec<_>>(), "recycled {what}");
    }
}

/// Audit RC16FA-01-R5 ruling: damage after durability to the final frame alone is
/// indistinguishable from an interrupted append and is truncated (documented residual on
/// [`crate::recovery::InteriorDamage`]). The verifier's `residual_flipped` case: a complete
/// final frame with one flipped bit.
#[test]
fn r6_damaged_complete_final_frame_truncates() {
    let mut eng = reopen(mem(64 << 10, 3), REFUSE).unwrap();
    commit_n(&mut eng, 1, 3, 500);
    let slot = eng.segments().last().unwrap().slot;
    let mut store = eng.into_store();
    store.image_mut(slot).unwrap()[3 * BLOCK + FRAME_HEADER_LEN + 8] ^= 0x01;
    assert_truncates_and_continues(store, 2, "flipped complete final frame");
}

/// Audit RC16FA-01-R5-A1: sectors 0, 2 and 3 of a 1500-byte final frame land whole and
/// sector 1 only 511 bytes (frame byte 1023 never landed); and a short group commit (three
/// 300-byte records over two sectors) whose first sector lands 511 bytes. Fresh and recycled
/// slots: truncated, the next append accepted, replayed after another open.
#[test]
fn r6_sector_short_by_one_byte_truncates() {
    let one = [SECTOR, SECTOR - 1, SECTOR, SECTOR];
    let (mut store, slot) = fresh_cut(1500, None, BLOCK);
    land_sectors(store.image_mut(slot).unwrap(), 3 * BLOCK, &one);
    assert_truncates_and_continues(store, 2, "fresh 511-byte sector");

    let recs: Vec<Vec<u8>> = (3..=5).map(|i| rec(i, 300)).collect();
    let (mut store, slot) = fresh_cut(0, Some(&recs), BLOCK);
    land_sectors(
        store.image_mut(slot).unwrap(),
        3 * BLOCK,
        &[SECTOR - 1, SECTOR],
    );
    assert_truncates_and_continues(store, 2, "fresh group commit, 511-byte sector");

    let mut single = BatchBuf::new();
    assert!(single.push(WalRecordKind::Entry, &rec(10, 1500)));
    let mut group = BatchBuf::new();
    for i in 10..=12 {
        assert!(group.push(WalRecordKind::Entry, &rec(i, 300)));
    }
    for (what, b, landed) in [
        ("recycled 511-byte sector", &single, &one[..]),
        (
            "recycled group commit, 511-byte sector",
            &group,
            &[SECTOR - 1, SECTOR][..],
        ),
    ] {
        let mut eng = recycled_ring();
        assert_eq!(eng.commit(b).unwrap().first_index, 10, "{what}");
        let mut store = eng.into_store().tear_last(0..BLOCK);
        land_sectors(store.image_mut(0).unwrap(), BLOCK, landed);
        let mut eng =
            reopen_at(&mut store, REFUSE, 6).unwrap_or_else(|e| panic!("{what}: refused: {e}"));
        assert_eq!(eng.durable_index(), 9, "{what}");
        assert_eq!(eng.recovery().interior_damage, None, "{what}");
        commit_n(&mut eng, 10, 1, 4040);
        drop(eng);
        let mut eng = reopen_at(store, REFUSE, 6).unwrap();
        let idx: Vec<u64> = collect(&mut eng, 7).iter().map(|r| r.0).collect();
        assert_eq!(idx, (7..=10).collect::<Vec<_>>(), "{what}");
    }
}

/// Audit RC16FA-01-R5-A3, two legal power losses. Crash 1: slot 0 acknowledged `1..=2`, then
/// a three-block append of frame 3 landed only its block 4, which carries a CRC-valid frame
/// image with index 4 (another WAL's bytes in a value); recovery truncates slot 0 at 2 and
/// seals it. Records `3..` then go into slot 1, the floor moves to 2, and crash 2 cuts the
/// retirement of slot 0 after 4 header bytes (idle preparation, and the synchronous
/// fallback of the activation a full slot 1 forces). Under floor 2 the chain starts at
/// `3 = floor + 1`: slot 0 is retired whatever its body holds, the next append is accepted
/// and replayed after a second reopen. Under floor 1, and read-only, the image refuses.
#[test]
fn r6_retirement_after_a_torn_tail_with_an_embedded_frame_is_a_retired_slot() {
    for idle in [true, false] {
        let what = format!("retirement cut over a torn tail, idle {idle}");
        let (torn, slot) = torn_final_write_carrying(&foreign_frame_4(), mem(64 << 10, 2));
        assert_eq!(slot, 0, "{what}");
        let store = torn.tear_last(BLOCK..2 * BLOCK);
        let mut eng = reopen_at(CutStore::new(store), REFUSE, 0).unwrap();
        assert_eq!(eng.durable_index(), 2, "{what}");
        let last = if idle { 4 } else { 17 };
        commit_n(&mut eng, 3, last - 2, 100);
        assert_eq!(eng.segments().last().unwrap().slot, 1, "{what}");
        eng.advance_compacted_index(2).unwrap();
        eng.store_mut().arm = Some((0, 4));
        if idle {
            assert!(eng.prepare_step().is_err(), "{what}");
        } else {
            let mut b = BatchBuf::new();
            assert!(b.push(WalRecordKind::Entry, &rec(last + 1, 100)));
            assert!(eng.commit(&b).is_err(), "{what}");
        }
        let mut store = eng.into_store().inner;
        let img = &store.images()[0];
        assert_eq!(
            classify_segment_header(&img[..BLOCK]),
            HeaderState::Corrupt,
            "{what}"
        );
        assert_eq!(&img[4 * BLOCK..5 * BLOCK], &foreign_frame_4()[..], "{what}");
        let e = reopen_at(&mut store, REFUSE, 1).expect_err(&what);
        assert_eq!(e.kind(), WalErrorKind::Corrupt, "{what}: {e}");
        let e = WalEngine::open_read_only(&mut store, REFUSE).expect_err(&what);
        assert_eq!(e.kind(), WalErrorKind::Corrupt, "{what}: {e}");
        assert_opens_and_continues(store, 2, 3, last, &what);
    }
}

/// The guard on the retired rule: the newest segment of a full ring whose header rots after
/// its frame was acknowledged sits beside a chain that starts at `floor + 1` too, but its
/// block 1 holds a CRC-valid frame that continues the chain (a newer epoch, index 7), so it
/// stays corrupt and the open refuses instead of dropping record 7.
#[test]
fn r6_newest_slot_header_rot_is_not_a_retired_slot() {
    let mut eng = compacted_pair();
    commit_n(&mut eng, 7, 1, 100);
    assert_eq!(eng.segments().last().unwrap().slot, 0);
    let mut store = eng.into_store().inner;
    store.image_mut(0).unwrap()[9] ^= 0x01;
    assert_eq!(
        classify_segment_header(&store.images()[0][..BLOCK]),
        HeaderState::Corrupt
    );
    let e = reopen_at(&mut store, REFUSE, 3).expect_err("newest slot header rot");
    assert_eq!(e.kind(), WalErrorKind::Corrupt, "{e}");
}

/// Bytes of a segment header (block 0) a cut can leave partly written.
const HEADER_BYTES: usize = 52;

const HA: ChainBreakPolicy = ChainBreakPolicy::TruncateToPrefix;

/// Every record `from..=to` replays bit-for-bit (`len`-byte payloads).
fn assert_log<S: BlockStore>(eng: &mut WalEngine<S>, from: u64, to: u64, len: usize, what: &str) {
    assert_eq!(eng.durable_index(), to, "{what}: next index");
    let all = collect(eng, from);
    let idx: Vec<u64> = all.iter().map(|r| r.0).collect();
    assert_eq!(idx, (from..=to).collect::<Vec<_>>(), "{what}: indexes");
    assert!(
        all.iter().all(|r| r.2 == rec(r.0, len)),
        "{what}: record bytes"
    );
}

/// Opens `store` at `floor` under `policy`: through [`WalEngine::open_checked`] with a
/// validator that accepts every record (`checked`, the server's path, whose header clearing is
/// its own call), or through [`WalEngine::open`].
fn open_at<S: BlockStore>(
    store: S,
    policy: ChainBreakPolicy,
    floor: u64,
    checked: bool,
) -> crate::Result<WalEngine<S>> {
    if !checked {
        return reopen_at(store, policy, floor);
    }
    let opts = EngineOptions {
        chain_break: policy,
        compacted_index: floor,
    };
    WalEngine::open_checked(store, opts, |_| ControlFlow::Continue(()))
        .map(|eng| eng.expect("a validator that accepts every record never aborts the open"))
}

/// Audit RC16FA-01-R7-A1: the server's open aborted by its validator (on the first record)
/// returns `Ok(None)` with not one byte written, even when block 0 of a slot is dirty and
/// would be cleared by a completed open.
fn assert_abort_writes_nothing(
    store: &mut MemStore,
    policy: ChainBreakPolicy,
    floor: u64,
    what: &str,
) {
    let (writes, images) = (store.writes(), store.images().to_vec());
    let opts = EngineOptions {
        chain_break: policy,
        compacted_index: floor,
    };
    match WalEngine::open_checked(&mut *store, opts, |_| ControlFlow::Break(())) {
        Ok(None) => {}
        Ok(Some(_)) => panic!("{what}: the validator did not abort the open"),
        Err(e) => panic!("{what}: aborted open: {e}"),
    }
    assert_eq!(
        store.writes(),
        writes,
        "{what}: writes on a validator abort"
    );
    assert!(
        store.images() == images.as_slice(),
        "{what}: bytes changed on a validator abort"
    );
}

/// Opens `store` at `floor` under `policy` (see [`open_at`]); the log must be `from..=to`,
/// take the next append, and replay `from..=to + 1` after another open.
fn assert_continues(
    mut store: MemStore,
    policy: ChainBreakPolicy,
    checked: bool,
    floor: u64,
    from: u64,
    to: u64,
    what: &str,
) {
    let mut eng = open_at(&mut store, policy, floor, checked)
        .unwrap_or_else(|e| panic!("{what}: reopen: {e}"));
    assert_log(&mut eng, from, to, 100, what);
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, &rec(to + 1, 100)));
    let info = eng
        .commit(&b)
        .unwrap_or_else(|e| panic!("{what}: append {}: {e}", to + 1));
    assert_eq!(info.first_index, to + 1, "{what}");
    drop(eng);
    let mut eng = open_at(store, policy, floor, checked)
        .unwrap_or_else(|e| panic!("{what}: second reopen: {e}"));
    assert_log(&mut eng, from, to + 1, 100, what);
}

/// Drives the next slot transition of `eng`: idle preparation, or the synchronous fallback
/// of the activation a commit of record `next` forces. With a cut armed, the call fails.
fn transition<S: BlockStore>(eng: &mut WalEngine<S>, idle: bool, next: u64) -> bool {
    if idle {
        loop {
            match eng.prepare_step() {
                Ok(true) => {}
                Ok(false) => return true,
                Err(_) => return false,
            }
        }
    }
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, &rec(next, 100)));
    eng.commit(&b).is_ok()
}

/// Audit RC16FA-01-R6-A1, paired cuts: the retirement of compacted slot 0 cut after `r`
/// header bytes, a reopen, then the reactivation of slot 0 cut after `a` header bytes, for
/// every pair of offsets, both policies, idle and synchronous. Without the header-block
/// invariant a reactivation cut after the 4 magic bytes completes the old epoch-1 header left
/// at bytes `r..52`, over a cleared body: the chain breaks below the floor. Every pair must
/// keep `4..=6` bit-for-bit at floor 3, take record 7 and replay it after another open,
/// through [`WalEngine::open`] and the server's [`WalEngine::open_checked`] (audit R7-A1),
/// and a validator abort of the latter over either dirty header block writes nothing.
#[test]
fn r7_retirement_then_reactivation_cuts_keep_every_acked_record() {
    for (policy, checked) in [(REFUSE, false), (REFUSE, true), (HA, false), (HA, true)] {
        for idle in [true, false] {
            for r in 0..=HEADER_BYTES {
                for a in 0..HEADER_BYTES {
                    let what = format!(
                        "{policy:?}, checked {checked}, idle {idle}, retirement cut {r}, reactivation cut {a}"
                    );
                    let mut eng = compacted_pair();
                    eng.store_mut().target = Some(Target {
                        slot: 0,
                        zeros: true,
                        landed: r,
                    });
                    assert!(!transition(&mut eng, idle, 7), "{what}: retirement cut");
                    let mut store = eng.into_store().inner;
                    if checked {
                        assert_abort_writes_nothing(&mut store, policy, 3, &what);
                    }
                    let mut eng = open_at(CutStore::new(store), policy, 3, checked)
                        .unwrap_or_else(|e| panic!("{what}: first reopen: {e}"));
                    assert_log(&mut eng, 4, 6, 100, &what);
                    eng.store_mut().target = Some(Target {
                        slot: 0,
                        zeros: false,
                        landed: a,
                    });
                    if idle {
                        assert!(transition(&mut eng, true, 7), "{what}: preparation");
                    }
                    assert!(!transition(&mut eng, false, 7), "{what}: reactivation cut");
                    let mut store = eng.into_store().inner;
                    if checked {
                        assert_abort_writes_nothing(&mut store, policy, 3, &what);
                    }
                    assert_continues(store, policy, checked, 3, 4, 6, &what);
                }
            }
        }
    }
}

/// The header-block clearing itself cut (after `z` bytes of zeros) over every retirement
/// remnant: the next open classifies the slot the same way, and the log continues.
#[test]
fn r7_header_clearing_cut_is_classified_the_same() {
    for (policy, checked) in [(REFUSE, false), (REFUSE, true), (HA, false), (HA, true)] {
        for r in 1..HEADER_BYTES {
            for z in 0..HEADER_BYTES {
                let what =
                    format!("{policy:?}, checked {checked}, retirement cut {r}, clearing cut {z}");
                let mut eng = compacted_pair();
                eng.store_mut().target = Some(Target {
                    slot: 0,
                    zeros: true,
                    landed: r,
                });
                assert!(!transition(&mut eng, true, 7), "{what}");
                let mut cut = CutStore::new(eng.into_store().inner);
                cut.target = Some(Target {
                    slot: 0,
                    zeros: true,
                    landed: z,
                });
                let Err(e) = open_at(&mut cut, policy, 3, checked) else {
                    panic!("{what}: the open did not cut the clearing write");
                };
                assert_eq!(e.kind(), WalErrorKind::Io, "{what}: {e}");
                assert!(cut.target.is_none(), "{what}: the clearing write was cut");
                assert_continues(cut.inner, policy, checked, 3, 4, 6, &what);
            }
        }
    }
}

/// The audit's R5-A3 two-crash fixture with the R6-A1 final cut: slot 0 (torn tail carrying
/// an embedded frame 4) is retired at floor 2 with a cut after 4 header bytes (idle, or the
/// activation a full slot 1 forces), and after the reopen its reactivation (the first
/// commit: the recovered tail is sealed) is cut after `a` header bytes, the 4-byte magic
/// among them. `3..=last` survive, the next record is accepted and replayed.
#[test]
fn r7_r5_a3_fixture_then_a_reactivation_cut() {
    for policy in [REFUSE, HA] {
        for idle in [true, false] {
            for a in [0, 4, 8, 20, 40, HEADER_BYTES - 1] {
                let what = format!("{policy:?}, idle {idle}, reactivation cut {a}");
                let (torn, _) = torn_final_write_carrying(&foreign_frame_4(), mem(64 << 10, 2));
                let store = torn.tear_last(BLOCK..2 * BLOCK);
                let mut eng = reopen_at(CutStore::new(store), policy, 0).unwrap();
                assert_eq!(eng.durable_index(), 2, "{what}");
                let last = if idle { 4 } else { 17 };
                commit_n(&mut eng, 3, last - 2, 100);
                assert_eq!(eng.segments().last().unwrap().slot, 1, "{what}");
                eng.advance_compacted_index(2).unwrap();
                eng.store_mut().target = Some(Target {
                    slot: 0,
                    zeros: true,
                    landed: 4,
                });
                assert!(
                    !transition(&mut eng, idle, last + 1),
                    "{what}: retirement cut"
                );
                let store = eng.into_store().inner;
                let mut eng = reopen_at(CutStore::new(store), policy, 2)
                    .unwrap_or_else(|e| panic!("{what}: reopen: {e}"));
                assert_log(&mut eng, 3, last, 100, &what);
                eng.store_mut().target = Some(Target {
                    slot: 0,
                    zeros: false,
                    landed: a,
                });
                assert!(
                    !transition(&mut eng, false, last + 1),
                    "{what}: reactivation cut"
                );
                assert_continues(eng.into_store().inner, policy, false, 2, 3, last, &what);
            }
        }
    }
}

/// Audit RC16FA-01-R6-A2: with no checkpoint (floor 0) the writer retires a logically empty
/// oldest segment. A first append torn after 2 frame bytes leaves slot 0 sealed and empty
/// (non-zero body); record 1 then goes into slot 1; the retirement of slot 0 is cut after
/// `r` header bytes (idle, or the activation a full slot 1 forces). Every restart succeeds at
/// floor 0 under both policies, takes the next append and replays it; a read-only open (no
/// floor) under `Refuse` still refuses the corrupt header over a non-empty body. Through
/// [`WalEngine::open`] and the server's [`WalEngine::open_checked`] (audit R7-A1), whose
/// validator abort writes nothing.
#[test]
fn r7_retiring_an_empty_segment_at_floor_zero() {
    for (policy, checked) in [(REFUSE, false), (REFUSE, true), (HA, false), (HA, true)] {
        for idle in [true, false] {
            for r in 0..HEADER_BYTES {
                let what =
                    format!("{policy:?}, checked {checked}, idle {idle}, retirement cut {r}");
                let mut eng = reopen_at(CutStore::new(mem(16 << 10, 2)), REFUSE, 0).unwrap();
                eng.store_mut().arm = Some((1, 2));
                assert!(!transition(&mut eng, false, 1), "{what}: torn first append");
                let store = eng.into_store().inner;
                assert!(store.images()[0][BLOCK..].iter().any(|&b| b != 0), "{what}");
                let mut eng = open_at(CutStore::new(store), policy, 0, checked)
                    .unwrap_or_else(|e| panic!("{what}: restart: {e}"));
                assert_eq!(eng.durable_index(), 0, "{what}");
                let last = if idle { 1 } else { 3 };
                commit_n(&mut eng, 1, last, 100);
                assert_eq!(eng.segments().last().unwrap().slot, 1, "{what}");
                eng.store_mut().target = Some(Target {
                    slot: 0,
                    zeros: true,
                    landed: r,
                });
                assert!(
                    !transition(&mut eng, idle, last + 1),
                    "{what}: retirement cut"
                );
                let mut store = eng.into_store().inner;
                if classify_segment_header(&store.images()[0][..BLOCK]) == HeaderState::Corrupt {
                    let e = WalEngine::open_read_only(&mut store, REFUSE).expect_err(&what);
                    assert_eq!(e.kind(), WalErrorKind::Corrupt, "{what}: {e}");
                }
                if checked {
                    assert_abort_writes_nothing(&mut store, policy, 0, &what);
                }
                assert_continues(store, policy, checked, 0, 1, last, &what);
            }
        }
    }
}

/// Audit RC16FA-01-R7-A1, a 52-byte activation: after the retirement of compacted slot 0 is
/// cut after `r` header bytes and the log reopens, the reactivation of slot 0 lands its whole
/// header before the cut, so slot 0 is a valid empty segment newer than slot 1. The reopen at
/// floor 3 replays `4..=6`; the seal-on-open activation of record 7 finds both slots pinned
/// (slot 1 above the floor, slot 0 the newest), a plain `RingFull` that writes nothing. Once
/// the durable floor reaches 6, record 7 is accepted and replays after another open, through
/// [`WalEngine::open`] and the server's [`WalEngine::open_checked`], both policies.
#[test]
fn r7_whole_header_activation_cut_then_ring_full() {
    for (policy, checked) in [(REFUSE, false), (REFUSE, true), (HA, false), (HA, true)] {
        for idle in [true, false] {
            for r in 0..=HEADER_BYTES {
                let what =
                    format!("{policy:?}, checked {checked}, idle {idle}, retirement cut {r}");
                let mut eng = compacted_pair();
                eng.store_mut().target = Some(Target {
                    slot: 0,
                    zeros: true,
                    landed: r,
                });
                assert!(!transition(&mut eng, idle, 7), "{what}: retirement cut");
                let store = eng.into_store().inner;
                let mut eng = open_at(CutStore::new(store), policy, 3, checked)
                    .unwrap_or_else(|e| panic!("{what}: first reopen: {e}"));
                eng.store_mut().target = Some(Target {
                    slot: 0,
                    zeros: false,
                    landed: HEADER_BYTES,
                });
                if idle {
                    assert!(transition(&mut eng, true, 7), "{what}: preparation");
                }
                assert!(!transition(&mut eng, false, 7), "{what}: activation cut");
                let mut store = eng.into_store().inner;
                let h = classify_segment_header(&store.images()[0][..BLOCK]);
                assert!(
                    matches!(h, HeaderState::Valid(h) if h.slot == 0 && h.base_index == 7),
                    "{what}: the whole header landed: {h:?}"
                );
                let mut eng = open_at(&mut store, policy, 3, checked)
                    .unwrap_or_else(|e| panic!("{what}: reopen: {e}"));
                assert_log(&mut eng, 4, 6, 100, &what);
                let (writes, images) = (eng.store().writes(), eng.store().images().to_vec());
                let mut b = BatchBuf::new();
                assert!(b.push(WalRecordKind::Entry, &rec(7, 100)));
                let Err(e) = eng.commit(&b) else {
                    panic!("{what}: record 7 was accepted with both slots pinned");
                };
                assert_eq!(e.kind(), WalErrorKind::RingFull, "{what}: {e}");
                assert_eq!(eng.store().writes(), writes, "{what}: writes on RingFull");
                assert!(
                    eng.store().images() == images.as_slice(),
                    "{what}: bytes changed on RingFull"
                );
                assert_log(&mut eng, 4, 6, 100, &what);
                eng.advance_compacted_index(6).unwrap();
                eng.commit(&b)
                    .unwrap_or_else(|e| panic!("{what}: record 7 at floor 6: {e}"));
                drop(eng);
                assert_continues(store, policy, checked, 6, 7, 7, &what);
            }
        }
    }
}
