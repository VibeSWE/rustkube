//! Byte-granular power cuts (RC16FA-01, round 5): a cut persists a prefix of a write's bytes
//! at **any** byte and leaves the rest as it was. The verifier's three torn release-binary
//! fixtures, and every prefix shape of an interrupted final frame on fresh and recycled
//! slots (audit R4-A1).

use crate::engine::WalEngine;
use crate::error::WalErrorKind;
use crate::frame::{BLOCK, BatchBuf, FRAME_HEADER_LEN, SECTOR, WalRecordKind};
use crate::io::MemStore;
use crate::recovery::ChainBreakPolicy;
use crate::tests::{assert_refused_interior, collect, commit_n, mem, rec, reopen, reopen_at};
use crate::tests_tail::{TearStore, assert_truncates_and_continues, commit_one, open_tear};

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

/// What no interrupted write leaves still refuses (single voter): a complete final frame
/// with one flipped bit (the verifier's `residual_flipped` case: everything the CRC covers
/// landed); a zeroed tail of an interior frame (a later frame proves index 3); a cut final
/// frame with
/// a written byte after it; and landed bytes that contradict the expected frame (a wrong
/// epoch byte, a `payload_len` the only record prefix does not add up to, an unknown record
/// kind).
#[test]
fn r5_shapes_no_interrupted_write_leaves_refuse() {
    let mut eng = reopen(mem(64 << 10, 3), REFUSE).unwrap();
    commit_n(&mut eng, 1, 3, 500);
    let slot = eng.segments().last().unwrap().slot;
    let pristine = eng.into_store();
    let at = 3 * BLOCK;

    let mut store = pristine.clone();
    store.image_mut(slot).unwrap()[at + FRAME_HEADER_LEN + 8] ^= 0x01;
    assert_refused_interior(&mut store, slot, at, u64::MAX);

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
