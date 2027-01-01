//! Deterministic unit tests: CRC32C vectors, golden on-disk bytes, frame validation, engine
//! recovery / sealing / recycling / chain-break policy / replay on [`MemStore`], and the
//! threaded group-commit [`Wal`].

#![allow(clippy::cast_possible_truncation)]
use core::ops::ControlFlow;
use std::sync::Arc;

use crate::crc32c::{crc32c, crc32c_append, crc32c_append_soft};
use crate::engine::{EngineOptions, WalEngine};
use crate::error::WalErrorKind;
use crate::frame::{
    BLOCK, BatchBuf, Expect, FORMAT_VERSION_LARGE, FRAME_HEADER_LEN, FrameError, HeaderState,
    LEGACY_MAX_FRAME_BYTES, MAX_FRAME_BYTES, Records, SCRATCH_KEEP, SegmentHeader, WalRecordKind,
    classify_segment_header, decode_frame, encode_frame, encode_segment_header,
    encode_segment_header_versioned, frame_len_for, frame_payload_cap, max_frame_len,
    max_single_record_len, peek_frame_len, split_frame_payload,
};
use crate::io::{AlignedBuf, BlockStore, Geometry, MemStore};
use crate::recovery::{ChainBreakPolicy, SlotState, StopReason};
use crate::stats::LatencyStats;
use crate::wal::SCRATCH_IDLE_ROUNDS;
use crate::wal::Wal;
use crate::{ProbeOutcome, SyncMode, select_mode};

pub(crate) fn geo(segment_len: u64, slots: u32) -> Geometry {
    Geometry { segment_len, slots }
}

pub(crate) fn mem(segment_len: u64, slots: u32) -> MemStore {
    MemStore::new(geo(segment_len, slots)).unwrap()
}

pub(crate) fn rec(i: u64, len: usize) -> Vec<u8> {
    (0..len).map(|j| (i as usize * 31 + j * 7) as u8).collect()
}

pub(crate) fn commit_n<S: BlockStore>(eng: &mut WalEngine<S>, from: u64, n: u64, len: usize) {
    for i in from..from + n {
        let mut b = BatchBuf::new();
        assert!(b.push(WalRecordKind::Entry, &rec(i, len)));
        let info = eng.commit(&b).unwrap();
        assert_eq!(info.first_index, i);
    }
}

pub(crate) fn collect<S: BlockStore>(
    eng: &mut WalEngine<S>,
    from: u64,
) -> Vec<(u64, WalRecordKind, Vec<u8>)> {
    let mut out = Vec::new();
    eng.replay(from, u64::MAX, |r| {
        out.push((r.index, r.kind, r.data.to_vec()));
        ControlFlow::Continue(())
    })
    .unwrap();
    out
}

pub(crate) fn reopen(
    store: MemStore,
    policy: ChainBreakPolicy,
) -> crate::Result<WalEngine<MemStore>> {
    reopen_at(store, policy, 0)
}

pub(crate) fn reopen_at<S: BlockStore>(
    store: S,
    policy: ChainBreakPolicy,
    compacted_index: u64,
) -> crate::Result<WalEngine<S>> {
    WalEngine::open(
        store,
        EngineOptions {
            chain_break: policy,
            compacted_index,
        },
    )
}

// ---------------------------------------------------------------------------------------------
// CRC32C & format
// ---------------------------------------------------------------------------------------------

#[test]
fn crc32c_rfc3720_vectors() {
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
    assert_eq!(crc32c(&[0xFFu8; 32]), 0x62A8_AB43);
    let inc: Vec<u8> = (0..32u8).collect();
    assert_eq!(crc32c(&inc), 0x46DD_794E);
    let dec: Vec<u8> = (0..32u8).rev().collect();
    assert_eq!(crc32c(&dec), 0x113F_DB5C);
    assert_eq!(crc32c(b""), 0);
}

#[test]
fn crc32c_append_is_concatenation_at_every_split() {
    let data: Vec<u8> = (0..1000u32).map(|i| (i * 13 + 7) as u8).collect();
    let whole = crc32c(&data);
    for cut in [0, 1, 7, 8, 9, 63, 64, 500, 999, 1000] {
        assert_eq!(
            crc32c_append(crc32c(&data[..cut]), &data[cut..]),
            whole,
            "cut {cut}"
        );
    }
}

/// The hardware `crc32c` crate path is bit-identical to the slicing-by-8 reference on fixed
/// vectors: every length 0..=1100, every start offset 0..16 (unaligned loads), and chained
/// continuations from non-trivial seeds.
#[test]
fn crc32c_hardware_matches_software_on_fixed_vectors() {
    let data: Vec<u8> = (0..1200u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    for seed in [0u32, 1, 0xE306_9283, u32::MAX] {
        for off in 0..16 {
            for len in 0..=1100 {
                let s = &data[off..off + len];
                assert_eq!(
                    crc32c_append(seed, s),
                    crc32c_append_soft(seed, s),
                    "seed {seed:#x} off {off} len {len}"
                );
            }
        }
    }
    assert_eq!(crc32c_append_soft(0, b"123456789"), 0xE306_9283);
}

/// Compare the runtime-selected CRC32C backend to the portable reference.
/// Timing is diagnostic because hardware acceleration depends on the host.
#[test]
#[ignore = "throughput probe: run with --release --ignored --nocapture"]
#[allow(clippy::print_stderr)] // Emit measurements only for this opt-in benchmark.
fn crc32c_throughput_probe() {
    let data: Vec<u8> = (0..64u32 << 20).map(|i| (i ^ (i >> 7)) as u8).collect();
    let time = |f: &dyn Fn(u32, &[u8]) -> u32| {
        let t = std::time::Instant::now();
        let mut c = 0;
        for _ in 0..4 {
            c = f(c, &data);
        }
        (c, t.elapsed())
    };
    let (soft, ts) = time(&crc32c_append_soft);
    let (hw, th) = time(&crc32c_append);
    assert_eq!(soft, hw);
    let gib = |d: std::time::Duration| 0.25 / d.as_secs_f64();
    eprintln!(
        "CRC32C software {:.2} GiB/s, runtime-selected {:.2} GiB/s, speedup {:.2}x",
        gib(ts),
        gib(th),
        ts.as_secs_f64() / th.as_secs_f64()
    );
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ignored = write!(s, "{b:02x}");
        s
    })
}

#[test]
fn golden_bytes_v2() {
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, b"hello"));
    assert!(b.push(WalRecordKind::HardState, &[1, 2, 3]));
    let mut out = vec![0xEEu8; 8192];
    let n = encode_frame(&mut out, 7, 42, 1000, b.records(), b.as_bytes()).unwrap();
    assert_eq!(n, BLOCK);
    let expected_head = "524b57460200300007000000000000002a00000000000000e80300000000000010000000020000000010000058e131050500000168656c6c6f03000002010203";
    let head = hex(&out[..FRAME_HEADER_LEN + 16]);
    assert_eq!(head, expected_head);
    assert!(
        out[FRAME_HEADER_LEN + 16..BLOCK].iter().all(|&x| x == 0),
        "padding zeroed"
    );
    assert!(
        out[BLOCK..].iter().all(|&x| x == 0xEE),
        "nothing written past the frame"
    );

    let mut block = vec![0xEEu8; BLOCK];
    let h = SegmentHeader {
        epoch: 7,
        slot: 3,
        base_seq: 40,
        base_index: 990,
        segment_len: 65536,
    };
    encode_segment_header(&mut block, &h);
    // Byte 5 is FORMAT_MINOR: 1 (MINOR_ZEROED) since slots start zeroed; readers ignore it.
    let seg = hex(&block[..52]);
    assert_eq!(
        seg,
        "524b575302013400070000000000000003000000000000002800000000000000de030000000000000000010000000000c29a47eb"
    );
    assert!(block[52..].iter().all(|&x| x == 0));
    assert_eq!(classify_segment_header(&block), HeaderState::Valid(h));
}

fn one_frame(epoch: u64, seq: u64, idx: u64, recs: &[&[u8]]) -> Vec<u8> {
    let mut b = BatchBuf::new();
    for r in recs {
        assert!(b.push(WalRecordKind::Entry, r));
    }
    let mut out = vec![0u8; frame_len_for(b.as_bytes().len()).unwrap()];
    encode_frame(&mut out, epoch, seq, idx, b.records(), b.as_bytes()).unwrap();
    out
}

#[test]
fn frame_round_trip_with_typed_records() {
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, b"a"));
    assert!(b.push(WalRecordKind::HardState, b""));
    assert!(b.push(WalRecordKind::Checkpoint, &[9u8; 5000]));
    let mut out = vec![0u8; 3 * BLOCK];
    let n = encode_frame(&mut out, 3, 5, 77, b.records(), b.as_bytes()).unwrap();
    assert_eq!(n, 2 * BLOCK);
    assert_eq!(peek_frame_len(&out), Some(n));
    let exp = Expect {
        epoch: 3,
        seq: 5,
        index: 77,
    };
    let (h, payload) = decode_frame(&out, exp).unwrap();
    assert_eq!((h.record_count, h.frame_len as usize), (3, n));
    let recs: Vec<_> = Records::new(payload, h.first_index).collect();
    assert_eq!(recs.len(), 3);
    assert_eq!(
        (recs[0].index, recs[0].kind, recs[0].data),
        (77, WalRecordKind::Entry, &b"a"[..])
    );
    assert_eq!(
        (recs[1].index, recs[1].kind),
        (78, WalRecordKind::HardState)
    );
    assert_eq!(
        (recs[2].index, recs[2].kind, recs[2].data.len()),
        (79, WalRecordKind::Checkpoint, 5000)
    );
}

#[test]
fn decode_rejects_every_class_of_bad_frame() {
    let exp = Expect {
        epoch: 2,
        seq: 10,
        index: 100,
    };
    let good = one_frame(2, 10, 100, &[b"xyz"]);
    assert!(decode_frame(&good, exp).is_ok());
    assert_eq!(decode_frame(&[0u8; BLOCK], exp), Err(FrameError::CleanEnd));
    let mut garbage = good.clone();
    garbage[0] ^= 0xFF;
    assert_eq!(decode_frame(&garbage, exp), Err(FrameError::BadMagic));
    let mut ver = good.clone();
    ver[4] = 9;
    assert_eq!(decode_frame(&ver, exp), Err(FrameError::BadVersion(9)));
    let mut flip = good.clone();
    flip[FRAME_HEADER_LEN + 5] ^= 1;
    assert_eq!(decode_frame(&flip, exp), Err(FrameError::BadCrc));
    let mut hflip = good.clone();
    hflip[20] ^= 0x40;
    assert_eq!(decode_frame(&hflip, exp), Err(FrameError::BadCrc));
    assert_eq!(
        decode_frame(&good, Expect { epoch: 3, ..exp }),
        Err(FrameError::StaleEpoch)
    );
    assert_eq!(
        decode_frame(&good, Expect { seq: 11, ..exp }),
        Err(FrameError::SeqMismatch)
    );
    assert_eq!(
        decode_frame(&good, Expect { index: 99, ..exp }),
        Err(FrameError::IndexMismatch)
    );
    assert_eq!(decode_frame(&good[..100], exp), Err(FrameError::Truncated));
    // Over-cap frame_len is a structural error even with a matching payload_len.
    let mut big = good;
    big[32..36].copy_from_slice(&((MAX_FRAME_BYTES) as u32).to_le_bytes());
    big[40..44].copy_from_slice(&((MAX_FRAME_BYTES + BLOCK) as u32).to_le_bytes());
    assert_eq!(decode_frame(&big, exp), Err(FrameError::BadLength));
}

#[test]
fn crc_valid_unknown_kind_or_bad_framing_is_bad_records() {
    let exp = Expect {
        epoch: 1,
        seq: 1,
        index: 1,
    };
    // Unknown kind 9 with a valid CRC.
    let payload = [&((9u32 << 24) | 2).to_le_bytes()[..], b"hi"].concat();
    let mut out = vec![0u8; BLOCK];
    encode_frame(&mut out, 1, 1, 1, 1, &payload).unwrap();
    assert_eq!(
        decode_frame(&out, exp),
        Err(FrameError::UnknownRecordKind(9))
    );
    // Record count disagrees with the payload.
    let ok = [&((1u32 << 24) | 2).to_le_bytes()[..], b"hi"].concat();
    encode_frame(&mut out, 1, 1, 1, 2, &ok).unwrap();
    assert_eq!(decode_frame(&out, exp), Err(FrameError::BadRecords));
    // Length past the payload.
    let long = [&((1u32 << 24) | 200).to_le_bytes()[..], b"hi"].concat();
    encode_frame(&mut out, 1, 1, 1, 1, &long).unwrap();
    assert_eq!(decode_frame(&out, exp), Err(FrameError::BadRecords));
}

#[test]
fn zero_base_or_corrupt_headers_are_corrupt_not_unused() {
    let mut block = vec![0u8; BLOCK];
    assert_eq!(classify_segment_header(&block), HeaderState::Unused);
    let h = SegmentHeader {
        epoch: 1,
        slot: 0,
        base_seq: 1,
        base_index: 0,
        segment_len: 8192,
    };
    encode_segment_header(&mut block, &h);
    assert_eq!(classify_segment_header(&block), HeaderState::Corrupt);
    encode_segment_header(&mut block, &SegmentHeader { base_index: 1, ..h });
    block[3000] = 1;
    assert!(matches!(
        classify_segment_header(&block),
        HeaderState::Valid(_)
    ));
    block[9] ^= 1;
    assert_eq!(classify_segment_header(&block), HeaderState::Corrupt);
}

// ---------------------------------------------------------------------------------------------
// Format version contract (N <-> N+1 upgrade / rollback; `frame` module docs)
// ---------------------------------------------------------------------------------------------

/// [`reopen`] borrowing the store, so a refused open can be checked for untouched bytes.
fn reopen_ref(
    store: &mut MemStore,
    policy: ChainBreakPolicy,
) -> crate::Result<WalEngine<&mut MemStore>> {
    reopen_at(store, policy, 0)
}

/// A WAL with `n` committed records over a 4-slot ring (slot 0 activated).
fn written_ring(n: u64) -> MemStore {
    let mut eng = reopen(mem(4 * BLOCK as u64, 4), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, n, 100);
    eng.into_store()
}

/// Rewrites byte `at` of `slot`'s segment header and re-seals its CRC, so the header is a
/// well-formed header of another (major or minor) revision rather than bit rot.
pub(crate) fn reseal_header_byte(store: &mut MemStore, slot: u32, at: usize, value: u8) {
    let img = store.image_mut(slot).unwrap();
    img[at] = value;
    let crc = crc32c(&img[..48]);
    img[48..52].copy_from_slice(&crc.to_le_bytes());
}

#[test]
fn format_contract_version_is_recorded_in_every_segment_header() {
    let mut eng = reopen(mem(2 * BLOCK as u64, 4), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 3, 100);
    let store = eng.into_store();
    let used: Vec<_> = store.images().iter().filter(|i| i[..4] != [0; 4]).collect();
    assert_eq!(
        used.len(),
        3,
        "one frame per segment: three activated segments"
    );
    for (slot, img) in used.into_iter().enumerate() {
        assert_eq!(&img[..4], b"RKWS", "slot {slot}");
        assert_eq!(img[4], crate::FORMAT_VERSION, "slot {slot}");
        assert_eq!(img[5], crate::FORMAT_MINOR, "slot {slot}");
        assert_eq!(
            img[BLOCK + 4],
            crate::FORMAT_VERSION,
            "frame of slot {slot}"
        );
    }
    assert_eq!((crate::FORMAT_VERSION, crate::FORMAT_MINOR), (2, 1));
}

#[test]
fn format_contract_other_major_refuses_under_every_policy_and_touches_nothing() {
    for (found, newer) in [(4u8, true), (u8::MAX, true), (1, false), (0, false)] {
        for policy in [ChainBreakPolicy::Refuse, ChainBreakPolicy::TruncateToPrefix] {
            let mut store = written_ring(5);
            reseal_header_byte(&mut store, 0, 4, found);
            assert_eq!(
                classify_segment_header(&store.images()[0][..BLOCK]),
                HeaderState::Unsupported(found)
            );
            let before = store.images().to_vec();
            let writes = store.writes();
            let e = reopen_ref(&mut store, policy).expect_err("must refuse");
            assert_eq!(
                e.kind(),
                WalErrorKind::UnsupportedFormat,
                "v{found} {policy:?}"
            );
            assert_eq!(e.found_format_version(), Some(found));
            let msg = e.to_string();
            assert!(msg.contains("nothing modified"), "{msg}");
            assert!(msg.contains(&format!("format v{found}")), "{msg}");
            assert_eq!(msg.contains("newer RustKube"), newer, "{msg}");
            assert_eq!(store.writes(), writes, "no write under {policy:?}");
            assert_eq!(
                store.images(),
                &before[..],
                "bytes untouched under {policy:?}"
            );
        }
    }
}

#[test]
fn format_contract_garbled_header_keeping_the_magic_stays_corrupt() {
    // A torn / garbled block 0 can keep the magic and scramble the version byte (the DST
    // crash model does exactly that): without a valid envelope CRC it is still `Corrupt`, so
    // crash recovery (`TruncateToPrefix` scrubbing) is unchanged.
    let mut store = written_ring(5);
    let img = store.image_mut(0).unwrap();
    img[4] = 34;
    assert_eq!(classify_segment_header(&img[..BLOCK]), HeaderState::Corrupt);
    img[6..8].copy_from_slice(&600u16.to_le_bytes());
    let crc = crc32c(&img[..596]);
    img[596..600].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(
        classify_segment_header(&img[..BLOCK]),
        HeaderState::Corrupt,
        "an envelope longer than one sector is not trusted"
    );
    // A future header with its own (longer) envelope is recognised.
    img[6..8].copy_from_slice(&64u16.to_le_bytes());
    let crc = crc32c(&img[..60]);
    img[60..64].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(
        classify_segment_header(&img[..BLOCK]),
        HeaderState::Unsupported(34)
    );
}

#[test]
fn format_contract_unsupported_middle_segment_is_never_scrubbed() {
    // Three segments; the middle one comes from a newer binary. Under
    // `TruncateToPrefix` a merely corrupt header would be scrubbed; a newer-format one must
    // refuse instead (a rollback never destroys the newer binary's acknowledged records).
    let mut eng = reopen(mem(2 * BLOCK as u64, 4), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 3, 100);
    let mut store = eng.into_store();
    let pristine = store.clone();
    reseal_header_byte(&mut store, 1, 4, crate::FORMAT_VERSION_LARGE + 1);
    let before = store.images().to_vec();
    let e = reopen_ref(&mut store, ChainBreakPolicy::TruncateToPrefix).expect_err("must refuse");
    assert_eq!(e.kind(), WalErrorKind::UnsupportedFormat);
    assert_eq!(store.images(), &before[..]);
    // Whereas genuine rot in that header is still scrubbed under the HA policy.
    let mut rotted = pristine;
    rotted.image_mut(1).unwrap()[9] ^= 1;
    assert_eq!(
        classify_segment_header(&rotted.images()[1][..BLOCK]),
        HeaderState::Corrupt
    );
    let eng = reopen_ref(&mut rotted, ChainBreakPolicy::TruncateToPrefix).unwrap();
    assert_eq!(
        eng.recovery().records,
        1,
        "valid prefix kept, rest scrubbed"
    );
}

#[test]
fn format_contract_any_minor_revision_is_accepted_both_ways() {
    for minor in [0u8, 1, 7, u8::MAX] {
        let mut store = written_ring(5);
        reseal_header_byte(&mut store, 0, 5, minor);
        let mut eng = reopen(store, ChainBreakPolicy::Refuse).unwrap();
        assert_eq!(eng.recovery().records, 5, "minor {minor}");
        assert_eq!(collect(&mut eng, 1).len(), 5);
        // New writes still go out under this build's own minor.
        commit_n(&mut eng, 6, 2, 10);
        let store = eng.into_store();
        let mut eng = reopen(store, ChainBreakPolicy::Refuse).unwrap();
        assert_eq!(collect(&mut eng, 1).len(), 7);
    }
}

#[test]
fn format_contract_crc_valid_unknown_record_kind_refuses_instead_of_truncating() {
    for policy in [ChainBreakPolicy::Refuse, ChainBreakPolicy::TruncateToPrefix] {
        let mut store = written_ring(3);
        // Replace frame 2 (block 2 of slot 0) by a CRC-valid frame with record kind 9.
        let payload = [&((9u32 << 24) | 2).to_le_bytes()[..], b"hi"].concat();
        let mut frame = vec![0u8; BLOCK];
        encode_frame(&mut frame, 1, 2, 2, 1, &payload).unwrap();
        store.image_mut(0).unwrap()[2 * BLOCK..3 * BLOCK].copy_from_slice(&frame);
        let before = store.images().to_vec();
        let e = reopen_ref(&mut store, policy).expect_err("must refuse");
        assert_eq!(e.kind(), WalErrorKind::UnsupportedFormat, "{policy:?}");
        assert_eq!(e.found_format_version(), None);
        assert_eq!(store.images(), &before[..]);
    }
}

#[test]
fn format_contract_orphan_after_gap_with_unknown_record_kind_refuses_without_writes() {
    // 3 segments (one frame per segment): slot 0 = epoch 1, slot 1 = epoch 2, slot 2 = epoch 3.
    // Corrupt slot 1's header so slot 2 becomes an orphan segment after a chain gap, and place
    // a CRC-valid frame matching slot 2's own epoch/base with an unknown record kind (9) at
    // block 1 of slot 2. Under both policies open must refuse with UnsupportedFormat and write
    // zero bytes (never scrub slot 1 or slot 2).
    let mut eng = reopen(mem(2 * BLOCK as u64, 4), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 3, 100);
    let pristine = eng.into_store();

    for policy in [ChainBreakPolicy::Refuse, ChainBreakPolicy::TruncateToPrefix] {
        let mut store = pristine.clone();
        // Corrupt slot 1's header (bit rot -> chain break before slot 2).
        store.image_mut(1).unwrap()[9] ^= 1;
        // Replace slot 2's first frame (epoch=3, seq=3, first_index=3) with unknown kind 9.
        let payload = [&((9u32 << 24) | 2).to_le_bytes()[..], b"hi"].concat();
        let mut frame = vec![0u8; BLOCK];
        encode_frame(&mut frame, 3, 3, 3, 1, &payload).unwrap();
        store.image_mut(2).unwrap()[BLOCK..2 * BLOCK].copy_from_slice(&frame);

        let before = store.images().to_vec();
        let before_writes = store.writes();
        let e = reopen_ref(&mut store, policy).expect_err("must refuse");
        assert_eq!(e.kind(), WalErrorKind::UnsupportedFormat, "{policy:?}");
        assert_eq!(e.found_format_version(), None);
        assert_eq!(
            store.writes(),
            before_writes,
            "zero writes under {policy:?}"
        );
        assert_eq!(
            store.images(),
            &before[..],
            "bytes untouched under {policy:?}"
        );
    }

    // Positive control: with normal known records in the orphan segment, TruncateToPrefix
    // still scrubs the damaged slot and orphan cleanly.
    let mut rotted = pristine;
    rotted.image_mut(1).unwrap()[9] ^= 1;
    let eng = reopen_ref(&mut rotted, ChainBreakPolicy::TruncateToPrefix).unwrap();
    assert_eq!(eng.recovery().records, 1);
}

#[test]
fn split_respects_cap_and_record_boundaries() {
    let mut b = BatchBuf::new();
    for i in 0..10u64 {
        assert!(b.push(WalRecordKind::Entry, &rec(i, 1000)));
    }
    let (bytes, n) = split_frame_payload(b.as_bytes(), 3000).unwrap();
    assert_eq!((bytes, n), (2 * 1004, 2));
    // A lone record larger than the cap is still taken (callers bound it separately).
    let (bytes, n) = split_frame_payload(b.as_bytes(), 10).unwrap();
    assert_eq!((bytes, n), (1004, 1));
    assert_eq!(split_frame_payload(&[], 10), None);
    assert_eq!(split_frame_payload(&[1, 0, 0], 10), None);
}

#[test]
fn batch_and_aligned_buffers_shrink_when_idle() {
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, &vec![1u8; 200 << 10]));
    assert!(b.capacity() > SCRATCH_KEEP);
    b.reset();
    assert_eq!(b.capacity(), 0);
    assert!(b.push(WalRecordKind::Entry, &[1u8; 100]));
    b.reset();
    assert!(b.capacity() > 0, "small capacity is retained");

    let mut a = AlignedBuf::zeroed(BLOCK);
    a.ensure(300 << 10).unwrap();
    assert_eq!(
        a.len(),
        320 << 10,
        "above 64 KiB rounds to 64 KiB multiples"
    );
    assert_eq!(a.as_slice().as_ptr() as usize % BLOCK, 0);
    a.ensure(2_100_000).unwrap();
    assert_eq!(
        a.len(),
        33 * SCRATCH_KEEP,
        "2.1 MiB frame does not double to 4 MiB"
    );
    assert_eq!(a.as_slice().as_ptr() as usize % BLOCK, 0);
    a.shrink_idle();
    assert_eq!(a.len(), SCRATCH_KEEP);
    assert_eq!(a.as_slice().as_ptr() as usize % BLOCK, 0);
    assert!(a.ensure(MAX_FRAME_BYTES + 1).is_err());
}

#[test]
fn record_limits_follow_segment_geometry() {
    assert_eq!(max_single_record_len(8192), 4096 - 52);
    assert_eq!(max_single_record_len(64 << 20), (4 << 20) - 52);
    // Group commit still packs into 1 MiB frames (pre-v3 readers' cap); only one oversized
    // record gets a longer frame.
    assert_eq!(frame_payload_cap(64 << 20), (1 << 20) - 48);
    assert_eq!(max_frame_len(64 << 20), 4 << 20);
    assert_eq!(max_single_record_len((2 << 20) + 4096), (2 << 20) - 52);
    assert_eq!(frame_payload_cap((2 << 20) + 4096), (1 << 20) - 48);
    assert!(geo(4096, 2).validate().is_err());
    assert!(geo(8192, 1).validate().is_err());
    assert!(geo(8193, 2).validate().is_err());
    assert!(geo((1 << 30) + 4096, 2).validate().is_err());
    assert!(geo(8192, 2).validate().is_ok());
}

// ---------------------------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------------------------

#[test]
fn empty_open_commit_reopen_replay() {
    let mut eng = reopen(mem(32 << 10, 4), ChainBreakPolicy::Refuse).unwrap();
    assert_eq!(
        (eng.durable_index(), eng.next_index(), eng.first_index()),
        (0, 1, 1)
    );
    commit_n(&mut eng, 1, 20, 300);
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::HardState, b"term=3"));
    assert!(b.push(WalRecordKind::Checkpoint, b"snap@10"));
    let info = eng.commit(&b).unwrap();
    assert_eq!(
        (info.first_index, info.last_index, info.frames),
        (21, 22, 1)
    );
    let store = eng.into_store();
    let mut eng = reopen(store, ChainBreakPolicy::Refuse).unwrap();
    let rep = *eng.recovery();
    assert_eq!((rep.next_index, rep.records, rep.first_index), (23, 22, 1));
    assert!(!rep.chain_break());
    let all = collect(&mut eng, 1);
    assert_eq!(all.len(), 22);
    for (i, r) in all.iter().take(20).enumerate() {
        assert_eq!(
            (r.0, r.1, &r.2),
            (i as u64 + 1, WalRecordKind::Entry, &rec(i as u64 + 1, 300))
        );
    }
    assert_eq!(
        (all[20].1, all[21].1),
        (WalRecordKind::HardState, WalRecordKind::Checkpoint)
    );
    // Range replay and early stop.
    let mut seen = Vec::new();
    let st = eng
        .replay(5, 9, |r| {
            seen.push(r.index);
            ControlFlow::Continue(())
        })
        .unwrap();
    assert_eq!(
        (seen, st.records, st.last_index),
        (vec![5, 6, 7, 8, 9], 5, 9)
    );
    let st = eng.replay(3, u64::MAX, |_| ControlFlow::Break(())).unwrap();
    assert_eq!(st.records, 1);
}

#[test]
fn reopen_seals_the_recovered_segment_and_bumps_the_epoch() {
    let mut eng = reopen(mem(32 << 10, 4), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 3, 100);
    let before: Vec<_> = eng.segments().collect();
    assert_eq!(before.len(), 1);
    let mut eng = reopen(eng.into_store(), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 4, 1, 100);
    let after: Vec<_> = eng.segments().collect();
    assert_eq!(
        after.len(),
        2,
        "first commit after reopen activates a fresh slot"
    );
    assert_eq!(after[0], before[0]);
    assert!(after[1].epoch > after[0].epoch);
    assert_eq!((after[1].base_index, after[1].base_seq), (4, 4));
    let mut eng = reopen(eng.into_store(), ChainBreakPolicy::Refuse).unwrap();
    assert_eq!(collect(&mut eng, 1).len(), 4);
}

#[test]
fn torn_tail_truncates_at_the_first_bad_frame_and_appends_continue() {
    let mut eng = reopen(mem(64 << 10, 3), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 6, 500);
    let seg = eng.segments().last().unwrap();
    let mut store = eng.into_store();
    // The last frame (#6) was cut mid-write: its second 512-byte sector never landed, which
    // in a zero-initialised segment reads as zeros (etcd's torn-entry rule).
    let off = BLOCK * 6 + 512;
    store.image_mut(seg.slot).unwrap()[off..off + 512].fill(0);
    let mut eng = reopen(store, ChainBreakPolicy::Refuse).unwrap();
    let rep = *eng.recovery();
    assert_eq!(rep.next_index, 6, "log ends before the torn final frame");
    assert_eq!(rep.tail_stop, Some(StopReason::Frame(FrameError::BadCrc)));
    assert_eq!(rep.interior_damage, None, "a torn tail is not damage");
    commit_n(&mut eng, 6, 3, 500);
    let mut eng = reopen(eng.into_store(), ChainBreakPolicy::Refuse).unwrap();
    let all = collect(&mut eng, 1);
    assert_eq!(
        all.iter().map(|r| r.0).collect::<Vec<_>>(),
        (1..=8).collect::<Vec<_>>()
    );
    assert!(all.iter().all(|r| r.2 == rec(r.0, 500)));
}

/// RC16FA-01: three separately acknowledged records in the newest segment, the middle frame's
/// payload damaged on media. A truncation would hide acknowledged record 3 and let the next
/// writer reuse index 2, so every single-voter open path refuses with `Corrupt`, names the
/// segment slot and frame offset, and writes nothing.
#[test]
fn interior_damage_before_valid_frames_refuses_and_writes_nothing() {
    let mut eng = reopen(mem(64 << 10, 3), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 3, 500);
    let seg = eng.segments().last().unwrap();
    let mut store = eng.into_store();
    store.image_mut(seg.slot).unwrap()[2 * BLOCK + FRAME_HEADER_LEN + 10] ^= 0x10;
    let snapshot = store.images().to_vec();
    let writes = store.writes();
    let check = |e: crate::WalError, what: &str| {
        assert_eq!(e.kind(), WalErrorKind::Corrupt, "{what}: {e}");
        assert_eq!(
            e.damaged_frame_location(),
            Some((seg.slot, 2 * BLOCK as u64)),
            "{what}: names the damaged frame"
        );
        let shown = e.to_string();
        assert!(
            shown.contains(&format!("seg-{:04}.wal", seg.slot)) && shown.contains("offset 8192"),
            "{what}: {shown}"
        );
    };
    check(
        reopen_at(&mut store, ChainBreakPolicy::Refuse, 0).unwrap_err(),
        "open",
    );
    check(
        WalEngine::open_checked(&mut store, EngineOptions::default(), |_| {
            ControlFlow::Continue(())
        })
        .unwrap_err(),
        "open_checked",
    );
    check(
        WalEngine::open_read_only(&mut store, ChainBreakPolicy::Refuse).unwrap_err(),
        "open_read_only",
    );
    // A floor below the proven index does not excuse it. Frame 3 proves every hidden record
    // is `<= 3`, so under floor 3 the damage is covered by the checkpoint like the legacy
    // floor exception (`tests_tail::legacy_damage_*`): the open then stops at the floor
    // check, still writing nothing.
    check(
        reopen_at(&mut store, ChainBreakPolicy::Refuse, 2).unwrap_err(),
        "open with a floor",
    );
    let e = reopen_at(&mut store, ChainBreakPolicy::Refuse, 3).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::IndexRegression, "{e}");
    assert_eq!(store.images(), &snapshot[..], "nothing modified");
    assert_eq!(store.writes(), writes, "nothing written");

    // HA voters keep the valid prefix (their vote watermark covers post-ack loss) and the
    // finding is reported.
    let eng = reopen(store.clone(), ChainBreakPolicy::TruncateToPrefix).unwrap();
    let d = eng.recovery().interior_damage.unwrap();
    assert_eq!(
        (d.slot, d.offset, d.last_hidden_index),
        (seg.slot, 2 * BLOCK as u64, 3)
    );
    assert_eq!(eng.durable_index(), 1);
}

/// Interior damage is judged by the **highest** index the probe proves, not by the first
/// successor (coordinator r6 ruling): frame 2 damaged, frames 3, 4 and 5 intact. Every
/// CRC-valid current-epoch frame after the stop counts ([`WalEngine`]'s successor probe
/// runs to the end of the segment and keeps the maximum), so the hidden index is 5: a floor
/// of 4 that covers frame 3 does not excuse it. Under floor 5 every hidden record is in the
/// durable checkpoint, so the damage check passes and the open stops at the floor check
/// instead (`IndexRegression`, nothing written): no acknowledged record can be dropped.
#[test]
fn interior_damage_is_judged_by_the_highest_proven_index() {
    let mut eng = reopen(mem(64 << 10, 3), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 5, 500);
    let slot = eng.segments().last().unwrap().slot;
    let mut store = eng.into_store();
    store.image_mut(slot).unwrap()[2 * BLOCK + FRAME_HEADER_LEN + 10] ^= 0x10;
    assert_refused_interior(&mut store, slot, 2 * BLOCK, 5);
    let snapshot = store.images().to_vec();
    for floor in [3, 4] {
        let e = reopen_at(&mut store, ChainBreakPolicy::Refuse, floor).unwrap_err();
        assert_eq!(e.kind(), WalErrorKind::Corrupt, "floor {floor}: {e}");
        assert_eq!(
            e.damaged_frame_location(),
            Some((slot, 2 * BLOCK as u64)),
            "floor {floor}"
        );
    }
    let e = reopen_at(&mut store, ChainBreakPolicy::Refuse, 5).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::IndexRegression, "{e}");
    assert_eq!(store.images(), &snapshot[..], "nothing modified");
}

/// Known limit (`InteriorDamage` docs, audit RC16FA-01-R5 ruling): the last acknowledged
/// frame damaged with every sector written (a bit flip, not a cut) is indistinguishable
/// from an interrupted append of it, so it is truncated. Pinned so a durable commit mark
/// flips it deliberately.
#[test]
fn damaged_last_frame_with_every_sector_written_is_a_known_limit() {
    let mut eng = reopen(mem(64 << 10, 3), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 6, 500);
    let slot = eng.segments().last().unwrap().slot;
    let mut store = eng.into_store();
    store.image_mut(slot).unwrap()[BLOCK * 6 + FRAME_HEADER_LEN + 10] ^= 0x10;
    let eng = reopen(store, ChainBreakPolicy::Refuse).unwrap();
    assert_eq!(eng.durable_index(), 5);
    assert_eq!(eng.recovery().interior_damage, None);
}

/// A zeroed (lost or discarded) block of an acknowledged frame reads as a clean end, whose
/// in-flight extent is unknown: a later write beyond one frame cap (1 MiB in a v2 segment)
/// still proves damage and is refused.
#[test]
fn zeroed_frame_with_writes_beyond_one_frame_cap_refuses() {
    let seg = 2 << 20;
    let mut eng = reopen(mem(seg, 3), ChainBreakPolicy::Refuse).unwrap();
    let frames = 2 + (LEGACY_MAX_FRAME_BYTES / BLOCK) as u64 + 8;
    commit_n(&mut eng, 1, frames, 500);
    let slot = eng.segments().last().unwrap().slot;
    let mut store = eng.into_store();
    store.image_mut(slot).unwrap()[2 * BLOCK..3 * BLOCK].fill(0);
    assert_refused_interior(&mut store, slot, 2 * BLOCK, frames);
    // A legacy (minor 0) segment skips one frame cap after a stop without a credible header
    // too (audit RC16FA-01-R3-3), and the CRC-valid frames past it still prove the damage.
    reseal_header_byte(&mut store, slot, 5, 0);
    assert_refused_interior(&mut store, slot, 2 * BLOCK, frames);
}

/// Known limit (`InteriorDamage` docs): within one frame cap after a clean end, written bytes
/// may be the payload of the cut write itself, which can carry anything, including byte-exact
/// frames of another WAL (audit RC16FA-01-R2-1), so later frames there cannot prove damage
/// and the zeroed frame and its successors are truncated. Pinned so a durable commit mark
/// flips it deliberately.
#[test]
fn zeroed_frame_with_successors_inside_one_frame_cap_is_a_known_limit() {
    let mut eng = reopen(mem(64 << 10, 3), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 4, 500);
    let slot = eng.segments().last().unwrap().slot;
    let mut store = eng.into_store();
    store.image_mut(slot).unwrap()[2 * BLOCK..3 * BLOCK].fill(0);
    let eng = reopen(store, ChainBreakPolicy::Refuse).unwrap();
    assert_eq!(eng.durable_index(), 1);
    assert_eq!(eng.recovery().interior_damage, None);
}

/// Asserts that every single-voter open path refuses `store` as interior damage at frame
/// offset `at` of `slot`, without writing a byte.
pub(crate) fn assert_refused_interior(store: &mut MemStore, slot: u32, at: usize, hidden: u64) {
    let snapshot = store.images().to_vec();
    let writes = store.writes();
    for (what, e) in [
        (
            "open",
            reopen_at(&mut *store, ChainBreakPolicy::Refuse, 0).err(),
        ),
        (
            "open_checked",
            WalEngine::open_checked(&mut *store, EngineOptions::default(), |_| {
                ControlFlow::Continue(())
            })
            .err(),
        ),
        (
            "open_read_only",
            WalEngine::open_read_only(&mut *store, ChainBreakPolicy::Refuse).err(),
        ),
    ] {
        let e = e.unwrap_or_else(|| panic!("{what}: accepted a damaged run hiding acked records"));
        assert_eq!(e.kind(), WalErrorKind::Corrupt, "{what}: {e}");
        assert_eq!(
            e.damaged_frame_location(),
            Some((slot, at as u64)),
            "{what}"
        );
    }
    assert_eq!(store.images(), &snapshot[..], "nothing modified");
    assert_eq!(store.writes(), writes, "nothing written");
    let eng = reopen(store.clone(), ChainBreakPolicy::TruncateToPrefix).unwrap();
    let d = eng.recovery().interior_damage.unwrap();
    assert_eq!(
        (d.slot, d.offset, d.last_hidden_index),
        (slot, at as u64, hidden)
    );
}

/// Audit2 RC16FA-01-A2-1: three separately acknowledged frames; the CRC fields of frames 2
/// **and** 3 are damaged, every identity field and payload intact. No CRC-valid frame
/// follows the stop, but frame 2 has every sector written and frame 3 was written after it:
/// refused.
#[test]
fn adjacent_damaged_crc_fields_on_the_last_two_frames_refuse() {
    let mut eng = reopen(mem(64 << 10, 3), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 3, 500);
    let slot = eng.segments().last().unwrap().slot;
    let mut store = eng.into_store();
    let img = store.image_mut(slot).unwrap();
    img[2 * BLOCK + 44] ^= 0x01;
    img[3 * BLOCK + 44] ^= 0x01;
    assert_refused_interior(&mut store, slot, 2 * BLOCK, u64::MAX);
}

/// A run of payload-damaged trailing frames (headers intact) hides the last acknowledged
/// record just the same.
#[test]
fn run_of_damaged_trailing_frames_refuses() {
    let mut eng = reopen(mem(64 << 10, 3), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 4, 500);
    let slot = eng.segments().last().unwrap().slot;
    let mut store = eng.into_store();
    let img = store.image_mut(slot).unwrap();
    for f in 2..=4 {
        img[f * BLOCK + FRAME_HEADER_LEN + 10] ^= 0x10;
    }
    assert_refused_interior(&mut store, slot, 2 * BLOCK, u64::MAX);
}

/// Adjacent damage of every kind before an intact acknowledged frame: a garbled header, a
/// zeroed block and a damaged payload in a row, then frame 5 intact.
#[test]
fn zeroed_garbled_and_damaged_run_before_a_valid_frame_refuses() {
    let mut eng = reopen(mem(64 << 10, 3), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 5, 500);
    let slot = eng.segments().last().unwrap().slot;
    let mut store = eng.into_store();
    let img = store.image_mut(slot).unwrap();
    img[2 * BLOCK..2 * BLOCK + FRAME_HEADER_LEN].fill(0xA5);
    img[3 * BLOCK..4 * BLOCK].fill(0);
    img[4 * BLOCK + FRAME_HEADER_LEN + 10] ^= 0x10;
    assert_refused_interior(&mut store, slot, 2 * BLOCK, u64::MAX);
}

/// Known limit (`InteriorDamage` docs; a durable commit mark is needed to close it): when
/// every frame from the damage to the end of the written data is **erased** (zeroed), no
/// trace of the later frames survives and the stop is indistinguishable from a torn append.
/// Pinned here so a future boundary record flips this test deliberately.
#[test]
fn erased_trailing_suffix_is_indistinguishable_from_a_torn_tail() {
    let mut eng = reopen(mem(64 << 10, 3), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 3, 500);
    let slot = eng.segments().last().unwrap().slot;
    let mut store = eng.into_store();
    store.image_mut(slot).unwrap()[2 * BLOCK..4 * BLOCK].fill(0);
    let eng = reopen(store, ChainBreakPolicy::Refuse).unwrap();
    assert_eq!(eng.durable_index(), 1);
    assert_eq!(eng.recovery().interior_damage, None);
}

/// A torn final frame whose payload carries a byte-exact copy of an **earlier** frame of the
/// same segment at a block boundary (an object holding WAL bytes) lies inside the cut write's
/// own extent, so it never counts as a later write and the torn tail truncates.
#[test]
fn earlier_frame_bytes_inside_a_torn_final_frame_are_not_successors() {
    let mut eng = reopen(mem(64 << 10, 3), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 2, 500);
    let slot = eng.segments().last().unwrap().slot;
    let frame1 = eng.store().images()[slot as usize][BLOCK..2 * BLOCK].to_vec();
    // Frame 3 starts at block 3; its record data starts 48 + 4 bytes in, so data offset
    // 4044 lands on block 4.
    let mut data = vec![0x11u8; BLOCK - FRAME_HEADER_LEN - 4];
    data.extend_from_slice(&frame1);
    data.extend_from_slice(&[0x22; 100]);
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, &data));
    assert_eq!(eng.commit(&b).unwrap().first_index, 3);
    let mut store = eng.into_store();
    assert_eq!(
        &store.images()[slot as usize][4 * BLOCK..5 * BLOCK],
        &frame1[..]
    );
    store.image_mut(slot).unwrap()[3 * BLOCK + FRAME_HEADER_LEN + 10] ^= 0x10;
    let eng = reopen(store, ChainBreakPolicy::Refuse).unwrap();
    assert_eq!(eng.durable_index(), 2);
    assert_eq!(eng.recovery().interior_damage, None);
}

/// A ring of `1..=6` (16 KiB slots: slot 0 `1..=3`, slot 1 `4..=6`, 64-byte records)
/// compacted at 3, then record 7 written into recycled slot 0, rebuilt as **rc16** would have
/// left it: the slot's previous life (frames 2 and 3, CRC-valid, epoch 1) still after frame 7
/// and a legacy minor-0 header. Returns the store and slot 0's previous life.
pub(crate) fn legacy_recycled_ring() -> MemStore {
    let mut eng = reopen(mem(16 << 10, 2), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 6, 64);
    let old_life = eng.store().images()[0].clone();
    eng.advance_compacted_index(3).unwrap();
    commit_n(&mut eng, 7, 1, 64);
    assert_eq!(eng.segments().last().unwrap().slot, 0);
    let mut store = eng.into_store();
    let img = store.image_mut(0).unwrap();
    assert!(
        img[2 * BLOCK..].iter().all(|&b| b == 0),
        "cleared before reuse"
    );
    img[2 * BLOCK..].copy_from_slice(&old_life[2 * BLOCK..]);
    reseal_header_byte(&mut store, 0, 5, 0);
    store
}

/// Leftover CRC-valid frames of a recycled legacy slot's previous life carry another epoch:
/// they never count as successors, so a torn tail in such a segment still truncates.
#[test]
fn stale_epoch_frames_after_a_torn_tail_are_not_successors() {
    let mut store = legacy_recycled_ring();
    store.image_mut(0).unwrap()[BLOCK + FRAME_HEADER_LEN + 3] ^= 0x01;
    let mut eng = reopen_at(store, ChainBreakPolicy::Refuse, 3).unwrap();
    assert_eq!(eng.recovery().interior_damage, None);
    assert_eq!(eng.durable_index(), 6);
    let idx: Vec<u64> = collect(&mut eng, 4).iter().map(|r| r.0).collect();
    assert_eq!(idx, vec![4, 5, 6]);
}

#[test]
fn ring_full_is_non_sticky_and_writes_nothing_until_compaction() {
    // 3 slots × 16 KiB: 3 one-block frames per segment.
    let mut eng = reopen(mem(16 << 10, 3), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 9, 100);
    let writes = eng.store().writes();
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, &rec(10, 100)));
    let e = eng.commit(&b).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::RingFull);
    assert_eq!(eng.store().writes(), writes, "nothing written");
    assert_eq!(eng.durable_index(), 9);
    assert!(
        eng.advance_compacted_index(10).is_err(),
        "cannot compact past durable"
    );
    eng.advance_compacted_index(2).unwrap();
    assert_eq!(
        eng.commit(&b).unwrap_err().kind(),
        WalErrorKind::RingFull,
        "slot 0 holds 3"
    );
    eng.advance_compacted_index(3).unwrap();
    let info = eng.commit(&b).unwrap();
    assert_eq!(info.first_index, 10);
    assert_eq!(eng.stats().recycled, 1);
    assert_eq!(eng.first_index(), 4);
    let store = eng.into_store();
    assert_eq!(
        reopen(store.clone(), ChainBreakPolicy::Refuse)
            .unwrap_err()
            .kind(),
        WalErrorKind::MissingPrefix,
        "the caller must hand back its checkpoint: 1..=3 are only gone because they were compacted"
    );
    let mut eng = reopen_at(store, ChainBreakPolicy::Refuse, 3).unwrap();
    assert_eq!(eng.recovery().first_index, 4);
    let all = collect(&mut eng, 4);
    assert_eq!(
        all.iter().map(|r| r.0).collect::<Vec<_>>(),
        (4..=10).collect::<Vec<_>>()
    );
    assert_eq!(
        eng.replay(1, 10, |_| ControlFlow::Continue(()))
            .unwrap_err()
            .kind(),
        WalErrorKind::IndexUnavailable
    );
}

/// A recycled slot is cleared before its new header goes out, so no frame of its previous
/// life survives behind the new epoch's frames.
#[test]
fn recycled_segment_is_cleared_before_reuse() {
    let mut eng = reopen(mem(16 << 10, 2), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 6, 64); // slot 0: 1..=3, slot 1: 4..=6
    eng.advance_compacted_index(3).unwrap();
    commit_n(&mut eng, 7, 1, 64); // recycles slot 0: header + frame 7 at block 1
    let recycled_slot = eng.segments().last().unwrap().slot;
    let img = eng.store().images()[recycled_slot as usize].clone();
    assert_eq!(img[5], crate::frame::MINOR_ZEROED);
    assert!(
        img[2 * BLOCK..].iter().all(|&b| b == 0),
        "previous life cleared"
    );
    let mut eng = reopen_at(eng.into_store(), ChainBreakPolicy::Refuse, 3).unwrap();
    assert_eq!(
        eng.recovery().tail_stop,
        Some(StopReason::Frame(FrameError::CleanEnd))
    );
    let all = collect(&mut eng, 4);
    assert_eq!(
        all.iter().map(|r| r.0).collect::<Vec<_>>(),
        vec![4, 5, 6, 7]
    );
}

/// A legacy (rc16) recycled segment still holds its previous life: the epoch fence stops the
/// scan at the first stale frame, which is no successor.
#[test]
fn recycled_legacy_segment_fences_stale_frames() {
    let store = legacy_recycled_ring();
    let img = &store.images()[0];
    let stale = decode_frame(
        &img[2 * BLOCK..],
        Expect {
            epoch: 1,
            seq: 2,
            index: 2,
        },
    );
    assert!(stale.is_ok(), "stale frame is still CRC-valid on media");
    let mut eng = reopen_at(store, ChainBreakPolicy::Refuse, 3).unwrap();
    let rep = *eng.recovery();
    assert_eq!(
        rep.tail_stop,
        Some(StopReason::Frame(FrameError::StaleEpoch))
    );
    assert_eq!(rep.interior_damage, None);
    let all = collect(&mut eng, 4);
    assert_eq!(
        all.iter().map(|r| r.0).collect::<Vec<_>>(),
        vec![4, 5, 6, 7]
    );
}

#[test]
fn corrupt_header_refuses_without_writing_or_truncates_under_ha_policy() {
    let mut eng = reopen(mem(16 << 10, 4), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 7, 64); // slots 0,1 full, slot 2 has index 7
    let mut store = eng.into_store();
    store.image_mut(2).unwrap()[9] ^= 0x01; // corrupt the newest header
    let snapshot = store.images().to_vec();
    let writes = store.writes();
    // The refused open runs over the very store inspected afterwards (borrowed, not a clone).
    let e = reopen_at(&mut store, ChainBreakPolicy::Refuse, 0).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::Corrupt);
    assert_eq!(store.writes(), writes, "refusal issues no write");
    assert_eq!(
        store.images(),
        &snapshot[..],
        "refusal leaves every byte untouched"
    );
    let mut eng = reopen(store, ChainBreakPolicy::TruncateToPrefix).unwrap();
    assert_eq!(eng.recovery().corrupt_headers, 1);
    assert_eq!(eng.durable_index(), 6);
    assert!(
        eng.store().images()[2].iter().all(|&b| b == 0),
        "corrupt slot scrubbed"
    );
    assert_eq!(eng.slots()[2], SlotState::Unused);
    commit_n(&mut eng, 7, 2, 64);
    let mut eng = reopen(eng.into_store(), ChainBreakPolicy::Refuse).unwrap();
    assert_eq!(collect(&mut eng, 1).len(), 8);
}

#[test]
fn chain_break_between_segments_is_detected() {
    let mut eng = reopen(mem(16 << 10, 3), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 5, 64); // slot 0: 1..=3, slot 1: 4..=5
    let mut store = eng.into_store();
    // Tear a frame in the *older* segment: the newer one no longer continues the chain.
    store.image_mut(0).unwrap()[2 * BLOCK + FRAME_HEADER_LEN] ^= 0x80;
    let e = reopen(store.clone(), ChainBreakPolicy::Refuse).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::Corrupt);
    let mut eng = reopen(store, ChainBreakPolicy::TruncateToPrefix).unwrap();
    assert_eq!(eng.recovery().orphan_segments, 1);
    assert_eq!(eng.durable_index(), 1);
    assert!(
        eng.store().images()[1].iter().all(|&b| b == 0),
        "orphan scrubbed"
    );
    commit_n(&mut eng, 2, 4, 64);
    let mut eng = reopen(eng.into_store(), ChainBreakPolicy::Refuse).unwrap();
    assert_eq!(collect(&mut eng, 1).len(), 5);
}

#[test]
fn large_batches_split_into_bounded_frames_across_segments() {
    let seg = 256 << 10;
    let mut eng = reopen(mem(seg, 4), ChainBreakPolicy::Refuse).unwrap();
    let mut b = BatchBuf::new();
    for i in 1..=40u64 {
        assert!(b.push(WalRecordKind::Entry, &rec(i, 20_000)));
    }
    let info = eng.commit(&b).unwrap();
    assert_eq!((info.first_index, info.last_index), (1, 40));
    assert!(
        info.frames >= 4,
        "800 KB over a 252 KiB frame cap needs several frames"
    );
    assert!(info.activations >= 4);
    for s in eng.segments() {
        assert!(s.end_offset <= seg);
    }
    assert!(eng.scratch_len() > SCRATCH_KEEP);
    eng.release_scratch();
    assert_eq!(eng.scratch_len(), SCRATCH_KEEP);
    let too_big = vec![0u8; max_single_record_len(seg) as usize + 1];
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, &too_big));
    assert_eq!(
        eng.commit(&b).unwrap_err().kind(),
        WalErrorKind::RecordTooLarge
    );
    assert!(!eng.is_poisoned());
    let mut eng = reopen(eng.into_store(), ChainBreakPolicy::Refuse).unwrap();
    let all = collect(&mut eng, 1);
    assert_eq!(all.len(), 40);
    assert!(all.iter().all(|r| r.2 == rec(r.0, 20_000)));
}

/// A store whose writes start failing (with `kind`) after `budget` successful ones — a power
/// cut when borrowed by `&mut` and reopened afterwards.
struct FailingStore {
    inner: MemStore,
    budget: u32,
    kind: WalErrorKind,
}

fn cut_after(inner: MemStore, budget: u32) -> FailingStore {
    FailingStore {
        inner,
        budget,
        kind: WalErrorKind::Io,
    }
}

impl BlockStore for FailingStore {
    fn geometry(&self) -> Geometry {
        self.inner.geometry()
    }
    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> crate::Result<()> {
        self.inner.read_at(slot, offset, buf)
    }
    fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> crate::Result<()> {
        if self.budget == 0 {
            return Err(crate::error::err(self.kind, "injected"));
        }
        self.budget -= 1;
        self.inner.write_durable(slot, offset, data)
    }
}

#[test]
fn io_failure_poisons_the_engine() {
    let store = cut_after(mem(16 << 10, 3), 3);
    let mut eng = WalEngine::open(store, EngineOptions::default()).unwrap();
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, b"x"));
    eng.commit(&b).unwrap(); // header + frame
    eng.commit(&b).unwrap(); // frame
    assert_eq!(eng.commit(&b).unwrap_err().kind(), WalErrorKind::Io);
    assert!(eng.is_poisoned());
    assert_eq!(eng.commit(&b).unwrap_err().kind(), WalErrorKind::Poisoned);
    assert_eq!(eng.durable_index(), 2);
}

// ---------------------------------------------------------------------------------------------
// Threaded group commit
// ---------------------------------------------------------------------------------------------

#[test]
fn concurrent_group_commit_is_gap_free_and_recoverable() {
    let wal = Arc::new(Wal::open(mem(64 << 10, 4), EngineOptions::default()).unwrap());
    let writers = 8u64;
    let per = 40u64;
    std::thread::scope(|s| {
        for w in 0..writers {
            let wal = Arc::clone(&wal);
            std::thread::Builder::new()
                .stack_size(256 << 10)
                .spawn_scoped(s, move || {
                    for i in 0..per {
                        let payload = [w as u8, i as u8, 0xAB];
                        let mut idx = wal.append(WalRecordKind::Entry, &payload);
                        while matches!(&idx, Err(e) if e.kind() == WalErrorKind::RingFull) {
                            let d = wal.durable_index();
                            wal.advance_compacted_index(d).unwrap();
                            idx = wal.append(WalRecordKind::Entry, &payload);
                        }
                        idx.unwrap();
                    }
                })
                .unwrap();
        }
    });
    assert_eq!(wal.durable_index(), writers * per);
    let st = wal.stats();
    assert_eq!(st.records, writers * per);
    assert!(st.batches <= writers * per);
    let wal = Arc::into_inner(wal).unwrap();
    let eng = wal.into_engine();
    let compacted = eng.compacted_index();
    let mut eng = reopen_at(eng.into_store(), ChainBreakPolicy::Refuse, compacted).unwrap();
    let first = eng.first_index();
    let got = collect(&mut eng, first);
    let idx: Vec<u64> = got.iter().map(|r| r.0).collect();
    assert_eq!(idx, (first..=writers * per).collect::<Vec<_>>());
}

#[test]
fn wal_oversize_is_non_sticky_and_ring_full_releases_indexes() {
    let wal = Wal::open(mem(16 << 10, 2), EngineOptions::default()).unwrap();
    let too_big = vec![0u8; wal.max_record_len() as usize + 1];
    assert_eq!(
        wal.append(WalRecordKind::Entry, &too_big)
            .unwrap_err()
            .kind(),
        WalErrorKind::RecordTooLarge
    );
    for i in 1..=6u64 {
        assert_eq!(wal.append(WalRecordKind::Entry, &rec(i, 10)).unwrap(), i);
    }
    let e = wal.append(WalRecordKind::Entry, b"7").unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::RingFull);
    assert_eq!(wal.stats().ring_full, 1);
    wal.advance_compacted_index(3).unwrap();
    assert_eq!(
        wal.append(WalRecordKind::Entry, b"7").unwrap(),
        7,
        "released index reused"
    );
    let (a, b) = wal
        .append_many(&[
            (WalRecordKind::Entry, b"8"),
            (WalRecordKind::HardState, b"hs"),
        ])
        .unwrap();
    assert_eq!((a, b), (8, 9));
}

// ---------------------------------------------------------------------------------------------
// Probe selection & stats
// ---------------------------------------------------------------------------------------------

fn durable(p50: u64, p99: u64) -> ProbeOutcome {
    ProbeOutcome::Durable(LatencyStats {
        count: 64,
        p50,
        p95: p99,
        p99,
        max: p99,
        mean: p50,
    })
}

#[test]
fn probe_selection_rule() {
    let r = [
        (SyncMode::DirectRwfDsync, durable(110, 200)),
        (SyncMode::DirectODsync, durable(105, 190)),
        (SyncMode::DirectFdatasync, durable(100, 180)),
        (SyncMode::BufferedFdatasync, durable(90, 170)),
    ];
    // Band 15 % of 90 → 103: only the fdatasync modes qualify; preference picks Direct.
    assert_eq!(select_mode(&r, 15), Some(SyncMode::DirectFdatasync));
    // Ties inside 25 % go to RWF_DSYNC.
    assert_eq!(select_mode(&r, 25), Some(SyncMode::DirectRwfDsync));
    // A fast p50 with a terrible tail loses the tie-break guard.
    let r2 = [
        (SyncMode::DirectRwfDsync, durable(100, 1000)),
        (SyncMode::DirectFdatasync, durable(100, 200)),
    ];
    assert_eq!(select_mode(&r2, 15), Some(SyncMode::DirectFdatasync));
    // Regression: the lowest-p50 mode fails the global p99 guard and the lowest-p99 mode is
    // outside the p50 band — a durable mode must still be picked.
    let r3 = [
        (SyncMode::DirectRwfDsync, durable(500, 600)),
        (SyncMode::BufferedFdatasync, durable(100, 5000)),
    ];
    assert_eq!(select_mode(&r3, 15), Some(SyncMode::BufferedFdatasync));
    let none = [(SyncMode::DirectRwfDsync, ProbeOutcome::OpenRejected(22))];
    assert_eq!(select_mode(&none, 15), None);
}

#[test]
fn latency_percentiles_nearest_rank() {
    let mut s: Vec<u64> = (1..=100).rev().collect();
    let st = LatencyStats::from_samples(&mut s);
    assert_eq!(
        (st.p50, st.p95, st.p99, st.max, st.count),
        (50, 95, 99, 100, 100)
    );
    assert_eq!(LatencyStats::from_samples(&mut []), LatencyStats::default());
}

// ---------------------------------------------------------------------------------------------
// Review regressions (Astra 6.2 / DeepSeek 1017)
// ---------------------------------------------------------------------------------------------

/// Writes a segment header (and optionally one frame) straight onto a 16 KiB-segment image.
fn write_segment(store: &mut MemStore, slot: u32, epoch: u64, seq: u64, idx: u64, recs: &[&[u8]]) {
    let mut block = vec![0u8; BLOCK];
    let h = SegmentHeader {
        epoch,
        slot,
        base_seq: seq,
        base_index: idx,
        segment_len: 16 << 10,
    };
    encode_segment_header(&mut block, &h);
    let img = store.image_mut(slot).unwrap();
    img[..BLOCK].copy_from_slice(&block);
    if !recs.is_empty() {
        let f = one_frame(epoch, seq, idx, recs);
        img[BLOCK..BLOCK + f.len()].copy_from_slice(&f);
    }
}

/// Astra's fixture: head `[1]` (epoch 1) in slot 0; slot 1 an epoch-2 orphan that does not
/// continue the chain; slot 2 the **same** epoch 2, continuing the head exactly with record 2 —
/// an orphan only because it sorts after slot 1.
fn duplicate_epoch_orphans() -> MemStore {
    let mut eng = reopen(mem(16 << 10, 4), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 1, 64);
    let mut store = eng.into_store();
    write_segment(&mut store, 1, 2, 5, 5, &[]);
    write_segment(&mut store, 2, 2, 2, 2, &[b"two"]);
    store
}

#[test]
fn two_phase_scrub_never_resurrects_an_orphan() {
    let base = duplicate_epoch_orphans();
    let e = reopen_at(&mut base.clone(), ChainBreakPolicy::Refuse, 0).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::Corrupt);
    let eng = reopen_at(base.clone(), ChainBreakPolicy::TruncateToPrefix, 0).unwrap();
    assert_eq!(
        (eng.recovery().orphan_segments, eng.durable_index()),
        (2, 1)
    );
    // Phase 1: two head-first data writes per orphan (block 1 alone, then the rest);
    // phase 2: one header write per orphan.
    let total = eng.store().writes() - base.writes();
    assert_eq!(total, 6);
    for budget in 0..=total as u32 {
        let mut cut = cut_after(base.clone(), budget);
        let opened = reopen_at(&mut cut, ChainBreakPolicy::TruncateToPrefix, 0).is_ok();
        assert_eq!(opened, u64::from(budget) == total, "budget {budget}");
        let mut store = cut.inner;
        // A single voter (Refuse) after the cut either refuses or opens — never with record 2.
        match reopen_at(&mut store, ChainBreakPolicy::Refuse, 0) {
            Ok(eng) => assert_eq!(
                eng.durable_index(),
                1,
                "budget {budget}: orphan resurrected"
            ),
            Err(e) => assert_eq!(e.kind(), WalErrorKind::Corrupt, "budget {budget}"),
        }
        if budget == 5 {
            // Astra's exact cut: right after clearing the first orphan's header. Slot 2 now
            // continues the chain with a unique epoch, but phase 1 already emptied it.
            let eng = reopen_at(&mut store, ChainBreakPolicy::Refuse, 0).unwrap();
            assert_eq!(eng.segments().count(), 2);
            assert_eq!(eng.durable_index(), 1);
        }
        let mut eng = reopen_at(store, ChainBreakPolicy::TruncateToPrefix, 0).unwrap();
        assert_eq!(collect(&mut eng, 1).len(), 1, "budget {budget}");
    }
}

#[test]
fn damaged_oldest_header_is_missing_prefix_not_a_shorter_log() {
    let mut eng = reopen(mem(16 << 10, 4), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 5, 64); // slot 0: 1..=3, slot 1: 4..=5
    let mut store = eng.into_store();
    store.image_mut(0).unwrap()[9] ^= 0x01;
    let snapshot = store.images().to_vec();
    let refuse = reopen_at(&mut store, ChainBreakPolicy::Refuse, 0).unwrap_err();
    assert_eq!(refuse.kind(), WalErrorKind::Corrupt);
    let ha = reopen_at(&mut store, ChainBreakPolicy::TruncateToPrefix, 0).unwrap_err();
    assert_eq!(
        ha.kind(),
        WalErrorKind::MissingPrefix,
        "must fail instead of returning [4, 5]"
    );
    assert_eq!(store.images(), &snapshot[..], "nothing modified");
    // A zeroed (not corrupt) oldest header is no chain break, but still a missing prefix.
    let mut zeroed = store.clone();
    zeroed.image_mut(0).unwrap()[..BLOCK].fill(0);
    let e = reopen_at(&mut zeroed, ChainBreakPolicy::Refuse, 0).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::MissingPrefix);
    // Once 1..=3 are covered by a checkpoint the suffix is the whole uncompacted history.
    let mut eng = reopen_at(store, ChainBreakPolicy::TruncateToPrefix, 3).unwrap();
    assert_eq!((eng.first_index(), eng.durable_index()), (4, 5));
    let idx: Vec<u64> = collect(&mut eng, 4).iter().map(|r| r.0).collect();
    assert_eq!(idx, vec![4, 5]);
}

/// Ring with `1..=6` (slot 0: 1..=3, slot 1: 4..=6) checkpointed at 5, then frame 2 torn:
/// recovery keeps `[1]` and orphans slot 1.
fn torn_below_the_floor() -> MemStore {
    let mut eng = reopen(mem(16 << 10, 3), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 6, 64);
    let mut store = eng.into_store();
    store.image_mut(0).unwrap()[2 * BLOCK + FRAME_HEADER_LEN] ^= 0x80;
    store
}

#[test]
fn truncated_checkpointed_tail_restarts_at_the_compaction_floor() {
    let mut store = torn_below_the_floor();
    let e = reopen_at(&mut store, ChainBreakPolicy::Refuse, 5).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::Corrupt);
    let mut eng = reopen_at(store, ChainBreakPolicy::TruncateToPrefix, 5).unwrap();
    assert_eq!(
        (eng.durable_index(), eng.next_index(), eng.first_index()),
        (5, 6, 6)
    );
    assert!(
        eng.store()
            .images()
            .iter()
            .all(|img| img.iter().all(|&b| b == 0)),
        "ring reset: no checkpointed index is ever reused"
    );
    assert_eq!(
        eng.replay(1, 5, |_| ControlFlow::Continue(()))
            .unwrap_err()
            .kind(),
        WalErrorKind::IndexUnavailable
    );
    commit_n(&mut eng, 6, 2, 64);
    let mut eng = reopen_at(eng.into_store(), ChainBreakPolicy::Refuse, 5).unwrap();
    assert_eq!(eng.first_index(), 6);
    let got = collect(&mut eng, 6);
    assert_eq!(got.iter().map(|r| r.0).collect::<Vec<_>>(), vec![6, 7]);
    assert!(got.iter().all(|r| r.2 == rec(r.0, 64)));

    // An intact log whose durable index is below the floor is an index regression.
    let mut eng = reopen(mem(16 << 10, 3), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 4, 64);
    let mut store = eng.into_store();
    let snapshot = store.images().to_vec();
    for policy in [ChainBreakPolicy::Refuse, ChainBreakPolicy::TruncateToPrefix] {
        let e = reopen_at(&mut store, policy, 9).unwrap_err();
        assert_eq!(e.kind(), WalErrorKind::IndexRegression);
    }
    assert_eq!(store.images(), &snapshot[..], "nothing modified");

    // An empty directory next to a restored snapshot starts right after it.
    let eng = reopen_at(mem(16 << 10, 3), ChainBreakPolicy::Refuse, 41).unwrap();
    assert_eq!((eng.next_index(), eng.first_index()), (42, 42));
}

#[test]
fn reset_scrub_is_crash_safe_at_every_cut() {
    let base = torn_below_the_floor();
    let eng = reopen_at(base.clone(), ChainBreakPolicy::TruncateToPrefix, 5).unwrap();
    let total = eng.store().writes() - base.writes();
    assert!(total >= 4);
    for budget in 0..total as u32 {
        let mut cut = cut_after(base.clone(), budget);
        assert!(reopen_at(&mut cut, ChainBreakPolicy::TruncateToPrefix, 5).is_err());
        // Whatever survived, the HA voter converges to an empty log at the floor: never an
        // index regression, a missing prefix, or a resurrected record.
        let eng = reopen_at(cut.inner, ChainBreakPolicy::TruncateToPrefix, 5)
            .unwrap_or_else(|e| panic!("budget {budget}: {e}"));
        assert_eq!(
            (
                eng.durable_index(),
                eng.next_index(),
                eng.segments().count()
            ),
            (5, 6, 0),
            "budget {budget}"
        );
    }
}

/// Astra 6.2's reset fixture: slot 0 is the live head `epoch 1, base_index 1, [1:A, 2:B]`;
/// slot 1 is an epoch-2 orphan that restarts at `base_index 1` with `[1:X]` (same `base_seq`).
/// Emptying slot 0 alone would make slot 1 look contiguous.
fn live_then_overlapping_orphan() -> MemStore {
    let mut store = mem(16 << 10, 3);
    write_segment(&mut store, 0, 1, 1, 1, &[b"A", b"B"]);
    write_segment(&mut store, 1, 2, 1, 1, &[b"X"]);
    store
}

#[test]
fn reset_scrub_zeroes_orphan_data_before_live_data_at_every_cut() {
    let base = live_then_overlapping_orphan();
    let e = reopen_at(&mut base.clone(), ChainBreakPolicy::Refuse, 0).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::Corrupt);
    let eng = reopen_at(base.clone(), ChainBreakPolicy::TruncateToPrefix, 5).unwrap();
    assert_eq!(
        (eng.recovery().orphan_segments, eng.recovery().records),
        (1, 2)
    );
    assert_eq!(
        (
            eng.durable_index(),
            eng.next_index(),
            eng.segments().count()
        ),
        (5, 6, 0)
    );
    assert!(
        eng.store()
            .images()
            .iter()
            .all(|img| img.iter().all(|&b| b == 0))
    );
    // 1a orphan data (2 head-first writes), 1b live data (2), 2a orphan header, 2b live header.
    let total = eng.store().writes() - base.writes();
    assert_eq!(total, 6);
    for budget in 0..=total as u32 {
        let mut cut = cut_after(base.clone(), budget);
        let opened = reopen_at(&mut cut, ChainBreakPolicy::TruncateToPrefix, 5).is_ok();
        assert_eq!(opened, u64::from(budget) == total, "budget {budget}");
        let store = cut.inner;
        // A single voter (Refuse) after the cut, at any floor, either refuses or opens with a
        // prefix of [A, B] — never with the orphan record `1:X`.
        for floor in [0, 5] {
            match reopen_at(store.clone(), ChainBreakPolicy::Refuse, floor) {
                Ok(mut eng) => {
                    let from = eng.first_index();
                    let got: Vec<Vec<u8>> =
                        collect(&mut eng, from).into_iter().map(|r| r.2).collect();
                    assert!(
                        got.iter().all(|d| d.as_slice() != b"X"),
                        "budget {budget} floor {floor}: orphan 1:X resurrected: {got:?}"
                    );
                    let prefix: [&[u8]; 2] = [b"A", b"B"];
                    assert!(
                        got.iter().zip(prefix).all(|(d, p)| d.as_slice() == p),
                        "budget {budget} floor {floor}: {got:?}"
                    );
                }
                Err(e) => assert!(
                    matches!(
                        e.kind(),
                        WalErrorKind::Corrupt | WalErrorKind::IndexRegression
                    ),
                    "budget {budget} floor {floor}: {e}"
                ),
            }
        }
        // Liveness: the HA voter always converges to an empty log at the floor.
        let eng = reopen_at(store, ChainBreakPolicy::TruncateToPrefix, 5)
            .unwrap_or_else(|e| panic!("budget {budget}: {e}"));
        assert_eq!(
            (
                eng.durable_index(),
                eng.next_index(),
                eng.segments().count()
            ),
            (5, 6, 0),
            "budget {budget}"
        );
    }
}

/// Writes a segment header plus contiguous frames from block 1 (frame `k` holds `frames[k]`,
/// with consecutive seqs and indexes) straight onto a store image of any segment length.
fn put_segment(
    store: &mut MemStore,
    slot: u32,
    epoch: u64,
    (base_seq, base_index): (u64, u64),
    frames: &[&[&[u8]]],
) {
    let segment_len = store.geometry().segment_len;
    let mut block = vec![0u8; BLOCK];
    let h = SegmentHeader {
        epoch,
        slot,
        base_seq,
        base_index,
        segment_len,
    };
    encode_segment_header(&mut block, &h);
    let img = store.image_mut(slot).unwrap();
    img[..BLOCK].copy_from_slice(&block);
    let (mut off, mut seq, mut idx) = (BLOCK, base_seq, base_index);
    for recs in frames {
        let f = one_frame(epoch, seq, idx, recs);
        img[off..off + f.len()].copy_from_slice(&f);
        off += f.len();
        seq += 1;
        idx += recs.len() as u64;
    }
    assert!(off as u64 <= segment_len);
}

/// How the power cut treats the interrupted durable write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    /// Nothing of it persists.
    Drop,
    /// Every block of it persists **except the first** — the worst sector-level tear for a
    /// head-first scrub (a lone one-block write persists nothing).
    TornHead,
}

struct CutStore {
    inner: MemStore,
    budget: u32,
    mode: Cut,
    /// `true` once a torn write persisted part of the interrupted write.
    torn: bool,
}

impl BlockStore for CutStore {
    fn geometry(&self) -> Geometry {
        self.inner.geometry()
    }
    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> crate::Result<()> {
        self.inner.read_at(slot, offset, buf)
    }
    fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> crate::Result<()> {
        if self.budget == 0 {
            if self.mode == Cut::TornHead && data.len() > BLOCK {
                self.inner
                    .write_durable(slot, offset + BLOCK as u64, &data[BLOCK..])?;
                self.torn = true;
            }
            return Err(crate::error::err(WalErrorKind::Io, "power cut"));
        }
        self.budget -= 1;
        self.inner.write_durable(slot, offset, data)
    }
}

/// Cuts the reset scrub of `base` (opened at `floor`) at **every** durable write — dropped and
/// torn — and checks after each cut:
/// * liveness: `TruncateToPrefix` at the floor always converges to an empty, fully zeroed
///   ring at `floor + 1` (never `IndexRegression` / `MissingPrefix`);
/// * safety: no open under any policy, at the floor or at `0`, ever surfaces a record other
///   than the live record recorded at that index (orphan payloads in particular).
///
/// Returns the scrub's total write count.
fn assert_reset_scrub_cut_safe(base: &MemStore, floor: u64, live: &[(u64, &[u8])]) -> u64 {
    let converged = |eng: &WalEngine<MemStore>, what: &str| {
        assert_eq!(
            (
                eng.durable_index(),
                eng.next_index(),
                eng.segments().count()
            ),
            (floor, floor + 1, 0),
            "{what}"
        );
        let zero = vec![0u8; eng.geometry().segment_len as usize];
        assert!(
            eng.store().images().iter().all(|img| *img == zero),
            "{what}: ring not fully scrubbed"
        );
    };
    let eng = reopen_at(base.clone(), ChainBreakPolicy::TruncateToPrefix, floor).unwrap();
    assert!(eng.recovery().chain_break());
    assert!(eng.recovery().durable_index() < floor);
    converged(&eng, "uncut");
    let total = eng.store().writes() - base.writes();
    for mode in [Cut::Drop, Cut::TornHead] {
        for budget in 0..=total as u32 {
            let mut cut = CutStore {
                inner: base.clone(),
                budget,
                mode,
                torn: false,
            };
            let opened = reopen_at(&mut cut, ChainBreakPolicy::TruncateToPrefix, floor).is_ok();
            assert_eq!(
                opened,
                u64::from(budget) == total,
                "{mode:?} budget {budget}"
            );
            if mode == Cut::TornHead && !cut.torn {
                continue; // a one-block (or no) cut write: identical to the `Drop` cut
            }
            let store = cut.inner;
            for policy in [ChainBreakPolicy::Refuse, ChainBreakPolicy::TruncateToPrefix] {
                for at in [floor, 0] {
                    let what = format!("{mode:?} budget {budget} {policy:?} floor {at}");
                    match reopen_at(store.clone(), policy, at) {
                        Ok(mut eng) => {
                            let from = eng.first_index();
                            for (idx, _, data) in collect(&mut eng, from) {
                                assert!(
                                    live.iter().any(|&(i, d)| i == idx && d == data.as_slice()),
                                    "{what}: resurrected record {idx} ({} bytes)",
                                    data.len()
                                );
                            }
                            if at == floor {
                                converged(&eng, &what);
                            }
                        }
                        Err(e) => {
                            let allowed = if at == floor {
                                policy == ChainBreakPolicy::Refuse
                                    && e.kind() == WalErrorKind::Corrupt
                            } else {
                                matches!(
                                    e.kind(),
                                    WalErrorKind::Corrupt | WalErrorKind::MissingPrefix
                                )
                            };
                            assert!(allowed, "{what}: {e}");
                        }
                    }
                }
            }
        }
    }
    total
}

const MIB: u64 = 1 << 20;

#[test]
fn scrub_cut_at_every_write_never_regresses_or_resurrects() {
    // Astra 6.2's exact fixture: a `1 MiB + 8 KiB` live segment `epoch 1, [1:A @ 4 KiB,
    // 2:B @ 8 KiB]` (one record per frame) and an epoch-2 orphan `base_seq = base_index = 2`
    // with `[2:X]`, floor 5. Clearing the live data tail-first used to leave `[1:A]` next to
    // the (emptied) orphan header — an intact chain with `durable 1 < 5`: `IndexRegression`
    // under both policies, forever.
    let mut astra = mem(MIB + 8192, 3);
    put_segment(&mut astra, 0, 1, (1, 1), &[&[b"A"], &[b"B"]]);
    put_segment(&mut astra, 1, 2, (2, 2), &[&[b"X"]]);
    let live: [(u64, &[u8]); 2] = [(1, b"A"), (2, b"B")];
    assert_eq!(
        reopen_at(astra.clone(), ChainBreakPolicy::TruncateToPrefix, 0)
            .unwrap()
            .durable_index(),
        2
    );
    // 1a orphan data (block 1, then 1 MiB), 1b live data (same), 2a + 2b one header each.
    assert_eq!(assert_reset_scrub_cut_safe(&astra, 5, &live), 6);
    // The exact cut: orphan data gone, live data's first write landed. The head-first write
    // emptied slot 0 (`[1:A]` never survives alone), so the chain is empty and the HA voter
    // resets instead of regressing.
    let mut cut = CutStore {
        inner: astra.clone(),
        budget: 3,
        mode: Cut::TornHead,
        torn: false,
    };
    assert!(reopen_at(&mut cut, ChainBreakPolicy::TruncateToPrefix, 5).is_err());
    let eng = reopen_at(&mut cut.inner, ChainBreakPolicy::TruncateToPrefix, 0).unwrap();
    assert_eq!((eng.recovery().records, eng.durable_index()), (0, 0));

    // Every orphan `base_index` against a single live segment: 1 (joins the chain once the
    // head is emptied: an intact chain of two empty segments), 2 (Astra) and
    // `live_last + 1 = 3` (would continue the untouched chain but for the earlier break).
    let mut bases = mem(MIB + 8192, 5);
    put_segment(&mut bases, 0, 1, (1, 1), &[&[b"A"], &[b"B"]]);
    put_segment(&mut bases, 1, 2, (1, 1), &[&[b"Y"]]);
    put_segment(&mut bases, 2, 3, (2, 2), &[&[b"X"]]);
    put_segment(&mut bases, 3, 4, (3, 3), &[&[b"Z"]]);
    assert_eq!(assert_reset_scrub_cut_safe(&bases, 5, &live), 4 * 2 + 4);
}

/// `2 MiB + 8 KiB` segments: each data region is cleared in three writes (block 1, then two
/// 1 MiB chunks).
const MULTI_CHUNK: u64 = 2 * MIB + 8192;

/// Frames in every clear chunk: `[A @ 4 KiB, B (1 MiB frame) @ 8 KiB, C @ 1 MiB + 8 KiB]`.
fn put_abc(store: &mut MemStore, slot: u32, epoch: u64, base: u64, big_b: &[u8]) {
    put_segment(
        store,
        slot,
        epoch,
        (base, base),
        &[&[b"A"], &[big_b], &[b"C"]],
    );
}

#[test]
fn multi_segment_multi_chunk_scrub_cut_at_every_write_never_regresses_or_resurrects() {
    // Records in every live segment: slot 0 `epoch 1, [1:A, 2:B, 3:C]` (multi-chunk), slot 1
    // `epoch 2, [4:D]`; orphans with `base_index` 2, 1, `live_last + 1 = 5` and slot 1's own
    // base 4. Clearing slot 0 breaks the chain in front of slot 1. Floor 5.
    let big_b = rec(2, (MIB - 4096) as usize);
    let mut store = mem(MULTI_CHUNK, 6);
    put_abc(&mut store, 0, 1, 1, &big_b);
    put_segment(&mut store, 1, 2, (4, 4), &[&[b"D"]]);
    put_segment(&mut store, 2, 3, (2, 2), &[&[b"X"]]);
    put_segment(&mut store, 3, 4, (1, 1), &[&[b"Y"]]);
    put_segment(&mut store, 4, 5, (5, 5), &[&[b"Z"]]);
    put_segment(&mut store, 5, 6, (4, 4), &[&[b"W"]]);
    let live: [(u64, &[u8]); 4] = [(1, b"A"), (2, &big_b), (3, b"C"), (4, b"D")];
    let eng = reopen_at(store.clone(), ChainBreakPolicy::TruncateToPrefix, 0).unwrap();
    assert_eq!(
        (eng.recovery().segments, eng.recovery().orphan_segments),
        (2, 4)
    );
    assert_eq!(eng.durable_index(), 4);
    assert_eq!(assert_reset_scrub_cut_safe(&store, 5, &live), 6 * 3 + 6);
}

/// The only multi-segment shape in which a partially cleared live segment can reach an
/// orphan: every earlier live segment holds no record and no other header breaks the chain.
/// Slot 0 `epoch 1, base 1` is empty, slot 1 `epoch 2, base 1, [1:A, 2:B, 3:C]` (multi-chunk),
/// and both orphans (epochs 3 and 4) restart at `base_seq = base_index = base` — the
/// `next_index` of a prefix that a tail-first (`[1:A, 2:B]` → 3, `[1:A]` → 2) or torn
/// head-first (`[1:A]` → 2) clear would leave behind, or 1 (slot 1 emptied: an intact chain
/// of four empty segments). Floor 5.
fn assert_empty_head_multi_chunk_cut_safe(base: u64) {
    let big_b = rec(2, (MIB - 4096) as usize);
    let mut store = mem(MULTI_CHUNK, 4);
    put_segment(&mut store, 0, 1, (1, 1), &[]);
    put_abc(&mut store, 1, 2, 1, &big_b);
    put_segment(&mut store, 2, 3, (base, base), &[&[b"X"]]);
    put_segment(&mut store, 3, 4, (base, base), &[&[b"Y"]]);
    let eng = reopen_at(store.clone(), ChainBreakPolicy::TruncateToPrefix, 0).unwrap();
    assert_eq!(
        (
            eng.recovery().segments,
            eng.recovery().orphan_segments,
            eng.durable_index()
        ),
        (2, 2, 3)
    );
    let live: [(u64, &[u8]); 3] = [(1, b"A"), (2, &big_b), (3, b"C")];
    assert_eq!(assert_reset_scrub_cut_safe(&store, 5, &live), 4 * 3 + 4);
}

#[test]
fn empty_head_multi_chunk_scrub_cut_safe_orphan_base_1() {
    assert_empty_head_multi_chunk_cut_safe(1);
}

#[test]
fn empty_head_multi_chunk_scrub_cut_safe_orphan_base_2() {
    assert_empty_head_multi_chunk_cut_safe(2);
}

#[test]
fn empty_head_multi_chunk_scrub_cut_safe_orphan_base_3() {
    assert_empty_head_multi_chunk_cut_safe(3);
}

#[test]
fn emptied_head_next_to_empty_orphan_with_the_same_base_resets() {
    // Mid-scrub state for a `base_index = 1` orphan: live slot 0 emptied (header only) and an
    // emptied epoch-2 orphan with the same `base_seq = base_index = 1`. That is an *intact*
    // chain of two empty segments — no record under the floor, so both policies reset.
    let mut store = mem(16 << 10, 3);
    put_segment(&mut store, 0, 1, (1, 1), &[]);
    put_segment(&mut store, 1, 2, (1, 1), &[]);
    for policy in [ChainBreakPolicy::Refuse, ChainBreakPolicy::TruncateToPrefix] {
        let eng = reopen_at(store.clone(), policy, 5).unwrap();
        assert!(!eng.recovery().chain_break());
        assert_eq!((eng.recovery().segments, eng.recovery().records), (2, 0));
        assert_eq!(
            (
                eng.durable_index(),
                eng.next_index(),
                eng.segments().count()
            ),
            (5, 6, 0),
            "{policy:?}"
        );
        assert!(
            eng.store()
                .images()
                .iter()
                .all(|img| img.iter().all(|&b| b == 0))
        );
    }
}

#[test]
fn two_compacted_one_frame_slots_accept_a_two_frame_batch() {
    // 2 slots × 16 KiB: one 10 KB record is one 12 KiB frame that fills a segment.
    let mut eng = reopen(mem(16 << 10, 2), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 2, 10_000);
    eng.advance_compacted_index(2).unwrap();
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, &rec(3, 10_000)));
    assert!(b.push(WalRecordKind::Entry, &rec(4, 10_000)));
    let info = eng.commit(&b).unwrap();
    assert_eq!(
        (
            info.first_index,
            info.last_index,
            info.frames,
            info.activations
        ),
        (3, 4, 2, 2)
    );
    assert_eq!(eng.stats().recycled, 2);
    let mut eng = reopen_at(eng.into_store(), ChainBreakPolicy::Refuse, 2).unwrap();
    let got = collect(&mut eng, 3);
    assert_eq!(got.iter().map(|r| r.0).collect::<Vec<_>>(), vec![3, 4]);
    assert!(got.iter().all(|r| r.2 == rec(r.0, 10_000)));
}

#[test]
fn newest_segment_is_not_recyclable_when_the_batch_appends_into_it() {
    let mut eng = reopen(mem(16 << 10, 2), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 1, 10_000); // slot 0: [1] (full)
    commit_n(&mut eng, 2, 1, 64); // slot 1: [2], room for 2 more blocks
    eng.advance_compacted_index(2).unwrap();
    // Frame A ([3], 4 KiB) lands in slot 1's tail; frames B and C need two activations, but
    // only slot 0 is recyclable once slot 1 holds record 3.
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, &rec(3, 4000)));
    assert!(b.push(WalRecordKind::Entry, &rec(4, 10_000)));
    assert!(b.push(WalRecordKind::Entry, &rec(5, 10_000)));
    let writes = eng.store().writes();
    let e = eng.commit(&b).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::RingFull);
    assert_eq!(eng.store().writes(), writes, "refused before any write");
    assert!(!eng.is_poisoned());
}

#[test]
fn wal_never_releases_indexes_after_a_partial_multi_frame_write() {
    // Header + frame 1 succeed; the second activation fails with a *non-Io* kind. The engine
    // must poison itself and the Wal must report a sticky error — never RingFull / release.
    let store = FailingStore {
        inner: mem(16 << 10, 3),
        budget: 2,
        kind: WalErrorKind::InvalidConfig,
    };
    let wal = Wal::open(store, EngineOptions::default()).unwrap();
    let (a, b) = (rec(1, 10_000), rec(2, 10_000));
    let e = wal
        .append_many(&[(WalRecordKind::Entry, &a), (WalRecordKind::Entry, &b)])
        .unwrap_err();
    assert!(e.kind().is_sticky(), "{e}");
    assert_eq!(wal.durable_index(), 1, "frame 1 is durable");
    assert!(wal.with_engine(WalEngine::is_poisoned));
    let e = wal.append(WalRecordKind::Entry, b"x").unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::Poisoned);
    assert_eq!(wal.stats().ring_full, 0);
}

/// A store whose `budget + 1`-th write panics (a bug in a device layer, dev / test only).
struct PanickingStore {
    inner: MemStore,
    budget: u32,
}

impl BlockStore for PanickingStore {
    fn geometry(&self) -> Geometry {
        self.inner.geometry()
    }
    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> crate::Result<()> {
        self.inner.read_at(slot, offset, buf)
    }
    fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> crate::Result<()> {
        assert!(self.budget > 0, "injected device panic");
        self.budget -= 1;
        self.inner.write_durable(slot, offset, data)
    }
}

#[test]
fn leader_unwinding_out_of_the_engine_never_wedges_the_queue() {
    let store = PanickingStore {
        inner: mem(16 << 10, 3),
        budget: 2,
    };
    let wal = Wal::open(store, EngineOptions::default()).unwrap();
    assert_eq!(wal.append(WalRecordKind::Entry, b"1").unwrap(), 1);
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wal.append(WalRecordKind::Entry, b"2")
    }));
    assert!(unwound.is_err());
    // Without the drop guard `in_flight` would stay set and this call would block forever.
    let e = wal.append(WalRecordKind::Entry, b"3").unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::Poisoned);
    assert_eq!(wal.durable_index(), 1);
}

#[test]
fn wal_retains_scratch_for_sparse_large_writes_and_releases_it_when_idle() {
    let wal = Wal::open(mem(256 << 10, 4), EngineOptions::default()).unwrap();
    let big = vec![7u8; 100 << 10];
    let scratch = || wal.with_engine(WalEngine::scratch_len);
    wal.append(WalRecordKind::Entry, &big).unwrap();
    assert!(scratch() > SCRATCH_KEEP);
    for _ in 1..SCRATCH_IDLE_ROUNDS {
        wal.append(WalRecordKind::Entry, b"small").unwrap();
    }
    assert!(
        scratch() > SCRATCH_KEEP,
        "retained below the idle threshold"
    );
    wal.append(WalRecordKind::Entry, &big).unwrap();
    for _ in 0..SCRATCH_IDLE_ROUNDS {
        wal.append(WalRecordKind::Entry, b"small").unwrap();
    }
    assert_eq!(
        scratch(),
        SCRATCH_KEEP,
        "released after a run of idle rounds"
    );
    wal.append(WalRecordKind::Entry, &big).unwrap();
    wal.release_scratch();
    assert_eq!(scratch(), SCRATCH_KEEP, "explicit release");
}

#[test]
fn batch_mark_and_truncate_roll_back_exactly() {
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, b"keep"));
    let mark = b.mark();
    assert!(b.push(WalRecordKind::HardState, b"drop-1"));
    assert!(b.push(WalRecordKind::Checkpoint, b"drop-2"));
    b.truncate(mark);
    assert_eq!((b.records(), b.as_bytes().len()), (1, 8));
    let recs: Vec<_> = Records::new(b.as_bytes(), 1).collect();
    assert_eq!((recs.len(), recs[0].data), (1, &b"keep"[..]));
    b.truncate((5, 1 << 20)); // a mark from the future is ignored
    assert_eq!(b.records(), 1);
}

// ---------------------------------------------------------------------------------------------
// Large records (1.5 MiB Kubernetes objects + Raft envelope): v3 large-frame segments
// ---------------------------------------------------------------------------------------------

/// The etcd / Kubernetes request limit a stored object may reach.
const K8S_MAX_OBJECT: usize = 1_572_864;

/// `(header version byte, [frame_len])` of every activated slot, in slot order.
fn segment_versions_and_frames(store: &MemStore) -> Vec<(u8, Vec<usize>)> {
    let mut out = Vec::new();
    for img in store.images() {
        if img[..4] == [0; 4] {
            continue;
        }
        let mut frames = Vec::new();
        let mut off = BLOCK;
        while off + BLOCK <= img.len() {
            let Some(flen) = peek_frame_len(&img[off..off + FRAME_HEADER_LEN]) else {
                break;
            };
            frames.push(flen);
            off += flen;
        }
        out.push((img[4], frames));
    }
    out
}

/// No v2 segment ever holds a frame a pre-v3 reader would refuse as `BadLength` (and cut the
/// log there): every frame over 1 MiB sits in a v3 segment.
fn assert_pre_v3_readers_never_meet_a_large_frame(store: &MemStore) {
    for (version, frames) in segment_versions_and_frames(store) {
        assert!(
            version == crate::FORMAT_VERSION || version == FORMAT_VERSION_LARGE,
            "v{version}"
        );
        if version == crate::FORMAT_VERSION {
            assert!(
                frames.iter().all(|&f| f <= LEGACY_MAX_FRAME_BYTES),
                "v2 segment with a large frame: {frames:?}"
            );
        }
    }
}

#[test]
fn large_record_seals_a_v2_segment_and_replays_after_reopen() {
    let seg = 8 << 20;
    let big = rec(2, K8S_MAX_OBJECT + (64 << 10)); // 1.5 MiB object + 64 KiB envelope
    let mut eng = reopen(mem(seg, 4), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 1, 100);
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, &big));
    let info = eng.commit(&b).unwrap();
    assert_eq!((info.first_index, info.activations), (2, 1));
    assert_eq!(info.frames, 1);
    // The v3 segment keeps taking small frames until it rotates.
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, &rec(3, 100)));
    assert_eq!(eng.commit(&b).unwrap().activations, 0);
    assert!(eng.scratch_len() > SCRATCH_KEEP);
    eng.release_scratch();
    assert_eq!(eng.scratch_len(), SCRATCH_KEEP);
    let store = eng.into_store();
    let segs = segment_versions_and_frames(&store);
    assert_eq!(segs.len(), 2);
    assert_eq!(segs[0], (crate::FORMAT_VERSION, vec![BLOCK]));
    assert_eq!(segs[1].0, FORMAT_VERSION_LARGE);
    assert_eq!(segs[1].1.len(), 2);
    assert!(segs[1].1[0] > LEGACY_MAX_FRAME_BYTES);
    assert_pre_v3_readers_never_meet_a_large_frame(&store);
    for img in store.images().iter().filter(|i| i[..4] != [0; 4]) {
        let state = classify_segment_header(&img[..BLOCK]);
        assert!(matches!(state, HeaderState::Valid(_)), "{state:?}");
    }

    // Restart: recovery reads the v3 segment (growing its 1 MiB window once), replay is
    // byte-exact, and the open releases the grown window again.
    let mut eng = reopen(store, ChainBreakPolicy::Refuse).unwrap();
    assert_eq!(eng.recovery().records, 3);
    assert_eq!(eng.scratch_len(), SCRATCH_KEEP);
    let all = collect(&mut eng, 1);
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].2, rec(1, 100));
    assert_eq!(all[1].2, big);
    assert_eq!(all[2].2, rec(3, 100));
    eng.release_scratch();
    // Seal-on-open: the next small commit activates a v2 segment again.
    commit_n(&mut eng, 4, 1, 100);
    let store = eng.into_store();
    let segs = segment_versions_and_frames(&store);
    assert_eq!(segs.len(), 3);
    assert_eq!(segs[2], (crate::FORMAT_VERSION, vec![BLOCK]));
    assert_pre_v3_readers_never_meet_a_large_frame(&store);
}

#[test]
fn mixed_batch_puts_only_the_oversized_record_behind_a_v3_header() {
    let seg = 8 << 20;
    let big = rec(9, (3 << 20) / 2);
    let mut eng = reopen(mem(seg, 4), ChainBreakPolicy::Refuse).unwrap();
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, &rec(1, 10)));
    assert!(b.push(WalRecordKind::Entry, &big));
    assert!(b.push(WalRecordKind::HardState, &rec(3, 10)));
    let info = eng.commit(&b).unwrap();
    // [small] in a v2 segment, then the big record seals it: [big, small] in a v3 segment.
    assert_eq!(
        (
            info.first_index,
            info.last_index,
            info.frames,
            info.activations
        ),
        (1, 3, 3, 2)
    );
    let store = eng.into_store();
    assert_pre_v3_readers_never_meet_a_large_frame(&store);
    let mut eng = reopen(store, ChainBreakPolicy::Refuse).unwrap();
    let all = collect(&mut eng, 1);
    assert_eq!(all.len(), 3);
    assert_eq!(all[1].1, WalRecordKind::Entry);
    assert_eq!(all[1].2, big);
    assert_eq!(all[2].1, WalRecordKind::HardState);
}

#[test]
fn record_at_the_4_mib_frame_cap_round_trips_and_one_byte_more_is_too_large() {
    let seg = 8 << 20;
    let max = max_single_record_len(seg) as usize;
    assert_eq!(max, MAX_FRAME_BYTES - FRAME_HEADER_LEN - 4);
    assert!(
        max > K8S_MAX_OBJECT + (512 << 10),
        "1.5 MiB object + 512 KiB envelope fits"
    );
    let mut eng = reopen(mem(seg, 4), ChainBreakPolicy::Refuse).unwrap();
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, &vec![0u8; max + 1]));
    assert_eq!(
        eng.commit(&b).unwrap_err().kind(),
        WalErrorKind::RecordTooLarge
    );
    assert!(!eng.is_poisoned());
    assert_eq!(eng.next_index(), 1, "no index consumed");
    let biggest = rec(1, max);
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, &biggest));
    let info = eng.commit(&b).unwrap();
    assert_eq!((info.first_index, info.frames), (1, 1));
    let mut eng = reopen(eng.into_store(), ChainBreakPolicy::Refuse).unwrap();
    let got = collect(&mut eng, 1);
    assert_eq!(got, vec![(1, WalRecordKind::Entry, biggest)]);

    // The group-commit layer refuses it up front (non-sticky, nothing queued) and maps it to
    // the store contract's `413`, never a retryable `503`.
    let wal = Wal::open(mem(seg, 4), EngineOptions::default()).unwrap();
    let e = wal
        .append(WalRecordKind::Entry, &vec![0u8; max + 1])
        .unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::RecordTooLarge);
    assert_eq!(e.to_store_error(), rk_store_api::StoreError::EntityTooLarge);
    assert_eq!(e.to_store_error().http_status(), 413);
    assert_eq!(wal.append(WalRecordKind::Entry, b"next").unwrap(), 1);
}

#[test]
fn large_records_rotate_and_recycle_without_an_activation_loop() {
    // 4 MiB + 4 KiB segments: two 1.6 MiB frames per segment, so every third record
    // rotates; the ring recycles behind the compaction floor and never spins.
    let seg = (4 << 20) + 4096;
    let big = (8 << 20) / 5;
    let mut eng = reopen(mem(seg, 3), ChainBreakPolicy::Refuse).unwrap();
    for i in 1..=12u64 {
        let mut b = BatchBuf::new();
        assert!(b.push(WalRecordKind::Entry, &rec(i, big)));
        let info = eng.commit(&b).unwrap();
        assert_eq!(info.first_index, 2 * i - 1);
        assert!(info.activations <= 1);
        // A small record between the large ones lands in the same v3 segment.
        let mut b = BatchBuf::new();
        assert!(b.push(WalRecordKind::HardState, &rec(i, 32)));
        assert_eq!(eng.commit(&b).unwrap().activations, 0);
        for s in eng.segments() {
            assert!(s.end_offset <= seg);
        }
        eng.advance_compacted_index(eng.durable_index().saturating_sub(4))
            .unwrap();
    }
    let st = eng.stats();
    assert_eq!(st.records, 24);
    assert!(st.activations <= 12, "{st:?}");
    assert!(st.recycled > 0, "{st:?}");
    let floor = eng.compacted_index();
    let store = eng.into_store();
    assert_pre_v3_readers_never_meet_a_large_frame(&store);
    let mut eng = reopen_at(store, ChainBreakPolicy::Refuse, floor).unwrap();
    let first = eng.first_index();
    let all = collect(&mut eng, first);
    assert_eq!(all.last().map(|r| r.0), Some(24));
    for (index, kind, data) in all {
        let i = index.div_ceil(2);
        if kind == WalRecordKind::Entry {
            assert_eq!(data, rec(i, big), "record {index}");
        } else {
            assert_eq!(data, rec(i, 32), "record {index}");
        }
    }
}

#[test]
fn wal_releases_large_record_scratch_after_idle_rounds() {
    let wal = Wal::open(mem(8 << 20, 4), EngineOptions::default()).unwrap();
    let big = rec(1, K8S_MAX_OBJECT + 4096);
    let scratch = || wal.with_engine(WalEngine::scratch_len);
    wal.append(WalRecordKind::Entry, &big).unwrap();
    assert!(scratch() > K8S_MAX_OBJECT);
    for _ in 0..SCRATCH_IDLE_ROUNDS {
        wal.append(WalRecordKind::Entry, b"small").unwrap();
    }
    assert_eq!(scratch(), SCRATCH_KEEP, "idle PSS does not stay inflated");
    let mut eng = wal.into_engine();
    let got = collect(&mut eng, 1);
    assert_eq!(got[0].2, big);
    assert_eq!(
        eng.scratch_len(),
        SCRATCH_KEEP,
        "replay releases its grown read window on exit"
    );
    let ro = WalEngine::open_read_only(eng.into_store(), ChainBreakPolicy::Refuse).unwrap();
    assert_eq!(
        ro.scratch_len(),
        SCRATCH_KEEP,
        "open_read_only releases its recovery read window on exit"
    );
}

#[test]
fn v3_header_round_trips_and_v4_is_still_unsupported() {
    let h = SegmentHeader {
        epoch: 7,
        slot: 1,
        base_seq: 3,
        base_index: 5,
        segment_len: 8 << 20,
    };
    let mut block = vec![0u8; BLOCK];
    encode_segment_header_versioned(&mut block, &h, true);
    assert_eq!(block[4], FORMAT_VERSION_LARGE);
    assert_eq!(classify_segment_header(&block), HeaderState::Valid(h));
    encode_segment_header(&mut block, &h);
    assert_eq!(block[4], crate::FORMAT_VERSION);
    assert_eq!(classify_segment_header(&block), HeaderState::Valid(h));
    block[4] = FORMAT_VERSION_LARGE + 1;
    let crc = crc32c(&block[..48]);
    block[48..52].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(
        classify_segment_header(&block),
        HeaderState::Unsupported(FORMAT_VERSION_LARGE + 1)
    );
}

// ---------------------------------------------------------------------------------------------
// Mutation-testing survivors (cargo-mutants, .github/workflows/mutants.yml)
// ---------------------------------------------------------------------------------------------

/// Head `[1]` (epoch 1) in slot 0 plus one hand-written segment in slot 1.
fn head_plus(epoch: u64, seq: u64, idx: u64) -> MemStore {
    let mut eng = reopen(mem(16 << 10, 3), ChainBreakPolicy::Refuse).unwrap();
    commit_n(&mut eng, 1, 1, 64);
    let mut store = eng.into_store();
    write_segment(&mut store, 1, epoch, seq, idx, &[b"two"]);
    store
}

/// A segment continues the chain only with a strictly newer epoch AND the
/// next seq AND the next index (mutants: `>` → `>=`, either `&&` → `||`).
#[test]
fn chain_continuity_needs_newer_epoch_next_seq_and_next_index() {
    let mut eng = reopen(head_plus(2, 2, 2), ChainBreakPolicy::Refuse).unwrap();
    assert_eq!(eng.recovery().orphan_segments, 0);
    assert_eq!(eng.recovery().durable_index(), 2);
    assert_eq!(eng.durable_index(), 2);
    assert_eq!(collect(&mut eng, 1).len(), 2);
    for (epoch, seq, idx, what) in [
        (1, 2, 2, "same epoch"),
        (2, 3, 2, "seq gap"),
        (2, 2, 3, "index gap"),
        (1, 9, 2, "old epoch, seq gap, index matches"),
    ] {
        let e = reopen(head_plus(epoch, seq, idx), ChainBreakPolicy::Refuse).unwrap_err();
        assert_eq!(e.kind(), WalErrorKind::Corrupt, "{what}");
        let eng = reopen(
            head_plus(epoch, seq, idx),
            ChainBreakPolicy::TruncateToPrefix,
        )
        .unwrap();
        assert_eq!(eng.recovery().orphan_segments, 1, "{what}");
        assert_eq!(eng.durable_index(), 1, "{what}");
    }
}

/// The record iterator flags a malformed tail instead of ending quietly, and
/// a CRC-valid frame whose SECOND record has an unknown kind names that kind
/// (mutants: `Records::fail -> None`, `prefix & 0x00FF_FFFF` → `|`).
#[test]
fn malformed_record_tails_are_flagged_and_classified() {
    let good = [&((1u32 << 24) | 2).to_le_bytes()[..], b"hi"].concat();
    let bad = [&good[..], &((9u32 << 24) | 1).to_le_bytes()[..], b"x"].concat();
    let mut it = Records::new(&bad, 7);
    let first = it.next().unwrap();
    assert_eq!((first.index, first.data), (7, &b"hi"[..]));
    assert!(it.next().is_none());
    assert!(it.is_malformed());
    let mut ok = Records::new(&good, 7);
    assert_eq!(ok.by_ref().count(), 1);
    assert!(!ok.is_malformed());

    let exp = Expect {
        epoch: 1,
        seq: 1,
        index: 1,
    };
    let mut out = vec![0u8; BLOCK];
    encode_frame(&mut out, 1, 1, 1, 2, &bad).unwrap();
    assert_eq!(
        decode_frame(&out, exp),
        Err(FrameError::UnknownRecordKind(9))
    );
}

/// A record of exactly `max_record_len` is accepted (mutant: `len > max` → `==`).
#[test]
fn record_of_exactly_the_maximum_length_is_accepted() {
    let wal = Wal::open(mem(16 << 10, 3), EngineOptions::default()).unwrap();
    let max = vec![7u8; wal.max_record_len() as usize];
    assert_eq!(wal.append(WalRecordKind::Entry, &max).unwrap(), 1);
    // The reopened WAL reports what recovery found (mutant: `Wal::recovery` -> default).
    let store = wal.into_engine().into_store();
    let wal = Wal::open(store, EngineOptions::default()).unwrap();
    assert_eq!(wal.recovery().durable_index(), 1);
    assert_eq!(wal.recovery().records, 1);
}

/// Multi-frame commits stage consecutive frames on the same segment and flush once per
/// touched segment (`sync_slot`), while single-frame commits use `write_durable` directly.
/// Passing `&mut store` exercises `<impl BlockStore for &mut S>::{write_staged, sync_slot}`.
#[test]
fn multi_frame_batch_uses_staged_writes_and_single_sync_per_segment() {
    struct CountingStore {
        inner: MemStore,
        durable: usize,
        staged: usize,
        syncs: usize,
    }
    impl BlockStore for CountingStore {
        fn geometry(&self) -> Geometry {
            self.inner.geometry()
        }
        fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> crate::Result<()> {
            self.inner.read_at(slot, offset, buf)
        }
        fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> crate::Result<()> {
            self.durable += 1;
            self.inner.write_durable(slot, offset, data)
        }
        fn write_staged(&mut self, slot: u32, offset: u64, data: &[u8]) -> crate::Result<()> {
            self.staged += 1;
            self.inner.write_durable(slot, offset, data)
        }
        fn sync_slot(&mut self, _slot: u32) -> crate::Result<()> {
            self.syncs += 1;
            Ok(())
        }
    }

    let mut store = CountingStore {
        inner: mem(4 << 20, 3),
        durable: 0,
        staged: 0,
        syncs: 0,
    };
    let payload_len = 600 * 1024;
    let payload = vec![0xAB; payload_len];
    {
        let mut eng = WalEngine::open(&mut store, EngineOptions::default()).unwrap();
        // 1) Single-frame commit (after initial activation): uses `write_durable` directly.
        let mut single = BatchBuf::new();
        assert!(single.push(WalRecordKind::Entry, b"one"));
        let info1 = eng.commit(&single).unwrap();
        assert_eq!(info1.frames, 1);
        assert_eq!(info1.activations, 1);

        // 2) Multi-frame commit (3 x 600 KiB > 1 MiB frame cap -> 3 frames in one 4 MiB segment):
        //    stages all 3 frames and flushes with 1 `sync_slot`.
        let mut multi = BatchBuf::new();
        for _ in 0..3 {
            assert!(multi.push(WalRecordKind::Entry, &payload));
        }
        let info2 = eng.commit(&multi).unwrap();
        assert_eq!(info2.frames, 3);
        assert_eq!(info2.activations, 0);
    }
    // 1 activation header + 1 single frame via `write_durable`; 3 staged frames + 1 `sync_slot`.
    assert_eq!(store.durable, 2);
    assert_eq!(store.staged, 3);
    assert_eq!(store.syncs, 1);

    // Reopen and verify all 4 records replay cleanly from the staged writes.
    let mut eng = WalEngine::open(&mut store, EngineOptions::default()).unwrap();
    let mut replayed = Vec::new();
    eng.replay(1, u64::MAX, |r| {
        replayed.push((r.index, r.data.len()));
        ControlFlow::Continue(())
    })
    .unwrap();
    assert_eq!(
        replayed,
        vec![(1, 3), (2, payload_len), (3, payload_len), (4, payload_len)]
    );
}

#[test]
fn single_pass_open_staged_prep_and_freshly_zero_skip() {
    struct StatsStore {
        inner: MemStore,
        read_bytes: u64,
        durable: usize,
        staged: usize,
        syncs: usize,
        fresh_zero: Vec<bool>,
    }
    impl BlockStore for StatsStore {
        fn geometry(&self) -> Geometry {
            self.inner.geometry()
        }
        fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> crate::Result<()> {
            self.read_bytes += buf.len() as u64;
            self.inner.read_at(slot, offset, buf)
        }
        fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> crate::Result<()> {
            if let Some(f) = self.fresh_zero.get_mut(slot as usize) {
                *f = false;
            }
            self.durable += 1;
            self.inner.write_durable(slot, offset, data)
        }
        fn write_staged(&mut self, slot: u32, offset: u64, data: &[u8]) -> crate::Result<()> {
            if let Some(f) = self.fresh_zero.get_mut(slot as usize) {
                *f = false;
            }
            self.staged += 1;
            self.inner.write_durable(slot, offset, data)
        }
        fn sync_slot(&mut self, _slot: u32) -> crate::Result<()> {
            self.syncs += 1;
            Ok(())
        }
        fn is_slot_freshly_zero(&self, slot: u32) -> bool {
            self.fresh_zero.get(slot as usize).copied().unwrap_or(false)
        }
    }

    // 1) Freshly created zero slots skip redundant read verification during `open`.
    let seg_len = 4 << 20;
    let mut fresh = StatsStore {
        inner: mem(seg_len, 3),
        read_bytes: 0,
        durable: 0,
        staged: 0,
        syncs: 0,
        fresh_zero: vec![true; 3],
    };
    {
        let mut eng = WalEngine::open(&mut fresh, EngineOptions::default()).unwrap();
        // Write ~2.5 MiB into slot 0 so reopening has real payload to scan.
        let payload = vec![0x5Au8; 256 * 1024];
        drop(eng);
        // Only the 3 × 4 KiB header reads happen during recovery; no 4 MiB verify scan.
        assert_eq!(fresh.read_bytes, 3 * crate::frame::BLOCK_U64);
        assert_eq!(fresh.durable, 0);
        assert_eq!(fresh.staged, 0);
        eng = WalEngine::open(&mut fresh, EngineOptions::default()).unwrap();
        for _ in 0..10 {
            let mut b = BatchBuf::new();
            assert!(b.push(WalRecordKind::Entry, &payload));
            eng.commit(&b).unwrap();
        }
    }
    let payload_len = 256 * 1024;

    // 2) `open_checked_and_replay` scans slot 0's payload ONCE (not 2x/3x), while
    //    `prepare_all` on a retired multi-chunk segment stages all chunks + 1 `sync_slot`.
    fresh.fresh_zero = vec![false; 3];
    fresh.read_bytes = 0;
    fresh.durable = 0;
    fresh.staged = 0;
    fresh.syncs = 0;
    let mut seen_live = Vec::new();
    {
        let _eng = WalEngine::open_checked_and_replay(
            &mut fresh,
            EngineOptions {
                chain_break: ChainBreakPolicy::Refuse,
                compacted_index: 0,
            },
            |rec, live| {
                assert!(live);
                seen_live.push((rec.index, rec.data.len()));
                ControlFlow::Continue(())
            },
        )
        .unwrap()
        .unwrap();
    }
    assert_eq!(seen_live.len(), 10);
    assert_eq!(seen_live[0], (1, payload_len));
    assert_eq!(seen_live[9], (10, payload_len));
    // Single pass reads slot 0 (~4 MiB, with zero re-reads across 1 MiB window boundaries)
    // plus verifies unused slot 1 (~4 MiB) and 4 KiB headers.
    assert!(
        fresh.read_bytes <= 2 * seg_len + 4 * crate::frame::BLOCK_U64,
        "expected single-pass scan without window re-reads, read {} bytes",
        fresh.read_bytes
    );

    // 3) Dirtying unused slot 1 so `prepare_all` must clear all 4 chunks of 1 MiB:
    //    uses `write_staged` for the chunks + 1 `sync_slot` instead of 4 `write_durable`s.
    {
        let img = fresh.inner.image_mut(1).unwrap();
        img[BLOCK] = 1;
        img[BLOCK + (1 << 20)] = 2;
        img[BLOCK + (2 << 20)] = 3;
        img[BLOCK + (3 << 20)] = 4;
    }
    fresh.durable = 0;
    fresh.staged = 0;
    fresh.syncs = 0;
    {
        let _eng = WalEngine::open(&mut fresh, EngineOptions::default()).unwrap();
    }
    assert_eq!(fresh.durable, 0, "prep chunks must use write_staged");
    assert_eq!(fresh.staged, 4, "all 4 dirty 1 MiB chunks staged");
    assert_eq!(fresh.syncs, 1, "single sync_slot barrier for whole segment");
}

#[test]
fn batch_buf_push_with_encodes_checks_limit_and_rolls_back() {
    let mut batch = BatchBuf::new();
    // Exact limit boundary (`data_len == max_record_len`) succeeds.
    assert_eq!(
        batch.push_with::<()>(WalRecordKind::Entry, 5, |buf| {
            buf.extend_from_slice(b"alpha");
            Ok(())
        }),
        Ok(true)
    );
    assert_eq!(batch.records(), 1);
    let after_first = batch.as_bytes().len();

    // Exceeding `max_record_len` returns `Ok(false)` and rolls back `bytes`.
    assert_eq!(
        batch.push_with::<()>(WalRecordKind::Entry, 5, |buf| {
            buf.extend_from_slice(b"beta12");
            Ok(())
        }),
        Ok(false)
    );
    assert_eq!(batch.records(), 1);
    assert_eq!(batch.as_bytes().len(), after_first);

    // Second record starts at non-zero offset (`start > 0`), exercising `start + RECORD_PREFIX_LEN`.
    assert_eq!(
        batch.push_with::<()>(WalRecordKind::Entry, 16, |buf| {
            buf.extend_from_slice(b"beta");
            Ok(())
        }),
        Ok(true)
    );
    assert_eq!(batch.records(), 2);
    let after_second = batch.as_bytes().len();

    // Encoder error rolls back partial payload bytes and preserves `records`.
    assert_eq!(
        batch.push_with(WalRecordKind::Entry, 16, |buf| {
            buf.extend_from_slice(b"partial");
            Err("encode failed")
        }),
        Err("encode failed")
    );
    assert_eq!(batch.records(), 2);
    assert_eq!(batch.as_bytes().len(), after_second);

    // Output matches `BatchBuf::push` byte-for-byte and decodes cleanly.
    let mut expected = BatchBuf::new();
    assert!(expected.push(WalRecordKind::Entry, b"alpha"));
    assert!(expected.push(WalRecordKind::Entry, b"beta"));
    assert_eq!(batch.as_bytes(), expected.as_bytes());
    let decoded: Vec<(WalRecordKind, Vec<u8>)> = crate::frame::Records::new(batch.as_bytes(), 1)
        .map(|r| (r.kind, r.data.to_vec()))
        .collect();
    assert_eq!(
        decoded,
        vec![
            (WalRecordKind::Entry, b"alpha".to_vec()),
            (WalRecordKind::Entry, b"beta".to_vec()),
        ]
    );
}

#[test]
fn is_all_zero_checks_aligned_chunks_and_trailing_remainder_bytes() {
    use crate::engine::is_all_zero;

    assert!(is_all_zero(&[]));
    for len in [1usize, 3, 7, 8, 9, 11, 16, 19] {
        let mut buf = vec![0u8; len];
        assert!(is_all_zero(&buf), "all-zero len={len}");
        for pos in 0..len {
            buf[pos] = 1;
            assert!(!is_all_zero(&buf), "non-zero at pos={pos} len={len}");
            buf[pos] = 0;
        }
    }
}

#[test]
fn activation_refuses_and_poisons_when_target_header_block_is_non_zero() {
    use std::cell::Cell;
    use std::rc::Rc;

    struct DirtyHeaderStore {
        inner: MemStore,
        corrupt_slot0: Rc<Cell<bool>>,
    }
    impl BlockStore for DirtyHeaderStore {
        fn geometry(&self) -> Geometry {
            self.inner.geometry()
        }
        fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> crate::Result<()> {
            self.inner.read_at(slot, offset, buf)?;
            if self.corrupt_slot0.get() && slot == 0 && offset == 0 {
                if let Some(first) = buf.first_mut() {
                    *first = 0xAA;
                }
            }
            Ok(())
        }
        fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> crate::Result<()> {
            self.inner.write_durable(slot, offset, data)
        }
    }

    let corrupt_slot0 = Rc::new(Cell::new(false));
    let store = DirtyHeaderStore {
        inner: mem(16 << 10, 3),
        corrupt_slot0: Rc::clone(&corrupt_slot0),
    };
    let mut eng = WalEngine::open(store, EngineOptions::default()).unwrap();
    let writes_before = eng.store().inner.writes();
    corrupt_slot0.set(true);

    let mut batch = BatchBuf::new();
    assert!(batch.push(WalRecordKind::Entry, b"entry"));
    let err = eng.commit(&batch).unwrap_err();
    assert_eq!(err.kind(), WalErrorKind::Corrupt);
    assert_eq!(eng.store().inner.writes(), writes_before);

    // Engine must stay poisoned on subsequent commits.
    let second = eng.commit(&batch).unwrap_err();
    assert_eq!(second.kind(), WalErrorKind::Poisoned);
}
