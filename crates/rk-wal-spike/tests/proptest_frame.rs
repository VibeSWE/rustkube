//! Deterministic property tests for the on-disk WAL format (`panic = "abort"`: a panic while
//! decoding a segment image is a node that cannot restart).
//!
//! * **Frames** (`frame`): every encoded frame round-trips with its records; arbitrary bytes
//!   under arbitrary expectations never panic in `decode_frame`, `Records`,
//!   `classify_segment_header` or `split_frame_payload`; a queue split at the frame cap
//!   reassembles to the original records and never exceeds the cap except for a lone record.
//! * **Recovery** (`recovery`): a segment truncated at any byte, or with any single byte
//!   flipped, recovers to a **prefix** of what was written (never a reordered, skipped or
//!   invented record); a flip inside the 52 meaningful header bytes is always a chain break.
//!
//! Runs are deterministic (fixed RNG seed unless `PROPTEST_RNG_SEED` is set, no regression
//! files); `PROPTEST_CASES` scales every suite.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use rk_wal_spike::frame::{
    BLOCK, Expect, FRAME_HEADER_LEN, Records, SEGMENT_HEADER_LEN, SegmentHeader,
    classify_segment_header, decode_frame, encode_frame, encode_segment_header, frame_len_for,
    push_record, split_frame_payload,
};
use rk_wal_spike::recover_images;

/// Seed used when `PROPTEST_RNG_SEED` is not set.
const SEED: u64 = 0x5eed_0001_2026_1203;

fn cfg(div: u32) -> ProptestConfig {
    let base = ProptestConfig::default();
    ProptestConfig {
        cases: (base.cases / div).max(1),
        failure_persistence: None,
        rng_seed: match base.rng_seed {
            RngSeed::Random => RngSeed::Fixed(SEED),
            fixed => fixed,
        },
        ..base
    }
}

fn records(max_n: usize, max_len: usize) -> impl Strategy<Value = Vec<Vec<u8>>> {
    prop::collection::vec(prop::collection::vec(any::<u8>(), 0..max_len), 0..max_n)
}

fn payload_of(recs: &[Vec<u8>]) -> Vec<u8> {
    let mut p = Vec::new();
    for r in recs {
        push_record(&mut p, r).unwrap();
    }
    p
}

/// Builds a segment image: header + one frame per record batch. Returns image and records in
/// index order.
fn build(batches: &[Vec<Vec<u8>>], spare_blocks: usize) -> (Vec<u8>, Vec<Vec<u8>>) {
    let body: usize = batches
        .iter()
        .map(|b| frame_len_for(payload_of(b).len()).unwrap())
        .sum();
    let len = BLOCK + body + spare_blocks * BLOCK;
    let mut img = vec![0u8; len];
    let h = SegmentHeader {
        epoch: 3,
        slot: 0,
        base_seq: 10,
        base_index: 100,
        segment_len: len as u64,
    };
    encode_segment_header(&mut img[..BLOCK], &h);
    let (mut off, mut seq, mut idx) = (BLOCK, 10u64, 100u64);
    let mut all = Vec::new();
    for b in batches {
        let p = payload_of(b);
        off += encode_frame(&mut img[off..], 3, seq, idx, b.len() as u32, &p).unwrap();
        seq += 1;
        idx += b.len() as u64;
        all.extend(b.iter().cloned());
    }
    (img, all)
}

fn assert_prefix(got: &[(u64, Vec<u8>)], written: &[Vec<u8>]) {
    assert!(got.len() <= written.len());
    for (k, (i, r)) in got.iter().enumerate() {
        assert_eq!(*i, 100 + k as u64);
        assert_eq!(r, &written[k]);
    }
}

proptest! {
    #![proptest_config(cfg(1))]

    #[test]
    fn frame_round_trips(
        recs in records(12, 700),
        epoch in 1u64..u64::MAX,
        seq in 1u64..u64::MAX,
        index in 1u64..(u64::MAX / 2),
        dirt in any::<u8>(),
    ) {
        let p = payload_of(&recs);
        let n = frame_len_for(p.len()).unwrap();
        let mut buf = vec![dirt; n + BLOCK];
        prop_assert_eq!(encode_frame(&mut buf, epoch, seq, index, recs.len() as u32, &p), Some(n));
        prop_assert!(buf[FRAME_HEADER_LEN + p.len()..n].iter().all(|&b| b == 0));
        let (h, payload) = decode_frame(&buf, Expect { epoch, seq, index }).unwrap();
        prop_assert_eq!(h.frame_len as usize, n);
        let got: Vec<&[u8]> = Records::new(payload).collect();
        let want: Vec<&[u8]> = recs.iter().map(Vec::as_slice).collect();
        prop_assert_eq!(got, want);
    }

    #[test]
    fn arbitrary_bytes_never_panic(
        bytes in prop::collection::vec(any::<u8>(), 0..3 * BLOCK),
        magic in any::<bool>(),
        epoch in any::<u64>(),
        seq in any::<u64>(),
        index in any::<u64>(),
        cap in 0usize..(2 * BLOCK),
    ) {
        let mut bytes = bytes;
        if magic && bytes.len() >= 8 {
            // Steer half the cases past the magic/version checks into the length/CRC logic.
            bytes[..4].copy_from_slice(b"RKWF");
            bytes[4] = 1;
            bytes[6..8].copy_from_slice(&48u16.to_le_bytes());
        }
        #[allow(clippy::let_underscore_must_use)]
        {
            let _ = decode_frame(&bytes, Expect { epoch, seq, index });
            let _ = Records::new(&bytes).count();
            let _ = classify_segment_header(&bytes);
            let _ = split_frame_payload(&bytes, cap);
            let _ = recover_images(&[&bytes]);
        }
    }

    #[test]
    fn split_reassembles_and_respects_cap(
        recs in records(24, 3000).prop_filter("non-empty", |r| !r.is_empty()),
        cap in 4usize..(16 * 1024),
    ) {
        let p = payload_of(&recs);
        let mut rest = &p[..];
        let mut out: Vec<Vec<u8>> = Vec::new();
        while !rest.is_empty() {
            let (bytes, n) = split_frame_payload(rest, cap).unwrap();
            prop_assert!(n >= 1);
            prop_assert!(bytes <= cap || n == 1, "only a lone record may exceed the cap");
            let (chunk, tail) = rest.split_at(bytes);
            let got: Vec<Vec<u8>> = Records::new(chunk).map(<[u8]>::to_vec).collect();
            prop_assert_eq!(got.len(), n as usize);
            out.extend(got);
            rest = tail;
        }
        prop_assert_eq!(out, recs);
    }

    #[test]
    fn truncated_segment_recovers_a_prefix(
        batches in prop::collection::vec(records(4, 2500), 1..6),
        cut in any::<prop::sample::Index>(),
    ) {
        let (img, written) = build(&batches, 1);
        let at = BLOCK + cut.index(img.len() - BLOCK + 1);
        // Recovery over a short image: the header claims the full length, so it is refused as
        // a self-inconsistent header (chain break) — never a panic, never invented records.
        let r = recover_images(&[&img[..at]]);
        prop_assert!(r.chain_break || at == img.len());
        assert_prefix(&r.records, &written);
        // A torn tail (bytes after `at` never reached media) at full length: a prefix.
        let mut torn = img.clone();
        torn[at..].fill(0);
        let r = recover_images(&[&torn]);
        prop_assert!(!r.chain_break);
        assert_prefix(&r.records, &written);
    }

    #[test]
    fn single_byte_flip_recovers_a_prefix_and_header_flip_breaks_chain(
        batches in prop::collection::vec(records(4, 2500), 1..6),
        pos in any::<prop::sample::Index>(),
        mask in 1u8..=255,
    ) {
        let (mut img, written) = build(&batches, 0);
        let at = pos.index(img.len());
        img[at] ^= mask;
        let r = recover_images(&[&img]);
        if at < SEGMENT_HEADER_LEN {
            prop_assert!(r.chain_break, "header corruption must never read as a clean end");
        }
        assert_prefix(&r.records, &written);
    }
}
