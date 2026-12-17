//! Deterministic property tests for the v2 on-disk format and the recovery contract.
//!
//! * every encoded frame round-trips with its typed records;
//! * arbitrary bytes under arbitrary expectations never panic in `decode_frame`, `Records`,
//!   `classify_segment_header`, `peek_frame_len` or `split_frame_payload`;
//! * a payload split at the frame cap reassembles to the original records and never exceeds
//!   the cap except for a lone record;
//! * a ring torn at any byte (zeroed suffix) or with any single bit flipped, reopened with the
//!   caller's real compaction floor, either recovers a **prefix** of what was committed that
//!   starts exactly where the original log started (or, when only compacted segments were
//!   lost, at or below `compacted + 1`) — never a reordered, skipped or invented record, and
//!   appending continues at exactly `durable_index + 1` — or is refused with
//!   `MissingPrefix` / `IndexRegression` **without modifying a byte**.
//!
//! Fixed RNG seed unless `PROPTEST_RNG_SEED` is set; no regression files; `PROPTEST_CASES`
//! scales every suite.

#![allow(clippy::cast_possible_truncation)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::ops::ControlFlow;

use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use rk_wal::frame::{
    Expect, Records, classify_segment_header, decode_frame, encode_frame, frame_len_for,
    peek_frame_len, split_frame_payload,
};
use rk_wal::{
    BatchBuf, ChainBreakPolicy, EngineOptions, Geometry, MemStore, WalEngine, WalErrorKind,
    WalRecordKind,
};

const SEED: u64 = 0x5eed_0002_2026_1203;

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

fn kind() -> impl Strategy<Value = WalRecordKind> {
    prop_oneof![
        Just(WalRecordKind::Entry),
        Just(WalRecordKind::HardState),
        Just(WalRecordKind::Checkpoint),
    ]
}

fn records(max_len: usize, max_n: usize) -> impl Strategy<Value = Vec<(WalRecordKind, Vec<u8>)>> {
    prop::collection::vec(
        (kind(), prop::collection::vec(any::<u8>(), 0..max_len)),
        1..max_n,
    )
}

proptest! {
    #![proptest_config(cfg(1))]

    /// Hardware CRC32C (pinned `crc32c` crate) == slicing-by-8 reference on random input,
    /// random seeds and random split points.
    #[test]
    fn crc32c_hardware_matches_software(data in prop::collection::vec(any::<u8>(), 0..5000), seed in any::<u32>(), cut in any::<prop::sample::Index>()) {
        prop_assert_eq!(rk_wal::crc32c_append(seed, &data), rk_wal::crc32c_append_soft(seed, &data));
        let at = cut.index(data.len() + 1);
        let (a, b) = data.split_at(at);
        prop_assert_eq!(
            rk_wal::crc32c_append(rk_wal::crc32c(a), b),
            rk_wal::crc32c_append_soft(rk_wal::crc32c_append_soft(0, a), b)
        );
    }

    #[test]
    fn frame_round_trip(recs in records(3000, 12), epoch in 1u64..u64::MAX, seq in 1u64..1 << 40, idx in 1u64..1 << 40) {
        let mut b = BatchBuf::new();
        for (k, d) in &recs {
            prop_assert!(b.push(*k, d));
        }
        let len = frame_len_for(b.as_bytes().len()).unwrap();
        let mut out = vec![0xCCu8; len + 100];
        let n = encode_frame(&mut out, epoch, seq, idx, b.records(), b.as_bytes()).unwrap();
        prop_assert_eq!(n, len);
        prop_assert_eq!(n % 4096, 0);
        prop_assert_eq!(peek_frame_len(&out), Some(n));
        let (h, payload) = decode_frame(&out, Expect { epoch, seq, index: idx }).unwrap();
        let got: Vec<_> = Records::new(payload, h.first_index).collect();
        prop_assert_eq!(got.len(), recs.len());
        for (i, (r, (k, d))) in got.iter().zip(&recs).enumerate() {
            prop_assert_eq!(r.index, idx + i as u64);
            prop_assert_eq!(r.kind, *k);
            prop_assert_eq!(r.data, &d[..]);
        }
    }

    #[test]
    fn arbitrary_bytes_never_panic(
        bytes in prop::collection::vec(any::<u8>(), 0..9000),
        epoch in any::<u64>(), seq in any::<u64>(), idx in any::<u64>(), cap in 0usize..5000,
    ) {
        let _ignored = decode_frame(&bytes, Expect { epoch, seq, index: idx });
        let _ignored = peek_frame_len(&bytes);
        let _ignored = classify_segment_header(&bytes);
        let mut it = Records::new(&bytes, idx);
        for _ in it.by_ref().take(10_000) {}
        let _ignored = it.is_malformed();
        let _ignored = split_frame_payload(&bytes, cap);
    }

    #[test]
    fn split_respects_the_cap(recs in records(2000, 40), cap in 1usize..6000) {
        let mut b = BatchBuf::new();
        for (k, d) in &recs {
            prop_assert!(b.push(*k, d));
        }
        let mut rest = b.as_bytes();
        let mut got = Vec::new();
        while !rest.is_empty() {
            let (bytes, n) = split_frame_payload(rest, cap).unwrap();
            prop_assert!(bytes <= cap || n == 1, "{bytes} > {cap} with {n} records");
            prop_assert!(n >= 1);
            let chunk = &rest[..bytes];
            let mut it = Records::new(chunk, 0);
            let parsed: Vec<_> = it.by_ref().map(|r| (r.kind, r.data.to_vec())).collect();
            prop_assert!(!it.is_malformed());
            prop_assert_eq!(parsed.len(), n as usize);
            got.extend(parsed);
            rest = &rest[bytes..];
        }
        prop_assert_eq!(got, recs);
    }
}

fn commit_all(
    eng: &mut WalEngine<MemStore>,
    batches: &[Vec<(WalRecordKind, Vec<u8>)>],
) -> Vec<(WalRecordKind, Vec<u8>)> {
    let mut log = Vec::new();
    for batch in batches {
        let mut b = BatchBuf::new();
        for (k, d) in batch {
            assert!(b.push(*k, d));
        }
        match eng.commit(&b) {
            Ok(_) => log.extend(batch.iter().cloned()),
            Err(e) if e.kind() == WalErrorKind::RingFull => {
                let d = eng.durable_index();
                eng.advance_compacted_index(d).unwrap();
                eng.commit(&b).unwrap();
                log.extend(batch.iter().cloned());
            }
            Err(e) => panic!("commit: {e}"),
        }
    }
    log
}

fn open<S: rk_wal::BlockStore>(
    store: S,
    policy: ChainBreakPolicy,
    compacted_index: u64,
) -> rk_wal::Result<WalEngine<S>> {
    WalEngine::open(
        store,
        EngineOptions {
            chain_break: policy,
            compacted_index,
        },
    )
}

proptest! {
    #![proptest_config(cfg(4))]

    #[test]
    fn torn_or_flipped_ring_recovers_a_prefix(
        batches in prop::collection::vec(records(2500, 5), 1..14),
        slot_pick in any::<prop::sample::Index>(),
        pos_pick in any::<prop::sample::Index>(),
        bit in 0u8..8,
        tear in any::<bool>(),
    ) {
        let geo = Geometry { segment_len: 32 * 1024, slots: 4 };
        let mut eng = open(MemStore::new(geo).unwrap(), ChainBreakPolicy::Refuse, 0).unwrap();
        let log = commit_all(&mut eng, &batches);
        let first = eng.first_index();
        let compacted = eng.compacted_index();
        let mut store = eng.into_store();
        let slot = slot_pick.index(4) as u32;
        let img = store.image_mut(slot).unwrap();
        let pos = pos_pick.index(img.len());
        if tear {
            img[pos..].fill(0);
        } else {
            img[pos] ^= 1 << bit;
        }
        let snapshot = store.images().to_vec();
        let outcome = match open(&mut store, ChainBreakPolicy::Refuse, compacted).err() {
            None => open(&mut store, ChainBreakPolicy::Refuse, compacted),
            Some(e) if e.kind() == WalErrorKind::Corrupt => {
                prop_assert_eq!(store.images(), &snapshot[..], "a refused open writes nothing");
                open(&mut store, ChainBreakPolicy::TruncateToPrefix, compacted)
            }
            Some(e) => Err(e),
        };
        let mut eng = match outcome {
            Ok(e) => e,
            Err(e) => {
                // Refusals that protect uncompacted history: nothing may have been modified.
                prop_assert!(
                    matches!(e.kind(), WalErrorKind::MissingPrefix | WalErrorKind::IndexRegression),
                    "unexpected open error {}", e
                );
                prop_assert_eq!(store.images(), &snapshot[..]);
                return Ok(());
            }
        };
        let durable = eng.durable_index();
        prop_assert!(durable as usize <= log.len());
        prop_assert_eq!(eng.next_index(), durable + 1);
        let start = eng.first_index();
        // The recovered log starts exactly where the original did — unless every record it
        // lost below `start` was compacted (a lost compacted segment, or a reset at the floor).
        prop_assert!(
            start == first || (start > first && start <= compacted + 1),
            "recovered first {start} vs original first {first} (compacted {compacted})"
        );
        let mut got = Vec::new();
        if durable >= start {
            eng.replay(start, u64::MAX, |r| {
                got.push((r.index, r.kind, r.data.to_vec()));
                ControlFlow::Continue(())
            })
            .unwrap();
        }
        for (i, (idx, k, d)) in got.iter().enumerate() {
            prop_assert_eq!(*idx, start + i as u64, "gap-free");
            let (ek, ed) = &log[(*idx - 1) as usize];
            prop_assert_eq!(k, ek);
            prop_assert_eq!(d, ed);
        }
        if durable >= start {
            prop_assert_eq!(got.len() as u64, durable - start + 1);
        }
        // Monotonic continuation after recovery.
        let mut b = BatchBuf::new();
        prop_assert!(b.push(WalRecordKind::Entry, b"after"));
        let info = match eng.commit(&b) {
            Ok(i) => i,
            Err(e) if e.kind() == WalErrorKind::RingFull => {
                eng.advance_compacted_index(durable).unwrap();
                eng.commit(&b).unwrap()
            }
            Err(e) => panic!("commit after recovery: {e}"),
        };
        prop_assert_eq!(info.first_index, durable + 1);
    }
}
