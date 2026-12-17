//! Zero-allocation steady state (AGENTS.md template 5): after warm-up, CRC32C, frame encode /
//! decode, record iteration, batch reuse, [`WalEngine::commit`] (including segment rotation and
//! compaction-gated recycling), [`WalEngine::replay`] and the public group-commit API
//! ([`Wal::append`] / [`Wal::append_many`], with rotation, recycling and sparse frames
//! `> 64 KiB` that the scratch hysteresis keeps) perform **no** heap allocation. A
//! `RingFull` → advance → retry round trip allocates exactly one boxed (8-byte) cold error per
//! rejected caller and nothing else: no buffer is dropped or regrown and the released index is
//! reused.
//!
//! The allocation counter is thread-local, so libtest's harness thread (and any other
//! concurrently running test) cannot pollute measurements. `rk-wal` has no background worker
//! thread, so measuring allocations on the calling thread covers the full API.

#![allow(clippy::cast_possible_truncation)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ops::ControlFlow;

use rk_wal::device::{SegmentName, parse_segment_name};
use rk_wal::frame::{
    Expect, Records, SegmentHeader, decode_frame, decode_segment_header, decode_successor,
    encode_frame, encode_segment_header, split_frame_payload,
};
use rk_wal::{
    BLOCK, BatchBuf, EngineOptions, Geometry, MemStore, Wal, WalEngine, WalErrorKind,
    WalRecordKind, crc32c, crc32c_append,
};

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
}

/// `CountingAlloc`, counted per thread (libtest's harness thread and any other thread never
/// pollute the measurement).
struct CountingAlloc;

#[inline]
fn record() {
    if let Ok(()) = COUNTING.try_with(|on| {
        if on.get() {
            if let Ok(()) = ALLOCS.try_with(|c| c.set(c.get().saturating_add(1))) {}
        }
    }) {}
}

#[allow(unsafe_code)]
// SAFETY: forwards every call unchanged to `System`, which upholds the `GlobalAlloc` contract;
// the only extra work is a re-entrancy-safe per-thread TLS increment.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        record();
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.alloc(l) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        record();
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        record();
        // SAFETY: `p` was allocated by `System` (through this allocator) with layout `l`.
        unsafe { System.realloc(p, l, new_size) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: `p` was allocated by `System` (through this allocator) with layout `l`.
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: CountingAlloc = CountingAlloc;

struct CountingGuard;

impl CountingGuard {
    fn start() -> Self {
        ALLOCS.with(|c| c.set(0));
        COUNTING.with(|on| on.set(true));
        Self
    }
}

impl Drop for CountingGuard {
    fn drop(&mut self) {
        COUNTING.with(|on| on.set(false));
    }
}

fn allocs_during<R>(f: impl FnOnce() -> R) -> (usize, R) {
    let guard = CountingGuard::start();
    let r = f();
    let n = ALLOCS.with(Cell::get);
    drop(guard);
    (n, r)
}

fn assert_zero_allocs<R>(what: &str, f: impl FnOnce() -> R) -> R {
    let (n, r) = allocs_during(f);
    assert_eq!(n, 0, "{what}: {n} heap allocations in the steady state");
    r
}

#[test]
fn steady_state_hot_paths_do_not_allocate() {
    let (probe, v) = allocs_during(|| vec![1u8; 64]);
    std::hint::black_box(v);
    assert!(
        probe >= 1,
        "CountingAlloc must observe heap allocations on the current thread (saw {probe})"
    );
    codec_and_engine_steady_state();
    wal_public_api_steady_state();
}

/// One `Wal` round: mostly 3 KB appends, a 3-record `append_many` every 5th round, a sparse
/// 100 KiB record (a > 64 KiB frame) every 16th; the floor trails by 20 records.
fn wal_round(wal: &Wal<MemStore>, i: u32, small: &[u8], big: &[u8]) {
    let group: [(WalRecordKind, &[u8]); 3] = [
        (WalRecordKind::Entry, small),
        (WalRecordKind::HardState, &small[..100]),
        (WalRecordKind::Checkpoint, &small[..10]),
    ];
    let idx = if i.is_multiple_of(16) {
        wal.append(WalRecordKind::Entry, big)
    } else if i.is_multiple_of(5) {
        wal.append_many(&group).map(|(_, last)| last)
    } else {
        wal.append(WalRecordKind::Entry, small)
    };
    let idx = idx.unwrap();
    wal.advance_compacted_index(idx.saturating_sub(20)).unwrap();
}

/// Freezes the floor, appends (sparse large records keep recurring) until `RingFull`, then
/// raises the floor and retries the refused append. Returns `(allocations, RingFull errors)`
/// of the whole cycle.
fn wal_ring_full_cycle(wal: &Wal<MemStore>, small: &[u8], big: &[u8]) -> (usize, usize) {
    let mut refused = 0usize;
    let (n, ()) = allocs_during(|| {
        let mut i = 0u32;
        let rejected = loop {
            let rec = if i.is_multiple_of(16) { big } else { small };
            i += 1;
            match wal.append(WalRecordKind::Entry, rec) {
                Ok(_) => {}
                Err(e) if e.kind() == WalErrorKind::RingFull => {
                    refused += 1;
                    break rec;
                }
                Err(e) => panic!("append: {e}"),
            }
        };
        let durable = wal.durable_index();
        wal.advance_compacted_index(durable).unwrap();
        let idx = wal.append(WalRecordKind::Entry, rejected).unwrap();
        assert_eq!(
            idx,
            durable + 1,
            "the rejected index is released and reused"
        );
    });
    (n, refused)
}

fn wal_public_api_steady_state() {
    let store = MemStore::new(Geometry {
        segment_len: 256 * 1024,
        slots: 4,
    })
    .unwrap();
    let wal = Wal::open(store, EngineOptions::default()).unwrap();
    let small = vec![0x11u8; 3000];
    let big = vec![0x22u8; 100 * 1024];
    // Warm-up: grows both batch buffers and the frame buffer, visits every slot, and runs one
    // RingFull cycle.
    for i in 0..400 {
        wal_round(&wal, i, &small, &big);
    }
    let _ = wal_ring_full_cycle(&wal, &small, &big);
    let recycled = wal.engine_stats().recycled;
    assert!(recycled > 0, "warm-up must already recycle");
    assert_zero_allocs(
        "Wal::append / append_many (rotation + recycling + sparse > 64 KiB frames)",
        || {
            for i in 0..800 {
                wal_round(&wal, i, &small, &big);
            }
        },
    );
    assert!(
        wal.engine_stats().recycled > recycled + 4,
        "steady state recycles"
    );
    assert!(
        wal.with_engine(WalEngine::scratch_len) > 64 * 1024,
        "sparse frame buffer kept"
    );
    for _ in 0..3 {
        let (allocs, refused) = wal_ring_full_cycle(&wal, &small, &big);
        assert_eq!(refused, 1);
        assert_eq!(
            allocs, refused,
            "a RingFull round trip allocates only its boxed error"
        );
    }
    assert!(wal.stats().ring_full >= 4);
}

fn codec_and_engine_steady_state() {
    // --- CRC32C ---------------------------------------------------------------------------
    let data: Vec<u8> = (0..64 * 1024u32).map(|i| (i * 7) as u8).collect();
    let crc = assert_zero_allocs("crc32c", || {
        crc32c_append(crc32c(&data[..1000]), &data[1000..])
    });
    assert_eq!(crc, crc32c(&data));

    // --- segment-name parsing (open path) -------------------------------------------------
    // The canonical check used to build `format!("{slot:04}")`, one heap String per directory
    // entry; it now formats into a stack buffer.
    let names: [(&[u8], Option<SegmentName>); 6] = [
        (b"seg-0000.wal", Some(SegmentName::Slot(0))),
        (b"seg-0007.wal", Some(SegmentName::Slot(7))),
        (b"seg-12345.wal", Some(SegmentName::Slot(12345))),
        (b"seg-00005.wal", Some(SegmentName::NonCanonical)),
        (b"seg-00x0.wal", Some(SegmentName::NonCanonical)),
        (b"notes.txt", None),
    ];
    assert_zero_allocs("parse_segment_name", || {
        assert!(
            names
                .iter()
                .all(|(raw, want)| parse_segment_name(raw) == *want)
        );
    });

    // --- frame encode / decode / record iteration / batch reuse ----------------------------
    let mut batch = BatchBuf::with_capacity(16 * 1024);
    let mut frame = vec![0u8; 32 * 1024];
    let payloads: Vec<Vec<u8>> = (0..8usize).map(|i| vec![i as u8; 100 + i * 300]).collect();
    let total = assert_zero_allocs("encode/decode loop", || {
        let mut total = 0u64;
        for round in 0..50u64 {
            batch.reset();
            for p in &payloads {
                assert!(batch.push(WalRecordKind::Entry, p));
            }
            let (bytes, n) = split_frame_payload(batch.as_bytes(), 1 << 20).unwrap();
            let len =
                encode_frame(&mut frame, 3, round + 1, 10, n, &batch.as_bytes()[..bytes]).unwrap();
            let exp = Expect {
                epoch: 3,
                seq: round + 1,
                index: 10,
            };
            let (h, payload) = decode_frame(&frame[..len], exp).unwrap();
            let succ = decode_successor(&frame[..len], 3, round + 1).unwrap();
            assert_eq!(succ.seq, h.seq);
            for r in Records::new(payload, h.first_index) {
                total += r.data.len() as u64 + r.index;
            }
        }
        let mut seg_block = [0u8; BLOCK];
        let seg_hdr = SegmentHeader {
            epoch: 3,
            slot: 1,
            base_seq: 1,
            base_index: 10,
            segment_len: 64 * 1024,
        };
        encode_segment_header(&mut seg_block, &seg_hdr);
        for _ in 0..32 {
            let decoded = decode_segment_header(&seg_block).unwrap();
            total += decoded.base_index;
        }
        total
    });
    assert!(total > 0);

    // --- engine commit with rotation + recycling, then replay ------------------------------
    let store = MemStore::new(Geometry {
        segment_len: 64 * 1024,
        slots: 4,
    })
    .unwrap();
    let mut eng = WalEngine::open(store, EngineOptions::default()).unwrap();
    let mut b = BatchBuf::with_capacity(16 * 1024);
    let rec = vec![0x5Au8; 3000];
    let commit_round = |eng: &mut WalEngine<MemStore>, b: &mut BatchBuf, rounds: u32| {
        for _ in 0..rounds {
            b.reset();
            for _ in 0..3 {
                assert!(b.push(WalRecordKind::Entry, &rec));
            }
            eng.commit(b).unwrap();
            let d = eng.durable_index();
            eng.advance_compacted_index(d.saturating_sub(10)).unwrap();
        }
    };
    // Warm-up: grows the frame buffer and visits every slot once.
    commit_round(&mut eng, &mut b, 200);
    assert!(eng.stats().recycled > 0, "warm-up must already recycle");
    let recycled_before = eng.stats().recycled;
    assert_zero_allocs("engine.commit (rotation + recycling)", || {
        commit_round(&mut eng, &mut b, 400);
    });
    assert!(
        eng.stats().recycled > recycled_before + 10,
        "steady state recycles"
    );
    assert!(eng.store().images()[0].len() % BLOCK == 0);

    let first = eng.first_index();
    let last = eng.durable_index();
    let mut sum = 0u64;
    let st = assert_zero_allocs("engine.replay", || {
        eng.replay(first, last, |r| {
            sum = sum.wrapping_add(r.index ^ r.data.len() as u64);
            ControlFlow::Continue(())
        })
        .unwrap()
    });
    assert_eq!(st.records, last - first + 1);
    assert!(sum > 0);
}
