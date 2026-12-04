//! Deterministic unit + recovery tests (Tier-1, unprivileged, a few seconds), the Astra 6.2 /
//! DeepSeek 1017 audit regression tests, plus one `RK_WAL_SPIKE_BENCH=1`-gated
//! probe/benchmark smoke test. Property tests live in `tests/proptest_frame.rs`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::crc32c::{crc32c, crc32c_append};
use crate::frame::{
    BLOCK, Expect, FRAME_HEADER_LEN, FrameError, HeaderState, MAX_FRAME_BYTES, SegmentHeader,
    classify_segment_header, decode_frame, encode_frame, encode_segment_header, frame_len_for,
    max_single_record_len, push_record,
};
use crate::io::{
    AlignedBuf, FsKind, O_DSYNC_ONLY, SCRATCH_KEEP, SyncMode, fs_kind, has_nocow, prepare_wal_dir,
    segment_path,
};
use crate::probe::{
    PROBE_FILE_PREFIX, ProbeConfig, ProbeFile, ProbeOutcome, check_probe_preconditions,
    probe_sync_modes, select_mode,
};
use crate::recovery::{StopReason, recover_images, scan_segment};
use crate::stats::LatencyStats;
use crate::wal::{Wal, WalConfig, recover_dir};

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let base =
            std::env::var_os("RK_WAL_SPIKE_DIR").map_or_else(std::env::temp_dir, PathBuf::from);
        let p = base.join(format!(
            "rk-wal-spike-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn payload_of(records: &[&[u8]]) -> Vec<u8> {
    let mut p = Vec::new();
    for r in records {
        push_record(&mut p, r).unwrap();
    }
    p
}

/// Writes a segment image: header + `frames` (each a list of records) under `epoch`.
/// Returns the image and each frame's offset.
fn build_segment(
    img: &mut [u8],
    epoch: u64,
    base_seq: u64,
    base_index: u64,
    frames: &[&[&[u8]]],
) -> Vec<usize> {
    let h = SegmentHeader {
        epoch,
        slot: 0,
        base_seq,
        base_index,
        segment_len: img.len() as u64,
    };
    encode_segment_header(&mut img[..BLOCK], &h);
    let (mut off, mut seq, mut idx) = (BLOCK, base_seq, base_index);
    let mut offs = Vec::new();
    for recs in frames {
        let p = payload_of(recs);
        let n = encode_frame(&mut img[off..], epoch, seq, idx, recs.len() as u32, &p).unwrap();
        offs.push(off);
        off += n;
        seq += 1;
        idx += recs.len() as u64;
    }
    offs
}

// ---------------------------------------------------------------------------------------------
// CRC32C
// ---------------------------------------------------------------------------------------------

#[test]
fn crc32c_known_vectors() {
    // RFC 3720 §B.4 + the canonical check value.
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
    assert_eq!(crc32c(&[0xFFu8; 32]), 0x62A8_AB43);
    let inc: Vec<u8> = (0u8..32).collect();
    assert_eq!(crc32c(&inc), 0x46DD_794E);
    let dec: Vec<u8> = (0u8..32).rev().collect();
    assert_eq!(crc32c(&dec), 0x113F_DB5C);
    assert_eq!(crc32c(b""), 0);
}

#[test]
fn crc32c_append_is_concatenation() {
    let data: Vec<u8> = (0..1000u32).map(|i| (i * 31 % 251) as u8).collect();
    for split in [0, 1, 7, 8, 9, 63, 500, 999, 1000] {
        let (a, b) = data.split_at(split);
        assert_eq!(crc32c_append(crc32c(a), b), crc32c(&data), "split {split}");
    }
}

// ---------------------------------------------------------------------------------------------
// Frame format
// ---------------------------------------------------------------------------------------------

#[test]
fn frame_lengths_are_4k_aligned() {
    assert_eq!(frame_len_for(0), Some(BLOCK));
    assert_eq!(frame_len_for(BLOCK - FRAME_HEADER_LEN), Some(BLOCK));
    assert_eq!(frame_len_for(BLOCK - FRAME_HEADER_LEN + 1), Some(2 * BLOCK));
    assert_eq!(frame_len_for(1 << 20), Some((1 << 20) + BLOCK));
    // Malformed lengths overflow cleanly instead of wrapping/panicking (32-bit safety).
    assert_eq!(frame_len_for(usize::MAX), None);
    assert_eq!(crate::frame::align_up(usize::MAX - 1), None);
}

#[test]
fn frame_round_trip_and_padding_zeroed() {
    let recs: [&[u8]; 3] = [b"alpha", b"", &[7u8; 5000]];
    let p = payload_of(&recs);
    let mut buf = vec![0xEEu8; 3 * BLOCK];
    let n = encode_frame(&mut buf, 9, 42, 100, 3, &p).unwrap();
    assert_eq!(n, 2 * BLOCK);
    assert!(
        buf[FRAME_HEADER_LEN + p.len()..n].iter().all(|&b| b == 0),
        "padding zeroed"
    );
    let (h, payload) = decode_frame(
        &buf,
        Expect {
            epoch: 9,
            seq: 42,
            index: 100,
        },
    )
    .unwrap();
    assert_eq!(
        (h.epoch, h.seq, h.first_index, h.record_count),
        (9, 42, 100, 3)
    );
    let got: Vec<&[u8]> = crate::frame::Records::new(payload).collect();
    assert_eq!(got, recs);
}

#[test]
fn zero_block_is_clean_end_and_garbage_is_bad_magic() {
    let e = Expect {
        epoch: 1,
        seq: 1,
        index: 1,
    };
    assert_eq!(decode_frame(&[0u8; BLOCK], e), Err(FrameError::CleanEnd));
    let mut g = [0u8; BLOCK];
    g[10] = 1;
    assert_eq!(decode_frame(&g, e), Err(FrameError::BadMagic));
}

#[test]
fn bit_flips_in_header_or_payload_fail_crc() {
    let p = payload_of(&[b"hello world"]);
    let mut buf = vec![0u8; BLOCK];
    encode_frame(&mut buf, 1, 1, 1, 1, &p).unwrap();
    let e = Expect {
        epoch: 1,
        seq: 1,
        index: 1,
    };
    for at in [8usize, 16, 24, 36, FRAME_HEADER_LEN + 6] {
        let mut b = buf.clone();
        b[at] ^= 0x10;
        assert!(
            matches!(decode_frame(&b, e), Err(FrameError::BadCrc { .. })),
            "flip at {at} must fail CRC"
        );
    }
    // A flip inside the zero padding is outside the CRC'd region and harmless.
    let mut b = buf.clone();
    b[BLOCK - 1] ^= 1;
    assert!(decode_frame(&b, e).is_ok());
}

#[test]
fn crc_valid_but_malformed_records_rejected() {
    let mut p = payload_of(&[b"abc"]);
    p[0] = 200; // record length now runs past the payload
    let mut buf = vec![0u8; BLOCK];
    encode_frame(&mut buf, 1, 1, 1, 1, &p).unwrap();
    let e = Expect {
        epoch: 1,
        seq: 1,
        index: 1,
    };
    assert_eq!(decode_frame(&buf, e), Err(FrameError::BadRecords));
}

// ---------------------------------------------------------------------------------------------
// Segment scan: torn writes, truncation, epoch fencing
// ---------------------------------------------------------------------------------------------

#[test]
fn clean_segment_scans_to_clean_end() {
    let mut img = vec![0u8; 16 * BLOCK];
    let big = [3u8; 6000];
    build_segment(&mut img, 5, 10, 100, &[&[b"a", b"b"], &[&big], &[b"c"]]);
    let s = scan_segment(&img).unwrap();
    assert_eq!(s.frames.len(), 3);
    assert_eq!(s.stop, StopReason::Frame(FrameError::CleanEnd));
    assert_eq!(s.end_offset, BLOCK + BLOCK + 2 * BLOCK + BLOCK);
    assert_eq!(
        s.next,
        Expect {
            epoch: 5,
            seq: 13,
            index: 104
        }
    );
}

#[test]
fn truncated_trailing_frame_is_cut_at_its_start() {
    let mut img = vec![0u8; 16 * BLOCK];
    let big = [9u8; 3 * BLOCK];
    let offs = build_segment(&mut img, 1, 1, 1, &[&[b"x"], &[b"y"], &[&big]]);
    // File truncated (or a short image) in the middle of the 4-block last frame.
    let cut = &img[..offs[2] + BLOCK + 100];
    let s = scan_segment(cut).unwrap();
    assert_eq!(s.frames.len(), 2);
    assert_eq!(s.end_offset, offs[2]);
    assert!(matches!(
        s.stop,
        StopReason::Frame(FrameError::Truncated { .. })
    ));
}

#[test]
fn torn_multi_sector_frame_fails_crc_and_ends_log() {
    let mut img = vec![0u8; 16 * BLOCK];
    let big = [0x42u8; 2 * BLOCK + 100];
    let offs = build_segment(&mut img, 1, 1, 1, &[&[b"x"], &[&big], &[b"after"]]);
    // Power loss: the last 512-byte sector of the frame's payload never reached media.
    let torn = offs[1] + FRAME_HEADER_LEN + 4 + 2 * BLOCK - 512;
    img[torn..torn + 512].fill(0);
    let s = scan_segment(&img).unwrap();
    assert_eq!(
        s.frames.len(),
        1,
        "log ends at the torn frame, the later frame is not reachable"
    );
    assert_eq!(s.end_offset, offs[1]);
    assert!(matches!(
        s.stop,
        StopReason::Frame(FrameError::BadCrc { .. })
    ));
}

#[test]
fn recycled_segment_fences_valid_crc_frames_from_prior_epoch() {
    let mut img = vec![0u8; 16 * BLOCK];
    // Life 1 (epoch 7): five frames.
    let old = build_segment(
        &mut img,
        7,
        1,
        1,
        &[&[b"o1"], &[b"o2"], &[b"o3"], &[b"o4"], &[b"o5"]],
    );
    // Life 2 (epoch 8): slot recycled, header rewritten, two new frames overwrite o1/o2 only.
    build_segment(&mut img, 8, 50, 90, &[&[b"n1"], &[b"n2"]]);
    // o3 is still a perfectly CRC-valid frame from epoch 7 ...
    assert!(
        decode_frame(
            &img[old[2]..],
            Expect {
                epoch: 7,
                seq: 3,
                index: 3
            }
        )
        .is_ok()
    );
    // ... but the scan fences it by epoch, not by CRC.
    let s = scan_segment(&img).unwrap();
    assert_eq!(s.frames.len(), 2);
    assert_eq!(s.end_offset, old[2]);
    assert_eq!(
        s.stop,
        StopReason::Frame(FrameError::StaleEpoch {
            found: 7,
            expected: 8
        })
    );
    let r = recover_images(&[&img]);
    let recs: Vec<_> = r.records.iter().map(|(i, b)| (*i, b.as_slice())).collect();
    assert_eq!(recs, vec![(90, &b"n1"[..]), (91, &b"n2"[..])]);
    assert_eq!((r.next_seq, r.next_index, r.max_epoch), (52, 92, 8));
}

#[test]
fn stale_frame_with_same_epoch_but_wrong_seq_or_index_rejected() {
    let mut img = vec![0u8; 8 * BLOCK];
    let offs = build_segment(&mut img, 3, 1, 1, &[&[b"a"], &[b"b"]]);
    // Re-encode frame 2 with a skipped seq.
    let p = payload_of(&[b"b"]);
    encode_frame(&mut img[offs[1]..], 3, 3, 2, 1, &p).unwrap();
    let s = scan_segment(&img).unwrap();
    assert_eq!(
        s.stop,
        StopReason::Frame(FrameError::SeqMismatch {
            found: 3,
            expected: 2
        })
    );
    // And with the right seq but a gap in record indexes.
    encode_frame(&mut img[offs[1]..], 3, 2, 5, 1, &p).unwrap();
    let s = scan_segment(&img).unwrap();
    assert_eq!(
        s.stop,
        StopReason::Frame(FrameError::IndexMismatch {
            found: 5,
            expected: 2
        })
    );
}

#[test]
fn corrupt_segment_header_is_chain_break_not_unused_slot() {
    let mut img = vec![0u8; 4 * BLOCK];
    build_segment(&mut img, 1, 1, 1, &[&[b"a"]]);
    img[10] ^= 1;
    assert!(scan_segment(&img).is_none());
    assert_eq!(classify_segment_header(&img), HeaderState::Corrupt);
    let r = recover_images(&[&img]);
    assert!(
        r.chain_break,
        "a bit flip in block 0 must never read as a clean end"
    );
    assert_eq!(r.corrupt_headers, 1);
    // An all-zero block 0 is a genuinely unused slot.
    let zero = vec![0u8; 4 * BLOCK];
    assert_eq!(classify_segment_header(&zero), HeaderState::Unused);
    let r = recover_images(&[&zero]);
    assert!(!r.chain_break);
    assert_eq!((r.next_seq, r.next_index), (1, 1));
}

#[test]
fn multi_segment_recovery_orders_by_epoch_and_detects_chain_break() {
    let mut s0 = vec![0u8; 4 * BLOCK]; // slot 0 recycled last: epoch 3
    let mut s1 = vec![0u8; 4 * BLOCK]; // slot 1: epoch 2
    let mut s2 = vec![0u8; 4 * BLOCK]; // slot 2: epoch 1 (oldest)
    build_segment(&mut s2, 1, 1, 1, &[&[b"a", b"b"], &[b"c"]]);
    build_segment(&mut s1, 2, 3, 4, &[&[b"d"]]);
    build_segment(&mut s0, 3, 4, 5, &[&[b"e", b"f"]]);
    let r = recover_images(&[&s0, &s1, &s2]);
    let idx: Vec<u64> = r.records.iter().map(|(i, _)| *i).collect();
    assert_eq!(idx, vec![1, 2, 3, 4, 5, 6]);
    assert!(!r.chain_break);
    assert_eq!(
        (r.next_seq, r.next_index, r.max_epoch, r.newest_slot),
        (5, 7, 3, Some(0))
    );

    // Ring wrapped: the oldest segment was recycled, the log starts at the next-oldest.
    let r = recover_images(&[&s0, &s1]);
    assert_eq!(r.records.first().map(|(i, _)| *i), Some(4));

    // Lost suffix: segment 2 ends early (corruption) so segment 3 no longer chains.
    let mut s1_short = vec![0u8; 4 * BLOCK];
    build_segment(&mut s1_short, 2, 3, 4, &[]);
    let r = recover_images(&[&s0, &s1_short, &s2]);
    assert!(r.chain_break);
    assert_eq!(r.records.len(), 3);
    assert_eq!(
        r.max_epoch, 3,
        "new activations must still exceed every epoch on disk"
    );
}

// ---------------------------------------------------------------------------------------------
// Group-commit WAL on real files
// ---------------------------------------------------------------------------------------------

fn small_cfg(dir: &Path) -> WalConfig {
    WalConfig {
        dir: dir.to_path_buf(),
        segment_len: 64 << 10,
        segments: 3,
        mode: SyncMode::BufferedFdatasync,
        nocow: true,
    }
}

#[test]
fn concurrent_group_commit_is_gap_free_and_recoverable() {
    let td = TempDir::new("gc");
    let cfg = small_cfg(td.path());
    let wal = Wal::open(&cfg).unwrap();
    let written: Vec<(u64, Vec<u8>)> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..8u8)
            .map(|t| {
                let wal = &wal;
                s.spawn(move || {
                    (0..25u8)
                        .map(|i| {
                            let rec = vec![t; 1 + usize::from(i) * 7];
                            (wal.append(&rec).unwrap(), rec)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    let by_idx: BTreeMap<u64, Vec<u8>> = written.into_iter().collect();
    assert_eq!(
        by_idx.keys().copied().collect::<Vec<_>>(),
        (1..=200).collect::<Vec<_>>()
    );
    let st = wal.stats();
    assert_eq!(st.records, 200);
    assert!(st.batches >= 1 && st.batches <= 200);
    drop(wal);

    // The 3 × 64 KiB ring wrapped: recovery yields a contiguous suffix ending at 200 whose
    // bytes match what each append returned.
    let r = recover_dir(td.path(), cfg.segments).unwrap();
    assert!(!r.chain_break);
    assert_eq!(r.next_index, 201);
    let first = r.records.first().map(|(i, _)| *i).unwrap();
    for (k, (i, rec)) in r.records.iter().enumerate() {
        assert_eq!(*i, first + k as u64);
        assert_eq!(Some(rec), by_idx.get(i));
    }
}

#[test]
fn reopen_seals_tail_and_torn_tail_is_truncated() {
    let td = TempDir::new("reopen");
    let cfg = small_cfg(td.path());
    {
        let wal = Wal::open(&cfg).unwrap();
        for i in 0..5u8 {
            assert_eq!(wal.append(&[i; 100]).unwrap(), u64::from(i) + 1);
        }
    }
    // Crash damage: flip one payload byte in the last frame (index 5) of slot 0.
    let p = segment_path(td.path(), 0);
    let mut img = std::fs::read(&p).unwrap();
    img[BLOCK + 4 * BLOCK + FRAME_HEADER_LEN + 10] ^= 0xFF;
    std::fs::write(&p, &img).unwrap();

    let (wal, r) = Wal::open_with_records(&cfg).unwrap();
    assert_eq!(
        r.records.len(),
        4,
        "torn frame and everything after it dropped"
    );
    assert!(
        wal.recovered().records.is_empty(),
        "the writer keeps a summary only"
    );
    assert_eq!(wal.recovered().record_count, 4);
    assert!(matches!(
        r.tail_stop,
        Some(StopReason::Frame(FrameError::BadCrc { .. }))
    ));
    assert_eq!((r.newest_slot, r.next_index), (Some(0), 5));
    // The writer sealed slot 0 and resumed in slot 1 with a fresh epoch.
    assert_eq!(wal.append(b"post-crash").unwrap(), 5);
    drop(wal);
    let r = recover_dir(td.path(), cfg.segments).unwrap();
    assert!(!r.chain_break);
    assert_eq!(r.newest_slot, Some(1));
    assert_eq!(r.max_epoch, 2);
    assert_eq!(
        r.records.last().map(|(i, b)| (*i, b.as_slice())),
        Some((5, &b"post-crash"[..]))
    );
}

#[test]
fn oversized_record_is_rejected_not_written() {
    let td = TempDir::new("big");
    let wal = Wal::open(&small_cfg(td.path())).unwrap();
    assert!(wal.append(&vec![0u8; 64 << 10]).is_err());
}

#[test]
fn invalid_config_rejected_including_oversized_segments() {
    let td = TempDir::new("cfg-big");
    let mut cfg = small_cfg(td.path());
    cfg.segment_len = crate::frame::MAX_SEGMENT_LEN + BLOCK as u64;
    assert_eq!(
        Wal::open(&cfg).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
}

#[test]
fn invalid_config_rejected() {
    let td = TempDir::new("cfg");
    let mut cfg = small_cfg(td.path());
    cfg.segments = 1;
    assert!(Wal::open(&cfg).is_err());
    cfg.segments = 2;
    cfg.segment_len = 5000;
    assert!(Wal::open(&cfg).is_err());
}

// ---------------------------------------------------------------------------------------------
// I/O plumbing
// ---------------------------------------------------------------------------------------------

#[test]
fn aligned_buf_is_block_aligned_and_survives_moves() {
    let mut v = Vec::new();
    for len in [1, BLOCK, BLOCK + 1, 3 * BLOCK] {
        v.push(AlignedBuf::zeroed(len));
    }
    for b in &mut v {
        assert_eq!(b.as_slice().as_ptr().align_offset(BLOCK), 0);
        assert_eq!(b.len() % BLOCK, 0);
        b.ensure(9 * BLOCK).unwrap();
        assert_eq!(b.as_mut_slice().as_ptr().align_offset(BLOCK), 0);
        assert!(b.len() >= 9 * BLOCK);
    }
}

#[test]
fn o_dsync_is_not_o_sync() {
    use rustix::fs::{Mode, OFlags};
    let td = TempDir::new("dsync");
    let p = td.path().join("f");
    std::fs::write(&p, b"x").unwrap();
    // Our constant is exactly the Linux O_DSYNC bit and never the __O_SYNC bit, regardless of
    // what rustix's own `DSYNC` constant carries in a given release.
    #[cfg(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    ))]
    assert_eq!(O_DSYNC_ONLY.bits(), 0o10000);
    assert_eq!(
        O_DSYNC_ONLY.bits() & 0o4000000,
        0,
        "must not carry __O_SYNC"
    );
    let fd = rustix::fs::open(&p, OFlags::RDWR | O_DSYNC_ONLY, Mode::empty()).unwrap();
    let fl = rustix::fs::fcntl_getfl(&fd).unwrap().bits();
    assert_ne!(fl & 0o10000, 0, "O_DSYNC set");
    assert_eq!(fl & 0o4000000, 0, "__O_SYNC (full O_SYNC) must not be set");
}

#[test]
fn nocow_setup_is_graceful_on_any_filesystem() {
    let td = TempDir::new("nocow");
    let info = prepare_wal_dir(&td.path().join("wal"), true).unwrap();
    let f = std::fs::File::open(td.path().join("wal")).unwrap();
    if info.nocow.effective() {
        assert_eq!(has_nocow(&f), Some(true));
    }
    let off = prepare_wal_dir(&td.path().join("cow"), false).unwrap();
    assert_eq!(off.nocow.label(), "off");
}

#[test]
fn latency_percentiles_nearest_rank() {
    let mut s: Vec<u64> = (1..=100).rev().collect();
    let st = LatencyStats::from_samples(&mut s);
    assert_eq!(
        (st.p50, st.p95, st.p99, st.max, st.mean, st.count),
        (50, 95, 99, 100, 50, 100)
    );
    assert_eq!(LatencyStats::from_samples(&mut []).count, 0);
    assert_eq!(format!("{}", crate::stats::Ms(1_234_567)), "1.234");
}

// ---------------------------------------------------------------------------------------------
// Sync-mode probe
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
    use SyncMode::*;
    // Within the 15 % band → preference order wins (FUA).
    let r = [
        (DirectRwfDsync, durable(1_100, 2_000)),
        (DirectODsync, durable(1_000, 2_000)),
        (DirectFdatasync, durable(3_000, 9_000)),
        (BufferedFdatasync, durable(3_500, 9_000)),
    ];
    assert_eq!(select_mode(&r, 15), Some(DirectRwfDsync));
    // Clear winner outside the band.
    let r = [
        (DirectRwfDsync, durable(5_000, 6_000)),
        (DirectFdatasync, durable(1_000, 2_000)),
    ];
    assert_eq!(select_mode(&r, 15), Some(DirectFdatasync));
    // In the p50 band but a fat tail (> 2× best p99) → not a candidate.
    let r = [
        (DirectRwfDsync, durable(1_050, 50_000)),
        (DirectODsync, durable(1_000, 2_000)),
    ];
    assert_eq!(select_mode(&r, 15), Some(DirectODsync));
    // O_DIRECT rejected (tmpfs/overlay): buffered fallback.
    let r = [
        (DirectRwfDsync, ProbeOutcome::OpenRejected(22)),
        (DirectODsync, ProbeOutcome::OpenRejected(22)),
        (DirectFdatasync, ProbeOutcome::OpenRejected(22)),
        (BufferedFdatasync, durable(10, 10)),
    ];
    assert_eq!(select_mode(&r, 15), Some(BufferedFdatasync));
    // Nothing durable → refuse to start.
    let r = [(BufferedFdatasync, ProbeOutcome::VerifyFailed)];
    assert_eq!(select_mode(&r, 15), None);
}

#[test]
fn probe_runs_and_always_has_buffered_fallback() {
    let td = TempDir::new("probe");
    let cfg = ProbeConfig {
        warmup: 2,
        iterations: 8,
        tie_tolerance_pct: 15,
        // TMPDIR may be tmpfs on CI runners; this test checks the mechanics, not durability.
        allow_volatile: true,
    };
    let rep = probe_sync_modes(&td.path().join("wal"), true, &cfg).unwrap();
    assert_eq!(rep.results.len(), 4);
    assert!(matches!(
        rep.results[3],
        (SyncMode::BufferedFdatasync, ProbeOutcome::Durable(_))
    ));
    assert!(matches!(
        rep.results.iter().find(|(m, _)| *m == rep.selected),
        Some((_, ProbeOutcome::Durable(_)))
    ));
    assert_eq!(
        probe_leftovers(&td.path().join("wal")),
        0,
        "probe file removed"
    );
}

// ---------------------------------------------------------------------------------------------
// Gated benchmark smoke test (root/loopback volumes): RK_WAL_SPIKE_BENCH=1
// ---------------------------------------------------------------------------------------------

#[test]
fn bench_gated_probe_and_group_commit() {
    if std::env::var("RK_WAL_SPIKE_BENCH").as_deref() != Ok("1") {
        return;
    }
    let td = TempDir::new("bench");
    let fs = fs_kind(std::fs::File::open(td.path()).unwrap()).unwrap();
    assert!(
        !fs.is_volatile(),
        "RK_WAL_SPIKE_BENCH=1 must run on a real (non-tmpfs) volume; set RK_WAL_SPIKE_DIR"
    );
    let rep = probe_sync_modes(&td.path().join("probe"), true, &ProbeConfig::default()).unwrap();
    println!(
        "fs={} nocow_req={} dir_nocow={:?} selected={}",
        rep.dir.fs.label(),
        rep.dir.nocow.label(),
        rep.dir.dir_nocow,
        rep.selected.label()
    );
    for (m, o) in &rep.results {
        println!("probe {} {o:?}", m.label());
    }
    let mut cfg = WalConfig::new(td.path().join("wal"), rep.selected);
    cfg.segments = 2;
    let wal = Wal::open(&cfg).unwrap();
    println!(
        "wal fs={} nocow_effective={}",
        wal.dir_info().fs.label(),
        wal.dir_info().segments_nocow.label()
    );
    let rec = [0x11u8; 1024];
    let sparse = crate::bench::run_sparse(&wal, 200, &rec).unwrap();
    let burst = crate::bench::run_burst(&wal, 32, 25, &rec).unwrap();
    let big = vec![0x22u8; 64 << 10];
    let burst_big = crate::bench::run_burst(&wal, 32, 2, &big).unwrap();
    println!(
        "sparse {sparse}\nburst32 {burst}\nburst32x64KiB {burst_big}\nstats {:?}",
        wal.stats()
    );
}

// ---------------------------------------------------------------------------------------------
// Golden on-disk layout (the byte contract `rk-wal` must reproduce)
// ---------------------------------------------------------------------------------------------

#[test]
fn golden_frame_and_segment_header_bytes() {
    let p = payload_of(&[b"rk", b"wal"]);
    let mut f = vec![0xEEu8; BLOCK];
    assert_eq!(
        encode_frame(&mut f, 0x0102, 0x0304, 0x0506, 2, &p),
        Some(BLOCK)
    );
    assert_eq!(&f[0..4], b"RKWF");
    assert_eq!((f[4], f[5]), (1, 0));
    assert_eq!(&f[6..8], &48u16.to_le_bytes());
    assert_eq!(&f[8..16], &0x0102u64.to_le_bytes());
    assert_eq!(&f[16..24], &0x0304u64.to_le_bytes());
    assert_eq!(&f[24..32], &0x0506u64.to_le_bytes());
    assert_eq!(&f[32..36], &13u32.to_le_bytes()); // 4+2 + 4+3
    assert_eq!(&f[36..40], &2u32.to_le_bytes());
    assert_eq!(&f[40..44], &4096u32.to_le_bytes());
    assert_eq!(&f[48..61], b"\x02\0\0\0rk\x03\0\0\0wal");
    let crc = u32::from_le_bytes([f[44], f[45], f[46], f[47]]);
    assert_eq!(crc, crc32c_append(crc32c(&f[..44]), &f[48..61]));
    assert_eq!(crc, GOLDEN_FRAME_CRC);

    let mut s = vec![0xEEu8; BLOCK];
    let h = SegmentHeader {
        epoch: 7,
        slot: 3,
        base_seq: 11,
        base_index: 13,
        segment_len: 64 << 20,
    };
    encode_segment_header(&mut s, &h);
    assert_eq!(&s[0..4], b"RKWS");
    assert_eq!(&s[6..8], &52u16.to_le_bytes());
    assert_eq!(&s[40..48], &(64u64 << 20).to_le_bytes());
    assert!(s[52..].iter().all(|&b| b == 0));
    assert_eq!(
        u32::from_le_bytes([s[48], s[49], s[50], s[51]]),
        GOLDEN_SEGMENT_CRC
    );
    assert_eq!(crate::frame::decode_segment_header(&s), Some(h));
}

const GOLDEN_FRAME_CRC: u32 = 0xF3BC82A5;
const GOLDEN_SEGMENT_CRC: u32 = 0x57F8EF94;

// ---------------------------------------------------------------------------------------------
// Audit regression tests (Astra 6.2 REQUEST_CHANGES + DeepSeek 1017)
// ---------------------------------------------------------------------------------------------

/// Every file in `dir` with its bytes (segment snapshots for "nothing was modified" checks).
fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().unwrap().is_file())
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect()
}

fn probe_leftovers(dir: &Path) -> usize {
    std::fs::read_dir(dir).map_or(0, |rd| {
        rd.filter(|e| {
            e.as_ref()
                .is_ok_and(|e| e.file_name().to_string_lossy().starts_with(".rk-wal-probe"))
        })
        .count()
    })
}

fn write_n(cfg: &WalConfig, n: u8) {
    let wal = Wal::open(cfg).unwrap();
    for i in 0..n {
        wal.append(&[i; 300]).unwrap();
    }
}

#[test]
fn second_open_of_same_dir_fails_while_first_is_alive() {
    let td = TempDir::new("lock");
    let cfg = small_cfg(td.path());
    let first = Wal::open(&cfg).unwrap();
    assert_eq!(first.append(b"one").unwrap(), 1);
    let before = snapshot(td.path());
    let err = Wal::open(&cfg).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(
        snapshot(td.path()),
        before,
        "the refused opener touched nothing"
    );
    // The first writer keeps going; nobody double-acks index 1.
    assert_eq!(first.append(b"two").unwrap(), 2);
    drop(first);
    let (second, r) = Wal::open_with_records(&cfg).unwrap();
    assert_eq!(r.records.len(), 2);
    assert_eq!(second.append(b"three").unwrap(), 3);
}

#[test]
fn mismatched_segment_len_or_shrunk_ring_is_refused_and_data_preserved() {
    let td = TempDir::new("mismatch");
    let cfg = small_cfg(td.path());
    write_n(&cfg, 5);
    let before = snapshot(td.path());

    let mut bad = cfg.clone();
    bad.segment_len = 128 << 10;
    assert_eq!(
        Wal::open(&bad).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    let mut bad = cfg.clone();
    bad.segment_len = 32 << 10;
    assert_eq!(
        Wal::open(&bad).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    let mut shrunk = cfg.clone();
    shrunk.segments = 2; // seg-0002.wal exists on disk
    assert_eq!(
        Wal::open(&shrunk).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(
        snapshot(td.path()),
        before,
        "no segment deleted, recreated or rewritten"
    );

    // Every acknowledged record is still there with the right config ...
    let (wal, r) = Wal::open_with_records(&cfg).unwrap();
    let got: Vec<_> = r.records.iter().map(|(i, b)| (*i, b[0], b.len())).collect();
    assert_eq!(
        got,
        (1..=5u8)
            .map(|i| (u64::from(i), i - 1, 300))
            .collect::<Vec<_>>()
    );
    drop(wal);
    // ... and growing the ring only creates the missing slot.
    let mut grown = cfg.clone();
    grown.segments = 4;
    let wal = Wal::open(&grown).unwrap();
    assert!(segment_path(td.path(), 3).exists());
    assert_eq!(wal.append(b"next").unwrap(), 6);
}

#[test]
fn non_regular_symlinked_or_noncanonical_segments_are_refused() {
    let cfg_for = |td: &TempDir| small_cfg(td.path());
    // A symlink in a slot position (its target must never be opened for writing).
    let td = TempDir::new("symlink");
    let target = td.path().join("victim");
    std::fs::write(&target, vec![7u8; 64 << 10]).unwrap();
    std::os::unix::fs::symlink(&target, segment_path(td.path(), 1)).unwrap();
    assert_eq!(
        Wal::open(&cfg_for(&td)).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(std::fs::read(&target).unwrap(), vec![7u8; 64 << 10]);
    assert!(!segment_path(td.path(), 0).exists(), "nothing created");
    // A directory in a slot position.
    let td = TempDir::new("segdir");
    std::fs::create_dir(segment_path(td.path(), 0)).unwrap();
    assert_eq!(
        Wal::open(&cfg_for(&td)).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    // A non-canonical segment name.
    let td = TempDir::new("noncanon");
    std::fs::write(td.path().join("seg-1.wal"), vec![0u8; 64 << 10]).unwrap();
    assert_eq!(
        Wal::open(&cfg_for(&td)).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
}

#[test]
fn corrupt_newest_header_sets_chain_break_and_open_refuses_without_writing() {
    let td = TempDir::new("hdrflip");
    let cfg = small_cfg(td.path());
    write_n(&cfg, 3); // slot 0, epoch 1
    {
        // Second life: seals slot 0, activates slot 1 (epoch 2) — slot 1 is now newest.
        let wal = Wal::open(&cfg).unwrap();
        assert_eq!(wal.append(b"newest").unwrap(), 4);
    }
    let p = segment_path(td.path(), 1);
    let mut img = std::fs::read(&p).unwrap();
    img[8] ^= 0x01; // one bit of the epoch field in block 0
    std::fs::write(&p, &img).unwrap();
    let before = snapshot(td.path());

    let r = recover_dir(td.path(), cfg.segments).unwrap();
    assert!(r.chain_break);
    assert_eq!(r.corrupt_headers, 1);

    let err = Wal::open(&cfg).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(
        snapshot(td.path()),
        before,
        "no segment header was (re)written: corruption evidence preserved"
    );
}

#[test]
fn zero_base_index_or_seq_image_is_rejected_without_underflow() {
    for (base_seq, base_index) in [(1, 0), (0, 1)] {
        let mut img = vec![0u8; 4 * BLOCK];
        let h = SegmentHeader {
            epoch: 1,
            slot: 0,
            base_seq,
            base_index,
            segment_len: img.len() as u64,
        };
        encode_segment_header(&mut img[..BLOCK], &h);
        assert_eq!(classify_segment_header(&img), HeaderState::Corrupt);
        let r = recover_images(&[&img]);
        assert!(r.chain_break);
        assert!(r.next_index >= 1 && r.next_seq >= 1);
    }
    // Same image on disk: `Wal::open` refuses cleanly (no `next_index - 1` wrap / panic).
    let td = TempDir::new("idx0");
    let cfg = small_cfg(td.path());
    drop(Wal::open(&cfg).unwrap());
    let p = segment_path(td.path(), 0);
    let mut img = std::fs::read(&p).unwrap();
    let h = SegmentHeader {
        epoch: 1,
        slot: 0,
        base_seq: 1,
        base_index: 0,
        segment_len: cfg.segment_len,
    };
    encode_segment_header(&mut img[..BLOCK], &h);
    std::fs::write(&p, &img).unwrap();
    assert_eq!(
        Wal::open(&cfg).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    // CRC-valid frames whose counters would overflow are refused, not wrapped.
    let p = payload_of(&[b"a", b"b"]);
    let mut buf = vec![0u8; BLOCK];
    encode_frame(&mut buf, 1, 1, u64::MAX, 2, &p).unwrap();
    let e = Expect {
        epoch: 1,
        seq: 1,
        index: u64::MAX,
    };
    assert_eq!(decode_frame(&buf, e), Err(FrameError::Overflow));
    encode_frame(&mut buf, 1, u64::MAX, 1, 2, &p).unwrap();
    let e = Expect {
        epoch: 1,
        seq: u64::MAX,
        index: 1,
    };
    assert_eq!(decode_frame(&buf, e), Err(FrameError::Overflow));
}

#[test]
fn oversized_record_is_non_sticky_and_consumes_no_index() {
    let td = TempDir::new("nonsticky");
    let cfg = small_cfg(td.path());
    let wal = Wal::open(&cfg).unwrap();
    let max = usize::try_from(max_single_record_len(cfg.segment_len)).unwrap();
    assert_eq!(max, (64 << 10) - BLOCK - FRAME_HEADER_LEN - 4);
    assert_eq!(wal.max_record_len(), max as u64);
    let err = wal.append(&vec![1u8; max + 1]).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(wal.append(b"still fine").unwrap(), 1, "no index consumed");
    assert_eq!(
        wal.append(&vec![2u8; max]).unwrap(),
        2,
        "max-size record fits a fresh segment"
    );
    assert!(wal.append(&vec![3u8; max + 1]).is_err());
    assert_eq!(wal.append(b"after").unwrap(), 3, "WAL not poisoned");
    drop(wal);
    let r = recover_dir(td.path(), cfg.segments).unwrap();
    let lens: Vec<_> = r.records.iter().map(|(i, b)| (*i, b.len())).collect();
    assert_eq!(lens, vec![(1, 10), (2, max), (3, 5)]);
}

#[test]
fn burst_of_32_writers_x_64k_on_1mib_segments_commits_in_bounded_frames() {
    let td = TempDir::new("bounded");
    let cfg = WalConfig {
        segment_len: 1 << 20,
        segments: 4,
        ..small_cfg(td.path())
    };
    let wal = Wal::open(&cfg).unwrap();
    let written: BTreeMap<u64, Vec<u8>> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..32u8)
            .map(|t| {
                let wal = &wal;
                s.spawn(move || {
                    let rec = vec![t; 64 << 10];
                    (wal.append(&rec).unwrap(), rec)
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(
        written.keys().copied().collect::<Vec<_>>(),
        (1..=32).collect::<Vec<_>>()
    );
    let st = wal.stats();
    assert_eq!(st.records, 32);
    // 32 × 64 KiB cannot fit one 1 MiB frame: at least ceil(32 / 15) = 3 frames.
    assert!(st.frames >= 3, "{st:?}");
    // Queue drained → scratch buffers released back to <= 64 KiB (AGENTS.md template 4).
    let (pending, spare, buf) = wal.scratch_sizes();
    assert!(
        pending <= SCRATCH_KEEP && spare <= SCRATCH_KEEP && buf <= SCRATCH_KEEP,
        "{pending} {spare} {buf}"
    );
    drop(wal);

    let cap = MAX_FRAME_BYTES.min((1 << 20) - BLOCK);
    for slot in 0..cfg.segments {
        let img = std::fs::read(segment_path(td.path(), slot)).unwrap();
        if let Some(scan) = scan_segment(&img) {
            for f in &scan.frames {
                assert!(f.header.frame_len as usize <= cap, "frame over cap");
            }
        }
    }
    let r = recover_dir(td.path(), cfg.segments).unwrap();
    assert!(!r.chain_break);
    assert_eq!(r.next_index, 33);
    let got: BTreeMap<u64, Vec<u8>> = r.records.into_iter().collect();
    assert_eq!(got, written);
}

#[test]
fn probe_rejects_volatile_fs_and_zero_iterations_and_leaks_nothing() {
    let def = ProbeConfig::default();
    assert!(!def.allow_volatile, "volatile storage is opt-in only");
    for fs in [FsKind::Tmpfs, FsKind::Ramfs] {
        assert_eq!(
            check_probe_preconditions(fs, &def).unwrap_err().kind(),
            std::io::ErrorKind::Unsupported
        );
        let opt_in = ProbeConfig {
            allow_volatile: true,
            ..def
        };
        assert!(check_probe_preconditions(fs, &opt_in).is_ok());
    }
    assert!(check_probe_preconditions(FsKind::Ext4, &def).is_ok());
    let zero = ProbeConfig {
        iterations: 0,
        allow_volatile: true,
        ..def
    };
    assert_eq!(
        check_probe_preconditions(FsKind::Ext4, &zero)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidInput
    );

    let td = TempDir::new("probe0");
    let dir = td.path().join("wal");
    let err = probe_sync_modes(&dir, true, &zero).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(probe_leftovers(&dir), 0);

    // A real tmpfs (when the host has one at /dev/shm) is refused by default.
    let shm = Path::new("/dev/shm");
    let is_tmpfs = std::fs::File::open(shm)
        .ok()
        .and_then(|f| fs_kind(f).ok())
        .is_some_and(|k| k == FsKind::Tmpfs);
    if is_tmpfs {
        let d = shm.join(format!("rk-wal-spike-probe-{}", std::process::id()));
        let err = probe_sync_modes(&d, true, &def).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        assert_eq!(probe_leftovers(&d), 0);
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[test]
fn probe_files_are_unique_private_and_removed_on_drop() {
    use std::os::unix::fs::PermissionsExt as _;
    let td = TempDir::new("probefile");
    let a = ProbeFile::create(td.path(), 2 * BLOCK as u64, true).unwrap();
    let b = ProbeFile::create(td.path(), 2 * BLOCK as u64, true).unwrap();
    assert_ne!(a.path(), b.path(), "concurrent probes never share a file");
    for f in [&a, &b] {
        let name = f.path().file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with(PROBE_FILE_PREFIX));
        let md = std::fs::symlink_metadata(f.path()).unwrap();
        assert_eq!(md.permissions().mode() & 0o777, 0o600);
        assert_eq!(md.len(), 2 * BLOCK as u64);
    }
    drop(a);
    assert_eq!(
        probe_leftovers(td.path()),
        1,
        "dropping one never unlinks the other"
    );
    drop(b);
    assert_eq!(probe_leftovers(td.path()), 0);
}

#[test]
fn wal_dir_and_ancestors_are_created_and_effective_nocow_reported() {
    let td = TempDir::new("mkdirs");
    let cfg = WalConfig {
        dir: td.path().join("a/b/wal"),
        ..small_cfg(td.path())
    };
    let wal = Wal::open(&cfg).unwrap();
    let info = wal.dir_info();
    // Whatever the filesystem, the report matches the inodes' actual flags.
    let actual: Vec<Option<bool>> = (0..cfg.segments)
        .map(|s| has_nocow(std::fs::File::open(segment_path(&cfg.dir, s)).unwrap()))
        .collect();
    let expect = match actual.as_slice() {
        [Some(true), Some(true), Some(true)] => crate::io::EffectiveNocow::On,
        [Some(false), Some(false), Some(false)] => crate::io::EffectiveNocow::Off,
        a if a.iter().any(Option::is_none) => crate::io::EffectiveNocow::Unknown,
        _ => crate::io::EffectiveNocow::Mixed,
    };
    assert_eq!(info.segments_nocow, expect);
    assert_eq!(
        info.dir_nocow,
        has_nocow(std::fs::File::open(&cfg.dir).unwrap())
    );
}

// ---------------------------------------------------------------------------------------------
// Astra 6.2 R2 regression tests
// ---------------------------------------------------------------------------------------------

/// Raw entry names of `dir` (non-UTF-8 safe), for "no file created or removed" checks.
fn entry_names(dir: &Path) -> std::collections::BTreeSet<std::ffi::OsString> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect()
}

#[test]
fn hard_linked_ring_slots_are_refused_without_modifying_either_file() {
    use std::os::unix::fs::MetadataExt as _;
    let td = TempDir::new("hardlink");
    let cfg = small_cfg(td.path());
    let (s0, s1) = (segment_path(td.path(), 0), segment_path(td.path(), 1));
    std::fs::write(&s0, vec![0u8; 64 << 10]).unwrap();
    std::fs::hard_link(&s0, &s1).unwrap();
    let (before, names) = (snapshot(td.path()), entry_names(td.path()));

    let err = Wal::open(&cfg).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
    assert_eq!(snapshot(td.path()), before, "no slot header written");
    assert_eq!(
        entry_names(td.path()),
        names,
        "missing slot 2 not created, no .tmp left"
    );
    let (m0, m1) = (
        std::fs::metadata(&s0).unwrap(),
        std::fs::metadata(&s1).unwrap(),
    );
    assert_eq!((m0.ino(), m0.nlink()), (m1.ino(), 2), "links untouched");
    assert!(std::fs::read(&s0).unwrap().iter().all(|&b| b == 0));
}

#[test]
fn two_mib_record_on_4mib_segments_hits_the_1mib_frame_cap_non_sticky() {
    let td = TempDir::new("framecap");
    let cfg = WalConfig {
        segment_len: 4 << 20,
        segments: 2,
        ..small_cfg(td.path())
    };
    let max = max_single_record_len(cfg.segment_len);
    assert_eq!(
        max,
        (MAX_FRAME_BYTES - FRAME_HEADER_LEN - 4) as u64,
        "1 MiB frame cap binds before segment_len - BLOCK"
    );
    assert_eq!(
        frame_len_for(usize::try_from(max).unwrap() + 4),
        Some(MAX_FRAME_BYTES)
    );
    let wal = Wal::open(&cfg).unwrap();
    assert_eq!(wal.max_record_len(), max);
    let err = wal.append(&vec![9u8; 2 << 20]).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(
        wal.append(b"valid").unwrap(),
        1,
        "no index consumed, not sticky"
    );
    let max = usize::try_from(max).unwrap();
    assert_eq!(
        wal.append(&vec![7u8; max]).unwrap(),
        2,
        "exact cap accepted"
    );
    assert_eq!(
        wal.append(&vec![7u8; max + 1]).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(wal.append(b"after").unwrap(), 3);
    drop(wal);

    for slot in 0..cfg.segments {
        let img = std::fs::read(segment_path(td.path(), slot)).unwrap();
        if let Some(scan) = scan_segment(&img) {
            for f in &scan.frames {
                assert!(
                    f.header.frame_len as usize <= MAX_FRAME_BYTES,
                    "frame over 1 MiB"
                );
            }
        }
    }
    let r = recover_dir(td.path(), cfg.segments).unwrap();
    assert!(!r.chain_break);
    let lens: Vec<_> = r.records.iter().map(|(i, b)| (*i, b.len())).collect();
    assert_eq!(lens, vec![(1, 5), (2, max), (3, 5)]);
}

#[test]
fn non_utf8_seg_wal_name_is_refused_without_mutating_the_directory() {
    use std::os::unix::ffi::OsStrExt as _;
    let td = TempDir::new("nonutf8");
    let bad = td.path().join(std::ffi::OsStr::from_bytes(b"seg-\xff.wal"));
    std::fs::write(&bad, vec![0u8; 64 << 10]).unwrap();
    let (before, names) = (snapshot(td.path()), entry_names(td.path()));

    let err = Wal::open(&small_cfg(td.path())).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
    assert_eq!(entry_names(td.path()), names, "no segment created");
    assert_eq!(snapshot(td.path()), before);
}

#[test]
fn stress_tokens_are_validated_and_stress_failures_surface_promptly() {
    use crate::bench::{Stress, StressConfig, parse_stress_token};
    assert_eq!(parse_stress_token("none"), Some((false, false)));
    assert_eq!(parse_stress_token("io"), Some((true, false)));
    assert_eq!(parse_stress_token("mem"), Some((false, true)));
    assert_eq!(parse_stress_token("io+mem"), Some((true, true)));
    assert_eq!(parse_stress_token("mem+io"), Some((true, true)));
    for bad in ["typo", "", "io+", "+mem", "io+io", "IO", "none+io", "iomem"] {
        assert_eq!(parse_stress_token(bad), None, "{bad:?}");
    }

    // Both io stressors fail to open (their paths are directories): `wait_failure` must return
    // that error promptly instead of idling.
    let td = TempDir::new("stressfail");
    std::fs::create_dir(td.path().join("stress-seq.dat")).unwrap();
    std::fs::create_dir(td.path().join("stress-rand.dat")).unwrap();
    let cfg = StressConfig {
        io: true,
        mem: false,
        mem_pct: 0,
        seq_file_mib: 1,
        rand_file_mib: 1,
    };
    let t0 = std::time::Instant::now();
    let st = Stress::start(td.path(), cfg).unwrap();
    let err = st.wait_failure(std::time::Duration::from_millis(10));
    assert_eq!(err.kind(), std::io::ErrorKind::IsADirectory, "{err}");
    assert!(t0.elapsed() < std::time::Duration::from_secs(10));

    let idle = StressConfig {
        io: false,
        mem: false,
        ..cfg
    };
    let st = Stress::start(td.path(), idle).unwrap();
    assert_eq!(
        st.wait_failure(std::time::Duration::from_secs(3600)).kind(),
        std::io::ErrorKind::InvalidInput,
        "nothing running: no hang"
    );
}
