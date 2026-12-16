//! Micro-bench (skipped unless `RK_WAL_BENCH=1`) for next-slot preparation (RC16FA-01 round 3): what
//! clearing a recycled segment before its new header costs on a real disk, comparing
//! background [`WalEngine::prepare_step`]s between commits (the writers' idle loop) with the
//! synchronous fallback inside the activating commit. Every record is compacted right after
//! it is durable, so the ring keeps recycling.
//!
//! ```text
//! RK_WAL_BENCH=1 RK_WAL_DIR=/var/tmp/b cargo test --release -p rk-wal --test suite \
//!     prep_bench -- --nocapture
//! ```
//!
//! Knobs: `RK_WAL_BENCH_SEG_MIB` (default 64, the production segment), `RK_WAL_BENCH_REC_KIB`
//! (default 64), `RK_WAL_BENCH_ROTATIONS` (segments to fill, default 8 over 4 slots). Prints
//! one `PREP_BENCH {...}` JSON line per mode; asserts nothing about timing.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::print_stdout,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]

use std::path::PathBuf;
use std::time::{Duration, Instant};

use rk_wal::{
    BatchBuf, EngineOptions, Geometry, LinuxDirectStore, LinuxStoreConfig, ProbeConfig, SyncChoice,
    WalEngine, WalRecordKind,
};

fn knob(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn pct(sorted: &[Duration], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    let d = sorted[rank.clamp(1, sorted.len()) - 1];
    d.as_secs_f64() * 1e3
}

fn summary(v: &mut [Duration]) -> String {
    v.sort_unstable();
    format!(
        "{{\"n\":{},\"p50_ms\":{:.3},\"p99_ms\":{:.3},\"p999_ms\":{:.3},\"max_ms\":{:.3}}}",
        v.len(),
        pct(v, 50.0),
        pct(v, 99.0),
        pct(v, 99.9),
        pct(v, 100.0)
    )
}

fn run(mode: &str, background: bool) {
    let base = std::env::var_os("RK_WAL_DIR")
        .map_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")), PathBuf::from);
    let dir = base.join(format!("rk-wal-prep-bench-{mode}-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    let seg = knob("RK_WAL_BENCH_SEG_MIB", 64) << 20;
    let rec_len = usize::try_from(knob("RK_WAL_BENCH_REC_KIB", 64) << 10).unwrap() - 64;
    let rotations = knob("RK_WAL_BENCH_ROTATIONS", 8);
    let slots = 4;
    let cfg = LinuxStoreConfig {
        geometry: Geometry {
            segment_len: seg,
            slots,
        },
        sync: SyncChoice::Probe(ProbeConfig::default()),
        ..LinuxStoreConfig::new(&dir)
    };
    let t = Instant::now();
    let store = LinuxDirectStore::open(cfg).unwrap();
    let mut eng = WalEngine::open(store, EngineOptions::default()).unwrap();
    let open_ms = t.elapsed().as_secs_f64() * 1e3;
    let sync_mode = format!("{:?}", eng.store().report().mode);
    let record = vec![0x5Au8; rec_len];
    let mut batch = BatchBuf::new();
    let (mut commits, mut activating, mut steps) = (Vec::new(), Vec::new(), Vec::new());
    let started = Instant::now();
    let mut bytes = 0u64;
    while eng.stats().activations < rotations {
        batch.clear();
        assert!(batch.push(WalRecordKind::Entry, &record));
        let t = Instant::now();
        let info = eng.commit(&batch).unwrap();
        let took = t.elapsed();
        bytes += record.len() as u64;
        if info.activations > 0 {
            activating.push(took);
        } else {
            commits.push(took);
        }
        eng.advance_compacted_index(info.last_index).unwrap();
        if background && eng.needs_prepare() {
            let t = Instant::now();
            eng.prepare_step().unwrap();
            steps.push(t.elapsed());
        }
    }
    let wall = started.elapsed().as_secs_f64();
    println!(
        "PREP_BENCH {{\"mode\":\"{mode}\",\"sync\":\"{sync_mode}\",\"segment_mib\":{},\
         \"record_bytes\":{rec_len},\"open_ms\":{open_ms:.1},\"activations\":{},\
         \"recycled\":{},\"commit\":{},\"activating_commit\":{},\"prepare_step\":{},\
         \"mb_per_s\":{:.1}}}",
        seg >> 20,
        eng.stats().activations,
        eng.stats().recycled,
        summary(&mut commits),
        summary(&mut activating),
        summary(&mut steps),
        bytes as f64 / wall / 1e6
    );
    drop(eng);
    drop(std::fs::remove_dir_all(&dir));
}

#[test]
fn prep_bench_activation_stall_and_commit_latency() {
    if std::env::var("RK_WAL_BENCH").as_deref() != Ok("1") {
        println!("skip: set RK_WAL_BENCH=1 (optionally RK_WAL_DIR) to run the preparation bench");
        return;
    }
    run("background", true);
    run("fallback", false);
}
