//! `rk-wal-spike-bench` — runs the sync-mode probe and the sparse / burst group-commit matrix
//! (normal vs stressed) in one WAL directory and prints greppable `PROBE` / `RESULT` lines.
//!
//! ```text
//! rk-wal-spike-bench --dir /mnt/btrfs-nocow/wal --label btrfs-nocow [--nocow on|off]
//!   [--modes all|direct+rwf_dsync,...] [--stress none,io+mem] [--sparse-ops 300]
//!   [--burst-writers 32] [--burst-ops 50] [--record-bytes 1024] [--segment-mib 64]
//!   [--segments 2] [--mem-pct 75] [--warm-secs 5] [--seq-mib 2048] [--rand-mib 256]
//!   [--cleanup on|off] [--stress-only on]
//! ```
//!
//! `--stress-only on` runs just the first `--stress` condition's stressors until killed, so the
//! noisy neighbour can live in its own process / cgroup (`io.max` isolation experiment) while a
//! second instance measures with `--stress none`. If any stressor fails (open / write error or
//! panic) it exits 1 within 200 ms instead of idling.
//!
//! `--stress` conditions are `none` or a `+`-joined set of `io` / `mem`; any other token is a
//! usage error (exit 2).
//!
//! Boolean flags accept exactly `on` or `off`; numeric flags are range-checked (`try_from`,
//! checked MiB → byte conversion) and anything else is a usage error (exit 2). `nocow=` in the
//! output is the **effective** `+C` read back from the segment inodes; `nocow_req=` is the
//! outcome of the directory request.

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use rk_wal_spike::bench::{Stress, StressConfig, parse_stress_token, run_burst, run_sparse};
use rk_wal_spike::probe::{ProbeConfig, probe_sync_modes};
use rk_wal_spike::{SyncMode, Wal, WalConfig};

#[derive(Debug)]
struct Args {
    dir: PathBuf,
    label: String,
    nocow: bool,
    modes: Vec<SyncMode>,
    stress: Vec<String>,
    sparse_ops: usize,
    burst_writers: usize,
    burst_ops: usize,
    record_bytes: usize,
    segment_mib: u64,
    segments: u32,
    mem_pct: u64,
    warm_secs: u64,
    seq_mib: u64,
    rand_mib: u64,
    cleanup: bool,
    stress_only: bool,
}

fn parse() -> Result<Args, String> {
    let mut a = Args {
        dir: PathBuf::new(),
        label: "unlabelled".to_owned(),
        nocow: true,
        modes: SyncMode::ALL.to_vec(),
        stress: vec!["none".to_owned(), "io+mem".to_owned()],
        sparse_ops: 300,
        burst_writers: 32,
        burst_ops: 50,
        record_bytes: 1024,
        segment_mib: 64,
        segments: 2,
        mem_pct: 75,
        warm_secs: 5,
        seq_mib: 2048,
        rand_mib: 256,
        cleanup: false,
        stress_only: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let v = it.next().ok_or_else(|| format!("{k} needs a value"))?;
        let num = |v: &str| v.parse::<u64>().map_err(|e| format!("{k}: {e}"));
        let size = |v: &str| usize::try_from(num(v)?).map_err(|e| format!("{k}: {e}"));
        let on_off = |v: &str| match v {
            "on" => Ok(true),
            "off" => Ok(false),
            _ => Err(format!("{k}: expected `on` or `off`, got `{v}`")),
        };
        match k.as_str() {
            "--dir" => a.dir = PathBuf::from(v),
            "--label" => a.label = v,
            "--nocow" => a.nocow = on_off(&v)?,
            "--modes" if v == "all" => {}
            "--modes" => {
                a.modes = v
                    .split(',')
                    .map(|m| SyncMode::from_label(m).ok_or_else(|| format!("unknown mode {m}")))
                    .collect::<Result<_, _>>()?;
            }
            "--stress" => {
                a.stress = v.split(',').map(str::to_owned).collect();
                if let Some(bad) = a.stress.iter().find(|t| parse_stress_token(t).is_none()) {
                    return Err(format!(
                        "{k}: unknown condition `{bad}` (expected `none` or `io`, `mem`, `io+mem`)"
                    ));
                }
            }
            "--sparse-ops" => a.sparse_ops = size(&v)?,
            "--burst-writers" => a.burst_writers = size(&v)?,
            "--burst-ops" => a.burst_ops = size(&v)?,
            "--record-bytes" => a.record_bytes = size(&v)?,
            "--segment-mib" => {
                a.segment_mib = num(&v)?;
                mib_to_bytes(a.segment_mib).ok_or_else(|| format!("{k}: too large"))?;
            }
            "--segments" => a.segments = u32::try_from(num(&v)?).map_err(|e| e.to_string())?,
            "--mem-pct" => {
                a.mem_pct = num(&v)?;
                if a.mem_pct > 100 {
                    return Err(format!("{k}: must be <= 100"));
                }
            }
            "--warm-secs" => a.warm_secs = num(&v)?,
            "--seq-mib" => a.seq_mib = num(&v)?,
            "--rand-mib" => a.rand_mib = num(&v)?,
            "--cleanup" => a.cleanup = on_off(&v)?,
            "--stress-only" => a.stress_only = on_off(&v)?,
            _ => return Err(format!("unknown flag {k}")),
        }
    }
    if a.dir.as_os_str().is_empty() {
        return Err("--dir is required".to_owned());
    }
    if a.stress_only && a.stress.first().is_none_or(|s| s == "none") {
        return Err("--stress-only on needs a stressed first --stress condition".to_owned());
    }
    Ok(a)
}

/// MiB → bytes without silent wrap-around (`checked_mul`, not a bare `<< 20`).
fn mib_to_bytes(m: u64) -> Option<u64> {
    m.checked_mul(1 << 20)
}

fn run_condition(a: &Args, stress: &str) -> io::Result<()> {
    let st = match stress {
        "none" => None,
        s => {
            let st = Stress::start(&a.dir.join("stress"), stress_cfg(a, s))?;
            std::thread::sleep(Duration::from_secs(a.warm_secs));
            Some(st)
        }
    };
    let tag = format!("label={} stress={stress}", a.label);
    let probe = probe_sync_modes(&a.dir.join("probe"), a.nocow, &ProbeConfig::default())?;
    for (m, o) in &probe.results {
        println!("PROBE {tag} mode={} outcome={o:?}", m.label());
    }
    println!(
        "PROBE_SELECTED {tag} fs={} nocow_req={} dir_nocow={:?} mode={}",
        probe.dir.fs.label(),
        probe.dir.nocow.label(),
        probe.dir.dir_nocow,
        probe.selected.label()
    );
    let rec = vec![0x5Au8; a.record_bytes];
    for &mode in &a.modes {
        let mut cfg = WalConfig::new(a.dir.join(format!("wal-{}", mode.label())), mode);
        cfg.nocow = a.nocow;
        cfg.segment_len = mib_to_bytes(a.segment_mib)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "segment too large"))?;
        cfg.segments = a.segments;
        let wal = match Wal::open(&cfg) {
            Ok(w) => w,
            Err(e) => {
                println!("RESULT {tag} mode={} workload=open error={e}", mode.label());
                continue;
            }
        };
        let info = wal.dir_info();
        let head = format!(
            "{tag} fs={} nocow={} nocow_req={} mode={}",
            info.fs.label(),
            info.segments_nocow.label(),
            info.nocow.label(),
            mode.label()
        );
        let before = wal.stats();
        let sparse = run_sparse(&wal, a.sparse_ops, &rec)?;
        let mid = wal.stats();
        println!(
            "RESULT {head} workload=sparse {sparse} batches={}",
            mid.batches - before.batches
        );
        let burst = run_burst(&wal, a.burst_writers, a.burst_ops, &rec)?;
        let end = wal.stats();
        let batches = (end.batches - mid.batches).max(1);
        let recs = end.records - mid.records;
        println!(
            "RESULT {head} workload=burst{} {burst} batches={batches} avg_batch={}.{} max_batch={}",
            a.burst_writers,
            recs / batches,
            (recs * 10 / batches) % 10,
            end.max_batch
        );
        drop(wal);
        if a.cleanup {
            let _ = std::fs::remove_dir_all(&cfg.dir);
        }
    }
    if let Some(st) = st {
        if st.any_exited() {
            eprintln!("warning: {tag}: a stressor exited early; see the error below");
        }
        let r = st.stop()?;
        println!(
            "STRESS {tag} secs={} seq_mib={} rand_writes={} mem_pinned_mib={}",
            r.secs, r.seq_mib, r.rand_writes, r.mem_mib
        );
    }
    Ok(())
}

fn stress_cfg(a: &Args, s: &str) -> StressConfig {
    // Tokens were validated by `parse`; `none` (or anything else) starts no stressor.
    let (io, mem) = parse_stress_token(s).unwrap_or((false, false));
    StressConfig {
        io,
        mem,
        mem_pct: a.mem_pct,
        seq_file_mib: a.seq_mib,
        rand_file_mib: a.rand_mib,
    }
}

fn main() {
    let a = match parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };
    if a.stress_only {
        let s = a.stress.first().map_or("io+mem", String::as_str);
        // Runs until killed; any stressor that fails to open / write ends the process
        // non-zero within one poll instead of idling until the outer timeout.
        let err = match Stress::start(&a.dir.join("stress"), stress_cfg(&a, s)) {
            Ok(running) => running.wait_failure(Duration::from_millis(200)),
            Err(e) => e,
        };
        eprintln!("error: stress-only: {err}");
        std::process::exit(1);
    }
    for s in &a.stress {
        if let Err(e) = run_condition(&a, s) {
            eprintln!("error: label={} stress={s}: {e}", a.label);
            std::process::exit(1);
        }
    }
}
