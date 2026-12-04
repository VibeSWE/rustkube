//! FieldDesc vs prost + serde, measured on the same upstream fixtures:
//!
//! 1. **Conformance**: the six byte-exact comparisons of `tests/upstream_fixtures.rs` plus the
//!    expected-rejection check, per engine.
//! 2. **Throughput**: decode/encode for protobuf and JSON over the canonical upstream bytes of
//!    every case both engines can decode (deduplicated).
//! 3. **Allocations**: allocator calls and bytes per document over one pass (`stats_alloc`).
//!
//! ```text
//! cargo run --release --example bench_codec -- testdata/cases testdata/fuzz [$RK_LIVE_DIR]
//! ```
//!
//! `RK_SHOW_DIFFS=1` prints failing case names with the first differing bytes. Never set it
//! for live captures: only aggregate numbers are printed by default.

#![allow(
    unreachable_pub,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::too_many_lines,
    clippy::map_unwrap_or,
    clippy::trivially_copy_pass_by_ref
)]

mod common;

use std::alloc::System;
use std::collections::HashSet;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::{Engine, FieldDesc, Prost};
use rk_apigen_spike::envelope;
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

struct Case {
    name: String,
    list: bool,
    is_json: bool,
    input: Vec<u8>,
    error: Option<String>,
    out_json: Vec<u8>,
    out_pb: Vec<u8>,
    pb2json: Vec<u8>,
    json2pb: Vec<u8>,
    pb2pb: Vec<u8>,
    json2json: Vec<u8>,
}

fn is_list(data: &[u8]) -> bool {
    if data.starts_with(&envelope::MAGIC) {
        return envelope::open(data)
            .map(|(e, _)| e.kind == "PodList")
            .unwrap_or(false);
    }
    common::kind::json_is_pod_list(data)
}

fn load(dir: &Path, cases: &mut Vec<Case>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read fixture dir")
        .map(|e| e.expect("dir entry").path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            load(&p, cases);
            continue;
        }
        let name = p.display().to_string();
        let is_json = name.ends_with(".in.json");
        if !is_json && !name.ends_with(".in.pb") {
            continue;
        }
        let base = name
            .trim_end_matches(".in.json")
            .trim_end_matches(".in.pb")
            .to_owned();
        let read = |ext: &str| std::fs::read(format!("{base}{ext}")).ok();
        let input = std::fs::read(&p).expect("read input");
        let out_json = read(".out.json").unwrap_or_else(|| input.clone());
        let out_pb = read(".out.pb").unwrap_or_else(|| input.clone());
        cases.push(Case {
            list: is_list(&input),
            is_json,
            error: read(".error.txt").map(|e| String::from_utf8_lossy(&e).trim().to_owned()),
            pb2json: read(".pb2json.json").unwrap_or_else(|| out_json.clone()),
            json2pb: read(".json2pb.pb").unwrap_or_else(|| out_pb.clone()),
            pb2pb: read(".pb2pb.pb").unwrap_or_else(|| out_pb.clone()),
            json2json: read(".json2json.json").unwrap_or_else(|| out_json.clone()),
            out_json,
            out_pb,
            input,
            name,
        });
    }
}

const LABELS: [&str; 6] = [
    "input->json",
    "input->pb",
    "out.pb->pb",
    "out.pb->json",
    "out.json->json",
    "out.json->pb",
];

/// Byte-exact conformance of one engine; returns (fully passing cases, total cases).
fn conformance<E: Engine + Default>(cases: &[Case], show: bool) -> (usize, usize) {
    let mut e = E::default();
    let mut pass = [0usize; 6];
    let mut total = [0usize; 6];
    let (mut rej_ok, mut rej_total, mut full) = (0, 0, 0);
    let mut first_diffs: Vec<String> = Vec::new();
    for c in cases {
        if let Some(err) = &c.error {
            rej_total += 1;
            let rejected = if c.is_json {
                match e.decode_json(&c.input, c.list) {
                    Err(_) => true,
                    Ok(mut o) => {
                        err.starts_with("encode json:")
                            && e.encode_json(&mut o, &mut Vec::new()).is_err()
                    }
                }
            } else {
                e.decode_pb(&c.input, c.list).is_err()
            };
            if rejected {
                rej_ok += 1;
                full += 1;
            } else if show {
                first_diffs.push(format!(
                    "  {}: upstream rejects ({err}) but {} accepted",
                    c.name,
                    E::NAME
                ));
            }
            continue;
        }
        let mut ok_all = true;
        let mut check = |i: usize, got: Result<Vec<u8>, String>, want: &[u8]| {
            total[i] += 1;
            match got {
                Ok(g) if g == want => pass[i] += 1,
                got => {
                    ok_all = false;
                    if show {
                        let msg = match got {
                            Ok(g) => {
                                let at = g
                                    .iter()
                                    .zip(want)
                                    .position(|(a, b)| a != b)
                                    .unwrap_or(g.len().min(want.len()));
                                let ctx = |b: &[u8]| {
                                    format!(
                                        "{:?}",
                                        String::from_utf8_lossy(
                                            &b[at.saturating_sub(30)..(at + 30).min(b.len())]
                                        )
                                    )
                                };
                                format!("byte {at}: got {} want {}", ctx(&g), ctx(want))
                            }
                            Err(err) => err,
                        };
                        first_diffs.push(format!("  {} [{}]: {msg}", c.name, LABELS[i]));
                    }
                }
            }
        };
        let decoded = if c.is_json {
            e.decode_json(&c.input, c.list)
        } else {
            e.decode_pb(&c.input, c.list)
        };
        match decoded {
            Ok(mut o) => {
                let mut j = Vec::new();
                let r = e.encode_json(&mut o, &mut j).map(|()| j);
                check(0, r, &c.out_json);
                let mut p = Vec::new();
                e.encode_pb(&mut o, &mut p);
                check(1, Ok(p), &c.out_pb);
            }
            Err(err) => {
                check(0, Err(format!("decode input: {err}")), &c.out_json);
                check(1, Err("decode input failed".into()), &c.out_pb);
            }
        }
        match e.decode_pb(&c.out_pb, c.list) {
            Ok(mut o) => {
                let mut p = Vec::new();
                e.encode_pb(&mut o, &mut p);
                check(2, Ok(p), &c.pb2pb);
                let mut j = Vec::new();
                let r = e.encode_json(&mut o, &mut j).map(|()| j);
                check(3, r, &c.pb2json);
            }
            Err(err) => {
                check(2, Err(format!("decode out.pb: {err}")), &c.pb2pb);
                check(3, Err("decode out.pb failed".into()), &c.pb2json);
            }
        }
        match e.decode_json(&c.out_json, c.list) {
            Ok(mut o) => {
                let mut j = Vec::new();
                let r = e.encode_json(&mut o, &mut j).map(|()| j);
                check(4, r, &c.json2json);
                let mut p = Vec::new();
                e.encode_pb(&mut o, &mut p);
                check(5, Ok(p), &c.json2pb);
            }
            Err(err) => {
                check(4, Err(format!("decode out.json: {err}")), &c.json2json);
                check(5, Err("decode out.json failed".into()), &c.json2pb);
            }
        }
        if ok_all {
            full += 1;
        }
    }
    let cmp_pass: usize = pass.iter().sum();
    let cmp_total: usize = total.iter().sum();
    let per: Vec<String> = LABELS
        .iter()
        .zip(pass.iter().zip(&total))
        .map(|(l, (p, t))| format!("{l} {p}/{t}"))
        .collect();
    println!(
        "  {:<12} cases byte-exact {full}/{} | comparisons {cmp_pass}/{cmp_total} | rejections {rej_ok}/{rej_total} | {}",
        E::NAME,
        cases.len(),
        per.join(", ")
    );
    for d in &first_diffs {
        println!("{d}");
    }
    (full, cases.len())
}

struct Measure {
    ns_per_pass: f64,
    allocs: u64,
    alloc_bytes: u64,
}

/// Best-of-5 wall time of `pass` (each sample runs for >= 150 ms) plus allocator calls and
/// bytes over one extra pass.
fn measure(mut pass: impl FnMut()) -> Measure {
    pass();
    let mut best = f64::MAX;
    for _ in 0..5 {
        let start = Instant::now();
        let mut n = 0u32;
        while n < 3 || start.elapsed() < Duration::from_millis(150) {
            pass();
            n += 1;
        }
        best = best.min(start.elapsed().as_nanos() as f64 / f64::from(n));
    }
    let region = Region::new(GLOBAL);
    pass();
    let s = region.change();
    Measure {
        ns_per_pass: best,
        allocs: (s.allocations + s.reallocations) as u64,
        alloc_bytes: s.bytes_allocated as u64,
    }
}

struct Doc {
    list: bool,
    pb: Vec<u8>,
    json: Vec<u8>,
}

fn row(engine: &str, op: &str, docs: &[Doc], bytes: usize, m: &Measure) {
    let n = docs.len() as f64;
    println!(
        "| {engine:<11} | {op:<11} | {:>9.0} | {:>8.1} | {:>9.1} | {:>11.0} |",
        m.ns_per_pass / n,
        bytes as f64 / m.ns_per_pass * 1e3,
        m.allocs as f64 / n,
        m.alloc_bytes as f64 / n
    );
}

fn throughput<E: Engine + Default>(docs: &[Doc]) {
    let mut e = E::default();
    let pb_bytes: usize = docs.iter().map(|d| d.pb.len()).sum();
    let json_bytes: usize = docs.iter().map(|d| d.json.len()).sum();

    let m = measure(|| {
        for d in docs {
            black_box(e.decode_pb(black_box(&d.pb), d.list).expect("decode pb"));
        }
    });
    row(E::NAME, "decode pb", docs, pb_bytes, &m);

    let mut objs: Vec<E::Obj> = docs
        .iter()
        .map(|d| e.decode_pb(&d.pb, d.list).expect("decode pb"))
        .collect();
    let mut out = Vec::new();
    let m = measure(|| {
        for o in &mut objs {
            out.clear();
            e.encode_pb(o, &mut out);
            black_box(&out);
        }
    });
    row(E::NAME, "encode pb", docs, pb_bytes, &m);

    let m = measure(|| {
        for d in docs {
            black_box(
                e.decode_json(black_box(&d.json), d.list)
                    .expect("decode json"),
            );
        }
    });
    row(E::NAME, "decode json", docs, json_bytes, &m);

    let mut objs: Vec<E::Obj> = docs
        .iter()
        .map(|d| e.decode_json(&d.json, d.list).expect("decode json"))
        .collect();
    let m = measure(|| {
        for o in &mut objs {
            out.clear();
            e.encode_json(o, &mut out).expect("encode json");
            black_box(&out);
        }
    });
    row(E::NAME, "encode json", docs, json_bytes, &m);
}

fn main() {
    let dirs: Vec<String> = std::env::args().skip(1).collect();
    if dirs.is_empty() {
        eprintln!("usage: bench_codec <fixture dir>...");
        std::process::exit(2);
    }
    let show = std::env::var_os("RK_SHOW_DIFFS").is_some();
    for dir in &dirs {
        let mut cases = Vec::new();
        load(Path::new(dir), &mut cases);
        println!("\n## {dir}: {} cases", cases.len());
        println!("\nconformance vs upstream (byte-exact):");
        conformance::<FieldDesc>(&cases, show);
        conformance::<Prost>(&cases, show);

        let (mut fd, mut pr) = (FieldDesc, Prost);
        let mut seen = HashSet::new();
        let docs: Vec<Doc> = cases
            .iter()
            .filter(|c| c.error.is_none())
            .filter(|c| {
                fd.decode_pb(&c.out_pb, c.list).is_ok()
                    && fd.decode_json(&c.out_json, c.list).is_ok()
                    && pr.decode_pb(&c.out_pb, c.list).is_ok()
                    && pr.decode_json(&c.out_json, c.list).is_ok()
            })
            .filter(|c| seen.insert(c.out_pb.clone()))
            .map(|c| Doc {
                list: c.list,
                pb: c.out_pb.clone(),
                json: c.out_json.clone(),
            })
            .collect();
        let pb: usize = docs.iter().map(|d| d.pb.len()).sum();
        let js: usize = docs.iter().map(|d| d.json.len()).sum();
        println!(
            "\nthroughput over {} distinct documents both engines decode ({pb} pb bytes, {js} json bytes):\n",
            docs.len()
        );
        println!("| engine      | op          |   ns/doc  |   MB/s   | allocs/doc | bytes/doc   |");
        println!("|-------------|-------------|----------:|---------:|----------:|------------:|");
        throughput::<FieldDesc>(&docs);
        throughput::<Prost>(&docs);
    }
}
