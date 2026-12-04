//! Binary-size probe, prost + serde engine: same work as `size_fielddesc` (no unknown-field
//! warnings: serde-derive cannot collect them).

#![allow(
    unreachable_pub,
    clippy::print_stderr,
    clippy::exit,
    clippy::trivially_copy_pass_by_ref
)]

use std::io::Write as _;

#[path = "common/kind.rs"]
mod kind;
#[path = "common/prost_engine.rs"]
mod prost_engine;
#[rustfmt::skip]
#[path = "common/prost_model.rs"]
mod prost_model;
#[path = "common/prost_support.rs"]
mod prost_support;

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("{msg}");
    std::process::exit(1);
}

fn main() {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| fail("usage: size_prost <file>"));
    let data = std::fs::read(&path).unwrap_or_else(|e| fail(e));
    let mut obj = if data.starts_with(b"k8s\0") {
        prost_engine::decode_pb(&data)
    } else {
        prost_engine::decode_json(&data, kind::json_is_pod_list(&data))
    }
    .unwrap_or_else(|e| fail(e));
    let mut out = Vec::with_capacity(data.len() * 2);
    prost_engine::encode_json(&obj, &mut out).unwrap_or_else(|e| fail(e));
    prost_engine::encode_pb(&mut obj, &mut out);
    if let Err(e) = std::io::stdout().write_all(&out) {
        fail(e);
    }
}
