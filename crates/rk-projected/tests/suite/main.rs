//! Consolidated `rk-projected` integration suite (one test binary).

#[path = "../../../rk-mount/tests/common/mod.rs"]
mod common;

mod atomic_writer;
mod perf;
mod sources;
mod volumes;
