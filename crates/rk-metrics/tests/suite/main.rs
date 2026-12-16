//! Consolidated integration test suite for `rk-metrics`
//! (`concurrency` + `prometheus_format` + `zero_alloc`).

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]

mod concurrency;
mod prometheus_format;
mod zero_alloc;
