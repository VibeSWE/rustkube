//! Consolidated integration & property test suite for `rk-informer`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::large_futures
)]

mod alloc;
mod bucket_oracle;
mod proptest_oracle;
mod reflector;
mod support;
