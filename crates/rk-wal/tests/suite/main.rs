//! `rk-wal` integration tests in one binary (AGENTS.md: 1–2 test binaries per
//! crate), so a test run links one ELF instead of one per file.

mod dst_wal_crash;
mod linux_store;
mod prep_bench;
mod proptest_wal;
