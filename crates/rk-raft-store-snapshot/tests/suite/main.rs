//! `rk-raft-store-snapshot` integration suite (one test binary).
//!
//! * `roundtrip`: cold / checkpoint-only / live save → restore reproduces every key,
//!   value byte, `create_rev` / `mod_rev` / `version`, head and compaction floor.
//! * `cluster`: 1-voter and 3-voter restores from the same archive.
//! * `corruption`: truncation, every single-byte flip, bad magic, future version,
//!   duplicate / out-of-order keys, refusals (non-empty target, symlink, `..`).
//! * `kms`: `rk-crypto-kms` Secrets survive save/restore without a plaintext byte.
//! * `props`: property tests over arbitrary keyspaces.
//! * `safety`: Astra 6.2 R1 regressions (size bound, running target, atomic exchange and
//!   publication, source-dir protection, consistent capture, identity merge, WAL ring,
//!   inventory, canonical targets, durable root, bounded reads, TTL ordering).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    unreachable_pub
)]

mod cluster;
mod common;
mod corruption;
mod kms;
mod props;
mod roundtrip;
mod safety;
