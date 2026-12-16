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
//! * `durability`: Astra 6.2 R2 regressions (fail-closed restored open, restore/open
//!   mutual exclusion, lock-created `rk-wal`, 1,024 providers, FIFO-safe reads,
//!   bind-mounted aliases, regular-file targets).
//! * `ha`: F-046 HA cold save of stopped voters at a rollback fence (committed marker,
//!   read-only voters, fence / majority / running-voter / mixed-history refusals).
//! * `ha_seed`: F-060 seeding HA voters from a single-node or HA archive (identical
//!   per-host seeds, seed record, refusals that write nothing).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    unreachable_pub
)]

mod cluster;
mod common;
mod corruption;
mod durability;
mod ha;
mod ha_fixture;
mod ha_seed;
mod kms;
mod props;
mod roundtrip;
mod safety;
