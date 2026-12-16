//! `rk-csi-local` integration suite (one binary).
//!
//! * `controller`: CSI Controller semantics on the portable backend and on
//!   the full btrfs state machine driven by `FakeBtrfs` (exact argv, error
//!   classification, quotas, snapshots, concurrency).
//! * `local_path`: in-place `rancher.io/local-path` adoption (inode identity,
//!   untouched data), confinement, start-up scan.
//! * `node`: Node service lifecycle, idempotency and error codes.
//! * `recovery`: crash recovery from intent records.
//! * `integration`: the real `rk-csi-node` UDS stack (`PluginWatcher`,
//!   registration, `CsiNodeClient`) and `rk-volume-manager` (UDS backend and
//!   in-process `HybridBackend`).
//! * `real_btrfs`: real kernel subvolumes / snapshots / reflinks / qgroups,
//!   gated on a btrfs-backed directory (and root for qgroups).
//! * `bind`: real fd-only bind mounts, gated on `CAP_SYS_ADMIN` (run the
//!   binary under `unshare -Urm` on hosts that allow user namespaces).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    clippy::indexing_slicing
)]

mod bind;
mod common;
mod controller;
mod integration;
mod local_path;
mod node;
mod real_btrfs;
mod recovery;
