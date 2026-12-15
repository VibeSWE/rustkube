//! # `rk-raft-store` — durable single-voter store (ADR-001 / ADR-013, Track 01)
//!
//! The `rk-raft-store-single` build-graph node: an HA-ready `(term, index)` log in
//! [`rk_wal`] feeding [`rk_mvcc_cacher`] in exact commit order, with periodic atomic
//! CRC32C checkpoints and checkpoint-gated WAL compaction.
//!
//! | piece | where |
//! | :--- | :--- |
//! | versioned, CRC32C log entry `(term, index, Put / Delete / Compact / Batch / Noop)` | [`codec`] |
//! | leader-side CAS pre-evaluation, group commit, apply-after-durable, replay | [`RaftCore`] |
//! | checkpoint format, tmp → `fsync` → `rename` → `fsync(dir)`, newest-valid selection | [`checkpoint`] |
//! | bounded writer + checkpoint OS threads, zero-box [`rk_store_api::KvStore`] futures | [`RaftStore`] |
//!
//! ## Invariants (each exercised by `tests/dst_recovery.rs`, 200+ seeds of power cuts,
//! torn sectors, `EIO` and corrupt checkpoints, and `tests/linux_e2e.rs`)
//!
//! * **Acknowledged ⇒ durable ⇒ visible after restart** with the exact
//!   `(value, create_rev, mod_rev, version)`.
//! * **Durable before visible:** an entry reaches `rk-mvcc-cacher` (readers, watchers)
//!   only after `rk-wal` acknowledged it. A WAL failure applies nothing; its proposals
//!   get `UncertainWrite` (`504`) and the store refuses writes until reopened. A write
//!   whose bytes never reached the device never appears, ever.
//! * **Failed CAS costs nothing:** a precondition failure (`Conflict`), `NotFound` or a
//!   no-op compaction writes no entry and burns no revision.
//! * **Dense revisions:** every mutating entry commits at exactly `head + 1` starting at
//!   [`rk_store_api::INITIAL_REVISION`]; `create_rev` is immutable across updates,
//!   `version` counts modifications, replay re-verifies all three per entry.
//! * **Ordered log:** indexes are contiguous and terms never decrease; every open starts
//!   a new term with a durable `Noop`.
//! * **Safe compaction:** `rk-wal` may recycle a record only once every retained
//!   checkpoint covers it; checkpoints publish in index order (a stale background job
//!   never lands below a floor a newer inline checkpoint advanced); an explicitly
//!   committed `410 Compacted` floor never moves backwards across restart, even after
//!   falling back to an older checkpoint.
//! * **No WAL bypass:** callers only ever get a [`ReadOnlyMvcc`] view of the state
//!   machine; reads and watches fail closed once the writer stopped or was poisoned.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]

pub mod checkpoint;
pub mod codec;
pub mod error;
#[cfg(test)]
mod golden_fixture;
pub mod ha;
mod raft;
mod store;
mod ttl;

pub use crate::checkpoint::{
    AmbiguousPublish, CHECKPOINT_FLAG_TTLS, CHECKPOINT_VERSION, CHECKPOINT_VERSION_V1,
    CHECKPOINT_VERSION_V2, Checkpoint, CheckpointMeta, CheckpointStore, DirCheckpointOptions,
    DirCheckpointStore, LoadedCheckpoints, MemCheckpointStore, ambiguous_publish,
    decode_checkpoint, durable_file_names, encode_checkpoint, is_ambiguous_publish, load_latest,
};
pub use crate::codec::{BatchMutation, CodecError, EntryKind, LogEntry, PutEntry};
pub use crate::error::{Error, ErrorKind, Result};
pub use crate::raft::{
    CheckpointDone, CheckpointJob, CheckpointRun, NEVER_COMPACTED, OpenReport, Proposal,
    ProposalOutcome, ProposalResult, RaftConfig, RaftCore, RaftOpenOptions, ReadOnlyMvcc, Round,
    Slot,
};
pub use crate::store::{CheckpointFuture, RaftStore, RaftStoreStats, StoreCapture, WriteFuture};
/// Re-exported so watch consumers and secondary-index callers use one consistent set of types.
pub use rk_mvcc_cacher::{
    IndexSpec, LabelExtractor, LabelSelector, SecondaryIndexConfig, Selected, WatchProbe,
};
