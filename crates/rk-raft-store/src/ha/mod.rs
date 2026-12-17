//! # Multi-voter Raft (`rk-raft-store-ha`, ADR-001 "stripped Sans-I/O core")
//!
//! A hand-written, Sans-I/O Raft that replicates the exact single-voter log format
//! ([`crate::codec::LogEntry`]) across 3 / 5 voters plus learners and feeds the same
//! [`rk_mvcc_cacher::MvccCacher`] state machine.
//!
//! | layer | where | I/O |
//! | :--- | :--- | :--- |
//! | election (pre-vote, check-quorum), replication, commit, ReadIndex, chunked snapshot transfer, single-step membership, leadership transfer, write forwarding | [`node::RaftNode`] | none |
//! | pre-evaluation (CAS / txn / batch / compact against a pipelined overlay), apply, client replies, snapshot scheduling, WAL floor | [`replica::Replica`] | none |
//! | the event loop shared by simulation and production | [`driver::HaDriver`] over [`RaftTransport`] + [`RaftClock`] | via traits |
//! | HA log over `rk-wal` (overwrite semantics, reset markers, hard state) | [`persist::WalWriter`] | WAL |
//! | zstd snapshot envelope with CRC32C, WAL floor and membership | [`snapshot`] | checkpoint store |
//! | TCP + rustls TLS 1.3 mutual-auth transport | [`tls::TlsTransport`] | sockets |
//! | threads + [`rk_store_api::KvStore`] + admin API | [`HaRaftStore`] | all of the above |
//! | cold-path election / leader-change / slow-WAL observations | [`observe`] | callback |
//! | committed state of stopped voters (offline WAL merge over a base snapshot) | [`offline`] | read-only |
//!
//! ## Safety invariants
//!
//! * **Election safety:** term and vote are durable (fsynced in a [`node::PersistJob`])
//!   before any vote reply or campaign message leaves the node.
//! * **Parallel leader write:** the leader sends `Append` for an entry *while* its own
//!   job fsyncs; its own match index is its **durable** index, so commit is the
//!   quorum-th largest durable index — a stalled disk anywhere never commits early and
//!   never blocks a healthy quorum.
//! * **Leader completeness:** only current-term entries are committed by counting.
//! * **Linearizable reads (default):** ReadIndex — the leader records its commit index,
//!   confirms leadership with a quorum heartbeat round, waits until applied, then reads.
//!   Followers forward ReadIndex to the leader. `Serializable` reads the local state.
//! * **Durable-before-visible on every replica:** followers ack `Append` only after their
//!   WAL job is durable; entries apply only once committed (quorum-durable).
//! * **Write forwarding (opt-in):** a non-leader may hand a write to the leader of its
//!   term ([`replica`] module docs); the leader stages it like its own, so CAS, batch and
//!   Lease-fence semantics are evaluated once, on the leader, at commit order.
//! * **Membership:** one change at a time, effective at apply, only after the leader
//!   applied its term-start entry; removing a voter that would leave fewer voters than
//!   the healthy-quorum requirement needs explicit `force`.

pub mod backup;
pub mod capture;
pub mod conf;
pub mod driver;
// Durability ledger + watermark-batching safety argument (docs + ignored crash tests).
mod durability;
pub(crate) mod fwd;
pub mod identity;
pub mod lineage;
pub mod log;
pub mod msg;
pub mod node;
pub mod observe;
pub mod offline;
pub mod persist;
pub mod replica;
pub mod seed;
pub mod snapshot;
pub mod store;
pub mod tls;
pub(crate) mod wire;

pub use crate::ha::capture::HaCapture;
pub use crate::ha::conf::{ConfChange, Membership, NodeId};
pub use crate::ha::driver::{DriverOutput, HaDriver, MonotonicClock, RaftClock, RaftTransport};
pub use crate::ha::msg::{Message, MsgBody};
pub use crate::ha::node::{NodeConfig, Role};
pub use crate::ha::observe::{
    RaftObservation, RaftObserver, RoleTransition, TransitionLog, TransitionReason,
};
pub use crate::ha::replica::{HaConfig, Replica, Request, Response, SeedFence, TRANSFER_TO_BEST};
pub use crate::ha::store::{
    HaFuture, HaRaftStore, HaReadFuture, HaStatus, HaStoreConfig, ReadConsistency,
};
pub use crate::ha::tls::{TlsIdentity, TlsTransport, TlsTransportConfig};
