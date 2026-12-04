//! # `rk-dst` — deterministic simulation & Kubernetes compatibility property testing
//!
//! Test tooling for RustKube (never linked into shipped binaries). See
//! `docs/architecture/dst-and-property-testing.md`.
//!
//! | module | role |
//! | :--- | :--- |
//! | [`rng`] | SplitMix64 [`DstRng`] — every choice flows from one seed |
//! | [`clock`] | [`SimClock`] — monotonic + wall clock with NTP jumps/skew |
//! | [`scheduler`] | [`ActorScheduler`] — single-threaded seeded-permutation executor |
//! | [`trace`] | bounded [`Trace`] ledger + coverage counters |
//! | [`assertions`] | Antithesis-style `dst_always!`/`dst_sometimes!`/`dst_reachable!`/`dst_unreachable!` |
//! | [`faults`] | [`Fault`] catalogue + seeded [`FaultPlan`]s |
//! | [`sim_store`] | [`SimKvStore`] — MVCC `KvStore` with compaction, WatchList, faults |
//! | [`sim_wal`] | [`SimWalDevice`] — power-loss WAL model (fsync, torn frames, CRC32C) |
//! | [`sim_block`] | [`SimBlockDevice`] — sector-granular power-loss block device (out-of-order / torn / garbled unflushed sectors) for engines with their own on-disk format (`rk-wal`) |
//! | [`sim_net`] | [`SimNetwork`] — delays, drops, reordering, asymmetric partitions |
//! | [`oracle`] | Kubernetes reference model, store-backed handler, golden transcripts, lease model |
//! | [`runner`] | [`run_seeded`] — `DST_SEED`/`DST_ITERS` sweeps, replay commands, `DST_COVERAGE` |

#![warn(missing_docs)]

pub mod assertions;
pub mod clock;
pub mod faults;
pub mod oracle;
pub mod rng;
pub mod runner;
pub mod scheduler;
pub mod sim_block;
pub mod sim_net;
pub mod sim_store;
pub mod sim_wal;
pub mod trace;

pub use assertions::{AssertKind, AssertionRegistry};
pub use clock::{SimClock, TICK_NS};
pub use faults::{Fault, FaultPlan, FaultPoint};
pub use oracle::{
    ApiHandler, ApiRequest, ApiResponse, GoldenTranscript, K8sModelOracle, LeaseModel,
    SelectorWatchFilter, StoreBackedApi,
};
pub use rng::DstRng;
pub use runner::{DstConfig, DstCtx, Sweep, SweepReport, run_seeded};
pub use scheduler::{ActorScheduler, SchedStats, block_on, yield_now, yield_ticks};
pub use sim_block::{BlockCrashReport, SimBlockConfig, SimBlockDevice, SimIoError};
pub use sim_net::{NodeId, SimNetwork};
pub use sim_store::{SimKvStore, SimWatch};
pub use sim_wal::{SimWalDevice, WalConfig, WalError, crc32c};
pub use trace::Trace;
