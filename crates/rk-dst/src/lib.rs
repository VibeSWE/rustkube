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
//! | [`porcupine`] | Porcupine-style WGL + memoized linearizability checker with counterexamples |
//! | [`kv_model`] | Kubernetes/etcd CRUD + CAS + MVCC `resourceVersion` [`KvModel`] |
//! | [`watch_validator`] | [`WatchValidator`] for watch ordering, bookmarks, and CRUD correlation |
//! | [`k8s_driver`] | Live HTTP/Protobuf API server driver (`rk-apiserver` and external `--kubeconfig`/`--url`) |
//! | [`runner`] | [`run_seeded`] — `DST_SEED`/`DST_ITERS` sweeps, replay commands, `DST_COVERAGE` |

#![allow(clippy::expect_used)]
#![warn(missing_docs)]

pub mod assertions;
pub mod clock;
pub mod faults;
pub mod k8s_driver;
pub mod kv_model;
pub mod oracle;
pub mod porcupine;
pub mod rng;
pub mod runner;
pub mod scheduler;
pub mod sim_block;
pub mod sim_net;
pub mod sim_store;
pub mod sim_wal;
pub mod test_store;
pub mod trace;
pub mod watch_validator;

pub use assertions::{AssertKind, AssertionRegistry};
pub use clock::{SimClock, TICK_NS};
pub use faults::{Fault, FaultPlan, FaultPoint};
pub use k8s_driver::{
    CleanupUnconfirmed, DriverConfig, DriverError, DriverErrorKind, LinearizabilityRunReport,
    OpCounts, TargetConfig, UnownedObject, UnresolvedCreate, WatchEnd, WatchRunInfo,
    WireFormatCounts, WireMode, run_http_linearizability,
};
pub use kv_model::{
    GetRvMode, KvInput, KvModel, KvOutput, KvState, KvWitness, ListRvMode, LiveEntry, WitnessCommit,
};
pub use oracle::{
    ApiHandler, ApiRequest, ApiResponse, GoldenTranscript, K8sModelOracle, LeaseModel,
    SelectorWatchFilter, StoreBackedApi,
};
pub use porcupine::{
    CheckConfig, CheckResult, Counterexample, Model, Operation, UnknownReason, WitnessStep,
    check_operations, check_operations_with_witness,
};
pub use rng::DstRng;
pub use runner::{DstConfig, DstCtx, Sweep, SweepReport, run_seeded};
pub use scheduler::{ActorScheduler, SchedStats, block_on, yield_now, yield_ticks};
pub use sim_block::{BlockCrashReport, SimBlockConfig, SimBlockDevice, SimIoError};
pub use sim_net::{NodeId, SimNetwork};
pub use sim_store::{SimKvStore, SimWatch};
pub use sim_wal::{SimWalDevice, WalConfig, WalError, crc32c};
pub use test_store::TestStore;
pub use trace::Trace;
pub use watch_validator::{
    RecordedWatchEvent, WatchEventKind, WatchProtocolIssue, WatchReport, WatchStreamRecord,
    WatchTermination, WatchValidationContext, WatchValidator, WatchValidatorConfig, WatchViolation,
    WatchViolationKind,
};
