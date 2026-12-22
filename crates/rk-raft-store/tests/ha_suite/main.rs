//! `rk-raft-store-ha` integration suite (one test binary):
//!
//! * [`dst`] — exit criterion 1: seeded 3- / 5-voter DST under partitions, crashes,
//!   drop / duplicate / reorder and fsync stalls; linearizability, election safety,
//!   agreement and convergence checked per seed;
//! * [`nemesis`] — the harsher schedule: broken links, fast restarts, cluster power loss,
//!   membership changes, leader transfer, clock drift and snapshot-store faults, with
//!   [`audit`]'s Raft-level invariants after every event and planted bugs that must be
//!   caught; also the fresh-seed CI campaign;
//! * [`catchup`] — exit criteria 2 and 3: learner catch-up from a chunked zstd snapshot
//!   after compaction + promotion, and a 12 s stalled follower fsync;
//! * [`forward`] — `three-node-ha`: follower → leader write forwarding (exactly-once
//!   staging under duplication / reordering, CAS + Lease-fence on the leader, `503`
//!   fallback for a leader that never acknowledges the capability probe, `504` for a
//!   lost forward, never a hidden retry), graceful step-down within one election
//!   timeout with zero dropped writes, and crash failover within budget;
//! * [`mtls`] — real TCP + rustls TLS 1.3 mutual auth, three `HaRaftStore`s on
//!   loopback, failover, learner catch-up, clean shutdown, impostor rejection;
//! * [`seed`] — F-060: voters seeded offline from one archive checkpoint elect, serve
//!   it and accept writes; voters seeded from different archives never form a quorum;
//! * [`regress`] — one regression test per Phase-2 review finding;
//! * [`regress_r2`] — one regression test per Astra 6.2 R2 review finding (`P1-1` …
//!   `P1-7`, `P2-8`, `P2-9`);
//! * [`regress_r3`] — one regression test per Astra 6.2 R3 review finding (`P1-1` …
//!   `P1-7`, `P2-8` … `P2-10`);
//! * [`regress_r4`] — one regression test per Astra 6.2 R4 review finding (`P1-1` …
//!   `P1-3`, `P2-4` … `P2-6`);
//! * [`regress_r5`] — one regression test per Astra 6.2 R5 review finding (`P1-1`,
//!   `P1-2`, `P2-3` … `P2-5`) plus per-op `BatchOp::expect` on the HA write path;
//! * [`regress_r6`] — fail-closed uncertified checkpoints, forged peer snapshots,
//!   periodic checkpoint retries (`P2-1`) and oversized RingFull deduplication (`P2-2`);
//! * [`regress_r7`] — single-node `rk-raft-store-single` upgrade (both raw `RKCK` and
//!   empty-membership checkpoint) and fail-closed rejection of uncertified non-empty
//!   checkpoints;
//! * [`regress_r8`] — dynamic 1→5 growth, full authoritative checkpoints, minority
//!   partition safety (`{4, 5}` vs `{1, 2, 3}`), unsupported `RC` version rejection and
//!   textbook Raft voting rules;
//! * [`regress_r9`] — multi-removal survivors (`{3, 4, 5}` from `[1..5]`) recovering
//!   authoritatively with original `initial_voters`, and authoritative empty-voter
//!   pre-join checkpoints staying non-voting;
//! * [`regress_rc17`] — RC17 audit2 A2-2: two of three voters truncate the same
//!   acknowledged WAL entry at once (an up-to-date third repairs both; a lagging third
//!   never wins);
//! * [`regress_r11`] — Astra 6.2 R11 findings (`P1-1` immediate §4.1 membership on
//!   log append + rollback + §4.2.2 leader self-removal, `P1-2` full-ring single-node
//!   upgrade compaction, `P1-3` WAL-only single-node singleton guard, `P2-4`
//!   `initial_voters.len() <= MAX_MEMBERS`);
//! * [`regress_r12`] — Astra 6.2 R12 findings (`P1-1` textbook Raft §4.1/§5.2 voting on
//!   partial promotion delivery, `P1-2` per-record WAL replay spans releasing committed
//!   prefix `<= N`, `P1-3` authoritative upgrade snapshot before sidecar on single-node
//!   upgrade, `P1-4` single-pending-conf & current-term guards inside `RaftNode::append`,
//!   `P2-5` pre-WAL-open validation leaving rejected legacy WALs untouched, `P2-6`
//!   `MAX_MEMBERS` enforced only when recovery consumes `initial_voters`);
//! * [`regress_r13`] — Astra 6.2 R13 findings (`P1-1` upgrade recovery preserving
//!   committed `"RC"` membership changes, `P1-2` singleton guard enforced over legacy
//!   WAL even with nonzero sidecar, `P1-3` existing snapshot with stale `wal_floor = 0`
//!   raising floor to unwedge full ring, `P1-4` sole committed & active voter ignoring
//!   foreign quorum `Append`/`InstallSnapshot` while preserving growth & uncommitted
//!   shrink rollback, `P2-5` damaged legacy WAL with empty surviving prefix rejected
//!   without scrubbing, `P2-6` WAL-limit validation running before destructive recovery);
//! * [`regress_r14`] — Astra 6.2 R14 findings, closed by the persisted, wire-carried
//!   cluster lineage (`P1-1` WAL-truncated founder repaired by the quorum it promoted
//!   while a foreign-lineage snapshot stays refused, `P1-2` torn first HA group commit
//!   never misclassified as legacy, `P2-3` higher-term removed voter rejoining as a
//!   learner, `P2-4` lineage-free sidecar never bypassing damaged-WAL rejection, `P2-5`
//!   runtime `RingFull` floor refresh resealing an above-cap local snapshot, `P2-6` WAL
//!   limits validated before any corrupt checkpoint is removed);
//! * [`backup`] — cold backup / restore of 3-voter stores through
//!   `ha::backup::copy_snapshot_store`: the design-C `hard-state.marks` file travels
//!   with the `"HK"` sidecar, an `"HL"`-only backup still restores (and upgrades), and a
//!   copy that drops the mark file under `"HK"` fails closed (`CheckpointCorrupt`);
//! * [`regress_r15`] — Astra 6.2 R15 findings, closed by construction in R16 (`P1-1`
//!   unreleased `"HV"` / `"HW"` sidecars and lineage-free authoritative or wire HA
//!   snapshots fail closed without touching the WAL, `P1-2` only an unassigned joining
//!   learner ever adopts a lineage).
//! * [`transitions`] — election / leader-change observability: every role, term and
//!   leader transition recorded with reason, elapsed and idle ticks, bounded when not
//!   drained, and delivered by the threaded store to its observer.
//! * [`offline`] — F-046: the committed state of stopped voters rebuilt offline (no
//!   snapshot, snapshot + WAL tail, recycled WAL prefixes, majority, conflicts).
//! * [`slow_sidecar`] — a >1 s hard-state sidecar `fsync` on the WAL thread never stalls
//!   the event loop (no loop stall, step-down or election; writes and reads succeed).
//! * [`regress_f053`] — F-053: leader-crash failover p99 below the `three-node-ha`
//!   budget at the production election timing (split pre-votes converge in one round).
//! * [`regress_held_snapshot`] — a delayed snapshot of entries a follower already holds
//!   durably never voids the acknowledged entries above it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::cast_possible_truncation,
    clippy::cast_lossless,
    clippy::match_same_arms,
    clippy::needless_pass_by_value,
    clippy::missing_panics_doc,
    unreachable_pub,
    missing_docs
)]

mod audit;
mod backup;
mod catchup;
mod dst;
mod forward;
mod mtls;
mod nemesis;
mod offline;
mod regress;
mod regress_check_align;
mod regress_f053;
mod regress_held_snapshot;
mod regress_r11;
mod regress_r12;
mod regress_r13;
mod regress_r14;
mod regress_r15;
mod regress_r2;
mod regress_r3;
mod regress_r4;
mod regress_r5;
mod regress_r6;
mod regress_r7;
mod regress_r8;
mod regress_r9;
mod regress_rc17;
mod seed;
mod sim;
mod slow_sidecar;
mod transitions;
mod ttl_expiry;
