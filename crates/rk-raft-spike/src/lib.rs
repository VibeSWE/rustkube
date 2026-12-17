//! # `rk-raft-spike` — Phase-0 Consensus Library Spike (`spike-raft-lib`, ADR-001)
//!
//! Empirical evaluation of **`openraft` (`0.9.26`)** vs **`raft-rs` (`raft 0.7.0`)** to lock the
//! consensus library decision for **ADR-001** (`docs/architecture/decisions.md`,
//! `docs/architecture/01-storage-and-consensus.md` §2.1 & §5) ahead of Phase-2 `rk-raft-store-ha`.
//!
//! > **Scope & CI quarantine guardrail:** This crate ends in `-spike`, is never depended on by any
//! > shipped RustKube crate (`cargo xtask dep-lint` clean), is excluded from `[workspace]
//! > default-members` and Tier-1 CI (`scripts/ci-tier1.sh` stays `protoc`-free and `< 90s`), is
//! > verified in Tier-2 CI with `protobuf-compiler`, and compiles cleanly under
//! > `#![forbid(unsafe_code)]`, `panic = "abort"`, and MSRV Rust `1.85.0`.
//!
//! ---
//!
//! ## ADR-001 Library Decision: Select `raft-rs` (`raft 0.7.x`) over `openraft`
//!
//! **Winner:** **`raft-rs` (`raft 0.7.x` Sans-I/O state machine)**.
//!
//! `raft-rs` wins decisively over `openraft 0.9.26` on every measured Phase-0 criterion under an
//! apples-to-apples benchmark (identical keyed `BTreeMap<String, Vec<u8>>` KV apply before client
//! reply, compact binary WAL/TCP framing with equivalent leader WAL byte volume within 2%, and the
//! same RTT/jitter distribution):
//!
//! 1. **True parallel leader WAL write + network replication (ADR-001 §2.1):**
//!    `raft::RawNode` separates `ready.messages()` (sent over TCP *before* local `fdatasync`) from
//!    `ready.persisted_messages()` (sent *after* local `fdatasync`) and provides non-blocking
//!    `advance_append_async` + `on_persist_ready`. On a healthy 3-node cluster (1 ms base LAN RTT +
//!    0–5 ms simulated Tailscale jitter from the same distribution + real `fdatasync`), `raft-rs`
//!    cuts end-to-end client KV apply latency by **27.7% at p50** (`9.31 ms` vs `12.88 ms`) and
//!    **29.1% at p95** (`11.52 ms` vs `16.24 ms`).
//!    Under a **200 ms leader disk stall**, both engines gate local leader KV apply on local WAL
//!    completion (`201.07 ms` vs `207.65 ms` p50), **but** `raft-rs` still broadcasts `MsgAppend`
//!    and `MsgHeartbeat` immediately so both followers form a durable 2/3 quorum in **`8.26 ms` p50**
//!    (commit-detection liveness) with zero heartbeat stall, whereas `openraft 0.9.26` blocks
//!    `RaftCore` on `LogFlushed` before sending `Command::Replicate` (and `client_write` does not
//!    expose a separate pre-apply commit-detection metric).
//!    (`openraft 0.10.x` makes `append()` non-blocking, but raises MSRV to Rust `1.88`, violating
//!    RustKube's `1.85` MSRV, while keeping the same binary/dependency footprint.)
//! 2. **2.97× smaller `.text` delta & 26.9% lower 3-process idle PSS (ADR-016 / ADR-019 / ADR-020):**
//!    In isolated release LTO builds (`opt-level = "s"`, `lto = "fat"`, `codegen-units = 1`,
//!    `panic = "abort"`, `strip = "symbols"`), `raft-rs` adds **`+235 KiB` `.text`** (`+318 KiB`
//!    stripped) vs `openraft`'s **`+698 KiB` `.text`** (`+884 KiB` stripped), uses **2.7× fewer
//!    added runtime crates** (`+18` vs `+49`), and consumes **26.9% less total idle PSS** across
//!    3 OS processes (`1.80 MiB` vs `2.47 MiB`).
//! 3. **Native Sans-I/O `rk-dst` deterministic simulation (ADR-022 / `docs/architecture/dst-and-property-testing.md`):**
//!    `RawNode::tick()` / `step()` / `ready()` has zero async runtime, zero background tasks, and
//!    zero ambient `thread_local!` state, completing 32-seed fault sweeps **2.1× faster** (`0.41 s`
//!    vs `0.85 s` on `gboat`) and fitting ADR-022's `current_thread` runtime and event-driven
//!    deadline timers cleanly.
//!
//! ### Explicit Phase-2 ADR-020 Dependency Mitigation for `rk-raft-store-ha`
//!
//! Empirical audit uncovered one concrete ADR-020 wart in upstream `raft 0.7.0`:
//! `raft 0.7.0` unconditionally depends on legacy `protobuf 2.28.0` and `slog 2.8.2`, and
//! `raft-proto 0.7.0` with `prost-codec` additionally pulls `prost 0.11.9` (banned in shipped core
//! crates by `xtask dep-lint`), `lazy_static 1.5.1`, and requires `protoc` at build time.
//! Furthermore, `raft-0.7.0/src/raft.rs:2810` calls `rand::thread_rng()` inside
//! `reset_randomized_election_timeout()` (neutralized cleanly in DST via
//! `max_election_tick = min_election_tick + 1` plus `DstRng` jitter).
//!
//! When implementing Phase-2 `rk-raft-store-ha`, adopt `raft-rs`'s proven Sans-I/O state machine via
//! one of two clean paths (decided at Phase-2 kickoff):
//! - **Preferred (zero-dep ADR-020 ideal):** Vendor/adapt `raft-rs`'s ~2.5 kLOC Sans-I/O core
//!   (`raft`, `raft_log`, `tracker`, `raw_node`), replacing `eraftpb` Protobuf structs with plain
//!   Rust structs + zero-dep binary framing, removing `protobuf 2`, `prost`, `slog`, `protoc`,
//!   `unsafe` (4 lines in `raft`, 50 in `protobuf`), and `rand::thread_rng()` in one step.
//!   *(Note: the `< 120 KiB` `.text` delta / `0` extra-crate target for this stripped Sans-I/O core
//!   is an engineering projection that still requires Phase-2 build-and-measure validation.)*
//! - **Pragmatic fallback:** Depend on `raft 0.7.x` directly behind a narrow `xtask dep-lint`
//!   allowlist on `rk-raft-store`, accepting the measured `+235 KiB` `.text` delta (still 2.97×
//!   smaller than `openraft`).
//!
//! ---
//!
//! ## Empirical Evidence (`gboat` `large` Linux VM: `bx_mx38cs28`)
//!
//! **Test Environment:** Linux `7.0.0-1018-gcp` (`x86_64`), 8 vCPU Intel Xeon @ 2.20 GHz,
//! 15 GiB RAM, `rustc 1.100.1` + MSRV `1.85.0`, `libprotoc 3.21.12`.
//! Release profile: `opt-level = "s"`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`,
//! `strip = "symbols"`.
//!
//! ### 1. 3-Node Real Loopback-TCP + Real `fdatasync` WAL Latency (Apples-to-Apples)
//!
//! Network profile: `1 ms` base LAN RTT (`500 µs` one-way) + `0–5 ms` simulated Tailscale jitter
//! (`0–2500 µs` one-way), sampled from the **same distribution** per engine. Heartbeat `100 ms`,
//! election timeout `500–1000 ms`, `512 B` value payload + key `"k-{seq}"` per write, shared
//! [`wal::AsyncDiskWal`] (CRC32C framing, `File::sync_data` + adaptive group commit), compact
//! binary WAL/TCP framing on both engines (`45,280 B` `openraft` vs `44,400 B` `raft-rs` leader WAL
//! bytes over the 80 normal writes — within 2%), and identical `BTreeMap<String, Vec<u8>>` KV apply
//! before completing the client's write response.
//!
//! #### 1a. End-to-End Client KV Apply Latency (Apples-to-Apples)
//!
//! | Engine | Scenario | Writes (`n`) | Client Apply p50 | Client Apply p95 | Client Apply max | Spurious Elections |
//! | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
//! | `openraft 0.9.26` | Normal healthy 3-node | 80 | 12.88 ms | 16.24 ms | 16.98 ms | 0 |
//! | `raft-rs 0.7.0` | Normal healthy 3-node | 80 | **9.31 ms** | **11.52 ms** | **12.61 ms** | 0 |
//! | `openraft 0.9.26` | Stalled Follower `200 ms` disk stall | 60 | 13.27 ms | 16.08 ms | 16.47 ms | 0 |
//! | `raft-rs 0.7.0` | Stalled Follower `200 ms` disk stall | 60 | **9.98 ms** | **12.88 ms** | **16.26 ms** | 0 |
//! | `openraft 0.9.26` | Leader `200 ms` disk stall | 10 | 207.65 ms | 210.21 ms | 210.21 ms | 0 |
//! | `raft-rs 0.7.0` | Leader `200 ms` disk stall | 10 | 201.07 ms | 202.85 ms | 202.85 ms | 0 |
//!
//! #### 1b. Commit-Detection Liveness vs. Client KV Apply During Leader Disk Stall
//!
//! | Engine | Scenario | Writes (`n`) | Quorum Commit-Detection p50 | Quorum Commit-Detection p95 | Client KV Apply p50 | Client KV Apply p95 | Notes |
//! | :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |
//! | `openraft 0.9.26` | Leader `200 ms` disk stall | 10 | `n/a (blocks on apply)` | `n/a (blocks on apply)` | 207.65 ms | 210.21 ms | `RaftCore::append_to_log` awaits `LogFlushed` before `Command::Replicate`; `client_write` returns only after local apply |
//! | `raft-rs 0.7.0` | Leader `200 ms` disk stall | 10 | **8.26 ms** | **48.38 ms** | **201.07 ms** | **202.85 ms** | Both followers persist 2/3 quorum via immediate `MsgAppend` before leader WAL completes; local leader KV apply waits for leader WAL |
//!
//! ### 2. Release Binary Size, Dependency Footprint, Idle RSS/PSS & Wakeups
//!
//! Measured with isolated feature builds (`baseline-probe`, `openraft-probe`, `raft-rs-probe`) and
//! real 3-process clusters on `bx_mx38cs28` (`smaps_rollup` + 2-second idle
//! `voluntary_ctxt_switches` window):
//!
//! | Metric | `baseline-probe` | `openraft-probe` (`0.9.26`) | `raft-rs-probe` (`0.7.0`) |
//! | :--- | ---: | ---: | ---: |
//! | Stripped binary bytes | 479,920 B (469 KiB) | 1,385,312 B (+884 KiB) | **805,272 B (+318 KiB)** |
//! | ELF `.text` bytes | 354,344 B (346 KiB) | 1,068,736 B (+698 KiB) | **594,736 B (+235 KiB)** |
//! | ELF `.rodata` bytes | 36,966 B (36 KiB) | 83,278 B (+45 KiB) | **57,070 B (+20 KiB)** |
//! | ELF `.data` / `.bss` bytes | 2,672 B / 208 B | 2,808 B / 272 B | 3,080 B / 272 B |
//! | Transitive normal crates | 26 | 75 (+49) | **44 (+18)** |
//! | Transitive normal+build crates | 26 | 76 (+50) | 72 (+46, `protoc` + `prost-build`) |
//! | 3-Process total idle RSS | — | 11,232 KiB (10.97 MiB) | **9,440 KiB (9.22 MiB)** |
//! | 3-Process total idle PSS | — | 2,527 KiB (2.47 MiB) | **1,847 KiB (1.80 MiB)** |
//! | 3-Process idle `Pss_Anon` / `Pss_File` | — | 1,008 KiB / 1,519 KiB | **844 KiB / 1,003 KiB** |
//! | Idle wakeups/s per node (100 ms hb) | — | 17.0–21.5 /s (event timers) | 45.0–47.5 /s (50 ms tick loop; `< 6/s` with ADR-022 deadline timer) |
//! | `unsafe` lines in candidate `src/` | 0 | 0 (`openraft`) | 4 (`raft`), 50 (`protobuf 2.28`) |
//! | Notable heavy/flagged deps | — | `clap` (derive+env), `chrono`, `tokio` (`rt-multi-thread`), `futures`, `tracing`, `byte-unit`, `derive_more`, `anyerror` | `prost 0.11` (ADR-020 banned), `protobuf 2.28`, `slog 2.8`, `lazy_static`, `protoc` |
//!
//! ### 3. Deterministic-Clock / `rk-dst` Simulation Hook Findings
//!
//! Both candidates pass full 32-seed `rk-dst` fault sweeps (`SimClock`, `DstRng`, `SimNetwork`
//! drops/reordering/isolation, `SimWalDevice` 200-tick stalls and abrupt power-loss crash + CRC32C
//! recovery, persistent single-leader-per-term safety, live state-machine agreement) plus
//! bit-for-bit same-seed full event-transcript hash determinism with zero wall-clock `sleep`:
//!
//! - **`tests/dst_raft_rs.rs` (`raft-rs 0.7.0`):** `0.41 s` on `bx_mx38cs28` for 32 seeds +
//!   full transcript-hash replay. Pure synchronous `RawNode::tick()` / `step()` / `ready()` /
//!   `advance_append_async()` / `on_persist_ready()`. Neutralizes internal `rand::thread_rng()`
//!   (`raft.rs:2810`) deterministically via `max_election_tick = min_election_tick + 1` + `DstRng`
//!   election-tick jitter, preserves configured `election_tick` across crashes, and verifies
//!   `raft_log.persisted` quorum bounds + committed log matching on every tick.
//! - **`tests/dst_openraft.rs` (`openraft 0.9.26`):** `0.85 s` on `bx_mx38cs28` for 32 seeds +
//!   full transcript-hash replay. Works via a custom `openraft::AsyncRuntime` (`DstInstant`,
//!   `DstSleep`, `DstTimeout`, `DstThreadRng`, `DstOneshot`), verifies abrupt crash recovery
//!   without graceful `shutdown()`, but requires ambient `thread_local!` state because
//!   `AsyncRuntime` methods and `Instant::now()` are static, spawns multiple hidden background
//!   tasks (`RaftCore`, `Tick`, `ReplicationCore`, state machine), and couples to `tokio::sync`.
//!
//! ---
//!
//! ## Reproducing the Benchmarks
//!
//! - **Fast spike verification suite (`~2.0 s`, requires `protoc`):**
//!   `cargo test --locked -p rk-raft-spike`
//! - **Full 3-node loopback-TCP + real `fdatasync` normal & 200 ms stalled-disk benchmarks:**
//!   `RK_RAFT_SPIKE_BENCH=1 cargo test --locked --release -p rk-raft-spike --test bench_3node -- --nocapture --test-threads=1`

#![warn(missing_docs)]
// Frozen Phase-0 spike (ADR-001 decided): it predates the workspace result-drop
// and truncation lints (`cf8ef19`), and its best-effort `oneshot`/channel sends,
// stringly spike errors, and spike casts are not worth rewriting. Shipped crates
// keep these lints denied.
#![allow(
    clippy::cast_possible_truncation,
    clippy::let_underscore_must_use,
    clippy::map_err_ignore
)]

pub mod net;
pub mod wal;

#[cfg(feature = "openraft-engine")]
pub mod openraft_node;

#[cfg(feature = "raft-rs-engine")]
pub mod raft_rs_node;

/// Selected consensus engine for RustKube ADR-001 (`spike-raft-lib`).
pub const ADR_001_SELECTED_LIBRARY: &str = "raft-rs";
