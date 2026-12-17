//! `rustkube-anchor` (ADR-007, build-graph node `rustkube-rt`): the inert process at the
//! root of the 3-process zero-shim runtime.
//!
//! ```text
//! rustkube-anchor  (PR_SET_CHILD_SUBREAPER, fd store, rt respawner; this crate)
//!   └─ rustkube-rt (single-threaded epoll supervisor, kubelet UDS API; respawned)
//!        └─ rustkube-launch (transient: namespaces/cgroup/rootfs, hands fds back, exits)
//!             └─ container pid 1  ── reparents to the anchor when launch exits
//! ```
//!
//! The anchor holds only what `rustkube-rt` cannot recover after a crash: per container
//! `(id, pid, pidfd, stdout_r, stderr_r, [stdin_w], reaped status, log_error)` in a fixed-capacity
//! [`table::FdTable`]. It parses no container spec, applies no policy, runs no async
//! runtime and allocates nothing in steady state, so it virtually never changes or
//! crashes. Everything else (specs, state, events) lives in rt's durable journal.
//!
//! ## Contracts (each pinned by a unit test in this crate)
//!
//! | contract | where | test |
//! |---|---|---|
//! | versioned 88 B records, `RKA` + version byte, explicit mismatch error | [`wire`] | `wire::tests::version_mismatch_is_reported_by_recv`, proptests |
//! | `SO_PEERCRED`: uid == anchor uid **and** pid == spawned rt | [`table::authorize`] | `table::tests::peer_authorization` |
//! | every `Store` answered (`StoreAck`/`StoreRejected`), fds closed on reject | [`anchor`] | `store_ack_and_table_full_rejection` |
//! | `StoreAck` carries an early-reaped `Option<i32>` status (verified `poll` + `waitid(P_PIDFD, WNOWAIT)` = `ECHILD`) | [`anchor::verify_early_reaped`] | `store_ack_carries_status_reaped_before_store`, `early_ring_take_and_pid_reuse_guard` |
//! | atomic slot rollback when `StoreAck` cannot be sent | [`anchor`] | `store_ack_send_failure_evicts_new_slot` |
//! | non-blocking client: stalled rt dropped on `EAGAIN`, reaping continues | [`anchor`] | `stalled_client_is_dropped_not_blocked` |
//! | resumable replay (pause on `EAGAIN`, resume on `EPOLLOUT`) | [`anchor`] | `replay_resumes_after_eagain` |
//! | `LogError` sticky across rt generations | [`anchor`] | `log_error_is_sticky_across_replay` |
//! | optional parked stdin writer (4-fd `Store`/`Entry`), closed by `CloseStdin` | [`anchor`] | `stdin_writer_is_parked_replayed_and_closed` |
//! | epoch-tagged epoll slot tags (stale events for reused slots ignored) | [`table::slot_tag`] | `table::tests::slot_tags_carry_epoch` |
//! | exponential respawn backoff, reset after a stable run | [`table::Backoff`] | `table::tests::backoff_doubles_caps_and_resets_when_stable` |
//! | bounded `Watch` table (prompt reaping of exec sessions) | [`anchor`] | `watch_table_is_bounded_and_released_on_fire` |
//! | `EINTR` retried on every `sendmsg`/`recvmsg`/`poll`/`waitid` | [`wire`], [`anchor`] | code review |
//!
//! ## rt lifecycle
//!
//! * rt is spawned with `RK_RT_GENERATION=<n>`; its pidfd is the **only** death signal.
//!   Client EOF alone just drops the connection, so an rt that upgrades itself with
//!   `execve` (same pid) reconnects, sends `Hello`, and gets every slot replayed: the
//!   zero-downtime upgrade path needs no anchor cooperation.
//! * `spawn_rt` is atomic: if `pidfd_open` or `epoll_ctl` fails after `fork`, the new
//!   rt is `SIGKILL`ed and reaped before the error is returned and a respawn scheduled.
//! * `RLIMIT_NOFILE` is raised soft → hard at startup (up to 4 fds per slot).
//!
//! ## Measured (privileged `gboat` `large` VM, Linux 7.0)
//!
//! See `rustkube_rt` crate docs: the combined `anchor + rt` RSS/PSS and crash-recovery
//! numbers are recorded there next to the E2E that measures them.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
// Every non-test integer cast must be lossless or explicitly justified (`TryFrom`,
// checked math, or a targeted `#[allow]` stating the invariant).
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]
#![warn(missing_docs)]

pub mod anchor;
pub mod cli;
pub mod log;
pub mod table;
pub mod trim;
pub mod wire;

pub use wire::{ContainerId, Msg, Op};
