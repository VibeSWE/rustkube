//! `rustkube-rt` + `rustkube-launch` (ADR-007, build-graph node `rustkube-rt`): the
//! zero-shim container runtime under `rustkube-anchor`.
//!
//! ```text
//! kubelet ──UDS (rt.sock, 0700 dir, SO_PEERCRED)──▶ rustkube-rt (1 thread, epoll)
//!                                                    │ SOCK_SEQPACKET + SCM_RIGHTS
//! rustkube-anchor (subreaper, fd store) ◀────────────┘
//!   └─ rustkube-rt ─┬─ rustkube-launch (transient) ─▶ container pid 1 (reparents to anchor)
//!                   └─ journal/events.journal (durable seq-numbered events)
//! ```
//!
//! * **Sandboxes are zero-pause**: `rustkube-launch sandbox` pins fresh `net`/`ipc`/`uts`
//!   namespaces with nsfs bind mounts under `<run_dir>/sandboxes/<pod-uid>/`; containers
//!   `setns` into them. Teardown unmounts the pins ([`launch::unpin_sandbox`]).
//! * **Containers**: `rustkube-launch container` joins a cgroup v2 leaf
//!   (`memory.max`, `memory.swap.max=0`, `memory.oom.group=1`, `pids.max`, `cpu.max`),
//!   the sandbox namespaces, new pid/mnt/cgroup namespaces, optional `pivot_root`
//!   rootfs (read-only root covers every submount; refused in host-binary mode),
//!   `nodev` `/dev`, `env_clear` + explicit env, uid/gid/groups, `no_new_privs`,
//!   bounding/ambient caps — then hands `pidfd + stdout/stderr` back via `SCM_RIGHTS`
//!   and holds the payload **uncommitted** until rt's commit ACK, which rt sends only
//!   after the anchor's `StoreAck`, adoption and the journaled `ContainerStarted`
//!   (abort/EOF ⇒ `SIGKILL` + `cgroup.kill` + `rmdir`). Leaves are `<pod>/ctr-<id>`.
//! * **Exec**: the launcher turns non-dumpable, joins the target's
//!   `cgroup`/`net`/`ipc`/`uts`/`pid` namespaces but **never** its mount namespace, and
//!   `fork`s itself (no helper `execve`, so dumpability is never reset); the forked
//!   child joins `mnt` immediately before the user command's `execve`, so no host code
//!   runs over the container's files and no container library is ever loaded into it.
//! * **PLEG** ([`pleg`]): pidfd readiness + `PIDFD_INFO_EXIT` ([`exitinfo`], with the
//!   anchor-waitid fallback below 6.15), one inotify fd over `memory.events.local`
//!   (`oom_kill` → `OOMKilled`) and `cgroup.events` (`populated 0` → leaf removal),
//!   `IN_Q_OVERFLOW` → full rescan.
//! * **Journal** ([`journal`]): every state change is a seq-numbered event, fsync-free
//!   appends + atomic compaction; it is rt's only durable state, so `seq` and state
//!   survive `kill -9`. Kubelets resume with `SubscribeEvents{from_seq}` (exact, in
//!   order, no gaps, no duplicates) or get `ResyncRequired` + `Snapshot`.
//! * **CRI logs** ([`crilog`]): `<RFC3339Nano> stdout|stderr F|P <line>`, `0750` dirs,
//!   `0640` `O_NOFOLLOW` files tightened with `fchmod`, bounded partial lines, in-loop
//!   atomic rotation (`max_log_size_bytes` / `max_log_files`, no gzip); a failed append
//!   is reported to the anchor (`LogError`) and journaled (`ContainerLogIncomplete`),
//!   sticky across rt generations. Logs are confined below `--log-root` (`O_NOFOLLOW`
//!   component walk, regular files only).
//!
//! ## Contracts (pinned by tests)
//!
//! | contract | test |
//! |---|---|
//! | API frame codec total + round-trip | `api::tests` proptests |
//! | journal records, torn tail, idempotent replay | `journal::tests` proptests |
//! | CRI formatter round-trip, rotation keeps every line, `0640` | `crilog::tests` |
//! | id / pod-uid / path validation never traverses | `ids::tests` proptests |
//! | OOM + `cgroup.events` parsers | `cgroup::tests` |
//! | overflow ⇒ rescan all; exit classification | `pleg::tests` |
//! | `< 6.15` fallback ordering (no false 137) | `exitinfo::tests::fallback_*` |
//! | event cursor: in order, no gaps/dups, evicted ⇒ `ResyncRequired` | `server::tests` |
//! | anchor `StoreAck` rollback, `SO_PEERCRED`, stalled client, early status kept until commit, incarnation-matched `Remove` | `rustkube_anchor` tests |
//! | failed append never advances seq/state; oversized events refused, never clamped | `journal::tests` |
//! | compaction = header + one record per object (scales to any count); encoder failure aborts without replacing; near-max container survives compaction; R1 container records decode | `journal::tests` |
//! | `CreateContainer` refuses a spec whose event *or* compacted snapshot record exceeds `MAX_RECORD` | `journal::tests`, `tests/lifecycle.rs` |
//! | anchor slot (sticky `LogError`) held until `log_incomplete` is journaled; `StoreAck` matched on `(id, pid)` | `supervise::tests` |
//! | pre-R2 `<id>` leaves adopted; never a control file or another container's leaf | `ids::tests` |
//! | log confinement (symlink / FIFO / escape), rotation never prunes siblings | `crilog::tests` |
//! | near-`MAX_FRAME` create refused cleanly; id reuse after an in-line drain | `tests/lifecycle.rs` |
//! | exec never runs host code in the container mnt ns and stays non-dumpable from before `setns(pid)` to the user `execve`; read-only submounts; sticky `log_incomplete` | `tests/e2e.rs` |
//! | exec child: zero heap allocation after `fork`; non-dumpable re-verified after `setgid`/`setuid` (E2E under `fs.suid_dumpable=1`) | `tests/alloc.rs`, `tests/e2e.rs` |
//! | commit = ACK sent **and** launcher exit 0; adopted *running* container persists `log_incomplete` (rate-limited retry); busy pod UID never reused / never cleaned while live | `supervise::tests`, `handlers::tests` |
//! | full lifecycle unprivileged (`--isolation none`) | `tests/lifecycle.rs` |
//! | Exit Criteria 1–3 + rotation on a privileged host | `tests/e2e.rs` (`RK_RT_REQUIRE_E2E=1`) |
//!
//! ## Measured (privileged `gboat` `large` VM, Linux 7.0, release build)
//!
//! From the `RK e2e ...` lines of `tests/e2e.rs` (see also [`MEASURED`]):
//!
//! | what | value |
//! |---|---|
//! | anchor (release bin), steady | RSS 2308 KiB, PSS 556 KiB |
//! | rt, steady | RSS 2700 KiB, PSS 948 KiB (`VmHWM` 2700 KiB) |
//! | anchor + rt, steady → after rt crash recovery | RSS 4.89 → 4.87 MiB, PSS 1.47 → 1.45 MiB |
//! | resident launchers | 0 |
//! | OOM | code 137, signal 9, `OOMKilled`, `oom_kills=3`, via `PIDFD_INFO_EXIT` |
//! | EC1 rt `SIGKILL` → respawned + ready | 109 ms; `recovery_done` in 1367 µs |
//! | EC1 recovery | 27/27 entries adopted, 3 crash-window exits resolved, 0 lost |
//! | EC2 rt fds before/after churn | 10 / 10 |
//! | EC3 journal replay | 15 live, 17 missed while disconnected, 17 replayed, head 32 |
//! | CRI rotation | 3 files, 3083 lines retained, first retained 16917 |
//! | unprivileged suite / E2E suite | 529 ms / 4082 ms |

#![warn(missing_docs)]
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

pub mod api;
pub mod apparmor;
pub mod bootmark;
pub mod cgroup;
pub mod client;
pub mod codec;
pub mod crilog;
pub mod devcg;
pub mod exetrim;
pub mod exitinfo;
pub mod handlers;
mod home_env;
pub mod ids;
pub mod isoledger;
pub mod journal;
pub mod launch;
mod launch_cgroup_view;
pub mod oom;
pub mod pleg;
#[cfg(test)]
mod rro_tests;
pub mod rt;
pub mod seccomp;
pub mod server;
pub mod supervise;
pub mod sys;
pub mod transport;
pub mod userns;
pub mod util;

pub use rustkube_anchor::emit;
pub use rustkube_anchor::wire;

/// argv\[0\] of the rt role: every self-exec of rt sets it, so the multicall
/// `rustkube` binary dispatches the re-exec back to rt.
pub const RT_ARGV0: &str = "rustkube-rt";
/// argv\[0\] of the launch role: rt runs `--launch` and launch re-runs
/// itself with it, so the multicall `rustkube` dispatches to launch.
pub const LAUNCH_ARGV0: &str = "rustkube-launch";

/// Numbers measured by `tests/e2e.rs` on the reference VM (see crate docs).
pub const MEASURED: &str = concat!(
    "anchor rss=2308KiB pss=556KiB; rt rss=2700KiB pss=948KiB; ",
    "combined rss=4.89MiB pss=1.47MiB (4.87/1.45 after recovery); ",
    "oom code=137 sig=9 OOMKilled oom_kills=3 via=PIDFD_INFO_EXIT; ",
    "ec1 respawn_to_ready=109ms recovery=1367us adopted=27/27 ",
    "crash_window_exits=3 lost=0; ec2 rt_fds=10->10; ",
    "ec3 live=15 missed=17 replayed=17 head=32; ",
    "rotation files=3 retained=3083"
);
