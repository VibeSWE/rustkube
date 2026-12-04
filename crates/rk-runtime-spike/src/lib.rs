//! # `rk-runtime-spike` — `spike-runtime-3proc` (Phase 0, Track 07, ADR-007 / ADR-023)
//!
//! Throwaway evidence crate for the ADR-007 **3-process zero-shim runtime**. It holds the
//! decision record for this spike, so its findings live here (and in the tests), not in
//! Markdown.
//!
//! ```text
//!   rustkube-anchor  (PR_SET_CHILD_SUBREAPER, FD store, rt respawner; no async, no threads)
//!     │  abstract AF_UNIX SOCK_SEQPACKET "@<name>"  (fixed 64 B records + SCM_RIGHTS)
//!     ├── rustkube-rt  (single-threaded epoll supervisor, CRI logs, exit resolution)
//!     │     └── rustkube-launch  (short-lived: cgroup leaf + unshare + pipes + pidfd → exit)
//!     │           └── container pid 1   ──reparents on launcher exit──▶ anchor
//!     └── container pid 1 …  (every container is the anchor's child once its launcher exits)
//! ```
//!
//! * [`anchor`]: `rustkube-anchor`. Parks `(id, pid, pidfd, stdout_r, stderr_r)` in a
//!   fixed [`anchor::FdTable`] and answers every `Store` with `StoreAck` or
//!   `StoreRejected`. It reaps with `waitpid(-1, WNOHANG)` whenever a parked pidfd or
//!   rt's pidfd becomes readable, plus a 5 s orphan sweep, and replays every slot to the
//!   rt it spawned (`SO_PEERCRED`-authenticated) on `Hello`. It respawns rt after a fixed
//!   backoff.
//! * [`rt`]: `rustkube-rt`. Startup probes `PIDFD_INFO_EXIT`, sends `Hello`, adopts the
//!   replayed fds, resolves crash-window exits, and — until the anchor reports
//!   `BOOTSTRAPPED` — launches the missing part of the initial set. After that a single
//!   `epoll_wait` turns pipe bytes into CRI log lines and pidfd readiness into exits.
//! * [`launch`]: `rustkube-launch`. It receives its rt socket as **stdin** (fd 0), so it
//!   needs no `pre_exec` and no fd-number plumbing. It joins a cgroup v2 leaf, unshares
//!   mnt/uts/ipc/pid/net/cgroup (+user when unprivileged), spawns the payload as pid 1
//!   with an allowlisted environment, sends `Launched` +
//!   `SCM_RIGHTS[pidfd, stdout_r, stderr_r]`, and **exits**.
//! * [`wire`]: the allocation-free 64-byte record protocol (proptest-fuzzed decoder).
//! * [`exitinfo`]: `PIDFD_GET_INFO`/`PIDFD_INFO_EXIT` classification, the runtime probe,
//!   and the pure [`exitinfo::resolve_exit`] policy (which also covers the `< 6.15`
//!   fallback).
//! * [`sys`]: the crate's only `unsafe` (the `PIDFD_GET_INFO` ioctl and `unshare`).
//!
//! ## Exit criteria (graph.yaml `spike-runtime-3proc`): all met
//!
//! | criterion | result |
//! |---|---|
//! | all pidfds and pipes restored | `recovery_done gen=2 entries=25 live=22 exited=3` (26 launched, `c01` finished + released before the crash). All 22 live containers kept streaming stdout+stderr through the restored pipes with **0 log gaps** on the measured workload (scope: see finding 4) |
//! | missed exit code recovered | c13 got `SIGTERM` while rt was dead → `exited code=42 via=PIDFD_INFO_EXIT ioctl_raw=0x2a00 anchor_status=0x2a00`. Also c05 `SIGKILL` → `signal=9`/137 and c21 `exit 7`. With `--exit-info fallback` (the `< 6.15` path forced) the same three resolve `via=anchor-waitid` to the same codes |
//! | RSS vs 467 MiB shim baseline | anchor + rt + **0** resident shims = **4.50 MiB VmRSS** for 25 live containers, vs 26 × `containerd-shim-runc-v2` = 467 MiB RSS: **~104× less, RSS-to-RSS**. PSS (shared libc/ld.so pages amortized) is **1.09 MiB**; PSS is reported alongside, never divided into the shim's RSS |
//!
//! ## Evidence: privileged `gboat` `large` VM (real namespaces + cgroup v2), audit R2
//!
//! `uname -r` = **`7.0.0-1018-gcp`** (8 vCPU / 16 GiB, uid 0, rustc 1.100.1). This kernel
//! has native `PIDFD_INFO_EXIT`. The run was
//! `RK_RUNTIME_SPIKE_E2E=1 RK_REQUIRE_PRIVILEGED=1 cargo test --locked --release -p rk-runtime-spike -- --nocapture`
//! (both E2E modes, 26.2 s):
//!
//! ```text
//! RK rt kernel uname=7.0.0-1018-gcp expected=supported probe=supported ioctl=Exit(10752) effective=supported
//! RK rt ready gen=1 launched=26 tracked=26 anchor_slots=26 anchor_capacity=26 took_ms=76
//! RK anchor peer_rejected pid=7212 uid=0 reason=Pid rt_pid=7765 client_kept=true   (impostor: ECONNRESET, 0 records)
//! RK rt exited id=c01 how=live exited code=3 k8s_exit_code=3 via=PIDFD_INFO_EXIT ioctl_raw=0x300   (rt unaffected)
//! timeline: rt dead +472µs; crash-window exits done +61ms; respawn +4.006s; recovery_done +4.009s
//! RK rt recovery_done gen=2 entries=25 live=22 exited=3 anchor_capacity=26 bootstrapped=1 took_us=676
//! RK rt exited id=c05 how=recovered signaled signal=9 core=false k8s_exit_code=137 via=PIDFD_INFO_EXIT ioctl_raw=0x9 anchor_status=0x9
//! RK rt exited id=c13 how=recovered exited code=42 k8s_exit_code=42 via=PIDFD_INFO_EXIT ioctl_raw=0x2a00 anchor_status=0x2a00
//! RK rt exited id=c21 how=recovered exited code=7 k8s_exit_code=7 via=PIDFD_INFO_EXIT ioctl_raw=0x700 anchor_status=0x700
//! RK rt finished id=c13 logs=complete anchor_slot=released fds=closed cgroup_leaf=removed   (also c01, c05, c21)
//! post-restore: min new stdout ticks per live container = 12, log gaps = 0
//! fd hygiene (gen2, 22 live): rt pidfds=22 rt log fds=22 anchor pidfds=23 (= live + rt)
//! SIGSTOP rt2: 16 exits reaped by anchor in 362ms while rt stopped; RK anchor client_dropped reason=stalled_eagain
//! RK rt recovery_done gen=3 entries=22 live=6 exited=16 anchor_capacity=26 bootstrapped=1   (all 16: exited code=5)
//!
//! | process (KiB)          |   VmRSS |     Rss |     Pss | Pss_Anon | Pss_File | Private_Dirty |
//! | anchor (25 live)       |    2260 |    2260 |     513 |      140 |      373 |           140 |
//! | rt gen1 (25 live)      |    2352 |    2352 |     601 |      204 |      397 |           204 |
//! | anchor (22 live)       |    2264 |    2264 |     516 |      140 |      376 |           140 |
//! | rt gen2 (22 live)      |    2292 |    2292 |     587 |      196 |      391 |           196 |
//! | resident shims         | 0 before / 0 after |
//! anchor+rt+0 shims: VmRSS 4.50 MiB (pre-crash), 4.45 MiB (post-recovery) vs 467 MiB
//!   containerd-shim RSS baseline => 104x smaller (RSS-to-RSS); PSS 1.09 MiB / 1.08 MiB
//!
//! --exit-info fallback (same VM, `< 6.15` path forced):
//! RK rt exited id=c01 how=live exited code=3 k8s_exit_code=3 via=anchor-waitid anchor_status=0x300 waited_us=174
//! RK rt exited id=c13 how=recovered exited code=42 k8s_exit_code=42 via=anchor-waitid anchor_status=0x2a00
//! RK rt recovery_done gen=3 entries=22 live=6 exited=16 ...   (all 16: code=5 via=anchor-waitid)
//! anchor+rt+0 shims: VmRSS 4.50 MiB / 4.44 MiB => 104x smaller (RSS-to-RSS); PSS 1.08 MiB / 1.02 MiB
//! ```
//!
//! The live c01 exit in fallback mode (`waited_us=174`) is the `< 6.15` race in
//! practice: rt saw the pidfd fire, kept the exit pending, and resolved the true code
//! once the anchor's `Reaped` note arrived — not 137.
//!
//! Every container: `ppid == anchor`, 5 namespace links (pid/mnt/net/uts/ipc) differ from
//! the host, its pid is in `<parent>/<id>/cgroup.procs`, its `/proc/<pid>/environ` holds
//! only [`launch::CONTAINER_ENV_ALLOWLIST`] keys (no `RK_RT_GENERATION`), and its log is
//! `0640`. The private test cgroup was `cgroup.kill`ed and removed on teardown; no
//! process was ever signalled by numeric pid. Stripped release binaries (std + rustix,
//! `opt-level="s"`, fat LTO, `panic=abort`): anchor 350 KiB, rt 378 KiB, launch 337 KiB.
//!
//! ## Findings
//!
//! 1. **`PIDFD_INFO_EXIT` works for a non-parent, post-reap reader.** The anchor (the
//!    subreaper) consumes the `waitpid` status. A *different, freshly started* rt then
//!    reads the identical raw status back via `PIDFD_GET_INFO` on a pidfd it received
//!    through `SCM_RIGHTS` (`ioctl_raw == anchor_status` for every crash-window exit).
//!    The status is published at **reap** time (`release_task` → pidfs). If you query a
//!    zombie that has not been reaped yet, `mask` has no `PIDFD_INFO_EXIT`. rt therefore
//!    treats "readable pidfd + no EXIT bit" as `Retry` (10 ms ticks, 2 s deadline). In
//!    practice the anchor reaps on the same wakeup and `waited_us` is 0–15.
//! 2. **Detect support with a probe, not `uname`.** At startup rt spawns itself with
//!    `--probe-exit 42`, reaps it, and checks that the ioctl returns `0x2a00`. That
//!    catches distro backports and regressions. `uname -r` is only the cross-check
//!    ([`exitinfo::ExitInfoSupport::expected_for`]). An unexpected errno or a wrong
//!    status is `ProbeError` (distinct from "no ioctl"), and `PIDFD_INFO_EXIT` is then
//!    not trusted. The `PIDFD_GET_INFO` opcode is pinned (`0xC040_FF0B`, `const` assert
//!    + unit test).
//! 3. **`< 6.15` fallback: anchor-recorded status costs 4 B/slot and makes old kernels
//!    lossless.** The anchor stores each slot's reaped status, returns it in `Entry`, and
//!    pushes an unsolicited `Reaped` note to a connected rt. pidfd readiness and that
//!    note race, so a fallback exit stays **pending** for up to
//!    [`exitinfo::REAPED_NOTE_DEADLINE`] (500 ms) instead of finalizing 137. Only
//!    "anchor also lost it" degrades to 137 / `ContainerStatusUnknown`. Unit-tested in
//!    `exitinfo::tests::{fallback_below_6_15, fallback_pidfd_before_reaped_resolves_true_code}`
//!    and live via `--exit-info fallback`.
//! 4. **What survives an rt `SIGKILL`, precisely.** The anchor holds a dup of each read
//!    end, so writers never see `EPIPE`/`SIGPIPE`, and bytes still **in the kernel pipe
//!    buffer** are replayed to the next rt: 0 gaps on the measured workload (0.5 s
//!    ticks, ~4 s outage ≈ 0.4 KiB/stream; c13's dying `SIGTERM -> exit 42` stderr line
//!    was written while rt was dead and logged by rt gen 2). **Not covered:** on a
//!    sudden `SIGKILL` of rt, every byte rt had already `read(2)` out of the pipe into
//!    its userspace buffers but not yet `write(2)`n to the log is lost. That is not one
//!    `read` per stream: it also includes the **unterminated partial line** rt
//!    accumulates per stream across *multiple* reads until a `\n` arrives or it reaches
//!    `MAX_PARTIAL` (16 KiB), so up to ~16 KiB + one 64 KiB read buffer per stream. A
//!    full 64 KiB pipe applies backpressure — the container's `write(2)` blocks — until
//!    rt respawns. Size `F_SETPIPE_SZ` against (log rate × max respawn time).
//!    Completeness is reported honestly (`finished logs=`): `complete` only for a
//!    container one rt generation supervised from launch; a container adopted after an
//!    rt crash is at best `complete(gen_observed)` (this generation lost nothing; the
//!    dead one's userspace window is unknowable); a failed append is counted, persisted
//!    in the anchor slot (`LogError` → `Entry.flags` `LOG_ERROR`) and reported as
//!    `incomplete(write_errors=N[,prior_gen_error=1])` by every later generation.
//! 5. **Zero resident shim is real.** Each container's `ppid` == anchor pid (asserted
//!    for all 26), and `/proc/*/comm == rustkube-launch` count is 0 both before and after
//!    the crash. Launch latency on gboat is ~3 ms per container (26 in 76 ms, sequential,
//!    including cgroup leaf creation and the `StoreAck` round trip).
//! 6. **epoll + SCM_RIGHTS dup gotcha.** epoll registrations are keyed by *open file
//!    description*. The anchor's and rt's pidfds are dups of one description, so closing
//!    an fd does **not** remove its registration while a dup lives elsewhere. Both
//!    processes `epoll::delete` before dropping a pidfd, and they unregister a pidfd as
//!    soon as it fires (it stays readable forever after exit). Anchor slot tags carry an
//!    insert epoch so a stale event for a reused slot index is ignored.
//! 7. **Kill semantics of a pid-ns init.** Containers run as pid 1 of their own pid
//!    namespace, so a host `SIGTERM` is delivered **only if** the payload installed a
//!    handler (the test payload uses `trap … TERM`). `SIGKILL` is always delivered.
//!    rt's stop path must therefore escalate TERM → grace → KILL, as upstream does.
//! 8. **No `pre_exec`, no `fork` in rt.** rt passes the socket as launch's stdin, and
//!    launch uses plain `std::process::Command` after `unshare(NEWPID)`. The pid-ns
//!    restriction (only one init) is fine because launch spawns exactly one child.
//! 9. **The anchor's control socket is a privilege boundary.** Anyone who can connect
//!    could otherwise steal every container's pidfd and stdio via replay. `SO_PEERCRED`
//!    (uid == anchor uid **and** pid == the spawned rt) closes it; the abstract-namespace
//!    name is not a secret. Impostors are refused without touching the live rt.
//! 10. **A stopped rt must not stop reaping.** The anchor's client socket is
//!     non-blocking: unsolicited records that hit `EAGAIN` drop the client (rt then
//!     exits on EOF and is respawned; `Hello` re-drives replay), and replay resumes on
//!     `EPOLLOUT`. With rt `SIGSTOP`ped and a 4 KiB send buffer, 16 exits were reaped in
//!     362 ms and rt gen 3 recovered all 16 codes.
//!
//! ## Audit R2 contracts (Astra 6.2 / DeepSeek 1017 on `b5e1848`)
//!
//! * **Launch commit:** a container exists only after `StoreAck`. `Launched` missing,
//!   `Store` failure or `StoreRejected{TABLE_FULL|BAD_FDS}` → `SIGKILL` via pidfd, wait,
//!   `cgroup.kill` + `rmdir` of the leaf (`launch_rolled_back`). launch itself kills and
//!   reaps its payload if `pidfd_open` or the `Launched` send fails. The anchor refuses
//!   `--count > --max-slots` before starting rt; rt re-checks against the capacity in
//!   `End` and never reports `ready` unless `SyncAck` count == tracked containers.
//! * **Initial launch is keyed on `BOOTSTRAPPED`, not `generation == 1`:** an rt that dies
//!   before `Sync{BOOTSTRAPPED}` leaves the flag clear, so the next rt launches the
//!   missing ids instead of idling with 0 containers.
//! * **Early ring:** a status reaped before `Store` is *consumed* on match and only used
//!   if the stored pidfd's process has exited **and** is no longer waitable (already
//!   reaped by us) — a recycled pid never inherits a stale exit status.
//! * **Ids and paths:** [`wire::ContainerId`] rejects empty, `.`, `..`, leading `.`/`-`
//!   and separators; [`launch::cgroup_leaf`] proves the leaf is exactly one normal child
//!   of an absolute, normalized parent. Logs open `O_NOFOLLOW`, mode `0640`; the log dir
//!   is `0750`.
//! * **Resources:** a finished container's slot becomes `None` (pidfd, pipes and log
//!   closed) and its empty leaf is removed; `spawn_rt` kills + reaps rt if `pidfd_open`
//!   or `epoll::add` fails. `wire::{send,recv}` retry `EINTR`.
//! * **perf-lint:** only `xtask::perf_lint::PHASE0_SPIKE_ALLOWLIST` crates are exempt (a
//!   `-spike` suffix grants nothing), and `scripts/build-release.sh` excludes the spike
//!   crates from release builds.
//!
//! ## Audit R3 contracts (Astra 6.2 R2 follow-up)
//!
//! * **Early-reaped exit status rides in `StoreAck`:** a payload the anchor reaps
//!   *before* rt's `Store` (it exits right after launch; `sweep()` runs first on the
//!   wakeup that delivers `Store`) has its raw status returned as `StoreAck.status`
//!   (`Option<i32>` = `has_status: u8` + `raw_status: i32`, wire magic `RK02`), and rt
//!   adopts the container with it. On `< 6.15` no `Reaped` note can follow such an
//!   exit, so before this the fallback degraded to a false 137 after ~505 ms. The
//!   early-ring verifier ([`anchor::verify_early_reaped`]) retries `EINTR` on both
//!   `poll` and `waitid(P_PIDFD, WNOWAIT)` and accepts the saved status **only** on
//!   `ECHILD`. Covered by `anchor::tests::store_ack_carries_status_reaped_before_store`,
//!   `rt::tests::store_ack_status_resolves_true_code_not_137` and the live
//!   `early_reaped_exit_status_via_store_ack_forced_fallback` E2E (`--exit-before-store`).
//! * **`Store` is transactional on both sides:** if the anchor cannot send `StoreAck`
//!   (`EAGAIN` or any socket error) it evicts the just-inserted slot (closing its parked
//!   fds) and restores a replaced same-id slot *before* dropping the client. rt sees EOF,
//!   rolls the launch back, exits; the next generation's replay does not contain the
//!   container, `BOOTSTRAPPED` is still clear, so it is launched cleanly instead of
//!   being skipped (`anchor::tests::store_ack_send_failure_evicts_new_slot`).
//! * **Log permissions are enforced, not just requested:** the log dir and every log
//!   file are `fchmod`ed (on the opened fd, no path TOCTOU) to exactly `0750` / `0640`
//!   on every (re)open, so a pre-existing `0755` dir or `0644` file never keeps wider
//!   modes (`rt::tests::reopen_tightens_existing_log_dir_and_file_modes`).
//! * **Cross-generation log completeness:** see finding 4 (`complete` vs
//!   `complete(gen_observed)` vs `incomplete(..,prior_gen_error=1)`).
//!
//! ## `unsafe` budget
//!
//! The workspace forbids `unsafe`. This crate relaxes that to `deny` and allows it only in
//! [`sys`]: rustix 1.1 has no safe `PIDFD_GET_INFO` wrapper, and its `unshare` is
//! `unsafe` because of `CLONE_FILES`. Handoff: upstream `pidfd_get_info` plus a
//! namespace-only `unshare` to rustix, or carry `sys.rs` (~40 lines, 2 `unsafe` blocks,
//! both with `SAFETY:` comments) as the sanctioned exception.
//!
//! ## Handoff contract → `rustkube-rt` (graph node `rustkube-rt`)
//!
//! * **Keep the 3-binary split** and this wire contract: fixed-size records over
//!   `SOCK_SEQPACKET`, fds only via `SCM_RIGHTS`, `SO_PEERCRED` authentication, and an
//!   anchor that is policy-free (`Store`→`StoreAck`/`StoreRejected`, `Remove`, `Hello`,
//!   `Entry`, `End`, `Sync`/`SyncAck` with `BOOTSTRAPPED`, `Reaped`). Add a version byte
//!   (`RK02` magic today) before shipping, because anchor and rt upgrade independently.
//!   `LogError` (rt → anchor) joins the op set; `status` is an explicit
//!   `has_status` + `raw_status` pair, never a sentinel.
//! * **Anchor production deltas:** `signalfd(SIGCHLD)` instead of the 5 s orphan sweep
//!   (or keep pidfd-driven reaping + sweep; both are ≤ 0.2 wakeups/s idle), raise
//!   `RLIMIT_NOFILE` (3 fds per container), exponential rt respawn backoff, and
//!   optionally a `no_std`/static build to reach the ADR's 60–150 KiB target. Today it
//!   is 152 KiB `Pss_Anon` with std on gboat; the rest of its ~2.1 MiB VmRSS is shared
//!   libc/ld.so file pages.
//! * **rt production deltas:** CRI log rotation + gzip offload, `cgroup.events` /
//!   `memory.events.local` inotify for OOMKilled, a sequence-numbered EventPleg journal
//!   for kubelet replay, TERM → KILL stop escalation, `F_SETPIPE_SZ` on stdio pipes, and
//!   a parallel launch pipeline (launch is the only per-container latency).
//! * **Exit policy is [`exitinfo::resolve_exit`]**: probe-validated `PIDFD_INFO_EXIT` →
//!   retry until published (2 s) → anchor status (pending ≤ 500 ms for the `Reaped`
//!   note) → 137/`ContainerStatusUnknown`.
//!
//! ## Handoff contract → `rustkube-oci` / `rk-kubelet-core`
//!
//! * `rustkube-launch` is where the rootfs goes. After `unshare(NEWNS)` and the
//!   `MS_PRIVATE|MS_REC` remount, the overlayfs rootfs mount + `pivot_root` + `/proc`
//!   remount belong in launch, **before** spawning pid 1. The spike runs the host rootfs.
//!   rustkube-oci's mount helpers must be callable from a single-threaded, short-lived
//!   process with no async runtime.
//! * Seccomp, capabilities and `no_new_privs` also belong in launch (rt never links
//!   libseccomp). Exec probes use `setns(pidfd)` from rt/kubelet; nothing stays resident.
//! * cgroup v2: rt creates the pod parent with `+memory +pids` in `subtree_control`, and
//!   launch joins `<parent>/<id>` (writes `0` to `cgroup.procs`) **before**
//!   `unshare(NEWCGROUP)`, so the container sees its leaf as `/`.
//!
//! ## Reproduce
//!
//! ```text
//! cargo test -p rk-runtime-spike                                   # unit + proptest + CLI (unprivileged)
//! RK_RUNTIME_SPIKE_E2E=1 cargo test --release -p rk-runtime-spike --test crash_survival -- --nocapture
//! sudo -E RK_REQUIRE_PRIVILEGED=1 cargo test --release -p rk-runtime-spike --test crash_survival -- --nocapture
//! ```

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod anchor;
pub mod exitinfo;
pub mod launch;
pub mod rt;
pub mod sys;
pub mod util;
pub mod wire;
