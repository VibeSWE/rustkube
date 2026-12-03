# Track 07: Kubelet, Embedded `youki`/libcontainer & Zero-Shim Pod Lifecycle

*Synthesized from [neon-4.md](tracks/07-kubelet-and-container-runtime/neon-4.md), [fable-5.2.md](tracks/07-kubelet-and-container-runtime/fable-5.2.md), and [astra-6.2.md](tracks/07-kubelet-and-container-runtime/astra-6.2.md).*

---

## 1. Lessons from Rusternetes (`rusternetes/crates/kubelet/src`) & K3s Baseline

### Measured Pain Points on `reference-node-2`
* **Per-pod Go shim tax:** 26× `containerd-shim-runc-v2` processes consume **467 MiB RSS (18.0 MiB/pod)** + `containerd` consumes **129 MiB** = **596 MiB** on one node (~1.4–1.5 GiB across 3 nodes) before running a single workload byte.
* **GenericPLEG polling storm:** Kubelet ran **171,129 `list_containers`** and **169,093 `list_podsandbox`** CRI calls in 31 hours (~3.05 RPCs/sec continuously at idle!).

### Rusternetes Defects Designed Out
| Rusternetes Defect | Location | Consequence | RustKube Fix |
| :--- | :--- | :--- | :--- |
| Kubelet reads/writes raw `StorageBackend` directly | `kubelet.rs` | Breaks NodeAuthorizer isolation & multi-node security | Kubelet talks strictly to API server via CSR Node cert (`RkClient`) |
| Docker-shaped backend & per-container shim spawns | `backend/` | Retains shim overhead; leaks Docker abstractions | Unified 3-process Rust runtime using `libcontainer` short-lived launchers |
| `pod_name`-only worker keys & 4,734-line monolithic `sync_pod` async fn | `kubelet.rs` | Race on delete+recreate; 1.6 MiB future stack frame bug | `PodUID`-keyed `PodWorker` state machines + `#![deny(clippy::large_futures)]` |
| Inline probes & polling loops | `kubelet.rs` | Slow probe blocks pod sync; wastes CPU | Decoupled async `ProbeManager` + kernel-event `EventPleg` |

---

## 2. First-Principles Architecture

### 2.1 The 3-Process Zero-Shim Architecture (ADR-007)
Eliminates both `containerd` (129 MiB) and every per-pod Go shim (18.0 MiB/pod) while surviving **both** kubelet restarts and supervisor crashes cleanly:
1. **`rustkube-anchor` (~500 LOC, `#![no_std]` static binary, ~60–150 KiB RSS, zero async/business logic):**
   * Runs `prctl(PR_SET_CHILD_SUBREAPER, 1)` so all orphaned container grandchildren reparent to it, and reaps immediately via `signalfd(SIGCHLD)` + `waitid(P_ALL, WEXITED | WNOHANG)` so zombies never accumulate.
   * Holds an inert table of only the 3 unrecoverable FD classes per container (`pidfd` + stdout/stderr pipe read ends) handed to it over a local Unix socket (`SCM_RIGHTS`). Because it has no parsing or policy logic, it virtually never changes or crashes.
2. **`rustkube-rt` (~0.7–1.7 MiB RSS per ADR-019/ADR-023, single-threaded `epoll` event loop, zero Tokio/SQLite/flate2):**
   * The unified per-node container supervisor. Owns container lifecycle state, single-read batched `writev` CRI log writing (offloading rotated gzip compression out of loop), 1 shared `inotify` watch on `cgroup.events` + `memory.events.local`, and exec/attach PTY plumbing.
   * **Short-lived `libcontainer` launcher (`rustkube-launch`, separate transient binary):** To avoid forking from a multi-threaded Tokio process (and without keeping a resident shim per container or linking `libseccomp` into `rustkube-rt`!), `rustkube-rt` spawns `rustkube-launch` to set up namespaces/cgroups/seccomp/pivot_root, hands the container's `pidfd` + stdio FDs back to `rustkube-anchor` & `rustkube-rt` via `SCM_RIGHTS`, and **immediately exits**.
   * **Restart & Crash Survival:**
     * `rk-kubelet` restart: pods keep running untouched; kubelet reconnects over UDS and replays the sequence-numbered event journal.
     * `rustkube-rt` upgrade: zero-downtime in-place `execve()` keeping FDs open.
     * `rustkube-rt` unexpected crash: `rustkube-anchor` respawns `rustkube-rt`, transfers all live `pidfd`s & stdio pipes back, and `rustkube-rt` recovers any exit codes missed during the crash window via Linux 6.15+'s **`PIDFD_INFO_EXIT`** ioctl (**natively supported on Linux `>= 6.15`!** Older kernels degrade cleanly to exit 137 / `ContainerStatusUnknown`).
3. **`rk-kubelet` (integrated in-process via `RkClient::Loopback` per ADR-019, ≤ 2.5 MiB/node shared with volumes+proxy; flat `PodSlotTable` + transient `bumpalo` decode):**
   * Watches assigned Pods (`fieldSelector=spec.nodeName=<self>`), runs a keyed `PodSlotTable` (zero idle per-pod tasks), a single coalesced 1s `ProbeManager` wheel (HTTP `Connection: close`, bare-`hyper` gRPC, direct `clone3(CLONE_PIDFD|CLONE_INTO_CGROUP)` + `setns(pidfd)` exec probes), `VolumeManager` (Track 09), `CNI` (Track 08), PSI-gated QoS/eviction (`statvfs(2)`, `memory.current - inactive_file`, PSI), and serves the kubelet HTTPS API (`/exec`, `/attach`, `/portForward`, `/containerLogs`, `/metrics/resource`, `/stats/summary`).

### 2.2 Zero-Pause Pod Sandboxes & Kernel-Driven `EventPleg`
* **Zero-Pause Sandboxes:** Pod `net`, `ipc`, and `uts` namespaces are pinned directly via `nsfs` bind-mounts under `/run/rustkube/sandboxes/<pod-uid>/`. No pause container process is spawned **unless** `spec.shareProcessNamespace: true` (in which case a ~60–150 KiB `no_std` `rustkube-pause` reaper runs).
* **Kernel-Driven `EventPleg`:**
  * Container exits arrive instantaneously via `epoll` (`POLLIN`) on each container's `pidfd`, reading the exact exit status via **`ioctl(PIDFD_GET_INFO, PIDFD_INFO_EXIT)`** (not `waitid(P_PIDFD)`, which fails with `ECHILD` because reparented containers are children of `rustkube-anchor`!).
  * Pod/container OOM kills and cgroup emptiness arrive via 1 shared `inotify` fd on container-leaf `memory.events.local` (`oom_kill` counter → exact `OOMKilled` reason) and `cgroup.events` (`populated 0`), with `IN_Q_OVERFLOW` full-rescan fallback.
  * `rustkube-rt` emits sequence-numbered lifecycle events to `rk-kubelet` over UDS—reducing steady-state inventory polling from **340,000 RPCs / 31h → 0** (with a single snapshot sync on reconnect and a 5-min safety audit).

### 2.3 High-Fidelity OCI Image Store (`rustkube-oci`)
* Streaming OCI Distribution v1.1 pull with singleflight digest deduplication, registry auth (`imagePullSecrets`), and streaming SHA-256 verification.
* Preserves OCI whiteouts (`.wh.*`, `.wh..wh..opq`), extended attributes (`xattrs`), and Linux file capabilities (`security.capability`, fixing a real Cilium/Rusternetes bug!).
* **Mount Backend:** Content-addressed object store backing **ComposeFS / EROFS** single-mount read-only image trees (natively supported on Linux >= 6.15, zero deep overlayfs stack limits) with classic multi-layer `overlayfs` fallback, plus kernel 5.19+ **idmapped mounts** (`mount_setattr(MOUNT_ATTR_IDMAP)`) for zero-copy `hostUsers: false` user namespaces.

### 2.4 CRI Logging, Streaming & `RuntimeClass` Delegation
* **CRI Log Formatting & Rotation:** `rustkube-rt` reads separate stdout/stderr pipes inline and writes standard `<RFC3339Nano> stdout|stderr F|P <line>\n` logs to `/var/log/pods/<ns>_<name>_<uid>/<ctr>/<n>.log` with atomic in-loop rotation (zero reopen races).
* **Zero-Copy Streaming (`NodeStreamer`):** `rk-kubelet`'s HTTPS server handles API-server-proxied `exec`/`attach`/`port-forward` via `SCM_RIGHTS` PTY/pipe FD passing from `rustkube-rt` and direct in-process `setns(CLONE_NEWNET)` socket dialing for `port-forward`.
* **Pluggable `RuntimeClass`:** Three handler types behind one pod-shaped `RuntimeBackend` trait:
  1. `native` (default): `rustkube-rt` + `libcontainer`
  2. `oci:<binary>`: external OCI binaries (`runsc`/gVisor, `crun`+Wasm, or `runc` escape hatch)
  3. `cri:<socket>`: `tonic` CRI v1 gRPC client for Kata Containers / Firecracker / existing `containerd`.

---

## 3. Kubernetes Compatibility Invariants
1. **Full Pod Lifecycle:** Init containers, **KEP-753 native sidecars** (`restartPolicy: Always` init containers), ephemeral debug containers (`kubectl debug`), `terminationGracePeriodSeconds` + `preStop`/`postStart` hooks, `cgroup.kill` teardown, and **KEP-1287 in-place vertical pod resize**.
2. **Security & Isolation:** Full `securityContext` (`runAsUser/Group`, `supplementalGroups`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, `capabilities`, `seccompProfile`, AppArmor, SELinux, `hostUsers: false`).
3. **QoS & Eviction:** Guaranteed/Burstable/BestEffort cgroup v2 hierarchy (`/kubepods.slice/...`), memory/disk/PID pressure eviction thresholds, and accurate `/metrics/resource` + `/stats/summary` for OTel/HPA.

---

## 4. Performance Budget & Expected Gains (Design Targets)

| Metric | Measured K3s Baseline (`reference-node-2`) | RustKube Track 07 Target |
| :--- | :--- | :--- |
| Per-pod shim RAM | **18.0 MiB / pod** (467 MiB / 26 pods) | **< 64 KiB – 1 MiB / pod** (6 FDs + ~1 KiB struct; ~0 extra processes) |
| Runtime daemon RAM (`containerd`) | **129 MiB** | **~10 MiB** (`rustkube-anchor` + `rustkube-rt`) |
| Steady-state PLEG inventory RPCs | **340,222 / 31h** (3.05/s) | **0 / hour** (kernel `pidfd` + `cgroup.events`) |
| Warm container cold start (image cached) | ~150–400 ms | **< 40 ms** |

---

## 5. Crate Boundaries & 3-Model Comparison
* **Crates:** `rustkube-anchor` (minimal static binary), `rustkube-rt` (single-threaded supervisor + `rustkube-launch` + CRI logger), `rustkube-oci` (registry pull, ComposeFS/overlayfs, idmapped mounts), `rustkube-cri-client` (optional `tonic` CRI v1), `rk-kubelet` (policy, PodWorkers, probes, QoS/eviction, NodeStreamer).
* **3-Model Synthesis Notes:** Unanimous convergence on eliminating per-pod Go shims via a single-threaded Rust supervisor + short-lived `libcontainer` launchers + `pidfd`/`cgroup.events` PLEG. Adopted Fable 5.2's **3-process anchor split + `PIDFD_INFO_EXIT`** (available natively on Linux `>= 6.15`), Neon 4's KEP-753/KEP-1287 + idmapped mounts & `SCM_RIGHTS` streaming, and Astra 6.2's replayable event journal & explicit fixed-vs-incremental memory budgeting.
