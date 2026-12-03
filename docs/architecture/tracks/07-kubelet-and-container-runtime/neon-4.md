# Track 07 RFC: Kubelet, Embedded `youki`/`libcontainer` & Zero-Shim Pod Lifecycle

**Author:** Architect (Gemini 4 Neon)  
**Target Subsystem:** `rustkubelet`, `rustkube-rt`, `rustkube-oci`, `rustkube-cri-client`  
**Baseline Reference:** `reference-node-2` (26 pods: 26× Go `containerd-shim-runc-v2` = 467 MiB RSS / 18.0 MiB/pod; `containerd` = 129 MiB RSS; Kubelet PLEG = 171,129 `list_containers` + 169,093 `list_podsandbox` calls in 31h)

---

## 1. Lessons from Rusternetes

Inspecting `rusternetes/crates/kubelet/src` exposes both sound low-level ideas to carry forward and critical architectural anti-patterns we must eliminate from first principles:

### Patterns Worth Keeping
- **Pure-Rust Named Network Namespaces (`netns.rs`)**: `netns::add` unshares `CLONE_NEWNET` on a short-lived thread and bind-mounts `/proc/thread-self/ns/net` onto `/var/run/netns/<name>` under a `MS_SHARED | MS_REC` directory. This eliminates `iproute2` and avoids spawning a `pause` container solely to pin netns.
- **Content-Addressed One-Pass Layer Unpacking (`backend/youki/image.rs`)**: Unpacking each layer once into `layers/<diff_id>/` with `OverlayXattr::Trusted` and pruning compressed blobs avoids containerd's daemon IPC and double-storage overhead.
- **Semantic Status Diff-Gating (`kubelet.rs:77`, `pod_status_equal`)**: Comparing normalized `PodStatus` before patching suppresses watch-feedback storms on terminal and steady-state pods.

### Anti-Patterns to Eliminate
1. **Per-Container & Per-Exec Shim Processes (`backend/youki/shim.rs`, `backend/youki/mod.rs:669,887`)**: Rusternetes spawns one `rusternetes-youki-shim` process per container and per exec because `libcontainer` calls `clone(2)` (unsafe in multi-threaded Tokio) and needs a parent to reap exit codes across restarts. It also lacks PTY/stdin (`mod.rs:860`), merges stdout+stderr into an unbounded raw `output.log` (`shim.rs:97-102`), hardcodes `oom_killed: Some(false)` (`mod.rs:274`), and busy-polls with `thread::sleep(50-100ms)` during stop/remove (`mod.rs:478,733`).
2. **Docker-Shaped Backend Abstraction & Naming Collisions (`backend/mod.rs`, `backend/types.rs`, `runtime.rs`)**: `ContainerBackend` mirrors Bollard/Docker Engine structs, hardcodes `docker://` container IDs (`runtime.rs:6141`), names containers `{pod_name}_{container}` without namespace or UID (`runtime.rs:6060`), and keys `pod_workers` by `pod_name` alone (`kubelet.rs:63`). Worse, `main.rs:298` hardcodes `DockerBackend::connect_with_local_defaults()` in `handle_exec`, bypassing Youki entirely.
3. **Direct Storage Coupling & Polling Storms (`kubelet.rs:45,785-937,1237`)**: Kubelet reads/writes etcd directly instead of talking to `kube-apiserver`. Every per-pod worker polls `storage.list("/registry/pods/")` across *all* namespaces every 5s (`kubelet.rs:1254-1269`), while `sync_loop` simultaneously runs legacy one-shot `sync_pod` spawns (`kubelet.rs:872-916`).
4. **Monolithic Coupling & Broken Probes/Eviction (`runtime.rs` 12.3k LOC, `kubelet.rs` 4.7k LOC, `eviction.rs`)**: Probes execute inline inside `get_container_statuses` (`runtime.rs:6153-6220`) with `_failure_threshold` unused (`6209`). `inspect` spawns an OS thread to `setns` on every call just to read an IPv4 (`backend/youki/mod.rs:532`). `eviction.rs` calls `sysinfo::System::new_all()`, fabricates inode counts as `bytes / 16384` (`525`), returns `0.0` for `ImageFsAvailable` (`214`), and runs `list_containers` per container (`669`).

---

## 2. First-Principles Architecture

RustKube splits node execution cleanly into two cooperating processes: **`rustkubelet`** (Kubernetes node control plane) and **`rustkube-rt`** (a single-threaded, unified per-node Rust runtime supervisor).

```text
  kube-apiserver (HTTPS/TLS, Node cert)
         │  Watch pods (fieldSelector=spec.nodeName) / Lease / Status patch
         ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ rustkubelet (multi-threaded Tokio, ~20 MiB RSS)                     │
  │  ├─ PodWorkerRegistry (keyed by PodUID) ◄── EventPleg (push stream) │
  │  ├─ ProbeManager (independent async timers: HTTP/TCP/gRPC/Exec)     │
  │  ├─ ImageManager (rustkube-oci: pull, unpack, GC, singleflight)     │
  │  ├─ VolumeManager (Track 09 CSI) & CniAdapter (Track 08 CNI)        │
  │  ├─ EvictionManager (cgroup v2 + statvfs + PSI)                     │
  │  ├─ RuntimeRouter ──► RuntimeClass == default ──► UDS + SCM_RIGHTS  │
  │  │                └── RuntimeClass == kata/gvisor/wasm ──► CRI v1   │
  │  └─ KubeletApi (:10250 mTLS: WS v5 & SPDY/3.1 exec/attach/pf/logs)  │
  └─────────────────────────────────────────────────────────┬───────────┘
                                                            │ /run/rustkube/rt.sock
                                                            ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ rustkube-rt (SINGLE-THREADED epoll/io_uring, PR_SET_CHILD_SUBREAPER)│
  │  • ~4–6 MiB base RSS + <0.2 MiB/pod (ZERO per-pod shims!)           │
  │  • libcontainer create/exec via safe single-threaded fork()         │
  │  • pidfd_open + waitid(P_PIDFD) exact reaping & exit persistence    │
  │  • cgroup v2 inotify (cgroup.events populated, memory.events oom)   │
  │  • Non-blocking CRI log formatter & rotator (separate stdout/err)   │
  │  • PTY/pipe owner -> passes fds to rustkubelet via SCM_RIGHTS       │
  └─────────────────────────────────────────────────────────────────────┘
```

### 2.1 Unified Zero-Shim Supervisor (`rustkube-rt`) & Restart Survival
Per-pod shims exist for four reasons: (1) safe `clone(2)` outside a multi-threaded runtime, (2) holding stdout/stderr pipes open across kubelet restarts, (3) reaping container init PIDs without losing exit codes, and (4) owning PTY masters. `rustkube-rt` satisfies all four in **one single-threaded process per node**:

- **Single-Threaded `clone(2)` Safety**: Because `rustkube-rt` runs a single-threaded `epoll`/`io_uring` reactor (no Tokio worker pool, no background threads), invoking `libcontainer::ContainerBuilder` (which uses `clone(2)`/`fork(2)` + `setns(2)`) inside a short-lived forked child is 100% deadlock-free. Every supervisor fd uses `O_CLOEXEC` plus `close_range(3, ~0U, CLOSE_RANGE_CLOEXEC)` pre-exec so no descriptors leak into containers.
- **Subreaper + `pidfd` Exact Reaping**: At startup, `rustkube-rt` calls `prctl(PR_SET_CHILD_SUBREAPER, 1)`. When `libcontainer` double-forks a container init process and its intermediate child exits, Linux reparents the container init directly to `rustkube-rt`. `rustkube-rt` immediately obtains a `pidfd` via `pidfd_open(init_pid, PIDFD_NONBLOCK)` (immune to PID reuse) and adds it to `epoll`. On exit, `waitid(P_PIDFD, pidfd, &siginfo, WEXITED | WNOHANG)` captures the exact exit code/signal, reads `memory.events` (`oom_kill` delta) for accurate `OOMKilled` detection, flushes trailing pipe buffers, atomically writes `/run/rustkube/containers/<id>/exit.json`, and emits a `ContainerDied` event.
- **Surviving Kubelet & Supervisor Restarts**:
  - **`rustkubelet` restarts/upgrades**: `rustkube-rt` stays running untouched. Containers keep running, stdout/stderr pipes stay connected, logs continue rotating, and any exits occurring while `rustkubelet` is down are persisted to `exit.json` and replayed on reconnect.
  - **Live `rustkube-rt` upgrades**: Supported via `execve()` state handoff (or systemd `FDSTORE`): `rustkube-rt` clears `CLOEXEC` only on active `pidfd`s, pipe/PTY fds, and the listening socket, serializes its minimal descriptor table to a `memfd`, and `execve`s the new binary with zero container interruption.
- **Zero-Pause Pod Sandboxes**: For standard pods (`shareProcessNamespace: false`), `rustkube-rt` pins `net`, `ipc`, and `uts` namespaces via bind-mounts under `/run/rustkube/sandboxes/<pod-uid>/ns/{net,ipc,uts}`—zero `pause` process. Only when `spec.shareProcessNamespace == true` (where Linux requires a live PID 1 in the shared PID namespace) does `rustkube-rt` spawn a static `no_std` Rust `rustkube-pause` reaper (~150 KiB RSS).
- **Atomic Teardown via `cgroup.kill`**: Instead of Rusternetes's racy `SIGKILL` + `thread::sleep(50ms)` polling loop (`backend/youki/mod.rs:478,733`), `rustkube-rt` sends `SIGTERM` to the container init via `pidfd_send_signal`, awaits the `pidfd` event up to `gracePeriodSeconds`, and on expiry writes `1` to the container's cgroup v2 `cgroup.kill` file (Linux 5.14+)—atomically terminating the entire process tree—then awaits `cgroup.events` `populated 0` before unmounting overlayfs.

### 2.2 On-Disk & Runtime State Layout
Separating durable image/pod metadata (`/var/lib/rustkube`) from ephemeral runtime/namespace state (`/run/rustkube`, tmpfs) guarantees clean crash recovery and fast reboot cleanup:

```text
/var/lib/rustkube/
  images/blobs/sha256/<digest>            # optional fs-verity objects (ComposeFS mode)
  images/layers/<diff_id>/                # unpacked lowerdirs (xattrs/fscaps/whiteouts preserved)
  images/manifests/<digest>.json          # refcounted image metadata & LRU timestamps
  pods/<pod-uid>/volumes/...              # emptyDir, configMap, secret, projected, CSI mounts
  containers/<cid>/{upper,work,rootfs}    # overlayfs rw layer + merged mountpoint
/run/rustkube/
  rt.sock                                 # UDS RPC + SCM_RIGHTS fd passing (0600 root)
  sandboxes/<pod-uid>/ns/{net,ipc,uts}    # bind-mounted pod namespaces (MS_SHARED)
  containers/<cid>/{config.json,exit.json}# OCI bundle spec + atomic durable ExitRecord
/var/log/pods/<ns>_<pod>_<uid>/<cname>/<attempt>.log  # CRI-formatted rotated logs
```

### 2.3 Kernel-Driven Event PLEG (Zero 1s Polling)
GenericPLEG's 1-second `list_containers` + `list_podsandbox` loop is replaced entirely by **`EventPleg`**:
- `rustkube-rt` multiplexes three kernel event sources into a typed UDS event stream to `rustkubelet`:
  1. `pidfd` readiness on container/exec exit (<1 ms latency).
  2. `inotify` (`IN_MODIFY`) on container cgroup v2 `cgroup.events` (`populated 0` confirms all sub-processes exited) and `memory.events` (`oom_kill`).
  3. Synchronous lifecycle transitions (`SandboxCreated`, `ContainerStarted`, `ContainerRemoved`).
- `rustkubelet` maintains an authoritative in-memory `PodRuntimeCache` keyed by `PodUID`, dispatching targeted wakeups only to the affected `PodWorker`.
- A **safety-net relist** runs solely on startup, supervisor reconnect, and a 5-minute background tick—cutting PLEG runtime queries from ~340,222/31h to ~370/31h (**99.9% reduction**).

### 2.4 High-Fidelity OCI Image Store & Rootfs Mounting (`rustkube-oci`)
- **Distribution & Auth**: Full OCI Distribution v1.1 puller supporting `imagePullSecrets` (`.dockerconfigjson`), kubelet credential providers, registry mirrors, concurrent layer downloads with **singleflight deduplication**, and streaming SHA-256 verification during zstd/gzip decompression (zero redundant temp tarballs).
- **Fidelity-Preserving Unpack**: Preserves POSIX modes, hardlinks, device nodes, OCI whiteouts (`.wh.<file>` → `0/0` char dev, `.wh..wh..opq` → `trusted.overlay.opaque=y`), and full **extended attributes (`security.capability` for fscaps, `security.selinux`, `user.*`)**.
- **OverlayFS, ComposeFS & Idmapped UserNS**:
  - Default rootfs: kernel `overlayfs` (`metacopy=on,redirect_dir=on`) over shared read-only lowerdirs.
  - Optional **ComposeFS** (Linux 6.2+): EROFS metadata image + `fs-verity` content-addressed backing files for cross-image page-cache sharing and rootfs integrity verification.
  - **`hostUsers: false` (User Namespaces)**: Uses Linux **idmapped mounts** (`mount_setattr(MOUNT_ATTR_IDMAP)` on kernel 5.19+ overlayfs) so containers receive mapped UIDs/GIDs with zero `chown -R` layer duplication.
- **Image GC**: Refcounted layers with LRU timestamps evicted cleanly when `imagefs` crosses configurable high/low watermarks.

### 2.5 CRI Logging, Streaming (`exec`/`attach`/`port-forward`) & RuntimeClass
- **CRI Log Pipeline**: `rustkube-rt` consumes container stdout and stderr on **separate pipes**, writing CRI-formatted lines (`<RFC3339Nano> <stdout|stderr> <F|P> <msg>\n`, splitting lines >16 KiB with `P`/`F` tags) to `/var/log/pods/<ns>_<pod>_<uid>/<container>/<attempt>.log` (symlinked under `/var/log/containers/`). Non-blocking size/count rotation (`containerLogMaxSize=10Mi`, `containerLogMaxFiles=5`) and `ReopenContainerLog` happen inline inside `rustkube-rt`.
- **Zero-Copy Streaming**: `rustkubelet` (`:10250`, mTLS + `SubjectAccessReview`) serves both **WebSocket (`v5.channel.k8s.io`)** and **SPDY/3.1**. For `exec`/`attach`, `rustkube-rt` allocates a PTY (`openpty` if `tty=true`) or 3 pipes and passes the host-side fds to `rustkubelet` via `SCM_RIGHTS` (plus `TIOCSWINSZ` resize RPC). For `port-forward`, `rustkubelet` opens a socket inside `/run/rustkube/sandboxes/<uid>/ns/net` via a lightweight netns dialer without spawning `socat`/`nsenter`.
- **RuntimeClass & Optional CRI Fallback**: `RuntimeRouter` resolves `pod.spec.runtimeClassName` via `node.k8s.io/v1` `RuntimeClass`. Default/native handlers route to `rustkube-rt`; specialized handlers (`kata`, `runsc`/gVisor, `wasmtime`) delegate via `rustkube-cri-client` (optional `tonic` CRI v1 gRPC client over configured socket) while honoring `RuntimeClass.overhead`.

### 2.6 `PodWorker` State Machine, Backoff & Graceful Node Shutdown
- **Per-UID Actor Model**: Each pod scheduled to the node gets one `PodWorker` task keyed strictly by `PodUID` (never `pod_name`), eliminating Rusternetes's cross-namespace collisions and redundant `storage.list` loops. States follow Kubernetes `pod_workers.go`: `SyncPod` → `TerminatingPod` → `TerminatedPod` (with `SyncPod` retrying transient image/runtime failures without prematurely transitioning to `TerminatingPod`).
- **CrashLoopBackOff & Container Attempt Tracking**: Containers are named `<pod-uid>-<container-name>-<attempt>` and tracked with monotonic `restartCount` and exponential backoff (`10s → 20s → 40s → … → 300s`, reset after 10 minutes of healthy uptime), emitting standard Kubernetes `Event` objects (`Pulling`, `Pulled`, `Created`, `Started`, `BackOff`, `Unhealthy`, `Killing`).
- **Graceful Node Shutdown**: `rustkubelet` registers a D-Bus `systemd-logind` shutdown inhibitor lock and enforces `shutdownGracePeriod` and `shutdownGracePeriodCriticalPods`, draining non-critical pods before critical system pods prior to host power-off.

---

## 3. Kubernetes Compatibility Invariants

| Domain | Strict Invariant Enforced in Track 07 |
| :--- | :--- |
| **Control Plane Auth** | Kubelet communicates exclusively with `kube-apiserver` via TLS Node credentials (`system:node:<name>`); never direct etcd access. Uses `coordination.k8s.io/v1` `Lease` heartbeats (10s) and `fieldSelector=spec.nodeName` watch. |
| **Pod & Container Lifecycle** | Sequential `initContainers`; KEP-753 native sidecars (`initContainers` with `restartPolicy: Always`: probe-gated startup, reverse-order shutdown after app containers); `ephemeralContainers` sharing target namespaces; `postStart`/`preStop` hooks bounded by `terminationGracePeriodSeconds`; `terminationMessagePolicy` (`File` & `FallbackToLogsOnError`); KEP-1287 in-place vertical resize (`cpu.max`/`memory.max`). |
| **Probes** | Independent per-probe async workers enforcing `initialDelaySeconds`, `periodSeconds`, `timeoutSeconds`, `successThreshold`, `failureThreshold`, and probe-level `terminationGracePeriodSeconds` for HTTP, TCP, gRPC (`grpc.health.v1`), and Exec. |
| **Cgroups v2 & Eviction** | Strict `kubepods.slice` → `{guaranteed, burstable, besteffort}` → `pod<uid>.slice` → `<cid>.scope`; exact K8s `oom_score_adj` (`-997`, `2..999`, `1000`); `memory.oom.group=1`; real `statvfs(2)` (`f_bavail`/`f_favail`) for both `nodefs` and `imagefs`; working-set memory (`memory.current - inactive_file`) + Linux PSI (`memory.pressure`); QoS & `PriorityClass`-ordered eviction. |
| **Security Context** | Seccomp (`RuntimeDefault`, `Localhost`, `Unconfined`), AppArmor (`/proc/self/attr/apparmor/exec`), strict K8s default capability set + add/drop, `runAsNonRoot` verification against rootfs `/etc/passwd`, `fsGroup` with `OnRootMismatch`, `supplementalGroups`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem`, `sysctl` allowlist, and `hostUsers: false` userns. |
| **Ecosystem Interfaces** | Standard CRI log layout (`/var/log/pods`, `/var/log/containers`), CNI v1.0+ netns lifecycle (Track 08), CSI Node plugin registration & volume staging (Track 09), `/stats/summary` and `/metrics/cadvisor` endpoints. |

---

## 4. Performance Budget & Expected Gains

Measured against the `reference-node-2` 26-pod reference baseline:

| Metric | Stock K8s + containerd Baseline | RustKube Track 07 Budget | Expected Gain |
| :--- | :--- | :--- | :--- |
| **Per-Pod Runtime Overhead** | 18.0 MiB RSS (`containerd-shim-runc-v2`) | **<0.25 MiB RSS** (~64–128 KiB structs/buffers; ~0.15 MiB `rustkube-pause` only if `shareProcessNamespace`) | **>70× reduction** (well below <1 MiB/pod target) |
| **26-Pod Runtime Shim Total** | 467 MiB RSS (26 shim processes) | **~7–9 MiB RSS** (1 `rustkube-rt` process: 4–6 MiB base + ~3 MiB for 26 pods) | **~458 MiB saved (-98%)** |
| **Container Daemon (`containerd`)** | 129 MiB RSS | **0 MiB** (eliminated; folded into `rustkube-rt` + `rustkube-oci`) | **129 MiB saved (-100%)** |
| **Kubelet Process** | ~95–140 MiB RSS (Go) | **~18–25 MiB RSS** (Rust, zero GC heap) | **~80–115 MiB saved (-80%)** |
| **Total Node Agent + Runtime** | **~691–736 MiB RSS** | **~25–34 MiB RSS** | **>660 MiB saved (-95%)** |
| **PLEG Runtime RPCs (31h)** | 340,222 (`171k list_containers` + `169k list_podsandbox`) | **~370** (5-min safety relist only; 0 periodic 1s polls) | **-99.9% (>900× fewer calls)** |
| **Container Exit Detection** | 0–1000 ms (1s poll jitter) | **<2 ms p99** (`pidfd` + `epoll` push) | **~250× faster mean detection** |
| **Warm Container Start (cached)** | ~180–350 ms | **<40 ms p95** (in-process overlay mount + single-threaded `libcontainer`) | **~5–8× faster cold-start** |

---

## 5. Crate Boundaries, Key Dependencies & Risks/Trade-offs

### Workspace Crate Boundaries
- **`rustkube-runtime-api`**: K8s-native `RuntimeBackend` trait (PodSandbox + Container + Event stream), protobuf UDS protocol, zero Docker-shaped types.
- **`rustkube-rt`** *(bin + lib)*: Single-threaded `epoll`/`io_uring` supervisor, `PR_SET_CHILD_SUBREAPER`, `pidfd` reaper, cgroup v2 `inotify`, CRI log pipeline & rotation, `libcontainer` boundary, `execve` FDSTORE live-handoff, and `no_std` `rustkube-pause` binary.
- **`rustkube-oci`**: OCI Distribution v1.1 puller, `imagePullSecrets`/credential provider support, singleflight layer cache, xattr/fscap-preserving unpacker, overlayfs/composefs/idmap mounter, and watermark image GC.
- **`rustkube-cri-client`**: Feature-gated `tonic` CRI v1 gRPC fallback backend for Kata, gVisor, and Wasm `RuntimeClass`es.
- **`rustkubelet`** *(bin + lib)*: API server reflector/watch client, `PodUID`-keyed `PodWorker` state machine, `EventPleg`, `ProbeManager`, `EvictionManager`, `RuntimeRouter`, volume/CNI orchestration hooks (Tracks 08–09), and `:10250` mTLS streaming/metrics server.

### Key Dependencies
- **Container & Linux Syscalls**: `libcontainer` (`youki`), `oci-spec`, `rustix` (type-safe Linux syscalls: `pidfd_open`, `waitid`, `mount_setattr`, `setns`, `unshare`, `statvfs`, `inotify`), `polling` / `io-uring` (in `rustkube-rt`).
- **Async & Wire**: `tokio`, `axum`, `hyper`, `tokio-tungstenite` (WebSocket v5), minimal SPDY/3.1 codec, `tonic` + `prost` (UDS IPC & optional CRI v1).
- **OCI Images**: `reqwest` (`rustls-tls`), `tar`, `async-compression` (`zstd`, `gzip`), `sha2`, `xattr`.

### Risks & Trade-offs
1. **Single-Supervisor Blast Radius (`rustkube-rt`)**: A panic or OOM in the unified supervisor impacts stdout pipes and live `pidfd` tracking for all pods on the node (unlike per-pod shims which isolate failure to one pod). *Mitigation*: Keep `rustkube-rt` tiny, deterministic, and single-threaded (no HTTP, no K8s API parsing, no image pulls, bounded per-container log buffers), pin its `oom_score_adj = -999`, enforce `execve`/FDSTORE upgrades, and support cold-recovery via cgroup v2 `cgroup.procs` + `exit.json` if `rustkube-rt` ever crashes.
2. **FD Leakage Across `fork()`**: A single non-`CLOEXEC` fd in `rustkube-rt` would leak into containers and pin pipes/sockets. *Mitigation*: Strict `O_CLOEXEC`/`SOCK_CLOEXEC` wrappers via `rustix` plus `close_range(3, ~0U, CLOSE_RANGE_CLOEXEC)` in the pre-exec child, verified by automated `/proc/<pid>/fd` integration tests.
3. **Linux Kernel Version Floor**: `pidfd_open` (5.3+), cgroup v2 unified hierarchy (5.2+), idmapped overlayfs (5.19+), ComposeFS (6.2+). *Mitigation*: Require Linux 5.15+ LTS baseline; dynamically feature-detect idmapped overlayfs (falling back to UID-shifted cached layers on 5.15–5.18) and gate ComposeFS behind kernel 6.2+ detection.
4. **SPDY/3.1 vs. WebSocket Maintenance**: `kubectl` defaults to WebSocket (`v5.channel.k8s.io`, KEP-4006) in K8s 1.31+, yet older clients and some `client-go` tools still request SPDY/3.1. *Mitigation*: Implement WebSocket v5 natively and ship a lean, well-tested SPDY/3.1 multiplexer strictly for `exec`/`attach`/`port-forward` compatibility.
5. **`libcontainer` Pre-1.0 API Churn**: `youki`'s `libcontainer` crate evolves rapidly. *Mitigation*: Confine all `libcontainer` calls to one isolated adapter module inside `rustkube-rt`, keeping the UDS protocol and `rustkubelet` completely insulated.
