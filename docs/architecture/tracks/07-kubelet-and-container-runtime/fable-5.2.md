# Track 07 RFC — Kubelet, Embedded libcontainer & Zero-Shim Pod Lifecycle

- **Author:** Claude Fable 5.2 (architect 1 of 3) · **Date:** 2026-12-03 · **Status:** Proposal
- **Replaces on a node:** Go kubelet + containerd + N × `containerd-shim-runc-v2` + pause containers
- **Neighbours:** Track 08 owns CNI/service proxy, Track 09 owns CSI/volume plugins; this track calls them at defined seams.

## 1. Problem and baseline

Measured on `reference-node-2` (26 pods, 31 h uptime):

| Cost | Measured | Cause |
|---|---|---|
| 26 × `containerd-shim-runc-v2` | 467 MiB RSS, **18.0 MiB/pod** | One Go runtime (heap, GC, ttrpc server) per pod, whose only steady-state jobs are `wait4`, copying stdio and holding fds |
| `containerd` | 129 MiB RSS | Metadata DB, snapshotter, CRI plugin, content store |
| PLEG relist | 171,129 `list_containers` + 169,093 `list_podsandbox` = **3.05 CRI calls/s forever** | Kubelet has no trustworthy event source, so it polls and diffs |

Per pod, the shim does work that needs about six file descriptors and one `waitid`. The design goal is
to pay for exactly that, once per node, and to make container state changes arrive as kernel events.

## 2. Lessons from Rusternetes (`rusternetes/crates/kubelet/src`)

| # | Observation (file) | Lesson for RustKube |
|---|---|---|
| L1 | `backend/youki/shim.rs` (168 lines) states the two real constraints: libcontainer clones, which is unsafe from a multi-threaded tokio process, and the container's parent must outlive the kubelet or exit codes are lost. Its answer is one `rusternetes-youki-shim` process **per container and per exec**, blocked in `waitpid`, writing `exit.json`. | Keep both constraints, invert the cardinality: one supervisor per node, a transient forker per create. |
| L2 | `backend/mod.rs` — `ContainerBackend` is the Docker API in trait form (`create_exec`/`start_exec`/`inspect_exec`, `list_volumes`, name-addressed containers, `network_mode: "ns:<path>"`). There is no pod sandbox and no event method. | The runtime seam must be pod-shaped and push events. A pull-only trait forces polling above it. |
| L3 | `kubelet.rs:1237` pod workers wake on a 5 s `timeout` "fallback re-sync"; a full-sync timer runs beside it; `inspect_container`/`list_containers` appear 37 times across `kubelet.rs` + `runtime.rs`. `backend/youki/mod.rs` `stop_container` loops on `thread::sleep(100ms)`; `stats` sleeps 1 s. | Polling leaks in wherever the layer below cannot notify. Exit, OOM and "cgroup empty" must be fds in an epoll set. |
| L4 | `backend/youki/mod.rs` logs: stdout and stderr share one `output.log`, raw bytes, no rotation; `logs()` reads the whole file then `tail_lines`. Exec writes `.out`/`.err` files, stdin is `/dev/null`, no TTY. | CRI log format, rotation and streaming exec/attach are core supervisor duties, not add-ons. |
| L5 | `backend/youki/spec.rs` handles capabilities and namespaces but has zero references to seccomp, AppArmor or UID mappings, and refuses host ports. | Security context is table stakes. Build the OCI spec in a pure function with golden tests against runc/containerd output. |
| L6 | `eviction.rs:519-527` uses `sysinfo` and *estimates* inodes as `bytes / 16384`; no cgroup or PSI input. | Eviction signals come from cgroup v2 files and `statfs`, with upstream's exact formulas. |
| L7 | `kubelet.rs:160-225` watches every pod in storage and filters `spec.nodeName` from JSON client-side; the node Lease is written straight to `/registry/leases/...`. | The kubelet is an API client only: `fieldSelector=spec.nodeName=`, node credentials, NodeRestriction-compatible. |
| L8 | `kubelet.rs` is 4,734 lines and `runtime.rs` 12,351; `StartInFlight` (`runtime.rs:8360`) exists to stop two sync paths starting the same container. | One actor per pod owns all mutations for that pod; no guard sets. Split by concern into crates (§7). |
| L9 | Worth keeping: `netns.rs` pins a network namespace by bind-mounting nsfs, so no pause container and no iproute2; `backend/fake.rs` gives a backend fake; status conditions are pure functions with tests. | Adopt nsfs pinning for net/ipc/uts/user; keep the fake-backend and pure-function test style. |

## 3. First-principles architecture

```
 systemd ── rk-anchor   (≈200 KiB, no heap, no logic: subreaper + fd store + restarts podd)
               └── rk-podd   (per-node supervisor, single-threaded epoll, ≤10 MiB)
                     ├── rk-podd launch …   (transient, 10–50 ms: libcontainer create/exec, then exits)
                     └── container inits    (reparented here; each in own CLONE_NEWPID + cgroup)
 systemd ── rk-kubelet  (tokio; API client, pod actors, probes, eviction, :10250)
               └─ UDS SOCK_SEQPACKET + SCM_RIGHTS ──► rk-podd      (commands down, events up)
```

### 3.1 Three processes, three failure domains

| Process | Holds | If it dies |
|---|---|---|
| `rk-kubelet` | Policy: desired state, pod actors, probes, status, eviction, streaming endpoints | Containers, log pumping and reaping are untouched. On restart it resubscribes (§3.4). |
| `rk-podd` | Mechanism: pidfds, stdio pipes, pty masters, log files, cgroup event fds | `rk-anchor` restarts it in milliseconds and hands back every fd. Containers reparent to the anchor and keep running. |
| `rk-anchor` | A keyed table of duplicated fds; `PR_SET_CHILD_SUBREAPER`; `SIGCHLD` ignored | Only on node failure or operator error. It has no parser, no allocation and no policy, so it has almost nothing to get wrong. |

Why not fold the supervisor into the kubelet: someone must drain container stdout while the kubelet is
down or crash-looping, otherwise containers block once the pipe fills. The kubelet is the largest and
most frequently upgraded component, so that duty cannot live there.

### 3.2 Container creation without a resident shim

1. Kubelet sends `CreateContainer{pod, spec, stdio mode}`. `rk-podd` creates the pipes or pty, the
   log file and the container cgroup.
2. `rk-podd` spawns `/proc/self/exe launch` with `clone3(CLONE_PIDFD)` + exec. Exec makes this safe
   regardless of threads (L1). The launcher links `libcontainer`, builds the container
   (`as_init`, detached), opens a pidfd for the init while it is still its parent, returns it
   over `SCM_RIGHTS`, and exits. A libcontainer panic kills only the launcher.
3. The init reparents to `rk-podd` (itself a subreaper). `rk-podd` registers in epoll: init pidfd,
   stdout/stderr read ends, `cgroup.events`, `memory.events`. It duplicates each into the anchor.
4. `StartContainer` writes to libcontainer's start FIFO. No process is created.

Steady-state cost per container is about six fds and a ~1 KiB record. Exec and exec-probes use the
same launcher with `as_tenant`.

### 3.3 Kernel events instead of polling

| Fact | Source | Mechanism |
|---|---|---|
| Init exited, code/signal | pidfd | `EPOLLIN`, then `waitid(P_PIDFD)` |
| Every process in the container is gone | `cgroup.events` `populated 0` | `EPOLLPRI` |
| OOM kill | `memory.events` `oom_kill` delta | `EPOLLPRI`; sets reason `OOMKilled` |
| Memory/IO pressure | `/proc/pressure/*`, per-cgroup `*.pressure` | PSI triggers (kubelet side) |
| Graceful stop deadline | timerfd | `pidfd_send_signal(stopSignal)` → timer → `cgroup.kill` |
| Output available | pipe / pty master | `EPOLLIN` |

`Exited` is emitted only after stdout/stderr reach EOF (bounded by a 1 s drain if a stray grandchild
holds the pipe) and the exit record is persisted. `kubectl logs` and
`terminationMessagePolicy: FallbackToLogsOnError` therefore always see complete output.

### 3.4 Event-driven PLEG

- `rk-podd` assigns every lifecycle event a monotonic `seq` and keeps a bounded in-memory ring.
- `Subscribe{since_seq}` replays from the ring if possible, otherwise sends one `Snapshot{seq}`
  (all sandboxes and containers) followed by the live stream.
- The kubelet's PLEG is a consumer of that stream that routes events to pod actors. There is no relist timer.
- A pod actor wakes for exactly four reasons: API watch delta, runtime event, probe result, its own
  timer (backoff, grace period). Idle pods cost zero syscalls.
- Safety net: a 10-minute audit compares the cgroup tree with the supervisor table and logs any
  divergence as a bug. It is not a source of truth.

### 3.5 Surviving restarts

| Event | Behaviour |
|---|---|
| Kubelet restart/upgrade | Resubscribe, rebuild from snapshot, compare versioned spec hashes. No container is restarted because of the kubelet restarting. |
| `rk-podd` upgrade | Serialize table to a memfd, `execve` the new binary. Same PID, still parent, fds inherited. Lossless. |
| `rk-podd` crash | Orphans reparent to the anchor, which auto-reaps. The new `rk-podd` fetches fds from the anchor, checks identity by pidfs inode, and reads exit status of anything that died meanwhile with `PIDFD_GET_INFO` + `PIDFD_INFO_EXIT` (Linux ≥ 6.15). Pipes buffer output during the gap (raised to 1 MiB with `F_SETPIPE_SZ`; pages are allocated only when used). |
| `rk-podd` crash, kernel < 6.15 | Liveness is still exact (pidfd, `cgroup.events`). A container that exited during the gap reports exit 137, reason `ContainerStatusUnknown`, as upstream does for lost state. |
| Node reboot | `/run/rustkube` is gone. Durable records in `/var/lib/rustkube/podd` (attempt number, last exit) carry a boot id; a mismatch marks previously running containers as terminated `Unknown`, so `restartCount` and `lastState` stay monotonic. |

### 3.6 Sandbox without a pause container

- Pod net/ipc/uts (and user, for `hostUsers: false`) namespaces are created by a transient helper and
  pinned by nsfs bind mounts under `/run/rustkube/pods/<uid>/ns/` (L9). CNI gets the netns path.
- `shareProcessNamespace: true` needs a PID 1, so only those pods get `rk-pause` (static, no libc
  heap, a few pages) inside the pod cgroup.
- Pod cgroup: `kubepods.slice/kubepods-<qos>.slice/kubepods-<qos>-pod<uid>.slice/rk-<cid>.scope`,
  written directly to cgroupfs inside a systemd slice with `Delegate=yes`. The path shape matches what
  metrics agents already parse.

### 3.7 Logs

- Format: `<RFC3339Nano> <stdout|stderr> <P|F> <bytes>\n`, at
  `/var/log/pods/<ns>_<name>_<uid>/<container>/<attempt>.log`, with the `/var/log/containers` symlink.
- Pump: `read` into one node-wide scratch buffer, `writev([prefix, line])` to the log fd. A chunk with
  no trailing newline is written immediately as a `P` record, so no per-container line buffer exists.
  Lines longer than 16 KiB split into `P` records, as containerd does.
- Rotation happens in the writer: at `containerLogMaxSize` (10 Mi) rename to `<n>.log.<timestamp>`,
  open a new file, gzip older generations, keep `containerLogMaxFiles` (5). Because writer and rotator
  are the same loop, there is no `ReopenContainerLog` race.
- Fairness: per-fd byte budget per loop turn, so one noisy container cannot starve reaping.
- The kubelet serves `/containerLogs` by reading files with inotify for `follow`. `rk-podd` is not on the read path.

### 3.8 Exec, attach, port-forward

- The kubelet terminates the API server's streams itself (WebSocket `v5.channel.k8s.io`, SPDY for
  older clients). There is no CRI streaming-server redirect.
- Exec: the launcher starts the tenant process; its stdio fds (or pty master) and pidfd are **passed to
  the kubelet** over `SCM_RIGHTS`. Bytes flow kubelet ↔ process; resize is `TIOCSWINSZ` on the fd.
- Attach: `rk-podd` already owns the container's stdio, so it tees to an attach socket it hands to the kubelet.
- Port-forward: a short-lived OS thread does `setns(netns)`, creates and connects the socket, and
  returns the fd to tokio. The thread is then discarded, never returned to a pool.

### 3.9 Image store

"Zero-copy" here means one pass and one write per unique file, with no blob staged on disk and no
per-container copy. It does not mean literally copy-free.

- **Pull:** HTTP body → sha256 verify → zstd/gzip decode → tar parse, all streaming and concurrent
  across layers. The compressed blob is never written to disk (containerd keeps blob and snapshot).
- **Objects:** file contents go to a content-addressed store `objects/<aa>/<digest>` through
  `O_TMPFILE` + `linkat`. A file already present is skipped, so identical files across layers and
  across images are stored once and share page cache.
- **Metadata:** each image is flattened to one composefs/EROFS metadata image holding modes, owners,
  mtimes, hardlinks, device nodes and all xattrs, including `security.capability`. Whiteouts and
  opaque directories are resolved at flatten time. File caps and xattrs never depend on the host
  filesystem's own xattr support.
- **Mount:** one overlayfs with the EROFS image as lower and `objects/` as a data-only layer (Linux
  ≥ 6.5), plus the container's upper/work. One mount regardless of layer count. Optional fs-verity on objects.
- **User namespaces:** idmapped mounts, never a chown pass.
- **Fallback:** per-layer directories + classic multi-lower overlayfs when EROFS or data-only layers are missing.
- **Also covers:** `imagePullPolicy`, pull secrets and exec credential providers, serialized or
  parallel pulls, registry mirrors, image GC at imagefs high/low thresholds by last use, `image` volumes.
- **Deferred:** lazy pulling (zstd:chunked, eStargz).

### 3.10 RuntimeClass

`RuntimeClass.handler` resolves through a node config table to one of three drivers behind a
pod-shaped `PodRuntime` trait. Native and delegated pods coexist on a node.

| Handler kind | Mechanism | Use |
|---|---|---|
| `native` (default) | In-process `libcontainer` in the launcher | Everything ordinary |
| `oci:<binary>` | Launcher execs an OCI runtime CLI (`create/start/kill/delete`); `rk-podd` supervises as usual | `runsc` (gVisor), `crun` + Wasm, and `runc` as an escape hatch for the default |
| `cri:<socket>` | CRI v1 gRPC client to containerd/CRI-O; events from `GetContainerEvents`, else relist for those pods only | Kata and anything needing shim-v2 |

`RuntimeClass.overhead` is added to the pod cgroup and to admission; `scheduling` is the scheduler's concern.

## 4. Kubernetes compatibility invariants

These are checked by node e2e/conformance, not by convention.

1. **Lifecycle:** init containers run in order; sidecars (`restartPolicy: Always` init containers)
   start before and stop after main containers, in reverse order; ephemeral containers join the
   target's namespaces and never restart. Crash-loop backoff is 10 s doubling to 5 min, reset after
   10 min of running. `postStart`, `preStop` (exec/http/sleep), `terminationGracePeriodSeconds` and
   per-container `stopSignal` are honoured.
2. **Status:** phase, `PodReadyToStartContainers`/`Initialized`/`ContainersReady`/`Ready`, readiness
   gates, `restartCount`, `lastState`, `startedAt`/`finishedAt`, reasons (`OOMKilled`, `Error`,
   `Completed`, `ContainerCannotRun`, `CreateContainerConfigError`, `ImagePullBackOff`,
   `ErrImagePull`), termination message file and log fallback (4096 bytes / 80 lines).
3. **Probes:** startup gates liveness and readiness; thresholds, `initialDelaySeconds`,
   `timeoutSeconds`, probe-level `terminationGracePeriodSeconds`; exec/http/tcp/grpc. Network probes
   originate from the node, as upstream.
4. **cgroup v2 QoS:** `cpu.weight` from requests using runc's current shares-to-weight conversion,
   `cpu.max` from limits, `memory.max`, `pids.max`, hugetlb, `memory.oom.group=1`, `oom_score_adj`
   (−997 Guaranteed, 1000 BestEffort, computed for Burstable), node allocatable enforcement, in-place
   resize by writing cgroup files, pod-level resources.
5. **Eviction:** signals `memory.available` (capacity − working set), `nodefs`/`imagefs` available and
   real inodes from `statfs`, `pid.available`; hard and soft thresholds with grace periods,
   `evictionMinimumReclaim`, pressure-condition transition period; ranking by usage over requests,
   then priority; critical and static pods exempt. PSI triggers only shorten the reaction time.
6. **Security:** seccomp `RuntimeDefault` (containerd's default profile), `Localhost`, `Unconfined`;
   AppArmor field and legacy annotation; default capability set equal to containerd's, add/drop,
   `privileged`, `allowPrivilegeEscalation` → `no_new_privs`; `runAsUser/Group/NonRoot` including
   user-name resolution in the image; `fsGroup` and change policy; `supplementalGroupsPolicy`;
   `readOnlyRootFilesystem`; `procMount`; SELinux options; safe/unsafe sysctls; masked and read-only
   paths; `hostUsers: false` with 65,536-ID ranges per pod.
7. **Node API surface:** `:10250` `/pods`, `/exec`, `/attach`, `/portForward`, `/containerLogs`,
   `/stats/summary`, `/metrics`, `/metrics/cadvisor`, `/metrics/resource`, `/healthz`; Lease
   heartbeat; node status and conditions; static and mirror pods; graceful node shutdown.
8. **Wire-visible identity:** `containerID` is `rustkube://<64 hex>`; `imageID` is the repo digest.

Reserved seams, later phase: device plugins, DRA, CPU/memory/topology managers.

## 5. Performance budget and expected gains

All RustKube numbers are **design targets to be proven by benchmark**, not measurements.

| Metric | Baseline (measured) | Target | How |
|---|---|---|---|
| Runtime overhead per pod (userspace RSS) | 18.0 MiB | **< 64 KiB typical, < 1 MiB hard budget** | fds + record in `rk-podd`; no process |
| Fixed runtime overhead per node | 129 MiB (`containerd`) | ≤ 10 MiB `rk-podd` + ≤ 0.3 MiB `rk-anchor` | No DB, no gRPC, single thread |
| Total at 26 pods | 596 MiB | ≤ 13 MiB (≈ 98 % less, ≈ 580 MiB returned) | |
| Total at 110 pods (extrapolated) | ≈ 2.1 GiB | ≤ 18 MiB | Linear vs near-flat |
| Steady-state runtime list calls | 3.05/s (340,222 in 31 h) | **0** | §3.3–3.4; one snapshot per kubelet connect |
| Exit → status patch sent | up to 1 s relist + sync | < 10 ms p99 | pidfd → event → actor |
| Sandbox + first container start, image cached, excluding CNI | not measured here | < 80 ms p50 | No pause container, no shim spawn, one mount |
| Image disk footprint | blob + unpacked snapshot | unpacked objects only, file-level dedup | §3.9 |
| Kubelet RSS | not measured here | ≤ 40 MiB at 110 pods | Typed informer on own pods only |

Acceptance tests gating the track:
- Run 110 pods; assert `rk-podd` RSS and `strace -c` showing no periodic syscalls while idle.
- `kill -9` kubelet and `rk-podd` in a loop under load: zero container restarts, zero lost exit codes
  (≥ 6.15), no lost log lines within pipe capacity.
- Golden OCI specs diffed against containerd + runc for a security-context matrix.
- Upstream node conformance and `sig-node` e2e.

## 6. Kubelet internals in brief

- **Pod actor:** one task per pod, sole writer of that pod's runtime state. Computes
  `actions = diff(spec, observed)` as a pure function (unit-testable without a runtime), then executes.
- **Status manager:** versioned per-pod status, coalesced, sent as status patches; never writes spec.
- **Probe manager:** one timer wheel; results are events to the actor.
- **Sources:** API watch, static pod directory (inotify), optional HTTP manifest URL.
- **Checkpoints:** `/var/lib/rustkube/kubelet` holds only what cannot be recomputed (resource-manager
  allocations, userns ranges). Everything else is rebuilt from API + supervisor snapshot.

## 7. Crate boundaries

| Crate | Kind | Responsibility | Must not depend on |
|---|---|---|---|
| `rk-anchor` | bin | Subreaper, fd store, restart `rk-podd` | Anything beyond `rustix` |
| `rk-podd` | bin | Supervisor loop, launcher subcommand, log pump, stop/kill, event ring | tokio, API types |
| `rk-runtime-api` | lib | Kubelet ↔ podd messages (prost), fd-passing framing, `PodRuntime` trait, fake | — |
| `rk-podspec` | lib | Pure `(Pod, Container, ImageConfig, NodeConfig) → OCI spec` + golden tests | I/O |
| `rk-cgroup` | lib | v2 hierarchy, QoS math, stats, PSI, event fds | — |
| `rk-logs` | lib | CRI writer, rotation, reader/follower | — |
| `rk-image` | lib | Registry client, streaming unpack, object store, composefs, GC | Kubelet types |
| `rk-cri-client` | lib | `cri:` RuntimeClass driver | — |
| `rk-kubelet` | bin+lib | Pod actors, PLEG consumer, probes, status, eviction, node, `:10250` | `libcontainer` |
| `rk-pause` | bin | PID 1 for shared-PID pods | std |

Key dependencies: `libcontainer` (youki, pinned, launcher only), `oci-spec`, `rustix`, `mio`,
`composefs` (composefs-rs), `prost`, `tonic` (CRI client, device plugins, CSI), `tokio` + `hyper`
(kubelet only), `rustls`, `zstd`, `flate2` (zlib-rs), `sha2`, `libseccomp` (C, via libcontainer).

## 8. Risks and trade-offs

| Risk | Impact | Mitigation |
|---|---|---|
| `rk-podd` is one supervisor for the whole node | A bug affects supervision of every pod (the pods themselves keep running) | Anchor + fd store, re-exec upgrade, small policy-free code, fuzzed protocol, kill-loop test in CI |
| Lossless crash recovery needs Linux ≥ 6.15 | Older kernels lose exit codes for containers that die in the crash window | Documented degraded mode (§3.5); recommend ≥ 6.15, require ≥ 6.5 for composefs path |
| `libcontainer` is 0.x and less battle-tested than runc; CVE response may lag | Escape or spec-divergence bugs | Launcher isolation, golden-spec diffing, track advisories, one config line switches default to `oci:runc` |
| composefs/EROFS/fs-verity support varies by kernel and filesystem | Image path unavailable | Automatic fallback to per-layer overlayfs; same store API |
| Single-threaded log pump | Throughput ceiling on very chatty nodes | Per-fd budgets; optional second pump thread (safe, since creation is exec-based) |
| Log pump CPU and pipe memory are charged to the node, not the pod (the containerd shim sits in the pod cgroup) | Slightly different accounting | Budget in `system-reserved`; document |
| Tools expect a containerd/CRI socket (`crictl`, some security and observability agents) or a `containerd://` ID prefix | Ecosystem friction | Optional read-only CRI v1 facade (`RuntimeService` list/status/stats, `ImageService`) in phase 2 |
| Immediate `P` records for chunk boundaries | More partial records than containerd emits | Valid CRI; readers already reassemble; verify with fluent-bit and vector |
| AppArmor default profile needs loading on the host | Profile missing on some distros | Ship profile; load at start; fail pod creation with upstream's error when unavailable |

## 9. Delivery order

1. `rk-runtime-api` + fake, `rk-podspec` golden tests, pod actor against the fake.
2. `rk-podd` + `rk-anchor`: create/start/stop/exit events, logs, kill-loop test.
3. `rk-image` with overlay fallback first, composefs second.
4. Probes, exec/attach/port-forward, eviction, stats endpoints; node conformance.
5. `oci:` and `cri:` RuntimeClass drivers; CRI facade; resource managers and device plugins.
