# Track 07 RFC — Kubelet and embedded container runtime

**Decision proposed.** Run one independent Rust supervisor per Linux node.
Embed youki's libcontainer in short-lived launchers under this supervisor.
Keep pod policy in the kubelet. A kubelet upgrade must preserve workload PIDs,
open log writers, network identity, and exit status for every intervening exit.

## Lessons from Rusternetes

Paths below are relative to `rusternetes/crates/kubelet/src/`.

- `kubelet.rs` combines a bounded watch channel using `try_send` with periodic full sync.
  Keep per-pod serialization and suppression of unchanged status writes. Give runtime
  transitions a replay cursor so queue saturation cannot silently discard an exit.
- `backend/mod.rs` abstracts Docker, youki and fake backends around container operations.
  Retain fake-driven lifecycle tests. Promote the sandbox, attempt identity and event
  stream to first-class types so callers need neither name filters nor Docker conventions.
- `backend/youki/shim.rs::create` detaches a session, gives stdout and stderr the
  same append file, waits for init, then writes exit state. Preserve wait ownership
  while moving it to the node and retaining the identity of each output stream.
- `backend/youki/mod.rs` reconstructs inspection from metadata and runtime state.
  Keep explicit on-disk identity. Index it by pod UID and attempt in a transaction.
- `backend/youki/image.rs` verifies blobs and delegates diff-ID layer reuse to
  `LayerStore`. Its anonymous pull and trusted-overlay layout are useful starting cases.
- `netns.rs::add` and `del` give network namespaces a mount-backed lifetime.
  Pair that pin with the exact attachment data needed to retry CNI DEL.
- `runtime.rs` tests serial init, failed init under Never, previous termination,
  ephemeral containers, and stopping apps before pause. Port these as black-box fixtures.
- `csi/tests.rs` exercises teardown after driver errors and shared staging.
  Retain the same failure injection at kubelet restart boundaries.
- `eviction.rs::select_pods_for_eviction` sorts by QoS then usage and takes five.
  Use upstream signal-specific ranking and reevaluate pressure after reclaim.

## Process ownership and recovery

The kubelet watches assigned pods through the API, updates status and leases, and owns
admission, probes, volumes and eviction. A root-owned Unix socket connects it to the
supervisor. Authenticate peers with socket permissions and peer credentials.
Run each service in its own systemd unit. Put workloads under a separate delegated
kubepods hierarchy. Restarting the kubelet must never signal the supervisor or that tree.

1. Persist a create intent keyed by pod UID, sandbox generation, container name and
   attempt. A duplicate operation returns its recorded identity or resumes its intent.
2. The supervisor sets PR_SET_CHILD_SUBREAPER before spawning any launcher.
   Fork/exec a single-threaded helper to enter namespaces and drive libcontainer create.
   Require detached init to become a waitable child of the supervisor after helper exit.
   Verify parentage on every supported libcontainer version before releasing the start gate.
3. Transfer init identity and stdio FDs over a private socket. Prefer atomic pidfd
   acquisition at clone, otherwise acquire it while init is gated and PID reuse excluded.
   Persist boot ID, start ticks, cgroup identity and bundle before acknowledging create.
4. Register pidfd and log FDs with epoll, then allow start. Deliver signals by pidfd.
   Drain SIGCHLD for adopted descendants through one reaping owner. Serialize adoption,
   attempt registration and reaping so a fast exit cannot be consumed by another waiter.
5. On readiness, observe child status with waitid(P_PIDFD, WEXITED|WNOWAIT).
   Commit exit code/signal, timestamps and sequence before consuming the wait status.
   Deduplicate by attempt. Drain remaining log bytes to EOF independently.
   Linux restricts wait status to waitable children. [waitid](https://man7.org/linux/man-pages/man2/waitid.2.html)

For ordinary pods create private PID namespaces with CLONE_NEWPID for container init.
Pin sandbox network, IPC and UTS namespaces across app restarts as specified by pod options.
For shareProcessNamespace, retain a minimal PID 1 that reaps children until sandbox teardown.
Count this process in overhead measurements. Honor host namespace modes and target-container
PID namespace joins for debugging. Never make an ordinary app PID 1 of the shared sandbox.

A kubelet restart reconnects to the same supervisor. Restart policy decisions use durable
attempts, backoff state and deletion deadlines. Resume outstanding stop/create requests.
For supervisor upgrades prefer draining the node initially. Unexpected supervisor death
can lose pipe readers and child wait rights. Reopening pidfds cannot restore either.
Fence new starts, reconcile surviving tasks against boot ID, start ticks and cgroup,
report lost observations as ContainerStatusUnknown and recover affected sandboxes explicitly.
After host reboot invalidate old kernel identities and reconcile persistent intents against
new desired state. Do not synthesize a clean exit from an empty cgroup.

## Event-driven pod lifecycle event generator (PLEG)

- Persist state mutation and event in one SQLite WAL transaction with durable commits.
  Sequence events within a store epoch. Include sandbox generation, attempt and pod UID.
- Subscribe from the last applied cursor. Take initial state and its high-water mark in
  one read transaction, then replay all later events. Apply duplicates idempotently.
- Commit cursor with the local observed state and dirty pod set. Wake keyed workers;
  coalesce status writes while retaining intermediate termination history.
- Monitor cgroup.events changes and reread populated for subtree teardown. Sample leaf
  memory.events.local counters for OOM attribution, correlating init exit with kill
  evidence. An unrelated child OOM alone cannot classify init as OOMKilled.
  [Cgroup v2 event semantics](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- Keep event retention bounded. On expired cursor, changed epoch or corruption, report
  degraded health and rebuild from a consistent snapshot. Expose replay lag and gaps.
- Native steady state performs zero timer-driven ListContainers/ListPodSandbox calls.
  API watch relist, probe deadlines, lease renewal and pressure sampling have independent clocks.

## Image acquisition, unpack and mounts

Resolve credentials per pod, pull policy and registry. Select platform from the index,
verify manifest/config and compressed descriptor digests, and verify each decompressed
diff ID in config order. Coalesce concurrent authorized pulls, retaining digest identity
when tags move. Apply registry credentials only to approved destinations.

Stream gzip/zstd decode and tar validation with bounded buffers directly into staging.
Compressed input requires decoding. The zero-copy goal applies to reuse of verified file
payloads and subsequent mounts. Measure bytes decoded, written and reused separately.
Use reflinks or kernel-assisted extent copy when possible for already materialized data.
Preserve UID/GID, modes, hardlinks, symlinks, timestamps, sparse extents and supported xattrs.
Set security.capability after ownership and content writes. Verify namespaced file capabilities
and idmapped mount behavior by executing fixtures under the requested UID mapping.
Resolve paths relative to trusted dirfds, confine links and reject traversal and forged
overlay control xattrs. Apply validated OCI whiteouts and opaque directories to lower
layers only, independent of member ordering. Bound expanded size and inode count.

Publish complete layers by atomic rename after fsync, then transactionally pin an image.
Use overlayfs lowerdirs newest first with separate per-attempt upper/work on one filesystem.
Offer composefs immutable metadata and shared verified payloads behind a capability probe.
Require equivalent merged-tree metadata, whiteouts and writable overlay copy-up behavior.
Fall back to tested directory lowers before sandbox creation if composefs is unavailable.
Track pull, snapshot and mount leases. GC traces live references and in-flight operations,
reconciles mounts after crashes, and retries interrupted deletion under disk pressure.

## Kubernetes compatibility invariants

- Bind lifecycle to UID. Preserve sandbox IPs across container restarts. Record CNI
  configuration and ADD result per generation. Retry DEL before dropping netns pins.
  Complete CSI stage/publish before start and unpublish/unstage after final use.
- Gate apps on ordered successful regular init and started restartable init sidecars.
  A sidecar startup probe gates progression. Restart sidecars independently and terminate
  them in reverse spec order after apps stop. Sidecars must allow Jobs to complete.
- Append ephemeral containers once, expose their own statuses and target namespace,
  and never restart them. Apply pod/container restart rules for the advertised minor.
- Implement exec, HTTP, TCP and gRPC probes with upstream defaults, thresholds and
  timeouts. Startup suppresses readiness and liveness until success. Readiness affects
  endpoints through PodReady and readiness gates. Liveness restarts the affected attempt.
- Run postStart and preStop with upstream timing. Budget preStop within termination
  grace, honor the upstream one-off extension, then signal and enforce the deadline.
  Preserve lastState, restartCount, termination message, reason and timestamps.
- Apply pod/container security-context precedence to UID/GID, groups, no-new-privileges,
  capabilities, seccomp, AppArmor, SELinux and read-only rootfs. Validate userns ranges,
  volume ownership and mount propagation. Fail creation visibly on unsupported isolation.
- Allocate cgroup v2 QoS hierarchy, CPU weights/quota, memory limits, PID limits,
  cpusets and oom_score_adj from upstream resource rules including init and sidecars.
  Publish allocatable after reservations. Apply enabled CPU/memory manager policies.
- Sample memory, filesystem bytes/inodes and PID availability. Apply hard/soft thresholds,
  grace, minimum reclaim and condition hysteresis. Reclaim node resources first. Rank
  memory victims by exceeding requests, priority and usage over request. Use the upstream
  signal-specific comparator for disk and PID pressure. Report eviction reason and events.
- Publish lease heartbeats, Ready and pressure conditions even when no pod changes.
  Preserve upstream static/mirror pod handling, deletion finalization and status ownership.

## Logs, streams and delegated handlers

Write CRI records with RFC3339Nano timestamp, stdout/stderr, F/P and payload per attempt
under the configured pod log directory. Keep conventional container symlinks. Bound partial
line buffers, preserve newlines and flush trailing fragments at EOF. Serialize rotation
with writes, rename then reopen, honor max size/files and recover an interrupted rotation.
Serve current/previous, follow, tail, timestamps, since and byte limits through kubelet.
Test a follower at rotation and a writer at ENOSPC. Bound attach fan-out per client.

Authorize kubelet streaming requests and negotiate upstream channel protocols for stdin,
stdout, stderr, status and terminal resize. PTY sessions merge output. Preserve stdinOnce,
exit codes and cancellation. Forward each port within the selected pod network namespace.
Use short-lived setns workers, keeping namespace changes off shared executor threads.

Resolve RuntimeClass to an explicit handler at sandbox creation and persist endpoint and
handler for its lifetime. Unknown/unavailable handlers fail with an actionable Pod event.
Route the whole sandbox, images, stats, streams and cleanup to its CRI v1 runtime/image
services for Kata, gVisor or Wasm. Never silently change isolation on retry.
Use GetContainerEvents where supported, reconcile on reconnect, and allow measured,
handler-scoped relists for CRI implementations lacking reliable events.

## Crate boundaries and acceptance

| Proposed crate | Responsibility and dependencies |
| --- | --- |
| rk-kubelet | Pod workers, API watches/status, probes, eviction, streaming auth |
| rk-runtime-api | Versioned socket messages, attempt identity, snapshots and cursors |
| rk-supervisor | rusqlite journal, rustix pidfds/signals, Tokio FD reactor, CRI logs |
| rk-oci-launch | Pinned libcontainer and oci-spec, namespace setup, privileged FD handling |
| rk-image | OCI registry client, digest verification, tar/zstd/gzip, snapshot and GC leases |
| rk-cri-client | tonic/prost from pinned upstream CRI v1 definitions, handler discovery |

The supplied reference-node-2 baseline is 467 MiB summed RSS across 26 Go shims
(18.0 MiB per observed pod), plus 129 MiB containerd. In 31 hours PLEG issued
171,129 list_containers and 169,093 list_podsandbox calls. These are baseline measurements.

- Gate native runtime on incremental idle overhead below 1 MiB per single-container pod
  and zero periodic PLEG inventory calls over the same 31-hour workload. At 26 pods,
  this targets over 441 MiB less marginal shim RSS before fixed node costs.
- Fit idle memory versus 0, 1, 26 and 110 pods. Report supervisor and kubelet fixed RSS,
  aggregate PSS, incremental RSS, kernel pipe/slab charges and workload memory separately.
  Repeat with shared PID anchors, multiple containers, heavy logging and delegated handlers.
  Credit removal of containerd only on nodes where no delegated handler requires it.
- Measure p50/p99 exit-to-local-observation and exit-to-API-status separately during churn.
  Gate on no lost exits, duplicate starts, leaked mounts or leaked FDs after forced failures.
- Pin Kubernetes minor and feature gates. Run upstream node e2e and CRI validation for
  exposed CRI endpoints. Compare lifecycle/status traces with an upstream node for that minor.
  Kill kubelet during create, exec, rotation, preStop and exit storms. Inject journal-full,
  cursor loss, launcher death and interrupted image GC. Gate default enablement on recovery.
- Shared supervision concentrates failure and privileged code. Fuzz socket and archive
  parsers, isolate decode workers, bound FD queues and reserve resources for reaping.
  Roll out by node pool with drain-based rollback to the previously validated runtime.
