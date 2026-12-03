# Track 09 · Storage and volumes

**Decision.** Keep Kubernetes objects authoritative for placement and lifecycle, the Linux mount table authoritative for local visibility, and CSI drivers authoritative for backend operations.
The three mini-PCs can continue using their existing local-path provisioner and SeaweedFS installations.
Offer the Rust NVMe driver as a distinct, opt-in StorageClass. Existing PVs retain their provisioner, volume source and reclaim policy.

## Lessons from the reference tree

Paths below are relative to `rusternetes/`.

- `crates/kubelet/src/csi/client.rs::connect_unix` adapts a Tokio UnixStream to tonic with a tower connector. Keep this reusable channel boundary.
- `crates/kubelet/src/csi/plugins.rs` distinguishes the registrar socket from the advertised driver endpoint and reports registration status. Preserve both handshakes.
- `crates/kubelet/src/csi/mod.rs` separates global staging from per-pod publication, hashes opaque volume handles for staging paths and records teardown identity in `vol_data.json`.
  Retain opaque handles in RPCs. A hashed path alone cannot reconstruct the original handle after a crash.
- `crates/kubelet/src/runtime.rs` has both initial projection setup and running-pod resync paths. A single payload builder must serve both so mode, missing-key and token behavior agree.
  Its unknown-volume fallback creates a directory. RustKube reports a mount failure and holds container start.
- `crates/controller-manager/src/controllers/dynamic_provisioner.rs` constructs hostPath PVs and logs a simulated snapshot restore.
  Delegate backend work to the named provisioner and require a real backend result before publishing readiness.
- `crates/controller-manager/src/controllers/{volume_expansion,volume_snapshot}.rs` each expose a reconcile-all entry point.
  Reconcile from keyed watch events with bounded relists after invalidation. Avoid scanning all claims on every node event.

## API ownership and placement

1. The binder watches PVs, PVCs and StorageClasses. Match class, capacity, access modes, volume mode, selectors and explicit prebinding under Kubernetes rules.
   Reserve using resourceVersion preconditions. Reconcile both PV claimRef (including claim UID) and PVC volumeName across partial writes.
2. Respect absent versus explicitly empty storageClassName and default-class admission. Keep claim and PV protection finalizers until their deletion conditions hold.
3. For Immediate binding, the provisioner can act before scheduling. For WaitForFirstConsumer, the scheduler evaluates all claims together.
   Filter candidate nodes by bound PV affinity, static PV availability, allowed topologies, driver volume limits and CSIStorageCapacity where enabled.
4. Reserve static candidates or annotate dynamic claims with the selected node. Delay Pod binding until the claims bind and affinity is rechecked.
   Roll back scheduler assumptions on conflicts. Honor provisioner rescheduling signals and retry placement on changed capacity or topology.
5. The external provisioner passes CSI topology requirements to CreateVolume and translates accessible topology to PV node affinity.
   Never synthesize a hostname requirement for a driver advertising different topology keys.
6. The attach/detach controller owns VolumeAttachment intent when CSIDriver requires attach (default true).
   The external attacher owns ControllerPublish/Unpublish and attachment status. Match PV, driver and node before consuming attachmentMetadata.
7. A successful stage/publish sequence gates container start. Publish node volumesInUse and coordinate detach with observed teardown.
   A partitioned node requires the upstream detach and fencing policy. Loss of its heartbeat alone does not prove the device is idle.
8. Preserve stock external-provisioner, attacher, resizer and snapshotter ownership. No parallel Rust controller should issue the same driver operation.
   Expansion obeys allowVolumeExpansion, driver capabilities and filesystem versus block semantics. Report controller and node completion separately.
9. Install snapshot.storage.k8s.io/v1 VolumeSnapshot, VolumeSnapshotContent and VolumeSnapshotClass as CRDs.
   Use the stock snapshot controller and CSI snapshotter, including binding, deletion policy, finalizers, error and readyToUse status.
   Restore through CreateVolume with the snapshot content source. Unsupported snapshot operations remain visible failures.

## Node registration and CSI transport

- Pin upstream CSI v1 protobufs and kubelet pluginregistration/v1 independently. Record exact revisions alongside generated prost bindings.
- Scan the kubelet's plugins_registry directory at startup, then watch socket creation, replacement and removal. Rescan after inotify overflow.
- Call registrar GetInfo, validate CSIPlugin and supported versions, then dial its host-visible endpoint in the trusted plugin installation.
  Call Identity.GetPluginInfo and Probe, NodeGetInfo and NodeGetCapabilities. Require consistent driver identity.
- Patch only this driver's CSINode entry and its advertised Node topology labels using conflict retries.
  Publish actual node ID, topology keys and allocatable limits. Reconcile stale owned labels without disturbing other drivers.
- NotifyRegistrationStatus with success after installation or failure with a sanitized reason.
  Index registrations by name and socket generation. A delayed unlink or handshake for an older socket cannot evict its replacement.
- Cache channels and capabilities per generation. Apply RPC deadlines, bounded concurrency and jittered retry according to gRPC status.
  Retry transient and ambiguous outcomes with identical identifiers. Surface invalid requests and wait for a relevant change before retry.
- Construct access type, access mode, readonly flag, mount options, volume context, secrets and publish context for the particular RPC.
  Resolve the appropriate Secret reference at call time. Populate pod info and scoped tokens only as requested by CSIDriver.
- Gate stage/unstage, stats, expansion and volume mount group on capabilities. Honor requiresRepublish for mounted volumes.
  Support inline CSI ephemeral lifecycle and generic ephemeral claim templates as separate paths. Validate generated PVC ownership by Pod UID.

## Desired and actual state

DSW is an immutable revision of demand from assigned, admitted Pods and their resolved API dependencies.
Key persistent shared state by (driver, volumeHandle), publication by (volume, Pod UID, target), and submounts by container and mount index.
ASW records observed target, stage, mount ID, access type, driver generation and operation uncertainty.
Keep CSI secrets, tokens and full RPC bodies out of checkpoints.

| Transition | Precondition | Evidence on completion |
| --- | --- | --- |
| Stage | Valid demand, attachment ready if required, driver supports staging | RPC success and compatible stage observation |
| Publish | Stage ready or unnecessary, target reserved | RPC success and usable filesystem or block target |
| Start | Every required target, submount and ownership operation ready | CRI receives immutable mount descriptors |
| Unpublish | Demand withdrawn, CRI consumers stopped, submounts removed | Idempotent RPC success and target released |
| Unstage | No publications, pending publishes or uncertain users | Idempotent RPC success and stage released |

Use a keyed actor per shared volume. Serialize its conflicting effects while unrelated volumes progress.
The actor reserves the transition and expected revision before dispatching blocking work.
Never hold a global registry lock across syscalls or RPCs. Re-read demand after each completion.
A stale successful publish enters ASW before scheduling compensating teardown. Dropping the future cannot undo the mount.
Repeated demand for the same target coalesces. Shared stage references derive from target sets, never an increment-only counter.
Preserve access-mode semantics, including ReadWriteOncePod exclusivity and multiple same-node consumers of ReadWriteOnce.

Persist a minimal intent before first side effect, with stable handle, paths, operation and owning UID.
Atomically replace checkpoints and sync the containing directory at durability boundaries. Batch independent intents behind one durability barrier.
On restart, inventory kubelet-owned paths, mountinfo in the serving namespace, CRI sandboxes and checkpoints before admitting cleanup.
An RPC timeout or agent crash leaves an uncertain state. A mount entry cannot prove a remote RPC completed.
Replay the same idempotent operation under the volume lock and reconstruct occupancy before reverse operations.
Quarantine ambiguous ownership and emit a keyed event. Never delete a directory through a live mount or recycle another Pod's target.

## Linux mount boundary

Open the administrator-owned kubelet root once. Represent resolved objects with OwnedFd and mount IDs.
For subPathExpr expand container environment first, then apply Kubernetes relative-path validation to the resulting subPath.
Reject absolute input and backsteps. Walk from the volume dirfd using openat2 with RESOLVE_IN_ROOT and RESOLVE_NO_MAGICLINKS.
Preserve upstream containment semantics for symlinks. An absolute link rebased by IN_ROOT must never silently select a different file than upstream.
Check that an allowed symlink resolves within the original volume under host semantics, rejecting ambiguous escapes.
Use RESOLVE_NO_SYMLINKS for control directories. Do not blanket-ban symlinks inside AtomicWriter volumes.
Create missing subdirectories through pinned parent FDs with mkdirat and reopen each resulting component.
Clone the resolved object from its FD via open_tree with AT_EMPTY_PATH, then move_mount onto an FD-pinned kubelet-owned staging target.
Pass the stable private submount path to CRI. No second lookup of the workload-controlled source is permitted.
Probe kernel and filesystem support at startup. A legacy path is acceptable only with equivalent component pinning and FD-backed bind mounting.
Keep mount work in a dedicated namespace-aware worker. Map None, HostToContainer and Bidirectional to private, slave and shared propagation as appropriate.
Validate privileged bidirectional requests and parent propagation with the runtime. Apply recursive read-only semantics according to feature support.

- Disk emptyDir survives container restarts and dies with its Pod UID. Account usage for local ephemeral-storage eviction.
- Memory emptyDir mounts tmpfs with the Kubernetes-derived effective size bound and preserves memory accounting. Distinguish filesystem quota from eviction.
- hostPath explicitly selects a host object. Honor type checks and create semantics, including FileOrCreate parent requirements.
  Pin the selected object through validation and mounting. Never recursively chown or delete a hostPath as Pod garbage.
- Apply fsGroup only for eligible sources and CSIDriver.fsGroupPolicy. Respect fsGroupChangePolicy where applicable and change root ownership last.
  With VOLUME_MOUNT_GROUP, pass the requested group to the driver and let it implement ownership.
- Select SELinux mount context or recursive labeling under the target minor's feature gates, CSIDriver policy and volume sharing rules.
  Detect incompatible concurrent labels before reuse. Map raw block through volumeDevices without filesystem operations.

## Projected data and token rotation

Use one per-volume publisher for Secret, ConfigMap, downwardAPI and mixed projected sources.
Watch permitted namespace/name dependencies with reference-counted subscriptions and relist after watch expiration.
Build the entire desired payload in source order, applying items, optionality, defaultMode, per-key overrides and Kubernetes collision rules.
Reject invalid paths and file/directory conflicts before touching the served generation. Preserve the last valid generation on failure.
Materialize sensitive data on node tmpfs with restricted parent permissions and host swap policy appropriate for secrets.
Write into a fresh private generation via dirfds. Apply modes, ownership and labels before publication.
Use top-level user-visible symlinks through `..data`. Create a temporary relative link to the complete generation and rename it over `..data`.
Reconcile added and removed top-level links in upstream AtomicWriter order. A rename atomically switches generation for existing paths.
Independent opens across a rotation may observe different generations. Already-open descriptors and subPath mounts retain the old inode.
Skip identical payloads including metadata. Remove obsolete generations through pinned directories after commit.
On startup collect interrupted temporary generations after verifying which generation the live link references.

Request tokens through the Kubernetes TokenRequest subresource, binding Pod UID, service account, namespace and requested audience.
Schedule renewal using returned expiration and upstream refresh thresholds (80% of lifetime or 24 hours), with bounded retries before expiry.
Never extend expiry locally. Keep a still-valid generation on transient API errors and report a failed refresh.
Evict token caches, watches and timers when the Pod loses its final reference. Redact payloads from traces, errors and metrics.
Use zeroizing buffers where ownership permits. Kernel pages held by an open FD remain until the consumer releases them.

## Local NVMe driver

Expose real Identity, Controller and Node services over UDS under a unique CSI name. Use stock sidecars with a separate WFFC class.
Use node-specific topology and attachRequired=false. NodeGetInfo reports the same stable identity used for directory placement.
A leader-elected controller selects an accessible node and sends an authenticated allocation request to that node's Rust service.
Only that service touches its configured NVMe root. Verify the root's filesystem identity before any mutation, including after reboot.
Persist (CreateVolume name, selected node, requested parameters, handle) under a unique name reservation before contacting the node.
Retry allocation by reservation ID after disconnect. Return ALREADY_EXISTS on incompatible replay and report the actual accessible topology.
Reserve capacity against concurrent creates. Use project quotas on supported filesystems for enforced size and release reservations after durable deletion.
Use opaque IDs and dirfd-relative directories. Publish by bind mount with requested readonly attributes. Application I/O goes directly to the host filesystem.
For Delete reclaim, verify handle ownership, wait for outstanding publications, then tombstone and remove idempotently on the owning node.
Retain leaves data for the administrator. An offline or replaced NVMe must never acknowledge deletion on the strength of a missing directory alone.
Initially advertise filesystem single-node access only and omit snapshot, clone, expansion and raw-block capabilities until implemented and tested.
Local PVs stay pinned on node loss. SeaweedFS continues through its own CSI driver and retains its own availability semantics.

## Crates, budgets and acceptance

- `storage-api` shares typed watch keys, binding rules and feature-gated API conversions with scheduler and controllers.
- `csi-wire` owns prost/tonic bindings and tower UDS connectors. `node-volumes` owns Tokio actors, journals, projection and registration.
- `mount-linux` contains rustix syscall wrappers and narrowly audited unsafe fallbacks. `local-nvme-csi` depends on mount-linux and csi-wire.
- Storage operations cross a privileged boundary. Test kernel support, mount namespaces, SELinux and CRI propagation on the actual three hosts.
- Target zero userspace data copies and zero driver RPCs per steady-state application read/write. Control-plane and quota operations still cost CPU.
- Target local-driver fio throughput within 3% and p99 latency within 5% of a direct bind mount on the same NVMe filesystem.
- Target p95 warm no-op reconciliation under 2 ms for one changed key at 1,000 published targets. Idle volumes generate no per-volume polling RPCs except required stats or republish.
- Measure process CPU, RSS, RPC counts and SSD writes per create/delete cycle against the installed provisioner. Report cold and warm runs separately.
  These budgets are proposed acceptance thresholds. Expected savings come from avoiding helper Pods for NVMe allocation and limiting work to changed targets.
- Gate release on upstream storage e2e applicable to the declared Kubernetes minor, CSI sanity for the local driver and unmodified upstream sidecars.
- Exercise delayed binding under contention, driver replacement during publish, node loss during delete, busy unmount and restart after each intent boundary.
- Verify real SeaweedFS persistence across remount, projection rotation with concurrent readers, subPath inode stability and cleanup after token expiry.
- Record unsupported feature gates and driver capabilities explicitly. Differential tests compare API events, status, mounts and filesystem results with upstream.

Normative interfaces and behavior are defined by the [CSI specification](https://github.com/container-storage-interface/spec/blob/master/spec.md),
[Kubernetes volume semantics](https://kubernetes.io/docs/concepts/storage/volumes/) and [StorageClass binding rules](https://kubernetes.io/docs/concepts/storage/storage-classes/).
