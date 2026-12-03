# Track 09 — CSI, Volumes, Local-Path & Ephemeral/Projected Storage

- **Author:** Claude Fable 5.2 (architect 1 of 3)
- **Status:** Draft RFC
- **Scope:** kubelet volume manager, CSI node/controller plumbing, in-tree volume types (emptyDir, hostPath, local, secret, configMap, downwardAPI, projected, CSI inline, generic ephemeral), storage controllers (PV binding, attach/detach, expansion, protection, snapshots), and a built-in local-NVMe CSI driver.
- **Target baseline:** 3 mini-PCs, consumer NVMe, `local-path-provisioner` + SeaweedFS CSI today.

All latency and memory figures in this document are design targets or estimates. None are measured; §5 says how each will be measured.

---

## 1. Lessons from Rusternetes

Paths are relative to `rusternetes/crates/`.

### Worth keeping

| Pattern | Where | Why it is right |
|---|---|---|
| Stock registration protocol (`GetInfo` → `NodeGetInfo` → `NodeGetCapabilities` → `NotifyRegistrationStatus`) | `kubelet/src/csi/plugins.rs:177-285` | Unmodified `node-driver-registrar` sidecars work. |
| Intent written before the RPC (`vol_data.json` before `NodeStageVolume`) | `kubelet/src/csi/mod.rs:165-178` | A crash mid-publish still leaves enough for teardown without the pod spec. |
| Upstream on-disk layout, `plugins/kubernetes.io/csi/<driver>/<sha256(handle)>/globalmount` | `kubelet/src/csi/mod.rs:139` | Drivers and operators assume these paths. |
| Lazy tonic channel over a UDS connector that reconnects to the same path | `kubelet/src/csi/client.rs` | Survives driver pod restarts. |
| Socket identity tracked by inode, not just path | `kubelet/src/csi/plugins.rs:130-175` | Detects a recreated socket at the same path. |
| Teardown refuses to delete a directory that may hold a live mount; only `remove_dir` on empty dirs | `kubelet/src/csi/mod.rs:290-322` | Never `rm -rf` through a mount. |

### Must not be repeated

1. **Volume logic lives inside the runtime god-file.** `kubelet/src/runtime.rs` is 12,351 lines; volume setup is one `if volume.x.is_some()` chain (`runtime.rs:2278-3280`) that ends in a *fallback that silently creates an empty directory for unknown volume types* (`runtime.rs:3261`). A pod that asked for NFS gets an empty dir and starts. Unknown types must fail the pod.
2. **No state machine.** Mounting is imperative, called from the pod sync path, and repeated by reading the disk. Staging refcounts are derived by scanning every pod's directory on each unmount (`staging_in_use`, `csi/mod.rs:400`). Nothing serializes two operations on the same volume, and there is no "uncertain" state after an RPC timeout.
3. **Pod volume dirs are keyed by pod *name*** (`format!("{}/{}/{}", volumes_base_path, pod_name, volume.name)`, `runtime.rs:1876`), so two namespaces with the same pod name share a directory, and a recreated pod inherits its predecessor's files. Upstream keys by pod UID.
4. **subPath is checked as a string and then resolved by the kernel later.** `expand_subpath_expr` rejects `..` and absolute paths (`runtime.rs:2181-2225`), then `format!("{}/{}", host_path, sub)` + `std::fs::metadata` + `create_dir_all` (`runtime.rs:4243-4256`) follow symlinks. A container that plants `ln -s / vol/x` and restarts with `subPath: x` gets the host root. This is the CVE-2017-1002101 class.
5. **Projected/secret/configMap files are written in place** with `std::fs::write` then `set_permissions` (`runtime.rs:2971-2990`) and re-synced by read-compare-overwrite (`runtime.rs:1856-1900`). Readers can see a truncated file, a mixed old/new key set, and a brief window with default permissions. `..data` appears only as a name to skip (`runtime.rs:7555`).
6. **fsGroup shells out to `chown -R`** (`runtime.rs:1805`): follows no policy (`fsGroupChangePolicy`, `CSIDriver.spec.fsGroupPolicy`), runs every start, and races with symlinks in the volume.
7. **hostPath does env-var expansion on the path and handles only `DirectoryOrCreate`** (`runtime.rs:2294-2305`). The other `type` values are not checked.
8. **Memory emptyDir is a per-container tmpfs** that is destroyed on container restart and bypassed when a subPath is set (`runtime.rs:4278-4297`); the code comments acknowledge it. emptyDir must be pod-scoped.
9. **Plugin discovery polls every 2 s** (`kubelet.rs:135`, `plugins.rs:113-126`); registry locks use `.unwrap()` (`plugins.rs:59-76`); unmount hard-fails when the driver is not registered (`csi/mod.rs:243`) with no retry scheduling.
10. **Controllers are 5-second list-everything loops** (`pv_binder.rs:45,137,173`; same shape in `dynamic_provisioner.rs`, `volume_expansion.rs`, `volume_snapshot.rs`). Binding writes the PV, then the PVC, as two independent updates (`pv_binder.rs:228-251`), so a crash between them strands a PV. There is no `WaitForFirstConsumer` handling anywhere in controller-manager or scheduler.
11. **Provisioning, expansion and snapshots are stubs with hardcoded driver names** (`dynamic_provisioner.rs:232-236` → hostPath under `/tmp/rusternetes/dynamic-pvs`, keyed by namespace+name rather than PV UID; `volume_expansion.rs:295-354`; `volume_snapshot.rs:263-268`). No controller-side CSI call exists and no attach/detach controller: the kubelet only reads a `VolumeAttachment` if one happens to exist (`runtime.rs:3486`).

The one-line summary: Rusternetes gets the *wire protocol* right and the *state and filesystem safety* wrong. Track 09 keeps the former and rebuilds the latter.

---

## 2. First-Principles Architecture

### 2.1 Shape

```
            Pod informer (Track 07)        Secret/ConfigMap/PV/PVC/VA watches
                     │                                   │
              ┌──────▼───────────────────────────────────▼──────┐
              │ DesiredStateOfWorld  (pure function of API state)│
              └──────┬───────────────────────────────────────────┘
                     │ diff events (per volume key)
              ┌──────▼──────┐   one actor per UniqueVolumeName
              │ VolumeCell  │── owns ASW slice, serializes all ops, backoff
              └──┬───┬───┬──┘
        VolumePlugin trait (emptyDir│hostPath│local│projected│csi)
                 │        │
        rk-mount (fd-only syscalls)   rk-csi (tonic UDS  |  in-process driver)
```

### 2.2 Volume manager: DSW, ASW, and per-volume cells

Upstream runs a global reconciler every 100 ms plus a `nestedpendingoperations` map to stop concurrent operations per volume. We keep the DSW/ASW *model* (it is what makes the kubelet crash-safe) and replace the poll loop and the lock map with ownership.

- **DSW** is rebuilt incrementally from informers: `(pod UID, volume name) → VolumeSpec`, resolved through PVC → PV, with `fsGroup`, SELinux label, access mode and read-only folded in. It has no side effects and is unit-testable as a pure function.
- **ASW** is the set of `VolumeCell` states. Each cell is one tokio task that owns its volume's state exclusively. "One operation at a time per volume" is then a property of the design, not a lock discipline.
- **Cell state** is two levels, mirroring CSI:

```rust
enum DeviceState { Detached, AwaitingAttach, Attached,
                   StageUncertain, Staged { path: MountFd } }
enum PodMount    { PublishUncertain, Published { target: MountFd, gen: u64 },
                   UnpublishPending }
struct VolumeCell { device: DeviceState, pods: HashMap<PodUid, PodMount>, backoff: Backoff }
```

- **Uncertain states are first-class.** A CSI RPC that times out or returns a non-final gRPC code (`DeadlineExceeded`, `Unavailable`, `Aborted`, `Cancelled`) may still be executing in the driver. The cell moves to `*Uncertain` and may only retry the same idempotent call or issue its inverse; it never assumes "failed = not mounted". Final codes (`InvalidArgument`, `NotFound`, `FailedPrecondition`, …) return to the previous certain state.
- **Ordering rules enforced in the cell:** unstage only when `pods` is empty; unpublish only after Track 07 confirms every container using the volume has exited; no new publish for a pod with a deletion timestamp; RWO/RWOP checked before publish; publish waits for `VolumeAttachment.status.attached` when `CSIDriver.spec.attachRequired`.
- **Journal.** Before any side effect the cell writes its intent (`vol_data.json`, upstream-compatible fields plus a private `rustkube` extension) with `O_TMPFILE` + `linkat` + `fsync` of the directory. One fsync per mount, none on the steady-state path.
- **Reconstruction.** On start, ASW is rebuilt from `pods/*/volumes/*/*/vol_data.json` joined with one parse of `/proc/self/mountinfo`. Entries with a journal but no mount become `*Uncertain`; mounts with no DSW entry are torn down once the pod informer has synced. The kubelet never reports `volumesInUse` as empty before reconstruction finishes.
- **Backoff** is per cell, exponential 500 ms → ~2 min, matching upstream's observable retry cadence so events and e2e timeouts behave the same.
- **Node status.** Cells publish `Node.status.volumesInUse` (set before mount, cleared after unmount) so the attach/detach controller can never detach under a mounted filesystem.

### 2.3 CSI plugin manager

- **Registration.** `inotify` on `<root>/plugins_registry` (`IN_CREATE | IN_DELETE | IN_MOVED_TO`) plus one initial scan; a 60 s rescan is a safety net only. Sockets are identified by `(dev, ino)`. The `pluginregistration.v1` handshake is as upstream; on success the kubelet patches `CSINode` (node ID, topology keys, `allocatable.count`), labels the Node with the driver's topology segments, and sets the `csi.volume.kubernetes.io/nodeid` annotation. Deregistration removes the `CSINode` entry but leaves cells intact: unmount for a missing driver parks in backoff and resumes on re-registration.
- **Clients.** `tonic` 0.x channels over UDS, one per driver, created lazily, HTTP/2 keepalive off (local socket). Each call carries a 2-minute deadline (upstream default). Secrets passed to `NodeStage/Publish` are fetched per call and held in `zeroize`-on-drop buffers; they are never logged and never stored in the journal.
- **Driver abstraction.**

```rust
#[async_trait] trait CsiNode: Send + Sync {
    async fn stage(&self, r: NodeStageVolumeRequest) -> Result<(), Status>;
    async fn publish(&self, r: NodePublishVolumeRequest) -> Result<(), Status>;
    /* unpublish, unstage, expand, get_volume_stats, get_capabilities */ }
```
  Two implementations: `GrpcNode` (any external driver) and `InProcNode` (the built-in driver, §2.7). The same prost message types are used for both, so the in-process path is a function call with no serialization.
- **Capabilities honoured:** `STAGE_UNSTAGE_VOLUME`, `EXPAND_VOLUME`, `GET_VOLUME_STATS`, `VOLUME_CONDITION`, `SINGLE_NODE_MULTI_WRITER`, `VOLUME_MOUNT_GROUP`. `CSIDriver` fields honoured: `attachRequired`, `podInfoOnMount`, `volumeLifecycleModes`, `fsGroupPolicy`, `requiresRepublish`, `tokenRequests`, `seLinuxMount`, `storageCapacity`.
- **FUSE-backed drivers (SeaweedFS).** When the driver pod restarts, its FUSE mounts die and return `ENOTCONN`. The cell detects this from `NodeGetVolumeStats`/`statx` failures, marks the mount corrupted, and treats unmount of a corrupted mount as lazy-unmount + republish instead of looping on `stat` errors.

### 2.4 `rk-mount`: file-descriptor-only filesystem access

Rule: **no kubelet code path passes a string path into a syscall for anything under a directory a container can write to.** Every volume root is held as an `OwnedFd` opened once (`O_PATH | O_DIRECTORY`), and everything below it is reached with `openat2`.

| Operation | Mechanism |
|---|---|
| Resolve user `subPath` | `openat2(root, sub, O_PATH, RESOLVE_BENEATH \| RESOLVE_NO_MAGICLINKS)`. An escape or absolute symlink returns `EXDEV` and the container fails to start, matching upstream's "subPath outside the volume" failure. |
| Kubelet-internal walks (payload writes, fsGroup, cleanup, reconstruction) | `openat2(root, p, …, RESOLVE_IN_ROOT \| RESOLVE_NO_MAGICLINKS)`. Hostile symlinks are clamped to the volume root rather than followed to the host. |
| Create missing subPath dirs | Component-wise `mkdirat` + `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)`; never `create_dir_all`. |
| Bind the resolved target | `open_tree(fd, "", OPEN_TREE_CLONE \| AT_EMPTY_PATH \| AT_RECURSIVE)` → `mount_setattr` (ro, nosuid, nodev, propagation) → `move_mount` onto `pods/<uid>/volume-subpaths/<vol>/<container>/<idx>`. The mount pins the inode that was verified; a later symlink swap in the volume changes nothing. |
| tmpfs / filesystem mounts | `fsopen` → `fsconfig` (`size=`, `mode=`, `context=`) → `fsmount` → `move_mount`. No `/bin/mount` exec, no option-string injection. |
| Unmount | `umount2(target, UMOUNT_NOFOLLOW)`; `MNT_DETACH` only for corrupted mounts. Directory removal is `unlinkat(AT_REMOVEDIR)` on a known-empty dir and refuses to cross a device boundary (`statx` `stx_mnt_id` compare). |

`RESOLVE_BENEATH` vs `RESOLVE_IN_ROOT` is a deliberate split: user-supplied subPaths must *fail* on escape (compatibility), internal walks must *not be steerable* (safety). Kernel floor is 5.12 (`mount_setattr`); a fallback for 5.6–5.11 uses upstream's method of bind-mounting `/proc/self/fd/N`. Kernels without `openat2` are unsupported.

**fsGroup.** Applied by an fd-based walker (`openat2` + `fchownat(AT_EMPTY_PATH)` + `fchmodat`), never following symlinks, parallelised across directories with a bounded pool. It runs only when policy says so: `CSIDriver.spec.fsGroupPolicy` (`None` / `File` / `ReadWriteOnceWithFSType`), `fsGroupChangePolicy: OnRootMismatch` (skip when root gid and setgid bit already match), and it is delegated to the driver entirely when the driver advertises `VOLUME_MOUNT_GROUP`.

**SELinux.** When the driver sets `seLinuxMount: true` and the access mode permits, the label is passed as a `context=` mount option (constant time). Otherwise relabel is requested from the CRI per mount. On non-SELinux hosts (the target cluster) both are no-ops.

**Mount propagation.** The kubelet root is made `rshared` at start. `mountPropagation` maps to CRI as `None→private`, `HostToContainer→rslave`, `Bidirectional→rshared` (privileged containers only, enforced here as well as in admission).

### 2.5 Ephemeral volumes

- **emptyDir** is pod-scoped at `pods/<uid>/volumes/kubernetes.io~empty-dir/<name>`, mode `0777`, created before the first container and removed only after the last exits. `medium: Memory` is one tmpfs per volume mounted by the kubelet (charged to the pod memory cgroup), with `size=` from `sizeLimit` or pod memory limit. Disk-backed emptyDirs get an XFS/ext4 **project quota** ID when the backing filesystem supports it, so `sizeLimit` accounting is a `quotactl` call instead of a periodic `du`; without quota support the kubelet falls back to a rate-limited fd-based walk. Enforcement remains eviction, as upstream.
- **hostPath** validates `type` (`Directory`, `File`, `Socket`, `CharDevice`, `BlockDevice`, `*OrCreate`) with `statx` on an fd, creates with `0755`/`0644` owned by the kubelet, performs no env expansion and never applies fsGroup.
- **local** PVs are mounted like hostPath plus a node-affinity check, with optional format/mount when the path is a block device.
- **Generic ephemeral volumes** are a controller concern (PVC owned by the pod, named `<pod>-<volume>`); the kubelet verifies the PVC's owner reference before mounting.
- **CSI inline** volumes use handle `csi-<sha256(podUID + volumeName)>`, skip staging, and require `Ephemeral` in `volumeLifecycleModes`.

### 2.6 Projected, Secret, ConfigMap, DownwardAPI: atomic payloads

All four render to one type, `Payload = BTreeMap<RelPath, (Bytes, mode, Option<gid>)>`, and are written by one `AtomicWriter`, bit-compatible with upstream's layout:

```
<vol>/..2026_12_03_10_15_04.1234567/{token,ca.crt,namespace}   real files
<vol>/..data  -> ..2026_12_03_10_15_04.1234567                 swapped atomically
<vol>/token   -> ..data/token                                  stable user-visible links
```

Update sequence, all relative to the volume dirfd:

1. Hash the new payload (content + modes); if equal to the last applied hash, stop. No syscalls on the no-change path.
2. `mkdirat` a new timestamped dir; write each file with `openat(O_CREAT|O_EXCL|O_NOFOLLOW)` at its final mode and owner. Files are never visible with wrong permissions.
3. `symlinkat(newdir, "..data_tmp")`, then `renameat("..data_tmp", "..data")`. This rename is the single commit point: readers see all-old or all-new.
4. Add user-visible symlinks for new keys, remove them for deleted keys, then remove the old timestamped dir.
5. On start and before every update, sweep any `..*` dir that `..data` does not point to. A crash at any step leaves either the old or new generation live and at most one orphan, which the sweep removes.

Storage: secret, projected and downwardAPI volumes live on a per-volume tmpfs (never touch NVMe); configMap volumes are disk-backed as upstream. Existing subPath mounts into these volumes keep the old inode and do not see updates — this is upstream behaviour and is preserved.

**Change detection is push, not poll.** The kubelet holds watches scoped to the Secrets/ConfigMaps referenced by pods on this node (reference-counted; dropped when the last pod goes). An update triggers a re-render of exactly the affected volumes. DownwardAPI fields re-render on pod metadata change.

**Bound ServiceAccount tokens.** A `TokenManager` caches by `(namespace, serviceAccount, audience, expirationSeconds, pod UID)` and requests via `TokenRequest` with the pod as bound object. A hierarchical timer refreshes each token at 80% of its lifetime or 24 h, whichever is sooner, with jitter; on apiserver failure the old token stays in place until expiry while retrying with backoff. Entries are removed when the pod is removed, token buffers are zeroized, and the swap goes through the same `AtomicWriter`, so a reader never sees a half-written JWT. The same manager serves `CSIDriver.spec.tokenRequests` and `requiresRepublish` (periodic `NodePublishVolume`).

### 2.7 Built-in driver: `local.csi.rustkube.io`

A real CSI driver (Identity + Controller + Node, generated tonic server traits) linked into the kubelet and invoked through `InProcNode`. It can also be served on a socket for conformance testing with `csi-sanity`.

- **Node-deployed provisioning.** The controller service runs per node, the same model as external-provisioner's `--node-deployment`: each kubelet watches PVCs whose `volume.kubernetes.io/selected-node` is itself and whose StorageClass names this provisioner. `CreateVolume` is a `mkdirat` plus quota assignment — no helper pod, no image pull, no scheduling round trip (which is what makes `local-path-provisioner` take seconds per PVC).
- **Volume = directory + project quota** on an XFS (preferred) or ext4 pool per NVMe device. Capacity is enforced by the kernel (`EDQUOT`), unlike `local-path-provisioner` where requested size is advisory. `NodePublish` is one `open_tree`/`move_mount` bind; there is no staging step and no block layer or device-mapper in the I/O path — containers hit the filesystem directly, which is the "zero overhead" claim.
- **Topology & capacity.** Topology key `topology.local.csi.rustkube.io/node`; PVs carry matching `nodeAffinity`. `GetCapacity` feeds `CSIStorageCapacity` objects so the scheduler rejects nodes without room before binding.
- **Expansion** is online: raise the quota (`ControllerExpandVolume` only; no node expansion needed).
- **Snapshots/clones** use reflink (`FICLONE`) trees on XFS/btrfs: O(metadata) and space-shared. On ext4 the capability is not advertised.
- **Raw block** mode (`volumeMode: Block`) is offered only for whole devices or partitions listed in config; no LVM dependency.
- **Deletion** renames into a `.trash` dir (instant, atomic), then removes asynchronously with an fd-based walker; `Retain` volumes are left untouched.
- **Migration from `local-path-provisioner`.** Existing PVs are plain `hostPath`/`local` PVs with node affinity and keep working through §2.5 with no change. An opt-in flag lets the built-in driver also answer for provisioner name `rancher.io/local-path` and emit the same PV shape, so existing StorageClasses keep provisioning after the upstream Deployment is removed.

### 2.8 Control-plane controllers (in `controller-manager`)

All are informer-driven work-queue controllers; none list on a timer.

- **PV binder.** Two-phase bind with upstream's recovery semantics: write `PV.spec.claimRef` (with UID) and the `pv.kubernetes.io/bound-by-controller` annotation first, then `PVC.spec.volumeName`; every write is conditional on `resourceVersion`, and a half-bound pair is completed, not duplicated, on the next sync. Matching honours class, selector, access modes, volume mode, smallest-fit capacity and node affinity.
- **WaitForFirstConsumer.** Unbound WFFC claims are left alone until the scheduler's VolumeBinding plugin (Track 05) picks a node and sets `volume.kubernetes.io/selected-node`. The binder then sets `volume.kubernetes.io/storage-provisioner` and waits for the provisioner; on provisioning failure the annotation is cleared so the pod reschedules. Track 05 owns PreFilter/Filter/Reserve/PreBind; Track 09 owns the shared `volume-binding` library both link.
- **Attach/detach.** Creates `VolumeAttachment` named `csi-<sha256(handle+driver+node)>` for `attachRequired` drivers, publishes `Node.status.volumesAttached`, and detaches only when the volume is absent from `volumesInUse` (or after the 6-minute force-detach timeout on an unhealthy node).
- **Protection & lifecycle.** `kubernetes.io/pvc-protection` and `pv-protection` finalizers, reclaim policy (`Delete`/`Retain`), generic-ephemeral PVC creation, and expansion (`ControllerExpandVolume` → `NodeExpandVolume` with `FileSystemResizePending`, plus `allocatedResources` recovery on failure).
- **External sidecars stay external.** For third-party drivers we do not reimplement `external-provisioner`/`attacher`/`resizer`/`snapshotter`; they run unmodified against our API. `VolumeSnapshot*` remain CRDs handled by the upstream snapshot-controller, with an optional embedded equivalent in controller-manager for single-binary installs.

---

## 3. Kubernetes Compatibility Invariants

Each is a test gate, not an aspiration.

1. **CSI spec v1.x:** every call idempotent on retry; `volume_capability`, `publish_context`, `volume_context` and secrets passed exactly as upstream constructs them, including `csi.storage.k8s.io/pod.*`, `serviceAccount.name`, `ephemeral`, and `serviceAccount.tokens`.
2. **Paths:** `plugins_registry/`, `plugins/kubernetes.io/csi/<driver>/<sha256>/globalmount`, `pods/<uid>/volumes/kubernetes.io~<plugin>/<name>`, `volume-subpaths/`, `volumeDevices/`, and `vol_data.json` are byte-compatible, so a node can be switched between upstream kubelet and RustKube without draining.
3. **Staging is per volume per node; publish is per pod.** `NodeUnstageVolume` is never sent while any pod publish exists or is uncertain.
4. **No detach under mount:** `volumesInUse` is set before `NodeStage` and cleared only after `NodeUnstage` succeeds.
5. **Unmount follows container death; pod directory removal follows unmount.** A pod is not reported fully terminated until its volumes are gone.
6. **Projected/secret/configMap/downwardAPI volumes** use the `..data` layout; updates are atomic across all keys; `defaultMode`, per-item `mode`, `optional`, and `items` path mapping match upstream; item paths containing `..` or absolute paths are rejected.
7. **subPath** never resolves outside its volume under any symlink race; escapes fail container creation; `subPathExpr` expands only declared env vars; subPath mounts do not receive atomic updates.
8. **emptyDir** survives container restarts and is deleted with the pod; `Memory` medium is tmpfs and counts against pod memory.
9. **WFFC:** no PV is bound or provisioned before a node is selected; provisioned PVs carry node affinity consistent with `allowedTopologies`.
10. **fsGroup / SELinux / propagation** semantics as §2.4, including `fsGroupChangePolicy` and `fsGroupPolicy`.
11. **Access modes:** `ReadWriteOncePod` is enforced at the kubelet as well as the scheduler; multi-attach of RWO across nodes surfaces the upstream `Multi-Attach error` event.
12. **API objects:** `CSINode`, `CSIDriver`, `CSIStorageCapacity`, `VolumeAttachment`, `StorageClass`, `VolumeAttributesClass` and all finalizer/annotation names are upstream's.

Gates: `csi-sanity` against the built-in driver; sig-storage e2e (`[Conformance]` plus `subPath`, `projected`, `CSI mock volume`, `EmptyDir`, `HostPath`) with `csi-driver-host-path`; unmodified SeaweedFS CSI and `local-path-provisioner` on the target cluster; a symlink-race fuzzer (container thread swapping symlinks at ≥100 kHz against subPath setup and payload writes) that must never obtain a host path.

---

## 4. Performance Budget & Expected Gains

Targets on the baseline hardware; "upstream" figures are approximate expectations to be confirmed by the same benchmark, not citations.

| Path | Upstream behaviour | RustKube target | Source of gain |
|---|---|---|---|
| Idle volume manager CPU, 100 pods | 100 ms reconcile loop + periodic desired-state populator | ~0 (no wakeups without events) | Event-driven cells |
| Pod-ready latency added by volumes (SA token + 1 configMap + emptyDir) | tens of ms, bounded below by loop ticks | < 5 ms p99 | No tick quantisation; token cache; in-process syscalls |
| Secret/ConfigMap update → file visible | up to sync period + cache TTL (commonly ~60–90 s) | < 1 s p99 | Per-object watches push into `AtomicWriter` |
| Projected no-change resync | read + compare each file | 0 syscalls | Payload hash |
| Local PVC provision (create → Bound) | seconds with `local-path-provisioner` helper pods | < 50 ms p99 excluding scheduling | In-kubelet node-deployed provisioner |
| Built-in driver `NodePublish` | gRPC + `mount(8)` exec | < 200 µs | Function call + `open_tree`/`move_mount` |
| fsGroup on 1M-file volume, already correct | skipped only with `OnRootMismatch` | same skip; cold walk ≥ 3× faster | fd-based parallel walker, no `Lstat`+`Chown` path re-resolution |
| emptyDir usage accounting | periodic `du` unless quota feature on | O(1) `quotactl` | Project quotas by default where supported |
| Memory, storage subsystem per node | several sidecar containers per driver (registrar, provisioner, liveness) | 0 extra processes for local storage; < 4 MiB heap for 500 cells | Built-in driver; compact cell state |
| NVMe write amplification from kubelet | journal + checkpoint rewrites | 1 small fsync per mount/unmount; 0 steady state | tmpfs payloads; no periodic state rewrite |

Measurement: a `storage-bench` harness (Track 10) drives pod churn with volume mixes and records per-phase histograms exported by each cell (`attach_wait`, `stage`, `publish`, `fsgroup`, `payload_write`), plus `perf stat` for idle wakeups.

---

## 5. Crate Boundaries, Dependencies, Risks

### Crates

| Crate | Responsibility | May depend on |
|---|---|---|
| `rk-mount` | fd-only FS and mount syscalls, mountinfo parser, quota, safe walker. Linux-only, no Kubernetes types, `unsafe` confined here. | `rustix`, `libc` |
| `rk-atomic-writer` | `Payload` + `..data` writer and sweeper. | `rk-mount` |
| `rk-csi-proto` | prost/tonic codegen for `csi.v1` and `pluginregistration.v1` (vendored protos, pinned spec version). | `tonic`, `prost` |
| `rk-csi` | Registration watcher, driver registry, `CsiNode`/`CsiController` traits, gRPC and in-process impls, error-code classification. | `rk-csi-proto`, `inotify` |
| `rk-volume` | DSW, cells, reconstruction, `VolumePlugin` impls, token manager, object watch manager. Exposes `VolumeManager::{wait_for_mounts, mounts_for_container, wait_for_unmount}` to Track 07. | all above, API client |
| `rk-localpv` | Built-in CSI driver (also buildable as a standalone binary). | `rk-csi-proto`, `rk-mount` |
| `rk-volume-binding` | Pure PV/PVC matching + topology logic shared by scheduler plugin and binder. | API types only |
| `rk-storage-controllers` | Binder, attach/detach, expand, protection, ephemeral, optional snapshot controller. | `rk-volume-binding`, controller runtime (Track 06) |

Rules: Track 07's runtime code receives *resolved host paths and mount options* only and contains no volume-type branches. No crate outside `rk-mount` calls `std::fs` on a path beneath a volume root (enforced by a clippy `disallowed-methods` config). No `std::process::Command` anywhere in this track except formatting block devices (`mkfs.*`, `fsck`), isolated in `rk-mount::mkfs`.

### Key dependencies

`tonic`/`prost` (CSI wire), `rustix` (typed `openat2`, `open_tree`, `move_mount`, `mount_setattr`, `fsopen`; raw `libc::syscall` where bindings lag), `inotify`, `tokio`, `zeroize`, `sha2`, `bytes`. No `nix::mount` string-option API, no `notify` (cross-platform abstraction we do not need), no shell.

### Risks and trade-offs

| Risk | Impact | Mitigation |
|---|---|---|
| Kernel floor 5.12 for the new mount API | Excludes old LTS distros | Documented floor; `/proc/self/fd` bind fallback to 5.6; startup self-test fails loudly rather than degrading silently. |
| `RESOLVE_BENEATH` is stricter than upstream in corner cases (e.g. a subPath crossing an absolute symlink that happens to point back inside the volume) | A pod that works upstream could fail here | Upstream also rejects host-absolute links that leave the volume; the residual difference is logged with a specific event reason and covered by an e2e comparison test. Revisit if a real workload hits it. |
| Actor-per-volume model diverges structurally from upstream's reconciler | Subtle ordering differences in multi-pod/shared-volume cases | DSW/ASW vocabulary and externally visible sequencing kept identical; model-checked cell state machine (`loom`/`stateright`) with injected RPC timeouts and crashes at each journal point. |
| Built-in driver inside the kubelet | A driver bug can take down the kubelet; larger TCB | Driver holds no long-lived state beyond the filesystem; same code can be run out-of-process over UDS by config; `csi-sanity` gates it. |
| Project quotas need XFS (`prjquota`) or ext4 with the `project` feature | Capacity enforcement unavailable on some pools | Detected at pool init; driver then stops advertising enforced capacity and falls back to advisory sizing with a Node condition. btrfs pools use qgroups (slower; flagged experimental). |
| Claiming `rancher.io/local-path` | Two provisioners racing if the upstream Deployment still runs | Off by default; startup check refuses to enable while a `local-path-provisioner` Deployment exists. |
| Consumer NVMe without power-loss protection | Journal fsync may be lost on power cut despite success | Reconstruction treats mountinfo as truth and the journal as a hint; every recovery path tolerates a missing or stale journal. |
| Watch-per-object for secrets/configMaps at high pod density | Many watches on the apiserver | Reference-counted and shared across pods; Track 02's watch cache makes these cheap; fallback to a single namespace-scoped watch above a threshold. |
| FUSE drivers (SeaweedFS) lose mounts on driver restart | Pods see `ENOTCONN` | Corrupted-mount detection and republish (§2.3); recommend running the SeaweedFS mount service with a restart-surviving mount daemon where available. |
| Scope: snapshots, `VolumeAttributesClass`, SELinux mount | Schedule risk | Phased: P0 ephemeral + projected + hostPath/local + CSI node path; P1 binder/WFFC/attach + built-in driver; P2 expansion, snapshots, SELinux mount, VAC. |
