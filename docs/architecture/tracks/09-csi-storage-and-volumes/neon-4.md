# Track 09 RFC: CSI, Volumes, Local-Path & Ephemeral/Projected Storage

**Author:** Architect (Gemini 4 Neon)  
**Target:** RustKube — 3-node mini-PC NVMe baseline (`local-path` + SeaweedFS + stock CSI ecosystem)  
**Status:** Architecture RFC

---

## 1. Lessons from Rusternetes

Inspecting `rusternetes (https://github.com/calfonso/rusternetes)` reveals a working CSI node prototype alongside several structural shortcuts that break Kubernetes conformance, leak mounts, or expose host-escape vulnerabilities under concurrency:

| Area | Rusternetes Reference | Structural Defect |
|---|---|---|
| **Volume lifecycle & races** | `crates/kubelet/src/runtime.rs:1779, 5391`; `crates/kubelet/src/csi/mod.rs:239-297, 400` | Imperative `create_pod_volumes`/`cleanup_pod_volumes` keyed by `pod.metadata.name` (not `uid`), no DSW/ASW reconciler, no `/proc/self/mountinfo` reconstruction. `staging_in_use()` scans every pod's `vol_data.json` unlocked—racing concurrent mounts on shared RWX/ROX volumes (e.g., SeaweedFS) and unstaging live `globalmount`s. |
| **Attach/Detach & Node status** | `crates/kubelet/src/kubelet.rs:458-459`; `crates/kubelet/src/runtime.rs:3483-3510` | `Node.status.volumesInUse` and `volumesAttached` are hardcoded `None`; no Attach/Detach controller exists, and `csi_publish_context` linearly lists all `VolumeAttachment`s per mount. |
| **Plugin registration & CSI caps** | `crates/kubelet/src/csi/plugins.rs:113-127, 250-275`; `csi/mod.rs:349` | `PluginWatcher::run` polls `plugins_registry` every 2s instead of `inotify`; only checks `STAGE_UNSTAGE_VOLUME` (ignoring `EXPAND_VOLUME`, `GET_VOLUME_STATS`, `VOLUME_MOUNT_GROUP`, `SINGLE_NODE_MULTI_WRITER`); `volume_mount_group` is hardcoded `""`; `CSIDriver` only reads `podInfoOnMount` (`runtime.rs:3419`). |
| **`subPath` TOCTOU** | `crates/kubelet/src/runtime.rs:4209-4260` | Pure lexical `".."` check followed by `fs::metadata` + `create_dir_all` + string bind-mount—vulnerable to symlink-swap host escapes (CVE-2017-1002101 / CVE-2021-25741). |
| **Projected / Secret updates** | `crates/kubelet/src/runtime.rs:1858-2177, 2948-3258, 7501-7635` | Overwrites files in-place on disk with `std::fs::write` (no atomic `..data` symlink swap → torn reads, NVMe write amplification, Secret plaintext on SSD). `resync_volumes` (`runtime.rs:2103`) never rotates expiring `serviceAccountToken` JWTs. |
| **`fsGroup`, `tmpfs`, propagation** | `crates/kubelet/src/runtime.rs:1795-1851, 4288-4297`; `backend/youki/spec.rs:194` | Forks `chown -R` per volume unconditionally (follows symlinks via `fs::metadata`, mutates `hostPath`/RO volumes, ignores `OnRootMismatch`). `emptyDir{medium: Memory}` uses per-container `tmpfs` (data lost on restart, `sizeLimit` ignored). `youki/spec.rs` hardcodes `["rbind", "rprivate"]`, breaking `Bidirectional` CSI DaemonSet pods and SELinux mount labels. |
| **Control-plane storage stubs** | `crates/controller-manager/src/controllers/{pv_binder,dynamic_provisioner,volume_expansion,volume_snapshot}.rs` | `pv_binder` ignores `WaitForFirstConsumer`, `nodeAffinity`, `volumeMode`, CAS, and fails cross-unit capacity checks (`1Gi` vs `500Mi` → `false`, `pv_binder.rs:320`). `dynamic_provisioner` only creates `/tmp` hostPaths; expansion/snapshots are simulated no-ops; generic ephemeral PVCs (`runtime.rs:2854-2904`) are created by kubelet with a `500ms` sleep and no Pod `OwnerReference`. |

---

## 2. First-Principles Architecture

RustKube splits storage into four cleanly isolated planes: **Control-Plane Storage Controllers + Scheduler Binding**, **Kubelet DSW/ASW Volume Manager**, **Kernel-Safe Mount & Atomic Projection Layer**, and a **Built-In Rust Local/NVMe CSI Driver (`rk-csi-local`)**.

```
                  API Server (PV/PVC/SC/VA/CSINode/CSIDriver/VolumeSnapshot*)
                   ▲              ▲                        ▲
         ┌─────────┴──┐    ┌──────┴─────────┐      ┌───────┴───────────────┐
         │ Scheduler  │    │ Control-Plane  │      │ Kubelet VolumeManager │
         │ VolumeBind │    │ • PVBinder     │      │  DSW ◄── Pod/ObjCache │
         │ (WFFC +    │    │ • AttachDetach │      │   │   (event-driven)  │
         │  Topology) │    │ • EphemeralPVC │      │  Reconciler + OpLock  │
         └────────────┘    │ • CSI Ctrl*    │      │   ▼                   │
                           └───────┬────────┘      │  ASW ◄── mountinfo    │
                                   │ gRPC (UDS)    └───┬───────────────┬───┘
                  ┌────────────────┴───────┐           │               │
                  │ Built-in rk-csi-local  │   ┌───────▼──────┐  ┌─────▼──────────┐
                  │ (NVMe + XFS/ext4/btrfs │   │ CSI Node Mgr │  │ Kernel Mounts  │
                  │  quotas & reflinks)    │   │ inotify+UDS  │  │ openat2/tmpfs/ │
                  │ + Stock External CSI   │   │ (SeaweedFS,  │  │ AtomicWriter   │
                  │   (SeaweedFS, etc.)    │   │  rk-csi-loc) │  │ (..data swap)  │
                  └────────────────────────┘   └──────────────┘  └────────────────┘
```

### 2.1 Kubelet Volume Manager: Race-Free DSW / ASW Reconciler

All pod volume state lives under `/var/lib/kubelet/pods/<pod-uid>/volumes/<plugin>/<vol-name>` (keyed strictly by `PodUID`, never `PodName`).

- **DesiredStateOfWorld (DSW):** Updated reactively from the kubelet Pod watch cache. Tracks required `(UniqueVolumeName, PodUID)` edges, read-only flags, `CSIDriver` metadata, and target `VolumeAttachment` names.
- **ActualStateOfWorld (ASW):** Bootstrapped on kubelet startup by parsing `/proc/self/mountinfo` cross-referenced with `<pod-uid>/volumes/.../vol_data.json` and `plugins/kubernetes.io/csi/<driver>/<sha256(handle)>/globalmount`. Never assumes on-disk JSON alone equals kernel mount state.
- **Per-Volume Serialized State Machine (`OperationExecutor`):** Uses `DashMap<UniqueVolumeName, Arc<tokio::sync::Mutex<VolumeState>>>` with bounded per-op exponential backoff. State transitions per `(UniqueVolumeName)`:
  1. `Detached` → wait for `VolumeAttachment.status.attached == true` (skipped if `CSIDriver.spec.attachRequired == Some(false)` or inline ephemeral).
  2. `Attached` → if driver advertises `STAGE_UNSTAGE_VOLUME` and refcount `0 → 1`: `NodeStageVolume` into `globalmount` (with `stage_secrets`, `publish_context`, and `volume_mount_group` if driver advertises `VOLUME_MOUNT_GROUP`).
  3. `Staged` → per-pod `NodePublishVolume` into `<pod-vol-dir>/mount` (or `/block` for `volumeMode: Block`). If PVC has condition `FileSystemResizePending` and driver advertises `EXPAND_VOLUME`, invoke `NodeExpandVolume` before container start.
  4. `Published` → publish volume into `Node.status.volumesInUse` (coalesced status patch); apply `fsGroup`/SELinux if not delegated to driver.
  5. **Teardown (strict reverse order):** Only after runtime confirms zero live containers for `PodUID`: unmount container subPath binds → `NodeUnpublishVolume` → remove `vol_data.json` → under the per-volume mutex, verify ASW pod refcount == 0 **and** `/proc/self/mountinfo` has zero child mounts under `globalmount` → `NodeUnstageVolume` → `rmdir` (never `remove_dir_all` on mount parents) → drop from `Node.status.volumesInUse`.

### 2.2 Event-Driven CSI Plugin Registration & `tonic` UDS Transport

- **Inotify Watcher (`rk-csi-registrar`):** Watches `/var/lib/kubelet/plugins_registry` via Linux `inotify` (`IN_CREATE | IN_MOVED_TO | IN_DELETE | IN_MOVED_FROM`) plus an initial directory scan on startup. Tracks `(path, inode)` so recreated sockets re-register cleanly without polling.
- **Registration Handshake:** Connects over `tonic` UDS (`tokio::net::UnixStream` wrapped via `hyper_util::rt::TokioIo`), calls `pluginregistration.Registration/GetInfo`, validates `type == "CSIPlugin"` and CSI `1.x`, dials the driver socket, probes `NodeGetInfo` + `NodeGetCapabilities` (caching `STAGE_UNSTAGE_VOLUME`, `GET_VOLUME_STATS`, `EXPAND_VOLUME`, `SINGLE_NODE_MULTI_WRITER`, `VOLUME_MOUNT_GROUP`), applies a server-side `PATCH` to `CSINode/<node>` (with `Node` `OwnerReference`) and merges `accessible_topology` labels onto `Node`, then sends `NotifyRegistrationStatus`.
- **Resilient gRPC Channel:** One shared multiplexed HTTP/2 `tonic::transport::Channel` per registered driver with lazy UDS reconnect, per-RPC deadlines (120s for mount/stage/expand, 15s for probe/stats), and `NodeGetVolumeStats` piped into kubelet metrics/ephemeral-storage eviction.

### 2.3 TOCTOU-Safe Syscalls: `subPath`, `emptyDir`, `hostPath`, `fsGroup` & SELinux

1. **Kernel-Confined `subPath` / `subPathExpr` (`openat2` + New Mount API):**
   - Lexical checks reject backticks, leading `/`, and `..` early (returning `CreateContainerConfigError`).
   - At container start, kubelet opens the mounted volume root with `O_PATH | O_DIRECTORY | O_CLOEXEC`, then resolves the relative subpath via Linux 5.6+ **`openat2(vol_fd, subpath, RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`**. Any symlink escape or concurrent swap fails atomically in-kernel with `EXDEV`/`ELOOP`.
   - For missing subpaths on writable volumes, create intermediate components step-by-step using `mkdirat` + `openat2(..., RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS)`.
   - Clone the validated fd into a detached mount with **`open_tree(target_fd, "", AT_EMPTY_PATH | OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC)`** and attach it via **`move_mount`** onto `/var/lib/kubelet/pods/<uid>/volume-subpaths/<vol>/<container>/<idx>`. Pass only this kubelet-owned path to the OCI runtime, and `umount2(MNT_DETACH)` on container exit.
2. **Pod-Scoped `emptyDir` (`tmpfs` & NVMe):**
   - `medium: Memory` mounts a single `tmpfs` at `<pod-uid>/volumes/kubernetes.io~empty-dir/<vol>` (`nosuid,nodev,mode=0777,size=<effectiveLimit>`), bind-mounted into every container referencing it—preserving contents across container restarts within the pod and enforcing `sizeLimit` in-kernel.
   - Disk `emptyDir` binds a directory under `<kubelet-root>/pods/<uid>/...` on NVMe, tracked by kubelet's async directory-usage scanner (and optional XFS/ext4 project quota when enabled) for `ephemeral-storage` eviction.
3. **Safe `fsGroup`, SELinux & Mount Propagation:**
   - Pure-Rust recursive walker using `openat` + `fstatat`/`fchownat(AT_SYMLINK_NOFOLLOW)` + `fchmodat` (zero `chown` subprocess forks; never follows symlinks). Skips `hostPath`, read-only mounts, and drivers with `CSIDriver.fsGroupPolicy == None`.
   - Respects `fsGroupChangePolicy: OnRootMismatch` (O(1) `fstat` on volume root GID + setgid/group bits; skips walk if already matching—critical for multi-million-file SeaweedFS/DB volumes) and delegates to CSI `volume_mount_group` when `File` policy + `VOLUME_MOUNT_GROUP` capability are present.
   - SELinux: passes `-o context="<label>"` via `NodeStageVolume`/`NodePublishVolume` mount flags when `CSIDriver.seLinuxMount == true` and `Pod.securityContext.seLinuxOptions` is set; falls back to `lsetxattr("security.selinux")` only if unsupported.
   - Mount Propagation & `recursiveReadOnly`: maps `None` → `rprivate`, `HostToContainer` → `rslave`, `Bidirectional` → `rshared` (validating that the host mountpoint is already shared, required by SeaweedFS/CSI node DaemonSets). Applies `recursiveReadOnly: Enabled` via `mount_setattr(AT_RECURSIVE | MOUNT_ATTR_RDONLY)` on Linux 5.12+.

### 2.4 Atomic Projected / Secret / ConfigMap / Bound-Token Hot-Reload

A single `AtomicWriter` engine (`rk-vol-projected`) handles `ConfigMap`, `Secret`, `DownwardAPI`, `ServiceAccountToken`, `ClusterTrustBundle`, and `Projected` volumes:

- **Memory-Backed Secrets & Tokens:** Volumes containing `Secret` or `ServiceAccountToken` sources are mounted on a per-volume `tmpfs` (`size=64m` capped by node policy, `mode=0755`)—preventing secret plaintext from ever landing on NVMe SSDs and eliminating SSD wear from periodic token rotations.
- **Exact `..data` Atomic Swap Protocol:**
  1. Compute deterministic payload map + SHA-256 digest of `(path, content, mode)`; short-circuit if unchanged (zero syscalls/writes).
  2. Create `..YYYY_MM_DD_HH_MM_SS.<nanos>` directory; write all files using `openat(..., O_CREAT | O_EXCL | O_NOFOLLOW)` with exact `mode` (`item.mode` else `defaultMode` else `0644`) and `fsGroup` ownership.
  3. Create new top-level symlinks `<key> -> ..data/<key>` (for any new keys).
  4. `symlink("..YYYY_...", "..data_tmp")` → **`rename("..data_tmp", "..data")`** (single atomic VFS switch visible to all containers simultaneously).
  5. Prune removed top-level symlinks and delete the previous timestamped directory.
- **Watch-Driven Cache & Bound Token Rotation:** Kubelet maintains a single refcounted informer cache per `(ConfigMap, Secret)` referenced by local pods—zero per-pod polling. A `TokenManager` calls the API server `TokenRequest` subresource (`BoundObjectReference` = Pod) and schedules background refresh with jitter at `min(80% * expirationSeconds, 24h)`, pushing updates directly into `AtomicWriter`. On pod deletion, kubelet cancels cache refs, unmounts the `tmpfs` (reclaiming RAM immediately), and removes the pod directory.

### 2.5 Control-Plane Binding (`WaitForFirstConsumer`) & Built-In Local/NVMe CSI Driver

- **Control-Plane Controllers:**
  - `PVBinder`: Exact 128-bit integer `Quantity` comparison (`1Gi == 1073741824 B > 500Mi`); CAS updates via `resourceVersion`; enforces `kubernetes.io/pv-protection` and `pvc-protection` finalizers; honors `Immediate` vs `WaitForFirstConsumer` (waits for `volume.kubernetes.io/selected-node` annotation).
  - `Scheduler::VolumeBinding`: Filters nodes using bound PV `nodeAffinity`, `CSINode.spec.drivers[].topologyKeys` & `allocatable.count`, and `CSIStorageCapacity`; selects a node for unbound `WaitForFirstConsumer` PVCs in `PreBind`, stamps `volume.kubernetes.io/selected-node`, and waits for PV binding before finalizing Pod binding.
  - `AttachDetachController`: Reconciles `CSIDriver.attachRequired` + `Pod` placement + `Node.status.volumesInUse` to create/delete `VolumeAttachment` objects safely; never detaches while `volumesInUse` lists the volume.
  - `EphemeralVolumeController`: Creates PVCs from `Volume.ephemeral.volumeClaimTemplate` with `OwnerReference{controller: true, kind: Pod}` so GC deletes them automatically.
  - `CSISidecarBridge` (optional in-tree controller loop for built-in drivers) + full API compatibility for standard external CSI sidecars (`external-provisioner`, `external-attacher`, `external-resizer`, `external-snapshotter`) used by SeaweedFS.
- **Built-In `rk-csi-local` Driver (Zero-Overhead NVMe Local-Path Replacement):**
  - Implements CSI v1.9 `Identity`, `Controller` (`CreateVolume`, `DeleteVolume`, `ControllerExpandVolume`, `CreateSnapshot`, `DeleteSnapshot`, `GetCapacity`), and `Node` (`NodePublishVolume`, `NodeUnpublishVolume`, `NodeGetVolumeStats`, `NodeGetInfo`) as a tiny (~4 MiB RSS) native Rust driver (embedded in kubelet node mode or standalone DaemonSet).
  - Uses `WaitForFirstConsumer` with topology `topology.rustkube.io/node=<nodeName>` so pods are co-scheduled onto the mini-PC holding their NVMe directory.
  - **Hard Capacity & Zero-Copy Snapshots:** Creates volumes under `/var/lib/rustkube/local-csi/<pv-id>` with **no helper pods** (unlike Rancher `local-path-provisioner`). Enforces `storage` capacity via XFS/ext4 project quotas (`FS_IOC_FSSETXATTR` + `quotactl`) or btrfs/ZFS subvolumes; serves `VolumeSnapshot` via instant CoW reflinks (`ioctl(FICLONE)` / `BTRFS_IOC_SNAP_CREATE_V2`); reports live free NVMe bytes into `CSIStorageCapacity` so the scheduler never bin-packs a node's SSD to 100%.

---

## 3. Kubernetes Compatibility Invariants

1. **CSI Wire & Path Parity:** Strict CSI v1.x protobuf wire compatibility (`csi.v1`, `pluginregistration.v1`) and upstream kubelet path layout (`/var/lib/kubelet/plugins_registry`, `plugins/kubernetes.io/csi/<driver>/<sha256(handle)>/globalmount`, `pods/<uid>/volumes/...`) so stock `seaweedfs-csi-driver`, `node-driver-registrar`, and Helm charts run unmodified.
2. **Volume Lifecycle Ordering:** Never start a container before all non-optional volumes are mounted; never unstage a volume while any pod references it in ASW or `mountinfo`; never delete a `VolumeAttachment` while listed in `Node.status.volumesInUse`.
3. **Atomic Projection & `subPath` Semantics:** Projected/ConfigMap/Secret directories expose `..data` and update atomically on key add/modify/delete; `subPath` mounts of ConfigMap/Secret files pin the target file and deliberately do not live-update (matching upstream K8s).
4. **Security Boundaries:** `subPath`/`subPathExpr` cannot escape the volume root via symlinks or races; `fsGroup` never follows symlinks or mutates `hostPath`/read-only volumes; `Secret`/`ServiceAccountToken` volumes default to RAM (`tmpfs`).
5. **Storage Object Semantics:** `WaitForFirstConsumer` delays provisioning until scheduling; `pv-protection`/`pvc-protection` finalizers prevent deleting in-use claims/volumes; `ReclaimPolicy` (`Delete`/`Retain`) and `VolumeExpansion` (`FileSystemResizePending`) follow upstream state transitions.

---

## 4. Performance Budget & Expected Gains

Measured against the 3-node mini-PC NVMe baseline (stock k3s/K8s + Rancher `local-path-provisioner` + Go CSI sidecars):

| Metric | Stock K8s + `local-path-provisioner` | RustKube Target Budget | Primary Mechanism |
|---|---|---|---|
| **Local PV Create / Delete Latency (p99)** | 1.5–4.0 s (spawns `busybox` helper Pod per op) | **< 5 ms** (300× faster) | Native `rk-csi-local` syscalls (`mkdirat` + project quota), zero helper pods |
| **Pod Volume Setup (3 vols: emptyDir + projected + local PV)** | ~80–150 ms | **< 12 ms** | Zero `chown -R` forks, `openat2` in-process, watch-cached ConfigMaps/Secrets |
| **Projected / Secret Hot-Reload Latency** | Up to 60s sync loop + disk writes | **< 250 ms** (watch-driven), **0 NVMe writes** | Shared informer cache + `tmpfs` `..data` atomic rename |
| **CSI Plugin Registration Detection** | Up to 2,000 ms (Rusternetes poll) | **< 20 ms** | Linux `inotify` event-driven watcher |
| **Kubelet Storage Subsystem RSS Overhead** | ~35–50 MiB (Go + `local-path` controller) | **< 6 MiB** (`rk-csi-local` + VolumeManager) | No Go GC, zero per-volume goroutines, shared `tonic` UDS channels |
| **Large Volume Restart (`fsGroup`, 100k files)** | 3–15 s recursive `chown` | **< 1 ms** | `OnRootMismatch` O(1) root `fstat` + CSI `VOLUME_MOUNT_GROUP` |
| **NVMe `fsync` Amplification (Secret/Token Rotation)** | Periodic disk writes per pod | **0 disk IOPS** | `tmpfs`-backed Secret & projected token volumes |

---

## 5. Crate Boundaries, Key Dependencies & Risks/Trade-offs

### Crate Boundaries
- `rk-storage-types`: Strictly typed K8s storage resources (`PV`, `PVC`, `StorageClass`, `CSINode`, `CSIDriver`, `VolumeAttachment`, `CSIStorageCapacity`, `VolumeSnapshot*`) and 128-bit `Quantity` parser.
- `rk-csi-proto`: Vendored `csi.proto` (v1.9) and `pluginregistration.proto` compiled via `tonic-build`.
- `rk-csi-client`: Shared `tonic` UDS transport, retry/deadline middleware, and typed `Identity`/`Controller`/`Node` clients.
- `rk-volume-manager`: Kubelet DSW/ASW tables, `/proc/self/mountinfo` parser, `OperationExecutor`, `inotify` `PluginWatcher`, `AtomicWriter` (`..data`), and `openat2`/`open_tree`/`move_mount`/`fsGroup`/SELinux safe-mount primitives.
- `rk-storage-controllers`: Control-plane `PVBinder`, `AttachDetachController`, `EphemeralVolumeController`, `VolumeExpansionController`, `VolumeSnapshotController`, and scheduler `VolumeBinding` plugin trait implementation.
- `rk-csi-local`: Built-in Rust NVMe/local-path CSI driver (quotas, CoW snapshots, `CSIStorageCapacity` publisher).

### Key Dependencies
- `tonic` + `prost` + `hyper-util` + `tokio` (UDS gRPC & async reconcilers)
- `rustix` (safe, zero-overhead Linux syscall bindings for `openat2`, `open_tree`, `move_mount`, `mount_setattr`, `fchownat`, `lsetxattr`, `quotactl`, `ioctl`)
- `inotify` (event-driven `plugins_registry` watcher)
- `dashmap` (concurrent per-volume state table)
- `sha2` (deterministic CSI staging path & `VolumeAttachment` hashing)

### Risks & Trade-offs
1. **Kernel Version Requirement (`openat2` / `open_tree` / `mount_setattr`):** Requires Linux ≥ 5.12 (standard on modern Debian/Ubuntu/Arch mini-PCs). *Mitigation:* Startup capability probe with explicit fallback to `O_PATH` + `/proc/self/fd/<N>` bind-mount (5.6+) and fail-closed refusal if `openat2` is unavailable rather than reverting to unsafe lexical checks.
2. **Project Quotas on Host Root Filesystem:** XFS/ext4 project quotas require `pquota`/`prjquota` mount options on the NVMe partition; absent that, hard capacity limits cannot be enforced per directory. *Mitigation:* `rk-csi-local` probes filesystem quota support at startup, logs a clear capability warning, and falls back to periodic `statfs`/du accounting + `CSIStorageCapacity` reporting (or btrfs subvolume `qgroups` if btrfs is present).
3. **`tmpfs` RAM Accounting for Secrets/Projected Volumes:** Moving Secrets/Tokens to `tmpfs` eliminates NVMe wear and disk leaks, but consumes node RAM if a workload mounts huge ConfigMaps/Secrets. *Mitigation:* Apply `tmpfs` only to `Secret` and `ServiceAccountToken` (plus `Projected` volumes containing either) with a strict per-volume `size=` cap (default 16 MiB, honoring `Pod` memory cgroup accounting via `memory.current`).
4. **SeaweedFS & FUSE Mount Stall Resilience:** FUSE-backed CSI drivers (like SeaweedFS) can block `stat`/`readdir` indefinitely if the FUSE daemon crashes, stalling kubelet's reconciler or `fsGroup` walk. *Mitigation:* Run blocking VFS ops (`stat`, `mount`, `umount`, `fsGroup` walk) on a dedicated `spawn_blocking` pool with per-volume timeouts, inspect `/proc/self/mountinfo` (never `stat` a potentially hung FUSE mountpoint) during ASW reconstruction, and support `umount2(MNT_DETACH)` recovery on orphaned FUSE mounts.
5. **External CSI Sidecar Coexistence:** Running `rk-csi-local` in-process while SeaweedFS uses external Go sidecars requires strict adherence to K8s annotations (`volume.kubernetes.io/selected-node`, `pv.kubernetes.io/provisioned-by`) and `VolumeAttachment` status contracts. *Mitigation:* Run the upstream `csi-sanity` test suite against `rk-csi-local` and run Kubernetes E2E storage conformance tests against both `rk-csi-local` and `seaweedfs-csi-driver`.
