# Track 09: CSI, Volumes, Local-Path & Ephemeral/Projected Storage

*Synthesized from [neon-4.md](tracks/09-csi-storage-and-volumes/neon-4.md), [fable-5.2.md](tracks/09-csi-storage-and-volumes/fable-5.2.md), and [astra-6.2.md](tracks/09-csi-storage-and-volumes/astra-6.2.md).*

---

## 1. Lessons from Rusternetes (`rusternetes/crates/kubelet/src/csi`, `crates/kubelet/src`)

*Worth keeping:* Rusternetes gets the basic `tonic` CSI gRPC wire protocol right.

| Rusternetes Defect | Location | Severity | RustKube Fix |
| :--- | :--- | :--- | :--- |
| Pod volume directories keyed by `pod_name` instead of `PodUID` | `kubelet/src/kubelet.rs` | High | Strict `/var/lib/kubelet/pods/<PodUID>/volumes/` keying |
| String-checked `subPath` resolution | `kubelet/src/kubelet.rs` | Critical sec (TOCTOU symlink escape) | Kernel-enforced `openat2(RESOLVE_BENEATH)` + `open_tree`/`move_mount` |
| Unlocked `vol_data.json` staging scans & imperative mount/unmount | `kubelet/src/csi/` | Data corruption on RWX/restart | Per-volume actor DSW/ASW reconciler + journal + `/proc/self/mountinfo` bootstrap |
| In-place Secret/ConfigMap writes & 2-second plugin polling | `kubelet/src/` | Partial reads / NVMe wear / CPU churn | Atomic `..data` symlink swap on `tmpfs` + `inotify` plugin watcher |
| Silent empty-directory fallback for unknown volume types; forks `chown -R` for `fsGroup` | `kubelet/src/` | Correctness + symlink-follow sec bug | Explicit error on unknown volumes; fd-only `fchownat(AT_SYMLINK_NOFOLLOW)` walker |

---

## 2. First-Principles Architecture

### 2.1 Per-Volume Actor DSW/ASW Reconciler (`rk-volume-manager`)
* Separates **DesiredStateOfWorld (DSW)** (derived from assigned Pods) from **ActualStateOfWorld (ASW)** (bootstrapped at kubelet start from `/proc/self/mountinfo` + upstream-compatible `vol_data.json` intent journals).
* **One actor task per `UniqueVolumeName`:** Guarantees *by construction* that conflicting `NodeStageVolume` / `NodePublishVolume` / `NodeUnpublishVolume` / `NodeUnstageVolume` operations never race on shared RWX/ROX volumes (such as **SeaweedFS** CSI volumes!).
* **Uncertain State Recovery:** If a CSI gRPC call times out, the actor transitions the volume to an explicit `Uncertain` state (never blindly unmounting or assuming failure) and safely reconciles/retries idempotent CSI calls, coordinating with `Node.status.volumesInUse` and the control-plane `AttachDetachController` (`VolumeAttachment`).

### 2.2 Event-Driven `tonic` UDS CSI Plugin Manager (`rk-csi-node`)
* Replaces 2s polling with Linux **`inotify`** on `/var/lib/kubelet/plugins_registry` (tracking `(path, inode)` for socket replacements).
* Executes the exact kubelet plugin registration handshake (`Registration.GetInfo` → `NotifyRegistrationStatus`), probes full CSI v1.x node capabilities (`STAGE_UNSTAGE_VOLUME`, `EXPAND_VOLUME`, `GET_VOLUME_STATS`, `VOLUME_MOUNT_GROUP`, `SINGLE_NODE_MULTI_WRITER`), multiplexes all calls over pooled HTTP/2 UDS channels, and updates `CSINode` + `Node` topology labels via `RkClient`.

### 2.3 File-Descriptor-Only Mount Boundary (`rk-mount`, ADR-009)
**Zero string paths under container-writable directories ever reach a kernel mount or `chown` syscall:**
1. **User `subPath` / `subPathExpr` (ADR-009):** Resolves relative to the volume root dirfd using **`openat2(..., RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)`**. Unlike `RESOLVE_IN_ROOT` (which silently clamps escaping symlinks to the root), `RESOLVE_BENEATH` returns `EXDEV` and **fails container start on escape**, matching upstream Kubernetes security semantics.
2. **Kubelet-Internal Walks:** Uses `RESOLVE_IN_ROOT` where clamping is the desired safe behavior.
3. **Race-Free Bind Mounting:** Pins the resolved `subPath` fd with `open_tree(fd, "", AT_EMPTY_PATH | OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC)` and publishes it with `move_mount` + `mount_setattr` (`MOUNT_ATTR_RDONLY` for `recursiveReadOnly`, `MOUNT_ATTR_NOSUID/NODEV`).
4. **Mount Propagation & SELinux:** Wires `rprivate` / `rslave` / `rshared` (required by CSI DaemonSets like SeaweedFS!) and `-o context=` SELinux labels directly into OCI specs.
5. **Safe `fsGroup` Application:** Symlink-safe fd-only `fchownat(AT_SYMLINK_NOFOLLOW)` walker honoring `fsGroupChangePolicy: OnRootMismatch` and delegating to CSI `VOLUME_MOUNT_GROUP` when supported.

### 2.4 Atomic `..data` Projected, Secret, ConfigMap & Bound-Token Writer
* One unified writer handles `Secret`, `ConfigMap`, `DownwardAPI`, and `Projected` volumes using Kubernetes's exact `..YYYY_MM_DD_HH_MM_SS.<rand>` directory + atomic `renameat("..data_tmp", "..data")` symlink swap, sweeping orphaned generations on crash recovery.
* **Zero NVMe Wear & Zero Plaintext Secrets on Disk:** Secrets and bound `ServiceAccountToken` volumes are backed by pod-scoped size-capped **`tmpfs`** mounts (same for `emptyDir{medium: Memory}`).
* **Watch-Driven Hot Reload:** Fed by Track 06's shared informer cache (not periodic API polling); bound `ServiceAccountToken`s proactively rotate via `TokenRequest` at `min(80% TTL, 24h)`. Existing `subPath` mounts keep their pinned inode as required by upstream K8s.

### 2.5 Control-Plane Binding & Built-In `local.csi.rustkube.io` NVMe Driver (ADR-011)
* **Control Plane:** Informer-driven `PVBinder` (exact 128-bit quantity matching, two-phase crash-recoverable bind) and `AttachDetachController`; `WaitForFirstConsumer` + `CSIStorageCapacity` topology logic lives in a shared library consumed by Track 05's scheduler.
* **Third-Party CSI Unmodified:** External provisioner, attacher, resizer, snapshotter sidecars and unmodified **SeaweedFS** CSI run identically to upstream Kubernetes.
* **Built-In `local.csi.rustkube.io` Driver:** Linked directly into `rk-kubelet` behind a trait (zero gRPC overhead, **zero per-PV `busybox` helper pods** like `local-path-provisioner`!):
  * On **`btrfs`** root NVMe nodes: provisions native **btrfs subvolumes** with kernel-enforced **qgroups** for capacity limits and instant CoW snapshots (`BTRFS_IOC_SNAP_CREATE_V2` / `FICLONE`).
  * On XFS/ext4 nodes: uses directory project quotas (`FS_IOC_FSSETXATTR`) + XFS reflinks.
  * Opt-in `rancher.io/local-path` provisioner shim lets existing StorageClasses migrate seamlessly with zero PV data movement.

---

## 3. Kubernetes Compatibility Invariants
1. **CSI v1.x Wire Parity:** Full Node & Controller gRPC compatibility with stock CSI sidecars and SeaweedFS.
2. **`..data` Atomic Layout:** Exact symlink hierarchy expected by apps/operators watching mounted ConfigMaps, Secrets, and rotated SA tokens.
3. **Strict `subPath` Escape Rejection:** Container fails cleanly if a symlink attempts to traverse outside the volume root (`RESOLVE_BENEATH`).
4. **RWX Reference Counting:** `NodeUnstageVolume` and `VolumeAttachment` deletion never execute while any pod on the node still holds a reference.

---

## 4. Performance Budget & Expected Gains (Design Targets)

| Metric | K3s + `local-path-provisioner` Baseline | RustKube Track 09 Target |
| :--- | :--- | :--- |
| Local PV create/delete latency | ~1–3s (spawns `busybox` helper pod!) | **< 5 ms** (native btrfs subvol / dir + quota) |
| Local-path provisioner RAM | 23 MiB pod + 18 MiB Go shim = 41 MiB | **0 MiB extra** (linked into `rk-kubelet`) |
| Secret/Token volume NVMe writes | Periodic writes if not tmpfs | **0 bytes** (`tmpfs` + watch-driven updates) |
| CSI plugin discovery lag | 2s polling | **< 5 ms** (`inotify`) |

---

## 5. Crate Boundaries & 3-Model Comparison
* **Crates:** `rk-mount` (fd-only Linux mount/`openat2`/`fsGroup`), `rk-projected` (atomic `..data` + `tmpfs` + token rotation), `rk-csi-node` (`inotify` + `tonic` UDS), `rk-volume-manager` (per-volume actor DSW/ASW), `rk-csi-local` (built-in btrfs/XFS/ext4 NVMe driver), `rk-volume-binding` (shared with Track 05 scheduler).
* **3-Model Synthesis Notes:** Adopted Fable 5.2's critical `RESOLVE_BENEATH` vs `RESOLVE_IN_ROOT` security catch, per-volume actor cell design, and `rancher.io/local-path` compat shim; adopted Neon 4's `tmpfs` Secret/Token backing, `inotify` `(path, inode)` tracking, and btrfs qgroups/reflinks; adopted Astra 6.2's `subPath` inode pinning across `..data` swaps and unmodified SeaweedFS/sidecar ownership boundary.
