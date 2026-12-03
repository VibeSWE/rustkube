# Track 05: High-Throughput Event-Driven Scheduler

*Synthesized from [neon-4.md](tracks/05-scheduler-architecture/neon-4.md), [fable-5.2.md](tracks/05-scheduler-architecture/fable-5.2.md), and [astra-6.2.md](tracks/05-scheduler-architecture/astra-6.2.md).*

---

## 1. Lessons from Rusternetes (`rusternetes/crates/scheduler/src`)

| Rusternetes Defect | Location | Consequence | RustKube Fix |
| :--- | :--- | :--- | :--- |
| Calls `storage.list` for all nodes & pods on **every pod attempt** | `scheduler.rs:220,224` | O(N) disk/JSON deserialization per pod; coupled directly to storage | Informer-fed single-writer `ClusterCache` + immutable `Arc<NodeInfo>` snapshots |
| `framework.rs` and `plugins.rs` are **dead code** with no caller | `framework.rs`, `plugins.rs` | No real Scheduling Framework extension points or volume binding | Genuine Scheduling Framework with sync/async plugin trait split |
| 2-second timer resync re-lists every pending pod | `scheduler.rs` | Wasted idle CPU & slow reaction latency | Pure event-driven 3-queue pipeline (`activeQ` / `backoffQ` / `unschedulableQ`) + `QueueingHint`s |
| Pod affinity ignores topology keys (`TODO`) & O(N²P) scans | `advanced.rs:416` | Non-conformant affinity; quadratic scaling | Incremental topology/affinity/spread index tables, verified against full scan in CI |
| No `VolumeBinding` / `WaitForFirstConsumer` / DRA support | `scheduler.rs` | Breaks StatefulSets, local NVMe PVCs, and GPU/device claims | Full `VolumeBinding` plugin (sharing Track 09 library) + DRA `ResourceSlice`/`ResourceClaim` pools |

---

## 2. First-Principles Architecture

### 2.1 Single-Writer `ClusterCache` & Delta-Synced CoW Snapshots
* A single writer task consumes informer events (`Pod`, `Node`, `PersistentVolume`, `PersistentVolumeClaim`, `StorageClass`, `CSINode`, `CSIStorageCapacity`, `PriorityClass`, `ResourceSlice`, `ResourceClaim`) through `RkClient` (`Loopback` or `Remote`—zero storage dependency!).
* All resource quantities (millicores, bytes, ephemeral storage, extended resources), label selectors, taints/tolerations, and affinity terms are **parsed and interned once at ingest** into compact integer structs (`NodeInfo`, `PodInfo`).
* **Delta-synced snapshots:** Each node entry tracks a monotonic `generation: u64`. At the start of each scheduling cycle, `CacheSnapshot::update_from(&cache)` copies only the `Arc<NodeInfo>` pointers whose generation changed ($O(\text{nodes changed})$, typically < 1–2 µs!).
* **Optimistic `assume_pod` / `forget_pod`:** Once a pod is selected for a node, the cache immediately records it as *assumed* (updating node free resources, hostPorts, and incremental affinity/topology tables) so the very next scheduling cycle sees the placement without waiting for the async API bind commit.

### 2.2 Three-Queue Priority Pipeline & `QueueingHint`s
1. **`activeQ`** (binary max-heap ordered by `QueueSort`: priority desc, then enqueue timestamp asc).
2. **`backoffQ`** (min-heap ordered by exponential backoff deadline: `1s → 2s → ... → 10s`).
3. **`unschedulablePods`** (hash map of pods waiting for a relevant cluster state change, with a 5-min safety flush).
* **Per-plugin `QueueingHint`s:** When a node joins, a pod terminates, or a PVC binds, only unschedulable pods whose failed plugins declare interest in that `ClusterEventMask` are moved back to `activeQ`—zero 2-second polling loops.
* **`SchedulingGates`:** Pods with non-empty `spec.schedulingGates` stay gated in `unschedulablePods` without entering Filter/Score cycles until their gates clear.

### 2.3 Sync-vs-Async Extension Points & Adaptive Parallelism
Separating pure CPU plugins from async I/O plugins avoids per-node `async_trait` heap boxing:
* **Synchronous zero-alloc traits:** `QueueSort`, `PreFilter`, `Filter`, `PreScore`, `Score`, `NormalizeScore`, `Reserve` / `Unreserve`.
* **Async Tokio traits:** `PostFilter` (Preemption), `Permit` (wait), `PreBind` (volume binding/CSI), `Bind` (`POST /pods/<name>/binding`), `PostBind`.
* **Adaptive Parallelism (ADR-006):**
  * **Serial scheduling cycle, 1 pod at a time** (preserving deterministic priority order and avoiding multi-pod reservation conflicts).
  * For **`N <= 64` nodes** (including typical 3-node edge clusters), Filter and Score execute **inline on the scheduling thread** (0 Rayon thread-pool wake/dispatch latency).
  * For **`N > 64` nodes**, Filter and Score fan out via a bounded Rayon `par_chunks` pool with upstream's `percentageOfNodesToScore` early-stopping and round-robin start offset.

### 2.4 Incremental Indexes with Scan Oracle
* Pre-maintained affinity, anti-affinity, hostPort, and `TopologySpreadConstraints` domain tables (including assumed pods!) make `PreFilter`/`Filter`/`Score` $O(\text{domains})$ instead of $O(\text{nodes} \times \text{pods})$.
* **Correctness guarantee:** Every incremental index carries a version counter and is fuzz/property-tested against an authoritative full-scan oracle in CI so incremental drift can never ship silently.

### 2.5 Decoupled Async Binding & Preemption
* After `Reserve` succeeds, the assumed pod is handed to a bounded Tokio binding pool (`WaitOnPermit` → `PreBind` → `Bind` → `PostBind`).
* Any failure or timeout runs `Unreserve` in **strict reverse plugin order**, calls `forget_pod`, and requeues with backoff. If a `Bind` RPC times out ambiguously (may have committed on the API server), the binder reconciles against the Pod informer before forgetting.
* **`DefaultPreemption` (`PostFilter`):** PDB-aware, priority-respecting victim selection with `status.nominatedNodeName` tracking so lower-priority pods cannot steal space reserved for a pending higher-priority pod.

---

## 3. Kubernetes Compatibility Invariants
1. **Standard `Binding` Subresource:** Binds pods via `POST /api/v1/namespaces/{ns}/pods/{name}/binding` (never raw `spec.nodeName` storage writes), respecting `schedulerName` and `PriorityClass`.
2. **Exact Plugin Coverage:** `NodeUnschedulable`, `NodeName`, `NodePorts`, `NodeResourcesFit` (LeastAllocated/MostAllocated/RequestedToCapacityRatio), `NodeAffinity`, `TaintToleration`, `InterPodAffinity`, `PodTopologySpread`, `VolumeBinding` (`WaitForFirstConsumer` + `CSIStorageCapacity`), `VolumeRestrictions`, `VolumeZone`, `DynamicResources` (DRA), `DefaultPreemption`.
3. **Leader Election:** Standard `coordination.k8s.io/v1` `Lease` (`kube-scheduler`) in HA deployments.
4. **Differential Oracle:** Verified against a pinned upstream `kube-scheduler` release across both `Loopback` and `Remote` transports.

---

## 4. Performance Budget & Expected Gains (Design Targets)

| Metric | K3s Baseline (3 Nodes) | RustKube Track 05 Target |
| :--- | :--- | :--- |
| Scheduler-attributable latency (Filter + Score) | ~1–3 ms (within 27 ms total) | **≤ 100 µs** (inline on 3 nodes, 0 allocs) |
| End-to-end Create → Bound (normal HA) | 27 ms avg | **≤ 5–10 ms** (dominated by Track 01 Raft commit) |
| Unschedulable pod rejection | 0.11 ms avg | **≤ 30–60 µs** |
| Scheduler RSS (3–100 nodes) | Share of `k3s` (~80–120 MiB) | **≤ 15–25 MiB** (sharing `Arc<Pod>` in Loopback mode) |

---

## 5. Crate Boundaries & 3-Model Comparison
* **Crates:** `rk-scheduler-framework` (traits, `CycleState`, `NodeInfo`, queues), `rk-scheduler-plugins` (built-in plugins + shared Track 09 `VolumeBinding`), `rk-scheduler` (cache, scheduling loop, async binder, leader election).
* **3-Model Synthesis Notes:** All three models converged on informer-fed `ClusterCache`, sync Filter/Score + async Bind, inline small-cluster execution, and zero storage dependency. Adopted Fable 5.2's `N <= 64` crossover and CI scan-oracle verification of incremental indexes; adopted Astra 6.2's ambiguous-bind-timeout reconciliation; adopted Neon 4's `ClusterEventMask` wakeup design and DRA resource pool layout.
