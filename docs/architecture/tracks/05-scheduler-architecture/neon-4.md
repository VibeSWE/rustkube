# Track 05: High-Throughput Event-Driven Scheduler Architecture

**Author:** Architect (Gemini 4 Neon)  
**Target Subsystem:** `rk-scheduler` (RustKube Control Plane)  
**Status:** Architecture RFC

---

## 1. Lessons from Rusternetes

Inspecting `rusternetes/crates/scheduler/src/` reveals why direct storage polling cannot approach K3s's 27ms average scheduling latency (0.11ms unschedulable) or scale past a handful of nodes:

1. **Per-Pod Full Storage Scans on the Hot Path:** `Scheduler<S: Storage>` (`scheduler.rs:18-23`) talks directly to `StorageBackend` instead of an API informer cache. In the active watch worker (`try_schedule_pod`, `scheduler.rs:180-257`), every single pod triggers `storage.get(pod)`, `storage.list("nodes")`, `storage.list("pods")`, and `storage.list("priorityclasses")`. If a pod uses DRA, `check_dra_device_availability` (`scheduler.rs:1238, 1340`) adds $O(N \times C)$ `storage.get("resourceclaims")` and $O(N \times C \times D)$ full `storage.list("resourceslices")` calls. The batch path (`schedule_pending_pods`, `scheduler.rs:394, 431, 496`) re-lists every pod in the cluster after every bind and eviction.
2. **Disconnected, Non-Conformant Framework Scaffolding:** `lib.rs:2-5` and `main.rs:2-5` mark `framework` and `plugins` as `#[allow(dead_code)]`; live scheduling runs a hardcoded pipeline in `select_node` (`scheduler.rs:568-771`). Even inside `framework.rs`, `FrameworkHandle` deep-clones `all_pods` and `all_nodes` per cycle (`framework.rs:431`), wraps every pure-CPU predicate in `#[async_trait]` (boxing a `Future` per plugin × node), runs Filter/Score sequentially (`framework.rs:444-515`), overwrites summed totals during `NormalizeScore` (`framework.rs:518-538`), leaves `PostFilter` unimplemented (`framework.rs:465-479`), discards `CycleState` before binding (`framework.rs:565`), and treats `Permit::Wait` as failure (`framework.rs:592`).
3. **Quadratic/Cubic Per-Node Scans and Correctness Gaps:** In `advanced.rs`, `calculate_resource_score_with_pods` (`536-740`) re-scans `all_pods` and re-parses string quantities on every node, ignores init-container max-resource semantics, and duplicates extended-resource accounting inconsistently (`594-603` vs. `697`). `check_topology_spread_constraints` (`1124-1248`) does an $O(N^2 P)$ linear scan of `all_nodes` per matching pod. `matches_pod_affinity_term` (`416-418`) has a `TODO` that ignores topology values entirely and omits reverse-affinity checks. `evict_pod` (`scheduler.rs:1011-1057`) scans all pods cluster-wide by bare `pod_name`, risking cross-namespace eviction collisions, while `try_schedule_pod` omits preemption, `PodScheduled=False` conditions, and `FailedScheduling` events altogether.
4. **Flat Queue & Synchronous Binding:** `scheduler.rs:77-145` uses a flat `WorkQueue` without priority ordering, `activeQ`/`backoffQ`/`unschedulablePods` separation, or node/PVC/DRA watches—relying on a 2s `enqueue_all` full-list resync (`main.rs:40`). `bind_pod_to_node` (`scheduler.rs:791-944`) mutates `spec`+`status` via direct `storage.update` (bypassing the `Binding` subresource) and synchronously writes `Event` objects on the critical path.

---

## 2. First-Principles Architecture

RustKube's scheduler separates **event ingestion**, **lock-free snapshotting**, **CPU-bound scheduling**, and **async I/O binding** into four decoupled stages:

```text
  API Server (In-Process Typed Bus  OR  HTTP/2 Protobuf Watch)
                         │
                         ▼  (Nodes, Pods, PVs, PVCs, SC, CSINodes, PDBs, PCs, DRA)
               ┌───────────────────┐     ClusterEventMask + QueueingHint
               │   ClusterCache    │ ────────────────────────────────────┐
               │  (CoW NodeInfo +  │                                     ▼
               │  Incremental Idx) │                           ┌───────────────────┐
               └─────────┬─────────┘                           │  SchedulingQueue  │
                         │ delta-sync (<1µs)                   │ activeQ (Heap)    │
                         ▼                                     │ backoffQ (Timer)  │
               ┌───────────────────┐        pop next pod       │ unschedQ (Gated)  │
               │   CacheSnapshot   │ ◄──────────────────────── └─────────┬─────────┘
               └─────────┬─────────┘                                     │
                         ▼                                               │
  ╔══════════════════════════════════════════════════════════╗           │
  ║  Scheduling Cycle (Sync, Zero-Alloc Hot Path)            ║ ◄─────────┘
  ║  PreFilter ─► Filter (Inline ≤32 / Rayon >32) ─►         ║
  ║  [PostFilter/Preemption] ─► PreScore ─► Score ─► Norm    ║
  ║  ─► Reserve (Sync) ─► cache.assume_pod() ─► Permit       ║
  ╚══════════════════════╤═══════════════════════════════════╝
                         │ hand off (non-blocking channel)
                         ▼
  ╔══════════════════════════════════════════════════════════╗
  ║  Binding Cycle (Async Tokio Pool, Concurrent per Pod)    ║
  ║  WaitOnPermit ─► PreBind (PVC/DRA) ─► Bind ─► PostBind   ║
  ║  (On error/timeout: Unreserve ─► forget_pod ─► Requeue)  ║
  ╚══════════════════════════════════════════════════════════╝
```

### 2.1 Event-Driven Informer Cache & CoW `NodeInfo` Snapshots
- **Interned Hot Data (`PodInfo` / `NodeInfo`):** When an informer event arrives, resources are parsed *once* into compact integer representations (`MilliCpu(i64)`, `Bytes(i64)`, `ExtendedResources(SmallVec<[(KeyId, i64); 2]>)`) and string-interned label/topology keys (`InternedKey(u32)`). Effective pod requests are precomputed once per K8s rules: `max(sum(app_containers) + sum(sidecars), max(init_containers) + sum(prior_sidecars)) + spec.overhead`.
- **Copy-on-Write `NodeEntry`:** `ClusterCache` holds a `RwLock`-protected map of `NodeId -> NodeEntry { gen: u64, info: Arc<NodeInfo> }` plus a monotonic `cache_gen: u64`. Every `NodeInfo` stores incrementally maintained `allocatable`, `requested`, `non_zero_requested`, `used_ports: HostPortSet`, `pods`, `pods_with_affinity`, `pods_with_req_anti_affinity`, `taints`, `labels`, `csi_limits`, and `dra_device_pool`. Mutations use `Arc::make_mut(&mut entry.info)`—zero-copy when unshared, single-node CoW clone only when an active snapshot still references the prior version.

```rust
#[derive(Clone)]
pub struct NodeInfo {
    pub node_id: NodeId,
    pub node: Arc<Node>,                           // Immutable raw K8s Node
    pub allocatable: ResourceList,                 // Pre-parsed milliCPU, bytes, pods, extended
    pub requested: ResourceList,                   // O(1) incrementally updated on add/remove
    pub non_zero_requested: ResourceList,          // LeastAllocated floor (100m CPU, 200MiB)
    pub used_ports: HostPortSet,                   // Compact (Protocol, Port) -> HostIpMask
    pub pods: Arc<NodePodSet>,                     // Split CoW pod set + affinity/anti-affinity slices
    pub topology_labels: SmallVec<[(KeyId, ValId); 4]>,
    pub csi_limits: Option<Arc<CsiNodeLimits>>,    // Attached volume counts & driver limits
    pub dra_pool: Option<Arc<NodeDevicePool>>,     // ResourceSlice devices minus assumed claims
}
```

- **Delta-Synced `CacheSnapshot`:** Before each `schedule_one` cycle, the scheduler calls `snapshot.update_from(&cache)` under a brief read lock. Only nodes with `entry.gen > snapshot.gen` refresh their `Arc<NodeInfo>` pointer (typically 1–2 pointer bumps, <1 µs). The snapshot also maintains compact bitset/index tables for nodes hosting pods with affinity/anti-affinity and per-topology-key domain membership.
- **Assume/Forget Semantics:** After `Reserve`, `cache.assume_pod(pod_info, node_id)` immediately adds the pod to the node's `NodeInfo` with an expiration timestamp (default 30s). Subsequent pods immediately observe the claimed resources/ports/topology without waiting for the API server round-trip. When the informer later observes the bound pod, `assumed` transitions to `confirmed`; if binding fails or expires, `forget_pod` rolls back the `NodeInfo` delta.

### 2.2 Three-Queue Priority Pipeline with `QueueingHint`
- **`activeQ`:** Binary max-heap ordered by the configured `QueueSort` plugin (default: `pod.priority` descending, then `timestamp` ascending).
- **`backoffQ`:** Binary min-heap keyed by `backoff_until = now + min(1s * 2^(attempts-1), 10s)`. A lightweight timer flushes expired entries into `activeQ`.
- **`unschedulablePods`:** Indexed map storing `{ pod, failed_plugins: PluginBitSet, gated: bool, attempts }`. Pods with non-empty `spec.schedulingGates` remain gated here and never enter `activeQ` until an update clears the gates.
- **Event-Driven Wakeups:** Each plugin declares a `ClusterEventMask` (e.g., `NodeAdd`, `NodeTaintUpdate`, `PodDelete`, `PvcUpdate`, `ResourceSliceUpdate`) and an optional pure `queueing_hint(&pod, &event) -> QueueingHint { Queue, QueueSkip }`. On informer events, only pods whose `failed_plugins` overlap the event mask are inspected, and `QueueSkip` suppresses futile retry storms (e.g., deleting a pod in `zone-a` never wakes a pod blocked by a `NodeAffinity` mismatch in `zone-b`). A 5-minute safety flush prevents stuck pods from missed hints.

### 2.3 Two-Tier Parallel Plugin Execution (Sync Rayon + Async Tokio)
- **Trait Split by Execution Class:** CPU-bound extension points (`QueueSort`, `PreFilter`, `Filter`, `PreScore`, `Score`, `NormalizeScore`, `Reserve`/`Unreserve`) are **synchronous Rust traits** returning compact `Status` values—eliminating `#[async_trait]` heap allocations and executor polling on the hot path. I/O-bearing extension points (`PostFilter`, `Permit` wait-approval, `PreBind`, `Bind`, `PostBind`) are **async Tokio traits**.

```rust
/// Hot-path CPU-only Filter plugin: zero heap allocation, Send + Sync for Rayon par_chunks.
pub trait FilterPlugin: Send + Sync {
    fn name(&self) -> &'static str;
    fn filter(&self, state: &CycleState, pod: &PodInfo, node: &NodeInfo) -> Status;
}

/// Async I/O PreBind plugin: runs on decoupled Tokio binding worker pool.
pub trait PreBindPlugin: Send + Sync {
    fn name(&self) -> &'static str;
    fn pre_bind<'a>(
        &'a self,
        state: &'a CycleState,
        pod: &'a PodInfo,
        node_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Status> + Send + 'a>>;
}
```

- **Adaptive Parallelism:**
  - **Small clusters (`N <= 32`, including 3-node HA K3s):** `Filter` and `Score` execute **inline** on the scheduling thread, avoiding Rayon cross-thread wakeup latency (~15–25 µs) and keeping `NodeInfo` structs hot in L1/L2 cache.
  - **Large clusters (`N > 32`):** A dedicated Rayon thread pool (`parallelism = min(cores, 16)`) evaluates node chunks via `par_chunks`. An atomic feasible counter implements Kubernetes's `percentageOfNodesToScore` (`50 - N/125`, clamped `[5%, 100%]`) with a rotating `next_start_node_index` cursor for fair node sampling.
- **Zero-Alloc `CycleState`:** Instead of `HashMap<String, Box<dyn Any>>`, `CycleState` uses a pre-sized slot array indexed by plugin-registration `StateSlotId(usize)` (using `OnceLock` / typed `Box<dyn Any + Send + Sync>` slots allocated once per cycle only for active plugins).
- **Per-Plugin Normalization & Weighting:** `Score` writes into a flat `Vec<i64>` matrix (`plugins × feasible_nodes`), invokes each plugin's `normalize_score` independently to `[0..100]`, applies configured profile weights, and breaks ties deterministically via a rotating random offset (preventing hotspot bias on identical nodes).

### 2.4 Incremental Affinity, Topology, Volume, and DRA Indexes
- **Inter-Pod Affinity / Anti-Affinity:** `PreFilter` evaluates the incoming pod's terms once against `snapshot.pods_with_affinity` / all matching pods (using interned label indexes) and existing pods' terms against the incoming pod, producing a compact `FxHashMap<(TopoKeyId, TopoValId), i32>` delta table in `CycleState`. `Filter` and `Score` perform $O(1)$ map lookups per node.
- **TopologySpreadConstraints:** `PreFilter` computes per-constraint `(domain_val -> count)` and `min_match` once across topology-eligible nodes (honoring `nodeAffinityPolicy`, `nodeTaintsPolicy`, `matchLabelKeys`, and `minDomains`). `Filter` checks `count + 1 - min_match <= max_skew` in $O(C)$ per node, replacing Rusternetes's $O(N^2 P)$ scan.
- **VolumeBinding (`WaitForFirstConsumer`) & CSI:** Informer-indexed `PvIndex` (by `StorageClass` + `Available`), `PvcIndex`, `StorageClassIndex`, and `CsiNodeIndex`. `PreFilter` resolves unbound delayed PVCs; `Filter` matches candidate PVs and `allowedTopologies` + checks `CSINode` volume limits; `Reserve` claims the chosen PV in memory (rolled back on `Unreserve`); `PreBind` patches `volume.kubernetes.io/selected-node` and PV `claimRef` before `Bind`.
- **Dynamic Resource Allocation (DRA):** Informer-indexed `ResourceSlice`, `DeviceClass`, and `ResourceClaim` stores with an in-memory assumed-claim overlay. `PreFilter` compiles CEL device selectors once; `Filter` evaluates structured-parameter allocation against each node's available device pool; `Reserve` pins provisional allocations; `PreBind` writes `ResourceClaim.status.allocation` via optimistic RV CAS.

### 2.5 Optimistic Async Binding, Permit Registry, and Rollback
- After `Reserve` + `cache.assume_pod()`, `Permit` runs synchronously and returns `Approve`, `Wait(Duration)`, or `Deny`.
- Approved/Waiting pods are handed via a bounded Tokio channel to concurrent binding workers (`max_concurrent_binds = 64`), freeing the scheduling loop immediately to schedule the next pod.
- Waiting pods register in a `WaitingPodMap` (`DashMap<PodUid, WaitingPod>`) with a Tokio timeout; external triggers (e.g., gang-scheduling plugins) call `allow()`/`reject()`.
- Binding workers execute `WaitOnPermit` → `PreBind` → `Bind` (`POST .../pods/{name}/binding`) → `PostBind`. On any failure or timeout, deterministic rollback runs:
  1. Call `Unreserve` in reverse order across every plugin whose `Reserve` succeeded (rolling back in-memory PV claims, DRA device allocations, and custom plugin reservations).
  2. Call `cache.forget_pod(pod_uid)` to immediately revert the CoW `NodeInfo` resource/port/pod delta.
  3. Requeue the pod into `backoffQ` (for transient API/conflict errors) or `unschedulablePods` (for `Permit::Deny` / permanent constraint rejections).
  4. Dispatch an asynchronous `PodScheduled=False` status patch and coalesced `FailedScheduling` `Event` via a background rate-limited recorder (never blocking `schedule_one` or other binds).

### 2.6 Preemption Pipeline (`PostFilter`)
When `Filter` yields zero feasible nodes, `DefaultPreemption` runs without blocking unrelated cache updates:
1. **Eligibility Check:** Short-circuit immediately if `preemptionPolicy == Never` or no candidate nodes failed *only* due to preemptable plugins (`NodeResourcesFit`, `InterPodAffinity`, `PodTopologySpread`, `NodePorts`, `DynamicResources`).
2. **Parallel Dry-Run Simulation:** Over the immutable `CacheSnapshot`, clone only candidate `NodeInfo` entries (via `Arc::make_mut` on local scratch copies) and evaluate potential victims in parallel across candidate nodes using Rayon:
   - Remove all lower-priority pods (respecting system-critical priority `>= 2_000_000_000`) and run the *full* `Filter` plugin chain (not just CPU/memory checks as in Rusternetes's `advanced.rs:840-1089`).
   - Run PDB-aware reprieve pass: first attempt to reprieve PDB-violating pods (highest priority first), then non-PDB-violating pods (highest priority first), tracking exact PDB budget deltas.
3. **Nomination & Eviction:** Select the candidate node minimizing `(pdb_violations, max_victim_priority, sum_victim_priority, num_victims, earliest_start_time)`. Issue graceful `DELETE` calls (respecting `terminationGracePeriodSeconds`) with `DisruptionTarget=True` (`reason: PreemptionByScheduler`), patch `status.nominatedNodeName` on the preemptor, and register the nomination in `SchedulingQueue::nominated_pods` so lower-priority pods treat nominated resources as reserved during subsequent `Filter` cycles (eliminating the replacement-pod live-lock described in Rusternetes's `scheduler.rs:328-331`).

### 2.7 Dual Transport: In-Process Zero-Serialization vs. Standalone HA
A `ClusterTransport` trait abstracts API server communication:
- **`InProcessTransport` (Colocated Mode):** When embedded in an all-in-one RustKube control-plane binary, the scheduler subscribes directly to the API server's internal typed `broadcast`/`watch` ring of `Arc<KubeObject>` deltas (zero JSON/Protobuf decode, zero loopback sockets) and executes `Bind`, `PatchStatus`, `Evict`, and `PreBind` writes through the API server's in-process admission + storage handler (preserving RBAC, audit, RV concurrency checks, and watch fan-out).
- **`RemoteApiTransport` (Standalone HA Mode):** Standard Kubernetes List+Watch over HTTP/2 with Protobuf wire encoding (JSON fallback), watch bookmarks, and `coordination.k8s.io/v1` `Lease` leader election (fencing standby schedulers while keeping their informer caches warm for sub-second failover).

---

## 3. Kubernetes Compatibility Invariants

| Capability | Conformance Invariant Enforced in RustKube |
| :--- | :--- |
| **Scheduling Framework** | Full 11-point lifecycle (`QueueSort`, `PreFilter`, `Filter`, `PostFilter`, `PreScore`, `Score`+`NormalizeScore`, `Reserve`/`Unreserve`, `Permit`, `PreBind`, `Bind`, `PostBind`) + multi-profile `KubeSchedulerConfiguration` keyed by `spec.schedulerName`. |
| **Resources & Overhead** | Effective pod request = `max(sum(app) + sum(sidecars), max(init + prior_sidecars)) + overhead`; checks CPU, memory, ephemeral-storage, pods count, and all extended resources; tracks both `Pending` (bound) and `Running` non-terminal pods. |
| **Taints & Tolerations** | Exact `NoSchedule`/`NoExecute` hard filtering (`Equal`/`Exists`, wildcard key/effect) + `PreferNoSchedule` soft scoring via `TaintToleration` Score plugin. |
| **Affinity & Spread** | NodeAffinity (`In`/`NotIn`/`Exists`/`DoesNotExist`/`Gt`/`Lt`, `matchFields`), symmetric PodAffinity/AntiAffinity (`namespaces`, `namespaceSelector`, `matchLabelKeys`, `mismatchLabelKeys`), TopologySpreadConstraints (`DoNotSchedule`/`ScheduleAnyway`, `minDomains`, `nodeAffinityPolicy`, `nodeTaintsPolicy`). |
| **Priority & Preemption** | `PostFilter` (`DefaultPreemption`) honors `preemptionPolicy: Never`, system-critical protection, PodDisruptionBudgets (minimizing PDB violations first, then highest victim priority, then victim count), sets `status.nominatedNodeName`, emits `DisruptionTarget` condition on victims, and accounts for nominated pods in `Filter`/`Preemption` to avoid live-lock. |
| **Volumes & DRA** | `VolumeBinding` (`WaitForFirstConsumer`, `Immediate`, `StorageClass.allowedTopologies`), `NodeVolumeLimits` (`CSINode`), `VolumeZone`, and DRA `ResourceClaim`/`ResourceSlice`/`DeviceClass` structured-parameter allocation with rollback. |
| **Binding & Gates** | Strict `Binding` subresource creation (never mutating `spec.nodeName` via generic Pod PUT), `spec.schedulingGates` gating, `PodScheduled` condition transitions, and `Scheduled`/`FailedScheduling` Events. |

---

## 4. Performance Budget & Expected Gains

Measured against the 3-node HA K3s baseline (**27ms avg** scheduled bind, **0.11ms** unschedulable) and Rusternetes's direct-storage loop:

| Stage / Metric | Rusternetes (Direct Storage) | K3s Baseline (3-Node HA) | RustKube (Standalone HA) | RustKube (In-Process Mode) |
| :--- | :--- | :--- | :--- | :--- |
| **Snapshot Update** | 5–40 ms (full `list` pods/nodes) | ~0.05 ms | **< 2 µs** (delta `Arc` swap) | **< 1 µs** (delta `Arc` swap) |
| **PreFilter + Filter (3 nodes)** | 2–15 ms (re-parse + $O(N^2 P)$) | ~0.06 ms | **15–40 µs** (inline, zero-alloc) | **15–40 µs** (inline, zero-alloc) |
| **PreScore + Score + Norm (3 nodes)** | 1–10 ms | ~0.08 ms | **20–60 µs** (inline) | **20–60 µs** (inline) |
| **Unschedulable Fast-Fail** | 10–60 ms | **0.11 ms** | **0.04–0.08 ms** (sync + async status) | **0.03–0.06 ms** |
| **End-to-End Bind Latency (Avg)** | 30–120+ ms | **27 ms** | **4–12 ms** (HTTP/2 Protobuf + raft fsync) | **1.5–4 ms** (storage fsync bound) |
| **Sustained Throughput (500 nodes)** | < 20 pods/s | ~150–400 pods/s | **2,500–5,000 pods/s** (async bind + Rayon) | **5,000+ pods/s** |
| **Scheduler Memory Overhead** | Spikes on `Vec<Pod>` clones | ~80–150 MiB (Go GC heap) | **12–25 MiB** (no GC, interned keys) | **8–18 MiB** (shared `Arc<Pod>`) |

**Why RustKube beats K3s on modest hardware:** Zero Go GC pause spikes under pod churn, compact integer `NodeInfo` structs that fit in CPU cache lines, inline execution below 32 nodes (no goroutine/channel fan-out tax per node), and decoupled async binding so Raft/storage `fsync` latency never stalls `schedule_one` throughput.

---

## 5. Crate Boundaries, Key Dependencies & Risks/Trade-offs

### 5.1 Workspace Crate Boundaries
- **`rk-scheduler-framework`:** Extension-point traits (sync vs. async), `CycleState`, `Status`, `ClusterEventMask`, `QueueingHint`, `ProfileConfig`, `WaitingPod` handle. Zero storage or transport dependencies.
- **`rk-scheduler-cache`:** `ClusterCache`, `CacheSnapshot`, CoW `NodeInfo`, pre-parsed `PodInfo`, string interner, incremental topology/affinity/volume/DRA indexes, `assume_pod`/`forget_pod` lease manager.
- **`rk-scheduler-queue`:** Three-tier `SchedulingQueue` (`activeQ`, `backoffQ`, `unschedulablePods`), `QueueingHint` dispatcher, `SchedulingGates` filter, nominated-pod tracker.
- **`rk-scheduler-plugins`:** All standard K8s built-in plugins (`NodeResourcesFit`, `NodeUnschedulable`, `TaintToleration`, `NodeAffinity`, `InterPodAffinity`, `PodTopologySpread`, `NodePorts`, `VolumeBinding`, `NodeVolumeLimits`, `DynamicResources`, `DefaultPreemption`, `DefaultBinder`).
- **`rk-scheduler`:** Top-level orchestrator (`schedule_one` loop, Rayon pool, async Tokio bind worker pool), `ClusterTransport` (`InProcessTransport` + `RemoteApiTransport`), leader election, Prometheus metrics, and CLI binary.

### 5.2 Key Dependencies
- **`tokio`** (async I/O, timers, bounded channels, binding workers) & **`rayon`** (data-parallel Filter/Score above `N > 32` nodes).
- **`parking_lot`** (uncontended fast `RwLock`/`Mutex` for cache/queue), **`dashmap`** (`WaitingPodMap`), **`smallvec`** (stack-inline container/port/extended-resource lists), **`rustc-hash`** (`FxHashMap` for integer/interned-key hot lookups), **`lasso`** or custom arena interner (label/topology keys), **`cel-interpreter`** (DRA structured device expressions), **`metrics` + `tracing`**.

### 5.3 Risks & Trade-offs
1. **Parallel Dispatch Overhead on Small Clusters:** Unconditionally using Rayon on 3-node clusters adds ~20 µs of synchronization overhead per phase, regressing small-cluster latency. *Mitigation:* Adaptive threshold (`N <= 32` runs inline; configurable) benchmarked across 3, 50, and 500 nodes.
2. **Optimistic Assume Drift Under High Watch Lag:** If the API server watch stream lags behind high-rate async binds, `assume_pod` leases (30s) could expire prematurely and double-book a node. *Mitigation:* Bind success immediately marks the cache entry `bound_confirmed` (independent of watch arrival); watch confirmation is idempotent, and `NodeResourcesFit` validates against `resourceVersion` monotonicity.
3. **CoW Clone Amplification Under Heavy Pod Churn:** Cloning a `NodeInfo` containing 110 pods on every single assume/delete could copy `Vec<Arc<PodInfo>>` repeatedly. *Mitigation:* Store per-node pod sets in a persistent/chunked map or split `NodeInfo` into `HotNodeSummary` (resources, ports, counts—~256 bytes, cheap to CoW) and `Arc<NodePodSet>` (only cloned when pods join/leave).
4. **In-Process Mode Fault Isolation:** Sharing an address space with the API server risks scheduler CPU spikes or panics affecting API latency. *Mitigation:* Bound Rayon threads to a dedicated subset (`max(1, cores/2)`), catch plugin panics via `std::panic::catch_unwind`, and keep `RemoteApiTransport` as a first-class production default for multi-node HA clusters.
5. **DRA CEL Evaluation Cost:** Evaluating arbitrary CEL expressions in `DynamicResources` per node can dominate Filter time. *Mitigation:* Pre-compile CEL ASTs in `PreFilter` (cached by `DeviceClass`/`ResourceClaim` UID+RV) and short-circuit nodes lacking matching `ResourceSlice` driver/pool entries before invoking CEL.
