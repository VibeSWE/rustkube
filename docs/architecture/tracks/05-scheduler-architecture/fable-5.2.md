# Track 05 — High-Throughput Event-Driven Scheduler

- **Author:** Claude Fable 5.2 (architect 1 of 3)
- **Status:** Proposal
- **Depends on:** Track 02 (watch cache, in-process client), Track 03 (typed objects, CEL), Track 09 (CSI/volume objects)
- **Performance numbers in this RFC are design targets, not measurements**, except the K3s baseline (27 ms avg schedule, 0.11 ms unschedulable on the 3-node HA target cluster).

## 1. Summary

`rk-scheduler` is a from-scratch implementation of the Kubernetes Scheduling Framework. Its shape:

1. **One writer, many readers.** Informer events mutate an in-memory `ClusterCache`; each scheduling cycle reads an immutable `Snapshot` built from `Arc<NodeInfo>` entries. Nothing on the hot path touches storage or deserializes an object.
2. **Compile once at ingest.** Quantities, label selectors, tolerations and affinity terms are parsed and interned when an object arrives from the informer, never inside Filter/Score.
3. **Serial scheduling cycle, parallel across nodes, async binding cycle.** Exactly the upstream concurrency model, because that model *is* the compatibility contract for Reserve/assume semantics.
4. **Incremental indexes** for topology spread and inter-pod (anti-)affinity so PreFilter is O(matching domains), not O(all pods).
5. **One API seam** (`SchedulerApi`) with a remote implementation (HTTP/2 + protobuf) and an in-process implementation that shares `Arc<Pod>` with the API server's watch cache.

## 2. Lessons from Rusternetes

Source studied: `rusternetes/crates/scheduler/src` (5,9xx lines: `scheduler.rs`, `advanced.rs`, `framework.rs`, `plugins.rs`, `main.rs`, `lib.rs`).

| # | Observation | Where | Consequence for RustKube |
|---|---|---|---|
| L1 | Every pod attempt re-reads the world: `storage.get(pod)`, `storage.list(nodes)`, `storage.list(all pods)`, `load_priority_classes()` | `scheduler.rs:188,220,224,1064` | O(N+P) deserialization per pod, O(P²) for a burst. RustKube: zero reads per cycle; snapshot only. |
| L2 | The batch path re-lists all pods after every bind or preemption | `scheduler.rs:394,431,496` | Replace with *assume*: mutate the cache optimistically, confirm via informer. |
| L3 | Watch events carry only a key; a 2 s resync timer re-lists and re-enqueues all pending pods | `scheduler.rs:90-127,148`, `--interval` in `main.rs` | Unschedulable pods are retried by timer, not by cause. RustKube: QueueingHints decide which cluster events wake which pods. |
| L4 | Single worker over a generic controller `WorkQueue` with `requeue_rate_limited` | `scheduler.rs:77-145` | No priority ordering, no backoff/unschedulable split, no nominated-pod handling. Needs a purpose-built queue. |
| L5 | The Scheduling Framework exists but is dead code: `#[allow(dead_code)] mod framework; mod plugins;`, and `run_scheduling_cycle` has no caller. The live path is a hard-coded filter chain in `select_node` | `main.rs:2-5`, `framework.rs:424`, `scheduler.rs:568-770` | Two diverging implementations. RustKube: the framework runner is the only path; no built-in logic bypasses plugins. |
| L6 | Plugin traits are `#[async_trait]` for Filter/Score; `FrameworkHandle::new(all_pods.clone(), nodes.clone())` deep-clones the cluster per cycle; `CycleState` is `HashMap<String, Box<dyn Any>>` | `framework.rs:97-135,154,204,431` | A boxed future per (node × plugin), and a full copy per pod. RustKube: sync Filter/Score, `Arc` snapshot, typed slot-indexed state. |
| L7 | Quantities are parsed from strings inside the scoring loop | `advanced.rs:783,813`, `calculate_resource_score_with_pods` at `:536` | Parse once into `i64` milli-units at ingest. |
| L8 | Pod affinity ignores topology: `// TODO: Check if the pod is on a node with matching topology value` and `_topology_value` is unused | `advanced.rs:381-420` | Incorrect results, not just slow. Topology spread recomputes domain counts over all pods per node (`advanced.rs:1124+`): O(N·P). |
| L9 | Binding is a full-object `storage.update(pod)` with `nodeName` and status set together; events are `storage.create` inline | `scheduler.rs:791-940,560` | Bypasses the `pods/binding` subresource, admission, and audit. RustKube binds only through the API surface. |
| L10 | Preemption picks the first node that works, ignores PDBs, and the scheduler writes `phase=Failed` on victims itself | `scheduler.rs:949-1062`, `advanced.rs:840` | Upstream ranks candidates by a 5-step rule and deletes victims through the API. |
| L11 | DRA check does `storage.get(claim)` and `storage.list(slices)` per node inside the filter; claim templates are "treated as claim name" | `scheduler.rs:1196-1400` | I/O inside Filter; no allocation, no `reservedFor`. |
| L12 | No volume awareness at all (no PVC/PV/StorageClass/CSINode references in the crate) | whole crate | WaitForFirstConsumer cannot work. VolumeBinding is a first-class plugin here. |
| L13 | Leader election is an etcd lock key `/rusternetes/scheduler/leader` | `main.rs:63-66,150-166` | Not visible as a `Lease`. RustKube uses `coordination.k8s.io/v1` Leases. |

What Rusternetes gets right and we keep: one pod per cycle (`worker`, `scheduler.rs:131`), generic `Scheduler<S>` for test injection, optimistic-concurrency retry on pod writes, hostPort conflict semantics with wildcard IPs (`advanced.rs:429-528`), and its unit tests as seed cases for our conformance corpus.

## 3. First-Principles Architecture

```
 informers ──► ingest (compile+intern) ──► ClusterCache (single writer)
                     │                          │ dirty list (generation-ordered)
                     ▼                          ▼
              SchedulingQueue ──pop──► scheduling cycle (1 thread, serial)
              active/backoff/unsched     ├ Snapshot::refresh()   O(dirty nodes)
                     ▲                   ├ PreFilter → Filter ∥ → PostFilter
                     │ hints             ├ PreScore → Score ∥ → Normalize → select
                     │                   └ assume + Reserve + Permit
              cluster events                        │ spawn
                                                    ▼
                                    binding cycle (Tokio task per pod)
                                    WaitOnPermit → PreBind → Bind → PostBind
                                    failure ⇒ Unreserve (reverse) + forget + requeue
```

### 3.1 Ingest: compile and intern

The informer handler converts API objects into scheduler-native forms exactly once:

- `Sym(u32)`: interned label keys, values, namespaces, resource names, topology keys. Selector matching becomes integer comparison over sorted `Box<[(Sym, Sym)]>`.
- `PodInfo`: `Arc<Pod>` plus precomputed `ResourceVec` (requests incl. init containers, sidecars, overhead, pod-level resources), compiled required/preferred affinity terms, tolerations, host ports, PVC names, resource-claim refs, scheduling gates, priority, and a `SchedSig` hash of all scheduling-relevant fields.
- `ResourceVec`: fixed slots for cpu(milli)/memory/ephemeral-storage/pods plus `SmallVec<[(Sym, i64); 4]>` for extended resources.

### 3.2 ClusterCache and CoW snapshots

```rust
pub struct NodeInfo {
    pub node: Arc<Node>, pub labels: Labels, pub taints: Box<[Taint]>,
    pub allocatable: ResourceVec, pub requested: ResourceVec, pub non_zero_requested: ResourceVec,
    pub pods: Vec<Arc<PodInfo>>,                 // pointer copies on clone
    pub pods_with_affinity: Vec<Arc<PodInfo>>,
    pub pods_with_required_anti_affinity: Vec<Arc<PodInfo>>,
    pub used_ports: HostPortSet, pub pvc_refs: FxHashMap<PvcKey, u32>,
    pub image_states: ImageStates, pub generation: u64,
}
pub struct Snapshot { nodes: Vec<Arc<NodeInfo>>, by_name: FxHashMap<Sym, u32>,
                      have_affinity: Vec<u32>, have_anti_affinity: Vec<u32>, generation: u64 }
```

- The cache owns `Arc<NodeInfo>` per node. Mutation uses `Arc::make_mut`: if a snapshot still references the entry it is cloned (O(pods on that node) pointer copies), otherwise it is edited in place.
- `Snapshot::refresh` walks the cache's generation-ordered dirty list and swaps only changed `Arc`s. Cost is O(nodes changed since last cycle), typically 1 (the node just bound to). Node add/remove rebuilds the index vectors.
- The snapshot is immutable for the whole cycle and is shared by reference with Rayon workers and by `Arc` with preemption dry-runs. No locks are held during Filter/Score.
- **Assumed pods:** `assume(pod, node)` adds the pod to the `NodeInfo` immediately. The informer's bound-pod Add confirms it; bind failure calls `forget`. Assumed pods do not expire on a timer (upstream's current default), so a lost bind result cannot double-book a node.
- The cache lock is a single `parking_lot::Mutex` taken by the informer task and, briefly, by `refresh`/`assume`. It is never held across `.await`.

### 3.3 Incremental index tables

| Index | Key → value | Maintained on | Used by |
|---|---|---|---|
| `TopologyIndex` | `(topologyKey, value)` → node bitset | node add/update/delete | spread, affinity, VolumeZone |
| `SelectorCounts` | `(ns-set, selector, topologyKey)` → `value → count` | pod bind/delete/label change | PodTopologySpread, InterPodAffinity PreFilter |
| `AntiAffinityIndex` | `(topologyKey, value)` → existing pods' required anti-affinity terms | pod bind/delete | "existing pods reject incoming" check |
| `PodLabelIndex` | `(ns, key, value)` → pod set | pod add/delete/label change | seeding a new `SelectorCounts` entry, PDB matching |
| `NominatedIndex` | node → nominated pods | status updates, preemption | Filter "with nominated pods" double pass |

`SelectorCounts` entries are created lazily the first time a selector is seen (seeded from `PodLabelIndex`), refcounted by the pods that carry the constraint, and evicted by LRU when unreferenced. Entries are versioned with the cache generation; a cycle that sees a version newer than its snapshot falls back to the scan path. Correctness never depends on the index: a debug/CI mode recomputes by full scan and asserts equality.

Semantics that the counts must honor exactly: `minDomains`, `matchLabelKeys`, `nodeAffinityPolicy`, `nodeTaintsPolicy`, `namespaceSelector`, terminating pods excluded from spread counts, and the incoming pod counting toward its own domain.

### 3.4 SchedulingQueue

- **activeQ:** binary heap ordered by the QueueSort plugin (default `PrioritySort`: priority desc, then queue-entry timestamp asc).
- **backoffQ:** heap by expiry; per-pod exponential backoff 1 s → 10 s (configurable `podInitialBackoffSeconds`/`podMaxBackoffSeconds`); pods failing with an error (not unschedulable) use the same path.
- **unschedulablePods:** map keyed by UID, each entry storing the set of plugins that rejected it; flushed to active/backoff after `podMaxInUnschedulablePodsDuration` (5 min).
- **PreEnqueue** (scheduling gates) keeps gated pods out of activeQ entirely.
- **QueueingHints:** each plugin registers `(resource, action-mask) → fn(&PodInfo, old, new) -> Queue | Skip`. An event consults only the hints of plugins that rejected that pod. This replaces L3's timer resync.
- **In-flight tracking:** events arriving while a pod is mid-cycle are recorded and replayed against it when it fails, so a wake-up is never lost.
- `pop()` is an async wait on a `Notify`; there is no polling interval anywhere in the scheduler.

### 3.5 Framework and parallel plugin execution

```rust
pub trait FilterPlugin: Plugin {            // sync, called from Rayon workers
    fn filter(&self, cs: &CycleState, pod: &PodInfo, node: &NodeInfo) -> Status;
}
pub trait ScorePlugin: Plugin {
    fn score(&self, cs: &CycleState, pod: &PodInfo, node: &NodeInfo) -> i64;
    fn normalize(&self, _cs: &CycleState, _pod: &PodInfo, _scores: &mut [i64]) {}
}
#[async_trait] pub trait PreBindPlugin: Plugin { async fn pre_bind(&self, ...) -> Status; }
```

- **Sync on the hot path, async at the edges.** PreEnqueue, QueueSort, PreFilter, Filter, PreScore, Score, Reserve are synchronous and I/O-free. PostFilter, Permit(wait), PreBind, Bind, PostBind are async. A plugin that needs data registers an informer; it cannot issue reads during a cycle (the trait gives it no client).
- **CycleState** is `Box<[OnceLock<Box<dyn StateData>>]>` indexed by a dense plugin id assigned at registry build. Written in PreFilter/PreScore, read-only (`&`) during parallel phases. `StateData: Clone` supports preemption dry-runs.
- **Filter parallelism.** `nodes.par_iter()` on a dedicated Rayon pool with adaptive chunking. Below a threshold (default 64 nodes, tuned by benchmark) the loop runs inline: on the 3-node target, thread hand-off costs more than the work. Early termination via `AtomicUsize` once `numFeasibleNodesToFind` is reached, using upstream's formula (all nodes below 100; else `max(5%, 50 − N/125)%`, floor 100) and a rotating `next_start_index` for fairness.
- **PreFilterResult** node-name sets (e.g. `spec.nodeName`-style affinity, bound PV node affinity) shrink the candidate list before the parallel loop.
- **Score.** Per plugin, a contiguous `Vec<i64>` over feasible nodes (plugin-major layout so `normalize` is a slice op), clamp to `[0,100]`, multiply by weight, sum. Ties are broken by uniform reservoir sampling, as upstream.
- **Nominated pods.** Filter runs twice when higher/equal-priority pods are nominated to the node (with and without them), on a stack-local overlay `NodeInfo`, per upstream `RunFilterPluginsWithNominatedPods`.
- **Extenders** (HTTP `filter`/`prioritize`/`preempt`/`bind`) run after in-tree Filter/Score on the Tokio side; they are the only supported out-of-tree extension in v1.

### 3.6 Reserve, Permit, and the binding cycle

1. `cache.assume(pod, node)`; run Reserve plugins in order (VolumeBinding reserves PVs; DynamicResources reserves devices in memory).
2. Run Permit: `Allow`, `Deny`, or `Wait(timeout)`. Waiting pods sit in a `WaitingPods` map and are released by `allow`/`reject` from other plugins (gang scheduling).
3. The scheduling thread moves to the next pod immediately. A Tokio task runs WaitOnPermit → PreBind → Bind → PostBind.
4. **Rollback** on any failure after step 1: Unreserve in *reverse* registration order (idempotent by contract), `cache.forget`, clear waiting entry, record `FailedScheduling`, requeue through backoff with the in-flight events replayed. Rusternetes's `run_binding_cycle` unreserves in forward order and stops at the failing plugin (`framework.rs:569-580`); we follow upstream instead.
5. Bind is `POST /api/v1/namespaces/{ns}/pods/{name}/binding` carrying the pod UID as a precondition. A 409/404 means the pod changed or vanished: forget, do not retry blindly.
6. Bind concurrency is bounded by a semaphore (default 64 in flight) to cap API pressure; the scheduling thread keeps running against assumed state.

### 3.7 Default plugin set

`SchedulingGates`, `PrioritySort`, `NodeUnschedulable`, `NodeName`, `TaintToleration`, `NodeAffinity`, `NodePorts`, `NodeResourcesFit` (LeastAllocated / MostAllocated / RequestedToCapacityRatio), `NodeResourcesBalancedAllocation`, `VolumeRestrictions`, `NodeVolumeLimits`, `VolumeBinding`, `VolumeZone`, `PodTopologySpread` (incl. cluster default constraints), `InterPodAffinity`, `DynamicResources`, `DefaultPreemption`, `ImageLocality`, `DefaultBinder`. Names, default weights, and enablement match `KubeSchedulerConfiguration` v1 defaults so existing config files load unchanged.

- **DefaultPreemption:** skip if `preemptionPolicy: Never` or a prior nominated node still has terminating victims; dry-run candidates in parallel on cloned `NodeInfo`s using PreFilter `AddPod`/`RemovePod` extensions; reprieve victims PDB-violating first then by priority; rank candidates by (fewest PDB violations, lowest max victim priority, lowest priority sum, fewest victims, latest start time); patch `DisruptionTarget`, `DELETE` victims via API, patch `status.nominatedNodeName`.
- **VolumeBinding:** PreFilter classifies PVCs (bound / unbound-immediate ⇒ unschedulable / unbound-WFFC); Filter checks PV node affinity and finds matching PVs or provisionable topology (`allowedTopologies`, CSIStorageCapacity); Reserve assumes PV↔PVC in a volume cache; PreBind writes bindings and the `volume.kubernetes.io/selected-node` annotation, then waits (bounded by `bindTimeoutSeconds`) for the PV controller/provisioner.
- **DynamicResources:** informers on ResourceClaim, ResourceSlice, DeviceClass; structured-parameters allocator with compiled CEL selectors (shared CEL engine with Track 04); PreFilter resolves generated claim names from `status.resourceClaimStatuses`; Filter runs the allocator against in-memory slices; Reserve records the in-flight allocation; PreBind writes `status.allocation` and `reservedFor`; Unreserve reverts both.

### 3.8 In-process zero-serialization mode

```rust
#[async_trait] pub trait SchedulerApi: Send + Sync {
    fn informer<K: Resource>(&self) -> SharedInformer<K>;      // yields Arc<K>
    async fn bind(&self, b: Binding) -> Result<(), ApiError>;
    async fn patch_pod_status(&self, ...) -> Result<(), ApiError>;
    async fn delete_pod(&self, key: &PodKey, pre: Preconditions) -> Result<(), ApiError>;
    async fn update_claim_status(&self, ...); async fn patch_pvc(&self, ...);
    fn events(&self) -> &dyn EventRecorder;
}
```

- **`RemoteApi`:** HTTP/2, protobuf, watch with bookmarks and resourceVersion resume. Used when the scheduler is a separate process or for third-party API servers.
- **`InProcApi`:** subscribes to the Track 02 watch cache's typed broadcast and receives the same `Arc<Pod>` the API server holds (no encode, decode, or copy). Writes call the API server's registry handler directly as the `system:kube-scheduler` identity, so **authorization, admission, validation, resourceVersion checks, and audit still run**; only HTTP framing and serialization are skipped.
- The scheduler never sees `Storage`. That is a compile-time property: `rk-scheduler` does not depend on the storage crate (contrast `Cargo.toml` of the reference, which depends on `rusternetes-storage`).
- Leader election uses a `Lease` in `kube-system` in both modes; in-proc mode on an HA control plane still elects one active scheduler.

## 4. Kubernetes Compatibility Invariants

Each is enforced by a test, not by convention.

1. **Extension-point order:** PreEnqueue → QueueSort → PreFilter → Filter → PostFilter → PreScore → Score → NormalizeScore → Reserve → Permit → PreBind → Bind → PostBind; Unreserve in reverse on failure after Reserve.
2. **One pod per scheduling cycle**, evaluated against a snapshot that includes all previously assumed pods. Parallelism exists only across nodes within a cycle and across binding cycles.
3. **Feasibility parity:** for any (cluster state, pod), our feasible-node set equals kube-scheduler's with the same profile. Scoring must match per-plugin normalized scores; the final pick may differ only where upstream itself is random (tie-break, sampling start index).
4. **API-visible effects only through the API:** `pods/binding`, `pods/status` patch (`PodScheduled=False`, reason `Unschedulable` or `SchedulerError`), `nominatedNodeName`, victim `DELETE` with `DisruptionTarget`, PVC annotation, ResourceClaim status, `events.k8s.io/v1` `Scheduled`/`FailedScheduling` with upstream message format ("0/3 nodes are available: ...").
5. **Status codes:** `Success`, `Error`, `Unschedulable`, `UnschedulableAndUnresolvable`, `Wait`, `Skip`, `Pending` with upstream meaning. `UnschedulableAndUnresolvable` excludes the node from preemption; `Skip` from PreFilter/PreScore disables the paired Filter/Score.
6. **Config surface:** `kubescheduler.config.k8s.io/v1` profiles, per-profile plugin enable/disable/weights/args, `percentageOfNodesToScore`, `parallelism`, extenders, multiple `schedulerName`s in one process sharing one cache and queue.
7. **Respect foreign decisions:** pods with `spec.nodeName` set by others are accounted, never re-scheduled; pods for other schedulers are ignored but counted as node load.
8. **Metrics names** match upstream (`scheduler_schedule_attempts_total`, `scheduler_pod_scheduling_sli_duration_seconds`, `scheduler_framework_extension_point_duration_seconds`, `scheduler_pending_pods{queue=...}`, `scheduler_preemption_victims`) so existing dashboards work.

**Verification:** (a) upstream e2e `sig-scheduling` conformance; (b) a differential harness that replays recorded cluster states through both kube-scheduler and `rk-scheduler` and diffs feasible sets and per-plugin scores; (c) upstream plugin unit-test tables ported as data-driven fixtures; (d) index-vs-scan equality assertions under `proptest`-generated event streams; (e) `loom` models for assume/forget/confirm races.

## 5. Performance Budget and Expected Gains

Baseline interpretation: K3s's 27 ms is dominated by API round trips and datastore commits, not by Filter/Score on 3 nodes; its 0.11 ms unschedulable figure shows the in-memory algorithm cost is already small. Gains on the target cluster therefore come from removing hops, not from Rayon.

**3-node HA cluster, colocated (in-proc) mode — per pod:**

| Stage | Budget | Notes |
|---|---|---|
| Watch event → `PodInfo` compiled, in activeQ | ≤ 20 µs | no decode; intern + compile |
| Pop → snapshot refresh | ≤ 2 µs | 1 dirty node typical |
| PreFilter → Filter → Score → select (inline, 3 nodes) | ≤ 30 µs | no allocation on the common path |
| Assume + Reserve + Permit | ≤ 5 µs | |
| Bind (in-proc handler → consensus commit) | Track 01 commit latency | off the scheduling thread; the dominant term |
| **Scheduler-attributable latency (excl. commit)** | **≤ 100 µs p50, ≤ 500 µs p99** | |
| **Pod created → bound, end to end** | **≤ 5 ms p50** (assumes ≤ 3 ms HA commit) | vs 27 ms baseline: ≥ 5× target |
| Unschedulable decision | ≤ 50 µs | vs 0.11 ms; status patch is async |

**Scale targets (remote or in-proc), 5,000 nodes / 150,000 pods:**

| Metric | Target |
|---|---|
| Scheduling-cycle p99, plain pods | ≤ 2 ms |
| Scheduling-cycle p99, required anti-affinity + spread | ≤ 5 ms (indexed path) |
| Sustained throughput | ≥ 1,000 pods/s, bind-limited beyond that |
| Scheduler RSS | ≤ 1.5 GiB (≈ 2 KiB/pod compiled + shared `Arc<Pod>` in-proc) |
| Cold start to first decision | ≤ 2 s after informer sync |

**Where the gain comes from, versus Rusternetes's design:** L1/L2 removal turns O(N+P) deserialization per pod into O(1) snapshot refresh; L3 removal eliminates the 2 s worst-case wake-up and the periodic full re-list; L6/L7 removal eliminates per-(node×plugin) heap allocation and string parsing; L8 fix turns O(N·P) spread/affinity into O(domains).

**Benchmark plan:** `criterion` micro-benches per plugin; a port of upstream `scheduler_perf` workloads (SchedulingBasic, PodAntiAffinity, TopologySpreading, Preemption, DRA) against a fake `SchedulerApi`; an end-to-end latency probe on the real 3-node cluster reproducing the 27 ms / 0.11 ms measurement method. CI fails on > 10% regression of cycle p99.

## 6. Crate Boundaries

| Crate | Contents | Must not depend on |
|---|---|---|
| `rk-sched-framework` | plugin traits, `Status`, `CycleState`, `PodInfo`/`NodeInfo`/`Snapshot`, interner, `SchedulerApi` trait | tokio runtime, storage, HTTP |
| `rk-sched-cache` | `ClusterCache`, assume/forget, index tables, volume and DRA sub-caches | HTTP, storage |
| `rk-sched-queue` | active/backoff/unschedulable, hints, nominator, in-flight tracking | plugins |
| `rk-sched-plugins` | all in-tree plugins, preemption evaluator, DRA allocator | storage |
| `rk-sched-config` | `KubeSchedulerConfiguration` v1 types, defaulting, validation, profile → registry | — |
| `rk-scheduler` | runner (cycle loop, binding tasks), `RemoteApi`, leader election, metrics, `kube-scheduler`-compatible binary and flags | storage |
| `rk-apiserver` (Track 02) | provides `InProcApi` behind feature `inproc-clients` | scheduler internals |

**Key dependencies:** `tokio` (I/O, binding tasks), `rayon` (dedicated pool, sized by `parallelism`, default 16), `parking_lot`, `rustc-hash`, `smallvec`, `lasso` (interning), `fixedbitset` or `roaring` (node sets), `arc-swap` (config/profile hot swap), `prometheus-client`, `async-trait` (edge traits only), CEL engine from Track 03/04; dev: `criterion`, `proptest`, `loom`.

## 7. Risks and Trade-offs

| Risk / trade-off | Position |
|---|---|
| Incremental indexes can drift from truth (the classic cause of upstream's removed equivalence cache) | Indexes are derived only from cache mutations under the cache lock, versioned, and scan-verified in CI and behind a runtime `--verify-indexes` flag. Scan path stays as permanent fallback. |
| Serial scheduling cycle caps throughput at one core for cycle logic | Deliberate: it is what makes assume/Reserve race-free and upstream-compatible. At ≤ 100 µs/cycle the cap is ~10k pods/s, far above bind capacity. Batching identical pods by `SchedSig` is a later, flag-gated optimization that must pass the differential harness. |
| Rayon and Tokio in one process | Separate pools; the scheduling thread is a dedicated OS thread that blocks on Rayon and never runs on a Tokio worker. Inline path for small clusters avoids hand-off entirely. |
| Sync, I/O-free Filter/Score forbids plugins that call out | Intentional. Extenders cover the call-out case at a known cost. A WASM plugin host is deferred, not designed here. |
| In-proc mode couples scheduler failure to the API server process | Panics are caught at the cycle boundary (`catch_unwind`), the pod is requeued with `SchedulerError`. Operators can run the remote mode for isolation; behavior is identical by construction (same trait). |
| Shared `Arc<Pod>` in-proc means a bug could alias mutable state | API objects are immutable after publication from the watch cache (Track 02 invariant); scheduler-side state lives in `PodInfo`, never in the `Pod`. |
| Interner grows without bound under label churn | Per-epoch interner with rebuild on a size threshold during a queue-idle window; `Sym` never crosses the crate's public API as a stable id. |
| DRA and VolumeBinding track fast-moving upstream APIs | Pin a target Kubernetes minor per RustKube release; feature gates mirror upstream names; the allocator is isolated in its own module with upstream's test vectors. |
| Score parity is hard to prove (floating-point and integer rounding in upstream) | Port arithmetic literally (same integer widths, same rounding points) rather than re-deriving formulas; differential harness diffs per-plugin scores, not just the final node. |
| Performance targets are unmeasured | Milestone 1 is the cache + queue + NodeResourcesFit on the benchmark harness, specifically to validate §5 before the remaining plugins are built. |

## 8. Delivery Order

1. `framework` + `cache` + `queue` with `NodeResourcesFit`, `NodeName`, `NodeUnschedulable`, `TaintToleration`, `DefaultBinder`; fake API; benchmark harness. Validate §5 budgets.
2. `NodeAffinity`, `NodePorts`, `PodTopologySpread`, `InterPodAffinity` with index tables and scan-verification; differential harness.
3. `DefaultPreemption` with PDBs and nominator; QueueingHints for all plugins.
4. `VolumeBinding`, `VolumeZone`, `VolumeRestrictions`, `NodeVolumeLimits` (needs Track 09 objects).
5. `DynamicResources` (needs CEL); extenders; multi-profile config.
6. `InProcApi` with Track 02; real-cluster latency probe against the 27 ms baseline; `sig-scheduling` conformance.
