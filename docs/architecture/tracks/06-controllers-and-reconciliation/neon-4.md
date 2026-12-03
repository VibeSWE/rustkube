# Track 06 RFC: Controller Manager, Informers & Reconciliation Runtime

**Author:** Architect (Gemini 4 Neon)  
**Target Subsystem:** `rustkube-informer`, `rustkube-workqueue`, `rustkube-controller-runtime`, `rustkube-controllers`  
**Status:** Architecture Proposal

---

## 1. Problem Statement & Lessons from Rusternetes

Baseline profiling of K3s shows **4,450–7,599 goroutines per node** and **13.1 MB/s of Go heap allocations** across a 3-node cluster even at **2.6 API req/s**—driven primarily by redundant informer deserialization, unshared watches, GC write-barrier churn, and polling/status-update feedback loops.

Inspecting `rusternetes (https://github.com/calfonso/rusternetes)` reveals both subtle Kubernetes edge cases worth preserving and structural anti-patterns RustKube must eliminate from day one:

| Area | Rusternetes Implementation (File & Lines) | Architectural Defect |
| :--- | :--- | :--- |
| **Unshared Watches** | 31 controllers open **43 independent `storage.watch()` streams** (`deployment.rs:97-111`, `endpointslice.rs:65-88`, `node.rs:69`, `taint_eviction.rs:36`) | Duplicates watch fan-out and JSON deserialization (e.g., `pods` watched 8+ times independently). |
| **API Server Bypass** | All controllers take `Arc<S: Storage>` (`lib.rs:34`, `garbage_collector.rs:538` `update_raw`) | Bypasses RBAC, admission webhooks, defaulting, subresource separation, and remote split-plane deployment. |
| **Idle Polling Storms** | 5s–30s `resync.tick()` calls `enqueue_all()` -> `storage.list()` + per-key `storage.get()` (`deployment.rs:124-200`, `hpa.rs:49-113`) | Continuous storage reads and full serde deserialization even at zero cluster mutation rate. |
| **Missing Cache & Indexes** | No local cache/tombstones: child delete triggers namespace-wide `list()` (`deployment.rs:245-258`, `endpointslice.rs:194-200`); `taint_eviction.rs:144-153` lists *all cluster pods* on every node event | $O(N_{\text{cluster}})$ I/O per event; loses pre-delete labels/ownerRefs needed for targeted fan-out. |
| **Polling Garbage Collector** | `garbage_collector.rs:68-239` polls 28 hardcoded types every 5s (misses CRDs); `delete_dependents_foreground` (`:568`) and `orphan_dependents` (`:661`) re-run `get_all_resources()` per deleting object; `foregroundDeletion` removed before dependents vanish (`:465-470`); `detect_cycles` (`:778-830`) only logs a warning | $O(N \cdot R)$ full-cluster scans, broken foreground deletion semantics, no CRD GC, unsafe on owner cycles. |
| **Workqueue Leaks & Hacks** | `crates/storage/src/workqueue.rs`: linear $O(D)$ scan of `delayed: HashMap<String, Instant>` (`:185-214`); `last_dequeued` never pruned (`:85, 203`); hardcoded `MIN_REPROCESS_INTERVAL = 200ms` (`:94, 249-260`); single worker per controller; no global token-bucket limiter | Unbounded memory leak for ephemeral Pods/Jobs; 200ms latency tax to mask missing status-diff and `Expectations`. |
| **Unsafe Leader Election & Shutdown** | `main.rs:222-250` (`spawn_controller!`) checks `is_leader()` only *after* infinite `run()` exits; `crates/common/src/leader_election.rs` uses raw `etcd_client` leases; `lib.rs:293` drops 31+ detached tasks on `ctrl_c()` | Guaranteed split-brain on lease expiry; incompatible with SQLite/Raft and K8s `Lease` tooling; ungraceful worker abort. |

**Rusternetes patterns worth preserving:** `ResolveFenceposts` rounding (`deployment.rs:22-63`), Kubernetes-to-cron DoW normalization (`cronjob.rs:21-82`), separating Namespace deletion from GC (`garbage_collector.rs:140-159`), and live owner re-verification prior to orphan deletion (`garbage_collector.rs:374-450`).

---

## 2. First-Principles Architecture

```
                     ┌────────────────────────────────────────────────────────┐
                     │      Transport Layer (InProcess or Remote HTTP/2)      │
                     │  WatchSource (List+Watch+Bookmarks) │ MutationClient   │
                     └──────────────────┬──────────────────┴────────▲─────────┘
                                        │ 1 watch / GVR             │ Typed CRUD/Patch
                                        ▼                           │ (Admission+RV CAS)
┌───────────────────────────────────────────────────────────────────┴───────────────────┐
│                      SharedInformerFactory (Zero-Copy Arc<T>)                         │
│  Reflector[GVR] ──► IndexerStore<T> (Primary Map + Secondary Indexes + Tombstones)    │
│                        │ event fan-out (Arc<T> refcount bump only)                    │
└────────────────────────┼──────────────────────────────────────────────────────────────┘
                         ▼
┌───────────────────────────────────────────────────────────────────────────────────────┐
│              ControllerManager (Lease Leader Election + LeaderEpoch + Cancel)         │
│  ┌─────────────────────┐    ┌───────────────────────────┐    ┌─────────────────────┐  │
│  │ EventHandler / Map  │───►│ WorkQueue<ObjectKey>      │───►│ Bounded Worker Pool │  │
│  │ (Owner/Selector Idx)│    │ (BinaryHeap + MaxOf RL +  │    │ (RAII WorkGuard +   │  │
│  └─────────────────────┘    │  ControllerExpectations)  │    │  Action::Requeue)   │  │
│                             └───────────────────────────┘    └─────────────────────┘  │
└───────────────────────────────────────────────────────────────────────────────────────┘
```

### 2.1 Shared Informer & Reflector Cache (`rustkube-informer`)
- **Single Reflector per GVR:** `SharedInformerFactory` owns at most one `Reflector<T>` per `GroupVersionResource` (plus one shared `MetadataInformer` per discoverable GVR for GC/Namespace). Controllers register event handlers and secondary indexers against the shared factory before `factory.start(cancel)`.
- **Zero-Copy `Arc<T>` Store (`IndexerStore<T>`):** Objects are stored as immutable `Arc<T>` inside a namespace-sharded map (`[RwLock<Shard<T>>; 16]` using `parking_lot::RwLock`). Reads acquire a brief shard read lock and clone only the `Arc` pointer—zero struct clones and zero JSON parsing. Writes construct a new `Arc<T>` and update primary + secondary indexes atomically.
- **Secondary Indexes:** Declarative `IndexFn<T>: Fn(&T, &mut SmallVec<[IndexKey; 4]>)` registered at startup and maintained incrementally on Add/Update/Delete:
  - `by_namespace`: `Namespace -> Set<ObjectKey>` (O(1) namespace listing)
  - `by_owner_uid`: `Uid -> Set<ObjectKey>` (O(1) Deployment->RS, RS->Pod, Job->Pod lookup)
  - `pod_by_node_name`: `NodeName -> Set<ObjectKey>` (O(matched) for Taint/Node/DaemonSet)
  - `pvc_by_volume`: `PvName -> ObjectKey` (O(1) PV binder)
- **Watch Protocol & Tombstones:** Reflectors support `sendInitialEvents=true` (KEP-3157 WatchList) with fallback to paginated `List(limit=500)` + `Watch(resourceVersion, allowWatchBookmarks=true)`. Bookmarks advance the `AtomicU64` resourceVersion without waking controllers. On `410 Gone`, the reflector re-lists into a staging store, diffs against live keys, and emits `Deleted(Tombstone(Arc<T>))` for vanished objects—preserving pre-delete labels and `ownerReferences` so `EndpointSlice` and `Deployment` never fall back to namespace scans.
- **No Idle Resync Polling:** Cache sync completion is signaled via `tokio::sync::watch::Sender<bool>` (`wait_for_cache_sync`). Controllers do **not** periodically re-list storage; time-driven controllers (`CronJob`, `NodeLifecycle`, `TTL`, `HPA`, `TaintEviction`) use `ReconcileAction::RequeueAfter(Duration)` backed by the workqueue's timer heap.

```rust
pub struct IndexerStore<T: Resource + Send + Sync + 'static> {
    shards: [parking_lot::RwLock<StoreShard<T>>; 16], // hashed by ObjectKey
    indexes: Vec<(&'static str, IndexFn<T>)>,         // immutable post-start
    last_rv: AtomicU64,
}
impl<T: Resource + Send + Sync + 'static> IndexerStore<T> {
    pub fn get(&self, key: &ObjectKey) -> Option<Arc<T>>;
    pub fn by_index(&self, index: &str, value: &str) -> SmallVec<[Arc<T>; 8]>;
    pub fn list_namespace(&self, ns: &str) -> Vec<Arc<T>>;
}
```

### 2.2 Dual Transport Abstraction
- **`WatchSource` & `MutationClient` Traits:** Decouple controller logic from wire protocol while preserving 100% API server semantics in both deployment modes:
  1. **`InProcessTransport` (All-in-One / Single-Binary Mode):** Subscribes directly to the API server's in-process watch-cache ring buffer, receiving pre-decoded `Arc<T>` objects directly (zero TCP, zero TLS, zero protobuf/JSON decode). Writes invoke the API server's in-process handler stack (authn as `system:serviceaccount:kube-system:<controller>`, authz, defaulting, admission webhooks, validation, etcd/SQLite CAS) so no API invariant is ever bypassed.
  2. **`RemoteApiTransport` (Split-Plane HA Mode):** Standard Kubernetes HTTP/2 client (`hyper`/`tonic`) preferring `application/vnd.kubernetes.protobuf` for core types and JSON for CRDs, with client-side QPS/burst throttling and transparent watch reconnect.

```rust
#[async_trait]
pub trait WatchSource<T: Resource>: Send + Sync {
    async fn list_page(&self, opts: ListOptions) -> Result<ListPage<Arc<T>>>;
    async fn watch(&self, rv: u64, bookmarks: bool) -> Result<BoxStream<'static, Result<WatchEvent<Arc<T>>>>>;
}
#[async_trait]
pub trait MutationClient: Send + Sync {
    async fn create<T: Resource>(&self, ctx: &ReconcileCtx, obj: &T) -> Result<Arc<T>>;
    async fn patch<T: Resource>(&self, ctx: &ReconcileCtx, key: &ObjectKey, subresource: Option<&str>, patch: Patch) -> Result<Arc<T>>;
    async fn delete(&self, ctx: &ReconcileCtx, gvr: &Gvr, key: &ObjectKey, opts: DeleteOptions) -> Result<()>;
}
```

### 2.3 Deduplicating Rate-Limited Workqueue (`rustkube-workqueue`)
- **Typed Compact Keys:** `ObjectKey { ns: Option<CompactString>, name: CompactString }` (stack-inline up to 24 bytes, zero heap allocation for most K8s names, `Eq + Hash` without `'/'` string parsing).
- **State Machine & RAII Guard:** Backed by `parking_lot::Mutex<QueueState<K>>` (never held across `.await`) + `tokio::sync::Notify`:
  - `queue: VecDeque<K>`, `dirty: HashSet<K>`, `processing: HashSet<K>` guarantee at-most-one concurrent worker per key and lossless coalescing of bursts while a key is in flight.
  - `delayed: BinaryHeap<Reverse<(Instant, u64, K)>>` + `delayed_index: HashMap<K, Instant>` yields $O(\log D)$ timer promotion (replacing Rusternetes's $O(D)$ scan and unbounded `last_dequeued` map).
  - `get()` returns `Option<WorkGuard<K>>`; `Drop` guarantees `done(key)` executes even on task cancellation or panic, preventing wedged keys.
- **Composite Rate Limiter:** Matches `client-go`'s `DefaultControllerRateLimiter`: `MaxOf(ItemExponentialFailureRateLimiter { base: 5ms, max: 1000s }, TokenBucketRateLimiter { qps: 10.0, burst: 100 })`.
- **`ControllerExpectations`:** Tracks pending creates/deletes per controller key with a 5-minute TTL. When `ReplicaSetController` creates $k$ pods, it records `expect_creations(key, k)` and decrements on informer `Add` events; reconciles skip redundant creates until expectations are satisfied—eliminating Rusternetes's 200ms cooldown hack while guaranteeing fast convergence.

```rust
pub struct WorkQueue<K: Eq + Hash + Clone + Send + Sync + 'static> {
    state: Arc<parking_lot::Mutex<QueueState<K>>>, // queue, dirty, processing, BinaryHeap<Reverse<Delayed<K>>>
    notify: Arc<tokio::sync::Notify>,
    limiter: Arc<dyn RateLimiter<K>>,              // MaxOf(Exponential(5ms..1000s), TokenBucket(10/s, 100))
}
pub struct WorkGuard<K: Eq + Hash + Clone + Send + Sync + 'static> { /* Drop calls state.done(&key) */ }
```

### 2.4 Structured Concurrency & Lease Leader Election
- **Controller Trait & Runtime:**
  ```rust
  #[async_trait]
  pub trait Controller: Send + Sync + 'static {
      fn name(&self) -> &'static str;
      fn workers(&self) -> usize { 2 }
      fn register_informers(&self, factory: &SharedInformerFactory, queue: WorkQueue<ObjectKey>);
      async fn reconcile(&self, ctx: &ReconcileCtx, key: &ObjectKey) -> Result<ReconcileAction>;
  }
  pub enum ReconcileAction { Done, RequeueAfter(Duration) }
  ```
- **Lifecycle & Graceful Shutdown:** `ControllerManager` manages a root `CancellationToken` and `tokio_util::task::TaskTracker`. Reflectors warm and stay alive across leadership transitions (warm standby failover); controller worker pools run under a **leader-scoped child `CancellationToken`**. On SIGTERM or leader loss: cancel child token -> `queue.shutdown_with_drain(Duration::from_secs(10))` -> await all workers via `TaskTracker::wait()` -> release Lease (`leaseDurationSeconds = 0` or identity clear).
- **Lease-Based Leader Election with Fencing:**
  - Uses standard `coordination.k8s.io/v1` `Lease` (`kube-system/kube-controller-manager`) via `resourceVersion` CAS (`leaseDuration: 15s`, `renewDeadline: 10s`, `retryPeriod: 2s`).
  - Tracks lease expiry using **monotonic `tokio::time::Instant`** from the moment an unchanged `Lease` record is observed (immune to node wall-clock skew).
  - Each acquired leadership term assigns a monotonic `LeaderEpoch { transitions: i32, resource_version: u64 }` carried in `ReconcileCtx`. If renewal fails past `renewDeadline`, `leader_cancel.cancel()` fires *immediately* (5s safety margin before `leaseDuration` expires), aborting in-flight reconciles and rejecting stale in-process writes via epoch fencing.

### 2.5 Cycle-Safe Event-Driven Garbage Collector
- **Dynamic Metadata Informers:** Periodically polls API discovery (every 30s or on CRD watch events) and spawns/stops lightweight `MetadataInformer` reflectors (`PartialObjectMetadata` only—skips `spec`/`status` payloads) for every deletable GVR, including arbitrary CRDs.
- **Incremental Dependency Graph:** `DependencyGraph` maintains `HashMap<Uid, Arc<RwLock<GraphNode>>>` (with `identity`, `owners: SmallVec<[OwnerReference; 2]>`, `dependents: HashSet<Uid>`, `deleting_dependents`, `being_deleted`) fed by an ordered `graph_changes` MPSC queue. Two workqueues (`attempt_to_delete`, `attempt_to_orphan`, 20 workers) drive all API mutations.
- **Cycle Safety & Propagation Invariants:**
  - Every graph traversal (`classify_dependents`, foreground blocker collection, cycle inspection) maintains a per-walk `visited: HashSet<Uid>` and detects strongly connected components / self-references. If all remaining owners of a cycle carry `deletionTimestamp`, cyclic `blockOwnerDeletion` edges are broken so `foregroundDeletion` cannot deadlock.
  - **Foreground:** Adds `foregroundDeletion` finalizer, issues `Delete(Background)` on all dependents with `blockOwnerDeletion: true` (skipping dependents that retain another live owner), and removes `foregroundDeletion` **only** once the graph observes zero remaining blocking dependents (re-verified against the API server if uncertain).
  - **Orphan:** Patches dependents to strip only the dying owner's UID before removing the `orphan` finalizer.
  - **Background / Orphan Sweep:** Before deleting any node whose owners appear absent from the graph, re-fetches each owner from `MutationClient` by GVR+NS+Name and checks UID match—eliminating cache-lag false deletions.

```
[MetadataInformer(*)] ─► graph_changes (MPSC) ─► DependencyGraph (Uid -> Node)
                                                    ├─► attempt_to_delete (20 workers, cycle-safe)
                                                    └─► attempt_to_orphan (20 workers)
```

---

## 3. Kubernetes Compatibility Invariants

All controller mutations obey: (1) **status subresource isolation** (`/status` updates never increment `metadata.generation`), (2) **semantic deep-equal diffing** prior to `PUT`/`PATCH` (suppresses no-op writes and watch feedback loops), (3) **optimistic concurrency** (`409 Conflict` re-enqueues without logging errors), and (4) **controllerRef exclusivity** (a resource has at most one `ownerReferences[i].controller == true`).

| Controller Group | Non-Negotiable K8s Semantic Invariants |
| :--- | :--- |
| **Deployment / ReplicaSet** | `ResolveFenceposts` (`maxSurge` ceil, `maxUnavailable` floor, 0/0->1); FNV-32a `pod-template-hash` (safe-encoded); revision annotations; `paused` & `progressDeadlineSeconds`; RS `ControllerExpectations`, `minReadySeconds`, adoption/release on label change. |
| **StatefulSet / DaemonSet** | Ordered ordinal `0..N-1` creation & reverse teardown (`OrderedReady`) vs `Parallel`; `ControllerRevision` history; PVC retention policy; DS node-affinity + taint toleration checks + `RollingUpdate`/`OnDelete` surges. |
| **Job / CronJob** | `completions`, `parallelism`, `Indexed` completion index, `backoffLimit`, `podFailurePolicy`, `ttlSecondsAfterFinished`; CronJob exact next-schedule `RequeueAfter`, `concurrencyPolicy` (`Allow`/`Forbid`/`Replace`), `startingDeadlineSeconds`, IANA `timeZone`. |
| **HPA / EndpointSlice** | HPA `v2` `/scale` subresource, 10% tolerance band, scale-up/down stabilization windows; EndpointSlice max 100 endpoints/slice, `FindPort` per-pod containerPort mapping, `terminating`/`serving`/`ready` conditions, selectorless `Endpoints` mirroring. |
| **Namespace / GC** | `NamespacedResourcesDeleter` uses dynamic discovery, respects resource finalizers, maintains `NamespaceFinalizersRemaining`/`NamespaceContentRemaining` conditions, strips `kubernetes` finalizer only when empty; creates `kube-root-ca.crt` ConfigMap. |
| **Node Lifecycle / Taints** | Monitors `coordination.k8s.io/v1` Node `Lease` + `NodeStatus` heartbeats (`node-monitor-grace-period=40s`, startup grace 60s); zone-aware eviction rate-limiting (unhealthy zone throttling); `NoExecute` taint `tolerationSeconds` scheduled via timer heap (zero polling). |
| **ServiceAccount / CSR** | Auto-creates `default` SA per namespace; legacy `kubernetes.io/service-account-token` Secret controller alongside bound `TokenRequest` support; CSR approval/denial condition transitions and signer-scoped X.509 issuance (`kube-apiserver-client`, `kubelet-serving`). |

---

## 4. Performance Budget & Expected Gains

| Metric (3-Node Cluster, 1,000 Pods, 2.6 API req/s) | K3s Baseline | Rusternetes Reference | RustKube Target | Mechanism |
| :--- | :---: | :---: | :---: | :--- |
| **Tasks / Goroutines (controller-manager)** | 4,450–7,599 / node (whole node) | ~65+ detached tasks + 43 watches | **≤ 75 Tokio tasks** (~20 reflectors + bounded pools) | Shared informer factory; single watch/GVR; no per-item timers |
| **Heap Allocation Churn (idle / 2.6 req/s)** | 13.1 MB/s (cluster) | High (5s–30s full JSON `list`+`get`) | **< 100 KB/s** (>100× reduction) | In-process `Arc<T>` watch sharing; zero idle resync; `CompactString` |
| **Idle Storage / API QPS** | ~2–5 req/s | ~15–40 list/get ops/s | **≤ 0.5 req/s** (Leader Lease renew only) | Event-driven watches + WatchBookmarks + `RequeueAfter` |
| **Controller-Manager RSS (1,000 Pods)** | ~180–300 MiB (shared Go heap) | Unbounded (`last_dequeued` leak) | **< 25 MiB** | Single `Arc<T>` object instance shared across all controllers + metadata-only GC cache |
| **Reconcile Latency (p99, Event -> Write)** | 15–60 ms | 50–5,000 ms (200ms hack / 5s GC poll) | **< 5 ms** (in-process) / **< 20 ms** (remote) | Lock-free `Arc` fan-out; `BinaryHeap` queue; `ControllerExpectations` |

---

## 5. Crate Boundaries, Key Dependencies & Risks

### 5.1 Workspace Crate Layout
- **`rustkube-informer`**: `SharedInformerFactory`, `Reflector<T>`, `IndexerStore<T>`, `MetadataInformer`, `WatchSource` trait (`InProcessWatchSource`, `RemoteWatchSource`). Depends only on `rustkube-apimachinery` (Track 03).
- **`rustkube-workqueue`**: `WorkQueue<K>`, `WorkGuard<K>`, `RateLimiter` (`Exponential`, `TokenBucket`, `MaxOf`), `ControllerExpectations`. Pure async primitives; zero K8s type dependencies.
- **`rustkube-controller-runtime`**: `Controller` trait, `ControllerManager`, `ReconcileCtx`, `MutationClient` trait, `LeaseLeaderElector` + `LeaderEpoch`, OpenTelemetry/Prometheus instrumentation.
- **`rustkube-controllers`**: Stateless controller implementations (`workloads/`, `gc/`, `namespace/`, `node/`, `networking/`, `autoscaling/`, `security/`), each unit-testable with an in-memory mock `IndexerStore` + `MutationClient`.
- **`rustkube-controller-manager` (bin + lib)**: Standalone HA binary (`RemoteApiTransport` + leader election) and embeddable `run_in_process()` entrypoint for single-binary `rustkube` (`InProcessTransport`).

### 5.2 Key Dependencies
- `tokio` + `tokio-util` (`CancellationToken`, `TaskTracker`) — structured concurrency & deterministic cancellation.
- `parking_lot` — non-poisoning, cache-line-friendly `RwLock`/`Mutex` for nanosecond critical sections.
- `compact_str`, `smallvec`, `hashbrown` — stack-inlined `ObjectKey`s, owner lists, and low-overhead hash maps.
- `croner` + `chrono-tz` — POSIX/K8s CronJob schedule evaluation with IANA timezone support.
- `hyper` / `tonic` — HTTP/2 multiplexed `RemoteApiTransport` with protobuf decoding.
- `tracing` + `prometheus-client` — `workqueue_depth`, `workqueue_queue_duration_seconds`, `reconcile_duration_seconds` metrics.

### 5.3 Risks & Trade-offs
1. **In-Process `Arc<T>` Cache Integrity:** Sharing `Arc<T>` directly from the API server cache risks accidental mutation if interior mutability ever creeps into resource types. *Mitigation:* Enforce immutable generated API types (no `Cell`/`RefCell`/`Mutex` inside resources); mutations clone via `Arc::make_mut` into a write DTO before invoking the API server pipeline.
2. **Typed vs. Dynamic Informer Dual-Tier:** Core controllers want zero-overhead typed `Arc<Pod>` while GC and Namespace deletion must handle arbitrary CRDs. *Mitigation:* Keep core informers statically typed and give GC/Namespace a dedicated `MetadataInformer` (`Arc<PartialObjectMetadata>`) tier, avoiding `serde_json::Value` bloat on the hot path.
3. **Relist Lock Contention on `410 Gone`:** Replacing all entries in `IndexerStore` during a full relist could stall concurrent readers. *Mitigation:* Build the replacement store off-lock and swap shards via `ArcSwap` or brief per-shard pointer exchange, keeping reader pause < 10 µs.
4. **Split-Brain Tail During Network Partition:** An in-flight remote HTTP write started just before `renewDeadline` expiry could land after another instance acquires the Lease. *Mitigation:* Cancel active HTTP request futures immediately via `leader_cancel`, maintain a 5s `leaseDuration - renewDeadline` guard band, and enforce `LeaderEpoch` fencing on `InProcessTransport` and optimistic `resourceVersion` CAS on all mutations.
5. **Discovery Churn in GC:** Rapid CRD creation/deletion can race with `MetadataInformer` startup. *Mitigation:* Watch `CustomResourceDefinition` resources directly to trigger debounced (500ms) discovery reconciliation, and gate orphan deletion on `all_informers_synced()` plus live API owner re-fetch.
