# Track 06: Controller Manager, Informers & Reconciliation Runtime

*Synthesized from [neon-4.md](tracks/06-controllers-and-reconciliation/neon-4.md), [fable-5.2.md](tracks/06-controllers-and-reconciliation/fable-5.2.md), and [astra-6.2.md](tracks/06-controllers-and-reconciliation/astra-6.2.md).*

---

## 1. Lessons from Rusternetes (`rusternetes/crates/controller-manager`, `crates/storage/src/workqueue.rs`)

| Rusternetes Defect | Location | Consequence | RustKube Fix |
| :--- | :--- | :--- | :--- |
| 43 unshared direct-storage watches + 5s–30s idle `enqueue_all` polling | `controller-manager/src/` | High idle CPU, duplicate watch fan-out, bypasses API server admission/RBAC | Single `SharedInformer` hub (1 watch per GVR) over `RkClient`; zero periodic resync polling |
| `workqueue.rs` scans delayed items in O(D), leaks `last_dequeued`, uses 200ms cooldown hack | `storage/src/workqueue.rs` | Memory leak over long uptime; artificial 200ms reconciliation lag | Interned `Copy` keys, `BinaryHeap` O(log D) delay wheel, RAII `WorkGuard`, `ControllerExpectations` |
| Raw-etcd leader election + uncancelled `spawn_controller!` on lease loss | `controller-manager/src/main.rs` | Split-brain mutations after losing leadership | Standard `coordination.k8s.io/v1` `Lease` + term-scoped `CancellationToken` + monotonic write gate |
| Garbage collector polls 28 hardcoded types via full JSON scans every 5s | `garbage_collector.rs` | Misses CRDs; O(cluster) CPU/alloc churn every 5s | Event-driven dynamic `MetadataInformer` UID graph with cycle-safe foreground deletion |

---

## 2. First-Principles Architecture

### 2.1 Zero-Copy `SharedInformer` Hub (`rk-informer`)
* **One reflector per GVR:** Regardless of whether 1 or 15 controllers watch `Pods`, exactly one reflector feeds a single-writer sharded `IndexerStore<T>` of immutable `Arc<T>` objects.
* **In-Process Zero-Copy (`Loopback`):** Because ADR-002 stores decoded `Arc<K>` inside Track 02's watch cache, `Loopback` informers subscribe directly to `rk-cacher` and share the **exact same `Arc<K>` pointers**—eliminating a full second copy of cluster state in RAM!
* **Remote Mode (`Remote`):** Uses HTTP/2 `ListWatch` + Protobuf + `WatchBookmarks` + `DeletedFinalStateUnknown` tombstones identically to `client-go`.
* **Shared Secondary Indexes:** Maintained under the store's single writer: `by_namespace`, `by_owner_uid`, `pod_by_node_name`, `pvc_by_volume`, and `by_label_pair`. Event handlers run as fast synchronous map functions that only enqueue keys—no per-handler Tokio tasks or intermediate channels!
* **String Interner Reclamation:** To avoid unbounded memory growth over multi-month uptime (flagged by Fable 5.2), `ObjectKey` uses compact reference-counted or epoch-swept interned namespace/name handles (`CompactString` / `Arc<str>`).

### 2.2 Typed Heap Workqueue & `ControllerExpectations` (`rk-workqueue`)
* Preserves exact `client-go` dirty/processing semantics: if an update arrives while key `K` is reconciling, `K` is marked dirty and immediately re-enqueued when the current worker finishes—never dropped.
* **RAII `WorkGuard<K>`:** Calling `done()` is enforced via `Drop`, preventing permanently stuck keys on early returns or panics.
* **Single `BinaryHeap` Delay Scheduler:** Replaces per-object timers and O(D) scans with one shared deadline heap per queue and `MaxOf(Exponential(5ms..1000s), TokenBucket)` rate limiting.
* **`ControllerExpectations`:** Tracks expected creates/deletes per controller key (e.g., ReplicaSet creating 3 pods) so the controller doesn't over-create pods before its informer sees the API writes—eliminating Rusternetes's 200ms cooldown hack and 5s full resyncs.

### 2.3 Term-Scoped Structured Concurrency & Fenced `Lease` Leader Election (`rk-controller-runtime`)
* Uses standard `coordination.k8s.io/v1` `Lease` (`kube-controller-manager`) with CAS updates and monotonic `Instant` expiry tracking (immune to wall-clock NTP jumps).
* **Leadership Term as Cancellation Root:** Every controller's workqueues, expectations, and GC graph live inside a `LeaderTerm` backed by `tokio_util::sync::CancellationToken` + `TaskTracker`. On lease loss (or before `leaseDuration` expires), the term cancels immediately, waits for in-flight handlers to drain, and drops all ephemeral state cleanly.
* **Fencing:**
  * Both transports enforce a **monotonic-clock write gate** (refusing to issue mutations if local monotonic time approaches `renewDeadline`).
  * In `Loopback` mode, writes also attach an optional `(lease_uid, lease_transitions)` fencing token verified atomically at Track 01 CAS time to eliminate stale in-flight writes.
* **Concurrency Budget:** Caps controller-manager at **≤ 75 Tokio tasks** total (vs thousands of goroutines in K3s).

### 2.4 Event-Driven Cycle-Safe Garbage Collector (`rk-controllers::gc`)
* Dynamically discovers all GVRs (built-ins + all 28+ CRDs) via the Discovery API and spawns lightweight `PartialObjectMetadata` (`MetadataInformer`) reflectors—never pulling full specs/status JSON!
* Maintains an incremental UID-indexed `DependencyGraph` (`owner_uid → HashSet<dependent_uid>`).
* **Cycle Safety & Verification:**
  * Iterative graph traversal with a per-walk `visited` set.
  * Breaks cyclic `blockOwnerDeletion` foreground-deletion deadlocks the exact upstream way (unblocking `blockOwnerDeletion` when a cycle is detected).
  * Always performs a **live quorum `GET`** to confirm an owner is genuinely absent (and check UID equality) before deleting dependents—preventing accidental cascades from stale caches or same-name recreations.

---

## 3. Kubernetes Compatibility Invariants
1. **Core Workload Controllers:** Exact upstream parity for `Deployment` (rolling update surge/unavailable, revision history, `pod-template-hash`), `ReplicaSet`, `StatefulSet` (ordered/parallel, `ControllerRevision`, PVC retention), `DaemonSet`, `Job` (indexed/parallel/backoffLimit/TTL), `CronJob`, `HPA` (v2 metrics + stabilization windows).
2. **Cluster & Core Controllers:** `Namespace` lifecycle (`NamespacedResourcesDeleter`), `GarbageCollector` (Background/Foreground/Orphan propagation policies & finalizers), `Node` lifecycle & taint-based eviction (zone-aware disruption rate limits), `EndpointSlice` (100-endpoint chunking, `FindPort`, terminating/serving conditions), `ServiceAccount` & `TokenCleaner`, `CSR` signer/approver, `PVBinder` & `AttachDetach` (Track 09).
3. **API Pipeline Compliance:** A CI dependency lint forbids `rk-controllers` and `rk-controller-manager` from depending on `rk-store-*`. Every controller mutation flows through `RkClient` (AuthZ, Admission, Validation, Audit, RV CAS).

---

## 4. Performance Budget & Expected Gains (Design Targets)

| Metric | K3s Baseline (59 Pods) | RustKube Track 06 Target |
| :--- | :--- | :--- |
| Controller-manager Tokio tasks / goroutines | ~1,500–2,500 goroutines (leader) | **≤ 75 Tokio tasks** |
| Idle allocation churn | Multi-MB/s share of 13.1 MB/s | **< 100 KiB/s** (0 idle resyncs) |
| Controller-manager RSS (Loopback mode) | ~150–250 MiB share of `k3s` | **≤ 20–35 MiB** (shared `Arc<K>` with Track 02) |
| Event → reconcile dispatch latency | ~50–200 ms (or up to 5s in Rusternetes) | **< 200 µs** (inline enqueue → worker wake) |

---

## 5. Crate Boundaries & 3-Model Comparison
* **Crates:** `rk-informer`, `rk-workqueue`, `rk-controller-runtime`, `rk-controllers`, `rk-controller-manager`.
* **3-Model Synthesis Notes:** Unanimous convergence across all 3 models on single-watch `SharedInformer`s, zero-resync `ControllerExpectations`, term-scoped `Lease` cancellation, and event-driven dynamic `PartialObjectMetadata` GC. Adopted Fable 5.2's inline synchronous event mapping and string-interner reclamation requirement; adopted Astra 6.2 & Fable 5.2's dual fencing (monotonic gate everywhere + optional storage-level epoch check in Loopback); adopted Neon 4's RAII `WorkGuard<K>` and ≤ 75 Tokio task ceiling.
