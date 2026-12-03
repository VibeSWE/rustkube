# Track 06 — Controller Manager, Informers & Reconciliation Runtime

| | |
|---|---|
| **Status** | Proposal (one of three competing designs) |
| **Author** | Claude Fable 5.2 |
| **Date** | 2026-12-03 |
| **Depends on** | Track 01 (storage txn/fencing), Track 02 (watch cache), Track 03 (typed objects, CRD discovery), Track 04 (authn/admission) |

## 1. Summary

One process-wide **informer hub** holds exactly one watch per GroupVersionResource and hands every controller the same immutable `Arc<T>`. Controllers are pure `key -> Result<Action>` functions driven by a deduplicating, rate-limited workqueue. All of it runs inside a cancellation tree rooted in a **leadership term**, so losing the Lease provably stops writes. The same controller code runs against two transports: an in-process subscription to the API server's watch cache (no serialization, no second copy of objects) or a remote HTTP/2 list-watch client.

The design goal is that an idle cluster costs almost nothing: no polling, no periodic full re-enqueue, no per-object timers or tasks, and no allocation on the no-op reconcile path.

## 2. Lessons from Rusternetes

Read: `crates/controller-manager/src/{main.rs,controllers/*.rs}` (34k lines, 35 controllers) and `crates/storage/src/workqueue.rs`.

**Worth keeping**

- `workqueue.rs` gets the client-go state machine right: `dirty` + `processing` sets, re-queue on `done()` if the key was re-dirtied mid-flight, per-key exponential backoff with `forget()`. That three-set invariant is the core of our queue too.
- Controllers were migrated from interval polling to "watch → key → `reconcile_one`" (`replicaset.rs:25-113`). The shape is right; the plumbing under it is not.
- `garbage_collector.rs:374` re-reads owner and dependent before deleting an orphan. Verifying absence against live state before a destructive action is mandatory and we keep it.

**What we must not repeat**

| Observation (file) | Consequence | Our answer |
|---|---|---|
| Every controller opens its own watches: `replicaset.rs:41-66` watches `replicasets` and `pods`; Deployment, DaemonSet, Job, StatefulSet, EndpointSlice each watch `pods` again. | N decode passes and N event fan-outs per pod change. | One reflector per GVR, shared store (§3.1). |
| No cache. Reconcile reads via `storage.list`/`get` (14 list call sites in `deployment.rs`, 13 in `replicationcontroller.rs`). `enqueue_owner_replicaset` (`replicaset.rs:178`) does a storage `get::<Pod>` per pod event to find the owner. | Every event costs storage round-trips and full deserialization; a `Deleted` pod can no longer be fetched to resolve its owner. | Events carry the object (incl. last-known state on delete); owner lookup is an index hit. |
| Safety-net resync every 5 s calls `enqueue_all` (`replicaset.rs:69,107`; same in `endpointslice.rs:93`); 30 s elsewhere. | O(objects) work per tick forever; idle cost scales with cluster size. | No periodic enqueue. Correctness comes from relist-on-gap and expectations (§3.3). |
| `MIN_REPROCESS_INTERVAL = 200ms` in `workqueue.rs` to damp self-write feedback loops. | Adds 200 ms latency to legitimate back-to-back changes; hides non-idempotent reconciles. | Status writes are diffed and skipped when equal; a no-op reconcile is cheap enough not to need damping. |
| Queue uses `tokio::sync::Mutex`, `String` keys, a `HashMap<String, Instant>` of delays, and `RECONCILE_ALL_SENTINEL`. | An await point and heap allocations per enqueue; delay lookup scans; sentinel defeats per-key dedup. | Sync mutex, interned 16-byte `Copy` keys, a delay heap, no sentinel. |
| GC is a 5 s full scan: `get_all_resources` lists every type as `serde_json::Value`, rebuilds owner maps, `detect_cycles` only warns, foreground deletion recurses via `Box::pin` (`garbage_collector.rs:68-135,638`). | O(cluster) JSON parsing every 5 s; cycles can recurse without bound; fixed type list misses CRDs. | Incremental event-driven UID graph, iterative queues, explicit cycle break (§3.6). |
| Controllers are generic over `S: Storage` and write straight to it (`self.storage.delete(&orphan.key)`). | Bypasses admission, validation, quota, audit and RBAC; cannot run out-of-process. | Writes always go through the API request pipeline (§3.7). |
| Leadership: `spawn_controller!` polls `is_leader()` with `sleep(2s)` (`main.rs:222-245`); the lock is a raw etcd key (`/rusternetes/controller-manager/leader`), not a `coordination.k8s.io` Lease. No cancellation token anywhere in `main.rs`. | In-flight reconciles keep writing after leadership loss; `kubectl get lease -n kube-system` shows nothing; no graceful shutdown. | Standard Lease object, term-scoped cancellation and a write gate (§3.5). |
| No controller expectations (no match for `expectations` in the crate). | With any cache lag, ReplicaSet/Job/DaemonSet over-create pods. Rusternetes avoids it only by reading storage directly. | Expectations are a first-class runtime primitive (§3.3). |

## 3. First-Principles Architecture

```
            ┌──────────────── Leadership term (CancellationToken + WriteGate) ───────────────┐
 Source ──▶ Reflector ──▶ Store<T> ──▶ map fns ──▶ WorkQueue ──▶ workers ──▶ Reconciler ──▶ ApiWriter
 (in-proc    1 per GVR    Arc<T> +     (sync,      dedup, rate    bounded      fn(key)       (gated,
  or HTTP)                indexes       inline)     limit, delay   per ctrl     -> Action     fenced)
```

### 3.1 Informer hub and shared store

`InformerHub` is a registry keyed by GVR. `hub.informer::<Pod>()` is idempotent: the first caller creates the reflector, later callers get the same handle. Controllers declare informers and indexes at construction, before `hub.start()`; `hub.wait_synced()` gates worker start (upstream `WaitForCacheSync`).

```rust
pub struct Store<T> { inner: RwLock<Inner<T>> }          // parking_lot; never held across .await
struct Inner<T> {
    objects: HashMap<ObjKey, Arc<T>>,                      // ObjKey = { ns: Istr, name: Istr }, Copy
    indexes: Vec<Index<T>>,                                // name -> (index value -> SmallVec<ObjKey>)
    rv: ResourceVersion, synced: bool,
}
impl<T> Store<T> {
    pub fn get(&self, k: ObjKey) -> Option<Arc<T>>;        // refcount bump, no copy
    pub fn by_index(&self, idx: IndexId, v: &IndexValue) -> SmallVec<[Arc<T>; 8]>;
}
```

- **Single writer.** Only the reflector task mutates a store, and it updates the object and all indexes under one write lock, so readers never see an index pointing at a missing or stale object. A plain `RwLock` is chosen over lock-free maps deliberately: critical sections are a hash probe plus an `Arc` clone, and consistency between primary map and indexes is trivially correct. If profiling shows contention on `pods`, the store shards by namespace hash without an API change.
- **Immutability by type.** Reconcilers receive `Arc<T>`; mutating requires an explicit clone. The Go rule "never mutate objects from the lister" becomes a compile error.
- **Standard indexes** (declared once, shared): `namespace`; `controller-uid` (controlling ownerReference → dependents); `owner-uid` (all ownerReferences); `pods/spec.nodeName` (DaemonSet, node lifecycle, taint manager); `pods/label-pair` posting lists `(ns, k=v)` so Service → Pods for EndpointSlice is an intersection, not a namespace scan; `endpointslices/service-name`; `secrets/sa-token` (ServiceAccount UID).
- **Metadata-only informers.** GC and the namespace deleter need only `ObjectMeta`. They use `Informer<PartialMeta>`: in-process it is a projection over the same `Arc<T>` (no extra copy); remotely it requests `PartialObjectMetadata` so arbitrary CRDs never need typed decoding.
- **Reflector protocol.** List (or streaming `sendInitialEvents` WatchList) → watch from the returned RV with bookmarks → on `410 Gone` or a gap, relist and *diff against the store*, synthesizing add/update/delete so handlers never miss a deletion. Deletes are delivered with the last known object (`DeletedFinalStateUnknown` equivalent when found by relist).
- **Dispatch.** A handler is a synchronous map function `fn(&Event<T>) -> SmallVec<[ObjKey; 2]>` plus a target queue, run inline on the reflector task. There is no per-handler channel or task, and a handler cannot block: it does index lookups and a queue push. Filtering (for example ignoring updates where `resourceVersion` is unchanged on relist) lives here.

### 3.2 Workqueue

```rust
pub struct WorkQueue<K: Copy + Eq + Hash> { state: Mutex<State<K>>, wake: Notify, limiter: Limiter }
struct State<K> { fifo: VecDeque<K>, dirty: HashSet<K>, processing: HashSet<K>,
                  delayed: BinaryHeap<(Instant, K)>, failures: HashMap<K, u32>, shutting_down: bool }
```

Invariants (identical to client-go, property-tested):

1. A key is in `fifo` at most once.
2. A key is never handed to two workers at once.
3. A key added while processing is re-queued exactly once on `done()`.
4. `add_after` keeps the *earliest* deadline for a key.

The limiter is `max(per-key exponential 5 ms → 1000 s, token bucket 10 qps / burst 100)`, matching `DefaultControllerRateLimiter`. `add()` is synchronous and allocation-free for a key already present. Delays are served by **one** timer future per queue sleeping until the heap head; that same mechanism replaces every per-object timer in upstream (CronJob next-fire, Job `activeDeadlineSeconds`, TTL-after-finished, `tolerationSeconds` eviction, node grace periods). `shutdown_with_drain()` stops intake and resolves when `processing` is empty. Metrics follow the upstream names (`workqueue_depth`, `_adds_total`, `_queue_duration_seconds`, `_work_duration_seconds`, `_retries_total`, `_unfinished_work_seconds`) so existing dashboards work.

### 3.3 Reconciliation runtime

```rust
#[async_trait]
pub trait Reconciler: Send + Sync + 'static {
    const NAME: &'static str;                       // upstream controller name, used for flags + SA
    async fn reconcile(&self, ctx: &Ctx, key: ObjKey) -> Result<Action, ReconcileError>;
}
pub enum Action { Done, Requeue, RequeueAfter(Duration) }
```

The worker loop is owned by the runtime, not by each controller: `get → reconcile → {forget | add_rate_limited | add_after} → done`. A panic in `reconcile` is caught at the task boundary, counted, and treated as an error with backoff; it never takes down the manager.

- **Level-triggered.** Reconcile reads only current cache state for the key. Events exist to say *which key*, never *what changed*.
- **Expectations.** `Expectations<K>` records in-flight creates/deletes per controller key (UID-tracked for deletes) and is lowered by the informer handler when they are observed, with the upstream 5-minute timeout. ReplicaSet, ReplicationController, DaemonSet, Job and StatefulSet skip "manage replicas" until satisfied. This is what makes acting on a slightly stale cache safe, and it is why no periodic resync is needed.
- **Adoption/orphaning.** A shared `ControllerRefManager` implements claim/release with the upstream rules: match selector, same namespace, never adopt while the owner has a `deletionTimestamp`, and recheck the owner with a *live* GET before the first adoption.
- **Slow-start batching** for pod creation (1, 2, 4, … up to `burstReplicas = 500`), shared by ReplicaSet, Job, DaemonSet.
- **Write hygiene.** Status updates are computed, compared with the cached status, and skipped when equal. All mutations carry `resourceVersion` (updates) or UID preconditions (deletes); conflicts are a requeue, not an error log. Server-side apply is not used by built-in controllers so `managedFields` stay identical to upstream.
- **Events.** One `EventRecorder` with upstream aggregation and spam filtering (per-source token bucket, 10-minute similar-event aggregation), emitting `events.k8s.io/v1`.

### 3.4 Structured concurrency and cancellation

```
root (process signal)
└── informer hub            (survives leadership changes; read-only)
└── leader elector
    └── term N              (cancelled when the lease is lost or about to expire)
        ├── controller A    └── workers[0..n], delay timer
        ├── controller B …
        └── GC graph builder, attemptToDelete / attemptToOrphan workers
```

Every task lives in a `JoinSet` owned by its parent scope; there are no detached `tokio::spawn` calls. Cancelling a scope cancels its children, then awaits them up to a drain deadline, then aborts. Reconciles are cancel-safe by construction: each await is either a cache read (no side effects) or a single API call, and a dropped call is indistinguishable from a lost response, which level-triggered reconcile already tolerates. All term-scoped state (queues, expectations, GC graph) is dropped with the term and rebuilt from informers on the next one, so nothing stale carries across terms.

Upstream `kube-controller-manager` exits the process on lost leadership. As a standalone binary we do the same. Embedded in a single RustKube binary we cannot, so the term scope is the unit of restart; the scoping rule above is what makes that equivalent.

### 3.5 Leader election with fencing

Wire-compatible `coordination.k8s.io/v1` Lease `kube-system/kube-controller-manager` with upstream fields and defaults (`leaseDuration` 15 s, `renewDeadline` 10 s, `retryPeriod` 2 s, `holderIdentity = <hostname>_<uuid>`, `leaseTransitions`, `acquireTime`, `renewTime`; optimistic concurrency on `resourceVersion`; release-on-cancel clears the holder). A Go `kube-controller-manager` and RustKube can contend for the same Lease.

Upstream relies on clocks alone. We add two layers:

1. **Local write gate.** The elector holds a monotonic deadline `last_successful_renew + renewDeadline`. `ApiWriter` checks it before every mutation and the term token is cancelled at the deadline. Because `renewDeadline < leaseDuration`, a paused or partitioned leader stops writing before another candidate may acquire, given bounded clock *rate* drift (not wall-clock agreement).
2. **Storage fencing token (in-process transport only).** The term carries `(lease UID, leaseTransitions)`. Mutations pass it down and Track 01 commits them in a transaction conditioned on the Lease still having that holder and transition count. A stale leader that slips past layer 1 (a long stall between gate check and commit) is rejected at commit.

Remote mode has no standard way to carry a fencing token, so it has layer 1 plus per-object `resourceVersion`/UID preconditions, which is exactly upstream's guarantee. This asymmetry is a stated trade-off (§7).

### 3.6 Garbage collector

An incremental **uid graph**, not a scan.

```rust
struct Node { id: ObjRef /* gvk, ns, name, uid */, owners: SmallVec<[OwnerRef; 1]>,
              dependents: HashSet<Uid>, being_deleted: bool, deleting_dependents: bool,
              virtual_: bool }
```

- **Graph builder**: one task, sole mutator of the graph, fed by metadata-only informers for every resource that supports `delete,list,watch`. The monitor set is recomputed from discovery when CRDs or aggregated APIs change; workers pause until new monitors sync (upstream `Sync`).
- **Virtual nodes**: an ownerReference to an unobserved UID creates a virtual owner node and queues it for verification with a live GET. Identity mismatches (same name, different UID, or wrong namespace) are resolved against the live object. A short-lived absent-owner LRU avoids repeated GETs.
- **attemptToDelete** classifies each ownerReference as *solid*, *dangling* or *waiting-for-dependents*:
  - any solid owner → patch away dangling refs, keep the object;
  - all dangling → delete with a UID precondition, propagating the policy implied by the object's finalizers;
  - owner in foreground deletion → delete the dependent with foreground propagation.
- **Foreground**: an owner with the `foregroundDeletion` finalizer is released once it has no dependents with `blockOwnerDeletion: true`. **Orphan**: `attemptToOrphan` strips the owner's reference from every dependent, then removes the `orphan` finalizer.
- **Cycle safety.** Traversal is iterative through the two queues, so there is no recursion to overflow. Ownership cycles are legal data and must not deadlock foreground deletion: when an object waits on an owner that is deleting dependents *and* one of the object's own dependents is also deleting dependents, the collector patches `blockOwnerDeletion` to false on that edge before proceeding, which is upstream's circular-wait break. A cycle with no external owner is collected normally once any member is deleted. Property tests generate random graphs with cycles and assert termination and "no object with a live solid owner is ever deleted".
- **Scope rules**: a namespaced dependent may only name owners in its own namespace or cluster-scoped owners; a cluster-scoped dependent naming a namespaced owner is never collected on that basis and gets an `OwnerRefInvalidNamespace` event.

### 3.7 Dual transport

```rust
pub trait Source<T>: Send + Sync {                // read side, one per GVR
    async fn list(&self, o: ListOpts) -> Result<(Vec<Arc<T>>, ResourceVersion)>;
    fn watch(&self, from: ResourceVersion) -> BoxStream<'static, Result<WatchEvent<Arc<T>>>>;
}
pub trait ApiWriter: Send + Sync { /* create, update, update_status, patch, delete, evict, scale */ }
```

| | In-process | Remote |
|---|---|---|
| Read | Subscribes to the Track 02 watch cache; receives the cache's own `Arc<T>`. The informer store adds indexes, not a second object copy. | HTTP/2 list-watch, protobuf where available, bookmarks, WatchList streaming. |
| Write | Calls the API request pipeline below HTTP framing but **above authn identity, admission, validation, quota and audit**. | Standard REST client with client-side QPS/burst. |
| Identity | Per-controller service accounts (`system:serviceaccount:kube-system:<name>`), as with `--use-service-account-credentials`. | Same, via token or client cert. |

Controllers depend only on these traits, so the conformance suite runs every controller against both transports and against a stock Go API server.

## 4. Kubernetes Compatibility Invariants

Behaviour is defined by upstream at the targeted minor version; flags and defaults keep upstream names.

- **Deployment**: upstream `pod-template-hash` (so Go- and Rust-created ReplicaSets adopt each other), revision annotations and history limit, `maxSurge`/`maxUnavailable` rounding, `Progressing`/`Available`/`ReplicaFailure` conditions, `progressDeadlineSeconds`, pause, rollback, proportional scaling.
- **ReplicaSet / RC**: expectations, slow-start, upstream deletion ranking (incl. `pod-deletion-cost`), `observedGeneration`.
- **StatefulSet**: ordinal identity, `OrderedReady`/`Parallel`, partitioned updates, `ControllerRevision` hashing, PVC templates and retention policy.
- **DaemonSet**: node-affinity injection, default tolerations, surge/unavailable rollout, failed-pod backoff.
- **Job**: `batch.kubernetes.io/job-tracking` finalizer with `uncountedTerminatedPods`, Indexed mode, `backoffLimit` (and per-index), `podFailurePolicy`, `successPolicy`, suspend, TTL-after-finished.
- **CronJob**: upstream cron dialect and time zones, `concurrencyPolicy`, `startingDeadlineSeconds`, the 100-missed-starts guard, deterministic Job names.
- **HPA**: `autoscaling/v2` algorithm, 10 % tolerance, stabilization windows and policies, all metric source types, 15 s sync, generic `scale` subresource.
- **Namespace**: `kubernetes` finalizer in `spec.finalizers`, discovery-driven content deletion, the five `Namespace*` conditions.
- **GC**: §3.6; `foregroundDeletion` and `orphan` finalizers; `blockOwnerDeletion`.
- **Node lifecycle / taint manager**: Lease- and status-based health, `not-ready`/`unreachable` taints, zone-aware eviction rate limits, `tolerationSeconds` eviction, marking pods NotReady, pod GC.
- **ServiceAccount / token**: `default` ServiceAccount per namespace, legacy token Secret handling, `kube-root-ca.crt` publisher.
- **EndpointSlice**: ≤ 100 endpoints per slice with minimal-churn packing, `ready`/`serving`/`terminating`, topology hints, dual-stack, mirroring, legacy Endpoints.
- **Certificates**: kubelet client CSR approver, signers for the four `kubernetes.io/*` signer names, CSR cleaner.
- **Cross-cutting**: finalizers are removed only by their owner; deletes carry UID preconditions; events use upstream `reason` strings because tests and operators match on them.

Verification is differential: upstream conformance plus recorded object traces run through both implementations, diffing resulting objects with timestamps and UIDs normalized.

## 5. Performance Budget & Expected Gains

Baseline: K3s at 4,450–7,599 goroutines per node and 13.1 MB/s allocation across 3 nodes at 2.6 req/s. Those figures cover the whole K3s process; this track owns the informer, controller and lease share of it. Numbers below are **design targets to be validated by benchmark, not measurements**.

| Metric | Target | Mechanism |
|---|---|---|
| Async tasks, controller subsystem | ≤ 200 total, independent of object count | One reflector per GVR (zero in-process, where the watch cache pushes), fixed worker pools, one timer per queue, no per-object tasks. |
| Idle allocation rate | < 100 KB/s per server | No resync enqueue, interned keys, allocation-free dedup, diffed status writes. Remaining churn is lease renewals and node heartbeats. |
| Object memory, in-process | 0 extra bytes per object beyond the watch cache | Shared `Arc<T>`. |
| Index overhead | ≈ 50–100 B per object per index | Interned 16-byte keys in posting lists. |
| GC graph | ≈ 150 B per object, O(1) work per event | Incremental graph vs. full relist. |
| No-op reconcile | p99 < 20 µs, zero API calls | Cache read, compare, return. |
| Event → reconcile start, in-process | p99 < 1 ms unloaded | Inline map function and queue push; no serialization. |
| Idle CPU | O(lease + heartbeat traffic), not O(objects) | Nothing iterates the object set on a timer. |
| API calls on a ReplicaSet scale-up of N | N creates + ≤ 2 status updates | Expectations and slow-start; no relists. |

The largest wins relative to Rusternetes are structural (remove the 5 s `enqueue_all`, the 5 s GC scan, and per-event storage reads). Relative to K3s they come from the in-process transport (no JSON/protobuf round trip between apiserver and controllers in one binary) and from replacing per-object goroutines and timers with shared delay heaps.

## 6. Crate Boundaries & Key Dependencies

| Crate | Contents | Depends on |
|---|---|---|
| `rk-workqueue` | Queue, limiters, delay heap, metrics. No Kubernetes types. | `parking_lot`, `tokio` (time, sync) |
| `rk-informer` | `Source`, reflector, `Store`, indexes, `InformerHub`, remote list-watch source | `rk-api-types` (T03), `rk-client` |
| `rk-controller-runtime` | `Reconciler`, worker loop, scopes, `Expectations`, `ControllerRefManager`, `ApiWriter` + write gate, leader election, event recorder | above + `tokio-util` (`CancellationToken`) |
| `rk-controllers-workloads` | Deployment, ReplicaSet, RC, StatefulSet, DaemonSet, Job, CronJob, HPA, PDB | runtime |
| `rk-controllers-core` | GC, Namespace, ServiceAccount/token, root-CA publisher, ResourceQuota, TTL | runtime, discovery (T03) |
| `rk-controllers-node` | Node lifecycle, taint eviction, pod GC, node IPAM | runtime |
| `rk-controllers-net` | EndpointSlice, mirroring, Endpoints | runtime |
| `rk-controllers-certs` | CSR approve/sign/clean | runtime, `rustls`/`rcgen`-class crypto |
| `rk-controller-manager` | Flag-compatible wiring; library entry for the single binary plus a standalone bin | all; in-process source from T02 behind a feature |

Rules: controller crates may not depend on storage (Track 01) or apiserver internals, only on the runtime traits; this is enforced with a dependency lint in CI. Other third-party pieces: `hashbrown`, `smallvec`, a string interner, `croner`-class cron parsing checked against upstream's dialect, and `proptest` plus deterministic simulation (`tokio` paused time, or `turmoil`/`madsim`) for the queue, elector and GC.

## 7. Risks & Trade-offs

- **Semantic surface is the real cost.** The runtime is small; reproducing a dozen controllers' edge cases is most of the work. Mitigation: port upstream test tables and gate each controller on differential tests.
- **In-process coupling.** Sharing `Arc<T>` ties this track to Track 02's object representation. If that cache is byte-oriented or lazily decoded, informers decode once and hold their own copy: the zero-copy claim is lost, nothing else.
- **`RwLock` store.** Simple and consistent, but a hot `pods` store could stall readers. Sharding is the escape hatch; lock-free maps were rejected because index consistency is where the bugs would be.
- **Inline handlers.** A slow map function delays every consumer of that GVR; enforced by review and a debug-build latency assertion.
- **No periodic resync** removes a net that masks missed-event bugs. An opt-in jittered `--min-resync-period` (upstream default 12 h) remains.
- **Fencing asymmetry.** Storage-level fencing exists only in-process; remote mode is exactly as safe as upstream.
- **Term restart in the single binary** assumes all controller state is term-scoped; a lint forbids statics in controller crates.
- **Interner growth.** Interned names never free and pod-name churn is unbounded, so the interner must be reference-counted or epoch-swept. Needs a design spike.
- **UIDs are opaque strings**, not guaranteed UUIDs; the graph keys on an interned UID with a `u128` fast path.
- **GC breadth.** Watching every deletable resource is inherent to upstream semantics; metadata-only informers bound the cost, but high-cardinality CRDs still pay per-object graph memory.
