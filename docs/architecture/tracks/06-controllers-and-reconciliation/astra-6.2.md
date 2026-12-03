# Track 06 — Controller manager, informers and reconciliation

**Status** Proposed. The unit of scheduling is a controller key. The unit of observation is a discovered API resource.
Pin a Kubernetes minor release, feature gates and controller flags for each compatibility run.
The acceptance oracle is observable behavior of that release under the same workload and clock.

## Lessons from Rusternetes

Paths below are relative to `rusternetes/crates/`.

- `controller-manager/src/main.rs` starts Deployment, ReplicaSet, EndpointSlice and peers through `spawn_controller!`.
  The macro polls leadership every two seconds and checks again after the controller future returns.
  A long-lived future needs revocation while it runs. Tie every worker and mutation to a leadership term.
- `storage/src/workqueue.rs` separates dirty keys from processing keys. An add during processing survives completion.
  Preserve this invariant. Its delayed-key map and 200 ms minimum reprocess interval mix scheduling with feedback suppression.
  Suppress equivalent writes at the source and schedule retries by earliest deadline.
- The same file exposes `RECONCILE_ALL_SENTINEL` for controllers without per-object reconciliation.
  Give each controller a primary key and an explicit child-to-parent mapping so one Pod update has bounded ordinary scope.
- `controller-manager/src/controllers/garbage_collector.rs` rebuilds dependency maps in a scan, warns on cycles,
  and rechecks orphan candidates before deletion. Keep the live verification and maintain the graph incrementally.
- `controller-manager/src/controllers/cascade_tests.rs` is a source of propagation fixtures.
  Run equivalent scenarios against the pinned upstream control plane as well.

## Shared observation

A manager process owns one registry keyed by GVR. All controllers in its trust domain share an unfiltered,
all-namespace reflector per required GVR. Discovery supplies scope, served versions and watch capability.
Use the full representation when any consumer needs it and metadata for GC-only resources.
Changing representation builds a replacement generation with a synchronization barrier.
Service account identities with incompatible read permissions require separate trust domains.

1. List a consistent snapshot, following continuation tokens. Build primary and secondary indexes off the read path.
2. Install the snapshot at its collection resourceVersion and watch from that version. Treat versions as opaque tokens.
3. Apply events in stream order. Commit object, indexes and resume cursor together before publishing affected keys.
4. Resume a disconnected watch from the committed cursor. Bookmarks advance the cursor without changing objects.
5. On expiration, relist and diff against the previous generation, including removals and same-name UID replacements.
   Restart expired paginated lists from page one. Never interpret a partial list as complete.
6. A controller starts only after its required snapshots and initial key enumeration are available.
   Independent GVRs have independent versions. Every reconcile tolerates cross-resource skew.

A primary entry holds an immutable `Arc<T>` under (namespace, name) plus UID and resourceVersion.
Readers clone the Arc and release the shard lock before doing I/O. Borrowed views live at most one reconcile.
Serialize index updates per GVR. Capture old and new objects under the same commit for dispatch after unlocking.
Maintain UID lookup, reverse owner UID edges, namespace membership and label postings keyed by namespace/key/value.
For reverse selector matching, index selector requirements and keep a fallback bucket for selectors without a positive term.
Evaluate the full Kubernetes selector on candidates, including missing-key rules and resource-specific empty selectors.
Notify owners and selectors matching either image. Relabeling, release and adoption must wake the former parent too.

Subscribers receive compact work keys. A slow subscriber sets a sticky overflow flag with a generation watermark.
Recovery enumerates current primary keys plus previously projected keys to cover deletions, then replays newer changes.
If replay overruns again, repeat. Destructive controllers require verified inputs while recovering.
Keep explicit UID tombstones until consumers acknowledge the generation or rebuild their projection.
Never hold a cache lock across subscriber I/O or wait for a controller while applying a watch event.

## Dual transport

`ObservationSource` provides list pages, watch events, bookmarks, expiration and discovery updates.
An embedded source subscribes to the API server's committed watch cache and shares immutable typed objects
when version and representation agree. It must implement the same snapshot-to-watch handoff as HTTP.
A remote source negotiates Kubernetes protobuf where served and JSON otherwise, including unstructured CRDs.
Decode once per object per reflector. Both implementations expose served-version conversion and equivalent errors.
`MutationClient` always uses authenticated API semantics including authorization, admission, defaulting,
validation, conflict checks, finalizers and status/scale subresources. No controller writes storage directly.

## Queue and runtime

Each controller owns a ready FIFO, dirty and processing sets, retry counters and keyed delayed deadlines.
One manager timer service uses an indexed min-heap and monotonic time for elapsed delays.
Wall-clock schedules compute their next occurrence separately and re-evaluate after clock discontinuities.

- Add marks dirty and pushes once when idle. Get atomically pops, clears dirty and marks processing.
- Done clears processing and queues once if dirtied meanwhile. A worker guard runs Done on every exit.
- AddAfter keeps the earlier outstanding deadline. Immediate observations may bypass retry backoff.
  Keep semantic deadlines such as toleration expiry independently or recompute them on every reconcile.
- Transient failures combine capped exponential per-key delay with a controller token bucket and jitter.
  Honor server Retry-After for throttling. Forget failures on success or UID change. Re-read conflicts and recompute.
- Invalid specs publish the applicable condition once and wait for relevant input. Missing objects complete successfully
  after any UID-specific cleanup. Time-sensitive policies return an explicit next deadline.
- Bound ready state by distinct tracked keys and a configured memory limit. Overflow triggers projection recovery.
  Weighted controller scheduling, per-controller concurrency limits and API request permits isolate hot queues.

The manager supervises reflectors, timers and workers with Tokio JoinSet and hierarchical cancellation tokens.
A reconcile reads latest state, calculates changes and performs idempotent operations under a deadline.
Use expectations for pending creates/deletes until observed, with expiry and authoritative recovery reads.
Compare semantic status before patching. Preserve fields owned by other actors and update observedGeneration as specified.
On shutdown stop dispatch, cancel term work, join in-flight tasks with a bounded grace period, then abort stragglers.
Restart via snapshot and enumeration. Durable Kubernetes objects carry progress across process failure.

## Leadership and fencing

Use a standard coordination.k8s.io/v1 Lease, unique holder identity per process incarnation and RV-conditional renewals.
Use monotonic elapsed time since last observed record change to assess expiry and a shorter local renewal deadline.
Standbys may keep warm caches. Only the current term admits reconciliation. On loss, close its mutation gate,
cancel all term tasks and discard queued intents. A successor enumerates all primary keys after synchronization.
Release voluntarily only after quiescence. Give renewals reserved API capacity under saturation.

A Lease alone cannot revoke a request already accepted by another server. RustKube issues an internal epoch
on acquisition, bound to the Lease UID, holder and acquisition transaction. Renewals preserve that epoch.
Every controller write carries the epoch through direct or authenticated remote transport. The storage commit
atomically compares the active epoch with the request epoch alongside ordinary object preconditions.
Lease deletion, replacement and transfer invalidate old epochs. Reject stale writes even after admission succeeds.
The fence orders writes against takeover. Local timeout stops submissions and does not prove remote revocation.
Stock API servers lack this extension. There use standard Lease election, UID/RV preconditions and idempotence,
and expose the weaker fencing capability. Keep extensions out of public resource schemas.

## Garbage collection and finalization

A serialized graph builder consumes metadata for every discoverable deletable/watchable resource, including CRDs.
Nodes carry UID and API coordinates. Virtual nodes represent referenced but unobserved owners.
Track forward references, reverse dependents, blockOwnerDeletion and per-resource discovery/sync state.
Resolve owner scope from REST mapping. Namespaced dependents may reference cluster owners or same-namespace owners.
Follow upstream invalid-reference handling, including unresolvable namespaced owners of cluster-scoped dependents.
Emit OwnerRefInvalidNamespace where specified. Unknown mappings, forbidden reads and stale watches cannot prove absence.

Verify uncertain owners via authoritative GET and UID comparison. One solid owner keeps a dependent alive.
Before deleting, re-read the dependent and use UID/RV preconditions so adoption and name reuse invalidate the decision.
Background propagation asynchronously processes newly dangling dependents. Foreground propagation waits for observed
blocking dependents. Orphan propagation removes only the departing owner's references before clearing the orphan finalizer.
Only remove the controller's own finalizer after its obligations complete. Retry conflicting patches.

Traverse iteratively with visited UIDs and bounded batches. A cycle of live owners alone triggers no deletion.
For a foreground deletion stalled on cyclic blocking edges, re-read the participating deletion states and apply
the pinned upstream GC cycle-breaking rule to blocking owner references with conditional patches.
Requeue affected vertices after observation. Never bulk-delete a strongly connected component.
Test self-edges, mutually blocking foreground deletes, surviving external owners, deferred discovery and UID reuse.

## Kubernetes compatibility invariants

| Controller | Required observable behavior |
| --- | --- |
| Deployment | Own ReplicaSets by UID, adopt/release safely, honor rolling surge/unavailable fenceposts, Recreate, pause, history and progress conditions. |
| ReplicaSet | Match selectors and controller references, recheck the parent before adoption, use expectations for Pod creation and upstream scale-down ordering. |
| StatefulSet | Preserve ordinal, identity, PVC retention and ControllerRevisions. Honor OrderedReady/Parallel, partition, OnDelete and readiness gates. |
| DaemonSet | Evaluate node eligibility, taints and affinity. Respect surge/unavailable, revisions and availability time when replacing Pods. |
| Job | Preserve completions, indexed outcomes, parallelism, suspend, deadlines, backoff, failure policy and Pod tracking finalizers across restart. |
| CronJob | Compute missed runs in the configured timezone, honor deadlines and Allow/Forbid/Replace, use deterministic Job identity and reconcile history. |
| HPA | Read metrics and scale subresource, handle missing metrics/readiness conservatively, apply stabilization and velocity limits and publish conditions. |
| Namespace | Discover namespaced resources, delete content, report discovery/deletion failures, wait for remaining finalizers and finalize via the namespace subresource. |
| Node lifecycle | Combine Node status and node Leases, account for startup/monitor grace, zone disruption limits and readiness transitions before tainting. |
| Taint eviction | Match NoExecute tolerations, schedule tolerationSeconds deadlines, cancel on taint removal and verify Pod UID before eviction-related deletion. |
| ServiceAccount/token | Ensure default accounts, populate explicitly requested legacy token Secrets and handle deletion. Projected tokens use API TokenRequest signing and expiry. |
| EndpointSlice | Map Service selectors and Pod transitions to affected Services. Honor address families, readiness/serving/terminating, topology, ownership and slice capacity. |
| CSR/certificates | Separate approval from signing. Verify signerName, usages, approval/denial, requester policy and lifetime. Preserve external signer responsibility. |

Feature-gated behavior follows the pinned release. Run upstream controller integration cases and differential
API traces with normalized timestamps and unordered sets. Assert intermediate invariants as well as final objects.
Exercise both transports with conflicts, watch expiration, write timeouts after commit, leadership transfer and process restart.

## Performance budget and expected gains

Supplied three-node K3s baseline reports 4,450–7,599 goroutines per node and 13.1 MB/s aggregate Go allocations
at 2.6 API requests/s. These whole-system figures motivate measurement and cannot isolate controller costs.
The following are proposed acceptance budgets, not measurements.

- Exactly one steady-state watch per required GVR per manager, independent of controller count.
- Idle scheduling tasks scale with GVRs, controllers and configured workers. No per-object task or sleeping timer.
- Target at least 70% lower controller-attributed allocated bytes/s than the matched K3s controller workload.
  Attribute both sides with allocation profiles. Report whole-cluster allocation separately at matched traffic.
- Target p99 event-to-worker-start below 100 ms at steady load, excluding intentional delays.
  Report p99 convergence and time to clear a 10× event burst separately. Require eventual convergence under overflow.
- Measure watch bytes, list counts, queue age, dedup ratio, write conflicts, stale-epoch rejections and no-op patches.
  Run idle, rollout, node-loss, CRD churn and failover trials with identical objects, hardware and flags.
- Report peak RSS during relist and old-Arc retention under slow workers. Warm standby duplicates cache memory per process.
  Fail the idle test on recurring full scans or status writes absent semantic changes or protocol-required renewals.

## Proposed crate boundaries and decision risks

- `rk-informer` owns discovery, reflector generations, projections and typed Arc views. It depends on API types and source traits.
- `rk-controller-runtime` owns queues, clocks, worker supervision and term-scoped clients. Use Tokio, tokio-util and tracing.
- `rk-controllers` owns policy and secondary-resource mappings. Inject clocks, metrics providers and signer interfaces.
- `rk-controller-manager` assembles controllers, credentials and transport adapters. The API/storage teams own atomic fencing.
- Broad selectors can still touch a whole namespace. Measure candidate fan-out and verify indexed results against brute-force selection.
- HA fencing requires transaction support at the authoritative write boundary. Make stale-writer rejection a failover release test.
- GC under incomplete discovery favors delayed collection. Surface blocked GVRs and retry discovery without deleting on uncertainty.
