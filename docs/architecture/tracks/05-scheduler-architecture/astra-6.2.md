# Track 05 RFC — Event-driven Kubernetes scheduler

**Proposal.** Run one scheduling cycle at a time per elected scheduler, evaluate candidate
nodes in parallel, and overlap binding cycles. Publish each assumed placement before
selecting the next pod. This preserves queue ordering and makes speculative resource
consumption visible while the API server commits earlier decisions.

## Lessons from Rusternetes

Paths below are relative to `rusternetes/crates/scheduler/src/`.

- `lib.rs::run` accepts a storage backend even in the embedded binary.
  `main.rs` selects the storage implementation and optionally enables leader election.
  Give the embedded and standalone schedulers the same typed API client contract.
- `scheduler.rs::run` watches pods and periodically lists pending pods.
  `try_schedule_pod` fetches the queued pod, lists nodes and pods, and loads priority
  classes per attempt. A node becoming Ready can therefore wait for a periodic scan.
  Keep its one-pod work unit and subscribe to the objects each plugin depends on.
- The live path calls `select_node` and `bind_pod_to_node`. The separate
  `framework.rs::run_scheduling_cycle` clones both input vectors into a handle.
  Use one profile-driven execution path and pin a shared view once per attempt.
- `framework.rs::run_binding_cycle` starts fresh cycle state, unwinds reservations
  in registration order and treats a non-successful Permit as a rejection.
  Carry state across phases and implement asynchronous approvals with deadlines.
- `plugins.rs::get_default_plugins` exposes useful named predicates and scorers.
  `advanced.rs::matches_pod_affinity_term` reads the topology value but accepts
  selector matches anywhere. A zone-level fixture must include a match in a different zone.
- `scheduler.rs::check_dra_device_availability` substitutes a claim template's name
  for the generated claim name. Resolve generated identities from pod status and check
  ownership before consulting a claim's allocation.

## API inputs and immutable views

Share reflectors across scheduler profiles. Watch all assigned pods, including pods
placed by other schedulers, plus unassigned pods for configured scheduler names.
Watch Nodes, Namespaces, PriorityClasses, PDBs, Services and workload owners used by
default spread selectors. Volume and DRA plugins declare their additional inputs.
Start scheduling only after all required stores have installed their initial lists.

Each reflector takes a consistent paginated list and watches from its collection
resourceVersion. Treat resource versions as opaque per-stream cursors. On compaction,
stage a replacement list, diff by identity, and publish removals as well as upserts.
A cache generation denotes locally applied events. Cross-resource watches can lag
independently. Pause new cycles while a required store rebuilds after a known gap.

One writer applies old/new deltas and assumption commands to structurally shared maps.
Publish one immutable root containing nodes, pods, plugin indexes and a generation
through ArcSwap. Taking a snapshot costs one Arc acquisition. A node update copies
the changed paths and affected NodeInfo shards. Avoid cloning a cluster-sized map
or all resident pods of a dense node on each pod status event.

NodeInfo owns references to its node and resident pods, allocatable and requested
integer resources, nonzero scoring requests, used host ports, and volume counts.
Track pods arriving before their nodes in an orphan bucket. Exclude missing nodes from
candidates. Ignore status-only changes only after comparing plugin-relevant fields.
Apply remove-old/add-new atomically for moves, relabels, deletes and assumption changes.

Index resident pod UIDs by namespace and label postings, and node IDs by topology
key/value. Maintain a reverse index of resident required anti-affinity terms.
PreFilter resolves namespace selectors and compiles incoming terms. Count matches by
joining pods to their resident nodes, then aggregate by actual topology domain.
Include eligible zero-count domains. PreScore can reuse these tables for soft rules.
Cache frequent selector counts with bounded eviction and update affected counts on
pod, namespace and node deltas. Arbitrary selectors always have an exact scan fallback.
Represent preemption simulations as overlays with PreFilter AddPod/RemovePod hooks.

## Queue and dispatch

Maintain a UID-keyed record with current pod, attempts, enqueue time, profile, failing
plugins and membership token. Name reuse creates a distinct record. Ignore stale heap
entries by token and compact heaps when stale entries dominate.

- Active heap uses the configured QueueSort comparator. Default PrioritySort orders
  by admitted numeric priority descending, then queue timestamp ascending. Profiles
  sharing the queue must agree on the sorter and arguments.
- Backoff heap orders by monotonic retry deadline. Apply upstream initial/max backoff
  and reset rules. An expired deadline makes a retry eligible for active ordering.
- Unschedulable map indexes rejected UIDs by plugin/event interest. Apply old/new
  QueueingHints after installing the event's cache delta. Move eligible pods to
  active or backoff according to deadline. Preserve upstream fallback flush behavior.
- PreEnqueue handles scheduling gates before active admission. A gate removal,
  binding, deletion or scheduler-name change updates membership atomically.
- Record event sequence at pop and retain relevant events until the attempt completes.
  Replay intervening hints when parking the pod. Journal overflow conservatively
  triggers a retry. This closes the race between a failed filter and resource release.
- Report internal errors separately from an unschedulable verdict. Preserve plugin
  diagnoses for FailedScheduling events and PodScheduled condition updates.

## One scheduling cycle

1. Pop, pin the root, and allocate one typed CycleState. Run ordered PreFilters,
   intersect their candidate sets and honor plugin-specific Skip semantics.
2. Walk candidates using upstream node rotation and feasible-node sampling policy.
   On small clusters evaluate inline. Above a measured crossover, submit bounded
   chunks to a dedicated Rayon pool from a Tokio coordinator. Each node runs Filters
   in profile order and short-circuits on rejection. Merge worker-local diagnoses.
3. A node is feasible only after every applicable Filter passes, including the
   upstream second evaluation with relevant nominated pods where required.
   If no node fits, run ordered PostFilters with statuses and unresolvable reasons.
4. Run PreScore on the feasible set. Score candidates in parallel across nodes.
   Normalize each plugin's entire score vector before applying configured weights.
   Range-check scores and use checked integer totals. Choose uniformly among equal
   best candidates under the default selection policy. Seed randomness in replay tests.
5. Submit an assumption command keyed by pod UID and attempt. Verify the pod is
   still eligible and retry if relevant inputs changed since evaluation. Use granular
   dependency generations, falling back to root generation for opaque plugins.
   Publish assumed resources, ports, affinity and topology contributions together.
6. Run ordered Reserve then Permit before dispatching the next scheduling cycle.
   Transfer CycleState and reservation handles to a bounded binding executor.
   Release the full snapshot once plugins have extracted required state.

## Binding, recovery and HA

Permit may approve, reject or wait. Register waits before delivering callbacks.
Track every waiting plugin and deadline by UID and attempt. Resume only after every
approval. Any denial, deletion or timeout enters a single cleanup path.
Bound waiting pods separately from active API operations so approvals can progress.

PreBind performs volume and claim commitments. Invoke Bind plugins in order until
one handles the request. Skip delegates, an error terminates the chain, and default
binding creates the pod binding subresource with pod UID and target node.
PostBind is informational after success. Keep the assumption until observed assignment
replaces it in one publication, even if the watch beats the HTTP response.

On definitive failure call Unreserve in reverse configured Reserve order. Each handler
must tolerate partial acquisition, repeated cleanup and never having acquired state.
Then forget the assumption and requeue the still-eligible UID. Compensate external
changes only where the owning plugin's protocol permits and ownership still matches.
A bind timeout can follow a committed write. Retain accounting, reconcile by API read
and watch, and use UID-guarded retry for an unresolved request. Never expire capacity
solely because a timer fired. Track stuck attempts and limit further speculation.

Use a standard coordination Lease. Cancel new cycles and outstanding work on leadership
loss. A Lease does not fence a request already in flight. On takeover sync caches,
reconcile persisted PVC/claim state and tolerate conflicting or completed bindings.
Keep the correctness boundary of upstream HA explicit in partition tests.

## Kubernetes compatibility invariants

Pin an upstream Kubernetes minor, feature gates, scheduler configuration defaults and
plugin order as a single release contract. Validate profiles at startup. Implement
every enabled built-in and applicable extension, including extenders when configured.
Rust plugin traits express framework semantics. Go plugin binaries need a separately
specified integration boundary. [Upstream framework](https://kubernetes.io/docs/concepts/scheduling-eviction/scheduling-framework/)

- Match hard taints, toleration operators/effects and soft PreferNoSchedule scoring.
  Honor cordons and their toleration exception, nodeName, node selectors, required
  and preferred node affinity, matchFields and profile-added affinity.
- Account for init peaks, restartable init containers, pod overhead, extended
  resources, huge pages and enabled pod-level/resize semantics using exact quantities.
  Keep resource-fit and scoring inputs distinct. Enforce host port/IP conflicts.
- Match incoming affinity, first-pod self-affinity and resident anti-affinity,
  namespace selectors and release-specific label-key expansion. Spread honors
  maxSkew, minDomains, inclusion policies, selector defaults and both actions.
- Use priority resolved at admission. Honor non-preempting PriorityClasses.
  DefaultPreemption simulates removal and reprieve of lower-priority residents,
  minimizes PDB violations under upstream best-effort rules and ranks victim sets.
  Publish nominations and victim disruptions through the API. Retry placement
  after victims terminate. A nomination grants no exclusive ownership of a node.
- VolumeBinding watches PVs, PVCs, StorageClasses, CSINodes, CSIDrivers, attachments
  and CSIStorageCapacity as required. Filter bound PV affinity, attachment limits
  and WFFC static matches or provisioning topology/capacity. Reserve assumes choices.
  PreBind commits PV/PVC changes or selected-node annotations with conflict checks
  and waits for binding. Scheduler restart must recover from partially applied writes.
- DynamicResources watches DeviceClasses, ResourceClaims and complete ResourceSlice
  pool generations. Resolve templates via pod status. Match node eligibility, CEL,
  device constraints and existing allocations under the pinned feature gates.
  Reserve assumes concrete choices across claims. PreBind persists allocations and
  consumer reservations with version checks. Conflicts trigger reconciliation.
- Compare public conditions, events, nominations, API mutations and ordering against
  the pinned kube-scheduler. Differential fixtures compare feasible sets, normalized
  scores and allowed tie outcomes. Run upstream scheduler integration/e2e suites,
  conflict injection and watch replay through both transports before claiming parity.

## Performance budget and expected gains

The supplied three-node HA K3s means are 27 ms scheduled and 0.11 ms unschedulable.
Instrument identical start/end boundaries on both systems before comparing results.
Initial engineering targets below assume warm caches, idle queues and ordinary pods.

| Interval | Proposed mean target |
| --- | ---: |
| Pop through feasible-node selection, three nodes | ≤0.25 ms |
| Pop through simple failed-fit decision, preemption inapplicable | ≤0.10 ms |
| Assumption publication, Reserve and immediate Permit | ≤0.25 ms |
| Creation observed through acknowledged ordinary binding | ≤20 ms |

The 20 ms target would reduce a comparable 27 ms interval by 26%. It depends on API
and quorum latency. No throughput or latency gain has been measured for this design.
The structural gain is zero per-attempt cluster lists and zero storage reads in
built-in Filter/Score. Async binding overlaps independent API waits across pods.
Measure p50/p95/p99, pods/s, CPU, RSS, snapshot retention, queue age, watch lag,
rollback rate and API RTT at 3, 100 and 1,000 nodes. Include churn, blocked claims,
preemption, dense affinity, cold start and leader failover. Compare inline and Rayon
on identical traces and publish saturation curves at fixed CPU and memory limits.

## Crate boundaries and trade-offs

- `rk-scheduler-cache` owns immutable roots, indexes and overlays. Use arc-swap,
  persistent collections and shared API types. Track bytes pinned by old roots.
- `rk-scheduler-framework` owns profiles, queue contracts, typed plugin state and
  cancellation. `rk-scheduler-plugins` implements versioned built-ins and hint logic.
- `rk-scheduler` owns Tokio queue timers, leader election, Rayon pool sizing,
  binding permits, metrics and tracing. Bound CPU and I/O concurrency independently.
- A shared typed API transport supplies remote list/watch and writes. Optional
  colocation passes immutable typed objects in process through the same authorization,
  admission, validation, audit, concurrency and watch machinery. Serialization is
  avoided at this boundary only. Neither scheduler linkage mode imports storage.
- Selector indexes exchange memory and update work for lower placement latency.
  Differentially compare fallback and indexed paths during randomized event replay.
  Unbounded claim search, slow plugins and write contention require separate timing
  and cancellation metrics. Surface exhausted work budgets as retryable errors.
