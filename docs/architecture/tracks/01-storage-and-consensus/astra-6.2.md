# Track 01 RFC — Storage, consensus and watch history

**Status** Proposed. Ship the embedded engine only after differential and power-loss tests pass.
Use one embedded Raft group per cluster, a sequential Raft WAL per voter and a redb MVCC index.
One voter runs the same protocol at the edge. Three voters tolerate one unavailable member.
The compatibility boundary is the Kubernetes API. External etcd remains the differential reference.

## What the Rusternetes prototype teaches

Paths below are relative to `rusternetes/crates/storage/src/`.

| Source | Pattern worth carrying forward or changing |
| --- | --- |
| `lib.rs` | Startup dispatch uses a concrete backend enum. Generic Serde CRUD under `async_trait` still boxes futures, lists collect a `Vec<T>` and watches use `BoxStream`. Expose bounded pages and concrete cursors. |
| `etcd.rs` | Update compares the object's mod revision inside an etcd transaction. Preserve that atomic boundary. Its inclusive watch start needs translation from the API's exclusive resume token. |
| `concurrency.rs` | Empty RV maps to absent. Keep absence distinct from zero and let each API strategy decide whether an unconditional operation is legal. |
| `redb.rs` | The adapter wraps `tunnr_etcd::Store`, mirrors current state in RAM and uses blocking tasks. Its replay-then-stream and stale-update tests are useful backend acceptance cases. Bound resident object bytes. |
| `rhino.rs` | SQLite and Redis share a backend interface. The compaction probe converts miscellaneous backend failures to false. Carry typed storage errors through the read itself. |
| `etcd.rs`, `redb.rs`, `rhino.rs` | RV injection repeatedly parses and encodes JSON metadata. Carry modification revision beside the encoded object until response projection. |

## Persistent representation

Use big-endian integer components and length-delimited canonical resource keys with prefix range bounds.
Key identity is group/resource, scope, namespace and name. Served API versions share a storage key.
A single applier executes committed commands in log order. One command mutates at most one resource.
A group commit can contain many commands, each with its own result and revision.
Bootstrap a nonzero collection revision. Increment once per effective persisted resource change.
Conflicts, failed reads, membership changes, compaction and Raft no-ops consume no object revision.

| redb table | Key → value |
| --- | --- |
| Head | Resource key → current version pointer and UID |
| Versions | (key, revision) → immutable envelope or tombstone |
| Changes | Revision → key, before pointer, after pointer, operation |
| Meta | Applied Raft index/term, membership, cluster ID, schema epoch, current revision, history floor |
| Requests | Internal proposal identity → deterministic outcome for bounded transport retry |

A redb transaction installs all effects, including its applied index, atomically.
Build a pinned read view from one transaction. Seek the newest version at or before the requested revision.
Scan distinct historical keys for old lists, including keys subsequently deleted. Bound scanned bytes per slice.
Encode envelopes with a versioned Protobuf schema containing storage GVK, codec ID, UID and payload.
Use Kubernetes-compatible Protobuf for supported built-ins and lossless JSON for unstructured data.
Retain unknown fields where the resource schema permits them, including CRD preserved subtrees.
Admission, conversion, defaulting and generation policy run at the API boundary.
Replicate the resolved bytes, UID and timestamps. Apply never calls a clock, webhook or random generator.
Use rkyv only if a benchmark justifies a disposable local cache. Disk and peer formats need version negotiation.

## Rust interface and scheduling

```rust
trait Store: Send + Sync {
    type Cursor: WatchCursor + Send;
    fn get(&self, q: Get) -> impl Future<Output = Result<Record>> + Send;
    fn page(&self, q: ListPage) -> impl Future<Output = Result<Page>> + Send;
    fn propose(&self, op: ConditionalWrite) -> impl Future<Output = Result<Outcome>> + Send;
    fn watch(&self, q: WatchAfter) -> impl Future<Output = Result<Self::Cursor>> + Send;
}
trait WatchCursor {
    fn next(&mut self) -> impl Future<Output = Result<EventBatch>> + Send;
}
```

Monomorphize handlers over the store. Share payloads via immutable `Bytes`; zero boxing applies to dispatch.
Use bounded proposal, reader and outbound byte queues. Blocking database I/O runs on dedicated workers.
The Raft loop handles ticks and network messages independently of slow disk completions.
Publish the applied frontier only after the corresponding database transaction becomes visible.
Client cancellation releases its waiter. A committed command always finishes applying.

## Stable storage and consensus

Use raft-rs with quorum checking, pre-vote and quorum-confirmed ReadIndex.
Persist entries, suffix replacement and hard state in framed, checksummed WAL batches.
Each frame identifies generation, term/index range, length and format. Validate every bound on recovery.
Reserve segment space ahead of writes. Sync the containing directory when publishing or replacing a segment.
A single writer drains already queued work immediately at low load.
Under backlog, coalesce up to 1 ms, 64 proposals or 256 KiB, whichever comes first.
An individually admissible larger entry gets its own group. Flush term/vote changes without the timer.
Batch adjacent Ready outputs only where the Raft persistence ordering permits it.
Acknowledge stable append or a granted vote only after the covering fdatasync completes.
Pipeline independent replication traffic according to the library's persistence barriers.
Commit using the Raft current-term rule and a durable majority. Reply after local committed apply.
Track appended, stable, committed, applied and checkpointed indices separately.

Run ordinary redb apply transactions with deferred durability. A durable redb checkpoint periodically
covers a consistent applied prefix. WAL retention covers every index beyond that checkpoint.
On restart, validate the checkpoint, recover hard state and replay committed entries after its applied index.
A recovered redb frontier ahead of persisted commit metadata requires quorum confirmation before serving.
Persist commit evidence covering the checkpoint before allowing log reclamation.
Discard an incomplete unacknowledged terminal frame. Quarantine interior corruption and repair from a peer.
Sync errors fence the replica from votes, stable acknowledgements and fresh reads until repaired.
A timeout yields an unknown write outcome. Internal forwards reuse a request ID and reject expired IDs.
A new Kubernetes HTTP attempt re-evaluates its ordinary preconditions.

Bootstrap requires an explicit cluster identity and voter configuration. Never auto-form a singleton on partition.
Add a learner, catch it up, then change voters via joint consensus. Authenticate peers with mutual TLS.
Quota and bandwidth limits reserve headroom for votes, heartbeats and live replication.
The leader must establish a current-term committed entry before servicing ReadIndex.
A follower serving a fresh read obtains the leader's fence and waits for its own applied index to reach it.

## Kubernetes contract

Map the target Kubernetes minor's GET, LIST and WATCH option matrices at the API boundary.
Pin that minor and its feature gates in the differential suite. [API concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/#resource-versions)

- Return RV as opaque decimal text. A row carries its last mutation RV; a list carries its snapshot RV.
- An unset RV on a most-recent read requires a quorum fence. RV zero allows any sufficiently valid local view.
- An exact list selects the requested snapshot. A minimum-RV request waits for a view at least that recent.
- Distinguish a future RV from compacted history. Bound the wait for future state using the API deadline.
- Validate unsupported parameter combinations before I/O. Handle legacy list semantics with and without limits.
- Bind opaque authenticated continue tokens to cluster, query, snapshot, expiry and next scan position.
- All pages use the original snapshot, including selector evaluation. An expired token gets the upstream 410 response.
- Compare expected RV and optional UID inside apply. Reject stale writes with Conflict and creates on existing keys with AlreadyExists.
- Preserve missing-key outcomes and strategy-specific unconditional updates. Raw, patch and status paths use the same checks.
- A watch after R reads changes strictly greater than R. A list at R followed by that watch cannot miss a change.
- Evaluate selectors on before and after images. Entry yields ADDED, continued membership MODIFIED and exit DELETED.
- For deletion or selector exit, send the last matching image stamped with the transition RV.
- Implement the target minor's empty/zero watch defaults. For initial events, capture a snapshot fence, emit synthetic ADDEDs,
  then the terminal BOOKMARK with the initial-events-end annotation, then drain changes beyond the fence.
- Ordinary requested bookmarks are optional. Emit only a frontier through which the cursor has evaluated every change.
- A watch cursor pulls authoritative log batches. Notifications only wake it. Recheck the frontier after subscribing.
- A slow consumer releases read transactions between batches. On lost history, return 410 before headers or stream an ERROR Status afterward.

## Compaction, snapshots and restore

Replicate a monotonic history floor F chosen by the leader from observed revision age and disk budget.
Start with five minutes of history. Publish F before physical reclamation and expose actual retained age.
Keep the latest version per key at or before F plus every later version needed for snapshots and event before-images.
Tombstoned anchors can disappear only when no retained view or change references them.
Exact snapshots and watch-after cursors at F remain valid. Requests below F expire consistently across replicas.
Reclaim in bounded transactions. Throttle compaction when WAL sync latency or queue depth rises.

At a durable checkpoint export a consistent logical snapshot, including history, floor, request state and membership.
Manifest records cluster ID, included term/index, schema version, chunk sizes and cryptographic hashes.
Stream resumable bounded chunks to a staging area. Reject stale snapshots and incompatible schema epochs.
Verify the manifest and payload, sync staged files, then atomically publish the generation and sync its directory.
Persist the matching Raft snapshot boundary before purging the prefix. Recover only a matching manifest/WAL pair.
Keep the previous recoverable generation until publication completes. Resume replication from the next index.
Restore of an older backup requires fencing old peers and invalidating cached RVs and continuation tokens.
Require a verified upper bound on previously issued RVs to bump the new revision and floor above that bound.

## Performance budget and acceptance

The supplied three-node K3s baseline is 680–1,026 MiB RSS/node and 13.1 MB/s Go allocations at 2.6 req/s.
The reported etcd p95 reached 5.5 s with roughly 11k errors under NVMe pressure. Error denominator is unknown.
These are system observations. Instrument the storage component separately before attributing any improvement.

| Proposed gate | Measurement |
| --- | --- |
| Storage resident working set ≤96 MiB/node | 10k objects averaging 2 KiB, 100 caught-up watches; report anonymous and file-backed RSS separately |
| Storage heap allocations ≤1 MB/s | Replay the 2.6 req/s trace including watch fan-out; also record whole-process allocation rate |
| Healthy HA write p95 ≤25 ms | Three baseline machines at 0.5 ms RTT, same durability and payload distribution |
| Stressed write p95 ≤250 ms | Repeat the baseline competing-I/O workload; count admission rejections, timeouts and storage errors separately |
| Acknowledged writes lost = 0 | Power-cut any one voter, force election, verify every successful write against recovered history |

Batching saves barriers during bursts. At 2.6 req/s sparse writes will usually pay one full durable flush.
If two voters stall, quorum latency includes a stalled device. Measure this separately from an isolated slow follower.
Record offered/completed rates, WAL sync histograms, group size, checkpoint bytes, apply lag and watch lag.
Run warm and cold trials with identical disk fill, workload, object mix, observation interval and client deadlines.
Report p50/p95/p99 and max through checkpoints, leader turnover and snapshot installation.

## Ownership, alternatives and release risks

- `rk-store-api` owns revisions, selectors' before/after inputs, typed errors and the static interface.
- `rk-mvcc` owns deterministic conditional apply, redb tables, floor advancement and logical export.
- `rk-raft` owns raft-rs integration, framed WAL, checkpoint fences and authenticated transport.
- `rk-storage-codec` owns prost envelopes, Kubernetes codecs, format fixtures and rolling-upgrade readers.
- SQLite offers mature transactions and backup tooling. Benchmark it behind the same apply boundary if redb checkpoint tails miss budget.
- A custom LSM adds compaction amplification, recovery code and tuning on these drives. Revisit only with measured workload evidence.
- External etcd retains a proven operational path and provides the Kubernetes oracle. An etcd v3 wire-compatible service is a separate product surface.
- Gate rollout on upstream conformance plus differential GET/LIST/WATCH, pagination, selector exit and stale-write races.
- Inject faults at each sync, suffix replacement, checkpoint and snapshot publication boundary. Check linearizability under partitions.
- Rehearse rolling upgrades with mixed readers before enabling a new writer format. Measure peak disk space with two snapshot generations.
