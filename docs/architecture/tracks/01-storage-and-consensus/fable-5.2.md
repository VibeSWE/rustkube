# Track 01 RFC: Storage Engine, MVCC, Consensus & Watch Log

- **Author:** Claude Fable 5.2 (architect 3 of 3)
- **Status:** Proposal
- **Scope:** everything below the API server's `storage.Interface` equivalent: durability, revisions, replication, watch history.

All numbers in §4 are design targets or estimates, not measurements. Nothing here has been benchmarked on the target hardware yet.

## 0. Thesis

The baseline's problem is not throughput (2.6 req/s). It is per-commit latency tails and layering: every Kubernetes write crosses gRPC, etcd's Raft WAL fsync, a bbolt copy-on-write B-tree commit, and then gets copied again into the apiserver watch cache. On a DRAM-less consumer NVMe each `FLUSH` can stall for seconds, and one stalled disk on the leader stalls the cluster.

The design is therefore **one log, in-process**:

1. The Raft log **is** the WAL **is** the MVCC revision log **is** the watch history. One sequential write per commit batch, no second B-tree store.
2. Live state lives in RAM (a homelab cluster is tens of MB); disk holds only the log tail plus a periodic checkpoint.
3. The leader's disk write runs in parallel with replication, so a commit needs the two fastest of three disks, not the leader's disk.
4. Transactions are evaluated on the leader *before* proposal, so the log contains only effects and every entry is exactly one watch event.

Kubernetes compatibility is enforced at the storage contract (§3), not by speaking etcd's wire protocol.

## 1. Lessons from Rusternetes (`rusternetes/crates/storage`)

**Worth keeping**

- `redb.rs` (module doc, `get`, `list`): current state mirrored in RAM, so reads never touch disk. This is the right shape for control-plane-sized data.
- `redb.rs::watch_from_revision`: one `Arc<Event>` shared by all watchers rather than a copy each.
- `redb.rs::new` compactor loop: every 5 min compact to the revision seen 5 min earlier, matching what kube-apiserver asks of etcd.
- `redb.rs::map_err`: `Conflict` and `Compacted` are distinct typed errors that map to 409 and 410.
- `etcd.rs::update` (lines 172–184): the failed-compare branch returns the current KV, so a retry needs no extra read.

**Problems to design out**

| Pattern | Where | Consequence |
|---|---|---|
| Trait is generic over `T: Serialize + DeserializeOwned` and uses `#[async_trait]` | `lib.rs:31-71` | Storage is welded to serde/JSON, is not object-safe, and boxes a future per call. `update_raw(&serde_json::Value)` exists only to escape the typing. |
| `list() -> Vec<T>` returns no revision, has no limit/continue | `lib.rs:56`, `etcd.rs::list` | Caller must call `current_revision()` separately, so list-then-watch has a gap or a duplicate window. Paging is internal only. |
| `delete(key) -> ()` has no precondition and returns no previous value | `lib.rs:53`, `etcd.rs:289-303` | Cannot express UID/resourceVersion-preconditioned delete; the DELETED event must be reconstructed elsewhere. |
| Unconditional update is get, put, get (three round trips, not atomic) | `etcd.rs:232-262` | Lost updates; the returned `resourceVersion` can belong to another writer. `rhino.rs:213-250` papers over the same race with a single retry. |
| `inject_resource_version` parses to `serde_json::Value`, mutates, reserializes, then parses again into `T` | `etcd.rs:48-58`, `redb.rs::decode`, `rhino.rs:96-103` | Three full passes and several allocations per object per read, on every backend. |
| One fsynced commit per write via `spawn_blocking` | `redb.rs::blocking` | No group commit: N concurrent writes cost N flushes, the worst case for consumer NVMe. |
| Unbounded watcher channel | `redb.rs::watch_from_revision` (`unbounded_channel`) | A stuck watcher grows memory without limit. |
| `broadcast(1000)` with `while let Ok(..)` | `memory.rs:24`, `memory.rs::watch` | A lagging watcher's stream ends silently, with no error and no 410. |
| Test backend has fake semantics | `memory.rs:215-248` | `watch_from_revision` ignores the revision; `current_revision()` is the wall clock. Tests cannot catch revision bugs. |
| Deserialize failures are logged and skipped in `list`; a missing `prev_kv` gets a fabricated object | `redb.rs::list`, `etcd.rs` ~460-475 | Silent data loss and invented state. |
| Hand-written 5-variant enum dispatch for every method | `lib.rs:176-390` | ~200 lines of boilerplate per trait; backends drift apart in behaviour. |
| Key routing by `type_name::<T>().contains("Role")` | `redb.rs` `AuthzStorage` impl | Stringly-typed; unknown types go to `/registry/unknown/`. |
| `workqueue.rs` lives in the storage crate | `lib.rs:14` | Controller machinery leaked into the storage boundary. |

The overall lesson: several interchangeable backends behind a lowest-common-denominator trait give several subtly different semantics. RustKube ships **one engine** with swappable *devices* (disk, network, clock) underneath it.

## 2. First-Principles Architecture

### 2.1 Decision summary

| Question | Decision | Why not the alternative |
|---|---|---|
| Consensus | Embedded Raft using the `raft` crate (tikv/raft-rs) as a sans-IO core | External etcd keeps the gRPC hop, Go RSS and bbolt. `openraft` owns the async storage contract we need to control. Hand-written Raft is the largest correctness risk for the least gain. |
| On-disk store | Custom segmented append-only log plus full checkpoints | redb/SQLite/bbolt add a second durable write and B-tree page amplification per commit. An LSM adds background compaction I/O that competes with fsync on the same drive, for data that fits in RAM. |
| State | In-memory MVCC index, rebuilt from checkpoint + log tail | Disk-resident index is unnecessary below roughly 1 GB of live objects. |
| Value encoding | Opaque `Bytes`; the API server chooses (Kubernetes protobuf envelope for built-ins, JSON for custom resources, same as etcd contents) | Typed storage (Rusternetes) forces a codec into the engine. |
| Record framing | Hand-rolled fixed little-endian header + CRC32C | rkyv has no cross-version format stability and needs validation on untrusted bytes; protobuf varints prevent fixed-offset scanning. Frames are ~40 bytes of header, so nothing is gained from a framework. |
| etcd wire API | Not on the hot path. Optional `rk-etcd-shim` (Range/Txn/Watch/Compact subset) for running upstream kube-apiserver against the engine as a conformance oracle, and for importing existing clusters | Being etcd-compatible internally would re-import its layering. |

### 2.2 Write pipeline

```
txn() ──► proposer (leader) ──► batcher ──┬─► log thread: pwrite + durable sync ──┐
          evaluate Expect against         │                                       ├─► quorum ─► apply ─► ack + watch hub
          speculative state, assign rev   └─► AppendEntries to peers (parallel) ──┘
```

- **Evaluate upstream of Raft.** The leader checks the precondition against applied state plus its own in-flight proposals and assigns the revision. Only successful mutations are proposed. This is safe because of Raft log matching: if entry *i* commits, its prefix is exactly the one the leader evaluated against. A new leader evaluates nothing until its term-start no-op has applied. Followers apply effects without re-checking.
- **Revision ≠ Raft index.** No-ops and membership changes consume indices but not revisions. Each entry carries its revision; revisions are dense and strictly increasing.
- **Group commit without timers.** The in-flight sync is the batching window: everything that arrives while batch *N* is syncing becomes batch *N+1* (capped at 1 MiB or 1,024 entries). At low load latency is one sync; under burst, throughput scales with batch size.
- **Parallel leader persistence.** The leader sends `AppendEntries` before its own write is durable and counts itself in the quorum only once it is (raft-rs async-persist path). Commit latency is the second-fastest of three disks plus one RTT.
- **Heartbeats never wait on disk.** The Raft tick and heartbeat path runs on its own task with its own peer connection. A leader with a stalled disk keeps its lease and keeps committing through the followers. If its sync p99 stays above a threshold while followers are healthy, it transfers leadership.

### 2.3 Log and fsync design for consumer NVMe

- **Segments:** 64 MiB files, preallocated and **zero-filled off the hot path**, then recycled by rename. Appends are therefore pure overwrites of allocated blocks: no extent conversion, no filesystem journal commit inside the sync.
- **Sync primitive:** `O_DIRECT | O_DSYNC` with 4 KiB-aligned batch frames. On filesystems using iomap direct I/O (XFS, ext4), a pure overwrite on a FUA-capable device is issued as a single FUA write rather than a write followed by a whole-device `FLUSH`. That matters when the same drive is also absorbing image pulls and container logs. This must be validated per drive; the fallback is buffered `pwrite` + `fdatasync`, selected at startup by a probe.
- **Batch frame:** `{magic, term, first_index, count, len, crc32c}` then records, padded to 4 KiB. A torn tail is detected by CRC and truncated on recovery.
- **Record:** `{rev, kind: Put|Delete|Compact|Conf|Noop, create_rev, prev_mod_rev, ttl, key_len, val_len}` + key + value. `prev_mod_rev` lets a catch-up watcher find the previous value without an index.
- **One dedicated OS thread** owns the log file descriptor. No `spawn_blocking` per write. io_uring is a later optimisation, not a dependency.
- **Checkpoint:** a sequential dump of live state at revision *S* (header carries *S*, compact revision, Raft index/term, membership), written rate-limited to a temp file, synced, renamed. Segments wholly below *S* and below the slowest follower's match index are recycled. Total write amplification is roughly 1× plus checkpoint size per interval; there is no record-level compaction rewrite.
- **The checkpoint file is also the Raft snapshot and the backup format.** One code path, exercised constantly.

### 2.4 In-memory MVCC

```rust
pub struct Rev(NonZeroU64);

struct KeyEntry {                    // one per live or recently-dead key
    create_rev: Rev,
    versions: SmallVec<[Version; 1]>,  // ascending; most keys hold exactly one
}
struct Version { mod_rev: Rev, body: Body }
enum Body { Live(Bytes), Tombstone, Spilled(LogLoc) }   // superseded values demote to a log location

index:       crossbeam_skiplist::SkipMap<Key, parking_lot::RwLock<KeyEntry>>
visible_rev: AtomicU64      // published after apply; readers never see a partial batch
compact_rev: AtomicU64
history:     byte-bounded ring of Arc<Event> (default 16 MiB) for watch catch-up
```

- **Single writer** (the apply loop) mutates; readers are lock-free on the skiplist and take an uncontended per-key read lock.
- **Snapshot read at revision R:** walk the range, take the newest version `<= R`, skip tombstones. This serves paginated lists pinned to the first page's revision, exactly as etcd does.
- **Linearizable reads** use batched ReadIndex: one heartbeat round confirms leadership for every read queued during it, then waits for `visible_rev >= read_index_rev`. Followers can serve them by asking the leader for the index. No fsync.
- **Because the engine is in-process, this index is the apiserver's watch cache substrate.** Track 02 should build on `Snapshot` and the event ring rather than keep a second copy of every object.

### 2.5 Public surface (zero-box)

```rust
pub enum Expect { Absent, ModRev(Rev), Exists, Any }
pub enum Mutation { Put { value: Bytes, ttl: Option<Duration> }, Delete }
pub struct Txn<'a> { pub key: &'a [u8], pub expect: Expect, pub op: Mutation }

pub enum TxnOutcome {
    Applied { rev: Rev, prev: Option<Kv> },   // prev feeds the DELETED / MODIFIED event
    Failed  { current: Option<Kv> },          // retry without a second read
}

impl<D: LogDevice, N: Transport, C: Clock> Store<D, N, C> {
    pub async fn txn(&self, t: Txn<'_>) -> Result<TxnOutcome, StoreError>;
    pub fn snapshot(&self, at: ReadAt) -> Result<Snapshot<'_>, StoreError>;   // Latest | Exact(Rev) | NotOlderThan(Rev)
    pub async fn linearizable_rev(&self) -> Result<Rev, StoreError>;
    pub fn watch(&self, range: KeyRange, after: Rev, opts: WatchOpts) -> Result<Watch, StoreError>;
    pub async fn compact(&self, upto: Rev) -> Result<(), StoreError>;
}
impl Snapshot<'_> {
    pub fn rev(&self) -> Rev;
    pub fn get(&self, key: &[u8]) -> Option<KvRef<'_>>;
    pub fn range(&self, r: KeyRange, start_after: Option<&[u8]>) -> impl Iterator<Item = KvRef<'_>>;
}
```

- No `dyn`, no `async_trait`, no `BoxStream`, no generic `T` in the storage API. `Store` is one concrete type; `LogDevice`, `Transport` and `Clock` are the only traits, monomorphised, using native `async fn` in traits.
- `Watch` is a concrete `Stream` yielding `WatchBatch { events: SmallVec<[Arc<Event>; 8]>, progress: Rev }`.
- `resourceVersion` is never stored in the value. The typed decoder in Track 02/03 sets it from `mod_rev`; no JSON re-parse.
- Tests use the same engine over a simulated `LogDevice`/`Transport`/`Clock`, so test semantics equal production semantics.

### 2.6 Watch hub

- Watchers are indexed by key-range prefix (in practice one bucket per resource and namespace). The writer does one lookup per event and pushes an `Arc<Event>` into each matching **bounded** queue.
- A full queue cancels that watcher with `StoreError::SlowWatcher`; the API server closes the stream and the client resumes from its last revision. The writer never blocks and memory is bounded.
- `watch(after = R)`: reject with `Compacted` if `R < compact_rev`; otherwise replay from the ring, falling back to log segments, then splice to live under the hub lock so no event is lost or duplicated.
- Every event carries `prev: Option<Kv>`, so label/field-selector watches can synthesise ADDED/DELETED transitions and DELETED carries the last object state.
- Progress: each idle watcher gets a `progress` revision at a configurable interval (bookmarks), and on demand (`request_progress`) for consistent reads served from cache.

### 2.7 Compaction, TTL, snapshots, membership

- **Compaction is a replicated log entry** (`Compact{rev}`), so every node returns 410 for the same revisions. Applying it trims version chains and drops dead keys; segment reclamation follows the next checkpoint. Default policy: every 5 min, compact to the revision of 5 min ago; the API server may also drive it.
- **TTL** (needed for `Event` objects) is a per-key expiry. Only the leader's clock is consulted; expiry is an ordinary proposed `Delete`, so it is deterministic and emits a normal watch event. No general lease API.
- **Snapshot transfer:** a follower behind the oldest retained segment receives the newest checkpoint plus tail segments as CRC'd, resumable chunks on a bulk connection separate from the heartbeat connection.
- **Membership:** learners first, then joint consensus; PreVote and CheckQuorum on. Leader transfer on graceful shutdown.
- **Single-node edge mode** is the same engine with one voter: no transport, commit equals local durability. Growing to three nodes is a membership change, not a migration.
- **Relaxed durability (opt-in, single-node only):** acknowledge after `pwrite`, sync within a bounded window of at most *W* revisions. After an unclean shutdown the engine skips the revision counter forward by *W*, so no client ever holds a `resourceVersion` from the future. Acknowledged writes inside the window can still be lost, which is why the default is strict.

## 3. Kubernetes Compatibility Invariants

Each is a property test in the simulation harness and is cross-checked against real etcd through `rk-etcd-shim`.

1. **One cluster-wide revision counter.** `resourceVersion` is the decimal `mod_rev` of the object; it is strictly increasing across all resources and never reused, including across restarts, leader changes and snapshot restores.
2. **Create** is `Expect::Absent`; a collision returns the existing KV (maps to 409 AlreadyExists).
3. **Update** is `Expect::ModRev(rv)`; a mismatch returns the current KV (409 Conflict, or the input to a `GuaranteedUpdate` retry). There is no non-atomic unconditional path: "no resourceVersion" is `Expect::Exists`, evaluated atomically.
4. **Delete** honours the same preconditions, returns the previous value, and the DELETED event's revision is the deletion revision.
5. **Exactly one event per successful mutation**, delivered per watcher in strictly increasing revision order, with no gaps and no duplicates after resume from any non-compacted revision.
6. **List is a point-in-time snapshot** and reports the revision it was read at. `limit`/`continue` pages are all served at the first page's revision; if that revision is compacted, the answer is 410 Gone (`Expired`).
7. **`resourceVersion` read semantics:** unset means linearizable (ReadIndex); `"0"` means any local state; `NotOlderThan` waits for `visible_rev`, with a bounded wait that yields "too large resource version"; `Exact` reads the snapshot or returns 410.
8. **Watch from a compacted revision fails** with a typed error that maps to 410 Gone. It never silently starts from "now".
9. **Bookmarks/progress revisions are truthful:** a watcher that received progress *P* has received every matching event `<= P`.
10. **Committed means durable on a quorum** (strict mode). An acknowledged write survives the loss of any minority, including the leader.
11. **No stale leader reads or writes:** a partitioned ex-leader cannot acknowledge writes or serve linearizable reads (CheckQuorum + ReadIndex).
12. **Compaction is deterministic across replicas** and never removes the latest version of a live key.
13. **Storage never invents or drops data:** an undecodable record is a hard error with the key and revision, never a skipped list item or a fabricated object.
14. **Key space and values are etcd-shaped** (`/registry/<group>/<resource>/<ns>/<name>`, Kubernetes storage encodings), so etcd snapshots can be imported and upstream tooling expectations hold.

## 4. Performance Budget & Expected Gains

Baseline: 680–1,026 MiB RSS per node, 13.1 MB/s allocation churn at 2.6 req/s, etcd p95 5.5 s under fsync load, 11k etcd errors.

| Metric | Budget (target) | Basis |
|---|---|---|
| Storage RSS at 10k objects / ~30 MB live | ≤ 64 MiB | live values + index (~150 B/key) + 16 MiB event ring; no page cache dependency with `O_DIRECT` |
| Durable syncs per commit batch | 1 per node | single log; no B-tree store |
| Bytes written per mutation | payload + ~40 B header, 4 KiB-padded per batch | checkpoint adds live-size per interval (default: per 256 MiB of log) |
| HA write latency p50 | ≤ 3 ms | 0.5 ms RTT + second-fastest sync; depends on FUA cost per drive |
| HA write latency p99 | ≤ 25 ms | one disk stalling no longer stalls commit |
| HA write latency p99.9 | ≤ 250 ms | requires two of three disks stalled at once |
| Point read / list 10k keys (bytes, no decode) | < 5 µs / < 2 ms | RAM index, no I/O, no allocation per item |
| Linearizable read | ≤ 1 RTT, zero syncs | batched ReadIndex |
| Steady-state allocation | one `Bytes` per write; zero per read; one `Arc` clone per watcher per event | vs GC-managed copies at each layer |
| Watch fan-out | O(matching watchers) per event | prefix-indexed hub |
| Cold start | < 1 s | 30 MB checkpoint + tail replay |
| Election on slow leader disk | none | heartbeats decoupled from the log thread |

**Why the tail should improve.** If each disk independently stalls with probability *p* in a given window, a commit that needs the leader's disk plus one follower stalls at roughly *p*; a commit that needs any two of three stalls at roughly 3*p*². With *p* = 1% that is about 30× fewer stalled windows. The assumption of independence is weak when all three nodes take the same workload burst, so this is an upper bound on the gain, not a prediction.

**What this does not fix.** Single-node strict mode is still bounded by one consumer drive's sync latency; only batching and the FUA path help there. If the FUA path turns out not to be honoured on the target drives, p50 falls back to `fdatasync` cost and the gain is limited to "one sync instead of two or more" plus quorum tail tolerance.

## 5. Crate Boundaries, Dependencies, Risks

### 5.1 Crates

| Crate | Owns | Must not know about |
|---|---|---|
| `rk-log` | segments, batch framing, CRC, recovery, `LogDevice` trait, sync-mode probe | Raft, Kubernetes |
| `rk-mvcc` | index, version chains, `Txn` evaluation, snapshots, compaction, TTL, checkpoint format | networking |
| `rk-raft` | raft-rs driver, `Transport` trait, snapshot streaming, membership, ReadIndex | key semantics |
| `rk-store` | the `Store` facade, watch hub, metrics; the only crate Track 02 depends on | serde, API types |
| `rk-sim` | deterministic disk/network/clock with fault injection (torn writes, sync stalls, partitions, reordering) | n/a (dev-only) |
| `rk-etcd-shim` | optional etcd v3 gRPC subset + etcd snapshot import | n/a (off by default) |

No work queues, no typed API objects, no authorization key routing in this track.

### 5.2 Key dependencies

`raft` (tikv, prost codec), `bytes`, `crossbeam-skiplist`, `parking_lot`, `smallvec`, `crc32c`, `rustix` (O_DIRECT, fallocate, pwrite), `tokio` (facade and transport only; the log thread and apply loop are plain threads), `rustls` (mTLS between peers, length-prefixed frames, no gRPC on the Raft path). `tonic`/`prost` only inside `rk-etcd-shim`.

### 5.3 Risks and trade-offs

| Risk | Severity | Mitigation |
|---|---|---|
| A custom storage engine can lose data in ways mature stores no longer do | High | Small surface (append + checkpoint, no in-place update); deterministic simulation with fault injection from day one; Jepsen-style linearizability checks; upstream kube-apiserver run against the etcd shim as an oracle |
| Leader-side evaluation is subtle around leader change | High | No evaluation before the term no-op applies; in-flight table dropped on step-down; invariants 3, 5, 11 as simulation properties |
| `O_DIRECT`+`O_DSYNC` FUA behaviour varies by filesystem, kernel and drive; some consumer drives ignore or mishandle flush semantics | Medium | Startup probe, per-drive benchmark gate, `fdatasync` fallback, power-cut test rig on the actual mini-PCs |
| All state in RAM caps cluster size | Medium | Fine to roughly 1 GB live; `Body::Spilled` already allows cold values on disk; revisit only if a real workload needs it |
| Full checkpoints cause a write burst | Medium | Rate-limited, off the commit path, different file from the log; incremental checkpoints are a later option |
| raft-rs brings a protobuf dependency and its own API conventions | Low | Confined to `rk-raft`; the engine sees only "entries to persist / entries committed" |
| No etcd wire compatibility by default breaks `etcdctl`-based runbooks | Low | Native `rkctl snapshot save/restore`, plus the optional shim |
| Relaxed-durability mode can lose acknowledged writes | Accepted | Opt-in, single-node only, revision skip on unclean recovery, loudly logged |

### 5.4 Suggested build order

1. `rk-log` + `rk-sim` disk faults; recovery and torn-write properties.
2. `rk-mvcc` single-node: `Txn`, snapshots, watch hub, compaction; invariants 1–9, 12, 13.
3. `rk-store` single-node edge mode; drive measurements on the target NVMe (FUA vs `fdatasync`), which confirm or revise §4.
4. `rk-raft`: three-node HA, parallel persistence, ReadIndex, snapshot transfer; invariants 10–11.
5. `rk-etcd-shim` as conformance oracle and import path.

### 5.5 Open questions for the synthesis

- Does Track 02 accept the storage index as its watch cache, or does it need decoded objects cached separately?
- Is etcd snapshot import required for v1, or only fresh clusters?
- Which filesystem do the target nodes use? This decides whether the FUA path is available at all.
