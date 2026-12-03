# Track 01 RFC: Storage Engine, MVCC, Consensus & Watch Log

- **Author:** Architect (Gemini 4 Neon)
- **Track:** 01 — Storage Engine, MVCC, Consensus & Watch Log
- **Status:** Draft Architecture RFC
- **Target Hardware Baseline:** 3-node HA mini-PCs, Tailscale (~0.5 ms RTT), consumer DRAM-less NVMe (vs. K3s baseline: 680–1,026 MiB RSS/node, 13.1 MB/s Go alloc churn at 2.6 req/s, 5.5 s etcd p95 stalls, 11k etcd errors)

---

## 1. Lessons from Rusternetes

Inspecting `rusternetes/crates/storage` reveals concrete architectural anti-patterns that directly compromise Kubernetes semantics, tail latency, and memory efficiency:

1. **Broken LIST→WATCH Atomicity & Non-Snapshot Pagination:** `Storage::list<T>` (`crates/storage/src/lib.rs:55`) returns `Result<Vec<T>>` with no snapshot revision. Consequently, every API handler (`api-server/src/handlers/pod.rs:1100`, `deployment.rs:392`, `watch.rs:197`) calls `list()` and then *separately* calls `current_revision()`, opening a race window where concurrent writes are missed or assigned a mismatched `resourceVersion`. In `etcd.rs:305–399`, paginated `list()` does not pin `with_revision(first_page_rev)` across pages, yielding torn multi-page snapshots.
2. **Repeated JSON Surgery on Every Hot Path:** `Storage` couples persistence to `T: Serialize + DeserializeOwned` (`lib.rs:34–57`). Every backend (`etcd.rs:48–60`, `redb.rs:69–82`, `rhino.rs:96–106`) performs `parse → serde_json::Value → mutate metadata.resourceVersion → re-serialize → deserialize<T>` on reads, writes, lists, and watch events—2–3× redundant parse/alloc cycles per operation.
3. **Unbatched CoW `fsync` Amplification on Consumer NVMe:** `RedbStorage` (`redb.rs:84–93`) mirrors live state in RAM (a sound read optimization), but dispatches every write as an isolated `spawn_blocking` CoW B-tree commit (`"a write is one fsynced redb commit"`). Each commit dirties $O(\log N)$ 4 KiB pages and triggers `fsync` barriers; without group-commit, concurrent Lease heartbeats serialize onto DRAM-less NVMe cache flushes.
4. **Heap-Boxed Traits & Unbounded/Lossy Watch Plumbing:** `#[async_trait]` (`lib.rs:31`) heap-boxes every storage future, and `WatchStream` boxes every stream. `redb.rs:250` uses `mpsc::unbounded_channel` (slow-watcher OOM risk), while `memory.rs:24` uses `broadcast::channel(1000)` (silent event drops). `WatchEvent` (`lib.rs:74–78`) clones `String` payloads per subscriber.
5. **Backend Drift & Leaky Abstractions:** `MemoryStorage` (`memory.rs:215, 242`) ignores revisions on watch, returns Unix timestamps for `current_revision()`, and skips CAS checks. `etcd.rs:231–263` and `rhino.rs:216–258` use multi-RTT non-atomic read-then-write paths when `resourceVersion` is absent. `etcd.rs:463–475` must fabricate stub JSON when etcd compacts `prev_kv`. All backends duplicate `AuthzStorage` using fragile `std::any::type_name::<T>().contains(...)` routing (`etcd.rs:598`, `redb.rs:286`), and controller `workqueue.rs` is bundled inside storage.

---

## 2. First-Principles Architecture

A Kubernetes control plane's live working set is compact (typically 20–150 MiB for 10–500 nodes), overwhelmingly read/watch-heavy (~100:1), and totally ordered by a single 64-bit monotonic revision. Running an external Go/BoltDB etcd daemon or a disk-bound B-tree per write fights both the workload and DRAM-less NVMe physics.

RustKube replaces external etcd + BoltDB with a **unified, embedded consensus-storage engine (`rustkube-store`)** built on four tightly integrated layers:

```text
  API Server / Registry (Typed K8s Codec: Protobuf built-ins, JSON CRDs)
                                  │  (Zero-box RPITIT KvStore trait, opaque Bytes)
  ┌───────────────────────────────▼───────────────────────────────────────────┐
  │  rustkube-raft: openraft (3/5-node HA via QUIC/gRPC) | Single-Node Fast   │
  │   • Linearizable ReadIndex (0 fsyncs)  • Pipelined AppendEntries          │
  │   • Async Zstd Snapshot Streaming      • Deterministic TTL Lease Expiry   │
  └───────────────┬─────────────────────────────────────────┬─────────────────┘
                  │ Raft Log + Group-Commit                 │ State Machine Apply
  ┌───────────────▼──────────────────┐    ┌─────────────────▼─────────────────┐
  │  rustkube-wal (Sequential Disk)  │    │  rustkube-mvcc (Lock-Free RAM)    │
  │  • Pre-allocated 64 MiB segments │    │  • ArcSwap<CowBTree> (LiveTree)   │
  │  • Adaptive group-commit batcher │    │  • HistoryRing (Per-rev COW roots │
  │  • pwritev + single fdatasync    │    │    + Arc<WatchDelta> events)      │
  │  • rkyv zero-copy frames + CRC32C│    │  • WatchHub prefix trie (bounded) │
  └──────────────────────────────────┘    └───────────────────────────────────┘
```

### 2.1 Consensus & Deployment Modes (`openraft`)
- **HA Mode (3/5 nodes):** Embedded `openraft` over persistent multiplexed connections (`tonic`/HTTP2 or `quinn`/QUIC with mTLS). Enables `PreVote`, `CheckQuorum`, pipelined log replication, and Raft `ReadIndex` for linearizable reads without writing to disk. Followers transparently forward mutations to the leader or return leader hints for client-side routing.
- **Single-Node Edge Mode:** Runs the *exact same* `rustkube-wal` + `rustkube-mvcc` engine with a local single-voter committer (zero network RTT, single-process binary). Can be promoted online to 3-node HA via standard Raft `AddLearner` → `ChangeMembership` without migrating data formats.
- **Single Source of Durability:** The WAL *is* the durable Raft log—eliminating etcd's double-write penalty (etcd WAL + BoltDB B-tree).

### 2.2 Segmented Append-Only WAL & Adaptive Group Commit (`rustkube-wal`)
Consumer DRAM-less NVMe drives stall when forced to flush scattered 4 KiB random writes and filesystem inode metadata updates.
- **1× Write Amplification:** Mutations append sequentially to pre-allocated (`fallocate`) 64 MiB segment files. Because file size never grows during appends, `fdatasync` skips ext4/XFS metadata journaling, cutting flush latency 3–10×.
- **Adaptive Group Commit:** A dedicated single writer thread drains an `mpsc` channel of pending Raft log batches while the previous `fdatasync` executes (with an adaptive micro-linger of `0 ms` when idle, up to `1–2 ms` under concurrent load). All queued batches are written via one `pwritev` and committed with **one `fdatasync`**, coalescing concurrent node Lease heartbeats and pod status updates.
- **Framing & Recovery:** Each WAL frame has a fixed 24-byte header (`epoch: u32`, `payload_len: u32`, `raft_term: u64`, `raft_index: u64`) + `rkyv`-archived `LogPayload` + trailing `crc32c: u32` (`crc32fast`). Recycled 64 MiB segments bump `epoch` so torn writes on power loss fail either the epoch or CRC check and are cleanly truncated on startup (Raft safely overwrites uncommitted tails).
- **Zero-Stall Async Snapshots & Transfer:** Every 64 MiB of WAL or 50,000 revisions, a background worker clones the O(1) `Arc<CowBTree>` root, streams key-sorted `(key, StoredRecord)` records plus active leases into a `zstd`-compressed, CRC32C-verified snapshot file, atomically renames + `fsync`s the parent directory, and signals Raft to recycle old WAL segments. Lagging or newly joining HA nodes receive the snapshot via chunked `openraft::InstallSnapshot` RPCs (1 MiB chunks), rebuild `LiveTree` off-path, atomically swap `ArcSwap<LiveTree>`, and rebase `compacted_rev = snapshot_rev`—zero write stalls on the leader.

### 2.3 In-Memory Persistent MVCC & Watch Hub (`rustkube-mvcc`)
All live `GET`, `LIST`, and `WATCH` operations execute entirely in RAM with zero disk I/O:
- **Persistent COW B-Tree (`LiveTree`):** An `Arc`-based copy-on-write B-tree (branching factor $B = 32$; depth $\le 3$ for 30,000 keys) published via `arc_swap::ArcSwap<LiveTree>`. Every write copies only the root-to-leaf path (~1.5 KiB) and stores `Arc<StoredRecord>` (`create_rev`, `mod_rev`, `version`, `lease_id`, `codec`, `payload: Bytes`).
- **Bounded `HistoryRing`:** A `VecDeque<RevisionEntry>` retaining the last 5 minutes (default, K8s standard) or up to `max_history_bytes` (default 64 MiB). Each `RevisionEntry` holds `{ rev: Revision, root: Arc<LiveTree>, deltas: SmallVec<[Arc<WatchDelta>; 1]>, ts_ms: u64 }`.
  - **O(1) Point-in-Time Snapshots:** Any uncompacted revision `N` has an exact immutable `Arc<LiveTree>` root—making historical `GET`, `LIST(rv=N, Exact)`, and multi-page `continue` pagination lock-free and 100% consistent.
  - **O(1) Disk-Free Compaction:** Compacting to `compact_rev` pops entries `< compact_rev` from `HistoryRing`, immediately releasing old tree path nodes and superseded `Bytes` payloads via `Arc` drop—zero disk compaction I/O.
- **Bounded `WatchHub` with Catch-Up Cursors:** Subscribers register on a prefix trie with a **bounded** channel (default 256 `Arc<WatchDelta>` frames—zero payload copy across watchers). If a slow watcher fills its channel, it is detached from the hot push path and marked `lagged_at_rev` to resume via a background `HistoryRing` cursor when it drains; if compaction overtakes `lagged_at_rev`, the stream yields `StoreError::Compacted` (`410 Gone`). Neither the writer nor cluster memory can be starved by a slow client.

### 2.4 Binary Encoding & Zero-Box Storage Trait
Storage is strictly **schema-agnostic**: it never parses JSON or mutates `metadata.resourceVersion`.
- **Payload Codec:** Built-in K8s objects (`Pod`, `Node`, `Lease`, `Endpoints`, `Deployment`, etc.) are stored in canonical **Kubernetes Protobuf** (`application/vnd.kubernetes.protobuf`), while CRDs store raw UTF-8 JSON bytes. `resourceVersion` is returned out-of-band in `RecordMeta.mod_rev` and injected once by the API codec layer.
- **WAL/IPC Framing:** `rkyv` (validated with `bytecheck`) is used for WAL entries, Raft RPC payloads, and snapshot headers for zero-copy recovery.
- **Zero-Box RPITIT Trait (`rustkube-store-api`):** Eliminates `#[async_trait]` boxing; runtime backend selection uses static enum dispatch (`enum StoreBackend`).

```rust
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Revision(pub u64);

#[derive(Clone, Debug)]
pub struct StoredRecord {
    pub create_rev: Revision,
    pub mod_rev: Revision,
    pub version: u64,
    pub lease_id: u64,
    pub codec: CodecKind, // Protobuf | Json
    pub payload: bytes::Bytes,
}

#[derive(Clone, Debug)]
pub enum Compare {
    VersionEq { key: Bytes, expected: u64 },
    ModRevEq { key: Bytes, expected: Revision },
    CreateRevEq { key: Bytes, expected: Revision },
}

#[derive(Clone, Debug)]
pub enum TxnOp {
    Put { key: Bytes, value: Bytes, codec: CodecKind, lease_id: u64 },
    Delete { key: Bytes, return_prev: bool },
    Get { key: Bytes },
}

#[derive(Clone, Debug)]
pub enum WatchFrame {
    Event { rev: Revision, kind: EventKind, key: Bytes, record: Arc<StoredRecord>, prev: Option<Arc<StoredRecord>> },
    Bookmark { rev: Revision, initial_events_end: bool },
}

pub trait KvStore: Send + Sync + 'static {
    type WatchStream: futures_core::Stream<Item = Result<WatchFrame, StoreError>> + Send + Unpin;

    /// Wait-free local revision (for rv=0 / diagnostics).
    fn local_revision(&self) -> Revision;

    /// Linearizable quorum barrier (Raft ReadIndex; no-op in single-node).
    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send;

    fn get(&self, key: &[u8], opts: ReadOpts)
        -> impl Future<Output = Result<GetResp, StoreError>> + Send;

    /// Atomically returns (snapshot_rev, items, next_continue_key).
    fn list(&self, req: ListReq<'_>)
        -> impl Future<Output = Result<ListResp, StoreError>> + Send;

    /// Single atomic Raft-replicated CAS transaction (Create / Update / Preconditioned Delete).
    fn txn(&self, req: TxnReq)
        -> impl Future<Output = Result<TxnResp, StoreError>> + Send;

    fn watch(&self, req: WatchReq)
        -> impl Future<Output = Result<Self::WatchStream, StoreError>> + Send;

    fn compact(&self, rev: Revision)
        -> impl Future<Output = Result<(), StoreError>> + Send;

    fn lease_grant(&self, ttl_secs: u64)
        -> impl Future<Output = Result<u64, StoreError>> + Send;
    fn lease_keepalive(&self, lease_id: u64)
        -> impl Future<Output = Result<u64, StoreError>> + Send;
    fn lease_revoke(&self, lease_id: u64)
        -> impl Future<Output = Result<(), StoreError>> + Send;
}
```

---

## 3. Kubernetes Compatibility Invariants

| Requirement | RustKube Track 01 Guarantee |
| :--- | :--- |
| **`resourceVersion` Monotonicity** | Strictly increasing `u64` Raft-applied `Revision`; serialized as decimal string on the K8s API. Never wall-clock time. |
| **`LIST` Consistency & Semantics** | `rv=""` executes `read_index()` then reads `LiveTree` at that revision; `rv="0"` reads local `ArcSwap<LiveTree>` (0 RTT); `rv="N"` with `Exact` reads `HistoryRing[N].root` (or `410 Gone` if compacted); `NotOlderThan` awaits `local_revision() >= N`. Every `ListResp` carries its exact `snapshot_rev`. |
| **Snapshot-Pinned Pagination** | `continue` encodes `(snapshot_rev, last_key)` (HMAC-signed). Subsequent pages seek `HistoryRing[snapshot_rev].root` strictly past `last_key`, returning `410 Gone` if compacted—zero skipped or duplicated objects. |
| **Optimistic Concurrency (CAS)** | `Create` uses `Txn` (`Version == 0 → Put`, else `AlreadyExists`/`409`); `Update` uses `Txn` (`ModRevision == expected_rv → Put`, else `Conflict`/`409` with current `mod_rev`); `Delete` supports `ModRevision` / metadata UID preconditions and atomically returns `prev_kv`. |
| **Watch, `prev_kv` & `410 Gone`** | `watch(start_rev)` returns `StoreError::Compacted` (`410 Gone`) iff `start_rev > 0 && start_rev < compacted_rev`. `ADDED` iff `version == 1`, `MODIFIED` iff `version > 1`, `DELETED` always includes full `prev_kv` from `Arc<StoredRecord>` (never lost to compaction). |
| **Bookmarks & Streaming Lists** | Supports `sendInitialEvents=true` (K8s 1.27+ WatchList): takes O(1) `LiveTree` snapshot at `snap_rev`, emits `ADDED` for all keys, emits `WatchFrame::Bookmark { rev: snap_rev, initial_events_end: true }`, then streams `HistoryRing[snap_rev+1..]` → live `WatchHub`. Periodic `Bookmark(rev)` frames advance idle watchers past compaction windows. |
| **Object TTLs (`Events`)** | Deterministic Raft-replicated Lease table: leader proposes `LeaseExpire(id)` commands upon expiry, guaranteeing identical TTL deletes across all replicas. |

---

## 4. Performance Budget & Expected Gains

Measured against the 3-node K3s mini-PC baseline (Tailscale 0.5 ms RTT, DRAM-less NVMe):

| Metric | K3s / Embedded etcd Baseline | Track 01 Target Budget | Mechanism |
| :--- | :--- | :--- | :--- |
| **Storage + Consensus RSS** | ~300–500 MiB (of 680–1,026 MiB) | **≤ 60–80 MiB** (10k objs + 5m history) | No Go GC heap; compact Protobuf `Bytes`; COW structural sharing |
| **Write p95 Latency (3-node)** | 5,500 ms stalls (11k etcd errors) | **3–15 ms** | Pre-allocated sequential WAL + group-commit `fdatasync` + 0.5 ms RTT |
| **Read Latency (`rv=0` / `rv=""`)** | 1–10 ms (gRPC + JSON + locks) | **< 50 µs (`rv=0`) / ~1.5 ms (`rv=""`)** | Wait-free `ArcSwap<LiveTree>` / Raft `ReadIndex` (0 disk I/O) |
| **Steady Alloc Churn (2.6 req/s)** | 13.1 MB/s (Go) | **< 200 KiB/s** (~65× reduction) | Zero-box RPITIT, `Bytes` refcounting, `Arc<WatchDelta>` fan-out |
| **Snapshot / Compaction Stall** | Hundreds of ms (BoltDB freelist) | **0 ms write-path stall** | O(1) COW root clone → async zstd write; RAM-only `HistoryRing` pop |

---

## 5. Crate Boundaries, Key Dependencies & Risks/Trade-offs

### 5.1 Workspace Crate Layout
- `rustkube-store-api`: `KvStore` trait, `TxnReq`/`ListReq`/`WatchFrame`, `Revision`, `StoreError`, `CodecKind`. Zero heavy runtime deps.
- `rustkube-wal`: Pre-allocated segmented WAL, adaptive group-commit writer, `rkyv` framing, `CRC32C` verification, crash recovery.
- `rustkube-mvcc`: COW B-tree (`LiveTree`), bounded `HistoryRing`, compaction, deterministic TTL lease index, `WatchHub` prefix trie.
- `rustkube-raft`: `openraft` `RaftLogStorage` (over `rustkube-wal`) & `RaftStateMachine` (over `rustkube-mvcc`), peer transport, zstd snapshot transfer, `ReadIndex`, single-node fast-path.
- `rustkube-store`: Static-dispatch `StoreBackend` (`EmbeddedRaft`, `SingleNode`, `Memory`, optional feature-gated `EtcdCompat` migration bridge). *Note: Controller `WorkQueue` moves to `rustkube-controller-runtime`; `AuthzStorage` is removed in favor of typed `Registry<S>`.*

### 5.2 Key Dependencies
`openraft` (0.9+), `bytes`, `arc-swap`, `parking_lot`, `rkyv` (+ `bytecheck`), `crc32fast`, `zstd`, `tonic` / `quinn`, `tokio`, `futures-core`, `smallvec`, `thiserror`, `tracing`.

### 5.3 Risks & Trade-offs
1. **RAM Ceiling on Very Large Objects/Clusters:** Keeping all live values in RAM excels for edge/homelab/mid-size clusters (<100k objects, <300 MiB), but oversized ConfigMaps/Secrets could pressure 4–8 GiB mini-PCs. *Mitigation:* Enforce K8s 1.5 MiB object limit; Phase 2 supports transparent blob spill-to-disk for values >64 KiB (storing only `(seg_id, offset, len)` in `LiveTree`).
2. **Power-Loss Safety on Consumer NVMe (No PLP):** DRAM-less NVMe drives can tear sectors on sudden power cut. *Mitigation:* Per-frame `CRC32C` + epoch-tagged segments ensure clean tail truncation on reboot; expose configurable `fsync` vs. `fdatasync` / `O_DSYNC` durability modes and `io_uring` `REQ_F_FUA` where supported.
3. **Tailscale Jitter Triggering Spurious Elections:** Transient Tailscale DERP fallback or key rotation can spike RTT >100 ms. *Mitigation:* Enable `PreVote` + `CheckQuorum`, default heartbeat 150 ms / randomized election timeout 1,000–2,000 ms, and export peer RTT histograms.
4. **Custom WAL/MVCC Verification Burden:** Custom storage code carries higher correctness risk than wrapping etcd. *Mitigation:* Prototype `LiveTree` with `imbl::OrdMap` (swappable for a custom B-tree after benchmarking), run deterministic Raft fault-injection tests (network partitions, crash/restart, torn-WAL fuzzing), and gate CI on upstream Kubernetes API/watch conformance tests.
