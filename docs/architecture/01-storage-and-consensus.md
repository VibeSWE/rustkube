# Track 01: Storage Engine, MVCC, Consensus & Watch Log

*Synthesized from [neon-4.md](tracks/01-storage-and-consensus/neon-4.md), [fable-5.2.md](tracks/01-storage-and-consensus/fable-5.2.md), and [astra-6.2.md](tracks/01-storage-and-consensus/astra-6.2.md).*

---

## 1. Lessons from Rusternetes (`rusternetes/crates/storage`)

### Keep
* **In-memory read mirror (`redb.rs`):** Serving `get`/`list` from RAM avoids disk I/O on read paths.
* **Shared event fan-out (`redb.rs::watch_from_revision`):** Sharing `Arc<Event>` across watchers avoids N-way payload cloning.
* **Typed error distinction (`redb.rs::map_err`, `etcd.rs`):** Explicit `Conflict` (409) and `Compacted` (410) variants plus returning the current KV on failed CAS avoid an extra read round-trip.

### Redesign from First Principles
| Rusternetes Defect | Location | Consequence | RustKube Fix |
| :--- | :--- | :--- | :--- |
| `#[async_trait]` generic over `T: Serialize + DeserializeOwned` | `lib.rs:31-71` | Boxes a future per call; welds storage to JSON; forces `update_raw(&Value)` escape hatch | Zero-box, bytes-only `KvStore` trait (RPITIT / static enum dispatch) |
| `list() -> Vec<T>` returns no revision or pagination | `lib.rs:56`, `etcd.rs` | Separate `current_revision()` call creates list-then-watch gap/duplicate window | Atomic `list_page()` returning `(Vec<KvEntry>, Revision, Option<ContinueKey>)` |
| Repeated JSON parse/re-encode to inject `resourceVersion` | `etcd.rs:48`, `redb.rs:69`, `rhino.rs:96` | Heavy CPU/alloc churn on every write | Store opaque canonical `Bytes`; stamp `mod_rev` out-of-band at decode/cache-ingest |
| Unbounded watch channels / lossy `broadcast` | `redb.rs:250`, `memory.rs:24` | OOM under slow clients or silent event drops | Bounded per-watcher queues with `HistoryRing` cursor catch-up or explicit `410 Gone` |
| External `etcd` + BoltDB CoW double-logging | `etcd.rs` | Multi-second p95 stalls (5.52s) on consumer `btrfs`+LUKS NVMe | Embedded Raft + **single** `FS_NOCOW_FL` group-commit WAL + periodic checkpoints |

---

## 2. First-Principles Architecture

### 2.1 One Log, In-Process (`rk-wal` + `rk-raft`)
The Raft log **is** the WAL **is** the MVCC commit feed:
1. **Parallel Leader Disk + Network Replication:** Following Raft's optimal pipeline (Fable 5.2), the leader sends `AppendEntries` to peers *concurrently* with writing its own WAL batch. A 3-node quorum commits as soon as the **two fastest disks** complete—one stalled NVMe on `reference-node-2` cannot stall the cluster or trigger spurious leader elections. Heartbeats never block on disk.
2. **Leader-Side Pre-Evaluation:** Conditional CAS transactions (`Txn { key, expect_mod_rev, op }`) are evaluated against the leader's latest state *before* Raft proposal. Only successful state transitions enter the log—making revisions dense (`mod_rev == raft_index` or monotonic apply counter) and 1:1 with watch events.
3. **Consumer NVMe & `btrfs` WAL Engineering:**
   * Pre-allocate & zero-fill 64 MiB recycled WAL segments inside a directory marked `FS_NOCOW_FL` (`chattr +C`, critical on encrypted `btrfs` volumes to disable CoW metadata tree amplification!).
   * Adaptive group-commit batching uses the currently in-flight disk sync as the batch window (**zero artificial sleep timers**—sparse single writes flush immediately; bursts coalesce via `pwritev` into one flush).
   * Startup hardware probe tests 4 KiB-aligned `O_DIRECT | O_DSYNC` FUA writes vs `fdatasync`, falling back cleanly when unsupported by the underlying filesystem/LUKS stack.
   * Each frame carries `CRC32C` + epoch tag + monotonic sequence for torn-write detection on power loss.
4. **Unified Edge & HA Mode:** Single-node edge mode runs the exact same engine with 1 voter (zero Raft network overhead, identical durability and MVCC semantics).

### 2.2 Persistent In-Memory MVCC Index (`rk-mvcc`)
* Live state lives in an immutable copy-on-write persistent B-tree published via `ArcSwap<MvccSnapshot>`.
* Historical revisions remain accessible in a bounded `HistoryRing` (configurable: default 5 minutes / 64 MiB cap) storing `(Revision, Arc<MvccSnapshot>, Arc<WatchDelta>)` with full `prev_kv` for `DELETED` and selector-exit transitions.
* **Compaction is a replicated Raft entry** advancing `compacted_rev`, guaranteeing deterministic `410 Gone` across all control-plane nodes.
* **Snapshots / Checkpoints:** Periodic background serialization of a pinned `Arc<MvccSnapshot>` (zstd-compressed, CRC-verified) serves as both crash-recovery checkpoint and Raft `InstallSnapshot` payload with **0 ms write stalls**.
* **Deterministic TTL Leases:** K8s `Events` TTL expiration is driven by leader-proposed delete batches (never local wall-clock divergence).

### 2.3 Zero-Box, Bytes-Only Storage API
```rust
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Revision(pub u64);

pub enum ExpectRev { Any, Absent, Exact(Revision) }

pub enum WriteOp {
    Put { value: Bytes, ttl_secs: Option<u32> },
    Delete,
}

pub struct TxnRequest {
    pub key: KeyBytes,
    pub expect: ExpectRev,
    pub op: WriteOp,
}

pub enum TxnOutcome {
    Committed { rev: Revision, prev: Option<KvEntry>, current: Option<KvEntry> },
    Conflict { rev: Revision, current: Option<KvEntry> },
}

pub trait KvStore: Send + Sync + 'static {
    fn current_revision(&self) -> Revision;
    fn compacted_revision(&self) -> Revision;
    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send;
    fn get(&self, key: &[u8], at: Option<Revision>) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send;
    fn list_page(&self, prefix: &[u8], start_after: Option<&[u8]>, limit: usize, at: Option<Revision>)
        -> impl Future<Output = Result<ListPage, StoreError>> + Send;
    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send;
    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<WatchCursor, StoreError>;
}
```
*Note: `StoreBackend` uses static enum dispatch (no `Box<dyn Future>`, no `serde_json::Value`). An optional thin etcd v3 gRPC compatibility shim is retained solely as a differential conformance oracle and backup/migration tool.*

---

## 3. Kubernetes Compatibility Invariants
1. **Strict Linearizable Reads (`rv=""`):** Wait for Raft `ReadIndex` + local state machine apply before serving; cached reads (`rv="0"`) serve wait-free from `ArcSwap`.
2. **Exact Revision Semantics:** `create_rev` immutable across updates; `mod_rev` monotonically increasing across the entire cluster; empty RV distinct from `"0"`.
3. **Atomic CAS & Delete Preconditions:** `Update` and `Delete` with `preconditions.resourceVersion` / `uid` return `409 Conflict` with the current object on mismatch.
4. **Compaction & `410 Gone`:** Any `watch` or `continue`-paginated `list` requesting `rev < compacted_rev` deterministically returns `StoreError::Compacted` → HTTP `410 Gone`.
5. **Prev-KV Preservation:** Every `MODIFIED` and `DELETED` event carries `prev_kv` so the API server's watch cache accurately synthesizes `ADDED`/`DELETED` transitions when label/field selectors match or stop matching.
6. **Crash & Power-Loss Durability:** Acknowledged writes survive power loss on any minority node failure; torn trailing WAL frames truncate cleanly on replay.

---

## 4. Performance Budget & Expected Gains (Design Targets)

| Metric | K3s Baseline (`reference-node-2`) | RustKube Track 01 Target |
| :--- | :--- | :--- |
| Storage RSS (59–500 pods) | ~180–250 MiB (embedded etcd + bbolt mmap) | **≤ 35–60 MiB** (bounded history ring + live B-tree) |
| Write latency (normal HA) | 4.6 ms p50 | **≤ 2–4 ms p50** (1 Tailscale RTT + 2 fastest NVMe WALs) |
| Write latency (stressed NVMe) | **5,522 ms p95** (11,165 errors) | **≤ 50 ms p95 normal / ≤ 250 ms stressed** (1 stalled disk masked by quorum) |
| Cached `GET` (`rv=0`) | ~2.7 ms p50 | **< 50 µs** (wait-free `ArcSwap` lookup) |
| WAL fsyncs per burst of N writes | 2N+ (WAL + bbolt) | **1 sequential `FS_NOCOW_FL` flush per batch** |

---

## 5. Crate Boundaries, Trade-Offs & 3-Model Comparison

* **Crates:** `rk-store-api` (types/errors/trait, zero I/O), `rk-wal` (preallocated `FS_NOCOW_FL` segments, CRC32C, group-commit), `rk-mvcc` (CoW B-tree, `HistoryRing`, checkpoints), `rk-raft-store` (Raft consensus + gRPC/mTLS peer transport).
* **Open Phase-0 Spike:** Select between `openraft` (Neon 4, async-native Rust) vs `raft-rs` (Fable 5.2, TiKV battle-tested state machine with explicit parallel disk+net control) via a 2-day benchmark & `btrfs` FUA probe on `reference-node-2`.
* **3-Model Synthesis Notes:** Adopted Fable 5.2 & Neon 4's single-WAL architecture over Astra 6.2's `redb` MVCC index to eliminate double write amplification on consumer NVMe; adopted Astra 6.2's mandatory power-loss + differential-etcd release gates and bounded resident object memory cap.
