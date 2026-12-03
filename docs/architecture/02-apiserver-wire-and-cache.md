# Track 02: API Server, Wire Compatibility & In-Memory Watch/List Cache

*Synthesized from [neon-4.md](tracks/02-apiserver-wire-and-cache/neon-4.md), [fable-5.2.md](tracks/02-apiserver-wire-and-cache/fable-5.2.md), and [astra-6.2.md](tracks/02-apiserver-wire-and-cache/astra-6.2.md).*

---

## 1. Lessons from Rusternetes (`rusternetes/crates/api-server/src`)

| Rusternetes Defect | Location | Consequence | RustKube Fix |
| :--- | :--- | :--- | :--- |
| Global `RwLock` pub-sub `WatchCache` with 500-event ring & `broadcast` | `watch_cache.rs` | `LIST`/`GET` still hit storage; slow watchers silently drop events | Per-GVR single-writer CoW B-tree cacher via `ArcSwap` + bounded scoped watchers with `410 Gone` |
| Fake 5-byte custom SPDY framing & global WebSocket protocol flag | `spdy.rs`, `streaming.rs` | Breaks stock `kubectl exec`/`port-forward` edge cases; connection race | Real SPDY/3.1 framing + preset-dictionary zlib + per-connection WebSocket v1–v5 over neutral `ChannelSet` |
| Decode-only hand-coded protobuf & Content-Type rewriting hacks | `protobuf.rs`, `router.rs` | Cannot serve native `application/vnd.kubernetes.protobuf` responses/watches | Full bidirectional `k8s\0` Protobuf + RFC 7231 media negotiation + length-delimited watch framing |
| 50+ static Axum routes + per-request `serde_json::Value` selector scans | `handlers/`, `router.rs` | Heavy alloc churn and O(N) JSON traversal per `LIST` | Table-driven `hyper` 1.x K8s URL parser + `ArcSwap<RouteTable>` + in-snapshot secondary indexes |
| Direct `bollard` Docker coupling inside API server streaming | `spdy_handlers.rs` | Breaks runtime abstraction and multi-node clusters | API server proxies streams strictly through `NodeStreamer` mTLS/tunnel to `rk-kubelet` |

---

## 2. First-Principles Architecture

### 2.1 Sharded Per-GVR MVCC CoW B-Tree Cacher (`rk-cacher`)
Each registered GVR owns a **single writer task** consuming Track 01's ordered commit feed and publishing immutable snapshots via `ArcSwap<GvrSnapshot>`:
* **Primary B-Tree (`B=32`, CoW):** Keyed by `(NamespaceId, Name)` with augmented subtree item counts so chunked `LIST` computes exact `remainingItemCount` in $O(\log N)$ without scanning.
* **In-Snapshot Secondary Indexes:** Maintained atomically alongside the primary tree for `metadata.namespace`, `metadata.name`, `spec.nodeName`, `status.phase`, `metadata.uid`, and high-cardinality label keys—eliminating full-collection scans on common selectors (`fieldSelector=spec.nodeName=...`).
* **Wait-Free Reads & Quorum Barriers:**
  * `rv=0` / `resourceVersionMatch=NotOlderThan`: Wait-free `ArcSwap::load()`—zero locks, zero disk I/O.
  * Quorum fresh reads (`rv=""`): Call `store.read_index()` and wait on the GVR reflector's `watch::Receiver<Revision>` until `cached_rev >= read_index` (sub-millisecond on local updates, no disk read!).
  * Chunked `continue` tokens pin an `Arc<GvrSnapshot>` in a bounded TTL pin-table (default 5 min), guaranteeing snapshot-consistent pagination or deterministic `410 Gone` on expiry.

### 2.2 Hybrid `CachedEntry`: Single-Encode Wire Fan-Out + Zero-Copy In-Process Informers
To satisfy **both** HTTP wire efficiency (Track 02) and zero-copy in-process Scheduler/Controller informers (Tracks 05, 06, 10):
```rust
pub struct CachedEntry {
    pub key: ObjectKey,
    pub rev: Revision,
    pub meta: MetaIndex,
    /// Decoded immutable object (Arc<K> for built-ins, Arc<DynDoc> for CRDs)
    pub object: KubeObject,
    /// Lazily populated wire encodings (skipped if > 64 KiB to cap RSS)
    pub wire_json: OnceLock<Bytes>,
    pub wire_proto: OnceLock<Bytes>,
    pub wire_partial_meta: OnceLock<Bytes>,
}
```
* **Watch fan-out:** A mutation creates one `Arc<WatchEventEntry>` containing `(prev: Option<Arc<CachedEntry>>, cur: Option<Arc<CachedEntry>>)`. Serialized JSON and `k8s\0` Protobuf watch frames are encoded **once** in `OnceLock<Bytes>` and spliced as 16-byte `Bytes` slices to 1 or 1,000 watchers.
* **Streaming `LIST`:** Streams chunks directly from cached `Bytes` slices via vectored `hyper` body frames (zero monolithic `Vec<u8>` buffer allocation).

### 2.3 Scoped Watch Hub & KEP-3157 `WatchList`
* Watchers are bucketed by `(namespace, name)` or indexed field value instead of broadcasting every event globally.
* Each watcher gets a bounded `mpsc` channel (e.g., 256 events). If a slow client fills its queue, the watcher cleanly falls back to the bounded `EventRing` cursor or receives an explicit `410 Gone` / disconnect—**never silently dropping events or stalling the writer**.
* **Selector transitions:** Using `(prev, cur)` on every `MODIFIED` event, a watcher whose selector matched `prev` but not `cur` receives a synthesized `DELETED` event (and `ADDED` for the inverse), matching upstream `kube-apiserver`.
* **`sendInitialEvents=true` (`WatchList`):** Atomically captures `(Arc<GvrSnapshot>, start_rev)`, streams all matching items as `ADDED` events, emits a `BOOKMARK` with `k8s.io/initial-events-end=true` at `start_rev`, then seamlessly replays deltas from `start_rev + 1`.

### 2.4 Schema-Driven Patch & Clean-Room Server-Side Apply (`rk-ssa`)
* Supports all four Kubernetes patch media types:
  1. `application/json-patch+json` (RFC 6902)
  2. `application/merge-patch+json` (RFC 7386)
  3. `application/strategic-merge-patch+json` (driven by Track 03's schema IR: `patchStrategy=merge`, `patchMergeKey`, `$patch=delete|replace`, `$deleteFromPrimitiveList`)
  4. `application/apply-patch+yaml` & `+json` (clean-room `structured-merge-diff` engine using a compact `FieldSet` trie, full `managedFields` `fieldsV1` ownership tracking, omitted-field pruning, conflict detection across both `Apply` and `Update` managers, and `force=true` takeover).
* **Mandatory Differential Testing:** Patch & SSA outputs are verified against golden traces recorded from a real upstream `kube-apiserver` before release.

### 2.5 Real SPDY/3.1 & WebSocket Streaming (`rk-stream`)
* Both SPDY/3.1 (with RFC-compliant SYN_STREAM/DATA/RST_STREAM and preset-dictionary zlib header compression) and WebSocket (`v1`–`v5.channel.k8s.io`, including KEP-4006 `[255, ch]` close-stream) feed a protocol-neutral `ChannelSet` (stdin/stdout/stderr/error/resize).
* Notice `kubectl port-forward` still tunnels SPDY over WebSocket in many versions—supporting real SPDY/3.1 natively ensures 100% `kubectl` compatibility.
* Proxies over bounded-buffer mTLS HTTP/2 (or in-process loopback) to Track 07's `NodeStreamer` endpoint on `rk-kubelet`.

---

## 3. Kubernetes Compatibility Invariants
1. **Exact Media Negotiation:** Full RFC 7231 `Accept` negotiation across `application/json`, `application/vnd.kubernetes.protobuf` (`k8s\0` magic + `Unknown` envelope), `application/json;as=Table;g=meta.k8s.io;v=v1`, and `PartialObjectMetadata`.
2. **RV & `resourceVersionMatch` Matrix:** Exact support for `Exact`, `NotOlderThan`, unset `rv`, `rv=0`, `timeoutSeconds`, `allowWatchBookmarks`, and `sendInitialEvents`.
3. **Subresources:** Proper isolation of `/status`, `/scale`, `/binding`, `/eviction`, `/token`, `/exec`, `/attach`, `/portforward`, `/log`, `/proxy`, and `/finalize` (e.g., `/status` cannot mutate `spec` or increment `metadata.generation`).
4. **Dry-Run & Field Validation:** `?dryRun=All` runs the entire pipeline (AuthZ, Admission, Defaulting, Validation, SSA) without committing to Track 01; `?fieldValidation=Strict|Warn|Ignore` honored.
5. **Optimistic Concurrency:** All mutating retries (`Patch`, `SSA`) re-fetch and re-apply cleanly on Track 01 `Conflict`.

---

## 4. Performance Budget & Expected Gains (Design Targets)

| Metric | K3s Baseline | RustKube Track 02 Target |
| :--- | :--- | :--- |
| API Server component RSS (10k objects @ 3 KiB) | ~250–350 MiB share of `k3s` | **≤ 70–95 MiB** |
| Steady-state allocation churn (2.6 req/s) | Share of 13.1 MB/s | **< 100 KiB/s** |
| Cached `GET` / `LIST` (59 pods) | 2.7 ms / 4.1 ms p50 | **< 0.3 ms / < 0.8 ms p50** |
| Watch fan-out (100 watchers, 1 pod update) | O(N) encode/alloc | **< 50 µs** (1 encode + 100 `Bytes` clones) |

---

## 5. Crate Boundaries & 3-Model Comparison
* **Crates:** `rk-cacher` (CoW B-tree, indexes, scoped watch hub), `rk-wire` (K8s URL parser, RFC 7231 negotiation, `k8s\0` Protobuf, Table/PartialObjectMetadata), `rk-ssa` (SMP + JSON/Merge Patch + structured-merge-diff), `rk-stream` (SPDY/3.1 + WebSocket `ChannelSet`), `rk-apiserver` (request pipeline & HTTP/2 `hyper` 1.x ingress).
* **3-Model Synthesis Notes:** Merged Fable 5.2's `OnceLock<Bytes>` zero-copy slicing and real SPDY/3.1 insight with Neon 4's 64 KiB wire-cache cap and Track 06's requirement that `CachedEntry` also hold decoded `Arc<K>` for zero-copy in-process informers; adopted Astra 6.2's explicit `ReadIndex` barrier and atomic SSA field-ownership commit verification.
