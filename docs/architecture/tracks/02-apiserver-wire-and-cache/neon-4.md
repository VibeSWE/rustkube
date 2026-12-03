# Track 02 RFC: API Server, Wire Compatibility & In-Memory MVCC B-Tree Cacher

**Author:** Architect (Gemini 4 Neon)  
**Target Subsystem:** `rustkube-apiserver`, `rustkube-cacher`, `rustkube-wire`, `rustkube-ssa`, `rustkube-stream`  
**Baseline:** 3-node HA K3s server consumes **680–1,026 MiB RSS/node** and churns **13.1 MB/s** of Go allocations at **2.6 req/s**.  
**Hard Constraint:** Drop-in Kubernetes API & wire compatibility (`kubectl`, Helm, `client-go`, HTTP/2, JSON & Protobuf, SSA/SMP/JSON Patch, WatchList, bookmarks, pagination, SPDY/3.1 & WebSocket streaming).

---

## 1. Lessons from Rusternetes

Forensic inspection of `rusternetes/crates/api-server/src` (67.3k LOC) reveals five structural anti-patterns RustKube must eliminate from day one:

1. **Pub-sub multiplexer masquerading as a watch cache (`watch_cache.rs`, `handlers/watch.rs`, `handlers/pod.rs`)**:
   - `WatchCache` stores no live object state—only a `broadcast::Sender` and a single global `RwLock<HashMap<String, VecDeque<CachedWatchEvent>>>` (`HISTORY_CAPACITY = 500`). Every `GET` and `LIST` hits disk.
   - `handlers/watch.rs:209-240` bypasses the cache whenever `resourceVersion > 1` (opening a dedicated etcd watch per client) and calls `storage.list::<T>(&prefix)` *unconditionally* on every watch request—even when `should_send_initial == false`.
   - Correctness bugs: `watch_cache.rs:232` silently ignores `RecvError::Lagged(n)` instead of emitting `410 Gone`; `watch_cache.rs:105` extracts `resourceVersion` via raw JSON substring search; `handlers/watch.rs:285` uses `try_send` on a 256-slot channel (silently dropping initial events); and `handlers/pod.rs:1083-1103` reads `current_revision()` *after* `storage.list()`, creating a LIST-then-WATCH race window that drops concurrent writes.
2. **Serialization & cloning thrash (`handlers/filtering.rs`, `middleware.rs`, `watch_cache.rs`)**:
   - `apply_selectors` (`filtering.rs:127`) deserializes the entire storage prefix into `Vec<T>`, then re-serializes every `T` back to `serde_json::Value` to evaluate label/field selectors—*before* slicing for `limit`/`continue` pagination (`pod.rs:1106`).
   - `broadcast_to_stream` (`watch_cache.rs:226`) clones the full JSON `String` per subscriber; `as=PartialObjectMetadata` (`middleware.rs:433`) re-parses and re-serializes every watch line in middleware.
3. **Broken/disabled wire protocols (`protobuf.rs`, `middleware.rs`, `response.rs`, `spdy.rs`, `streaming.rs`)**:
   - `protobuf.rs` is 3,488 LOC of hand-maintained decode-only field tables; response protobuf is hard-disabled (`let wants_protobuf = false;` at `middleware.rs:360`, stubbed at `response.rs:85`) with heuristic brace-scanning (`middleware.rs:278`) on binary bodies.
   - `spdy.rs:83-117` implements a custom 5-byte `[channel:1][len:4]` wire format instead of SPDY/3.1 control/data frames + zlib header compression, breaking stock `kubectl`.
   - `streaming.rs:342` stores per-connection WebSocket protocol version in a process-global `V1_PROTOCOL_FLAG: AtomicBool` (cross-request race) and directly imports `bollard` (local Docker socket) instead of proxying to kubelet.
4. **Incomplete Patch & SSA (`patch.rs`, `handlers/generic_patch.rs`, `common/src/server_side_apply.rs`)**:
   - SSA tracks only top-level keys (not `fieldsV1` leaf/associative-list trees), overwrites whole `spec`/`labels` objects, never prunes omitted fields owned by the applying manager, fails on YAML (`application/apply-patch+yaml`), and erroneously writes `kubectl.kubernetes.io/last-applied-configuration` (`generic_patch.rs:134`).
   - SMP guesses `"name"` as merge key (`patch.rs:319`) instead of using schema `patchMergeKey`.
5. **Static route & handler explosion (`router.rs` 2,693 LOC, 50+ `handlers/*.rs` ~35k LOC)**:
   - Copy-pasted CRUD handlers duplicate authz, dry-run, table, watch, and pagination logic, forcing a fragile fallback path for CRDs (`router.rs:21`) and Axum `Json` Content-Type rewriting hacks (`middleware.rs:310`).

---

## 2. First-Principles Architecture

```
                        HTTP/2 (TLS 1.3/mTLS) & HTTP/1.1 Upgrade (SPDY/3.1, WS)
                                                  │
                                    ┌─────────────▼──────────────┐
                                    │   rustkube-apiserver       │
                                    │ hyper 1.x + K8s URL Parser │
                                    │ ArcSwap<RouteTable>        │
                                    └───────┬──────────┬─────────┘
             REST / LIST / WATCH            │          │   exec / attach / portforward / log
     ┌──────────────────────────────────────┘          └──────────────────────────┐
     ▼                                                                            ▼
┌──────────────────────────────┐                                    ┌──────────────────────────┐
│  rustkube-wire + rustkube-ssa│                                    │     rustkube-stream      │
│ • Accept/Content-Type negot. │                                    │ • SPDY/3.1 + zlib dict   │
│ • prost K8s Protobuf + JSON  │                                    │ • WS v1–v5.channel.k8s.io│
│ • Table / PartialObjectMeta  │                                    │ • Kubelet mTLS/Tunnel    │
│ • SSA fieldsV1 / SMP / Patch │                                    └──────────────────────────┘
└──────────────┬───────────────┘
               │ Read (0 disk I/O) / Write (CAS)
               ▼
┌──────────────────────────────────────────────────────────────────────┐
│                   rustkube-cacher (Per-GVR Sharded)                  │
│  ArcSwap<HashMap<GroupResource, Arc<ResourceCacher>>>                │
│  ┌────────────────────────────────────────────────────────────────┐  │
│  │ ResourceCacher (1 single-writer Reflector per GVR → Track 01)  │  │
│  │ • ArcSwap<CacheSnapshot> (Wait-free MVCC CoW B-Tree, B=32)     │  │
│  │ • Pinned MVCC History (for RV-consistent chunked pagination)   │  │
│  │ • In-Snapshot Secondary Indexes (Namespace, Field, Label)      │  │
│  │ • Bounded Event Ring + Sharded Watchers (Arc<WatchEventEntry>) │  │
│  │ • Lazy OnceLock<Bytes> Wire Cache (JSON / Proto / Partial)     │  │
│  └────────────────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────────────┘
```

### 2.1 Generic Registry & Lock-Free Dispatch
Instead of 50+ static Axum handlers and Content-Type rewriting middleware, `rustkube-apiserver` sits directly on `hyper` 1.x + `tower` with a single Kubernetes URL grammar parser (`RequestInfo`: `GroupVersionResource`, `Verb`, `Namespace`, `Name`, `Subresource`, `Watch`, `FieldValidation`).
- **`RouteTable` (`ArcSwap<RouteTable>`)**: Lock-free reads on every request; atomically rebuilt when CRDs or `APIService` objects change.
- **Unified `RestStorage` trait**: Built-in resources use zero-overhead `TypedCodec<T>` (backed by Track 03 structs + `prost` codegen); CRDs use `DynamicCodec` (backed by structural OpenAPI schema).
- **Pre-encoded Discovery & OpenAPI**: `/api`, `/apis`, aggregated discovery (`APIGroupDiscoveryList`), and `/openapi/v2` + `/openapi/v3/*` are rendered once per schema generation into `Bytes` (+ gzipped `Bytes` + `ETag`).

### 2.2 Sharded MVCC In-Memory B-Tree Cacher (`rustkube-cacher`)
Every registered `GroupResource` owns an isolated `ResourceCacher` fed by **one** reflector watch stream from Track 01 storage (`watch_from(rev)` + periodic progress notifications so `current_rv` advances even for idle GVRs). Zero cross-GVR locks exist.

```rust
pub type InternedStr = arcstr::ArcStr; // or string-interner symbol + Arc<str>
pub type StorageKey = (Option<InternedStr>, InternedStr); // (namespace, name)

pub struct CachedObject {
    pub rv: u64,
    pub key: StorageKey,
    pub uid: [u8; 16],
    pub generation: i64,
    pub labels: Arc<[(InternedStr, InternedStr)]>,         // sorted for binary search
    pub indexed_fields: SmallVec<[(FieldId, InternedStr); 6]>,
    pub typed: Arc<dyn KubeObject>,                        // built-in struct or DynamicObject
    // Lazily encoded once, shared zero-copy across LISTs and all WATCH subscribers:
    pub wire_json: OnceLock<Bytes>,
    pub wire_proto: OnceLock<Bytes>,                       // "k8s\0" + runtime.Unknown
    pub wire_partial_json: OnceLock<Bytes>,
    pub wire_partial_proto: OnceLock<Bytes>,
}

pub struct CacheSnapshot {
    pub rv: u64,
    // Copy-on-Write B-Tree (branching factor 32): O(log_32 N) path copy on write,
    // wait-free O(1) snapshot clone for readers, exact subtree counts for remainingItemCount.
    pub primary: CowBTree<StorageKey, Arc<CachedObject>>,
    // Per-GVR selectable fields (e.g., Pod: spec.nodeName, status.phase, status.podIP):
    pub field_indexes: SmallVec<[(FieldId, CowBTree<(InternedStr, StorageKey), ()>); 6]>,
    // Inverted equality index for high-selectivity label queries:
    pub label_index: CowBTree<(InternedStr, InternedStr, StorageKey), ()>,
}

pub struct ResourceCacher {
    latest: ArcSwap<CacheSnapshot>,
    pinned_history: parking_lot::RwLock<BTreeMap<u64, Arc<CacheSnapshot>>>, // 5-min / mem-bounded
    rv_watch: tokio::sync::watch::Sender<u64>,                              // NotOlderThan barrier
    ring: parking_lot::RwLock<EventRing>,                                   // [oldest_rv..=current_rv]
    watchers: ShardedWatchers,                                              // per-watcher bounded mpsc
}
```

- **Wait-Free Reads & Zero-Lock Pagination**: `GET` and `LIST` load `Arc<CacheSnapshot>` via `ArcSwap::load_full()` (one atomic load, zero locks held across serialization or socket writes). Chunked pagination (`limit`/`continue`) pins `pinned_history.get(&token.rv)`—retaining 99.9% structural node sharing with `latest`—and executes `range((Excluded(last_key), Unbounded)).take(limit)` in $O(\log N + \text{limit})$. Subtree element counts stored in `CowBTree` internal nodes compute exact `remainingItemCount` in $O(\log N)$.
- **Index-Driven Filtering (Zero JSON Allocation)**: A lightweight query planner selects the narrowest access path: (1) exact `(ns, name)` lookup ($O(\log N)$); (2) equality `fieldSelector` via `field_indexes` or `labelSelector` via `label_index` ($O(\log N + |C|)$); (3) namespace prefix range on `primary` ($O(\log N + |ns|)$). Residual set-based/inequality selectors evaluate directly against `CachedObject.labels` and `indexed_fields` without deserializing or touching `serde_json::Value`.

### 2.3 Single-Encode Fan-Out & Zero-Copy Wire Streaming
- **Watch Fan-Out**: Each `WatchEventEntry` wraps `event_type`, `rv`, `Arc<CachedObject>`, and lazy `OnceLock<Bytes>` fields for pre-framed wire outputs:
  - JSON line: `{"type":"MODIFIED","object":<wire_json>}\n`
  - Protobuf length-delimited frame: `[u32 BE len]["k8s\0"][Unknown{WatchEvent{type, Unknown{...}}}]`
  - PartialObjectMetadata JSON/Protobuf frames.
- **No Global Broadcast Contention**: Each active watch registers a `(CompiledPredicate, mpsc::Sender<WatchMsg>)` (bounded capacity 64) in `ShardedWatchers`. The single reflector evaluates `CompiledPredicate` against `CachedObject` in-memory metadata and calls `try_send(WatchMsg::Event(Arc::clone(&entry)))` (16-byte pointer copy).
  - If a slow client's channel fills, the reflector **never blocks** and **never silently drops**: it atomically flips the slot to `Lagged`, sends a terminal `410 Gone` watch error event (or closes stream), and deregisters the watcher.
- **Vectored Streaming `LIST`**: Rather than serializing a `Vec<T>` into a contiguous `Vec<u8>`, `ListBodyStream` yields static framing slices interleaved with `CachedObject::wire_json()` / `wire_proto()` `Bytes` clones directly to `hyper` HTTP/2 `DATA` frames—zero re-encoding and $O(1)$ per-request buffer memory regardless of list size.

### 2.4 Wire Compatibility & Native Protobuf (`rustkube-wire`)
- **RFC 7231 Negotiation**: Full `Accept` parsing with q-values and Kubernetes media parameters (`as=Table`, `as=PartialObjectMetadata[List]`, `as=APIGroupDiscoveryList`, `stream=watch`, `pretty=true`). Go-compatible boolean query parsing (`1`/`t`/`T`/`true`/`TRUE`/`True`) runs directly in the typed query extractor.
- **Codegen Native Protobuf**: `rustkube-proto` generates `prost::Message` structs directly from upstream `k8s.io/api` & `k8s.io/apimachinery` `.proto` definitions at build time—eliminating hand-maintained tables and enabling full bidirectional `application/vnd.kubernetes.protobuf` for all built-in types (objects, lists, `Status`, and length-delimited watch streams). CRDs transparently negotiate JSON (or `406` if JSON is disallowed).
- **Strict Field Validation**: Single-pass `serde_ignored` + duplicate-key detector enforces `fieldValidation=Strict|Warn|Ignore` (default `Warn`, emitting `Warning: 299 - "..."` headers).

### 2.5 Schema-Driven Patch & Server-Side Apply (`rustkube-ssa`)
- **JSON Patch (RFC 6902) & Merge Patch (RFC 7386)**: Full RFC 6901 pointer unescaping (`~0`/`~1`), atomic `test` rollback, strict array bounds.
- **Strategic Merge Patch (SMP)**: Uses compile-time `PatchSchema` metadata derived from Kubernetes OpenAPI/Go struct tags (`patchStrategy`, `patchMergeKey`) for every built-in field—supporting `$patch: delete|replace|merge`, `$retainKeys`, `$deleteFromPrimitiveList/<f>`, and `$setElementOrder/<f>`.
- **Server-Side Apply (`application/apply-patch+yaml` & JSON)**: Clean-room Rust implementation of `sigs.k8s.io/structured-merge-diff`:
  - Parses YAML or JSON apply configs; resolves `x-kubernetes-list-type` (`atomic`/`set`/`map` + `listMapKeys`) and `x-kubernetes-map-type` (`granular`/`atomic`) for both built-ins and CRDs.
  - Builds canonical `fieldsV1` trees (`f:`, `k:{"name":...}`, `v:`, `.`); **prunes** fields previously owned solely by `fieldManager` that are omitted in the new manifest; detects cross-manager conflicts and returns `409 Conflict` with `StatusDetails.causes` (`FieldManagerConflict`) unless `force=true`.
  - Standard `PUT`/`PATCH` (`Operation::Update`) also records field ownership diffs so SSA detects conflicts with controllers and legacy clients. Never writes `kubectl.kubernetes.io/last-applied-configuration`.
  - Mutations run optimistic CAS against Track 01 (`expected_rv`), with bounded server-side retry (max 5) on concurrent patch conflicts unless the client supplied an explicit `metadata.resourceVersion`.

### 2.6 Real SPDY/3.1 & WebSocket Streaming Proxy (`rustkube-stream`)
- **Runtime-Agnostic Proxy**: API server never links container runtime SDKs. Subresources (`/exec`, `/attach`, `/portforward`, `/log`) resolve `pod.spec.nodeName` → `Node` directly from `ResourceCacher`, dial the node's kubelet over mTLS (or Track 07 reverse tunnel for NAT'd nodes), and stream with bounded 64 KiB backpressure buffers.
- **True SPDY/3.1 Codec**: Full HTTP/1.1 `101 Switching Protocols` upgrade with real SPDY/3.1 8-byte control (`SYN_STREAM`, `SYN_REPLY`, `RST_STREAM`, `SETTINGS`, `PING`, `GOAWAY`, `WINDOW_UPDATE`) and data frames, persistent zlib deflate/inflate contexts seeded with the SPDY/3.1 preset dictionary (`flate2`), and per-stream `streamType`/`port`/`requestID` headers.
- **WebSocket Streaming**: Per-connection `Sec-WebSocket-Protocol` negotiation (`v5.channel.k8s.io` down to `v1`, plus `portforward.k8s.io`) stored in connection state (zero globals). Implements KEP-4006 `v5` close-stream frame (`[255, channel_id]`), channel 4 TTY resize (`TerminalSize`), and channel 3 `v1.Status` exit-code reporting before clean `1000` close.

---

## 3. Kubernetes Compatibility Invariants

| Invariant | Exact Guarantee |
| :--- | :--- |
| **Read Consistency (`rv` & `resourceVersionMatch`)** | `rv=""` fetches quorum `R_quorum` from Track 01 read-index, awaits `rv_watch >= R_quorum`, then serves from memory (linearizable, 0 disk reads). `rv="0"` serves latest snapshot immediately. `NotOlderThan` awaits `rv_watch >= X`. `Exact` serves pinned snapshot `X` or `410 Gone`. |
| **LIST-then-WATCH Atomicity** | `ListMeta.resourceVersion` is always `snapshot.rv` from the exact `CacheSnapshot` iterated—never a second call—eliminating missed events between LIST and WATCH. |
| **WatchList (`sendInitialEvents=true`)** | Streams synthetic `ADDED` events from one `CacheSnapshot` at `R_snap`, emits `BOOKMARK` with `"k8s.io/initial-events-end": "true"` at `R_snap`, then streams ring/live events strictly `> R_snap` with zero gaps/duplicates. Enforces `allowWatchBookmarks=true`. |
| **Strict Watch Lag / Compaction** | If requested `rv < ring.oldest_rv` or a watcher overflows its bounded queue, emits `ERROR` watch event (`Status{code: 410, reason: "Expired"}`) and closes stream—never silently drops events. |
| **Watch Bookmarks** | Emitted *only* when `allowWatchBookmarks=true`; periodic (15s) and pre-timeout with monotonic `resourceVersion` and minimal shell (`apiVersion`, `kind`, `metadata.resourceVersion`). |
| **Chunked Pagination** | `continue` token (`base64({v:1, rv, start})`) pins MVCC snapshot `rv`; returns exact `remainingItemCount`; returns `410 Gone` with a fresh continue token if `rv` expired from retention window. |
| **HTTP/2 & Upgrade Coexistence** | `h2` multiplexed REST/LIST/WATCH (keepalive PING 30s, max concurrent streams 250); HTTP/1.1 `101` upgrades for SPDY/3.1 & WebSocket; accepts both `GET` and `POST` on exec/attach/portforward. |
| **Status & Error Parity** | All errors return `v1.Status` in negotiated JSON/Protobuf with canonical HTTP codes (`400/401/403/404/405/406/409/410/415/422/429/500/503`) and `Retry-After` on 429/503. |

---

## 4. Performance Budget & Expected Gains

Target profile: 3-node HA cluster on modest hardware (4-core mini-PC), ~5,000 cached objects (~15 MiB raw JSON state), 2.6 req/s steady-state + burst informer relists.

| Metric | K3s Baseline | RustKube Track 02 Target | Mechanism |
| :--- | :--- | :--- | :--- |
| **API Server + Cache RSS** | 680–1,026 MiB/node | **65–95 MiB/node** (~8–10x↓) | No Go 2x GC heap headroom; single interned typed copy + lazy `Bytes` wire cache; CoW B-tree structural sharing. |
| **Alloc Churn @ 2.6 req/s** | 13.1 MB/s | **< 50 KiB/s** (>200x↓) | Pre-encoded `Bytes` fan-out (`Arc` refcount bump), vectored `LIST` streaming, zero `serde_json::Value` selector scans. |
| **Cached `GET` (p99)** | ~2–5 ms | **< 0.5 ms** | Wait-free `ArcSwap` + `CowBTree` lookup + cached `Bytes` write (0 disk I/O). |
| **Indexed `LIST` (100 pods)** | ~5–15 ms | **< 1.5 ms** | Secondary field/label index scan + vectored `wire_json`/`wire_proto` streaming. |
| **Consistent `LIST` (`rv=""`)** | ~8–20 ms | **< 3.0 ms** | Lightweight Track 01 Raft read-index + in-memory snapshot (0 disk reads). |
| **Watch Fan-Out (100 clients)** | $O(N)$ encodes | **$O(1)$ encode, < 1 ms** | Single lazy `OnceLock<Bytes>` frame shared across all matching watchers. |

**RSS Budget Breakdown (~80 MiB typical):** Binary/Tokio/TLS/H2 pools ~22 MiB · MVCC `CowBTree` + indexes + 5k typed objects + lazy JSON `Bytes` ~32 MiB · Lazy Protobuf `Bytes` (requested types only) ~10 MiB · Event rings (capped 4 MiB pool) ~6 MiB · Pre-encoded OpenAPI/Discovery ~10 MiB.

---

## 5. Crate Boundaries, Key Dependencies & Risks/Trade-offs

### Crate Boundaries
- **`rustkube-wire`**: Media negotiation, `k8s\0` Protobuf envelope & length-delimited watch framer, `Table`/`PartialObjectMetadata` encoders, `v1.Status`, strict field validator, Go-bool query parser.
- **`rustkube-cacher`**: `ResourceCacher`, `CowBTree` MVCC store + secondary label/field indexes, bounded event ring, `CachedObject` lazy wire cache, WatchList & chunked pagination. Depends on Track 01 `Storage` trait and `rustkube-wire`.
- **`rustkube-ssa`**: RFC 6902 JSON Patch, RFC 7386 Merge Patch, schema-driven SMP, and `structured-merge-diff` SSA engine (`fieldsV1`). Depends on Track 03 schema traits.
- **`rustkube-stream`**: SPDY/3.1 + preset-dictionary zlib codec, WebSocket `v1`–`v5.channel.k8s.io` / `portforward.k8s.io` codec, kubelet mTLS/tunnel stream proxy.
- **`rustkube-apiserver`**: `hyper` 1.x + `tokio-rustls` HTTP/2 & HTTP/1.1 server, `ArcSwap<RouteTable>` dispatcher, discovery/OpenAPI cache, middleware hooks for Track 04 (Auth/RBAC/APF/Admission).

### Key Dependencies
`hyper` 1.x · `hyper-util` · `http` 1.x · `tower` · `tokio` · `tokio-rustls` · `bytes` · `arc-swap` · `parking_lot` · `smallvec` · `arcstr` · `prost` / `prost-build` · `serde` / `serde_json` / `serde_ignored` / `saphyr` (YAML) · `tokio-tungstenite` · `flate2` (SPDY preset dictionary).

### Key Risks & Mitigations
1. **Custom `CowBTree` Correctness**: Path-copying B-trees with augmented subtree counts are performance-critical and subtle. *Mitigation:* Single-writer-only mutation simplifies invariants dramatically; verify with `proptest` differential tests against `std::collections::BTreeMap` and run under Miri in CI.
2. **Dual-Encoding Memory Pressure (Large Secrets/ConfigMaps)**: Caching both JSON and Protobuf `Bytes` on 1 MiB Helm release Secrets could bloat RSS. *Mitigation:* Lazy `OnceLock` population + wire-cache size threshold (e.g., skip caching wire `Bytes` for objects > 64 KiB, streaming on-demand instead).
3. **SSA Parity Edge Cases**: `structured-merge-diff` semantics for nested associative lists, atomic maps, and CRD `x-kubernetes-*` extensions have sharp corners. *Mitigation:* Port upstream `sigs.k8s.io/structured-merge-diff` golden test vectors directly into `rustkube-ssa`'s test suite and gate on K8s SSA conformance tests.
4. **SPDY/3.1 Legacy Maintenance**: Deprecated upstream in favor of WebSockets, yet still required by older `kubectl`/Helm clients. *Mitigation:* Isolate SPDY/3.1 completely inside `rustkube-stream::spdy`, fuzz-test frame/zlib decoding (`cargo-fuzz`), and share the upper channel-mux abstraction with WebSocket `v5`.
5. **Linearizable Read-Index Stalls (`rv=""`)**: If a node's reflector lags behind storage leader during a write burst, `rv_watch` waiters could pile up. *Mitigation:* Enforce bounded wait timeout (e.g., 2s) integrated with Track 04 Priority & Fairness (APF) concurrency limits, shedding excess waiters with `429 Too Many Requests` + `Retry-After`.
