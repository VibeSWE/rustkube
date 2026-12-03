# Track 02 RFC — API Server, Wire Compatibility & In-Memory B-Tree Watch/List Cache

- **Author:** Claude Fable 5.2 (architect 1 of 3)
- **Status:** Proposal
- **Depends on:** Track 01 (ordered commit stream, ReadIndex), Track 03 (type registry, schemas, conversion), Track 04 (authn/authz/admission chain), Track 07 (node streaming endpoint)
- **All numbers in §4 are design targets, not measurements.** The baseline figures (680–1,026 MiB RSS, 13.1 MB/s allocation at 2.6 req/s) are the measured k3s cluster.

## 0. Thesis

The Go apiserver pays for every request three times: it decodes storage bytes into typed structs, converts them, and re-encodes them, then lets the GC clean up. At 2.6 req/s that costs 13.1 MB/s of garbage. RustKube's apiserver should instead be a **byte router over an immutable snapshot**:

1. One persistent (copy-on-write) B-tree per resource is the single in-memory copy of cluster state. Readers never lock and never touch disk.
2. Every object and every watch event is encoded **at most once per (version, encoding)** and shared as `Bytes` across all readers and watchers.
3. Typed decoding happens only where semantics demand it (admission, patch, SSA, index extraction), never on the read path.

## 1. Lessons from Rusternetes

Read from `rusternetes/crates/api-server/src`. Useful as a map of the surface area; mostly a list of things not to repeat.

| File | What it does | Lesson |
|---|---|---|
| `watch_cache.rs` | One etcd watch per prefix, fanned out through `tokio::sync::broadcast` (capacity 1000) plus a 500-event `VecDeque` history. It is an event multiplexer, not an object cache. | Keep the "one upstream watch per resource" idea. Drop `broadcast`: it has no per-watcher filtering and a lagging receiver silently loses events. The file's own comments record 390 MiB–1.2 GiB blowups from buffer sizing, because events are owned `String`s per prefix. |
| `watch_cache.rs` (`extract_rv`) | Recovers the revision by string-searching `"resourceVersion":"` in the JSON value. | The revision must be a first-class field of the commit record, never parsed out of a payload. |
| `handlers/watch.rs` (2,851 lines) | Each watcher runs `serde_json::from_str::<T>` then `serde_json::to_string` on every event; the initial list calls `state.storage.list::<T>(&prefix)`; resume from an RV goes to etcd `watch_from_revision`. No `410 Gone`/`Expired` path. Namespaced and cluster-scoped variants are copy-pasted. | N watchers cost N decodes and N encodes. LIST and watch-resume both hit storage. Resume validity is a heuristic (`rv <= current_rev + 1000`). All three are fixed structurally by §2.2–2.4. |
| `response.rs` | `negotiate_content_type` is `accept.contains("application/vnd.kubernetes.protobuf")`; `ApiResponse` always emits JSON ("For now, default to JSON"). | Negotiation needs real media-type parsing (q-values, `as=`, `v=`, `g=` params). |
| `protobuf.rs` (3,488 lines) + `middleware.rs` | Hand-written field-number→name tables per message, decode-only, into `serde_json::Value`. Response protobuf is disabled (`middleware.rs:355`) because `Unknown.raw` must be native protobuf, not JSON. | Hand-maintained schemas do not scale and cannot encode. Generate codecs from upstream `generated.proto` (Track 03). The `k8s\0` + `runtime.Unknown` envelope handling is correct and worth porting. |
| `patch.rs` | JSON Patch and Merge Patch are fine. Strategic merge decides list merging by checking whether every element has a `name` key (`strategic_merge_arrays`). | Wrong for `containerPort`, `mountPath`, `ip`, `type`, composite keys, and atomic lists. SMP must be schema-driven. |
| `common/src/server_side_apply.rs`, `handlers/apply.rs` | SSA over untyped `Value` with no schema. | Without list-type/map-key schema, ownership of list items is unrepresentable. |
| `spdy.rs` | Labelled SPDY/3.1 but the frame is `[channel:1][len:4][data]`. | That is not SPDY. Real SPDY/3.1 framing (control frames, zlib header blocks with the SPDY dictionary, flow control) is required. |
| `streaming.rs` | WebSocket `v5/v4/v1.channel.k8s.io` exec with channel-byte prefix; port-forward on the legacy `v4.channel.k8s.io` layout. | Channel framing is right. Current kubectl port-forward over WebSocket tunnels SPDY (`SPDY/3.1+portforward.k8s.io`), so SPDY is needed either way. |
| `router.rs` (315 `.route(` calls), `handlers/` (77 files) | One handler set per kind. | A single generic resource handler driven by a registry replaces all of it. |
| `flow_control.rs` | Semaphore per priority level behind `RwLock<HashMap>`. | Reasonable shape for APF concurrency seats; needs fair queuing by flow distinguisher. |
| `lib.rs` | `axum_server` + rustls, `.http2().max_concurrent_streams(250)`. | Keep rustls and the stream cap; drop axum's per-route machinery for hyper directly. |

## 2. First-Principles Architecture

### 2.1 Request path

```
TLS (rustls, ALPN h2 / http/1.1)
  → RequestInfo parse (verb, group, version, resource, subresource, ns, name)
  → authn → APF seat → authz                       (Track 04)
  → read:  Cacher snapshot → selector plan → splice cached Bytes → body stream
  → write: decode → default/convert → admission → validate → Store.txn (Track 01)
           → wait until cacher.rv ≥ commit rv → respond from the cache entry
  → watch: WatchHub.subscribe → pre-encoded frames → body stream
  → exec/attach/port-forward: HTTP upgrade → StreamSession → NodeStreamer (Track 07)
```

`RequestInfo` is parsed by one hand-written path parser (`/api/v1/...`, `/apis/{g}/{v}/...`) and dispatched through `HashMap<Gvr, Arc<ResourceHandle>>` held in an `ArcSwap` so CRD registration never blocks requests. No per-kind code exists in this track.

### 2.2 The cacher: persistent B-tree snapshots

```rust
/// Global, strictly monotonic. Equals the Track 01 commit sequence. Rendered as a decimal string.
pub struct Rv(pub u64);

pub struct Snapshot {                       // immutable; cloned by Arc
    pub rv: Rv,
    pub objects: PTree<ObjKey, Arc<Entry>>, // key = (namespace, name), byte-ordered
    pub index:   PTree<IdxKey, ()>,         // key = (index_id, value_sym, ObjKey)
    pub count:   u64,
}

pub struct ResourceCache {
    current: ArcSwap<Snapshot>,             // wait-free load on every read
    log:     EventLog,                      // bounded window of recent events (§2.4)
    hub:     WatchHub,
    pinned:  PinTable,                      // rv → Arc<Snapshot>, for continue tokens
    progress: watch::Sender<Rv>,            // wakes consistent-read waiters
}
```

- **`PTree`** is a copy-on-write B-tree (fanout 32–64, `Arc` nodes, path copying). A write copies O(log n) nodes and swaps the root. Old roots stay valid for as long as someone holds them. That is the MVCC mechanism: a version is a root pointer, and unchanged subtrees are shared.
- **Single writer per resource.** One task consumes Track 01's commit stream, applies a batch to both trees, appends to the event log, publishes the new `Snapshot` with one `ArcSwap::store`, then dispatches watch events. No reader-side locks; contention is confined to an atomic pointer.
- **Sharding** is by resource (`pods`, `leases`, `events` each have their own writer task and trees), so lease heartbeats never delay pod reads.
- **Namespace scoping is free:** `(namespace, name)` ordering makes a namespaced LIST a range scan.
- **Pagination:** the first page pins its snapshot in `PinTable` (TTL about 5 min, capped count). The `continue` token carries `(rv, last_key)`. Later pages scan the same root from `last_key`, so the list is exactly consistent. An evicted pin yields `410 Expired` with a fresh-RV inconsistent-continue token, matching upstream.
- **Consistent reads without disk:** a quorum read (`resourceVersion=""`) asks Track 01 for the current commit index (ReadIndex; local on the leader) and waits on `progress` until `snapshot.rv ≥ index`. `rv=0` reads the current snapshot immediately. `NotOlderThan` waits the same way. `Exact` is served from a pinned or event-log-reconstructible snapshot, else `410`.

### 2.3 Entries and single-encode wire caching

```rust
pub struct Entry {
    pub key: ObjKey, pub uid: Uid, pub rv: Rv,
    pub canon: Bytes,                         // storage-version encoding, RV-stamped
    pub labels: SmallVec<[(Sym, Sym); 8]>,    // interned key/value
    pub fields: SmallVec<[(FieldId, Sym); 4]>,// indexed field values
    wire: WireSlots,                          // OnceLock<Bytes> per (version, Encoding)
    typed: OnceLock<Arc<dyn AnyObject>>,      // only for admission/patch/table paths
}
pub enum Encoding { Json, Proto, TableRowJson, PartialMetaJson, PartialMetaProto }
```

- **Canonical form** is native Kubernetes protobuf for built-ins and JSON for custom resources (which have no protobuf form upstream). `canon` is the same `Bytes` Track 01 hands over, so state exists once in memory rather than once in the store and again in the cache.
- **RV stamping.** The RV is only known at commit, but served bytes must contain `metadata.resourceVersion`. The writer task re-frames the top-level `metadata` field once at ingest: O(metadata size) plus one memcpy, done once per write rather than once per read. Track 01 must therefore store objects with `resourceVersion` empty.
- **Other encodings are lazy and shared.** The first JSON reader of an object transcodes and fills its `OnceLock`; every later reader and watcher gets a refcount bump. Non-storage versions and Table rows work the same way. Secondary slots are evictable under a global byte budget (clock sweep); `canon` is not.
- **LIST assembly is splicing, not serialization.** The body is a stream of `Bytes` chunks: list header (with `resourceVersion`, `continue`, `remainingItemCount`), then each entry's cached bytes with a separator (JSON `,`; protobuf field tag + varint length), then the footer. Protobuf list length prefixes are computed from the known item sizes. Memory per LIST is O(chunk), independent of list size.
- **gzip** is applied only when the client asks and the body exceeds the upstream 128 KiB threshold, streaming.

### 2.4 Indexes, selectors and the watch hub

- **Index extraction** runs once at ingest via a path scanner over `canon` (protobuf field-number path or JSON pointer) and never builds a typed object. Default indexes: all labels; `metadata.name`; `spec.nodeName` and `status.phase` for pods; `involvedObject.*` for events; owner UID. Track 03 declares per-kind field-selector sets, and the cache indexes exactly the fields upstream permits in selectors.
- **Selector planning:** pick the most selective equality term that has an index, range-scan `(index_id, value, ns..)`, and post-filter remaining terms against `Entry.labels`/`fields`. Set-based and inequality terms are post-filters. `spec.nodeName=X` for a kubelet becomes O(pods on node).
- **Event log:** a per-resource ring of `Arc<Event { rv, kind, new: Option<Arc<Entry>>, old: Option<Arc<Entry>>, frames: WireSlots }>` bounded by both count and age. `old` is required to synthesize the correct event when an object enters or leaves a selector. Events hold `Arc<Entry>`, so the log costs pointers rather than payload copies.
- **Watch hub:** watchers are bucketed by scope (all, namespace, exact name, indexed field value) so dispatch is O(interested watchers), not O(all watchers). Each watcher owns a bounded queue of `Arc<Event>`; the frame for a given (event, version, encoding) is encoded once into `Event.frames`. A watcher whose queue overflows is closed, and the client relists or resumes. It never blocks the writer and never silently skips.
- **Resume:** `resourceVersion=N` replays from the ring if `N ≥ log.oldest − 1`, otherwise returns `410 Expired`. Subscription and replay happen under the writer's sequencing so no event is missed or duplicated.
- **WatchList:** `sendInitialEvents=true` streams synthetic `ADDED` from the current snapshot, then a `BOOKMARK` annotated `k8s.io/initial-events-end: "true"` at the snapshot RV, then live events after that RV.
- **Bookmarks:** per-watcher jittered timer (about 1 min) emits the hub's latest RV when `allowWatchBookmarks=true`. Track 01 progress notifications advance the RV of quiet resources so bookmarks stay fresh.

### 2.5 Core traits

```rust
pub trait CommitSource {                    // implemented by Track 01
    fn subscribe(&self, res: ResourceId, from: Rv) -> impl Stream<Item = CommitBatch>;
    async fn read_index(&self) -> Result<Rv>;
    async fn txn(&self, t: Txn) -> Result<Rv, TxnError>;   // compare-and-swap on prior rv
}
pub trait ObjectCodec: Send + Sync {        // implemented by Track 03, per GVK
    fn transcode(&self, src: &[u8], from: WireFmt, to: WireFmt, out: &mut BytesMut) -> Result<()>;
    fn decode(&self, src: &[u8], fmt: WireFmt, strict: FieldValidation) -> Result<Box<dyn AnyObject>>;
    fn extract(&self, canon: &[u8], paths: &[FieldPath], out: &mut IndexValues);
    fn schema(&self) -> &StructuralSchema;  // list-type, map-keys, patch strategy, merge keys
}
pub trait NodeStreamer {                    // implemented by Track 07
    async fn open(&self, node: &NodeRef, req: StreamRequest) -> Result<ChannelSet>;
}
```

### 2.6 Patch and Server-Side Apply

All four patch types share one loop: read entry → decode → apply → default/admit/validate → `txn` with the prior RV → retry on conflict (bounded, as upstream).

- **JSON Patch (RFC 6902)** and **Merge Patch (RFC 7386)** operate on a JSON value tree.
- **Strategic Merge Patch** is schema-driven from `ObjectCodec::schema()`: `patchStrategy`, `patchMergeKey`, and the directives `$patch`, `$retainKeys`, `$deleteFromPrimitiveList/<f>`, `$setElementOrder/<f>`. Custom resources return `415`, as upstream.
- **Server-Side Apply** is a Rust port of structured-merge-diff semantics in its own crate:
  - `FieldSet` is a trie of path elements (field name, key-set for associative lists, value for sets, index for atomic positions) and serializes to and from `FieldsV1` byte-compatibly.
  - Apply: compute the applied set, detect conflicts against other managers (`409` with per-field causes unless `force=true`), merge, then prune fields this manager owned previously and no longer applies.
  - Non-apply writes diff old against new and transfer ownership to the `Update` manager, keyed by `(manager, operation, apiVersion, subresource)`.
  - Honors `x-kubernetes-list-type` (`atomic`/`set`/`map`), `x-kubernetes-map-type`, list map keys with defaults, managed-field version conversion, and the upstream cap on update-manager entries.
- **Correctness strategy:** differential tests against the Go implementations, using a generated corpus of (object, patch, managers) triples whose expected outputs are recorded from a real kube-apiserver. Neither SMP nor SSA is specified precisely enough to implement from documentation alone.

### 2.7 Streaming: exec, attach, port-forward

```
client protocol frontends            neutral core             backend
  SPDY/3.1 (HTTP/1.1 Upgrade)   ┐
  WS v5/v4/v3/v2/v1.channel.k8s ├→  ChannelSet { stdin,    →  NodeStreamer
  WS SPDY/3.1+portforward.k8s.io┘     stdout, stderr,          (Track 07)
                                      error, resize, close }
```

- **`spdy31`**: a real, minimal SPDY/3.1 codec (SYN_STREAM, SYN_REPLY, DATA, RST_STREAM, PING, GOAWAY, WINDOW_UPDATE, zlib header blocks with the SPDY dictionary, per-stream flow control). Streams are identified by the `streamType` header, and by `port` and `requestID` for port-forward.
- **WebSocket channel protocols**: one leading channel byte per message; v4 and later send a JSON `Status` on the error channel; v5 adds the close signal (channel 255) for stdin half-close.
- **WebSocket port-forward** reuses `spdy31` over the WebSocket byte stream.
- The apiserver is a splice: each channel is a bounded `Bytes` pipe with backpressure, no per-message allocation beyond the frame, and no interpretation of payload. Authorization is checked on the subresource (`pods/exec`, `create` and `get` verbs as upstream) before the upgrade.

### 2.8 Concurrency summary

| Path | Mechanism | Blocking? |
|---|---|---|
| GET/LIST | `ArcSwap::load` then tree walk on an immutable snapshot | Wait-free |
| Write apply | One task per resource; path-copy and root swap | Serialized per resource only |
| Watch dispatch | Same task; push `Arc<Event>` into bounded per-watcher queues | Never waits on a client |
| Frame/object encode | `OnceLock` per slot; first reader encodes | At most one encoder per slot |
| Registry/CRD changes | `ArcSwap<HashMap<Gvr, _>>` | Readers unaffected |
| Symbol interning | Sharded map, append-only per epoch | Short shard lock at ingest only |

## 3. Kubernetes Compatibility Invariants

These are testable statements; each maps to a conformance or differential test.

1. **RV semantics.** `resourceVersion` is a decimal string of a strictly increasing cluster-wide counter. List RV is the snapshot RV. Events within one resource are delivered in RV order with no gaps or duplicates relative to the watcher's selector.
2. **List/watch parameters.** `resourceVersion` unset, `0`, or `N`, crossed with `resourceVersionMatch` unset, `NotOlderThan`, or `Exact`, behave per the upstream table, including the `400` for invalid combinations and for `sendInitialEvents` without `NotOlderThan`.
3. **Expiry.** Stale watch RV or expired continue token returns `410` with `reason: Expired`. For watches this arrives as an `ERROR` event carrying a `Status` when the stream has already started.
4. **Pagination.** `limit`/`continue` return a consistent snapshot; `remainingItemCount` is present only when no selector is in use; the token is opaque and version-tagged.
5. **Selector transitions.** A watch with a selector emits `ADDED` when an object starts matching, `DELETED` when it stops, and `MODIFIED` only when it matched before and after. `DELETED` carries the last state with the deletion RV.
6. **Bookmarks.** Sent only when `allowWatchBookmarks=true`; the object contains only `kind`, `apiVersion`, and `metadata.resourceVersion` (plus the initial-events-end annotation where applicable).
7. **Content negotiation.** Full `Accept` parsing with q-values and ordered fallback. Supported: `application/json`, `application/yaml` (non-watch), `application/vnd.kubernetes.protobuf`, each with `;stream=watch`, and `;as=Table|PartialObjectMetadata|PartialObjectMetadataList;g=meta.k8s.io;v=v1`. Unsupported yields `406`; a bad request `Content-Type` yields `415`.
8. **Protobuf envelope.** Bodies are `k8s\0` + `runtime.Unknown{typeMeta, raw, contentEncoding, contentType}` with `raw` in native protobuf. Protobuf watch streams are 4-byte big-endian length-prefixed frames, each a `WatchEvent` wrapped in `Unknown`. JSON watch streams are newline-delimited.
9. **JSON fidelity.** Output matches Go `encoding/json` behaviour as clients observe it: `omitempty` elision, RFC 3339 `Time` at second precision and `MicroTime` at microsecond precision, canonical `Quantity`, `IntOrString`, base64 `[]byte`, `null` versus empty handling for maps and slices. Enforced by round-trip fuzzing against upstream fixtures (Track 03 owns the codecs).
10. **Writes.** Optimistic concurrency via `metadata.resourceVersion` gives `409 Conflict`; `uid` and RV preconditions on delete; `dryRun=All` runs the full chain without committing; `fieldValidation=Strict|Warn|Ignore` with `Warning: 299` headers; `generateName`; `fieldManager` validation; errors are always `metav1.Status` with correct `reason`, `details.causes`, and HTTP code.
11. **Read-your-writes.** A write response is not sent until the cacher has applied the commit, so an immediate `rv=0` read on the same server observes it.
12. **Patch types.** The four `Content-Type`s `application/json-patch+json`, `application/merge-patch+json`, `application/strategic-merge-patch+json`, and `application/apply-patch+yaml` are dispatched exactly; SSA create-on-missing works; `managedFields` round-trips byte-compatibly through Go clients.
13. **Discovery and OpenAPI.** `/api`, `/apis`, aggregated discovery (`as=APIGroupDiscoveryList`), `/openapi/v2` (JSON and gnostic protobuf), `/openapi/v3`, `/version`, `/healthz`, `/livez`, `/readyz`, all with ETag support. Helm and kubectl depend on these before issuing any resource request.
14. **Transport.** HTTP/2 over TLS with ALPN, HTTP/1.1 retained for upgrades, GOAWAY-based graceful drain, `timeoutSeconds` on watches honored with jitter, and HTTP/2 PING keepalive.
15. **Streaming.** SPDY/3.1 and the WebSocket subprotocol set of §2.7 negotiate in upstream preference order; exit codes propagate through the error-channel `Status` (`reason: NonZeroExitCode`, `causes[].reason: ExitCode`).

## 4. Performance Budget & Expected Gains

Reference shape: the 3-node cluster, assumed at about 10k objects averaging 3 KiB canonical. The object count is an assumption to be replaced by a measurement.

| Item | Budget | Basis |
|---|---|---|
| Canonical object bytes | ~30 MiB | 10k × 3 KiB, shared with Track 01's in-memory copy |
| Tree nodes, entries, indexes, symbols | ≤ 8 MiB | ~300 B entry overhead + ~3 index keys per object |
| Lazy JSON / Table / other-version slots | ≤ 16 MiB (hard cap, evictable) | global byte budget |
| Event log + watcher queues | ≤ 4 MiB | `Arc` pointers; payload shared with entries |
| Connections, TLS, h2 state (≈200 conns) | ≤ 10 MiB | ~50 KiB per connection |
| **API server share of RSS** | **≤ 70 MiB** | versus 680–1,026 MiB for the whole k3s server process |

The k3s figure covers the apiserver, controllers, scheduler, kine/etcd and kubelet in one process, so the comparison is not like-for-like; the apiserver and its watch cache are typically the largest part of it. The honest claim is an order-of-magnitude reduction for this component, to be confirmed by per-component profiling of the baseline.

| Operation | Target | Why it is achievable |
|---|---|---|
| Steady-state allocation at 2.6 req/s | < 100 KiB/s (vs 13.1 MB/s) | Reads allocate only request state and a chunk list; no decode/encode |
| GET (cached encoding), server time | p99 < 100 µs | Pointer load, O(log n) walk, one `Bytes` clone |
| LIST 5,000 pods, protobuf | < 5 ms, O(chunk) memory | Splicing ~15 MiB of cached slices, vectored writes |
| LIST with indexed selector | O(matches) | Range scan on index tree |
| Watch event to 1,000 watchers | 1 encode per encoding + 1,000 refcount bumps | `Event.frames` |
| Write overhead added by cacher | < 20 µs | ~3–4 node copies per tree, RV re-frame, index extraction |
| Watch resume / WatchList | 0 storage reads | Ring replay or snapshot scan |

Known cost centres that remain: TLS record encryption (now the dominant per-byte cost of large LISTs), gzip when requested, first-touch transcoding for JSON clients, and the write path, which still decodes, admits, and validates once per request.

## 5. Crate Boundaries, Dependencies, Risks

### 5.1 Crates

| Crate | Responsibility | May depend on |
|---|---|---|
| `rk-wire` | Media-type negotiation, `Unknown` envelope, watch framing, list splicing, `Status` errors, gzip | `bytes`, Track 03 codecs |
| `rk-cache` | `PTree`, `Snapshot`, `ResourceCache`, indexes, selector planner, `EventLog`, `WatchHub`, pin table | `rk-wire`, `CommitSource` trait only |
| `rk-patch` | JSON Patch, Merge Patch, Strategic Merge Patch | schema trait |
| `rk-smd` | `FieldSet`, managed fields, apply/update/conflict logic | schema trait |
| `rk-stream` | `spdy31`, WebSocket channel protocols, port-forward, `ChannelSet` | `tokio`, `bytes` |
| `rk-apiserver` | hyper service, `RequestInfo`, generic resource handler, discovery/OpenAPI serving, APF hooks, wiring | all of the above, Tracks 01/03/04/07 traits |

`rk-cache`, `rk-patch`, and `rk-smd` are pure (no I/O, no async runtime in their core types) so they can be property-tested and fuzzed deterministically.

### 5.2 Key dependencies

`tokio`, `hyper` 1.x + `h2`, `rustls` (+ `aws-lc-rs`), `bytes`, `arc-swap`, `smallvec`, `serde`/`serde_json` (a SIMD JSON parser is an optional later swap behind `ObjectCodec`), `prost` for generated Kubernetes messages (generation owned by Track 03), `tokio-tungstenite` or `fastwebsockets` for WebSocket framing, `flate2` (zlib for SPDY headers, gzip for bodies). `PTree` and `spdy31` are written in-house: no maintained crate provides a persistent B-tree with range scans tuned for `Arc` values, and none provides server-side SPDY/3.1.

### 5.3 Risks and trade-offs

| Risk / trade-off | Assessment | Mitigation |
|---|---|---|
| SSA and SMP behavioural drift from Go | Highest correctness risk in the track; both are defined by their implementation | Differential corpus recorded from a real apiserver; fuzz `FieldSet` round-trips; gate Helm/kubectl e2e on it |
| JSON byte-level differences | Clients mostly tolerate field-order changes, but three-way merges and `last-applied` comparisons are sensitive to value formatting | Fidelity fuzzing in Track 03; treat any semantic diff as a release blocker |
| RV stamping couples cache to storage format | Track 01 must store objects without RV and expose commit sequence as RV | Fix the contract in the `CommitSource` trait now; alternative (RV known pre-encode) is acceptable if Track 01 can provide it |
| Pinned snapshots retain memory under churn | A pinned root keeps replaced entries alive | TTL plus count cap on pins; `410` on eviction is upstream-legal |
| Persistent tree is slower per write than a mutable B-tree | A few hundred ns to low µs extra per write | Accepted: it buys lock-free consistent reads and free pagination snapshots |
| Lazy JSON slots are a second copy for JSON-heavy clients | kubectl and all CR traffic are JSON | Byte-budgeted eviction; CRs are canonical JSON so they pay nothing |
| All state in memory bounds cluster size by RAM | ~3 KiB per object | Explicit non-goal to exceed RAM; `events` gets a tighter log and TTL policy |
| Slow-watcher termination causes relist storms | Possible if queues are undersized | Size queues by scope, prefer WatchList resume from ring, expose drop metrics |
| SPDY/3.1 is a dead protocol we must hand-implement | Small, frozen spec; narrow subset needed | Interop tests against real `kubectl` and client-go across the supported version skew |
| Multi-version serving multiplies encode slots | Few built-ins serve more than one version | Slots are lazy; only versions actually requested are materialized |
| Aggregated APIs and admission webhooks | Out of scope here | Handler chain leaves a proxy hook; owned by Track 04/10 |

### 5.4 Open questions for cross-track review

1. Can Track 01 deliver commit batches whose values are the canonical `Bytes` without a copy, and guarantee `resourceVersion` is absent from stored bytes?
2. Does Track 07 expose a native multiplexed stream endpoint, or must `rk-stream` also speak the kubelet's CRI-streaming HTTP protocol for compatibility with stock kubelets?
3. Which kubectl/client-go version skew is in scope? It decides whether WebSocket v1–v3 channel protocols are worth carrying.
