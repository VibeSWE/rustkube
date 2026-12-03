# Sub-100 MiB Review — Memory Footprint, Zero-Copy & Cache Locality

*Reviewer: Claude Fable 5.2. Scope: `overview.md`, `decisions.md`, Tracks 01–10.*
*Every number below is a **design estimate**, not a measurement. Nothing here was run on the cluster.*

## 0. Verdict

**Under 100 MiB for all three HA nodes is reachable without a Kubernetes compatibility wall.**

| | Current budget | This review (estimate) | Proposed acceptance gate |
| :--- | :--- | :--- | :--- |
| 3-node total RSS (anon + file-backed) | 500–600 MiB | **≈ 64 MiB** | **≤ 96 MiB** (32 MiB/node) |
| of which private anonymous | not separated | ≈ 47 MiB | ≤ 66 MiB |
| Follower node / leader node | 150–180 MiB | ≈ 20.7 / ≈ 23.2 MiB | ≤ 30 / ≤ 36 MiB |

The gate leaves about 50% headroom over the estimate, because the estimate is unmeasured.
No single optimization gets there. Four changes are required together:

1. Keep one canonical byte buffer per object and stop caching decoded objects and wire encodings (§2).
2. Compress cold objects in RAM (§2.4).
3. Stop paying default allocator, thread and padding taxes on a 20-thread CPU (§4).
4. Cut the binary from 35 MiB to about 14 MiB with table-driven codecs (§4.4).

The compatibility wall is not at 100 MiB. My estimate of the floor at this cluster size is about 40 MiB for three nodes (§6).

## 1. Where the bytes go today: copy census

One Pod, about 4.0 KiB as JSON and 2.6 KiB as Kubernetes Protobuf, on the leader under the current design:

| # | Copy | Where | Size | Lifetime |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Canonical `Bytes` value | `rk-mvcc` B-tree (Track 01 §2.2) | 2.6 KiB | resident |
| 2 | Raft in-memory log entry and per-peer `AppendEntries` encode | `rk-raft-store` | 2.6 KiB + 2 transient | until log trim |
| 3 | Aligned WAL write buffer | `rk-wal` (`O_DIRECT`) | 2.6 KiB | transient |
| 4 | `prev_kv` in `HistoryRing` | Track 01 §2.2 | 2.6 KiB | 5 min |
| 5 | Decoded `Arc<K>` graph | `CachedEntry.object` (ADR-002) | ≈ 9 KiB, ≈ 180 allocations | resident |
| 6 | `MetaIndex` | duplicates `ObjectMeta` inside #5 | ≈ 0.3 KiB | resident |
| 7 | `wire_json` | `OnceLock<Bytes>` | 4.0 KiB | resident once read |
| 8 | `wire_proto` | `OnceLock<Bytes>`, equals #1 except for `resourceVersion` | 2.7 KiB | resident once read |
| 9 | `wire_partial_meta` | `OnceLock<Bytes>` | ≈ 0.6 KiB | resident once read |
| 10 | Previous `Arc<CachedEntry>` in the watch `EventRing` | keeps old #5–#9 alive | ≈ 17 KiB | 5 min, hot objects |
| 11 | `IndexerStore` keys and five secondary indexes | `rk-informer`, duplicates `rk-cacher` indexes | ≈ 0.3 KiB | resident |
| 12 | `PartialObjectMetadata` | GC `MetadataInformer` (Track 06 §2.4) | ≈ 0.8 KiB | resident |
| 13 | `PodInfo`, `NodeGraph` entry | scheduler, authz | ≈ 0.3 KiB | resident |

Resident steady state is about 23 KiB for 2.6 KiB of canonical data: **roughly 9× amplification**, and about double that for objects that churn.
I estimate live cluster state at about 7 MiB canonical (59 pods, 28 CRDs at about 4 MiB of schema JSON, Helm release Secrets at about 2 MiB).
At 9× that is about 60 MiB per node, which matches the Track 01 and Track 02 budgets (35–60 plus 70–95 MiB). Those budgets are honest; the representation is what is expensive.

Other structural findings:

* **ADR-002 optimizes the wrong thing.** Sharing a pointer to a 3.5× inflated graph is "zero-copy" of the most expensive representation. Followers pay for it too, and no follower code reads typed objects.
* **`rk-mvcc` and `rk-cacher` are two MVCC trees over the same keys.** Each has its own history ring and its own per-revision path copies.
* **`continue` tokens pin a whole `Arc<GvrSnapshot>` for 5 minutes** (Track 02 §2.1). One paginating client retains every node the tree has replaced since.
* **Metadata exists four times:** typed `ObjectMeta`, `MetaIndex`, `wire_partial_meta`, and the GC's `PartialObjectMetadata`.
* **`Arc<DynDoc>` is resident for every custom resource**, although only JSON clients ever read custom resources.

## 2. One buffer per object: merge `rk-mvcc` and `rk-cacher`

Replace both crates with one store, `rk-objstore`. It holds each object version once, as canonical bytes, plus a 64-byte index row.

### 2.1 Canonical format: the bytes clients already ask for

* **Built-ins:** the raw Kubernetes Protobuf message. A `k8s\0` GET, a LIST item and a watch frame are each a constant per-GVK prefix plus these bytes, sent with `writev`.
* **Custom resources:** minified JSON. Custom resources have no Protobuf form, so JSON is their zero-copy wire format.
* **Reject `rkyv` or FlatBuffers as canonical.** They are not self-describing, so unknown fields from version skew are lost, every Kubernetes upgrade becomes a storage rewrite, and Protobuf clients need an encode per response. Kubernetes Protobuf is already length-prefixed and skippable.

### 2.2 Fixed-width `resourceVersion`, stamped by the leader

The design splices `resourceVersion` on the way out (`rv_splice`), which changes three Protobuf length varints and forces a copy.

* Start the revision counter at `10^12`. Every RV is then exactly 13 decimal digits with no leading zero, for the next 9×10^12 writes.
* The store is embedded, so the leader knows the Raft index when it proposes. It writes the RV into a fixed 13-byte hole before the entry is published.
* Result: **replicated bytes = WAL bytes = stored bytes = wire bytes.** No splice, no re-encode.

### 2.3 The write path with zero copies after TLS decrypt

Call the newest part of the store the *nursery*: a few 256 KiB, 4 KiB-aligned chunks laid out in WAL frame format (header, CRC32C, payload).

* Leader: encode the admitted object straight into the nursery tail. A rejected or superseded proposal rolls the bump pointer back.
* WAL: `pwritev` the dirty aligned blocks with `O_DIRECT` from the nursery itself. No separate aligned buffer.
* Replication: `AppendEntries` payload is an iovec of nursery slices over a length-prefixed mTLS stream. This removes the `prost` re-encode per peer.
* Follower: `readv` from the socket into its own nursery tail, write the same memory to its WAL, then index it.
* History: superseded versions simply stay in the nursery until the compaction floor passes them. `HistoryRing` and `prev_kv` copies disappear.

### 2.4 Cold objects: compressed in RAM by default

Objects that survive a nursery chunk are cold: CRDs, Helm Secrets, ConfigMaps, RBAC, most Deployments.

* Promote survivors into zstd records using a dictionary trained per GVK at checkpoint time.
* Expected ratios: CRD schema JSON about 10×, typed objects about 4×, Helm Secrets about 1.3× (already gzip plus base64). About 6.5 MiB of cold canonical data becomes about 2 MiB.
* Default is **anonymous RAM, no I/O on the read path**. `reference-node-2` has measured 5.5 s disk stalls, so a GET must not wait on that NVMe.
* Opt-in `--cold-tier=file` reads records from the checkpoint file with `preadv2(RWF_NOWAIT)` and falls back to the blocking pool. Do not `mmap`: a page fault on a stalled disk freezes a runtime worker, and truncation is `SIGBUS`.
* Keep Secrets as ciphertext in RAM and decrypt per read (under 5 µs per 4 KiB in Track 04's budget). This is also a security gain.

### 2.5 No permanent wire or typed caches

* **Delete `wire_json`, `wire_proto`, `wire_partial_meta`.** Protobuf is the stored form. JSON for built-ins is transcoded straight into the response buffer by a table-driven transcoder (§4.4).
* **Watch fan-out keeps its single encode.** A JSON event is encoded once into a refcounted buffer that dies when the last watcher has sent it. The cache lives as long as the event, not as long as the object.
* **Delete resident `Arc<K>` and `Arc<DynDoc>`.** Controllers decode into a bump arena for the duration of one reconcile, about 2–5 µs per Pod. Reconciles run at single digits per second here.
* Keep a bounded cache of 256 decoded objects (about 0.5 MiB) on the leader for rollout storms, and offer `--wire-cache-bytes=N` (default 0) where JSON LIST CPU matters more than RAM.

### 2.6 Informers, GC and watchers become cursors

* A `Loopback` informer is a `u64` revision cursor over the store's revision log plus read access to the columns. `IndexerStore` and its five indexes are deleted in `Loopback` mode.
* The GC's dependency graph is the `owners` column (§3). No `MetadataInformer` reflectors and no `HashSet<uid>` per owner in `Loopback` mode.
* A watcher is `{cursor, selector id, waker}`, about 64 bytes, instead of a 256-slot `mpsc`. A watcher that falls below the compaction floor gets `410 Gone`, as upstream does.
* A `continue` token pins a revision number, not a snapshot `Arc`. `Remote` mode keeps `client-go` semantics unchanged; it stores raw bytes plus the same columns.

### 2.7 OpenAPI and discovery

* Generate built-in `/openapi/v3/<group>/<version>` and `/openapi/v2` at build time and embed them **pre-gzipped in `.rodata`**, in both JSON and the Protobuf form `client-go` requests. Serving is a pointer and a `Content-Encoding: gzip` header.
* Generate CRD group-versions on request, stream them, and do not cache; the `ETag` is the CRD's revision.
* Merged `/openapi/v2` with CRDs: append a second gzip member holding a second Protobuf `Document`. Protobuf parsers merge concatenated messages, and Go's gzip reader accepts multiple members. This needs a test against the real `kubectl` and Helm parsers before it is trusted.

## 3. Data-oriented layout

### 3.1 Object index: 64 bytes per version, split hot and cold

```rust
#[repr(C)] struct ObjHot {   // 32 B: scanned by LIST, watch, selectors
    mod_rev: u64,            // RV = 10^12 + raft index
    val: u64,                // tier:2 | chunk:18 | offset:22 | len:22
    ns: Sym, name: Sym,      // u32 symbols
    labels: LabelSetId,      // u32: the whole label set is interned once
    prev: RowId,             // u32: older version, forms the history chain
}
#[repr(C)] struct ObjCold {  // 32 B: touched by GC, authn, delete
    uid: [u8; 16], create_rev: u64, owners: OwnerSetId, gvr: u16, flags: u16,
}
```

* About 2,500 objects cost 160 KiB of index. 50,000 objects cost 3.2 MiB.
* **MVCC lives in the row, not in a copy-on-write tree.** An update appends a row and stores the new head with one atomic write. About 95% of writes are updates and change no key, so they allocate nothing.
* Only create and delete touch the sorted key index: 4 KiB leaves of `(ns: u32, name_prefix: [u8; 8], row: u32)`, 255 entries per leaf. All 59 pods fit in one leaf.
* The revision log is a ring of `(rev: u64, row: u32, gvr: u16, kind: u8)`: 16 bytes per event. 4,096 events cost 64 KiB.

### 3.2 Symbols and label sets

* `Sym(u32)` indexes one contiguous byte arena with an offset vector and an open-addressed `u32` hash table. Reclaim by refcount column at checkpoint.
* Pods from one ReplicaSet share one `LabelSetId`; I expect about 35 distinct sets for 59 pods. A selector is evaluated once per distinct set and memoized as a bitset, so matching a pod is one bit test.
* Selector-exit watch events compare `prev.labels` with `cur.labels`: two `u32` loads, no `prev_kv`.

### 3.3 Replace hash indexes with column scans

Below about 64k rows a scan of a packed column beats a hash probe and costs no memory.

| Current index | Replacement | Cost at 59 pods / 5,000 pods |
| :--- | :--- | :--- |
| `spec.nodeName`, `status.phase` | `node: u16`, `phase: u8` columns, AVX2 compare to a mask | 118 B / 10 KiB, in L1 |
| `by_owner_uid`, GC graph | `owners: u32` column scan | 236 B / 20 KiB |
| `by_label_pair` | memoized selector bitset (§3.2) | bits |
| `metadata.uid` | one open-addressed table, 12 B per entry | 45 KiB for the whole cluster |

### 3.4 Scheduler rows

```rust
#[repr(C, align(64))] struct NodeRow {      // exactly one cache line
    alloc_cpu_m: u32, req_cpu_m: u32,
    alloc_mem: u64, req_mem: u64, alloc_eph: u64, req_eph: u64,
    pods: u16, max_pods: u16, taints: TaintSetId, labels: LabelSetId,
    flags: u32, generation: u32, zone: u16, _pad: [u8; 6],
}
```

* `NodeResourcesFit` is a branchless compare over columns, 8 nodes per AVX2 step. 5,000 nodes are 320 KiB, inside L2.
* `PodRow` is the same shape at 64 bytes: requests, priority, node, `LabelSetId`, toleration set, affinity and host-port references.
* Memory must stay exact `u64` bytes; rounding would change fit decisions against upstream. A snapshot is a copy of the changed rows, with no per-node `Arc<NodeInfo>`.

### 3.5 RBAC, node graph, endpoints

* **RBAC:** one array sorted by subject of `(subject: u32, ns: u32, group: u16, resource: u16, verbs: u16, names: u16)`, 16 bytes per rule. About 2,000 expanded rules are 32 KiB. Binary search to the subject, then scan its range.
* Add a 1,024-entry, 4-way decision cache keyed by `(user, verb, gvr, ns)`: 16 KiB.
* **`NodeGraph`:** per node, a sorted `u32` row-id array of reachable Secrets, ConfigMaps and PVCs. **Endpoints in `rk-proxy`:** flat `Backend { ip: [u8; 16], port: u16, flags: u8, zone: u8, svc: u16 }`. The kernel maps hold the real data plane.

## 4. Runtime and OS taxes

### 4.1 Allocator

* glibc allows `8 × cores = 160` arenas on this CPU, each a 64 MiB reservation committed on demand, plus per-thread caches. With 20 workers this alone is tens of MiB of fragmentation that never returns.
* Fix: the store, symbols and request scratch use their own bump and slab arenas; everything else uses `mimalloc` or `jemalloc` with one or two arenas and decay of about 1 s.
* Each request gets a bump arena that is reset, not freed, so steady-state churn never reaches the general allocator.
* Call `prctl(PR_SET_THP_DISABLE)`. If transparent huge pages are set to `always` on these nodes (check `/sys/kernel/mm/transparent_hugepage/enabled`), every sparse arena rounds up to 2 MiB.

### 4.2 Threads and Tokio

* Tokio defaults to 20 workers here, up to 512 blocking threads, and 2 MiB stacks. The control plane uses under 3% of one core.
* Set `worker_threads = 2`, `max_blocking_threads = 4`, `thread_stack_size = 256 KiB`, plus one dedicated Raft and WAL thread.
* Create the scheduler's Rayon pool lazily, only above 64 nodes. Otherwise it parks 20 idle threads.
* `mlock` the Raft heartbeat path, both code and data, about 1 MiB. A heartbeat that page-faults on a stalled disk causes an election.

### 4.3 TLS and HTTP/2

* Use stateless TLS tickets instead of the default 256-entry session cache. Load only the cluster CA; load web roots only if OIDC is configured.
* Cap `rustls` buffers at 16 KiB and the HTTP/2 per-stream send buffer at 32 KiB (the `hyper` default is 400 KiB).
* Estimate: about 15 external connections and 150 watch streams per node, about 16 KiB per idle connection and 1.5 KiB per stream.

### 4.4 Code size

* `serde` and `prost` generate separate encode and decode code for about 600 types. I estimate 10–14 MiB of `.text`.
* Replace with one interpreter over static field tables emitted by `xtask apigen`: about 9,000 fields × 24 bytes ≈ 216 KiB of `.rodata`, plus under 0.6 MiB of code.
* The same tables drive Protobuf, JSON, the transcoder, strict decoding, pruning, strategic-merge keys and OpenAPI generation. Generated struct definitions stay; the codec implementations are what bloat.
* `opt-level = "s"` for cold crates (CEL compile, SSA, SPDY, OIDC, CRD admit), fat LTO, one codegen unit.
* New binary gate: **≤ 14 MiB full, ≤ 8 MiB agent-only** (was 35 and 18).
* Order hot functions together with a profile-guided link order. After boot, `MADV_PAGEOUT` the text once so startup-only pages leave RSS.

### 4.5 Leader-only state

* Scheduler rows, queues, workqueues, `ControllerExpectations` and the decode cache are built when the Lease is acquired and dropped when it is lost.
* Rebuild from the local store is microseconds at 59 pods and an estimated 50–100 ms at 5,000. `leaseDuration` is 15 s.
* Followers hold no CRD schema IR until they serve a write for that CRD; IR idle for 10 minutes is evicted and recompiles in about 1–3 ms.
* Hash-cons schema subtrees. KEDA and Gateway API embed `PodSpec`-shaped schemas repeatedly, and descriptions are about 60% of CRD bytes and never needed for validation.

### 4.6 Smaller taxes

* **Metrics:** `CachePadded<AtomicU64>` is 128 bytes per counter on x86-64. Upstream's request-duration histogram alone reaches thousands of series. With 2 workers false sharing is irrelevant: use packed 8-byte atomics and allocate a series on first observation.
* **eBPF loading:** `aya` parses kernel BTF for relocation, an estimated 5–15 MiB transient spike. Load in a short-lived `rustkube bpf-load` child that pins programs and maps, then exits. The long-lived process only opens pinned maps.
* **`rustkube-rt`:** budgeted at 8–10 MiB today. It is a single-threaded epoll loop; with one shared 64 KiB log buffer and `libcontainer` linked only into `rustkube-launch`, about 1.6 MiB is realistic.
* **Checkpoints:** use zstd level 1 with a 128 KiB window (under 0.6 MiB of compressor state) and stream `InstallSnapshot` from the file.

## 5. Byte budget (design estimates, MiB)

Server process (`rustkube server`, which includes the agent and proxy), private anonymous:

| Line | Follower | Leader | Basis |
| :--- | ---: | ---: | :--- |
| Allocator metadata and slack | 1.20 | 1.20 | one or two arenas |
| Thread stacks, touched pages | 0.30 | 0.30 | 6 threads × ≈ 48 KiB |
| Tokio driver, timers, task headers | 0.30 | 0.30 | |
| Store: nursery and retained history | 1.25 | 1.25 | ≈ 0.5 live hot + ≈ 450 versions per 5 min |
| Store: cold tier, compressed | 2.00 | 2.00 | ≈ 6.5 canonical at mixed ratios |
| Store: rows, key index, symbols, UID table, revision log | 0.75 | 0.75 | ≈ 2,500 objects, §3.1 |
| zstd contexts, dictionaries, scratch | 0.50 | 0.50 | |
| Raft state, peer buffers, WAL batch | 0.50 | 0.80 | leader holds in-flight proposals |
| TLS configs and connections | 0.60 | 0.60 | ≈ 15 conns × 16 KiB + peers |
| HTTP/2, watch cursors, request arenas | 0.90 | 0.90 | 150 streams, 2 × 256 KiB arenas |
| Authn and authz tables | 0.25 | 0.25 | §3.5 |
| Admission, APF, webhook pool | 0.30 | 0.30 | |
| Type registry, CRD IR, discovery | 0.75 | 0.75 | hash-consed, evictable |
| Metrics | 0.25 | 0.25 | packed, lazy |
| Kubelet: pod workers, probes, volumes, CSI, stats | 2.00 | 2.00 | ≈ 20 pods per node |
| Proxy model, map handles, netlink buffer | 0.30 | 0.30 | |
| Scheduler rows and queues | — | 0.15 | §3.4 |
| Controllers: queues, decode arena and cache, HPA windows, metrics API ring | — | 1.55 | ≤ 75 tasks |
| Unaccounted slack | 1.60 | 1.60 | ≈ 13% |
| **Server anonymous** | **13.75** | **15.75** | |

Per node, all processes:

| Line | Follower | Leader | Kind |
| :--- | ---: | ---: | :--- |
| Server anonymous | 13.75 | 15.75 | private anon |
| Server `.text` and `.rodata`, resident | 5.00 | 5.50 | file-backed, 14 MiB binary after trim |
| `rustkube-rt` | 1.00 + 0.60 | 1.00 + 0.60 | anon + file |
| `rustkube-anchor` | 0.10 + 0.20 | 0.10 + 0.20 | anon + file |
| **Node RSS** | **20.65** | **23.15** | |

Cluster: 2 × 20.65 + 23.15 = **64.45 MiB RSS**, of which **46.55 MiB anonymous** and 17.90 MiB file-backed.
The scheduler and controller Leases may land on different nodes; the cluster total is the same.

Not in RSS, stated for honesty:

* **Page cache:** the checkpoint file, about 3 MiB per node, reclaimable. Zero on the read path in the default mode.
* **Kernel memory:** BPF maps and nftables sets (about 0.3 MiB), socket buffers, pipe buffers (2 per container), page tables, per-pod cgroup and netns slab. K3s pays the per-pod kernel cost identically.
* **Transient peaks:** checkpoint (+ about 1 MiB), a large JSON LIST (+ response buffers), a CNI plugin `exec`, the BPF loader child.
* **Outside this budget:** CoreDNS, and any external CNI daemon. Cilium alone would exceed the whole budget.

Sensitivities: without the text trim, add about 4 MiB per node (≈ 76 MiB total). With `--cold-tier=file`, subtract about 1.5 MiB per node.

## 6. Hard floor and scale

* **Per-node under 100 MiB** is met with wide margin by any of these designs. It is not the interesting target.
* **Three nodes under 100 MiB** has no compatibility wall. It requires §2 and §4 together; keeping ADR-002 as written makes it unreachable (about 60 MiB per node for object state alone).
* **Floor, my estimate: about 40 MiB for three nodes** at this cluster size. What cannot be removed: three processes per node and their touched code, TLS and HTTP/2 state per real client connection, a full state replica on every Raft voter, a watch history window, and kubelet state per pod.
* **Scale:** anonymous store cost is about 64 B + 14 B of symbols per object, plus canonical bytes × 1.0 when hot or × about 0.3 when cold.
* I expect the 100 MiB total to hold to roughly 250–300 pods with the in-RAM cold tier and roughly 1,500 pods with the file-backed one. Beyond that the target should be restated per node.

## 7. Compatibility and complexity risks

| Change | What breaks if pushed too far | Guard |
| :--- | :--- | :--- |
| Fixed-width RV from `10^12` | RV must stay a decimal integer without leading zeros for client comparisons (confirm against the comparable-RV KEP). No-op update detection must ignore the RV hole. K3s migration jumps RVs, so clients relist once. | Differential test against `kube-apiserver`; never zero-pad. |
| Protobuf canonical, JSON transcoded | Custom JSON forms (`Quantity`, `Time`, `IntOrString`, `RawExtension`, `FieldsV1`, `JSONSchemaProps`), `omitempty` and null handling must match byte-for-byte in meaning. JSON LIST costs CPU again: about 0.6 ms for 59 pods, about 50 ms for 5,000. | Golden traces per type; `--wire-cache-bytes` for large clusters. |
| No resident typed objects | A controller holding a decoded object across an `await` pins its arena. Rollout storms decode repeatedly. | Lifetime-bound views; bounded decode cache; benchmark at 5,000 pods. |
| Table-driven codec | Probably 2–4× slower per byte than generated code. One interpreter is one point of failure, and decoding into structs by field offset is `unsafe`. | Fuzzing, Miri, differential tests against `prost` in CI only. |
| Nursery is the WAL image | A layout bug corrupts RAM and disk identically. | Per-frame CRC verified on read-back; power-loss gate from Track 01. |
| Ciphertext in RAM, compress before encrypt | At-rest value becomes `AEAD(zstd(plain))`, which is no longer byte-interoperable with upstream etcd values (Track 04 §2.5). | Re-transform in the etcd shim and `migrate`; or disable cold compression for encrypted resources. |
| Row MVCC and cursor watchers | Reclaiming a version a reader still sees. A slow watcher gets `410` sooner than with a private queue. | Reclaim below `min(pinned rev, floor)`; property tests against the tree oracle. |
| 2 workers, 256 KiB stacks | Deep recursion in CEL, schema validation, SSA or JSON aborts the process. Upstream accepts JSON nesting to depth 10,000. | Iterative parsers with heap stacks; explicit depth limits; stack-depth fuzz. |
| Text trim and link ordering | First use of a cold path pays page-ins from a disk that stalls. | `mlock` the Raft and WAL path; `MADV_WILLNEED` controller code when a Lease is near expiry. |
| Concatenated gzip and Protobuf OpenAPI | Some non-Go clients, possibly browsers behind Headlamp, mishandle multi-member gzip. | Test real clients; fall back to streaming recompression for JSON. |

Overall complexity: §2 replaces two crates with one harder crate, and §4.4 replaces generated code with an interpreter. Both concentrate risk in code that can be fuzzed against the designs they replace, which should be kept as CI oracles.

## 8. What to do first

1. **Measure the object census.** My 7 MiB canonical figure drives the store budget. Read `apiserver_storage_objects` and etcd's in-use size from the K3s cluster.
2. **Phase-0 spike, one week:** `rk-objstore` with the nursery, row MVCC and fixed-width RV, replaying a recording of this cluster. Report `smaps_rollup` (`Anonymous`, `Pss_File`) per process.
3. **Add a memory ratchet** beside the conformance ratchet: export `rustkube_memory_bytes{account=…}` for every line in §5 and fail a PR that exceeds a line by more than 10%.
4. **Reopen ADR-002 and ADR-003.** Both are reversed by this review: no resident typed cache, and no `serde`/`prost` codec generation.
