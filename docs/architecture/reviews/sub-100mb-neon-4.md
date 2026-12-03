# Sub-100 MiB Memory, Zero-Copy & Cache-Locality Audit (Gemini 4 Neon)

**Target:** Drive total **3-node HA RustKube plumbing RSS under 100 MiB** (down from the 500–600 MiB design budget in Tracks 01–10 and the 3.93 GiB measured K3s baseline) on the 3-node Linux `>= 6.15` mini-PC cluster (`reference-node-2`, 20 CPU threads, `btrfs`/LUKS NVMe, Tailscale, 59 pods, 43 services, 28 CRDs), with **zero Kubernetes / CNCF conformance regressions**.

> **Verdict:** **< 100 MiB total 3-node HA `VmRSS` is achievable** — design budget **73.80 MiB total** (**29.60 MiB Leader + 22.10 MiB × 2 Followers**, split into **47.00 MiB `RssAnon` + 26.80 MiB `RssFile`**), leaving **~26 MiB headroom** under 100 MiB (or **~81.3 MiB total** with opt-in node-local `rk-dns`). The **hard conformance-safe floor** for 3-node HA is **~65–75 MiB `VmRSS`**, bounded by irreducible `.text`/`.rodata` pages, 3-way Raft failover state, and ADR-007's 3-process runtime isolation. All RustKube numbers below are **engineering design budgets/estimates** to be verified in Phase 0–3 benchmarks.

---

## 1. Root-Cause Audit: Where the Current 500–600 MiB Budget Leaks

The synthesized Tracks 01–10 design removes Go GC and per-pod shims, but retains **four severe memory multipliers** that inflate ~1.65 MiB of actual live cluster state into 500–600 MiB across 3 nodes:

1. **5×–6× Object Duplication (Tracks 01 → 06):** A single 2.5 KiB Pod is currently stored simultaneously as:
   * **Copy 1 (`rk-mvcc`):** Raw `Bytes` in Track 01's CoW B-tree.
   * **Copy 2 (`HistoryRing`):** Full `prev_kv` + per-commit `Arc<MvccSnapshot>` CoW B-tree roots inside a **64 MiB/node** ring (**192 MiB across 3 nodes**).
   * **Copy 3 (`rk-cacher` `Arc<K>`):** ADR-002 decodes every built-in into a full Rust struct tree (`Arc<Pod>`, `Arc<Deployment>`). Because `String`, `Vec`, and `BTreeMap<String, String>` incur allocator rounding, 24 B headers, and 11-slot B-tree nodes (~768 B per small map), a 2.5 KiB wire Pod explodes to **12–18 KiB across 25–50 heap allocations**.
   * **Copies 4–6 (`OnceLock<Bytes>` × 3 + duplicate indexes):** Track 02 permanently caches `wire_json`, `wire_proto`, and `wire_partial_meta` (up to 64 KiB *each*, never evicted until mutation), while `rk-informer` and `rk-scheduler` maintain redundant secondary `HashMap`/`BTreeMap` indexes.
2. **Cold Blob & OpenAPI Hoarding:** Helm release `Secret`s (`sh.helm.release.v1.*`, 5–25 MiB across charts), large `ConfigMap`s, `metadata.managedFields` (30–50% of every object's bytes), and uncompressed OpenAPI v2/v3 specs (~10–14 MiB) sit permanently in anonymous RAM on all 3 nodes despite near-zero read frequency.
3. **Standby-Node Duplication:** Only **1 of 3 HA nodes** holds the `kube-scheduler` and `kube-controller-manager` Leases, yet Tracks 05–06 initialize `SharedInformer` hubs, `ClusterCache`, GC UID graphs, and decoded caches on all 3 nodes.
4. **Hidden OS & Rust Runtime RSS Taxes on 20-Thread Mini-PCs:** Default `glibc` per-thread `ptmalloc2` arenas (10–25 MiB/node untrimmed dirty pages), default Tokio `worker_threads = 20` (stacks + `tcache` = 8–18 MiB/node), and Track 10's **35 MiB monomorphized binary** faulting **15–20 MiB `.text`/`.rodata` `RssFile` per node** (**45–60 MiB across 3 nodes before 1 byte of heap is allocated**).

---

## 2. Eliminating Multi-Copy Duplication (ADR-001 & ADR-002-rev2)

### 2.1 Unify `rk-mvcc` + `rk-cacher` into One `UnifiedMvccCacher`
Preserve the strict crate/API boundary (`KvStore` vs HTTP handlers), but back both in-process with **one** single-copy object slab per node:

```text
BEFORE (5–6 copies): WAL ─▶ rk-mvcc Bytes ─▶ HistoryRing(64M) ─▶ Arc<K>(15KB heap) ─▶ 3×OnceLock ─▶ Informer/Sched maps
AFTER  (1 copy):     WAL ─▶ UnifiedMvccCacher [1× k8s\0 Protobuf + 64B HotMetaRow] ─┬─▶ Wire (IoSlice rv splice, 0 copy)
                                                                                    ├─▶ SoA Projections (128B/Pod, L1d)
                                                                                    └─▶ Mutate? Bumpalo scratch (drop!)
```

* **Canonical Storage Format — `k8s\0` Protobuf vs `rkyv`:**
  * Reject `rkyv` as the primary cache representation: `rkyv` maintains a second schema, keeps 100-field K8s struct padding in RAM, and still forces full transcoding to `k8s\0` Protobuf and JSON on every HTTP request.
  * Store **one contiguous `k8s\0` Protobuf `Bytes` slice** for built-ins (and compact flat arena JSON/binary for CRDs). Because `kubectl`, `kubelet`, `client-go`, and Sonobuoy speak `application/vnd.kubernetes.protobuf` natively, **zero transcoding and zero copies** occur on primary wire reads and Raft WAL replication.
  * Stamp `resourceVersion` with **zero buffer copying** via vectored `IoSlice` framing (`[prefix, rv_varint, suffix]`) using a 4-byte `rv_offset` recorded at ingest.
* **Kill Permanent `Arc<K>` & Permanent `OnceLock<Bytes>` Caches (ADR-002-rev2):**
  * **Zero permanent `Arc<K>` trees:** Read-only loops (scheduler, RBAC, proxy, GC, selectors) consume compact **SoA projections** (§3). Mutating controllers (running at ~0.5–2.6 req/s) decode the 2 KiB Protobuf slice into a **per-worker resettable `bumpalo` scratch arena** (256 KiB), mutate, re-encode, and reset the arena in O(1) — **0 bytes of long-lived struct heap**.
  * **Zero permanent `OnceLock<Bytes>` slots:** `wire_proto` *is* the canonical stored slice. `wire_json` is materialized **ephemerally** once per mutation for active JSON watchers and dropped immediately after socket flush (~50 µs lifetime), backed by a small **512 KiB LRU** for repeated JSON `GET`s. `PartialObjectMetadata` is emitted directly from `HotMetaRow` (§3.2) in ~1 µs without reading the payload.

### 2.2 Out-of-Line `managedFields`, `ColdVault`, External OpenAPI & `DeltaRing`
* **Zstd Out-of-Line `managedFields`:** Split `metadata.managedFields` (highly repetitive `fieldsV1` JSON, 30–50% of object bytes) at ingest into a **zstd-compressed sidecar slab** (~10× ratio → **~180 KiB** cluster-wide). Raw REST `GET`/`LIST` splices it back via vectored I/O to keep 100% K8s API parity; informers, scheduler, and kubelet never touch it.
* **`ColdVault` Tiering (Helm Secrets & Large ConfigMaps):** Any payload **> 4 KiB** unread for 30s (`sh.helm.release.v1.*`, TLS bundles, large ConfigMaps/CRDs) is **evicted from `RssAnon`**, leaving only its 64-byte `HotMetaRow` + `(ckpt_or_wal_offset, len, crc32c)` locator and a **256 KiB zstd LRU**. On a rare read, a single `pread()` from the KMS-v2-encrypted checkpoint/WAL decrypts transiently into scratch RAM (**zero idle plaintext secrets in RAM**). Shrinks 15–30 MiB of Helm Secrets to **~10 KiB**.
* **External Pre-Gzipped OpenAPI v2/v3:** Never embed 10–14 MiB of OpenAPI JSON in `.rodata` or heap. `xtask apigen` builds a pre-gzipped asset (`/usr/share/rustkube/openapi.gz`, ~800 KiB on disk). Because `kubectl`/`client-go` send `Accept-Encoding: gzip` + `ETag`, `/openapi/v2` and `/openapi/v3` stream pre-compressed slices via `pread`/`sendfile` (**0 B `.rodata` RSS, 0 B heap**). CRD OpenAPI v3 documents render lazily from compact `SchemaNode` IR (~400 KiB for 28 CRDs) into the 512 KiB gzip LRU.
* **Shrink `HistoryRing` (64 MiB) → `DeltaRing` (2 MiB):** At 2.6 req/s (~1–2 writes/s), 5 minutes of history is ~500–1,000 mutations (**~1.5–2 MiB**). Store a flat ring of `(rev, key_id, op, prev_bytes_ref)`, **moving** the replaced `Bytes` slice from the live index into `DeltaRing` with **zero copy**. Never store per-commit CoW B-tree roots; pin a point-in-time snapshot on demand **only** when a chunked `continue` token is active (max 16 pins, 60s TTL).

### 2.3 Actual Cluster Live-State Sizing (59 Pods, 43 Services, 28 CRDs, ~600 Objects)
* 59 Pods (~2.2 KiB Protobuf, `managedFields` split): **130 KiB** · 43 Services + ~50 EndpointSlices: **75 KiB**
* ~30 Workloads (Deployments/RS/DS/STS/Jobs): **54 KiB** · 28 CRD `SchemaNode` IRs + ~80 CRs: **520 KiB**
* ~100 RBAC objects: **188 KiB** · ~175 hot small Secrets/CMs (< 4 KiB): **175 KiB** · ~150 Events/Leases/Nodes/PVs: **105 KiB**
* 600 `HotMetaRow`s (38 KiB) + `SymId` arena (180 KiB) + zstd `managedFields` (180 KiB) = **~398 KiB**
* **Total Live Hot Cluster State in RAM:** **~1.65 MiB** (budgeted at **2.20 MiB** Leader / **2.00 MiB** Follower with `ColdVault` LRU + growth margin).

---

## 3. Data-Oriented Design (SoA) & L1/L2/L3 Cache Locality

On `reference-node-2` (64-byte cache lines, 32–48 KiB L1d, 256 KiB–1.25 MiB L2/core), replacing pointer-chasing `BTreeMap`/`HashMap<String, String>`/`Arc` graphs with cache-line-aligned SoA slabs shrinks hot working sets by **10×–100×** and eliminates L2/L3 pointer-chase stalls:

### 3.1 Epoch-Swept `SymId(u32)` Symbol Interner
Replace `String`, `CompactString` (24 B), and `Arc<str>` (16 B + heap alloc) in all indexes with **4-byte `SymId(u32)`** handles into one contiguous UTF-8 byte arena (`Vec<u8>` + `(off, len)` table, **~180 KiB** total). Namespace, name, label key/value, and verb equality become a single `u32 == u32` compare (zero `memcmp`, zero pointer deref). Generation refcount bits sweep dead symbols during Raft compaction to prevent multi-month growth.

### 3.2 64-Byte Cache-Line-Packed `HotMetaRow` & SIMD Filtering (Track 02)
Replace per-GVR pointer-heavy CoW B-trees + 5 duplicate secondary `HashMap`s with flat sorted SoA columns + 1-cache-line rows (for ≤ 10k objects, a flat sorted array beats a pointer B-tree in both RAM and latency; CoW copy for 59 pods is a single **3.7 KiB `memcpy` in < 200 ns**):

```rust
#[repr(C, align(64))]
pub struct HotMetaRow {
    pub mod_rev: u64,           // 8B — MVCC revision
    pub create_rev: u64,        // 8B
    pub uid: [u8; 16],          // 16B — zero-alloc UID matching & GC
    pub ns_sym: u32,            // 4B — interned namespace (0 = cluster-scoped)
    pub name_sym: u32,          // 4B — interned name
    pub label_bloom: u64,       // 8B — 64-bit Bloom filter of (k_sym, v_sym) pairs
    pub label_slice: u32,       // 4B — packed (offset:22, len:10) into flat LabelPool [(u32,u32)]
    pub payload_loc: u32,       // 4B — tagged Hot slab idx OR ColdVault offset table idx
    pub payload_len: u32,       // 4B — canonical k8s\0 Protobuf byte length
    pub flags: u16,             // 2B — tier(Hot|Zstd|Cold), deleting, has_finalizer, phase
    pub node_or_owner_idx: u16, // 2B — dense index for spec.nodeName / primary owner
} // Exact size = 64 bytes (1 cache line)
```

* **L1d Fit & SIMD:** All 59 Pods occupy **3.7 KiB**; all ~600 cluster objects occupy **38.4 KiB** (entire cluster metadata fits inside L1d). Storing `label_bloom: Vec<u64>` and `node_idx: Vec<u16>` as parallel SoA columns lets `labelSelector` scan all 59 pods in **8 cache lines (472 B)** using AVX2 `(bloom & q) == q` (~15 ns), skipping ~95% of pods without touching `LabelPool`. `fieldSelector=spec.nodeName=X` scans **2 cache lines (118 B)** — faster than a `HashMap` probe with **0 B index overhead**.

### 3.3 Cache-Packed Scheduler, RBAC & Proxy Slabs (Tracks 04, 05, 08)

```rust
#[repr(C, align(64))]
pub struct NodeFitRow {               // 64 bytes = 1 cache line per node
    pub alloc_mem_kib: u64, pub req_mem_kib: u64,      // 16B
    pub taint_mask: u64,    pub port_bloom: u64,       // 16B — O(1) taint & hostPort check
    pub alloc_cpu_m: u32,   pub req_cpu_m: u32,        // 8B
    pub zone_sym: u32,      pub host_sym: u32,         // 8B
    pub ext_res_slice: u32, pub alloc_pods: u16,       // 6B
    pub req_pods: u16,      pub flags: u16, _pad: [u8; 6], // 10B
}

#[repr(C)]
pub struct RbacRule {                 // 16 bytes — 4 rules per cache line
    pub subject_sym: u32, pub ns_sym: u32, pub gvr_sub_id: u32,
    pub verb_mask: u16,   pub resname_idx: u16,
}
```

* **Branchless Scheduler (`rk-scheduler`):** Filtering 3 nodes touches **3 cache lines (192 B)**; even 1,000 nodes fit in **64 KiB L2**. Representing topology/label domains as **`u64` node bitsets** (`SmallVec<[u64; 2]>` for > 64 nodes) turns `NodeAffinity`/`InterPodAffinity` into **1-cycle bitwise AND/OR** (`feasible &= domain_bits`). `PodSlab` stores only scheduling fields (**128 B/Pod** vs 15 KiB `Arc<Pod>` — **117× smaller**).
* **L1-Resident Security (`rk-authz`):** Sorted `RbacFlatTable` of ~500 `RbacRule`s = **8 KiB** (100% L1d). `NodeGraph` is a sorted flat array of **12-byte `(node_idx, gvk_id, ns_sym, name_sym)`** entries (~400 entries = **4.8 KiB**). Binary search completes in **< 40 ns**, 0 allocations.
* **Flat Service Proxy (`rk-proxy`):** 43 `ServiceRow`s (48 B) + ~80 `EndpointRow`s (24 B) = **~4 KiB** contiguous table driving Aya BPF maps and netlink `nftables` deltas.

---

## 4. Eliminating Hidden OS, Allocator & Rust Runtime RSS Taxes

| Hidden RSS Tax | Current Architecture Trap | Concrete Fix | Est. Savings (3 Nodes) |
| :--- | :--- | :--- | :---: |
| **`glibc` 20-core arenas** | 20 CPU threads spawn untrimmed `ptmalloc2` arenas (10–25 MiB/node dead dirty RSS) | Global **`mimalloc`** (`purge_delay=500ms`, `EAGER_COMMIT=0`) in `rustkube`; `mallopt(M_ARENA_MAX, 1)` + `malloc_trim(0)` in single-threaded `rustkube-rt` | **~30–60 MiB** |
| **Tokio threads & stacks** | Default `worker_threads = 20` + 512 blocking threads + 2 MiB stacks + per-thread `tcache` | Pin **`worker_threads = 4` (Leader) / `2` (Follower)**, `max_blocking_threads = 8`, `thread_stack_size = 512 KiB` (safe via `#![deny(clippy::large_futures)]`) | **~24–45 MiB** |
| **Standby HA idle caches** | All 3 nodes allocate scheduler, controllers, GC graph & decoded caches at boot | **Lease-gated lazy init:** Followers run only 2 Lease tasks (~50 KiB), **0 B** scheduler/controller state; drop + `mi_collect(true)` on lease loss; rebuild SoA in **< 5 ms** on failover | **~30–50 MiB** |
| **`.text`/`.rodata` bloat** | 35 MiB binary (`serde`+`prost`+`axum`+`tonic`+`reqwest`+OpenAPI) faults 15–20 MiB `RssFile`/node | Table-driven `FieldDesc` codec (1 non-generic Proto/JSON engine + specialized structs for top 8 hot types); bare `hyper` 1.x (drop `axum`/`tonic`/`reqwest`); `opt-level="z"` globally (`"3"` only on hot crates), `lto="fat"`, `codegen-units=1`, `panic="abort"`; single crypto crate (`aws-lc-rs`); external `openapi.gz`; split `rustkube-launch` & `rustkube-oci` as transient helpers | **~20–35 MiB** |
| **Raft log & WAL RAM** | Unbounded Raft in-memory log + 64 MiB WAL buffers | Cap Raft in-memory tail at **256 entries (~256 KiB)** (lagging peers read WAL via `pread`); **16 MiB** `FS_NOCOW_FL` WAL segments + **2 × 64 KiB `O_DIRECT`** buffer (**0 B WAL page cache**) | **~15–30 MiB** |
| **HTTP/2 & TLS buffers** | 1 MiB H2 windows + 16 KiB `rustls` buffers pinned per idle watch | **128 KiB** H2 conn / **32 KiB** stream windows; release read/write scratch buffers on parked watch sockets; cap TLS session ticket cache at 64 entries | **~9–18 MiB** |

```toml
# Workspace Cargo.toml release profile (paired with mimalloc + worker_threads=4/2)
[profile.release]
opt-level = "z"        # Shrinks cold control-plane/CLI/API codegen by ~30–40%
lto = "fat"
codegen-units = 1
panic = "abort"        # Drops .eh_frame unwind tables (~15–20% smaller .text/.rodata)
strip = "symbols"
[profile.release.package.rk-mvcc]      { opt-level = 3 }
[profile.release.package.rk-wire]      { opt-level = 3 }
[profile.release.package.rk-scheduler] { opt-level = 3 }
[profile.release.package.rk-authz]     { opt-level = 3 }
```

---

## 5. Honest Line-by-Line Byte Budget (3-Node HA, 59 Pods, 43 Services, 28 CRDs)

*Every figure is a **design budget / engineering estimate** explicitly separating `RssAnon` (private dirty heap/stacks) from `RssFile` (faulted `.text`/`.rodata`), plus off-RSS kernel memory so nothing is hidden in page cache:*

| Component / Memory Pool | Leader `RssAnon` | Leader `RssFile` | Follower `RssAnon` (ea.) | Follower `RssFile` (ea.) | 3-Node Total `VmRSS` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `rustkube` `.text` + `.rodata` (converged server+agent, ~12–15 MiB binary) | — | 9.50 MiB | — | 7.00 MiB | **23.50 MiB** |
| Allocator (`mimalloc`) + Tokio workers (4 Leader / 2 Follower, 512 KiB stacks) | 1.50 MiB | — | 1.10 MiB | — | **3.70 MiB** |
| `UnifiedMvccCacher` live store (`k8s\0` Proto + `HotMetaRow` + `SymId` + zstd `managedFields` + 256 KiB `ColdVault` LRU) | 2.20 MiB | — | 2.00 MiB | — | **6.20 MiB** |
| `DeltaRing` (2.0 MiB) + Raft tail (0.25 MiB) + `O_DIRECT` WAL buffers (0.15 MiB) | 2.50 MiB | — | 2.40 MiB | — | **7.30 MiB** |
| CRD `SchemaNode` IR (28 CRDs) + `rk-cel` bytecode (lazy on followers) + 512 KiB JSON/OpenAPI LRU | 1.20 MiB | — | 0.80 MiB | — | **2.80 MiB** |
| Security: `RbacFlatTable` (8 KiB) + `NodeGraph` (5 KiB) + `rk-apf` + JWKS + `mlock` KMS keys | 0.40 MiB | — | 0.30 MiB | — | **1.00 MiB** |
| `hyper` HTTP/2 + `rustls` pools (~30 watches on Leader / ~10 on Follower, shrunk idle buffers) | 2.00 MiB | — | 1.20 MiB | — | **4.40 MiB** |
| `rk-scheduler` (Leader only: `NodeFitRow` + `PodSlab` + bitsets; Follower: Lease task only) | 0.80 MiB | — | 0.02 MiB | — | **0.84 MiB** |
| `rk-controller-manager` (Leader only: SoA projections, workqueues, GC graph, 256 KiB scratch) | 1.50 MiB | — | 0.03 MiB | — | **1.56 MiB** |
| `rk-kubelet` (~20 local pods, probes, DSW/ASW volumes, `rk-csi-local`, `rk-cni`, metrics ring) | 2.00 MiB | — | 2.00 MiB | — | **6.00 MiB** |
| `rk-proxy` (`hybrid` Aya eBPF loader + incremental netlink `nftables`, 43 Services SoA) | 0.60 MiB | — | 0.60 MiB | — | **1.80 MiB** |
| `rustkube-anchor` (static `no_std`/musl subreaper + FD store, ~20 pods) | 0.15 MiB | 0.10 MiB | 0.15 MiB | 0.10 MiB | **0.75 MiB** |
| `rustkube-rt` (single-threaded `epoll`, no Tokio/TLS; `rustkube-launch` & `rustkube-oci` transient) | 1.50 MiB | 1.00 MiB | 1.50 MiB | 1.00 MiB | **7.50 MiB** |
| Fragmentation & transient burst headroom (~15% of `RssAnon`) | 2.65 MiB | — | 1.90 MiB | — | **6.45 MiB** |
| **SUBTOTAL (Per-Node & 3-Node HA Plumbing `VmRSS`)** | **19.00 MiB** | **10.60 MiB** | **14.00 MiB** | **8.10 MiB** | **73.80 MiB** |

* **Per-Node Totals:** Leader = **29.60 MiB `VmRSS`**; Follower 1 = **22.10 MiB `VmRSS`**; Follower 2 = **22.10 MiB `VmRSS`**.
* **Cluster Total (`VmRSS`):** **47.00 MiB `RssAnon` + 26.80 MiB `RssFile` = 73.80 MiB** (acceptance band: **74–92 MiB**, safely **< 100 MiB**).
* **Honest Off-RSS Accounting (Kernel Memory — Not Hidden):**
  * Reclaimable Linux page cache (`ColdVault` checkpoints + `openapi.gz`): **~2–6 MiB/node** (WAL uses `O_DIRECT` → 0 MiB).
  * Kernel `tmpfs` (mounted Secrets / projected SA tokens): **~0.5–1.5 MiB/node** (workload-driven, identical on any K8s).
  * Kernel eBPF maps + `nftables` sets + `nsfs`: **~0.5–1.0 MiB/node**.
  * Optional node-local `rk-dns` (replacing 2 × 38 MiB CoreDNS pods): **+2.5 MiB/node** (+7.5 MiB → **~81.3 MiB total** including DNS).
* **Scaling Slope & Hard Floor:** Beyond 59 pods, incremental plumbing RAM scales at **~2.5 KiB/pod × 3 nodes** (~7.5 MiB per +1,000 pods) + ~24 KiB/pod on the hosting `rustkube-rt`. Below **~65 MiB total**, you hit the irreducible conformance floor (`.text` + 3-way Raft failover state + ADR-007 crash-isolated runtime processes).
* **Phase-0 Verification Gate:** Enforce `/proc/<pid>/smaps_rollup` CI assertions (`RssAnon`, `RssFile`, `Pss`) on `reference-node-2` after 24h soak + 1,000-pod churn so allocator retention or `.text` bloat cannot silently regress the sub-100 MiB envelope.

---

## 6. Compatibility & Complexity Risks (Where Pushing Too Far Breaks K8s)

| Optimization | Failure Mode If Pushed Too Far | Guardrail / Mitigation |
| :--- | :--- | :--- |
| **`ColdVault` disk eviction** | `LIST /api/v1/secrets` (`helm list -A`, `ExternalSecrets`) triggers N synchronous `pread()` + KMS decrypts, spiking p99 latency on slow NVMe. | Serve `PartialObjectMetadata` and label-filtered `LIST` from `HotMetaRow` without disk I/O; coalesce contiguous reads via `io_uring`/vectored `pread`; keep 256 KiB–1 MiB zstd LRU for hot Secrets. |
| **2 MiB `DeltaRing` cap** | Write burst (500-pod rollout or noisy `Event` storm) wraps 2 MiB in < 60s, causing `410 Gone` watch relist storms. | Isolate `core/v1/events` into a dedicated 256 KiB ring so events cannot evict Pod/EndpointSlice history; allow temporary burst growth up to 8 MiB under active watchers, decaying back via `mi_collect`. |
| **Out-of-line zstd `managedFields`** | Raw `GET`/`LIST` missing `managedFields` breaks `kubectl --show-managed-fields`, SSA dry-run diffs, and CNCF conformance. | **Always** splice `managedFields` back on raw REST `GET`/`LIST` (skip decompression only on `Loopback` informers and `PartialObjectMetadata`); differential-test byte-exact output vs `kube-apiserver`. |
| **Table-driven `FieldDesc` codec** | Subtle K8s JSON quirks (`null`→default, `IntOrString`, `Quantity`, RFC 3339 nano `Time`, `fieldValidation=Strict` duplicate keys) are easy to miss in a generic interpreter. | Emit verified descriptor tables from `xtask apigen` + hand-audited decoders for `Quantity`/`Time`/`IntOrString`, gated by Track 03's golden corpus and native Protobuf Sonobuoy runs. |
| **Standby lazy init** | Rebuilding scheduler/controller state and compiling 28 CRD CEL programs on failover adds to leader switchover latency. | Keep `SchemaNode` IR warm on followers (0.8 MiB); SoA rebuild from local `UnifiedMvccCacher` takes **< 5 ms** for 59–500 pods; enforce failover p99 < 100 ms in Phase 2 chaos tests. |
| **`opt-level="z"` + small H2 windows** | Shrinking hot loops hurts throughput; 32 KiB H2 stream windows throttle `kubectl cp`, `logs -f`, or large `LIST` over 0.7 ms Tailscale RTT. | Override `opt-level = 3` on `rk-mvcc`/`rk-wire`/`rk-scheduler`/`rk-authz`; raise H2 stream window dynamically to 512 KiB for active `LIST`/streaming calls while parking idle watches at 32 KiB. |
| **Transient `rustkube-oci` puller** | Forking a helper on image pull adds ~15–25 ms startup overhead for uncached images. | Invoke `rustkube-oci` **only** when the manifest/layer digest is absent from local ComposeFS/OCI storage; cached warm container starts remain < 40 ms with 0 B idle TLS/puller RAM. |
