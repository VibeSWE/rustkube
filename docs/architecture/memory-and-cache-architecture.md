# Sub-100 MiB Plumbing, Zero-Copy Dataflow & CPU Cache-Locality Architecture

*Synthesized from 3 independent principal-level reviews ([Neon 4: 73.8 MiB](reviews/sub-100mb-neon-4.md), [Fable 5.2: 64.5 MiB](reviews/sub-100mb-fable-5.2.md), [Astra 6.2: 82.0 MiB](reviews/sub-100mb-astra-6.2.md)) and validated against a live object census of the target 3-node HA K3s cluster.*

---

## 1. Reference Cluster Object Census (Measured Reality vs. K3s Overhead)

A direct census of the target 3-node HA cluster (`v1.37.2+k3s1`, 958 core objects across 28 namespaces, 59 running pods, 43 services, 28 CRDs) reveals why a **< 100 MiB 3-node total** is mathematically achievable without compromising Kubernetes compatibility:

| Resource Class | Objects | Raw JSON | Gzipped | `managedFields` Share | Optimization Leverage |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `secrets` (incl. Helm releases) | 89 | **5,780 KiB** | 3,119 KiB | 40 KiB (1%) | Cold tier (already gzip+base64 Helm blobs; decoded/compressed off hot RAM) |
| `crds` | 28 | **1,417 KiB** | **220 KiB** | 34 KiB (2%) | **6.5× zstd compression** + compiled arena IR only |
| `replicasets` | 161 | 964 KiB | 50 KiB | **512 KiB (53%)** | Strip `managedFields` to zstd sidecar |
| `pods` | 70 | 608 KiB | 55 KiB | **258 KiB (42%)** | Strip `managedFields` to zstd sidecar |
| `deployments` | 49 | 390 KiB | 40 KiB | **166 KiB (43%)** | Strip `managedFields` to zstd sidecar |
| `configmaps` | 63 | 286 KiB | 61 KiB | 21 KiB (7%) | Dictionary zstd for cold blobs > 4 KiB |
| `clusterroles` + `bindings` + `roles` | 168+ | 197 KiB | 23 KiB | 63 KiB (32%) | Compiled flat 16-byte RBAC table (~8 KiB in L1!) |
| `services` + `endpointslices` + `statefulsets` + `pvcs` + rest | ~330 | ~520 KiB | ~45 KiB | ~210 KiB (~40%) | 64-byte SoA rows |
| **Entire Cluster Total** | **958** | **9.91 MiB** | **3.54 MiB** | **1.27 MiB (12.9%)** | **Hot non-Secret/CRD state without `managedFields` = ~1.52 MiB raw (~220 KiB compressed)!** |

> **Key Insight:** K3s currently spends **~3,930 MiB (`3.93 GiB`)** of RAM across 3 nodes to orchestrate **1.52 MiB** of hot workload state and **5.64 MiB** of cold Secrets. Even our initial RustKube v1 architecture (500–600 MiB) suffered **~9× object amplification** (a 2.6 KiB Pod expanded to ~23 KiB across `rk-mvcc`, Raft log, `Arc<K>`, `MetaIndex`, three `OnceLock<Bytes>` slots, informer indexes, and GC metadata) plus hidden 20-core OS/runtime RSS taxes.

---

## 2. Seven Breakthrough Optimizations (ADR-013 through ADR-019)

### ADR-013: Unified Single-Buffer `MvccCacher` + Fixed-Width Zero-Copy `resourceVersion`
* **Supersedes ADR-002.** Collapse `rk-mvcc` (Track 01) and `rk-cacher` (Track 02) into **one unified in-process store** owning **exactly one canonical `k8s\0` Protobuf `Bytes` buffer per live object** (or canonical JSON for CRDs).
* **Zero-copy write-to-wire path (Fable 5.2):** Start the monotonic revision counter at `10^12` (fixed 13-ASCII-digit width) and stamp `resourceVersion` on the leader before Raft proposal. Because the byte length never changes, the **exact same memory slice** is written as the WAL frame, replicated over Raft, stored in the MVCC slab, and streamed directly to `application/vnd.kubernetes.protobuf` clients—zero re-encoding, zero splicing allocations!
* **Eliminate permanent `OnceLock<Bytes>` wire caches:** Keeping JSON + Protobuf + PartialObjectMetadata slots pinned per object wastes **12+ MiB/node** at 2k objects. Instead, JSON responses transcode on-the-fly from canonical Protobuf into a reusable **64 KiB thread-local scratch buffer** (or a tiny 256 KiB bounded LRU for fan-out watch bursts).
* **Shrink `HistoryRing` (64 MiB → 2 MiB):** Store a compact 2 MiB `DeltaRing` referencing existing `Bytes` slices (`prev`/`cur`) rather than cloning full object trees; snapshot pins live only while a `continue` pagination token is active.
* **Transient Reconciliation Arena:** Reconcilers and mutating handlers decode objects into a resettable **256 KiB `bumpalo` scratch arena** and drop immediately—no resident `Arc<K>` struct trees!

### ADR-014: `managedFields` Sidecar & Tiered Cold-Blob Compression (In-RAM First, Disk Opt-In)
* **`managedFields` Sidecar Slab:** On the reference cluster, `managedFields` is **42–53%** of every hot workload object (`Pods`, `Deployments`, `ReplicaSets`, `StatefulSets`, `Services`, `PVCs`), yet Scheduler, Controllers, Kubelet, and Proxy **never read it**. Split `managedFields` at ingest into a **zstd-compressed sidecar slab** (~180 KiB total), splicing it back only on explicit REST `GET`/`LIST` or SSA mutations.
* **Dictionary-Zstd Cold Tier in RAM (Default) + Opt-In Disk Vault:**
  * Objects > 4 KiB or cold kinds (`sh.helm.release.v1.*` Secrets, raw CRD OpenAPI blobs, large ConfigMaps) are stored zstd-compressed in RAM (or, for already-gzipped Helm Secrets, base64-decoded once to shed the 33% base64 inflation—turning 5.64 MiB of Secrets into ~3.1 MiB immediately!).
  * Because `reference-node-2` suffers multi-second NVMe `fsync`/read stalls, **in-RAM compressed storage is the default** (keeping `GET` 100% disk-free up to ~300 pods). An opt-in encrypted `ColdVault` (`pread` by WAL offset) extends the sub-100 MiB budget to ~1,500+ pods on fast SSDs.
  * *KMS v2 interop guard:* Compression sits strictly inside RustKube's in-RAM representation; KMS v2 AEAD encryption at rest still frames uncompressed upstream K8s plaintext when `--etcd-compat-crypto` is enabled.

### ADR-015: 64-Byte Cache-Line SoA Tables, `SymId(u32)` Interning & L1-Resident Indexes
Replace pointer-chasing `HashMap`/`BTreeMap<String, String>` and `Arc` graphs with **Structure-of-Arrays (SoA)** packed for 64-byte x86_64 cache lines:
* **Epoch-Swept `SymId(u32)` Interner (~180 KiB):** Every namespace, label key/value, API group, and node name becomes a 4-byte `u32` (instead of a 24-byte `String` + heap alloc).
* **64-Byte `HotMetaRow` SoA Table:**
  ```rust
  #[repr(C, align(64))]
  pub struct HotMetaRow {
      pub gvk: u16,            // 2B
      pub flags: u16,          // 2B (terminating, deleted, cold_tier, has_finalizers)
      pub ns: SymId,           // 4B
      pub name: SymId,         // 4B
      pub node_or_owner: u32,  // 4B (fast index for spec.nodeName / primary owner)
      pub mod_rev: u64,        // 8B
      pub uid_lo: u64,         // 8B (collision-checked against uid_hi in cold meta)
      pub label_bloom: u64,    // 8B (64-bit Bloom filter over label key=val hashes!)
      pub payload_ref: u64,    // 8B (slab offset + len)
      pub labels_ref: u64,     // 8B (offset into flat sorted [(SymId, SymId)] arena)
      pub owner_ref: u64,      // 8B (offset into flat owner/finalizer slice)
  } // Exactly 64 bytes = 1 cache line!
  ```
  * **All 70 Pods = 4.4 KiB. All 958 cluster objects = 61.3 KiB — fits inside L1d/L2 cache!**
  * **SIMD / Branchless Label Scans:** Scanning `label_bloom` columns with AVX2 rejects 99%+ of non-matching rows in **~15–40 ns** without touching a single hash map or pointer—making secondary hash indexes unnecessary below ~5,000 objects!
* **Flat L1-Resident Security & Scheduling Tables:**
  * `RbacFlatTable`: Contiguous 16-byte packed rule structs (~8 KiB total in L1d) replacing nested `HashMap` trees.
  * `NodeFitRow` (64 bytes/node): Packed millicores, memory bytes, pod counts, taint bitmask, and topology domain IDs; all 3 nodes = **192 bytes (3 cache lines!)**.
  * Informers, watchers, and the Garbage Collector graph become lightweight **revision cursors over the same unified SoA columns**—zero duplicate object stores!

### ADR-016: Table-Driven Static Codecs & External Compressed OpenAPI (`.text` RSS Diet)
* **Supersedes ADR-003's per-type `serde`/`prost` codegen.** Generated `serde`/`prost` macros across 12 K8s API groups inflate stripped binaries to 35+ MiB and pull 15–20 MiB of resident `.text`/`.rodata` pages per node!
* **Compact `FieldDesc` Descriptor Tables:** `xtask apigen` emits pure static `&'static [FieldDesc]` tables (tag, wire type, field name, offset, merge-key) driving **one single generic Protobuf↔JSON streaming transcoder** (with strict safety guards and differential tests against upstream `kube-apiserver`).
* **External Pre-Gzipped OpenAPI:** Serve `/openapi/v2` and `/openapi/v3` directly from `/usr/share/rustkube/openapi.gz` (~800 KiB on disk, `Content-Encoding: gzip` zero-copy `sendfile` to `kubectl`, **0 bytes `.rodata` RSS**).
* **Build Profile:** `opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, bare `hyper` 1.x (dropping Axum/Tower type-erasure bloat on hot routes), shrinking binary size to **≤ 14–16 MiB** and warm resident `.text` (`RssFile`) to **≤ 6–8 MiB/node**.

### ADR-017: Lease-Gated Standby Zero-State on Follower Nodes
* In a 3-node HA cluster, only **1 node** holds the `kube-scheduler` and `kube-controller-manager` Leases at any time.
* Standby nodes **do not allocate** scheduler snapshots, workqueues, expectations, or GC graphs until they win the Lease (cold-start rebuild from local unified SoA columns takes **< 5 ms** on failover—well inside the 15s Lease renewal window!). Saves 100% of control-loop state on 2 of the 3 nodes.

### ADR-018: Allocator, Thread Count, TLS & Transient Loader Hygiene (Killing 20-Core OS Taxes)
* **Replace glibc `ptmalloc2`:** On a 20-thread CPU (`reference-node-2`), glibc creates up to `8 × cores = 160` arenas, leaking 30–80 MiB of fragmented RSS. Link **`mimalloc`** (or `jemalloc` with `narenas:2,dirty_decay_ms:500,muzzy_decay_ms:0`) to reclaim freed pages within 500 ms.
* **Bounded Tokio Workers & Stacks:** Cap worker threads to **2–4 (Leader)** and **2 (Followers)** with **512 KiB** thread stacks (instead of Tokio's default 20 threads × 2 MiB = 40 MiB stack/arena overhead on `reference-node-2`).
* **Stateless TLS Tickets & Compact HTTP/2 Windows:** Replace stateful TLS session caches with encrypted stateless RFC 5077 session tickets; park idle watch HTTP/2 streams at 32 KiB flow-control windows (growing dynamically only on active `LIST` bursts).
* **Transient Cold Loaders:** Move Aya eBPF bytecode loading (`rk-proxy-ebpf-load`) and OCI image extraction (`rustkube-oci-pull`) into short-lived exec helpers so ELF parsers, BTF relocators, and decompression buffers drop to **0 bytes RSS** immediately after startup/pull.
* **Packed Metrics:** Replace `CachePadded` (128-byte aligned) atomic counters with contiguous 8-byte `AtomicU64` arrays on 2–4 thread runtimes (saving ~1–2 MiB of metric padding).

### ADR-019: Plumbing Scope Honesty (CoreDNS & Third-Party Daemons)
* As Astra 6.2 explicitly flagged: **two stock CoreDNS pods consume 64–82 MiB by themselves**, which alone exceeds two-thirds of a 100 MiB cluster budget!
* Achieving **< 100 MiB total 3-node plumbing** therefore assumes **RustKube's native zero-shim runtime (`rustkube-anchor` + `rustkube-rt`)** and **integrated node-local `rk-dns` (Hickory, ~2.5 MiB/node sharing `HotMetaRow` EndpointSlices)** instead of standalone CoreDNS pods. External third-party CNI/CSI daemons (e.g., Cilium, SeaweedFS, Tailscale Operator) are accounted separately as workload/addon memory.

---

## 3. Honest Line-by-Line 3-Node HA Memory Budget (Design Estimates)

*All figures below are unmeasured engineering budgets grounded in the live 958-object cluster census (`9.91 MiB` raw / `3.54 MiB` gzipped) and must be validated with `/proc/<pid>/smaps_rollup` (`RssAnon`, `RssFile`, `Pss`) after real Helm, CRD, watch, and failover traffic.*

| Subsystem / Memory Category | Leader Node (`MiB`) | Follower ×2 (`MiB` each) | 3-Node Total (`MiB`) | Notes |
| :--- | ---: | ---: | ---: | :--- |
| **Resident Code & Static Data (`RssFile`)** | **7.5** | **6.5** | **20.5** | Table-driven `opt-level="z"` binary (~14 MiB on disk; 6.5–7.5 MiB warm `.text`/`.rodata`; external `openapi.gz`) |
| **Unified `MvccCacher` + Cold Compressed Tier** | **5.5** | **5.5** | **16.5** | ~1.5 MiB hot Protobuf slab + ~3.1 MiB decoded Helm Secrets + ~0.4 MiB zstd CRDs & `managedFields` + ~0.5 MiB `HotMetaRow`/interner |
| **`DeltaRing` Watch History + Raft Log Buffer** | **2.5** | **2.5** | **7.5** | 2 MiB `DeltaRing` + 512 KiB in-flight WAL/Raft batch buffers |
| **HTTP/2 TLS, Watch Streams & Scratch Arenas** | **2.5** | **1.5** | **5.5** | Stateless TLS tickets, 32 KiB watch windows, 2–4× 256 KiB `bumpalo`/transcode arenas |
| **Security & Schema (`RbacFlatTable`, `NodeGraph`, `rk-cel`, `SchemaIR`)** | **1.5** | **1.5** | **4.5** | 8 KiB RBAC + 5 KiB NodeGraph + ~1.4 MiB compiled 28-CRD IR & CEL bytecode |
| **Scheduler + Controller Manager (Lease-Gated)** | **3.0** | **0.0** | **3.0** | Leader-only! `NodeFitRow` SoA, workqueues, GC cursors over shared columns |
| **Kubelet Policy + Volume Actors + Hybrid Proxy** | **2.5** | **2.5** | **7.5** | `rk-kubelet` + `rk-csi-local` + `rk-proxy` (eBPF loaded via transient helper) |
| **`rustkube-anchor` + `rustkube-rt` (Zero-Shim Runtime)** | **2.0** | **2.0** | **6.0** | ~0.3 MiB anchor + ~1.7 MiB single-threaded supervisor (26 pods = ~156 FDs + ~26 KiB records) |
| **Allocator Overhead & Tokio Stacks (`mimalloc`, 2–4 threads)** | **2.0** | **1.5** | **5.0** | 512 KiB stacks, 2-arena `mimalloc` with 500 ms purge |
| **Integrated Node-Local `rk-dns` (Opt-in for <100 MiB)** | **1.5** | **1.5** | **4.5** | Hickory DNS reading `HotMetaRow` EndpointSlices directly (replaces 73 MiB CoreDNS) |
| **TOTAL `VmRSS` (with integrated `rk-dns`)** | **30.5 MiB** | **25.0 MiB** | **80.5 MiB** | **Target: ~72–82 MiB · Hard Acceptance Gate: ≤ 96 MiB (≤ 32 MiB/node avg)** |
| *(Without `rk-dns`, i.e., core plumbing only)* | *(29.0 MiB)* | *(23.5 MiB)* | *(76.0 MiB)* | *(Note: adding 2× stock CoreDNS adds +73 MiB → ~149 MiB)* |

*Off-RSS kernel memory (honest accounting, not hidden):* ~3–8 MiB/node for WAL page cache, `tmpfs` Secret/Token mounts, and kernel eBPF/nftables maps. Failover peak (briefly building Scheduler/Controller state on new leader before old leader drops): +3 MiB transient.

---

## 4. Compatibility Risks, Scaling Limits & Make-or-Break Gates

| Optimization | Main Risk | Mandatory Guard / Release Gate |
| :--- | :--- | :--- |
| **Table-driven Protobuf↔JSON transcoder (ADR-016)** | Subtle K8s JSON quirks (`IntOrString`, `Quantity`, `RawExtension`, `null`→default, unknown-field preservation) | Differential fuzzing against pinned upstream `kube-apiserver` across all 28 CRDs + Sonobuoy conformance |
| **Warm `.text` `RssFile` growth (Astra 6.2 catch)** | Adding just **+8 MiB/node** of warm executable pages pushes 80.5 MiB → **104.5 MiB** (breaching 100 MiB!) | Measure `/proc/<pid>/smaps_rollup` `RssFile` in Phase 0/1 after running Helm + CRD + watch workloads; cold CLI/migration code stays in a separate lazy-loaded path or sub-binary |
| **In-RAM compressed cold tier scaling** | At > 300–500 pods or large Helm histories, in-RAM blobs grow linearly | Automatic threshold switch to encrypted `ColdVault` disk offsets once cold blobs exceed 8 MiB/node |
| **2–4 Tokio worker threads on 20-core host** | Heavy burst `LIST` or CEL waves could queue behind slow handlers | Keep all hot reads non-blocking; bursty compression/crypto offloaded only on > 64 KiB payloads |
| **`managedFields` sidecar splicing** | Buggy splice could corrupt `fieldsV1` during Server-Side Apply | Round-trip invariant test: `GET` with `managedFields` must be byte-identical to upstream `kube-apiserver` |
| **Hard Compatibility Floor** | Pushing below ~50–60 MiB cluster-wide forces dropping in-RAM watch history, cold caching, or full Protobuf/CEL | Treat **≤ 96 MiB 3-node total** (≤ 32 MiB/node avg) as the sweet spot—~50× smaller than K3s with zero K8s compromises |
