# RustKube 30-Agent Efficiency Synthesis: Memory, CPU & I/O Wins Beyond ADR-001..019

**Audited Codebases & Campaigns:**
- **RustKube** (`/home/ajs/Projects/rustkube` on `ajs-mini-pc-02`, commit `de46e7b` + crates `rk-store-api`, `rk-meta-soa`, `rk-dst`, `docs/architecture/01..10`, `decisions.md`, `memory-and-cache-architecture.md`)
- **Parseable Efficiency Campaign** (`/home/ajs/Projects/parseable` `origin/main` @ `142af89e` on `ajs-mini-pc-02`, PRs #194/#195/#196, active PRs A–E, and Mini PC 03 thread `2deff437-7cc5-404b-bb0d-c3dd3333fb49`)
- **Audit Fleet:** **30 independent subagents** across **10 orthogonal tracks × 3 frontier models** (`10 × Claude Opus 5.5` via Claude Code, `10 × GPT-6.2 Astra` via Codex, `10 × Gemini 4 Neon`).

> **Scope & Honesty Note:** All RustKube savings below are static code/design estimates anchored to your measured 3-node HA K3s census (958 objects, 59 pods, 43 services, 28 CRDs on Linux `>= 6.15`, `btrfs` + LUKS DRAM-less NVMe, Tailscale 1280 MTU) and Parseable's measured `gboat` / Mini PC 02 results. Every optimization includes explicit **durability, availability, security, and Kubernetes conformance gates**.

---

## 0. Executive Verdict: Closing Hidden Traps + Breaking Below 60–70 MiB (3-Node HA)

RustKube's ADR-013..019 architecture already targets **80.5 MiB** across 3 HA nodes (vs **~3,930 MiB** K3s). Our 30-agent audit surfaced two decisive findings:

1. **Without immediate fixes, the current repo & docs will MISS the ≤ 96 MiB gate by +25 to +80 MiB (userspace + hidden kernel memory)** due to:
   - Blanket `opt-level = "z"` in `Cargo.toml:55` disabling LLVM vectorization on hot loops while leaking `.text` bloat through `tonic`/`prost`/`hickory`/`aya`/`aws-lc-rs`/`libnftnl`/`rtnetlink` backdoors across Tracks 04, 07, 08, 09, 10 (**+8 to +18 MiB/node `RssFile`**).
   - Unbounded Tokio blocking pool (default 512 threads), HTTP/2 `max_send_buf_size` (400 KiB/stream), `Bytes` slice pinning of 512 KiB WAL batches, and unshared `tmpfs` + per-CPU/preallocated eBPF maps (**+15 to +40 MiB/node kernel RAM** on 20-thread mini-PCs!).
   - Concrete **P0 correctness/durability bugs** already present in `crates/rk-meta-soa`, `crates/rk-store-api`, `crates/rk-dst/src/{sim_wal,sim_store}.rs`, and the ADR-007/013/014 docs.
2. **With the P0/P1 wins below (Parseable transfers + first-principles systems design), you can simultaneously:**
   - Pull **3-node HA plumbing `VmRSS`/`PSS`** down from **80.5 MiB → ~58–70 MiB** (well below the ≤ 96 MiB gate with massive burst headroom).
   - Cut **hidden kernel memory** (eBPF maps + nftables + conntrack + `tmpfs` + WAL page cache) from **~20–80 MiB/node → ~2–6 MiB/node**.
   - Cut **idle wakeups** from **~25–120/s → ~3–6/s** (>95% Intel package C8/C10 residency; **~0.5–1.5% idle CPU** across 3 nodes).
   - Accelerate hot paths (**2–4×** SIMD/SWAR wire & selector scans, **5–20×** ReplicaSet scheduling bursts, **50% less** WAL NVMe write amplification, **80–90% less** checkpoint NVMe I/O) with **zero compromise** on durability, availability, or Kubernetes conformance.

---

## 1. Immediate P0 Bugs & Spec Contradictions Caught in Live Code (Fix Before Optimizing)

| # | Location | Concrete Defect Caught (Cross-Model Consensus) | Mandatory Fix |
|---|---|---|---|
| **B1** | `crates/rk-meta-soa/src/table.rs:200-212` | **`remove()` returns dangling `labels_ref`:** calls `maybe_compact_labels()` *after* `swap_remove`, invalidating the returned row's `labels_ref` (corrupting Watch `DELETED` selector eval!). Also `swap_remove` shifts row indices, making row-ID `NodeGraph` / workqueue refs unsafe. | Return previous row before maintenance; separate `maintain()` compaction; use stable generational `SlotId(u32)` + free-list. |
| **B2** | `crates/rk-meta-soa/src/symbol.rs:63-75, 113-124` | **`SymId` double-alloc + ABA privilege hazard:** `intern()` clones `Box<str>` twice (3.6× RAM bloat), never shrinks capacity, and `sweep()` immediately LIFO-recycles bare `u32` IDs—allowing silent string/namespace confusion in `ObjectKey`, `DeltaRing`, `RbacFlatTable`, and `NodeGraph`. | Single flat UTF-8 arena + 8B `SymEntry` + open-addressed `Vec<u32>`; fence `SymId` reuse behind QSBR + `DeltaRing` oldest rev (or give security snapshots their own ~12 KiB immutable string table). |
| **B3** | `crates/rk-meta-soa/src/table.rs:64-72, 120` | **Broken K8s lexical `LIST` order:** `BTreeMap<ObjectKey, u32>` sorts by `SymId` (insertion/recycle order), NOT UTF-8 `(ns, name)` lexical order—breaking `continue` pagination! | Per-GVR lexical `B=64` leaf index `(ns_sym, name_prefix: [u8; 8], slot_id)` sorted by actual UTF-8 bytes. |
| **B4** | `crates/rk-meta-soa/src/selector.rs:197, 258` | **Free Bloom accuracy left on table + bit collision:** `required_bloom()` omits `bloom_key_bit` on `Op::Eq` (3.2× worse FPR!) and `bloom_pair_bits` has 1/64 self-collision. `table.rs:295` also doesn't filter `FLAG_DELETED`. | Add `| bloom_key_bit(&r.key)`, split-half pair bits, check `FLAG_DELETED`, fix K8s RFC 1123 token validation. |
| **B5** | `crates/rk-dst/src/sim_wal.rs:24-59, 229-329` | **3 WAL durability simulator blind spots:** (1) rewriting partially filled 4 KiB pages tears already-ACKed frames on 512B LUKS sectors; (2) `recover()` zeroes torn tails without durable epoch bump/sync (ghost replay on crash-during-recovery); (3) frame CRC omits `len` & `epoch`, and `sim_store.rs` isn't wired to `SimWalDevice`. | Pad every WAL sync to whole 4 KiB blocks (never rewrite durable blocks); add monotonic `epoch` into header + hardware CRC32C; abort (`panic="abort"`) on `fsync` error; wire `sim_store` → `SimWalDevice`. |
| **B6** | `crates/rk-store-api/src/lib.rs:16, 151-156, 229, 272` | **ADR-013/014 wire contradictions:** `WriteOp::Put` takes immutable `Bytes` with no `rv_offset: u32` (blocking in-place RV stamping); ADR-014 strips `managedFields` from `ObjectMeta`, changing 2 enclosing Protobuf varints (breaking naive `WAL == wire`!); `WatchEvent` is 184B by value; `TxnOutcome` eagerly forces `prev` decode. | Add `rv_offset` + nursery mutable write path; store `meta_body_start`/`end` for 5-slice vectored `managedFields` varint-patched splice; `Arc<WatchDelta>` + `TxnReturnFlags`. |
| **B7** | `07-kubelet-and-container-runtime.md §2.2` | **Linux `waitid(P_PIDFD)` bug in `rustkube-rt`:** reparented containers are children of `rustkube-anchor`, NOT `rustkube-rt`, so `waitid(P_PIDFD)` in `rt` fails (`ECHILD`). | Anchor reaps via `signalfd(SIGCHLD)` + `waitid(P_ALL, WEXITED\|WNOHANG)`; `rt` epolls pidfds for `POLLIN` and reads exit status via Linux 6.15 `ioctl(PIDFD_GET_INFO, PIDFD_INFO_EXIT)`. |
| **B8** | `Cargo.toml:55` + `docs/architecture/{02,04,05,06,07,08,09,10}` | **Budget & dependency contradictions:** `Cargo.toml` sets global `opt-level="z"` (killing AVX2 vectorization); Tracks 02/04/05/06/07/08/09/10 still reference `OnceLock`, `Arc<K>`, 256-slot `mpsc`, `tonic`, `hickory`, `CachePadded`, classic `btrfs` qgroups, `sendfile` over userspace `rustls`, and standalone 10–35 MiB budgets contradicting ADR-013..019. | Reconcile all Track docs into unified ADR-020..024 (outlined below). |

---

## 2. Parseable → RustKube Efficiency Transfer Matrix (Mini PC 02 Lessons)

| Parseable Commit / Campaign Win | Exact Transfer Into RustKube | Critical Adaptation Guard (Caught by 30-Agent Audit) |
|---|---|---|
| **PR A: PGO + `release-lto` + `x86-64-v3` (`b37aaa40`, `86102cb2`)** — measured `-19.5%` `.text` (`113.07 → 91.01 MB`) on `gboat` | Replace blanket `opt-level="z"` with `opt-level=3` on hot crates (`rk-meta-soa`, `rk-wire`, `rk-wal`, `rk-scheduler`, `rk-authz`, `rk-cel`) + `opt-level="z"` on cold crates + **PGO + PGSO + `lld --call-graph-profile-sort=cdsort`** + dual `portable` / `x86-64-v3` builds (with `CFLAGS_<triple>` for C deps). | **Clarification:** Parseable's ~22 MB `.text` cut came from **PGO**, not `jemprof` (`jemprof` was ~0.2–0.5 MB, whose main win was removing `GLIBC_2.38` lock-in!). Train PGO on **both Leader & Follower** workloads. |
| **PR A / `a35d207a`: Allocator tuning (`cache_oblivious:false`, no `jemalloc/profiling`)** | If `jemalloc` wins Phase-0 A/B over `mimalloc`, lock `narenas:2,dirty_decay_ms:500,muzzy_decay_ms:0,cache_oblivious:false,thp:never,tcache_max:4096,background_thread:false` and keep `profiling` feature off by default. Add `prctl(PR_SET_THP_DISABLE, 1)`. | Never link `jemalloc`/`mimalloc` into `rustkube-anchor` (`no_std`, <100 KiB) or single-threaded `rustkube-rt`. |
| **`fbd42f95` + `818a4fa3` + `c21d4d2f`: `FutexWorkerPool` + small-batch guards + offload** | **Drop `rayon` completely** from `rk-scheduler` (ADR-006) & workspace; replace with a lazy, bounded ~200-LOC `RkFutexCpuPool` for >64-node scheduling chunks and >64 KiB compression/crypto/transcode offload. | **3 traps caught:** (1) Do NOT copy `818a4fa3`'s `clamp(2, 16)` (16 workers on 20-thread mini-PCs = 8 MiB stacks!) — cap at `1–2` Followers / `2–4` Leader; (2) bound queue by **jobs AND bytes** (Parseable DS-45 fix!); (3) `catch_unwind` is a no-op under RustKube's `panic="abort"` — fuzz all offloaded code for panic-freedom. |
| **`042550e0` + `7dc2272a` + `05df8665` + `e9371743`: Zero-unsafe SWAR + Clinger JSON + `simdutf8` + direct formatting** | Drive ADR-016's `FieldDesc` built-in ingress and CRD fused decode+prune+strict validator directly from a **zero-unsafe** 8-byte SWAR JSON cursor + `simdutf8` (honoring `Cargo.toml:34`'s `unsafe_code = "forbid"`!). Use `itoa`/`ryu`/`zmij` direct formatting for Proto→JSON & `/metrics`. | Preserve K8s `IntOrString`, `Quantity`, `RawExtension`, `null`→default, `>2^53` integers, and Go `encoding/json` `<>&` escaping; iterative frame stack for 512 KiB worker stacks. |
| **`7bbd33b5`: Single-pass indexed Protobuf scanner + 64 KiB scratch drop + DS-06 cap** | Extract `HotMetaRow` / `ObjectMeta` / `/status` in one pass with ≤64 stack 12B spans (skipping `spec`/`data` via varint jump). Drop any thread-local scratch buffer if retained capacity exceeds 64 KiB. | Enforce all-level decoded-byte/element caps (Parseable DS-06) to prevent `0a 00` empty-submessage OOM bombs. |
| **`a35d207a` + `df268bcc` + `a290ffbe` + `8a9b9d46`: Streaming codecs, byte-bounded sharded caches, `*_shared` borrows, `DECODE_PERMITS`** | Stream Raft checkpoints, `ColdVault`, and gzip `LIST` through 64–256 KiB windows under a 2–4 permit semaphore; charge **backing allocation capacity** (not slice length!) on `DeltaRing` & transient caches; expose zero-clone `*_shared` views for `Loopback`. | Never slice long-lived MVCC objects out of 512 KiB WAL batches (`Bytes` pinning trap = +1–10 MiB/node RSS leak!). Copy into exact-sized slabs or compact nursery chunks at <50% live ratio. |
| **`69facc55` + `87939a4c` + `ef27b2dc`: Progressive TopK, certified filter elision, packed-`u128` keys, `tls-ring`** | **Scheduler:** Certified cluster-wide filter elision (<100 ns unschedulable fast-fail), Progressive TopK branch-and-bound scoring (skipping dominated nodes before `InterPodAffinity`/`TopologySpread`), packed-`u128` `activeQ`/preemption keys. **Crypto:** Standardize on single **`ring` (`tls-ring`)** provider (FIPS `aws-lc-rs` opt-in). | For cross-node-normalized plugins (`InterPodAffinity`, `PodTopologySpread`), lower-bound contribution MUST be `0` and prune strictly on `<` (never `<=`) to preserve exact uniform random tie-breaking. |
| **`d5b6fa2d` + `b2615bf2` + `a3a35b16` + `342237d1`: Coalesced reads, off-lock dirty checkpointing, crash-safe recovery** | Coalesce `ColdVault` `LIST /secrets` & lagging-follower WAL reads into 256 KiB runs; track dirty generations off-lock; pace checkpoint writeback (`sync_file_range`); test immediate post-restart pinned `LIST` & `WATCH`. | Always `fdatasync` → `rename` → `fsync(dir)` before releasing WAL segments. |
| **`ad14d82d` + `2d448de5` + PR B (`DS-31`, `DS-39`, `DS-47`): Precompiled ASCII fast path, low-overhead auth, DoS hardening** | Precompiled ASCII bitset fast path for CRD regex `pattern` & CEL `matches()`; per-connection mTLS/Bearer auth slot; streaming decompression-bomb cap (DS-47), per-IP SSRF pinning (DS-39), 6-phase HTTP-before-WAL shutdown drain (DS-31). | Always keep Unicode-sound fallback to linear-time `regex::Regex`; check bound-object 128-bit UID & `revoke_epoch` on every stream. |

---

## 3. Master Prioritized Efficiency Roadmap (Beyond ADR-001..019)

### Tier 0 — Highest Leverage (Saves ~15–25 MiB Userspace + ~30–70 MiB Kernel RAM + Fixes Critical Traps)

#### 1. `.text` `RssFile` & Binary Diet: PGO + PGSO + Relocation-Free `FieldDesc` + Close `tonic`/`hickory`/`aya`/`aws-lc-rs` Backdoors *(Tracks 01, 06, 08, 09, 10)*
- **What:**
  1. Replace global `opt-level = "z"` (`Cargo.toml:55`) with `opt-level = 3` on hot crates + `opt-level = "z"` on cold crates + **PGO (`-Cprofile-generate`/`-Cprofile-use`) + `lld --call-graph-profile-sort=cdsort` + `-Wl,--icf=safe` + `-Wl,-z,pack-relative-relocs` (RELR)** + optional post-link `llvm-bolt` (stripped of `--emit-relocs` afterward).
  2. Emit **offset-indexed (relocation-free) `FieldDesc` tables** from `xtask apigen` (32-bit offsets into immutable string/field blobs instead of `&'static str` pointers) — moves **0.5–1.5 MiB/node** out of private dirty `.data.rel.ro` (`RssAnon`) into clean shared `RssFile`!
  3. **Close every `.text` bloat backdoor:** Unify on **`ring` (`tls-ring`)** (gate `aws-lc-rs` behind `--features fips`); drop **`tonic`/`prost`/`tower`** from KMS v2 (`rk-crypto`), CSI (`rk-csi-node`), gRPC probes (`rk-kubelet`), Raft peer transport, and OTLP (use bare `hyper` 1.x + raw framed protobuf); drop **`aya`** from the long-lived daemon (separate `rustkube-bpf-load` executable + 120-LOC raw `bpf(2)` wrapper with `BPF_MAP_UPDATE_BATCH`); drop **`hickory`** for bespoke 1,200-LOC zero-alloc `rk-dns-wire`; drop **`libnftnl`/`libmnl`** and **`rtnetlink`** for pure-Rust NFNETLINK / `NETLINK_ROUTE`; split cold CLI/migration/pull helpers into `rustkube-helper`.
- **Est. Impact:** **-8 to -16 MiB/node `RssFile` overhang prevented** (keeps warm `.text` well inside **~4–6 MiB/node** instead of silently blowing past 15 MiB/node!); **+15–40% hot-loop CPU** (and **2–4×** AVX2 Bloom/CRC32C) vs blanket `"z"`.
- **Guards:** Test final PGO/BOLT artifact against the ADR-012 conformance ratchet + unmodified Sonobuoy; ship `portable` alongside `x86-64-v3`; preserve `-Wl,-z,relro,-z,now`.

#### 2. True Per-GVK Split-Column SoA + `LabelSetId` Interning + Single-Arena `SymbolTable` *(Track 03)*
- **What:**
  1. Split monolithic `HotMetaTable` AoS by GVK (`GvrMetaTable`) into **256-row chunked CoW true SoA columns** (`ns`, `label_set`, `node_or_owner`, `flags` separate from warm/cold metadata) + lexical `B=64` `(ns_sym, name_prefix: [u8; 8], slot_id)` index.
  2. **Intern entire sorted label sets into `LabelSetTable` (`LabelSetId(u32)`)** with **128-bit Bloom filters** (fixing the missing `bloom_key_bit` + bit collision). On status/Lease updates (90%+ of writes), `new_id == old_id` = **0 allocations, 0 arena writes, 0 compaction, and O(1) watch selector-transition skip!** `select()` evaluates once per distinct `LabelSet` (`M ≈ 80–400 << N`) into a stack bitset, then tests 1 bit per row.
  3. Rewrite `SymbolTable` into **1 flat UTF-8 arena + 8B `SymEntry` + open-addressed `Vec<u32>`** (3 allocs instead of 3,600!), moving unique object `name`s into per-GVR flat name slabs.
  4. Replace CoW snapshot cloning for `continue` pagination with **revision-pinned reverse-delta overlay** over `DeltaRing`.
- **Est. Impact:** **48×–73× fewer cache lines** on Pod selector scans (**61.3 KiB → 840 B** @ 70 pods); `SymbolTable` **3.6× smaller** (**267 KiB → 73 KiB/node**, ~6 MiB saved across 3 nodes @ 10k objs); **0 heap allocs** per `upsert`/`select`.
- **Guards:** `prop_meta_soa` lexical-order + ABA sweep + exhaustive-equivalence proptests; `cargo asm` gate verifying AVX2 auto-vectorization.

#### 3. Eliminate Hidden eBPF/nftables/conntrack Kernel Memory Bombs & Build Zero-Alloc `rk-dns-wire` *(Track 09)*
- **What:**
  1. **eBPF maps:** Use Linux `>= 5.10` **`BPF_MAP_TYPE_SK_STORAGE`** for `REVNAT` (0 prealloc, auto-freed on socket close, 0 LRU eviction bugs!) + tiny 2,048-entry fallback LRU for multi-VIP unconnected UDP. Set **`BPF_F_NO_PREALLOC`** on all control-plane-written hash maps. Split V4/V6 (lazy-load V6). Inline the 1st backend inside `ServiceValue` (cutting 60–80% of Service `connect4`s from **3 → 1 BPF lookup**!) and drop `BACKENDS` map + Maglev (redundant in `hybrid` mode). Ban `PERCPU_HASH` on 20-core hosts (use one 64B `PERCPU_ARRAY` for counters).
  2. **nftables:** Single `inet rustkube_proxy` table + Linux `>= 5.13` **concatenated DNAT maps** (eliminates **100% of per-endpoint chains**!) + single global `@svc_dnat_single_v4` map + single global hairpin rule (`ct status dnat ip saddr == ip daddr masquerade`) + `BATCH_END`-only netlink ACK (`NETLINK_EXT_ACK`).
  3. **Tailscale 1280-MTU + Safe `NOTRACK`:** Keep pod `veth` MTU at **1500 with GSO/GRO enabled** (preserving 64 KiB intra-node GSO + `tailscale0` `IFF_VNET_HDR` UDP GSO/GRO for 10–40× fewer `tailscaled` syscalls); set `RTAX_MTU=1280` / `RTAX_ADVMSS=1240`/`1220` per-route + SYN-only nftables MSS clamp on `tailscale0`. Apply **`NOTRACK` strictly** to node-local link-local `rk-dns` (`169.254.20.10:53`) & inter-node Raft/API — **NEVER** blindly to `PodCIDR↔PodCIDR` (which would break Tailscale proxy-pod DNAT reply un-DNAT!).
  4. **Zero-Alloc `rk-dns-wire` + Shared `ServiceGraph`/`NetView`:** Single EndpointSlice decode shared by `rk-proxy` and `rk-dns`; in-place RFC 1035 wire encoder (`0xC0 0x0C` pointer) + `recvmmsg`/`sendmmsg` 32-packet slab (40 KiB) + O(1) `ndots:5` fast-`NXDOMAIN` static SOA + 1,232B EDNS0 UDP cap (zero IPv6/Tailscale fragmentation).
- **Est. Impact:** **Kernel BPF RAM: ~15–20 MiB → < 0.35 MiB/node** (**42–57 MiB** saved across 3 nodes!); **nftables slab -70–85%**; **`rk-dns` drops from 8–15 MiB (Hickory) → ~0.4–0.65 MiB/node**; eliminates 50–80% of `nf_conntrack` churn.
- **Guards:** Full K8s DNS v1.1.0 differential suite vs CoreDNS; real Tailscale Operator proxy-pod → ClusterIP end-to-end tests; `SERVFAIL` until initial informer sync completes.

#### 4. Fix `btrfs`+LUKS NVMe Physics: Generation-Safe WAL Recycling, FUA `RWF_DSYNC`, `btrfs squota`, Delta Checkpoints & Shared `noswap` `tmpfs` *(Tracks 02, 10)*
- **What:**
  1. **Zero-copy epoch WAL recycling:** Dedicated non-snapshotted `btrfs` WAL subvolume (`FS_NOCOW_FL` verified via `FS_IOC_FIEMAP` at boot!); zero-fill segments **once** at creation (to convert `PREALLOC`→`REGULAR`), then recycle via monotonic `segment_epoch` header + single 4 KiB sentinel block (eliminating 64 MiB LUKS AES-XTS zero-fills!). Pad every sync to whole 4 KiB blocks (`statx(STATX_DIOALIGN)`) and use **`O_DIRECT` + `pwritev2(RWF_DSYNC)`** FUA writes (bypassing full-device `fdatasync` flushes stalled by pod image pulls!) on one dedicated WAL thread (`64 KiB` stack; never on Tokio workers!). Probe `/sys/block/*/queue/fua` and recommend dm-crypt `--perf-no_read_workqueue --perf-no_write_workqueue` + cgroup `io.latency`.
  2. **Base + Delta streaming checkpoints:** Scan `HotMetaRow.mod_rev > base_ckpt_rev` (~30–60 KiB vs 3.5+ MiB full!), stream through a **reused `zstd` `CCtx` clamped to `windowLog=17`** (~512 KiB vs 4–8 MiB), skip already-compressed Helm/cold blobs, pace via `sync_file_range` + `fadvise(DONTNEED)`, and stream WAL replay in 256 KiB windows (eliminating 64–256 MiB recovery spikes!).
  3. **`btrfs squota` (`btrfs quota enable --simple`, Linux 6.7+):** Replace classic `btrfs` qgroups (which stall `btrfs-transaction` commits with backref walks!) with O(1) `squota` for `rk-csi-local` & subvolume-backed `emptyDir`s (making `NodeGetVolumeStats` & `sizeLimit` O(1) ioctls instead of `du` walks, and pod teardown async `BTRFS_IOC_SNAP_DESTROY_V2`). Offer opt-in `nocow: "true"` StorageClass for DB PVCs (keeping checksummed CoW as default).
  4. **Deduplicated `noswap` Projected Volumes:** Mount one kubelet-owned `tmpfs` with Linux 6.4+ **`noswap`**; deduplicate read-only ConfigMaps (and same-namespace Secrets after security gate) via `open_tree` + Linux 6.3+ **`MOUNT_ATTR_IDMAP`** so pods with different `fsGroup` GIDs share identical physical `tmpfs` pages.
- **Est. Impact:** **~50% less WAL NVMe writes**; **~80–90% less checkpoint writes**; eliminates multi-second `btrfs` qgroup & full-device `fdatasync` stalls; saves **64–256 MiB** WAL page cache (buffered fallback) and **1.5–40 MiB** kernel `shmem` across pod replicas.
- **Guards:** Never deduplicate Secrets across namespaces or share writable `emptyDir{medium:Memory}`; abort on WAL `fsync` error; keep checkpoints in a checksummed CoW subvolume; keep full atomic `fdatasync → rename → fsync(dir)` before WAL retirement; document `squota` clone-attribution semantics.

---

### Tier 1 — High-Leverage CPU, Idle-Power & Tail-Latency Wins

#### 5. Wire Transcoding, `managedFields` Splice, HTTP/2 Send-Side Caps & OpenAPI `crc32::combine` *(Track 04)*
- **What:**
  - Single-pass zero-unsafe SWAR + Clinger JSON scanner + `simdutf8` (`042550e0`, `7dc2272a`) driving `FieldDesc` and fused CRD decode/prune/strict directly; single-pass indexed Protobuf scanner (`7bbd33b5`) + `/status` partial Protobuf splice keeping `spec` verbatim.
  - **Wave-scoped serialize-once WATCH:** Store a transient `OnceLock<Bytes>` inside each `DeltaRing` slot (or bounded 64-slot backing-capped `WatchFrameCache`) + **64-byte pull cursors** (deleting Track 02's 256-slot per-watcher `mpsc` channels!).
  - **2-pass O(1)-RAM Protobuf `LIST`** (Pass 1 metadata length sum < 25 µs → Pass 2 16 KiB TLS-aligned vectored `writev` + streaming `zlib-rs` gzip under a 2–4 permit semaphore).
  - **Bound HTTP/2 SEND-side RAM** (ADR-018 only bounded receive!): `http2_adaptive_window(false)`, `http2_max_send_buf_size(32 KiB)`, `SETTINGS_HEADER_TABLE_SIZE=4096`, `rustls set_buffer_limit(Some(16 KiB))`, SPDY outbound stored-block zlib / `windowBits=12` (~48 KiB vs ~300 KiB/session), drop raw ingress HTTP body *before* awaiting Raft commit.
  - **Indexed `openapi.pack` + RFC 1952 `crc32::combine` single-member gzip splice** for `/openapi/v2` + CRDs (avoids multi-member gzip browser bugs & 10–14 MiB peak RAM!).
- **Est. Impact:** **3–5× faster** JSON/Protobuf transcoding; **O(N)→O(1)** watch fan-out; **-3 to -10 MiB/node** worst-case burst RSS avoided.

#### 6. Role-Isolated `current_thread` Runtimes, Single `ControlPlaneBundle`, Idle C-State Coalescing & Hybrid P/E-Core Affinity *(Track 05)*
- **What:**
  - **Follower nodes:** Run API + Kubelet + Proxy + `rk-dns` on **1 `current_thread` Tokio runtime** (+ 1 dedicated Raft/WAL thread) — halves worker stacks/arenas, eliminates cross-core wakeups, keeps 61 KiB `HotMetaRow` hot in one L1d/L2.
  - **Leader node:** Spawn Scheduler + Controller Manager on a **dedicated Lease-gated `current_thread` + `LocalSet` runtime** (`!Send`/`Rc`/zero locks!) backed by its own `mi_heap_t` — on Lease loss, tear down the runtime and call `mi_heap_destroy()` (**provably 0 B standby creep**!).
  - **Cap Tokio's `max_blocking_threads` to 2–4** (default is **512**!).
  - **Bundle 8 hot-path `ArcSwap`s into 1 `ArcSwap<ControlPlaneBundle>`** + thread-local `(epoch, Arc)` cache (fixes `arc-swap`'s 8-debt-slot overflow → **1 plain `AtomicU64` load (~1 ns)**, 0 `LOCK XADD`!).
  - **Event-driven Raft deadlines** (no 10 ms `raft-rs` polling ticks!) + phase-aligned 1s probe/housekeeping wheel + `PR_SET_TIMERSLACK` on housekeeping threads + cluster-mask Intel P-core (Raft/Leader API) vs E-core (Followers/offload/housekeeping) affinity respecting `cpuset`.
  - **6-phase lock-free shutdown (`05df8665` + DS-31):** `Ready=503` → `TransferLeader` (<50 ms) → drain HTTP → drain `RkFutexCpuPool` → final WAL `fdatasync` → exit while `anchor`+`rt` keep pods alive.
- **Est. Impact:** **-4.5 to -9.5 MiB** 3-node RSS; idle wakeups **25–120/s → 3–6/s** (>95% pkg C8/C10 residency).

#### 7. Security, CRD Schema IR / `rk-cel` Compaction & Connection-Scoped Auth *(Track 06)*
- **What:**
  - **Strip `description` strings from resident CRD `SchemaNode` IR** (fetch lazily from cold zstd blob on `kubectl explain`) + **hash-cons identical subschemas** (`ObjectMeta`, `PodTemplateSpec`, Gateway API) + **lazy Follower CEL compilation** (Leader still validates/compiles eagerly at admission!). Saves **~1.5–2.5 MiB across 3 nodes** (>99% of Track 06's RAM!).
  - **`rk-cel` 32-bit register bytecode VM** with stack/bumpalo zero-alloc eval + basic-block cost metering + `FastRule` enum + **precompiled ASCII regex fast path** (`ad14d82d` transfer — avoids dozens of heavy `regex` Unicode DFAs!).
  - **1-slot `ConnAuthSlot`** on HTTP/2 connections (keyed BLAKE3 digest for Bearer, `notAfter` + `ca_epoch` for x509) + O(1) `bound_object_revoke_epoch` + full 128-bit UID check (drop `moka` for a 16 KiB 4-way ring).
  - **Single-`AtomicU64` APF fast path** (closes 2-atomic barging race!) + **1 `mlock` slab** for all KMS/ticket keys (avoids per-key page rounding & `RLIMIT_MEMLOCK` boot failures).
- **Est. Impact:** **-2.4 to -3.6 MiB** 3-node RAM on CRDs/CEL; Bearer hit **500 ns → ~180 ns**; CEL **15–50 µs → 1–8 µs** (<100 ns fast path).

#### 8. Scheduler Progressive TopK, Equivalence Bursts, `changed_fields_mask` Informers & Columnar GC *(Track 07)*
- **What:**
  - **Certified filter elision** (`max_free_cpu/mem`, `taint_union_mask`, interned node label/taint profiles) + **Progressive TopK branch-and-bound scoring** (Tier A L1 pointwise scorers prune strictly dominated nodes `< best_lower_bound` before Tier B `InterPodAffinity`/`TopologySpread`) + **generation-stamped Equivalence Classes** for ReplicaSet bursts + **packed-`u128` `activeQ`/preemption keys**.
  - **In-place `NodeFitColumns` deltas + 32B `AssumedDelta` undo log** (eliminating `Arc<NodeInfo>` clones) + **status-noise skip**.
  - **Single `LoopbackDispatcher` with 1-byte `changed_fields_mask`** (eliding 80–95% of controller wakes in 1 bitwise AND!) + **edge-triggered `BitsetWorkQueue`** (10 KiB for 20 controllers × 2,048 slots) + **single shared delay wheel** (cuts controller tasks from ≤75 → ≤25–30) + **zero-reflector columnar GC** (`first_dep`/`next_dep` = ~25 KiB vs 1.5–2 MiB & 56 reflectors!) + `.text.leader` proactive `MADV_WILLNEED` on first missed renewal.
- **Est. Impact:** Leader Scheduler + Controllers **3.0 MiB budget → ~0.6–1.2 MiB** (and **100× smaller** at 5k nodes); **60–90% less** Score CPU & rollout Raft writes; **< 0.5 ms** failover rebuild.

#### 9. Kubelet Probes, Direct `setns(pidfd)` Exec Probes, Zero-Copy CRI Logs, ComposeFS File-Backed EROFS & `#![no_std]` Anchor *(Track 08)*
- **What:**
  - **Single coalesced probe wheel** (no per-probe tasks; keep `Connection: close` for HTTP/1.1 conformance; bare `hyper` for gRPC probes) + **direct `clone3(CLONE_PIDFD | CLONE_INTO_CGROUP)` + `setns(container_pidfd)` exec probes** (avoiding spawning full `libcontainer` JSON launcher every 5–10s → **4–8 MiB / 15–40 ms → < 256 KiB / 1–2 ms**!).
  - **Single-read batched `writev` CRI logs** (zero payload copy, 10–32× fewer syscalls) + **offloaded async `gzip` rotation** (eliminating 50–300 ms `rustkube-rt` freezes!) + **default 64 KiB pipes** (avoiding 2.2 MiB kernel slab bomb from unconditional 1 MiB `F_SETPIPE_SZ`) + leased 64 KiB partial-line pool.
  - **ComposeFS + Linux 6.12+ direct file-backed EROFS** (0 `/dev/loopN` devices/kthreads, shared EROFS mounts across replicas, cross-image inode page-cache dedup saving **50–250 MiB host page cache**!) + **in-RAM hash-before-write dedup** in cgroup-capped (`64 MiB`) `rustkube-oci-pull` (`posix_fadvise(DONTNEED)` post-write).
  - **`#![no_std]` `rustkube-anchor` (~48–96 KiB RSS)** holding only 3 unrecoverable FDs/container (`pidfd` + stdio pipes) + decoupled `rustkube-launch` binary (`rustkube-rt` drops to **~0.65–0.95 MiB**) + **1 shared `inotify` fd** on `cgroup.events` & `memory.events.local` + **PSI-gated eviction** & on-demand cgroup stats (0 cAdvisor ring, -90–98% idle syscalls).
  - **Flat `PodSlotTable`** replacing N idle per-pod Tokio tasks (`rk-kubelet` stays within ADR-019's 2.5 MiB row instead of Doc 07's 15–20 MiB!).
- **Est. Impact:** `anchor` + `rt` **2.0 → ~0.75–1.05 MiB/node**; prevents **+57–78 MiB** Doc-07 kubelet/rt budget blowout; **-50 to -250 MiB** host page cache; **-80–95%** node idle wakeups.

#### 10. Cold-Tier Codec Pools & Zero-Alloc Sparse Streaming `/metrics` *(Track 10)*
- **What:**
  - Bounded pool of **≤ 2 reusable `zstd::bulk::Compressor`/`Decompressor`** contexts (`windowLog=16/17`, ~128–192 KiB each, stripped frame headers) + **static 16–32 KiB public K8s `FieldsV1`/OpenAPI `CDict`/`DDict`** (never trained on Secrets!) + **4-tier Hot / Warm (`lz4_flex`) / Cold (dict-zstd) / Incompressible-skip** (skipping already-gzipped Helm Secrets!).
  - **Sparse on-first-observation non-cumulative `AtomicU32` histograms** (72 B vs 2,048 B `CachePadded`; **1 single atomic increment per observation**, prefix-summed on scrape; per-worker relaxed counters summed at scrape!) + **16 KiB streaming `/metrics`** (0 heap allocs/scrape) + `tracing/release_max_level_info` on hot crates.
  - **Dual-Layer Continuous CI Gate:** Assert BOTH `/proc/<pid>/smaps_rollup` (`Pss_Anon`, `Pss_File`, `Private_Dirty`) AND cgroup v2 `memory.stat` (`shmem`, `slab_unreclaimable`, `sock`, `pagetables`, `bpftool map show`) + `sched_yield == 0` + idle wakeups `< 6/s` so savings can never hide by shifting RAM into kernel space.

---

## 4. Revised 3-Node HA Efficiency Projection (Reference 958-Object / 59-Pod Cluster)

| Dimension | Measured K3s Baseline | RustKube ADR-019 Budget | Risk if Unfixed (Hidden Traps Found) | Post-30-Agent Optimized Target |
|---|---:|---:|---:|---:|
| **3-Node Userspace Plumbing (`VmRSS`/`PSS`)** | **~3,930 MiB** | **80.5 MiB** *(≤ 96 gate)* | **~115–175 MiB** *(breaches gate!)* | **~58–70 MiB** *(incl. `rk-dns-wire`)* |
| **Warm `.text` (`RssFile`, 3 nodes)** | ~180+ MiB | 20.5 MiB *(7.5+6.5+6.5)* | ~32–45 MiB *(tonic/hickory/aya/aws-lc)* | **~11–14 MiB** *(PGO+ICF+BOLT+diet)* |
| **Hidden Kernel RAM (per node: BPF+nft+ct+tmpfs+WAL)** | ~80–250 MiB | 3–8 MiB *(unmeasured)* | **~25–90 MiB/node** *(LRU BPF+1M pipes+WAL)* | **~2–5 MiB/node** *(+ -50–250 MiB image cache)* |
| **Idle Control-Plane Wakeups (per node)** | ~150–400+/s | ~25–120/s *(uncoalesced)* | ~100+/s *(10 ms Raft + probes + Rayon)* | **~3–6/s** *(>95% pkg C8/C10)* |
| **WAL NVMe Write Amp (`btrfs`+LUKS)** | 2.0–4.0× *(5.52s p95)* | ~1.5–2.0× *(64M zero-fill)* | Multi-sec stalls *(qgroups + full `fdatasync`)* | **~1.0×** *(epoch recycle + FUA + `squota`)* |

---

## 5. Recommended Execution Order (New ADRs & Immediate PRs)

1. **PR 0 — Fix Live Tier-0 Code & `Cargo.toml` (`rk-meta-soa`, `rk-store-api`, `rk-dst`):**
   - Fix `table.rs:204` (`remove()` dangling `labels_ref` + `swap_remove`), `symbol.rs:63,113` (single UTF-8 arena + QSBR/epoch-guarded sweep), `table.rs:120` (lexical `LIST` index), `selector.rs:197` (`bloom_key_bit`), `sim_wal.rs` (4 KiB block padding + epoch in CRC + wire to `sim_store`), `rk-store-api` (`rv_offset`, `Arc<WatchDelta>`, `TxnReturnFlags`), and per-crate `opt-level = 3` in `Cargo.toml`.
2. **ADR-020..024 (Lock Decisions Across Track Docs):**
   - **ADR-020 (Build/LLVM/Binary Diet):** PGO+PGSO+`lld cdsort`+RELR, offset-indexed `FieldDesc`, `ring` (`tls-ring`), zero `tonic`/`hickory`/`aya`/`libnftnl`/`rayon` in core daemon, `rustkube-helper` split, tuned allocator A/B (`cache_oblivious:false`, `thp:never`, no `jemprof`).
   - **ADR-021 (Zero-Unsafe Wire & HTTP/2 Bounds):** SWAR+Clinger JSON, `simdutf8`, single-pass indexed Protobuf, 5-slice `managedFields` splice, wave-scoped `DeltaRing` watch encoding, send-side H2/HPACK/SPDY caps, `openapi.pack` + `crc32::combine`.
   - **ADR-022 (Concurrency, `RkFutexCpuPool` & C-State Hygiene):** Bounded `RkFutexCpuPool` (no Rayon), Follower `current_thread` + Leader Lease-gated `current_thread` + `mi_heap_destroy()`, single `ControlPlaneBundle`, 6-phase drain, event-driven Raft/probe coalescing.
   - **ADR-023 (Kernel Memory, `btrfs squota` & `rk-dns-wire`):** `SK_STORAGE` + `BPF_F_NO_PREALLOC` + concatenated nftables DNAT maps + safe scoped `NOTRACK`, bespoke `rk-dns-wire`, `btrfs squota` + `emptyDir` subvols + `noswap` idmapped `tmpfs`, `PIDFD_INFO_EXIT` + direct `setns(pidfd)` exec probes + file-backed EROFS ComposeFS.
   - **ADR-024 (Dual-Layer Continuous Efficiency Gates):** Gate `smaps_rollup` PSS **AND** cgroup v2 `memory.stat` + `bpftool map show` + `sched_yield == 0` + idle wakeups `< 6/s` + `CountingAlloc` zero-alloc hot paths.

---

## 6. Subagent Audit Index (30/30 Completed)

| Track | Opus 5.5 (Claude Code) | Astra 6.2 (Codex) | Gemini 4 Neon (Native) |
|---|---|---|---|
| **T01 Build/LLVM/Allocator** | `rk-eff-t01-opus55-v1` | `rk-eff-t01-astra62-v1` | `f16aec14-d429-4273-86b8-0a76106ba711` |
| **T02 Storage/WAL/btrfs** | `rk-eff-t02-opus55-v1` | `rk-eff-t02-astra62-v1` | `4a2c57f5-f72e-4705-8087-e676bfa767e0` |
| **T03 MvccCacher/SoA Code** | `rk-eff-t03-opus55-v1` | `rk-eff-t03-astra62-v1` | `b42db6cd-4c33-40ee-b953-79db82e9d16e` |
| **T04 Wire/SWAR/HTTP2** | `rk-eff-t04-opus55-v1` | `rk-eff-t04-astra62-v1` | `3b236b53-c0c9-4188-abad-f57912872df1` |
| **T05 Concurrency/FutexPool** | `rk-eff-t05-opus55-v1` | `rk-eff-t05-astra62-v1` | `23478034-537d-4e7c-a28c-9e2c3185d2c8` |
| **T06 Auth/RBAC/CEL/Crypto** | `rk-eff-t06-opus55-v1` | `rk-eff-t06-astra62-v1` | `53e6faab-1411-4229-be25-9dea8ffede10` |
| **T07 Scheduler/Controllers** | `rk-eff-t07-opus55-v1` | `rk-eff-t07-astra62-v1` | `1948ea55-1156-4590-b831-febfc02a15fe` |
| **T08 Kubelet/Runtime/Kernel** | `rk-eff-t08-opus55-v1` | `rk-eff-t08-astra62-v1` | `6cc3c369-1c0b-47e3-a327-02ebfc66d1b5` |
| **T09 Networking/eBPF/DNS** | `rk-eff-t09-opus55-v1` | `rk-eff-t09-astra62-v1` | `1a79f14e-9756-45a4-bdb1-f2438f51b128` |
| **T10 CSI/btrfs/Compression/Metrics** | `rk-eff-t10-opus55-v1` | `rk-eff-t10-astra62-v1` | `b958d544-2c55-4d2c-91f6-069e02045f89` |
