# RustKube — First-Principles Architecture Overview

**RustKube** is a ground-up, strictly Kubernetes-compatible container orchestration system written in Rust. It is informed by a code-level audit of `calfonso/rusternetes` and real telemetry from a 3-node HA K3s cluster (`v1.37.2+k3s1`, embedded etcd over Tailscale on Linux `>= 6.15` mini-PCs with `btrfs` on LUKS consumer NVMe), and synthesized from **30 independent architectural RFCs** (10 tracks × 3 frontier models: **Gemini 4 Neon**, **Claude Fable 5.2**, and **GPT-6.2 Astra**).

---

## 1. Why First Principles (Lessons from Rusternetes & K3s)

### Measured K3s Baseline (3-Node HA Mini-PC Cluster, 59 Running Pods, 43 Services, 28 CRDs)
| Metric | Measured K3s Baseline | Root Cause | RustKube v2 Target (Sub-100 MiB Architecture) |
| :--- | :--- | :--- | :--- |
| **Total 3-node HA plumbing RSS** | **~3,930 MiB** (2.38 GiB `k3s` + 1.45 GiB runtime/shims + 100 MiB aux) | Go GC headroom, 16,474 goroutines, 9× object copies, 20-core arenas | **~76–80.5 MiB total** (**≤ 96 MiB hard gate**: 30.5 MiB Leader + 25 MiB × 2 Followers, incl. `rk-dns`) |
| Per-pod runtime shim RAM | **18.0 MiB / pod** (467 MiB / 26 pods) | One Go `containerd-shim-runc-v2` runtime per pod | **< 64 KiB / pod** (6 FDs + 1 KiB struct; 0 per-pod shims) |
| Container daemon (`containerd`) | **129 MiB / node** | Separate Go CRI daemon | **~2 MiB / node** (`rustkube-anchor` + `rustkube-rt`) |
| Go allocation churn (3 nodes) | **13.1 MB/s** at 2.6 API req/s | Reflection, deep-copy, JSON/watch re-encoding, GC | **< 100 KiB/s** across all 3 nodes (zero-copy WAL→wire + `bumpalo`) |
| Kubelet PLEG inventory RPCs | **340k RPCs / 31h** (~3.05/s) | 1s GenericPLEG container/sandbox polling | **0 steady-state** (kernel `pidfd` + `cgroup.events`) |
| Write tail latency (`reference-node-2`) | **p95 4.02s API / 5.52s etcd** (11,165 errors) | BoltDB + WAL double-fsync on `btrfs` CoW + LUKS DRAM-less NVMe | **< 50 ms p95 normal / < 250 ms stressed** |

### Structural Defects Avoided from `calfonso/rusternetes`
1. **No raw storage bypass:** Rusternetes hands `Arc<StorageBackend>` directly to scheduler, controller-manager, kubelet, and kube-proxy—bypassing RBAC, admission, validation, audit, and watch caches. In RustKube, **only the API server touches storage**.
2. **No `common` god-crate or feature-bleed:** Rusternetes puts types, auth, CEL, TLS, metrics, and `etcd-client` into one 14.8k-LOC `common` crate and threads storage features through 6 crates. RustKube enforces a strict layered Cargo DAG via CI lints.
3. **Real wire & security fidelity:** Replaces custom 5-byte fake SPDY, JSON-only conformance, `danger_accept_invalid_certs(true)` webhooks, per-request `2+N` RBAC storage reads, string-checked `subPath`, and polling loops with spec-compliant, kernel-enforced designs.

---

## 2. System Topology & Data Flow

```mermaid
flowchart TB
    Clients["kubectl / Helm / Operators / External CNI & CSI"]
    Clients -->|"HTTP/2 TLS · JSON & k8s Protobuf · SPDY/3.1 & WS"| Ingress

    subgraph ControlPlane["RustKube Control Plane (Single-Binary Edge or 3-Node HA)"]
        Ingress["rk-apiserver-http + rk-stream"]
        Sec["Tower Pipeline: rk-authn -> rk-authz (ArcSwap RBAC/NodeGraph) -> rk-apf -> rk-admission (rk-cel + mTLS Webhooks)"]
        Types["rk-types + rk-crd (Hub-as-Storage, Schema IR, rk-ssa)"]
        Cache["rk-cacher (Per-GVR CoW B-Tree, Arc<K> + OnceLock<Bytes> JSON/Proto, Scoped WatchHub)"]
        Store["rk-store (Embedded Raft + Single Group-Commit WAL w/ FS_NOCOW_FL + MVCC Index + KMS v2 AEAD)"]

        Ingress --> Sec --> Types --> Cache --> Store
        Store -->|"Ordered Commit Feed"| Cache
    end

    subgraph ClientSeam["rk-client (Closed Enum: Loopback in-process Arc<K> | Remote HTTP/2 Protobuf)"]
        Loop["In-Process Loopback (skips serde/TLS, STILL runs AuthZ/Admission/Audit)"]
        Rem["Remote mTLS Client (for split workers & stock K8s interop)"]
    end

    Cache --> ClientSeam
    ClientSeam --> Sec

    subgraph ControlLoops["Control Loops"]
        Sched["rk-scheduler (CoW NodeInfo Snapshots, Inline <=64 nodes / Rayon >64, Async Bind)"]
        Ctrl["rk-controller-manager (SharedInformer Hub, Heap Workqueue, Fenced Lease, Cycle-Safe GC)"]
    end

    ClientSeam <--> Sched
    ClientSeam <--> Ctrl

    subgraph NodePlane["Node Plane (Linux >= 6.15)"]
        Kubelet["rk-kubelet (Policy, PodWorkers, DSW/ASW Volume Actors, ProbeManager)"]
        Anchor["rustkube-anchor (Tiny zero-logic PR_SET_CHILD_SUBREAPER + FD store)"]
        Sup["rustkube-rt (Single-threaded epoll supervisor: pidfd, cgroup.events, CRI logs, libcontainer launcher)"]
        Net["rk-proxy (Hybrid Aya eBPF socket LB + incremental nftables) + rk-cni (1.0/1.1 journal) + optional rk-dns"]
        Vol["rk-mount (openat2 RESOLVE_BENEATH, open_tree/move_mount) + rk-csi-local (btrfs subvol/qgroups)"]

        Kubelet <-->|"UDS + SCM_RIGHTS"| Sup
        Anchor --- Sup
        Kubelet --> Net
        Kubelet --> Vol
    end

    ClientSeam <-->|"Node Cert + NodeAuthorizer"| Kubelet
    ClientSeam <--> Net
```

---

## 3. Target Hardware Reality Check

Profiling a 3-node reference HA cluster surfaced three concrete environment constraints that shape RustKube's defaults:
1. **Filesystem is `btrfs` on LUKS (encrypted root volume) over consumer DRAM-less NVMe (consumer DRAM-less NVMe):** RustKube's WAL directory sets `FS_NOCOW_FL` (`chattr +C`) before segment preallocation and runs leader disk sync in parallel with Raft replication, so one stalling NVMe cannot stall a 3-node quorum. `rk-csi-local` gets native `btrfs` qgroups and instant CoW snapshots.
2. **Kernel is Linux `>= 6.15`:** Modern kernel primitives—`PIDFD_INFO_EXIT`, `openat2(RESOLVE_BENEATH)`, `open_tree`/`move_mount`/`mount_setattr`, ComposeFS/EROFS, idmapped mounts, and cgroup v2 `cgroup.kill`/`memory.events`—are natively available without legacy fallbacks on the primary cluster.
3. **Underlay is Tailscale (`tailscale0`, L3 TUN, 1280 MTU, sub-ms LAN-class peer RTT) + Tailscale Operator pod proxies:** Because socket-level eBPF LB misses traffic DNATed inside pod netns (Tailscale proxies) and TUN devices lack XDP, RustKube defaults to **`hybrid` service proxy mode** (Aya eBPF socket LB + incremental netlink `nftables` packet path) with explicit fwmark isolation and automatic MTU clamping.

---

## 4. Architecture Book Navigation

* **[Architecture Decisions & 3-Model Synthesis](decisions)** — ADR-001 through ADR-019 resolving every Neon 4 vs. Fable 5.2 vs. Astra 6.2 trade-off.
* **[Sub-100 MiB Plumbing, Zero-Copy & Cache-Locality Architecture](memory-and-cache)** — Live 958-object census, 64-byte SoA layouts, single-buffer WAL→wire dataflow, and line-by-line 80.5 MiB 3-node HA budget.
* **[Track 01: Storage Engine, MVCC, Consensus & Watch Log](tracks/01-storage-and-consensus)**
* **[Track 02: API Server, Wire Compatibility & In-Memory Watch/List Cache](tracks/02-apiserver-wire-and-cache)**
* **[Track 03: Type System, Versioning, Conversion & Dynamic CRDs](tracks/03-type-system-and-crds)**
* **[Track 04: Security, AuthN/AuthZ, RBAC, Secrets Encryption & Admission](tracks/04-auth-rbac-and-admission)**
* **[Track 05: High-Throughput Event-Driven Scheduler](tracks/05-scheduler-architecture)**
* **[Track 06: Controller Manager, Informers & Reconciliation Runtime](tracks/06-controllers-and-reconciliation)**
* **[Track 07: Kubelet, Embedded `youki`/libcontainer & Zero-Shim Pod Lifecycle](tracks/07-kubelet-and-container-runtime)**
* **[Track 08: Networking, CNI, DNS & eBPF/nftables Service Data Plane](tracks/08-networking-cni-and-service-proxy)**
* **[Track 09: CSI, Volumes, Local-Path & Ephemeral/Projected Storage](tracks/09-csi-storage-and-volumes)**
* **[Track 10: Workspace Topology, Single-Binary vs. HA, Observability & Conformance](tracks/10-deployment-conformance-and-ops)**
* **[Implementation, Benchmarking & K3s Migration Roadmap](roadmap)**

> All 30 raw model RFCs are preserved in git under `docs/architecture/tracks/<track>/{neon-4,fable-5.2,astra-6.2}.md`.
