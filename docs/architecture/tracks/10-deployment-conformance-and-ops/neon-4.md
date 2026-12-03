# Track 10 RFC: Workspace Topology, Single-Binary vs. Modular HA, Observability & CNCF Conformance

- **Author:** Architect (Gemini 4 Neon)
- **Status:** Draft Architecture RFC
- **Scope:** Cargo workspace DAG, deployment topologies (single-binary edge/dev, converged 3-node HA, split control-plane/worker), zero-allocation observability & native resource metrics, binary/memory budgets, CNCF conformance, and K3s migration.
- **Target Baseline:** 3-node HA K3s (`v1.37.2+k3s1`, embedded etcd over Tailscale, 59 pods, 43 services, 28 CRDs) consuming ~2.38 GiB (`k3s server`) + ~1.4–1.5 GiB (`containerd` + shims) per node.

---

## 1. Lessons from Rusternetes

Auditing `rusternetes (https://github.com/calfonso/rusternetes)` reveals six structural flaws that directly inflate compile times, undermine Kubernetes security boundaries, and stall conformance:

1. **Monolithic `common` God-Crate (`crates/common/Cargo.toml`, 14.8k LOC across 24 root modules):** Every workspace crate depends on `rusternetes-common`, which unconditionally pulls `etcd-client`, `reqwest`, `jsonwebtoken`, `prometheus`, `rcgen`, `rustls`, `aes-gcm`, `cel`, and `prost`. Editing `auth.rs` or `cel.rs` forces a full workspace rebuild (including `kubectl` and `kube-proxy`), and `CLAUDE.md` notes ~1-hour cold container builds across 7 Dockerfiles.
2. **Components Bypass the API Server Directly to Storage (`crates/rusternetes/src/main.rs:203-341`):** `scheduler`, `controller-manager`, `kubelet`, and `kube-proxy` all receive `Arc<StorageBackend>`. Remote worker nodes are even told to run `kubelet --storage-backend etcd` (`main.rs:127-128`). This breaks the Kubernetes security perimeter (exposing raw Secrets to workers, bypassing RBAC, `NodeRestriction`, admission webhooks, audit logging, and `WatchCache` fan-out) and forces storage feature flags (`sqlite`/`redis`/`redb`) to be duplicated across 6 `Cargo.toml` files (`crates/rusternetes/Cargo.toml:15-39`).
3. **Non-Standard Leader Election & Fragile Lifecycle (`crates/common/src/leader_election.rs`, `crates/rusternetes/src/main.rs:272,354-363`):** Leader election talks directly to `etcd_client::Client` at `/rusternetes/leader` instead of `coordination.k8s.io/v1` `Lease` resources, breaking `kubectl get leases` and non-etcd backends. Startup uses a racy `sleep(1s)` between API server and clients, and `ctrl_c()` drops tasks without draining in-flight requests or releasing leases.
4. **High-Overhead, Non-Canonical Observability & Broken Resource Metrics (`crates/common/src/observability.rs`, `tracing.rs`, `crates/api-server/src/handlers/metrics.rs`):**
   - `observability.rs` uses `prometheus::CounterVec`/`HistogramVec` with dynamic string lookups on raw URL `path` (cardinality bomb) and non-standard names (`rusternetes_api_requests_total`), breaking stock Grafana/Headlamp dashboards.
   - `tracing.rs:105-108` stubs out OTLP export despite linking 6 `opentelemetry*` crates.
   - `handlers/metrics.rs:42-92` persists ephemeral 30s `NodeMetrics` into `/registry/metrics.k8s.io/nodes/` (amplifying Raft/SQLite `fsync`s), while `get_pod_metrics` (`metrics.rs:147-160`) fakes usage from `spec.resources.requests`.
5. **Unbounded Async Stack Frames (`crates/common/src/async_runtime.rs:17-22`):** `Kubelet::sync_pod` (>130 `.await` points) generates a 1.63 MiB debug stack frame, forcing an 8 MiB worker thread stack workaround (`DEFAULT_WORKER_STACK_SIZE`).
6. **Manual, Regression-Prone Conformance Loop (`docs/CONFORMANCE.md`, `scripts/run-conformance.sh:80`):** Reaching 94.1% (415/441) took 160 manual rounds and suffered massive regression cliffs (96% in Round 107 -> 60% in Round 108). Runs also forced `--kube-api-content-type=application/json` due to incomplete Protobuf wire support and failed 4 `EmptyDir` tests due to macOS Docker Desktop bind mounts.

---

## 2. First-Principles Architecture

### 2.1 Optimal Cargo Workspace & Crate Dependency DAG

RustKube replaces the flat 10-crate/god-`common` layout with a strictly acyclic, **4-tier layered DAG** where only `rk-apiserver` touches `rk-storage`. Leaf crates contain pure data/traits with minimal external dependencies so 90% of edits recompile in <3 seconds.

```text
Tier 0 (Pure Types & Traits — zero async runtime, zero HTTP, zero storage)
  rk-types ──► Core/Apps/Batch/RBAC/CRD/Metrics structs + Protobuf/JSON serde
  rk-meta  ──► Label/Field selectors, Quantity math, GVK/GVR, StatusError
  rk-obs   ──► Zero-alloc static metrics registry, canonical K8s metric IDs, tracing init

Tier 1 (Core Primitives — isolated heavy deps, compile in parallel)
  rk-wire      (rk-types, rk-meta)          ──► Wire codec (JSON + K8s Protobuf + Table + Patch/SSA)
  rk-client    (rk-types, rk-meta, rk-wire) ──► ClusterClient trait + InProcess & HTTP/2 mTLS impls + Informer/Reflector + Lease elector
  rk-storage   (rk-meta, rk-obs)            ──► Storage trait + Embedded Raft/fjall, SQLite WAL, external etcd v3
  rk-security  (rk-types, rk-meta)          ──► AuthN (mTLS/JWT/SA), RBAC, CEL/Admission, TLS PKI (rcgen)
  rk-runtime   (rk-types, rk-obs)           ──► Daemonless OCI/libcontainer + CRI v1 client + cgroup v2 stats

Tier 2 (Subsystem Libraries — depend ONLY on rk-client, NEVER rk-storage, except apiserver)
  rk-apiserver  (rk-storage, rk-security, rk-wire, rk-obs) ──► REST/WatchCache/Admission/OpenAPI/Metrics-Aggregator
  rk-scheduler  (rk-client, rk-obs)                        ──► Watch-driven scheduling pipeline & preemption
  rk-controller (rk-client, rk-obs)                        ──► Informer/workqueue controllers (Deployment, RS, STS, DS, Job, GC, EP)
  rk-kubelet    (rk-client, rk-runtime, rk-obs)            ──► Event-driven pod lifecycle, probes, CSI/CNI, cgroup v2 scraper
  rk-proxy      (rk-client, rk-obs)                        ──► nftables/eBPF service data plane

Tier 3 (Binaries & Feature-Gated Assemblies)
  rustkube     ──► Multicall binary (`all-in-one`, `server`, `agent`, `ctl`) via Cargo features
  rk-conformance ──► Test harness, fake-node simulator, tiered e2e runner (dev-only workspace member)
```

**Workspace Compilation & Size Rules:**
- **No `storage` leakage:** Storage backends (`raft`, `sqlite`, `etcd`) exist *only* on `rk-storage` and re-exported once on `rustkube`. `rk-kubelet`, `rk-scheduler`, `rk-controller`, and `rk-proxy` never link `etcd-client`, `rusqlite`, or Raft crates.
- **No `tokio = { features = ["full"] }`:** Each crate selects exact Tokio features (`rt-multi-thread`, `net`, `sync`, `time`, `signal`). Drop unused legacy crates (`warp`, `bollard`, `opentelemetry-jaeger`).
- **Workspace Split Compilation:** `rk-types` splits API groups into submodules behind Cargo features only if needed for tiny edge agents (`rk-proxy` needs `core` + `discovery`, not `apiextensions` or `admission`), while keeping default builds unified to prevent feature-unification thrash.
- **Boxed Async Boundaries:** Enforce `#![deny(clippy::large_futures)]` (threshold 2 KiB) across all crates so `rk-kubelet` and `rk-apiserver` never repeat Rusternetes' 1.6 MiB future stack explosion; Tokio workers stay at default 2 MiB stack.

### 2.2 Transport-Abstracted Wiring: Single-Binary vs. Modular & Converged HA

All control-plane and node components interact exclusively through `rk_client::ClusterClient` (and typed `Informer<T>` built atop it). No component outside `rk-apiserver` may access storage directly.

```rust
#[async_trait]
pub trait ClusterClient: Send + Sync + 'static {
    async fn get(&self, gvr: &Gvr, ns: Option<&str>, name: &str, opts: GetOpts) -> ApiResult<Arc<KubeObject>>;
    async fn list(&self, gvr: &Gvr, ns: Option<&str>, opts: ListOpts) -> ApiResult<ObjectList>;
    async fn watch(&self, gvr: &Gvr, ns: Option<&str>, opts: WatchOpts) -> ApiResult<WatchStream>;
    async fn mutate(&self, req: MutateRequest) -> ApiResult<Arc<KubeObject>>; // Create/Update/Patch/Delete/Subresource
    async fn report_node_metrics(&self, batch: NodeMetricsBatch) -> ApiResult<()>;
}
```

**Two Concrete Transports, One Semantic Pipeline:**
1. **`InProcessClient` (Single-Binary & Converged HA Local Control Plane):** Holds an `Arc<ApiPipeline>` handle directly inside `rk-apiserver`.
   - **Zero HTTP/JSON/Protobuf serialization:** Passes `Arc<KubeObject>` directly into the API server's **exact same** AuthZ (`SystemIdentity` with scoped RBAC — e.g., `system:kube-scheduler`), Mutating/Validating Admission, Schema Validation, Audit, and `WatchCache` layers.
   - **Zero-copy Watch fan-out:** `watch()` subscribes directly to `WatchCache`'s `tokio::sync::broadcast` / ring-buffer stream of immutable `Arc<WatchEvent>` values—eliminating JSON encode+decode per watcher while preserving exact `resourceVersion` and bookmark semantics.
   - **Security invariant preserved:** Even in single-binary mode, admission webhooks, defaulting, ResourceQuotas, and audit trails execute identically to networked clusters.
2. **`Http2MtlsClient` (Remote Workers & Split Control-Plane HA):** Speaks standard Kubernetes HTTP/2 + mTLS (`rustls` + `aws-lc-rs`) with `application/vnd.kubernetes.protobuf` (fallback JSON) to the API server VIP or local APIServer load balancer (K3s-style embedded L4 client-side balancer over Tailscale/LAN peers).

**Three First-Class Deployment Topologies from One Binary (`rustkube`):**

| Topology | Command | Wiring | Storage & Consensus | Leader Election |
|---|---|---|---|---|
| **Edge / Dev Single-Binary** | `rustkube all-in-one` | All 5 components in-process via `InProcessClient` | Embedded SQLite (WAL) or single-node Raft | Bypassed (single static leader token) |
| **Converged 3-Node HA (K3s-style)** | `rustkube server --cluster-init` / `--server https://<server-ip>:6443` | Local `apiserver` + `scheduler` + `controller` via `InProcessClient`; optional local `kubelet` + `proxy` | Embedded 3-node Raft (OpenRaft + local KV) over Tailscale/WireGuard mTLS | `coordination.k8s.io/v1` `Lease` (`kube-scheduler`, `kube-controller-manager`) via `InProcessClient` |
| **Split Control-Plane / Workers** | `rustkube server --disable-agent` + `rustkube agent --server ...` | Control-plane uses `InProcessClient` (or modular `Http2MtlsClient`); workers use `Http2MtlsClient` with `NodeRestriction` | Embedded 3/5-node Raft OR external etcd v3 | `coordination.k8s.io/v1` `Lease` |

**Deterministic Lifecycle & Shutdown:**
- Replace Rusternetes' `sleep(1s)` with typed readiness channels (`watch::Sender<ComponentPhase>`): Storage Ready -> API Listener Bound + WatchCache Warm -> Scheduler/Controllers/Kubelet start.
- Graceful shutdown uses a hierarchical `CancellationToken`: (1) mark `/readyz` 503, (2) voluntarily release `Lease` locks (sub-second failover to peer), (3) drain in-flight HTTP/2 requests (configurable 15s grace), (4) flush Raft WAL/SQLite checkpoint cleanly.

### 2.3 Zero-Allocation Observability & Native `metrics.k8s.io/v1beta1`

Observability must cost <1% CPU and zero heap churn on hot paths while remaining 100% compatible with Prometheus, Grafana, OpenTelemetry collectors, `kubectl top`, HPA, and Headlamp:

- **Zero-Allocation Hot-Path Metrics (`rk-obs`):**
  - Replace dynamic string-keyed `prometheus::CounterVec` with **compile-time bounded enum label tables** backed by contiguous `CachePadded<AtomicU64>` arrays and fixed-bucket log-linear atomic histograms (HDR-style buckets matching K8s SLOs).
  - Recording an API request (`verb`, `group_resource`, `code_class`, `scope`) computes a flat array index and executes a single `fetch_add(1, Ordering::Relaxed)` — **zero allocations, zero locks, zero hash lookups, immune to URL cardinality bombs**.
  - Emit **Kubernetes-canonical metric names** at `/metrics` (streamed into a reusable `BytesMut` scratch buffer in OpenMetrics/Prometheus text format): `apiserver_request_total`, `apiserver_request_duration_seconds`, `apiserver_current_inflight_requests`, `workqueue_depth`, `workqueue_queue_duration_seconds`, `scheduler_scheduling_attempt_duration_seconds`, `kubelet_running_pods`, `etcd_request_duration_seconds`.
- **Native Built-In `metrics.k8s.io/v1beta1` (No Standalone `metrics-server` Required):**
  - `rk-kubelet` reads Linux cgroup v2 `cpu.stat` (`usage_usec`) and `memory.current` / `memory.stat` (`inactive_file` subtracted for accurate working-set bytes) directly via reused `pread` stack buffers (no `sysinfo` full `/proc` scans, no Docker/CRI stats RPC overhead) every 15s into a fixed-size per-node ring buffer (2 samples for delta CPU window).
  - In single-binary/converged mode, `rk-kubelet` pushes compact binary `NodeMetricsBatch` frames to `rk-apiserver`'s **in-memory TTL cache** (`DashMap<NodeName, MetricsSnapshot>`, 60s expiry) — **never written to Raft/etcd/SQLite** (zero disk `fsync` impact). Remote agents push via a lightweight authenticated POST `/apis/internal.rustkube.io/v1/node-metrics` (or kubelet `/stats/summary` scrape fallback for mixed clusters).
  - `rk-apiserver` serves `/apis/metrics.k8s.io/v1beta1/{nodes,pods}` natively with full RBAC, satisfying `kubectl top nodes/pods`, HPA v2, and Headlamp out of the box—saving ~80–120 MiB by eliminating a separate `metrics-server` pod, while still allowing an external `APIService` override if a user installs custom `metrics-server`.
- **Real OpenTelemetry OTLP Export (Feature-Gated, Non-Blocking):**
  - Wire W3C `traceparent` extraction/injection across HTTP/2 and `InProcessClient` spans using `tracing` + `tracing-opentelemetry` with a bounded lock-free ring buffer (`try_send`, drop-on-full with counter) feeding a single background OTLP/gRPC batch exporter (`--otlp-endpoint`). Zero overhead when disabled (compiled out via feature or runtime no-op layer).

### 2.4 Binary Packaging, Build Profiles & Memory Hygiene

- **Single Multicall Release Binary (`rustkube`):** Dispatches by subcommand (`rustkube all-in-one`, `rustkube server`, `rustkube agent`, `rustkube ctl`) or `argv[0]` symlink. Optional Cargo feature subsets (`--no-default-features --features agent-only`) compile a minimal ~12–16 MiB worker-only binary for constrained edge nodes.
- **Release Profile & Allocator:** `opt-level = "z"` (or `"s"` for balanced throughput/size), `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`. Link **`mimalloc`** (or `jemalloc` with `dirty_decay_ms:1000,muzzy_decay_ms:1000`) on Linux musl/glibc to return freed watch/list buffers promptly to the OS and prevent RSS creep.
- **No Unbounded Go-Style Buffers:** Watch caches cap per-resource ring size and share immutable `Arc<Bytes>` pre-serialized JSON/Protobuf payloads across concurrent watchers so 50 watchers on 28 CRDs cost 1x memory, not 50x.

---

## 3. Kubernetes Compatibility, CNCF Conformance & K3s Migration

### 3.1 Stock Ecosystem Compatibility Matrix

| Tool / Integration | Protocol / Contract Required | RustKube Implementation |
|---|---|---|
| **`kubectl` (v1.35+)** | Discovery (`/api`, `/apis`, `/openapi/v3`), Protobuf + JSON, Server-Side Apply, Table format, SPDY/WebSocket `exec`/`port-forward` | Native in `rk-wire` + `rk-apiserver`; Protobuf is first-class, not bypassed |
| **Helm v3** | Secret-backed release storage (`sh.helm.release.v1.*`), CRD installation + wait, OpenAPI schema lookup, dry-run SSA | Full CRD lifecycle + immediate OpenAPI v2/v3 regeneration on CRD mutation |
| **`metrics-server` / HPA / `kubectl top`** | `metrics.k8s.io/v1beta1` `NodeMetrics` & `PodMetrics` | Served natively from in-memory cgroup v2 aggregator (overrideable via `APIService`) |
| **OpenTelemetry Collector** | OTLP/gRPC (`:4317`), W3C `traceparent`, Prometheus `/metrics` scrape, `/stats/summary` | Real batching OTLP exporter + canonical Prometheus metrics + kubelet summary endpoint |
| **Headlamp** | Aggregated discovery, RBAC `SelfSubjectAccessReview`, WebSocket watches, `metrics.k8s.io/v1beta1`, pod logs/exec | Zero custom console required; standard kubeconfig/SA token auth works stock |

### 3.2 Systematic CNCF Conformance Strategy (Zero Regression Cliffs)

To avoid Rusternetes' 160-round manual whack-a-mole and 96%->60% regressions, RustKube embeds conformance into CI from Milestone 1 using a **3-tier automated pyramid** on real Linux cgroup v2 (never macOS bind mounts):

1. **Tier 1 — PR Gate (<90s, every PR):** In-process `rustkube all-in-one` + simulated fake-kubelet running ~60 high-signal API/CRUD/Watch/SSA/CRD/RBAC/Admission/Protobuf contract tests in Rust (`cargo test -p rk-conformance`). Blocks merges immediately on wire or schema regressions.
2. **Tier 2 — Merge-Queue Gate (<12 min, Linux KVM/QEMU or bare-metal Linux runner):** Real 2-node cluster (1 converged server + 1 agent, daemonless OCI runtime + CNI + CoreDNS) executing targeted Kubernetes `e2e.test --ginkgo.focus` suites covering the historically fragile failure buckets identified in Rusternetes `CONFORMANCE.md`: CRD OpenAPI publishing, Service session affinity & endpoints latency, Admission webhooks/CEL, Proxy/Aggregator, InitContainers/PreStop/WebSocket exec, and GC/Finalizers.
3. **Tier 3 — Nightly & Release Gate (~45–60 min):** Official unmodified `sonobuoy run --mode=certified-conformance` (using default **Protobuf** client-go encoding—NO `--kube-api-content-type=application/json` crutch!) against Kubernetes v1.35/v1.37 conformance image. Automated JUnit diffing flags any previously passing test that regresses as a P0 release blocker, with target progression: **M2 ≥ 60% -> M3 ≥ 90% -> M4 100% (all ~441 tests passing across 3 consecutive runs)** for CNCF Certified Kubernetes submission.

### 3.3 K3s (`v1.37.2+k3s1`) Migration & Interop Strategy

Targeting the real 3-node HA K3s baseline (Tailscale mesh, 59 pods, 43 services, 28 CRDs):
- **Phase A — Shadow Validation (`rustkube import-snapshot`):** Offline tool reads a K3s `etcd` snapshot (or `kubectl get --all-namespaces` YAML bundle + CRDs + Secrets), loads it into a local single-binary `rustkube` instance, and runs a diff/dry-run check validating all 28 CRDs, OpenAPI schemas, RBAC rules, and Helm releases.
- **Phase B — Drop-In Tailscale HA Bring-Up:** `rustkube server --advertise-address <tailscale-ip> --tls-san <ts-fqdn> --cluster-init` mirrors K3s's UX (`--token` join flow, automatic PKI bootstrap, embedded Raft over mTLS on port 2380/6443, automatic kubeconfig generation).
- **Phase C — Blue/Green or Rolling Node Cutover:** Because RustKube speaks standard CNI, CSI, and Kubernetes APIs, workloads migrate cleanly via Velero/GitOps (Flux/ArgoCD) or direct `etcd` snapshot import when using `--storage-backend etcd`, with Headlamp and `kubectl` switching contexts seamlessly.

---

## 4. Performance Budget & Expected Gains (vs. 3-Node K3s Baseline)

Measured target workload per node on the 3-node converged HA cluster (59 pods, 43 services, 28 CRDs, embedded consensus over Tailscale):

| Metric | K3s `v1.37.2+k3s1` Baseline (Per Node) | RustKube Target (Per Node) | Primary Engineering Driver |
|---|---|---|---|
| **Control Plane + Agent RSS** | ~2,380 MiB (`k3s server` incl. Go GC + embedded etcd + apiserver/cm/sched/kubelet) | **≤ 180–260 MiB** (~9–13x lower) | No Go GC 2x heap headroom; zero-copy `InProcessClient` & shared `Arc<Bytes>` watch cache; zero-alloc metrics |
| **Container Runtime & Shims RSS (59 pods)** | ~1,400–1,500 MiB (`containerd` + ~18 MiB Go shim × pods) | **≤ 80–140 MiB** (~10–15x lower) | Daemonless Rust OCI supervisor (`libcontainer`) + shared/tiny Rust shim (<1.5 MiB/pod) |
| **Total Cluster Overhead / Node** | **~3.8–3.9 GiB** | **≤ 260–400 MiB** (**>3.4 GiB reclaimed/node**) | Full-stack elimination of Go runtime duplication and `metrics-server` pod |
| **Single-Binary Edge Mode RSS** | ~550–700 MiB (K3s single node idle) | **≤ 45–65 MiB** (idle, SQLite WAL) | Single tokio runtime, `mimalloc`, lazy OpenAPI cache, no `containerd` daemon |
| **Release Binary Size (stripped, x86_64)** | ~75 MiB (`k3s` compressed bundle, ~250 MiB unpacked with containerd/runc) | **≤ 28 MiB** (`rustkube` full) / **≤ 14 MiB** (`agent-only`) | Tiered DAG, no god-crate, `opt-level="z"`, thin LTO, dropped legacy deps |
| **Cold Start to `Node Ready`** | ~12–25s (K3s unpack + embedded etcd + containerd) | **≤ 1.5s** (edge) / **≤ 4s** (3-node Raft) | Native binary (no tarball unpack), deterministic readiness channels |
| **Steady-State `fsync`/sec (idle + metrics)** | High (etcd heartbeats + external `metrics-server` + watch churn) | **≤ 2–5 `fsync`/sec** (batched Raft/WAL) | Ephemeral `metrics.k8s.io` kept strictly in RAM; Lease renewals coalesced |
| **Incremental Dev Rebuild Time** | N/A (Go ~8–15s) / Rusternetes ~45–120s (god `common`) | **≤ 3–6s** (edit in Tier 2 crate) | Strict 4-tier DAG isolates `rk-types` and `rk-storage` |

---

## 5. Risks, Trade-offs & Phased Delivery Milestones

### Key Risks & Mitigations
- **In-Process vs. Networked Behavioral Drift:** If `InProcessClient` skips any middleware that `Http2MtlsClient` runs, bugs will only appear in multi-node HA. *Mitigation:* `InProcessClient` enters `rk-apiserver` at the exact `ApiPipeline` layer (post-TLS/decode, pre-AuthZ/Admission/Validation), and Tier 2 CI always runs a multi-node cluster with remote `Http2MtlsClient` workers.
- **Protobuf Wire Parity Complexity:** Kubernetes `client-go` relies on custom `k8s\x00` envelope + `Unknown` wrapping and exact field numbers. *Mitigation:* Generate `rk-types` Protobuf definitions directly from upstream `k8s.io/api` `.proto` files via `prost-build` in CI and ban `--kube-api-content-type=application/json` in Tier 2/3 conformance runs.
- **Compile-Time & Binary Bloat from 60+ API Types:** Monomorphizing Axum handlers and `serde` derives across 60+ K8s resources bloats LLVM IR and binary size. *Mitigation:* Use a single generic type-erased `ResourceHandler` table driven by `Scheme`/`GvrDescriptor` metadata in `rk-apiserver` (eliminating Rusternetes' 2,693-line manual `router.rs` and per-resource handler boilerplate).
- **In-Memory Metrics Availability on API Failover:** Keeping `metrics.k8s.io` in RAM means a freshly restarted API server lacks metrics for up to 15s until the next kubelet push. *Mitigation:* On startup, API server triggers an immediate on-demand pull from active nodes (or waits 1 scrape cycle), matching upstream `metrics-server` semantics cleanly.

### Phased Delivery Milestones

1. **Milestone 1 — Skeleton & Single-Binary Core (Weeks 1–4):** Establish 4-tier Cargo workspace, `rk-types` (Core/Apps/Coordination/RBAC/CRD), `ClusterClient` (`InProcessClient` + `Http2MtlsClient`), `rustkube all-in-one` with SQLite WAL, `rk-obs` canonical static metrics, and Tier 1 PR conformance gate. *Exit criteria:* `kubectl apply/get/watch` + Helm install nginx works; idle RSS ≤ 65 MiB; rebuild < 5s.
2. **Milestone 2 — Converged 3-Node HA & Native Metrics (Weeks 5–10):** Wire embedded Raft storage, Tailscale-ready `rustkube server --cluster-init/--server`, `Lease`-based leader election, `NodeRestriction` for `rustkube agent`, native cgroup v2 `metrics.k8s.io/v1beta1`, and OTLP batch export. *Exit criteria:* 3-node HA survives single-node kill with <15s leader failover; `kubectl top`, HPA, and Headlamp work stock; Tier 2 conformance ≥ 60%.
3. **Milestone 3 — Full Wire Parity & K3s Workload Validation (Weeks 11–16):** Complete `k8s\x00` Protobuf codec, Server-Side Apply, OpenAPI v2/v3 CRD regeneration, WebSocket/SPDY exec/port-forward, and `rustkube import-snapshot`. *Exit criteria:* Replay exact 59-pod / 43-service / 28-CRD K3s workload within ≤ 400 MiB total node overhead; Tier 3 Sonobuoy ≥ 90%.
4. **Milestone 4 — 100% CNCF Conformance & Production Hardening (Weeks 17–22):** Close remaining e2e edge cases (SessionAffinity, Aggregator, Admission webhooks/CEL, GC, PreStop/InitContainers), run 72-hour chaos/soak test on 3-node HA over Tailscale, and pass 100% of official Sonobuoy `certified-conformance` without flags/workarounds.
