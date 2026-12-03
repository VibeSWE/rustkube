# Track 10: Workspace Topology, Single-Binary vs. HA, Observability & Conformance

*Synthesized from [neon-4.md](tracks/10-deployment-conformance-and-ops/neon-4.md), [fable-5.2.md](tracks/10-deployment-conformance-and-ops/fable-5.2.md), and [astra-6.2.md](tracks/10-deployment-conformance-and-ops/astra-6.2.md).*

---

## 1. Lessons from Rusternetes (`rusternetes/Cargo.toml`, `crates/rusternetes`)

| Rusternetes Defect | Location | Consequence | RustKube Fix |
| :--- | :--- | :--- | :--- |
| Monolithic 14.8k-LOC `common` crate depending on `etcd-client`, `reqwest`, `prometheus`, `rcgen` | `crates/common/` | Editing any helper rebuilds all 10 crates; kubelet links CEL & etcd | **Zero `common` crate**; strict 4-tier DAG enforced by CI (`cargo-deny` / dep lint) |
| Storage features (`sqlite`/`redis`/`redb`) threaded through 6 crates | `crates/rusternetes/Cargo.toml` | Changing storage recompiles scheduler/controllers/kubelet | Features exist **only** on leaf backend crates and final binary |
| Workspace-wide `tokio = { features = ["full"] }` + 8 MiB worker thread stacks for 1.6 MiB `sync_pod` future | `Cargo.toml`, `async_runtime.rs` | Binary bloat and wasted stack memory | Minimal per-crate Tokio features + `#![deny(clippy::large_futures)]` |
| `main.rs` hands raw `Arc<StorageBackend>` to all components & skips auth by default | `crates/rusternetes/src/main.rs` | Single-binary bypasses RBAC/admission; insecure default | Single `RkClient` (`Loopback`/`Remote`); local CA + scoped kubeconfig on boot #1 |
| `run-conformance.sh:80` forces JSON, patches DNS/labels, dropped 96%→60% across rounds | `scripts/run-conformance.sh`, `CONFORMANCE.md` | Hidden regressions & Protobuf blind spots | **Per-PR conformance ratchet ledger** + native Protobuf Sonobuoy runs |

---

## 2. First-Principles Architecture

### 2.1 Strict 4-Tier Cargo Workspace DAG (Zero `common` Crate)
```text
Tier 0 (Pure Data & Contracts — zero async/IO, <1s rebuild):
  rk-metrics           (atomic static counters/histograms, zero deps)
  rk-api-meta          (ObjectMeta, Quantity, LabelSelector, Revision)
  rk-api-{core,apps,batch,networking,rbac,storage,coordination,...}
  rk-dyndoc · rk-schema · rk-cel
  rk-client-api        (RkClient trait, WatchEvent, Error, Identity)
  rk-store-api         (KvStore trait, TxnRequest, Revision)

Tier 1 (Leaf Engines — independent parallel compilation):
  rk-wal · rk-mvcc · rk-raft-store       (Track 01)
  rk-wire · rk-ssa · rk-stream · rk-cacher (Track 02)
  rk-authn · rk-authz · rk-admission · rk-crypto · rk-apf (Track 04)
  rk-informer · rk-workqueue             (Track 06)
  rk-mount · rk-projected · rk-csi-node · rk-csi-local (Track 09)
  rk-cni · rk-proxy-model · rk-proxy-ebpf · rk-proxy-nft · rk-dns (Track 08)
  rustkube-oci · rustkube-cri-client     (Track 07)

Tier 2 (Subsystem Services — depend ONLY on rk-client-api, NEVER rk-store-*):
  rk-apiserver         (ONLY Tier-2 crate permitted to depend on rk-store-*)
  rk-scheduler         (Track 05)
  rk-controller-manager (Track 06)
  rk-kubelet           (Track 07)
  rk-proxy             (Track 08)

Tier 3 (Binaries & Tooling):
  rustkube             (multicall: server | agent | ctl | migrate | check)
  rustkube-anchor      (tiny static subreaper/FD-store)
  rustkube-rt          (single-threaded container supervisor + rustkube-launch)
  xtask                (apigen, conformance-ratchet, dep-graph-lint)
```
*A CI check (`cargo xtask dep-lint`) rejects any PR where `rk-scheduler`, `rk-controller-manager`, `rk-kubelet`, or `rk-proxy` transitively imports `rk-store-*`.*

### 2.2 One Operation Pipeline, Two Transports (`RkClient`)
```rust
pub enum RkClient {
    /// Converged HA / single-binary: shares Arc<K> directly from rk-cacher,
    /// skips TLS/HTTP/serde, STILL runs AuthN(identity) -> AuthZ -> Admission -> Validation -> Audit.
    Loopback(Arc<ApiPipeline>),
    /// Split worker / external interop: HTTP/2 mTLS + k8s Protobuf.
    Remote(Http2MtlsClient),
}
```
* **Deployment Profiles (identical API semantics across all three):**
  1. **Single-Binary Edge/Dev (`rustkube server --single-node`):** 1-voter Raft WAL + API + Scheduler + Controllers + Agent (`Loopback`), local auto-bootstrapped CA + admin kubeconfig.
  2. **Converged 3-Node HA (`rustkube server --cluster-init` / `--join`):** Identical topology to a typical 3-node HA K3s cluster over Tailscale—embedded 3-voter Raft, `Loopback` for local control loops, `Lease` leader election for scheduler/controllers, and `Remote` mTLS for any non-server worker nodes.
  3. **Split Production HA:** Dedicated `rustkube server --disable-agent` control-plane nodes + `rustkube agent` worker nodes over `Remote` HTTP/2 Protobuf mTLS (allowing stock Go K8s components to be swapped in 1-by-1 for debugging or migration!).

### 2.3 Zero-Allocation Observability & Built-In `metrics.k8s.io/v1beta1`
* **`rk-metrics`:** Dependency-free crate using **sparse, on-first-observation non-cumulative `AtomicU32` histogram buckets** (single atomic increment per observation; prefix-summed at scrape) and **per-worker packed 8-byte `AtomicU64` counters** (superseding `CachePadded<AtomicU64>` per ADR-018/ADR-020), streamed through a **16 KiB zero-alloc `/metrics` buffer** while emitting **upstream Kubernetes canonical Prometheus metric names** (`apiserver_request_duration_seconds`, `etcd_request_duration_seconds`, `scheduler_scheduling_attempt_duration_seconds`, `kubelet_pleg_relist_duration_seconds`) so existing Prometheus/OTel dashboards and alerts work unmodified.
* **Non-Blocking OTLP:** Optional bounded ring-buffer OTLP/HTTP-Protobuf exporter over bare `hyper` 1.x (no `tonic`/`opentelemetry-sdk` in default binary; drops spans on backpressure rather than stalling requests).
* **Native In-Memory Resource Metrics (`metrics.k8s.io/v1beta1`):** `rk-kubelet` scrapes Linux cgroup v2 (`cpu.stat`, `memory.current - inactive_file`) on demand via a single `cgroup_dirfd` + 4 KiB stack scanner (no background cAdvisor ring) to serve `/metrics/resource` & `/stats/summary`; `rk-apiserver` aggregates node samples into an in-memory TTL ring buffer (zero Raft/WAL writes!) so `kubectl top`, HPA, and Headlamp work out of the box without a standalone `metrics-server` pod—while automatically yielding if a user installs an `APIService` for stock `metrics-server`.

---

## 3. CNCF Conformance Strategy & Anti-Regression Ratchet (ADR-012 / ADR-024)
1. **Tier 1 — PR Fast Gate (< 90s):** Unit tests, `cargo xtask dep-lint` (enforcing single `ring` crypto and banning `tonic`/`rayon`/`hickory`/`serde_json::preserve_order` from core daemon), differential tests (SSA/SMP vs golden `kube-apiserver` traces, `rk-cel` vs `cel-go`, scheduler incremental indexes vs full-scan oracle), binary size budget check (**≤ 14–16 MiB full / ≤ 8 MiB agent-only** per ADR-016/ADR-020).
2. **Tier 2 — Merge Gate (< 12 min, Linux KVM):** Real Linux kernel tests (`openat2(RESOLVE_BENEATH)`, `PIDFD_INFO_EXIT`, `btrfs` `FS_NOCOW_FL` + `squota`, Aya eBPF `SK_STORAGE` + concatenated `nftables`, CNI 1.1, targeted K8s e2e), plus dual-layer **ADR-024 efficiency gates** (`smaps_rollup` PSS ≤ 96 MiB 3-node hard ceiling / ~58–70 MiB target, cgroup v2 `memory.stat` kernel/shmem/slab accounting, `bpftool map show` ≤ 2 MiB/node, `sched_yield == 0`, idle wakeups `< 6/s`).
3. **Tier 3 — Per-PR Conformance Ratchet & Nightly Sonobuoy:** Checked-in `conformance/ledger.toml` listing every upstream CNCF Conformance test (`pass | pending`). CI runs unmodified upstream `sonobuoy` / `e2e.test` using **native `application/vnd.kubernetes.protobuf`** (never forcing JSON!) and **fails any PR that regresses a passing test**. Immutable run artifacts archived per candidate.

---

## 4. End-to-End Cluster Resource Budget (vs. Reference 3-Node K3s Baseline)

*All RustKube numbers are unmeasured acceptance targets to be verified on a 3-node reference cluster during Phase 1–4 benchmarking:*

| Component (3-Node HA Cluster, 59 Pods) | Measured K3s Baseline | RustKube Target (3 Nodes Total) | Projected Savings |
| :--- | :--- | :--- | :--- |
| Control-plane + kubelet + proxy (`k3s server` × 3) | **2.38 GiB** (680 / 730 / 1,026 MiB) | **≤ 450–540 MiB** (≤ 150–180 MiB/node) | **~1.85–1.93 GiB** |
| Runtime daemons (`containerd` × 3) | **~390 MiB** (129 MiB/node) | **~30 MiB** (`anchor` + `rustkube-rt` × 3) | **~360 MiB** |
| Per-pod shims (59 × `containerd-shim-runc-v2`) | **~1.06 GiB** (18 MiB/pod) | **≤ 6–30 MiB** (0 shim processes) | **~1.03 GiB** |
| Auxiliary system pods (`metrics-server`, `local-path`) | **~100 MiB** (incl. shims) | **0 MiB** (built-in native) | **~100 MiB** |
| **Total Cluster K8s Plumbing RAM** | **~3.93 GiB** | **≤ 500–600 MiB** (conservative cap ≤ 1.2 GiB) | **~3.3 GiB reclaimed (~85%)** |
| Idle Allocation Churn (3 nodes) | **13.1 MB/s** | **< 0.5 MB/s** | **> 95% reduction** |
| Idle Control-Plane CPU (3 nodes) | **~14.6% of 1 core** | **< 3% of 1 core** | **~5× reduction** |

---

## 5. 3-Model Comparison Notes
* Unanimous agreement on eliminating the `common` god-crate, enforcing storage isolation via CI lints, closed-enum `Loopback`/`Remote` transport preserving full AuthZ/Admission/Audit, zero-alloc canonical metrics, and unmodified Protobuf Sonobuoy qualification.
* Adopted Fable 5.2's **per-PR conformance ratchet ledger** and reversible K3s cutover sequence; adopted Neon 4's `#![deny(clippy::large_futures)]` + 4-tier DAG + native in-memory `metrics.k8s.io`; adopted Astra 6.2's conservative upper-bound HA qualification gate (1.20 GiB hard ceiling) and zero-trust auto-CA boot default.
