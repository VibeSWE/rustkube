# RustKube — Phased Implementation, Benchmarking & K3s Migration Roadmap

This roadmap turns the 10-track architecture into verifiable, benchmark-gated milestones—explicitly de-risking the hardest technical unknowns first (Phase 0 spikes) and providing a reversible migration path from a 3-node HA K3s cluster (`v1.37.2+k3s1`).

---

## Phase 0: Hardware Spikes & Workspace Skeleton (Weeks 1–2)
Before writing broad Kubernetes API surface, prove the 5 highest-risk assumptions on representative Linux `>= 6.15` / `btrfs` + LUKS / Tailscale hardware:
1. **Storage & NVMe Spike (`reference-node-2`):**
   * Benchmark `openraft` vs `raft-rs` (with parallel leader WAL write + network `AppendEntries`) on 3 nodes over Tailscale (`0.5ms` RTT).
   * Probe `FS_NOCOW_FL` (`chattr +C`) + `O_DIRECT | O_DSYNC` FUA vs `fdatasync` on an encrypted `btrfs`-on-LUKS volume over consumer DRAM-less NVMe under synthetic background I/O + zram pressure. Confirm p95 write latency ≤ 50 ms normal / ≤ 250 ms stressed.
2. **Codegen & Wire Spike (`xtask apigen`):**
   * Generate `rk-api-meta` and `rk-api-core` from pinned upstream K8s `v1.37` OpenAPI v3 + `.proto`. Validate bidirectional `k8s\0` Protobuf compatibility with stock `kubectl` (`prost` vs custom generated codec).
3. **3-Process Runtime Spike (`rustkube-anchor` + `rustkube-rt` + `libcontainer`):**
   * Spawn 26 idle containers on Linux `>= 6.15`, kill `-9` `rustkube-rt`, verify `rustkube-anchor` restores all 26 `pidfd`s & stdio pipes and recovers a missed exit code via `PIDFD_INFO_EXIT`. Measure real RSS vs the 467 MiB Go shim baseline.
4. **Tailscale `hybrid` Proxy Spike:**
   * Verify Aya eBPF `cgroup/connect4` + incremental `nftables` netlink (`rustables`/`nftnl`) with a real Tailscale proxy pod DNATing into a ClusterIP Service and fwmark isolation (`0x4000/0x4000` vs Tailscale `0x80000/0xff0000`).
5. **Workspace & CI Guardrails:**
   * Land the 4-tier Cargo workspace skeleton, `cargo xtask dep-lint`, `#![deny(clippy::large_futures)]`, and the empty `conformance/ledger.toml` ratchet.

---

## Phase 1: Single-Node Vertical Slice — `kubectl apply` to Running Pod (Weeks 3–6)
Deliver a working single-binary `rustkube server --single-node` with zero mocks on the hot path:
* **Storage & API:** Single-voter `rk-raft-store` + `rk-cacher` (CoW B-tree, secondary indexes, `OnceLock<Bytes>` JSON + Protobuf) + `rk-wire` + `rk-ssa` (JSON/Merge/SMP/SSA) + `rk-stream` (real SPDY/3.1 + WebSocket v5).
* **Security:** Auto-bootstrapped local CA, x509 + bound SA JWTs, `ArcSwap<RbacSnapshot>`, `NodeAuthorizer` + `NodeRestriction`, KMS v2 AEAD secrets encryption.
* **Control Loops:** `RkClient::Loopback` + `rk-informer` + `rk-workqueue` + `rk-scheduler` (core Fit/Affinity/Taints/Spread plugins) + core controllers (`Deployment`, `ReplicaSet`, `EndpointSlice`, `Namespace`, `ServiceAccount`, `GC`).
* **Node Plane:** `rk-kubelet` + `rustkube-anchor` + `rustkube-rt` (`EventPleg`, ComposeFS/overlayfs OCI store, CRI logs) + `rk-cni` + `rk-proxy` (`hybrid`) + `rk-mount` (`RESOLVE_BENEATH`, atomic `..data` `tmpfs` projected volumes).
* **Exit Gate:** Stock `kubectl` runs `apply`, `get`, `watch`, `logs -f`, `exec -it`, `port-forward`, and Helm installs a multi-pod chart; RSS ≤ 90 MiB idle; per-pod incremental RAM < 1 MiB.

---

## Phase 2: Full CRD/CEL Ecosystem, CSI & 3-Node HA (Weeks 7–11)
Unlock real-world operator workloads (a representative 28-CRD operator stack: KEDA, Tailscale Operator, Gateway API, SeaweedFS, a log-analytics stack, Headlamp):
* **CRDs & CEL:** `ArcSwap<TypeRegistry>`, fused strict-decode/prune/default/validate `SchemaNode` IR, `rk-cel` differentially verified against `cel-go`, `ValidatingAdmissionPolicy`/`MutatingAdmissionPolicy`, pooled mTLS webhooks, conversion webhooks, and `rk-apf`.
* **Storage & CSI:** Per-volume actor DSW/ASW, `inotify` + `tonic` UDS CSI plugin manager, `WaitForFirstConsumer` + `AttachDetachController`, unmodified SeaweedFS CSI verification, and built-in `local.csi.rustkube.io` (`btrfs` subvolumes/qgroups/reflinks + `rancher.io/local-path` shim).
* **HA Cluster:** 3-voter `rk-raft-store` with `ReadIndex`, chunked zstd snapshots, `Lease`-fenced scheduler/controller leader election, `Remote` HTTP/2 Protobuf mTLS worker join, and built-in `metrics.k8s.io/v1beta1`.
* **Exit Gate:** All 28 CRDs from a K3s snapshot replay cleanly via `rustkube import-snapshot`; 3-node HA survives killing any 1 node or injecting 2s disk stalls on 1 NVMe with p95 write latency ≤ 250 ms; ≥ 70% CNCF Conformance passing on the ratchet ledger.

---

## Phase 3: Conformance Completion & Performance Hardening (Weeks 12–16)
* **Remaining Controllers & Scheduling:** `StatefulSet`, `DaemonSet`, `Job`, `CronJob`, `HPA`, `CSR`, `DefaultPreemption` (PDB-aware), DRA `ResourceSlice`/`ResourceClaim`, KEP-753 native sidecars, KEP-1287 vertical resize, Pod Security Admission, and optional node-local `rk-dns` (Hickory).
* **Differential & Chaos Qualification:**
  * 100% pass on unmodified upstream **Sonobuoy CNCF Conformance** over native `application/vnd.kubernetes.protobuf`.
  * Power-loss / crash-kill tests on `rk-wal`, `rustkube-rt`, `rk-cni`, and `rk-volume-manager`.
  * Full benchmark comparison against the recorded K3s baseline (RSS, per-pod shim RAM, idle alloc churn, PLEG RPCs, API/etcd p50 & p95 latencies).

---

## Phase 4: Reversible K3s → RustKube Migration Playbook (3-Node HA Cluster)
Follow a strictly reversible, staged cutover (avoiding in-place big-bang risk):
1. **Stage 1 — Shadow Import & Validation:** Export the K3s cluster manifests (`kubectl get` / etcd snapshot) and run `rustkube import-snapshot --dry-run` against a test 3-node RustKube VM/LXC cluster to validate all 28 CRDs, 43 Services, Tailscale proxies, KEDA, observability workloads, and SeaweedFS.
2. **Stage 2 — Component Interop Verification:** Because `RkClient::Remote` speaks standard Kubernetes HTTP/2 Protobuf, test `rustkube-scheduler` and `rustkube-controller-manager` against a staging K3s API server (and vice versa) to confirm 100% behavioral parity.
3. **Stage 3 — Fresh-Node Drain & Cutover (Safest Path):** Rather than hacking K3s's embedded flannel join protocol, stand up a fresh RustKube control plane reusing the cluster CA and ServiceAccount signing keys (or migrate node-by-node via backup/restore of stateless workloads + existing `btrfs` local PVs via the `rancher.io/local-path` compat shim and SeaweedFS CSI), keeping the K3s etcd snapshot intact as an instant rollback point until 72h of clean production telemetry passes.
