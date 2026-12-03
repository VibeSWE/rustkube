# RustKube / K3s Baseline Measurement Harness

Zero-dependency Python 3 measurement harness (`measure.py`) for apples-to-apples efficiency benchmarking between **K3s** and **RustKube** per **ADR-019**, **ADR-024**, `docs/architecture/overview.md` (§1), `docs/architecture/10-deployment-conformance-and-ops.md` (§4), and `docs/architecture/memory-and-cache-architecture.md`.

## What It Captures (`schema_version: 1`)

| Category | Source | Captured Fields |
| :--- | :--- | :--- |
| **Per-process RAM (Layer 1)** | `/proc/<pid>/smaps_rollup` (graceful fallback to `/proc/<pid>/status`) | `Pss`, `Pss_Anon`, `Pss_File`, `Pss_Shmem`, `Rss`, `Private_Dirty`, `Private_Clean`, `Shared_Dirty`, `Shared_Clean`, `SwapPss` grouped by role (`control_plane`, `runtime_daemon`, `pod_shim`, `dns`, `aux_system`) |
| **Cgroup v2 RAM (Layer 2, ADR-024)** | `/sys/fs/cgroup/<path>/memory.stat` + `memory.current` | `anon`, `file`, `shmem`, `slab_unreclaimable`, `slab_reclaimable`, `sock`, `pagetables`, `kernel`, `kernel_stack`, `working_set` (hierarchical deduplication avoids parent/child double counting) |
| **Per-pod Shim RAM** | `containerd-shim*` vs `rustkube-anchor`/`rustkube-rt` | `model` (`per_pod_shim` vs `zero_shim`), `shim_process_count`, `per_pod_shim_pss_bytes`, `runtime_daemon_pss_bytes`, `per_pod_runtime_amortized_pss_bytes` |
| **API & etcd/Store Latency** | Prometheus `/metrics` histograms + optional `--probe-url` | `apiserver_request_duration_seconds` (`all` excl. `WATCH`, `writes`, `reads` p50/p95/p99), `etcd_request_duration_seconds` / `rk_store_request_duration_seconds` + WAL fsync p50/p95/p99, HTTP 5xx rate |
| **Allocation Churn** | Go `go_memstats_alloc_bytes_total` or RustKube `rk_alloc_bytes_total` / `/proc` RSS delta | `alloc_bytes_per_sec`, `heap_inuse_bytes`, `goroutines`, `gc_cycles_per_sec`, `rss_delta_bytes_per_sec` |
| **PLEG RPC Rate** | `kubelet_pleg_relist_duration_seconds_count` (or `rk_kubelet_pleg_*`) | `relist_rate_per_sec`, `relist_total`, `relist_p50_ms` / `p95_ms` / `p99_ms` |
| **eBPF Networking RAM** | `bpftool -j map show` | `map_count`, `total_memlock_bytes`, `estimated_bytes`, top maps |
| **CPU, Wakeups & `sched_yield`** | `/proc/<pid>/stat`, `/proc/<pid>/task/*/status`, `/proc/<pid>/task/*/sched`, optional `--probe-sched-yield` | `idle_cpu_percent_of_one_core`, `wakeups_per_sec`, `voluntary_ctxt_switches_per_sec`, `nonvoluntary_ctxt_switches_per_sec`, `sched_yield_count` |

Missing or unprivileged optional probes (`bpftool`, `kubectl`, `smaps_rollup`, cgroup v2 paths, `/proc/<pid>/sched` `nr_yield`) never crash the harness; they record `null` with an explicit `reason`.

---

## Usage

### 1. Single-Shot Capture (K3s or RustKube)

```bash
# K3s node snapshot (uses 2s default rate window for CPU/alloc/PLEG/wakeups)
./tools/baseline-harness/measure.py \
  --target k3s \
  --metrics-url https://127.0.0.1:6443/metrics \
  --metrics-token-file /var/run/secrets/metrics.token \
  --insecure-skip-verify \
  --probe-url https://127.0.0.1:6443/healthz \
  -o k3s-node1.json

# RustKube node snapshot (auto-detects rustkube + rustkube-anchor + rustkube-rt)
./tools/baseline-harness/measure.py \
  --target auto \
  --node-role leader \
  --metrics-url http://127.0.0.1:9090/metrics \
  --fail-on-budget \
  -o rustkube-node1.json
```

### 2. 24-Hour Continuous Capture Mode (O(1) Memory + Checkpointing)

Streams each interval sample as one JSON line to `--samples-out` (`*.samples.jsonl`) while maintaining bounded O(1)-memory streaming summary statistics (`min`, `p50`, `p95`, `p99`, `max`, `mean`) and periodically writing atomic checkpoints to `-o`. Pressing `Ctrl+C` (`SIGINT`) or sending `SIGTERM` flushes the JSONL stream and writes a clean final checkpoint with `"interrupted": true`.

```bash
./tools/baseline-harness/measure.py \
  --target k3s \
  --duration 24h \
  --interval 60s \
  --checkpoint-every 5 \
  --metrics-url https://127.0.0.1:6443/metrics \
  --metrics-token-file /var/run/secrets/metrics.token \
  --insecure-skip-verify \
  -o baseline-k3s-24h.json \
  --samples-out baseline-k3s-24h.samples.jsonl
```

### 3. Merge 3-Node HA Cluster Reports

Combine per-node reports from a 3-node HA cluster into one cluster-wide `schema_version: 1` report evaluated against the 3-node ADR-019 ≤ 96 MiB ceiling:

```bash
./tools/baseline-harness/measure.py \
  --merge node1.json node2.json node3.json \
  -o cluster-3node.json
```

### 4. Diff Two Reports (`--diff`) & ADR-019 / ADR-024 Budget Gates

```bash
# Markdown delta table + ADR-019/ADR-024 pass/fail verdicts to stdout
./tools/baseline-harness/measure.py --diff k3s-cluster.json rustkube-cluster.json

# Machine-readable JSON diff + non-zero exit (code 2) if candidate fails any hard gate
./tools/baseline-harness/measure.py \
  --diff k3s-cluster.json rustkube-cluster.json \
  --diff-format json \
  --fail-on-budget \
  -o diff-k3s-vs-rustkube.json
```

---

## Encoded ADR-019 / ADR-024 Budget Gates

| Gate ID | Reference | Severity | Threshold |
| :--- | :--- | :--- | :--- |
| `adr019_plumbing_pss_hard_ceiling` | ADR-019 / ADR-024 | `hard` | `<= 32 MiB * nodes` (`<= 96 MiB` for 3-node HA) |
| `adr019_plumbing_pss_target` | ADR-019 | `target` | `<= 30.5 MiB` leader / `<= 25.0 MiB` follower / `<= 80.5 MiB` 3-node |
| `adr016_warm_text_pss_file` | ADR-016 / ADR-024 | `target` | `<= 8.0 MiB * nodes` control-plane `Pss_File` |
| `adr007_per_pod_shim_ram` | ADR-007 / Overview §1 | `hard` | `<= 64 KiB/pod` (`0` for RustKube zero-shim) |
| `adr024_ebpf_kernel_net_ram` | ADR-023 / ADR-024 | `hard` | `<= 2.0 MiB * nodes` via `bpftool map show` |
| `adr024_sched_yield_zero` | ADR-024 | `hard` | `== 0` |
| `adr024_idle_wakeups_rate` | ADR-022 / ADR-024 | `hard` | `< 6.0 * nodes` wakeups/sec |
| `track10_idle_cpu_percent` | Track 10 §4 | `hard` | `< 3.0%` of 1 core |
| `overview_alloc_churn_v2_target` | Overview §1 | `target` | `<= 100 KiB/s` |
| `overview_pleg_steady_state` | Overview §1 / ADR-007 | `hard` | `<= 0.01 RPC/s` (steady-state EventPLEG = 0) |
| `overview_api_write_p95_normal` | Overview §1 | `hard` | `<= 50 ms` |
| `overview_etcd_p95_normal` | Overview §1 | `hard` | `<= 50 ms` |

---

## Testing

```bash
python3 -m unittest discover -s tools/baseline-harness -v
```

> **Homelab Safety (Protocol Rule 7):** Do not run experimental captures or active probes against production K3s clusters before backup/restore drills pass; validate changes on ephemeral Linux sandboxes first.
