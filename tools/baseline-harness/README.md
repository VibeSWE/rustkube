# RustKube / K3s Baseline Measurement Harness

Zero-dependency Python 3 measurement harness (`measure.py`) for apples-to-apples efficiency benchmarking between **K3s** and **RustKube** per **ADR-019**, **ADR-024**, `docs/architecture/overview.md` (§1), `docs/architecture/10-deployment-conformance-and-ops.md` (§4), and `docs/architecture/memory-and-cache-architecture.md`.

## What It Captures (`schema_version: 1`)

| Category | Source | Captured Fields |
| :--- | :--- | :--- |
| **Per-process RAM (Layer 1)** | `/proc/<pid>/smaps_rollup` (graceful fallback to `/proc/<pid>/status`, flagged via `pss_approximate` / `pss_missing_processes`) | `Pss`, `Pss_Anon`, `Pss_File`, `Pss_Shmem`, `Rss`, `Private_Dirty`, `Private_Clean`, `Shared_Dirty`, `Shared_Clean`, `SwapPss` grouped by role (`control_plane`, `runtime_daemon`, `pod_shim`, `dns`, `aux_system`) + `total_plumbing_excl_dns_pss_bytes` & `rustkube_memory_bytes` (aligned with `rk-metrics`). Raw `cmdline` arguments are **never** serialized into JSON reports. |
| **Cgroup v2 RAM (Layer 2, ADR-024)** | `/sys/fs/cgroup/<path>/memory.stat` + `memory.current` | `anon`, `file`, `shmem`, `slab_unreclaimable`, `slab_reclaimable`, `sock`, `pagetables`, `kernel`, `kernel_stack`, `working_set` (hierarchical deduplication avoids parent/child double counting; required ADR-024 fields are gated in `evaluate_budgets`) |
| **Per-pod Shim RAM** | `containerd-shim*` vs `rustkube-anchor`/`rustkube-rt` | `model` (`per_pod_shim` vs `zero_shim`), `shim_process_count`, `per_pod_shim_pss_bytes` (strictly node-local denominator: `--pod-count` > `kubelet_running_pods` > `kubectl --field-selector spec.nodeName=<node>` > local shim count; never cluster-wide pod count), `runtime_daemon_pss_bytes`, `per_pod_runtime_amortized_pss_bytes` |
| **API & etcd/Store Latency** | Prometheus `/metrics` histograms (per-series reset-safe diffing + `+Inf` fallback) + optional `--probe-url` | `apiserver_request_duration_seconds` (`all` excl. `WATCH`, `writes`, `reads` p50/p95/p99), `etcd_request_duration_seconds` / `rk_store_request_duration_seconds` + WAL fsync p50/p95/p99, plus `latency.etcd_mutations`: the same histogram restricted to committed-mutation `operation` labels (`create`/`update`/`delete`/`txn`, with the per-operation counts seen), the like-for-like storage row of `compare_baseline` (kube-apiserver also times etcd reads, RustKube only commits), HTTP 5xx rate. URL `user:pass@` credentials are stripped before recording in reports/warnings. |
| **Allocation Churn** | Go `go_memstats_alloc_bytes_total` or RustKube `rustkube_alloc_bytes_total` / `rk_alloc_bytes_total` (`rustkube_memory_bytes` + diagnostic `/proc` RSS/PSS delta) | `alloc_bytes_per_sec` (real allocator counters only — `/proc` RSS delta is never gated as allocation churn), `heap_inuse_bytes`, `goroutines`, `gc_cycles_per_sec`, `rss_delta_bytes_per_sec`, `rustkube_memory_bytes` |
| **PLEG RPC Rate** | `kubelet_pleg_relist_duration_seconds_count` / `rk_kubelet_pleg_*` or CRI inventory `kubelet_runtime_operations_total` | `source` & `source_kind` (`relist` vs `cri_inventory_rpc`), `relist_rate_per_sec`, `relist_total`, `relist_p50_ms` / `p95_ms` / `p99_ms`, `cri_inventory_rpc_rate_per_sec` |
| **eBPF Networking RAM** | `bpftool -j map show` | `map_count`, `total_memlock_bytes`, `estimated_bytes`, per-node `max_node_memlock_bytes` in HA merges, top maps |
| **CPU, Wakeups & `sched_yield`** | `/proc/<pid>/stat`, `/proc/<pid>/task/*/status`, `/proc/<pid>/task/*/sched` (`se.statistics.nr_wakeups` / `nr_yield`), optional `--probe-sched-yield` (single-shot & continuous) | `idle_cpu_percent_of_one_core`, `wakeups_per_sec` & `wakeups_source` (`proc_sched_nr_wakeups` vs `voluntary_switches_proxy`), `voluntary_ctxt_switches_per_sec`, `nonvoluntary_ctxt_switches_per_sec`, `sched_yield_count` |

Missing or unprivileged optional probes (`bpftool`, `kubectl`, `smaps_rollup`, cgroup v2 paths, `/proc/<pid>/sched` `nr_yield` / `nr_wakeups`, bad TLS cert paths) never crash the harness; they record `null` with an explicit `reason`. Under `--fail-on-budget`, hard gates require real measurements (`skipped_hard_gates == 0`) unless `--allow-skips` is explicitly passed, and empty captures (`process_count == 0` or `detected == "unknown"`) always fail.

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

Streams each interval sample as one JSON line to `--samples-out` (`*.samples.jsonl`, truncated per run and `fsync`ed for crash durability) while maintaining strictly bounded O(1)-memory streaming summary statistics (`<= 2,048` log-linear bins; `min`, `p50`, `p95`, `p99`, `max`, `mean`) and periodically writing atomic `fsync`ed checkpoints to `-o`. Pressing `Ctrl+C` (`SIGINT`) or sending `SIGTERM` flushes and `fsync`s the JSONL stream (including any interrupted-before-first-tick sample) and writes a clean final checkpoint with `"interrupted": true`; a second `SIGINT` restores `SIG_DFL` for immediate exit.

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

Combine distinct per-node reports from a 3-node HA cluster into one cluster-wide `schema_version: 1` report evaluated against the 3-node ADR-019 ≤ 96 MiB ceiling and per-node ADR-024 eBPF ≤ 2.0 MiB/node ceiling. Duplicate node hostnames are rejected unless `--allow-duplicate-nodes` is explicitly passed; merged `node_count` always equals `len(reports)`.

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
| `capture_target_valid` | ADR-019 / ADR-024 | `hard` | `process_count >= 1`, `core_process_count >= 1`, `detected in ("k3s", "rustkube")` |
| `adr019_plumbing_pss_hard_ceiling` | ADR-019 / ADR-024 | `hard` | `<= 32 MiB * nodes` (`<= 96 MiB` for 3-node HA), core plumbing excl. external stock CoreDNS/`aux_system`, requires exact `smaps_rollup` reads |
| `adr019_plumbing_pss_target` | ADR-019 | `target` | `<= 29.0 MiB` leader / `<= 23.5 MiB` follower / `<= 76.0 MiB` 3-node core (`<= 80.5 MiB` with integrated `rk-dns` via `adr019_plumbing_with_rk_dns_pss_target`) |
| `adr024_cgroup_v2_coverage` | ADR-024 | `hard` | All 6 required cgroup v2 `memory.stat` fields (`anon`, `file`, `shmem`, `slab_unreclaimable`, `sock`, `pagetables`) captured |
| `adr016_warm_text_pss_file` | ADR-016 / ADR-024 | `target` | `<= 8.0 MiB * nodes` control-plane `Pss_File` |
| `adr007_per_pod_shim_ram` | ADR-007 / Overview §1 | `hard` | `<= 64 KiB/pod` (`0` for RustKube zero-shim) |
| `adr024_ebpf_kernel_net_ram` | ADR-023 / ADR-024 | `hard` | `<= 2.0 MiB/node` on **each individual node** via `bpftool map show` |
| `adr024_sched_yield_zero` | ADR-024 | `hard` | `== 0` |
| `adr024_idle_wakeups_rate` | ADR-022 / ADR-024 | `hard` | `< 6.0 * nodes` wakeups/sec (requires real `se.statistics.nr_wakeups`; never gated on `voluntary_switches_proxy`) |
| `track10_idle_cpu_percent` | Track 10 §4 | `hard` | `< 3.0%` of 1 core |
| `overview_alloc_churn_v2_target` | Overview §1 | `target` | `<= 100 KiB/s` (real allocator counters only) |
| `overview_pleg_steady_state` | Overview §1 / ADR-007 | `hard` | `<= 0.01 RPC/s` (steady-state EventPLEG = 0) |
| `overview_api_write_p95_normal` | Overview §1 | `hard` | `<= 50 ms` (requires real API write observations; never falls back to all-request p95) |
| `overview_etcd_p95_normal` | Overview §1 | `hard` | `<= 50 ms` |

---

## Testing

```bash
python3 -m unittest discover -s tools/baseline-harness -v
```

> **Homelab Safety (Protocol Rule 7):** Do not run experimental captures or active probes against production K3s clusters before backup/restore drills pass; validate changes on ephemeral Linux sandboxes first.
