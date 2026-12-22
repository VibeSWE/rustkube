#!/usr/bin/env python3
"""Unit, contract and mutation tests for tools/bench-vs-k3s-baseline/compare_baseline.py.

Everything is offline: baseline/target reports are synthetic fixtures pushed through the
real `tools/baseline-harness/measure.py` (`merge_node_reports`, `main` capture against a
fake /proc) so the schema contract is the harness's own, never a hand-copied one.
Only `self.assert*` is used (no bare `assert`), so `python3 -O` / `-OO` run the same checks.
"""

from __future__ import annotations

import ast
import contextlib
import copy
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
from typing import Any, Callable, Dict, List, Optional, Tuple

TOOL_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = TOOL_DIR.parent.parent
HARNESS_DIR = REPO_ROOT / "tools" / "baseline-harness"
GRAPH_YAML = REPO_ROOT / "docs" / "build-graph" / "graph.yaml"
SCRIPT = TOOL_DIR / "compare_baseline.py"

sys.path.insert(0, str(TOOL_DIR))
import compare_baseline as cb  # noqa: E402

measure = cb.measure
MIB = measure.MIB
KIB = measure.KIB

NODE_NAMES = ("bench-node-a", "bench-node-b", "bench-node-c")


# ---------------------------------------------------------------------------
# Fixtures (shape identical to tools/baseline-harness/test_measure.py reports)
# ---------------------------------------------------------------------------


def _role(count: int, pss: int, anon: int, file_b: int, rss: int, pdirty: int) -> Dict[str, int]:
    return {"count": count, "pss_bytes": pss, "pss_anon_bytes": anon, "pss_file_bytes": file_b,
            "rss_bytes": rss, "private_dirty_bytes": pdirty}


def _zero_role() -> Dict[str, int]:
    return _role(0, 0, 0, 0, 0, 0)


def _lat(p50: float, p95: float, p99: float, count: int, rate: float) -> Dict[str, Any]:
    return {"p50_ms": p50, "p95_ms": p95, "p99_ms": p99, "count": count, "rate_per_sec": rate}


def node_report(target: str, hostname: str, *, cp_pss: int, rt_pss: int, shim_count: int,
                shim_pss_each: int, pods: int, api_all: Dict[str, Any], api_writes: Dict[str, Any],
                api_reads: Dict[str, Any], etcd: Tuple[float, float, float], idle_cpu: float,
                wakeups: float, cpu_count: int = 4, mem_total: int = 16 * 1024 * MIB,
                duration: float = 86400.0, version: str = "") -> Dict[str, Any]:
    shim_total = shim_count * shim_pss_each
    core = cp_pss + rt_pss + shim_total
    # core RSS == sum of the included by_role RSS (control plane + runtime + shims; Astra R4 P1-4)
    core_rss = (cp_pss + cp_pss // 20) + rt_pss + shim_total
    return sync_paired({
        "schema_version": 1,
        "harness_version": measure.HARNESS_VERSION,
        "captured_at_utc": "2026-12-05T23:58:00Z",
        "mode": "continuous",
        "target": {"requested": target, "detected": target, "version": version or None,
                   "version_source": "metrics", "node_role": "single", "node_count": 1},
        "host": {"hostname": hostname, "kernel": "6.12.0", "arch": "x86_64", "cpu_count": cpu_count,
                 "mem_total_bytes": mem_total, "cgroup_version": "v2"},
        "capture": {"started_at_utc": "2026-12-04T23:58:00Z", "ended_at_utc": "2026-12-05T23:58:00Z",
                    "duration_requested_sec": duration, "duration_actual_sec": duration,
                    "interval_sec": 60.0, "sample_count": 1440, "interrupted": False,
                    "samples_jsonl_path": None},
        "summary": {
            "memory_process": {
                "process_count": 2 + shim_count, "core_process_count": 2 + shim_count,
                "smaps_rollup_processes": 2 + shim_count, "pss_approximate": False,
                "pss_approximate_processes": 0, "pss_missing_processes": 0,
                "total_plumbing_pss_bytes": core, "total_plumbing_rss_bytes": core_rss,
                "total_plumbing_pss_anon_bytes": core * 3 // 4, "total_plumbing_pss_file_bytes": core // 4,
                "total_plumbing_private_dirty_bytes": core * 2 // 3,
                "total_plumbing_excl_dns_pss_bytes": core, "total_plumbing_excl_dns_rss_bytes": core_rss,
                "rk_dns_pss_bytes": 0, "external_dns_pss_bytes": 0,
                "total_plumbing_with_rk_dns_pss_bytes": core,
                "rustkube_memory_bytes": cp_pss // 2 if target == "rustkube" else None,
                "rustkube_memory_by_subsystem": {},
                "by_role": {
                    "control_plane": _role(1, cp_pss, cp_pss * 3 // 4, cp_pss // 4, cp_pss + cp_pss // 20, cp_pss // 2),
                    "runtime_daemon": _role(1, rt_pss, rt_pss // 2, rt_pss // 2, rt_pss, rt_pss // 2),
                    "pod_shim": _role(shim_count, shim_total, shim_total * 3 // 4, shim_total // 4, shim_total,
                                      shim_total // 2),
                    "dns": _zero_role(), "aux_system": _zero_role(), "other": _zero_role(),
                },
            },
            "memory_cgroup_v2": {
                "available": True, "reason": None, "cgroup_count": 1,
                "memory_current_bytes": core, "working_set_bytes": core, "anon_bytes": core * 3 // 4,
                "file_bytes": core // 4, "shmem_bytes": 0, "slab_unreclaimable_bytes": MIB,
                "slab_reclaimable_bytes": 64 * KIB, "sock_bytes": 64 * KIB, "pagetables_bytes": 128 * KIB,
                "kernel_bytes": 1200 * KIB, "kernel_stack_bytes": 128 * KIB,
            },
            "shim_accounting": {
                "model": "zero_shim" if (target == "rustkube" and shim_count == 0) else "per_pod_shim",
                "pod_count": pods, "pod_count_source": "metrics_kubelet_running_pods", "pod_count_node_name": None,
                "shim_process_count": shim_count, "shim_total_pss_bytes": shim_total,
                "shim_total_rss_bytes": shim_total, "shim_total_private_dirty_bytes": shim_total // 2,
                "per_pod_shim_pss_bytes": round(shim_total / pods, 2) if pods else None,
                "per_pod_shim_rss_bytes": round(shim_total / pods, 2) if pods else None,
                "runtime_daemon_process_count": 1, "runtime_daemon_pss_bytes": rt_pss,
                "runtime_daemon_rss_bytes": rt_pss,
                "per_pod_runtime_amortized_pss_bytes": round(rt_pss / pods, 2) if pods else None,
            },
            "latency": {
                "api": {"available": True, "reason": None, "window": "delta", "all": api_all,
                        "writes": api_writes, "reads": api_reads, "error_5xx_count": 0,
                        "error_5xx_rate_per_sec": 0.0},
                "etcd": {"available": True, "reason": None, "window": "delta",
                         "metric_name": "etcd_request_duration_seconds" if target == "k3s"
                         else "rk_store_request_duration_seconds",
                         "p50_ms": etcd[0], "p95_ms": etcd[1], "p99_ms": etcd[2], "count": 5000,
                         "rate_per_sec": 10.0, "wal_fsync": None},
                "etcd_mutations": {"available": True, "reason": None, "window": "delta",
                                   "metric_name": "etcd_request_duration_seconds",
                                   "ops_included": ["create", "update", "delete", "txn"],
                                   "ops_seen": {"create": 2000, "update": 3000},
                                   "p50_ms": etcd[0], "p95_ms": etcd[1], "p99_ms": etcd[2], "count": 5000,
                                   "rate_per_sec": 10.0},
                "synthetic_probe": {"available": False, "reason": "no --probe-url configured", "url": None,
                                    "p50_ms": None, "p95_ms": None, "p99_ms": None, "samples": 0, "errors": 0},
            },
            "alloc_churn": {"available": True, "reason": None, "source": "x", "alloc_bytes_per_sec": 50 * KIB,
                            "alloc_bytes_total": 1, "heap_inuse_bytes": 1, "heap_alloc_bytes": None,
                            "goroutines": None, "gc_cycles_per_sec": 0.0, "rss_delta_bytes_per_sec": 0.0,
                            "pss_delta_bytes_per_sec": 0.0, "rustkube_memory_bytes": None,
                            "rustkube_memory_by_subsystem": {}},
            "pleg": {"available": True, "reason": None, "source": "kubelet_pleg_relist", "source_kind": "relist",
                     "metric_name": "kubelet_pleg_relist_duration_seconds_count", "relist_total": 0,
                     "relist_rate_per_sec": 0.0, "relist_p50_ms": None, "relist_p95_ms": None,
                     "relist_p99_ms": None, "cri_inventory_rpc_rate_per_sec": None},
            "ebpf_networking": {"available": True, "reason": None, "map_count": 1,
                                "total_memlock_bytes": 512 * KIB, "estimated_bytes": 512 * KIB, "maps": []},
            "cpu_and_scheduling": {"idle_cpu_percent_of_one_core": idle_cpu, "wakeups_per_sec": wakeups,
                                   "wakeups_source": "proc_sched_nr_wakeups",
                                   "voluntary_ctxt_switches_per_sec": 2.0,
                                   "nonvoluntary_ctxt_switches_per_sec": 0.0, "sched_yield_count": 0,
                                   "sched_yield_rate_per_sec": 0.0, "sched_yield_source": "proc_sched",
                                   "sched_yield_reason": None, "total_threads": 4, "total_open_fds": 12},
        },
        "timeseries_stats": {},
        "processes": [],
        "cgroups": [],
        "warnings": [],
    })


def _ts_stat(v: Optional[float]) -> Dict[str, Any]:
    return {"count": 0 if v is None else 1440, "min": v, "p50": v, "p95": v, "p99": v, "max": v, "mean": v,
            "exact": True}


def sync_paired(node: Dict[str, Any]) -> Dict[str, Any]:
    """Record the summary's per-pod shares as the capture's paired per-interval medians, exactly as measure.py
    does for a continuous capture (`timeseries_stats.<field>.p50`, Astra R6 P1-1). Every fixture helper that
    sets a per-pod share means "this node's paired median is X", so it calls this after the change."""
    sh = node["summary"]["shim_accounting"]
    ts = node.setdefault("timeseries_stats", {})
    for field in cb.PAIRED_PER_POD_FIELDS:
        v = sh.get(field)
        ok = isinstance(v, (int, float)) and not isinstance(v, bool) and v == v and abs(v) != float("inf")
        ts[field] = _ts_stat(float(v) if ok else None)
    return node


def k3s_node(hostname: str, **kw: Any) -> Dict[str, Any]:
    # Mirrors the recorded baseline's shape: ~786 MB control plane/node, ~11.2 MB per pod shim,
    # ~173 MB runtime daemons/node, API p50 5.4 / p95 23.7 / p99 89 ms, writes p95 24.6 ms.
    args: Dict[str, Any] = dict(
        cp_pss=786 * MIB, rt_pss=173 * MIB, shim_count=23, shim_pss_each=11 * MIB + 200 * KIB, pods=23,
        api_all=_lat(5.4, 23.7, 89.0, 400_000, 4.6), api_writes=_lat(6.0, 24.6, 8200.0, 60_000, 0.7),
        api_reads=_lat(5.0, 20.0, 60.0, 340_000, 3.9), etcd=(2.0, 30.0, 4000.0), idle_cpu=7.5, wakeups=900.0,
        version="v1.37.2+k3s1",
    )
    args.update(kw)
    return node_report("k3s", hostname, **args)


def rk_node(hostname: str, **kw: Any) -> Dict[str, Any]:
    args: Dict[str, Any] = dict(
        cp_pss=24 * MIB, rt_pss=2 * MIB, shim_count=0, shim_pss_each=0, pods=23,
        api_all=_lat(4.0, 12.0, 20.0, 400_000, 4.6), api_writes=_lat(5.0, 14.0, 22.0, 60_000, 0.7),
        api_reads=_lat(3.0, 8.0, 12.0, 340_000, 3.9), etcd=(1.0, 4.0, 9.0), idle_cpu=0.5, wakeups=1.0,
        version="v1.37.4-rustkube",
    )
    args.update(kw)
    return node_report("rustkube", hostname, **args)


def merged(nodes: List[Dict[str, Any]]) -> Dict[str, Any]:
    return measure.merge_node_reports(nodes, allow_duplicate_nodes=False, allow_skips=False)


def k3s_cluster(**kw: Any) -> Dict[str, Any]:
    return merged([k3s_node(n, **kw) for n in NODE_NAMES])


def rk_cluster(**kw: Any) -> Dict[str, Any]:
    return merged([rk_node(n, **kw) for n in NODE_NAMES])


def rk_nodes(**kw: Any) -> List[Dict[str, Any]]:
    return [rk_node(n, **kw) for n in NODE_NAMES]


def rk_cluster_per_pod(rt_pp: float) -> Dict[str, Any]:
    """Merged candidate whose every node reports the paired per-pod runtime share `rt_pp` (median of its own
    per-interval runtime PSS / pod-count ratios), independent of its final runtime PSS and pod count."""
    nodes = rk_nodes()
    for node in nodes:
        node["summary"]["shim_accounting"]["per_pod_runtime_amortized_pss_bytes"] = rt_pp
        sync_paired(node)
    return merged(nodes)


def rk_shim_cluster(shim_each: int) -> Dict[str, Any]:
    """Merged candidate with ONE real per-pod shim (shim_each bytes) per node: per-node paired shim share
    shim_each / 23 pods on top of the ~89 KiB runtime share."""
    return merged([rk_node(n, shim_count=1, shim_pss_each=shim_each) for n in NODE_NAMES])


def merged_allow_dups(hosts: Tuple[str, ...]) -> Dict[str, Any]:
    """Harness merge with its duplicate/empty-identity guard switched off (forged-cluster fixture)."""
    return measure.merge_node_reports([rk_node(h) for h in hosts], allow_duplicate_nodes=True, allow_skips=False)


def rk_single_labeled_3node() -> Dict[str, Any]:
    """Astra R1 P1-1 repro: ONE local capture run with `--cluster-nodes 3 --node-role cluster`."""
    rep = rk_node(NODE_NAMES[0])
    rep["target"]["node_count"] = 3
    rep["target"]["node_role"] = "cluster"
    return rep


def rk_single_forged_cluster_fields() -> Dict[str, Any]:
    """A single-node capture that also forges every merged-cluster identity field except `mode`."""
    rep = rk_single_labeled_3node()
    rep["merged_nodes"] = list(NODE_NAMES)
    rep["host"]["hostname"] = ",".join(NODE_NAMES)
    return rep


def node_with(idx: int, path: Tuple[str, ...], value: Any) -> List[Dict[str, Any]]:
    nodes = rk_nodes()
    set_path(nodes[idx], path, value)
    return nodes


_DEFAULT_BASE = object()


def cli_report(mod: Any, *, nodes: Optional[List[Any]] = None, rk_report: Any = None,
               live: bool = False, extra: Tuple[str, ...] = (), base: Any = _DEFAULT_BASE,
               base_nodes: Optional[List[Any]] = None) -> Dict[str, Any]:
    """Run `mod.main` end-to-end on temp files; a usage error becomes {"verdict": "EXIT<code>"}.

    `base=None` omits `--baseline-report`; `base_nodes` adds `--baseline-node-report` per entry.
    """
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)

        def w(name: str, obj: Any) -> str:
            p = root / name
            p.write_text(json.dumps(obj), encoding="utf-8")
            return str(p)

        argv: List[str] = []
        if base is not None:
            argv += ["--baseline-report", w("k3s.json", k3s_cluster() if base is _DEFAULT_BASE else base)]
        for i, n in enumerate(base_nodes or []):
            argv += ["--baseline-node-report", w(f"k3s-node{i}.json", n)]
        if rk_report is not None:
            argv += ["--rustkube-report", w("rk.json", rk_report)]
        for i, n in enumerate(nodes or []):
            argv += ["--rustkube-node-report", w(f"node{i}.json", n)]
        if live:
            argv += ["--bin-dir", str(root / "no-such-bin"), "--kubeconfig", w("kubeconfig", {})]
        else:
            argv += ["--server-version-json", w("version.json", RK_VERSION)]
        out = root / "out.json"
        argv += [*extra, "--report-out", str(out), "--quiet"]
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                mod.main(argv)
        except SystemExit as exc:
            return {"verdict": f"EXIT{exc.code}"}
        return json.loads(out.read_text(encoding="utf-8"))


RK_VERSION = {
    "clientVersion": {"gitVersion": "v1.37.3", "gitCommit": "abc123", "compiler": "gc"},
    "serverVersion": {"major": "1", "minor": "37", "gitVersion": "v1.37.4", "gitCommit": "rustkube",
                      "gitTreeState": "clean", "goVersion": "rustc", "compiler": "rustc",
                      "platform": "linux/amd64"},
}
K3S_VERSION = {"serverVersion": {"gitVersion": "v1.37.2+k3s1", "gitCommit": "0123456789abcdef",
                                 "compiler": "gc", "goVersion": "go1.25.1"}}


def run_compare(baseline: Any, candidate: Any, version: Any = None, **kw: Any) -> Dict[str, Any]:
    return cb.compare(baseline, candidate, cb.verify_rustkube_identity(RK_VERSION if version is None else version),
                      **kw)


def gate(rep: Dict[str, Any], gid: str) -> Dict[str, Any]:
    return next(g for g in rep["exit_criteria"] if g["id"] == gid)


def metric(rep: Dict[str, Any], mid: str) -> Dict[str, Any]:
    return next(m for m in rep["metrics"] if m["id"] == mid)


def set_path(obj: Dict[str, Any], path: Tuple[str, ...], value: Any) -> Dict[str, Any]:
    cur = obj
    for k in path[:-1]:
        cur = cur[k]
    cur[path[-1]] = value
    return obj


def del_path(obj: Dict[str, Any], path: Tuple[str, ...]) -> Dict[str, Any]:
    cur = obj
    for k in path[:-1]:
        cur = cur[k]
    del cur[path[-1]]
    return obj


# ---------------------------------------------------------------------------
# Behavioral scenario table (shared by the unit tests and the mutation checks)
# ---------------------------------------------------------------------------


def _cand_with(path: Tuple[str, ...], value: Any) -> Dict[str, Any]:
    return set_path(rk_cluster(), ("summary",) + path, value)


def _cand_nodes_with(path: Tuple[str, ...], value: Any) -> Dict[str, Any]:
    """Merged candidate whose EVERY node observed `value` at summary `path` (a merged latency percentile must
    be the worst node's own percentile, Astra R6 P1-4, so it is never forged on the merged summary)."""
    nodes = rk_nodes()
    for node in nodes:
        set_path(node, ("summary",) + path, value)
    return merged(nodes)


def scenarios() -> List[Tuple[str, Callable[[Any], Dict[str, Any]], str, Optional[Tuple[str, str]]]]:
    """(name, fn(module) -> report, expected verdict, optional (item id, expected status))."""
    ident = RK_VERSION
    pss_ok = 384 * MIB
    # per-node runtime PSS so that cluster runtime / pods lands exactly on the per-pod limit
    pods_total = 3 * 23

    def c(mod: Any, base: Any, cand: Any, version: Any = ident, **kw: Any) -> Dict[str, Any]:
        return mod.compare(base, cand, mod.verify_rustkube_identity(version), **kw)

    return [
        ("pass", lambda m: c(m, k3s_cluster(), rk_cluster()), "PASS", None),
        ("pss_over_384", lambda m: c(m, k3s_cluster(), _cand_with(
            ("memory_process", "total_plumbing_excl_dns_pss_bytes"), pss_ok + 1)), "FAIL",
         ("bench_3node_pss_hard_gate", "FAIL")),
        # 3 x (126 MiB control plane + 2 MiB runtime) == 384 MiB exactly, with consistent per-role PSS/RSS.
        ("pss_exactly_384", lambda m: c(m, k3s_cluster(), merged(
            [rk_node(n, cp_pss=pss_ok // 3 - 2 * MIB) for n in NODE_NAMES])), "PASS",
         ("bench_3node_pss_hard_gate", "PASS")),
        ("pss_single_node", lambda m: c(m, k3s_node("bench-node-a"), rk_node("bench-node-a")), "FAIL",
         ("bench_3node_pss_hard_gate", "FAIL")),
        ("pss_zero", lambda m: c(m, k3s_cluster(), _cand_with(
            ("memory_process", "total_plumbing_excl_dns_pss_bytes"), 0)), "FAIL",
         ("bench_3node_pss_hard_gate", "FAIL")),
        ("write_p95_exactly_50", lambda m: c(m, k3s_cluster(), _cand_nodes_with(
            ("latency", "api", "writes", "p95_ms"), 50.0), metric_threshold_free=True), "PASS",
         ("bench_api_write_p95_normal", "PASS")),
        ("write_p95_over_50", lambda m: c(m, k3s_cluster(), _cand_with(
            ("latency", "api", "writes", "p95_ms"), 50.001), metric_threshold_free=True), "FAIL",
         ("bench_api_write_p95_normal", "FAIL")),
        ("write_zero_samples", lambda m: c(m, k3s_cluster(), _cand_with(
            ("latency", "api", "writes", "count"), 0)), "FAIL", ("bench_api_write_p95_normal", "FAIL")),
        ("api_unavailable", lambda m: c(m, k3s_cluster(), _cand_with(
            ("latency", "api", "available"), False)), "FAIL", ("bench_api_write_p95_normal", "FAIL")),
        ("per_pod_exactly_1mib", lambda m: c(m, k3s_cluster(), rk_cluster_per_pod(float(MIB))), "FAIL",
         ("bench_per_pod_overhead", "FAIL")),
        ("per_pod_just_under", lambda m: c(m, k3s_cluster(), rk_cluster_per_pod(float(MIB) - 1.0)), "PASS",
         ("bench_per_pod_overhead", "PASS")),
        # a merged scalar that contradicts the per-node paired ratios is never trusted (Astra R5 P1-1)
        ("per_pod_merged_scalar_contradicts_nodes", lambda m: c(m, k3s_cluster(), _cand_with(
            ("shim_accounting", "per_pod_runtime_amortized_pss_bytes"), float(MIB) - 1.0)), "FAIL",
         ("bench_per_pod_overhead", "FAIL")),
        # the shim share counts on single-node captures and on the merged worst node alike
        ("per_pod_single_node_shim_counts", lambda m: c(m, k3s_cluster(), sync_paired(set_path(rk_node(
            NODE_NAMES[0]), ("summary", "shim_accounting", "per_pod_shim_pss_bytes"), float(MIB)))), "FAIL",
         ("bench_per_pod_overhead", "FAIL")),
        ("per_pod_merged_worst_node_shim_counts", lambda m: c(m, k3s_cluster(), rk_shim_cluster(22 * MIB)),
         "FAIL", ("bench_per_pod_overhead", "FAIL")),
        ("per_pod_zero_pods", lambda m: c(m, k3s_cluster(), _cand_with(
            ("shim_accounting", "pod_count"), 0)), "FAIL", ("bench_per_pod_overhead", "FAIL")),
        ("per_pod_shim_counts", lambda m: c(m, k3s_cluster(), _cand_with(
            ("shim_accounting", "per_pod_shim_pss_bytes"), float(MIB))), "FAIL",
         ("bench_per_pod_overhead", "FAIL")),
        ("nan_required", lambda m: c(m, k3s_cluster(), _cand_with(
            ("latency", "api", "reads", "p95_ms"), float("nan"))), "FAIL", ("api_read_p95_ms", "FAIL")),
        ("inf_required", lambda m: c(m, k3s_cluster(), _cand_with(
            ("latency", "api", "all", "p99_ms"), float("inf"))), "FAIL", ("api_all_p99_ms", "FAIL")),
        ("negative_required", lambda m: c(m, k3s_cluster(), _cand_with(
            ("memory_process", "total_plumbing_excl_dns_rss_bytes"), -1)), "FAIL",
         ("core_plumbing_rss_mib", "FAIL")),
        ("missing_required", lambda m: c(m, k3s_cluster(), del_path(rk_cluster(), (
            "summary", "latency", "api", "reads", "p50_ms"))), "FAIL", ("api_read_p50_ms", "FAIL")),
        ("missing_in_baseline", lambda m: c(m, del_path(k3s_cluster(), (
            "summary", "memory_process", "by_role", "control_plane", "pss_bytes")), rk_cluster()), "FAIL",
         ("control_plane_pss_mib", "FAIL")),
        ("zero_sample_reads", lambda m: c(m, k3s_cluster(), _cand_with(
            ("latency", "api", "reads", "count"), 0)), "FAIL", ("api_read_p99_ms", "FAIL")),
        ("zero_sample_capture", lambda m: c(m, k3s_cluster(), set_path(rk_cluster(), (
            "capture", "sample_count"), 0)), "FAIL", None),
        ("regression_read_p99", lambda m: c(m, k3s_cluster(), _cand_with(
            ("latency", "api", "reads", "p99_ms"), 66.01)), "FAIL", ("api_read_p99_ms", "FAIL")),
        ("regression_within_threshold", lambda m: c(m, k3s_cluster(), _cand_nodes_with(
            ("latency", "api", "reads", "p99_ms"), 66.0)), "PASS", ("api_read_p99_ms", "PASS")),
        ("advisory_missing_ok", lambda m: c(m, k3s_cluster(), set_path(rk_cluster(), (
            "summary", "latency", "etcd_mutations", "p99_ms"), None)), "PASS", ("etcd_p99_ms", "SKIP")),
        # The all-operation latency.etcd is NOT compared (it mixes K3s reads with RustKube commits).
        ("etcd_all_ops_not_compared", lambda m: c(m, k3s_cluster(), _cand_nodes_with(
            ("latency", "etcd", "p99_ms"), 9000.0)), "PASS", ("etcd_p99_ms", "PASS")),
        ("etcd_mutation_regression_fails", lambda m: c(m, k3s_cluster(), _cand_nodes_with(
            ("latency", "etcd_mutations", "p99_ms"), 9000.0)), "FAIL", ("etcd_p99_ms", "FAIL")),
        ("advisory_nan_fails", lambda m: c(m, k3s_cluster(), _cand_with(
            ("cpu_and_scheduling", "wakeups_per_sec"), float("nan"))), "FAIL", ("wakeups_per_sec", "FAIL")),
        ("advisory_regression_fails", lambda m: c(m, k3s_cluster(), _cand_with(
            ("cpu_and_scheduling", "idle_cpu_percent_of_one_core"), 30.0)), "FAIL", ("idle_cpu_pct", "FAIL")),
        ("identity_k3s", lambda m: c(m, k3s_cluster(), rk_cluster(), version=K3S_VERSION), "FAIL", None),
        ("identity_missing", lambda m: c(m, k3s_cluster(), rk_cluster(), version={"clientVersion": {}}), "FAIL",
         None),
        ("identity_half_rustc", lambda m: c(m, k3s_cluster(), rk_cluster(), version={
            "serverVersion": {"compiler": "rustc", "gitCommit": "deadbeef"}}), "FAIL", None),
        ("candidate_is_k3s", lambda m: c(m, k3s_cluster(), k3s_cluster()), "FAIL", None),
        ("baseline_is_rustkube", lambda m: c(m, rk_cluster(), rk_cluster()), "FAIL", None),
        ("schema_v2", lambda m: c(m, k3s_cluster(), set_path(rk_cluster(), ("schema_version",), 2)), "FAIL", None),
        ("identity_wrong_compiler", lambda m: c(m, k3s_cluster(), rk_cluster(), version={
            "serverVersion": {"compiler": "gc", "gitCommit": "rustkube"}}), "FAIL", None),
        ("inf_baseline", lambda m: c(m, set_path(k3s_cluster(), ("summary", "latency", "api", "all", "p99_ms"),
                                                 float("inf")), rk_cluster()), "FAIL", ("api_all_p99_ms", "FAIL")),
        ("bool_required", lambda m: c(m, k3s_cluster(), _cand_with(
            ("memory_process", "total_plumbing_excl_dns_rss_bytes"), True)), "FAIL",
         ("core_plumbing_rss_mib", "FAIL")),
        ("baseline_topology_mismatch", lambda m: c(m, set_path(k3s_cluster(), ("target", "node_count"), 2),
                                                   rk_cluster()), "FAIL", None),
        ("approx_pss", lambda m: c(m, k3s_cluster(), set_path(rk_cluster(), (
            "summary", "memory_process", "pss_approximate"), True)), "FAIL", None),
        ("hw_mismatch_warns_only", lambda m: c(m, k3s_cluster(), merged(
            [rk_node(n, cpu_count=8, mem_total=64 * 1024 * MIB) for n in NODE_NAMES])), "PASS", None),
        ("hw_mismatch_strict", lambda m: c(m, k3s_cluster(), merged(
            [rk_node(n, cpu_count=8) for n in NODE_NAMES]), fail_on_parity_warnings=True), "FAIL", None),
        ("pods_per_node_and_rate_ok", lambda m: c(m, k3s_cluster(), rk_cluster(), tolerance_pct=0.0), "PASS",
         None),
        ("threshold_override", lambda m: c(m, k3s_cluster(), _cand_nodes_with(
            ("latency", "api", "reads", "p99_ms"), 100.0), overrides={"api_read_p99_ms": 70.0}), "PASS",
         ("api_read_p99_ms", "PASS")),
        ("pods_per_runtime_total", lambda m: c(m, k3s_cluster(), merged(
            [rk_node(n, rt_pss=MIB * pods_total // 3) for n in NODE_NAMES])), "FAIL",
         ("bench_per_pod_overhead", "FAIL")),
        # --- Astra R1 P1-1: 3 distinct, corroborated node captures before the 3-node PSS gate ---
        ("p1_1_single_capture_labeled_3node", lambda m: c(m, k3s_cluster(), rk_single_labeled_3node()), "FAIL",
         ("bench_3node_pss_hard_gate", "FAIL")),
        ("p1_1_single_capture_forged_fields", lambda m: c(m, k3s_cluster(), rk_single_forged_cluster_fields()),
         "FAIL", ("bench_3node_pss_hard_gate", "FAIL")),
        ("p1_1_two_node_merge", lambda m: c(m, k3s_cluster(), merged([rk_node(n) for n in NODE_NAMES[:2]])),
         "FAIL", ("bench_3node_pss_hard_gate", "FAIL")),
        ("p1_1_duplicate_identities", lambda m: c(m, k3s_cluster(), merged_allow_dups(
            (NODE_NAMES[0], NODE_NAMES[0], NODE_NAMES[1]))), "FAIL", ("bench_3node_pss_hard_gate", "FAIL")),
        ("p1_1_empty_identity", lambda m: c(m, k3s_cluster(), merged_allow_dups(
            ("", NODE_NAMES[1], NODE_NAMES[2]))), "FAIL", ("bench_3node_pss_hard_gate", "FAIL")),
        ("p1_1_hostname_uncorroborated", lambda m: c(m, k3s_cluster(), set_path(
            rk_cluster(), ("merged_nodes",), ["forged-x", "forged-y", "forged-z"])), "FAIL",
         ("bench_3node_pss_hard_gate", "FAIL")),
        ("p1_1_node_count_uncorroborated", lambda m: c(m, k3s_cluster(), set_path(
            rk_cluster(), ("target", "node_count"), 4)), "FAIL", ("bench_3node_pss_hard_gate", "FAIL")),
        # --- Astra R1 P1-2: control-plane PSS must be matched (> 0) ---
        ("p1_2_control_plane_pss_zero", lambda m: c(m, k3s_cluster(), _cand_with(
            ("memory_process", "by_role", "control_plane", "pss_bytes"), 0)), "FAIL", None),
        ("p1_2_runtime_only_nodes", lambda m: cli_report(m, nodes=[rk_node(n, cp_pss=0) for n in NODE_NAMES]),
         "FAIL", None),
        # --- Astra R1 P1-3: every node validated BEFORE merging (CLI path) ---
        ("p1_3_cli_valid_nodes_pass", lambda m: cli_report(m, nodes=rk_nodes()), "PASS",
         ("bench_3node_pss_hard_gate", "PASS")),
        ("p1_3_node_zero_writes_null_p95", lambda m: cli_report(m, nodes=_zero_write_node_set()), "FAIL", None),
        ("p1_3_node_zero_capture_samples", lambda m: cli_report(m, nodes=node_with(
            2, ("capture", "sample_count"), 0)), "FAIL", None),
        ("p1_3_node_api_unavailable", lambda m: cli_report(m, nodes=node_with(
            0, ("summary", "latency", "api", "available"), False)), "FAIL", None),
        ("p1_3_node_nan_read_p99", lambda m: cli_report(m, nodes=node_with(
            1, ("summary", "latency", "api", "reads", "p99_ms"), float("nan"))), "FAIL", None),
        ("p1_3_node_cp_pss_zero", lambda m: cli_report(m, nodes=node_with(
            2, ("summary", "memory_process", "by_role", "control_plane", "pss_bytes"), 0)), "FAIL", None),
        ("p1_3_premerged_report_rejected", lambda m: cli_report(m, rk_report=rk_cluster()), "FAIL", None),
        ("p1_3_single_report_labeled_3node", lambda m: cli_report(m, rk_report=rk_single_labeled_3node()),
         "FAIL", ("bench_3node_pss_hard_gate", "FAIL")),
        # --- Astra R1 P1-4: --measure-arg allowlist (usage error, exit 2) ---
        ("p1_4_measure_arg_cluster_nodes", lambda m: cli_report(
            m, live=True, extra=("--measure-arg=--cluster-nodes=3",)), "EXIT2", None),
        ("p1_4_measure_arg_kubeconfig", lambda m: cli_report(
            m, live=True, extra=("--measure-arg=--kubeconfig=/tmp/other",)), "EXIT2", None),
        ("p1_4_measure_arg_merge", lambda m: cli_report(
            m, live=True, extra=("--measure-arg=--merge",)), "EXIT2", None),
        ("p1_4_measure_arg_positional", lambda m: cli_report(
            m, live=True, extra=("--measure-arg=evil.json",)), "EXIT2", None),
        ("p1_4_measure_arg_abbrev_output", lambda m: cli_report(
            m, live=True, extra=("--measure-arg=--out=/tmp/x.json",)), "EXIT2", None),
        ("p1_4_measure_arg_allowed_reaches_live", lambda m: cli_report(
            m, live=True, extra=("--measure-arg=--metrics-url=http://127.0.0.1:1/metrics",
                                 "--measure-arg=--no-kubectl")), "FAIL", None),
    ] + astra_r2_scenarios() + astra_r3_scenarios() + astra_r4_scenarios() + astra_r5_scenarios() \
        + astra_r6_scenarios() + astra_r7_scenarios()


# ---------------------------------------------------------------------------
# Astra R2 P1 repro fixtures
# ---------------------------------------------------------------------------


def r2_per_pod_nodes(rt_pss: int = 2 * MIB) -> List[Dict[str, Any]]:
    """3 nodes, 1 pod each: cluster per-pod overhead = rt_pss (2 MiB -> 2,048 KiB/pod FAIL)."""
    return [rk_node(n, rt_pss=rt_pss, pods=1) for n in NODE_NAMES]


def r2_cli_override_pods(source: str = "cli_override") -> List[Dict[str, Any]]:
    """Astra R2 P1-1 repro: `--measure-arg=--pod-count=67` on node a -> 69 pods -> 89.04 KiB/pod."""
    nodes = r2_per_pod_nodes()
    sh = nodes[0]["summary"]["shim_accounting"]
    sh.update(pod_count=67, pod_count_source=source,
              per_pod_runtime_amortized_pss_bytes=round(2 * MIB / 67, 2), per_pod_shim_pss_bytes=0.0)
    sync_paired(nodes[0])
    return nodes


def r2_scoped(idx: int, source: str, node_name: Any) -> List[Dict[str, Any]]:
    nodes = rk_nodes()
    sh = nodes[idx]["summary"]["shim_accounting"]
    sh["pod_count_source"] = source
    sh["pod_count_node_name"] = node_name
    return nodes


def r2_same_short_label() -> List[Dict[str, Any]]:
    """Distinct FQDN hostnames whose node-local pod scope (short label) is the same node."""
    return [rk_node(h) for h in ("bench-node-a.zone-1", "bench-node-a.zone-2", "bench-node-c")]


def r2_shim(idx: int, field: str, value: Any, nodes: Optional[List[Dict[str, Any]]] = None,
            delete: bool = False) -> List[Dict[str, Any]]:
    nodes = rk_nodes() if nodes is None else nodes
    path = ("summary", "shim_accounting", field)
    if delete:
        del_path(nodes[idx], path)
    else:
        set_path(nodes[idx], path, value)
    if field.startswith("per_pod_"):
        sync_paired(nodes[idx])
    return nodes


def r2_negative_runtime_peer() -> List[Dict[str, Any]]:
    """Astra R2 P1-2 repro: peer runtime_daemon_pss_bytes = -2 MiB -> 682.67 KiB/pod."""
    return r2_shim(2, "runtime_daemon_pss_bytes", -2 * MIB, r2_per_pod_nodes())


def r2_null_pod_peer() -> List[Dict[str, Any]]:
    """Astra R2 P1-2 repro: peer with null pod count and null amortized runtime PSS."""
    nodes = r2_per_pod_nodes(rt_pss=MIB * 6 // 10)
    sh = nodes[2]["summary"]["shim_accounting"]
    sh.update(pod_count=None, per_pod_runtime_amortized_pss_bytes=None, per_pod_shim_pss_bytes=None)
    return nodes


def r2_runtime_mirror_zeroed() -> List[Dict[str, Any]]:
    """shim_accounting hides a peer's runtime PSS that by_role still reports (1.2 MiB -> 0.8 MiB/pod)."""
    nodes = r2_per_pod_nodes(rt_pss=MIB * 12 // 10)
    return r2_shim(2, "runtime_daemon_pss_bytes", 0, nodes)


def r2_core_nodes(excl: Optional[Any] = None, idx: int = 2) -> List[Dict[str, Any]]:
    """Astra R2 P1-3 repro: 130 MiB control plane + 2 MiB runtime per node = 396 MiB (FAIL)."""
    nodes = [rk_node(n, cp_pss=130 * MIB) for n in NODE_NAMES]
    if excl is not None:
        set_path(nodes[idx], ("summary", "memory_process", "total_plumbing_excl_dns_pss_bytes"), excl)
    return nodes


def r2_core_role(idx: int, role: str, pss: Any = None, delete: bool = False) -> List[Dict[str, Any]]:
    nodes = rk_nodes()
    if delete:
        del_path(nodes[idx], ("summary", "memory_process", "by_role", role))
    else:
        set_path(nodes[idx], ("summary", "memory_process", "by_role", role, "pss_bytes"), pss)
    return nodes


def r2_dns_counted_outside_core() -> List[Dict[str, Any]]:
    """Positive control: DNS/aux PSS is recorded in by_role but excluded from core PSS."""
    nodes = rk_nodes()
    for n in nodes:
        mem = n["summary"]["memory_process"]
        mem["by_role"]["dns"] = _role(1, 5 * MIB, 4 * MIB, MIB, 5 * MIB, 4 * MIB)
        mem["by_role"]["aux_system"] = _role(1, 3 * MIB, 2 * MIB, MIB, 3 * MIB, 2 * MIB)
        mem["total_plumbing_pss_bytes"] += 8 * MIB
        mem["process_count"] += 2
    return nodes


def k3s_single_host_labeled_3node() -> Dict[str, Any]:
    """Astra R2 P1-4 repro: ONE K3s host captured with --node-role cluster --cluster-nodes 3."""
    rep = k3s_node(NODE_NAMES[0])
    rep["target"]["node_count"] = 3
    rep["target"]["node_role"] = "cluster"
    return rep


def k3s_single_host_forged_cluster_fields() -> Dict[str, Any]:
    rep = k3s_single_host_labeled_3node()
    rep["merged_nodes"] = list(NODE_NAMES)
    rep["host"]["hostname"] = ",".join(NODE_NAMES)
    return rep


def k3s_merged_with(hosts: Tuple[str, ...], node_count: Optional[int] = None) -> Dict[str, Any]:
    rep = measure.merge_node_reports([k3s_node(h) for h in hosts], allow_duplicate_nodes=True, allow_skips=False)
    if node_count is not None:
        rep["target"]["node_count"] = node_count
    return rep


def k3s_cluster_with_cli_override_node() -> Dict[str, Any]:
    nodes = [k3s_node(n) for n in NODE_NAMES]
    nodes[1]["summary"]["shim_accounting"]["pod_count_source"] = "cli_override"
    return merged(nodes)


def astra_r2_scenarios() -> List[Tuple[str, Callable[[Any], Dict[str, Any]], str, Optional[Tuple[str, str]]]]:
    def c(mod: Any, base: Any, cand: Any) -> Dict[str, Any]:
        return mod.compare(base, cand, mod.verify_rustkube_identity(RK_VERSION))

    def n(mod: Any, nodes: List[Dict[str, Any]]) -> Dict[str, Any]:
        return cli_report(mod, nodes=nodes)

    pp, pss = "bench_per_pod_overhead", "bench_3node_pss_hard_gate"
    return [
        # --- P1-1: live arguments / imported pod counts can never override the per-pod denominator ---
        ("r2_p1_1_control_2048kib_fails", lambda m: n(m, r2_per_pod_nodes()), "FAIL", (pp, "FAIL")),
        ("r2_p1_1_measure_arg_pod_count", lambda m: cli_report(
            m, live=True, extra=("--measure-arg=--pod-count=67",)), "EXIT2", None),
        ("r2_p1_1_measure_arg_node_name", lambda m: cli_report(
            m, live=True, extra=("--measure-arg=--node-name=bench-node-b",)), "EXIT2", None),
        ("r2_p1_1_node_cli_override", lambda m: n(m, r2_cli_override_pods()), "FAIL", None),
        ("r2_p1_1_candidate_cli_override", lambda m: c(m, k3s_cluster(), set_path(
            rk_cluster(), ("summary", "shim_accounting", "pod_count_source"), "cli_override")), "FAIL", None),
        ("r2_p1_1_baseline_node_cli_override", lambda m: c(m, k3s_cluster_with_cli_override_node(),
                                                          rk_cluster()), "FAIL", None),
        ("r2_p1_1_node_unknown_pod_source", lambda m: n(m, r2_scoped(1, None, None)), "FAIL", None),
        ("r2_p1_1_node_scoped_to_peer", lambda m: n(m, r2_scoped(1, "kubectl_node_scoped", NODE_NAMES[0])),
         "FAIL", None),
        ("r2_p1_1_node_scoped_to_foreign_node", lambda m: n(m, r2_scoped(1, "kubectl_node_scoped",
                                                                         "bench-node-z")), "FAIL", None),
        ("r2_p1_1_metrics_scoped_to_foreign_node", lambda m: n(m, r2_scoped(
            2, "metrics_kubelet_running_pods", "bench-node-z")), "FAIL", None),
        ("r2_p1_1_kubectl_scoped_without_name", lambda m: n(m, r2_scoped(0, "kubectl_node_scoped", None)),
         "FAIL", None),
        ("r2_p1_1_scope_provenance_missing", lambda m: n(m, r2_shim(0, "pod_count_node_name", None,
                                                                    delete=True)), "FAIL", None),
        ("r2_p1_1_same_short_label_double_count", lambda m: n(m, r2_same_short_label()), "FAIL", None),
        ("r2_p1_1_kubectl_scoped_to_self_ok", lambda m: n(m, r2_scoped(
            1, "kubectl_node_scoped", NODE_NAMES[1].upper())), "PASS", (pp, "PASS")),
        # --- P1-2: every node's raw shim/runtime/pod-count inputs validated before aggregation ---
        ("r2_p1_2_negative_runtime_peer", lambda m: n(m, r2_negative_runtime_peer()), "FAIL", None),
        ("r2_p1_2_null_pod_count_peer", lambda m: n(m, r2_null_pod_peer()), "FAIL", None),
        ("r2_p1_2_runtime_hidden_from_shim_accounting", lambda m: n(m, r2_runtime_mirror_zeroed()), "FAIL",
         None),
        ("r2_p1_2_null_amortized_with_pods", lambda m: n(m, r2_shim(
            1, "per_pod_runtime_amortized_pss_bytes", None)), "FAIL", None),
        ("r2_p1_2_bool_pod_count", lambda m: n(m, r2_shim(1, "pod_count", True)), "FAIL", None),
        ("r2_p1_2_fractional_pod_count", lambda m: n(m, r2_shim(1, "pod_count", 22.5)), "FAIL", None),
        # (R2 allowed a 0-pod peer by amortizing its runtime PSS over OTHER nodes' pods; since R5 P1-1 that
        # unpaired division is gone and a node without its own paired ratio fails the per-pod gate closed.)
        ("r2_p1_2_zero_pod_peer_fails_closed", lambda m: n(m, r2_shim(
            2, "per_pod_runtime_amortized_pss_bytes", None, r2_shim(2, "pod_count", 0))), "FAIL", (pp, "FAIL")),
        # --- P1-3: core PSS present, > 0 and equal to its included roles on EVERY node ---
        ("r2_p1_3_control_108mib_fails", lambda m: n(m, r2_core_nodes()), "FAIL", (pss, "FAIL")),
        ("r2_p1_3_peer_core_pss_zero", lambda m: n(m, r2_core_nodes(excl=0)), "FAIL", None),
        ("r2_p1_3_peer_core_pss_below_roles", lambda m: n(m, r2_core_nodes(excl=35 * MIB)), "FAIL", None),
        ("r2_p1_3_peer_core_pss_above_roles", lambda m: n(m, _bump_core(rk_nodes(), 0, 1)), "FAIL", None),
        ("r2_p1_3_peer_core_role_missing", lambda m: n(m, r2_core_role(1, "other", delete=True)), "FAIL", None),
        ("r2_p1_3_peer_excluded_role_negative", lambda m: n(m, r2_core_role(1, "dns", -5 * MIB)), "FAIL", None),
        ("r2_p1_3_dns_aux_excluded_from_core_ok", lambda m: n(m, r2_dns_counted_outside_core()), "PASS",
         (pss, "PASS")),
        # --- P1-4: baseline K3s topology must be 3 corroborated distinct nodes too ---
        ("r2_p1_4_k3s_single_host_labeled_3node", lambda m: c(m, k3s_single_host_labeled_3node(), rk_cluster()),
         "FAIL", None),
        ("r2_p1_4_k3s_single_host_forged_fields", lambda m: c(m, k3s_single_host_forged_cluster_fields(),
                                                             rk_cluster()), "FAIL", None),
        ("r2_p1_4_k3s_duplicate_identities", lambda m: c(m, k3s_merged_with(
            (NODE_NAMES[0], NODE_NAMES[0], NODE_NAMES[1])), rk_cluster()), "FAIL", None),
        ("r2_p1_4_k3s_two_nodes_labeled_3", lambda m: c(m, k3s_merged_with(NODE_NAMES[:2], node_count=3),
                                                       rk_cluster()), "FAIL", None),
    ]


# ---------------------------------------------------------------------------
# Astra R3 P1 repro fixtures & scenarios
# ---------------------------------------------------------------------------


def r3_shim_source_zero_shims() -> List[Dict[str, Any]]:
    """Astra R3 P1-2 repro: zero-shim Node A claims 67 pods via pod_count_source='shim_process_count'."""
    return r2_cli_override_pods(source="shim_process_count")


def r3_shim_source_mismatch() -> List[Dict[str, Any]]:
    """Node A has 10 real shims, pod_count_source='shim_process_count', but claims 67 pods."""
    nodes = [rk_node(NODE_NAMES[0], shim_count=10, shim_pss_each=100 * KIB, pods=10),
             rk_node(NODE_NAMES[1]), rk_node(NODE_NAMES[2])]
    sh = nodes[0]["summary"]["shim_accounting"]
    sh["pod_count_source"] = "shim_process_count"
    sh["pod_count"] = 67
    return nodes


def r3_shim_source_zero_pods() -> List[Dict[str, Any]]:
    """Node A claims pod_count=0 with shim_process_count=0 under pod_count_source='shim_process_count'."""
    nodes = rk_nodes()
    sh = nodes[0]["summary"]["shim_accounting"]
    sh.update(pod_count=0, pod_count_source="shim_process_count",
              per_pod_runtime_amortized_pss_bytes=None, per_pod_shim_pss_bytes=0.0)
    return nodes


def r3_shim_source_matching_positive() -> List[Dict[str, Any]]:
    """Positive control: Node A has 23 shims == 23 pods with pod_count_source='shim_process_count'."""
    nodes = [rk_node(NODE_NAMES[0], shim_count=23, shim_pss_each=100 * KIB, pods=23),
             rk_node(NODE_NAMES[1]), rk_node(NODE_NAMES[2])]
    nodes[0]["summary"]["shim_accounting"]["pod_count_source"] = "shim_process_count"
    return nodes


def r3_positive_shim_pss_zero_count() -> List[Dict[str, Any]]:
    """Astra R3 P1-3 repro: Node A has 12 MiB shim PSS in BOTH by_role and shim_accounting, but 0 shim count."""
    nodes = rk_nodes()
    pss = 12 * MIB
    mem = nodes[0]["summary"]["memory_process"]
    mem["by_role"]["pod_shim"] = _role(0, pss, pss // 2, pss // 2, pss, pss // 2)
    mem["total_plumbing_pss_bytes"] += pss
    mem["total_plumbing_excl_dns_pss_bytes"] += pss
    mem["total_plumbing_rss_bytes"] += pss  # keep core RSS consistent with its roles (R4 P1-4)
    mem["total_plumbing_excl_dns_rss_bytes"] += pss
    sh = nodes[0]["summary"]["shim_accounting"]
    sh.update(shim_process_count=0, shim_total_pss_bytes=pss, shim_total_rss_bytes=pss,
              per_pod_shim_pss_bytes=round(pss / 23, 2))
    sync_paired(nodes[0])
    return nodes


def r3_k3s_kubectl_scoped(node_names: List[Any], sources: Optional[List[Any]] = None) -> Dict[str, Any]:
    """Merged K3s baseline with explicit per-node sources and pod_count_node_names."""
    base = k3s_cluster()
    sh = base["summary"]["shim_accounting"]
    sh["node_pod_count_sources"] = ["kubectl_node_scoped"] * 3 if sources is None else list(sources)
    sh["node_pod_count_node_names"] = list(node_names)
    return base


def r3_live_passes_verified_node_name(mod: Any) -> Dict[str, Any]:
    """Verify run_live_capture passes `--node-name <verified_local_host>` internally to measure.py."""
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        stub = root / "check_node_name.py"
        stub.write_text(
            "import pathlib, socket, sys\n"
            "args = sys.argv[1:]\n"
            "if '--node-name' not in args:\n"
            "    sys.exit(41)\n"
            "nn = args[args.index('--node-name') + 1]\n"
            "if nn.strip().lower() != socket.gethostname().strip().lower():\n"
            "    sys.exit(42)\n"
            "out = args[args.index('-o') + 1]\n"
            "pathlib.Path(out).write_text('{}', encoding='utf-8')\n",
            encoding="utf-8",
        )
        ns = mod.build_parser().parse_args([
            "--baseline-report", "b", "--bin-dir", str(root), "--kubeconfig", str(root / "kc"),
            "--measure-py", str(stub), "--measure-arg=--no-kubectl",
        ])
        err = mod.run_live_capture(ns, root / "out.json")
        return {"verdict": "PASS" if err is None else "FAIL", "errors": [] if err is None else [err]}


def r3_live_rejects_foreign_local_node_name(mod: Any) -> Dict[str, Any]:
    """run_live_capture refuses a local_node_name that does not match socket.gethostname()."""
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        stub = root / "ok_stub.py"
        stub.write_text(
            "import pathlib, sys\n"
            "out = sys.argv[sys.argv.index('-o') + 1]\n"
            "pathlib.Path(out).write_text('{}', encoding='utf-8')\n",
            encoding="utf-8",
        )
        ns = mod.build_parser().parse_args([
            "--baseline-report", "b", "--bin-dir", str(root), "--kubeconfig", str(root / "kc"),
            "--measure-py", str(stub), "--measure-arg=--no-kubectl",
        ])
        err = mod.run_live_capture(ns, root / "out.json", local_node_name="definitely-foreign-peer-node-xyz")
        return {"verdict": "FAIL" if err else "PASS", "errors": [err] if err else []}


def _vn(mod: Any, nodes: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Direct pre-merge per-node validation result (independent of merged-report checks)."""
    errs = mod.validate_node_reports(nodes, 1)
    return {"verdict": "FAIL" if errs else "PASS", "errors": errs}


def astra_r3_scenarios() -> List[Tuple[str, Callable[[Any], Dict[str, Any]], str, Optional[Tuple[str, str]]]]:
    def c(mod: Any, base: Any, cand: Any) -> Dict[str, Any]:
        return mod.compare(base, cand, mod.verify_rustkube_identity(RK_VERSION))

    def n(mod: Any, nodes: List[Dict[str, Any]]) -> Dict[str, Any]:
        return cli_report(mod, nodes=nodes)

    pp, pss = "bench_per_pod_overhead", "bench_3node_pss_hard_gate"
    return [
        # --- R3 P1-1: strict http(s) + valid non-empty host on --metrics-url / --probe-url (+ local host) ---
        ("r3_p1_1_metrics_url_data", lambda m: cli_report(
            m, live=True, extra=("--measure-arg=--metrics-url=data:text/plain,kubelet_running_pods%2067",)),
         "EXIT2", None),
        ("r3_p1_1_metrics_url_file", lambda m: cli_report(
            m, live=True, extra=("--measure-arg=--metrics-url=file:///etc/hosts",)), "EXIT2", None),
        ("r3_p1_1_metrics_url_ftp", lambda m: cli_report(
            m, live=True, extra=("--measure-arg=--metrics-url=ftp://127.0.0.1/metrics",)), "EXIT2", None),
        ("r3_p1_1_metrics_url_hostless", lambda m: cli_report(
            m, live=True, extra=("--measure-arg=--metrics-url=http:///metrics",)), "EXIT2", None),
        ("r3_p1_1_metrics_url_remote_host", lambda m: cli_report(
            m, live=True, extra=("--measure-arg=--metrics-url=http://10.0.0.99:10250/metrics",)),
         "EXIT2", None),
        ("r3_p1_1_probe_url_data", lambda m: cli_report(
            m, live=True, extra=("--measure-arg=--probe-url=data:text/plain,ok",)), "EXIT2", None),
        ("r3_p1_1_probe_url_file", lambda m: cli_report(
            m, live=True, extra=("--measure-arg=--probe-url=file:///etc/hosts",)), "EXIT2", None),
        ("r3_p1_1_probe_url_valid_reaches_live", lambda m: cli_report(
            m, live=True, extra=("--measure-arg=--probe-url=https://127.0.0.1:6443/healthz",)), "FAIL", None),
        # --- R3 P1-2: shim_process_count requires pod_count == shim_process_count == by_role.pod_shim.count > 0 ---
        ("r3_p1_2_shim_source_zero_shims_67_pods", lambda m: n(m, r3_shim_source_zero_shims()), "FAIL", None),
        ("r3_p1_2_shim_source_pod_count_mismatch", lambda m: n(m, r3_shim_source_mismatch()), "FAIL", None),
        ("r3_p1_2_shim_source_zero_pods", lambda m: _vn(m, r3_shim_source_zero_pods()), "FAIL", None),
        ("r3_p1_2_shim_source_matching_positive_ok", lambda m: n(m, r3_shim_source_matching_positive()),
         "PASS", (pp, "PASS")),
        # --- R3 P1-3: count mirrors (pod_shim + runtime_daemon) & positive shim PSS requires count > 0 ---
        ("r3_p1_3_shim_count_disagrees_with_by_role", lambda m: n(m, r2_shim(0, "shim_process_count", 5)),
         "FAIL", None),
        ("r3_p1_3_runtime_count_disagrees_with_by_role", lambda m: n(m, r2_shim(
            1, "runtime_daemon_process_count", 0)), "FAIL", None),
        ("r3_p1_3_positive_shim_pss_zero_count", lambda m: n(m, r3_positive_shim_pss_zero_count()),
         "FAIL", None),
        # --- Pre-merge per-node validation checks (independent of merged-baseline R3 P1-4 checks) ---
        ("r3_premerge_node_unknown_pod_source", lambda m: _vn(m, r2_scoped(1, None, None)), "FAIL", None),
        ("r3_premerge_node_scoped_to_foreign", lambda m: _vn(
            m, r2_scoped(1, "kubectl_node_scoped", "bench-node-z")), "FAIL", None),
        ("r3_premerge_kubectl_without_name", lambda m: _vn(m, r2_scoped(0, "kubectl_node_scoped", None)),
         "FAIL", None),
        # --- R3 P1-4: merged K3s baseline node_pod_count_sources & node_pod_count_node_names required ---
        ("r3_p1_4_baseline_missing_node_pod_sources", lambda m: c(
            m, del_path(k3s_cluster(), ("summary", "shim_accounting", "node_pod_count_sources")),
            rk_cluster()), "FAIL", None),
        ("r3_p1_4_baseline_empty_node_pod_sources", lambda m: c(
            m, set_path(k3s_cluster(), ("summary", "shim_accounting", "node_pod_count_sources"), []),
            rk_cluster()), "FAIL", None),
        ("r3_p1_4_baseline_short_node_pod_sources", lambda m: c(
            m, r3_k3s_kubectl_scoped([None, None], ["metrics_kubelet_running_pods"] * 2),
            rk_cluster()), "FAIL", None),
        ("r3_p1_4_baseline_unknown_node_pod_source", lambda m: c(
            m, set_path(k3s_cluster(), ("summary", "shim_accounting", "node_pod_count_sources"),
                        ["metrics_kubelet_running_pods", "forged_source", "metrics_kubelet_running_pods"]),
            rk_cluster()), "FAIL", None),
        ("r3_p1_4_baseline_merged_wrong_top_source", lambda m: c(
            m, set_path(k3s_cluster(), ("summary", "shim_accounting", "pod_count_source"),
                        "metrics_kubelet_running_pods"), rk_cluster()), "FAIL", None),
        ("r3_p1_4_baseline_missing_node_pod_names", lambda m: c(
            m, del_path(k3s_cluster(), ("summary", "shim_accounting", "node_pod_count_node_names")),
            rk_cluster()), "FAIL", None),
        ("r3_p1_4_baseline_kubectl_scoped_null_name", lambda m: c(
            m, r3_k3s_kubectl_scoped([NODE_NAMES[0], None, NODE_NAMES[2]]), rk_cluster()), "FAIL", None),
        ("r3_p1_4_baseline_kubectl_scoped_peer_mismatch", lambda m: c(
            m, r3_k3s_kubectl_scoped([NODE_NAMES[0], NODE_NAMES[0], NODE_NAMES[2]]), rk_cluster()),
         "FAIL", None),
        ("r3_p1_4_baseline_kubectl_scoped_foreign_host", lambda m: c(
            m, r3_k3s_kubectl_scoped([NODE_NAMES[0], "foreign-node", NODE_NAMES[2]]), rk_cluster()),
         "FAIL", None),
        ("r3_p1_4_baseline_kubectl_scoped_valid_ok", lambda m: c(
            m, r3_k3s_kubectl_scoped(list(NODE_NAMES)), rk_cluster()), "PASS", (pp, "PASS")),
        ("r3_p1_4_baseline_shim_source_zero_shims", lambda m: c(
            m, set_path(r3_k3s_kubectl_scoped([None, None, None], ["shim_process_count"] * 3),
                        ("summary", "shim_accounting", "shim_process_count"), 0), rk_cluster()),
         "FAIL", None),
        # --- R3 P1-5: canonical hostname normalization (case + short vs FQDN) on BOTH sides ---
        ("r3_p1_5_candidate_case_fqdn_collision", lambda m: c(
            m, k3s_cluster(), merged_allow_dups(("worker-a", "WORKER-A", "worker-a.example"))),
         "FAIL", (pss, "FAIL")),
        ("r3_p1_5_baseline_case_fqdn_collision", lambda m: c(
            m, k3s_merged_with(("worker-a", "WORKER-A", "worker-a.example")), rk_cluster()), "FAIL", None),
        ("r3_p1_5_ipv4_distinct_nodes_ok", lambda m: c(
            m, k3s_merged_with(("10.0.0.1", "10.0.0.2", "10.0.0.3")),
            merged([rk_node(ip) for ip in ("10.0.0.1", "10.0.0.2", "10.0.0.3")])),
         "PASS", (pss, "PASS")),
        # --- R3 P1-6: live capture passes verified local --node-name internally ---
        ("r3_p1_6_live_passes_verified_node_name", r3_live_passes_verified_node_name, "PASS", None),
        ("r3_p1_6_live_rejects_foreign_node_name", r3_live_rejects_foreign_local_node_name, "FAIL", None),
    ]


# ---------------------------------------------------------------------------
# Astra R4 P1 repro fixtures & scenarios
# ---------------------------------------------------------------------------


def phase0_k3s_node(hostname: str, **kw: Any) -> Dict[str, Any]:
    """Archived Phase-0 per-node K3s capture: written before `pod_count_node_name` existed (R2). Its pod
    count is the local /proc shim count (one containerd shim per pod sandbox), which needs no node scope."""
    rep = k3s_node(hostname, **kw)
    del rep["summary"]["shim_accounting"]["pod_count_node_name"]
    rep["summary"]["shim_accounting"]["pod_count_source"] = "shim_process_count"
    return rep


def phase0_k3s_metric_node(hostname: str) -> Dict[str, Any]:
    """Archived Phase-0 capture whose pod count is a kubelet gauge with NO recorded node scope (Astra R5
    P1-4): it may have been a peer's gauge selected via --node-name; the hostname is never substituted."""
    rep = phase0_k3s_node(hostname)
    rep["summary"]["shim_accounting"]["pod_count_source"] = "metrics_kubelet_running_pods"
    return rep


def phase0_k3s_nodes() -> List[Dict[str, Any]]:
    return [phase0_k3s_node(n) for n in NODE_NAMES]


def phase0_archived_merge(nodes: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """The archived Phase-0 merged K3s baseline shape: the Phase-0 merge never wrote
    `node_pod_count_sources` / `node_pod_count_node_names` nor per-node latency coverage."""
    rep = merged(copy.deepcopy(phase0_k3s_nodes() if nodes is None else nodes))
    sh = rep["summary"]["shim_accounting"]
    del sh["node_pod_count_sources"], sh["node_pod_count_node_names"]
    api = rep["summary"]["latency"]["api"]
    del api["node_coverage"], api["all_nodes_available"]
    return rep


def r4_archived_tampered() -> Dict[str, Any]:
    """An archived merge whose core PSS no longer matches the per-node captures supplied with it."""
    rep = phase0_archived_merge()
    rep["summary"]["memory_process"]["total_plumbing_excl_dns_pss_bytes"] -= 64 * MIB
    return rep


def r4_phase0_nodes_reordered() -> List[Dict[str, Any]]:
    nodes = phase0_k3s_nodes()
    return [nodes[1], nodes[0], nodes[2]]


def r4_phase0_kubectl_scoped_without_name() -> List[Dict[str, Any]]:
    """Archived node b claims a kubectl node-scoped pod count but never recorded which node it scoped."""
    nodes = phase0_k3s_nodes()
    nodes[1]["summary"]["shim_accounting"]["pod_count_source"] = "kubectl_node_scoped"
    return nodes


def _api_fams(api: Dict[str, Any], **fields: Any) -> None:
    for fam in ("all", "writes", "reads"):
        api[fam].update(fields)


def r4_cumulative_fallback_nodes() -> List[Dict[str, Any]]:
    """Astra R4 P1-2 repro: node b observed NO requests; measure.py fell back to lifetime histograms and
    forced its interval rates to 0, while the worst-node merge still shows a fine p95."""
    nodes = rk_nodes()
    api = nodes[1]["summary"]["latency"]["api"]
    api["window"] = "cumulative_fallback"
    _api_fams(api, rate_per_sec=0.0)
    return nodes


def r4_lifetime_window_with_rates() -> List[Dict[str, Any]]:
    """Node b's latency comes from lifetime counters (`cumulative`) although rates look positive."""
    nodes = rk_nodes()
    nodes[1]["summary"]["latency"]["api"]["window"] = "cumulative"
    return nodes


def r4_zero_read_rate() -> List[Dict[str, Any]]:
    """Node b's read family saw no throughput in its window (rate 0) but still reports percentiles."""
    nodes = rk_nodes()
    nodes[1]["summary"]["latency"]["api"]["reads"]["rate_per_sec"] = 0.0
    return nodes


def r4_merged_coverage_fallback() -> Dict[str, Any]:
    """Merged candidate whose node #2 coverage entry is a cumulative fallback with zero rates."""
    rep = rk_cluster()
    cov = rep["summary"]["latency"]["api"]["node_coverage"][2]
    cov["window"] = "cumulative_fallback"
    _api_fams(cov, rate_per_sec=0.0)
    return rep


def r4_rk_writes_rate(rate: float) -> Dict[str, Any]:
    return merged([rk_node(n, api_writes=_lat(5.0, 14.0, 22.0, 60_000, rate)) for n in NODE_NAMES])


def r4_k3s_two_nodes_without_api() -> Dict[str, Any]:
    """Astra R4 P1-3 repro: 2 of 3 baseline nodes lack API latency. Node a carries the cluster-equivalent
    throughput, so the merged figures (worst-node p95, summed counts and rates) look complete."""
    nodes = [k3s_node(NODE_NAMES[0], api_all=_lat(5.4, 23.7, 89.0, 400_000, 13.8),
                      api_writes=_lat(6.0, 24.6, 8200.0, 60_000, 2.1),
                      api_reads=_lat(5.0, 20.0, 60.0, 340_000, 11.7))]
    for n in NODE_NAMES[1:]:
        node = k3s_node(n)
        api = node["summary"]["latency"]["api"]
        api["available"] = False
        api["reason"] = "metric_not_present_in_scrape"
        for fam in ("all", "writes", "reads"):
            api[fam] = {"p50_ms": None, "p95_ms": None, "p99_ms": None, "count": 0, "rate_per_sec": None}
        nodes.append(node)
    return merged(nodes)


def r4_zero_rss_total_nodes() -> List[Dict[str, Any]]:
    """Astra R4 P1-4 repro: `total_plumbing_excl_dns_rss_bytes = 0` on every candidate node."""
    nodes = rk_nodes()
    for node in nodes:
        node["summary"]["memory_process"]["total_plumbing_excl_dns_rss_bytes"] = 0
    return nodes


def r4_zero_rss_consistent_nodes() -> List[Dict[str, Any]]:
    """Zero RSS everywhere (totals AND every role), so only `RSS >= PSS` can reject it."""
    nodes = rk_nodes()
    for node in nodes:
        mem = node["summary"]["memory_process"]
        mem["total_plumbing_excl_dns_rss_bytes"] = mem["total_plumbing_rss_bytes"] = 0
        for role in mem["by_role"].values():
            role["rss_bytes"] = 0
        node["summary"]["shim_accounting"]["runtime_daemon_rss_bytes"] = 0
    return nodes


def r4_rss_role_mismatch() -> List[Dict[str, Any]]:
    """Node c's core RSS (> PSS) is 64 MiB above the RSS of the roles it is supposed to sum."""
    nodes = rk_nodes()
    nodes[2]["summary"]["memory_process"]["total_plumbing_excl_dns_rss_bytes"] += 64 * MIB
    return nodes


def r4_array_pod_source() -> List[Dict[str, Any]]:
    nodes = rk_nodes()
    nodes[1]["summary"]["shim_accounting"]["pod_count_source"] = ["metrics_kubelet_running_pods"]
    return nodes


def r4_typed_rejection(mod: Any) -> Dict[str, Any]:
    """Astra R4 P1-9: an array-valued pod_count_source is a typed validation error (not a crash)."""
    rep = cli_report(mod, nodes=r4_array_pod_source())
    typed = any("pod_count_source has invalid type list" in e for e in rep.get("errors") or [])
    return {"verdict": rep.get("verdict") if typed else f"UNTYPED-{rep.get('verdict')}",
            "errors": rep.get("errors")}


def r4_internal_error_published(mod: Any) -> Dict[str, Any]:
    """Astra R4 P1-9: any unexpected exception still publishes an atomic FAIL report."""
    real = mod._mod if isinstance(mod, _Proxy) else mod
    orig = real.parity_checks

    def boom(*_a: Any, **_kw: Any) -> Any:
        raise RuntimeError("synthetic")

    real.parity_checks = boom
    try:
        return cli_report(mod, nodes=rk_nodes())
    finally:
        real.parity_checks = orig


LEAKY_PEER_HOST = "secret-peer-host-7f3a"


def r4_missing_peer_path_leak(mod: Any) -> Dict[str, Any]:
    """Astra R4 P1-10: a missing peer report whose path embeds a hostname leaks nothing."""
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        missing = root / f"{LEAKY_PEER_HOST}.example.internal" / "rk-node-b.json"
        paths = []
        for i, node in ((0, rk_node(NODE_NAMES[0])), (2, rk_node(NODE_NAMES[2]))):
            p = root / f"node{i}.json"
            p.write_text(json.dumps(node), encoding="utf-8")
            paths.append(str(p))
        base, ver, out = root / "k3s.json", root / "v.json", root / "out.json"
        base.write_text(json.dumps(k3s_cluster()), encoding="utf-8")
        ver.write_text(json.dumps(RK_VERSION), encoding="utf-8")
        mod.main(["--baseline-report", str(base), "--rustkube-node-report", paths[0],
                  "--rustkube-node-report", str(missing), "--rustkube-node-report", paths[1],
                  "--server-version-json", str(ver), "--report-out", str(out), "--quiet"])
        text = out.read_text(encoding="utf-8")
    rep = json.loads(text)
    if LEAKY_PEER_HOST in text or str(missing) in text or str(root) in text:
        return {"verdict": "LEAK", "errors": rep.get("errors")}
    exact = "--rustkube-node-report[1]: file not found" in rep.get("errors", [])
    return {"verdict": rep["verdict"] if exact else "INEXACT", "errors": rep.get("errors")}


def astra_r4_scenarios() -> List[Tuple[str, Callable[[Any], Dict[str, Any]], str, Optional[Tuple[str, str]]]]:
    def c(mod: Any, base: Any, cand: Any, **kw: Any) -> Dict[str, Any]:
        return mod.compare(base, cand, mod.verify_rustkube_identity(RK_VERSION), **kw)

    def n(mod: Any, nodes: List[Dict[str, Any]]) -> Dict[str, Any]:
        return cli_report(mod, nodes=nodes)

    wg = "bench_api_write_p95_normal"
    return [
        # --- R4 P1-1: archived Phase-0 K3s baseline via its per-node captures (strict provenance) ---
        ("r4_p1_1_archived_merge_alone_rejected", lambda m: c(m, phase0_archived_merge(), rk_cluster()),
         "FAIL", None),
        ("r4_p1_1_archived_nodes_reconstructed_ok", lambda m: cli_report(
            m, nodes=rk_nodes(), base=None, base_nodes=phase0_k3s_nodes()), "PASS", (wg, "PASS")),
        ("r4_p1_1_archived_merge_plus_nodes_ok", lambda m: cli_report(
            m, nodes=rk_nodes(), base=phase0_archived_merge(), base_nodes=phase0_k3s_nodes()), "PASS", None),
        ("r4_p1_1_archived_merge_tampered", lambda m: cli_report(
            m, nodes=rk_nodes(), base=r4_archived_tampered(), base_nodes=phase0_k3s_nodes()), "FAIL", None),
        ("r4_p1_1_archived_merge_node_order_mismatch", lambda m: cli_report(
            m, nodes=rk_nodes(), base=phase0_archived_merge(), base_nodes=r4_phase0_nodes_reordered()),
         "FAIL", None),
        ("r4_p1_1_archived_kubectl_scoped_without_name", lambda m: cli_report(
            m, nodes=rk_nodes(), base=None, base_nodes=r4_phase0_kubectl_scoped_without_name()), "FAIL", None),
        # --- R4 P1-2: observed window + positive, equivalent write throughput ---
        ("r4_p1_2_node_cumulative_fallback", lambda m: n(m, r4_cumulative_fallback_nodes()), "FAIL", None),
        ("r4_p1_2_node_lifetime_window_with_rates", lambda m: n(m, r4_lifetime_window_with_rates()),
         "FAIL", None),
        ("r4_p1_2_node_zero_read_rate", lambda m: n(m, r4_zero_read_rate()), "FAIL", None),
        # the observation window is validated per node BEFORE merging (not only by the merged write gate)
        ("r4_p1_2_premerge_node_zero_read_rate", lambda m: _vn(m, r4_zero_read_rate()), "FAIL", None),
        ("r4_p1_2_premerge_node_cumulative_fallback", lambda m: _vn(m, r4_cumulative_fallback_nodes()),
         "FAIL", None),
        ("r4_p1_2_merged_coverage_fallback", lambda m: c(m, k3s_cluster(), r4_merged_coverage_fallback()),
         "FAIL", (wg, "FAIL")),
        ("r4_p1_2_write_rate_not_equivalent", lambda m: c(m, k3s_cluster(), r4_rk_writes_rate(1.4)), "FAIL",
         (wg, "FAIL")),
        ("r4_p1_2_write_rate_within_tolerance", lambda m: c(m, k3s_cluster(), r4_rk_writes_rate(0.75)), "PASS",
         (wg, "PASS")),
        ("r4_p1_2_write_rate_tolerance_knob", lambda m: c(m, k3s_cluster(), r4_rk_writes_rate(1.4),
                                                          throughput_tolerance_pct=60.0), "PASS", (wg, "PASS")),
        # --- R4 P1-3: per-node latency coverage on multi-node baselines ---
        ("r4_p1_3_baseline_two_nodes_without_api", lambda m: c(m, r4_k3s_two_nodes_without_api(), rk_cluster()),
         "FAIL", None),
        ("r4_p1_3_baseline_missing_node_coverage", lambda m: c(m, del_path(k3s_cluster(), (
            "summary", "latency", "api", "node_coverage")), rk_cluster()), "FAIL", None),
        # --- R4 P1-4: core RSS validated against PSS and its included roles ---
        ("r4_p1_4_zero_rss_total_every_node", lambda m: n(m, r4_zero_rss_total_nodes()), "FAIL", None),
        ("r4_p1_4_zero_rss_consistent_every_node", lambda m: n(m, r4_zero_rss_consistent_nodes()), "FAIL", None),
        ("r4_p1_4_rss_role_mismatch", lambda m: n(m, r4_rss_role_mismatch()), "FAIL", None),
        ("r4_p1_4_merged_zero_rss", lambda m: c(m, k3s_cluster(), set_path(rk_cluster(), (
            "summary", "memory_process", "total_plumbing_excl_dns_rss_bytes"), 0)), "FAIL", None),
        # --- R4 P1-9 / P1-10: typed input errors, atomic FAIL publication, no path leakage ---
        ("r4_p1_9_array_pod_source_typed", r4_typed_rejection, "FAIL", None),
        ("r4_p1_9_internal_error_published", r4_internal_error_published, "FAIL", None),
        ("r4_p1_10_missing_peer_path_not_leaked", r4_missing_peer_path_leak, "FAIL", None),
    ]


# ---------------------------------------------------------------------------
# Astra R5 P1 repros (shared by AstraR5BlockerTests and the mutation table)
# ---------------------------------------------------------------------------


def _real(mod: Any) -> Any:
    return mod._mod if isinstance(mod, _Proxy) else mod


def r5_nodes_per_pod(rt_pp: float, idx: Optional[int] = None) -> List[Dict[str, Any]]:
    """Astra R5 P1-1 repro: every node (or only node `idx`) reports a paired per-pod runtime median of
    `rt_pp` (e.g. 2 MiB/pod), while its final runtime PSS (2 MiB) / final pod count (23) is only ~89 KiB."""
    nodes = rk_nodes()
    for i, node in enumerate(nodes):
        if idx is None or i == idx:
            node["summary"]["shim_accounting"]["per_pod_runtime_amortized_pss_bytes"] = rt_pp
            sync_paired(node)
    return nodes


def r5_zero_ratio_positive_memory(field: str, shim: bool) -> List[Dict[str, Any]]:
    """A node whose paired per-pod ratio is 0 next to positive measured memory (it would hide that memory)."""
    nodes = [rk_node(n, shim_count=1, shim_pss_each=22 * MIB) for n in NODE_NAMES] if shim else rk_nodes()
    nodes[1]["summary"]["shim_accounting"][field] = 0.0
    sync_paired(nodes[1])
    return nodes


def r5_merged_node_without_pods() -> Dict[str, Any]:
    """Pre-merged candidate whose node #2 has no pods of its own (its runtime was amortized elsewhere)."""
    rep = rk_cluster()
    sh = rep["summary"]["shim_accounting"]
    sh["node_per_pod"][2]["pod_count"] = 0
    sh["pod_count"] -= 23
    return rep


def r5_archived_rate_inflated() -> Dict[str, Any]:
    """Astra R5 P1-2 repro: the archived merge claims 210 writes/s; its per-node captures total 2.1/s."""
    rep = phase0_archived_merge()
    rep["summary"]["latency"]["api"]["writes"]["rate_per_sec"] = 210.0
    return rep


def r5_baseline_coverage_rates(rate: float) -> Dict[str, Any]:
    """Astra R5 P1-3 repro: three node coverage entries at `rate` writes/s each (7.0 -> 21/s) under a merged
    summary that still claims 2.1 writes/s."""
    rep = k3s_cluster()
    for cov in rep["summary"]["latency"]["api"]["node_coverage"]:
        cov["writes"]["rate_per_sec"] = rate
    return rep


def r5_baseline_count_inflated() -> Dict[str, Any]:
    rep = k3s_cluster()
    rep["summary"]["latency"]["api"]["writes"]["count"] *= 10
    return rep


def r5_archived_metric_nodes() -> List[Dict[str, Any]]:
    """Astra R5 P1-4 repro: three archived captures whose kubelet-gauge pod counts never recorded their node
    scope; each could be the SAME peer's gauge selected via --node-name."""
    return [phase0_k3s_metric_node(n) for n in NODE_NAMES]


def r5_candidate_shim_count_without_name() -> List[Dict[str, Any]]:
    """Candidate captures (never archived) with a local shim_process_count pod count but no recorded scope."""
    nodes = [rk_node(n, shim_count=23, shim_pss_each=8 * KIB) for n in NODE_NAMES]
    for node in nodes:
        sh = node["summary"]["shim_accounting"]
        sh["pod_count_source"] = "shim_process_count"
        del sh["pod_count_node_name"]
    return nodes


def _blk_bits(text: str) -> int:
    try:
        return int(text.strip(), 16)
    except ValueError:
        return -1


_SIGBLK_CHILD = ("print([ln for ln in open('/proc/self/status') if ln.startswith('SigBlk:')][0].split()[1])")


def r5_child_signal_mask(mod: Any) -> Dict[str, Any]:
    """Astra R5 P1-5(b): even with SIGINT/SIGTERM blocked in the caller's mask, the spawned child starts with
    both unblocked (so it can terminate gracefully on the teardown SIGTERM)."""
    real = _real(mod)
    old = signal.pthread_sigmask(signal.SIG_BLOCK, cb.CANCEL_SIGNALS)
    try:
        rc, out, _err = real._run([sys.executable, "-c", _SIGBLK_CHILD], timeout=60)
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)
    blk = _blk_bits(out) if rc == 0 else -1
    want_clear = (1 << (signal.SIGINT - 1)) | (1 << (signal.SIGTERM - 1))
    ok = blk >= 0 and not blk & want_clear
    return {"verdict": "PASS" if ok else "CHILD-MASKED", "errors": [f"rc={rc} SigBlk={blk:#x}"]}


# The leader exits 0 only once its grandchild ignores SIGTERM (readiness line), so only SIGKILL of the whole
# group -- sent while the leader is still unreaped -- can end the grandchild.
_GRANDCHILD_SPAWNER = (
    "import subprocess, sys\n"
    "p = subprocess.Popen([sys.executable, '-c', 'import signal, time; signal.signal(signal.SIGTERM, "
    "signal.SIG_IGN); print(1, flush=True); time.sleep(600)'], stdin=subprocess.DEVNULL, "
    "stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)\n"
    "p.stdout.readline()\n"
    "print(p.pid, flush=True)\n"
)


def _pid_alive(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            raw = fh.read()
    except OSError:
        return False
    return raw[raw.rfind(b")") + 2:].split()[0] not in (b"Z", b"X")


def r5_successful_leader_grandchild(mod: Any) -> Dict[str, Any]:
    """Astra R5 P1-5(a): a SUCCESSFUL leader (exit 0) leaves a SIGTERM-ignoring grandchild in its group. The
    leader must stay unreaped (PGID pinned) through TERM -> KILL of the whole group; the grandchild is gone."""
    real = _real(mod)
    saved = real.KILL_GRACE_SEC
    real.KILL_GRACE_SEC = 0.2
    try:
        rc, out, _err = real._run([sys.executable, "-c", _GRANDCHILD_SPAWNER], timeout=60)
    finally:
        real.KILL_GRACE_SEC = saved
    try:
        pid = int(out.split()[0])
    except (ValueError, IndexError):
        return {"verdict": "NO-GRANDCHILD", "errors": [out]}
    alive = _pid_alive(pid)
    if alive:
        os.kill(pid, signal.SIGKILL)
    return {"verdict": "GROUP-LEAKED" if alive else ("PASS" if rc == 0 else f"RC{rc}"), "errors": []}


def _swap_cleanup(mod: Any, sub: bool) -> Dict[str, Any]:
    """Astra R5 P1-6: an entry is swapped for a look-alike between the identity check and its rmdir. The
    pinned descriptor (still open) reports st_nlink != 0 afterwards, so cleanup must report it."""
    real = _real(mod)
    with tempfile.TemporaryDirectory() as tmp:
        parent = pathlib.Path(tmp) / "p"
        parent.mkdir(mode=0o700)
        cap = real.PrivateCaptureDir(str(parent)).open()
        if sub:
            os.mkdir("subdir", 0o700, dir_fd=cap.fd)
        target = "subdir" if sub else cap.name
        swapped: List[str] = []
        real_rmdir = os.rmdir
        # the pinned original is moved OUT of the capture dir, so nothing but the nlink check can notice
        away_fd = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY)

        def swapping_rmdir(path: Any, *a: Any, dir_fd: Optional[int] = None, **kw: Any) -> None:
            if path == target and not swapped:
                os.rename(path, "swapped-original", src_dir_fd=dir_fd, dst_dir_fd=away_fd)
                os.mkdir(path, 0o700, dir_fd=dir_fd)
                swapped.append(path)
            real_rmdir(path, *a, dir_fd=dir_fd, **kw)

        try:
            with unittest.mock.patch.object(real.os, "rmdir", swapping_rmdir):
                problem = cap.cleanup()
        finally:
            os.close(away_fd)
    if not swapped:
        return {"verdict": "NOT-REACHED", "errors": []}
    return {"verdict": "FAIL" if problem else "UNDETECTED", "errors": [problem or ""]}


def _mount_cleanup(mod: Any, top: bool) -> Dict[str, Any]:
    """Astra R5 P1-6: a directory on another mount (fdinfo mnt_id differs) is never descended or removed."""
    real = _real(mod)
    with tempfile.TemporaryDirectory() as tmp:
        parent = pathlib.Path(tmp) / "p"
        parent.mkdir(mode=0o700)
        cap = real.PrivateCaptureDir(str(parent)).open()
        top_fd, parent_fd = cap.fd, cap.parent_fd
        if not top:
            os.mkdir("subdir", 0o700, dir_fd=cap.fd)
            (parent / str(cap.name) / "subdir" / "keep").write_text("x", encoding="utf-8")

        def fake_mnt(fd: int) -> int:
            if top:
                return 4242 if fd == top_fd else 1
            return 1 if fd in (top_fd, parent_fd) else 4242

        with unittest.mock.patch.object(real, "_fd_mount_id", fake_mnt):
            problem = cap.cleanup()
        kept = (parent / str(cap.name)).is_dir() if top else (parent / str(cap.name) / "subdir" / "keep").exists()
    ok = kept and "mount point" in (problem or "")
    return {"verdict": "PASS" if ok else "MOUNT-CROSSED", "errors": [problem or ""]}


def r5_clean_cleanup(mod: Any) -> Dict[str, Any]:
    """Control: an untouched capture dir (with a nested subdir) is removed and verified (nlink == 0)."""
    real = _real(mod)
    with tempfile.TemporaryDirectory() as tmp:
        parent = pathlib.Path(tmp) / "p"
        parent.mkdir(mode=0o700)
        cap = real.PrivateCaptureDir(str(parent)).open()
        os.mkdir("a", 0o700, dir_fd=cap.fd)
        (parent / str(cap.name) / "a" / "f").write_text("x", encoding="utf-8")
        problem = cap.cleanup()
        gone = not (parent / str(cap.name)).exists()
    ok = problem is None and gone and cap.removed and cap.fd == -1 and cap.parent_fd == -1
    return {"verdict": "PASS" if ok else "NOT-CLEANED", "errors": [problem or ""]}


def cli_rc_report(mod: Any, nodes: List[Dict[str, Any]], *, prior: Optional[Dict[str, Any]] = None
                  ) -> Tuple[int, Dict[str, Any]]:
    """`mod.main` on temp files; returns (exit code, published report or {"verdict": "ABSENT"})."""
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        base, ver, out = root / "k3s.json", root / "v.json", root / "out.json"
        base.write_text(json.dumps(k3s_cluster()), encoding="utf-8")
        ver.write_text(json.dumps(RK_VERSION), encoding="utf-8")
        if prior is not None:
            out.write_text(json.dumps(prior), encoding="utf-8")
        argv = ["--baseline-report", str(base)]
        for i, node in enumerate(nodes):
            p = root / f"node{i}.json"
            p.write_text(json.dumps(node), encoding="utf-8")
            argv += ["--rustkube-node-report", str(p)]
        argv += ["--server-version-json", str(ver), "--report-out", str(out), "--quiet"]
        with contextlib.redirect_stderr(io.StringIO()):
            rc = mod.main(argv)
        rep = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {"verdict": "ABSENT"}
    return rc, rep


def _with_safety_handlers(fn: Callable[[], Any]) -> Any:
    """Record (never die from) SIGINT/SIGTERM that a mutant fails to defer."""
    seen: List[int] = []
    prev = {s: signal.signal(s, lambda n, _f: seen.append(n)) for s in cb.CANCEL_SIGNALS}
    try:
        return fn()
    finally:
        for s, h in prev.items():
            signal.signal(s, h)


def _cancel_verdict(rc: int, rep: Dict[str, Any], signame: str) -> Dict[str, Any]:
    cancelled = any(f"cancelled by {signame}" in e for e in rep.get("errors") or [])
    if not cancelled or rc != 1:
        return {"verdict": f"UNCANCELLED-rc{rc}-{rep.get('verdict')}", "errors": rep.get("errors")}
    return {"verdict": rep.get("verdict"), "errors": rep.get("errors")}


def r5_sigterm_during_comparison(mod: Any) -> Dict[str, Any]:
    """Astra R5 P1-7 repro: SIGTERM arrives while the verdict is being computed (after any child ran)."""
    real = _real(mod)
    orig = real.parity_checks

    def term_then_compare(*a: Any, **kw: Any) -> Any:
        os.kill(os.getpid(), signal.SIGTERM)
        return orig(*a, **kw)

    real.parity_checks = term_then_compare
    try:
        rc, rep = _with_safety_handlers(lambda: cli_rc_report(mod, rk_nodes(), prior={"verdict": "PASS"}))
    finally:
        real.parity_checks = orig
    return _cancel_verdict(rc, rep, "SIGTERM")


def r5_sigterm_without_report_out(mod: Any) -> Dict[str, Any]:
    """Cancellation with no --report-out: the exit status alone must still be FAIL."""
    real = _real(mod)
    orig = real.parity_checks

    def term_then_compare(*a: Any, **kw: Any) -> Any:
        os.kill(os.getpid(), signal.SIGTERM)
        return orig(*a, **kw)

    def run() -> int:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            argv = ["--baseline-report", str(root / "k3s.json"), "--server-version-json", str(root / "v.json")]
            (root / "k3s.json").write_text(json.dumps(k3s_cluster()), encoding="utf-8")
            (root / "v.json").write_text(json.dumps(RK_VERSION), encoding="utf-8")
            for i, node in enumerate(rk_nodes()):
                (root / f"n{i}.json").write_text(json.dumps(node), encoding="utf-8")
                argv += ["--rustkube-node-report", str(root / f"n{i}.json")]
            return mod.main(argv + ["--quiet"])

    real.parity_checks = term_then_compare
    try:
        rc = _with_safety_handlers(run)
    finally:
        real.parity_checks = orig
    return {"verdict": "FAIL" if rc == 1 else f"EXIT{rc}", "errors": []}


def r5_sigint_during_publication(mod: Any) -> Dict[str, Any]:
    """SIGINT arrives while the (PASS) report is being published: the committed artifact must be FAIL."""
    real = _real(mod)
    orig = real.write_report
    calls: List[int] = []

    def int_then_write(path: Any, report: Any) -> None:
        calls.append(1)
        if len(calls) == 1:
            os.kill(os.getpid(), signal.SIGINT)
        orig(path, report)

    real.write_report = int_then_write
    try:
        rc, rep = _with_safety_handlers(lambda: cli_rc_report(mod, rk_nodes()))
    finally:
        real.write_report = orig
    return _cancel_verdict(rc, rep, "SIGINT")


def r5_dir_fsync_failure(mod: Any) -> Dict[str, Any]:
    """Astra R5 P1-7: the destination directory fsync after os.replace fails -> exit FAIL, PASS retracted."""
    real_fsync = os.fsync

    def failing_dir_fsync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(5, "simulated EIO on directory fsync")
        real_fsync(fd)

    with unittest.mock.patch.object(_real(mod).os, "fsync", failing_dir_fsync):
        rc, rep = cli_rc_report(mod, rk_nodes())
    if rc != 1:
        return {"verdict": f"EXIT{rc}", "errors": rep.get("errors")}
    if rep.get("verdict") == "PASS":
        return {"verdict": "STALE-PASS", "errors": rep.get("errors")}
    return {"verdict": "FAIL", "errors": rep.get("errors")}


def r5_report_out_followed_by_flag(mod: Any) -> Dict[str, Any]:
    """Astra R5 P1-8 repro: `--report-out result.json --report-out --quiet` (usage error, exit 2) must
    invalidate result.json and never create a file named `--quiet`."""
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        base, out = root / "k3s.json", root / "result.json"
        base.write_text(json.dumps(k3s_cluster()), encoding="utf-8")
        out.write_text(json.dumps({"verdict": "PASS"}), encoding="utf-8")
        cwd = os.getcwd()
        os.chdir(tmp)
        code: Any = None
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                mod.main(["--baseline-report", str(base), "--report-out", str(out), "--report-out", "--quiet"])
        except SystemExit as exc:
            code = exc.code
        finally:
            os.chdir(cwd)
        stray = (root / "--quiet").exists()
        verdict = json.loads(out.read_text(encoding="utf-8")).get("verdict")
    ok = code == 2 and verdict == "FAIL" and not stray
    return {"verdict": "FAIL" if ok else f"code={code}-result={verdict}-stray={stray}", "errors": []}


R5_HOST_KEY = "bench-node-a"


def r5_object_version_nodes(value: Any = None) -> List[Dict[str, Any]]:
    nodes = rk_nodes()
    nodes[0]["target"]["version"] = {R5_HOST_KEY: "v1.37.4"} if value is None else value
    return nodes


def r5_object_version(mod: Any) -> Dict[str, Any]:
    """Astra R5 P1-9 repro: an object-valued target.version (keyed by a hostname) is a typed validation error,
    never published."""
    rep = cli_report(mod, nodes=r5_object_version_nodes())
    typed = any("target.version must be a non-empty string (got dict)" in e for e in rep.get("errors") or [])
    return {"verdict": rep.get("verdict") if typed else f"UNTYPED-{rep.get('verdict')}", "errors": rep.get("errors")}


def r5_provenance_published_typed(mod: Any) -> Dict[str, Any]:
    """Even when validation fails, an object-valued version is never copied into the published provenance."""
    cand = set_path(rk_cluster(), ("target", "version"), {R5_HOST_KEY: "v1.37.4"})
    rep = mod.compare(k3s_cluster(), cand, mod.verify_rustkube_identity(RK_VERSION))
    bad = [side for side in ("baseline_k3s", "rustkube")
           if not isinstance((rep.get(side) or {}).get("version"), (str, type(None)))]
    return {"verdict": "PUBLISHED-OBJECT" if bad else rep.get("verdict"), "errors": rep.get("errors")}


def r5_redact_keys(mod: Any) -> Dict[str, Any]:
    names = [f"{R5_HOST_KEY}.lan", R5_HOST_KEY]
    out = mod.redact({R5_HOST_KEY: {f"{R5_HOST_KEY}.lan": [R5_HOST_KEY, {R5_HOST_KEY: 1}]}}, names)
    return {"verdict": "LEAK" if R5_HOST_KEY in json.dumps(out) else "FAIL", "errors": []}


def _vn_archived(mod: Any, nodes: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Direct pre-merge validation of archived K3s per-node captures (archived_scope=True)."""
    errs = mod.validate_node_reports(nodes, 1, target="k3s", label=mod.BASELINE_NODE_LABEL, archived_scope=True)
    return {"verdict": "FAIL" if errs else "PASS", "errors": errs}


def astra_r5_scenarios() -> List[Tuple[str, Callable[[Any], Dict[str, Any]], str, Optional[Tuple[str, str]]]]:
    def c(mod: Any, base: Any, cand: Any, **kw: Any) -> Dict[str, Any]:
        return mod.compare(base, cand, mod.verify_rustkube_identity(RK_VERSION), **kw)

    def n(mod: Any, nodes: List[Dict[str, Any]]) -> Dict[str, Any]:
        return cli_report(mod, nodes=nodes)

    pp = "bench_per_pod_overhead"
    rec = ("summary", "shim_accounting", "node_pod_count_node_name_recorded")

    def short_provenance() -> Dict[str, Any]:
        rep = k3s_cluster()
        sh = rep["summary"]["shim_accounting"]
        for key in ("node_pod_count_sources", "node_pod_count_node_names", "node_pod_count_node_name_recorded"):
            sh[key] = sh[key][:2]
        return rep

    def lifetime_coverage() -> Dict[str, Any]:
        rep = rk_cluster()
        rep["summary"]["latency"]["api"]["node_coverage"][2]["window"] = "cumulative"
        return rep

    return [
        # --- earlier-round checks that the R5 merged-path checks would otherwise mask (kept directly killable) ---
        ("r5_per_pod_zero_pods_single_node", lambda m: c(m, k3s_cluster(), set_path(rk_node(NODE_NAMES[0]), (
            "summary", "shim_accounting", "pod_count"), 0)), "FAIL", (pp, "FAIL")),
        ("r5_premerge_fractional_pod_count", lambda m: _vn(m, r2_shim(1, "pod_count", 22.5)), "FAIL", None),
        ("r5_premerge_negative_runtime_pss", lambda m: _vn(m, r2_shim(2, "runtime_daemon_pss_bytes", -2 * MIB)),
         "FAIL", None),
        ("r5_premerge_runtime_mirror_zeroed", lambda m: _vn(m, r2_shim(2, "runtime_daemon_pss_bytes", 0)),
         "FAIL", None),
        ("r5_premerge_null_runtime_ratio_with_pods", lambda m: _vn(m, r2_shim(
            1, "per_pod_runtime_amortized_pss_bytes", None)), "FAIL", None),
        ("r5_merged_provenance_two_entries", lambda m: c(m, short_provenance(), rk_cluster()), "FAIL", None),
        ("r5_merged_coverage_lifetime_window", lambda m: c(m, k3s_cluster(), lifetime_coverage()), "FAIL", None),
        # --- R5 P1-1: merged per-pod overhead = worst node's PAIRED per-interval ratio ---
        ("r5_p1_1_cli_three_nodes_2mib_per_pod", lambda m: n(m, r5_nodes_per_pod(2.0 * MIB)), "FAIL", (pp, "FAIL")),
        ("r5_p1_1_one_node_2mib_per_pod", lambda m: c(m, k3s_cluster(), merged(r5_nodes_per_pod(2.0 * MIB, 2))),
         "FAIL", (pp, "FAIL")),
        ("r5_p1_1_paired_ratio_under_limit_ok", lambda m: n(m, r5_nodes_per_pod(900.0 * KIB)), "PASS", (pp, "PASS")),
        ("r5_p1_1_zero_shim_ratio_hides_shim_pss", lambda m: n(m, r5_zero_ratio_positive_memory(
            "per_pod_shim_pss_bytes", True)), "FAIL", (pp, "FAIL")),
        ("r5_p1_1_premerge_zero_shim_ratio_rejected", lambda m: _vn(m, r5_zero_ratio_positive_memory(
            "per_pod_shim_pss_bytes", True)), "FAIL", None),
        ("r5_p1_1_premerge_zero_runtime_ratio_rejected", lambda m: _vn(m, r5_zero_ratio_positive_memory(
            "per_pod_runtime_amortized_pss_bytes", False)), "FAIL", None),
        ("r5_p1_1_merged_node_without_pods", lambda m: c(m, k3s_cluster(), r5_merged_node_without_pods()), "FAIL",
         (pp, "FAIL")),
        ("r5_p1_1_merged_pod_count_contradicts_nodes", lambda m: c(m, k3s_cluster(), set_path(
            rk_cluster(), ("summary", "shim_accounting", "pod_count"), 70)), "FAIL", (pp, "FAIL")),
        ("r5_p1_1_merged_without_node_per_pod", lambda m: c(m, k3s_cluster(), del_path(
            rk_cluster(), ("summary", "shim_accounting", "node_per_pod"))), "FAIL", (pp, "FAIL")),
        # --- R5 P1-2: archive corroboration covers the summed per-family rates ---
        ("r5_p1_2_archived_rate_inflated", lambda m: cli_report(
            m, nodes=rk_nodes(), base=r5_archived_rate_inflated(), base_nodes=phase0_k3s_nodes()), "FAIL", None),
        # --- R5 P1-3: merged summary must equal the aggregate of its own node coverage ---
        ("r5_p1_3_baseline_coverage_contradicts_rate", lambda m: c(m, r5_baseline_coverage_rates(7.0),
                                                                   rk_cluster()), "FAIL", None),
        ("r5_p1_3_baseline_coverage_consistent_ok", lambda m: c(m, r5_baseline_coverage_rates(0.7), rk_cluster()),
         "PASS", None),
        ("r5_p1_3_baseline_count_contradicts", lambda m: c(m, r5_baseline_count_inflated(), rk_cluster()),
         "FAIL", None),
        # --- R5 P1-4: a missing pod-count node scope is never reconstructed from the hostname ---
        ("r5_p1_4_archived_metric_nodes_unscoped", lambda m: cli_report(
            m, nodes=rk_nodes(), base=None, base_nodes=r5_archived_metric_nodes()), "FAIL", None),
        ("r5_p1_4_premerge_archived_metric_nodes_rejected", lambda m: _vn_archived(m, r5_archived_metric_nodes()),
         "FAIL", None),
        ("r5_p1_4_premerge_archived_shim_count_nodes_ok", lambda m: _vn_archived(m, phase0_k3s_nodes()),
         "PASS", None),
        ("r5_p1_4_premerged_unscoped_metric_baseline", lambda m: c(m, merged(r5_archived_metric_nodes()),
                                                                   rk_cluster()), "FAIL", None),
        ("r5_p1_4_merged_recorded_flags_missing", lambda m: c(m, del_path(k3s_cluster(), rec), rk_cluster()),
         "FAIL", None),
        ("r5_p1_4_candidate_shim_count_without_name", lambda m: n(m, r5_candidate_shim_count_without_name()),
         "FAIL", None),
        # --- R5 P1-5: unblocked child signal mask; leader unreaped through every group signal ---
        ("r5_p1_5_child_signal_mask_clean", r5_child_signal_mask, "PASS", None),
        ("r5_p1_5_successful_leader_group_reaped", r5_successful_leader_grandchild, "PASS", None),
        # --- R5 P1-6: descriptor-pinned cleanup, mount checks, post-rmdir nlink verification ---
        ("r5_p1_6_top_dir_swapped_before_rmdir", lambda m: _swap_cleanup(m, sub=False), "FAIL", None),
        ("r5_p1_6_subdir_swapped_before_rmdir", lambda m: _swap_cleanup(m, sub=True), "FAIL", None),
        ("r5_p1_6_top_dir_other_mount", lambda m: _mount_cleanup(m, top=True), "PASS", None),
        ("r5_p1_6_subdir_other_mount", lambda m: _mount_cleanup(m, top=False), "PASS", None),
        ("r5_p1_6_clean_cleanup_verified", r5_clean_cleanup, "PASS", None),
        # --- R5 P1-7: one commit boundary for cancellation, durability and exit status ---
        ("r5_p1_7_sigterm_during_comparison", r5_sigterm_during_comparison, "FAIL", None),
        ("r5_p1_7_sigint_during_publication", r5_sigint_during_publication, "FAIL", None),
        ("r5_p1_7_sigterm_without_report_out_exits_fail", r5_sigterm_without_report_out, "FAIL", None),
        ("r5_p1_7_dir_fsync_failure_retracts_pass", r5_dir_fsync_failure, "FAIL", None),
        # --- R5 P1-8: --report-out followed by another flag ---
        ("r5_p1_8_report_out_followed_by_flag", r5_report_out_followed_by_flag, "FAIL", None),
        # --- R5 P1-9: strictly typed provenance; keys redacted too ---
        ("r5_p1_9_object_version_typed", r5_object_version, "FAIL", None),
        ("r5_p1_9_provenance_published_typed", r5_provenance_published_typed, "FAIL", None),
        ("r5_p1_9_redact_dict_keys", r5_redact_keys, "FAIL", None),
    ]


# ---------------------------------------------------------------------------
# Astra R6 P1 repros (in scope: P1-1, P1-3, P1-4, P1-14; shared by AstraR6BlockerTests and the mutation table)
# ---------------------------------------------------------------------------

RT_PP = "per_pod_runtime_amortized_pss_bytes"
SHIM_PP = "per_pod_shim_pss_bytes"


def r6_median_contradicts(field: str = RT_PP, median: float = 2.0 * MIB, shim: bool = False,
                          mode: str = "continuous") -> List[Dict[str, Any]]:
    """Astra R6 P1-1 repro: each capture's summary keeps the final-snapshot share (runtime: 2 MiB / 23 pods
    ~ 89 KiB/pod) while its recorded paired per-interval median is `median` (2 MiB/pod)."""
    nodes = [rk_node(n, shim_count=23, shim_pss_each=8 * KIB) for n in NODE_NAMES] if shim else rk_nodes()
    for node in nodes:
        node["mode"] = mode
        node["timeseries_stats"][field]["p50"] = median
    return nodes


def r6_unpaired(field: str = RT_PP, mode: str = "continuous", null: bool = False) -> List[Dict[str, Any]]:
    """Older captures that recorded only the final-snapshot share (no paired per-interval median)."""
    nodes = rk_nodes()
    for node in nodes:
        node["mode"] = mode
        if null:
            node["timeseries_stats"][field] = _ts_stat(None)
        else:
            del node["timeseries_stats"][field]
    return nodes


def r6_rate_cluster(target: str, node_rates: List[float], merged_rate: Optional[float] = None) -> Dict[str, Any]:
    """Merged cluster whose nodes observed `node_rates` writes/s; `merged_rate` forges the merged summary."""
    nodes = [(k3s_node if target == "k3s" else rk_node)(n) for n in NODE_NAMES]
    for node, rate in zip(nodes, node_rates):
        node["summary"]["latency"]["api"]["writes"]["rate_per_sec"] = rate
    rep = merged(nodes)
    if merged_rate is not None:
        rep["summary"]["latency"]["api"]["writes"]["rate_per_sec"] = merged_rate
    return rep


def r6_forged_pct(fam: str, pf: str, value: float, rep: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Astra R6 P1-4 repro: a merged K3s summary percentile that no node observed."""
    rep = k3s_cluster() if rep is None else rep
    rep["summary"]["latency"]["api"][fam][pf] = value
    return rep


def r6_varied_pct_cluster() -> Dict[str, Any]:
    """Nodes with DIFFERENT write p95s (24.6 / 30 / 24.6 ms): the merged figure is the worst node's 30 ms."""
    nodes = [k3s_node(n) for n in NODE_NAMES]
    nodes[1]["summary"]["latency"]["api"]["writes"]["p95_ms"] = 30.0
    return merged(nodes)


def r6_rk_writes_p95_32() -> Dict[str, Any]:
    return rk_cluster(api_writes=_lat(5.0, 32.0, 40.0, 60_000, 0.7))


def _obs(mod: Any, rep: Dict[str, Any]) -> Dict[str, Any]:
    probs = mod.latency_observation_problems(rep, 1)
    return {"verdict": "FAIL" if probs else "PASS", "errors": probs}


def _rate_is(mod: Any, rep: Dict[str, Any], fam: str, want: float) -> Dict[str, Any]:
    got = mod.api_family_rate(rep, fam)
    return {"verdict": "PASS" if got == (want, None) else f"RATE-{got}", "errors": []}


R6_SCHEMA_NAMES = ("mode", "api", "report")


def r6_schema_named_nodes(**kw: Any) -> List[Dict[str, Any]]:
    """Astra R6 P1-14 repro: nodes named like fixed schema keys / metric-id prefixes / the report mode."""
    return [rk_node(h, **kw) for h in R6_SCHEMA_NAMES]


def r6_cli_text(mod: Any, nodes: List[Dict[str, Any]], quiet: bool) -> Tuple[str, Dict[str, Any]]:
    """`mod.main` end-to-end (default text formatter unless `quiet`); returns (stdout, published report)."""
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        base, ver, out = root / "k3s.json", root / "v.json", root / "out.json"
        base.write_text(json.dumps(k3s_cluster()), encoding="utf-8")
        ver.write_text(json.dumps(RK_VERSION), encoding="utf-8")
        argv = ["--baseline-report", str(base), "--server-version-json", str(ver), "--report-out", str(out)]
        for i, node in enumerate(nodes):
            p = root / f"node{i}.json"
            p.write_text(json.dumps(node), encoding="utf-8")
            argv += ["--rustkube-node-report", str(p)]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            mod.main(argv + (["--quiet"] if quiet else []))
        return buf.getvalue(), json.loads(out.read_text(encoding="utf-8"))


def _schema_intact(rep: Dict[str, Any], text: str, quiet: bool, want_failed: Tuple[str, ...]) -> List[str]:
    bad: List[str] = []
    for key in ("schema_version", "type", "graph_node", "verdict", "mode", "baseline_k3s", "rustkube", "settings",
                "exit_criteria", "metrics", "throughput", "parity", "harness_side_by_side", "summary", "errors"):
        if key not in rep:
            bad.append(f"schema key {key!r} missing")
    if rep.get("mode") != "report":
        bad.append(f"mode={rep.get('mode')!r}")
    ids = [m.get("id") for m in rep.get("metrics") or []]
    for mid in ("api_all_p50_ms", "api_write_p95_ms", "api_read_p99_ms"):
        if mid not in ids:
            bad.append(f"metric id {mid} rewritten")
    fields = [p.get("field") for p in rep.get("parity") or []]
    if "latency.api.all.rate_per_sec" not in fields:
        bad.append("parity field rewritten")
    if tuple((rep.get("summary") or {}).get("failed_metrics") or ()) != want_failed:
        bad.append(f"failed_metrics={(rep.get('summary') or {}).get('failed_metrics')}")
    if not quiet and ("(mode=report)" not in text or "api_all_p50_ms" not in text):
        bad.append("text summary rewritten")
    return bad


def r6_schema_names(mod: Any, quiet: bool, regress: bool) -> Dict[str, Any]:
    nodes = r6_schema_named_nodes(api_writes=_lat(5.0, 32.0, 40.0, 60_000, 0.7)) if regress \
        else r6_schema_named_nodes()
    text, rep = r6_cli_text(mod, nodes, quiet)
    bad = _schema_intact(rep, text, quiet, ("api_write_p95_ms",) if regress else ())
    return {"verdict": rep.get("verdict") if not bad else "SCHEMA-REWRITTEN", "errors": bad}


def r6_dynamic_map_keys(mod: Any) -> Dict[str, Any]:
    out = mod.redact_report({"mode": "report", "per_node": {R5_HOST_KEY: {R5_HOST_KEY: R5_HOST_KEY}},
                             "id": "api_all_p50_ms", "detail": f"seen on {R5_HOST_KEY}"}, [R5_HOST_KEY, "api"])
    ok = (R5_HOST_KEY not in json.dumps(out) and out.get("mode") == "report" and out.get("id") == "api_all_p50_ms"
          and "per_node" in out)
    return {"verdict": "PASS" if ok else "LEAK-OR-REWRITE", "errors": [json.dumps(out)]}


def r6_side_by_side_typed(mod: Any) -> Dict[str, Any]:
    """An object-valued baseline target.version never reaches harness_side_by_side (typed provenance only)."""
    base = set_path(k3s_cluster(), ("target", "version"), {R5_HOST_KEY: "v1.37.2+k3s1"})
    rep = mod.compare(base, rk_cluster(), mod.verify_rustkube_identity(RK_VERSION))
    sbs = rep.get("harness_side_by_side") or {}
    vals = [rep.get("baseline_k3s", {}).get("version"),
            ((sbs.get("base") or {}).get("target") or {}).get("version")]
    leaked = any(not isinstance(v, (str, type(None))) for v in vals) or R5_HOST_KEY in json.dumps(rep)
    return {"verdict": "LEAKED" if leaked else rep.get("verdict"), "errors": rep.get("errors")}


def astra_r6_scenarios() -> List[Tuple[str, Callable[[Any], Dict[str, Any]], str, Optional[Tuple[str, str]]]]:
    def c(mod: Any, base: Any, cand: Any, **kw: Any) -> Dict[str, Any]:
        return mod.compare(base, cand, mod.verify_rustkube_identity(RK_VERSION), **kw)

    pp = "bench_per_pod_overhead"
    w95 = "api_write_p95_ms"
    return [
        # --- R6 P1-1: a capture's per-pod summary must BE its recorded paired per-interval median ---
        ("r6_p1_1_premerge_runtime_median_contradicts", lambda m: _vn(m, r6_median_contradicts()), "FAIL", None),
        ("r6_p1_1_premerge_shim_median_contradicts", lambda m: _vn(m, r6_median_contradicts(
            SHIM_PP, 64.0 * KIB, shim=True)), "FAIL", None),
        ("r6_p1_1_premerge_median_off_by_one_byte", lambda m: _vn(m, r6_median_contradicts(
            median=round(2 * MIB / 23, 2) + 1.0)), "FAIL", None),
        ("r6_p1_1_premerge_median_within_rounding_ok", lambda m: _vn(m, r6_median_contradicts(
            median=round(2 * MIB / 23, 2) + 0.005)), "PASS", None),
        ("r6_p1_1_premerge_continuous_without_median", lambda m: _vn(m, r6_unpaired()), "FAIL", None),
        ("r6_p1_1_premerge_continuous_null_median", lambda m: _vn(m, r6_unpaired(null=True)), "FAIL", None),
        ("r6_p1_1_premerge_single_shot_null_median", lambda m: _vn(m, r6_unpaired(mode="single_shot", null=True)),
         "FAIL", None),
        ("r6_p1_1_premerge_single_shot_contradicts", lambda m: _vn(m, r6_median_contradicts(mode="single_shot")),
         "FAIL", None),
        ("r6_p1_1_premerge_single_shot_without_median_ok", lambda m: _vn(m, r6_unpaired(mode="single_shot")),
         "PASS", None),
        ("r6_p1_1_cli_median_2mib_vs_summary_89kib", lambda m: cli_report(m, nodes=r6_median_contradicts()),
         "FAIL", (pp, "FAIL")),
        ("r6_p1_1_merge_contradicting_node_unknown", lambda m: c(m, k3s_cluster(), merged(r6_median_contradicts())),
         "FAIL", (pp, "FAIL")),
        # --- R6 P1-3: merged rate == round(sum of node rates, 4) exactly; parity uses the recomputed sum ---
        ("r6_p1_3_node_sum_0_0003_vs_merged_0_0004", lambda m: _obs(m, r6_rate_cluster(
            "k3s", [0.0001] * 3, 0.0004)), "FAIL", None),
        ("r6_p1_3_rounded_node_sum_ok", lambda m: _obs(m, r6_rate_cluster("k3s", [0.0001] * 3)), "PASS", None),
        ("r6_p1_3_parity_rate_recomputed", lambda m: _rate_is(m, r6_rate_cluster(
            "k3s", [0.0001] * 3, 0.0004), "writes", 0.0003), "PASS", None),
        ("r6_p1_3_end_to_end_forged_parity", lambda m: c(m, r6_rate_cluster("k3s", [0.0001] * 3, 0.0004),
                                                         r6_rate_cluster("rustkube", [0.0001, 0.0001, 0.0002])),
         "FAIL", None),
        # --- R6 P1-4: every merged percentile == the worst node's percentile ---
        ("r6_p1_4_forged_35ms_baseline_write_p95", lambda m: c(m, r6_forged_pct("writes", "p95_ms", 35.0),
                                                               r6_rk_writes_p95_32()), "FAIL", None),
        ("r6_p1_4_real_baseline_catches_32ms_regression", lambda m: c(m, k3s_cluster(), r6_rk_writes_p95_32()),
         "FAIL", (w95, "FAIL")),
        ("r6_p1_4_forged_all_p50", lambda m: _obs(m, r6_forged_pct("all", "p50_ms", 99.0)), "FAIL", None),
        ("r6_p1_4_forged_reads_p99", lambda m: _obs(m, r6_forged_pct("reads", "p99_ms", 999.0)), "FAIL", None),
        ("r6_p1_4_deflated_writes_p95", lambda m: _obs(m, r6_forged_pct("writes", "p95_ms", 20.0)), "FAIL", None),
        ("r6_p1_4_worst_node_percentile_ok", lambda m: _obs(m, r6_varied_pct_cluster()), "PASS", None),
        # --- R6 P1-14: redaction never rewrites fixed schema keys or stable metric ids ---
        ("r6_p1_14_schema_named_nodes_quiet", lambda m: r6_schema_names(m, quiet=True, regress=False), "PASS",
         None),
        ("r6_p1_14_schema_named_nodes_text", lambda m: r6_schema_names(m, quiet=False, regress=False), "PASS",
         None),
        ("r6_p1_14_schema_named_nodes_failed_ids", lambda m: r6_schema_names(m, quiet=False, regress=True),
         "FAIL", None),
        ("r6_p1_14_dynamic_map_keys_redacted", r6_dynamic_map_keys, "PASS", None),
        ("r6_p1_13_side_by_side_typed", r6_side_by_side_typed, "FAIL", None),
    ]


# ---------------------------------------------------------------------------
# Astra R7 P1 repro (in scope: an archived merged baseline bypassing the paired-median check)
# ---------------------------------------------------------------------------

EVID = "paired_median_evidence"


def r7_r6_captures() -> List[Dict[str, Any]]:
    """The unmodified R6 K3s fixtures: three continuous captures whose summaries carry per-pod shares but that
    never recorded the paired per-interval median (`timeseries_stats.<field>.p50`)."""
    nodes = [k3s_node(n) for n in NODE_NAMES]
    for node in nodes:
        for field in cb.PAIRED_PER_POD_FIELDS:
            del node["timeseries_stats"][field]
    return nodes


def r7_strip_evidence(rep: Dict[str, Any], idx: Optional[int] = None) -> Dict[str, Any]:
    for i, entry in enumerate(rep["summary"]["shim_accounting"]["node_per_pod"]):
        if idx is None or i == idx:
            del entry[EVID]
    return rep


def r7_r6_archive() -> Dict[str, Any]:
    """What the R6 merger wrote for `r7_r6_captures()`: every node's summary share copied into `node_per_pod`
    unverified, with no per-node median evidence (merged reports keep no timeseries, so this is the same
    archive byte for byte apart from `captured_at_utc`)."""
    return r7_strip_evidence(k3s_cluster())


def r7_forged_contradiction(delta: Optional[float] = None) -> Dict[str, Any]:
    """A merged archive whose per-node runtime shares (and worst-node scalar) were deflated to the
    final-snapshot-style 2 MiB / 23 pods while each node's persisted recorded median still says ~7.5 MiB/pod.
    With `delta`, only node #1's recorded median is moved by `delta` bytes away from its (honest) share."""
    rep = k3s_cluster()
    sh = rep["summary"]["shim_accounting"]
    if delta is not None:
        entry = sh["node_per_pod"][1]
        entry[EVID][RT_PP]["recorded_p50"] = entry[RT_PP] + delta
        return rep
    share = round(2 * MIB / 23, 2)
    for entry in sh["node_per_pod"]:
        entry[RT_PP] = share
    sh[RT_PP] = share
    return rep


def r7_forged_evidence(idx: int = 0, field: str = RT_PP, mode: Optional[str] = None,
                       **ev: Any) -> Dict[str, Any]:
    """A merged archive with node `idx`'s persisted evidence for `field` (and/or capture mode) rewritten."""
    rep = k3s_cluster()
    entry = rep["summary"]["shim_accounting"]["node_per_pod"][idx]
    if mode is not None:
        entry[EVID]["capture_mode"] = mode
    entry[EVID][field].update(ev)
    return rep


def r7_single_shot_archive() -> Dict[str, Any]:
    """Freshly merged single-shot captures without recorded medians (paired by construction)."""
    nodes = [k3s_node(n) for n in NODE_NAMES]
    for node in nodes:
        node["mode"] = "single_shot"
        for field in cb.PAIRED_PER_POD_FIELDS:
            del node["timeseries_stats"][field]
    return merged(nodes)


def _pm(mod: Any, rep: Dict[str, Any]) -> Dict[str, Any]:
    probs = mod.paired_per_pod_problems(rep)
    return {"verdict": "FAIL" if probs else "PASS", "errors": probs}


def astra_r7_scenarios() -> List[Tuple[str, Callable[[Any], Dict[str, Any]], str, Optional[Tuple[str, str]]]]:
    def base(mod: Any, rep: Any) -> Dict[str, Any]:
        return cli_report(mod, nodes=rk_nodes(), base=rep)

    def base_nodes(mod: Any, nodes: List[Dict[str, Any]], archive: Any = None) -> Dict[str, Any]:
        return cli_report(mod, nodes=rk_nodes(), base=archive, base_nodes=nodes)

    return [
        # Astra's exact repro: the same three continuous R6 captures in both CLI forms must FAIL alike.
        ("r7_p1_r6_captures_via_baseline_node_report", lambda m: base_nodes(m, r7_r6_captures()), "FAIL", None),
        ("r7_p1_r6_archive_via_baseline_report", lambda m: base(m, r7_r6_archive()), "FAIL", None),
        ("r7_p1_one_node_without_evidence", lambda m: base(m, r7_strip_evidence(k3s_cluster(), 1)), "FAIL", None),
        ("r7_p1_fresh_r8_archive_ok", lambda m: base(m, k3s_cluster()), "PASS", ("bench_per_pod_overhead", "PASS")),
        ("r7_p1_fresh_r8_captures_ok", lambda m: base_nodes(m, [k3s_node(n) for n in NODE_NAMES]), "PASS", None),
        # the source captures remain the clean path for a pre-R8 archive (it must re-merge to the same figures)
        ("r7_p1_pre_r8_archive_with_source_captures_ok", lambda m: base_nodes(
            m, phase0_k3s_nodes(), r7_strip_evidence(phase0_archived_merge())), "PASS", None),
        # forged archives: per-node summary vs the persisted recorded median
        ("r7_p1_forged_deflated_shares_vs_median", lambda m: base(m, r7_forged_contradiction()), "FAIL", None),
        ("r7_p1_forged_median_off_by_one_byte", lambda m: _pm(m, r7_forged_contradiction(1.0)), "FAIL", None),
        ("r7_p1_forged_median_within_rounding_ok", lambda m: _pm(m, r7_forged_contradiction(0.005)), "PASS", None),
        ("r7_p1_forged_shim_median", lambda m: _pm(m, r7_forged_evidence(2, SHIM_PP, recorded_p50=1.0)), "FAIL",
         None),
        ("r7_p1_continuous_claims_single_snapshot", lambda m: _pm(m, r7_forged_evidence(
            paired_by="single_snapshot", recorded_p50=None)), "FAIL", None),
        ("r7_p1_unverified_share_with_matching_median", lambda m: _pm(m, r7_forged_evidence(paired_by=None)),
         "FAIL", None),
        ("r7_p1_single_snapshot_with_contradicting_median", lambda m: _pm(m, r7_forged_evidence(
            mode="single_shot", paired_by="single_snapshot", recorded_p50=2.0 * MIB)), "FAIL", None),
        ("r7_p1_missing_capture_mode", lambda m: _pm(m, r7_forged_evidence(mode="")), "FAIL", None),
        ("r7_p1_single_shot_archive_ok", lambda m: _pm(m, r7_single_shot_archive()), "PASS", None),
    ]


def _bump_core(nodes: List[Dict[str, Any]], idx: int, delta: int) -> List[Dict[str, Any]]:
    mem = nodes[idx]["summary"]["memory_process"]
    mem["total_plumbing_excl_dns_pss_bytes"] += delta
    return nodes


def _zero_write_node_set() -> List[Dict[str, Any]]:
    """Astra R1 P1-3 repro: node b has 0 write samples and a null write p95 (merge would hide it)."""
    nodes = rk_nodes()
    set_path(nodes[1], ("summary", "latency", "api", "writes", "count"), 0)
    set_path(nodes[1], ("summary", "latency", "api", "writes", "p95_ms"), None)
    return nodes


def _normalize_kw(kw: Dict[str, Any]) -> Dict[str, Any]:
    if kw.pop("metric_threshold_free", False):
        kw["overrides"] = {"api_write_p95_ms": 1000.0}
    return kw


def evaluate_scenarios(mod: Any) -> List[str]:
    """Return a list of human-readable expectation mismatches for module `mod`."""
    orig_compare = mod.compare

    def compare_shim(*a: Any, **kw: Any) -> Dict[str, Any]:
        return orig_compare(*a, **_normalize_kw(kw))

    mismatches: List[str] = []
    for name, fn, verdict, item in scenarios():
        try:
            rep = fn(_Proxy(mod, compare_shim))
        except Exception as exc:  # a crash is a detected mutant / failing test
            mismatches.append(f"{name}: raised {type(exc).__name__}: {exc}")
            continue
        if rep.get("verdict") != verdict:
            mismatches.append(f"{name}: verdict {rep.get('verdict')} != {verdict}; errors={rep.get('errors')}")
        if item is not None:
            iid, status = item
            found = [x for x in rep.get("exit_criteria", []) + rep.get("metrics", []) if x.get("id") == iid]
            if not found or found[0].get("status") != status:
                got = found[0].get("status") if found else "absent"
                mismatches.append(f"{name}: {iid} status {got} != {status}")
    return mismatches


class _Proxy:
    def __init__(self, mod: Any, compare_fn: Callable[..., Dict[str, Any]]) -> None:
        self._mod = mod
        self.compare = compare_fn

    def __getattr__(self, item: str) -> Any:
        return getattr(self._mod, item)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class GraphContractTests(unittest.TestCase):
    def _node_block(self) -> List[str]:
        lines = GRAPH_YAML.read_text(encoding="utf-8").splitlines()
        start = lines.index(f"- id: {cb.GRAPH_NODE_ID}")
        block: List[str] = []
        for ln in lines[start + 1:]:
            if ln.startswith("- id: "):
                break
            block.append(ln)
        return block

    def _list_field(self, block: List[str], field: str) -> List[str]:
        out: List[str] = []
        inside = False
        for ln in block:
            if ln.startswith(f"  {field}:"):
                inside = True
                continue
            if inside:
                if ln.startswith("  - "):
                    out.append(ln[4:].strip().strip("'\""))
                else:
                    break
        return out

    def test_exit_criteria_verbatim_from_graph_yaml(self) -> None:
        block = self._node_block()
        self.assertEqual(self._list_field(block, "exit_criteria"), [t for _i, t in cb.EXIT_CRITERIA])
        self.assertIn("kind: test-gate", "\n".join(block))
        self.assertIn("k3s-baseline-captured", self._list_field(block, "depends_on"))

    def test_limits_derive_from_exit_criteria_text(self) -> None:
        texts = dict(cb.EXIT_CRITERIA)
        self.assertEqual(float(re.search(r"<= (\d+) MiB", texts["bench_3node_pss_hard_gate"]).group(1)),
                         cb.PSS_3NODE_LIMIT_MIB)
        self.assertTrue(texts["bench_3node_pss_hard_gate"].startswith(f"{cb.EXPECTED_NODE_COUNT}-node"))
        self.assertEqual(float(re.search(r"<= (\d+) ms", texts["bench_api_write_p95_normal"]).group(1)),
                         cb.API_WRITE_P95_LIMIT_MS)
        self.assertEqual(float(re.search(r"< (\d+) MiB", texts["bench_per_pod_overhead"]).group(1)) * MIB,
                         cb.PER_POD_OVERHEAD_LIMIT_BYTES)

    def test_pss_limit_agrees_with_harness_adr019_ceiling(self) -> None:
        rep = rk_cluster()
        checks = {c["id"]: c for c in measure.evaluate_budgets(rep)["checks"]}
        self.assertEqual(checks["adr019_plumbing_pss_hard_ceiling"]["limit"], cb.PSS_3NODE_LIMIT_MIB)
        self.assertEqual(checks["overview_api_write_p95_normal"]["limit"], cb.API_WRITE_P95_LIMIT_MS)


class HarnessSchemaContractTests(unittest.TestCase):
    def test_uses_in_repo_harness_schema_v1(self) -> None:
        self.assertEqual(measure.SCHEMA_VERSION, 1)
        self.assertEqual(pathlib.Path(measure.__file__).resolve(), (HARNESS_DIR / "measure.py").resolve())

    def test_metric_paths_shared_with_harness_diff_metrics(self) -> None:
        harness_paths = {tuple(p) for _l, _id, p, _d, _u in measure.DIFF_METRICS}
        mine = {m[2] for m in cb.COMPARE_METRICS}
        shared = {
            ("memory_process", "total_plumbing_excl_dns_pss_bytes"),
            ("memory_process", "by_role", "control_plane", "pss_bytes"),
            ("latency", "api", "all", "p50_ms"), ("latency", "api", "all", "p95_ms"),
            ("latency", "api", "all", "p99_ms"), ("latency", "api", "writes", "p95_ms"),
            ("latency", "etcd_mutations", "p50_ms"), ("latency", "etcd_mutations", "p95_ms"),
            ("latency", "etcd_mutations", "p99_ms"),
            ("cpu_and_scheduling", "idle_cpu_percent_of_one_core"), ("cpu_and_scheduling", "wakeups_per_sec"),
            ("alloc_churn", "alloc_bytes_per_sec"),
        }
        self.assertTrue(shared <= harness_paths, shared - harness_paths)
        self.assertTrue(shared <= mine, shared - mine)

    def test_peak_metric_keys_are_harness_timeseries_trackers(self) -> None:
        trackers = measure._create_ts_trackers()
        for _mid, _l, path, _d, _u in cb.PEAK_METRICS:
            self.assertIn(path[0], trackers)
            self.assertIn(path[1], trackers[path[0]].to_dict())

    def test_every_compare_path_exists_in_a_merged_harness_report(self) -> None:
        for rep in (k3s_cluster(), rk_cluster()):
            for mid, _l, path, _d, _u, _t, cpath, _k in cb.COMPARE_METRICS:
                present, _ = cb._get_path(rep["summary"], path)
                self.assertTrue(present, (rep["target"]["detected"], mid))
                if cpath is not None:
                    self.assertTrue(cb._get_path(rep["summary"], cpath)[0], (mid, cpath))
            for key in ("pod_count", "per_pod_shim_pss_bytes", "per_pod_runtime_amortized_pss_bytes"):
                self.assertIn(key, rep["summary"]["shim_accounting"])
            self.assertEqual(rep["mode"], "merged_cluster")
            self.assertEqual(rep["target"]["node_count"], 3)

    def test_end_to_end_real_measure_capture_merge_and_compare(self) -> None:
        """Real measure.py captures over a fake /proc + loopback mock metrics, then per-node validate + merge.

        The RustKube control plane is the shipped `rustkube-server-single` binary (Astra R1 P1-2): its
        /proc comm is the 15-char truncation `rustkube-server`, and each node has its own hostname (P1-1).
        """
        sys.path.insert(0, str(HARNESS_DIR))
        try:
            import test_measure as tm  # noqa: WPS433 - harness's own fixture helpers
        finally:
            sys.path.remove(str(HARNESS_DIR))
        k3s_srv, k3s_port = tm._start_mock_server("k3s")
        rk_srv, rk_port = tm._start_mock_server("rustkube")
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                k3s_nodes, rk_nodes = [], []
                for i in range(3):
                    pk, ck, pr, cr = (root / f"pk{i}", root / f"ck{i}", root / f"pr{i}", root / f"cr{i}")
                    for d in (pk, ck, pr, cr):
                        d.mkdir()
                    for d in (pk, pr):
                        (d / "meminfo").write_text("MemTotal:       32768000 kB\n", encoding="utf-8")
                    tm._write_fake_proc_entry(
                        pk, 100, "k3s-server", ["/usr/local/bin/k3s", "server"], pss_kib=750_000,
                        pss_anon_kib=700_000, pss_file_kib=50_000, rss_kib=760_000, priv_dirty_kib=690_000,
                        cgroup_rel="/system.slice/k3s.service")
                    tm._write_fake_proc_entry(
                        pk, 101, "containerd", ["containerd"], pss_kib=132_000, pss_anon_kib=112_000,
                        pss_file_kib=20_000, rss_kib=135_000, priv_dirty_kib=110_000,
                        cgroup_rel="/system.slice/containerd.service")
                    for idx in range(10):
                        tm._write_fake_proc_entry(
                            pk, 200 + idx, "containerd-shim", ["containerd-shim-runc-v2", "-id", f"p{idx}"],
                            pss_kib=11_000, pss_anon_kib=9_000, pss_file_kib=2_000, rss_kib=11_500,
                            priv_dirty_kib=9_000, cgroup_rel=f"/kubepods.slice/p{idx}")
                    tm._write_fake_cgroup(
                        ck, "/system.slice/k3s.service", current=800 * MIB, anon=710 * MIB, file_b=70 * MIB,
                        shmem=4 * MIB, slab_unreclaimable=12 * MIB, sock=2 * MIB, pagetables=4 * MIB)
                    tm._write_fake_proc_entry(
                        pr, 300, "rustkube-server", ["/usr/bin/rustkube-server-single", "--config", "x"],
                        pss_kib=24_576,
                        pss_anon_kib=17_408, pss_file_kib=7_168, rss_kib=25_600, priv_dirty_kib=17_000,
                        cgroup_rel="/system.slice/rustkube.service")
                    tm._write_fake_proc_entry(
                        pr, 302, "rustkube-rt", ["/usr/bin/rustkube-rt"], pss_kib=1_748, pss_anon_kib=1_024,
                        pss_file_kib=724, rss_kib=1_900, priv_dirty_kib=1_000,
                        cgroup_rel="/system.slice/rustkube.service")
                    tm._write_fake_cgroup(
                        cr, "/system.slice/rustkube.service", current=30 * MIB, anon=20 * MIB, file_b=8 * MIB,
                        shmem=512 * KIB, slab_unreclaimable=MIB, sock=64 * KIB, pagetables=128 * KIB)
                    common = ["--proc-root", None, "--cgroup-root", None, "--rate-window", "0.2s",
                              "--no-kubectl", "--bpftool-bin", "nonexistent-bpftool-bin"]
                    for target, proc, cg, port, outs in (("k3s", pk, ck, k3s_port, k3s_nodes),
                                                         ("rustkube", pr, cr, rk_port, rk_nodes)):
                        out = root / f"{target}-{i}.json"
                        argv = list(common)
                        argv[1], argv[3] = str(proc), str(cg)
                        with unittest.mock.patch.object(measure.socket, "gethostname",
                                                        return_value=f"e2e-{target}-node-{i}"):
                            rc = measure.main(["--target", target, *argv, "--metrics-url",
                                               f"http://127.0.0.1:{port}/metrics", "-o", str(out)])
                        self.assertEqual(rc, 0)
                        outs.append(str(out))
                for path in rk_nodes:
                    node = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
                    cp = node["summary"]["memory_process"]["by_role"]["control_plane"]
                    self.assertEqual(cp["count"], 1, "rustkube-server-single not classified as control plane")
                    self.assertGreater(cp["pss_bytes"], 0)
                k3s_merged, rk_merged = root / "k3s-3node.json", root / "rk-3node.json"
                for nodes, out in ((k3s_nodes, k3s_merged), (rk_nodes, rk_merged)):
                    self.assertEqual(measure.main(["--merge", *nodes, "-o", str(out)]), 0)
                vjson = root / "version.json"
                vjson.write_text(json.dumps(RK_VERSION), encoding="utf-8")
                out = root / "cmp.json"
                # The pre-merged report is rejected (merging hides per-node gaps) ...
                rc = cb.main(["--baseline-report", str(k3s_merged), "--rustkube-report", str(rk_merged),
                              "--server-version-json", str(vjson), "--report-out", str(out), "--quiet"])
                self.assertEqual(rc, 1)
                # ... the per-node captures are validated individually, then merged and compared.
                node_args = [a for path in rk_nodes for a in ("--rustkube-node-report", path)]
                # The mock k3s apiserver serves ~half the write rate of the mock RustKube one: at the default
                # 10% tolerance the write-latency SLO is not judged at an equivalent workload (R4 P1-2).
                rc = cb.main(["--baseline-report", str(k3s_merged), *node_args,
                              "--server-version-json", str(vjson), "--report-out", str(out), "--quiet"])
                rep = json.loads(out.read_text(encoding="utf-8"))
                self.assertEqual(rc, 1)
                self.assertIn("write workload not equivalent", gate(rep, "bench_api_write_p95_normal")["detail"])
                rc = cb.main(["--baseline-report", str(k3s_merged), *node_args, "--throughput-tolerance-pct", "90",
                              "--server-version-json", str(vjson), "--report-out", str(out), "--quiet"])
                text = out.read_text(encoding="utf-8")
                rep = json.loads(text, parse_constant=lambda s: self.fail(f"non-strict JSON constant {s}"))
                self.assertEqual(rc, 0, json.dumps(rep["errors"] + rep["summary"]["failed_metrics"]))
                self.assertEqual(rep["verdict"], "PASS")
                self.assertEqual([g["status"] for g in rep["exit_criteria"]], ["PASS"] * 3)
                self.assertGreater(metric(rep, "core_plumbing_pss_mib")["ratio_k3s_over_rustkube"], 10.0)
                self.assertGreater(metric(rep, "control_plane_pss_mib")["rustkube"], 0.0)
                self.assertEqual(rep["rustkube"]["distinct_node_identities"], 3)
                self.assertNotIn("e2e-rustkube-node-", text)
                self.assertEqual(rep["harness"]["baseline_schema_version"], 1)
                self.assertIn("metrics", rep["harness_side_by_side"])
                hn = socket.gethostname()
                if len(hn) >= 4:
                    self.assertNotIn(hn, text)
        finally:
            for srv in (k3s_srv, rk_srv):
                srv.shutdown()
                srv.server_close()


class BehaviorTests(unittest.TestCase):
    def test_scenario_table(self) -> None:
        self.assertEqual(evaluate_scenarios(cb), [])

    def test_pass_report_shape_and_ratios(self) -> None:
        rep = run_compare(k3s_cluster(), rk_cluster())
        self.assertEqual(rep["verdict"], "PASS", rep["errors"])
        self.assertEqual(rep["graph_node"], "test-bench-vs-k3s-baseline")
        self.assertEqual([g["criterion"] for g in rep["exit_criteria"]], [t for _i, t in cb.EXIT_CRITERIA])
        pss = metric(rep, "core_plumbing_pss_mib")
        self.assertEqual(pss["ratio_kind"], "reduction")
        self.assertAlmostEqual(pss["baseline_k3s"] / pss["rustkube"], pss["ratio_k3s_over_rustkube"], places=3)
        self.assertGreater(pss["reduction_pct"], 90.0)
        p95 = metric(rep, "api_all_p95_ms")
        self.assertEqual(p95["ratio_kind"], "speedup")
        self.assertAlmostEqual(p95["ratio_k3s_over_rustkube"], round(23.7 / 12.0, 4))
        self.assertAlmostEqual(p95["delta"], 12.0 - 23.7, places=3)
        per_pod = gate(rep, "bench_per_pod_overhead")
        self.assertEqual(per_pod["components"]["pod_count"], 69)
        self.assertAlmostEqual(per_pod["actual"], round(6 * MIB / 69 / KIB, 4), places=3)
        self.assertEqual(metric(rep, "core_plumbing_pss_peak_mib")["status"], "SKIP")
        self.assertEqual(rep["throughput"]["api_all_rate_per_sec"]["ratio_rustkube_over_k3s"], 1.0)
        self.assertEqual(rep["warnings"], [])
        self.assertTrue(rep["harness_side_by_side"]["budget_gates"]["candidate_passed"] in (True, False))

    def test_every_listed_metric_is_compared(self) -> None:
        rep = run_compare(k3s_cluster(), rk_cluster())
        ids = [m["id"] for m in rep["metrics"]]
        expected = [m[0] for m in cb.COMPARE_METRICS] + [cb.PER_POD_METRIC_ID] + [m[0] for m in cb.PEAK_METRICS]
        self.assertEqual(ids, expected)
        required_fail = [m for m in rep["metrics"] if m["tier"] == cb.REQUIRED and m["status"] != "PASS"]
        self.assertEqual(required_fail, [])

    def test_every_required_metric_fails_closed_when_missing_nan_or_bool(self) -> None:
        for mid, _l, path, _d, _u, tier, _c, _k in cb.COMPARE_METRICS:
            if tier != cb.REQUIRED:
                continue
            for bad in ("__delete__", None, float("nan"), float("-inf"), True, "12"):
                cand = rk_cluster()
                if bad == "__delete__":
                    del_path(cand, ("summary",) + path)
                else:
                    set_path(cand, ("summary",) + path, bad)
                rep = run_compare(k3s_cluster(), cand)
                self.assertEqual(rep["verdict"], "FAIL", (mid, bad))
                self.assertEqual(metric(rep, mid)["status"], "FAIL", (mid, bad))

    def test_zero_sample_latency_fails_each_family(self) -> None:
        for fam in ("all", "writes", "reads"):
            rep = run_compare(k3s_cluster(), _cand_with(("latency", "api", fam, "count"), 0))
            self.assertEqual(rep["verdict"], "FAIL", fam)
            prefix = {"all": "api_all", "writes": "api_write", "reads": "api_read"}[fam]
            self.assertIn("zero_sample", metric(rep, f"{prefix}_p50_ms")["detail"])
            base = set_path(k3s_cluster(), ("summary", "latency", "api", fam, "count"), 0)
            self.assertEqual(run_compare(base, rk_cluster())["verdict"], "FAIL", fam)

    def test_min_latency_samples_knob(self) -> None:
        # the floor applies per merged node (coverage) and the merged count must stay their sum (R5 P1-3)
        def cand(per_node: int) -> Dict[str, Any]:
            return merged([rk_node(n, api_writes=_lat(5.0, 14.0, 22.0, per_node, 0.7)) for n in NODE_NAMES])
        rep = run_compare(k3s_cluster(), cand(99), min_samples=100)
        self.assertEqual(gate(rep, "bench_api_write_p95_normal")["status"], "FAIL")
        rep = run_compare(k3s_cluster(), cand(100), min_samples=100)
        self.assertEqual(gate(rep, "bench_api_write_p95_normal")["status"], "PASS")

    def test_non_rustkube_targets_rejected(self) -> None:
        rep = run_compare(k3s_cluster(), rk_cluster(), version=K3S_VERSION)
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertTrue(any("identity unverified" in e for e in rep["errors"]))
        self.assertFalse(rep["rustkube"]["identity"]["verified"])
        raw_version = RK_VERSION["serverVersion"]
        self.assertTrue(cb.verify_rustkube_identity(raw_version)["verified"])
        for bad in (None, [], "rustc", {"serverVersion": None}, {"serverVersion": {"compiler": "rustc"}},
                    {"serverVersion": {"gitCommit": "rustkube", "compiler": "gc"}}):
            self.assertFalse(cb.verify_rustkube_identity(bad)["verified"], bad)
        rep = run_compare(k3s_cluster(), k3s_cluster())
        self.assertTrue(any("target.detected='k3s'" in e for e in rep["errors"]))

    def test_hardware_mismatch_warnings(self) -> None:
        cand = merged([rk_node(n, cpu_count=8, mem_total=4 * 1024 * MIB) for n in NODE_NAMES])
        set_path(cand, ("host", "arch"), "aarch64")
        rep = run_compare(k3s_cluster(), cand)
        self.assertEqual(rep["verdict"], "PASS", rep["errors"])
        joined = "\n".join(rep["warnings"])
        for field in ("host.cpu_count", "host.mem_total_bytes", "host.arch"):
            self.assertIn(field, joined)
        rows = {r["field"]: r for r in rep["parity"]}
        self.assertEqual(rows["host.cpu_count"]["status"], "MISMATCH")
        self.assertEqual(rows["host.cpu_count"]["baseline_k3s"], 12.0)
        self.assertEqual(rows["host.cpu_count"]["rustkube"], 24.0)
        self.assertEqual(rows["host.kernel"]["status"], "MATCH")
        strict = run_compare(k3s_cluster(), cand, fail_on_parity_warnings=True)
        self.assertEqual(strict["verdict"], "FAIL")

    def test_workload_parity_warnings(self) -> None:
        cand = merged([rk_node(n, pods=5, duration=600.0) for n in NODE_NAMES])
        rep = run_compare(k3s_cluster(), cand)
        joined = "\n".join(rep["warnings"])
        self.assertIn("shim_accounting.pod_count", joined)
        self.assertIn("capture.duration_actual_sec", joined)
        busy = merged([rk_node(n, api_all=_lat(4.0, 12.0, 20.0, 400_000, 46.0)) for n in NODE_NAMES])
        rep = run_compare(k3s_cluster(), busy)
        self.assertIn("latency.api.all.rate_per_sec", "\n".join(rep["warnings"]))
        self.assertAlmostEqual(rep["throughput"]["api_all_rate_per_sec"]["ratio_rustkube_over_k3s"], 10.0)
        missing_hw = rk_cluster()
        del missing_hw["host"]["cpu_count"]
        rep = run_compare(k3s_cluster(), missing_hw)
        self.assertIn("host.cpu_count unknown", "\n".join(rep["warnings"]))

    def test_topology_mismatch_is_fatal(self) -> None:
        cand = merged([rk_node(n) for n in NODE_NAMES[:2]] + [rk_node(NODE_NAMES[2])])
        set_path(cand, ("target", "node_count"), 2)
        rep = run_compare(k3s_cluster(), cand)
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertTrue(any("target.node_count mismatch" in e for e in rep["errors"]))

    def test_k3s_version_warning_and_interrupted_capture(self) -> None:
        base = set_path(k3s_cluster(), ("target", "version"), "v1.37.2")
        set_path(base, ("capture", "interrupted"), True)
        rep = run_compare(base, rk_cluster())
        joined = "\n".join(rep["warnings"])
        self.assertIn("does not name a k3s build", joined)
        self.assertIn("interrupted", joined)

    def test_structural_garbage_fails_all_gates(self) -> None:
        for base, cand in ((None, rk_cluster()), (k3s_cluster(), []), ({"schema_version": 1}, rk_cluster()),
                           (k3s_cluster(), {"schema_version": True})):
            rep = run_compare(base, cand)
            self.assertEqual(rep["verdict"], "FAIL")
            self.assertEqual([g["status"] for g in rep["exit_criteria"]], ["FAIL"] * 3)
        diff = measure.diff_reports(k3s_cluster(), rk_cluster())
        rep = run_compare(k3s_cluster(), diff)
        self.assertTrue(any("--diff output" in e for e in rep["errors"]))

    def test_invalid_merged_nodes_rejected(self) -> None:
        cand = rk_cluster()
        cand["invalid_merged_nodes"] = ["bench-node-b"]
        rep = run_compare(k3s_cluster(), cand)
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertNotIn("bench-node-b", json.dumps(rep))

    def test_hostnames_redacted_everywhere(self) -> None:
        rep = run_compare(k3s_cluster(), rk_cluster())
        text = json.dumps(rep)
        for n in NODE_NAMES:
            self.assertNotIn(n, text)
        self.assertNotIn("hostname", text)

    def test_baseline_zero_value_regression(self) -> None:
        base = set_path(k3s_cluster(), ("summary", "alloc_churn", "alloc_bytes_per_sec"), 0.0)
        rep = run_compare(base, rk_cluster())
        self.assertEqual(metric(rep, "alloc_churn_kib_s")["status"], "FAIL")
        cand = set_path(rk_cluster(), ("summary", "alloc_churn", "alloc_bytes_per_sec"), 0.0)
        rep = run_compare(base, cand)
        self.assertEqual(metric(rep, "alloc_churn_kib_s")["status"], "PASS")
        self.assertIsNone(metric(rep, "alloc_churn_kib_s")["ratio_k3s_over_rustkube"])

    def test_peak_metrics_compared_when_both_continuous(self) -> None:
        base, cand = k3s_cluster(), rk_cluster()
        base["timeseries_stats"] = {"total_plumbing_excl_dns_pss_bytes": {"max": 3000 * MIB}}
        cand["timeseries_stats"] = {"total_plumbing_excl_dns_pss_bytes": {"max": 90 * MIB}}
        rep = run_compare(base, cand)
        self.assertEqual(metric(rep, "core_plumbing_pss_peak_mib")["status"], "PASS")
        cand["timeseries_stats"] = {}
        rep = run_compare(base, cand)
        self.assertEqual(metric(rep, "core_plumbing_pss_peak_mib")["status"], "SKIP")
        self.assertIn("coverage", "\n".join(rep["warnings"]))


class AstraR1BlockerTests(unittest.TestCase):
    """Targeted regression tests for the four Astra R1 P1 blockers."""

    # --- P1-1 ---------------------------------------------------------------------------
    def test_p1_1_distinct_node_identities(self) -> None:
        cases = [
            (rk_cluster(), 3, None),
            (rk_single_labeled_3node(), 1, "single-node capture"),
            (rk_single_forged_cluster_fields(), 1, "single-node capture"),
            (merged([rk_node(n) for n in NODE_NAMES[:2]]), 2, None),
            (merged_allow_dups((NODE_NAMES[0], NODE_NAMES[0], NODE_NAMES[1])), 2, "duplicate"),
            (merged_allow_dups(("", NODE_NAMES[1], NODE_NAMES[2])), 0, "empty/invalid"),
            (merged_allow_dups((" pad", NODE_NAMES[1], NODE_NAMES[2])), 0, "empty/invalid"),
            (del_path(rk_cluster(), ("merged_nodes",)), 0, "merged_nodes missing"),
            (set_path(rk_cluster(), ("merged_nodes",), ["x", "y", "z"]), 3, "does not corroborate"),
            (set_path(rk_cluster(), ("host", "hostname"), "a,b,c"), 3, "does not corroborate"),
            (set_path(rk_cluster(), ("target", "node_count"), 4), 3, "target.node_count=4"),
            (set_path(rk_cluster(), ("target", "node_count"), "3"), 3, "target.node_count=non_numeric"),
        ]
        for i, (rep, want_n, want_problem) in enumerate(cases):
            n, problem = cb.distinct_node_identities(rep)
            self.assertEqual(n, want_n, i)
            if want_problem is None:
                self.assertIsNone(problem, i)
            else:
                self.assertIn(want_problem, problem or "", i)

    def test_p1_1_single_capture_labeled_3node_fails_gate_but_would_otherwise_pass(self) -> None:
        cand = rk_single_labeled_3node()
        # (a single node carries 1/3 of the cluster's write throughput; R4 P1-2's equivalence check is
        # relaxed here so the identity gate is the only failing criterion under test)
        rep = run_compare(k3s_cluster(), cand, throughput_tolerance_pct=100.0)
        g = gate(rep, "bench_3node_pss_hard_gate")
        self.assertEqual((rep["verdict"], g["status"], g["counts_for_gate"]), ("FAIL", "FAIL", False))
        self.assertLess(g["actual"], cb.PSS_3NODE_LIMIT_MIB)  # the PSS value itself would have passed
        self.assertEqual(rep["summary"]["failed_exit_criteria"], ["bench_3node_pss_hard_gate"])
        self.assertNotIn("counts_for_gate", gate(run_compare(k3s_cluster(), rk_cluster()),
                                                 "bench_3node_pss_hard_gate"))

    # --- P1-2 ---------------------------------------------------------------------------
    def test_p1_2_classifier_matches_rustkube_server_single(self) -> None:
        argv = ["/usr/local/bin/rustkube-server-single", "--data-dir", "/var/lib/rk"]
        for target in ("rustkube", "auto"):
            self.assertEqual(measure.classify_process("rustkube-server", argv, target), ("rustkube", "control_plane"))
            # comm-only (no argv, e.g. zombie): 15-char truncated /proc comm
            self.assertEqual(measure.classify_process("rustkube-server", [], target), ("rustkube", "control_plane"))
        self.assertIsNone(measure.classify_process("rustkube-server", argv, "k3s"))
        self.assertEqual(measure.classify_process("rustkube-rt", ["/usr/bin/rustkube-rt"], "rustkube"),
                         ("rustkube", "runtime_daemon"))

    def test_p1_2_control_plane_pss_required_nonzero(self) -> None:
        for bad in (0, None, "__delete__"):
            cand = rk_cluster()
            path = ("summary",) + cb.CONTROL_PLANE_PSS_PATH
            del_path(cand, path) if bad == "__delete__" else set_path(cand, path, bad)
            rep = run_compare(k3s_cluster(), cand)
            self.assertEqual(rep["verdict"], "FAIL", bad)
            self.assertTrue(any("rustkube: summary.memory_process.by_role.control_plane.pss_bytes" in e
                                for e in rep["errors"]), (bad, rep["errors"]))
        # Runtime daemon alone satisfies process_count/core_process_count but not the control-plane check.
        node = rk_node(NODE_NAMES[0], cp_pss=0)
        errs = cb.validate_report(node, "n", "rustkube")
        self.assertEqual(errs, ["n: summary.memory_process.by_role.control_plane.pss_bytes is 0 "
                                "(control-plane process not matched)"])
        self.assertEqual(cb.validate_report(rk_node(NODE_NAMES[0]), "n", "rustkube"), [])

    # --- P1-3 ---------------------------------------------------------------------------
    def test_p1_3_merge_would_hide_bad_node_but_per_node_validation_fails_closed(self) -> None:
        nodes = _zero_write_node_set()
        # The worst-node max / summed counts of the merge still hide node b's missing writes ...
        hidden = merged(copy.deepcopy(nodes))
        self.assertIsNotNone(hidden["summary"]["latency"]["api"]["writes"]["p95_ms"])
        self.assertGreater(hidden["summary"]["latency"]["api"]["writes"]["count"], 0)
        # ... but since Astra R4 P1-3 the merge records per-node coverage, so even the merged report fails.
        rep = run_compare(k3s_cluster(), hidden)
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertTrue(any("merged node #1: latency.api.writes.count 0" in e for e in rep["errors"]), rep["errors"])
        cand, errors = cb.merge_validated_nodes(nodes, 1)
        self.assertIsNone(cand)
        self.assertTrue(any(e.startswith("rustkube node report #1: required api_write_p95_ms") for e in errors),
                        errors)
        self.assertEqual(cb.merge_validated_nodes(rk_nodes(), 1)[1], [])

    def test_p1_3_each_per_node_defect_detected(self) -> None:
        cases: List[Tuple[Tuple[str, ...], Any, str]] = [
            (("capture", "sample_count"), 0, "zero-sample capture"),
            (("summary", "latency", "api", "writes", "count"), 0, "api_write_p95_ms"),
            (("summary", "latency", "api", "writes", "p95_ms"), None, "api_write_p95_ms (latency.api.writes.p95_ms) null"),
            (("summary", "latency", "api", "reads", "p99_ms"), float("nan"), "api_read_p99_ms"),
            (("summary", "latency", "api", "all", "p50_ms"), -1.0, "api_all_p50_ms (latency.api.all.p50_ms) negative"),
            (("summary", "latency", "api", "all", "p95_ms"), float("inf"), "api_all_p95_ms"),
            (("summary", "latency", "api", "available"), False, "latency.api unavailable"),
            (("summary", "memory_process", "total_plumbing_excl_dns_pss_bytes"), True, "core_plumbing_pss_mib"),
            (("summary", "memory_process", "by_role", "control_plane", "pss_bytes"), 0, "control_plane.pss_bytes is 0"),
            (("summary", "memory_process", "process_count"), 0, "process_count"),
            (("host", "hostname"), "", "host.hostname missing/invalid"),
            (("host", "hostname"), "a,b", "host.hostname missing/invalid"),
            (("host", "hostname"), None, "host.hostname missing/invalid"),
            (("mode",), "merged_cluster", "already a merged_cluster report"),
            (("target", "detected"), "k3s", "target.detected='k3s'"),
        ]
        for idx in range(3):
            for path, value, needle in cases:
                errors = cb.validate_node_reports(node_with(idx, path, value), 1)
                self.assertTrue(any(e.startswith(f"rustkube node report #{idx}:") and needle in e for e in errors),
                                (idx, path, value, errors))
                self.assertFalse(any(n in e for n in NODE_NAMES for e in errors), errors)
        self.assertEqual(cb.validate_node_reports(rk_nodes(), 1), [])
        self.assertTrue(any("duplicate node identity" in e
                            for e in cb.validate_node_reports([rk_node("x"), rk_node("y"), rk_node("x")], 1)))
        self.assertTrue(cb.validate_node_reports([None], 1))

    def test_p1_3_min_latency_samples_applies_per_node(self) -> None:
        nodes = node_with(2, ("summary", "latency", "api", "writes", "count"), 99)
        self.assertEqual(cb.validate_node_reports(nodes, 99), [])
        errors = cb.validate_node_reports(nodes, 100)
        self.assertTrue(any(e.startswith("rustkube node report #2: required api_write_p50_ms") for e in errors))

    # --- P1-4 ---------------------------------------------------------------------------
    def _harness_option_strings(self) -> List[str]:
        parser = measure.build_arg_parser()
        return sorted({o for a in parser._actions for o in a.option_strings})

    def test_p1_4_allowlist_is_subset_of_harness_flags_and_excludes_owned_flags(self) -> None:
        harness = set(self._harness_option_strings())
        allowed = cb.MEASURE_ARG_VALUE_FLAGS | cb.MEASURE_ARG_BOOL_FLAGS
        self.assertTrue(allowed <= harness, allowed - harness)
        owned = {"--merge", "--diff", "--diff-format", "--allow-duplicate-nodes", "--fail-on-budget",
                 "--allow-skips", "--target", "--node-role", "--cluster-nodes", "--pid", "--process-regex",
                 "--cgroup-path", "--proc-root", "--cgroup-root", "--kubeconfig", "--kubectl-bin", "--duration",
                 "--interval", "-o", "--output", "--samples-out", "--no-samples-file", "--compact", "-h",
                 "--help", "--metrics-token", "--bpftool-bin"}
        self.assertTrue(owned <= harness, owned - harness)
        self.assertEqual(allowed & owned, set())
        parser = measure.build_arg_parser()
        bool_actions = {o for a in parser._actions if a.nargs == 0 for o in a.option_strings}
        self.assertEqual(cb.MEASURE_ARG_BOOL_FLAGS, cb.MEASURE_ARG_BOOL_FLAGS & bool_actions)
        self.assertEqual(cb.MEASURE_ARG_VALUE_FLAGS & bool_actions, set())

    def test_p1_4_every_non_allowlisted_harness_flag_rejected(self) -> None:
        allowed = cb.MEASURE_ARG_VALUE_FLAGS | cb.MEASURE_ARG_BOOL_FLAGS
        for opt in self._harness_option_strings():
            if opt in allowed:
                continue
            for tok in (opt, f"{opt}=secret-value-123"):
                errs = cb.validate_measure_args([tok])
                self.assertEqual(len(errs), 1, tok)
                self.assertNotIn("secret-value-123", errs[0])

    def test_p1_4_allowlisted_forms(self) -> None:
        ok = ["--metrics-url=https://127.0.0.1:6443/metrics", "--metrics-token-file=/run/t", "--rate-window=2s",
              "--no-kubectl", "--insecure-skip-verify", "--probe-sched-yield",
              "--metrics-token-file=--merge"]  # a value that merely looks like a flag stays a value (single token)
        self.assertEqual(cb.validate_measure_args(ok), [])
        bad = ["--metrics-url", "--metrics-url=", "--no-kubectl=true", "--metrics-u=x", "--kube=/x", "--out=/x",
               "--clus=3", "-ox", "x.json", "", "--", "--target", "--node-role=cluster",
               "--cluster-nodes=3", "--merge", "--diff", "--kubeconfig=/k",
               # Astra R2 P1-1: gate inputs are harness-owned
               "--pod-count=67", "--pod-count", "--node-name=peer-b", "--node-name"]
        for i, tok in enumerate(bad):
            errs = cb.validate_measure_args([tok])
            self.assertEqual(len(errs), 1, tok)
            self.assertIn(f"--measure-arg #0", errs[0])
        errs = cb.validate_measure_args(["/home/someone/secret-token-file"])
        self.assertIn("<non-flag token>", errs[0])
        self.assertNotIn("secret-token-file", errs[0])

    def test_p1_4_run_live_capture_refuses_non_allowlisted_args_defensively(self) -> None:
        ns = cb.build_parser().parse_args(["--baseline-report", "x", "--bin-dir", "b", "--kubeconfig", "k"])
        ns.measure_arg = ["--cluster-nodes=3"]
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "o.json"
            self.assertIn("rejected", cb.run_live_capture(ns, out) or "")
            self.assertFalse(out.exists())


class AstraR2BlockerTests(unittest.TestCase):
    """Astra R2 P1 repros: the exact forged inputs, the numbers they used to produce, and the fix."""

    def _merged_per_pod_kib(self, nodes: List[Dict[str, Any]]) -> float:
        rep = merged(copy.deepcopy(nodes))
        total, problem, _parts = cb.per_pod_overhead_bytes(rep)
        self.assertIsNone(problem)
        return (total or 0.0) / KIB

    def test_p1_1_pod_count_override_would_flip_2048_to_89_kib(self) -> None:
        self.assertAlmostEqual(self._merged_per_pod_kib(r2_per_pod_nodes()), 2048.0, places=2)
        forged = r2_cli_override_pods()
        # R2 accepted 89.04 KiB (summed runtime / forged summed pods); since R5 P1-1 the merge keeps each node's
        # paired ratio, so a forged denominator on one node can no longer dilute the cluster figure.
        self.assertAlmostEqual(self._merged_per_pod_kib(forged), 2048.0, places=2)
        errs = cb.validate_node_reports(forged, 1)
        self.assertTrue(any("cli_override" in e and "#0" in e for e in errs), errs)
        self.assertEqual(cli_report(cb, nodes=forged)["verdict"], "FAIL")

    def test_p1_1_gate_flags_rejected_as_measure_args(self) -> None:
        for flag in ("--pod-count", "--node-name"):
            self.assertNotIn(flag, cb.MEASURE_ARG_VALUE_FLAGS | cb.MEASURE_ARG_BOOL_FLAGS)
            for tok in (flag, f"{flag}=secret-value-123"):
                errs = cb.validate_measure_args([tok])
                self.assertEqual(len(errs), 1, tok)
                self.assertIn("gate input", errs[0])
                self.assertNotIn("secret-value-123", errs[0])
        self.assertNotIn("--pod-count", (TOOL_DIR / "run.sh").read_text(encoding="utf-8").split(
            "--measure-arg=--metrics-url")[1].split("\n")[0])

    def test_p1_1_harness_records_pod_count_scope(self) -> None:
        mem = rk_node(NODE_NAMES[0])["summary"]["memory_process"]
        sh = measure.compute_shim_accounting("rustkube", mem, None, 7, None, kubectl_node_scoped=True,
                                             pod_count_node_name=NODE_NAMES[0])
        self.assertEqual((sh["pod_count"], sh["pod_count_source"], sh["pod_count_node_name"]),
                         (7, "kubectl_node_scoped", NODE_NAMES[0]))
        sh = measure.compute_shim_accounting("rustkube", mem, None, None, 5)
        self.assertIn("pod_count_node_name", sh)
        self.assertIsNone(sh["pod_count_node_name"])
        nodes = rk_nodes()
        nodes[1]["summary"]["shim_accounting"]["pod_count_source"] = "cli_override"
        m = merged(nodes)["summary"]["shim_accounting"]
        self.assertEqual(m["node_pod_count_sources"],
                         ["metrics_kubelet_running_pods", "cli_override", "metrics_kubelet_running_pods"])
        self.assertEqual(m["node_pod_count_node_names"], [None, None, None])

    def test_p1_1_peer_node_scope_never_double_counted(self) -> None:
        for nodes, needle in ((r2_scoped(1, "kubectl_node_scoped", NODE_NAMES[0]), "different node"),
                              (r2_scoped(1, "kubectl_node_scoped", "bench-node-z"), "different node"),
                              (r2_scoped(2, "metrics_kubelet_running_pods", "bench-node-z"), "different node"),
                              (r2_scoped(0, "kubectl_node_scoped", None), "without a recorded"),
                              (r2_shim(0, "pod_count_node_name", None, delete=True), "pod_count_node_name missing"),
                              (r2_same_short_label(), "double-counted")):
            errs = cb.validate_node_reports(nodes, 1)
            self.assertTrue(any(needle in e for e in errs), (needle, errs))
            rep = cli_report(cb, nodes=nodes)
            self.assertEqual(rep["verdict"], "FAIL")
            text = json.dumps(rep)
            for name in ("bench-node-z", "bench-node-a.zone-1"):
                self.assertNotIn(name, text)
        self.assertEqual(cb.validate_node_reports(r2_scoped(1, "kubectl_node_scoped", NODE_NAMES[1]), 1), [])

    def test_p1_2_negative_runtime_peer_would_flip_2048_to_682_kib(self) -> None:
        forged = r2_negative_runtime_peer()
        # R2 accepted 682.67 KiB (negative peer runtime in the summed numerator); paired ratios keep 2048 KiB.
        self.assertAlmostEqual(self._merged_per_pod_kib(forged), 2048.0, places=2)
        errs = cb.validate_node_reports(forged, 1)
        self.assertIn("rustkube node report #2: shim_accounting.runtime_daemon_pss_bytes negative", errs)
        self.assertEqual(cli_report(cb, nodes=forged)["verdict"], "FAIL")

    def test_p1_2_null_pod_count_peer_rejected(self) -> None:
        errs = cb.validate_node_reports(r2_null_pod_peer(), 1)
        self.assertIn("rustkube node report #2: shim_accounting.pod_count null", errs)

    def test_p1_2_every_raw_input_fails_closed(self) -> None:
        fields = cb.SHIM_RAW_COUNT_FIELDS + cb.SHIM_RAW_BYTE_FIELDS
        self.assertTrue({"pod_count", "runtime_daemon_pss_bytes", "shim_total_pss_bytes"} <= set(fields))
        for field in fields:
            for label, value, delete in (("missing", None, True), ("null", None, False), ("negative", -1, False),
                                         ("nan", float("nan"), False), ("inf", float("inf"), False),
                                         ("bool", True, False), ("non_numeric", "12", False)):
                errs = cb.validate_node_reports(r2_shim(1, field, value, delete=delete), 1)
                self.assertIn(f"rustkube node report #1: shim_accounting.{field} {label}", errs, (field, label))
        for field in cb.SHIM_RAW_COUNT_FIELDS:
            errs = cb.validate_node_reports(r2_shim(0, field, 2.5), 1)
            self.assertIn(f"rustkube node report #0: shim_accounting.{field} non_integer", errs)
        for field in ("per_pod_shim_pss_bytes", "per_pod_runtime_amortized_pss_bytes"):
            errs = cb.validate_node_reports(r2_shim(0, field, None), 1)
            self.assertTrue(any(f"{field} null with pod_count=23" in e for e in errs), errs)
        errs = cb.validate_node_reports(r2_runtime_mirror_zeroed(), 1)
        self.assertTrue(any("runtime_daemon_pss_bytes disagrees with by_role.runtime_daemon" in e
                            for e in errs), errs)

    def test_p1_3_zero_peer_core_pss_would_flip_396_to_264_mib(self) -> None:
        forged = r2_core_nodes(excl=0)
        pss = merged(copy.deepcopy(forged))["summary"]["memory_process"]["total_plumbing_excl_dns_pss_bytes"]
        self.assertEqual(pss, 264 * MIB)  # what R2 accepted
        honest = merged(r2_core_nodes())["summary"]["memory_process"]["total_plumbing_excl_dns_pss_bytes"]
        self.assertEqual(honest, 396 * MIB)
        errs = cb.validate_node_reports(forged, 1)
        self.assertTrue(any("#2" in e and "== 0" in e for e in errs), errs)
        self.assertTrue(any("#2" in e and "inconsistent with its process roles" in e for e in errs), errs)
        self.assertEqual(cli_report(cb, nodes=forged)["verdict"], "FAIL")

    def test_p1_3_core_pss_definition_matches_harness(self) -> None:
        procs = [{"role": r, "comm": r, "memory": {"pss_bytes": v, "rss_bytes": v, "pss_anon_bytes": 0,
                                                   "pss_file_bytes": 0, "private_dirty_bytes": 0},
                  "memory_source": "smaps_rollup"}
                 for r, v in (("control_plane", 30 * MIB), ("runtime_daemon", 2 * MIB), ("pod_shim", MIB),
                              ("other", 512 * KIB), ("dns", 9 * MIB), ("aux_system", 4 * MIB))]
        mem = measure.summarize_process_memory(procs)
        node = rk_node(NODE_NAMES[0])
        node["summary"]["memory_process"] = mem
        self.assertEqual(cb.validate_node_core_pss(node, "n"), [])
        mem["total_plumbing_excl_dns_pss_bytes"] -= 1
        self.assertEqual(len(cb.validate_node_core_pss(node, "n")), 1)
        for bad in (None, float("nan"), -1, True):
            node["summary"]["memory_process"]["total_plumbing_excl_dns_pss_bytes"] = bad
            self.assertTrue(cb.validate_node_core_pss(node, "n"))

    def test_p1_4_single_host_k3s_baseline_rejected(self) -> None:
        base = k3s_single_host_labeled_3node()
        self.assertEqual(cb.distinct_node_identities(base)[0], 1)
        # (throughput equivalence relaxed: a single host has 1/3 of the write rate; topology is under test)
        rep = run_compare(base, rk_cluster(), throughput_tolerance_pct=100.0)
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertEqual([g["status"] for g in rep["exit_criteria"]], ["PASS"] * 3)  # only topology fails it
        row = next(r for r in rep["parity"] if r["field"] == "distinct_node_identities")
        self.assertEqual((row["baseline_k3s"], row["rustkube"], row["status"]), (1, 3, "MISMATCH_FATAL"))
        self.assertTrue(any("distinct_node_identities mismatch" in e for e in rep["errors"]), rep["errors"])
        ok = run_compare(k3s_cluster(), rk_cluster())
        row = next(r for r in ok["parity"] if r["field"] == "distinct_node_identities")
        self.assertEqual((row["baseline_k3s"], row["rustkube"], row["status"]), (3, 3, "MATCH"))


class AstraR3BlockerTests(unittest.TestCase):
    """Targeted regression tests for all 6 Astra R3 P1 blockers."""

    # --- R3 P1-1 ---------------------------------------------------------------------------
    def test_p1_1_metrics_and_probe_urls_require_strict_http_and_local_host(self) -> None:
        local_hn = socket.gethostname().strip()
        ok_args = [
            "--metrics-url=http://127.0.0.1:6443/metrics",
            "--metrics-url=https://localhost:10250/metrics",
            "--metrics-url=https://[::1]:6443/metrics",
            "--probe-url=https://127.0.0.1:6443/healthz",
            "--probe-url=https://api.cluster.local:6443/healthz",
        ]
        if local_hn and cb._valid_identity(local_hn):
            ok_args.append(f"--metrics-url=https://{local_hn}:6443/metrics")
        self.assertEqual(cb.validate_measure_args(ok_args), [])

        bad_metrics = [
            "--metrics-url=data:text/plain,kubelet_running_pods%2067",
            "--metrics-url=DATA:text/plain,kubelet_running_pods%2067",
            "--metrics-url=file:///tmp/fake-secret-metrics.prom",
            "--metrics-url=ftp://127.0.0.1/metrics",
            "--metrics-url=http:///metrics",
            "--metrics-url=https://:6443/metrics",
            "--metrics-url=http://10.0.0.99:10250/metrics",
            "--metrics-url=http://peer-node-b:10250/metrics",
            "--metrics-url=http://127.0.0.1@evil.example/metrics",
            "--metrics-url=http://localhost.evil.example/metrics",
            "--metrics-url=--merge",
            "--probe-url=data:text/plain,ok",
            "--probe-url=file:///etc/hosts",
            "--probe-url=ftp://127.0.0.1/healthz",
            "--probe-url=http:///healthz",
        ]
        for tok in bad_metrics:
            errs = cb.validate_measure_args([tok])
            self.assertEqual(len(errs), 1, tok)
            self.assertNotIn("kubelet_running_pods", errs[0])
            self.assertNotIn("fake-secret-metrics", errs[0])
            self.assertNotIn("evil.example", errs[0])

    # --- R3 P1-2 ---------------------------------------------------------------------------
    def test_p1_2_shim_process_count_source_requires_matching_positive_shims(self) -> None:
        # Zero-shim Node A claiming 67 pods via pod_count_source='shim_process_count' -> FAIL
        forged = r3_shim_source_zero_shims()
        errs = cb.validate_node_reports(forged, 1)
        self.assertTrue(any("shim_process_count" in e and "#0" in e for e in errs), errs)
        self.assertEqual(cli_report(cb, nodes=forged)["verdict"], "FAIL")

        # 10 real shims claiming 67 pods -> FAIL
        mismatch = r3_shim_source_mismatch()
        errs = cb.validate_node_reports(mismatch, 1)
        self.assertTrue(any("shim_process_count" in e and "#0" in e for e in errs), errs)
        self.assertEqual(cli_report(cb, nodes=mismatch)["verdict"], "FAIL")

        # 0 pods with 0 shims under shim_process_count -> FAIL
        zero_pods = r3_shim_source_zero_pods()
        errs = cb.validate_node_reports(zero_pods, 1)
        self.assertTrue(any("shim_process_count" in e and "#0" in e for e in errs), errs)

        # Positive control: 23 shims == 23 pods -> PASS
        good = r3_shim_source_matching_positive()
        self.assertEqual(cb.validate_node_reports(good, 1), [])
        self.assertEqual(cli_report(cb, nodes=good)["verdict"], "PASS")

    # --- R3 P1-3 ---------------------------------------------------------------------------
    def test_p1_3_count_mirrors_and_positive_shim_pss_preservation(self) -> None:
        # shim_process_count != by_role.pod_shim.count -> FAIL
        errs = cb.validate_node_reports(r2_shim(0, "shim_process_count", 5), 1)
        self.assertTrue(any("shim_process_count disagrees with by_role.pod_shim.count" in e for e in errs), errs)

        # runtime_daemon_process_count != by_role.runtime_daemon.count -> FAIL
        errs = cb.validate_node_reports(r2_shim(1, "runtime_daemon_process_count", 0), 1)
        self.assertTrue(
            any("runtime_daemon_process_count disagrees with by_role.runtime_daemon.count" in e for e in errs),
            errs,
        )

        # Positive shim PSS with shim_process_count == 0 (even when by_role.pod_shim.count == 0):
        # 1) compare_baseline rejects it; 2) measure.merge_node_reports preserves positive shim PSS!
        forged = r3_positive_shim_pss_zero_count()
        errs = cb.validate_node_reports(forged, 1)
        self.assertTrue(any("positive shim PSS/RSS requires shim_process_count > 0" in e for e in errs), errs)
        self.assertEqual(cli_report(cb, nodes=forged)["verdict"], "FAIL")

        merged_forged = merged(copy.deepcopy(forged))
        msh = merged_forged["summary"]["shim_accounting"]
        self.assertEqual(msh["model"], "per_pod_shim")
        # worst-node paired ratio (R5 P1-1): node A's own 12 MiB / 23 pods, never 12 MiB / 69 cluster pods
        self.assertAlmostEqual(msh["per_pod_shim_pss_bytes"], round(12 * MIB / 23, 2), places=2)

    # --- R3 P1-4 ---------------------------------------------------------------------------
    def test_p1_4_merged_baseline_requires_pod_sources_and_valid_node_names(self) -> None:
        # Missing node_pod_count_sources (older merge) -> FAIL
        old_base = del_path(k3s_cluster(), ("summary", "shim_accounting", "node_pod_count_sources"))
        rep = run_compare(old_base, rk_cluster())
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertTrue(any("node_pod_count_sources missing/empty" in e for e in rep["errors"]), rep["errors"])

        # Wrong length (2 instead of 3) -> FAIL
        short_base = set_path(k3s_cluster(), ("summary", "shim_accounting", "node_pod_count_sources"),
                              ["metrics_kubelet_running_pods"] * 2)
        self.assertEqual(run_compare(short_base, rk_cluster())["verdict"], "FAIL")

        # Unknown / non-measured source -> FAIL
        unk_base = set_path(k3s_cluster(), ("summary", "shim_accounting", "node_pod_count_sources"),
                            ["metrics_kubelet_running_pods", None, "metrics_kubelet_running_pods"])
        self.assertEqual(run_compare(unk_base, rk_cluster())["verdict"], "FAIL")

        # Missing node_pod_count_node_names -> FAIL
        no_names = del_path(k3s_cluster(), ("summary", "shim_accounting", "node_pod_count_node_names"))
        self.assertEqual(run_compare(no_names, rk_cluster())["verdict"], "FAIL")

        # kubectl_node_scoped with None entry or mismatched peer host -> FAIL
        for bad_names in ([NODE_NAMES[0], None, NODE_NAMES[2]],
                          [NODE_NAMES[0], NODE_NAMES[0], NODE_NAMES[2]],
                          [NODE_NAMES[0], "foreign-node", NODE_NAMES[2]]):
            rep = run_compare(r3_k3s_kubectl_scoped(bad_names), rk_cluster())
            self.assertEqual(rep["verdict"], "FAIL", bad_names)
            self.assertNotIn("foreign-node", json.dumps(rep))

        # Valid 3 distinct kubectl_node_scoped entries matching each baseline host (case/FQDN allowed) -> PASS
        good_base = r3_k3s_kubectl_scoped([NODE_NAMES[0].upper(), f"{NODE_NAMES[1]}.corp.local", NODE_NAMES[2]])
        rep = run_compare(good_base, rk_cluster())
        self.assertEqual(rep["verdict"], "PASS", rep["errors"])

    # --- R3 P1-5 ---------------------------------------------------------------------------
    def test_p1_5_canonical_hostname_distinctness_on_candidate_and_baseline(self) -> None:
        colliding = ("worker-a", "WORKER-A", "worker-a.example")
        # Candidate collision
        cand = merged_allow_dups(colliding)
        self.assertEqual(cb.distinct_node_identities(cand), (1, "merged_nodes contains duplicate node identities"))
        rep = run_compare(k3s_cluster(), cand)
        self.assertEqual(rep["verdict"], "FAIL")
        g = gate(rep, "bench_3node_pss_hard_gate")
        self.assertEqual((g["status"], g["counts_for_gate"]), ("FAIL", False))

        # K3s baseline collision
        base = k3s_merged_with(colliding)
        self.assertEqual(cb.distinct_node_identities(base), (1, "merged_nodes contains duplicate node identities"))
        rep = run_compare(base, rk_cluster())
        self.assertEqual(rep["verdict"], "FAIL")
        row = next(r for r in rep["parity"] if r["field"] == "distinct_node_identities")
        self.assertEqual((row["baseline_k3s"], row["rustkube"], row["status"]), (1, 3, "MISMATCH_FATAL"))

        # Per-node candidate collision (validate_node_reports)
        errs = cb.validate_node_reports([rk_node("worker-a"), rk_node("WORKER-A"), rk_node("worker-c")], 1)
        self.assertTrue(any("duplicate node identity" in e for e in errs), errs)

        # Positive control: distinct IPv4 hostnames are NOT collapsed
        ips = ("10.0.0.1", "10.0.0.2", "10.0.0.3")
        self.assertEqual(cb.distinct_node_identities(k3s_merged_with(ips)), (3, None))
        self.assertEqual(run_compare(k3s_merged_with(ips), merged([rk_node(ip) for ip in ips]))["verdict"], "PASS")

    # --- R3 P1-6 ---------------------------------------------------------------------------
    def test_p1_6_resolve_local_node_name_and_live_capture_zero_shim_omitted_metric(self) -> None:
        sys.path.insert(0, str(HARNESS_DIR))
        try:
            import test_measure as tm  # noqa: WPS433
        finally:
            sys.path.remove(str(HARNESS_DIR))

        # Build a mock /metrics server that serves API/etcd histograms ONLY (OMITS kubelet_running_pods!)
        import http.server
        import threading

        scrapes = [0]

        class _NoPodMetricsHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                n = scrapes[0]
                scrapes[0] += 1
                body = (
                    f'apiserver_request_duration_seconds_bucket{{verb="POST",resource="pods",le="0.005"}} {100 + n * 16}\n'
                    f'apiserver_request_duration_seconds_bucket{{verb="POST",resource="pods",le="0.01"}} {115 + n * 19}\n'
                    f'apiserver_request_duration_seconds_bucket{{verb="POST",resource="pods",le="0.025"}} {120 + n * 20}\n'
                    f'apiserver_request_duration_seconds_bucket{{verb="POST",resource="pods",le="+Inf"}} {120 + n * 20}\n'
                    f'apiserver_request_duration_seconds_bucket{{verb="GET",resource="pods",le="0.005"}} {300 + n * 30}\n'
                    f'apiserver_request_duration_seconds_bucket{{verb="GET",resource="pods",le="+Inf"}} {300 + n * 30}\n'
                    f'apiserver_request_total{{verb="POST",code="201"}} {120 + n * 20}\n'
                    f'apiserver_request_total{{verb="POST",code="500"}} 0\n'
                    f'etcd_request_duration_seconds_bucket{{operation="put",le="0.002"}} {90 + n * 17}\n'
                    f'etcd_request_duration_seconds_bucket{{operation="put",le="0.005"}} {115 + n * 19}\n'
                    f'etcd_request_duration_seconds_bucket{{operation="put",le="0.01"}} {120 + n * 20}\n'
                    f'etcd_request_duration_seconds_bucket{{operation="put",le="+Inf"}} {120 + n * 20}\n'
                    f'rk_alloc_bytes_total {10_000_000 + n * 2048}\n'
                    f'rustkube_build_info{{git_version="v1.37.4-rustkube"}} 1\n'
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _NoPodMetricsHandler)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                local_host = socket.gethostname().strip()
                k8s_local_node = cb._canonical_host_key(local_host)
                peer_b = "peer-rk-node-b"
                peer_c = "peer-rk-node-c"

                # Fake /proc & /sys/fs/cgroup for a ZERO-SHIM RustKube node (0 pod shims!)
                proc_dir, cg_dir = root / "proc", root / "cg"
                proc_dir.mkdir()
                cg_dir.mkdir()
                (proc_dir / "meminfo").write_text("MemTotal:       16777216 kB\n", encoding="utf-8")
                tm._write_fake_proc_entry(
                    proc_dir, 300, "rustkube-server", ["/usr/bin/rustkube-server-single", "--config", "x"],
                    pss_kib=24_576, pss_anon_kib=17_408, pss_file_kib=7_168, rss_kib=25_600,
                    priv_dirty_kib=17_000, cgroup_rel="/system.slice/rustkube.service",
                )
                tm._write_fake_proc_entry(
                    proc_dir, 302, "rustkube-rt", ["/usr/bin/rustkube-rt"],
                    pss_kib=2_048, pss_anon_kib=1_024, pss_file_kib=1_024, rss_kib=2_048,
                    priv_dirty_kib=1_024, cgroup_rel="/system.slice/rustkube.service",
                )
                tm._write_fake_cgroup(
                    cg_dir, "/system.slice/rustkube.service",
                    current=28 * MIB, anon=20 * MIB, file_b=8 * MIB, shmem=0,
                    slab_unreclaimable=MIB, sock=64 * KIB, pagetables=128 * KIB,
                )

                # Shipped binary stub
                bin_dir = root / "bin"
                bin_dir.mkdir()
                server = bin_dir / "rustkube-server-single"
                server.write_text("#!/bin/sh\necho 'rustkube-server-single 0.1.0 (release)'\n", encoding="utf-8")
                server.chmod(0o755)

                # Stub kubectl: returns RK_VERSION, 3 nodes (with k8s_local_node), and 23 pods ONLY when
                # node-scoped to k8s_local_node!
                kubectl = root / "kubectl-live"
                nodes_doc = json.dumps({"items": [
                    {"metadata": {"name": peer_b}},
                    {"metadata": {"name": k8s_local_node}},
                    {"metadata": {"name": peer_c}},
                ]})
                pods_doc = json.dumps({"items": [{} for _ in range(23)]})
                kubectl.write_text(
                    "#!/bin/sh\n"
                    "case \" $* \" in\n"
                    "  *' version '*)\n"
                    f"    printf '%s\\n' '{json.dumps(RK_VERSION)}'\n"
                    "    exit 0\n"
                    "    ;;\n"
                    "  *' get nodes '*)\n"
                    f"    printf '%s\\n' '{nodes_doc}'\n"
                    "    exit 0\n"
                    "    ;;\n"
                    f"  *' --field-selector=status.phase=Running,spec.nodeName={k8s_local_node} '*)\n"
                    f"    printf '%s\\n' '{pods_doc}'\n"
                    "    exit 0\n"
                    "    ;;\n"
                    "esac\n"
                    "exit 1\n",
                    encoding="utf-8",
                )
                kubectl.chmod(0o755)

                # Verify resolve_local_node_name picks k8s_local_node and NEVER picks a peer
                kubeconfig = root / "kubeconfig"
                kubeconfig.write_text("apiVersion: v1\nkind: Config\n", encoding="utf-8")
                self.assertEqual(
                    cb.resolve_local_node_name(str(kubectl), str(kubeconfig), local_hostname=local_host),
                    k8s_local_node,
                )
                self.assertEqual(
                    cb.resolve_local_node_name(str(kubectl), str(kubeconfig), local_hostname="unrelated-local-host"),
                    "unrelated-local-host",
                )

                # Thin wrapper that invokes REAL measure.py against our fake /proc and /sys/fs/cgroup
                measure_wrap = root / "measure_wrap.py"
                measure_wrap.write_text(
                    "import importlib.util, sys\n"
                    f"spec = importlib.util.spec_from_file_location('rk_m', {str(HARNESS_DIR / 'measure.py')!r})\n"
                    "mod = importlib.util.module_from_spec(spec)\n"
                    "sys.modules['rk_m'] = mod\n"
                    "spec.loader.exec_module(mod)\n"
                    f"extra = ['--proc-root', {str(proc_dir)!r}, '--cgroup-root', {str(cg_dir)!r}, "
                    "'--bpftool-bin', 'nonexistent-bpftool']\n"
                    "sys.exit(mod.main(extra + sys.argv[1:]))\n",
                    encoding="utf-8",
                )

                base_path = root / "k3s.json"
                base_path.write_text(json.dumps(k3s_cluster()), encoding="utf-8")
                peer_b_path = root / "peer-b.json"
                peer_c_path = root / "peer-c.json"
                peer_b_path.write_text(json.dumps(rk_node(peer_b)), encoding="utf-8")
                peer_c_path.write_text(json.dumps(rk_node(peer_c)), encoding="utf-8")
                out_path = root / "cmp-live.json"

                # Full live-mode run: zero-shim node + omitted kubelet_running_pods succeeds via node-scoped kubectl!
                rc = cb.main([
                    "--baseline-report", str(base_path),
                    "--bin-dir", str(bin_dir),
                    "--kubeconfig", str(kubeconfig),
                    "--kubectl", str(kubectl),
                    "--measure-py", str(measure_wrap),
                    "--rustkube-node-report", str(peer_b_path),
                    "--rustkube-node-report", str(peer_c_path),
                    f"--measure-arg=--metrics-url=http://127.0.0.1:{port}/metrics",
                    "--measure-arg=--rate-window=0.1s",
                    # the mock metrics server's write rate is unrelated to the fixture baseline's; this test
                    # is about node-scoped pod counts, so only "both sides positive" is required (R4 P1-2)
                    "--throughput-tolerance-pct", "100",
                    "--report-out", str(out_path),
                    "--quiet",
                ])
                text = out_path.read_text(encoding="utf-8")
                rep = json.loads(text)
                self.assertEqual(
                    (rc, rep["verdict"], rep["mode"]),
                    (0, "PASS", "live"),
                    (rep["errors"], rep["summary"]),
                )
                self.assertEqual([g["status"] for g in rep["exit_criteria"]], ["PASS"] * 3)
                pp_gate = gate(rep, "bench_per_pod_overhead")
                self.assertEqual(pp_gate["components"]["pod_count"], 69)
                self.assertEqual(pp_gate["components"]["per_pod_shim_pss_bytes"], 0.0)
                self.assertEqual(rep["rustkube"]["distinct_node_identities"], 3)
                if len(local_host) >= 4:
                    self.assertNotIn(local_host, text)
                if len(k8s_local_node) >= 4:
                    self.assertNotIn(k8s_local_node, text)

                # Caller-supplied --measure-arg=--node-name is STILL rejected with exit 2!
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as cm:
                        cb.main([
                            "--baseline-report", str(base_path),
                            "--bin-dir", str(bin_dir),
                            "--kubeconfig", str(kubeconfig),
                            "--kubectl", str(kubectl),
                            "--measure-py", str(measure_wrap),
                            f"--measure-arg=--node-name={k8s_local_node}",
                            "--quiet",
                        ])
                self.assertEqual(cm.exception.code, 2)
        finally:
            srv.shutdown()
            srv.server_close()


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)
        self.base = self._write("k3s.json", k3s_cluster())
        self.cand = self._write("rk.json", rk_cluster())
        self.nodes = [self._write(f"rk-node{i}.json", n) for i, n in enumerate(rk_nodes())]
        self.ver = self._write("version.json", RK_VERSION)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write(self, name: str, obj: Any, raw: Optional[str] = None) -> str:
        p = self.root / name
        p.write_text(raw if raw is not None else json.dumps(obj), encoding="utf-8")
        return str(p)

    def _node_args(self, paths: Optional[List[str]] = None) -> List[str]:
        return [a for p in (self.nodes if paths is None else paths) for a in ("--rustkube-node-report", p)]

    def _main(self, *argv: str) -> Tuple[int, Dict[str, Any]]:
        out = self.root / "out.json"
        if out.exists():
            out.unlink()
        rc = cb.main([*argv, "--report-out", str(out), "--quiet"])
        return rc, json.loads(out.read_text(encoding="utf-8"))

    def test_report_mode_pass_and_fail_exit_codes(self) -> None:
        rc, rep = self._main("--baseline-report", self.base, *self._node_args(), "--server-version-json", self.ver)
        self.assertEqual((rc, rep["verdict"], rep["mode"]), (0, "PASS", "report"), rep["errors"])
        bad = self._write("bad.json", None, raw=json.dumps(rk_node(NODE_NAMES[1])).replace(
            '"p95_ms": 14.0', '"p95_ms": NaN', 1))
        rc, rep = self._main("--baseline-report", self.base,
                             *self._node_args([self.nodes[0], bad, self.nodes[2]]), "--server-version-json", self.ver)
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))
        self.assertTrue(any("node report #1" in e and "api_write_p95_ms" in e and "nan" in e
                            for e in rep["errors"]), rep["errors"])
        self.assertEqual(gate(rep, "bench_api_write_p95_normal")["status"], "FAIL")

    def test_infinity_literal_and_invalid_json_and_missing_file(self) -> None:
        inf = self._write("inf.json", None, raw=json.dumps(rk_node(NODE_NAMES[2])).replace(
            '"total_plumbing_excl_dns_rss_bytes": ', '"total_plumbing_excl_dns_rss_bytes": Infinity, "x": ', 1))
        rc, rep = self._main("--baseline-report", self.base, *self._node_args(self.nodes[:2] + [inf]),
                             "--server-version-json", self.ver)
        self.assertEqual(rc, 1)
        self.assertTrue(any("node report #2" in e and "core_plumbing_rss_mib" in e and "inf" in e
                            for e in rep["errors"]), rep["errors"])
        broken = self._write("broken.json", None, raw="{not json")
        rc, rep = self._main("--baseline-report", broken, *self._node_args(), "--server-version-json", self.ver)
        self.assertEqual(rc, 1)
        self.assertTrue(any("invalid JSON" in e for e in rep["errors"]))
        rc, rep = self._main("--baseline-report", str(self.root / "nope.json"), *self._node_args(),
                             "--server-version-json", self.ver)
        self.assertEqual(rc, 1)
        self.assertTrue(any("not found" in e for e in rep["errors"]))

    def test_node_report_mode_merges_with_harness(self) -> None:
        nodes = self.nodes
        rc, rep = self._main("--baseline-report", self.base, "--server-version-json", self.ver, *self._node_args())
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"), rep["errors"])
        self.assertEqual(rep["rustkube"]["node_count"], 3)
        self.assertEqual(rep["rustkube"]["distinct_node_identities"], 3)
        rc, rep = self._main("--baseline-report", self.base, "--server-version-json", self.ver,
                             *self._node_args([nodes[0], nodes[0], nodes[1]]))
        self.assertEqual(rc, 1)
        self.assertTrue(any("node report #1: duplicate node identity" in e for e in rep["errors"]), rep["errors"])
        self.assertEqual([g["status"] for g in rep["exit_criteria"]], ["FAIL"] * 3)
        text = json.dumps(rep)
        for n in NODE_NAMES:
            self.assertNotIn(n, text)
        # Fewer than 3 distinct node captures can never pass the 3-node gate.
        rc, rep = self._main("--baseline-report", self.base, "--server-version-json", self.ver,
                             *self._node_args(nodes[:2]))
        self.assertEqual(rc, 1)
        self.assertEqual(gate(rep, "bench_3node_pss_hard_gate")["status"], "FAIL")
        self.assertIs(gate(rep, "bench_3node_pss_hard_gate")["counts_for_gate"], False)
        self.assertIn("2 distinct corroborated node capture(s)", gate(rep, "bench_3node_pss_hard_gate")["detail"])

    def test_usage_errors_exit_2(self) -> None:
        cases = [
            ["--baseline-report", self.base, "--rustkube-report", self.cand],
            ["--baseline-report", self.base],
            ["--baseline-report", self.base, "--rustkube-report", self.cand, "--server-version-json", self.ver,
             "--bin-dir", str(self.root)],
            ["--baseline-report", self.base, "--bin-dir", str(self.root)],
            ["--baseline-report", self.base, "--rustkube-report", self.cand, "--rustkube-node-report", self.cand,
             "--server-version-json", self.ver],
            ["--baseline-report", self.base, "--rustkube-report", self.cand, "--server-version-json", self.ver,
             "--metric-threshold", "nope=5"],
            ["--baseline-report", self.base, "--rustkube-report", self.cand, "--server-version-json", self.ver,
             "--regression-threshold-pct", "nan"],
            ["--baseline-report", self.base, "--rustkube-report", self.cand, "--server-version-json", self.ver,
             "--min-latency-samples", "0"],
            # --measure-arg is live-mode only, and allowlisted even there.
            ["--baseline-report", self.base, *self._node_args(), "--server-version-json", self.ver,
             "--measure-arg=--metrics-url=http://x/metrics"],
            ["--baseline-report", self.base, "--bin-dir", str(self.root), "--kubeconfig", self.ver,
             "--measure-arg=--merge"],
            ["--baseline-report", self.base, "--bin-dir", str(self.root), "--kubeconfig", self.ver,
             "--measure-arg=--cluster-nodes=3"],
            ["--baseline-report", self.base, *self._node_args(), "--bin-dir", str(self.root)],
            # --expected-nodes / --allow-duplicate-nodes no longer exist (no uncorroborated node-count knob).
            ["--baseline-report", self.base, *self._node_args(), "--server-version-json", self.ver,
             "--expected-nodes", "3"],
            ["--baseline-report", self.base, *self._node_args(), "--server-version-json", self.ver,
             "--allow-duplicate-nodes"],
        ]
        devnull = open(os.devnull, "w", encoding="utf-8")
        old = sys.stderr
        sys.stderr = devnull
        try:
            for argv in cases:
                with self.assertRaises(SystemExit) as cm:
                    cb.main(argv)
                self.assertEqual(cm.exception.code, 2, argv)
        finally:
            sys.stderr = old
            devnull.close()

    def _live_fixture(self, server_version: Dict[str, Any], capture: Dict[str, Any]) -> Dict[str, str]:
        bin_dir = self.root / "bin"
        bin_dir.mkdir(exist_ok=True)
        server = bin_dir / "rustkube-server-single"
        server.write_text("#!/bin/sh\necho 'rustkube-server-single 0.1.0 (release)'\n", encoding="utf-8")
        server.chmod(0o755)
        kubectl = self.root / "kubectl-stub"
        kubectl.write_text(
            "#!/bin/sh\ncat <<'EOF'\n" + json.dumps(server_version) + "\nEOF\n", encoding="utf-8")
        kubectl.chmod(0o755)
        marker = self.root / "measure-ran"
        capture_path = self._write("live-capture.json", capture)
        measure_stub = self.root / "measure_stub.py"
        measure_stub.write_text(
            "import shutil, sys\n"
            f"open({str(marker)!r}, 'w').write(' '.join(sys.argv[1:]))\n"
            "out = sys.argv[sys.argv.index('-o') + 1]\n"
            f"shutil.copy({capture_path!r}, out)\n", encoding="utf-8")
        kubeconfig = self._write("kubeconfig-test", None, raw="apiVersion: v1\nkind: Config\n")
        return {"bin": str(bin_dir), "kubectl": str(kubectl), "measure": str(measure_stub),
                "marker": str(marker), "kubeconfig": kubeconfig, "server": str(server)}

    def _live(self, fx: Dict[str, str], *extra: str) -> Tuple[int, Dict[str, Any]]:
        return self._main("--baseline-report", self.base, "--bin-dir", fx["bin"], "--kubeconfig", fx["kubeconfig"],
                          "--kubectl", fx["kubectl"], "--measure-py", fx["measure"], *extra)

    def test_live_mode_with_stubbed_binary_kubectl_and_harness(self) -> None:
        # This host captures node a only; nodes b and c are the peers' own per-node captures.
        fx = self._live_fixture(RK_VERSION, rk_node(NODE_NAMES[0]))
        secret = "--metrics-token-file=/var/secret/token-value-xyz"
        rc, rep = self._live(fx, *self._node_args(self.nodes[1:]), f"--measure-arg={secret}")
        self.assertEqual((rc, rep["verdict"], rep["mode"]), (0, "PASS", "live"), rep["errors"])
        self.assertEqual(rep["rustkube"]["binary"]["sha256"], cb.sha256_file(pathlib.Path(fx["server"])))
        self.assertIn("rustkube-server-single", rep["rustkube"]["binary"]["version_output"])
        self.assertTrue(rep["rustkube"]["identity"]["verified"])
        self.assertEqual(rep["rustkube"]["distinct_node_identities"], 3)
        ran = pathlib.Path(fx["marker"]).read_text(encoding="utf-8").split(" ")
        self.assertIn(secret, ran)
        self.assertEqual(ran[ran.index("--target") + 1], "rustkube")
        self.assertIn("--node-name", ran)
        self.assertEqual(ran[ran.index("--node-name") + 1], socket.gethostname().strip())
        # Astra R1 P1-1: a single-node capture is never labeled as a 3-node cluster.
        self.assertNotIn("--cluster-nodes", ran)
        self.assertNotIn("--node-role", ran)
        # Harness-owned flags come after every forwarded tuning token.
        self.assertLess(ran.index(secret), ran.index("--target"))
        self.assertLess(ran.index(secret), ran.index("--node-name"))
        text = (self.root / "out.json").read_text(encoding="utf-8")
        self.assertNotIn("token-value-xyz", text)
        self.assertNotIn(fx["kubeconfig"], text)

    def test_live_single_local_capture_cannot_pass_3node_gate(self) -> None:
        """Astra R1 P1-1 repro: one ~26 MiB local capture must not PASS `3-node PSS <= 96 MiB`."""
        fx = self._live_fixture(RK_VERSION, rk_node(NODE_NAMES[0]))
        rc, rep = self._live(fx)
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))
        g = gate(rep, "bench_3node_pss_hard_gate")
        self.assertEqual(g["status"], "FAIL")
        self.assertIs(g["counts_for_gate"], False)
        self.assertIn("1 distinct corroborated node capture(s)", g["detail"])
        self.assertEqual(rep["rustkube"]["distinct_node_identities"], 1)
        # Even if the local measure.py report claims a 3-node cluster, it is still one node.
        fx = self._live_fixture(RK_VERSION, rk_single_labeled_3node())
        rc, rep = self._live(fx)
        self.assertEqual(rc, 1)
        self.assertEqual(gate(rep, "bench_3node_pss_hard_gate")["status"], "FAIL")

    def test_live_peer_with_same_identity_as_local_rejected(self) -> None:
        fx = self._live_fixture(RK_VERSION, rk_node(NODE_NAMES[0]))
        rc, rep = self._live(fx, *self._node_args([self.nodes[0], self.nodes[1]]))
        self.assertEqual(rc, 1)
        self.assertTrue(any("node report #1: duplicate node identity" in e for e in rep["errors"]), rep["errors"])

    def test_live_peer_with_invalid_measurements_rejected_before_merge(self) -> None:
        fx = self._live_fixture(RK_VERSION, rk_node(NODE_NAMES[0]))
        bad_peer = self._write("bad-peer.json", _zero_write_node_set()[1])
        rc, rep = self._live(fx, *self._node_args([bad_peer, self.nodes[2]]))
        self.assertEqual(rc, 1)
        self.assertTrue(any("node report #1: required api_write_p95_ms" in e for e in rep["errors"]), rep["errors"])

    def test_live_mode_rejects_forbidden_measure_args_before_running(self) -> None:
        """Astra R1 P1-4: mode/identity/output overrides via --measure-arg are usage errors (exit 2)."""
        fx = self._live_fixture(RK_VERSION, rk_node(NODE_NAMES[0]))
        forbidden = ["--merge", "--merge=a.json", "--diff=a", "--kubeconfig=/tmp/other", "--out=/tmp/x",
                     "--output=/tmp/x", "-o", "-o/tmp/x", "--target=k3s", "--target=auto", "--cluster-nodes=3",
                     "--node-role=cluster", "--host=x", "--duration=1s", "--interval=1s", "--proc-root=/tmp/p",
                     "--pid=1", "--process-regex=.", "--allow-duplicate-nodes", "--allow-skips",
                     "--metrics-token=abc", "--metrics-url", "--no-kubectl=1", "positional.json", ""]
        devnull = open(os.devnull, "w", encoding="utf-8")
        old = sys.stderr
        sys.stderr = devnull
        try:
            for tok in forbidden:
                with self.assertRaises(SystemExit) as cm:
                    cb.main(["--baseline-report", self.base, "--bin-dir", fx["bin"], "--kubeconfig",
                             fx["kubeconfig"], "--kubectl", fx["kubectl"], "--measure-py", fx["measure"],
                             *self._node_args(self.nodes[1:]), f"--measure-arg={tok}", "--quiet"])
                self.assertEqual(cm.exception.code, 2, tok)
                self.assertFalse(pathlib.Path(fx["marker"]).exists(), f"capture ran with --measure-arg={tok}")
        finally:
            sys.stderr = old
            devnull.close()

    def test_live_mode_refuses_non_rustkube_server_before_benchmarking(self) -> None:
        fx = self._live_fixture(K3S_VERSION, rk_cluster())
        rc, rep = self._main("--baseline-report", self.base, "--bin-dir", fx["bin"], "--kubeconfig",
                             fx["kubeconfig"], "--kubectl", fx["kubectl"], "--measure-py", fx["measure"])
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))
        self.assertFalse(pathlib.Path(fx["marker"]).exists(), "benchmark ran against a non-RustKube server")

    def test_live_mode_missing_binary_fails(self) -> None:
        fx = self._live_fixture(RK_VERSION, rk_cluster())
        os.unlink(fx["server"])
        rc, rep = self._main("--baseline-report", self.base, "--bin-dir", fx["bin"], "--kubeconfig",
                             fx["kubeconfig"], "--kubectl", fx["kubectl"], "--measure-py", fx["measure"])
        self.assertEqual(rc, 1)
        self.assertTrue(any("rustkube-server-single" in e for e in rep["errors"]))
        self.assertFalse(pathlib.Path(fx["marker"]).exists())

    def test_live_mode_capture_of_wrong_target_fails(self) -> None:
        fx = self._live_fixture(RK_VERSION, k3s_node(NODE_NAMES[0]))
        rc, rep = self._live(fx, *self._node_args(self.nodes[1:]))
        self.assertEqual(rc, 1)
        self.assertTrue(any("rustkube node report #0: target.detected='k3s'" in e for e in rep["errors"]),
                        rep["errors"])

    def test_optimize_levels_same_verdicts_via_subprocess(self) -> None:
        bad = self._write("bad.json", set_path(rk_node(NODE_NAMES[1]), ("summary", "latency", "api", "writes",
                                                                          "p95_ms"), 51.0))
        for flag in ([], ["-O"], ["-OO"]):
            for cand, want_rc in ((self.nodes, 0), ([self.nodes[0], bad, self.nodes[2]], 1)):
                out = self.root / "sub.json"
                proc = subprocess.run(
                    [sys.executable, *flag, str(SCRIPT), "--baseline-report", self.base, *self._node_args(cand),
                     "--server-version-json", self.ver, "--report-out", str(out)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=120)
                self.assertEqual(proc.returncode, want_rc, (flag, proc.stderr.decode()[-2000:]))
                self.assertIn(b"test-bench-vs-k3s-baseline: ", proc.stdout)

    def test_no_bare_asserts_in_comparator(self) -> None:
        tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
        self.assertEqual([n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)], [])

    def test_run_sh_syntax(self) -> None:
        proc = subprocess.run(["bash", "-n", str(TOOL_DIR / "run.sh")], stderr=subprocess.PIPE, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())


class AstraR4BlockerTests(unittest.TestCase):
    """Astra R4 P1 regression tests (each P1 has a direct repro; scenarios also feed the mutation table)."""

    setUp = CliTests.setUp
    tearDown = CliTests.tearDown
    _write = CliTests._write
    _node_args = CliTests._node_args
    _main = CliTests._main
    _live_fixture = CliTests._live_fixture
    _live = CliTests._live

    # --- P1-1 ---------------------------------------------------------------------------
    def test_p1_1_archived_phase0_shape_and_per_node_provenance_qualify(self) -> None:
        archived = phase0_archived_merge()
        self.assertNotIn("node_pod_count_sources", archived["summary"]["shim_accounting"])
        nodes = phase0_k3s_nodes()
        self.assertTrue(all("pod_count_node_name" not in n["summary"]["shim_accounting"] for n in nodes))
        # (a) the archived merge alone fails the provenance contract ...
        rep = run_compare(archived, rk_cluster())
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertTrue(any("node_pod_count_sources missing" in e and "--baseline-node-report" in e
                            for e in rep["errors"]), rep["errors"])
        # (b) ... its per-node captures re-merge cleanly with full provenance ...
        base, errs = cb.reconstruct_baseline(None, copy.deepcopy(nodes), 1)
        self.assertEqual(errs, [])
        sh = base["summary"]["shim_accounting"]
        self.assertEqual(sh["node_pod_count_sources"], ["shim_process_count"] * 3)
        self.assertEqual(sh["node_pod_count_node_names"], [None] * 3)
        self.assertEqual(sh["node_pod_count_node_name_recorded"], [False] * 3)
        self.assertEqual(len(base["summary"]["latency"]["api"]["node_coverage"]), 3)
        self.assertEqual(cb.validate_report(base, "k3s baseline", "k3s"), [])
        # (c) ... and the archived merge + its per-node captures qualify, field-for-field corroborated.
        base2, errs = cb.reconstruct_baseline(copy.deepcopy(archived), copy.deepcopy(nodes), 1)
        self.assertEqual(errs, [])
        self.assertEqual(base2["summary"]["shim_accounting"]["node_pod_count_sources"],
                         sh["node_pod_count_sources"])
        rc, rep = self._main(*[a for i, n in enumerate(nodes) for a in (
            "--baseline-node-report", self._write(f"phase0-{i}.json", n))],
            "--baseline-report", self._write("phase0-merged.json", archived),
            *self._node_args(), "--server-version-json", self.ver)
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"), rep["errors"])
        self.assertEqual(rep["baseline_k3s"]["distinct_node_identities"], 3)
        for name in NODE_NAMES:
            self.assertNotIn(name, json.dumps(rep))
        # Strict provenance is kept: tampered / reordered archives and unscoped kubectl counts fail.
        _, errs = cb.reconstruct_baseline(r4_archived_tampered(), copy.deepcopy(nodes), 1)
        self.assertTrue(any("total_plumbing_excl_dns_pss_bytes does not match" in e for e in errs), errs)
        _, errs = cb.reconstruct_baseline(copy.deepcopy(archived), r4_phase0_nodes_reordered(), 1)
        self.assertTrue(any("merged_nodes differ" in e for e in errs), errs)
        _, errs = cb.reconstruct_baseline(None, r4_phase0_kubectl_scoped_without_name(), 1)
        self.assertTrue(any("pod_count_node_name missing: the 'kubectl_node_scoped' pod count has no recorded "
                            "node scope" in e for e in errs), errs)
        # The relaxation never applies to RustKube candidate nodes.
        cand = rk_nodes()
        del cand[0]["summary"]["shim_accounting"]["pod_count_node_name"]
        self.assertTrue(any("pod_count_node_name missing" in e for e in cb.validate_node_reports(cand, 1)))

    # --- P1-2 ---------------------------------------------------------------------------
    def test_p1_2_zero_throughput_and_cumulative_fallback_rejected(self) -> None:
        # Repro: a capture that observed no requests (lifetime histograms, rates forced to 0).
        errs = cb.validate_node_reports(r4_cumulative_fallback_nodes(), 1)
        self.assertTrue(any("#1: latency.api.window='cumulative_fallback'" in e for e in errs), errs)
        self.assertTrue(any("#1: latency.api.writes.rate_per_sec == 0" in e for e in errs), errs)
        rep = cli_report(cb, nodes=r4_cumulative_fallback_nodes())
        self.assertEqual(rep["verdict"], "FAIL")
        # Merged candidate whose node #2 fell back: the write SLO is not judged (13.8 req/s baseline).
        rep = run_compare(k3s_cluster(), r4_merged_coverage_fallback())
        g = gate(rep, "bench_api_write_p95_normal")
        self.assertEqual((rep["verdict"], g["status"]), ("FAIL", "FAIL"))
        self.assertIn("not observed in the capture window", g["detail"])
        # Zero measured write throughput on the merged summary, even with intact coverage.
        cand = set_path(rk_cluster(), ("summary", "latency", "api", "writes", "rate_per_sec"), 0.0)
        g = gate(run_compare(k3s_cluster(), cand), "bench_api_write_p95_normal")
        self.assertEqual(g["status"], "FAIL")
        # (since R5 P1-3 a zero merged rate over positive node rates is a self-contradiction)
        self.assertIn("contradicts the 4-decimal rounded sum of its per-node coverage rates", g["detail"])
        # Inequivalent workload (2x the baseline write rate) cannot pass; within tolerance it can.
        g = gate(run_compare(k3s_cluster(), r4_rk_writes_rate(1.4)), "bench_api_write_p95_normal")
        self.assertEqual(g["status"], "FAIL")
        self.assertIn("write workload not equivalent", g["detail"])
        g = gate(run_compare(k3s_cluster(), r4_rk_writes_rate(0.75)), "bench_api_write_p95_normal")
        self.assertEqual(g["status"], "PASS", g["detail"])
        # No baseline -> no equivalence proof -> FAIL.
        gates = cb.evaluate_exit_criteria(rk_cluster(), 1)
        self.assertEqual(next(x for x in gates if x["id"] == "bench_api_write_p95_normal")["status"], "FAIL")
        # Baseline side: a K3s baseline whose nodes observed nothing is rejected too.
        base = merged([k3s_node(n) for n in NODE_NAMES])
        for c in base["summary"]["latency"]["api"]["node_coverage"]:
            c["window"] = "cumulative_fallback"
            _api_fams(c, rate_per_sec=0.0)
        rep = run_compare(base, rk_cluster())
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertTrue(any(e.startswith("k3s baseline: merged node #0: latency.api.window") for e in rep["errors"]))

    # --- P1-3 ---------------------------------------------------------------------------
    def test_p1_3_two_of_three_baseline_nodes_without_api_latency_fail(self) -> None:
        base = r4_k3s_two_nodes_without_api()
        api = base["summary"]["latency"]["api"]
        # the worst-node merge alone looks complete (available, p95 present, equivalent write rate) ...
        self.assertIs(api["available"], True)
        self.assertIsNotNone(api["writes"]["p95_ms"])
        self.assertAlmostEqual(api["writes"]["rate_per_sec"], 2.1)
        rep = run_compare(base, rk_cluster())
        self.assertEqual(rep["verdict"], "FAIL")
        for i in (1, 2):
            self.assertIn(f"k3s baseline: merged node #{i}: latency.api unavailable", rep["errors"])
        self.assertFalse(any("merged node #0" in e for e in rep["errors"]), rep["errors"])
        # ... a merged report without per-node coverage at all is rejected as well.
        rep = run_compare(del_path(k3s_cluster(), ("summary", "latency", "api", "node_coverage")), rk_cluster())
        self.assertTrue(any("node_coverage missing" in e for e in rep["errors"]), rep["errors"])

    # --- P1-4 ---------------------------------------------------------------------------
    def test_p1_4_zero_rss_alongside_positive_pss_rejected(self) -> None:
        for nodes in (r4_zero_rss_total_nodes(), r4_zero_rss_consistent_nodes()):
            errs = cb.validate_node_reports(nodes, 1)
            for i in range(3):
                self.assertTrue(any(e.startswith(f"rustkube node report #{i}: memory_process.total_plumbing_excl_"
                                                 "dns_rss_bytes (0) < core PSS") and "zero RSS" in e
                                    for e in errs), errs)
            self.assertEqual(cli_report(cb, nodes=nodes)["verdict"], "FAIL")
        errs = cb.validate_node_reports(r4_rss_role_mismatch(), 1)
        self.assertTrue(any("#2: memory_process.total_plumbing_excl_dns_rss_bytes" in e and "!= sum of included"
                            in e for e in errs), errs)
        rep = run_compare(k3s_cluster(), set_path(rk_cluster(), (
            "summary", "memory_process", "total_plumbing_excl_dns_rss_bytes"), 0))
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertEqual(cb.core_rss_problems(rk_node("x")["summary"]["memory_process"]), [])

    # --- P1-7 ---------------------------------------------------------------------------
    _SPAWNER = (
        "import os, signal, subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', "
        "'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(600)'])\n"
        "tmp = sys.argv[1] + '.tmp'\n"
        "open(tmp, 'w').write(f'{os.getpid()} {child.pid}')\n"
        "os.replace(tmp, sys.argv[1])\n"
        "time.sleep(600)\n"
    )

    def _wait_for(self, path: pathlib.Path, timeout: float = 60.0) -> List[int]:
        deadline = time.monotonic() + timeout
        while not path.exists():
            self.assertLess(time.monotonic(), deadline, "child never started")
            time.sleep(0.02)
        return [int(x) for x in path.read_text(encoding="utf-8").split()]

    def _assert_gone(self, pids: List[int]) -> None:
        for pid in pids:
            with self.assertRaises(ProcessLookupError, msg=f"pid {pid} survived"):
                os.kill(pid, 0)

    def test_p1_7_run_timeout_kills_and_reaps_whole_process_group(self) -> None:
        pidfile = self.root / "pids"
        rc, _out, err = cb._run([sys.executable, "-c", self._SPAWNER, str(pidfile)], timeout=1.5)
        self.assertEqual((rc, err), (124, "timed out after 2s"))
        self._assert_gone(self._wait_for(pidfile, 1.0))  # incl. the SIGTERM-ignoring grandchild

    def test_p1_7_signal_deferred_across_spawn_and_teardown(self) -> None:
        seen: List[int] = []

        def outer_handler(signum: int, _frame: Any) -> None:
            seen.append(signum)

        prev = {s: signal.signal(s, outer_handler) for s in cb.CANCEL_SIGNALS}
        try:
            real_popen = subprocess.Popen

            def popen_then_sigterm(*a: Any, **kw: Any) -> Any:
                proc = real_popen(*a, **kw)
                os.kill(os.getpid(), signal.SIGTERM)  # arrives between spawn and handler registration
                return proc

            pidfile = self.root / "pids-spawn"
            with unittest.mock.patch.object(cb.subprocess, "Popen", popen_then_sigterm):
                with self.assertRaises(cb.CaptureCancelled) as cm:
                    cb._run([sys.executable, "-c", self._SPAWNER, str(pidfile)], timeout=60)
            self.assertEqual(cm.exception.signum, signal.SIGTERM)
            self.assertEqual(cm.exception.signame, "SIGTERM")
            if pidfile.exists():
                self._assert_gone([int(x) for x in pidfile.read_text(encoding="utf-8").split()])
            real_term = cb._terminate_process_group

            def term_with_sigint(proc: Any, *a: Any, **kw: Any) -> None:
                os.kill(os.getpid(), signal.SIGINT)  # arrives during teardown: deferred, then drained
                real_term(proc, *a, **kw)

            with unittest.mock.patch.object(cb, "_terminate_process_group", term_with_sigint):
                with self.assertRaises(cb.CaptureCancelled) as cm:
                    cb._run([sys.executable, "-c", "pass"], timeout=60)
            self.assertEqual(cm.exception.signum, signal.SIGINT)
            self.assertEqual(seen, [])  # never leaked to the previous handlers
            for s in cb.CANCEL_SIGNALS:  # previous handlers restored
                self.assertIs(signal.getsignal(s), outer_handler)
            self.assertEqual(cb._run([sys.executable, "-c", "print('ok')"], timeout=60)[:2], (0, "ok\n"))
        finally:
            for s, h in prev.items():
                signal.signal(s, h)

    def test_p1_7_sigterm_sigint_cancel_live_capture_and_reap_group(self) -> None:
        fx = self._live_fixture(RK_VERSION, rk_node(NODE_NAMES[0]))
        stub = self.root / "hanging_measure.py"
        pidfile = self.root / "capture-pids"
        stub.write_text(
            "import os, subprocess, sys, time\n"
            "child = subprocess.Popen([sys.executable, '-c', "
            "'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(600)'])\n"
            f"tmp = {str(pidfile)!r} + '.tmp'\n"
            "open(tmp, 'w').write(f'{os.getpid()} {child.pid}')\n"
            f"os.replace(tmp, {str(pidfile)!r})\n"
            "time.sleep(600)\n", encoding="utf-8")
        out = self.root / "cancel.json"
        for sig in (signal.SIGTERM, signal.SIGINT):
            out.write_text(json.dumps({"verdict": "PASS"}), encoding="utf-8")  # stale PASS from a previous run
            if pidfile.exists():
                pidfile.unlink()
            proc = subprocess.Popen(
                [sys.executable, str(SCRIPT), "--baseline-report", self.base, "--bin-dir", fx["bin"],
                 "--kubeconfig", fx["kubeconfig"], "--kubectl", fx["kubectl"], "--measure-py", str(stub),
                 *self._node_args(self.nodes[1:]), "--report-out", str(out), "--quiet"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                pids = self._wait_for(pidfile)
                proc.send_signal(sig)
                _o, err = proc.communicate(timeout=60)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
            self.assertEqual(proc.returncode, 1, err.decode()[-2000:])
            rep = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(rep["verdict"], "FAIL")
            self.assertTrue(any(f"live capture cancelled by {sig.name}" in e for e in rep["errors"]), rep["errors"])
            self._assert_gone(pids)

    # --- P1-8 ---------------------------------------------------------------------------
    def test_p1_8_swapped_capture_directory_detected(self) -> None:
        parent = self.root / "private-parent"
        parent.mkdir(mode=0o700)
        cap = cb.PrivateCaptureDir(str(parent)).open()
        try:
            self.assertTrue(cap.child_output_path().startswith(f"/proc/self/fd/{cap.fd}/"))
            pathlib.Path(cap.child_output_path()).write_text('{"genuine": true}', encoding="utf-8")
            self.assertIsNone(cap.verify())
            real = parent / str(cap.name)
            self.assertEqual(stat.S_IMODE(real.stat().st_mode), 0o700)
            os.rename(real, parent / "moved-away")
            real.mkdir(mode=0o700)
            (real / cb.CAPTURE_FILE_NAME).write_text('{"forged": true}', encoding="utf-8")
            self.assertIn("identity changed", cap.verify() or "")
            self.assertEqual(cap.read_capture(), {"genuine": True})  # pinned fd, never the swapped path
        finally:
            problem = cap.cleanup()
        self.assertIn("swapped", problem or "")
        self.assertEqual((real / cb.CAPTURE_FILE_NAME).read_text(encoding="utf-8"), '{"forged": true}')
        self.assertEqual(os.listdir(parent / "moved-away"), [])  # pinned contents cleaned through the fd
        # unswapped run: cleanup removes everything and reports nothing
        cap = cb.PrivateCaptureDir(str(parent)).open()
        name = cap.name
        pathlib.Path(cap.child_output_path()).write_text("{}", encoding="utf-8")
        self.assertIsNone(cap.cleanup())
        self.assertFalse((parent / str(name)).exists())

    def test_p1_8_untrusted_parent_and_unsafe_capture_files_refused(self) -> None:
        loose = self.root / "loose"
        loose.mkdir()
        os.chmod(loose, 0o777)
        with self.assertRaises(cb.CaptureDirError):
            cb.PrivateCaptureDir(str(loose)).open()
        os.chmod(loose, 0o1777)
        self.assertIsNone(cb.trusted_parent_problem(os.stat(loose)))
        link = self.root / "link-parent"
        link.symlink_to(loose)
        with self.assertRaises(cb.CaptureDirError):
            cb.PrivateCaptureDir(str(link)).open()  # O_NOFOLLOW on the parent
        target = self.root / "elsewhere.json"
        target.write_text('{"forged": true}', encoding="utf-8")
        for make in ("symlink", "hardlink", "fifo"):
            cap = cb.PrivateCaptureDir(str(loose)).open()
            try:
                dst = pathlib.Path(cap.child_output_path())
                if make == "symlink":
                    dst.symlink_to(target)
                elif make == "hardlink":
                    os.link(target, dst)
                else:
                    os.mkfifo(dst)
                with self.assertRaises(cb.InputError, msg=make):
                    cap.read_capture()
            finally:
                cap.cleanup()
        self.assertEqual(target.read_text(encoding="utf-8"), '{"forged": true}')

    def test_p1_8_live_capture_with_swapped_directory_fails(self) -> None:
        fx = self._live_fixture(RK_VERSION, rk_node(NODE_NAMES[0]))
        forged = self._write("forged.json", rk_node(NODE_NAMES[0]))
        good = self._write("good.json", rk_node(NODE_NAMES[0]))
        realfile = self.root / "swapped-real-path"
        stub = self.root / "swapping_measure.py"
        stub.write_text(
            "import os, shutil, sys\n"
            "out = sys.argv[sys.argv.index('-o') + 1]\n"
            f"shutil.copy({good!r}, out)\n"
            "real = os.readlink(os.path.dirname(out))\n"
            f"open({str(realfile)!r}, 'w').write(real)\n"
            "os.rename(real, real + '.moved')\n"
            "os.mkdir(real, 0o700)\n"
            f"shutil.copy({forged!r}, os.path.join(real, 'rustkube-capture.json'))\n", encoding="utf-8")
        fx["measure"] = str(stub)
        try:
            rc, rep = self._live(fx, *self._node_args(self.nodes[1:]))
        finally:
            if realfile.exists():
                real = realfile.read_text(encoding="utf-8")
                shutil.rmtree(real, ignore_errors=True)
                shutil.rmtree(real + ".moved", ignore_errors=True)
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))
        self.assertTrue(any("identity changed" in e for e in rep["errors"]), rep["errors"])
        self.assertTrue(any("left untouched" in e for e in rep["errors"]), rep["errors"])
        self.assertEqual([g["status"] for g in rep["exit_criteria"]], ["FAIL"] * 3)
        self.assertNotIn("distinct_node_identities", rep["rustkube"])  # forged capture never merged

    # --- P1-9 ---------------------------------------------------------------------------
    def test_p1_9_array_pod_source_overwrites_stale_pass_with_fail(self) -> None:
        out = self.root / "out.json"
        rc, rep = self._main("--baseline-report", self.base, *self._node_args(), "--server-version-json", self.ver)
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"))
        bad = r4_array_pod_source()
        paths = [self._write(f"arr{i}.json", n) for i, n in enumerate(bad)]
        rc = cb.main(["--baseline-report", self.base, *self._node_args(paths), "--server-version-json", self.ver,
                      "--report-out", str(out), "--quiet"])  # no unlink: the PASS report is still there
        rep = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))
        self.assertIn("rustkube node report #1: shim_accounting.pod_count_source has invalid type list "
                      "(expected string or null)", rep["errors"])
        # merged-report provenance lists are type-checked too (no TypeError on set membership)
        base = set_path(k3s_cluster(), ("summary", "shim_accounting", "node_pod_count_sources"),
                        [["x"], "metrics_kubelet_running_pods", "metrics_kubelet_running_pods"])
        self.assertTrue(any("non-string entries" in e for e in run_compare(base, rk_cluster())["errors"]))
        # any unexpected exception -> atomic FAIL publication over the stale PASS
        self._main("--baseline-report", self.base, *self._node_args(), "--server-version-json", self.ver)
        with unittest.mock.patch.object(cb, "parity_checks", side_effect=RuntimeError("boom")):
            rc = cb.main(["--baseline-report", self.base, *self._node_args(), "--server-version-json", self.ver,
                          "--report-out", str(out), "--quiet"])
        rep = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))
        self.assertEqual([g["status"] for g in rep["exit_criteria"]], ["FAIL"] * 3)
        self.assertTrue(any("unexpected RuntimeError" in e for e in rep["errors"]), rep["errors"])
        # a usage error (exit 2) also replaces a stale PASS
        out.write_text(json.dumps({"verdict": "PASS"}), encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                cb.main(["--baseline-report", self.base, "--report-out", str(out), "--min-latency-samples", "0"])
        self.assertEqual(cm.exception.code, 2)
        rep = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual((rep["verdict"], rep["mode"]), ("FAIL", "usage_error"))

    # --- P1-10 --------------------------------------------------------------------------
    def test_p1_10_missing_peer_path_with_hostname_never_published(self) -> None:
        rep = r4_missing_peer_path_leak(cb)
        self.assertEqual(rep["verdict"], "FAIL", rep["errors"])
        self.assertIn("--rustkube-node-report[1]: file not found", rep["errors"])
        # baseline node inputs and stdout follow the same rule
        missing = self.root / f"{LEAKY_PEER_HOST}.lan" / "k3s-node-c.json"
        out = self.root / "leak.json"
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cb.main(["--baseline-node-report", self._write("bn0.json", phase0_k3s_node(NODE_NAMES[0])),
                     "--baseline-node-report", str(missing), *self._node_args(), "--server-version-json", self.ver,
                     "--report-out", str(out)])
        for text in (out.read_text(encoding="utf-8"), buf.getvalue()):
            self.assertNotIn(LEAKY_PEER_HOST, text)
            self.assertNotIn(str(self.root), text)
        self.assertIn("--baseline-node-report[1]: file not found", json.loads(out.read_text())["errors"])


class AstraR5BlockerTests(unittest.TestCase):
    """Astra R5 P1 regression tests (each P1 has a direct repro; scenarios also feed the mutation table)."""

    setUp = CliTests.setUp
    tearDown = CliTests.tearDown
    _write = CliTests._write
    _node_args = CliTests._node_args
    _main = CliTests._main

    # --- P1-1 ---------------------------------------------------------------------------
    def test_p1_1_three_nodes_at_2mib_per_pod_fail_at_2mib_not_89kib(self) -> None:
        nodes = r5_nodes_per_pod(2.0 * MIB)
        for node in nodes:  # the trap: final runtime PSS / final pod count is only ~89 KiB on every node
            sh = node["summary"]["shim_accounting"]
            self.assertAlmostEqual(sh["runtime_daemon_pss_bytes"] / sh["pod_count"] / KIB, 89.04, places=2)
        rep = merged(copy.deepcopy(nodes))
        sh = rep["summary"]["shim_accounting"]
        self.assertEqual(sh["per_pod_aggregation"], "worst_node_paired_ratio")
        self.assertEqual(sh["per_pod_runtime_amortized_pss_bytes"], 2.0 * MIB)
        self.assertEqual([e["node_index"] for e in sh["node_per_pod"]], [0, 1, 2])
        total, problem, parts = cb.per_pod_overhead_bytes(rep)
        self.assertIsNone(problem)
        self.assertAlmostEqual((total or 0.0) / KIB, 2048.0, places=2)
        self.assertEqual(parts["aggregation"], "worst_node_paired_ratio")
        out = cli_report(cb, nodes=nodes)
        g = gate(out, "bench_per_pod_overhead")
        self.assertEqual((out["verdict"], g["status"], g["actual"]), ("FAIL", "FAIL", 2048.0))
        self.assertIn("worst merged node", g["detail"])
        # one heavy node is enough: the worst node's paired ratio is the cluster figure
        total, _p, parts = cb.per_pod_overhead_bytes(merged(r5_nodes_per_pod(2.0 * MIB, 1)))
        self.assertEqual((round((total or 0.0) / KIB, 2), parts["worst_node_index"]), (2048.0, 1))

    def test_p1_1_merged_figures_never_trusted_over_per_node_pairs(self) -> None:
        for rep, needle in ((r5_merged_node_without_pods(), "no pods to pair"),
                            (set_path(rk_cluster(), ("summary", "shim_accounting", "pod_count"), 70),
                             "!= sum of node_per_pod pod counts"),
                            (del_path(rk_cluster(), ("summary", "shim_accounting", "node_per_pod")),
                             "node_per_pod missing"),
                            (set_path(rk_cluster(), ("summary", "shim_accounting",
                                                     "per_pod_runtime_amortized_pss_bytes"), 1.0),
                             "contradict the worst-node paired ratios")):
            total, problem, _parts = cb.per_pod_overhead_bytes(rep)
            self.assertIsNone(total)
            self.assertIn(needle, problem or "")
            self.assertEqual(gate(run_compare(k3s_cluster(), rep), "bench_per_pod_overhead")["status"], "FAIL")
        # a node without its own paired ratio leaves the cluster figure unknown (never dropped from it)
        nodes = rk_nodes()
        nodes[2]["summary"]["shim_accounting"]["per_pod_runtime_amortized_pss_bytes"] = None
        self.assertIsNone(merged(nodes)["summary"]["shim_accounting"]["per_pod_runtime_amortized_pss_bytes"])

    # --- P1-2 ---------------------------------------------------------------------------
    def test_p1_2_archived_rate_corroborated_against_per_node_captures(self) -> None:
        for fam in ("all", "writes", "reads"):
            self.assertIn(("summary", "latency", "api", fam, "rate_per_sec"), cb.ARCHIVED_MERGE_CORROBORATED_PATHS)
        _base, errs = cb.reconstruct_baseline(r5_archived_rate_inflated(), phase0_k3s_nodes(), 1)
        self.assertIn("--baseline-report (archived merged): summary.latency.api.writes.rate_per_sec does not match "
                      "the re-merge of its per-node captures", errs)
        self.assertEqual(cli_report(cb, nodes=rk_nodes(), base=r5_archived_rate_inflated(),
                                    base_nodes=phase0_k3s_nodes())["verdict"], "FAIL")
        _base, errs = cb.reconstruct_baseline(phase0_archived_merge(), phase0_k3s_nodes(), 1)
        self.assertEqual(errs, [])

    # --- P1-3 ---------------------------------------------------------------------------
    def test_p1_3_premerged_summary_must_match_its_node_coverage(self) -> None:
        rep = run_compare(r5_baseline_coverage_rates(7.0), rk_cluster())
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertIn("k3s baseline: latency.api.writes.rate_per_sec (2.1000/s) contradicts the 4-decimal rounded "
                      "sum of its per-node "
                      "coverage rates (21.0000/s)", rep["errors"])
        self.assertEqual(run_compare(r5_baseline_coverage_rates(0.7), rk_cluster())["verdict"], "PASS")
        rep = run_compare(r5_baseline_count_inflated(), rk_cluster())
        self.assertIn("k3s baseline: latency.api.writes.count (1800000) contradicts the sum of its per-node "
                      "coverage counts (180000)", rep["errors"])
        # only 4-decimal merge rounding is tolerated
        api = k3s_cluster()["summary"]["latency"]["api"]
        api["writes"]["rate_per_sec"] += 0.00005
        self.assertEqual(cb.merged_coverage_consistency_problems(api, api["node_coverage"]), [])
        api["writes"]["rate_per_sec"] += 0.001
        self.assertEqual(len(cb.merged_coverage_consistency_problems(api, api["node_coverage"])), 1)

    # --- P1-4 ---------------------------------------------------------------------------
    def test_p1_4_unrecorded_pod_scope_never_taken_from_hostname(self) -> None:
        errs = cb.validate_node_reports(r5_archived_metric_nodes(), 1, target="k3s",
                                        label=cb.BASELINE_NODE_LABEL, archived_scope=True)
        for i in range(3):
            self.assertTrue(any(e.startswith(f"k3s baseline node report #{i}: shim_accounting.pod_count_node_name "
                                             "missing: the 'metrics_kubelet_running_pods' pod count") for e in errs),
                            errs)
        # the local /proc shim count needs no gauge scope and claims no node identity
        node = phase0_k3s_node(NODE_NAMES[0])
        self.assertEqual(cb.validate_node_pod_accounting(node, "n", archived_scope=True), ([], None))
        self.assertTrue(cb.validate_node_pod_accounting(node, "n")[0])  # never for non-archived inputs
        # the merge keeps "missing" distinguishable from a recorded "no --node-name override" (null)
        m = merged(r5_archived_metric_nodes())
        self.assertEqual(m["summary"]["shim_accounting"]["node_pod_count_node_name_recorded"], [False] * 3)
        self.assertEqual(k3s_cluster()["summary"]["shim_accounting"]["node_pod_count_node_name_recorded"],
                         [True] * 3)
        rep = run_compare(m, rk_cluster())
        self.assertIn("k3s baseline: merged node(s) #[0, 1, 2] never recorded their pod-count node scope "
                      "(pod_count_node_name missing; a peer gauge cannot be ruled out)", rep["errors"])
        self.assertEqual(cli_report(cb, nodes=rk_nodes(), base=None,
                                    base_nodes=r5_archived_metric_nodes())["verdict"], "FAIL")
        self.assertEqual(cli_report(cb, nodes=r5_candidate_shim_count_without_name())["verdict"], "FAIL")

    # --- P1-5 ---------------------------------------------------------------------------
    _GRACEFUL_CHILD = (
        "import signal, sys, time\n"
        "def on_term(*_a):\n"
        "    open(sys.argv[1], 'w').write('graceful')\n"
        "    sys.exit(0)\n"
        "signal.signal(signal.SIGTERM, on_term)\n"
        "open(sys.argv[1] + '.ready', 'w').write([l for l in open('/proc/self/status') "
        "if l.startswith('SigBlk:')][0].split()[1])\n"
        "time.sleep(600)\n"
    )

    def test_p1_5_spawned_child_receives_sigterm_cleanly(self) -> None:
        for caller_blocked in (False, True):
            marker = self.root / f"graceful-{caller_blocked}"
            old = signal.pthread_sigmask(signal.SIG_BLOCK if caller_blocked else signal.SIG_UNBLOCK,
                                         cb.CANCEL_SIGNALS)
            try:
                t0 = time.monotonic()
                rc, _out, err = cb._run([sys.executable, "-c", self._GRACEFUL_CHILD, str(marker)], timeout=2.0)
                elapsed = time.monotonic() - t0
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, old)
            self.assertEqual((rc, err), (124, "timed out after 2s"))
            self.assertEqual(_blk_bits(pathlib.Path(f"{marker}.ready").read_text(encoding="utf-8"))
                             & ((1 << (signal.SIGINT - 1)) | (1 << (signal.SIGTERM - 1))), 0)
            self.assertEqual(marker.read_text(encoding="utf-8"), "graceful")  # SIGTERM handled, not SIGKILLed
            self.assertLess(elapsed, 2.0 + cb.KILL_GRACE_SEC)  # no SIGKILL escalation was needed
        # no OS-level deferral is left behind in the caller either
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, []) & set(cb.CANCEL_SIGNALS), set())

    def test_p1_5_leader_kept_unreaped_across_every_group_signal(self) -> None:
        calls: List[Tuple[int, int, bool]] = []
        real_killpg = os.killpg

        def recording_killpg(pgid: int, sig: int) -> None:
            calls.append((pgid, sig, os.path.exists(f"/proc/{pgid}")))  # zombie leader still pins the PGID
            real_killpg(pgid, sig)

        saved = cb.KILL_GRACE_SEC
        cb.KILL_GRACE_SEC = 0.2
        try:
            with unittest.mock.patch.object(cb.os, "killpg", recording_killpg):
                rc, out, _err = cb._run([sys.executable, "-c", _GRANDCHILD_SPAWNER], timeout=60)
        finally:
            cb.KILL_GRACE_SEC = saved
        grandchild = int(out.split()[0])
        self.assertEqual(rc, 0)  # a SUCCESSFUL leader (the R5 repro: returncode 0 before teardown)
        self.assertEqual([c[1] for c in calls], [signal.SIGTERM, signal.SIGKILL])
        self.assertTrue(all(c[2] for c in calls), calls)
        leader = calls[0][0]
        self.assertFalse(os.path.exists(f"/proc/{leader}"))  # reaped exactly once, after the last signal
        self.assertFalse(_pid_alive(grandchild))

    def test_p1_5_reaped_leader_is_terminal(self) -> None:
        proc = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True)
        proc.wait()  # reaped elsewhere: its PGID may now be recycled
        with unittest.mock.patch.object(cb.os, "killpg") as killpg:
            self.assertFalse(cb._signal_group(proc.pid, signal.SIGTERM))
            cb._terminate_process_group(proc)
        killpg.assert_not_called()
        self.assertTrue(cb._leader_exited_nowait(proc.pid))  # ECHILD is terminal

    # --- P1-6 ---------------------------------------------------------------------------
    def test_p1_6_cleanup_keeps_both_descriptors_and_verifies_nlink(self) -> None:
        parent = self.root / "pp"
        parent.mkdir(mode=0o700)
        cap = cb.PrivateCaptureDir(str(parent)).open()
        os.mkdir("nested", 0o700, dir_fd=cap.fd)
        (parent / str(cap.name) / "nested" / "f").write_text("x", encoding="utf-8")
        pathlib.Path(cap.child_output_path()).write_text("{}", encoding="utf-8")
        seen: List[Tuple[Any, bool, bool]] = []
        real_rmdir = os.rmdir

        def checking_rmdir(path: Any, *a: Any, dir_fd: Optional[int] = None, **kw: Any) -> None:
            alive = []
            for fd in (cap.parent_fd, cap.fd):
                try:
                    os.fstat(fd)
                    alive.append(True)
                except OSError:
                    alive.append(False)
            seen.append((path, alive[0], alive[1]))
            real_rmdir(path, *a, dir_fd=dir_fd, **kw)

        with unittest.mock.patch.object(cb.os, "rmdir", checking_rmdir):
            self.assertIsNone(cap.cleanup())
        self.assertEqual(seen, [("nested", True, True), (cap.name, True, True)])
        self.assertTrue(cap.removed)
        self.assertEqual((cap.fd, cap.parent_fd), (-1, -1))
        self.assertEqual(os.listdir(parent), [])
        # an entry swapped between the identity check and the rmdir is detected via the pinned fd's nlink
        top = _swap_cleanup(cb, sub=False)
        self.assertEqual(top["verdict"], "FAIL")
        self.assertIn("replaced before removal", top["errors"][0])
        sub = _swap_cleanup(cb, sub=True)
        self.assertEqual(sub["verdict"], "FAIL")
        self.assertIn("changed while it was being cleaned", sub["errors"][0])
        # entries on another mount (fdinfo mnt_id) are neither descended nor removed
        self.assertEqual(_mount_cleanup(cb, top=True)["verdict"], "PASS")
        self.assertEqual(_mount_cleanup(cb, top=False)["verdict"], "PASS")
        dfd = os.open(str(self.root), os.O_RDONLY | os.O_DIRECTORY)
        try:
            self.assertIsInstance(cb._fd_mount_id(dfd), int)  # Linux exposes mnt_id in fdinfo
        finally:
            os.close(dfd)

    # --- P1-7 ---------------------------------------------------------------------------
    def test_p1_7_cancellation_deferred_across_whole_main_and_overrides_stale_pass(self) -> None:
        handlers: List[Any] = []
        real_rc = cb._run_comparison

        def spy(*a: Any, **kw: Any) -> Any:
            handlers.append(signal.getsignal(signal.SIGTERM))
            return real_rc(*a, **kw)

        with unittest.mock.patch.object(cb, "_run_comparison", spy):
            rc, rep = self._main("--baseline-report", self.base, *self._node_args(), "--server-version-json", self.ver)
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"))
        self.assertTrue(getattr(handlers[0], "__self__", None).__class__ is cb.CancelGuard, handlers)
        res = r5_sigterm_during_comparison(cb)
        self.assertEqual(res["verdict"], "FAIL")
        self.assertTrue(res["errors"][0].startswith("comparison cancelled by SIGTERM before its verdict was committed"))
        self.assertEqual(r5_sigint_during_publication(cb)["verdict"], "FAIL")
        self.assertEqual(r5_sigterm_without_report_out(cb)["verdict"], "FAIL")
        for s in cb.CANCEL_SIGNALS:  # handlers restored after main
            self.assertIs(signal.getsignal(s), signal.default_int_handler if s == signal.SIGINT else signal.SIG_DFL)

    def test_p1_7_directory_fsync_failure_retracts_pass_and_exits_fail(self) -> None:
        real_fsync = os.fsync
        dir_syncs: List[int] = []

        def counting(fd: int) -> None:
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                dir_syncs.append(fd)
            real_fsync(fd)

        with unittest.mock.patch.object(cb.os, "fsync", counting):
            rc, rep = self._main("--baseline-report", self.base, *self._node_args(), "--server-version-json", self.ver)
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"))
        self.assertEqual(len(dir_syncs), 1)  # destination directory fsynced after os.replace
        res = r5_dir_fsync_failure(cb)
        self.assertEqual(res["verdict"], "FAIL")
        self.assertIn(cb.RETRACTED_PASS_ERROR, res["errors"])

    # --- P1-8 ---------------------------------------------------------------------------
    def test_p1_8_report_out_followed_by_flag_invalidates_previous_path(self) -> None:
        self.assertEqual(r5_report_out_followed_by_flag(cb)["verdict"], "FAIL")
        result = self.root / "result.json"
        result.write_text(json.dumps({"verdict": "PASS"}), encoding="utf-8")
        proc = subprocess.run([sys.executable, str(SCRIPT), "--baseline-report", self.base, "--report-out",
                               "result.json", "--report-out", "--quiet"], cwd=str(self.root),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=120)
        self.assertEqual(proc.returncode, 2, proc.stderr.decode()[-2000:])
        rep = json.loads(result.read_text(encoding="utf-8"))
        self.assertEqual((rep["verdict"], rep["mode"]), ("FAIL", "usage_error"))
        self.assertFalse((self.root / "--quiet").exists())
        for argv, want in ((["--report-out", "a", "--report-out", "--quiet"], "a"), (["--report-out", "-5"], "-5"),
                           (["--report-out"], None), (["--report-out", ""], None), (["--report-out=--x"], "--x"),
                           (["--report-out", "a", "--", "--report-out", "b"], "a")):
            self.assertEqual(cb._prescan_report_out(argv), want, argv)

    # --- P1-9 ---------------------------------------------------------------------------
    def test_p1_9_provenance_strictly_typed_and_keys_redacted(self) -> None:
        for value, tname in (({R5_HOST_KEY: "v1"}, "dict"), (["v1"], "list"), (3, "int"), (True, "bool"),
                             ("", "str"), ("  ", "str"), (None, "NoneType")):
            rep = cli_report(cb, nodes=r5_object_version_nodes(value) if value is not None else
                             set_path(rk_nodes(), (0, "target", "version"), None))
            self.assertEqual(rep["verdict"], "FAIL", value)
            self.assertIn(f"rustkube node report #0: target.version must be a non-empty string (got {tname})",
                          rep["errors"])
        for path in (("target", "node_role"), ("mode",), ("captured_at_utc",)):
            errs = cb.validate_report(set_path(rk_node(NODE_NAMES[0]), path, {"x": 1}), "r", "rustkube")
            self.assertIn(f"r: {'.'.join(path)} must be a non-empty string (got dict)", errs)
        errs = cb.validate_report(set_path(rk_node(NODE_NAMES[0]), ("capture", "duration_actual_sec"), "1"),
                                  "r", "rustkube")
        self.assertIn("r: capture.duration_actual_sec non_numeric", errs)
        # a hostname used as an OBJECT KEY is redacted like any value, and never published at all here
        cand = set_path(rk_cluster(), ("target", "version"), {R5_HOST_KEY: "v1.37.4"})
        rep = run_compare(k3s_cluster(), cand)
        self.assertIsNone(rep["rustkube"]["version"])
        self.assertNotIn(R5_HOST_KEY, json.dumps(rep))
        self.assertEqual(r5_redact_keys(cb)["verdict"], "FAIL")
        self.assertEqual(cb.redact({R5_HOST_KEY: R5_HOST_KEY, 1: [R5_HOST_KEY]}, [R5_HOST_KEY]),
                         {"<redacted-host>": "<redacted-host>", 1: ["<redacted-host>"]})


class AstraR6BlockerTests(unittest.TestCase):
    """Astra R6 in-scope P1 regression tests (P1-1, P1-3, P1-4, P1-14; P1-13 kept). Each also feeds the
    mutation table through `astra_r6_scenarios`."""

    # --- P1-1 ---------------------------------------------------------------------------
    def test_p1_1_summary_contradicting_recorded_median_rejected(self) -> None:
        nodes = r6_median_contradicts()
        sh = nodes[0]["summary"]["shim_accounting"]
        self.assertAlmostEqual(sh[RT_PP] / KIB, 89.04, places=2)  # final-snapshot share in the summary
        self.assertEqual(nodes[0]["timeseries_stats"][RT_PP]["p50"], 2.0 * MIB)  # recorded paired median
        errs = cb.validate_node_reports(nodes, 1)
        self.assertTrue(any(f"shim_accounting.{RT_PP} (91180.52 B/pod) contradicts its recorded paired "
                            f"per-interval median timeseries_stats.{RT_PP}.p50 (2097152.00 B/pod)" in e
                            for e in errs), errs)
        # the harness merge never relabels it a paired ratio: the node's ratio is unknown -> gate FAILs closed
        msh = merged(copy.deepcopy(nodes))["summary"]["shim_accounting"]
        self.assertIsNone(msh[RT_PP])
        self.assertEqual([e[RT_PP] for e in msh["node_per_pod"]], [None, None, None])
        out = cli_report(cb, nodes=nodes)
        self.assertEqual((out["verdict"], gate(out, "bench_per_pod_overhead")["status"]), ("FAIL", "FAIL"))
        self.assertEqual(cb.validate_node_reports(rk_nodes(), 1), [])

    def test_p1_1_older_continuous_capture_without_median_rejected(self) -> None:
        errs = cb.validate_node_reports(r6_unpaired(), 1)
        self.assertTrue(any(f"timeseries_stats.{RT_PP}.p50 missing" in e for e in errs), errs)
        self.assertIsNone(merged(r6_unpaired())["summary"]["shim_accounting"][RT_PP])
        # a single-shot capture is paired by construction (one snapshot)
        self.assertEqual(cb.validate_node_reports(r6_unpaired(mode="single_shot"), 1), [])
        self.assertIsNotNone(merged(r6_unpaired(mode="single_shot"))["summary"]["shim_accounting"][RT_PP])

    # --- P1-3 ---------------------------------------------------------------------------
    def test_p1_3_merged_rate_must_equal_rounded_node_sum(self) -> None:
        forged = r6_rate_cluster("k3s", [0.0001] * 3, 0.0004)
        probs = cb.latency_observation_problems(forged, 1)
        self.assertIn("latency.api.writes.rate_per_sec (0.0004/s) contradicts the 4-decimal rounded sum of its "
                      "per-node coverage rates (0.0003/s)", probs)
        self.assertEqual(cb.latency_observation_problems(r6_rate_cluster("k3s", [0.0001] * 3), 1), [])
        self.assertEqual(cb.api_family_rate(forged, "writes"), (0.0003, None))
        rep = run_compare(forged, r6_rate_cluster("rustkube", [0.0001, 0.0001, 0.0002]))
        self.assertEqual(rep["verdict"], "FAIL")
        row = next(p for p in rep["parity"] if p["field"] == "latency.api.all.rate_per_sec")
        self.assertEqual(row["baseline_k3s"], 13.8)  # recomputed from node coverage (3 x 4.6)
        self.assertEqual(rep["throughput"]["api_writes_rate_per_sec"]["baseline_k3s"], 0.0003)

    # --- P1-4 ---------------------------------------------------------------------------
    def test_p1_4_every_merged_percentile_corroborated(self) -> None:
        rep = run_compare(r6_forged_pct("writes", "p95_ms", 35.0), r6_rk_writes_p95_32())
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertTrue(any("latency.api.writes.p95_ms (35.000 ms) contradicts the worst-node p95_ms of its "
                            "per-node coverage (24.600 ms)" in e for e in rep["errors"]), rep["errors"])
        honest = run_compare(k3s_cluster(), r6_rk_writes_p95_32())
        self.assertEqual((honest["verdict"], metric(honest, "api_write_p95_ms")["status"]), ("FAIL", "FAIL"))
        for fam in cb.REQUIRED_LATENCY_FAMILIES:
            for pf in cb.LATENCY_PERCENTILE_FIELDS:
                probs = cb.latency_observation_problems(r6_forged_pct(fam, pf, 12345.0), 1)
                self.assertTrue(any(f"latency.api.{fam}.{pf} (12345.000 ms) contradicts" in p for p in probs),
                                (fam, pf))
        self.assertEqual(cb.latency_observation_problems(r6_varied_pct_cluster(), 1), [])

    # --- P1-14 --------------------------------------------------------------------------
    def test_p1_14_schema_keys_and_metric_ids_survive_schema_named_nodes(self) -> None:
        for quiet in (True, False):
            text, rep = r6_cli_text(cb, r6_schema_named_nodes(), quiet)
            self.assertEqual(_schema_intact(rep, text, quiet, ()), [])
            self.assertEqual(rep["verdict"], "PASS")
            self.assertEqual(text.startswith("test-bench-vs-k3s-baseline: PASS (mode=report)"), not quiet)
        text, rep = r6_cli_text(cb, r6_schema_named_nodes(api_writes=_lat(5.0, 32.0, 40.0, 60_000, 0.7)), False)
        self.assertEqual(rep["summary"]["failed_metrics"], ["api_write_p95_ms"])
        self.assertIn("[FAIL] api_write_p95_ms", text)
        # hostnames are still redacted in values (and in dynamic-map keys)
        out = cb.redact_report({"errors": ["node bench-node-a failed"], "per_node": {"bench-node-a": 1}},
                               ["bench-node-a"])
        self.assertEqual(out, {"errors": ["node <redacted-host> failed"], "per_node": {"<redacted-host>": 1}})
        self.assertEqual(r6_dynamic_map_keys(cb)["verdict"], "PASS")

    def test_p1_13_side_by_side_uses_typed_provenance(self) -> None:
        self.assertEqual(r6_side_by_side_typed(cb)["verdict"], "FAIL")
        rep = run_compare(k3s_cluster(), rk_cluster())
        self.assertEqual(rep["harness_side_by_side"]["base"]["target"]["version"], "v1.37.2+k3s1")
        self.assertEqual(rep["harness_side_by_side"]["candidate"]["mode"], "merged_cluster")


class AstraR7BlockerTests(unittest.TestCase):
    """Astra R7 in-scope P1 (Rule 5): an archived merged K3s baseline can no longer bypass the paired-median
    check. Each case also feeds the mutation table through `astra_r7_scenarios`."""

    HINT = "supply the per-node source captures via --baseline-node-report"

    def test_r6_captures_fail_in_both_cli_forms(self) -> None:
        via_nodes = cli_report(cb, nodes=rk_nodes(), base=None, base_nodes=r7_r6_captures())
        self.assertEqual(via_nodes["verdict"], "FAIL")
        self.assertTrue(any(f"timeseries_stats.{RT_PP}.p50 missing" in e for e in via_nodes["errors"]),
                        via_nodes["errors"])
        via_archive = cli_report(cb, nodes=rk_nodes(), base=r7_r6_archive())
        self.assertEqual(via_archive["verdict"], "FAIL")
        for i in range(3):
            self.assertTrue(any(e.startswith(f"k3s baseline: shim_accounting.node_per_pod #{i} has no recorded "
                                             "per-pod median evidence") and self.HINT in e
                                for e in via_archive["errors"]), via_archive["errors"])

    def test_merger_persists_per_node_median_evidence(self) -> None:
        for entry in k3s_cluster()["summary"]["shim_accounting"]["node_per_pod"]:
            ev = entry[EVID]
            self.assertEqual(ev["capture_mode"], "continuous")
            for field in cb.PAIRED_PER_POD_FIELDS:
                self.assertEqual(ev[field], {"recorded_p50": entry[field], "paired_by": "recorded_median"})
        # a contradicting capture keeps its recorded median as evidence, but its share is unknown (unverified)
        ev = merged(r6_median_contradicts())["summary"]["shim_accounting"]["node_per_pod"][0][EVID][RT_PP]
        self.assertEqual(ev, {"recorded_p50": 2.0 * MIB, "paired_by": None})
        ev = r7_single_shot_archive()["summary"]["shim_accounting"]["node_per_pod"][0][EVID]
        self.assertEqual((ev["capture_mode"], ev[RT_PP]), ("single_shot", {"recorded_p50": None,
                                                                           "paired_by": "single_snapshot"}))

    def test_forged_archive_contradicting_its_median_fails(self) -> None:
        forged = r7_forged_contradiction()
        # the forged figures are internally consistent: only the persisted median evidence exposes them
        self.assertEqual(cb.per_pod_overhead_bytes(forged)[1], None)
        probs = cb.paired_per_pod_problems(forged)
        self.assertIn(f"shim_accounting.node_per_pod #0 {RT_PP} (91180.52 B/pod) contradicts its recorded paired "
                      f"per-interval median {EVID}.{RT_PP}.recorded_p50 (7887115.13 B/pod)", probs)
        out = cli_report(cb, nodes=rk_nodes(), base=forged)
        self.assertEqual(out["verdict"], "FAIL")
        self.assertEqual(_pm(cb, r7_forged_contradiction(0.005))["verdict"], "PASS")
        self.assertEqual(_pm(cb, r7_forged_contradiction(1.0))["verdict"], "FAIL")

    def test_unverified_or_misattributed_evidence_fails(self) -> None:
        probs = cb.paired_per_pod_problems(r7_forged_evidence(paired_by="single_snapshot", recorded_p50=None))
        self.assertTrue(any("capture_mode='continuous', paired_by='single_snapshot', recorded_p50 null" in p
                            and self.HINT in p for p in probs), probs)
        self.assertEqual(_pm(cb, r7_forged_evidence(paired_by=None))["verdict"], "FAIL")
        self.assertEqual(_pm(cb, r7_forged_evidence(mode="single_shot", paired_by="single_snapshot",
                                                    recorded_p50=2.0 * MIB))["verdict"], "FAIL")

    def test_fresh_r8_archive_and_source_capture_paths_pass(self) -> None:
        self.assertEqual(cb.paired_per_pod_problems(k3s_cluster()), [])
        self.assertEqual(cb.paired_per_pod_problems(rk_cluster()), [])
        self.assertEqual(cb.paired_per_pod_problems(r7_single_shot_archive()), [])
        out = cli_report(cb, nodes=rk_nodes(), base=k3s_cluster())
        self.assertEqual((out["verdict"], out["errors"]), ("PASS", []))
        # a pre-R8 archive is still usable alongside its source captures (the in-repo re-merge is compared)
        out = cli_report(cb, nodes=rk_nodes(), base=r7_strip_evidence(phase0_archived_merge()),
                         base_nodes=phase0_k3s_nodes())
        self.assertEqual((out["verdict"], out["errors"]), ("PASS", []))


# (description, exact unique substring of compare_baseline.py, replacement)
MUTATIONS: List[Tuple[str, str, str]] = [
    ("pss gate <= becomes <", "ok = mib <= PSS_3NODE_LIMIT_MIB", "ok = mib < PSS_3NODE_LIMIT_MIB"),
    ("pss limit loosened", "PSS_3NODE_LIMIT_MIB = 384.0", "PSS_3NODE_LIMIT_MIB = 385.0"),
    # Astra R1 P1-1: distinct, corroborated node identities gate the 3-node PSS criterion.
    ("P1-1 identity gate dropped", "if iproblem is not None or distinct != EXPECTED_NODE_COUNT:", "if False:"),
    ("P1-1 distinct count unchecked", "if iproblem is not None or distinct != EXPECTED_NODE_COUNT:",
     "if iproblem is not None:"),
    ("P1-1 single-capture mode accepted", "    if mode != \"merged_cluster\":\n        return 1,",
     "    if False:\n        return 1,"),
    ("P1-1 empty identity accepted", "    if not all(_valid_identity(n) for n in names):", "    if False:"),
    ("P1-1 hostname corroboration dropped",
     "    if not isinstance(hostname, str) or hostname.split(\",\") != names:", "    if False:"),
    ("P1-1 node_count corroboration dropped", "    if problem is not None or nodes != distinct:", "    if False:"),
    # Astra R1 P1-2: control-plane PSS must be > 0.
    ("P1-2 control-plane PSS unchecked", "        if problem is not None or not cp_pss:", "        if False:"),
    # Astra R1 P1-3: per-node validation before merging.
    ("P1-3 per-node validation skipped",
     "    errors = validate_node_reports(nodes, min_samples, target=target, label=label, archived_scope=archived_scope)\n"
     "    if errors:",
     "    errors = []\n    if errors:"),
    # ("P1-3 per-node required metrics unchecked" / "per-node api availability unchecked" are equivalent
    # mutants since Astra R4: `validate_report` now requires, per node, an available API with a delta
    # window, >= min_samples observations, finite percentiles and positive rates for every family, and
    # checks core PSS/RSS/control-plane PSS itself; the R1 checks remain as defense in depth and are
    # asserted directly in AstraR1BlockerTests.test_p1_3_each_per_node_defect_detected.)
    ("P1-3 pre-merged --rustkube-report accepted",
     "            if isinstance(candidate, dict) and candidate.get(\"mode\") == \"merged_cluster\":",
     "            if False:"),
    # Astra R1 P1-4: --measure-arg allowlist.
    ("P1-4 allowlist not enforced in main", "    if bad_measure_args:\n        parser.error",
     "    if False:\n        parser.error"),
    ("P1-4 non-allowlisted flag accepted",
     "        else:\n            errors.append(f\"--measure-arg #{i} ({shown}) is not an allowed",
     "        elif False:\n            errors.append(f\"--measure-arg #{i} ({shown}) is not an allowed"),
    ("zero pss accepted", "    elif not pss:\n", "    elif False:\n"),
    ("write p95 <= becomes <", "ok = v <= API_WRITE_P95_LIMIT_MS", "ok = v < API_WRITE_P95_LIMIT_MS"),
    # ("write sample floor dropped" in the write gate is an equivalent mutant since Astra R5 P1-3: the gate's
    # observation check requires >= min_samples writes per node -- merged: on every node coverage entry, whose
    # sum must equal the merged count -- so the gate-local floor is defense in depth, asserted directly in
    # BehaviorTests.test_min_latency_samples_knob.)
    # ("api availability ignored" in the write gate is an equivalent mutant since Astra R4: the gate's
    # `write_throughput_problem` requires an observed, available API window on both sides.)
    ("per-pod strict < becomes <=", "ok = v < PER_POD_OVERHEAD_LIMIT_BYTES", "ok = v <= PER_POD_OVERHEAD_LIMIT_BYTES"),
    ("per-pod drops shim share", "total = (shim_pp or 0.0) + (rt_pp or 0.0)", "total = (rt_pp or 0.0)"),
    ("zero pods accepted", "    if not pods:\n        return None, \"shim_accounting.pod_count == 0",
     "    if False:\n        return None, \"shim_accounting.pod_count == 0"),
    ("nan accepted", "    if math.isnan(val):\n        return None, \"nan\"", "    if False:\n        return None, \"nan\""),
    ("inf accepted", "    if math.isinf(val):\n        return None, \"inf\"", "    if False:\n        return None, \"inf\""),
    ("negative accepted", "    if val < 0.0:\n        return None, \"negative\"",
     "    if False:\n        return None, \"negative\""),
    ("bool accepted", "    if isinstance(raw, bool):\n        return None, \"bool\"",
     "    if False:\n        return None, \"bool\""),
    ("required missing becomes skip", "    if tier == REQUIRED or corrupt:", "    if corrupt:"),
    ("regression check removed", "    if c > allowed + _EPS:", "    if False:"),
    ("threshold ignored", "allowed = b * (1.0 + threshold_pct / 100.0)", "allowed = b * 2.0"),
    ("zero-sample latency accepted", "        if (cnt or 0) < min_samples:\n            # zero-sample",
     "        if False:\n            # zero-sample"),
    ("identity compiler unchecked", "ok = compiler == RUSTKUBE_COMPILER and git_commit == RUSTKUBE_GIT_COMMIT",
     "ok = git_commit == RUSTKUBE_GIT_COMMIT"),
    ("identity gitCommit unchecked", "ok = compiler == RUSTKUBE_COMPILER and git_commit == RUSTKUBE_GIT_COMMIT",
     "ok = compiler == RUSTKUBE_COMPILER"),
    ("identity not enforced", "    if not identity.get(\"verified\"):\n        errors.append",
     "    if False:\n        errors.append"),
    ("target detection unchecked", "    if detected != expected_target:", "    if False:"),
    ("zero-sample capture accepted", "    elif sc is not None and sc < 1:", "    elif False:"),
    ("schema version unchecked", "if isinstance(sv, bool) or sv != measure.SCHEMA_VERSION:", "if False:"),
    ("approx pss accepted", "        if unreliable:\n", "        if False:\n"),
    # (R1 "topology parity not fatal" on the node_count row is now an equivalent mutant: the
    # corroborated distinct-identity row below implies node_count == 3 on both sides.)
    ("parity strict flag ignored", "    if fail_on_parity_warnings and warnings:", "    if False:"),
    ("hardware tolerance ignored", "d <= tolerance_pct,\n            f\"k3s={bv:.0f}", "True,\n            f\"k3s={bv:.0f}"),
    ("metric failures ignored in verdict", "passed = not errors and not failed_gates and not failed_metrics",
     "passed = not errors and not failed_gates"),
    ("gate failures ignored in verdict", "passed = not errors and not failed_gates and not failed_metrics",
     "passed = not errors and not failed_metrics"),
    ("override ignored", "        thr = overrides.get(mid, threshold_pct)\n        row = _row(mid, label, unit, tier",
     "        thr = threshold_pct\n        row = _row(mid, label, unit, tier"),
    # Astra R2 P1-1: pod count is measured on the captured host, never operator-typed.
    ("R2 P1-1 --pod-count allowlisted", "    \"--probe-url\", \"--probe-count\", \"--probe-timeout\",\n",
     "    \"--probe-url\", \"--probe-count\", \"--probe-timeout\", \"--pod-count\",\n"),
    ("R2 P1-1 --node-name allowlisted", "    \"--probe-url\", \"--probe-count\", \"--probe-timeout\",\n",
     "    \"--probe-url\", \"--probe-count\", \"--probe-timeout\", \"--node-name\",\n"),
    ("R2 P1-1 cli_override source accepted", "    if src == CLI_OVERRIDE_POD_SOURCE:\n", "    if False:\n"),
    ("R2 P1-1 merged per-node cli_override accepted",
     "bad = [i for i, s in enumerate(per_node) if s == CLI_OVERRIDE_POD_SOURCE]", "bad = []"),
    ("R2 P1-1 node pod source allowlist dropped", "    if src not in NODE_POD_SOURCES:\n", "    if False:\n"),
    ("R2 P1-1 node-scoped name unchecked",
     "        if not _valid_identity(scoped) or not _valid_identity(hn) or not _same_node(scoped, hn):\n"
     "            errors.append(f\"{role}: pod count scoped to a different node",
     "        if False:\n"
     "            errors.append(f\"{role}: pod count scoped to a different node"),
    ("R2 P1-1 node-name match always true",
     "    return a == b.split(\".\", 1)[0] or b == a.split(\".\", 1)[0]", "    return True"),
    ("R2 P1-1 kubectl-scoped without name accepted",
     "    if src in NODE_NAME_SCOPED_POD_SOURCES and scoped is None:", "    if False:"),
    ("R2 P1-1 scope provenance optional", "    if \"pod_count_node_name\" not in shim:\n", "    if False:\n"),
    # (R2 "duplicate pod scope accepted" on `scopes` in validate_node_reports is now an equivalent
    # mutant: R3 P1-5 upgrades `seen` in validate_node_reports to `_canonical_host_key(hn)`, which
    # already catches every short-label/case collision; `scopes` remains as defense-in-depth and is
    # directly asserted in AstraR2BlockerTests.test_p1_1_peer_node_scope_never_double_counted.)
    # Astra R2 P1-2: raw per-node shim/runtime/pod-count inputs.
    ("R2 P1-2 raw counts unchecked",
     "        _v, problem = count_at(shim, (field,))\n        if problem is not None:",
     "        _v, problem = count_at(shim, (field,))\n        if False:"),
    ("R2 P1-2 raw bytes unchecked",
     "        _v, problem = number_at(shim, (field,))\n        if problem is not None:\n            errors.append(f\"{role}: shim_accounting.{field} {problem}\")",
     "        _v, problem = number_at(shim, (field,))\n        if False:\n            errors.append(f\"{role}: shim_accounting.{field} {problem}\")"),
    ("R2 P1-2 by_role mirror unchecked",
     "        if sp is None and (rp is not None or abs((sv or 0.0) - (rv or 0.0)) > 0.5):", "        if False:"),
    ("R2 P1-2 per-pod inputs with pods unchecked",
     "                errors.append(f\"{role}: shim_accounting.{field} {problem} with pod_count={pods}\")",
     "                pass"),
    # Astra R2 P1-3: per-node core PSS consistency.
    ("R2 P1-3 core PSS vs roles unchecked", "    if excl is not None and abs(excl - included) > 0.5:", "    if False:"),
    ("R2 P1-3 per-node core PSS validation skipped", "        errors.extend(validate_node_core_pss(node, role))\n",
     ""),
    ("R2 P1-3 dns/aux counted as core", "        elif r not in EXCLUDED_CORE_ROLES:", "        else:"),
    ("R2 P1-3 core role presence unchecked", "        if not isinstance(by_role.get(r), dict):", "        if False:"),
    ("R2 P1-3 role PSS validity unchecked",
     "        if p is not None:\n            errors.append(f\"{role}: memory_process.by_role.{r}.pss_bytes {p}\")",
     "        if False:\n            errors.append(f\"{role}: memory_process.by_role.{r}.pss_bytes {p}\")"),
    # Astra R2 P1-4: baseline topology corroboration.
    ("R2 P1-4 baseline identities unchecked", "    b_ok = bdp is None and bd == EXPECTED_NODE_COUNT", "    b_ok = True"),
    # ("b_ok = bdp is None" without the == 3 check is equivalent: a corroborated report has
    # node_count == distinct, and the fatal node_count row already pins it to the candidate's 3.)
    ("R2 P1-4 identity topology not fatal",
     "f\"requires {EXPECTED_NODE_COUNT} corroborated distinct nodes on both sides\", hard=True)",
     "f\"requires {EXPECTED_NODE_COUNT} corroborated distinct nodes on both sides\", hard=False)"),
    # Astra R3 P1-1: strict http(s) + valid host on URL flags + local host on --metrics-url.
    ("R3 P1-1 URL flag validation dropped", "            elif name in MEASURE_ARG_URL_FLAGS:\n", "            elif False:\n"),
    ("R3 P1-1 --probe-url excluded from URL validation",
     "MEASURE_ARG_URL_FLAGS = frozenset({\"--metrics-url\", \"--probe-url\"})",
     "MEASURE_ARG_URL_FLAGS = frozenset({\"--metrics-url\"})"),
    ("R3 P1-1 local host check dropped for --metrics-url",
     "                elif name in MEASURE_ARG_LOCAL_URL_FLAGS:\n", "                elif False:\n"),
    ("R3 P1-1 _is_local_metrics_host always true", "    return h in _local_host_identities()", "    return True"),
    # Astra R3 P1-2: shim_process_count requires pod_count == shim_process_count == by_role.pod_shim.count > 0.
    ("R3 P1-2 shim_process_count check dropped", "    elif src == SHIM_PROCESS_COUNT_POD_SOURCE:\n", "    elif False:\n"),
    ("R3 P1-2 shim_process_count pod==shim dropped", "            or pods != shim_cnt\n", "            or False\n"),
    ("R3 P1-2 shim_process_count zero pods/shims accepted",
     "            or not pods\n            or not shim_cnt\n            or not role_shim_cnt\n",
     "            or False\n"),
    # Astra R3 P1-3: count mirrors + positive shim PSS requires shim_process_count > 0.
    ("R3 P1-3 count mirrors dropped", "    for field, brole, bfield in SHIM_COUNT_MIRRORS:\n",
     "    for field, brole, bfield in ():\n"),
    ("R3 P1-3 shim count mirror dropped", "    (\"shim_process_count\", \"pod_shim\", \"count\"),\n", ""),
    ("R3 P1-3 runtime count mirror dropped", "    (\"runtime_daemon_process_count\", \"runtime_daemon\", \"count\"),\n", ""),
    ("R3 P1-3 positive shim PSS with zero count accepted",
     "    if shim_cnt_p is None and not shim_cnt and (\n", "    if False and (\n"),
    # Astra R3 P1-4: merged baseline node_pod_count_sources & node_pod_count_node_names provenance.
    ("R3 P1-4 missing node_pod_count_sources accepted",
     "        if not isinstance(per_node, list) or not per_node:\n", "        if False:\n"),
    ("R3 P1-4 wrong length node_pod_count_sources accepted",
     "        if len(per_node) != EXPECTED_NODE_COUNT or (\n", "        if False and (\n"),
    ("R3 P1-4 non-measured node_pod_count_source accepted",
     "        bad_src = [i for i, s in enumerate(per_node) if s != CLI_OVERRIDE_POD_SOURCE and s not in NODE_POD_SOURCES]",
     "        bad_src = []"),
    ("R3 P1-4 merged wrong top pod_count_source accepted",
     "            if src != CLI_OVERRIDE_POD_SOURCE:\n                errors.append(f\"{role}: merged report has",
     "            if False:\n                errors.append(f\"{role}: merged report has"),
    ("R3 P1-4 missing node_pod_count_node_names accepted",
     "        if not isinstance(per_names, list) or len(per_names) != len(per_node):\n", "        if False:\n"),
    ("R3 P1-4 merged kubectl_node_scoped null name accepted",
     "            if s in NODE_NAME_SCOPED_POD_SOURCES and scoped is None:\n", "            if False:\n"),
    ("R3 P1-4 merged node_pod_count_node_names mismatch accepted",
     "                if not _valid_identity(scoped) or not _valid_identity(hn) or not _same_node(scoped, hn):\n"
     "                    errors.append(f\"{role}: merged node #{i}",
     "                if False:\n"
     "                    errors.append(f\"{role}: merged node #{i}"),
    ("R3 P1-4 merged shim_process_count zero shims accepted",
     "        if SHIM_PROCESS_COUNT_POD_SOURCE in per_node:\n", "        if False:\n"),
    # Astra R3 P1-5: canonical hostname normalization on BOTH candidate and baseline.
    ("R3 P1-5 canonical normalization dropped in distinct_node_identities",
     "    distinct = len({_canonical_host_key(n) for n in names})", "    distinct = len(set(names))"),
    ("R3 P1-5 IPv4 collapsed in _canonical_host_key",
     "    if _is_ip_literal(k):\n        return k", "    if False:\n        return k"),
    # Astra R3 P1-6: live capture passes verified local --node-name internally.
    ("R3 P1-6 live capture omits --node-name",
     "        \"--node-name\", verified_node_name,\n", ""),
    ("R3 P1-6 live capture accepts foreign local_node_name",
     "        if not _valid_identity(local_node_name) or not _valid_identity(os_host) or not _same_node(\n",
     "        if False and (\n"),
    # Astra R4 P1-1: archived Phase-0 K3s baseline only via validated + re-merged per-node captures.
    ("R4 P1-1 archived merge corroboration dropped",
     "        errors = corroborate_archived_merge(archived, merged_rep)\n", "        errors = []\n"),
    ("R4 P1-1 archived field mismatch accepted", "        if abs((a or 0.0) - (b or 0.0)) > 1e-3:", "        if False:"),
    ("R4 P1-1 archived node order unchecked",
     "    if archived.get(\"merged_nodes\") != remerged.get(\"merged_nodes\"):", "    if False:"),
    ("R4 P1-1 archived scope reconstruction dropped",
     "label=BASELINE_NODE_LABEL,\n                                               archived_scope=True)",
     "label=BASELINE_NODE_LABEL,\n                                               archived_scope=False)"),
    ("R4 P1-1 archived relaxation applied to candidate nodes",
     "                          archived_scope: bool = False) -> Tuple[Optional[Dict[str, Any]], List[str]]:",
     "                          archived_scope: bool = True) -> Tuple[Optional[Dict[str, Any]], List[str]]:"),
    # Astra R4 P1-2: observed delta window, positive interval rates, equivalent write throughput.
    ("R4 P1-2 observed window unchecked",
     "    if not isinstance(window, str) or window not in OBSERVED_API_WINDOWS:", "    if False:"),
    ("R4 P1-2 zero interval rate accepted",
     "        elif not rate:\n            problems.append(f\"latency.api.{fam}.rate_per_sec == 0",
     "        elif False:\n            problems.append(f\"latency.api.{fam}.rate_per_sec == 0"),
    ("R4 P1-2 observation checks not applied to reports",
     "        errors.extend(f\"{role}: {p}\" for p in latency_observation_problems(report, min_samples))\n",
     "        pass\n"),
    ("R4 P1-2 write throughput equivalence dropped", "    if d > tolerance_pct + _EPS:", "    if False:"),
    ("R4 P1-2 write gate ignores throughput",
     "        elif (tput := write_throughput_problem(baseline, candidate, min_samples, throughput_tolerance_pct)):",
     "        elif (tput := None):"),
    ("R4 P1-2 throughput tolerance knob ignored",
     "        gates = evaluate_exit_criteria(candidate, min_samples, baseline, throughput_tolerance_pct)",
     "        gates = evaluate_exit_criteria(candidate, min_samples, baseline)"),
    # Astra R4 P1-3: per-node latency coverage of every merged node.
    ("R4 P1-3 merged per-node coverage ignored",
     "        problems.extend(f\"merged node #{i}: {p}\" for p in api_observation_problems(entry, min_samples))",
     "        pass"),
    ("R4 P1-3 merged coverage presence unchecked",
     "    if not isinstance(cov, list) or not cov or not isinstance(names, list) or len(cov) != len(names):",
     "    if False:"),
    # Astra R4 P1-4: core RSS >= core PSS and == sum of included role RSS.
    ("R4 P1-4 RSS below PSS accepted", "    if pp is None and rss_v + 0.5 < (pss or 0.0):", "    if False:"),
    ("R4 P1-4 RSS role consistency dropped", "    if abs(rss_v - included) > 0.5:", "    if False:"),
    ("R4 P1-4 RSS checks not applied",
     "        errors.extend(f\"{role}: {p}\" for p in core_rss_problems(mem))\n", ""),
    # Astra R4 P1-9: typed provenance + every failure published as an atomic FAIL report.
    ("R4 P1-9 provenance type check dropped",
     "        if not _str_or_none(shim.get(field)):\n            return [f\"{role}: shim_accounting.{field} has invalid type",
     "        if False:\n            return [f\"{role}: shim_accounting.{field} has invalid type"),
    ("R4 P1-9 catch-all FAIL publication removed",
     "    except Exception as exc:\n        # Every validation/input failure",
     "    except ZeroDivisionError as exc:\n        # Every validation/input failure"),
    # Astra R4 P1-10: input errors name the role/index only, never the raw path.
    ("R4 P1-10 raw path echoed", "        raise InputError(f\"{what}: file not found\") from None",
     "        raise InputError(f\"{what}: file not found: {path}\") from None"),
    # Astra R5 P1-1: merged per-pod overhead = worst node's PAIRED ratio, recomputed from node_per_pod.
    ("R5 P1-1 merged per-pod recomputation dropped",
     "    if report.get(\"mode\") == \"merged_cluster\":\n        total, problem, worst = merged_per_pod_overhead(",
     "    if False:\n        total, problem, worst = merged_per_pod_overhead("),
    ("R5 P1-1 merged scalar vs node ratios unchecked",
     "    if (abs(merged_shim_pp - max(t[1] for t in totals)) > PER_POD_MERGE_TOL_BYTES\n",
     "    if False and (abs(merged_shim_pp - max(t[1] for t in totals)) > PER_POD_MERGE_TOL_BYTES\n"),
    ("R5 P1-1 first node instead of worst node",
     "    worst = max(range(len(totals)), key=lambda k: totals[k][0])", "    worst = 0"),
    ("R5 P1-1 merged node without pods accepted",
     "        if pp is not None or not pods:\n            return None, (f\"merged node #{i} pod_count",
     "        if False:\n            return None, (f\"merged node #{i} pod_count"),
    ("R5 P1-1 merged pod count vs node sum unchecked", "    if pods_sum != merged_pods:", "    if False:"),
    ("R5 P1-1 node_per_pod presence unchecked",
     "    if (not isinstance(entries, list) or not entries or not isinstance(merged_nodes, list)\n"
     "            or len(entries) != len(merged_nodes)):",
     "    if False:"),
    ("R5 P1-1 zero paired ratio with positive memory accepted",
     "            if not ratio and mem_p is None and (mem_v or 0.0) > 0.0:", "            if False:"),
    ("R5 P1-1 merged worst node drops shim share",
     "        totals.append(((sv or 0.0) + (rv or 0.0), sv or 0.0, rv or 0.0))",
     "        totals.append(((rv or 0.0), sv or 0.0, rv or 0.0))"),
    # Astra R5 P1-2: archive corroboration includes the summed per-family rate_per_sec.
    ("R5 P1-2 archived rate_per_sec not corroborated",
     "    for f in (\"p50_ms\", \"p95_ms\", \"p99_ms\", \"count\", \"rate_per_sec\")",
     "    for f in (\"p50_ms\", \"p95_ms\", \"p99_ms\", \"count\")"),
    # Astra R5 P1-3: merged rate/count must equal the sum of the merged report's own node coverage.
    ("R5 P1-3 merged coverage consistency not applied",
     "        problems.extend(merged_coverage_consistency_problems(api, cov))", "        pass"),
    ("R5 P1-3 merged rate vs node-rate sum unchecked",
     "            if round(m_rate or 0.0, MERGED_RATE_DECIMALS) != total:", "            if False:"),
    # (R5 "merged rate tolerance loosened to 1000%" retired with its MERGED_RATE_REL_TOL anchor: since Astra R6
    # P1-3 there is no tolerance left to loosen; the R6 additive-tolerance mutant below covers the regression.)
    ("R5 P1-3 merged count vs node-count sum unchecked",
     "        elif (m_cnt or 0) != sum(v or 0 for v, _p in node_cnts):", "        elif False:"),
    # Astra R5 P1-4: a missing pod_count_node_name is never reconstructed from the measured hostname.
    ("R5 P1-4 archived metric scope reconstructed from hostname",
     "        if archived_scope and src == SHIM_PROCESS_COUNT_POD_SOURCE:", "        if archived_scope:"),
    ("R5 P1-4 merged unrecorded node scopes accepted", "        if unscoped:\n", "        if False:\n"),
    ("R5 P1-4 merged recorded flags optional",
     "        if (not isinstance(recorded, list) or len(recorded) != len(per_node)\n"
     "                or not all(isinstance(x, bool) for x in recorded)):",
     "        if not isinstance(recorded, list):\n            recorded = [True] * len(per_node)\n        if False:"),
    # Astra R5 P1-5: unblocked child mask; leader kept unreaped across every group signal.
    ("R5 P1-5 child inherits caller's blocked mask",
     "    return signal.pthread_sigmask(signal.SIG_UNBLOCK, CANCEL_SIGNALS)", "    return None"),
    ("R5 P1-5 leader reaped before group signals (poll)",
     "                if _await_leader_exit(proc.pid, pidfd, min(_POLL_SLICE_SEC, remaining)):",
     "                if proc.poll() is not None or time.sleep(0.01):"),
    ("R5 P1-5 non-reaping wait reaps (WNOWAIT dropped)",
     "        res = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)",
     "        res = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG)"),
    ("R5 P1-5 SIGKILL escalation dropped",
     "            if _signal_group(pgid, signal.SIGKILL):  # stragglers and a leader that ignored SIGTERM",
     "            if False:  # stragglers and a leader that ignored SIGTERM"),
    # Astra R5 P1-6: fd-pinned cleanup, mount checks, st_nlink == 0 after rmdir.
    ("R5 P1-6 top-level post-rmdir nlink unchecked", "                        if os.fstat(self.fd).st_nlink != 0:",
     "                        if False:"),
    ("R5 P1-6 subdir post-rmdir nlink unchecked", "                if os.fstat(cfd).st_nlink != 0:",
     "                if False:"),
    ("R5 P1-6 subdir mount check dropped", "                if _mount_problem(dir_fd, cfd):",
     "                if False:"),
    ("R5 P1-6 top-level mount check dropped", "                    elif _mount_problem(self.parent_fd, self.fd):",
     "                    elif False:"),
    ("R5 P1-6 mnt_id ignored", "    return pm is not None and cm is not None and pm != cm", "    return False"),
    # Astra R5 P1-7: one commit boundary (whole-lifecycle deferral, durable publication, exit status).
    ("R5 P1-7 recorded cancellation ignored at commit",
     "    if guard.received:\n        report, cancelled = cancellation_report(",
     "    if False:\n        report, cancelled = cancellation_report("),
    ("R5 P1-7 cancellation during publication ignored", "            if guard.received and not cancelled:",
     "            if False:"),
    ("R5 P1-7 directory fsync dropped", "    try:\n        _fsync_dir(path.parent)\n    except OSError:",
     "    try:\n        pass\n    except OSError:"),
    ("R5 P1-7 non-durable PASS not retracted",
     "        if report.get(\"verdict\") != \"FAIL\":\n            try:\n                retracted",
     "        if False:\n            try:\n                retracted"),
    ("R5 P1-7 publication failure exits PASS", "            return report, 1", "            return report, 0"),
    ("R5 P1-7 deferral limited to child runs",
     "    with CancelGuard() as guard:\n        return _main_guarded(argv, guard)",
     "    guard = CancelGuard()\n    if True:\n        return _main_guarded(argv, guard)"),
    # Astra R5 P1-8: option-looking --report-out values are never report paths.
    ("R5 P1-8 option-looking --report-out value accepted",
     "    return isinstance(val, str) and bool(val) and (not val.startswith(\"-\") "
     "or bool(_NEGATIVE_NUMBER_RE.match(val)))",
     "    return isinstance(val, str) and bool(val)"),
    # Astra R5 P1-9: strictly typed provenance; dict keys redacted.
    ("R5 P1-9 provenance type checks not applied",
     "    errors.extend(f\"{role}: {p}\" for p in provenance_problems(report))\n", ""),
    ("R5 P1-9 provenance string type unchecked", "        if not present or not _nonempty_str(raw):",
     "        if not present:"),
    ("R5 P1-9 untyped provenance published", "        \"version\": s(t.get(\"version\")),",
     "        \"version\": t.get(\"version\"),"),
    ("R5 P1-9 dict keys not redacted",
     "        return {(_redact_str(k, names, secrets) if isinstance(k, str) else k): redact(v, names, secrets)",
     "        return {k: redact(v, names, secrets)"),
    # Astra R6 P1-1: a capture's per-pod summary must be its recorded paired per-interval median.
    ("R6 P1-1 paired-median check not applied",
     "    errors.extend(f\"{role}: {p}\" for p in paired_per_pod_problems(report))\n", ""),
    ("R6 P1-1 contradicting median accepted",
     "        if abs((val or 0.0) - (med or 0.0)) > PAIRED_MEDIAN_TOL_BYTES:", "        if False:"),
    ("R6 P1-1 median tolerance loosened", "PAIRED_MEDIAN_TOL_BYTES = 0.011", "PAIRED_MEDIAN_TOL_BYTES = 2.0"),
    ("R6 P1-1 continuous capture without median accepted",
     "            if continuous or mproblem != \"missing\":", "            if mproblem != \"missing\":"),
    ("R6 P1-1 recorded null median accepted on single-shot",
     "            if continuous or mproblem != \"missing\":", "            if continuous:"),
    ("R6 P1-1 shim share not paired",
     "PAIRED_PER_POD_FIELDS = (\"per_pod_shim_pss_bytes\", \"per_pod_runtime_amortized_pss_bytes\")",
     "PAIRED_PER_POD_FIELDS = (\"per_pod_runtime_amortized_pss_bytes\",)"),
    # Astra R6 P1-3: merged rate == round(sum of node rates, 4) exactly; parity on the recomputed sum.
    ("R6 P1-3 additive rate tolerance",
     "            total = round(sum(v or 0.0 for v, _p in node_rates), MERGED_RATE_DECIMALS)\n"
     "            if round(m_rate or 0.0, MERGED_RATE_DECIMALS) != total:",
     "            total = sum(v or 0.0 for v, _p in node_rates)\n"
     "            if abs((m_rate or 0.0) - total) > 1e-4 + 1e-6 * total:"),
    ("R6 P1-3 node-rate sum not rounded",
     "            total = round(sum(v or 0.0 for v, _p in node_rates), MERGED_RATE_DECIMALS)",
     "            total = sum(v or 0.0 for v, _p in node_rates)"),
    ("R6 P1-3 parity uses the merged summary rate",
     "    if isinstance(report, dict) and report.get(\"mode\") == \"merged_cluster\":\n        cov = _get_path(",
     "    if False:\n        cov = _get_path("),
    # Astra R6 P1-4: every merged percentile == the worst node's percentile.
    ("R6 P1-4 merged percentile check dropped",
     "            if round(m_pct or 0.0, MERGED_PERCENTILE_DECIMALS) != worst:", "            if False:"),
    ("R6 P1-4 only p95 corroborated",
     "        for pf in LATENCY_PERCENTILE_FIELDS:\n            m_pct, mpp",
     "        for pf in (\"p95_ms\",):\n            m_pct, mpp"),
    ("R6 P1-4 best node instead of worst",
     "            worst = round(max(v or 0.0 for v, _p in node_pcts)",
     "            worst = round(min(v or 0.0 for v, _p in node_pcts)"),
    # Astra R6 P1-14: schema-aware redaction (fixed keys + stable ids preserved; dynamic map keys redacted).
    ("R6 P1-14 compare redaction rewrites keys", "    return redact_report(report, _hostnames(baseline, candidate))",
     "    return redact(report, _hostnames(baseline, candidate))"),
    ("R6 P1-14 CLI re-redaction rewrites keys",
     "    return redact_report(report, redact_names, secrets=_secret_tokens(args))",
     "    return redact(report, redact_names, secrets=_secret_tokens(args))"),
    ("R6 P1-14 report keys redacted",
     "        return {k: (redact(v, names, secrets) if k in REPORT_DYNAMIC_MAP_KEYS",
     "        return {(_redact_str(k, names, secrets) if isinstance(k, str) else k): (redact(v, names, secrets) "
     "if k in REPORT_DYNAMIC_MAP_KEYS"),
    ("R6 P1-14 stable ids redacted", "        stable = (obj in REPORT_STABLE_TOKENS or key in REPORT_STABLE_VALUE_KEYS",
     "        stable = (key in REPORT_STABLE_VALUE_KEYS"),
    ("R6 P1-14 stable-key values redacted",
     "        stable = (obj in REPORT_STABLE_TOKENS or key in REPORT_STABLE_VALUE_KEYS",
     "        stable = (obj in REPORT_STABLE_TOKENS"),
    ("R6 P1-14 top-level mode redacted", "                  or (parent_top and key in REPORT_TOP_LEVEL_STABLE_KEYS))",
     "                  or False)"),
    ("R6 P1-14 dynamic map keys kept",
     "redact(v, names, secrets) if k in REPORT_DYNAMIC_MAP_KEYS and isinstance(v, dict)",
     "redact(v, names, secrets) if False"),
    # Astra R6 P1-13 (kept; P2 scope): side-by-side provenance strictly typed.
    ("R6 P1-13 raw diff provenance in side-by-side", "        \"base\": _side_provenance(baseline),",
     "        \"base\": diff.get(\"base\"),"),
    # Astra R7 P1: a merged archive must carry and agree with its per-node paired-median evidence.
    ("R7 P1 merged reports skip the median check", "        return merged_paired_median_problems(report)\n",
     "        return []\n"),
    ("R7 P1 archive without evidence accepted",
     "        if not isinstance(ev, dict) or not _nonempty_str(mode):\n            problems.append(",
     "        if not isinstance(ev, dict) or not _nonempty_str(mode):\n            continue\n            problems.append("),
    ("R7 P1 contradicting persisted median accepted",
     "                if abs((node_val or 0.0) - (node_med or 0.0)) > PAIRED_MEDIAN_TOL_BYTES:", "                if False:"),
    ("R7 P1 unverified share accepted", "            if paired_by == \"recorded_median\" and mproblem is None:",
     "            if mproblem is None:"),
    ("R7 P1 continuous capture accepted as single snapshot",
     "paired_by == \"single_snapshot\" and mode != \"continuous\" and mproblem == \"null\"",
     "paired_by == \"single_snapshot\" and mproblem == \"null\""),
    ("R7 P1 single snapshot with recorded median accepted",
     "paired_by == \"single_snapshot\" and mode != \"continuous\" and mproblem == \"null\"",
     "paired_by == \"single_snapshot\" and mode != \"continuous\""),
    ("R7 P1 unknown evidence state accepted",
     "                continue\n            else:\n                problems.append(f\"{where} has no usable",
     "                continue\n            elif False:\n                problems.append(f\"{where} has no usable"),
    ("R7 P1 shim evidence not checked",
     "        for field in PAIRED_PER_POD_FIELDS:\n            node_val, vproblem",
     "        for field in PAIRED_PER_POD_FIELDS[1:]:\n            node_val, vproblem"),
]


class MutationTests(unittest.TestCase):
    """Each mutant of compare_baseline.py must be killed by the shared scenario table."""

    def test_mutants_are_killed(self) -> None:
        src = SCRIPT.read_text(encoding="utf-8")
        survivors: List[str] = []
        # Mutants that break capture-dir cleanup must not litter the real TMPDIR: scope it to `tmp`.
        with tempfile.TemporaryDirectory() as tmp, unittest.mock.patch.object(tempfile, "tempdir", tmp):
            for idx, (desc, old, new) in enumerate(MUTATIONS):
                self.assertEqual(src.count(old), 1, f"mutation anchor drifted: {desc}")
                path = pathlib.Path(tmp) / f"mutant_{idx}.py"
                path.write_text(src.replace(old, new), encoding="utf-8")
                spec = importlib.util.spec_from_file_location(f"cb_mutant_{idx}", str(path))
                self.assertIsNotNone(spec)
                mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
                spec.loader.exec_module(mod)  # type: ignore[union-attr]
                if not evaluate_scenarios(mod):
                    survivors.append(desc)
        self.assertEqual(survivors, [], "surviving mutants")
        sys.stdout.write(f"\nmutation check: {len(MUTATIONS)}/{len(MUTATIONS)} mutants killed\n")

    def test_unmutated_source_passes_scenarios(self) -> None:
        self.assertEqual(evaluate_scenarios(cb), [])


if __name__ == "__main__":
    unittest.main()
