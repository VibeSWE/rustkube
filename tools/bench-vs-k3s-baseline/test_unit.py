#!/usr/bin/env python3
"""Unit, contract and mutation tests for tools/bench-vs-k3s-baseline/compare_baseline.py.

Everything is offline: baseline/target reports are synthetic fixtures pushed through the
real `tools/baseline-harness/measure.py` (`merge_node_reports`, `main` capture against a
fake /proc) so the schema contract is the harness's own, never a hand-copied one.
Only `self.assert*` is used (no bare `assert`), so `python3 -O` / `-OO` run the same checks.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import unittest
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
    return {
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
                "total_plumbing_pss_bytes": core, "total_plumbing_rss_bytes": core + core // 20,
                "total_plumbing_pss_anon_bytes": core * 3 // 4, "total_plumbing_pss_file_bytes": core // 4,
                "total_plumbing_private_dirty_bytes": core * 2 // 3,
                "total_plumbing_excl_dns_pss_bytes": core, "total_plumbing_excl_dns_rss_bytes": core + core // 20,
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
                "pod_count": pods, "pod_count_source": "metrics_kubelet_running_pods",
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
    }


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
        version="v1.37.3-rustkube",
    )
    args.update(kw)
    return node_report("rustkube", hostname, **args)


def merged(nodes: List[Dict[str, Any]]) -> Dict[str, Any]:
    return measure.merge_node_reports(nodes, allow_duplicate_nodes=False, allow_skips=False)


def k3s_cluster(**kw: Any) -> Dict[str, Any]:
    return merged([k3s_node(n, **kw) for n in NODE_NAMES])


def rk_cluster(**kw: Any) -> Dict[str, Any]:
    return merged([rk_node(n, **kw) for n in NODE_NAMES])


RK_VERSION = {
    "clientVersion": {"gitVersion": "v1.37.3", "gitCommit": "abc123", "compiler": "gc"},
    "serverVersion": {"major": "1", "minor": "37", "gitVersion": "v1.37.3", "gitCommit": "rustkube",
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


def scenarios() -> List[Tuple[str, Callable[[Any], Dict[str, Any]], str, Optional[Tuple[str, str]]]]:
    """(name, fn(module) -> report, expected verdict, optional (item id, expected status))."""
    ident = RK_VERSION
    pss_ok = 96 * MIB
    # per-node runtime PSS so that cluster runtime / pods lands exactly on the per-pod limit
    pods_total = 3 * 23

    def c(mod: Any, base: Any, cand: Any, version: Any = ident, **kw: Any) -> Dict[str, Any]:
        return mod.compare(base, cand, mod.verify_rustkube_identity(version), **kw)

    return [
        ("pass", lambda m: c(m, k3s_cluster(), rk_cluster()), "PASS", None),
        ("pss_over_96", lambda m: c(m, k3s_cluster(), _cand_with(
            ("memory_process", "total_plumbing_excl_dns_pss_bytes"), pss_ok + 1)), "FAIL",
         ("bench_3node_pss_hard_gate", "FAIL")),
        ("pss_exactly_96", lambda m: c(m, k3s_cluster(), _cand_with(
            ("memory_process", "total_plumbing_excl_dns_pss_bytes"), pss_ok)), "PASS",
         ("bench_3node_pss_hard_gate", "PASS")),
        ("pss_single_node", lambda m: c(m, k3s_node("bench-node-a"), rk_node("bench-node-a")), "FAIL",
         ("bench_3node_pss_hard_gate", "FAIL")),
        ("pss_zero", lambda m: c(m, k3s_cluster(), _cand_with(
            ("memory_process", "total_plumbing_excl_dns_pss_bytes"), 0)), "FAIL",
         ("bench_3node_pss_hard_gate", "FAIL")),
        ("write_p95_exactly_50", lambda m: c(m, k3s_cluster(), _cand_with(
            ("latency", "api", "writes", "p95_ms"), 50.0), metric_threshold_free=True), "PASS",
         ("bench_api_write_p95_normal", "PASS")),
        ("write_p95_over_50", lambda m: c(m, k3s_cluster(), _cand_with(
            ("latency", "api", "writes", "p95_ms"), 50.001), metric_threshold_free=True), "FAIL",
         ("bench_api_write_p95_normal", "FAIL")),
        ("write_zero_samples", lambda m: c(m, k3s_cluster(), _cand_with(
            ("latency", "api", "writes", "count"), 0)), "FAIL", ("bench_api_write_p95_normal", "FAIL")),
        ("api_unavailable", lambda m: c(m, k3s_cluster(), _cand_with(
            ("latency", "api", "available"), False)), "FAIL", ("bench_api_write_p95_normal", "FAIL")),
        ("per_pod_exactly_1mib", lambda m: c(m, k3s_cluster(), _cand_with(
            ("shim_accounting", "per_pod_runtime_amortized_pss_bytes"), float(MIB))), "FAIL",
         ("bench_per_pod_overhead", "FAIL")),
        ("per_pod_just_under", lambda m: c(m, k3s_cluster(), _cand_with(
            ("shim_accounting", "per_pod_runtime_amortized_pss_bytes"), float(MIB) - 1.0)), "PASS",
         ("bench_per_pod_overhead", "PASS")),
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
        ("regression_within_threshold", lambda m: c(m, k3s_cluster(), _cand_with(
            ("latency", "api", "reads", "p99_ms"), 66.0)), "PASS", ("api_read_p99_ms", "PASS")),
        ("advisory_missing_ok", lambda m: c(m, k3s_cluster(), set_path(rk_cluster(), (
            "summary", "latency", "etcd", "p99_ms"), None)), "PASS", ("etcd_p99_ms", "SKIP")),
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
        ("threshold_override", lambda m: c(m, k3s_cluster(), _cand_with(
            ("latency", "api", "reads", "p99_ms"), 100.0), overrides={"api_read_p99_ms": 70.0}), "PASS",
         ("api_read_p99_ms", "PASS")),
        ("pods_per_runtime_total", lambda m: c(m, k3s_cluster(), merged(
            [rk_node(n, rt_pss=MIB * pods_total // 3) for n in NODE_NAMES])), "FAIL",
         ("bench_per_pod_overhead", "FAIL")),
    ]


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
            ("latency", "etcd", "p50_ms"), ("latency", "etcd", "p95_ms"), ("latency", "etcd", "p99_ms"),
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
        """Real measure.py captures over a fake /proc + loopback mock metrics, real --merge, then compare."""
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
                        pr, 300, "rustkube", ["/usr/bin/rustkube", "server"], pss_kib=24_576,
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
                              "--no-kubectl", "--bpftool-bin", "nonexistent-bpftool-bin", "--pod-count", "10"]
                    for target, proc, cg, port, outs in (("k3s", pk, ck, k3s_port, k3s_nodes),
                                                         ("rustkube", pr, cr, rk_port, rk_nodes)):
                        out = root / f"{target}-{i}.json"
                        argv = list(common)
                        argv[1], argv[3] = str(proc), str(cg)
                        rc = measure.main(["--target", target, *argv,
                                           "--metrics-url", f"http://127.0.0.1:{port}/metrics", "-o", str(out)])
                        self.assertEqual(rc, 0)
                        outs.append(str(out))
                k3s_merged, rk_merged = root / "k3s-3node.json", root / "rk-3node.json"
                for nodes, out in ((k3s_nodes, k3s_merged), (rk_nodes, rk_merged)):
                    self.assertEqual(measure.main(["--merge", *nodes, "--allow-duplicate-nodes", "-o", str(out)]), 0)
                vjson = root / "version.json"
                vjson.write_text(json.dumps(RK_VERSION), encoding="utf-8")
                out = root / "cmp.json"
                rc = cb.main(["--baseline-report", str(k3s_merged), "--rustkube-report", str(rk_merged),
                              "--server-version-json", str(vjson), "--report-out", str(out), "--quiet"])
                text = out.read_text(encoding="utf-8")
                rep = json.loads(text, parse_constant=lambda s: self.fail(f"non-strict JSON constant {s}"))
                self.assertEqual(rc, 0, json.dumps(rep["errors"] + rep["summary"]["failed_metrics"]))
                self.assertEqual(rep["verdict"], "PASS")
                self.assertEqual([g["status"] for g in rep["exit_criteria"]], ["PASS"] * 3)
                self.assertGreater(metric(rep, "core_plumbing_pss_mib")["ratio_k3s_over_rustkube"], 10.0)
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
        rep = run_compare(k3s_cluster(), _cand_with(("latency", "api", "writes", "count"), 99),
                          min_samples=100)
        self.assertEqual(gate(rep, "bench_api_write_p95_normal")["status"], "FAIL")
        rep = run_compare(k3s_cluster(), _cand_with(("latency", "api", "writes", "count"), 100), min_samples=100)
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


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)
        self.base = self._write("k3s.json", k3s_cluster())
        self.cand = self._write("rk.json", rk_cluster())
        self.ver = self._write("version.json", RK_VERSION)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write(self, name: str, obj: Any, raw: Optional[str] = None) -> str:
        p = self.root / name
        p.write_text(raw if raw is not None else json.dumps(obj), encoding="utf-8")
        return str(p)

    def _main(self, *argv: str) -> Tuple[int, Dict[str, Any]]:
        out = self.root / "out.json"
        if out.exists():
            out.unlink()
        rc = cb.main([*argv, "--report-out", str(out), "--quiet"])
        return rc, json.loads(out.read_text(encoding="utf-8"))

    def test_report_mode_pass_and_fail_exit_codes(self) -> None:
        rc, rep = self._main("--baseline-report", self.base, "--rustkube-report", self.cand,
                             "--server-version-json", self.ver)
        self.assertEqual((rc, rep["verdict"], rep["mode"]), (0, "PASS", "report"))
        bad = self._write("bad.json", None, raw=json.dumps(rk_cluster()).replace(
            '"p95_ms": 14.0', '"p95_ms": NaN', 1))
        rc, rep = self._main("--baseline-report", self.base, "--rustkube-report", bad,
                             "--server-version-json", self.ver)
        self.assertEqual((rc, rep["verdict"]), (1, "FAIL"))
        self.assertIn("api_write_p95_ms", rep["summary"]["failed_metrics"])
        self.assertEqual(gate(rep, "bench_api_write_p95_normal")["status"], "FAIL")

    def test_infinity_literal_and_invalid_json_and_missing_file(self) -> None:
        inf = self._write("inf.json", None, raw=json.dumps(rk_cluster()).replace(
            '"total_plumbing_excl_dns_rss_bytes": ', '"total_plumbing_excl_dns_rss_bytes": Infinity, "x": ', 1))
        rc, rep = self._main("--baseline-report", self.base, "--rustkube-report", inf,
                             "--server-version-json", self.ver)
        self.assertEqual(rc, 1)
        self.assertEqual(metric(rep, "core_plumbing_rss_mib")["status"], "FAIL")
        broken = self._write("broken.json", None, raw="{not json")
        rc, rep = self._main("--baseline-report", broken, "--rustkube-report", self.cand,
                             "--server-version-json", self.ver)
        self.assertEqual(rc, 1)
        self.assertTrue(any("invalid JSON" in e for e in rep["errors"]))
        rc, rep = self._main("--baseline-report", str(self.root / "nope.json"), "--rustkube-report", self.cand,
                             "--server-version-json", self.ver)
        self.assertEqual(rc, 1)
        self.assertTrue(any("not found" in e for e in rep["errors"]))

    def test_node_report_mode_merges_with_harness(self) -> None:
        nodes = [self._write(f"n{i}.json", rk_node(n)) for i, n in enumerate(NODE_NAMES)]
        argv = ["--baseline-report", self.base, "--server-version-json", self.ver]
        for n in nodes:
            argv += ["--rustkube-node-report", n]
        rc, rep = self._main(*argv)
        self.assertEqual((rc, rep["verdict"]), (0, "PASS"), rep["errors"])
        self.assertEqual(rep["rustkube"]["node_count"], 3)
        dup = ["--baseline-report", self.base, "--server-version-json", self.ver,
               "--rustkube-node-report", nodes[0], "--rustkube-node-report", nodes[0],
               "--rustkube-node-report", nodes[1]]
        rc, rep = self._main(*dup)
        self.assertEqual(rc, 1)
        self.assertTrue(any("merge_node_reports" in e for e in rep["errors"]))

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

    def test_live_mode_with_stubbed_binary_kubectl_and_harness(self) -> None:
        fx = self._live_fixture(RK_VERSION, rk_cluster())
        secret = "--metrics-token-file=/var/secret/token-value-xyz"
        rc, rep = self._main("--baseline-report", self.base, "--bin-dir", fx["bin"], "--kubeconfig",
                             fx["kubeconfig"], "--kubectl", fx["kubectl"], "--measure-py", fx["measure"],
                             f"--measure-arg={secret}")
        self.assertEqual((rc, rep["verdict"], rep["mode"]), (0, "PASS", "live"), rep["errors"])
        self.assertEqual(rep["rustkube"]["binary"]["sha256"], cb.sha256_file(pathlib.Path(fx["server"])))
        self.assertIn("rustkube-server-single", rep["rustkube"]["binary"]["version_output"])
        self.assertTrue(rep["rustkube"]["identity"]["verified"])
        ran = pathlib.Path(fx["marker"]).read_text(encoding="utf-8")
        for tok in ("--target rustkube", "--cluster-nodes 3", "--node-role cluster", secret):
            self.assertIn(tok, ran)
        text = (self.root / "out.json").read_text(encoding="utf-8")
        self.assertNotIn("token-value-xyz", text)
        self.assertNotIn(fx["kubeconfig"], text)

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
        fx = self._live_fixture(RK_VERSION, k3s_cluster())
        rc, rep = self._main("--baseline-report", self.base, "--bin-dir", fx["bin"], "--kubeconfig",
                             fx["kubeconfig"], "--kubectl", fx["kubectl"], "--measure-py", fx["measure"])
        self.assertEqual(rc, 1)
        self.assertTrue(any("rustkube: target.detected='k3s'" in e for e in rep["errors"]))

    def test_optimize_levels_same_verdicts_via_subprocess(self) -> None:
        bad = self._write("bad.json", set_path(rk_cluster(), ("summary", "latency", "api", "writes", "p95_ms"),
                                               51.0))
        for flag in ([], ["-O"], ["-OO"]):
            for cand, want_rc in ((self.cand, 0), (bad, 1)):
                out = self.root / "sub.json"
                proc = subprocess.run(
                    [sys.executable, *flag, str(SCRIPT), "--baseline-report", self.base, "--rustkube-report", cand,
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


# (description, exact unique substring of compare_baseline.py, replacement)
MUTATIONS: List[Tuple[str, str, str]] = [
    ("pss gate <= becomes <", "ok = mib <= PSS_3NODE_LIMIT_MIB", "ok = mib < PSS_3NODE_LIMIT_MIB"),
    ("pss limit loosened", "PSS_3NODE_LIMIT_MIB = 96.0", "PSS_3NODE_LIMIT_MIB = 97.0"),
    ("node-count check dropped", "if nproblem is not None or nodes != EXPECTED_NODE_COUNT:", "if False:"),
    ("zero pss accepted", "    elif not pss:\n", "    elif False:\n"),
    ("write p95 <= becomes <", "ok = v <= API_WRITE_P95_LIMIT_MS", "ok = v < API_WRITE_P95_LIMIT_MS"),
    ("write sample floor dropped", "if cproblem is not None or (cnt or 0) < min_samples:",
     "if cproblem is not None:"),
    ("api availability ignored", "if not isinstance(api, dict) or api.get(\"available\") is not True:",
     "if not isinstance(api, dict):"),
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
    ("topology parity not fatal", "add(\"topology\", \"target.node_count\", bn, cn, bn == cn, f\"k3s={bn} rustkube={cn}\", hard=True)",
     "add(\"topology\", \"target.node_count\", bn, cn, bn == cn, f\"k3s={bn} rustkube={cn}\", hard=False)"),
    ("parity strict flag ignored", "    if fail_on_parity_warnings and warnings:", "    if False:"),
    ("hardware tolerance ignored", "d <= tolerance_pct,\n            f\"k3s={bv:.0f}", "True,\n            f\"k3s={bv:.0f}"),
    ("metric failures ignored in verdict", "passed = not errors and not failed_gates and not failed_metrics",
     "passed = not errors and not failed_gates"),
    ("gate failures ignored in verdict", "passed = not errors and not failed_gates and not failed_metrics",
     "passed = not errors and not failed_metrics"),
    ("override ignored", "        thr = overrides.get(mid, threshold_pct)\n        row = _row(mid, label, unit, tier",
     "        thr = threshold_pct\n        row = _row(mid, label, unit, tier"),
]


class MutationTests(unittest.TestCase):
    """Each mutant of compare_baseline.py must be killed by the shared scenario table."""

    def test_mutants_are_killed(self) -> None:
        src = SCRIPT.read_text(encoding="utf-8")
        survivors: List[str] = []
        with tempfile.TemporaryDirectory() as tmp:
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
