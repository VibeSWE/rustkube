#!/usr/bin/env python3
"""Phase-3 build-graph gate `test-bench-vs-k3s-baseline`.

Benchmark comparison of a RustKube cluster against the recorded K3s baseline.

The comparison re-uses the Phase-0 harness (`tools/baseline-harness/measure.py`,
`schema_version: 1`) verbatim: the recorded K3s baseline report and the RustKube
report must both be `measure.py` reports (single-shot, continuous or
`--merge`d `merged_cluster` reports), so the side-by-side is apples-to-apples.

Two modes:

(a) live:   `--bin-dir <dir with rustkube-server-single> --kubeconfig <path>`
            verifies the shipped release binary (sha256 + `--version`), verifies the
            serving apiserver identity via `kubectl version -o json`
            (`compiler == "rustc"` and `gitCommit == "rustkube"`), then re-runs
            `measure.py --target rustkube` on this host as a single-node capture
            (never `--cluster-nodes N`) and merges it with the peer nodes'
            `--rustkube-node-report` captures.
(b) report: `--rustkube-node-report` x N (one per node, merged with
            `measure.merge_node_reports`) plus `--server-version-json` (captured
            `kubectl version -o json` or raw `/version` body) for the identity proof.
            `--rustkube-report` accepts only a single per-node capture (diagnostic;
            it can never satisfy the 3-node gate): pre-merged `merged_cluster`
            reports are rejected because merging hides per-node gaps.

Every per-node report is validated individually BEFORE merging (sample counts,
required metrics, control-plane PSS > 0, distinct non-empty host identity), and the
3-node PSS gate counts only a merged report built from exactly 3 distinct,
corroborated node identities (`merged_nodes` == `host.hostname` split ==
`target.node_count`), never an uncorroborated `node_count` scalar.

Every per-node report's raw inputs to the merged gates are validated too (Astra R2): the
shim / runtime-daemon byte and count inputs `measure.merge_node_reports` sums must be present,
finite, non-bool, >= 0 and agree with `by_role`; the pod count must be measured (never
`cli_override`) and scoped to the measured host itself; and `total_plumbing_excl_dns_pss_bytes`
must be > 0 and equal the sum of its included (non-DNS/aux) `by_role` PSS. Baseline topology
parity likewise requires 3 corroborated distinct node identities on the K3s side.

`--measure-arg` is restricted to `MEASURE_ARG_VALUE_FLAGS` / `MEASURE_ARG_BOOL_FLAGS`
(metrics/probe tuning only); mode, target, identity, pod-count/node-scope, process-discovery
and output flags of measure.py are harness-owned and rejected as usage errors.

Exit criteria (verbatim from `docs/build-graph/graph.yaml`, see `EXIT_CRITERIA`):
  * `3-node PSS <= 96 MiB hard gate`
  * `API p95 write <= 50 ms normal`
  * `per-pod overhead < 1 MiB`

Beyond the exit criteria every comparable metric is checked for regressions
against the K3s baseline (`--regression-threshold-pct`). The comparison fails
closed: any required metric that is missing, non-numeric, NaN/Inf, negative, or
backed by zero samples is a FAIL, never a SKIP.

The JSON report (`--report-out`) never carries hostnames, kubeconfig server URLs,
tokens, or raw `--measure-arg` values.

Exit codes: 0 = PASS, 1 = FAIL, 2 = usage error.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import ipaddress
import json
import math
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.parse
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

TOOL_DIR = pathlib.Path(__file__).resolve().parent
DEFAULT_MEASURE_PY = TOOL_DIR.parent / "baseline-harness" / "measure.py"


def load_harness(path: pathlib.Path = DEFAULT_MEASURE_PY) -> Any:
    """Import `tools/baseline-harness/measure.py` as the single schema authority."""
    name = "rk_baseline_harness_measure"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load baseline harness from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


measure = load_harness()

MIB = measure.MIB
KIB = measure.KIB

COMPARISON_SCHEMA_VERSION = 1
DESCRIPTION = "Phase-3 gate test-bench-vs-k3s-baseline: compare RustKube against the recorded K3s baseline."
COMPARISON_TYPE = "bench_vs_k3s_baseline"
GRAPH_NODE_ID = "test-bench-vs-k3s-baseline"

# (gate id, verbatim graph.yaml exit criterion). Contract-tested against graph.yaml.
EXIT_CRITERIA: Tuple[Tuple[str, str], ...] = (
    ("bench_3node_pss_hard_gate", "3-node PSS <= 96 MiB hard gate"),
    ("bench_api_write_p95_normal", "API p95 write <= 50 ms normal"),
    ("bench_per_pod_overhead", "per-pod overhead < 1 MiB"),
)

EXPECTED_NODE_COUNT = 3
PSS_3NODE_LIMIT_MIB = 96.0
API_WRITE_P95_LIMIT_MS = 50.0
PER_POD_OVERHEAD_LIMIT_BYTES = float(MIB)

DEFAULT_REGRESSION_THRESHOLD_PCT = 10.0
DEFAULT_PARITY_TOLERANCE_PCT = 10.0
DEFAULT_MIN_LATENCY_SAMPLES = 1

RUSTKUBE_COMPILER = "rustc"
RUSTKUBE_GIT_COMMIT = "rustkube"
SERVER_BINARY_NAME = "rustkube-server-single"

REQUIRED = "required"
ADVISORY = "advisory"

_EPS = 1e-9

# (metric id, label, path under report["summary"], divisor, unit, tier,
#  sample-count path under summary or None, ratio kind)
COMPARE_METRICS: Tuple[Tuple[str, str, Tuple[str, ...], float, str, str, Optional[Tuple[str, ...]], str], ...] = (
    ("core_plumbing_pss_mib", "Core plumbing PSS (excl. DNS/aux)",
     ("memory_process", "total_plumbing_excl_dns_pss_bytes"), MIB, "MiB", REQUIRED, None, "reduction"),
    ("core_plumbing_rss_mib", "Core plumbing RSS (excl. DNS/aux)",
     ("memory_process", "total_plumbing_excl_dns_rss_bytes"), MIB, "MiB", REQUIRED, None, "reduction"),
    ("control_plane_pss_mib", "Control-plane PSS",
     ("memory_process", "by_role", "control_plane", "pss_bytes"), MIB, "MiB", REQUIRED, None, "reduction"),
    ("api_all_p50_ms", "API latency p50 (all, excl. WATCH)",
     ("latency", "api", "all", "p50_ms"), 1.0, "ms", REQUIRED, ("latency", "api", "all", "count"), "speedup"),
    ("api_all_p95_ms", "API latency p95 (all, excl. WATCH)",
     ("latency", "api", "all", "p95_ms"), 1.0, "ms", REQUIRED, ("latency", "api", "all", "count"), "speedup"),
    ("api_all_p99_ms", "API latency p99 (all, excl. WATCH)",
     ("latency", "api", "all", "p99_ms"), 1.0, "ms", REQUIRED, ("latency", "api", "all", "count"), "speedup"),
    ("api_write_p50_ms", "API write latency p50 (POST/PUT/PATCH/DELETE)",
     ("latency", "api", "writes", "p50_ms"), 1.0, "ms", REQUIRED, ("latency", "api", "writes", "count"), "speedup"),
    ("api_write_p95_ms", "API write latency p95 (POST/PUT/PATCH/DELETE)",
     ("latency", "api", "writes", "p95_ms"), 1.0, "ms", REQUIRED, ("latency", "api", "writes", "count"), "speedup"),
    ("api_write_p99_ms", "API write latency p99 (POST/PUT/PATCH/DELETE)",
     ("latency", "api", "writes", "p99_ms"), 1.0, "ms", REQUIRED, ("latency", "api", "writes", "count"), "speedup"),
    ("api_read_p50_ms", "API read latency p50 (GET/LIST)",
     ("latency", "api", "reads", "p50_ms"), 1.0, "ms", REQUIRED, ("latency", "api", "reads", "count"), "speedup"),
    ("api_read_p95_ms", "API read latency p95 (GET/LIST)",
     ("latency", "api", "reads", "p95_ms"), 1.0, "ms", REQUIRED, ("latency", "api", "reads", "count"), "speedup"),
    ("api_read_p99_ms", "API read latency p99 (GET/LIST)",
     ("latency", "api", "reads", "p99_ms"), 1.0, "ms", REQUIRED, ("latency", "api", "reads", "count"), "speedup"),
    ("etcd_p50_ms", "etcd/store latency p50",
     ("latency", "etcd", "p50_ms"), 1.0, "ms", ADVISORY, ("latency", "etcd", "count"), "speedup"),
    ("etcd_p95_ms", "etcd/store latency p95",
     ("latency", "etcd", "p95_ms"), 1.0, "ms", ADVISORY, ("latency", "etcd", "count"), "speedup"),
    ("etcd_p99_ms", "etcd/store latency p99",
     ("latency", "etcd", "p99_ms"), 1.0, "ms", ADVISORY, ("latency", "etcd", "count"), "speedup"),
    ("idle_cpu_pct", "Idle CPU (% of 1 core)",
     ("cpu_and_scheduling", "idle_cpu_percent_of_one_core"), 1.0, "%", ADVISORY, None, "reduction"),
    ("wakeups_per_sec", "Wakeups / sec",
     ("cpu_and_scheduling", "wakeups_per_sec"), 1.0, "/s", ADVISORY, None, "reduction"),
    ("alloc_churn_kib_s", "Allocation churn",
     ("alloc_churn", "alloc_bytes_per_sec"), KIB, "KiB/s", ADVISORY, None, "reduction"),
)

# Loaded (peak over the continuous capture) memory from `timeseries_stats`; merged
# cluster reports carry `{}` here, so these are advisory.
PEAK_METRICS: Tuple[Tuple[str, str, Tuple[str, ...], float, str], ...] = (
    ("core_plumbing_pss_peak_mib", "Core plumbing PSS peak (continuous capture max)",
     ("total_plumbing_excl_dns_pss_bytes", "max"), MIB, "MiB"),
    ("core_plumbing_rss_peak_mib", "Core plumbing RSS peak (continuous capture max)",
     ("total_plumbing_excl_dns_rss_bytes", "max"), MIB, "MiB"),
)

PER_POD_METRIC_ID = "per_pod_overhead_kib"

CONTROL_PLANE_PSS_PATH = ("memory_process", "by_role", "control_plane", "pss_bytes")

# `--measure-arg` allowlist (exact option strings of measure.py). Value flags must use the
# single-token `--flag=value` form; boolean flags must be bare. Everything else -- positional
# tokens, short options, argparse prefix abbreviations, and every harness-owned flag (`--merge`,
# `--diff`, `--target`, `--node-role`, `--cluster-nodes`, `--kubeconfig`, `-o/--output`,
# `--duration`, `--interval`, `--proc-root`, `--pid`, `--process-regex`, ...) -- is rejected.
# `--pod-count` (overrides the per-pod denominator) and `--node-name` (re-scopes the pod count to
# another node) are gate inputs, not tuning, so they are harness-owned too (Astra R2 P1-1).
MEASURE_ARG_VALUE_FLAGS = frozenset({
    "--metrics-url", "--metrics-token-file", "--metrics-cacert", "--metrics-cert", "--metrics-key",
    "--probe-url", "--probe-count", "--probe-timeout",
    "--rate-window", "--checkpoint-every",
})
MEASURE_ARG_URL_FLAGS = frozenset({"--metrics-url", "--probe-url"})
MEASURE_ARG_LOCAL_URL_FLAGS = frozenset({"--metrics-url"})
MEASURE_ARG_FORBIDDEN_GATE_FLAGS = frozenset({"--pod-count", "--node-name"})

# Pod-count provenance (Astra R2 P1-1, R3 P1-2/P1-4). An operator-typed `--pod-count` is never gate evidence.
CLI_OVERRIDE_POD_SOURCE = "cli_override"
MERGED_POD_SOURCE = "merged_nodes"
SHIM_PROCESS_COUNT_POD_SOURCE = "shim_process_count"
NODE_POD_SOURCES = frozenset({"kubectl_node_scoped", "metrics_kubelet_running_pods", SHIM_PROCESS_COUNT_POD_SOURCE})
# Sources whose node scope is chosen by measure.py `--node-name` (must be the measured host).
NODE_NAME_SCOPED_POD_SOURCES = frozenset({"kubectl_node_scoped"})

# Raw shim_accounting inputs `measure.merge_node_reports` sums (Astra R2 P1-2, R3 P1-3).
SHIM_RAW_COUNT_FIELDS = ("pod_count", "shim_process_count", "runtime_daemon_process_count")
SHIM_RAW_BYTE_FIELDS = ("shim_total_pss_bytes", "shim_total_rss_bytes",
                        "runtime_daemon_pss_bytes", "runtime_daemon_rss_bytes")
# shim_accounting byte/count fields -> (by_role role, field) they must equal (measure.py keeps them in sync).
SHIM_ROLE_MIRRORS = (
    ("shim_total_pss_bytes", "pod_shim", "pss_bytes"),
    ("shim_total_rss_bytes", "pod_shim", "rss_bytes"),
    ("runtime_daemon_pss_bytes", "runtime_daemon", "pss_bytes"),
    ("runtime_daemon_rss_bytes", "runtime_daemon", "rss_bytes"),
)
SHIM_COUNT_MIRRORS = (
    ("shim_process_count", "pod_shim", "count"),
    ("runtime_daemon_process_count", "runtime_daemon", "count"),
)
# measure.py: total_plumbing_excl_dns_pss_bytes = sum(by_role PSS) - dns - aux_system (Astra R2 P1-3).
EXCLUDED_CORE_ROLES = frozenset({"dns", "aux_system"})
MEASURE_ARG_BOOL_FLAGS = frozenset({"--insecure-skip-verify", "--no-kubectl", "--probe-sched-yield"})
_FLAG_NAME_RE = re.compile(r"^-{1,2}[A-Za-z0-9][A-Za-z0-9-]*$")


# ---------------------------------------------------------------------------
# Value validation (fail-closed)
# ---------------------------------------------------------------------------


def _get_path(obj: Any, path: Sequence[str]) -> Tuple[bool, Any]:
    cur = obj
    for key in path:
        if not isinstance(cur, dict) or key not in cur:
            return False, None
        cur = cur[key]
    return True, cur


def check_number(present: bool, raw: Any) -> Tuple[Optional[float], Optional[str]]:
    """Return (finite non-negative float, None) or (None, problem)."""
    if not present:
        return None, "missing"
    if raw is None:
        return None, "null"
    if isinstance(raw, bool):
        return None, "bool"
    if not isinstance(raw, (int, float)):
        return None, "non_numeric"
    val = float(raw)
    if math.isnan(val):
        return None, "nan"
    if math.isinf(val):
        return None, "inf"
    if val < 0.0:
        return None, "negative"
    return val, None


def number_at(obj: Any, path: Sequence[str]) -> Tuple[Optional[float], Optional[str]]:
    present, raw = _get_path(obj, path)
    return check_number(present, raw)


def count_at(obj: Any, path: Sequence[str]) -> Tuple[Optional[int], Optional[str]]:
    val, problem = number_at(obj, path)
    if problem is not None:
        return None, problem
    v = val if val is not None else 0.0
    if v != math.floor(v):
        return None, "non_integer"
    return int(v), None


# Problems that mean "corrupt data" (always FAIL) vs "absent" (SKIP for advisory).
CORRUPT_PROBLEMS = frozenset({"bool", "non_numeric", "nan", "inf", "negative", "non_integer"})


# ---------------------------------------------------------------------------
# Report loading & validation
# ---------------------------------------------------------------------------


class InputError(Exception):
    """Unreadable or structurally unusable input; becomes a FAIL verdict."""


def _reject_constant(name: str) -> float:
    # Keep NaN/Infinity literals visible to the validators instead of crashing.
    return float(name.replace("Infinity", "inf"))


def load_json(path: str, what: str) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh, parse_constant=_reject_constant)
    except FileNotFoundError:
        raise InputError(f"{what}: file not found: {path}") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(f"{what}: unreadable ({type(exc).__name__})") from None
    except json.JSONDecodeError as exc:
        raise InputError(f"{what}: invalid JSON at line {exc.lineno} col {exc.colno}") from None


def validate_report(report: Any, role: str, expected_target: str) -> List[str]:
    """Structural + provenance validation of one measure.py report. Returns errors."""
    errors: List[str] = []
    if not isinstance(report, dict):
        return [f"{role}: report is not a JSON object"]
    sv = report.get("schema_version")
    if isinstance(sv, bool) or sv != measure.SCHEMA_VERSION:
        errors.append(
            f"{role}: unsupported schema_version={sv!r} (baseline-harness expects {measure.SCHEMA_VERSION})"
        )
        return errors
    if report.get("type") == "baseline_diff":
        errors.append(f"{role}: is a measure.py --diff output, not a capture report")
        return errors
    for key in ("target", "host", "capture", "summary"):
        if not isinstance(report.get(key), dict):
            errors.append(f"{role}: missing object {key!r}")
    if errors:
        return errors
    detected = report["target"].get("detected")
    if detected != expected_target:
        errors.append(f"{role}: target.detected={detected!r} (expected {expected_target!r})")
    sc, problem = count_at(report, ("capture", "sample_count"))
    if problem is not None:
        errors.append(f"{role}: capture.sample_count {problem}")
    elif sc is not None and sc < 1:
        errors.append(f"{role}: capture.sample_count == 0 (zero-sample capture)")
    mem = report["summary"].get("memory_process")
    if not isinstance(mem, dict):
        errors.append(f"{role}: summary.memory_process missing")
    else:
        pc, problem = count_at(mem, ("process_count",))
        if problem is not None or not pc:
            errors.append(f"{role}: summary.memory_process.process_count is {problem or 0} (empty capture)")
        if "core_process_count" in mem:
            cpc, problem = count_at(mem, ("core_process_count",))
            if problem is not None or not cpc:
                errors.append(
                    f"{role}: summary.memory_process.core_process_count is {problem or 0} (only dns/aux matched)"
                )
        # A runtime daemon alone must never satisfy the process checks: the control plane
        # (rustkube-server-single / k3s-server) has to be matched with real PSS.
        cp_pss, problem = number_at(mem, ("by_role", "control_plane", "pss_bytes"))
        if problem is not None or not cp_pss:
            errors.append(f"{role}: summary.memory_process.by_role.control_plane.pss_bytes is {problem or 0} "
                          "(control-plane process not matched)")
        _approx, _missing, _smaps, unreliable = measure._assess_core_pss_reliability(
            mem, report.get("processes")
        )
        if unreliable:
            errors.append(
                f"{role}: core PSS is approximate/missing (smaps_rollup incomplete); PSS comparison would not be exact"
            )
    invalid_nodes = report.get("invalid_merged_nodes") or []
    if invalid_nodes:
        errors.append(f"{role}: merged report contains {len(invalid_nodes)} invalid node report(s)")
    errors.extend(_pod_source_errors(report, role))
    for key in ("shim_accounting", "latency"):
        if not isinstance(report["summary"].get(key), dict):
            errors.append(f"{role}: summary.{key} missing")
    return errors


def _pod_source_errors(report: Dict[str, Any], role: str) -> List[str]:
    """Reject operator-typed (`cli_override`) or unverified pod counts on any report, and require
    complete per-node pod-count provenance on every merged cluster report (R2 P1-1, R3 P1-4)."""
    summary = report.get("summary")
    shim = summary.get("shim_accounting") if isinstance(summary, dict) else None
    if not isinstance(shim, dict):
        return []
    errors: List[str] = []
    src = shim.get("pod_count_source")
    if src == CLI_OVERRIDE_POD_SOURCE:
        errors.append(f"{role}: shim_accounting.pod_count_source == cli_override "
                      "(operator-supplied --pod-count is not a measured pod count)")
    if report.get("mode") == "merged_cluster" or src == MERGED_POD_SOURCE:
        if src != MERGED_POD_SOURCE:
            if src != CLI_OVERRIDE_POD_SOURCE:
                errors.append(f"{role}: merged report has shim_accounting.pod_count_source={src!r} "
                              f"(expected {MERGED_POD_SOURCE!r})")
            return errors
        per_node = shim.get("node_pod_count_sources")
        merged_nodes = report.get("merged_nodes")
        if not isinstance(per_node, list) or not per_node:
            errors.append(f"{role}: shim_accounting.node_pod_count_sources missing/empty "
                          "(re-merge with the in-repo harness)")
            return errors
        if len(per_node) != EXPECTED_NODE_COUNT or (
            isinstance(merged_nodes, list) and len(per_node) != len(merged_nodes)
        ):
            errors.append(f"{role}: shim_accounting.node_pod_count_sources has {len(per_node)} entries "
                          f"(expected {EXPECTED_NODE_COUNT} verified measured node sources)")
        bad = [i for i, s in enumerate(per_node) if s == CLI_OVERRIDE_POD_SOURCE]
        if bad:
            errors.append(f"{role}: merged node(s) #{bad} used a cli_override pod count")
        bad_src = [i for i, s in enumerate(per_node) if s != CLI_OVERRIDE_POD_SOURCE and s not in NODE_POD_SOURCES]
        if bad_src:
            errors.append(f"{role}: merged node(s) #{bad_src} have non-measured pod_count_source "
                          f"(allowed: {', '.join(sorted(NODE_POD_SOURCES))})")
        if SHIM_PROCESS_COUNT_POD_SOURCE in per_node:
            mem = summary.get("memory_process") if isinstance(summary.get("memory_process"), dict) else {}
            sc, sp = count_at(shim, ("shim_process_count",))
            rc, rp = count_at(mem, ("by_role", "pod_shim", "count"))
            if sp is not None or rp is not None or not sc or not rc or sc != rc:
                errors.append(f"{role}: merged report uses shim_process_count without matching positive shim counts")
        per_names = shim.get("node_pod_count_node_names")
        if not isinstance(per_names, list) or len(per_names) != len(per_node):
            errors.append(f"{role}: shim_accounting.node_pod_count_node_names missing or length mismatch")
            return errors
        seen_scopes: Dict[str, int] = {}
        for i, (s, scoped) in enumerate(zip(per_node, per_names)):
            hn = merged_nodes[i] if isinstance(merged_nodes, list) and i < len(merged_nodes) else None
            if s in NODE_NAME_SCOPED_POD_SOURCES and scoped is None:
                errors.append(f"{role}: merged node #{i} has {s} pod count without a recorded "
                              "node_pod_count_node_names entry")
            if scoped is not None:
                if not _valid_identity(scoped) or not _valid_identity(hn) or not _same_node(scoped, hn):
                    errors.append(f"{role}: merged node #{i} pod count scoped to a different node than "
                                  "its merged host identity")
                    continue
                ck = _canonical_host_key(scoped)
                if ck in seen_scopes:
                    errors.append(f"{role}: merged node #{i} pod count node scope duplicates merged node "
                                  f"#{seen_scopes[ck]} (peer pods would be double-counted)")
                else:
                    seen_scopes[ck] = i
    return errors


def node_count_of(report: Dict[str, Any]) -> Tuple[Optional[int], Optional[str]]:
    return count_at(report, ("target", "node_count"))


def _host_key(name: str) -> str:
    return name.strip().rstrip(".").lower()


def _is_ip_literal(host: str) -> bool:
    return bool(host) and (":" in host or all(part.isdigit() for part in host.split(".")))


def _canonical_host_key(name: str) -> str:
    """Canonical node identity (case-insensitive, short DNS label; IP literals preserved)."""
    k = _host_key(name)
    if not k:
        return ""
    if _is_ip_literal(k):
        return k
    return k.split(".", 1)[0]


def _valid_identity(name: Any) -> bool:
    return (
        isinstance(name, str)
        and bool(name)
        and name == name.strip()
        and "," not in name
        and "=" not in name
        and name != "?"
        and not any(ch.isspace() or ord(ch) < 32 for ch in name)
        and bool(_canonical_host_key(name))
    )


def distinct_node_identities(report: Dict[str, Any]) -> Tuple[int, Optional[str]]:
    """Distinct node identities backing a merged cluster report, corroborated three ways.

    `merged_nodes` (per-node `host.hostname`s recorded by measure.merge_node_reports) must be
    non-empty canonically unique identities (case-insensitive short-label vs FQDN collision check),
    equal the comma-split merged `host.hostname`, and match `target.node_count`. A single-node
    capture (any mode other than `merged_cluster`) counts as at most one node no matter what
    `node_count` it claims.
    """
    mode = report.get("mode")
    if mode != "merged_cluster":
        return 1, f"mode={mode!r} is a single-node capture, not a merged per-node cluster report"
    names = report.get("merged_nodes")
    if not isinstance(names, list) or not names:
        return 0, "merged_nodes missing"
    if not all(_valid_identity(n) for n in names):
        return 0, "merged_nodes contains an empty/invalid node identity"
    distinct = len({_canonical_host_key(n) for n in names})
    if distinct != len(names):
        return distinct, "merged_nodes contains duplicate node identities"
    host = report.get("host") or {}
    hostname = host.get("hostname") if isinstance(host, dict) else None
    if not isinstance(hostname, str) or hostname.split(",") != names:
        return distinct, "host.hostname does not corroborate merged_nodes"
    nodes, problem = node_count_of(report)
    if problem is not None or nodes != distinct:
        return distinct, f"target.node_count={nodes if problem is None else problem} does not match merged_nodes"
    return distinct, None


def _same_node(node_name: str, hostname: str) -> bool:
    """Kubernetes node name == host.hostname (case-insensitive; FQDN vs its short label allowed)."""
    a, b = _host_key(node_name), _host_key(hostname)
    if not a or not b:
        return False
    if a == b:
        return True
    if _is_ip_literal(a) or _is_ip_literal(b):
        return False
    return a == b.split(".", 1)[0] or b == a.split(".", 1)[0]


def validate_node_pod_accounting(node: Dict[str, Any], role: str) -> Tuple[List[str], Optional[str]]:
    """Validate one node's shim/runtime/pod-count inputs to the merged per-pod metric.

    Returns (errors, node-scope key used for the cross-node distinctness check).
    """
    errors: List[str] = []
    summary = node.get("summary") if isinstance(node.get("summary"), dict) else {}
    shim = summary.get("shim_accounting")
    if not isinstance(shim, dict):
        return [f"{role}: summary.shim_accounting missing"], None
    for field in SHIM_RAW_COUNT_FIELDS:
        _v, problem = count_at(shim, (field,))
        if problem is not None:
            errors.append(f"{role}: shim_accounting.{field} {problem}")
    for field in SHIM_RAW_BYTE_FIELDS:
        _v, problem = number_at(shim, (field,))
        if problem is not None:
            errors.append(f"{role}: shim_accounting.{field} {problem}")
    if shim.get("shim_total_private_dirty_bytes") is not None:
        _v, problem = number_at(shim, ("shim_total_private_dirty_bytes",))
        if problem is not None:
            errors.append(f"{role}: shim_accounting.shim_total_private_dirty_bytes {problem}")
    mem = summary.get("memory_process") if isinstance(summary.get("memory_process"), dict) else {}
    for field, brole, bfield in SHIM_ROLE_MIRRORS:
        sv, sp = number_at(shim, (field,))
        rv, rp = number_at(mem, ("by_role", brole, bfield))
        if sp is None and (rp is not None or abs((sv or 0.0) - (rv or 0.0)) > 0.5):
            errors.append(f"{role}: shim_accounting.{field} disagrees with by_role.{brole}.{bfield} "
                          f"({rp or 'mismatch'})")
    for field, brole, bfield in SHIM_COUNT_MIRRORS:
        sv, sp = count_at(shim, (field,))
        rv, rp = count_at(mem, ("by_role", brole, bfield))
        if sp is None and (rp is not None or sv != rv):
            errors.append(f"{role}: shim_accounting.{field} disagrees with by_role.{brole}.{bfield} "
                          f"({rp or 'mismatch'})")
    shim_pss, shim_pss_p = number_at(shim, ("shim_total_pss_bytes",))
    shim_rss, shim_rss_p = number_at(shim, ("shim_total_rss_bytes",))
    shim_cnt, shim_cnt_p = count_at(shim, ("shim_process_count",))
    if shim_cnt_p is None and not shim_cnt and (
        (shim_pss_p is None and (shim_pss or 0.0) > 0.0)
        or (shim_rss_p is None and (shim_rss or 0.0) > 0.0)
    ):
        errors.append(f"{role}: shim_accounting positive shim PSS/RSS requires shim_process_count > 0")
    pods, pproblem = count_at(shim, ("pod_count",))
    if pproblem is None and pods:
        for field in ("per_pod_shim_pss_bytes", "per_pod_runtime_amortized_pss_bytes"):
            _v, problem = number_at(shim, (field,))
            if problem is not None:
                errors.append(f"{role}: shim_accounting.{field} {problem} with pod_count={pods}")
    src = shim.get("pod_count_source")
    if src not in NODE_POD_SOURCES:
        errors.append(f"{role}: shim_accounting.pod_count_source={src!r} is not a measured node-local "
                      f"source ({', '.join(sorted(NODE_POD_SOURCES))})")
    elif src == SHIM_PROCESS_COUNT_POD_SOURCE:
        role_shim_cnt, role_shim_p = count_at(mem, ("by_role", "pod_shim", "count"))
        if (
            pproblem is not None
            or shim_cnt_p is not None
            or role_shim_p is not None
            or not pods
            or not shim_cnt
            or not role_shim_cnt
            or pods != shim_cnt
            or shim_cnt != role_shim_cnt
        ):
            errors.append(f"{role}: shim_accounting.pod_count_source == 'shim_process_count' requires "
                          "pod_count == shim_process_count == by_role.pod_shim.count > 0")
    host = node.get("host")
    hn = host.get("hostname") if isinstance(host, dict) else None
    if "pod_count_node_name" not in shim:
        errors.append(f"{role}: shim_accounting.pod_count_node_name missing (capture predates pod-count "
                      "node-scope provenance; re-capture with the in-repo harness)")
        return errors, None
    scoped = shim.get("pod_count_node_name")
    if src in NODE_NAME_SCOPED_POD_SOURCES and scoped is None:
        errors.append(f"{role}: {src} pod count without a recorded pod_count_node_name")
    if scoped is not None:
        if not _valid_identity(scoped) or not _valid_identity(hn) or not _same_node(scoped, hn):
            errors.append(f"{role}: pod count scoped to a different node than the measured host "
                          "(pod_count_node_name != host.hostname)")
            return errors, None
    scope_host = scoped if isinstance(scoped, str) else hn
    key = _canonical_host_key(scope_host) if _valid_identity(scope_host) else ""
    return errors, (key or None)


def validate_node_core_pss(node: Dict[str, Any], role: str) -> List[str]:
    """`total_plumbing_excl_dns_pss_bytes` must be > 0 and equal its included by_role PSS (measure.py
    definition: sum of every by_role PSS minus dns and aux_system)."""
    summary = node.get("summary") if isinstance(node.get("summary"), dict) else {}
    mem = summary.get("memory_process")
    if not isinstance(mem, dict):
        return []  # validate_report already reported it
    errors: List[str] = []
    excl, problem = number_at(mem, ("total_plumbing_excl_dns_pss_bytes",))
    if problem is not None:
        errors.append(f"{role}: memory_process.total_plumbing_excl_dns_pss_bytes {problem}")
    elif not excl:
        errors.append(f"{role}: memory_process.total_plumbing_excl_dns_pss_bytes == 0 (empty core PSS)")
    by_role = mem.get("by_role")
    if not isinstance(by_role, dict):
        return errors + [f"{role}: memory_process.by_role missing"]
    for r in sorted(measure.CORE_GATE_ROLES):
        if not isinstance(by_role.get(r), dict):
            errors.append(f"{role}: memory_process.by_role.{r} missing")
    included = 0.0
    for r, entry in sorted(by_role.items()):
        v, p = number_at(entry, ("pss_bytes",))
        if p is not None:
            errors.append(f"{role}: memory_process.by_role.{r}.pss_bytes {p}")
        elif r not in EXCLUDED_CORE_ROLES:
            included += v or 0.0
    if excl is not None and abs(excl - included) > 0.5:
        errors.append(f"{role}: memory_process.total_plumbing_excl_dns_pss_bytes ({excl:.0f}) != sum of "
                      f"included by_role PSS ({included:.0f}): core PSS inconsistent with its process roles")
    return errors


def validate_node_reports(nodes: Sequence[Any], min_samples: int) -> List[str]:
    """Validate EVERY per-node RustKube report before merging (merging hides per-node gaps).

    Messages name nodes by index only (hostnames of unmerged nodes are not in the redaction set).
    """
    errors: List[str] = []
    seen: Dict[str, int] = {}
    scopes: Dict[str, int] = {}
    for i, node in enumerate(nodes):
        role = f"rustkube node report #{i}"
        errors.extend(validate_report(node, role, "rustkube"))
        if not isinstance(node, dict):
            continue
        if node.get("mode") == "merged_cluster":
            errors.append(f"{role}: is already a merged_cluster report; pass each node's own capture")
        host = node.get("host")
        hn = host.get("hostname") if isinstance(host, dict) else None
        if not _valid_identity(hn):
            errors.append(f"{role}: host.hostname missing/invalid (a distinct node identity is required)")
        else:
            ck = _canonical_host_key(hn)
            if ck in seen:
                errors.append(f"{role}: duplicate node identity (same host.hostname as node report #{seen[ck]})")
            else:
                seen[ck] = i
        summary = node.get("summary")
        if not isinstance(summary, dict):
            continue
        pod_errors, scope = validate_node_pod_accounting(node, role)
        errors.extend(pod_errors)
        if scope is not None:
            if scope in scopes:
                errors.append(f"{role}: pod count node scope duplicates node report #{scopes[scope]} "
                              "(peer pods would be double-counted)")
            else:
                scopes[scope] = i
        errors.extend(validate_node_core_pss(node, role))
        api = (summary.get("latency") or {}).get("api") if isinstance(summary.get("latency"), dict) else None
        api_ok = isinstance(api, dict) and api.get("available") is True
        if not api_ok:
            errors.append(f"{role}: latency.api unavailable")
        for mid, _l, path, _d, _u, tier, cpath, _k in COMPARE_METRICS:
            if tier != REQUIRED:
                continue
            _v, problem = _sampled_value(node, path, cpath, min_samples, 1.0)
            if problem is not None:
                errors.append(f"{role}: required {mid} ({'.'.join(path)}) {problem}")
    return errors


def merge_validated_nodes(nodes: Sequence[Any], min_samples: int) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """Fail closed: merge only when every node report validated individually."""
    errors = validate_node_reports(nodes, min_samples)
    if errors:
        return None, errors
    try:
        return measure.merge_node_reports(list(nodes), allow_duplicate_nodes=False, allow_skips=False), []
    except (ValueError, KeyError, TypeError) as exc:
        return None, [f"measure.merge_node_reports rejected node reports: {type(exc).__name__}: {str(exc)[:200]}"]


def _local_host_identities() -> Set[str]:
    out: Set[str] = set()
    try:
        hn = _host_key(socket.gethostname())
    except OSError:
        hn = ""
    if hn:
        out.add(hn)
        short = _canonical_host_key(hn)
        if short:
            out.add(short)
        try:
            fqdn = _host_key(socket.getfqdn())
        except OSError:
            fqdn = ""
        if fqdn and _canonical_host_key(fqdn) == short:
            out.add(fqdn)
    return out


def _is_local_metrics_host(host: str) -> bool:
    h = _host_key(host)
    if not h:
        return False
    if h in measure._LOOPBACK_HOSTS:
        return True
    try:
        if ipaddress.ip_address(h).is_loopback:
            return True
    except ValueError:
        pass
    return h in _local_host_identities()


def validate_measure_args(tokens: Sequence[str]) -> List[str]:
    """Reject every `--measure-arg` token outside the explicit tuning allowlist. Never echoes values."""
    errors: List[str] = []
    for i, tok in enumerate(tokens):
        name, has_value, value = tok.partition("=")
        shown = name if _FLAG_NAME_RE.match(name) else "<non-flag token>"
        if name in MEASURE_ARG_VALUE_FLAGS:
            if not has_value or not value:
                errors.append(f"--measure-arg #{i} ({shown}) must use the single-token {shown}=VALUE form")
            elif name in MEASURE_ARG_URL_FLAGS:
                uerr = measure.validate_http_url(value)
                if uerr is not None:
                    errors.append(f"--measure-arg #{i} ({shown}) requires a valid http:// or https:// URL ({uerr})")
                elif name in MEASURE_ARG_LOCAL_URL_FLAGS:
                    host = urllib.parse.urlsplit(value).hostname or ""
                    if not _is_local_metrics_host(host):
                        errors.append(f"--measure-arg #{i} ({shown}) must target a local/verifiable host "
                                      "(loopback or this host's hostname)")
        elif name in MEASURE_ARG_BOOL_FLAGS:
            if has_value:
                errors.append(f"--measure-arg #{i} ({shown}) is a boolean flag and takes no value")
        elif name in MEASURE_ARG_FORBIDDEN_GATE_FLAGS:
            errors.append(f"--measure-arg #{i} ({shown}) overrides a gate input (pod count / node scope) "
                          "and is harness-owned")
        else:
            errors.append(f"--measure-arg #{i} ({shown}) is not an allowed measure.py tuning flag "
                          "(harness-owned mode/target/identity/discovery/output flags and positional "
                          "tokens are forbidden)")
    return errors


# ---------------------------------------------------------------------------
# RustKube identity
# ---------------------------------------------------------------------------


def extract_server_version(obj: Any) -> Optional[Dict[str, Any]]:
    """Accept `kubectl version -o json` ({"serverVersion": {...}}) or a raw /version body."""
    if not isinstance(obj, dict):
        return None
    if "serverVersion" in obj:
        sv = obj.get("serverVersion")
        return sv if isinstance(sv, dict) else None
    if "gitCommit" in obj or "compiler" in obj:
        return obj
    return None


def verify_rustkube_identity(version_obj: Any) -> Dict[str, Any]:
    sv = extract_server_version(version_obj)
    if sv is None:
        return {
            "verified": False,
            "detail": "no serverVersion in version JSON (server unreachable or wrong input)",
            "compiler": None,
            "git_commit": None,
            "git_version": None,
            "platform": None,
        }
    compiler = sv.get("compiler")
    git_commit = sv.get("gitCommit")
    ok = compiler == RUSTKUBE_COMPILER and git_commit == RUSTKUBE_GIT_COMMIT
    detail = (
        "serverVersion compiler == 'rustc' and gitCommit == 'rustkube'"
        if ok
        else f"not a RustKube apiserver: compiler={compiler!r}, gitCommit={git_commit!r}"
    )
    return {
        "verified": ok,
        "detail": detail,
        "compiler": compiler if isinstance(compiler, str) else None,
        "git_commit": git_commit if isinstance(git_commit, str) else None,
        "git_version": sv.get("gitVersion") if isinstance(sv.get("gitVersion"), str) else None,
        "platform": sv.get("platform") if isinstance(sv.get("platform"), str) else None,
    }


# ---------------------------------------------------------------------------
# Exit-criteria gates
# ---------------------------------------------------------------------------


def _gate(gid: str, criterion: str, status: str, actual: Optional[float], limit: float,
          op: str, unit: str, detail: str) -> Dict[str, Any]:
    return {
        "id": gid,
        "criterion": criterion,
        "severity": "hard",
        "status": status,
        "actual": None if actual is None else round(actual, 4),
        "limit": limit,
        "op": op,
        "unit": unit,
        "detail": detail,
    }


def _criterion(gid: str) -> str:
    for cid, text in EXIT_CRITERIA:
        if cid == gid:
            return text
    raise KeyError(gid)


def per_pod_overhead_bytes(report: Dict[str, Any]) -> Tuple[Optional[float], Optional[str], Dict[str, Any]]:
    """per-pod overhead = per-pod shim PSS + runtime-daemon PSS amortized over node-local pods."""
    shim = (report.get("summary") or {}).get("shim_accounting")
    parts: Dict[str, Any] = {"pod_count": None, "per_pod_shim_pss_bytes": None,
                             "per_pod_runtime_amortized_pss_bytes": None}
    if not isinstance(shim, dict):
        return None, "summary.shim_accounting missing", parts
    pods, problem = count_at(shim, ("pod_count",))
    if problem is not None:
        return None, f"shim_accounting.pod_count {problem}", parts
    parts["pod_count"] = pods
    if not pods:
        return None, "shim_accounting.pod_count == 0 (zero-sample: no pods to amortize over)", parts
    shim_pp, problem = number_at(shim, ("per_pod_shim_pss_bytes",))
    if problem is not None:
        return None, f"shim_accounting.per_pod_shim_pss_bytes {problem}", parts
    rt_pp, problem = number_at(shim, ("per_pod_runtime_amortized_pss_bytes",))
    if problem is not None:
        return None, f"shim_accounting.per_pod_runtime_amortized_pss_bytes {problem}", parts
    parts["per_pod_shim_pss_bytes"] = shim_pp
    parts["per_pod_runtime_amortized_pss_bytes"] = rt_pp
    total = (shim_pp or 0.0) + (rt_pp or 0.0)
    return total, None, parts


def evaluate_exit_criteria(candidate: Dict[str, Any], min_samples: int) -> List[Dict[str, Any]]:
    gates: List[Dict[str, Any]] = []

    # 1) 3-node PSS <= 96 MiB hard gate (same field measure.py gates ADR-019 on).
    gid = "bench_3node_pss_hard_gate"
    distinct, iproblem = distinct_node_identities(candidate)
    pss, problem = number_at(candidate, ("summary", "memory_process", "total_plumbing_excl_dns_pss_bytes"))
    if iproblem is not None or distinct != EXPECTED_NODE_COUNT:
        g = _gate(gid, _criterion(gid), "FAIL", None if pss is None else pss / MIB,
                  PSS_3NODE_LIMIT_MIB, "<=", "MiB",
                  f"{distinct} distinct corroborated node capture(s)"
                  + (f" ({iproblem})" if iproblem else "")
                  + f"; gate requires merged captures from {EXPECTED_NODE_COUNT} distinct nodes")
        g["counts_for_gate"] = False
        gates.append(g)
    elif problem is not None:
        gates.append(_gate(gid, _criterion(gid), "FAIL", None, PSS_3NODE_LIMIT_MIB, "<=", "MiB",
                           f"summary.memory_process.total_plumbing_excl_dns_pss_bytes {problem}"))
    elif not pss:
        gates.append(_gate(gid, _criterion(gid), "FAIL", 0.0, PSS_3NODE_LIMIT_MIB, "<=", "MiB",
                           "0-byte core PSS is an empty capture and cannot pass"))
    else:
        mib = (pss or 0.0) / MIB
        ok = mib <= PSS_3NODE_LIMIT_MIB
        gates.append(_gate(gid, _criterion(gid), "PASS" if ok else "FAIL", mib, PSS_3NODE_LIMIT_MIB,
                           "<=", "MiB", f"{mib:.3f} MiB <= {PSS_3NODE_LIMIT_MIB:.1f} MiB"))

    # 2) API p95 write <= 50 ms normal (write observations required; never all-request p95).
    gid = "bench_api_write_p95_normal"
    api = ((candidate.get("summary") or {}).get("latency") or {}).get("api")
    if not isinstance(api, dict) or api.get("available") is not True:
        gates.append(_gate(gid, _criterion(gid), "FAIL", None, API_WRITE_P95_LIMIT_MS, "<=", "ms",
                           "API latency histogram unavailable"))
    else:
        cnt, cproblem = count_at(api, ("writes", "count"))
        p95, problem = number_at(api, ("writes", "p95_ms"))
        if cproblem is not None or (cnt or 0) < min_samples:
            gates.append(_gate(gid, _criterion(gid), "FAIL", p95, API_WRITE_P95_LIMIT_MS, "<=", "ms",
                               f"API write sample count {cproblem or cnt} < {min_samples} (zero-sample)"))
        elif problem is not None:
            gates.append(_gate(gid, _criterion(gid), "FAIL", None, API_WRITE_P95_LIMIT_MS, "<=", "ms",
                               f"latency.api.writes.p95_ms {problem}"))
        else:
            v = p95 or 0.0
            ok = v <= API_WRITE_P95_LIMIT_MS
            gates.append(_gate(gid, _criterion(gid), "PASS" if ok else "FAIL", v, API_WRITE_P95_LIMIT_MS,
                               "<=", "ms", f"{v:.3f} ms <= {API_WRITE_P95_LIMIT_MS:.1f} ms over {cnt} writes"))

    # 3) per-pod overhead < 1 MiB (strict).
    gid = "bench_per_pod_overhead"
    total, problem, parts = per_pod_overhead_bytes(candidate)
    limit_kib = PER_POD_OVERHEAD_LIMIT_BYTES / KIB
    if problem is not None:
        gates.append(_gate(gid, _criterion(gid), "FAIL", None, limit_kib, "<", "KiB", problem))
    else:
        v = total or 0.0
        ok = v < PER_POD_OVERHEAD_LIMIT_BYTES
        g = _gate(gid, _criterion(gid), "PASS" if ok else "FAIL", v / KIB, limit_kib, "<", "KiB",
                  f"({parts['per_pod_shim_pss_bytes']:.1f} B shim + "
                  f"{parts['per_pod_runtime_amortized_pss_bytes']:.1f} B runtime amortized over "
                  f"{parts['pod_count']} pods) < {limit_kib:.0f} KiB")
        g["components"] = parts
        gates.append(g)
    return gates


# ---------------------------------------------------------------------------
# Side-by-side metric comparison
# ---------------------------------------------------------------------------


def _row(mid: str, label: str, unit: str, tier: str, ratio_kind: str, threshold_pct: float) -> Dict[str, Any]:
    return {
        "id": mid,
        "label": label,
        "unit": unit,
        "tier": tier,
        "better": "lower",
        "baseline_k3s": None,
        "rustkube": None,
        "delta": None,
        "delta_pct": None,
        "ratio_kind": ratio_kind,
        "ratio_k3s_over_rustkube": None,
        "reduction_pct": None,
        "regression_threshold_pct": threshold_pct,
        "status": "SKIP",
        "detail": "",
    }


def _finish_row(row: Dict[str, Any], b: float, c: float, threshold_pct: float) -> None:
    delta = c - b
    row["baseline_k3s"] = round(b, 4)
    row["rustkube"] = round(c, 4)
    row["delta"] = round(delta, 4)
    if b > 0.0:
        row["delta_pct"] = round(delta / b * 100.0, 3)
        row["reduction_pct"] = round(-delta / b * 100.0, 3)
    elif c == 0.0:
        row["delta_pct"] = 0.0
        row["reduction_pct"] = 0.0
    if c > 0.0:
        row["ratio_k3s_over_rustkube"] = round(b / c, 4)
    allowed = b * (1.0 + threshold_pct / 100.0)
    if c > allowed + _EPS:
        row["status"] = "FAIL"
        row["detail"] = (
            f"regression: rustkube {c:.4f} {row['unit']} > k3s {b:.4f} {row['unit']} "
            f"+{threshold_pct:.1f}% (allowed {allowed:.4f})"
        )
    else:
        row["status"] = "PASS"
        row["detail"] = f"within +{threshold_pct:.1f}% of k3s baseline"
    if c == 0.0 and b > 0.0:
        row["detail"] += "; rustkube value is 0 (ratio unbounded)"


def _compare_values(row: Dict[str, Any], tier: str,
                    b: Tuple[Optional[float], Optional[str]],
                    c: Tuple[Optional[float], Optional[str]],
                    threshold_pct: float, warnings: List[str]) -> None:
    (bv, bp), (cv, cp) = b, c
    if bp is None and cp is None:
        _finish_row(row, bv or 0.0, cv or 0.0, threshold_pct)
        return
    reasons = []
    if bp is not None:
        reasons.append(f"k3s baseline {bp}")
    if cp is not None:
        reasons.append(f"rustkube {cp}")
    corrupt = (bp in CORRUPT_PROBLEMS) or (cp in CORRUPT_PROBLEMS)
    if tier == REQUIRED or corrupt:
        row["status"] = "FAIL"
        row["detail"] = "required metric unusable: " + ", ".join(reasons) if tier == REQUIRED else (
            "corrupt metric: " + ", ".join(reasons))
    else:
        row["status"] = "SKIP"
        row["detail"] = "advisory metric unavailable: " + ", ".join(reasons)
        if bp is None and cp is not None:
            warnings.append(f"coverage: k3s baseline recorded {row['id']} but rustkube capture did not ({cp})")
    if bv is not None:
        row["baseline_k3s"] = round(bv, 4)
    if cv is not None:
        row["rustkube"] = round(cv, 4)


def _scaled(pair: Tuple[Optional[float], Optional[str]], div: float) -> Tuple[Optional[float], Optional[str]]:
    v, p = pair
    return (None, p) if v is None else (v / div, None)


def _sampled_value(report: Dict[str, Any], path: Sequence[str], count_path: Optional[Sequence[str]],
                   min_samples: int, div: float) -> Tuple[Optional[float], Optional[str]]:
    summary = report.get("summary") or {}
    if count_path is not None:
        cnt, cp = count_at(summary, count_path)
        if cp is not None:
            return None, f"sample count {cp}" if cp in CORRUPT_PROBLEMS else cp
        if (cnt or 0) < min_samples:
            # zero-sample latency is treated as corrupt (never silently comparable)
            present, _raw = _get_path(summary, path)
            return None, ("zero_sample" if present else "missing")
    return _scaled(number_at(summary, path), div)


def compare_metrics(baseline: Dict[str, Any], candidate: Dict[str, Any], threshold_pct: float,
                    overrides: Dict[str, float], min_samples: int,
                    warnings: List[str]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for mid, label, path, div, unit, tier, count_path, ratio_kind in COMPARE_METRICS:
        thr = overrides.get(mid, threshold_pct)
        row = _row(mid, label, unit, tier, ratio_kind, thr)
        b = _sampled_value(baseline, path, count_path, min_samples, div)
        c = _sampled_value(candidate, path, count_path, min_samples, div)
        if b[1] == "zero_sample" or c[1] == "zero_sample":
            # zero-sample is corrupt for required metrics, absent for advisory ones
            if tier == ADVISORY:
                b = (b[0], "missing" if b[1] == "zero_sample" else b[1])
                c = (c[0], "missing" if c[1] == "zero_sample" else c[1])
        _compare_values(row, tier, b, c, thr, warnings)
        rows.append(row)

    # Derived: per-pod overhead (required; it is an exit criterion and recorded in the baseline).
    thr = overrides.get(PER_POD_METRIC_ID, threshold_pct)
    row = _row(PER_POD_METRIC_ID, "Per-pod overhead (shim PSS + amortized runtime PSS)", "KiB/pod",
               REQUIRED, "reduction", thr)
    bt, bp, _ = per_pod_overhead_bytes(baseline)
    ct, cp, _ = per_pod_overhead_bytes(candidate)
    _compare_values(row, REQUIRED,
                    (None if bt is None else bt / KIB, None if bp is None else bp),
                    (None if ct is None else ct / KIB, None if cp is None else cp),
                    thr, warnings)
    rows.append(row)

    # Loaded (peak) memory from continuous captures (advisory).
    for mid, label, path, div, unit in PEAK_METRICS:
        thr = overrides.get(mid, threshold_pct)
        row = _row(mid, label, unit, ADVISORY, "reduction", thr)
        b = _scaled(number_at(baseline.get("timeseries_stats") or {}, path), div)
        c = _scaled(number_at(candidate.get("timeseries_stats") or {}, path), div)
        _compare_values(row, ADVISORY, b, c, thr, warnings)
        rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# Hardware / environment / workload parity
# ---------------------------------------------------------------------------


def _rel_diff_pct(a: float, b: float) -> float:
    ref = max(abs(a), abs(b))
    return 0.0 if ref == 0.0 else abs(a - b) / ref * 100.0


def parity_checks(baseline: Dict[str, Any], candidate: Dict[str, Any], tolerance_pct: float
                  ) -> Tuple[List[Dict[str, Any]], List[str], List[str]]:
    """Return (parity rows, warnings, hard errors). Hostnames are never copied."""
    rows: List[Dict[str, Any]] = []
    warnings: List[str] = []
    errors: List[str] = []
    bh = baseline.get("host") or {}
    ch = candidate.get("host") or {}

    def add(kind: str, field: str, b: Any, c: Any, ok: Optional[bool], detail: str, hard: bool = False) -> None:
        status = "MATCH" if ok else ("UNKNOWN" if ok is None else ("MISMATCH_FATAL" if hard else "MISMATCH"))
        rows.append({"kind": kind, "field": field, "baseline_k3s": b, "rustkube": c, "status": status,
                     "detail": detail})
        if ok is None:
            warnings.append(f"{kind} parity: {field} unknown ({detail})")
        elif not ok:
            (errors if hard else warnings).append(f"{kind} parity: {field} mismatch ({detail})")

    # Topology: node count mismatch invalidates "equivalent workload" -> hard error.
    bn, bnp = node_count_of(baseline)
    cn, cnp = node_count_of(candidate)
    if bnp is not None or cnp is not None:
        add("topology", "target.node_count", bn, cn, None, "node_count unreadable", hard=True)
        errors.append("topology parity: target.node_count unreadable")
    else:
        add("topology", "target.node_count", bn, cn, bn == cn, f"k3s={bn} rustkube={cn}", hard=True)
    # A node_count scalar is only a label: both sides must be merged captures of 3 corroborated,
    # distinct node identities before topology parity is accepted (Astra R2 P1-4).
    bd, bdp = distinct_node_identities(baseline)
    cd, cdp = distinct_node_identities(candidate)
    b_ok = bdp is None and bd == EXPECTED_NODE_COUNT
    c_ok = cdp is None and cd == EXPECTED_NODE_COUNT
    add("topology", "distinct_node_identities", bd, cd, b_ok and c_ok,
        f"k3s={bd}{f' ({bdp})' if bdp else ''} rustkube={cd}{f' ({cdp})' if cdp else ''}; "
        f"requires {EXPECTED_NODE_COUNT} corroborated distinct nodes on both sides", hard=True)

    for field in ("arch", "cgroup_version", "kernel"):
        b, c = bh.get(field), ch.get(field)
        if not isinstance(b, str) or not isinstance(c, str):
            add("hardware", f"host.{field}", b if isinstance(b, str) else None,
                c if isinstance(c, str) else None, None, "not recorded on both sides")
        else:
            add("hardware", f"host.{field}", b, c, b == c, f"k3s={b} rustkube={c}")

    for field, unit, div in (("cpu_count", "cpus", 1.0), ("mem_total_bytes", "MiB", float(MIB))):
        b, bp = number_at(bh, (field,))
        c, cp = number_at(ch, (field,))
        if bp is not None or cp is not None:
            add("hardware", f"host.{field}", None if b is None else b / div, None if c is None else c / div,
                None, f"k3s {bp or 'ok'}, rustkube {cp or 'ok'}")
            continue
        bv, cv = (b or 0.0) / div, (c or 0.0) / div
        d = _rel_diff_pct(bv, cv)
        add("hardware", f"host.{field}", round(bv, 3), round(cv, 3), d <= tolerance_pct,
            f"k3s={bv:.0f} {unit} rustkube={cv:.0f} {unit} ({d:.1f}% apart, tolerance {tolerance_pct:.1f}%)")

    # Workload parity: node-local pod count and API request throughput.
    b, bp = number_at(baseline, ("summary", "shim_accounting", "pod_count"))
    c, cp = number_at(candidate, ("summary", "shim_accounting", "pod_count"))
    if bp is not None or cp is not None:
        add("workload", "shim_accounting.pod_count", b, c, None, f"k3s {bp or 'ok'}, rustkube {cp or 'ok'}")
    else:
        d = _rel_diff_pct(b or 0.0, c or 0.0)
        add("workload", "shim_accounting.pod_count", b, c, d <= tolerance_pct,
            f"k3s={b:.0f} rustkube={c:.0f} pods ({d:.1f}% apart)")

    b, bp = number_at(baseline, ("summary", "latency", "api", "all", "rate_per_sec"))
    c, cp = number_at(candidate, ("summary", "latency", "api", "all", "rate_per_sec"))
    if bp is not None or cp is not None:
        add("workload", "latency.api.all.rate_per_sec", b, c, None, f"k3s {bp or 'ok'}, rustkube {cp or 'ok'}")
    else:
        d = _rel_diff_pct(b or 0.0, c or 0.0)
        add("workload", "latency.api.all.rate_per_sec", b, c, d <= tolerance_pct,
            f"k3s={b:.3f} rustkube={c:.3f} req/s ({d:.1f}% apart)")

    b, bp = number_at(baseline, ("capture", "duration_actual_sec"))
    c, cp = number_at(candidate, ("capture", "duration_actual_sec"))
    if bp is None and cp is None:
        d = _rel_diff_pct(b or 0.0, c or 0.0)
        add("environment", "capture.duration_actual_sec", b, c, d <= tolerance_pct,
            f"k3s={b:.0f}s rustkube={c:.0f}s capture window ({d:.1f}% apart)")
    else:
        add("environment", "capture.duration_actual_sec", b, c, None, f"k3s {bp or 'ok'}, rustkube {cp or 'ok'}")

    for field in ("harness_version", "mode"):
        b, c = baseline.get(field), candidate.get(field)
        add("environment", field, b, c, b == c, f"k3s={b} rustkube={c}")

    for role, rep in (("k3s baseline", baseline), ("rustkube", candidate)):
        if (rep.get("capture") or {}).get("interrupted") is True:
            warnings.append(f"environment: {role} capture was interrupted before its requested duration")
        win = (((rep.get("summary") or {}).get("latency") or {}).get("api") or {}).get("window")
        if win == "cumulative_fallback":
            warnings.append(f"environment: {role} API latency fell back to cumulative counters (idle window)")
    bver = (baseline.get("target") or {}).get("version")
    if not (isinstance(bver, str) and "k3s" in bver):
        warnings.append(f"environment: k3s baseline target.version={bver!r} does not name a k3s build")
    return rows, warnings, errors


def throughput_summary(baseline: Dict[str, Any], candidate: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for fam in ("all", "writes", "reads"):
        b, bp = number_at(baseline, ("summary", "latency", "api", fam, "rate_per_sec"))
        c, cp = number_at(candidate, ("summary", "latency", "api", fam, "rate_per_sec"))
        out[f"api_{fam}_rate_per_sec"] = {
            "baseline_k3s": b,
            "rustkube": c,
            "ratio_rustkube_over_k3s": round(c / b, 4) if (b and c is not None and bp is None and cp is None) else None,
        }
    for role, rep in (("baseline_k3s", baseline), ("rustkube", candidate)):
        v, _p = number_at(rep, ("summary", "latency", "api", "error_5xx_count"))
        out.setdefault("api_error_5xx_count", {})[role] = v
    return out


# ---------------------------------------------------------------------------
# Live mode (a): shipped release binary + kubeconfig
# ---------------------------------------------------------------------------


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _run(cmd: Sequence[str], timeout: float) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(list(cmd), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=timeout, check=False)
    except FileNotFoundError:
        return 127, "", "executable not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout:.0f}s"
    return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace")


def inspect_release_binary(bin_dir: str) -> Tuple[Dict[str, Any], List[str]]:
    errors: List[str] = []
    path = pathlib.Path(bin_dir) / SERVER_BINARY_NAME
    info: Dict[str, Any] = {"name": SERVER_BINARY_NAME, "sha256": None, "version_output": None}
    if not path.is_file() or not os.access(path, os.X_OK):
        errors.append(f"--bin-dir does not contain an executable {SERVER_BINARY_NAME}")
        return info, errors
    info["sha256"] = sha256_file(path)
    rc, out, _err = _run([str(path), "--version"], timeout=15.0)
    if rc != 0:
        errors.append(f"{SERVER_BINARY_NAME} --version exited {rc}")
    else:
        info["version_output"] = out.strip().splitlines()[0][:200] if out.strip() else ""
    return info, errors


def kubectl_server_version(kubectl: str, kubeconfig: str) -> Tuple[Optional[Any], Optional[str]]:
    rc, out, _err = _run([kubectl, "--kubeconfig", kubeconfig, "version", "-o", "json",
                          "--request-timeout=15s"], timeout=30.0)
    # kubectl exits non-zero when the server is unreachable but still prints clientVersion.
    try:
        obj = json.loads(out) if out.strip() else None
    except json.JSONDecodeError:
        obj = None
    if obj is None:
        return None, f"kubectl version exited {rc} without JSON output"
    return obj, None


def resolve_local_node_name(kubectl: Optional[str], kubeconfig: Optional[str], *,
                            local_hostname: Optional[str] = None,
                            no_kubectl: bool = False) -> Optional[str]:
    """Derive this host's verified Kubernetes node name matching socket.gethostname().

    Prefers the exact Kubernetes Node metadata.name from `kubectl get nodes -o json` when one
    matches this host via `_same_node`, never accepting any peer/remote node name. Falls back to
    the local OS hostname when node listing is unavailable.
    """
    try:
        hn = (local_hostname if local_hostname is not None else socket.gethostname()).strip()
    except OSError:
        return None
    if not _valid_identity(hn):
        return None
    if kubectl and kubeconfig and not no_kubectl:
        rc, out, _err = _run([kubectl, "--kubeconfig", kubeconfig, "get", "nodes", "-o", "json",
                              "--request-timeout=15s"], timeout=30.0)
        if rc == 0 and out.strip():
            try:
                doc = json.loads(out)
            except json.JSONDecodeError:
                doc = None
            items = doc.get("items") if isinstance(doc, dict) else None
            if isinstance(items, list):
                matches: List[str] = []
                for item in items:
                    meta = item.get("metadata") if isinstance(item, dict) else None
                    nname = meta.get("name") if isinstance(meta, dict) else None
                    if _valid_identity(nname) and _same_node(nname, hn):
                        matches.append(nname)
                if len(matches) == 1:
                    return matches[0]
                if len(matches) > 1:
                    exact = [m for m in matches if _host_key(m) == _host_key(hn)]
                    if len(exact) == 1:
                        return exact[0]
    return hn


def run_live_capture(args: argparse.Namespace, out_path: pathlib.Path, *,
                     kubectl: Optional[str] = None,
                     local_node_name: Optional[str] = None) -> Optional[str]:
    """Capture THIS node only (measure.py defaults: --node-role single, --cluster-nodes 1).

    The 3-node gate is satisfied only by merging this capture with the peers' per-node reports.
    Internally derives and passes `--node-name <verified_local_host>` so a zero-shim node whose
    metrics endpoint omits `kubelet_running_pods` still succeeds via node-scoped `kubectl`.
    """
    if validate_measure_args(args.measure_arg or []):
        return "--measure-arg rejected (not in the tuning allowlist); capture not run"
    no_kubectl = "--no-kubectl" in (args.measure_arg or [])
    try:
        os_host = socket.gethostname().strip()
    except OSError:
        os_host = ""
    if local_node_name is not None:
        if not _valid_identity(local_node_name) or not _valid_identity(os_host) or not _same_node(
            local_node_name, os_host
        ):
            return "verified local node name does not match this host's identity; capture not run"
        verified_node_name = local_node_name
    else:
        verified_node_name = resolve_local_node_name(
            kubectl, args.kubeconfig, local_hostname=os_host, no_kubectl=no_kubectl
        )
    if not verified_node_name:
        return "cannot determine verified local node identity; capture not run"
    # Allowlisted tuning tokens first, harness-owned flags last (argparse: last one wins).
    cmd: List[str] = [sys.executable, str(args.measure_py), *(args.measure_arg or [])]
    cmd += [
        "--target", "rustkube",
        "--kubeconfig", args.kubeconfig,
        "--node-name", verified_node_name,
        "--duration", args.duration,
        "--interval", args.interval,
        "--no-samples-file",
        "-o", str(out_path),
    ]
    if kubectl:
        cmd += ["--kubectl-bin", kubectl]
    timeout = max(60.0, measure.parse_duration(args.duration) + 600.0)
    rc, _out, _err = _run(cmd, timeout=timeout)
    if rc != 0:
        return f"measure.py capture exited {rc}"
    if not out_path.is_file():
        return "measure.py capture produced no report"
    return None


# ---------------------------------------------------------------------------
# Redaction & JSON output
# ---------------------------------------------------------------------------


def _hostnames(*reports: Any) -> List[str]:
    names: List[str] = []
    for rep in reports:
        if not isinstance(rep, dict):
            continue
        host = rep.get("host")
        hn = host.get("hostname") if isinstance(host, dict) else None
        if isinstance(hn, str):
            names.extend(x for x in hn.split(",") if x and x != "?")
        for n in rep.get("merged_nodes") or []:
            if isinstance(n, str) and n:
                names.append(n)
        for n in rep.get("invalid_merged_nodes") or []:
            if isinstance(n, str) and n:
                names.append(n)
        summary = rep.get("summary") if isinstance(rep.get("summary"), dict) else {}
        shim = summary.get("shim_accounting") if isinstance(summary.get("shim_accounting"), dict) else {}
        scoped = [shim.get("pod_count_node_name")] + list(shim.get("node_pod_count_node_names") or [])
        names.extend(n for n in scoped if isinstance(n, str) and n and n != "?")
    # longest first so substrings never leave a partial name behind
    return sorted(set(names), key=len, reverse=True)


def redact(obj: Any, names: Sequence[str], secrets: Sequence[str] = ()) -> Any:
    if isinstance(obj, dict):
        return {k: redact(v, names, secrets) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v, names, secrets) for v in obj]
    if isinstance(obj, str):
        s = obj
        for sec in secrets:
            if sec:
                s = s.replace(sec, "<redacted>")
        for n in names:
            s = re.sub(re.escape(n), "<redacted-host>", s)
        return s
    if isinstance(obj, float) and (math.isnan(obj) or math.isinf(obj)):
        return None
    return obj


def write_report(path: pathlib.Path, report: Dict[str, Any]) -> None:
    """Atomic strict-JSON write (NaN/Infinity can never reach the artifact)."""
    payload = json.dumps(report, indent=2, allow_nan=False) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def harness_side_by_side(baseline: Dict[str, Any], candidate: Dict[str, Any]) -> Dict[str, Any]:
    """Embed measure.diff_reports (the Phase-0 harness diff) minus host identity."""
    try:
        diff = measure.diff_reports(baseline, candidate, allow_skips=False)
    except Exception as exc:  # harness raised on malformed input: record, verdict already FAIL-able
        return {"error": f"measure.diff_reports failed: {type(exc).__name__}"}
    for side in ("base", "candidate"):
        if isinstance(diff.get(side), dict):
            diff[side].pop("host", None)
    return {
        "metrics": diff.get("metrics"),
        "budget_gates": diff.get("budget_gates"),
        "base": diff.get("base"),
        "candidate": diff.get("candidate"),
    }


# ---------------------------------------------------------------------------
# Main comparison
# ---------------------------------------------------------------------------


def compare(baseline: Any, candidate: Any, identity: Dict[str, Any], *,
            threshold_pct: float = DEFAULT_REGRESSION_THRESHOLD_PCT,
            overrides: Optional[Dict[str, float]] = None,
            tolerance_pct: float = DEFAULT_PARITY_TOLERANCE_PCT,
            min_samples: int = DEFAULT_MIN_LATENCY_SAMPLES,
            fail_on_parity_warnings: bool = False,
            mode: str = "report",
            binary: Optional[Dict[str, Any]] = None,
            extra_errors: Sequence[str] = ()) -> Dict[str, Any]:
    errors: List[str] = list(extra_errors)
    warnings: List[str] = []
    errors.extend(validate_report(baseline, "k3s baseline", "k3s"))
    errors.extend(validate_report(candidate, "rustkube", "rustkube"))
    if not identity.get("verified"):
        errors.append(f"rustkube identity unverified: {identity.get('detail')}")

    structural_ok = isinstance(baseline, dict) and isinstance(candidate, dict) and all(
        isinstance(r.get(k), dict) for r in (baseline, candidate) for k in ("target", "host", "capture", "summary")
    )

    gates: List[Dict[str, Any]] = []
    metrics: List[Dict[str, Any]] = []
    parity: List[Dict[str, Any]] = []
    throughput: Dict[str, Any] = {}
    side_by_side: Dict[str, Any] = {}
    if structural_ok:
        gates = evaluate_exit_criteria(candidate, min_samples)
        metrics = compare_metrics(baseline, candidate, threshold_pct, overrides or {}, min_samples, warnings)
        parity, pwarn, perr = parity_checks(baseline, candidate, tolerance_pct)
        warnings.extend(pwarn)
        errors.extend(perr)
        throughput = throughput_summary(baseline, candidate)
        side_by_side = harness_side_by_side(baseline, candidate)
    else:
        gates = [_gate(gid, text, "FAIL", None, 0.0, "n/a", "", "inputs unusable; see errors")
                 for gid, text in EXIT_CRITERIA]

    failed_gates = [g["id"] for g in gates if g["status"] != "PASS"]
    failed_metrics = [m["id"] for m in metrics if m["status"] == "FAIL"]
    if fail_on_parity_warnings and warnings:
        errors.append(f"--fail-on-parity-warnings: {len(warnings)} parity warning(s)")
    passed = not errors and not failed_gates and not failed_metrics and len(gates) == len(EXIT_CRITERIA)

    report: Dict[str, Any] = {
        "schema_version": COMPARISON_SCHEMA_VERSION,
        "type": COMPARISON_TYPE,
        "graph_node": GRAPH_NODE_ID,
        "generated_at_utc": measure.utc_now_iso(),
        "verdict": "PASS" if passed else "FAIL",
        "mode": mode,
        "harness": {
            "baseline_schema_version": measure.SCHEMA_VERSION,
            "harness_version": measure.HARNESS_VERSION,
        },
        "baseline_k3s": _provenance(baseline),
        "rustkube": dict(_provenance(candidate), identity=identity, binary=binary),
        "settings": {
            "regression_threshold_pct": threshold_pct,
            "metric_threshold_overrides": dict(sorted((overrides or {}).items())),
            "parity_tolerance_pct": tolerance_pct,
            "min_latency_samples": min_samples,
            "fail_on_parity_warnings": fail_on_parity_warnings,
        },
        "exit_criteria": gates,
        "metrics": metrics,
        "throughput": throughput,
        "parity": parity,
        "harness_side_by_side": side_by_side,
        "summary": {
            "failed_exit_criteria": failed_gates,
            "failed_metrics": failed_metrics,
            "error_count": len(errors),
            "warning_count": len(warnings),
        },
        "errors": errors,
        "warnings": warnings,
    }
    return redact(report, _hostnames(baseline, candidate))


def _provenance(rep: Any) -> Dict[str, Any]:
    if not isinstance(rep, dict):
        return {}
    t = rep.get("target") if isinstance(rep.get("target"), dict) else {}
    c = rep.get("capture") if isinstance(rep.get("capture"), dict) else {}
    return {
        "detected": t.get("detected"),
        "version": t.get("version"),
        "node_count": t.get("node_count"),
        "node_role": t.get("node_role"),
        "mode": rep.get("mode"),
        "captured_at_utc": rep.get("captured_at_utc"),
        "capture_duration_actual_sec": c.get("duration_actual_sec"),
        "capture_sample_count": c.get("sample_count"),
        "distinct_node_identities": distinct_node_identities(rep)[0],
    }


def format_text(report: Dict[str, Any]) -> str:
    lines = [f"test-bench-vs-k3s-baseline: {report['verdict']} (mode={report['mode']})"]
    for g in report["exit_criteria"]:
        lines.append(f"  [{g['status']}] {g['criterion']}: {g['detail']}")
    for m in report["metrics"]:
        ratio = m["ratio_k3s_over_rustkube"]
        lines.append(
            f"  [{m['status']}] {m['id']}: k3s={m['baseline_k3s']} rustkube={m['rustkube']} {m['unit']}"
            + (f" ({ratio}x {m['ratio_kind']})" if ratio is not None else "")
        )
    for e in report["errors"]:
        lines.append(f"  ERROR: {e}")
    for w in report["warnings"]:
        lines.append(f"  WARN: {w}")
    return "\n".join(lines) + "\n"


def _parse_override(spec: str) -> Tuple[str, float]:
    if "=" not in spec:
        raise argparse.ArgumentTypeError("expected METRIC_ID=PCT")
    mid, pct = spec.split("=", 1)
    known = {m[0] for m in COMPARE_METRICS} | {m[0] for m in PEAK_METRICS} | {PER_POD_METRIC_ID}
    if mid not in known:
        raise argparse.ArgumentTypeError(f"unknown metric id {mid!r}")
    return mid, _nonneg_float(pct)


def _nonneg_float(s: str) -> float:
    try:
        v = float(s)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {s!r}") from None
    if math.isnan(v) or math.isinf(v) or v < 0.0:
        raise argparse.ArgumentTypeError(f"must be finite and >= 0: {s!r}")
    return v


def _pos_int(s: str) -> int:
    try:
        v = int(s)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {s!r}") from None
    if v < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return v


def build_parser() -> argparse.ArgumentParser:
    # Never derive help text from __doc__: `python3 -OO` strips docstrings.
    p = argparse.ArgumentParser(prog="compare_baseline.py", description=DESCRIPTION)
    p.add_argument("--baseline-report", required=True,
                   help="Recorded K3s baseline report (tools/baseline-harness schema_version 1).")
    src = p.add_argument_group("RustKube source (choose report mode OR live mode)")
    src.add_argument("--rustkube-report",
                     help="Report mode: ONE per-node RustKube measure.py capture (diagnostic only: cannot satisfy "
                          "the 3-node gate; pre-merged merged_cluster reports are rejected).")
    src.add_argument("--rustkube-node-report", action="append", default=[],
                     help="Per-node RustKube capture (repeat per node; each validated, then merged via "
                          "measure.merge_node_reports). Live mode: the PEER nodes' captures merged with this "
                          "host's live capture.")
    src.add_argument("--server-version-json",
                     help="Report mode: `kubectl version -o json` output or raw /version body of the RustKube server.")
    src.add_argument("--bin-dir", help="Live mode: directory containing the shipped release rustkube-server-single.")
    src.add_argument("--kubeconfig", help="Live mode: kubeconfig for the running RustKube cluster.")
    src.add_argument("--kubectl", default=None, help="Live mode: kubectl binary (default: PATH, then --bin-dir).")
    src.add_argument("--measure-py", type=pathlib.Path, default=DEFAULT_MEASURE_PY,
                     help="Live mode: baseline-harness measure.py to run (default: the in-repo harness).")
    src.add_argument("--measure-arg", action="append", default=[],
                     help="Live mode: allowlisted measure.py tuning token, e.g. --measure-arg=--metrics-url=URL "
                          "(allowed: " + ", ".join(sorted(MEASURE_ARG_VALUE_FLAGS | MEASURE_ARG_BOOL_FLAGS))
                          + "); never echoed.")
    src.add_argument("--duration", default="0", help="Live mode: measure.py --duration (default single-shot).")
    src.add_argument("--interval", default="60s", help="Live mode: measure.py --interval.")
    p.add_argument("--regression-threshold-pct", type=_nonneg_float, default=DEFAULT_REGRESSION_THRESHOLD_PCT,
                   help="Max allowed RustKube regression vs K3s per metric (default 10%%).")
    p.add_argument("--metric-threshold", action="append", default=[], type=_parse_override,
                   help="Per-metric override METRIC_ID=PCT.")
    p.add_argument("--parity-tolerance-pct", type=_nonneg_float, default=DEFAULT_PARITY_TOLERANCE_PCT,
                   help="Hardware/workload parity tolerance before warning (default 10%%).")
    p.add_argument("--min-latency-samples", type=_pos_int, default=DEFAULT_MIN_LATENCY_SAMPLES,
                   help="Minimum histogram observations per latency family (default 1).")
    p.add_argument("--fail-on-parity-warnings", action="store_true",
                   help="Treat any hardware/environment/workload parity warning as FAIL.")
    p.add_argument("--report-out", help="Write the JSON comparison report here.")
    p.add_argument("--quiet", action="store_true", help="Do not print the text summary.")
    return p


def _secret_tokens(args: argparse.Namespace) -> List[str]:
    """Values that must never surface in output (URLs, token/cert paths, kubeconfig path)."""
    out: List[str] = []
    for tok in list(args.measure_arg or []) + ([args.kubeconfig] if args.kubeconfig else []):
        val = tok.split("=", 1)[1] if (tok.startswith("--") and "=" in tok) else tok
        if not val.startswith("--") and len(val) >= 8:
            out.append(val)
    return sorted(set(out), key=len, reverse=True)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    live_mode = bool(args.bin_dir or args.kubeconfig)
    report_mode = not live_mode and bool(args.rustkube_report or args.rustkube_node_report)
    if live_mode and args.rustkube_report:
        parser.error("choose report mode (--rustkube-report/--rustkube-node-report) OR live mode "
                     "(--bin-dir/--kubeconfig + peer --rustkube-node-report), not both")
    if not report_mode and not live_mode:
        parser.error("no RustKube source: pass --rustkube-node-report x N, --rustkube-report, "
                     "or --bin-dir + --kubeconfig")
    if args.rustkube_report and args.rustkube_node_report:
        parser.error("--rustkube-report and --rustkube-node-report are mutually exclusive")
    if live_mode and not (args.bin_dir and args.kubeconfig):
        parser.error("live mode needs both --bin-dir and --kubeconfig")
    if report_mode and not args.server_version_json:
        parser.error("report mode needs --server-version-json (RustKube identity proof)")
    if args.measure_arg and not live_mode:
        parser.error("--measure-arg is live-mode only")
    bad_measure_args = validate_measure_args(args.measure_arg)
    if bad_measure_args:
        parser.error("; ".join(bad_measure_args))

    errors: List[str] = []
    baseline: Any = None
    candidate: Any = None
    identity: Dict[str, Any] = verify_rustkube_identity(None)
    binary: Optional[Dict[str, Any]] = None
    local_node_name: Optional[str] = None
    try:
        baseline = load_json(args.baseline_report, "--baseline-report")
    except InputError as exc:
        errors.append(str(exc))

    nodes: List[Any] = []
    for i, path in enumerate(args.rustkube_node_report):
        try:
            nodes.append(load_json(path, f"--rustkube-node-report[{i}]"))
        except InputError as exc:
            errors.append(str(exc))

    if report_mode:
        try:
            identity = verify_rustkube_identity(load_json(args.server_version_json, "--server-version-json"))
        except InputError as exc:
            errors.append(str(exc))
        if args.rustkube_report:
            try:
                candidate = load_json(args.rustkube_report, "--rustkube-report")
            except InputError as exc:
                errors.append(str(exc))
            if isinstance(candidate, dict) and candidate.get("mode") == "merged_cluster":
                errors.append("--rustkube-report: pre-merged merged_cluster report rejected (merging hides "
                              "per-node gaps); pass each node's capture via --rustkube-node-report")
        elif not errors:
            candidate, merr = merge_validated_nodes(nodes, args.min_latency_samples)
            errors.extend(merr)
    else:
        binary, berr = inspect_release_binary(args.bin_dir)
        errors.extend(berr)
        shipped_kubectl = pathlib.Path(args.bin_dir) / "kubectl"
        kubectl = args.kubectl or (
            str(shipped_kubectl) if os.access(shipped_kubectl, os.X_OK) else (shutil.which("kubectl") or "kubectl"))
        if not os.path.isfile(args.kubeconfig):
            errors.append("--kubeconfig: file not found")
        else:
            vobj, verr = kubectl_server_version(kubectl, args.kubeconfig)
            if verr:
                errors.append(verr)
            identity = verify_rustkube_identity(vobj)
        # Never benchmark something that is not a verified RustKube release binary.
        if not errors and identity.get("verified"):
            local_node_name = resolve_local_node_name(
                kubectl, args.kubeconfig, no_kubectl=("--no-kubectl" in (args.measure_arg or []))
            )
            with tempfile.TemporaryDirectory(prefix="rk-bench-") as tmp:
                out = pathlib.Path(tmp) / "rustkube-capture.json"
                cerr = run_live_capture(args, out, kubectl=kubectl, local_node_name=local_node_name)
                if cerr:
                    errors.append(cerr)
                else:
                    try:
                        local = load_json(str(out), "measure.py capture")
                    except InputError as exc:
                        errors.append(str(exc))
                    else:
                        nodes.insert(0, local)
                        candidate, merr = merge_validated_nodes(nodes, args.min_latency_samples)
                        errors.extend(merr)

    report = compare(
        baseline, candidate, identity,
        threshold_pct=args.regression_threshold_pct,
        overrides=dict(args.metric_threshold),
        tolerance_pct=args.parity_tolerance_pct,
        min_samples=args.min_latency_samples,
        fail_on_parity_warnings=args.fail_on_parity_warnings,
        mode="report" if report_mode else "live",
        binary=binary,
        extra_errors=errors,
    )
    # Unmerged node hostnames (local capture + peers, e.g. after a per-node validation failure) are
    # redacted too.
    redact_names = list(_hostnames(*nodes))
    if local_node_name and local_node_name not in redact_names:
        redact_names.append(local_node_name)
        redact_names.sort(key=len, reverse=True)
    report = redact(report, redact_names, secrets=_secret_tokens(args))
    if args.report_out:
        write_report(pathlib.Path(args.report_out), report)
    if not args.quiet:
        sys.stdout.write(format_text(report))
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
