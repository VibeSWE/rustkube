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

Astra R4: the archived Phase-0 K3s baseline (merged before per-node provenance existed) is accepted
only through its per-node captures (`--baseline-node-report` x 3, each validated then re-merged in-repo;
an archived merged `--baseline-report` passed alongside must match that re-merge); every report must
carry a real delta observation window with positive interval rates for each API latency family (per
node on merged reports, via `latency.api.node_coverage`), and the write-latency SLO additionally needs
equivalent positive write throughput on both sides; core RSS must be >= core PSS and equal its included
`by_role` RSS; live capture runs in an owned process group (SIGINT/SIGTERM/timeout always kill and reap
it) inside an identity-pinned private directory; and every input/validation error is published as an
atomic FAIL report that never echoes input paths.

Astra R5: merged per-pod overhead is the worst node's PAIRED per-interval ratio (recomputed from
`shim_accounting.node_per_pod`; never summed runtime PSS / summed final pod count); archive corroboration
covers the per-family `rate_per_sec`; a merged report's rate/count must equal the sum of its own per-node
coverage; a missing `pod_count_node_name` is never reconstructed from the hostname (archived captures
qualify only with a local `shim_process_count` pod count); SIGINT/SIGTERM are deferred by a Python-level
guard (never blocked in the OS mask children inherit) for the whole `main()`, the child's group is signalled
only while its unreaped leader pins the PGID, and one commit boundary (durable publish incl. directory
fsync) decides verdict and exit status; capture cleanup stays descriptor-pinned through a verified rmdir;
a `--report-out` followed by another flag is never a report path; provenance fields are strictly typed and
redaction covers dict keys.

Astra R6: a capture's per-pod summary must BE its recorded paired per-interval median
(`timeseries_stats.<field>.p50`; continuous captures without one are rejected); a merged report's
`rate_per_sec` must equal the 4-decimal rounded sum of its per-node coverage rates and that recomputed sum
drives workload parity; every merged p50/p95/p99 must equal the worst node's; report redaction is
schema-aware (fixed keys and stable ids are never rewritten, values are; keys only inside dynamic maps);
the side-by-side provenance is strictly typed.

`--measure-arg` is restricted to `MEASURE_ARG_VALUE_FLAGS` / `MEASURE_ARG_BOOL_FLAGS`
(metrics/probe tuning only); mode, target, identity, pod-count/node-scope, process-discovery
and output flags of measure.py are harness-owned and rejected as usage errors.

Exit criteria (verbatim from `docs/build-graph/graph.yaml`, see `EXIT_CRITERIA`):
  * `3-node PSS <= 384 MiB hard gate`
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
import secrets
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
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
    ("bench_3node_pss_hard_gate", "3-node PSS <= 384 MiB hard gate"),
    ("bench_api_write_p95_normal", "API p95 write <= 50 ms normal"),
    ("bench_per_pod_overhead", "per-pod overhead < 1 MiB"),
)

EXPECTED_NODE_COUNT = 3
PSS_3NODE_LIMIT_MIB = 384.0
API_WRITE_P95_LIMIT_MS = 50.0
PER_POD_OVERHEAD_LIMIT_BYTES = float(MIB)

DEFAULT_REGRESSION_THRESHOLD_PCT = 10.0
DEFAULT_PARITY_TOLERANCE_PCT = 10.0
DEFAULT_THROUGHPUT_TOLERANCE_PCT = 10.0
DEFAULT_MIN_LATENCY_SAMPLES = 1

# Astra R4 P1-2/P1-3: latency must come from requests observed inside the capture window. measure.py
# labels lifetime-counter quantiles "cumulative" / "cumulative_fallback" (interval rates forced to 0);
# those never count as observations. Merged reports are judged per node via `latency.api.node_coverage`.
OBSERVED_API_WINDOWS = frozenset({"delta", "delta_window"})
REQUIRED_LATENCY_FAMILIES = ("all", "writes", "reads")
LATENCY_PERCENTILE_FIELDS = ("p50_ms", "p95_ms", "p99_ms")

# Astra R4 P1-1: summary fields an archived merged baseline must share with the in-repo re-merge of
# the per-node captures it was built from (pure sums / worst-node maxima in every harness version).
# Astra R5 P1-2: the summed per-family interval throughput (`rate_per_sec`) is corroborated too, so an
# archive cannot claim a 100x heavier write workload than its own per-node captures observed.
ARCHIVED_MERGE_CORROBORATED_PATHS: Tuple[Tuple[str, ...], ...] = (
    ("target", "node_count"),
    ("capture", "sample_count"),
    ("summary", "memory_process", "process_count"),
    ("summary", "memory_process", "total_plumbing_pss_bytes"),
    ("summary", "memory_process", "total_plumbing_rss_bytes"),
    ("summary", "memory_process", "total_plumbing_excl_dns_pss_bytes"),
    ("summary", "memory_process", "total_plumbing_excl_dns_rss_bytes"),
    ("summary", "shim_accounting", "pod_count"),
    ("summary", "shim_accounting", "shim_process_count"),
    ("summary", "shim_accounting", "shim_total_pss_bytes"),
    ("summary", "shim_accounting", "runtime_daemon_pss_bytes"),
    ("summary", "shim_accounting", "runtime_daemon_process_count"),
) + tuple(
    ("summary", "memory_process", "by_role", r, f)
    for r in ("control_plane", "runtime_daemon", "pod_shim", "dns", "aux_system", "other")
    for f in ("count", "pss_bytes", "rss_bytes")
) + tuple(
    ("summary", "latency", "api", fam, f)
    for fam in ("all", "writes", "reads")
    for f in ("p50_ms", "p95_ms", "p99_ms", "count", "rate_per_sec")
)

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
    # Like for like (rc17 bench tail investigation): committed mutations only on BOTH sides
    # (measure.ETCD_MUTATION_OPS). The all-operation latency.etcd mixes K3s's etcd reads with RustKube's
    # commit-only histogram, so it is not compared. ADVISORY like every row of that tier: a side without the
    # value is SKIPped, but a measured regression on both sides still FAILs the verdict.
    ("etcd_p50_ms", "etcd/store mutation latency p50 (create/update/delete/txn)",
     ("latency", "etcd_mutations", "p50_ms"), 1.0, "ms", ADVISORY, ("latency", "etcd_mutations", "count"), "speedup"),
    ("etcd_p95_ms", "etcd/store mutation latency p95 (create/update/delete/txn)",
     ("latency", "etcd_mutations", "p95_ms"), 1.0, "ms", ADVISORY, ("latency", "etcd_mutations", "count"), "speedup"),
    ("etcd_p99_ms", "etcd/store mutation latency p99 (create/update/delete/txn)",
     ("latency", "etcd_mutations", "p99_ms"), 1.0, "ms", ADVISORY, ("latency", "etcd_mutations", "count"), "speedup"),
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
    """Load one input report. Errors name only the sanitized input role/index (`what`), never the raw
    path: an input path may embed a node hostname that is not in the redaction set (Astra R4 P1-10)."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh, parse_constant=_reject_constant)
    except FileNotFoundError:
        raise InputError(f"{what}: file not found") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(f"{what}: unreadable ({type(exc).__name__})") from None
    except json.JSONDecodeError as exc:
        raise InputError(f"{what}: invalid JSON at line {exc.lineno} col {exc.colno}") from None


def _str_or_none(val: Any) -> bool:
    return val is None or isinstance(val, str)


def _as_list(val: Any) -> List[Any]:
    return list(val) if isinstance(val, list) else []


def api_observation_problems(api: Any, min_samples: int) -> List[str]:
    """Problems with ONE node's API latency observation window (Astra R4 P1-2).

    Requires `available`, a delta window (never lifetime `cumulative`/`cumulative_fallback` counters),
    and for every required family >= `min_samples` observations, finite percentiles and a positive
    measured interval rate.
    """
    if not (isinstance(api, dict) and api.get("available") is True):
        return ["latency.api unavailable"]
    problems: List[str] = []
    window = api.get("window")
    if not isinstance(window, str) or window not in OBSERVED_API_WINDOWS:
        problems.append(f"latency.api.window={window if isinstance(window, str) else type(window).__name__!r} "
                        "is not an observed delta window (lifetime/cumulative-fallback counters are not "
                        "observations of the capture)")
    for fam in REQUIRED_LATENCY_FAMILIES:
        cnt, cp = count_at(api, (fam, "count"))
        if cp is not None:
            problems.append(f"latency.api.{fam}.count {cp}")
        elif (cnt or 0) < min_samples:
            problems.append(f"latency.api.{fam}.count {cnt} < {min_samples} (zero-sample)")
        rate, rp = number_at(api, (fam, "rate_per_sec"))
        if rp is not None:
            problems.append(f"latency.api.{fam}.rate_per_sec {rp}")
        elif not rate:
            problems.append(f"latency.api.{fam}.rate_per_sec == 0 (no throughput observed in the window)")
        for pf in LATENCY_PERCENTILE_FIELDS:
            _v, pp = number_at(api, (fam, pf))
            if pp is not None:
                problems.append(f"latency.api.{fam}.{pf} {pp}")
    return problems


def latency_observation_problems(report: Any, min_samples: int) -> List[str]:
    """Observation-window problems of a whole report; merged reports need per-node coverage of every
    required latency family on EVERY merged node (Astra R4 P1-3)."""
    summary = report.get("summary") if isinstance(report, dict) else None
    lat = summary.get("latency") if isinstance(summary, dict) else None
    api = lat.get("api") if isinstance(lat, dict) else None
    if not isinstance(report, dict) or report.get("mode") != "merged_cluster":
        return api_observation_problems(api, min_samples)
    if not (isinstance(api, dict) and api.get("available") is True):
        return ["latency.api unavailable"]
    cov = api.get("node_coverage")
    names = report.get("merged_nodes")
    if not isinstance(cov, list) or not cov or not isinstance(names, list) or len(cov) != len(names):
        return ["latency.api.node_coverage missing or not one entry per merged node (per-node latency "
                "coverage is required on merged reports; re-merge the per-node captures with the in-repo "
                "harness)"]
    problems: List[str] = []
    for i, entry in enumerate(cov):
        if not isinstance(entry, dict) or entry.get("node_index") != i:
            problems.append(f"merged node #{i}: latency.api.node_coverage entry malformed")
            continue
        problems.extend(f"merged node #{i}: {p}" for p in api_observation_problems(entry, min_samples))
    if not problems:
        problems.extend(merged_coverage_consistency_problems(api, cov))
    return problems


# Astra R6 P1-3: measure.merge_node_reports writes a merged `rate_per_sec` as `round(sum of node rates, 4)`;
# the merged summary must equal exactly that 4-decimal rounded sum (no additive tolerance: 0.0003/s of
# observed node throughput is never accepted as a 0.0004/s workload).
MERGED_RATE_DECIMALS = 4
# Astra R6 P1-4: merged p50/p95/p99 are `round(max over nodes, 3)` (worst node).
MERGED_PERCENTILE_DECIMALS = 3


def merged_coverage_consistency_problems(api: Dict[str, Any], cov: Sequence[Any]) -> List[str]:
    """A merged summary must be the aggregate of its own per-node coverage (Astra R5 P1-3, R6 P1-3/P1-4): per
    family the merged `count` equals the sum of the node counts, the merged `rate_per_sec` equals the
    4-decimal rounded sum of the node rates, and EVERY merged percentile (p50/p95/p99) equals the worst
    node's (max) percentile. A pre-merged report claiming 2.1 writes/s over nodes that each observed 7
    writes/s, or a 35 ms write p95 over nodes that observed at most 24.6 ms, contradicts itself and is
    rejected instead of being compared."""
    problems: List[str] = []
    for fam in REQUIRED_LATENCY_FAMILIES:
        m_rate, mrp = number_at(api, (fam, "rate_per_sec"))
        m_cnt, mcp = count_at(api, (fam, "count"))
        node_rates = [number_at(e, (fam, "rate_per_sec")) for e in cov]
        node_cnts = [count_at(e, (fam, "count")) for e in cov]
        if mrp is not None or any(p is not None for _v, p in node_rates):
            problems.append(f"latency.api.{fam}.rate_per_sec unusable on the merged summary or a node coverage entry")
        else:
            total = round(sum(v or 0.0 for v, _p in node_rates), MERGED_RATE_DECIMALS)
            if round(m_rate or 0.0, MERGED_RATE_DECIMALS) != total:
                problems.append(f"latency.api.{fam}.rate_per_sec ({m_rate or 0.0:.4f}/s) contradicts the 4-decimal "
                                f"rounded sum of its per-node coverage rates ({total:.4f}/s)")
        if mcp is not None or any(p is not None for _v, p in node_cnts):
            problems.append(f"latency.api.{fam}.count unusable on the merged summary or a node coverage entry")
        elif (m_cnt or 0) != sum(v or 0 for v, _p in node_cnts):
            problems.append(f"latency.api.{fam}.count ({m_cnt}) contradicts the sum of its per-node coverage counts "
                            f"({sum(v or 0 for v, _p in node_cnts)})")
        for pf in LATENCY_PERCENTILE_FIELDS:
            m_pct, mpp = number_at(api, (fam, pf))
            node_pcts = [number_at(e, (fam, pf)) for e in cov]
            if mpp is not None or any(p is not None for _v, p in node_pcts):
                problems.append(f"latency.api.{fam}.{pf} unusable on the merged summary or a node coverage entry")
                continue
            worst = round(max(v or 0.0 for v, _p in node_pcts), MERGED_PERCENTILE_DECIMALS)
            if round(m_pct or 0.0, MERGED_PERCENTILE_DECIMALS) != worst:
                problems.append(f"latency.api.{fam}.{pf} ({m_pct or 0.0:.3f} ms) contradicts the worst-node {pf} of "
                                f"its per-node coverage ({worst:.3f} ms)")
    return problems


def api_family_rate(report: Any, fam: str) -> Tuple[Optional[float], Optional[str]]:
    """Measured interval throughput of one API latency family (Astra R6 P1-3).

    A merged report's rate is RECOMPUTED as the 4-decimal rounded sum of its own per-node coverage rates
    (never the merged summary scalar), so workload parity and the write-throughput equivalence are always
    judged on what the nodes observed; a single-node capture uses its own summary rate."""
    if isinstance(report, dict) and report.get("mode") == "merged_cluster":
        cov = _get_path(report, ("summary", "latency", "api", "node_coverage"))[1]
        if not isinstance(cov, list) or not cov:
            return None, "missing"
        rates = [number_at(e, (fam, "rate_per_sec")) for e in cov]
        for _v, p in rates:
            if p is not None:
                return None, p
        return round(sum(v or 0.0 for v, _p in rates), MERGED_RATE_DECIMALS), None
    return number_at(report, ("summary", "latency", "api", fam, "rate_per_sec"))


def core_rss_problems(mem: Any) -> List[str]:
    """Core RSS consistency (Astra R4 P1-4): `total_plumbing_excl_dns_rss_bytes` must be present, never 0
    while core PSS is positive, >= core PSS, and equal the sum of its included (non-DNS/aux) by_role RSS."""
    if not isinstance(mem, dict):
        return []
    problems: List[str] = []
    rss, rp = number_at(mem, ("total_plumbing_excl_dns_rss_bytes",))
    pss, pp = number_at(mem, ("total_plumbing_excl_dns_pss_bytes",))
    if rp is not None:
        return [f"memory_process.total_plumbing_excl_dns_rss_bytes {rp}"]
    rss_v = rss or 0.0
    if pp is None and rss_v + 0.5 < (pss or 0.0):
        problems.append(f"memory_process.total_plumbing_excl_dns_rss_bytes ({rss_v:.0f}) < core PSS "
                        f"({pss or 0.0:.0f}): RSS can never be below PSS"
                        + (" (zero RSS alongside positive PSS: RSS not captured)" if not rss_v else ""))
    by_role = mem.get("by_role")
    if not isinstance(by_role, dict):
        return problems + ["memory_process.by_role missing"]
    included = 0.0
    for r, entry in sorted(by_role.items()):
        v, p = number_at(entry, ("rss_bytes",))
        if p is not None:
            problems.append(f"memory_process.by_role.{r}.rss_bytes {p}")
        else:
            included += 0.0 if r in EXCLUDED_CORE_ROLES else (v or 0.0)
    if abs(rss_v - included) > 0.5:
        problems.append(f"memory_process.total_plumbing_excl_dns_rss_bytes ({rss_v:.0f}) != sum of included "
                        f"by_role RSS ({included:.0f}): core RSS inconsistent with its process roles")
    return problems


# Published provenance fields (`_provenance`) and their strict types (Astra R5 P1-9): an object/array/
# number/bool where a string belongs is a validation error, never copied into the published report.
PROVENANCE_STR_FIELDS: Tuple[Tuple[str, ...], ...] = (
    ("target", "version"),
    ("target", "node_role"),
    ("mode",),
    ("captured_at_utc",),
)
PROVENANCE_NUMBER_FIELDS: Tuple[Tuple[str, ...], ...] = (
    ("capture", "duration_actual_sec"),
)


def _nonempty_str(val: Any) -> bool:
    return isinstance(val, str) and bool(val.strip())


def provenance_problems(report: Dict[str, Any]) -> List[str]:
    """Strict type checks of every provenance field the comparison publishes (Astra R5 P1-9)."""
    problems: List[str] = []
    for path in PROVENANCE_STR_FIELDS:
        present, raw = _get_path(report, path)
        if not present or not _nonempty_str(raw):
            problems.append(f"{'.'.join(path)} must be a non-empty string (got "
                            f"{'missing' if not present else type(raw).__name__})")
    for path in PROVENANCE_NUMBER_FIELDS:
        _v, problem = number_at(report, path)
        if problem is not None:
            problems.append(f"{'.'.join(path)} {problem}")
    return problems


# Astra R6 P1-1: per-pod shares whose per-interval (memory / that interval's pod count) median measure.py
# records in `timeseries_stats.<field>.p50`; the summary keeps it rounded to 2 decimals, the stats to 3.
PAIRED_PER_POD_FIELDS = ("per_pod_shim_pss_bytes", "per_pod_runtime_amortized_pss_bytes")
PAIRED_MEDIAN_TOL_BYTES = 0.011


def paired_per_pod_problems(report: Any) -> List[str]:
    """A per-node capture's per-pod summary must BE its recorded paired per-interval median (Astra R6 P1-1).

    measure.py sets a continuous capture's `shim_accounting.per_pod_*` to the median of its per-interval
    ratios and records that median as `timeseries_stats.<field>.p50`. A summary that contradicts the
    recorded median (2 MiB/pod median vs an ~89 KiB/pod final-snapshot share) is rejected, and so is a
    continuous capture that never recorded the paired median (older captures kept only the final-snapshot
    share, which pairs averaged memory with one interval's pod count). Single-shot captures are paired by
    construction (one snapshot); a median they do record must agree too. Merged reports are judged from the
    per-node median evidence their merge persisted (`merged_paired_median_problems`, Astra R7 P1)."""
    if not isinstance(report, dict):
        return []
    if report.get("mode") == "merged_cluster":
        return merged_paired_median_problems(report)
    shim = _get_path(report, ("summary", "shim_accounting"))[1]
    pods, pproblem = count_at(shim, ("pod_count",))
    if not isinstance(shim, dict) or pproblem is not None or not pods:
        return []  # no per-pod share to pair (pod-count problems are reported by the pod-accounting checks)
    continuous = report.get("mode") == "continuous"
    ts = report.get("timeseries_stats")
    problems: List[str] = []
    for field in PAIRED_PER_POD_FIELDS:
        val, vproblem = number_at(shim, (field,))
        if vproblem is not None:
            continue  # reported by the pod-accounting checks
        med, mproblem = number_at(ts, (field, "p50"))
        if mproblem is not None:
            if continuous or mproblem != "missing":
                problems.append(f"shim_accounting.{field} has no usable recorded paired per-interval median "
                                f"(timeseries_stats.{field}.p50 {mproblem}): a continuous capture's per-pod share "
                                "must be the median of its per-interval ratios (re-capture with the in-repo harness)")
            continue
        if abs((val or 0.0) - (med or 0.0)) > PAIRED_MEDIAN_TOL_BYTES:
            problems.append(f"shim_accounting.{field} ({val or 0.0:.2f} B/pod) contradicts its recorded paired "
                            f"per-interval median timeseries_stats.{field}.p50 ({med or 0.0:.2f} B/pod)")
    return problems


# Astra R7 P1: a merged archive must prove every node's per-pod share was verified against its capture's
# recorded paired median; an archive that cannot is judged only through its source captures.
MERGED_MEDIAN_SOURCE_HINT = ("supply the per-node source captures via --baseline-node-report (each is "
                             "validated and re-merged in-repo) instead of the archived merged report")


def merged_paired_median_problems(report: Dict[str, Any]) -> List[str]:
    """The paired-median check of `paired_per_pod_problems`, re-run on every node of a merged report from the
    evidence `measure.merge_node_reports` persists in `shim_accounting.node_per_pod[i].paired_median_evidence`
    (Astra R7 P1): the capture mode, each per-pod field's recorded paired per-interval median and how the merge
    verified the share (`paired_by`). A node share must equal its recorded median ("recorded_median"), or come
    from a non-continuous capture that recorded none ("single_snapshot", paired by construction). An archive
    whose merge never persisted that evidence (pre-R8 harness: per-node summary values only, so continuous
    captures without a recorded median were indistinguishable from verified ones) is rejected with a pointer
    to `--baseline-node-report`, never silently accepted. Unusable node shares / malformed entries are left to
    the per-pod gate (`merged_per_pod_overhead`), which fails closed on them."""
    shim = _get_path(report, ("summary", "shim_accounting"))[1]
    entries = shim.get("node_per_pod") if isinstance(shim, dict) else None
    if not isinstance(entries, list):
        return []
    problems: List[str] = []
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue
        pods, pproblem = count_at(entry, ("pod_count",))
        if pproblem is not None or not pods:
            continue
        ev = entry.get("paired_median_evidence")
        mode = ev.get("capture_mode") if isinstance(ev, dict) else None
        if not isinstance(ev, dict) or not _nonempty_str(mode):
            problems.append(f"shim_accounting.node_per_pod #{i} has no recorded per-pod median evidence (merged by "
                            "a harness that never verified each node's paired per-interval median, so its per-pod "
                            f"shares are unproven): {MERGED_MEDIAN_SOURCE_HINT}")
            continue
        for field in PAIRED_PER_POD_FIELDS:
            node_val, vproblem = number_at(entry, (field,))
            if vproblem is not None:
                continue
            fev = ev.get(field)
            paired_by = fev.get("paired_by") if isinstance(fev, dict) else None
            node_med, mproblem = number_at(fev, ("recorded_p50",))
            where = f"shim_accounting.node_per_pod #{i} {field}"
            if paired_by == "recorded_median" and mproblem is None:
                if abs((node_val or 0.0) - (node_med or 0.0)) > PAIRED_MEDIAN_TOL_BYTES:
                    problems.append(f"{where} ({node_val or 0.0:.2f} B/pod) contradicts its recorded paired "
                                    f"per-interval median paired_median_evidence.{field}.recorded_p50 "
                                    f"({node_med or 0.0:.2f} B/pod)")
            elif paired_by == "single_snapshot" and mode != "continuous" and mproblem == "null":
                continue
            else:
                problems.append(f"{where} has no usable recorded paired per-interval median (capture_mode={mode!r}, "
                                f"paired_by={paired_by!r}, recorded_p50 {mproblem or 'present'}): a continuous "
                                f"capture's per-pod share must be its recorded median; {MERGED_MEDIAN_SOURCE_HINT}")
    return problems


def validate_report(report: Any, role: str, expected_target: str,
                    min_samples: int = DEFAULT_MIN_LATENCY_SAMPLES) -> List[str]:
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
    errors.extend(f"{role}: {p}" for p in provenance_problems(report))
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
        try:
            _approx, _missing, _smaps, unreliable = measure._assess_core_pss_reliability(
                mem, report.get("processes")
            )
        except (TypeError, ValueError, AttributeError, KeyError):
            unreliable = True
        if unreliable:
            errors.append(
                f"{role}: core PSS is approximate/missing (smaps_rollup incomplete); PSS comparison would not be exact"
            )
        errors.extend(f"{role}: {p}" for p in core_rss_problems(mem))
    invalid_nodes = report.get("invalid_merged_nodes") or []
    if invalid_nodes:
        errors.append(f"{role}: merged report contains {len(invalid_nodes)} invalid node report(s)")
    errors.extend(_pod_source_errors(report, role))
    errors.extend(f"{role}: {p}" for p in paired_per_pod_problems(report))
    for key in ("shim_accounting", "latency"):
        if not isinstance(report["summary"].get(key), dict):
            errors.append(f"{role}: summary.{key} missing")
    if isinstance(report["summary"].get("latency"), dict):
        errors.extend(f"{role}: {p}" for p in latency_observation_problems(report, min_samples))
    return errors


def _pod_source_errors(report: Dict[str, Any], role: str) -> List[str]:
    """Reject operator-typed (`cli_override`) or unverified pod counts on any report, and require
    complete per-node pod-count provenance on every merged cluster report (R2 P1-1, R3 P1-4)."""
    summary = report.get("summary")
    shim = summary.get("shim_accounting") if isinstance(summary, dict) else None
    if not isinstance(shim, dict):
        return []
    errors: List[str] = []
    src = shim.get("pod_count_source")  # only compared by equality here; never used as a set member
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
                          "(re-merge with the in-repo harness; for the archived Phase-0 K3s baseline pass its "
                          "per-node captures via --baseline-node-report)")
            return errors
        if not all(_str_or_none(s) for s in per_node):
            errors.append(f"{role}: shim_accounting.node_pod_count_sources has non-string entries")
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
        recorded = shim.get("node_pod_count_node_name_recorded")
        if (not isinstance(recorded, list) or len(recorded) != len(per_node)
                or not all(isinstance(x, bool) for x in recorded)):
            errors.append(f"{role}: shim_accounting.node_pod_count_node_name_recorded missing or malformed "
                          "(re-merge the per-node captures with the in-repo harness)")
            return errors
        unscoped = [i for i, (s, rec) in enumerate(zip(per_node, recorded))
                    if not rec and s != SHIM_PROCESS_COUNT_POD_SOURCE]
        if unscoped:
            errors.append(f"{role}: merged node(s) #{unscoped} never recorded their pod-count node scope "
                          "(pod_count_node_name missing; a peer gauge cannot be ruled out)")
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


def validate_node_pod_accounting(node: Dict[str, Any], role: str,
                                 archived_scope: bool = False) -> Tuple[List[str], Optional[str]]:
    """Validate one node's shim/runtime/pod-count inputs to the merged per-pod metric.

    `archived_scope` (archived Phase-0 K3s per-node captures only, Astra R4 P1-1): those captures predate
    the `pod_count_node_name` field. A missing field is NEVER reconstructed from the measured hostname
    (Astra R5 P1-4): a kubelet gauge (`metrics_kubelet_running_pods`) or kubectl count may have been
    selected for a PEER node via measure.py `--node-name`, so three capture hosts would only appear to prove
    three distinct pod-count scopes. The relaxation covers only `shim_process_count`, which counts this
    host's own /proc shim processes (no node selection is involved; pod_count == shim_process_count ==
    by_role.pod_shim.count is enforced) and claims no gauge node identity (scope key None).

    Returns (errors, node-scope key used for the cross-node distinctness check).
    """
    errors: List[str] = []
    summary = node.get("summary") if isinstance(node.get("summary"), dict) else {}
    shim = summary.get("shim_accounting")
    if not isinstance(shim, dict):
        return [f"{role}: summary.shim_accounting missing"], None
    for field in ("pod_count_source", "pod_count_node_name"):
        if not _str_or_none(shim.get(field)):
            return [f"{role}: shim_accounting.{field} has invalid type {type(shim.get(field)).__name__} "
                    "(expected string or null)"], None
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
        for field, mem_field in (("per_pod_shim_pss_bytes", "shim_total_pss_bytes"),
                                 ("per_pod_runtime_amortized_pss_bytes", "runtime_daemon_pss_bytes")):
            ratio, problem = number_at(shim, (field,))
            if problem is not None:
                errors.append(f"{role}: shim_accounting.{field} {problem} with pod_count={pods}")
                continue
            mem_v, mem_p = number_at(shim, (mem_field,))
            # a zero paired per-pod ratio next to positive memory would hide that memory (Astra R5 P1-1)
            if not ratio and mem_p is None and (mem_v or 0.0) > 0.0:
                errors.append(f"{role}: shim_accounting.{field} == 0 with {mem_field} > 0 and pod_count={pods} "
                              "(paired per-pod ratio contradicts the measured memory)")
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
        if archived_scope and src == SHIM_PROCESS_COUNT_POD_SOURCE:
            # local /proc shim count: self-scoped by construction, no node identity is claimed or fabricated
            return errors, None
        errors.append(f"{role}: shim_accounting.pod_count_node_name missing: the {src!r} pod count has no "
                      "recorded node scope (it may be a peer node's gauge selected via --node-name; the "
                      "measured hostname is never substituted). Re-capture with the in-repo harness"
                      + ("" if not archived_scope else
                         " (archived captures qualify only with a local shim_process_count pod count)"))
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


def validate_node_reports(nodes: Sequence[Any], min_samples: int, *, target: str = "rustkube",
                          label: str = "rustkube node report", archived_scope: bool = False) -> List[str]:
    """Validate EVERY per-node report before merging (merging hides per-node gaps).

    Messages name nodes by index only (hostnames of unmerged nodes are not in the redaction set).
    """
    errors: List[str] = []
    seen: Dict[str, int] = {}
    scopes: Dict[str, int] = {}
    for i, node in enumerate(nodes):
        role = f"{label} #{i}"
        errors.extend(validate_report(node, role, target, min_samples))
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
        pod_errors, scope = validate_node_pod_accounting(node, role, archived_scope=archived_scope)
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


def merge_validated_nodes(nodes: Sequence[Any], min_samples: int, *, target: str = "rustkube",
                          label: str = "rustkube node report",
                          archived_scope: bool = False) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """Fail closed: merge only when every node report validated individually."""
    errors = validate_node_reports(nodes, min_samples, target=target, label=label, archived_scope=archived_scope)
    if errors:
        return None, errors
    try:
        return measure.merge_node_reports(list(nodes), allow_duplicate_nodes=False, allow_skips=False), []
    except Exception as exc:  # any harness rejection of malformed input is a FAIL, never a crash
        return None, [f"measure.merge_node_reports rejected node reports: {type(exc).__name__}: {str(exc)[:200]}"]


BASELINE_NODE_LABEL = "k3s baseline node report"


def corroborate_archived_merge(archived: Any, remerged: Dict[str, Any]) -> List[str]:
    """An archived merged baseline must be exactly the merge of the per-node captures supplied with it
    (same node order, same summed/worst-node figures), so its provenance can be taken from them."""
    role = "--baseline-report (archived merged)"
    if not isinstance(archived, dict):
        return [f"{role}: is not a JSON object"]
    if archived.get("schema_version") != measure.SCHEMA_VERSION or archived.get("mode") != "merged_cluster":
        return [f"{role}: is not a schema_version {measure.SCHEMA_VERSION} merged_cluster report"]
    if archived.get("merged_nodes") != remerged.get("merged_nodes"):
        return [f"{role}: merged_nodes differ from the --baseline-node-report captures (order and identity "
                "must match the archived merge)"]
    errors: List[str] = []
    for path in ARCHIVED_MERGE_CORROBORATED_PATHS:
        a, ap = number_at(archived, path)
        b, bp = number_at(remerged, path)
        if ap is not None or bp is not None:
            if not (ap == "missing" and bp == "missing"):
                errors.append(f"{role}: {'.'.join(path)} unusable (archived {ap or 'ok'}, re-merge {bp or 'ok'})")
            continue
        if abs((a or 0.0) - (b or 0.0)) > 1e-3:
            errors.append(f"{role}: {'.'.join(path)} does not match the re-merge of its per-node captures")
    return errors


def reconstruct_baseline(archived: Any, nodes: Sequence[Any],
                         min_samples: int) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """Clean path for the archived Phase-0 K3s baseline (Astra R4 P1-1).

    Every per-node capture is validated individually (strict per-node provenance; see
    `validate_node_pod_accounting(archived_scope=True)`) and re-merged with the in-repo harness, which
    records `node_pod_count_sources` / `node_pod_count_node_names` and per-node latency coverage. When the
    archived merged report is supplied too it must match that re-merge field for field; the re-merge is
    what gets compared.
    """
    merged_rep, errors = merge_validated_nodes(nodes, min_samples, target="k3s", label=BASELINE_NODE_LABEL,
                                               archived_scope=True)
    if merged_rep is None:
        return None, errors
    if archived is not None:
        errors = corroborate_archived_merge(archived, merged_rep)
        if errors:
            return None, errors
    return merged_rep, []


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


# measure.merge_node_reports rounds the worst-node paired ratios to 2 decimals.
PER_POD_MERGE_TOL_BYTES = 0.011


def merged_per_pod_overhead(shim: Dict[str, Any], merged_nodes: Any, merged_shim_pp: float, merged_rt_pp: float,
                            merged_pods: int) -> Tuple[Optional[float], Optional[str], Dict[str, Any]]:
    """Cluster per-pod overhead of a merged report from its per-node PAIRED ratios (Astra R5 P1-1).

    Every node's `per_pod_*` share is the median of its own per-interval (memory / that interval's pod
    count) ratios, so the cluster figure is the WORST node's paired shim + runtime share, recomputed from
    `shim_accounting.node_per_pod` (one entry per merged node, each with pods). Dividing summed runtime PSS
    by the summed final pod count is never used: it pairs memory with an unrelated denominator. The merged
    scalars and pod count must agree with the per-node entries (a contradicting pre-merged report fails).
    """
    entries = shim.get("node_per_pod")
    if (not isinstance(entries, list) or not entries or not isinstance(merged_nodes, list)
            or len(entries) != len(merged_nodes)):
        return None, ("shim_accounting.node_per_pod missing or not one entry per merged node (per-node paired "
                      "per-pod ratios are required; re-merge with the in-repo harness)"), {}
    totals: List[Tuple[float, float, float]] = []
    pods_sum = 0
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict) or entry.get("node_index") != i:
            return None, f"shim_accounting.node_per_pod #{i} malformed", {}
        pods, pp = count_at(entry, ("pod_count",))
        if pp is not None or not pods:
            return None, (f"merged node #{i} pod_count {pp or 0}: no pods to pair its runtime/shim memory with "
                          "(every merged node needs its own paired per-pod ratio)"), {}
        sv, sp = number_at(entry, ("per_pod_shim_pss_bytes",))
        rv, rp = number_at(entry, ("per_pod_runtime_amortized_pss_bytes",))
        if sp is not None or rp is not None:
            return None, (f"merged node #{i} per-pod ratio unusable (shim {sp or 'ok'}, runtime {rp or 'ok'})"), {}
        pods_sum += pods or 0
        totals.append(((sv or 0.0) + (rv or 0.0), sv or 0.0, rv or 0.0))
    worst = max(range(len(totals)), key=lambda k: totals[k][0])
    if (abs(merged_shim_pp - max(t[1] for t in totals)) > PER_POD_MERGE_TOL_BYTES
            or abs(merged_rt_pp - max(t[2] for t in totals)) > PER_POD_MERGE_TOL_BYTES):
        return None, ("merged per-pod shares contradict the worst-node paired ratios of shim_accounting."
                      "node_per_pod"), {}
    if pods_sum != merged_pods:
        return None, (f"shim_accounting.pod_count ({merged_pods}) != sum of node_per_pod pod counts "
                      f"({pods_sum})"), {}
    return totals[worst][0], None, {"worst_node_index": worst, "per_pod_shim_pss_bytes": totals[worst][1],
                                    "per_pod_runtime_amortized_pss_bytes": totals[worst][2],
                                    "aggregation": "worst_node_paired_ratio"}


def per_pod_overhead_bytes(report: Dict[str, Any]) -> Tuple[Optional[float], Optional[str], Dict[str, Any]]:
    """per-pod overhead = per-pod shim PSS + runtime-daemon PSS amortized over node-local pods (paired
    per-interval ratios; merged cluster reports use the worst node's paired ratio, Astra R5 P1-1)."""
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
    if report.get("mode") == "merged_cluster":
        total, problem, worst = merged_per_pod_overhead(shim, report.get("merged_nodes"), shim_pp or 0.0,
                                                        rt_pp or 0.0, pods or 0)
        if problem is not None:
            return None, problem, parts
        parts.update(worst)
        return total, None, parts
    total = (shim_pp or 0.0) + (rt_pp or 0.0)
    return total, None, parts


def write_throughput_problem(baseline: Any, candidate: Dict[str, Any], min_samples: int,
                             tolerance_pct: float) -> Optional[str]:
    """Why the write-latency SLO may not be judged (Astra R4 P1-2), or None.

    The candidate's latency must be observed inside its capture window (never lifetime/cumulative-fallback
    histograms; per node on merged reports), and both sides must have measured POSITIVE write throughput
    within `tolerance_pct` of each other: a p95 over an idle (or much lighter) workload proves nothing.
    """
    obs = latency_observation_problems(candidate, min_samples)
    if obs:
        return "rustkube latency not observed in the capture window: " + obs[0]
    c_rate, cp = api_family_rate(candidate, "writes")
    if cp is not None or not c_rate:
        return f"rustkube measured write throughput is {cp or 0} req/s (no writes observed in the window)"
    if not isinstance(baseline, dict):
        return "k3s baseline write throughput unavailable (no baseline report)"
    b_obs = latency_observation_problems(baseline, min_samples)
    if b_obs:
        return "k3s baseline latency not observed in its capture window: " + b_obs[0]
    b_rate, bp = api_family_rate(baseline, "writes")
    if bp is not None or not b_rate:
        return f"k3s baseline measured write throughput is {bp or 0} req/s (no writes observed in the window)"
    d = _rel_diff_pct(b_rate or 0.0, c_rate or 0.0)
    if d > tolerance_pct + _EPS:
        return (f"write workload not equivalent: k3s {b_rate:.3f} req/s vs rustkube {c_rate:.3f} req/s "
                f"({d:.1f}% apart > {tolerance_pct:.1f}% tolerance)")
    return None


def evaluate_exit_criteria(candidate: Dict[str, Any], min_samples: int, baseline: Any = None,
                           throughput_tolerance_pct: float = DEFAULT_THROUGHPUT_TOLERANCE_PCT
                           ) -> List[Dict[str, Any]]:
    gates: List[Dict[str, Any]] = []

    # 1) 3-node PSS <= 384 MiB hard gate (same field measure.py gates ADR-019 on).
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
        elif (tput := write_throughput_problem(baseline, candidate, min_samples, throughput_tolerance_pct)):
            gates.append(_gate(gid, _criterion(gid), "FAIL", p95, API_WRITE_P95_LIMIT_MS, "<=", "ms", tput))
        else:
            v = p95 or 0.0
            ok = v <= API_WRITE_P95_LIMIT_MS
            gates.append(_gate(gid, _criterion(gid), "PASS" if ok else "FAIL", v, API_WRITE_P95_LIMIT_MS,
                               "<=", "ms", f"{v:.3f} ms <= {API_WRITE_P95_LIMIT_MS:.1f} ms over {cnt} writes "
                               "observed in-window at equivalent write throughput"))

    # 3) per-pod overhead < 1 MiB (strict).
    gid = "bench_per_pod_overhead"
    total, problem, parts = per_pod_overhead_bytes(candidate)
    limit_kib = PER_POD_OVERHEAD_LIMIT_BYTES / KIB
    if problem is not None:
        gates.append(_gate(gid, _criterion(gid), "FAIL", None, limit_kib, "<", "KiB", problem))
    else:
        v = total or 0.0
        ok = v < PER_POD_OVERHEAD_LIMIT_BYTES
        scope = (f"worst merged node #{parts['worst_node_index']}, paired per-interval ratios"
                 if "worst_node_index" in parts else f"over {parts['pod_count']} pods")
        g = _gate(gid, _criterion(gid), "PASS" if ok else "FAIL", v / KIB, limit_kib, "<", "KiB",
                  f"({parts['per_pod_shim_pss_bytes']:.1f} B shim + "
                  f"{parts['per_pod_runtime_amortized_pss_bytes']:.1f} B runtime amortized; {scope}) "
                  f"{'<' if ok else '>='} {limit_kib:.0f} KiB")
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

    b, bp = api_family_rate(baseline, "all")
    c, cp = api_family_rate(candidate, "all")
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
        b, bp = api_family_rate(baseline, fam)
        c, cp = api_family_rate(candidate, fam)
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


CANCEL_SIGNALS: Tuple[int, ...] = (signal.SIGINT, signal.SIGTERM)
KILL_GRACE_SEC = 5.0
GROUP_REAP_TIMEOUT_SEC = 10.0
_POLL_SLICE_SEC = 0.25


class CaptureCancelled(Exception):
    """SIGINT/SIGTERM arrived while a child ran; its whole process group was terminated and reaped."""

    def __init__(self, signum: int) -> None:
        super().__init__(signum)
        self.signum = signum

    @property
    def signame(self) -> str:
        try:
            return signal.Signals(self.signum).name
        except ValueError:
            return f"signal {self.signum}"


class CancelGuard:
    """Python-level SIGINT/SIGTERM deferral (Astra R5 P1-5 / P1-7).

    While active, SIGINT/SIGTERM only RECORD the signal (nothing is raised mid-operation). The OS signal
    mask is never used for deferral, so spawned children start with SIGINT/SIGTERM unblocked and, since
    exec resets caught dispositions to SIG_DFL, with default handling. Re-entrant: a nested guard (e.g.
    `_run` inside `main`) shares the outermost guard's record, so one cancellation is seen everywhere.
    Handlers can only be installed on the main thread; elsewhere the guard is inert.
    """

    _active: Optional["CancelGuard"] = None

    def __init__(self) -> None:
        self.received: List[int] = []
        self._prev: Dict[int, Any] = {}
        self._owner = False

    def _on_signal(self, signum: int, _frame: Any) -> None:
        self.received.append(signum)

    def __enter__(self) -> "CancelGuard":
        outer = CancelGuard._active
        if outer is not None:
            self.received = outer.received  # shared record
            return self
        if threading.current_thread() is threading.main_thread():
            for s in CANCEL_SIGNALS:
                self._prev[s] = signal.signal(s, self._on_signal)
            self._owner = True
            CancelGuard._active = self
        return self

    def __exit__(self, *_exc: Any) -> bool:
        if self._owner:
            CancelGuard._active = None
            for s, handler in self._prev.items():
                if handler is not None:
                    signal.signal(s, handler)
            self._owner = False
        return False


def _unblock_cancel_signals() -> Any:
    """Unblock SIGINT/SIGTERM in the spawning thread for the duration of a spawn (Astra R5 P1-5): the child
    inherits the spawning thread's mask across fork+exec, so even a mask inherited from OUR parent is never
    passed on. A signal pending meanwhile is delivered to the active CancelGuard (recorded, not raised)."""
    if threading.current_thread() is not threading.main_thread() or not hasattr(signal, "pthread_sigmask"):
        return None
    return signal.pthread_sigmask(signal.SIG_UNBLOCK, CANCEL_SIGNALS)


def _restore_signal_mask(old_mask: Any) -> None:
    if old_mask is not None:
        signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)


def _leader_exited_nowait(pid: int) -> bool:
    """True once the group leader has exited, WITHOUT reaping it (`WNOWAIT`): an unreaped zombie keeps
    owning its PID and therefore the PGID, so the group id can never be recycled while we signal it.
    ECHILD (already reaped elsewhere) is terminal and reported as exited."""
    try:
        res = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return True
    return res is not None


def _leader_reaped(pid: int) -> bool:
    try:
        os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return True
    return False


def _live_group_members(pgid: int, leader: int) -> Optional[List[int]]:
    """Live (non-zombie) members of process group `pgid` other than its (possibly zombie) leader, from
    /proc; None when /proc is unavailable."""
    try:
        pids = [int(d) for d in os.listdir("/proc") if d.isdigit()]
    except OSError:
        return None
    out: List[int] = []
    for pid in pids:
        if pid == leader:
            continue
        try:
            with open(f"/proc/{pid}/stat", "rb") as fh:
                raw = fh.read()
        except OSError:
            continue  # exited meanwhile
        fields = raw[raw.rfind(b")") + 2:].split()
        if len(fields) < 3:
            continue
        state, pgrp = fields[0], fields[2]
        if pgrp == str(pgid).encode() and state not in (b"Z", b"X"):
            out.append(pid)
    return out


def _group_finished(pgid: int) -> bool:
    """Leader exited (zombie, still unreaped) and no other live member is left in its process group."""
    if not _leader_exited_nowait(pgid):
        return False
    members = _live_group_members(pgid, pgid)
    return members is not None and not members


def _wait_group_finished(pgid: int, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while True:
        if _group_finished(pgid):
            return True
        if _leader_reaped(pgid) or time.monotonic() >= deadline:
            return False
        time.sleep(0.01)


def _signal_group(pgid: int, sig: int) -> bool:
    """Signal the process group only while its leader is still unreaped (PGID pinned). ESRCH and an
    already-reaped leader are terminal: False, and no further group signal is ever sent."""
    if _leader_reaped(pgid):
        return False
    try:
        os.killpg(pgid, sig)
    except ProcessLookupError:
        return False
    return True


def _terminate_process_group(proc: "subprocess.Popen[bytes]", grace: Optional[float] = None) -> None:
    """SIGTERM the child's whole process group, wait (bounded) for it, escalate to SIGKILL, wait until no
    live member is left, then reap the leader exactly ONCE (Astra R5 P1-5).

    The leader is never reaped before the last group signal and group-empty check: `_run` waits for it with
    `WNOWAIT`, so a successful child is still an unreaped zombie here and its PGID cannot be recycled by an
    unrelated process group in between (no `killpg` on a reused PGID)."""
    pgid = proc.pid  # start_new_session=True: the child leads its own session and process group
    grace = KILL_GRACE_SEC if grace is None else grace
    if proc.returncode is None:
        if _signal_group(pgid, signal.SIGTERM):
            _wait_group_finished(pgid, grace)
            if _signal_group(pgid, signal.SIGKILL):  # stragglers and a leader that ignored SIGTERM
                _wait_group_finished(pgid, GROUP_REAP_TIMEOUT_SEC)
        try:
            proc.wait()  # the single reap, after the last group signal
        except ChildProcessError:
            pass


def _start_reader(pipe: Any, sink: List[bytes]) -> Optional[threading.Thread]:
    """Drain a child pipe on a thread (reads never reap the leader, unlike `communicate`). The caller closes
    the pipe only after this thread finished, so a read can never hit a closed or recycled descriptor."""
    if pipe is None:
        return None
    fd = pipe.fileno()

    def pump() -> None:
        while True:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                return
            if not chunk:
                return
            sink.append(chunk)

    t = threading.Thread(target=pump, name="rk-bench-pipe", daemon=True)
    t.start()
    return t


def _await_leader_exit(pid: int, pidfd: Optional[int], timeout: float) -> bool:
    if pidfd is not None:
        try:
            ready, _w, _x = select.select([pidfd], [], [], timeout)
        except OSError:
            ready = []
        return bool(ready) or _leader_exited_nowait(pid)
    if _leader_exited_nowait(pid):
        return True
    time.sleep(min(timeout, 0.02))
    return _leader_exited_nowait(pid)


def _run(cmd: Sequence[str], timeout: float, *, pass_fds: Sequence[int] = ()) -> Tuple[int, str, str]:
    """Run a child in an OWNED process group (Astra R4 P1-7, R5 P1-5).

    SIGINT/SIGTERM are deferred by a Python-level `CancelGuard` (shared with `main`), never by blocking them
    in the OS mask, so the child starts with them unblocked and can terminate gracefully. The leader is
    waited for without being reaped; teardown always SIGTERMs -> SIGKILLs the entire group while the leader
    still pins the PGID, then reaps it once (also on timeout, cancellation and any exception). A recorded
    signal is raised as `CaptureCancelled` so the caller publishes a FAIL verdict instead of dying mid-run.
    """
    with CancelGuard() as guard:
        if guard.received:
            raise CaptureCancelled(guard.received[0])  # cancellation pending: never start another child
        proc: Optional["subprocess.Popen[bytes]"] = None
        pidfd: Optional[int] = None
        readers: List[Tuple[Any, threading.Thread]] = []
        out: List[bytes] = []
        err: List[bytes] = []
        status = "exited"
        try:
            old_mask = _unblock_cancel_signals()
            try:
                proc = subprocess.Popen(list(cmd), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, start_new_session=True, pass_fds=tuple(pass_fds))
            except FileNotFoundError:
                return 127, "", "executable not found"
            except PermissionError:
                return 126, "", "executable not runnable"
            finally:
                _restore_signal_mask(old_mask)
            if hasattr(os, "pidfd_open"):
                try:
                    pidfd = os.pidfd_open(proc.pid)
                except OSError:
                    pidfd = None
            for pipe, sink in ((proc.stdout, out), (proc.stderr, err)):
                t = _start_reader(pipe, sink)
                if t is not None:
                    readers.append((pipe, t))
            deadline = time.monotonic() + timeout
            while True:
                if guard.received:
                    status = "cancelled"
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    status = "timeout"
                    break
                if _await_leader_exit(proc.pid, pidfd, min(_POLL_SLICE_SEC, remaining)):
                    break
        finally:
            if proc is not None:
                try:
                    _terminate_process_group(proc)
                finally:
                    for pipe, t in readers:
                        t.join(timeout=KILL_GRACE_SEC)
                        if not t.is_alive():  # never close a descriptor a reader may still be blocked on
                            try:
                                pipe.close()
                            except OSError:
                                pass
                    if pidfd is not None:
                        os.close(pidfd)
        if guard.received:
            raise CaptureCancelled(guard.received[0])
        if status == "timeout":
            return 124, "", f"timed out after {timeout:.0f}s"
        rc = proc.returncode if proc is not None and proc.returncode is not None else 1
        return rc, b"".join(out).decode("utf-8", "replace"), b"".join(err).decode("utf-8", "replace")


CAPTURE_FILE_NAME = "rustkube-capture.json"
MAX_CAPTURE_BYTES = 512 * MIB
_DIR_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(
    os, "O_CLOEXEC", 0)


class CaptureDirError(Exception):
    """The private capture directory could not be created or its pinned identity changed."""


def _listdir_fd(fd: int) -> List[str]:
    """List a pinned directory descriptor from the start (`os.listdir(fd)` does not rewind a reused fd)."""
    dup = os.dup(fd)
    try:
        os.lseek(dup, 0, os.SEEK_SET)
        return os.listdir(dup)
    finally:
        os.close(dup)


def trusted_parent_problem(st: os.stat_result) -> Optional[str]:
    """A capture parent must be a real directory owned by root or us; if group/other-writable it must be
    sticky (so no other user can rename or replace our entry inside it)."""
    if not stat.S_ISDIR(st.st_mode):
        return "capture parent is not a directory"
    if st.st_uid not in (0, os.geteuid()):
        return "capture parent is owned by another user"
    if stat.S_IMODE(st.st_mode) & 0o022 and not st.st_mode & stat.S_ISVTX:
        return "capture parent is group/world-writable without the sticky bit"
    return None


MAX_CLEANUP_DEPTH = 16


def _fd_mount_id(fd: int) -> Optional[int]:
    """Mount ID of an open descriptor (`/proc/self/fdinfo/<fd>` `mnt_id:`), None when unavailable."""
    try:
        with open(f"/proc/self/fdinfo/{fd}", "r", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("mnt_id:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


def _mount_problem(parent_fd: int, child_fd: int) -> bool:
    """True when `child_fd` sits on a different mount than `parent_fd` (never descend into / remove it)."""
    if os.fstat(parent_fd).st_dev != os.fstat(child_fd).st_dev:
        return True
    pm, cm = _fd_mount_id(parent_fd), _fd_mount_id(child_fd)
    return pm is not None and cm is not None and pm != cm


def _remove_tree_fd(dir_fd: int, depth: int = 0) -> Optional[str]:
    """Empty a pinned directory through its descriptor (never by pathname). Subdirectories are opened
    `O_DIRECTORY|O_NOFOLLOW`, must keep the identity seen by lstat, must be on the same mount, and are
    removed only when their own pinned descriptor reports `st_nlink == 0` after the rmdir."""
    problem: Optional[str] = None
    for entry in _listdir_fd(dir_fd):
        try:
            est = os.stat(entry, dir_fd=dir_fd, follow_symlinks=False)
            if not stat.S_ISDIR(est.st_mode):
                os.unlink(entry, dir_fd=dir_fd)
                continue
            if depth >= MAX_CLEANUP_DEPTH:
                problem = "private capture directory nested too deeply to clean"
                continue
            cfd = os.open(entry, _DIR_OPEN_FLAGS, dir_fd=dir_fd)
            try:
                cst = os.fstat(cfd)
                if (cst.st_dev, cst.st_ino) != (est.st_dev, est.st_ino):
                    problem = "private capture directory changed while it was being cleaned"
                    continue
                if _mount_problem(dir_fd, cfd):
                    problem = "private capture directory contains a mount point (not descended)"
                    continue
                sub = _remove_tree_fd(cfd, depth + 1)
                if sub:
                    problem = sub
                    continue
                os.rmdir(entry, dir_fd=dir_fd)
                if os.fstat(cfd).st_nlink != 0:
                    problem = "private capture directory changed while it was being cleaned"
            finally:
                os.close(cfd)
        except OSError:
            problem = problem or "private capture directory could not be fully cleaned"
    return problem


class PrivateCaptureDir:
    """Owner-only live-capture directory pinned by identity for the whole run (Astra R4 P1-8).

    The trusted parent and the new 0700 directory are opened `O_DIRECTORY | O_NOFOLLOW` and the directory's
    `(st_dev, st_ino)` is recorded. The measure.py child writes through the pinned descriptor
    (`/proc/self/fd/N/<file>`, inherited via `pass_fds`), the parent reads the capture back through the
    same descriptor (`O_NOFOLLOW`, regular file, owned by us, single link), `verify()` detects an entry
    swapped under the pathname, and cleanup unlinks only through the pinned descriptors and removes the
    directory entry only while it still has the pinned identity (a foreign swapped entry is left alone);
    since Astra R5 P1-6 both descriptors stay open until the removal is verified (`st_nlink == 0`).
    """

    def __init__(self, parent: Optional[str] = None) -> None:
        self.parent_path = os.path.abspath(parent or tempfile.gettempdir())
        self.parent_fd = -1
        self.fd = -1
        self.name: Optional[str] = None
        self.ident: Optional[Tuple[int, int]] = None
        self.removed = False

    def open(self) -> "PrivateCaptureDir":
        try:
            self.parent_fd = os.open(self.parent_path, _DIR_OPEN_FLAGS)
            problem = trusted_parent_problem(os.fstat(self.parent_fd))
            if problem:
                raise CaptureDirError(problem)
            for _ in range(32):
                name = f"rk-bench-{secrets.token_hex(8)}"
                try:
                    os.mkdir(name, 0o700, dir_fd=self.parent_fd)
                except FileExistsError:
                    continue
                self.name = name
                break
            if self.name is None:
                raise CaptureDirError("could not create a unique private capture directory")
            self.fd = os.open(self.name, _DIR_OPEN_FLAGS, dir_fd=self.parent_fd)
            os.fchmod(self.fd, 0o700)
            st = os.fstat(self.fd)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
                raise CaptureDirError("private capture directory is not an owner-only directory")
            self.ident = (st.st_dev, st.st_ino)
        except OSError as exc:
            raise CaptureDirError(f"private capture directory unavailable ({type(exc).__name__})") from None
        return self

    @property
    def pass_fds(self) -> Tuple[int, ...]:
        return (self.fd,) if self.fd >= 0 else ()

    def child_output_path(self) -> str:
        """Output path for the child: through the pinned descriptor when /proc exposes it (Linux)."""
        via_fd = f"/proc/self/fd/{self.fd}"
        try:
            st = os.stat(via_fd)
            if self.ident is not None and (st.st_dev, st.st_ino) == self.ident:
                return f"{via_fd}/{CAPTURE_FILE_NAME}"
        except OSError:
            pass
        return os.path.join(self.parent_path, self.name or "", CAPTURE_FILE_NAME)

    def verify(self) -> Optional[str]:
        """None while the directory entry, the pinned descriptor and its permissions are unchanged."""
        if self.fd < 0 or self.parent_fd < 0 or self.name is None or self.ident is None:
            return "private capture directory was never opened"
        try:
            st = os.stat(self.name, dir_fd=self.parent_fd, follow_symlinks=False)
            fst = os.fstat(self.fd)
        except OSError:
            return "private capture directory entry disappeared during the run (capture discarded)"
        if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != self.ident:
            return "private capture directory identity changed during the run (entry swapped; capture discarded)"
        if fst.st_uid != os.geteuid() or stat.S_IMODE(fst.st_mode) & 0o077:
            return "private capture directory permissions changed during the run (capture discarded)"
        return None

    def read_capture(self, what: str = "measure.py capture") -> Any:
        """Read the capture back through the pinned descriptor (never by pathname)."""
        try:
            ffd = os.open(CAPTURE_FILE_NAME, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                          | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=self.fd)
        except FileNotFoundError:
            raise InputError(f"{what}: no report produced") from None
        except OSError as exc:
            raise InputError(f"{what}: unreadable ({type(exc).__name__})") from None
        with os.fdopen(ffd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1:
                raise InputError(f"{what}: not a private regular file (refused)")
            if st.st_size > MAX_CAPTURE_BYTES:
                raise InputError(f"{what}: larger than {MAX_CAPTURE_BYTES // MIB} MiB (refused)")
            data = fh.read(MAX_CAPTURE_BYTES + 1)
        try:
            return json.loads(data.decode("utf-8"), parse_constant=_reject_constant)
        except UnicodeDecodeError:
            raise InputError(f"{what}: unreadable (UnicodeDecodeError)") from None
        except json.JSONDecodeError as exc:
            raise InputError(f"{what}: invalid JSON at line {exc.lineno} col {exc.colno}") from None

    def cleanup(self) -> Optional[str]:
        """Remove the capture directory through pinned descriptors only (Astra R5 P1-6).

        BOTH the trusted parent and the pinned directory descriptor stay open through the recursive
        deletion and the final `rmdir(name, dir_fd=parent_fd)`: subdirectories are descended only via
        `O_DIRECTORY|O_NOFOLLOW` descriptors on the same mount (`st_dev` + fdinfo `mnt_id`), the entry is
        removed only while it still has the pinned identity, and success requires the pinned descriptor to
        report `st_nlink == 0` AFTER the rmdir (the removed entry really was our directory, not a
        replacement swapped in between the check and the rmdir). Descriptors are closed only afterwards.
        """
        problem: Optional[str] = None
        try:
            if self.fd >= 0:
                try:
                    problem = _remove_tree_fd(self.fd)
                except OSError:
                    problem = "private capture directory could not be listed for cleanup"
            if self.parent_fd >= 0 and self.name is not None and self.ident is not None and self.fd >= 0:
                try:
                    st = os.stat(self.name, dir_fd=self.parent_fd, follow_symlinks=False)
                    if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != self.ident:
                        problem = ("private capture directory entry was swapped during the run; the foreign "
                                   "entry was left untouched")
                    elif _mount_problem(self.parent_fd, self.fd):
                        problem = "private capture directory is a mount point (left untouched)"
                    else:
                        os.rmdir(self.name, dir_fd=self.parent_fd)
                        if os.fstat(self.fd).st_nlink != 0:
                            problem = ("private capture directory entry was replaced before removal (the pinned "
                                       "directory still exists)")
                        else:
                            self.removed = True
                except FileNotFoundError:
                    problem = "private capture directory entry disappeared during the run"
                except OSError:
                    problem = problem or "private capture directory could not be removed"
        finally:
            for attr in ("fd", "parent_fd"):
                fd = getattr(self, attr)
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    setattr(self, attr, -1)
        return problem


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


def run_live_capture(args: argparse.Namespace, out_path: Any, *,
                     kubectl: Optional[str] = None,
                     local_node_name: Optional[str] = None,
                     pass_fds: Sequence[int] = ()) -> Optional[str]:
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
    rc, _out, _err = _run(cmd, timeout=timeout, pass_fds=pass_fds)
    if rc != 0:
        return f"measure.py capture exited {rc}"
    if not os.path.isfile(str(out_path)):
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
        for n in _as_list(rep.get("merged_nodes")):
            if isinstance(n, str) and n:
                names.append(n)
        for n in _as_list(rep.get("invalid_merged_nodes")):
            if isinstance(n, str) and n:
                names.append(n)
        summary = rep.get("summary") if isinstance(rep.get("summary"), dict) else {}
        shim = summary.get("shim_accounting") if isinstance(summary.get("shim_accounting"), dict) else {}
        scoped = [shim.get("pod_count_node_name")] + _as_list(shim.get("node_pod_count_node_names"))
        names.extend(n for n in scoped if isinstance(n, str) and n and n != "?")
    # longest first so substrings never leave a partial name behind
    return sorted(set(names), key=len, reverse=True)


def _redact_str(text: str, names: Sequence[str], secrets: Sequence[str]) -> str:
    s = text
    for sec in secrets:
        if sec:
            s = s.replace(sec, "<redacted>")
    for n in names:
        s = re.sub(re.escape(n), "<redacted-host>", s)
    return s


def redact(obj: Any, names: Sequence[str], secrets: Sequence[str] = ()) -> Any:
    """Recursively redact hostnames/secrets in dict KEYS and values (Astra R5 P1-9: a hostname used as an
    object key must not survive verbatim)."""
    if isinstance(obj, dict):
        return {(_redact_str(k, names, secrets) if isinstance(k, str) else k): redact(v, names, secrets)
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v, names, secrets) for v in obj]
    if isinstance(obj, str):
        return _redact_str(obj, names, secrets)
    if isinstance(obj, float) and (math.isnan(obj) or math.isinf(obj)):
        return None
    return obj


# Astra R6 P1-14: the comparison report has a FIXED schema. Hostname/secret redaction must never rewrite its
# keys (`mode`, `verdict`, ...) or its stable identifiers (metric/gate ids, statuses), even when a node is
# named `mode` or `api`. Only values are redacted; keys are redacted only inside input-derived dynamic maps.
REPORT_STABLE_VALUE_KEYS = frozenset({
    "id", "verdict", "status", "type", "graph_node", "unit", "tier", "better", "ratio_kind", "severity", "op",
    "kind", "field", "direction", "adr", "criterion", "label", "aggregation", "profile",
})
# Top-level keys whose values the comparison itself sets (never input-derived).
REPORT_TOP_LEVEL_STABLE_KEYS = frozenset({"mode", "generated_at_utc"})
# Keys whose dict values are input-derived dynamic maps (keyed by hostnames, labels or raw input): both their
# keys and values are redacted.
REPORT_DYNAMIC_MAP_KEYS = frozenset({"per_node", "by_node", "labels", "input_echo"})
REPORT_STABLE_TOKENS = frozenset(
    {gid for gid, _text in EXIT_CRITERIA}
    | {m[0] for m in COMPARE_METRICS} | {m[0] for m in PEAK_METRICS} | {PER_POD_METRIC_ID}
    | {m[1] for m in getattr(measure, "DIFF_METRICS", ())}
    | {"PASS", "FAIL", "SKIP", "MATCH", "MISMATCH", "MISMATCH_FATAL", "UNKNOWN", COMPARISON_TYPE, GRAPH_NODE_ID}
)


def _redact_schema(obj: Any, names: Sequence[str], secrets: Sequence[str], key: Any, parent_top: bool) -> Any:
    if isinstance(obj, dict):
        return {k: (redact(v, names, secrets) if k in REPORT_DYNAMIC_MAP_KEYS and isinstance(v, dict)
                    else _redact_schema(v, names, secrets, k, key is None))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact_schema(v, names, secrets, key, parent_top) for v in obj]
    if isinstance(obj, str):
        stable = (obj in REPORT_STABLE_TOKENS or key in REPORT_STABLE_VALUE_KEYS
                  or (parent_top and key in REPORT_TOP_LEVEL_STABLE_KEYS))
        return obj if stable else _redact_str(obj, names, secrets)
    return redact(obj, names, secrets)


def redact_report(report: Any, names: Sequence[str], secrets: Sequence[str] = ()) -> Any:
    """Schema-aware redaction of a comparison report (Astra R6 P1-14): every free-text / input-derived string
    value is redacted, fixed schema keys and stable identifiers are preserved, and dict keys are redacted
    only inside `REPORT_DYNAMIC_MAP_KEYS` maps."""
    return _redact_schema(report, names, secrets, None, False)


def _fsync_dir(directory: pathlib.Path) -> None:
    dfd = os.open(str(directory), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _replace_atomically(path: pathlib.Path, payload: str) -> None:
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


RETRACTED_PASS_ERROR = "report publication not durable (directory fsync failed): PASS retracted"


def write_report(path: pathlib.Path, report: Dict[str, Any]) -> None:
    """Atomic, DURABLE strict-JSON write (NaN/Infinity can never reach the artifact).

    The payload is fsynced, renamed over `path`, and the destination directory is fsynced after the rename
    (Astra R5 P1-7). If that directory fsync fails, the publication is not durable: a just-published PASS is
    retracted (overwritten by a FAIL, or removed) and the OSError propagates, so the caller exits FAIL.
    """
    payload = json.dumps(report, indent=2, allow_nan=False) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    _replace_atomically(path, payload)
    try:
        _fsync_dir(path.parent)
    except OSError:
        if report.get("verdict") != "FAIL":
            try:
                retracted = failure_report(str(report.get("mode") or "report"), [RETRACTED_PASS_ERROR])
                _replace_atomically(path, json.dumps(retracted, indent=2, allow_nan=False) + "\n")
            except Exception:
                try:
                    os.unlink(path)
                except OSError:
                    pass
        raise


def _side_provenance(rep: Any) -> Dict[str, Any]:
    """measure.diff_reports' `base`/`candidate` block rebuilt from the strictly typed provenance (Astra R6
    P1-13): the harness copies the raw `target` object verbatim, so an object-valued `target.version` (or any
    other untyped field) would bypass the provenance type checks."""
    p = _provenance(rep)
    return {
        "target": {k: p[k] for k in ("detected", "version", "node_count", "node_role")},
        "captured_at_utc": p["captured_at_utc"],
        "mode": p["mode"],
    }


def harness_side_by_side(baseline: Dict[str, Any], candidate: Dict[str, Any]) -> Dict[str, Any]:
    """Embed measure.diff_reports (the Phase-0 harness diff) minus host identity, with typed provenance."""
    try:
        diff = measure.diff_reports(baseline, candidate, allow_skips=False)
    except Exception as exc:  # harness raised on malformed input: record, verdict already FAIL-able
        return {"error": f"measure.diff_reports failed: {type(exc).__name__}"}
    return {
        "metrics": diff.get("metrics"),
        "budget_gates": diff.get("budget_gates"),
        "base": _side_provenance(baseline),
        "candidate": _side_provenance(candidate),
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
            extra_errors: Sequence[str] = (),
            throughput_tolerance_pct: float = DEFAULT_THROUGHPUT_TOLERANCE_PCT) -> Dict[str, Any]:
    errors: List[str] = list(extra_errors)
    warnings: List[str] = []
    errors.extend(validate_report(baseline, "k3s baseline", "k3s", min_samples))
    errors.extend(validate_report(candidate, "rustkube", "rustkube", min_samples))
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
        gates = evaluate_exit_criteria(candidate, min_samples, baseline, throughput_tolerance_pct)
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
            "write_throughput_tolerance_pct": throughput_tolerance_pct,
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
    return redact_report(report, _hostnames(baseline, candidate))


def _provenance(rep: Any) -> Dict[str, Any]:
    if not isinstance(rep, dict):
        return {}
    t = rep.get("target") if isinstance(rep.get("target"), dict) else {}
    c = rep.get("capture") if isinstance(rep.get("capture"), dict) else {}

    def s(val: Any) -> Optional[str]:  # only well-typed scalars are ever published (Astra R5 P1-9)
        return val if isinstance(val, str) else None

    def n(obj: Any, key: str) -> Optional[float]:
        v, problem = number_at(obj, (key,))
        return v if problem is None else None

    def i(obj: Any, key: str) -> Optional[int]:
        v, problem = count_at(obj, (key,))
        return v if problem is None else None

    return {
        "detected": s(t.get("detected")),
        "version": s(t.get("version")),
        "node_count": i(t, "node_count"),
        "node_role": s(t.get("node_role")),
        "mode": s(rep.get("mode")),
        "captured_at_utc": s(rep.get("captured_at_utc")),
        "capture_duration_actual_sec": n(c, "duration_actual_sec"),
        "capture_sample_count": i(c, "sample_count"),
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


class _PublishingParser(argparse.ArgumentParser):
    """argparse parser whose usage errors still publish an atomic FAIL report (Astra R4 P1-9).

    `report_out_hint` is pre-scanned from argv (abbreviations are disabled, so the scan is exact) and
    replaced by the parsed `--report-out` once parsing succeeds: a usage error can never leave a stale
    PASS report from an earlier run in place. The published errors never echo argv values.
    """

    report_out_hint: Optional[str] = None

    def error(self, message: str) -> Any:  # type: ignore[override]
        if self.report_out_hint:
            try:
                publish_failure_report(self.report_out_hint, "usage_error",
                                       ["usage error (exit 2): invalid command line; see stderr"])
            except Exception:  # never mask the usage error itself
                pass
        return super().error(message)


# argparse accepts a separate option value starting with '-' only when it looks like a negative number.
_NEGATIVE_NUMBER_RE = re.compile(r"^-\d+$|^-\d*\.\d+$")


def _report_out_value_ok(val: Optional[str]) -> bool:
    """Whether argparse would bind `val` as the value of a preceding `--report-out` (Astra R5 P1-8): an
    option-looking token such as `--quiet` is never a report path."""
    return isinstance(val, str) and bool(val) and (not val.startswith("-") or bool(_NEGATIVE_NUMBER_RE.match(val)))


def _prescan_report_out(argv: Sequence[str]) -> Optional[str]:
    """Last VALID `--report-out` path in argv, used to publish FAIL on a usage error. A `--report-out`
    followed by another flag (or nothing) is skipped, so `--report-out result.json --report-out --quiet`
    invalidates result.json and never creates a file named `--quiet` (Astra R5 P1-8)."""
    out: Optional[str] = None
    toks = list(argv)
    for i, tok in enumerate(toks):
        if tok == "--":
            break
        if tok == "--report-out":
            val = toks[i + 1] if i + 1 < len(toks) else None
            if _report_out_value_ok(val):
                out = val
        elif tok.startswith("--report-out="):
            val = tok.split("=", 1)[1]
            if val:
                out = val
    return out


def failure_report(mode: str, errors: Sequence[str]) -> Dict[str, Any]:
    """FAIL verdict with every exit criterion FAIL and no input-derived content beyond `errors`."""
    return compare(None, None, verify_rustkube_identity(None), mode=mode, extra_errors=list(errors))


def publish_failure_report(path: str, mode: str, errors: Sequence[str]) -> None:
    write_report(pathlib.Path(path), failure_report(mode, errors))


def _load_rc_hook() -> Any:
    import importlib.util
    hp = pathlib.Path(__file__).resolve().parents[1] / "release-candidate" / "hook.py"
    spec = importlib.util.spec_from_file_location("rk_rc_hook", hp)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load RC hook at {hp}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_parser() -> argparse.ArgumentParser:
    # Never derive help text from __doc__: `python3 -OO` strips docstrings.
    p = _PublishingParser(prog="compare_baseline.py", description=DESCRIPTION, allow_abbrev=False)
    base = p.add_argument_group("K3s baseline (choose the merged report and/or its per-node captures)")
    base.add_argument("--baseline-report",
                      help="Recorded K3s baseline report (tools/baseline-harness schema_version 1). A merged report "
                           "must carry per-node provenance; the archived Phase-0 merge may be passed together with "
                           "its --baseline-node-report captures, which must re-merge to exactly this report.")
    base.add_argument("--baseline-node-report", action="append", default=[],
                      help="Per-node K3s baseline capture (repeat per node; each validated, then re-merged with "
                           "the in-repo harness). The clean path for the archived Phase-0 baseline.")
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
    p.add_argument("--throughput-tolerance-pct", type=_nonneg_float, default=DEFAULT_THROUGHPUT_TOLERANCE_PCT,
                   help="Max relative difference between K3s and RustKube measured write throughput for the "
                        "write-latency SLO to be judged at an equivalent workload (default 10%%).")
    p.add_argument("--min-latency-samples", type=_pos_int, default=DEFAULT_MIN_LATENCY_SAMPLES,
                   help="Minimum histogram observations per latency family (default 1).")
    p.add_argument("--fail-on-parity-warnings", action="store_true",
                   help="Treat any hardware/environment/workload parity warning as FAIL.")
    p.add_argument("--report-out", help="Write the JSON comparison report here.")
    p.add_argument("--rc", help="Policy-18 RC manifest.json: verify staged binaries and record result.")
    p.add_argument("--quiet", action="store_true", help="Do not print the text summary.")
    return p


def _secret_tokens(args: argparse.Namespace) -> List[str]:
    """Values that must never surface in output (URLs, token/cert paths, kubeconfig path, input paths)."""
    out: List[str] = []
    for tok in list(args.measure_arg or []) + ([args.kubeconfig] if args.kubeconfig else []):
        val = tok.split("=", 1)[1] if (tok.startswith("--") and "=" in tok) else tok
        if not val.startswith("--") and len(val) >= 8:
            out.append(val)
    # Input paths (they may embed node hostnames; Astra R4 P1-10): defense in depth, errors never echo them.
    paths = [args.baseline_report, args.rustkube_report, args.server_version_json, args.bin_dir, args.rc,
             *(args.baseline_node_report or []), *(args.rustkube_node_report or [])]
    for pth in paths:
        if isinstance(pth, str) and pth:
            for form in {pth, os.path.abspath(pth)}:
                if len(form) >= 8:
                    out.append(form)
    return sorted(set(out), key=len, reverse=True)


def _usage_checks(parser: argparse.ArgumentParser, args: argparse.Namespace) -> Tuple[bool, bool]:
    live_mode = bool(args.bin_dir or args.kubeconfig)
    report_mode = not live_mode and bool(args.rustkube_report or args.rustkube_node_report)
    if not args.baseline_report and not args.baseline_node_report:
        parser.error("no K3s baseline: pass --baseline-report and/or --baseline-node-report x N")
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
    return live_mode, report_mode


def _load_baseline(args: argparse.Namespace, errors: List[str]) -> Any:
    archived: Any = None
    if args.baseline_report:
        try:
            archived = load_json(args.baseline_report, "--baseline-report")
        except InputError as exc:
            errors.append(str(exc))
            return None
    if not args.baseline_node_report:
        return archived
    nodes: List[Any] = []
    for i, path in enumerate(args.baseline_node_report):
        try:
            nodes.append(load_json(path, f"--baseline-node-report[{i}]"))
        except InputError as exc:
            errors.append(str(exc))
    if len(nodes) != len(args.baseline_node_report):
        return None
    baseline, berr = reconstruct_baseline(archived, nodes, args.min_latency_samples)
    errors.extend(berr)
    args._baseline_nodes = nodes  # redaction set for unmerged baseline node hostnames
    return baseline


def _live_capture(args: argparse.Namespace, nodes: List[Any], errors: List[str]
                  ) -> Tuple[Any, Optional[Dict[str, Any]], Dict[str, Any], Optional[str]]:
    """Live mode (a). Returns (candidate, binary, identity, local node name)."""
    candidate: Any = None
    identity: Dict[str, Any] = verify_rustkube_identity(None)
    local_node_name: Optional[str] = None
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
    if errors or not identity.get("verified"):
        return candidate, binary, identity, local_node_name
    local_node_name = resolve_local_node_name(
        kubectl, args.kubeconfig, no_kubectl=("--no-kubectl" in (args.measure_arg or []))
    )
    cap = PrivateCaptureDir()
    try:
        cap.open()
        cerr = run_live_capture(args, cap.child_output_path(), kubectl=kubectl, local_node_name=local_node_name,
                                pass_fds=cap.pass_fds)
        ierr = cap.verify()
        if ierr:
            errors.append(ierr)
        elif cerr:
            errors.append(cerr)
        else:
            try:
                local = cap.read_capture()
            except InputError as exc:
                errors.append(str(exc))
            else:
                ierr = cap.verify()
                if ierr:
                    errors.append(ierr)
                else:
                    nodes.insert(0, local)
                    candidate, merr = merge_validated_nodes(nodes, args.min_latency_samples)
                    errors.extend(merr)
    except CaptureDirError as exc:
        errors.append(str(exc))
    except CaptureCancelled as exc:
        errors.append(f"live capture cancelled by {exc.signame}: the capture process group was terminated and "
                      "reaped; no verdict can PASS")
    finally:
        cleanup_problem = cap.cleanup()
        if cleanup_problem:
            errors.append(cleanup_problem)
    return candidate, binary, identity, local_node_name


def _run_comparison(args: argparse.Namespace, live_mode: bool, report_mode: bool) -> Dict[str, Any]:
    errors: List[str] = []
    candidate: Any = None
    identity: Dict[str, Any] = verify_rustkube_identity(None)
    binary: Optional[Dict[str, Any]] = None
    local_node_name: Optional[str] = None
    rc_meta: Optional[Dict[str, Any]] = None
    rc_failed = False
    args._baseline_nodes = []
    if getattr(args, "rc", None):
        try:
            rc_info = _load_rc_hook().verify_rc(
                args.rc,
                args.bin_dir if live_mode else None,
                [SERVER_BINARY_NAME] if live_mode else None,
            )
            rc_meta = {
                k: rc_info[k]
                for k in ("rc_id", "commit", "branch", "profile", "manifest_sha256", "verified_binaries")
            }
        except Exception as exc:
            errors.append(f"RC manifest verification failed: {exc}")
            rc_failed = True
    baseline = _load_baseline(args, errors)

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
    elif not rc_failed:
        candidate, binary, identity, local_node_name = _live_capture(args, nodes, errors)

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
        throughput_tolerance_pct=args.throughput_tolerance_pct,
    )
    if rc_meta is not None:
        report["rc"] = rc_meta
    # Unmerged node hostnames (local capture + peers + baseline nodes, e.g. after a per-node validation
    # failure) are redacted too.
    redact_names = list(_hostnames(*nodes, *args._baseline_nodes))
    if local_node_name and local_node_name not in redact_names:
        redact_names.append(local_node_name)
    redact_names.sort(key=len, reverse=True)
    return redact_report(report, redact_names, secrets=_secret_tokens(args))


def _signal_name(signum: int) -> str:
    try:
        return signal.Signals(signum).name
    except ValueError:
        return f"signal {signum}"


def cancellation_report(mode: str, signum: int, prior: Optional[Dict[str, Any]] = None,
                        secrets: Sequence[str] = ()) -> Dict[str, Any]:
    """FAIL report for a cancellation; keeps the (already redacted) errors of the superseded report."""
    prior_errors = [e for e in _as_list((prior or {}).get("errors")) if isinstance(e, str)]
    return redact_report(failure_report(mode, [
        f"comparison cancelled by {_signal_name(signum)} before its verdict was committed: no verdict can PASS",
        *prior_errors]), [], secrets=secrets)


def commit_verdict(report: Dict[str, Any], guard: "CancelGuard", report_out: Optional[str], mode: str,
                   secrets: Sequence[str] = ()) -> Tuple[Dict[str, Any], int]:
    """The ONE commit boundary shared by cancellation, durability and exit status (Astra R5 P1-7).

    A SIGINT/SIGTERM recorded at any point before the verdict is durably published (capture, comparison,
    cleanup, verdict finalization or the publication itself) turns the verdict into a cancellation FAIL;
    publication is atomic and durable (file + directory fsync); a publication error exits FAIL (and a PASS
    that could not be made durable is retracted by `write_report`). The returned exit status always matches
    the committed verdict; a signal arriving after the commit point cannot change either.
    """
    cancelled = False
    if guard.received:
        report, cancelled = cancellation_report(mode, guard.received[0], report, secrets), True
    if report_out:
        try:
            write_report(pathlib.Path(report_out), report)
            if guard.received and not cancelled:  # arrived during publication: re-publish FAIL
                report, cancelled = cancellation_report(mode, guard.received[0], report, secrets), True
                write_report(pathlib.Path(report_out), report)
        except OSError as exc:
            sys.stderr.write(f"ERROR: report publication failed ({type(exc).__name__}); verdict not "
                             "committed, exit FAIL\n")
            return report, 1
    return report, (0 if report.get("verdict") == "PASS" and not cancelled else 1)


def main(argv: Optional[Sequence[str]] = None) -> int:
    # SIGINT/SIGTERM are deferred (recorded, never raised mid-way) for the WHOLE lifecycle -- parsing,
    # capture, comparison, cleanup, verdict finalization and publication -- not only while a child runs
    # (Astra R5 P1-7); `commit_verdict` turns any recorded signal into a published FAIL.
    with CancelGuard() as guard:
        return _main_guarded(argv, guard)


def _main_guarded(argv: Optional[Sequence[str]], guard: "CancelGuard") -> int:
    argv_list = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    parser.report_out_hint = _prescan_report_out(argv_list)  # type: ignore[attr-defined]
    args = parser.parse_args(argv_list)
    parser.report_out_hint = args.report_out  # type: ignore[attr-defined]
    live_mode, report_mode = _usage_checks(parser, args)
    mode = "live" if live_mode else "report"

    try:
        report = _run_comparison(args, live_mode, report_mode)
    except Exception as exc:
        # Every validation/input failure ends in an atomic FAIL publication, never a crash that leaves a
        # stale PASS report behind (Astra R4 P1-9). Only the exception type is reported (no input echo).
        report = redact_report(failure_report(mode, [
            f"input rejected: unexpected {type(exc).__name__} while validating inputs (malformed report?)"]),
            [], secrets=_secret_tokens(args))
    report, rc = commit_verdict(report, guard, args.report_out, mode, _secret_tokens(args))
    if getattr(args, "rc", None) and report.get("rc"):
        try:
            _load_rc_hook().record_rc(
                args.rc,
                GRAPH_NODE_ID,
                "PASS" if report.get("verdict") == "PASS" else "FAIL",
                str(args.report_out or "stdout"),
                counts_for_gate=bool(report.get("counts_for_gate")),
                verified_binaries=report["rc"].get("verified_binaries"),
            )
        except Exception as exc:
            sys.stderr.write(f"ERROR: failed recording RC result ({type(exc).__name__})\n")
            rc = 1
    if not args.quiet:
        sys.stdout.write(format_text(report))
    return rc


if __name__ == "__main__":
    sys.exit(main())
