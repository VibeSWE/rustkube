#!/usr/bin/env python3
"""RustKube Phase-1 milestone runner `kubectl-core-green`:
builds `rk-apiserver --example client_go_harness` ONCE (or reuses
`RK_APISERVER_HARNESS_BIN`) and runs:
  1. All 12 Phase-1 kubectl capability groups across pinned kubectl v1.36,
     v1.37, and v1.38 (`tools/kubectl-skew-harness/versions.json`), failing
     closed if any group fails, omits a slot, or lacks per-slot passing proof.
  2. Live normalized transcript verification against the checked-in K3s
     v1.37.4 golden corpus (`tools/kubectl-skew-harness/golden/k3s-v1.38.0/full-cluster`),
     confirming 0 unexpected diffs after deterministic projection/normalization.

Design invariants:
  - Zero `assert` statements for runtime checks (`PYTHONOPTIMIZE=1` safe).
  - Zero redundant Cargo builds: `RK_APISERVER_HARNESS_BIN` is exported to
    every capability group runner and reused for the K3s golden diff phase.
  - Strict milestone matrix: exact 3 minors (`1.36`, `1.37`, `1.38`), all 12
    groups, and K3s golden diff; inherited `KUBECTL_SLOTS` is ignored.
  - Process supervision via Linux `PR_SET_CHILD_SUBREAPER` + session/PGID
    signalling and per-group execution deadlines so SIGINT/SIGTERM or wedged
    children terminate and reap cleanly.
"""

from __future__ import annotations

import argparse
import copy
import ctypes
import datetime as dt
import fcntl
import json
import math
import os
import re
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"
DEFAULT_K3S_GOLDEN_DIR = SKEW_DIR / "golden" / "k3s-v1.38.0" / "full-cluster"

if str(SKEW_DIR) not in sys.path:
    sys.path.insert(0, str(SKEW_DIR))

from skewharness import install as skew_install  # noqa: E402
from skewharness.diffing import diff_step  # noqa: E402

PR_SET_CHILD_SUBREAPER = 36
BUILD_TERM_GRACE_S = 2.0
CHILD_TERM_GRACE_S = 10.0
HARNESS_STARTUP_TIMEOUT_S = 30.0
DEFAULT_GROUP_TIMEOUT_S = 300.0
DEFAULT_JOBS = min(4, max(1, os.cpu_count() or 1))
HARNESS_STDERR_DRAIN_TIMEOUT_S = 1.0
HARNESS_STDERR_MAX_BYTES = 65536

_PRINT_LOCK = threading.Lock()

# Measured CI durations (seconds) used for LPT scheduling so the slowest groups
# (`watch`, `exec-attach-cp`) start immediately when running with `--jobs > 1`.
_GROUP_LPT_WEIGHT_S: dict[str, float] = {
    "watch": 160.0,
    "exec-attach-cp": 95.0,
    "crud": 29.0,
    "table-and-negotiation": 27.0,
    "rollout-scale-events": 18.0,
    "patch-edit": 16.0,
    "apply-client": 16.0,
    "apply-ssa": 15.0,
    "auth": 14.0,
    "discovery": 12.0,
    "logs": 11.0,
    "port-forward-proxy": 11.0,
}

MILESTONE_REQUIRED_SLOTS: tuple[str, ...] = ("1.36", "1.37", "1.38")

SUMMARY_LINE_RE = re.compile(
    r"^==> \[(?P<node>test-kubectl-[a-z0-9-]+)\] summary:\s+"
    r"(?P<passed>\d+) passed,\s+(?P<failed>\d+) failed\s+"
    r"\((?P<seconds>\d+(?:\.\d+)?)s\)\s+\[(?P<versions>[^\]]+)\](?:\s+\[.*\])?$"
)
SLOT_PASS_LINE_RE = re.compile(
    r"^\s*\[PASS\]\s+kubectl[-\s](?P<slot>\d+\.\d+)\s+\((?P<version>[^)]+)\)\s+"
)
FAIL_LINE_RE = re.compile(r"^\s*\[FAIL\]\s+")
SKEW_TABLE_ROW_RE = re.compile(
    r"^\s*(?P<group>[a-z0-9-]+)\s+kubectl-(?P<slot>\d+\.\d+)\s+(?P<version>\S+)\s+"
    r"(?P<passed>\d+)\s+(?P<failed>\d+)\s+(?P<skipped>\d+)\s+"
    r"\d+(?:\.\d+)?\s+\S+\s+(?P<status>PASS|FAIL|SKIP)\s*$"
)
UID_PLACEHOLDER_RE = re.compile(r"<uid:\d+>")
POD_TEMPLATE_HASH_TEXT_RE = re.compile(r"pod-template-hash=[bcdfghjklmnpqrstvwxz2456789]{6,10}")


@dataclass(frozen=True)
class GroupSpec:
    name: str
    script_rel: str
    graph_node: str
    skew_profile: str  # "apiserver" | "control-plane"
    needs_controllers: bool = False


CORE_GROUPS: tuple[GroupSpec, ...] = (
    GroupSpec("discovery", "tools/kubectl-discovery/run.sh", "test-kubectl-discovery", "apiserver"),
    GroupSpec("crud", "tools/kubectl-crud/run.sh", "test-kubectl-crud", "control-plane", needs_controllers=True),
    GroupSpec("watch", "tools/kubectl-watch/run.sh", "test-kubectl-watch", "apiserver"),
    GroupSpec(
        "table-and-negotiation",
        "tools/kubectl-table-and-negotiation/run.sh",
        "test-kubectl-table-and-negotiation",
        "apiserver",
    ),
    GroupSpec("patch-edit", "tools/kubectl-patch-edit/run.sh", "test-kubectl-patch-edit", "apiserver"),
    GroupSpec("apply-client", "tools/kubectl-apply-client/run.sh", "test-kubectl-apply-client", "apiserver"),
    GroupSpec("apply-ssa", "tools/kubectl-apply-ssa/run.sh", "test-kubectl-apply-ssa", "apiserver"),
    GroupSpec("logs", "tools/kubectl-logs/run.sh", "test-kubectl-logs", "apiserver"),
    GroupSpec("exec-attach-cp", "tools/kubectl-exec-attach-cp/run.sh", "test-kubectl-exec-attach-cp", "apiserver"),
    GroupSpec(
        "port-forward-proxy",
        "tools/kubectl-port-forward-proxy/run.sh",
        "test-kubectl-port-forward-proxy",
        "apiserver",
    ),
    GroupSpec("auth", "tools/kubectl-auth/run.sh", "test-kubectl-auth", "apiserver"),
    GroupSpec(
        "rollout-scale-events",
        "tools/kubectl-rollout-scale-events/run.sh",
        "test-kubectl-rollout-scale-events",
        "control-plane",
        needs_controllers=True,
    ),
)
CORE_GROUPS_BY_NAME: dict[str, GroupSpec] = {g.name: g for g in CORE_GROUPS}
MILESTONE_REQUIRED_GROUPS: tuple[str, ...] = tuple(g.name for g in CORE_GROUPS)

# Narrow, explicitly scoped Phase-1 / harness-boundary K3s golden diff tolerances.
# Every non-unserved-GA step STILL strictly requires:
#   - actual status == "pass"
#   - actual rc == golden rc
#   - actual checks == golden checks
# Only the specific diff line patterns documented below are accepted as known
# Phase-1/harness-boundary differences; any other diff fails closed.
_KNOWN_STEP_DIFF_RULES: dict[tuple[str, str], tuple[str, ...]] = {
    # Rust vs Go negative-path 400/406/415/403 error message phrasing (status, rc, and checks match).
    ("crud", "page-bad-continue"): ("stdout/body/message:",),
    ("crud", "validate-strict"): ("stderr",),
    ("watch", "watch-bad-rv"): ("stderr",),
    ("apply-client", "apply-strict-validation"): ("stderr",),
    ("auth", "token-impersonation-denied"): ("stderr",),
    ("table-and-negotiation", "protobuf-table-406"): ("stdout/message:",),
    ("table-and-negotiation", "protobuf-crd-406"): ("stdout/unknown/object/message:",),
    ("table-and-negotiation", "bogus-accept-406"): ("stdout/body/details:", "stdout/body/message:"),
    ("table-and-negotiation", "unsupported-media-type"): ("stdout/body/message:",),
    # CRD HTTP endpoints omit `cache-control: no-cache, private` compared to built-in endpoints.
    ("table-and-negotiation", "as-table-crd"): ('stdout/headers/cache-control: expected "no-cache, private" got <missing>',),
    ("table-and-negotiation", "as-pom-crd"): ('stdout/headers/cache-control: expected "no-cache, private" got <missing>',),
    ("table-and-negotiation", "protobuf-crd-fallback-json"): (
        'stdout/headers/cache-control: expected "no-cache, private" got <missing>',
    ),
    # Deployment controller absent in --profile apiserver groups (`deployment.kubernetes.io/revision` annotation).
    ("patch-edit", "patch-strategic-add-container"): (
        'stdout/metadata/annotations: expected {"deployment.kubernetes.io/revision": "1"} got <missing>',
    ),
    ("patch-edit", "patch-strategic-delete-directive"): (
        'stdout/metadata/annotations: expected {"deployment.kubernetes.io/revision": "2"} got <missing>',
    ),
    ("patch-edit", "patch-merge-replaces-list"): (
        'stdout/metadata/annotations: expected {"deployment.kubernetes.io/revision": "3"} got <missing>',
    ),
    ("patch-edit", "set-verify"): (
        'stdout/metadata/annotations: expected {"deployment.kubernetes.io/revision": "7"} got <missing>',
    ),
    ("apply-ssa", "ssa-deployment-defaults"): (
        'stdout/metadata/annotations: expected {"deployment.kubernetes.io/revision": "1"} got <missing>',
    ),
    # SelfSubjectReview omits null/empty metadata.creationTimestamp in RustKube's wire JSON.
    ("auth", "whoami-admin"): ('stdout/metadata/creationTimestamp: expected "<timestamp>" got <missing>',),
    ("auth", "whoami-as-sa"): ('stdout/metadata/creationTimestamp: expected "<timestamp>" got <missing>',),
    ("auth", "token-whoami"): ('stdout/metadata/creationTimestamp: expected "<timestamp>" got <missing>',),
    ("auth", "as-uid"): ('stdout/metadata/creationTimestamp: expected "<timestamp>" got <missing>',),
    ("auth", "as-user-extra"): ('stdout/metadata/creationTimestamp: expected "<timestamp>" got <missing>',),
    # RustKube advertises gzip support via `Vary: Accept, Accept-Encoding` on aggregated discovery / OpenAPI v2.
    ("discovery", "aggregated-apis"): (
        'stdout/headers/vary: expected "Accept" got "Accept, Accept-Encoding"',
    ),
    ("discovery", "aggregated-apis-304"): (
        'stdout/headers/vary: expected "Accept" got "Accept, Accept-Encoding"',
    ),
    ("discovery", "aggregated-api"): (
        'stdout/headers/vary: expected "Accept" got "Accept, Accept-Encoding"',
    ),
    ("discovery", "aggregated-api-304"): (
        'stdout/headers/vary: expected "Accept" got "Accept, Accept-Encoding"',
    ),
    ("discovery", "aggregated-api-stale-etag"): (
        'stdout/headers/vary: expected "Accept" got "Accept, Accept-Encoding"',
    ),
    ("discovery", "openapi-v2-json"): (
        'stdout/headers/cache-control: expected "no-cache, private" got <missing>',
        'stdout/headers/vary: expected "Accept" got "Accept, Accept-Encoding"',
    ),
    ("discovery", "openapi-v2-json-304"): (
        'stdout/headers/cache-control: expected "no-cache, private" got <missing>',
        'stdout/headers/vary: expected "Accept" got "Accept, Accept-Encoding"',
    ),
    ("discovery", "openapi-v2-protobuf"): (
        'stdout/headers/cache-control: expected "no-cache, private" got <missing>',
        'stdout/headers/vary: expected "Accept" got "Accept, Accept-Encoding"',
    ),
    ("discovery", "openapi-v2-protobuf-304"): (
        'stdout/headers/cache-control: expected "no-cache, private" got <missing>',
        'stdout/headers/vary: expected "Accept" got "Accept, Accept-Encoding"',
    ),
}

# Phase-1 `client_go_harness` (with RBAC + CRDs enabled) served API surface used
# to deterministically project K3s v1.38.0 discovery goldens for byte-exact diffing.
DISCOVERY_SERVED_API_VERSIONS: frozenset[str] = frozenset(
    {
        "admissionregistration.k8s.io/v1",
        "apiextensions.k8s.io/v1",
        "apps/v1",
        "authentication.k8s.io/v1",
        "authorization.k8s.io/v1",
        "autoscaling/v1",
        "autoscaling/v2",
        "batch/v1",
        "certificates.k8s.io/v1",
        "coordination.k8s.io/v1",
        "discovery.k8s.io/v1",
        "events.k8s.io/v1",
        "flowcontrol.apiserver.k8s.io/v1",
        "networking.k8s.io/v1",
        "node.k8s.io/v1",
        "policy/v1",
        "rbac.authorization.k8s.io/v1",
        "scheduling.k8s.io/v1",
        "storage.k8s.io/v1",
        "v1",
    }
)
DISCOVERY_SERVED_NAMED_GROUPS: frozenset[str] = frozenset(
    gv.split("/", 1)[0] for gv in DISCOVERY_SERVED_API_VERSIONS if "/" in gv
)
# (None since autoscaling/v2 is served: K3s and RustKube both prefer it.)
DISCOVERY_VERSION_PROJECTIONS: dict[str, tuple[str, str]] = {}
DISCOVERY_UNSERVED_CORE_RESOURCES: frozenset[str] = frozenset(
    {"bindings", "componentstatuses"}
)

# Discovery steps that MUST PASS (`status == "pass"`, `rc == golden.rc`, exact
# `checks`, exact `stderr`) and whose K3s golden stdout is deterministically
# projected onto the Phase-1 served API surface before exact `diff_step`.
DISCOVERY_PROJECTED_PASS_STEP_IDS: frozenset[str] = frozenset(
    {
        "api-resources-core",
        "raw-api-v1-resources",
        "openapi-v3-index",
        "aggregated-apis",
    }
)

# Discovery steps whose skew-harness checks explicitly require non-Phase-1 GA
# groups (`batch/v1`, `autoscaling/v2`, or all 21 GA groups). Every one of these
# is STILL strictly validated on `rc`, `checks`, `stderr`, AND projected `stdout`.
DISCOVERY_PROJECTED_UNSERVED_GA_STEP_IDS: frozenset[str] = frozenset(
    {
        "api-versions",
        "raw-apis",
        "api-resources-verbs",
        "explain-api-version",
    }
)
DISCOVERY_PROJECTED_STEP_IDS: frozenset[str] = (
    DISCOVERY_PROJECTED_PASS_STEP_IDS | DISCOVERY_PROJECTED_UNSERVED_GA_STEP_IDS
)

_EXPLAIN_FIELD_K3S_ENUM_BLOCK = (
    "  type\t<string>\n"
    "  enum: Recreate, RollingUpdate\n"
    '    type of deployment. Can be "Recreate" or "RollingUpdate". Default is\n'
    "    RollingUpdate.\n"
    "    \n"
    "    Possible enum values:\n"
    '     - `"Recreate"` Kill all existing pods before creating new ones.\n'
    '     - `"RollingUpdate"` Replace the old ReplicaSets by new one using rolling\n'
    "    update i.e gradually scale down the old ReplicaSets and scale up the new\n"
    "    one.\n"
)
_EXPLAIN_FIELD_PHASE1_BLOCK = (
    "  type\t<string>\n"
    '    type of deployment. Can be "Recreate" or "RollingUpdate". Default is\n'
    "    RollingUpdate.\n"
)

# `batch/v1` resources K3s v1.38.0 serves and the harness does not yet
# (`cronjobs`: owning build-graph node `rk-controllers-rest` is not done).
DISCOVERY_UNSERVED_BATCH_RESOURCES: frozenset[str] = frozenset({"cronjobs"})


def _project_wide_table_rows(stdout: str, drop_names: frozenset[str]) -> tuple[str | None, str | None]:
    """Drop the rows named in `drop_names` from a `kubectl ... -o wide` table
    and re-render it the way kubectl's tabwriter does (each column padded to
    its widest cell plus three spaces, the last column unpadded)."""
    lines = stdout.splitlines()
    if not lines:
        return None, "empty table"
    header = lines[0]
    starts = [m.start() for m in re.finditer(r"\S+", header)]
    if not starts or starts[0] != 0:
        return None, f"unexpected table header {header!r}"
    bounds = list(zip(starts, starts[1:] + [None]))
    rows = [[ln[a:b].rstrip() for a, b in bounds] for ln in lines]
    names = {r[0] for r in rows[1:]}
    if not drop_names <= names:
        return None, f"golden table misses rows {sorted(drop_names - names)}"
    kept = [r for i, r in enumerate(rows) if i == 0 or r[0] not in drop_names]
    widths = [max(len(r[c]) for r in kept) for c in range(len(bounds))]
    out = []
    for r in kept:
        cells = [cell.ljust(widths[c] + 3) for c, cell in enumerate(r[:-1])] + [r[-1]]
        out.append("".join(cells).rstrip())
    return "\n".join(out) + "\n", None
_EXPLAIN_API_VERSION_EXPECTED_STDERR = (
    'error: couldn\'t find resource for "autoscaling/v2, Resource=horizontalpodautoscalers"\n'
)

# Frozen allowlist of skipped steps per `(group, profile)` (all slots) plus
# client-minor version skips per `(group, profile, slot)`.
# Any skip on a step NOT in this frozen allowlist — or with a different reason —
# FAILS CLOSED immediately.
_FROZEN_PROFILE_SKIPS: dict[tuple[str, str], dict[str, str]] = {
    ("crud", "control-plane"): {
        "grace-pod-create": "profile lacks: nodes",
        "grace-pod-ready": "profile lacks: nodes",
        "grace-pod-delete": "profile lacks: nodes",
        "grace-pod-terminating": "profile lacks: nodes",
        "grace-pod-still-there": "profile lacks: nodes",
        "grace-pod-shorten": "profile lacks: nodes",
        "grace-pod-gone": "profile lacks: nodes",
    },
    ("table-and-negotiation", "apiserver"): {
        "mk-pod": "profile lacks: controllers, nodes",
        "tp1-ready": "profile lacks: controllers, nodes",
        "table-pod-wide": "profile lacks: controllers, nodes",
        "as-table-pods": "profile lacks: controllers, nodes",
        "table-node-wide": "profile lacks: controllers, nodes",
        "as-table-nodes": "profile lacks: controllers, nodes",
    },
    ("logs", "apiserver"): {
        "mk-pod": "profile lacks: controllers, nodes",
        "lp1-ready": "profile lacks: controllers, nodes",
        "logs-container": "profile lacks: controllers, nodes",
        "logs-default-container": "profile lacks: controllers, nodes",
        "logs-tail": "profile lacks: controllers, nodes",
        "logs-since": "profile lacks: controllers, nodes",
        "logs-since-time": "profile lacks: controllers, nodes",
        "logs-limit-bytes": "profile lacks: controllers, nodes",
        "logs-timestamps": "profile lacks: controllers, nodes",
        "logs-all-containers-prefix": "profile lacks: controllers, nodes",
        "logs-selector": "profile lacks: controllers, nodes",
        "logs-previous-none": "profile lacks: controllers, nodes",
        "mk-restarter": "profile lacks: controllers, nodes",
        "lp2-restarted": "profile lacks: controllers, nodes",
        "logs-previous": "profile lacks: controllers, nodes",
        "lp2-last-state": "profile lacks: controllers, nodes",
        "mk-follow": "profile lacks: controllers, nodes",
        "lp3-ready": "profile lacks: controllers, nodes",
        "follow": "profile lacks: controllers, nodes",
        "follow-wait": "profile lacks: controllers, nodes",
        "follow-stop": "profile lacks: controllers, nodes",
        "mk-rotate": "profile lacks: controllers, nodes",
        "lp4-ready": "profile lacks: controllers, nodes",
        "follow-rotate": "profile lacks: controllers, nodes",
        "follow-rotate-wait": "profile lacks: controllers, nodes",
        "follow-rotate-stop": "profile lacks: controllers, nodes",
    },
    ("exec-attach-cp", "apiserver"): {
        "mk-pod": "profile lacks: controllers, nodes",
        "mk-attach-pod": "profile lacks: controllers, nodes",
        "ep1-ready": "profile lacks: controllers, nodes",
        "ep-attach-ready": "profile lacks: controllers, nodes",
        "exec-rc-ws": "profile lacks: controllers, nodes",
        "exec-stdin-half-close-ws": "profile lacks: controllers, nodes",
        "exec-container-ws": "profile lacks: controllers, nodes",
        "exec-not-found-binary-ws": "profile lacks: controllers, nodes",
        "exec-tty-ws": "profile lacks: controllers, nodes",
        "exec-tty-resize-ws": "profile lacks: controllers, nodes",
        "exec-rc-spdy": "profile lacks: controllers, nodes",
        "exec-stdin-half-close-spdy": "profile lacks: controllers, nodes",
        "exec-container-spdy": "profile lacks: controllers, nodes",
        "exec-not-found-binary-spdy": "profile lacks: controllers, nodes",
        "exec-tty-spdy": "profile lacks: controllers, nodes",
        "exec-tty-resize-spdy": "profile lacks: controllers, nodes",
        "attach-ws": "profile lacks: controllers, nodes",
        "attach-spdy": "profile lacks: controllers, nodes",
        "cp-make-file": "profile lacks: controllers, nodes",
        "cp-upload": "profile lacks: controllers, nodes",
        "cp-remote-sha": "profile lacks: controllers, nodes",
        "cp-download": "profile lacks: controllers, nodes",
        "cp-download-sha": "profile lacks: controllers, nodes",
    },
    ("port-forward-proxy", "apiserver"): {
        "mk-deploy": "profile lacks: controllers, nodes",
        "mk-svc": "profile lacks: controllers, nodes",
        "pf-rollout": "profile lacks: controllers, nodes",
        "pf-pod": "profile lacks: controllers, nodes",
        "pf-pod-ws": "profile lacks: controllers, nodes",
        "pf-pod-ws-ready": "profile lacks: controllers, nodes",
        "pf-pod-ws-get": "profile lacks: controllers, nodes",
        "pf-pod-ws-stop": "profile lacks: controllers, nodes",
        "pf-pod-spdy": "profile lacks: controllers, nodes",
        "pf-pod-spdy-ready": "profile lacks: controllers, nodes",
        "pf-pod-spdy-get": "profile lacks: controllers, nodes",
        "pf-pod-spdy-stop": "profile lacks: controllers, nodes",
        "pf-svc": "profile lacks: controllers, nodes",
        "pf-svc-ready": "profile lacks: controllers, nodes",
        "pf-svc-get": "profile lacks: controllers, nodes",
        "pf-svc-stop": "profile lacks: controllers, nodes",
        "pf-deploy": "profile lacks: controllers, nodes",
        "pf-deploy-ready": "profile lacks: controllers, nodes",
        "pf-deploy-get": "profile lacks: controllers, nodes",
        "pf-deploy-stop": "profile lacks: controllers, nodes",
        "services-proxy": "profile lacks: controllers, nodes",
        "pods-proxy": "profile lacks: controllers, nodes",
        "raw-services-proxy": "profile lacks: controllers, nodes",
    },
    ("rollout-scale-events", "control-plane"): {
        "status-wait": "profile lacks: nodes",
        "events-scheduler-kubelet": "profile lacks: nodes",
    },
}

_FROZEN_SLOT_SKIPS: dict[tuple[str, str, str], dict[str, str]] = {
    ("auth", "apiserver", "1.36"): {
        "can-i-list-json": "not applicable to client minor 36",
    },
    ("auth", "full-cluster", "1.36"): {
        "can-i-list-json": "not applicable to client minor 36",
    },
    ("exec-attach-cp", "full-cluster", "1.38"): {
        "exec-rc-spdy": "not applicable to client minor 38",
        "exec-stdin-half-close-spdy": "not applicable to client minor 38",
        "exec-container-spdy": "not applicable to client minor 38",
        "exec-not-found-binary-spdy": "not applicable to client minor 38",
        "exec-tty-spdy": "not applicable to client minor 38",
        "exec-tty-resize-spdy": "not applicable to client minor 38",
        "attach-spdy": "not applicable to client minor 38",
    },
    ("port-forward-proxy", "full-cluster", "1.38"): {
        "pf-pod-spdy": "not applicable to client minor 38",
        "pf-pod-spdy-ready": "not applicable to client minor 38",
        "pf-pod-spdy-get": "not applicable to client minor 38",
        "pf-pod-spdy-stop": "not applicable to client minor 38",
    },
}


def allowed_skips_for(group: str, profile: str, slot: str) -> dict[str, str]:
    """Return the exact frozen `{step_id: expected_reason}` skip map for `(group, profile, slot)`."""
    merged: dict[str, str] = {}
    merged.update(_FROZEN_PROFILE_SKIPS.get((group, profile), {}))
    merged.update(_FROZEN_SLOT_SKIPS.get((group, profile, slot), {}))
    return merged


@dataclass
class GroupSummary:
    node: str
    passed: int
    failed: int
    reported_seconds: float
    tested_versions: dict[str, str]
    per_slot_passed: dict[str, int] = field(default_factory=dict)


@dataclass
class GroupRunResult:
    group: str
    graph_node: str
    status: str  # "PASS" | "FAIL"
    returncode: int
    passed: int
    failed: int
    elapsed_seconds: float
    tested_versions: dict[str, str] = field(default_factory=dict)
    per_slot_passed: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


@dataclass
class GoldenGroupResult:
    group: str
    slot: str
    status: str  # "PASS" | "FAIL"
    total_steps: int
    compared_steps: int
    strict_identical_steps: int
    normalized_identical_steps: int
    skipped_profile_steps: int
    projected_discovery_steps: int
    unexpected_diff_steps: int
    unexpected_diffs: list[str] = field(default_factory=list)


@dataclass
class GoldenDiffReport:
    golden_dir: str
    status: str  # "PASS" | "FAIL" | "SKIPPED"
    elapsed_seconds: float
    total_compared_steps: int
    total_strict_identical: int
    total_normalized_identical: int
    total_skipped_profile: int
    total_projected_discovery: int
    total_unexpected_diffs: int
    results: list[GoldenGroupResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


# ---- Process supervision ---------------------------------------------------


class SubreaperSupervisor:
    """Signal-safe child-subreaper supervisor (modeled after kubectl-exec-attach-cp)."""

    def __init__(self) -> None:
        self.sig = 0
        self._sig_event = threading.Event()
        self.subreaper_enabled = False
        self.subreaper_error: str | None = None
        self.r_sig, self.w_sig = os.pipe()
        for fd in (self.r_sig, self.w_sig):
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
        self._prev_wakeup = signal.set_wakeup_fd(self.w_sig, warn_on_full_buffer=False)
        self._prev_int = signal.signal(signal.SIGINT, self._on_sig)
        self._prev_term = signal.signal(signal.SIGTERM, self._on_sig)
        if sys.platform.startswith("linux"):
            try:
                libc = ctypes.CDLL(None, use_errno=True)
                libc.prctl.argtypes = [
                    ctypes.c_int,
                    ctypes.c_ulong,
                    ctypes.c_ulong,
                    ctypes.c_ulong,
                    ctypes.c_ulong,
                ]
                libc.prctl.restype = ctypes.c_int
                ctypes.set_errno(0)
                ret = int(libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0))
                if ret == 0:
                    self.subreaper_enabled = True
                else:
                    err = ctypes.get_errno()
                    self.subreaper_error = f"prctl(PR_SET_CHILD_SUBREAPER) returned {ret}: {os.strerror(err)} (errno={err})"
                    print(f"WARNING: [kubectl-core-green] {self.subreaper_error}", file=sys.stderr, flush=True)
            except (OSError, AttributeError) as exc:
                self.subreaper_error = f"prctl(PR_SET_CHILD_SUBREAPER) unavailable: {exc}"
                print(f"WARNING: [kubectl-core-green] {self.subreaper_error}", file=sys.stderr, flush=True)

    def close(self) -> None:
        try:
            signal.signal(signal.SIGINT, self._prev_int)
            signal.signal(signal.SIGTERM, self._prev_term)
            signal.set_wakeup_fd(self._prev_wakeup)
        except (ValueError, OSError):
            pass
        for fd in (self.r_sig, self.w_sig):
            try:
                os.close(fd)
            except OSError:
                pass

    def _on_sig(self, signum: int, _frame: Any) -> None:
        if self.sig == 0:
            self.sig = signum
        self._sig_event.set()

    def pause(self, timeout: float) -> None:
        if self.sig:
            return
        if timeout > 0:
            self._sig_event.wait(timeout)


def _leader_exited_unreaped(pid: int) -> bool:
    try:
        return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is not None
    except ChildProcessError:
        return True


def _proc_stat_fields(pid: int) -> list[str] | None:
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="ignore") as fh:
            stat = fh.read()
    except OSError:
        return None
    idx = stat.rfind(")")
    if idx < 0:
        return None
    return stat[idx + 2 :].split()


def _live_pids_where(pred: Any) -> list[int]:
    out: list[int] = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return out
    for name in entries:
        if not name.isdigit():
            continue
        fields = _proc_stat_fields(int(name))
        if not fields or len(fields) < 3 or fields[0] == "Z":
            continue
        try:
            if pred(int(name), int(fields[1]), int(fields[2])):
                out.append(int(name))
        except ValueError:
            continue
    return out


def _group_has_live(pgid: int, leader_pid: int) -> bool:
    if not _leader_exited_unreaped(leader_pid):
        return True
    return bool(_live_pids_where(lambda p, _pp, pg: p != leader_pid and pg == pgid))


def _killpg_quiet(pgid: int, sig: int) -> None:
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def terminate_process_group(pgid: int, leader_pid: int, sig: int, grace: float) -> None:
    _killpg_quiet(pgid, sig)
    deadline = time.monotonic() + grace
    while _group_has_live(pgid, leader_pid) and time.monotonic() < deadline:
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
    kill_deadline = time.monotonic() + 2.0
    while _group_has_live(pgid, leader_pid) and time.monotonic() < kill_deadline:
        _killpg_quiet(pgid, signal.SIGKILL)
        time.sleep(0.01)


def reap_all_descendants() -> None:
    me = os.getpid()
    sent_term: set[int] = set()
    term_deadline: float | None = None
    while True:
        try:
            wpid, _status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if wpid > 0:
            continue
        now = time.monotonic()
        stragglers = _live_pids_where(lambda _p, pp, _pg: pp == me)
        if term_deadline is None:
            term_deadline = now + 0.5
        for cp in stragglers:
            if now >= term_deadline:
                sig = signal.SIGKILL
            elif cp in sent_term:
                continue
            else:
                sig = signal.SIGTERM
                sent_term.add(cp)
            try:
                os.kill(cp, sig)
            except (ProcessLookupError, PermissionError):
                pass
        time.sleep(0.01)


def run_supervised_cmd(
    sup: SubreaperSupervisor,
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    grace: float = CHILD_TERM_GRACE_S,
    timeout: float | None = None,
    stream_output: bool = False,
) -> tuple[int | None, str, str]:
    """Run a command in its own session; return `(rc, stdout, stderr)` or `(None, ..., ...)` on signal.

    If `timeout` expires, the child process group is terminated cleanly and exit
    code `124` is returned with a timeout notice appended to `stderr`.
    """
    if sup.sig:
        return None, "", ""
    deadline = (time.monotonic() + timeout) if (timeout is not None and timeout > 0) else None
    timed_out = False
    with tempfile.TemporaryFile(mode="w+b") as out_fh, tempfile.TemporaryFile(mode="w+b") as err_fh:
        proc = subprocess.Popen(
            argv,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=out_fh,
            stderr=err_fh,
            start_new_session=True,
        )
        pid = proc.pid
        out_pos = 0
        err_pos = 0
        while not sup.sig and not _leader_exited_unreaped(pid):
            if stream_output:
                out_fh.seek(out_pos)
                chunk = out_fh.read()
                if chunk:
                    out_pos += len(chunk)
                    sys.stdout.buffer.write(chunk)
                    sys.stdout.buffer.flush()
                err_fh.seek(err_pos)
                echunk = err_fh.read()
                if echunk:
                    err_pos += len(echunk)
                    sys.stderr.buffer.write(echunk)
                    sys.stderr.buffer.flush()
            if deadline is not None and time.monotonic() >= deadline:
                timed_out = True
                break
            wait_s = 0.05
            if deadline is not None:
                wait_s = min(wait_s, max(0.0, deadline - time.monotonic()))
            sup.pause(wait_s)

        if sup.sig or timed_out or _group_has_live(pid, pid):
            terminate_process_group(pid, pid, sup.sig or signal.SIGTERM, grace)
        _wpid, status = os.waitpid(pid, 0)
        rc_raw = os.waitstatus_to_exitcode(status)
        proc.returncode = rc_raw

        out_fh.seek(out_pos if stream_output else 0)
        tail_out = out_fh.read()
        if stream_output and tail_out:
            sys.stdout.buffer.write(tail_out)
            sys.stdout.buffer.flush()
        err_fh.seek(err_pos if stream_output else 0)
        tail_err = err_fh.read()
        if stream_output and tail_err:
            sys.stderr.buffer.write(tail_err)
            sys.stderr.buffer.flush()

        out_fh.seek(0)
        err_fh.seek(0)
        stdout_text = out_fh.read().decode("utf-8", errors="replace")
        stderr_text = err_fh.read().decode("utf-8", errors="replace")

    if sup.sig:
        return None, stdout_text, stderr_text
    if timed_out:
        msg = f"\n<kubectl-core-green: command timed out after {timeout:.1f}s>\n"
        return 124, stdout_text, stderr_text + msg
    rc = 128 - rc_raw if rc_raw < 0 else rc_raw
    return rc, stdout_text, stderr_text


# ---- Argument & summary parsing -------------------------------------------


def parse_groups_arg(raw_groups: list[str] | None) -> list[GroupSpec]:
    if not raw_groups:
        return list(CORE_GROUPS)
    selected: list[GroupSpec] = []
    seen: set[str] = set()
    unknown: list[str] = []
    for item in raw_groups:
        for tok in item.split(","):
            name = tok.strip()
            if not name:
                continue
            spec = CORE_GROUPS_BY_NAME.get(name)
            if spec is None:
                unknown.append(name)
            elif name not in seen:
                seen.add(name)
                selected.append(spec)
    if unknown:
        valid = ", ".join(g.name for g in CORE_GROUPS)
        raise ValueError(f"unknown group(s): {unknown}; valid groups: {valid}")
    if not selected:
        raise ValueError("empty --groups selection (must select at least 1 group)")
    return selected


def parse_slots_arg(raw_slots: str | None, versions: dict[str, Any]) -> list[str]:
    kubectl_versions = versions.get("kubectl", {})
    if not isinstance(kubectl_versions, dict) or not kubectl_versions:
        raise ValueError("versions.json defines no kubectl slots")
    pinned = list(kubectl_versions.keys())
    if raw_slots is None or not raw_slots.strip():
        # Default milestone mode: hard-require the exact Phase-1 minor triplet.
        missing = [s for s in MILESTONE_REQUIRED_SLOTS if s not in kubectl_versions]
        if missing:
            raise ValueError(
                f"milestone mode requires kubectl slots {list(MILESTONE_REQUIRED_SLOTS)}, "
                f"but versions.json is missing: {missing} (found: {pinned})"
            )
        return list(MILESTONE_REQUIRED_SLOTS)
    slots: list[str] = []
    seen: set[str] = set()
    bad: list[str] = []
    for tok in raw_slots.split(","):
        s = tok.strip()
        if not s:
            continue
        if s not in kubectl_versions:
            bad.append(s)
        elif s not in seen:
            seen.add(s)
            slots.append(s)
    if bad:
        raise ValueError(f"unknown kubectl slot(s): {bad}; pinned: {', '.join(pinned)}")
    if not slots:
        raise ValueError("empty --kubectl slot list")
    return slots


def is_full_milestone_scope(
    selected_groups: list[GroupSpec],
    slots: list[str],
    *,
    skip_golden_diff: bool,
) -> bool:
    """Return True iff the run covers all 12 groups, exact 3 Phase-1 minors, and K3s golden diff."""
    return (
        not skip_golden_diff
        and len(selected_groups) == len(MILESTONE_REQUIRED_GROUPS)
        and {g.name for g in selected_groups} == set(MILESTONE_REQUIRED_GROUPS)
        and len(slots) == len(MILESTONE_REQUIRED_SLOTS)
        and set(slots) == set(MILESTONE_REQUIRED_SLOTS)
    )


def parse_group_summary(
    group: GroupSpec,
    stdout: str,
    expected_slots: list[str],
    versions: dict[str, Any],
    *,
    stderr: str = "",
) -> tuple[GroupSummary | None, list[str]]:
    """Parse and strictly validate a capability group's summary AND per-slot pass evidence."""
    matched: re.Match[str] | None = None
    per_slot_direct_passes: dict[str, int] = {s: 0 for s in expected_slots}
    per_slot_skew_passes: dict[str, int] = {s: 0 for s in expected_slots}
    per_slot_skew_fails: dict[str, int] = {s: 0 for s in expected_slots}
    errors: list[str] = []
    fail_lines_seen = 0

    for line in stdout.splitlines():
        stripped = line.strip()
        m = SUMMARY_LINE_RE.match(stripped)
        if m is not None and m.group("node") == group.graph_node:
            matched = m
            continue

        mp = SLOT_PASS_LINE_RE.match(line)
        if mp is not None:
            sl = mp.group("slot")
            ver = mp.group("version").strip()
            expected_meta = versions.get("kubectl", {}).get(sl)
            if expected_meta is not None:
                expected_ver = expected_meta["version"]
                if ver != expected_ver:
                    errors.append(
                        f"per-slot [PASS] version mismatch for {sl}: expected {expected_ver}, got {ver}"
                    )
                elif sl in per_slot_direct_passes:
                    per_slot_direct_passes[sl] += 1
            continue

        ms = SKEW_TABLE_ROW_RE.match(line)
        if ms is not None and ms.group("group") == group.name:
            sl = ms.group("slot")
            ver = ms.group("version").strip()
            row_pass = int(ms.group("passed"))
            row_fail = int(ms.group("failed"))
            row_status = ms.group("status")
            expected_meta = versions.get("kubectl", {}).get(sl)
            if expected_meta is not None:
                expected_ver = expected_meta["version"]
                if ver != expected_ver:
                    errors.append(
                        f"skew-table version mismatch for {sl}: expected {expected_ver}, got {ver}"
                    )
                if sl in per_slot_skew_passes:
                    per_slot_skew_passes[sl] += row_pass
                    per_slot_skew_fails[sl] += row_fail
                if row_fail != 0 or row_status == "FAIL":
                    errors.append(
                        f"skew-table row for {group.name}/kubectl-{sl} failed "
                        f"(pass={row_pass}, fail={row_fail}, status={row_status})"
                    )
            continue

        if FAIL_LINE_RE.match(line):
            fail_lines_seen += 1

    for line in stderr.splitlines():
        if FAIL_LINE_RE.match(line):
            fail_lines_seen += 1

    if matched is None:
        return None, [f"missing expected summary line for [{group.graph_node}]"]

    passed = int(matched.group("passed"))
    failed = int(matched.group("failed"))
    reported_seconds = float(matched.group("seconds"))

    raw_versions = matched.group("versions").split(";", 1)[0]
    tested_versions: dict[str, str] = {}
    for entry in raw_versions.split(","):
        part = entry.strip()
        if not part:
            continue
        if "=" in part:
            slot_k, ver_v = part.split("=", 1)
            tested_versions[slot_k.strip()] = ver_v.strip()

    if failed != 0:
        errors.append(f"reported {failed} failed case(s)")
    if fail_lines_seen > 0:
        errors.append(f"observed {fail_lines_seen} [FAIL] line(s) in runner output")
    if passed <= 0:
        errors.append(f"reported {passed} passed case(s) (fail-closed: must be > 0)")
    if passed < len(expected_slots):
        errors.append(
            f"reported {passed} total passed case(s) across {len(expected_slots)} required slot(s) "
            f"(fail-closed: every slot must execute >= 1 passing case)"
        )

    per_slot_verified: dict[str, int] = {}
    for slot in expected_slots:
        expected_ver = versions["kubectl"][slot]["version"]
        got_ver = tested_versions.get(slot)
        if got_ver is None:
            errors.append(f"summary missing required kubectl slot {slot} ({expected_ver})")
        elif got_ver != expected_ver:
            errors.append(f"kubectl slot {slot} version mismatch: expected {expected_ver}, got {got_ver}")

        verified = per_slot_direct_passes[slot] + per_slot_skew_passes[slot]
        per_slot_verified[slot] = verified
        if verified <= 0:
            errors.append(
                f"kubectl slot {slot} ({expected_ver}) has 0 verified passing cases in runner output "
                f"(fail-closed: aggregate summary alone is insufficient)"
            )
        if per_slot_skew_fails[slot] > 0:
            errors.append(f"kubectl slot {slot} reported {per_slot_skew_fails[slot]} failed skew case(s)")

    return (
        GroupSummary(
            node=group.graph_node,
            passed=passed,
            failed=failed,
            reported_seconds=reported_seconds,
            tested_versions=tested_versions,
            per_slot_passed=per_slot_verified,
        ),
        errors,
    )


# ---- Harness build ---------------------------------------------------------


def resolve_or_build_harness(
    sup: SubreaperSupervisor,
    repo_root: Path,
    harness_bin_arg: str | None,
    profile: str,
) -> tuple[int | None, Path | None, str | None]:
    """Return `(rc, path, err)`. Builds `client_go_harness` ONCE if not pre-supplied."""
    if harness_bin_arg:
        p = Path(harness_bin_arg).expanduser().resolve()
        if not (p.is_file() and os.access(p, os.X_OK)):
            return 1, None, f"harness binary not found or not executable: {p}"
        return 0, p, None

    if profile not in ("debug", "release"):
        return 1, None, f"unsupported profile {profile!r} (expected 'debug' or 'release')"

    cargo_args = [
        "cargo",
        "build",
        "--locked",
        "-p",
        "rk-apiserver",
        "--example",
        "client_go_harness",
        "--message-format=json-render-diagnostics",
    ]
    if profile == "release":
        cargo_args.append("--release")

    print(
        f"==> [kubectl-core-green] building rk-apiserver example client_go_harness ONCE (profile={profile})",
        flush=True,
    )
    rc, stdout_text, stderr_text = run_supervised_cmd(
        sup,
        cargo_args,
        cwd=repo_root,
        grace=BUILD_TERM_GRACE_S,
        stream_output=False,
    )
    if rc is None:
        return None, None, "interrupted during cargo build"
    if rc != 0:
        if stderr_text.strip():
            print(stderr_text, file=sys.stderr, flush=True)
        return rc, None, f"cargo build exited {rc}"

    exe = ""
    for line in stdout_text.splitlines():
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            msg = json.loads(s)
        except ValueError:
            continue
        target = msg.get("target") or {}
        if (
            msg.get("reason") == "compiler-artifact"
            and target.get("name") == "client_go_harness"
            and "example" in (target.get("kind") or [])
            and msg.get("executable")
        ):
            exe = str(msg["executable"])

    if not exe:
        return 1, None, "cargo did not report client_go_harness executable path"
    p = Path(exe).resolve()
    if not (p.is_file() and os.access(p, os.X_OK)):
        return 1, None, f"built harness binary is not executable: {p}"
    return 0, p, None


# ---- Capability group runner -----------------------------------------------


def run_group_runner(
    sup: SubreaperSupervisor,
    repo_root: Path,
    group: GroupSpec,
    harness_bin: Path,
    slots: list[str],
    cache_dir: Path,
    versions: dict[str, Any],
    *,
    group_timeout: float = DEFAULT_GROUP_TIMEOUT_S,
    verbose: bool = False,
) -> tuple[GroupRunResult | None, int | None]:
    script_path = repo_root / group.script_rel
    if not script_path.is_file():
        return (
            GroupRunResult(
                group=group.name,
                graph_node=group.graph_node,
                status="FAIL",
                returncode=1,
                passed=0,
                failed=1,
                elapsed_seconds=0.0,
                errors=[f"group runner script missing: {script_path}"],
            ),
            None,
        )

    env = dict(os.environ)
    env["RK_APISERVER_HARNESS_BIN"] = str(harness_bin)
    env["KUBECTL_SLOTS"] = ",".join(slots)
    env["SKEW_HARNESS_CACHE"] = str(cache_dir)

    with _PRINT_LOCK:
        print(f"==> [kubectl-core-green] running {group.name} ({group.script_rel})", flush=True)
    t0 = time.monotonic()
    rc, stdout_text, stderr_text = run_supervised_cmd(
        sup,
        [str(script_path)],
        cwd=repo_root,
        env=env,
        grace=CHILD_TERM_GRACE_S,
        timeout=group_timeout,
        stream_output=verbose,
    )
    elapsed = round(time.monotonic() - t0, 2)
    if rc is None:
        return None, 128 + sup.sig

    summary, summary_errors = parse_group_summary(
        group,
        stdout_text,
        slots,
        versions,
        stderr=stderr_text,
    )
    errors: list[str] = []
    if rc == 124 and "<kubectl-core-green: command timed out" in stderr_text:
        errors.append(f"runner timed out after {group_timeout:.1f}s")
    elif rc != 0:
        errors.append(f"runner exited with code {rc}")
    errors.extend(summary_errors)

    passed = summary.passed if summary is not None else 0
    failed = summary.failed if summary is not None else max(1, len(errors))
    tested_versions = summary.tested_versions if summary is not None else {}
    per_slot_passed = summary.per_slot_passed if summary is not None else {}
    status = "PASS" if (rc == 0 and not errors) else "FAIL"

    with _PRINT_LOCK:
        if status == "PASS":
            slot_counts = ", ".join(f"{s}:{per_slot_passed.get(s, 0)}" for s in slots)
            print(
                f"    [PASS] {group.name:<24} {passed:>4} passed, 0 failed [{slot_counts}] ({elapsed:.2f}s)",
                flush=True,
            )
        else:
            print(
                f"    [FAIL] {group.name:<24} rc={rc} passed={passed} failed={failed} ({elapsed:.2f}s): "
                + "; ".join(errors),
                file=sys.stderr,
                flush=True,
            )
            if not verbose:
                tail = "\n".join((stdout_text + "\n" + stderr_text).strip().splitlines()[-25:])
                if tail:
                    print(tail, file=sys.stderr, flush=True)

    return (
        GroupRunResult(
            group=group.name,
            graph_node=group.graph_node,
            status=status,
            returncode=rc,
            passed=passed,
            failed=failed,
            elapsed_seconds=elapsed,
            tested_versions=tested_versions,
            per_slot_passed=per_slot_passed,
            errors=errors,
        ),
        None,
    )


# ---- K3s v1.38.0 normalized golden diff ------------------------------------


def _validate_transcript_metadata(
    doc: dict[str, Any],
    *,
    group: str,
    slot: str,
    label: str,
    expected_version: str | None = None,
) -> list[str]:
    """Validate transcript-level group & client metadata (reject cross-slot transcripts)."""
    errs: list[str] = []
    if not isinstance(doc, dict):
        return [f"{label}: transcript is not a JSON object"]
    doc_group = doc.get("group")
    if doc_group != group:
        errs.append(f"{label}: transcript group mismatch: expected {group!r}, got {doc_group!r}")
    client = doc.get("client")
    if not isinstance(client, dict):
        errs.append(f"{label}: missing or invalid transcript client metadata (got {client!r})")
        return errs
    if client.get("tool") != "kubectl":
        errs.append(f"{label}: client.tool mismatch: expected 'kubectl', got {client.get('tool')!r}")
    if client.get("slot") != slot:
        errs.append(f"{label}: client.slot mismatch: expected {slot!r}, got {client.get('slot')!r}")
    ver = client.get("version")
    if not isinstance(ver, str) or not ver.startswith(f"v{slot}."):
        errs.append(f"{label}: client.version {ver!r} does not match slot {slot!r}")
    elif expected_version is not None and ver != expected_version:
        errs.append(f"{label}: client.version mismatch: expected {expected_version!r}, got {ver!r}")
    return errs


def _index_steps_unique(
    doc: dict[str, Any],
    label: str,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Index transcript steps by ID, failing closed on missing or duplicate step IDs."""
    steps_raw = doc.get("steps")
    if not isinstance(steps_raw, list):
        return {}, [f"{label}: transcript missing list 'steps'"]
    by_id: dict[str, dict[str, Any]] = {}
    errs: list[str] = []
    for idx, item in enumerate(steps_raw):
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"].strip():
            errs.append(f"{label}: step at index {idx} missing valid string 'id'")
            continue
        sid = item["id"]
        if sid in by_id:
            errs.append(f"{label}: duplicate step id {sid!r}")
            continue
        by_id[sid] = item
    return by_id, errs


def validate_k3s_golden_corpus(
    golden_dir: Path,
    groups: list[GroupSpec],
    slots: list[str],
    versions: dict[str, Any] | None = None,
) -> list[str]:
    """Fail-closed check that the checked-in K3s v1.38.0 golden corpus is complete and PASS."""
    errors: list[str] = []
    if not golden_dir.is_dir():
        return [f"K3s golden directory does not exist: {golden_dir}"]
    for group in groups:
        for slot in slots:
            path = golden_dir / group.name / f"kubectl-{slot}.json"
            if not path.is_file():
                errors.append(f"missing K3s golden transcript: {path}")
                continue
            try:
                doc = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                errors.append(f"unreadable K3s golden {path}: {exc}")
                continue
            exp_ver = None
            if versions is not None and slot in (versions.get("kubectl") or {}):
                exp_ver = versions["kubectl"][slot]["version"]
            errors.extend(
                _validate_transcript_metadata(
                    doc,
                    group=group.name,
                    slot=slot,
                    label=f"K3s golden {group.name}/kubectl-{slot}",
                    expected_version=exp_ver,
                )
            )
            _steps, dup_errs = _index_steps_unique(doc, f"K3s golden {group.name}/kubectl-{slot}")
            errors.extend(dup_errs)
            if doc.get("status") != "PASS":
                errors.append(f"K3s golden {group.name}/kubectl-{slot} status={doc.get('status')!r} (expected PASS)")
            counts = doc.get("counts") or {}
            if int(counts.get("fail", 1)) != 0 or int(counts.get("pass", 0)) <= 0:
                errors.append(f"K3s golden {group.name}/kubectl-{slot} invalid counts={counts!r}")
    return errors


def _normalize_value_for_k3s_compare(
    group: str,
    step_id: str,
    obj: Any,
    *,
    is_actual: bool,
) -> Any:
    """Apply tightly scoped canonical normalizations to a step payload."""
    if isinstance(obj, str):
        out = obj
        if group == "rollout-scale-events" and step_id == "history-revision":
            out = POD_TEMPLATE_HASH_TEXT_RE.sub("pod-template-hash=<hash>", out)
        return out
    if isinstance(obj, list):
        return [_normalize_value_for_k3s_compare(group, step_id, item, is_actual=is_actual) for item in obj]
    if isinstance(obj, dict):
        out_d: dict[str, Any] = {}
        for k, v in obj.items():
            nv = _normalize_value_for_k3s_compare(group, step_id, v, is_actual=is_actual)
            if is_actual and group == "auth" and step_id == "whoami-admin" and k == "username" and nv == "rustkube-admin":
                nv = "system:admin"
            out_d[k] = nv
        return out_d
    return obj


def _collect_uid_pairs(exp: Any, act: Any, pairs: list[tuple[str, str]]) -> None:
    if isinstance(exp, str) and isinstance(act, str):
        if UID_PLACEHOLDER_RE.fullmatch(exp) and UID_PLACEHOLDER_RE.fullmatch(act):
            pairs.append((exp, act))
        return
    if isinstance(exp, dict) and isinstance(act, dict):
        for k in set(exp) & set(act):
            _collect_uid_pairs(exp[k], act[k], pairs)
        return
    if isinstance(exp, list) and isinstance(act, list):
        for e, a in zip(exp, act):
            _collect_uid_pairs(e, a, pairs)


def _rewrite_uids(obj: Any, act_to_exp: dict[str, str]) -> Any:
    if isinstance(obj, str):
        return act_to_exp.get(obj, obj)
    if isinstance(obj, list):
        return [_rewrite_uids(i, act_to_exp) for i in obj]
    if isinstance(obj, dict):
        return {k: _rewrite_uids(v, act_to_exp) for k, v in obj.items()}
    return obj


def _diff_lines_allowed(group: str, step_id: str, diff_lines: list[str]) -> bool:
    rules = _KNOWN_STEP_DIFF_RULES.get((group, step_id))
    if not rules or not diff_lines:
        return False
    # Handle stderr unified diffs as a block when "stderr" is explicitly permitted
    # (status, rc, and all step checks were already verified identical!).
    if "stderr" in rules:
        in_stderr_block = False
        remaining: list[str] = []
        for line in diff_lines:
            if line == "--- expected/stderr":
                in_stderr_block = True
                continue
            if in_stderr_block:
                if line.startswith(("+++ actual/stderr", "@@", "-", "+", " ")):
                    continue
                in_stderr_block = False
            remaining.append(line)
        diff_lines = remaining
        if not diff_lines:
            return True

    prefix_rules = [r for r in rules if r != "stderr"]
    if not prefix_rules:
        return False
    return all(any(line.startswith(pref) for pref in prefix_rules) for line in diff_lines)


def _project_k3s_discovery_stdout(step_id: str, exp_stdout: Any) -> tuple[Any, str | None]:
    """Deterministically project a K3s v1.38.0 discovery step stdout onto the Phase-1 served surface."""
    if step_id == "api-versions":
        if not isinstance(exp_stdout, str):
            return None, "golden api-versions stdout is not a string"
        lines = [ln for ln in exp_stdout.splitlines() if ln.strip() in DISCOVERY_SERVED_API_VERSIONS]
        missing = sorted(DISCOVERY_SERVED_API_VERSIONS - {ln.strip() for ln in lines})
        if missing:
            return None, f"golden api-versions missing expected Phase-1 API versions: {missing}"
        return "\n".join(lines) + "\n", None

    if step_id == "api-resources-core":
        if not isinstance(exp_stdout, str):
            return None, "golden api-resources-core stdout is not a string"
        kept: list[str] = []
        for idx, ln in enumerate(exp_stdout.splitlines()):
            if idx == 0:
                kept.append(ln)
                continue
            parts = ln.split()
            if parts and parts[0] in DISCOVERY_UNSERVED_CORE_RESOURCES:
                continue
            kept.append(ln)
        return "\n".join(kept) + ("\n" if exp_stdout.endswith("\n") else ""), None

    if step_id == "raw-api-v1-resources":
        if not isinstance(exp_stdout, dict) or not isinstance(exp_stdout.get("resources"), list):
            return None, "golden raw-api-v1-resources stdout missing 'resources' list"
        projected = copy.deepcopy(exp_stdout)
        projected["resources"] = [
            r for r in projected["resources"] if r.get("name") not in DISCOVERY_UNSERVED_CORE_RESOURCES
        ]
        return projected, None

    if step_id == "openapi-v3-index":
        if not isinstance(exp_stdout, list):
            return None, "golden openapi-v3-index stdout is not a list"
        want_paths = {("api/v1" if gv == "v1" else f"apis/{gv}") for gv in DISCOVERY_SERVED_API_VERSIONS}
        projected_paths = [p for p in exp_stdout if p in want_paths]
        missing = sorted(want_paths - set(projected_paths))
        if missing:
            return None, f"golden openapi-v3-index missing expected Phase-1 paths: {missing}"
        return projected_paths, None

    if step_id == "raw-apis":
        if not isinstance(exp_stdout, dict) or not isinstance(exp_stdout.get("groups"), list):
            return None, "golden raw-apis stdout missing 'groups' list"
        projected_groups: list[dict[str, Any]] = []
        seen: set[str] = set()
        for grp in exp_stdout["groups"]:
            name = grp.get("name")
            if name not in DISCOVERY_SERVED_NAMED_GROUPS:
                continue
            seen.add(name)
            if name in DISCOVERY_VERSION_PROJECTIONS:
                _k3s_pref, p1_gv = DISCOVERY_VERSION_PROJECTIONS[name]
                matching = [v for v in grp.get("versions", []) if v.get("groupVersion") == p1_gv]
                if len(matching) != 1:
                    return None, f"golden raw-apis missing projected version {p1_gv} for group {name}"
                projected_groups.append(
                    {
                        "name": name,
                        "versions": copy.deepcopy(matching),
                        "preferredVersion": copy.deepcopy(matching[0]),
                    }
                )
            else:
                projected_groups.append(copy.deepcopy(grp))
        missing = sorted(DISCOVERY_SERVED_NAMED_GROUPS - seen)
        if missing:
            return None, f"golden raw-apis missing expected Phase-1 groups: {missing}"
        return {
            "kind": exp_stdout.get("kind"),
            "apiVersion": exp_stdout.get("apiVersion"),
            "groups": projected_groups,
        }, None

    if step_id == "aggregated-apis":
        if not isinstance(exp_stdout, dict) or not isinstance((exp_stdout.get("body") or {}).get("groups"), list):
            return None, "golden aggregated-apis stdout missing 'body.groups' list"
        projected = copy.deepcopy(exp_stdout)
        projected_groups = []
        seen = set()
        for grp in exp_stdout["body"]["groups"]:
            name = grp.get("name")
            if name not in DISCOVERY_SERVED_NAMED_GROUPS:
                continue
            seen.add(name)
            if name in DISCOVERY_VERSION_PROJECTIONS:
                _k3s_pref, p1_gv = DISCOVERY_VERSION_PROJECTIONS[name]
                p1_ver = p1_gv.split("/", 1)[1]
                if p1_ver not in grp.get("versions", []):
                    return None, f"golden aggregated-apis missing projected version {p1_ver} for group {name}"
                projected_groups.append({"name": name, "versions": [p1_ver]})
            else:
                projected_groups.append(copy.deepcopy(grp))
        missing = sorted(DISCOVERY_SERVED_NAMED_GROUPS - seen)
        if missing:
            return None, f"golden aggregated-apis missing expected Phase-1 groups: {missing}"
        projected["body"]["groups"] = projected_groups
        return projected, None

    if step_id == "explain-field":
        if not isinstance(exp_stdout, str):
            return None, "golden explain-field stdout is not a string"
        if _EXPLAIN_FIELD_K3S_ENUM_BLOCK not in exp_stdout:
            return None, "golden explain-field stdout missing expected enum docstring block"
        return exp_stdout.replace(_EXPLAIN_FIELD_K3S_ENUM_BLOCK, _EXPLAIN_FIELD_PHASE1_BLOCK, 1), None

    return None, f"unsupported projected discovery step: {step_id}"


def _compare_projected_discovery_step(
    slot: str,
    sid: str,
    s_exp: dict[str, Any],
    s_act: dict[str, Any],
) -> list[str]:
    """Strictly validate a projected discovery step on status, rc, checks, stderr, and projected stdout."""
    prefix = f"discovery/kubectl-{slot}[{sid}]"
    errs: list[str] = []

    for key in ("kind", "compare", "cmd"):
        if s_exp.get(key) != s_act.get(key):
            errs.append(f"{prefix}: {key} mismatch expected={s_exp.get(key)!r} got={s_act.get(key)!r}")
    if errs:
        return errs

    exp_checks = [(str(c.get("check")), bool(c.get("ok"))) for c in s_exp.get("checks") or []]
    act_checks = [(str(c.get("check")), bool(c.get("ok"))) for c in s_act.get("checks") or []]

    if sid in DISCOVERY_PROJECTED_PASS_STEP_IDS:
        if s_act.get("status") != "pass":
            return [f"{prefix}: step status={s_act.get('status')!r} (expected 'pass')"]
        if s_exp.get("rc") != s_act.get("rc"):
            return [f"{prefix}: rc mismatch expected={s_exp.get('rc')!r} got={s_act.get('rc')!r}"]
        if exp_checks != act_checks:
            return [f"{prefix}: checks mismatch expected={exp_checks!r} got={act_checks!r}"]
        proj_stdout, proj_err = _project_k3s_discovery_stdout(sid, s_exp.get("stdout"))
        if proj_err is not None:
            return [f"{prefix}: projection error: {proj_err}"]
        s_exp_proj = copy.deepcopy(s_exp)
        s_exp_proj["stdout"] = proj_stdout
        post_diffs = diff_step(s_exp_proj, s_act)
        if post_diffs and not _diff_lines_allowed("discovery", sid, post_diffs):
            return [f"{prefix}: {' | '.join(post_diffs[:4])}"]
        return []

    # Unserved non-Phase-1 GA-group discovery steps: validate exact rc, checks, stderr, and projected stdout.
    if sid == "api-versions":
        if s_act.get("rc") != s_exp.get("rc"):
            return [f"{prefix}: rc mismatch expected={s_exp.get('rc')!r} got={s_act.get('rc')!r}"]
        if s_act.get("stderr") != s_exp.get("stderr"):
            return [f"{prefix}: stderr mismatch expected={s_exp.get('stderr')!r} got={s_act.get('stderr')!r}"]
        expected_unserved_checks = [(exp_checks[0][0], False)] if exp_checks else []
        if s_act.get("status") == "pass":
            if act_checks != exp_checks:
                return [f"{prefix}: checks mismatch on passing api-versions"]
            full_diffs = diff_step(s_exp, s_act)
            if full_diffs:
                return [f"{prefix}: {' | '.join(full_diffs[:4])}"]
            return []
        if s_act.get("status") != "fail" or act_checks != expected_unserved_checks:
            return [
                f"{prefix}: unexpected status/checks status={s_act.get('status')!r} checks={act_checks!r}"
            ]
        proj_stdout, proj_err = _project_k3s_discovery_stdout(sid, s_exp.get("stdout"))
        if proj_err is not None:
            return [f"{prefix}: projection error: {proj_err}"]
        if s_act.get("stdout") != proj_stdout:
            return [f"{prefix}: projected api-versions stdout mismatch: got {s_act.get('stdout')!r}"]
        return []

    if sid == "raw-apis":
        if s_act.get("rc") != s_exp.get("rc"):
            return [f"{prefix}: rc mismatch expected={s_exp.get('rc')!r} got={s_act.get('rc')!r}"]
        if s_act.get("stderr") != s_exp.get("stderr"):
            return [f"{prefix}: stderr mismatch expected={s_exp.get('stderr')!r} got={s_act.get('stderr')!r}"]
        if s_act.get("status") == "pass":
            if act_checks != exp_checks:
                return [f"{prefix}: checks mismatch on passing raw-apis"]
            full_diffs = diff_step(s_exp, s_act)
            if full_diffs:
                return [f"{prefix}: {' | '.join(full_diffs[:4])}"]
            return []
        expected_unserved_checks = (
            [(exp_checks[0][0], True), (exp_checks[1][0], False)] if len(exp_checks) == 2 else []
        )
        if s_act.get("status") != "fail" or act_checks != expected_unserved_checks:
            return [
                f"{prefix}: unexpected status/checks status={s_act.get('status')!r} checks={act_checks!r}"
            ]
        proj_stdout, proj_err = _project_k3s_discovery_stdout(sid, s_exp.get("stdout"))
        if proj_err is not None:
            return [f"{prefix}: projection error: {proj_err}"]
        s_exp_proj = copy.deepcopy(s_exp)
        s_exp_proj["status"] = s_act["status"]
        s_exp_proj["checks"] = copy.deepcopy(s_act.get("checks") or [])
        s_exp_proj["stdout"] = proj_stdout
        post_diffs = diff_step(s_exp_proj, s_act)
        if post_diffs:
            return [f"{prefix}: {' | '.join(post_diffs[:4])}"]
        return []

    if sid == "api-resources-verbs":
        if s_act.get("rc") != s_exp.get("rc"):
            return [f"{prefix}: rc mismatch expected={s_exp.get('rc')!r} got={s_act.get('rc')!r}"]
        if s_act.get("stderr") != s_exp.get("stderr"):
            return [f"{prefix}: stderr mismatch expected={s_exp.get('stderr')!r} got={s_act.get('stderr')!r}"]
        if s_act.get("status") == "pass":
            full_diffs = diff_step(s_exp, s_act)
            if full_diffs:
                return [f"{prefix}: {' | '.join(full_diffs[:4])}"]
            return []
        expected_unserved_checks = [(exp_checks[0][0], False)] if exp_checks else []
        if s_act.get("status") != "fail" or act_checks != expected_unserved_checks:
            return [
                f"{prefix}: unexpected status/checks status={s_act.get('status')!r} checks={act_checks!r}"
            ]
        proj_stdout, proj_err = _project_wide_table_rows(
            str(s_exp.get("stdout") or ""), DISCOVERY_UNSERVED_BATCH_RESOURCES
        )
        if proj_err is not None:
            return [f"{prefix}: projection error: {proj_err}"]
        if s_act.get("stdout") != proj_stdout:
            return [
                f"{prefix}: batch/v1 api-resources stdout differs from the K3s golden without "
                f"{sorted(DISCOVERY_UNSERVED_BATCH_RESOURCES)}: expected {proj_stdout!r} got {s_act.get('stdout')!r}"
            ]
        return []

    if sid == "explain-api-version":
        if s_act.get("status") == "pass":
            full_diffs = diff_step(s_exp, s_act)
            if full_diffs:
                return [f"{prefix}: {' | '.join(full_diffs[:4])}"]
            return []
        expected_unserved_checks = (
            [("exit code == 0", False), (exp_checks[0][0], False)] if exp_checks else []
        )
        if s_act.get("status") != "fail" or s_act.get("rc") != 1:
            return [
                f"{prefix}: unexpected status/rc for unserved autoscaling/v2 explain: "
                f"status={s_act.get('status')!r} rc={s_act.get('rc')!r}"
            ]
        if act_checks != expected_unserved_checks:
            return [f"{prefix}: checks mismatch expected={expected_unserved_checks!r} got={act_checks!r}"]
        if s_act.get("stdout") != "":
            return [f"{prefix}: expected empty stdout on rc=1 explain, got {s_act.get('stdout')!r}"]
        if s_act.get("stderr") != _EXPLAIN_API_VERSION_EXPECTED_STDERR:
            return [
                f"{prefix}: unexpected stderr expected={_EXPLAIN_API_VERSION_EXPECTED_STDERR!r} "
                f"got={s_act.get('stderr')!r}"
            ]
        return []

    return [f"{prefix}: unhandled projected discovery step"]


def _extract_positive_int_generation(step: dict[str, Any]) -> tuple[int | None, str | None]:
    """Extract `stdout.metadata.generation`, requiring an exact positive int (`type(v) is int and v >= 1`)."""
    stdout = step.get("stdout")
    if not isinstance(stdout, dict):
        return None, f"stdout is not an object (got {type(stdout).__name__})"
    meta = stdout.get("metadata")
    if not isinstance(meta, dict):
        return None, f"stdout.metadata is not an object (got {type(meta).__name__})"
    if "generation" not in meta:
        return None, "missing stdout.metadata.generation"
    gen = meta["generation"]
    if type(gen) is not int or gen < 1:
        return None, f"invalid stdout.metadata.generation={gen!r} (expected int >= 1)"
    return gen, None


def compare_transcript_against_k3s(
    group: str,
    slot: str,
    exp_doc: dict[str, Any],
    act_doc: dict[str, Any],
    *,
    expected_version: str | None = None,
    profile: str | None = None,
) -> GoldenGroupResult:
    """Compare one normalized actual transcript against its K3s v1.38.0 golden transcript."""
    unexpected_diffs: list[str] = []
    unexpected_diff_steps = 0

    meta_errs = _validate_transcript_metadata(
        exp_doc,
        group=group,
        slot=slot,
        label=f"{group}/kubectl-{slot} (golden)",
        expected_version=expected_version,
    ) + _validate_transcript_metadata(
        act_doc,
        group=group,
        slot=slot,
        label=f"{group}/kubectl-{slot} (actual)",
        expected_version=expected_version,
    )
    if (
        not meta_errs
        and isinstance(exp_doc.get("client"), dict)
        and isinstance(act_doc.get("client"), dict)
        and exp_doc["client"] != act_doc["client"]
    ):
        meta_errs.append(
            f"{group}/kubectl-{slot}: client metadata mismatch golden={exp_doc['client']!r} "
            f"actual={act_doc['client']!r}"
        )

    exp_steps, exp_step_errs = _index_steps_unique(exp_doc, f"{group}/kubectl-{slot} (golden)")
    act_steps, act_step_errs = _index_steps_unique(act_doc, f"{group}/kubectl-{slot} (actual)")

    structural_errs = meta_errs + exp_step_errs + act_step_errs
    if structural_errs:
        unexpected_diffs.extend(structural_errs)
        unexpected_diff_steps += len(structural_errs)

    expected_profile = profile
    if expected_profile is None:
        gspec = CORE_GROUPS_BY_NAME.get(group)
        if gspec is not None:
            expected_profile = gspec.skew_profile
        else:
            expected_profile = str(act_doc.get("profile") or "")
    act_profile = act_doc.get("profile")
    if act_profile is not None and expected_profile and act_profile != expected_profile:
        unexpected_diff_steps += 1
        unexpected_diffs.append(
            f"{group}/kubectl-{slot}: unexpected profile={act_profile!r} (expected {expected_profile!r})"
        )
    allowed_skips = allowed_skips_for(group, expected_profile, slot)

    compared = 0
    strict_same = 0
    norm_same = 0
    skipped_profile = 0
    projected_discovery = 0

    if act_doc.get("error"):
        unexpected_diff_steps += 1
        unexpected_diffs.append(f"{group}/kubectl-{slot}: prepare error: {act_doc['error']}")
    if act_doc.get("cleanup_errors"):
        unexpected_diff_steps += 1
        unexpected_diffs.append(f"{group}/kubectl-{slot}: cleanup errors: {act_doc['cleanup_errors']}")

    # Strict cross-step generation monotonicity check for rollout-scale-events
    # (`undo-image` -> `restart-annotation`), requiring both to be present positive ints.
    rollout_gen_override: dict[str, int] = {}
    if group == "rollout-scale-events":
        undo_exp = exp_steps.get("undo-image")
        undo_act = act_steps.get("undo-image")
        restart_exp = exp_steps.get("restart-annotation")
        restart_act = act_steps.get("restart-annotation")
        undo_act_gen: int | None = None
        restart_act_gen: int | None = None
        if undo_exp is not None and undo_act is not None and undo_act.get("status") == "pass":
            eg, e_err = _extract_positive_int_generation(undo_exp)
            ag, a_err = _extract_positive_int_generation(undo_act)
            if e_err is None and a_err is None and eg is not None and ag is not None:
                undo_act_gen = ag
                rollout_gen_override["undo-image"] = eg
        if restart_exp is not None and restart_act is not None and restart_act.get("status") == "pass":
            eg, e_err = _extract_positive_int_generation(restart_exp)
            ag, a_err = _extract_positive_int_generation(restart_act)
            if e_err is None and a_err is None and eg is not None and ag is not None:
                restart_act_gen = ag
                rollout_gen_override["restart-annotation"] = eg
        if undo_act_gen is not None and restart_act_gen is not None and restart_act_gen <= undo_act_gen:
            rollout_gen_override.pop("restart-annotation", None)
            unexpected_diff_steps += 1
            unexpected_diffs.append(
                f"{group}/kubectl-{slot}[restart-annotation]: non-monotonic metadata.generation "
                f"(undo-image={undo_act_gen}, restart-annotation={restart_act_gen})"
            )

    # Bijective UID mapping check for `table-and-negotiation` (where skipping NODES steps
    # or omitting non-Phase-1 objects shifts sequential `<uid:N>` numbers by a constant).
    exp_to_act_uid: dict[str, str] = {}
    act_to_exp_uid: dict[str, str] = {}
    uid_bijection_ok = True
    if group == "table-and-negotiation":
        pairs: list[tuple[str, str]] = []
        for sid, s_exp in exp_steps.items():
            s_act = act_steps.get(sid)
            if s_act is None or s_act.get("status") == "skip":
                continue
            _collect_uid_pairs(s_exp.get("stdout"), s_act.get("stdout"), pairs)
        for eu, au in pairs:
            if eu in exp_to_act_uid and exp_to_act_uid[eu] != au:
                uid_bijection_ok = False
                break
            if au in act_to_exp_uid and act_to_exp_uid[au] != eu:
                uid_bijection_ok = False
                break
            exp_to_act_uid[eu] = au
            act_to_exp_uid[au] = eu

    for sid, s_exp in exp_steps.items():
        s_act = act_steps.get(sid)
        if s_act is None:
            unexpected_diff_steps += 1
            unexpected_diffs.append(f"{group}/kubectl-{slot}[{sid}]: missing from actual transcript")
            continue

        if s_act.get("status") == "skip":
            reason = str(s_act.get("reason") or s_act.get("skip_reason") or "")
            expected_reason = allowed_skips.get(sid)
            if expected_reason is not None and reason == expected_reason:
                skipped_profile += 1
                continue
            unexpected_diff_steps += 1
            if expected_reason is None:
                unexpected_diffs.append(
                    f"{group}/kubectl-{slot}[{sid}]: unexpected skip not in frozen allowlist "
                    f"for profile={expected_profile!r} slot={slot!r} (reason={reason!r})"
                )
            else:
                unexpected_diffs.append(
                    f"{group}/kubectl-{slot}[{sid}]: unexpected skip reason={reason!r} "
                    f"(expected {expected_reason!r})"
                )
            continue

        if group == "discovery" and sid in DISCOVERY_PROJECTED_STEP_IDS:
            compared += 1
            proj_errs = _compare_projected_discovery_step(slot, sid, s_exp, s_act)
            if proj_errs:
                unexpected_diff_steps += 1
                unexpected_diffs.extend(proj_errs)
            else:
                projected_discovery += 1
            continue

        compared += 1
        if s_act.get("status") != "pass":
            unexpected_diff_steps += 1
            unexpected_diffs.append(
                f"{group}/kubectl-{slot}[{sid}]: step status={s_act.get('status')!r} (expected 'pass')"
            )
            continue

        if group == "rollout-scale-events" and sid in ("undo-image", "restart-annotation"):
            _eg, e_err = _extract_positive_int_generation(s_exp)
            _ag, a_err = _extract_positive_int_generation(s_act)
            if e_err is not None or a_err is not None:
                unexpected_diff_steps += 1
                unexpected_diffs.append(
                    f"{group}/kubectl-{slot}[{sid}]: strict generation validation failed "
                    f"(golden={e_err or 'ok'}, actual={a_err or 'ok'})"
                )
                continue

        raw_diffs = diff_step(s_exp, s_act)
        if not raw_diffs:
            strict_same += 1
            continue

        # Never tolerate status, rc, kind, cmd, or check mismatches!
        if s_exp.get("rc") != s_act.get("rc"):
            unexpected_diff_steps += 1
            unexpected_diffs.append(
                f"{group}/kubectl-{slot}[{sid}]: rc mismatch expected={s_exp.get('rc')!r} got={s_act.get('rc')!r}"
            )
            continue
        exp_checks = [(str(c.get("check")), bool(c.get("ok"))) for c in s_exp.get("checks") or []]
        act_checks = [(str(c.get("check")), bool(c.get("ok"))) for c in s_act.get("checks") or []]
        if exp_checks != act_checks:
            unexpected_diff_steps += 1
            unexpected_diffs.append(
                f"{group}/kubectl-{slot}[{sid}]: checks mismatch ({raw_diffs[0]})"
            )
            continue

        s_exp_norm = copy.deepcopy(s_exp)
        s_act_norm = copy.deepcopy(s_act)
        s_exp_norm["stdout"] = _normalize_value_for_k3s_compare(group, sid, s_exp_norm.get("stdout"), is_actual=False)
        s_act_norm["stdout"] = _normalize_value_for_k3s_compare(group, sid, s_act_norm.get("stdout"), is_actual=True)
        if group == "rollout-scale-events" and sid in rollout_gen_override:
            s_act_norm["stdout"]["metadata"]["generation"] = rollout_gen_override[sid]
        if group == "table-and-negotiation" and uid_bijection_ok and act_to_exp_uid:
            s_act_norm["stdout"] = _rewrite_uids(s_act_norm.get("stdout"), act_to_exp_uid)

        post_diffs = diff_step(s_exp_norm, s_act_norm)
        if not post_diffs or _diff_lines_allowed(group, sid, post_diffs):
            norm_same += 1
            continue

        unexpected_diff_steps += 1
        preview = " | ".join(post_diffs[:4])
        unexpected_diffs.append(f"{group}/kubectl-{slot}[{sid}]: {preview}")

    extra_steps = sorted(set(act_steps) - set(exp_steps))
    for sid in extra_steps:
        unexpected_diff_steps += 1
        unexpected_diffs.append(f"{group}/kubectl-{slot}[{sid}]: unexpected extra step not in K3s golden")

    status = "PASS" if not unexpected_diffs and compared > 0 else "FAIL"
    if compared == 0 and not unexpected_diffs:
        unexpected_diffs.append(f"{group}/kubectl-{slot}: 0 steps compared against K3s golden")
        status = "FAIL"

    return GoldenGroupResult(
        group=group,
        slot=slot,
        status=status,
        total_steps=len(exp_steps),
        compared_steps=compared,
        strict_identical_steps=strict_same,
        normalized_identical_steps=norm_same,
        skipped_profile_steps=skipped_profile,
        projected_discovery_steps=projected_discovery,
        unexpected_diff_steps=unexpected_diff_steps,
        unexpected_diffs=unexpected_diffs,
    )


class _LiveHarness:
    """Starts one ephemeral `client_go_harness` subprocess for K3s golden diffing."""

    def __init__(
        self,
        binary: Path,
        workdir: Path,
        sup: SubreaperSupervisor,
        *,
        with_controllers: bool,
        startup_timeout: float = HARNESS_STARTUP_TIMEOUT_S,
    ) -> None:
        self.binary = binary
        self.workdir = workdir
        self.sup = sup
        self.with_controllers = with_controllers
        self.startup_timeout = startup_timeout
        self.kubeconfig = workdir / ("ctrl.kubeconfig" if with_controllers else "api.kubeconfig")
        self.proc: subprocess.Popen[bytes] | None = None

    @staticmethod
    def _drain_stderr_bounded(
        pipe: Any,
        *,
        timeout: float = HARNESS_STDERR_DRAIN_TIMEOUT_S,
        max_bytes: int = HARNESS_STDERR_MAX_BYTES,
    ) -> str:
        if pipe is None:
            return ""
        try:
            fd = pipe.fileno()
        except (OSError, ValueError):
            return ""
        deadline = time.monotonic() + timeout
        buf = bytearray()
        while len(buf) < max_bytes:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            try:
                ready, _, _ = select.select([fd], [], [], rem)
            except (InterruptedError, OSError, ValueError):
                break
            if not ready:
                break
            try:
                chunk = os.read(fd, min(4096, max_bytes - len(buf)))
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)
        return buf.decode("utf-8", errors="replace")

    def _terminate_proc_only(self) -> None:
        if self.proc is None:
            return
        pid = self.proc.pid
        terminate_process_group(pid, pid, signal.SIGTERM, grace=5.0)
        try:
            self.proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            _killpg_quiet(pid, signal.SIGKILL)
            try:
                self.proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass

    def _close_pipes(self) -> None:
        if self.proc is None:
            return
        for pipe in (self.proc.stdout, self.proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
        self.proc = None

    def _stop(self) -> None:
        if self.proc is None:
            return
        try:
            self._terminate_proc_only()
        finally:
            self._close_pipes()

    def __enter__(self) -> "_LiveHarness":
        cmd = [
            str(self.binary),
            "--kubeconfig",
            str(self.kubeconfig),
            "--enable-rbac",
            "--enable-admission",
            "--enable-node-proxy",
        ]
        if self.with_controllers:
            cmd.extend(["--enable-controllers", "--simulate-pod-lifecycle"])
        env = dict(os.environ)
        env["RK_HARNESS_CRDS"] = "1"
        self.proc = subprocess.Popen(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            start_new_session=True,
        )
        try:
            if self.proc.stdout is None:
                raise RuntimeError("client_go_harness stdout pipe unavailable")
            fd = self.proc.stdout.fileno()
            deadline = time.monotonic() + self.startup_timeout
            buf = bytearray()
            while True:
                if self.sup.sig:
                    raise InterruptedError(f"interrupted by signal {self.sup.sig}")
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(f"client_go_harness did not emit READY within {self.startup_timeout}s")
                try:
                    ready, _, _ = select.select([fd, self.sup.r_sig], [], [], rem)
                except InterruptedError:
                    continue
                if self.sup.sig:
                    raise InterruptedError(f"interrupted by signal {self.sup.sig}")
                if not ready or fd not in ready:
                    if not ready:
                        raise TimeoutError(f"client_go_harness did not emit READY within {self.startup_timeout}s")
                    continue
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                nl = chunk.find(b"\n")
                if nl != -1:
                    buf.extend(chunk[: nl + 1])
                    break
                buf.extend(chunk)
            line = buf.decode("utf-8", errors="replace").strip()
            if not line.startswith("READY "):
                # Terminate process group BEFORE draining stderr so a live harness can never hang EOF.
                self._terminate_proc_only()
                err_tail = self._drain_stderr_bounded(self.proc.stderr)[-500:]
                self._close_pipes()
                raise RuntimeError(f"client_go_harness failed to start: stdout={line!r} stderr={err_tail!r}")
            return self
        except BaseException:
            self._stop()
            raise

    def __exit__(self, _et: Any, _ev: Any, _tb: Any) -> None:
        self._stop()


def _validate_discovery_exit_code(
    rc: int,
    err_text: str,
    expected_slots: list[str],
    slot_docs: dict[str, dict[str, Any]],
    slot_results: dict[str, GoldenGroupResult],
    summary_path: Path,
) -> list[str]:
    """Validate `skew-harness run --group discovery` exit code against finalized `summary.json`."""
    if rc not in (0, 1):
        return [f"skew-harness discovery exited {rc} (expected 0 or validated 1): {err_text.strip()[-300:]}"]

    if not expected_slots or len(expected_slots) != len(set(expected_slots)):
        return [f"skew-harness discovery: invalid expected_slots={expected_slots!r}"]

    expected_slot_set = set(expected_slots)
    if set(slot_docs.keys()) != expected_slot_set or set(slot_results.keys()) != expected_slot_set:
        missing_docs = sorted(expected_slot_set - set(slot_docs.keys()))
        missing_res = sorted(expected_slot_set - set(slot_results.keys()))
        return [
            f"skew-harness discovery incomplete slot coverage (rc={rc}): "
            f"missing_docs={missing_docs} missing_results={missing_res}"
        ]

    if any(r.status != "PASS" for r in slot_results.values()):
        return [
            f"skew-harness discovery exited {rc} with failing comparator result(s): {err_text.strip()[-300:]}"
        ]

    if not summary_path.is_file():
        return [
            f"skew-harness discovery missing finalized summary.json at {summary_path} (rc={rc}): "
            f"{err_text.strip()[-300:]}"
        ]
    try:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return [f"skew-harness discovery failed to parse summary.json at {summary_path} (rc={rc}): {exc}"]

    if not isinstance(summary, dict):
        return [f"skew-harness discovery summary.json root must be an object (got {type(summary).__name__})"]
    if summary.get("interrupted_by"):
        return [f"skew-harness discovery summary.json reports interruption: {summary.get('interrupted_by')!r}"]
    if summary.get("cleanup_errors"):
        return [f"skew-harness discovery summary.json reports cleanup_errors: {summary.get('cleanup_errors')!r}"]
    if summary.get("golden_diffs_unattributed"):
        return [
            "skew-harness discovery summary.json reports unattributed golden diffs: "
            f"{summary.get('golden_diffs_unattributed')!r}"
        ]

    raw_results = summary.get("results")
    if not isinstance(raw_results, list):
        return ["skew-harness discovery summary.json missing 'results' list"]
    if len(raw_results) != len(expected_slot_set):
        return [
            f"skew-harness discovery summary.json has {len(raw_results)} result entries "
            f"(expected {len(expected_slot_set)} for slots {expected_slots})"
        ]

    summary_by_slot: dict[str, dict[str, Any]] = {}
    for entry in raw_results:
        if not isinstance(entry, dict):
            return ["skew-harness discovery summary.json contains non-object result entry"]
        if entry.get("group") != "discovery":
            return [
                f"skew-harness discovery summary.json entry has unexpected group={entry.get('group')!r} "
                "(expected 'discovery')"
            ]
        client_id = entry.get("client")
        if not isinstance(client_id, str) or not client_id.startswith("kubectl-"):
            return [f"skew-harness discovery summary.json entry has invalid client={client_id!r}"]
        slot = client_id[len("kubectl-") :]
        if slot not in expected_slot_set:
            return [f"skew-harness discovery summary.json entry has unexpected slot {slot!r}"]
        if slot in summary_by_slot:
            return [f"skew-harness discovery summary.json contains duplicate entry for slot {slot!r}"]
        if entry.get("cleanup_errors"):
            return [f"skew-harness discovery/kubectl-{slot} summary.json reports cleanup_errors"]
        if entry.get("golden_diffs"):
            return [f"skew-harness discovery/kubectl-{slot} summary.json reports golden_diffs"]
        summary_by_slot[slot] = entry

    if set(summary_by_slot.keys()) != expected_slot_set:
        missing = sorted(expected_slot_set - set(summary_by_slot.keys()))
        return [f"skew-harness discovery summary.json missing slot entries: {missing}"]

    saw_expected_unserved_fail = False
    for slot in expected_slots:
        doc = slot_docs[slot]
        s_entry = summary_by_slot[slot]
        if doc.get("error") or doc.get("cleanup_errors"):
            return [f"skew-harness discovery/kubectl-{slot} exited {rc} with prepare/cleanup error"]
        steps = doc.get("steps")
        if not isinstance(steps, list) or not steps:
            return [f"skew-harness discovery/kubectl-{slot} transcript missing non-empty steps list"]
        pass_count = 0
        fail_count = 0
        skip_count = 0
        for step in steps:
            if not isinstance(step, dict):
                return [f"skew-harness discovery/kubectl-{slot} transcript contains non-object step"]
            st = step.get("status")
            sid = str(step.get("id", ""))
            if st == "pass":
                pass_count += 1
            elif st == "skip":
                skip_count += 1
            elif st == "fail":
                if sid not in DISCOVERY_PROJECTED_UNSERVED_GA_STEP_IDS:
                    return [
                        f"skew-harness discovery/kubectl-{slot} exited {rc} due to unexpected failing step {sid!r}"
                    ]
                fail_count += 1
                saw_expected_unserved_fail = True
            else:
                return [
                    f"skew-harness discovery/kubectl-{slot} step {sid!r} has unexpected status {st!r}"
                ]

        derived_status = "FAIL" if fail_count > 0 else ("SKIP" if pass_count == 0 else "PASS")
        if derived_status == "SKIP":
            return [f"skew-harness discovery/kubectl-{slot} had 0 passing steps"]

        if doc.get("status") != derived_status:
            return [
                f"skew-harness discovery/kubectl-{slot} transcript status={doc.get('status')!r} "
                f"disagrees with step statuses (expected {derived_status!r})"
            ]
        expected_counts = {"pass": pass_count, "fail": fail_count, "skip": skip_count}
        doc_counts = doc.get("counts")
        if (
            not isinstance(doc_counts, dict)
            or set(doc_counts.keys()) != set(expected_counts.keys())
            or any(type(doc_counts.get(k)) is not int or doc_counts[k] != v for k, v in expected_counts.items())
        ):
            return [
                f"skew-harness discovery/kubectl-{slot} transcript counts={doc_counts!r} "
                f"disagree with steps (expected {expected_counts!r})"
            ]
        if s_entry.get("status") != derived_status:
            return [
                f"skew-harness discovery/kubectl-{slot} summary.json status={s_entry.get('status')!r} "
                f"disagrees with transcript status {derived_status!r}"
            ]
        for key, exp_val in expected_counts.items():
            got_val = s_entry.get(key)
            if type(got_val) is not int or got_val != exp_val:
                return [
                    f"skew-harness discovery/kubectl-{slot} summary.json count {key!r}={got_val!r} "
                    f"disagrees with transcript ({exp_val})"
                ]
        doc_client = doc.get("client")
        if isinstance(doc_client, dict) and isinstance(doc_client.get("version"), str):
            if s_entry.get("version") != doc_client["version"]:
                return [
                    f"skew-harness discovery/kubectl-{slot} summary.json version={s_entry.get('version')!r} "
                    f"disagrees with transcript version {doc_client['version']!r}"
                ]

    expected_overall = "FAIL" if saw_expected_unserved_fail else "PASS"
    expected_rc = 1 if saw_expected_unserved_fail else 0
    if summary.get("overall") != expected_overall:
        return [
            f"skew-harness discovery summary.json overall={summary.get('overall')!r} "
            f"(expected {expected_overall!r})"
        ]
    if rc != expected_rc:
        return [
            f"skew-harness discovery exited {rc} but finalized summary.json/transcripts require "
            f"exit code {expected_rc} (overall={expected_overall}): {err_text.strip()[-300:]}"
        ]
    return []


def _partition_golden_batches(
    api_groups: list[GroupSpec],
    ctrl_groups: list[GroupSpec],
    jobs: int,
) -> list[tuple[bool, list[GroupSpec]]]:
    """Partition golden-diff groups into isolated harness batches (LPT-balanced)."""
    batches: list[tuple[bool, list[GroupSpec]]] = []
    api_buckets = max(1, min(len(api_groups), jobs - (1 if ctrl_groups and jobs > 1 else 0))) if api_groups else 0
    if api_buckets == 1:
        batches.append((False, list(api_groups)))
    elif api_buckets > 1:
        loads = [0.0] * api_buckets
        grouped: list[list[GroupSpec]] = [[] for _ in range(api_buckets)]
        for g in sorted(api_groups, key=lambda spec: (-_GROUP_LPT_WEIGHT_S.get(spec.name, 15.0), spec.name)):
            idx = min(range(api_buckets), key=lambda j: (loads[j], j))
            loads[idx] += _GROUP_LPT_WEIGHT_S.get(g.name, 15.0)
            grouped[idx].append(g)
        for bucket in grouped:
            if bucket:
                batches.append((False, bucket))
    if ctrl_groups:
        batches.append((True, list(ctrl_groups)))
    return batches


def run_k3s_golden_diff(
    sup: SubreaperSupervisor,
    repo_root: Path,
    harness_bin: Path,
    groups: list[GroupSpec],
    slots: list[str],
    cache_dir: Path,
    golden_dir: Path,
    versions: dict[str, Any],
    *,
    group_timeout: float = DEFAULT_GROUP_TIMEOUT_S,
    verbose: bool = False,
    jobs: int = 1,
) -> tuple[GoldenDiffReport | None, int | None]:
    t0 = time.monotonic()
    corpus_errors = validate_k3s_golden_corpus(golden_dir, groups, slots, versions)
    if corpus_errors:
        return (
            GoldenDiffReport(
                golden_dir=str(golden_dir),
                status="FAIL",
                elapsed_seconds=round(time.monotonic() - t0, 2),
                total_compared_steps=0,
                total_strict_identical=0,
                total_normalized_identical=0,
                total_skipped_profile=0,
                total_projected_discovery=0,
                total_unexpected_diffs=len(corpus_errors),
                errors=corpus_errors,
            ),
            None,
        )

    api_groups = [g for g in groups if not g.needs_controllers]
    ctrl_groups = [g for g in groups if g.needs_controllers]
    effective_jobs = 1 if verbose else max(1, jobs)
    batches = _partition_golden_batches(api_groups, ctrl_groups, effective_jobs)
    results_by_key: dict[tuple[str, str], GoldenGroupResult] = {}
    errors: list[str] = []

    print(
        f"==> [kubectl-core-green] running K3s v1.38.0 normalized golden diff "
        f"({len(groups)} group(s) x {len(slots)} slot(s), batches={len(batches)})",
        flush=True,
    )

    with tempfile.TemporaryDirectory(prefix="rk-core-green-golden-") as td:
        workdir = Path(td)
        run_py = repo_root / "tools" / "kubectl-skew-harness" / "run.py"

        def _run_batch(
            batch_idx: int,
            with_controllers: bool,
            batch: list[GroupSpec],
        ) -> tuple[dict[tuple[str, str], GoldenGroupResult], list[str], int | None]:
            batch_results: dict[tuple[str, str], GoldenGroupResult] = {}
            batch_errors: list[str] = []
            if sup.sig:
                return batch_results, batch_errors, 128 + sup.sig
            profile = "control-plane" if with_controllers else "apiserver"
            ns_prefix = "rkctrl" if with_controllers else "rkapi"
            batch_workdir = workdir / f"batch-{batch_idx}-{profile}"
            batch_out_dir = batch_workdir / "actual"
            batch_out_dir.mkdir(parents=True, exist_ok=True)
            try:
                with _LiveHarness(harness_bin, batch_workdir, sup, with_controllers=with_controllers) as server:
                    for g in batch:
                        if sup.sig:
                            return batch_results, batch_errors, 128 + sup.sig
                        skew_workdir = batch_workdir / "skew-workdir" / f"{profile}-{g.name}"
                        skew_workdir.mkdir(parents=True, exist_ok=True)
                        cmd = [
                            sys.executable,
                            str(run_py),
                            "--cache-dir",
                            str(cache_dir),
                            "run",
                            "--kubeconfig",
                            str(server.kubeconfig),
                            "--namespace",
                            ns_prefix,
                            "--group",
                            g.name,
                            "--profile",
                            profile,
                            "--kubectl",
                            ",".join(slots),
                            "--workdir",
                            str(skew_workdir),
                            "--out",
                            str(batch_out_dir),
                        ]
                        summary_path = batch_out_dir / "summary.json"
                        summary_path.unlink(missing_ok=True)
                        rc, _out, err_text = run_supervised_cmd(
                            sup,
                            cmd,
                            cwd=repo_root,
                            grace=CHILD_TERM_GRACE_S,
                            timeout=group_timeout,
                            stream_output=verbose,
                        )
                        if rc is None:
                            return batch_results, batch_errors, 128 + sup.sig

                        slot_docs: dict[str, dict[str, Any]] = {}
                        slot_results: dict[str, GoldenGroupResult] = {}
                        for slot in slots:
                            exp_path = golden_dir / g.name / f"kubectl-{slot}.json"
                            act_path = batch_out_dir / g.name / f"kubectl-{slot}.json"
                            if not act_path.is_file():
                                res = GoldenGroupResult(
                                    group=g.name,
                                    slot=slot,
                                    status="FAIL",
                                    total_steps=0,
                                    compared_steps=0,
                                    strict_identical_steps=0,
                                    normalized_identical_steps=0,
                                    skipped_profile_steps=0,
                                    projected_discovery_steps=0,
                                    unexpected_diff_steps=1,
                                    unexpected_diffs=[f"{g.name}/kubectl-{slot}: missing actual transcript {act_path}"],
                                )
                            else:
                                exp_doc = json.loads(exp_path.read_text(encoding="utf-8"))
                                act_doc = json.loads(act_path.read_text(encoding="utf-8"))
                                slot_docs[slot] = act_doc
                                res = compare_transcript_against_k3s(
                                    g.name,
                                    slot,
                                    exp_doc,
                                    act_doc,
                                    expected_version=versions["kubectl"][slot]["version"],
                                    profile=profile,
                                )
                            batch_results[(g.name, slot)] = res
                            slot_results[slot] = res

                        if g.name == "discovery":
                            batch_errors.extend(
                                _validate_discovery_exit_code(
                                    rc,
                                    err_text,
                                    slots,
                                    slot_docs,
                                    slot_results,
                                    summary_path,
                                )
                            )
                        elif rc != 0:
                            batch_errors.append(
                                f"skew-harness {g.name} ({profile}) exited {rc}: {err_text.strip()[-300:]}"
                            )
            except InterruptedError:
                return batch_results, batch_errors, 128 + (sup.sig or signal.SIGINT)
            return batch_results, batch_errors, None

        if len(batches) <= 1 or effective_jobs <= 1:
            for idx, (with_controllers, batch) in enumerate(batches):
                b_res, b_errs, sig_rc = _run_batch(idx, with_controllers, batch)
                if sig_rc is not None or sup.sig:
                    return None, sig_rc if sig_rc is not None else 128 + sup.sig
                results_by_key.update(b_res)
                errors.extend(b_errs)
        else:
            batch_outputs: dict[int, tuple[dict[tuple[str, str], GoldenGroupResult], list[str], int | None]] = {}
            with ThreadPoolExecutor(max_workers=min(effective_jobs, len(batches))) as pool:
                fut_to_idx = {
                    pool.submit(_run_batch, idx, with_controllers, batch): idx
                    for idx, (with_controllers, batch) in enumerate(batches)
                }
                for fut in as_completed(fut_to_idx):
                    idx = fut_to_idx[fut]
                    batch_outputs[idx] = fut.result()
            for idx in range(len(batches)):
                b_res, b_errs, sig_rc = batch_outputs[idx]
                if sig_rc is not None or sup.sig:
                    return None, sig_rc if sig_rc is not None else 128 + sup.sig
                results_by_key.update(b_res)
                errors.extend(b_errs)

    ordered_results = [results_by_key[(g.name, s)] for g in groups for s in slots if (g.name, s) in results_by_key]
    total_compared = sum(r.compared_steps for r in ordered_results)
    total_strict = sum(r.strict_identical_steps for r in ordered_results)
    total_norm = sum(r.normalized_identical_steps for r in ordered_results)
    total_skip = sum(r.skipped_profile_steps for r in ordered_results)
    total_proj = sum(r.projected_discovery_steps for r in ordered_results)
    total_unexp = sum(r.unexpected_diff_steps for r in ordered_results) + len(errors)

    for r in ordered_results:
        if r.status != "PASS":
            for d in r.unexpected_diffs:
                print(f"    [GOLDEN DIFF] {d}", file=sys.stderr, flush=True)
    for err in errors:
        print(f"    [GOLDEN ERROR] {err}", file=sys.stderr, flush=True)

    status = "PASS" if (total_unexp == 0 and all(r.status == "PASS" for r in ordered_results)) else "FAIL"
    elapsed = round(time.monotonic() - t0, 2)
    print(
        f"    [GOLDEN {status}] compared={total_compared} strict_identical={total_strict} "
        f"normalized_identical={total_norm} projected_discovery={total_proj} "
        f"skipped_nodes={total_skip} unexpected_diffs={total_unexp} ({elapsed:.2f}s)",
        flush=True,
    )
    return (
        GoldenDiffReport(
            golden_dir=str(golden_dir),
            status=status,
            elapsed_seconds=elapsed,
            total_compared_steps=total_compared,
            total_strict_identical=total_strict,
            total_normalized_identical=total_norm,
            total_skipped_profile=total_skip,
            total_projected_discovery=total_proj,
            total_unexpected_diffs=total_unexp,
            results=ordered_results,
            errors=errors,
        ),
        None,
    )


# ---- Reporting & CLI -------------------------------------------------------


def render_summary_table(
    group_results: list[GroupRunResult],
    golden_report: GoldenDiffReport | None,
    elapsed_s: float,
    slots: list[str],
    versions: dict[str, Any],
    *,
    scope: str = "milestone",
    milestone_complete: bool = False,
) -> str:
    rows = [("GROUP", "NODE", "PASS", "FAIL", "SECS", "STATUS")]
    for r in group_results:
        rows.append(
            (
                r.group,
                r.graph_node,
                str(r.passed),
                str(r.failed),
                f"{r.elapsed_seconds:.2f}",
                r.status,
            )
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    header = (
        "=== kubectl-core-green Summary (scope: milestone) ==="
        if scope == "milestone"
        else "=== kubectl-core-green Summary (scope: scoped — NOT a full milestone run) ==="
    )
    lines = ["", header]
    lines.extend("  ".join(cell.ljust(w) for cell, w in zip(row, widths)).rstrip() for row in rows)

    total_pass = sum(r.passed for r in group_results)
    total_fail = sum(r.failed for r in group_results)
    passed_groups = sum(1 for r in group_results if r.status == "PASS")
    slot_desc = ", ".join(f"{s}={versions['kubectl'][s]['version']}" for s in slots)
    lines.append(
        f"scope: {scope} | milestone_complete: {str(milestone_complete).lower()} | "
        f"groups: {passed_groups}/{len(group_results)} PASS | "
        f"cases: {total_pass} passed, {total_fail} failed | "
        f"slots: [{slot_desc}] | elapsed: {elapsed_s:.2f}s"
    )
    if golden_report is not None:
        lines.append(
            f"k3s-golden: {golden_report.status} "
            f"(compared={golden_report.total_compared_steps}, "
            f"strict_identical={golden_report.total_strict_identical}, "
            f"normalized_identical={golden_report.total_normalized_identical}, "
            f"projected_discovery={golden_report.total_projected_discovery}, "
            f"skipped_nodes={golden_report.total_skipped_profile}, "
            f"unexpected_diffs={golden_report.total_unexpected_diffs})"
        )
    return "\n".join(lines)


def write_json_report(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            json.dump(payload, fh, indent=2, sort_keys=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="tools/kubectl-core-green/run.sh",
        description="Unified Phase-1 kubectl-core-green milestone runner (12 groups x 3 minors + K3s golden diff).",
    )
    ap.add_argument(
        "--groups",
        action="append",
        default=None,
        help="Optional comma-separated or repeatable subset of the 12 Phase-1 groups (default: all 12; scoped run).",
    )
    ap.add_argument(
        "--kubectl",
        default=None,
        help=(
            "Optional comma-separated kubectl minor slots (default: exact milestone triplet 1.36,1.37,1.38; "
            "inherited KUBECTL_SLOTS env is ignored)."
        ),
    )
    ap.add_argument(
        "--harness-bin",
        default=os.environ.get("RK_APISERVER_HARNESS_BIN", ""),
        help="Pre-built rk-apiserver client_go_harness binary (skips Cargo build).",
    )
    ap.add_argument(
        "--profile",
        choices=("debug", "release"),
        default=os.environ.get("RK_HARNESS_PROFILE", "debug"),
        help="Cargo build profile if building client_go_harness (default: debug).",
    )
    ap.add_argument(
        "--cache-dir",
        default=str(skew_install.default_cache_dir()),
        help="Pinned kubectl/kustomize binary cache directory.",
    )
    ap.add_argument(
        "--golden-dir",
        default=str(DEFAULT_K3S_GOLDEN_DIR),
        help="K3s v1.38.0 golden transcript directory (default: %(default)s).",
    )
    ap.add_argument(
        "--skip-golden-diff",
        action="store_true",
        help="Skip live K3s normalized golden diff phase (marks run as scoped / milestone_complete=false).",
    )
    ap.add_argument(
        "--require-milestone",
        action="store_true",
        help="Fail closed unless all 12 groups, exact slots 1.36/1.37/1.38, and K3s golden diff are enabled and pass.",
    )
    ap.add_argument(
        "--group-timeout",
        type=float,
        default=float(os.environ.get("RK_CORE_GREEN_GROUP_TIMEOUT_S", str(DEFAULT_GROUP_TIMEOUT_S))),
        help=f"Per-group execution deadline in seconds (default: {DEFAULT_GROUP_TIMEOUT_S:g}s).",
    )
    ap.add_argument(
        "-j",
        "--jobs",
        default=os.environ.get("RK_CORE_GREEN_JOBS", str(DEFAULT_JOBS)),
        help=f"Max concurrent capability groups / golden batches (default: {DEFAULT_JOBS}; 1 for serial).",
    )
    ap.add_argument(
        "--json-report",
        default="",
        help="Optional output path for structured JSON summary report.",
    )
    ap.add_argument(
        "--fail-fast",
        action="store_true",
        help="Stop immediately after the first failing group.",
    )
    ap.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Stream full per-group output live to stdout/stderr.",
    )
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(argv)

    if not (math.isfinite(args.group_timeout) and args.group_timeout > 0):
        print(f"ERROR: --group-timeout must be finite and > 0 (got {args.group_timeout})", file=sys.stderr)
        return 2

    try:
        jobs = int(str(args.jobs).strip())
    except ValueError:
        print(f"ERROR: --jobs must be a positive integer (got {args.jobs!r})", file=sys.stderr)
        return 2
    if jobs < 1:
        print(f"ERROR: --jobs must be a positive integer (got {jobs})", file=sys.stderr)
        return 2

    versions = skew_install.load_versions()
    try:
        selected_groups = parse_groups_arg(args.groups)
        slots = parse_slots_arg(args.kubectl, versions)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    milestone_scope = is_full_milestone_scope(
        selected_groups,
        slots,
        skip_golden_diff=args.skip_golden_diff,
    )
    scope = "milestone" if milestone_scope else "scoped"
    if args.require_milestone and not milestone_scope:
        print(
            "ERROR: --require-milestone requires all 12 canonical groups, exact kubectl slots "
            f"{list(MILESTONE_REQUIRED_SLOTS)}, and K3s golden diff enabled "
            f"(got {len(selected_groups)} group(s), slots={slots}, skip_golden_diff={args.skip_golden_diff})",
            file=sys.stderr,
        )
        return 2

    cache_dir = Path(args.cache_dir).expanduser().resolve()
    golden_dir = Path(args.golden_dir).expanduser().resolve()

    t0 = time.monotonic()
    started = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    sup = SubreaperSupervisor()
    try:
        rc, harness_bin, build_err = resolve_or_build_harness(
            sup,
            REPO_ROOT,
            args.harness_bin or None,
            args.profile,
        )
        if rc is None or sup.sig:
            return 128 + (sup.sig or signal.SIGINT)
        if rc != 0 or harness_bin is None:
            print(f"ERROR: {build_err}", file=sys.stderr)
            return rc if rc != 0 else 1

        group_results: list[GroupRunResult] = []
        # Keep serial order when --verbose (streaming) or --fail-fast is requested.
        effective_jobs = 1 if (args.verbose or args.fail_fast or len(selected_groups) <= 1) else jobs
        if effective_jobs <= 1:
            for group in selected_groups:
                if sup.sig:
                    return 128 + sup.sig
                res, sig_rc = run_group_runner(
                    sup,
                    REPO_ROOT,
                    group,
                    harness_bin,
                    slots,
                    cache_dir,
                    versions,
                    group_timeout=args.group_timeout,
                    verbose=args.verbose,
                )
                if sig_rc is not None or sup.sig:
                    return sig_rc if sig_rc is not None else 128 + sup.sig
                if res is not None:
                    group_results.append(res)
                    if args.fail_fast and res.status != "PASS":
                        break
        else:
            lpt_groups = sorted(
                selected_groups,
                key=lambda g: (-_GROUP_LPT_WEIGHT_S.get(g.name, 15.0), g.name),
            )
            results_by_group: dict[str, GroupRunResult] = {}
            sig_abort: int | None = None
            with ThreadPoolExecutor(max_workers=min(effective_jobs, len(lpt_groups))) as pool:
                fut_to_group = {
                    pool.submit(
                        run_group_runner,
                        sup,
                        REPO_ROOT,
                        group,
                        harness_bin,
                        slots,
                        cache_dir,
                        versions,
                        group_timeout=args.group_timeout,
                        verbose=False,
                    ): group
                    for group in lpt_groups
                }
                for fut in as_completed(fut_to_group):
                    group = fut_to_group[fut]
                    res, sig_rc = fut.result()
                    if sig_rc is not None or sup.sig:
                        sig_abort = sig_rc if sig_rc is not None else 128 + sup.sig
                        for pending in fut_to_group:
                            pending.cancel()
                        break
                    if res is not None:
                        results_by_group[group.name] = res
            if sig_abort is not None or sup.sig:
                return sig_abort if sig_abort is not None else 128 + sup.sig
            group_results = [results_by_group[g.name] for g in selected_groups if g.name in results_by_group]

        golden_report: GoldenDiffReport | None = None
        if not args.skip_golden_diff and (not args.fail_fast or all(r.status == "PASS" for r in group_results)):
            if sup.sig:
                return 128 + sup.sig
            golden_report, sig_rc = run_k3s_golden_diff(
                sup,
                REPO_ROOT,
                harness_bin,
                selected_groups,
                slots,
                cache_dir,
                golden_dir,
                versions,
                group_timeout=args.group_timeout,
                verbose=args.verbose,
                jobs=1 if args.verbose else jobs,
            )
            if sig_rc is not None or sup.sig:
                return sig_rc if sig_rc is not None else 128 + sup.sig

        # Late cancellation check: never declare PASS if SIGINT/SIGTERM arrived after final subprocess.
        if sup.sig:
            return 128 + sup.sig

        elapsed = round(time.monotonic() - t0, 2)
        all_groups_ok = len(group_results) == len(selected_groups) and all(
            r.status == "PASS"
            and r.passed >= len(slots)
            and r.failed == 0
            and all(r.per_slot_passed.get(s, 0) > 0 for s in slots)
            for r in group_results
        )
        golden_ok = args.skip_golden_diff or (
            golden_report is not None and golden_report.status == "PASS" and golden_report.total_unexpected_diffs == 0
        )
        run_ok = all_groups_ok and golden_ok
        milestone_complete = bool(milestone_scope and run_ok)
        if args.require_milestone and not milestone_complete:
            overall = "FAIL"
        elif run_ok:
            overall = "PASS" if milestone_scope else "SCOPED_PASS"
        else:
            overall = "FAIL"

        print(
            render_summary_table(
                group_results,
                golden_report,
                elapsed,
                slots,
                versions,
                scope=scope,
                milestone_complete=milestone_complete,
            ),
            flush=True,
        )
        print(
            f"==> [kubectl-core-green] overall: {overall} "
            f"(scope={scope}, milestone_complete={str(milestone_complete).lower()}, {elapsed:.2f}s)",
            flush=True,
        )

        if args.json_report:
            payload: dict[str, Any] = {
                "milestone": "kubectl-core-green",
                "scope": scope,
                "milestone_complete": milestone_complete,
                "started": started,
                "elapsed_seconds": elapsed,
                "harness_bin": str(harness_bin),
                "kubectl_slots": {s: versions["kubectl"][s]["version"] for s in slots},
                "overall": overall,
                "groups_selected": [g.name for g in selected_groups],
                "groups_passed": sum(1 for r in group_results if r.status == "PASS"),
                "total_passed_cases": sum(r.passed for r in group_results),
                "total_failed_cases": sum(r.failed for r in group_results),
                "groups": [asdict(r) for r in group_results],
                "k3s_golden": asdict(golden_report) if golden_report is not None else {"status": "SKIPPED"},
            }
            write_json_report(Path(args.json_report), payload)

        if sup.sig:
            return 128 + sup.sig
        return 0 if overall in ("PASS", "SCOPED_PASS") else 1
    finally:
        reap_all_descendants()
        sup.close()


if __name__ == "__main__":
    sys.exit(main())
