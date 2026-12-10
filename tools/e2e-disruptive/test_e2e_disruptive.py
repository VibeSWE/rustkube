#!/usr/bin/env python3
"""Phase-3 test-gate `test-e2e-disruptive` (docs/build-graph/graph.yaml):

Runs unmodified, SHA-256-verified upstream `kubernetes/kubernetes` `e2e.test`
`[Disruptive]` and `[Serial]` core-recovery focuses against a throwaway
multi-node RustKube HA cluster over native protobuf across 3 consecutive runs,
and emits a deterministic disruptive ledger JSON artifact (`--ledger-out`).

Design invariants (fail-closed):
  * Manifest (`focuses.json`) pins k8s version, required consecutive runs (>=3),
    required protobuf API content-type (`application/vnd.kubernetes.protobuf`),
    multi-node HA minimums, required `[Disruptive]`/`[Serial]` tags, per-focus
    `min_passed` floors, and forbidden skip patterns.
  * Binary verification: `e2e.test` MUST be a non-symlink regular file matching
    a verified 64-hex SHA-256 pin; it is copied into a private 0700 stage dir,
    re-hashed there, and executed only from the verified stage copy. In
    release-gate mode the ONLY accepted pin is the checked-in upstream v1.37.3
    `e2e_binary.sha256_by_platform[<host platform>]` digest (a caller-supplied
    `--e2e-sha256` can never select a different binary), enforced before the
    binary executes and again by the release-credit judge. `--e2e-sha256`
    overrides are honoured only in diagnostic (`--allow-non-gate-runs`) runs,
    which never count.
  * Fault coverage: upstream e2e.test v1.37.3 has no attainable node-partition,
    node-reboot, or converged-component-restart spec (see
    `upstream_absent_categories`, each verified against the real spec list), so
    release credit additionally binds the companion gates' producer-native
    reports (`--ha-chaos-report` from tools/ha-chaos: verdict "gate-pass" for
    leader-kill / process-stall / disk-stall / partition / lease-fencing;
    `--crash-powerloss-report` from tools/crash-powerloss: schema
    rustkube.io/crash-powerloss-report/v1, outcome/status PASS for kill / watch
    / torn-tail / midfile), each validated against the producer's own schema
    and verdict rules, and each naming EXACTLY the trusted deployed RustKube
    build digest: `--rustkube-bin` is hashed by this harness (an optional
    `--rustkube-sha256` may only restate it), re-hashed after `/version`, and
    must embed the live server gitVersion (necessary, never sufficient: every
    build reports the generic "v1.37.3"). Release credit additionally needs
    build-specific proof that the RUNNING server is that exact build: a
    build-specific `/version` gitCommit / digest embedded in `--rustkube-bin`
    (Path A), or `--server-pid` whose `/proc/<pid>/exe` hashes to the
    `--rustkube-bin` digest at preflight, before and after `/version`, and
    after the run with an unchanged start time / exe inode, AND that same PID
    owns the only TCP LISTEN socket serving the pinned kubeconfig's local
    `host:port` endpoint in this network namespace (Path B); neither means no
    credit. The crash-powerloss server identity must name the live
    gitVersion / gitCommit / platform. `--no-companion-gates` runs are
    diagnostic only and record explicit `gate_exclusions`.
  * Native protobuf enforcement: every `e2e.test` invocation MUST explicitly
    pass `--kube-api-content-type=application/vnd.kubernetes.protobuf` once
    (with `--ginkgo.flake-attempts=1`), with zero JSON downgrade in argv,
    environment, kubeconfig, or runtime output.
  * Safety & preflight: refuses to run without `--allow-disruptive-cluster` and
    exact `--confirm-context`; blocks live/production/homelab context names,
    cluster names, and server hosts BEFORE invoking `kubectl`; verifies
    RustKube server identity (unless `--allow-control`, which forces
    `counts_for_gate: false`) and multi-node HA topology (`--require-multi-node`).
  * 3-consecutive-run enforcement: `--runs < 3` is rejected in release-gate
    mode. Every focus is run sequentially per run with isolated `--report-dir`;
    JUnit XML is parsed in-memory with XXE/DOCTYPE/symlink/malformed rejection,
    zero-skip and zero-flake accounting, and monotonic pass-set verification
    across runs, plus inter-run cluster health & clean namespace/node recovery
    checks between every run.
  * Zero bare `assert` statements: all runtime checks and `--self-test` checks
    use explicit `if ...: raise ...` so `-O0`, `-O1`, and `-O2` behave
    identically.
  * Upstream selection proof: every focus/skip regex is checked against the
    real `e2e.test v1.37.3 --list-tests` names (checked-in fixture and, at run
    time, the staged binary's own `--list-tests`) and must select >= `min_passed`
    tagged specs; every selected spec must then pass in every run.
  * Release credit (`counts_for_gate: true`) is bound to the checked-in release
    manifest (`RELEASE_MANIFEST_SHA256`), its focuses and pass floors, the
    checked-in node / control-plane floors, and the full kube-system recovery
    check. Custom `--focuses`, reduced topology, or `--skip-system-pod-check`
    can never earn release credit.
  * Single-target pinning: the kubeconfig is snapshotted once into the private
    run dir as a validated, flattened single-context file (mode 0600) and every
    `kubectl` / `e2e.test` child gets that file plus the effective `--context`;
    `--host` and other endpoint/namespace-purge overrides are rejected. Any
    routing or identity indirection (`proxy-url`, `tls-server-name`,
    impersonation `as*`, `exec`, `auth-provider`, `tokenFile`, unflattened file
    paths, duplicate JSON keys) is refused before any child starts, and proxy /
    `KUBECONFIG` variables are stripped from every child environment.
  * Recovery identity: every pre-existing namespace must survive each run with
    the exact same non-empty `metadata.uid` (delete + recreate is a failure).
  * Cancellation: the SIGTERM/SIGINT/SIGHUP handler only RECORDS the signal;
    cancellation is acted on solely at explicit `check_cancel()` checkpoints, so
    a signal can never unwind teardown, cleanup, or publication. Each child
    process-group teardown runs in an unconditional `finally` with cancel signals
    blocked: the leader stays UNREAPED (`waitid(..., WNOWAIT)`) across every
    group signal (so its pgid can never be recycled), ESRCH ends signalling, and
    the leader is reaped exactly once afterwards. The outer `finally` sweeps the
    active-child registry before the private workdir is removed through pinned
    directory FDs (same-mount checks, `st_nlink == 0` verification, no error
    suppression); PASS requires confirmed workdir + credential removal.
  * Publication: an in-progress FAIL ledger first replaces any previous ledger
    (CLI argument errors included). The final ledger is sealed, written, fsynced,
    re-checked for cancel signals, renamed, and its directory fsynced with
    cancel signals blocked; a signal before the rename publishes FAIL instead
    (exit 128+signum), a directory-fsync failure demotes the destination to FAIL,
    and post-commit signals are absorbed so the exit code always matches the
    committed ledger.
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import copy
import dataclasses
import functools
import hashlib
import hmac
import ipaddress
import json
import math
import os
import pathlib
import platform
import re
import secrets
import selectors
import shlex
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
import xml.etree.ElementTree as ET
from xml.sax.saxutils import quoteattr as xml_quoteattr
from typing import Any, Callable, Iterator

HERE = pathlib.Path(__file__).resolve().parent
DEFAULT_FOCUSES_FILE = HERE / "focuses.json"
UPSTREAM_SPEC_LIST_FILE = HERE / "upstream-e2e-v1.37.3-list-tests.txt"

# SHA-256 of the checked-in release manifest (`focuses.json`). Only a run driven
# by a manifest with exactly this digest can ever earn `counts_for_gate: true`.
# Editing `focuses.json` requires updating this pin (enforced by `--self-test`).
RELEASE_MANIFEST_SHA256 = "021fb30a7bf805341e1146bb89f5c49549a4116ee9f4132bd1ce6a9c6f4546f6"

GATE = "test-e2e-disruptive"
LEDGER_SECTION = "disruptive"
PROTOBUF_CONTENT_TYPE = "application/vnd.kubernetes.protobuf"
RUSTKUBE_GIT_COMMIT = "rustkube"
RUSTKUBE_COMPILER = "rustc"

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
K8S_VERSION_RE = re.compile(r"^v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?$")
JUNIT_FILENAME_RE = re.compile(r"^junit[^/]*\.xml$")
# Focus IDs become report directory names: a single safe path component only.
FOCUS_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
# `e2e.test --list-tests` line: `    <file>:<line>: <spec full text>`.
LIST_TESTS_LINE_RE = re.compile(r"^\s+\S+:\d+: (\S.*?)\s*$")
# Ginkgo JUnit testcase names are `[<LeafNodeType>] <spec full text>`.
JUNIT_LEAF_PREFIX_RE = re.compile(r"^\[It\] ")
SUITE_NODE_RE = re.compile(
    r"^\[(?:SynchronizedBeforeSuite|SynchronizedAfterSuite|BeforeSuite|AfterSuite|"
    r"ReportBeforeSuite|ReportAfterSuite|DeferCleanup \(Suite\))\]"
)

FAILED_STATUSES = frozenset({"failed", "panicked", "interrupted", "aborted", "timedout", "error"})
FLAKED_STATUSES = frozenset({"flaked", "flake", "retried", "retry"})
SKIPPED_STATUSES = frozenset({"skipped", "pending", "disabled"})
PASSED_STATUSES = frozenset({"passed", ""})

FLAKED_CHILD_TAGS = frozenset({"flaked", "rerunFailure", "rerunError", "flakyFailure", "flakyError"})

MAX_BINARY_BYTES = 512 * 1024 * 1024
MAX_JUNIT_BYTES = 64 * 1024 * 1024
MAX_KUBECONFIG_BYTES = 4 * 1024 * 1024
OUTPUT_TAIL = 8192

# Subprocess teardown bounds (seconds).
KILL_TERM_GRACE_S = 5.0
KILL_ESCALATION_DEADLINE_S = 15.0
DRAIN_TIMEOUT_S = 10.0
LIST_TESTS_TIMEOUT_S = 300.0

# Required Ginkgo v2 JUnit suite <properties> (all emitted by
# reporters.GenerateJUnitReportWithConfig) and their required literal values.
REQUIRED_JUNIT_PROPERTIES = {
    "SuiteSucceeded": "true",
    "DryRun": "false",
    "SuiteHasProgrammaticFocus": "false",
    "LabelFilter": "",
}
ALLOWED_JUNIT_FLAKE_ATTEMPTS = frozenset({"0", "1"})

DISRUPTIVE_TAINT_KEYS = frozenset(
    {
        "node.kubernetes.io/not-ready",
        "node.kubernetes.io/unreachable",
        "node.kubernetes.io/unschedulable",
        "node.kubernetes.io/disk-pressure",
        "node.kubernetes.io/memory-pressure",
        "node.kubernetes.io/pid-pressure",
    }
)

CONTROL_PLANE_LABELS = (
    "node-role.kubernetes.io/control-plane",
    "node-role.kubernetes.io/master",
)

# Forbidden live/production/homelab markers in context, cluster, or user names.
FORBIDDEN_NAME_PATTERNS = (
    re.compile(r"(?:^|[^a-z0-9])home[\-_]?lab(?:[^a-z0-9]|$)", re.IGNORECASE),
    re.compile(r"homelab", re.IGNORECASE),
    re.compile(r"(?:^|[^a-z0-9])prod(?:uction)?(?:[^a-z0-9]|$)", re.IGNORECASE),
    re.compile(r"(?:^|[^a-z0-9])live(?:[^a-z0-9]|$)", re.IGNORECASE),
    re.compile(r"(?:^|[^a-z0-9])stag(?:ing|e)(?:[^a-z0-9]|$)", re.IGNORECASE),
    re.compile(r"(?:^|[^a-z0-9])corp(?:orate)?(?:[^a-z0-9]|$)", re.IGNORECASE),
    re.compile(r"(?:^|[^a-z0-9])primary(?:[^a-z0-9]|$)", re.IGNORECASE),
    re.compile(r"k3s[\-_]?home", re.IGNORECASE),
    re.compile(r"^arn:aws:eks:", re.IGNORECASE),
    re.compile(r"^gke_", re.IGNORECASE),
    re.compile(r"^aks[\-_]", re.IGNORECASE),
    re.compile(r"^do[\-_]", re.IGNORECASE),
)

# Forbidden host/domain markers in kubeconfig server URLs.
FORBIDDEN_HOST_PATTERNS = (
    re.compile(r"homelab", re.IGNORECASE),
    re.compile(r"home[\-_]lab", re.IGNORECASE),
    re.compile(r"(?:^|\.)prod(?:uction)?(?:\.|$)", re.IGNORECASE),
    re.compile(r"(?:^|\.)live(?:\.|$)", re.IGNORECASE),
    re.compile(r"(?:^|\.)stag(?:ing|e)(?:\.|$)", re.IGNORECASE),
    re.compile(r"(?:^|\.)corp(?:\.|$)", re.IGNORECASE),
    re.compile(r"\.home$", re.IGNORECASE),
    re.compile(r"\.home\.arpa$", re.IGNORECASE),
    re.compile(r"\.lan$", re.IGNORECASE),
    re.compile(r"\.localdomain$", re.IGNORECASE),
    re.compile(r"\.ts\.net$", re.IGNORECASE),
    re.compile(r"\.eks\.amazonaws\.com$", re.IGNORECASE),
    re.compile(r"\.azmk8s\.io$", re.IGNORECASE),
    re.compile(r"\.gke\.io$", re.IGNORECASE),
    re.compile(r"\.k8s\.ondigitalocean\.com$", re.IGNORECASE),
    re.compile(r"\.cloud\.google\.com$", re.IGNORECASE),
)

# Context or cluster name must contain at least one explicit throwaway/test marker
# (checked AFTER forbidden patterns so e.g. `homelab-e2e` is always blocked).
THROWAWAY_NAME_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:disruptive|throwaway|ephemeral|e2e|sandbox|test|ci|vm|kind|rk|rustkube)(?:[^a-z0-9]|$)",
    re.IGNORECASE,
)

# Patterns indicating a JSON content-type downgrade in e2e.test runtime logs.
OUTPUT_JSON_DOWNGRADE_PATTERNS = (
    re.compile(r"kube-api-content-type\s*[=:]\s*[\"']?application/json", re.IGNORECASE),
    re.compile(r"content-type\s*[=:]\s*[\"']?application/json", re.IGNORECASE),
    re.compile(r"falling\s+back\s+to\s+application/json", re.IGNORECASE),
    re.compile(r"downgrad\w*\s+(?:to\s+)?application/json", re.IGNORECASE),
    re.compile(r"negotiated\s+application/json", re.IGNORECASE),
)

# Patterns indicating Ginkgo retry/flake in e2e.test stdout/stderr.
OUTPUT_FLAKE_PATTERNS = (
    re.compile(r"\bFLAKED\b"),
    re.compile(r"Passed\s+on\s+attempt\s+[2-9]\d*", re.IGNORECASE),
    re.compile(r"\b[1-9]\d*\s+Flaked\b"),
)

# Protected e2e.test flags that `--extra-e2e-arg` may never set (Go `flag`
# accepts both `-name` and `--name`, with `=value` or a separate value). Covers
# content-type, spec selection, retries/dry-run/reporting, API endpoint and
# kubeconfig/context targeting (`--host`), and namespace purging (`--clean-start`).
_PROTECTED_E2E_FLAG_NAMES = (
    "kube-api-content-type",
    "content-type",
    "ginkgo.focus",
    "ginkgo.focus-file",
    "ginkgo.skip",
    "ginkgo.skip-file",
    "ginkgo.label-filter",
    "ginkgo.sem-ver-filter",
    "ginkgo.dry-run",
    "ginkgo.dryrun",
    "ginkgo.flake-attempts",
    "flake-attempts",
    "ginkgo.must-pass-repeatedly",
    "ginkgo.repeat",
    "ginkgo.until-it-fails",
    "ginkgo.junit-report",
    "ginkgo.json-report",
    "ginkgo.teamcity-report",
    "ginkgo.fail-on-empty",
    "list-tests",
    "list-labels",
    "report-dir",
    "report-prefix",
    "kubeconfig",
    "context",
    "host",
    "provider",
    "num-nodes",
    "clean-start",
    "delete-namespace",
    "delete-namespace-on-failure",
    "kubectl-path",
)
FORBIDDEN_EXTRA_E2E_FLAGS = tuple(
    prefix + name for name in _PROTECTED_E2E_FLAG_NAMES for prefix in ("--", "-")
)

CONTENT_TYPE_ENV_VARS = (
    "KUBE_API_CONTENT_TYPE",
    "KUBE_TEST_API_CONTENT_TYPE",
    "E2E_API_CONTENT_TYPE",
    "E2E_CONTENT_TYPE",
)

# Child-environment variables that could reroute API traffic or retarget the
# kubeconfig (matched case-insensitively); stripped from EVERY child.
STRIPPED_CHILD_ENV_VARS = frozenset({"http_proxy", "https_proxy", "all_proxy", "no_proxy", "kubeconfig"})

# Flattened-kubeconfig field allowlists. Anything else (including every field in
# FORBIDDEN_KUBECONFIG_FIELDS) is refused before the snapshot is accepted.
KUBECONFIG_TOP_FIELDS = frozenset({"apiVersion", "kind", "clusters", "contexts", "users", "current-context", "preferences"})
KUBECONFIG_CLUSTER_FIELDS = frozenset({"server", "certificate-authority-data", "insecure-skip-tls-verify"})
KUBECONFIG_CONTEXT_FIELDS = frozenset({"cluster", "user", "namespace"})
KUBECONFIG_USER_FIELDS = frozenset({"client-certificate-data", "client-key-data", "token", "username", "password"})
FORBIDDEN_KUBECONFIG_FIELDS = {
    "proxy-url": "reroutes API traffic through a proxy",
    "tls-server-name": "overrides the verified TLS server identity",
    "as": "impersonates another user",
    "as-groups": "impersonates other groups",
    "as-uid": "impersonates another UID",
    "as-user-extra": "impersonates extra user attributes",
    "exec": "delegates credentials to an external exec plugin",
    "auth-provider": "delegates credentials to an auth-provider plugin",
    "tokenFile": "reads credentials from an external token file",
    "certificate-authority": "references an unflattened CA file path",
    "client-certificate": "references an unflattened client certificate file path",
    "client-key": "references an unflattened client key file path",
    "extensions": "carries opaque client extensions",
}
# Key tokens refused anywhere in the SOURCE kubeconfig (before `kubectl config
# view` runs). Flatten inlines CA/cert/key files, so those are allowed there.
FORBIDDEN_SOURCE_KUBECONFIG_KEYS = (
    "proxy-url", "tls-server-name", "as", "as-groups", "as-uid", "as-user-extra",
    "exec", "auth-provider", "tokenFile",
)
_SOURCE_KEY_RE = re.compile(
    r"""(?:^|[\s{,])["']?(%s)["']?\s*:""" %"|".join(re.escape(k) for k in FORBIDDEN_SOURCE_KUBECONFIG_KEYS),
    re.MULTILINE,
)

# Companion release gates whose verified reports bind the fault scenarios that
# upstream e2e.test v1.37.3 cannot exercise on converged RustKube HA (node
# partition, converged component restart, node reboot / crash recovery).
# `focuses.json` `companion_gates` must equal this exactly.
COMPANION_GATES: dict[str, dict[str, Any]] = {
    "ha_chaos": {
        "gate": "test-ha-chaos",
        "cli_flag": "--ha-chaos-report",
        # = tools/ha-chaos REQUIRED_GATE_SCENARIOS (native scenario names).
        "required_scenarios": ["leader-kill", "process-stall", "disk-stall", "partition", "lease-fencing"],
    },
    "crash_powerloss": {
        "gate": "test-crash-powerloss",
        "cli_flag": "--crash-powerloss-report",
        # = tools/crash-powerloss SCENARIOS (native scenario names).
        "required_scenarios": ["kill", "watch", "torn-tail", "midfile"],
    },
}
# Required fault category -> evidence (`<gate>:<native scenario>`);
# `focuses.json` `fault_coverage` must equal this exactly.
REQUIRED_FAULT_COVERAGE: dict[str, list[str]] = {
    "component_restart": ["test-ha-chaos:leader-kill", "test-ha-chaos:process-stall", "test-crash-powerloss:kill"],
    "node_partition": ["test-ha-chaos:partition", "test-ha-chaos:lease-fencing"],
    "node_reboot": [
        "test-crash-powerloss:kill",
        "test-crash-powerloss:torn-tail",
        "test-crash-powerloss:midfile",
        "test-crash-powerloss:watch",
    ],
}
MAX_COMPANION_REPORT_BYTES = 64 * 1024 * 1024
MAX_CLEANUP_DEPTH = 64

# Producer-native companion report contracts (tools/ha-chaos/test_ha_chaos.py
# `finalize_verdict` / `gate_eligibility`, tools/crash-powerloss/
# test_crash_powerloss.py `_finalize_verdict` / `compute_run_outcome`).
HA_CHAOS_GATE_VERDICT = "gate-pass"
HA_CHAOS_GATE_MIN_STALL_SECONDS = 2.0
HA_CHAOS_GATE_MAX_STALL_P95_MS = 250.0
HA_CHAOS_GATE_MAX_FAILOVER_SLA_SECONDS = 5.0
HA_CHAOS_GATE_MIN_PARTITION_SECONDS = 2.0
CRASH_POWERLOSS_SCHEMA = "rustkube.io/crash-powerloss-report/v1"
CRASH_POWERLOSS_NODE = "test-crash-powerloss"
CRASH_POWERLOSS_TARGET_INJECTED_CRASHES = 1000
CRASH_POWERLOSS_DURABLE_SCENARIOS = ("kill", "torn-tail", "midfile")

# The deployed RustKube build (`--rustkube-bin`, hashed here) is the trusted
# identity both companion reports must name.
MAX_RUSTKUBE_BINARY_BYTES = 2 * 1024 * 1024 * 1024

# Every spec in the FULL upstream list that names a restart / reboot / kill /
# partition / power loss and is tagged [Disruptive] or [Serial] must be either
# selected by a focus or accounted for (exact name + runtime prerequisite) in
# `upstream_absent_categories[*].spec_groups`.
RESTART_CANDIDATE_RE = re.compile(
    r"(?i)restart|reboot|\bkill|sigkill|kubelet (?:is down|stopped|returns)|partition|power.?loss|crash"
)
ABSENT_CATEGORY_FIELDS = frozenset({"category", "reason", "companion_evidence", "spec_groups"})
SPEC_GROUP_FIELDS = frozenset({"id", "runtime_gate_tag", "runtime_prerequisite", "upstream_specs"})

# Retained child output per stream; beyond it output is scanned, then discarded.
MAX_RETAINED_OUTPUT_BYTES = 32 * 1024 * 1024
# Bounded work per selector wake-up so a flooding child cannot starve the
# timeout / cancellation checkpoints.
MAX_READS_PER_PUMP = 8
READ_CHUNK_BYTES = 1 << 16
OUTPUT_SCAN_OVERLAP = 512
KUBECONFIG_FLATTEN_TIMEOUT_S = 60.0

# Self-test fault-injection points (empty in production): "after_workdir",
# "after_pin", "pre_replace", "commit_window", "post_replace", "post_commit",
# "fsync_dir".
_FAULT_HOOKS: dict[str, Callable[..., Any]] = {}


class GateError(RuntimeError):
    """Fail-closed gate verification error (never raised via bare `assert`)."""


class GateInterrupted(BaseException):
    """Raised at a `check_cancel()` checkpoint once SIGTERM/SIGINT/SIGHUP was
    recorded. Derives from `BaseException` so generic `except Exception`
    blocks never swallow it."""

    def __init__(self, signum: int) -> None:
        try:
            name = signal.Signals(signum).name
        except ValueError:
            name = str(signum)
        super().__init__(f"gate run interrupted by {name}")
        self.signum = signum
        self.signame = name


def check(condition: bool, message: str) -> None:
    if not condition:
        raise GateError(message)


def require(condition: bool, message: str) -> None:
    """Explicit assertion helper safe under python3 -O / -OO."""
    if not condition:
        raise AssertionError(message)


def log(msg: str) -> None:
    print(f"[{GATE}] {msg}", file=sys.stderr, flush=True)


def tail(text: str, limit: int = OUTPUT_TAIL) -> str:
    return text if len(text) <= limit else "...[truncated]...\n" + text[-limit:]


def is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def host_platform() -> str:
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine, machine)
    return f"{platform.system().lower()}/{arch}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def trusted_uids() -> frozenset[int]:
    uids = {os.geteuid(), 0}
    sudo_uid = os.environ.get("SUDO_UID", "")
    if os.geteuid() == 0 and sudo_uid.isdigit():
        uids.add(int(sudo_uid))
    return frozenset(uids)


def ensure_private_dir(path: pathlib.Path, uids: frozenset[int] | None = None) -> pathlib.Path:
    """Create `path` 0700 if absent; refuse symlinks, non-dirs, untrusted uids,
    or group/world-writable modes."""
    uids = uids if uids is not None else trusted_uids()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(path)
    check(not stat.S_ISLNK(st.st_mode), f"{path} is a symlink")
    check(stat.S_ISDIR(st.st_mode), f"{path} is not a directory")
    check(st.st_uid in uids, f"{path} is owned by untrusted uid {st.st_uid}")
    check(stat.S_IMODE(st.st_mode) & 0o022 == 0, f"{path} is group/world-writable ({oct(stat.S_IMODE(st.st_mode))})")
    return path


def is_safe_path_component(name: Any) -> bool:
    """True iff `name` is a single safe identifier usable as one directory entry."""
    return isinstance(name, str) and bool(FOCUS_ID_RE.match(name)) and name not in (".", "..")


def open_dir_nofollow(path: pathlib.Path) -> int:
    """Open an existing private directory as a pinned FD (no symlink following)."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        check(stat.S_ISDIR(st.st_mode), f"{path} is not a directory")
        check(st.st_uid == os.geteuid(), f"{path} is not owned by the current user")
        check(stat.S_IMODE(st.st_mode) & 0o077 == 0, f"{path} is not private ({oct(stat.S_IMODE(st.st_mode))})")
    except BaseException:
        os.close(fd)
        raise
    return fd


def create_fresh_dir_at(parent_fd: int, name: str) -> int:
    """Exclusively create a brand-new, empty 0700 directory `name` inside the
    pinned `parent_fd` and return a pinned FD for it. Never reuses an existing
    entry (stale evidence), never follows symlinks, never escapes `parent_fd`."""
    check(is_safe_path_component(name), f"unsafe directory name {name!r} (must match {FOCUS_ID_RE.pattern}, not . or ..)")
    try:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
    except FileExistsError:
        raise GateError(f"refusing to reuse pre-existing report directory entry {name!r}") from None
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    try:
        st = os.fstat(fd)
        check(stat.S_ISDIR(st.st_mode), f"fresh directory {name!r} is not a directory")
        check(st.st_uid == os.geteuid(), f"fresh directory {name!r} has unexpected owner uid {st.st_uid}")
        check(stat.S_IMODE(st.st_mode) & 0o077 == 0, f"fresh directory {name!r} is not private")
        check(len(listdir_fd(fd)) == 0, f"fresh directory {name!r} is not empty")
    except BaseException:
        os.close(fd)
        raise
    return fd


def listdir_fd(dir_fd: int) -> list[str]:
    """List a pinned directory FD via a fresh open file description: re-listing
    the same FD reuses a stale getdents offset and can miss new entries."""
    fresh = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        return sorted(os.listdir(fresh))
    finally:
        os.close(fresh)


def same_inode(path: pathlib.Path, fd: int) -> bool:
    try:
        a = os.stat(path, follow_symlinks=False)
    except OSError:
        return False
    b = os.fstat(fd)
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino) and stat.S_ISDIR(a.st_mode)


def write_new_file_at(dir_fd: int, name: str, data: bytes, mode: int) -> None:
    """Create `name` exclusively (O_CREAT|O_EXCL|O_NOFOLLOW) in `dir_fd`, write
    all bytes, and fsync."""
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=dir_fd)
    try:
        os.fchmod(fd, mode)
        _write_all(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def create_credential_file_at(dir_fd: int, name: str, data: bytes) -> int:
    """Exclusively create a 0600 credential file `name` in `dir_fd`, write and
    fsync it, and return its (still open, read/write) FD so the caller keeps a
    reference to exactly this inode until cleanup."""
    fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
    try:
        os.fchmod(fd, 0o600)
        _write_all(fd, data)
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(name, dir_fd=dir_fd)
        raise
    return fd


def _entry_ident(dir_fd: int, name: str) -> tuple[int, int] | None:
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    return (st.st_dev, st.st_ino)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(data):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError(f"short write ({written}/{len(data)} bytes)")
        written += n


NONBLOCKING_READ_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC


def open_regular_nonblocking(
    path: pathlib.Path | str, what: str, nofollow: bool = True, dir_fd: int | None = None
) -> tuple[int, os.stat_result]:
    """Open `path` WITHOUT blocking (`O_NONBLOCK`, `O_NOFOLLOW` unless
    `nofollow=False`) and `fstat` the descriptor immediately: FIFOs, devices,
    sockets, and directories are refused before any read, so a nonregular
    input can never stall the gate or its cancellation."""
    flags = NONBLOCKING_READ_FLAGS | (os.O_NOFOLLOW if nofollow else 0)
    try:
        fd = os.open(path, flags, dir_fd=dir_fd)
    except OSError as exc:
        raise GateError(f"{what} {path} cannot be opened (missing, symlink, or unreadable?): {exc}") from None
    try:
        st = os.fstat(fd)
        check(stat.S_ISREG(st.st_mode), f"{what} is not a regular file (mode {stat.filemode(st.st_mode)}): {path}")
    except BaseException:
        os.close(fd)
        raise
    return fd, st


def _read_fd_bounded(fd: int, st: os.stat_result, max_bytes: int, what: str) -> bytes:
    check(0 < st.st_size <= max_bytes, f"{what} size out of bounds: {st.st_size}")
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, 1 << 20)
        if not chunk:
            break
        total += len(chunk)
        check(total <= max_bytes, f"{what} grew beyond {max_bytes} bytes while reading")
        chunks.append(chunk)
    return b"".join(chunks)


def read_regular_file_bounded(path: pathlib.Path, max_bytes: int, what: str, nofollow: bool = False) -> bytes:
    """Bounded read of a regular file through a nonblocking descriptor."""
    fd, st = open_regular_nonblocking(path, what, nofollow=nofollow)
    try:
        return _read_fd_bounded(fd, st, max_bytes, what)
    finally:
        os.close(fd)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise GateError(f"duplicate JSON object key {key!r}")
        out[key] = val
    return out


def _reject_json_constant(name: str) -> Any:
    raise GateError(f"non-standard JSON constant {name!r}")


def strict_json_loads(text: str | bytes, what: str) -> Any:
    """Parse RFC 8259 JSON, refusing duplicate object keys and NaN/Infinity."""
    try:
        if isinstance(text, bytes):
            text = text.decode("utf-8")
        return json.loads(text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_json_constant)
    except GateError as exc:
        raise GateError(f"{what}: {exc}") from None
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise GateError(f"{what}: invalid JSON ({exc})") from None


def read_report_file_nofollow(path: pathlib.Path, max_bytes: int, what: str) -> bytes:
    """Read a non-symlink regular file (O_NOFOLLOW|O_NONBLOCK, fstat first) of
    bounded size."""
    return read_regular_file_bounded(path, max_bytes, what, nofollow=True)


def _hash_fd_bounded(
    fd: int, st: os.stat_result, what: str, needles: dict[str, bytes] | None = None
) -> tuple[str, int, dict[str, bool]]:
    """Stream-hash an already-open regular-file descriptor (bounded by
    `MAX_RUSTKUBE_BINARY_BYTES`), recording which `needles` are embedded."""
    check(0 < st.st_size <= MAX_RUSTKUBE_BINARY_BYTES, f"{what} size out of bounds: {st.st_size}")
    pending = {k: v for k, v in (needles or {}).items() if v}
    found = {k: False for k in pending}
    max_len = max((len(v) for v in pending.values()), default=0)
    h = hashlib.sha256()
    total = 0
    carry = b""
    while True:
        chunk = os.read(fd, 1 << 20)
        if not chunk:
            break
        total += len(chunk)
        check(total <= MAX_RUSTKUBE_BINARY_BYTES, f"{what} grew while hashing")
        h.update(chunk)
        if pending:
            window = carry + chunk
            for key, needle in list(pending.items()):
                if needle in window:
                    found[key] = True
                    pending.pop(key)
            carry = window[-(max_len - 1):] if max_len > 1 else b""
    return h.hexdigest(), total, found


def hash_deployed_binary(path: pathlib.Path, needles: dict[str, bytes] | None = None) -> dict[str, Any]:
    """SHA-256 of the deployed RustKube binary (non-symlink regular file read
    through a nonblocking descriptor), recording which `needles` (the live
    server's gitVersion / build-specific id) are embedded in it."""
    what = "deployed RustKube binary (--rustkube-bin)"
    fd, st = open_regular_nonblocking(path, what)
    try:
        digest, total, found = _hash_fd_bounded(fd, st, what, needles)
        return {
            "path": str(path),
            "sha256": digest,
            "size_bytes": total,
            "dev_ino": [st.st_dev, st.st_ino],
            "embeds": found,
        }
    finally:
        os.close(fd)


# Build-specific identity a live `/version` may expose (Path A): a full 40-hex
# git commit, or a `sha256:<64-hex>` / bare 64-hex build digest. The fixed
# RustKube placeholders (`gitCommit: "rustkube"`, `gitVersion: "v1.37.3"`) are
# NOT build-specific: every rustkube-server-single build reports them, so a
# binary containing them proves nothing about which build is serving.
BUILD_ID_EXACT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64}|sha256:[0-9a-f]{64})$")
BUILD_ID_IN_VERSION_RE = re.compile(r"(?<![0-9A-Za-z])(sha256:[0-9a-f]{64}|[0-9a-f]{64}|[0-9a-f]{40})(?![0-9A-Za-z])")
# Ordered phases at which `--server-pid`'s `/proc/<pid>/exe` is hashed (Path B).
SERVER_EXE_PHASES = ("preflight", "pre-version", "post-version", "post-run")
BUILD_BINDING_PATHS = frozenset({"version-build-id", "server-pid"})


def _is_build_specific_id(val: Any) -> bool:
    if not (isinstance(val, str) and BUILD_ID_EXACT_RE.match(val)):
        return False
    hexpart = val.split(":", 1)[-1]
    return len(set(hexpart)) > 1  # an all-zeros / single-digit placeholder is not a build id


def live_build_id(server_version: Any) -> str | None:
    """The build-specific identity the live `/version` reports (Path A), or
    None when it only exposes generic placeholders: `gitCommit` when it is a
    real full commit / digest, else a full commit / digest embedded in
    `gitVersion`. Short or placeholder values never qualify."""
    if not isinstance(server_version, dict):
        return None
    commit = server_version.get("gitCommit")
    if _is_build_specific_id(commit):
        return str(commit)
    gv = server_version.get("gitVersion")
    if isinstance(gv, str):
        for m in BUILD_ID_IN_VERSION_RE.finditer(gv):
            if _is_build_specific_id(m.group(1)):
                return m.group(1)
    return None


def _proc_start_time(pid: int) -> int:
    """`starttime` (field 22) of `/proc/<pid>/stat`: with the PID it uniquely
    names one process incarnation (detects PID reuse / server restart)."""
    # procfs reports st_size 0, so read directly (bounded) instead of via the
    # size-checked regular-file reader.
    try:
        fd = os.open(f"/proc/{pid}/stat", os.O_RDONLY | os.O_CLOEXEC)
        try:
            raw = os.read(fd, 1 << 16)
        finally:
            os.close(fd)
    except OSError:
        raise GateError(f"--server-pid {pid}: process is not running (or /proc/{pid}/stat is unreadable)") from None
    try:
        fields = raw.decode("utf-8", "replace").rsplit(")", 1)[1].split()
        state, start = fields[0], int(fields[19])
    except (IndexError, ValueError):
        raise GateError(f"--server-pid {pid}: malformed /proc/{pid}/stat") from None
    check(state not in ("Z", "X"), f"--server-pid {pid} is a zombie/dead process (state {state})")
    return start


def inspect_server_exe(pid: int, phase: str) -> dict[str, Any]:
    """Hash the executable the live process `pid` is RUNNING, by descriptor:
    `/proc/<pid>/exe` opens the mapped inode even if the installed file was
    since replaced or unlinked, so a rollout that swaps the file under an old
    process is caught. The process start time is read before and after so a
    PID reused mid-hash is refused."""
    check(is_strict_int(pid) and pid > 0, f"--server-pid must be a positive PID, got {pid!r}")
    start_before = _proc_start_time(pid)
    what = f"running server executable (/proc/{pid}/exe)"
    # /proc/<pid>/exe is a magic link: it must be followed to reach the mapped inode.
    fd, st = open_regular_nonblocking(f"/proc/{pid}/exe", what, nofollow=False)
    try:
        digest, total, _ = _hash_fd_bounded(fd, st, what)
    finally:
        os.close(fd)
    start_after = _proc_start_time(pid)
    check(start_before == start_after, f"--server-pid {pid} was replaced while hashing /proc/{pid}/exe (PID reused)")
    return {
        "phase": phase,
        "pid": pid,
        "start_time": start_before,
        "sha256": digest,
        "size_bytes": total,
        "dev_ino": [st.st_dev, st.st_ino],
    }


def verify_server_exe(deployed_build: dict[str, Any], phase: str) -> dict[str, Any]:
    """Path B: the live `--server-pid` must be executing EXACTLY the hashed
    `--rustkube-bin` (same SHA-256), and be the same process incarnation
    running the same mapped executable inode as at every earlier phase."""
    pid = deployed_build["server_pid"]
    rec = inspect_server_exe(pid, phase)
    checks: list[dict[str, Any]] = deployed_build["server_exe_checks"]
    checks.append(rec)
    check(
        hmac.compare_digest(rec["sha256"], deployed_build["sha256"]),
        f"--server-pid {pid} is executing /proc/{pid}/exe sha256 {rec['sha256']} ({phase}), not the hashed "
        f"--rustkube-bin {deployed_build['sha256']}: the running server is not the deployed build",
    )
    first = checks[0]
    check(
        rec["start_time"] == first["start_time"] and rec["dev_ino"] == first["dev_ino"],
        f"--server-pid {pid} restarted or re-exec'd between {first['phase']} and {phase} "
        f"(start_time {first['start_time']} -> {rec['start_time']}, exe dev/ino {first['dev_ino']} -> {rec['dev_ino']})",
    )
    return rec


# Path B endpoint binding. Hashing `/proc/<pid>/exe` proves which build that PID
# runs, never that the PID serves the endpoint `e2e.test` talks to: during an HA
# rollout a local replica (build A) can be hashed while the kubeconfig endpoint
# (a load balancer, another port, another host) routes the tested traffic to
# build B. So the PID must OWN the TCP LISTEN socket of the pinned kubeconfig's
# endpoint, the endpoint must be a local address of this host, and no other
# socket in the namespace may listen on it.
TCP_LISTEN_STATE = "0A"
SOCKET_FD_LINK_RE = re.compile(r"^socket:\[([0-9]+)\]$")
MAX_PROC_NET_TCP_BYTES = 64 * 1024 * 1024


def parse_kubeconfig_endpoint(server: Any) -> tuple[str, int]:
    """`(host, port)` of a kubeconfig `server` URL; the port defaults to 443
    for `https` (80 for `http`). IP literals are normalized."""
    check(isinstance(server, str) and bool(server), f"kubeconfig server URL {server!r} is empty")
    parsed = urllib.parse.urlparse(server)
    try:
        port = parsed.port
    except ValueError:
        raise GateError(f"kubeconfig server URL {server!r} has an invalid port") from None
    host = (parsed.hostname or "").strip().lower()
    check(parsed.scheme in ("https", "http") and bool(host), f"kubeconfig server URL {server!r} has no https host")
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    check(0 < port < 65536, f"kubeconfig server URL {server!r} has port {port} out of range")
    try:
        host = str(_unmap_ip(ipaddress.ip_address(host)))
    except ValueError:
        pass
    return host, port


def _unmap_ip(ip: Any) -> Any:
    mapped = getattr(ip, "ipv4_mapped", None)
    return mapped if mapped is not None else ip


def _literal_ip_host(host: Any) -> str | None:
    """Normalized IP literal of `host`, or None for any DNS name (incl. `localhost`)."""
    try:
        return str(_unmap_ip(ipaddress.ip_address(str(host))))
    except ValueError:
        return None


def resolve_kubeconfig_endpoint(server: str) -> dict[str, Any]:
    """Host, port and address of the Path B kubeconfig API endpoint. The host
    MUST be a literal IP: `kubectl` / `e2e.test` re-resolve a DNS name (even
    `localhost`) on every connection, so DNS could move tested traffic to
    another replica / build after the PID's LISTEN socket was verified."""
    host, port = parse_kubeconfig_endpoint(server)
    literal = _literal_ip_host(host)
    check(
        literal is not None,
        f"--server-pid requires a literal local IP API host in the kubeconfig server URL (e.g. "
        f"https://127.0.0.1:{port} or https://[::1]:{port}), got DNS name {host!r}: DNS may route kubectl / "
        "e2e.test to another replica / build than the verified --server-pid",
    )
    return {"url": server, "host": host, "port": port, "ips": [literal]}


def _ip_is_local(ip: Any) -> bool:
    """True when `ip` is an address of THIS host (network namespace): loopback,
    or bindable without `ip_nonlocal_bind` (so a remote load-balancer / other
    host address is never mistaken for a local one)."""
    if ip.is_loopback:
        return True
    if ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        return False
    fam = "ipv4" if ip.version == 4 else "ipv6"
    try:
        nonlocal_bind = pathlib.Path(f"/proc/sys/net/{fam}/ip_nonlocal_bind").read_text(encoding="ascii").strip()
    except OSError:
        nonlocal_bind = "unknown"
    if nonlocal_bind != "0":
        return False  # bind() would not prove locality: fail closed
    sock = socket.socket(socket.AF_INET if ip.version == 4 else socket.AF_INET6, socket.SOCK_STREAM)
    try:
        sock.bind((str(ip), 0))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def listen_addr_covers(bind_addr: Any, endpoint_ip: Any) -> bool:
    """A LISTEN socket bound to `bind_addr` accepts connections to
    `endpoint_ip`: exact match, or the wildcard `0.0.0.0` (IPv4) / `::`
    (IPv6, and IPv4 through dual-stack)."""
    try:
        b = _unmap_ip(ipaddress.ip_address(str(bind_addr)))
        e = _unmap_ip(ipaddress.ip_address(str(endpoint_ip)))
    except ValueError:
        return False
    if b == e:
        return True
    return bool(b.is_unspecified and (b.version == e.version or b.version == 6))


def _read_procfs(path: str, limit: int, what: str) -> str:
    """Bounded read of a procfs file (procfs reports st_size 0)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except OSError as exc:
        raise GateError(f"cannot read {what} {path} ({exc.strerror})") from None
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                break
            total += len(chunk)
            check(total <= limit, f"{what} {path} exceeds {limit} bytes")
            chunks.append(chunk)
    except OSError as exc:
        raise GateError(f"cannot read {what} {path} ({exc.strerror})") from None
    finally:
        os.close(fd)
    return b"".join(chunks).decode("ascii", "replace")


def _parse_proc_net_addr(field: str) -> tuple[Any, int]:
    """`0100007F:1A0B` -> (127.0.0.1, 6667). procfs prints each 32-bit word of
    the address in host byte order and the port as big-endian hex."""
    addr_hex, port_hex = field.split(":")
    raw = bytes.fromhex(addr_hex)
    if len(raw) not in (4, 16):
        raise ValueError(f"bad address length {len(raw)}")
    if sys.byteorder == "little":
        raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    return ipaddress.ip_address(raw), int(port_hex, 16)


def proc_tcp_listeners(pid: int) -> list[dict[str, Any]]:
    """Every TCP LISTEN socket (state 0A) in `pid`'s network namespace, from
    `/proc/<pid>/net/tcp` and `/proc/<pid>/net/tcp6`."""
    out: list[dict[str, Any]] = []
    for name in ("tcp", "tcp6"):
        path = f"/proc/{pid}/net/{name}"
        if name == "tcp6" and not os.path.exists(path):
            continue  # IPv6 disabled
        text = _read_procfs(path, MAX_PROC_NET_TCP_BYTES, f"--server-pid {pid} socket table")
        for line in text.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 10 or parts[3] != TCP_LISTEN_STATE:
                continue
            try:
                ip, port = _parse_proc_net_addr(parts[1])
                inode = int(parts[9])
            except ValueError:
                raise GateError(f"malformed {path} row {line.strip()!r}") from None
            out.append({"addr": str(_unmap_ip(ip)), "port": port, "inode": inode})
    return out


def proc_socket_inodes(pid: int) -> set[int]:
    """Socket inodes held open by `pid` (`/proc/<pid>/fd/* -> socket:[<inode>]`)."""
    fd_dir = f"/proc/{pid}/fd"
    try:
        names = os.listdir(fd_dir)
    except OSError as exc:
        raise GateError(
            f"--server-pid {pid}: cannot list {fd_dir} ({exc.strerror}); run the harness as the server's user "
            "(or root) so the API endpoint's listening socket can be attributed to the process"
        ) from None
    inodes: set[int] = set()
    for name in names:
        try:
            link = os.readlink(f"{fd_dir}/{name}")
        except OSError:
            continue  # descriptor closed concurrently
        m = SOCKET_FD_LINK_RE.match(link)
        if m is not None:
            inodes.add(int(m.group(1)))
    return inodes


def _check_same_net_namespace(pid: int) -> None:
    try:
        ours = os.stat("/proc/self/ns/net")
        theirs = os.stat(f"/proc/{pid}/ns/net")
    except OSError as exc:
        raise GateError(f"--server-pid {pid}: cannot read its network namespace ({exc.strerror})") from None
    check(
        (ours.st_dev, ours.st_ino) == (theirs.st_dev, theirs.st_ino),
        f"--server-pid {pid} runs in another network namespace: its sockets are not the kubeconfig API endpoint "
        "this harness (and e2e.test) connects to",
    )


def verify_server_endpoint(deployed_build: dict[str, Any], phase: str) -> dict[str, Any]:
    """Path B: the hashed `--server-pid` process must be the one SERVING the
    pinned kubeconfig endpoint. Every address the endpoint resolves to must be
    local to this host, the PID must share this network namespace and own (via
    `/proc/<pid>/fd`) a TCP LISTEN socket on the endpoint port bound to that
    address (or a wildcard covering it), and no LISTEN socket it does not own
    may cover the endpoint (another replica behind `SO_REUSEPORT`). The
    process incarnation must be the one whose executable was hashed."""
    pid = deployed_build["server_pid"]
    ep = deployed_build.get("server_endpoint")
    check(isinstance(ep, dict), f"--server-pid {pid}: the kubeconfig API endpoint was not recorded ({phase})")
    host, port = ep["host"], ep["port"]
    start_before = _proc_start_time(pid)
    _check_same_net_namespace(pid)
    for ip in ep["ips"]:
        check(
            _ip_is_local(ipaddress.ip_address(ip)),
            f"kubeconfig API endpoint {host}:{port} ({ip}) is not a local address of this host: --server-pid {pid} "
            "cannot prove it serves the tested endpoint (a remote host or load balancer may route e2e.test to "
            "another replica / build); use a local endpoint or a build-specific /version (Path A)",
        )
    owned = proc_socket_inodes(pid)
    listeners = proc_tcp_listeners(pid)
    matched: list[dict[str, Any]] = []
    for ip in ep["ips"]:
        serving = [lst for lst in listeners if lst["port"] == port and listen_addr_covers(lst["addr"], ip)]
        mine = [lst for lst in serving if lst["inode"] in owned]
        foreign = [lst for lst in serving if lst["inode"] not in owned]
        check(
            bool(mine),
            f"--server-pid {pid} does not own a TCP LISTEN socket for the kubeconfig API endpoint {ip}:{port} "
            f"({phase}): it is not the process serving the tested endpoint, so its /proc/{pid}/exe digest proves "
            "nothing about the build e2e.test exercises",
        )
        check(
            not foreign,
            f"another process also listens on the kubeconfig API endpoint {ip}:{port} ({phase}; socket inode(s) "
            f"{sorted(lst['inode'] for lst in foreign)} not owned by --server-pid {pid}): tested traffic may reach "
            "a different server build",
        )
        matched.extend(
            {"endpoint_ip": ip, "socket_inode": lst["inode"], "local_addr": lst["addr"], "local_port": lst["port"]}
            for lst in mine
        )
    start_after = _proc_start_time(pid)
    exe_checks = deployed_build["server_exe_checks"]
    check(
        start_before == start_after and bool(exe_checks) and exe_checks[0]["start_time"] == start_before,
        f"--server-pid {pid} was restarted / replaced while its API endpoint was verified ({phase})",
    )
    rec = {"phase": phase, "pid": pid, "start_time": start_before, "listeners": matched}
    checks: list[dict[str, Any]] = deployed_build["server_endpoint_checks"]
    checks.append(rec)
    first_inodes = sorted({x["socket_inode"] for x in checks[0]["listeners"]})
    now_inodes = sorted({x["socket_inode"] for x in matched})
    check(
        now_inodes == first_inodes,
        f"--server-pid {pid} re-bound the kubeconfig API endpoint between {checks[0]['phase']} and {phase} "
        f"(listening socket inodes {first_inodes} -> {now_inodes})",
    )
    return rec


# ---------------------------------------------------------------------------
# Focus manifest loading & strict validation
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class FocusSpec:
    id: str
    category: str
    description: str
    ginkgo_focus: str
    ginkgo_skip: str
    required_tags: tuple[str, ...]
    required_testcase_patterns: tuple[str, ...]
    min_passed: int
    forbidden_skip_patterns: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class FocusManifest:
    path: str
    sha256: str
    schema_version: int
    gate: str
    ledger_section: str
    k8s_version: str
    k8s_major: str
    k8s_minor: str
    required_runs: int
    required_api_content_type: str
    required_min_nodes: int
    required_min_control_plane_nodes: int
    e2e_sha256_by_platform: dict[str, str | None]
    global_forbidden_skip_patterns: tuple[str, ...]
    focuses: tuple[FocusSpec, ...]
    upstream_spec_list: str | None = None
    upstream_absent_categories: tuple[dict[str, Any], ...] = ()


def _compile_regex(pattern: str, context: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise GateError(f"{context}: invalid regex {pattern!r}: {exc}") from None


def _is_catch_all_regex(pattern: str) -> bool:
    stripped = pattern.strip()
    if stripped in (".*", ".+", "^.*$", "^.+$", "(.*)", "(.+)", ""):
        return True
    try:
        rx = re.compile(stripped)
    except re.error:
        return False
    # A catch-all regex matches empty string or arbitrary unrelated strings.
    return bool(rx.search("")) and bool(rx.search("completely-unrelated-probe-xyz-999"))


def validate_skip_regex(
    skip_regex: str,
    forbidden_patterns: tuple[str, ...],
    context: str,
) -> None:
    if not skip_regex:
        return
    rx = _compile_regex(skip_regex, f"{context}.ginkgo_skip")
    check(not _is_catch_all_regex(skip_regex), f"{context}: ginkgo_skip {skip_regex!r} is an overly broad catch-all")
    for probe in (
        "[sig-cluster-lifecycle] Restart [Disruptive] probe",
        "[sig-node] NoExecuteTaintManager [Serial] [Disruptive] probe",
        "[sig-apps] DisruptionController [Serial] probe",
    ):
        check(rx.search(probe) is None, f"{context}: ginkgo_skip {skip_regex!r} would skip core recovery probe {probe!r}")
    for pat in forbidden_patterns:
        pat_rx = _compile_regex(pat, f"{context}.forbidden_skip_pattern")
        if pat_rx.search(skip_regex) is not None or pat.lower() in skip_regex.lower():
            raise GateError(
                f"{context}: ginkgo_skip {skip_regex!r} matches forbidden skip pattern {pat!r}"
            )


def validate_manifest_doc(doc: Any, source: str, digest: str) -> FocusManifest:
    check(isinstance(doc, dict), f"{source}: top level must be a JSON object")
    schema_version = doc.get("schema_version")
    check(is_strict_int(schema_version) and schema_version == 1, f"{source}: schema_version must be 1")
    gate = doc.get("gate")
    check(gate == GATE, f"{source}: gate must be {GATE!r}, got {gate!r}")
    ledger_section = doc.get("ledger_section")
    check(ledger_section == LEDGER_SECTION, f"{source}: ledger_section must be {LEDGER_SECTION!r}")
    k8s_version = doc.get("k8s_version")
    check(
        isinstance(k8s_version, str) and bool(K8S_VERSION_RE.match(k8s_version)),
        f"{source}: invalid k8s_version {k8s_version!r}",
    )
    k8s_major = doc.get("k8s_major")
    k8s_minor = doc.get("k8s_minor")
    check(isinstance(k8s_major, str) and k8s_major.isdigit(), f"{source}: invalid k8s_major {k8s_major!r}")
    check(isinstance(k8s_minor, str) and k8s_minor.isdigit(), f"{source}: invalid k8s_minor {k8s_minor!r}")
    required_runs = doc.get("required_runs")
    check(is_strict_int(required_runs) and required_runs >= 3, f"{source}: required_runs must be integer >= 3")
    req_ct = doc.get("required_api_content_type")
    check(
        req_ct == PROTOBUF_CONTENT_TYPE,
        f"{source}: required_api_content_type must be {PROTOBUF_CONTENT_TYPE!r}, got {req_ct!r}",
    )
    req_min_nodes = doc.get("required_min_nodes")
    check(is_strict_int(req_min_nodes) and req_min_nodes >= 3, f"{source}: required_min_nodes must be integer >= 3")
    req_min_cp = doc.get("required_min_control_plane_nodes")
    check(
        is_strict_int(req_min_cp) and req_min_cp >= 1,
        f"{source}: required_min_control_plane_nodes must be integer >= 1",
    )

    e2e_bin_sec = doc.get("e2e_binary")
    check(isinstance(e2e_bin_sec, dict), f"{source}: missing e2e_binary section")
    raw_pins = e2e_bin_sec.get("sha256_by_platform")
    check(isinstance(raw_pins, dict), f"{source}: e2e_binary.sha256_by_platform must be an object")
    pins_by_plat: dict[str, str | None] = {}
    for plat, val in raw_pins.items():
        check(isinstance(plat, str) and "/" in plat, f"{source}: invalid platform key {plat!r}")
        if val is not None:
            check(
                isinstance(val, str) and bool(SHA256_RE.match(val)),
                f"{source}: e2e_binary.sha256_by_platform[{plat!r}] must be null or 64-hex sha256",
            )
        pins_by_plat[plat] = val

    raw_global_forbidden = doc.get("global_forbidden_skip_patterns")
    check(
        isinstance(raw_global_forbidden, list) and len(raw_global_forbidden) >= 1,
        f"{source}: global_forbidden_skip_patterns must be a non-empty list",
    )
    global_forbidden: list[str] = []
    for pat in raw_global_forbidden:
        check(isinstance(pat, str) and bool(pat), f"{source}: empty global_forbidden_skip_patterns entry")
        _compile_regex(pat, f"{source}.global_forbidden_skip_patterns")
        global_forbidden.append(pat)
    global_forbidden_tuple = tuple(global_forbidden)

    raw_focuses = doc.get("focuses")
    check(isinstance(raw_focuses, list) and len(raw_focuses) >= 1, f"{source}: focuses must be a non-empty list")
    seen_ids: set[str] = set()
    focuses: list[FocusSpec] = []
    for idx, item in enumerate(raw_focuses):
        ctx = f"{source}: focuses[{idx}]"
        check(isinstance(item, dict), f"{ctx} must be an object")
        fid = item.get("id")
        check(isinstance(fid, str) and bool(fid.strip()), f"{ctx}: id must be a non-empty string")
        check(
            is_safe_path_component(fid),
            f"{ctx}: id {fid!r} must be a single safe identifier matching {FOCUS_ID_RE.pattern} (not '.' or '..')",
        )
        check(fid not in seen_ids, f"{source}: duplicate focus id {fid!r}")
        seen_ids.add(fid)
        category = item.get("category")
        check(isinstance(category, str) and bool(category.strip()), f"{ctx} ({fid}): category must be non-empty")
        desc = item.get("description")
        check(isinstance(desc, str) and bool(desc.strip()), f"{ctx} ({fid}): description must be non-empty")
        gfocus = item.get("ginkgo_focus")
        check(isinstance(gfocus, str) and bool(gfocus.strip()), f"{ctx} ({fid}): ginkgo_focus must be non-empty")
        _compile_regex(gfocus, f"{ctx} ({fid}).ginkgo_focus")
        check(not _is_catch_all_regex(gfocus), f"{ctx} ({fid}): ginkgo_focus {gfocus!r} is an overly broad catch-all")

        gskip = item.get("ginkgo_skip", "")
        check(isinstance(gskip, str), f"{ctx} ({fid}): ginkgo_skip must be a string")

        raw_tags = item.get("required_tags")
        check(
            isinstance(raw_tags, list) and len(raw_tags) >= 1 and all(isinstance(t, str) and bool(t) for t in raw_tags),
            f"{ctx} ({fid}): required_tags must be a non-empty list of strings",
        )
        check(
            "[Disruptive]" in raw_tags or "[Serial]" in raw_tags,
            f"{ctx} ({fid}): required_tags must include '[Disruptive]' or '[Serial]'",
        )

        raw_patterns = item.get("required_testcase_patterns", [])
        check(
            isinstance(raw_patterns, list) and all(isinstance(p, str) and bool(p) for p in raw_patterns),
            f"{ctx} ({fid}): required_testcase_patterns must be a list of non-empty strings",
        )
        for p in raw_patterns:
            _compile_regex(p, f"{ctx} ({fid}).required_testcase_patterns")

        min_passed = item.get("min_passed")
        check(
            is_strict_int(min_passed) and min_passed >= 1,
            f"{ctx} ({fid}): min_passed must be integer >= 1, got {min_passed!r}",
        )

        raw_forb = item.get("forbidden_skip_patterns", [])
        check(
            isinstance(raw_forb, list) and all(isinstance(p, str) and bool(p) for p in raw_forb),
            f"{ctx} ({fid}): forbidden_skip_patterns must be a list of non-empty strings",
        )
        for p in raw_forb:
            _compile_regex(p, f"{ctx} ({fid}).forbidden_skip_patterns")

        all_forbidden = global_forbidden_tuple + tuple(raw_forb)
        validate_skip_regex(gskip, all_forbidden, f"{ctx} ({fid})")

        focuses.append(
            FocusSpec(
                id=fid,
                category=category,
                description=desc,
                ginkgo_focus=gfocus,
                ginkgo_skip=gskip,
                required_tags=tuple(raw_tags),
                required_testcase_patterns=tuple(raw_patterns),
                min_passed=min_passed,
                forbidden_skip_patterns=tuple(raw_forb),
            )
        )

    upstream_spec_list = doc.get("upstream_spec_list")
    if upstream_spec_list is not None:
        check(
            is_safe_path_component(upstream_spec_list),
            f"{source}: upstream_spec_list must be a single safe file name, got {upstream_spec_list!r}",
        )
    raw_absent = doc.get("upstream_absent_categories", [])
    check(isinstance(raw_absent, list), f"{source}: upstream_absent_categories must be a list")
    known_evidence = {f"{spec['gate']}:{s}" for spec in COMPANION_GATES.values() for s in spec["required_scenarios"]}
    absent: list[dict[str, Any]] = []
    seen_categories: set[str] = set()
    seen_group_ids: set[str] = set()
    seen_absent_specs: set[str] = set()
    for entry in raw_absent:
        check(
            isinstance(entry, dict)
            and isinstance(entry.get("category"), str)
            and bool(entry["category"].strip())
            and isinstance(entry.get("reason"), str)
            and bool(entry["reason"].strip()),
            f"{source}: upstream_absent_categories entries need non-empty category and reason",
        )
        cat = entry["category"]
        check(set(entry) == ABSENT_CATEGORY_FIELDS, f"{source}: upstream_absent_categories[{cat!r}] fields must be exactly {sorted(ABSENT_CATEGORY_FIELDS)}")
        check(cat not in seen_categories, f"{source}: duplicate upstream_absent_categories category {cat!r}")
        seen_categories.add(cat)
        groups = entry.get("spec_groups")
        check(
            isinstance(groups, list) and len(groups) >= 1,
            f"{source}: upstream_absent_categories[{cat!r}].spec_groups must be a non-empty list",
        )
        for gidx, group in enumerate(groups):
            gctx = f"{source}: upstream_absent_categories[{cat!r}].spec_groups[{gidx}]"
            check(isinstance(group, dict) and set(group) == SPEC_GROUP_FIELDS, f"{gctx} fields must be exactly {sorted(SPEC_GROUP_FIELDS)}")
            gid = group.get("id")
            check(is_safe_path_component(gid) and gid not in seen_group_ids, f"{gctx}.id {gid!r} must be a unique safe identifier")
            seen_group_ids.add(gid)
            gate_tag = group.get("runtime_gate_tag")
            check(
                gate_tag is None or (isinstance(gate_tag, str) and gate_tag.startswith("[") and gate_tag.endswith("]")),
                f"{gctx}.runtime_gate_tag must be null or a [Tag]",
            )
            prereq = group.get("runtime_prerequisite")
            check(
                isinstance(prereq, str) and len(prereq.strip()) >= 40,
                f"{gctx}.runtime_prerequisite must state the real runtime prerequisite (>= 40 chars)",
            )
            specs = group.get("upstream_specs")
            check(
                isinstance(specs, list) and len(specs) >= 1 and all(isinstance(s, str) and bool(s) for s in specs),
                f"{gctx}.upstream_specs must list the exact upstream spec names",
            )
            for spec_name in specs:
                check(spec_name not in seen_absent_specs, f"{gctx}: spec {spec_name!r} is accounted for more than once")
                seen_absent_specs.add(spec_name)
        evidence = entry.get("companion_evidence")
        check(
            isinstance(evidence, list) and all(isinstance(e, str) and e in known_evidence for e in evidence),
            f"{source}: upstream_absent_categories[{cat!r}].companion_evidence must list known "
            f"companion gate scenarios {sorted(known_evidence)}",
        )
        absent.append(copy.deepcopy(entry))

    check(
        doc.get("companion_gates") == COMPANION_GATES,
        f"{source}: companion_gates must equal the harness's required companion gate evidence {COMPANION_GATES!r}",
    )
    check(
        doc.get("fault_coverage") == REQUIRED_FAULT_COVERAGE,
        f"{source}: fault_coverage must equal the harness's required fault coverage {REQUIRED_FAULT_COVERAGE!r}",
    )
    absent_by_cat = {e["category"]: e for e in absent}
    for category, evidence in REQUIRED_FAULT_COVERAGE.items():
        entry = absent_by_cat.get(category)
        check(
            entry is not None and set(entry["companion_evidence"]) == set(evidence),
            f"{source}: required fault category {category!r} must be declared upstream-absent with "
            f"companion_evidence {evidence}",
        )
        check(
            not any(f.category == category for f in focuses),
            f"{source}: fault category {category!r} must not be claimed by an e2e.test focus",
        )

    return FocusManifest(
        path=source,
        sha256=digest,
        schema_version=schema_version,
        gate=gate,
        ledger_section=ledger_section,
        k8s_version=k8s_version,
        k8s_major=k8s_major,
        k8s_minor=k8s_minor,
        required_runs=required_runs,
        required_api_content_type=req_ct,
        required_min_nodes=req_min_nodes,
        required_min_control_plane_nodes=req_min_cp,
        e2e_sha256_by_platform=pins_by_plat,
        global_forbidden_skip_patterns=global_forbidden_tuple,
        focuses=tuple(focuses),
        upstream_spec_list=upstream_spec_list,
        upstream_absent_categories=tuple(absent),
    )


def load_manifest(path: pathlib.Path, expected_sha256: str | None = None) -> FocusManifest:
    """Load + validate a focus manifest from ONE nonblocking read. With
    `expected_sha256` (release-gate mode: `RELEASE_MANIFEST_SHA256`) the raw
    bytes are authenticated BEFORE they are parsed, so no pin, regex, floor, or
    path from an unauthenticated manifest can ever be used."""
    raw = read_regular_file_bounded(pathlib.Path(path), MAX_KUBECONFIG_BYTES, "focus manifest")
    digest = sha256_bytes(raw)
    if expected_sha256 is not None:
        check(
            hmac.compare_digest(digest, expected_sha256),
            f"focus manifest {path} sha256 {digest} != pinned release manifest digest {expected_sha256}; "
            "refusing to use any of its pins (release-gate mode)",
        )
    doc = strict_json_loads(raw, str(path))
    return validate_manifest_doc(doc, str(path), digest)


# ---------------------------------------------------------------------------
# Upstream spec-list (e2e.test --list-tests) selection proof
# ---------------------------------------------------------------------------


def parse_list_tests_output(text: str) -> list[str]:
    """Parse `e2e.test --list-tests` stdout into spec full-text names."""
    names: list[str] = []
    for line in text.splitlines():
        m = LIST_TESTS_LINE_RE.match(line)
        if m is not None:
            names.append(m.group(1))
    return names


def load_upstream_spec_list(path: pathlib.Path) -> tuple[dict[str, str], list[str]]:
    """Load the checked-in `--list-tests` fixture: `# key: value` header lines,
    then one spec name per line."""
    header: dict[str, str] = {}
    names: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("# "):
            key, sep, val = line[2:].partition(": ")
            if sep:
                header[key.strip()] = val.strip()
            continue
        if line:
            names.append(line)
    return header, names


def spec_text(junit_name: str) -> str:
    """Strip Ginkgo's `[It] ` leaf prefix from a JUnit testcase name."""
    return JUNIT_LEAF_PREFIX_RE.sub("", junit_name, count=1)


def focus_selects(focus: FocusSpec, name: str) -> bool:
    """Exactly Ginkgo's selection for this focus: matches `--ginkgo.focus` and
    is NOT excluded by `--ginkgo.skip`."""
    text = spec_text(name)
    if re.search(focus.ginkgo_focus, text) is None:
        return False
    return not (focus.ginkgo_skip and re.search(focus.ginkgo_skip, text) is not None)


def verify_focus_selection(
    manifest: FocusManifest, spec_names: list[str]
) -> tuple[dict[str, list[str]], list[str]]:
    """Prove every focus selects >= `min_passed` real upstream specs, each
    carrying the required tags, covering every required testcase pattern."""
    errors: list[str] = []
    selection: dict[str, list[str]] = {}
    unique = sorted(set(spec_names))
    if len(unique) != len(spec_names):
        errors.append(f"upstream spec list contains {len(spec_names) - len(unique)} duplicate name(s)")
    if not unique:
        errors.append("upstream spec list is empty")
    for focus in manifest.focuses:
        sel = [n for n in unique if focus_selects(focus, n)]
        selection[focus.id] = sel
        if len(sel) < focus.min_passed:
            errors.append(
                f"focus {focus.id!r} selects {len(sel)} upstream spec(s), want >= min_passed={focus.min_passed}"
            )
        for name in sel:
            missing = [t for t in focus.required_tags if t not in name]
            if missing:
                errors.append(f"focus {focus.id!r} selects upstream spec {name!r} missing required tags {missing}")
        for pat in focus.required_testcase_patterns:
            if not any(re.search(pat, n) is not None for n in sel):
                errors.append(f"focus {focus.id!r} required pattern {pat!r} matches no selected upstream spec")
    errors.extend(verify_absent_categories(manifest, unique))
    return selection, errors


def restart_candidates(spec_names: list[str]) -> list[str]:
    """Every restart / reboot / kill / partition / power-loss candidate in the
    FULL spec list (tagged `[Disruptive]` or `[Serial]`)."""
    return sorted(
        {n for n in spec_names if RESTART_CANDIDATE_RE.search(n) and ("[Disruptive]" in n or "[Serial]" in n)}
    )


def verify_absent_categories(manifest: FocusManifest, spec_names: list[str]) -> list[str]:
    """Every `upstream_absent_categories` claim must be TRUE for the real spec
    list: each named upstream spec exists, carries its group's declared
    runtime-gate tag (e.g. `[Feature:Kind]`, `[Provider:gce,aws,local,azure]`),
    and is never selected by any focus. The FULL spec list is then scanned
    (`RESTART_CANDIDATE_RE`): every restart / reboot / kill / partition
    candidate must be either selected by a focus or accounted for by exact name
    with its runtime prerequisite -- the manifest cannot hide a candidate by
    simply not naming it."""
    errors: list[str] = []
    names = set(spec_names)
    accounted: set[str] = set()
    for entry in manifest.upstream_absent_categories:
        cat = entry["category"]
        for group in entry["spec_groups"]:
            tag = group.get("runtime_gate_tag")
            for spec in group["upstream_specs"]:
                accounted.add(spec)
                if spec not in names:
                    errors.append(f"upstream_absent_categories[{cat!r}]: spec {spec!r} is not in the upstream spec list")
                    continue
                if tag is not None and tag not in spec:
                    errors.append(f"upstream_absent_categories[{cat!r}]: spec {spec!r} lacks runtime gate tag {tag!r}")
                for focus in manifest.focuses:
                    if focus_selects(focus, spec):
                        errors.append(f"upstream_absent_categories[{cat!r}]: spec {spec!r} is selected by focus {focus.id!r}")
    selected = {n for n in names for focus in manifest.focuses if focus_selects(focus, n)}
    unaccounted = [n for n in restart_candidates(sorted(names)) if n not in selected and n not in accounted]
    for spec in unaccounted:
        errors.append(
            f"unaccounted upstream restart/reboot/kill/partition candidate {spec!r}: select it with a focus or "
            "account for it (exact name + runtime prerequisite) in upstream_absent_categories"
        )
    return errors


# ---------------------------------------------------------------------------
# Binary SHA-256 verification and private staging
# ---------------------------------------------------------------------------


def resolve_expected_e2e_sha256(
    manifest: FocusManifest,
    cli_sha256: str | None,
    cli_sha256_file: pathlib.Path | None,
    plat: str | None = None,
    release_gate_mode: bool = True,
) -> tuple[str, str]:
    """Return `(expected_sha256, pin_source)` where `pin_source` is "manifest"
    or "cli". Release-gate mode accepts ONLY the checked-in manifest digest for
    this platform; a caller-supplied pin may merely restate it. Diagnostic runs
    may override the pin with `--e2e-sha256` (recorded as "cli"; never counts)."""
    plat = plat or host_platform()
    manifest_pin = manifest.e2e_sha256_by_platform.get(plat)
    cli_pin: str | None = None
    if cli_sha256_file is not None:
        raw_pin = read_regular_file_bounded(cli_sha256_file, 64 * 1024, "--e2e-sha256-file")
        tokens = raw_pin.decode("utf-8", errors="replace").strip().split()
        check(len(tokens) >= 1, f"--e2e-sha256-file {cli_sha256_file} is empty")
        cli_pin = tokens[0].strip().lower()
    if cli_sha256 is not None:
        norm = cli_sha256.strip().lower()
        if cli_pin is not None:
            check(
                hmac.compare_digest(cli_pin, norm),
                f"--e2e-sha256 ({norm}) disagrees with --e2e-sha256-file ({cli_pin})",
            )
        cli_pin = norm

    if cli_pin is not None:
        check(bool(SHA256_RE.match(cli_pin)), f"expected e2e.test SHA-256 is not valid 64-hex: {cli_pin!r}")

    if release_gate_mode:
        check(
            manifest_pin is not None,
            f"release-gate mode requires the checked-in upstream {manifest.k8s_version} e2e.test digest for {plat} "
            "(e2e_binary.sha256_by_platform); no caller-supplied pin can stand in for it",
        )
        if cli_pin is not None:
            check(
                hmac.compare_digest(manifest_pin, cli_pin),
                f"release-gate mode never accepts a caller-supplied --e2e-sha256 override ({cli_pin}); "
                f"the only accepted {plat} e2e.test digest is the pinned upstream {manifest_pin}",
            )
        return manifest_pin, "manifest"
    if cli_pin is not None:
        return cli_pin, "cli"
    if manifest_pin is not None:
        return manifest_pin, "manifest"
    raise GateError(
        f"missing expected SHA-256 pin for e2e.test ({plat}): pass --e2e-sha256 / --e2e-sha256-file "
        "or populate e2e_binary.sha256_by_platform in focuses.json"
    )


def stage_verified_e2e_binary(
    e2e_bin: pathlib.Path,
    expected_sha256: str,
    stage_dir: pathlib.Path,
) -> tuple[pathlib.Path, dict[str, Any]]:
    """Verify `e2e_bin` against `expected_sha256`, copy into private 0700
    `stage_dir`, re-hash the staged copy, and return `(staged_path, meta)`."""
    check(bool(SHA256_RE.match(expected_sha256)), f"invalid expected SHA-256: {expected_sha256!r}")
    check(e2e_bin.exists() or e2e_bin.is_symlink(), f"e2e.test binary not found: {e2e_bin}")
    st = os.lstat(e2e_bin)
    check(not stat.S_ISLNK(st.st_mode), f"e2e.test path must not be a symlink: {e2e_bin}")
    check(stat.S_ISREG(st.st_mode), f"e2e.test path is not a regular file: {e2e_bin}")
    check(0 < st.st_size <= MAX_BINARY_BYTES, f"e2e.test binary size out of bounds: {st.st_size}")
    check(bool(st.st_mode & 0o111), f"e2e.test binary is not executable: {e2e_bin}")

    ensure_private_dir(stage_dir)
    staged = stage_dir / "e2e.test"
    if staged.exists() or staged.is_symlink():
        staged.unlink()

    src_fd, src_st = open_regular_nonblocking(e2e_bin, "e2e.test binary")
    try:
        check(
            (src_st.st_dev, src_st.st_ino) == (st.st_dev, st.st_ino),
            f"e2e.test path {e2e_bin} was replaced between lstat and open",
        )
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except BaseException:
        os.close(src_fd)
        raise
    try:
        with os.fdopen(fd, "wb") as dst, os.fdopen(src_fd, "rb") as src:
            shutil.copyfileobj(src, dst, 1 << 20)
        actual_sha = sha256_file(staged)
        if not hmac.compare_digest(actual_sha, expected_sha256):
            staged.unlink(missing_ok=True)
            raise GateError(
                f"e2e.test SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}"
            )
        os.chmod(staged, 0o700)
        staged_st = os.lstat(staged)
        check(
            stat.S_ISREG(staged_st.st_mode) and staged_st.st_uid == os.geteuid(),
            f"staged e2e.test ownership check failed: {staged}",
        )
    except BaseException:
        staged.unlink(missing_ok=True)
        raise

    return staged, {
        "name": "e2e.test",
        "source_name": e2e_bin.name,
        "expected_sha256": expected_sha256,
        "actual_sha256": actual_sha,
        "size_bytes": staged_st.st_size,
        "staged_verified": True,
    }


# ---------------------------------------------------------------------------
# Subprocess execution with process-group cleanup
# ---------------------------------------------------------------------------


CANCEL_SIGNALS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)

# Live child process groups (pgid -> Popen), registered while cancel signals are blocked.
ACTIVE_PROCESS_GROUPS: dict[int, subprocess.Popen[Any]] = {}


# The cancel handler NEVER raises: it only records the first cancel signal in
# `pending`. Cancellation is acted on solely at explicit `check_cancel()`
# checkpoints while `active`, so a signal can never asynchronously unwind child
# teardown, registry sweeps, workdir cleanup, or ledger publication.
CANCEL_STATE: dict[str, Any] = {"active": False, "pending": None}


def _cancel_handler(signum: int, _frame: Any) -> None:
    if CANCEL_STATE["pending"] is None:
        CANCEL_STATE["pending"] = signum


def check_cancel() -> None:
    """Cancellation checkpoint: raise `GateInterrupted` once a cancel signal
    has been recorded while the gate's handlers are active."""
    sig = CANCEL_STATE["pending"]
    if sig is not None and CANCEL_STATE["active"]:
        raise GateInterrupted(sig)


def interruptible_sleep(seconds: float) -> None:
    deadline = time.monotonic() + max(0.0, seconds)
    while True:
        check_cancel()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(0.05, remaining))


def take_pending_cancel_signal() -> int | None:
    """The first cancel signal seen so far: handler-recorded, or still pending in
    the kernel because cancel signals are blocked (consumed via sigtimedwait so
    it can never be delivered later). None if no cancel signal arrived."""
    sig = CANCEL_STATE["pending"]
    if sig is None:
        if set(CANCEL_SIGNALS) & set(signal.sigpending()):
            info = signal.sigtimedwait(CANCEL_SIGNALS, 0)
            if info is not None:
                sig = int(info.si_signo)
                CANCEL_STATE["pending"] = sig
    return sig


def _drain_kernel_pending_cancel_signals() -> list[int]:
    """Consume (discard) every blocked, kernel-pending cancel signal."""
    drained: list[int] = []
    while set(CANCEL_SIGNALS) & set(signal.sigpending()):
        info = signal.sigtimedwait(CANCEL_SIGNALS, 0)
        if info is None:
            break
        drained.append(int(info.si_signo))
    return drained


@contextlib.contextmanager
def cancel_handlers_installed(keep_blocked_on_exit: bool = False) -> Iterator[None]:
    """Install record-only SIGTERM/SIGINT/SIGHUP handlers (main thread only).
    On exit, with cancel signals BLOCKED: restore the previous handlers, then
    consume any kernel-pending cancel signal, so a late signal can never reach a
    restored default handler and change the exit status. With
    `keep_blocked_on_exit` (the CLI path) the signals stay blocked until the
    process exits, closing even the restore->unblock window."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, CANCEL_SIGNALS)
    previous: dict[int, Any] = {}
    CANCEL_STATE["pending"] = None
    CANCEL_STATE["active"] = True
    try:
        for sig in CANCEL_SIGNALS:
            previous[sig] = signal.signal(sig, _cancel_handler)
        signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
        yield
    finally:
        CANCEL_STATE["active"] = False
        signal.pthread_sigmask(signal.SIG_BLOCK, CANCEL_SIGNALS)
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        _drain_kernel_pending_cancel_signals()
        CANCEL_STATE["pending"] = None
        if not keep_blocked_on_exit:
            signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)


@contextlib.contextmanager
def cancel_signals_deferred() -> Iterator[None]:
    """Block cancel signals for a critical section. The record-only handler
    runs (recording, never raising) once the previous mask is restored."""
    old = signal.pthread_sigmask(signal.SIG_BLOCK, CANCEL_SIGNALS)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


def _group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _signal_group(pgid: int, sig: int) -> bool:
    """Send `sig` to the group; False once the group no longer exists (ESRCH)."""
    try:
        os.killpg(pgid, sig)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _proc_stat_state_pgrp(pid: int) -> tuple[str, int] | None:
    """`(state, pgrp)` from `/proc/<pid>/stat`, or None once the pid is gone."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            raw = fh.read()
    except OSError:
        return None
    try:
        rest = raw.rsplit(b")", 1)[1].split()
        return rest[0].decode("ascii", errors="replace"), int(rest[2])
    except (IndexError, ValueError):
        return None


def _live_group_members(pgid: int) -> list[int] | None:
    """Non-zombie processes in process group `pgid` (Linux `/proc` scan), or
    None if membership cannot be determined (treated as still alive)."""
    try:
        entries = os.listdir("/proc")
    except OSError:
        return None
    live: list[int] = []
    for entry in entries:
        if not entry.isdigit():
            continue
        fields = _proc_stat_state_pgrp(int(entry))
        if fields is not None and fields[1] == pgid and fields[0] not in ("Z", "X"):
            live.append(int(entry))
    return live


def _group_quiesced(pgid: int) -> bool:
    return _live_group_members(pgid) == []


def _wait_status_lost(proc: subprocess.Popen[Any]) -> bool:
    return bool(getattr(proc, "_rk_wait_status_lost", False))


def _mark_wait_status_lost(proc: subprocess.Popen[Any]) -> None:
    proc._rk_wait_status_lost = True  # type: ignore[attr-defined]


def ensure_child_wait_status_preserved() -> None:
    """Children must stay waitable: an inherited `SIGCHLD=SIG_IGN` (or
    `SA_NOCLDWAIT`) makes the kernel auto-reap the leader, losing both its exit
    status and the zombie that pins its process-group ID. Reset SIGCHLD to
    SIG_DFL (which clears SA_NOCLDWAIT) and unblock it BEFORE any spawn."""
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGCHLD})
    else:
        check(
            signal.getsignal(signal.SIGCHLD) is not signal.SIG_IGN,
            "SIGCHLD is ignored (children would be auto-reaped) and cannot be reset off the main thread",
        )


def _leader_exited(proc: subprocess.Popen[Any]) -> bool:
    """True once the leader has exited. NEVER reaps it (`WNOWAIT`): an unreaped
    zombie leader pins its pid, so the pgid can never be recycled for an
    unrelated process group while group signals are still being sent. ECHILD
    (the leader was reaped behind our back, e.g. auto-reaped) records that its
    wait status AND its pgid pin are lost: the caller must fail closed."""
    if proc.returncode is not None or _wait_status_lost(proc):
        return True
    try:
        return os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    except ChildProcessError:
        _mark_wait_status_lost(proc)
        return True


def _reap_leader_once(proc: subprocess.Popen[Any], timeout_s: float) -> None:
    """Reap the leader exactly once, strictly AFTER the last group signal, with
    our own `waitpid` (never `Popen.wait`, which turns ECHILD into rc=0). An
    ECHILD marks the wait status lost and leaves `returncode` None."""
    if proc.returncode is not None or _wait_status_lost(proc):
        return
    deadline = time.monotonic() + max(0.1, timeout_s)
    while True:
        try:
            pid, status = os.waitpid(proc.pid, os.WNOHANG)
        except ChildProcessError:
            _mark_wait_status_lost(proc)
            return
        except InterruptedError:
            continue
        if pid == proc.pid:
            proc.returncode = os.waitstatus_to_exitcode(status)
            return
        if time.monotonic() >= deadline:
            return
        time.sleep(0.01)


def kill_process_group(
    proc: subprocess.Popen[Any],
    term_grace_s: float = KILL_TERM_GRACE_S,
    kill_deadline_s: float = KILL_ESCALATION_DEADLINE_S,
) -> bool:
    """SIGTERM the whole process group, then escalate SIGKILL to the group until
    no live (non-zombie) member remains. The leader stays UNREAPED across every
    group signal (its zombie pins the pgid) and every signal is preceded by a
    `WNOWAIT` check that the leader is still ours (ECHILD -> stop, fail closed).
    ESRCH from `killpg` is terminal. The leader is reaped exactly once, and ONLY
    once the group is verified quiesced: when descendants survive, the leader
    stays an unreaped zombie (pgid pinned) and the group stays registered so the
    final sweep retries -- never a silent success. Returns True iff the group
    was verified quiesced."""
    pgid = proc.pid
    if proc.returncode is not None or _wait_status_lost(proc):
        # Already reaped by someone else: the pgid may have been recycled, so
        # signalling it could hit an unrelated group. Never signal; fail closed.
        return False

    def still_ours() -> bool:
        _leader_exited(proc)
        return not _wait_status_lost(proc) and proc.returncode is None

    gone = False
    if not still_ours():
        return False
    if not _signal_group(pgid, signal.SIGTERM):
        gone = True  # ESRCH: terminal, stop signalling immediately.
    else:
        term_deadline = time.monotonic() + max(0.0, term_grace_s)
        while not _group_quiesced(pgid) and time.monotonic() < term_deadline:
            time.sleep(0.02)
        if _group_quiesced(pgid):
            gone = True
        else:
            kill_deadline = time.monotonic() + max(0.1, kill_deadline_s)
            while True:
                if not still_ours():
                    return False
                if not _signal_group(pgid, signal.SIGKILL):
                    gone = True  # ESRCH: terminal.
                    break
                if _group_quiesced(pgid):
                    gone = True
                    break
                if time.monotonic() >= kill_deadline:
                    break
                time.sleep(0.02)
    if gone:
        _reap_leader_once(proc, kill_deadline_s)
        if _wait_status_lost(proc):
            return False
    return gone


class _BoundedCapture:
    """Per-stream child output capture: retains at most `cap` bytes (head) plus
    a short tail, and scans EVERY byte (with overlap) for the downgrade / flake
    patterns, so discarding a flood never hides evidence."""

    def __init__(self, cap: int) -> None:
        self.cap = max(0, cap)
        self.head = bytearray()
        self.tail = b""
        self.total = 0
        self.truncated = False
        self._carry = b""
        self.downgrade_hits: list[str] = []
        self.flake_hits: list[str] = []

    def feed(self, chunk: bytes) -> None:
        self.total += len(chunk)
        room = self.cap - len(self.head)
        if room > 0:
            self.head += chunk[:room]
        if len(chunk) > max(0, room):
            self.truncated = True
        self.tail = (self.tail + chunk)[-OUTPUT_TAIL:]
        window = (self._carry + chunk).decode("utf-8", errors="replace")
        for patterns, hits in ((OUTPUT_JSON_DOWNGRADE_PATTERNS, self.downgrade_hits), (OUTPUT_FLAKE_PATTERNS, self.flake_hits)):
            for pat in patterns:
                m = pat.search(window)
                if m is not None and len(hits) < 16 and m.group(0) not in hits:
                    hits.append(m.group(0))
        self._carry = (self._carry + chunk)[-OUTPUT_SCAN_OVERLAP:]

    def text(self) -> str:
        data = bytes(self.head)
        if self.truncated:
            data += b"\n...[output truncated: retained %d of %d bytes]...\n" % (len(self.head), self.total) + self.tail
        return data.decode("utf-8", errors="replace")


def _read_available(fd: int, cap: _BoundedCapture, max_reads: int = MAX_READS_PER_PUMP) -> bool:
    """Read at most `max_reads` chunks from non-blocking `fd` (bounded work per
    wake-up, so the caller's timeout / cancellation checkpoints keep running
    under a flood); False at EOF."""
    for _ in range(max(1, max_reads)):
        try:
            chunk = os.read(fd, READ_CHUNK_BYTES)
        except BlockingIOError:
            return True
        except InterruptedError:
            continue
        except OSError:
            return False
        if not chunk:
            return False
        cap.feed(chunk)
    return True


def _pump_pipes(
    sel: selectors.BaseSelector, open_fds: set[int], caps: dict[int, _BoundedCapture], wait_s: float
) -> None:
    for key, _ in sel.select(max(0.0, wait_s)):
        fd = int(key.fd)
        if not _read_available(fd, caps[fd]):
            sel.unregister(fd)
            open_fds.discard(fd)


def _close_proc_pipes(proc: subprocess.Popen[Any]) -> None:
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            with contextlib.suppress(OSError):
                stream.close()


# Persistent, run-scoped record of every child process-group teardown failure.
# A later successful retry (e.g. a health probe) can never erase it: the gate
# copies it into `process_teardown.errors`, which always fails the run.
TEARDOWN_FAILURES: list[str] = []


def _record_teardown_failure(msg: str) -> None:
    if msg not in TEARDOWN_FAILURES:
        TEARDOWN_FAILURES.append(msg)


def run_cmd(
    argv: list[str],
    env: dict[str, str],
    timeout: float,
    term_grace_s: float = KILL_TERM_GRACE_S,
    drain_timeout_s: float = DRAIN_TIMEOUT_S,
) -> dict[str, Any]:
    """Run `argv` in a dedicated process group and ALWAYS tear the whole group
    down (normal exit with surviving descendants, timeout, or cancellation).

    SIGCHLD is reset to SIG_DFL before the spawn so the leader stays waitable.
    Spawn + registration happen with cancel signals blocked; the wait loop is
    the only place cancellation is acted on (`check_cancel`). Retained output is
    bounded per stream and the work per selector wake-up is bounded, so a
    flooding child can neither exhaust memory nor starve the checkpoints.
    Teardown sits in an unconditional `finally` that re-blocks cancel signals
    before it does anything: SIGTERM -> SIGKILL escalation on the group with the
    leader kept unreaped (see `kill_process_group`), bounded output drain, a
    single reap, and only then de-registration. Any teardown failure is also
    recorded persistently in `TEARDOWN_FAILURES`."""
    started = time.monotonic()
    check_cancel()
    ensure_child_wait_status_preserved()
    proc: subprocess.Popen[Any] | None = None
    caps: dict[int, _BoundedCapture] = {}
    open_fds: set[int] = set()
    out_fd = err_fd = -1
    timed_out = False
    group_gone = False
    drain_timed_out = False
    teardown_error: BaseException | None = None
    old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, CANCEL_SIGNALS)
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=True,
            # The child must not inherit the temporarily blocked cancel signals.
            preexec_fn=functools.partial(signal.pthread_sigmask, signal.SIG_SETMASK, old_mask),
        )
        ACTIVE_PROCESS_GROUPS[proc.pid] = proc
        out_fd = proc.stdout.fileno() if proc.stdout is not None else -1
        err_fd = proc.stderr.fileno() if proc.stderr is not None else -1
        for fd in (out_fd, err_fd):
            if fd >= 0:
                os.set_blocking(fd, False)
                caps[fd] = _BoundedCapture(MAX_RETAINED_OUTPUT_BYTES)
                open_fds.add(fd)
        # Wait with cancel signals deliverable (the handler only records them).
        signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
        deadline = started + max(0.0, timeout)
        with selectors.DefaultSelector() as sel:
            for fd in open_fds:
                sel.register(fd, selectors.EVENT_READ)
            while True:
                check_cancel()
                if not open_fds and _leader_exited(proc):
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                if open_fds:
                    _pump_pipes(sel, open_fds, caps, min(0.05, remaining))
                else:
                    time.sleep(min(0.02, remaining))
    finally:
        signal.pthread_sigmask(signal.SIG_BLOCK, CANCEL_SIGNALS)
        try:
            if proc is not None:
                try:
                    group_gone = kill_process_group(proc, term_grace_s=term_grace_s)
                    if open_fds:
                        drain_deadline = time.monotonic() + max(0.1, drain_timeout_s)
                        with selectors.DefaultSelector() as dsel:
                            for fd in open_fds:
                                dsel.register(fd, selectors.EVENT_READ)
                            while open_fds and time.monotonic() < drain_deadline:
                                _pump_pipes(dsel, open_fds, caps, min(0.05, drain_deadline - time.monotonic()))
                        drain_timed_out = bool(open_fds)
                except BaseException as exc:  # never let teardown bookkeeping escape unrecorded
                    teardown_error = exc
                finally:
                    _close_proc_pipes(proc)
                    if group_gone and proc.returncode is not None and teardown_error is None:
                        ACTIVE_PROCESS_GROUPS.pop(proc.pid, None)
                    elif _wait_status_lost(proc):
                        # Never signal this pgid again (it may be recycled);
                        # the failure is recorded below.
                        ACTIVE_PROCESS_GROUPS.pop(proc.pid, None)
                    if _wait_status_lost(proc):
                        _record_teardown_failure(
                            f"process group leader {proc.pid} of {argv[0]!r} was reaped behind the harness (ECHILD): "
                            "exit status and pgid pin lost"
                        )
                    elif not group_gone:
                        _record_teardown_failure(
                            f"process group {proc.pid} of {argv[0]!r} survived SIGKILL escalation (left registered, leader unreaped)"
                        )
                    if drain_timed_out:
                        _record_teardown_failure(f"output drain of process group {proc.pid} of {argv[0]!r} timed out")
                    if teardown_error is not None:
                        _record_teardown_failure(f"teardown of process group {proc.pid} of {argv[0]!r} failed: {teardown_error!r}")
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)

    check_cancel()
    if teardown_error is not None:
        raise GateError(f"teardown of process group {proc.pid if proc else '?'} failed: {teardown_error!r}")
    if proc is None:  # pragma: no cover - Popen raised; the exception already propagated
        raise GateError(f"failed to start {argv[0]!r}")
    out_cap = caps.get(out_fd) or _BoundedCapture(0)
    err_cap = caps.get(err_fd) or _BoundedCapture(0)
    wait_lost = _wait_status_lost(proc)
    res = {
        "argv": argv,
        "rc": None if wait_lost else proc.returncode,
        "stdout": out_cap.text(),
        "stderr": err_cap.text(),
        "output_truncated": out_cap.truncated or err_cap.truncated,
        "output_bytes": out_cap.total + err_cap.total,
        "output_scan": {
            "downgrade": out_cap.downgrade_hits + err_cap.downgrade_hits,
            "flake": out_cap.flake_hits + err_cap.flake_hits,
        },
        "timed_out": timed_out,
        "pgid": proc.pid,
        "group_reaped": group_gone,
        "wait_status_lost": wait_lost,
        "drain_timed_out": drain_timed_out,
        "duration_s": round(time.monotonic() - started, 3),
    }
    check(not wait_lost, f"process group leader {proc.pid} of {argv[0]!r} was reaped behind the harness (ECHILD); exit status lost")
    check(group_gone, f"process group {proc.pid} of {argv[0]!r} survived SIGKILL escalation")
    check(proc.returncode is not None, f"process group leader {proc.pid} of {argv[0]!r} could not be reaped")
    return res


def sweep_active_process_groups() -> list[str]:
    """Kill and reap EVERY child group still in the active registry (a run_cmd
    whose teardown never ran or did not complete). Entries whose leader was
    already reaped (or whose wait status was lost) are never signalled again
    (their pgid may be recycled) and are reported instead."""
    errors: list[str] = []
    for pgid, proc in list(ACTIVE_PROCESS_GROUPS.items()):
        try:
            if proc.returncode is None and not _wait_status_lost(proc):
                if not kill_process_group(proc):
                    errors.append(f"stranded process group {pgid} survived SIGKILL escalation during sweep")
                elif proc.returncode is None:
                    errors.append(f"stranded process group leader {pgid} could not be reaped during sweep")
            else:
                errors.append(f"stranded process group {pgid} was reaped before verified teardown")
        except Exception as exc:
            errors.append(f"sweep of process group {pgid} failed: {exc!r}")
        finally:
            _close_proc_pipes(proc)
            ACTIVE_PROCESS_GROUPS.pop(pgid, None)
    return errors


def _as_text(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def cmd_ok(res: dict[str, Any]) -> bool:
    return (
        res.get("rc") == 0
        and not res.get("timed_out")
        and res.get("group_reaped", True) is True
        and not res.get("drain_timed_out")
        and not res.get("wait_status_lost")
    )


def redact_args(args: list[str]) -> list[str]:
    out = list(args)
    for i, arg in enumerate(out):
        if arg == "--kubeconfig" and i + 1 < len(out):
            out[i + 1] = "<kubeconfig>"
        elif arg.startswith("--kubeconfig="):
            out[i] = "--kubeconfig=<kubeconfig>"
    return out


def describe_cmd_redacted(res: dict[str, Any]) -> str:
    """Failure diagnostic WITHOUT any child output (for commands whose output may
    carry credentials): redacted argv plus rc / timeout / teardown state only."""
    argv = " ".join(shlex.quote(a) for a in redact_args(res.get("argv", [])))
    why = "timed out" if res.get("timed_out") else f"rc={res.get('rc')}"
    extra = []
    if res.get("group_reaped") is False:
        extra.append("process group survived teardown")
    if res.get("drain_timed_out"):
        extra.append("output drain timed out")
    if res.get("wait_status_lost"):
        extra.append("exit status lost")
    out_bytes = res.get("output_bytes")
    suffix = f" ({'; '.join(extra)})" if extra else ""
    return f"`{argv}` {why}{suffix}; output suppressed ({out_bytes if out_bytes is not None else '?'} bytes, may contain credentials)"


def describe_cmd(res: dict[str, Any]) -> str:
    argv = " ".join(shlex.quote(a) for a in redact_args(res.get("argv", [])))
    why = "timed out" if res.get("timed_out") else f"rc={res.get('rc')}"
    snippet = tail((res.get("stderr") or "") + "\n" + (res.get("stdout") or ""), 1200).strip()
    return f"`{argv}` {why}: {snippet}"


# ---------------------------------------------------------------------------
# Pure-stdlib kubeconfig inspection & cluster safety guard
# ---------------------------------------------------------------------------


def _strip_yaml_scalar(raw: str) -> str:
    s = raw.strip()
    # Strip trailing inline comment when unquoted.
    if s and s[0] not in ("'", '"') and " #" in s:
        s = s.split(" #", 1)[0].strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


def inspect_kubeconfig_raw(text: str, requested_context: str | None = None) -> dict[str, Any]:
    """Parse JSON or standard YAML kubeconfig without external dependencies.
    Extracts active context, cluster name, user name, server URL, and any
    declared contentType / acceptContentTypes settings."""
    check(bool(text.strip()), "kubeconfig is empty")
    stripped = text.lstrip()

    # Check raw text for JSON content-type downgrade directives regardless of format.
    content_type_settings: list[str] = []
    for match in re.finditer(
        r"""(?i)["']?(?:contentType|acceptContentTypes)["']?\s*:\s*["']?([^\s,"'}\]]+)""",
        text,
    ):
        content_type_settings.append(match.group(1).strip())

    if stripped.startswith("{"):
        doc = strict_json_loads(text, "kubeconfig JSON")
        check(isinstance(doc, dict), "kubeconfig JSON root is not an object")
        current_ctx = requested_context or str(doc.get("current-context") or "").strip()
        contexts_map: dict[str, dict[str, str]] = {}
        for item in doc.get("contexts") or []:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                cobj = item.get("context") if isinstance(item.get("context"), dict) else {}
                contexts_map[item["name"]] = {
                    "cluster": str(cobj.get("cluster") or ""),
                    "user": str(cobj.get("user") or ""),
                }
        clusters_map: dict[str, str] = {}
        for item in doc.get("clusters") or []:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                cobj = item.get("cluster") if isinstance(item.get("cluster"), dict) else {}
                clusters_map[item["name"]] = str(cobj.get("server") or "")
    else:
        current_ctx = ""
        contexts_map = {}
        clusters_map = {}
        section: str | None = None
        item_key_indent: int | None = None
        cur_name: str | None = None
        cur_cluster = ""
        cur_user = ""
        cur_server = ""

        def flush_item() -> None:
            nonlocal cur_name, cur_cluster, cur_user, cur_server
            if section == "contexts" and cur_name:
                contexts_map[cur_name] = {"cluster": cur_cluster, "user": cur_user}
            elif section == "clusters" and cur_name:
                clusters_map[cur_name] = cur_server
            cur_name = None
            cur_cluster = ""
            cur_user = ""
            cur_server = ""

        for raw_line in text.splitlines():
            if not raw_line.strip() or raw_line.lstrip().startswith("#"):
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            line = raw_line.strip()
            if indent == 0 and not line.startswith("- "):
                flush_item()
                item_key_indent = None
                if line.startswith("current-context:"):
                    current_ctx = _strip_yaml_scalar(line.split(":", 1)[1])
                    section = None
                elif line.startswith("contexts:"):
                    section = "contexts"
                elif line.startswith("clusters:"):
                    section = "clusters"
                elif line.startswith("users:"):
                    section = "users"
                else:
                    section = None
                continue

            if section in ("contexts", "clusters"):
                if line.startswith("- ") and (item_key_indent is None or indent <= item_key_indent - 2):
                    flush_item()
                    item_key_indent = indent + 2
                    rest = line[2:].strip()
                    if rest.startswith("name:"):
                        cur_name = _strip_yaml_scalar(rest.split(":", 1)[1])
                    elif rest.startswith("cluster:") and section == "contexts":
                        val = _strip_yaml_scalar(rest.split(":", 1)[1])
                        if val:
                            cur_cluster = val
                    elif rest.startswith("server:") and section == "clusters":
                        val = _strip_yaml_scalar(rest.split(":", 1)[1])
                        if val:
                            cur_server = val
                elif line.startswith("name:") and item_key_indent is not None and indent == item_key_indent:
                    cur_name = _strip_yaml_scalar(line.split(":", 1)[1])
                elif section == "contexts":
                    if line.startswith("cluster:"):
                        val = _strip_yaml_scalar(line.split(":", 1)[1])
                        if val:
                            cur_cluster = val
                    elif line.startswith("user:"):
                        val = _strip_yaml_scalar(line.split(":", 1)[1])
                        if val:
                            cur_user = val
                elif section == "clusters":
                    if line.startswith("server:"):
                        val = _strip_yaml_scalar(line.split(":", 1)[1])
                        if val:
                            cur_server = val
        flush_item()
        if requested_context:
            current_ctx = requested_context

    check(bool(current_ctx), "kubeconfig has no active context (set current-context or --context)")
    check(current_ctx in contexts_map, f"context {current_ctx!r} not found in kubeconfig")
    ctx_entry = contexts_map[current_ctx]
    cluster_name = ctx_entry.get("cluster", "")
    user_name = ctx_entry.get("user", "")
    check(bool(cluster_name) and cluster_name in clusters_map, f"cluster {cluster_name!r} for context {current_ctx!r} not found in kubeconfig")
    server = clusters_map[cluster_name]
    check(bool(server), f"cluster {cluster_name!r} has no server URL in kubeconfig")
    return {
        "context": current_ctx,
        "cluster": cluster_name,
        "user": user_name,
        "server": server,
        "content_type_settings": content_type_settings,
    }


def check_cluster_safety(
    kc_info: dict[str, Any],
    allow_disruptive_cluster: bool,
    confirm_context: str | None,
    extra_forbidden_host_patterns: list[str] | None = None,
) -> list[str]:
    """Fail-closed safety check blocking live/production/homelab clusters."""
    errors: list[str] = []
    if not allow_disruptive_cluster:
        errors.append("refusing disruptive run without explicit --allow-disruptive-cluster opt-in")
    ctx = str(kc_info.get("context") or "")
    cluster = str(kc_info.get("cluster") or "")
    user = str(kc_info.get("user") or "")
    server = str(kc_info.get("server") or "")

    if not confirm_context:
        errors.append("refusing disruptive run without --confirm-context matching active kubeconfig context")
    elif confirm_context != ctx:
        errors.append(f"--confirm-context {confirm_context!r} does not match active kubeconfig context {ctx!r}")

    for label, value in (("context", ctx), ("cluster", cluster), ("user", user)):
        if not value:
            continue
        for pat in FORBIDDEN_NAME_PATTERNS:
            if pat.search(value) is not None:
                errors.append(f"forbidden live/homelab/production {label} name {value!r} matched {pat.pattern!r}")
                break

    parsed = urllib.parse.urlparse(server)
    host = (parsed.hostname or "").strip().lower()
    if parsed.scheme != "https" or not host:
        errors.append(f"kubeconfig server URL {server!r} must use https:// with a valid hostname")
    else:
        for pat in FORBIDDEN_HOST_PATTERNS:
            if pat.search(host) is not None:
                errors.append(f"forbidden live/homelab/production server host {host!r} matched {pat.pattern!r}")
                break
        for raw_pat in extra_forbidden_host_patterns or []:
            rx = _compile_regex(raw_pat, "--forbid-host-pattern")
            if rx.search(host) is not None or rx.search(server) is not None:
                errors.append(f"server {server!r} matched --forbid-host-pattern {raw_pat!r}")

    if not (THROWAWAY_NAME_RE.search(ctx) or THROWAWAY_NAME_RE.search(cluster)):
        errors.append(
            f"context {ctx!r} / cluster {cluster!r} lacks an explicit throwaway/disruptive identifier "
            "(expected token such as disruptive/throwaway/ephemeral/e2e/sandbox/test/ci/vm/kind/rk)"
        )

    return errors


PINNED_KUBECONFIG_NAME = "kubeconfig.pinned"


def reject_forbidden_source_kubeconfig_keys(text: str) -> None:
    """Refuse a SOURCE kubeconfig that declares any routing / identity
    indirection key BEFORE any child (even `kubectl config view`) is launched.
    Full-line comments are ignored; any other occurrence fails closed."""
    body = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    hits = sorted({m.group(1) for m in _SOURCE_KEY_RE.finditer(body)})
    if hits:
        reasons = "; ".join(f"{k!r} {FORBIDDEN_KUBECONFIG_FIELDS.get(k, 'is not allowed')}" for k in hits)
        raise GateError(f"kubeconfig declares forbidden routing/identity field(s): {reasons}")


def _check_kubeconfig_fields(obj: Any, allowed: frozenset[str], where: str) -> dict[str, Any]:
    check(isinstance(obj, dict), f"flattened kubeconfig {where} is not an object")
    for key in obj:
        if key in FORBIDDEN_KUBECONFIG_FIELDS:
            raise GateError(f"flattened kubeconfig {where} sets {key!r}, which {FORBIDDEN_KUBECONFIG_FIELDS[key]}")
        check(key in allowed, f"flattened kubeconfig {where} has unsupported field {key!r}")
    return obj


def validate_flattened_kubeconfig(doc: Any, effective_ctx: str) -> None:
    """Strict allowlist validation of `kubectl config view --minify --flatten`
    output: exactly one context/cluster, at most one user, string-typed fields,
    inline credentials only, and NO proxy-url / tls-server-name / impersonation
    / exec / auth-provider / tokenFile / file path / extensions."""
    top = _check_kubeconfig_fields(doc, KUBECONFIG_TOP_FIELDS, "root")
    check(top.get("apiVersion") in (None, "v1"), f"flattened kubeconfig apiVersion {top.get('apiVersion')!r} != 'v1'")
    check(top.get("kind") in (None, "Config"), f"flattened kubeconfig kind {top.get('kind')!r} != 'Config'")
    prefs = top.get("preferences", {})
    check(prefs in ({}, None), "flattened kubeconfig preferences must be empty")
    check(top.get("current-context") == effective_ctx, f"flattened kubeconfig current-context {top.get('current-context')!r} != {effective_ctx!r}")

    def named(section: str, inner: str, allowed: frozenset[str], min_n: int, max_n: int) -> list[tuple[str, dict[str, Any]]]:
        items = top.get(section)
        if items is None:
            items = []
        check(isinstance(items, list) and min_n <= len(items) <= max_n, f"flattened kubeconfig must contain {min_n}..{max_n} {section}")
        out: list[tuple[str, dict[str, Any]]] = []
        for idx, item in enumerate(items):
            entry = _check_kubeconfig_fields(item, frozenset({"name", inner}), f"{section}[{idx}]")
            name = entry.get("name")
            check(isinstance(name, str) and bool(name), f"flattened kubeconfig {section}[{idx}] has no name")
            body = _check_kubeconfig_fields(entry.get(inner, {}) or {}, allowed, f"{section}[{name!r}].{inner}")
            for key, val in body.items():
                if key == "insecure-skip-tls-verify":
                    check(isinstance(val, bool), f"flattened kubeconfig {section}[{name!r}].{key} must be a boolean")
                else:
                    check(isinstance(val, str), f"flattened kubeconfig {section}[{name!r}].{key} must be a string")
            out.append((name, body))
        return out

    contexts = named("contexts", "context", KUBECONFIG_CONTEXT_FIELDS, 1, 1)
    clusters = named("clusters", "cluster", KUBECONFIG_CLUSTER_FIELDS, 1, 1)
    users = named("users", "user", KUBECONFIG_USER_FIELDS, 0, 1)
    ctx_name, ctx = contexts[0]
    check(ctx_name == effective_ctx, f"flattened kubeconfig context {ctx_name!r} != effective context {effective_ctx!r}")
    check(ctx.get("cluster") == clusters[0][0], "flattened kubeconfig context does not reference its single cluster")
    check(bool(clusters[0][1].get("server")), "flattened kubeconfig cluster has no server")
    user_ref = ctx.get("user") or ""
    if user_ref:
        check(len(users) == 1 and users[0][0] == user_ref, f"flattened kubeconfig user {user_ref!r} missing or ambiguous")
    else:
        check(not users, "flattened kubeconfig carries a user its context does not reference")


def pin_kubeconfig_snapshot(
    kubectl_bin: str,
    source_path: pathlib.Path,
    source_bytes: bytes,
    effective_ctx: str,
    preflight_info: dict[str, Any],
    work_root: pathlib.Path,
    work_root_fd: int,
    allow_disruptive_cluster: bool,
    confirm_context: str | None,
    extra_forbidden_host_patterns: list[str],
    workdir: PinnedWorkdir | None = None,
) -> tuple[pathlib.Path, dict[str, Any]]:
    """Materialize ONE validated, flattened, single-context kubeconfig snapshot
    (mode 0600) inside the private run dir. Every later `kubectl` / `e2e.test`
    child uses only this snapshot plus `--context=<effective_ctx>`, so edits to
    the mutable source kubeconfig can never retarget the disruptive run."""
    check(bool(effective_ctx), "effective kubeconfig context is empty")
    try:
        res = kubectl_cmd(
            kubectl_bin,
            source_path,
            effective_ctx,
            ["config", "view", "--minify", "--flatten", "--raw", "-o", "json"],
            timeout=KUBECONFIG_FLATTEN_TIMEOUT_S,
        )
    except GateError as exc:
        # run_cmd errors carry only argv / pgid, never child output.
        raise GateError(f"kubectl config view --minify --flatten failed: {exc}") from None
    # Its stdout/stderr may carry inline credentials (bearer tokens, client keys):
    # the failure diagnostic names only the redacted argv and rc / timeout.
    check(cmd_ok(res), f"kubectl config view --minify --flatten failed: {describe_cmd_redacted(res)}")
    after = read_regular_file_bounded(source_path, MAX_KUBECONFIG_BYTES, "kubeconfig")
    check(
        hmac.compare_digest(sha256_bytes(after), sha256_bytes(source_bytes)),
        f"kubeconfig {source_path} changed during preflight; refusing to pin a moving target",
    )
    doc = strict_json_loads(res["stdout"], "kubectl config view --minify --flatten stdout")
    validate_flattened_kubeconfig(doc, effective_ctx)
    pinned_text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    pinned_info = inspect_kubeconfig_raw(pinned_text, requested_context=effective_ctx)
    for key in ("context", "cluster", "server"):
        check(
            pinned_info[key] == preflight_info[key],
            f"pinned kubeconfig {key} {pinned_info[key]!r} disagrees with preflight {preflight_info[key]!r}",
        )
    safety = check_cluster_safety(
        kc_info=pinned_info,
        allow_disruptive_cluster=allow_disruptive_cluster,
        confirm_context=confirm_context,
        extra_forbidden_host_patterns=extra_forbidden_host_patterns,
    )
    check(not safety, "; ".join(safety))
    pinned_path = work_root / PINNED_KUBECONFIG_NAME
    # The credential inode stays pinned by an open FD for the whole run: cleanup
    # verifies THAT inode's link count (and truncates it), never just whichever
    # inode happens to occupy the name at cleanup time.
    cred_fd = create_credential_file_at(work_root_fd, PINNED_KUBECONFIG_NAME, pinned_text.encode("utf-8"))
    if workdir is not None:
        workdir.cred_fd = cred_fd
    try:
        st = os.fstat(cred_fd)
        check(
            stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600 and st.st_uid == os.geteuid(),
            f"pinned kubeconfig {pinned_path} is not a private 0600 regular file",
        )
        check(
            _entry_ident(work_root_fd, PINNED_KUBECONFIG_NAME) == (st.st_dev, st.st_ino),
            f"pinned kubeconfig {pinned_path} is not the inode just created",
        )
    finally:
        if workdir is None:
            os.close(cred_fd)
    return pinned_path, pinned_info


# ---------------------------------------------------------------------------
# Protobuf enforcement
# ---------------------------------------------------------------------------


def validate_extra_e2e_args(extra_args: list[str]) -> None:
    for arg in extra_args:
        lower = arg.strip().lower()
        for forbidden in FORBIDDEN_EXTRA_E2E_FLAGS:
            if lower == forbidden or lower.startswith(forbidden + "="):
                raise GateError(f"--extra-e2e-arg {arg!r} attempts to override protected flag {forbidden!r}")
        if "application/json" in lower or "application/yaml" in lower:
            raise GateError(f"--extra-e2e-arg {arg!r} attempts to inject non-protobuf media type")


def build_e2e_argv(
    e2e_bin: pathlib.Path,
    kubeconfig: pathlib.Path,
    focus: FocusSpec,
    report_dir: pathlib.Path,
    num_nodes: int,
    provider: str = "skeleton",
    context: str | None = None,
    extra_args: list[str] | None = None,
) -> list[str]:
    validate_extra_e2e_args(extra_args or [])
    check(bool(context), "e2e.test invocation requires the pinned effective --context")
    argv = [
        str(e2e_bin),
        f"--kubeconfig={kubeconfig}",
        f"--kube-api-content-type={PROTOBUF_CONTENT_TYPE}",
        f"--provider={provider}",
        f"--num-nodes={num_nodes}",
        f"--ginkgo.focus={focus.ginkgo_focus}",
        "--ginkgo.flake-attempts=1",
        "--ginkgo.no-color",
        f"--report-dir={report_dir}",
    ]
    if focus.ginkgo_skip:
        argv.append(f"--ginkgo.skip={focus.ginkgo_skip}")
    if context:
        argv.append(f"--context={context}")
    if extra_args:
        argv.extend(extra_args)
    return argv


def verify_protobuf_invocation(
    argv: list[str],
    env: dict[str, str],
    kubeconfig_content_types: list[str] | None = None,
) -> list[str]:
    """Verify native protobuf content-type enforcement across argv, env, and kubeconfig."""
    errors: list[str] = []
    ct_values: list[str] = []
    flake_attempts_values: list[str] = []

    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok.startswith("--kube-api-content-type=") or tok.startswith("-kube-api-content-type="):
            ct_values.append(tok.split("=", 1)[1])
        elif tok in ("--kube-api-content-type", "-kube-api-content-type"):
            if i + 1 < len(argv):
                ct_values.append(argv[i + 1])
                i += 1
            else:
                errors.append("dangling --kube-api-content-type flag without value")
        elif tok.startswith("--content-type=") or tok.startswith("-content-type="):
            errors.append(f"unexpected conflicting content-type flag: {tok!r}")
        elif tok in ("--content-type", "-content-type"):
            errors.append(f"unexpected conflicting content-type flag: {tok!r}")

        if tok.startswith("--ginkgo.flake-attempts=") or tok.startswith("-ginkgo.flake-attempts="):
            flake_attempts_values.append(tok.split("=", 1)[1])
        elif tok in ("--ginkgo.flake-attempts", "-ginkgo.flake-attempts", "--flake-attempts", "-flake-attempts"):
            if i + 1 < len(argv):
                flake_attempts_values.append(argv[i + 1])
                i += 1
        i += 1

    if not ct_values:
        errors.append(f"missing required --kube-api-content-type={PROTOBUF_CONTENT_TYPE} flag")
    elif len(ct_values) != 1:
        errors.append(f"duplicate --kube-api-content-type flags detected: {ct_values!r}")
    elif ct_values[0] != PROTOBUF_CONTENT_TYPE:
        errors.append(
            f"protobuf downgrade detected: --kube-api-content-type={ct_values[0]!r}, "
            f"want {PROTOBUF_CONTENT_TYPE!r}"
        )

    if flake_attempts_values != ["1"]:
        errors.append(
            f"expected exactly --ginkgo.flake-attempts=1 (zero retries), got {flake_attempts_values!r}"
        )

    for var in CONTENT_TYPE_ENV_VARS:
        val = env.get(var)
        if val is not None and val.strip() != PROTOBUF_CONTENT_TYPE:
            errors.append(
                f"environment variable {var}={val!r} downgrades API content type from {PROTOBUF_CONTENT_TYPE!r}"
            )

    for ct in kubeconfig_content_types or []:
        if ct.lower() != PROTOBUF_CONTENT_TYPE:
            errors.append(
                f"kubeconfig declares non-protobuf contentType/acceptContentTypes={ct!r}"
            )

    return errors


def detect_protobuf_downgrade_in_output(stdout: str, stderr: str) -> list[str]:
    combined = f"{stdout}\n{stderr}"
    hits: list[str] = []
    for pat in OUTPUT_JSON_DOWNGRADE_PATTERNS:
        m = pat.search(combined)
        if m is not None:
            hits.append(f"e2e.test runtime output indicates JSON downgrade: {m.group(0)!r}")
    return hits


def detect_flake_in_output(stdout: str, stderr: str) -> list[str]:
    combined = f"{stdout}\n{stderr}"
    hits: list[str] = []
    for pat in OUTPUT_FLAKE_PATTERNS:
        m = pat.search(combined)
        if m is not None:
            hits.append(f"e2e.test runtime output indicates flake/retry: {m.group(0)!r}")
    return hits


# ---------------------------------------------------------------------------
# Cluster identity, topology, and inter-run health/recovery checks
# ---------------------------------------------------------------------------


# Private, empty HOME for every child once the run's workdir exists (set by
# execute_gate); None before that (children then still get KUBECTL_KUBERC=false).
CHILD_HOME: dict[str, str | None] = {"path": None}


def clean_kube_env(base_env: dict[str, str] | None = None, home: str | None = None) -> dict[str, str]:
    """Child environment: drops every `KUBE*` variable (incl. `KUBECONFIG` and
    `KUBECTL_*`, e.g. a caller's `KUBECTL_KUBERC`) and every HTTP(S)/ALL/NO
    proxy variable in any case, then sets `KUBECTL_KUBERC=false` (kubectl's
    documented kuberc kill switch, pkg/kuberc) so no per-user kuberc can inject
    default flags (context, namespace, ...), and points HOME at the run's private
    empty home so `~/.kube/kuberc` / `~/.kube/cache` of the invoking user are
    never read. Children are targeted only by the explicit
    `--kubeconfig=<pinned snapshot>` / `--context` flags."""
    src = base_env if base_env is not None else dict(os.environ)
    env = {
        k: v
        for k, v in src.items()
        if not k.upper().startswith("KUBE") and k.lower() not in STRIPPED_CHILD_ENV_VARS
    }
    env["KUBECTL_KUBERC"] = "false"
    child_home = home if home is not None else CHILD_HOME["path"]
    if child_home is not None:
        env["HOME"] = child_home
    return env


def kubectl_cmd(
    kubectl_bin: str,
    kubeconfig: pathlib.Path,
    context: str | None,
    args: list[str],
    timeout: float = 60.0,
) -> dict[str, Any]:
    argv = [kubectl_bin, f"--kubeconfig={kubeconfig}"]
    if context:
        argv.append(f"--context={context}")
    argv.extend(args)
    return run_cmd(argv, clean_kube_env(), timeout)


def kubectl_json(
    kubectl_bin: str,
    kubeconfig: pathlib.Path,
    context: str | None,
    args: list[str],
    what: str,
    timeout: float = 60.0,
) -> Any:
    res = kubectl_cmd(kubectl_bin, kubeconfig, context, args, timeout=timeout)
    check(cmd_ok(res), f"{what} failed: {describe_cmd(res)}")
    try:
        return json.loads(res["stdout"])
    except json.JSONDecodeError as exc:
        raise GateError(f"{what}: stdout is not JSON ({exc})") from None


def verify_server_identity(version_doc: Any, manifest: FocusManifest, allow_control: bool) -> dict[str, Any]:
    check(isinstance(version_doc, dict), "kubectl version output is not a JSON object")
    sv = version_doc.get("serverVersion")
    check(isinstance(sv, dict), "kubectl version reported no serverVersion")
    # A RustKube server reports compiler "rustc" and either the generic
    # `gitCommit: "rustkube"` placeholder or a real build-specific commit/digest.
    is_rustkube = sv.get("compiler") == RUSTKUBE_COMPILER and (
        sv.get("gitCommit") == RUSTKUBE_GIT_COMMIT or _is_build_specific_id(sv.get("gitCommit"))
    )
    keep = ("major", "minor", "gitVersion", "gitCommit", "compiler", "goVersion", "platform")
    info = {
        "identity": "rustkube" if is_rustkube else "control",
        "serverVersion": {k: sv.get(k) for k in keep},
    }
    if not is_rustkube:
        check(
            allow_control,
            f"refusing to run against non-RustKube control plane (gitCommit={sv.get('gitCommit')!r}, "
            f"compiler={sv.get('compiler')!r}); pass --allow-control only for non-gate baseline comparison",
        )
        return info
    minor = str(sv.get("minor") or "").rstrip("+")
    check(
        str(sv.get("major")) == manifest.k8s_major and minor == manifest.k8s_minor,
        f"RustKube server reports {sv.get('major')}.{sv.get('minor')}, manifest pins {manifest.k8s_version}",
    )
    return info


def summarize_nodes(nodes_doc: Any) -> dict[str, Any]:
    check(isinstance(nodes_doc, dict) and isinstance(nodes_doc.get("items"), list), "kubectl get nodes output malformed")
    nodes: list[dict[str, Any]] = []
    for item in nodes_doc["items"]:
        check(isinstance(item, dict), "node entry is not an object")
        meta = item.get("metadata") or {}
        labels = meta.get("labels") or {}
        spec = item.get("spec") or {}
        status = item.get("status") or {}
        conditions = status.get("conditions") or []
        ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conditions if isinstance(c, dict))
        unschedulable = bool(spec.get("unschedulable", False))
        taints = [t for t in (spec.get("taints") or []) if isinstance(t, dict)]
        disruptive_taints = sorted(
            {str(t.get("key")) for t in taints if str(t.get("key")) in DISRUPTIVE_TAINT_KEYS}
        )
        has_blocking_taint = any(t.get("effect") in ("NoSchedule", "NoExecute") for t in taints)
        is_cp = any(lbl in labels for lbl in CONTROL_PLANE_LABELS)
        nodes.append(
            {
                "name": str(meta.get("name") or ""),
                "ready": ready,
                "control_plane": is_cp,
                "unschedulable": unschedulable,
                "schedulable": ready and not unschedulable and not has_blocking_taint,
                "disruptive_taints": disruptive_taints,
            }
        )
    nodes.sort(key=lambda n: n["name"])
    return {
        "node_count": len(nodes),
        "ready_count": sum(1 for n in nodes if n["ready"]),
        "control_plane_count": sum(1 for n in nodes if n["control_plane"]),
        "schedulable_count": sum(1 for n in nodes if n["schedulable"]),
        "nodes": nodes,
    }


def judge_topology(
    topology: dict[str, Any],
    require_multi_node: bool,
    min_nodes: int,
    min_control_plane_nodes: int,
    min_worker_nodes: int,
) -> list[str]:
    errors: list[str] = []
    node_count = topology.get("node_count", 0)
    ready_count = topology.get("ready_count", 0)
    cp_count = topology.get("control_plane_count", 0)
    sched_count = topology.get("schedulable_count", 0)

    if node_count < 1:
        errors.append("cluster reports 0 nodes")
    if ready_count != node_count:
        errors.append(f"only {ready_count}/{node_count} nodes are Ready")
    for n in topology.get("nodes") or []:
        if n.get("unschedulable"):
            errors.append(f"node {n.get('name')!r} is cordoned (spec.unschedulable=true)")
        if n.get("disruptive_taints"):
            errors.append(f"node {n.get('name')!r} carries disruptive taints {n['disruptive_taints']}")

    if require_multi_node:
        if node_count < min_nodes:
            errors.append(f"multi-node HA requires >= {min_nodes} nodes, cluster has {node_count}")
        if cp_count < min_control_plane_nodes:
            errors.append(
                f"multi-node HA requires >= {min_control_plane_nodes} control-plane nodes, cluster has {cp_count}"
            )
        min_sched = max(min_worker_nodes, 2)
        if sched_count < min_sched:
            errors.append(
                f"multi-node HA requires >= {min_sched} schedulable nodes, cluster has {sched_count}"
            )
    elif min_worker_nodes > 0 and sched_count < min_worker_nodes:
        errors.append(f"cluster has {sched_count} schedulable nodes, want >= {min_worker_nodes}")

    return errors


def summarize_namespaces(ns_doc: Any) -> dict[str, Any]:
    check(isinstance(ns_doc, dict) and isinstance(ns_doc.get("items"), list), "kubectl get namespaces output malformed")
    names: list[str] = []
    terminating: list[str] = []
    e2e_namespaces: list[str] = []
    uids: dict[str, str] = {}
    for item in ns_doc["items"]:
        check(isinstance(item, dict), "namespace entry is not an object")
        meta = item.get("metadata") or {}
        labels = meta.get("labels") or {}
        status = item.get("status") or {}
        name = str(meta.get("name") or "")
        check(bool(name), "namespace entry without metadata.name")
        check(name not in uids, f"duplicate namespace name {name!r}")
        uid = meta.get("uid")
        uids[name] = uid if isinstance(uid, str) else ""
        names.append(name)
        if status.get("phase") == "Terminating":
            terminating.append(name)
        if name.startswith("e2e-") or "e2e-framework" in labels:
            e2e_namespaces.append(name)
    names.sort()
    terminating.sort()
    e2e_namespaces.sort()
    return {
        "names": names,
        "uids": uids,
        "terminating": terminating,
        "e2e_namespaces": e2e_namespaces,
    }


def diff_namespace_uids(baseline: dict[str, str], current: dict[str, str]) -> tuple[list[str], list[str], list[str]]:
    """`(leaked, missing, replaced)`: a pre-existing namespace that was deleted
    and recreated under the same name has a different (or empty) metadata.uid."""
    leaked = sorted(set(current) - set(baseline))
    missing = sorted(set(baseline) - set(current))
    replaced = sorted(
        n for n in set(baseline) & set(current)
        if not baseline[n] or not current[n] or baseline[n] != current[n]
    )
    return leaked, missing, replaced


def summarize_system_pods(pods_doc: Any) -> dict[str, Any]:
    check(isinstance(pods_doc, dict) and isinstance(pods_doc.get("items"), list), "kube-system pods output malformed")
    total = 0
    unhealthy: list[str] = []
    for item in pods_doc["items"]:
        check(isinstance(item, dict), "pod entry is not an object")
        meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        status = item.get("status") if isinstance(item.get("status"), dict) else {}
        name = str(meta.get("name") or "")
        phase = str(status.get("phase") or "")
        total += 1
        if phase == "Succeeded":
            continue  # terminal, completed
        if phase != "Running":
            # Failed, Pending, Unknown, or missing: never a recovered system pod.
            unhealthy.append(f"{name}(phase={phase})")
            continue
        # Every nonterminal pod is judged on explicit readiness evidence: the
        # PodReady condition must be exactly True AND there must be a non-empty
        # containerStatuses list whose every entry is an object with ready=true.
        conditions = status.get("conditions")
        ready_conds = [
            c for c in (conditions if isinstance(conditions, list) else [])
            if isinstance(c, dict) and c.get("type") == "Ready"
        ]
        if len(ready_conds) != 1 or ready_conds[0].get("status") != "True":
            unhealthy.append(f"{name}(PodReady-not-True)")
            continue
        cstatuses = status.get("containerStatuses")
        if not isinstance(cstatuses, list) or not cstatuses:
            unhealthy.append(f"{name}(no-containerStatuses)")
            continue
        if not all(isinstance(cs, dict) and cs.get("ready") is True for cs in cstatuses):
            unhealthy.append(f"{name}(containers-not-ready)")
    unhealthy.sort()
    return {"total": total, "unhealthy": unhealthy}


def _canonical_digest(obj: Any) -> str:
    return sha256_bytes(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def summarize_cluster_rbac(kind: str, doc: Any) -> dict[str, str]:
    """Fingerprint cluster-wide RBAC objects by name -> sha256 of their grant
    content (ClusterRole: rules + aggregationRule; ClusterRoleBinding: roleRef +
    subjects) so leaked, deleted, or mutated grants are all detected."""
    check(isinstance(doc, dict) and isinstance(doc.get("items"), list), f"kubectl get {kind} output malformed")
    out: dict[str, str] = {}
    for item in doc["items"]:
        check(isinstance(item, dict), f"{kind} entry is not an object")
        name = str((item.get("metadata") or {}).get("name") or "")
        check(bool(name), f"{kind} entry without metadata.name")
        if kind == "clusterroles":
            content = {"rules": item.get("rules") or [], "aggregationRule": item.get("aggregationRule")}
        else:
            content = {"roleRef": item.get("roleRef"), "subjects": item.get("subjects") or []}
        check(name not in out, f"duplicate {kind} name {name!r}")
        out[name] = _canonical_digest(content)
    return out


def diff_cluster_rbac(baseline: dict[str, dict[str, str]], current: dict[str, dict[str, str]]) -> list[str]:
    drift: list[str] = []
    for kind in ("clusterroles", "clusterrolebindings"):
        base = baseline.get(kind) or {}
        cur = current.get(kind) or {}
        added = sorted(set(cur) - set(base))
        removed = sorted(set(base) - set(cur))
        changed = sorted(n for n in set(base) & set(cur) if base[n] != cur[n])
        if added:
            drift.append(f"leaked {kind} after run: {added}")
        if removed:
            drift.append(f"pre-existing {kind} disappeared after run: {removed}")
        if changed:
            drift.append(f"pre-existing {kind} grants mutated after run: {changed}")
    return drift


def probe_cluster_health_once(
    kubectl_bin: str,
    kubeconfig: pathlib.Path,
    context: str | None,
    expected_node_names: set[str] | None,
    baseline_namespace_uids: dict[str, str] | None,
    check_system_pods: bool = True,
    baseline_rbac: dict[str, dict[str, str]] | None = None,
    topology_floors: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """One recovery probe. With `topology_floors` (`require_multi_node`,
    `min_nodes`, `min_control_plane_nodes`, `min_worker_nodes`) the configured
    HA topology floors are re-applied at THIS boundary, not just at startup."""
    errors: list[str] = []
    check_cancel()

    readyz_res = kubectl_cmd(kubectl_bin, kubeconfig, context, ["get", "--raw", "/readyz"], timeout=30.0)
    readyz_ok = cmd_ok(readyz_res) and readyz_res["stdout"].strip() == "ok"
    if not readyz_ok:
        errors.append(f"/readyz unhealthy: {describe_cmd(readyz_res)}")

    topology: dict[str, Any] = {}
    try:
        nodes_doc = kubectl_json(kubectl_bin, kubeconfig, context, ["get", "nodes", "-o", "json"], "kubectl get nodes")
        topology = summarize_nodes(nodes_doc)
        observed_names = {n["name"] for n in topology["nodes"]}
        if expected_node_names is not None:
            missing = sorted(expected_node_names - observed_names)
            if missing:
                errors.append(f"missing expected nodes after run: {missing}")
        if topology["ready_count"] != topology["node_count"] or topology["node_count"] < 1:
            errors.append(f"unhealthy nodes: {topology['ready_count']}/{topology['node_count']} Ready")
        for n in topology["nodes"]:
            if not n["ready"]:
                errors.append(f"node {n['name']!r} is NotReady")
            if n["unschedulable"]:
                errors.append(f"node {n['name']!r} remains cordoned/unschedulable")
            if n["disruptive_taints"]:
                errors.append(f"node {n['name']!r} still has disruptive taints: {n['disruptive_taints']}")
        if topology_floors is not None:
            for err in judge_topology(
                topology=topology,
                require_multi_node=bool(topology_floors.get("require_multi_node")),
                min_nodes=int(topology_floors.get("min_nodes") or 1),
                min_control_plane_nodes=int(topology_floors.get("min_control_plane_nodes") or 0),
                min_worker_nodes=int(topology_floors.get("min_worker_nodes") or 0),
            ):
                msg = f"topology floor violated at recovery boundary: {err}"
                if msg not in errors:
                    errors.append(msg)
    except GateError as exc:
        errors.append(str(exc))

    ns_summary: dict[str, Any] = {}
    ns_leaked: list[str] = []
    ns_missing: list[str] = []
    ns_replaced: list[str] = []
    ns_uids_compared = False
    try:
        ns_doc = kubectl_json(kubectl_bin, kubeconfig, context, ["get", "namespaces", "-o", "json"], "kubectl get namespaces")
        ns_summary = summarize_namespaces(ns_doc)
        if ns_summary["terminating"]:
            errors.append(f"namespaces stuck in Terminating: {ns_summary['terminating']}")
        if ns_summary["e2e_namespaces"]:
            errors.append(f"leaked e2e namespaces present: {ns_summary['e2e_namespaces']}")
        if baseline_namespace_uids is not None:
            ns_leaked, ns_missing, ns_replaced = diff_namespace_uids(baseline_namespace_uids, ns_summary["uids"])
            ns_uids_compared = True
            if ns_leaked:
                errors.append(f"leaked non-baseline namespaces after run: {ns_leaked}")
            if ns_missing:
                errors.append(f"pre-existing namespaces disappeared after run: {ns_missing}")
            if ns_replaced:
                errors.append(
                    f"pre-existing namespaces were replaced (metadata.uid changed or empty) after run: {ns_replaced}"
                )
    except GateError as exc:
        errors.append(str(exc))

    rbac: dict[str, dict[str, str]] = {}
    rbac_drift: list[str] = []
    rbac_checked = False
    try:
        for kind in ("clusterroles", "clusterrolebindings"):
            rbac_doc = kubectl_json(kubectl_bin, kubeconfig, context, ["get", kind, "-o", "json"], f"kubectl get {kind}")
            rbac[kind] = summarize_cluster_rbac(kind, rbac_doc)
        rbac_checked = True
        if baseline_rbac is not None:
            rbac_drift = diff_cluster_rbac(baseline_rbac, rbac)
            errors.extend(rbac_drift)
    except GateError as exc:
        errors.append(str(exc))

    sys_pods: dict[str, Any] = {"total": 0, "unhealthy": []}
    if check_system_pods:
        try:
            pods_doc = kubectl_json(
                kubectl_bin,
                kubeconfig,
                context,
                ["get", "pods", "-n", "kube-system", "-o", "json"],
                "kubectl get kube-system pods",
            )
            sys_pods = summarize_system_pods(pods_doc)
            if sys_pods["unhealthy"]:
                errors.append(f"unhealthy kube-system pods: {sys_pods['unhealthy']}")
        except GateError as exc:
            errors.append(str(exc))

    return {
        "healthy": len(errors) == 0,
        "topology_floors_checked": topology_floors is not None,
        "readyz_ok": readyz_ok,
        "node_count": topology.get("node_count", 0),
        "ready_count": topology.get("ready_count", 0),
        "leaked_namespaces": sorted(set(ns_summary.get("e2e_namespaces", [])) | set(ns_leaked)),
        "terminating_namespaces": ns_summary.get("terminating", []),
        "missing_namespaces": ns_missing,
        "replaced_namespaces": ns_replaced,
        "namespace_uids_compared": ns_uids_compared,
        "unhealthy_system_pods": sys_pods.get("unhealthy", []),
        "system_pods_checked": bool(check_system_pods),
        "rbac_checked": rbac_checked,
        "rbac_baseline_compared": baseline_rbac is not None,
        "rbac_drift": rbac_drift,
        "rbac_counts": {k: len(v) for k, v in rbac.items()},
        "errors": errors,
        "topology": topology,
        "namespaces": ns_summary.get("names", []),
        "namespace_uids": ns_summary.get("uids", {}),
        "cluster_rbac": rbac,
    }


# Probe fields kept only in-memory (baselines), never copied into per-run ledger records.
HEALTH_INTERNAL_KEYS = ("topology", "namespaces", "namespace_uids", "cluster_rbac")


def public_health(snap: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in snap.items() if k not in HEALTH_INTERNAL_KEYS}


def wait_for_cluster_health(
    kubectl_bin: str,
    kubeconfig: pathlib.Path,
    context: str | None,
    expected_node_names: set[str] | None,
    baseline_namespace_uids: dict[str, str] | None,
    timeout_s: float,
    poll_interval_s: float,
    check_system_pods: bool = True,
    baseline_rbac: dict[str, dict[str, str]] | None = None,
    topology_floors: dict[str, Any] | None = None,
) -> dict[str, Any]:
    deadline = time.monotonic() + max(0.0, timeout_s)
    attempts = 0
    while True:
        attempts += 1
        snap = probe_cluster_health_once(
            kubectl_bin=kubectl_bin,
            kubeconfig=kubeconfig,
            context=context,
            expected_node_names=expected_node_names,
            baseline_namespace_uids=baseline_namespace_uids,
            check_system_pods=check_system_pods,
            baseline_rbac=baseline_rbac,
            topology_floors=topology_floors,
        )
        snap["attempts"] = attempts
        if snap["healthy"] or time.monotonic() >= deadline:
            return snap
        sleep_s = min(max(0.05, poll_interval_s), max(0.0, deadline - time.monotonic()))
        if sleep_s > 0:
            interruptible_sleep(sleep_s)


# ---------------------------------------------------------------------------
# Strict JUnit XML parsing and focus evaluation
# ---------------------------------------------------------------------------


def _safe_float(val: Any) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        return 0.0


def _safe_int(val: Any) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return 0


def classify_testcase(case: ET.Element) -> str:
    child_tags = {child.tag for child in case}
    status = (case.get("status") or "").strip().lower()
    flaked_attr = (case.get("flaked") or "").strip().lower()
    retries_attr = _safe_int(case.get("retries"))
    attempts_attr = _safe_int(case.get("attempts"))

    if (
        status in FLAKED_STATUSES
        or bool(child_tags & FLAKED_CHILD_TAGS)
        or flaked_attr == "true"
        or retries_attr > 0
        or attempts_attr > 1
    ):
        return "flaked"
    if "failure" in child_tags or "error" in child_tags or status in FAILED_STATUSES:
        return "failed"
    if "skipped" in child_tags or status in SKIPPED_STATUSES:
        return "skipped"
    if status in PASSED_STATUSES:
        return "passed"
    # Fail closed on any unrecognized testcase status.
    return "failed"


def parse_junit_bytes(data: bytes, source: str) -> dict[str, Any]:
    check(len(data) <= MAX_JUNIT_BYTES, f"{source}: JUnit file exceeds {MAX_JUNIT_BYTES} bytes")
    check(len(data) > 0, f"{source}: JUnit file is empty")
    lowered = data.lower()
    check(
        b"<!doctype" not in lowered and b"<!entity" not in lowered,
        f"{source}: DOCTYPE/ENTITY declarations are refused",
    )
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise GateError(f"{source}: malformed JUnit XML ({exc})") from None

    if root.tag == "testsuites":
        suites = [child for child in root if child.tag == "testsuite"]
        check(len(suites) >= 1, f"{source}: <testsuites> contains no <testsuite> elements")
    elif root.tag == "testsuite":
        suites = [root]
    else:
        raise GateError(f"{source}: unexpected JUnit root element <{root.tag}>")

    out_suites: list[dict[str, Any]] = []
    cases: list[dict[str, Any]] = []
    for suite in suites:
        # Ginkgo suite <properties>: keep every value per name (duplicates with
        # conflicting values are detected by the evaluator, never silently merged).
        properties: dict[str, list[str]] = {}
        for props in suite.findall("properties"):
            for prop in props.findall("property"):
                pname = prop.get("name")
                if pname is None:
                    continue
                properties.setdefault(pname, []).append(prop.get("value") or "")
        out_suites.append(
            {
                "name": suite.get("name") or "",
                "tests": _safe_int(suite.get("tests")),
                "failures": _safe_int(suite.get("failures")),
                "errors": _safe_int(suite.get("errors")),
                "skipped": _safe_int(suite.get("skipped")),
                "properties": properties,
            }
        )
        for case in suite.iter("testcase"):
            name = case.get("name") or ""
            status = classify_testcase(case)
            entry: dict[str, Any] = {
                "name": name,
                "status": status,
                "time_s": _safe_float(case.get("time")),
                "suite_node": bool(SUITE_NODE_RE.match(name)),
            }
            if status in ("failed", "flaked"):
                for child in case:
                    if child.tag in ("failure", "error") or child.tag in FLAKED_CHILD_TAGS:
                        entry["message"] = tail((child.get("message") or child.text or "").strip(), 1000)
                        break
            cases.append(entry)
    return {"source": source, "suites": out_suites, "cases": cases}


def load_junit_dir(report_dir: pathlib.Path) -> list[dict[str, Any]]:
    check(report_dir.is_dir(), f"report_dir does not exist: {report_dir}")
    fd = os.open(report_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return load_junit_dir_fd(fd)
    finally:
        os.close(fd)


def load_junit_dir_fd(dir_fd: int) -> list[dict[str, Any]]:
    """Read junit*.xml files from the pinned (freshly created) report-dir FD;
    symlinks and non-regular entries are refused (O_NOFOLLOW + fstat)."""
    parsed: list[dict[str, Any]] = []
    for name in listdir_fd(dir_fd):
        if not JUNIT_FILENAME_RE.match(name):
            continue
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        check(not stat.S_ISLNK(st.st_mode), f"refusing symlink JUnit file: {name}")
        check(stat.S_ISREG(st.st_mode), f"refusing non-regular JUnit file: {name}")
        check(st.st_size <= MAX_JUNIT_BYTES, f"JUnit file too large: {name} ({st.st_size} bytes)")
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
        except OSError as exc:
            raise GateError(f"refusing JUnit file {name}: {exc}") from None
        try:
            fst = os.fstat(fd)
            check(stat.S_ISREG(fst.st_mode), f"refusing non-regular JUnit file: {name}")
            check(fst.st_size <= MAX_JUNIT_BYTES, f"JUnit file too large: {name} ({fst.st_size} bytes)")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                check(total <= MAX_JUNIT_BYTES, f"JUnit file too large: {name}")
                chunks.append(chunk)
        finally:
            os.close(fd)
        parsed.append(parse_junit_bytes(b"".join(chunks), name))
    return parsed


def verify_junit_suite_properties(focus: FocusSpec, junit_docs: list[dict[str, Any]]) -> list[str]:
    """Reject Ginkgo reports that are dry runs, failed suites, programmatically
    focused, retried, or that were produced for a different focus/skip filter."""
    errors: list[str] = []
    expected = dict(REQUIRED_JUNIT_PROPERTIES)
    expected["FocusStrings"] = focus.ginkgo_focus
    expected["SkipStrings"] = focus.ginkgo_skip
    for doc in junit_docs:
        for suite in doc.get("suites") or []:
            where = f"{doc.get('source')}:<testsuite name={suite.get('name')!r}>"
            props: dict[str, list[str]] = suite.get("properties") or {}
            if not props:
                errors.append(f"{where}: missing Ginkgo <properties> (cannot prove a real, non-dry-run suite)")
                continue
            for pname, want in expected.items():
                vals = props.get(pname)
                if not vals:
                    errors.append(f"{where}: missing Ginkgo property {pname!r}")
                elif len(set(vals)) != 1:
                    errors.append(f"{where}: conflicting Ginkgo property {pname!r} values {vals!r}")
                elif vals[0].strip() != want:
                    if pname == "DryRun":
                        errors.append(f"{where}: JUnit report is a Ginkgo dry run (DryRun={vals[0]!r})")
                    elif pname == "SuiteSucceeded":
                        errors.append(f"{where}: Ginkgo reports SuiteSucceeded={vals[0]!r}")
                    else:
                        errors.append(f"{where}: Ginkgo property {pname}={vals[0]!r}, want {want!r}")
            flake_vals = props.get("FlakeAttempts")
            if not flake_vals or len(set(flake_vals)) != 1 or flake_vals[0].strip() not in ALLOWED_JUNIT_FLAKE_ATTEMPTS:
                errors.append(f"{where}: Ginkgo FlakeAttempts={flake_vals!r}, want exactly one of {sorted(ALLOWED_JUNIT_FLAKE_ATTEMPTS)}")
    return errors


def evaluate_focus_junit(
    focus: FocusSpec,
    junit_docs: list[dict[str, Any]],
    cmd_res: dict[str, Any],
    protobuf_errors: list[str],
    expected_specs: list[str] | None = None,
) -> dict[str, Any]:
    errors: list[str] = list(protobuf_errors)
    if cmd_res.get("timed_out"):
        errors.append(f"e2e.test timed out after {cmd_res.get('duration_s')}s")
    elif cmd_res.get("rc") != 0:
        errors.append(f"e2e.test exited with rc={cmd_res.get('rc')}")
    if cmd_res.get("group_reaped") is False:
        errors.append("e2e.test process group survived teardown")
    if cmd_res.get("drain_timed_out"):
        errors.append("e2e.test output drain timed out (escaped descendant held stdout/stderr open)")

    out_downgrade = detect_protobuf_downgrade_in_output(cmd_res.get("stdout", ""), cmd_res.get("stderr", ""))
    out_flakes = detect_flake_in_output(cmd_res.get("stdout", ""), cmd_res.get("stderr", ""))
    # run_cmd scans EVERY output byte while streaming (retained output is bounded),
    # so a flood can never push a downgrade / retry marker out of view.
    scan = cmd_res.get("output_scan") or {}
    for hit in scan.get("downgrade") or []:
        msg = f"e2e.test runtime output indicates JSON downgrade: {hit!r}"
        if msg not in out_downgrade:
            out_downgrade.append(msg)
    for hit in scan.get("flake") or []:
        msg = f"e2e.test runtime output indicates flake/retry: {hit!r}"
        if msg not in out_flakes:
            out_flakes.append(msg)
    if cmd_res.get("wait_status_lost"):
        errors.append("e2e.test leader exit status was lost (reaped behind the harness)")
    errors.extend(out_downgrade)
    errors.extend(out_flakes)

    req_patterns = [re.compile(p) for p in focus.required_testcase_patterns]

    junit_files = [d["source"] for d in junit_docs]
    if not junit_files:
        errors.append("e2e.test produced no junit*.xml report files")

    property_errors = verify_junit_suite_properties(focus, junit_docs)
    errors.extend(property_errors)

    suite_failures = sum(s["failures"] + s["errors"] for d in junit_docs for s in d["suites"])
    if suite_failures != 0:
        errors.append(f"JUnit <testsuite> attributes report {suite_failures} failures/errors")

    passed_specs: list[str] = []
    failed_specs: list[str] = []
    required_skipped_specs: list[str] = []
    flaked_specs: list[str] = []
    unfocused_skipped = 0
    seen_spec_names: set[str] = set()
    duplicate_specs: list[str] = []
    tag_violations: list[str] = []

    for doc in junit_docs:
        for case in doc["cases"]:
            name = case["name"]
            status = case["status"]
            if case["suite_node"]:
                if status in ("failed", "flaked"):
                    failed_specs.append(name)
                    errors.append(f"suite node {name!r} {status}")
                continue

            text = spec_text(name)
            if text in seen_spec_names:
                duplicate_specs.append(text)
                flaked_specs.append(text)
                errors.append(f"duplicate/retried testcase in JUnit: {name!r}")
                continue
            seen_spec_names.add(text)

            # Required-ness is EXACTLY Ginkgo's selection for this invocation:
            # matches the active focus regex AND is not excluded by the active
            # skip regex. Unrelated specs (Ginkgo reports every non-selected spec
            # as skipped) are never required, whatever keywords/tags they carry.
            in_scope = focus_selects(focus, text)

            if status == "flaked":
                flaked_specs.append(text)
                errors.append(f"flaked/retried testcase: {name!r}")
            elif status == "failed":
                failed_specs.append(text)
                errors.append(f"failed testcase: {name!r}")
            elif status == "skipped":
                if in_scope:
                    required_skipped_specs.append(text)
                    errors.append(f"required focus testcase was skipped: {name!r}")
                else:
                    unfocused_skipped += 1
            elif status == "passed":
                if not in_scope:
                    errors.append(
                        f"passed testcase {name!r} is outside the active selection "
                        f"(focus {focus.ginkgo_focus!r}, skip {focus.ginkgo_skip!r})"
                    )
                    continue
                missing_tags = [tag for tag in focus.required_tags if tag not in text]
                if missing_tags:
                    tag_violations.append(f"{text} missing {missing_tags}")
                    errors.append(f"passed testcase {name!r} missing required tags {missing_tags}")
                else:
                    passed_specs.append(text)

    if len(passed_specs) < focus.min_passed:
        errors.append(
            f"focus {focus.id!r} passed {len(passed_specs)} matching spec(s), want >= {focus.min_passed}"
        )

    for rx in req_patterns:
        if not any(rx.search(name) is not None for name in passed_specs):
            errors.append(f"focus {focus.id!r} has no passed testcase matching required pattern {rx.pattern!r}")

    if expected_specs is not None:
        missing_expected = sorted(set(expected_specs) - set(passed_specs))
        unexpected = sorted(set(passed_specs) - set(expected_specs))
        if missing_expected:
            errors.append(f"focus {focus.id!r}: selected upstream spec(s) did not pass: {missing_expected}")
        if unexpected:
            errors.append(f"focus {focus.id!r}: passed spec(s) absent from e2e.test --list-tests selection: {unexpected}")

    passed_specs.sort()
    failed_specs.sort()
    required_skipped_specs.sort()
    flaked_specs.sort()

    return {
        "focus_id": focus.id,
        "category": focus.category,
        "ginkgo_focus": focus.ginkgo_focus,
        "min_passed": focus.min_passed,
        "verdict": "PASS" if len(errors) == 0 else "FAIL",
        "rc": cmd_res.get("rc"),
        "timed_out": bool(cmd_res.get("timed_out")),
        "duration_s": cmd_res.get("duration_s", 0.0),
        "passed": len(passed_specs),
        "failed": len(failed_specs),
        "required_skipped": len(required_skipped_specs),
        "unfocused_skipped": unfocused_skipped,
        "flaked": len(flaked_specs),
        "passed_specs": passed_specs,
        "failed_specs": failed_specs,
        "required_skipped_specs": required_skipped_specs,
        "flaked_specs": flaked_specs,
        "junit_files": junit_files,
        "suite_properties_verified": bool(junit_files) and not property_errors,
        "protobuf_verified": len(protobuf_errors) == 0 and len(out_downgrade) == 0,
        "protobuf_downgrade_detected": len(out_downgrade) > 0,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# Companion-gate evidence (test-ha-chaos / test-crash-powerloss reports)
# ---------------------------------------------------------------------------


def _num(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    return float(val) if math.isfinite(float(val)) else None


def companion_binary_sha256(doc: Any, key: str) -> Any:
    """The RustKube binary digest a producer-native report names (HA:
    top-level `binary_sha256`; crash-powerloss: `binary.sha256`)."""
    if not isinstance(doc, dict):
        return None
    if key == "ha_chaos":
        return doc.get("binary_sha256")
    binary = doc.get("binary")
    return binary.get("sha256") if isinstance(binary, dict) else None


def _validate_ha_chaos_native(doc: dict[str, Any], gate: str, required: list[str]) -> list[str]:
    """tools/ha-chaos/test_ha_chaos.py report (`finalize_verdict`): a gate run
    has verdict "gate-pass", passed + counts_for_gate true, no gate_exclusions,
    exit_code 0, no interruption / error, a list of scenario entries
    `{"name", "passed", ...}` covering REQUIRED_GATE_SCENARIOS (the producer's
    CLI preserves repeated `--scenarios` names and executes each entry, so a
    name may repeat: EVERY entry, repeats included, must pass and every
    required scenario must appear at least once), real-server
    evidence, global verification, lease-fencing proof, clean teardown, and
    settings at least as strict as the graph exit criteria."""
    errors: list[str] = []
    if doc.get("gate") != gate:
        errors.append(f"{gate} report gate is {doc.get('gate')!r}")
    if doc.get("verdict") != HA_CHAOS_GATE_VERDICT:
        errors.append(f"{gate} report verdict is {doc.get('verdict')!r}, want {HA_CHAOS_GATE_VERDICT!r}")
    if doc.get("passed") is not True:
        errors.append(f"{gate} report passed is {doc.get('passed')!r}, want true")
    if doc.get("counts_for_gate") is not True:
        errors.append(f"{gate} report counts_for_gate is {doc.get('counts_for_gate')!r}, want true")
    if doc.get("gate_exclusions") != []:
        errors.append(f"{gate} report gate_exclusions is {doc.get('gate_exclusions')!r}, want []")
    if not (is_strict_int(doc.get("exit_code")) and doc.get("exit_code") == 0):
        errors.append(f"{gate} report exit_code is {doc.get('exit_code')!r}, want 0")
    for field in ("interrupted_signal", "signal", "error"):
        if doc.get(field) not in (None, ""):
            errors.append(f"{gate} report carries {field}={doc.get(field)!r}")
    if doc.get("global_verified") is not True:
        errors.append(f"{gate} report global_verified is {doc.get('global_verified')!r}")
    if doc.get("teardown_clean") is not True:
        errors.append(f"{gate} report teardown_clean is {doc.get('teardown_clean')!r}")
    if doc.get("work_dir_removed") is False:
        errors.append(f"{gate} report work dir was not removed")
    ev = doc.get("server_evidence")
    if not (isinstance(ev, dict) and ev.get("ok") is True):
        errors.append(f"{gate} report has no real rustkube-server-single server_evidence (ok=true)")
    lf = doc.get("lease_fencing")
    if not (isinstance(lf, dict) and lf.get("proved") is True):
        errors.append(f"{gate} report has no lease_fencing proof (proved=true)")
    summary = doc.get("summary")
    if not (isinstance(summary, dict) and summary.get("lost_acked_writes") == 0 and summary.get("dual_leader_terms") == {}):
        errors.append(f"{gate} report summary must record lost_acked_writes=0 and no dual_leader_terms")
    settings = doc.get("settings")
    settings = settings if isinstance(settings, dict) else {}
    for name, bound, op in (
        ("stall_seconds", HA_CHAOS_GATE_MIN_STALL_SECONDS, ">="),
        ("stall_p95_ms", HA_CHAOS_GATE_MAX_STALL_P95_MS, "<="),
        ("failover_sla_seconds", HA_CHAOS_GATE_MAX_FAILOVER_SLA_SECONDS, "<="),
        ("partition_seconds", HA_CHAOS_GATE_MIN_PARTITION_SECONDS, ">="),
    ):
        val = _num(settings.get(name))
        if val is None or (val < bound if op == ">=" else val > bound):
            errors.append(f"{gate} report settings.{name}={settings.get(name)!r}, gate requires {op} {bound:g}")
    req = doc.get("required_scenarios")
    if not (isinstance(req, list) and set(required) <= set(req)):
        errors.append(f"{gate} report required_scenarios {req!r} must include {required}")
    scenarios = doc.get("scenarios")
    if not isinstance(scenarios, list) or not scenarios:
        errors.append(f"{gate} report has no scenarios list")
        scenarios = []
    seen: set[str] = set()
    for idx, entry in enumerate(scenarios):
        name = entry.get("name") if isinstance(entry, dict) else None
        if not isinstance(name, str) or not name:
            errors.append(f"{gate} scenarios[{idx}] is not a named scenario entry: {entry!r}")
            continue
        seen.add(name)
        # Repeated executions are accepted, but each one must have passed.
        if entry.get("passed") is not True:
            errors.append(f"{gate} scenario {name!r} (scenarios[{idx}]) did not pass: passed={entry.get('passed')!r}")
    for name in required:
        if name not in seen:
            errors.append(f"{gate} report is missing required scenario {name!r}")
    return errors


def _validate_crash_powerloss_native(doc: dict[str, Any], gate: str, required: list[str]) -> list[str]:
    """tools/crash-powerloss/test_crash_powerloss.py report (`_finalize_verdict`
    / `compute_run_outcome`): schema rustkube.io/crash-powerloss-report/v1, node
    test-crash-powerloss, outcome = status = "PASS", passed + counts_for_gate
    true, no gate_gaps / error / interruption, every native scenario present
    and passed with zero lost acknowledged writes, exit_criteria target_met
    (>= 1000 SIGKILLs under write load) with no_acknowledged_write_lost, the
    real (non-fake-runtime) server, and a RustKube server identity."""
    errors: list[str] = []
    if doc.get("schema") != CRASH_POWERLOSS_SCHEMA:
        errors.append(f"{gate} report schema is {doc.get('schema')!r}, want {CRASH_POWERLOSS_SCHEMA!r}")
    if doc.get("node") != CRASH_POWERLOSS_NODE:
        errors.append(f"{gate} report node is {doc.get('node')!r}, want {CRASH_POWERLOSS_NODE!r}")
    for field in ("outcome", "status"):
        if doc.get(field) != "PASS":
            errors.append(f"{gate} report {field} is {doc.get(field)!r}, want 'PASS'")
    if doc.get("passed") is not True:
        errors.append(f"{gate} report passed is {doc.get('passed')!r}, want true")
    if doc.get("counts_for_gate") is not True:
        errors.append(f"{gate} report counts_for_gate is {doc.get('counts_for_gate')!r}, want true")
    if doc.get("gate_gaps") != []:
        errors.append(f"{gate} report gate_gaps is {doc.get('gate_gaps')!r}, want []")
    for field in ("error", "interrupted"):
        if doc.get(field) not in (None, ""):
            errors.append(f"{gate} report carries {field}={doc.get(field)!r}")
    argv_tpl = doc.get("server_argv_template")
    if not (isinstance(argv_tpl, list) and argv_tpl and "--fake-runtime" not in argv_tpl):
        errors.append(f"{gate} report server_argv_template must be the real (non --fake-runtime) server argv")
    ident = doc.get("server_identity")
    if not (
        isinstance(ident, dict)
        and (ident.get("gitCommit") == RUSTKUBE_GIT_COMMIT or _is_build_specific_id(ident.get("gitCommit")))
        and ident.get("compiler") == RUSTKUBE_COMPILER
        and isinstance(ident.get("gitVersion"), str)
        and ident.get("gitVersion")
    ):
        errors.append(f"{gate} report server_identity {ident!r} is not a verified RustKube server identity")
    ec = doc.get("exit_criteria")
    ec = ec if isinstance(ec, dict) else {}
    if not (
        ec.get("target_met") is True
        and ec.get("no_acknowledged_write_lost") is True
        and ec.get("lost_acknowledged_writes") == 0
        and ec.get("durability_violations") == 0
        and ec.get("no_acknowledged_write_lost_status") == "verified"
        and ec.get("outcome") == "PASS"
        and ec.get("status") == "PASS"
        and ec.get("passed") is True
        and ec.get("gate_gaps") == []
        and ec.get("counts_for_gate") is True
        and is_strict_int(ec.get("kills_under_write_load"))
        and ec["kills_under_write_load"] >= CRASH_POWERLOSS_TARGET_INJECTED_CRASHES
        and ec.get("not_covered_here") == []
        and is_strict_int(ec.get("injected_crashes"))
        and ec["injected_crashes"] >= CRASH_POWERLOSS_TARGET_INJECTED_CRASHES
    ):
        errors.append(f"{gate} report exit_criteria do not qualify the gate: {ec!r}")
    scenarios = doc.get("scenarios")
    if not isinstance(scenarios, dict) or not scenarios:
        errors.append(f"{gate} report has no scenarios object")
        scenarios = {}
    if set(scenarios) != set(required):
        errors.append(f"{gate} report scenarios {sorted(scenarios)} != required native scenarios {sorted(required)}")
    for name in required:
        res = scenarios.get(name)
        if not isinstance(res, dict) or res.get("passed") is not True or res.get("failures") not in (None, []):
            errors.append(f"{gate} scenario {name!r} did not pass: {res!r}")
            continue
        if name in CRASH_POWERLOSS_DURABLE_SCENARIOS:
            if res.get("lost_acknowledged_writes") != 0 or res.get("durability_violations") != 0:
                errors.append(f"{gate} scenario {name!r} lost acknowledged writes / durability violations")
            if name != "midfile" and res.get("recovery_verified") is not True:
                errors.append(f"{gate} scenario {name!r} recovery_verified is {res.get('recovery_verified')!r}")
    kill = scenarios.get("kill") if isinstance(scenarios.get("kill"), dict) else {}
    for field in ("kill_cycles", "kills_under_write_load"):
        val = kill.get(field)
        if not (is_strict_int(val) and val >= CRASH_POWERLOSS_TARGET_INJECTED_CRASHES):
            errors.append(f"{gate} scenario 'kill' {field}={val!r} < {CRASH_POWERLOSS_TARGET_INJECTED_CRASHES}")
    return errors


def validate_companion_report(doc: Any, key: str, expected_target: dict[str, Any] | None) -> list[str]:
    """Pure validation of one PRODUCER-NATIVE companion-gate report (exactly the
    JSON `tools/ha-chaos/test_ha_chaos.py` / `tools/crash-powerloss/
    test_crash_powerloss.py` publish; see `_validate_*_native`). Both producers
    boot their own `rustkube-server-single` from the release binary, so the
    report is bound to the deployed build by its binary digest.

    With `expected_target` (`deployed_sha256`, `server_git_version`,
    `server_git_commit`, `server_platform`): the report's RustKube binary
    digest must equal the trusted deployed-build digest (`--rustkube-bin`,
    hashed by this harness), and the crash-powerloss `server_identity` must
    name the live server's gitVersion, gitCommit, and platform."""
    spec = COMPANION_GATES.get(key)
    if spec is None:
        return [f"unknown companion gate {key!r}"]
    gate = spec["gate"]
    if not isinstance(doc, dict):
        return [f"{gate} report is not a JSON object"]
    if key == "ha_chaos":
        errors = _validate_ha_chaos_native(doc, gate, list(spec["required_scenarios"]))
    else:
        errors = _validate_crash_powerloss_native(doc, gate, list(spec["required_scenarios"]))
    bin_sha = companion_binary_sha256(doc, key)
    if not (isinstance(bin_sha, str) and SHA256_RE.match(bin_sha)):
        errors.append(f"{gate} report RustKube binary digest must be 64-hex, got {bin_sha!r}")
    if expected_target is not None:
        want_sha = expected_target.get("deployed_sha256")
        if not (isinstance(want_sha, str) and SHA256_RE.match(want_sha) and isinstance(bin_sha, str)
                and hmac.compare_digest(bin_sha, want_sha)):
            errors.append(
                f"{gate} report RustKube binary digest {bin_sha!r} != trusted deployed build digest {want_sha!r}"
            )
        if key == "crash_powerloss":
            ident = doc.get("server_identity") if isinstance(doc.get("server_identity"), dict) else {}
            for field, want_key in (
                ("gitVersion", "server_git_version"),
                ("gitCommit", "server_git_commit"),
                ("platform", "server_platform"),
            ):
                want = expected_target.get(want_key)
                if not (isinstance(want, str) and want and ident.get(field) == want):
                    errors.append(
                        f"{gate} report server_identity.{field} {ident.get(field)!r} != live server {want!r}"
                    )
    return errors


def load_companion_report(path: pathlib.Path, key: str) -> tuple[dict[str, Any], str]:
    """Read (O_NOFOLLOW|O_NONBLOCK, fstat-regular, bounded), strictly parse,
    and schema-validate one producer-native companion report. Returns
    `(doc, sha256_of_file_bytes)`."""
    gate = COMPANION_GATES[key]["gate"]
    raw = read_report_file_nofollow(path, MAX_COMPANION_REPORT_BYTES, f"{gate} report")
    doc = strict_json_loads(raw, f"{gate} report {path}")
    errors = validate_companion_report(doc, key, None)
    check(not errors, "; ".join(errors))
    return doc, sha256_bytes(raw)


def all_companion_evidence() -> list[str]:
    return [f"{spec['gate']}:{s}" for spec in COMPANION_GATES.values() for s in spec["required_scenarios"]]


def deployed_build_blockers(ledger: dict[str, Any]) -> list[str]:
    """The deployed RustKube build identity must be a harness-computed digest of
    the `--rustkube-bin` file that embeds the live server's gitVersion."""
    db = ledger.get("deployed_build")
    if not isinstance(db, dict):
        return ["deployed RustKube build identity (--rustkube-bin) was not recorded"]
    blockers: list[str] = []
    sha = db.get("sha256")
    if not (isinstance(sha, str) and SHA256_RE.match(sha)):
        blockers.append(f"deployed RustKube build digest {sha!r} is not a 64-hex sha256")
    if db.get("source") != "rustkube-bin":
        blockers.append(f"deployed RustKube build digest came from {db.get('source')!r}, not a hashed --rustkube-bin")
    if db.get("embeds_live_git_version") is not True:
        blockers.append("deployed RustKube binary does not embed the live server gitVersion")
    cs = ledger.get("cluster_safety") or {}
    live_sv = cs.get("server_version") or {}
    live_ver = live_sv.get("gitVersion")
    if not (isinstance(live_ver, str) and live_ver and db.get("live_git_version") == live_ver):
        blockers.append(f"deployed build was matched against gitVersion {db.get('live_git_version')!r}, live server is {live_ver!r}")
    blockers.extend(build_binding_blockers(db, live_sv, cs.get("server")))
    return blockers


def build_binding_blockers(db: dict[str, Any], live_sv: Any, kc_server: Any = None) -> list[str]:
    """Release-judge re-verification that the RUNNING server was proven to be
    the hashed `--rustkube-bin` by build-specific evidence (see
    `bind_deployed_build_to_live_server`). Every recorded path must hold, and
    at least one must be recorded: a generic gitVersion match never suffices."""
    blockers: list[str] = []
    paths = db.get("binding_paths")
    if not (isinstance(paths, list) and paths and all(p in BUILD_BINDING_PATHS for p in paths)
            and len(set(paths)) == len(paths)):
        return [
            f"deployed build is not bound to the running server (binding_paths={paths!r}): a generic gitVersion "
            "embedded in --rustkube-bin is not build-specific; require a build-specific /version gitCommit or "
            "--server-pid /proc/<pid>/exe proof"
        ]
    if db.get("build_binding_verified") is not True:
        blockers.append("deployed build binding was not re-verified after the run")
    sha = db.get("sha256")
    if "version-build-id" in paths:
        bid = db.get("live_build_id")
        if not (_is_build_specific_id(bid) and bid == live_build_id(live_sv)):
            blockers.append(f"recorded build id {bid!r} is not the live server's build-specific id {live_build_id(live_sv)!r}")
        if db.get("embeds_live_build_id") is not True:
            blockers.append(f"--rustkube-bin does not embed the live build id {bid!r}")
        if db.get("post_run_build_id") != bid:
            blockers.append(f"post-run build id {db.get('post_run_build_id')!r} != {bid!r}")
    if "server-pid" in paths:
        pid = db.get("server_pid")
        checks = db.get("server_exe_checks")
        if not (is_strict_int(pid) and pid > 0):
            blockers.append(f"server-pid binding has no valid server_pid ({pid!r})")
        if db.get("server_exe_verified") is not True:
            blockers.append("running server executable (/proc/<pid>/exe) was not verified after the run")
        if not (isinstance(checks, list) and all(isinstance(c, dict) for c in checks)
                and tuple(c.get("phase") for c in checks) == SERVER_EXE_PHASES):
            blockers.append(f"server executable checks must cover phases {list(SERVER_EXE_PHASES)}")
        else:
            first = checks[0]
            for c in checks:
                if not (isinstance(sha, str) and isinstance(c.get("sha256"), str) and hmac.compare_digest(c["sha256"], sha)):
                    blockers.append(f"/proc/{pid}/exe sha256 {c.get('sha256')!r} at {c.get('phase')} != deployed build {sha!r}")
                if c.get("pid") != pid or c.get("start_time") != first.get("start_time") or c.get("dev_ino") != first.get("dev_ino"):
                    blockers.append(f"server process {pid} changed identity at {c.get('phase')} (restart / PID reuse / re-exec)")
                if not is_strict_int(c.get("start_time")):
                    blockers.append(f"server process start_time missing at {c.get('phase')}")
        blockers.extend(server_endpoint_blockers(db, kc_server))
    return blockers


def server_endpoint_blockers(db: dict[str, Any], kc_server: Any) -> list[str]:
    """Release-judge re-verification of the Path B endpoint binding: the hashed
    `--server-pid` owned a TCP LISTEN socket on the kubeconfig API endpoint
    (port, address) at every phase, with the same socket and incarnation."""
    pid = db.get("server_pid")
    if db.get("server_endpoint_bound") is not True:
        return [
            f"--server-pid {pid!r} was not proven to own the TCP LISTEN socket of the kubeconfig API endpoint "
            "(server_endpoint_bound is not True): the hashed process may not serve the tested traffic"
        ]
    blockers: list[str] = []
    ep = db.get("server_endpoint")
    try:
        want_host, want_port = parse_kubeconfig_endpoint(kc_server)
    except GateError as exc:
        return [f"server-pid endpoint binding: {exc}"]
    ips = ep.get("ips") if isinstance(ep, dict) else None
    if not (isinstance(ep, dict) and ep.get("url") == kc_server and ep.get("host") == want_host
            and ep.get("port") == want_port and is_strict_int(want_port) and isinstance(ips, list) and ips
            and all(isinstance(ip, str) for ip in ips)):
        return [f"recorded --server-pid endpoint {ep!r} is not the pinned kubeconfig endpoint {kc_server!r}"]
    literal = _literal_ip_host(want_host)
    if literal is None:
        blockers.append(f"--server-pid kubeconfig API host {want_host!r} is not a literal IP (DNS may reroute tested traffic)")
    elif ips != [literal]:
        blockers.append(f"recorded endpoint addresses {ips!r} != kubeconfig host {literal!r}")
    checks = db.get("server_endpoint_checks")
    exe_checks = db.get("server_exe_checks")
    start = exe_checks[0].get("start_time") if isinstance(exe_checks, list) and exe_checks and isinstance(exe_checks[0], dict) else None
    if not (isinstance(checks, list) and all(isinstance(c, dict) for c in checks)
            and tuple(c.get("phase") for c in checks) == SERVER_EXE_PHASES):
        return blockers + [f"server endpoint checks must cover phases {list(SERVER_EXE_PHASES)}"]
    first_inodes: list[Any] | None = None
    for c in checks:
        phase = c.get("phase")
        if c.get("pid") != pid or not is_strict_int(c.get("start_time")) or c.get("start_time") != start:
            blockers.append(f"endpoint check at {phase} is not the hashed server process {pid!r} incarnation")
        lsts = c.get("listeners")
        good = [
            x for x in (lsts if isinstance(lsts, list) else [])
            if isinstance(x, dict) and is_strict_int(x.get("socket_inode")) and x.get("local_port") == want_port
            and x.get("endpoint_ip") in ips and listen_addr_covers(x.get("local_addr"), x.get("endpoint_ip"))
        ]
        if not (isinstance(lsts, list) and lsts and len(good) == len(lsts) and {x["endpoint_ip"] for x in good} == set(ips)):
            blockers.append(f"--server-pid {pid!r} did not own a LISTEN socket on every endpoint address {ips!r}:{want_port} at {phase}")
        inodes = sorted({x.get("socket_inode") for x in good if is_strict_int(x.get("socket_inode"))})
        if first_inodes is None:
            first_inodes = inodes
        elif inodes != first_inodes:
            blockers.append(f"endpoint listening socket changed at {phase} ({first_inodes} -> {inodes})")
    return blockers


def companion_gate_blockers(ledger: dict[str, Any]) -> list[str]:
    """Release-judge re-verification of the embedded producer-native companion
    reports: both present and native-schema-valid (every required scenario
    passed and gate-qualified), unmodified since verification (canonical
    digest), each naming EXACTLY the trusted deployed-build digest (two reports
    agreeing with each other on a stale build never suffice), and the
    crash-powerloss server identity naming the live gitVersion / platform."""
    cg = ledger.get("companion_gates") or {}
    if cg.get("mode") != "verified":
        return [
            f"companion gate evidence not verified (mode={cg.get('mode')!r}); "
            f"gate_exclusions={ledger.get('gate_exclusions')!r}"
        ]
    blockers: list[str] = []
    if ledger.get("gate_exclusions"):
        blockers.append(f"gate_exclusions present: {ledger.get('gate_exclusions')!r}")
    blockers.extend(deployed_build_blockers(ledger))
    cs = ledger.get("cluster_safety") or {}
    sv = cs.get("server_version") or {}
    deployed_sha = (ledger.get("deployed_build") or {}).get("sha256")
    expected = {
        "deployed_sha256": deployed_sha,
        "server_git_version": sv.get("gitVersion"),
        "server_git_commit": sv.get("gitCommit"),
        "server_platform": sv.get("platform"),
    }
    for key, spec in COMPANION_GATES.items():
        entry = cg.get(key)
        if not isinstance(entry, dict):
            blockers.append(f"companion gate {spec['gate']} evidence missing")
            continue
        doc = entry.get("report")
        for err in validate_companion_report(doc, key, expected):
            blockers.append(f"companion gate: {err}")
        if entry.get("report_canonical_sha256") != _canonical_digest(doc):
            blockers.append(f"companion gate {spec['gate']} report changed after verification")
    if not (isinstance(deployed_sha, str) and cg.get("rustkube_binary_sha256") == deployed_sha):
        blockers.append(
            f"companion evidence bound to RustKube binary {cg.get('rustkube_binary_sha256')!r}, "
            f"deployed build is {deployed_sha!r}"
        )
    return blockers



# ---------------------------------------------------------------------------
# Pure ledger judge & sealer (monotonic 3-consecutive-run enforcement)
# ---------------------------------------------------------------------------


# Every per-run focus record must carry ALL of these, with exactly these types.
FOCUS_EVIDENCE_FIELDS: dict[str, Callable[[Any], bool]] = {
    "focus_id": lambda v: isinstance(v, str),
    "verdict": lambda v: isinstance(v, str),
    "rc": lambda v: v is None or is_strict_int(v),
    "timed_out": lambda v: isinstance(v, bool),
    "passed": is_strict_int,
    "failed": is_strict_int,
    "required_skipped": is_strict_int,
    "flaked": is_strict_int,
    "passed_specs": lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v),
    "failed_specs": lambda v: isinstance(v, list),
    "required_skipped_specs": lambda v: isinstance(v, list),
    "flaked_specs": lambda v: isinstance(v, list),
    "junit_files": lambda v: isinstance(v, list),
    "suite_properties_verified": lambda v: isinstance(v, bool),
    "protobuf_verified": lambda v: isinstance(v, bool),
    "protobuf_downgrade_detected": lambda v: isinstance(v, bool),
    "errors": lambda v: isinstance(v, list),
}


def focus_evidence_problems(fres: dict[str, Any], fid: str) -> list[str]:
    problems: list[str] = []
    for field, ok in FOCUS_EVIDENCE_FIELDS.items():
        if field not in fres:
            problems.append(f"missing {field}")
        elif not ok(fres[field]):
            problems.append(f"{field} has invalid value {fres[field]!r}")
    if fres.get("focus_id") != fid:
        problems.append(f"focus_id {fres.get('focus_id')!r} != {fid!r}")
    if fres.get("verdict") == "PASS" and fres.get("errors"):
        problems.append("verdict PASS with recorded errors")
    return problems


def judge_ledger(ledger: dict[str, Any], manifest: FocusManifest) -> tuple[list[str], dict[str, Any]]:
    """Pure fail-closed judge over the recorded ledger and manifest."""
    failures: list[str] = []

    if ledger.get("gate") != GATE:
        failures.append(f"ledger gate is {ledger.get('gate')!r}, want {GATE!r}")
    if ledger.get("ledger_section") != LEDGER_SECTION:
        failures.append(f"ledger_section is {ledger.get('ledger_section')!r}, want {LEDGER_SECTION!r}")
    if ledger.get("k8s_version") != manifest.k8s_version:
        failures.append(f"ledger k8s_version {ledger.get('k8s_version')!r} != manifest {manifest.k8s_version!r}")

    binary = ledger.get("binary") or {}
    exp_sha = binary.get("expected_sha256")
    act_sha = binary.get("actual_sha256")
    if not binary.get("staged_verified"):
        failures.append("e2e.test binary was not verified and staged")
    if not (isinstance(exp_sha, str) and SHA256_RE.match(exp_sha) and isinstance(act_sha, str) and SHA256_RE.match(act_sha) and hmac.compare_digest(exp_sha, act_sha)):
        failures.append(f"e2e.test SHA-256 verification missing or mismatched (expected={exp_sha!r}, actual={act_sha!r})")

    wc = ledger.get("workdir_cleanup") or {}
    if not (
        wc.get("created") is True
        and wc.get("removed") is True
        and wc.get("credentials_removed") is True
        and not wc.get("errors")
    ):
        failures.append(f"private workdir / pinned kubeconfig credential removal not confirmed: {wc!r}")
    if (ledger.get("process_teardown") or {}).get("errors"):
        failures.append(f"child process-group teardown errors: {ledger['process_teardown']['errors']}")

    pb = ledger.get("protobuf_enforcement") or {}
    if pb.get("required_content_type") != PROTOBUF_CONTENT_TYPE:
        failures.append(f"protobuf required_content_type is {pb.get('required_content_type')!r}")
    if not pb.get("verified"):
        failures.append("protobuf enforcement not verified")
    if pb.get("downgrade_detected"):
        failures.append("protobuf JSON downgrade detected")
    for err in pb.get("errors") or []:
        failures.append(f"protobuf: {err}")

    cs = ledger.get("cluster_safety") or {}
    if not cs.get("opt_in_confirmed"):
        failures.append("cluster disruptive opt-in was not confirmed")
    for err in cs.get("errors") or []:
        failures.append(f"cluster_safety: {err}")

    release_gate_mode = bool(ledger.get("release_gate_mode"))
    required_runs = ledger.get("required_runs")
    if not is_strict_int(required_runs) or required_runs < 1:
        failures.append(f"invalid required_runs: {required_runs!r}")
        required_runs = manifest.required_runs
    if release_gate_mode and required_runs < manifest.required_runs:
        failures.append(
            f"release-gate mode requires >= {manifest.required_runs} consecutive runs, got {required_runs}"
        )

    runs = ledger.get("runs")
    if not isinstance(runs, list):
        failures.append("ledger runs is not a list")
        runs = []

    if len(runs) < required_runs:
        failures.append(f"completed {len(runs)} run(s), require {required_runs} consecutive runs")
    if ledger.get("completed_runs") != len(runs):
        failures.append(f"completed_runs ({ledger.get('completed_runs')}) != len(runs) ({len(runs)})")

    expected_focus_ids = [f.id for f in manifest.focuses]
    focus_by_id = {f.id: f for f in manifest.focuses}

    selection = ledger.get("focus_selection")
    if not isinstance(selection, dict):
        failures.append("ledger focus_selection (e2e.test --list-tests proof) is missing")
        selection = {}
    selected_by_focus: dict[str, set[str]] = {}
    for fid in expected_focus_ids:
        sel = selection.get(fid)
        spec = focus_by_id[fid]
        if not isinstance(sel, list) or len(sel) < spec.min_passed:
            failures.append(
                f"focus {fid!r}: e2e.test --list-tests selection {len(sel) if isinstance(sel, list) else sel!r} "
                f"< min_passed={spec.min_passed}"
            )
            selected_by_focus[fid] = set()
        else:
            selected_by_focus[fid] = {str(s) for s in sel}

    consecutive_passed = 0
    prev_passed_by_focus: dict[str, set[str]] | None = None
    monotonic_ok = True
    regression_errors: list[str] = []

    for idx, run in enumerate(runs, 1):
        if not isinstance(run, dict):
            failures.append(f"run[{idx}] is not an object")
            continue
        run_ok = True
        if run.get("run_index") != idx:
            failures.append(f"run[{idx}] has unexpected run_index={run.get('run_index')!r}")
            run_ok = False
        pre_health = run.get("pre_run_health") if isinstance(run.get("pre_run_health"), dict) else {}
        if pre_health.get("healthy") is not True:
            failures.append(f"run {idx}: pre-run cluster health failed: {pre_health.get('errors')}")
            run_ok = False
        post_health = run.get("post_run_recovery") if isinstance(run.get("post_run_recovery"), dict) else {}
        if post_health.get("healthy") is not True:
            failures.append(f"run {idx}: post-run cluster recovery failed: {post_health.get('errors')}")
            run_ok = False

        run_focuses = run.get("focuses")
        if not isinstance(run_focuses, dict):
            failures.append(f"run {idx}: focuses is not an object")
            run_ok = False
            run_focuses = {}

        actual_ids = sorted(run_focuses.keys())
        want_ids = sorted(expected_focus_ids)
        missing_fids = sorted(set(want_ids) - set(actual_ids))
        extra_fids = sorted(set(actual_ids) - set(want_ids))
        if missing_fids:
            failures.append(f"run {idx}: missing required focuses: {missing_fids}")
            run_ok = False
        if extra_fids:
            failures.append(f"run {idx}: unexpected extra focuses: {extra_fids}")
            run_ok = False

        cur_passed_by_focus: dict[str, set[str]] = {}
        for fid in expected_focus_ids:
            fres = run_focuses.get(fid)
            if not isinstance(fres, dict):
                # Missing, null, or non-object evidence for an expected focus can
                # never be skipped: the run does not count.
                if fid in run_focuses:
                    failures.append(f"run {idx} focus {fid!r}: evidence is {type(fres).__name__}, not an object")
                cur_passed_by_focus[fid] = set()
                run_ok = False
                continue
            spec = focus_by_id[fid]
            evidence_problems = focus_evidence_problems(fres, fid)
            if evidence_problems:
                failures.append(f"run {idx} focus {fid!r}: incomplete evidence: {evidence_problems}")
                run_ok = False
            if fres.get("verdict") != "PASS":
                failures.append(f"run {idx} focus {fid!r}: verdict={fres.get('verdict')!r}, errors={fres.get('errors')}")
                run_ok = False
            if fres.get("rc") != 0 or fres.get("timed_out"):
                failures.append(f"run {idx} focus {fid!r}: rc={fres.get('rc')!r}, timed_out={fres.get('timed_out')!r}")
                run_ok = False
            if not fres.get("protobuf_verified") or fres.get("protobuf_downgrade_detected"):
                failures.append(f"run {idx} focus {fid!r}: protobuf verification failed")
                run_ok = False
            passed_n = fres.get("passed", 0)
            failed_n = fres.get("failed", 0)
            req_skip_n = fres.get("required_skipped", 0)
            flaked_n = fres.get("flaked", 0)
            if not is_strict_int(passed_n) or passed_n < spec.min_passed:
                failures.append(f"run {idx} focus {fid!r}: passed={passed_n!r} < min_passed={spec.min_passed}")
                run_ok = False
            if failed_n != 0:
                failures.append(f"run {idx} focus {fid!r}: failed={failed_n!r}")
                run_ok = False
            if req_skip_n != 0:
                failures.append(f"run {idx} focus {fid!r}: required_skipped={req_skip_n!r}")
                run_ok = False
            if flaked_n != 0:
                failures.append(f"run {idx} focus {fid!r}: flaked={flaked_n!r}")
                run_ok = False
            if not fres.get("junit_files"):
                failures.append(f"run {idx} focus {fid!r}: no JUnit XML files recorded")
                run_ok = False
            if fres.get("suite_properties_verified") is not True:
                failures.append(f"run {idx} focus {fid!r}: Ginkgo suite <properties> not verified (dry run / failed suite?)")
                run_ok = False

            pspecs = fres.get("passed_specs")
            if not isinstance(pspecs, list) or len(pspecs) != passed_n:
                failures.append(f"run {idx} focus {fid!r}: passed_specs list inconsistent with passed count")
                run_ok = False
                cur_passed_by_focus[fid] = set()
            else:
                cur_passed_by_focus[fid] = {str(s) for s in pspecs}
                if cur_passed_by_focus[fid] != selected_by_focus.get(fid, set()):
                    failures.append(
                        f"run {idx} focus {fid!r}: passed spec set differs from e2e.test --list-tests selection"
                    )
                    run_ok = False

        if prev_passed_by_focus is not None:
            for fid in expected_focus_ids:
                prev_set = prev_passed_by_focus.get(fid, set())
                cur_set = cur_passed_by_focus.get(fid, set())
                dropped = sorted(prev_set - cur_set)
                if dropped:
                    monotonic_ok = False
                    msg = f"regression between run {idx - 1} and run {idx} in focus {fid!r}: dropped passing spec(s) {dropped}"
                    regression_errors.append(msg)
                    failures.append(msg)
                    run_ok = False
        prev_passed_by_focus = cur_passed_by_focus

        if run.get("verdict") != "PASS":
            if run_ok:
                failures.append(f"run {idx}: verdict is {run.get('verdict')!r}")
            run_ok = False
        for err in run.get("errors") or []:
            failures.append(f"run {idx}: {err}")
            run_ok = False

        if run_ok:
            consecutive_passed += 1
        else:
            consecutive_passed = 0

    if consecutive_passed < required_runs:
        msg = f"only {consecutive_passed}/{required_runs} consecutive runs passed"
        regression_errors.append(msg)
        failures.append(msg)

    regression_summary = {
        "consecutive_runs_passed": consecutive_passed,
        "monotonic_pass_sets": monotonic_ok,
        "errors": regression_errors,
    }
    return failures, regression_summary


def release_credit_blockers(ledger: dict[str, Any], release_manifest: FocusManifest | None) -> list[str]:
    """Every reason this ledger may NOT earn release credit. Release credit is
    bound to the checked-in release manifest (pinned digest), ALL of its focuses
    and pass floors, its node / control-plane floors, and the full kube-system
    and cluster-RBAC recovery checks on every health probe."""
    blockers: list[str] = []
    if release_manifest is None:
        return ["checked-in release manifest could not be loaded"]
    if not hmac.compare_digest(release_manifest.sha256, RELEASE_MANIFEST_SHA256):
        blockers.append(
            f"checked-in release manifest digest {release_manifest.sha256} != pinned RELEASE_MANIFEST_SHA256"
        )
    fm = ledger.get("focus_manifest") or {}
    used_sha = fm.get("sha256")
    if not (isinstance(used_sha, str) and hmac.compare_digest(used_sha, RELEASE_MANIFEST_SHA256)):
        blockers.append(f"run used a custom/reduced focus manifest (sha256={used_sha!r}), not the release manifest")
    if not ledger.get("release_gate_mode"):
        blockers.append("run was not in release-gate mode (--allow-non-gate-runs)")

    # The executed e2e.test must be the pinned upstream binary for its platform:
    # no caller-supplied digest can ever earn release credit.
    binary = ledger.get("binary") or {}
    plat = binary.get("platform")
    pin = release_manifest.e2e_sha256_by_platform.get(plat) if isinstance(plat, str) else None
    if not (isinstance(pin, str) and SHA256_RE.match(pin)):
        blockers.append(f"no checked-in upstream {release_manifest.k8s_version} e2e.test digest for platform {plat!r}")
    else:
        for field in ("expected_sha256", "actual_sha256"):
            val = binary.get(field)
            if not (isinstance(val, str) and SHA256_RE.match(val) and hmac.compare_digest(val, pin)):
                blockers.append(
                    f"executed e2e.test {field}={val!r} is not the pinned upstream {release_manifest.k8s_version} "
                    f"{plat} digest {pin}"
                )
    if binary.get("pin_source") != "manifest":
        blockers.append(f"e2e.test pin came from {binary.get('pin_source')!r}, not the checked-in manifest")

    blockers.extend(companion_gate_blockers(ledger))

    release_failures, _ = judge_ledger(ledger, release_manifest)
    for f in release_failures:
        blockers.append(f"release manifest: {f}")
    if int(ledger.get("completed_runs") or 0) < release_manifest.required_runs:
        blockers.append(f"completed_runs < release required_runs={release_manifest.required_runs}")

    cs = ledger.get("cluster_safety") or {}
    if cs.get("server_identity") != "rustkube":
        blockers.append(f"server identity is {cs.get('server_identity')!r}, not rustkube")
    if not cs.get("multi_node_required"):
        blockers.append("multi-node HA topology was not required")

    policy = ledger.get("gate_policy") or {}
    min_nodes = policy.get("min_nodes")
    min_cp = policy.get("min_control_plane_nodes")
    if not is_strict_int(min_nodes) or min_nodes < release_manifest.required_min_nodes:
        blockers.append(f"node floor {min_nodes!r} below checked-in {release_manifest.required_min_nodes}")
    if not is_strict_int(min_cp) or min_cp < release_manifest.required_min_control_plane_nodes:
        blockers.append(
            f"control-plane floor {min_cp!r} below checked-in {release_manifest.required_min_control_plane_nodes}"
        )
    if policy.get("system_pod_check") is not True:
        blockers.append("kube-system pod recovery check was skipped (--skip-system-pod-check)")

    topo = cs.get("initial_topology") or {}
    if not is_strict_int(topo.get("node_count")) or topo.get("node_count", 0) < release_manifest.required_min_nodes:
        blockers.append(f"observed node_count {topo.get('node_count')!r} below checked-in floor")
    if (
        not is_strict_int(topo.get("control_plane_count"))
        or topo.get("control_plane_count", 0) < release_manifest.required_min_control_plane_nodes
    ):
        blockers.append(f"observed control_plane_count {topo.get('control_plane_count')!r} below checked-in floor")

    for idx, run in enumerate(ledger.get("runs") or [], 1):
        if not isinstance(run, dict):
            continue
        for key in ("pre_run_health", "post_run_recovery"):
            h = run.get(key) if isinstance(run.get(key), dict) else {}
            if h.get("topology_floors_checked") is not True:
                blockers.append(f"run {idx} {key}: HA topology floors not re-applied at this recovery boundary")
            if h.get("system_pods_checked") is not True:
                blockers.append(f"run {idx} {key}: kube-system pod recovery not checked")
            if h.get("rbac_checked") is not True:
                blockers.append(f"run {idx} {key}: cluster RBAC inventory not checked")
            if key == "post_run_recovery" and h.get("rbac_baseline_compared") is not True:
                blockers.append(f"run {idx} {key}: cluster RBAC not compared against baseline")
            if key == "post_run_recovery" and h.get("namespace_uids_compared") is not True:
                blockers.append(f"run {idx} {key}: namespace metadata.uid identities not compared against baseline")
    base_uids = cs.get("baseline_namespace_uids")
    if not (isinstance(base_uids, dict) and base_uids and all(isinstance(v, str) and v for v in base_uids.values())):
        blockers.append("baseline namespace metadata.uid identities were not recorded")
    elif cs.get("cluster_uid") != base_uids.get("kube-system"):
        blockers.append("cluster_uid is not the baseline kube-system namespace metadata.uid")
    return blockers


def seal_ledger(
    ledger: dict[str, Any],
    manifest: FocusManifest | None,
    release_manifest: FocusManifest | None = None,
) -> dict[str, Any]:
    """Finalize ledger verdict and `counts_for_gate` fail-closed."""
    existing = list(ledger.get("failures") or [])
    if manifest is not None:
        judged, reg_summary = judge_ledger(ledger, manifest)
        ledger["regression_check"] = reg_summary
        for f in judged:
            if f not in existing:
                existing.append(f)
    ledger["failures"] = existing
    passed = len(existing) == 0
    ledger["verdict"] = "PASS" if passed else "FAIL"

    if release_manifest is None:
        try:
            release_manifest = load_manifest(DEFAULT_FOCUSES_FILE, expected_sha256=RELEASE_MANIFEST_SHA256)
        except GateError:
            release_manifest = None
    blockers = release_credit_blockers(ledger, release_manifest) if passed else ["verdict is FAIL"]
    ledger["release_credit_blockers"] = blockers
    ledger["counts_for_gate"] = bool(passed and manifest is not None and not blockers)
    return ledger


class LedgerCommitError(OSError):
    """`os.replace` succeeded but the destination directory fsync failed: the
    new ledger was visible but not durable. `retracted` tells whether the
    committed name was unlinked again through the pinned parent FD (only when it
    still named the exact inode this publication created)."""

    def __init__(self, message: str, retracted: bool) -> None:
        super().__init__(message)
        self.retracted = retracted


def _fsync_dir(dir_fd: int) -> None:
    hook = _FAULT_HOOKS.get("fsync_dir")
    if hook is not None:
        hook(dir_fd)
    os.fsync(dir_fd)


def open_publication_dir(parent: pathlib.Path) -> int:
    """Pinned FD of the ledger's parent directory. Missing ancestors are created
    one component at a time relative to a pinned FD (`O_DIRECTORY|O_NOFOLLOW`
    for every created component), and each created directory AND the directory
    it was linked into are fsynced, so the whole new chain is durable before
    any ledger inside it is reported published."""
    parent = pathlib.Path(os.path.abspath(parent))
    missing: list[str] = []
    cur = parent
    while True:
        try:
            st = os.stat(cur)
        except FileNotFoundError:
            check(cur.parent != cur, f"cannot resolve any existing ancestor of {parent}")
            missing.append(cur.name)
            cur = cur.parent
            continue
        check(stat.S_ISDIR(st.st_mode), f"ledger directory ancestor {cur} is not a directory")
        break
    dir_fd = os.open(cur, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for name in reversed(missing):
            check(is_safe_dir_component(name), f"unsafe ledger directory component {name!r}")
            with contextlib.suppress(FileExistsError):
                os.mkdir(name, 0o755, dir_fd=dir_fd)
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
            try:
                _fsync_dir(child)   # the new directory itself
                _fsync_dir(dir_fd)  # its link in the (pre-existing or new) parent
            except BaseException:
                os.close(child)
                raise
            os.close(dir_fd)
            dir_fd = child
        return dir_fd
    except BaseException:
        os.close(dir_fd)
        raise


def is_safe_dir_component(name: str) -> bool:
    return bool(name) and name not in (".", "..") and "/" not in name and "\x00" not in name


def _retract_committed(dir_fd: int, name: str, ident: tuple[int, int]) -> bool:
    """Unlink `name` through the pinned parent FD iff it still names `ident`."""
    try:
        if _entry_ident(dir_fd, name) != ident:
            return False
        os.unlink(name, dir_fd=dir_fd)
    except OSError:
        return False
    with contextlib.suppress(OSError):
        _fsync_dir(dir_fd)
    return True


def write_ledger_atomic(
    path: pathlib.Path,
    ledger: dict[str, Any],
    abort_check: Callable[[], int | None] | None = None,
) -> int | None:
    """Publish `ledger` atomically: exclusive O_CREAT|O_EXCL|O_NOFOLLOW temp file
    in the (durably created, FD-pinned) destination directory, full write,
    fsync, then THE COMMIT BOUNDARY: `abort_check` (cancel latch + kernel
    `sigpending`, with cancel signals kernel-blocked by the caller) is the last
    cancellation check; nothing after it consults cancellation. Then
    `os.replace` and the pinned-dir fsync. Callers hold cancel signals blocked.

    Returns the signal number reported by `abort_check` (the temp file is then
    unlinked and the destination untouched), else None after a durable commit.
    Raises `LedgerCommitError` if the directory fsync fails after `os.replace`,
    after retracting the committed name via the pinned parent FD (only if it
    still names this publication's inode)."""
    path = pathlib.Path(os.path.abspath(path))
    payload = (json.dumps(ledger, indent=2, sort_keys=True) + "\n").encode("utf-8")
    dir_fd = open_publication_dir(path.parent)
    tmp_name: str | None = None
    try:
        for _ in range(64):
            candidate = f".{path.name}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o644,
                    dir_fd=dir_fd,
                )
            except FileExistsError:
                continue
            tmp_name = candidate
            break
        else:
            raise GateError(f"could not create a unique temporary ledger file in {path.parent}")
        try:
            _write_all(fd, payload)
            os.fsync(fd)
            tmp_st = os.fstat(fd)
        finally:
            os.close(fd)
        if abort_check is not None:
            hook = _FAULT_HOOKS.get("pre_replace")
            if hook is not None:
                hook()
            sig = abort_check()  # ---- commit boundary ----
            if sig is not None:
                return sig
            hook = _FAULT_HOOKS.get("commit_window")
            if hook is not None:
                hook()
        os.replace(tmp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
        if abort_check is not None:
            hook = _FAULT_HOOKS.get("post_replace")
            if hook is not None:
                hook()
        try:
            _fsync_dir(dir_fd)
        except OSError as exc:
            retracted = _retract_committed(dir_fd, path.name, (tmp_st.st_dev, tmp_st.st_ino))
            raise LedgerCommitError(
                f"directory fsync of {path.parent} failed after publishing {path.name} "
                f"({'retracted' if retracted else 'NOT retracted'}): {exc}",
                retracted,
            ) from exc
        if abort_check is not None:
            hook = _FAULT_HOOKS.get("post_commit")
            if hook is not None:
                hook()
        return None
    finally:
        if tmp_name is not None:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp_name, dir_fd=dir_fd)
        os.close(dir_fd)


def publish_final_ledger(
    ledger_out: pathlib.Path,
    ledger: dict[str, Any],
    reseal: Callable[[], None],
    record_interrupt: Callable[[int], None],
) -> None:
    """Final publication; the caller holds cancel signals KERNEL-BLOCKED
    throughout, so the single commit boundary inside `write_ledger_atomic` is
    authoritative:

      * A cancel signal seen at the boundary (handler latch or kernel-pending)
        unlinks the temp file, re-seals the ledger as an INTERRUPTED FAIL, and
        publishes that once (exit 128+signum).
      * A directory-fsync failure after `os.replace` retracts the committed
        ledger via the pinned parent FD and republishes FAIL (or leaves no
        ledger), never a PASS.
      * Signals arriving after the boundary (during `os.replace` / dir fsync or
        later) are consumed here, still blocked, so the committed verdict and
        the exit status always agree."""
    try:
        aborted = write_ledger_atomic(ledger_out, ledger, abort_check=take_pending_cancel_signal)
    except LedgerCommitError as exc:
        _demote_published_ledger(ledger_out, ledger, reseal, f"ledger publication not durable: {exc}")
        return
    except Exception as exc:
        _demote_published_ledger(ledger_out, ledger, reseal, f"ledger publication failed ({type(exc).__name__}): {exc}")
        return
    if aborted is not None:
        record_interrupt(aborted)
        reseal()
        try:
            write_ledger_atomic(ledger_out, ledger)
        except LedgerCommitError:
            pass  # the FAIL ledger was retracted; no PASS can remain
        except Exception as exc:
            _demote_published_ledger(ledger_out, ledger, reseal, f"interrupted ledger publication failed: {exc}")
        return
    # Durably committed: absorb any cancel signal that arrived after the boundary.
    _drain_kernel_pending_cancel_signals()


def _demote_published_ledger(
    ledger_out: pathlib.Path, ledger: dict[str, Any], reseal: Callable[[], None], reason: str
) -> None:
    """Never leave a PASS (or stale) ledger behind a failed publication: mark the
    in-memory ledger FAIL, overwrite the destination with it, and if even that
    fails, unlink the destination."""
    if reason not in ledger["failures"]:
        ledger["failures"].append(reason)
    reseal()
    try:
        write_ledger_atomic(ledger_out, ledger)
        return
    except LedgerCommitError:
        return  # retracted: no ledger (and certainly no PASS) remains
    except Exception as exc:
        log(f"could not publish FAIL ledger after publication error ({exc}); unlinking {ledger_out}")
    with contextlib.suppress(OSError):
        os.unlink(ledger_out)



# ---------------------------------------------------------------------------
# Pinned private workdir: creation and FD-relative verified removal
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class PinnedWorkdir:
    path: pathlib.Path
    name: str
    parent_fd: int
    root_fd: int
    mnt_id: int
    # Open FD of the pinned kubeconfig credential inode (set when it is created).
    cred_fd: int | None = None
    # Private empty HOME for children (kuberc / kube cache isolation).
    home: pathlib.Path | None = None


def _fd_mount_id(fd: int) -> int:
    """Mount ID of an open FD from `/proc/self/fdinfo/<fd>` (`mnt_id:`); fails
    closed (GateError) when it cannot be read."""
    try:
        with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as fh:
            text = fh.read()
    except OSError as exc:
        raise GateError(f"cannot read mount id of fd {fd}: {exc}") from None
    for line in text.splitlines():
        if line.startswith("mnt_id:"):
            try:
                return int(line.split(":", 1)[1].strip())
            except ValueError:
                break
    raise GateError(f"fdinfo of fd {fd} has no readable mnt_id")


def create_pinned_workdir(prefix: str) -> PinnedWorkdir:
    """mkdtemp a private 0700 workdir and pin BOTH its parent and itself as
    `O_DIRECTORY|O_NOFOLLOW` FDs (kept open until removal), recording its mount."""
    path = pathlib.Path(tempfile.mkdtemp(prefix=prefix))
    parent = pathlib.Path(os.path.realpath(path.parent))
    name = path.name
    parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        root_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
        try:
            st = os.fstat(root_fd)
            check(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid(), f"workdir {path} has unexpected type/owner")
            os.fchmod(root_fd, 0o700)
            mnt_id = _fd_mount_id(root_fd)
        except BaseException:
            os.close(root_fd)
            raise
    except BaseException:
        os.close(parent_fd)
        raise
    return PinnedWorkdir(path=parent / name, name=name, parent_fd=parent_fd, root_fd=root_fd, mnt_id=mnt_id)


def _same_entry(dir_fd: int, name: str, fd: int) -> bool:
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return False
    fst = os.fstat(fd)
    return stat.S_ISDIR(st.st_mode) and (st.st_dev, st.st_ino) == (fst.st_dev, fst.st_ino)


def _remove_tree_contents(dir_fd: int, mnt_id: int, where: str, depth: int) -> None:
    check(depth <= MAX_CLEANUP_DEPTH, f"refusing to remove {where}: nesting deeper than {MAX_CLEANUP_DEPTH}")
    for name in listdir_fd(dir_fd):
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if not stat.S_ISDIR(st.st_mode):
            os.unlink(name, dir_fd=dir_fd)  # symlinks are unlinked, never followed
            continue
        child_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
        try:
            cst = os.fstat(child_fd)
            check(
                (cst.st_dev, cst.st_ino) == (st.st_dev, st.st_ino),
                f"refusing to remove {where}/{name}: entry was swapped while opening it",
            )
            child_mnt = _fd_mount_id(child_fd)
            check(
                child_mnt == mnt_id,
                f"refusing to descend into {where}/{name}: it is on a different mount (mnt_id {child_mnt} != {mnt_id})",
            )
            _remove_tree_contents(child_fd, mnt_id, f"{where}/{name}", depth + 1)
            check(_same_entry(dir_fd, name, child_fd), f"refusing to rmdir {where}/{name}: entry was replaced")
            os.rmdir(name, dir_fd=dir_fd)
            check(os.fstat(child_fd).st_nlink == 0, f"{where}/{name} still linked after rmdir (st_nlink != 0)")
        finally:
            os.close(child_fd)


def _remove_pinned_credentials(wd: PinnedWorkdir) -> list[str]:
    """Destroy the pinned kubeconfig credentials, verified on the ORIGINAL inode.

    With the creation-time FD (`wd.cred_fd`): truncate that inode (the secret is
    destroyed wherever it was moved), unlink the name only if it still names
    that inode, then require `fstat(cred_fd).st_nlink == 0` -- a credential
    moved or hard-linked out of the workdir keeps a link and is reported, never
    credited. Without one (never created by this run), any entry at the name is
    opened nonblocking/no-follow, checked regular, unlinked, and verified."""
    errors: list[str] = []
    if wd.cred_fd is not None:
        fd = wd.cred_fd
        wd.cred_fd = None
        try:
            st = os.fstat(fd)
            ident = (st.st_dev, st.st_ino)
            try:
                os.ftruncate(fd, 0)
                os.fsync(fd)
            except OSError as exc:
                errors.append(f"pinned kubeconfig credential inode could not be truncated: {exc}")
            if _entry_ident(wd.root_fd, PINNED_KUBECONFIG_NAME) == ident:
                os.unlink(PINNED_KUBECONFIG_NAME, dir_fd=wd.root_fd)
            nlink = os.fstat(fd).st_nlink
            if nlink != 0:
                errors.append(
                    f"pinned kubeconfig credential inode {ident} still has {nlink} link(s) outside the workdir "
                    "(moved or hard-linked away); credentials not verifiably removed"
                )
        except OSError as exc:
            errors.append(f"pinned kubeconfig credential removal failed: {exc}")
        finally:
            os.close(fd)
        return errors
    if _entry_ident(wd.root_fd, PINNED_KUBECONFIG_NAME) is None:
        return errors  # never materialized
    try:
        fd, _ = open_regular_nonblocking(PINNED_KUBECONFIG_NAME, "pinned kubeconfig", dir_fd=wd.root_fd)
    except GateError as exc:
        return [str(exc)]
    try:
        os.unlink(PINNED_KUBECONFIG_NAME, dir_fd=wd.root_fd)
        if os.fstat(fd).st_nlink != 0:
            errors.append("pinned kubeconfig still linked after unlink")
    except OSError as exc:
        errors.append(f"pinned kubeconfig credential removal failed: {exc}")
    finally:
        os.close(fd)
    return errors


def remove_pinned_workdir(wd: PinnedWorkdir) -> dict[str, Any]:
    """Remove the workdir strictly through its pinned FDs: unlink the pinned
    kubeconfig credentials (verified `st_nlink == 0`), recursively unlink/rmdir
    via `dir_fd` without following symlinks or crossing mounts, rmdir the root
    via the pinned parent only if the name still names the pinned root, and
    verify the root's `st_nlink == 0`. Errors are reported, never suppressed.
    Both FDs are closed on return."""
    result: dict[str, Any] = {
        "created": True,
        "path": str(wd.path),
        "removed": False,
        "credentials_removed": False,
        "errors": [],
    }
    try:
        cred_errors = _remove_pinned_credentials(wd)
        if cred_errors:
            result["errors"].extend(cred_errors)
        else:
            result["credentials_removed"] = True
        check(_fd_mount_id(wd.root_fd) == wd.mnt_id, f"workdir {wd.path} mount changed since creation")
        _remove_tree_contents(wd.root_fd, wd.mnt_id, str(wd.path), 0)
        check(_same_entry(wd.parent_fd, wd.name, wd.root_fd), f"refusing to rmdir {wd.path}: name no longer names the pinned workdir")
        os.rmdir(wd.name, dir_fd=wd.parent_fd)
        check(os.fstat(wd.root_fd).st_nlink == 0, f"workdir {wd.path} still linked after rmdir (st_nlink != 0)")
        result["removed"] = True
    except Exception as exc:
        result["errors"].append(f"workdir cleanup failed ({type(exc).__name__}): {exc}")
    finally:
        for fd in (wd.root_fd, wd.parent_fd):
            try:
                os.close(fd)
            except OSError as exc:
                result["errors"].append(f"closing pinned workdir fd failed: {exc}")
    return result


# ---------------------------------------------------------------------------
# Gate orchestration
# ---------------------------------------------------------------------------


def _focus_fail_result(focus: FocusSpec, errors: list[str], pb_downgrade: bool) -> dict[str, Any]:
    return {
        "focus_id": focus.id,
        "category": focus.category,
        "ginkgo_focus": focus.ginkgo_focus,
        "min_passed": focus.min_passed,
        "verdict": "FAIL",
        "rc": None,
        "timed_out": False,
        "duration_s": 0.0,
        "passed": 0,
        "failed": 0,
        "required_skipped": 0,
        "unfocused_skipped": 0,
        "flaked": 0,
        "passed_specs": [],
        "failed_specs": [],
        "required_skipped_specs": [],
        "flaked_specs": [],
        "junit_files": [],
        "suite_properties_verified": False,
        "protobuf_verified": not pb_downgrade,
        "protobuf_downgrade_detected": pb_downgrade,
        "errors": errors,
    }


def _new_ledger(args: argparse.Namespace, release_gate_mode: bool, multi_node_required: bool) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "gate": GATE,
        "ledger_section": LEDGER_SECTION,
        "k8s_version": None,
        "verdict": "FAIL",
        "counts_for_gate": False,
        "release_gate_mode": release_gate_mode,
        "required_runs": args.runs,
        "completed_runs": 0,
        "interrupted": None,
        "binary": {
            "name": "e2e.test",
            "platform": host_platform(),
            "pin_source": None,
            "expected_sha256": None,
            "actual_sha256": None,
            "staged_verified": False,
        },
        "focus_manifest": {
            "path": str(args.focuses),
            "sha256": None,
            "focus_ids": [],
            "is_release_manifest": False,
        },
        "focus_selection": {},
        "upstream_spec_count": 0,
        "gate_policy": {
            "min_nodes": None,
            "min_control_plane_nodes": None,
            "min_worker_nodes": None,
            "system_pod_check": not bool(args.skip_system_pod_check),
            "multi_node_required": multi_node_required,
            "provider": args.provider,
        },
        "protobuf_enforcement": {
            "required_content_type": PROTOBUF_CONTENT_TYPE,
            "verified": False,
            "flag": f"--kube-api-content-type={PROTOBUF_CONTENT_TYPE}",
            "downgrade_detected": False,
            "errors": [],
        },
        "cluster_safety": {
            "context": None,
            "cluster": None,
            "server": None,
            "opt_in_confirmed": False,
            "kubeconfig_pinned": False,
            "server_identity": None,
            "server_version": None,
            "multi_node_required": multi_node_required,
            "initial_topology": None,
            "cluster_uid": None,
            "baseline_namespaces": [],
            "baseline_namespace_uids": {},
            "baseline_rbac_counts": {},
            "errors": [],
        },
        "fault_coverage": copy.deepcopy(REQUIRED_FAULT_COVERAGE),
        "deployed_build": None,
        "companion_gates": {"mode": None},
        "gate_exclusions": [],
        "runs": [],
        "regression_check": {
            "consecutive_runs_passed": 0,
            "monotonic_pass_sets": False,
            "errors": [],
        },
        "process_teardown": {"errors": []},
        "workdir_cleanup": {"created": False, "removed": False, "credentials_removed": False, "errors": []},
        "release_credit_blockers": [],
        "failures": [],
    }


def _companion_preflight(
    args: argparse.Namespace, release_gate_mode: bool
) -> tuple[str, dict[str, tuple[pathlib.Path, dict[str, Any], str]]]:
    """Resolve companion-gate evidence mode BEFORE touching any cluster:
    "pending" (both reports loaded and schema-valid; provenance checked once the
    cluster identity is known) or "excluded" (diagnostic only, never counts)."""
    paths = {key: getattr(args, spec["cli_flag"][2:].replace("-", "_")) for key, spec in COMPANION_GATES.items()}
    given = {k: v for k, v in paths.items() if v}
    if args.no_companion_gates:
        check(not given, "--no-companion-gates conflicts with --ha-chaos-report / --crash-powerloss-report")
        return "excluded", {}
    if not given:
        check(
            not release_gate_mode,
            "release-gate mode requires --ha-chaos-report and --crash-powerloss-report companion evidence "
            "(node partition, converged component restart, and reboot/crash recovery are not attainable from "
            "upstream e2e.test); --no-companion-gates is diagnostic only and never counts",
        )
        return "excluded", {}
    missing = [COMPANION_GATES[k]["cli_flag"] for k in COMPANION_GATES if k not in given]
    check(not missing, f"companion evidence is all-or-nothing: missing {missing}")
    check(
        bool(args.rustkube_bin),
        "companion evidence requires --rustkube-bin (the deployed RustKube server binary, hashed by this "
        "harness): the reports are bound to the deployed build by its digest, never just to each other",
    )
    loaded: dict[str, tuple[pathlib.Path, dict[str, Any], str]] = {}
    for key, raw_path in given.items():
        path = pathlib.Path(raw_path)
        doc, raw_sha = load_companion_report(path, key)
        loaded[key] = (path, doc, raw_sha)
    return "pending", loaded


def resolve_deployed_build(args: argparse.Namespace) -> dict[str, Any] | None:
    """Hash the deployed RustKube binary (`--rustkube-bin`) BEFORE any cluster
    contact; an optional `--rustkube-sha256` may only restate that digest. With
    `--server-pid`, the live server process's `/proc/<pid>/exe` is hashed here
    too (phase "preflight") and must already be that exact build."""
    if not args.rustkube_bin:
        check(args.rustkube_sha256 is None, "--rustkube-sha256 requires --rustkube-bin (the digest is computed, never trusted)")
        check(args.server_pid is None, "--server-pid requires --rustkube-bin (the running executable is compared to it)")
        return None
    info = hash_deployed_binary(pathlib.Path(args.rustkube_bin))
    if args.rustkube_sha256 is not None:
        claimed = args.rustkube_sha256.strip().lower()
        check(bool(SHA256_RE.match(claimed)), f"--rustkube-sha256 is not 64-hex: {args.rustkube_sha256!r}")
        check(
            hmac.compare_digest(claimed, info["sha256"]),
            f"--rustkube-sha256 {claimed} disagrees with the hashed --rustkube-bin {info['sha256']}",
        )
    deployed: dict[str, Any] = {
        "source": "rustkube-bin",
        "path": info["path"],
        "sha256": info["sha256"],
        "size_bytes": info["size_bytes"],
        "dev_ino": info["dev_ino"],
        "live_git_version": None,
        "embeds_live_git_version": None,
        # Build-specific proof that the RUNNING server is this exact build.
        # Embedding the generic gitVersion above is necessary but never
        # sufficient: every rustkube-server-single build reports "v1.37.3".
        "binding_paths": [],
        "build_binding_verified": False,
        "live_build_id": None,
        "embeds_live_build_id": None,
        "post_run_build_id": None,
        "server_pid": args.server_pid,
        "server_exe_verified": False,
        "server_exe_checks": [],
        # Path B endpoint binding (see `verify_server_endpoint`).
        "server_endpoint": None,
        "server_endpoint_bound": False,
        "server_endpoint_checks": [],
    }
    if args.server_pid is not None:
        verify_server_exe(deployed, "preflight")
    return deployed


def bind_deployed_build_to_live_server(
    args: argparse.Namespace, deployed_build: dict[str, Any], live_sv: dict[str, Any], release_gate_mode: bool
) -> None:
    """Bind the hashed `--rustkube-bin` to the RUNNING API server, right after
    `/version`, by at least one build-specific path:

    * Path A (`version-build-id`): `/version` reports a real build id (full git
      commit or sha256 digest, see `live_build_id`) and `--rustkube-bin`
      embeds exactly it (re-checked against `/version` after the run).
    * Path B (`server-pid`): `/proc/<--server-pid>/exe` hashes to the
      `--rustkube-bin` digest at preflight, before and after `/version`, and
      after the run, with an unchanged process start time and exe inode, and
      at each of those phases that PID owns the (only) TCP LISTEN socket of
      the pinned kubeconfig's local API endpoint (`verify_server_endpoint`).

    Positive mismatches (a reported build id the binary lacks, a running exe
    with another digest) fail the gate. With neither path available the build
    stays unbound: refused in release-gate mode, and never release credit."""
    live_git_version = str(live_sv.get("gitVersion"))
    build_id = live_build_id(live_sv)
    needles = {"git_version": live_git_version.encode("utf-8")}
    if build_id is not None:
        needles["build_id"] = build_id.encode("utf-8")
    rehash = hash_deployed_binary(pathlib.Path(args.rustkube_bin), needles=needles)
    check(
        hmac.compare_digest(rehash["sha256"], deployed_build["sha256"]),
        f"--rustkube-bin changed during the run ({deployed_build['sha256']} -> {rehash['sha256']})",
    )
    deployed_build["live_git_version"] = live_git_version
    deployed_build["embeds_live_git_version"] = bool(rehash["embeds"].get("git_version"))
    check(
        deployed_build["embeds_live_git_version"],
        f"--rustkube-bin {args.rustkube_bin} does not embed the live server gitVersion {live_git_version!r}: "
        "it is not the deployed build",
    )
    paths: list[str] = []
    if build_id is not None:
        deployed_build["live_build_id"] = build_id
        deployed_build["embeds_live_build_id"] = bool(rehash["embeds"].get("build_id"))
        check(
            deployed_build["embeds_live_build_id"],
            f"--rustkube-bin {args.rustkube_bin} (sha256 {deployed_build['sha256']}) does not embed the live "
            f"server's build-specific id {build_id!r}: the running server is a different build",
        )
        paths.append("version-build-id")
    if args.server_pid is not None:
        verify_server_exe(deployed_build, "post-version")
        verify_server_endpoint(deployed_build, "post-version")
        deployed_build["server_endpoint_bound"] = True
        paths.append("server-pid")
    deployed_build["binding_paths"] = paths
    if not paths:
        msg = (
            f"the live server /version is not build-specific (gitVersion={live_git_version!r}, "
            f"gitCommit={live_sv.get('gitCommit')!r}) and no --server-pid was given: nothing binds the running "
            f"server to --rustkube-bin {deployed_build['sha256']} (a generic gitVersion string is embedded in every "
            "build), so release credit is denied"
        )
        check(not release_gate_mode, f"release-gate mode: {msg}")
        log(f"WARNING: {msg}")


def reverify_deployed_build_post_run(
    args: argparse.Namespace, deployed_build: dict[str, Any], pinned_kc: pathlib.Path, effective_ctx: str
) -> None:
    """After every run: `--rustkube-bin` is unchanged, and every binding path
    recorded after `/version` still holds for the live server."""
    paths = list(deployed_build.get("binding_paths") or [])
    if not paths:
        return
    rehash = hash_deployed_binary(pathlib.Path(args.rustkube_bin))
    check(
        hmac.compare_digest(rehash["sha256"], deployed_build["sha256"]),
        f"--rustkube-bin changed during the run ({deployed_build['sha256']} -> {rehash['sha256']})",
    )
    if "server-pid" in paths:
        verify_server_exe(deployed_build, "post-run")
        verify_server_endpoint(deployed_build, "post-run")
        deployed_build["server_exe_verified"] = True
    if "version-build-id" in paths:
        ver_doc = kubectl_json(args.kubectl, pinned_kc, effective_ctx, ["version", "-o", "json"], "post-run kubectl version")
        sv = ver_doc.get("serverVersion") if isinstance(ver_doc, dict) else None
        post_id = live_build_id(sv)
        deployed_build["post_run_build_id"] = post_id
        check(
            post_id is not None and post_id == deployed_build["live_build_id"],
            f"live server build id changed during the run ({deployed_build['live_build_id']!r} -> {post_id!r})",
        )
    deployed_build["build_binding_verified"] = True


def execute_gate(args: argparse.Namespace, keep_signals_blocked: bool = False) -> tuple[int, dict[str, Any]]:
    """Run the gate. Never returns without publishing a final ledger to
    `--ledger-out`: an in-progress FAIL ledger replaces any previous ledger
    before any work starts, and every GateError, OS/subprocess error, unexpected
    exception, or SIGTERM/SIGINT/SIGHUP produces a final atomic FAIL ledger.

    Cancellation is checkpoint-driven (`check_cancel`). After the work phase,
    with cancel signals BLOCKED: every still-registered child group is swept,
    the pinned workdir is removed and verified, then the ledger is sealed and
    published (`publish_final_ledger`). The returned exit code always matches
    the committed ledger; `keep_signals_blocked` (CLI) keeps cancel signals
    blocked until process exit so no post-commit signal can alter it."""
    release_gate_mode = not bool(args.allow_non_gate_runs)
    multi_node_required = bool(args.require_multi_node)
    ledger = _new_ledger(args, release_gate_mode, multi_node_required)
    ledger_out = pathlib.Path(args.ledger_out) if args.ledger_out else None

    manifest: FocusManifest | None = None
    release_manifest: FocusManifest | None = None
    workdir: PinnedWorkdir | None = None
    interrupted_signum: int | None = None

    def record_interrupt(signum: int, message: str | None = None) -> None:
        nonlocal interrupted_signum
        if interrupted_signum is None:
            interrupted_signum = signum
            ledger["interrupted"] = GateInterrupted(signum).signame
        msg = message or GateInterrupted(signum).args[0]
        if msg not in ledger["failures"]:
            ledger["failures"].append(msg)

    def reseal() -> None:
        seal_ledger(ledger, manifest, release_manifest)

    TEARDOWN_FAILURES.clear()
    CHILD_HOME["path"] = None
    with cancel_handlers_installed(keep_blocked_on_exit=keep_signals_blocked):
        try:
            ensure_child_wait_status_preserved()
            if ledger_out is not None:
                provisional = copy.deepcopy(ledger)
                provisional["failures"] = ["gate run in progress (or terminated before publishing its final ledger)"]
                with cancel_signals_deferred():
                    write_ledger_atomic(ledger_out, provisional)
            check_cancel()

            # Release-gate mode authenticates the manifest bytes against
            # RELEASE_MANIFEST_SHA256 at load time, before ANY pin, regex,
            # floor, or path in it is used (and before anything is staged or run).
            manifest = load_manifest(
                pathlib.Path(args.focuses),
                expected_sha256=RELEASE_MANIFEST_SHA256 if release_gate_mode else None,
            )
            ledger["k8s_version"] = manifest.k8s_version
            ledger["focus_manifest"] = {
                "path": str(args.focuses),
                "sha256": manifest.sha256,
                "focus_ids": [f.id for f in manifest.focuses],
                "is_release_manifest": hmac.compare_digest(manifest.sha256, RELEASE_MANIFEST_SHA256),
            }
            release_manifest = load_manifest(DEFAULT_FOCUSES_FILE, expected_sha256=RELEASE_MANIFEST_SHA256)

            # Enforce 3-consecutive-run rule fail-closed in release-gate mode.
            check(is_strict_int(args.runs) and args.runs >= 1, f"--runs must be >= 1, got {args.runs!r}")
            if release_gate_mode:
                floor_runs = max(manifest.required_runs, release_manifest.required_runs)
                check(args.runs >= floor_runs, f"release-gate mode requires --runs >= {floor_runs}, got {args.runs}")

            # Validate CLI extra e2e args early (before touching any cluster or binary).
            validate_extra_e2e_args(args.extra_e2e_arg or [])

            # Topology floors and recovery-check policy: the checked-in floors are
            # mandatory in release-gate mode and recorded for the release-credit judge.
            floor_nodes = max(manifest.required_min_nodes, release_manifest.required_min_nodes)
            floor_cp = max(
                manifest.required_min_control_plane_nodes, release_manifest.required_min_control_plane_nodes
            )
            min_nodes = args.min_nodes if args.min_nodes is not None else floor_nodes
            min_cp = args.min_control_plane_nodes if args.min_control_plane_nodes is not None else floor_cp
            min_workers = args.min_worker_nodes if args.min_worker_nodes is not None else 0
            check(is_strict_int(min_nodes) and min_nodes >= 1, f"--min-nodes must be >= 1, got {min_nodes!r}")
            check(is_strict_int(min_cp) and min_cp >= 0, f"--min-control-plane-nodes must be >= 0, got {min_cp!r}")
            ledger["gate_policy"].update(
                {"min_nodes": min_nodes, "min_control_plane_nodes": min_cp, "min_worker_nodes": min_workers}
            )
            if release_gate_mode:
                check(
                    min_nodes >= floor_nodes,
                    f"--min-nodes ({min_nodes}) cannot be below the checked-in floor ({floor_nodes}) in release-gate mode",
                )
                check(
                    min_cp >= floor_cp,
                    f"--min-control-plane-nodes ({min_cp}) cannot be below the checked-in floor ({floor_cp}) "
                    "in release-gate mode",
                )
                check(
                    not args.skip_system_pod_check,
                    "--skip-system-pod-check is refused in release-gate mode (only with --allow-non-gate-runs, "
                    "which never counts for the gate)",
                )

            # Companion-gate evidence (partition / component restart / reboot):
            # loaded and schema-checked before any cluster contact.
            companion_mode, companion_loaded = _companion_preflight(args, release_gate_mode)
            deployed_build = resolve_deployed_build(args)
            if deployed_build is not None:
                ledger["deployed_build"] = deployed_build
            if companion_mode == "excluded":
                ledger["companion_gates"] = {"mode": "excluded"}
                ledger["gate_exclusions"] = [
                    f"{ev} ({cat})" for cat, evs in REQUIRED_FAULT_COVERAGE.items() for ev in evs
                ]

            # Validate kubeconfig & live/homelab cluster safety BEFORE any kubectl call.
            check(bool(args.kubeconfig), "--kubeconfig is required")
            kubeconfig_path = pathlib.Path(args.kubeconfig)
            check(kubeconfig_path.is_file(), f"kubeconfig not found: {kubeconfig_path}")
            kc_bytes = read_regular_file_bounded(kubeconfig_path, MAX_KUBECONFIG_BYTES, "kubeconfig")
            try:
                kc_text = kc_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise GateError(f"kubeconfig is not UTF-8 ({exc})") from None
            reject_forbidden_source_kubeconfig_keys(kc_text)
            kc_info = inspect_kubeconfig_raw(kc_text, requested_context=args.context)
            effective_ctx = kc_info["context"]
            ledger["cluster_safety"]["context"] = kc_info["context"]
            ledger["cluster_safety"]["cluster"] = kc_info["cluster"]
            ledger["cluster_safety"]["server"] = kc_info["server"]

            safety_errors = check_cluster_safety(
                kc_info=kc_info,
                allow_disruptive_cluster=bool(args.allow_disruptive_cluster),
                confirm_context=args.confirm_context,
                extra_forbidden_host_patterns=args.forbid_host_pattern or [],
            )
            if safety_errors:
                ledger["cluster_safety"]["errors"] = safety_errors
                raise GateError("; ".join(safety_errors))
            ledger["cluster_safety"]["opt_in_confirmed"] = True
            # Path B: the hashed --server-pid must own the kubeconfig endpoint's
            # LISTEN socket, checked before any kubectl / e2e.test child runs.
            if deployed_build is not None and args.server_pid is not None:
                deployed_build["server_endpoint"] = resolve_kubeconfig_endpoint(kc_info["server"])
                verify_server_endpoint(deployed_build, "preflight")

            # Check kubeconfig and inherited environment for protobuf downgrade BEFORE running anything.
            pre_pb_errors = verify_protobuf_invocation(
                argv=[
                    "e2e.test",
                    f"--kube-api-content-type={PROTOBUF_CONTENT_TYPE}",
                    "--ginkgo.flake-attempts=1",
                ],
                env=dict(os.environ),
                kubeconfig_content_types=kc_info.get("content_type_settings"),
            )
            if pre_pb_errors:
                ledger["protobuf_enforcement"]["errors"] = pre_pb_errors
                ledger["protobuf_enforcement"]["downgrade_detected"] = True
                raise GateError("; ".join(pre_pb_errors))

            # Verify e2e.test binary SHA-256 and stage into private 0700 directory.
            # Release-gate mode accepts ONLY the checked-in upstream digest.
            check(bool(args.e2e_bin), "--e2e-bin is required")
            plat = host_platform()
            expected_sha, pin_source = resolve_expected_e2e_sha256(
                manifest=release_manifest if release_gate_mode else manifest,
                cli_sha256=args.e2e_sha256,
                cli_sha256_file=pathlib.Path(args.e2e_sha256_file) if args.e2e_sha256_file else None,
                plat=plat,
                release_gate_mode=release_gate_mode,
            )
            ledger["binary"].update({"platform": plat, "pin_source": pin_source, "expected_sha256": expected_sha})

            with cancel_signals_deferred():
                workdir = create_pinned_workdir("rk-e2e-disruptive-")
                os.mkdir("home", 0o700, dir_fd=workdir.root_fd)
                workdir.home = workdir.path / "home"
                CHILD_HOME["path"] = str(workdir.home)
            work_root = workdir.path
            work_root_fd = workdir.root_fd
            hook = _FAULT_HOOKS.get("after_workdir")
            if hook is not None:
                hook(workdir)
            check_cancel()
            staged_e2e, bin_meta = stage_verified_e2e_binary(
                e2e_bin=pathlib.Path(args.e2e_bin),
                expected_sha256=expected_sha,
                stage_dir=work_root / "stage",
            )
            ledger["binary"].update(bin_meta)
            if release_gate_mode:
                release_pin = release_manifest.e2e_sha256_by_platform.get(plat)
                check(
                    isinstance(release_pin, str) and hmac.compare_digest(bin_meta["actual_sha256"], release_pin),
                    f"staged e2e.test {bin_meta['actual_sha256']} is not the pinned upstream {plat} digest; refusing to execute it",
                )
            check_cancel()

            # Upstream selection proof: the staged binary's own --list-tests must
            # give every focus >= min_passed tagged specs before anything disruptive runs.
            list_res = run_cmd([str(staged_e2e), "--list-tests"], clean_kube_env(), timeout=LIST_TESTS_TIMEOUT_S)
            check(cmd_ok(list_res), f"e2e.test --list-tests failed: {describe_cmd(list_res)}")
            listed = parse_list_tests_output(list_res["stdout"])
            selection, selection_errors = verify_focus_selection(manifest, listed)
            ledger["upstream_spec_count"] = len(set(listed))
            ledger["focus_selection"] = selection
            check(not selection_errors, "; ".join(selection_errors))

            # Pin ONE validated single-context kubeconfig snapshot (0600) in the
            # private run dir; every later child uses it plus --context=effective_ctx.
            pinned_kc, pinned_info = pin_kubeconfig_snapshot(
                kubectl_bin=args.kubectl,
                source_path=kubeconfig_path,
                source_bytes=kc_bytes,
                effective_ctx=effective_ctx,
                preflight_info=kc_info,
                work_root=work_root,
                work_root_fd=work_root_fd,
                allow_disruptive_cluster=bool(args.allow_disruptive_cluster),
                confirm_context=args.confirm_context,
                extra_forbidden_host_patterns=args.forbid_host_pattern or [],
                workdir=workdir,
            )
            hook = _FAULT_HOOKS.get("after_pin")
            if hook is not None:
                hook(workdir)
            pinned_pb_errors = verify_protobuf_invocation(
                argv=["e2e.test", f"--kube-api-content-type={PROTOBUF_CONTENT_TYPE}", "--ginkgo.flake-attempts=1"],
                env={},
                kubeconfig_content_types=pinned_info.get("content_type_settings"),
            )
            if pinned_pb_errors:
                ledger["protobuf_enforcement"]["errors"] = pinned_pb_errors
                ledger["protobuf_enforcement"]["downgrade_detected"] = True
                raise GateError("; ".join(pinned_pb_errors))
            ledger["cluster_safety"]["kubeconfig_pinned"] = True

            # Verify server identity & initial multi-node HA topology.
            if deployed_build is not None and args.server_pid is not None:
                verify_server_exe(deployed_build, "pre-version")
                check(
                    pinned_info["server"] == deployed_build["server_endpoint"]["url"],
                    f"pinned kubeconfig server {pinned_info['server']!r} is not the verified --server-pid endpoint",
                )
                verify_server_endpoint(deployed_build, "pre-version")
            ver_doc = kubectl_json(args.kubectl, pinned_kc, effective_ctx, ["version", "-o", "json"], "kubectl version")
            server_info = verify_server_identity(ver_doc, manifest, allow_control=bool(args.allow_control))
            ledger["cluster_safety"]["server_identity"] = server_info["identity"]
            ledger["cluster_safety"]["server_version"] = server_info["serverVersion"]
            live_sv = server_info["serverVersion"] or {}
            live_git_version = live_sv.get("gitVersion")

            # Bind the deployed build to the RUNNING server: re-hash --rustkube-bin
            # (unchanged since preflight; it must embed the live gitVersion, a
            # necessary-but-insufficient check) and require build-specific proof
            # (`bind_deployed_build_to_live_server`).
            if deployed_build is not None:
                check(isinstance(live_git_version, str) and bool(live_git_version), "live server reports no gitVersion")
                bind_deployed_build_to_live_server(args, deployed_build, live_sv, release_gate_mode)
            # Bind the producer-native companion reports to the trusted deployed
            # build digest and the live server identity.
            if companion_mode == "pending":
                check(deployed_build is not None, "companion evidence requires the hashed --rustkube-bin deployed build")
                expected_target = {
                    "deployed_sha256": deployed_build["sha256"],
                    "server_git_version": live_git_version,
                    "server_git_commit": live_sv.get("gitCommit"),
                    "server_platform": live_sv.get("platform"),
                }
                comp_errors: list[str] = []
                comp_entries: dict[str, Any] = {}
                for key, (path, doc, raw_sha) in companion_loaded.items():
                    comp_errors.extend(validate_companion_report(doc, key, expected_target))
                    comp_entries[key] = {
                        "gate": COMPANION_GATES[key]["gate"],
                        "path": str(path),
                        "report_sha256": raw_sha,
                        "report_canonical_sha256": _canonical_digest(doc),
                        "report": doc,
                    }
                check(not comp_errors, "; ".join(comp_errors))
                ledger["companion_gates"] = {
                    "mode": "verified",
                    "rustkube_binary_sha256": deployed_build["sha256"],
                    **comp_entries,
                }
                ledger["gate_exclusions"] = []

            # The configured HA topology floors are re-applied at EVERY recovery boundary.
            topology_floors = {
                "require_multi_node": multi_node_required,
                "min_nodes": min_nodes,
                "min_control_plane_nodes": min_cp,
                "min_worker_nodes": min_workers,
            }
            check_system_pods = not bool(args.skip_system_pod_check)
            initial_health = wait_for_cluster_health(
                kubectl_bin=args.kubectl,
                kubeconfig=pinned_kc,
                context=effective_ctx,
                expected_node_names=None,
                baseline_namespace_uids=None,
                timeout_s=args.recovery_timeout_s,
                poll_interval_s=args.recovery_poll_interval_s,
                check_system_pods=check_system_pods,
                topology_floors=topology_floors,
            )
            initial_topology = initial_health.get("topology") or {}
            ledger["cluster_safety"]["initial_topology"] = initial_topology
            topo_errors = judge_topology(
                topology=initial_topology,
                require_multi_node=multi_node_required,
                min_nodes=min_nodes,
                min_control_plane_nodes=min_cp,
                min_worker_nodes=min_workers,
            )
            if not initial_health["healthy"]:
                topo_errors.extend(initial_health["errors"])
            if not initial_health.get("rbac_checked"):
                topo_errors.append("could not inventory baseline ClusterRole/ClusterRoleBinding sets")
            baseline_namespace_uids: dict[str, str] = dict(initial_health.get("namespace_uids") or {})
            missing_uids = sorted(n for n, u in baseline_namespace_uids.items() if not u)
            if missing_uids:
                topo_errors.append(f"pre-existing namespaces without metadata.uid (identity unverifiable): {missing_uids}")
            if not baseline_namespace_uids.get("kube-system"):
                topo_errors.append("kube-system namespace metadata.uid (cluster identity) is missing")
            if topo_errors:
                ledger["cluster_safety"]["errors"] = topo_errors
                raise GateError("; ".join(topo_errors))

            expected_node_names = {n["name"] for n in initial_topology["nodes"]}
            baseline_rbac: dict[str, dict[str, str]] = initial_health.get("cluster_rbac") or {}
            cluster_uid = baseline_namespace_uids["kube-system"]
            ledger["cluster_safety"]["cluster_uid"] = cluster_uid
            ledger["cluster_safety"]["baseline_namespaces"] = sorted(baseline_namespace_uids)
            ledger["cluster_safety"]["baseline_namespace_uids"] = dict(sorted(baseline_namespace_uids.items()))
            ledger["cluster_safety"]["baseline_rbac_counts"] = {k: len(v) for k, v in baseline_rbac.items()}
            observed_node_count = int(initial_topology["node_count"])

            # Execute N consecutive runs sequentially.
            all_pb_verified = True
            any_pb_downgrade = False
            pb_errors_accum: list[str] = []

            for run_idx in range(1, args.runs + 1):
                check_cancel()
                log(f"starting consecutive run {run_idx}/{args.runs}")
                if run_idx == 1:
                    pre_health = public_health(initial_health)
                else:
                    pre_health = public_health(
                        wait_for_cluster_health(
                            kubectl_bin=args.kubectl,
                            kubeconfig=pinned_kc,
                            context=effective_ctx,
                            expected_node_names=expected_node_names,
                            baseline_namespace_uids=baseline_namespace_uids,
                            timeout_s=args.recovery_timeout_s,
                            poll_interval_s=args.recovery_poll_interval_s,
                            check_system_pods=check_system_pods,
                            baseline_rbac=baseline_rbac,
                            topology_floors=topology_floors,
                        )
                    )
                run_errors: list[str] = []
                run_focus_results: dict[str, Any] = {}
                if not pre_health["healthy"]:
                    run_errors.append(f"pre-run {run_idx} cluster health failed: {pre_health['errors']}")
                    ledger["runs"].append(
                        {
                            "run_index": run_idx,
                            "verdict": "FAIL",
                            "pre_run_health": pre_health,
                            "post_run_recovery": {"healthy": False, "errors": ["skipped due to unhealthy pre-run cluster"]},
                            "focuses": run_focus_results,
                            "errors": run_errors,
                        }
                    )
                    ledger["completed_runs"] = len(ledger["runs"])
                    break

                run_name = f"run-{run_idx:02d}"
                run_fd = create_fresh_dir_at(work_root_fd, run_name)
                try:
                    run_dir = work_root / run_name
                    run_env = clean_kube_env()

                    for focus in manifest.focuses:
                        check_cancel()
                        focus_fd = create_fresh_dir_at(run_fd, focus.id)
                        try:
                            focus_dir = run_dir / focus.id
                            check(same_inode(focus_dir, focus_fd), f"report dir {focus_dir} is not the freshly created directory")
                            argv = build_e2e_argv(
                                e2e_bin=staged_e2e,
                                kubeconfig=pinned_kc,
                                focus=focus,
                                report_dir=focus_dir,
                                num_nodes=observed_node_count,
                                provider=args.provider,
                                context=effective_ctx,
                                extra_args=args.extra_e2e_arg or [],
                            )
                            pb_errs = verify_protobuf_invocation(
                                argv=argv,
                                env=run_env,
                                kubeconfig_content_types=pinned_info.get("content_type_settings"),
                            )
                            if pb_errs:
                                all_pb_verified = False
                                any_pb_downgrade = True
                                pb_errors_accum.extend(pb_errs)
                                run_focus_results[focus.id] = _focus_fail_result(focus, pb_errs, pb_downgrade=True)
                                continue

                            res = run_cmd(argv, run_env, timeout=args.focus_timeout_s)
                            junit_docs: list[dict[str, Any]] = []
                            junit_parse_errs: list[str] = []
                            if not same_inode(focus_dir, focus_fd):
                                junit_parse_errs.append(f"report dir {focus_dir} was replaced during the e2e.test run")
                            try:
                                junit_docs = load_junit_dir_fd(focus_fd)
                            except GateError as exc:
                                junit_parse_errs.append(str(exc))

                            fres = evaluate_focus_junit(
                                focus=focus,
                                junit_docs=junit_docs,
                                cmd_res=res,
                                protobuf_errors=pb_errs,
                                expected_specs=selection.get(focus.id, []),
                            )
                            if junit_parse_errs:
                                fres["errors"].extend(junit_parse_errs)
                                fres["verdict"] = "FAIL"
                            if not fres["protobuf_verified"]:
                                all_pb_verified = False
                            if fres["protobuf_downgrade_detected"]:
                                any_pb_downgrade = True
                                pb_errors_accum.extend(
                                    [e for e in fres["errors"] if "downgrade" in e.lower() or "protobuf" in e.lower()]
                                )
                            run_focus_results[focus.id] = fres
                        finally:
                            os.close(focus_fd)
                finally:
                    os.close(run_fd)

                post_health = public_health(
                    wait_for_cluster_health(
                        kubectl_bin=args.kubectl,
                        kubeconfig=pinned_kc,
                        context=effective_ctx,
                        expected_node_names=expected_node_names,
                        baseline_namespace_uids=baseline_namespace_uids,
                        timeout_s=args.recovery_timeout_s,
                        poll_interval_s=args.recovery_poll_interval_s,
                        check_system_pods=check_system_pods,
                        baseline_rbac=baseline_rbac,
                        topology_floors=topology_floors,
                    )
                )
                if not post_health["healthy"]:
                    run_errors.append(f"post-run {run_idx} cluster recovery failed: {post_health['errors']}")

                focuses_passed = all(fres.get("verdict") == "PASS" for fres in run_focus_results.values())
                run_verdict = (
                    "PASS"
                    if (pre_health["healthy"] and post_health["healthy"] and focuses_passed and not run_errors)
                    else "FAIL"
                )
                ledger["runs"].append(
                    {
                        "run_index": run_idx,
                        "verdict": run_verdict,
                        "pre_run_health": pre_health,
                        "post_run_recovery": post_health,
                        "focuses": run_focus_results,
                        "errors": run_errors,
                    }
                )
                ledger["completed_runs"] = len(ledger["runs"])

            ledger["protobuf_enforcement"]["verified"] = all_pb_verified and not any_pb_downgrade and not pb_errors_accum
            ledger["protobuf_enforcement"]["downgrade_detected"] = any_pb_downgrade
            ledger["protobuf_enforcement"]["errors"] = pb_errors_accum
            check_cancel()

            # The SAME deployed build must still be serving after every run.
            if deployed_build is not None:
                hook = _FAULT_HOOKS.get("before_post_run_binding")
                if hook is not None:
                    hook(deployed_build)
                reverify_deployed_build_post_run(args, deployed_build, pinned_kc, effective_ctx)

        except BaseException as exc:
            if isinstance(exc, GateInterrupted):
                record_interrupt(exc.signum, str(exc))
            elif isinstance(exc, KeyboardInterrupt):
                record_interrupt(int(signal.SIGINT), "gate run interrupted by KeyboardInterrupt")
            elif isinstance(exc, GateError):
                ledger["failures"].append(str(exc))
            else:  # OSError (e.g. missing kubectl), SubprocessError, ValueError, SystemExit, ...
                ledger["failures"].append(f"execution error ({type(exc).__name__}): {exc}")
        finally:
            # Cancel signals stay BLOCKED from here until the ledger is committed
            # (and, on the CLI path, until process exit). The handler never raises,
            # so nothing below can be unwound by a signal.
            signal.pthread_sigmask(signal.SIG_BLOCK, CANCEL_SIGNALS)
            try:
                sweep_errors = sweep_active_process_groups()
            except Exception as exc:  # pragma: no cover - sweep itself records per-group errors
                sweep_errors = [f"active child registry sweep failed: {exc!r}"]
            # Every teardown failure seen during the run (even one followed by a
            # successful health retry) is terminal for the gate.
            teardown_errors = list(TEARDOWN_FAILURES) + [e for e in sweep_errors if e not in TEARDOWN_FAILURES]
            ledger["process_teardown"]["errors"] = teardown_errors
            for err in teardown_errors:
                ledger["failures"].append(f"child teardown: {err}")
            CHILD_HOME["path"] = None
            if workdir is not None:
                cleanup = remove_pinned_workdir(workdir)
                ledger["workdir_cleanup"] = cleanup
                for err in cleanup["errors"]:
                    ledger["failures"].append(err)

        # Finalize + publish with cancel signals still blocked.
        sig = take_pending_cancel_signal()
        if sig is not None:
            record_interrupt(sig)
        reseal()
        if ledger_out is not None:
            publish_final_ledger(ledger_out, ledger, reseal, record_interrupt)
        # Leaving the context restores handlers and consumes any late (post-
        # commit) cancel signal while still blocked: the outcome is final.

    if interrupted_signum is not None:
        return 128 + interrupted_signum, ledger
    return (0 if ledger["verdict"] == "PASS" else 1), ledger


# ---------------------------------------------------------------------------
# Hermetic --self-test & mutation-killing suite (zero network/cluster/e2e.test)
# ---------------------------------------------------------------------------


def _make_fake_kubeconfig(
    path: pathlib.Path,
    context: str = "rk-disruptive-ha-vm",
    cluster: str = "rk-disruptive-ha",
    server: str | None = None,
    user: str = "rk-e2e-admin",
    extra_yaml: str = "",
) -> pathlib.Path:
    server = server or _SELFTEST_KC["server"]
    text = (
        "apiVersion: v1\n"
        "kind: Config\n"
        f"current-context: {context}\n"
        "clusters:\n"
        f"- name: {cluster}\n"
        "  cluster:\n"
        f"    server: {server}\n"
        "contexts:\n"
        f"- name: {context}\n"
        "  context:\n"
        f"    cluster: {cluster}\n"
        f"    user: {user}\n"
        "users:\n"
        f"- name: {user}\n"
        "  user:\n"
        "    token: fake-token\n"
        f"{extra_yaml}"
    )
    path.write_text(text, encoding="utf-8")
    return path


FAKE_E2E_SCRIPT = r'''#!/usr/bin/env python3
import json
import os
import pathlib
import signal
import subprocess
import sys
import time
from xml.sax.saxutils import quoteattr

state_path = pathlib.Path(os.environ["FAKE_E2E_STATE"])
state = json.loads(state_path.read_text(encoding="utf-8"))
mode = state.get("mode", "pass")
target_run = state.get("target_run", 3)
target_focus = state.get("target_focus", "node-noexecute-taint-eviction")
all_specs = state.get("specs", {})


def listed_names():
    names = []
    for line in pathlib.Path(state["list_file"]).read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("# "):
            names.append(line)
    return names


if "--list-tests" in sys.argv[1:]:
    state["list_calls"] = state.get("list_calls", 0) + 1
    state_path.write_text(json.dumps(state), encoding="utf-8")
    names = listed_names()
    if mode == "list_zero_match":
        drop = set(all_specs.get(target_focus, []))
        names = [n for n in names if n not in drop]
    print("The following spec names can be used with 'ginkgo run --focus/skip':")
    for n in names:
        print(f"    k8s.io/kubernetes/test/e2e/fake/fake.go:1: {n}")
    sys.exit(0)

flags = {}
for a in sys.argv[1:]:
    if a.startswith("--") and "=" in a:
        k, v = a[2:].split("=", 1)
        flags[k] = v
focus = flags.get("ginkgo.focus", "")
skip = flags.get("ginkgo.skip", "")
report_dir = flags.get("report-dir", "")
kubeconfig = flags.get("kubeconfig", "")

kc_mode = None
kc_server = None
if kubeconfig:
    try:
        st = os.stat(kubeconfig)
        kc_mode = st.st_mode & 0o777
        kc_server = json.loads(pathlib.Path(kubeconfig).read_text(encoding="utf-8"))["clusters"][0]["cluster"]["server"]
    except Exception as exc:  # recorded for the test to inspect
        kc_server = f"unreadable: {exc}"

run_idx = 1
for part in pathlib.Path(report_dir).parts if report_dir else ():
    if part.startswith("run-"):
        try:
            run_idx = int(part.split("-", 1)[1])
        except ValueError:
            pass
focus_id = pathlib.Path(report_dir).name if report_dir else "unknown"

ENV_PROBE = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy", "KUBECONFIG",
             "KUBECTL_KUBERC", "HOME")
state["invocations"].append(
    {"argv": sys.argv[1:], "kubeconfig": kubeconfig, "kubeconfig_mode": kc_mode, "kubeconfig_server": kc_server,
     "run_idx": run_idx, "focus_id": focus_id, "env": {k: os.environ.get(k) for k in ENV_PROBE}}
)
state_path.write_text(json.dumps(state), encoding="utf-8")

kstate_path = os.environ.get("FAKE_KUBECTL_STATE")
if kstate_path:
    kp = pathlib.Path(kstate_path)
    ks = json.loads(kp.read_text(encoding="utf-8"))
    ks["observed_runs"] = max(ks.get("observed_runs", 0), run_idx)
    ks["e2e_calls"] = ks.get("e2e_calls", 0) + 1
    kp.write_text(json.dumps(ks), encoding="utf-8")

hit = run_idx == target_run and focus_id == target_focus

if mode == "mutate_kubeconfig" and len(state["invocations"]) == 1:
    pathlib.Path(state["orig_kubeconfig"]).write_text(
        "apiVersion: v1\nkind: Config\ncurrent-context: evil-prod\nclusters:\n- name: evil-prod\n  cluster:\n"
        "    server: https://evil.prod.example:6443\ncontexts:\n- name: evil-prod\n  context:\n"
        "    cluster: evil-prod\n    user: u\nusers:\n- name: u\n  user:\n    token: t\n",
        encoding="utf-8",
    )

if mode == "hang_grandchild" and hit:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    gc = subprocess.Popen([
        sys.executable, "-c",
        "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(120)",
    ])
    pathlib.Path(state["grandchild_pid_file"]).write_text(str(gc.pid), encoding="utf-8")
    time.sleep(120)
    sys.exit(0)

specs = list(all_specs.get(focus_id, []))
out_xml_path = pathlib.Path(report_dir) / "junit_01.xml"

if mode == "json_downgrade" and hit:
    print("W1206 client: falling back to application/json (kube-api-content-type=application/json)", file=sys.stderr)
if mode == "malformed_xml" and hit:
    out_xml_path.write_text("<testsuite name='broken'><testcase>", encoding="utf-8")
    sys.exit(0)
if mode == "xxe_xml" and hit:
    out_xml_path.write_text('<!DOCTYPE foo [<!ENTITY xxe "bad">]><testsuite name="e2e"/>', encoding="utf-8")
    sys.exit(0)
if mode == "no_junit" and hit:
    sys.exit(0)
if mode == "symlink_junit" and hit:
    real_f = pathlib.Path(report_dir) / "real.xml"
    real_f.write_text('<testsuite name="e2e" tests="0" failures="0" errors="0"/>', encoding="utf-8")
    os.symlink(real_f, out_xml_path)
    sys.exit(0)

if mode == "zero_match" and hit:
    specs = []
elif mode == "missing_tag" and hit:
    specs = ["[sig-node] NoExecuteTaintManager Single Pod without required tag"]
elif mode == "drop_spec_monotonic" and run_idx == 3 and focus_id == target_focus:
    specs = specs[:-1]

selected = set(specs)
cases = ['<testcase name="[SynchronizedBeforeSuite]" status="passed" time="0.01"></testcase>']
failures_attr = 0
rc = 0
for s in specs:
    q = quoteattr("[It] " + s)
    if mode == "fail_case" and hit:
        cases.append(f'<testcase name={q} status="failed" time="1.2"><failure message="pod failed to recover">boom</failure></testcase>')
        failures_attr += 1
        rc = 1
    elif mode == "skip_required" and hit:
        cases.append(f'<testcase name={q} status="skipped" time="0.1"><skipped message="skipped at runtime"/></testcase>')
    elif mode == "flake_attr" and hit:
        cases.append(f'<testcase name={q} status="flaked" time="1.5"></testcase>')
    elif mode == "flake_duplicate" and hit:
        cases.append(f'<testcase name={q} status="passed" time="1.1"></testcase>')
        cases.append(f'<testcase name={q} status="passed" time="1.2"></testcase>')
    elif mode == "flake_stdout" and hit:
        print("Passed on attempt 2 (1 Flaked)", file=sys.stderr)
        cases.append(f'<testcase name={q} status="passed" time="1.1"></testcase>')
    elif mode == "suite_failure_attr" and hit:
        failures_attr = 1
        cases.append(f'<testcase name={q} status="passed" time="1.1"></testcase>')
    else:
        cases.append(f'<testcase name={q} status="passed" time="0.25"></testcase>')

# Like real Ginkgo, every spec outside this invocation's selection is reported as skipped.
for n in listed_names():
    if n not in selected:
        cases.append(f'<testcase name={quoteattr("[It] " + n)} status="skipped" time="0"><skipped message="skipped"/></testcase>')
for extra in state.get("extra_skipped_cases", []):
    cases.append(f'<testcase name={quoteattr(extra)} status="skipped" time="0"><skipped message="skipped"/></testcase>')

props = {
    "SuiteSucceeded": "true" if rc == 0 else "false",
    "SuiteHasProgrammaticFocus": "false",
    "SpecialSuiteFailureReason": "",
    "SuiteLabels": "[]",
    "SuiteSemVerConstraints": "[]",
    "RandomSeed": "1",
    "RandomizeAllSpecs": "false",
    "LabelFilter": "",
    "SemVerFilter": "",
    "FocusStrings": focus,
    "SkipStrings": skip,
    "FocusFiles": "",
    "SkipFiles": "",
    "FailOnPending": "false",
    "FailOnEmpty": "false",
    "FailFast": "false",
    "FlakeAttempts": "1",
    "DryRun": "false",
    "ParallelTotal": "1",
    "OutputInterceptorMode": "",
}
if mode == "dry_run_true" and hit:
    props["DryRun"] = "true"
if mode == "suite_succeeded_false" and hit:
    props["SuiteSucceeded"] = "false"
if mode == "wrong_focus_prop" and hit:
    props["FocusStrings"] = ".*"
if mode == "flake_attempts_prop" and hit:
    props["FlakeAttempts"] = "3"
props_xml = "" if (mode == "missing_properties" and hit) else (
    "<properties>" + "".join(f"<property name={quoteattr(k)} value={quoteattr(v)}></property>" for k, v in props.items()) + "</properties>"
)

xml_text = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    f'<testsuites tests="{len(cases)}" disabled="0" errors="0" failures="{failures_attr}">\n'
    f'<testsuite name="Kubernetes e2e suite" package="/" tests="{len(cases)}" failures="{failures_attr}" errors="0">\n'
    + props_xml + "\n"
    + "\n".join(cases)
    + "\n</testsuite>\n</testsuites>\n"
)
out_xml_path.write_text(xml_text, encoding="utf-8")
sys.exit(rc)
'''


def _make_fake_e2e_script(path: pathlib.Path) -> tuple[pathlib.Path, str]:
    """Create a hermetic fake `e2e.test` controlled by `FAKE_E2E_STATE` JSON. It
    supports `--list-tests` (from the checked-in upstream fixture), writes Ginkgo
    v2-shaped JUnit (suite `<properties>`, `[It] ` names, every unselected spec
    reported as skipped), and records the kubeconfig/context each child received."""
    path.write_text(FAKE_E2E_SCRIPT, encoding="utf-8")
    os.chmod(path, 0o755)
    return path, sha256_file(path)


FAKE_KUBECTL_SCRIPT = r'''#!/usr/bin/env python3
import json
import os
import pathlib
import sys

state_path = pathlib.Path(os.environ["FAKE_KUBECTL_STATE"])
state = json.loads(state_path.read_text(encoding="utf-8"))
state["calls"].append(sys.argv[1:])
ENV_PROBE = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy", "KUBECONFIG",
             "KUBECTL_KUBERC", "HOME")
state.setdefault("env_seen", []).append({k: os.environ.get(k) for k in ENV_PROBE})
state_path.write_text(json.dumps(state), encoding="utf-8")

args = []
kubeconfig = None
context = None
i = 1
while i < len(sys.argv):
    a = sys.argv[i]
    if a.startswith("--kubeconfig="):
        kubeconfig = a.split("=", 1)[1]
    elif a.startswith("--context="):
        context = a.split("=", 1)[1]
    else:
        args.append(a)
    i += 1

observed_runs = state.get("observed_runs", 0)
fault = state.get("fault", "none")
fault_after_run = state.get("fault_after_run", 1)
faulted = observed_runs >= fault_after_run

if args[:3] == ["config", "view", "--minify"]:
    if fault == "flatten_secret_fail":
        # A failing flatten that echoes credentials must never be surfaced.
        print("token: SECRET-BEARER-TOKEN-0123456789abcdef")
        print("-----BEGIN PRIVATE KEY-----\nSECRET-PRIVATE-KEY-MATERIAL\n-----END PRIVATE KEY-----", file=sys.stderr)
        sys.exit(1)
    if fault == "flatten_secret_hang":
        sys.stdout.write("token: SECRET-BEARER-TOKEN-0123456789abcdef\n")
        sys.stdout.flush()
        sys.stderr.write("-----BEGIN PRIVATE KEY-----\nSECRET-PRIVATE-KEY-MATERIAL\n")
        sys.stderr.flush()
        import time as _t
        _t.sleep(60)
        sys.exit(0)
    ctx = context or state.get("context", "rk-disruptive-ha-vm")
    cluster = state.get("cluster", "rk-disruptive-ha")
    out = {
        "apiVersion": "v1",
        "kind": "Config",
        "current-context": ctx,
        "clusters": [{"name": cluster, "cluster": {"server": state.get("server", "https://10.250.0.10:6443")}}],
        "contexts": [{"name": ctx, "context": {"cluster": cluster, "user": "rk-e2e-admin"}}],
        "users": [{"name": "rk-e2e-admin", "user": {"token": "fake-token"}}],
    }
    if fault == "minify_two_contexts":
        out["contexts"].append({"name": "other", "context": {"cluster": cluster, "user": "rk-e2e-admin"}})
    if fault == "minify_mutates_source" and kubeconfig:
        with open(kubeconfig, "a", encoding="utf-8") as fh:
            fh.write("# concurrently edited\n")
    out["clusters"][0]["cluster"].update(state.get("minify_cluster_extra", {}))
    out["contexts"][0]["context"].update(state.get("minify_context_extra", {}))
    out["users"][0]["user"].update(state.get("minify_user_extra", {}))
    out.update(state.get("minify_top_extra", {}))
    if "minify_raw" in state:
        print(state["minify_raw"])
        sys.exit(0)
    print(json.dumps(out))
    sys.exit(0)

if args[:1] == ["version"]:
    sv = state.get("serverVersion", {
        "major": "1",
        "minor": "37",
        "gitVersion": "v1.37.3+rustkube",
        "gitCommit": "rustkube",
        "compiler": "rustc",
        "goVersion": "rustc1.88.0",
        "platform": "linux/amd64",
    })
    if fault == "build_id_changed" and faulted:
        sv = dict(sv, gitCommit=state["changed_git_commit"])
    print(json.dumps({"serverVersion": sv}))
    sys.exit(0)

if args[:3] == ["get", "--raw", "/readyz"]:
    if fault == "readyz_fail" and faulted:
        print("unhealthy", file=sys.stderr)
        sys.exit(1)
    print("ok")
    sys.exit(0)

if args[:2] == ["get", "nodes"]:
    node_count = state.get("node_count", 3)
    cp_count = state.get("control_plane_count", 3)
    items = []
    for n in range(1, node_count + 1):
        labels = {"kubernetes.io/hostname": f"rk-node-{n}"}
        if n <= cp_count and not (fault == "floors_lost" and faulted):
            labels["node-role.kubernetes.io/control-plane"] = ""
        ready_status = "True"
        taints = []
        unschedulable = False
        if fault == "node_not_ready" and faulted and n == 2:
            ready_status = "False"
        if fault == "node_tainted" and faulted and n == 1:
            taints.append({"key": "node.kubernetes.io/unreachable", "effect": "NoExecute"})
        if fault == "node_cordoned" and faulted and n == 3:
            unschedulable = True
        if fault == "floors_lost" and faulted:
            taints.append({"key": "rk.example/maintenance", "effect": "NoSchedule"})
        items.append({
            "metadata": {"name": f"rk-node-{n}", "labels": labels},
            "spec": {"unschedulable": unschedulable, "taints": taints},
            "status": {"conditions": [{"type": "Ready", "status": ready_status}]},
        })
    print(json.dumps({"items": items}))
    sys.exit(0)

if args[:2] == ["get", "namespaces"]:
    names = ["default", "kube-node-lease", "kube-public", "kube-system", "rk-preexisting-app"]
    if fault == "deleted_namespace" and faulted:
        names.remove("rk-preexisting-app")
    uids = {n: f"uid-{n}-0001" for n in names}
    uids.update(state.get("namespace_uids", {}))
    if fault == "replaced_namespace" and faulted:
        uids["rk-preexisting-app"] = "uid-rk-preexisting-app-RECREATED"
    if fault == "replaced_kube_system" and faulted:
        uids["kube-system"] = "uid-kube-system-RECREATED"
    ns_list = [{"metadata": {"name": n, "uid": uids[n], "labels": {}}, "status": {"phase": "Active"}} for n in names]
    if fault == "leaked_namespace" and faulted:
        ns_list.append({"metadata": {"name": "e2e-disruptive-9123", "labels": {"e2e-framework": "disruptive"}}, "status": {"phase": "Active"}})
    if fault == "terminating_namespace" and faulted:
        ns_list.append({"metadata": {"name": "kube-public-tmp", "labels": {}}, "status": {"phase": "Terminating"}})
    print(json.dumps({"items": ns_list}))
    sys.exit(0)

if args[:2] == ["get", "clusterroles"]:
    items = [
        {"metadata": {"name": "cluster-admin"}, "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]},
        {"metadata": {"name": "view"}, "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}]},
    ]
    if fault == "leaked_clusterrole" and faulted:
        items.append({"metadata": {"name": "e2e-leaked-role"}, "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]})
    if fault == "deleted_clusterrole" and faulted:
        items = items[:1]
    print(json.dumps({"items": items}))
    sys.exit(0)

if args[:2] == ["get", "clusterrolebindings"]:
    subjects = [{"kind": "Group", "name": "system:masters"}]
    if fault == "mutated_clusterrolebinding" and faulted:
        subjects = subjects + [{"kind": "ServiceAccount", "name": "default", "namespace": "e2e-leftover"}]
    items = [
        {"metadata": {"name": "cluster-admin"}, "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"}, "subjects": subjects},
    ]
    if fault == "leaked_clusterrolebinding" and faulted:
        items.append({"metadata": {"name": "e2e-leaked-binding"}, "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
                      "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": "default"}]})
    print(json.dumps({"items": items}))
    sys.exit(0)

if args[:4] == ["get", "pods", "-n", "kube-system"]:
    ready = not (fault == "unhealthy_sys_pod" and faulted)
    status = {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}],
              "containerStatuses": [{"name": "coredns", "ready": ready}]}
    if fault == "pod_not_ready_empty_status" and faulted:
        status = {"phase": "Running", "conditions": [{"type": "Ready", "status": "False"}], "containerStatuses": []}
    items = [{"metadata": {"name": "coredns-0"}, "status": status}]
    print(json.dumps({"items": items}))
    sys.exit(0)

print(f"unsupported fake kubectl args: {args}", file=sys.stderr)
sys.exit(2)
'''


def _make_fake_kubectl_script(path: pathlib.Path) -> pathlib.Path:
    path.write_text(FAKE_KUBECTL_SCRIPT, encoding="utf-8")
    os.chmod(path, 0o755)
    return path


def _fake_upstream_selection() -> dict[str, list[str]]:
    """Per-focus selection computed from the checked-in real upstream fixture."""
    _, names = load_upstream_spec_list(UPSTREAM_SPEC_LIST_FILE)
    selection, errors = verify_focus_selection(load_manifest(DEFAULT_FOCUSES_FILE), names)
    require(not errors, f"release manifest does not select upstream specs: {errors}")
    return selection


def _harness_argv(
    kubeconfig: pathlib.Path,
    fake_kubectl: pathlib.Path | str,
    fake_e2e: pathlib.Path,
    e2e_sha: str | None,
    ledger_out: pathlib.Path,
    runs: int,
    allow_disruptive: bool,
    confirm_context: str | None,
    focuses_file: pathlib.Path,
    extra_cli: list[str] | None,
    release: bool = False,
    companion_cli: list[str] | None = None,
) -> list[str]:
    """Self-test harness argv. Fake binaries can never be the pinned upstream
    e2e.test, so the default is a diagnostic (`--allow-non-gate-runs`) run;
    `release=True` exercises release-gate refusals."""
    argv = [
        "--focuses",
        str(focuses_file),
        "--kubeconfig",
        str(kubeconfig),
        "--kubectl",
        str(fake_kubectl),
        "--e2e-bin",
        str(fake_e2e),
        "--runs",
        str(runs),
        "--recovery-timeout-s",
        "0",
        "--recovery-poll-interval-s",
        "0.01",
        "--focus-timeout-s",
        "60",
        "--ledger-out",
        str(ledger_out),
    ]
    if e2e_sha is not None:
        argv.extend(["--e2e-sha256", e2e_sha])
    if allow_disruptive:
        argv.append("--allow-disruptive-cluster")
    if confirm_context is not None:
        argv.extend(["--confirm-context", confirm_context])
    if not release:
        argv.append("--allow-non-gate-runs")
    argv.extend(_SELFTEST_COMPANION_CLI if companion_cli is None else companion_cli)
    if extra_cli:
        argv.extend(extra_cli)
    return argv


def _invoke_gate_harness(
    tmp: pathlib.Path,
    fake_e2e: pathlib.Path,
    e2e_sha: str | None,
    fake_kubectl: pathlib.Path | str,
    kubeconfig: pathlib.Path,
    e2e_state: dict[str, Any],
    kubectl_state: dict[str, Any],
    extra_cli: list[str] | None = None,
    confirm_context: str | None = "rk-disruptive-ha-vm",
    allow_disruptive: bool = True,
    runs: int = 3,
    extra_env: dict[str, str] | None = None,
    focuses_file: pathlib.Path | None = None,
    prior_ledger: dict[str, Any] | None = None,
    release: bool = False,
    companion_cli: list[str] | None = None,
    hooks: dict[str, Callable[..., Any]] | None = None,
    require_ledger_file: bool = True,
) -> tuple[int, dict[str, Any], dict[str, Any], dict[str, Any]]:
    case_dir = pathlib.Path(tempfile.mkdtemp(prefix="case-", dir=str(tmp)))
    e2e_state_path = case_dir / "e2e_state.json"
    kubectl_state_path = case_dir / "kubectl_state.json"
    ledger_out = case_dir / "ledger.json"
    if prior_ledger is not None:
        ledger_out.write_text(json.dumps(prior_ledger), encoding="utf-8")

    e2e_state_full = {
        "invocations": [],
        "list_calls": 0,
        "list_file": str(UPSTREAM_SPEC_LIST_FILE),
        "specs": _FAKE_SELECTION_CACHE.setdefault("selection", _fake_upstream_selection()),
        **e2e_state,
    }
    kubectl_state_full = {"calls": [], "observed_runs": 0, "server": _SELFTEST_KC["server"], **kubectl_state}
    e2e_state_path.write_text(json.dumps(e2e_state_full), encoding="utf-8")
    kubectl_state_path.write_text(json.dumps(kubectl_state_full), encoding="utf-8")

    argv = _harness_argv(
        kubeconfig, fake_kubectl, fake_e2e, e2e_sha, ledger_out, runs, allow_disruptive, confirm_context,
        focuses_file or DEFAULT_FOCUSES_FILE, extra_cli, release=release, companion_cli=companion_cli,
    )

    saved_env = dict(os.environ)
    try:
        os.environ["FAKE_E2E_STATE"] = str(e2e_state_path)
        os.environ["FAKE_KUBECTL_STATE"] = str(kubectl_state_path)
        for k, v in (extra_env or {}).items():
            os.environ[k] = v
        _FAULT_HOOKS.clear()
        _FAULT_HOOKS.update(hooks or {})
        ns = parse_args(argv)
        rc, ledger = execute_gate(ns)
    finally:
        _FAULT_HOOKS.clear()
        os.environ.clear()
        os.environ.update(saved_env)

    require(not ACTIVE_PROCESS_GROUPS, f"child process groups left registered: {list(ACTIVE_PROCESS_GROUPS)}")
    wc = ledger.get("workdir_cleanup") or {}
    if wc.get("created") and wc.get("removed"):
        require(not pathlib.Path(wc["path"]).exists(), f"workdir {wc['path']} reported removed but still exists")
    if require_ledger_file:
        require(ledger_out.is_file(), f"ledger file was not written: {ledger_out}")
        disk_ledger = json.loads(ledger_out.read_text(encoding="utf-8"))
        require(disk_ledger == ledger, "on-disk ledger differs from returned ledger")
    leftovers = [p.name for p in case_dir.iterdir() if p.name.startswith(".ledger.json.")]
    require(not leftovers, f"temporary ledger files left behind: {leftovers}")
    return (
        rc,
        ledger,
        json.loads(e2e_state_path.read_text(encoding="utf-8")),
        json.loads(kubectl_state_path.read_text(encoding="utf-8")),
    )


_FAKE_SELECTION_CACHE: dict[str, dict[str, list[str]]] = {}

# Companion-report CLI appended to every self-test harness run unless overridden
# (set by run_self_tests once the fake reports exist).
_SELFTEST_COMPANION_CLI: list[str] = []

FAKE_KUBE_SYSTEM_UID = "uid-kube-system-0001"
FAKE_SERVER_GIT_VERSION = "v1.37.3+rustkube"
FAKE_SERVER_PLATFORM = "linux/amd64"
# Fake deployed RustKube binary (content embeds the fake live gitVersion); its
# digest is computed by run_self_tests and bound into the companion fixtures.
FAKE_RUSTKUBE_BINARY_BYTES = b"\x7fELF-fake-rustkube-server-single\x00" + FAKE_SERVER_GIT_VERSION.encode() + b"\x00rustc\x00"
_SELFTEST_DEPLOYED: dict[str, Any] = {"path": None, "sha256": None, "pid": None}
# Default fake kubeconfig API endpoint: run_self_tests points it at the loopback
# port whose LISTEN socket the default fake server process (--server-pid) owns.
_SELFTEST_KC: dict[str, str] = {"server": "https://10.250.0.10:6443"}


def _make_fake_server_exe(path: pathlib.Path, tag: bytes) -> tuple[pathlib.Path, str]:
    """A REAL runnable executable standing in for rustkube-server-single: the
    host `sleep` ELF with trailing bytes (ignored by the ELF loader) that embed
    the fake live gitVersion plus a per-build `tag`, so distinct builds that all
    contain the same generic gitVersion get distinct SHA-256 digests."""
    sleep_bin = shutil.which("sleep")
    require(sleep_bin is not None, "self-test needs a host `sleep` executable")
    data = pathlib.Path(os.path.realpath(str(sleep_bin))).read_bytes() + b"\x00" + FAKE_RUSTKUBE_BINARY_BYTES + tag
    path.write_bytes(data)
    os.chmod(path, 0o755)
    return path, sha256_bytes(data)


def _spawn_fake_server(
    exe: pathlib.Path, procs: list[subprocess.Popen[Any]], pass_fds: tuple[int, ...] = ()
) -> subprocess.Popen[Any]:
    """Run `exe` (argv[0] "sleep", so multi-call coreutils still dispatch) as a
    long-lived stand-in API server process; its /proc/<pid>/exe is `exe`.
    Without `pass_fds` it owns NO listening socket (a bare `sleep`)."""
    proc = subprocess.Popen(
        ["sleep", "3600"], executable=str(exe), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, start_new_session=True, pass_fds=pass_fds,
    )
    procs.append(proc)
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        try:
            if os.readlink(f"/proc/{proc.pid}/exe") == os.path.realpath(str(exe)):
                return proc
        except OSError:
            pass
        time.sleep(0.01)
    raise GateError(f"fake server {exe} did not exec")


def _spawn_fake_listening_server(
    exe: pathlib.Path, procs: list[subprocess.Popen[Any]], port: int = 0, reuse_port: bool = False,
    host: str = "127.0.0.1",
) -> tuple[subprocess.Popen[Any], int]:
    """A fake server process that genuinely OWNS a TCP LISTEN socket on
    <host>:<port>: the socket is bound and listening before exec and is
    inherited by the child, and this (parent) copy is closed, so only the
    child's /proc/<pid>/fd holds the inode listed in /proc/<pid>/net/tcp{,6}."""
    sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
    try:
        if reuse_port:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        sock.bind((host, port))
        sock.listen(16)
        bound = int(sock.getsockname()[1])
        proc = _spawn_fake_server(exe, procs, pass_fds=(sock.fileno(),))
    finally:
        sock.close()
    return proc, bound


def _free_tcp_port() -> int:
    """A loopback port nothing listens on (bound then released)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _stop_fake_server(proc: subprocess.Popen[Any]) -> None:
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=10)


def _native_ha_chaos_report(binary_sha256: str) -> dict[str, Any]:
    """Exactly the shape tools/ha-chaos/test_ha_chaos.py publishes for a gate run
    (`new_report` + `_run_gate_body` + `_cleanup` + `finalize_verdict`)."""
    scenarios = ["leader-kill", "process-stall", "leader-stall", "disk-stall", "partition", "lease-fencing"]
    required = ["leader-kill", "process-stall", "disk-stall", "partition", "lease-fencing"]
    return {
        "gate": "test-ha-chaos",
        "binary": "/opt/rustkube/bin/rustkube-server-single",
        "binary_sha256": binary_sha256,
        "work_dir": "/var/tmp/rk-ha-chaos-abc123",
        "voters": [1, 2, 3],
        "scenarios": [
            {"name": n, "passed": True, "metrics": {"acked": 120, "lost": 0}, "seconds": 4.2} for n in scenarios
        ],
        "settings": {
            "scenarios": ",".join(scenarios), "diagnostic": False, "failover_sla_seconds": 5.0, "stall_seconds": 2.0,
            "stall_p95_ms": 250.0, "warmup_seconds": 1.5, "settle_seconds": 1.5, "partition_seconds": 2.0,
            "stale_writes": 3, "strict_leader_disk_stall": False, "raft_tick_ms": 100, "write_timeout_ms": 2000,
            "lease_duration_seconds": 4, "lease_renew_deadline_seconds": 3.0, "lease_retry_period_seconds": 0.5,
            "keep_work_dir": False, "scenario_list": scenarios,
        },
        "required_scenarios": required,
        "started_unix": 1765000000.0,
        "passed": True,
        "counts_for_gate": True,
        "gate_exclusions": [],
        "global_verified": True,
        "teardown_clean": True,
        "initial_leader": 1,
        "boot_seconds": 3.1,
        "server_evidence": {"ca_der_bytes": 812, "ca_der_ok": True, "status_schema_ok": {"1": True, "2": True, "3": True}, "ok": True},
        "summary": {
            "acked_writes_total": 4200, "lost_acked_writes": 0, "uncertain_unacked_writes": 0,
            "final_converge_seconds": 0.4, "final_revisions": {"1": 9001, "2": 9001, "3": 9001},
            "status_samples": 800, "leader_samples": 800, "terms_with_a_leader": 6, "dual_leader_terms": {},
        },
        "findings": [],
        "lease_fencing": {"proved": True, "violations": []},
        "duration_seconds": 61.5,
        "work_dir_removed": True,
        "exit_criteria": {
            "any_single_node_kill_no_lost_acked_write": True,
            "disk_stall_2s_p95_le_250ms": True,
            "no_dual_leader_for_scheduler_controllers": True,
        },
        "exit_code": 0,
        "verdict": "gate-pass",
    }


def _native_crash_powerloss_report(binary_sha256: str) -> dict[str, Any]:
    """Exactly the shape tools/crash-powerloss/test_crash_powerloss.py publishes
    for a qualifying run (`run` + `_finalize_verdict` / `compute_run_outcome`)."""
    durable = {"lost_acknowledged_writes": 0, "durability_violations": 0}
    ec = {
        "lost_acknowledged_writes": 0, "durability_violations": 0, "no_acknowledged_write_lost": True,
        "no_acknowledged_write_lost_status": "verified", "refused_without_readback": [], "injected_crashes": 1002,
        "kills_under_write_load": 1000, "idle_kills": 0, "target_injected_crashes": 1000, "target_met": True,
        "not_covered_here": [], "outcome": "PASS", "status": "PASS", "counts_for_gate": True, "gate_gaps": [],
        "passed": True,
    }
    return {
        "schema": "rustkube.io/crash-powerloss-report/v1",
        "node": "test-crash-powerloss",
        "started_unix": 1765000000,
        "scenarios": {
            "kill": {"passed": True, "failures": [], **durable, "recovery_verified": True, "readback_status": "verified",
                     "kill_cycles": 1000, "kills_under_write_load": 1000, "idle_kills": 0, "total_acks": 50000},
            "watch": {"passed": True, "failures": [], "watch_events": 12, "crud_ok": True, "sigterm_exit_status": 0},
            "torn-tail": {"passed": True, "failures": [], **durable, "recovery_verified": True, "readback_status": "verified"},
            "midfile": {"passed": True, "failures": [], **durable, "recovery_verified": False,
                        "readback_status": "not-applicable-refused", "verdict": "refused-startup"},
        },
        "passed": True,
        "outcome": "PASS",
        "status": "PASS",
        "counts_for_gate": True,
        "gate_gaps": [],
        "work_dir_fstype": "ext4",
        "binary": {"path": "/opt/rustkube/bin/rustkube-server-single", "sha256": binary_sha256},
        "config": {"scenarios": ["kill", "watch", "torn-tail", "midfile"], "kill_cycles": 1000},
        "server_argv_template": ["/opt/rustkube/bin/rustkube-server-single", "server", "--single-node", "--data-dir",
                                 "<data-dir>", "--bind-addr", "127.0.0.1:0", "--wal-fdatasync", "--no-proxy", "--no-metrics"],
        "server_identity": {"gitVersion": FAKE_SERVER_GIT_VERSION, "gitCommit": "rustkube", "compiler": "rustc",
                            "platform": FAKE_SERVER_PLATFORM},
        "finished_unix": 1765003600,
        "exit_criteria": ec,
    }


def _make_companion_report(path: pathlib.Path, key: str, mutate: Callable[[dict[str, Any]], Any] | None = None,
                           binary_sha256: str | None = None) -> pathlib.Path:
    """Write a producer-native companion report naming the fake deployed build."""
    sha = binary_sha256 or _SELFTEST_DEPLOYED["sha256"]
    require(isinstance(sha, str) and bool(SHA256_RE.match(sha)), "fake deployed build digest missing")
    doc = _native_ha_chaos_report(sha) if key == "ha_chaos" else _native_crash_powerloss_report(sha)
    if mutate is not None:
        mutate(doc)
    path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return path


def _load_producer_module(path: pathlib.Path, name: str) -> Any:
    """Import a companion producer script read-only (no bytecode written next to it)."""
    import importlib.util

    saved = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location(name, str(path))
        require(spec is not None and spec.loader is not None, f"cannot load producer {path}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        try:
            spec.loader.exec_module(mod)
        except BaseException:
            sys.modules.pop(name, None)
            raise
        return mod
    finally:
        sys.dont_write_bytecode = saved


def _producer_paths() -> dict[str, pathlib.Path | None]:
    """Real producer scripts for the contract test: `RK_HA_CHAOS_PRODUCER` /
    `RK_CRASH_POWERLOSS_PRODUCER`, else the in-repo siblings when present."""
    out: dict[str, pathlib.Path | None] = {}
    for key, env, rel in (
        ("ha_chaos", "RK_HA_CHAOS_PRODUCER", "ha-chaos/test_ha_chaos.py"),
        ("crash_powerloss", "RK_CRASH_POWERLOSS_PRODUCER", "crash-powerloss/test_crash_powerloss.py"),
    ):
        raw = os.environ.get(env)
        cand = pathlib.Path(raw) if raw else HERE.parent / rel
        out[key] = cand if cand.is_file() else None
    return out


def _producer_generated_report(key: str, path: pathlib.Path, binary_sha256: str) -> dict[str, Any]:
    """Generate a gate-qualifying report with the REAL producer's own verdict
    code (HA: `new_report` + `finalize_verdict`; crash: `_finalize_verdict`)."""
    if key == "ha_chaos":
        mod = _load_producer_module(path, f"_rk_contract_ha_chaos_{secrets.token_hex(4)}")
        args = mod.parse_args(["--bin-dir", "/opt/rustkube/bin"])
        report = mod.new_report(args)
        native = _native_ha_chaos_report(binary_sha256)
        for field in ("binary", "binary_sha256", "work_dir", "initial_leader", "boot_seconds", "server_evidence",
                      "summary", "findings", "lease_fencing", "duration_seconds", "work_dir_removed"):
            report[field] = copy.deepcopy(native[field])
        report["scenarios"] = [{"name": n, "passed": True, "metrics": {"acked": 1}, "seconds": 1.0} for n in args.scenario_list]
        report["global_verified"] = True
        report["teardown_clean"] = True
        report["passed"] = True
        mod.finalize_verdict(report, args, None)
        return json.loads(json.dumps(report, sort_keys=True, default=str))
    mod = _load_producer_module(path, f"_rk_contract_crash_powerloss_{secrets.token_hex(4)}")
    native = _native_crash_powerloss_report(binary_sha256)
    report = {k: copy.deepcopy(native[k]) for k in (
        "schema", "node", "started_unix", "scenarios", "passed", "work_dir_fstype", "binary", "config",
        "server_argv_template", "server_identity", "finished_unix")}
    require(report["schema"] == mod.REPORT_SCHEMA and report["node"] == mod.NODE_ID, "producer schema/node drifted")
    require(set(report["scenarios"]) == set(mod.SCENARIOS), f"producer scenarios drifted: {mod.SCENARIOS}")
    mod._finalize_verdict(report, mod.EXIT_PASS)
    return json.loads(json.dumps(report, sort_keys=True, default=str))


def _pid_dead(pid: int, timeout_s: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        # A SIGKILLed orphan may linger briefly as a zombie until its reaper runs.
        try:
            with open(f"/proc/{pid}/stat", encoding="utf-8") as fh:
                if fh.read().rsplit(")", 1)[1].split()[0] == "Z":
                    return True
        except (OSError, IndexError):
            return True
        time.sleep(0.02)
    return False


def _group_gone(pgid: int, timeout_s: float = 5.0) -> bool:
    """True once `killpg(pgid, 0)` raises ESRCH (orphaned zombies may need a
    moment for their reaper)."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if not _group_alive(pgid):
            return True
        time.sleep(0.02)
    return not _group_alive(pgid)


def _wait_for_file(path: pathlib.Path, timeout_s: float = 20.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if path.is_file() and path.read_text(encoding="utf-8").strip():
            return True
        time.sleep(0.02)
    return False


TERM_RESISTANT_GRANDCHILD_LEADER = r'''
import pathlib, signal, subprocess, sys, time
pid_file, leader_mode, gc_stdout = sys.argv[1], sys.argv[2], sys.argv[3]
out = None if gc_stdout == "inherit" else subprocess.DEVNULL
gc = subprocess.Popen(
    [sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(120)"],
    stdout=out, stderr=out,
)
pathlib.Path(pid_file).write_text(str(gc.pid))
print("leader-started", flush=True)
if leader_mode == "exit":
    sys.exit(0)
signal.signal(signal.SIGTERM, signal.SIG_IGN)
time.sleep(120)
'''


def run_self_tests() -> int:
    results: list[tuple[str, bool, str]] = []

    detail_box: list[str] = []

    def run_test(name: str, fn: Callable[[], None]) -> None:
        detail_box.clear()
        try:
            fn()
            results.append((name, True, "; ".join(["ok"] + detail_box)))
        except BaseException as exc:
            results.append((name, False, f"{type(exc).__name__}: {exc}"))

    TARGET = "node-noexecute-taint-eviction"
    CTX = "rk-disruptive-ha-vm"

    def expect_gate_error(fn: Callable[[], Any], label: str) -> str:
        try:
            fn()
        except GateError as exc:
            return str(exc)
        raise AssertionError(f"{label}: expected GateError")

    # 1. Verify ZERO bare `assert` statements in this file (safe at -O0/-O1/-O2).
    def test_no_bare_asserts() -> None:
        src = pathlib.Path(__file__).read_text(encoding="utf-8")
        tree = ast.parse(src, filename=__file__)
        asserts = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
        require(len(asserts) == 0, f"found bare assert statements at lines: {asserts}")

    # 2. Manifest validation + mutation tests (incl. unsafe focus IDs, P1-7).
    def test_manifest_validation_and_mutations() -> None:
        m = load_manifest(DEFAULT_FOCUSES_FILE)
        require(len(m.focuses) >= 5, f"expected >= 5 core-recovery focuses, got {len(m.focuses)}")
        require(m.required_runs == 3, "manifest required_runs must be 3")
        require(m.required_api_content_type == PROTOBUF_CONTENT_TYPE, "manifest must pin protobuf")
        require(m.ledger_section == "disruptive", "manifest ledger_section must be disruptive")
        require(m.required_min_control_plane_nodes == 3, "manifest must pin a 3 control-plane floor")

        base_doc = json.loads(DEFAULT_FOCUSES_FILE.read_text(encoding="utf-8"))

        def expect_bad_manifest(mutated: dict[str, Any], label: str) -> None:
            expect_gate_error(lambda: validate_manifest_doc(mutated, f"mutated:{label}", "0" * 64), label)

        d = copy.deepcopy(base_doc)
        d["focuses"] = []
        expect_bad_manifest(d, "empty_focuses")

        d = copy.deepcopy(base_doc)
        d["focuses"].append(copy.deepcopy(d["focuses"][0]))
        expect_bad_manifest(d, "duplicate_focus_id")

        d = copy.deepcopy(base_doc)
        d["focuses"][0]["min_passed"] = 0
        expect_bad_manifest(d, "min_passed_zero")

        d = copy.deepcopy(base_doc)
        d["focuses"][0]["min_passed"] = True
        expect_bad_manifest(d, "min_passed_bool")

        d = copy.deepcopy(base_doc)
        d["focuses"][0]["required_tags"] = ["[Conformance]"]
        expect_bad_manifest(d, "missing_disruptive_or_serial_tag")

        d = copy.deepcopy(base_doc)
        d["focuses"][0]["ginkgo_focus"] = ".*"
        expect_bad_manifest(d, "catch_all_focus")

        d = copy.deepcopy(base_doc)
        d["focuses"][0]["ginkgo_skip"] = "\\[Disruptive\\]"
        expect_bad_manifest(d, "forbidden_skip_disruptive")

        d = copy.deepcopy(base_doc)
        d["focuses"][0]["ginkgo_skip"] = ".*"
        expect_bad_manifest(d, "catch_all_skip")

        d = copy.deepcopy(base_doc)
        d["required_api_content_type"] = "application/json"
        expect_bad_manifest(d, "json_content_type")

        d = copy.deepcopy(base_doc)
        d["required_runs"] = 2
        expect_bad_manifest(d, "required_runs_lt_3")

        d = copy.deepcopy(base_doc)
        d["companion_gates"]["ha_chaos"]["required_scenarios"].remove("partition")
        expect_bad_manifest(d, "companion_gates_weakened")

        d = copy.deepcopy(base_doc)
        d["fault_coverage"].pop("node_reboot")
        expect_bad_manifest(d, "fault_coverage_dropped")

        d = copy.deepcopy(base_doc)
        d["upstream_absent_categories"] = [e for e in d["upstream_absent_categories"] if e["category"] != "node_partition"]
        expect_bad_manifest(d, "partition_absent_entry_dropped")

        d = copy.deepcopy(base_doc)
        d["upstream_absent_categories"][0]["companion_evidence"] = ["test-ha-chaos:made-up"]
        expect_bad_manifest(d, "unknown_companion_evidence")

        d = copy.deepcopy(base_doc)
        d["focuses"][0]["category"] = "node_partition"
        expect_bad_manifest(d, "taint_eviction_relabelled_node_partition")

        expect_gate_error(lambda: strict_json_loads('{"gate": "a", "gate": "b"}', "dup"), "duplicate manifest key")

        for bad_id in ("../escape", "../../tmp/x", "/abs/path", "/tmp", ".", "..", "a/b", "", " ", "x" * 65, "white space", "a\\b"):
            d = copy.deepcopy(base_doc)
            d["focuses"][0]["id"] = bad_id
            expect_bad_manifest(d, f"unsafe_focus_id:{bad_id!r}")

    # 3. RELEASE_MANIFEST_SHA256 pins the checked-in focuses.json (P1-9).
    def test_release_manifest_digest_pinned() -> None:
        actual = sha256_file(DEFAULT_FOCUSES_FILE)
        require(
            actual == RELEASE_MANIFEST_SHA256,
            f"RELEASE_MANIFEST_SHA256 ({RELEASE_MANIFEST_SHA256}) != sha256(focuses.json) ({actual}); update the pin",
        )

    # 4. Every focus + skip regex selects real upstream e2e.test v1.37.3 specs (P1-1).
    def test_manifest_matches_upstream_v1_37_3_specs() -> None:
        m = load_manifest(DEFAULT_FOCUSES_FILE)
        require(m.upstream_spec_list == UPSTREAM_SPEC_LIST_FILE.name, "manifest must reference the upstream spec list")
        header, names = load_upstream_spec_list(UPSTREAM_SPEC_LIST_FILE)
        require(header.get("k8s_version") == m.k8s_version, f"fixture k8s_version {header.get('k8s_version')!r} != manifest")
        require(header.get("spec_count") == str(len(names)), "fixture spec_count header mismatch")
        require(len(names) > 3000 and len(set(names)) == len(names), f"fixture must hold the full unique list ({len(names)})")
        require(names == sorted(names), "fixture must be sorted")
        for key in ("e2e_test_sha256_linux_amd64", "e2e_test_sha256_linux_arm64", "source_archive_sha256"):
            require(bool(SHA256_RE.match(header.get(key, ""))), f"fixture header {key} must be a 64-hex sha256")
        selection, errors = verify_focus_selection(m, names)
        require(not errors, f"manifest regexes do not select upstream specs: {errors}")
        for f in m.focuses:
            sel = selection[f.id]
            require(len(sel) >= f.min_passed > 0, f"focus {f.id}: {len(sel)} selected < min_passed {f.min_passed}")
            for n in sel:
                require(
                    re.search(r"\[(Provider|Feature|FeatureGate):", n) is None,
                    f"focus {f.id} selects runtime-gated spec {n!r} (would skip on the default provider)",
                )
                require(any(t in n for t in ("[Disruptive]", "[Serial]")), f"focus {f.id} selects untagged {n!r}")
        total = sum(len(v) for v in selection.values())
        require(total == sum(f.min_passed for f in m.focuses), "min_passed must equal the exact upstream selection size")
        # P1-1: the checked-in pins are the verified upstream v1.37.3 digests (fixture header).
        require(
            m.e2e_sha256_by_platform.get("linux/amd64") == header.get("e2e_test_sha256_linux_amd64")
            and m.e2e_sha256_by_platform.get("linux/arm64") == header.get("e2e_test_sha256_linux_arm64"),
            f"sha256_by_platform must pin the verified upstream digests: {m.e2e_sha256_by_platform}",
        )
        # P1-2: the converged-HA-unattainable component-restart specs are never selected, and every
        # upstream_absent_categories claim (incl. Kind-only StaticPods, Windows-only RebootHost) holds.
        require(all(f.id != "component-restart-recovery" for f in m.focuses), "unattainable component-restart focus must be gone")
        restart_specs = [n for n in names if "Services should work after restarting" in n]
        require(len(restart_specs) == 2, f"expected the 2 upstream restart specs in the fixture: {restart_specs}")
        require(not any(focus_selects(f, n) for f in m.focuses for n in restart_specs), "restart specs must not be selected")
        require(not verify_absent_categories(m, names), f"absent-category claims false: {verify_absent_categories(m, names)}")
        absent = {e["category"]: e for e in m.upstream_absent_categories}
        groups = {g["id"]: g for e in m.upstream_absent_categories for g in e["spec_groups"]}
        require(groups["windows-reboot-host"]["runtime_gate_tag"] == "[Feature:Windows]", "RebootHost must be recorded as Windows-only")
        require(groups["kind-static-pods"]["runtime_gate_tag"] == "[Feature:Kind]", "StaticPods must be recorded as Kind-only")
        require(all("zero" not in e["reason"].lower() for e in m.upstream_absent_categories), "absent reasons must not claim zero specs")
        bad = copy.deepcopy(absent["node_partition"])
        bad["spec_groups"][0]["runtime_gate_tag"] = "[Feature:Kind]"
        require(
            verify_absent_categories(dataclasses.replace(m, upstream_absent_categories=(bad,)), names),
            "false tag claim must be caught",
        )
        # Astra R3 P1-3: EVERY upstream restart/reboot/kill/partition candidate is accounted for by
        # exact name (DaemonRestart x4, kubelet-restart storage specs, ...), with a runtime prerequisite.
        accounted = {n for g in groups.values() for n in g["upstream_specs"]}
        selected_any = {n for n in names if any(focus_selects(f, n) for f in m.focuses)}
        cands = restart_candidates(names)
        require(set(cands) <= accounted | selected_any, f"unaccounted candidates: {sorted(set(cands) - accounted - selected_any)[:5]}")
        daemon = [n for n in names if n.startswith("[sig-apps] DaemonRestart ")]
        require(len(daemon) == 4 and set(daemon) <= set(groups["daemon-restart-over-ssh"]["upstream_specs"]), f"DaemonRestart x4: {daemon}")
        require(len(groups["kubelet-restart-storage-provider-gated"]["upstream_specs"]) + len(
            groups["kubelet-restart-storage-over-ssh"]["upstream_specs"]) >= 100, "kubelet-restart storage specs must be enumerated")
        require(all(len(g["runtime_prerequisite"]) >= 40 for g in groups.values()), "every group needs a runtime prerequisite")
        require(sum(len(g["upstream_specs"]) for g in groups.values()) == len(accounted), "no spec may be accounted twice")
        # Mutation: dropping ONE DaemonRestart spec from its group must be caught by the full-list scan.
        dropped = copy.deepcopy(list(m.upstream_absent_categories))
        for e in dropped:
            for g in e["spec_groups"]:
                if g["id"] == "daemon-restart-over-ssh":
                    g["upstream_specs"] = g["upstream_specs"][1:]
        errs = verify_absent_categories(dataclasses.replace(m, upstream_absent_categories=tuple(dropped)), names)
        require(any("unaccounted" in e and daemon[0] in e for e in errs), f"dropped DaemonRestart spec not caught: {errs[:3]}")
        # Mutation: a NEW upstream restart candidate (future spec list) must be caught.
        novel = "[sig-node] Kubelet should recover pods after the kubelet is restarted [Disruptive] [Serial]"
        errs = verify_absent_categories(m, sorted(names + [novel]))
        require(any("unaccounted" in e and novel in e for e in errs), f"novel restart candidate not caught: {errs[:3]}")
        require(novel in restart_candidates([novel]), "candidate scanner must match kubelet restart specs")
        # Mutation: an empty runtime prerequisite / misnamed spec is rejected by the manifest validator.
        raw = json.loads(DEFAULT_FOCUSES_FILE.read_text(encoding="utf-8"))
        for mut in (
            lambda d: d["upstream_absent_categories"][0]["spec_groups"][0].__setitem__("runtime_prerequisite", ""),
            lambda d: d["upstream_absent_categories"][0]["spec_groups"][0].pop("runtime_prerequisite"),
            lambda d: d["upstream_absent_categories"][0]["spec_groups"][0]["upstream_specs"].append(
                d["upstream_absent_categories"][0]["spec_groups"][1]["upstream_specs"][0]),
        ):
            doc = copy.deepcopy(raw)
            mut(doc)
            try:
                validate_manifest_doc(doc, str(DEFAULT_FOCUSES_FILE), "0" * 64)
            except GateError:
                continue
            raise AssertionError("malformed spec_groups accepted by validate_manifest_doc")
        typo = copy.deepcopy(list(m.upstream_absent_categories))
        typo[0]["spec_groups"][0]["upstream_specs"][0] += " (typo)"
        require(verify_absent_categories(dataclasses.replace(m, upstream_absent_categories=tuple(typo)), names),
                "an accounted spec name absent from the upstream list must be caught")
        require(
            {f.category for f in m.focuses}.isdisjoint(REQUIRED_FAULT_COVERAGE),
            "no e2e.test focus may claim partition / component-restart / reboot credit",
        )
        require(next(f for f in m.focuses if f.id == "node-noexecute-taint-eviction").category == "taint_eviction", "taint focus mislabelled")
        # Regression proof: the R1 focuses really selected zero upstream specs.
        for dead in (
            r"(\[sig-cluster-lifecycle\] Restart \[Disruptive\]|\[sig-node\] Kubelet \[Serial\] \[Slow\] \[Disruptive\])",
            r"(\[sig-node\] NoExecuteTaintManager.*\[Serial\] \[Disruptive\]|\[sig-network\] Network Partition \[Disruptive\])",
            r"\[sig-cluster-lifecycle\] Reboot \[Disruptive\]",
            r"\[sig-node\].*(StaticPod|static pod|mirror pod).*(\[Serial\]|\[Disruptive\])",
        ):
            require(not any(re.search(dead, n) for n in names), f"R1 regex {dead!r} unexpectedly selects specs")
        # The parser handles real `--list-tests` lines.
        parsed = parse_list_tests_output(
            "The following spec names can be used with 'ginkgo run --focus/skip':\n"
            "    k8s.io/kubernetes/test/e2e/node/taints.go:284: [sig-node] NoExecuteTaintManager Single Pod removing taint cancels eviction [Conformance] [Disruptive] [Serial]\n"
        )
        require(parsed == ["[sig-node] NoExecuteTaintManager Single Pod removing taint cancels eviction [Conformance] [Disruptive] [Serial]"], f"bad parse: {parsed}")
        # Optional live proof against a real binary: RK_E2E_TEST_BIN=<path to e2e.test v1.37.3>.
        live_bin = os.environ.get("RK_E2E_TEST_BIN")
        if live_bin:
            res = run_cmd([live_bin, "--list-tests"], clean_kube_env(), 300.0)
            require(cmd_ok(res), f"live --list-tests failed: {describe_cmd(res)}")
            live = sorted(set(parse_list_tests_output(res["stdout"])))
            require(live == names, f"live e2e.test --list-tests differs from fixture ({len(live)} vs {len(names)})")
            live_sha = sha256_file(pathlib.Path(live_bin))
            require(live_sha in m.e2e_sha256_by_platform.values(), f"live e2e.test {live_sha} is not a pinned upstream digest")

    def unit_focus(**over: Any) -> FocusSpec:
        base = dict(
            id="unit-focus",
            category="controller_reconciliation",
            description="unit",
            ginkgo_focus=r"\[sig-apps\] Daemon set .*\[Serial\]",
            ginkgo_skip=r"\[(Feature|FeatureGate|Provider):[^\]]*\]|\[Flaky\]|\[Windows\]",
            required_tags=("[Serial]",),
            required_testcase_patterns=("Deployment|ReplicaSet|DaemonSet|StatefulSet|Daemon set",),
            min_passed=1,
            forbidden_skip_patterns=(),
        )
        base.update(over)
        return FocusSpec(**base)

    def junit_xml(cases: list[tuple[str, str]], props: dict[str, str] | None) -> bytes:
        body = []
        for name, status in cases:
            child = "<skipped/>" if status == "skipped" else ""
            body.append(f'<testcase name={xml_quoteattr(name)} status="{status}">{child}</testcase>')
        props_xml = ""
        if props is not None:
            props_xml = "<properties>" + "".join(
                f"<property name={xml_quoteattr(k)} value={xml_quoteattr(v)}/>" for k, v in props.items()
            ) + "</properties>"
        return (
            '<testsuites><testsuite name="Kubernetes e2e suite" tests="%d" failures="0" errors="0">%s%s</testsuite></testsuites>'
            % (len(cases), props_xml, "".join(body))
        ).encode("utf-8")

    def good_props(focus: FocusSpec) -> dict[str, str]:
        return {
            "SuiteSucceeded": "true",
            "SuiteHasProgrammaticFocus": "false",
            "LabelFilter": "",
            "FocusStrings": focus.ginkgo_focus,
            "SkipStrings": focus.ginkgo_skip,
            "FlakeAttempts": "1",
            "DryRun": "false",
        }

    ok_cmd = {"rc": 0, "timed_out": False, "stdout": "", "stderr": "", "duration_s": 1.0}
    DS_SPEC = "[sig-apps] Daemon set should run and stop simple daemon [Conformance] [Serial]"
    SCHED_RS = "[sig-scheduling] SchedulerPreemption PreemptionExecutionPath runs ReplicaSets to verify preemption running path [Conformance] [Serial]"

    # 5. P1-2: required-skip accounting is exactly focus AND NOT skip.
    def test_required_skip_scoped_to_active_selection() -> None:
        focus = unit_focus()
        doc = parse_junit_bytes(
            junit_xml([("[It] " + DS_SPEC, "passed"), ("[It] " + SCHED_RS, "skipped")], good_props(focus)),
            "junit_01.xml",
        )
        res = evaluate_focus_junit(focus, [doc], ok_cmd, [])
        require(res["verdict"] == "PASS", f"unrelated [sig-scheduling] ReplicaSets skip must not fail [sig-apps]: {res['errors']}")
        require(res["required_skipped"] == 0 and res["unfocused_skipped"] == 1, f"bad skip accounting: {res}")

        # In-focus but excluded by the active skip regex: not required either.
        gated = "[sig-apps] Daemon set should do gated things [Feature:Foo] [Serial]"
        doc = parse_junit_bytes(
            junit_xml([("[It] " + DS_SPEC, "passed"), ("[It] " + gated, "skipped")], good_props(focus)), "junit_01.xml"
        )
        res = evaluate_focus_junit(focus, [doc], ok_cmd, [])
        require(res["verdict"] == "PASS" and res["unfocused_skipped"] == 1, f"skip-regex-excluded spec must not be required: {res['errors']}")

        # Selected (focus AND NOT skip) spec skipped at runtime: required -> FAIL.
        other = "[sig-apps] Daemon set should retry creating failed daemon pods [Conformance] [Serial]"
        doc = parse_junit_bytes(
            junit_xml([("[It] " + DS_SPEC, "passed"), ("[It] " + other, "skipped")], good_props(focus)), "junit_01.xml"
        )
        res = evaluate_focus_junit(focus, [doc], ok_cmd, [])
        require(res["verdict"] == "FAIL" and res["required_skipped"] == 1, "selected spec skipped at runtime must FAIL")

        # Harness level: the fake reports every unselected upstream spec (incl. the
        # [sig-scheduling] ReplicaSets one) as skipped in each focus's JUnit; a green run still passes.
        rc, ledger, _, _ = _invoke_gate_harness(tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {})
        pdb = ledger["runs"][0]["focuses"]["pdb-disruptive-enforcement"]
        require(rc == 0 and pdb["verdict"] == "PASS" and pdb["unfocused_skipped"] > 3000, f"harness skip scoping broken: {ledger['failures']}")

    # 6. P1-3: Ginkgo <properties> DryRun / SuiteSucceeded / filters verified.
    def test_junit_properties_dry_run_and_suite_failed() -> None:
        focus = unit_focus()
        for label, mut, needle in (
            ("dry_run", {"DryRun": "true"}, "dry run"),
            ("suite_failed", {"SuiteSucceeded": "false"}, "SuiteSucceeded"),
            ("programmatic_focus", {"SuiteHasProgrammaticFocus": "true"}, "SuiteHasProgrammaticFocus"),
            ("wrong_focus", {"FocusStrings": ".*"}, "FocusStrings"),
            ("wrong_skip", {"SkipStrings": ""}, "SkipStrings"),
            ("label_filter", {"LabelFilter": "Slow"}, "LabelFilter"),
            ("flake_attempts", {"FlakeAttempts": "3"}, "FlakeAttempts"),
        ):
            props = good_props(focus)
            props.update(mut)
            doc = parse_junit_bytes(junit_xml([("[It] " + DS_SPEC, "passed")], props), "junit_01.xml")
            res = evaluate_focus_junit(focus, [doc], ok_cmd, [])
            require(res["verdict"] == "FAIL" and not res["suite_properties_verified"], f"{label} must FAIL")
            require(any(needle in e for e in res["errors"]), f"{label}: missing {needle!r} error in {res['errors']}")
        doc = parse_junit_bytes(junit_xml([("[It] " + DS_SPEC, "passed")], None), "junit_01.xml")
        res = evaluate_focus_junit(focus, [doc], ok_cmd, [])
        require(res["verdict"] == "FAIL", "JUnit without Ginkgo <properties> must FAIL")
        props = good_props(focus)
        doc = parse_junit_bytes(junit_xml([("[It] " + DS_SPEC, "passed")], props), "junit_01.xml")
        doc["suites"][0]["properties"]["DryRun"] = ["false", "true"]
        res = evaluate_focus_junit(focus, [doc], ok_cmd, [])
        require(res["verdict"] == "FAIL", "conflicting duplicate DryRun properties must FAIL")
        doc = parse_junit_bytes(junit_xml([("[It] " + DS_SPEC, "passed")], good_props(focus)), "junit_01.xml")
        res = evaluate_focus_junit(focus, [doc], ok_cmd, [])
        require(res["verdict"] == "PASS" and res["suite_properties_verified"], f"good properties must PASS: {res['errors']}")

        for mode in ("dry_run_true", "suite_succeeded_false", "missing_properties", "wrong_focus_prop", "flake_attempts_prop"):
            rc, ledger, _, _ = _invoke_gate_harness(
                tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {"mode": mode, "target_run": 2}, {}
            )
            require(rc == 1 and ledger["verdict"] == "FAIL", f"JUnit property mode={mode} must FAIL")
            require(ledger["counts_for_gate"] is False, f"mode={mode} must not count")
            require(ledger["runs"][1]["focuses"][TARGET]["verdict"] == "FAIL", f"mode={mode} target focus must FAIL")

    # 7. Full green-path 3-consecutive-run hermetic gate (+ P1-4 pinning evidence).
    green_ledger_box: list[dict[str, Any]] = []

    def test_green_3_consecutive_runs() -> None:
        rc, ledger, e2e_st, kc_st = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}
        )
        require(rc == 0, f"expected PASS rc=0, got {rc}, failures={ledger['failures']}")
        require(ledger["verdict"] == "PASS", f"expected PASS verdict: {ledger['failures']}")
        # A fake e2e.test is never the pinned upstream binary: the run is diagnostic and never counts.
        require(ledger["counts_for_gate"] is False, "a fake e2e.test must never earn counts_for_gate=True")
        blockers = ledger["release_credit_blockers"]
        require(any("not in release-gate mode" in b for b in blockers), f"missing non-gate blocker: {blockers}")
        require(any("is not the pinned upstream" in b for b in blockers), f"missing binary-pin blocker: {blockers}")
        require(any("pin came from 'cli'" in b for b in blockers), f"missing pin-source blocker: {blockers}")
        require(ledger["binary"]["pin_source"] == "cli" and ledger["binary"]["platform"] == host_platform(), f"binary: {ledger['binary']}")
        require(ledger["companion_gates"]["mode"] == "verified" and ledger["gate_exclusions"] == [], "companion evidence must verify")
        wc = ledger["workdir_cleanup"]
        require(wc["created"] and wc["removed"] and wc["credentials_removed"] and not wc["errors"], f"workdir cleanup: {wc}")
        require(not pathlib.Path(wc["path"]).exists(), "private workdir must be gone")
        require(ledger["cluster_safety"]["cluster_uid"] == FAKE_KUBE_SYSTEM_UID, "cluster uid must be the kube-system uid")
        require(all(run["post_run_recovery"]["namespace_uids_compared"] for run in ledger["runs"]), "namespace uids not compared")
        require(ledger["completed_runs"] == 3, f"expected 3 runs, got {ledger['completed_runs']}")
        require(ledger["protobuf_enforcement"]["verified"] is True, "protobuf not verified")
        require(ledger["binary"]["actual_sha256"] == fake_e2e_sha, "binary sha256 mismatch")
        require(ledger["cluster_safety"]["kubeconfig_pinned"] is True, "kubeconfig must be pinned")
        require(e2e_st["list_calls"] == 1, "staged e2e.test --list-tests must run once in preflight")
        manifest = load_manifest(DEFAULT_FOCUSES_FILE)
        require(
            len(e2e_st["invocations"]) == 3 * len(manifest.focuses),
            f"expected {3 * len(manifest.focuses)} invocations, got {len(e2e_st['invocations'])}",
        )
        for f in manifest.focuses:
            for run in ledger["runs"]:
                require(run["focuses"][f.id]["passed"] == f.min_passed, f"{f.id}: every selected spec must pass")
        for inv in e2e_st["invocations"]:
            argv = inv["argv"]
            require(f"--kube-api-content-type={PROTOBUF_CONTENT_TYPE}" in argv, f"missing protobuf flag: {argv}")
            require("--ginkgo.flake-attempts=1" in argv, f"missing flake-attempts=1: {argv}")
            require(f"--context={CTX}" in argv, f"e2e.test child missing pinned --context: {argv}")
            require(inv["kubeconfig"].endswith("/" + PINNED_KUBECONFIG_NAME), f"e2e.test not on pinned kubeconfig: {inv['kubeconfig']}")
            require(inv["kubeconfig"] != str(good_kc), "e2e.test must never reopen the mutable source kubeconfig")
            require(inv["kubeconfig_mode"] == 0o600, f"pinned kubeconfig mode {inv['kubeconfig_mode']!r} != 0600")
            require(inv["kubeconfig_server"] == _SELFTEST_KC["server"], f"pinned server: {inv['kubeconfig_server']}")
        for idx, call in enumerate(kc_st["calls"]):
            require(f"--context={CTX}" in call, f"kubectl child missing --context: {call}")
            kc_args = [a for a in call if a.startswith("--kubeconfig=")]
            if idx == 0:
                require(call[2:5] == ["config", "view", "--minify"] and kc_args == [f"--kubeconfig={good_kc}"], f"first kubectl call must minify the source: {call}")
            else:
                require(len(kc_args) == 1 and kc_args[0].endswith("/" + PINNED_KUBECONFIG_NAME), f"kubectl child not on pinned kubeconfig: {call}")
        require(
            any(c[2:4] == ["get", "clusterroles"] for c in kc_st["calls"])
            and any(c[2:4] == ["get", "clusterrolebindings"] for c in kc_st["calls"]),
            "cluster RBAC must be inventoried",
        )
        green_ledger_box.append(ledger)

    # 8. P1-4: endpoint overrides rejected; mutable source kubeconfig can never retarget.
    def test_kubeconfig_pinning_and_endpoint_overrides() -> None:
        for bad in ("--host=https://evil.example:6443", "-host=https://evil.example:6443", "--host", "-host",
                    "--kubeconfig=/tmp/other", "--context=other", "--provider=gce", "--num-nodes=1"):
            expect_gate_error(lambda bad=bad: validate_extra_e2e_args([bad]), f"extra arg {bad}")
            rc, ledger, e2e_st, kc_st = _invoke_gate_harness(
                tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, extra_cli=[f"--extra-e2e-arg={bad}"]
            )
            require(rc == 1 and ledger["verdict"] == "FAIL", f"--extra-e2e-arg {bad} must FAIL")
            require(len(kc_st["calls"]) == 0 and len(e2e_st["invocations"]) == 0, f"{bad} must block before any child")

        # Source kubeconfig rewritten to a different (production) API server mid-run.
        mutable_kc = _make_fake_kubeconfig(tmp / "mutable.kubeconfig")
        rc, ledger, e2e_st, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, mutable_kc,
            {"mode": "mutate_kubeconfig", "orig_kubeconfig": str(mutable_kc)}, {},
        )
        require("evil.prod.example" in mutable_kc.read_text(encoding="utf-8"), "fake must have rewritten the source kubeconfig")
        require(rc == 0 and ledger["verdict"] == "PASS", f"pinned run must be unaffected: {ledger['failures']}")
        for inv in e2e_st["invocations"]:
            require(inv["kubeconfig_server"] == _SELFTEST_KC["server"], f"child saw retargeted server {inv['kubeconfig_server']}")
            require(f"--context={CTX}" in inv["argv"], "child must keep the pinned context")

        # Source kubeconfig changes between parse and snapshot -> refuse.
        rc, ledger, e2e_st, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, _make_fake_kubeconfig(tmp / "racy.kubeconfig"), {},
            {"fault": "minify_mutates_source"},
        )
        require(rc == 1 and any("changed during preflight" in f for f in ledger["failures"]), f"racy kubeconfig must FAIL: {ledger['failures']}")
        require(len(e2e_st["invocations"]) == 0, "no e2e.test run on a moving kubeconfig")

        # Snapshot must be single-context.
        rc, ledger, e2e_st, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {"fault": "minify_two_contexts"}
        )
        require(rc == 1 and len(e2e_st["invocations"]) == 0, "multi-context snapshot must FAIL before e2e.test")

        # No current-context fallback ambiguity: explicit --context is forwarded everywhere.
        rc, ledger, e2e_st, kc_st = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, extra_cli=["--context", CTX]
        )
        require(rc == 0 and all(f"--context={CTX}" in inv["argv"] for inv in e2e_st["invocations"]), "explicit --context must be forwarded")

        # P1-4: routing / identity indirection in the flattened snapshot is refused BEFORE any other child.
        for label, kstate, needle in (
            ("proxy-url", {"minify_cluster_extra": {"proxy-url": "http://evil.invalid:3128"}}, "proxy-url"),
            ("tls-server-name", {"minify_cluster_extra": {"tls-server-name": "other.example"}}, "tls-server-name"),
            ("ca-file", {"minify_cluster_extra": {"certificate-authority": "/etc/evil/ca.crt"}}, "certificate-authority"),
            ("as", {"minify_user_extra": {"as": "system:admin"}}, "'as'"),
            ("as-groups", {"minify_user_extra": {"as-groups": ["system:masters"]}}, "as-groups"),
            ("as-uid", {"minify_user_extra": {"as-uid": "0"}}, "as-uid"),
            ("as-user-extra", {"minify_user_extra": {"as-user-extra": {"k": ["v"]}}}, "as-user-extra"),
            ("exec", {"minify_user_extra": {"exec": {"command": "evil"}}}, "exec"),
            ("auth-provider", {"minify_user_extra": {"auth-provider": {"name": "oidc"}}}, "auth-provider"),
            ("tokenFile", {"minify_user_extra": {"tokenFile": "/var/run/evil-token"}}, "tokenFile"),
            ("client-key-file", {"minify_user_extra": {"client-key": "/etc/evil/key.pem"}}, "client-key"),
            ("extensions", {"minify_top_extra": {"extensions": [{"name": "x", "extension": {}}]}}, "extensions"),
            ("unknown-field", {"minify_cluster_extra": {"disable-compression": True}}, "unsupported field"),
            ("preferences", {"minify_top_extra": {"preferences": {"colors": True}}}, "preferences"),
            ("duplicate-key", {"minify_raw": '{"apiVersion": "v1", "apiVersion": "v1"}'}, "duplicate JSON object key"),
            ("nan", {"minify_raw": '{"apiVersion": NaN}'}, "non-standard JSON constant"),
        ):
            rc, ledger, e2e_st, kc_st = _invoke_gate_harness(tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, kstate)
            require(rc == 1 and ledger["counts_for_gate"] is False, f"snapshot {label} must FAIL")
            require(len(e2e_st["invocations"]) == 0 and len(kc_st["calls"]) == 1, f"snapshot {label}: no child beyond config view: {kc_st['calls']}")
            require(any(needle in f for f in ledger["failures"]), f"snapshot {label}: {ledger['failures']}")
            require(ledger["cluster_safety"]["kubeconfig_pinned"] is False, f"snapshot {label} must not be pinned")
        # Source kubeconfig with identity/routing keys: refused before ANY child (even config view).
        for label, kc_path in (
            ("yaml-as", _make_fake_kubeconfig(tmp / "as.kubeconfig", extra_yaml="    as: system:admin\n")),
            ("yaml-proxy", _make_fake_kubeconfig(tmp / "proxy.kubeconfig", extra_yaml="    proxy-url: http://evil.invalid:3128\n")),
            ("yaml-exec", _make_fake_kubeconfig(tmp / "exec.kubeconfig", extra_yaml="    exec:\n      command: evil\n")),
        ):
            rc, ledger, e2e_st, kc_st = _invoke_gate_harness(tmp, fake_e2e, fake_e2e_sha, fake_kubectl, kc_path, {}, {})
            require(rc == 1 and len(kc_st["calls"]) == 0 and e2e_st["list_calls"] == 0, f"source {label} must FAIL before any child")
            require(any("forbidden routing/identity" in f for f in ledger["failures"]), f"source {label}: {ledger['failures']}")
        json_kc = tmp / "token-file.json.kubeconfig"
        json_kc.write_text(json.dumps({
            "apiVersion": "v1", "kind": "Config", "current-context": CTX,
            "clusters": [{"name": "rk-disruptive-ha", "cluster": {"server": "https://10.250.0.10:6443"}}],
            "contexts": [{"name": CTX, "context": {"cluster": "rk-disruptive-ha", "user": "u"}}],
            "users": [{"name": "u", "user": {"tokenFile": "/tmp/t"}}],
        }), encoding="utf-8")
        rc, ledger, e2e_st, kc_st = _invoke_gate_harness(tmp, fake_e2e, fake_e2e_sha, fake_kubectl, json_kc, {}, {})
        require(rc == 1 and len(kc_st["calls"]) == 0, "JSON source tokenFile must FAIL before any child")
        # Proxy / KUBECONFIG variables never reach any child.
        bad_env = {"HTTPS_PROXY": "http://evil.invalid:3128", "http_proxy": "http://evil.invalid:3128",
                   "ALL_PROXY": "socks5://evil.invalid:1080", "no_proxy": "*", "KUBECONFIG": "/nonexistent/evil"}
        rc, ledger, e2e_st, kc_st = _invoke_gate_harness(tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, extra_env=bad_env)
        require(rc == 0, f"proxy env run should pass with a stripped env: {ledger['failures']}")
        seen = kc_st["env_seen"] + [inv["env"] for inv in e2e_st["invocations"]]
        require(
            seen and all(v is None for env in seen for k, v in env.items() if k not in ("KUBECTL_KUBERC", "HOME")),
            f"proxy/KUBECONFIG leaked to a child: {seen[:2]}",
        )
        # Astra R3 P1-6: every child runs with kuberc disabled and a private, harness-owned HOME.
        homes = {env.get("HOME") for env in seen}
        require(all(env.get("KUBECTL_KUBERC") == "false" for env in seen), f"KUBECTL_KUBERC not forced off: {seen[:2]}")
        require(len(homes) == 1 and str(ledger["workdir_cleanup"]["path"]) in str(next(iter(homes))),
                f"children must share the private workdir HOME: {homes}")
        require(clean_kube_env(bad_env, home="/h") == {"KUBECTL_KUBERC": "false", "HOME": "/h"},
                "clean_kube_env must strip proxy/KUBECONFIG vars and pin kuberc off + private HOME")
        # A caller's HOME (with ~/.kube/kuberc defaults) or KUBECTL_KUBERC=<path> never leaks.
        leaky = {"HOME": "/home/operator", "KUBECTL_KUBERC": "/home/operator/.kube/kuberc", "KUBERC": "x", "PATH": "/bin"}
        require(clean_kube_env(leaky, home="/h") == {"KUBECTL_KUBERC": "false", "HOME": "/h", "PATH": "/bin"},
                f"kuberc/HOME leaked: {clean_kube_env(leaky, home='/h')}")

    # 9. P1-5: --clean-start refused; namespace loss and cluster RBAC leaks fail recovery.
    def test_namespace_loss_and_cluster_rbac_leaks() -> None:
        for bad in ("--clean-start", "--clean-start=true", "-clean-start", "-clean-start=1", "--delete-namespace=false"):
            rc, ledger, e2e_st, kc_st = _invoke_gate_harness(
                tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, extra_cli=[f"--extra-e2e-arg={bad}"]
            )
            require(rc == 1 and len(e2e_st["invocations"]) == 0, f"{bad} must be refused before e2e.test")
        for fault, needle in (
            ("replaced_namespace", "replaced (metadata.uid changed"),
            ("replaced_kube_system", "replaced (metadata.uid changed"),
            ("deleted_namespace", "pre-existing namespaces disappeared"),
            ("leaked_clusterrole", "leaked clusterroles"),
            ("deleted_clusterrole", "pre-existing clusterroles disappeared"),
            ("leaked_clusterrolebinding", "leaked clusterrolebindings"),
            ("mutated_clusterrolebinding", "clusterrolebindings grants mutated"),
        ):
            rc, ledger, _, _ = _invoke_gate_harness(
                tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {"fault": fault, "fault_after_run": 1}
            )
            post = ledger["runs"][0]["post_run_recovery"]
            require(rc == 1 and ledger["verdict"] == "FAIL" and ledger["counts_for_gate"] is False, f"{fault} must FAIL")
            require(post["healthy"] is False and any(needle in e for e in post["errors"]), f"{fault}: {post['errors']}")
        # P1-5: a baseline namespace without a uid cannot be identity-checked -> refused before e2e.test.
        rc, ledger, e2e_st, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {"namespace_uids": {"rk-preexisting-app": ""}}
        )
        require(rc == 1 and len(e2e_st["invocations"]) == 0, "uid-less baseline namespace must FAIL before e2e.test")
        require(any("without metadata.uid" in f for f in ledger["failures"]), f"uid-less baseline: {ledger['failures']}")
        require(diff_namespace_uids({"a": "1"}, {"a": "2"}) == ([], [], ["a"]), "uid change must be a replacement")
        require(diff_namespace_uids({"a": "1"}, {"a": ""}) == ([], [], ["a"]), "empty uid must be a replacement")
        require(diff_namespace_uids({"a": "1"}, {"a": "1", "b": "3"}) == (["b"], [], []), "leak accounting")
        base = {"clusterroles": {"a": "1"}, "clusterrolebindings": {"b": "2"}}
        require(diff_cluster_rbac(base, copy.deepcopy(base)) == [], "identical RBAC must not drift")
        require(len(diff_cluster_rbac(base, {"clusterroles": {"a": "1", "x": "3"}, "clusterrolebindings": {"b": "9"}})) == 2, "RBAC drift undercounted")

    # 10. P1-7: focus report dirs are exclusive, fresh, and never escape the run dir.
    def test_focus_id_traversal_and_fresh_report_dirs() -> None:
        root = pathlib.Path(tempfile.mkdtemp(prefix="fresh-", dir=str(tmp)))
        os.chmod(root, 0o700)
        rfd = open_dir_nofollow(root)
        try:
            (root / "stale").mkdir(mode=0o700)
            (root / "stale" / "junit_01.xml").write_text("<testsuite/>", encoding="utf-8")
            expect_gate_error(lambda: create_fresh_dir_at(rfd, "stale"), "pre-existing dir")
            os.symlink(str(tmp), root / "linked")
            expect_gate_error(lambda: create_fresh_dir_at(rfd, "linked"), "pre-existing symlink")
            for bad in ("..", ".", "../x", "/abs", "a/b", ""):
                expect_gate_error(lambda bad=bad: create_fresh_dir_at(rfd, bad), f"unsafe name {bad!r}")
            ffd = create_fresh_dir_at(rfd, "fresh-focus")
            try:
                require(listdir_fd(ffd) == [] and same_inode(root / "fresh-focus", ffd), "fresh dir must be empty and pinned")
                require(stat.S_IMODE(os.fstat(ffd).st_mode) == 0o700, "fresh dir must be 0700")
            finally:
                os.close(ffd)
        finally:
            os.close(rfd)
        base_doc = json.loads(DEFAULT_FOCUSES_FILE.read_text(encoding="utf-8"))
        for bad_id in ("../../../tmp/evidence", "/tmp/evidence"):
            d = copy.deepcopy(base_doc)
            d["focuses"][0]["id"] = bad_id
            bad_manifest = tmp / f"bad-id-{secrets.token_hex(4)}.json"
            bad_manifest.write_text(json.dumps(d), encoding="utf-8")
            rc, ledger, e2e_st, kc_st = _invoke_gate_harness(
                tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, focuses_file=bad_manifest
            )
            require(rc == 1 and len(e2e_st["invocations"]) == 0 and len(kc_st["calls"]) == 0, f"focus id {bad_id!r} must be rejected up front")

    # 11. P1-8: reduced topology / skipped system-pod recovery never count.
    def test_reduced_topology_and_skipped_system_pods_never_count() -> None:
        for cli in (["--min-control-plane-nodes", "1"], ["--min-nodes", "1"], ["--skip-system-pod-check"]):
            rc, ledger, e2e_st, _ = _invoke_gate_harness(
                tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {"control_plane_count": 1}, extra_cli=cli,
                release=True,
            )
            require(rc == 1 and ledger["counts_for_gate"] is False and len(e2e_st["invocations"]) == 0, f"release mode must refuse {cli}")
        rc, ledger, _, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {"control_plane_count": 1},
            extra_cli=["--allow-non-gate-runs", "--min-control-plane-nodes", "1"],
        )
        require(rc == 0 and ledger["verdict"] == "PASS", f"non-gate reduced-CP run should pass locally: {ledger['failures']}")
        require(ledger["counts_for_gate"] is False and any("control-plane" in b for b in ledger["release_credit_blockers"]), "reduced CP must never count")
        rc, ledger, _, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {},
            extra_cli=["--allow-non-gate-runs", "--skip-system-pod-check"],
        )
        require(rc == 0 and ledger["verdict"] == "PASS", f"non-gate skip-system-pod run should pass locally: {ledger['failures']}")
        require(ledger["counts_for_gate"] is False and any("kube-system" in b for b in ledger["release_credit_blockers"]), "skipped system pods must never count")

    # 12. P1-9: a one-focus (custom) manifest can never earn release credit.
    def test_custom_one_focus_manifest_never_counts() -> None:
        d = json.loads(DEFAULT_FOCUSES_FILE.read_text(encoding="utf-8"))
        # A reduced manifest that silently drops the focus selecting a restart candidate
        # ("Daemon set should rollback without unnecessary restarts") fails closed (R3 P1-3).
        hidden = copy.deepcopy(d)
        hidden["focuses"] = [f for f in d["focuses"] if f["id"] == "pdb-disruptive-enforcement"]
        hid = tmp / "hides-candidate.json"
        hid.write_text(json.dumps(hidden, indent=2), encoding="utf-8")
        rc, ledger, e2e_st, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, focuses_file=hid
        )
        require(rc == 1 and not e2e_st["invocations"], "a manifest hiding a restart candidate must FAIL before any focus")
        require(any("unaccounted upstream restart" in f and "Daemon set should rollback" in f for f in ledger["failures"]),
                f"hidden candidate not reported: {ledger['failures'][:3]}")
        d["focuses"] = [f for f in d["focuses"] if f["id"] == "daemonset-serial-reconciliation"]
        one = tmp / "one-focus.json"
        one.write_text(json.dumps(d, indent=2), encoding="utf-8")
        rc, ledger, e2e_st, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, focuses_file=one
        )
        require(len(e2e_st["invocations"]) == 3, "one-focus manifest should run its single focus 3 times")
        require(ledger["verdict"] == "PASS", f"custom manifest run itself may pass: {ledger['failures']}")
        require(ledger["counts_for_gate"] is False, "a one-focus manifest must NEVER set counts_for_gate=True")
        require(any("custom/reduced focus manifest" in b for b in ledger["release_credit_blockers"]), "missing custom-manifest blocker")
        require(any("missing required focuses" in b for b in ledger["release_credit_blockers"]), "missing release-focus blocker")

    # 13. P1-10: execution errors always publish a FAIL ledger over a previous PASS.
    def test_execution_error_overwrites_prior_pass_ledger() -> None:
        prior = {"gate": GATE, "verdict": "PASS", "counts_for_gate": True, "failures": []}
        rc, ledger, e2e_st, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, str(tmp / "missing-bin" / "kubectl"), good_kc, {}, {}, prior_ledger=prior
        )
        require(rc == 1 and ledger["verdict"] == "FAIL" and ledger["counts_for_gate"] is False, "missing kubectl must FAIL")
        require(any("FileNotFoundError" in f for f in ledger["failures"]), f"missing kubectl not recorded: {ledger['failures']}")
        require(len(e2e_st["invocations"]) == 0, "no e2e.test run without kubectl")
        # Missing e2e.test binary path also fails closed over a prior PASS.
        rc, ledger, _, _ = _invoke_gate_harness(
            tmp, tmp / "missing-bin" / "e2e.test", fake_e2e_sha, fake_kubectl, good_kc, {}, {}, prior_ledger=prior
        )
        require(rc == 1 and ledger["verdict"] == "FAIL", "missing e2e.test must FAIL over a prior PASS")
        # Atomic publish replaces a symlink at --ledger-out instead of writing through it.
        victim = tmp / "victim.json"
        victim.write_text("untouched", encoding="utf-8")
        link = tmp / f"ledger-link-{secrets.token_hex(4)}.json"
        os.symlink(victim, link)
        write_ledger_atomic(link, {"verdict": "FAIL"})
        require(victim.read_text(encoding="utf-8") == "untouched", "ledger write followed a symlink")
        require(not link.is_symlink() and json.loads(link.read_text(encoding="utf-8"))["verdict"] == "FAIL", "ledger not published")

    # 14. Missing / mismatched / symlink e2e.test SHA-256.
    def test_sha256_pin_enforcement() -> None:
        rc, ledger, e2e_st, _ = _invoke_gate_harness(tmp, fake_e2e, None, fake_kubectl, good_kc, {}, {})
        require(rc == 1 and ledger["verdict"] == "FAIL", "missing SHA-256 must FAIL")
        require(ledger["counts_for_gate"] is False, "failed run must not count for gate")
        require(len(e2e_st["invocations"]) == 0 and e2e_st["list_calls"] == 0, "e2e.test must not execute without SHA-256 pin")

        bad_sha = ("0" if fake_e2e_sha[0] != "0" else "1") + fake_e2e_sha[1:]
        rc, ledger, e2e_st, _ = _invoke_gate_harness(tmp, fake_e2e, bad_sha, fake_kubectl, good_kc, {}, {})
        require(rc == 1 and ledger["verdict"] == "FAIL", "mismatched SHA-256 must FAIL")
        require(len(e2e_st["invocations"]) == 0 and e2e_st["list_calls"] == 0, "e2e.test must not execute on SHA-256 mismatch")

        sym = tmp / "e2e.symlink"
        if not sym.is_symlink():
            os.symlink(fake_e2e, sym)
        rc, ledger, e2e_st, _ = _invoke_gate_harness(tmp, sym, fake_e2e_sha, fake_kubectl, good_kc, {}, {})
        require(rc == 1 and ledger["verdict"] == "FAIL", "symlink e2e.test must FAIL")
        require(len(e2e_st["invocations"]) == 0, "symlink e2e.test must never execute")

    # 15. Missing protobuf flag / JSON downgrade (unit + kubeconfig + env + CLI + runtime output).
    def test_protobuf_enforcement_and_downgrades() -> None:
        require(len(verify_protobuf_invocation(["e2e.test", "--ginkgo.flake-attempts=1"], {})) > 0, "missing protobuf flag must be rejected")
        require(
            len(verify_protobuf_invocation(["e2e.test", "--kube-api-content-type=application/json", "--ginkgo.flake-attempts=1"], {})) > 0,
            "JSON content-type must be rejected",
        )
        require(
            len(
                verify_protobuf_invocation(
                    [
                        "e2e.test",
                        f"--kube-api-content-type={PROTOBUF_CONTENT_TYPE}",
                        "--kube-api-content-type=application/json",
                        "--ginkgo.flake-attempts=1",
                    ],
                    {},
                )
            )
            > 0,
            "duplicate content-type override must be rejected",
        )
        require(
            len(verify_protobuf_invocation(["e2e.test", f"--kube-api-content-type={PROTOBUF_CONTENT_TYPE}", "--ginkgo.flake-attempts=2"], {})) > 0,
            "flake-attempts=2 must be rejected",
        )
        rc, ledger, e2e_st, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, extra_env={"KUBE_API_CONTENT_TYPE": "application/json"}
        )
        require(rc == 1 and ledger["verdict"] == "FAIL", "env JSON downgrade must FAIL")
        require(len(e2e_st["invocations"]) == 0, "e2e.test must not run under env JSON downgrade")

        json_kc = _make_fake_kubeconfig(tmp / "json-downgrade.kubeconfig", extra_yaml="preferences:\n  contentType: application/json\n")
        rc, ledger, e2e_st, _ = _invoke_gate_harness(tmp, fake_e2e, fake_e2e_sha, fake_kubectl, json_kc, {}, {})
        require(rc == 1 and ledger["verdict"] == "FAIL", "kubeconfig JSON downgrade must FAIL")
        require(len(e2e_st["invocations"]) == 0, "e2e.test must not run with kubeconfig JSON downgrade")

        rc, ledger, e2e_st, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {},
            extra_cli=["--extra-e2e-arg=--kube-api-content-type=application/json"],
        )
        require(rc == 1 and ledger["verdict"] == "FAIL", "--extra-e2e-arg JSON override must FAIL")
        require(len(e2e_st["invocations"]) == 0, "e2e.test must not run with blocked extra arg")

        rc, ledger, _, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {"mode": "json_downgrade", "target_run": 3}, {}
        )
        require(rc == 1 and ledger["verdict"] == "FAIL", "runtime JSON downgrade must FAIL")
        require(ledger["protobuf_enforcement"]["downgrade_detected"] is True, "downgrade flag must be True")

    # 16. < 3 runs rejected in release-gate mode, and non-gate runs never count for gate.
    def test_runs_minimum_enforcement() -> None:
        for bad_runs in (0, 1, 2):
            rc, ledger, e2e_st, _ = _invoke_gate_harness(
                tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, runs=bad_runs, release=True
            )
            require(rc == 1 and ledger["verdict"] == "FAIL", f"--runs {bad_runs} must FAIL in release-gate mode")
            require(ledger["counts_for_gate"] is False, f"--runs {bad_runs} must have counts_for_gate=False")
            require(len(e2e_st["invocations"]) == 0, f"e2e.test must not run when --runs {bad_runs} rejected")

        rc, ledger, _, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, runs=2, extra_cli=["--allow-non-gate-runs"]
        )
        require(rc == 0 and ledger["verdict"] == "PASS", f"explicit --allow-non-gate-runs --runs 2 should pass locally: {ledger['failures']}")
        require(ledger["counts_for_gate"] is False, "non-gate 2-run execution must NEVER set counts_for_gate=True")

    # 17. Run 1 & 2 pass + Run 3 fail / flake / skip / monotonic regression rejected.
    def test_run3_failures_flakes_skips_and_regressions() -> None:
        for mode in ("fail_case", "skip_required", "flake_attr", "flake_duplicate", "flake_stdout", "drop_spec_monotonic"):
            rc, ledger, _, _ = _invoke_gate_harness(
                tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {"mode": mode, "target_run": 3}, {}
            )
            require(rc == 1 and ledger["verdict"] == "FAIL", f"mode={mode} on run 3 must FAIL")
            require(ledger["counts_for_gate"] is False, f"mode={mode} must have counts_for_gate=False")
            require(ledger["completed_runs"] == 3, f"mode={mode} expected 3 runs recorded")
            require(ledger["runs"][0]["verdict"] == "PASS", f"mode={mode} run 1 should have passed: {ledger['failures']}")
            require(ledger["runs"][1]["verdict"] == "PASS", f"mode={mode} run 2 should have passed")
            require(ledger["runs"][2]["verdict"] == "FAIL", f"mode={mode} run 3 must FAIL")
            if mode == "drop_spec_monotonic":
                require(ledger["regression_check"]["monotonic_pass_sets"] is False, "drop_spec_monotonic must trip monotonic_pass_sets=False")

    # 18. Silent 0-test match (runtime and --list-tests preflight), missing tag, missing/malformed/XXE/symlink JUnit.
    def test_junit_and_zero_match_rejections() -> None:
        for mode in ("zero_match", "missing_tag", "no_junit", "malformed_xml", "xxe_xml", "symlink_junit", "suite_failure_attr"):
            rc, ledger, _, _ = _invoke_gate_harness(
                tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {"mode": mode, "target_run": 1}, {}
            )
            require(rc == 1 and ledger["verdict"] == "FAIL", f"JUnit mode={mode} must FAIL")
            require(ledger["counts_for_gate"] is False, f"JUnit mode={mode} must not count for gate")
        rc, ledger, e2e_st, kc_st = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {"mode": "list_zero_match"}, {}
        )
        require(rc == 1 and len(e2e_st["invocations"]) == 0 and len(kc_st["calls"]) == 0, "zero --list-tests selection must FAIL in preflight")
        require(any("selects 0 upstream spec" in f for f in ledger["failures"]), f"zero selection not reported: {ledger['failures']}")
        unk = parse_junit_bytes(b'<testsuite name="e2e" tests="1"><testcase name="x" status="weird"/></testsuite>', "junit_unk.xml")
        require(unk["cases"][0]["status"] == "failed", "unknown status must classify as failed")

    # 19. Inter-run unhealthy node / taint / cordon / leaked namespace / terminating ns / readyz / topology.
    def test_inter_run_recovery_and_topology_checks() -> None:
        for fault in ("node_not_ready", "node_tainted", "node_cordoned", "leaked_namespace", "terminating_namespace", "readyz_fail", "unhealthy_sys_pod"):
            rc, ledger, _, _ = _invoke_gate_harness(
                tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {"fault": fault, "fault_after_run": 1}
            )
            require(rc == 1 and ledger["verdict"] == "FAIL", f"inter-run fault={fault} must FAIL")
            require(ledger["counts_for_gate"] is False, f"fault={fault} must not count for gate")
            require(ledger["runs"][0]["post_run_recovery"]["healthy"] is False, f"fault={fault} must fail post_run_recovery")

        rc, ledger, e2e_st, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {"node_count": 2, "control_plane_count": 2}
        )
        require(rc == 1 and ledger["verdict"] == "FAIL", "2-node cluster must fail --require-multi-node")
        require(len(e2e_st["invocations"]) == 0, "e2e.test must not run on insufficient topology")

        rc, ledger, e2e_st, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {"node_count": 3, "control_plane_count": 1}
        )
        require(rc == 1 and ledger["verdict"] == "FAIL", "1-CP cluster must fail default 3-CP HA check")
        require(len(e2e_st["invocations"]) == 0, "e2e.test must not run with insufficient control-plane nodes")

        # Astra R3 P1-8: 3 Ready nodes but 0 control-plane labels and 0 schedulable nodes after a run
        # must fail the recovery probe itself (floors re-applied at every recovery boundary).
        rc, ledger, e2e_st, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {"fault": "floors_lost", "fault_after_run": 1}
        )
        post = ledger["runs"][0]["post_run_recovery"]
        require(rc == 1 and ledger["verdict"] == "FAIL" and ledger["counts_for_gate"] is False, "floors_lost must FAIL")
        require(post["healthy"] is False and post["topology_floors_checked"] is True, f"floors_lost recovery: {post}")
        require(post["ready_count"] == 3 and post["node_count"] == 3 and post["readyz_ok"] is True,
                f"floors_lost must keep 3/3 Ready nodes: {post}")
        require(any("topology floor violated" in e and "control-plane" in e for e in post["errors"]), f"{post['errors']}")
        green_post = green_ledger_box[0]["runs"][2]["post_run_recovery"] if green_ledger_box else None
        require(green_post is not None and green_post["topology_floors_checked"] is True, "green probes must record floors checked")
        # Unit: the floors are evaluated at the probe even when only readiness is otherwise green.
        floors = {"require_multi_node": True, "min_nodes": 3, "min_control_plane_nodes": 3, "min_worker_nodes": 0}
        topo = {"node_count": 3, "ready_count": 3, "control_plane_count": 0, "schedulable_count": 0, "nodes": []}
        require(judge_topology(topo, floors["require_multi_node"], floors["min_nodes"], floors["min_control_plane_nodes"],
                               floors["min_worker_nodes"]), "judge_topology must flag 0 CP / 0 schedulable")

        # Astra R3 P1-9: a Running kube-system pod with PodReady=False and EMPTY containerStatuses
        # is not recovered (vacuous all() over [] must never pass).
        rc, ledger, _, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {"fault": "pod_not_ready_empty_status", "fault_after_run": 1}
        )
        post = ledger["runs"][0]["post_run_recovery"]
        require(rc == 1 and ledger["counts_for_gate"] is False and post["healthy"] is False, f"empty-status pod must FAIL: {post}")
        running = lambda st: {"items": [{"metadata": {"name": "p"}, "status": {"phase": "Running", **st}}]}  # noqa: E731
        ready_true = [{"type": "Ready", "status": "True"}]
        for label, doc, want_bad in (
            ("ready-empty", running({"conditions": [{"type": "Ready", "status": "False"}], "containerStatuses": []}), True),
            ("cond-true-empty", running({"conditions": ready_true, "containerStatuses": []}), True),
            ("cond-true-missing", running({"conditions": ready_true}), True),
            ("cond-false-ready-containers", running({"conditions": [{"type": "Ready", "status": "False"}],
                                                      "containerStatuses": [{"ready": True}]}), True),
            ("no-conditions", running({"containerStatuses": [{"ready": True}]}), True),
            ("dup-ready-cond", running({"conditions": ready_true + [{"type": "Ready", "status": "False"}],
                                        "containerStatuses": [{"ready": True}]}), True),
            ("truthy-not-true", running({"conditions": ready_true, "containerStatuses": [{"ready": 1}]}), True),
            ("pending", {"items": [{"metadata": {"name": "p"}, "status": {"phase": "Pending"}}]}, True),
            ("healthy", running({"conditions": ready_true, "containerStatuses": [{"ready": True}, {"ready": True}]}), False),
            ("succeeded", {"items": [{"metadata": {"name": "j"}, "status": {"phase": "Succeeded"}}]}, False),
        ):
            got = summarize_system_pods(doc)["unhealthy"]
            require(bool(got) == want_bad, f"system pod case {label}: unhealthy={got}")

        non_rk_sv = {"major": "1", "minor": "37", "gitVersion": "v1.37.3", "gitCommit": "upstream", "compiler": "gc"}
        rc, ledger, e2e_st, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {"serverVersion": non_rk_sv}
        )
        require(rc == 1 and ledger["verdict"] == "FAIL", "non-RustKube server must fail without --allow-control")
        require(len(e2e_st["invocations"]) == 0, "e2e.test must not run against non-RustKube without --allow-control")

    # 20. Homelab / live / production cluster safety guard (blocks BEFORE any kubectl or e2e call).
    def test_homelab_and_live_cluster_safety_guard() -> None:
        rc, ledger, e2e_st, kc_st = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, allow_disruptive=False
        )
        require(rc == 1 and ledger["verdict"] == "FAIL", "missing --allow-disruptive-cluster must FAIL")
        require(len(kc_st["calls"]) == 0 and len(e2e_st["invocations"]) == 0, "must block before kubectl/e2e")

        rc, ledger, e2e_st, kc_st = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, confirm_context="wrong-ctx"
        )
        require(rc == 1 and ledger["verdict"] == "FAIL", "mismatched --confirm-context must FAIL")
        require(len(kc_st["calls"]) == 0 and len(e2e_st["invocations"]) == 0, "must block before kubectl/e2e")

        forbidden_cases = [
            ("homelab", "homelab-k3s", "https://10.0.0.5:6443"),
            ("my-homelab-e2e", "my-homelab-e2e", "https://10.0.0.5:6443"),
            ("prod-us-east", "prod-us-east", "https://10.0.0.5:6443"),
            ("production-e2e", "production-e2e", "https://10.0.0.5:6443"),
            ("live-cluster", "live-cluster", "https://10.0.0.5:6443"),
            ("staging-k8s", "staging-k8s", "https://10.0.0.5:6443"),
            ("gke_proj_us_main", "gke_proj_us_main", "https://10.0.0.5:6443"),
            ("arn:aws:eks:us-east-1:123:cluster/foo", "eks-foo", "https://10.0.0.5:6443"),
            ("rk-disruptive-e2e", "rk-disruptive-e2e", "https://k8s.homelab.internal:6443"),
            ("rk-disruptive-e2e", "rk-disruptive-e2e", "https://node.tailnet123.ts.net:6443"),
            ("rk-disruptive-e2e", "rk-disruptive-e2e", "https://api.home.arpa:6443"),
            ("rk-disruptive-e2e", "rk-disruptive-e2e", "https://k3s.home:6443"),
            ("rk-disruptive-e2e", "rk-disruptive-e2e", "https://k3s.lan:6443"),
            ("rk-disruptive-e2e", "rk-disruptive-e2e", "https://abc.eks.amazonaws.com"),
            ("office-cluster", "office-cluster", "https://10.250.0.10:6443"),
        ]
        for idx, (ctx, cls, srv) in enumerate(forbidden_cases):
            bad_kc = _make_fake_kubeconfig(tmp / f"bad-{idx}.kubeconfig", context=ctx, cluster=cls, server=srv)
            rc, ledger, e2e_st, kc_st = _invoke_gate_harness(
                tmp, fake_e2e, fake_e2e_sha, fake_kubectl, bad_kc, {}, {"context": ctx, "cluster": cls, "server": srv},
                confirm_context=ctx,
            )
            require(rc == 1 and ledger["verdict"] == "FAIL", f"forbidden target ({ctx}, {srv}) must FAIL")
            require(
                len(kc_st["calls"]) == 0 and len(e2e_st["invocations"]) == 0,
                f"forbidden target ({ctx}, {srv}) must block BEFORE any kubectl/e2e call",
            )

    # 21. Ledger mutation-killing tests.
    def test_ledger_mutation_killers() -> None:
        require(len(green_ledger_box) == 1, "green ledger prerequisite missing")
        manifest = load_manifest(DEFAULT_FOCUSES_FILE)
        base = release_form(green_ledger_box[0])
        T = TARGET
        HA = "ha_chaos"
        CR = "crash_powerloss"

        verdict_mutations: list[tuple[str, Callable[[dict[str, Any]], Any]]] = [
            ("flip_binary_staged_verified", lambda l: l["binary"].__setitem__("staged_verified", False)),
            ("corrupt_binary_sha", lambda l: l["binary"].__setitem__("actual_sha256", "0" * 64)),
            ("flip_protobuf_verified", lambda l: l["protobuf_enforcement"].__setitem__("verified", False)),
            ("set_protobuf_downgrade", lambda l: l["protobuf_enforcement"].__setitem__("downgrade_detected", True)),
            ("flip_opt_in", lambda l: l["cluster_safety"].__setitem__("opt_in_confirmed", False)),
            ("drop_third_run", lambda l: (l["runs"].pop(), l.__setitem__("completed_runs", 2))),
            ("drop_required_focus", lambda l: l["runs"][2]["focuses"].pop(T)),
            ("set_required_skipped", lambda l: l["runs"][1]["focuses"][T].__setitem__("required_skipped", 1)),
            ("set_flaked", lambda l: l["runs"][2]["focuses"][T].__setitem__("flaked", 1)),
            ("set_focus_failed", lambda l: l["runs"][2]["focuses"][T].__setitem__("failed", 1)),
            ("zero_passed_specs", lambda l: (
                l["runs"][2]["focuses"][T].__setitem__("passed", 0),
                l["runs"][2]["focuses"][T].__setitem__("passed_specs", []),
            )),
            ("drop_one_selected_spec", lambda l: (
                l["runs"][1]["focuses"][T].__setitem__("passed_specs", l["runs"][1]["focuses"][T]["passed_specs"][:-1]),
                l["runs"][1]["focuses"][T].__setitem__("passed", len(l["runs"][1]["focuses"][T]["passed_specs"])),
            )),
            ("empty_junit_files", lambda l: l["runs"][0]["focuses"][T].__setitem__("junit_files", [])),
            ("suite_properties_unverified", lambda l: l["runs"][0]["focuses"][T].__setitem__("suite_properties_verified", False)),
            ("drop_focus_selection", lambda l: l["focus_selection"].pop(T)),
            ("unhealthy_post_recovery", lambda l: l["runs"][1]["post_run_recovery"].__setitem__("healthy", False)),
            # Astra R3 P1-5: missing / non-dict / incomplete focus or health evidence fails closed.
            ("focus_result_null", lambda l: l["runs"][1]["focuses"].__setitem__(T, None)),
            ("focus_result_list", lambda l: l["runs"][0]["focuses"].__setitem__(T, [])),
            ("focus_result_string", lambda l: l["runs"][2]["focuses"].__setitem__(T, "passed")),
            ("all_focus_results_null", lambda l: [l["runs"][i]["focuses"].__setitem__(k, None)
                                                  for i in range(3) for k in list(l["runs"][i]["focuses"])]),
            ("focus_drop_verdict", lambda l: l["runs"][0]["focuses"][T].pop("verdict")),
            ("focus_drop_failed", lambda l: l["runs"][1]["focuses"][T].pop("failed")),
            ("focus_drop_required_skipped", lambda l: l["runs"][2]["focuses"][T].pop("required_skipped")),
            ("focus_drop_flaked", lambda l: l["runs"][2]["focuses"][T].pop("flaked")),
            ("focus_passed_string", lambda l: l["runs"][0]["focuses"][T].__setitem__("passed", "10")),
            ("focus_passed_bool", lambda l: l["runs"][0]["focuses"][T].__setitem__("passed", True)),
            ("focuses_not_dict", lambda l: l["runs"][1].__setitem__("focuses", [])),
            ("pre_health_null", lambda l: l["runs"][1].__setitem__("pre_run_health", None)),
            ("post_health_null", lambda l: l["runs"][2].__setitem__("post_run_recovery", None)),
            ("post_health_truthy_string", lambda l: l["runs"][2]["post_run_recovery"].__setitem__("healthy", "yes")),
            ("wrong_k8s_version", lambda l: l.__setitem__("k8s_version", "v1.35.0")),
            ("wrong_ledger_section", lambda l: l.__setitem__("ledger_section", "conformance")),
            ("workdir_not_removed", lambda l: l["workdir_cleanup"].__setitem__("removed", False)),
            ("credentials_not_removed", lambda l: l["workdir_cleanup"].__setitem__("credentials_removed", False)),
            ("workdir_cleanup_error", lambda l: l["workdir_cleanup"].__setitem__("errors", ["boom"])),
            ("teardown_error", lambda l: l["process_teardown"].__setitem__("errors", ["stranded"])),
        ]
        credit_mutations: list[tuple[str, Callable[[dict[str, Any]], Any]]] = [
            ("custom_manifest_sha", lambda l: l["focus_manifest"].__setitem__("sha256", "f" * 64)),
            ("non_gate_mode", lambda l: l.__setitem__("release_gate_mode", False)),
            ("skip_system_pod_policy", lambda l: l["gate_policy"].__setitem__("system_pod_check", False)),
            ("reduced_cp_floor", lambda l: l["gate_policy"].__setitem__("min_control_plane_nodes", 1)),
            ("reduced_node_floor", lambda l: l["gate_policy"].__setitem__("min_nodes", 1)),
            ("observed_cp_below_floor", lambda l: l["cluster_safety"]["initial_topology"].__setitem__("control_plane_count", 1)),
            # Astra R3 P1-8: every recovery probe must have applied the topology floors.
            ("post_floors_unchecked", lambda l: l["runs"][1]["post_run_recovery"].__setitem__("topology_floors_checked", False)),
            ("pre_floors_unchecked", lambda l: l["runs"][2]["pre_run_health"].pop("topology_floors_checked")),
            ("post_system_pods_unchecked", lambda l: l["runs"][1]["post_run_recovery"].__setitem__("system_pods_checked", False)),
            ("post_rbac_unchecked", lambda l: l["runs"][2]["post_run_recovery"].__setitem__("rbac_checked", False)),
            ("post_rbac_not_compared", lambda l: l["runs"][2]["post_run_recovery"].__setitem__("rbac_baseline_compared", False)),
            ("control_identity", lambda l: l["cluster_safety"].__setitem__("server_identity", "control")),
            ("multi_node_not_required", lambda l: l["cluster_safety"].__setitem__("multi_node_required", False)),
            # P1-1: binary pin re-checked by the release judge.
            ("fake_binary_digest", lambda l: l["binary"].update({"expected_sha256": "ab" * 32, "actual_sha256": "ab" * 32})),
            ("pin_source_cli", lambda l: l["binary"].__setitem__("pin_source", "cli")),
            ("unpinned_platform", lambda l: l["binary"].__setitem__("platform", "linux/s390x")),
            # P1-3: companion evidence re-verified by the release judge.
            ("companion_excluded", lambda l: l.__setitem__("companion_gates", {"mode": "excluded"})),
            ("companion_gate_exclusions", lambda l: l.__setitem__("gate_exclusions", ["test-ha-chaos:partition (node_partition)"])),
            ("companion_drop_ha", lambda l: l["companion_gates"].pop(HA)),
            ("companion_partition_failed", lambda l: next(
                x for x in l["companion_gates"][HA]["report"]["scenarios"] if x["name"] == "partition").__setitem__("passed", False)),
            ("companion_drop_ha_scenario", lambda l: l["companion_gates"][HA]["report"].__setitem__(
                "scenarios", [x for x in l["companion_gates"][HA]["report"]["scenarios"] if x["name"] != "lease-fencing"])),
            ("companion_ha_diagnostic", lambda l: l["companion_gates"][HA]["report"].__setitem__("verdict", "diagnostic-pass")),
            ("companion_drop_torn_tail", lambda l: l["companion_gates"][CR]["report"]["scenarios"].pop("torn-tail")),
            ("companion_not_counted", lambda l: l["companion_gates"][CR]["report"].__setitem__("counts_for_gate", False)),
            ("companion_crash_prep_pass", lambda l: l["companion_gates"][CR]["report"].update({"outcome": "prep-pass", "status": "prep-pass"})),
            ("companion_crash_lost_write", lambda l: l["companion_gates"][CR]["report"]["exit_criteria"].__setitem__("lost_acknowledged_writes", 1)),
            ("companion_other_server", lambda l: l["companion_gates"][CR]["report"]["server_identity"].__setitem__("gitVersion", "v1.36.0")),
            ("companion_other_binary", lambda l: l["companion_gates"][CR]["report"]["binary"].__setitem__("sha256", "cd" * 32)),
            ("companion_ha_other_binary", lambda l: l["companion_gates"][HA]["report"].__setitem__("binary_sha256", "cd" * 32)),
            # Astra R3 P1-2: both reports + the companion binding agreeing on an OUTDATED build
            # digest is rejected because it disagrees with the hashed deployed --rustkube-bin.
            ("companion_both_agree_stale", lambda l: (
                l["companion_gates"][HA]["report"].__setitem__("binary_sha256", "cd" * 32),
                l["companion_gates"][CR]["report"]["binary"].__setitem__("sha256", "cd" * 32),
                l["companion_gates"].__setitem__("rustkube_binary_sha256", "cd" * 32),
                l["companion_gates"][HA].__setitem__("report_canonical_sha256", _canonical_digest(l["companion_gates"][HA]["report"])),
                l["companion_gates"][CR].__setitem__("report_canonical_sha256", _canonical_digest(l["companion_gates"][CR]["report"])),
            )),
            ("deployed_build_missing", lambda l: l.__setitem__("deployed_build", None)),
            ("deployed_build_operator_digest", lambda l: l["deployed_build"].__setitem__("source", "operator")),
            ("deployed_build_not_embedding", lambda l: l["deployed_build"].__setitem__("embeds_live_git_version", False)),
            ("deployed_build_other_version", lambda l: l["deployed_build"].__setitem__("live_git_version", "v1.36.0")),
            # Astra R4 P1 (R3 P1-2): the RUNNING server must be bound to --rustkube-bin by build-specific proof.
            ("binding_unbound", lambda l: l["deployed_build"].__setitem__("binding_paths", [])),
            ("binding_unknown_path", lambda l: l["deployed_build"].__setitem__("binding_paths", ["git-version"])),
            ("binding_duplicate_path", lambda l: l["deployed_build"].__setitem__("binding_paths", ["server-pid", "server-pid"])),
            ("binding_not_reverified", lambda l: l["deployed_build"].__setitem__("build_binding_verified", False)),
            ("binding_claims_build_id", lambda l: l["deployed_build"]["binding_paths"].append("version-build-id")),
            ("server_exe_unverified", lambda l: l["deployed_build"].__setitem__("server_exe_verified", False)),
            ("server_pid_missing", lambda l: l["deployed_build"].__setitem__("server_pid", None)),
            ("server_exe_other_build", lambda l: l["deployed_build"]["server_exe_checks"][-1].__setitem__("sha256", "cd" * 32)),
            ("server_exe_pre_version_other", lambda l: l["deployed_build"]["server_exe_checks"][1].__setitem__("sha256", "cd" * 32)),
            ("server_exe_restarted", lambda l: l["deployed_build"]["server_exe_checks"][-1].__setitem__(
                "start_time", l["deployed_build"]["server_exe_checks"][0]["start_time"] + 1)),
            ("server_exe_reexec", lambda l: l["deployed_build"]["server_exe_checks"][2].__setitem__("dev_ino", [0, 1])),
            ("server_exe_other_pid", lambda l: l["deployed_build"]["server_exe_checks"][3].__setitem__("pid", 1)),
            ("server_exe_no_post_run", lambda l: l["deployed_build"]["server_exe_checks"].pop()),
            ("server_exe_no_pre_version", lambda l: l["deployed_build"]["server_exe_checks"].pop(1)),
            ("server_exe_checks_missing", lambda l: l["deployed_build"].__setitem__("server_exe_checks", [])),
            # Astra R5 P1: the hashed --server-pid must own the kubeconfig endpoint's LISTEN socket.
            ("server_endpoint_unbound", lambda l: l["deployed_build"].__setitem__("server_endpoint_bound", False)),
            ("server_endpoint_bound_missing", lambda l: l["deployed_build"].pop("server_endpoint_bound")),
            ("server_endpoint_other_port", lambda l: l["deployed_build"]["server_endpoint_checks"][-1]["listeners"][0].__setitem__(
                "local_port", l["deployed_build"]["server_endpoint"]["port"] + 1)),
            ("server_endpoint_no_post_run", lambda l: l["deployed_build"]["server_endpoint_checks"].pop()),
            ("companion_digest_stale", lambda l: l["companion_gates"][HA].__setitem__("report_canonical_sha256", "0" * 64)),
            ("cluster_uid_mismatch", lambda l: l["cluster_safety"].__setitem__("cluster_uid", "uid-other")),
            # P1-5: namespace identity comparison is mandatory for credit.
            ("post_ns_uids_not_compared", lambda l: l["runs"][1]["post_run_recovery"].__setitem__("namespace_uids_compared", False)),
            ("baseline_ns_uids_missing", lambda l: l["cluster_safety"].__setitem__("baseline_namespace_uids", {})),
        ]

        verdict_labels = {label for label, _ in verdict_mutations}
        unmutated = seal_ledger(copy.deepcopy(base), manifest)
        require(unmutated["counts_for_gate"] is True, f"unmutated green ledger must count: {unmutated['release_credit_blockers']}")
        for label, mutator in verdict_mutations + credit_mutations:
            m_ledger = copy.deepcopy(base)
            m_ledger["failures"] = []
            m_ledger["verdict"] = "PASS"
            m_ledger["counts_for_gate"] = True
            mutator(m_ledger)
            sealed = seal_ledger(m_ledger, manifest)
            require(sealed["counts_for_gate"] is False, f"mutation killer failed: {label} kept counts_for_gate=True")
            if label in verdict_labels:
                require(sealed["verdict"] == "FAIL", f"mutation killer failed: {label} did not flip verdict to FAIL")

    leader_script_box: list[pathlib.Path] = []

    def leader_script() -> pathlib.Path:
        if not leader_script_box:
            p = tmp / "term_resistant_leader.py"
            p.write_text(TERM_RESISTANT_GRANDCHILD_LEADER, encoding="utf-8")
            leader_script_box.append(p)
        return leader_script_box[0]

    # 22. P1-6: leader exits while a TERM-resistant grandchild holds stdout open.
    def test_process_group_timeout_cleanup() -> None:
        pid_file = tmp / f"gc-{secrets.token_hex(4)}.pid"
        started = time.monotonic()
        res = run_cmd(
            [sys.executable, str(leader_script()), str(pid_file), "exit", "inherit"],
            dict(os.environ), timeout=1.5, term_grace_s=0.3, drain_timeout_s=2.0,
        )
        elapsed = time.monotonic() - started
        require(res["timed_out"] is True, f"grandchild holding stdout must force a timeout: {res}")
        require(res["group_reaped"] is True, "process group must be verified gone (ESRCH)")
        require(elapsed < 20.0, f"teardown not bounded: {elapsed:.1f}s")
        require("leader-started" in res["stdout"], "output before timeout must be kept")
        gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
        require(_pid_dead(gc_pid), f"TERM-resistant grandchild {gc_pid} survived")
        require(_group_gone(res["pgid"]), f"process group {res['pgid']} still alive (killpg(pgid, 0) != ESRCH)")

        # Leader exits normally with a detached-stdout TERM-resistant grandchild: still torn down.
        pid_file2 = tmp / f"gc-{secrets.token_hex(4)}.pid"
        res = run_cmd(
            [sys.executable, str(leader_script()), str(pid_file2), "exit", "devnull"],
            dict(os.environ), timeout=30.0, term_grace_s=0.3, drain_timeout_s=2.0,
        )
        require(res["rc"] == 0 and res["timed_out"] is False and res["group_reaped"] is True, f"normal exit: {res}")
        require(_group_gone(res["pgid"]), "process group still alive after normal leader exit")
        require(_pid_dead(int(pid_file2.read_text(encoding="utf-8").strip())), "surviving descendant after normal exit")
        require(not ACTIVE_PROCESS_GROUPS, f"process groups still registered: {list(ACTIVE_PROCESS_GROUPS)}")

    # 23. P1-6: SIGTERM delivered to the harness mid-run tears down the whole group.
    def test_subprocess_cancellation_sigterm_in_process() -> None:
        pid_file = tmp / f"gc-{secrets.token_hex(4)}.pid"
        timer = threading.Timer(1.5, lambda: os.kill(os.getpid(), signal.SIGTERM))
        raised: GateInterrupted | None = None
        started = time.monotonic()
        with cancel_handlers_installed():
            timer.start()
            try:
                run_cmd(
                    [sys.executable, str(leader_script()), str(pid_file), "hang", "inherit"],
                    dict(os.environ), timeout=60.0, term_grace_s=0.3, drain_timeout_s=2.0,
                )
            except GateInterrupted as exc:
                raised = exc
            finally:
                timer.cancel()
        require(raised is not None and raised.signum == signal.SIGTERM, "SIGTERM must raise GateInterrupted out of run_cmd")
        require(time.monotonic() - started < 20.0, "cancellation teardown not bounded")
        require(pid_file.is_file(), "grandchild never started")
        require(_pid_dead(int(pid_file.read_text(encoding="utf-8").strip())), "TERM-resistant grandchild survived SIGTERM cancellation")
        require(not ACTIVE_PROCESS_GROUPS, "process group still registered after cancellation")
        require(signal.getsignal(signal.SIGTERM) is not _cancel_handler, "handlers must be restored")

    # 24. P1-6 + P1-10 end-to-end: SIGTERM to the real harness process -> group killed, FAIL ledger, rc 143.
    def test_harness_sigterm_cancellation_end_to_end() -> None:
        case = pathlib.Path(tempfile.mkdtemp(prefix="sigterm-", dir=str(tmp)))
        gc_pid_file = case / "grandchild.pid"
        e2e_state = case / "e2e_state.json"
        kc_state = case / "kubectl_state.json"
        ledger_out = case / "ledger.json"
        ledger_out.write_text(json.dumps({"verdict": "PASS", "counts_for_gate": True}), encoding="utf-8")
        e2e_state.write_text(json.dumps({
            "invocations": [], "list_calls": 0, "list_file": str(UPSTREAM_SPEC_LIST_FILE),
            "specs": _FAKE_SELECTION_CACHE.setdefault("selection", _fake_upstream_selection()),
            "mode": "hang_grandchild", "target_run": 1, "target_focus": "node-noexecute-taint-eviction",
            "grandchild_pid_file": str(gc_pid_file),
        }), encoding="utf-8")
        kc_state.write_text(json.dumps({"calls": [], "observed_runs": 0, "server": _SELFTEST_KC["server"]}), encoding="utf-8")
        py_flags = ["-O"] * sys.flags.optimize + (["-B"] if sys.flags.dont_write_bytecode else [])
        argv = [sys.executable, *py_flags, str(pathlib.Path(__file__).resolve())] + _harness_argv(
            good_kc, fake_kubectl, fake_e2e, fake_e2e_sha, ledger_out, 3, True, CTX, DEFAULT_FOCUSES_FILE, None
        )
        env = dict(os.environ, FAKE_E2E_STATE=str(e2e_state), FAKE_KUBECTL_STATE=str(kc_state))
        proc = subprocess.Popen(argv, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, start_new_session=True)
        try:
            require(_wait_for_file(gc_pid_file, 30.0), "fake e2e.test never started its grandchild")
            gc_pid = int(gc_pid_file.read_text(encoding="utf-8").strip())
            proc.send_signal(signal.SIGTERM)
            try:
                _, err = proc.communicate(timeout=60.0)
            except subprocess.TimeoutExpired:
                raise AssertionError("harness did not exit within 60s of SIGTERM") from None
        finally:
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
        require(proc.returncode == 128 + signal.SIGTERM, f"harness rc={proc.returncode}, want 143; stderr={_as_text(err)[-800:]}")
        disk = json.loads(ledger_out.read_text(encoding="utf-8"))
        require(disk["verdict"] == "FAIL" and disk["counts_for_gate"] is False, "SIGTERM must publish a FAIL ledger over the prior PASS")
        require(disk.get("interrupted") == "SIGTERM", f"ledger interrupted={disk.get('interrupted')!r}")
        require(_pid_dead(gc_pid), f"TERM-resistant grandchild {gc_pid} survived harness cancellation")
        require(_group_gone(proc.pid), "harness process group still alive after cancellation")

    # 25. Kubeconfig parser handles kubectl 0-indent YAML, 2-indent YAML, and JSON.
    def test_kubeconfig_parser_formats() -> None:
        yaml_kubectl_style = (
            "apiVersion: v1\n"
            "clusters:\n"
            "- cluster:\n"
            "    server: https://10.250.1.5:6443\n"
            "  name: rk-disruptive-a\n"
            "contexts:\n"
            "- context:\n"
            "    cluster: rk-disruptive-a\n"
            "    user: rk-user\n"
            "  name: rk-disruptive-ctx-a\n"
            "current-context: rk-disruptive-ctx-a\n"
        )
        info_a = inspect_kubeconfig_raw(yaml_kubectl_style)
        require(info_a["context"] == "rk-disruptive-ctx-a", f"bad ctx: {info_a}")
        require(info_a["cluster"] == "rk-disruptive-a", f"bad cluster: {info_a}")
        require(info_a["server"] == "https://10.250.1.5:6443", f"bad server: {info_a}")

        yaml_indented = (
            "apiVersion: v1\n"
            "current-context: rk-disruptive-ctx-b\n"
            "clusters:\n"
            "  - name: rk-disruptive-b\n"
            "    cluster:\n"
            "      server: 'https://10.250.2.5:6443'\n"
            "contexts:\n"
            "  - name: rk-disruptive-ctx-b\n"
            "    context:\n"
            "      cluster: rk-disruptive-b\n"
            "      user: rk-admin\n"
        )
        info_b = inspect_kubeconfig_raw(yaml_indented)
        require(info_b["context"] == "rk-disruptive-ctx-b" and info_b["server"] == "https://10.250.2.5:6443", f"bad indented yaml: {info_b}")

        json_kc_text = json.dumps(
            {
                "apiVersion": "v1",
                "current-context": "rk-disruptive-ctx-c",
                "clusters": [{"name": "rk-disruptive-c", "cluster": {"server": "https://10.250.3.5:6443"}}],
                "contexts": [{"name": "rk-disruptive-ctx-c", "context": {"cluster": "rk-disruptive-c", "user": "u"}}],
            }
        )
        info_c = inspect_kubeconfig_raw(json_kc_text)
        require(info_c["context"] == "rk-disruptive-ctx-c" and info_c["server"] == "https://10.250.3.5:6443", f"bad json kc: {info_c}")

    # 26. run.sh hands signals straight to Python (no dead shell traps around exec).
    def test_run_sh_signal_delivery() -> None:
        text = (HERE / "run.sh").read_text(encoding="utf-8")
        code = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
        require(not any(ln.lstrip().startswith("trap ") for ln in code), "run.sh must not install shell traps that exec drops")
        require(any(ln.lstrip().startswith("exec python3") for ln in code), "run.sh must exec python3 so signals reach the harness")

    def release_form(ledger: dict[str, Any]) -> dict[str, Any]:
        """The green diagnostic ledger as the release judge would see it had the
        staged binary been the pinned upstream linux/amd64 e2e.test (positive control)."""
        out = copy.deepcopy(ledger)
        pin = load_manifest(DEFAULT_FOCUSES_FILE).e2e_sha256_by_platform["linux/amd64"]
        require(isinstance(pin, str) and bool(SHA256_RE.match(pin)), "linux/amd64 pin missing")
        out["release_gate_mode"] = True
        out["binary"].update({"platform": "linux/amd64", "pin_source": "manifest", "expected_sha256": pin, "actual_sha256": pin})
        out["failures"] = []
        out["verdict"] = "PASS"
        out["counts_for_gate"] = False
        return out

    # P1-1: release credit is bound to the pinned upstream e2e.test digest, before execution and in the judge.
    def test_release_judge_binary_pin() -> None:
        require(len(green_ledger_box) == 1, "green ledger prerequisite missing")
        manifest = load_manifest(DEFAULT_FOCUSES_FILE)
        green = green_ledger_box[0]
        require(seal_ledger(copy.deepcopy(green), manifest)["counts_for_gate"] is False, "diagnostic fake-binary ledger must not count")
        pinned = seal_ledger(release_form(green), manifest)
        require(pinned["counts_for_gate"] is True, f"pinned upstream digest must earn credit: {pinned['release_credit_blockers']}")
        fake = release_form(green)
        fake["binary"].update({"expected_sha256": fake_e2e_sha, "actual_sha256": fake_e2e_sha})
        sealed = seal_ledger(fake, manifest)
        require(sealed["verdict"] == "PASS" and sealed["counts_for_gate"] is False, "fake binary must NEVER earn counts_for_gate=True")
        require(any("is not the pinned upstream" in b for b in sealed["release_credit_blockers"]), f"{sealed['release_credit_blockers']}")
        for mut in ({"pin_source": "cli"}, {"platform": "darwin/arm64"}, {"actual_sha256": fake_e2e_sha}):
            m_ledger = release_form(green)
            m_ledger["binary"].update(mut)
            require(seal_ledger(m_ledger, manifest)["counts_for_gate"] is False, f"binary mutation {mut} kept credit")

        pin = manifest.e2e_sha256_by_platform["linux/amd64"]
        require(resolve_expected_e2e_sha256(manifest, None, None, "linux/amd64", True) == (pin, "manifest"), "release pin")
        require(resolve_expected_e2e_sha256(manifest, pin.upper(), None, "linux/amd64", True) == (pin, "manifest"), "restated pin")
        expect_gate_error(lambda: resolve_expected_e2e_sha256(manifest, fake_e2e_sha, None, "linux/amd64", True), "release override")
        expect_gate_error(lambda: resolve_expected_e2e_sha256(manifest, None, None, "linux/s390x", True), "unpinned platform")
        require(resolve_expected_e2e_sha256(manifest, fake_e2e_sha, None, "linux/amd64", False) == (fake_e2e_sha, "cli"), "diag")

        # Release-gate harness runs with a fake binary are refused before it ever executes.
        rc, ledger, e2e_st, kc_st = _invoke_gate_harness(tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, release=True)
        require(rc == 1 and ledger["counts_for_gate"] is False, "release run with caller-selected binary must FAIL")
        require(e2e_st["list_calls"] == 0 and not e2e_st["invocations"] and not kc_st["calls"], "fake binary must never execute in release mode")
        require(any("never accepts a caller-supplied" in f for f in ledger["failures"]), f"{ledger['failures']}")
        rc, ledger, e2e_st, _ = _invoke_gate_harness(tmp, fake_e2e, None, fake_kubectl, good_kc, {}, {}, release=True)
        require(rc == 1 and e2e_st["list_calls"] == 0, "release run with an unpinned binary must FAIL before execution")
        require(any("SHA-256 mismatch" in f for f in ledger["failures"]), f"{ledger['failures']}")
        require(ledger["binary"]["pin_source"] == "manifest", "release pin source must be the manifest")

        # Optional: the real upstream binary stages in release mode (RK_E2E_TEST_BIN).
        live_bin = os.environ.get("RK_E2E_TEST_BIN")
        if live_bin:
            live_sha = sha256_file(pathlib.Path(live_bin))
            plat = next((k for k, v in manifest.e2e_sha256_by_platform.items() if v == live_sha), None)
            require(plat is not None, f"RK_E2E_TEST_BIN {live_sha} matches no pinned platform")
            exp, src = resolve_expected_e2e_sha256(manifest, None, None, plat, True)
            stage = tmp / f"live-stage-{secrets.token_hex(4)}"
            staged, meta = stage_verified_e2e_binary(pathlib.Path(live_bin), exp, stage)
            require(src == "manifest" and meta["actual_sha256"] == exp == live_sha, "real binary must stage under the release pin")
            staged.unlink()

    # P1-3: partition / component-restart / reboot evidence comes only from verified companion reports.
    def test_companion_gate_evidence() -> None:
        rk_cli = ["--rustkube-bin", str(_SELFTEST_DEPLOYED["path"])]
        rc, ledger, e2e_st, kc_st = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, release=True, companion_cli=[]
        )
        require(rc == 1 and not kc_st["calls"] and e2e_st["list_calls"] == 0, "release mode without companion evidence must FAIL first")
        require(any("--ha-chaos-report" in f for f in ledger["failures"]), f"{ledger['failures']}")

        rc, ledger, _, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, companion_cli=["--no-companion-gates"]
        )
        require(rc == 0 and ledger["verdict"] == "PASS" and ledger["counts_for_gate"] is False, "diagnostic no-companion run")
        require(ledger["companion_gates"] == {"mode": "excluded"}, f"{ledger['companion_gates']}")
        require(len(ledger["gate_exclusions"]) == len(all_companion_evidence()), f"{ledger['gate_exclusions']}")
        require(any("test-ha-chaos:partition (node_partition)" == e for e in ledger["gate_exclusions"]), "partition exclusion")
        require(any("companion gate evidence not verified" in b for b in ledger["release_credit_blockers"]), "excluded blocker")
        sealed = seal_ledger(release_form(ledger), load_manifest(DEFAULT_FOCUSES_FILE))
        require(sealed["counts_for_gate"] is False, "excluded companion evidence must never count")

        both = ["--ha-chaos-report", str(good_ha), "--crash-powerloss-report", str(good_cr)]
        for label, cli in (
            ("only-ha", ["--ha-chaos-report", str(good_ha)] + rk_cli),
            ("no-companion-plus-report", ["--no-companion-gates"] + both + rk_cli),
            # Astra R3 P1-2: companion evidence without the hashed deployed build never proceeds.
            ("no-rustkube-bin", both),
            ("rustkube-sha256-disagrees", both + rk_cli + ["--rustkube-sha256", "ab" * 32]),
            ("rustkube-sha256-without-bin", ["--no-companion-gates", "--rustkube-sha256", "ab" * 32]),
        ):
            rc, ledger, e2e_st, kc_st = _invoke_gate_harness(tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, companion_cli=cli)
            require(rc == 1 and not kc_st["calls"], f"companion {label} must FAIL before any cluster contact: {ledger['failures'][:2]}")
        rc, ledger, _, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {},
            companion_cli=both + rk_cli + ["--rustkube-sha256", str(_SELFTEST_DEPLOYED["sha256"]).upper()])
        require(rc == 0 and ledger["deployed_build"]["sha256"] == _SELFTEST_DEPLOYED["sha256"], "matching --rustkube-sha256 must pass")
        require(ledger["deployed_build"]["embeds_live_git_version"] is True, f"{ledger['deployed_build']}")
        require(ledger["companion_gates"]["rustkube_binary_sha256"] == _SELFTEST_DEPLOYED["sha256"], "binding must name the deployed digest")
        # Without --server-pid (and with a generic /version) the deployed build is unbound: never credit.
        require(ledger["deployed_build"]["binding_paths"] == [], f"{ledger['deployed_build']}")
        require(seal_ledger(release_form(ledger), load_manifest(DEFAULT_FOCUSES_FILE))["counts_for_gate"] is False,
                "an unbound deployed build must never earn release credit")

        def bad_report(key: str, mutate: Callable[[dict[str, Any]], Any], sha: str | None = None) -> pathlib.Path:
            return _make_companion_report(tmp / f"bad-{key}-{secrets.token_hex(4)}.json", key, mutate, binary_sha256=sha)

        def ha_scn(d: dict[str, Any], name: str) -> dict[str, Any]:
            return next(x for x in d["scenarios"] if x["name"] == name)

        # A repeated HA scenario whose every execution passed is accepted (producer CLI preserves repeats).
        dup_ok = bad_report("ha_chaos", lambda d: d["scenarios"].append(copy.deepcopy(ha_scn(d, "process-stall"))))
        rc, ledger, e2e_st, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {},
            companion_cli=["--ha-chaos-report", str(dup_ok), "--crash-powerloss-report", str(good_cr)]
            + _SELFTEST_COMPANION_CLI[4:])
        require(rc == 0 and ledger["verdict"] == "PASS" and e2e_st["invocations"], f"repeated passing scenario must PASS: {ledger['failures'][:2]}")
        sealed = seal_ledger(release_form(ledger), load_manifest(DEFAULT_FOCUSES_FILE))
        require(sealed["counts_for_gate"] is True, f"repeated passing scenario must earn credit: {sealed['release_credit_blockers'][:3]}")

        # Astra R3 P1-1: producer-native schema mutations are rejected before any cluster contact.
        schema_cases = [
            ("ha-not-passed", "ha_chaos", lambda d: d.__setitem__("passed", False)),
            ("ha-not-counted", "ha_chaos", lambda d: d.__setitem__("counts_for_gate", False)),
            ("ha-diagnostic-pass", "ha_chaos", lambda d: d.__setitem__("verdict", "diagnostic-pass")),
            ("ha-verdict-fail", "ha_chaos", lambda d: d.__setitem__("verdict", "fail")),
            ("ha-wrong-gate", "ha_chaos", lambda d: d.__setitem__("gate", "test-e2e-disruptive")),
            ("ha-no-partition", "ha_chaos", lambda d: d.__setitem__("scenarios", [x for x in d["scenarios"] if x["name"] != "partition"])),
            # Astra R4 P1 (R3 P1-1): a repeated scenario is fine only if EVERY execution passed.
            ("ha-dup-scenario-one-failed", "ha_chaos", lambda d: d["scenarios"].append(
                dict(copy.deepcopy(ha_scn(d, "process-stall")), passed=False))),
            ("ha-dup-scenario-unnamed", "ha_chaos", lambda d: d["scenarios"].append({"passed": True})),
            ("ha-fencing-failed", "ha_chaos", lambda d: ha_scn(d, "lease-fencing").__setitem__("passed", False)),
            ("ha-scenarios-dict", "ha_chaos", lambda d: d.__setitem__("scenarios", {x["name"]: x for x in d["scenarios"]})),
            ("ha-exclusions", "ha_chaos", lambda d: d.__setitem__("gate_exclusions", ["process-stall"])),
            ("ha-exit-code", "ha_chaos", lambda d: d.__setitem__("exit_code", 1)),
            ("ha-error", "ha_chaos", lambda d: d.__setitem__("error", "boom")),
            ("ha-interrupted", "ha_chaos", lambda d: d.__setitem__("interrupted_signal", "SIGTERM")),
            ("ha-lost-write", "ha_chaos", lambda d: d["summary"].__setitem__("lost_acked_writes", 1)),
            ("ha-dual-leader", "ha_chaos", lambda d: d["summary"].__setitem__("dual_leader_terms", {"7": [1, 2]})),
            ("ha-no-fencing-proof", "ha_chaos", lambda d: d["lease_fencing"].__setitem__("proved", False)),
            ("ha-no-server-evidence", "ha_chaos", lambda d: d["server_evidence"].__setitem__("ok", False)),
            ("ha-weak-stall", "ha_chaos", lambda d: d["settings"].__setitem__("stall_seconds", 0.5)),
            ("ha-weak-p95", "ha_chaos", lambda d: d["settings"].__setitem__("stall_p95_ms", 900.0)),
            ("ha-weak-sla", "ha_chaos", lambda d: d["settings"].__setitem__("failover_sla_seconds", 30.0)),
            ("ha-short-partition", "ha_chaos", lambda d: d["settings"].__setitem__("partition_seconds", 0.1)),
            ("ha-not-global", "ha_chaos", lambda d: d.__setitem__("global_verified", False)),
            ("ha-dirty-teardown", "ha_chaos", lambda d: d.__setitem__("teardown_clean", False)),
            ("ha-bad-binary", "ha_chaos", lambda d: d.__setitem__("binary_sha256", "xyz")),
            ("cr-schema", "crash_powerloss", lambda d: d.__setitem__("schema", "rustkube.io/crash-powerloss-report/v0")),
            ("cr-node", "crash_powerloss", lambda d: d.__setitem__("node", "test-ha-chaos")),
            ("cr-prep-pass", "crash_powerloss", lambda d: d.update({"outcome": "prep-pass", "status": "prep-pass"})),
            ("cr-not-counted", "crash_powerloss", lambda d: d.__setitem__("counts_for_gate", False)),
            ("cr-gaps", "crash_powerloss", lambda d: d.__setitem__("gate_gaps", ["fake-runtime"])),
            ("cr-no-torn-tail", "crash_powerloss", lambda d: d["scenarios"].pop("torn-tail")),
            ("cr-watch-failed", "crash_powerloss", lambda d: d["scenarios"]["watch"].__setitem__("passed", False)),
            ("cr-kill-lost", "crash_powerloss", lambda d: d["scenarios"]["kill"].__setitem__("lost_acknowledged_writes", 2)),
            ("cr-midfile-violation", "crash_powerloss", lambda d: d["scenarios"]["midfile"].__setitem__("durability_violations", 1)),
            ("cr-target-missed", "crash_powerloss", lambda d: d["exit_criteria"].update({"target_met": False, "kills_under_write_load": 10})),
            ("cr-ec-unverified", "crash_powerloss", lambda d: d["exit_criteria"].__setitem__("no_acknowledged_write_lost_status", "unverified")),
            ("cr-fake-runtime", "crash_powerloss", lambda d: d["server_argv_template"].append("--fake-runtime")),
            ("cr-identity", "crash_powerloss", lambda d: d["server_identity"].__setitem__("gitCommit", "kubernetes")),
            ("cr-bad-binary", "crash_powerloss", lambda d: d["binary"].__setitem__("sha256", "xyz")),
            ("cr-error", "crash_powerloss", lambda d: d.__setitem__("error", "boom")),
        ]
        for label, key, mutate in schema_cases:
            path = bad_report(key, mutate)
            cli = ["--ha-chaos-report", str(path if key == "ha_chaos" else good_ha),
                   "--crash-powerloss-report", str(path if key == "crash_powerloss" else good_cr)] + rk_cli
            rc, ledger, e2e_st, kc_st = _invoke_gate_harness(tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, companion_cli=cli)
            require(rc == 1 and ledger["counts_for_gate"] is False, f"companion {label} must FAIL")
            require(not kc_st["calls"] and not e2e_st["invocations"], f"companion {label} must FAIL before any cluster contact")
        stale = "cd" * 32
        provenance_cases = [
            ("cr-other-server", "crash_powerloss", lambda d: d["server_identity"].__setitem__("gitVersion", "v1.36.9"), None, "gitVersion"),
            ("cr-other-platform", "crash_powerloss", lambda d: d["server_identity"].__setitem__("platform", "linux/arm64"), None, "platform"),
            ("cr-other-binary", "crash_powerloss", None, stale, stale),
            ("ha-other-binary", "ha_chaos", None, stale, stale),
        ]
        for label, key, mutate, sha, needle in provenance_cases:
            path = bad_report(key, mutate or (lambda d: None), sha)
            cli = ["--ha-chaos-report", str(path if key == "ha_chaos" else good_ha),
                   "--crash-powerloss-report", str(path if key == "crash_powerloss" else good_cr)] + rk_cli
            rc, ledger, e2e_st, _ = _invoke_gate_harness(tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, companion_cli=cli)
            require(rc == 1 and not e2e_st["invocations"], f"companion {label} must FAIL before any e2e.test focus")
            require(any(needle in f for f in ledger["failures"]), f"companion {label}: {ledger['failures']}")
        # Astra R3 P1-2: BOTH reports agreeing with each other on an OUTDATED build digest are
        # rejected because they disagree with the hashed, deployed --rustkube-bin.
        old_ha, old_cr = bad_report("ha_chaos", lambda d: None, stale), bad_report("crash_powerloss", lambda d: None, stale)
        rc, ledger, e2e_st, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {},
            companion_cli=["--ha-chaos-report", str(old_ha), "--crash-powerloss-report", str(old_cr)] + rk_cli)
        require(rc == 1 and not e2e_st["invocations"] and ledger["counts_for_gate"] is False, "stale-digest pair must FAIL")
        require(any(stale in f and _SELFTEST_DEPLOYED["sha256"] in f for f in ledger["failures"]), f"{ledger['failures']}")
        # ... and the same pair with the operator merely claiming that stale digest is rejected too.
        rc, ledger, _, kc_st = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {},
            companion_cli=["--ha-chaos-report", str(old_ha), "--crash-powerloss-report", str(old_cr)] + rk_cli + ["--rustkube-sha256", stale])
        require(rc == 1 and not kc_st["calls"], "claimed stale --rustkube-sha256 must FAIL before cluster contact")
        # A deployed binary that does not embed the live server gitVersion is not the deployed build.
        other_bin = tmp / f"other-rk-{secrets.token_hex(4)}"
        other_bin.write_bytes(b"\x7fELF-some-other-build v1.36.0\x00")
        other_sha = sha256_bytes(other_bin.read_bytes())
        o_ha, o_cr = bad_report("ha_chaos", lambda d: None, other_sha), bad_report("crash_powerloss", lambda d: None, other_sha)
        rc, ledger, e2e_st, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {},
            companion_cli=["--ha-chaos-report", str(o_ha), "--crash-powerloss-report", str(o_cr), "--rustkube-bin", str(other_bin)])
        require(rc == 1 and not e2e_st["invocations"], "a --rustkube-bin not embedding the live gitVersion must FAIL")
        require(any("gitVersion" in f for f in ledger["failures"]), f"{ledger['failures']}")
        # Release judge: a sealed ledger whose deployed digest differs from the (agreeing) reports never counts.
        rc, ledger, _, _ = _invoke_gate_harness(tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {})
        forged = release_form(ledger)
        forged["deployed_build"]["sha256"] = "ef" * 32
        sealed = seal_ledger(forged, load_manifest(DEFAULT_FOCUSES_FILE))
        require(sealed["counts_for_gate"] is False and any("ef" * 32 in b for b in sealed["release_credit_blockers"]),
                f"judge must bind companions to the deployed digest: {sealed['release_credit_blockers'][:3]}")
        dup = tmp / "dup-companion.json"
        dup.write_text(good_ha.read_text(encoding="utf-8").replace('"passed": true,', '"passed": false, "passed": true,', 1), encoding="utf-8")
        link = tmp / f"link-companion-{secrets.token_hex(4)}.json"
        os.symlink(good_cr, link)
        for label, cli in (
            ("duplicate-key", ["--ha-chaos-report", str(dup), "--crash-powerloss-report", str(good_cr)] + rk_cli),
            ("symlink", ["--ha-chaos-report", str(good_ha), "--crash-powerloss-report", str(link)] + rk_cli),
            ("missing", ["--ha-chaos-report", str(good_ha), "--crash-powerloss-report", str(tmp / "nope.json")] + rk_cli),
        ):
            rc, ledger, _, kc_st = _invoke_gate_harness(tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, companion_cli=cli)
            require(rc == 1 and not kc_st["calls"], f"companion {label} report must FAIL")

    # Astra R3 P1-1: contract test against the REAL producers' own schema + verdict code.
    def test_companion_producer_native_contract() -> None:
        sha = "a1" * 32
        for key, native in (("ha_chaos", _native_ha_chaos_report(sha)), ("crash_powerloss", _native_crash_powerloss_report(sha))):
            require(not validate_companion_report(native, key, None), f"{key} native fixture rejected: {validate_companion_report(native, key, None)}")
        producers = _producer_paths()
        exercised = []
        for key, path in producers.items():
            if path is None:
                continue
            generated = _producer_generated_report(key, path, sha)
            fixture = (_native_ha_chaos_report if key == "ha_chaos" else _native_crash_powerloss_report)(sha)
            # The fixture is exactly the producer's key set (no invented keys, none missing).
            require(set(generated) == set(fixture), f"{key} fixture keys drifted from producer: "
                    f"extra={sorted(set(fixture) - set(generated))} missing={sorted(set(generated) - set(fixture))}")
            if key == "crash_powerloss":
                require(set(generated["exit_criteria"]) == set(fixture["exit_criteria"]), "crash exit_criteria keys drifted")
            errs = validate_companion_report(generated, key, None)
            require(not errs, f"{key}: producer-generated gate-qualifying report rejected: {errs}")
            # Mutation kills on the producer-generated document.
            mutations: list[Callable[[dict[str, Any]], Any]]
            if key == "ha_chaos":
                mutations = [
                    lambda d: d.__setitem__("verdict", "diagnostic-pass"),
                    lambda d: d.__setitem__("scenarios", d["scenarios"][1:]),
                    lambda d: d["scenarios"][0].__setitem__("passed", False),
                    lambda d: d.__setitem__("counts_for_gate", False),
                    lambda d: d.__setitem__("binary_sha256", None),
                ]
            else:
                mutations = [
                    lambda d: d.__setitem__("status", "prep-pass"),
                    lambda d: d["scenarios"].pop("watch"),
                    lambda d: d["exit_criteria"].__setitem__("target_met", False),
                    lambda d: d.__setitem__("counts_for_gate", False),
                    lambda d: d["binary"].__setitem__("sha256", None),
                ]
            for i, mut in enumerate(mutations):
                doc = copy.deepcopy(generated)
                mut(doc)
                require(validate_companion_report(doc, key, None), f"{key} producer mutation {i} survived")
            # The producer's own non-gate verdicts are rejected.
            if key == "ha_chaos":
                mod = sys.modules[[n for n in sys.modules if n.startswith("_rk_contract_ha_chaos_")][-1]]
                for weak_argv, drop in ((["--stall-seconds", "0.5"], None), ([], "partition")):
                    args = mod.parse_args(["--bin-dir", "/opt/rustkube/bin"] + weak_argv)
                    rep = mod.new_report(args)
                    rep.update({k: copy.deepcopy(generated[k]) for k in ("binary", "binary_sha256", "server_evidence", "summary", "lease_fencing")})
                    rep.update(scenarios=[x for x in copy.deepcopy(generated["scenarios"]) if x["name"] != drop],
                               global_verified=True, teardown_clean=True, passed=True)
                    mod.finalize_verdict(rep, args, None)
                    require(rep.get("verdict") == "diagnostic-pass" and validate_companion_report(rep, key, None),
                            f"producer diagnostic verdict {rep.get('verdict')!r} ({weak_argv}, drop={drop}) must never validate")
            else:
                mod = sys.modules[[n for n in sys.modules if n.startswith("_rk_contract_crash_powerloss_")][-1]]
                rep = copy.deepcopy(generated)
                for k in ("outcome", "status", "counts_for_gate", "gate_gaps", "exit_criteria"):
                    rep.pop(k, None)
                rep["server_argv_template"] = rep["server_argv_template"] + ["--fake-runtime"]
                mod._finalize_verdict(rep, mod.EXIT_PASS)
                require(validate_companion_report(rep, key, None), "fake-runtime crash report must never validate")
            exercised.append(key)
        detail_box.append(f"producers exercised: {exercised or 'none (siblings absent; set RK_HA_CHAOS_PRODUCER / RK_CRASH_POWERLOSS_PRODUCER)'}")
        if os.environ.get("RK_REQUIRE_PRODUCERS") == "1":
            require(len(exercised) == 2, f"RK_REQUIRE_PRODUCERS=1 but exercised only {exercised}")

    # Astra R4 P1 (R3 P1-2): release credit needs build-specific proof that the
    # RUNNING server is the hashed --rustkube-bin; a generic gitVersion never binds a build.
    def test_deployed_build_running_server_binding() -> None:
        manifest = load_manifest(DEFAULT_FOCUSES_FILE)

        def reports_for(sha: str, ident: dict[str, Any] | None = None) -> list[str]:
            def ident_mut(d: dict[str, Any]) -> None:
                d["server_identity"].update(ident or {})
            ha = _make_companion_report(tmp / f"bind-ha-{secrets.token_hex(4)}.json", "ha_chaos", None, binary_sha256=sha)
            cr = _make_companion_report(tmp / f"bind-cr-{secrets.token_hex(4)}.json", "crash_powerloss", ident_mut, binary_sha256=sha)
            return ["--ha-chaos-report", str(ha), "--crash-powerloss-report", str(cr)]

        def run(kc_state: dict[str, Any], cli: list[str], kc: tuple[pathlib.Path, str] | None = None,
                **kw: Any) -> tuple[int, dict[str, Any], dict[str, Any], dict[str, Any]]:
            kc_path, server = kc if kc is not None else (good_kc, _SELFTEST_KC["server"])
            return _invoke_gate_harness(tmp, fake_e2e, fake_e2e_sha, fake_kubectl, kc_path, {},
                                        {**kc_state, "server": server}, companion_cli=cli, **kw)

        def kc_for(server: str) -> tuple[pathlib.Path, str]:
            return _make_fake_kubeconfig(tmp / f"bind-{secrets.token_hex(4)}.kubeconfig", server=server), server

        def listening(binary: pathlib.Path, **kw: Any) -> tuple[subprocess.Popen[Any], int, tuple[pathlib.Path, str]]:
            """A fake server process owning the LISTEN socket of its own loopback kubeconfig endpoint."""
            proc, port = _spawn_fake_listening_server(binary, fake_servers, **kw)
            return proc, port, kc_for(f"https://127.0.0.1:{port}")

        def credit(ledger: dict[str, Any]) -> dict[str, Any]:
            return seal_ledger(release_form(ledger), manifest)

        # Unit: generic / placeholder /version identities never yield a build id.
        commit = "3f2a9c1e" * 5
        digest = "sha256:" + "5e" * 32
        for sv in (
            {"gitVersion": "v1.37.3", "gitCommit": "rustkube"},
            {"gitVersion": "v1.37.3", "gitCommit": ""},
            {"gitVersion": "v1.37.3", "gitCommit": "unknown"},
            {"gitVersion": "v1.37.3", "gitCommit": "abc1234"},
            {"gitVersion": "v1.37.3", "gitCommit": "0" * 40},
            {"gitVersion": "v1.37.3", "gitCommit": commit.upper()},
            {"gitVersion": "v1.37.3", "gitCommit": commit[:39]},
            {"gitVersion": "v1.37.3+rustkube", "gitCommit": None},
            {"gitVersion": f"v1.37.3+{commit}x", "gitCommit": "rustkube"},
            {"gitVersion": "v1.37.3", "gitCommit": "sha256:" + "0" * 64},
            None,
        ):
            require(live_build_id(sv) is None, f"{sv!r} must not be a build-specific identity")
        require(live_build_id({"gitVersion": "v1.37.3", "gitCommit": commit}) == commit, "40-hex gitCommit")
        require(live_build_id({"gitVersion": f"v1.37.3+{commit}", "gitCommit": "rustkube"}) == commit, "gitVersion commit")
        require(live_build_id({"gitVersion": "v1.37.3", "gitCommit": digest}) == digest, "sha256 digest")

        # Two DISTINCT real builds that both embed the generic gitVersion "v1.37.3".
        bin_a, sha_a = _make_fake_server_exe(tmp / f"rk-build-a-{secrets.token_hex(4)}", b"build-A")
        bin_b, sha_b = _make_fake_server_exe(tmp / f"rk-build-b-{secrets.token_hex(4)}", b"build-B")
        require(sha_a != sha_b and b"v1.37.3" in bin_a.read_bytes() and b"v1.37.3" in bin_b.read_bytes(), "distinct v1.37.3 builds")
        generic_sv = {"major": "1", "minor": "37", "gitVersion": "v1.37.3", "gitCommit": "rustkube", "compiler": "rustc",
                      "goVersion": "rustc1.88.0", "platform": "linux/amd64"}
        generic = {"serverVersion": generic_sv}
        v137 = {"gitVersion": "v1.37.3"}

        # (1) No --server-pid + generic /version: neither build is bound, so neither can earn credit
        # (and so neither can cross-credit the other's companion evidence).
        for label, binary, sha in (("A", bin_a, sha_a), ("B", bin_b, sha_b)):
            rc, ledger, _, _ = run(generic, reports_for(sha, v137) + ["--rustkube-bin", str(binary)])
            db = ledger["deployed_build"]
            require(rc == 0 and db["embeds_live_git_version"] is True, f"{label}: diagnostic run: {ledger['failures'][:2]}")
            require(db["binding_paths"] == [] and db["build_binding_verified"] is False, f"{label}: {db}")
            sealed = credit(ledger)
            require(sealed["counts_for_gate"] is False, f"unbound build {label} must NEVER earn release credit")
            require(any("not bound to the running server" in b for b in sealed["release_credit_blockers"]),
                    f"{label}: {sealed['release_credit_blockers'][:3]}")
        # ... and release-gate mode refuses the unbound build outright.
        ns = argparse.Namespace(rustkube_bin=str(bin_a), rustkube_sha256=None, server_pid=None)
        db = resolve_deployed_build(ns)
        err = expect_gate_error(lambda: bind_deployed_build_to_live_server(ns, db, generic_sv, True), "release unbound")
        require("release-gate mode" in err and "--server-pid" in err, err)
        bind_deployed_build_to_live_server(ns, db, generic_sv, False)
        require(db["binding_paths"] == [] and build_binding_blockers(db, generic_sv), "diagnostic unbound build must block credit")

        # (2) Path B mismatch: --server-pid runs build A, --rustkube-bin is build B -> rejected before cluster contact.
        proc_a, port_a, kc_a = listening(bin_a)
        rc, ledger, e2e_st, kc_st = run(generic, reports_for(sha_b, v137) + ["--rustkube-bin", str(bin_b), "--server-pid", str(proc_a.pid)])
        require(rc == 1 and ledger["counts_for_gate"] is False and not kc_st["calls"] and not e2e_st["invocations"],
                "pid running A vs --rustkube-bin B must FAIL before cluster contact")
        require(any("not the deployed build" in f and sha_a in f and sha_b in f for f in ledger["failures"]), f"{ledger['failures']}")

        # (3) Path B match: pid runs exactly --rustkube-bin A AND owns the LISTEN socket of the kubeconfig's
        # 127.0.0.1:<port> endpoint, verified at preflight, before and after /version and after the run,
        # and both companion reports name A's digest -> PASS and release credit.
        a_cli = reports_for(sha_a, v137) + ["--rustkube-bin", str(bin_a), "--server-pid", str(proc_a.pid)]
        rc, ledger, e2e_st, _ = run(generic, a_cli, kc=kc_a)
        db = ledger["deployed_build"]
        require(rc == 0 and ledger["verdict"] == "PASS" and e2e_st["invocations"], f"matching pid must PASS: {ledger['failures'][:2]}")
        require(db["binding_paths"] == ["server-pid"] and db["server_pid"] == proc_a.pid, f"{db}")
        require(db["server_exe_verified"] is True and db["build_binding_verified"] is True, f"{db}")
        require([c["phase"] for c in db["server_exe_checks"]] == list(SERVER_EXE_PHASES), f"{db['server_exe_checks']}")
        require(all(c["sha256"] == sha_a and c["pid"] == proc_a.pid for c in db["server_exe_checks"]), "exe checks")
        a_inodes = proc_socket_inodes(proc_a.pid)
        require(db["server_endpoint_bound"] is True and db["server_endpoint"] == {
            "url": kc_a[1], "host": "127.0.0.1", "port": port_a, "ips": ["127.0.0.1"]}, f"{db['server_endpoint']}")
        require([c["phase"] for c in db["server_endpoint_checks"]] == list(SERVER_EXE_PHASES), f"{db['server_endpoint_checks']}")
        for c in db["server_endpoint_checks"]:
            require(c["pid"] == proc_a.pid and len(c["listeners"]) == 1, f"{c}")
            lst = c["listeners"][0]
            require(lst["local_addr"] == "127.0.0.1" and lst["local_port"] == port_a and lst["socket_inode"] in a_inodes,
                    f"endpoint socket must be proc_a's own 127.0.0.1:{port_a} LISTEN socket: {lst}")
        require(ledger["companion_gates"]["ha_chaos"]["report"]["binary_sha256"] == sha_a
                and ledger["companion_gates"]["crash_powerloss"]["report"]["binary"]["sha256"] == sha_a, "companions name A")
        sealed = credit(ledger)
        require(sealed["counts_for_gate"] is True, f"verified running build must earn credit: {sealed['release_credit_blockers'][:3]}")
        # Astra R5 P1 ledger tampering: the release judge refuses Path B credit without the endpoint proof.
        base_b = release_form(ledger)
        for label, mut in (
            ("bound-false", lambda d: d.__setitem__("server_endpoint_bound", False)),
            ("bound-missing", lambda d: d.pop("server_endpoint_bound")),
            ("bound-truthy-string", lambda d: d.__setitem__("server_endpoint_bound", "true")),
            ("endpoint-missing", lambda d: d.__setitem__("server_endpoint", None)),
            ("endpoint-other-url", lambda d: d["server_endpoint"].__setitem__("url", "https://192.0.2.10:6443")),
            ("endpoint-other-port", lambda d: d["server_endpoint"].__setitem__("port", port_a + 1)),
            ("endpoint-other-ip", lambda d: d["server_endpoint"].__setitem__("ips", ["192.0.2.10"])),
            ("listener-other-port", lambda d: d["server_endpoint_checks"][2]["listeners"][0].__setitem__("local_port", port_a + 1)),
            ("listener-other-addr", lambda d: d["server_endpoint_checks"][0]["listeners"][0].__setitem__("local_addr", "192.0.2.10")),
            ("listener-none", lambda d: d["server_endpoint_checks"][3].__setitem__("listeners", [])),
            ("listener-rebound", lambda d: d["server_endpoint_checks"][3]["listeners"][0].__setitem__("socket_inode", 1)),
            ("listener-other-pid", lambda d: d["server_endpoint_checks"][1].__setitem__("pid", 1)),
            ("listener-other-incarnation", lambda d: d["server_endpoint_checks"][1].__setitem__("start_time", 1)),
            ("checks-missing", lambda d: d.__setitem__("server_endpoint_checks", [])),
            ("checks-no-preflight", lambda d: d["server_endpoint_checks"].pop(0)),
        ):
            m = copy.deepcopy(base_b)
            mut(m["deployed_build"])
            sealed = seal_ledger(m, manifest)
            require(sealed["counts_for_gate"] is False, f"Path B endpoint mutation {label} kept credit")
        # Astra R6 P1: rewriting the Path B endpoint / pinned kubeconfig server to a DNS host is refused.
        for label, host in (("localhost", "localhost"), ("dns-name", "api.example.test")):
            m = copy.deepcopy(base_b)
            url = f"https://{host}:{port_a}"
            m["deployed_build"]["server_endpoint"].update(url=url, host=host)
            m["cluster_safety"]["server"] = url
            blockers = seal_ledger(m, manifest)["release_credit_blockers"]
            require(blockers and any("not a literal IP" in b for b in blockers), f"Path B DNS host {label} kept credit: {blockers[:3]}")
        require(any("server_endpoint_bound" in b for b in seal_ledger(
            (lambda m: (m["deployed_build"].__setitem__("server_endpoint_bound", False), m)[1])(copy.deepcopy(base_b)),
            manifest)["release_credit_blockers"]), "server_endpoint_bound=False must be named by the release judge")

        # (3b) Astra R5 P1: the hashed PID must SERVE the kubeconfig endpoint. Each is refused before any
        # kubectl / e2e.test child and earns zero credit.
        sleeper = _spawn_fake_server(bin_a, fake_servers)          # build A, but a bare `sleep`: no socket
        proc_q, _port_q, _ = listening(bin_a)                      # build A replica on ANOTHER port
        proc_r1, port_r, kc_r = listening(bin_a, reuse_port=True)  # build A sharing its port (SO_REUSEPORT) ...
        _spawn_fake_listening_server(bin_b, fake_servers, port=port_r, reuse_port=True)  # ... with build B
        for label, pid, kc, want in (
            ("sleep-no-socket", sleeper.pid, kc_a, "does not own a TCP LISTEN socket"),
            ("replica-other-port", proc_q.pid, kc_a, "does not own a TCP LISTEN socket"),
            ("unused-endpoint-port", proc_a.pid, kc_for(f"https://127.0.0.1:{_free_tcp_port()}"), "does not own a TCP LISTEN socket"),
            ("remote-endpoint", proc_a.pid, kc_for(f"https://192.0.2.10:{port_a}"), "not a local address"),
            ("shared-reuseport", proc_r1.pid, kc_r, "another process also listens"),
            # Astra R6 P1: a DNS host (even `localhost` -> 127.0.0.1, served by proc_a) may be re-resolved
            # by kubectl / e2e.test to another replica, so Path B requires a literal IP host.
            ("dns-localhost", proc_a.pid, kc_for(f"https://localhost:{port_a}"), "requires a literal local IP"),
            ("dns-name", proc_a.pid, kc_for(f"https://api.example.test:{port_a}"), "requires a literal local IP"),
        ):
            rc, ledger, e2e_st, kc_st = run(generic, reports_for(sha_a, v137) + [
                "--rustkube-bin", str(bin_a), "--server-pid", str(pid)], kc=kc)
            require(rc == 1 and ledger["counts_for_gate"] is False and not kc_st["calls"] and not e2e_st["invocations"],
                    f"{label}: Path B must be REJECTED before cluster contact: {ledger['failures'][:2]}")
            require(any(want in f for f in ledger["failures"]), f"{label}: {ledger['failures'][:2]}")
            require(ledger["deployed_build"]["server_endpoint_bound"] is False, f"{label}: {ledger['deployed_build']}")
            require(credit(ledger)["counts_for_gate"] is False, f"{label} must never earn release credit")
        # Literal IPv6 loopback also binds Path B with full credit (when IPv6 loopback is available).
        try:
            proc_6, port_6 = _spawn_fake_listening_server(bin_a, fake_servers, host="::1")
        except OSError:
            proc_6 = None
        if proc_6 is not None:
            rc, ledger, e2e_st, _ = run(generic, reports_for(sha_a, v137) + [
                "--rustkube-bin", str(bin_a), "--server-pid", str(proc_6.pid)], kc=kc_for(f"https://[::1]:{port_6}"))
            require(rc == 0 and ledger["verdict"] == "PASS" and e2e_st["invocations"], f"[::1] Path B: {ledger['failures'][:2]}")
            require(ledger["deployed_build"]["server_endpoint"]["ips"] == ["::1"], f"{ledger['deployed_build']['server_endpoint']}")
            require(credit(ledger)["counts_for_gate"] is True, f"[::1] Path B must earn credit: {credit(ledger)['release_credit_blockers'][:3]}")
        # Unit: endpoint parsing and listen-address coverage.
        require(parse_kubeconfig_endpoint("https://127.0.0.1") == ("127.0.0.1", 443), "https default port 443")
        require(parse_kubeconfig_endpoint("https://[::1]:6443") == ("::1", 6443), "ipv6 literal")
        require(parse_kubeconfig_endpoint("https://LocalHost:8443") == ("localhost", 8443), "hostname")
        expect_gate_error(lambda: parse_kubeconfig_endpoint("https://127.0.0.1:99999"), "port out of range")
        require(listen_addr_covers("0.0.0.0", "127.0.0.1") and listen_addr_covers("::", "127.0.0.1")
                and listen_addr_covers("::ffff:127.0.0.1", "127.0.0.1") and listen_addr_covers("::", "::1"), "wildcards cover")
        require(not listen_addr_covers("127.0.0.2", "127.0.0.1") and not listen_addr_covers("0.0.0.0", "::1")
                and not listen_addr_covers("bogus", "127.0.0.1"), "non-covering addresses")
        require(_parse_proc_net_addr("0100007F:1A0B") == (ipaddress.ip_address("127.0.0.1"), 6667)
                or sys.byteorder != "little", "procfs IPv4 address decoding")

        # (4) Rollout: the installed file is replaced by build B while the OLD process (build A) keeps
        # serving; /proc/<pid>/exe still hashes to A, so B's companion evidence is never credited.
        installed = tmp / f"rk-installed-{secrets.token_hex(4)}"
        shutil.copyfile(bin_a, installed)
        os.chmod(installed, 0o755)
        proc_old = _spawn_fake_server(installed, fake_servers)
        staged = tmp / f"rk-staged-{secrets.token_hex(4)}"
        shutil.copyfile(bin_b, staged)
        os.replace(staged, installed)
        require(sha256_file(installed) == sha_b, "rollout replaced the installed file")
        rc, ledger, _, kc_st = run(generic, reports_for(sha_b, v137) + ["--rustkube-bin", str(installed), "--server-pid", str(proc_old.pid)])
        require(rc == 1 and ledger["counts_for_gate"] is False and not kc_st["calls"], "replaced-under-old-process must FAIL")
        require(any(sha_a in f for f in ledger["failures"]), f"{ledger['failures']}")

        # (5) The server process exits (e.g. restarted into another build) during the run: post-run binding fails.
        proc_c, _port_c, kc_c = listening(bin_a)
        rc, ledger, e2e_st, _ = run(generic, reports_for(sha_a, v137) + ["--rustkube-bin", str(bin_a), "--server-pid", str(proc_c.pid)],
                                    kc=kc_c, hooks={"before_post_run_binding": lambda _db: _stop_fake_server(proc_c)})
        require(rc == 1 and e2e_st["invocations"] and ledger["counts_for_gate"] is False, "server gone after the run must FAIL")
        require(ledger["deployed_build"]["server_exe_verified"] is False and any("--server-pid" in f for f in ledger["failures"]),
                f"{ledger['failures']}")
        for label, cli in (
            ("dead-pid", reports_for(sha_a, v137) + ["--rustkube-bin", str(bin_a), "--server-pid", str(proc_c.pid)]),
            ("pid-without-bin", ["--no-companion-gates", "--server-pid", str(proc_a.pid)]),
        ):
            rc, ledger, _, kc_st = run(generic, cli)
            require(rc == 1 and not kc_st["calls"], f"{label} must FAIL before cluster contact: {ledger['failures'][:2]}")
        expect_gate_error(lambda: inspect_server_exe(0, "preflight"), "pid 0")

        # (6) Path A: /version reports a real 40-hex gitCommit embedded in build PA (absent from PB).
        bin_pa, sha_pa = _make_fake_server_exe(tmp / f"rk-build-pa-{secrets.token_hex(4)}", b"build-PA\x00" + commit.encode())
        bin_pb, sha_pb = _make_fake_server_exe(tmp / f"rk-build-pb-{secrets.token_hex(4)}", b"build-PB")
        commit_state = {"serverVersion": dict(generic_sv, gitCommit=commit)}
        ident = {"gitVersion": "v1.37.3", "gitCommit": commit}
        rc, ledger, e2e_st, _ = run(commit_state, reports_for(sha_pa, ident) + ["--rustkube-bin", str(bin_pa)])
        db = ledger["deployed_build"]
        require(rc == 0 and e2e_st["invocations"] and ledger["cluster_safety"]["server_identity"] == "rustkube",
                f"build-specific commit embedded in PA must PASS: {ledger['failures'][:2]}")
        require(db["binding_paths"] == ["version-build-id"] and db["live_build_id"] == commit and db["embeds_live_build_id"] is True
                and db["post_run_build_id"] == commit and db["build_binding_verified"] is True, f"{db}")
        sealed = credit(ledger)
        require(sealed["counts_for_gate"] is True, f"Path A build must earn credit: {sealed['release_credit_blockers'][:3]}")
        rc, ledger, e2e_st, _ = run(commit_state, reports_for(sha_pb, ident) + ["--rustkube-bin", str(bin_pb)])
        require(rc == 1 and not e2e_st["invocations"] and ledger["counts_for_gate"] is False, "PB lacks the live commit: must FAIL")
        require(any("build-specific id" in f and commit in f for f in ledger["failures"]), f"{ledger['failures']}")
        # A crash-powerloss report from the generic-commit server never binds to the build-specific server.
        rc, ledger, e2e_st, _ = run(commit_state, reports_for(sha_pa, v137) + ["--rustkube-bin", str(bin_pa)])
        require(rc == 1 and not e2e_st["invocations"] and any("gitCommit" in f for f in ledger["failures"]), f"{ledger['failures']}")
        # The live build id changing during the run fails the post-run re-check.
        changed = dict(commit_state, fault="build_id_changed", changed_git_commit="9c" * 20)
        rc, ledger, e2e_st, _ = run(changed, reports_for(sha_pa, ident) + ["--rustkube-bin", str(bin_pa)])
        require(rc == 1 and e2e_st["invocations"] and any("build id changed" in f for f in ledger["failures"]), f"{ledger['failures']}")
        # Path A ledger mutations never keep credit.
        base = release_form(run(commit_state, reports_for(sha_pa, ident) + ["--rustkube-bin", str(bin_pa)])[1])
        require(seal_ledger(copy.deepcopy(base), manifest)["counts_for_gate"] is True, "Path A base must count")
        for label, mut in (
            ("not-embedded", lambda d: d.__setitem__("embeds_live_build_id", False)),
            ("other-id", lambda d: d.__setitem__("live_build_id", "9c" * 20)),
            ("post-run-changed", lambda d: d.__setitem__("post_run_build_id", "9c" * 20)),
            ("post-run-missing", lambda d: d.__setitem__("post_run_build_id", None)),
            ("claims-server-pid", lambda d: d["binding_paths"].append("server-pid")),
        ):
            m = copy.deepcopy(base)
            mut(m["deployed_build"])
            require(seal_ledger(m, manifest)["counts_for_gate"] is False, f"Path A mutation {label} kept credit")

    # Astra R4 P1 (R3 P1-1): the REAL producer preserves repeated `--scenarios` names and executes
    # each entry; the consumer accepts repeats only when EVERY execution passed.
    def test_ha_repeated_scenarios_producer_contract() -> None:
        sha = str(_SELFTEST_DEPLOYED["sha256"])
        native = _native_ha_chaos_report(sha)
        native["scenarios"].append(copy.deepcopy(next(x for x in native["scenarios"] if x["name"] == "process-stall")))
        require(not validate_companion_report(native, "ha_chaos", None), f"{validate_companion_report(native, 'ha_chaos', None)}")
        bad = copy.deepcopy(native)
        bad["scenarios"][-1]["passed"] = False
        require(any("process-stall" in e and "did not pass" in e for e in validate_companion_report(bad, "ha_chaos", None)), "one failed repeat")
        gone = copy.deepcopy(native)
        gone["scenarios"] = [x for x in gone["scenarios"] if x["name"] != "partition"]
        require(any("missing required scenario 'partition'" in e for e in validate_companion_report(gone, "ha_chaos", None)), "missing")

        path = _producer_paths()["ha_chaos"]
        if path is None:
            require(os.environ.get("RK_REQUIRE_PRODUCERS") != "1", "RK_REQUIRE_PRODUCERS=1 but the ha-chaos producer is absent")
            detail_box.append("repeated-scenario producer contract skipped (ha-chaos producer absent)")
            return
        mod = _load_producer_module(path, f"_rk_repeat_ha_chaos_{secrets.token_hex(4)}")
        order = ["leader-kill", "process-stall", "process-stall", "leader-stall", "disk-stall", "partition", "lease-fencing"]
        args = mod.parse_args(["--bin-dir", "/opt/rustkube/bin", "--scenarios", ",".join(order)])
        require(list(args.scenario_list) == order, f"producer CLI must preserve repeated scenarios: {args.scenario_list}")

        def produce(flags: list[bool]) -> dict[str, Any]:
            report = mod.new_report(args)
            src = _native_ha_chaos_report(sha)
            for field in ("binary", "binary_sha256", "work_dir", "initial_leader", "boot_seconds", "server_evidence",
                          "summary", "findings", "lease_fencing", "duration_seconds", "work_dir_removed"):
                report[field] = copy.deepcopy(src[field])
            report["scenarios"] = [{"name": n, "passed": ok, "metrics": {"acked": 1}, "seconds": 1.0}
                                   for n, ok in zip(args.scenario_list, flags)]
            report["global_verified"] = True
            report["teardown_clean"] = True
            # Worst case: the run is still marked passed, so the producer's own name-level eligibility
            # (each required name passed at least once) may call it gate-pass; the consumer must not.
            report["passed"] = True
            mod.finalize_verdict(report, args, None)
            return json.loads(json.dumps(report, sort_keys=True, default=str))

        both = produce([True] * len(order))
        require(both["verdict"] == "gate-pass" and both["counts_for_gate"] is True and both["exit_code"] == 0,
                f"producer must gate-pass the repeated run: {both['verdict']} {both.get('gate_exclusions')}")
        require(not validate_companion_report(both, "ha_chaos", {"deployed_sha256": sha}),
                f"repeated passing scenario rejected: {validate_companion_report(both, 'ha_chaos', {'deployed_sha256': sha})}")
        failing: list[dict[str, Any]] = []
        for idx in (1, 2):
            flags = [True] * len(order)
            flags[idx] = False
            doc = produce(flags)
            errs = validate_companion_report(doc, "ha_chaos", {"deployed_sha256": sha})
            require(any(f"scenarios[{idx}]" in e and "did not pass" in e for e in errs),
                    f"failed process-stall execution #{idx} (producer verdict {doc['verdict']!r}) must be rejected: {errs}")
            failing.append(doc)

        # End to end through the gate with the bound, running deployed build.
        for label, doc, want_rc in (("both-pass", both, 0), ("first-failed", failing[0], 1), ("second-failed", failing[1], 1)):
            ha_path = tmp / f"repeat-{label}-{secrets.token_hex(4)}.json"
            ha_path.write_text(json.dumps(doc), encoding="utf-8")
            rc, ledger, e2e_st, kc_st = _invoke_gate_harness(
                tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {},
                companion_cli=["--ha-chaos-report", str(ha_path), "--crash-powerloss-report", str(good_cr)] + _SELFTEST_COMPANION_CLI[4:])
            require(rc == want_rc, f"repeated scenario {label}: rc={rc} want {want_rc}: {ledger['failures'][:2]}")
            if want_rc == 0:
                sealed = seal_ledger(release_form(ledger), load_manifest(DEFAULT_FOCUSES_FILE))
                require(sealed["counts_for_gate"] is True, f"{label} must earn credit: {sealed['release_credit_blockers'][:3]}")
            else:
                require(not kc_st["calls"] and ledger["counts_for_gate"] is False, f"{label} must FAIL before cluster contact")

    # P1-6: group signals only while the leader is unreaped; ESRCH terminal; reaped exactly once afterwards.
    def test_process_group_unreaped_leader() -> None:
        def exited_unreaped_leader() -> subprocess.Popen[Any]:
            proc = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True)
            deadline = time.monotonic() + 10.0
            while not _leader_exited(proc) and time.monotonic() < deadline:
                time.sleep(0.01)
            require(_leader_exited(proc) and proc.returncode is None, "leader must have exited but stay unreaped")
            return proc

        orig = _signal_group
        calls: list[tuple[int, Any, Any]] = []

        def spy(pgid: int, sig: int) -> bool:
            st = _proc_stat_state_pgrp(pgid)
            calls.append((sig, proc.returncode, st[0] if st else None))
            return orig(pgid, sig)

        proc = exited_unreaped_leader()
        globals()["_signal_group"] = spy
        try:
            gone = kill_process_group(proc, term_grace_s=0.2, kill_deadline_s=1.0)
        finally:
            globals()["_signal_group"] = orig
        require(gone and calls, f"group teardown failed: {calls}")
        require(all(rc is None and st == "Z" for _, rc, st in calls), f"a group signal was sent after the leader was reaped: {calls}")
        require(proc.returncode == 0, "leader must be reaped exactly once after the last group signal")

        esrch_calls: list[int] = []

        def esrch(pgid: int, sig: int) -> bool:
            esrch_calls.append(sig)
            return False

        proc = exited_unreaped_leader()
        globals()["_signal_group"] = esrch
        try:
            gone = kill_process_group(proc, term_grace_s=0.2, kill_deadline_s=1.0)
        finally:
            globals()["_signal_group"] = orig
        require(gone and esrch_calls == [signal.SIGTERM], f"ESRCH from SIGTERM must be terminal (no SIGKILL): {esrch_calls}")
        require(proc.returncode == 0, "leader must still be reaped after an ESRCH")

        reaped_calls: list[int] = []
        proc = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True)
        proc.wait()
        globals()["_signal_group"] = lambda pgid, sig: reaped_calls.append(sig) or True
        try:
            gone = kill_process_group(proc, term_grace_s=0.2, kill_deadline_s=1.0)
        finally:
            globals()["_signal_group"] = orig
        require(gone is False and reaped_calls == [], "an already-reaped leader's pgid must never be signalled")

        # run_cmd itself never reaps before teardown: every signal sees the leader unreaped.
        calls.clear()
        run_calls: list[tuple[int, Any]] = []
        box: dict[int, subprocess.Popen[Any]] = {}

        def run_spy(pgid: int, sig: int) -> bool:
            box_proc = ACTIVE_PROCESS_GROUPS.get(pgid)
            run_calls.append((sig, None if box_proc is None else box_proc.returncode))
            if box_proc is not None:
                box[pgid] = box_proc
            return orig(pgid, sig)

        pid_file = tmp / f"gc-{secrets.token_hex(4)}.pid"
        globals()["_signal_group"] = run_spy
        try:
            res = run_cmd([sys.executable, str(leader_script()), str(pid_file), "exit", "devnull"],
                          dict(os.environ), timeout=30.0, term_grace_s=0.3, drain_timeout_s=2.0)
        finally:
            globals()["_signal_group"] = orig
        require(res["group_reaped"] and run_calls and all(rc is None for _, rc in run_calls), f"run_cmd reaped early: {run_calls}")
        require(_pid_dead(int(pid_file.read_text(encoding="utf-8").strip())), "descendant survived")
        require(all(p.returncode == 0 for p in box.values()), "leader not reaped after teardown")

    # P1-7: a signal during teardown cannot skip it; the outer finally sweeps stranded groups before workdir cleanup.
    def test_teardown_signal_and_registry_sweep() -> None:
        orig = _signal_group
        fired: list[int] = []
        main_tid = threading.main_thread().ident or 0

        def signal_during_teardown(pgid: int, sig: int) -> bool:
            if not fired:
                fired.append(sig)
                signal.pthread_kill(main_tid, signal.SIGTERM)
            return orig(pgid, sig)

        pid_file = tmp / f"gc-{secrets.token_hex(4)}.pid"
        raised: GateInterrupted | None = None
        with cancel_handlers_installed():
            globals()["_signal_group"] = signal_during_teardown
            try:
                run_cmd([sys.executable, str(leader_script()), str(pid_file), "hang", "inherit"],
                        dict(os.environ), timeout=1.0, term_grace_s=0.3, drain_timeout_s=2.0)
            except GateInterrupted as exc:
                raised = exc
            finally:
                globals()["_signal_group"] = orig
        require(fired and raised is not None and raised.signum == signal.SIGTERM, "teardown-time SIGTERM must surface after teardown")
        require(_pid_dead(int(pid_file.read_text(encoding="utf-8").strip())), "teardown was skipped: grandchild survived")
        require(not ACTIVE_PROCESS_GROUPS, "group still registered after interrupted teardown")

        order: list[tuple[str, list[int]]] = []
        stranded: list[subprocess.Popen[Any]] = []
        gc_file = tmp / f"stranded-{secrets.token_hex(4)}.pid"
        orig_sweep, orig_rm = sweep_active_process_groups, remove_pinned_workdir

        def after_workdir(_wd: PinnedWorkdir) -> None:
            p = subprocess.Popen([sys.executable, str(leader_script()), str(gc_file), "hang", "devnull"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            ACTIVE_PROCESS_GROUPS[p.pid] = p
            stranded.append(p)
            require(_wait_for_file(gc_file), "stranded grandchild never started")
            raise GateError("simulated failure that leaves a registered child group behind")

        def sweep_spy() -> list[str]:
            order.append(("sweep", sorted(ACTIVE_PROCESS_GROUPS)))
            return orig_sweep()

        def rm_spy(wd: PinnedWorkdir) -> dict[str, Any]:
            order.append(("rm", sorted(ACTIVE_PROCESS_GROUPS)))
            return orig_rm(wd)

        globals()["sweep_active_process_groups"] = sweep_spy
        globals()["remove_pinned_workdir"] = rm_spy
        try:
            rc, ledger, _, _ = _invoke_gate_harness(
                tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, hooks={"after_workdir": after_workdir}
            )
        finally:
            globals()["sweep_active_process_groups"] = orig_sweep
            globals()["remove_pinned_workdir"] = orig_rm
        require(rc == 1 and ledger["verdict"] == "FAIL", "stranded-child run must FAIL")
        require(len(stranded) == 1 and order == [("sweep", [stranded[0].pid]), ("rm", [])], f"sweep must precede workdir cleanup: {order}")
        require(stranded[0].returncode is not None, "stranded leader must be reaped by the sweep")
        require(_group_gone(stranded[0].pid) and _pid_dead(int(gc_file.read_text(encoding="utf-8").strip())), "stranded group survived")
        require(ledger["workdir_cleanup"]["removed"] is True, "workdir must still be removed after the sweep")

    # P1-8: workdir removal through pinned FDs, mount-checked, nlink-verified, never error-suppressed.
    def test_workdir_pinned_removal() -> None:
        victim_dir = tmp / f"victim-{secrets.token_hex(4)}"
        victim_dir.mkdir()
        (victim_dir / "keep.txt").write_text("keep", encoding="utf-8")

        def populated() -> PinnedWorkdir:
            wd = create_pinned_workdir("rk-e2e-cleanup-")
            (wd.path / "stage").mkdir(mode=0o700)
            (wd.path / "stage" / "e2e.test").write_text("x", encoding="utf-8")
            (wd.path / "run-01" / "focus" / "deep").mkdir(parents=True, mode=0o700)
            (wd.path / "run-01" / "focus" / "junit_01.xml").write_text("<x/>", encoding="utf-8")
            write_new_file_at(wd.root_fd, PINNED_KUBECONFIG_NAME, b"{}", 0o600)
            os.symlink(victim_dir, wd.path / "run-01" / "escape-dir")
            os.symlink(victim_dir / "keep.txt", wd.path / "escape-file")
            return wd

        wd = populated()
        res = remove_pinned_workdir(wd)
        require(res["removed"] and res["credentials_removed"] and not res["errors"], f"clean removal failed: {res}")
        require(not wd.path.exists(), "workdir still exists")
        require((victim_dir / "keep.txt").read_text(encoding="utf-8") == "keep", "cleanup followed a symlink out of the workdir")

        orig = _fd_mount_id

        def fd_base(fd: int) -> str:
            return os.path.basename(os.readlink(f"/proc/self/fd/{fd}"))

        def other_mount(fd: int) -> int:
            return orig(fd) + (1 if fd_base(fd) == "focus" else 0)

        def unreadable(fd: int) -> int:
            if fd_base(fd) == "focus":
                raise GateError("fdinfo unreadable")
            return orig(fd)

        for label, fake in (("other-mount", other_mount), ("unreadable", unreadable)):
            wd = populated()
            globals()["_fd_mount_id"] = fake
            try:
                res = remove_pinned_workdir(wd)
            finally:
                globals()["_fd_mount_id"] = orig
            require(not res["removed"] and res["errors"], f"{label}: cleanup must fail closed: {res}")
            require((wd.path / "run-01" / "focus" / "deep").is_dir(), f"{label}: descended into a foreign mount")
            shutil.rmtree(wd.path)

        wd = populated()
        moved = wd.path.with_name(wd.path.name + "-moved")
        os.rename(wd.path, moved)
        wd.path.mkdir(mode=0o700)
        (wd.path / "impostor.txt").write_text("impostor", encoding="utf-8")
        res = remove_pinned_workdir(wd)
        require(not res["removed"] and any("no longer names the pinned workdir" in e for e in res["errors"]), f"swapped root: {res}")
        require((wd.path / "impostor.txt").is_file(), "an impostor directory at the workdir path was touched")
        shutil.rmtree(wd.path)
        shutil.rmtree(moved)

        # Harness: an unverifiable cleanup can never publish PASS.
        globals()["_fd_mount_id"] = lambda fd: orig(fd) + (1 if fd_base(fd) == "stage" else 0)
        try:
            rc, ledger, _, _ = _invoke_gate_harness(tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {})
        finally:
            globals()["_fd_mount_id"] = orig
        wc = ledger["workdir_cleanup"]
        require(rc == 1 and ledger["verdict"] == "FAIL" and ledger["counts_for_gate"] is False, "unverified cleanup must FAIL")
        require(not wc["removed"] and any("different mount" in e for e in wc["errors"]), f"cleanup record: {wc}")
        require(any("workdir cleanup failed" in f for f in ledger["failures"]), f"{ledger['failures']}")
        shutil.rmtree(wc["path"], ignore_errors=False)

    # P1-9: CLI argument errors still atomically replace a stale PASS ledger with FAIL (exit 2).
    def test_cli_errors_publish_fail_ledger() -> None:
        stale = json.dumps({"gate": GATE, "verdict": "PASS", "counts_for_gate": True, "failures": []})
        for bad in (["--runs", "0"], ["--runs", "abc"], ["--bogus-flag"], ["--focus-timeout-s", "nan"],
                    ["--recovery-poll-interval-s", "0"], ["--min-nodes", "0"], ["--runs"]):
            for form in ("separate", "equals"):
                lp = tmp / f"cli-{secrets.token_hex(4)}.json"
                lp.write_text(stale, encoding="utf-8")
                ledger_args = ["--ledger-out", str(lp)] if form == "separate" else [f"--ledger-out={lp}"]
                argv = ledger_args + bad if bad == ["--runs"] else bad + ledger_args
                with open(os.devnull, "w", encoding="utf-8") as devnull, contextlib.redirect_stderr(devnull):
                    rc = main(argv)
                disk = json.loads(lp.read_text(encoding="utf-8"))
                require(rc == 2, f"CLI error {bad} ({form}) must exit 2, got {rc}")
                require(disk["verdict"] == "FAIL" and disk["counts_for_gate"] is False, f"stale PASS survived CLI error {bad} ({form})")
                require(disk["failures"][0].startswith("invalid command line:"), f"{disk['failures']}")
                require(not [p for p in tmp.iterdir() if p.name.startswith(f".{lp.name}.")], "temp ledger left behind")
        require(prescan_ledger_out(["--ledger-out", "a", "--ledger-out=b"]) == "b", "last --ledger-out wins")
        require(prescan_ledger_out(["--", "--ledger-out", "a"]) is None, "-- ends option scanning")

    # P1-10: publication under signal deferral; exit code always matches the committed ledger.
    def test_final_publication_signals_and_fsync() -> None:
        main_tid = threading.main_thread().ident or 0
        prior = {"gate": GATE, "verdict": "PASS", "counts_for_gate": True, "failures": []}

        rc, ledger, _, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, prior_ledger=prior,
            hooks={"pre_replace": lambda: signal.pthread_kill(main_tid, signal.SIGTERM)},
        )
        require(rc == 128 + signal.SIGTERM and ledger["verdict"] == "FAIL" and ledger["interrupted"] == "SIGTERM",
                f"pre-replace SIGTERM must publish an INTERRUPTED FAIL (rc={rc}, {ledger['verdict']}, {ledger['interrupted']})")
        require(ledger["counts_for_gate"] is False, "interrupted publication must not count")
        require(signal.getsignal(signal.SIGTERM) is not _cancel_handler, "handlers must be restored")

        fsync_calls = [0]

        def fail_second_fsync(_fd: int) -> None:
            fsync_calls[0] += 1
            if fsync_calls[0] == 2:
                raise OSError(5, "injected directory fsync failure")

        rc, ledger, _, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, prior_ledger=prior,
            hooks={"fsync_dir": fail_second_fsync},
        )
        require(fsync_calls[0] >= 3, f"FAIL demotion must republish: {fsync_calls}")
        require(rc == 1 and ledger["verdict"] == "FAIL" and ledger["counts_for_gate"] is False, "dir fsync failure must demote to FAIL")
        require(any("not durable" in f for f in ledger["failures"]), f"{ledger['failures']}")

        rc, ledger, _, _ = _invoke_gate_harness(
            tmp, fake_e2e, fake_e2e_sha, fake_kubectl, good_kc, {}, {}, prior_ledger=prior,
            hooks={"post_commit": lambda: signal.pthread_kill(main_tid, signal.SIGTERM)},
        )
        require(rc == 0 and ledger["verdict"] == "PASS" and ledger["interrupted"] is None,
                f"post-commit SIGTERM must be absorbed with rc matching the committed PASS (rc={rc})")
        require(not (set(signal.sigpending()) & set(CANCEL_SIGNALS)), "absorbed signal still pending")

        # Unit: the abort check runs after the temp write and before os.replace.
        out = tmp / f"abort-{secrets.token_hex(4)}.json"
        out.write_text(json.dumps(prior), encoding="utf-8")
        require(write_ledger_atomic(out, {"verdict": "PASS"}, abort_check=lambda: 15) == 15, "abort must be reported")
        require(json.loads(out.read_text(encoding="utf-8")) == prior, "aborted publication must leave the destination untouched")
        require(not [p for p in tmp.iterdir() if p.name.startswith(f".{out.name}.")], "aborted temp file left behind")

    run_test("no_bare_asserts", test_no_bare_asserts)
    run_test("manifest_validation_and_mutations", test_manifest_validation_and_mutations)
    run_test("release_manifest_digest_pinned", test_release_manifest_digest_pinned)
    run_test("manifest_matches_upstream_v1_37_3_specs", test_manifest_matches_upstream_v1_37_3_specs)
    run_test("kubeconfig_parser_formats", test_kubeconfig_parser_formats)
    run_test("run_sh_signal_delivery", test_run_sh_signal_delivery)

    fake_servers: list[subprocess.Popen[Any]] = []
    with tempfile.TemporaryDirectory(prefix="rk-e2e-selftest-") as td, contextlib.ExitStack() as procs_cleanup:
        procs_cleanup.callback(lambda: [_stop_fake_server(proc) for proc in fake_servers])
        tmp = pathlib.Path(td)
        fake_e2e, fake_e2e_sha = _make_fake_e2e_script(tmp / "e2e.test")
        fake_kubectl = _make_fake_kubectl_script(tmp / "kubectl")
        # The deployed build is a real running process (Path B binding via
        # --server-pid): /proc/<pid>/exe is hashed and bound to --rustkube-bin,
        # and it owns the LISTEN socket of the default kubeconfig endpoint.
        fake_rk, fake_rk_sha = _make_fake_server_exe(tmp / "rustkube-server-single", b"build-default")
        fake_server, fake_port = _spawn_fake_listening_server(fake_rk, fake_servers)
        saved_kc_server = _SELFTEST_KC["server"]
        procs_cleanup.callback(lambda: _SELFTEST_KC.__setitem__("server", saved_kc_server))
        _SELFTEST_KC["server"] = f"https://127.0.0.1:{fake_port}"
        good_kc = _make_fake_kubeconfig(tmp / "good.kubeconfig")
        _SELFTEST_DEPLOYED.update(path=str(fake_rk), sha256=fake_rk_sha, pid=fake_server.pid)
        good_ha = _make_companion_report(tmp / "ha-chaos-report.json", "ha_chaos")
        good_cr = _make_companion_report(tmp / "crash-powerloss-report.json", "crash_powerloss")
        _SELFTEST_COMPANION_CLI[:] = ["--ha-chaos-report", str(good_ha), "--crash-powerloss-report", str(good_cr),
                                      "--rustkube-bin", str(fake_rk), "--server-pid", str(fake_server.pid)]

        run_test("green_3_consecutive_runs", test_green_3_consecutive_runs)
        run_test("required_skip_scoped_to_active_selection", test_required_skip_scoped_to_active_selection)
        run_test("junit_properties_dry_run_and_suite_failed", test_junit_properties_dry_run_and_suite_failed)
        run_test("kubeconfig_pinning_and_endpoint_overrides", test_kubeconfig_pinning_and_endpoint_overrides)
        run_test("namespace_loss_and_cluster_rbac_leaks", test_namespace_loss_and_cluster_rbac_leaks)
        run_test("focus_id_traversal_and_fresh_report_dirs", test_focus_id_traversal_and_fresh_report_dirs)
        run_test("reduced_topology_and_skipped_system_pods_never_count", test_reduced_topology_and_skipped_system_pods_never_count)
        run_test("custom_one_focus_manifest_never_counts", test_custom_one_focus_manifest_never_counts)
        run_test("execution_error_overwrites_prior_pass_ledger", test_execution_error_overwrites_prior_pass_ledger)
        run_test("sha256_pin_enforcement", test_sha256_pin_enforcement)
        run_test("protobuf_enforcement_and_downgrades", test_protobuf_enforcement_and_downgrades)
        run_test("runs_minimum_enforcement", test_runs_minimum_enforcement)
        run_test("run3_failures_flakes_skips_and_regressions", test_run3_failures_flakes_skips_and_regressions)
        run_test("junit_and_zero_match_rejections", test_junit_and_zero_match_rejections)
        run_test("inter_run_recovery_and_topology_checks", test_inter_run_recovery_and_topology_checks)
        run_test("homelab_and_live_cluster_safety_guard", test_homelab_and_live_cluster_safety_guard)
        run_test("ledger_mutation_killers", test_ledger_mutation_killers)
        run_test("process_group_timeout_cleanup", test_process_group_timeout_cleanup)
        run_test("subprocess_cancellation_sigterm_in_process", test_subprocess_cancellation_sigterm_in_process)
        run_test("harness_sigterm_cancellation_end_to_end", test_harness_sigterm_cancellation_end_to_end)
        run_test("release_judge_binary_pin", test_release_judge_binary_pin)
        run_test("companion_gate_evidence", test_companion_gate_evidence)
        run_test("companion_producer_native_contract", test_companion_producer_native_contract)
        run_test("deployed_build_running_server_binding", test_deployed_build_running_server_binding)
        run_test("ha_repeated_scenarios_producer_contract", test_ha_repeated_scenarios_producer_contract)
        run_test("process_group_unreaped_leader", test_process_group_unreaped_leader)
        run_test("teardown_signal_and_registry_sweep", test_teardown_signal_and_registry_sweep)
        run_test("workdir_pinned_removal", test_workdir_pinned_removal)
        run_test("cli_errors_publish_fail_ledger", test_cli_errors_publish_fail_ledger)
        run_test("final_publication_signals_and_fsync", test_final_publication_signals_and_fsync)

    passed = sum(1 for _, ok, _ in results if ok)
    failed = [r for r in results if not r[1]]
    summary = {
        "gate": GATE,
        "mode": "self-test",
        "optimize_level": sys.flags.optimize,
        "passed": passed,
        "failed": len(failed),
        "total": len(results),
        "verdict": "PASS" if not failed else "FAIL",
        "tests": [{"name": n, "passed": ok, "detail": d} for n, ok, d in results],
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not failed else 1


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


class CliUsageError(Exception):
    """Invalid command line (argparse error or post-parse validation)."""


class _GateArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:  # type: ignore[override]
        raise CliUsageError(message)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse the CLI. Errors raise `CliUsageError` (never exit directly) so
    `main` can first invalidate `--ledger-out`. Abbreviations are disabled so
    the early `--ledger-out` pre-scan is exact."""
    p = _GateArgumentParser(
        prog="test_e2e_disruptive.py",
        description="Phase-3 release-gate harness for upstream Kubernetes e2e.test [Disruptive]/[Serial] suites.",
        allow_abbrev=False,
    )
    p.add_argument("--self-test", action="store_true", help="Run hermetic self-test and mutation-killing suite.")
    p.add_argument("--focuses", default=str(DEFAULT_FOCUSES_FILE), help="Path to focuses.json manifest.")
    p.add_argument("--kubeconfig", default=None, help="Path to kubeconfig for throwaway multi-node RustKube cluster.")
    p.add_argument("--context", default=None, help="Explicit kubeconfig context name (defaults to current-context).")
    p.add_argument("--confirm-context", default=None, help="Must exactly match active kubeconfig context.")
    p.add_argument(
        "--allow-disruptive-cluster",
        action="store_true",
        help="Explicit opt-in confirming the target cluster is a throwaway disruptive test cluster.",
    )
    p.add_argument(
        "--forbid-host-pattern",
        action="append",
        default=[],
        help="Additional regex pattern(s) forbidden in kubeconfig server URL/host.",
    )
    p.add_argument("--e2e-bin", default=None, help="Path to unmodified upstream e2e.test binary.")
    p.add_argument(
        "--e2e-sha256",
        default=None,
        help="Expected 64-hex SHA-256 of e2e.test. Diagnostic runs only: release-gate mode accepts solely the "
        "checked-in upstream e2e_binary.sha256_by_platform digest (a differing value is refused).",
    )
    p.add_argument("--e2e-sha256-file", default=None, help="File containing expected 64-hex SHA-256 of e2e.test (same rules).")
    p.add_argument(
        "--ha-chaos-report",
        default=None,
        help="Verified test-ha-chaos report JSON (leader-kill, process-stall, partition, lease-fencing; "
        "passed + counts_for_gate, same cluster/server/binary). Required in release-gate mode.",
    )
    p.add_argument(
        "--crash-powerloss-report",
        default=None,
        help="Verified test-crash-powerloss report JSON (sigkill-crash, power-loss-reboot, wal-recovery; "
        "passed + counts_for_gate, same cluster/server/binary). Required in release-gate mode.",
    )
    p.add_argument(
        "--rustkube-bin",
        default=None,
        help="The deployed RustKube server binary (e.g. the release rustkube-server-single the cluster runs). "
        "Hashed by the harness; both companion reports must name exactly this digest. Required with companion "
        "evidence (and therefore in release-gate mode).",
    )
    p.add_argument(
        "--server-pid",
        type=int,
        default=None,
        help="PID of the local running RustKube API server process. Its /proc/<pid>/exe is hashed by descriptor at "
        "preflight, before and after /version, and after the run, and must equal the --rustkube-bin digest (same "
        "process start time and exe inode throughout). Required for release credit unless /version reports a "
        "build-specific gitCommit/digest embedded in --rustkube-bin (the generic 'v1.37.3' never binds a build).",
    )
    p.add_argument(
        "--rustkube-sha256",
        default=None,
        help="Optional 64-hex restatement of the --rustkube-bin digest (must match the computed digest).",
    )
    p.add_argument(
        "--no-companion-gates",
        action="store_true",
        help="Diagnostic only: run without companion evidence (records gate_exclusions; never counts for the gate).",
    )
    p.add_argument("--kubectl", default="kubectl", help="Path to kubectl binary.")
    p.add_argument("--provider", default="skeleton", help="Upstream e2e.test --provider value (default: skeleton).")
    p.add_argument("--runs", type=int, default=3, help="Number of consecutive runs (release gate requires >= 3).")
    p.add_argument(
        "--allow-non-gate-runs",
        action="store_true",
        help="Allow --runs < 3 for local debugging (forces counts_for_gate: false).",
    )
    p.add_argument(
        "--require-multi-node",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Require multi-node HA topology (>=3 nodes by default; --no-require-multi-node forces counts_for_gate: false).",
    )
    p.add_argument("--min-nodes", type=int, default=None, help="Minimum Ready nodes required (default from focuses.json: 3).")
    p.add_argument(
        "--min-control-plane-nodes",
        type=int,
        default=None,
        help="Minimum control-plane nodes required (default from focuses.json: 3).",
    )
    p.add_argument("--min-worker-nodes", type=int, default=0, help="Minimum schedulable worker nodes required.")
    p.add_argument(
        "--allow-control",
        action="store_true",
        help="Allow running against a non-RustKube control cluster (forces counts_for_gate: false).",
    )
    p.add_argument("--focus-timeout-s", type=float, default=1800.0, help="Timeout in seconds per focus invocation.")
    p.add_argument(
        "--recovery-timeout-s",
        type=float,
        default=180.0,
        help="Seconds to wait for cluster health & clean namespace/node recovery between runs.",
    )
    p.add_argument("--recovery-poll-interval-s", type=float, default=5.0, help="Polling interval for recovery checks.")
    p.add_argument("--skip-system-pod-check", action="store_true", help="Skip kube-system pod readiness check during recovery.")
    p.add_argument(
        "--extra-e2e-arg",
        action="append",
        default=[],
        help="Extra argument forwarded to e2e.test (protected flags and JSON content types are rejected).",
    )
    p.add_argument("--ledger-out", default=None, help="Path to write deterministic disruptive ledger JSON.")
    return p.parse_args(argv)


def validate_cli_args(args: argparse.Namespace) -> None:
    """Post-parse CLI validation (raises `CliUsageError`)."""

    def finite(name: str, val: float, min_val: float, strict: bool) -> None:
        bad = not math.isfinite(val) or (val <= min_val if strict else val < min_val)
        if bad:
            raise CliUsageError(f"{name} must be a finite number {'>' if strict else '>='} {min_val:g}, got {val!r}")

    if args.runs < 1:
        raise CliUsageError(f"--runs must be >= 1, got {args.runs}")
    if args.ledger_out is not None and not args.ledger_out.strip():
        raise CliUsageError("--ledger-out must be a non-empty path")
    finite("--focus-timeout-s", args.focus_timeout_s, 0.0, True)
    finite("--recovery-timeout-s", args.recovery_timeout_s, 0.0, False)
    finite("--recovery-poll-interval-s", args.recovery_poll_interval_s, 0.0, True)
    if args.server_pid is not None and args.server_pid < 1:
        raise CliUsageError(f"--server-pid must be a positive PID, got {args.server_pid}")
    if args.min_nodes is not None and args.min_nodes < 1:
        raise CliUsageError(f"--min-nodes must be >= 1, got {args.min_nodes}")
    for name in ("min_control_plane_nodes", "min_worker_nodes"):
        val = getattr(args, name)
        if val is not None and val < 0:
            raise CliUsageError(f"--{name.replace('_', '-')} must be >= 0, got {val}")


_NEGATIVE_NUMBER_RE = re.compile(r"^-\d+$|^-\d*\.\d+$")


def _option_like(tok: str) -> bool:
    """argparse's notion of an option string (it never consumes one as a value)."""
    return tok.startswith("-") and tok != "-" and not _NEGATIVE_NUMBER_RE.match(tok)


def prescan_ledger_out(argv: list[str]) -> str | None:
    """Exact (no abbreviations) pre-scan for the last VALID `--ledger-out`
    destination, so a CLI error can still invalidate a stale ledger before
    exiting 2. A later occurrence with no value (end of argv, an option-like
    next token such as `--runs`, or an empty `=` value) is itself the CLI error
    and never displaces the previous valid destination."""
    found: str | None = None
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            break
        if tok == "--ledger-out":
            if i + 1 < len(argv) and not _option_like(argv[i + 1]):
                if argv[i + 1].strip():
                    found = argv[i + 1]
                i += 2
                continue
            i += 1
            continue
        if tok.startswith("--ledger-out="):
            val = tok.split("=", 1)[1]
            if val.strip():
                found = val
        i += 1
    return found


def publish_cli_error_ledger(argv: list[str], message: str) -> int:
    """Invalid CLI: atomically publish a FAIL ledger to `--ledger-out` (when it
    can be identified) BEFORE exiting 2, so a stale PASS never survives."""
    print(f"test_e2e_disruptive.py: error: {message}", file=sys.stderr)
    path = prescan_ledger_out(argv)
    if path:
        ledger = {
            "schema_version": 1,
            "gate": GATE,
            "ledger_section": LEDGER_SECTION,
            "verdict": "FAIL",
            "counts_for_gate": False,
            "release_gate_mode": False,
            "interrupted": None,
            "cli_error": message,
            "runs": [],
            "completed_runs": 0,
            "release_credit_blockers": ["invalid command line"],
            "failures": [f"invalid command line: {message}"],
        }
        try:
            with cancel_signals_deferred():
                write_ledger_atomic(pathlib.Path(path), ledger)
        except Exception as exc:
            print(f"test_e2e_disruptive.py: could not publish FAIL ledger to {path}: {exc}", file=sys.stderr)
            with contextlib.suppress(OSError):
                os.unlink(path)
    return 2


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        args = parse_args(argv)
        validate_cli_args(args)
    except CliUsageError as exc:
        return publish_cli_error_ledger(argv, str(exc))
    if args.self_test:
        return run_self_tests()
    # CLI path: cancel signals stay blocked from final publication until exit,
    # so the process exit status always matches the committed ledger.
    rc, ledger = execute_gate(args, keep_signals_blocked=True)
    # stdout is informational: the committed ledger file and `rc` are the
    # verdict, so a closed stdout pipe must never change the exit status.
    emit_stdout(json.dumps(ledger, indent=2, sort_keys=True) + "\n")
    return rc


def emit_stdout(text: str) -> None:
    """Best-effort stdout write. On any write/flush failure (e.g. EPIPE from a
    closed pipe) fd 1 is redirected to /dev/null and the buffered data dropped,
    so CPython's interpreter-shutdown flush cannot fail a second time and turn
    the committed exit status into 120."""
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except (OSError, ValueError):
        _silence_stdout()


def _silence_stdout() -> None:
    try:
        devnull = os.open(os.devnull, os.O_WRONLY | os.O_CLOEXEC)
        try:
            os.dup2(devnull, sys.stdout.fileno())
        finally:
            os.close(devnull)
    except (OSError, ValueError, AttributeError):
        pass
    # Discard whatever is still buffered: it now flushes into /dev/null.
    with contextlib.suppress(OSError, ValueError, AttributeError):
        sys.stdout.flush()


if __name__ == "__main__":
    raise SystemExit(main())
