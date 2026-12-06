#!/usr/bin/env python3
"""30-day K3s -> RustKube shadow soak harness for `rk-shadow-mirror`
(build-graph node `dogfood-shadow-control-plane`).

This module IS the runbook (AGENTS.md forbids standalone `.md` reports): every
operational step, SLO threshold, alert rule and rollback procedure is an
executable subcommand below, configured by flags or by a JSON config whose
keys are the flag names (template: `soak-config.template.json`). Nothing about
a particular cluster or host is hardcoded: kubeconfigs, URLs, state paths and
the service user are always parameters.

Operating sequence (each step exits non-zero and prints JSON on failure):

1. ``preflight``   - read-only gate run BEFORE the mirror is ever started:
   refuses source == target (kubeconfig file+context, normalized endpoint
   URL, and the anchor-Namespace uid proof `rk-shadow-mirror` itself uses),
   refuses a target whose ``/version`` is not a RustKube Kubernetes
   ``version.Info`` (``compiler == "rustc"`` and ``gitCommit == "rustkube"``),
   refuses a RustKube or unidentified *source* (``/version`` must carry a
   consistent ``major``/``minor``/``gitVersion``; ``{}`` is refused), refuses
   source credentials holding ANY effective non-read grant or ANY grant on a
   dangerous subresource (``nodes/proxy``, ``pods/exec``, ... - also through
   a ``*`` resource, so the read-only ServiceAccount must list its resources
   explicitly) - cluster-wide (``kubectl auth can-i``) and in every namespace
   (``kubectl auth can-i --list``, one SelfSubjectRulesReview per namespace of
   a fully paginated namespace list; incomplete/unreadable evaluation fails
   closed) - override only with ``--allow-writable-source-credentials``
   (config: JSON ``true`` only), checks the mirror binary and that its
   ``--help`` advertises every flag this harness will pass, checks state-dir /
   target-WAL free space, and requires a loopback status bind. When every
   check passes it pins the (source, target) cluster identities - normalized
   endpoint + anchor Namespace uids - in ``<state-dir>/cluster-identity.json``.
2. ``render-unit`` - prints (or writes) a hardened systemd unit whose
   ``ExecStart=`` is ``shadow_soak.py start-verified ...``: on EVERY start and
   automatic restart it re-runs the preflight cluster gate with the unit's
   effective arguments, requires the live identities to equal the pin, and
   only then ``execv``s ``rk-shadow-mirror mirror ...`` (exactly the CLI flags
   the binary parses; exit 2 = ``RestartPreventExitStatus`` on an identity
   mismatch or any definite safety verdict such as a same-cluster target,
   exit 1 = retried only when a probe could not be evaluated). Plus an
   optional oneshot health service + timer that runs ``check-health``
   periodically. It never installs or starts anything.
3. ``check-health`` - one soak sample: scrapes the mirror ``/readyz`` and
   ``/metrics`` (``--status-addr``), the target ``/readyz``, ``/version`` and
   ``/metrics`` (through ``kubectl get --raw``), the mirror RSS / FD count
   (``/proc``), the target WAL size (MUST be measurable) and statvfs free
   space, both cluster identities (checked against the pin), an active unit
   with a real ``MainPID``, optionally runs read-only
   ``rk-shadow-mirror verify --json`` for drift (persistent = same
   ``gvr/namespace/name`` in BOTH of two complete passes, whatever the
   difference kind; a failed second pass is a violation, never a verdict),
   evaluates the SLOs, appends one JSONL record to the soak ledger - also when
   a probe fails or crashes - and exits 1 on any violation (that exit status
   is the alert rule: wire it to ``OnFailure=`` or any pager).
4. ``soak-report`` - folds the ledger into a sign-off JSON: uptime %, the
   continuous healthy streak versus the 30-day target (reset whenever the
   source or target identity changes), max drift / lag, error delta,
   restarts, RSS / WAL growth; samples dated beyond ``max_clock_skew_secs``
   in the future FAIL it, and only samples bound to complete identities
   (endpoint AND anchor uids) count. Exit 0 PASS, 1 FAIL, 3 IN_PROGRESS.
5. ``rollback`` - stops the mirror unit (never touches the source cluster:
   it does not even accept a source kubeconfig), proves zero active writers
   (unit inactive, no non-``verify`` mirror process with full ``/proc``
   visibility, status port closed, every target collection LIST answered
   with HTTP 200 exactly, complete, and with unchanged items AND collection
   ``resourceVersion`` over a quiet window), and preserves a
   forensic bundle (ledger, last scrape, journal, target WAL copy, sha256
   manifest) under ``<state-dir>/forensics/``.

Safety invariants (enforced in code, covered by ``test_unit.py`` and by
``mutation_check.py``; none rely on ``assert`` so ``python -O`` keeps them):

* every ``kubectl`` call goes through :class:`ReadOnlyKubectl`, which only
  admits ``get --raw <path>``, ``config view``, ``auth can-i`` and
  ``version`` - this harness cannot write to either cluster;
* ``rollback`` never receives a source kubeconfig;
* the rendered unit never runs as root, only binds loopback, and never starts
  the mirror without ``start-verified`` re-checking clusters and credentials;
* config switches are honoured only as JSON booleans (``"false"`` is refused),
  integer SLOs only as JSON integers, and no NaN/Infinity/``1e999`` reaches an
  SLO, a duration flag, a ledger field or a scraped metric;
* every ``kubectl get --raw`` must be observed (``-v=6``) as HTTP ``200``;
* a WAL directory that cannot be fully traversed is not a size measurement.

Exit codes: 0 ok / PASS, 1 check or SLO failure, 2 usage or config error,
3 soak still IN_PROGRESS (``soak-report`` only).
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as _dt
import errno
import fcntl
import hashlib
import ipaddress
import json
import math
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Iterable, Optional

TOOL_NAME = "rk-shadow-soak"
#: Kept out of `__doc__`, which `python -OO` strips.
DESCRIPTION = "30-day K3s -> RustKube shadow soak harness for rk-shadow-mirror"
LEDGER_SCHEMA = "rk-shadow-soak.ledger/v1"
REPORT_SCHEMA = "rk-shadow-soak.report/v1"
ROLLBACK_SCHEMA = "rk-shadow-soak.rollback/v1"
PREFLIGHT_SCHEMA = "rk-shadow-soak.preflight/v1"
IDENTITY_SCHEMA = "rk-shadow-soak.identity/v1"
#: `<state-dir>/<IDENTITY_PIN_FILE>`: the (source, target) cluster identity a
#: successful `preflight` pins. `start-verified` refuses to exec the mirror and
#: `check-health` marks every sample unhealthy unless the live identities equal it.
IDENTITY_PIN_FILE = "cluster-identity.json"

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2
EXIT_IN_PROGRESS = 3

# ---------------------------------------------------------------------------
# `rk-shadow-mirror` contract (crates/rk-shadow-mirror/src/cli.rs + metrics.rs
# at commit 15eeb060, "R23"). `test_unit.py` re-derives these from the crate
# sources whenever they are present in the checkout.
# ---------------------------------------------------------------------------

MIRROR_CONTRACT_COMMIT = "15eeb060"
#: Leading positional subcommands `parse_args` accepts.
MIRROR_SUBCOMMANDS = ("mirror", "run", "verify")
#: Flags that take a value (`--flag <v>` or `--flag=<v>`).
MIRROR_VALUE_FLAGS = (
    "--source-kubeconfig",
    "--target-kubeconfig",
    "--source-context",
    "--target-context",
    "--exclude-gvr",
    "--include-gvr",
    "--status-addr",
    "--max-concurrency",
    "--list-page-size",
    "--reconcile-interval-secs",
)
#: Boolean switches (`--exclusive-passive-target` also takes `=true|false`).
MIRROR_SWITCH_FLAGS = ("--once", "--verify", "--json", "--exclusive-passive-target", "--help")
MIRROR_ALL_FLAGS = MIRROR_VALUE_FLAGS + MIRROR_SWITCH_FLAGS
#: Mirror defaults (engine.rs `DEFAULT_*`, cli.rs USAGE).
MIRROR_DEFAULT_MAX_CONCURRENCY = 16
MIRROR_DEFAULT_LIST_PAGE_SIZE = 500
MIRROR_DEFAULT_RECONCILE_SECS = 300
#: `rk_shadow_mirror_*` counters from `MirrorMetrics::encode_prometheus`.
MIRROR_COUNTERS = (
    "rk_shadow_mirror_creates_total",
    "rk_shadow_mirror_updates_total",
    "rk_shadow_mirror_deletes_total",
    "rk_shadow_mirror_status_updates_total",
    "rk_shadow_mirror_relists_total",
    "rk_shadow_mirror_orphan_prunes_total",
    "rk_shadow_mirror_errors_total",
    "rk_shadow_mirror_source_gets_total",
    "rk_shadow_mirror_bookmarks_total",
    "rk_shadow_mirror_owner_repairs_total",
    "rk_shadow_mirror_held_retries_total",
)
#: `rk_shadow_mirror_*` gauges from `MirrorMetrics::encode_prometheus`.
MIRROR_GAUGES = (
    "rk_shadow_mirror_crds_mirrored",
    "rk_shadow_mirror_synced_gvrs",
    "rk_shadow_mirror_active_watchers",
    "rk_shadow_mirror_pending_gvrs",
    "rk_shadow_mirror_held_objects",
    "rk_shadow_mirror_unhealthy_watchers",
    "rk_shadow_mirror_bootstrap_complete",
)
#: Counters whose movement proves the source watch/relist loop is alive.
PROGRESS_COUNTERS = ("rk_shadow_mirror_source_gets_total", "rk_shadow_mirror_bookmarks_total")
#: `/readyz` is 200 iff bootstrap complete and these three gauges are 0
#: (`MirrorMetrics::is_ready`).
READINESS_ZERO_GAUGES = (
    "rk_shadow_mirror_pending_gvrs",
    "rk_shadow_mirror_held_objects",
    "rk_shadow_mirror_unhealthy_watchers",
)
#: engine.rs `IDENTITY_ANCHOR_NAMESPACES` (`ensure_distinct_clusters`).
IDENTITY_ANCHOR_NAMESPACES = ("kube-system", "default", "kube-public")
#: rk-apiserver discovery.rs `/version` identity of a RustKube server.
RUSTKUBE_IDENTITY = {"compiler": "rustc", "gitCommit": "rustkube"}
#: RustKube target storage metrics (rk-metrics k8s.rs).
TARGET_STORAGE_METRICS = (
    "apiserver_storage_db_total_size_in_bytes",
    "apiserver_storage_size_bytes",
    "apiserver_storage_objects",
)
#: `verify --json` diff kinds (verify.rs `ObjectDiffKind`) meaning a group or
#: GVR could not be compared at all (incomplete coverage, never "zero drift").
VERIFY_INCOMPLETE_DIFF_KINDS = frozenset((
    "target_gvr_unavailable",
    "source_discovery_failed",
))

#: Mutating verbs the SOURCE credentials must be denied cluster-wide on
#: `*.*` (`kubectl auth can-i <verb> '*.*' --all-namespaces`). This is only
#: the coarse first layer: :func:`effective_source_grants` then inspects every
#: effective rule in every namespace (`kubectl auth can-i --list`).
SOURCE_FORBIDDEN_VERBS = ("create", "update", "patch", "delete", "deletecollection",
                          "impersonate", "bind", "escalate", "*")
#: Verbs the mirror needs on the source.
SOURCE_REQUIRED_VERBS = ("get", "list", "watch")
#: Resources the source credentials must be able to get/list/watch (checked
#: one SelfSubjectAccessReview each). NOT `*.*`: a `*` resource rule also
#: grants every subresource, including the dangerous ones below, so a
#: read-only identity has to enumerate its resources explicitly.
SOURCE_REQUIRED_READ_RESOURCES = (
    "namespaces",
    "configmaps",
    "services",
    "pods",
    "deployments.apps",
    "customresourcedefinitions.apiextensions.k8s.io",
)
#: ``(apiGroup, resource, subresource)`` whose READ verbs are not read-only:
#: `get nodes/proxy` reaches the kubelet API (exec/run/attach on every pod of
#: the node - Kubernetes RBAC good practices, "Access to proxy subresource of
#: Nodes"), the pod/service proxies reach workloads, `get` on
#: pods/exec|attach|portforward upgrades to a websocket stream, and
#: serviceaccounts/token / pods/ephemeralcontainers mint credentials or
#: inject containers. A rule covering one - literally, through a `*`
#: resource, `*/<sub>`, `<res>/*` or a `*` API group - fails the read-only
#: gate whatever its verbs.
SOURCE_DANGEROUS_SUBRESOURCES = (
    ("", "nodes", "proxy"),
    ("", "pods", "proxy"),
    ("", "services", "proxy"),
    ("", "pods", "exec"),
    ("", "pods", "attach"),
    ("", "pods", "portforward"),
    ("", "serviceaccounts", "token"),
    ("", "pods", "ephemeralcontainers"),
)
#: Verbs probed per dangerous subresource with one SelfSubjectAccessReview
#: each (`kubectl auth can-i <verb> <res> --subresource=<sub>`): an
#: authoritative second layer for authorizers that cannot list rules.
SOURCE_DANGEROUS_PROBE_VERBS = ("get", "create")
#: The ONLY resource verbs an effective source rule may grant (allowlist:
#: anything else - create/update/patch/delete/deletecollection/impersonate/
#: bind/escalate/approve/sign/use/`*`/... - makes the credentials writable).
SOURCE_READ_VERBS = frozenset(SOURCE_REQUIRED_VERBS)
#: Non-resource URL verbs a read-only identity may hold (HTTP GET/HEAD).
SOURCE_NONRESOURCE_READ_VERBS = frozenset(("get", "head"))
#: Evaluation-only review resources every authenticated user may `create`
#: (`system:basic-user`); they are evaluated and never persisted.
SELF_REVIEW_RESOURCES = frozenset((
    "selfsubjectaccessreviews.authorization.k8s.io",
    "selfsubjectrulesreviews.authorization.k8s.io",
    "selfsubjectreviews.authentication.k8s.io",
))
#: `kubectl auth can-i --list` header (rbac SelfSubjectRulesReview table).
CAN_I_LIST_HEADER = ["Resources", "Non-Resource", "URLs", "Resource", "Names", "Verbs"]
#: `/proc/<pid>` read errors that only mean "that process just exited".
VANISHED_PID_ERRNOS = frozenset((errno.ENOENT, errno.ESRCH, errno.ENOTDIR))

#: Namespace enumeration is paginated (`?limit=`) and follows
#: `metadata.continue` up to this many pages; a repeated token, a malformed
#: token or more pages fail closed (never "every namespace reviewed").
LIST_PAGE_LIMIT = 500
LIST_MAX_PAGES = 1000
#: kubectl verbosity whose stderr carries the HTTP response status line
#: (`round_trippers.go`): `get --raw` exits 0 on ANY 2xx, so the harness
#: parses the status itself and accepts exactly 200.
KUBECTL_STATUS_VERBOSITY = "-v=6"

#: Target object collections fingerprinted to prove zero active writers.
DEFAULT_QUIESCE_PATHS = (
    "/api/v1/namespaces",
    "/api/v1/configmaps",
    "/api/v1/services",
    "/api/v1/pods",
    "/apis/apps/v1/deployments",
    "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
)

PLACEHOLDER_MARK = "REPLACE_ME"
GIB = 1024 ** 3
MIB = 1024 ** 2

#: 30-day soak SLOs. Override per key with config `"slo": {...}` or
#: `--slo key=value`. Every snapshot that violates one is UNHEALTHY and
#: resets the continuous-healthy streak `soak-report` measures.
DEFAULT_SLO: dict[str, Any] = {
    # sign-off
    "soak_target_days": 30.0,
    "max_snapshot_gap_secs": 900.0,
    "drift_verify_max_interval_secs": 86400.0,
    # readiness / lag (mirror gauges)
    "max_unhealthy_watchers": 0,
    "max_pending_gvrs": 0,
    "max_held_objects": 0,
    "min_active_watchers": 1,
    "max_watch_stall_secs": 1800.0,
    # drift (`rk-shadow-mirror verify --json`)
    "max_persistent_drift_objects": 0,
    "verify_retry_secs": 60.0,
    "verify_timeout_secs": 1800.0,
    # errors / restarts
    "max_errors_per_hour": 30.0,
    "error_burst_allowance": 5,
    "max_restarts": 0,
    # memory / FDs (mirror process)
    "require_rss_probe": True,
    "max_rss_bytes": 2 * GIB,
    "rss_growth_max_ratio": 0.5,
    "rss_growth_min_bytes": 128 * MIB,
    "rss_baseline_samples": 12,
    "max_open_fds": 16384,
    # storage (a WAL size MUST be measurable: `target_wal_dir` or the target's
    # `apiserver_storage_db_total_size_in_bytes`; free space is statvfs-checked
    # on the WAL dir and on the state dir, in bytes AND percent of the fs)
    "require_wal_probe": True,
    "max_wal_bytes": 32 * GIB,
    "min_wal_free_bytes": 5 * GIB,
    "min_wal_free_pct": 5.0,
    "min_state_free_bytes": 1 * GIB,
    "min_state_free_pct": 2.0,
    # ledger timestamps may lead `soak-report`'s clock by at most this much
    "max_clock_skew_secs": 60.0,
}

# ---------------------------------------------------------------------------
# Errors and environment seam (everything external is injectable for tests).
# ---------------------------------------------------------------------------


class SoakError(Exception):
    """A configuration or safety refusal (exit 2 unless stated otherwise)."""

    def __init__(self, message: str, code: int = EXIT_USAGE) -> None:
        super().__init__(message)
        self.code = code


def _default_run(argv: list[str], timeout: float) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(  # noqa: S603 - argv list, never a shell
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        return 127, "", str(exc)
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout}s"
    return proc.returncode, proc.stdout, proc.stderr


def _default_http_get(url: str, timeout: float, accept: str = "") -> tuple[Optional[int], str]:
    """Plain GET; returns (status, body) or (None, error) when unreachable."""
    req = urllib.request.Request(url, method="GET")
    if accept:
        req.add_header("Accept", accept)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return resp.status, resp.read(4 * MIB).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(4 * MIB).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return None, str(exc)


def _default_tcp_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


@dataclasses.dataclass
class Env:
    """Side-effect seam. Tests replace members with fakes."""

    run: Callable[[list[str], float], tuple[int, str, str]] = _default_run
    http_get: Callable[..., tuple[Optional[int], str]] = _default_http_get
    tcp_open: Callable[[str, int, float], bool] = _default_tcp_open
    now: Callable[[], float] = time.time
    sleep: Callable[[float], None] = time.sleep
    proc_root: str = "/proc"
    disk_usage: Callable[[str], Any] = shutil.disk_usage
    execv: Callable[[str, list[str]], Any] = os.execv
    kill: Optional[Callable[[int, int], Any]] = None
    stdout: Any = None
    stderr: Any = None

    def out(self, text: str) -> None:
        (self.stdout or sys.stdout).write(text)

    def exec_replace(self, path: str, argv: list[str]) -> None:
        """`execv` after flushing buffered output (the journal must see the
        verification verdict that authorised this exec)."""
        for stream in (self.stdout or sys.stdout, self.stderr or sys.stderr):
            try:
                stream.flush()
            except (OSError, ValueError):
                pass
        self.execv(path, argv)

    def log(self, text: str) -> None:
        (self.stderr or sys.stderr).write(f"[{TOOL_NAME}] {text}\n")


# ---------------------------------------------------------------------------
# Read-only kubectl (the ONLY way this harness talks to a cluster).
# ---------------------------------------------------------------------------


class ReadOnlyKubectl:
    """`kubectl` restricted to non-mutating verbs.

    Allowed: ``get --raw <absolute path>`` (HTTP GET), ``config view``
    (credentials redacted - ``--raw`` is refused), ``auth can-i`` (a
    SelfSubjectAccessReview, or with ``--list`` a SelfSubjectRulesReview:
    evaluated, never persisted) and ``version``.
    Anything else raises :class:`SoakError` before a process is spawned.
    """

    def __init__(self, env: Env, kubectl: str, kubeconfig: str, context: Optional[str] = None,
                 timeout: float = 30.0) -> None:
        self.env = env
        self.kubectl = kubectl
        self.kubeconfig = kubeconfig
        self.context = context
        self.timeout = timeout

    @staticmethod
    def check_allowed(args: list[str]) -> None:
        if not args:
            raise SoakError("refusing empty kubectl invocation")
        head = args[0]
        if head == "get":
            if len(args) != 3 or args[1] != "--raw" or not args[2].startswith("/"):
                raise SoakError(f"refusing kubectl {args!r}: only `get --raw /<path>` is allowed")
            if "watch=" in args[2]:
                raise SoakError("refusing kubectl watch request")
            return
        if head == "config" and len(args) >= 2 and args[1] == "view":
            if "--raw" in args or any(a.startswith("--flatten") for a in args):
                raise SoakError("refusing `kubectl config view --raw/--flatten` (would expose credentials)")
            return
        if head == "auth" and len(args) >= 2 and args[1] == "can-i":
            return
        if head == "version":
            return
        raise SoakError(f"refusing non-read-only kubectl invocation {args!r}")

    def argv(self, args: list[str], status_log: bool = False) -> list[str]:
        self.check_allowed(args)
        base = [self.kubectl, f"--kubeconfig={self.kubeconfig}"]
        if self.context:
            base.append(f"--context={self.context}")
        base.append(f"--request-timeout={int(self.timeout)}s")
        if status_log:
            base.append(KUBECTL_STATUS_VERBOSITY)
        return base + list(args)

    def run(self, args: list[str], timeout: Optional[float] = None, status_log: bool = False) -> tuple[int, str, str]:
        return self.env.run(self.argv(args, status_log), timeout or self.timeout + 5)

    def get_raw(self, path: str) -> tuple[bool, str]:
        """HTTP GET through `kubectl get --raw`, successful ONLY when every
        observed HTTP response for `path` is exactly ``200``.

        kubectl exits 0 for every 2xx and silently follows 3xx redirects, so
        every response status is read in sequence from kubectl's ``-v=6``
        round-tripper log; any redirect (3xx), non-200 status or missing
        status line fails closed."""
        rc, out, err = self.run(["get", "--raw", path], status_log=True)
        statuses = kubectl_response_statuses(err, path)
        detail = strip_klog(err)
        if rc != 0:
            last = statuses[-1] if statuses else None
            return False, detail or out or f"kubectl exited {rc} (HTTP {last if last is not None else '?'})"
        if not statuses:
            return False, (f"GET {path}: no HTTP response status in kubectl {KUBECTL_STATUS_VERBOSITY} output; "
                           "refusing an unverified response")
        bad = [s for s in statuses if s != 200]
        if bad:
            if any(300 <= s < 400 for s in bad):
                return False, f"GET {path}: refusing redirected HTTP response sequence {statuses}"
            return False, f"GET {path}: HTTP status sequence {statuses} contains non-200 ({bad})"
        return True, out

    def get_raw_json(self, path: str) -> tuple[bool, Any]:
        ok, body = self.get_raw(path)
        if not ok:
            return False, body
        try:
            return True, json.loads(body)
        except (json.JSONDecodeError, ValueError) as exc:
            return False, f"invalid JSON from {path}: {exc}"

    def server_url(self) -> tuple[bool, str]:
        rc, out, err = self.run(["config", "view", "--minify", "-o", "json"])
        if rc != 0:
            return False, err or out
        try:
            cfg = json.loads(out)
            clusters = cfg.get("clusters") or []
            server = clusters[0]["cluster"]["server"]
        except (json.JSONDecodeError, LookupError, TypeError) as exc:
            return False, f"cannot read server URL from kubeconfig: {exc}"
        return True, str(server)

    def can_i(self, verb: str, resource: str = "*.*", subresource: str = "") -> tuple[Optional[bool], str]:
        args = ["auth", "can-i", verb, resource, "--all-namespaces"]
        if subresource:
            args.append(f"--subresource={subresource}")
        rc, out, err = self.run(args)
        answer = (out or "").strip().splitlines()[:1]
        word = answer[0].strip().lower() if answer else ""
        if word == "yes":
            return True, word
        if word == "no":
            return False, word
        return None, (err or out).strip()

    def can_i_list(self, namespace: str) -> tuple[int, str, str]:
        """`kubectl auth can-i --list --namespace=<ns>`: one
        SelfSubjectRulesReview (evaluated, never persisted) = every effective
        rule (cluster-wide bindings AND that namespace's RoleBindings)."""
        return self.run(["auth", "can-i", "--list", f"--namespace={namespace}"])


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------

#: kubectl >= 1.30 structured round-tripper log:
#: `"Response" verb="GET" url="https://h:6443/version?timeout=30s" status="200 OK" milliseconds=3`
_KLOG_RESPONSE_STRUCTURED = re.compile(
    r'"Response"\s+verb="GET"\s+url="((?:[^"\\]|\\.)*)"\s+status="(\d{3})(?:\s[^"]*)?"')
#: older kubectl: `GET https://h:6443/version?timeout=30s 200 OK in 3 milliseconds`
_KLOG_RESPONSE_LEGACY = re.compile(r"\]\s+GET\s+(\S+)\s+(\d{3})(?:\s+[A-Za-z][^\n]*?)?\s+in\s+\d+\s+milliseconds")
_KLOG_LINE = re.compile(r"^[IWEF]\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+\s+\d+\s+\S+:\d+\]")


def kubectl_response_statuses(stderr: str, path: str) -> list[int]:
    """Every HTTP status observed in sequence for GET `path` in kubectl's
    ``-v=6`` stderr (either log format). The logged URL carries the server
    prefix and `?timeout=`; its path must end with the requested path and
    every requested query parameter must be present."""
    want = urllib.parse.urlsplit(path)
    want_q = urllib.parse.parse_qs(want.query, keep_blank_values=True)
    statuses: list[int] = []
    for line in (stderr or "").splitlines():
        m = _KLOG_RESPONSE_STRUCTURED.search(line) or _KLOG_RESPONSE_LEGACY.search(line)
        if not m:
            continue
        url = m.group(1).replace('\\"', '"').replace("\\\\", "\\")
        got = urllib.parse.urlsplit(url)
        if not got.path.endswith(want.path):
            continue
        got_q = urllib.parse.parse_qs(got.query, keep_blank_values=True)
        if any(got_q.get(k) != v for k, v in want_q.items()):
            continue
        statuses.append(int(m.group(2)))
    return statuses


def strip_klog(stderr: str) -> str:
    """kubectl stderr without its ``-v`` klog lines (the real error text)."""
    return "\n".join(line for line in (stderr or "").splitlines() if not _KLOG_LINE.match(line)).strip()


def is_finite_number(value: Any) -> bool:
    """A real JSON number representable as a finite IEEE-754 float: int/float,
    never bool, never NaN/+-Inf, never an int overflowing float."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def is_valid_timestamp(value: Any) -> bool:
    """A finite JSON number representable as a UTC ISO-8601 timestamp."""
    if not is_finite_number(value):
        return False
    try:
        iso(float(value))
    except (OverflowError, OSError, ValueError):
        return False
    return True


def non_negative_finite_float(raw: str) -> float:
    """argparse `type=` for seconds/timeouts: rejects `nan`, `inf`, negatives."""
    try:
        value = float(raw)
    except (ValueError, OverflowError):
        raise argparse.ArgumentTypeError(f"invalid number {raw!r}") from None
    if not math.isfinite(value) or value < 0:
        raise argparse.ArgumentTypeError(f"{raw!r} must be a finite number >= 0")
    return value


def normalize_endpoint(raw: str) -> str:
    """Python twin of engine.rs `normalize_endpoint` (loopback collapses,
    default ports made explicit, trailing slash dropped)."""
    trimmed = raw.strip()
    try:
        parsed = urllib.parse.urlsplit(trimmed if "://" in trimmed else f"https://{trimmed}")
        port = parsed.port
    except ValueError:
        return trimmed.rstrip("/").lower()
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "").strip("[]").lower()
    if host == "localhost" or host == "::1" or host.startswith("127."):
        host = "loopback"
    if port is None:
        port = 80 if scheme == "http" else 443
    path = parsed.path.rstrip("/")
    return f"{scheme}://{host}:{port}{path}"


_PROM_LINE = re.compile(
    r"^(?P<name>[a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(?P<labels>[^}]*)\})?\s+(?P<value>\S+)(?:\s+\S+)?$"
)
_PROM_LABEL = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"')


@dataclasses.dataclass
class PromText:
    samples: dict[str, list[tuple[dict[str, str], float]]]
    types: dict[str, str]
    bad_lines: int

    def value(self, name: str) -> Optional[float]:
        """Unlabelled sample, or the sum over all label sets."""
        rows = self.samples.get(name)
        if not rows:
            return None
        return float(sum(v for _, v in rows))


def parse_prometheus(text: str) -> PromText:
    """Prometheus 0.0.4 text exposition parser (counters/gauges only)."""
    samples: dict[str, list[tuple[dict[str, str], float]]] = {}
    types: dict[str, str] = {}
    bad = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            parts = line.split(None, 3)
            if len(parts) >= 4 and parts[1] == "TYPE":
                types[parts[2]] = parts[3].strip()
            continue
        m = _PROM_LINE.match(line)
        if not m:
            bad += 1
            continue
        try:
            value = float(m.group("value"))
        except (ValueError, OverflowError):
            bad += 1
            continue
        labels = dict(_PROM_LABEL.findall(m.group("labels") or ""))
        samples.setdefault(m.group("name"), []).append((labels, value))
    return PromText(samples, types, bad)


def mirror_metrics(prom: PromText) -> tuple[dict[str, float], list[str]]:
    """Extracts every `rk_shadow_mirror_*` metric; returns (values, contract problems)."""
    values: dict[str, float] = {}
    problems: list[str] = []
    for name, kind in [(n, "counter") for n in MIRROR_COUNTERS] + [(n, "gauge") for n in MIRROR_GAUGES]:
        v = prom.value(name)
        if v is None:
            problems.append(f"missing {name}")
            continue
        if not math.isfinite(v) or v < 0:
            # NaN compares False against every SLO bound: never let it through.
            problems.append(f"{name} has non-finite or negative value {v!r}")
            continue
        declared = prom.types.get(name)
        if declared is not None and declared != kind:
            problems.append(f"{name} has TYPE {declared}, expected {kind}")
        values[name] = v
    return values, problems


def parse_usage_flags(usage: str) -> set[str]:
    """Flags advertised in the `Options:` block of `rk-shadow-mirror --help`."""
    flags: set[str] = set()
    for line in usage.splitlines():
        m = re.match(r"^\s{2}(?:-h,\s+)?(--[a-z0-9][a-z0-9-]*)", line)
        if m:
            flags.add(m.group(1))
    return flags


def median(values: list[float]) -> float:
    s = sorted(values)
    n = len(s)
    if n == 0:
        return 0.0
    mid = n // 2
    return float(s[mid]) if n % 2 else (s[mid - 1] + s[mid]) / 2.0


def iso(ts: float) -> str:
    return _dt.datetime.fromtimestamp(ts, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_loopback_hostport(addr: str) -> bool:
    host, _, port = addr.rpartition(":")
    host = host.strip("[]")
    if not port.isdigit() or not (0 < int(port) < 65536):
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def url_hostport(url: str) -> tuple[str, int]:
    p = urllib.parse.urlsplit(url)
    return p.hostname or "", p.port or (80 if p.scheme == "http" else 443)


def parse_can_i_list(text: str) -> tuple[Optional[list[tuple[str, list[str], list[str], list[str]]]], str]:
    """Parses the `kubectl auth can-i --list` table into
    ``(resource, non_resource_urls, resource_names, verbs)`` rows.

    Fail-closed: a missing/unknown header or ANY row that is not exactly
    ``<resource?> [urls] [names] [verbs]`` makes the whole table unreadable
    (``(None, reason)``) - never "no rules"."""
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines or lines[0].split() != CAN_I_LIST_HEADER:
        return None, f"unexpected `auth can-i --list` header: {lines[0][:120] if lines else '<empty>'!r}"
    rows = []
    for line in lines[1:]:
        m = re.fullmatch(r"\s*([^\s\[\]]*)\s*\[([^\[\]]*)\]\s+\[([^\[\]]*)\]\s+\[([^\[\]]*)\]\s*", line)
        if not m:
            return None, f"unparseable `auth can-i --list` row {line[:160]!r}"
        resource, urls, names, verbs = m.group(1), m.group(2).split(), m.group(3).split(), m.group(4).split()
        if not verbs or (not resource and not urls):
            return None, f"`auth can-i --list` row without verbs or subject {line[:160]!r}"
        rows.append((resource, urls, names, verbs))
    return rows, ""


def split_rule_resource(column: str) -> tuple[str, str, str]:
    """`kubectl auth can-i --list` "Resources" cell -> ``(resource, group,
    subresource)``. kubectl prints `describe.CombineResourceGroup`:
    ``<resource>[.<group>][/<subresource>]`` (e.g. `nodes/proxy`, `*.*`,
    `pods.*/exec`, `deployments.apps/scale`, `*/proxy`)."""
    base, _, sub = column.partition("/")
    resource, _, group = base.partition(".")
    return resource, group, sub


def dangerous_coverage(column: str) -> list[str]:
    """The :data:`SOURCE_DANGEROUS_SUBRESOURCES` one rule's resource cell
    grants. RBAC `ResourceMatches`: `*` matches every resource AND
    subresource, `*/<sub>` matches `<sub>` of every resource; a `*` API
    group matches every group. `<res>/*` and `*/*` are not RBAC wildcards
    but are treated as covering (fail-closed)."""
    resource, group, sub = split_rule_resource(column)
    hits = []
    for d_group, d_res, d_sub in SOURCE_DANGEROUS_SUBRESOURCES:
        if group not in ("*", d_group):
            continue
        if (resource == "*" and sub in ("", "*")) or (sub == d_sub and resource in ("*", d_res)) \
                or (resource == d_res and sub == "*"):
            hits.append(f"{d_res}/{d_sub}")
    return hits


def disallowed_verbs(resource: str, urls: list[str], verbs: Iterable[str]) -> set[str]:
    """Verbs of one effective rule that a read-only source identity must not
    hold (allowlist: get/list/watch on resources, get/head on URLs, plus
    `create` on the evaluation-only self-review resources). A rule whose
    resource covers a dangerous subresource (`nodes/proxy`, `pods/exec`,
    ... - also through `*`) is disallowed with EVERY verb it grants: there
    `get` alone is a remote-exec/kubelet grant."""
    vs = set(verbs)
    if resource:
        if dangerous_coverage(resource):
            return vs
        bad = vs - SOURCE_READ_VERBS
        if resource in SELF_REVIEW_RESOURCES:
            bad.discard("create")
        return bad
    return vs - SOURCE_NONRESOURCE_READ_VERBS


def _is_not_found(detail: Any) -> bool:
    return isinstance(detail, str) and ("NotFound" in detail or "the server could not find" in detail)


def cluster_identity(kc: ReadOnlyKubectl) -> tuple[Optional[dict[str, Any]], str]:
    """Stable identity of the cluster a kubeconfig reaches: the normalized API
    endpoint plus the uids of the anchor Namespaces (`kube-system`,
    `default`, `kube-public` - the same anchors `rk-shadow-mirror` uses). A
    rebuilt or different cluster gets new uids even behind the same URL.
    ``(None, reason)`` when it cannot be established."""
    ok, url = kc.server_url()
    if not ok:
        return None, f"server URL unreadable: {url}"
    anchors: dict[str, str] = {}
    for ns in IDENTITY_ANCHOR_NAMESPACES:
        ok, doc = kc.get_raw_json(f"/api/v1/namespaces/{ns}")
        if not ok:
            if _is_not_found(doc):
                continue
            return None, f"anchor Namespace {ns!r} unreadable: {str(doc)[:200]}"
        uid = (doc.get("metadata") or {}).get("uid") if isinstance(doc, dict) else None
        if not isinstance(uid, str) or not uid:
            return None, f"anchor Namespace {ns!r} has no metadata.uid"
        anchors[ns] = uid
    if not anchors:
        return None, f"none of the anchor Namespaces {list(IDENTITY_ANCHOR_NAMESPACES)} exists"
    ident = {"endpoint": normalize_endpoint(url), "anchor_uids": anchors}
    if not valid_cluster_identity(ident):
        return None, f"incomplete cluster identity {ident!r}"
    return ident, ""


_IDENTITY_ENDPOINT = re.compile(r"^https?://[^/\s]+:[0-9]{1,5}(?:/\S*)?$")


def valid_cluster_identity(side: Any) -> bool:
    """One side of an identity pair as :func:`cluster_identity` builds it:
    exactly ``{"endpoint": <normalized URL>, "anchor_uids": {<anchor ns>:
    <uid>, ...}}`` with at least one anchor, only known anchor Namespaces and
    non-empty string uids. An endpoint alone proves nothing (a rebuilt
    cluster keeps its URL), so a side without anchor uids is NOT an identity."""
    if not isinstance(side, dict) or set(side) != {"endpoint", "anchor_uids"}:
        return False
    endpoint, anchors = side.get("endpoint"), side.get("anchor_uids")
    if not isinstance(endpoint, str) or not _IDENTITY_ENDPOINT.match(endpoint):
        return False
    if not isinstance(anchors, dict) or not anchors:
        return False
    return all(ns in IDENTITY_ANCHOR_NAMESPACES and isinstance(uid, str) and uid.strip() == uid and uid
               for ns, uid in anchors.items())


def identity_key(ident: Any) -> Optional[str]:
    """Canonical string of a ``{"source": .., "target": ..}`` identity pair, or
    None unless BOTH sides are complete identities (:func:`valid_cluster_identity`)."""
    if not isinstance(ident, dict):
        return None
    src, tgt = ident.get("source"), ident.get("target")
    if not valid_cluster_identity(src) or not valid_cluster_identity(tgt):
        return None
    return json.dumps({"source": src, "target": tgt}, sort_keys=True, separators=(",", ":"))


def identity_pin_path(state_dir: Optional[str]) -> Optional[str]:
    return os.path.join(state_dir, IDENTITY_PIN_FILE) if state_dir else None


def read_identity_pin(state_dir: Optional[str]) -> tuple[Optional[dict[str, Any]], str]:
    path = identity_pin_path(state_dir)
    if path is None:
        return None, "no --state-dir: cannot locate the cluster identity pin"
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except FileNotFoundError:
        return None, f"{path} missing: run `preflight` to pin the source/target cluster identities"
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return None, f"{path} unreadable: {exc}"
    if not isinstance(doc, dict) or doc.get("schema") != IDENTITY_SCHEMA or identity_key(doc) is None:
        return None, f"{path} is not a valid {IDENTITY_SCHEMA} pin"
    return doc, ""


def write_identity_pin(state_dir: str, ident: dict[str, Any], now: float) -> str:
    path = identity_pin_path(state_dir)
    if path is None or identity_key(ident) is None:
        raise SoakError("internal: refusing to pin an incomplete cluster identity")
    doc = {"schema": IDENTITY_SCHEMA, "pinned_at": iso(now), "source": ident["source"], "target": ident["target"]}
    _write_new_or_replace(path, json.dumps(doc, indent=2, sort_keys=True) + "\n")
    return path


def _parse_uint(raw: Any) -> Optional[int]:
    """ASCII-decimal non-negative integer or None (`str.isdigit` also admits
    e.g. superscripts that `int()` rejects)."""
    if isinstance(raw, str) and re.fullmatch(r"[0-9]{1,19}", raw):
        return int(raw)
    return None


def merge_slo(base: dict[str, Any], overrides: Optional[dict[str, Any]], kv: Iterable[str] = ()) -> dict[str, Any]:
    slo = dict(base)
    for key, value in (overrides or {}).items():
        if key not in base:
            raise SoakError(f"unknown SLO key {key!r}")
        slo[key] = value
    for item in kv:
        key, sep, raw = item.partition("=")
        if not sep or key not in base:
            raise SoakError(f"invalid --slo {item!r} (expected known_key=value)")
        try:
            slo[key] = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            raise SoakError(f"invalid --slo value for {key!r}: {raw!r}") from None
    for key, value in slo.items():
        expected = type(base[key])
        if expected is bool:
            ok = isinstance(value, bool)
        elif expected is int:
            # Counts/bytes: a finite JSON integer only (`1.5`, `true`, `1e999`, `10**309` refused).
            ok = isinstance(value, int) and is_finite_number(value) and value >= 0
        else:
            # Seconds/ratios: a FINITE JSON number (`1e999` decodes to inf and
            # would e.g. disable future-sample rejection; NaN compares False).
            ok = is_finite_number(value) and value >= 0
        if not ok:
            raise SoakError(f"SLO {key!r} must be a non-negative finite {expected.__name__}, got "
                            f"{type(value).__name__} {value!r}")
    return slo


# ---------------------------------------------------------------------------
# Ledger
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Ledger:
    records: list[dict[str, Any]]
    malformed_lines: int
    torn_tail: bool


def _reject_json_constant(name: str) -> Any:
    raise ValueError(f"non-finite JSON constant {name}")


def _finite_json_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON number {text}")
    return value


def _finite_json_int(text: str) -> int:
    value = int(text)
    if not is_finite_number(value):
        raise ValueError(f"unrepresentable JSON integer {text[:40]!r}")
    return value


def strict_json_loads(raw: Any) -> Any:
    """`json.loads` that refuses `NaN`, `Infinity` and overflowing numbers
    such as `1e999` or `10**309` (Python would otherwise decode them to
    nan/inf or later raise OverflowError on float conversion)."""
    return json.loads(
        raw,
        parse_constant=_reject_json_constant,
        parse_float=_finite_json_float,
        parse_int=_finite_json_int,
    )


def read_ledger(path: str) -> Ledger:
    """Tolerant JSONL reader. A final line without `\\n` is a torn append
    (crash mid-write): reported, not fatal. Any other bad line is malformed,
    including any non-finite/overflowing number and a non-numeric/boolean or
    unrepresentable `ts`."""
    if not path or not os.path.exists(path):
        return Ledger([], 0, False)
    with open(path, "rb") as fh:
        data = fh.read()
    lines = data.split(b"\n")
    tail = lines.pop()  # b"" when the file ends with a newline
    records: list[dict[str, Any]] = []
    malformed = 0
    for raw in lines:
        if not raw.strip():
            continue
        try:
            rec = strict_json_loads(raw)
        except (ValueError, OverflowError):  # JSONDecodeError, UnicodeDecodeError, non-finite/overflowing numbers
            malformed += 1
            continue
        if not isinstance(rec, dict) or rec.get("schema") != LEDGER_SCHEMA or not is_valid_timestamp(rec.get("ts")):
            malformed += 1
            continue
        records.append(rec)
    return Ledger(records, malformed, bool(tail.strip()))


def append_ledger(path: str, record: dict[str, Any]) -> None:
    line = (json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        # Repair a torn tail so this record starts on its own line.
        size = os.fstat(fd).st_size
        if size:
            with open(path, "rb") as rf:
                rf.seek(size - 1)
                if rf.read(1) != b"\n":
                    line = b"\n" + line
        os.write(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# Config loading (`--config file.json`: keys are the flag dest names).
# ---------------------------------------------------------------------------


def _config_path(argv: list[str]) -> Optional[str]:
    for i, a in enumerate(argv):
        if a == "--config" and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith("--config="):
            return a.split("=", 1)[1]
    return None


def load_config(path: Optional[str]) -> dict[str, Any]:
    if not path:
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except (OSError, ValueError) as exc:
        raise SoakError(f"cannot load --config {path!r}: {exc}") from None
    if not isinstance(cfg, dict):
        raise SoakError("--config must hold a JSON object")
    return {k.replace("-", "_"): v for k, v in cfg.items() if not k.startswith("_")}


# ---------------------------------------------------------------------------
# Shared option groups
# ---------------------------------------------------------------------------


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", help="JSON config whose keys are these flag names (flags override it)")
    p.add_argument("--kubectl", default="kubectl", help="kubectl binary (read-only use only)")
    p.add_argument("--slo", action="append", default=[], metavar="KEY=VALUE", help="override one SLO")


def _add_target(p: argparse.ArgumentParser, required: bool = True) -> None:
    p.add_argument("--target-kubeconfig", required=False, default=None,
                   help="target RustKube kubeconfig" + (" (required)" if required else ""))
    p.add_argument("--target-context")


def _add_mirror_shape(p: argparse.ArgumentParser) -> None:
    """Options forwarded verbatim to `rk-shadow-mirror` (unit and verify)."""
    p.add_argument("--mirror-bin", default=None, help="absolute path of the rk-shadow-mirror binary")
    p.add_argument("--source-kubeconfig", default=None, help="source K3s kubeconfig (read-only credentials)")
    p.add_argument("--source-context")
    p.add_argument("--exclude-gvr", action="append", default=[], help="forwarded to rk-shadow-mirror")
    p.add_argument("--include-gvr", action="append", default=[], help="forwarded to rk-shadow-mirror")
    p.add_argument("--max-concurrency", type=int, default=MIRROR_DEFAULT_MAX_CONCURRENCY)
    p.add_argument("--list-page-size", type=int, default=MIRROR_DEFAULT_LIST_PAGE_SIZE)
    p.add_argument("--reconcile-interval-secs", type=int, default=MIRROR_DEFAULT_RECONCILE_SECS)
    p.add_argument("--status-addr", default="127.0.0.1:9474", help="mirror /healthz /readyz /metrics bind (loopback only)")
    p.add_argument("--exclusive-passive-target", action="store_true", default=False,
                   help="operator attestation forwarded as --exclusive-passive-target")


def _add_allow_writable(p: argparse.ArgumentParser) -> None:
    p.add_argument("--allow-writable-source-credentials", action="store_true", default=False,
                   help="downgrade writable/unverifiable source credentials from refusal to warning "
                        "(config: JSON boolean true only)")


def _add_state(p: argparse.ArgumentParser) -> None:
    p.add_argument("--state-dir", default=None, help="harness state dir (ledger, forensics)")
    p.add_argument("--target-wal-dir", default=None, help="local path of the target WAL (<data-dir>/store/wal)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="shadow_soak.py", description=DESCRIPTION)
    sub = parser.add_subparsers(dest="command", required=True)

    pf = sub.add_parser("preflight", help="read-only safety gate before starting the mirror")
    _add_common(pf)
    _add_target(pf)
    _add_mirror_shape(pf)
    _add_state(pf)
    _add_allow_writable(pf)
    pf.add_argument("--run-as-user", default="rk-shadow")
    pf.add_argument("--target-metrics-path", default="/metrics")

    sv = sub.add_parser("start-verified",
                        help="(systemd ExecStart) re-verify clusters + credentials, then exec rk-shadow-mirror")
    _add_common(sv)
    _add_target(sv)
    _add_mirror_shape(sv)
    _add_state(sv)
    _add_allow_writable(sv)

    ru = sub.add_parser("render-unit", help="render the hardened systemd unit(s)")
    _add_common(ru)
    _add_target(ru)
    _add_mirror_shape(ru)
    _add_state(ru)
    _add_allow_writable(ru)
    ru.add_argument("--run-as-user", default="rk-shadow")
    ru.add_argument("--run-as-group", default=None)
    ru.add_argument("--mirror-unit", default="rk-shadow-mirror.service")
    ru.add_argument("--memory-max", default="2G")
    ru.add_argument("--memory-high", default="1536M")
    ru.add_argument("--limit-nofile", type=int, default=65536)
    ru.add_argument("--tasks-max", type=int, default=512)
    ru.add_argument("--out", default=None, help="write the mirror unit here instead of stdout")
    ru.add_argument("--health-timer-dir", default=None,
                    help="also write rk-shadow-soak-health.{service,timer} into this directory")
    ru.add_argument("--health-interval", default="5min")
    ru.add_argument("--soak-config-path", default=None,
                    help="config path the health service passes to check-health --config")
    ru.add_argument("--python", default="/usr/bin/python3",
                    help="interpreter for the start-verified wrapper and the health service")

    ch = sub.add_parser("check-health", help="sample health, evaluate SLOs, append ledger")
    _add_common(ch)
    _add_target(ch)
    _add_mirror_shape(ch)
    _add_state(ch)
    ch.add_argument("--metrics-url", default=None, help="mirror /metrics URL (default from --status-addr)")
    ch.add_argument("--readyz-url", default=None, help="mirror /readyz URL (default from --status-addr)")
    ch.add_argument("--target-readyz-path", default="/readyz")
    ch.add_argument("--target-metrics-path", default="/metrics")
    ch.add_argument("--mirror-unit", default=None, help="systemd unit (MainPID, NRestarts)")
    ch.add_argument("--systemd-scope", choices=("system", "user"), default="system")
    ch.add_argument("--mirror-pid", type=int, default=None)
    ch.add_argument("--ledger-out", default=None, help="JSONL ledger (default <state-dir>/soak-ledger.jsonl)")
    ch.add_argument("--verify-drift", action="store_true", default=False,
                    help="run read-only `rk-shadow-mirror verify --json` (at most every --verify-every-secs)")
    ch.add_argument("--verify-every-secs", type=non_negative_finite_float, default=3600.0,
                    help="skip drift verify when the ledger holds one newer than this")
    ch.add_argument("--http-timeout", type=non_negative_finite_float, default=10.0)

    sr = sub.add_parser("soak-report", help="fold the ledger into a sign-off report")
    _add_common(sr)
    sr.add_argument("--state-dir", default=None)
    sr.add_argument("--ledger-out", default=None, help="ledger to read (default <state-dir>/soak-ledger.jsonl)")
    sr.add_argument("--report-out", default=None, help="also write the JSON report here")
    sr.add_argument("--allow-stale", action="store_true", default=False,
                    help="sign off a ledger whose last sample is older than max_snapshot_gap_secs")

    rb = sub.add_parser("rollback", help="stop the mirror, prove zero writers, preserve forensics")
    rb.add_argument("--config")
    rb.add_argument("--kubectl", default="kubectl")
    _add_target(rb)
    _add_state(rb)
    rb.add_argument("--mirror-unit", default="rk-shadow-mirror.service")
    rb.add_argument("--systemd-scope", choices=("system", "user"), default="system")
    rb.add_argument("--status-addr", default="127.0.0.1:9474")
    rb.add_argument("--metrics-url", default=None)
    rb.add_argument("--readyz-url", default=None)
    rb.add_argument("--ledger-out", default=None)
    rb.add_argument("--quiesce-secs", type=non_negative_finite_float, default=20.0)
    rb.add_argument("--quiesce-path", action="append", default=[],
                    help="target collection to fingerprint (repeatable; default: built-in set)")
    rb.add_argument("--disable", action="store_true", default=False, help="also `systemctl disable` the unit")
    rb.add_argument("--dry-run", action="store_true", default=False, help="print the plan; change nothing")
    rb.add_argument("--skip-wal-copy", action="store_true", default=False)
    return parser


#: Config keys that are meaningful to ANY subcommand (typo guard).
def _all_dests(parser: argparse.ArgumentParser) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for action in parser._actions:  # noqa: SLF001 - argparse has no public API for this
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            for name, sp in action.choices.items():
                out[name] = {a.dest for a in sp._actions if a.dest != "help"}  # noqa: SLF001
    return out


def _subparsers(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    for action in parser._actions:  # noqa: SLF001
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            return dict(action.choices)
    return {}


def validate_config_types(parser: argparse.ArgumentParser, cfg: dict[str, Any]) -> None:
    """Strict JSON typing of `--config` values (argparse never type-checks
    `set_defaults`). Above all, every switch (`exclusive_passive_target`,
    `allow_writable_source_credentials`, `verify_drift`, ...) must be a real
    JSON boolean: the string ``"false"`` or the integer ``1`` is truthy in
    Python and would silently flip a safety switch."""
    actions: dict[str, argparse.Action] = {}
    for sp in _subparsers(parser).values():
        for a in sp._actions:  # noqa: SLF001
            actions.setdefault(a.dest, a)
    for key, val in cfg.items():
        a = actions.get(key)
        if a is None:
            continue
        if isinstance(a, (argparse._StoreTrueAction, argparse._StoreFalseAction)):  # noqa: SLF001
            ok, want = isinstance(val, bool), "a JSON boolean (true/false)"
        elif isinstance(a, argparse._AppendAction):  # noqa: SLF001
            ok, want = isinstance(val, list) and all(isinstance(x, str) for x in val), "a list of strings"
        elif a.type is int:
            ok, want = isinstance(val, int) and not isinstance(val, bool) and is_finite_number(val), "a finite JSON integer"
        elif a.type in (float, non_negative_finite_float):
            ok, want = is_finite_number(val) and (a.type is float or val >= 0), "a finite non-negative JSON number"
        else:
            ok, want = val is None or isinstance(val, str), "a string or null"
        if ok and a.choices is not None and val not in a.choices:
            ok, want = False, f"one of {sorted(a.choices)}"
        if not ok:
            raise SoakError(f"config key {key!r} must be {want}, got {type(val).__name__} {val!r}")


def _strict_bool(ns: argparse.Namespace, key: str) -> bool:
    """A safety switch is on only when it is literally ``True``."""
    val = getattr(ns, key, False)
    if not isinstance(val, bool):
        raise SoakError(f"{key} must be a boolean, got {type(val).__name__} {val!r}")
    return val


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = build_parser()
    cfg = load_config(_config_path(argv))
    slo_cfg = cfg.pop("slo", None)
    if slo_cfg is not None and not isinstance(slo_cfg, dict):
        raise SoakError("config key 'slo' must be a JSON object")
    dests = _all_dests(parser)
    known = set().union(*dests.values())
    unknown = sorted(set(cfg) - known)
    if unknown:
        raise SoakError(f"unknown --config keys: {unknown}")
    validate_config_types(parser, cfg)
    if argv and argv[0] in dests:
        sp = None
        for action in parser._actions:  # noqa: SLF001
            if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
                sp = action.choices[argv[0]]
        if sp is not None:
            sp.set_defaults(**{k: v for k, v in cfg.items() if k in dests[argv[0]]})
    ns = parser.parse_args(argv)
    ns.slo_config = slo_cfg
    return ns


# ---------------------------------------------------------------------------
# Check plumbing
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""
    warning: bool = False
    #: A failed fatal check is a DEFINITE safety verdict (same cluster,
    #: wrong/unidentified cluster, writable credentials, bad config) rather
    #: than an unreachable probe: `start-verified` exits 2
    #: (`RestartPreventExitStatus=2`) so systemd stops retrying it.
    fatal: bool = False

    def as_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"name": self.name, "ok": self.ok, "detail": self.detail}
        if self.warning:
            d["warning"] = True
        if self.fatal and not self.ok:
            d["fatal"] = True
        return d


def _placeholder_paths(ns: argparse.Namespace, keys: Iterable[str]) -> list[str]:
    bad = []
    for k in keys:
        v = getattr(ns, k, None)
        if isinstance(v, str) and PLACEHOLDER_MARK in v:
            bad.append(k)
    return bad


def _version_identity(doc: Any) -> dict[str, str]:
    if not isinstance(doc, dict):
        return {}
    return {k: str(doc.get(k, "")) for k in ("compiler", "gitCommit", "gitVersion")}


_K8S_GIT_VERSION = re.compile(r"^v([0-9]+)\.([0-9]+)\.([0-9]+)(?:[-+][0-9A-Za-z.+-]*)?$")


def is_kubernetes_version(doc: Any) -> bool:
    """A recognizable Kubernetes `/version` (`version.Info`): non-empty
    string `major` (digits), `minor` (digits, optional trailing `+` as on
    EKS/GKE) and a semver `gitVersion` (`v1.33.4+k3s1`) whose major/minor
    agree with them. `{}`, an HTML page or any other JSON object is NOT a
    Kubernetes API server and must never be classified as a valid source."""
    if not isinstance(doc, dict):
        return False
    major, minor, git = doc.get("major"), doc.get("minor"), doc.get("gitVersion")
    if not all(isinstance(v, str) and v for v in (major, minor, git)):
        return False
    m = _K8S_GIT_VERSION.match(git)
    if not m or not re.fullmatch(r"[0-9]+", major) or not re.fullmatch(r"[0-9]+\+?", minor):
        return False
    return int(m.group(1)) == int(major) and int(m.group(2)) == int(minor.rstrip("+"))


def is_rustkube_version(doc: Any) -> bool:
    ident = _version_identity(doc)
    return is_kubernetes_version(doc) and all(ident.get(k) == v for k, v in RUSTKUBE_IDENTITY.items())


def looks_like_rustkube(doc: Any) -> bool:
    ident = _version_identity(doc)
    return any(ident.get(k) == v for k, v in RUSTKUBE_IDENTITY.items())


def check_distinct_clusters(src: ReadOnlyKubectl, tgt: ReadOnlyKubectl) -> list[Check]:
    """Mirrors `ensure_distinct_clusters` plus file/context identity."""
    checks: list[Check] = []
    same_file = os.path.realpath(src.kubeconfig) == os.path.realpath(tgt.kubeconfig)
    if same_file and (src.context or "") == (tgt.context or ""):
        checks.append(Check("distinct_kubeconfig", False,
                            "source and target use the same kubeconfig file and context; refusing", fatal=True))
        return checks
    checks.append(Check("distinct_kubeconfig", True,
                        "same file, different contexts" if same_file else "different files"))
    ok_s, s_url = src.server_url()
    ok_t, t_url = tgt.server_url()
    if not (ok_s and ok_t):
        checks.append(Check("distinct_endpoints", False, f"cannot read server URLs: source={s_url!r} target={t_url!r}"))
        return checks
    if normalize_endpoint(s_url) == normalize_endpoint(t_url):
        checks.append(Check("distinct_endpoints", False,
                            f"source and target endpoints are identical ({normalize_endpoint(s_url)}); refusing",
                            fatal=True))
        return checks
    checks.append(Check("distinct_endpoints", True, "normalized endpoints differ"))
    proven = False
    for ns in IDENTITY_ANCHOR_NAMESPACES:
        ok1, a = src.get_raw_json(f"/api/v1/namespaces/{ns}")
        ok2, b = tgt.get_raw_json(f"/api/v1/namespaces/{ns}")
        if not (ok1 and ok2 and isinstance(a, dict) and isinstance(b, dict)):
            continue
        ua = str((a.get("metadata") or {}).get("uid") or "")
        ub = str((b.get("metadata") or {}).get("uid") or "")
        if not ua or not ub:
            continue
        if ua == ub:
            checks.append(Check("distinct_cluster_uids", False,
                                f"Namespace {ns!r} has identical uid on source and target: same cluster; refusing",
                                fatal=True))
            return checks
        proven = True
    checks.append(Check("distinct_cluster_uids", proven,
                        "anchor Namespace uids differ" if proven else
                        f"cannot prove distinct clusters: no anchor of {list(IDENTITY_ANCHOR_NAMESPACES)} "
                        "exists on both sides with non-empty uids"))
    return checks


def _read_version_doc(kc: ReadOnlyKubectl) -> tuple[bool, bool, Any]:
    """``(http_200, valid_json, doc_or_detail)`` for ``GET /version``.

    Distinguishes an unreachable/non-200 probe (``http_200=False``, retryable)
    from an HTTP 200 endpoint answering with non-JSON / HTML (``http_200=True,
    valid_json=False``, definite non-Kubernetes server -> exit 2)."""
    ok, raw = kc.get_raw("/version")
    if not ok:
        return False, False, raw
    try:
        return True, True, strict_json_loads(raw)
    except (ValueError, OverflowError) as exc:
        return True, False, f"HTTP 200 non-JSON payload ({exc}): {raw.strip()[:200]}"


def check_identities(src: ReadOnlyKubectl, tgt: ReadOnlyKubectl) -> list[Check]:
    checks = []
    ok, valid_json, doc = _read_version_doc(tgt)
    if not ok:
        checks.append(Check("target_is_rustkube", False, f"target /version failed: {doc}"))
    elif not valid_json:
        checks.append(Check("target_is_rustkube", False,
                            f"target /version returned non-JSON payload ({doc}); refusing a non-RustKube target",
                            fatal=True))
    elif not is_rustkube_version(doc):
        checks.append(Check("target_is_rustkube", False,
                            f"target /version is not RustKube (need a Kubernetes version.Info with "
                            f"{RUSTKUBE_IDENTITY}, got {_version_identity(doc)})", fatal=True))
    else:
        checks.append(Check("target_is_rustkube", True, json.dumps(_version_identity(doc), sort_keys=True)))
    ok, valid_json, doc = _read_version_doc(src)
    if not ok:
        checks.append(Check("source_not_rustkube", False, f"source /version failed: {doc}"))
    elif not valid_json:
        checks.append(Check("source_not_rustkube", False,
                            f"source /version returned non-JSON payload ({doc}); refusing a non-Kubernetes source",
                            fatal=True))
    elif looks_like_rustkube(doc):
        checks.append(Check("source_not_rustkube", False,
                            "source /version identifies as RustKube - source/target swapped? refusing", fatal=True))
    elif not is_kubernetes_version(doc):
        checks.append(Check("source_not_rustkube", False,
                            f"source /version is not a recognizable Kubernetes version.Info "
                            f"(major/minor/gitVersion): {str(doc)[:200]}; refusing an unidentified source",
                            fatal=True))
    else:
        checks.append(Check("source_not_rustkube", True, json.dumps(_version_identity(doc), sort_keys=True)))
    return checks


def effective_source_grants(src: ReadOnlyKubectl) -> tuple[list[str], list[str], int]:
    """Every effective source RBAC rule, cluster-wide AND per namespace.

    `kubectl auth can-i <verb> '*.*' --all-namespaces` answers "may it <verb>
    EVERYTHING everywhere?" and says ``no`` for an identity that can patch the
    ConfigMaps of one namespace. So this lists the namespaces and runs one
    SelfSubjectRulesReview per namespace (`auth can-i --list`; its result
    contains the cluster-wide bindings too), rejecting any rule outside the
    read-only allowlist. Returns ``(writable, unverifiable, namespaces)``;
    an unlistable namespace set, a failed or unparseable review, or a review
    kubectl flags as incomplete is *unverifiable* (fail-closed)."""
    writable: list[str] = []
    unverifiable: list[str] = []
    items, lerr = list_all_items(src, "/api/v1/namespaces")
    if items is None:
        return writable, [f"cannot list source namespaces: {lerr}"], 0
    names = []
    for item in items:
        name = (item.get("metadata") or {}).get("name") if isinstance(item, dict) else None
        if not isinstance(name, str) or not name:
            return writable, ["source namespace list holds an item without metadata.name"], 0
        names.append(name)
    if not names:
        return writable, ["source namespace list is empty: cannot evaluate namespace-scoped grants"], 0
    for ns in sorted(set(names)):
        rc, out, err = src.can_i_list(ns)
        if rc != 0:
            unverifiable.append(f"{ns}: `auth can-i --list` exited {rc}: {(err or out).strip()[:200]}")
            continue
        incomplete = False
        if "incomplete" in (err or "").lower():
            incomplete = True
            unverifiable.append(f"{ns}: rules evaluation incomplete: {err.strip()[:200]}")
        # Always inspect any rules table printed even when marked incomplete so
        # a disclosed write/dangerous grant still triggers a definite (exit 2)
        # refusal rather than being misclassified as a transient failure.
        rows, perr = parse_can_i_list(out)
        if rows is None:
            if not incomplete:
                unverifiable.append(f"{ns}: {perr}")
            continue
        for resource, urls, rnames, verbs in rows:
            bad = disallowed_verbs(resource, urls, verbs)
            if bad:
                subject = resource or " ".join(urls)
                scope = f"[{' '.join(rnames)}]" if rnames else ""
                covers = dangerous_coverage(resource) if resource else []
                writable.append(f"{ns}: {sorted(bad)} on {subject}{scope}"
                                + (f" (covers {', '.join(covers)})" if covers else ""))
    return writable, unverifiable, len(set(names))


def list_all_items(kc: ReadOnlyKubectl, path: str) -> tuple[Optional[list[Any]], str]:
    """Every item of a collection, following `metadata.continue` pages
    (``?limit=LIST_PAGE_LIMIT``). Fail-closed: a failed page, a page without
    an `items` list, a malformed `metadata`/`continue` (including JSON `null`:
    only absent key or ``""`` is terminal), a terminal page with present
    non-zero or non-integer `metadata.remainingItemCount`, a repeated continue
    token (cycle) or more than ``LIST_MAX_PAGES`` pages -> ``(None, reason)``,
    never a truncated list."""
    items: list[Any] = []
    token = ""
    seen: set[str] = set()
    for _page in range(LIST_MAX_PAGES):
        query = {"limit": str(LIST_PAGE_LIMIT)}
        if token:
            query["continue"] = token
        ok, doc = kc.get_raw_json(f"{path}?{urllib.parse.urlencode(query)}")
        if not ok or not isinstance(doc, dict):
            return None, f"{path}: LIST page {_page + 1} failed: {str(doc)[:200]}"
        page = doc.get("items")
        if not isinstance(page, list):
            return None, f"{path}: LIST page has no items list"
        md = doc.get("metadata", {})
        if not isinstance(md, dict):
            return None, f"{path}: LIST page has malformed metadata {md!r:.80}"
        nxt = md["continue"] if "continue" in md else ""
        if not isinstance(nxt, str):
            return None, f"{path}: malformed metadata.continue {nxt!r:.80}"
        items.extend(page)
        if not nxt:
            if "remainingItemCount" in md:
                rem = md["remainingItemCount"]
                if not isinstance(rem, int) or isinstance(rem, bool) or rem != 0:
                    return None, f"{path}: terminal LIST page has invalid metadata.remainingItemCount {rem!r:.80}"
            return items, ""
        if nxt in seen:
            return None, f"{path}: metadata.continue token repeated (pagination cycle)"
        seen.add(nxt)
        token = nxt
    return None, f"{path}: still paginating after {LIST_MAX_PAGES} pages of {LIST_PAGE_LIMIT}; refusing a truncated list"


def dangerous_subresource_grants(src: ReadOnlyKubectl) -> tuple[list[str], list[str]]:
    """SelfSubjectAccessReview per dangerous subresource and probe verb
    (`kubectl auth can-i get nodes --subresource=proxy --all-namespaces`).
    Returns ``(granted, unverifiable)``."""
    granted: list[str] = []
    unknown: list[str] = []
    for group, res, sub in SOURCE_DANGEROUS_SUBRESOURCES:
        resource = f"{res}.{group}" if group else res
        for verb in SOURCE_DANGEROUS_PROBE_VERBS:
            ans, detail = src.can_i(verb, resource, sub)
            if ans is True:
                granted.append(f"*: {verb!r} on {res}/{sub}")
            elif ans is None:
                unknown.append(f"can-i {verb} {res}/{sub}: {detail}")
    return granted, unknown


def check_source_readonly(src: ReadOnlyKubectl, allow_writable: bool) -> list[Check]:
    if not isinstance(allow_writable, bool):
        raise SoakError(f"allow_writable_source_credentials must be a boolean, got {allow_writable!r}")
    checks = []
    writable: list[str] = []
    unknown: list[str] = []
    for verb in SOURCE_FORBIDDEN_VERBS:
        ans, detail = src.can_i(verb)
        if ans is True:
            writable.append(f"*: {verb!r} on '*.*'")
        elif ans is None:
            unknown.append(f"can-i {verb}: {detail}")
    rule_writable, rule_unknown, n_ns = effective_source_grants(src)
    writable += rule_writable
    unknown += rule_unknown
    sub_granted, sub_unknown = dangerous_subresource_grants(src)
    writable += sub_granted
    unknown += sub_unknown
    if writable or unknown:
        parts = []
        if writable:
            parts.append(f"source credentials hold non-read grants {writable[:20]}"
                         + (f" (+{len(writable) - 20} more)" if len(writable) > 20 else ""))
        if unknown:
            parts.append(f"cannot verify source RBAC {unknown[:10]}")
        msg = "; ".join(parts) + " (use a get/list/watch-only ServiceAccount)"
        checks.append(Check("source_credentials_readonly", allow_writable,
                            msg + ("; allowed by --allow-writable-source-credentials" if allow_writable else "; refusing"),
                            warning=allow_writable, fatal=bool(writable)))
    else:
        checks.append(Check("source_credentials_readonly", True,
                            f"only get/list/watch granted, no dangerous subresource "
                            f"(cluster-wide + {n_ns} namespaces)"))
    denied_read: list[str] = []
    unknown_read: list[str] = []
    for r in SOURCE_REQUIRED_READ_RESOURCES:
        for v in SOURCE_REQUIRED_VERBS:
            ans, detail = src.can_i(v, r)
            if ans is False:
                denied_read.append(f"{v} {r}")
            elif ans is None:
                unknown_read.append(f"{v} {r}: {detail[:100]}" if detail else f"{v} {r}")
    if denied_read or unknown_read:
        parts = []
        if denied_read:
            parts.append(f"denied {denied_read}")
        if unknown_read:
            parts.append(f"unverifiable {unknown_read[:10]}")
        checks.append(Check("source_credentials_can_read", False, "; ".join(parts), fatal=bool(denied_read)))
    else:
        checks.append(Check("source_credentials_can_read", True,
                            f"get/list/watch allowed on {len(SOURCE_REQUIRED_READ_RESOURCES)} probe resources"))
    return checks


def mirror_flag_args(ns: argparse.Namespace, mode: str) -> list[str]:
    """Exact argv tail for `rk-shadow-mirror` (mode: "mirror" or "verify")."""
    if mode not in ("mirror", "verify"):
        raise SoakError(f"unsupported mirror mode {mode!r}")
    args = [mode, "--source-kubeconfig", ns.source_kubeconfig, "--target-kubeconfig", ns.target_kubeconfig]
    if ns.source_context:
        args += ["--source-context", ns.source_context]
    if ns.target_context:
        args += ["--target-context", ns.target_context]
    for pat in ns.exclude_gvr or []:
        args += ["--exclude-gvr", pat]
    for pat in ns.include_gvr or []:
        args += ["--include-gvr", pat]
    if ns.max_concurrency < 1 or ns.list_page_size < 1 or ns.reconcile_interval_secs < 0:
        raise SoakError("--max-concurrency and --list-page-size must be >= 1, --reconcile-interval-secs >= 0")
    args += ["--list-page-size", str(ns.list_page_size)]
    if mode == "verify":
        return args + ["--json"]
    args += [
        "--max-concurrency", str(ns.max_concurrency),
        "--reconcile-interval-secs", str(ns.reconcile_interval_secs),
        "--status-addr", ns.status_addr,
    ]
    if _strict_bool(ns, "exclusive_passive_target"):
        args.append("--exclusive-passive-target")
    return args


def used_mirror_flags(argv_tail: list[str]) -> set[str]:
    return {a for a in argv_tail if a.startswith("--")}


def check_mirror_binary(env: Env, path: Optional[str], needed: set[str]) -> list[Check]:
    if not path or not os.path.isabs(path):
        return [Check("mirror_binary", False, "--mirror-bin must be an absolute path", fatal=True)]
    if not os.path.isfile(path) or not os.access(path, os.X_OK):
        return [Check("mirror_binary", False, f"{path} is not an executable file", fatal=True)]
    st = os.stat(path)
    if st.st_mode & 0o002:
        return [Check("mirror_binary", False, f"{path} is world-writable; refusing", fatal=True)]
    rc, out, err = env.run([path, "--help"], 30.0)
    if rc != 0:
        return [Check("mirror_binary", False, f"`{path} --help` exited {rc}: {err.strip()[:200]}")]
    advertised = parse_usage_flags(out)
    missing = sorted(needed - advertised)
    checks = [Check("mirror_binary", True, path)]
    checks.append(Check("mirror_flags_match", not missing,
                        f"binary does not advertise {missing}" if missing else
                        f"all {len(needed)} flags advertised", fatal=True))
    return checks


def free_space_problem(env: Env, path: str, min_free: float, min_pct: float) -> tuple[Optional[int], str]:
    """statvfs (`shutil.disk_usage`) of `path` against a byte AND a percent
    floor. Returns ``(free_bytes or None, problem or "")``."""
    try:
        du = env.disk_usage(path)
        free, total = int(du.free), int(du.total)
    except (OSError, AttributeError, TypeError, ValueError) as exc:
        return None, f"statvfs({path}) failed: {exc}"
    if total <= 0 or free < 0:
        return None, f"statvfs({path}) reported total={total} free={free}"
    pct = 100.0 * free / total
    if free < min_free:
        return free, f"{path} has {free} bytes free, need >= {int(min_free)}"
    if pct < min_pct:
        return free, f"{path} has {pct:.2f}% free, need >= {min_pct:g}%"
    return free, ""


def check_dir_space(env: Env, name: str, path: Optional[str], min_free: int, must_write: bool,
                    min_pct: float = 0.0) -> Check:
    if not path:
        return Check(name, False, "not configured")
    if not os.path.isdir(path):
        return Check(name, False, f"{path} does not exist (create it, owned by the service user)")
    if must_write and not os.access(path, os.W_OK):
        return Check(name, False, f"{path} is not writable")
    free, problem = free_space_problem(env, path, min_free, min_pct)
    if problem:
        return Check(name, False, problem)
    return Check(name, True, f"{free} bytes free")


def dir_size(path: str) -> tuple[Optional[int], str]:
    """Total apparent size of every entry under `path`, or ``(None, reason)``.

    Fail-closed: ANY traversal error (an unreadable directory reported by
    `os.walk(onerror=...)`) or `lstat` failure invalidates the whole
    measurement - a partially readable WAL is never reported as small."""
    errors: list[str] = []
    total = 0
    for root, dirs, files in os.walk(path, onerror=lambda exc: errors.append(f"{exc.filename}: {exc.strerror}")):
        # Symlinked directories are not followed but their link inode counts.
        for name in files + [d for d in dirs if os.path.islink(os.path.join(root, d))]:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError as exc:
                errors.append(f"{os.path.join(root, name)}: {exc.strerror or exc}")
    if errors:
        return None, f"cannot size {path}: {'; '.join(errors[:5])}" + (f" (+{len(errors) - 5} more)" if len(errors) > 5 else "")
    return total, ""


def _require(ns: argparse.Namespace, *keys: str) -> None:
    missing = [k for k in keys if not getattr(ns, k, None)]
    if missing:
        raise SoakError("missing required option(s): " + ", ".join("--" + k.replace("_", "-") for k in missing))


def cluster_gate(ns: argparse.Namespace, env: Env) -> tuple[list[Check], Optional[dict[str, Any]]]:
    """The cluster-facing safety gate shared by `preflight` and
    `start-verified` (i.e. run again before EVERY mirror start/restart):
    kubeconfig files, loopback status bind, source != target (file+context,
    endpoint, anchor uids), target is RustKube / source is not, source
    credentials read-only in every namespace, and both cluster identities.
    Returns ``(checks, {"source": .., "target": ..} or None)``."""
    checks: list[Check] = []
    bad = _placeholder_paths(ns, ("source_kubeconfig", "target_kubeconfig", "mirror_bin", "state_dir",
                                  "target_wal_dir", "source_context", "target_context"))
    checks.append(Check("no_placeholders", not bad, f"{PLACEHOLDER_MARK} left in {bad}" if bad else "ok", fatal=True))
    for key in ("source_kubeconfig", "target_kubeconfig"):
        path = getattr(ns, key)
        if not os.path.isfile(path):
            checks.append(Check(f"{key}_file", False, f"{path} is not a file", fatal=True))
        elif os.stat(path).st_mode & 0o004:
            checks.append(Check(f"{key}_file", False, f"{path} is world-readable (holds credentials); chmod 0600",
                                fatal=True))
        else:
            checks.append(Check(f"{key}_file", True, "ok"))
    checks.append(Check("status_addr_loopback", is_loopback_hostport(ns.status_addr),
                        f"--status-addr {ns.status_addr} must be a loopback ip:port", fatal=True))
    if not all(c.ok for c in checks if c.name.endswith("_kubeconfig_file")) or bad:
        return checks, None
    src = ReadOnlyKubectl(env, ns.kubectl, ns.source_kubeconfig, ns.source_context)
    tgt = ReadOnlyKubectl(env, ns.kubectl, ns.target_kubeconfig, ns.target_context)
    distinct = check_distinct_clusters(src, tgt)
    checks += distinct
    if not all(c.ok for c in distinct):
        if all(c.ok for c in distinct if c.name in ("distinct_kubeconfig", "distinct_endpoints")) \
                and not any(not c.ok and c.fatal for c in distinct):
            checks += check_identities(src, tgt)
        return checks, None
    checks += check_identities(src, tgt)
    checks += check_source_readonly(src, _strict_bool(ns, "allow_writable_source_credentials"))
    s_id, s_err = cluster_identity(src)
    t_id, t_err = cluster_identity(tgt)
    ident = {"source": s_id, "target": t_id} if s_id is not None and t_id is not None else None
    checks.append(Check("cluster_identity", ident is not None,
                        identity_key(ident) or f"source: {s_err or 'ok'}; target: {t_err or 'ok'}"))
    return checks, ident


def cmd_preflight(ns: argparse.Namespace, env: Env) -> int:
    _require(ns, "source_kubeconfig", "target_kubeconfig", "mirror_bin", "state_dir")
    slo = merge_slo(DEFAULT_SLO, ns.slo_config, ns.slo)
    checks, ident = cluster_gate(ns, env)
    user_ok = ns.run_as_user not in ("root", "0") and bool(ns.run_as_user)
    checks.append(Check("run_as_non_root", user_ok, f"run-as user {ns.run_as_user!r}"))
    if ident is not None:
        tgt = ReadOnlyKubectl(env, ns.kubectl, ns.target_kubeconfig, ns.target_context)
        ok, body = tgt.get_raw("/readyz")
        checks.append(Check("target_readyz", ok and body.strip().startswith("ok"), body.strip()[:200]))
    try:
        needed = used_mirror_flags(mirror_flag_args(ns, "mirror")) | used_mirror_flags(mirror_flag_args(ns, "verify"))
        unknown = sorted(needed - set(MIRROR_ALL_FLAGS))
        checks.append(Check("harness_flags_known", not unknown, f"unknown {unknown}" if unknown else "ok"))
        checks += check_mirror_binary(env, ns.mirror_bin, needed)
    except SoakError as exc:
        checks.append(Check("mirror_flags_valid", False, str(exc)))
    checks.append(check_dir_space(env, "state_dir_space", ns.state_dir, int(slo["min_state_free_bytes"]), True,
                                  float(slo["min_state_free_pct"])))
    if ns.target_wal_dir:
        c = check_dir_space(env, "target_wal_space", ns.target_wal_dir, int(slo["min_wal_free_bytes"]), False,
                            float(slo["min_wal_free_pct"]))
        checks.append(c)
        if c.ok:
            size, serr = dir_size(ns.target_wal_dir)
            checks.append(Check("target_wal_size", size is not None and size <= slo["max_wal_bytes"],
                                f"{size} bytes" if size is not None else serr))
    elif slo["require_wal_probe"] and ident is not None:
        tgt = ReadOnlyKubectl(env, ns.kubectl, ns.target_kubeconfig, ns.target_context)
        metrics_path = getattr(ns, "target_metrics_path", "/metrics")
        mok, mbody = tgt.get_raw(metrics_path)
        if not mok:
            checks.append(Check("target_wal_size", False,
                                f"no --target-wal-dir and target {metrics_path} unreadable: {mbody.strip()[:200]}"))
        else:
            metric = parse_prometheus(mbody).value("apiserver_storage_db_total_size_in_bytes")
            if is_finite_number(metric) and metric >= 0:
                wal_bytes = int(metric)
                checks.append(Check("target_wal_size", wal_bytes <= slo["max_wal_bytes"],
                                    f"{wal_bytes} bytes via apiserver_storage_db_total_size_in_bytes"
                                    + (f" (> max_wal_bytes {slo['max_wal_bytes']})"
                                       if wal_bytes > slo["max_wal_bytes"] else "")))
            else:
                checks.append(Check("target_wal_size", False,
                                    f"no --target-wal-dir and target {metrics_path} lacks a valid non-negative "
                                    f"apiserver_storage_db_total_size_in_bytes (got {metric!r})"))
    ok = all(c.ok for c in checks)
    pin_path = None
    if ok and ident is not None:
        # Re-pinned ONLY by an all-green preflight: the operator attests this
        # (source, target) pair; every mirror start and every soak sample is
        # then bound to it.
        try:
            pin_path = write_identity_pin(ns.state_dir, ident, env.now())
        except OSError as exc:
            checks.append(Check("identity_pin_written", False, f"cannot write identity pin: {exc}"))
            ok = False
    env.out(json.dumps({"schema": PREFLIGHT_SCHEMA, "ok": ok, "mirror_contract": MIRROR_CONTRACT_COMMIT,
                        "identity": ident, "identity_pin": pin_path,
                        "checks": [c.as_dict() for c in checks]}, indent=2, sort_keys=True) + "\n")
    return EXIT_OK if ok else EXIT_FAIL


def cmd_start_verified(ns: argparse.Namespace, env: Env) -> int:
    """systemd `ExecStart=` of the mirror unit: re-runs the cluster gate with
    the service's own effective arguments, requires the live (source, target)
    identities to equal the preflight pin, re-checks the binary's flag
    contract, and only then `execv`s `rk-shadow-mirror mirror ...` (same PID,
    so systemd supervises the mirror). Every start AND every automatic restart
    goes through here: a kubeconfig edited after preflight can never redirect
    the mirror to another cluster.

    Exit 2 (``RestartPreventExitStatus=2``: systemd stops retrying) on an
    identity mismatch, a missing pin, bad config, or ANY definite safety
    verdict (``Check.fatal``: same kubeconfig/endpoint/cluster uid, target not
    RustKube, source RustKube or unidentified, writable source credentials,
    binary flag mismatch); exit 1 (retried) only when a check could not be
    evaluated, e.g. an unreachable API server."""
    _require(ns, "source_kubeconfig", "target_kubeconfig", "mirror_bin", "state_dir")
    checks, ident = cluster_gate(ns, env)
    argv = [ns.mirror_bin] + mirror_flag_args(ns, "mirror")
    needed = used_mirror_flags(argv[1:])
    checks.append(Check("harness_flags_known", needed <= set(MIRROR_ALL_FLAGS),
                        f"unknown {sorted(needed - set(MIRROR_ALL_FLAGS))}", fatal=True))
    checks += check_mirror_binary(env, ns.mirror_bin, needed)
    pin, perr = read_identity_pin(ns.state_dir)
    pin_ok = False
    if pin is None:
        checks.append(Check("identity_pin_match", False, perr))
    elif ident is None:
        checks.append(Check("identity_pin_match", False, "live cluster identity unavailable"))
    else:
        pin_ok = identity_key(pin) == identity_key(ident)
        checks.append(Check("identity_pin_match", pin_ok,
                            "live source/target identities equal the preflight pin" if pin_ok else
                            f"live identity {identity_key(ident)} != pinned {identity_key(pin)}; refusing "
                            "(re-run preflight only if this cluster change is intended)"))
    ok = all(c.ok for c in checks)
    env.out(json.dumps({"schema": PREFLIGHT_SCHEMA, "mode": "start-verified", "ok": ok,
                        "exec": argv if ok else None, "checks": [c.as_dict() for c in checks]},
                       sort_keys=True) + "\n")
    if not ok:
        hard = pin is None or (ident is not None and not pin_ok) or any(not c.ok and c.fatal for c in checks)
        env.log("refusing to start rk-shadow-mirror: " + "; ".join(f"{c.name}: {c.detail}" for c in checks if not c.ok))
        return EXIT_USAGE if hard else EXIT_FAIL
    try:
        env.exec_replace(ns.mirror_bin, argv)
    except OSError as exc:
        env.log(f"exec {ns.mirror_bin} failed: {exc}")
        return EXIT_FAIL
    return EXIT_OK  # only reachable with a test double for execv


# ---------------------------------------------------------------------------
# render-unit
# ---------------------------------------------------------------------------

_SYSTEMD_SAFE = re.compile(r"^[A-Za-z0-9_./:=,@+\-]+$")


def systemd_quote(arg: str) -> str:
    if not arg or any(c in arg for c in "\"'\\\n\r\t") or any(ord(c) < 0x20 for c in arg):
        raise SoakError(f"refusing to place {arg!r} in a unit file (quotes, backslashes, control chars)")
    escaped = arg.replace("%", "%%").replace("$", "$$")
    return escaped if _SYSTEMD_SAFE.match(arg) else f'"{escaped}"'


def _validate_unit_name(name: str, suffix: str) -> None:
    if not re.match(r"^[A-Za-z0-9@_.\-]+$", name) or not name.endswith(suffix):
        raise SoakError(f"invalid unit name {name!r}")


def start_verified_argv(ns: argparse.Namespace) -> list[str]:
    """`ExecStart=` argv: the `start-verified` wrapper with EXACTLY the
    service's effective mirror arguments (no config-file indirection), so
    what is verified is what gets exec'd."""
    argv = [ns.python, os.path.abspath(__file__), "start-verified", "--kubectl", ns.kubectl,
            "--source-kubeconfig", ns.source_kubeconfig, "--target-kubeconfig", ns.target_kubeconfig,
            "--mirror-bin", ns.mirror_bin, "--state-dir", ns.state_dir]
    if ns.source_context:
        argv += ["--source-context", ns.source_context]
    if ns.target_context:
        argv += ["--target-context", ns.target_context]
    for pat in ns.exclude_gvr or []:
        argv += ["--exclude-gvr", pat]
    for pat in ns.include_gvr or []:
        argv += ["--include-gvr", pat]
    argv += ["--max-concurrency", str(ns.max_concurrency), "--list-page-size", str(ns.list_page_size),
             "--reconcile-interval-secs", str(ns.reconcile_interval_secs), "--status-addr", ns.status_addr]
    if _strict_bool(ns, "exclusive_passive_target"):
        argv.append("--exclusive-passive-target")
    if _strict_bool(ns, "allow_writable_source_credentials"):
        argv.append("--allow-writable-source-credentials")
    return argv


def render_mirror_unit(ns: argparse.Namespace) -> str:
    _require(ns, "mirror_bin", "source_kubeconfig", "target_kubeconfig", "state_dir")
    if not os.path.isabs(ns.mirror_bin):
        raise SoakError("--mirror-bin must be absolute")
    for key in ("state_dir", "python"):
        if not os.path.isabs(getattr(ns, key)):
            raise SoakError(f"--{key.replace('_', '-')} must be absolute")
    for key in ("source_kubeconfig", "target_kubeconfig"):
        if not os.path.isabs(getattr(ns, key)):
            raise SoakError(f"--{key.replace('_', '-')} must be absolute")
    if os.path.realpath(ns.source_kubeconfig) == os.path.realpath(ns.target_kubeconfig) and \
            (ns.source_context or "") == (ns.target_context or ""):
        raise SoakError("source and target kubeconfig/context are identical; refusing")
    if not is_loopback_hostport(ns.status_addr):
        raise SoakError(f"--status-addr {ns.status_addr} must bind loopback")
    if not ns.run_as_user or ns.run_as_user in ("root", "0"):
        raise SoakError("refusing to render a unit running as root")
    if not re.match(r"^[a-z_][a-z0-9_-]*$", ns.run_as_user):
        raise SoakError(f"invalid --run-as-user {ns.run_as_user!r}")
    if ns.run_as_group is not None and (ns.run_as_group in ("root", "0")
                                        or not re.match(r"^[a-z_][a-z0-9_-]*$", ns.run_as_group)):
        raise SoakError(f"invalid --run-as-group {ns.run_as_group!r}")
    _validate_unit_name(ns.mirror_unit, ".service")
    for key in ("memory_max", "memory_high"):
        if not re.match(r"^[0-9]+[KMGT]?$", getattr(ns, key)):
            raise SoakError(f"invalid --{key.replace('_', '-')}")
    if ns.limit_nofile < 1024 or ns.tasks_max < 16:
        raise SoakError("--limit-nofile must be >= 1024 and --tasks-max >= 16")
    mirror_argv = [ns.mirror_bin] + mirror_flag_args(ns, "mirror")
    unknown = sorted(used_mirror_flags(mirror_argv[1:]) - set(MIRROR_ALL_FLAGS))
    if unknown:
        raise SoakError(f"internal: unknown mirror flags {unknown}")
    exec_start = " \\\n    ".join(systemd_quote(a) for a in start_verified_argv(ns))
    ro_paths = " ".join(systemd_quote(p) for p in (ns.source_kubeconfig, ns.target_kubeconfig))
    group = f"Group={ns.run_as_group}\n" if ns.run_as_group else ""
    here = os.path.abspath(__file__)
    doc_line = f"Documentation=file://{here}\n" if _SYSTEMD_SAFE.match(here) else ""
    isolation = ("exclusive-passive (operator attested)" if _strict_bool(ns, "exclusive_passive_target")
                 else "unverified (cross-object CRD child writes and excluded cascades held fail-closed)")
    return f"""# Generated by tools/shadow-soak/shadow_soak.py render-unit - do not hand-edit.
# rk-shadow-mirror contract: {MIRROR_CONTRACT_COMMIT}; target isolation: {isolation}.
# Mutating continuous mode: the target is overwritten/pruned to equal the source;
# the source is only ever read (GET list/watch).
# ExecStart runs `shadow_soak.py start-verified`, which re-verifies source/target
# cluster identity (against the preflight pin {IDENTITY_PIN_FILE}), the RustKube
# target /version and read-only source RBAC on EVERY start and restart, then
# execs: {' '.join(mirror_argv)}
[Unit]
Description=rk-shadow-mirror K3s to RustKube shadow soak (read-only source)
{doc_line}After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=3600
StartLimitBurst=5

[Service]
Type=simple
User={ns.run_as_user}
{group}Environment=KUBECACHEDIR=/tmp/kubectl-cache
ExecStart={exec_start}
KillSignal=SIGTERM
TimeoutStopSec=60
Restart=on-failure
RestartSec=30s
RestartPreventExitStatus=2
MemoryHigh={ns.memory_high}
MemoryMax={ns.memory_max}
LimitNOFILE={ns.limit_nofile}
TasksMax={ns.tasks_max}
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @mount
SystemCallErrorNumber=EPERM
CapabilityBoundingSet=
AmbientCapabilities=
ReadOnlyPaths={ro_paths}

[Install]
WantedBy=multi-user.target
"""


def render_health_units(ns: argparse.Namespace) -> tuple[str, str]:
    _require(ns, "soak_config_path", "state_dir")
    for key in ("soak_config_path", "state_dir", "python"):
        if not os.path.isabs(getattr(ns, key)):
            raise SoakError(f"--{key.replace('_', '-')} must be absolute")
    if not re.match(r"^[0-9]+(s|min|h)$", ns.health_interval):
        raise SoakError("invalid --health-interval (e.g. 5min)")
    group = f"Group={ns.run_as_group}\n" if ns.run_as_group else ""
    argv = [ns.python, os.path.abspath(__file__), "check-health", "--config", ns.soak_config_path,
            "--mirror-unit", ns.mirror_unit]
    exec_start = " ".join(systemd_quote(a) for a in argv)
    service = f"""# Generated by tools/shadow-soak/shadow_soak.py render-unit - do not hand-edit.
# Exit 1 = SLO violation (alert rule): route OnFailure= to your notifier.
[Unit]
Description=rk-shadow-soak health sample (SLO evaluation + ledger append)
After={ns.mirror_unit}

[Service]
Type=oneshot
User={ns.run_as_user}
{group}ExecStart={exec_start}
TimeoutStartSec=2400
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
ReadWritePaths={systemd_quote(ns.state_dir)}
Environment=HOME={systemd_quote(ns.state_dir)}
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
"""
    timer = f"""# Generated by tools/shadow-soak/shadow_soak.py render-unit - do not hand-edit.
[Unit]
Description=rk-shadow-soak periodic health sample

[Timer]
OnActiveSec=2min
OnUnitActiveSec={ns.health_interval}
AccuracySec=15s
Persistent=true

[Install]
WantedBy=timers.target
"""
    return service, timer


def _write_new_or_replace(path: str, content: str) -> None:
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        os.write(fd, content.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def cmd_render_unit(ns: argparse.Namespace, env: Env) -> int:
    unit = render_mirror_unit(ns)
    if ns.out:
        _write_new_or_replace(ns.out, unit)
        env.log(f"wrote {ns.out}")
    else:
        env.out(unit)
    if ns.health_timer_dir:
        service, timer = render_health_units(ns)
        _write_new_or_replace(os.path.join(ns.health_timer_dir, "rk-shadow-soak-health.service"), service)
        _write_new_or_replace(os.path.join(ns.health_timer_dir, "rk-shadow-soak-health.timer"), timer)
        env.log(f"wrote health service + timer into {ns.health_timer_dir}")
    if not _strict_bool(ns, "exclusive_passive_target"):
        env.log("note: rendered WITHOUT --exclusive-passive-target (TargetIsolation::Unverified)")
    return EXIT_OK


# ---------------------------------------------------------------------------
# check-health
# ---------------------------------------------------------------------------


def _systemctl(scope: str) -> list[str]:
    return ["systemctl", "--user"] if scope == "user" else ["systemctl"]


def systemd_show(env: Env, scope: str, unit: str, props: Iterable[str]) -> tuple[Optional[dict[str, str]], str]:
    """``(properties, "")`` or ``(None, reason)`` when `systemctl show` fails
    or omits a requested property - callers must treat None as a failed probe,
    never as "no data"."""
    wanted = list(props)
    rc, out, err = env.run(_systemctl(scope) + ["show", unit, "--no-pager"] + [f"--property={p}" for p in wanted], 15.0)
    if rc != 0:
        return None, f"`systemctl show {unit}` exited {rc}: {(err or out).strip()[:200]}"
    res = {}
    for line in out.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            res[k.strip()] = v.strip()
    missing = [p for p in wanted if p not in res]
    if missing:
        return None, f"`systemctl show {unit}` omitted {missing}"
    return res, ""


def check_pid_alive(env: Env, pid: int) -> tuple[bool, str]:
    """Verify `pid` exists and is alive (not missing/dead/zombie).

    Checks `os.kill(pid, 0)` (via `env.kill` or real `os.kill` when
    `env.proc_root == "/proc"`) and `/proc/<pid>/stat` so an explicit
    `--mirror-pid` pointing at an exited, invalid or zombie process is ALWAYS
    caught regardless of `require_rss_probe`."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False, f"invalid PID {pid!r} (must be > 0)"
    kill_fn = env.kill if env.kill is not None else (os.kill if env.proc_root == "/proc" else None)
    other_user = False
    if kill_fn is not None:
        try:
            kill_fn(pid, 0)
        except ProcessLookupError:
            return False, f"pid {pid} is not running (ESRCH)"
        except PermissionError:
            other_user = True
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                return False, f"pid {pid} is not running (ESRCH)"
            if exc.errno == errno.EPERM:
                other_user = True
            else:
                return False, f"cannot probe pid {pid}: {exc}"
    stat_path = os.path.join(env.proc_root, str(pid), "stat")
    try:
        with open(stat_path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        if exc.errno in VANISHED_PID_ERRNOS:
            if kill_fn is not None and other_user:
                return True, f"pid {pid} exists (EPERM; {env.proc_root} hidden)"
            return False, f"pid {pid} does not exist in {env.proc_root} ({exc.strerror or exc})"
        if kill_fn is not None:
            return True, f"pid {pid} exists ({stat_path} unreadable: {exc.strerror or exc})"
        return False, f"pid {pid} stat unreadable: {exc.strerror or exc}"
    after = text.rpartition(")")[2].strip().split()
    state = after[0] if after else ""
    if not state or state in ("Z", "X", "x"):
        return False, f"pid {pid} is not alive (state={state or '?'!r})"
    return True, f"pid {pid} alive (state={state})"


def read_proc_stats(env: Env, pid: int) -> tuple[Optional[int], Optional[int], str]:
    rss = None
    fds = None
    note = ""
    try:
        with open(os.path.join(env.proc_root, str(pid), "status"), encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1]) * 1024
                    break
    except (OSError, ValueError, IndexError) as exc:
        note = f"rss unreadable: {exc}"
    try:
        fds = len(os.listdir(os.path.join(env.proc_root, str(pid), "fd")))
    except OSError as exc:
        note = (note + "; " if note else "") + f"fds unreadable: {exc}"
    return rss, fds, note


def incomplete_verify_diffs(report: Any) -> list[str]:
    """Coverage-failure diffs in a `verify --json` report
    (`target_gvr_unavailable`, `source_discovery_failed`). Any such diff means
    that pass did not compare every resource and must NEVER certify zero drift
    or clear a prior pass's drift."""
    hits: list[str] = []
    for d in (report or {}).get("diffs", []) if isinstance(report, dict) else []:
        if not isinstance(d, dict):
            continue
        detail = d.get("detail") or {}
        kind = detail.get("kind") if isinstance(detail, dict) else None
        if kind in VERIFY_INCOMPLETE_DIFF_KINDS:
            gvr = d.get("gvr") or "?"
            reason = detail.get("reason") or ""
            hits.append(f"{kind} on {gvr}" + (f": {reason}" if reason else ""))
    return hits


def drift_keys(report: Any) -> dict[str, set[str]]:
    """Drifted objects keyed ONLY by ``gvr|namespace|name``, each with the set
    of difference kinds seen. The kind must not be part of the key: an object
    `missing` on pass 1 and `content_mismatch` on pass 2 is the SAME object
    drifting persistently, not two transient differences."""
    keys: dict[str, set[str]] = {}
    for d in (report or {}).get("diffs", []) if isinstance(report, dict) else []:
        if isinstance(d, dict):
            detail = d.get("detail") or {}
            kind = detail.get("kind", "?") if isinstance(detail, dict) else "?"
            obj = f"{d.get('gvr', '')}|{d.get('namespace', '')}|{d.get('name', '')}"
            keys.setdefault(obj, set()).add(str(kind))
    return keys


def run_verify(env: Env, ns: argparse.Namespace, timeout: float) -> tuple[Optional[dict[str, Any]], str]:
    argv = [ns.mirror_bin] + mirror_flag_args(ns, "verify")
    rc, out, err = env.run(argv, timeout)
    if rc not in (0, 1):
        return None, f"verify exited {rc}: {err.strip()[:300]}"
    try:
        doc = json.loads(out)
    except json.JSONDecodeError as exc:
        return None, f"verify produced invalid JSON: {exc}"
    if not isinstance(doc, dict) or not isinstance(doc.get("diffs"), list):
        return None, "verify JSON lacks a diffs list"
    if (rc == 0) != (not doc["diffs"]):
        return None, f"verify exit {rc} disagrees with {len(doc['diffs'])} diffs"
    return doc, ""


def _last_with_metrics(records: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    for rec in reversed(records):
        if isinstance((rec.get("mirror") or {}).get("metrics"), dict) and rec["mirror"]["metrics"]:
            return rec
    return None


def _prior_progress_ts(prev: dict[str, Any]) -> float:
    """`derived.progress_ts` of a prior sample when it is a finite number no
    later than that sample, else that sample's own `ts` (a bool/NaN/future
    value from a damaged ledger must never hide a watch stall)."""
    ts = float(prev["ts"])
    cand = (prev.get("derived") or {}).get("progress_ts")
    return float(cand) if is_finite_number(cand) and cand <= ts else ts


def _ledger_path(ns: argparse.Namespace) -> str:
    if ns.ledger_out:
        return ns.ledger_out
    if ns.state_dir:
        return os.path.join(ns.state_dir, "soak-ledger.jsonl")
    raise SoakError("need --ledger-out or --state-dir")


def _status_urls(ns: argparse.Namespace) -> tuple[str, str]:
    base = f"http://{ns.status_addr}"
    return ns.metrics_url or f"{base}/metrics", ns.readyz_url or f"{base}/readyz"


def evaluate_health(ns: argparse.Namespace, env: Env, prior: list[dict[str, Any]]) -> dict[str, Any]:
    """Takes one sample and returns the ledger record (with `violations`)."""
    slo = merge_slo(DEFAULT_SLO, ns.slo_config, ns.slo)
    now = env.now()
    metrics_url, readyz_url = _status_urls(ns)
    violations: list[dict[str, str]] = []

    def violate(name: str, detail: str) -> None:
        violations.append({"slo": name, "detail": detail})

    rec: dict[str, Any] = {"schema": LEDGER_SCHEMA, "ts": now, "time": iso(now), "mirror": {}, "target": {},
                           "process": {}, "storage": {}, "drift": None, "derived": {}}
    # -- mirror /readyz
    st, body = env.http_get(readyz_url, ns.http_timeout)
    rec["mirror"]["readyz_status"] = st
    rec["mirror"]["readyz_detail"] = "\n".join(body.splitlines()[:20])[:2000]
    if st != 200:
        violate("mirror_readyz", f"{readyz_url} -> {st if st is not None else 'unreachable'}: "
                                 f"{body.strip().splitlines()[0][:200] if body.strip() else ''}")
    # -- mirror /metrics
    st, body = env.http_get(metrics_url, ns.http_timeout)
    values: dict[str, float] = {}
    if st != 200:
        violate("mirror_metrics", f"{metrics_url} -> {st if st is not None else 'unreachable'}")
    else:
        values, problems = mirror_metrics(parse_prometheus(body))
        if problems:
            violate("mirror_metrics_contract", "; ".join(problems))
    rec["mirror"]["metrics"] = values
    if values:
        g = values.get
        if g("rk_shadow_mirror_bootstrap_complete") != 1:
            violate("mirror_bootstrap", "rk_shadow_mirror_bootstrap_complete != 1")
        for name, key in (("rk_shadow_mirror_unhealthy_watchers", "max_unhealthy_watchers"),
                          ("rk_shadow_mirror_pending_gvrs", "max_pending_gvrs"),
                          ("rk_shadow_mirror_held_objects", "max_held_objects")):
            v = g(name)
            if v is not None and v > slo[key]:
                violate(name.replace("rk_shadow_mirror_", ""), f"{name}={v:g} > {slo[key]}")
        aw = g("rk_shadow_mirror_active_watchers")
        if aw is not None and aw < slo["min_active_watchers"]:
            violate("active_watchers", f"rk_shadow_mirror_active_watchers={aw:g} < {slo['min_active_watchers']}")
        ready_by_metrics = g("rk_shadow_mirror_bootstrap_complete") == 1 and all(
            g(n) == 0 for n in READINESS_ZERO_GAUGES)
        if rec["mirror"]["readyz_status"] in (200, 503) and ready_by_metrics != (rec["mirror"]["readyz_status"] == 200):
            # The two scrapes are not atomic: re-read /readyz once before alerting.
            st2, _ = env.http_get(readyz_url, ns.http_timeout)
            rec["mirror"]["readyz_recheck_status"] = st2
        if rec["mirror"]["readyz_status"] in (200, 503) and \
                ready_by_metrics != (rec["mirror"].get("readyz_recheck_status", rec["mirror"]["readyz_status"]) == 200):
            violate("mirror_readyz_metrics_inconsistent",
                    f"/readyz {rec['mirror']['readyz_status']} but metrics imply ready={ready_by_metrics}")

    # -- target (always via read-only kubectl with the target kubeconfig)
    if ns.target_kubeconfig:
        tgt = ReadOnlyKubectl(env, ns.kubectl, ns.target_kubeconfig, ns.target_context)
        ok, vdoc = tgt.get_raw_json("/version")
        rec["target"]["version"] = _version_identity(vdoc) if ok else None
        if not ok or not is_rustkube_version(vdoc):
            violate("target_identity", f"target /version not RustKube: {vdoc if not ok else _version_identity(vdoc)}")
        ok, rbody = tgt.get_raw(ns.target_readyz_path)
        rec["target"]["readyz_ok"] = ok and rbody.strip().startswith("ok")
        if not rec["target"]["readyz_ok"]:
            violate("target_readyz", rbody.strip()[:200])
        ok, mbody = tgt.get_raw(ns.target_metrics_path)
        if ok:
            prom = parse_prometheus(mbody)
            rec["target"]["storage"] = {m: prom.value(m) for m in TARGET_STORAGE_METRICS
                                        if is_finite_number(prom.value(m))}
        else:
            violate("target_metrics", mbody.strip()[:200])
    else:
        violate("target_unmonitored", "--target-kubeconfig not set")

    # -- cluster identities: every sample is bound to (source, target); the
    # report resets the healthy streak whenever the pair changes.
    s_id = t_id = None
    s_err = t_err = "kubeconfig not set"
    if ns.source_kubeconfig:
        s_id, s_err = cluster_identity(ReadOnlyKubectl(env, ns.kubectl, ns.source_kubeconfig, ns.source_context))
    if ns.target_kubeconfig:
        t_id, t_err = cluster_identity(ReadOnlyKubectl(env, ns.kubectl, ns.target_kubeconfig, ns.target_context))
    rec["identity"] = {"source": s_id, "target": t_id}
    cur_key = identity_key(rec["identity"])
    if cur_key is None:
        violate("cluster_identity_unknown", f"source: {s_err or 'ok'}; target: {t_err or 'ok'}")
    else:
        pin, perr = read_identity_pin(ns.state_dir)
        if pin is None:
            violate("cluster_identity_unpinned", perr)
        elif identity_key(pin) != cur_key:
            violate("cluster_identity_mismatch", f"live {cur_key} != preflight pin {identity_key(pin)}")
        prev_key = identity_key(prior[-1].get("identity")) if prior else None
        if prev_key is not None and prev_key != cur_key:
            violate("cluster_identity_changed", "source/target identity differs from the previous sample")

    # -- process (RSS / FDs / restarts)
    pid = ns.mirror_pid
    if ns.mirror_unit:
        props, perr = systemd_show(env, ns.systemd_scope, ns.mirror_unit, ("MainPID", "NRestarts", "ActiveState"))
        if props is None:
            # A failed probe is an explicit unhealthy sample (recorded in the
            # ledger below), never a silently skipped one.
            rec["process"]["unit_probe_error"] = perr
            violate("mirror_unit_probe", perr)
        else:
            rec["process"]["unit_active_state"] = props["ActiveState"]
            n_restarts = _parse_uint(props["NRestarts"])
            if n_restarts is not None:
                rec["process"]["n_restarts"] = n_restarts
            main_pid = _parse_uint(props["MainPID"])
            rec["process"]["main_pid"] = main_pid
            if main_pid is None:
                violate("mirror_unit_probe", f"{ns.mirror_unit} MainPID={props['MainPID']!r} is not a PID")
            elif main_pid <= 0:
                # A running mirror ALWAYS has a main process; MainPID=0 means
                # systemd tracks none (stopped, or a stale/forking state),
                # whether or not the RSS probe is required.
                violate("mirror_unit_no_mainpid", f"{ns.mirror_unit} MainPID={main_pid} "
                                                  f"(ActiveState={props['ActiveState']!r}): no mirror process")
            elif pid is None:
                pid = main_pid
            if props["ActiveState"] != "active":
                violate("mirror_unit_inactive", f"{ns.mirror_unit} ActiveState={props['ActiveState']!r}")
    elif pid is None:
        violate("mirror_process_unmonitored", "neither --mirror-unit nor --mirror-pid: mirror liveness unmeasured")
    if ns.mirror_pid is not None:
        alive, alive_detail = check_pid_alive(env, ns.mirror_pid)
        rec["process"]["pid"] = ns.mirror_pid
        rec["process"]["pid_alive"] = alive
        if not alive:
            violate("mirror_pid_dead", alive_detail)
    rss = fds = None
    if pid is not None and pid > 0:
        rss, fds, note = read_proc_stats(env, pid)
        rec["process"].update({"pid": pid, "rss_bytes": rss, "open_fds": fds})
        if note:
            rec["process"]["note"] = note
    if rss is None and slo["require_rss_probe"]:
        violate("rss_unmonitored", "no readable mirror RSS (set --mirror-unit or --mirror-pid)")
    if rss is not None and rss > slo["max_rss_bytes"]:
        violate("rss_max", f"rss {rss} > {slo['max_rss_bytes']}")
    if fds is not None and fds > slo["max_open_fds"]:
        violate("open_fds", f"{fds} open fds > {slo['max_open_fds']}")

    # -- storage: the WAL size must be MEASURED (never "unknown = fine") and
    # free space is statvfs-checked in bytes and percent.
    wal_bytes: Optional[int] = None
    wal_source = None
    if ns.target_wal_dir:
        if os.path.isdir(ns.target_wal_dir):
            wal_bytes, werr = dir_size(ns.target_wal_dir)
            if wal_bytes is None:
                # Invalid measurement: fall back to the target metric below,
                # else `wal_unmonitored` - never a silent partial sum.
                rec["storage"]["wal_dir_error"] = werr[:500]
            else:
                wal_source = "target_wal_dir"
            free, problem = free_space_problem(env, ns.target_wal_dir, slo["min_wal_free_bytes"],
                                               slo["min_wal_free_pct"])
            rec["storage"]["wal_free_bytes"] = free
            if problem:
                violate("wal_free", problem)
        else:
            violate("wal_dir_missing", f"{ns.target_wal_dir} missing")
    if wal_bytes is None:
        metric = (rec["target"].get("storage") or {}).get("apiserver_storage_db_total_size_in_bytes")
        if is_finite_number(metric) \
                and metric >= 0:
            wal_bytes, wal_source = int(metric), "apiserver_storage_db_total_size_in_bytes"
    rec["storage"].update({"wal_bytes": wal_bytes, "wal_source": wal_source})
    if wal_bytes is None:
        if slo["require_wal_probe"]:
            violate("wal_unmonitored", "no measurable WAL size: set --target-wal-dir or expose a valid "
                                       "apiserver_storage_db_total_size_in_bytes on the target /metrics")
    elif wal_bytes > slo["max_wal_bytes"]:
        violate("wal_size", f"{wal_bytes} > {slo['max_wal_bytes']}")
    state_path = ns.state_dir or (os.path.dirname(os.path.abspath(ns.ledger_out)) if ns.ledger_out else None)
    if not state_path or not os.path.isdir(state_path):
        violate("state_free_unmonitored", f"state dir {state_path!r} missing: free space unmeasurable")
    else:
        sfree, problem = free_space_problem(env, state_path, slo["min_state_free_bytes"], slo["min_state_free_pct"])
        rec["storage"]["state_free_bytes"] = sfree
        if problem:
            violate("state_free", problem)

    # -- drift (read-only verify, retried once to separate lag from drift)
    last_verify = max((float(p["ts"]) for p in prior if (p.get("drift") or {}).get("checked") is True),
                      default=None)
    verify_due = ns.verify_drift and (last_verify is None or now - last_verify >= ns.verify_every_secs)
    if verify_due:
        if not (ns.mirror_bin and ns.source_kubeconfig and ns.target_kubeconfig):
            violate("drift_verify", "--verify-drift needs --mirror-bin, --source-kubeconfig, --target-kubeconfig")
        else:
            first, err = run_verify(env, ns, slo["verify_timeout_secs"])
            if first is None:
                violate("drift_verify", err)
                rec["drift"] = {"checked": False, "error": err}
            else:
                inc1 = incomplete_verify_diffs(first)
                if inc1:
                    msg = f"first verify pass incomplete drift coverage: {'; '.join(inc1[:10])}"
                    violate("drift_verify", msg)
                    rec["drift"] = {"checked": False, "passes": 1, "incomplete_coverage": inc1[:20], "error": msg}
                else:
                    k1 = drift_keys(first)
                    k2: dict[str, set[str]] = {}
                    second: Optional[dict[str, Any]] = None
                    if k1:
                        # Persistence is ONLY ever the intersection of two complete
                        # passes: any pass-1 difference forces pass 2, whatever the
                        # threshold. A clean pass 1 needs no pass 2 (empty ∩ x = ∅).
                        env.sleep(float(slo["verify_retry_secs"]))
                        second, err = run_verify(env, ns, slo["verify_timeout_secs"])
                    if k1 and second is None:
                        violate("drift_verify", f"second verify pass failed: {err}")
                        rec["drift"] = {"checked": False, "passes": 1, "pass1_objects": len(k1),
                                        "error": f"second verify pass failed: {err}"}
                    else:
                        inc2 = incomplete_verify_diffs(second) if second is not None else []
                        if inc2:
                            msg = f"second verify pass incomplete drift coverage: {'; '.join(inc2[:10])}"
                            violate("drift_verify", msg)
                            rec["drift"] = {"checked": False, "passes": 2, "pass1_objects": len(k1),
                                            "incomplete_coverage": inc2[:20], "error": msg}
                        else:
                            if second is not None:
                                k2 = drift_keys(second)
                            persistent = set(k1) & set(k2)
                            rec["drift"] = {
                                "checked": True,
                                "passes": 2 if second is not None else 1,
                                "checked_gvrs": first.get("checked_gvrs"),
                                "checked_source_objects": first.get("checked_source_objects"),
                                "transient_objects": len(set(k1) - persistent),
                                "persistent_objects": len(persistent),
                                "persistent_sample": [
                                    {"object": obj, "pass1_kinds": sorted(k1[obj]), "pass2_kinds": sorted(k2[obj])}
                                    for obj in sorted(persistent)[:20]],
                            }
                            if len(persistent) > slo["max_persistent_drift_objects"]:
                                violate("persistent_drift", f"{len(persistent)} objects differ across two verify passes")

    # -- derived from the previous sample: restarts, error rate, stall, leak
    prev = _last_with_metrics(prior)
    derived = rec["derived"]
    restarted = False
    if prior and now <= float(prior[-1]["ts"]):
        violate("clock_regression", f"ts {now} <= previous {prior[-1]['ts']}")
    if values and prev is not None:
        pm = {k: v for k, v in prev["mirror"]["metrics"].items() if is_finite_number(v)}
        restarted = any(name in pm and name in values and values[name] < pm[name] for name in MIRROR_COUNTERS)
        dt_h = max(now - float(prev["ts"]), 1.0) / 3600.0
        if not restarted:
            delta = values.get("rk_shadow_mirror_errors_total", 0) - pm.get("rk_shadow_mirror_errors_total", 0)
            derived["errors_delta"] = delta
            derived["errors_per_hour"] = delta / dt_h
            if delta > slo["error_burst_allowance"] and delta > slo["max_errors_per_hour"] * dt_h:
                violate("error_rate", f"{delta:g} new errors in {dt_h * 60:.1f} min "
                                      f"({delta / dt_h:.1f}/h > {slo['max_errors_per_hour']}/h)")
    prev_nr = (prior[-1].get("process") or {}).get("n_restarts") if prior else None
    cur_nr = rec["process"].get("n_restarts")
    if is_finite_number(prev_nr) and is_finite_number(cur_nr) and cur_nr > prev_nr:
        restarted = True
    derived["restart_detected"] = restarted
    if restarted:
        violate("mirror_restarted", "counters reset or NRestarts increased since the previous sample")
    # progress (lag proxy): source GETs or bookmarks must keep moving
    progress = [values.get(n) for n in PROGRESS_COUNTERS] if values else None
    progress_ts = now
    if progress is not None and prev is not None and not restarted:
        prev_progress = [prev["mirror"]["metrics"].get(n) for n in PROGRESS_COUNTERS]
        if prev_progress == progress:
            progress_ts = _prior_progress_ts(prev)
    if progress is None and prev is not None:
        progress_ts = _prior_progress_ts(prev)
    derived["progress_ts"] = progress_ts
    derived["watch_stall_secs"] = now - progress_ts
    if derived["watch_stall_secs"] > slo["max_watch_stall_secs"]:
        violate("watch_stall", f"no source GET/bookmark progress for {derived['watch_stall_secs']:.0f}s")
    # memory leak versus this incarnation's baseline
    if rss is not None and not restarted:
        incarnation: list[int] = []
        for p in prior:
            if (p.get("derived") or {}).get("restart_detected"):
                incarnation = []
            r = (p.get("process") or {}).get("rss_bytes")
            if isinstance(r, int) and not isinstance(r, bool) and is_finite_number(r) and r >= 0:
                incarnation.append(r)
        n = int(slo["rss_baseline_samples"])
        if n and len(incarnation) >= n:
            base = median([float(x) for x in incarnation[:n]])
            derived["rss_baseline_bytes"] = int(base)
            if rss > base * (1 + slo["rss_growth_max_ratio"]) and rss - base > slo["rss_growth_min_bytes"]:
                violate("rss_leak", f"rss {rss} grew > {slo['rss_growth_max_ratio'] * 100:.0f}% over baseline {int(base)}")
    rec["violations"] = violations
    rec["healthy"] = not violations
    return rec


def cmd_check_health(ns: argparse.Namespace, env: Env) -> int:
    ledger_path = _ledger_path(ns)
    prior = read_ledger(ledger_path).records
    try:
        rec = evaluate_health(ns, env, prior)
    except SoakError:
        raise
    except Exception as exc:  # noqa: BLE001 - a crashed probe is an UNHEALTHY sample, never a dropped one
        now = env.now()
        rec = {"schema": LEDGER_SCHEMA, "ts": now, "time": iso(now), "healthy": False,
               "violations": [{"slo": "probe_exception", "detail": f"{type(exc).__name__}: {exc}"[:500]}]}
    try:
        json.dumps(rec, allow_nan=False)
    except ValueError as exc:  # a non-finite number slipped through: still an UNHEALTHY sample
        rec = {"schema": LEDGER_SCHEMA, "ts": rec["ts"], "time": rec.get("time"), "healthy": False,
               "violations": [{"slo": "probe_exception", "detail": f"non-finite value in sample: {exc}"[:500]}]}
    append_ledger(ledger_path, rec)
    env.out(json.dumps(rec, indent=2, sort_keys=True) + "\n")
    if not rec["healthy"]:
        env.log("SLO VIOLATION: " + "; ".join(f"{v['slo']}: {v['detail']}" for v in rec["violations"]))
    return EXIT_OK if rec["healthy"] else EXIT_FAIL


# ---------------------------------------------------------------------------
# soak-report
# ---------------------------------------------------------------------------


def build_report(ledger: Ledger, slo: dict[str, Any], now: float, allow_stale: bool = False) -> dict[str, Any]:
    recs = ledger.records
    target_secs = float(slo["soak_target_days"]) * 86400.0
    max_gap = float(slo["max_snapshot_gap_secs"])
    report: dict[str, Any] = {"schema": REPORT_SCHEMA, "generated": iso(now), "snapshots": len(recs),
                              "malformed_lines": ledger.malformed_lines, "torn_tail": ledger.torn_tail,
                              "soak_target_secs": target_secs, "mirror_contract": MIRROR_CONTRACT_COMMIT}
    reasons: list[str] = []
    if not recs:
        report.update({"verdict": "FAIL", "reasons": ["ledger has no snapshots"]})
        return report
    first, last = float(recs[0]["ts"]), float(recs[-1]["ts"])
    observed = max(last - first, 0.0)
    healthy_secs = 0.0
    unknown_secs = 0.0
    gaps = 0
    clock_breaks = 0
    identity_changes = 0
    skew = float(slo["max_clock_skew_secs"])
    future = [float(r["ts"]) for r in recs if float(r["ts"]) > now + skew]
    streak_start: Optional[float] = None
    longest = 0.0
    violation_counts: dict[str, int] = {}
    healthy_count = 0
    for i, rec in enumerate(recs):
        ts = float(rec["ts"])
        # A sample counts only when it is bound to a known (source, target)
        # identity pair (see `cluster_identity`).
        healthy = rec.get("healthy") is True and not rec.get("violations") and \
            identity_key(rec.get("identity")) is not None
        if healthy:
            healthy_count += 1
        for v in rec.get("violations") or []:
            violation_counts[v.get("slo", "?")] = violation_counts.get(v.get("slo", "?"), 0) + 1
        broken = False
        if i > 0:
            prev_ts = float(recs[i - 1]["ts"])
            gap = ts - prev_ts
            prev_key = identity_key(recs[i - 1].get("identity"))
            prev_healthy = recs[i - 1].get("healthy") is True and not recs[i - 1].get("violations") and \
                prev_key is not None
            if identity_key(rec.get("identity")) != prev_key:
                # Different source or target cluster (or a reused state dir):
                # soak time never carries across the change.
                identity_changes += 1
                broken = True
            if gap <= 0:
                clock_breaks += 1
                broken = True
            elif gap > max_gap:
                gaps += 1
                unknown_secs += gap
                broken = True
            elif prev_healthy and not broken:
                healthy_secs += gap
        if not healthy or broken:
            if streak_start is not None and i > 0:
                longest = max(longest, float(recs[i - 1]["ts"]) - streak_start)
            streak_start = ts if healthy else None
        elif streak_start is None:
            streak_start = ts
    current = (last - streak_start) if streak_start is not None else 0.0
    longest = max(longest, current)

    def series(path: tuple[str, ...]) -> list[float]:
        out = []
        for r in recs:
            cur: Any = r
            for p in path:
                cur = cur.get(p) if isinstance(cur, dict) else None
            if is_finite_number(cur):
                out.append(float(cur))
        return out

    def mx(path: tuple[str, ...]) -> Optional[float]:
        s = series(path)
        return max(s) if s else None

    # reset-aware error delta + restarts
    err_delta = 0.0
    restarts = 0
    prev_err: Optional[float] = None
    for r in recs:
        if (r.get("derived") or {}).get("restart_detected"):
            restarts += 1
        e = ((r.get("mirror") or {}).get("metrics") or {}).get("rk_shadow_mirror_errors_total")
        if is_finite_number(e):
            err_delta += (e - prev_err) if prev_err is not None and e >= prev_err else (0.0 if prev_err is None else e)
            prev_err = float(e)
    # drift verify cadence inside the current streak
    drift_ok = True
    drift_detail = "disabled"
    interval = float(slo["drift_verify_max_interval_secs"])
    if interval > 0:
        in_streak = [float(r["ts"]) for r in recs
                     if streak_start is not None and float(r["ts"]) >= streak_start
                     and (r.get("drift") or {}).get("checked") is True]
        if streak_start is None or not in_streak:
            drift_ok = False
            drift_detail = "no drift verification inside the current healthy streak"
        else:
            points = [streak_start] + in_streak + [last]
            worst = max(b - a for a, b in zip(points, points[1:]))
            drift_ok = worst <= interval
            drift_detail = f"{len(in_streak)} verify runs, max spacing {worst:.0f}s (limit {interval:.0f}s)"
    stale_secs = now - last
    stale = stale_secs > max_gap
    report.update({
        "first_snapshot": iso(first),
        "last_snapshot": iso(last),
        "observed_secs": observed,
        "healthy_snapshots": healthy_count,
        "healthy_secs": healthy_secs,
        "unknown_gap_secs": unknown_secs,
        "monitoring_gaps": gaps,
        "clock_regressions": clock_breaks,
        "identity_changes": identity_changes,
        "current_identity": (json.loads(identity_key(recs[-1].get("identity")) or "null")),
        "future_samples": len(future),
        "uptime_pct": round(100.0 * healthy_secs / observed, 4) if observed > 0 else 0.0,
        "current_healthy_streak_secs": current,
        "current_healthy_streak_start": iso(streak_start) if streak_start is not None else None,
        "longest_healthy_streak_secs": longest,
        "soak_progress_pct": round(min(100.0, 100.0 * current / target_secs), 4) if target_secs else 100.0,
        "last_sample_age_secs": stale_secs,
        "stale": stale,
        "drift": {
            "max_persistent_objects": mx(("drift", "persistent_objects")),
            "max_transient_objects": mx(("drift", "transient_objects")),
            "verify_runs": len(series(("drift", "persistent_objects"))),
            "cadence_ok": drift_ok,
            "cadence_detail": drift_detail,
        },
        "lag": {
            "max_watch_stall_secs": mx(("derived", "watch_stall_secs")),
            "max_pending_gvrs": mx(("mirror", "metrics", "rk_shadow_mirror_pending_gvrs")),
            "max_held_objects": mx(("mirror", "metrics", "rk_shadow_mirror_held_objects")),
            "max_unhealthy_watchers": mx(("mirror", "metrics", "rk_shadow_mirror_unhealthy_watchers")),
        },
        "errors": {
            "errors_total_delta": err_delta,
            "max_errors_per_hour": mx(("derived", "errors_per_hour")),
            "restarts": restarts,
        },
        "resources": {
            "rss_first_bytes": (series(("process", "rss_bytes")) or [None])[0],
            "rss_max_bytes": mx(("process", "rss_bytes")),
            "rss_last_bytes": (series(("process", "rss_bytes")) or [None])[-1],
            "max_open_fds": mx(("process", "open_fds")),
            "wal_max_bytes": mx(("storage", "wal_bytes")),
            "target_storage_db_max_bytes": mx(("target", "storage", "apiserver_storage_db_total_size_in_bytes")),
        },
        "violation_counts": violation_counts,
    })
    last_healthy = recs[-1].get("healthy") is True and not recs[-1].get("violations")
    if not last_healthy:
        reasons.append("latest snapshot is unhealthy: " + ", ".join(v.get("slo", "?") for v in recs[-1].get("violations") or []))
    if ledger.malformed_lines:
        reasons.append(f"{ledger.malformed_lines} malformed ledger lines")
    if stale and not allow_stale:
        reasons.append(f"last sample is {stale_secs:.0f}s old (> {max_gap:.0f}s): monitoring stopped")
    if future:
        reasons.append(f"{len(future)} ledger samples are dated after now + {skew:g}s clock-skew tolerance "
                       f"(latest {iso(max(future))}): untrustworthy timestamps")
    if reasons:
        verdict = "FAIL"
    elif current >= target_secs and drift_ok:
        verdict = "PASS"
    else:
        verdict = "IN_PROGRESS"
        if current >= target_secs and not drift_ok:
            reasons.append(drift_detail)
        else:
            reasons.append(f"healthy streak {current / 86400:.2f}d of {target_secs / 86400:.2f}d")
    report["verdict"] = verdict
    report["reasons"] = reasons
    return report


def cmd_soak_report(ns: argparse.Namespace, env: Env) -> int:
    slo = merge_slo(DEFAULT_SLO, ns.slo_config, ns.slo)
    path = _ledger_path(ns)
    if not os.path.exists(path):
        raise SoakError(f"ledger {path} does not exist", EXIT_FAIL)
    report = build_report(read_ledger(path), slo, env.now(), ns.allow_stale)
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if ns.report_out:
        _write_new_or_replace(ns.report_out, text)
    env.out(text)
    return {"PASS": EXIT_OK, "IN_PROGRESS": EXIT_IN_PROGRESS}.get(report["verdict"], EXIT_FAIL)


# ---------------------------------------------------------------------------
# rollback
# ---------------------------------------------------------------------------


def find_mirror_writers(env: Env) -> tuple[list[dict[str, Any]], list[str]]:
    """Running `rk-shadow-mirror` processes in a mutating mode (anything but
    `verify` / `--verify` / `--help`), plus visibility errors.

    Only a PID that vanished mid-scan (ENOENT/ESRCH/ENOTDIR) is skipped; a
    failed `/proc` enumeration or an unreadable `/proc/<pid>/cmdline`
    (EACCES/EPERM/anything else) is returned as an error, so the caller can
    never certify "zero writers" from incomplete visibility."""
    found: list[dict[str, Any]] = []
    errors: list[str] = []
    try:
        pids = [p for p in os.listdir(env.proc_root) if p.isdigit()]
    except OSError as exc:
        return found, [f"cannot enumerate {env.proc_root}: {exc}"]
    for pid in pids:
        try:
            with open(os.path.join(env.proc_root, pid, "cmdline"), "rb") as fh:
                argv = [a.decode("utf-8", "replace") for a in fh.read().split(b"\0") if a]
        except OSError as exc:
            if exc.errno in VANISHED_PID_ERRNOS:
                continue
            errors.append(f"{env.proc_root}/{pid}/cmdline unreadable: {exc}")
            continue
        if not argv or os.path.basename(argv[0]) != "rk-shadow-mirror":
            continue
        rest = argv[1:]
        if (rest[:1] == ["verify"]) or "--verify" in rest or any(a in ("-h", "--help", "help") for a in rest[:1]):
            continue
        found.append({"pid": int(pid), "argv": argv})
    return found, errors


def target_fingerprint(tgt: ReadOnlyKubectl, paths: Iterable[str]) -> tuple[Optional[str], str]:
    """Fingerprint of the target collections, or ``(None, reason)``.

    Every LIST must succeed with HTTP exactly 200 (:meth:`ReadOnlyKubectl.get_raw`:
    a 206/204/3xx/4xx/5xx or an unobserved status fails closed; an absent
    collection proves nothing), be complete (no `metadata.continue`) and carry a collection
    ``metadata.resourceVersion``, which is hashed too: a create+delete inside
    the quiet window leaves the item set unchanged but advances it."""
    h = hashlib.sha256()
    count = 0
    for path in paths:
        ok, doc = tgt.get_raw_json(path)
        if not ok or not isinstance(doc, dict):
            return None, f"{path}: LIST failed: {str(doc)[:200]}"
        items = doc.get("items")
        if not isinstance(items, list):
            return None, f"{path}: LIST response has no items list"
        md = doc.get("metadata")
        if not isinstance(md, dict):
            return None, f"{path}: LIST response has no collection metadata.resourceVersion"
        crv = md.get("resourceVersion")
        if not isinstance(crv, str) or not crv:
            return None, f"{path}: LIST response has no collection metadata.resourceVersion"
        nxt = md["continue"] if "continue" in md else ""
        if not isinstance(nxt, str):
            return None, f"{path}: LIST response has malformed metadata.continue {nxt!r:.80}"
        if nxt:
            return None, f"{path}: LIST response is a truncated page (metadata.continue set)"
        if "remainingItemCount" in md:
            rem = md["remainingItemCount"]
            if not isinstance(rem, int) or isinstance(rem, bool) or rem != 0:
                return None, f"{path}: LIST response has invalid metadata.remainingItemCount {rem!r:.80}"
        h.update(f"{path}|collection-rv|{crv}\n".encode())
        for item in items:
            if not isinstance(item, dict):
                return None, f"{path}: non-object item in LIST response"
            md = item.get("metadata") or {}
            h.update(f"{path}|{md.get('namespace', '')}|{md.get('name', '')}|{md.get('uid', '')}|"
                     f"{md.get('resourceVersion', '')}\n".encode())
            count += 1
    return h.hexdigest(), f"{count} objects"


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(MIB), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_excl(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def cmd_rollback(ns: argparse.Namespace, env: Env) -> int:
    _require(ns, "target_kubeconfig", "state_dir", "mirror_unit")
    _validate_unit_name(ns.mirror_unit, ".service")
    if not os.path.isdir(ns.state_dir):
        raise SoakError(f"--state-dir {ns.state_dir} does not exist")
    metrics_url, readyz_url = _status_urls(ns)
    stamp = _dt.datetime.fromtimestamp(env.now(), tz=_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    fdir = os.path.join(ns.state_dir, "forensics", f"rollback-{stamp}")
    sysctl = _systemctl(ns.systemd_scope)
    plan = [
        "scrape mirror /metrics + /readyz (pre-stop evidence)",
        " ".join(sysctl + ["stop", ns.mirror_unit]),
        *([" ".join(sysctl + ["disable", ns.mirror_unit])] if ns.disable else []),
        "verify unit inactive, no mutating rk-shadow-mirror process, status port closed",
        "re-verify live target endpoint and anchor namespace UIDs against preflight identity pin",
        f"verify target quiescent over {ns.quiesce_secs:g}s (read-only object fingerprint)",
        f"preserve ledger, scrape, journal{'' if ns.skip_wal_copy or not ns.target_wal_dir else ', target WAL'} in {fdir}",
        "the source cluster is never contacted",
    ]
    if ns.dry_run:
        env.out(json.dumps({"schema": ROLLBACK_SCHEMA, "dry_run": True, "plan": plan}, indent=2) + "\n")
        return EXIT_OK
    os.makedirs(os.path.join(ns.state_dir, "forensics"), mode=0o700, exist_ok=True)
    try:
        os.mkdir(fdir, 0o700)  # never reuse/overwrite an existing bundle
    except FileExistsError:
        raise SoakError(f"forensic bundle {fdir} already exists; refusing to overwrite", EXIT_FAIL) from None
    steps: list[Check] = []
    # 1. pre-stop evidence
    for name, url in (("pre-stop-metrics.prom", metrics_url), ("pre-stop-readyz.txt", readyz_url)):
        st, body = env.http_get(url, 10.0)
        _write_excl(os.path.join(fdir, name), f"# GET {url} -> {st}\n{body}".encode())
    # 2. stop
    rc, out, err = env.run(sysctl + ["stop", ns.mirror_unit], 120.0)
    steps.append(Check("systemctl_stop", rc == 0, (err or out).strip()[:300]))
    if ns.disable:
        rc, out, err = env.run(sysctl + ["disable", ns.mirror_unit], 60.0)
        steps.append(Check("systemctl_disable", rc == 0, (err or out).strip()[:300]))
    # 3. no writers left
    props, perr = systemd_show(env, ns.systemd_scope, ns.mirror_unit, ("ActiveState", "MainPID"))
    props = props or {}
    inactive = props.get("ActiveState") in ("inactive", "failed") and props.get("MainPID", "0") in ("0", "")
    steps.append(Check("unit_inactive", inactive, perr or json.dumps(props, sort_keys=True)))
    writers, proc_errors = find_mirror_writers(env)
    steps.append(Check("no_mirror_writer_processes", not writers and not proc_errors,
                       json.dumps({"writers": writers, "visibility_errors": proc_errors})[:800]))
    host, port = url_hostport(readyz_url)
    port_open = env.tcp_open(host, port, 2.0)
    steps.append(Check("status_port_closed", not port_open, f"{host}:{port} {'open' if port_open else 'closed'}"))
    # 4. target identity re-verification + quiescence (read-only GETs via the TARGET kubeconfig only)
    tgt = ReadOnlyKubectl(env, ns.kubectl, ns.target_kubeconfig, ns.target_context)
    pin, pin_err = read_identity_pin(ns.state_dir)
    t_id, t_err = cluster_identity(tgt)
    if pin is None:
        id_ok, id_detail = False, pin_err
    elif t_id is None:
        id_ok, id_detail = False, f"live target identity unreadable: {t_err}"
    else:
        pinned_tgt = pin["target"]
        id_ok = (t_id == pinned_tgt)
        id_detail = (
            f"live target identity matches preflight pin ({t_id['endpoint']})"
            if id_ok else
            f"live target identity {json.dumps(t_id, sort_keys=True)} != pinned target "
            f"{json.dumps(pinned_tgt, sort_keys=True)}; refusing to certify quiescence"
        )
    steps.append(Check("target_identity_match", id_ok, id_detail))
    if not id_ok:
        steps.append(Check("target_quiescent", False,
                           "skipped: live target identity did not match preflight pin"))
    else:
        paths = ns.quiesce_path or list(DEFAULT_QUIESCE_PATHS)
        fp1, d1 = target_fingerprint(tgt, paths)
        env.sleep(ns.quiesce_secs)
        fp2, d2 = target_fingerprint(tgt, paths)
        quiet = fp1 is not None and fp1 == fp2
        steps.append(Check("target_quiescent", quiet,
                           f"fingerprint {'unchanged' if quiet else 'changed or unreadable'} ({d1}; {d2})"))
    # 5. forensics
    manifest: dict[str, Any] = {}
    ledger_path = ns.ledger_out or os.path.join(ns.state_dir, "soak-ledger.jsonl")
    if os.path.isfile(ledger_path):
        dst = os.path.join(fdir, "soak-ledger.jsonl")
        shutil.copy2(ledger_path, dst)
        steps.append(Check("ledger_preserved", _sha256_file(dst) == _sha256_file(ledger_path), dst))
    else:
        steps.append(Check("ledger_preserved", False, f"{ledger_path} missing"))
    jargv = ["journalctl", "--no-pager", "-n", "20000", "-o", "short-iso"]
    jargv += (["--user-unit", ns.mirror_unit] if ns.systemd_scope == "user" else ["-u", ns.mirror_unit])
    rc, out, err = env.run(jargv, 120.0)
    _write_excl(os.path.join(fdir, "journal.txt"), (out if rc == 0 else f"# journalctl exit {rc}: {err}").encode())
    if ns.target_wal_dir and not ns.skip_wal_copy:
        if not os.path.isdir(ns.target_wal_dir):
            steps.append(Check("wal_snapshot", False, f"{ns.target_wal_dir} missing"))
        else:
            need, serr = dir_size(ns.target_wal_dir)
            free = env.disk_usage(fdir).free
            if need is None:
                steps.append(Check("wal_snapshot", False, f"{serr}; not copied"))
            elif free < need * 1.1 + 64 * MIB:
                steps.append(Check("wal_snapshot", False, f"need {need} bytes (+10%), only {free} free; not copied"))
            else:
                try:
                    shutil.copytree(ns.target_wal_dir, os.path.join(fdir, "target-wal"), symlinks=True)
                except (shutil.Error, OSError) as exc:
                    steps.append(Check("wal_snapshot", False, f"WAL copy incomplete: {str(exc)[:300]}"))
                else:
                    steps.append(Check("wal_snapshot", True,
                                       f"{need} bytes copied after the mirror stopped (crash-consistent; "
                                       "stop the target first for a byte-exact image)"))
    for root, _dirs, files in os.walk(fdir):
        for f in sorted(files):
            p = os.path.join(root, f)
            manifest[os.path.relpath(p, fdir)] = {"sha256": _sha256_file(p), "bytes": os.path.getsize(p)}
    ok = all(c.ok for c in steps)
    report = {"schema": ROLLBACK_SCHEMA, "ok": ok, "time": iso(env.now()), "forensics_dir": fdir,
              "plan": plan, "steps": [c.as_dict() for c in steps], "manifest": manifest}
    _write_excl(os.path.join(fdir, "rollback-report.json"), (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
    env.out(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return EXIT_OK if ok else EXIT_FAIL


COMMANDS: dict[str, Callable[[argparse.Namespace, Env], int]] = {
    "preflight": cmd_preflight,
    "start-verified": cmd_start_verified,
    "render-unit": cmd_render_unit,
    "check-health": cmd_check_health,
    "soak-report": cmd_soak_report,
    "rollback": cmd_rollback,
}


def main(argv: Optional[list[str]] = None, env: Optional[Env] = None) -> int:
    env = env or Env()
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        ns = parse_args(argv)
        return COMMANDS[ns.command](ns, env)
    except SoakError as exc:
        env.log(f"error: {exc}")
        return exc.code


if __name__ == "__main__":
    sys.exit(main())
