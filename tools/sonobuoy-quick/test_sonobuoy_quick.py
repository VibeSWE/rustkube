#!/usr/bin/env python3
"""Phase-2 test-gate `test-sonobuoy-quick` (docs/build-graph/graph.yaml):
"sonobuoy quick mode passes" -- UNMODIFIED upstream Sonobuoy runs
`sonobuoy run --mode quick` against a real RustKube cluster and the run is
judged from its own results tarball.

Pins (`versions.json`, never edited at run time):
  * Sonobuoy release archive URL + archive SHA-256 (publisher checksums.txt)
    + SHA-256 of the extracted `sonobuoy` binary, per platform.
  * Digest-pinned images: Kubernetes conformance image `v1.37.3`, Sonobuoy
    aggregator/worker image, systemd-logs DaemonSet plugin image.
  * kubectl v1.37.3 comes from `tools/kubectl-skew-harness/versions.json`.
Pinned archives are downloaded into `--cache-dir`, but nothing is ever
executed from the cache: each artifact is copied into a private 0700 stage
directory, re-hashed THERE against the pin, and only the staged, verified
binary is run.

Modes (exactly one):
  --kubeconfig PATH     an existing 1-node or 2-node RustKube cluster. The
                        server must identify as RustKube
                        (`serverVersion.gitCommit == "rustkube"` AND
                        `serverVersion.compiler == "rustc"`); any other
                        control plane (K3s, kind, ...) is refused unless
                        `--allow-control` is given for a baseline comparison,
                        and such a run never counts for the gate
                        (`counts_for_gate: false` in the report).
  --node-local          boots the shipped release `rustkube server
                        --single-node --spawn-runtime` from `--bin-dir` with
                        real containers, CNI, rk-proxy and unmodified stock
                        CoreDNS (helpers shared with tools/coredns-stock/),
                        waits for /readyz, CoreDNS Ready and the node Ready,
                        then runs the same gate against its admin kubeconfig.
                        Needs root on a Linux node.
  --ssh-host HOST       streams the harness, its pin files and the
                        `--bin-dir` binaries to HOST over one ssh session into
                        an exclusive `mktemp -d` directory, runs
                        `--node-local` there through `sudo -n python3 -I -B`
                        and returns the JSON report on stdout. The stage is
                        length-framed (`<bytes>\n` + exactly that many tar
                        bytes, read with `head -c`) so the SSH stdin stays
                        open as the remote run's `--stdin-lifeline`: SIGTERM/
                        SIGINT/SIGHUP to the local harness close it, the
                        remote run cancels with its full cluster + host
                        teardown, and the local harness waits for that
                        (bounded) before killing the ssh process group.

Gate flow (both cluster modes):
  1. Server identity (`kubectl version -o json`) and node inventory.
  2. Pre-flight: the `sonobuoy` namespace, `e2e-framework` namespaces and
     `component=sonobuoy` cluster RBAC must NOT exist. A dirty cluster is
     refused WITHOUT deleting anything (we only ever delete what we created).
  3. Ownership claim: the harness itself creates the `sonobuoy` namespace
     (`kubectl create -f`, atomic: a concurrent creator gets 409
     AlreadyExists) carrying a fresh random `rk-sonobuoy-run-id=<24 hex>`
     label + annotation and the `pod-security.kubernetes.io/enforce:
     privileged` label Sonobuoy's own manifest sets (the systemd-logs
     DaemonSet needs it; `sonobuoy run` does not relabel an existing
     namespace), and records the server-assigned UID. A run that loses this
     race stops WITHOUT running or deleting anything.
  4. `sonobuoy run --skip-preflight --mode quick --kubernetes-version
     v1.37.3 --wait=<m>` with the pinned images into the claimed namespace
     (no forced JSON content type: clients negotiate as they would against
     upstream; Sonobuoy's own preflight would refuse the namespace we
     pre-created, our pre-flight above replaces it).
  5. `sonobuoy status --json`, `sonobuoy retrieve`, `sonobuoy results
     <tarball> --plugin e2e` (report), `sonobuoy results <tarball> --plugin
     e2e --mode detailed`, and the harness's own parse of every
     `plugins/e2e/results/*/junit*.xml` inside the tarball.
  6. ALWAYS (`finally`, pass or error, once the namespace was claimed):
     re-read the `sonobuoy` namespace; delete it ONLY if its UID and run-id
     annotation are still ours (any mismatch, absence or read error skips
     the namespace delete and FAILs the run). This run's own ClusterRole/
     ClusterRoleBinding are revoked INDEPENDENTLY of the namespace (each
     proven ours by its own recorded UID + run-id markers and deleted with
     its own UID precondition, binding first), also after the namespace
     vanished, was replaced, or its DELETE was refused. On the `--node-local` cluster this
     harness booted and exclusively owns: `sonobuoy delete --namespace
     sonobuoy --all --wait=<m>`. On a shared `--kubeconfig` cluster the
     harness pre-creates a run-specific ClusterRole and ClusterRoleBinding
     (`sonobuoy-serviceaccount-sonobuoy-<run_id[:12]>`, stamped with our unique
     `rustkube.io/sonobuoy-run-id=<run_id>` label and annotation, with the
     ClusterRoleBinding referencing that run-specific ClusterRole so a
     pre-existing unlabeled foreign ClusterRoleBinding pointing at
     `sonobuoy-serviceaccount-sonobuoy` can never be activated) via create-only
     POST (a create intent is recorded BEFORE each POST and the POST + UID
     record run with cancellation deferred, so an interrupted POST is
     reconciled at teardown), records their exact create-response UIDs, and
     runs `sonobuoy run --rbac=Disable`. At teardown, NO name-only delete is
     ever issued: live RBAC from both the label selector AND direct by-(kind,
     name) GETs of every recorded claim in `owner["rbac"]` (also when the
     label-selected LIST fails) is verified against THIS run's recorded
     `(kind, name, uid)` claim table AND `component=sonobuoy`,
     `namespace=sonobuoy`, and `rustkube.io/sonobuoy-run-id` label + annotation
     (any foreign or marker-stripped RBAC is refused and NEVER deleted); each
     provably-ours RBAC object is deleted FIRST (binding, then role) with its
     own recorded UID precondition and its absence is CONFIRMED (404 or a
     different UID for every claim, no unresolved create intent); only then
     does `kubectl delete --raw /api/v1/namespaces/sonobuoy` carry
     `DeleteOptions.preconditions.uid` = our claim UID (409 Conflict: the
     replacement survives). An unproven revocation SKIPS the namespace DELETE
     and FAILs (a recreated namespace never inherits a live grant). Every RBAC
     create carries a fresh secret per-run nonce label: a lost-response create
     is adopted ONLY by that nonce, and one that never got a definitive server
     response stays `unresolved_rbac` (a FAIL), re-checked until teardown ends. Then verify that the `sonobuoy` namespace
     is gone and no `e2e-framework` namespace, `component=sonobuoy` ClusterRole/
     ClusterRoleBinding, live claimed RBAC (checked directly by kind+name), or
     sonobuoy CRD is left behind (on a shared cluster a leftover that cannot be
     attributed to this run FAILs the run and is never deleted).
  7. Pure `judge_*` functions turn the recorded evidence into failures.

PASS requires ALL of: aggregator status `complete`; e2e plugin
`complete`/`passed`; the systemd-logs DaemonSet plugin ran on >= 1 (or
exactly `--expect-nodes`) distinct inventoried nodes, every entry
`complete`/`passed` with a `result-counts` object holding `passed` >= 1 and
zero failed/errors (an absent or non-object `result-counts` FAILs; every
other plugin entry needs a `result-counts` object too); results report `Status:
passed`, `Failed: 0`, its Total/Passed/Failed/Skipped counts equal to the
JUnit counts; detailed results whose counts AND exact multiset of
`(testcase name, normalized status)` equal the JUnit's; JUnit with zero
failures/errors, >= 1 spec actually run (an empty 0-test report is a FAIL),
>= 1 passed `[Conformance]` test and the quick-mode focus test passed; the
retrieved tarball matching the aggregator's `tar-info.sha256` when reported;
teardown verified (ownership proven, delete ok, nothing left); and for the
host: a clean SIGTERM server exit with rc 0, its nftables table gone,
ip_forward/cgroup restored, no mount left beneath the per-run work dir
(/proc/self/mounts parsed as bytes split on `\\n` only; scanned under both
its literal and its symlink-resolved path; a path that cannot be resolved
is treated as still mounted) and that dir removed. The per-run dir is
pinned at creation with open `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` file
descriptors (`WorkDirPin`: `dir_fd` + `parent_fd` + basename + `mnt_id` +
canonical target) kept open until teardown finishes so its inode cannot be
reused; teardown re-verifies that identity before every individual unmount
step (walking mount components without following symlinks) and removes the
dir via `O_NOFOLLOW` directory fds while refusing to cross any child whose
`(st_dev, mnt_id)` differs (including same-filesystem bind mounts). `--keep-workdir` (forwarded over
`--ssh-host` too) still runs and verifies the mount teardown, keeps only
the files, and such a run never counts for the gate. `--server-arg=--flag`
(repeatable, forwarded over `--ssh-host` too) appends release-server flags
AFTER the defaults, so the last occurrence wins (`--wal-fdatasync=false`
restores the production WAL start-up probe); they are recorded verbatim as
`server_extra_args` and such a run never counts for the gate either. The node runtime dir
(`/run/rksq-*`, sandbox namespace bind mounts) is created + pinned and torn
down by the same mount-aware code; a leaked mount or removal error there
FAILs the run. Ginkgo suite markers are judged before any testcase counts:
`DryRun=true`, `SuiteSucceeded=false` or a special suite failure reason in
the JUnit `<properties>` is a FAIL. Any verdict other than `PASS` forces
`counts_for_gate: false` on every path (`seal_report`).

Gate eligibility (`gate_exclusions`): the graph node requires a 2-node
cluster, so `counts_for_gate: true` additionally needs a RustKube server,
>= 2 inventoried Ready nodes AND successful systemd-logs DaemonSet results
from >= 2 of them. A single-node (`--node-local`/`--ssh-host`, or a 1-node
`--kubeconfig`) PASS is a valid smoke pass reported with
`counts_for_gate: false` and its reasons in `gate_exclusions`. The
`--ssh-host` wrapper never trusts the remote `counts_for_gate`: it forces
`false` with an explicit single-node reason and re-judges the remote evidence.

Cancellation (`Cancellation`/`CANCEL`): the first SIGTERM/SIGINT/SIGHUP
unwinds the run phase; the namespace claim, each RBAC create + UID record,
every process spawn + its registration, cluster cleanup + verification, host
cleanup, report finalization and publication are critical sections in which
signals are only recorded. A cancelled run still tears everything down and
publishes ONE report marked `cancelled` (FAIL, never counts) with exit status
`128+n`. Commands run in their own process group; a timeout kills the whole
group (SIGTERM then SIGKILL, until the group is empty, the leader kept
unreaped so its PGID cannot be reused; a group whose leader was reaped
elsewhere is never signalled by number: `leader_lost` FAILs) and bounds the
final pipe drain; only the wait itself is cancellable, never the escalation.
The report is staged in a unique `O_CREAT | O_EXCL | O_NOFOLLOW` temp file
(through a pinned parent-dir fd) and fsynced; with SIGTERM/SIGINT/SIGHUP
kernel-blocked a last cancellation check runs (also for stdout-only output),
then it is committed (`rename` + parent-dir `fsync`, any error a FAIL that
retracts the destination) and ONLY THEN printed on stdout; a later signal or
a broken stdout pipe can never change the exit status of the committed
report (`publish_final`). The exit status is derived locally (a remote
`cancelled.exit_status` is never trusted).

The JSON report (`--report-out`, and stdout) records server version, node
count, Sonobuoy version + SHA-256s, image pins, the parsed JUnit test list
with durations, teardown verification and the explicit `PASS`/`FAIL` verdict.
Exit status: 0 PASS, 1 FAIL, 2 usage error, 128+n cancelled by signal n.

Runtime verdicts never rely on Python `assert` (safe under PYTHONOPTIMIZE=1).
Nothing here names a host, address, key or path of any particular machine:
every location is a CLI flag.

Offline unit tests: `python3 -m unittest discover -s tools/sonobuoy-quick
-p 'test_unit.py' -v`.
"""

from __future__ import annotations

import argparse
import calendar
import ctypes
import dataclasses
import hashlib
import importlib.util
import inspect
import io
import json
import os
import pathlib
import platform
import re
import secrets
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from typing import Any, Callable, Sequence

HERE = pathlib.Path(__file__).resolve().parent
TOOLS = HERE.parent
REPO_ROOT = TOOLS.parent
VERSIONS_FILE = HERE / "versions.json"
SKEW_VERSIONS = TOOLS / "kubectl-skew-harness" / "versions.json"
COREDNS_GATE = TOOLS / "coredns-stock" / "test_coredns_stock.py"

GATE = "test-sonobuoy-quick"
K8S_VERSION = "v1.37.3"
SONOBUOY_NS = "sonobuoy"
E2E_PLUGIN = "e2e"
DAEMONSET_PLUGIN = "systemd-logs"
# E2E_FOCUS of `sonobuoy gen --mode quick` (v0.57.x): the single spec quick mode runs.
QUICK_FOCUS = "Pods should be submitted and removed"
CONFORMANCE_TAG = "[Conformance]"
RUSTKUBE_GIT_COMMIT = "rustkube"
RUSTKUBE_COMPILER = "rustc"
RUSTKUBE_MINOR = "37"
SONOBUOY_COMPONENT_LABEL = "component=sonobuoy"
E2E_NAMESPACE_LABEL = "e2e-framework"
# Label + annotation key proving which harness run created the `sonobuoy` namespace.
RUN_ID_KEY = "rk-sonobuoy-run-id"
# Label + annotation key proving which harness run created the shared-cluster RBAC objects.
RBAC_RUN_ID_KEY = "rustkube.io/sonobuoy-run-id"
# Label carrying a fresh per-run SECRET (never derivable from the run id, the
# RBAC name or the manifest body) on every RBAC create: the ONLY proof that a
# live object behind a lost POST response is the one our POST created
# (`adopt_sent_rbac_intents`). Kept out of the JSON report (`compact_report`).
RBAC_NONCE_KEY = "rustkube.io/sonobuoy-quick-nonce"
RBAC_NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
SONOBUOY_SA_NAME = "sonobuoy-serviceaccount"
SONOBUOY_RBAC_NAME = f"{SONOBUOY_SA_NAME}-{SONOBUOY_NS}"
RUN_ID_RE = re.compile(r"^[0-9a-f]{24}$")
# Sonobuoy v0.57.5's generated manifest labels its namespace with this (the
# systemd-logs DaemonSet is privileged); `sonobuoy run` adopts a pre-existing
# namespace as-is, so the harness's claim must carry it.
POD_SECURITY_ENFORCE_LABEL = ("pod-security.kubernetes.io/enforce", "privileged")
PROC_MOUNTS = pathlib.Path("/proc/self/mounts")

# Untrusted-input bounds for the results tarball.
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_TAR_MEMBERS = 50_000
MAX_BINARY_BYTES = 512 * 1024 * 1024
JUNIT_MEMBER_RE = re.compile(r"^plugins/e2e/results/[^/]+/junit[^/]*\.xml$")
# Ginkgo v2 suite-level nodes reported as JUnit testcases; they are not specs.
SUITE_NODE_RE = re.compile(
    r"^\[(?:SynchronizedBeforeSuite|SynchronizedAfterSuite|BeforeSuite|AfterSuite|"
    r"ReportBeforeSuite|ReportAfterSuite|DeferCleanup \(Suite\))\]"
)
FAILED_STATUSES = frozenset({"failed", "panicked", "interrupted", "aborted", "timedout", "error"})
SKIPPED_STATUSES = frozenset({"skipped", "pending", "disabled"})
PASSED_STATUSES = frozenset({"passed", ""})

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DIGEST_IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*(?::[0-9]+)?/?[a-z0-9._/-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$")
SSH_HOST_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.@:%\[\]-]*$")

# Node-local cluster (mirrors tools/coredns-stock, distinct names so both can coexist).
REQUIRED_BINS = ("rustkube", "rustkube-server-single", "rustkube-anchor", "rustkube-rt", "rustkube-launch")
NODE_NAME = "rk-sonobuoy-node"
NODE_RUN_PREFIX = "rk-sonobuoy-run-"
DEFAULT_POD_CIDR = "10.244.0.0/16"
DEFAULT_CNI_BRIDGE = "rksq0"
DEFAULT_REMOTE_CACHE = "/var/cache/rustkube-sonobuoy-quick"


class GateError(RuntimeError):
    """A verification failure (never raised via `assert`)."""


def check(condition: bool, message: str) -> None:
    if not condition:
        raise GateError(message)


def log(msg: str) -> None:
    # A dropped SSH session closes our stderr: EPIPE must never abort teardown.
    try:
        print(f"[{GATE}] {msg}", file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass


class Cancellation:
    """SIGTERM/SIGHUP/SIGINT handling shared by every mode.

    Outside a critical section the FIRST signal unwinds as
    `SystemExit(128+n)` so `finally` teardown runs. While `deferring` is set
    (cluster claim, cluster cleanup + verification, host cleanup, SSH remote
    teardown) and after the first cancellation was raised, signals are only
    RECORDED in `pending`: nothing interrupts a GET/DELETE/umount half-way.
    `release()` restores the previous handlers ONLY after all teardown has
    completed and then re-raises the deferred cancellation.

    Critical sections are entered with a plain attribute store
    (`CANCEL.deferring = True`) as the FIRST statement of the `finally`
    block: CPython runs Python-level signal handlers only at call/backward-jump
    boundaries, so no handler can fire between the `finally` and the store.
    Handlers are Python callables (never `SIG_IGN`), so children spawned
    during teardown keep default signal dispositions and `_kill_group` can
    still terminate them.

    Resource creation follows the same rule: every `Popen` (commands, the
    node-local server, ssh) and every RBAC create + UID record runs with
    `deferring` set, and the deferred cancellation is delivered
    (`checkpoint()`) only once the new resource is registered with the code
    that tears it down. `main` keeps deferral on through report finalization
    and publication (`publish_final`)."""

    SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)

    def __init__(self) -> None:
        self.prev: dict[int, Any] = {}
        self.installed = False
        self.deferring = False
        self.raised = False
        # Set only around an interruptible stdout write during publication:
        # a signal aborts that write (never the already-fixed verdict).
        self.interrupt_io = False
        self.pending: list[int] = []

    def install(self) -> bool:
        """Install the handlers; returns False (a no-op that keeps every
        recorded signal) when they are already installed, so `run_local` /
        `run_remote` called from `main` share `main`'s cancellation state."""
        if self.installed:
            return False
        self.pending, self.raised, self.deferring, self.interrupt_io = [], False, False, False
        for s in self.SIGNALS:
            self.prev[s] = signal.signal(s, self._handle)
        self.installed = True
        return True

    def _handle(self, signum: int, _frame: Any) -> None:
        self.pending.append(signum)
        if self.interrupt_io:
            self.interrupt_io = False
            raise _IoInterrupted(signum)
        if self.deferring or self.raised:
            return  # recorded; delivered by checkpoint()/release()
        self.raised = True
        raise SystemExit(128 + signum)

    def checkpoint(self) -> None:
        """Deliver a cancellation deferred by a finished critical section."""
        if self.pending and not self.raised:
            self.raised = True
            raise SystemExit(128 + self.pending[0])

    def first_signal(self) -> int | None:
        """The first recorded cancellation signal, if any."""
        return self.pending[0] if self.pending else None

    def restore(self) -> list[int]:
        """Restore the previous handlers and return EVERY signal recorded
        until restoration completed, without raising.

        The hand-off is ATOMIC: SIGTERM/SIGINT/SIGHUP are kernel-blocked
        (`pthread_sigmask(SIG_BLOCK)`) across the whole restoration. Deferral
        is forced on first, so a signal our Python handler already caught is
        only recorded (`signal.signal` runs pending Python handlers before
        swapping, while ours is still installed). A signal that arrives while
        blocked stays kernel-pending -- it can NEVER reach a handler restored
        half-way through the loop.

        Order (Astra R9 P1-7): restoring a `SIG_IGN` disposition DISCARDS a
        kernel-pending signal of that kind, so the hand-off snapshot is taken
        while the harness handlers are STILL installed:
          1. drain (`sigtimedwait(..., 0)`) every kernel-pending signal FIRST;
          2. per signal, drain once more immediately before its previous
             disposition is restored (nothing pending is ever handed to a
             `SIG_IGN` swap), then restore it;
          3. drain again before the mask is lifted, so a signal that arrived
             during step 2 under a non-ignoring restored disposition is
             returned too.
        Only signals arriving after the mask is lifted reach the restored
        handlers."""
        self.deferring = True
        self.interrupt_io = False
        if not self.installed:
            pending = self.pending
            self.prev, self.deferring, self.raised, self.pending = {}, False, False, []
            return list(pending)
        old_mask = block_cancel_signals()
        try:
            self.pending.extend(drain_blocked_signals())  # 1. snapshot, our handlers still installed
            for s, h in list(self.prev.items()):
                self.pending.extend(drain_blocked_signals())  # 2. never let a SIG_IGN swap discard one
                signal.signal(s, h)
            self.pending.extend(drain_blocked_signals())  # 3. arrived during the swaps
            pending = self.pending
            self.prev, self.installed, self.deferring, self.raised = {}, False, False, False
            self.pending = []
        finally:
            unblock_signals(old_mask)
        return list(pending)

    def release(self) -> None:
        """Restore the previous handlers (after ALL teardown) and re-raise a
        deferred or already-raised cancellation as `SystemExit(128+n)`."""
        pending = self.restore()
        if pending:
            raise SystemExit(128 + pending[0])


class _IoInterrupted(Exception):
    """A signal arrived during an interruptible stdout write (`write_stdout`)."""


# Cancellation signals as plain ints (`exit_status` validates a report's
# `cancelled.signal` against exactly these).
CANCEL_SIGNUMS = frozenset(int(s) for s in Cancellation.SIGNALS)


def block_cancel_signals() -> set[int] | None:
    """Kernel-block SIGTERM/SIGINT/SIGHUP in the calling (main) thread and
    return the previous mask (None where `pthread_sigmask` is unavailable).
    The call itself is a Python call boundary: a signal our Python handler
    already caught runs (and is recorded) before this returns."""
    try:
        return signal.pthread_sigmask(signal.SIG_BLOCK, Cancellation.SIGNALS)
    except (AttributeError, OSError, ValueError):
        return None


def drain_blocked_signals() -> list[int]:
    """Consume (never deliver) every SIGTERM/SIGINT/SIGHUP that is
    kernel-pending while blocked, in arrival order of their kinds."""
    out: list[int] = []
    sigwait = getattr(signal, "sigtimedwait", None)
    if sigwait is None:
        return out
    while True:
        try:
            info = sigwait(Cancellation.SIGNALS, 0)
        except (OSError, ValueError):
            break
        if info is None:
            break
        out.append(int(info.si_signo))
    return out


def unblock_signals(old_mask: set[int] | None) -> None:
    if old_mask is None:
        return
    try:
        signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
    except (AttributeError, OSError, ValueError):
        pass


CANCEL = Cancellation()

# Process-group teardown problems (`_kill_group` "leader_lost": a group whose
# leader was already reaped is never signalled by its numeric PGID). `main`
# clears this per invocation and `publish_final` folds every entry into the
# report as a FAIL.
PROCESS_TEARDOWN_PROBLEMS: list[str] = []


# ---------------------------------------------------------------------------
# Pins, download cache and verified staging
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ToolPin:
    name: str
    version: str
    url: str
    sha256: str  # SHA-256 of the downloaded artifact (archive or raw binary)
    member: str | None  # archive member holding the binary; None for a raw binary
    binary_sha256: str  # SHA-256 of the executable that is actually run


def host_platform() -> str:
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine, machine)
    return f"{platform.system().lower()}/{arch}"


def load_json(path: pathlib.Path) -> dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    check(isinstance(doc, dict), f"{path}: top level is not an object")
    return doc


def validate_pin_fields(name: str, version: str, art: dict[str, Any]) -> None:
    url = art.get("url")
    check(isinstance(url, str) and url.startswith("https://"), f"{name} {version}: pin url must be https")
    keys = ("sha256", "binary_sha256") if art.get("member") else ("sha256",)
    for key in keys:
        val = art.get(key)
        check(isinstance(val, str) and bool(SHA256_RE.match(val)), f"{name} {version}: pin {key} is not a SHA-256 hex digest")


def sonobuoy_pin(versions: dict[str, Any], plat: str) -> ToolPin:
    spec = versions.get("sonobuoy")
    check(isinstance(spec, dict), "versions.json: missing sonobuoy section")
    version = spec.get("version")
    check(isinstance(version, str) and version.startswith("v"), "versions.json: bad sonobuoy version")
    art = (spec.get("artifacts") or {}).get(plat)
    check(isinstance(art, dict), f"no pinned sonobuoy artifact for {plat}")
    validate_pin_fields("sonobuoy", version, art)
    check(art.get("member") == "sonobuoy", "sonobuoy pin must extract the `sonobuoy` archive member")
    check(f"/{version}/" in art["url"], f"sonobuoy pin url does not belong to release {version}")
    return ToolPin("sonobuoy", version, art["url"], art["sha256"], art["member"], art["binary_sha256"])


def kubectl_pin(versions: dict[str, Any], skew: dict[str, Any], plat: str) -> ToolPin:
    ref = versions.get("kubectl") or {}
    slot = ref.get("slot")
    spec = (skew.get("kubectl") or {}).get(slot)
    check(isinstance(spec, dict), f"kubectl slot {slot!r} missing from the kubectl-skew-harness pins")
    check(spec.get("version") == ref.get("version"), f"kubectl pin drift: skew pins {spec.get('version')}, gate wants {ref.get('version')}")
    art = (spec.get("artifacts") or {}).get(plat)
    check(isinstance(art, dict), f"no pinned kubectl {slot} artifact for {plat}")
    check(art.get("member") is None, "kubectl pin must be a raw binary")
    validate_pin_fields("kubectl", spec["version"], art)
    return ToolPin("kubectl", spec["version"], art["url"], art["sha256"], None, art["sha256"])


def image_pins(versions: dict[str, Any]) -> dict[str, str]:
    images = versions.get("images") or {}
    out: dict[str, str] = {}
    for key in ("conformance", "sonobuoy", "systemd_logs"):
        ref = images.get(key)
        check(isinstance(ref, str) and bool(DIGEST_IMAGE_RE.match(ref)), f"versions.json: image {key} must be tag@sha256-pinned")
        out[key] = ref
    check(f":{K8S_VERSION}@" in out["conformance"], f"conformance image is not {K8S_VERSION}")
    sono_version = (versions.get("sonobuoy") or {}).get("version")
    check(f":{sono_version}@" in out["sonobuoy"], "sonobuoy image tag does not match the pinned CLI version")
    return out


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def default_fetch(url: str, dest: pathlib.Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "rustkube-sonobuoy-quick"})
    with urllib.request.urlopen(req, timeout=300) as resp, open(dest, "xb") as out:
        shutil.copyfileobj(resp, out, 1 << 20)


def trusted_uids() -> frozenset[int]:
    uids = {os.geteuid(), 0}
    sudo_uid = os.environ.get("SUDO_UID", "")
    if os.geteuid() == 0 and sudo_uid.isdigit():
        uids.add(int(sudo_uid))
    return frozenset(uids)


def ensure_private_dir(path: pathlib.Path, uids: frozenset[int] | None = None) -> pathlib.Path:
    """Create `path` 0700 if missing; refuse a symlink, a non-directory, a
    directory owned by an untrusted uid, or one writable by group/others."""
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


def cached_artifact_path(cache_dir: pathlib.Path, pin: ToolPin) -> pathlib.Path:
    name = pathlib.PurePosixPath(urllib.parse.urlparse(pin.url).path).name
    check(bool(name) and name not in (".", ".."), f"cannot derive a file name from {pin.url}")
    return cache_dir / pin.name / pin.version / name


def ensure_cached_artifact(
    cache_dir: pathlib.Path,
    pin: ToolPin,
    fetch: Callable[[str, pathlib.Path], None] = default_fetch,
) -> pathlib.Path:
    """Return the cache path of `pin`'s artifact, downloading it when absent or
    when the cached bytes do not hash to `pin.sha256`. A download that does
    not match the pin is discarded and is an error."""
    dest = cached_artifact_path(cache_dir, pin)
    if dest.is_file() and not dest.is_symlink() and sha256_file(dest) == pin.sha256:
        return dest
    if dest.exists() or dest.is_symlink():
        log(f"cached {pin.name} {pin.version} does not match its pin; re-downloading")
    ensure_private_dir(dest.parent.parent)
    ensure_private_dir(dest.parent)
    tmp_dir = pathlib.Path(tempfile.mkdtemp(prefix=".dl-", dir=dest.parent))
    try:
        tmp = tmp_dir / "artifact"
        log(f"downloading {pin.name} {pin.version} <- {pin.url}")
        fetch(pin.url, tmp)
        got = sha256_file(tmp)
        check(got == pin.sha256, f"SHA-256 mismatch for {pin.url}: expected {pin.sha256}, got {got}")
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    return dest


def stage_verified_binary(
    cache_dir: pathlib.Path,
    stage_dir: pathlib.Path,
    pin: ToolPin,
    fetch: Callable[[str, pathlib.Path], None] = default_fetch,
) -> tuple[pathlib.Path, dict[str, Any]]:
    """Copy `pin`'s cached artifact into private `stage_dir`, verify the
    staged copy against `pin.sha256`, extract the binary (archives), verify
    it against `pin.binary_sha256` and return `(binary, metadata)`."""
    cached = ensure_cached_artifact(cache_dir, pin, fetch)
    staged_art = stage_dir / f".{pin.name}.artifact"
    shutil.copyfile(cached, staged_art)
    os.chmod(staged_art, 0o600)
    try:
        art_sha = sha256_file(staged_art)
        check(art_sha == pin.sha256, f"{pin.name} {pin.version}: staged artifact SHA-256 {art_sha} != pinned {pin.sha256}")
        binary = stage_dir / pin.name
        if pin.member is None:
            os.replace(staged_art, binary)
        else:
            with tarfile.open(staged_art, "r:*") as tf:
                try:
                    member = tf.getmember(pin.member)
                except KeyError:
                    raise GateError(f"{pin.name} {pin.version}: archive has no member {pin.member!r}") from None
                check(member.isfile(), f"{pin.name} {pin.version}: archive member {pin.member!r} is not a regular file")
                check(member.size <= MAX_BINARY_BYTES, f"{pin.name} {pin.version}: archive member too large")
                src = tf.extractfile(member)
                check(src is not None, f"{pin.name} {pin.version}: cannot read archive member {pin.member!r}")
                fd = os.open(binary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as out:
                    shutil.copyfileobj(src, out, 1 << 20)  # type: ignore[arg-type]
    finally:
        staged_art.unlink(missing_ok=True)
    bin_sha = sha256_file(binary)
    if bin_sha != pin.binary_sha256:
        binary.unlink(missing_ok=True)
        raise GateError(f"{pin.name} {pin.version}: binary SHA-256 {bin_sha} != pinned {pin.binary_sha256}")
    os.chmod(binary, 0o700)
    st = os.lstat(binary)
    check(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid(), f"{binary}: staged binary ownership check failed")
    return binary, {
        "version": pin.version,
        "url": pin.url,
        "archive_sha256": pin.sha256,
        "binary_sha256": bin_sha,
    }


def default_cache_dir() -> pathlib.Path:
    if os.geteuid() == 0:
        return pathlib.Path(DEFAULT_REMOTE_CACHE)
    base = os.environ.get("XDG_CACHE_HOME") or str(pathlib.Path.home() / ".cache")
    return pathlib.Path(base) / "rustkube" / "sonobuoy-quick"


# ---------------------------------------------------------------------------
# Command execution
# ---------------------------------------------------------------------------

OUTPUT_TAIL = 8192


def tail(text: str, limit: int = OUTPUT_TAIL) -> str:
    return text if len(text) <= limit else "...[truncated]...\n" + text[-limit:]


# Per-signal grace for a command's process group, and the bound on the final
# stdout/stderr drain after the group was killed (module constants so the unit
# tests can shorten them).
KILL_GRACE_S = 5.0
DRAIN_TIMEOUT_S = 10.0


def _group_alive(pgid: int) -> bool:
    """True while ANY member of process group `pgid` exists (signal 0 probe).
    An unreaped zombie leader still counts as a member; `_kill_group` uses
    `_group_members` instead and keeps the leader unreaped on purpose."""
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # a member exists that we may not signal
    return True


def _proc_stat_pgrp(stat_bytes: bytes) -> tuple[str, int] | None:
    """`(state, pgrp)` from a `/proc/<pid>/stat` record (`pid (comm) state
    ppid pgrp ...`; `comm` may hold spaces and parentheses), or None."""
    _, sep, rest = stat_bytes.rpartition(b")")
    fields = rest.split()
    if not sep or len(fields) < 3 or not fields[2].isdigit():
        return None
    return fields[0].decode("ascii", "replace"), int(fields[2])


def _group_members(pgid: int, exclude: int) -> list[int] | None:
    """Live (non-zombie) members of process group `pgid` other than `exclude`
    (the leader, judged separately without reaping it), from `/proc`; None
    when `/proc` cannot be read (callers treat that as "maybe alive")."""
    try:
        names = os.listdir("/proc")
    except OSError:
        return None
    members = []
    for name in names:
        if not name.isdigit() or int(name) == exclude:
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as fh:
                parsed = _proc_stat_pgrp(fh.read())
        except OSError:
            continue  # exited while scanning
        if parsed is not None and parsed[1] == pgid and parsed[0] != "Z":
            members.append(int(name))
    return members


LEADER_LOST = "leader_lost"


def _leader_state(proc: subprocess.Popen[Any]) -> str:
    """NON-reaping state of the group leader: `"running"`, `"exited"` (an
    unreaped zombie: `waitid(P_PID, pid, WEXITED | WNOHANG | WNOWAIT)`
    reports it but leaves it, so its PID -- and with it the PGID -- cannot
    be reused while we may still signal the group) or `"lost"` (already
    reaped, by us or anyone else: the numeric PGID is NO LONGER pinned and
    may already name an unrelated, reused process group)."""
    if proc.returncode is not None:
        return "lost"
    try:
        exited = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    except ChildProcessError:
        return "lost"  # reaped elsewhere
    return "exited" if exited else "running"


def _leader_exited(proc: subprocess.Popen[Any]) -> bool:
    """True once the leader exited (zombie) or was reaped."""
    return _leader_state(proc) != "running"


def _record_leader_lost(proc: subprocess.Popen[Any]) -> str:
    """Astra R8 P1-6: the leader of `proc`'s group was reaped before the
    group was confirmed empty. Its numeric PGID is unpinned, so NOTHING is
    signalled by that number and `/proc` is NEVER scanned for it (a member
    "found" there may belong to an unrelated group that reused the PGID);
    the possibly-surviving members are recorded as a teardown failure."""
    args = getattr(proc, "args", None)
    what = pathlib.PurePath(str(args[0])).name if isinstance(args, (list, tuple)) and args else "?"
    msg = (f"{LEADER_LOST}: process group {proc.pid} ({what}) lost its leader before it was confirmed empty; "
           "numeric-PGID signalling aborted, survivors not proven gone")
    PROCESS_TEARDOWN_PROBLEMS.append(msg)
    log(msg)
    return LEADER_LOST


def _kill_group(proc: subprocess.Popen[Any], grace: float | None = None, reap: bool = True) -> str | None:
    """SIGTERM, then SIGKILL, the WHOLE process group `proc.pid` (every
    command runs with `start_new_session=True`). Waiting stops only when the
    group is EMPTY, never merely because the leader exited: a surviving
    descendant can hold a captured stdout/stderr pipe open. Bounded: after
    SIGKILL's grace it returns even if something is still alive (an
    unkillable D-state process); `run_cmd` then bounds the pipe drain too.

    The leader is NEVER reaped while the group may still be signalled: its
    exit is observed with `_leader_exited` (`waitid(..., WNOWAIT)`), so the
    unreaped zombie keeps the PGID from being reused by an unrelated process
    group across EVERY signalling pass (including a later post-drain pass).
    Only with `reap=True` (the caller's LAST group signal) and after the group
    is confirmed empty (or SIGKILL's grace expired) is the leader reaped,
    once.

    A leader that is already REAPED (`_leader_state == "lost"`: e.g.
    `communicate()` reaped it just before an interruption, or someone else
    did) unpins the PGID: from that moment nothing is `killpg`ed and `/proc`
    is never scanned by that number (Astra R8 P1-6); `LEADER_LOST` is
    returned and recorded as a teardown failure (`_record_leader_lost`).
    Returns None otherwise."""
    grace = KILL_GRACE_S if grace is None else grace
    pgid = proc.pid
    for sig in (signal.SIGTERM, signal.SIGKILL):
        if _leader_state(proc) == "lost":
            return _record_leader_lost(proc)
        try:
            os.killpg(pgid, sig)  # safe: the unreaped leader (checked just above) pins `pgid`
        except (ProcessLookupError, PermissionError):
            pass
        deadline = time.monotonic() + grace
        empty = False
        while True:
            state = _leader_state(proc)
            if state == "lost":
                return _record_leader_lost(proc)
            # The member scan is sound only while the leader zombie pins `pgid`.
            if state == "exited" and _group_members(pgid, exclude=pgid) == []:
                empty = True
                break
            if time.monotonic() >= deadline:
                break
            time.sleep(0.02)
        if empty:
            break
    if reap and _leader_state(proc) == "exited":
        proc.wait()  # the single reap, after the last group signal
    return None


def _decode(data: Any) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return str(data)


def _drain(proc: subprocess.Popen[Any], timeout: float | None = None) -> tuple[str, str, bool]:
    """Collect the remaining output of a command whose group was killed,
    bounded by `timeout` (`DRAIN_TIMEOUT_S`): a descendant that escaped the
    process group (its own `setsid`) can keep a pipe open forever, so on
    timeout our read ends are closed, the group is killed again and only the
    partial output is kept. Returns `(stdout, stderr, drained)`."""
    timeout = DRAIN_TIMEOUT_S if timeout is None else timeout
    try:
        # A timed-out `communicate` never reaps the leader (it only waits
        # once the pipes hit EOF), so the post-drain `_kill_group` below still
        # signals a PGID pinned by the unreaped leader.
        out, err = proc.communicate(timeout=timeout)
        return out or "", err or "", True
    except subprocess.TimeoutExpired as exc:
        partial_out, partial_err = _decode(exc.stdout), _decode(exc.stderr)
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass
    _kill_group(proc, grace=1.0, reap=True)  # the LAST group signal: reaps the leader once
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        pass
    return partial_out, partial_err, False


def run_cmd(argv: list[str], env: dict[str, str], timeout: float, capture: bool = True) -> dict[str, Any]:
    """Run `argv` in its own process group; on timeout or interruption the
    whole group is killed (`_kill_group`: until the group is empty, SIGKILL
    escalation) and the final pipe drain is bounded (`_drain`), so a
    descendant holding stdout/stderr open can never hang the harness. With
    `capture=False` stdout goes to our stderr (stdout is reserved for the
    JSON report).

    Cancellation is deferred for the WHOLE command lifecycle -- `Popen`, the
    timeout/interrupt cleanup (`_kill_group` escalation, `_drain`, the final
    reap) -- and enabled ONLY around the narrow `communicate()` wait itself
    (Astra R8 P1-7): deferral is armed BEFORE the `try`, a signal deferred
    during `Popen` is delivered as the first statement of the wait window
    (inside the `try` whose handlers kill the group, so a new process can
    never be orphaned), every handler re-arms deferral as its FIRST
    statement, and a signal recorded during cleanup is delivered only once
    the group is dead and reaped."""
    started = time.monotonic()
    prev_deferring = CANCEL.deferring
    CANCEL.deferring = True
    timed_out = False
    drained = True
    lost: str | None = None
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else 2,
            stderr=subprocess.PIPE if capture else None,
            env=env,
            text=True,
            start_new_session=True,
        )
        try:
            CANCEL.deferring = prev_deferring  # the ONLY cancellable window: the wait
            if not prev_deferring:
                CANCEL.checkpoint()  # a signal deferred during Popen cancels now: group killed below
            out, err = proc.communicate(timeout=timeout)
            CANCEL.deferring = True
        except subprocess.TimeoutExpired:
            CANCEL.deferring = True  # FIRST statement: escalation + drain are never interrupted
            timed_out = True
            lost = _kill_group(proc, reap=False)  # `_drain` may signal the group again
            out, err, drained = _drain(proc)
        except BaseException:
            CANCEL.deferring = True  # FIRST statement: escalation + drain are never interrupted
            _kill_group(proc, reap=False)
            _drain(proc)
            raise
    finally:
        CANCEL.deferring = prev_deferring
    if not prev_deferring:
        CANCEL.checkpoint()  # a signal recorded during cleanup cancels only now (group dead + reaped)
    res = {
        "argv": argv,
        "rc": proc.returncode,
        "stdout": out or "",
        "stderr": err or "",
        "timed_out": timed_out,
        "duration_s": round(time.monotonic() - started, 3),
    }
    if not drained:
        res["drain_timed_out"] = True
    if lost:
        res[LEADER_LOST] = True
    return res


def cmd_ok(res: dict[str, Any]) -> bool:
    return res.get("rc") == 0 and not res.get("timed_out") and not res.get(LEADER_LOST)


def redact_args(args: list[str]) -> list[str]:
    """Command arguments for the report, without the local kubeconfig path."""
    out = list(args)
    for i, a in enumerate(out[:-1]):
        if a == "--kubeconfig":
            out[i + 1] = "<kubeconfig>"
    return out


def describe(res: dict[str, Any]) -> str:
    argv = " ".join(shlex.quote(a) for a in redact_args(res.get("argv", [])[1:]))
    why = "timed out" if res.get("timed_out") else f"rc={res.get('rc')}"
    return f"`{argv}` {why}: {tail((res.get('stderr') or '') + (res.get('stdout') or ''), 1500).strip()}"


def cmd_record(res: dict[str, Any]) -> dict[str, Any]:
    return {
        "args": redact_args(res.get("argv", [])[1:]),
        "rc": res.get("rc"),
        "timed_out": res.get("timed_out"),
        "duration_s": res.get("duration_s"),
    }


@dataclasses.dataclass
class Tools:
    sonobuoy: pathlib.Path
    kubectl: pathlib.Path
    kubeconfig: pathlib.Path
    images: dict[str, str]

    def env(self) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("KUBE")}
        env["KUBECONFIG"] = str(self.kubeconfig)
        return env

    def kubectl_run(self, *args: str, timeout: float = 60.0) -> dict[str, Any]:
        return run_cmd([str(self.kubectl), "--kubeconfig", str(self.kubeconfig), *args], self.env(), timeout)

    def sonobuoy_run(self, *args: str, timeout: float = 120.0, capture: bool = True) -> dict[str, Any]:
        return run_cmd([str(self.sonobuoy), *args], self.env(), timeout, capture=capture)


def json_stdout(res: dict[str, Any], what: str) -> Any:
    check(cmd_ok(res), f"{what} failed: {describe(res)}")
    try:
        return json.loads(res["stdout"])
    except json.JSONDecodeError as exc:
        raise GateError(f"{what}: stdout is not JSON ({exc})") from None


# ---------------------------------------------------------------------------
# Server identity and nodes
# ---------------------------------------------------------------------------


def classify_server(version_doc: Any) -> dict[str, Any]:
    check(isinstance(version_doc, dict), "kubectl version output is not an object")
    sv = version_doc.get("serverVersion")
    check(isinstance(sv, dict), "kubectl version reported no serverVersion (server unreachable?)")
    is_rustkube = sv.get("gitCommit") == RUSTKUBE_GIT_COMMIT and sv.get("compiler") == RUSTKUBE_COMPILER
    keep = ("major", "minor", "gitVersion", "gitCommit", "compiler", "goVersion", "platform")
    return {"identity": "rustkube" if is_rustkube else "control", "serverVersion": {k: sv.get(k) for k in keep}}


def verify_server_identity(version_doc: Any, allow_control: bool) -> dict[str, Any]:
    """RustKube iff gitCommit == "rustkube" AND compiler == "rustc". Any other
    control plane is refused unless `allow_control` (baseline comparison)."""
    info = classify_server(version_doc)
    sv = info["serverVersion"]
    if info["identity"] != "rustkube":
        check(
            allow_control,
            f"refusing to run against a non-RustKube control plane (gitCommit={sv.get('gitCommit')!r}, "
            f"compiler={sv.get('compiler')!r}, gitVersion={sv.get('gitVersion')!r}); pass --allow-control "
            "only for a baseline comparison",
        )
        return info
    minor = str(sv.get("minor") or "").rstrip("+")
    check(str(sv.get("major")) == "1" and minor == RUSTKUBE_MINOR, f"RustKube server reports {sv.get('major')}.{sv.get('minor')}, gate pins {K8S_VERSION}")
    return info


def summarize_nodes(nodes_doc: Any) -> dict[str, Any]:
    check(isinstance(nodes_doc, dict) and isinstance(nodes_doc.get("items"), list), "node list is malformed")
    nodes = []
    for item in nodes_doc["items"]:
        meta = item.get("metadata") or {}
        status = item.get("status") or {}
        ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in status.get("conditions") or [])
        nodes.append(
            {
                "name": meta.get("name"),
                "ready": ready,
                "kubeletVersion": (status.get("nodeInfo") or {}).get("kubeletVersion"),
                "taints": len((item.get("spec") or {}).get("taints") or []),
            }
        )
    return {"node_count": len(nodes), "ready_count": sum(1 for n in nodes if n["ready"]), "nodes": nodes}


def judge_cluster(cluster: dict[str, Any], expect_nodes: int | None) -> list[str]:
    failures = []
    if cluster.get("ready_count", 0) < 1:
        failures.append("cluster has no Ready node")
    if expect_nodes is not None and cluster.get("node_count") != expect_nodes:
        failures.append(f"cluster has {cluster.get('node_count')} nodes, --expect-nodes {expect_nodes}")
    if cluster.get("ready_count") != cluster.get("node_count"):
        failures.append(f"only {cluster.get('ready_count')}/{cluster.get('node_count')} nodes are Ready")
    return failures


# ---------------------------------------------------------------------------
# JUnit and results tarball (untrusted input: parsed in memory, never extracted)
# ---------------------------------------------------------------------------


def _float(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def classify_testcase(case: ET.Element) -> str:
    tags = {child.tag for child in case}
    status = (case.get("status") or "").strip().lower()
    if "failure" in tags or "error" in tags or status in FAILED_STATUSES:
        return "failed"
    if "skipped" in tags or status in SKIPPED_STATUSES:
        return "skipped"
    if status in PASSED_STATUSES:
        return "passed"
    return "failed"  # unknown status: never counted as a pass


# Ginkgo v2 JUnit `<properties>` (`ginkgo/reporters/junit_report.go`): a
# dry run (`--dry-run`) reports every focused spec as run and passed, and a
# suite that failed outside any spec (interrupt, timeout, BeforeSuite, pending
# with --fail-on-pending, programmatic focus) still lists passing cases. These
# markers are judged BEFORE any testcase is counted.
SUITE_TRUE_MARKERS = ("DryRun",)  # explicit true => never executed conformance
SUITE_FALSE_MARKERS = ("SuiteSucceeded",)  # explicit false => the suite failed
SUITE_REASON_MARKERS = ("SpecialSuiteFailureReason", "SpecialSuiteFailureReasons")
_TRUE_VALUES = frozenset({"true", "1", "yes", "y", "t"})
# An explicitly EMPTY/blank boolean (`DryRun=""`) is NOT false: it is not a
# boolean at all and fails closed.
_FALSE_VALUES = frozenset({"false", "0", "no", "n", "f"})


def _properties(elem: ET.Element) -> list[tuple[str, str]]:
    """`(name, value)` of every `<properties><property>` directly under `elem`."""
    out = []
    for props in elem.findall("properties"):
        for prop in props.findall("property"):
            out.append(((prop.get("name") or "").strip(), (prop.get("value") if prop.get("value") is not None else (prop.text or "")).strip()))
    return out


def junit_suite_markers(root: ET.Element, suites: list[ET.Element], source: str) -> list[str]:
    """Problems from Ginkgo suite-level properties on the root and on EVERY
    `<testsuite>` anywhere in the document (found recursively, so a nested
    suite can never contribute testcases without its own markers being
    judged): explicit `DryRun=true`, explicit `SuiteSucceeded=false`, a
    non-empty `SpecialSuiteFailureReason(s)`, or an unparseable -- including
    empty/blank -- boolean for either marker (fail closed). A `<testsuite>`
    nested inside another `<testsuite>` is itself a problem: Ginkgo never
    emits one, so such a report is refused rather than interpreted. Absent
    markers are not a problem."""
    problems: list[str] = []
    every_suite = [s for s in root.iter("testsuite")]
    holders = [root, *[s for s in [*suites, *every_suite] if s is not root]]
    seen: set[int] = set()
    for outer in every_suite:
        for inner in outer.iter("testsuite"):
            if inner is not outer and id(inner) not in seen:
                seen.add(id(inner))
                problems.append(
                    f"{source} <testsuite {inner.get('name')!r}> is nested inside <testsuite {outer.get('name')!r}> "
                    "(Ginkgo never nests suites; refusing to count its testcases)"
                )
    judged: set[int] = set()
    for holder in holders:
        if id(holder) in judged:
            continue
        judged.add(id(holder))
        where = f"{source} <{holder.tag}{' ' + repr(holder.get('name')) if holder.get('name') else ''}>"
        for name, value in _properties(holder):
            low = value.lower()
            if name in SUITE_TRUE_MARKERS:
                if low in _TRUE_VALUES:
                    problems.append(f"{where}: Ginkgo property {name}={value!r} (a dry run executes nothing; not conformance evidence)")
                elif low not in _FALSE_VALUES:
                    problems.append(f"{where}: Ginkgo property {name}={value!r} is not a boolean (fail closed)")
            elif name in SUITE_FALSE_MARKERS:
                if low in _FALSE_VALUES:
                    problems.append(f"{where}: Ginkgo property {name}={value!r} (the suite failed)")
                elif low not in _TRUE_VALUES:
                    problems.append(f"{where}: Ginkgo property {name}={value!r} is not a boolean (fail closed)")
            elif name in SUITE_REASON_MARKERS and value and value not in ("[]", "null"):
                problems.append(f"{where}: Ginkgo property {name}={tail(value, 300)!r} (the suite failed)")
    return problems


def parse_junit(data: bytes, source: str) -> dict[str, Any]:
    check(len(data) <= MAX_MEMBER_BYTES, f"{source}: JUnit file larger than {MAX_MEMBER_BYTES} bytes")
    lowered = data[:1 << 20].lower()
    check(b"<!doctype" not in lowered and b"<!entity" not in lowered, f"{source}: DOCTYPE/ENTITY declarations are refused")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise GateError(f"{source}: malformed JUnit XML ({exc})") from None
    if root.tag not in ("testsuites", "testsuite"):
        raise GateError(f"{source}: unexpected JUnit root <{root.tag}>")
    # EVERY `<testsuite>` in the document, at any depth, has its markers and
    # attribute counts judged (a nested one is itself refused).
    suites = list(root.iter("testsuite"))
    # Suite-level markers first: a dry run or a failed suite is recorded (and
    # judged a FAIL by `judge_junit`) before a single testcase is counted.
    markers = junit_suite_markers(root, suites, source)
    # Astra R8 P1-10: testcases count ONLY as DIRECT children of a validated
    # top-level `<testsuite>` (the root itself, or a direct child of the
    # `<testsuites>` root). A `<testcase>` anywhere else -- directly under
    # `<testsuites>`, inside a nested (refused) suite, or under any other
    # element -- is never counted and is itself a problem (a FAIL).
    validated = [root] if root.tag == "testsuite" else [s for s in root if s.tag == "testsuite"]
    counted = [case for suite in validated for case in suite if case.tag == "testcase"]
    counted_ids = {id(c) for c in counted}
    parent_of = {id(child): parent for parent in root.iter() for child in parent}
    stray: Counter[str] = Counter()
    for case in root.iter("testcase"):
        if id(case) not in counted_ids:
            parent = parent_of.get(id(case))
            where = f"<{parent.tag}{' ' + repr(parent.get('name')) if parent is not None and parent.get('name') else ''}>" if parent is not None else "<?>"
            stray[where] += 1
    for where, n in sorted(stray.items()):
        markers.append(
            f"{source}: {n} <testcase> element(s) under {where}, outside a validated top-level <testsuite> "
            "(never counted; refusing the report)"
        )
    out_suites = []
    cases = []
    for suite in suites:
        out_suites.append(
            {
                "name": suite.get("name"),
                "tests": _int(suite.get("tests")),
                "failures": _int(suite.get("failures")),
                "errors": _int(suite.get("errors")),
                "skipped": _int(suite.get("skipped")),
            }
        )
    # Each validated testcase is counted exactly once (document order).
    for case in counted:
        name = case.get("name") or ""
        result = classify_testcase(case)
        entry: dict[str, Any] = {
            "name": name,
            "status": result,
            "time_s": _float(case.get("time")),
            "suite_node": bool(SUITE_NODE_RE.match(name)),
            "conformance": CONFORMANCE_TAG in name,
        }
        if result == "failed":
            for child in case:
                if child.tag in ("failure", "error"):
                    entry["message"] = tail((child.get("message") or child.text or "").strip(), 2000)
                    break
        cases.append(entry)
    return {"source": source, "suites": out_suites, "cases": cases, "suite_markers": markers}


def summarize_junit(files: list[dict[str, Any]]) -> dict[str, Any]:
    cases = [c for f in files for c in f["cases"]]
    specs = [c for c in cases if not c["suite_node"]]
    ran = [c for c in specs if c["status"] != "skipped"]
    markers = [m for f in files for m in (f.get("suite_markers") or [])]
    return {
        "files": [f["source"] for f in files],
        # Ginkgo suite-level DryRun / SuiteSucceeded / failure-reason problems
        # (`junit_suite_markers`); any entry is a FAIL in `judge_junit`.
        "suite_markers": markers,
        "total": len(cases),
        "passed": sum(1 for c in cases if c["status"] == "passed"),
        "failed": sum(1 for c in cases if c["status"] == "failed"),
        "skipped": sum(1 for c in cases if c["status"] == "skipped"),
        "specs_ran": len(ran),
        "suite_failures": sum(s["failures"] + s["errors"] for f in files for s in f["suites"]),
        "conformance_passed": [c["name"] for c in ran if c["conformance"] and c["status"] == "passed"],
        "quick_focus_passed": any(QUICK_FOCUS in c["name"] and c["status"] == "passed" for c in ran),
        "failed_tests": [{k: c.get(k) for k in ("name", "message")} for c in cases if c["status"] == "failed"],
        # Every spec or suite node that actually ran (skipped specs are only counted).
        "tests": [{"name": c["name"], "status": c["status"], "time_s": c["time_s"]} for c in cases if c["status"] != "skipped"],
        # Every testcase as [name, passed|failed|skipped] for the detailed-results
        # multiset cross-check; dropped from the JSON report (`compact_report`).
        "cases": [[c["name"], c["status"]] for c in cases],
    }


def judge_junit(summary: dict[str, Any]) -> list[str]:
    failures = []
    if not summary.get("files"):
        failures.append("results tarball holds no e2e JUnit file")
        return failures
    markers = summary.get("suite_markers")
    if markers is None or not isinstance(markers, list):
        failures.append(f"JUnit suite markers were not inspected ({markers!r}); refusing to count testcases")
    elif markers:
        failures += [f"JUnit suite marker: {m}" for m in markers]
    if summary.get("failed", 0) != 0:
        names = [t["name"] for t in summary.get("failed_tests", [])][:10]
        failures.append(f"JUnit reports {summary['failed']} failed test(s): {names}")
    if summary.get("suite_failures", 0) != 0:
        failures.append(f"JUnit <testsuite> attributes report {summary['suite_failures']} failures/errors")
    if summary.get("specs_ran", 0) < 1:
        failures.append("JUnit shows 0 specs ran (an empty report is not a pass)")
    if not summary.get("conformance_passed"):
        failures.append(f"no {CONFORMANCE_TAG} test passed")
    if not summary.get("quick_focus_passed"):
        failures.append(f"quick-mode focus test {QUICK_FOCUS!r} did not pass")
    return failures


def _member_name(name: str) -> str:
    while name.startswith("./"):
        name = name[2:]
    return name


def inspect_results_tarball(path: pathlib.Path) -> dict[str, Any]:
    """Read (never extract) a Sonobuoy results tarball: list plugin dirs and
    parse every `plugins/e2e/results/<node>/junit*.xml` regular file."""
    plugins: set[str] = set()
    junit: list[dict[str, Any]] = []
    rejected: list[str] = []
    members = 0
    try:
        with tarfile.open(path, "r:*") as tf:
            for member in tf:
                members += 1
                check(members <= MAX_TAR_MEMBERS, f"results tarball has more than {MAX_TAR_MEMBERS} members")
                name = _member_name(member.name)
                parts = name.split("/")
                if len(parts) >= 2 and parts[0] == "plugins" and parts[1]:
                    plugins.add(parts[1])
                if not JUNIT_MEMBER_RE.match(name):
                    continue
                if not member.isfile() or ".." in parts:
                    rejected.append(name)
                    continue
                check(member.size <= MAX_MEMBER_BYTES, f"{name}: larger than {MAX_MEMBER_BYTES} bytes")
                fh = tf.extractfile(member)
                check(fh is not None, f"{name}: unreadable")
                junit.append(parse_junit(fh.read(MAX_MEMBER_BYTES + 1), name))  # type: ignore[union-attr]
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise GateError(f"cannot read results tarball: {exc}") from None
    check(not rejected, f"results tarball has non-regular JUnit members: {rejected}")
    return {"members": members, "plugins": sorted(plugins), "junit": junit}


# ---------------------------------------------------------------------------
# Sonobuoy CLI outputs
# ---------------------------------------------------------------------------


def parse_results_report(text: str) -> dict[str, dict[str, Any]]:
    """`sonobuoy results <tar>` report mode: `Plugin: X` blocks with
    `Status:` and `Total|Passed|Failed|Skipped:` counters."""
    plugins: dict[str, dict[str, Any]] = {}
    cur: dict[str, Any] | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("Run Details"):
            break
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip(), value.strip()
        if key == "Plugin":
            cur = plugins.setdefault(value, {})
        elif cur is not None and key == "Status":
            cur["status"] = value
        elif cur is not None and key in ("Total", "Passed", "Failed", "Skipped"):
            check(value.isdigit(), f"results report: non-numeric {key}: {value!r}")
            cur[key.lower()] = int(value)
    return plugins


def parse_results_detailed(text: str) -> dict[str, Any]:
    """`sonobuoy results <tar> --plugin e2e --mode detailed`: one JSON object per line."""
    items = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            raise GateError(f"detailed results line {n} is not JSON: {line[:200]!r}") from None
        check(isinstance(obj, dict) and isinstance(obj.get("name"), str), f"detailed results line {n} has no name")
        items.append(obj)
    # Only an explicit `passed` passes; anything that is neither passed nor
    # skipped (failed, empty, unknown) counts as a failure.
    status = [normalize_detailed_status(i.get("status")) for i in items]
    failed = [i["name"] for i, s in zip(items, status) if s == "failed"]
    return {
        "items": len(items),
        "passed": status.count("passed"),
        "failed": len(failed),
        "skipped": status.count("skipped"),
        "passed_names": sorted({i["name"] for i, s in zip(items, status) if s == "passed"}),
        "failed_names": failed[:50],
        # [name, passed|failed|skipped] per item, same normalization as JUnit.
        "cases": [[i["name"], s] for i, s in zip(items, status)],
    }


def normalize_detailed_status(raw: Any) -> str:
    s = str(raw or "").strip().lower()
    if s == "passed":
        return "passed"
    if s in SKIPPED_STATUSES:
        return "skipped"
    return "failed"


COUNT_KEYS = ("total", "passed", "failed", "skipped")


def junit_counts(junit: dict[str, Any]) -> dict[str, Any]:
    return {k: junit.get(k) for k in COUNT_KEYS}


def _case_counter(cases: Any) -> Counter[tuple[str, str]] | None:
    if not isinstance(cases, list):
        return None
    out: Counter[tuple[str, str]] = Counter()
    for c in cases:
        if not (isinstance(c, (list, tuple)) and len(c) == 2 and all(isinstance(x, str) for x in c)):
            return None
        out[(c[0], c[1])] += 1
    return out


def compare_case_multisets(junit_cases: Any, detailed_cases: Any, limit: int = 10) -> list[str]:
    """The exact multiset of `(testcase name, normalized status)` must be
    identical between the JUnit XML and `sonobuoy results --mode detailed`."""
    j, d = _case_counter(junit_cases), _case_counter(detailed_cases)
    if j is None or d is None:
        return ["JUnit/detailed testcase lists are missing or malformed; cannot cross-check names and statuses"]
    if j == d:
        return []
    only_j = sorted((j - d).items())[:limit]
    only_d = sorted((d - j).items())[:limit]
    return [
        "`sonobuoy results --mode detailed` (name, status) multiset differs from JUnit: "
        f"only in JUnit {[[n, s, c] for (n, s), c in only_j]}, only in detailed {[[n, s, c] for (n, s), c in only_d]}"
    ]


def summarize_status(doc: Any) -> dict[str, Any]:
    """Normalized `sonobuoy status --json`. Untrusted schema: a `plugins`
    value that is not a JSON array, or ANY array element that is not an
    object (`null`, number, string, array), is recorded in `schema_errors`
    (a FAIL in `judge_status`), never silently dropped."""
    check(isinstance(doc, dict), "sonobuoy status --json output is not an object")
    plugins = []
    schema_errors: list[str] = []
    raw = doc.get("plugins")
    if raw is None:
        raw = []
    elif not isinstance(raw, list):
        schema_errors.append(f"status `plugins` is {type(raw).__name__}, want an array")
        raw = []
    for i, p in enumerate(raw):
        if not isinstance(p, dict):
            schema_errors.append(f"status plugins[{i}] is malformed ({tail(json.dumps(p), 200)}), want an object")
            continue
        plugins.append(
            {
                "plugin": p.get("plugin"),
                "node": p.get("node"),
                "status": p.get("status"),
                "result_status": p.get("result-status"),
                "result_counts": p.get("result-counts"),
            }
        )
    tar_info = doc.get("tar-info") if isinstance(doc.get("tar-info"), dict) else {}
    return {
        "status": doc.get("status"),
        "plugins": plugins,
        "schema_errors": schema_errors,
        "tar_info": {k: tar_info.get(k) for k in ("name", "sha256", "size")},
    }


def _is_count(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def _bad_counts(counts: Any, need_passed: bool) -> str | None:
    """`result-counts` must be PRESENT and a JSON object of non-negative
    integers (absent/null/non-object is a failure, never a pass). Inside a
    valid object an omitted key counts as 0; `failed`/`errors` must be 0 and,
    when `need_passed` (e2e, systemd-logs), `passed` must be >= 1."""
    if counts is None:
        return "result-counts missing"
    if not isinstance(counts, dict):
        return f"malformed result-counts {counts!r}"
    bad = sorted(str(k) for k, v in counts.items() if not _is_count(v))
    for key in ("failed", "errors"):
        val = counts.get(key, 0)
        if not _is_count(val) or val != 0:
            return f"result-counts {key}={val!r}"
    if bad:
        return f"result-counts has non-integer values for {bad}"
    if need_passed and counts.get("passed", 0) < 1:
        return f"result-counts passed={counts.get('passed', 0)!r}, want >= 1"
    return None


def judge_status(status: dict[str, Any], node_names: list[str], expect_nodes: int | None = None) -> list[str]:
    """`node_names` is the cluster's node inventory: every DaemonSet entry
    must name one of them, have run `complete`/`passed` with zero failures,
    and the distinct node count must be >= 1 (== `expect_nodes` if set)."""
    failures = []
    if status.get("status") != "complete":
        failures.append(f"aggregator status is {status.get('status')!r}, want 'complete'")
    schema = status.get("schema_errors")
    if schema is not None and not isinstance(schema, list):
        failures.append(f"status schema_errors is malformed: {schema!r}")
    elif schema:
        failures += [f"status schema: {e}" for e in schema]
    plugins = status.get("plugins", [])
    if not isinstance(plugins, list):
        failures.append(f"status plugins is {type(plugins).__name__}, want a list")
        plugins = []
    by_plugin: dict[str, list[dict[str, Any]]] = {}
    for i, p in enumerate(plugins):
        if not isinstance(p, dict):
            failures.append(f"status plugins[{i}] is malformed ({p!r}), want an object")
            continue
        by_plugin.setdefault(str(p.get("plugin")), []).append(p)
    e2e = by_plugin.get(E2E_PLUGIN, [])
    if not e2e:
        failures.append("status reports no e2e plugin")
    for p in e2e:
        if p.get("status") != "complete" or p.get("result_status") != "passed":
            failures.append(f"e2e plugin status={p.get('status')!r} result-status={p.get('result_status')!r}, want complete/passed")
        bad = _bad_counts(p.get("result_counts"), need_passed=True)
        if bad:
            failures.append(f"e2e plugin {bad}")
    inventory = {n for n in node_names if isinstance(n, str) and n}
    ds = by_plugin.get(DAEMONSET_PLUGIN, [])
    if not ds:
        failures.append(f"status reports no {DAEMONSET_PLUGIN} DaemonSet plugin node")
    ds_nodes: list[str] = []
    for p in ds:
        node = p.get("node")
        where = f"{DAEMONSET_PLUGIN} node {node!r}"
        if not isinstance(node, str) or not node:
            failures.append(f"{where}: entry has no node name")
        elif node not in inventory:
            failures.append(f"{where}: not an inventoried cluster node {sorted(inventory)}")
        else:
            ds_nodes.append(node)
        if p.get("status") != "complete" or p.get("result_status") != "passed":
            failures.append(f"{where}: status={p.get('status')!r} result-status={p.get('result_status')!r}, want complete/passed")
        bad = _bad_counts(p.get("result_counts"), need_passed=True)
        if bad:
            failures.append(f"{where}: {bad}")
    dupes = sorted(n for n, c in Counter(ds_nodes).items() if c > 1)
    if dupes:
        failures.append(f"{DAEMONSET_PLUGIN} reported more than once for nodes {dupes}")
    distinct = len(set(ds_nodes))
    if ds and distinct < 1:
        failures.append(f"{DAEMONSET_PLUGIN} ran on no inventoried node")
    if expect_nodes is not None and distinct != expect_nodes:
        failures.append(f"{DAEMONSET_PLUGIN} passed on {distinct} distinct node(s), --expect-nodes {expect_nodes}")
    for name, entries in sorted(by_plugin.items()):
        if name in (E2E_PLUGIN, DAEMONSET_PLUGIN):
            continue
        for p in entries:
            if p.get("status") != "complete" or p.get("result_status") != "passed":
                failures.append(f"plugin {name} node {p.get('node')!r}: status={p.get('status')!r} result-status={p.get('result_status')!r}")
            bad = _bad_counts(p.get("result_counts"), need_passed=False)
            if bad:
                failures.append(f"plugin {name} node {p.get('node')!r}: {bad}")
    return failures


def judge_crosscheck(ev: dict[str, Any]) -> list[str]:
    failures = []
    report = (ev.get("results_report") or {}).get(E2E_PLUGIN)
    junit = ev.get("junit") or {}
    detailed = ev.get("results_detailed") or {}
    if report is None:
        failures.append("`sonobuoy results --plugin e2e` reported no e2e plugin")
    else:
        if report.get("status") != "passed":
            failures.append(f"`sonobuoy results` e2e Status={report.get('status')!r}, want 'passed'")
        if report.get("failed") != 0:
            failures.append(f"`sonobuoy results` e2e Failed={report.get('failed')}")
        if (report.get("passed") or 0) < 1:
            failures.append("`sonobuoy results` e2e Passed=0")
        mine = {k: report.get(k) for k in COUNT_KEYS}
        if mine != junit_counts(junit):
            failures.append(f"`sonobuoy results` counts {mine} disagree with JUnit counts {junit_counts(junit)}")
    if not detailed.get("items"):
        failures.append("`sonobuoy results --mode detailed` listed no items")
    if detailed.get("failed"):
        failures.append(f"`sonobuoy results --mode detailed` lists failed items: {detailed.get('failed_names')}")
    det_counts = {"total": detailed.get("items"), **{k: detailed.get(k) for k in COUNT_KEYS[1:]}}
    if det_counts != junit_counts(junit):
        failures.append(f"`sonobuoy results --mode detailed` counts {det_counts} disagree with JUnit counts {junit_counts(junit)}")
    failures += compare_case_multisets(junit.get("cases"), detailed.get("cases"))
    missing = sorted(set(junit.get("conformance_passed") or []) - set(detailed.get("passed_names") or []))
    if missing:
        failures.append(f"passed JUnit conformance tests missing from detailed results: {missing}")
    tar = ev.get("results_tarball") or {}
    want = ((ev.get("status") or {}).get("tar_info") or {}).get("sha256")
    if not tar.get("sha256"):
        failures.append("no results tarball was retrieved")
    elif want and want != tar.get("sha256"):
        failures.append(f"retrieved tarball sha256 {tar.get('sha256')} != aggregator tar-info sha256 {want}")
    return failures


def judge_teardown(td: dict[str, Any]) -> list[str]:
    failures = []
    if td.get("ownership_verified") is not True:
        revoked = isinstance(td.get("rbac_revocation"), dict)
        failures.append(
            f"ownership of namespace {SONOBUOY_NS!r} not proven before any delete "
            f"({td.get('delete_skipped') or 'not checked'}); the namespace was not deleted"
            + ("; only this run's own UID-pinned RBAC was revoked" if revoked else ", nothing was deleted")
        )
    if not td.get("delete_invoked"):
        failures.append("teardown delete was never invoked")
    elif not td.get("delete_ok"):
        failures.append(f"teardown delete ({td.get('delete_scope')}) failed: {td.get('delete_error')}")
    rv = td.get("rbac_revocation")
    if isinstance(rv, dict) and rv.get("rbac_ok") is not True:
        failures.append(f"run-owned RBAC revocation failed: {rv.get('rbac_error') or rv.get('rbac_refused')}")
    unresolved = td.get("unresolved_rbac")
    if unresolved is None and isinstance(rv, dict):
        unresolved = rv.get("unresolved_rbac")
    if unresolved:
        # A lost-response create is never certified clean (Astra R8 P1-4).
        failures.append(f"unresolved_rbac: RBAC create intent(s) never resolved by a definitive server response: {unresolved}")
    if not td.get("verified"):
        failures.append(f"teardown not verified; leftovers: {td.get('leftovers')}")
    return failures


# docs/build-graph/graph.yaml `test-sonobuoy-quick`: "green on a 2-node
# RustKube cluster". A 1-node run can PASS (smoke) but never counts.
GATE_MIN_NODES = 2


def daemonset_passed_nodes(status: dict[str, Any], node_names: list[str]) -> list[str]:
    """Distinct inventoried nodes on which the systemd-logs DaemonSet plugin
    reported a fully successful result (`complete`/`passed`, a valid
    `result-counts` object with `passed` >= 1 and zero failures)."""
    inventory = {n for n in node_names if isinstance(n, str) and n}
    plugins = status.get("plugins") if isinstance(status, dict) else None
    good: set[str] = set()
    for p in plugins if isinstance(plugins, list) else []:
        if not isinstance(p, dict) or p.get("plugin") != DAEMONSET_PLUGIN:
            continue
        node = p.get("node")
        if not (isinstance(node, str) and node in inventory):
            continue
        if p.get("status") != "complete" or p.get("result_status") != "passed":
            continue
        if _bad_counts(p.get("result_counts"), need_passed=True) is not None:
            continue
        good.add(node)
    return sorted(good)


def gate_exclusions(ev: dict[str, Any]) -> list[str]:
    """Why a run (even a PASS) must NOT count for the gate; empty == eligible.
    Eligible only against a RustKube server with >= `GATE_MIN_NODES`
    inventoried Ready nodes AND successful systemd-logs DaemonSet results
    from >= `GATE_MIN_NODES` distinct inventoried Ready nodes."""
    out: list[str] = []
    server = ev.get("server") if isinstance(ev.get("server"), dict) else {}
    if server.get("identity") != "rustkube":
        out.append(f"server identity is {server.get('identity')!r}, not 'rustkube' (baseline/control run)")
    cluster = ev.get("cluster") if isinstance(ev.get("cluster"), dict) else {}
    nodes = cluster.get("nodes") if isinstance(cluster.get("nodes"), list) else []
    ready = sorted({n["name"] for n in nodes if isinstance(n, dict) and n.get("ready") is True and isinstance(n.get("name"), str) and n["name"]})
    if len(ready) < GATE_MIN_NODES:
        out.append(
            f"single-node smoke run: {len(ready)} inventoried Ready node(s), the gate needs a >= {GATE_MIN_NODES}-node cluster"
        )
    ds_nodes = daemonset_passed_nodes(ev.get("status") or {}, ready)
    if len(ds_nodes) < GATE_MIN_NODES:
        out.append(
            f"{DAEMONSET_PLUGIN} DaemonSet succeeded on {len(ds_nodes)} Ready node(s) {ds_nodes}, "
            f"the gate needs results from >= {GATE_MIN_NODES} nodes"
        )
    return out


def evaluate(ev: dict[str, Any]) -> list[str]:
    """Every failure in the recorded evidence (empty list == PASS)."""
    failures = list(ev.get("errors") or [])
    if ev.get("cluster") is not None:
        failures += judge_cluster(ev["cluster"], ev.get("expect_nodes"))
    if not ev.get("run_started"):
        failures.append("`sonobuoy run` was not started")
        if isinstance(ev.get("teardown"), dict):
            # A claim-phase failure still tore down what it claimed: judge that
            # teardown too (e.g. `unresolved_rbac`, a skipped namespace DELETE).
            failures += judge_teardown(ev["teardown"])
        return failures
    if not ev.get("run_ok"):
        failures.append("`sonobuoy run --wait` did not complete successfully")
    cluster = ev.get("cluster") or {}
    inventory = [n.get("name") for n in cluster.get("nodes") or [] if isinstance(n, dict)]
    failures += judge_status(ev.get("status") or {}, inventory, ev.get("expect_nodes"))
    failures += judge_junit(ev.get("junit") or {})
    failures += judge_crosscheck(ev)
    failures += judge_teardown(ev.get("teardown") or {})
    return failures


# ---------------------------------------------------------------------------
# Gate run against a kubeconfig
# ---------------------------------------------------------------------------


def query_names(tools: Tools, *args: str) -> list[str]:
    res = tools.kubectl_run("get", *args, "-o", "name", timeout=60.0)
    check(cmd_ok(res), f"kubectl get {' '.join(args)} failed: {describe(res)}")
    return sorted(line.strip() for line in res["stdout"].splitlines() if line.strip())


def sonobuoy_footprint(tools: Tools, claimed_rbac: list[dict[str, Any]] | None = None) -> dict[str, list[str]]:
    """Everything a Sonobuoy quick run leaves in a cluster until deleted,
    including direct by-(kind, name) GETs for every recorded RBAC claim so
    stripping `component=sonobuoy` can never hide a live claimed object."""
    crds = query_names(tools, "customresourcedefinitions")
    cluster_rbac = set(query_names(tools, "clusterroles,clusterrolebindings", "-l", SONOBUOY_COMPONENT_LABEL))
    if claimed_rbac is not None:
        check(isinstance(claimed_rbac, list), "claimed_rbac must be a list")
        for idx, rec in enumerate(claimed_rbac):
            check(
                isinstance(rec, dict)
                and rec.get("kind") in RBAC_PATHS
                and isinstance(rec.get("name"), str)
                and bool(K8S_NAME_RE.match(rec["name"])),
                f"claimed_rbac[{idx}] is malformed: {rec!r}",
            )
            resource = "clusterrole" if rec["kind"] == "ClusterRole" else "clusterrolebinding"
            for found in query_names(tools, resource, rec["name"], "--ignore-not-found"):
                cluster_rbac.add(found)
    return {
        "namespace": query_names(tools, "namespace", SONOBUOY_NS, "--ignore-not-found"),
        "e2e_namespaces": query_names(tools, "namespaces", "-l", E2E_NAMESPACE_LABEL),
        "cluster_rbac": sorted(cluster_rbac),
        "crds": [c for c in crds if "sonobuoy" in c.lower()],
    }


def footprint_leftovers(fp: dict[str, list[str]]) -> list[str]:
    return [f"{kind}: {name}" for kind, names in sorted(fp.items()) for name in names]


def verify_teardown(
    tools: Tools,
    timeout_s: float,
    interval_s: float = 2.0,
    claimed_rbac: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    last: list[str] = []
    while True:
        try:
            last = footprint_leftovers(sonobuoy_footprint(tools, claimed_rbac=claimed_rbac))
        except Exception as exc:  # noqa: BLE001 - an unverifiable cluster is a leftover, never a pass
            last = [f"query failed: {exc}"]
        if not last:
            return {"verified": True, "leftovers": []}
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {"verified": False, "leftovers": last}
        time.sleep(min(interval_s, remaining))


# Bounds on the failure diagnostics embedded in the JSON report.
LEFTOVER_EVENT_LIMIT = 40
DIAG_MESSAGE_LIMIT = 600
SERVER_LOG_EXCERPT = 12000


def leftover_diagnostics(tools: Tools) -> dict[str, Any]:
    """Why a teardown did not converge, captured while the server still runs:
    the Warning events of the Sonobuoy namespace (the kubelet's
    `FailedKillPod` / `FailedSync` / `FailedUnmount` events carry the error
    of the teardown step that keeps failing) and every leftover pod's phase,
    deletion state, finalizers and container states. Best effort: a failed
    query is recorded, never raised."""
    out: dict[str, Any] = {}

    def items(*args: str) -> list[dict[str, Any]] | None:
        res = tools.kubectl_run("get", *args, "-n", SONOBUOY_NS, "-o", "json", timeout=30.0)
        if not cmd_ok(res):
            out.setdefault("errors", []).append(describe(res)[:DIAG_MESSAGE_LIMIT])
            return None
        try:
            got = json.loads(res["stdout"]).get("items") or []
        except (json.JSONDecodeError, AttributeError) as exc:
            out.setdefault("errors", []).append(f"kubectl get {args[0]}: {exc}")
            return None
        return [i for i in got if isinstance(i, dict)]

    events = items("events", "--field-selector", "type=Warning")
    if events is not None:
        def when(ev: dict[str, Any]) -> str:
            return str(ev.get("lastTimestamp") or ev.get("eventTime") or ev.get("firstTimestamp") or "")

        out["warning_events"] = [
            {
                "object": f"{(ev.get('involvedObject') or {}).get('kind', '')}/{(ev.get('involvedObject') or {}).get('name', '')}",
                "reason": ev.get("reason"),
                "count": ev.get("count"),
                "last": when(ev),
                "message": str(ev.get("message") or "")[:DIAG_MESSAGE_LIMIT],
            }
            for ev in sorted(events, key=when)[-LEFTOVER_EVENT_LIMIT:]
        ]
    pods = items("pods")
    if pods is not None:
        out["pods"] = [
            {
                "name": (p.get("metadata") or {}).get("name"),
                "uid": (p.get("metadata") or {}).get("uid"),
                "phase": (p.get("status") or {}).get("phase"),
                "deletionTimestamp": (p.get("metadata") or {}).get("deletionTimestamp"),
                "deletionGracePeriodSeconds": (p.get("metadata") or {}).get("deletionGracePeriodSeconds"),
                "finalizers": (p.get("metadata") or {}).get("finalizers") or [],
                "containers": {
                    str(cs.get("name")): cs.get("state")
                    for cs in (p.get("status") or {}).get("containerStatuses") or []
                    if isinstance(cs, dict)
                },
            }
            for p in pods
        ]
    return out


def verify_teardown_diagnosed(tools: Tools, timeout_s: float, claimed_rbac: list[dict[str, Any]] | None) -> dict[str, Any]:
    """[`verify_teardown`] plus, when leftovers remain, [`leftover_diagnostics`]."""
    td = verify_teardown(tools, timeout_s, claimed_rbac=claimed_rbac)
    if not td.get("verified"):
        try:
            td["leftover_diagnostics"] = leftover_diagnostics(tools)
        except Exception as exc:  # noqa: BLE001 - diagnostics never mask the verdict
            td["leftover_diagnostics"] = {"errors": [f"{type(exc).__name__}: {exc}"]}
    return td


_SERVER_PROBLEM_RE = re.compile(r"(?i)\b(error|warn(ing)?|fail(ed|ure)?|panic(ked)?)\b")


def server_log_excerpt(path: pathlib.Path, limit: int = SERVER_LOG_EXCERPT) -> dict[str, Any]:
    """Diagnostics for a server that did not stop cleanly (its log lives in
    the run directory, which the teardown removes): its error / warning /
    failure lines and its last lines, each bounded by `limit` characters."""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return {"error": f"read {path.name}: {exc}"}
    problems = [line for line in lines if _SERVER_PROBLEM_RE.search(line)]
    return {
        "problem_lines": tail("\n".join(problems[-120:]), limit),
        "tail": tail("\n".join(lines[-80:]), limit),
    }


@dataclasses.dataclass
class GateOptions:
    allow_control: bool = False
    expect_nodes: int | None = None
    run_wait_minutes: int = 60
    delete_wait_minutes: int = 10
    teardown_timeout_s: float = 300.0
    results_out: pathlib.Path | None = None
    # True ONLY for the --node-local cluster this harness booted and alone
    # uses: the sole case where cluster-wide `sonobuoy delete --all` is safe.
    exclusive_cluster: bool = False


def sonobuoy_run_args(tools: Tools, wait_minutes: int, disable_rbac: bool = False) -> list[str]:
    args = [
        "run",
        "--kubeconfig", str(tools.kubeconfig),
        # Sonobuoy's own preflight refuses the namespace we pre-created to
        # prove ownership; the harness pre-flight + atomic claim replace it.
        "--skip-preflight",
        "--mode", "quick",
        "--kubernetes-version", K8S_VERSION,
        "--kube-conformance-image", tools.images["conformance"],
        "--sonobuoy-image", tools.images["sonobuoy"],
        "--systemd-logs-image", tools.images["systemd_logs"],
        f"--wait={wait_minutes}",
        "--wait-output", "silent",
    ]
    if disable_rbac:
        # Sonobuoy v0.57.5 (`cmd/sonobuoy/app/args.go` AddRBACModeFlags -> `--rbac`,
        # `pkg/client/gen.go` `generateRBAC` vs `generateServiceAcct`): `--rbac=Disable`
        # skips ClusterRole/ClusterRoleBinding generation while still creating the
        # `sonobuoy-serviceaccount` ServiceAccount and binding pods to it, so Sonobuoy
        # uses the run-owned RBAC objects this harness pre-created and UID-recorded.
        args.append("--rbac=Disable")
    return args


def new_run_id() -> str:
    return secrets.token_hex(12)


def namespace_manifest(run_id: str) -> dict[str, Any]:
    check(bool(RUN_ID_RE.match(run_id)), f"bad run id {run_id!r}")
    return {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {
            "name": SONOBUOY_NS,
            "labels": {RUN_ID_KEY: run_id, POD_SECURITY_ENFORCE_LABEL[0]: POD_SECURITY_ENFORCE_LABEL[1]},
            "annotations": {RUN_ID_KEY: run_id},
        },
    }


def run_rbac_name(run_id: str) -> str:
    """Run-specific ClusterRole/ClusterRoleBinding name derived from `run_id`,
    so creating our cluster-admin ClusterRole can never activate a pre-existing
    unlabeled ClusterRoleBinding referencing `sonobuoy-serviceaccount-sonobuoy`."""
    check(bool(RUN_ID_RE.match(run_id)), f"bad run id {run_id!r}")
    return f"{SONOBUOY_RBAC_NAME}-{run_id[:12]}"


def new_rbac_nonce() -> str:
    """Fresh cryptographic per-run secret for `RBAC_NONCE_KEY` (independent of
    the run id, the RBAC name and every manifest field)."""
    return secrets.token_hex(16)


def _valid_nonce(nonce: Any) -> bool:
    return isinstance(nonce, str) and bool(RBAC_NONCE_RE.match(nonce))


def _with_nonce(doc: dict[str, Any], nonce: str | None) -> dict[str, Any]:
    if nonce is not None:
        check(_valid_nonce(nonce), "bad RBAC nonce")
        doc["metadata"]["labels"][RBAC_NONCE_KEY] = nonce
    return doc


def cluster_role_manifest(run_id: str, nonce: str | None = None) -> dict[str, Any]:
    """Sonobuoy v0.57.5 `clusterAdminRBAC` ClusterRole (`pkg/client/gen.go`)
    with a run-specific name and stamped with our unique run-id label and
    annotation (+ the secret per-run `RBAC_NONCE_KEY` label when `nonce`)."""
    rbac_name = run_rbac_name(run_id)
    return _with_nonce({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {
            "name": rbac_name,
            "labels": {
                "component": "sonobuoy",
                "namespace": SONOBUOY_NS,
                RBAC_RUN_ID_KEY: run_id,
            },
            "annotations": {RBAC_RUN_ID_KEY: run_id},
        },
        "rules": [
            {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]},
            {"nonResourceURLs": ["/metrics", "/logs", "/logs/*"], "verbs": ["get"]},
        ],
    }, nonce)


def cluster_role_binding_manifest(run_id: str, nonce: str | None = None) -> dict[str, Any]:
    """Sonobuoy v0.57.5 `clusterAdminRBAC` ClusterRoleBinding (`pkg/client/gen.go`)
    with a run-specific name referencing THIS run's ClusterRole and stamped with
    our unique run-id label and annotation."""
    rbac_name = run_rbac_name(run_id)
    return _with_nonce({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {
            "name": rbac_name,
            "labels": {
                "component": "sonobuoy",
                "namespace": SONOBUOY_NS,
                RBAC_RUN_ID_KEY: run_id,
            },
            "annotations": {RBAC_RUN_ID_KEY: run_id},
        },
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "ClusterRole",
            "name": rbac_name,
        },
        "subjects": [
            {
                "kind": "ServiceAccount",
                "name": SONOBUOY_SA_NAME,
                "namespace": SONOBUOY_NS,
            }
        ],
    }, nonce)


def rbac_object_identity(doc: Any, expected_kind: str, expected_name: str) -> tuple[str | None, str | None, str | None]:
    """(uid, run-id label, run-id annotation) of a ClusterRole/ClusterRoleBinding, or Nones."""
    if not isinstance(doc, dict) or doc.get("kind") != expected_kind:
        return None, None, None
    meta = doc.get("metadata")
    if not isinstance(meta, dict) or meta.get("name") != expected_name:
        return None, None, None
    uid = meta.get("uid") if isinstance(meta.get("uid"), str) and meta.get("uid") else None
    labels = meta.get("labels") if isinstance(meta.get("labels"), dict) else {}
    ann = meta.get("annotations") if isinstance(meta.get("annotations"), dict) else {}
    lbl = labels.get(RBAC_RUN_ID_KEY) if isinstance(labels.get(RBAC_RUN_ID_KEY), str) else None
    tok = ann.get(RBAC_RUN_ID_KEY) if isinstance(ann.get(RBAC_RUN_ID_KEY), str) else None
    return uid, lbl, tok


def read_rbac_doc(
    tools: Tools,
    kind: str,
    name: str,
    ignore_not_found: bool = False,
) -> tuple[dict[str, Any] | None, str]:
    """Direct GET of a ClusterRole or ClusterRoleBinding by kind+name: `(doc, problem)`.
    When `ignore_not_found=True`, a missing object returns `(None, "")`."""
    check(kind in RBAC_PATHS, f"unexpected RBAC kind {kind!r}")
    resource = "clusterrole" if kind == "ClusterRole" else "clusterrolebinding"
    extra = ("--ignore-not-found",) if ignore_not_found else ()
    res = tools.kubectl_run("get", resource, name, *extra, "-o", "json", timeout=60.0)
    if not cmd_ok(res):
        return None, f"cannot read {kind}/{name}: {describe(res)}"
    raw = res["stdout"].strip()
    if ignore_not_found and not raw:
        return None, ""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, f"{kind}/{name}: output is not JSON ({exc})"
    if not isinstance(doc, dict):
        return None, f"{kind}/{name}: output is not a JSON object"
    return doc, ""


def read_rbac_object(tools: Tools, kind: str, name: str) -> tuple[str | None, str | None, str | None, str]:
    """Fresh GET of a ClusterRole or ClusterRoleBinding: (uid, label, annotation, problem)."""
    doc, problem = read_rbac_doc(tools, kind, name, ignore_not_found=False)
    if problem:
        return None, None, None, problem
    uid, lbl, tok = rbac_object_identity(doc, kind, name)
    return uid, lbl, tok, ""


def claim_sonobuoy_rbac(tools: Tools, work_dir: pathlib.Path, owner: dict[str, Any]) -> list[dict[str, Any]]:
    """Atomically pre-create run-specific ClusterRole and ClusterRoleBinding
    (`sonobuoy-serviceaccount-sonobuoy-<run_id[:12]>`) stamped with
    `owner["run_id"]` via create-only POST (`kubectl create -f`), recording
    each confirmed `(kind, name, uid, path)` into `owner["rbac"]` immediately
    as it is created.

    The create response MUST establish the authoritative UID: if a marker is
    absent from the create response, a follow-up GET may ONLY confirm that
    EXACT same UID (a different UID fails immediately without recording it).
    AlreadyExists or any ambiguous create error raises WITHOUT recording the
    unowned/unconfirmed object so teardown will NEVER delete a foreign RBAC
    object (while still cleaning up any object THIS run already created).

    Create INTENTS (`owner["rbac_intents"]`): BEFORE each POST a `{kind, name,
    state: "sent"}` intent is recorded, so a POST whose outcome never reached
    us (a kubectl timeout or a transport error after the server committed)
    can still be reconciled by `adopt_sent_rbac_intents` at teardown (ONLY
    via the secret per-run `RBAC_NONCE_KEY` label every create carries). A
    definitive 409 AlreadyExists drops the intent (ours was never created); a
    create RESPONSE without an authoritative/confirmed UID marks it
    `"unconfirmed"` (never adopted or deleted; it stays `unresolved_rbac`, a
    FAIL, and blocks the namespace DELETE). The caller
    (`run_gate`) runs this whole claim -- each POST AND the recording of its
    UID -- with cancellation deferred."""
    run_id = owner["run_id"]
    rbac_name = run_rbac_name(run_id)
    claimed: list[dict[str, Any]] = owner.setdefault("rbac", [])
    intents: list[dict[str, Any]] = owner.setdefault("rbac_intents", [])
    # Astra R8 P1-3: a fresh SECRET per-run nonce label on every create, the
    # only evidence `adopt_sent_rbac_intents` accepts for a lost response.
    nonce = owner.get("rbac_nonce")
    if not _valid_nonce(nonce):
        nonce = owner["rbac_nonce"] = new_rbac_nonce()
    specs = (
        ("ClusterRole", "sonobuoy-clusterrole.json", cluster_role_manifest(run_id, nonce)),
        ("ClusterRoleBinding", "sonobuoy-clusterrolebinding.json", cluster_role_binding_manifest(run_id, nonce)),
    )
    for kind, filename, doc in specs:
        manifest = work_dir / filename
        fd = os.open(manifest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        intent: dict[str, Any] = {"kind": kind, "name": rbac_name, "state": "sent"}
        intents.append(intent)  # BEFORE the POST: an interrupted POST stays reconcilable
        res = tools.kubectl_run("create", "-f", str(manifest), "-o", "json", timeout=60.0)
        if not cmd_ok(res):
            text = (res.get("stderr") or "") + (res.get("stdout") or "")
            lost = not res.get("timed_out") and ("AlreadyExists" in text or "already exists" in text)
            if lost:
                intents.remove(intent)  # 409: the object predates our POST; ours was never created
            raise GateError(
                (f"{kind} {rbac_name} was created concurrently by someone else (409 AlreadyExists): "
                 "not ours, nothing run, foreign RBAC not deleted")
                if lost else
                f"could not claim {kind} {rbac_name} (outcome unknown: the create intent is reconciled at teardown, "
                f"nothing run): {describe(res)}"
            )
        try:
            created_doc = json.loads(res["stdout"])
        except json.JSONDecodeError:
            created_doc = None
        created_uid, lbl, tok = rbac_object_identity(created_doc, kind, rbac_name)
        if created_uid is None:
            intent["state"] = "unconfirmed"
            raise GateError(
                f"created {kind} {rbac_name} but create response established no authoritative UID; "
                f"it may be left behind with {RBAC_RUN_ID_KEY}={run_id}; nothing run, unconfirmed RBAC not deleted"
            )
        if lbl != run_id or tok != run_id:
            got_uid, got_lbl, got_tok, problem = read_rbac_object(tools, kind, rbac_name)
            if not (got_uid == created_uid and got_lbl == run_id and got_tok == run_id):
                intent.update(state="unconfirmed", create_uid=created_uid)
                raise GateError(
                    f"created {kind} {rbac_name} (uid={created_uid!r}) but follow-up GET did not confirm the same UID/run-id "
                    f"(got uid={got_uid!r} label={got_lbl!r} ann={got_tok!r}{f'; {problem}' if problem else ''}); "
                    f"it may be left behind with {RBAC_RUN_ID_KEY}={run_id}; nothing run, unconfirmed RBAC not deleted"
                )
        claimed.append({
            "kind": kind,
            "name": rbac_name,
            "uid": created_uid,
            "path": RBAC_PATHS[kind] + urllib.parse.quote(rbac_name, safe=""),
        })
        intents.remove(intent)  # resolved: the exact UID is recorded in the claim table
    return claimed


def rbac_manifest_body(kind: str, run_id: str) -> dict[str, Any]:
    """The kind-specific body (`rules`, or `roleRef` + `subjects`) THIS run's
    manifest POSTs, for exact-match adoption of a "sent" create intent."""
    if kind == "ClusterRole":
        return {"rules": cluster_role_manifest(run_id)["rules"]}
    doc = cluster_role_binding_manifest(run_id)
    return {"roleRef": doc["roleRef"], "subjects": doc["subjects"]}


def adopt_sent_rbac_intents(tools: Tools, owner: dict[str, Any]) -> list[str]:
    """Reconcile every `"sent"` create intent (a POST whose outcome never
    reached us) by a direct GET of its exact kind+name.

    Adoption (Astra R8 P1-3) needs the SECRET per-run nonce: the live object
    must carry `RBAC_NONCE_KEY=<owner["rbac_nonce"]>` -- a fresh random value
    sent ONLY in this run's create requests, never derivable from the run id,
    the name or the manifest -- AND all of this run's markers
    (`component=sonobuoy`, `namespace=sonobuoy`, the run-id label AND
    annotation), a UID, a `creationTimestamp` not before our namespace claim
    and EXACTLY this run's manifest body. Body/markers/timestamp alone never
    suffice (a controller-recreated replacement can copy them). Only then is
    its live UID added to `owner["rbac"]` (`adopted`) and revoked with its
    own UID precondition.

    Absence never resolves an intent (Astra R8 P1-4): a 404 after a lost
    response does not prove the POST will never commit, so the intent stays
    UNRESOLVED (re-checked on every later pass, adopted and revoked if our
    nonce-carrying object materializes) and is returned as an
    `unresolved_rbac` problem (a FAIL). Anything else that exists under the
    name is never deleted and is a problem too. `"unconfirmed"` intents (a
    create response without a confirmed UID) are never adopted."""
    problems: list[str] = []
    intents = owner.get("rbac_intents")
    if intents is None:
        return problems
    if not isinstance(intents, list):
        return [f"owner['rbac_intents'] is malformed ({intents!r}); RBAC create intents not reconciled"]
    run_id = owner.get("run_id")
    since = owner.get("created")
    nonce = owner.get("rbac_nonce")
    claimed = owner.setdefault("rbac", [])
    unresolved: list[Any] = []
    for rec in intents:
        if not (isinstance(rec, dict) and rec.get("kind") in RBAC_PATHS and isinstance(rec.get("name"), str)
                and K8S_NAME_RE.match(rec["name"])):
            problems.append(f"malformed RBAC create intent {rec!r}")
            unresolved.append(rec)
            continue
        kind, name = rec["kind"], rec["name"]
        if rec.get("state") != "sent":
            problems.append(f"unresolved_rbac: {kind}/{name}: create response never confirmed a UID; never adopted or deleted")
            unresolved.append(rec)
            continue
        doc, err = read_rbac_doc(tools, kind, name, ignore_not_found=True)
        if err:
            problems.append(f"unresolved_rbac: {kind}/{name}: pending create intent unreconciled: {err}")
            unresolved.append(rec)
            continue
        if doc is None:
            problems.append(
                f"unresolved_rbac: {kind}/{name}: the create POST never returned a definitive server response and the "
                "object is absent now; absence does not prove the POST can never commit (intent kept, never certified clean)"
            )
            unresolved.append(rec)
            continue
        uid, lbl, tok = rbac_object_identity(doc, kind, name)
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        labels = meta.get("labels") if isinstance(meta.get("labels"), dict) else {}
        created = creation_time(doc)
        valid_since = not isinstance(since, bool) and isinstance(since, (int, float))
        want_body = rbac_manifest_body(kind, run_id) if isinstance(run_id, str) and RUN_ID_RE.match(run_id) else None
        if (
            uid is not None
            and _valid_nonce(nonce)
            and labels.get(RBAC_NONCE_KEY) == nonce
            and want_body is not None
            and lbl == run_id
            and tok == run_id
            and labels.get("component") == "sonobuoy"
            and labels.get("namespace") == SONOBUOY_NS
            and valid_since
            and created is not None
            and created >= since
            and all(doc.get(k) == v for k, v in want_body.items())
        ):
            claimed.append({
                "kind": kind,
                "name": name,
                "uid": uid,
                "path": RBAC_PATHS[kind] + urllib.parse.quote(name, safe=""),
                "adopted": "sent-create-intent",
            })
            continue
        problems.append(
            f"unresolved_rbac: {kind}/{name}: live object (uid={uid!r} label={lbl!r} ann={tok!r}, secret nonce "
            f"{'matches' if _valid_nonce(nonce) and labels.get(RBAC_NONCE_KEY) == nonce else 'absent or wrong'}) does not "
            "prove it was created by this run's interrupted POST; not deleted"
        )
        unresolved.append(rec)
    owner["rbac_intents"] = unresolved
    return problems


def rbac_claim_names(owner: dict[str, Any] | None) -> list[dict[str, Any]] | None:
    """Every recorded claim AND every unresolved create intent (kind + name),
    for the direct by-name leftover check in `verify_teardown`."""
    if not isinstance(owner, dict):
        return None
    claims = owner.get("rbac")
    out = list(claims) if isinstance(claims, list) else []
    intents = owner.get("rbac_intents")
    if isinstance(intents, list):
        out += [{"kind": r.get("kind"), "name": r.get("name")} for r in intents if isinstance(r, dict)]
    return out


def namespace_identity(doc: Any) -> tuple[str | None, str | None]:
    """(uid, run-id annotation) of a Namespace object, or Nones."""
    meta = doc.get("metadata") if isinstance(doc, dict) else None
    if not isinstance(meta, dict) or meta.get("name") != SONOBUOY_NS:
        return None, None
    uid = meta.get("uid") if isinstance(meta.get("uid"), str) and meta.get("uid") else None
    ann = meta.get("annotations") if isinstance(meta.get("annotations"), dict) else {}
    token = ann.get(RUN_ID_KEY) if isinstance(ann.get(RUN_ID_KEY), str) else None
    return uid, token


K8S_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def creation_time(doc: Any) -> float | None:
    """`metadata.creationTimestamp` (RFC 3339, UTC `Z`) as epoch seconds, or None."""
    meta = doc.get("metadata") if isinstance(doc, dict) else None
    raw = meta.get("creationTimestamp") if isinstance(meta, dict) else None
    if not isinstance(raw, str):
        return None
    try:
        return calendar.timegm(time.strptime(raw, K8S_TIME_FORMAT))
    except (ValueError, OverflowError):
        return None


def read_sonobuoy_namespace(tools: Tools) -> tuple[str | None, str | None, str, float | None]:
    """Fresh GET of the `sonobuoy` namespace: (uid, run-id, problem, created)."""
    res = tools.kubectl_run("get", "namespace", SONOBUOY_NS, "-o", "json", timeout=60.0)
    if not cmd_ok(res):
        return None, None, f"cannot read namespace {SONOBUOY_NS}: {describe(res)}", None
    try:
        doc = json.loads(res["stdout"])
    except json.JSONDecodeError as exc:
        return None, None, f"namespace {SONOBUOY_NS}: output is not JSON ({exc})", None
    uid, token = namespace_identity(doc)
    return uid, token, "", creation_time(doc)


def claim_sonobuoy_namespace(tools: Tools, work_dir: pathlib.Path, run_id: str) -> dict[str, Any]:
    """Atomically create the `sonobuoy` namespace stamped with `run_id`.
    Creation is the ONLY proof of ownership: AlreadyExists (a concurrent run
    won) or any other error raises, and the caller then neither runs nor
    deletes anything. Returns `{"run_id", "uid"}` of the namespace we made."""
    manifest = work_dir / "sonobuoy-namespace.json"
    fd = os.open(manifest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(namespace_manifest(run_id), fh)
    res = tools.kubectl_run("create", "-f", str(manifest), "-o", "json", timeout=60.0)
    if not cmd_ok(res):
        text = (res.get("stderr") or "") + (res.get("stdout") or "")
        lost = "AlreadyExists" in text or "already exists" in text
        raise GateError(
            (f"namespace {SONOBUOY_NS} was created concurrently by someone else (409 AlreadyExists): "
             "not ours, nothing run, nothing deleted")
            if lost else
            f"could not claim namespace {SONOBUOY_NS} (ownership unproven, nothing run, nothing deleted): {describe(res)}"
        )
    try:
        doc = json.loads(res["stdout"])
    except json.JSONDecodeError:
        doc = None
    created_uid, token = namespace_identity(doc)
    created = creation_time(doc)
    check(
        created_uid is not None,
        f"created namespace {SONOBUOY_NS} but create response established no authoritative UID; "
        f"it may be left behind with {RUN_ID_KEY}={run_id}; nothing run, nothing deleted",
    )
    if token != run_id:
        got_uid, got_token, problem, got_created = read_sonobuoy_namespace(tools)
        check(
            got_uid == created_uid and got_token == run_id,
            f"created namespace {SONOBUOY_NS} (uid={created_uid!r}) but follow-up GET did not confirm the same UID/run-id "
            f"(got uid={got_uid!r} token={got_token!r}{f'; {problem}' if problem else ''}); "
            f"it may be left behind with {RUN_ID_KEY}={run_id}; nothing run, nothing deleted",
        )
        if created is None:
            created = got_created
    # `created` (server clock) and `rbac` (pre-created run-owned RBAC UIDs on
    # shared clusters) bound which Sonobuoy RBAC can be ours (see `owned_rbac`).
    return {"run_id": run_id, "uid": created_uid, "created": created, "rbac": []}


def verify_namespace_owner(tools: Tools, owner: dict[str, Any] | None) -> tuple[bool, str]:
    """True only if the live `sonobuoy` namespace still has OUR UID and run-id.
    A read-then-act check only: the delete itself is UID-preconditioned
    (`precondition_delete`), so a replacement made after this read survives."""
    if not owner or not owner.get("uid") or not owner.get("run_id"):
        return False, "no ownership record"
    uid, token, problem, _ = read_sonobuoy_namespace(tools)
    if problem:
        return False, problem
    if uid != owner["uid"] or token != owner["run_id"]:
        return False, f"namespace {SONOBUOY_NS} is not ours (uid={uid!r} {RUN_ID_KEY}={token!r}, ours uid={owner['uid']!r})"
    return True, ""


def run_gate(tools: Tools, opts: GateOptions, work_dir: pathlib.Path, ev: dict[str, Any]) -> None:
    """Record all evidence into `ev`. Once this run has atomically claimed
    the `sonobuoy` namespace, teardown ALWAYS runs; `sonobuoy delete` is
    invoked only after re-proving that the namespace is still ours."""
    ev.setdefault("errors", [])
    ev["expect_nodes"] = opts.expect_nodes
    ev["run_started"] = False
    ver = json_stdout(tools.kubectl_run("version", "-o", "json"), "kubectl version -o json")
    ev["server"] = verify_server_identity(ver, opts.allow_control)
    # Provisional: `finalize_report` also requires >= GATE_MIN_NODES Ready
    # nodes and DaemonSet results from >= GATE_MIN_NODES of them.
    ev["counts_for_gate"] = ev["server"]["identity"] == "rustkube"
    ev["cluster"] = summarize_nodes(json_stdout(tools.kubectl_run("get", "nodes", "-o", "json"), "kubectl get nodes"))
    sv = tools.sonobuoy_run("version", "--short", timeout=30.0)
    check(cmd_ok(sv), f"sonobuoy version failed: {describe(sv)}")
    ev["sonobuoy_cli_version"] = sv["stdout"].strip()
    pre = footprint_leftovers(sonobuoy_footprint(tools))
    check(not pre, f"cluster already holds Sonobuoy/e2e state (not ours, nothing deleted): {pre}")
    # The claim is a critical section: a signal mid-create would otherwise
    # leave a namespace we created but never recorded (so never deleted).
    CANCEL.deferring = True
    # Raises (no run, no teardown, no delete) unless OUR create won the race.
    owner = claim_sonobuoy_namespace(tools, work_dir, new_run_id())
    ev["namespace_owner"] = owner

    shared_cluster = opts.exclusive_cluster is not True
    try:
        CANCEL.deferring = False
        CANCEL.checkpoint()  # a signal deferred during the claim cancels now: teardown below
        if shared_cluster:
            # Each RBAC create intent + POST + recording of the returned UID is
            # ONE critical section: a signal can never land after the server
            # committed a create but before its UID entered `owner["rbac"]`.
            CANCEL.deferring = True
            claim_sonobuoy_rbac(tools, work_dir, owner)
            CANCEL.deferring = False
            CANCEL.checkpoint()
        ev["run_started"] = True
        log(f"sonobuoy run --mode quick --kubernetes-version {K8S_VERSION} --wait={opts.run_wait_minutes}")
        run = tools.sonobuoy_run(
            *sonobuoy_run_args(tools, opts.run_wait_minutes, disable_rbac=shared_cluster),
            timeout=opts.run_wait_minutes * 60 + 300,
            capture=False,
        )
        ev["run"] = cmd_record(run)
        ev["run_ok"] = cmd_ok(run)
        ev["status"] = summarize_status(json_stdout(tools.sonobuoy_run("status", "--json", "--kubeconfig", str(tools.kubeconfig)), "sonobuoy status --json"))
        out_dir = work_dir / "results"
        out_dir.mkdir(mode=0o700)
        ret = tools.sonobuoy_run("retrieve", str(out_dir), "--kubeconfig", str(tools.kubeconfig), "--filename", "sonobuoy-results.tar.gz", timeout=600.0)
        check(cmd_ok(ret), f"sonobuoy retrieve failed: {describe(ret)}")
        tarball = out_dir / "sonobuoy-results.tar.gz"
        check(tarball.is_file() and not tarball.is_symlink(), "sonobuoy retrieve produced no results tarball")
        ev["results_tarball"] = {"name": tarball.name, "sha256": sha256_file(tarball), "size": tarball.stat().st_size}
        if opts.results_out is not None:
            shutil.copyfile(tarball, opts.results_out)
        rep = tools.sonobuoy_run("results", str(tarball), "--plugin", E2E_PLUGIN, timeout=300.0)
        check(cmd_ok(rep), f"sonobuoy results failed: {describe(rep)}")
        ev["results_report"] = parse_results_report(rep["stdout"])
        det = tools.sonobuoy_run("results", str(tarball), "--plugin", E2E_PLUGIN, "--mode", "detailed", timeout=300.0)
        check(cmd_ok(det), f"sonobuoy results --mode detailed failed: {describe(det)}")
        ev["results_detailed"] = parse_results_detailed(det["stdout"])
        inspected = inspect_results_tarball(tarball)
        ev["results_tarball"].update({"members": inspected["members"], "plugins": inspected["plugins"]})
        ev["junit"] = summarize_junit(inspected["junit"])
    except GateError as exc:
        ev["errors"].append(str(exc))
    finally:
        # FIRST statement (plain store, no call): from here on SIGTERM/SIGINT
        # are deferred, so cluster cleanup AND its verification always finish.
        # Deferral stays on: the caller's host cleanup follows, and only
        # `CANCEL.release()` (after ALL teardown) restores the handlers.
        CANCEL.deferring = True
        ev["teardown"] = teardown_sonobuoy(tools, opts, owner, work_dir)


DELETE_SCOPE_ALL = "all: harness-owned ephemeral cluster (namespace, every e2e namespace, all component=sonobuoy RBAC)"
DELETE_SCOPE_RUN = (
    f"run: UID-preconditioned DELETE of namespace {SONOBUOY_NS} and ONLY of ClusterRole/ClusterRoleBinding "
    f"objects created by THIS run (exact claimed (kind, name, uid) + {RBAC_RUN_ID_KEY} label/annotation; "
    f"never name-only `sonobuoy delete`)"
)
RUN_RBAC_SELECTOR = f"{SONOBUOY_COMPONENT_LABEL},namespace={SONOBUOY_NS}"
NAMESPACE_PATH = f"/api/v1/namespaces/{SONOBUOY_NS}"
RBAC_PATHS = {
    "ClusterRole": "/apis/rbac.authorization.k8s.io/v1/clusterroles/",
    "ClusterRoleBinding": "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/",
}
K8S_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")
CONFLICT_MARKERS = ("Conflict", "409", "Precondition failed", "precondition")


def sonobuoy_delete_args(tools: Tools, opts: GateOptions) -> tuple[list[str], str]:
    """`(argv, scope)` of `sonobuoy delete --all`, used ONLY on the cluster
    this harness booted (`exclusive_cluster`): `--all` also deletes EVERY e2e
    namespace and ALL Sonobuoy RBAC cluster-wide. On a shared cluster a
    name-only delete is never used (see `delete_owned_shared`), so asking
    for it there is an error."""
    check(opts.exclusive_cluster is True, "`sonobuoy delete` is only used on the harness-owned --node-local cluster")
    argv = ["delete", "--namespace", SONOBUOY_NS, "--all", f"--wait={opts.delete_wait_minutes}", "--wait-output", "silent",
            "--kubeconfig", str(tools.kubeconfig)]
    return argv, DELETE_SCOPE_ALL


def delete_options(uid: str) -> dict[str, Any]:
    check(isinstance(uid, str) and bool(uid), "a UID precondition needs a non-empty UID")
    return {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": uid}}


def precondition_delete(tools: Tools, work_dir: pathlib.Path, path: str, uid: str, seq: int) -> dict[str, Any]:
    """Server-enforced `DELETE <path>` carrying `DeleteOptions.preconditions.uid`
    (`kubectl delete --raw <path> -f <body>`): the API server deletes the
    object only if its UID is still `uid`; an object replaced under the same
    name answers 409 Conflict and survives."""
    body = work_dir / f"delete-options-{seq}.json"
    fd = os.open(body, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(delete_options(uid), fh)
    res = tools.kubectl_run("delete", "--raw", path, "-f", str(body), timeout=120.0)
    rec: dict[str, Any] = {"path": path, "uid": uid, **cmd_record(res), "ok": cmd_ok(res)}
    if not rec["ok"]:
        text = (res.get("stderr") or "") + (res.get("stdout") or "")
        rec["conflict"] = any(m in text for m in CONFLICT_MARKERS)
        rec["error"] = describe(res)
    return rec


def list_run_rbac(tools: Tools) -> list[Any]:
    doc = json_stdout(
        tools.kubectl_run("get", "clusterroles,clusterrolebindings", "-l", RUN_RBAC_SELECTOR, "-o", "json", timeout=60.0),
        f"kubectl get clusterroles,clusterrolebindings -l {RUN_RBAC_SELECTOR}",
    )
    items = doc.get("items") if isinstance(doc, dict) else None
    check(isinstance(items, list), "Sonobuoy RBAC list is malformed")
    return items  # type: ignore[return-value]


def owned_rbac(items: list[Any], owner: dict[str, Any] | None) -> tuple[list[dict[str, Any]], list[str]]:
    """`(ours, refused)`. On a shared cluster, an RBAC object is ours ONLY if:
      1. `owner` carries a valid `run_id`, `created` timestamp, and `rbac` claim list;
      2. it is a ClusterRole or ClusterRoleBinding with a valid name and UID;
      3. its labels carry `component=sonobuoy`, `namespace=sonobuoy`, AND our
         run-specific `rustkube.io/sonobuoy-run-id=<run_id>` (in both labels and
         annotations);
      4. its exact `(kind, name, uid)` matches an object THIS run pre-created
         and recorded in `owner["rbac"]`;
      5. its `creationTimestamp` is present and `>= owner["created"]`.

    Any other object (including a foreign controller's ClusterRole carrying
    `component=sonobuoy,namespace=sonobuoy` created after our claim) is
    recorded in `refused` and NEVER deleted."""
    run_id = owner.get("run_id") if isinstance(owner, dict) else None
    since = owner.get("created") if isinstance(owner, dict) else None
    claimed_raw = owner.get("rbac") if isinstance(owner, dict) else None
    valid_run_id = isinstance(run_id, str) and bool(RUN_ID_RE.match(run_id))
    valid_since = not isinstance(since, bool) and isinstance(since, (int, float))
    claimed_map: dict[tuple[str, str], str] = {}
    if isinstance(claimed_raw, list):
        for rec in claimed_raw:
            if (
                isinstance(rec, dict)
                and rec.get("kind") in RBAC_PATHS
                and isinstance(rec.get("name"), str)
                and K8S_NAME_RE.match(rec["name"])
                and isinstance(rec.get("uid"), str)
                and rec["uid"]
            ):
                claimed_map[(rec["kind"], rec["name"])] = rec["uid"]
    ours: list[dict[str, Any]] = []
    refused: list[str] = []
    for i, obj in enumerate(items):
        meta = obj.get("metadata") if isinstance(obj, dict) else None
        if not isinstance(meta, dict):
            refused.append(f"items[{i}]: malformed object")
            continue
        kind, name, uid = obj.get("kind"), meta.get("name"), meta.get("uid")
        labels = meta.get("labels") if isinstance(meta.get("labels"), dict) else {}
        annotations = meta.get("annotations") if isinstance(meta.get("annotations"), dict) else {}
        created = creation_time(obj)
        where = f"{kind}/{name}"
        if kind not in RBAC_PATHS:
            refused.append(f"{where}: unexpected kind")
        elif not (isinstance(name, str) and K8S_NAME_RE.match(name)):
            refused.append(f"{where}: invalid name")
        elif not (isinstance(uid, str) and uid):
            refused.append(f"{where}: no UID")
        elif not valid_run_id or not isinstance(claimed_raw, list):
            refused.append(f"{where}: missing run ownership claim record (not provably ours)")
        elif labels.get("component") != "sonobuoy" or labels.get("namespace") != SONOBUOY_NS:
            refused.append(f"{where}: labels {labels!r} are not component=sonobuoy,namespace={SONOBUOY_NS}")
        elif labels.get(RBAC_RUN_ID_KEY) != run_id or annotations.get(RBAC_RUN_ID_KEY) != run_id:
            refused.append(f"{where}: missing or mismatched {RBAC_RUN_ID_KEY} (not created by this run)")
        elif claimed_map.get((kind, name)) != uid:
            refused.append(
                f"{where}: UID {uid!r} does not match this run's recorded claim {claimed_map.get((kind, name))!r} (foreign RBAC, not deleted)"
            )
        elif not valid_since or created is None or created < since:
            refused.append(f"{where}: creationTimestamp does not postdate our namespace claim (not provably ours)")
        else:
            ours.append({"kind": kind, "name": name, "uid": uid, "path": RBAC_PATHS[kind] + urllib.parse.quote(name, safe="")})
    return ours, refused


def reconcile_run_rbac(tools: Tools, owner: dict[str, Any] | None) -> tuple[list[Any], list[str]]:
    """Combine `list_run_rbac(tools)` with a direct by-(kind, name) GET for
    EVERY recorded claim in `owner["rbac"]` so stripping `component=sonobuoy`
    or `namespace=sonobuoy` can never hide a live claimed ClusterRole or
    ClusterRoleBinding from teardown verification or ownership checks.

    A FAILED label-selected LIST never short-circuits: it is recorded as a
    problem (a FAIL) and every recorded claim is still read directly by
    kind+name, so a transient LIST error can never leave this run's
    cluster-admin ClusterRoleBinding live."""
    problems: list[str] = []
    try:
        items = list(list_run_rbac(tools))
    except (OSError, GateError) as exc:
        items = []
        problems.append(f"cannot list run RBAC by label ({exc}); recorded claims are still read and revoked by kind+name")
    seen: set[tuple[str, str]] = set()
    for obj in items:
        if isinstance(obj, dict):
            meta = obj.get("metadata")
            if isinstance(meta, dict) and isinstance(obj.get("kind"), str) and isinstance(meta.get("name"), str):
                seen.add((obj["kind"], meta["name"]))
    claimed_raw = owner.get("rbac") if isinstance(owner, dict) else None
    if not isinstance(claimed_raw, list):
        problems.append("missing owner['rbac'] claim list (cannot reconcile claimed RBAC)")
        return items, problems
    for idx, rec in enumerate(claimed_raw):
        if (
            not isinstance(rec, dict)
            or rec.get("kind") not in RBAC_PATHS
            or not isinstance(rec.get("name"), str)
            or not K8S_NAME_RE.match(rec["name"])
            or not isinstance(rec.get("uid"), str)
            or not rec["uid"]
        ):
            problems.append(f"owner['rbac'][{idx}]: malformed RBAC claim record {rec!r}")
            continue
        key = (rec["kind"], rec["name"])
        if key in seen:
            continue
        doc, err = read_rbac_doc(tools, rec["kind"], rec["name"], ignore_not_found=True)
        if err:
            problems.append(err)
        elif doc is not None:
            items.append(doc)
            seen.add(key)
    return items, problems


def _rbac_revoke_order(o: dict[str, Any]) -> int:
    # The ClusterRoleBinding is the live privilege grant: revoke it first.
    return 0 if o.get("kind") == "ClusterRoleBinding" else 1


# Bounded wait for THIS run's grant to be proven gone (and for a lost-response
# create to materialize so it can still be adopted + revoked); module
# constants so the unit tests can shorten them.
RBAC_CONFIRM_MAX_S = 120.0
RBAC_CONFIRM_INTERVAL_S = 1.0
# delete-options file numbering for re-check deletes (first-pass deletes use 1..n, the namespace 0).
RBAC_RECHECK_SEQ = 100


def _valid_claim(rec: Any) -> bool:
    return (
        isinstance(rec, dict)
        and rec.get("kind") in RBAC_PATHS
        and isinstance(rec.get("name"), str)
        and bool(K8S_NAME_RE.match(rec["name"]))
        and isinstance(rec.get("uid"), str)
        and bool(rec["uid"])
    )


def rbac_claims_still_live(tools: Tools, owner: dict[str, Any]) -> list[str]:
    """Problems keeping THIS run's recorded RBAC claims from being proven
    GONE: each `(kind, name, uid)` in `owner["rbac"]` must read 404 NotFound
    or a DIFFERENT non-empty UID (our object is gone; the replacement is not
    ours). The same UID (DELETE refused, or held by finalizers), an object
    without a readable UID, a read error or a malformed claim is unproven."""
    claims = owner.get("rbac")
    if not isinstance(claims, list):
        return ["owner['rbac'] claim list is missing or malformed: revocation unproven"]
    problems: list[str] = []
    for idx, rec in enumerate(claims):
        if not _valid_claim(rec):
            problems.append(f"owner['rbac'][{idx}]: malformed RBAC claim record {rec!r}: revocation unproven")
            continue
        kind, name = rec["kind"], rec["name"]
        doc, err = read_rbac_doc(tools, kind, name, ignore_not_found=True)
        if err:
            problems.append(f"{kind}/{name}: revocation unproven: {err}")
            continue
        if doc is None:
            continue  # 404 NotFound: gone
        uid, _, _ = rbac_object_identity(doc, kind, name)
        if uid is None:
            problems.append(f"{kind}/{name}: live object without a readable UID: revocation unproven")
        elif uid == rec["uid"]:
            problems.append(f"{kind}/{name} (uid {uid}) is STILL LIVE (DELETE refused or held by finalizers)")
    return problems


def confirm_rbac_revoked(
    tools: Tools, owner: dict[str, Any], work_dir: pathlib.Path, timeout_s: float, seq: int = RBAC_RECHECK_SEQ,
) -> dict[str, Any]:
    """Bounded poll (>= 1 pass) until THIS run's grant is PROVEN gone:
    every recorded claim reads 404 / a different UID (`rbac_claims_still_live`)
    AND no create intent is unresolved. Every pass first re-checks the
    unresolved `"sent"` intents (`adopt_sent_rbac_intents`): an object our
    lost POST created that materialized since (it carries our secret nonce)
    is adopted and deleted at once with its own UID precondition. Never
    raises."""
    deadline = time.monotonic() + max(0.0, timeout_s)
    out: dict[str, Any] = {"gone": False, "problems": [], "deletes": []}
    while True:
        known = {(r.get("kind"), r.get("name"), r.get("uid")) for r in owner.get("rbac") or [] if isinstance(r, dict)}
        try:
            intent_problems = adopt_sent_rbac_intents(tools, owner)
        except (OSError, GateError) as exc:
            intent_problems = [f"unresolved_rbac: cannot re-check RBAC create intents: {exc}"]
        for rec in [r for r in owner.get("rbac") or [] if _valid_claim(r)]:
            if (rec["kind"], rec["name"], rec["uid"]) in known:
                continue
            log(f"adopted {rec['kind']}/{rec['name']} (uid {rec['uid']}) from a lost-response create intent; revoking it")
            try:
                out["deletes"].append(precondition_delete(tools, work_dir, rec["path"], rec["uid"], seq))
            except (OSError, GateError) as exc:
                out["deletes"].append({"path": rec["path"], "uid": rec["uid"], "ok": False, "error": str(exc)})
            seq += 1
        try:
            problems = rbac_claims_still_live(tools, owner) + intent_problems
        except (OSError, GateError) as exc:
            problems = [f"cannot confirm RBAC revocation: {exc}", *intent_problems]
        if not problems:
            out.update(gone=True, problems=[])
            return out
        out["problems"] = problems
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return out
        time.sleep(min(RBAC_CONFIRM_INTERVAL_S, remaining))


def unresolved_rbac_intents(owner: dict[str, Any] | None) -> list[Any]:
    intents = owner.get("rbac_intents") if isinstance(owner, dict) else None
    if intents is None:
        return []
    if not isinstance(intents, list):
        return [intents]
    return [{k: r.get(k) for k in ("kind", "name", "state")} if isinstance(r, dict) else r for r in intents]


def revoke_owned_rbac(
    tools: Tools, owner: dict[str, Any], work_dir: pathlib.Path, seq: int = 1, confirm_timeout_s: float = 0.0,
) -> dict[str, Any]:
    """Delete THIS run's ClusterRoleBinding/ClusterRole INDEPENDENTLY of the
    namespace: each object is proven ours by its OWN recorded `(kind, name,
    uid)` claim + run-id label/annotation (`owned_rbac`) and deleted with its
    OWN UID precondition, so a vanished, replaced (UID mismatch) or
    DELETE-conflicting `sonobuoy` namespace can never leave our cluster-admin
    grant live for a `sonobuoy-serviceaccount` in a replacement namespace.
    "sent" create intents (interrupted POSTs) are reconciled first
    (`adopt_sent_rbac_intents`, secret-nonce adoption only). Then the
    revocation is CONFIRMED (`confirm_rbac_revoked`): `rbac_revoked` is True
    only once every recorded claim is gone and no create intent is left
    unresolved (`unresolved_rbac`). Never raises: read problems -- including
    a failed label-selected LIST, which never skips the by-name revocation
    of recorded claims -- are recorded in `rbac_refused`."""
    out: dict[str, Any] = {"rbac_deletes": [], "rbac_refused": [], "rbac_ok": False, "rbac_revoked": False}
    try:
        adopt_sent_rbac_intents(tools, owner)  # its problems are re-derived by the confirmation pass below
    except (OSError, GateError):
        pass
    try:
        rbac_items, read_problems = reconcile_run_rbac(tools, owner)
    except (OSError, GateError) as exc:
        rbac_items, read_problems = [], [f"cannot reconcile run RBAC: {exc}"]
    rbac, refused = owned_rbac(rbac_items, owner)
    out["rbac_refused"] = refused + read_problems
    deletes = []
    for n, o in enumerate(sorted(rbac, key=_rbac_revoke_order), seq):
        try:
            deletes.append(precondition_delete(tools, work_dir, o["path"], o["uid"], n))
        except (OSError, GateError) as exc:
            deletes.append({"path": o["path"], "uid": o["uid"], "ok": False, "error": str(exc)})
    out["rbac_deletes"] = deletes
    conf = confirm_rbac_revoked(tools, owner, work_dir, confirm_timeout_s, seq=seq + RBAC_RECHECK_SEQ)
    out["rbac_recheck_deletes"] = conf["deletes"]
    out["rbac_revoked"] = conf["gone"] is True
    out["rbac_unproven"] = conf["problems"]
    out["unresolved_rbac"] = unresolved_rbac_intents(owner)
    errors = []
    bad = [f"{d['path']}: {d.get('error')}" for d in deletes + conf["deletes"] if not d["ok"]]
    if bad:
        errors.append(f"UID-preconditioned RBAC DELETE refused: {bad}")
    if not out["rbac_revoked"]:
        errors.append(f"revocation of this run's ClusterRoleBinding/ClusterRole is unproven: {conf['problems']}")
    if out["rbac_refused"]:
        errors.append(f"Sonobuoy RBAC not provably ours, not deleted: {out['rbac_refused']}")
    if errors:
        out["rbac_error"] = "; ".join(errors)
    else:
        out["rbac_ok"] = True
    return out


def delete_owned_shared(
    tools: Tools, owner: dict[str, Any], work_dir: pathlib.Path, confirm_timeout_s: float = 0.0,
) -> dict[str, Any]:
    """Shared (`--kubeconfig`) cluster teardown, every delete UID-preconditioned
    on the server. The live privilege grant goes FIRST: this run's own RBAC
    is revoked (`revoke_owned_rbac`: ClusterRoleBinding, then ClusterRole,
    each pinned by its own recorded UID) and its absence CONFIRMED (404 or a
    different UID for every claim, no unresolved create intent). Only then
    is the namespace DELETEd with `preconditions.uid` = our claim UID (409
    if it was replaced since the ownership read: the replacement survives).
    If the revocation is unproven or failed, the namespace DELETE is SKIPPED
    and the teardown fails (Astra R8 P1-5): a namespace recreated under the
    same name can never inherit a still-live grant to its
    `sonobuoy-serviceaccount`."""
    out: dict[str, Any] = {"delete_ok": False, "rbac_deletes": []}
    rv = revoke_owned_rbac(tools, owner, work_dir, seq=1, confirm_timeout_s=confirm_timeout_s)
    for key in ("rbac_deletes", "rbac_refused", "rbac_recheck_deletes", "rbac_revoked", "rbac_unproven", "unresolved_rbac"):
        out[key] = rv.get(key)
    errors = []
    if rv["rbac_revoked"] is not True:
        out["delete"] = {"path": NAMESPACE_PATH, "uid": owner.get("uid"), "ok": False, "skipped": True}
        errors.append(
            f"namespace {SONOBUOY_NS} DELETE skipped: this run's ClusterRoleBinding/ClusterRole are not proven gone "
            f"(a recreated namespace must never inherit a live grant): {rv.get('rbac_unproven')}"
        )
    else:
        try:
            ns = precondition_delete(tools, work_dir, NAMESPACE_PATH, owner["uid"], 0)
        except (OSError, GateError) as exc:
            ns = {"path": NAMESPACE_PATH, "uid": owner.get("uid"), "ok": False, "error": str(exc)}
        out["delete"] = ns
        if not ns["ok"]:
            errors.append(
                f"UID-preconditioned DELETE of namespace {SONOBUOY_NS} (uid {owner['uid']}) was refused"
                f"{' (409 Conflict: replaced since the ownership read)' if ns.get('conflict') else ''}: {ns.get('error')}"
            )
    if not rv["rbac_ok"]:
        errors.append(rv.get("rbac_error") or "run RBAC revocation failed")
    if errors:
        out["delete_error"] = "; ".join(errors)
    else:
        out["delete_ok"] = True
    return out


def rbac_confirm_timeout(opts: GateOptions) -> float:
    return max(0.0, min(float(opts.teardown_timeout_s), RBAC_CONFIRM_MAX_S))


def teardown_sonobuoy(tools: Tools, opts: GateOptions, owner: dict[str, Any] | None, work_dir: pathlib.Path) -> dict[str, Any]:
    exclusive = opts.exclusive_cluster is True
    td: dict[str, Any] = {"delete_invoked": False, "delete_scope": DELETE_SCOPE_ALL if exclusive else DELETE_SCOPE_RUN}
    owned, why = verify_namespace_owner(tools, owner)
    td["ownership_verified"] = owned
    if not owned:
        td["delete_ok"] = False
        td["delete_skipped"] = why
        if not exclusive and isinstance(owner, dict) and (owner.get("rbac") or owner.get("rbac_intents")):
            # The namespace is gone, replaced or unreadable, but our
            # cluster-admin ClusterRoleBinding is pinned by its OWN UID: revoke
            # it anyway so a replacement namespace's ServiceAccount never
            # inherits it. The namespace itself is never touched.
            log(f"namespace {SONOBUOY_NS} not deleted ({why}); revoking this run's own UID-pinned RBAC")
            td["rbac_revocation"] = revoke_owned_rbac(
                tools, owner, work_dir, seq=1, confirm_timeout_s=rbac_confirm_timeout(opts))
            td["unresolved_rbac"] = td["rbac_revocation"].get("unresolved_rbac") or []
        else:
            log(f"NOT deleting anything: {why}")
        td.update(verify_teardown_diagnosed(tools, opts.teardown_timeout_s, None if exclusive else rbac_claim_names(owner)))
        return td
    td["delete_invoked"] = True
    log(f"teardown delete (scope {td['delete_scope']})")
    try:
        if exclusive:
            argv, _ = sonobuoy_delete_args(tools, opts)
            res = tools.sonobuoy_run(*argv, timeout=opts.delete_wait_minutes * 60 + 120)
            td["delete"] = cmd_record(res)
            td["delete_ok"] = cmd_ok(res)
            if not td["delete_ok"]:
                td["delete_error"] = describe(res)
        else:
            td.update(delete_owned_shared(tools, owner, work_dir, confirm_timeout_s=rbac_confirm_timeout(opts)))  # type: ignore[arg-type]
    except (OSError, GateError) as exc:
        td["delete_ok"] = False
        td["delete_error"] = str(exc)
    td.update(verify_teardown_diagnosed(tools, opts.teardown_timeout_s, None if exclusive else rbac_claim_names(owner)))
    return td


def compact_report(ev: dict[str, Any]) -> dict[str, Any]:
    """Evidence for the JSON report: the per-testcase cross-check lists (a
    quick run skips thousands of specs) are replaced by their length."""
    out = {k: v for k, v in ev.items() if k not in ("errors",)}
    owner = out.get("namespace_owner")
    if isinstance(owner, dict) and "rbac_nonce" in owner:
        # The per-run RBAC nonce is a secret: never published.
        out["namespace_owner"] = {k: v for k, v in owner.items() if k != "rbac_nonce"}
    for key in ("junit", "results_detailed"):
        if isinstance(out.get(key), dict) and "cases" in out[key]:
            section = dict(out[key])
            cases = section.pop("cases")
            section["case_count"] = len(cases) if isinstance(cases, list) else None
            out[key] = section
    return out


def finalize_report(ev: dict[str, Any], meta: dict[str, Any]) -> dict[str, Any]:
    failures = evaluate(ev)
    report = {"gate": GATE, **meta, **compact_report(ev)}
    report["failures"] = failures
    report["verdict"] = "PASS" if not failures else "FAIL"
    # Gate eligibility is decided HERE from the recorded evidence, never from
    # server identity alone: a valid single-node PASS stays `counts_for_gate:
    # false` with its reason in `gate_exclusions`.
    excluded = gate_exclusions(ev)
    if excluded:
        report["counts_for_gate"] = False
        report.setdefault("gate_exclusions", []).extend(excluded)
    else:
        report["counts_for_gate"] = ev.get("counts_for_gate") is True
    return seal_report(report)


def seal_report(report: dict[str, Any]) -> dict[str, Any]:
    """Final invariant applied by EVERY path that sets or overrides a verdict
    (local finalize, host finalize, ssh wrapper, `main`): only an explicit
    `verdict == "PASS"` with a literal `counts_for_gate is True` counts;
    anything else forces `counts_for_gate = False`."""
    if report.get("verdict") != "PASS" or report.get("counts_for_gate") is not True:
        report["counts_for_gate"] = False
    return report


# ---------------------------------------------------------------------------
# Node-local: boot the release single-node server with stock CoreDNS
# ---------------------------------------------------------------------------


def load_coredns_gate() -> Any:
    spec = importlib.util.spec_from_file_location("rk_coredns_stock_gate", COREDNS_GATE)
    check(spec is not None and spec.loader is not None, f"cannot load {COREDNS_GATE}")
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def server_argv(bin_dir: pathlib.Path, run: dict[str, Any], extra: Sequence[str] = ()) -> list[str]:
    """The release server's argv. `extra` (`--server-arg`) is appended AFTER the
    defaults, and the server's parser lets the last occurrence of a flag win, so
    e.g. `--wal-fdatasync=false` restores the production WAL start-up probe."""
    return [
        str(bin_dir / "rustkube"), "server", "--single-node", "--spawn-runtime", "--stop-runtime-on-exit",
        "--no-coredns",  # deploys its own CoreDNS below
        "--data-dir", str(run["data_dir"]),
        "--bind-addr", f"0.0.0.0:{run['api_port']}",
        "--advertise-host", "127.0.0.1",
        "--metrics-bind-addr", f"127.0.0.1:{run['metrics_port']}",
        "--node-name", NODE_NAME,
        "--node-ip", run["node_ip"],
        "--pod-cidr", DEFAULT_POD_CIDR,
        "--cluster-dns", run["cluster_dns"],
        "--cluster-domain", run["cluster_domain"],
        "--runtime-socket", str(run["rt_dir"] / "rt.sock"),
        "--runtime-bin-dir", str(bin_dir),
        "--rt-cgroup-parent", str(run["cg_parent"]),
        "--cni-conf-dir", str(run["cni_conf_dir"]),
        "--cni-bin-dir", str(run["cni_bin_dir"]),
        "--wal-fdatasync",
        "--allow-volatile-wal",
        *extra,
    ]


RUNTIME_DIR_PREFIX = "rksq-"


class NodeLocalCluster:
    """Single-node RustKube from the shipped release binaries plus unmodified
    stock CoreDNS. `stop()` undoes exactly what `start()` did.

    The node runtime dir (`/run/rksq-*`, the runtime socket dir that also
    holds sandbox namespace bind mounts) gets the SAME treatment as the
    per-run work dir: created exclusively + pinned (`create_and_pin_work_dir`),
    and at `stop()` torn down by `teardown_work_dir` (mount-table scan,
    pinned unmounts, re-verification, fd-based removal that refuses to cross
    a mount, errors recorded, never `rmtree(ignore_errors=True)`); the result
    lands in `runtime_dir_teardown` and `judge_node_teardown` FAILs on any
    leaked mount or removal error."""

    RUNTIME_BASE = pathlib.Path("/run")
    # Test seams for the runtime-dir teardown (defaults: /proc/self/mounts, umount2).
    mounts_file: pathlib.Path | None = None
    umount: Callable[..., dict[str, Any]] | None = None

    def __init__(self, args: argparse.Namespace, run_dir: pathlib.Path) -> None:
        self.args = args
        self.run_dir = run_dir
        self.bin_dir = pathlib.Path(args.bin_dir).resolve()
        self.cd: Any = None
        self.proc: subprocess.Popen[Any] | None = None
        self.log_fh: Any = None
        self.rt_pin = create_and_pin_work_dir(self.RUNTIME_BASE, prefix=RUNTIME_DIR_PREFIX)
        self.rt_dir = self.rt_pin.path
        self.cg_parent = pathlib.Path("/sys/fs/cgroup") / self.rt_dir.name
        self.ip_fwd = pathlib.Path("/proc/sys/net/ipv4/ip_forward")
        self.prev_ip_fwd: str | None = None
        self.route_localnet = pathlib.Path("/proc/sys/net/ipv4/conf/all/route_localnet")
        self.prev_route_localnet: str | None = None
        self.teardown: dict[str, Any] = {}
        self.kubeconfig = run_dir / "data" / "admin.kubeconfig"

    def start(self) -> dict[str, Any]:
        cd = self.cd = load_coredns_gate()
        for b in REQUIRED_BINS:
            check((self.bin_dir / b).is_file(), f"missing release binary {self.bin_dir / b}")
        os.chmod(self.rt_dir, 0o700)
        self.cg_parent.mkdir(exist_ok=False)
        check(not cd.nft_table_exists(), "rk-proxy nftables table exists before this run (not ours; refusing)")
        prev = self.ip_fwd.read_text(encoding="utf-8").strip()
        if prev != "1":
            self.prev_ip_fwd = prev
            self.ip_fwd.write_text("1\n", encoding="utf-8")
        conformance_cni = getattr(self.args, "cni_profile", "conformance") == "conformance"
        if conformance_cni:
            prev_rl = self.route_localnet.read_text(encoding="utf-8").strip()
            if prev_rl != "1":
                self.prev_route_localnet = prev_rl
                self.route_localnet.write_text("1\n", encoding="utf-8")
        cni_bin = cd.ensure_cni_plugins(
            self.run_dir,
            pathlib.Path(self.args.cni_bin_dir) if self.args.cni_bin_dir else None,
            require_portmap=conformance_cni,
        )
        cni_conf, _ = cd.write_cni_config(
            self.run_dir,
            bridge=DEFAULT_CNI_BRIDGE,
            ip_masq=conformance_cni,
            portmap=conformance_cni,
        )
        run = {
            "data_dir": self.run_dir / "data",
            "api_port": cd.pick_free_port(),
            "metrics_port": cd.pick_free_port(),
            "node_ip": cd.detect_host_ipv4(),
            "cluster_dns": self.args.cluster_dns,
            "cluster_domain": self.args.cluster_domain,
            "rt_dir": self.rt_dir,
            "cg_parent": self.cg_parent,
            "cni_conf_dir": cni_conf,
            "cni_bin_dir": cni_bin,
        }
        server_log = self.run_dir / "server.log"
        self.log_fh = open(server_log, "wb")
        log(f"starting release rustkube server --single-node --spawn-runtime (api port {run['api_port']})")
        # Spawn + register is a cancellation critical section (same as
        # `run_cmd`): a signal during `Popen` is only recorded until the server
        # is in `self.proc`, where `stop()` (always run by `run_local`) finds it.
        prev_deferring = CANCEL.deferring
        CANCEL.deferring = True
        try:
            argv = server_argv(self.bin_dir, run, getattr(self.args, "server_arg", None) or ())
            self.proc = subprocess.Popen(argv, stdout=self.log_fh, stderr=subprocess.STDOUT, start_new_session=True)
        finally:
            CANCEL.deferring = prev_deferring
        if not prev_deferring:
            CANCEL.checkpoint()

        def ready() -> Any:
            if self.proc is not None and self.proc.poll() is not None:
                raise cd.FatalVerificationError(f"rustkube exited early rc={self.proc.returncode}: {tail(server_log.read_text(errors='replace'), 3000)}")
            if not self.kubeconfig.is_file() or self.kubeconfig.stat().st_size == 0:
                return None
            cli = cd.KubeClient(self.kubeconfig, self.run_dir / "tls")
            return cli if cli.get("/readyz", timeout=3.0)[0] == 200 else None

        kube = cd.wait_until("/readyz == 200", 90.0, 0.25, ready)
        log(f"deploying stock CoreDNS {self.args.coredns_image}")
        for path, obj in cd.build_coredns_manifests(
            coredns_image=self.args.coredns_image, cluster_dns=self.args.cluster_dns, cluster_domain=self.args.cluster_domain, cache_ttl=2
        ):
            kube.create_or_ok(path, obj)

        def is_ready(obj: Any) -> bool:
            conds = ((obj or {}).get("status") or {}).get("conditions") or []
            return any(c.get("type") == "Ready" and c.get("status") == "True" for c in conds)

        def coredns_ready() -> Any:
            st, data = kube.get("/api/v1/namespaces/kube-system/pods?labelSelector=k8s-app%3Dkube-dns")
            pods = (data or {}).get("items") or [] if st == 200 and isinstance(data, dict) else []
            return next((pod for pod in pods if is_ready(pod)), None)

        def node_ready() -> Any:
            st, data = kube.get(f"/api/v1/nodes/{NODE_NAME}")
            return data if st == 200 and isinstance(data, dict) and is_ready(data) else None

        cd.wait_until("node Ready", 120.0, 0.5, node_ready)
        cd.wait_until("stock CoreDNS Ready", 180.0, 0.5, coredns_ready)
        log("cluster ready: /readyz, node Ready, stock CoreDNS Ready")
        return {"coredns_image": self.args.coredns_image, "node_name": NODE_NAME}

    def stop(self) -> dict[str, Any]:
        td = self.teardown
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.send_signal(signal.SIGTERM)
                try:
                    self.proc.wait(timeout=45)
                    td["server_exit"] = "sigterm"
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    try:
                        self.proc.wait(timeout=10)
                        td["server_exit"] = "killed"
                    except subprocess.TimeoutExpired:
                        td["server_exit"] = "unkillable"
            else:
                td["server_exit"] = "exited-early"
            td["server_rc"] = self.proc.returncode
            if td.get("server_exit") != "sigterm" or self.proc.returncode != 0:
                td["server_log"] = server_log_excerpt(self.run_dir / "server.log")
            if self.cd is not None:
                try:
                    self.cd.record_nft_teardown(td)
                except Exception as exc:  # noqa: BLE001 - teardown must continue
                    td["nft_error"] = str(exc)
        if self.log_fh is not None:
            self.log_fh.close()
        if self.prev_ip_fwd is not None:
            try:
                self.ip_fwd.write_text(f"{self.prev_ip_fwd}\n", encoding="utf-8")
                td["ip_forward_restored"] = self.prev_ip_fwd
            except OSError as exc:
                td["ip_forward_error"] = str(exc)
        if self.prev_route_localnet is not None:
            try:
                self.route_localnet.write_text(f"{self.prev_route_localnet}\n", encoding="utf-8")
                td["route_localnet_restored"] = self.prev_route_localnet
            except OSError as exc:
                td["route_localnet_error"] = str(exc)
        if self.cg_parent.is_dir():
            for root, dirs, _ in os.walk(self.cg_parent, topdown=False):
                for d in dirs:
                    try:
                        (pathlib.Path(root) / d).rmdir()
                    except OSError:
                        pass
            try:
                self.cg_parent.rmdir()
            except OSError as exc:
                td["cgroup_error"] = str(exc)
        try:
            td["runtime_dir_teardown"] = teardown_work_dir(self.rt_dir, mounts_file=self.mounts_file, umount=self.umount, pin=self.rt_pin)
        except Exception as exc:  # noqa: BLE001 - recorded as a FAIL, never silently ignored
            td["runtime_dir_teardown"] = {
                "unmount": {"ok": False, "error": f"{type(exc).__name__}: {exc}"},
                "removed": False,
                "error": f"runtime dir {self.rt_dir} teardown raised {type(exc).__name__}: {exc}",
            }
        finally:
            self.rt_pin.close()
        return td


_MOUNT_ESCAPE_RE = re.compile(rb"\\([0-7]{3})")


def unescape_mount_field(field: bytes) -> bytes:
    """Decode the kernel's octal escapes (`\\040` space, `\\011` tab, `\\012`
    newline, `\\134` backslash) in a /proc/self/mounts field, on bytes."""
    return _MOUNT_ESCAPE_RE.sub(lambda m: bytes([int(m.group(1), 8) & 0xFF]), field)


def canonical_path(path: pathlib.Path | str) -> str:
    """Symlink-free absolute path of an EXISTING `path` (realpath, strict).
    Raises OSError when it cannot be resolved (missing, loop, EACCES): the
    caller must then fail closed, never fall back to the literal path."""
    try:
        return str(pathlib.Path(path).resolve(strict=True))
    except RuntimeError as exc:  # symlink loop on Python < 3.13
        raise OSError(f"cannot resolve {path}: {exc}") from None


def mounts_beneath(path: pathlib.Path, mounts_file: pathlib.Path | None = None) -> list[str]:
    """Mount points at or beneath `path` (octal escapes such as `\040`
    decoded). The kernel lists canonical paths, so `path` is matched under
    BOTH its literal absolute form and its symlink-resolved form (a
    `--work-dir` under e.g. `/var/run -> /run` must not hide a mount).
    Raises OSError when the mount table cannot be read or `path` cannot be
    resolved: callers must then treat `path` as possibly still mounted.

    Parsed strictly as BYTES split on `\\n` (0x0A), the kernel's only record
    separator: `str.splitlines()` would also split on U+2028/U+2029, `\\v`,
    `\\f`, `\\x1c`-`\\x1e`, `\\x85`, which the kernel never escapes, and so
    would hide a live mount whose path contains one of them."""
    roots = {os.fsencode(os.path.normpath(os.path.abspath(str(path)))), os.fsencode(canonical_path(path))}
    prefixes = tuple(r.rstrip(b"/") + b"/" for r in roots)
    data = (mounts_file or PROC_MOUNTS).read_bytes()
    found: set[bytes] = set()
    for line in data.split(b"\n"):
        fields = line.split(b" ")
        if len(fields) < 2:
            continue
        mp = unescape_mount_field(fields[1])
        if mp in roots or mp.startswith(prefixes):
            found.add(mp)
    return [os.fsdecode(m) for m in sorted(found, key=len, reverse=True)]


_MNT_DETACH = 2


def _libc_umount2(target: bytes, flags: int) -> tuple[int, int]:
    """Invoke Linux `umount2(target, flags)` via libc; returns `(rc, errno)`."""
    libc = ctypes.CDLL(None, use_errno=True)
    fn = libc.umount2
    fn.argtypes = [ctypes.c_char_p, ctypes.c_int]
    fn.restype = ctypes.c_int
    ctypes.set_errno(0)
    rc = int(fn(target, flags))
    return rc, ctypes.get_errno() if rc != 0 else 0


def umount_fd(target_fd: int) -> dict[str, Any]:
    """Lazily unmount the exact kernel mount point pinned by open descriptor
    `target_fd` via `umount2("/proc/self/fd/<fd>", MNT_DETACH)`: procfs jumps
    directly to `target_fd`'s `(vfsmount, dentry)` without walking any path
    components, so a concurrent swap of parent directories cannot redirect
    the unmount outside the pinned work dir."""
    if not isinstance(target_fd, int) or isinstance(target_fd, bool) or target_fd < 0:
        return {"ok": False, "error": f"invalid target_fd {target_fd!r}"}
    target = f"/proc/self/fd/{target_fd}".encode("ascii")
    try:
        rc, err = _libc_umount2(target, _MNT_DETACH)
    except (OSError, AttributeError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    if rc != 0:
        return {"ok": False, "error": f"umount2({target.decode('ascii')}, MNT_DETACH) failed: errno={err} ({os.strerror(err)})"}
    return {"ok": True, "error": ""}


def default_umount(mount_point: str, target_fd: int | None = None) -> dict[str, Any]:
    if target_fd is not None:
        return umount_fd(target_fd)
    try:
        proc = subprocess.run(["umount", "-l", mount_point], capture_output=True, text=True, timeout=60.0, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": proc.returncode == 0, "error": "" if proc.returncode == 0 else f"rc={proc.returncode}: {proc.stderr.strip()[:500]}"}


_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_PATH_OPEN_FLAGS = getattr(os, "O_PATH", os.O_RDONLY) | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def fd_mount_id(fd: int) -> int:
    """Read the Linux mount ID (`mnt_id:`) of open descriptor `fd` from
    `/proc/self/fdinfo/<fd>`. Raises OSError if unavailable or malformed so
    callers always fail closed."""
    if not isinstance(fd, int) or isinstance(fd, bool) or fd < 0:
        raise OSError(f"invalid file descriptor {fd!r}")
    data = pathlib.Path(f"/proc/self/fdinfo/{fd}").read_text(encoding="ascii")
    for line in data.splitlines():
        if line.startswith("mnt_id:"):
            raw = line.partition(":")[2].strip()
            if raw.isdigit():
                return int(raw)
            raise OSError(f"malformed mnt_id in /proc/self/fdinfo/{fd}: {raw!r}")
    raise OSError(f"no mnt_id field in /proc/self/fdinfo/{fd}")


def fd_canonical_path(fd: int) -> str:
    """Kernel-resolved canonical target of open descriptor `fd` from
    `/proc/self/fd/<fd>`. Raises OSError if unavailable."""
    if not isinstance(fd, int) or isinstance(fd, bool) or fd < 0:
        raise OSError(f"invalid file descriptor {fd!r}")
    return os.readlink(f"/proc/self/fd/{fd}")


class WorkDirPin:
    """Open-FD identity pin for the per-run work directory.

    Holds open `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` file descriptors for both
    the work directory (`dir_fd`) and its canonical parent (`parent_fd`) from
    creation all the way through teardown, closing them only in `close()` after
    teardown finishes. Keeping `dir_fd` open keeps the original inode alive in
    the kernel so no replacement directory can ever reuse its inode number."""

    def __init__(
        self,
        path: pathlib.Path,
        parent_fd: int,
        dir_fd: int,
        basename: str,
        dev: int,
        ino: int,
        mnt_id: int,
        canonical: str,
    ) -> None:
        self.path = path
        self.parent_fd = parent_fd
        self.dir_fd = dir_fd
        self.basename = basename
        self.dev = dev
        self.ino = ino
        self.mnt_id = mnt_id
        self.canonical = canonical
        # Set by `remove_pinned_tree` ONLY after `fstat(dir_fd).st_nlink == 0`
        # proved the pinned directory inode itself was removed.
        self.unlinked = False
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for attr in ("dir_fd", "parent_fd"):
            fd = getattr(self, attr)
            if isinstance(fd, int) and not isinstance(fd, bool) and fd >= 0:
                setattr(self, attr, -1)
                try:
                    os.close(fd)
                except OSError:
                    pass

    def __enter__(self) -> WorkDirPin:
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def as_record(self) -> dict[str, Any]:
        return {"dev": self.dev, "ino": self.ino, "mnt_id": self.mnt_id, "canonical": self.canonical}


def _check_trusted_parent_stat(st: os.stat_result, where: str, euid: int) -> None:
    """Require `where` to be a real directory owned by root or `euid` where
    no other user can rename or unlink entries (`mode & 0o022 == 0`, or a
    root-owned sticky system temp dir such as `/tmp` or `/var/tmp`)."""
    check(stat.S_ISDIR(st.st_mode), f"{where}: parent component is not a directory")
    check(
        st.st_uid in (0, euid),
        f"{where}: parent directory owned by untrusted uid {st.st_uid} (allowed: 0, {euid})",
    )
    mode = stat.S_IMODE(st.st_mode)
    sticky_root = st.st_uid == 0 and bool(mode & stat.S_ISVTX)
    check(
        (mode & 0o022) == 0 or sticky_root,
        f"{where}: parent directory is writable by group/others ({oct(mode)}), cannot establish trusted ownership boundary",
    )


def _open_trusted_parent_dir(base: pathlib.Path | str, create_missing: bool = False) -> tuple[int, str]:
    """Establish a trusted parent-directory ownership boundary by walking
    every component from `/` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
    O_CLOEXEC` (requiring root/self ownership and no non-owner rename/unlink
    rights). When `create_missing=True`, missing tail components are created
    exclusively (`0700`) via the pinned ancestor fd ONLY AFTER every existing
    ancestor passes the ownership/mode checks. Returns `(parent_fd,
    canonical_parent_path)`."""
    euid = os.geteuid()
    raw = pathlib.Path(base)
    missing_tail: list[str] = []
    try:
        existing_canon = canonical_path(raw)
    except FileNotFoundError:
        if not create_missing or os.path.lexists(raw):
            raise GateError(f"cannot resolve parent directory {base}: not found or broken symlink") from None
        cur = pathlib.Path(os.path.abspath(str(raw)))
        while not os.path.lexists(cur):
            name = cur.name
            check(bool(name) and name not in (".", ".."), f"invalid parent directory component {name!r} in {base}")
            missing_tail.append(name)
            parent = cur.parent
            check(parent != cur, f"cannot find existing ancestor for {base}")
            cur = parent
        missing_tail.reverse()
        try:
            existing_canon = canonical_path(cur)
        except OSError as exc:
            raise GateError(f"cannot resolve parent directory ancestor {cur}: {exc}") from None
    except OSError as exc:
        raise GateError(f"cannot resolve parent directory {base}: {exc}") from None

    check(existing_canon.startswith("/"), f"canonical parent path {existing_canon!r} is not absolute")
    parts = [p for p in existing_canon.split("/") if p]
    cur_fd = -1
    try:
        cur_fd = os.open("/", _DIR_OPEN_FLAGS)
        _check_trusted_parent_stat(os.fstat(cur_fd), "/", euid)
        built = ""
        for part in parts:
            next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
            built = f"{built}/{part}"
            _check_trusted_parent_stat(os.fstat(cur_fd), built, euid)
            got_canon = fd_canonical_path(cur_fd)
            check(got_canon == built, f"parent component target {got_canon!r} != expected {built!r}")
        for part in missing_tail:
            try:
                os.mkdir(part, 0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
            built = f"{built}/{part}"
            _check_trusted_parent_stat(os.fstat(cur_fd), built, euid)
            got_canon = fd_canonical_path(cur_fd)
            check(got_canon == built, f"created parent component target {got_canon!r} != expected {built!r}")
        final_canon = built or "/"
        return cur_fd, final_canon
    except (OSError, GateError) as exc:
        if cur_fd >= 0:
            try:
                os.close(cur_fd)
            except OSError:
                pass
        if isinstance(exc, GateError):
            raise
        raise GateError(f"cannot establish trusted parent directory {base}: {exc}") from None


def create_and_pin_work_dir(
    base: pathlib.Path,
    prefix: str = NODE_RUN_PREFIX,
    create_base: bool = False,
) -> WorkDirPin:
    """Establish a trusted parent-directory ownership boundary BEFORE creation,
    create the per-run work dir exclusively via `os.mkdir(name, 0o700,
    dir_fd=parent_fd)`, immediately open `dir_fd` with `O_RDONLY | O_DIRECTORY
    | O_NOFOLLOW | O_CLOEXEC` relative to `parent_fd`, and verify ownership,
    exact `0700` mode, emptiness, `(st_dev, st_ino, mnt_id)` and canonical
    target. Eliminates the `mkdtemp()` -> `pin_work_dir()` TOCTOU window."""
    euid = os.geteuid()
    parent_fd, parent_canon = _open_trusted_parent_dir(base, create_missing=create_base)
    dir_fd = -1
    try:
        st_parent = os.fstat(parent_fd)
        parent_mnt = fd_mount_id(parent_fd)
        name = ""
        for _ in range(64):
            cand = f"{prefix}{secrets.token_hex(8)}"
            try:
                os.mkdir(cand, 0o700, dir_fd=parent_fd)
                name = cand
                break
            except FileExistsError:
                continue
        check(bool(name), f"{parent_canon}: could not exclusively create per-run work dir")
        dir_fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
        st_dir = os.fstat(dir_fd)
        check(stat.S_ISDIR(st_dir.st_mode), f"{parent_canon}/{name}: created work dir is not a directory")
        check(st_dir.st_uid == euid, f"{parent_canon}/{name}: created work dir owned by uid {st_dir.st_uid} != {euid}")
        check(
            stat.S_IMODE(st_dir.st_mode) == 0o700,
            f"{parent_canon}/{name}: created work dir mode {oct(stat.S_IMODE(st_dir.st_mode))} != 0o700",
        )
        check(st_dir.st_nlink > 0, f"{parent_canon}/{name}: created work dir was unlinked (st_nlink={st_dir.st_nlink})")
        check(
            st_dir.st_dev == st_parent.st_dev,
            f"{parent_canon}/{name}: created work dir st_dev {st_dir.st_dev} != parent {st_parent.st_dev}",
        )
        mnt_id = fd_mount_id(dir_fd)
        check(
            mnt_id == parent_mnt,
            f"{parent_canon}/{name}: created work dir mnt_id {mnt_id} != parent {parent_mnt}",
        )
        with os.scandir(dir_fd) as it:
            entries = [e.name for e in it]
        check(not entries, f"{parent_canon}/{name}: newly created work dir is not empty ({entries[:5]})")
        want_canon = f"/{name}" if parent_canon == "/" else f"{parent_canon}/{name}"
        canon = fd_canonical_path(dir_fd)
        check(canon == want_canon, f"{want_canon}: opened dir_fd target {canon!r} != expected {want_canon!r}")
        st_ent = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        check(
            not stat.S_ISLNK(st_ent.st_mode)
            and stat.S_ISDIR(st_ent.st_mode)
            and (st_ent.st_dev, st_ent.st_ino) == (st_dir.st_dev, st_dir.st_ino),
            f"{want_canon}: directory entry changed while pinning",
        )
        work = pathlib.Path(want_canon)
        st_path = os.lstat(work)
        check(
            not stat.S_ISLNK(st_path.st_mode)
            and stat.S_ISDIR(st_path.st_mode)
            and (st_path.st_dev, st_path.st_ino) == (st_dir.st_dev, st_dir.st_ino)
            and canonical_path(work) == want_canon,
            f"{want_canon}: per-run work dir path identity mismatch while pinning",
        )
        return WorkDirPin(work, parent_fd, dir_fd, name, st_dir.st_dev, st_dir.st_ino, mnt_id, canon)
    except (OSError, GateError) as exc:
        for fd in (dir_fd, parent_fd):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if isinstance(exc, GateError):
            raise
        raise GateError(f"{base}: cannot create and pin per-run work dir: {exc}") from None


def pin_work_dir(path: pathlib.Path) -> WorkDirPin:
    """Open and pin an existing per-run work dir under a trusted parent
    directory with open `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` descriptors
    (`parent_fd`, `dir_fd`) plus `(st_dev, st_ino, mnt_id, canonical)`.
    Refuses a symlink, a non-directory, an untrusted parent or owner, or an
    unreadable `/proc/self/fdinfo` mount ID. Caller must call `pin.close()`
    only AFTER teardown completes."""
    euid = os.geteuid()
    try:
        st_path = os.lstat(path)
    except OSError as exc:
        raise GateError(f"{path}: cannot lstat per-run work dir: {exc}") from None
    check(not stat.S_ISLNK(st_path.st_mode) and stat.S_ISDIR(st_path.st_mode), f"{path}: per-run work dir is not a real directory")
    norm = os.path.normpath(os.path.abspath(str(path)))
    parent, name = os.path.split(norm)
    check(bool(name) and name not in (".", ".."), f"{path}: invalid per-run work dir basename {name!r}")
    parent_fd = -1
    dir_fd = -1
    try:
        parent_fd, _ = _open_trusted_parent_dir(parent or "/")
        dir_fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
        st_dir = os.fstat(dir_fd)
        st_ent = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        check(stat.S_ISDIR(st_dir.st_mode) and not stat.S_ISLNK(st_ent.st_mode), f"{path}: per-run work dir is not a real directory")
        check(st_dir.st_uid in (0, euid), f"{path}: per-run work dir owned by untrusted uid {st_dir.st_uid}")
        check(
            (st_dir.st_dev, st_dir.st_ino) == (st_path.st_dev, st_path.st_ino)
            and (st_ent.st_dev, st_ent.st_ino) == (st_dir.st_dev, st_dir.st_ino),
            f"{path}: per-run work dir changed while pinning",
        )
        mnt_id = fd_mount_id(dir_fd)
        canon = fd_canonical_path(dir_fd)
        check(canon == canonical_path(path), f"{path}: pinned dir target {canon!r} != canonical path")
        return WorkDirPin(path, parent_fd, dir_fd, name, st_dir.st_dev, st_dir.st_ino, mnt_id, canon)
    except (OSError, GateError) as exc:
        for fd in (dir_fd, parent_fd):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if isinstance(exc, GateError):
            raise
        raise GateError(f"{path}: cannot pin per-run work dir: {exc}") from None


def _valid_pin(pin: Any) -> bool:
    return (
        isinstance(pin, WorkDirPin)
        and not pin.closed
        and isinstance(pin.dir_fd, int)
        and not isinstance(pin.dir_fd, bool)
        and pin.dir_fd >= 0
        and isinstance(pin.parent_fd, int)
        and not isinstance(pin.parent_fd, bool)
        and pin.parent_fd >= 0
        and isinstance(pin.dev, int)
        and not isinstance(pin.dev, bool)
        and isinstance(pin.ino, int)
        and not isinstance(pin.ino, bool)
        and isinstance(pin.mnt_id, int)
        and not isinstance(pin.mnt_id, bool)
        and isinstance(pin.basename, str)
        and bool(pin.basename)
        and isinstance(pin.canonical, str)
        and bool(pin.canonical)
    )


def work_identity_problem(path: pathlib.Path, pin: Any) -> str:
    """'' iff `path` and the live directory entry under `pin.parent_fd` are
    still the exact pinned real directory held open at `pin.dir_fd` (same
    `(st_dev, st_ino)`, `mnt_id`, live link count, and canonical path);
    otherwise a human-readable explanation of why not."""
    if not _valid_pin(pin):
        return "no pinned open-fd WorkDirPin identity for the per-run work dir"
    try:
        st_path = os.lstat(path)
    except OSError as exc:
        return f"cannot lstat {path}: {exc}"
    if stat.S_ISLNK(st_path.st_mode):
        return f"{path} was replaced by a symlink"
    if not stat.S_ISDIR(st_path.st_mode):
        return f"{path} is no longer a directory"
    if (st_path.st_dev, st_path.st_ino) != (pin.dev, pin.ino):
        return f"{path} identity (st_dev, st_ino) {(st_path.st_dev, st_path.st_ino)} != pinned {(pin.dev, pin.ino)}: replaced since creation"
    try:
        path_canon = canonical_path(path)
    except OSError as exc:
        return f"cannot resolve {path}: {exc}"
    if path_canon != pin.canonical:
        return f"{path} resolved path {path_canon!r} != pinned {pin.canonical!r}: ancestor changed"
    try:
        st_fd = os.fstat(pin.dir_fd)
    except OSError as exc:
        return f"cannot fstat pinned dir_fd for {path}: {exc}"
    if not stat.S_ISDIR(st_fd.st_mode):
        return f"{path} pinned dir_fd is no longer a directory"
    if (st_fd.st_dev, st_fd.st_ino) != (pin.dev, pin.ino):
        return f"{path} open dir_fd identity {(st_fd.st_dev, st_fd.st_ino)} != pinned {(pin.dev, pin.ino)}"
    if st_fd.st_nlink == 0:
        return f"{path} pinned directory was unlinked (st_nlink=0); replaced since creation"
    try:
        fd_mnt = fd_mount_id(pin.dir_fd)
    except OSError as exc:
        return f"cannot read mnt_id of pinned dir_fd for {path}: {exc}"
    if fd_mnt != pin.mnt_id:
        return f"{path} open dir_fd mnt_id {fd_mnt} != pinned {pin.mnt_id}"
    try:
        fd_canon = fd_canonical_path(pin.dir_fd)
    except OSError as exc:
        return f"cannot resolve pinned dir_fd for {path}: {exc}"
    if fd_canon != pin.canonical:
        return f"{path} open dir_fd target {fd_canon!r} != pinned {pin.canonical!r}: moved or deleted since creation"
    try:
        st_ent = os.stat(pin.basename, dir_fd=pin.parent_fd, follow_symlinks=False)
    except OSError as exc:
        return f"cannot lstat {pin.basename!r} via parent_fd for {path}: {exc}"
    if stat.S_ISLNK(st_ent.st_mode):
        return f"{path} was replaced by a symlink"
    if not stat.S_ISDIR(st_ent.st_mode):
        return f"{path} is no longer a directory"
    if (st_ent.st_dev, st_ent.st_ino) != (st_fd.st_dev, st_fd.st_ino):
        return f"{path} identity (st_dev, st_ino) {(st_ent.st_dev, st_ent.st_ino)} != pinned {(pin.dev, pin.ino)}: replaced since creation"
    cur_fd = -1
    try:
        cur_fd = os.open(pin.basename, _DIR_OPEN_FLAGS, dir_fd=pin.parent_fd)
        st_cur = os.fstat(cur_fd)
        cur_mnt = fd_mount_id(cur_fd)
        cur_canon = fd_canonical_path(cur_fd)
    except OSError as exc:
        return f"cannot verify live directory entry {pin.basename!r} via parent_fd for {path}: {exc}"
    finally:
        if cur_fd >= 0:
            try:
                os.close(cur_fd)
            except OSError:
                pass
    if (st_cur.st_dev, st_cur.st_ino) != (pin.dev, pin.ino):
        return f"{path} live entry identity {(st_cur.st_dev, st_cur.st_ino)} != pinned {(pin.dev, pin.ino)}: replaced since creation"
    if cur_mnt != pin.mnt_id:
        return f"{path} live entry mnt_id {cur_mnt} != pinned {pin.mnt_id}: mounted over or replaced"
    if cur_canon != pin.canonical:
        return f"{path} live entry target {cur_canon!r} != pinned {pin.canonical!r}: moved or replaced"
    return ""


def _open_mount_target_beneath_pin(pin: WorkDirPin, mount_point: str) -> tuple[int, str]:
    """Verify `mount_point` is strictly at or beneath `pin.canonical`, walk
    EVERY relative path component from `pin.dir_fd` with `O_NOFOLLOW` (failing
    closed on ANY missing component / `ENOENT`, symlink, or target mismatch),
    and return `(target_fd, "")` keeping the verified `O_PATH | O_NOFOLLOW |
    O_CLOEXEC` descriptor OPEN so the caller can pass `/proc/self/fd/<fd>`
    to unmount without closing it first. On failure returns `(-1, problem)`."""
    root = pin.canonical.rstrip("/")
    if mount_point == pin.canonical:
        fd = -1
        try:
            fd = os.open(".", _PATH_OPEN_FLAGS | os.O_DIRECTORY, dir_fd=pin.dir_fd)
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != (pin.dev, pin.ino):
                os.close(fd)
                return -1, f"mount target {mount_point!r} identity mismatch while pinning"
            got_canon = fd_canonical_path(fd)
            if got_canon != pin.canonical:
                os.close(fd)
                return -1, f"mount target {got_canon!r} != expected {pin.canonical!r}"
            return fd, ""
        except OSError as exc:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            return -1, f"cannot pin mount target {mount_point!r} from dir_fd: {exc}"
    if not mount_point.startswith(root + "/"):
        return -1, f"mount point {mount_point!r} is outside pinned canonical work dir {pin.canonical!r}"
    rel = mount_point[len(root) + 1:]
    parts = [p for p in rel.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return -1, f"mount point {mount_point!r} contains empty or dot segments"
    cur_fd = pin.dir_fd
    owned_fd = -1
    try:
        for idx, part in enumerate(parts):
            try:
                st = os.stat(part, dir_fd=cur_fd, follow_symlinks=False)
            except OSError as exc:
                return -1, f"cannot stat mount component {part!r} beneath {pin.canonical}: {exc}"
            if stat.S_ISLNK(st.st_mode):
                return -1, f"mount path component {part!r} beneath {pin.canonical} is a symlink"
            is_last = idx == len(parts) - 1
            if not is_last and not stat.S_ISDIR(st.st_mode):
                return -1, f"mount path component {part!r} beneath {pin.canonical} is not a directory"
            flags = _PATH_OPEN_FLAGS | (0 if is_last and not stat.S_ISDIR(st.st_mode) else os.O_DIRECTORY)
            try:
                next_fd = os.open(part, flags, dir_fd=cur_fd)
            except OSError as exc:
                return -1, f"cannot open mount component {part!r} beneath {pin.canonical} with O_NOFOLLOW: {exc}"
            if owned_fd >= 0:
                os.close(owned_fd)
            owned_fd = next_fd
            cur_fd = next_fd
            try:
                cst = os.fstat(cur_fd)
                if stat.S_ISLNK(cst.st_mode):
                    return -1, f"mount path component {part!r} beneath {pin.canonical} was swapped for a symlink"
                if (cst.st_dev, cst.st_ino) != (st.st_dev, st.st_ino):
                    return -1, f"mount path component {part!r} beneath {pin.canonical} changed while verifying"
                want_canon = root + "/" + "/".join(parts[:idx + 1])
                got_canon = fd_canonical_path(cur_fd)
                if got_canon != want_canon:
                    return -1, f"mount path component target {got_canon!r} != expected {want_canon!r}"
            except OSError as exc:
                return -1, f"cannot verify mount component {part!r} beneath {pin.canonical}: {exc}"
        if owned_fd < 0:
            return -1, f"cannot pin mount target {mount_point!r}: no target descriptor opened"
        try:
            final_canon = fd_canonical_path(owned_fd)
        except OSError as exc:
            return -1, f"cannot verify final mount target {mount_point!r}: {exc}"
        if final_canon != mount_point:
            return -1, f"mount target canonical path {final_canon!r} != expected {mount_point!r}"
        result_fd = owned_fd
        owned_fd = -1
        return result_fd, ""
    finally:
        if owned_fd >= 0:
            try:
                os.close(owned_fd)
            except OSError:
                pass


def _reverify_pinned_target_fd(path: pathlib.Path, pin: WorkDirPin, target_fd: int, mount_point: str) -> str:
    """Re-verify the pinned work dir AND the still-open `target_fd` right
    before invoking unmount so a swap between verification and invocation
    aborts before any unmount call."""
    problem = work_identity_problem(path, pin)
    if problem:
        return problem
    try:
        st = os.fstat(target_fd)
    except OSError as exc:
        return f"cannot fstat pinned mount target_fd for {mount_point}: {exc}"
    if stat.S_ISLNK(st.st_mode):
        return f"pinned mount target_fd for {mount_point} is a symlink"
    try:
        got_canon = fd_canonical_path(target_fd)
    except OSError as exc:
        return f"cannot resolve pinned mount target_fd for {mount_point}: {exc}"
    if got_canon != mount_point:
        return f"pinned mount target moved/swapped ({got_canon!r} != {mount_point!r})"
    return ""


def _invoke_umount(
    umount: Callable[..., dict[str, Any]],
    mount_point: str,
    target_fd: int | None,
) -> dict[str, Any]:
    """Pass the pinned `target_fd` to `umount` when supported (always true for
    `default_umount`, which invokes `umount2("/proc/self/fd/<fd>", MNT_DETACH)`),
    while remaining compatible with 1-argument test doubles."""
    if target_fd is not None:
        try:
            params = inspect.signature(umount).parameters
        except (TypeError, ValueError):
            params = {}
        accepts_fd = "target_fd" in params or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())
        if accepts_fd:
            return umount(mount_point, target_fd=target_fd)
    return umount(mount_point)


def unmount_beneath(
    path: pathlib.Path,
    mounts_file: pathlib.Path | None = None,
    umount: Callable[..., dict[str, Any]] | None = None,
    pin: WorkDirPin | None = None,
) -> dict[str, Any]:
    """Lazily unmount everything at/beneath `path`, then RE-READ the mount
    table. When `pin` is provided, re-verifies the pinned work-dir identity
    immediately BEFORE scanning, pins EACH mount target via an `O_PATH |
    O_NOFOLLOW | O_CLOEXEC` component walk from `pin.dir_fd` (failing closed
    on `ENOENT` or any symlink/mismatch), keeps that `target_fd` open across
    re-verification and the `umount2("/proc/self/fd/<fd>", MNT_DETACH)` call,
    and re-verifies identity before re-reading the mount table. `ok` is True
    only if every identity check passed, the table was readable both times,
    every umount succeeded and nothing is mounted beneath `path`."""
    mounts_file = mounts_file or PROC_MOUNTS
    umount = umount or default_umount
    td: dict[str, Any] = {"ok": False, "mounts": [], "umount_failures": [], "remaining": []}
    if pin is not None:
        problem = work_identity_problem(path, pin)
        if problem:
            td["error"] = f"not scanned: {problem}"
            return td
    try:
        td["mounts"] = mounts_beneath(path, mounts_file)
    except OSError as exc:
        td["error"] = f"cannot scan {mounts_file} for mounts beneath {path}: {exc}"
        return td
    for mp in td["mounts"]:
        target_fd = -1
        try:
            if pin is not None:
                problem = work_identity_problem(path, pin)
                if problem:
                    td["error"] = f"work dir identity changed before unmounting {mp}: {problem}"
                    td["aborted_mount"] = mp
                    return td
                target_fd, target_problem = _open_mount_target_beneath_pin(pin, mp)
                if target_problem:
                    td["error"] = f"refusing to unmount {mp}: {target_problem}"
                    td["aborted_mount"] = mp
                    return td
                target_problem = _reverify_pinned_target_fd(path, pin, target_fd, mp)
                if target_problem:
                    td["error"] = f"refusing to unmount {mp}: {target_problem}"
                    td["aborted_mount"] = mp
                    return td
            res = _invoke_umount(umount, mp, target_fd if target_fd >= 0 else None)
        finally:
            if target_fd >= 0:
                try:
                    os.close(target_fd)
                except OSError:
                    pass
        if not res.get("ok"):
            td["umount_failures"].append({"mount": mp, "error": res.get("error")})
    if pin is not None:
        problem = work_identity_problem(path, pin)
        if problem:
            td["error"] = f"work dir identity changed after unmounting beneath {path}: {problem}"
            return td
    try:
        td["remaining"] = mounts_beneath(path, mounts_file)
    except OSError as exc:
        td["error"] = f"cannot re-read {mounts_file} after unmounting beneath {path}: {exc}"
        return td
    td["ok"] = not td["umount_failures"] and not td["remaining"]
    return td


def _remove_dir_contents(dfd: int, dev: int, mnt_id: int, where: str, errors: list[str]) -> None:
    """Remove everything inside the directory open at `dfd`, relative to fds
    only: symlinks are unlinked (never followed), subdirectories are opened
    `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC` and matched on `(st_dev, st_ino)`
    AND Linux `mnt_id` (`/proc/self/fdinfo/<fd>`). Any child directory with a
    different `st_dev` OR a different `mnt_id` (including a same-filesystem
    bind mount) or an unreadable `mnt_id` is refused, never descended or
    removed."""
    with os.scandir(dfd) as it:
        names = [e.name for e in it]
    for name in names:
        path = f"{where}/{name}"
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        if not stat.S_ISDIR(st.st_mode):
            try:
                os.unlink(name, dir_fd=dfd)
            except FileNotFoundError:
                pass
            except OSError as exc:
                errors.append(f"{path}: {exc}")
            continue
        if st.st_dev != dev:
            errors.append(f"{path}: on another filesystem (a mount?), not descended")
            continue
        try:
            cfd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=dfd)
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        try:
            cst = os.fstat(cfd)
            if (cst.st_dev, cst.st_ino) != (st.st_dev, st.st_ino):
                errors.append(f"{path}: replaced while removing, not descended")
                continue
            if cst.st_dev != dev:
                errors.append(f"{path}: on another filesystem (a mount?), not descended")
                continue
            try:
                child_mnt_id = fd_mount_id(cfd)
            except OSError as exc:
                errors.append(f"{path}: cannot read mnt_id ({exc}), not descended")
                continue
            if child_mnt_id != mnt_id:
                errors.append(
                    f"{path}: different mount ID (mnt_id {child_mnt_id} != {mnt_id}, same-fs bind mount?), not descended"
                )
                continue
            before_errors = len(errors)
            _remove_dir_contents(cfd, dev, mnt_id, path, errors)
            if len(errors) > before_errors:
                continue
        finally:
            os.close(cfd)
        try:
            os.rmdir(name, dir_fd=dfd)
        except OSError as exc:
            errors.append(f"{path}: {exc}")


def remove_pinned_tree(work: pathlib.Path, pin: WorkDirPin, errors: list[str]) -> None:
    """Delete the per-run dir through the pinned open file descriptors ONLY:
    verify `pin.dir_fd` (`fstat`, `st_nlink > 0`, `mnt_id`, canonical target),
    open `pin.basename` relative to `pin.parent_fd` with `O_NOFOLLOW |
    O_DIRECTORY | O_CLOEXEC`, require its `(st_dev, st_ino, mnt_id)` to match
    `pin`, empty it (`_remove_dir_contents` enforcing `(st_dev, mnt_id)` on
    every child), and `rmdir` it via `pin.parent_fd` after re-checking identity.
    `pin.dir_fd` stays open until the caller calls `pin.close()` after teardown."""
    if not _valid_pin(pin):
        errors.append(f"{work}: no open WorkDirPin; nothing deleted")
        return
    try:
        st_pin = os.fstat(pin.dir_fd)
        mnt_pin = fd_mount_id(pin.dir_fd)
        canon_pin = fd_canonical_path(pin.dir_fd)
    except OSError as exc:
        errors.append(f"{work}: cannot verify pinned dir_fd ({exc}); nothing deleted")
        return
    if (st_pin.st_dev, st_pin.st_ino) != (pin.dev, pin.ino) or mnt_pin != pin.mnt_id or st_pin.st_nlink == 0 or canon_pin != pin.canonical:
        errors.append(
            f"{work}: pinned dir_fd {(st_pin.st_dev, st_pin.st_ino, mnt_pin, canon_pin)} != "
            f"pinned {(pin.dev, pin.ino, pin.mnt_id, pin.canonical)}; nothing deleted"
        )
        return
    dfd = os.open(pin.basename, _DIR_OPEN_FLAGS, dir_fd=pin.parent_fd)
    try:
        st = os.fstat(dfd)
        try:
            mnt = fd_mount_id(dfd)
        except OSError as exc:
            errors.append(f"{work}: cannot read mnt_id ({exc}); nothing deleted")
            return
        if (st.st_dev, st.st_ino) != (pin.dev, pin.ino) or mnt != pin.mnt_id:
            errors.append(
                f"{work}: opened directory {(st.st_dev, st.st_ino, mnt)} != "
                f"pinned {(pin.dev, pin.ino, pin.mnt_id)}; nothing deleted"
            )
            return
        _remove_dir_contents(dfd, pin.dev, pin.mnt_id, str(work), errors)
    finally:
        os.close(dfd)
    if errors:
        return
    st_ent = os.stat(pin.basename, dir_fd=pin.parent_fd, follow_symlinks=False)
    if stat.S_ISLNK(st_ent.st_mode) or (st_ent.st_dev, st_ent.st_ino) != (pin.dev, pin.ino):
        errors.append(f"{work}: replaced before the final rmdir; not removed")
        return
    check_fd = os.open(pin.basename, _DIR_OPEN_FLAGS, dir_fd=pin.parent_fd)
    try:
        st_chk = os.fstat(check_fd)
        mnt_chk = fd_mount_id(check_fd)
        canon_chk = fd_canonical_path(check_fd)
    finally:
        os.close(check_fd)
    if (st_chk.st_dev, st_chk.st_ino) != (pin.dev, pin.ino) or mnt_chk != pin.mnt_id or canon_chk != pin.canonical:
        errors.append(f"{work}: replaced before the final rmdir; not removed")
        return
    os.rmdir(pin.basename, dir_fd=pin.parent_fd)
    # `rmdir` acts on a NAME: if the entry was swapped after the identity
    # check above it removed an (empty) replacement. Only the still-open
    # pinned `dir_fd` proves which inode went away: the kernel drops a
    # removed directory's link count to 0.
    try:
        st_after = os.fstat(pin.dir_fd)
    except OSError as exc:
        errors.append(f"{work}: cannot fstat pinned dir_fd after rmdir ({exc}); removal of the pinned directory unproven")
        return
    if (st_after.st_dev, st_after.st_ino) != (pin.dev, pin.ino) or st_after.st_nlink != 0:
        errors.append(
            f"{work}: rmdir removed a different directory: the pinned inode {(pin.dev, pin.ino)} is still linked "
            f"(st_nlink={st_after.st_nlink}); not removed"
        )
        return
    pin.unlinked = True


def teardown_work_dir(
    work: pathlib.Path,
    mounts_file: pathlib.Path | None = None,
    umount: Callable[..., dict[str, Any]] | None = None,
    keep: bool = False,
    pin: WorkDirPin | None = None,
) -> dict[str, Any]:
    """ALWAYS unmount and re-verify everything beneath the per-run work dir
    (also with `keep`, which preserves only the files). `pin` is the open-FD
    `WorkDirPin` from creation (`pin_work_dir`): BEFORE scanning mounts, BEFORE
    EACH individual unmount, BEFORE re-reading mounts, and BEFORE deleting,
    the pinned directory identity (`dir_fd`, `parent_fd`/`lstat`, `mnt_id`,
    canonical target) must still match; a symlink, replacement, or missing/closed
    pin stops teardown immediately. Remove the dir ONLY after proving nothing
    is mounted beneath it, via fds (`remove_pinned_tree`) enforcing both
    `st_dev` and `mnt_id` on every child directory."""
    td: dict[str, Any] = {"unmount": {"ok": False, "mounts": [], "umount_failures": [], "remaining": []}, "removed": False}
    if _valid_pin(pin):
        td["pinned"] = pin.as_record()  # type: ignore[union-attr]
    if keep:
        td.update(kept=True, path=str(work))
    problem = work_identity_problem(work, pin)
    if problem:
        td["unmount"]["error"] = f"not scanned: {problem}"
        td["error"] = f"refusing to unmount or remove {work}: {problem}; nothing unmounted or deleted"
        return td
    um = td["unmount"] = unmount_beneath(work, mounts_file, umount, pin=pin)
    if keep:
        if not um["ok"]:
            td["error"] = f"mount teardown beneath kept work dir {work} failed"
        return td
    if not um["ok"]:
        td["error"] = f"refusing to remove {work}: mount teardown failed, directory preserved"
        return td
    problem = work_identity_problem(work, pin)
    if problem:
        td["error"] = f"refusing to remove {work}: {problem}; directory preserved"
        return td
    errors: list[str] = []
    try:
        remove_pinned_tree(work, pin, errors)  # type: ignore[arg-type]
    except OSError as exc:
        errors.append(f"{work}: {exc}")
    # `removed` needs proof that the PINNED inode was unlinked (`st_nlink == 0`
    # through the still-open `dir_fd`, recorded by `remove_pinned_tree`), not
    # merely that the pathname is absent; a name re-occupied since is also refused.
    td["removed"] = not errors and getattr(pin, "unlinked", False) is True and not os.path.lexists(work)
    if errors or not td["removed"]:
        td["error"] = f"removal of {work} incomplete: {errors[:5]}"
    return td


def judge_work_teardown(td: dict[str, Any] | None) -> list[str]:
    """A failed/unverified mount teardown is a FAIL with or without
    `--keep-workdir`; without it the dir must also be gone."""
    if td is None:
        return []
    um = td.get("unmount") or {}
    detail = f"(unmount error={um.get('error')!r} umount_failures={um.get('umount_failures')} remaining={um.get('remaining')})"
    if td.get("kept"):
        if td.get("error") or um.get("ok") is not True:
            return [f"work dir mount teardown FAILED (--keep-workdir): {td.get('error') or 'mounts not verified'} {detail}"]
        return []
    if td.get("error") or td.get("removed") is not True or um.get("ok") is not True:
        return [f"work dir teardown FAILED: {td.get('error') or 'not removed'} {detail}"]
    return []


def judge_node_teardown(nt: dict[str, Any]) -> list[str]:
    """Host cleanup of --node-local: anything short of a clean SIGTERM exit
    with rc 0, the server removing its nftables table, ip_forward and the
    cgroup restored is a FAIL."""
    failures = []
    if nt.get("server_exit") != "sigterm" or nt.get("server_rc") != 0:
        failures.append(f"rustkube server did not exit cleanly on SIGTERM (exit={nt.get('server_exit')!r} rc={nt.get('server_rc')!r})")
    if nt.get("nft_table_removed_by_server") is not True or nt.get("nft_error") or nt.get("nft_inspection_error"):
        failures.append(
            f"nftables cleanup not verified (removed_by_server={nt.get('nft_table_removed_by_server')!r} "
            f"error={nt.get('nft_error') or nt.get('nft_inspection_error')!r})"
        )
    for key in ("ip_forward_error", "route_localnet_error", "cgroup_error", "stop_error"):
        if nt.get(key):
            failures.append(f"node-local teardown {key}: {nt[key]}")
    rt = nt.get("runtime_dir_teardown")
    if not isinstance(rt, dict):
        failures.append(f"node runtime dir (/run/{RUNTIME_DIR_PREFIX}*) teardown not recorded: mounts and removal unverified")
    elif rt.get("kept"):
        failures.append("node runtime dir was kept: removal unproven")
    else:
        failures += [f"node runtime dir {f}" for f in judge_work_teardown(rt)]
    return failures


# ---------------------------------------------------------------------------
# --ssh-host: stream the harness to a node and run --node-local there
# ---------------------------------------------------------------------------


def validate_ssh_host(host: str) -> str:
    check(bool(SSH_HOST_RE.match(host)) and not host.startswith("-"), f"invalid --ssh-host {host!r}")
    return host


def stage_files(bin_dir: pathlib.Path) -> list[tuple[pathlib.Path, str, int]]:
    files = [
        (pathlib.Path(__file__).resolve(), "tools/sonobuoy-quick/test_sonobuoy_quick.py", 0o600),
        (VERSIONS_FILE, "tools/sonobuoy-quick/versions.json", 0o600),
        (SKEW_VERSIONS, "tools/kubectl-skew-harness/versions.json", 0o600),
        (COREDNS_GATE, "tools/coredns-stock/test_coredns_stock.py", 0o600),
    ]
    files += [(bin_dir / b, f"bin/{b}", 0o700) for b in REQUIRED_BINS]
    return files


def _abort_sink(fileobj: Any) -> None:
    abort = getattr(fileobj, "abort", None)
    if callable(abort):
        abort()


def write_stage_tar(fileobj: Any, files: list[tuple[pathlib.Path, str, int]]) -> None:
    """Stream the stage archive into `fileobj`. The member writes AND the
    close-time flush (`tf.close()`: end-of-archive blocks + record padding,
    up to a whole record) run inside ONE abort handler (Astra R8 P1-8): on
    ANY exception -- a cancellation interrupting a blocked pipe write or
    landing anywhere in `close()`, a missing file, ... -- the sink is ABORTED
    FIRST (`fileobj.abort()` when it has one), and tarfile is marked closed
    (`TarFile` AND its `_Stream`) so neither its error/`finally` path nor
    `_Stream.__del__` can flush buffered bytes later. An aborted
    `_ExactPipeWriter` discards every later write (and refuses any write
    once a cancellation is recorded), so not one byte reaches the stalled
    pipe after cancellation and `cancel_remote` starts at once."""
    tf = tarfile.open(fileobj=fileobj, mode="w|")
    try:
        for src, arc, mode in files:
            check(src.is_file(), f"missing file to stage: {src}")
            info = tf.gettarinfo(str(src), arcname=arc)
            info.mode, info.uid, info.gid, info.uname, info.gname = mode, 0, 0, "", ""
            with open(src, "rb") as fh:
                tf.addfile(info, fh)
        tf.close()
    except BaseException:
        _abort_sink(fileobj)  # FIRST: nothing more is ever written into the sink
        tf.closed = True  # never flush/close through tarfile on the error path
        stream = getattr(tf, "fileobj", None)
        if stream is not None and stream is not fileobj and hasattr(stream, "closed"):
            stream.closed = True  # `_Stream.__del__` must never flush its buffer either
        raise


def remote_node_argv(args: argparse.Namespace, stage_var: str = "$d") -> str:
    argv = [
        "--node-local", "--bin-dir", "@STAGE@/bin", "--cache-dir", args.remote_cache_dir,
        "--cluster-dns", args.cluster_dns, "--cluster-domain", args.cluster_domain,
        "--coredns-image", args.coredns_image,
        "--run-wait-minutes", str(args.run_wait_minutes), "--delete-wait-minutes", str(args.delete_wait_minutes),
        "--teardown-timeout", str(args.teardown_timeout),
    ]
    if args.expect_nodes is not None:
        argv += ["--expect-nodes", str(args.expect_nodes)]
    if args.remote_work_dir:
        argv += ["--work-dir", args.remote_work_dir]
    if args.cni_bin_dir:
        argv += ["--cni-bin-dir", args.cni_bin_dir]
    if getattr(args, "cni_profile", "conformance") != "conformance":
        argv += ["--cni-profile", args.cni_profile]
    if args.keep_workdir:
        argv.append("--keep-workdir")
    # `=` form: each value starts with `--`, which a separate argv word would
    # make argparse read as an option of its own.
    argv += [f"--server-arg={a}" for a in getattr(args, "server_arg", None) or ()]
    # The SSH channel's stdin is the remote run's lifeline: EOF (local
    # harness cancelled or gone) => SIGTERM => the remote's own teardown.
    argv.append("--stdin-lifeline")
    quoted = " ".join(shlex.quote(a) for a in argv)
    return quoted.replace("@STAGE@", f'"{stage_var}"')


def remote_script(args: argparse.Namespace) -> str:
    """POSIX sh run as the SSH user: exclusive 0700 mktemp dir; read the
    decimal stage length on the first stdin line, then EXACTLY that many bytes
    (`head -c`) into `tar -x`, so the SSH channel's stdin stays open
    afterwards; run the node-local gate via `sudo -n` in the foreground with
    that stdin inherited as its `--stdin-lifeline`; always remove the stage
    dir; exit with the gate's status."""
    return (
        "set -u; umask 077; "
        'd=$(mktemp -d "${TMPDIR:-/tmp}/rk-sonobuoy-quick-stage.XXXXXXXXXX") || exit 3; '
        'trap \'rm -rf -- "$d"\' EXIT HUP INT TERM; '
        "IFS= read -r n || exit 3; "
        'case "$n" in ""|*[!0-9]*) exit 3;; esac; '
        'head -c "$n" | tar -xf - -C "$d" || exit 3; '
        f'sudo -n python3 -I -B "$d/tools/sonobuoy-quick/test_sonobuoy_quick.py" {remote_node_argv(args)}'
    )


def start_stdin_lifeline() -> None:
    """`--stdin-lifeline` (set only by `remote_script`): a daemon thread reads
    stdin until EOF, then sends this process SIGTERM, i.e. the normal
    deferred-cancellation path (`CANCEL`) with full cluster + host teardown.
    EOF arrives when the local harness closes the SSH stdin on cancellation,
    or when the local harness / SSH connection dies."""
    import threading

    def watch() -> None:
        try:
            while sys.stdin.buffer.read(65536):
                pass
        except (OSError, ValueError):
            pass
        log("stdin lifeline closed (local harness cancelled or gone): cancelling with full teardown")
        os.kill(os.getpid(), signal.SIGTERM)

    # The thread inherits a mask BLOCKING the cancellation signals, so a
    # process-directed SIGTERM/SIGINT/SIGHUP is always delivered to the main
    # thread, where `Cancellation.restore` can block and drain it atomically.
    old_mask = block_cancel_signals()
    try:
        threading.Thread(target=watch, name="stdin-lifeline", daemon=True).start()
    finally:
        unblock_signals(old_mask)


class _CountingSink:
    def __init__(self) -> None:
        self.n = 0

    def write(self, data: bytes) -> int:
        self.n += len(data)
        return len(data)


class _ExactPipeWriter:
    """Unbuffered writer onto the SSH stdin fd: loops on partial writes,
    never writes beyond the announced `limit`, never buffers (so closing the
    pipe on cancellation can never block on a userland flush).

    `abort()` (also implied by any exception escaping a write, e.g. a
    cancellation interrupting a write blocked on a stalled pipe) turns every
    later write into a no-op, so tarfile's error/GC close path can never
    flush buffered bytes into a stalled -- or by then closed and reused --
    descriptor."""

    def __init__(self, fd: int, limit: int) -> None:
        self.fd, self.limit, self.n = fd, limit, 0
        self.aborted = False

    def abort(self) -> None:
        self.aborted = True

    def write(self, data: bytes) -> int:
        if not self.aborted and CANCEL.installed and CANCEL.pending:
            # A cancellation is recorded (e.g. it landed inside tarfile's
            # close(), whose `finally` would flush the buffer next): never
            # write another byte (Astra R8 P1-8).
            self.aborted = True
        if self.aborted:
            return len(data)  # discarded: the upload was aborted
        view = memoryview(data)
        check(self.n + len(view) <= self.limit, "stage archive grew after it was measured; aborting the upload")
        try:
            while view:
                done = os.write(self.fd, view)
                view = view[done:]
                self.n += done
        except BaseException:
            self.aborted = True
            raise
        return len(data)


# Upper bound for the remote side to finish its own teardown after the local
# harness was cancelled (on top of the remote's delete wait + teardown timeout).
REMOTE_CANCEL_MARGIN_S = 300.0


def remote_cancel_timeout(args: argparse.Namespace) -> float:
    return args.delete_wait_minutes * 60 + args.teardown_timeout + REMOTE_CANCEL_MARGIN_S


def close_lifeline(proc: subprocess.Popen[Any]) -> None:
    """Close the SSH stdin (the RAW fd: `bufsize=0`, no userland flush) and
    DETACH it (`proc.stdin = None`) at once (Astra R9 P1-1): on Python 3.10 /
    3.12 `communicate()` flushes a still-attached stdin and raises
    `ValueError` for a CLOSED one (and a second `communicate()` then raises
    `AttributeError`), which would kill SSH before the remote teardown ran.
    Idempotent: an already-closed stdin is only detached."""
    stdin = getattr(proc, "stdin", None)
    if stdin is None:
        return
    proc.stdin = None
    try:
        stdin.close()
    except OSError:
        pass


def cancel_remote(proc: subprocess.Popen[Any], timeout: float) -> dict[str, Any]:
    """Local cancellation of an SSH run (called with `CANCEL.deferring` set):
    close AND detach the SSH stdin (`close_lifeline`: the remote
    `--stdin-lifeline` sees EOF and runs its full teardown) BEFORE the
    bounded `communicate()`, keep draining stdout, and wait up to `timeout`
    for SSH to exit; only then kill the SSH process group."""
    rec: dict[str, Any] = {"lifeline_closed": False, "ssh_exited": False}
    close_lifeline(proc)  # FIRST: communicate() never touches a closed stdin
    try:
        proc.communicate(timeout=timeout)  # stdin detached => only drains stdout + waits
        rec["lifeline_closed"] = rec["ssh_exited"] = True
    except subprocess.TimeoutExpired:
        rec["lifeline_closed"] = True
        log(f"remote teardown did not finish within {timeout:.0f}s; killing the ssh process group")
        _kill_group(proc, reap=False)  # `_drain` may signal the group again (leader kept unreaped)
        _drain(proc)
    except (OSError, ValueError) as exc:
        rec["error"] = str(exc)
        _kill_group(proc, reap=False)
        _drain(proc)
    rec["rc"] = proc.returncode
    return rec


def run_remote(args: argparse.Namespace) -> dict[str, Any]:
    """`--ssh-host`: stream the stage (length-framed) over one ssh session
    and keep its stdin open as the remote run's lifeline. SIGTERM/SIGINT/
    SIGHUP here are handled by `CANCEL`: the lifeline is closed so the remote
    node-local run tears its cluster and host down, we wait for that (bounded
    by `remote_cancel_timeout`), and only then kill the ssh group and exit."""
    host = validate_ssh_host(args.ssh_host)
    bin_dir = pathlib.Path(args.bin_dir).resolve()
    files = stage_files(bin_dir)
    sink = _CountingSink()
    write_stage_tar(sink, files)
    size = sink.n
    ssh = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15"]
    if args.ssh_config:
        ssh += ["-F", args.ssh_config]
    ssh += ["--", host, remote_script(args)]
    log("streaming harness + release binaries over ssh and running --node-local remotely")
    proc: subprocess.Popen[Any] | None = None
    pipe: _ExactPipeWriter | None = None
    owns_cancel = CANCEL.install()
    try:
        # Spawning is a critical section: a signal mid-Popen must not orphan ssh.
        CANCEL.deferring = True
        proc = subprocess.Popen(ssh, stdin=subprocess.PIPE, stdout=subprocess.PIPE, start_new_session=True, bufsize=0)
        try:
            CANCEL.deferring = False
            CANCEL.checkpoint()
            fd = proc.stdin.fileno()  # type: ignore[union-attr]
            header = f"{size}\n".encode()
            _ExactPipeWriter(fd, len(header)).write(header)
            pipe = _ExactPipeWriter(fd, size)
            write_stage_tar(pipe, files)
            check(pipe.n == size, f"stage archive is {pipe.n} bytes, announced {size}; aborting the upload")
            # stdin stays OPEN: it is the remote run's lifeline.
            out = proc.stdout.read()  # type: ignore[union-attr]
            proc.wait()
        except BaseException:
            # FIRST statement: no further signal interrupts the remote teardown wait.
            CANCEL.deferring = True
            if pipe is not None:
                pipe.abort()  # nothing more is ever written into the (possibly stalled) pipe
            close_lifeline(proc)  # RAW fd (bufsize=0: no userland flush) closed AND detached: lifeline EOF now
            transport = sys.exc_info()[1]
            log("cancelling: closing the ssh lifeline and waiting for the remote teardown")
            # The stdin is already closed and detached, so `cancel_remote`'s
            # bounded teardown timeout starts at once.
            cancel_rec = cancel_remote(proc, remote_cancel_timeout(args))
            if isinstance(transport, OSError):
                # Astra R9 P1-2: SSH died during the upload (`BrokenPipeError`,
                # EPIPE, ...). Cleanup + reap are done; this is a FAIL report
                # (published by `main`), never an escaping traceback that
                # leaves a previous PASS at `--report-out`.
                raise GateError(
                    f"stage upload over ssh failed ({type(transport).__name__}: {transport}; ssh transport gone or "
                    f"a staged file unreadable); ssh rc={cancel_rec.get('rc')}, nothing judged"
                ) from None
            raise
        finally:
            close_lifeline(proc)
    finally:
        # FIRST statement: report finalization below runs deferred too; when
        # `main` owns the cancellation state it keeps deferral on through
        # publication (`publish_final`).
        CANCEL.deferring = True
        if owns_cancel:
            CANCEL.release()
    try:
        report = json.loads(out.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        raise GateError(f"remote run (rc={proc.returncode}) returned no JSON report") from None
    check(isinstance(report, dict) and report.get("gate") == GATE, "remote run returned a foreign report")
    report["mode"] = "ssh"
    if report.get("verdict") not in ("PASS", "FAIL"):
        report.setdefault("failures", []).append(f"remote report has no valid verdict ({report.get('verdict')!r})")
        report["verdict"] = "FAIL"
    if proc.returncode != 0:
        report["remote_rc"] = proc.returncode
        if report.get("verdict") == "PASS":
            report["verdict"] = "FAIL"
            report.setdefault("failures", []).append(f"remote exited rc={proc.returncode} despite PASS")
    # A remote `cancelled` record is never trusted for the exit status
    # (`exit_status` derives it locally) and always forces FAIL.
    seal_cancelled(report)
    return exclude_server_args(seal_ssh_report(report, keep_workdir=bool(args.keep_workdir)), getattr(args, "server_arg", None) or ())


# `--ssh-host` always boots ONE remote `--node-local` server: the graph node
# requires a 2-node cluster, so such a run is a smoke run by construction.
SSH_SINGLE_NODE_EXCLUSION = (
    "--ssh-host runs a single-node --node-local cluster on the remote host: a smoke run that never counts for the "
    f"gate (needs a >= {GATE_MIN_NODES}-node cluster)"
)


def seal_ssh_report(report: dict[str, Any], keep_workdir: bool = False) -> dict[str, Any]:
    """The local verdict on a remote report NEVER trusts the remote
    `counts_for_gate`: an `--ssh-host` run is single-node by construction,
    so `counts_for_gate` is forced False with `SSH_SINGLE_NODE_EXCLUSION`
    unconditionally, and the gate-eligibility evidence the remote reported
    (server identity, Ready nodes, systemd-logs DaemonSet results) is
    re-judged locally (`gate_exclusions`), each reason recorded."""
    excl = report.get("gate_exclusions")
    excl = list(excl) if isinstance(excl, list) else []
    reasons = [SSH_SINGLE_NODE_EXCLUSION, *gate_exclusions(report)]
    if keep_workdir:
        reasons.append(KEEP_WORKDIR_EXCLUSION)
    for reason in reasons:
        if reason not in excl:
            excl.append(reason)
    report["gate_exclusions"] = excl
    report["counts_for_gate"] = False
    return seal_report(report)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="tools/sonobuoy-quick/run.sh",
        description=f"Phase-2 gate {GATE}: unmodified pinned Sonobuoy `run --mode quick` against a real RustKube cluster.",
        epilog=(
            "examples:\n"
            "  run.sh --kubeconfig <admin.kubeconfig> --report-out <report.json>\n"
            "  sudo run.sh --node-local --bin-dir <release-bin-dir> --report-out <report.json>\n"
            "  run.sh --ssh-host <host> [--ssh-config <file>] --bin-dir <release-bin-dir>\n"
            "binaries: tools/lib/build-rk.sh --default-profile gate (prints the bin dir: rustkube plus\n"
            "  its role-name symlinks; RK_BUILD_PROFILE=release only for qualifying/measured runs)\n"
            "exit status: 0 PASS, 1 FAIL, 2 usage error"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--kubeconfig", help="admin kubeconfig of an existing 1- or 2-node RustKube cluster")
    mode.add_argument("--node-local", action="store_true", help="boot the release single-node server here (root) and run the gate")
    mode.add_argument("--ssh-host", help="run --node-local on this SSH target (staged into an exclusive mktemp dir)")
    p.add_argument("--bin-dir", help="directory with the release rustkube binaries (--node-local / --ssh-host)")
    p.add_argument("--ssh-config", default="", help="ssh -F config file (--ssh-host)")
    p.add_argument("--cache-dir", default="", help="download cache for pinned sonobuoy/kubectl (default: per-user cache dir)")
    p.add_argument("--remote-cache-dir", default=DEFAULT_REMOTE_CACHE, help="cache dir on the --ssh-host node")
    p.add_argument("--work-dir", default="", help="parent of the private per-run work dir (default: system temp dir)")
    p.add_argument("--remote-work-dir", default="", help="--work-dir passed to the --ssh-host node")
    p.add_argument("--allow-control", action="store_true", help="permit a non-RustKube control plane (baseline only; never counts for the gate)")
    p.add_argument("--expect-nodes", type=int, default=None, help="fail unless the cluster has exactly this many nodes")
    p.add_argument("--run-wait-minutes", type=int, default=60, help="sonobuoy run --wait (minutes)")
    p.add_argument("--delete-wait-minutes", type=int, default=10, help="sonobuoy delete --wait (minutes)")
    p.add_argument("--teardown-timeout", type=float, default=300.0, help="seconds to wait for a clean cluster after delete")
    p.add_argument("--report-out", default="", help="write the JSON report here (it is also printed on stdout)")
    p.add_argument("--results-out", default="", help="copy the retrieved Sonobuoy results tarball here")
    p.add_argument(
        "--keep-workdir", action="store_true",
        help="keep the per-run work dir files for diagnosis (mounts are still torn down and verified); the run never counts for the gate",
    )
    p.add_argument("--cni-bin-dir", default="", help="pre-installed CNI plugins (--node-local)")
    p.add_argument(
        "--cni-profile",
        choices=("conformance", "minimal"),
        default="conformance",
        help="CNI profile for --node-local: 'conformance' (ptp ipMasq=true + portmap snat + route_localnet=1) or 'minimal' (ptp ipMasq=false, no portmap)",
    )
    p.add_argument("--coredns-image", default="", help="digest-pinned CoreDNS image (default: tools/coredns-stock pin)")
    p.add_argument("--cluster-dns", default="10.96.0.10", help="kube-dns ClusterIP (--node-local)")
    p.add_argument("--cluster-domain", default="cluster.local", help="cluster domain (--node-local)")
    p.add_argument(
        "--server-arg", action="append", default=[], metavar="FLAG",
        help="extra release-server flag appended after the defaults, last wins (repeatable; write --server-arg=--flag[=value]; "
             "--node-local / --ssh-host only; recorded verbatim in the report, so never a secret; the run never counts for the gate)",
    )
    # Internal (set by --ssh-host on the remote side): stdin EOF => SIGTERM.
    p.add_argument("--stdin-lifeline", action="store_true", help=argparse.SUPPRESS)
    return p.parse_args(argv)


def validate_args(args: argparse.Namespace) -> None:
    if args.node_local or args.ssh_host:
        check(bool(args.bin_dir), "--bin-dir is required with --node-local / --ssh-host")
        check(not args.allow_control, "--allow-control only applies to --kubeconfig")
    if args.kubeconfig:
        check(pathlib.Path(args.kubeconfig).is_file(), f"--kubeconfig {args.kubeconfig} is not a file")
    for name in ("run_wait_minutes", "delete_wait_minutes"):
        check(getattr(args, name) >= 1, f"--{name.replace('_', '-')} must be >= 1")
    check(args.teardown_timeout > 0, "--teardown-timeout must be > 0")
    check(args.expect_nodes is None or args.expect_nodes >= 1, "--expect-nodes must be >= 1")
    if args.node_local or args.ssh_host:
        check(
            args.expect_nodes in (None, 1),
            f"--expect-nodes {args.expect_nodes} is impossible: --node-local/--ssh-host boot a SINGLE-node server "
            "(use --kubeconfig for a multi-node cluster)",
        )
    if args.coredns_image:
        check(bool(DIGEST_IMAGE_RE.match(args.coredns_image)), "--coredns-image must be tag@sha256-pinned")
    check(not args.stdin_lifeline or args.node_local, "--stdin-lifeline is internal to --ssh-host (remote --node-local only)")
    server_args = getattr(args, "server_arg", None) or []
    check(not server_args or bool(args.node_local or args.ssh_host), "--server-arg only applies to --node-local / --ssh-host")
    for a in server_args:
        check(
            len(a) > 2 and a.startswith("--") and not any(c in a for c in "\0\n\r"),
            f"--server-arg {a!r} must be one single-line server flag (write --server-arg=--flag[=value])",
        )


def resolve_tools(cache_dir: pathlib.Path, stage_dir: pathlib.Path, kubeconfig: pathlib.Path) -> tuple[Tools, dict[str, Any]]:
    versions = load_json(VERSIONS_FILE)
    plat = host_platform()
    images = image_pins(versions)
    s_pin = sonobuoy_pin(versions, plat)
    k_pin = kubectl_pin(versions, load_json(SKEW_VERSIONS), plat)
    ensure_private_dir(cache_dir)
    sono, s_meta = stage_verified_binary(cache_dir, stage_dir, s_pin)
    kctl, k_meta = stage_verified_binary(cache_dir, stage_dir, k_pin)
    return Tools(sono, kctl, kubeconfig, images), {"sonobuoy": s_meta, "kubectl": k_meta, "images": images, "platform": plat}


def _require_node_local_root() -> None:
    check(os.geteuid() == 0, "--node-local needs root")


def run_local(args: argparse.Namespace) -> dict[str, Any]:
    started = time.time()
    meta: dict[str, Any] = {"mode": "node-local" if args.node_local else "kubeconfig", "kubernetes_version": K8S_VERSION}
    ev: dict[str, Any] = {"errors": []}
    base = pathlib.Path(args.work_dir or tempfile.gettempdir())
    # `main` installs the handlers first (shared state, kept deferred through
    # publication); a direct caller gets its own installation, released below.
    owns_cancel = CANCEL.install()
    # Establish a trusted parent boundary BEFORE creating the per-run dir, then
    # exclusively mkdir + open + verify via parent_fd (no mkdtemp->pin TOCTOU).
    # Creation + pinning is a critical section: the dir is registered for
    # teardown (the `finally` below) before a deferred signal is delivered.
    CANCEL.deferring = True
    try:
        work_pin = create_and_pin_work_dir(base, prefix=NODE_RUN_PREFIX, create_base=True)
    except BaseException:
        CANCEL.deferring = False
        if owns_cancel:
            CANCEL.release()
        raise
    work = work_pin.path
    cluster: NodeLocalCluster | None = None
    try:
        CANCEL.deferring = False
        CANCEL.checkpoint()
        if getattr(args, "stdin_lifeline", False):
            start_stdin_lifeline()
        cache = pathlib.Path(args.cache_dir) if args.cache_dir else default_cache_dir()
        stage = work / "bin"
        os.mkdir(stage, 0o700)
        if args.node_local:
            _require_node_local_root()
            if not args.coredns_image:
                args.coredns_image = load_coredns_gate().DEFAULT_COREDNS_IMAGE
            # Constructing the cluster creates + pins the /run/rksq-* dir: it is
            # registered in `cluster` (torn down below) before a signal lands.
            CANCEL.deferring = True
            cluster = NodeLocalCluster(args, work)
            CANCEL.deferring = False
            CANCEL.checkpoint()
            kubeconfig = cluster.kubeconfig
        else:
            kubeconfig = pathlib.Path(args.kubeconfig).resolve()
        tools, tool_meta = resolve_tools(cache, stage, kubeconfig)
        meta.update(tool_meta)
        if cluster is not None:
            meta["node_local"] = cluster.start()
        opts = GateOptions(
            allow_control=args.allow_control,
            expect_nodes=args.expect_nodes,
            run_wait_minutes=args.run_wait_minutes,
            delete_wait_minutes=args.delete_wait_minutes,
            teardown_timeout_s=args.teardown_timeout,
            results_out=pathlib.Path(args.results_out) if args.results_out else None,
            exclusive_cluster=cluster is not None,
        )
        run_gate(tools, opts, work, ev)
    except GateError as exc:
        ev["errors"].append(str(exc))
    except SystemExit:
        # Our own cancellation (`CANCEL._handle` / `checkpoint`): the run phase
        # unwound; teardown below still runs and the evidence is finalized
        # (`main` then marks the report cancelled). Anything else propagates.
        if not CANCEL.raised:
            raise
        ev["errors"].append(f"cancelled by signal {CANCEL.first_signal()} during the run phase")
    except Exception as exc:  # noqa: BLE001 - recorded as a FAIL, never a PASS
        ev["errors"].append(f"{type(exc).__name__}: {exc}")
    finally:
        # FIRST statement: defer SIGTERM/SIGINT across ALL host cleanup too.
        CANCEL.deferring = True
        try:
            if cluster is not None:
                try:
                    meta["node_teardown"] = cluster.stop()
                except Exception as exc:  # noqa: BLE001 - recorded as a FAIL; work-dir teardown still runs
                    meta["node_teardown"] = {**cluster.teardown, "stop_error": f"{type(exc).__name__}: {exc}"}
            # Mounts are torn down and verified even with --keep-workdir.
            meta["work_teardown"] = teardown_work_dir(work, keep=bool(args.keep_workdir), pin=work_pin)
        finally:
            work_pin.close()
            # A direct caller's handlers are restored only now (a deferred
            # cancellation re-raises); under `main` deferral stays ON through
            # report finalization and publication.
            if owns_cancel:
                CANCEL.release()
    meta["started_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started))
    meta["duration_s"] = round(time.time() - started, 1)
    report = finalize_host_report(finalize_report(ev, meta), meta.get("node_teardown") if cluster is not None else None, meta.get("work_teardown"))
    return exclude_server_args(report, getattr(args, "server_arg", None) or ())


KEEP_WORKDIR_EXCLUSION = "--keep-workdir: the per-run work dir was retained, so clean removal is unproven; never counts for the gate"
SERVER_ARG_EXCLUSION = "--server-arg: the release server ran with non-default flags (an experiment, not the shipped configuration); never counts for the gate"


def exclude_server_args(report: dict[str, Any], server_args: Sequence[str]) -> dict[str, Any]:
    """A run whose server got extra `--server-arg` flags is an experiment: it
    records them verbatim (`server_extra_args`) and never counts for the gate."""
    if server_args:
        report["server_extra_args"] = list(server_args)
        excl = report.setdefault("gate_exclusions", [])
        if SERVER_ARG_EXCLUSION not in excl:
            excl.append(SERVER_ARG_EXCLUSION)
        report["counts_for_gate"] = False
    return seal_report(report)


def finalize_host_report(report: dict[str, Any], node_teardown: dict[str, Any] | None, work_teardown: dict[str, Any] | None) -> dict[str, Any]:
    """Fold host cleanup into the verdict: any node-local teardown problem
    (unclean/forced server exit, nft, ip_forward, cgroup) or a failed
    unmount/work-dir removal forces FAIL and `counts_for_gate: false`. A
    retained work dir (`--keep-workdir`) never counts for the gate."""
    host = []
    if node_teardown is not None:
        host += judge_node_teardown(node_teardown)
    host += judge_work_teardown(work_teardown)
    if host:
        report.setdefault("failures", []).extend(host)
        report["verdict"] = "FAIL"
        report["counts_for_gate"] = False
    if work_teardown is None or work_teardown.get("kept") or work_teardown.get("removed") is not True:
        report["counts_for_gate"] = False
    if work_teardown is not None and work_teardown.get("kept"):
        report.setdefault("gate_exclusions", []).append(KEEP_WORKDIR_EXCLUSION)
    return seal_report(report)


_REPORT_TMP_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _unlink_quiet(path: pathlib.Path, dir_fd: int | None = None) -> None:
    try:
        if dir_fd is None:
            os.unlink(path)
        else:
            os.unlink(path.name, dir_fd=dir_fd)
    except OSError:
        pass


def _report_parent(path: pathlib.Path) -> pathlib.Path:
    return path.parent if str(path.parent) else pathlib.Path(".")


def open_report_parent(path: pathlib.Path) -> int:
    """Pin the report's parent directory (`O_DIRECTORY | O_CLOEXEC`): the temp
    file, the `rename` commit, its `fsync` and any retraction all go through
    this one fd, so they always act on the same directory."""
    return os.open(_report_parent(path), os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))


def write_report_temp(path: pathlib.Path, text: str, dir_fd: int | None = None) -> pathlib.Path:
    """Stage `text` for `path`: a UNIQUE temp name in the same directory
    (relative to the pinned `dir_fd` when given) created with `O_CREAT |
    O_EXCL | O_NOFOLLOW` (a pre-planted symlink or a concurrent run's temp
    file is never opened or truncated), written and `fsync`ed through that
    fd. Returns the temp path (NOT yet published); removed on any error."""
    parent = _report_parent(path)
    data = text.encode("utf-8")
    for _ in range(64):
        name = f".{path.name}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(name if dir_fd is not None else parent / name, _REPORT_TMP_FLAGS, 0o644, dir_fd=dir_fd)
            break
        except FileExistsError:
            continue
    else:
        raise GateError(f"{parent}: could not exclusively create a report temp file")
    tmp = parent / name
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
    except BaseException:
        _unlink_quiet(tmp, dir_fd)
        raise
    return tmp


def commit_report(
    tmp: pathlib.Path, path: pathlib.Path, dir_fd: int | None = None, retract_text: Callable[[OSError], str] | None = None,
) -> None:
    """COMMIT the staged temp file: `rename` it onto `path` and `fsync` the
    parent directory, both through ONE pinned parent fd (`dir_fd`, opened
    here when not given). Every failure PROPAGATES as `OSError` (Astra R8
    P1-1): a failed rename removes the temp file and leaves `path` as it
    was; a directory `fsync` failing AFTER the rename means the published
    report is not durable, so it is RETRACTED -- replaced through the same
    pinned fd with `retract_text(exc)` (a FAIL report; the destination is
    unlinked if even that fails) -- before the original error is raised."""
    own_fd = dir_fd is None
    if own_fd:
        try:
            dir_fd = open_report_parent(path)
        except BaseException:
            _unlink_quiet(tmp)
            raise
    try:
        try:
            os.replace(tmp.name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            _unlink_quiet(tmp, dir_fd)
            raise
        try:
            os.fsync(dir_fd)  # type: ignore[arg-type]
        except OSError as exc:
            _retract_report(path, dir_fd, retract_text(exc) if retract_text is not None else None)  # type: ignore[arg-type]
            raise
    finally:
        if own_fd:
            os.close(dir_fd)  # type: ignore[arg-type]


def _retract_report(path: pathlib.Path, dir_fd: int, text: str | None) -> None:
    """Replace a just-renamed (non-durable) report at `path` with `text`
    through the pinned `dir_fd`; unlink it if that is impossible. Never
    raises (the caller re-raises the original publication error)."""
    if text is not None:
        try:
            tmp = write_report_temp(path, text, dir_fd=dir_fd)
            os.replace(tmp.name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            try:
                os.fsync(dir_fd)
            except OSError:
                pass
            return
        except (OSError, GateError):
            pass
    try:
        os.unlink(path.name, dir_fd=dir_fd)
    except OSError:
        pass


def publish_report(path: pathlib.Path, text: str) -> None:
    """Atomically publish `text` at `path` (`write_report_temp` +
    `commit_report`); the temp file is removed on any error."""
    commit_report(write_report_temp(path, text), path)


def _silence_stdout() -> None:
    """Point the stdout fd at /dev/null so the interpreter's exit-time flush
    of a broken pipe can never turn a decided exit status into 120."""
    try:
        fd = sys.stdout.fileno()
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, fd)
        finally:
            os.close(devnull)
    except (OSError, ValueError, AttributeError):
        pass


def write_stdout(text: str) -> bool:
    """Print the report on stdout; never raises and never changes the
    verdict or exit status. A broken pipe (`BrokenPipeError`) or any other
    stdout error is logged and stdout is silenced; a signal arriving while
    the write is blocked (a stalled reader) aborts only the write
    (`CANCEL.interrupt_io`): the signal is a late one and is ignored."""
    CANCEL.interrupt_io = CANCEL.installed
    try:
        sys.stdout.write(text + "\n")
        sys.stdout.flush()
        return True
    except _IoInterrupted as exc:
        log(f"signal {exc.args[0]} interrupted the stdout report write; verdict and exit status unchanged")
    except (BrokenPipeError, OSError, ValueError) as exc:
        log(f"stdout unavailable ({type(exc).__name__}: {exc}); verdict and exit status unchanged")
    finally:
        CANCEL.interrupt_io = False
    _silence_stdout()
    return False


def valid_cancel_signal(cancelled: Any) -> int | None:
    """The signal of a `cancelled` record when it is one of the supported
    cancellation signals (SIGTERM/SIGINT/SIGHUP), else None."""
    sig = cancelled.get("signal") if isinstance(cancelled, dict) else None
    if isinstance(sig, int) and not isinstance(sig, bool) and sig in CANCEL_SIGNUMS:
        return sig
    return None


def mark_cancelled(report: dict[str, Any], signum: int) -> None:
    """A cancelled run is a FAIL that never counts, whatever it found. An
    existing VALID record (e.g. the remote run's own cancellation) is kept;
    an invalid one is replaced by this local cancellation."""
    if valid_cancel_signal(report.get("cancelled")) is not None:
        report["verdict"] = "FAIL"
        report["counts_for_gate"] = False
        return
    report["cancelled"] = {"signal": signum, "exit_status": 128 + signum}
    report["verdict"] = "FAIL"
    report["counts_for_gate"] = False
    failures = report.get("failures")
    report["failures"] = (list(failures) if isinstance(failures, list) else []) + [
        f"cancelled by signal {signum}: teardown completed, run not judged (exit status {128 + signum})"
    ]


def seal_cancelled(report: dict[str, Any]) -> None:
    """Any `cancelled` record (local or from a remote report) forces FAIL and
    `counts_for_gate: false`; a record whose `signal` is not a supported
    cancellation signal is itself a recorded failure."""
    if "cancelled" not in report:
        return
    report["verdict"] = "FAIL"
    report["counts_for_gate"] = False
    rec = report["cancelled"]
    if valid_cancel_signal(rec) is None:
        msg = f"invalid cancellation record {rec!r} (signal must be one of {sorted(CANCEL_SIGNUMS)})"
        failures = report.get("failures")
        failures = list(failures) if isinstance(failures, list) else []
        if msg not in failures:
            failures.append(msg)
        report["failures"] = failures
    # Astra R9 P2: the PUBLISHED exit status is normalized from the validated
    # signal, so a forged remote `exit_status: 0` never survives next to a
    # local exit of 128+n (`exit_status`).
    if isinstance(rec, dict):
        report["cancelled"] = {**rec, "exit_status": exit_status(report)}
    else:
        report["cancelled"] = {"signal": None, "exit_status": 1, "invalid_record": repr(rec)}
    stamp_exit_status(report)


def stamp_exit_status(report: dict[str, Any]) -> None:
    """A top-level `exit_status` field (e.g. forged by a remote report) is
    overwritten with the locally derived `exit_status(report)`, so the
    published JSON never disagrees with the process exit code."""
    if "exit_status" in report:
        report["exit_status"] = exit_status(report)


def exit_status(report: dict[str, Any]) -> int:
    """Derived strictly LOCALLY (Astra R8 P1-11), never from a report's own
    `cancelled.exit_status`: `128 + signum` for a cancellation whose signal
    is SIGTERM/SIGINT/SIGHUP, 1 for any other cancelled or non-PASS report,
    and 0 only for a literal `verdict == "PASS"` without any cancellation."""
    if "cancelled" in report:
        sig = valid_cancel_signal(report["cancelled"])
        return 128 + sig if sig is not None else 1
    return 0 if report.get("verdict") == "PASS" else 1


def _fold_process_problems(report: dict[str, Any]) -> None:
    """`PROCESS_TEARDOWN_PROBLEMS` (e.g. `leader_lost`) are teardown FAILs."""
    if not PROCESS_TEARDOWN_PROBLEMS:
        return
    failures = report.get("failures")
    failures = list(failures) if isinstance(failures, list) else []
    for msg in PROCESS_TEARDOWN_PROBLEMS:
        if msg not in failures:
            failures.append(msg)
    report["failures"] = failures
    report["verdict"] = "FAIL"
    report["counts_for_gate"] = False


def _publication_failed(report: dict[str, Any], path: pathlib.Path, exc: BaseException) -> str:
    """Turn `report` into the FAIL that a failed publication is, once."""
    if not report.get("publication_error"):
        report["publication_error"] = f"{type(exc).__name__}: {exc}"
        failures = report.get("failures")
        report["failures"] = (list(failures) if isinstance(failures, list) else []) + [
            f"report publication to {path} failed ({type(exc).__name__}: {exc}); the report is not durably published"
        ]
    report["verdict"] = "FAIL"
    report["counts_for_gate"] = False
    seal_report(report)
    stamp_exit_status(report)
    return json.dumps(report, indent=2, sort_keys=True)


def _finalize_text(report: dict[str, Any]) -> str:
    sig = CANCEL.first_signal()
    if sig is not None:
        mark_cancelled(report, sig)
    _fold_process_problems(report)
    seal_report(report)
    seal_cancelled(report)  # LAST: normalizes the published exit_status fields from the final verdict
    stamp_exit_status(report)
    return json.dumps(report, indent=2, sort_keys=True)


def publish_final(report: dict[str, Any], report_out: str) -> int:
    """Finalize, publish and THEN show the ONE report of this invocation and
    return the exit status that matches it. Must run with `CANCEL.deferring`
    set (`main`): signals are only recorded.

    1. Every recorded cancellation marks the report cancelled (FAIL,
       `counts_for_gate: false`, exit `128+n`); a `leader_lost` or invalid
       cancellation record is a FAIL.
    2. `--report-out`: the parent directory is pinned (one fd for staging,
       rename, `fsync` and retraction) and the text is staged in an
       exclusive temp file and fsynced.
    3. PRE-COMMIT CHECK, unconditionally -- with `--report-out` AND for
       stdout-only publication (Astra R8 P1-2): SIGTERM/SIGINT/SIGHUP are
       kernel-blocked, every already-caught signal is recorded and every
       kernel-pending one drained; a cancellation that arrived during
       formatting/staging discards the staged text and the report is
       re-finalized as cancelled (and re-staged).
    4. Still blocked, the file is COMMITTED: `rename` + parent-directory
       `fsync`, each failure propagating (Astra R8 P1-1). A failed commit
       turns the report into a FAIL (a directory `fsync` failing after the
       rename RETRACTS the destination with that FAIL through the pinned
       fd). The verdict and exit status are FIXED only now.
    5. Only then is the final report written to stdout: `PASS` is never
       printed before the file is durably published. A signal from step 4
       on is late: recorded and ignored, so the published report, stdout and
       the exit status always agree."""
    path = pathlib.Path(report_out) if report_out else None
    dir_fd: int | None = None
    try:
        text = _finalize_text(report)
        if path is not None:
            try:
                dir_fd = open_report_parent(path)
            except OSError as exc:
                text = _publication_failed(report, path, exc)
                path = None
        tmp: pathlib.Path | None = None

        def stage() -> None:
            nonlocal tmp, text, path
            if path is None:
                return
            try:
                tmp = write_report_temp(path, text + "\n", dir_fd=dir_fd)
            except (OSError, GateError) as exc:
                tmp = None
                text = _publication_failed(report, path, exc)
                path = None

        stage()
        old_mask = block_cancel_signals()
        try:
            CANCEL.pending.extend(drain_blocked_signals())
            late = CANCEL.first_signal()
            if late is not None and valid_cancel_signal(report.get("cancelled")) is None:
                if tmp is not None:
                    _unlink_quiet(tmp, dir_fd)
                    tmp = None
                text = _finalize_text(report)
                stage()
            if path is not None and tmp is not None:
                try:
                    commit_report(tmp, path, dir_fd=dir_fd,
                                  retract_text=lambda exc: _publication_failed(report, path, exc) + "\n")  # type: ignore[arg-type]
                except OSError as exc:
                    text = _publication_failed(report, path, exc)
        finally:
            unblock_signals(old_mask)
    finally:
        if dir_fd is not None:
            os.close(dir_fd)
    rc = exit_status(report)
    write_stdout(text)
    log(f"verdict: {report['verdict']}" + ("" if report["verdict"] == "PASS" else f" ({len(report.get('failures', []))} failure(s))"))
    return rc


def emit(report: dict[str, Any], report_out: str) -> None:
    """Publish (`--report-out`, committed + fsynced FIRST) then print."""
    text = json.dumps(report, indent=2, sort_keys=True)
    if report_out:
        publish_report(pathlib.Path(report_out), text + "\n")
    write_stdout(text)


def main(argv: list[str] | None = None, restore_signals: bool = True) -> int:
    """Run one mode and publish its report; returns the exit status that
    matches the published report (0 PASS, 1 FAIL, 2 usage, 128+n cancelled).
    The cancellation handlers are installed before anything is created and
    stay deferred through report finalization and publication
    (`publish_final`). `restore_signals=False` (the CLI, `cli()`) keeps them
    installed until the interpreter exits so a late signal can never change
    the exit status of an already committed report."""
    args = parse_args(argv)
    try:
        validate_args(args)
    except GateError as exc:
        print(f"usage error: {exc}", file=sys.stderr)
        return 2
    CANCEL.install()
    del PROCESS_TEARDOWN_PROBLEMS[:]
    try:
        mode = "ssh" if args.ssh_host else ("node-local" if args.node_local else "kubeconfig")
        try:
            try:
                report = run_remote(args) if args.ssh_host else run_local(args)
            finally:
                # FIRST statement: finalization + publication are one critical section.
                CANCEL.deferring = True
        except GateError as exc:
            report = {"gate": GATE, "mode": mode, "verdict": "FAIL", "counts_for_gate": False, "failures": [str(exc)]}
        except SystemExit:
            if not (CANCEL.raised or CANCEL.pending):
                raise
            report = {"gate": GATE, "mode": mode, "verdict": "FAIL", "counts_for_gate": False, "failures": []}
        except Exception as exc:  # noqa: BLE001 - any harness error is a published FAIL (Astra R9 P1-2)
            log(f"harness error: {type(exc).__name__}: {exc}")
            report = {"gate": GATE, "mode": mode, "verdict": "FAIL", "counts_for_gate": False,
                      "failures": [f"harness error ({type(exc).__name__}: {exc}); nothing judged"]}
        CANCEL.deferring = True
        return publish_final(report, args.report_out)
    finally:
        if restore_signals:
            late = CANCEL.restore()
            if late:
                log(f"late signal(s) {late} after the report was decided: ignored")


def cli(argv: list[str] | None = None) -> None:
    """Process entry point: exit with exactly the status of the committed
    report; the deferring handlers stay installed until exit."""
    raise SystemExit(main(argv, restore_signals=False))


if __name__ == "__main__":
    cli()
