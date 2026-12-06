#!/usr/bin/env python3
"""Phase-2 test-gate `test-kubectl-drain-cordon`: real, unmodified, SHA256-pinned
`kubectl` `cordon` / `uncordon` / `drain` from EVERY configured skew slot
(`tools/kubectl-skew-harness/versions.json`: `n-1` 1.36, `n` 1.37, `n+1` 1.38;
each slot gets a fresh cluster and is validated against its own pinned client
version) against a real two-node RustKube cluster built from the SHIPPED
release binaries:

  * control plane + node `rk-drain-cp`: `rustkube-server-single server
    --single-node --fake-runtime --no-proxy --bootstrap-token-file <f>`
    (agent-join mode: the multi-node scheduler, Node authorizer and
    NodeRestriction are live);
  * worker node `rk-drain-worker`: `rustkube agent --fake-runtime
    --bootstrap-kubeconfig <f>`, which TLS-bootstraps through a real
    `certificates.k8s.io/v1` CSR and then heartbeats / syncs Pods over mTLS.

Node maintenance is a control-plane + kubelet-status feature (Node spec,
scheduler filtering, the `pods/eviction` subresource, PodDisruptionBudget
status, ReplicaSet / DaemonSet controllers); the in-memory container runtime
only stands in for container processes, so the gate runs unprivileged (no
root, no user namespaces) on any Linux host.

Exit criteria (docs/build-graph/graph.yaml `test-kubectl-drain-cordon`):

  1. Discovery: `pods/eviction` (`policy/v1` `Eviction`) is served, so
     `kubectl drain` takes its eviction path (`evicting pod ...`), never its
     plain-DELETE fallback.
  2. `kubectl cordon` sets `spec.unschedulable: true`, the node controller
     syncs the `node.kubernetes.io/unschedulable:NoSchedule` taint,
     `kubectl get nodes` shows `Ready,SchedulingDisabled`, a Pod pinned to the
     node stays `Pending` (`PodScheduled=False`, `Unschedulable`) and
     unpinned Pods only land on the other node.
  3. `kubectl uncordon` clears `spec.unschedulable` and the taint; the pinned
     Pod is then scheduled onto the node and runs.
  4. A direct `POST pods/{name}/eviction` against a blocking
     PodDisruptionBudget is `429 TooManyRequests`
     ("Cannot evict pod as it would violate the pod's disruption budget.")
     and deletes nothing.
  5. `kubectl drain` without `--ignore-daemonsets` / `--delete-emptydir-data`
     refuses DaemonSet-managed and emptyDir Pods and evicts nothing.
  6. `kubectl drain --ignore-daemonsets --delete-emptydir-data` keeps
     retrying the 429 while the PDB forbids disruption, then (once the PDB is
     relaxed) evicts every eligible Pod via `pods/eviction` one at a time,
     skips the DaemonSet Pod (still running, same uid), and completes with
     `node/<n> drained`; the evicted Deployment Pods are re-created and
     running on the OTHER node, and the PDB is healthy again.
  7. Graceful termination: a positive-grace victim
     (`terminationGracePeriodSeconds: 30`, held by a finalizer) is evicted
     into `Terminating` (the watch records its first terminating state with
     `deletionGracePeriodSeconds == 30`, never an immediate DELETE), stays
     present while `kubectl drain` keeps waiting, and drain only completes
     after that original UID is actually removed.

Gate sign-off (`counts_for_gate` in the report) requires every configured skew
slot to have run and passed with its own pinned client version; `--slot` /
`--slots` subsets are for development only and never count.

Every check is an explicit `if ...: raise GateError` (never `assert`), so the
gate is identical under `PYTHONOPTIMIZE=1`.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Callable, TypeVar

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"

GATE = "test-kubectl-drain-cordon"
# kubectl version-skew slots (role -> versions.json `kubectl` slot). Every slot
# runs against its own fresh cluster and is validated against its own pin.
SKEW_SLOTS: dict[str, str] = {"n-1": "1.36", "n": "1.37", "n+1": "1.38"}
SLOT_ROLES: dict[str, str] = {slot: role for role, slot in SKEW_SLOTS.items()}

CP_NODE = "rk-drain-cp"
WORKER_NODE = "rk-drain-worker"
WORKER_POD_CIDR = "10.244.1.0/24"
NS = "drain-gate"
IMAGE = "registry.k8s.io/pause:3.10"

TAINT_UNSCHEDULABLE = "node.kubernetes.io/unschedulable"
PDB_VIOLATION = "Cannot evict pod as it would violate the pod's disruption budget."
HOSTNAME_LABEL = "kubernetes.io/hostname"
READINESS_GATE = "drain-gate.rustkube.io/ready"

# Positive-grace drain victim: evicting it must leave the ORIGINAL uid present in
# `Terminating` (deletionTimestamp set, deletionGracePeriodSeconds == the pod's
# terminationGracePeriodSeconds) until the finalizer is released, and `kubectl drain`
# must keep waiting for its removal before reporting the node drained.
GRACE_APP = "grace"
GRACE_PERIOD_S = 30
GRACE_FINALIZER = "drain-gate.rustkube.io/hold-termination"

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_EXCLUSIVE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
_READ_NOFOLLOW_FLAGS = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC
_DIR_NOFOLLOW_FLAGS = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC

STARTUP_TIMEOUT_S = 90.0
WAIT_S = 90.0
DRAIN_TIMEOUT_S = 240

T = TypeVar("T")


class GateError(Exception):
    """A failed gate check (message says what was expected and observed)."""


class InvariantError(GateError):
    """An irreversible gate-invariant violation: never retried by `wait_until`."""


class Fatal(Exception):
    """A cluster process died: never retried by `wait_until`."""


class Interrupted(BaseException):
    """SIGINT / SIGTERM received: unwind and clean up the cluster."""

    def __init__(self, signum: int) -> None:
        super().__init__(f"interrupted by signal {signum}")
        self.signum = signum


class SignalShield:
    """Process-wide SIGINT / SIGTERM / SIGHUP deferral.

    The installed handler raises `Interrupted` only while no shield is active.
    Inside `shielded()` (every child spawn + its registration, every child
    stop / reap, and the whole of `main()`'s teardown) a signal is only recorded
    in `pending`; leaving the outermost shield re-raises it as `Interrupted`, i.e.
    strictly AFTER the child has been registered for teardown or reaped. Python
    runs signal handlers between bytecodes of the main thread, so an `Interrupted`
    can never land between `Popen()` returning and the handle being recorded.
    (Deferral is done at the Python level on purpose: blocking the signals with
    `pthread_sigmask` would be inherited by every spawned child.)"""

    SIGNALS: tuple[int, ...] = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)

    def __init__(self) -> None:
        self._depth = 0
        self.pending: int | None = None

    @property
    def active(self) -> bool:
        return self._depth > 0

    def handler(self, signum: int, _frame: object) -> None:
        if self._depth > 0:
            if self.pending is None:
                self.pending = signum
            return
        self.pending = None
        raise Interrupted(signum)

    def install(self) -> dict:
        return {s: signal.signal(s, self.handler) for s in self.SIGNALS}

    def reset(self) -> None:
        self._depth = 0
        self.pending = None

    def enter(self) -> None:
        self._depth += 1

    def leave(self) -> None:
        self._depth -= 1
        if self._depth <= 0:
            self._depth = 0
            if self.pending is not None:
                sig, self.pending = self.pending, None
                raise Interrupted(sig)

    def take_pending(self) -> int | None:
        sig, self.pending = self.pending, None
        return sig

    def any_pending(self) -> bool:
        """A signal is pending if the handler recorded one OR the kernel holds one of
        `SIGNALS` blocked (inside `signals_blocked()` the handler cannot run yet)."""
        return self.pending is not None or kernel_signal_pending(self.SIGNALS)

    @contextlib.contextmanager
    def shielded(self):
        self.enter()
        try:
            yield self
        finally:
            self.leave()


SHIELD = SignalShield()


def kernel_signal_pending(sigs: tuple[int, ...]) -> bool:
    """True iff one of `sigs` is blocked-and-pending for this thread (`sigpending()`)."""
    if not hasattr(signal, "sigpending"):
        return False
    return bool(signal.sigpending() & set(sigs))


@contextlib.contextmanager
def signals_blocked(sigs: tuple[int, ...]):
    """Block `sigs` (`pthread_sigmask(SIG_BLOCK)`) for a short critical section that
    spawns no child; the previous mask is restored in `finally`, at which point a signal
    that arrived meanwhile is delivered to the (shielded) Python handler."""
    if not hasattr(signal, "pthread_sigmask"):
        yield
        return
    old = signal.pthread_sigmask(signal.SIG_BLOCK, sigs)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


def check(cond: object, msg: str) -> None:
    if not cond:
        raise GateError(msg)


def log(msg: str) -> None:
    print(f"[{GATE}] {msg}", flush=True)


# ---------------------------------------------------------------------------
# Pure helpers (unit-tested in test_unit.py)
# ---------------------------------------------------------------------------

TOKEN_RE = re.compile(r"^[a-z0-9]{6}\.[a-z0-9]{16}$")
_TOKEN_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"


def make_bootstrap_token(choice: Callable[[str], str] = secrets.choice) -> str:
    """A fresh `<id>.<secret>` bootstrap token (`[a-z0-9]{6}.[a-z0-9]{16}`)."""
    tid = "".join(choice(_TOKEN_ALPHABET) for _ in range(6))
    sec = "".join(choice(_TOKEN_ALPHABET) for _ in range(16))
    return f"{tid}.{sec}"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def server_argv(bin_dir: Path, data_dir: Path, api_port: int, metrics_port: int, token_file: Path) -> list[str]:
    return [
        str(bin_dir / "rustkube-server-single"), "server", "--single-node",
        "--data-dir", str(data_dir),
        "--bind-addr", f"127.0.0.1:{api_port}",
        "--metrics-bind-addr", f"127.0.0.1:{metrics_port}",
        "--node-name", CP_NODE,
        "--fake-runtime", "--no-proxy",
        "--bootstrap-token-file", str(token_file),
        "--wal-fdatasync", "--allow-volatile-wal",
    ]


def agent_argv(bin_dir: Path, data_dir: Path, bootstrap_kubeconfig: Path) -> list[str]:
    return [
        str(bin_dir / "rustkube"), "agent",
        "--bootstrap-kubeconfig", str(bootstrap_kubeconfig),
        "--node-name", WORKER_NODE,
        "--node-ip", "127.0.0.1",
        "--pod-cidr", WORKER_POD_CIDR,
        "--data-dir", str(data_dir),
        "--fake-runtime",
    ]


def condition(obj: dict, ctype: str) -> dict | None:
    for c in (obj.get("status") or {}).get("conditions") or []:
        if c.get("type") == ctype:
            return c
    return None


def has_taint(node: dict, key: str, effect: str = "NoSchedule") -> bool:
    return any(t.get("key") == key and t.get("effect") == effect for t in (node.get("spec") or {}).get("taints") or [])


def node_unschedulable(node: dict) -> bool:
    return bool((node.get("spec") or {}).get("unschedulable"))


def node_ready(node: dict) -> bool:
    c = condition(node, "Ready")
    return bool(c and c.get("status") == "True")


def pod_running(pod: dict) -> bool:
    return (pod.get("status") or {}).get("phase") == "Running"


def pod_running_ready(pod: dict) -> bool:
    if not pod_running(pod):
        return False
    c = condition(pod, "Ready")
    return bool(c and c.get("status") == "True")


def pod_node(pod: dict) -> str:
    return (pod.get("spec") or {}).get("nodeName") or ""


def live_pods(pods: list[dict]) -> list[dict]:
    """Pods not being deleted."""
    return [p for p in pods if not (p.get("metadata") or {}).get("deletionTimestamp")]


def pods_by_node(pods: list[dict]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for p in pods:
        out.setdefault(pod_node(p), []).append(p["metadata"]["name"])
    for names in out.values():
        names.sort()
    return out


def owner_kind(pod: dict) -> str:
    for ref in (pod.get("metadata") or {}).get("ownerReferences") or []:
        if ref.get("controller"):
            return ref.get("kind") or ""
    return ""


def pdb_status(pdb: dict) -> dict:
    st = pdb.get("status") or {}
    gen = (pdb.get("metadata") or {}).get("generation") or 0
    return {
        "observed": int(st.get("observedGeneration") or 0) == int(gen) and int(gen) > 0,
        "disruptionsAllowed": int(st.get("disruptionsAllowed") or 0),
        "currentHealthy": int(st.get("currentHealthy") or 0),
        "desiredHealthy": int(st.get("desiredHealthy") or 0),
        "expectedPods": int(st.get("expectedPods") or 0),
    }


def node_status_column(get_nodes_out: str, node: str) -> str:
    """STATUS cell of `node` in `kubectl get nodes` table output."""
    lines = [ln for ln in get_nodes_out.splitlines() if ln.strip()]
    if not lines:
        return ""
    header = lines[0].split()
    if "STATUS" not in header:
        return ""
    idx = header.index("STATUS")
    for ln in lines[1:]:
        cells = ln.split()
        if cells and cells[0] == node and len(cells) > idx:
            return cells[idx]
    return ""


_EVICTING_RE = re.compile(r"^evicting pod (\S+)/(\S+)$")
_EVICTED_RE = re.compile(r"^pod/(\S+) evicted$")
_RETRY_RE = re.compile(r'^error when evicting pods/"([^"]+)" -n "([^"]+)" \(will retry after \d+s\): (.*)$')
DS_WARNING = "ignoring DaemonSet-managed Pods"
LOCAL_STORAGE_WARNING = "deleting Pods with local storage"


def parse_drain_output(stdout: str, stderr: str) -> dict:
    """Structured view of `kubectl drain` stdout + stderr."""
    out: dict = {
        "evicting": [],  # "ns/name" in order
        "evicted": [],  # "name" in order
        "retries": [],  # (ns/name, message)
        "ignored_daemonset": [],  # "ns/name"
        "warnings": {},  # warning message -> ["ns/name", ...]
        "drained": [],  # node names
        "cordoned": [],
        "deleting": [],  # plain-DELETE fallback (must stay empty)
    }
    for raw in (stdout + "\n" + stderr).splitlines():
        line = raw.strip()
        if not line:
            continue
        if m := _EVICTING_RE.match(line):
            out["evicting"].append(f"{m.group(1)}/{m.group(2)}")
        elif m := _EVICTED_RE.match(line):
            out["evicted"].append(m.group(1))
        elif m := _RETRY_RE.match(line):
            out["retries"].append((f"{m.group(2)}/{m.group(1)}", m.group(3)))
        elif line.startswith("Warning: "):
            # `Warning: <msg>: ns/a, ns/b; <msg2>: ns/c` (kubectl joins the
            # per-filter warnings in map order).
            for part in line[len("Warning: "):].split("; "):
                msg, sep, pods = part.partition(": ")
                if sep:
                    out["warnings"].setdefault(msg, []).extend(x.strip() for x in pods.split(",") if x.strip())
            out["ignored_daemonset"] = list(out["warnings"].get(DS_WARNING, []))
        elif line.startswith("node/") and line.endswith(" drained"):
            out["drained"].append(line[len("node/"):-len(" drained")])
        elif line.startswith("node/") and line.endswith(" cordoned"):
            out["cordoned"].append(line[len("node/"):-len(" cordoned")].removesuffix(" already"))
        elif line.startswith("deleting pod "):
            out["deleting"].append(line[len("deleting pod "):])
    return out


def pdb_retry_counts_by_pod(retries: list[tuple[str, str]]) -> dict[str, int]:
    """Total PDB-violation 429 retry count per `"ns/name"` Pod."""
    counts: dict[str, int] = {}
    for pod_ref, msg in retries:
        if PDB_VIOLATION in msg:
            counts[pod_ref] = counts.get(pod_ref, 0) + 1
    return counts


def max_consecutive_pdb_retries_per_pod(retries: list[tuple[str, str]]) -> dict[str, int]:
    """Longest consecutive run of PDB-violation 429 retries for each `"ns/name"` Pod."""
    cur: dict[str, int] = {}
    best: dict[str, int] = {}
    for pod_ref, msg in retries:
        if PDB_VIOLATION in msg:
            n = cur.get(pod_ref, 0) + 1
            cur[pod_ref] = n
            if n > best.get(pod_ref, 0):
                best[pod_ref] = n
        else:
            cur[pod_ref] = 0
    return best


def has_same_pod_pdb_retry(retries: list[tuple[str, str]], min_attempts: int = 2) -> bool:
    """True once at least one Pod received `min_attempts` consecutive PDB-violation
    429 rejections (proving `kubectl drain` retried the same Pod, rather than merely
    collecting one initial 429 from two different Pods)."""
    return any(c >= min_attempts for c in max_consecutive_pdb_retries_per_pod(retries).values())


def check_drain_availability(pods: list[dict], original_uids: set[str], *, min_available: int = 1) -> dict:
    """Verify PDB minAvailable serialization invariant on a live Pod snapshot.
    Raises `InvariantError` immediately if both original Pods were evicted concurrently
    before a replacement became Ready or if fewer than `min_available` Pods are Ready."""
    live = live_pods(pods)
    ready = [p for p in live if pod_running_ready(p)]
    surviving_originals = [p for p in live if (p.get("metadata") or {}).get("uid") in original_uids]
    ready_originals = [p for p in surviving_originals if pod_running_ready(p)]
    replacements = [p for p in live if (p.get("metadata") or {}).get("uid") not in original_uids]
    ready_replacements = [p for p in replacements if pod_running_ready(p)]
    if len(surviving_originals) == 0 and len(ready_replacements) < min_available:
        raise InvariantError(
            "concurrent eviction violated PDB minAvailable=1: both original web Pods were evicted "
            f"before any replacement Pod became Ready (live={len(live)}, ready_replacements={len(ready_replacements)})"
        )
    if len(ready) < min_available:
        raise InvariantError(
            f"concurrent eviction violated PDB minAvailable={min_available}: only {len(ready)} Ready web Pod(s) "
            f"(surviving_originals={len(surviving_originals)}, ready_replacements={len(ready_replacements)})"
        )
    return {
        "live": live,
        "ready": ready,
        "surviving_originals": surviving_originals,
        "ready_originals": ready_originals,
        "replacements": replacements,
        "ready_replacements": ready_replacements,
    }


def verify_drain_output(parsed: dict, original_web: dict[str, str], worker_ds_name: str,
                        worker_node: str = WORKER_NODE, extra_evicted: Iterable[str] = ()) -> int:
    """Validate parsed `kubectl drain --ignore-daemonsets --delete-emptydir-data` output.

    Note on warnings (real pinned `kubectl v1.37.3`, `pkg/drain/filters.go`):
    `unreplicatedFilter` overwrites `localStorageFilter`'s warning for ReplicaSet-owned
    Pods, so real `kubectl v1.37.3` emits ONLY the DaemonSet warning here (and does NOT
    emit `deleting Pods with local storage` for ReplicaSet-owned `web` Pods). The emptyDir
    behavior is proved by `test_drain_refuses_without_flags` (refusal without the flag) plus
    the eviction checks below (eviction succeeds with `--delete-emptydir-data`).
    """
    check(parsed["drained"] == [worker_node], f"no `node/{worker_node} drained`: {parsed['drained']!r}")
    check(not parsed["deleting"], f"drain fell back to DELETE instead of eviction: {parsed['deleting']}")
    names = sorted({*original_web, *extra_evicted})
    want = sorted(f"{NS}/{n}" for n in names)
    mine = sorted({x for x in parsed["evicting"] if x.startswith(f"{NS}/")})
    check(mine == want, f"evicting {parsed['evicting']} != {want}")
    check(sorted(set(parsed["evicted"])) == names,
          f"evicted {parsed['evicted']} != {names}")
    ds_ref = f"{NS}/{worker_ds_name}"
    check(ds_ref in parsed["ignored_daemonset"],
          f"DaemonSet Pod {ds_ref} not reported as ignored: {parsed['ignored_daemonset']}")
    check(ds_ref not in parsed["evicting"], f"DaemonSet Pod {ds_ref} was evicted")
    check(has_same_pod_pdb_retry(parsed["retries"], min_attempts=2),
          f"expected >= 2 consecutive PDB 429 retries for the same Pod, saw {parsed['retries']}")
    return sum(pdb_retry_counts_by_pod(parsed["retries"]).values())


_SECRET_FLAG_RE = re.compile(r"(--(?:token|bootstrap-token|password)(?:=|\s+))(\S+)")
_BEARER_RE = re.compile(r"(Authorization:\s*Bearer\s+)(\S+)", re.IGNORECASE)
_YAML_TOKEN_RE = re.compile(r"(\b(?:token|password|client-key-data):\s*)(\S+)")


def redact_secrets(text: str, secrets_to_mask: Iterable[str] = ()) -> str:
    """Redact any known secrets and credential flags/headers from logs or error text."""
    out = text
    for sec in secrets_to_mask:
        if sec:
            out = out.replace(sec, "[REDACTED]")
    out = _SECRET_FLAG_RE.sub(r"\1[REDACTED]", out)
    out = _BEARER_RE.sub(r"\1[REDACTED]", out)
    out = _YAML_TOKEN_RE.sub(r"\1[REDACTED]", out)
    return out


def redact_argv(args: Iterable[str], secrets_to_mask: Iterable[str] = ()) -> list[str]:
    """Redact secret values from a subprocess argument list before logging."""
    out: list[str] = []
    mask_next = False
    for a in args:
        if mask_next:
            out.append("[REDACTED]")
            mask_next = False
            continue
        if a in ("--token", "--bootstrap-token", "--password"):
            out.append(a)
            mask_next = True
            continue
        out.append(redact_secrets(a, secrets_to_mask))
    return out


def open_exclusive_private(path: Path, mode: str = "wb", perm: int = 0o600):
    """Create a new private file with `O_CREAT|O_EXCL|O_NOFOLLOW` and `perm` (default 0600).
    Refuses any pre-existing file or symlink."""
    if path.is_symlink():
        raise GateError(f"refusing symlink path: {path}")
    try:
        fd = os.open(path, _EXCLUSIVE_FLAGS, perm)
    except FileExistsError as e:
        raise GateError(f"refusing pre-existing path: {path}") from e
    except OSError as e:
        raise GateError(f"cannot exclusively create {path}: {e}") from e
    try:
        os.fchmod(fd, perm)
        return os.fdopen(fd, mode)
    except BaseException:
        os.close(fd)
        raise


def read_text_nofollow(path: Path) -> str:
    """Read a UTF-8 text file with `O_NOFOLLOW` (refuses symlinks)."""
    if path.is_symlink():
        raise GateError(f"refusing symlink path: {path}")
    fd = os.open(path, _READ_NOFOLLOW_FLAGS)
    try:
        f = os.fdopen(fd, "r", encoding="utf-8", errors="replace")
    except BaseException:
        os.close(fd)
        raise
    with f:
        return f.read()


def _write_all(fd: int, data: bytes) -> None:
    """`os.write` until every byte is written (short writes are retried)."""
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if n <= 0:
            raise OSError(f"short write ({n}) on fd {fd}")
        view = view[n:]


def _check_entry_name(name: str) -> None:
    if not name or name in (".", "..") or "/" in name or "\x00" in name:
        raise GateError(f"invalid directory entry name: {name!r}")


def check_trusted_dir_stat(st: os.stat_result, where: str) -> None:
    """A directory is trusted against untrusted replacement of its entries iff it is
    owned by the current uid or root AND it is not group/world-writable unless it has
    the sticky bit (`/tmp`-style: other users cannot rename or unlink our entries)."""
    if not stat.S_ISDIR(st.st_mode):
        raise GateError(f"untrusted path {where}: not a directory")
    uid = os.getuid()
    if st.st_uid not in (uid, 0):
        raise GateError(f"untrusted directory {where}: owned by uid {st.st_uid} (need uid {uid} or root), "
                        "so another user could rename or replace its entries")
    mode = stat.S_IMODE(st.st_mode)
    if mode & (stat.S_IWGRP | stat.S_IWOTH) and not mode & stat.S_ISVTX:
        raise GateError(f"untrusted directory {where}: mode {mode:04o} is group/world-writable without the "
                        "sticky bit, so another user could rename or replace its entries")


class SecureDir:
    """A directory pinned by an `O_DIRECTORY|O_NOFOLLOW` FD plus its `(st_dev, st_ino)`.

    `open_trusted()` walks the path from `/` one component at a time with
    `O_NOFOLLOW` (`openat`), validating every directory on the way with
    `check_trusted_dir_stat`, so no ancestor can be swapped by another user.
    Every credential write, kubectl staging, log, summary and the final cleanup
    then goes through the pinned FD (`dir_fd=`), never by re-resolving the
    pathname; `verify()` re-resolves the pathname right before any child process
    is handed it and requires the same `(st_dev, st_ino)`."""

    def __init__(self, fd: int, path: Path, ident: tuple[int, int], *,
                 parent: "SecureDir | None" = None, name: str = "") -> None:
        self.fd: int | None = fd
        self.path = path
        self.ident = ident
        self.parent = parent
        self.name = name

    def __repr__(self) -> str:
        return f"SecureDir({str(self.path)!r}, dev={self.ident[0]}, ino={self.ident[1]})"

    def __del__(self) -> None:  # safety net; main() closes explicitly
        try:
            self.close()
        except Exception:  # noqa: BLE001
            pass

    def close(self) -> None:
        fd, self.fd = self.fd, None
        if fd is not None:
            os.close(fd)

    def _fd(self) -> int:
        if self.fd is None:
            raise GateError(f"pinned directory {self.path} is already closed")
        return self.fd

    @classmethod
    def open_trusted(cls, path: str | Path, *, create: bool = False, mode: int = 0o700) -> "SecureDir":
        raw = Path(path)
        if raw.is_symlink():
            raise GateError(f"refusing symlink directory: {raw}")
        absolute = Path(os.path.realpath(os.path.abspath(raw)))
        fd = os.open("/", _DIR_NOFOLLOW_FLAGS)
        try:
            check_trusted_dir_stat(os.fstat(fd), "/")
            cur = Path("/")
            for name in absolute.parts[1:]:
                cur = cur / name
                try:
                    nfd = os.open(name, _DIR_NOFOLLOW_FLAGS, dir_fd=fd)
                except FileNotFoundError:
                    if not create:
                        raise GateError(f"directory does not exist: {cur}") from None
                    try:
                        os.mkdir(name, mode, dir_fd=fd)
                    except FileExistsError:
                        pass
                    try:
                        nfd = os.open(name, _DIR_NOFOLLOW_FLAGS, dir_fd=fd)
                    except OSError as e:
                        raise GateError(f"cannot open created directory {cur} without following symlinks: {e}") from e
                except OSError as e:
                    raise GateError(f"cannot open directory component {cur} without following symlinks: {e}") from e
                os.close(fd)
                fd = nfd
                check_trusted_dir_stat(os.fstat(fd), str(cur))
            st = os.fstat(fd)
            return cls(fd, absolute, (st.st_dev, st.st_ino))
        except BaseException:
            os.close(fd)
            raise

    def verify(self) -> None:
        """Re-resolve the pathname (final component not followed) and require the pinned
        `(st_dev, st_ino)`: detects any post-setup rename / replacement / symlink swap."""
        fst = os.fstat(self._fd())
        try:
            st = os.stat(self.path, follow_symlinks=False)
        except OSError as e:
            raise GateError(f"pinned directory {self.path} no longer resolves: {e}") from e
        if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != self.ident or \
                (fst.st_dev, fst.st_ino) != self.ident:
            raise GateError(f"pinned directory {self.path} was replaced after setup "
                            f"(now dev={st.st_dev} ino={st.st_ino}, pinned dev={self.ident[0]} ino={self.ident[1]})")

    def mkdir_private(self, name: str) -> "SecureDir":
        """Create a fresh private 0700 subdirectory (refusing any pre-existing entry) and pin it."""
        _check_entry_name(name)
        os.mkdir(name, 0o700, dir_fd=self._fd())
        fd = os.open(name, _DIR_NOFOLLOW_FLAGS, dir_fd=self._fd())
        try:
            os.fchmod(fd, 0o700)
            st = os.fstat(fd)
            if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
                raise GateError(f"per-run dir {self.path / name} is not a private 0700 directory")
            return SecureDir(fd, self.path / name, (st.st_dev, st.st_ino), parent=self, name=name)
        except BaseException:
            os.close(fd)
            raise

    def mkdtemp_private(self, prefix: str) -> "SecureDir":
        for _ in range(64):
            try:
                return self.mkdir_private(f"{prefix}{secrets.token_hex(6)}")
            except FileExistsError:
                continue
        raise GateError(f"could not allocate a private directory in {self.path}")

    def open_new(self, name: str, mode: str = "wb", perm: int = 0o600):
        """Exclusively create `name` (`O_CREAT|O_EXCL|O_NOFOLLOW`) relative to the pinned FD."""
        _check_entry_name(name)
        try:
            fd = os.open(name, _EXCLUSIVE_FLAGS, perm, dir_fd=self._fd())
        except FileExistsError as e:
            raise GateError(f"refusing pre-existing path: {self.path / name}") from e
        except OSError as e:
            raise GateError(f"cannot exclusively create {self.path / name}: {e}") from e
        try:
            os.fchmod(fd, perm)
            if "b" in mode:
                return os.fdopen(fd, mode)
            return os.fdopen(fd, mode, encoding="utf-8")
        except BaseException:
            os.close(fd)
            raise

    def write_new(self, name: str, data: bytes, perm: int = 0o600) -> None:
        with self.open_new(name, "wb", perm) as f:
            _write_all(f.fileno(), data)
            os.fsync(f.fileno())

    def read_text(self, name: str) -> str:
        _check_entry_name(name)
        fd = os.open(name, _READ_NOFOLLOW_FLAGS, dir_fd=self._fd())
        try:
            f = os.fdopen(fd, "r", encoding="utf-8", errors="replace")
        except BaseException:
            os.close(fd)
            raise
        with f:
            return f.read()

    def entry_identity(self, name: str) -> tuple[int, int]:
        _check_entry_name(name)
        st = os.stat(name, dir_fd=self._fd(), follow_symlinks=False)
        return st.st_dev, st.st_ino

    def write_atomic(self, name: str, text: str) -> None:
        """Atomically (re)write `name` inside the pinned dir: exclusive 0600 temp +
        full-write loop + fsync + `os.replace` (both via the pinned FD)."""
        _check_entry_name(name)
        fd_dir = self._fd()
        try:
            st = os.stat(name, dir_fd=fd_dir, follow_symlinks=False)
        except FileNotFoundError:
            st = None
        if st is not None and not stat.S_ISREG(st.st_mode):
            raise GateError(f"refusing to replace non-regular file {self.path / name}")
        tmp = None
        try:
            for _ in range(16):
                cand = f".{name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
                try:
                    fd = os.open(cand, _EXCLUSIVE_FLAGS, 0o600, dir_fd=fd_dir)
                except FileExistsError:
                    continue
                tmp = cand
                try:
                    os.fchmod(fd, 0o600)
                    _write_all(fd, text.encode("utf-8"))
                    os.fsync(fd)
                finally:
                    os.close(fd)
                break
            else:
                raise GateError(f"could not allocate exclusive temp file in {self.path}")
            os.replace(tmp, name, src_dir_fd=fd_dir, dst_dir_fd=fd_dir)
            tmp = None
        finally:
            if tmp is not None:
                try:
                    os.unlink(tmp, dir_fd=fd_dir)
                except OSError:
                    pass

    def remove_tree(self) -> None:
        """Remove this directory via its parent's pinned FD, refusing if the entry at
        `name` is no longer the pinned `(st_dev, st_ino)` (post-setup swap)."""
        parent = self.parent
        if parent is None or not self.name:
            raise GateError(f"refusing to remove unparented directory {self.path}")
        try:
            got = parent.entry_identity(self.name)
        except OSError as e:
            raise GateError(f"cannot stat {self.path} for cleanup: {e}") from e
        if got != self.ident:
            raise GateError(f"refusing to remove {self.path}: it was replaced after setup "
                            f"(now dev={got[0]} ino={got[1]}, pinned dev={self.ident[0]} ino={self.ident[1]})")
        # Keep our FD open until removal succeeded: a failed cleanup retains the pinned
        # directory (and its FD) for summary.json.
        shutil.rmtree(self.name, dir_fd=parent._fd())
        self.close()


def as_secure_dir(work: "SecureDir | Path | str") -> SecureDir:
    return work if isinstance(work, SecureDir) else SecureDir.open_trusted(work)


def create_run_dir(base_work_dir: str | None) -> tuple[SecureDir, str]:
    """Create a fresh private 0700 per-run directory and return `(run_dir, run_id)`.

    The base (`--work-dir`, created if missing, or the system temp dir) and every
    ancestor must be trusted (`check_trusted_dir_stat`); the per-run dir is pinned
    by FD + `(st_dev, st_ino)` and its `parent` keeps the base pinned for cleanup."""
    run_id = f"run-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(6)}"
    if base_work_dir:
        base = Path(base_work_dir)
        if base.is_symlink():
            raise GateError(f"refusing symlink --work-dir: {base}")
        base_dir = SecureDir.open_trusted(base, create=True)
        prefix = f"{run_id}-"
    else:
        base_dir = SecureDir.open_trusted(tempfile.gettempdir())
        prefix = f"rk-drain-cordon-{run_id}-"
    try:
        return base_dir.mkdtemp_private(prefix), run_id
    except BaseException:
        base_dir.close()
        raise


def validate_report_out_path(dest: Path) -> None:
    """Reject symlink or directory destinations for `--report-out`."""
    if dest.is_symlink():
        raise GateError(f"refusing symlink --report-out destination: {dest}")
    if dest.exists() and dest.is_dir():
        raise GateError(f"--report-out destination is a directory: {dest}")


class StagedReport:
    """`--report-out` publication in two steps so it can happen exactly once, last.

    Construction writes `text` into a hidden unique exclusive 0600 temp file
    (`O_CREAT|O_EXCL|O_NOFOLLOW`) next to the destination with a full-write loop +
    `fsync`; nothing is visible at `dest` yet. `commit()` is the single publication:
    one `os.replace()` onto `dest` (via the pinned parent FD). `discard()` unlinks the
    temp file. A `may_commit` callback lets the caller veto the publication at the
    last moment (e.g. a signal arrived, so the staged verdict is stale): SIGINT /
    SIGTERM / SIGHUP are blocked with `pthread_sigmask` across the first check, the
    destination `stat`, a second check immediately before `os.replace()`, and the
    `os.replace()` itself, so a signal arriving anywhere before the rename is still
    pending (`sigpending()`) at the final check and vetoes the publication."""

    def __init__(self, dest: Path, text: str) -> None:
        validate_report_out_path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        self.dest = dest
        self.text = text
        self.committed = False
        self._tmp: str | None = None
        self._dir_fd: int | None = os.open(dest.parent, os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
        try:
            for _ in range(16):
                cand = f".{dest.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
                try:
                    fd = os.open(cand, _EXCLUSIVE_FLAGS, 0o600, dir_fd=self._dir_fd)
                except FileExistsError:
                    continue
                self._tmp = cand
                try:
                    os.fchmod(fd, 0o600)
                    _write_all(fd, text.encode("utf-8"))
                    os.fsync(fd)
                finally:
                    os.close(fd)
                break
            else:
                raise GateError(f"could not allocate exclusive temp file in {dest.parent}")
        except BaseException:
            self.discard()
            raise

    def commit(self, may_commit: Callable[[], bool] | None = None) -> bool:
        if self._tmp is None or self._dir_fd is None:
            raise GateError(f"--report-out {self.dest} has no staged content")
        try:
            with signals_blocked(SignalShield.SIGNALS):
                if may_commit is not None and not may_commit():
                    self.discard()
                    return False
                try:
                    st = os.stat(self.dest.name, dir_fd=self._dir_fd, follow_symlinks=False)
                except FileNotFoundError:
                    st = None
                if st is not None and (stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                    raise GateError(f"refusing symlink/directory --report-out destination: {self.dest}")
                # Final check, still with the signals blocked, immediately before the rename.
                if may_commit is not None and not may_commit():
                    self.discard()
                    return False
                os.replace(self._tmp, self.dest.name, src_dir_fd=self._dir_fd, dst_dir_fd=self._dir_fd)
                self._tmp = None
                self.committed = True
            try:
                os.fsync(self._dir_fd)
            except OSError:
                pass
            return True
        finally:
            self.discard()

    def discard(self) -> None:
        if self._tmp is not None and self._dir_fd is not None:
            try:
                os.unlink(self._tmp, dir_fd=self._dir_fd)
            except OSError:
                pass
        self._tmp = None
        fd, self._dir_fd = self._dir_fd, None
        if fd is not None:
            os.close(fd)


def stage_report(dest: Path, text: str) -> StagedReport:
    return StagedReport(dest, text)


def write_report_atomic(dest: Path, text: str) -> None:
    """Atomically write `text` to `dest` via an exclusive 0600 temp file
    (`O_CREAT|O_EXCL|O_NOFOLLOW`) + full-write loop + fsync + `os.replace()`,
    refusing symlink destinations."""
    stage_report(dest, text).commit()


def render_bootstrap_kubeconfig(server_url: str, ca_b64: str, token: str) -> str:
    """Render a minimal kubeconfig YAML document with embedded CA + bootstrap token."""
    ca_clean = "".join(ca_b64.split())
    check(bool(ca_clean), "empty certificate-authority-data")
    try:
        base64.b64decode(ca_clean, validate=True)
    except Exception as e:
        raise GateError(f"invalid certificate-authority-data base64: {e}") from None
    check(bool(TOKEN_RE.match(token)), "invalid bootstrap token format")
    check("\n" not in server_url and "\r" not in server_url, f"invalid server URL: {server_url!r}")
    return (
        "apiVersion: v1\n"
        "kind: Config\n"
        "clusters:\n"
        "- name: rustkube\n"
        "  cluster:\n"
        f"    server: {server_url}\n"
        f"    certificate-authority-data: {ca_clean}\n"
        "contexts:\n"
        "- name: bootstrap\n"
        "  context:\n"
        "    cluster: rustkube\n"
        "    user: tls-bootstrap\n"
        "current-context: bootstrap\n"
        "users:\n"
        "- name: tls-bootstrap\n"
        "  user:\n"
        f"    token: {token}\n"
    )


def write_bootstrap_kubeconfig(path: Path, server_url: str, ca_b64: str, token: str) -> None:
    """Write the worker bootstrap kubeconfig directly in Python via a private 0600
    exclusive file (`O_CREAT|O_EXCL|O_NOFOLLOW`), keeping the token off every argv."""
    content = render_bootstrap_kubeconfig(server_url, ca_b64, token)
    with open_exclusive_private(path, "w", 0o600) as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())


_RESP_RE = re.compile(r'"Response" verb="POST" url="([^"]+)" status="([^"]+)"')
_RESP_LEGACY_RE = re.compile(r"POST (\S+) (\d{3} [A-Za-z ]+?) in \d+ milliseconds")


def eviction_response_status(verbose_stderr: str, ns: str, name: str) -> str:
    """HTTP status kubectl `-v=6` logged for `POST .../pods/<name>/eviction`
    (structured `"Response" verb= url= status=` or the legacy one-line form)."""
    suffix = f"/api/v1/namespaces/{ns}/pods/{name}/eviction"
    for rx in (_RESP_RE, _RESP_LEGACY_RE):
        for m in rx.finditer(verbose_stderr):
            if m.group(1).split("?", 1)[0].endswith(suffix):
                return m.group(2).strip()
    return ""


def eviction_body(ns: str, name: str) -> dict:
    return {"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": name, "namespace": ns}}


def discovery_has_eviction(core_v1: dict) -> bool:
    for r in core_v1.get("resources") or []:
        if (r.get("name") == "pods/eviction" and r.get("group") == "policy"
                and r.get("version") == "v1" and r.get("kind") == "Eviction"):
            return True
    return False


def parse_watch_stream(text: str) -> list[dict]:
    """Watch events from `kubectl get --watch --output-watch-events -o json` output
    (a stream of concatenated `{"type": ..., "object": {...}}` JSON documents). A
    trailing partially-written document is ignored."""
    dec = json.JSONDecoder()
    out: list[dict] = []
    i, n = 0, len(text)
    while True:
        while i < n and text[i].isspace():
            i += 1
        if i >= n:
            break
        try:
            obj, end = dec.raw_decode(text, i)
        except json.JSONDecodeError:
            break
        if isinstance(obj, dict) and isinstance(obj.get("type"), str) and isinstance(obj.get("object"), dict):
            out.append(obj)
        i = end
    return out


def check_graceful_termination(events: list[dict], uid: str, grace_s: int) -> dict:
    """Verify, from the watch event stream of the positive-grace victim, that the
    ORIGINAL `uid` entered `Terminating` (a non-DELETED event carrying
    `deletionTimestamp`) whose `deletionGracePeriodSeconds` equals the Pod's
    positive `terminationGracePeriodSeconds`, BEFORE it was removed (DELETED).

    Raises `GateError` for: no events for `uid`; an immediate deletion (DELETED with
    no earlier terminating state); a terminating state whose grace period is not
    `grace_s` (positive grace ignored); or a uid that was never removed."""
    check(grace_s > 0, f"graceful-termination victim needs a positive grace period, got {grace_s}")
    mine = [e for e in events if ((e.get("object") or {}).get("metadata") or {}).get("uid") == uid]
    check(bool(mine), f"watch never observed the graceful-termination victim uid {uid}")
    first_terminating: dict | None = None
    deleted = False
    for ev in mine:
        obj = ev.get("object") or {}
        md = obj.get("metadata") or {}
        if ev.get("type") == "DELETED":
            if first_terminating is None:
                raise GateError(
                    f"graceful-termination victim uid {uid} was deleted immediately: DELETED without ever being "
                    "observed Terminating (deletionTimestamp set while still present)"
                )
            deleted = True
            break
        if md.get("deletionTimestamp") and first_terminating is None:
            first_terminating = obj
    check(first_terminating is not None, f"graceful-termination victim uid {uid} never entered Terminating")
    md = (first_terminating or {}).get("metadata") or {}
    dgps = md.get("deletionGracePeriodSeconds")
    check(isinstance(dgps, int) and dgps == grace_s,
          f"graceful-termination victim uid {uid} entered Terminating with deletionGracePeriodSeconds={dgps!r}, "
          f"expected the Pod's terminationGracePeriodSeconds={grace_s} (positive grace period ignored)")
    check(deleted, f"graceful-termination victim uid {uid} was never removed (no DELETED event)")
    return {"deletionTimestamp": md.get("deletionTimestamp"), "deletionGracePeriodSeconds": dgps}


# ---------------------------------------------------------------------------
# kubectl skew slots
# ---------------------------------------------------------------------------


def skew_slot_spec(slot: str, versions: dict | None = None) -> dict:
    """versions.json `kubectl[slot]`, validated: the slot is one of the configured
    skew slots and pins a `v<slot>.x` build."""
    if slot not in SLOT_ROLES:
        raise GateError(f"unknown kubectl skew slot {slot!r}; configured slots: "
                        + ", ".join(f"{r}={s}" for r, s in SKEW_SLOTS.items()))
    if versions is None:
        versions = _skew_install().load_versions()
    spec = (versions.get("kubectl") or {}).get(slot)
    check(isinstance(spec, dict), f"versions.json has no kubectl[{slot!r}] pin (missing skew slot {SLOT_ROLES[slot]})")
    ver = spec.get("version")
    check(isinstance(ver, str) and ver.startswith(f"v{slot}."),
          f"versions.json kubectl[{slot!r}] version {ver!r} is not a v{slot}.x build")
    return spec


def pinned_kubectl_version(slot: str, versions: dict | None = None) -> str:
    return str(skew_slot_spec(slot, versions)["version"])


def parse_slot_selection(slots_arg: str | None, slot_list: list[str] | None) -> list[str]:
    """`--slot X` (repeatable) wins over `--slots a,b|all`; result in canonical skew order."""
    if slot_list:
        raw = list(slot_list)
    elif slots_arg is None or slots_arg.strip() == "all":
        raw = list(SKEW_SLOTS.values())
    else:
        raw = [x.strip() for x in slots_arg.split(",") if x.strip()]
    check(bool(raw), "no kubectl skew slot selected")
    for s in raw:
        if s not in SLOT_ROLES:
            raise GateError(f"unknown kubectl skew slot {s!r}; configured slots: "
                            + ", ".join(f"{r}={v}" for r, v in SKEW_SLOTS.items()))
    check(len(set(raw)) == len(raw), f"duplicate kubectl skew slot in {raw}")
    return [s for s in SKEW_SLOTS.values() if s in raw]


_SLOT_OVERRIDE_RE = re.compile(r"^(\d+\.\d+)=(.+)$")


def parse_kubectl_overrides(values: list[str], slots: list[str]) -> dict[str, str]:
    """`--kubectl SLOT=PATH` (repeatable), or a bare `--kubectl PATH` when exactly one slot runs."""
    out: dict[str, str] = {}
    for v in values:
        m = _SLOT_OVERRIDE_RE.match(v)
        if m and m.group(1) in SLOT_ROLES:
            slot, path = m.group(1), m.group(2)
        else:
            check(len(slots) == 1, f"bare --kubectl {v!r} is ambiguous with {len(slots)} skew slots; use SLOT=PATH")
            slot, path = slots[0], v
        check(slot in slots, f"--kubectl override for skew slot {slot} which is not selected ({slots})")
        check(slot not in out, f"duplicate --kubectl override for skew slot {slot}")
        out[slot] = path
    return out


def gate_signoff(slot_results: list[dict], versions: dict | None = None) -> tuple[bool, list[str]]:
    """Full gate sign-off: EVERY configured skew slot ran exactly once, PASSed, and its
    observed client `gitVersion` equals that slot's own pinned version."""
    blockers: list[str] = []
    for role, slot in SKEW_SLOTS.items():
        rs = [r for r in slot_results if r.get("slot") == slot]
        if not rs:
            blockers.append(f"missing skew slot {slot} ({role})")
            continue
        if len(rs) > 1:
            blockers.append(f"skew slot {slot} ({role}) ran {len(rs)} times")
            continue
        r = rs[0]
        try:
            want = pinned_kubectl_version(slot, versions)
        except GateError as e:
            blockers.append(str(e))
            continue
        if r.get("status") != "PASS":
            blockers.append(f"skew slot {slot} ({role}) status {r.get('status')!r}")
        if r.get("kubectl") != want:
            blockers.append(f"skew slot {slot} ({role}) pinned kubectl {r.get('kubectl')!r} != versions.json {want!r}")
        if r.get("client_version") != want:
            blockers.append(f"skew slot {slot} ({role}) client version {r.get('client_version')!r} != pinned {want!r}")
    extra = sorted({str(r.get("slot")) for r in slot_results} - set(SKEW_SLOTS.values()))
    if extra:
        blockers.append(f"unknown skew slot(s) {extra}")
    return not blockers, blockers


# ---------------------------------------------------------------------------
# Manifests
# ---------------------------------------------------------------------------


def _container(name: str = "main") -> dict:
    return {"name": name, "image": IMAGE}


def namespace_doc() -> dict:
    return {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}}


def pinned_pod_doc(name: str, node: str) -> dict:
    return {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name, "namespace": NS, "labels": {"app": "pinned"}},
        "spec": {"nodeSelector": {HOSTNAME_LABEL: node}, "containers": [_container()],
                 "terminationGracePeriodSeconds": 0},
    }


def deployment_doc(name: str, replicas: int, *, emptydir: bool = False,
                   readiness_gate: str | None = None, grace_period: int = 0) -> dict:
    spec: dict = {"containers": [_container()], "terminationGracePeriodSeconds": grace_period}
    if emptydir:
        spec["volumes"] = [{"name": "scratch", "emptyDir": {}}]
        spec["containers"][0]["volumeMounts"] = [{"name": "scratch", "mountPath": "/scratch"}]
    if readiness_gate:
        spec["readinessGates"] = [{"conditionType": readiness_gate}]
    return {
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": name, "namespace": NS},
        "spec": {
            "replicas": replicas,
            "selector": {"matchLabels": {"app": name}},
            "template": {"metadata": {"labels": {"app": name}}, "spec": spec},
        },
    }


def daemonset_doc(name: str) -> dict:
    return {
        "apiVersion": "apps/v1", "kind": "DaemonSet",
        "metadata": {"name": name, "namespace": NS},
        "spec": {
            "selector": {"matchLabels": {"app": name}},
            "template": {"metadata": {"labels": {"app": name}},
                         "spec": {"containers": [_container()], "terminationGracePeriodSeconds": 0}},
        },
    }


def pdb_doc(name: str, app: str, min_available: int) -> dict:
    return {
        "apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
        "metadata": {"name": name, "namespace": NS},
        "spec": {"minAvailable": min_available, "selector": {"matchLabels": {"app": app}}},
    }


# ---------------------------------------------------------------------------
# Process + kubectl plumbing
# ---------------------------------------------------------------------------


class Proc:
    """A child in its own session (process group), streaming stdout/stderr through an
    in-memory secret redactor into a private exclusive 0600 log file so credentials
    never hit disk unredacted."""

    _MAX_LINE_BYTES: int = 65536
    _MAX_TAIL_CARRY: int = 512

    def __init__(self, name: str, argv: list[str], log_path: Path, env: dict[str, str],
                 secrets_to_mask: Iterable[str] = (), *, log_dir: SecureDir | None = None) -> None:
        self.name = name
        self.argv = argv
        self.log_path = log_path
        self._log_dir = log_dir
        self._secrets: list[str] = (
            secrets_to_mask if isinstance(secrets_to_mask, list) else list(secrets_to_mask)
        )
        self._log_lock = threading.Lock()
        self._log_closed = False
        if log_dir is not None:
            self._log = log_dir.open_new(log_path.name, "wb", 0o600)  # noqa: SIM115 - closed in stop()
        else:
            self._log = open_exclusive_private(log_path, "wb", 0o600)  # noqa: SIM115 - closed in stop()
        try:
            self.p = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=env,
                start_new_session=True,
            )
        except BaseException:
            self._close_log()
            raise
        self._reader = threading.Thread(
            target=self._pump_output,
            name=f"proc-log-{name}",
            daemon=True,
        )
        try:
            self._reader.start()
        except BaseException:
            self.stop()
            raise

    def _close_log(self) -> None:
        with self._log_lock:
            if not self._log_closed:
                self._log_closed = True
                try:
                    self._log.close()
                except OSError:
                    pass

    def _write_raw(self, text: str) -> None:
        if not text:
            return
        data = text.encode("utf-8", errors="replace")
        with self._log_lock:
            if not self._log_closed:
                try:
                    self._log.write(data)
                    self._log.flush()
                except OSError:
                    pass

    def _write_redacted(self, text: str) -> None:
        if not text:
            return
        self._write_raw(redact_secrets(text, tuple(self._secrets)))

    def _pump_output(self) -> None:
        pipe = self.p.stdout
        if pipe is None:
            return
        carry = ""
        try:
            while True:
                raw = pipe.readline(self._MAX_LINE_BYTES)
                if not raw:
                    break
                chunk = carry + raw.decode("utf-8", errors="replace")
                carry = ""
                if chunk.endswith("\n"):
                    self._write_redacted(chunk)
                elif len(chunk) > self._MAX_TAIL_CARRY:
                    safe = redact_secrets(chunk, tuple(self._secrets))
                    if len(safe) > self._MAX_TAIL_CARRY:
                        self._write_raw(safe[: -self._MAX_TAIL_CARRY])
                        carry = safe[-self._MAX_TAIL_CARRY :]
                    else:
                        carry = safe
                else:
                    carry = chunk
            if carry:
                self._write_redacted(carry)
        finally:
            try:
                pipe.close()
            except OSError:
                pass

    def alive(self) -> bool:
        return self.p.poll() is None

    def tail(self, n: int = 40) -> str:
        if not self.alive() and self._reader.is_alive():
            self._reader.join(timeout=2.0)
        try:
            if self._log_dir is not None:
                text = self._log_dir.read_text(self.log_path.name)
            else:
                text = read_text_nofollow(self.log_path)
            return "\n".join(text.splitlines()[-n:])
        except (OSError, GateError):
            return ""

    def stop(self, grace: float = 15.0) -> int | None:
        try:
            if self.p.poll() is None:
                try:
                    os.killpg(self.p.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    self.p.wait(timeout=grace)
                except subprocess.TimeoutExpired:
                    pass
            try:
                os.killpg(self.p.pid, signal.SIGKILL)  # stragglers in the group
            except (ProcessLookupError, PermissionError):
                pass
            try:
                self.p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            if self._reader.is_alive():
                self._reader.join(timeout=5.0)
            return self.p.poll()
        finally:
            self._close_log()


class Kubectl:
    def __init__(self, binary: Path, kubeconfig: Path, home: Path,
                 secrets_to_mask: Iterable[str] = (), *, guard: Callable[[], None] | None = None) -> None:
        binary_path = Path(binary)
        check(binary_path.is_absolute(), f"kubectl binary path must be absolute: {binary!r}")
        self.binary = binary_path
        # Called before EVERY argv is built for execution: re-checks that the pinned
        # work dir and the staged, hash-verified kubectl were not swapped since setup.
        self.guard = guard
        self.kubeconfig = kubeconfig
        self.secrets: list[str] = secrets_to_mask if isinstance(secrets_to_mask, list) else list(secrets_to_mask)
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "KUBECONFIG": str(kubeconfig),
                    "LANG": "C", "LC_ALL": "C"}

    def argv(self, *args: str) -> list[str]:
        if self.guard is not None:
            self.guard()
        return [str(self.binary), f"--kubeconfig={self.kubeconfig}", *args]

    def run(self, *args: str, stdin: str | None = None, timeout: float = 60) -> subprocess.CompletedProcess[str]:
        return subprocess.run(self.argv(*args), input=stdin, capture_output=True, text=True, env=self.env,
                              timeout=timeout, check=False)

    def ok(self, *args: str, stdin: str | None = None, timeout: float = 60) -> str:
        r = self.run(*args, stdin=stdin, timeout=timeout)
        if r.returncode != 0:
            safe_args = " ".join(redact_argv(args, self.secrets))
            safe_err = redact_secrets(r.stderr.strip()[-2000:], self.secrets)
            raise GateError(f"kubectl {safe_args} failed rc={r.returncode}: {safe_err}")
        return r.stdout

    def json(self, *args: str) -> dict:
        return json.loads(self.ok(*args, "-o", "json"))

    def apply(self, doc: dict) -> None:
        self.ok("apply", "-f", "-", stdin=json.dumps(doc))

    def node(self, name: str) -> dict:
        return self.json("get", "node", name)

    def pods(self, selector: str) -> list[dict]:
        return self.json("get", "pods", "-n", NS, "-l", selector)["items"]


def wait_until(desc: str, fn: Callable[[], T | None], timeout: float = WAIT_S, interval: float = 0.5) -> T:
    deadline = time.monotonic() + timeout
    last: object = None
    while True:
        try:
            v = fn()
        except InvariantError:
            raise
        except GateError as e:
            v, last = None, e
        if v:
            return v
        if time.monotonic() >= deadline:
            raise GateError(f"timed out after {timeout:.0f}s waiting for {desc} (last: {last})")
        time.sleep(interval)


def consistently(desc: str, fn: Callable[[], bool], duration: float, interval: float = 0.5) -> None:
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        if not fn():
            raise GateError(f"expected {desc} to hold for {duration:.0f}s; it stopped holding")
        time.sleep(interval)


# ---------------------------------------------------------------------------
# The cluster
# ---------------------------------------------------------------------------


class Cluster:
    def __init__(self, bin_dir: Path, kubectl_bin: Path, work: "SecureDir | Path",
                 *, kubectl_identity: tuple[int, int] | None = None) -> None:
        self.bin_dir = bin_dir
        self.kubectl_bin = kubectl_bin
        self.wd = as_secure_dir(work)
        self.work = self.wd.path
        # (st_dev, st_ino) of the staged, hash-verified kubectl (None: not staged by us).
        self.kubectl_identity = kubectl_identity
        # Every spawned child, registered under SHIELD in the same critical section as
        # its spawn, so teardown can never miss (orphan) a process group.
        self.procs: list[Proc] = []
        self.server: Proc | None = None
        self.agent: Proc | None = None
        self.k: Kubectl | None = None
        self.secrets: list[str] = []

    def kubectl_guard(self) -> None:
        """Before every kubectl exec: the pinned work dir and the staged kubectl must still
        be the very inodes that were created / hash-verified (no post-setup swap)."""
        self.wd.verify()
        if self.kubectl_identity is not None:
            try:
                st = os.stat(self.kubectl_bin, follow_symlinks=False)
            except OSError as e:
                raise GateError(f"staged kubectl {self.kubectl_bin} vanished: {e}") from e
            if (not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != self.kubectl_identity
                    or stat.S_IMODE(st.st_mode) & 0o222):
                raise GateError(f"staged kubectl {self.kubectl_bin} was replaced or made writable after "
                                "SHA-256 verification")

    def _spawn(self, name: str, argv: list[str], env: dict[str, str]) -> Proc:
        """Spawn `name` in its own session and register it, with SIGINT/SIGTERM/SIGHUP
        deferred across BOTH steps (a deferred signal is raised only once the child is
        in `self.procs`, where `stop()` will find and reap it)."""
        self.wd.verify()
        with SHIELD.shielded():
            proc = Proc(name, argv, self.work / f"{name}.log", env, secrets_to_mask=self.secrets, log_dir=self.wd)
            self.procs.append(proc)
        return proc

    def start(self) -> Kubectl:
        for b in ("rustkube-server-single", "rustkube"):
            check(os.access(self.bin_dir / b, os.X_OK), f"missing executable {self.bin_dir / b}")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.work),
               "RUST_LOG": os.environ.get("RUST_LOG", "warn")}
        token = make_bootstrap_token()
        self.secrets.append(token)
        token_file = self.work / "bootstrap-token"
        self.wd.write_new(token_file.name, f"# {GATE}\n{token}\n".encode())
        api_port, metrics_port = free_port(), free_port()
        data = self.work / "server"
        log(f"starting rustkube-server-single (node {CP_NODE}, https://127.0.0.1:{api_port}, agent-join)")
        self.server = self._spawn("server", server_argv(self.bin_dir, data, api_port, metrics_port, token_file), env)
        kubeconfig = data / "admin.kubeconfig"

        def server_up() -> bool:
            if not self.server or not self.server.alive():
                tail = redact_secrets(self.server.tail() if self.server else "", self.secrets)
                raise Fatal(f"rustkube-server-single exited early:\n{tail}")
            return kubeconfig.is_file()

        wait_until("admin.kubeconfig", server_up, STARTUP_TIMEOUT_S, 0.25)
        k = Kubectl(self.kubectl_bin, kubeconfig, self.work, secrets_to_mask=self.secrets, guard=self.kubectl_guard)
        self.k = k

        def readyz() -> bool:
            server_up()
            r = k.run("get", "--raw", "/readyz", timeout=10)
            return r.returncode == 0 and r.stdout.strip() == "ok"

        wait_until("/readyz == ok", readyz, STARTUP_TIMEOUT_S, 0.25)
        log("apiserver /readyz = ok")

        # Write the worker bootstrap kubeconfig directly in Python (private 0600
        # exclusive file created through the pinned work-dir FD; the bootstrap token
        # never appears in any subprocess argv).
        ca_b64 = k.ok("config", "view", "--raw", "--minify", "-o",
                      "jsonpath={.clusters[0].cluster.certificate-authority-data}").strip()
        bk = self.work / "bootstrap.kubeconfig"
        server_url = f"https://127.0.0.1:{api_port}"
        self.wd.write_new(bk.name, render_bootstrap_kubeconfig(server_url, ca_b64, token).encode())

        log(f"starting rustkube agent (node {WORKER_NODE}, CSR TLS bootstrap)")
        self.agent = self._spawn("agent", agent_argv(self.bin_dir, self.work / "agent", bk), env)

        def both_ready() -> bool:
            if not self.agent or not self.agent.alive():
                tail = redact_secrets(self.agent.tail() if self.agent else "", self.secrets)
                raise Fatal(f"rustkube agent exited early:\n{tail}")
            nodes = {n["metadata"]["name"]: n for n in k.json("get", "nodes")["items"]}
            for name in (CP_NODE, WORKER_NODE):
                n = nodes.get(name)
                if not n or not node_ready(n) or node_unschedulable(n):
                    return False
                if any(t.get("effect") in ("NoSchedule", "NoExecute") for t in n["spec"].get("taints") or []):
                    return False
            return True

        wait_until(f"nodes {CP_NODE} + {WORKER_NODE} Ready, schedulable, untainted", both_ready, STARTUP_TIMEOUT_S)
        log("two-node cluster Ready")
        return k

    def stop(self) -> tuple[list[str], int | None]:
        """Stop every registered child, most recently spawned first (agent, then server),
        under SHIELD. Each child stop is wrapped in its own `try/except BaseException`
        so a failure or `Interrupted` in one never skips stopping (reaping) the others.
        Returns `(teardown_errors, interrupted_signum)`; a signal deferred during the
        stops is reported as `interrupted_signum` instead of being raised."""
        errors: list[str] = []
        interrupted_sig: int | None = None
        SHIELD.enter()
        try:
            for p in reversed(self.procs):
                try:
                    rc = p.stop()
                    if rc is not None and rc != 0:
                        errors.append(f"{p.name} exited with non-zero status {rc} during shutdown")
                    elif getattr(p, "alive", lambda: False)():
                        errors.append(f"{p.name} still alive after stop()")
                except Interrupted as e:
                    if interrupted_sig is None:
                        interrupted_sig = e.signum
                    errors.append(f"{p.name} stop interrupted: {e}")
                except BaseException as e:  # noqa: BLE001 - never skip stopping remaining children
                    errors.append(f"{p.name} stop failed: {e}")
        finally:
            if SHIELD._depth == 1 and SHIELD.pending is not None:
                sig = SHIELD.take_pending()
                if interrupted_sig is None:
                    interrupted_sig = sig
            SHIELD.leave()
        return errors, interrupted_sig

    def diagnostics(self) -> str:
        parts = []
        for p in self.procs:
            parts.append(f"--- {p.name} log tail ({p.log_path}) ---\n{redact_secrets(p.tail(), self.secrets)}")
        return "\n".join(parts)


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


class PodWatch:
    """`kubectl get pods -l <selector> --watch --output-watch-events -o json` in its own
    session (spawned + registered under SHIELD by `Gate.spawn_child`), stdout/stderr
    captured into private exclusive files created through the pinned work-dir FD."""

    def __init__(self, gate: "Gate", selector: str, name: str) -> None:
        self.wd = gate.wd
        self.out_name, self.err_name = f"{name}.watch.json", f"{name}.watch.err"
        argv = gate.k.argv("get", "pods", "-n", NS, "-l", selector, "--watch", "--output-watch-events", "-o", "json")
        with self.wd.open_new(self.out_name, "w") as fo, self.wd.open_new(self.err_name, "w") as fe:
            self.p = gate.spawn_child(argv, stdout=fo, stderr=fe)
        self._gate = gate

    def events(self) -> list[dict]:
        if self.p.poll() is not None:
            raise GateError(f"pod watch exited rc={self.p.returncode}: {self.wd.read_text(self.err_name)[-1000:]!r}")
        return parse_watch_stream(self.wd.read_text(self.out_name))

    def final_events(self) -> list[dict]:
        return parse_watch_stream(self.wd.read_text(self.out_name))

    def stop(self) -> None:
        self._gate.reap_child(self.p)


class Gate:
    DRAIN_POLL_INTERVAL_S: float = 0.25
    DRAIN_BLOCKED_TIMEOUT_S: float = 60.0
    # How long `kubectl drain` must demonstrably keep waiting on the Terminating
    # positive-grace victim (every other Pod already evicted) before it is released.
    GRACE_HOLD_S: float = 5.0

    def __init__(self, k: Kubectl, work: "SecureDir | Path", *, expected_version: str | None = None) -> None:
        self.k = k
        self.wd = as_secure_dir(work)
        self.work = self.wd.path
        self.expected_version = expected_version
        self.client_version = ""
        self.results: list[tuple[str, str, str]] = []
        self.children: list[subprocess.Popen] = []
        self.grace_pod: tuple[str, str] = ("", "")

    # -- child processes (drain, watch) ---------------------------------------

    def spawn_child(self, argv: list[str], **kw) -> subprocess.Popen:
        """Spawn a kubectl child in its own session and register it for reaping, with
        signals deferred across both steps (see `SignalShield`)."""
        with SHIELD.shielded():
            p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, env=self.k.env, start_new_session=True, **kw)
            self.children.append(p)
        return p

    def reap_child(self, p: subprocess.Popen) -> None:
        with SHIELD.shielded():
            try:
                if p.poll() is None:
                    try:
                        os.killpg(p.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass
                p.wait()
            finally:
                if p in self.children:
                    self.children.remove(p)

    def reap_children(self) -> list[str]:
        errors: list[str] = []
        for p in list(self.children):
            try:
                self.reap_child(p)
            except Interrupted:
                raise
            except Exception as e:  # noqa: BLE001
                errors.append(f"reaping kubectl child pid {p.pid} failed: {e}")
        return errors

    def start_grace_watch(self) -> PodWatch:
        return PodWatch(self, f"app={GRACE_APP}", GRACE_APP)

    def step(self, name: str, fn: Callable[[], str]) -> None:
        t0 = time.monotonic()
        try:
            detail = redact_secrets(fn(), self.k.secrets)
        except GateError as e:
            msg = redact_secrets(str(e), self.k.secrets)
            self.results.append((name, "FAIL", msg))
            log(f"FAIL {name} ({time.monotonic() - t0:.1f}s): {msg}")
            raise
        self.results.append((name, "PASS", detail))
        log(f"PASS {name} ({time.monotonic() - t0:.1f}s): {detail}")

    # -- helpers -----------------------------------------------------------

    def wait_pods(self, selector: str, n: int, desc: str, pred: Callable[[list[dict]], bool] | None = None,
                  timeout: float = WAIT_S, *, require_ready: bool = True) -> list[dict]:
        def ok() -> list[dict] | None:
            pods = live_pods(self.k.pods(selector))
            if len(pods) != n:
                return None
            if require_ready:
                if not all(pod_running_ready(p) for p in pods):
                    return None
            elif not all(pod_running(p) for p in pods):
                return None
            if pred is not None and not pred(pods):
                return None
            return pods

        return wait_until(desc, ok, timeout, self.DRAIN_POLL_INTERVAL_S)

    def mark_pod_ready_gate(self, name: str) -> None:
        """Flip `READINESS_GATE` to True on `pods/<name>/status` so kubelet marks it Ready."""
        def attempt() -> bool:
            p = self.k.json("get", "pod", name, "-n", NS)
            conds = (p.get("status") or {}).get("conditions") or []
            entry = {"type": READINESS_GATE, "status": "True"}
            for i, c in enumerate(conds):
                if c.get("type") == READINESS_GATE:
                    if c.get("status") == "True":
                        return True
                    patch = [{"op": "replace", "path": f"/status/conditions/{i}", "value": entry}]
                    break
            else:
                if conds:
                    patch = [{"op": "add", "path": "/status/conditions/-", "value": entry}]
                else:
                    patch = [{"op": "add", "path": "/status/conditions", "value": [entry]}]
            r = self.k.run("patch", "pod", name, "-n", NS, "--subresource=status",
                           "--type=json", "-p", json.dumps(patch))
            if r.returncode == 0:
                return True
            safe_err = redact_secrets(r.stderr.strip()[-500:], self.k.secrets)
            raise GateError(f"patch pod/{name} readiness gate failed rc={r.returncode}: {safe_err}")

        wait_until(f"pod {name} readiness gate patched", attempt, timeout=30.0, interval=self.DRAIN_POLL_INTERVAL_S)

    def wait_node(self, name: str, desc: str, pred: Callable[[dict], bool]) -> dict:
        return wait_until(desc, lambda: (lambda n: n if pred(n) else None)(self.k.node(name)))

    def pdb(self, name: str) -> dict:
        return pdb_status(self.k.json("get", "pdb", name, "-n", NS))

    def grace_original(self) -> dict | None:
        """The ORIGINAL positive-grace victim (by uid), Terminating or not; None once removed."""
        _name, uid = self.grace_pod
        return next((p for p in self.k.pods(f"app={GRACE_APP}") if (p.get("metadata") or {}).get("uid") == uid), None)

    # -- steps -------------------------------------------------------------

    def test_versions_and_discovery(self) -> str:
        check(bool(self.expected_version), "no pinned kubectl version for this skew slot")
        cv = json.loads(self.k.ok("version", "--client", "-o", "json"))["clientVersion"]["gitVersion"]
        self.client_version = cv
        check(cv == self.expected_version, f"kubectl client {cv!r} != this skew slot's pinned {self.expected_version}")
        core = json.loads(self.k.ok("get", "--raw", "/api/v1"))
        check(discovery_has_eviction(core), "discovery /api/v1 has no pods/eviction (policy/v1 Eviction) subresource")
        res = self.k.ok("api-resources", "--api-group=policy", "-o", "name")
        check("poddisruptionbudgets.policy" in res.split(), f"api-resources --api-group=policy: {res!r}")
        self.k.apply(namespace_doc())
        wait_until("default ServiceAccount", lambda: self.k.run("get", "sa", "default", "-n", NS).returncode == 0)
        return f"kubectl {cv}; pods/eviction (policy/v1 Eviction) + poddisruptionbudgets.policy served"

    def test_cordon(self) -> str:
        out = self.k.ok("cordon", WORKER_NODE)
        check(out.strip() == f"node/{WORKER_NODE} cordoned", f"cordon output {out!r}")
        node = self.k.node(WORKER_NODE)
        check(node_unschedulable(node), "spec.unschedulable not true after kubectl cordon")
        self.wait_node(WORKER_NODE, f"{TAINT_UNSCHEDULABLE}:NoSchedule taint on {WORKER_NODE}",
                       lambda n: has_taint(n, TAINT_UNSCHEDULABLE))
        status = node_status_column(self.k.ok("get", "nodes"), WORKER_NODE)
        check(status == "Ready,SchedulingDisabled", f"kubectl get nodes STATUS {status!r}")
        again = self.k.ok("cordon", WORKER_NODE)
        check(again.strip() == f"node/{WORKER_NODE} already cordoned", f"second cordon output {again!r}")

        # A Pod that can only run on the cordoned node stays Pending.
        self.k.apply(pinned_pod_doc("pinned-a", WORKER_NODE))

        def unschedulable_reported() -> bool:
            p = self.k.json("get", "pod", "pinned-a", "-n", NS)
            c = condition(p, "PodScheduled")
            return bool(not pod_node(p) and c and c.get("status") == "False" and c.get("reason") == "Unschedulable")

        wait_until("pinned-a PodScheduled=False/Unschedulable", unschedulable_reported)
        p = self.k.json("get", "pod", "pinned-a", "-n", NS)
        msg = (condition(p, "PodScheduled") or {}).get("message", "")
        check("unschedulable" in msg.lower(), f"PodScheduled message does not mention unschedulable: {msg!r}")
        consistently("pinned-a unbound", lambda: not pod_node(self.k.json("get", "pod", "pinned-a", "-n", NS)), 6.0)

        # Unpinned Pods only land on the schedulable node.
        self.k.apply(deployment_doc("free", 3))
        pods = self.wait_pods("app=free", 3, "3 free Pods Running", lambda ps: all(pod_node(x) for x in ps))
        where = pods_by_node(pods)
        check(set(where) == {CP_NODE}, f"Pods were scheduled onto the cordoned node: {where}")
        return (f"spec.unschedulable=true, {TAINT_UNSCHEDULABLE}:NoSchedule, Ready,SchedulingDisabled; "
                f"pinned Pod Pending ({msg!r}); 3/3 free Pods on {CP_NODE}")

    def test_uncordon(self) -> str:
        out = self.k.ok("uncordon", WORKER_NODE)
        check(out.strip() == f"node/{WORKER_NODE} uncordoned", f"uncordon output {out!r}")
        node = self.k.node(WORKER_NODE)
        check(not node_unschedulable(node), "spec.unschedulable still set after kubectl uncordon")
        self.wait_node(WORKER_NODE, f"{TAINT_UNSCHEDULABLE} taint removed",
                       lambda n: not has_taint(n, TAINT_UNSCHEDULABLE))
        status = node_status_column(self.k.ok("get", "nodes"), WORKER_NODE)
        check(status == "Ready", f"kubectl get nodes STATUS {status!r}")
        pods = self.wait_pods("app=pinned", 1, "pinned-a scheduled + Running", lambda ps: pod_node(ps[0]) == WORKER_NODE)
        self.k.ok("delete", "deployment", "free", "-n", NS, "--wait=true", timeout=120)
        self.k.ok("delete", "pod", "pinned-a", "-n", NS, "--wait=true", timeout=120)
        return f"spec.unschedulable cleared, taint removed, STATUS Ready; {pods[0]['metadata']['name']} Running on {WORKER_NODE}"

    def setup_drain_workload(self) -> str:
        # Land the Deployment on the worker: cordon the control-plane node first.
        # Use a custom readinessGate so `test_drain` can deterministically hold the
        # first replacement Pod unready and prove the second eviction stays blocked.
        self.k.ok("cordon", CP_NODE)
        self.k.apply(daemonset_doc("node-agent"))
        self.k.apply(deployment_doc("web", 2, emptydir=True, readiness_gate=READINESS_GATE))
        self.k.apply(deployment_doc(GRACE_APP, 1, grace_period=GRACE_PERIOD_S))
        self.k.apply(pdb_doc("web-pdb", "web", 2))
        web_running = self.wait_pods("app=web", 2, "2 web Pods Running on the worker",
                                     lambda ps: all(pod_node(x) == WORKER_NODE for x in ps),
                                     require_ready=False)
        for p in web_running:
            self.mark_pod_ready_gate(p["metadata"]["name"])
        web = self.wait_pods("app=web", 2, "2 web Pods Ready on the worker",
                             lambda ps: all(pod_node(x) == WORKER_NODE for x in ps))
        ds = self.wait_pods("app=node-agent", 2, "node-agent DaemonSet Pod Running on each node",
                            lambda ps: sorted(pod_node(x) for x in ps) == sorted([CP_NODE, WORKER_NODE]))
        check(all(owner_kind(p) == "DaemonSet" for p in ds), "node-agent Pods are not DaemonSet-controlled")
        grace = self.wait_pods(f"app={GRACE_APP}", 1, f"{GRACE_APP} Pod Ready on the worker",
                               lambda ps: pod_node(ps[0]) == WORKER_NODE)[0]
        gname, guid = grace["metadata"]["name"], grace["metadata"]["uid"]
        tgps = (grace.get("spec") or {}).get("terminationGracePeriodSeconds")
        check(tgps == GRACE_PERIOD_S, f"{gname} terminationGracePeriodSeconds {tgps!r} != {GRACE_PERIOD_S}")
        # The finalizer keeps the evicted ORIGINAL uid observable in Terminating until the
        # gate releases it, so `kubectl drain`'s wait-for-removal is provable.
        self.k.ok("patch", "pod", gname, "-n", NS, "--type=json", "-p",
                  json.dumps([{"op": "add", "path": "/metadata/finalizers", "value": [GRACE_FINALIZER]}]))
        held = self.k.json("get", "pod", gname, "-n", NS)
        check(GRACE_FINALIZER in ((held.get("metadata") or {}).get("finalizers") or []),
              f"{gname} finalizer {GRACE_FINALIZER} not persisted")
        self.grace_pod = (gname, guid)
        self.k.ok("uncordon", CP_NODE)
        st = wait_until("web-pdb status observed (2 healthy, 0 disruptions allowed)",
                        lambda: (lambda s: s if s["observed"] and s["currentHealthy"] == 2 and s["desiredHealthy"] == 2
                                 and s["expectedPods"] == 2 and s["disruptionsAllowed"] == 0 else None)(self.pdb("web-pdb")))
        self.original_web = {p["metadata"]["name"]: p["metadata"]["uid"] for p in web}
        self.worker_ds = next((p["metadata"]["name"], p["metadata"]["uid"]) for p in ds if pod_node(p) == WORKER_NODE)
        return (f"web {sorted(self.original_web)} on {WORKER_NODE}; DaemonSet Pod {self.worker_ds[0]}; "
                f"positive-grace victim {gname} (terminationGracePeriodSeconds={GRACE_PERIOD_S}, "
                f"finalizer {GRACE_FINALIZER}); web-pdb {st}")

    def test_eviction_429(self) -> str:
        victim = sorted(self.original_web)[0]
        body = self.work / "eviction.json"
        self.wd.write_new(body.name, json.dumps(eviction_body(NS, victim)).encode())
        r = self.k.run("create", "--raw", f"/api/v1/namespaces/{NS}/pods/{victim}/eviction", "-f", str(body), "-v=6")
        check(r.returncode != 0, f"eviction against a blocking PDB succeeded: {r.stdout!r}")
        check(eviction_response_status(r.stderr, NS, victim) == "429 Too Many Requests",
              f"no `429 Too Many Requests` response to the eviction POST: {r.stderr[-1500:]!r}")
        check(PDB_VIOLATION in r.stderr, f"429 body lacks {PDB_VIOLATION!r}: {r.stderr[-1500:]!r}")
        check("TooManyRequests" in r.stderr, f"kubectl did not report TooManyRequests: {r.stderr[-1500:]!r}")
        pods = live_pods(self.k.pods("app=web"))
        check({p["metadata"]["name"]: p["metadata"]["uid"] for p in pods} == self.original_web,
              "a 429 eviction changed the web Pods")
        st = self.pdb("web-pdb")
        check(st["disruptionsAllowed"] == 0 and st["currentHealthy"] == 2, f"PDB changed by a refused eviction: {st}")
        return f"POST pods/{victim}/eviction -> 429 TooManyRequests ({PDB_VIOLATION!r}); nothing deleted"

    def test_drain_refuses_without_flags(self) -> str:
        r = self.k.run("drain", WORKER_NODE, "--timeout=30s", timeout=90)
        check(r.returncode != 0, f"drain without --ignore-daemonsets/--delete-emptydir-data succeeded: {r.stdout!r}")
        check("cannot delete DaemonSet-managed Pods" in r.stderr, f"no DaemonSet refusal: {r.stderr[-1500:]!r}")
        check("cannot delete Pods with local storage" in r.stderr, f"no emptyDir refusal: {r.stderr[-1500:]!r}")
        parsed = parse_drain_output(r.stdout, r.stderr)
        check(not parsed["evicting"] and not parsed["deleting"], f"refused drain still evicted Pods: {parsed}")
        pods = live_pods(self.k.pods("app=web"))
        check({p["metadata"]["name"]: p["metadata"]["uid"] for p in pods} == self.original_web,
              "a refused drain changed the web Pods")
        gp = self.grace_original()
        check(gp is not None and not (gp.get("metadata") or {}).get("deletionTimestamp"),
              f"a refused drain touched the positive-grace victim {self.grace_pod[0]}")
        check(node_unschedulable(self.k.node(WORKER_NODE)), "drain did not cordon the node before refusing")
        return "refused: DaemonSet-managed + local-storage Pods listed, node cordoned, 0 Pods evicted"

    def test_drain(self) -> str:
        out_name, err_name = "drain.out", "drain.err"
        original_uids = set(self.original_web.values())
        grace_name, grace_uid = self.grace_pod
        check(bool(grace_uid), "setup did not record the positive-grace victim")

        def drain_logs() -> tuple[str, str]:
            return self.wd.read_text(out_name), self.wd.read_text(err_name)

        def uid_of(e: dict) -> str:
            return ((e.get("object") or {}).get("metadata") or {}).get("uid") or ""

        # Watch the positive-grace victim from BEFORE the drain so its first Terminating
        # state (deletionGracePeriodSeconds) and its removal are recorded exactly.
        watch = self.start_grace_watch()
        try:
            wait_until(f"pod watch on app={GRACE_APP} established (ADDED {grace_name})",
                       lambda: any(uid_of(e) == grace_uid for e in watch.events()), 30.0, self.DRAIN_POLL_INTERVAL_S)
            rc, grace_hold_s = self._drain_with_grace_victim(out_name, err_name, drain_logs, original_uids)
            # kubectl drain returned: the ORIGINAL positive-grace uid must already be gone.
            check(self.grace_original() is None,
                  f"kubectl drain completed while the positive-grace victim {grace_name} (uid {grace_uid}) "
                  "was still present (drain did not wait for its removal)")
            wait_until(f"watch to observe DELETED for {grace_name}",
                       lambda: any(uid_of(e) == grace_uid and e.get("type") == "DELETED" for e in watch.events()),
                       30.0, self.DRAIN_POLL_INTERVAL_S)
        finally:
            watch.stop()
        grace_term = check_graceful_termination(watch.final_events(), grace_uid, GRACE_PERIOD_S)
        stdout, stderr = drain_logs()
        return self._verify_drained(rc, stdout, stderr, original_uids, grace_term, grace_hold_s)

    def _drain_with_grace_victim(self, out_name: str, err_name: str, drain_logs: Callable[[], tuple[str, str]],
                                 original_uids: set[str]) -> tuple[int, float]:
        grace_name, grace_uid = self.grace_pod
        argv = self.k.argv("drain", WORKER_NODE, "--ignore-daemonsets", "--delete-emptydir-data",
                           f"--timeout={DRAIN_TIMEOUT_S}s")
        with self.wd.open_new(out_name, "w") as fo, self.wd.open_new(err_name, "w") as fe:
            drain = self.spawn_child(argv, stdout=fo, stderr=fe, text=True)
            try:
                # Phase 1: While PDB minAvailable=2 forbids disruption, require >= 2
                # consecutive 429 rejections for the SAME Pod (proving kubectl actually
                # retried, not just one initial 429 for each of the two web Pods).
                def same_pod_retried() -> bool:
                    if drain.poll() is not None:
                        raise InvariantError(
                            f"drain exited rc={drain.returncode} while the PDB forbids eviction: "
                            f"{drain_logs()[1][-1500:]!r}"
                        )
                    parsed_now = parse_drain_output(*drain_logs())
                    return has_same_pod_pdb_retry(parsed_now["retries"], min_attempts=2)

                wait_until("kubectl drain to retry the same Pod after PDB 429",
                           same_pod_retried, 60.0, self.DRAIN_POLL_INTERVAL_S)
                pods = live_pods(self.k.pods("app=web"))
                check({p["metadata"]["name"]: p["metadata"]["uid"] for p in pods} == self.original_web,
                      "web Pods changed while the PDB forbids disruption")

                # Phase 2: Relax the budget to minAvailable=1. Because replacement Pods
                # carry `READINESS_GATE`, the first replacement stays Ready=False until
                # we release its gate, letting us deterministically verify that ONLY ONE
                # original Pod is evicted and the second stays blocked with Ready >= 1.
                self.k.ok("patch", "pdb", "web-pdb", "-n", NS, "--type=merge", "-p", '{"spec":{"minAvailable":1}}')

                def first_evicted_and_replacement_unready() -> tuple[dict, dict] | None:
                    snap = check_drain_availability(self.k.pods("app=web"), original_uids, min_available=1)
                    if drain.poll() is not None:
                        raise InvariantError(
                            f"kubectl drain exited rc={drain.returncode} before the first replacement Pod "
                            "became Ready (concurrent eviction)"
                        )
                    if len(snap["surviving_originals"]) != 1 or len(snap["ready_originals"]) != 1:
                        return None
                    unready_reps = [
                        p for p in snap["replacements"]
                        if pod_node(p) == CP_NODE and pod_running(p) and not pod_running_ready(p)
                    ]
                    if not unready_reps:
                        return None
                    return snap["surviving_originals"][0], unready_reps[0]

                surviving_pod, rep1 = wait_until(
                    "first original web Pod evicted + first replacement Running (held unready)",
                    first_evicted_and_replacement_unready,
                    WAIT_S,
                    self.DRAIN_POLL_INTERVAL_S,
                )
                surviving_uid = surviving_pod["metadata"]["uid"]
                surviving_ref = f"{NS}/{surviving_pod['metadata']['name']}"
                rep1_name = rep1["metadata"]["name"]
                rep1_uid = rep1["metadata"]["uid"]
                baseline_429 = pdb_retry_counts_by_pod(
                    parse_drain_output(*drain_logs())["retries"]
                ).get(surviving_ref, 0)

                # Phase 3: While holding rep1 unready, prove the second eviction stays
                # actively blocked by PDB 429 with ALL THREE holding simultaneously:
                # (a) PDB status.observedGeneration == metadata.generation,
                # (b) PDB status.disruptionsAllowed == 0, AND
                # (c) rep1 is still present and NOT Ready while surviving_ref receives
                #     its next 429 rejection.
                def second_eviction_blocked_by_pdb() -> bool:
                    nonlocal baseline_429
                    if drain.poll() is not None:
                        raise InvariantError(
                            f"kubectl drain exited rc={drain.returncode} while {rep1_name} was still unready "
                            "(concurrent eviction)"
                        )
                    cur_429 = pdb_retry_counts_by_pod(
                        parse_drain_output(*drain_logs())["retries"]
                    ).get(surviving_ref, 0)
                    snap = check_drain_availability(self.k.pods("app=web"), original_uids, min_available=1)
                    if surviving_uid not in {p["metadata"]["uid"] for p in snap["ready_originals"]}:
                        raise InvariantError(
                            f"second original web Pod {surviving_ref} was evicted while {rep1_name} was unready"
                        )
                    rep1_live = next(
                        (
                            p for p in snap["replacements"]
                            if (p.get("metadata") or {}).get("name") == rep1_name
                            and (p.get("metadata") or {}).get("uid") == rep1_uid
                        ),
                        None,
                    )
                    if rep1_live is None:
                        raise InvariantError(
                            f"first replacement Pod {rep1_name} disappeared before its readiness gate was released"
                        )
                    if pod_running_ready(rep1_live):
                        raise InvariantError(
                            f"first replacement Pod {rep1_name} became Ready before its readiness gate was released"
                        )
                    st_now = self.pdb("web-pdb")
                    if not st_now["observed"]:
                        # Do not count 429s observed before PDB status catches up to metadata.generation.
                        if cur_429 > baseline_429:
                            baseline_429 = cur_429
                        return False
                    if st_now["disruptionsAllowed"] != 0:
                        raise InvariantError(
                            f"web-pdb disruptionsAllowed={st_now['disruptionsAllowed']} != 0 while "
                            f"{rep1_name} is unready ({st_now})"
                        )
                    return (
                        st_now["observed"]
                        and st_now["disruptionsAllowed"] == 0
                        and not pod_running_ready(rep1_live)
                        and cur_429 > baseline_429
                    )

                wait_until(
                    f"second original Pod {surviving_ref} to stay blocked by PDB 429 while {rep1_name} is unready",
                    second_eviction_blocked_by_pdb,
                    self.DRAIN_BLOCKED_TIMEOUT_S,
                    self.DRAIN_POLL_INTERVAL_S,
                )

                # Phase 4: Release rep1's readiness gate, confirm rep1 becomes Ready, and
                # poll availability continuously until drain finishes evicting the second Pod.
                self.mark_pod_ready_gate(rep1_name)

                def rep1_ready() -> bool:
                    pods_now = self.k.pods("app=web")
                    check_drain_availability(pods_now, original_uids, min_available=1)
                    return any(
                        p["metadata"]["name"] == rep1_name and pod_node(p) == CP_NODE and pod_running_ready(p)
                        for p in live_pods(pods_now)
                    )

                wait_until(f"first replacement {rep1_name} Ready on {CP_NODE}",
                           rep1_ready, WAIT_S, self.DRAIN_POLL_INTERVAL_S)

                # Phase 5: graceful termination. Every web original is evicted; the ONLY
                # thing `kubectl drain` may still be waiting for is the positive-grace
                # victim, which must be present in Terminating (deletionTimestamp set) under
                # its finalizer. drain exiting now == it skipped waiting for the removal;
                # the uid vanishing now == the victim was deleted immediately.
                def grace_terminating_drain_waiting() -> dict | None:
                    snap = check_drain_availability(self.k.pods("app=web"), original_uids, min_available=1)
                    gp = self.grace_original()
                    rc_now = drain.poll()
                    if gp is None:
                        raise InvariantError(
                            f"positive-grace victim {grace_name} (uid {grace_uid}) disappeared while its finalizer "
                            "was held: it was deleted immediately instead of terminating gracefully"
                        )
                    if rc_now is not None:
                        raise InvariantError(
                            f"kubectl drain exited rc={rc_now} while the positive-grace victim {grace_name} "
                            f"(uid {grace_uid}) was still present: drain skipped waiting for its removal"
                        )
                    if snap["surviving_originals"]:
                        return None
                    return gp if (gp.get("metadata") or {}).get("deletionTimestamp") else None

                gp = wait_until(f"all web originals evicted + {grace_name} Terminating while kubectl drain waits",
                                grace_terminating_drain_waiting, WAIT_S, self.DRAIN_POLL_INTERVAL_S)
                hold_start = time.monotonic()
                while time.monotonic() - hold_start < self.GRACE_HOLD_S:
                    gp = grace_terminating_drain_waiting()
                    if gp is None:
                        raise InvariantError(f"positive-grace victim {grace_name} left Terminating while held")
                    time.sleep(self.DRAIN_POLL_INTERVAL_S)
                grace_hold_s = time.monotonic() - hold_start
                # Release the finalizer: only now may the ORIGINAL uid be removed and drain finish.
                self.k.ok("patch", "pod", grace_name, "-n", NS, "--type=merge", "-p",
                          json.dumps({"metadata": {"finalizers": None}}))

                def drain_done() -> int | None:
                    check_drain_availability(self.k.pods("app=web"), original_uids, min_available=1)
                    code = drain.poll()
                    return code if code is not None else None

                rc = wait_until(f"kubectl drain to finish after {grace_name}'s finalizer was released",
                                lambda: (lambda c: (True, c) if c is not None else None)(drain_done()),
                                DRAIN_TIMEOUT_S + 30, self.DRAIN_POLL_INTERVAL_S)[1]
            finally:
                self.reap_child(drain)
        return rc, grace_hold_s

    def _verify_drained(self, rc: int, stdout: str, stderr: str, original_uids: set[str],
                        grace_term: dict, grace_hold_s: float) -> str:
        grace_name, _grace_uid = self.grace_pod
        check(rc == 0, f"kubectl drain rc={rc}: {stderr[-2000:]!r}")
        p = parse_drain_output(stdout, stderr)
        n429 = verify_drain_output(p, self.original_web, self.worker_ds[0], WORKER_NODE, extra_evicted=[grace_name])

        # Post-state: evicted Pods re-created on CP_NODE; release the second replacement's
        # readiness gate and verify both replacements are Ready and healthy.
        web_running = self.wait_pods("app=web", 2, f"2 replacement web Pods Running on {CP_NODE}",
                                     lambda ps: all(pod_node(x) == CP_NODE for x in ps),
                                     require_ready=False)
        for rep in web_running:
            if not pod_running_ready(rep):
                self.mark_pod_ready_gate(rep["metadata"]["name"])
        web = self.wait_pods("app=web", 2, f"2 replacement web Pods Ready on {CP_NODE}",
                             lambda ps: all(pod_node(x) == CP_NODE for x in ps))
        check(not ({x["metadata"]["uid"] for x in web} & original_uids), "an original web Pod survived")
        left = live_pods(self.k.json("get", "pods", "-A")["items"])
        on_worker = sorted(f"{x['metadata']['namespace']}/{x['metadata']['name']}" for x in left
                           if pod_node(x) == WORKER_NODE and owner_kind(x) != "DaemonSet")
        check(not on_worker, f"non-DaemonSet Pods left on the drained node: {on_worker}")
        ds_pod = self.k.json("get", "pod", self.worker_ds[0], "-n", NS)
        check(ds_pod["metadata"]["uid"] == self.worker_ds[1] and pod_running_ready(ds_pod),
              "the DaemonSet Pod on the drained node was disturbed")
        node = self.k.node(WORKER_NODE)
        check(node_unschedulable(node) and has_taint(node, TAINT_UNSCHEDULABLE), "drained node is not cordoned")
        st = wait_until("web-pdb healthy again",
                        lambda: (lambda s: s if s["observed"] and s["currentHealthy"] == 2 and s["disruptionsAllowed"] == 1
                                 else None)(self.pdb("web-pdb")))
        return (f"{n429} PDB 429 retries (same-Pod retry + serialized 1-by-1 eviction verified), "
                f"evicted {sorted(p['evicted'])} via pods/eviction; {grace_name} Terminating with "
                f"deletionGracePeriodSeconds={grace_term['deletionGracePeriodSeconds']} and drain kept waiting "
                f"{grace_hold_s:.1f}s until it was removed; skipped DaemonSet Pod "
                f"{self.worker_ds[0]}; replacements {sorted(pods_by_node(web)[CP_NODE])} Running on {CP_NODE}; "
                f"web-pdb {st}")

    def test_uncordon_after_drain(self) -> str:
        out = self.k.ok("uncordon", WORKER_NODE)
        check(out.strip() == f"node/{WORKER_NODE} uncordoned", f"uncordon output {out!r}")
        self.wait_node(WORKER_NODE, "drained node schedulable + untainted",
                       lambda n: not node_unschedulable(n) and not has_taint(n, TAINT_UNSCHEDULABLE))
        self.k.apply(pinned_pod_doc("pinned-b", WORKER_NODE))
        pods = self.wait_pods("app=pinned", 1, f"pinned-b Running on {WORKER_NODE}",
                              lambda ps: pod_node(ps[0]) == WORKER_NODE)
        return f"{pods[0]['metadata']['name']} scheduled onto {WORKER_NODE} again"

    def run_all(self) -> None:
        self.step(f"discovery: kubectl {self.expected_version}, pods/eviction + PDB served",
                  self.test_versions_and_discovery)
        self.step("kubectl cordon blocks scheduling", self.test_cordon)
        self.step("kubectl uncordon re-enables scheduling", self.test_uncordon)
        self.step("setup: Deployment + emptyDir + DaemonSet + positive-grace victim + blocking PDB on the worker",
                  self.setup_drain_workload)
        self.step("pods/eviction honours the PDB with 429", self.test_eviction_429)
        self.step("kubectl drain refuses DaemonSet/emptyDir Pods without flags", self.test_drain_refuses_without_flags)
        self.step("kubectl drain --ignore-daemonsets --delete-emptydir-data", self.test_drain)
        self.step("kubectl uncordon after drain", self.test_uncordon_after_drain)


def _skew_install():
    skew = str(SKEW_DIR)
    if skew not in sys.path:
        sys.path.insert(0, skew)
    from skewharness import install as skew_install  # noqa: PLC0415

    return skew_install


def expected_kubectl_sha256(plat: str | None = None, *, slot: str, versions: dict | None = None) -> str:
    """Return the pinned platform SHA-256 digest of skew slot `slot`'s kubectl from versions.json."""
    spec = skew_slot_spec(slot, versions)
    target_plat = plat or _skew_install().host_platform()
    art = (spec.get("artifacts") or {}).get(target_plat)
    check(art is not None and bool(art.get("sha256")),
          f"no pinned kubectl {spec.get('version')} (skew slot {slot}) SHA-256 for platform {target_plat}")
    return str(art["sha256"])


def _canonical_kubectl_path(raw: str | Path) -> Path:
    """Resolve `raw` to an absolute canonical path before hashing/execution so relative
    paths like `./kubectl` never degrade to bare `"kubectl"` and search `PATH`."""
    try:
        resolved = Path(raw).resolve(strict=True)
    except OSError as e:
        raise GateError(f"kubectl binary not found: {raw}: {e}") from e
    check(resolved.is_absolute(), f"kubectl binary path is not absolute: {resolved}")
    check(resolved.is_file(), f"kubectl binary not found: {resolved}")
    check(os.access(resolved, os.X_OK), f"kubectl binary is not executable: {resolved}")
    return resolved


def _pin_mismatch(src: Path, got: str, expected: str, slot: str) -> GateError:
    try:
        want = pinned_kubectl_version(slot)
    except GateError:
        want = f"skew slot {slot}"
    return GateError(f"kubectl binary {src} SHA-256 {got} does not match skew slot {slot} pinned {want} "
                     f"digest {expected}")


def verify_kubectl_pin(path: Path, plat: str | None = None, *, slot: str) -> str:
    """Verify `path` is an executable regular file matching skew slot `slot`'s pinned SHA-256."""
    resolved = _canonical_kubectl_path(path)
    expected = expected_kubectl_sha256(plat, slot=slot)
    got = _skew_install().sha256_file(resolved)
    if got != expected:
        raise _pin_mismatch(resolved, got, expected, slot)
    return got


def _stage_verified_kubectl(src: Path, stage_dir: SecureDir, plat: str | None = None, *,
                            slot: str) -> tuple[Path, str]:
    """Copy `src` into a private immutable 0500 file created through the pinned
    `stage_dir` FD while computing SHA-256 over the exact staged bytes (no TOCTOU, no
    PATH lookup). Callers pin the staged inode with `stage_dir.entry_identity()`."""
    expected = expected_kubectl_sha256(plat, slot=slot)
    name = "kubectl"
    h = hashlib.sha256()
    created = False

    def unlink_staged() -> None:
        if created and stage_dir.fd is not None:
            try:
                os.unlink(name, dir_fd=stage_dir.fd)
            except OSError:
                pass

    try:
        with src.open("rb") as fin:
            fout = stage_dir.open_new(name, "wb", 0o700)
            created = True
            with fout:
                while True:
                    buf = fin.read(65536)
                    if not buf:
                        break
                    h.update(buf)
                    _write_all(fout.fileno(), buf)
                os.fsync(fout.fileno())
                os.fchmod(fout.fileno(), 0o500)
    except BaseException:
        unlink_staged()
        raise
    got = h.hexdigest()
    if got != expected:
        unlink_staged()
        raise _pin_mismatch(src, got, expected, slot)
    return stage_dir.path / name, got


def resolve_kubectl(explicit: str | None, plat: str | None = None, *, slot: str,
                    stage_dir: "SecureDir | Path | None" = None) -> tuple[Path, str]:
    skew_slot_spec(slot)
    if explicit:
        resolved = _canonical_kubectl_path(explicit)
    else:
        skew_install = _skew_install()
        try:
            raw = skew_install.resolve(skew_install.default_cache_dir(), "kubectl", slot)
        except SystemExit as e:  # UnsupportedPlatform / not installed: a gate failure, not an exit
            raise GateError(f"cannot resolve pinned kubectl for skew slot {slot}: {e}") from None
        resolved = _canonical_kubectl_path(raw)
    if stage_dir is not None:
        return _stage_verified_kubectl(resolved, as_secure_dir(stage_dir), plat, slot=slot)
    return resolved, verify_kubectl_pin(resolved, plat, slot=slot)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=f"{GATE}: kubectl cordon/uncordon/drain against release RustKube")
    ap.add_argument("--bin-dir", required=True, help="dir with release rustkube-server-single and rustkube")
    ap.add_argument("--slots", default="all",
                    help="comma-separated kubectl skew slots ("
                         + ", ".join(f"{r}={s}" for r, s in SKEW_SLOTS.items())
                         + ") or 'all' (default). Gate sign-off (counts_for_gate) needs every configured slot")
    ap.add_argument("--slot", action="append",
                    help="run only this kubectl skew slot (repeatable; overrides --slots; never counts for the gate "
                         "unless every configured slot is selected)")
    ap.add_argument("--kubectl", action="append", metavar="[SLOT=]PATH",
                    help="kubectl binary for a skew slot (verified against that slot's pinned platform SHA-256); "
                         "bare PATH only when exactly one slot runs")
    ap.add_argument("--work-dir",
                    help="parent work dir (each invocation runs in a fresh private 0700 subdir inside it; the dir "
                         "and every ancestor must be owned by you or root and not group/world-writable unless sticky)")
    ap.add_argument("--report-out",
                    help="path to publish the final JSON verdict exactly once, after all cleanup (0600 temp + fsync "
                         "+ os.replace; refuses symlinks)")
    ap.add_argument("--keep", action="store_true", help="keep the per-run work dir")
    args = ap.parse_args(argv)

    SHIELD.reset()
    SHIELD.enter()  # a signal before the `try` below is deferred, then raised inside it
    old_handlers = SHIELD.install()
    started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    report_out = Path(args.report_out) if args.report_out else None
    report_out_rejected = False
    run_wd: SecureDir | None = None
    run_id = ""
    slots: list[str] = []
    slot_results: list[dict] = []
    active: dict = {"cluster": None, "gate": None}
    secrets_seen: list[str] = []
    aborted_signum: int | None = None
    failure_reason: str | None = None
    teardown_errors: list[str] = []
    ok = False
    want_report = False
    report_committed = False

    def stop_slot(cluster: Cluster | None, gate: Gate | None) -> list[str]:
        """Reap the gate's kubectl children, then stop the cluster. MUST run under SHIELD;
        an `Interrupted` reported by a child stop is turned back into a pending signal so
        the enclosing shield re-raises it only after everything was reaped."""
        errs: list[str] = []
        if gate is not None and hasattr(gate, "reap_children"):
            try:
                errs.extend(gate.reap_children())
            except Interrupted as e:
                if SHIELD.pending is None:
                    SHIELD.pending = e.signum
            except BaseException as e:  # noqa: BLE001
                errs.append(f"reaping kubectl children failed: {e}")
        if cluster is not None:
            try:
                stop_errors, stop_sig = cluster.stop()
                errs.extend(stop_errors)
                if stop_sig is not None and SHIELD.pending is None:
                    SHIELD.pending = stop_sig
            except BaseException as e:  # noqa: BLE001
                if isinstance(e, Interrupted) and SHIELD.pending is None:
                    SHIELD.pending = e.signum
                errs.append(f"cluster.stop() failed: {e}")
            for sec in cluster.secrets:
                if sec not in secrets_seen:
                    secrets_seen.append(sec)
        active["cluster"] = active["gate"] = None
        return [redact_secrets(e, secrets_seen) for e in errs]

    def run_slot(slot: str, bin_dir: Path, overrides: dict[str, str]) -> None:
        role = SLOT_ROLES[slot]
        res: dict = {"slot": slot, "role": role, "kubectl": "", "kubectl_sha256": "", "client_version": "",
                     "status": "FAIL", "steps": [], "teardown_errors": [], "work_dir": ""}
        slot_results.append(res)
        cluster: Cluster | None = None
        gate: Gate | None = None
        slot_wd: SecureDir | None = None
        gate_ok = False
        log(f"=== kubectl skew slot {slot} ({role}) ===")
        try:
            res["kubectl"] = pinned_kubectl_version(slot)
            if run_wd is None:
                raise GateError("no per-run work dir")
            slot_wd = run_wd.mkdir_private(f"slot-{slot}")
            res["work_dir"] = str(slot_wd.path)
            kubectl, sha = resolve_kubectl(overrides.get(slot), slot=slot, stage_dir=slot_wd)
            res["kubectl_sha256"] = sha
            ident = slot_wd.entry_identity(kubectl.name) if kubectl.parent == slot_wd.path else None
            cluster = Cluster(bin_dir, kubectl, slot_wd, kubectl_identity=ident)
            active["cluster"] = cluster
            k = cluster.start()
            gate = Gate(k, slot_wd, expected_version=res["kubectl"])
            active["gate"] = gate
            gate.run_all()
            gate_ok = True
        except Interrupted as e:
            res["error"] = str(e)
            raise
        except (GateError, Fatal) as e:
            res["error"] = redact_secrets(str(e), cluster.secrets if cluster is not None else ())
            log(f"FAIL [kubectl {slot}]: {res['error']}")
            if cluster is not None:
                print(cluster.diagnostics(), file=sys.stderr)
        except Exception as e:  # noqa: BLE001
            res["error"] = redact_secrets(f"{type(e).__name__}: {e}", cluster.secrets if cluster is not None else ())
            log(f"FAIL [kubectl {slot}]: {res['error']}")
            if cluster is not None:
                print(cluster.diagnostics(), file=sys.stderr)
        finally:
            # Teardown + reap with signals deferred; a deferred signal is re-raised as
            # `Interrupted` when the shield is left, i.e. only after every child is reaped.
            with SHIELD.shielded():
                if gate is not None:
                    res["steps"] = [list(x) for x in gate.results]
                    res["client_version"] = getattr(gate, "client_version", "") or ""
                errs = stop_slot(cluster, gate)
                res["teardown_errors"] = errs
                for e in errs:
                    teardown_errors.append(f"[kubectl {slot}] {e}")
                    log(f"FAIL (teardown) [kubectl {slot}]: {e}")
                if errs and gate_ok and cluster is not None:
                    try:
                        print(cluster.diagnostics(), file=sys.stderr)
                    except Exception:  # noqa: BLE001
                        pass
                res["status"] = "PASS" if gate_ok and not errs and SHIELD.pending is None else "FAIL"
                log(f"kubectl skew slot {slot} ({role}): {res['status']}")
                if slot_wd is not None:
                    slot_wd.close()

    try:
        SHIELD.leave()
        if report_out is not None:
            try:
                validate_report_out_path(report_out)
            except GateError:
                report_out_rejected = True
                raise
        slots = parse_slot_selection(args.slots, args.slot)
        for s in slots:
            skew_slot_spec(s)
        overrides = parse_kubectl_overrides(args.kubectl or [], slots)
        with SHIELD.shielded():
            run_wd, run_id = create_run_dir(args.work_dir)
        bin_dir = Path(args.bin_dir).resolve()
        log("kubectl skew slots: " + ", ".join(f"{s} ({SLOT_ROLES[s]})" for s in slots))
        for slot in slots:
            run_slot(slot, bin_dir, overrides)
    except Interrupted as e:
        aborted_signum = e.signum
        failure_reason = str(e)
        log(f"ABORTED: {e}")
    except (GateError, Fatal) as e:
        failure_reason = redact_secrets(str(e), secrets_seen)
        log(f"FAIL: {failure_reason}")
    except Exception as e:  # noqa: BLE001
        failure_reason = redact_secrets(f"{type(e).__name__}: {e}", secrets_seen)
        log(f"FAIL: {failure_reason}")
    finally:
        # Teardown: every SIGINT/SIGTERM/SIGHUP from here on is deferred (the shield is
        # never left; the original handlers are restored at the very end).
        SHIELD.enter()
        try:
            run_dir_removed = False
            report_out_failed = False
            report_committed = False
            summary_failed = False
            summary_written_text: str | None = None
            staged: StagedReport | None = None
            want_report = report_out is not None and not report_out_rejected
            try:
                versions: dict = _skew_install().load_versions()
            except Exception:  # noqa: BLE001
                versions = {}

            def add_teardown_error(msg: str) -> None:
                safe = redact_secrets(msg, secrets_seen)
                teardown_errors.append(safe)
                log(f"FAIL (teardown): {safe}")

            def absorb(phase: str) -> bool:
                nonlocal aborted_signum
                sig = SHIELD.take_pending()
                if sig is None:
                    return False
                if aborted_signum is None:
                    aborted_signum = sig
                msg = f"interrupted by signal {sig} during {phase}"
                if msg not in teardown_errors:
                    add_teardown_error(msg)
                return True

            def compute_ok() -> bool:
                return (failure_reason is None and aborted_signum is None and not teardown_errors and bool(slots)
                        and len(slot_results) == len(slots)
                        and all(r.get("status") == "PASS" for r in slot_results))

            # 1. Safety net: anything still registered is reaped / stopped.
            if active["cluster"] is not None or active["gate"] is not None:
                for err in stop_slot(active["cluster"], active["gate"]):
                    add_teardown_error(err)
            absorb("teardown")
            finished_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

            def build_report_text() -> str:
                nonlocal ok
                ok = compute_ok()
                signoff, blockers = gate_signoff(slot_results, versions)
                if not ok:
                    blockers = ["run status FAIL", *blockers]
                red_slots = []
                flat_steps = []
                for r in slot_results:
                    rr = {k: (redact_secrets(v, secrets_seen) if isinstance(v, str) else v) for k, v in r.items()}
                    rr["steps"] = [{"name": n, "status": st, "detail": redact_secrets(d, secrets_seen)}
                                   for n, st, d in r.get("steps") or []]
                    rr["teardown_errors"] = [redact_secrets(e, secrets_seen) for e in r.get("teardown_errors") or []]
                    red_slots.append(rr)
                    flat_steps.extend({"slot": r["slot"], **x} for x in rr["steps"])
                first_error = failure_reason or next((r.get("error") for r in slot_results if r.get("error")), None)
                report_obj: dict = {
                    "gate": GATE,
                    "run_id": run_id,
                    "work_dir": str(run_wd.path) if run_wd is not None else "",
                    "started_at": started_at,
                    "finished_at": finished_at,
                    "skew_slots": dict(SKEW_SLOTS),
                    "slots_requested": list(slots),
                    "status": "PASS" if ok else "FAIL",
                    "counts_for_gate": bool(ok and signoff),
                    "signoff_blockers": blockers if not (ok and signoff) else [],
                    "cancelled": aborted_signum is not None,
                    "slots": red_slots,
                    "steps": flat_steps,
                    "teardown_errors": list(teardown_errors),
                }
                if first_error is not None:
                    report_obj["error"] = redact_secrets(first_error, secrets_seen)
                if aborted_signum is not None:
                    report_obj["aborted_signal"] = aborted_signum
                return json.dumps(report_obj, indent=2) + "\n"

            def write_summary() -> None:
                nonlocal summary_written_text, summary_failed
                if run_wd is None or run_dir_removed or summary_failed:
                    return
                for _ in range(3):
                    text = build_report_text()
                    if summary_written_text == text:
                        return
                    try:
                        if summary_written_text is None:
                            run_wd.write_new("summary.json", text.encode("utf-8"))
                        else:
                            run_wd.write_atomic("summary.json", text)
                        summary_written_text = text
                    except Exception as e:  # noqa: BLE001
                        summary_failed = True
                        add_teardown_error(f"failed writing summary.json: {e}")
                        return
                    absorb("summary writing")

            # 2. Stage (do NOT publish) a PASS --report-out before the destructive cleanup,
            #    so an unwritable destination still fails the run with the work dir retained.
            ok = compute_ok()
            if want_report and ok:
                try:
                    staged = stage_report(report_out, build_report_text())  # type: ignore[arg-type]
                except Exception as e:  # noqa: BLE001
                    report_out_failed = True
                    add_teardown_error(f"failed writing --report-out {report_out}: {e}")
                absorb("report staging")

            # 3. Work-dir cleanup (pinned identity; refuses a swapped directory).
            ok = compute_ok()
            if run_wd is not None and ok and not args.keep and not args.work_dir:
                try:
                    run_wd.remove_tree()
                    run_dir_removed = True
                except Exception as e:  # noqa: BLE001
                    add_teardown_error(f"failed removing work dir {run_wd.path}: {e}")
                absorb("cleanup")

            # 4. summary.json in a retained work dir, converged with the verdict.
            write_summary()

            # 5. Publish --report-out exactly once, after every cleanup / summary / teardown
            #    check: one os.replace() of a fully written + fsynced temp. A signal pending
            #    at the commit point vetoes a PASS publication (the verdict is rebuilt as FAIL).
            if want_report and not report_out_failed:
                for _ in range(4):
                    absorb("report publication")
                    write_summary()
                    text = build_report_text()
                    verdict_failed = not ok
                    try:
                        if staged is None or staged.text != text:
                            if staged is not None:
                                staged.discard()
                            staged = stage_report(report_out, text)  # type: ignore[arg-type]
                        if staged.commit(may_commit=lambda: verdict_failed or not SHIELD.any_pending()):
                            report_committed = True
                            break
                        staged = None
                    except Exception as e:  # noqa: BLE001
                        staged = None
                        report_out_failed = True
                        add_teardown_error(f"failed writing --report-out {report_out}: {e}")
                        write_summary()
                        break
            if staged is not None and not staged.committed:
                staged.discard()

            # 6. Signals after the verdict is final.
            if report_committed:
                late = SHIELD.take_pending()
                if late is not None:
                    log(f"signal {late} arrived after --report-out was published "
                        f"({'PASS' if ok else 'FAIL'}); verdict and exit status left unchanged")
            elif absorb("teardown"):
                write_summary()

            # The final verdict is recomputed unconditionally (even when the work dir is
            # already gone and write_summary() is a no-op); a requested --report-out that
            # was not published can never yield PASS / exit 0.
            ok = compute_ok()
            if want_report and not report_committed:
                ok = False

            if run_wd is not None and not run_dir_removed:
                log(f"work dir kept: {run_wd.path}")
            for d in (run_wd, run_wd.parent if run_wd is not None else None):
                if d is not None:
                    try:
                        d.close()
                    except OSError:
                        pass

        finally:
            # 7. Restore the original signal handlers.
            for s, h in old_handlers.items():
                try:
                    signal.signal(s, h)
                except (OSError, ValueError):
                    pass
            SHIELD.reset()

    if aborted_signum is not None:
        log(f"FAIL {GATE}: cancelled by signal {aborted_signum}; status=FAIL, counts_for_gate=false")
        return 128 + aborted_signum
    if ok:
        signoff, blockers = gate_signoff(slot_results, versions)
        scope = ("counts for gate sign-off (all skew slots)" if signoff
                 else "PARTIAL run, does NOT count for gate sign-off: " + "; ".join(blockers))
        log(f"PASS {GATE}: cordon, uncordon and drain (PDB 429, DaemonSet skip, graceful termination, "
            f"rescheduling) green on release rustkube-server-single + rustkube agent with kubectl "
            + ", ".join(f"{r['kubectl']} ({r['role']})" for r in slot_results) + f"; {scope}")
        return 0
    unpublished = (f"; --report-out {report_out} NOT published"
                   if want_report and not report_committed else "")
    log(f"FAIL {GATE}: status=FAIL, counts_for_gate=false{unpublished}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
