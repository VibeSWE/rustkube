#!/usr/bin/env python3
"""Phase-2 test-gate `test-kubectl-drain-cordon`: real, unmodified
`kubectl v1.37.3` `cordon` / `uncordon` / `drain` against a real two-node
RustKube cluster built from the SHIPPED release binaries:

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

Every check is an explicit `if ...: raise GateError` (never `assert`), so the
gate is identical under `PYTHONOPTIMIZE=1`.
"""

from __future__ import annotations

import argparse
import base64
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
KUBECTL_SLOT = "1.37"
KUBECTL_VERSION = "v1.37.3"

CP_NODE = "rk-drain-cp"
WORKER_NODE = "rk-drain-worker"
WORKER_POD_CIDR = "10.244.1.0/24"
NS = "drain-gate"
IMAGE = "registry.k8s.io/pause:3.10"

TAINT_UNSCHEDULABLE = "node.kubernetes.io/unschedulable"
PDB_VIOLATION = "Cannot evict pod as it would violate the pod's disruption budget."
HOSTNAME_LABEL = "kubernetes.io/hostname"
READINESS_GATE = "drain-gate.rustkube.io/ready"

_EXCLUSIVE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
_READ_NOFOLLOW_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)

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
                        worker_node: str = WORKER_NODE) -> int:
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
    want = sorted(f"{NS}/{n}" for n in original_web)
    mine = sorted({x for x in parsed["evicting"] if x.startswith(f"{NS}/")})
    check(mine == want, f"evicting {parsed['evicting']} != {want}")
    check(sorted(set(parsed["evicted"])) == sorted(original_web),
          f"evicted {parsed['evicted']} != {sorted(original_web)}")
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


def create_run_dir(base_work_dir: str | None) -> tuple[Path, str]:
    """Create a fresh private 0700 per-run directory and return `(run_dir, run_id)`."""
    run_id = f"run-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(6)}"
    if base_work_dir:
        base = Path(base_work_dir)
        if base.is_symlink():
            raise GateError(f"refusing symlink --work-dir: {base}")
        base.mkdir(parents=True, mode=0o700, exist_ok=True)
        if base.is_symlink() or not base.is_dir():
            raise GateError(f"--work-dir is not a real directory: {base}")
        run_dir = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=str(base)))
    else:
        run_dir = Path(tempfile.mkdtemp(prefix=f"rk-drain-cordon-{run_id}-"))
    os.chmod(run_dir, 0o700)
    st = os.lstat(run_dir)
    check(not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700,
          f"per-run dir {run_dir} is not a private 0700 directory")
    return run_dir, run_id


def validate_report_out_path(dest: Path) -> None:
    """Reject symlink or directory destinations for `--report-out`."""
    if dest.is_symlink():
        raise GateError(f"refusing symlink --report-out destination: {dest}")
    if dest.exists() and dest.is_dir():
        raise GateError(f"--report-out destination is a directory: {dest}")


def write_report_atomic(dest: Path, text: str) -> None:
    """Atomically write `text` to `dest` via an exclusive 0600 temp file
    (`O_CREAT|O_EXCL|O_NOFOLLOW`) + fsync + `os.replace()`, refusing symlink destinations."""
    validate_report_out_path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp: Path | None = None
    try:
        for _ in range(16):
            cand = dest.parent / f".{dest.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(cand, _EXCLUSIVE_FLAGS, 0o600)
            except FileExistsError:
                continue
            tmp = cand
            try:
                os.fchmod(fd, 0o600)
                f = os.fdopen(fd, "w", encoding="utf-8")
            except BaseException:
                os.close(fd)
                raise
            with f:
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
            break
        else:
            raise GateError(f"could not allocate exclusive temp file in {dest.parent}")
        validate_report_out_path(dest)
        os.replace(tmp, dest)
        tmp = None
    finally:
        if tmp is not None:
            try:
                tmp.unlink()
            except OSError:
                pass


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
                   readiness_gate: str | None = None) -> dict:
    spec: dict = {"containers": [_container()], "terminationGracePeriodSeconds": 0}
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
                 secrets_to_mask: Iterable[str] = ()) -> None:
        self.name = name
        self.argv = argv
        self.log_path = log_path
        self._secrets: list[str] = (
            secrets_to_mask if isinstance(secrets_to_mask, list) else list(secrets_to_mask)
        )
        self._log_lock = threading.Lock()
        self._log_closed = False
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
            return "\n".join(read_text_nofollow(self.log_path).splitlines()[-n:])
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
                 secrets_to_mask: Iterable[str] = ()) -> None:
        binary_path = Path(binary)
        check(binary_path.is_absolute(), f"kubectl binary path must be absolute: {binary!r}")
        self.binary = binary_path
        self.kubeconfig = kubeconfig
        self.secrets: list[str] = secrets_to_mask if isinstance(secrets_to_mask, list) else list(secrets_to_mask)
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "KUBECONFIG": str(kubeconfig),
                    "LANG": "C", "LC_ALL": "C"}

    def argv(self, *args: str) -> list[str]:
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
    def __init__(self, bin_dir: Path, kubectl_bin: Path, work: Path) -> None:
        self.bin_dir = bin_dir
        self.kubectl_bin = kubectl_bin
        self.work = work
        self.server: Proc | None = None
        self.agent: Proc | None = None
        self.k: Kubectl | None = None
        self.secrets: list[str] = []

    def start(self) -> Kubectl:
        for b in ("rustkube-server-single", "rustkube"):
            check(os.access(self.bin_dir / b, os.X_OK), f"missing executable {self.bin_dir / b}")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.work),
               "RUST_LOG": os.environ.get("RUST_LOG", "warn")}
        token = make_bootstrap_token()
        self.secrets.append(token)
        token_file = self.work / "bootstrap-token"
        with open_exclusive_private(token_file, "w", 0o600) as f:
            f.write(f"# {GATE}\n{token}\n")
        api_port, metrics_port = free_port(), free_port()
        data = self.work / "server"
        log(f"starting rustkube-server-single (node {CP_NODE}, https://127.0.0.1:{api_port}, agent-join)")
        self.server = Proc("server", server_argv(self.bin_dir, data, api_port, metrics_port, token_file),
                           self.work / "server.log", env, secrets_to_mask=self.secrets)
        kubeconfig = data / "admin.kubeconfig"

        def server_up() -> bool:
            if not self.server or not self.server.alive():
                tail = redact_secrets(self.server.tail() if self.server else "", self.secrets)
                raise Fatal(f"rustkube-server-single exited early:\n{tail}")
            return kubeconfig.is_file()

        wait_until("admin.kubeconfig", server_up, STARTUP_TIMEOUT_S, 0.25)
        k = Kubectl(self.kubectl_bin, kubeconfig, self.work, secrets_to_mask=self.secrets)
        self.k = k

        def readyz() -> bool:
            server_up()
            r = k.run("get", "--raw", "/readyz", timeout=10)
            return r.returncode == 0 and r.stdout.strip() == "ok"

        wait_until("/readyz == ok", readyz, STARTUP_TIMEOUT_S, 0.25)
        log("apiserver /readyz = ok")

        # Write the worker bootstrap kubeconfig directly in Python (private 0600
        # exclusive file; the bootstrap token never appears in any subprocess argv).
        ca_b64 = k.ok("config", "view", "--raw", "--minify", "-o",
                      "jsonpath={.clusters[0].cluster.certificate-authority-data}").strip()
        bk = self.work / "bootstrap.kubeconfig"
        server_url = f"https://127.0.0.1:{api_port}"
        write_bootstrap_kubeconfig(bk, server_url, ca_b64, token)

        log(f"starting rustkube agent (node {WORKER_NODE}, CSR TLS bootstrap)")
        self.agent = Proc("agent", agent_argv(self.bin_dir, self.work / "agent", bk), self.work / "agent.log",
                          env, secrets_to_mask=self.secrets)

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
        """Stop agent then server. Each child stop is wrapped in its own
        `try/except BaseException` so a failure or `Interrupted` in one never
        skips stopping the other. Returns `(teardown_errors, interrupted_signum)`."""
        errors: list[str] = []
        interrupted_sig: int | None = None
        for p in (self.agent, self.server):
            if p is None:
                continue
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
        return errors, interrupted_sig

    def diagnostics(self) -> str:
        parts = []
        for p in (self.server, self.agent):
            if p is not None:
                parts.append(f"--- {p.name} log tail ({p.log_path}) ---\n{redact_secrets(p.tail(), self.secrets)}")
        return "\n".join(parts)


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


class Gate:
    DRAIN_POLL_INTERVAL_S: float = 0.25
    DRAIN_BLOCKED_TIMEOUT_S: float = 60.0

    def __init__(self, k: Kubectl, work: Path) -> None:
        self.k = k
        self.work = work
        self.results: list[tuple[str, str, str]] = []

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

    # -- steps -------------------------------------------------------------

    def test_versions_and_discovery(self) -> str:
        cv = json.loads(self.k.ok("version", "--client", "-o", "json"))["clientVersion"]["gitVersion"]
        check(cv == KUBECTL_VERSION, f"kubectl client {cv!r} != pinned {KUBECTL_VERSION}")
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
        self.k.ok("uncordon", CP_NODE)
        st = wait_until("web-pdb status observed (2 healthy, 0 disruptions allowed)",
                        lambda: (lambda s: s if s["observed"] and s["currentHealthy"] == 2 and s["desiredHealthy"] == 2
                                 and s["expectedPods"] == 2 and s["disruptionsAllowed"] == 0 else None)(self.pdb("web-pdb")))
        self.original_web = {p["metadata"]["name"]: p["metadata"]["uid"] for p in web}
        self.worker_ds = next((p["metadata"]["name"], p["metadata"]["uid"]) for p in ds if pod_node(p) == WORKER_NODE)
        return f"web {sorted(self.original_web)} on {WORKER_NODE}; DaemonSet Pod {self.worker_ds[0]}; web-pdb {st}"

    def test_eviction_429(self) -> str:
        victim = sorted(self.original_web)[0]
        body = self.work / "eviction.json"
        with open_exclusive_private(body, "w", 0o600) as f:
            f.write(json.dumps(eviction_body(NS, victim)))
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
        check(node_unschedulable(self.k.node(WORKER_NODE)), "drain did not cordon the node before refusing")
        return "refused: DaemonSet-managed + local-storage Pods listed, node cordoned, 0 Pods evicted"

    def test_drain(self) -> str:
        out_path, err_path = self.work / "drain.out", self.work / "drain.err"
        argv = self.k.argv("drain", WORKER_NODE, "--ignore-daemonsets", "--delete-emptydir-data",
                           f"--timeout={DRAIN_TIMEOUT_S}s")
        original_uids = set(self.original_web.values())
        with open_exclusive_private(out_path, "w", 0o600) as fo, open_exclusive_private(err_path, "w", 0o600) as fe:
            drain = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=fo, stderr=fe, env=self.k.env,
                                     text=True, start_new_session=True)
            try:
                # Phase 1: While PDB minAvailable=2 forbids disruption, require >= 2
                # consecutive 429 rejections for the SAME Pod (proving kubectl actually
                # retried, not just one initial 429 for each of the two web Pods).
                def same_pod_retried() -> bool:
                    if drain.poll() is not None:
                        raise InvariantError(
                            f"drain exited rc={drain.returncode} while the PDB forbids eviction: "
                            f"{read_text_nofollow(err_path)[-1500:]!r}"
                        )
                    parsed_now = parse_drain_output(read_text_nofollow(out_path), read_text_nofollow(err_path))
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
                    parse_drain_output(read_text_nofollow(out_path), read_text_nofollow(err_path))["retries"]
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
                        parse_drain_output(read_text_nofollow(out_path), read_text_nofollow(err_path))["retries"]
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

                def drain_done() -> int | None:
                    check_drain_availability(self.k.pods("app=web"), original_uids, min_available=1)
                    code = drain.poll()
                    return code if code is not None else None

                rc = wait_until("kubectl drain to finish after first replacement became Ready",
                                lambda: (lambda c: (True, c) if c is not None else None)(drain_done()),
                                DRAIN_TIMEOUT_S + 30, self.DRAIN_POLL_INTERVAL_S)[1]
            finally:
                if drain.poll() is None:
                    try:
                        os.killpg(drain.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    drain.wait()

        stdout, stderr = read_text_nofollow(out_path), read_text_nofollow(err_path)
        check(rc == 0, f"kubectl drain rc={rc}: {stderr[-2000:]!r}")
        p = parse_drain_output(stdout, stderr)
        n429 = verify_drain_output(p, self.original_web, self.worker_ds[0], WORKER_NODE)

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
                f"evicted {sorted(p['evicted'])} via pods/eviction; skipped DaemonSet Pod "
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
        self.step("discovery: kubectl v1.37.3, pods/eviction + PDB served", self.test_versions_and_discovery)
        self.step("kubectl cordon blocks scheduling", self.test_cordon)
        self.step("kubectl uncordon re-enables scheduling", self.test_uncordon)
        self.step("setup: Deployment + emptyDir + DaemonSet + blocking PDB on the worker", self.setup_drain_workload)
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


def expected_kubectl_sha256(plat: str | None = None) -> str:
    """Return the pinned platform SHA-256 digest for `KUBECTL_VERSION` from versions.json."""
    skew_install = _skew_install()
    versions = skew_install.load_versions()
    spec = versions["kubectl"][KUBECTL_SLOT]
    check(spec.get("version") == KUBECTL_VERSION,
          f"versions.json kubectl[{KUBECTL_SLOT!r}] version {spec.get('version')!r} != {KUBECTL_VERSION!r}")
    target_plat = plat or skew_install.host_platform()
    art = (spec.get("artifacts") or {}).get(target_plat)
    check(art is not None and bool(art.get("sha256")),
          f"no pinned kubectl {KUBECTL_VERSION} SHA-256 for platform {target_plat}")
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


def verify_kubectl_pin(path: Path, plat: str | None = None) -> str:
    """Verify `path` is an executable regular file matching the pinned `KUBECTL_VERSION` SHA-256."""
    resolved = _canonical_kubectl_path(path)
    expected = expected_kubectl_sha256(plat=plat)
    got = _skew_install().sha256_file(resolved)
    check(got == expected,
          f"kubectl binary {resolved} SHA-256 {got} does not match pinned {KUBECTL_VERSION} digest {expected}")
    return got


def _stage_verified_kubectl(src: Path, stage_dir: Path, plat: str | None = None) -> tuple[Path, str]:
    """Copy `src` into a private immutable 0500 file in `stage_dir` while computing
    SHA-256 over the exact staged bytes, preventing TOCTOU and PATH lookup."""
    expected = expected_kubectl_sha256(plat=plat)
    staged = stage_dir / "kubectl"
    h = hashlib.sha256()
    try:
        with src.open("rb") as fin, open_exclusive_private(staged, "wb", 0o700) as fout:
            while True:
                buf = fin.read(65536)
                if not buf:
                    break
                h.update(buf)
                fout.write(buf)
            fout.flush()
            os.fsync(fout.fileno())
            os.fchmod(fout.fileno(), 0o500)
    except BaseException:
        try:
            staged.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    got = h.hexdigest()
    if got != expected:
        try:
            staged.unlink(missing_ok=True)
        except OSError:
            pass
        raise GateError(
            f"kubectl binary {src} SHA-256 {got} does not match pinned {KUBECTL_VERSION} digest {expected}"
        )
    return staged.resolve(strict=True), got


def resolve_kubectl(explicit: str | None, plat: str | None = None,
                    *, stage_dir: Path | None = None) -> tuple[Path, str]:
    if explicit:
        resolved = _canonical_kubectl_path(explicit)
    else:
        skew_install = _skew_install()
        raw = skew_install.resolve(skew_install.default_cache_dir(), "kubectl", KUBECTL_SLOT)
        resolved = _canonical_kubectl_path(raw)
    if stage_dir is not None:
        return _stage_verified_kubectl(resolved, stage_dir, plat=plat)
    return resolved, verify_kubectl_pin(resolved, plat=plat)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=f"{GATE}: kubectl cordon/uncordon/drain against release RustKube")
    ap.add_argument("--bin-dir", required=True, help="dir with release rustkube-server-single and rustkube")
    ap.add_argument("--kubectl",
                    help=f"kubectl binary (verified against pinned {KUBECTL_VERSION} platform SHA-256)")
    ap.add_argument("--work-dir",
                    help="parent work dir (each invocation runs in a fresh private 0700 subdir inside it)")
    ap.add_argument("--report-out",
                    help="path to write final JSON summary atomically (0600 temp + os.replace; refuses symlinks)")
    ap.add_argument("--keep", action="store_true", help="keep the per-run work dir")
    args = ap.parse_args(argv)

    in_teardown = False
    deferred_signal: int | None = None

    def on_signal(signum: int, _frame: object) -> None:
        nonlocal deferred_signal
        if in_teardown:
            if deferred_signal is None:
                deferred_signal = signum
            return
        raise Interrupted(signum)

    old = {s: signal.signal(s, on_signal) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    report_out = Path(args.report_out) if args.report_out else None
    report_out_rejected = False
    run_dir: Path | None = None
    run_id = ""
    kubectl_sha256 = ""
    cluster: Cluster | None = None
    gate: Gate | None = None
    gate_ok = False
    aborted_signum: int | None = None
    failure_reason: str | None = None
    teardown_errors: list[str] = []
    diagnostics_printed = False
    ok = False

    try:
        if report_out is not None:
            try:
                validate_report_out_path(report_out)
            except GateError:
                report_out_rejected = True
                raise
        run_dir, run_id = create_run_dir(args.work_dir)
        kubectl, kubectl_sha256 = resolve_kubectl(args.kubectl, stage_dir=run_dir)
        cluster = Cluster(Path(args.bin_dir).resolve(), kubectl, run_dir)
        k = cluster.start()
        gate = Gate(k, run_dir)
        gate.run_all()
        gate_ok = True
    except (GateError, Fatal) as e:
        active_secrets = cluster.secrets if cluster is not None else ()
        failure_reason = redact_secrets(str(e), active_secrets)
        log(f"FAIL: {failure_reason}")
        if cluster is not None:
            print(cluster.diagnostics(), file=sys.stderr)
            diagnostics_printed = True
    except Interrupted as e:
        aborted_signum = e.signum
        failure_reason = str(e)
        log(f"ABORTED: {e}")
    except Exception as e:
        active_secrets = cluster.secrets if cluster is not None else ()
        failure_reason = redact_secrets(f"{type(e).__name__}: {e}", active_secrets)
        log(f"FAIL: {failure_reason}")
        if cluster is not None:
            print(cluster.diagnostics(), file=sys.stderr)
            diagnostics_printed = True
    finally:
        in_teardown = True
        active_secrets = cluster.secrets if cluster is not None else ()

        def absorb_deferred_signal(phase: str) -> bool:
            nonlocal aborted_signum, deferred_signal, ok
            if deferred_signal is not None:
                sig = deferred_signal
                deferred_signal = None
                if aborted_signum is None:
                    aborted_signum = sig
                msg = f"interrupted by signal {sig} during {phase}"
                if msg not in teardown_errors:
                    teardown_errors.append(msg)
                    log(f"FAIL (teardown): {msg}")
                ok = False
                return True
            return False

        # 1. Stop every child process in its own isolated try/except.
        if cluster is not None:
            try:
                stop_errors, stop_sig = cluster.stop()
                for err in stop_errors:
                    safe_err = redact_secrets(err, active_secrets)
                    teardown_errors.append(safe_err)
                    log(f"FAIL (teardown): {safe_err}")
                if stop_sig is not None and aborted_signum is None:
                    aborted_signum = stop_sig
            except BaseException as e:  # noqa: BLE001
                if isinstance(e, Interrupted) and aborted_signum is None:
                    aborted_signum = e.signum
                safe_err = redact_secrets(f"cluster.stop() failed: {e}", active_secrets)
                teardown_errors.append(safe_err)
                log(f"FAIL (teardown): {safe_err}")

        # Capture any signal that arrived while stopping child processes.
        absorb_deferred_signal("teardown")

        ok = gate_ok and aborted_signum is None and not teardown_errors
        if not ok and teardown_errors and cluster is not None and not diagnostics_printed:
            try:
                print(cluster.diagnostics(), file=sys.stderr)
                diagnostics_printed = True
            except Exception:
                pass

        finished_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        steps = gate.results if gate is not None else []
        redacted_steps = [
            {"name": n, "status": s, "detail": redact_secrets(d, active_secrets)}
            for n, s, d in steps
        ]
        redacted_failure = redact_secrets(failure_reason, active_secrets) if failure_reason is not None else None

        def build_report_text() -> str:
            nonlocal ok
            ok = gate_ok and aborted_signum is None and not teardown_errors
            report_obj: dict = {
                "gate": GATE,
                "run_id": run_id,
                "work_dir": str(run_dir) if run_dir is not None else "",
                "started_at": started_at,
                "finished_at": finished_at,
                "kubectl": KUBECTL_VERSION,
                "kubectl_sha256": kubectl_sha256,
                "status": "PASS" if ok else "FAIL",
                "cancelled": aborted_signum is not None,
                "steps": redacted_steps,
                "teardown_errors": list(teardown_errors),
            }
            if redacted_failure is not None:
                report_obj["error"] = redacted_failure
            if aborted_signum is not None:
                report_obj["aborted_signal"] = aborted_signum
            return json.dumps(report_obj, indent=2) + "\n"

        report_out_written_text: str | None = None
        report_out_failed = False
        summary_created = False
        summary_written_text: str | None = None
        summary_failed = False
        run_dir_removed = False

        # 2. Publish --report-out before writing summary.json (so if --report-out fails,
        # summary.json records FAIL instead of stale PASS, and run_dir is retained).
        if report_out is not None and not report_out_rejected:
            text = build_report_text()
            try:
                write_report_atomic(report_out, text)
                report_out_written_text = text
            except Exception as e:
                report_out_failed = True
                err_msg = redact_secrets(f"failed writing --report-out {report_out}: {e}", active_secrets)
                teardown_errors.append(err_msg)
                ok = False
                log(f"FAIL (teardown): {err_msg}")
            absorb_deferred_signal("report writing")

        # 3. Run work-directory cleanup BEFORE finalizing PASS (when not keeping workdir).
        # If cleanup fails (e.g. PermissionError) or a signal arrives during cleanup, fail
        # the run, retain/report the work directory, and rewrite reports to FAIL below.
        ok = gate_ok and aborted_signum is None and not teardown_errors
        if run_dir is not None and ok and not args.keep and not args.work_dir:
            try:
                shutil.rmtree(run_dir)
                run_dir_removed = True
            except Exception as e:
                err_msg = redact_secrets(f"failed removing work dir {run_dir}: {e}", active_secrets)
                teardown_errors.append(err_msg)
                ok = False
                log(f"FAIL (teardown): {err_msg}")
            absorb_deferred_signal("cleanup")

        # 4. Write summary.json (if run_dir is retained) and converge both summary.json
        # and --report-out so any failure or deferred signal during cleanup or report
        # writing is reflected as status="FAIL" (with cancelled=true on signal).
        for _ in range(3):
            absorb_deferred_signal("teardown")
            text = build_report_text()
            changed = False

            if run_dir is not None and not run_dir_removed and not summary_failed and run_dir.exists():
                if summary_written_text != text:
                    summary_path = run_dir / "summary.json"
                    try:
                        if not summary_created:
                            with open_exclusive_private(summary_path, "w", 0o600) as f:
                                f.write(text)
                                f.flush()
                                os.fsync(f.fileno())
                            summary_created = True
                        else:
                            write_report_atomic(summary_path, text)
                        summary_written_text = text
                    except Exception as e:
                        summary_failed = True
                        err_msg = redact_secrets(f"failed writing summary.json: {e}", active_secrets)
                        teardown_errors.append(err_msg)
                        ok = False
                        log(f"FAIL (teardown): {err_msg}")
                        changed = True
                    if absorb_deferred_signal("summary writing"):
                        changed = True

            text = build_report_text()
            if report_out is not None and not report_out_rejected and not report_out_failed:
                if report_out_written_text != text:
                    try:
                        write_report_atomic(report_out, text)
                        report_out_written_text = text
                    except Exception as e:
                        report_out_failed = True
                        err_msg = redact_secrets(f"failed writing --report-out {report_out}: {e}", active_secrets)
                        teardown_errors.append(err_msg)
                        ok = False
                        log(f"FAIL (teardown): {err_msg}")
                        changed = True
                    if absorb_deferred_signal("report writing"):
                        changed = True

            if not changed and build_report_text() == text:
                break

        if run_dir is not None and not run_dir_removed:
            log(f"work dir kept: {run_dir}")

        # Final deferred-signal check before restoring original signal handlers.
        if absorb_deferred_signal("teardown"):
            final_text = build_report_text()
            if run_dir is not None and not run_dir_removed and not summary_failed and run_dir.exists():
                try:
                    write_report_atomic(run_dir / "summary.json", final_text)
                except Exception:
                    pass
            if report_out is not None and not report_out_rejected and not report_out_failed:
                try:
                    write_report_atomic(report_out, final_text)
                except Exception:
                    pass

        ok = gate_ok and aborted_signum is None and not teardown_errors

        # 5. Restore original signal handlers.
        for s, h in old.items():
            try:
                signal.signal(s, h)
            except (OSError, ValueError):
                pass

    if aborted_signum is not None:
        return 128 + aborted_signum
    if ok:
        log(f"PASS {GATE}: cordon, uncordon and drain (PDB 429, DaemonSet skip, rescheduling) green "
            f"on release rustkube-server-single + rustkube agent with kubectl {KUBECTL_VERSION}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
