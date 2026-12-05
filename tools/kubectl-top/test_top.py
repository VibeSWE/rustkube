#!/usr/bin/env python3
"""Phase-2 test-gate `test-kubectl-top`: live unmodified `kubectl top node` /
`kubectl top pod` (v1.36 / v1.37 / v1.38 skew matrix) against live HTTPS
`rk-apiserver` serving the built-in `metrics.k8s.io/v1beta1` engine
(`rk-metrics-api`) through its authentication, RBAC, discovery and
aggregation layer (`v1beta1.metrics.k8s.io` local `APIService`).

The harness (`client_go_harness --metrics-fixture`) feeds the engine one
in-process kubelet `/metrics/resource` source per fixture node whose CPU
counters advance at a constant, exactly known rate (`FIXTURE` below is the
single source of truth: it is written to the harness's fixture file, the
Node / Pod objects are created from it and every expected value, percentage
and sort order is computed from it). So every assertion is exact:

  1. Discovery: `metrics.k8s.io/v1beta1` `nodes` / `pods` in
     `api-resources`, the automanaged `v1beta1.metrics.k8s.io` `APIService`
     (`Local`, `Available=True`), raw `NodeMetrics` / `PodMetrics` JSON.
  2. `kubectl top node`: all nodes (a Node without metrics prints
     `<unknown>`), a single node, `-l`, `--no-headers`, `--show-capacity`,
     exact `CPU(cores)` / `MEMORY(bytes)` and `CPU%` / `MEMORY%` against
     `status.allocatable` (or `status.capacity`), `--sort-by=cpu|memory`
     with distinct non-trivial orders.
  3. `kubectl top pod`: default namespace (empty), `-n`, `-A`, a single pod,
     `--containers`, `--sum`, `-l` (equality and set-based),
     `--field-selector`, `--no-headers`, `--sort-by=cpu|memory` for pods and
     for containers within pods.
  4. Negotiation: default protobuf-preferring `Accept` vs
     `--use-protocol-buffers=false`, both answered as JSON with identical
     output.
  5. Errors: unknown node / pod (NotFound), a Node / Pod without metrics
     (`nodemetrics` / `podmetrics` NotFound), a namespace whose pods have no
     metrics yet, invalid `--sort-by`, RBAC: no metrics access, metrics
     access without core `nodes` list, namespace-scoped metrics access.
  6. Zero storage writes: the store revision is identical before and after
     every slot's whole `kubectl top` sweep (metrics reads never write).
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import select
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"

sys.path.insert(0, str(SKEW_DIR))
from skewharness import install as skew_install  # noqa: E402
from skewharness.cli import Interrupted, SignalGuard  # noqa: E402
from skewharness.util import kill_children, kill_process_group, run_in_group  # noqa: E402

DEFAULT_STARTUP_TIMEOUT_S = 60.0
GATE = "test-kubectl-top"
MI = 1024 * 1024
KI = 1024
GI = 1024 * MI

METRICS_PREFIX = "/apis/metrics.k8s.io/v1beta1"
PROTOBUF = "application/vnd.kubernetes.protobuf"

# ---------------------------------------------------------------------------
# The fixture: Node objects (labels, capacity, allocatable), their metrics
# sources, and pods / containers with constant CPU rates and working sets.
# Values are chosen so that name, CPU and memory orders all differ.
# ---------------------------------------------------------------------------

POOL = "top.rustkube.io/pool"

NODES: dict[str, dict] = {
    "top-node-a": {
        "labels": {POOL: "gold", "top.rustkube.io/zone": "z1"},
        "capacity": {"cpu": "4", "memory": "16Gi", "pods": "110"},
        "allocatable": {"cpu": "3900m", "memory": "15Gi", "pods": "110"},
        "cpu_m": 1250,
        "memory": 3 * GI,
    },
    "top-node-b": {
        "labels": {POOL: "silver", "top.rustkube.io/zone": "z2"},
        "capacity": {"cpu": "2", "memory": "8Gi", "pods": "110"},
        "allocatable": {"cpu": "1800m", "memory": "7680Mi", "pods": "110"},
        "cpu_m": 300,
        "memory": 6 * GI,
    },
    "top-node-c": {
        "labels": {POOL: "gold", "top.rustkube.io/zone": "z2"},
        "capacity": {"cpu": "8", "memory": "32Gi", "pods": "110"},
        "allocatable": {"cpu": "7500m", "memory": "30Gi", "pods": "110"},
        "cpu_m": 2700,
        "memory": 512 * MI + 300 * KI,
    },
    # A registered node whose kubelet has no metrics yet: `<unknown>`.
    "top-node-d": {
        "labels": {POOL: "silver", "top.rustkube.io/zone": "z3"},
        "capacity": {"cpu": "2", "memory": "4Gi", "pods": "110"},
        "allocatable": {"cpu": "2", "memory": "4Gi", "pods": "110"},
        "cpu_m": None,
        "memory": None,
    },
}

NS_ALPHA = "top-alpha"
NS_BETA = "top-beta"
NS_NOMETRICS = "top-nometrics"
NS_EMPTY = "top-empty"

# (namespace, pod) -> node, labels, [(container, cpu_m, memory_bytes)].
PODS: dict[tuple[str, str], dict] = {
    (NS_ALPHA, "db-0"): {
        "node": "top-node-c",
        "labels": {"app": "db", "tier": "backend"},
        "containers": [
            ("db", 900, 64 * MI),
            ("exporter", 30, 40 * MI),
            ("backup", 5, 700 * MI),
        ],
    },
    (NS_ALPHA, "web-0"): {
        "node": "top-node-a",
        "labels": {"app": "web", "tier": "frontend"},
        "containers": [
            ("app", 400, 200 * MI),
            ("sidecar", 15, 300 * MI + 700 * KI),
        ],
    },
    (NS_ALPHA, "web-1"): {
        "node": "top-node-c",
        "labels": {"app": "web", "tier": "frontend"},
        "containers": [("app", 520, 900 * MI)],
    },
    (NS_BETA, "batch-0"): {
        "node": "top-node-b",
        "labels": {"app": "batch", "tier": "worker"},
        "containers": [("worker", 1800, 100 * MI)],
    },
    (NS_BETA, "cache-0"): {
        "node": "top-node-b",
        "labels": {"app": "cache", "tier": "backend"},
        "containers": [("redis", 250, 1200 * MI)],
    },
}

# Pods that exist in storage but have no metrics.
PODS_WITHOUT_METRICS: dict[tuple[str, str], dict] = {
    (NS_ALPHA, "pending-0"): {"node": None, "labels": {"app": "pending"}},
    (NS_NOMETRICS, "fresh-0"): {"node": "top-node-d", "labels": {"app": "fresh"}},
}

# RBAC (impersonated users; all objects are created before the read sweep).
VIEWER = "top-viewer"
METRICS_ONLY = "top-metrics-only"
NS_VIEWER = "top-ns-viewer"
READER = "rustkube-reader"


def expect(cond: object, msg: object = "assertion failed") -> None:
    """Always-on check that cannot be stripped by `python3 -O` / `PYTHONOPTIMIZE`."""
    if not cond:
        raise AssertionError(str(msg))


def expect_fail(res: subprocess.CompletedProcess[str], context: str) -> None:
    """Strict negative exit check: a clean non-zero exit (`0 < rc < 124`)."""
    expect(
        0 < res.returncode < 124,
        f"{context}: expected clean failure (0 < rc < 124), got rc={res.returncode} "
        f"stdout={res.stdout!r} stderr={res.stderr!r}",
    )


def expect_ok(res: subprocess.CompletedProcess[str], context: str) -> None:
    expect(
        res.returncode == 0,
        f"{context}: rc={res.returncode} stdout={res.stdout!r} stderr={res.stderr!r}",
    )


# ---------------------------------------------------------------------------
# Quantities and kubectl's own arithmetic (k8s.io/kubectl/pkg/metricsutil)
# ---------------------------------------------------------------------------

_BIN_SUFFIX = {"Ki": 1024, "Mi": 1024**2, "Gi": 1024**3, "Ti": 1024**4, "Pi": 1024**5, "Ei": 1024**6}
_DEC_SUFFIX = {
    "n": (1, 10**9),
    "u": (1, 10**6),
    "m": (1, 10**3),
    "": (1, 1),
    "k": (10**3, 1),
    "M": (10**6, 1),
    "G": (10**9, 1),
    "T": (10**12, 1),
    "P": (10**15, 1),
    "E": (10**18, 1),
}


def parse_quantity_nano(q: str) -> int:
    """An exact (integer) `resource.Quantity` in nano-units (integer mantissas only)."""
    q = q.strip()
    for suf, mult in _BIN_SUFFIX.items():
        if q.endswith(suf):
            return int(q[: -len(suf)]) * mult * 10**9
    num = q
    suf = ""
    if q and q[-1] in "numkMGTPE":
        num, suf = q[:-1], q[-1]
    mul, div = _DEC_SUFFIX[suf]
    nano = int(num) * mul * 10**9
    expect(nano % div == 0, f"inexact quantity {q!r}")
    return nano // div


def milli_value(q: str) -> int:
    """`Quantity.MilliValue()` (rounds up)."""
    nano = parse_quantity_nano(q)
    return -((-nano) // 10**6)


def cpu_cell(cpu_m: int) -> str:
    return f"{cpu_m}m"


def mem_cell(memory: int) -> str:
    return f"{memory // MI}Mi"


def pct_cell(used_milli: int, avail_milli: int) -> str:
    """`int64(float64(used.MilliValue()) / float64(avail.MilliValue()) * 100)` + `%`."""
    return f"{int(float(used_milli) / float(avail_milli) * 100)}%"


def pod_totals(key: tuple[str, str]) -> tuple[int, int]:
    cs = PODS[key]["containers"]
    return sum(c[1] for c in cs), sum(c[2] for c in cs)


def fixture_document() -> dict:
    nodes = []
    for name, n in NODES.items():
        if n["cpu_m"] is None:
            continue
        pods = []
        for (ns, pod), p in PODS.items():
            if p["node"] != name:
                continue
            pods.append(
                {
                    "namespace": ns,
                    "name": pod,
                    "containers": [
                        {"name": c, "cpu_millicores": cpu, "memory_bytes": mem}
                        for c, cpu, mem in p["containers"]
                    ],
                }
            )
        nodes.append(
            {"name": name, "cpu_millicores": n["cpu_m"], "memory_bytes": n["memory"], "pods": pods}
        )
    return {"nodes": nodes}


# ---------------------------------------------------------------------------
# kubectl top output parsing
# ---------------------------------------------------------------------------


def table(stdout: str, *, headers: bool = True) -> tuple[list[str], list[list[str]]]:
    lines = [ln for ln in stdout.splitlines() if ln.strip()]
    if headers:
        expect(lines, f"expected a header line, got {stdout!r}")
        return lines[0].split(), [ln.split() for ln in lines[1:]]
    return [], [ln.split() for ln in lines]


def split_sum(rows: list[list[str]]) -> tuple[list[list[str]], list[str]]:
    """Separates `--sum`'s trailing `________` rule and total row."""
    expect(len(rows) >= 2, f"--sum: expected rule + total rows, got {rows!r}")
    rule, total = rows[-2], rows[-1]
    expect(
        rule and all(t == "________" for t in rule) and len(rule) == 2,
        f"--sum: expected a two-cell `________` rule, got {rule!r}",
    )
    return rows[:-2], total


NODE_HEADERS = {
    "cpu": ("CPU(cores)",),
    "cpu_pct": ("CPU(%)", "CPU%"),
    "mem": ("MEMORY(bytes)",),
    "mem_pct": ("MEMORY(%)", "MEMORY%"),
}


def node_header_index(header: list[str]) -> dict[str, int]:
    expect(header and header[0] == "NAME", f"top node header: {header!r}")
    idx: dict[str, int] = {}
    for key, names in NODE_HEADERS.items():
        hits = [i for i, h in enumerate(header) if h in names]
        expect(len(hits) == 1, f"top node header lacks {names}: {header!r}")
        idx[key] = hits[0]
    expect(len(header) == 5, f"top node header has extra columns: {header!r}")
    return idx


def expected_node_row(name: str, *, capacity: bool = False) -> list[str]:
    n = NODES[name]
    if n["cpu_m"] is None:
        return [name, "<unknown>", "<unknown>", "<unknown>", "<unknown>"]
    avail = n["capacity" if capacity else "allocatable"]
    return [
        name,
        cpu_cell(n["cpu_m"]),
        pct_cell(n["cpu_m"], milli_value(avail["cpu"])),
        mem_cell(n["memory"]),
        pct_cell(n["memory"] * 1000, milli_value(avail["memory"])),
    ]


def reorder_node_row(row: list[str], idx: dict[str, int]) -> list[str]:
    """Row cells in `NAME cpu cpu% mem mem%` order whatever the header order."""
    expect(len(row) == 5, f"top node row: {row!r}")
    return [row[0], row[idx["cpu"]], row[idx["cpu_pct"]], row[idx["mem"]], row[idx["mem_pct"]]]


def node_order(by: str | None) -> list[str]:
    with_metrics = [n for n, v in NODES.items() if v["cpu_m"] is not None]
    without = sorted(n for n, v in NODES.items() if v["cpu_m"] is None)
    if by == "cpu":
        with_metrics.sort(key=lambda n: -NODES[n]["cpu_m"])
    elif by == "memory":
        with_metrics.sort(key=lambda n: -NODES[n]["memory"])
    else:
        with_metrics.sort()
    return with_metrics + without


def pod_order(keys: list[tuple[str, str]], by: str | None) -> list[tuple[str, str]]:
    if by == "cpu":
        return sorted(keys, key=lambda k: -pod_totals(k)[0])
    if by == "memory":
        return sorted(keys, key=lambda k: -pod_totals(k)[1])
    return sorted(keys)


def container_order(key: tuple[str, str], by: str | None) -> list[tuple[str, int, int]]:
    cs = list(PODS[key]["containers"])
    if by == "cpu":
        return sorted(cs, key=lambda c: -c[1])
    if by == "memory":
        return sorted(cs, key=lambda c: -c[2])
    return sorted(cs)


def expected_pod_rows(
    keys: list[tuple[str, str]], *, by: str | None, all_ns: bool, containers: bool
) -> list[list[str]]:
    rows = []
    for key in pod_order(keys, by):
        ns, pod = key
        prefix = [ns] if all_ns else []
        if containers:
            for c, cpu, mem in container_order(key, by):
                rows.append(prefix + [pod, c, cpu_cell(cpu), mem_cell(mem)])
        else:
            cpu, mem = pod_totals(key)
            rows.append(prefix + [pod, cpu_cell(cpu), mem_cell(mem)])
    return rows


def expected_pod_header(*, all_ns: bool, containers: bool) -> list[str]:
    return (
        (["NAMESPACE"] if all_ns else [])
        + (["POD"] if containers else [])
        + ["NAME", "CPU(cores)", "MEMORY(bytes)"]
    )


def expected_sum(keys: list[tuple[str, str]]) -> list[str]:
    cpu = sum(pod_totals(k)[0] for k in keys)
    mem = sum(pod_totals(k)[1] for k in keys)
    return [cpu_cell(cpu), mem_cell(mem)]


def pods_in(ns: str | None, pred=None) -> list[tuple[str, str]]:
    return [
        k
        for k, p in PODS.items()
        if (ns is None or k[0] == ns) and (pred is None or pred(p["labels"]))
    ]


# ---------------------------------------------------------------------------
# Live harness
# ---------------------------------------------------------------------------


class HarnessServer:
    """A live `rk-apiserver` (`client_go_harness`) subprocess with mTLS authn,
    RBAC, admission, the aggregation layer and the built-in metrics API fed
    by `--metrics-fixture`."""

    def __init__(
        self,
        binary: Path,
        workdir: Path,
        guard: SignalGuard,
        *,
        startup_timeout: float = DEFAULT_STARTUP_TIMEOUT_S,
    ) -> None:
        self.binary = binary
        self.workdir = workdir
        self.guard = guard
        self.startup_timeout = startup_timeout
        self.kubeconfig = workdir / "admin.kubeconfig"
        self.readonly_kubeconfig = workdir / "reader.kubeconfig"
        self.fixture = workdir / "metrics-fixture.json"
        self.proc: subprocess.Popen[bytes] | None = None
        self.pgid: int | None = None
        self.url = ""
        self.admin_url = ""

    def _read_ready_line(self, proc: subprocess.Popen[bytes]) -> str:
        if proc.stdout is None:
            raise RuntimeError("harness stdout pipe is unavailable")
        fd = proc.stdout.fileno()
        deadline = time.monotonic() + self.startup_timeout
        buf = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"harness did not emit READY within {self.startup_timeout:.1f}s "
                    f"(partial stdout={bytes(buf)!r})"
                )
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                continue
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            nl = chunk.find(b"\n")
            if nl != -1:
                buf.extend(chunk[: nl + 1])
                break
            buf.extend(chunk)
        return buf.decode("utf-8", errors="replace")

    @staticmethod
    def _drain_stderr(proc: subprocess.Popen[bytes], timeout: float = 0.5) -> str:
        if proc.stderr is None:
            return ""
        fd = proc.stderr.fileno()
        deadline = time.monotonic() + timeout
        chunks: list[bytes] = []
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                break
            data = os.read(fd, 65536)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks).decode("utf-8", errors="replace")[-8000:]

    def _cleanup(self, *, graceful: bool) -> None:
        shutdown_error: str | None = None
        with self.guard.deferred():
            proc = self.proc
            pgid = self.pgid
            if proc is None:
                return
            try:
                if graceful and self.guard.received is None:
                    if proc.poll() is not None:
                        shutdown_error = (
                            f"harness exited prematurely before /shutdown "
                            f"(returncode={proc.returncode})"
                        )
                    else:
                        try:
                            self.admin_request("POST", "/shutdown")
                            rc = proc.wait(timeout=15)
                            if rc != 0:
                                shutdown_error = (
                                    f"harness exited non-zero after /shutdown (returncode={rc})"
                                )
                        except Exception as exc:  # noqa: BLE001 - still hard-kill below
                            shutdown_error = f"graceful harness /shutdown failed: {exc}"
                elif proc.poll() is None and pgid is not None:
                    try:
                        os.killpg(pgid, signal.SIGTERM)
                    except (ProcessLookupError, PermissionError):
                        pass
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        pass
                if pgid is not None:
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass
                else:
                    kill_process_group(proc, signal.SIGKILL)
                if proc.poll() is None:
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
                if shutdown_error is not None:
                    stderr = self._drain_stderr(proc)
                    if stderr:
                        shutdown_error = f"{shutdown_error} (stderr={stderr!r})"
            finally:
                for pipe in (proc.stdout, proc.stderr):
                    if pipe is not None:
                        try:
                            pipe.close()
                        except OSError:
                            pass
                self.proc = None
                self.pgid = None
        if shutdown_error is not None and self.guard.received is None:
            raise RuntimeError(shutdown_error)

    def __enter__(self) -> HarnessServer:
        self.fixture.write_text(json.dumps(fixture_document(), indent=2), encoding="utf-8")
        try:
            with self.guard.deferred():
                # stderr goes to a file: the harness may log a lot over a
                # long sweep and must never block on a full pipe.
                self.stderr_path = self.workdir / "harness.stderr"
                stderr_f = open(self.stderr_path, "wb")
                try:
                    proc = subprocess.Popen(
                        [
                            str(self.binary),
                            "--kubeconfig",
                            str(self.kubeconfig),
                            "--readonly-kubeconfig",
                            str(self.readonly_kubeconfig),
                            "--enable-rbac",
                            "--enable-admission",
                            "--enable-aggregation",
                            "--metrics-fixture",
                            str(self.fixture),
                        ],
                        stdout=subprocess.PIPE,
                        stderr=stderr_f,
                        bufsize=0,
                        start_new_session=True,
                    )
                finally:
                    stderr_f.close()
                self.proc = proc
                self.pgid = proc.pid
            line = self._read_ready_line(self.proc)
            if not line.startswith("READY "):
                raise RuntimeError(
                    f"harness failed to start: stdout={line!r} stderr={self.stderr_tail()!r}"
                )
            info = json.loads(line.split("READY ", 1)[1])
            if not isinstance(info, dict) or not info.get("url") or not info.get("admin_url"):
                raise RuntimeError(f"malformed READY payload: {info!r}")
            self.url = str(info["url"])
            self.admin_url = str(info["admin_url"])
            return self
        except BaseException:
            self._cleanup(graceful=False)
            raise

    def stderr_tail(self) -> str:
        try:
            return self.stderr_path.read_text(encoding="utf-8", errors="replace")[-8000:]
        except OSError:
            return ""

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self._cleanup(graceful=exc_type is None and self.guard.received is None)

    def admin_request(self, method: str, path: str) -> dict | list:
        u = urlsplit(self.admin_url)
        conn = http.client.HTTPConnection(u.hostname, u.port, timeout=15)
        try:
            conn.request(method, path)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            if resp.status != 200:
                raise RuntimeError(f"admin {method} {path} returned {resp.status}: {raw}")
            return json.loads(raw)
        finally:
            conn.close()

    def revision(self) -> int:
        st = self.admin_request("GET", "/stats")
        expect(isinstance(st, dict) and "rev" in st, f"/stats: {st!r}")
        return int(st["rev"])

    def clear_requests(self) -> None:
        self.admin_request("DELETE", "/requests")

    def get_requests(self) -> list[dict]:
        data = self.admin_request("GET", "/requests")
        expect(isinstance(data, list), f"expected request log list, got {type(data).__name__}")
        return data

    def sync_rbac(self) -> None:
        self.admin_request("POST", "/rbac/sync")


class Kubectl:
    """One pinned kubectl binary with its own HOME / discovery cache."""

    def __init__(self, server: HarnessServer, slot: str, version: str, binary: Path, workdir: Path):
        self.server = server
        self.slot = slot
        self.version = version
        self.binary = binary
        self.workdir = workdir / f"kubectl-{slot}"
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.minor = int(slot.split(".")[1])
        self.cache = self.workdir / "disco-cache"
        self.cache.mkdir(parents=True, exist_ok=True)

    def _env(self, kubeconfig: Path) -> dict[str, str]:
        home = self.workdir / "home"
        home.mkdir(parents=True, exist_ok=True)
        tmp = self.workdir / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        return {
            "PATH": f"{self.binary.parent}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(home),
            "LANG": "C.UTF-8",
            "TMPDIR": str(tmp),
            "KUBECONFIG": str(kubeconfig),
        }

    def run(
        self,
        *args: str,
        stdin: str | dict | None = None,
        kubeconfig: Path | None = None,
        timeout: float = 60,
    ) -> subprocess.CompletedProcess[str]:
        kc = kubeconfig or self.server.kubeconfig
        cmd = [str(self.binary), f"--kubeconfig={kc}", f"--cache-dir={self.cache}", *args]
        if stdin is None:
            input_text = None
        elif isinstance(stdin, str):
            input_text = stdin
        else:
            input_text = json.dumps(stdin)
        rc, out, err = run_in_group(cmd, input_text, timeout, self._env(kc), self.workdir)
        if rc is None:
            return subprocess.CompletedProcess(cmd, 124, out, err + f"\n<timed out after {timeout}s>")
        return subprocess.CompletedProcess(cmd, rc, out, err)


# ---------------------------------------------------------------------------
# Setup (all writes happen here, before any read sweep)
# ---------------------------------------------------------------------------


def _apply(k: Kubectl, doc: dict, what: str) -> dict:
    r = k.run("create", "-f", "-", "-o", "json", stdin=doc)
    expect_ok(r, f"create {what}")
    return json.loads(r.stdout)


def setup_cluster(server: HarnessServer, k: Kubectl) -> None:
    for name, n in NODES.items():
        created = _apply(
            k,
            {
                "apiVersion": "v1",
                "kind": "Node",
                "metadata": {"name": name, "labels": n["labels"]},
            },
            f"node {name}",
        )
        created["status"] = {
            "capacity": n["capacity"],
            "allocatable": n["allocatable"],
            "conditions": [{"type": "Ready", "status": "True", "reason": "KubeletReady"}],
        }
        r = k.run("replace", "--subresource=status", "-f", "-", "-o", "json", stdin=created)
        expect_ok(r, f"node {name} status")
        st = json.loads(r.stdout).get("status", {})
        expect(
            st.get("allocatable") == n["allocatable"] and st.get("capacity") == n["capacity"],
            f"node {name} status not persisted: {st!r}",
        )

    for ns in (NS_ALPHA, NS_BETA, NS_NOMETRICS, NS_EMPTY):
        expect_ok(k.run("create", "namespace", ns), f"namespace {ns}")
        expect_ok(k.run("create", "serviceaccount", "default", "-n", ns), f"default SA in {ns}")

    def pod_doc(ns: str, name: str, node: str | None, labels: dict, containers: list[str]) -> dict:
        spec: dict = {
            "containers": [{"name": c, "image": "registry.k8s.io/pause:3.10.1"} for c in containers]
        }
        if node:
            spec["nodeName"] = node
        return {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": name, "namespace": ns, "labels": labels},
            "spec": spec,
        }

    for (ns, name), p in PODS.items():
        _apply(k, pod_doc(ns, name, p["node"], p["labels"], [c[0] for c in p["containers"]]), f"pod {ns}/{name}")
    for (ns, name), p in PODS_WITHOUT_METRICS.items():
        _apply(k, pod_doc(ns, name, p["node"], p["labels"], ["app"]), f"pod {ns}/{name}")

    metrics_rule = {
        "apiGroups": ["metrics.k8s.io"],
        "resources": ["pods", "nodes"],
        "verbs": ["get", "list", "watch"],
    }
    core_rule = {"apiGroups": [""], "resources": ["pods", "nodes"], "verbs": ["get", "list"]}
    rbac_docs = [
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": "top-metrics-and-core"},
            "rules": [metrics_rule, core_rule],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": "top-metrics-only"},
            "rules": [metrics_rule],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "top-viewer"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "top-metrics-and-core"},
            "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": VIEWER}],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "top-metrics-only"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "top-metrics-only"},
            "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": METRICS_ONLY}],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": "top-ns-viewer", "namespace": NS_ALPHA},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "top-metrics-and-core"},
            "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": NS_VIEWER}],
        },
    ]
    for doc in rbac_docs:
        _apply(k, doc, f"{doc['kind']} {doc['metadata']['name']}")
    server.sync_rbac()


# ---------------------------------------------------------------------------
# Per-slot read sweep
# ---------------------------------------------------------------------------


class Runner:
    def __init__(self, server: HarnessServer, k: Kubectl) -> None:
        self.server = server
        self.k = k
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []

    def check(self, name: str, fn) -> None:
        try:
            detail = fn()
            self.passed += 1
            print(f"  [PASS] kubectl {self.k.slot} ({self.k.version}) :: {name} — {detail}", flush=True)
        except Exception as exc:  # noqa: BLE001
            self.failed += 1
            msg = f"kubectl {self.k.slot} ({self.k.version}) :: {name}: {exc}"
            self.failures.append(msg)
            print(f"  [FAIL] {msg}", flush=True)

    def top(self, *args: str, kubeconfig: Path | None = None) -> subprocess.CompletedProcess[str]:
        return self.k.run("top", *args, kubeconfig=kubeconfig)

    def top_ok(self, *args: str) -> str:
        r = self.top(*args)
        expect_ok(r, f"kubectl top {' '.join(args)}")
        return r.stdout

    def metrics_requests(self) -> list[dict]:
        return [q for q in self.server.get_requests() if urlsplit(str(q.get("target", ""))).path.startswith(METRICS_PREFIX)]

    # -- 1. discovery ------------------------------------------------------

    def test_discovery_and_apiservice(self) -> str:
        r = self.k.run("api-resources", "--api-group=metrics.k8s.io", "-o", "wide", "--no-headers")
        expect_ok(r, "api-resources metrics.k8s.io")
        rows = {ln.split()[0]: ln.split() for ln in r.stdout.splitlines() if ln.strip()}
        expect(set(rows) == {"nodes", "pods"}, f"metrics.k8s.io resources: {r.stdout!r}")
        expect(
            rows["nodes"][1:4] == ["metrics.k8s.io/v1beta1", "false", "NodeMetrics"]
            and rows["pods"][1:4] == ["metrics.k8s.io/v1beta1", "true", "PodMetrics"],
            f"metrics.k8s.io api-resources rows: {rows!r}",
        )
        expect(
            all(row[4] == "get,list" or row[4] == "[get list]" for row in rows.values()),
            f"metrics.k8s.io verbs: {rows!r}",
        )
        r = self.k.run("get", "apiservice", "v1beta1.metrics.k8s.io", "-o", "json")
        expect_ok(r, "get apiservice v1beta1.metrics.k8s.io")
        svc = json.loads(r.stdout)
        expect(svc["spec"].get("service") is None, f"APIService must be local: {svc['spec']!r}")
        expect(svc["spec"].get("group") == "metrics.k8s.io" and svc["spec"].get("version") == "v1beta1", svc["spec"])
        conds = {c["type"]: c for c in svc.get("status", {}).get("conditions", [])}
        expect(
            conds.get("Available", {}).get("status") == "True"
            and conds["Available"].get("reason") == "Local",
            f"APIService Available condition: {conds!r}",
        )
        # Raw objects: exact NodeMetrics / PodMetrics usage.
        r = self.k.run("get", "--raw", f"{METRICS_PREFIX}/nodes/top-node-a")
        expect_ok(r, "raw NodeMetrics")
        nm = json.loads(r.stdout)
        expect(nm["kind"] == "NodeMetrics" and nm["apiVersion"] == "metrics.k8s.io/v1beta1", nm)
        expect(nm["metadata"]["labels"] == NODES["top-node-a"]["labels"], f"NodeMetrics labels: {nm['metadata']!r}")
        expect(
            parse_quantity_nano(nm["usage"]["cpu"]) == NODES["top-node-a"]["cpu_m"] * 10**6
            and parse_quantity_nano(nm["usage"]["memory"]) == NODES["top-node-a"]["memory"] * 10**9,
            f"NodeMetrics usage: {nm['usage']!r}",
        )
        r = self.k.run("get", "--raw", f"{METRICS_PREFIX}/namespaces/{NS_ALPHA}/pods/web-0")
        expect_ok(r, "raw PodMetrics")
        pm = json.loads(r.stdout)
        expect(pm["kind"] == "PodMetrics", pm)
        got = {c["name"]: (parse_quantity_nano(c["usage"]["cpu"]), parse_quantity_nano(c["usage"]["memory"])) for c in pm["containers"]}
        want = {c: (cpu * 10**6, mem * 10**9) for c, cpu, mem in PODS[(NS_ALPHA, "web-0")]["containers"]}
        expect(got == want, f"PodMetrics containers: {got!r} != {want!r}")
        return "nodes+pods discovered, v1beta1.metrics.k8s.io Local/Available, raw usage exact"

    def test_get_metrics_resources(self) -> str:
        """Generic `kubectl get` on the metrics resources, by the kind-derived
        singular names clients guess from metrics-server's empty
        `singularName` (`nodemetrics` / `podmetrics`), by plural, as Table
        (metrics-server's `NAME CPU MEMORY WINDOW` columns), `-o name`,
        `-o json`, and `--watch` (`405`: metrics-server serves get/list only)."""
        window_ok = lambda w: w.endswith("s") and w[:-1].replace(".", "", 1).replace("m", "", 1).isdigit()  # noqa: E731
        for res in ("nodemetrics", "nodes.metrics.k8s.io", "nodemetrics.metrics.k8s.io"):
            r = self.k.run("get", res)
            expect_ok(r, f"get {res}")
            header, rows = table(r.stdout)
            expect(header == ["NAME", "CPU", "MEMORY", "WINDOW"], f"get {res} header: {header!r}")
            want = [n for n in sorted(NODES) if NODES[n]["cpu_m"] is not None]
            expect([r[0] for r in rows] == want, f"get {res} names: {rows!r}")
            for r in rows:
                n = NODES[r[0]]
                expect(
                    r[1] == cpu_cell(n["cpu_m"])
                    and parse_quantity_nano(r[2]) == n["memory"] * 10**9
                    and window_ok(r[3]),
                    f"get {res} row {r!r}",
                )
        r = self.k.run("get", "podmetrics", "-A", "-l", "tier=backend")
        expect_ok(r, "get podmetrics -A -l")
        header, rows = table(r.stdout)
        expect(header == ["NAMESPACE", "NAME", "CPU", "MEMORY", "WINDOW"], f"get podmetrics -A header: {header!r}")
        want = sorted(pods_in(None, lambda l: l["tier"] == "backend"))
        expect([(r[0], r[1]) for r in rows] == want, f"get podmetrics -A -l rows: {rows!r}")
        for row in rows:
            cpu, mem = pod_totals((row[0], row[1]))
            expect(row[2] == cpu_cell(cpu) and parse_quantity_nano(row[3]) == mem * 10**9, f"podmetrics row {row!r}")
        r = self.k.run("get", "podmetrics", "-n", NS_ALPHA, "-o", "name")
        expect_ok(r, "get podmetrics -o name")
        names = sorted(ln.rsplit("/", 1)[-1] for ln in r.stdout.split())
        expect(names == sorted(k[1] for k in pods_in(NS_ALPHA)), f"-o name: {r.stdout!r}")
        expect(all(ln.startswith("podmetrics.metrics.k8s.io/") for ln in r.stdout.split()), f"-o name: {r.stdout!r}")
        r = self.k.run("get", "nodemetrics", "top-node-b", "-o", "json")
        expect_ok(r, "get nodemetrics NAME -o json")
        nm = json.loads(r.stdout)
        expect(nm["kind"] == "NodeMetrics" and nm["metadata"]["name"] == "top-node-b", nm)
        expect(parse_quantity_nano(nm["usage"]["cpu"]) == NODES["top-node-b"]["cpu_m"] * 10**6, nm["usage"])
        self.server.clear_requests()
        r = self.k.run("get", "podmetrics", "-n", NS_ALPHA, "--watch", "--request-timeout=10s")
        expect_fail(r, "get podmetrics --watch")
        expect("MethodNotAllowed" in r.stderr and "watch is not supported" in r.stderr, f"--watch stderr: {r.stderr!r}")
        watch = [q for q in self.metrics_requests() if "watch=true" in q["target"]]
        expect(len(watch) == 1 and watch[0]["status"] == 405, f"watch request: {watch!r}")
        return "nodemetrics/podmetrics resolve; Table/-o name/-o json exact; --watch 405"

    # -- 2. top node -------------------------------------------------------

    def _check_nodes(self, out: str, names: list[str], *, capacity: bool = False, headers: bool = True) -> None:
        if headers:
            header, rows = table(out)
            idx = node_header_index(header)
        else:
            header, rows = table(out, headers=False)
            idx = {"cpu": 1, "cpu_pct": 2, "mem": 3, "mem_pct": 4}
            expect(all(r[0] != "NAME" for r in rows), f"--no-headers printed a header: {out!r}")
        got = [reorder_node_row(r, idx) for r in rows]
        want = [expected_node_row(n, capacity=capacity) for n in names]
        expect(got == want, f"top node rows:\n got={got}\nwant={want}\nout={out!r}")

    def test_top_node(self) -> str:
        self._check_nodes(self.top_ok("node"), node_order(None))
        self._check_nodes(self.top_ok("nodes", "top-node-b"), ["top-node-b"])
        self._check_nodes(self.top_ok("no", "top-node-c", "--no-headers"), ["top-node-c"], headers=False)
        self._check_nodes(self.top_ok("node", "-l", f"{POOL}=gold"), ["top-node-a", "top-node-c"])
        self._check_nodes(
            self.top_ok("node", "-l", f"{POOL}=silver"), ["top-node-b", "top-node-d"]
        )
        self._check_nodes(
            self.top_ok("node", "-l", "top.rustkube.io/zone in (z2,z3)", "--no-headers"),
            ["top-node-b", "top-node-c", "top-node-d"],
            headers=False,
        )
        self._check_nodes(self.top_ok("node", "--no-headers"), node_order(None), headers=False)
        return "all/single/-l/--no-headers exact usage and allocatable percentages, <unknown> node"

    def test_top_node_show_capacity(self) -> str:
        self._check_nodes(self.top_ok("node", "--show-capacity"), node_order(None), capacity=True)
        self._check_nodes(self.top_ok("node", "top-node-a", "--show-capacity"), ["top-node-a"], capacity=True)
        alloc = expected_node_row("top-node-a")
        cap = expected_node_row("top-node-a", capacity=True)
        expect(alloc[2] != cap[2] and alloc[4] != cap[4], f"fixture must separate allocatable/capacity: {alloc} {cap}")
        return f"capacity percentages (top-node-a {cap[2]}/{cap[4]} vs allocatable {alloc[2]}/{alloc[4]})"

    def test_top_node_sort(self) -> str:
        by_cpu, by_mem = node_order("cpu"), node_order("memory")
        expect(by_cpu != by_mem != node_order(None) and by_cpu != node_order(None), "fixture orders must differ")
        self._check_nodes(self.top_ok("node", "--sort-by=cpu"), by_cpu)
        self._check_nodes(self.top_ok("node", "--sort-by=memory"), by_mem)
        self._check_nodes(self.top_ok("node", "--sort-by", "cpu", "--show-capacity"), by_cpu, capacity=True)
        self._check_nodes(
            self.top_ok("node", "--sort-by=memory", "-l", f"{POOL}=gold", "--no-headers"),
            [n for n in by_mem if NODES[n]["labels"][POOL] == "gold"],
            headers=False,
        )
        return f"cpu={by_cpu} memory={by_mem}"

    # -- 3. top pod --------------------------------------------------------

    def _check_pods(
        self,
        out: str,
        keys: list[tuple[str, str]],
        *,
        by: str | None = None,
        all_ns: bool = False,
        containers: bool = False,
        headers: bool = True,
        total: bool = False,
    ) -> None:
        if headers:
            header, rows = table(out)
            want_header = expected_pod_header(all_ns=all_ns, containers=containers)
            expect(header == want_header, f"top pod header {header!r} != {want_header!r}")
        else:
            _, rows = table(out, headers=False)
        if total:
            rows, sum_row = split_sum(rows)
            expect(sum_row == expected_sum(keys), f"--sum total {sum_row!r} != {expected_sum(keys)!r}")
        want = expected_pod_rows(keys, by=by, all_ns=all_ns, containers=containers)
        expect(rows == want, f"top pod rows:\n got={rows}\nwant={want}\nout={out!r}")

    def test_top_pod_namespaced(self) -> str:
        r = self.top("pod")
        expect_ok(r, "top pod (default namespace)")
        expect(r.stdout == "", f"empty default namespace stdout: {r.stdout!r}")
        expect("No resources found in default namespace." in r.stderr, f"default ns stderr: {r.stderr!r}")
        alpha = pods_in(NS_ALPHA)
        self._check_pods(self.top_ok("pod", "-n", NS_ALPHA), alpha)
        self._check_pods(self.top_ok("pods", "--namespace", NS_BETA), pods_in(NS_BETA))
        self._check_pods(self.top_ok("po", "web-0", "-n", NS_ALPHA), [(NS_ALPHA, "web-0")])
        self._check_pods(self.top_ok("pod", "-n", NS_ALPHA, "--no-headers"), alpha, headers=False)
        self._check_pods(self.top_ok("pod", "-n", NS_ALPHA, "--sum"), alpha, total=True)
        self._check_pods(
            self.top_ok("pod", "-n", NS_ALPHA, "-l", "app=web"),
            pods_in(NS_ALPHA, lambda l: l["app"] == "web"),
        )
        self._check_pods(
            self.top_ok("pod", "-n", NS_ALPHA, "-l", "app in (db,web),tier!=frontend"),
            [(NS_ALPHA, "db-0")],
        )
        self._check_pods(
            self.top_ok("pod", "-n", NS_ALPHA, "--field-selector", "metadata.name=web-1"),
            [(NS_ALPHA, "web-1")],
        )
        return f"default-ns empty, -n/single/--no-headers/--sum/-l/--field-selector over {len(alpha)} pods"

    def test_top_pod_all_namespaces(self) -> str:
        every = pods_in(None)
        self._check_pods(self.top_ok("pod", "-A"), every, all_ns=True)
        self._check_pods(self.top_ok("pod", "--all-namespaces", "--no-headers"), every, all_ns=True, headers=False)
        self._check_pods(self.top_ok("pod", "-A", "--sum"), every, all_ns=True, total=True)
        backend = pods_in(None, lambda l: l["tier"] == "backend")
        expect({k[0] for k in backend} == {NS_ALPHA, NS_BETA}, "backend pods span namespaces")
        self._check_pods(self.top_ok("pod", "-A", "-l", "tier=backend"), backend, all_ns=True)
        self._check_pods(
            self.top_ok("pod", "-A", "--field-selector", f"metadata.namespace={NS_BETA}"),
            pods_in(NS_BETA),
            all_ns=True,
        )
        return f"-A over {len(every)} pods in 2 namespaces (+ --sum, -l, --field-selector)"

    def test_top_pod_sort(self) -> str:
        alpha = pods_in(NS_ALPHA)
        every = pods_in(None)
        cpu, mem = pod_order(alpha, "cpu"), pod_order(alpha, "memory")
        expect(cpu != mem and cpu != sorted(alpha) and mem != sorted(alpha), "fixture pod orders must differ")
        self._check_pods(self.top_ok("pod", "-n", NS_ALPHA, "--sort-by=cpu"), alpha, by="cpu")
        self._check_pods(self.top_ok("pod", "-n", NS_ALPHA, "--sort-by=memory"), alpha, by="memory")
        self._check_pods(self.top_ok("pod", "-A", "--sort-by=cpu"), every, by="cpu", all_ns=True)
        self._check_pods(self.top_ok("pod", "-A", "--sort-by=memory", "--sum"), every, by="memory", all_ns=True, total=True)
        return f"{NS_ALPHA} cpu={[k[1] for k in cpu]} memory={[k[1] for k in mem]}; -A both"

    def test_top_pod_containers(self) -> str:
        alpha = pods_in(NS_ALPHA)
        every = pods_in(None)
        self._check_pods(self.top_ok("pod", "-n", NS_ALPHA, "--containers"), alpha, containers=True)
        self._check_pods(self.top_ok("pod", "db-0", "-n", NS_ALPHA, "--containers"), [(NS_ALPHA, "db-0")], containers=True)
        for by in ("cpu", "memory"):
            self._check_pods(
                self.top_ok("pod", "-n", NS_ALPHA, "--containers", f"--sort-by={by}"),
                alpha,
                by=by,
                containers=True,
            )
        self._check_pods(
            self.top_ok("pod", "-A", "--containers", "--sort-by=memory", "--sum"),
            every,
            by="memory",
            all_ns=True,
            containers=True,
            total=True,
        )
        self._check_pods(
            self.top_ok("pod", "-A", "--containers", "--no-headers", "-l", "app=web"),
            pods_in(None, lambda l: l["app"] == "web"),
            all_ns=True,
            containers=True,
            headers=False,
        )
        cs = container_order((NS_ALPHA, "db-0"), "cpu"), container_order((NS_ALPHA, "db-0"), "memory")
        expect(cs[0] != cs[1], "db-0 container orders must differ")
        return "--containers (+ single pod, sort cpu/memory within pods, -A --sum, -l)"

    # -- 4. negotiation ----------------------------------------------------

    def test_protobuf_negotiation(self) -> str:
        outs = {}
        accepts = {}
        for flag in ("--use-protocol-buffers=true", "--use-protocol-buffers=false"):
            self.server.clear_requests()
            node_out = self.top_ok("node", flag)
            pod_out = self.top_ok("pod", "-A", "--containers", flag)
            reqs = self.metrics_requests()
            expect(
                {urlsplit(q["target"]).path for q in reqs}
                >= {f"{METRICS_PREFIX}/nodes", f"{METRICS_PREFIX}/pods"},
                f"{flag}: metrics requests {reqs!r}",
            )
            for q in reqs:
                expect(q["status"] == 200, f"{flag}: {q!r}")
                expect(q["content_type"].startswith("application/json"), f"{flag}: must fall back to JSON: {q!r}")
            accepts[flag] = sorted({q["accept"] for q in reqs})
            outs[flag] = (node_out, pod_out)
        # `--use-protocol-buffers=true` (the default) gives the metrics client
        # protobuf content with a `*/*` fallback; `=false` leaves it on
        # kubectl's own client default, which on every pinned version is
        # still protobuf-first (`application/vnd.kubernetes.protobuf,
        # application/json`). Both must be answered as JSON (the metrics
        # API is JSON-only, like metrics-server's), never `406`.
        proto, plain = accepts["--use-protocol-buffers=true"], accepts["--use-protocol-buffers=false"]
        expect(
            proto and all(a.startswith(PROTOBUF) and "*/*" in a for a in proto),
            f"protobuf mode must prefer protobuf with a */* fallback: {accepts!r}",
        )
        expect(
            plain and all("application/json" in a and "*/*" not in a for a in plain),
            f"--use-protocol-buffers=false must list application/json explicitly: {accepts!r}",
        )
        expect(proto != plain, f"the two modes must negotiate differently: {accepts!r}")
        expect(len(set(outs.values())) == 1, f"outputs differ by negotiation: {outs!r}")
        self.server.clear_requests()
        default_out = self.top_ok("node")
        default = sorted({q["accept"] for q in self.metrics_requests()})
        expect(default == proto, f"default Accept {default!r} != protobuf mode {proto!r}")
        expect(default_out == outs["--use-protocol-buffers=true"][0], "default output differs")
        return f"accept proto={proto} false={plain} -> 200 JSON, identical output"

    # -- 4b. --field-selector (kubectl version skew) -----------------------

    def test_field_selector_skew(self) -> str:
        """kubectl <= 1.36 sends `--field-selector` to `metrics.k8s.io`,
        which (like metrics-server) only knows `metadata.name` /
        `metadata.namespace`; kubectl >= 1.37 lists metrics unfiltered and
        intersects them client-side with a core `pods?fieldSelector=` list,
        so any core pod field selector works."""
        sel = "spec.nodeName=top-node-c"
        self.server.clear_requests()
        r = self.top("pod", "-n", NS_ALPHA, "--field-selector", sel)
        reqs = self.server.get_requests()
        metrics = [q for q in reqs if urlsplit(q["target"]).path == f"{METRICS_PREFIX}/namespaces/{NS_ALPHA}/pods"]
        core = [q for q in reqs if urlsplit(q["target"]).path == f"/api/v1/namespaces/{NS_ALPHA}/pods"]
        expect(len(metrics) == 1, f"one metrics list expected: {reqs!r}")
        if self.k.minor <= 36:
            self._expect_err(
                r,
                "server-side spec.nodeName field selector",
                "BadRequest",
                '"spec.nodeName" is not a known field selector: only "metadata.name", "metadata.namespace"',
            )
            expect(metrics[0]["status"] == 400 and "fieldSelector=" in metrics[0]["target"], metrics)
            expect(not core, f"no core pod list expected: {core!r}")
            mode = "server-side (400 like metrics-server)"
        else:
            expect_ok(r, "client-side spec.nodeName field selector")
            self._check_pods(r.stdout, [k for k in pods_in(NS_ALPHA) if PODS[k]["node"] == "top-node-c"])
            expect(metrics[0]["status"] == 200 and "fieldSelector" not in metrics[0]["target"], metrics)
            expect(
                len(core) == 1 and core[0]["status"] == 200 and "fieldSelector=spec.nodeName" in core[0]["target"],
                f"core pod list with the field selector expected: {reqs!r}",
            )
            mode = "client-side (core pods fieldSelector)"
        # metadata.* selectors work on every version.
        self._check_pods(
            self.top_ok("pod", "-n", NS_ALPHA, "--field-selector", "metadata.name!=web-0", "--sort-by=memory"),
            [k for k in pods_in(NS_ALPHA) if k[1] != "web-0"],
            by="memory",
        )
        return mode

    # -- 5. errors ---------------------------------------------------------

    def _expect_err(self, r: subprocess.CompletedProcess[str], context: str, *needles: str) -> None:
        expect_fail(r, context)
        for n in needles:
            expect(n in r.stderr, f"{context}: {n!r} not in stderr {r.stderr!r}")

    def test_not_found_paths(self) -> str:
        self._expect_err(self.top("node", "no-such-node"), "unknown node", "NotFound", '"no-such-node" not found')
        self._expect_err(
            self.top("pod", "no-such-pod", "-n", NS_ALPHA), "unknown pod", "NotFound", '"no-such-pod" not found'
        )
        self._expect_err(
            self.top("node", "top-node-d"),
            "node without metrics",
            "NotFound",
            'nodemetrics.metrics.k8s.io "top-node-d" not found',
        )
        self._expect_err(
            self.top("pod", "pending-0", "-n", NS_ALPHA),
            "pod without metrics",
            "NotFound",
            f'podmetrics.metrics.k8s.io "{NS_ALPHA}/pending-0" not found',
        )
        self._expect_err(self.top("pod", "-n", NS_NOMETRICS), "namespace with metric-less pods", "metrics not available yet")
        r = self.top("pod", "-n", NS_EMPTY)
        expect_ok(r, "empty namespace")
        expect(r.stdout == "" and f"No resources found in {NS_EMPTY} namespace." in r.stderr, f"empty ns: {r!r}")
        r = self.top("pod", "-n", NS_ALPHA, "-l", "app=nothing")
        expect_ok(r, "selector matching nothing")
        expect(r.stdout == "" and f"No resources found in {NS_ALPHA} namespace." in r.stderr, f"empty selector: {r!r}")
        r = self.top("node", "-l", f"{POOL}=bronze")
        expect(r.stdout.strip() == "", f"node selector matching nothing printed rows: {r!r}")
        self._expect_err(self.top("node", "--sort-by=disk"), "invalid node --sort-by", "--sort-by")
        self._expect_err(self.top("pod", "-A", "--sort-by=name"), "invalid pod --sort-by", "--sort-by")
        return "unknown node/pod, metric-less node/pod, metrics-not-ready ns, empty ns/selector, bad --sort-by"

    def test_rbac(self) -> str:
        reader = self.server.readonly_kubeconfig
        r = self.top("node", kubeconfig=reader)
        self._expect_err(
            r,
            "reader top node",
            "Forbidden",
            f'User "{READER}" cannot list resource "nodes" in API group "metrics.k8s.io"',
        )
        r = self.top("pod", "-n", NS_ALPHA, kubeconfig=reader)
        self._expect_err(
            r,
            "reader top pod",
            "Forbidden",
            f'User "{READER}" cannot list resource "pods" in API group "metrics.k8s.io"',
        )
        self._expect_err(
            self.top("pod", "web-0", "-n", NS_ALPHA, kubeconfig=reader),
            "reader top pod NAME",
            "Forbidden",
            'cannot get resource "pods" in API group "metrics.k8s.io"',
        )
        # Impersonated users granted in setup.
        self._check_nodes(self.top_ok("node", f"--as={VIEWER}", "--sort-by=memory"), node_order("memory"))
        self._check_pods(self.top_ok("pod", "-A", f"--as={VIEWER}", "--containers"), pods_in(None), all_ns=True, containers=True)
        self._expect_err(
            self.top("node", f"--as={METRICS_ONLY}"),
            "metrics-only user top node (core nodes list denied)",
            "Forbidden",
            f'User "{METRICS_ONLY}" cannot list resource "nodes" in API group ""',
        )
        self._check_pods(self.top_ok("pod", "-n", NS_BETA, f"--as={METRICS_ONLY}"), pods_in(NS_BETA))
        self._check_pods(self.top_ok("pod", "-n", NS_ALPHA, f"--as={NS_VIEWER}", "--sort-by=cpu"), pods_in(NS_ALPHA), by="cpu")
        self._expect_err(
            self.top("pod", "-n", NS_BETA, f"--as={NS_VIEWER}"),
            "namespace-scoped viewer in another namespace",
            "Forbidden",
            f'cannot list resource "pods" in API group "metrics.k8s.io" in the namespace "{NS_BETA}"',
        )
        self._expect_err(
            self.top("pod", "-A", f"--as={NS_VIEWER}"),
            "namespace-scoped viewer -A",
            "Forbidden",
            'cannot list resource "pods" in API group "metrics.k8s.io" at the cluster scope',
        )
        self._expect_err(
            self.top("node", f"--as={NS_VIEWER}"),
            "namespace-scoped viewer top node",
            "Forbidden",
            'cannot list resource "nodes" in API group "metrics.k8s.io" at the cluster scope',
        )
        return "reader 403 (list/get), viewer 200, metrics-only 403 on core nodes, ns-scoped viewer 200/403"

    def run_all(self) -> bool:
        rev_before = self.server.revision()
        tests = [
            ("discovery-and-apiservice", self.test_discovery_and_apiservice),
            ("get-metrics-resources", self.test_get_metrics_resources),
            ("top-node", self.test_top_node),
            ("top-node-show-capacity", self.test_top_node_show_capacity),
            ("top-node-sort", self.test_top_node_sort),
            ("top-pod-namespaced", self.test_top_pod_namespaced),
            ("top-pod-all-namespaces", self.test_top_pod_all_namespaces),
            ("top-pod-sort", self.test_top_pod_sort),
            ("top-pod-containers", self.test_top_pod_containers),
            ("protobuf-negotiation", self.test_protobuf_negotiation),
            ("field-selector-version-skew", self.test_field_selector_skew),
            ("not-found-and-empty-paths", self.test_not_found_paths),
            ("rbac", self.test_rbac),
        ]
        for name, fn in tests:
            self.check(name, fn)

        def zero_writes() -> str:
            rev_after = self.server.revision()
            expect(rev_after == rev_before, f"store revision moved during the read sweep: {rev_before} -> {rev_after}")
            return f"store revision {rev_before} unchanged across the whole sweep"

        self.check("zero-storage-writes", zero_writes)
        return self.failed == 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=f"RustKube Phase-2 {GATE} gate")
    ap.add_argument("--harness-bin", required=True, help="Path to built rk-apiserver client_go_harness")
    ap.add_argument("--kubectl", help="Comma-separated kubectl minor slots (default: all pinned)")
    ap.add_argument("--cache-dir", default=str(skew_install.default_cache_dir()), help="Pinned binary cache directory")
    args = ap.parse_args(argv)

    versions = skew_install.load_versions()
    slots = args.kubectl.split(",") if args.kubectl else list(versions["kubectl"])
    bad = [s for s in slots if s not in versions["kubectl"]]
    if bad:
        raise SystemExit(f"unknown kubectl slot(s) {bad}; pinned: {', '.join(versions['kubectl'])}")
    cache = Path(args.cache_dir)
    bins = {s: (versions["kubectl"][s]["version"], skew_install.resolve(cache, "kubectl", s)) for s in slots}

    total_pass = 0
    total_fail = 0
    failures: list[str] = []
    per_slot: dict[str, tuple[int, int]] = {}
    t0 = time.monotonic()
    with SignalGuard() as guard:
        try:
            with tempfile.TemporaryDirectory(prefix="rk-kubectl-top-") as td:
                workdir = Path(td)
                with HarnessServer(Path(args.harness_bin), workdir, guard) as server:
                    print(
                        f"==> [{GATE}] live rk-apiserver (RBAC + admission + aggregation + "
                        f"metrics.k8s.io fixture: {sum(1 for n in NODES.values() if n['cpu_m'] is not None)} "
                        f"nodes, {len(PODS)} pods) ready at {server.url}",
                        flush=True,
                    )
                    first_ver, first_bin = bins[slots[0]]
                    setup_cluster(server, Kubectl(server, slots[0], first_ver, first_bin, workdir / "setup"))
                    sweep_rev = server.revision()
                    for slot in slots:
                        ver, kbin = bins[slot]
                        print(f"==> [{GATE}] testing kubectl {slot} ({ver})", flush=True)
                        runner = Runner(server, Kubectl(server, slot, ver, kbin, workdir))
                        runner.run_all()
                        per_slot[slot] = (runner.passed, runner.failed)
                        total_pass += runner.passed
                        total_fail += runner.failed
                        failures.extend(runner.failures)
                    final_rev = server.revision()
                    if final_rev != sweep_rev:
                        total_fail += 1
                        failures.append(f"store revision moved across all slots: {sweep_rev} -> {final_rev}")
                    else:
                        total_pass += 1
                        print(
                            f"  [PASS] all slots :: zero-storage-writes — revision {sweep_rev} "
                            f"unchanged across {len(slots)} kubectl sweeps",
                            flush=True,
                        )
                    if total_fail:
                        print(f"harness stderr tail:\n{server.stderr_tail()}", file=sys.stderr)
        except Interrupted as exc:
            with guard.deferred():
                kill_children()
            print(
                f"{GATE}: interrupted by {signal.Signals(exc.signum).name}; harness process group cleaned up",
                file=sys.stderr,
                flush=True,
            )
            return exc.exit_code

    elapsed = round(time.monotonic() - t0, 2)
    tested = ", ".join(f"{s}={bins[s][0]}: {per_slot.get(s, (0, 0))[0]} passed" for s in slots)
    print(f"==> [{GATE}] summary: {total_pass} passed, {total_fail} failed ({elapsed}s) [{tested}]")
    if failures:
        print("FAILURES:", file=sys.stderr)
        for f in failures:
            print("  -", f, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
