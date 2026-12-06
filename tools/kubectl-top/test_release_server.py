#!/usr/bin/env python3
"""Release-binary stage of the Phase-2 gate `test-kubectl-top` (build-graph
nodes `rk-metrics-api` and `test-kubectl-top`, shipped-server definition of
done): real unmodified pinned `kubectl` binaries (v1.36 / v1.37.3 / v1.38)
against the SHIPPED `rustkube-server-single server --single-node` release
binary, whose built-in `metrics.k8s.io/v1beta1` engine scrapes the live node.

The server runs unprivileged with `--fake-runtime` (no real containers): the
node's usage is the host's live cgroup v2 root (CPU `usage_usec`, working
set), and every running container reports its requests as usage
(`node_metrics` in `rustkube-server-single`), so pod / container values are
exact and the node values are cross-checked against the host's own cgroup v2
root read here.

Checks per kubectl slot:

  1. Discovery: `metrics.k8s.io/v1beta1` `nodes` (`NodeMetrics`, cluster) and
     `pods` (`PodMetrics`, namespaced) with verbs `get` / `list` in
     `kubectl api-resources --api-group=metrics.k8s.io`, in `/apis`
     (legacy `APIGroupList` and aggregated `APIGroupDiscoveryList`), in
     `/apis/metrics.k8s.io` and `/apis/metrics.k8s.io/v1beta1`.
  2. `kubectl top node` (all, by name, `-l`, `--no-headers`): `CPU(cores)`
     in `m`, `MEMORY(bytes)` in `Mi`, plausible against the host.
  3. `kubectl top pod`: `-A`, `-n`, a single pod, `--containers`, `-l`
     (equality and set-based), `--sort-by=cpu|memory`, `--sum`; exact values.
  4. Raw REST: `GET .../nodes`, `.../nodes/{name}`, `.../pods`,
     `.../namespaces/{ns}/pods`, `.../namespaces/{ns}/pods/{name}`, with a
     `labelSelector`; `kubectl get nodemetrics` / `podmetrics`.
  5. RBAC: a ServiceAccount without metrics access gets HTTP `403 Forbidden`
     on `metrics.k8s.io/v1beta1` nodes and pods (raw HTTPS and kubectl); a
     cluster-wide reader and a namespace-scoped reader see exactly their
     scope.

All checks are always-on (`expect`, never `assert`), so the gate behaves the
same under `python3 -O` / `-OO`.
"""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import quote

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"
sys.path.insert(0, str(SKEW_DIR))
from skewharness import install as skew_install  # noqa: E402
from skewharness.cli import Interrupted, SignalGuard  # noqa: E402
from skewharness.util import kill_children, kill_process_group, register_child, run_in_group, unregister_child  # noqa: E402

GATE = "test-kubectl-top/release"
NODE = "rk-top-node"
STARTUP_TIMEOUT_S = 120.0
METRICS_TIMEOUT_S = 90.0
MI = 1024 * 1024
GV = "/apis/metrics.k8s.io/v1beta1"
AGGREGATED_ACCEPT = (
    "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList,"
    "application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList,"
    "application/json"
)

# The fake runtime reports a container's requests as its usage, and these
# defaults without one (`FAKE_DEFAULT_CPU_MILLI` / `FAKE_DEFAULT_MEMORY_BYTES`
# in `crates/rustkube-server-single/src/node_metrics.rs`).
FAKE_DEFAULT_CPU_M = 1
FAKE_DEFAULT_MEMORY = 1 * MI

NS_A = "top-a"
NS_B = "top-b"

# (namespace, pod) -> labels, [(container, cpu request, memory request)].
# CPU, memory and name orders all differ.
PODS: dict[tuple[str, str], dict] = {
    (NS_A, "web-0"): {
        "labels": {"app": "web", "tier": "frontend"},
        "containers": [("app", "250m", "64Mi"), ("sidecar", "10m", "16Mi")],
    },
    (NS_A, "web-1"): {
        "labels": {"app": "web", "tier": "frontend"},
        "containers": [("app", "700m", "200Mi")],
    },
    (NS_A, "db-0"): {
        "labels": {"app": "db", "tier": "backend"},
        "containers": [("db", "500m", "32Mi"), ("exporter", "5m", "8Mi")],
    },
    (NS_B, "batch-0"): {
        "labels": {"app": "batch", "tier": "worker"},
        "containers": [("worker", None, None)],
    },
}

NOBODY = "top-nobody"
CLUSTER_READER = "top-reader"
NS_READER = "top-ns-reader"


# ---------------------------------------------------------------------------
# Pure helpers (covered by test_release_unit.py)
# ---------------------------------------------------------------------------


class CheckFailed(Exception):
    """An always-on gate check failed."""


def expect(cond: object, msg: object = "check failed") -> None:
    if not cond:
        raise CheckFailed(str(msg))


_BIN = {"Ki": 1024, "Mi": 1024**2, "Gi": 1024**3, "Ti": 1024**4, "Pi": 1024**5, "Ei": 1024**6}
_DEC = {"n": (1, 10**9), "u": (1, 10**6), "m": (1, 10**3), "": (1, 1), "k": (10**3, 1), "M": (10**6, 1),
        "G": (10**9, 1), "T": (10**12, 1), "P": (10**15, 1), "E": (10**18, 1)}
_QTY = re.compile(r"^([0-9]+(?:\.[0-9]+)?)([a-zA-Z]*)$")


def parse_quantity_nano(q: str) -> int:
    """A non-negative `resource.Quantity` in exact nano units."""
    m = _QTY.match(q.strip())
    expect(m is not None, f"invalid quantity {q!r}")
    num, suffix = m.group(1), m.group(2)
    whole, _, frac = num.partition(".")
    scale = 10 ** len(frac)
    value = int(whole + frac)
    if suffix in _BIN:
        num_mul, den = _BIN[suffix], 1
    else:
        expect(suffix in _DEC, f"unknown quantity suffix in {q!r}")
        num_mul, den = _DEC[suffix]
    nano = value * num_mul * 10**9
    expect(nano % (den * scale) == 0, f"quantity {q!r} is finer than a nano unit")
    return nano // (den * scale)


def milli(q: str | None, default: int) -> int:
    """`q` in milli units (`default` when unset)."""
    if q is None:
        return default
    return -(-parse_quantity_nano(q) // 10**6)


def bytes_of(q: str | None, default: int) -> int:
    if q is None:
        return default
    n = parse_quantity_nano(q)
    expect(n % 10**9 == 0, f"memory quantity {q!r} is fractional")
    return n // 10**9


def container_usage(cpu: str | None, mem: str | None) -> tuple[int, int]:
    """The fake runtime's `(millicores, bytes)` for one container."""
    return milli(cpu, FAKE_DEFAULT_CPU_M) or FAKE_DEFAULT_CPU_M, bytes_of(mem, FAKE_DEFAULT_MEMORY) or FAKE_DEFAULT_MEMORY


def pod_usage(key: tuple[str, str]) -> tuple[int, int]:
    cpu = mem = 0
    for _, c, m in PODS[key]["containers"]:
        uc, um = container_usage(c, m)
        cpu += uc
        mem += um
    return cpu, mem


def cpu_cell(m: int) -> str:
    return f"{m}m"


def mem_cell(b: int) -> str:
    """kubectl's `MEMORY(bytes)`: whole MiB, rounded down."""
    return f"{b // MI}Mi"


def table(stdout: str, *, headers: bool = True) -> tuple[list[str], list[list[str]]]:
    lines = [ln.split() for ln in stdout.splitlines() if ln.strip()]
    if not headers:
        return [], lines
    expect(lines, f"empty table output: {stdout!r}")
    return lines[0], lines[1:]


def column(header: list[str], *names: str) -> int:
    for n in names:
        if n in header:
            return header.index(n)
    raise CheckFailed(f"none of the columns {names} in header {header}")


def pods_where(ns: str | None = None, labels: dict[str, str] | None = None, values: dict[str, set[str]] | None = None) -> list[tuple[str, str]]:
    out = []
    for key, spec in PODS.items():
        if ns is not None and key[0] != ns:
            continue
        if labels and any(spec["labels"].get(k) != v for k, v in labels.items()):
            continue
        if values and any(spec["labels"].get(k) not in vs for k, vs in values.items()):
            continue
        out.append(key)
    return out


def sort_pods(keys: list[tuple[str, str]], by: str | None) -> list[tuple[str, str]]:
    """kubectl's `--sort-by` (descending, stable on name) or by name."""
    if by == "cpu":
        return sorted(keys, key=lambda k: (-pod_usage(k)[0], k))
    if by == "memory":
        return sorted(keys, key=lambda k: (-pod_usage(k)[1], k))
    return sorted(keys)


def expected_pod_rows(keys: list[tuple[str, str]], *, all_ns: bool) -> list[list[str]]:
    rows = []
    for key in keys:
        cpu, mem = pod_usage(key)
        row = [key[1], cpu_cell(cpu), mem_cell(mem)]
        rows.append([key[0], *row] if all_ns else row)
    return rows


def expected_container_rows(keys: list[tuple[str, str]]) -> list[list[str]]:
    rows = []
    for key in keys:
        for name, c, m in sorted(PODS[key]["containers"]):
            cpu, mem = container_usage(c, m)
            rows.append([key[1], name, cpu_cell(cpu), mem_cell(mem)])
    return rows


def api_resources_verbs(row: list[str], kind: str) -> list[str]:
    """The sorted `VERBS` cell of a whitespace-split `kubectl api-resources
    -o wide` row: the cell right after `KIND`, printed `get,list` (v1.37) or
    `[get list]` (older kubectl)."""
    joined = " ".join(row)
    m = re.search(r"\[([^\]]*)\]", joined)
    if m is not None:
        return sorted(m.group(1).split())
    expect(kind in row, f"no {kind} cell in {row}")
    i = row.index(kind) + 1
    expect(i < len(row), f"no VERBS cell after {kind} in {row}")
    verbs = row[i].split(",")
    expect(all(re.fullmatch(r"[a-z]+", v) for v in verbs), f"VERBS cell {row[i]!r} in {row}")
    return sorted(verbs)


def host_cgroup_working_set(root: Path = Path("/sys/fs/cgroup")) -> int | None:
    """The cgroup v2 root working set the server reports: `memory.current -
    inactive_file` when the root has `memory.current`, else the root
    `memory.stat` `anon + file - inactive_file` (cAdvisor)."""
    try:
        stat = dict(line.split() for line in (root / "memory.stat").read_text().splitlines() if line.strip())
    except (OSError, ValueError):
        return None
    inactive = int(stat.get("inactive_file", 0))
    cur = root / "memory.current"
    if cur.exists():
        try:
            return max(int(cur.read_text().strip()) - inactive, 0)
        except (OSError, ValueError):
            return None
    try:
        return max(int(stat["anon"]) + int(stat["file"]) - inactive, 0)
    except (KeyError, ValueError):
        return None


def mem_total_bytes(meminfo: str) -> int | None:
    for line in meminfo.splitlines():
        if line.startswith("MemTotal:"):
            return int(line.split()[1]) * 1024
    return None


def forbidden_status(body: str) -> dict:
    """The decoded `Status` of a `403` body (empty dict when not JSON)."""
    try:
        doc = json.loads(body)
    except ValueError:
        return {}
    return doc if isinstance(doc, dict) else {}


# ---------------------------------------------------------------------------
# The shipped server
# ---------------------------------------------------------------------------


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class ReleaseServer:
    """The release `rustkube-server-single server --single-node --fake-runtime`."""

    def __init__(self, binary: Path, workdir: Path) -> None:
        self.data_dir = workdir / "data"
        self.kubeconfig = self.data_dir / "admin.kubeconfig"
        self.log = workdir / "server.log"
        self.port = free_port()
        self.cmd = [
            str(binary),
            "server",
            "--single-node",
            "--fake-runtime",
            "--no-proxy",
            "--data-dir",
            str(self.data_dir),
            "--bind-addr",
            f"127.0.0.1:{self.port}",
            "--advertise-host",
            "127.0.0.1",
            "--metrics-bind-addr",
            f"127.0.0.1:{free_port()}",
            "--node-name",
            NODE,
            "--wal-fdatasync",
            "--allow-volatile-wal",
        ]
        self.proc: subprocess.Popen[bytes] | None = None
        self.returncode: int | None = None

    def __enter__(self) -> ReleaseServer:
        with open(self.log, "wb") as out:
            self.proc = subprocess.Popen(
                self.cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, start_new_session=True
            )
            register_child(self.proc, pgid=self.proc.pid)
        return self

    def tail(self) -> str:
        try:
            return self.log.read_text(encoding="utf-8", errors="replace")[-3000:]
        except OSError:
            return ""

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def __exit__(self, *exc) -> None:
        p = self.proc
        if p is None:
            return
        try:
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
                try:
                    self.returncode = p.wait(timeout=45)
                except subprocess.TimeoutExpired:
                    kill_process_group(p, signal.SIGKILL)
                    p.wait(timeout=10)
                    self.returncode = p.poll()
            else:
                self.returncode = p.returncode
        finally:
            unregister_child(p)
            self.proc = None


class Kubectl:
    """One pinned kubectl with its own HOME and discovery cache."""

    def __init__(self, slot: str, version: str, binary: Path, workdir: Path) -> None:
        self.slot = slot
        self.version = version
        self.binary = binary
        self.workdir = workdir / f"kubectl-{slot}"
        (self.workdir / "home").mkdir(parents=True, exist_ok=True)
        self.cache = self.workdir / "cache"

    def run(self, kubeconfig: Path, *args: str, stdin: str | None = None, timeout: float = 90) -> subprocess.CompletedProcess[str]:
        cmd = [str(self.binary), f"--kubeconfig={kubeconfig}", f"--cache-dir={self.cache}", *args]
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.workdir / "home"),
            "LANG": "C.UTF-8",
            "KUBECONFIG": str(kubeconfig),
        }
        rc, out, err = run_in_group(cmd, stdin, timeout, env, self.workdir)
        if rc is None:
            return subprocess.CompletedProcess(cmd, 124, out, err + f"\n<timed out after {timeout}s>")
        return subprocess.CompletedProcess(cmd, rc, out, err)


class Credentials:
    """Admin client cert, the cluster CA and per-ServiceAccount kubeconfigs."""

    def __init__(self, kubectl: Kubectl, admin_kubeconfig: Path, workdir: Path) -> None:
        r = kubectl.run(admin_kubeconfig, "config", "view", "--raw", "-o", "json")
        expect(r.returncode == 0, f"kubectl config view failed: {r.stderr}")
        cfg = json.loads(r.stdout)
        cluster = cfg["clusters"][0]["cluster"]
        user = cfg["users"][0]["user"]
        self.server = cluster["server"]
        self.dir = workdir / "creds"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.ca_data = cluster["certificate-authority-data"]
        self.ca = self._write("ca.crt", base64.b64decode(self.ca_data))
        self.cert = self._write("admin.crt", base64.b64decode(user["client-certificate-data"]))
        self.key = self._write("admin.key", base64.b64decode(user["client-key-data"]))
        host, _, port = self.server.removeprefix("https://").rpartition(":")
        self.host, self.port = host, int(port)

    def _write(self, name: str, data: bytes) -> Path:
        p = self.dir / name
        p.write_bytes(data)
        p.chmod(0o600)
        return p

    def token_kubeconfig(self, name: str, token: str) -> Path:
        doc = {
            "apiVersion": "v1",
            "kind": "Config",
            "clusters": [{"name": "rk", "cluster": {"server": self.server, "certificate-authority-data": self.ca_data}}],
            "users": [{"name": name, "user": {"token": token}}],
            "contexts": [{"name": name, "context": {"cluster": "rk", "user": name}}],
            "current-context": name,
        }
        p = self.dir / f"{name}.kubeconfig"
        p.write_text(json.dumps(doc))
        p.chmod(0o600)
        return p

    def request(self, path: str, *, accept: str = "application/json", token: str | None = None) -> tuple[int, str, str]:
        """One HTTPS GET as the admin (client cert) or with a bearer `token`."""
        ctx = ssl.create_default_context(cafile=str(self.ca))
        if token is None:
            ctx.load_cert_chain(str(self.cert), str(self.key))
        conn = http.client.HTTPSConnection(self.host, self.port, context=ctx, timeout=60)
        headers = {"Accept": accept}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        try:
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            return resp.status, resp.getheader("Content-Type", ""), resp.read().decode("utf-8", errors="replace")
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


def pod_doc(ns: str, name: str, spec: dict) -> dict:
    containers = []
    for cname, cpu, mem in spec["containers"]:
        c: dict = {"name": cname, "image": "registry.k8s.io/pause:3.10"}
        req = {k: v for k, v in (("cpu", cpu), ("memory", mem)) if v is not None}
        if req:
            c["resources"] = {"requests": req}
        containers.append(c)
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": ns, "labels": spec["labels"]},
        "spec": {"containers": containers, "terminationGracePeriodSeconds": 0},
    }


def rbac_docs() -> list[dict]:
    rules = [
        {"apiGroups": ["metrics.k8s.io"], "resources": ["nodes", "pods"], "verbs": ["get", "list"]},
        {"apiGroups": [""], "resources": ["nodes"], "verbs": ["get", "list"]},
    ]
    docs: list[dict] = [{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": n, "namespace": NS_A}}
                        for n in (NOBODY, CLUSTER_READER, NS_READER)]
    docs += [
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
         "metadata": {"name": "top-metrics-reader"}, "rules": rules},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
         "metadata": {"name": "top-metrics-reader"},
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "top-metrics-reader"},
         "subjects": [{"kind": "ServiceAccount", "name": CLUSTER_READER, "namespace": NS_A}]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
         "metadata": {"name": "top-pod-metrics", "namespace": NS_A},
         "rules": [{"apiGroups": ["metrics.k8s.io"], "resources": ["pods"], "verbs": ["get", "list"]}]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
         "metadata": {"name": "top-pod-metrics", "namespace": NS_A},
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "top-pod-metrics"},
         "subjects": [{"kind": "ServiceAccount", "name": NS_READER, "namespace": NS_A}]},
    ]
    return docs


class Gate:
    def __init__(self, server: ReleaseServer, setup_kubectl: Kubectl, workdir: Path) -> None:
        self.server = server
        self.k = setup_kubectl
        self.workdir = workdir
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []
        self.creds: Credentials | None = None
        self.tokens: dict[str, str] = {}
        self.kubeconfigs: dict[str, Path] = {}

    # -- plumbing ---------------------------------------------------------

    def ok(self, *args: str, kubeconfig: Path | None = None, stdin: str | None = None) -> str:
        r = self.k.run(kubeconfig or self.server.kubeconfig, *args, stdin=stdin)
        expect(r.returncode == 0, f"kubectl {' '.join(args)} failed (rc={r.returncode}): {r.stderr.strip()[-800:]}")
        return r.stdout

    def wait_for(self, desc: str, fn, timeout: float):
        deadline = time.monotonic() + timeout
        last: object = None
        while True:
            expect(self.server.alive(), f"server exited while waiting for {desc}:\n{self.server.tail()}")
            try:
                got = fn()
            except CheckFailed as e:
                got, last = None, e
            if got:
                return got
            expect(time.monotonic() < deadline, f"timed out after {timeout:.0f}s waiting for {desc} (last: {last})")
            time.sleep(0.5)

    def check(self, name: str, fn) -> None:
        t0 = time.monotonic()
        try:
            detail = fn()
        except CheckFailed as e:
            self.failed += 1
            self.failures.append(f"[{self.k.slot}] {name}: {e}")
            print(f"  [FAIL] {self.k.slot} :: {name} — {e}", flush=True)
            return
        self.passed += 1
        print(f"  [PASS] {self.k.slot} :: {name} — {detail} ({time.monotonic() - t0:.1f}s)", flush=True)

    # -- setup --------------------------------------------------------------

    def wait_ready(self) -> None:
        def ready():
            if not (self.server.kubeconfig.is_file() and self.server.kubeconfig.stat().st_size):
                return None
            r = self.k.run(self.server.kubeconfig, "get", "--raw", "/readyz", timeout=10)
            return r.returncode == 0 and r.stdout.strip() == "ok"

        self.wait_for("/readyz", ready, STARTUP_TIMEOUT_S)
        self.creds = Credentials(self.k, self.server.kubeconfig, self.workdir)

    def setup(self) -> None:
        for ns in (NS_A, NS_B):
            self.ok("create", "namespace", ns)
        for (ns, name), spec in PODS.items():
            self.ok("create", "-f", "-", stdin=json.dumps(pod_doc(ns, name, spec)))
        for doc in rbac_docs():
            self.ok("create", "-f", "-", stdin=json.dumps(doc))

        def all_running():
            for ns, name in PODS:
                pod = json.loads(self.ok("get", "pod", name, "-n", ns, "-o", "json"))
                states = [cs.get("state", {}) for cs in pod.get("status", {}).get("containerStatuses", [])]
                if len(states) != len(PODS[(ns, name)]["containers"]) or not all("running" in s for s in states):
                    return False
            return True

        self.wait_for("every pod Running", all_running, STARTUP_TIMEOUT_S)
        for sa in (NOBODY, CLUSTER_READER, NS_READER):
            token = self.ok("create", "token", sa, "-n", NS_A, "--duration=3600s").strip()
            expect(token.count(".") == 2, f"kubectl create token {sa} returned no JWT: {token[:40]!r}")
            self.tokens[sa] = token
            self.kubeconfigs[sa] = self.creds.token_kubeconfig(sa, token)

        # The engine needs two samples per container: wait until every pod
        # has metrics before the read sweep.
        def warm():
            out = self.ok("top", "pod", "-A", "--no-headers")
            names = {(r[0], r[1]) for r in table(out, headers=False)[1] if len(r) >= 2}
            missing = [k for k in PODS if k not in names]
            if missing:
                raise CheckFailed(f"no metrics yet for {missing}")
            return True

        self.wait_for("PodMetrics of every pod", warm, METRICS_TIMEOUT_S)

    # -- checks -------------------------------------------------------------

    def test_discovery(self) -> str:
        out = self.ok("api-resources", "--api-group=metrics.k8s.io", "-o", "wide", "--no-headers")
        rows = {r[0]: r for r in table(out, headers=False)[1]}
        expect(set(rows) == {"nodes", "pods"}, f"api-resources --api-group=metrics.k8s.io: {sorted(rows)}")
        for name, kind, namespaced in (("nodes", "NodeMetrics", "false"), ("pods", "PodMetrics", "true")):
            r = rows[name]
            expect("metrics.k8s.io/v1beta1" in r and kind in r and namespaced in r, f"{name} row {r}")
            expect(api_resources_verbs(r, kind) == ["get", "list"], f"{name} verbs {r}")
        groups = json.loads(self.ok("get", "--raw", "/apis"))
        g = [x for x in groups.get("groups", []) if x.get("name") == "metrics.k8s.io"]
        expect(g and g[0]["preferredVersion"]["groupVersion"] == "metrics.k8s.io/v1beta1", f"/apis metrics group: {g}")
        group = json.loads(self.ok("get", "--raw", "/apis/metrics.k8s.io"))
        expect(group.get("kind") == "APIGroup" and group.get("name") == "metrics.k8s.io", f"/apis/metrics.k8s.io: {group}")
        rl = json.loads(self.ok("get", "--raw", GV))
        res = {r["name"]: r for r in rl.get("resources", [])}
        expect(set(res) == {"nodes", "pods"}, f"{GV} resources {sorted(res)}")
        expect(res["nodes"]["kind"] == "NodeMetrics" and not res["nodes"]["namespaced"], f"nodes: {res['nodes']}")
        expect(res["pods"]["kind"] == "PodMetrics" and res["pods"]["namespaced"], f"pods: {res['pods']}")
        for r in res.values():
            expect(sorted(r["verbs"]) == ["get", "list"], f"verbs {r}")
        status, ctype, body = self.creds.request("/apis", accept=AGGREGATED_ACCEPT)
        expect(status == 200 and "APIGroupDiscoveryList" in ctype, f"aggregated /apis: {status} {ctype}")
        agg = json.loads(body)
        mg = [x for x in agg.get("items", []) if x.get("metadata", {}).get("name") == "metrics.k8s.io"]
        expect(mg, "metrics.k8s.io missing from aggregated discovery")
        v = mg[0]["versions"][0]
        expect(v["version"] == "v1beta1", f"aggregated version {v['version']}")
        ares = {r["resource"]: r for r in v["resources"]}
        expect(set(ares) == {"nodes", "pods"}, f"aggregated resources {sorted(ares)}")
        expect(ares["nodes"]["scope"] == "Cluster" and ares["nodes"]["responseKind"]["kind"] == "NodeMetrics", f"{ares['nodes']}")
        expect(ares["pods"]["scope"] == "Namespaced" and ares["pods"]["responseKind"]["kind"] == "PodMetrics", f"{ares['pods']}")
        return "api-resources, /apis (legacy + aggregated), APIGroup, APIResourceList"

    def _node_row(self, out: str) -> tuple[int, int]:
        header, rows = table(out)
        expect(header[0] == "NAME", f"header {header}")
        expect([r[0] for r in rows] == [NODE], f"top node rows {rows}")
        row = rows[0]
        cpu = row[column(header, "CPU(cores)")]
        mem = row[column(header, "MEMORY(bytes)")]
        expect(re.fullmatch(r"[0-9]+m", cpu), f"CPU(cores) {cpu!r} is not millicores")
        expect(re.fullmatch(r"[0-9]+Mi", mem), f"MEMORY(bytes) {mem!r} is not Mi")
        for pct in (row[column(header, "CPU(%)", "CPU%")], row[column(header, "MEMORY(%)", "MEMORY%")]):
            expect(re.fullmatch(r"[0-9]+%", pct), f"percentage {pct!r}")
        return int(cpu[:-1]), int(mem[:-2]) * MI

    def test_top_node(self) -> str:
        cpu_m, mem = self._node_row(self.ok("top", "node"))
        ncpu = os.cpu_count() or 1
        expect(0 < cpu_m <= ncpu * 1000, f"node CPU {cpu_m}m outside (0, {ncpu * 1000}m]")
        total = mem_total_bytes(Path("/proc/meminfo").read_text())
        expect(total is None or 0 < mem <= total, f"node memory {mem} outside (0, MemTotal={total}]")
        host = host_cgroup_working_set()
        if host is not None:
            slack = max(host // 4, 256 * MI)
            expect(abs(mem - host) <= slack, f"node working set {mem} vs host cgroup v2 root {host} (±{slack})")
        named = self._node_row(self.ok("top", "node", NODE))
        expect(named[1] > 0, f"top node {NODE}: {named}")
        labelled = self.ok("top", "node", "-l", f"kubernetes.io/hostname={NODE}")
        self._node_row(labelled)
        nohdr = table(self.ok("top", "node", "--no-headers"), headers=False)[1]
        expect(len(nohdr) == 1 and nohdr[0][0] == NODE, f"--no-headers rows {nohdr}")
        nm = json.loads(self.ok("get", "--raw", f"{GV}/nodes/{NODE}"))
        expect(nm.get("kind") == "NodeMetrics" and nm["metadata"]["name"] == NODE, f"NodeMetrics {nm}")
        expect(parse_quantity_nano(nm["usage"]["cpu"]) > 0 and parse_quantity_nano(nm["usage"]["memory"]) > 0, f"usage {nm['usage']}")
        nl = json.loads(self.ok("get", "--raw", f"{GV}/nodes"))
        expect(nl.get("kind") == "NodeMetricsList" and [i["metadata"]["name"] for i in nl["items"]] == [NODE], f"NodeMetricsList {nl}")
        return f"{NODE}: {cpu_m}m / {mem // MI}Mi (host cgroup v2 root {None if host is None else host // MI}Mi)"

    def _pods(self, *args: str, all_ns: bool = False) -> list[list[str]]:
        header, rows = table(self.ok("top", "pod", *args))
        want = (["NAMESPACE"] if all_ns else []) + ["NAME", "CPU(cores)", "MEMORY(bytes)"]
        expect(header == want, f"top pod {args} header {header}")
        return rows

    def test_top_pod(self) -> str:
        rows = self._pods("-A", all_ns=True)
        ours = [r for r in rows if (r[0], r[1]) in PODS]
        expect(sorted(ours) == sorted(expected_pod_rows(list(PODS), all_ns=True)), f"top pod -A: {ours}")
        for ns in (NS_A, NS_B):
            got = self._pods("-n", ns)
            expect(got == expected_pod_rows(sort_pods(pods_where(ns), None), all_ns=False), f"top pod -n {ns}: {got}")
        one = self._pods("web-1", "-n", NS_A)
        expect(one == expected_pod_rows([(NS_A, "web-1")], all_ns=False), f"top pod web-1: {one}")
        for by in ("cpu", "memory"):
            got = self._pods("-n", NS_A, f"--sort-by={by}")
            want = expected_pod_rows(sort_pods(pods_where(NS_A), by), all_ns=False)
            expect(got == want, f"--sort-by={by}: {got} != {want}")
        sel = self._pods("-n", NS_A, "-l", "app=web")
        expect(sel == expected_pod_rows(sort_pods(pods_where(NS_A, {"app": "web"}), None), all_ns=False), f"-l app=web: {sel}")
        sel2 = self._pods("-A", "-l", "app in (db,batch)", all_ns=True)
        want2 = expected_pod_rows(sort_pods(pods_where(values={"app": {"db", "batch"}}), None), all_ns=True)
        expect(sorted(sel2) == sorted(want2), f"-l 'app in (db,batch)': {sel2}")
        summed = self.ok("top", "pod", "-n", NS_A, "--sum")
        tot_cpu = sum(pod_usage(k)[0] for k in pods_where(NS_A))
        tot_mem = sum(pod_usage(k)[1] for k in pods_where(NS_A))
        last = [ln.split() for ln in summed.splitlines() if ln.strip()][-1]
        expect(last == [cpu_cell(tot_cpu), mem_cell(tot_mem)], f"--sum total {last} != {tot_cpu}m/{tot_mem // MI}Mi")
        return f"-A / -n / name / -l / --sort-by / --sum exact over {len(PODS)} pods"

    def test_top_pod_containers(self) -> str:
        header, rows = table(self.ok("top", "pod", "-n", NS_A, "--containers"))
        expect(header == ["POD", "NAME", "CPU(cores)", "MEMORY(bytes)"], f"--containers header {header}")
        want = expected_container_rows(sorted(pods_where(NS_A)))
        expect(sorted(rows) == sorted(want), f"--containers rows {rows} != {want}")
        lab = table(self.ok("top", "pod", "-n", NS_A, "--containers", "-l", "app=db"))[1]
        expect(sorted(lab) == sorted(expected_container_rows([(NS_A, "db-0")])), f"--containers -l app=db: {lab}")
        return f"{len(rows)} container rows exact"

    def test_raw_rest(self) -> str:
        pm = json.loads(self.ok("get", "--raw", f"{GV}/namespaces/{NS_A}/pods/web-0"))
        expect(pm.get("kind") == "PodMetrics" and pm["metadata"]["name"] == "web-0", f"PodMetrics {pm}")
        expect(pm["metadata"].get("labels", {}).get("app") == "web", f"labels not copied: {pm['metadata']}")
        got = {c["name"]: (parse_quantity_nano(c["usage"]["cpu"]), parse_quantity_nano(c["usage"]["memory"]) // 10**9)
               for c in pm["containers"]}
        want = {n: (container_usage(c, m)[0] * 10**6, container_usage(c, m)[1]) for n, c, m in PODS[(NS_A, "web-0")]["containers"]}
        expect(got == want, f"web-0 container usage {got} != {want}")
        expect(pm.get("window") and pm.get("timestamp"), f"window/timestamp {pm}")
        lst = json.loads(self.ok("get", "--raw", f"{GV}/pods"))
        names = {(i["metadata"]["namespace"], i["metadata"]["name"]) for i in lst.get("items", [])}
        expect(lst.get("kind") == "PodMetricsList" and set(PODS) <= names, f"PodMetricsList {sorted(names)}")
        ns = json.loads(self.ok("get", "--raw", f"{GV}/namespaces/{NS_A}/pods?labelSelector={quote('tier=frontend')}"))
        expect(sorted(i["metadata"]["name"] for i in ns["items"]) == ["web-0", "web-1"], f"labelSelector tier=frontend: {ns}")
        missing = self.k.run(self.server.kubeconfig, "get", "--raw", f"{GV}/namespaces/{NS_A}/pods/absent")
        expect(missing.returncode != 0 and ("NotFound" in missing.stderr or "not found" in missing.stderr), f"absent pod: {missing.stderr}")
        gm = self.ok("get", "podmetrics", "-n", NS_A, "-o", "name")
        expect(sorted(gm.split()) == sorted(f"podmetrics.metrics.k8s.io/{n}" for _, n in pods_where(NS_A)), f"get podmetrics: {gm}")
        gn = self.ok("get", "nodemetrics", "-o", "name")
        expect(gn.split() == [f"nodemetrics.metrics.k8s.io/{NODE}"], f"get nodemetrics: {gn}")
        return "nodes, nodes/{name}, pods, namespaces/{ns}/pods[?labelSelector], pods/{name}, get podmetrics/nodemetrics"

    def test_rbac(self) -> str:
        token = self.tokens[NOBODY]
        user = f"system:serviceaccount:{NS_A}:{NOBODY}"
        for path, res in ((f"{GV}/nodes", "nodes"), (f"{GV}/pods", "pods"), (f"{GV}/namespaces/{NS_A}/pods/web-0", "pods"),
                          (f"{GV}/nodes/{NODE}", "nodes")):
            status, _, body = self.creds.request(path, token=token)
            st = forbidden_status(body)
            expect(status == 403, f"GET {path} as {user}: HTTP {status} {body[:300]}")
            expect(st.get("kind") == "Status" and st.get("reason") == "Forbidden" and st.get("code") == 403, f"{path}: {st}")
            expect(f'"{res}"' in st.get("message", "") and "metrics.k8s.io" in st.get("message", ""), f"{path} message {st}")
        kc = self.kubeconfigs[NOBODY]
        for args in (("top", "node"), ("top", "pod", "-n", NS_A)):
            r = self.k.run(kc, *args)
            expect(r.returncode != 0 and "forbidden" in (r.stderr + r.stdout).lower(), f"{' '.join(args)} as {user}: rc={r.returncode} {r.stderr}")
        reader = self.kubeconfigs[CLUSTER_READER]
        self._node_row(self.ok("top", "node", kubeconfig=reader))
        rows = table(self.ok("top", "pod", "-n", NS_B, kubeconfig=reader))[1]
        expect(rows == expected_pod_rows(pods_where(NS_B), all_ns=False), f"reader top pod -n {NS_B}: {rows}")
        nsr = self.kubeconfigs[NS_READER]
        rows = table(self.ok("top", "pod", "-n", NS_A, kubeconfig=nsr))[1]
        expect(rows == expected_pod_rows(sort_pods(pods_where(NS_A), None), all_ns=False), f"ns-reader top pod -n {NS_A}: {rows}")
        for path in (f"{GV}/namespaces/{NS_B}/pods", f"{GV}/nodes", f"{GV}/pods"):
            status, _, body = self.creds.request(path, token=self.tokens[NS_READER])
            expect(status == 403, f"ns-reader GET {path}: HTTP {status} {body[:200]}")
        status, _, _ = self.creds.request(f"{GV}/namespaces/{NS_A}/pods", token=self.tokens[NS_READER])
        expect(status == 200, f"ns-reader GET {GV}/namespaces/{NS_A}/pods: HTTP {status}")
        return "403 Forbidden without access (raw + kubectl); cluster and namespace readers scoped"

    def run_all(self) -> None:
        for name, fn in (
            ("discovery", self.test_discovery),
            ("top-node", self.test_top_node),
            ("top-pod", self.test_top_pod),
            ("top-pod-containers", self.test_top_pod_containers),
            ("raw-rest", self.test_raw_rest),
            ("rbac", self.test_rbac),
        ):
            self.check(name, fn)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=GATE)
    ap.add_argument("--bin-dir", required=True, help="Directory holding the release rustkube-server-single")
    ap.add_argument("--kubectl", help="Comma-separated kubectl minor slots (default: all pinned)")
    ap.add_argument("--cache-dir", default=str(skew_install.default_cache_dir()), help="Pinned binary cache")
    ap.add_argument("--keep-workdir", action="store_true", help="Keep the work directory and server log")
    args = ap.parse_args(argv)

    binary = Path(args.bin_dir) / "rustkube-server-single"
    if not os.access(binary, os.X_OK):
        print(f"{GATE}: {binary} is not an executable release binary", file=sys.stderr)
        return 2
    versions = skew_install.load_versions()
    slots = args.kubectl.split(",") if args.kubectl else list(versions["kubectl"])
    bad = [s for s in slots if s not in versions["kubectl"]]
    if bad:
        raise SystemExit(f"unknown kubectl slot(s) {bad}; pinned: {', '.join(versions['kubectl'])}")
    cache = Path(args.cache_dir)
    bins = {s: (versions["kubectl"][s]["version"], skew_install.resolve(cache, "kubectl", s)) for s in slots}

    t0 = time.monotonic()
    passed = failed = 0
    failures: list[str] = []
    workdir = Path(tempfile.mkdtemp(prefix="rk-kubectl-top-release-"))
    with SignalGuard() as guard:
        try:
            with ReleaseServer(binary, workdir) as server:
                setup_k = Kubectl(slots[0], *bins[slots[0]], workdir)
                gate = Gate(server, setup_k, workdir)
                try:
                    gate.wait_ready()
                    print(f"==> [{GATE}] release {binary} ready at {gate.creds.server}", flush=True)
                    gate.setup()
                except CheckFailed as e:
                    print(f"{GATE}: setup failed: {e}\nserver log tail:\n{server.tail()}", file=sys.stderr)
                    return 1
                for slot in slots:
                    ver, kbin = bins[slot]
                    print(f"==> [{GATE}] kubectl {slot} ({ver})", flush=True)
                    gate.k = Kubectl(slot, ver, kbin, workdir)
                    gate.run_all()
                passed, failed, failures = gate.passed, gate.failed, gate.failures
                if failed:
                    print(f"server log tail:\n{server.tail()}", file=sys.stderr)
            if server.returncode not in (0, None):
                failed += 1
                failures.append(f"server exited {server.returncode} on SIGTERM (expected a clean 0)")
        except Interrupted as exc:
            with guard.deferred():
                kill_children()
            print(f"{GATE}: interrupted by {signal.Signals(exc.signum).name}", file=sys.stderr)
            return exc.exit_code
        finally:
            if args.keep_workdir:
                print(f"{GATE}: kept {workdir}", file=sys.stderr)
            else:
                shutil.rmtree(workdir, ignore_errors=True)

    print(f"==> [{GATE}] summary: {passed} passed, {failed} failed ({time.monotonic() - t0:.1f}s) "
          f"[{', '.join(f'{s}={bins[s][0]}' for s in slots)}]", flush=True)
    if failures:
        print("FAILURES:", file=sys.stderr)
        for f in failures:
            print("  -", f, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
