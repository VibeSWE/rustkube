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
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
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

STARTUP_TIMEOUT_S = 90.0
WAIT_S = 90.0
DRAIN_TIMEOUT_S = 240

T = TypeVar("T")


class GateError(Exception):
    """A failed gate check (message says what was expected and observed)."""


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


def pod_running_ready(pod: dict) -> bool:
    if (pod.get("status") or {}).get("phase") != "Running":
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
        "observed": int(st.get("observedGeneration") or 0) >= int(gen) and int(gen) > 0,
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


def deployment_doc(name: str, replicas: int, *, emptydir: bool = False) -> dict:
    spec: dict = {"containers": [_container()], "terminationGracePeriodSeconds": 0}
    if emptydir:
        spec["volumes"] = [{"name": "scratch", "emptyDir": {}}]
        spec["containers"][0]["volumeMounts"] = [{"name": "scratch", "mountPath": "/scratch"}]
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
    """A child in its own session (process group), logs to a file."""

    def __init__(self, name: str, argv: list[str], log_path: Path, env: dict[str, str]) -> None:
        self.name = name
        self.argv = argv
        self.log_path = log_path
        self._log = open(log_path, "wb")  # noqa: SIM115 - closed in stop()
        self.p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=self._log, stderr=subprocess.STDOUT,
                                  env=env, start_new_session=True)

    def alive(self) -> bool:
        return self.p.poll() is None

    def tail(self, n: int = 40) -> str:
        try:
            return "\n".join(self.log_path.read_text(errors="replace").splitlines()[-n:])
        except OSError:
            return ""

    def stop(self, grace: float = 15.0) -> None:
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
        self._log.close()


class Kubectl:
    def __init__(self, binary: Path, kubeconfig: Path, home: Path) -> None:
        self.binary = binary
        self.kubeconfig = kubeconfig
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
            raise GateError(f"kubectl {' '.join(args)} failed rc={r.returncode}: {r.stderr.strip()[-2000:]}")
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

    def start(self) -> Kubectl:
        for b in ("rustkube-server-single", "rustkube"):
            check(os.access(self.bin_dir / b, os.X_OK), f"missing executable {self.bin_dir / b}")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.work),
               "RUST_LOG": os.environ.get("RUST_LOG", "warn")}
        token = make_bootstrap_token()
        token_file = self.work / "bootstrap-token"
        fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(f"# {GATE}\n{token}\n")
        api_port, metrics_port = free_port(), free_port()
        data = self.work / "server"
        log(f"starting rustkube-server-single (node {CP_NODE}, https://127.0.0.1:{api_port}, agent-join)")
        self.server = Proc("server", server_argv(self.bin_dir, data, api_port, metrics_port, token_file),
                           self.work / "server.log", env)
        kubeconfig = data / "admin.kubeconfig"

        def server_up() -> bool:
            if not self.server or not self.server.alive():
                raise Fatal(f"rustkube-server-single exited early:\n{self.server.tail() if self.server else ''}")
            return kubeconfig.is_file()

        wait_until("admin.kubeconfig", server_up, STARTUP_TIMEOUT_S, 0.25)
        k = Kubectl(self.kubectl_bin, kubeconfig, self.work)
        self.k = k

        def readyz() -> bool:
            server_up()
            r = k.run("get", "--raw", "/readyz", timeout=10)
            return r.returncode == 0 and r.stdout.strip() == "ok"

        wait_until("/readyz == ok", readyz, STARTUP_TIMEOUT_S, 0.25)
        log("apiserver /readyz = ok")

        # Bootstrap kubeconfig for the worker, written by kubectl itself.
        ca_b64 = k.ok("config", "view", "--raw", "--minify", "-o",
                      "jsonpath={.clusters[0].cluster.certificate-authority-data}").strip()
        ca = self.work / "ca.crt"
        ca.write_bytes(base64.b64decode(ca_b64))
        bk = self.work / "bootstrap.kubeconfig"
        kb = Kubectl(self.kubectl_bin, bk, self.work)
        server_url = f"https://127.0.0.1:{api_port}"
        kb.ok("config", "set-cluster", "rustkube", f"--server={server_url}", f"--certificate-authority={ca}",
              "--embed-certs=true")
        kb.ok("config", "set-credentials", "tls-bootstrap", f"--token={token}")
        kb.ok("config", "set-context", "bootstrap", "--cluster=rustkube", "--user=tls-bootstrap")
        kb.ok("config", "use-context", "bootstrap")
        os.chmod(bk, 0o600)

        log(f"starting rustkube agent (node {WORKER_NODE}, CSR TLS bootstrap)")
        self.agent = Proc("agent", agent_argv(self.bin_dir, self.work / "agent", bk), self.work / "agent.log", env)

        def both_ready() -> bool:
            if not self.agent or not self.agent.alive():
                raise Fatal(f"rustkube agent exited early:\n{self.agent.tail() if self.agent else ''}")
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

    def stop(self) -> None:
        for p in (self.agent, self.server):
            if p is not None:
                p.stop()

    def diagnostics(self) -> str:
        parts = []
        for p in (self.server, self.agent):
            if p is not None:
                parts.append(f"--- {p.name} log tail ({p.log_path}) ---\n{p.tail()}")
        return "\n".join(parts)


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


class Gate:
    def __init__(self, k: Kubectl, work: Path) -> None:
        self.k = k
        self.work = work
        self.results: list[tuple[str, str, str]] = []

    def step(self, name: str, fn: Callable[[], str]) -> None:
        t0 = time.monotonic()
        try:
            detail = fn()
        except GateError as e:
            self.results.append((name, "FAIL", str(e)))
            log(f"FAIL {name} ({time.monotonic() - t0:.1f}s): {e}")
            raise
        self.results.append((name, "PASS", detail))
        log(f"PASS {name} ({time.monotonic() - t0:.1f}s): {detail}")

    # -- helpers -----------------------------------------------------------

    def wait_pods(self, selector: str, n: int, desc: str, pred: Callable[[list[dict]], bool] | None = None,
                  timeout: float = WAIT_S) -> list[dict]:
        def ok() -> list[dict] | None:
            pods = live_pods(self.k.pods(selector))
            if len(pods) != n or not all(pod_running_ready(p) for p in pods):
                return None
            if pred is not None and not pred(pods):
                return None
            return pods

        return wait_until(desc, ok, timeout)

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
        self.k.ok("cordon", CP_NODE)
        self.k.apply(daemonset_doc("node-agent"))
        self.k.apply(deployment_doc("web", 2, emptydir=True))
        self.k.apply(pdb_doc("web-pdb", "web", 2))
        web = self.wait_pods("app=web", 2, "2 web Pods Running on the worker",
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
        body.write_text(json.dumps(eviction_body(NS, victim)))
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
        with open(out_path, "w") as fo, open(err_path, "w") as fe:
            drain = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=fo, stderr=fe, env=self.k.env,
                                     text=True, start_new_session=True)
            try:
                # While the PDB forbids disruption the eviction is refused
                # (429) and kubectl keeps retrying every 5s.
                def blocked_twice() -> bool:
                    if drain.poll() is not None:
                        raise GateError(f"drain exited rc={drain.returncode} while the PDB forbids eviction: "
                                        f"{err_path.read_text()[-1500:]!r}")
                    p = parse_drain_output(out_path.read_text(), err_path.read_text())
                    return sum(1 for _, m in p["retries"] if PDB_VIOLATION in m) >= 2

                wait_until("kubectl drain to hit the PDB 429 twice", blocked_twice, 60.0)
                pods = live_pods(self.k.pods("app=web"))
                check({p["metadata"]["name"]: p["metadata"]["uid"] for p in pods} == self.original_web,
                      "web Pods changed while the PDB forbids disruption")
                # Relax the budget: the disruption controller now allows one
                # disruption at a time.
                self.k.ok("patch", "pdb", "web-pdb", "-n", NS, "--type=merge", "-p", '{"spec":{"minAvailable":1}}')
                try:
                    rc = drain.wait(timeout=DRAIN_TIMEOUT_S + 30)
                except subprocess.TimeoutExpired:
                    raise GateError("kubectl drain did not finish after the PDB was relaxed") from None
            finally:
                if drain.poll() is None:
                    os.killpg(drain.pid, signal.SIGKILL)
                    drain.wait()
        stdout, stderr = out_path.read_text(), err_path.read_text()
        check(rc == 0, f"kubectl drain rc={rc}: {stderr[-2000:]!r}")
        p = parse_drain_output(stdout, stderr)
        check(p["drained"] == [WORKER_NODE], f"no `node/{WORKER_NODE} drained`: {stdout!r}")
        check(not p["deleting"], f"drain fell back to DELETE instead of eviction: {p['deleting']}")
        want = sorted(f"{NS}/{n}" for n in self.original_web)
        mine = sorted({x for x in p["evicting"] if x.startswith(f"{NS}/")})
        check(mine == want, f"evicting {p['evicting']} != {want}")
        check(sorted(p["warnings"].get(LOCAL_STORAGE_WARNING, [])) == want,
              f"local-storage warning {p['warnings']} does not list exactly {want}")
        check(sorted(set(p["evicted"])) == sorted(self.original_web), f"evicted {p['evicted']} != {sorted(self.original_web)}")
        ds_ref = f"{NS}/{self.worker_ds[0]}"
        check(ds_ref in p["ignored_daemonset"], f"DaemonSet Pod {ds_ref} not reported as ignored: {p['ignored_daemonset']}")
        check(ds_ref not in p["evicting"], f"DaemonSet Pod {ds_ref} was evicted")
        n429 = sum(1 for _, m in p["retries"] if PDB_VIOLATION in m)
        check(n429 >= 2, f"expected >= 2 PDB 429 retries, saw {p['retries']}")

        # Post-state: evicted Pods re-created and running ELSEWHERE.
        web = self.wait_pods("app=web", 2, f"2 replacement web Pods Running on {CP_NODE}",
                             lambda ps: all(pod_node(x) == CP_NODE for x in ps))
        check(not ({x["metadata"]["uid"] for x in web} & set(self.original_web.values())), "an original web Pod survived")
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
        return (f"{n429} PDB 429 retries, then evicted {sorted(p['evicted'])} via pods/eviction; skipped DaemonSet Pod "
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


def resolve_kubectl(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit)
    sys.path.insert(0, str(SKEW_DIR))
    from skewharness import install as skew_install  # noqa: PLC0415

    return skew_install.resolve(skew_install.default_cache_dir(), "kubectl", KUBECTL_SLOT)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=f"{GATE}: kubectl cordon/uncordon/drain against release RustKube")
    ap.add_argument("--bin-dir", required=True, help="dir with release rustkube-server-single and rustkube")
    ap.add_argument("--kubectl", help=f"kubectl binary (default: pinned {KUBECTL_VERSION} from the skew-harness cache)")
    ap.add_argument("--work-dir", help="work dir (default: a fresh temp dir, removed on success)")
    ap.add_argument("--keep", action="store_true", help="keep the work dir")
    args = ap.parse_args(argv)

    def on_signal(signum: int, _frame: object) -> None:
        raise Interrupted(signum)

    old = {s: signal.signal(s, on_signal) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    work = Path(args.work_dir) if args.work_dir else Path(tempfile.mkdtemp(prefix="rk-drain-cordon-"))
    work.mkdir(parents=True, exist_ok=True)
    cluster: Cluster | None = None
    ok = False
    try:
        kubectl = resolve_kubectl(args.kubectl)
        cluster = Cluster(Path(args.bin_dir).resolve(), kubectl, work)
        k = cluster.start()
        gate = Gate(k, work)
        try:
            gate.run_all()
            ok = True
        finally:
            (work / "summary.json").write_text(json.dumps(
                {"gate": GATE, "kubectl": KUBECTL_VERSION, "status": "PASS" if ok else "FAIL",
                 "steps": [{"name": n, "status": s, "detail": d} for n, s, d in gate.results]}, indent=2))
    except (GateError, Fatal) as e:
        log(f"FAIL: {e}")
        if cluster is not None:
            print(cluster.diagnostics(), file=sys.stderr)
    except Interrupted as e:
        log(f"ABORTED: {e}")
        return 128 + e.signum
    finally:
        if cluster is not None:
            cluster.stop()
        for s, h in old.items():
            signal.signal(s, h)
        if ok and not args.keep and not args.work_dir:
            shutil.rmtree(work, ignore_errors=True)
        elif not ok:
            log(f"work dir kept: {work}")
    if ok:
        log(f"PASS {GATE}: cordon, uncordon and drain (PDB 429, DaemonSet skip, rescheduling) green "
            f"on release rustkube-server-single + rustkube agent with kubectl {KUBECTL_VERSION}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
