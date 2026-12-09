#!/usr/bin/env python3
"""Release-binary stage of the Phase-2 gate `test-kubectl-top` (build-graph
nodes `rk-metrics-api` and `test-kubectl-top`, shipped-server definition of
done): real unmodified pinned `kubectl` binaries (v1.36 / v1.37.3 / v1.38)
against the SHIPPED `rustkube-server-single server --single-node
--spawn-runtime` release binary with its REAL runtime.

There is no `--fake-runtime` release pass. The server supervises its own
`rustkube-anchor` / `rustkube-rt` / `rustkube-launch`, pulls a hermetic
busybox image from a local OCI registry and runs real containers in real
cgroup v2 leaves on a stock CNI bridge, all inside private net + mount
namespaces of this (root) process. Its built-in `metrics.k8s.io/v1beta1`
reads those cgroups (`node_metrics`), and every number `kubectl top` prints is
cross-checked against the kernel's own counters read here independently:
each container's cgroup is found from its process (`/proc/<pid>/cgroup` of
the process carrying a unique argv marker), never from the server's layout.
Markers carry a per-run ID and are only matched inside this run's own cgroup
base, so concurrent gates on one host never see each other's containers.

Workloads: a CPU-bound container holding ~40 MiB, a pod with a native
sidecar (`restartPolicy: Always` init container), a pod running only its
(never-ending) init container, and an idle pod in a second namespace.

Checks per kubectl slot:

  1. Discovery: `metrics.k8s.io/v1beta1` `nodes` / `pods` in `kubectl
     api-resources`, legacy and aggregated `/apis`, `APIGroup`,
     `APIResourceList`.
  2. `kubectl top node`: CPU / memory against the host cgroup v2 root's own
     counters (and above the CPU-bound container's share).
  3. `kubectl top pod --containers`: exactly the running containers (native
     sidecar and running init container included), each CPU / memory value
     against its own cgroup's `cpu.stat` rate and working set.
  4. `kubectl top pod`: `-A`, `-n`, `-l` (equality and set-based),
     `--sort-by=cpu|memory`, `--sum`; pod totals against the summed
     container cgroups.
  5. Raw REST: `.../nodes[/{name}]`, `.../pods`, `.../namespaces/{ns}/pods
     [/{name}]` with a `labelSelector`; `kubectl get nodemetrics` /
     `podmetrics`.
  6. RBAC: `403 Forbidden` without metrics access; cluster and namespace
     readers see exactly their scope.

Once: a user `v1beta1.metrics.k8s.io` APIService (an HTTPS extension server
on a local dummy interface, TLS from its own CA via `openssl`) takes the
group-version over through the shipped HTTPS listener, requests are proxied
with the caller's identity, and deleting the APIService restores the
built-in. After SIGTERM the server must exit 0 and leave no cgroup (and no
process in the run's cgroups) behind. The server runs in a run-owned cgroup;
a forced shutdown kills that cgroup, the runtime's cgroup subtree and the
server's whole (frozen) descendant tree, whatever their process groups.

Exit codes: 0 pass, 1 failures, 2 usage, 77 not runnable here (not root,
no cgroup v2, missing tools) — never green. All checks are always-on
(`expect`, never `assert`), so the gate behaves the same under `-O` / `-OO`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import http.server
import json
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
from typing import NamedTuple
from urllib.parse import quote

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"
OCI_REGISTRY = REPO_ROOT / "tools" / "first-pod-single-node" / "oci_registry.py"
sys.path.insert(0, str(SKEW_DIR))
from skewharness import install as skew_install  # noqa: E402
from skewharness.util import (  # noqa: E402
    Interrupted,
    SignalGuard,
    defer_signals,
    group_alive,
    kill_children,
    kill_process_group,
    register_child,
    run_in_group,
    unregister_child,
)

GATE = "test-kubectl-top/release"
NODE = "rk-top-node"
STARTUP_TIMEOUT_S = 180.0
METRICS_TIMEOUT_S = 120.0
SAMPLE_WINDOW_S = 8.0
MI = 1024 * 1024
GV = "/apis/metrics.k8s.io/v1beta1"
AGGREGATED_ACCEPT = (
    "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList,"
    "application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList,"
    "application/json"
)
EXIT_SKIP = 77
CGROUP_ROOT = Path("/sys/fs/cgroup")

POD_CIDR = "10.244.0.0/16"
CNI_SUBNET = "10.244.0.0/24"
CNI_GATEWAY = "10.244.0.1"
CNI_BRIDGE = "rktop0"
CNI_NET = "rk-kubectl-top"
CNI_PLUGINS_VERSION = "v1.9.0"
CNI_PLUGINS_SHA256_AMD64 = "58c03705426e929658f45a851df15a86d06ef680cacbf3f2dc127731ca265c28"
CNI_PLUGINS_URL = (
    f"https://github.com/containernetworking/plugins/releases/download/{CNI_PLUGINS_VERSION}/"
    f"cni-plugins-linux-amd64-{CNI_PLUGINS_VERSION}.tgz"
)
IMAGE_REPO = "rustkube/first-pod:v1"

# The extension API server of the APIService takeover check: a dummy
# interface of the private network namespace (the aggregator never dials
# loopback), behind a selector-less Service + EndpointSlice.
EXT_IFACE = "rktopext0"
EXT_IP = "10.250.0.1"
EXT_PORT = 4443
EXT_SVC = "metrics-server"
EXT_NS = "kube-system"
APISERVICE = "v1beta1.metrics.k8s.io"
REMOTE_NODE = "remote-node"

NS_A = "top-a"
NS_B = "top-b"
BB = "/bin/busybox"


class Ctr(NamedTuple):
    """One workload container: it holds `hold_mib` MiB of anonymous memory,
    then spins (`busy`) or sleeps forever."""

    name: str
    hold_mib: int = 0
    busy: bool = False
    sidecar: bool = False
    cpu_limit: str | None = None


# (namespace, pod) -> labels, init containers, containers; `blocked`: the
# (never-ending) init container is the only thing that ever runs.
PODS: dict[tuple[str, str], dict] = {
    (NS_A, "burn-0"): {
        "labels": {"app": "burn", "tier": "frontend"},
        "init": [],
        "containers": [Ctr("burner", 40, busy=True, cpu_limit="250m")],
    },
    (NS_A, "sidecar-0"): {
        "labels": {"app": "web", "tier": "frontend"},
        "init": [Ctr("shipper", 16, sidecar=True)],
        "containers": [Ctr("app", 4)],
    },
    (NS_A, "init-only-0"): {
        "labels": {"app": "db", "tier": "backend"},
        "init": [Ctr("wait", 8)],
        "containers": [Ctr("app")],
        "blocked": True,
    },
    (NS_B, "idle-0"): {
        "labels": {"app": "batch", "tier": "worker"},
        "init": [],
        "containers": [Ctr("worker")],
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


def cpu_cell_milli(cell: str) -> int:
    """kubectl's `CPU(cores)` cell (`123m`, or whole cores) in millicores."""
    expect(re.fullmatch(r"[0-9]+m?", cell) is not None, f"CPU cell {cell!r}")
    return int(cell[:-1]) if cell.endswith("m") else int(cell) * 1000


def mem_cell_bytes(cell: str) -> int:
    """kubectl's `MEMORY(bytes)` cell (`812Mi`) in bytes (MiB floor)."""
    expect(re.fullmatch(r"[0-9]+(Ki|Mi|Gi)", cell) is not None, f"MEMORY cell {cell!r}")
    return parse_quantity_nano(cell) // 10**9


def close_enough(got: float, want: float, rel: float, absolute: float) -> bool:
    """`|got - want|` within `absolute` or `rel` of the larger value."""
    return abs(got - want) <= max(absolute, rel * max(abs(got), abs(want)))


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
    expect(all(re.fullmatch(r"[a-z]+", v) for v in verbs), f"VERBS cell {row[i]!r}")
    return sorted(verbs)


def cgroup_working_set(d: Path) -> int | None:
    """A cgroup v2 directory's working set as the kubelet reports it:
    `memory.current - inactive_file` when the directory has `memory.current`
    (every non-root cgroup), else (the root) `memory.stat` `anon + file -
    inactive_file` (cAdvisor)."""
    try:
        stat = dict(line.split() for line in (d / "memory.stat").read_text().splitlines() if line.strip())
    except (OSError, ValueError):
        return None
    inactive = int(stat.get("inactive_file", 0))
    cur = d / "memory.current"
    if cur.exists():
        try:
            return max(int(cur.read_text().strip()) - inactive, 0)
        except (OSError, ValueError):
            return None
    try:
        return max(int(stat["anon"]) + int(stat["file"]) - inactive, 0)
    except (KeyError, ValueError):
        return None


def cgroup_cpu_usec(d: Path) -> int | None:
    """`cpu.stat` `usage_usec` of a cgroup v2 directory."""
    try:
        for line in (d / "cpu.stat").read_text().splitlines():
            k, _, v = line.partition(" ")
            if k == "usage_usec":
                return int(v)
    except (OSError, ValueError):
        return None
    return None


def proc_stat_busy_usec(proc_stat: str) -> int | None:
    """Busy CPU time (µs) of `/proc/stat`'s aggregate `cpu` line (all but
    `idle` / `iowait`; `USER_HZ` = 100)."""
    for line in proc_stat.splitlines():
        if line.startswith("cpu "):
            try:
                f = [int(x) for x in line.split()[1:9]]
            except ValueError:
                return None
            if len(f) < 8:
                return None
            user, nice, system, _idle, _iowait, irq, softirq, steal = f
            return (user + nice + system + irq + softirq + steal) * 10_000
    return None


def rate_milli(u0: int, t0: float, u1: int, t1: float) -> int:
    """Millicores of a `usage_usec` counter between two readings."""
    expect(t1 > t0, f"sample times {t0} >= {t1}")
    return round((u1 - u0) / 1000 / (t1 - t0))


def proc_cgroup_path(text: str) -> str | None:
    """The cgroup v2 path of a `/proc/<pid>/cgroup` (`0::/path`)."""
    for line in text.splitlines():
        if line.startswith("0::"):
            return line[3:].strip() or "/"
    return None


def new_run_id() -> str:
    """A per-run ID, unique across concurrent gates on one host (pids alone
    may repeat across PID namespaces): names the run's cgroup base and is
    part of every container marker."""
    return f"{os.getpid()}-{secrets.token_hex(4)}"


def marker_of(ns: str, pod: str, ctr: str, run_id: str) -> str:
    """The unique argv word (`$0` of `sh -c`) of one workload container of
    the run `run_id`."""
    return f"rk-top.{run_id}.{ns}.{pod}.{ctr}"


def marker_pids(marker: str, proc: Path = Path("/proc")) -> list[int]:
    """PIDs whose argv carries `marker` as a whole word after `busybox sh -c`."""
    out = []
    for d in proc.iterdir():
        if not d.name.isdigit():
            continue
        try:
            argv = (d / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if len(argv) >= 5 and argv[0].endswith(b"busybox") and argv[1:3] == [b"sh", b"-c"] and argv[4] == marker.encode():
            out.append(int(d.name))
    return sorted(out)


def marker_cgroup(marker: str, proc: Path = Path("/proc"), root: Path = CGROUP_ROOT,
                  scope: Path | None = None) -> Path:
    """The single cgroup v2 directory of the processes carrying `marker`;
    with `scope` (the run's own cgroup base), only cgroups inside it count."""
    paths = set()
    for pid in marker_pids(marker, proc):
        try:
            p = proc_cgroup_path((proc / str(pid) / "cgroup").read_text())
        except OSError:
            continue
        if p is None:
            continue
        d = root / p.lstrip("/")
        if scope is None or d == scope or scope in d.parents:
            paths.add(d)
    expect(len(paths) == 1, f"processes of {marker} (scope {scope}): cgroups {sorted(map(str, paths))}")
    return next(iter(paths))


def container_script(c: Ctr) -> str:
    alloc = f"a=$({BB} yes | {BB} head -c {c.hold_mib * MI})" if c.hold_mib else ":"
    loop = "while :; do :; done" if c.busy else f"while :; do {BB} sleep 1; done"
    return f"{alloc}; {loop}"


def container_doc(ns: str, pod: str, c: Ctr, image: str, run_id: str) -> dict:
    doc: dict = {
        "name": c.name,
        "image": image,
        "imagePullPolicy": "IfNotPresent",
        "command": [BB, "sh", "-c", container_script(c), marker_of(ns, pod, c.name, run_id)],
        "resources": {"requests": {"cpu": "10m", "memory": "8Mi"}},
    }
    if c.cpu_limit is not None:
        doc["resources"]["limits"] = {"cpu": c.cpu_limit}
    if c.sidecar:
        doc["restartPolicy"] = "Always"
    return doc


def pod_doc(ns: str, name: str, spec: dict, image: str, run_id: str) -> dict:
    pod: dict = {
        "automountServiceAccountToken": False,
        "terminationGracePeriodSeconds": 2,
        "containers": [container_doc(ns, name, c, image, run_id) for c in spec["containers"]],
    }
    if spec["init"]:
        pod["initContainers"] = [container_doc(ns, name, c, image, run_id) for c in spec["init"]]
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": ns, "labels": spec["labels"]},
        "spec": pod,
    }


def metered(spec: dict) -> list[str]:
    """The containers `PodMetrics` must list: running regular containers and
    native sidecars, or only the init container of a blocked pod."""
    if spec.get("blocked"):
        return sorted(c.name for c in spec["init"])
    return sorted([c.name for c in spec["containers"]] + [c.name for c in spec["init"] if c.sidecar])


def pod_started(pod: dict, spec: dict) -> bool:
    """Every container `metered(spec)` expects is running (status reported)."""
    st = pod.get("status", {})
    running = {cs.get("name") for key in ("containerStatuses", "initContainerStatuses")
               for cs in st.get(key) or [] if "running" in (cs.get("state") or {})}
    return set(metered(spec)) <= running


def pods_where(ns: str | None = None, labels: dict[str, str] | None = None,
               values: dict[str, set[str]] | None = None) -> list[tuple[str, str]]:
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


def sorted_desc(values: list[int]) -> bool:
    return all(a >= b for a, b in zip(values, values[1:]))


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


def extension_docs(ca_pem: bytes) -> tuple[list[dict], dict]:
    """The selector-less Service + EndpointSlice of the extension server and
    the merge patch pointing `v1beta1.metrics.k8s.io` at it."""
    svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": EXT_SVC, "namespace": EXT_NS},
           "spec": {"ports": [{"name": "https", "port": 443, "targetPort": EXT_PORT, "protocol": "TCP"}]}}
    eps = {"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
           "metadata": {"name": f"{EXT_SVC}-manual", "namespace": EXT_NS,
                        "labels": {"kubernetes.io/service-name": EXT_SVC,
                                   "endpointslice.kubernetes.io/managed-by": "test-kubectl-top"}},
           "addressType": "IPv4",
           "endpoints": [{"addresses": [EXT_IP], "conditions": {"ready": True}}],
           "ports": [{"name": "https", "port": EXT_PORT, "protocol": "TCP"}]}
    patch = {"metadata": {"labels": {"k8s-app": "metrics-server"}},
             "spec": {"service": {"namespace": EXT_NS, "name": EXT_SVC, "port": 443},
                      "caBundle": base64.b64encode(ca_pem).decode()}}
    return [svc, eps], patch


def extension_reply(path: str) -> tuple[int, dict]:
    """The extension server's documents (metrics-server's shape)."""
    res = [{"name": n, "singularName": "", "namespaced": ns, "kind": k, "verbs": ["get", "list"],
            "categories": ["remote"]} for n, k, ns in (("nodes", "NodeMetrics", False), ("pods", "PodMetrics", True))]
    if path == GV:
        return 200, {"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": "metrics.k8s.io/v1beta1",
                     "resources": res}
    if path == f"{GV}/nodes":
        return 200, {"kind": "NodeMetricsList", "apiVersion": "metrics.k8s.io/v1beta1", "metadata": {},
                     "items": [{"metadata": {"name": REMOTE_NODE, "creationTimestamp": "2026-12-06T00:00:00Z"},
                                "timestamp": "2026-12-06T00:00:00Z", "window": "20s",
                                "usage": {"cpu": "7m", "memory": "7Mi"}}]}
    if path == "/openapi/v2":
        return 200, {"swagger": "2.0", "info": {"title": "metrics-server", "version": "v0.7"}, "paths": {},
                     "definitions": {}}
    if path == "/openapi/v3":
        return 200, {"paths": {}}
    return 404, {"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404}


def cni_conflist(ipam_dir: Path) -> dict:
    return {
        "cniVersion": "1.0.0",
        "name": CNI_NET,
        "plugins": [{
            "type": "bridge", "bridge": CNI_BRIDGE, "isGateway": True, "ipMasq": False, "hairpinMode": True,
            "ipam": {"type": "host-local", "dataDir": str(ipam_dir),
                     "ranges": [[{"subnet": CNI_SUBNET, "gateway": CNI_GATEWAY}]],
                     "routes": [{"dst": "0.0.0.0/0"}]},
        }],
    }


def server_cmd(bin_dir: Path, workdir: Path, run_dir: Path, rt_cgroup_parent: Path, cni_conf: Path,
               cni_bin: Path, registry: str, api_port: int, metrics_port: int) -> list[str]:
    """`rustkube-server-single server --single-node` with its own real runtime
    (never `--fake-runtime`), serving the built-in `metrics.k8s.io/v1beta1`
    (`--enable-metrics-api`: the server's default, passed explicitly)."""
    return [
        str(bin_dir / "rustkube-server-single"), "server", "--single-node", "--spawn-runtime", "--stop-runtime-on-exit", "--no-proxy",
        "--enable-metrics-api",
        "--data-dir", str(workdir / "data"),
        "--bind-addr", f"127.0.0.1:{api_port}", "--advertise-host", "127.0.0.1",
        "--metrics-bind-addr", f"127.0.0.1:{metrics_port}",
        "--node-name", NODE, "--pod-cidr", POD_CIDR,
        "--runtime-socket", str(run_dir / "rt.sock"), "--runtime-bin-dir", str(bin_dir),
        "--rt-cgroup-parent", str(rt_cgroup_parent),
        "--cni-conf-dir", str(cni_conf), "--cni-bin-dir", str(cni_bin),
        "--insecure-registry", registry,
        "--wal-fdatasync", "--allow-volatile-wal",
    ]


# ---------------------------------------------------------------------------
# Child processes: signal-safe spawn, stop and reap
# ---------------------------------------------------------------------------


def proc_stat_state_ppid(pid: int, proc: Path = Path("/proc")) -> tuple[str, int] | None:
    """`(state, ppid)` of `/proc/<pid>/stat` (None once it is gone)."""
    try:
        text = (proc / str(pid) / "stat").read_text()
    except OSError:
        return None
    rest = text.rpartition(")")[2].split()
    if len(rest) < 2:
        return None
    try:
        return rest[0], int(rest[1])
    except ValueError:
        return None


def pid_alive(pid: int, proc: Path = Path("/proc")) -> bool:
    """Whether `pid` is a live (not zombie / dead) process."""
    st = proc_stat_state_ppid(pid, proc)
    return st is not None and st[0] not in ("Z", "X", "x")


def child_pids(pid: int, proc: Path = Path("/proc")) -> list[int]:
    """The live children of `pid` (any process group or session)."""
    out = []
    for d in proc.iterdir():
        if not d.name.isdigit():
            continue
        st = proc_stat_state_ppid(int(d.name), proc)
        if st is not None and st[1] == pid:
            out.append(int(d.name))
    return sorted(out)


def freeze_tree(root: int, settle: float = 1.0, proc: Path = Path("/proc")) -> list[int]:
    """SIGSTOP `root` and then, top-down, every descendant — each one is
    stopped before its children are listed, so nothing forks past the
    snapshot and nothing is reparented away — and return them all, root
    first. Process groups and sessions are irrelevant (`setsid` children
    are found by parentage)."""
    me = os.getpid()
    seen: list[int] = []
    queue = [root]
    while queue:
        pid = queue.pop(0)
        if pid in seen or pid == me:
            continue
        try:
            os.kill(pid, signal.SIGSTOP)
        except (ProcessLookupError, PermissionError):
            continue
        seen.append(pid)
        end = time.monotonic() + settle
        while True:
            st = proc_stat_state_ppid(pid, proc)
            if st is None or st[0] in ("T", "t", "Z", "X", "x") or time.monotonic() >= end:
                break
            time.sleep(0.005)
        queue.extend(child_pids(pid, proc))
    return seen


def cgroup_tree_pids(d: Path) -> list[int]:
    """Live PIDs in the cgroup v2 directory `d` and all its descendants."""
    if not d.is_dir():
        return []
    pids: set[int] = set()
    for c in [d, *(x for x in d.rglob("*") if x.is_dir())]:
        try:
            text = (c / "cgroup.procs").read_text()
        except OSError:
            continue
        pids.update(int(x) for x in text.split() if x.isdigit())
    return sorted(pid for pid in pids if pid != os.getpid() and pid_alive(pid))


def kill_cgroup_tree(d: Path, timeout: float = 10.0) -> list[int]:
    """SIGKILL every process of the cgroup v2 subtree `d` (`cgroup.kill`, and
    each PID of every `cgroup.procs` for kernels without it) until it is
    empty or `timeout` passes. Returns every PID it found (killed)."""
    found: set[int] = set()
    end = time.monotonic() + timeout
    while True:
        pids = cgroup_tree_pids(d)
        if not pids or time.monotonic() >= end:
            return sorted(found)
        found.update(pids)
        try:
            (d / "cgroup.kill").write_text("1")
        except OSError:
            pass
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        time.sleep(0.02)


def run_leftover_pids(leader: int, cgroups: tuple[Path, ...] = (), proc: Path = Path("/proc")) -> list[int]:
    """Live run-owned PIDs other than the (reaped) `leader`: every process
    of its process group or session (`/proc/<pid>/stat` pgrp / session ==
    `leader`, as spawned with `start_new_session`) and of the run-owned
    `cgroups` subtrees. Read BEFORE any cleanup signal, so a worker the
    cleanup would kill is still seen (and reported) as a leftover."""
    me = os.getpid()
    found: set[int] = set()
    for d in proc.iterdir():
        if not d.name.isdigit():
            continue
        pid = int(d.name)
        if pid in (me, leader):
            continue
        try:
            rest = (d / "stat").read_text().rpartition(")")[2].split()
        except OSError:
            continue
        try:
            state, pgrp, sid = rest[0], int(rest[2]), int(rest[3])
        except (IndexError, ValueError):
            continue
        if leader in (pgrp, sid) and state not in ("Z", "X", "x"):
            found.add(pid)
    for c in cgroups:
        found.update(cgroup_tree_pids(c))
    found.discard(leader)
    return sorted(found)


def kill_run_tree(p: subprocess.Popen, cgroups: tuple[Path, ...] = ()) -> None:
    """Forced shutdown: SIGKILL the leader's whole descendant tree (frozen
    first, so a `setsid` / `process_group(0)` child such as the managed
    runtime's anchor and `rustkube-rt` is reached too), its process group,
    and every process of the run-owned `cgroups`."""
    tree = freeze_tree(p.pid) if p.poll() is None else []
    kill_process_group(p, signal.SIGKILL)
    for pid in tree:
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    for d in cgroups:
        kill_cgroup_tree(d)


def stop_and_reap(p: subprocess.Popen, term_timeout: float, kill_timeout: float = 30.0,
                  cgroups: tuple[Path, ...] = (), leftovers: list[int] | None = None) -> int | None:
    """SIGTERM the leader (a graceful server shutdown stops its own runtime),
    escalate after `term_timeout` to SIGKILL of everything the run owns
    (`kill_run_tree`: its descendants in any process group, its process
    group, its `cgroups`), and REAP it; then SIGKILL whatever is left of the
    group (workers of an exited leader). Returns the exit status, or None if
    the leader could not be reaped within `kill_timeout` (the caller then
    keeps it registered). With `leftovers`, every run-owned process still
    alive once the leader is reaped (`run_leftover_pids`) is appended to it
    BEFORE the group is killed, so a clean exit 0 that leaves a worker
    behind is reported instead of silently cleaned up."""
    if p.poll() is None:
        try:
            p.send_signal(signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            p.wait(timeout=term_timeout)
        except subprocess.TimeoutExpired:
            kill_run_tree(p, cgroups)
    deadline = time.monotonic() + kill_timeout
    rc = p.poll()
    while rc is None and time.monotonic() < deadline:
        try:
            rc = p.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            kill_run_tree(p, cgroups)
    if leftovers is not None:
        leftovers.extend(pid for pid in run_leftover_pids(p.pid, cgroups) if pid not in leftovers)
    kill_process_group(p, signal.SIGKILL)
    pgid = getattr(p, "_skew_pgid", None)
    end = time.monotonic() + 5.0
    while group_alive(pgid) and time.monotonic() < end:
        time.sleep(0.05)
    return rc


class ReleaseServer:
    """A long-lived child in its own session (the release server, or the
    local registry). Spawn and registration are one critical section (a
    SIGTERM / SIGINT in between is deferred until the child is registered,
    then still stops it); stopping is shielded (a first signal is deferred,
    later ones ignored) and the child stays registered — so `kill_children`
    still reaches its process group — until it is confirmed reaped."""

    def __init__(self, cmd: list[str], log: Path, stop_timeout: float = 60.0, cgroup: Path | None = None,
                 sweep: tuple[Path, ...] = ()) -> None:
        # With `cgroup` (an existing, empty, run-owned cgroup v2 leaf), the
        # child joins it before it execs, so nothing it ever forks escapes
        # the run's cgroups; `sweep` adds the run's other cgroups (the
        # runtime's subtree). Both are killed on a forced shutdown and swept
        # after the leader is reaped (`self.swept`: what was still there,
        # recorded before any cleanup signal — its process group / session
        # and these cgroups — so a leftover of a clean exit 0 still fails).
        self.cmd = cmd if cgroup is None else [
            "/bin/sh", "-c", 'echo $$ > "$0/cgroup.procs" && exec "$@"', str(cgroup), *cmd]
        self.log = log
        self.stop_timeout = stop_timeout
        self.cgroups = tuple(d for d in (cgroup, *sweep) if d is not None)
        self.proc: subprocess.Popen[bytes] | None = None
        self.returncode: int | None = None
        self.swept: list[int] = []

    def __enter__(self) -> ReleaseServer:
        try:
            with defer_signals():
                with open(self.log, "wb") as out:
                    self.proc = subprocess.Popen(
                        self.cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, start_new_session=True
                    )
                register_child(self.proc, pgid=self.proc.pid)
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def tail(self, n: int = 3000) -> str:
        try:
            return self.log.read_text(encoding="utf-8", errors="replace")[-n:]
        except OSError:
            return ""

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def __exit__(self, *exc) -> None:
        p = self.proc
        if p is None:
            return
        with defer_signals():
            rc = stop_and_reap(p, self.stop_timeout, cgroups=self.cgroups, leftovers=self.swept)
            for d in self.cgroups:
                self.swept.extend(pid for pid in kill_cgroup_tree(d) if pid not in self.swept)
            if rc is not None:
                self.returncode = rc
                unregister_child(p)
                self.proc = None


# ---------------------------------------------------------------------------
# The node: private namespaces, cgroups, CNI, registry
# ---------------------------------------------------------------------------


def run_ok(cmd: list[str], what: str) -> str:
    r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    expect(r.returncode == 0, f"{what}: {' '.join(cmd)} failed (rc={r.returncode}): {r.stderr.strip()[-500:]}")
    return r.stdout


def fetch_pinned(url: str, sha256: str, dest: Path) -> Path:
    def ok(p: Path) -> bool:
        return p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest() == sha256

    if ok(dest):
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    with urllib.request.urlopen(url, timeout=120) as resp, open(tmp, "wb") as out:  # noqa: S310 (pinned https URL)
        shutil.copyfileobj(resp, out)
    if not ok(tmp):
        tmp.unlink(missing_ok=True)
        raise CheckFailed(f"sha256 mismatch for {url}")
    os.replace(tmp, dest)
    return dest


def prepare_cni(workdir: Path, cache: Path) -> Path:
    """The CNI plugin directory: `CNI_BIN_DIR` (explicit, unverified) or the
    pinned containernetworking/plugins archive, verified, in a fresh dir."""
    override = os.environ.get("CNI_BIN_DIR")
    if override:
        d = Path(override)
        for p in ("bridge", "host-local"):
            expect(os.access(d / p, os.X_OK), f"missing CNI plugin {d / p}")
        return d
    expect(os.uname().machine == "x86_64", "set CNI_BIN_DIR (the pinned plugin archive is amd64-only)")
    tgz = fetch_pinned(CNI_PLUGINS_URL, CNI_PLUGINS_SHA256_AMD64, cache / f"cni-plugins-{CNI_PLUGINS_VERSION}.tgz")
    d = workdir / "cni-bin"
    d.mkdir()
    with tarfile.open(tgz) as tf:
        for name in ("bridge", "host-local", "loopback"):
            member = tf.getmember(f"./{name}")
            src = tf.extractfile(member)
            expect(src is not None, f"{name} missing from {tgz}")
            (d / name).write_bytes(src.read())
            (d / name).chmod(0o755)
    return d


def preflight(bin_dir: Path) -> str | None:
    """Why the real-runtime gate cannot run here (None: it can)."""
    if os.geteuid() != 0:
        return "needs root (real namespaces, cgroups, veths and overlay mounts; there is no fake-runtime release pass)"
    if not hasattr(os, "unshare"):
        return "needs Python >= 3.12 (os.unshare)"
    try:
        fs = run_ok(["stat", "-fc", "%T", str(CGROUP_ROOT)], "cgroup fs").strip()
    except (CheckFailed, OSError) as e:
        return f"cannot stat {CGROUP_ROOT}: {e}"
    if fs != "cgroup2fs":
        return f"needs cgroup v2 at {CGROUP_ROOT} (found {fs})"
    for tool in ("ip", "mount", "openssl"):
        if shutil.which(tool) is None:
            return f"missing tool: {tool}"
    for b in ("rustkube-server-single", "rustkube-anchor", "rustkube-rt", "rustkube-launch"):
        if not os.access(bin_dir / b, os.X_OK):
            return f"missing release binary {bin_dir / b}"
    return None


class RealNode:
    """This process' private net + mount namespaces (so the pod bridge,
    veths, mounts and the extension interface never touch the host), a
    private tmpfs `/run`, a cgroup v2 base this run creates and removes, the
    CNI config and the local OCI registry."""

    def __init__(self, workdir: Path, image_dir: Path, cni_bin: Path, run_id: str | None = None) -> None:
        self.workdir = workdir
        self.image_dir = image_dir
        self.cni_bin = cni_bin
        self.run_id = run_id or new_run_id()
        self.cg_base = CGROUP_ROOT / f"rk-kubectl-top-{self.run_id}"
        self.orig_cg: Path | None = None
        self.cg_created = False
        self.registry: ReleaseServer | None = None
        self.registry_addr = ""
        self.run_dir = Path("/run/rustkube")
        self.cni_conf = workdir / "cni" / "net.d"

    @property
    def rt_cgroup_parent(self) -> Path:
        return self.cg_base / "rustkube"

    @property
    def server_cgroup(self) -> Path:
        """The release server's own run-owned cgroup (a leaf it joins before
        exec): forced cleanup kills it, whatever process groups it holds."""
        return self.cg_base / "server"

    def __enter__(self) -> RealNode:
        try:
            return self._enter()
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def _enter(self) -> RealNode:
        with defer_signals():
            os.unshare(os.CLONE_NEWNET | os.CLONE_NEWNS)
            run_ok(["mount", "--make-rprivate", "/"], "private mounts")
            run_ok(["mount", "-t", "tmpfs", "-o", "mode=0755,nosuid,nodev", "tmpfs", "/run"], "private /run")
            # A sysfs of this network namespace with a fresh cgroup2 mount on
            # it (same cgroup namespace: the full host hierarchy), best effort;
            # nothing is ever bind-mounted under the work directory.
            if subprocess.run(["mount", "-t", "sysfs", "sysfs", "/sys"], capture_output=True).returncode == 0:
                if subprocess.run(["mount", "-t", "cgroup2", "cgroup2", str(CGROUP_ROOT)], capture_output=True).returncode != 0:
                    run_ok(["umount", "/sys"], "restore the host sysfs view")
                    print("note: no cgroup2 on a private sysfs; keeping the host sysfs view", file=sys.stderr)
            else:
                print("note: could not mount a private sysfs; keeping the host sysfs view", file=sys.stderr)
            run_ok(["ip", "link", "set", "lo", "up"], "loopback")
            run_ok(["ip", "link", "add", EXT_IFACE, "type", "dummy"], "extension interface")
            run_ok(["ip", "addr", "add", f"{EXT_IP}/32", "dev", EXT_IFACE], "extension address")
            run_ok(["ip", "link", "set", EXT_IFACE, "up"], "extension interface up")
            # The cgroup base: this process moves into `<base>/harness`, so the
            # base itself holds no process and may delegate controllers.
            self.orig_cg = CGROUP_ROOT / (proc_cgroup_path(Path("/proc/self/cgroup").read_text()) or "/").lstrip("/")
            self.cg_base.mkdir()
            self.cg_created = True
            (self.cg_base / "harness").mkdir()
            (self.cg_base / "harness" / "cgroup.procs").write_text(str(os.getpid()))
            for c in ("cpu", "memory", "pids"):
                try:
                    (self.cg_base / "cgroup.subtree_control").write_text(f"+{c}")
                except OSError:
                    pass
            ctl = (self.cg_base / "cgroup.subtree_control").read_text().split()
            expect({"cpu", "memory", "pids"} <= set(ctl), f"cannot delegate cpu+memory+pids under {self.cg_base}: {ctl}")
            self.server_cgroup.mkdir()
            self.cni_conf.mkdir(parents=True)
            (self.cni_conf / "10-rk-kubectl-top.conflist").write_text(
                json.dumps(cni_conflist(self.workdir / "cni" / "ipam"), indent=2))
        ready = self.workdir / "registry.ready"
        self.registry = ReleaseServer(
            [sys.executable, str(OCI_REGISTRY), "serve", "--dir", str(self.image_dir), "--port", "0",
             "--ready-file", str(ready)],
            self.workdir / "registry.log", stop_timeout=5.0,
        )
        self.registry.__enter__()
        deadline = time.monotonic() + 30
        while not (ready.is_file() and ready.read_text().strip()):
            expect(self.registry.alive(), f"local OCI registry exited: {self.registry.tail()}")
            expect(time.monotonic() < deadline, "local OCI registry did not start")
            time.sleep(0.05)
        self.registry_addr = f"127.0.0.1:{ready.read_text().strip()}"
        return self

    def leaked_cgroups(self) -> list[str]:
        """Cgroups left under the runtime's parent (after the server stopped)."""
        if not self.rt_cgroup_parent.is_dir():
            return []
        return sorted(str(p) for p in self.rt_cgroup_parent.rglob("*") if p.is_dir())

    def __exit__(self, *exc) -> None:
        with defer_signals():
            if self.registry is not None:
                self.registry.__exit__(None, None, None)
            if self.cg_created:
                # Nothing of this run survives it: every process left in the
                # run's cgroups (but this one's own leaf) is killed first.
                for d in (self.server_cgroup, self.rt_cgroup_parent):
                    kill_cgroup_tree(d)
                if self.orig_cg is not None:
                    try:
                        (self.orig_cg / "cgroup.procs").write_text(str(os.getpid()))
                    except OSError:
                        pass
                # Only the base this run created is traversed, deepest first.
                for d in sorted((p for p in self.cg_base.rglob("*") if p.is_dir()), key=lambda p: -len(p.parts)):
                    try:
                        d.rmdir()
                    except OSError:
                        pass
                try:
                    self.cg_base.rmdir()
                except OSError as e:
                    print(f"note: could not remove {self.cg_base}: {e}", file=sys.stderr)


# ---------------------------------------------------------------------------
# The extension API server of the APIService takeover check
# ---------------------------------------------------------------------------


def make_extension_tls(d: Path) -> tuple[Path, Path, bytes]:
    """A CA and a `metrics-server.<ns>.svc` serving certificate (openssl)."""
    d.mkdir(parents=True, exist_ok=True)
    ca_key, ca_crt, key, csr, crt, ext = (d / n for n in ("ca.key", "ca.crt", "tls.key", "tls.csr", "tls.crt", "ext.cnf"))
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    run_ok(["openssl", "req", "-x509", *ec, "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "2",
            "-subj", "/CN=rk-kubectl-top-extension-ca", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign"], "extension CA")
    run_ok(["openssl", "req", *ec, "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={EXT_SVC}"], "extension CSR")
    ext.write_text(f"subjectAltName=DNS:{EXT_SVC}.{EXT_NS}.svc\nextendedKeyUsage=serverAuth\n"
                   "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n")
    run_ok(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
            "-CAcreateserial", "-out", str(crt), "-days", "2", "-extfile", str(ext)], "extension certificate")
    return crt, key, ca_crt.read_bytes()


class ExtensionServer:
    """metrics-server's stand-in on `EXT_IP:EXT_PORT` (HTTPS, HTTP/1.1),
    recording each request's `X-Remote-User`."""

    def __init__(self, crt: Path, key: Path) -> None:
        self.seen: list[tuple[str, str]] = []
        seen = self.seen

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:  # noqa: D102
                pass

            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                seen.append((self.headers.get("X-Remote-User", ""), path))
                code, doc = extension_reply(path)
                body = json.dumps(doc).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(crt), str(key))
        ctx.set_alpn_protocols(["http/1.1"])
        self.httpd = http.server.ThreadingHTTPServer((EXT_IP, EXT_PORT), Handler)
        self.httpd.daemon_threads = True
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> ExtensionServer:
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


# ---------------------------------------------------------------------------
# kubectl and raw HTTPS
# ---------------------------------------------------------------------------


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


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


class Sample(NamedTuple):
    t: float
    usec: int
    working_set: int


class Gate:
    def __init__(self, server: ReleaseServer, kubeconfig: Path, setup_kubectl: Kubectl, workdir: Path,
                 image: str = "", run_id: str = "", cg_scope: Path | None = None) -> None:
        self.server = server
        # Markers carry `run_id`; their cgroups are only looked up inside
        # `cg_scope` (this run's cgroup base).
        self.run_id = run_id or new_run_id()
        self.cg_scope = cg_scope
        self.kubeconfig = kubeconfig
        self.k = setup_kubectl
        self.workdir = workdir
        self.image = image
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []
        self.creds: Credentials | None = None
        self.tokens: dict[str, str] = {}
        self.kubeconfigs: dict[str, Path] = {}
        # (namespace, pod, container) -> its cgroup v2 directory.
        self.cgroups: dict[tuple[str, str, str], Path] = {}

    # -- plumbing ---------------------------------------------------------

    def ok(self, *args: str, kubeconfig: Path | None = None, stdin: str | None = None) -> str:
        r = self.k.run(kubeconfig or self.kubeconfig, *args, stdin=stdin)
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

    # -- independent measurements -------------------------------------------

    def sample(self) -> dict[tuple[str, str, str], Sample]:
        out = {}
        for key, d in self.cgroups.items():
            usec, ws = cgroup_cpu_usec(d), cgroup_working_set(d)
            expect(usec is not None and ws is not None, f"cgroup {d} of {key} is unreadable")
            out[key] = Sample(time.monotonic(), usec, ws)
        return out

    def measured(self) -> dict[tuple[str, str, str], tuple[int, int]]:
        """Each container's CPU (millicores over `SAMPLE_WINDOW_S`) and
        working set, read from its own cgroup — never from the server."""
        a = self.sample()
        time.sleep(SAMPLE_WINDOW_S)
        b = self.sample()
        return {k: (rate_milli(a[k].usec, a[k].t, b[k].usec, b[k].t), b[k].working_set) for k in b}

    # -- setup --------------------------------------------------------------

    def wait_ready(self) -> None:
        def ready():
            if not (self.kubeconfig.is_file() and self.kubeconfig.stat().st_size):
                return None
            r = self.k.run(self.kubeconfig, "get", "--raw", "/readyz", timeout=10)
            return r.returncode == 0 and r.stdout.strip() == "ok"

        self.wait_for("/readyz", ready, STARTUP_TIMEOUT_S)
        self.creds = Credentials(self.k, self.kubeconfig, self.workdir)

    def setup(self) -> None:
        for ns in (NS_A, NS_B):
            self.ok("create", "namespace", ns)
        for (ns, name), spec in PODS.items():
            self.ok("create", "-f", "-", stdin=json.dumps(pod_doc(ns, name, spec, self.image, self.run_id)))
        for doc in rbac_docs():
            self.ok("create", "-f", "-", stdin=json.dumps(doc))

        def all_started():
            for (ns, name), spec in PODS.items():
                if not pod_started(json.loads(self.ok("get", "pod", name, "-n", ns, "-o", "json")), spec):
                    raise CheckFailed(f"{ns}/{name} not running yet")
            return True

        self.wait_for("every workload container running", all_started, STARTUP_TIMEOUT_S)
        for (ns, name), spec in PODS.items():
            for c in metered(spec):
                key = (ns, name, c)
                marker = marker_of(ns, name, c, self.run_id)
                self.cgroups[key] = self.wait_for(
                    f"the cgroup of {key}", lambda m=marker: marker_cgroup(m, scope=self.cg_scope), 60)
        # The memory holders have filled their buffers.
        def filled():
            for (ns, name), spec in PODS.items():
                for c in spec["init"] + spec["containers"]:
                    d = self.cgroups.get((ns, name, c.name))
                    if d is not None and c.hold_mib and (cgroup_working_set(d) or 0) < c.hold_mib * MI:
                        raise CheckFailed(f"{ns}/{name}/{c.name} holds {cgroup_working_set(d)} bytes")
            return True

        self.wait_for("the workloads' memory", filled, 60)
        for sa in (NOBODY, CLUSTER_READER, NS_READER):
            token = self.ok("create", "token", sa, "-n", NS_A, "--duration=3600s").strip()
            expect(token.count(".") == 2, f"kubectl create token {sa} returned no JWT: {token[:40]!r}")
            self.tokens[sa] = token
            self.kubeconfigs[sa] = self.creds.token_kubeconfig(sa, token)

        def warm():
            rows = table(self.ok("top", "pod", "-A", "--containers", "--no-headers"), headers=False)[1]
            got = {(r[0], r[1], r[2]) for r in rows if len(r) >= 3}
            missing = sorted(k for k in self.cgroups if k not in got)
            if missing:
                raise CheckFailed(f"no metrics yet for {missing}")
            return True

        self.wait_for("PodMetrics of every running container", warm, METRICS_TIMEOUT_S)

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
        expect(any(x.get("name") == "apiregistration.k8s.io" for x in groups.get("groups", [])),
               "apiregistration.k8s.io (the aggregation layer) missing from /apis")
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
        for pct in (row[column(header, "CPU(%)", "CPU%")], row[column(header, "MEMORY(%)", "MEMORY%")]):
            expect(re.fullmatch(r"[0-9]+%", pct), f"percentage {pct!r}")
        return cpu_cell_milli(row[column(header, "CPU(cores)")]), mem_cell_bytes(row[column(header, "MEMORY(bytes)")])

    def test_top_node(self) -> str:
        def host_usec() -> int:
            u = cgroup_cpu_usec(CGROUP_ROOT)
            if u is None:
                u = proc_stat_busy_usec(Path("/proc/stat").read_text())
            expect(u is not None, "host CPU time unreadable")
            return u

        t0, u0 = time.monotonic(), host_usec()
        time.sleep(SAMPLE_WINDOW_S)
        t1, u1 = time.monotonic(), host_usec()
        cpu_m, mem = self._node_row(self.ok("top", "node"))
        host_m = rate_milli(u0, t0, u1, t1)
        ncpu = os.cpu_count() or 1
        expect(0 < cpu_m <= ncpu * 1000, f"node CPU {cpu_m}m outside (0, {ncpu * 1000}m]")
        expect(close_enough(cpu_m, host_m, 0.5, 250), f"node CPU {cpu_m}m vs host cgroup v2 root {host_m}m")
        burner = max(m for (_, _, c), (m, _) in self.measured().items() if c == "burner")
        expect(cpu_m + 50 >= burner, f"node CPU {cpu_m}m below the CPU-bound container's {burner}m")
        total = mem_total_bytes(Path("/proc/meminfo").read_text())
        expect(total is None or 0 < mem <= total, f"node memory {mem} outside (0, MemTotal={total}]")
        host = cgroup_working_set(CGROUP_ROOT)
        expect(host is not None, "host cgroup v2 root working set unreadable")
        expect(close_enough(mem, host, 0.25, 256 * MI), f"node working set {mem} vs host cgroup v2 root {host}")
        named = self._node_row(self.ok("top", "node", NODE))
        expect(named[1] > 0, f"top node {NODE}: {named}")
        self._node_row(self.ok("top", "node", "-l", f"kubernetes.io/hostname={NODE}"))
        nohdr = table(self.ok("top", "node", "--no-headers"), headers=False)[1]
        expect(len(nohdr) == 1 and nohdr[0][0] == NODE, f"--no-headers rows {nohdr}")
        nm = json.loads(self.ok("get", "--raw", f"{GV}/nodes/{NODE}"))
        expect(nm.get("kind") == "NodeMetrics" and nm["metadata"]["name"] == NODE, f"NodeMetrics {nm}")
        expect(parse_quantity_nano(nm["usage"]["cpu"]) > 0 and parse_quantity_nano(nm["usage"]["memory"]) > 0, f"usage {nm['usage']}")
        nl = json.loads(self.ok("get", "--raw", f"{GV}/nodes"))
        expect(nl.get("kind") == "NodeMetricsList" and [i["metadata"]["name"] for i in nl["items"]] == [NODE], f"NodeMetricsList {nl}")
        return f"{NODE}: {cpu_m}m (host {host_m}m) / {mem // MI}Mi (host {host // MI}Mi)"

    def _container_rows(self, *args: str) -> dict[tuple[str, str], tuple[int, int]]:
        header, rows = table(self.ok("top", "pod", "--containers", *args))
        expect(header == ["POD", "NAME", "CPU(cores)", "MEMORY(bytes)"], f"--containers header {header}")
        return {(r[0], r[1]): (cpu_cell_milli(r[2]), mem_cell_bytes(r[3])) for r in rows}

    def test_top_pod_containers(self) -> str:
        want = self.measured()
        detail = []
        for ns in (NS_A, NS_B):
            got = self._container_rows("-n", ns)
            expect(set(got) == {(p, c) for (n, p, c) in want if n == ns},
                   f"--containers -n {ns}: {sorted(got)} != running containers {sorted((p, c) for (n, p, c) in want if n == ns)}")
            for (pod, ctr), (cpu, mem) in got.items():
                m, ws = want[(ns, pod, ctr)]
                expect(close_enough(cpu, m, 0.35, 30), f"{ns}/{pod}/{ctr} CPU {cpu}m vs its cgroup {m}m")
                expect(close_enough(mem, ws, 0.15, 6 * MI), f"{ns}/{pod}/{ctr} memory {mem} vs its cgroup {ws}")
                detail.append(f"{pod}/{ctr}={cpu}m/{mem // MI}Mi")
        expect(want[(NS_A, "burn-0", "burner")][0] >= 100, f"the CPU-bound container only used {want[(NS_A, 'burn-0', 'burner')][0]}m")
        lab = self._container_rows("-n", NS_A, "-l", "app=web")
        expect(set(lab) == {("sidecar-0", "app"), ("sidecar-0", "shipper")}, f"--containers -l app=web (native sidecar): {sorted(lab)}")
        return "; ".join(detail)

    def _pods(self, *args: str, all_ns: bool = False) -> list[list[str]]:
        header, rows = table(self.ok("top", "pod", *args))
        want = (["NAMESPACE"] if all_ns else []) + ["NAME", "CPU(cores)", "MEMORY(bytes)"]
        expect(header == want, f"top pod {args} header {header}")
        return rows

    def test_top_pod(self) -> str:
        want = self.measured()
        rows = self._pods("-A", all_ns=True)
        ours = {(r[0], r[1]): (cpu_cell_milli(r[2]), mem_cell_bytes(r[3])) for r in rows if (r[0], r[1]) in PODS}
        expect(set(ours) == set(PODS), f"top pod -A: {sorted(ours)}")
        for key, (cpu, mem) in ours.items():
            ctrs = [v for k, v in want.items() if k[:2] == key]
            m, ws = sum(c for c, _ in ctrs), sum(w for _, w in ctrs)
            expect(close_enough(cpu, m, 0.35, 30 * len(ctrs)), f"{key} CPU {cpu}m vs its containers' cgroups {m}m")
            expect(close_enough(mem, ws, 0.15, 6 * MI * len(ctrs)), f"{key} memory {mem} vs its containers' cgroups {ws}")
        for ns in (NS_A, NS_B):
            names = [r[0] for r in self._pods("-n", ns)]
            expect(names == sorted(n for _, n in pods_where(ns)), f"top pod -n {ns}: {names}")
        one = self._pods("init-only-0", "-n", NS_A)
        expect([r[0] for r in one] == ["init-only-0"], f"top pod init-only-0 (only its init container runs): {one}")
        for by, col in (("cpu", 1), ("memory", 2)):
            got = self._pods("-n", NS_A, f"--sort-by={by}")
            vals = [cpu_cell_milli(r[1]) if col == 1 else mem_cell_bytes(r[2]) for r in got]
            expect(got and got[0][0] == "burn-0" and sorted_desc(vals), f"--sort-by={by}: {got}")
        sel = [r[0] for r in self._pods("-n", NS_A, "-l", "app=web")]
        expect(sel == ["sidecar-0"], f"-l app=web: {sel}")
        sel2 = sorted((r[0], r[1]) for r in self._pods("-A", "-l", "app in (db,batch)", all_ns=True))
        expect(sel2 == sorted(pods_where(values={"app": {"db", "batch"}})), f"-l 'app in (db,batch)': {sel2}")
        summed = [ln.split() for ln in self.ok("top", "pod", "-n", NS_A, "--sum").splitlines() if ln.strip()]
        body = [r for r in summed[1:] if len(r) == 3]
        last = summed[-1]
        expect(len(last) == 2, f"--sum total line {last}")
        tot_cpu = sum(cpu_cell_milli(r[1]) for r in body)
        tot_mem = sum(mem_cell_bytes(r[2]) for r in body)
        expect(abs(cpu_cell_milli(last[0]) - tot_cpu) <= len(body), f"--sum CPU {last[0]} vs rows {tot_cpu}m")
        expect(abs(mem_cell_bytes(last[1]) - tot_mem) <= len(body) * MI, f"--sum memory {last[1]} vs rows {tot_mem}")
        return f"-A totals vs cgroups over {len(PODS)} pods; -n / name / -l / --sort-by / --sum"

    def test_raw_rest(self) -> str:
        pm = json.loads(self.ok("get", "--raw", f"{GV}/namespaces/{NS_A}/pods/sidecar-0"))
        expect(pm.get("kind") == "PodMetrics" and pm["metadata"]["name"] == "sidecar-0", f"PodMetrics {pm}")
        expect(pm["metadata"].get("labels", {}).get("app") == "web", f"labels not copied: {pm['metadata']}")
        expect(sorted(c["name"] for c in pm["containers"]) == ["app", "shipper"], f"sidecar-0 containers {pm['containers']}")
        for c in pm["containers"]:
            parse_quantity_nano(c["usage"]["cpu"])
            parse_quantity_nano(c["usage"]["memory"])
        expect(pm.get("window") and pm.get("timestamp"), f"window/timestamp {pm}")
        init = json.loads(self.ok("get", "--raw", f"{GV}/namespaces/{NS_A}/pods/init-only-0"))
        expect([c["name"] for c in init["containers"]] == ["wait"], f"init-only-0 containers {init['containers']}")
        lst = json.loads(self.ok("get", "--raw", f"{GV}/pods"))
        names = {(i["metadata"]["namespace"], i["metadata"]["name"]) for i in lst.get("items", [])}
        expect(lst.get("kind") == "PodMetricsList" and set(PODS) <= names, f"PodMetricsList {sorted(names)}")
        ns = json.loads(self.ok("get", "--raw", f"{GV}/namespaces/{NS_A}/pods?labelSelector={quote('tier=frontend')}"))
        expect(sorted(i["metadata"]["name"] for i in ns["items"]) == ["burn-0", "sidecar-0"], f"labelSelector tier=frontend: {ns}")
        missing = self.k.run(self.kubeconfig, "get", "--raw", f"{GV}/namespaces/{NS_A}/pods/absent")
        expect(missing.returncode != 0 and ("NotFound" in missing.stderr or "not found" in missing.stderr), f"absent pod: {missing.stderr}")
        gm = self.ok("get", "podmetrics", "-n", NS_A, "-o", "name")
        expect(sorted(gm.split()) == sorted(f"podmetrics.metrics.k8s.io/{n}" for _, n in pods_where(NS_A)), f"get podmetrics: {gm}")
        gn = self.ok("get", "nodemetrics", "-o", "name")
        expect(gn.split() == [f"nodemetrics.metrics.k8s.io/{NODE}"], f"get nodemetrics: {gn}")
        return "nodes, nodes/{name}, pods, namespaces/{ns}/pods[?labelSelector], pods/{name}, get podmetrics/nodemetrics"

    def test_rbac(self) -> str:
        token = self.tokens[NOBODY]
        user = f"system:serviceaccount:{NS_A}:{NOBODY}"
        for path, res in ((f"{GV}/nodes", "nodes"), (f"{GV}/pods", "pods"), (f"{GV}/namespaces/{NS_A}/pods/burn-0", "pods"),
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
        rows = [r[0] for r in table(self.ok("top", "pod", "-n", NS_B, kubeconfig=reader))[1]]
        expect(rows == [n for _, n in pods_where(NS_B)], f"reader top pod -n {NS_B}: {rows}")
        nsr = self.kubeconfigs[NS_READER]
        rows = [r[0] for r in table(self.ok("top", "pod", "-n", NS_A, kubeconfig=nsr))[1]]
        expect(rows == sorted(n for _, n in pods_where(NS_A)), f"ns-reader top pod -n {NS_A}: {rows}")
        for path in (f"{GV}/namespaces/{NS_B}/pods", f"{GV}/nodes", f"{GV}/pods"):
            status, _, body = self.creds.request(path, token=self.tokens[NS_READER])
            expect(status == 403, f"ns-reader GET {path}: HTTP {status} {body[:200]}")
        status, _, _ = self.creds.request(f"{GV}/namespaces/{NS_A}/pods", token=self.tokens[NS_READER])
        expect(status == 200, f"ns-reader GET {GV}/namespaces/{NS_A}/pods: HTTP {status}")
        return "403 Forbidden without access (raw + kubectl); cluster and namespace readers scoped"

    def _apiservice(self) -> dict:
        return json.loads(self.ok("get", "apiservice", APISERVICE, "-o", "json"))

    @staticmethod
    def _available(a: dict) -> tuple[str, str]:
        for c in a.get("status", {}).get("conditions") or []:
            if c.get("type") == "Available":
                return c.get("status", ""), c.get("reason", "")
        return "", ""

    def _metrics_nodes(self) -> list[str]:
        nl = json.loads(self.ok("get", "--raw", f"{GV}/nodes"))
        return [i["metadata"]["name"] for i in nl.get("items", [])]

    def test_apiservice_takeover(self) -> str:
        a = self._apiservice()
        expect(self._available(a) == ("True", "Local"), f"built-in {APISERVICE}: {a.get('status')}")
        expect(a["metadata"].get("labels", {}).get("kube-aggregator.kubernetes.io/automanaged") == "onstart",
               f"built-in {APISERVICE} labels {a['metadata'].get('labels')}")
        crt, key, ca_pem = make_extension_tls(self.workdir / "extension-tls")
        docs, patch = extension_docs(ca_pem)
        with ExtensionServer(crt, key) as ext:
            for doc in docs:
                self.ok("create", "-f", "-", stdin=json.dumps(doc))
            self.ok("patch", "apiservice", APISERVICE, "--type=merge", "-p", json.dumps(patch))
            self.wait_for("the extension server to take metrics.k8s.io over",
                          lambda: self._metrics_nodes() == [REMOTE_NODE] or None, 90)
            # The availability controller reports it asynchronously (the route
            # switches as soon as the spec names the Service).
            self.wait_for(f"{APISERVICE} Available/Passed",
                          lambda: self._available(self._apiservice()) == ("True", "Passed") or None, 60)
            proxied = [u for u, p in ext.seen if p == f"{GV}/nodes"]
            expect(proxied and all(u for u in proxied), f"proxied requests without the caller's identity: {ext.seen}")
            gn = self.ok("get", "nodemetrics", "-o", "name")
            expect(gn.split() == [f"nodemetrics.metrics.k8s.io/{REMOTE_NODE}"], f"get nodemetrics (taken over): {gn}")
            rl = json.loads(self.ok("get", "--raw", GV))
            expect(all(r.get("categories") == ["remote"] for r in rl.get("resources", [])), f"{GV} from the extension: {rl}")
            self.ok("delete", "apiservice", APISERVICE)
            self.wait_for("the built-in metrics API to serve again", lambda: self._metrics_nodes() == [NODE] or None, 90)
        self._node_row(self.ok("top", "node"))
        rl = json.loads(self.ok("get", "--raw", GV))
        expect(all(r.get("categories") != ["remote"] for r in rl.get("resources", [])), f"{GV} built-in again: {rl}")
        for doc in docs:
            self.ok("delete", doc["kind"].lower(), doc["metadata"]["name"], "-n", EXT_NS)
        return f"{APISERVICE}: Local -> Passed ({len(proxied)} proxied as {sorted(set(proxied))}) -> deleted -> built-in"

    def run_all(self) -> None:
        for name, fn in (
            ("discovery", self.test_discovery),
            ("top-node", self.test_top_node),
            ("top-pod-containers", self.test_top_pod_containers),
            ("top-pod", self.test_top_pod),
            ("raw-rest", self.test_raw_rest),
            ("rbac", self.test_rbac),
        ):
            self.check(name, fn)


def build_image(workdir: Path) -> Path:
    busybox = os.environ.get("BUSYBOX") or shutil.which("busybox")
    expect(busybox, "a static busybox is required for the workload image (set BUSYBOX=)")
    out = workdir / "image"
    run_ok([sys.executable, str(OCI_REGISTRY), "build", "--busybox", busybox, "--out", str(out),
            "--marker", "rk-kubectl-top"], "workload image")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=GATE)
    ap.add_argument("--bin-dir", required=True,
                    help="Directory holding the release rustkube-server-single, rustkube-anchor, rustkube-rt, rustkube-launch")
    ap.add_argument("--kubectl", help="Comma-separated kubectl minor slots (default: all pinned)")
    ap.add_argument("--cache-dir", default=str(skew_install.default_cache_dir()), help="Pinned binary cache")
    ap.add_argument("--keep-workdir", action="store_true", help="Keep the work directory and server log")
    args = ap.parse_args(argv)

    bin_dir = Path(args.bin_dir).resolve()
    why = preflight(bin_dir)
    if why is not None:
        print(f"SKIP [{GATE}] {why} (exit {EXIT_SKIP}: NOT a pass)", file=sys.stderr)
        return EXIT_SKIP
    versions = skew_install.load_versions()
    slots = args.kubectl.split(",") if args.kubectl else list(versions["kubectl"])
    bad = [s for s in slots if s not in versions["kubectl"]]
    if bad:
        print(f"{GATE}: unknown kubectl slot(s) {bad}; pinned: {', '.join(versions['kubectl'])}", file=sys.stderr)
        return 2
    cache = Path(args.cache_dir)
    # Everything that may download happens before the network namespace.
    bins = {s: (versions["kubectl"][s]["version"], skew_install.resolve(cache, "kubectl", s)) for s in slots}

    t0 = time.monotonic()
    passed = failed = 0
    failures: list[str] = []
    workdir = Path(tempfile.mkdtemp(prefix="rk-kubectl-top-release-"))
    with SignalGuard() as guard:
        try:
            try:
                cni_bin = prepare_cni(workdir, cache / "cni")
                image_dir = build_image(workdir)
            except CheckFailed as e:
                print(f"{GATE}: setup failed: {e}", file=sys.stderr)
                return 1
            with RealNode(workdir, image_dir, cni_bin) as node:
                cmd = server_cmd(bin_dir, workdir, node.run_dir, node.rt_cgroup_parent, node.cni_conf, cni_bin,
                                 node.registry_addr, free_port(), free_port())
                server = ReleaseServer(cmd, workdir / "server.log", cgroup=node.server_cgroup,
                                       sweep=(node.rt_cgroup_parent,))
                with server:
                    setup_k = Kubectl(slots[0], *bins[slots[0]], workdir)
                    gate = Gate(server, workdir / "data" / "admin.kubeconfig", setup_k, workdir,
                                image=f"{node.registry_addr}/{IMAGE_REPO}", run_id=node.run_id, cg_scope=node.cg_base)
                    try:
                        gate.wait_ready()
                        print(f"==> [{GATE}] release {bin_dir} (real runtime) ready at {gate.creds.server}", flush=True)
                        gate.setup()
                    except CheckFailed as e:
                        print(f"{GATE}: setup failed: {e}\nserver log tail:\n{server.tail()}", file=sys.stderr)
                        return 1
                    for slot in slots:
                        ver, kbin = bins[slot]
                        print(f"==> [{GATE}] kubectl {slot} ({ver})", flush=True)
                        gate.k = Kubectl(slot, ver, kbin, workdir)
                        gate.run_all()
                    gate.k = Kubectl(slots[0], *bins[slots[0]], workdir)
                    gate.check("apiservice-takeover", gate.test_apiservice_takeover)
                    passed, failed, failures = gate.passed, gate.failed, gate.failures
                    if failed:
                        print(f"server log tail:\n{server.tail()}", file=sys.stderr)
                if server.returncode != 0:
                    failed += 1
                    failures.append(f"server exited {server.returncode} on SIGTERM (expected a clean 0)")
                if server.swept:
                    failed += 1
                    failures.append(f"processes left in the run's cgroups after shutdown (killed): {server.swept}")
                leaked = node.leaked_cgroups()
                if leaked:
                    failed += 1
                    failures.append(f"cgroups left under the runtime parent after shutdown: {leaked}")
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
