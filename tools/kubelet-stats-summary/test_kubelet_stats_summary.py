#!/usr/bin/env python3
"""Release-binary proof of build-graph node `rk-kubelet-stats-summary`
(definition of done: the SHIPPED `rustkube-server-single` release binary,
discovery plus real client requests).

The RELEASE `rustkube-server-single server --single-node --spawn-runtime`
runs with its REAL runtime (rustkube-anchor / -rt / -launch, real busybox
containers in real cgroup v2 leaves, stock CNI bridge) inside private net +
mount namespaces of this (root) process — the node set-up of the
`test-kubectl-top` release stage (`tools/kubectl-top/test_release_server.py`)
is reused as is. The built-in metrics API is NOT enabled: `/stats/summary`
must stand on its own.

Workloads: a CPU-bound container (`cpu` limit 250m, ~24 MiB held) and a pod
with a native sidecar plus an app container that writes 2 MiB into an
`emptyDir` and logs a line per second.

Checks (pinned unmodified `kubectl`, every slot):

  1. discovery: `nodes` and `nodes/proxy` in `/api/v1` and `kubectl
     api-resources`; the Node publishes its kubelet endpoint
     (`status.daemonEndpoints.kubeletEndpoint.Port`, `InternalIP`).
  2. `kubectl get --raw /api/v1/nodes/<node>/proxy/stats/summary`: the
     upstream `stats/v1alpha1` `Summary`, every field the OpenTelemetry
     `kubeletstats` receiver reads (`OTEL_*_FIELDS`), RFC 3339 times,
     `"ephemeral-storage"`; values cross-checked against the kernel's own
     counters read here independently (node cgroup root, each container's
     cgroup found from its process): cumulative CPU sandwiched between two
     reads, working sets within tolerance, the CPU-bound container's
     `usageNanoCores` within its 250m limit, pod UIDs / start times equal to
     the API objects, the `emptyDir` volume and container logs non-empty.
  3. `?only_cpu_and_memory=true`: only `startTime` / `cpu` / `memory`.

Once (authorization: two distinct contracts, both as upstream):

  4. DIRECT kubelet contract, `nodes/stats` (upstream kubelet
     `pkg/kubelet/server/auth.go`: `GET` -> `get`, `POST` -> `create`), on
     the kubelet endpoint itself (`https://<InternalIP>:<port>`, serving
     certificate verified against the cluster CA): no credentials / a bogus
     token -> 401; a restricted ServiceAccount token without RBAC -> 403; a
     ServiceAccount holding `nodes/metrics` + `nodes/proxy` (but no
     `nodes/stats`) -> 200 on `/metrics/resource`, 403 on `/stats/summary`;
     the OTel-style ServiceAccount holding only `get nodes/stats` -> 200 (a
     full Summary), 403 on `POST` (`create nodes/stats`) and on
     `/metrics/resource`. Every decision equals a `SubjectAccessReview`
     (`kubectl create -f -`) and `kubectl auth can-i get nodes/<node>
     --subresource=stats` for that identity.
  5. API SERVER proxy contract, `nodes/proxy`
     (`/api/v1/nodes/<node>/proxy/stats/summary`): the API server authorizes
     the caller for `nodes/proxy`, then calls the kubelet as ITSELF with its
     kubelet-client certificate. So the `nodes/proxy` holder (no
     `nodes/stats`) reads the Summary there, and the `nodes/stats`-only
     identity is Forbidden there.

The kubelet runs on the node's non-loopback `InternalIP` (`--node-ip`, the
dummy-interface address of the private network namespace): the API server's
node proxy refuses loopback node addresses (upstream `IsProxyableIP`), and
that guard is kept, not bypassed.

After SIGTERM the server must exit 0 and leave no process or cgroup behind.

Exit codes: 0 pass, 1 failures, 2 usage, 77 not runnable here (not root, no
cgroup v2, missing tools or binaries) — never green. Every check is
always-on (`expect`, never `assert`): identical under `-O` / `-OO`.
"""

from __future__ import annotations

import argparse
import http.client
import json
import re
import shutil
import signal
import ssl
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools" / "kubectl-top"))
import test_release_server as top  # noqa: E402
from test_release_server import CheckFailed, expect  # noqa: E402,F401

skew_install = top.skew_install

GATE = "rk-kubelet-stats-summary/release"
NODE = "rk-stats-node"
NS = "stats-a"
EXIT_SKIP = 77
MI = 1024 * 1024
STARTUP_TIMEOUT_S = 180.0
RATE_GAP_S = 3.0
BB = top.BB

SA_NOBODY = "stats-nobody"
SA_METRICS = "stats-metrics"
SA_OTEL = "stats-otel"
SA_GROUPS = ["system:serviceaccounts", f"system:serviceaccounts:{NS}", "system:authenticated"]

# Fields the OpenTelemetry collector `kubeletstats` receiver reads
# (`receiver/kubeletstatsreceiver/internal/kubelet/{cpu,mem,fs,network,
# volume,metadata}.go`), as JSON paths into one node / pod / container.
OTEL_NODE_FIELDS = (
    "nodeName", "startTime",
    "cpu.time", "cpu.usageNanoCores", "cpu.usageCoreNanoSeconds",
    "memory.time", "memory.availableBytes", "memory.usageBytes", "memory.workingSetBytes",
    "memory.rssBytes", "memory.pageFaults", "memory.majorPageFaults",
    "network.time", "network.name", "network.rxBytes", "network.txBytes",
    "network.rxErrors", "network.txErrors",
    "fs.time", "fs.availableBytes", "fs.capacityBytes", "fs.usedBytes",
    "fs.inodesFree", "fs.inodes", "fs.inodesUsed",
    "runtime.imageFs.capacityBytes", "runtime.imageFs.availableBytes",
    "rlimit.time", "rlimit.maxpid", "rlimit.curproc",
)
OTEL_POD_FIELDS = (
    "podRef.name", "podRef.namespace", "podRef.uid", "startTime",
    "cpu.time", "cpu.usageNanoCores", "cpu.usageCoreNanoSeconds",
    "memory.time", "memory.usageBytes", "memory.workingSetBytes", "memory.rssBytes",
    "memory.pageFaults", "memory.majorPageFaults",
    "network.time", "network.name", "network.rxBytes", "network.txBytes",
    "network.rxErrors", "network.txErrors",
    "ephemeral-storage.availableBytes", "ephemeral-storage.capacityBytes",
    "ephemeral-storage.usedBytes",
)
OTEL_CONTAINER_FIELDS = (
    "name", "startTime",
    "cpu.time", "cpu.usageNanoCores", "cpu.usageCoreNanoSeconds",
    "memory.time", "memory.usageBytes", "memory.workingSetBytes", "memory.rssBytes",
    "memory.pageFaults", "memory.majorPageFaults",
    "rootfs.availableBytes", "rootfs.capacityBytes",
    "logs.availableBytes", "logs.capacityBytes", "logs.usedBytes",
)
OTEL_VOLUME_FIELDS = ("name", "availableBytes", "capacityBytes", "usedBytes",
                      "inodesFree", "inodes", "inodesUsed")
# `only_cpu_and_memory=true` keeps exactly these top-level keys.
CPU_MEM_NODE_KEYS = {"nodeName", "startTime", "cpu", "memory"}
CPU_MEM_POD_KEYS = {"podRef", "startTime", "containers", "cpu", "memory"}
CPU_MEM_CONTAINER_KEYS = {"name", "startTime", "cpu", "memory"}

RFC3339_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


# ---------------------------------------------------------------------------
# Pure helpers (covered by test_unit.py)
# ---------------------------------------------------------------------------


def get_path(doc: object, path: str) -> object:
    """`doc` at the dotted `path` (`None` when any step is missing)."""
    cur = doc
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def parse_time(s: object) -> int | None:
    """Unix seconds of an RFC 3339 `…Z` second-precision time (`metav1.Time`)."""
    if not isinstance(s, str) or not RFC3339_RE.match(s):
        return None
    return int(datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())


def field_problems(obj: dict, fields: tuple[str, ...], where: str, *, rates: bool) -> list[str]:
    """Missing or mistyped `fields` of `obj` (times must be RFC 3339,
    counters non-negative integers; `usageNanoCores` only when `rates`)."""
    out = []
    for f in fields:
        if f.endswith("usageNanoCores") and not rates:
            continue
        v = get_path(obj, f)
        leaf = f.rsplit(".", 1)[-1]
        if leaf in ("time", "startTime"):
            if parse_time(v) is None:
                out.append(f"{where}: {f} is not an RFC 3339 time: {v!r}")
        elif leaf in ("name", "nodeName", "namespace", "uid"):
            if not isinstance(v, str) or not v:
                out.append(f"{where}: {f} missing: {v!r}")
        elif not (isinstance(v, int) and not isinstance(v, bool) and v >= 0):
            out.append(f"{where}: {f} missing or not a counter: {v!r}")
    return out


def summary_problems(doc: object, node: str, pods: dict[tuple[str, str], dict], *,
                     rates: bool, volumes: dict[tuple[str, str], str] | None = None) -> list[str]:
    """Everything wrong with a full `/stats/summary` document for `node`:
    every OTel field of the node, of each expected pod (`pods`: (ns, name) ->
    {"uid", "containers": set}) and of its containers, the expected volumes
    ((ns, pod) -> volume name) and the upstream JSON spelling."""
    if not isinstance(doc, dict) or not isinstance(doc.get("node"), dict) or not isinstance(doc.get("pods"), list):
        return [f"not a stats/v1alpha1 Summary: {str(doc)[:200]}"]
    out = []
    n = doc["node"]
    if n.get("nodeName") != node:
        out.append(f"node.nodeName {n.get('nodeName')!r} != {node!r}")
    out += field_problems(n, OTEL_NODE_FIELDS, "node", rates=rates)
    by_ref = {}
    for p in doc["pods"]:
        ref = p.get("podRef") or {}
        by_ref[(ref.get("namespace"), ref.get("name"))] = p
        for bad in ("ephemeralStorage", "ephemeral_storage", "processStats"):
            if bad in p:
                out.append(f"pod {ref}: non-upstream key {bad!r}")
    for key, want in pods.items():
        p = by_ref.get(key)
        if p is None:
            out.append(f"pod {key} missing from pods[]")
            continue
        where = f"pod {key[0]}/{key[1]}"
        if get_path(p, "podRef.uid") != want["uid"]:
            out.append(f"{where}: podRef.uid {get_path(p, 'podRef.uid')!r} != {want['uid']!r}")
        out += field_problems(p, OTEL_POD_FIELDS, where, rates=rates)
        ctrs = {c.get("name"): c for c in p.get("containers") or []}
        if set(ctrs) != set(want["containers"]):
            out.append(f"{where}: containers {sorted(map(str, ctrs))} != {sorted(want['containers'])}")
        for name in sorted(set(ctrs) & set(want["containers"])):
            out += field_problems(ctrs[name], OTEL_CONTAINER_FIELDS, f"{where}/{name}", rates=rates)
        vol = (volumes or {}).get(key)
        if vol is not None:
            vols = {v.get("name"): v for v in p.get("volume") or []}
            if vol not in vols:
                out.append(f"{where}: volume {vol!r} missing: {sorted(vols)}")
            else:
                out += field_problems(vols[vol], OTEL_VOLUME_FIELDS, f"{where} volume {vol}", rates=rates)
    return out


def cpu_mem_only_problems(doc: object) -> list[str]:
    """`only_cpu_and_memory=true`: nothing but start times, CPU and memory."""
    if not isinstance(doc, dict) or not isinstance(doc.get("node"), dict):
        return [f"not a Summary: {str(doc)[:200]}"]
    out = []
    extra = set(doc["node"]) - CPU_MEM_NODE_KEYS
    if extra:
        out.append(f"node keeps {sorted(extra)}")
    if "memory" not in doc["node"] or "cpu" not in doc["node"]:
        out.append("node cpu/memory missing")
    for p in doc.get("pods") or []:
        extra = set(p) - CPU_MEM_POD_KEYS
        if extra:
            out.append(f"pod {p.get('podRef')} keeps {sorted(extra)}")
        for c in p.get("containers") or []:
            extra = set(c) - CPU_MEM_CONTAINER_KEYS
            if extra:
                out.append(f"container {c.get('name')} keeps {sorted(extra)}")
    return out


def sandwiched(lo: int, got: object, hi: int) -> bool:
    """`lo <= got <= hi` for an integer `got`."""
    return isinstance(got, int) and lo <= got <= hi


def close_bytes(got: object, want: int, rel: float = 0.15, absolute: int = 8 * MI) -> bool:
    return isinstance(got, int) and abs(got - want) <= max(absolute, rel * want)


def can_i_allowed(stdout: str) -> bool | None:
    """`kubectl auth can-i` verdict (`yes` / `no`; anything else `None`)."""
    word = stdout.strip().splitlines()[-1].strip() if stdout.strip() else ""
    return {"yes": True, "no": False}.get(word)


def sar_doc(user: str, groups: list[str], verb: str = "get") -> dict:
    return {
        "apiVersion": "authorization.k8s.io/v1",
        "kind": "SubjectAccessReview",
        "spec": {
            "user": user,
            "groups": groups,
            "resourceAttributes": {"verb": verb, "resource": "nodes", "subresource": "stats", "name": NODE},
        },
    }


def can_i_args(user: str, groups: list[str], verb: str = "get") -> list[str]:
    """`kubectl auth can-i` for exactly the kubelet's direct-read check:
    `<verb>` on the `stats` SUBRESOURCE of this Node object (`nodes/stats`
    as a resource name would ask about a `nodes` object named `stats`),
    cluster scope, as the impersonated identity."""
    return ["auth", "can-i", verb, f"nodes/{NODE}", "--subresource=stats", "--all-namespaces",
            f"--as={user}", *[f"--as-group={g}" for g in groups]]


def sa_user(name: str) -> str:
    return f"system:serviceaccount:{NS}:{name}"


def rbac_docs() -> list[dict]:
    """ServiceAccounts and grants: `stats-nobody` (none), `stats-metrics`
    (`get nodes/metrics` + `get nodes/proxy`), `stats-otel` (only
    `get nodes/stats`, the OpenTelemetry `kubeletstats` ClusterRole)."""
    docs: list[dict] = []
    for sa in (SA_NOBODY, SA_METRICS, SA_OTEL):
        docs.append({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": sa, "namespace": NS}})
    grants = {SA_METRICS: ["nodes/metrics", "nodes/proxy"], SA_OTEL: ["nodes/stats"]}
    for sa, resources in grants.items():
        docs.append({
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
            "metadata": {"name": f"rk-{sa}"},
            "rules": [{"apiGroups": [""], "resources": resources, "verbs": ["get"]}],
        })
        docs.append({
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
            "metadata": {"name": f"rk-{sa}"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": f"rk-{sa}"},
            "subjects": [{"kind": "ServiceAccount", "name": sa, "namespace": NS}],
        })
    return docs


# (pod, container) -> shell script; `marker_of` is appended as `$0`.
def workload_docs(image: str, run_id: str) -> list[dict]:
    def ctr(pod: str, name: str, script: str, **extra) -> dict:
        doc = {
            "name": name, "image": image, "imagePullPolicy": "IfNotPresent",
            "command": [BB, "sh", "-c", script, top.marker_of(NS, pod, name, run_id)],
            "resources": {"requests": {"cpu": "10m", "memory": "8Mi"}},
        }
        doc.update(extra)
        return doc

    burn = ctr("burn-0", "burner", f"a=$({BB} yes | {BB} head -c {24 * MI}); while :; do :; done",
               resources={"requests": {"cpu": "10m", "memory": "8Mi"}, "limits": {"cpu": "250m"}})
    shipper = ctr("web-0", "shipper", f"while :; do echo shipped; {BB} sleep 1; done", restartPolicy="Always")
    app = ctr("web-0", "app",
              f"{BB} dd if=/dev/zero of=/scratch/blob bs=1024 count=2048 2>/dev/null; i=0; "
              f"while :; do echo stats-line-$i; i=$((i+1)); {BB} sleep 1; done",
              volumeMounts=[{"name": "scratch", "mountPath": "/scratch"}])

    def pod(name: str, spec: dict) -> dict:
        base = {"automountServiceAccountToken": False, "terminationGracePeriodSeconds": 2}
        base.update(spec)
        return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": NS}, "spec": base}

    return [
        pod("burn-0", {"containers": [burn]}),
        pod("web-0", {"initContainers": [shipper], "containers": [app],
                      "volumes": [{"name": "scratch", "emptyDir": {}}]}),
    ]


EXPECTED = {(NS, "burn-0"): {"burner"}, (NS, "web-0"): {"shipper", "app"}}
VOLUMES = {(NS, "web-0"): "scratch"}


def server_cmd(bin_dir: Path, workdir: Path, node: top.RealNode, cni_bin: Path, api_port: int,
               metrics_port: int) -> list[str]:
    """The kubectl-top release server command for `NODE`, WITHOUT the
    built-in metrics API (`/stats/summary` must not depend on it), with the
    kubelet on the node's non-loopback dummy address `top.EXT_IP` (the API
    server's node proxy refuses loopback node IPs)."""
    cmd = top.server_cmd(bin_dir, workdir, node.run_dir, node.rt_cgroup_parent, node.cni_conf, cni_bin,
                         node.registry_addr, api_port, metrics_port)
    # The built-in metrics API is on by default: turn it off explicitly.
    cmd = [a for a in cmd if a != "--enable-metrics-api"]
    i = cmd.index("--node-name")
    cmd[i + 1] = NODE
    return [*cmd, "--node-ip", top.EXT_IP, "--no-metrics-api"]


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


class Gate:
    def __init__(self, server: top.ReleaseServer, kubeconfig: Path, k: top.Kubectl, workdir: Path,
                 image: str, run_id: str, cg_scope: Path) -> None:
        self.server = server
        self.kubeconfig = kubeconfig
        self.k = k
        self.workdir = workdir
        self.image = image
        self.run_id = run_id
        self.cg_scope = cg_scope
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []
        self.creds: top.Credentials | None = None
        self.tokens: dict[str, str] = {}
        self.kubeconfigs: dict[str, Path] = {}
        self.cgroups: dict[tuple[str, str, str], Path] = {}
        self.pods: dict[tuple[str, str], dict] = {}
        self.kubelet: tuple[str, int] = ("", 0)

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

    # -- setup --------------------------------------------------------------

    def wait_ready(self) -> None:
        def ready():
            if not (self.kubeconfig.is_file() and self.kubeconfig.stat().st_size):
                return None
            r = self.k.run(self.kubeconfig, "get", "--raw", "/readyz", timeout=10)
            return r.returncode == 0 and r.stdout.strip() == "ok"

        self.wait_for("/readyz", ready, STARTUP_TIMEOUT_S)
        self.creds = top.Credentials(self.k, self.kubeconfig, self.workdir)

    def setup(self) -> None:
        self.ok("create", "namespace", NS)
        for doc in rbac_docs() + workload_docs(self.image, self.run_id):
            self.ok("create", "-f", "-", stdin=json.dumps(doc))

        def running():
            for (ns, name), want in EXPECTED.items():
                pod = json.loads(self.ok("get", "pod", name, "-n", ns, "-o", "json"))
                st = pod.get("status", {})
                up = {cs.get("name") for key in ("containerStatuses", "initContainerStatuses")
                      for cs in st.get(key) or [] if "running" in (cs.get("state") or {})}
                if not want <= up:
                    raise CheckFailed(f"{ns}/{name}: running {sorted(up)}")
                self.pods[(ns, name)] = pod
            return True

        self.wait_for("every workload container running", running, STARTUP_TIMEOUT_S)
        for (ns, name), want in EXPECTED.items():
            for c in sorted(want):
                marker = top.marker_of(ns, name, c, self.run_id)
                self.cgroups[(ns, name, c)] = self.wait_for(
                    f"the cgroup of {ns}/{name}/{c}", lambda m=marker: top.marker_cgroup(m, scope=self.cg_scope), 60)
        self.wait_for("the burner's memory", lambda: (top.cgroup_working_set(
            self.cgroups[(NS, "burn-0", "burner")]) or 0) >= 24 * MI, 60)
        for sa in (SA_NOBODY, SA_METRICS, SA_OTEL):
            token = self.ok("create", "token", sa, "-n", NS, "--duration=3600s").strip()
            expect(token.count(".") == 2, f"kubectl create token {sa} returned no JWT: {token[:40]!r}")
            self.tokens[sa] = token
            self.kubeconfigs[sa] = self.creds.token_kubeconfig(sa, token)
        node = json.loads(self.ok("get", "node", NODE, "-o", "json"))
        port = (((node.get("status") or {}).get("daemonEndpoints") or {}).get("kubeletEndpoint") or {}).get("Port")
        ips = [a.get("address") for a in (node.get("status") or {}).get("addresses") or [] if a.get("type") == "InternalIP"]
        expect(isinstance(port, int) and port > 0 and ips, f"Node publishes no kubelet endpoint: port={port} ips={ips}")
        expect(ips[0] == top.EXT_IP, f"kubelet must be on the non-loopback node IP {top.EXT_IP}: {ips}")
        self.kubelet = (ips[0], port)

    def expected_pods(self) -> dict[tuple[str, str], dict]:
        return {key: {"uid": self.pods[key]["metadata"]["uid"], "containers": want} for key, want in EXPECTED.items()}

    # -- kubelet endpoint ---------------------------------------------------

    def kubelet_request(self, path: str, token: str | None, method: str = "GET") -> tuple[int, str, str]:
        host, port = self.kubelet
        ctx = ssl.create_default_context(cafile=str(self.creds.ca))
        conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=60)
        headers = {"Accept": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        try:
            conn.request(method, path, body=b"" if method == "POST" else None, headers=headers)
            resp = conn.getresponse()
            return resp.status, resp.getheader("Content-Type", ""), resp.read().decode("utf-8", errors="replace")
        finally:
            conn.close()

    def proxied(self, query: str = "", kubeconfig: Path | None = None) -> dict:
        out = self.ok("get", "--raw", f"/api/v1/nodes/{NODE}/proxy/stats/summary{query}", kubeconfig=kubeconfig)
        try:
            return json.loads(out)
        except json.JSONDecodeError as e:
            raise CheckFailed(f"/stats/summary is not JSON ({e}): {out[:300]!r}") from e

    # -- checks -------------------------------------------------------------

    def test_discovery(self) -> str:
        v1 = json.loads(self.ok("get", "--raw", "/api/v1"))
        names = {r.get("name") for r in v1.get("resources") or []}
        expect({"nodes", "nodes/proxy"} <= names, f"/api/v1 lacks nodes or nodes/proxy: {sorted(names)[:40]}")
        rows = self.ok("api-resources", "--api-group=", "--no-headers").splitlines()
        expect(any(r.split()[:1] == ["nodes"] for r in rows), "kubectl api-resources lists no nodes")
        return f"nodes + nodes/proxy discovered; kubelet endpoint {self.kubelet[0]}:{self.kubelet[1]}"

    def test_summary_via_proxy(self) -> str:
        root = top.CGROUP_ROOT
        node_lo = top.cgroup_cpu_usec(root)
        burner = self.cgroups[(NS, "burn-0", "burner")]
        burn_lo = top.cgroup_cpu_usec(burner)
        first = self.proxied()
        time.sleep(RATE_GAP_S)
        doc = self.proxied()
        node_hi = top.cgroup_cpu_usec(root)
        burn_hi = top.cgroup_cpu_usec(burner)
        problems = summary_problems(doc, NODE, self.expected_pods(), rates=True, volumes=VOLUMES)
        expect(not problems, "; ".join(problems[:12]))
        expect(not summary_problems(first, NODE, self.expected_pods(), rates=False, volumes=VOLUMES),
               "first read malformed")
        # Kernel cross-checks.
        if node_lo is not None and node_hi is not None:
            got = get_path(doc, "node.cpu.usageCoreNanoSeconds")
            expect(sandwiched(node_lo * 1000, got, node_hi * 1000),
                   f"node usageCoreNanoSeconds {got} outside the kernel's [{node_lo * 1000}, {node_hi * 1000}]")
        by_ref = {(p["podRef"]["namespace"], p["podRef"]["name"]): p for p in doc["pods"]}
        burn = {c["name"]: c for c in by_ref[(NS, "burn-0")]["containers"]}["burner"]
        expect(sandwiched(burn_lo * 1000, burn["cpu"]["usageCoreNanoSeconds"], burn_hi * 1000),
               f"burner usageCoreNanoSeconds {burn['cpu']['usageCoreNanoSeconds']} outside "
               f"[{burn_lo * 1000}, {burn_hi * 1000}]")
        nano = burn["cpu"]["usageNanoCores"]
        expect(100_000_000 <= nano <= 300_000_000, f"burner usageNanoCores {nano} not ~250m (its cpu limit)")
        ws = top.cgroup_working_set(burner)
        expect(close_bytes(burn["memory"]["workingSetBytes"], ws),
               f"burner workingSetBytes {burn['memory']['workingSetBytes']} vs kernel {ws}")
        for key, pod in self.pods.items():
            p = by_ref[key]
            want_start = parse_time((pod.get("status") or {}).get("startTime"))
            expect(parse_time(p["startTime"]) == want_start,
                   f"{key} startTime {p['startTime']} != status.startTime {pod['status'].get('startTime')}")
        web = by_ref[(NS, "web-0")]
        vol = {v["name"]: v for v in web["volume"]}["scratch"]
        expect(vol["usedBytes"] >= 2 * MI, f"emptyDir usedBytes {vol['usedBytes']} < 2 MiB")
        app = {c["name"]: c for c in web["containers"]}["app"]
        expect(app["logs"]["usedBytes"] > 0, f"app logs usedBytes {app['logs']['usedBytes']}")
        expect(web["ephemeral-storage"]["usedBytes"] >= vol["usedBytes"],
               f"ephemeral-storage {web['ephemeral-storage']['usedBytes']} < volume {vol['usedBytes']}")
        expect(web["network"]["name"] == "eth0" and web["network"]["rxBytes"] >= 0,
               f"pod network {web['network']}")
        return (f"node {get_path(doc, 'node.cpu.usageNanoCores')}nc ws={get_path(doc, 'node.memory.workingSetBytes')}; "
                f"burner {nano}nc ws={burn['memory']['workingSetBytes']} (kernel {ws}); scratch {vol['usedBytes']}B")

    def test_cpu_and_memory_only(self) -> str:
        doc = self.proxied("?only_cpu_and_memory=true")
        problems = cpu_mem_only_problems(doc)
        expect(not problems, "; ".join(problems[:8]))
        return f"{len(doc.get('pods') or [])} pods, cpu+memory only"

    def test_nodes_stats_authz(self) -> str:
        def status(path: str, token: str | None, method: str = "GET") -> int:
            return self.kubelet_request(path, token, method)[0]

        def sar(user: str) -> bool:
            out = json.loads(self.ok("create", "-o", "json", "-f", "-", stdin=json.dumps(sar_doc(user, SA_GROUPS))))
            return bool((out.get("status") or {}).get("allowed"))

        def can_i(user: str) -> bool | None:
            return can_i_allowed(self.k.run(self.kubeconfig, *can_i_args(user, SA_GROUPS)).stdout)

        # (4) DIRECT kubelet contract: the caller itself needs `nodes/stats`.
        expect(status("/stats/summary", None) == 401, "no credentials must be 401")
        expect(status("/stats/summary", "not-a-jwt") == 401, "a bogus token must be 401")
        want = {SA_NOBODY: False, SA_METRICS: False, SA_OTEL: True}
        for sa, allowed in want.items():
            code = status("/stats/summary", self.tokens[sa])
            expect(code == (200 if allowed else 403), f"{sa}: direct GET /stats/summary -> {code}")
            expect(sar(sa_user(sa)) is allowed, f"{sa}: SubjectAccessReview disagrees with the kubelet ({code})")
            expect(can_i(sa_user(sa)) is allowed, f"{sa}: kubectl auth can-i disagrees with the kubelet ({code})")
        expect(status("/metrics/resource", self.tokens[SA_METRICS]) == 200, "nodes/metrics holder: /metrics/resource")
        expect(status("/metrics/resource", self.tokens[SA_OTEL]) == 403, "nodes/stats is not nodes/metrics")
        expect(status("/stats/summary", self.tokens[SA_OTEL], "POST") == 403, "POST is create nodes/stats")
        code, ctype, body = self.kubelet_request("/stats/summary", self.tokens[SA_OTEL])
        expect(code == 200 and ctype.startswith("application/json"), f"OTel read: {code} {ctype}")
        problems = summary_problems(json.loads(body), NODE, self.expected_pods(), rates=True, volumes=VOLUMES)
        expect(not problems, "direct read: " + "; ".join(problems[:8]))
        # (5) API SERVER proxy contract: the API server checks `nodes/proxy`
        # for the caller and then calls the kubelet with its OWN
        # kubelet-client certificate; the caller's `nodes/stats` is irrelevant.
        doc = self.proxied(kubeconfig=self.kubeconfigs[SA_METRICS])
        expect(get_path(doc, "node.nodeName") == NODE,
               "nodes/proxy holder (no nodes/stats) reads the Summary via the API server proxy")
        r = self.k.run(self.kubeconfigs[SA_OTEL], "get", "--raw", f"/api/v1/nodes/{NODE}/proxy/stats/summary")
        expect(r.returncode != 0 and "forbidden" in r.stderr.lower(),
               f"nodes/stats-only identity must be Forbidden on the API server proxy (needs nodes/proxy): "
               f"rc={r.returncode} {r.stderr[-300:]}")
        return ("direct kubelet (nodes/stats): 401 anon/bogus, 403 nobody + metrics/proxy holder + POST, "
                "200 nodes/stats, SAR + can-i agree; API server proxy (nodes/proxy): proxy holder 200, "
                "stats-only 403")

    def run_all(self) -> None:
        for name, fn in (
            ("discovery", self.test_discovery),
            ("summary-via-node-proxy", self.test_summary_via_proxy),
            ("only-cpu-and-memory", self.test_cpu_and_memory_only),
        ):
            self.check(name, fn)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=GATE)
    ap.add_argument("--bin-dir", required=True,
                    help="Directory holding the release rustkube-server-single, rustkube-anchor, rustkube-rt, rustkube-launch")
    ap.add_argument("--kubectl", help="Comma-separated kubectl minor slots (default: all pinned)")
    ap.add_argument("--cache-dir", default=str(skew_install.default_cache_dir()), help="Pinned binary cache")
    ap.add_argument("--keep-workdir", action="store_true", help="Keep the work directory and server log")
    args = ap.parse_args(argv)

    bin_dir = Path(args.bin_dir).resolve()
    why = top.preflight(bin_dir)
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
    bins = {s: (versions["kubectl"][s]["version"], skew_install.resolve(cache, "kubectl", s)) for s in slots}

    t0 = time.monotonic()
    passed = failed = 0
    failures: list[str] = []
    workdir = Path(tempfile.mkdtemp(prefix="rk-stats-summary-release-"))
    with top.SignalGuard() as guard:
        try:
            try:
                cni_bin = top.prepare_cni(workdir, cache / "cni")
                image_dir = top.build_image(workdir)
            except CheckFailed as e:
                print(f"{GATE}: setup failed: {e}", file=sys.stderr)
                return 1
            node = top.RealNode(workdir, image_dir, cni_bin)
            node.cg_base = top.CGROUP_ROOT / f"rk-stats-summary-{node.run_id}"
            with node:
                cmd = server_cmd(bin_dir, workdir, node, cni_bin, top.free_port(), top.free_port())
                server = top.ReleaseServer(cmd, workdir / "server.log", cgroup=node.server_cgroup,
                                           sweep=(node.rt_cgroup_parent,))
                with server:
                    k0 = top.Kubectl(slots[0], *bins[slots[0]], workdir)
                    gate = Gate(server, workdir / "data" / "admin.kubeconfig", k0, workdir,
                                f"{node.registry_addr}/{top.IMAGE_REPO}", node.run_id, node.cg_base)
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
                        gate.k = top.Kubectl(slot, ver, kbin, workdir)
                        gate.run_all()
                    gate.k = k0
                    gate.check("nodes-stats-authz", gate.test_nodes_stats_authz)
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
        except top.Interrupted as exc:
            with guard.deferred():
                top.kill_children()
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
