#!/usr/bin/env python3
"""Offline unit suite for tools/single-node-dogfood/dogfood.py.

Runs every subcommand end-to-end against `FakeNode`, a stateful mock of
systemd (`systemctl`/`journalctl`/`systemd-analyze`), `kubectl` (a tiny
in-memory API with Deployments, Pods, Services, EndpointSlices, exec and
logs), cgroupfs, `/proc`, and mountinfo inside a temp dir: no root, no
network, no real cluster.

`MutationTests` re-loads dogfood.py with each `# GUARD:<tag>` safety line
reverted and proves the matching scenario check then FAILS (a guard that can
be removed without a failing test is not tested).

Run (both must pass):
  python3 -m unittest discover -s tools/single-node-dogfood -p 'test_unit.py' -v
  PYTHONOPTIMIZE=1 python3 -m unittest discover -s tools/single-node-dogfood -p 'test_unit.py' -v
"""

from __future__ import annotations

import ast
import base64
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from typing import Any, Callable

HERE = pathlib.Path(__file__).resolve().parent
DOGFOOD_PATH = HERE / "dogfood.py"
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import dogfood  # noqa: E402

KINDS = {
    "node": "Node", "nodes": "Node",
    "pod": "Pod", "pods": "Pod",
    "service": "Service", "services": "Service",
    "deployment": "Deployment", "deployments": "Deployment",
    "configmap": "ConfigMap", "configmaps": "ConfigMap",
    "secret": "Secret", "secrets": "Secret",
    "namespace": "Namespace", "namespaces": "Namespace",
    "endpointslices": "EndpointSlice",
}
CLUSTER_SCOPED = {"Node", "Namespace", "ClusterRole", "ClusterRoleBinding"}


def expect(cond: bool, msg: str) -> None:
    """Scenario assertion that survives PYTHONOPTIMIZE (never a bare `assert`)."""
    if not cond:
        raise AssertionError(msg)


def cp(argv: list[str], rc: int = 0, out: str = "", err: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(argv, rc, out, err)


class FakeNode:
    """Stateful systemd + kubectl + host-fs mock rooted in a temp dir."""

    def __init__(self, root: pathlib.Path, m: types.ModuleType = dogfood) -> None:
        self.m = m
        self.root = root
        self.unit_dir = root / "etc/systemd/system"
        self.install_dir = root / "opt/rustkube/bin"
        self.data_dir = root / "var/lib/rustkube"
        self.cgroup_root = root / "sys/fs/cgroup"
        self.cg_parent = self.cgroup_root / "rustkube"
        self.run_root = root / "run"
        self.sysctl_dir = root / "etc/sysctl.d"
        self.cni_conf_dir = root / "etc/cni/net.d"
        self.cni_bin_dir = root / "opt/cni/bin"
        self.mountinfo = root / "mountinfo"
        self.proc_root = root / "proc"
        self.ip_forward = root / "ip_forward"
        self.bin_dir = root / "build"
        for d in (self.unit_dir.parent, self.cgroup_root, self.run_root, self.proc_root, self.cni_bin_dir, self.bin_dir):
            d.mkdir(parents=True, exist_ok=True)
        (self.cgroup_root / "cgroup.controllers").write_text("cpu memory pids\n")
        for p in m.REQUIRED_CNI_PLUGINS:
            self._exe(self.cni_bin_dir / p, b"cni")
        for b in m.REQUIRED_BINS:
            self._exe(self.bin_dir / b, f"#!fake {b}\n".encode())
        self.mountinfo.write_text("22 1 0:21 / / rw,relatime shared:1 - ext4 /dev/root rw\n")
        self.ip_forward.write_text("1\n")
        # systemd state
        self.active = False
        self.failed = False
        self.main_pid = 0
        self.next_pid = 4000
        self.n_restarts = 0
        self.started_before = False
        self.conflicts: set[str] = set()
        self.nft_present = False
        self.kill_restarts = True
        self.fault_fail_start = False
        self.fault_recreate_pods = False
        self.fault_drop_cm = False
        self.leave_stale_cgroup = False
        # cluster state
        self.version = {"gitVersion": "v1.37.0", "gitCommit": "rustkube", "compiler": "rustc", "platform": "linux/amd64"}
        self.runtime = "rustkube-rt://0.0.1"
        self.node_name = "rustkube-node"
        self.extra_nodes: list[str] = []
        self.objs: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.uid_seq = 0
        self.ip_seq = 20
        self.applies = 0
        self.calls: list[tuple[list[str], dict[str, str] | None, str | None]] = []
        self.now = 0.0
        self._seed()

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _exe(p: pathlib.Path, data: bytes) -> None:
        p.write_bytes(data)
        p.chmod(0o755)

    def _uid(self) -> str:
        self.uid_seq += 1
        return f"uid-{self.uid_seq:05d}"

    def _seed(self) -> None:
        self._put({"kind": "Namespace", "metadata": {"name": "default"}})
        self._put({"kind": "Namespace", "metadata": {"name": "kube-system"}})
        self._put({"kind": "Service", "metadata": {"name": "kubernetes", "namespace": "default"}, "spec": {"clusterIP": "10.96.0.1", "ports": [{"port": 443}]}})

    def _put(self, obj: dict[str, Any]) -> dict[str, Any]:
        md = obj.setdefault("metadata", {})
        kind = obj["kind"]
        ns = "" if kind in CLUSTER_SCOPED else md.setdefault("namespace", "default")
        md.setdefault("uid", self._uid())
        md.setdefault("generation", 1)
        self.objs[(kind, ns, md["name"])] = obj
        return obj

    def clock(self) -> float:
        return self.now

    def sleep(self, s: float) -> None:
        self.now += s

    def patch(self, m: types.ModuleType | None = None) -> contextlib.ExitStack:
        m = m or self.m
        stack = contextlib.ExitStack()
        for name, val in (("_geteuid", lambda: 0), ("_clock", self.clock), ("_sleep", self.sleep)):
            old = getattr(m, name)
            setattr(m, name, val)
            stack.callback(setattr, m, name, old)
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        return stack

    def common(self) -> list[str]:
        return [
            "--node-local",
            "--data-dir", str(self.data_dir),
            "--install-dir", str(self.install_dir),
            "--unit-dir", str(self.unit_dir),
            "--cgroup-root", str(self.cgroup_root),
            "--rt-cgroup-parent", str(self.cg_parent),
            "--run-root", str(self.run_root),
            "--sysctl-dir", str(self.sysctl_dir),
            "--cni-conf-dir", str(self.cni_conf_dir),
            "--mountinfo", str(self.mountinfo),
            "--proc-root", str(self.proc_root),
        ]

    def deploy_argv(self, *extra: str) -> list[str]:
        return ["deploy", *self.common(), "--bin-dir", str(self.bin_dir), "--cni-bin-dir", str(self.cni_bin_dir),
                "--ip-forward-path", str(self.ip_forward), "--write-cni-config", "--ready-timeout", "30", *extra]

    def verify_argv(self, *extra: str) -> list[str]:
        return ["verify", *self.common(), "--ready-timeout", "40", "--check-timeout", "10",
                "--durability-objects", "3", "--http-requests", "12", *extra]

    def run_main(self, argv: list[str], m: types.ModuleType | None = None) -> tuple[int, dict[str, Any]]:
        m = m or self.m
        out = io.StringIO()
        with self.patch(m), contextlib.redirect_stdout(out):
            rc = m.main(argv, runner=self)
        text = out.getvalue()
        return rc, (json.loads(text) if text.strip() else {})

    def deployed(self) -> None:
        """Bring the fake node to 'deploy succeeded' state."""
        rc, rep = self.run_main(self.deploy_argv())
        if rc != 0:
            raise AssertionError(f"fixture deploy failed rc={rc}: {rep.get('error')}")

    def kubectl_calls(self) -> list[list[str]]:
        return [a for a, _, _ in self.calls if a and a[0] == "kubectl"]

    # -- server lifecycle -------------------------------------------------
    def _start(self) -> None:
        if self.fault_fail_start:
            self.active, self.failed = False, True
            return
        self.main_pid = self.next_pid
        self.next_pid += 1
        self.active, self.failed = True, False
        (self.proc_root / str(self.main_pid)).mkdir(parents=True, exist_ok=True)
        (self.proc_root / str(self.main_pid) / "status").write_text(f"Name:\trustkube-server-single\nVmRSS:\t{60000 + 300 * self._pod_count()} kB\n")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        (self.data_dir / "admin.kubeconfig").write_text("apiVersion: v1\nkind: Config\n")
        (self.data_dir / "store/wal").mkdir(parents=True, exist_ok=True)
        (self.data_dir / "store/wal/00000001.seg").write_bytes(b"\0" * 4096)
        self.cg_parent.mkdir(parents=True, exist_ok=True)
        (self.cg_parent / f"rk-managed-{self.main_pid}-{'a' * 32}").mkdir()
        if self.started_before:
            if self.fault_recreate_pods:
                for d in [o for o in self.objs.values() if o["kind"] == "Deployment"]:
                    self._make_pods(d)
            if self.fault_drop_cm:
                for k in [k for k in self.objs if k[0] == "ConfigMap" and k[2].startswith("ack-")][:1]:
                    del self.objs[k]
        self.started_before = True

    def _refresh_rss(self) -> None:
        """Server VmRSS grows by 300 KiB per Pod object (memory-gate tests)."""
        if self.active and self.main_pid:
            (self.proc_root / str(self.main_pid) / "status").write_text(f"Name:\trustkube-server-single\nVmRSS:\t{60000 + 300 * self._pod_count()} kB\n")

    def _stop(self) -> None:
        if self.active and not self.leave_stale_cgroup:
            for d in self.cg_parent.glob(f"rk-managed-{self.main_pid}-*"):
                d.rmdir()
        self.active = False
        self.main_pid = 0

    def _pod_count(self) -> int:
        return sum(1 for k in self.objs if k[0] == "Pod")

    # -- Runner protocol --------------------------------------------------
    def run(self, argv: list[str], *, timeout: float = 60.0, input_text: str | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        self.calls.append((list(argv), env, input_text))
        self._refresh_rss()
        tool = argv[0]
        if tool == "systemctl":
            return self._systemctl(argv)
        if tool == "systemd-analyze":
            return cp(argv)
        if tool == "journalctl":
            return cp(argv, 0, "fake journal: boom\n")
        if tool == "nft":
            return cp(argv, 0 if self.nft_present else 1)
        if tool == "kubectl":
            return self._kubectl(argv, input_text)
        return cp(argv, 127, "", f"unexpected tool {tool}")

    def _systemctl(self, argv: list[str]) -> subprocess.CompletedProcess[str]:
        verb = argv[1]
        unit = self.m.UNIT_NAME
        if verb == "show":
            exists = (self.unit_dir / unit).exists()
            state = "active" if self.active else ("failed" if self.failed else "inactive")
            sub = {"active": "running", "failed": "failed", "inactive": "dead"}[state]
            props = {
                "LoadState": "loaded" if exists else "not-found", "ActiveState": state, "SubState": sub,
                "Result": "success", "MainPID": str(self.main_pid), "NRestarts": str(self.n_restarts),
                "UnitFileState": "enabled" if exists else "", "ExecMainStartTimestamp": "",
            }
            return cp(argv, 0, "".join(f"{k}={v}\n" for k, v in props.items()))
        if verb == "is-active":
            name = argv[-1]
            return cp(argv, 0 if name in self.conflicts or (name == unit and self.active) else 3)
        if verb in ("daemon-reload", "enable", "disable", "reset-failed"):
            return cp(argv)
        if verb == "restart":
            self._stop()
            self._start()
            return cp(argv)
        if verb == "stop":
            self._stop()
            self.failed = False
            return cp(argv)
        if verb == "kill":
            if self.active:
                self._stop() if not self.leave_stale_cgroup else None
                self.active = False
                if self.kill_restarts:
                    self.n_restarts += 1
                    self._start()
                else:
                    self.failed = True
            return cp(argv)
        return cp(argv, 1, "", f"unknown systemctl verb {verb}")

    # -- fake kube API ----------------------------------------------------
    @staticmethod
    def _parse(rest: list[str]) -> tuple[list[str], dict[str, Any]]:
        pos: list[str] = []
        opts: dict[str, Any] = {}
        i = 0
        while i < len(rest):
            t = rest[i]
            if t in ("-n", "-l", "-o", "-c", "-f", "--raw"):
                opts[t] = rest[i + 1]
                i += 2
            elif t == "--":
                opts["--"] = rest[i + 1:]
                break
            elif t.startswith("-"):
                opts[t] = True
                i += 1
            else:
                pos.append(t)
                i += 1
        return pos, opts

    def _kubectl(self, argv: list[str], input_text: str | None) -> subprocess.CompletedProcess[str]:
        if len(argv) < 3 or not argv[1].startswith("--kubeconfig="):
            return cp(argv, 1, "", "no explicit --kubeconfig (would hit the default cluster)")
        if not self.active:
            return cp(argv, 1, "", "connection refused")
        pos, opts = self._parse(argv[3:])
        verb = pos[0]
        try:
            if verb == "get":
                return self._get(argv, pos, opts)
            if verb == "apply":
                self.applies += 1
                for item in json.loads(input_text or "{}").get("items", []):
                    self._apply(item)
                return cp(argv, 0, "applied\n")
            if verb == "delete":
                kind = KINDS[pos[1]]
                ns = "" if kind in CLUSTER_SCOPED else opts.get("-n", "default")
                if kind == "Namespace":
                    for k in [k for k in self.objs if k[1] == pos[2]]:
                        del self.objs[k]
                self.objs.pop((kind, ns, pos[2]), None)
                return cp(argv)
            if verb == "rollout":
                dep = self.objs[("Deployment", opts["-n"], pos[2].split("/", 1)[1])]
                self._make_pods(dep)
                return cp(argv)
            if verb == "exec":
                return self._exec(argv, opts["-n"], pos[1], opts["--"])
            if verb == "logs":
                return cp(argv, 0, self._logs(pos[1]))
        except KeyError as exc:
            return cp(argv, 1, "", f"NotFound: {exc}")
        return cp(argv, 1, "", f"unsupported kubectl {verb}")

    def _get(self, argv: list[str], pos: list[str], opts: dict[str, Any]) -> subprocess.CompletedProcess[str]:
        if "--raw" in opts:
            path = opts["--raw"]
            if path == "/readyz":
                return cp(argv, 0, "ok")
            if path == "/version":
                return cp(argv, 0, json.dumps(self.version))
            if path == "/metrics":
                return cp(argv, 0, "# TYPE process_resident_memory_bytes gauge\nprocess_resident_memory_bytes 6.2e+07\n# TYPE apiserver_request_total counter\napiserver_request_total{verb=\"GET\"} 10\napiserver_request_total{verb=\"POST\"} 5\n")
            return cp(argv, 1, "", "404")
        kind = KINDS[pos[1]]
        name = pos[2] if len(pos) > 2 else None
        if kind == "Node":
            items = [self._node(n) for n in [self.node_name, *self.extra_nodes]]
        elif kind == "EndpointSlice":
            items = self._slices(opts["-n"])
        else:
            items = [self._view(o) for k, o in sorted(self.objs.items()) if k[0] == kind]
        if kind not in CLUSTER_SCOPED and "-A" not in opts:
            ns = opts.get("-n", "default")
            items = [i for i in items if i["metadata"].get("namespace") == ns]
        if "-l" in opts:
            lk, lv = opts["-l"].split("=", 1)
            items = [i for i in items if (i["metadata"].get("labels") or {}).get(lk) == lv]
        if name is not None:
            found = [i for i in items if i["metadata"]["name"] == name]
            if not found:
                return cp(argv, 1, "", f'Error from server (NotFound): "{name}" not found')
            if opts.get("-o") == "name":
                return cp(argv, 0, f"{kind.lower()}/{name}\n")
            return cp(argv, 0, json.dumps(found[0]))
        return cp(argv, 0, json.dumps({"kind": "List", "items": items}))

    def _node(self, name: str) -> dict[str, Any]:
        return {"kind": "Node", "metadata": {"name": name, "uid": f"node-{name}"},
                "status": {"conditions": [{"type": "Ready", "status": "True"}],
                           "nodeInfo": {"containerRuntimeVersion": self.runtime, "kubeletVersion": "v1.37.0"}}}

    def _view(self, o: dict[str, Any]) -> dict[str, Any]:
        v = json.loads(json.dumps(o))
        if o["kind"] == "Deployment":
            md = o["metadata"]
            pods = self._pods_of(md["namespace"], md["name"])
            r = o["spec"].get("replicas", 1)
            ready = len(pods) if len(pods) == r else 0
            v["status"] = {"observedGeneration": md["generation"], "replicas": len(pods), "readyReplicas": ready, "updatedReplicas": ready, "availableReplicas": ready}
        return v

    def _pods_of(self, ns: str, dep: str) -> list[dict[str, Any]]:
        return [o for k, o in sorted(self.objs.items()) if k[0] == "Pod" and k[1] == ns and o["metadata"].get("ownerDeployment") == dep]

    def _make_pods(self, dep: dict[str, Any]) -> None:
        md = dep["metadata"]
        for p in self._pods_of(md["namespace"], md["name"]):
            del self.objs[("Pod", md["namespace"], p["metadata"]["name"])]
        tpl = dep["spec"]["template"]
        self.ip_seq += 10
        for i in range(dep["spec"].get("replicas", 1)):
            pod = {"kind": "Pod", "metadata": {"name": f"{md['name']}-{self.ip_seq}-{i}", "namespace": md["namespace"], "labels": dict(tpl["metadata"]["labels"]), "ownerDeployment": md["name"]},
                   "spec": json.loads(json.dumps(tpl["spec"]))}
            self._ready_pod(pod)
            self._put(pod)

    def _ready_pod(self, pod: dict[str, Any]) -> None:
        pod["spec"]["nodeName"] = self.node_name
        self.ip_seq += 1
        pod["status"] = {"phase": "Running", "podIP": f"10.244.0.{self.ip_seq % 250}",
                         "conditions": [{"type": "Ready", "status": "True"}],
                         "containerStatuses": [{"name": c["name"], "restartCount": 0, "ready": True, "state": {"running": {}}} for c in pod["spec"]["containers"]]}

    def _apply(self, item: dict[str, Any]) -> None:
        kind = item["kind"]
        md = item["metadata"]
        ns = "" if kind in CLUSTER_SCOPED else md.get("namespace", "default")
        key = (kind, ns, md["name"])
        old = self.objs.get(key)
        if old is not None:
            for f in ("data", "spec", "rules", "roleRef", "subjects"):
                if f in item:
                    if kind == "Service":
                        item["spec"].setdefault("clusterIP", old["spec"]["clusterIP"])
                    if kind == "Deployment" and item["spec"] != old["spec"]:
                        old["metadata"]["generation"] += 1
                    if kind != "Pod":
                        old[f] = item[f]
            return
        obj = json.loads(json.dumps(item))
        if kind == "Service" and not obj["spec"].get("clusterIP"):
            self.ip_seq += 1
            obj["spec"]["clusterIP"] = f"10.96.1.{self.ip_seq % 250}"
        if kind == "Pod":
            self._ready_pod(obj)
        self._put(obj)
        if kind == "Deployment":
            self._make_pods(obj)

    def _slices(self, ns: str) -> list[dict[str, Any]]:
        out = []
        for k, svc in self.objs.items():
            if k[0] != "Service" or k[1] != ns or not svc["spec"].get("selector"):
                continue
            sel = svc["spec"]["selector"]
            eps = [{"addresses": [p["status"]["podIP"]], "conditions": {"ready": True}} for pk, p in self.objs.items()
                   if pk[0] == "Pod" and pk[1] == ns and all((p["metadata"].get("labels") or {}).get(a) == b for a, b in sel.items())]
            out.append({"metadata": {"name": f"{k[2]}-abc", "namespace": ns, "labels": {"kubernetes.io/service-name": k[2]}}, "endpoints": eps})
        return out

    def _exec(self, argv: list[str], ns: str, pod: str, cmd: list[str]) -> subprocess.CompletedProcess[str]:
        if ("Pod", ns, pod) not in self.objs:
            return cp(argv, 1, "", "pod not found")
        dns_ip = self.objs[("Service", "kube-system", "kube-dns")]["spec"]["clusterIP"] if ("Service", "kube-system", "kube-dns") in self.objs else ""
        if cmd == ["cat", "/etc/resolv.conf"]:
            return cp(argv, 0, f"search {ns}.svc.cluster.local svc.cluster.local cluster.local\nnameserver {dns_ip}\noptions ndots:5\n")
        if cmd[0] == "nslookup":
            parts = cmd[1].split(".")
            svc = self.objs.get(("Service", parts[1], parts[0]))
            if svc is None:
                return cp(argv, 1, f"Server:\t\t{dns_ip}\nAddress:\t{dns_ip}:53\n\n** server can't find {cmd[1]}: NXDOMAIN\n")
            return cp(argv, 0, f"Server:\t\t{dns_ip}\nAddress:\t{dns_ip}:53\n\nName:\t{cmd[1]}\nAddress: {svc['spec']['clusterIP']}\n\n")
        if cmd[:2] == ["sh", "-c"] and "wget" in cmd[2]:
            n = int(re.search(r"-lt (\d+)", cmd[2]).group(1))
            names = [p["metadata"]["name"] for p in self._pods_of(ns, "web")]
            return cp(argv, 0, "".join(f"{names[i % len(names)]}\n" for i in range(n)))
        if cmd == ["cat", "/etc/rk-dogfood/config/message"]:
            return cp(argv, 0, self.objs[("ConfigMap", ns, "web-config")]["data"]["message"])
        if cmd == ["cat", "/etc/rk-dogfood/secret/token"]:
            return cp(argv, 0, base64.b64decode(self.objs[("Secret", ns, "web-secret")]["data"]["token"]).decode())
        if cmd[:2] == ["sh", "-c"] and "MESSAGE" in cmd[2]:
            return cp(argv, 0, self.objs[("ConfigMap", ns, "web-config")]["data"]["message"])
        if cmd == ["rm", "-f", "/tmp/healthy"]:
            self.objs[("Pod", ns, pod)]["status"]["containerStatuses"][0]["restartCount"] += 1
            return cp(argv)
        return cp(argv, 126, "", f"unexpected exec {cmd}")

    def _logs(self, pod: str) -> str:
        if pod == "probe":
            return self.m.PROBE_MARKER + "\n"
        if pod == "liveness":
            return self.m.LIVENESS_MARKER + "\n"
        if pod.startswith("coredns"):
            return "CoreDNS-1.13.1\nlinux/amd64, go1.25\n"
        return "I1205 Started HTTP server on port 8080\n"


class NodeTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.node = FakeNode(pathlib.Path(self._tmp.name))
        self.m = dogfood

    def tearDown(self) -> None:
        self._tmp.cleanup()



# ===========================================================================
# Scenario checks shared by normal tests and MutationTests (take a module).
# ===========================================================================


def _with_node(fn: Callable[[FakeNode], None], m: types.ModuleType) -> None:
    with tempfile.TemporaryDirectory() as td:
        fn(FakeNode(pathlib.Path(td), m))


def scenario_teardown_keeps_data_without_purge(m: types.ModuleType) -> None:
    def body(n: FakeNode) -> None:
        n.deployed()
        rc, rep = n.run_main(["teardown", *n.common()], m)
        expect(rc == 0, f"teardown rc={rc} {rep.get('error')}")
        expect(n.data_dir.is_dir() and (n.data_dir / "store/wal/00000001.seg").is_file(), "data dir was removed without --purge-data")
        expect(not (n.unit_dir / m.UNIT_NAME).exists(), "unit not removed")
    _with_node(body, m)


def scenario_purge_refused_when_unclean(m: types.ModuleType) -> None:
    def body(n: FakeNode) -> None:
        n.deployed()
        n.leave_stale_cgroup = True
        rc, _ = n.run_main(["teardown", *n.common(), "--purge-data"], m)
        expect(rc != 0, "teardown with leaked cgroup must fail")
        expect((n.data_dir / "store").is_dir(), "data purged although teardown left state behind")
    _with_node(body, m)


def scenario_purge_refusals_mounts(m: types.ModuleType) -> None:
    def body(n: FakeNode) -> None:
        n.deployed()
        args = m.build_parser()[0].parse_args(["status", *n.common()])
        ctx = m.ctx_from_args(args, n)
        reasons = m.purge_refusals(ctx, False, [str(n.data_dir / "kubelet/pods/x/volumes/v")])
        expect(any("mount" in r for r in reasons), f"mounts beneath data dir not refused: {reasons}")
    _with_node(body, m)


def scenario_protected_paths(m: types.ModuleType) -> None:
    for p in ("/var/lib", "/var/lib/", "/usr/local", "/etc", "/home"):
        expect(m.is_protected_path(p), f"{p} must be protected")


def scenario_foreign_unit_untouched(m: types.ModuleType) -> None:
    def body(n: FakeNode) -> None:
        n.unit_dir.mkdir(parents=True, exist_ok=True)
        foreign = "[Service]\nExecStart=/usr/bin/k3s server\n"
        (n.unit_dir / m.UNIT_NAME).write_text(foreign)
        rc, _ = n.run_main(n.deploy_argv(), m)
        expect(rc == 3, f"deploy over a foreign unit must be refused (rc={rc})")
        expect((n.unit_dir / m.UNIT_NAME).read_text() == foreign, "foreign unit was modified")
        rc, _ = n.run_main(["teardown", *n.common()], m)
        expect(rc == 3 and (n.unit_dir / m.UNIT_NAME).exists(), "teardown removed a foreign unit")
    _with_node(body, m)


def scenario_verify_refuses_non_rustkube_version(m: types.ModuleType) -> None:
    def body(n: FakeNode) -> None:
        n.deployed()
        n.version = {"gitVersion": "v1.37.3+k3s1", "gitCommit": "0123abc", "compiler": "gc", "platform": "linux/amd64"}
        applies = n.applies
        rc, rep = n.run_main(n.verify_argv(), m)
        expect(rc == 3, f"verify against a k3s /version must be refused (rc={rc})")
        expect(n.applies == applies, "verify mutated a non-RustKube cluster")
    _with_node(body, m)


def scenario_kubectl_always_explicit_kubeconfig(m: types.ModuleType) -> None:
    def body(n: FakeNode) -> None:
        n.deployed()
        os.environ["KUBECONFIG"] = "/should/never/be/used"
        try:
            rc, _ = n.run_main(["status", *n.common()], m)
        finally:
            del os.environ["KUBECONFIG"]
        kc = [(a, e) for a, e, _ in n.calls if a[0] == "kubectl"]
        expect(bool(kc), "no kubectl calls recorded")
        for argv, env in kc:
            expect(argv[1] == f"--kubeconfig={n.data_dir}/admin.kubeconfig", f"kubectl without explicit kubeconfig: {argv}")
            expect(env is not None and "KUBECONFIG" not in env, "kubectl inherited $KUBECONFIG")
        expect(rc == 0, f"status rc={rc}")
    _with_node(body, m)


def scenario_snapshot_uid_change_detected(m: types.ModuleType) -> None:
    before = {"ConfigMap/ns/a": {"uid": "u1", "data": "d"}}
    after = {"ConfigMap/ns/a": {"uid": "u2", "data": "d"}}
    expect(bool(m.compare_snapshots(before, after)), "recreated object (uid change) not detected")


def scenario_reserved_namespace(m: types.ModuleType) -> None:
    for ns in ("kube-system", "default"):
        try:
            m.validate_namespace(ns)
        except m.RefusedError:
            continue
        raise AssertionError(f"namespace {ns} accepted")


def scenario_ssh_dash(m: types.ModuleType) -> None:
    try:
        m.validate_ssh_host("-oProxyCommand=evil")
    except m.UsageError:
        return
    raise AssertionError("leading-dash ssh host accepted")


def scenario_coexist_refused(m: types.ModuleType) -> None:
    def body(n: FakeNode) -> None:
        n.conflicts = {"k3s.service"}
        rc, rep = n.run_main(n.deploy_argv(), m)
        expect(rc == 3, f"deploy next to active k3s must be refused (rc={rc})")
        expect(not (n.unit_dir / m.UNIT_NAME).exists(), "unit written despite conflict")
    _with_node(body, m)


def scenario_unit_requires_restart(m: types.ModuleType) -> None:
    text = m.render_unit(_unit_cfg(m))
    stripped = "\n".join(line for line in text.splitlines() if not line.startswith("Restart=")) + "\n"
    expect(any("Restart" in p for p in m.validate_unit_text(stripped)), "unit without Restart=on-failure accepted")


def _unit_cfg(m: types.ModuleType, **over: Any) -> Any:
    base = dict(
        install_dir="/opt/rustkube/bin", data_dir="/var/lib/rustkube", kubeconfig="/var/lib/rustkube/admin.kubeconfig",
        rt_cgroup_parent="/sys/fs/cgroup/rustkube", node_name="rustkube-node", bind_addr="127.0.0.1:6443",
        pod_cidr="10.244.0.0/16", service_cidr="10.96.0.0/12", cluster_dns="10.96.0.10", cluster_domain="cluster.local",
        cni_conf_dir="/etc/cni/net.d", cni_bin_dir="/opt/cni/bin",
    )
    base.update(over)
    return m.UnitConfig(**base)


# ===========================================================================
# Pure-function tests
# ===========================================================================


class ValidationTests(unittest.TestCase):
    def test_ssh_host(self) -> None:
        self.assertEqual(dogfood.validate_ssh_host("node-a"), "node-a")
        for bad in ("", "-oProxyCommand=x", "a b", "a\tb", "a\x7f"):
            with self.assertRaises(dogfood.UsageError):
                dogfood.validate_ssh_host(bad)
        scenario_ssh_dash(dogfood)

    def test_tokens_and_paths(self) -> None:
        self.assertEqual(dogfood.validate_abs_path("--x", "/var/lib/rustkube/"), "/var/lib/rustkube")
        for bad in ("relative", "/", "/a/../b", "/a/./b", "/a b", "/a%n", "/a;rm", "/a$HOME", '/a"', "/a\\b", ""):
            with self.assertRaises(dogfood.UsageError, msg=bad):
                dogfood.validate_abs_path("--x", bad)
        self.assertEqual(dogfood.validate_token("--bind-addr", "[::1]:6443"), "[::1]:6443")

    def test_images_must_be_digest_pinned(self) -> None:
        for img in (dogfood.DEFAULT_COREDNS_IMAGE, dogfood.DEFAULT_WORKLOAD_IMAGE, dogfood.DEFAULT_CLIENT_IMAGE):
            self.assertEqual(dogfood.validate_image("--i", img), img)
        for bad in ("busybox", "busybox:latest", "registry.k8s.io/x:1@sha256:abc", "x@sha256:" + "G" * 64):
            with self.assertRaises(dogfood.UsageError):
                dogfood.validate_image("--i", bad)

    def test_namespace(self) -> None:
        self.assertEqual(dogfood.validate_namespace("rk-dogfood"), "rk-dogfood")
        with self.assertRaises(dogfood.UsageError):
            dogfood.validate_namespace("Bad_NS")
        scenario_reserved_namespace(dogfood)

    def test_network(self) -> None:
        ok = dogfood.validate_network("10.244.0.0/16", "10.96.0.0/12", "10.96.0.10", "192.0.2.10")
        self.assertEqual(ok["cluster_dns"], "10.96.0.10")
        bad_cases = [
            ("10.96.0.0/16", "10.96.0.0/12", "10.96.0.10"),  # overlap
            ("10.244.0.0/16", "10.96.0.0/12", "10.244.0.10"),  # dns outside svc cidr
            ("10.244.0.0/16", "10.96.0.0/12", "10.96.0.1"),  # kubernetes svc IP
            ("10.244.0.1/16", "10.96.0.0/12", "10.96.0.10"),  # host bits set
            ("10.244.0.0/25", "10.96.0.0/12", "10.96.0.10"),  # too small
            ("nope", "10.96.0.0/12", "10.96.0.10"),
        ]
        for pod, svc, dns in bad_cases:
            with self.assertRaises(dogfood.UsageError, msg=(pod, svc, dns)):
                dogfood.validate_network(pod, svc, dns)
        with self.assertRaises(dogfood.UsageError):
            dogfood.validate_network("10.244.0.0/16", "10.96.0.0/12", "10.96.0.10", "not-an-ip")
        self.assertEqual(dogfood.first_pod_subnet("10.244.0.0/16"), ("10.244.0.0/24", "10.244.0.1"))
        self.assertEqual(dogfood.first_pod_subnet("10.42.7.0/24"), ("10.42.7.0/24", "10.42.7.1"))

    def test_protected_paths(self) -> None:
        scenario_protected_paths(dogfood)
        for p in ("/", "/data", "/srv", "/var"):
            self.assertTrue(dogfood.is_protected_path(p), p)
        for p in ("/var/lib/rustkube", "/srv/rustkube", "/data/rk"):
            self.assertFalse(dogfood.is_protected_path(p), p)

    def test_pin_file(self) -> None:
        h = "a" * 64
        pins = dogfood.parse_pin_file(f"# pins\n{h}  target/release/rustkube\n{h} *rustkube-rt\n")
        self.assertEqual(pins, {"rustkube": h, "rustkube-rt": h})
        with self.assertRaises(dogfood.UsageError):
            dogfood.parse_pin_file("zzz rustkube\n")


class UnitTests(unittest.TestCase):
    def test_render_validates_and_is_hardened(self) -> None:
        text = dogfood.render_unit(_unit_cfg(dogfood, node_ip="192.0.2.10", insecure_registries=("127.0.0.1:5000",)))
        self.assertEqual(dogfood.validate_unit_text(text), [])
        self.assertTrue(dogfood.unit_is_ours(text))
        svc = dogfood.parse_unit(text)["Service"]
        for k, v in {"Restart": "on-failure", "LimitNOFILE": "1048576", "KillMode": "mixed", "Type": "exec",
                     "RuntimeDirectoryMode": "0700", "RuntimeDirectoryPreserve": "restart", "TasksMax": "infinity"}.items():
            self.assertEqual(svc[k], [v], k)
        toks = svc["ExecStart"][0].split()
        self.assertEqual(toks[:4], ["/opt/rustkube/bin/rustkube", "server", "--single-node", "--spawn-runtime"])
        for flag in ("--wal-fdatasync", "--rt-cgroup-parent", "--runtime-bin-dir", "--node-ip", "--insecure-registry"):
            self.assertIn(flag, toks)
        self.assertEqual(toks[toks.index("--runtime-socket") + 1], "/run/rustkube-single-node/rt.sock")
        for forbidden in dogfood.FORBIDDEN_EXEC_FLAGS:
            self.assertNotIn(forbidden, toks)
        self.assertNotIn("ProtectSystem", text)  # pod mounts must stay in the host mount namespace

    def test_validation_catches_tampering(self) -> None:
        good = dogfood.render_unit(_unit_cfg(dogfood))
        tampered = {
            "no marker": good.replace(dogfood.UNIT_MARKER, "# hand written"),
            "ephemeral": good.replace("--wal-fdatasync", "--wal-fdatasync \\\n    --ephemeral"),
            "volatile wal": good.replace("--wal-fdatasync", "--allow-volatile-wal"),
            "fake runtime": good.replace("--spawn-runtime", "--fake-runtime"),
            "nofile": good.replace("LimitNOFILE=1048576", "LimitNOFILE=1024"),
            "restart always": good.replace("Restart=on-failure", "Restart=no"),
            "socket": good.replace("/run/rustkube-single-node/rt.sock", "/tmp/rt.sock"),
            "token on argv": good.replace("--wal-fdatasync", "--wal-fdatasync --bootstrap-token=abc.def"),
            "two execstart": good.replace("Restart=on-failure", "Restart=on-failure\nExecStart=/bin/true"),
            "wantedby": good.replace("WantedBy=multi-user.target", "WantedBy=default.target"),
            "killmode": good.replace("KillMode=mixed", "KillMode=process"),
        }
        for name, text in tampered.items():
            self.assertNotEqual(dogfood.validate_unit_text(text), [], name)
        scenario_unit_requires_restart(dogfood)

    def test_unsafe_values_rejected(self) -> None:
        for over in ({"data_dir": "/var/lib/rust kube"}, {"node_ip": "1.2.3.4;reboot"}, {"insecure_registries": ("a%b",)}):
            with self.assertRaises(dogfood.UsageError, msg=over):
                dogfood.render_unit(_unit_cfg(dogfood, **over))

    def test_parse_unit_continuations(self) -> None:
        u = dogfood.parse_unit("[Service]\nExecStart=/a \\\n   b \\\n   c\n# x\nRestart=on-failure\n")
        self.assertEqual(u["Service"]["ExecStart"], ["/a b c"])


class ParserTests(unittest.TestCase):
    def test_mountinfo_and_leaks(self) -> None:
        text = (
            "22 1 0:21 / / rw - ext4 /dev/root rw\n"
            "40 22 0:50 / /var/lib/rustkube rw shared:5 - btrfs /dev/sdb rw\n"
            "41 40 0:51 / /var/lib/rustkube/kubelet/pods/u/volumes/kubernetes.io~secret/s rw - tmpfs tmpfs rw\n"
            "42 22 0:52 / /run/rustkube-single-node/ctr/a\\040b/rootfs rw master:1 - overlay overlay rw\n"
            "43 22 0:53 / /var/lib/rustkube-other rw - ext4 /dev/sdc rw\n"
            "garbage\n"
        )
        mounts = dogfood.parse_mountinfo(text)
        self.assertEqual(len(mounts), 5)
        self.assertEqual(mounts[3]["mountpoint"], "/run/rustkube-single-node/ctr/a b/rootfs")
        leaked = dogfood.mounts_beneath(mounts, (pathlib.Path("/var/lib/rustkube"), pathlib.Path("/run/rustkube-single-node")))
        self.assertEqual(leaked, ["/run/rustkube-single-node/ctr/a b/rootfs", "/var/lib/rustkube/kubelet/pods/u/volumes/kubernetes.io~secret/s"])

    def test_nslookup(self) -> None:
        out = "Server:\t\t10.96.0.10\nAddress:\t10.96.0.10:53\n\nName:\tweb.ns.svc.cluster.local\nAddress: 10.96.1.5\n\n"
        self.assertEqual(dogfood.parse_nslookup(out), ["10.96.1.5"])
        old = "Server:    10.96.0.10\nAddress 1: 10.96.0.10 kube-dns.kube-system.svc.cluster.local\n\nName:      web\nAddress 1: 10.96.1.6 web.ns.svc.cluster.local\n"
        self.assertEqual(dogfood.parse_nslookup(old), ["10.96.1.6"])
        self.assertEqual(dogfood.parse_nslookup("** server can't find x: NXDOMAIN\n"), [])

    def test_resolv_and_http(self) -> None:
        rc = dogfood.parse_resolv_conf("search a.svc.cluster.local svc.cluster.local\nnameserver 10.96.0.10\noptions ndots:5\n")
        self.assertEqual(rc["nameserver"], ["10.96.0.10"])
        names, errs = dogfood.parse_http_loop("web-1\n\nweb-2\n__ERR__\n\nweb-1\n")
        self.assertEqual((names, errs), (["web-1", "web-2", "web-1"], 1))
        self.assertEqual(dogfood.evaluate_lb(["a", "b"], 0, ["a", "b", "c"], 3), [])
        self.assertTrue(dogfood.evaluate_lb(["a", "a"], 0, ["a", "b"], 2))  # one backend only
        self.assertTrue(dogfood.evaluate_lb(["a", "z"], 0, ["a", "b"], 2))  # foreign backend
        self.assertTrue(dogfood.evaluate_lb(["a", "b"], 1, ["a", "b"], 2))  # errors

    def test_metrics_summary(self) -> None:
        s = dogfood.summarize_metrics("# HELP x y\n# TYPE process_resident_memory_bytes gauge\nprocess_resident_memory_bytes 1e6\n# TYPE rk_wal_fsync_total counter\nrk_wal_fsync_total{a=\"b\"} 3\nbad line here\n")
        self.assertEqual(s["families"], 2)
        self.assertEqual(s["samples"], 2)
        self.assertEqual(s["selected"], {"process_resident_memory_bytes": 1e6})
        self.assertEqual(s["by_prefix"], {"process": 1, "rk": 1})

    def test_show_and_restart_observed(self) -> None:
        b = dogfood.parse_show("ActiveState=active\nSubState=running\nMainPID=10\nNRestarts=0\n")
        a_same = dict(b)
        a_restart = dict(b, MainPID="11")
        a_killed = dict(b, MainPID="12", NRestarts="1")
        self.assertFalse(dogfood.restart_observed("restart", b, a_same))
        self.assertTrue(dogfood.restart_observed("restart", b, a_restart))
        self.assertFalse(dogfood.restart_observed("sigkill", b, a_restart))  # not via Restart=on-failure
        self.assertTrue(dogfood.restart_observed("sigkill", b, a_killed))
        self.assertFalse(dogfood.restart_observed("restart", b, dict(a_restart, SubState="start")))

    def test_snapshot_compare(self) -> None:
        cm = {"kind": "ConfigMap", "metadata": {"name": "a", "namespace": "n", "uid": "u1"}, "data": {"k": "v"}}
        svc = {"kind": "Service", "metadata": {"name": "s", "namespace": "n", "uid": "u2"}, "spec": {"clusterIP": "10.96.1.1", "ports": [{"port": 80}]}}
        pod = {"kind": "Pod", "metadata": {"name": "p", "namespace": "n", "uid": "u3"}, "spec": {"nodeName": "x"}}
        before = dogfood.snapshot_items([cm, svc, pod])
        self.assertEqual(dogfood.compare_snapshots(before, before), [])
        changed = dogfood.snapshot_items([dict(cm, data={"k": "w"}), dict(svc, spec={"clusterIP": "10.96.1.2", "ports": [{"port": 80}]}), pod])
        diff = dogfood.compare_snapshots(before, changed)
        self.assertTrue(any("data changed" in d for d in diff) and any("clusterIP changed" in d for d in diff), diff)
        missing = dogfood.compare_snapshots(before, dogfood.snapshot_items([svc, pod]))
        self.assertTrue(any("missing" in d for d in missing))
        extra = dict(dogfood.snapshot_items([cm, svc, pod]), **dogfood.snapshot_items([{"kind": "Pod", "metadata": {"name": "q", "namespace": "n", "uid": "u9"}}]))
        self.assertTrue(any("new pod" in d for d in dogfood.compare_snapshots(before, extra)))
        scenario_snapshot_uid_change_detected(dogfood)

    def test_summaries(self) -> None:
        pods = {"items": [
            {"metadata": {"namespace": "a", "name": "ok"}, "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}], "containerStatuses": [{"restartCount": 2}]}},
            {"metadata": {"namespace": "a", "name": "crash"}, "status": {"phase": "Running", "conditions": [], "containerStatuses": [{"restartCount": 5, "state": {"waiting": {"reason": "CrashLoopBackOff"}}}]}},
            {"metadata": {"namespace": "a", "name": "job"}, "status": {"phase": "Succeeded"}},
        ]}
        s = dogfood.pod_summary(pods)
        self.assertEqual((s["total"], s["restarts"], s["not_ready"], s["crashloop"]), (3, 7, ["a/crash"], ["a/crash"]))
        d = {"metadata": {"name": "x", "namespace": "n", "generation": 2}, "spec": {"replicas": 2},
             "status": {"observedGeneration": 2, "readyReplicas": 2, "updatedReplicas": 2, "availableReplicas": 2}}
        self.assertTrue(dogfood.deployment_ready(d))
        self.assertFalse(dogfood.deployment_ready(dict(d, status=dict(d["status"], observedGeneration=1))))

    def test_identity_problems(self) -> None:
        good_v = {"gitCommit": "rustkube", "compiler": "rustc"}
        node = {"metadata": {"name": "n1"}, "status": {"nodeInfo": {"containerRuntimeVersion": "rustkube-rt://0.0.1"}}}
        self.assertEqual(dogfood.identity_problems(good_v, {"items": [node]}, "n1"), [])
        self.assertTrue(dogfood.identity_problems({"gitCommit": "abc", "compiler": "gc"}, {"items": [node]}, "n1"))
        self.assertTrue(dogfood.identity_problems(good_v, {"items": [node, node]}, "n1"))
        self.assertTrue(dogfood.identity_problems(good_v, {"items": [node]}, "other"))
        k3s_node = {"metadata": {"name": "n1"}, "status": {"nodeInfo": {"containerRuntimeVersion": "containerd://2.0.0-k3s1"}}}
        self.assertTrue(dogfood.identity_problems(good_v, {"items": [k3s_node]}, "n1"))

    def test_manifests(self) -> None:
        w = dogfood.WorkloadSpec("rk-dogfood", 3, dogfood.DEFAULT_WORKLOAD_IMAGE, dogfood.DEFAULT_CLIENT_IMAGE, "m", "tok", 4)
        objs = dogfood.workload_manifests(w)
        kinds = [o["kind"] for o in objs]
        self.assertEqual(kinds.count("ConfigMap"), 5)
        dep = next(o for o in objs if o["kind"] == "Deployment")
        ctr = dep["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(dep["spec"]["replicas"], 3)
        self.assertIn("readinessProbe", ctr)
        self.assertIn("livenessProbe", ctr)
        self.assertEqual({v["name"] for v in dep["spec"]["template"]["spec"]["volumes"]}, {"config", "secret"})
        secret = next(o for o in objs if o["kind"] == "Secret")
        self.assertEqual(base64.b64decode(secret["data"]["token"]), b"tok")
        for o in objs:
            self.assertEqual(o["metadata"]["labels"]["app.kubernetes.io/managed-by"], "rk-dogfood")
        cd = dogfood.coredns_manifests(dogfood.DEFAULT_COREDNS_IMAGE, "10.96.0.10", "cluster.local")
        svc = next(o for o in cd if o["kind"] == "Service")
        self.assertEqual(svc["spec"]["clusterIP"], "10.96.0.10")
        self.assertIn("kubernetes cluster.local", next(o for o in cd if o["kind"] == "ConfigMap")["data"]["Corefile"])
        lp = dogfood.liveness_pod("ns", dogfood.DEFAULT_CLIENT_IMAGE)
        self.assertEqual(lp["spec"]["containers"][0]["livenessProbe"]["exec"]["command"], ["cat", "/tmp/healthy"])

    def test_cni_conflist(self) -> None:
        c = dogfood.cni_conflist("10.244.0.0/16", "/var/lib/rustkube/cni-ipam")
        r = c["plugins"][0]["ipam"]["ranges"][0][0]
        self.assertEqual((r["subnet"], r["gateway"]), ("10.244.0.0/24", "10.244.0.1"))


# ===========================================================================
# Subcommand tests against FakeNode
# ===========================================================================


class DeployTests(NodeTestCase):
    def test_deploy_success(self) -> None:
        n = self.node
        rc, rep = n.run_main(n.deploy_argv("--node-ip", "192.0.2.10"))
        self.assertEqual(rc, 0, rep.get("error"))
        self.assertTrue(rep["ok"])
        for b in dogfood.REQUIRED_BINS:
            inst = n.install_dir / b
            self.assertEqual(inst.read_bytes(), (n.bin_dir / b).read_bytes())
            self.assertEqual(stat.S_IMODE(inst.stat().st_mode), 0o755)
            self.assertEqual(rep["binaries"]["sha256"][b], dogfood.sha256_file(inst))
        manifest = json.loads((n.install_dir / dogfood.MANIFEST_FILE).read_text())
        self.assertEqual(set(manifest["binaries"]), set(dogfood.REQUIRED_BINS))
        unit = (n.unit_dir / dogfood.UNIT_NAME).read_text()
        self.assertEqual(dogfood.validate_unit_text(unit), [])
        self.assertIn(f"    --data-dir {n.data_dir} \\\n", unit)
        self.assertIn("    --node-ip 192.0.2.10\n", unit)
        self.assertIn(f"ExecStart={n.install_dir}/rustkube \\\n    server \\\n    --single-node \\\n    --spawn-runtime \\\n", unit)
        verbs = [a[1] for a, _, _ in n.calls if a[0] == "systemctl" and a[1] != "show" and a[1] != "is-active"]
        self.assertEqual(verbs, ["daemon-reload", "enable", "restart"])
        self.assertEqual(rep["identity"]["node"], "rustkube-node")
        self.assertIn("readyz_s", rep["ready"])
        self.assertEqual(rep["server_rss_kib"], 60000)
        conf = json.loads((n.cni_conf_dir / dogfood.CNI_CONF_FILE).read_text())
        self.assertEqual(conf["plugins"][0]["ipam"]["dataDir"], f"{n.data_dir}/cni-ipam")
        self.assertEqual(stat.S_IMODE(n.data_dir.stat().st_mode), 0o700)

    def test_redeploy_is_idempotent_upgrade(self) -> None:
        n = self.node
        n.deployed()
        pid = n.main_pid
        (n.bin_dir / "rustkube-rt").write_bytes(b"#!fake rustkube-rt v2\n")
        rc, rep = n.run_main(n.deploy_argv())
        self.assertEqual(rc, 0, rep.get("error"))
        self.assertNotEqual(n.main_pid, pid)
        self.assertFalse(rep["unit"]["changed"])
        self.assertEqual((n.install_dir / "rustkube-rt").read_bytes(), b"#!fake rustkube-rt v2\n")

    def test_pin_mismatch_refused(self) -> None:
        n = self.node
        pin = n.root / "SHA256SUMS"
        pin.write_text("".join(f"{'0' * 64}  {b}\n" for b in dogfood.REQUIRED_BINS))
        rc, rep = n.run_main(n.deploy_argv("--pin-file", str(pin)))
        self.assertEqual(rc, 3)
        self.assertFalse((n.install_dir / "rustkube").exists())
        pin.write_text("".join(f"{dogfood.sha256_file(n.bin_dir / b)}  {b}\n" for b in dogfood.REQUIRED_BINS))
        rc, rep = n.run_main(n.deploy_argv("--pin-file", str(pin)))
        self.assertEqual(rc, 0, rep.get("error"))
        self.assertTrue(rep["binaries"]["pinned"])

    def test_missing_binary_fails(self) -> None:
        (self.node.bin_dir / "rustkube-launch").unlink()
        rc, rep = self.node.run_main(self.node.deploy_argv())
        self.assertEqual(rc, 1)
        self.assertIn("rustkube-launch", rep["error"]["message"])

    def test_foreign_unit_and_coexist(self) -> None:
        scenario_foreign_unit_untouched(dogfood)
        scenario_coexist_refused(dogfood)
        n = self.node
        n.conflicts = {"k3s.service"}
        rc, rep = n.run_main(n.deploy_argv("--allow-coexist"))
        self.assertEqual(rc, 0, rep.get("error"))
        self.assertEqual(rep["conflicting_units"], ["k3s.service"])

    def test_foreign_cni_config_not_overridden(self) -> None:
        n = self.node
        n.cni_conf_dir.mkdir(parents=True)
        (n.cni_conf_dir / "10-flannel.conflist").write_text("{}")
        rc, _ = n.run_main(n.deploy_argv())
        self.assertEqual(rc, 3)
        self.assertEqual(sorted(p.name for p in n.cni_conf_dir.iterdir()), ["10-flannel.conflist"])
        argv = [a for a in n.deploy_argv() if a != "--write-cni-config"]
        rc, rep = n.run_main(argv)
        self.assertEqual(rc, 0, rep.get("error"))

    def test_ip_forward(self) -> None:
        n = self.node
        n.ip_forward.write_text("0\n")
        rc, rep = n.run_main(n.deploy_argv())
        self.assertEqual(rc, 1)
        self.assertIn("ip_forward", rep["error"]["message"])
        rc, rep = n.run_main(n.deploy_argv("--enable-ip-forward"))
        self.assertEqual(rc, 0, rep.get("error"))
        self.assertTrue((n.sysctl_dir / dogfood.SYSCTL_FILE).read_text().startswith(dogfood.SYSCTL_MARKER))
        self.assertEqual(n.ip_forward.read_text().strip(), "1")

    def test_start_failure_reports_journal(self) -> None:
        n = self.node
        n.fault_fail_start = True
        rc, rep = n.run_main(n.deploy_argv())
        self.assertEqual(rc, 1)
        self.assertIn("fake journal", rep["error"]["message"])
        self.assertLess(n.now, 5.0, "a failed unit must abort the wait at once, not burn --ready-timeout")

    def test_deploy_onto_non_rustkube_refused(self) -> None:
        n = self.node
        n.runtime = "containerd://2.0.0-k3s1"
        rc, rep = n.run_main(n.deploy_argv())
        self.assertEqual(rc, 3)
        self.assertIn("non-RustKube", rep["error"]["message"])

    def test_requires_root_and_one_target(self) -> None:
        n = self.node
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            old = dogfood._geteuid
            dogfood._geteuid = lambda: 1000
            try:
                rc = dogfood.main(n.deploy_argv(), runner=n)
            finally:
                dogfood._geteuid = old
        self.assertEqual(rc, 3)
        self.assertEqual(n.calls, [])
        rc, rep = n.run_main([a for a in n.deploy_argv() if a != "--node-local"])
        self.assertEqual(rc, 2)
        rc, rep = n.run_main(n.deploy_argv("--ssh-host", "x"))
        self.assertEqual(rc, 2)

    def test_bad_flags_are_usage_errors(self) -> None:
        n = self.node
        for extra in (["--pod-cidr", "10.96.0.0/16"], ["--node-ip", "nope"], ["--cluster-domain", "Bad_Domain"]):
            rc, rep = n.run_main(n.deploy_argv(*extra))
            self.assertEqual(rc, 2, extra)
        rc, _ = n.run_main(n.deploy_argv("--rt-cgroup-parent", "/elsewhere/rk"))
        self.assertEqual(rc, 2)
        self.assertEqual(n.calls, [])


class VerifyTests(NodeTestCase):
    def test_verify_full_success(self) -> None:
        n = self.node
        n.deployed()
        pid0, restarts0 = n.main_pid, n.n_restarts
        rc, rep = n.run_main(n.verify_argv())
        self.assertEqual(rc, 0, rep.get("error"))
        self.assertTrue(rep["coredns"]["managed"])
        self.assertEqual(len(rep["workloads"]["web_pods"]), 3)
        self.assertEqual(rep["liveness"]["restarted"], True)
        f = rep["functional"]
        self.assertEqual(f["service_http"]["errors"], 0)
        self.assertEqual(len(f["service_http"]["distinct_backends"]), 3)
        self.assertIn("web.rk-dogfood.svc.cluster.local", f["dns"])
        self.assertEqual(set(f["mounts"]), {"probe", *rep["workloads"]["web_pods"]})
        modes = [s["mode"] for s in rep["restart_survival"]]
        self.assertEqual(modes, ["restart", "sigkill"])
        self.assertEqual(n.n_restarts, restarts0 + 1)  # SIGKILL recovered by Restart=on-failure
        self.assertNotEqual(n.main_pid, pid0)
        self.assertGreater(rep["restart_survival"][0]["objects"], 10)
        self.assertIn("per_pod_kib", rep["memory"])
        # the secret value itself is never in the report
        token = base64.b64decode(n.objs[("Secret", "rk-dogfood", "web-secret")]["data"]["token"]).decode()
        self.assertNotIn(token, json.dumps(rep))
        # repeatable: a second run reuses the namespace and passes again
        rc, rep2 = n.run_main(n.verify_argv("--skip-restart"))
        self.assertEqual(rc, 0, rep2.get("error"))
        self.assertEqual(rep2["restart_survival"], [])

    def test_verify_refuses_non_rustkube(self) -> None:
        scenario_verify_refuses_non_rustkube_version(dogfood)
        n = self.node
        n.deployed()
        n.extra_nodes = ["worker-2"]
        applies = n.applies
        rc, rep = n.run_main(n.verify_argv())
        self.assertEqual(rc, 3)
        self.assertIn("exactly one Node", rep["error"]["message"])
        self.assertEqual(n.applies, applies)

    def test_verify_requires_our_unit(self) -> None:
        n = self.node
        rc, rep = n.run_main(n.verify_argv())
        self.assertEqual(rc, 3)
        self.assertEqual(n.kubectl_calls(), [])

    def test_verify_refuses_foreign_namespace_and_system_ns(self) -> None:
        n = self.node
        n.deployed()
        n._put({"kind": "Namespace", "metadata": {"name": "rk-dogfood", "labels": {"team": "someone"}}})
        applies = n.applies
        rc, _ = n.run_main(n.verify_argv())
        self.assertEqual(rc, 3)
        self.assertEqual(n.applies, applies)
        rc, _ = n.run_main(n.verify_argv("--namespace", "kube-system"))
        self.assertEqual(rc, 3)

    def test_restart_recreating_pods_fails(self) -> None:
        n = self.node
        n.deployed()
        n.fault_recreate_pods = True
        rc, rep = n.run_main(n.verify_argv("--restart-modes", "restart"))
        self.assertEqual(rc, 1)
        self.assertIn("did not survive restart", rep["error"]["message"])

    def test_restart_losing_object_fails(self) -> None:
        n = self.node
        n.deployed()
        n.fault_drop_cm = True
        rc, rep = n.run_main(n.verify_argv("--restart-modes", "sigkill"))
        self.assertEqual(rc, 1)
        self.assertIn("missing after restart", rep["error"]["message"])

    def test_sigkill_without_systemd_restart_fails(self) -> None:
        n = self.node
        n.deployed()
        n.kill_restarts = False
        rc, rep = n.run_main(n.verify_argv("--restart-modes", "sigkill"))
        self.assertEqual(rc, 1)
        self.assertIn("not back after sigkill: unit is failed", rep["error"]["message"])

    def test_bad_options(self) -> None:
        n = self.node
        n.deployed()
        for extra, want in ((["--restart-modes", "reboot"], 2), (["--replicas", "1"], 1), (["--workload-image", "nginx:latest"], 2)):
            rc, _ = n.run_main(n.verify_argv(*extra))
            self.assertEqual(rc, want, extra)

    def test_memory_gates(self) -> None:
        n = self.node
        n.deployed()
        rc, rep = n.run_main(n.verify_argv("--skip-restart", "--enforce-memory-gates", "--cleanup"))
        self.assertEqual(rc, 0, rep.get("error"))
        self.assertEqual(rep["memory"]["per_pod_kib"], 300.0)
        rc, rep = n.run_main(n.verify_argv("--skip-restart", "--enforce-memory-gates", "--max-per-pod-kib", "100"))
        self.assertEqual(rc, 1)
        self.assertIn("per-pod RSS 300.0 KiB >= 100.0 KiB", rep["error"]["message"])
        rc, rep = n.run_main(n.verify_argv("--skip-restart", "--enforce-memory-gates"))  # workloads already present
        self.assertEqual(rc, 1)
        self.assertIn("not measurable", rep["error"]["message"])
        rc, rep = n.run_main(n.verify_argv("--skip-restart", "--enforce-memory-gates", "--max-idle-rss-mib", "1"))
        self.assertEqual(rc, 1)
        self.assertIn("idle RSS", rep["error"]["message"])

    def test_cleanup_deletes_only_our_namespace(self) -> None:
        n = self.node
        n.deployed()
        rc, rep = n.run_main(n.verify_argv("--skip-restart", "--cleanup"))
        self.assertEqual(rc, 0, rep.get("error"))
        self.assertNotIn(("Namespace", "", "rk-dogfood"), n.objs)
        self.assertIn(("Deployment", "kube-system", "coredns"), n.objs)

    def test_existing_unmanaged_coredns_is_reused(self) -> None:
        n = self.node
        n.deployed()
        for o in dogfood.coredns_manifests(dogfood.DEFAULT_COREDNS_IMAGE, "10.96.0.10", "cluster.local"):
            o["metadata"]["labels"] = {"k8s-app": "kube-dns"}
            n._apply(o)
        rc, rep = n.run_main(n.verify_argv("--skip-restart"))
        self.assertEqual(rc, 0, rep.get("error"))
        self.assertFalse(rep["coredns"]["managed"])


class StatusTests(NodeTestCase):
    def test_healthy_snapshot(self) -> None:
        n = self.node
        n.deployed()
        scenario_kubectl_always_explicit_kubeconfig(dogfood)
        rc, rep = n.run_main(["status", *n.common(), "--max-idle-rss-mib", "90"])
        self.assertEqual(rc, 0, rep.get("error"))
        self.assertTrue(rep["healthy"])
        self.assertEqual(rep["systemd"]["ActiveState"], "active")
        self.assertTrue(rep["readyz"]["ok"])
        self.assertEqual(rep["metrics"]["selected"]["apiserver_request_total"], 15.0)
        self.assertEqual(rep["nodes"][0]["name"], "rustkube-node")
        self.assertEqual(len(rep["cgroups"]["live"]), 1)
        self.assertEqual(rep["cgroups"]["stale"], [])
        self.assertGreaterEqual(rep["disk"]["wal"]["bytes"], 4096)
        self.assertEqual(rep["disk"]["wal"]["files"], 1)
        self.assertEqual(rep["memory"]["server_rss_kib"], 60000)

    def test_stale_cgroup_and_rss_gate(self) -> None:
        n = self.node
        n.deployed()
        (n.cg_parent / f"rk-managed-999-{'b' * 32}").mkdir()
        rc, rep = n.run_main(["status", *n.common(), "--max-idle-rss-mib", "10"])
        self.assertEqual(rc, 1)
        joined = " ".join(rep["problems"])
        self.assertIn("stale owned cgroups", joined)
        self.assertIn("exceeds --max-idle-rss-mib", joined)

    def test_stopped_service_with_leaked_mount(self) -> None:
        n = self.node
        n.deployed()
        n._stop()
        n.calls.clear()
        with n.mountinfo.open("a") as fh:
            fh.write(f"50 22 0:60 / {n.data_dir}/kubelet/pods/x/volumes/v rw - tmpfs tmpfs rw\n")
        rc, rep = n.run_main(["status", *n.common()])
        self.assertEqual(rc, 1)
        self.assertEqual(rep["mounts"]["leaked"], [f"{n.data_dir}/kubelet/pods/x/volumes/v"])
        self.assertTrue(any("inactive" in p for p in rep["problems"]))
        self.assertEqual([c for c in n.kubectl_calls()], [])

    def test_status_refuses_non_rustkube(self) -> None:
        n = self.node
        n.deployed()
        n.version = {"gitCommit": "abc", "compiler": "gc"}
        rc, rep = n.run_main(["status", *n.common()])
        self.assertEqual(rc, 3)


class TeardownTests(NodeTestCase):
    def test_default_keeps_data(self) -> None:
        scenario_teardown_keeps_data_without_purge(dogfood)
        n = self.node
        n.deployed()
        rc, rep = n.run_main(["teardown", *n.common()])
        self.assertEqual(rc, 0, rep.get("error"))
        self.assertTrue(rep["clean"])
        self.assertIn("kept", rep["data_dir"]["action"])
        self.assertTrue((n.data_dir / "admin.kubeconfig").is_file())
        self.assertFalse(n.cg_parent.exists())  # empty parent removed (non-recursive rmdir)
        self.assertFalse((n.cni_conf_dir / dogfood.CNI_CONF_FILE).exists())
        self.assertTrue((n.install_dir / "rustkube").is_file())  # binaries kept by default
        self.assertEqual(rep["nft_proxy_table"], "absent")

    def test_purge_data(self) -> None:
        n = self.node
        n.deployed()
        rc, rep = n.run_main(["teardown", *n.common(), "--purge-data", "--remove-binaries"])
        self.assertEqual(rc, 0, rep.get("error"))
        self.assertEqual(rep["data_dir"]["action"], "removed")
        self.assertFalse(n.data_dir.exists())
        self.assertEqual(sorted(rep["binaries"]["removed"]), sorted(dogfood.REQUIRED_BINS))
        self.assertFalse(n.install_dir.exists())

    def test_purge_keeps_mountpoint_dir(self) -> None:
        n = self.node
        n.deployed()
        with n.mountinfo.open("a") as fh:
            fh.write(f"40 22 0:50 / {n.data_dir} rw - btrfs /dev/sdb rw\n")
        rc, rep = n.run_main(["teardown", *n.common(), "--purge-data"])
        self.assertEqual(rc, 0, rep.get("error"))
        self.assertTrue(n.data_dir.is_dir())
        self.assertEqual(list(n.data_dir.iterdir()), [])

    def test_purge_refusals(self) -> None:
        scenario_purge_refused_when_unclean(dogfood)
        scenario_purge_refusals_mounts(dogfood)
        n = self.node
        n.deployed()
        with n.mountinfo.open("a") as fh:
            fh.write(f"50 22 0:60 / {n.data_dir}/kubelet/pods/x/volumes/v rw - tmpfs tmpfs rw\n")
        rc, rep = n.run_main(["teardown", *n.common(), "--purge-data"])
        self.assertEqual(rc, 3)
        self.assertTrue((n.data_dir / "store").is_dir())

    def test_purge_refuses_non_rustkube_dir(self) -> None:
        n = self.node
        n.data_dir.mkdir(parents=True)
        (n.data_dir / "family-photos.jpg").write_bytes(b"x")
        rc, rep = n.run_main(["teardown", *n.common(), "--purge-data"])
        self.assertEqual(rc, 3)
        self.assertIn("no RustKube markers", rep["error"]["message"])
        self.assertTrue((n.data_dir / "family-photos.jpg").is_file())

    def test_remove_binaries_skips_modified(self) -> None:
        n = self.node
        n.deployed()
        (n.install_dir / "rustkube-rt").write_bytes(b"locally patched")
        rc, rep = n.run_main(["teardown", *n.common(), "--remove-binaries"])
        self.assertEqual(rc, 0, rep.get("error"))
        self.assertEqual(rep["binaries"]["kept_modified_or_missing"], ["rustkube-rt"])
        self.assertEqual((n.install_dir / "rustkube-rt").read_bytes(), b"locally patched")

    def test_leftover_nft_table_fails(self) -> None:
        n = self.node
        n.deployed()
        n.nft_present = True
        rc, rep = n.run_main(["teardown", *n.common()])
        self.assertEqual(rc, 1)
        self.assertIn("rustkube_proxy", rep["error"]["message"])

    def test_teardown_without_unit(self) -> None:
        n = self.node
        rc, rep = n.run_main(["teardown", *n.common()])
        self.assertEqual(rc, 0, rep.get("error"))
        self.assertEqual(rep["unit"], "absent")


# ===========================================================================
# Remote orchestration
# ===========================================================================


class FakeSsh:
    def __init__(self, stage: str, remote_report: dict[str, Any], rc: int = 0) -> None:
        self.stage = stage
        self.remote_report = remote_report
        self.rc = rc
        self.calls: list[list[str]] = []

    def run(self, argv: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(argv)
        if argv[0] == "scp":
            return cp(argv)
        cmd = argv[-1]
        if "mktemp" in cmd:
            return cp(argv, 0, self.stage + "\n")
        if "dogfood.py" in cmd and "sudo -n python3" in cmd:
            return cp(argv, self.rc, json.dumps(self.remote_report), "remote log\n")
        return cp(argv)


class RemoteTests(NodeTestCase):
    def test_forward_and_stage(self) -> None:
        n = self.node
        ssh = FakeSsh("/tmp/rk-dogfood-stage/rk-dogfood-stage-AbC123", {"command": "deploy", "ok": True})
        argv = [a if a != "--node-local" else "--ssh-host" for a in n.deploy_argv("--insecure-registry", "reg.local:5000")]
        argv.insert(argv.index("--ssh-host") + 1, "test-node")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = dogfood.main(argv, runner=ssh)
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.getvalue())["remote_rc"], 0)
        stage_cmd = ssh.calls[0]
        self.assertEqual(stage_cmd[:6], ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "--"])
        self.assertIn("umask 077", stage_cmd[-1])
        self.assertIn("mktemp -d", stage_cmd[-1])
        self.assertEqual(ssh.calls[1][0], "scp")
        self.assertTrue(ssh.calls[1][-1].endswith("rk-dogfood-stage-AbC123/"))
        self.assertTrue(ssh.calls[2][-1].endswith("rk-dogfood-stage-AbC123/bin/"))
        remote = ssh.calls[3][-1]
        self.assertTrue(remote.startswith("sudo -n python3 /tmp/rk-dogfood-stage/rk-dogfood-stage-AbC123/dogfood.py deploy --node-local "))
        self.assertIn("--bin-dir=/tmp/rk-dogfood-stage/rk-dogfood-stage-AbC123/bin", remote)
        self.assertIn("--insecure-registry=reg.local:5000", remote)
        self.assertIn("--write-cni-config", remote)
        self.assertNotIn("--ssh-host", remote)
        self.assertNotIn("test-node", remote)
        self.assertEqual(ssh.calls[-1][-1], "sudo -n rm -rf -- /tmp/rk-dogfood-stage/rk-dogfood-stage-AbC123")

    def test_pin_file_is_staged_not_forwarded(self) -> None:
        n = self.node
        pin = n.root / "SHA256SUMS"
        pin.write_text("".join(f"{dogfood.sha256_file(n.bin_dir / b)}  {b}\n" for b in dogfood.REQUIRED_BINS))
        ssh = FakeSsh("/tmp/rk-dogfood-stage/rk-dogfood-stage-P1", {"command": "deploy", "ok": True})
        argv = ["deploy", "--ssh-host", "test-node", "--bin-dir", str(n.bin_dir), "--pin-file", str(pin)]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = dogfood.main(argv, runner=ssh)
        self.assertEqual(rc, 0)
        self.assertIn(str(pin), ssh.calls[2])
        remote = next(c[-1] for c in ssh.calls if "python3" in c[-1])
        self.assertIn("--pin-file=/tmp/rk-dogfood-stage/rk-dogfood-stage-P1/bin/SHA256SUMS", remote)
        self.assertNotIn(str(n.root), remote)
        # a mismatching local pin fails before anything is copied
        pin.write_text("".join(f"{'0' * 64}  {b}\n" for b in dogfood.REQUIRED_BINS))
        ssh2 = FakeSsh("/tmp/rk-dogfood-stage/rk-dogfood-stage-P2", {})
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = dogfood.main(argv, runner=ssh2)
        self.assertEqual(rc, 3)
        self.assertEqual(ssh2.calls, [])

    def test_remote_failure_propagates(self) -> None:
        ssh = FakeSsh("/tmp/rk-dogfood-stage/rk-dogfood-stage-x", {"command": "status", "ok": False}, rc=1)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = dogfood.main(["status", "--ssh-host", "test-node"], runner=ssh)
        self.assertEqual(rc, 1)
        self.assertIn("rm -rf", ssh.calls[-1][-1])
        self.assertEqual(sum(1 for c in ssh.calls if c[0] == "scp"), 1)  # no binaries for status

    def test_unexpected_stage_dir_refused(self) -> None:
        for bad in ("/etc", "/tmp/rk-dogfood-stage/../../etc", "/tmp/rk-dogfood-stage/other-x", "/tmp/rk-dogfood-stage/rk-dogfood-stage-a/b"):
            ssh = FakeSsh(bad, {})
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = dogfood.main(["status", "--ssh-host", "test-node"], runner=ssh)
            self.assertEqual(rc, 3, bad)
            self.assertFalse(any("python3" in c[-1] for c in ssh.calls), bad)

    def test_ssh_injection_no_calls(self) -> None:
        ssh = FakeSsh("/x", {})
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = dogfood.main(["status", "--ssh-host", "-oProxyCommand=sh"], runner=ssh)
        self.assertEqual(rc, 2)
        self.assertEqual(ssh.calls, [])


# ===========================================================================
# Repository hygiene, CLI, optimize mode
# ===========================================================================


class HygieneTests(unittest.TestCase):
    FILES = ("dogfood.py", "run.sh", "test_unit.py")

    def test_no_assert_statements_in_harness(self) -> None:
        tree = ast.parse(DOGFOOD_PATH.read_text(encoding="utf-8"))
        asserts = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
        self.assertEqual(asserts, [], "guards must raise explicitly (assert is elided by PYTHONOPTIMIZE)")

    def test_no_secrets_hosts_or_user_paths(self) -> None:
        patterns = [
            re.compile(r"/home/[a-z]"), re.compile(r"/Users/"), re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"),
            re.compile(r"ssh-(rsa|ed25519) AAAA"), re.compile(r"\b192\.168\.\d+\.\d+"), re.compile(r"\b172\.(1[6-9]|2\d|3[01])\.\d+\.\d+"),
            re.compile(r"mini-pc"), re.compile(r"@gmail\.com"), re.compile(r"rk-corpus"),
        ]
        for name in self.FILES:
            text = (HERE / name).read_text(encoding="utf-8")
            if name == "test_unit.py":
                text = text.split("class HygieneTests", 1)[0]
            for pat in patterns:
                self.assertIsNone(pat.search(text), f"{name}: {pat.pattern}")

    def test_no_markdown_in_tool_dir(self) -> None:
        self.assertEqual(sorted(p.name for p in HERE.glob("*.md")), [])

    def test_run_sh(self) -> None:
        sh = HERE / "run.sh"
        self.assertTrue(os.access(sh, os.X_OK))
        text = sh.read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", text)
        self.assertIn('exec python3 "$script_dir/dogfood.py" "$@"', text)

    def test_help_exits_zero(self) -> None:
        for argv in (["--help"], ["deploy", "--help"], ["verify", "--help"], ["status", "--help"], ["teardown", "--help"]):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(dogfood.main(argv), 0, argv)
            self.assertIn("usage:", out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()) as out:
            dogfood.main(["teardown", "--help"])
        self.assertIn("--purge-data", out.getvalue())

    def test_guards_hold_under_python_optimize(self) -> None:
        code = (
            "import sys; sys.path.insert(0, %r); import dogfood\n"
            "assert False, 'asserts are elided'\n"
            "try:\n    dogfood.validate_namespace('kube-system')\nexcept dogfood.RefusedError:\n    sys.exit(42)\nsys.exit(0)\n"
        ) % str(HERE)
        p = subprocess.run([sys.executable, "-c", code], env=dict(os.environ, PYTHONOPTIMIZE="1"), capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 42, p.stderr)
        if sys.flags.optimize:
            self.assertGreaterEqual(sys.flags.optimize, 1)  # this suite itself is running optimized


# ===========================================================================
# Mutation checks: revert each GUARD and prove its scenario check fails
# ===========================================================================

MUTATIONS: dict[str, tuple[str, Callable[[types.ModuleType], None]]] = {
    "purge-flag": ("if False:", scenario_teardown_keeps_data_without_purge),
    "purge-unclean": ("pass", scenario_purge_refused_when_unclean),
    "purge-mounts": ("if False:", scenario_purge_refusals_mounts),
    "purge-protected": ("if False:", scenario_protected_paths),
    "unit-marker": ("return True", scenario_foreign_unit_untouched),
    "identity-version": ("return True", scenario_verify_refuses_non_rustkube_version),
    "verify-identity": ('rep["identity"] = {}', scenario_verify_refuses_non_rustkube_version),
    "kubeconfig-flag": ("return [self.kubectl, \"--request-timeout=20s\", *args]", scenario_kubectl_always_explicit_kubeconfig),
    "kubeconfig-env": ("env = dict(os.environ)", scenario_kubectl_always_explicit_kubeconfig),
    "snapshot-uid": ("if False:", scenario_snapshot_uid_change_detected),
    "reserved-namespace": ("if False:", scenario_reserved_namespace),
    "ssh-dash": ("if False:", scenario_ssh_dash),
    "coexist": ("pass", scenario_coexist_refused),
    "unit-restart": ("pass", scenario_unit_requires_restart),
}


def load_mutant(tag: str, replacement: str) -> types.ModuleType:
    src = DOGFOOD_PATH.read_text(encoding="utf-8")
    lines = src.splitlines(keepends=True)
    hits = [i for i, line in enumerate(lines) if line.rstrip().endswith(f"# GUARD:{tag}")]
    if len(hits) != 1:
        raise AssertionError(f"GUARD:{tag} must tag exactly one line (found {len(hits)})")
    i = hits[0]
    indent = lines[i][: len(lines[i]) - len(lines[i].lstrip())]
    if tag == "unit-restart":  # dict entry: drop it
        lines[i] = f"{indent}# mutated  # GUARD:{tag}\n"
    else:
        lines[i] = f"{indent}{replacement}  # GUARD:{tag}\n"
    name = f"dogfood_mutant_{tag.replace('-', '_')}"
    mod = types.ModuleType(name)
    mod.__file__ = str(DOGFOOD_PATH)
    sys.modules[name] = mod
    try:
        exec(compile("".join(lines), f"<mutant {tag}>", "exec"), mod.__dict__)  # noqa: S102
    except Exception:
        del sys.modules[name]
        raise
    return mod


class MutationTests(unittest.TestCase):
    def test_every_guard_is_tagged_once(self) -> None:
        src = DOGFOOD_PATH.read_text(encoding="utf-8")
        tags = re.findall(r"# GUARD:([a-z-]+)\s*$", src, flags=re.M)
        self.assertEqual(sorted(tags), sorted(set(tags)))
        self.assertEqual(sorted(set(tags)), sorted(MUTATIONS))

    def test_original_passes_every_scenario(self) -> None:
        for tag, (_, scenario) in MUTATIONS.items():
            with self.subTest(tag=tag):
                scenario(dogfood)

    def test_each_mutant_is_killed(self) -> None:
        survivors = []
        for tag, (replacement, scenario) in MUTATIONS.items():
            with self.subTest(tag=tag):
                mutant = load_mutant(tag, replacement)
                try:
                    scenario(mutant)
                except AssertionError:
                    sys.stderr.write(f"  mutant {tag:<20} KILLED\n")
                    continue
                finally:
                    sys.modules.pop(mutant.__name__, None)
                survivors.append(tag)
                sys.stderr.write(f"  mutant {tag:<20} SURVIVED\n")
        self.assertEqual(survivors, [], f"guards whose removal no test detects: {survivors}")


if __name__ == "__main__":
    unittest.main()
