#!/usr/bin/env python3
"""Offline unit tests of `test_kubelet_stats_summary.py`'s pure helpers (no
root, no binaries, no network). Every check is a `unittest` assertion
method, so the suite behaves the same under `python3 -O` / `-OO`:

    python3 -m unittest discover -s tools/kubelet-stats-summary -p 'test_unit.py' -v
"""

from __future__ import annotations

import copy
import ipaddress
import io
import sys
import types
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_kubelet_stats_summary as g  # noqa: E402

T = "2026-12-07T10:00:00Z"
NODE = g.NODE


def fs(used: int = 10) -> dict:
    return {"time": T, "availableBytes": 100, "capacityBytes": 200, "usedBytes": used,
            "inodesFree": 5, "inodes": 9, "inodesUsed": 4}


def cpu() -> dict:
    return {"time": T, "usageNanoCores": 250_000_000, "usageCoreNanoSeconds": 9_000_000_000}


def mem(available: bool = True) -> dict:
    m = {"time": T, "usageBytes": 8000, "workingSetBytes": 7000, "rssBytes": 3000,
         "pageFaults": 77, "majorPageFaults": 7}
    if available:
        m["availableBytes"] = 9384
    return m


def net() -> dict:
    iface = {"name": "eth0", "rxBytes": 5000, "rxErrors": 1, "txBytes": 7000, "txErrors": 2}
    return {"time": T, **iface, "interfaces": [iface]}


def container(name: str) -> dict:
    return {"name": name, "startTime": T, "cpu": cpu(), "memory": mem(False),
            "rootfs": {k: v for k, v in fs().items() if k not in ("usedBytes", "inodesUsed")},
            "logs": fs(4096)}


def good_doc() -> dict:
    """A Summary exactly as `rk_kubelet_streaming::summary::encode_summary`
    writes it for the gate's workloads."""
    return {
        "node": {
            "nodeName": NODE, "startTime": T, "cpu": cpu(), "memory": mem(), "network": net(),
            "fs": fs(), "runtime": {"imageFs": fs()},
            "rlimit": {"time": T, "maxpid": 4194304, "curproc": 456},
        },
        "pods": [
            {"podRef": {"name": "burn-0", "namespace": g.NS, "uid": "u-burn"}, "startTime": T,
             "containers": [container("burner")], "cpu": cpu(), "memory": mem(False), "network": net(),
             "ephemeral-storage": fs(0), "process_stats": {"process_count": 3}},
            {"podRef": {"name": "web-0", "namespace": g.NS, "uid": "u-web"}, "startTime": T,
             "containers": [container("app"), container("shipper")], "cpu": cpu(), "memory": mem(False),
             "network": net(), "volume": [{**fs(3 << 20), "name": "scratch"}],
             "ephemeral-storage": fs(4 << 20)},
        ],
    }


EXPECTED = {
    (g.NS, "burn-0"): {"uid": "u-burn", "containers": {"burner"}},
    (g.NS, "web-0"): {"uid": "u-web", "containers": {"app", "shipper"}},
}


def problems(doc: dict, rates: bool = True) -> list[str]:
    return g.summary_problems(doc, NODE, EXPECTED, rates=rates, volumes=g.VOLUMES)


class PathAndTime(unittest.TestCase):
    def test_get_path(self) -> None:
        doc = {"a": {"b": {"c": 1}}, "ephemeral-storage": {"usedBytes": 2}}
        self.assertEqual(g.get_path(doc, "a.b.c"), 1)
        self.assertEqual(g.get_path(doc, "ephemeral-storage.usedBytes"), 2)
        self.assertIsNone(g.get_path(doc, "a.x.c"))
        self.assertIsNone(g.get_path({"a": 1}, "a.b"))

    def test_parse_time_is_metav1_rfc3339_seconds(self) -> None:
        self.assertEqual(g.parse_time("1970-01-01T00:00:00Z"), 0)
        self.assertEqual(g.parse_time("2023-11-14T22:13:20Z"), 1_700_000_000)
        for bad in (None, "", "2023-11-14T22:13:20.5Z", "2023-11-14T22:13:20+00:00", 1700000000):
            self.assertIsNone(g.parse_time(bad), bad)


class SchemaChecks(unittest.TestCase):
    def test_good_document_passes(self) -> None:
        self.assertEqual(problems(good_doc()), [])

    def test_otel_field_lists_use_upstream_spelling(self) -> None:
        pod = " ".join(g.OTEL_POD_FIELDS)
        self.assertIn("ephemeral-storage.usedBytes", pod)
        self.assertNotIn("ephemeralStorage", pod)
        for f in ("cpu.usageNanoCores", "memory.workingSetBytes", "network.rxBytes", "fs.capacityBytes"):
            self.assertIn(f, g.OTEL_NODE_FIELDS)
        for f in ("rootfs.capacityBytes", "logs.usedBytes", "memory.majorPageFaults"):
            self.assertIn(f, g.OTEL_CONTAINER_FIELDS)

    def test_every_missing_otel_field_is_reported(self) -> None:
        for path in g.OTEL_NODE_FIELDS:
            doc = good_doc()
            *parents, leaf = path.split(".")
            target = doc["node"]
            for p in parents:
                target = target[p]
            del target[leaf]
            self.assertTrue(problems(doc), f"node.{path} removal went unnoticed")
        for path in g.OTEL_CONTAINER_FIELDS:
            doc = good_doc()
            *parents, leaf = path.split(".")
            target = doc["pods"][1]["containers"][0]
            for p in parents:
                target = target[p]
            del target[leaf]
            self.assertTrue(problems(doc), f"container {path} removal went unnoticed")

    def test_first_read_needs_no_rate(self) -> None:
        doc = good_doc()
        del doc["node"]["cpu"]["usageNanoCores"]
        self.assertTrue(problems(doc, rates=True))
        self.assertEqual(problems(doc, rates=False), [])

    def test_types_and_identity(self) -> None:
        doc = good_doc()
        doc["node"]["memory"]["usageBytes"] = True
        self.assertTrue(any("usageBytes" in p for p in problems(doc)))
        doc = good_doc()
        doc["node"]["cpu"]["time"] = "yesterday"
        self.assertTrue(any("RFC 3339" in p for p in problems(doc)))
        doc = good_doc()
        doc["node"]["nodeName"] = "other"
        self.assertTrue(any("nodeName" in p for p in problems(doc)))
        doc = good_doc()
        doc["pods"][0]["podRef"]["uid"] = "u-other"
        self.assertTrue(any("podRef.uid" in p for p in problems(doc)))
        doc = good_doc()
        doc["pods"][1]["containers"].pop()
        self.assertTrue(any("containers" in p for p in problems(doc)))
        doc = good_doc()
        doc["pods"].pop()
        self.assertTrue(any("missing from pods" in p for p in problems(doc)))
        doc = good_doc()
        doc["pods"][1]["volume"] = []
        self.assertTrue(any("volume 'scratch'" in p for p in problems(doc)))
        doc = good_doc()
        doc["pods"][0]["ephemeralStorage"] = doc["pods"][0].pop("ephemeral-storage")
        self.assertTrue(any("ephemeralStorage" in p for p in problems(doc)))
        self.assertTrue(g.summary_problems([], NODE, EXPECTED, rates=False))
        self.assertTrue(g.summary_problems({"node": {}}, NODE, EXPECTED, rates=False))

    def test_cpu_and_memory_only(self) -> None:
        doc = good_doc()
        self.assertTrue(g.cpu_mem_only_problems(doc))
        slim = {
            "node": {k: v for k, v in doc["node"].items() if k in g.CPU_MEM_NODE_KEYS},
            "pods": [{**{k: v for k, v in p.items() if k in g.CPU_MEM_POD_KEYS},
                      "containers": [{k: v for k, v in c.items() if k in g.CPU_MEM_CONTAINER_KEYS}
                                     for c in p["containers"]]} for p in doc["pods"]],
        }
        self.assertEqual(g.cpu_mem_only_problems(slim), [])
        leaky = copy.deepcopy(slim)
        leaky["pods"][0]["containers"][0]["logs"] = fs()
        self.assertTrue(g.cpu_mem_only_problems(leaky))
        no_mem = copy.deepcopy(slim)
        del no_mem["node"]["memory"]
        self.assertTrue(g.cpu_mem_only_problems(no_mem))


class NumbersAndAuthz(unittest.TestCase):
    def test_sandwich_and_tolerance(self) -> None:
        self.assertTrue(g.sandwiched(10, 10, 20))
        self.assertTrue(g.sandwiched(10, 20, 20))
        self.assertFalse(g.sandwiched(10, 21, 20))
        self.assertFalse(g.sandwiched(10, 15.0, 20))
        self.assertTrue(g.close_bytes(100 * g.MI, 110 * g.MI))
        self.assertFalse(g.close_bytes(100 * g.MI, 130 * g.MI))
        self.assertTrue(g.close_bytes(1 * g.MI, 5 * g.MI), "absolute slack for small sets")
        self.assertFalse(g.close_bytes(None, 1))

    def test_can_i(self) -> None:
        self.assertIs(g.can_i_allowed("yes\n"), True)
        self.assertIs(g.can_i_allowed("no\n"), False)
        self.assertIs(g.can_i_allowed("Warning: x\nno\n"), False)
        self.assertIsNone(g.can_i_allowed(""))
        self.assertIsNone(g.can_i_allowed("maybe"))

    def test_can_i_asks_for_the_stats_subresource_of_the_node(self) -> None:
        argv = g.can_i_args("system:serviceaccount:x:y", ["g1", "g2"])
        self.assertEqual(argv[:4], ["auth", "can-i", "get", f"nodes/{NODE}"])
        self.assertIn("--subresource=stats", argv)
        self.assertIn("--all-namespaces", argv)
        self.assertNotIn("nodes/stats", argv, "nodes/stats would name a Node called 'stats'")
        self.assertIn("--as=system:serviceaccount:x:y", argv)
        self.assertEqual([a for a in argv if a.startswith("--as-group=")], ["--as-group=g1", "--as-group=g2"])
        self.assertEqual(g.can_i_args("u", [], "create")[2], "create")

    def test_sar_targets_nodes_stats_on_the_node(self) -> None:
        d = g.sar_doc(g.sa_user(g.SA_OTEL), g.SA_GROUPS)
        ra = d["spec"]["resourceAttributes"]
        self.assertEqual((ra["verb"], ra["resource"], ra["subresource"], ra["name"]),
                         ("get", "nodes", "stats", NODE))
        self.assertEqual(d["spec"]["user"], f"system:serviceaccount:{g.NS}:{g.SA_OTEL}")
        self.assertIn("system:authenticated", d["spec"]["groups"])

    def test_rbac_grants(self) -> None:
        docs = g.rbac_docs()
        sas = {d["metadata"]["name"] for d in docs if d["kind"] == "ServiceAccount"}
        self.assertEqual(sas, {g.SA_NOBODY, g.SA_METRICS, g.SA_OTEL})
        roles = {d["metadata"]["name"]: d["rules"] for d in docs if d["kind"] == "ClusterRole"}
        self.assertEqual(roles[f"rk-{g.SA_OTEL}"],
                         [{"apiGroups": [""], "resources": ["nodes/stats"], "verbs": ["get"]}])
        self.assertEqual(roles[f"rk-{g.SA_METRICS}"][0]["resources"], ["nodes/metrics", "nodes/proxy"])
        self.assertNotIn(f"rk-{g.SA_NOBODY}", roles)
        bindings = [d for d in docs if d["kind"] == "ClusterRoleBinding"]
        for b in bindings:
            self.assertEqual(b["roleRef"]["name"], b["metadata"]["name"])
            self.assertEqual(b["subjects"][0]["namespace"], g.NS)


class Workloads(unittest.TestCase):
    def test_workload_docs(self) -> None:
        docs = {d["metadata"]["name"]: d for d in g.workload_docs("reg/img:v1", "run1")}
        self.assertEqual(set(docs), {"burn-0", "web-0"})
        burner = docs["burn-0"]["spec"]["containers"][0]
        self.assertEqual(burner["resources"]["limits"], {"cpu": "250m"})
        self.assertEqual(burner["command"][-1], g.top.marker_of(g.NS, "burn-0", "burner", "run1"))
        web = docs["web-0"]["spec"]
        self.assertEqual(web["initContainers"][0]["restartPolicy"], "Always")
        self.assertEqual(web["volumes"], [{"name": "scratch", "emptyDir": {}}])
        app = web["containers"][0]
        self.assertEqual(app["volumeMounts"], [{"name": "scratch", "mountPath": "/scratch"}])
        self.assertIn("of=/scratch/blob", app["command"][3])
        for d in docs.values():
            self.assertFalse(d["spec"]["automountServiceAccountToken"])
        self.assertEqual(set(g.EXPECTED), {(g.NS, n) for n in docs})

    def test_server_cmd_drops_metrics_api_and_names_the_node(self) -> None:
        node = types.SimpleNamespace(run_dir=Path("/run/rustkube"), rt_cgroup_parent=Path("/sys/fs/cgroup/x"),
                                     cni_conf=Path("/w/cni"), registry_addr="127.0.0.1:5000")
        cmd = g.server_cmd(Path("/bin-dir"), Path("/w"), node, Path("/cni"), 6443, 9090)
        self.assertNotIn("--enable-metrics-api", cmd)
        self.assertEqual(cmd[-1], "--no-metrics-api")
        self.assertEqual(cmd[cmd.index("--node-name") + 1], NODE)
        self.assertIn("--spawn-runtime", cmd)
        self.assertNotIn("--fake-runtime", cmd)
        self.assertEqual(cmd[0], "/bin-dir/rustkube-server-single")
        # The kubelet binds the non-loopback dummy address: the node proxy
        # refuses loopback node IPs (the production guard stays on).
        self.assertEqual(cmd.count("--node-ip"), 1)
        ip = cmd[cmd.index("--node-ip") + 1]
        self.assertEqual(ip, g.top.EXT_IP)
        self.assertFalse(ipaddress.ip_address(ip).is_loopback)


class Main(unittest.TestCase):
    def test_not_runnable_is_77_never_green(self) -> None:
        err = io.StringIO()
        with mock.patch.object(g.top, "preflight", return_value="needs root"), redirect_stderr(err):
            self.assertEqual(g.main(["--bin-dir", "/nonexistent"]), g.EXIT_SKIP)
        self.assertIn("NOT a pass", err.getvalue())

    def test_unknown_kubectl_slot_is_usage_error(self) -> None:
        err = io.StringIO()
        versions = {"kubectl": {"1.37": {"version": "v1.37.3"}}}
        with mock.patch.object(g.top, "preflight", return_value=None), \
                mock.patch.object(g.skew_install, "load_versions", return_value=versions), \
                redirect_stderr(err):
            self.assertEqual(g.main(["--bin-dir", "/x", "--kubectl", "9.99"]), 2)


if __name__ == "__main__":
    unittest.main()
