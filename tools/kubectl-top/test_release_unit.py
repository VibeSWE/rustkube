#!/usr/bin/env python3
"""Unit tests of the pure helpers of `test_release_server.py` (no server, no
kubectl). They use `unittest` assertions only, so they pass identically under
`python3`, `python3 -O` and `python3 -OO`:

    python3 -m unittest -v tools/kubectl-top/test_release_unit.py
"""

from __future__ import annotations

import contextlib
import io
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_release_server as rs  # noqa: E402

NODE_METRICS_RS = rs.REPO_ROOT / "crates" / "rustkube-server-single" / "src" / "node_metrics.rs"


class Quantities(unittest.TestCase):
    def test_parse_quantity_nano(self) -> None:
        cases = {
            "250m": 250 * 10**6,
            "1": 10**9,
            "1.5": 15 * 10**8,
            "64Mi": 64 * 2**20 * 10**9,
            "1Gi": 2**30 * 10**9,
            "250000000n": 250 * 10**6,
            "2k": 2000 * 10**9,
            "0": 0,
        }
        for q, want in cases.items():
            self.assertEqual(rs.parse_quantity_nano(q), want, q)
        for bad in ("", "abc", "1Zi", "-1", "1.5.5"):
            with self.assertRaises(rs.CheckFailed, msg=bad):
                rs.parse_quantity_nano(bad)

    def test_milli_rounds_up_and_defaults(self) -> None:
        self.assertEqual(rs.milli("250m", 7), 250)
        self.assertEqual(rs.milli("1500000n", 7), 2)
        self.assertEqual(rs.milli(None, 7), 7)
        self.assertEqual(rs.bytes_of("16Mi", 0), 16 * rs.MI)
        self.assertEqual(rs.bytes_of(None, 5), 5)
        with self.assertRaises(rs.CheckFailed):
            rs.bytes_of("1m", 0)

    def test_container_usage_defaults(self) -> None:
        self.assertEqual(rs.container_usage(None, None), (rs.FAKE_DEFAULT_CPU_M, rs.FAKE_DEFAULT_MEMORY))
        self.assertEqual(rs.container_usage("0", "0"), (rs.FAKE_DEFAULT_CPU_M, rs.FAKE_DEFAULT_MEMORY))
        self.assertEqual(rs.container_usage("500m", "32Mi"), (500, 32 * rs.MI))

    def test_fake_defaults_match_the_server(self) -> None:
        src = NODE_METRICS_RS.read_text()
        cpu = re.search(r"pub const FAKE_DEFAULT_CPU_MILLI: u64 = (\d+);", src)
        mem = re.search(r"pub const FAKE_DEFAULT_MEMORY_BYTES: u64 = 1 << (\d+);", src)
        self.assertIsNotNone(cpu)
        self.assertIsNotNone(mem)
        self.assertEqual(int(cpu.group(1)), rs.FAKE_DEFAULT_CPU_M)
        self.assertEqual(1 << int(mem.group(1)), rs.FAKE_DEFAULT_MEMORY)


class Expectations(unittest.TestCase):
    def test_pod_usage_sums_containers(self) -> None:
        self.assertEqual(rs.pod_usage((rs.NS_A, "web-0")), (260, 80 * rs.MI))
        self.assertEqual(rs.pod_usage((rs.NS_B, "batch-0")), (1, 1 * rs.MI))

    def test_cells(self) -> None:
        self.assertEqual(rs.cpu_cell(5), "5m")
        self.assertEqual(rs.mem_cell(80 * rs.MI), "80Mi")
        self.assertEqual(rs.mem_cell(80 * rs.MI + rs.MI - 1), "80Mi")

    def test_sort_orders_differ(self) -> None:
        keys = rs.pods_where(rs.NS_A)
        by_name = rs.sort_pods(keys, None)
        by_cpu = rs.sort_pods(keys, "cpu")
        by_mem = rs.sort_pods(keys, "memory")
        self.assertEqual([k[1] for k in by_name], ["db-0", "web-0", "web-1"])
        self.assertEqual([k[1] for k in by_cpu], ["web-1", "db-0", "web-0"])
        self.assertEqual([k[1] for k in by_mem], ["web-1", "web-0", "db-0"])
        self.assertNotEqual(by_cpu, by_mem)
        self.assertNotEqual(by_cpu, by_name)
        self.assertNotEqual(by_mem, by_name)

    def test_selectors(self) -> None:
        self.assertEqual(sorted(rs.pods_where(rs.NS_A, {"app": "web"})), [(rs.NS_A, "web-0"), (rs.NS_A, "web-1")])
        self.assertEqual(
            sorted(rs.pods_where(values={"app": {"db", "batch"}})), [(rs.NS_A, "db-0"), (rs.NS_B, "batch-0")]
        )
        self.assertEqual(rs.pods_where("nope"), [])

    def test_rows(self) -> None:
        self.assertEqual(
            rs.expected_pod_rows([(rs.NS_A, "web-1")], all_ns=True), [[rs.NS_A, "web-1", "700m", "200Mi"]]
        )
        self.assertEqual(
            rs.expected_container_rows([(rs.NS_A, "web-0")]),
            [["web-0", "app", "250m", "64Mi"], ["web-0", "sidecar", "10m", "16Mi"]],
        )

    def test_pod_doc_omits_unset_requests(self) -> None:
        doc = rs.pod_doc(rs.NS_B, "batch-0", rs.PODS[(rs.NS_B, "batch-0")])
        self.assertNotIn("resources", doc["spec"]["containers"][0])
        doc = rs.pod_doc(rs.NS_A, "web-0", rs.PODS[(rs.NS_A, "web-0")])
        self.assertEqual(doc["spec"]["containers"][0]["resources"], {"requests": {"cpu": "250m", "memory": "64Mi"}})

    def test_rbac_docs_bind_the_right_subjects(self) -> None:
        docs = rs.rbac_docs()
        kinds = [d["kind"] for d in docs]
        self.assertEqual(kinds.count("ServiceAccount"), 3)
        crb = next(d for d in docs if d["kind"] == "ClusterRoleBinding")
        self.assertEqual(crb["subjects"][0]["name"], rs.CLUSTER_READER)
        rb = next(d for d in docs if d["kind"] == "RoleBinding")
        self.assertEqual((rb["metadata"]["namespace"], rb["subjects"][0]["name"]), (rs.NS_A, rs.NS_READER))
        self.assertFalse(any(rs.NOBODY == s.get("name") for d in docs for s in d.get("subjects", [])))


class Parsing(unittest.TestCase):
    def test_table_and_columns(self) -> None:
        out = "NAME          CPU(cores)   CPU(%)   MEMORY(bytes)   MEMORY(%)\nrk-top-node   37m          1%       812Mi           10%\n"
        header, rows = rs.table(out)
        self.assertEqual(rows, [["rk-top-node", "37m", "1%", "812Mi", "10%"]])
        self.assertEqual(rs.column(header, "CPU(%)", "CPU%"), 2)
        self.assertEqual(rs.column(["CPU%"], "CPU(%)", "CPU%"), 0)
        with self.assertRaises(rs.CheckFailed):
            rs.column(header, "NOPE")
        with self.assertRaises(rs.CheckFailed):
            rs.table("")
        self.assertEqual(rs.table("a b\n\nc d\n", headers=False), ([], [["a", "b"], ["c", "d"]]))

    def test_api_resources_verbs(self) -> None:
        old = "pods metrics.k8s.io/v1beta1 true PodMetrics [get list]".split()
        self.assertEqual(rs.api_resources_verbs(old, "PodMetrics"), ["get", "list"])
        new = "nodes metrics.k8s.io/v1beta1 false NodeMetrics list,get".split()
        self.assertEqual(rs.api_resources_verbs(new, "NodeMetrics"), ["get", "list"])
        for bad in (["pods", "get,list"], ["pods", "PodMetrics"], ["pods", "PodMetrics", "get,LIST!"]):
            with self.assertRaises(rs.CheckFailed, msg=bad):
                rs.api_resources_verbs(bad, "PodMetrics")

    def test_forbidden_status(self) -> None:
        self.assertEqual(rs.forbidden_status('{"kind":"Status","code":403}')["code"], 403)
        self.assertEqual(rs.forbidden_status("<html>"), {})
        self.assertEqual(rs.forbidden_status("[1]"), {})

    def test_mem_total(self) -> None:
        self.assertEqual(rs.mem_total_bytes("MemFree: 1 kB\nMemTotal:  2048 kB\n"), 2048 * 1024)
        self.assertIsNone(rs.mem_total_bytes("MemFree: 1 kB\n"))


class HostCgroup(unittest.TestCase):
    def test_root_with_memory_current(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "memory.current").write_text("1000\n")
            (root / "memory.stat").write_text("anon 10\nfile 20\ninactive_file 300\n")
            self.assertEqual(rs.host_cgroup_working_set(root), 700)

    def test_root_memory_stat_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "memory.stat").write_text("anon 500\nfile 300\ninactive_file 100\n")
            self.assertEqual(rs.host_cgroup_working_set(root), 700)

    def test_unreadable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(rs.host_cgroup_working_set(Path(td)))


class AlwaysOnChecks(unittest.TestCase):
    def test_expect_raises_under_any_optimization_level(self) -> None:
        with self.assertRaises(rs.CheckFailed):
            rs.expect(False, "boom")
        rs.expect(True)

    def test_gate_check_counts_failures(self) -> None:
        class K:
            slot = "1.37"

        gate = rs.Gate.__new__(rs.Gate)
        gate.k = K()
        gate.passed = gate.failed = 0
        gate.failures = []

        def bad() -> str:
            rs.expect(False, "nope")
            return "unreachable"

        with contextlib.redirect_stdout(io.StringIO()):
            gate.check("ok", lambda: "fine")
            gate.check("bad", bad)
        self.assertEqual((gate.passed, gate.failed), (1, 1))
        self.assertIn("nope", gate.failures[0])


if __name__ == "__main__":
    unittest.main()
