#!/usr/bin/env python3
"""Offline unit tests for the `three-node-ha` release gate harness
(`test_three_node_ha.py`): argv construction, Lease timing validation,
bootstrap kubeconfig rendering, rolling order, availability / split-brain /
integrity verdicts and the op-log windows.

Run (also under `python3 -O`; the harness never relies on `assert`):
    python3 -m unittest -v tools/three-node-ha/test_unit.py
"""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("three_node_ha_gate", HERE / "test_three_node_ha.py")
if _spec is None or _spec.loader is None:  # pragma: no cover
    raise ImportError("cannot load test_three_node_ha.py")
g = importlib.util.module_from_spec(_spec)
sys.modules["three_node_ha_gate"] = g
_spec.loader.exec_module(g)

PEM = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"


class TokenAndKubeconfig(unittest.TestCase):
    def test_token_shape(self) -> None:
        for _ in range(50):
            self.assertTrue(g.valid_token(g.make_bootstrap_token()))
        self.assertEqual(g.make_bootstrap_token(lambda _a: "a"), "aaaaaa.aaaaaaaaaaaaaaaa")

    def test_invalid_tokens(self) -> None:
        for bad in ("", "abc.def", "ABCDEF.0123456789abcdef", "abcdef0123456789abcdef", "abcdef.0123456789abcde!"):
            self.assertFalse(g.valid_token(bad), bad)

    def test_bootstrap_kubeconfig(self) -> None:
        token = "abcdef.0123456789abcdef"
        text = g.render_bootstrap_kubeconfig("https://127.0.0.1:6443", PEM, token)
        self.assertIn("server: https://127.0.0.1:6443\n", text)
        self.assertIn(f"token: {token}\n", text)
        self.assertIn("certificate-authority-data: ", text)
        with self.assertRaises(g.GateError):
            g.render_bootstrap_kubeconfig("https://x\nevil: 1", PEM, token)
        with self.assertRaises(g.GateError):
            g.render_bootstrap_kubeconfig("https://x", b"not pem", token)
        with self.assertRaises(g.GateError):
            g.render_bootstrap_kubeconfig("https://x", PEM, "bad")


class Argv(unittest.TestCase):
    def test_lease_timings_match_server_validation(self) -> None:
        g.validate_lease_timings(*g.LEASE_TIMINGS_MS)
        for bad in ((2500, 2000, 500), (500, 400, 100), (3000, 3000, 500), (3000, 2000, 1700), (3000, 0, 1)):
            with self.assertRaises(g.GateError, msg=str(bad)):
                g.validate_lease_timings(*bad)

    def test_voter_argv(self) -> None:
        api = {1: 1001, 2: 1002, 3: 1003}
        raft = {1: 2001, 2: 2002, 3: 2003}
        argv = g.voter_argv(Path("/b/rustkube-server-single"), 2, api, raft, Path("/d"), Path("/p"), Path("/k"), Path("/t"))
        self.assertEqual(argv[:4], ["/b/rustkube-server-single", "server", "--ha-cluster", "--disable-agent"])

        def flag(name: str) -> str:
            return argv[argv.index(name) + 1]

        self.assertEqual(flag("--node-id"), "2")
        self.assertEqual(flag("--bind-addr"), "127.0.0.1:1002")
        self.assertEqual(flag("--initial-cluster"), "1=127.0.0.1:2001,2=127.0.0.1:2002,3=127.0.0.1:2003")
        self.assertEqual(flag("--bootstrap-token-file"), "/t")
        self.assertEqual(flag("--kms-key-file"), "/k")
        self.assertEqual(flag("--leader-elect-lease-duration-ms"), "3000")
        # Production Raft timing: the gate never shortens the tick.
        self.assertNotIn("--raft-tick-ms", argv)
        self.assertNotIn("--ha-voter", argv)

    def test_agent_argv(self) -> None:
        argv = g.agent_argv(Path("/b/rustkube"), Path("/a"), Path("/bk"))
        self.assertEqual(argv[:2], ["/b/rustkube", "agent"])
        self.assertIn("--fake-runtime", argv)
        self.assertEqual(argv[argv.index("--bootstrap-kubeconfig") + 1], "/bk")
        self.assertEqual(argv[argv.index("--node-name") + 1], g.WORKER_NODE)
        self.assertFalse(any("abcdef." in a for a in argv), "token must never be on argv")


class Order(unittest.TestCase):
    def test_rolling_order_leader_last(self) -> None:
        self.assertEqual(g.rolling_order((1, 2, 3), 1), [2, 3, 1])
        self.assertEqual(g.rolling_order((1, 2, 3), 2), [1, 3, 2])
        self.assertEqual(g.rolling_order([3, 1, 2], 3), [1, 2, 3])
        with self.assertRaises(g.GateError):
            g.rolling_order((1, 2, 3), 4)

    def test_ring_from(self) -> None:
        self.assertEqual(g.ring_from([1, 2, 3], 0), [1, 2, 3])
        self.assertEqual(g.ring_from([1, 2, 3], 4), [2, 3, 1])
        self.assertEqual(g.ring_from([], 7), [])
        # Read targets differ from write targets while >= 2 voters are up.
        for seq in range(10):
            self.assertNotEqual(g.ring_from([1, 3], seq)[0], g.ring_from([1, 3], seq + 1)[0])


class Verdicts(unittest.TestCase):
    def test_max_gap(self) -> None:
        self.assertEqual(g.max_gap([], 0.0, 4.0), 4.0)
        self.assertEqual(g.max_gap([1.0, 2.0, 4.5], 0.0, 5.0), 2.5)
        self.assertEqual(g.max_gap([0.5, 9.0], 1.0, 3.0), 2.0)
        self.assertEqual(g.max_gap([1.0], 2.0, 2.0), 0.0)

    def test_split_brain(self) -> None:
        ok = [(0.0, 1, 2, "leader"), (0.1, 2, 2, "follower"), (0.2, 2, 3, "leader"), (0.3, 1, 3, "follower")]
        self.assertEqual(g.split_brain_terms(ok), {})
        bad = ok + [(0.4, 3, 3, "leader")]
        self.assertEqual(g.split_brain_terms(bad), {3: [2, 3]})
        # The same voter seen as leader repeatedly is not a split brain.
        self.assertEqual(g.split_brain_terms([(0.0, 1, 5, "leader"), (1.0, 1, 5, "leader")]), {})

    def test_integrity_diff(self) -> None:
        acked = {"a": "1", "b": "2", "c": "3"}
        self.assertEqual(g.integrity_diff(acked, set(), dict(acked)), {"missing": [], "mismatched": [], "unexpected": []})
        d = g.integrity_diff(acked, {"amb"}, {"a": "1", "b": "X", "amb": "z", "ghost": "g"})
        self.assertEqual(d, {"missing": ["c"], "mismatched": ["b"], "unexpected": ["ghost"]})

    def test_parse_cm_list(self) -> None:
        obj = {"items": [{"metadata": {"name": "a"}, "data": {"v": "1"}}, {"metadata": {"name": "b"}}]}
        self.assertEqual(g.parse_cm_list(obj), {"a": "1", "b": None})
        with self.assertRaises(g.GateError):
            g.parse_cm_list({"items": [{"metadata": {"name": "a"}}, {"metadata": {"name": "a"}}]})
        with self.assertRaises(g.GateError):
            g.parse_cm_list({"kind": "Status"})

    def test_probe_manifest_is_labelled(self) -> None:
        m = g.probe_cm_manifest("n", "v")
        self.assertEqual(m["metadata"]["labels"], {g.PROBE_LABEL: g.PROBE_LABEL_VALUE})
        self.assertEqual(g.cm_value(json.loads(json.dumps(m))), "v")
        self.assertIsNone(g.cm_value({"data": {"v": 1}}))
        self.assertIsNone(g.cm_value("x"))

    def test_assess_window(self) -> None:
        good = {"ok": 40, "failed": 0, "failures": [], "max_gap_s": 0.8}
        self.assertEqual(g.assess_window("p", good, dict(good), True), [])
        slow = dict(good, max_gap_s=g.FAILOVER_BUDGET_S)
        self.assertEqual(len(g.assess_window("p", slow, None, False)), 1)
        failed = dict(good, failed=1, failures=[{"kind": "api-write"}])
        self.assertEqual(len(g.assess_window("p", failed, None, True)), 1)
        self.assertEqual(g.assess_window("p", failed, None, False), [])
        self.assertEqual(len(g.assess_window("p", good, failed, True)), 1)
        none = {"ok": 0, "failed": 0, "failures": [], "max_gap_s": 0.1}
        self.assertEqual(len(g.assess_window("p", none, None, False)), 1)

    def test_oplog_window_is_thread_safe(self) -> None:
        log = g.OpLog()

        def work(base: float) -> None:
            for i in range(200):
                log.ok(base + i * 0.01)
            log.fail(base + 1.0, "api-write", "x" * 1000)
            log.retried()

        threads = [threading.Thread(target=work, args=(b,)) for b in (0.0, 0.005)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        w = log.window(0.0, 3.0)
        self.assertEqual(w["ok"], 400)
        self.assertEqual(w["failed"], 2)
        self.assertLessEqual(len(w["failures"][0]["detail"]), 300)
        self.assertEqual(log.retries, 2)
        self.assertLess(w["max_gap_s"], 1.1)

    def test_count_log_marker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "n.log"
            self.assertEqual(g.count_log_marker(p, g.TRANSFER_MARKER), 0)
            p.write_text(f"a {g.TRANSFER_MARKER} b\nc\n{g.TRANSFER_MARKER}\n")
            self.assertEqual(g.count_log_marker(p, g.TRANSFER_MARKER), 2)

    def test_node_ready(self) -> None:
        self.assertTrue(g.node_ready({"status": {"conditions": [{"type": "Ready", "status": "True"}]}}))
        self.assertFalse(g.node_ready({"status": {"conditions": [{"type": "Ready", "status": "Unknown"}]}}))
        self.assertFalse(g.node_ready({}))

    def test_self_test_and_args(self) -> None:
        g.run_self_test()
        a = g.parse_args(["--bin-dir", "/x", "--upgrade-bin-dir", "/y", "--no-download"])
        self.assertEqual((a.bin_dir, a.upgrade_bin_dir, a.no_download, a.self_test), ("/x", "/y", True, False))
        self.assertEqual(g.main(["--self-test"]), 0)


if __name__ == "__main__":
    unittest.main()
